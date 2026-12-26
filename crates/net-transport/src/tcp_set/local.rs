//! Packet loopback and a shared eight-frame ingress/egress turn budget.
//! Loopback TCP still uses smoltcp's sequence, ACK, flow-control and FIN paths.
use super::TURN_FRAME_BUDGET;
use crate::device::{Error, MTU, Port};

pub(super) struct LocalPort<P> {
    physical: P,
    physical_tx_pending: bool,
    enabled: bool,
    bytes: [u8; MTU],
    len: usize,
    used: usize,
}

impl<P> LocalPort<P> {
    pub(super) fn new(physical: P) -> Self {
        Self {
            physical,
            physical_tx_pending: false,
            enabled: false,
            bytes: [0; MTU],
            len: 0,
            used: 0,
        }
    }
    // Rebind concerns only transmissions admitted by this link owner. A
    // loopback-only link cannot vouch for any unrelated hardware queues.
    pub(super) fn rebind_ready(&self) -> bool {
        self.len == 0 && !self.physical_tx_pending
    }
    pub(super) fn cancel_loopback(&mut self) {
        self.len = 0;
    }
    pub(super) fn enable_loopback(&mut self) {
        self.enabled = true;
    }
    pub(super) fn begin_turn(&mut self) {
        self.used = 0;
    }
    pub(super) fn last_turn_frames(&self) -> usize {
        self.used
    }
}

fn addresses(frame: &[u8]) -> Option<(u8, u8)> {
    match (frame.get(12..14)?, frame.len()) {
        ([8, 0], n) if n >= 34 => Some((frame[26], frame[30])),
        ([8, 6], n) if n >= 42 => Some((frame[28], frame[38])),
        _ => None,
    }
}

impl<P: Port> Port for LocalPort<P> {
    fn diagnostic_stage(&self, stage: u64) {
        self.physical.diagnostic_stage(stage);
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        if self.used == TURN_FRAME_BUDGET {
            return Err(Error::WouldBlock);
        }
        if let Some((src, dst)) = addresses(frame) {
            if dst == 127 {
                if !self.enabled || src != 127 || frame.len() > MTU {
                    return Err(Error::Frame);
                }
                if self.len != 0 {
                    return Err(Error::WouldBlock);
                }
                self.bytes[..frame.len()].copy_from_slice(frame);
                self.len = frame.len();
                self.used += 1;
                return Ok(());
            }
            // No loopback source address can escape onto the physical link.
            if src == 127 {
                return Err(Error::Frame);
            }
        }
        self.physical.send(frame)?;
        self.physical_tx_pending = true;
        self.used += 1;
        Ok(())
    }
    fn receive(&mut self, bytes: &mut [u8; MTU]) -> Result<Option<usize>, Error> {
        if self.used == TURN_FRAME_BUDGET {
            return Ok(None);
        }
        if self.len != 0 {
            let len = self.len;
            bytes[..len].copy_from_slice(&self.bytes[..len]);
            self.len = 0;
            self.used += 1;
            return Ok(Some(len));
        }
        let Some(len) = self.physical.receive(bytes)? else {
            return Ok(None);
        };
        self.used += 1;
        if len > MTU {
            return Err(Error::Frame);
        }
        // Packets claiming a loopback source or destination are never admitted
        // from the NIC, including ARP. One discarded frame still uses budget.
        if addresses(&bytes[..len]).is_some_and(|(src, dst)| src == 127 || dst == 127) {
            return Ok(None);
        }
        Ok(Some(len))
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.physical.flush()?;
        if self.physical.tx_quiescent() {
            self.physical_tx_pending = false;
        }
        Ok(())
    }
    fn burst_capacity(&self) -> usize {
        1
    }
    fn tx_quiescent(&self) -> bool {
        self.len == 0 && self.physical.tx_quiescent()
    }
}
