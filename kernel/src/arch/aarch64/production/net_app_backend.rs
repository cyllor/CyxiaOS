//! `InetBackend` over the bounded `TcpSet`: egress authorization and the
//! NetworkProfile active/pending quotas are enforced here, before any slot
//! is claimed. Refusals never touch an existing stream.
use cyxia_kernel_core::security::network::profile::NetworkProfile;
use cyxia_net_transport::device::Port;
use cyxia_net_transport::tcp_set::{self, SlotState, TcpSet};
use cyxia_posix::Errno;
use cyxia_posix::inet::{ConnId, InetBackend};

/// Fixed TcpSet slot count (F07 REF-A53-QEMU-4 reference active bound).
pub(super) const SLOTS: usize = 16;
/// Listener ids live above every slot id so the two can never alias.
const LISTENER_BASE: u32 = 0x100;
const LISTENERS: usize = 4;

/// Evidence counters (published to words 200..207 by `net_app::publish`).
#[derive(Clone, Copy, Default)]
pub(super) struct Stats {
    pub(super) active_peak: u64,
    pub(super) egress_denials: u64,
    pub(super) quota_denials: u64,
    pub(super) unauthorized: u64,
    pub(super) reclaims: u64,
}

#[derive(Clone, Copy)]
struct Listener {
    port: u16,
    slot: Option<usize>,
}

pub(super) struct Backend<'s, 'a, P: Port> {
    set: &'s mut TcpSet<'a, P, SLOTS>,
    profile: NetworkProfile,
    streams: [bool; SLOTS],
    listening: [bool; SLOTS],
    listeners: [Option<Listener>; LISTENERS],
    pub(super) stats: Stats,
}

fn errno(error: tcp_set::Error) -> Errno {
    match error {
        tcp_set::Error::NoAddress => Errno::Netunreach,
        tcp_set::Error::WouldBlock => Errno::Again,
        tcp_set::Error::Capacity | tcp_set::Error::Busy => Errno::Nobufs,
        tcp_set::Error::Configuration => Errno::Inval,
        tcp_set::Error::Closed => Errno::Pipe,
        tcp_set::Error::Clock | tcp_set::Error::Device | tcp_set::Error::Socket => Errno::Io,
    }
}

impl<'s, 'a, P: Port> Backend<'s, 'a, P> {
    pub(super) fn new(set: &'s mut TcpSet<'a, P, SLOTS>, profile: NetworkProfile) -> Self {
        Self {
            set,
            profile,
            streams: [false; SLOTS],
            listening: [false; SLOTS],
            listeners: [None; LISTENERS],
            stats: Stats::default(),
        }
    }

    pub(super) fn set(&mut self) -> &mut TcpSet<'a, P, SLOTS> {
        self.set
    }

    pub(super) fn set_ref(&self) -> &TcpSet<'a, P, SLOTS> {
        self.set
    }

    pub(super) fn profile(&self) -> &NetworkProfile {
        &self.profile
    }

    fn active(&self) -> usize {
        self.streams.iter().filter(|&&s| s).count()
    }

    fn admit_stream(&mut self) -> Result<(), Errno> {
        if self.active() >= usize::from(self.profile.active_limit) {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        }
        Ok(())
    }

    fn claim(&mut self, slot: usize) {
        self.streams[slot] = true;
        self.stats.active_peak = self.stats.active_peak.max(self.active() as u64);
    }

    fn free_slot(&self) -> Option<usize> {
        (0..SLOTS).find(|&s| {
            !self.streams[s] && !self.listening[s] && self.set.state(s) == SlotState::Free
        })
    }

    fn slot(&self, id: ConnId) -> Result<usize, Errno> {
        let slot = id.0 as usize;
        if slot < SLOTS && self.streams[slot] {
            Ok(slot)
        } else {
            Err(Errno::Badf)
        }
    }

    /// (Re)arm a listener on a free slot; a full set leaves it unarmed.
    fn arm(&mut self, index: usize) {
        let Some(listener) = self.listeners[index] else {
            return;
        };
        if listener.slot.is_some() {
            return;
        }
        if let Some(slot) = self.free_slot()
            && self.set.listen(slot, listener.port).is_ok()
        {
            self.listening[slot] = true;
            self.listeners[index] = Some(Listener {
                slot: Some(slot),
                ..listener
            });
        }
    }

    fn release(&mut self, slot: usize) {
        self.set.close(slot);
        self.streams[slot] = false;
        self.listening[slot] = false;
        self.stats.reclaims += 1;
    }

    /// Before SYN-ACK, data calls wait instead of reading a closed window.
    fn ready(&self, slot: usize) -> Result<(), Errno> {
        match self.set.state(slot) {
            SlotState::Connecting => Err(Errno::Again),
            _ => Ok(()),
        }
    }
}

impl<P: Port> InetBackend for Backend<'_, '_, P> {
    fn connect(&mut self, remote: [u8; 4], port: u16) -> Result<ConnId, Errno> {
        if self.set.acquired().is_none() {
            return Err(Errno::Netunreach);
        }
        if !self.profile.egress_allows(remote, port) {
            self.stats.egress_denials += 1;
            return Err(Errno::Access);
        }
        self.admit_stream()?;
        let Some(slot) = self.free_slot() else {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        };
        self.set.connect(slot, remote, port).map_err(errno)?;
        self.claim(slot);
        Ok(ConnId(slot as u32))
    }

    fn listen(&mut self, port: u16) -> Result<ConnId, Errno> {
        if self.set.acquired().is_none() {
            return Err(Errno::Netunreach);
        }
        let open = self.listeners.iter().flatten().count();
        let Some(index) = self.listeners.iter().position(Option::is_none) else {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        };
        if open >= usize::from(self.profile.pending_limit) {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        }
        if self.listeners.iter().flatten().any(|l| l.port == port) {
            return Err(Errno::Addrinuse);
        }
        self.listeners[index] = Some(Listener { port, slot: None });
        self.arm(index);
        if self.listeners[index].and_then(|l| l.slot).is_none() {
            self.listeners[index] = None;
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        }
        Ok(ConnId(LISTENER_BASE + index as u32))
    }

    fn accept(&mut self, listener: ConnId) -> Result<Option<ConnId>, Errno> {
        let index = listener
            .0
            .checked_sub(LISTENER_BASE)
            .map(|i| i as usize)
            .filter(|&i| i < LISTENERS)
            .ok_or(Errno::Badf)?;
        let entry = self.listeners[index].ok_or(Errno::Badf)?;
        let Some(slot) = entry.slot else {
            self.arm(index);
            return Ok(None);
        };
        match self.set.state(slot) {
            SlotState::Established => {
                self.admit_stream()?;
                self.listening[slot] = false;
                self.claim(slot);
                self.listeners[index] = Some(Listener {
                    slot: None,
                    ..entry
                });
                self.arm(index);
                Ok(Some(ConnId(slot as u32)))
            }
            SlotState::Closed | SlotState::Free => {
                // The half-open peer went away before accept: recycle.
                self.set.close(slot);
                self.listening[slot] = false;
                self.listeners[index] = Some(Listener {
                    slot: None,
                    ..entry
                });
                self.arm(index);
                Ok(None)
            }
            SlotState::Listening | SlotState::Connecting => Ok(None),
        }
    }

    fn send(&mut self, id: ConnId, bytes: &[u8]) -> Result<usize, Errno> {
        let slot = self.slot(id)?;
        self.ready(slot)?;
        self.set.send(slot, bytes).map_err(errno)
    }

    fn recv(&mut self, id: ConnId, buf: &mut [u8]) -> Result<usize, Errno> {
        let slot = self.slot(id)?;
        self.ready(slot)?;
        self.set.recv(slot, buf).map_err(errno)
    }

    fn shutdown_write(&mut self, id: ConnId) -> Result<(), Errno> {
        let slot = self.slot(id)?;
        self.ready(slot)?;
        self.set.shutdown_write(slot).map_err(errno)
    }

    fn close(&mut self, id: ConnId) {
        if let Some(index) = id.0.checked_sub(LISTENER_BASE).map(|i| i as usize) {
            if let Some(Some(listener)) = self.listeners.get(index).copied() {
                if let Some(slot) = listener.slot {
                    self.release(slot);
                }
                self.listeners[index] = None;
            }
            return;
        }
        if let Ok(slot) = self.slot(id) {
            self.release(slot);
        }
    }
}
