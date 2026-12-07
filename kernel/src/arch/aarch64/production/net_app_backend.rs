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

/// One charge per physical socket. Closing descriptors retain their original
/// quota until TCP has finished its data and FIN obligations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Charge {
    None,
    Pending,
    Active,
    ClosingPending,
    ClosingActive,
}

pub(super) struct Backend<'s, 'a, P: Port> {
    set: &'s mut TcpSet<'a, P, SLOTS>,
    profile: NetworkProfile,
    charges: [Charge; SLOTS],
    listeners: [Option<Listener>; LISTENERS],
    pub(super) stats: Stats,
}

fn errno(error: tcp_set::Error) -> Errno {
    match error {
        tcp_set::Error::NoAddress => Errno::Netunreach,
        tcp_set::Error::WouldBlock => Errno::Again,
        tcp_set::Error::Capacity | tcp_set::Error::Busy => Errno::Nobufs,
        tcp_set::Error::AddressInUse => Errno::Addrinuse,
        tcp_set::Error::Reset => Errno::Connreset,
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
            charges: [Charge::None; SLOTS],
            listeners: [None; LISTENERS],
            stats: Stats::default(),
        }
    }

    pub(super) fn poll(&mut self, now_ms: u64) -> Result<(), Errno> {
        // A descriptor close can free a slot before ingress, and an ACK or
        // renewed lease can make another slot usable during ingress.
        self.refresh_listeners();
        self.set.poll(now_ms).map_err(errno)?;
        self.refresh_listeners();
        Ok(())
    }

    pub(super) fn set_ref(&self) -> &TcpSet<'a, P, SLOTS> {
        self.set
    }

    pub(super) fn profile(&self) -> &NetworkProfile {
        &self.profile
    }

    fn charged(&self, open: Charge, closing: Charge) -> usize {
        (0..SLOTS)
            .filter(|&s| {
                self.charges[s] == open || (self.charges[s] == closing && self.set.close_pending(s))
            })
            .count()
    }

    fn admit_stream(&mut self) -> Result<(), Errno> {
        if self.charged(Charge::Active, Charge::ClosingActive)
            >= usize::from(self.profile.active_limit)
        {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        }
        Ok(())
    }

    fn claim(&mut self, slot: usize) {
        self.charges[slot] = Charge::Active;
        self.stats.active_peak = self
            .stats
            .active_peak
            .max(self.charged(Charge::Active, Charge::ClosingActive) as u64);
    }

    fn free_slot(&self) -> Option<usize> {
        (0..SLOTS).find(|&slot| self.set.state(slot) == SlotState::Free)
    }

    fn slot(&self, id: ConnId) -> Result<usize, Errno> {
        let slot = id.0 as usize;
        if self.charges.get(slot) == Some(&Charge::Active) {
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
        // A previous slot can still owe a FIN or RST after it was detached
        // from this listener. Charge physical sockets on every re-arm.
        if listener.slot.is_some()
            || self.charged(Charge::Pending, Charge::ClosingPending)
                >= usize::from(self.profile.pending_limit)
        {
            return;
        }
        if let Some(slot) = self.free_slot()
            && self.set.listen(slot, listener.port).is_ok()
        {
            self.charges[slot] = Charge::Pending;
            self.listeners[index] = Some(Listener {
                slot: Some(slot),
                ..listener
            });
        }
    }

    fn refresh_listeners(&mut self) {
        for index in 0..LISTENERS {
            self.refresh_listener(index);
        }
    }

    fn refresh_listener(&mut self, index: usize) {
        if let Some(Listener {
            slot: Some(slot),
            port,
        }) = self.listeners[index]
            && matches!(self.set.state(slot), SlotState::Free | SlotState::Closed)
        {
            self.set.close(slot);
            self.charges[slot] = Charge::ClosingPending;
            self.listeners[index] = Some(Listener { port, slot: None });
        }
        self.arm(index);
    }

    fn release(&mut self, slot: usize) {
        self.charges[slot] = match self.charges[slot] {
            Charge::Active => Charge::ClosingActive,
            Charge::Pending => Charge::ClosingPending,
            _ => return,
        };
        self.set.close(slot);
        self.stats.reclaims += 1;
    }
}

impl<P: Port> InetBackend for Backend<'_, '_, P> {
    fn port_in_use(&self, port: u16) -> bool {
        self.set.port_in_use(port)
    }

    fn connect(
        &mut self,
        remote: [u8; 4],
        port: u16,
        bound: Option<u16>,
        reserved: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno> {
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
        self.set
            .connect_from(slot, remote, port, bound, reserved)
            .map_err(errno)?;
        self.claim(slot);
        Ok(ConnId(slot as u32))
    }

    fn connect_status(&self, id: ConnId) -> Result<(), Errno> {
        match self.set.state(self.slot(id)?) {
            SlotState::Connecting => Err(Errno::Again),
            SlotState::Established => Ok(()),
            _ => Err(Errno::Connrefused),
        }
    }

    fn listen(&mut self, port: u16) -> Result<ConnId, Errno> {
        if self.set.acquired().is_none() {
            return Err(Errno::Netunreach);
        }
        let Some(index) = self.listeners.iter().position(Option::is_none) else {
            self.stats.quota_denials += 1;
            return Err(Errno::Nobufs);
        };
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
        self.refresh_listener(index);
        let entry = self.listeners[index].ok_or(Errno::Badf)?;
        let Some(slot) = entry.slot else {
            return Ok(None);
        };
        if self.set.state(slot) != SlotState::Established {
            return Ok(None);
        }
        self.admit_stream()?;
        self.claim(slot);
        self.listeners[index] = Some(Listener {
            slot: None,
            ..entry
        });
        self.arm(index);
        Ok(Some(ConnId(slot as u32)))
    }

    fn send(&mut self, id: ConnId, bytes: &[u8]) -> Result<usize, Errno> {
        let slot = self.slot(id)?;
        self.set.send(slot, bytes).map_err(errno)
    }

    fn recv(&mut self, id: ConnId, buf: &mut [u8]) -> Result<usize, Errno> {
        let slot = self.slot(id)?;
        self.set.recv(slot, buf).map_err(errno)
    }

    fn shutdown_write(&mut self, id: ConnId) -> Result<(), Errno> {
        let slot = self.slot(id)?;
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
