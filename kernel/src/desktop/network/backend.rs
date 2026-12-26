use cyxia_net_transport::{
    device::Port,
    tcp_set::{self, Readiness, SlotState, TcpSet, UDP_SLOTS},
};
use cyxia_posix::{
    Errno,
    inet::{
        ConnId, Endpoint, InetBackend, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, TcpOptions,
    },
};

// Parallel HTTPS requests and closing sockets share the same bounded pool.
pub const SLOTS: usize = cyxia_posix::inet::MAX_INET_ENDPOINTS;
const LISTENERS: usize = 4;
const BACKLOG: usize = 4;
const LISTENER_BASE: u32 = 0x100;
const ACTIVE_LIMIT: usize = SLOTS - LISTENERS;
const PENDING_LIMIT: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Charge {
    Free,
    Pending,
    Active,
    ClosingPending,
    ClosingActive,
}

#[derive(Clone, Copy)]
struct Listener {
    local: Endpoint,
    backlog: usize,
    slots: [Option<usize>; BACKLOG],
    wakes: u32,
    options: TcpOptions,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Observation {
    ready: u32,
    rx: usize,
    tx: usize,
}

pub(super) struct Backend<'a, P: Port> {
    pub(super) set: TcpSet<'a, P, SLOTS>,
    charges: [Charge; SLOTS],
    listeners: [Option<Listener>; LISTENERS],
    observations: [Observation; SLOTS],
    wakes: [u32; SLOTS],
    errors: [Option<Errno>; SLOTS],
    established: [bool; SLOTS],
    terminal_seen: [bool; SLOTS],
    peer_fin: [bool; SLOTS],
    read_shutdown: [bool; SLOTS],
    failed: bool,
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    udp_used: [bool; UDP_SLOTS],
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    udp_wakes: [u32; UDP_SLOTS],
    pub(super) turns: u64,
    pub(super) frames: u64,
}

#[cfg(any(
    feature = "openssh-server",
    feature = "v0303-cosmic-net-internet",
    feature = "udp"
))]
const UDP_ID_BASE: u32 = 0x4000_0000;

fn errno(e: tcp_set::Error) -> Errno {
    match e {
        tcp_set::Error::NoAddress => Errno::Netunreach,
        tcp_set::Error::WouldBlock => Errno::Again,
        tcp_set::Error::Capacity | tcp_set::Error::Busy => Errno::Nobufs,
        tcp_set::Error::AddressInUse => Errno::Addrinuse,
        tcp_set::Error::Reset => Errno::Connreset,
        tcp_set::Error::Configuration => Errno::Inval,
        tcp_set::Error::Closed => Errno::Pipe,
        _ => Errno::Io,
    }
}

impl<'a, P: Port> Backend<'a, P> {
    pub(super) fn new(set: TcpSet<'a, P, SLOTS>) -> Self {
        Self {
            set,
            charges: [Charge::Free; SLOTS],
            listeners: [None; LISTENERS],
            observations: [Observation::default(); SLOTS],
            wakes: [0; SLOTS],
            errors: [None; SLOTS],
            established: [false; SLOTS],
            terminal_seen: [false; SLOTS],
            peer_fin: [false; SLOTS],
            read_shutdown: [false; SLOTS],
            failed: false,
            #[cfg(any(
                feature = "openssh-server",
                feature = "v0303-cosmic-net-internet",
                feature = "udp"
            ))]
            udp_used: [false; UDP_SLOTS],
            #[cfg(any(
                feature = "openssh-server",
                feature = "v0303-cosmic-net-internet",
                feature = "udp"
            ))]
            udp_wakes: [0; UDP_SLOTS],
            turns: 0,
            frames: 0,
        }
    }
    /// Drop every per-slot charge/listener observation while the link is
    /// administratively down. The lifetime turn/frame counters are kept. The
    /// caller has already invalidated all user handles and closes the set
    /// through `TcpSet::disconnect` in the same CPU0 critical section.
    pub(super) fn reset_after_disconnect(&mut self) {
        self.charges = [Charge::Free; SLOTS];
        self.listeners = [None; LISTENERS];
        self.observations = [Observation::default(); SLOTS];
        self.wakes = [0; SLOTS];
        self.errors = [None; SLOTS];
        self.established = [false; SLOTS];
        self.terminal_seen = [false; SLOTS];
        self.peer_fin = [false; SLOTS];
        self.read_shutdown = [false; SLOTS];
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        for slot in 0..UDP_SLOTS {
            self.release_udp(slot);
        }
    }
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    fn udp_index(&self, id: ConnId) -> Option<usize> {
        let index = id.0.checked_sub(UDP_ID_BASE)? as usize;
        (index < UDP_SLOTS && self.udp_used[index]).then_some(index)
    }
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    fn udp_ready(&self, index: usize) -> Result<u32, Errno> {
        let readiness = self.set.udp_readiness(index).map_err(errno)?;
        let mut ready = 0;
        if readiness.readable {
            ready |= POLLIN;
        }
        if readiness.writable {
            ready |= POLLOUT;
        }
        if self.failed {
            ready |= POLLERR | POLLHUP;
        }
        Ok(ready)
    }
    fn active(&self, id: ConnId) -> Result<usize, Errno> {
        let slot = id.0 as usize;
        if self.charges.get(slot) == Some(&Charge::Active) {
            Ok(slot)
        } else {
            Err(Errno::Badf)
        }
    }
    fn listener(&self, id: ConnId) -> Result<usize, Errno> {
        let index = id.0.checked_sub(LISTENER_BASE).ok_or(Errno::Badf)? as usize;
        if self.listeners.get(index).is_some_and(Option::is_some) {
            Ok(index)
        } else {
            Err(Errno::Badf)
        }
    }
    fn free_slot(&self) -> Option<usize> {
        (0..SLOTS).find(|&s| self.set.state(s) == SlotState::Free)
    }
    fn charged(&self, active: Charge, closing: Charge) -> usize {
        (0..SLOTS)
            .filter(|&s| {
                self.charges[s] == active
                    || (self.charges[s] == closing && self.set.close_pending(s))
            })
            .count()
    }
    /// Reserve one unbound UDP slot for the kernel resolver. The slot stays
    /// marked used until `release_udp` so ordinary `datagram_socket`
    /// allocation cannot race it.
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    pub(super) fn reserve_resolver_udp(&mut self) -> Option<usize> {
        let index = self
            .udp_used
            .iter()
            .enumerate()
            .position(|(index, used)| !*used && self.set.udp_present(index))?;
        self.udp_used[index] = true;
        self.udp_wakes[index] = 0;
        Some(index)
    }

    /// Both ordinary datagrams and the resolver borrow preallocated sockets.
    /// Reset the endpoint and queues while keeping the handle for the next bind.
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    pub(super) fn release_udp(&mut self, index: usize) {
        if self.udp_used.get(index) == Some(&true) {
            self.set.udp_reset(index);
            self.udp_used[index] = false;
            self.udp_wakes[index] = 0;
        }
    }

    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.charged(Charge::Active, Charge::ClosingActive),
            self.charged(Charge::Pending, Charge::ClosingPending),
            (0..SLOTS)
                .filter(|&s| {
                    matches!(
                        self.charges[s],
                        Charge::ClosingActive | Charge::ClosingPending
                    ) && self.set.state(s) != SlotState::Free
                })
                .count(),
        )
    }
    fn admit(&self) -> Result<(), Errno> {
        if self.failed {
            return Err(Errno::Io);
        }
        if self.charged(Charge::Active, Charge::ClosingActive) >= ACTIVE_LIMIT {
            Err(Errno::Nobufs)
        } else {
            Ok(())
        }
    }
    fn initialize_slot(&mut self, slot: usize, charge: Charge) {
        self.charges[slot] = charge;
        self.errors[slot] = None;
        self.wakes[slot] = 0;
        self.established[slot] = false;
        self.terminal_seen[slot] = false;
        self.peer_fin[slot] = false;
        self.read_shutdown[slot] = false;
        self.observations[slot] = Observation::default();
    }
    fn release(&mut self, slot: usize) {
        self.charges[slot] = match self.charges[slot] {
            Charge::Active => Charge::ClosingActive,
            Charge::Pending => Charge::ClosingPending,
            _ => return,
        };
        self.set.close(slot);
    }
    fn ready_count(&self, listener: Listener) -> usize {
        listener
            .slots
            .iter()
            .flatten()
            .filter(|&&s| self.set.state(s) == SlotState::Established)
            .count()
    }
    fn arm(&mut self, index: usize) {
        let Some(mut listener) = self.listeners[index] else {
            return;
        };
        for position in 0..listener.backlog {
            if let Some(slot) = listener.slots[position]
                && matches!(self.set.state(slot), SlotState::Free | SlotState::Closed)
            {
                self.release(slot);
                listener.slots[position] = None;
            }
            if listener.slots[position].is_some() {
                continue;
            }
            if self.charged(Charge::Pending, Charge::ClosingPending) >= PENDING_LIMIT {
                break;
            }
            let Some(slot) = self.free_slot() else {
                break;
            };
            if self
                .set
                .listen_at(slot, listener.local.0, listener.local.1)
                .is_err()
            {
                break;
            }
            self.initialize_slot(slot, Charge::Pending);
            if self
                .set
                .set_tcp_options(slot, listener.options.nodelay, listener.options.keepalive)
                .is_err()
            {
                self.release(slot);
                break;
            }
            listener.slots[position] = Some(slot);
        }
        self.listeners[index] = Some(listener);
    }
    fn ready(&self, slot: usize) -> Result<u32, Errno> {
        if self.failed {
            return Ok(POLLERR | POLLHUP);
        }
        let state = self.set.state(slot);
        if state == SlotState::Connecting {
            return Ok(0);
        }
        let r = self.set.readiness(slot).map_err(errno)?;
        let mut mask = 0;
        if r.readable || self.read_shutdown[slot] {
            mask |= POLLIN;
        }
        if r.writable {
            mask |= POLLOUT;
        }
        if r.read_closed || self.read_shutdown[slot] {
            mask |= POLLRDHUP;
        }
        if r.closed {
            mask |= POLLHUP;
        }
        if self.errors[slot].is_some() {
            mask |= POLLERR;
        }
        Ok(mask)
    }
    fn observe(&mut self, slot: usize) {
        let (rx, tx) = self.set.queued_bytes(slot).unwrap_or((0, 0));
        let next = Observation {
            ready: self.ready(slot).unwrap_or(POLLERR | POLLHUP),
            rx,
            tx,
        };
        let old = self.observations[slot];
        self.wakes[slot] |= next.ready & !old.ready;
        if next.rx > old.rx && next.ready & POLLIN != 0 {
            self.wakes[slot] |= POLLIN;
        }
        if next.tx < old.tx && next.ready & POLLOUT != 0 {
            self.wakes[slot] |= POLLOUT;
        }
        self.observations[slot] = next;
    }
    fn drain_read(&mut self, slot: usize) {
        let mut discard = [0; 1024];
        for _ in 0..16 {
            match self.set.recv(slot, &mut discard) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    pub(super) fn poll(&mut self, now_ms: u64) -> bool {
        if self.failed {
            return false;
        }
        let before = self.listeners.map(|l| l.map_or(0, |l| self.ready_count(l)));
        for index in 0..LISTENERS {
            self.arm(index);
        }
        if self.set.poll(now_ms).is_err() {
            self.failed = true;
            for s in 0..SLOTS {
                if self.charges[s] == Charge::Active {
                    self.errors[s] = Some(Errno::Io);
                    self.wakes[s] |= POLLERR | POLLHUP;
                }
            }
            for l in self.listeners.iter_mut().flatten() {
                l.wakes |= POLLERR | POLLHUP;
            }
            return true;
        }
        self.turns = self.turns.saturating_add(1);
        self.frames = self
            .frames
            .saturating_add(self.set.last_turn_frames() as u64);
        for slot in 0..SLOTS {
            if self.charges[slot] == Charge::Pending
                && self.set.state(slot) == SlotState::Established
                && !self.established[slot]
            {
                self.established[slot] = true;
                for listener in self.listeners.iter_mut().flatten() {
                    if listener.slots.contains(&Some(slot)) {
                        listener.wakes |= POLLIN;
                    }
                }
            }
            if self.charges[slot] != Charge::Active {
                continue;
            }
            let state = self.set.state(slot);
            let r = self.set.readiness(slot).unwrap_or(Readiness::default());
            if state == SlotState::Established {
                self.established[slot] = true;
            }
            if state == SlotState::Closed && !self.terminal_seen[slot] {
                self.terminal_seen[slot] = true;
                if !r.graceful_terminal && !self.peer_fin[slot] {
                    self.errors[slot] = Some(if self.established[slot] {
                        Errno::Connreset
                    } else {
                        Errno::Connrefused
                    });
                }
            }
            if r.read_closed && state == SlotState::Established {
                self.peer_fin[slot] = true;
            }
            if self.read_shutdown[slot] {
                self.drain_read(slot);
            }
            self.observe(slot);
        }
        for index in 0..LISTENERS {
            self.arm(index);
            if let Some(listener) = self.listeners[index]
                && self.ready_count(listener) > before[index]
            {
                self.listeners[index].as_mut().unwrap().wakes |= POLLIN;
            }
        }
        self.wakes.iter().any(|m| *m != 0) || self.listeners.iter().flatten().any(|l| l.wakes != 0)
    }
    pub(super) fn clear_wakes(&mut self) {
        self.wakes.fill(0);
        for listener in self.listeners.iter_mut().flatten() {
            listener.wakes = 0;
        }
    }
}

impl<P: Port> InetBackend for Backend<'_, P> {
    fn port_in_use(&self, port: u16) -> bool {
        self.set.port_in_use(port) || self.listeners.iter().flatten().any(|l| l.local.1 == port)
    }
    fn local_address(&self, address: [u8; 4]) -> bool {
        self.set.local_address(address)
    }
    fn connect(
        &mut self,
        remote: [u8; 4],
        port: u16,
        bound: Option<u16>,
        reserved: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno> {
        self.connect_at(remote, port, bound.map(|p| ([0; 4], p)), reserved)
    }
    fn connect_at(
        &mut self,
        remote: [u8; 4],
        port: u16,
        bound: Option<Endpoint>,
        reserved: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno> {
        self.admit()?;
        let slot = self.free_slot().ok_or(Errno::Nobufs)?;
        self.set
            .connect_at(slot, remote, port, bound, reserved)
            .map_err(errno)?;
        self.initialize_slot(slot, Charge::Active);
        self.observe(slot);
        Ok(ConnId(slot as u32))
    }
    fn connect_status(&self, id: ConnId) -> Result<(), Errno> {
        let slot = self.active(id)?;
        if self.failed {
            return Err(Errno::Io);
        }
        match self.set.state(slot) {
            SlotState::Connecting => Err(Errno::Again),
            SlotState::Established => Ok(()),
            _ => Err(Errno::Connrefused),
        }
    }
    fn listen(&mut self, port: u16) -> Result<ConnId, Errno> {
        self.listen_at([0; 4], port, 1)
    }
    fn listen_at(&mut self, address: [u8; 4], port: u16, backlog: usize) -> Result<ConnId, Errno> {
        if self.failed {
            return Err(Errno::Io);
        }
        if !self.set.local_address(address) {
            return Err(Errno::Addrnotavail);
        }
        if self.listeners.iter().flatten().any(|l| l.local.1 == port) {
            return Err(Errno::Addrinuse);
        }
        let index = self
            .listeners
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Nobufs)?;
        self.listeners[index] = Some(Listener {
            local: (address, port),
            backlog: backlog.clamp(1, BACKLOG),
            slots: [None; BACKLOG],
            wakes: 0,
            options: TcpOptions::default(),
        });
        self.arm(index);
        if self.listeners[index]
            .unwrap()
            .slots
            .iter()
            .all(Option::is_none)
        {
            self.listeners[index] = None;
            return Err(Errno::Nobufs);
        }
        Ok(ConnId(LISTENER_BASE + index as u32))
    }
    fn accept(&mut self, id: ConnId) -> Result<Option<ConnId>, Errno> {
        let index = self.listener(id)?;
        self.admit()?;
        let listener = self.listeners[index].unwrap();
        let Some(position) = listener
            .slots
            .iter()
            .position(|s| s.is_some_and(|s| self.set.state(s) == SlotState::Established))
        else {
            return Ok(None);
        };
        let slot = listener.slots[position].unwrap();
        self.charges[slot] = Charge::Active;
        self.established[slot] = true;
        self.listeners[index].as_mut().unwrap().slots[position] = None;
        self.observe(slot);
        self.arm(index);
        Ok(Some(ConnId(slot as u32)))
    }
    fn send(&mut self, id: ConnId, bytes: &[u8]) -> Result<usize, Errno> {
        let s = self.active(id)?;
        let result = self.set.send(s, bytes).map_err(errno);
        self.observe(s);
        result
    }
    fn recv(&mut self, id: ConnId, bytes: &mut [u8]) -> Result<usize, Errno> {
        let s = self.active(id)?;
        if self.read_shutdown[s] {
            return Ok(0);
        }
        let result = self.set.recv(s, bytes).map_err(errno);
        self.observe(s);
        result
    }
    fn peek(&mut self, id: ConnId, bytes: &mut [u8]) -> Result<usize, Errno> {
        let s = self.active(id)?;
        if self.read_shutdown[s] {
            return Ok(0);
        }
        self.set.peek(s, bytes).map_err(errno)
    }
    fn shutdown_write(&mut self, id: ConnId) -> Result<(), Errno> {
        let s = self.active(id)?;
        self.set.shutdown_write(s).map_err(errno)?;
        self.observe(s);
        Ok(())
    }
    fn shutdown_read(&mut self, id: ConnId) -> Result<(), Errno> {
        let s = self.active(id)?;
        self.read_shutdown[s] = true;
        self.drain_read(s);
        self.observe(s);
        Ok(())
    }
    fn close(&mut self, id: ConnId) {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        if let Some(index) = self.udp_index(id) {
            self.release_udp(index);
            return;
        }
        if let Ok(index) = self.listener(id) {
            let l = self.listeners[index].take().unwrap();
            for slot in l.slots.into_iter().flatten() {
                self.release(slot);
            }
        } else if let Ok(slot) = self.active(id) {
            self.release(slot);
        }
    }
    fn name(&self, id: ConnId, peer: bool) -> Result<Endpoint, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        if let Some(index) = self.udp_index(id) {
            return if peer {
                Err(Errno::Notconn)
            } else {
                self.set.udp_local_endpoint(index).map_err(errno)
            };
        }
        if let Ok(i) = self.listener(id) {
            return if peer {
                Err(Errno::Notconn)
            } else {
                Ok(self.listeners[i].unwrap().local)
            };
        }
        self.set
            .endpoint(self.active(id)?, peer)
            .ok_or(Errno::Notconn)
    }
    fn poll_nonconsuming(&self, id: ConnId) -> Result<u32, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        if let Some(index) = self.udp_index(id) {
            return self.udp_ready(index);
        }
        if let Ok(i) = self.listener(id) {
            return if self.failed {
                Ok(POLLERR | POLLHUP)
            } else {
                Ok(if self.ready_count(self.listeners[i].unwrap()) > 0 {
                    POLLIN
                } else {
                    0
                })
            };
        }
        self.ready(self.active(id)?)
    }
    fn so_error(&mut self, id: ConnId) -> Result<u32, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        if self.udp_index(id).is_some() {
            return Ok(if self.failed { Errno::Io as u32 } else { 0 });
        }
        if self.listener(id).is_ok() {
            return Ok(if self.failed { Errno::Io as u32 } else { 0 });
        }
        let s = self.active(id)?;
        let e = self.errors[s].take().map_or(0, |e| e as u32);
        self.observe(s);
        Ok(e)
    }
    fn wake_mask(&self, id: ConnId) -> Result<u32, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        if let Some(index) = self.udp_index(id) {
            return Ok(self.udp_wakes[index]);
        }
        if let Ok(i) = self.listener(id) {
            return Ok(self.listeners[i].unwrap().wakes);
        }
        Ok(self.wakes[self.active(id)?])
    }

    fn datagram_bind(&mut self, address: [u8; 4], port: u16) -> Result<ConnId, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        {
            if self.failed {
                return Err(Errno::Io);
            }
            let index = self
                .udp_used
                .iter()
                .position(|used| !used)
                .ok_or(Errno::Nobufs)?;
            self.set.udp_bind(index, address, port).map_err(errno)?;
            self.udp_used[index] = true;
            self.udp_wakes[index] = 0;
            Ok(ConnId(UDP_ID_BASE + index as u32))
        }
        #[cfg(not(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        )))]
        {
            let _ = (address, port);
            Err(Errno::Opnotsupp)
        }
    }
    fn datagram_send_to(
        &mut self,
        id: ConnId,
        remote: [u8; 4],
        port: u16,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        {
            let index = self.udp_index(id).ok_or(Errno::Badf)?;
            self.set
                .udp_send_to(index, remote, port, bytes)
                .map_err(errno)
        }
        #[cfg(not(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        )))]
        {
            let _ = (id, remote, port, bytes);
            Err(Errno::Opnotsupp)
        }
    }
    fn datagram_recv_from(
        &mut self,
        id: ConnId,
        buf: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        #[cfg(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        ))]
        {
            let index = self.udp_index(id).ok_or(Errno::Badf)?;
            self.set
                .udp_recv_from(index, buf)
                .map(|(n, (address, port))| (n, address, port))
                .map_err(errno)
        }
        #[cfg(not(any(
            feature = "openssh-server",
            feature = "v0303-cosmic-net-internet",
            feature = "udp"
        )))]
        {
            let _ = (id, buf);
            Err(Errno::Opnotsupp)
        }
    }
    fn supports_tcp_options(&self) -> bool {
        true
    }
    fn set_tcp_options(&mut self, id: ConnId, options: TcpOptions) -> Result<(), Errno> {
        if let Ok(index) = self.listener(id) {
            let listener = self.listeners[index].unwrap();
            for slot in listener.slots.into_iter().flatten() {
                self.set
                    .set_tcp_options(slot, options.nodelay, options.keepalive)
                    .map_err(errno)?;
            }
            self.listeners[index].as_mut().unwrap().options = options;
            return Ok(());
        }
        let slot = self.active(id)?;
        self.set
            .set_tcp_options(slot, options.nodelay, options.keepalive)
            .map_err(errno)
    }
}
