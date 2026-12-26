//! Candidate (G1-pending) owner-scoped AF_INET/SOCK_STREAM socket semantics
//! for the opt-in v0303 application network slice. This layer owns the
//! bounded endpoint table, owner checks and exactly-once reclamation; the
//! transport and egress authorization belong to an [`InetBackend`].
//!
//! Unsupported families and types fail for real (LA64-NET-v1 contract 6):
//! AF_INET6 → `EAFNOSUPPORT`, SOCK_DGRAM/SOCK_RAW → `EPROTONOSUPPORT`.
use crate::Errno;

pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
/// Table bound; `new` clamps the boot limit to it.
#[cfg(feature = "fusion-chromium-internet")]
pub const MAX_INET_ENDPOINTS: usize = 96;
#[cfg(not(feature = "fusion-chromium-internet"))]
pub const MAX_INET_ENDPOINTS: usize = 32;

/// Backend connection identity; meaningful only to the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnId(pub u32);
pub type Endpoint = ([u8; 4], u16);
pub const POLLIN: u32 = 1;
pub const POLLOUT: u32 = 4;
pub const POLLERR: u32 = 8;
pub const POLLHUP: u32 = 16;
pub const POLLRDHUP: u32 = 0x2000;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub nodelay: bool,
    pub keepalive: bool,
}

/// Transport operations. `connect` returns `Errno::Access` for a target the
/// backend's egress policy does not admit; the semantic layer propagates it.
pub trait InetBackend {
    fn port_in_use(&self, port: u16) -> bool;
    fn connect(
        &mut self,
        remote: [u8; 4],
        port: u16,
        bound: Option<u16>,
        reserved: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno>;
    /// Again while the single connection attempt is still in progress.
    fn connect_status(&self, id: ConnId) -> Result<(), Errno>;
    fn listen(&mut self, port: u16) -> Result<ConnId, Errno>;
    fn accept(&mut self, listener: ConnId) -> Result<Option<ConnId>, Errno>;
    fn send(&mut self, id: ConnId, bytes: &[u8]) -> Result<usize, Errno>;
    fn recv(&mut self, id: ConnId, buf: &mut [u8]) -> Result<usize, Errno>;
    fn peek(&mut self, _id: ConnId, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn shutdown_write(&mut self, id: ConnId) -> Result<(), Errno>;
    fn close(&mut self, id: ConnId);
    fn local_address(&self, address: [u8; 4]) -> bool {
        address == [0; 4]
    }
    fn listen_at(&mut self, address: [u8; 4], port: u16, _backlog: usize) -> Result<ConnId, Errno> {
        if address != [0; 4] {
            return Err(Errno::Addrnotavail);
        }
        self.listen(port)
    }
    fn connect_at(
        &mut self,
        remote: [u8; 4],
        port: u16,
        bound: Option<Endpoint>,
        reserved: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno> {
        if bound.is_some_and(|(a, _)| a != [0; 4]) {
            return Err(Errno::Addrnotavail);
        }
        self.connect(remote, port, bound.map(|(_, p)| p), reserved)
    }
    fn name(&self, _id: ConnId, _peer: bool) -> Result<Endpoint, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn poll_nonconsuming(&self, _id: ConnId) -> Result<u32, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn so_error(&mut self, _id: ConnId) -> Result<u32, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn shutdown_read(&mut self, _id: ConnId) -> Result<(), Errno> {
        Err(Errno::Opnotsupp)
    }
    fn wake_mask(&self, _id: ConnId) -> Result<u32, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn supports_tcp_options(&self) -> bool {
        false
    }
    fn set_tcp_options(&mut self, _id: ConnId, _options: TcpOptions) -> Result<(), Errno> {
        Err(Errno::Opnotsupp)
    }

    /// Allocate a bound datagram endpoint for SOCK_DGRAM. The caller has
    /// already checked owner/address/port authority before reaching the
    /// semantic layer; default is a real Opnotsupp for stream-only backends.
    fn datagram_bind(&mut self, _address: [u8; 4], _port: u16) -> Result<ConnId, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn datagram_send_to(
        &mut self,
        _id: ConnId,
        _remote: [u8; 4],
        _port: u16,
        _bytes: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::Opnotsupp)
    }
    fn datagram_recv_from(
        &mut self,
        _id: ConnId,
        _buf: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        Err(Errno::Opnotsupp)
    }
}

/// Opaque handle: low byte is the slot, upper bits a nonzero generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(u64);
impl Handle {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Fresh,
    Connecting {
        id: ConnId,
        remote: [u8; 4],
        port: u16,
    },
    Listening(ConnId),
    Connected(ConnId),
    Datagram(ConnId),
}

#[derive(Clone, Copy)]
struct Entry {
    owner: u32,
    kind: u32,
    phase: Phase,
    bound: Option<u16>,
    bound_address: [u8; 4],
    options: TcpOptions,
}

pub struct InetSockets<B: InetBackend> {
    backend: B,
    limit: usize,
    entries: [Option<Entry>; MAX_INET_ENDPOINTS],
    generations: [u64; MAX_INET_ENDPOINTS],
    next_port: u16,
}

impl<B: InetBackend> InetSockets<B> {
    pub fn new(backend: B, endpoints: usize) -> Self {
        Self {
            backend,
            limit: endpoints.min(MAX_INET_ENDPOINTS),
            entries: [None; MAX_INET_ENDPOINTS],
            generations: [1; MAX_INET_ENDPOINTS],
            next_port: 49152,
        }
    }

    pub fn domain_supported(domain: u32) -> Result<(), Errno> {
        if domain == AF_INET {
            Ok(())
        } else {
            Err(Errno::Afnotsupport)
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn open_count(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub fn socket_kind(&self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        Ok(self.entries[self.validate(owner, handle)?]
            .ok_or(Errno::Badf)?
            .kind)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn socket(&mut self, owner: u32, kind: u32) -> Result<Handle, Errno> {
        match kind {
            SOCK_STREAM | SOCK_DGRAM => {}
            SOCK_RAW => return Err(Errno::Protonosupport),
            _ => return Err(Errno::Inval),
        }
        self.allocate(owner, Phase::Fresh, kind)
    }

    pub fn bind(&mut self, owner: u32, handle: Handle, port: u16) -> Result<(), Errno> {
        // Preserve the older explicitly selected port API.
        if port == 0 {
            return Err(Errno::Inval);
        }
        self.bind_addr(owner, handle, [0; 4], port)
    }

    /// Reserve the exact local address and a real ephemeral port when zero.
    pub fn bind_addr(
        &mut self,
        owner: u32,
        handle: Handle,
        address: [u8; 4],
        mut port: u16,
    ) -> Result<(), Errno> {
        let dgram = {
            let entry = self.entry_mut(owner, handle)?;
            if entry.phase != Phase::Fresh || entry.bound.is_some() {
                return Err(Errno::Inval);
            }
            entry.kind == SOCK_DGRAM
        };
        if !self.backend.local_address(address) {
            return Err(Errno::Addrnotavail);
        }
        if port == 0 {
            port = self.ephemeral()?;
        }
        if self.entries.iter().flatten().any(|e| e.bound == Some(port))
            || self.backend.port_in_use(port)
        {
            return Err(Errno::Addrinuse);
        }
        if dgram {
            let id = self.backend.datagram_bind(address, port)?;
            let entry = self.entry_mut(owner, handle)?;
            entry.bound = Some(port);
            entry.bound_address = address;
            entry.phase = Phase::Datagram(id);
            return Ok(());
        }
        let entry = self.entry_mut(owner, handle)?;
        entry.bound = Some(port);
        entry.bound_address = address;
        Ok(())
    }

    pub fn listen(&mut self, owner: u32, handle: Handle) -> Result<(), Errno> {
        self.listen_with_backlog(owner, handle, 1)
    }

    pub fn listen_with_backlog(
        &mut self,
        owner: u32,
        handle: Handle,
        backlog: usize,
    ) -> Result<(), Errno> {
        let entry = *self.entry_mut(owner, handle)?;
        if entry.kind == SOCK_DGRAM {
            return Err(Errno::Opnotsupp);
        }
        let (Phase::Fresh, Some(port)) = (entry.phase, entry.bound) else {
            return Err(Errno::Inval);
        };
        let id = self.backend.listen_at(entry.bound_address, port, backlog)?;
        if self.backend.supports_tcp_options()
            && let Err(error) = self.backend.set_tcp_options(id, entry.options)
        {
            self.backend.close(id);
            return Err(error);
        }
        self.entry_mut(owner, handle)?.phase = Phase::Listening(id);
        Ok(())
    }

    pub fn connect(
        &mut self,
        owner: u32,
        handle: Handle,
        remote: [u8; 4],
        port: u16,
    ) -> Result<(), Errno> {
        let entry = *self.entry_mut(owner, handle)?;
        if entry.kind == SOCK_DGRAM {
            return Err(Errno::Opnotsupp);
        }
        let id = match entry.phase {
            Phase::Fresh => {
                let entries = &self.entries;
                let reserved = |p| entries.iter().flatten().any(|e| e.bound == Some(p));
                let id = self.backend.connect_at(
                    remote,
                    port,
                    entry.bound.map(|p| (entry.bound_address, p)),
                    &reserved,
                )?;
                if self.backend.supports_tcp_options()
                    && let Err(error) = self.backend.set_tcp_options(id, entry.options)
                {
                    self.backend.close(id);
                    return Err(error);
                }
                self.entry_mut(owner, handle)?.phase = Phase::Connecting { id, remote, port };
                id
            }
            Phase::Connecting {
                id,
                remote: ip,
                port: p,
            } if ip == remote && p == port => id,
            Phase::Connected(_) => return Err(Errno::Isconn),
            Phase::Listening(_) | Phase::Connecting { .. } | Phase::Datagram(_) => {
                return Err(Errno::Inval);
            }
        };
        match self.backend.connect_status(id) {
            Ok(()) => {
                self.entry_mut(owner, handle)?.phase = Phase::Connected(id);
                Ok(())
            }
            Err(Errno::Again) => Err(Errno::Again),
            Err(error) => {
                self.backend.close(id);
                self.entry_mut(owner, handle)?.phase = Phase::Fresh;
                Err(error)
            }
        }
    }

    pub fn connect_pending(&self, owner: u32, handle: Handle) -> Result<bool, Errno> {
        Ok(matches!(
            self.entries[self.validate(owner, handle)?]
                .ok_or(Errno::Badf)?
                .phase,
            Phase::Connecting { .. }
        ))
    }

    /// `Again` when no connection is ready; `Mfile` (without consuming the
    /// backend connection) when the endpoint table is full.
    pub fn accept(&mut self, owner: u32, handle: Handle) -> Result<Handle, Errno> {
        self.accept_for(owner, handle, owner)
    }

    /// The listener OFD retains its backend owner after fork. The accepted OFD
    /// belongs to the actual caller, never to a fixed fixture owner.
    pub fn accept_for(
        &mut self,
        backend_owner: u32,
        handle: Handle,
        caller_owner: u32,
    ) -> Result<Handle, Errno> {
        let listener_entry = *self.entry_mut(backend_owner, handle)?;
        let Phase::Listening(listener) = listener_entry.phase else {
            return Err(Errno::Inval);
        };
        if self.free_slot().is_none() {
            return Err(Errno::Mfile);
        }
        let id = self.backend.accept(listener)?.ok_or(Errno::Again)?;
        let accepted = self.allocate(caller_owner, Phase::Connected(id), SOCK_STREAM)?;
        self.entry_mut(caller_owner, accepted)?.options = listener_entry.options;
        Ok(accepted)
    }

    pub fn send(&mut self, owner: u32, handle: Handle, bytes: &[u8]) -> Result<usize, Errno> {
        let id = self.connected(owner, handle)?;
        self.backend.send(id, bytes)
    }

    pub fn recv(&mut self, owner: u32, handle: Handle, buf: &mut [u8]) -> Result<usize, Errno> {
        let id = self.connected(owner, handle)?;
        self.backend.recv(id, buf)
    }

    pub fn peek(&mut self, owner: u32, handle: Handle, buf: &mut [u8]) -> Result<usize, Errno> {
        let id = self.connected(owner, handle)?;
        self.backend.peek(id, buf)
    }

    /// SOCK_DGRAM sendto: the endpoint is explicit, so no connect phase or
    /// remembered peer state is involved.
    pub fn send_to(
        &mut self,
        owner: u32,
        handle: Handle,
        remote: [u8; 4],
        port: u16,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        let entry = *self.entry_mut(owner, handle)?;
        if entry.kind == SOCK_DGRAM && entry.phase == Phase::Fresh {
            // A normal DNS client calls sendto without an explicit bind. Give
            // it a real ephemeral local port through the same strict bind path.
            self.bind_addr(owner, handle, [0; 4], 0)?;
        }
        match self.entry_mut(owner, handle)?.phase {
            Phase::Datagram(id) => self.backend.datagram_send_to(id, remote, port, bytes),
            Phase::Connected(_) => Err(Errno::Isconn),
            _ => Err(Errno::Notconn),
        }
    }

    /// SOCK_DGRAM recvfrom: dequeue one datagram with its source endpoint.
    pub fn recv_from(
        &mut self,
        owner: u32,
        handle: Handle,
        buf: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        match self.entry_mut(owner, handle)?.phase {
            Phase::Datagram(id) => self.backend.datagram_recv_from(id, buf),
            _ => Err(Errno::Notconn),
        }
    }

    pub fn shutdown_write(&mut self, owner: u32, handle: Handle) -> Result<(), Errno> {
        let id = self.connected(owner, handle)?;
        self.backend.shutdown_write(id)
    }

    pub fn shutdown(&mut self, owner: u32, handle: Handle, how: u64) -> Result<(), Errno> {
        if how > 2 {
            return Err(Errno::Inval);
        }
        let id = self.connected(owner, handle)?;
        if how != 1 {
            self.backend.shutdown_read(id)?;
        }
        if how != 0 {
            self.backend.shutdown_write(id)?;
        }
        Ok(())
    }

    pub fn name(&self, owner: u32, handle: Handle, peer: bool) -> Result<Endpoint, Errno> {
        let entry = self.entries[self.validate(owner, handle)?].ok_or(Errno::Badf)?;
        match entry.phase {
            Phase::Fresh | Phase::Listening(_) | Phase::Datagram(_) if !peer => {
                Ok((entry.bound_address, entry.bound.unwrap_or(0)))
            }
            Phase::Connected(id) | Phase::Connecting { id, .. } => self.backend.name(id, peer),
            _ => Err(Errno::Notconn),
        }
    }

    pub fn poll_nonconsuming(&self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        let entry = self.entries[self.validate(owner, handle)?].ok_or(Errno::Badf)?;
        match entry.phase {
            Phase::Fresh => Ok(0),
            Phase::Listening(id)
            | Phase::Connected(id)
            | Phase::Connecting { id, .. }
            | Phase::Datagram(id) => self.backend.poll_nonconsuming(id),
        }
    }

    pub fn so_error(&mut self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        match self.entry_mut(owner, handle)?.phase {
            Phase::Fresh => Ok(0),
            Phase::Listening(id)
            | Phase::Connected(id)
            | Phase::Connecting { id, .. }
            | Phase::Datagram(id) => self.backend.so_error(id),
        }
    }

    pub fn wake_mask(&self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        let entry = self.entries[self.validate(owner, handle)?].ok_or(Errno::Badf)?;
        match entry.phase {
            Phase::Fresh => Ok(0),
            Phase::Listening(id)
            | Phase::Connected(id)
            | Phase::Connecting { id, .. }
            | Phase::Datagram(id) => self.backend.wake_mask(id),
        }
    }

    pub fn tcp_options(&self, owner: u32, handle: Handle) -> Result<TcpOptions, Errno> {
        if !self.backend.supports_tcp_options() {
            return Err(Errno::Opnotsupp);
        }
        Ok(self.entries[self.validate(owner, handle)?]
            .ok_or(Errno::Badf)?
            .options)
    }

    pub fn set_tcp_options(
        &mut self,
        owner: u32,
        handle: Handle,
        options: TcpOptions,
    ) -> Result<(), Errno> {
        let entry = *self.entry_mut(owner, handle)?;
        if !self.backend.supports_tcp_options() {
            return Err(Errno::Opnotsupp);
        }
        match entry.phase {
            Phase::Fresh => {}
            Phase::Listening(id) | Phase::Connected(id) | Phase::Connecting { id, .. } => {
                self.backend.set_tcp_options(id, options)?
            }
            Phase::Datagram(_) => return Err(Errno::Opnotsupp),
        }
        self.entry_mut(owner, handle)?.options = options;
        Ok(())
    }

    fn ephemeral(&mut self) -> Result<u16, Errno> {
        for _ in 49152..=u16::MAX {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(49152);
            if !self.entries.iter().flatten().any(|e| e.bound == Some(port))
                && !self.backend.port_in_use(port)
            {
                return Ok(port);
            }
        }
        Err(Errno::Addrinuse)
    }

    /// Release the endpoint and its backend connection exactly once.
    pub fn close(&mut self, owner: u32, handle: Handle) -> Result<(), Errno> {
        let slot = self.validate(owner, handle)?;
        self.release(slot);
        Ok(())
    }

    /// Process-exit path: close every endpoint the owner holds.
    pub fn reclaim_owner(&mut self, owner: u32) {
        for slot in 0..MAX_INET_ENDPOINTS {
            if matches!(self.entries[slot], Some(e) if e.owner == owner) {
                self.release(slot);
            }
        }
    }

    fn release(&mut self, slot: usize) {
        if let Some(entry) = self.entries[slot].take()
            && let Phase::Listening(id)
            | Phase::Connected(id)
            | Phase::Connecting { id, .. }
            | Phase::Datagram(id) = entry.phase
        {
            self.backend.close(id);
        }
        // A retired generation is never reissued for this slot.
        self.generations[slot] = self.generations[slot].saturating_add(1);
    }

    fn free_slot(&self) -> Option<usize> {
        (0..self.limit)
            .find(|&slot| self.entries[slot].is_none() && self.generations[slot] <= GEN_MAX)
    }

    fn allocate(&mut self, owner: u32, phase: Phase, kind: u32) -> Result<Handle, Errno> {
        let slot = self.free_slot().ok_or(Errno::Mfile)?;
        self.entries[slot] = Some(Entry {
            owner,
            kind,
            phase,
            bound: None,
            bound_address: [0; 4],
            options: TcpOptions::default(),
        });
        Ok(Handle((self.generations[slot] << 8) | slot as u64))
    }

    fn validate(&self, owner: u32, handle: Handle) -> Result<usize, Errno> {
        let slot = (handle.0 & 0xff) as usize;
        match self.entries.get(slot) {
            Some(Some(entry))
                if entry.owner == owner && self.generations[slot] == handle.0 >> 8 =>
            {
                Ok(slot)
            }
            _ => Err(Errno::Badf),
        }
    }

    fn entry_mut(&mut self, owner: u32, handle: Handle) -> Result<&mut Entry, Errno> {
        let slot = self.validate(owner, handle)?;
        self.entries[slot].as_mut().ok_or(Errno::Badf)
    }

    fn connected(&mut self, owner: u32, handle: Handle) -> Result<ConnId, Errno> {
        match self.entry_mut(owner, handle)?.phase {
            Phase::Connected(id) => Ok(id),
            Phase::Connecting { id, .. } => {
                self.backend.connect_status(id)?;
                self.entry_mut(owner, handle)?.phase = Phase::Connected(id);
                Ok(id)
            }
            _ => Err(Errno::Notconn),
        }
    }
}

/// The broker publishes nonnegative 32-bit descriptors. Retire this slot
/// after its last representable generation so other free slots remain usable.
const GEN_MAX: u64 = i32::MAX as u64 >> 8;

#[cfg(test)]
mod tests;
