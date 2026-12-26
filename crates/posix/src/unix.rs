//! Bounded pathname/abstract AF_UNIX/SOCK_STREAM mechanism, with kernel-supplied storage.
//!
//! The kernel serializes calls, authenticates owners, authorizes pathname access
//! and obtains AI admission before allocating endpoints, bindings or connections.
//! This module only enforces capacities and byte-stream semantics. Paths are
//! already resolved canonical absolute byte strings; this namespace is not a VFS.
//! No descriptor passing, dup or blocking waits are
//! implemented. Check/register/wake for poll must be serialized by the kernel.
mod pages;
use crate::{
    Errno,
    credentials::{Credentials, PeerCredentials},
    epoll::{HUP, IN, OUT, RDHUP},
};
use pages::{DefaultStorage, Storage};
pub use pages::{Page, Provider};
#[cfg(feature = "browser-wayland-session")]
mod introduction;
#[cfg(feature = "browser-wayland-session")]
pub use introduction::Introduction;

#[cfg(not(feature = "large-memory"))]
// X.Org, its clients, and independent Mojo socketpairs share this pool.
pub const ENDPOINTS: usize = if cfg!(feature = "browser-wayland-session") {
    // One stream per in-flight rights message and a retained root pair.
    2 * (crate::ancillary::MESSAGES + 1)
} else if cfg!(feature = "browser-x11-session") {
    32
} else {
    16
};
#[cfg(all(feature = "large-memory", not(feature = "cosmic-applets-v1")))]
pub const ENDPOINTS: usize = 64;
#[cfg(feature = "cosmic-applets-v1")]
// v3 object profile: the NetworkManager shim needs headroom beyond the 128/64
// v1/v2 pool (the nmrs connections are among these AF_UNIX connections).
pub const ENDPOINTS: usize = if cfg!(feature = "fusion-chromium-internet") {
    // Leave room for 32 additional local Mojo pairs alongside the desktop.
    224
} else {
    160
};
#[cfg(not(feature = "large-memory"))]
pub const CONNECTIONS: usize = ENDPOINTS / 2;
#[cfg(all(feature = "large-memory", not(feature = "cosmic-applets-v1")))]
pub const CONNECTIONS: usize = 32;
#[cfg(feature = "cosmic-applets-v1")]
pub const CONNECTIONS: usize = ENDPOINTS / 2;
const _: () = assert!(ENDPOINTS <= 256);
pub const BUFFER_BYTES: usize = 4096;
pub const PATH_BYTES: usize = 108;
pub const BACKLOG_MAX: usize = 8;
/// Linux listen(2) consumes an int, then caps its unsigned representation.
/// Rust's UnixListener uses -1 to request the platform maximum. The native
/// mechanism stays bounded; this adapter never grows its pending queue.
pub fn linux_listen_backlog(raw: u64) -> usize {
    (raw as u32 as usize).clamp(1, BACKLOG_MAX)
}
// Pathname socket inodes occupy the high-half namespace rather than the small
// RAMFS and boot-asset inode identities. Retire endpoint slots before their raw
// identity could consume the tag bit, preserving uniqueness without masking.
const PATHNAME_INODE_TAG: u64 = 1 << 63;
const GENERATION_MAX: u64 = (PATHNAME_INODE_TAG - 1) >> 8;

/// Opaque endpoint identity, not a Unix file descriptor. The low byte is a slot;
/// upper bits are a nonzero generation. Raw values are always revalidated with
/// the authenticated owner. A slot retires rather than wrapping its generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(u64);
impl Handle {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    fn slot(self) -> usize {
        (self.0 & 255) as usize
    }
    fn generation(self) -> u64 {
        self.0 >> 8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub endpoints: usize,
    pub connections: usize,
    pub free_endpoints: usize,
    pub free_connections: usize,
    pub free_bindings: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ready {
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    /// Peer closed its write half (including close), independent of POLLHUP.
    pub read_hangup: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Pathname {
    bytes: [u8; PATH_BYTES],
    len: usize,
}
impl Pathname {
    fn parse(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.is_empty() {
            return Err(Errno::Noent);
        }
        if bytes.len() > PATH_BYTES || (bytes[0] != 0 && bytes.len() == PATH_BYTES) {
            return Err(Errno::Nametoolong);
        }
        if bytes[0] != 0 && (bytes[0] != b'/' || bytes.contains(&0)) {
            return Err(Errno::Inval);
        }
        for component in bytes[1..]
            .split(|byte| *byte == b'/')
            .filter(|_| bytes[0] != 0)
        {
            if component.is_empty() || component == b"." || component == b".." {
                return Err(Errno::Inval);
            }
        }
        let mut path = Self {
            bytes: [0; PATH_BYTES],
            len: bytes.len(),
        };
        path.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(path)
    }
}

#[derive(Clone, Copy)]
struct Binding {
    path: Pathname,
    target: Option<Handle>,
    inode: u64,
    mode: u16,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy)]
struct Pending {
    handles: [Option<Handle>; BACKLOG_MAX],
    len: usize,
    limit: usize,
}
impl Pending {
    const fn new(limit: usize) -> Self {
        Self {
            handles: [None; BACKLOG_MAX],
            len: 0,
            limit,
        }
    }
    fn push(&mut self, handle: Handle) -> Result<(), Errno> {
        if self.len >= self.limit {
            return Err(Errno::Again);
        }
        self.handles[self.len] = Some(handle);
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Result<Handle, Errno> {
        let handle = self.handles[0].ok_or(Errno::Again)?;
        self.handles.copy_within(1..self.len, 0);
        self.len -= 1;
        self.handles[self.len] = None;
        Ok(handle)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Unconnected,
    Listening(Pending),
    Connected {
        connection: usize,
        side: usize,
    },
    /// Reserved by connect, owned by the listener, invisible until accept.
    PendingAccept {
        connection: usize,
        side: usize,
    },
}
#[derive(Clone, Copy)]
struct Endpoint {
    owner: u32,
    actor: u32,
    credentials: PeerCredentials,
    bound: bool,
    name: Option<Pathname>,
    kind: Kind,
}
struct Slot {
    generation: u64,
    endpoint: Option<Page<Endpoint>>,
    wakes: u32,
    // The opt-in browser may keep its original reference until exec returns.
    // No second slot or new endpoint generation is created for that handoff.
    #[cfg(feature = "browser-wayland-session")]
    exec_holders: [u32; 2],
    #[cfg(feature = "browser-wayland-session")]
    exec_forwarder: u32,
    // A reverse-direction shared-memory broker endpoint must never be
    // reclassified as the launcher's Mojo channel, even after a close.
    #[cfg(feature = "browser-wayland-session")]
    broker: bool,
}
impl Slot {
    const fn new() -> Self {
        Self {
            generation: 0,
            endpoint: None,
            wakes: 0,
            #[cfg(feature = "browser-wayland-session")]
            exec_holders: [0; 2],
            #[cfg(feature = "browser-wayland-session")]
            exec_forwarder: 0,
            #[cfg(feature = "browser-wayland-session")]
            broker: false,
        }
    }
}

#[derive(Clone, Copy)]
struct Marker {
    ticket: crate::ancillary::Ticket,
    start: u64,
    end: u64,
}
#[derive(Clone, Copy)]
pub(crate) struct RightsQueue {
    pub owner: u32,
    pub handle: Handle,
    pub ticket: crate::ancillary::Ticket,
}
struct Stream {
    bytes: Page<[u8; BUFFER_BYTES]>,
    head: usize,
    len: usize,
    sequence: u64,
    markers: [Option<Marker>; crate::ancillary::MESSAGES],
    marker_count: usize,
}
impl Stream {
    fn new(bytes: Page<[u8; BUFFER_BYTES]>) -> Self {
        Self {
            bytes,
            head: 0,
            len: 0,
            sequence: 0,
            markers: [None; crate::ancillary::MESSAGES],
            marker_count: 0,
        }
    }
    fn read(
        &mut self,
        out: &mut [u8],
        peer_open: bool,
    ) -> Result<(usize, Option<crate::ancillary::Ticket>), Errno> {
        let mut count = out.len().min(self.len);
        if count == 0 && !out.is_empty() && peer_open {
            return Err(Errno::Again);
        }
        let mut ticket = None;
        if count != 0
            && let Some(marker) = self.markers[0]
            && self.sequence + count as u64 > marker.start
        {
            count = count.min((marker.end - self.sequence) as usize);
            ticket = Some(marker.ticket);
        }
        crate::byte_ring::read_and_clear(&mut self.bytes, self.head, &mut out[..count]);
        self.head = (self.head + count) % BUFFER_BYTES;
        self.len -= count;
        self.sequence += count as u64;
        if ticket.is_some() {
            self.markers.copy_within(1..self.marker_count, 0);
            self.marker_count -= 1;
            self.markers[self.marker_count] = None;
        }
        if self.len == 0 {
            self.sequence = 0;
        }
        Ok((count, ticket))
    }
    fn write(
        &mut self,
        bytes: &[u8],
        ticket: Option<crate::ancillary::Ticket>,
    ) -> Result<usize, Errno> {
        if ticket.is_some() && bytes.is_empty() {
            return Err(Errno::Inval);
        }
        if ticket.is_some() && self.marker_count == self.markers.len() {
            return Err(Errno::Nobufs);
        }
        let count = bytes.len().min(BUFFER_BYTES - self.len);
        if count == 0 && !bytes.is_empty() {
            return Err(Errno::Again);
        }
        let start = self
            .sequence
            .checked_add(self.len as u64)
            .ok_or(Errno::Overflow)?;
        let end = start.checked_add(count as u64).ok_or(Errno::Overflow)?;
        let offset = (self.head + self.len) % BUFFER_BYTES;
        crate::byte_ring::write(&mut self.bytes, offset, &bytes[..count]);
        self.len += count;
        if let Some(ticket) = ticket {
            self.markers[self.marker_count] = Some(Marker { ticket, start, end });
            self.marker_count += 1;
        }
        Ok(count)
    }
    fn discard(&mut self, sink: &mut impl FnMut(crate::ancillary::Ticket)) {
        for marker in self.markers[..self.marker_count].iter().flatten() {
            sink(marker.ticket);
        }
        self.bytes.fill(0);
        self.markers.fill(None);
        self.marker_count = 0;
        self.head = 0;
        self.len = 0;
        self.sequence = 0;
    }
}
struct Connection {
    names: [Option<Pathname>; 2],
    credentials: [PeerCredentials; 2],
    open: [bool; 2],
    read_shutdown: [bool; 2],
    write_shutdown: [bool; 2],
    incoming: [Stream; 2],
    #[cfg(feature = "browser-wayland-session")]
    introduction: Option<introduction::Pair>,
    #[cfg(feature = "browser-wayland-session")]
    previously_used: bool,
}
impl Connection {
    fn allocate(
        storage: &Storage,
        payer: u32,
        names: [Option<Pathname>; 2],
        credentials: [PeerCredentials; 2],
    ) -> Result<Page<Self>, Errno> {
        let stream = || (storage.ring)(payer, [0; BUFFER_BYTES]).map(Stream::new);
        (storage.connection)(
            payer,
            Self {
                names,
                credentials,
                open: [true; 2],
                read_shutdown: [false; 2],
                write_shutdown: [false; 2],
                incoming: [stream()?, stream()?],
                #[cfg(feature = "browser-wayland-session")]
                introduction: None,
                #[cfg(feature = "browser-wayland-session")]
                previously_used: false,
            },
        )
    }
}

pub struct UnixSockets {
    storage: Storage,
    #[cfg(feature = "fusion-chromium-internet")]
    quota: usize,
    endpoints: [Slot; ENDPOINTS],
    connections: [Option<Page<Connection>>; CONNECTIONS],
    bindings: [Option<Binding>; ENDPOINTS],
    endpoint_limit: usize,
    connection_limit: usize,
}
impl Default for UnixSockets {
    fn default() -> Self {
        Self::new()
    }
}
impl UnixSockets {
    pub const fn new() -> Self {
        Self::with_provider::<DefaultStorage>()
    }
    pub const fn with_provider<P: Provider>() -> Self {
        Self {
            storage: Storage::new::<P>(),
            #[cfg(feature = "fusion-chromium-internet")]
            quota: (ENDPOINTS + 3 * CONNECTIONS) * 3 / 4,
            endpoints: [const { Slot::new() }; ENDPOINTS],
            connections: [const { None }; CONNECTIONS],
            bindings: [None; ENDPOINTS],
            endpoint_limit: ENDPOINTS,
            connection_limit: CONNECTIONS,
        }
    }
    pub fn set_boot_limits(&mut self, endpoints: usize, connections: usize) -> Result<(), Errno> {
        if !(2..=ENDPOINTS).contains(&endpoints)
            || !(1..=CONNECTIONS).contains(&connections)
            || connections > endpoints / 2
        {
            return Err(Errno::Inval);
        }
        if self.endpoints.iter().any(|s| s.generation != 0) {
            return Err(Errno::Busy);
        }
        self.endpoint_limit = endpoints;
        self.connection_limit = connections;
        Ok(())
    }
    pub fn capacity(&self) -> Capacity {
        Capacity {
            endpoints: self.endpoint_limit,
            connections: self.connection_limit,
            free_endpoints: self.endpoints[..self.endpoint_limit]
                .iter()
                .filter(|s| s.endpoint.is_none() && s.generation < GENERATION_MAX)
                .count(),
            free_connections: self.connections[..self.connection_limit]
                .iter()
                .filter(|c| c.is_none())
                .count(),
            free_bindings: self.bindings[..self.endpoint_limit]
                .iter()
                .filter(|b| b.is_none())
                .count(),
        }
    }
    fn free_endpoint(&self, excluded: Option<usize>) -> Result<usize, Errno> {
        self.endpoints[..self.endpoint_limit]
            .iter()
            .enumerate()
            .find_map(|(index, slot)| {
                (Some(index) != excluded
                    && slot.endpoint.is_none()
                    && slot.generation < GENERATION_MAX)
                    .then_some(index)
            })
            .ok_or(Errno::Nospc)
    }
    fn free_connection(&self) -> Result<usize, Errno> {
        self.connections[..self.connection_limit]
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Nospc)
    }
    fn fresh_handle(&self, slot: usize) -> Result<Handle, Errno> {
        let generation = self.endpoints[slot]
            .generation
            .checked_add(1)
            .filter(|generation| *generation <= GENERATION_MAX)
            .ok_or(Errno::Overflow)?;
        Ok(Handle((generation << 8) | slot as u64))
    }
    fn install(&mut self, handle: Handle, endpoint: Page<Endpoint>) {
        let slot = &mut self.endpoints[handle.slot()];
        #[cfg(feature = "browser-wayland-session")]
        {
            slot.exec_holders = [0; 2];
            slot.exec_forwarder = 0;
            slot.broker = false;
        }
        slot.generation = handle.generation();
        slot.endpoint = Some(endpoint);
        slot.wakes = 0;
    }
    fn live(&self, handle: Handle) -> Result<Endpoint, Errno> {
        let slot = self.endpoints.get(handle.slot()).ok_or(Errno::Badf)?;
        if handle.generation() == 0 || slot.generation != handle.generation() {
            return Err(Errno::Badf);
        }
        slot.endpoint.as_deref().copied().ok_or(Errno::Badf)
    }
    fn owned(&self, owner: u32, handle: Handle) -> Result<Endpoint, Errno> {
        let endpoint = self.live(handle)?;
        let authorized = endpoint.owner == owner;
        #[cfg(feature = "browser-wayland-session")]
        let authorized = authorized || self.endpoints[handle.slot()].exec_holders.contains(&owner);
        if owner == 0 || !authorized || matches!(endpoint.kind, Kind::PendingAccept { .. }) {
            return Err(Errno::Badf);
        }
        Ok(endpoint)
    }
    fn stream(&self, owner: u32, handle: Handle) -> Result<(usize, usize), Errno> {
        match self.owned(owner, handle)?.kind {
            Kind::Connected { connection, side } => Ok((connection, side)),
            _ => Err(Errno::Notconn),
        }
    }
    fn io_stream(&self, owner: u32, handle: Handle) -> Result<(usize, usize), Errno> {
        let (index, side) = self.stream(owner, handle)?;
        #[cfg(feature = "browser-wayland-session")]
        self.connections[index]
            .as_ref()
            .ok_or(Errno::Badf)?
            .check_io(owner, side)?;
        Ok((index, side))
    }
    /// The supervisor observes all weak watches before clearing this bounded,
    /// generation-owned notification mask. Poll alone never generates a wake.
    pub fn wake_mask(&self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        self.owned(owner, handle)?;
        Ok(self.endpoints[handle.slot()].wakes)
    }
    pub fn clear_wakes(&mut self) {
        for slot in &mut self.endpoints {
            slot.wakes = 0;
        }
    }
    fn wake_connection(&mut self, connection: usize, side: usize, mask: u32) {
        for slot in &mut self.endpoints {
            if slot.endpoint.as_deref().is_some_and(|endpoint| {
                matches!(
                    endpoint.kind,
                    Kind::Connected { connection: c, side: s }
                        | Kind::PendingAccept { connection: c, side: s }
                        if c == connection && s == side
                )
            }) {
                slot.wakes |= mask;
            }
        }
    }

    /// Allocate one unbound endpoint after the kernel's admission decision.
    pub fn socket(&mut self, owner: u32) -> Result<Handle, Errno> {
        self.socket_with_credentials(owner, Credentials::root().peer(owner))
    }
    pub fn socket_with_credentials(
        &mut self,
        owner: u32,
        credentials: PeerCredentials,
    ) -> Result<Handle, Errno> {
        if owner == 0 || credentials.pid == 0 {
            return Err(Errno::Inval);
        }
        let slot = self.free_endpoint(None)?;
        let handle = self.fresh_handle(slot)?;
        #[cfg(feature = "fusion-chromium-internet")]
        self.charge(owner, 1, 0)?;
        let endpoint = (self.storage.endpoint)(
            owner,
            Endpoint {
                owner,
                actor: credentials.pid,
                credentials,
                bound: false,
                name: None,
                kind: Kind::Unconnected,
            },
        )?;
        self.install(handle, endpoint);
        Ok(handle)
    }

    /// Allocate two same-owner endpoints and a connection, or change nothing.
    pub fn socketpair(&mut self, owner: u32) -> Result<[Handle; 2], Errno> {
        self.socketpair_with_credentials(owner, Credentials::root().peer(owner))
    }
    pub fn socketpair_with_credentials(
        &mut self,
        owner: u32,
        credentials: PeerCredentials,
    ) -> Result<[Handle; 2], Errno> {
        if owner == 0 || credentials.pid == 0 {
            return Err(Errno::Inval);
        }
        let a = self.free_endpoint(None)?;
        let b = self.free_endpoint(Some(a))?;
        let connection = self.free_connection()?;
        let handles = [self.fresh_handle(a)?, self.fresh_handle(b)?];
        #[cfg(feature = "fusion-chromium-internet")]
        self.charge(owner, 2, 1)?;
        // Commit only after both endpoints, both rings and metadata exist.
        let end = |side| {
            (self.storage.endpoint)(
                owner,
                Endpoint {
                    owner,
                    actor: credentials.pid,
                    credentials,
                    bound: false,
                    name: None,
                    kind: Kind::Connected { connection, side },
                },
            )
        };
        let left = end(0)?;
        let right = end(1)?;
        let channel = Connection::allocate(&self.storage, owner, [None; 2], [credentials; 2])?;
        self.connections[connection] = Some(channel);
        self.install(handles[0], left);
        self.install(handles[1], right);
        Ok(handles)
    }

    pub fn bind(&mut self, owner: u32, handle: Handle, path: &[u8]) -> Result<(), Errno> {
        self.bind_with_umask(owner, handle, path, 0)
    }
    /// Capture creation permissions with the binding. Abstract addresses have
    /// no filesystem permissions; their mode is never exposed or consulted.
    pub fn bind_with_umask(
        &mut self,
        owner: u32,
        handle: Handle,
        path: &[u8],
        umask: u16,
    ) -> Result<(), Errno> {
        self.bind_owned(owner, handle, path, umask, 0, 0)
    }
    pub fn bind_owned(
        &mut self,
        owner: u32,
        handle: Handle,
        path: &[u8],
        umask: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(), Errno> {
        if uid == u32::MAX || gid == u32::MAX {
            return Err(Errno::Inval);
        }
        let mut endpoint = self.owned(owner, handle)?;
        if endpoint.bound || !matches!(endpoint.kind, Kind::Unconnected) {
            return Err(Errno::Inval);
        }
        let path = Pathname::parse(path)?;
        if self
            .bindings
            .iter()
            .flatten()
            .any(|binding| binding.path == path)
        {
            return Err(Errno::Addrinuse);
        }
        let slot = self.bindings[..self.endpoint_limit]
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Nospc)?;
        self.bindings[slot] = Some(Binding {
            path,
            target: Some(handle),
            inode: PATHNAME_INODE_TAG | handle.raw(),
            mode: 0o777 & !umask,
            uid,
            gid,
        });
        endpoint.bound = true;
        endpoint.name = Some(path);
        *self.endpoints[handle.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = endpoint;
        Ok(())
    }

    /// The kernel authorizes real directory traversal before this lookup.
    /// A closed listener leaves its inode and mode until explicit unlink.
    pub fn pathname_stat(&self, path: &[u8]) -> Result<crate::FileInfo, Errno> {
        if path == b"/" {
            return Err(Errno::Noent);
        }
        let path = Pathname::parse(path)?;
        if path.bytes[0] == 0 {
            return Err(Errno::Noent);
        }
        let binding = self
            .bindings
            .iter()
            .flatten()
            .find(|binding| binding.path == path)
            .ok_or(Errno::Noent)?;
        Ok(crate::FileInfo {
            inode: binding.inode,
            size: 0,
            mode: 0o140000 | u32::from(binding.mode),
            links: 1,

            uid: binding.uid,
            gid: binding.gid,
        })
    }

    /// The kernel authenticates stored ownership and path traversal before
    /// this raw metadata mechanism is called.
    pub fn pathname_chmod(&mut self, path: &[u8], mode: u16) -> Result<(), Errno> {
        if path == b"/" {
            return Err(Errno::Noent);
        }
        let path = Pathname::parse(path)?;
        if path.bytes[0] == 0 {
            return Err(Errno::Noent);
        }
        let binding = self
            .bindings
            .iter_mut()
            .flatten()
            .find(|binding| binding.path == path)
            .ok_or(Errno::Noent)?;
        binding.mode = mode & 0o7777;
        Ok(())
    }

    /// Backlog is explicit and bounded; shrinking below queued connections fails
    /// without dropping clients. A pathname bind is required in this first API.
    pub fn listen(&mut self, owner: u32, handle: Handle, backlog: usize) -> Result<(), Errno> {
        self.listen_for(owner, handle, backlog, owner)
    }
    /// Capability owner authenticates the OFD; actor is the actual calling PID.
    pub fn listen_for(
        &mut self,
        owner: u32,
        handle: Handle,
        backlog: usize,
        actor: u32,
    ) -> Result<(), Errno> {
        self.listen_with_credentials(owner, handle, backlog, Credentials::root().peer(actor))
    }
    pub fn listen_with_credentials(
        &mut self,
        owner: u32,
        handle: Handle,
        backlog: usize,
        credentials: PeerCredentials,
    ) -> Result<(), Errno> {
        let actor = credentials.pid;
        if actor == 0 {
            return Err(Errno::Inval);
        }
        let mut endpoint = self.owned(owner, handle)?;
        if !endpoint.bound || !(1..=BACKLOG_MAX).contains(&backlog) {
            return Err(Errno::Inval);
        }
        endpoint.kind = match endpoint.kind {
            Kind::Unconnected => Kind::Listening(Pending::new(backlog)),
            Kind::Listening(mut pending) => {
                if pending.len > backlog {
                    return Err(Errno::Busy);
                }
                pending.limit = backlog;
                Kind::Listening(pending)
            }
            _ => return Err(Errno::Inval),
        };
        endpoint.actor = actor;
        endpoint.credentials = credentials;
        *self.endpoints[handle.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = endpoint;
        Ok(())
    }

    /// Complete nonblocking connect by reserving the peer endpoint and both
    /// rings before publication. accept never allocates and cannot fail for space.
    /// Full backlog returns EAGAIN, leaving the original client unconnected.
    pub fn connect(&mut self, owner: u32, handle: Handle, path: &[u8]) -> Result<(), Errno> {
        self.connect_for(owner, handle, path, owner)
    }
    pub fn connect_for(
        &mut self,
        owner: u32,
        handle: Handle,
        path: &[u8],
        actor: u32,
    ) -> Result<(), Errno> {
        self.connect_with_credentials(owner, handle, path, actor, &Credentials::native_root())
    }
    pub fn connect_with_credentials(
        &mut self,
        owner: u32,
        handle: Handle,
        path: &[u8],
        actor: u32,
        credentials: &Credentials,
    ) -> Result<(), Errno> {
        if actor == 0 {
            return Err(Errno::Inval);
        }
        let mut client = self.owned(owner, handle)?;
        match client.kind {
            Kind::Unconnected => {}
            Kind::Connected { .. } => return Err(Errno::Isconn),
            _ => return Err(Errno::Inval),
        }
        let path = Pathname::parse(path)?;
        let binding = self
            .bindings
            .iter()
            .flatten()
            .find(|binding| binding.path == path)
            .ok_or(Errno::Noent)?;
        // Abstract addresses have no DAC; native endpoint authority remains
        // separate from the credentials that authorize a pathname connection.
        if path.bytes[0] != 0
            && !credentials.allows(binding.uid, binding.gid, binding.mode, 2, false, false)
        {
            return Err(Errno::Access);
        }
        let listener_handle = binding.target.ok_or(Errno::Connrefused)?;
        let mut listener = self.live(listener_handle).map_err(|_| Errno::Connrefused)?;
        let Kind::Listening(mut pending) = listener.kind else {
            return Err(Errno::Connrefused);
        };
        if pending.len >= pending.limit {
            return Err(Errno::Again);
        }
        let server_slot = self.free_endpoint(None)?;
        let server_handle = self.fresh_handle(server_slot)?;
        let connection = self.free_connection()?;
        pending.push(server_handle)?;
        client.kind = Kind::Connected {
            connection,
            side: 0,
        };
        listener.kind = Kind::Listening(pending);
        #[cfg(feature = "fusion-chromium-internet")]
        self.charge(owner, 1, 1)?;
        let channel = Connection::allocate(
            &self.storage,
            owner,
            [client.name, listener.name],
            [credentials.peer(actor), listener.credentials],
        )?;
        let server = (self.storage.endpoint)(
            owner,
            Endpoint {
                owner: listener.owner,
                actor: listener.actor,
                credentials: listener.credentials,
                bound: false,
                name: listener.name,
                kind: Kind::PendingAccept {
                    connection,
                    side: 1,
                },
            },
        )?;
        self.connections[connection] = Some(channel);
        self.install(server_handle, server);
        *self.endpoints[handle.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = client;
        *self.endpoints[listener_handle.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = listener;
        self.endpoints[handle.slot()].wakes |= OUT;
        self.endpoints[listener_handle.slot()].wakes |= IN;
        Ok(())
    }

    pub fn accept(&mut self, owner: u32, handle: Handle) -> Result<Handle, Errno> {
        self.accept_for(owner, handle, owner)
    }
    pub fn accept_for(
        &mut self,
        owner: u32,
        handle: Handle,
        new_owner: u32,
    ) -> Result<Handle, Errno> {
        if new_owner == 0 {
            return Err(Errno::Inval);
        }
        let mut listener = self.owned(owner, handle)?;
        let Kind::Listening(mut pending) = listener.kind else {
            return Err(Errno::Inval);
        };
        let accepted = pending.pop()?;
        let mut endpoint = self.live(accepted)?;
        let Kind::PendingAccept { connection, side } = endpoint.kind else {
            return Err(Errno::Badf);
        };
        endpoint.kind = Kind::Connected { connection, side };
        endpoint.owner = new_owner;
        listener.kind = Kind::Listening(pending);
        *self.endpoints[accepted.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = endpoint;
        *self.endpoints[handle.slot()]
            .endpoint
            .as_deref_mut()
            .unwrap() = listener;
        // Bytes may already have arrived while the endpoint was pending.
        // Delivery still intersects these hints with the current poll result.
        self.endpoints[accepted.slot()].wakes |= IN | OUT;
        Ok(accepted)
    }

    /// Return the actual Linux sockaddr_un wire address, including family.
    /// Connected names are snapshots and survive unlink/peer closure.
    pub fn socket_name(
        &self,
        owner: u32,
        handle: Handle,
        peer: bool,
    ) -> Result<([u8; 110], usize), Errno> {
        let endpoint = self.owned(owner, handle)?;
        let name = if peer {
            let (slot, side) = self.stream(owner, handle)?;
            self.connections[slot].as_ref().ok_or(Errno::Badf)?.names[side ^ 1]
        } else {
            endpoint.name
        };
        let mut wire = [0u8; 110];
        wire[0] = 1; // AF_UNIX, little endian.
        let len = if let Some(name) = name {
            wire[2..2 + name.len].copy_from_slice(&name.bytes[..name.len]);
            2 + name.len + usize::from(name.bytes[0] != 0)
        } else {
            2
        };
        Ok((wire, len))
    }
    pub fn peer_owner(&self, owner: u32, handle: Handle) -> Result<u32, Errno> {
        let (slot, side) = self.stream(owner, handle)?;
        Ok(self.connections[slot]
            .as_ref()
            .ok_or(Errno::Badf)?
            .credentials[side ^ 1]
            .pid)
    }
    /// Pin the remote half of a fresh, anonymous, single-owner socketpair for
    /// an exec approved by the caller. Never transfer a listener, a display
    /// connection, a detached peer or a stream carrying queued rights.
    #[cfg(feature = "browser-wayland-session")]
    pub fn share_pair_for_exec(
        &mut self,
        creator: u32,
        handle: Handle,
        child: u32,
    ) -> Result<(), Errno> {
        let (index, side) = self.stream(creator, handle)?;
        let socket = self.connections[index].as_deref_mut().ok_or(Errno::Badf)?;
        if side != 1
            || socket.introduction.is_some()
            || child == 0
            || child == creator
            || socket.names.iter().any(Option::is_some)
            || socket.credentials.iter().any(|cred| cred.pid != creator)
            || socket.open != [true; 2]
            || socket.read_shutdown != [false; 2]
            || socket.write_shutdown != [false; 2]
            || socket.incoming.iter().any(|queue| queue.marker_count != 0)
            || self.endpoints[handle.slot()].exec_holders != [0; 2]
            || self.endpoints[handle.slot()].broker
        {
            return Err(Errno::Perm);
        }
        let slot = &mut self.endpoints[handle.slot()];
        slot.exec_holders[0] = child;
        slot.exec_forwarder = child;
        socket.previously_used = true;
        Ok(())
    }

    /// A child-created BaseSharedMemoryService pair keeps its backend
    /// reference in the child. The browser is the only additional holder.
    #[cfg(feature = "browser-wayland-session")]
    pub fn share_broker(&mut self, child: u32, handle: Handle, browser: u32) -> Result<(), Errno> {
        let (side, peer) = self.pair_peer(child, child, handle)?;
        let source = &self.endpoints[handle.slot()];
        if side != 1
            || self.live(peer)?.owner != child
            || self.live(handle)?.owner != child
            || self.endpoints[peer.slot()].exec_holders != [0; 2]
            || source.exec_forwarder != 0
        {
            return Err(Errno::Perm);
        }
        self.share_pair_for_exec(child, handle, browser)?;
        let slot = &mut self.endpoints[handle.slot()];
        slot.exec_forwarder = 0;
        slot.broker = true;
        Ok(())
    }

    /// Return the opposite live endpoint only for the original child on
    /// side zero and the single admitted browser on side one. The backend
    /// child reference to side one does not authorize receiving as browser.
    #[cfg(feature = "browser-wayland-session")]
    pub fn broker_peer(
        &self,
        browser: u32,
        actor: u32,
        handle: Handle,
    ) -> Result<(u32, Handle), Errno> {
        let child = self.owned(actor, handle)?.owner;
        let (side, peer) = self.pair_peer(child, actor, handle)?;
        let (local, remote) = if side == 0 {
            (handle, peer)
        } else {
            (peer, handle)
        };
        let local = &self.endpoints[local.slot()];
        let remote = &self.endpoints[remote.slot()];
        if browser == 0
            || browser == child
            || actor != if side == 0 { child } else { browser }
            || self.live(peer)?.owner != child
            || local.exec_holders != [0; 2]
            || local.broker
            || !remote.broker
            || remote.exec_holders != [browser, 0]
            || remote.exec_forwarder != 0
        {
            return Err(Errno::Perm);
        }
        Ok((if side == 0 { browser } else { child }, peer))
    }

    #[cfg(feature = "browser-wayland-session")]
    pub fn forward_pair_for_fork(
        &mut self,
        creator: u32,
        sender: u32,
        handle: Handle,
        child: u32,
    ) -> Result<(), Errno> {
        let (index, side) = self.stream(sender, handle)?;
        let socket = self.connections[index].as_ref().ok_or(Errno::Badf)?;
        let slot = &mut self.endpoints[handle.slot()];
        let first = slot.endpoint.as_deref().copied().ok_or(Errno::Badf)?.owner;
        if side != 1
            || socket.introduction.is_some()
            || child == 0
            || child == creator
            || creator == sender
            || child == sender
            || slot.exec_forwarder != sender
            || socket.names.iter().any(Option::is_some)
            || socket.credentials.iter().any(|cred| cred.pid != creator)
            || socket.open != [true; 2]
            || socket.read_shutdown != [false; 2]
            || socket.write_shutdown != [false; 2]
            || socket.incoming.iter().any(|queue| queue.marker_count != 0)
            || !((first == creator && slot.exec_holders == [sender, 0])
                || (first == sender && slot.exec_holders == [0; 2]))
        {
            return Err(Errno::Perm);
        }
        // Sender was already authorized at browser sendmsg, even when the
        // browser has since dropped its copy of the remote endpoint.
        slot.exec_holders[usize::from(first == creator)] = child;
        slot.exec_forwarder = 0;
        Ok(())
    }

    #[cfg(feature = "browser-wayland-session")]
    fn drop_exec_reference(&mut self, slot: usize, owner: u32) -> bool {
        let entry = &mut self.endpoints[slot];
        if owner == 0 || entry.exec_holders[0] == 0 {
            return false;
        }
        if let Some(i) = entry.exec_holders.iter().position(|&h| h == owner) {
            entry.exec_holders[i] = entry.exec_holders[1];
        } else {
            let Some(endpoint) = entry.endpoint.as_mut() else {
                return false;
            };
            if endpoint.owner != owner {
                return false;
            }
            endpoint.owner = entry.exec_holders[0];
            entry.exec_holders[0] = entry.exec_holders[1];
        }
        entry.exec_holders[1] = 0;
        true
    }

    #[cfg(feature = "browser-wayland-session")]
    fn pair_peer(
        &self,
        creator: u32,
        owner: u32,
        handle: Handle,
    ) -> Result<(usize, Handle), Errno> {
        let (index, side) = self.stream(owner, handle)?;
        let socket = self.connections[index].as_ref().ok_or(Errno::Badf)?;
        if creator == 0
            || socket.names.iter().any(Option::is_some)
            || socket.credentials.iter().any(|cred| cred.pid != creator)
            || socket.open != [true; 2]
            || socket.read_shutdown != [false; 2]
            || socket.write_shutdown != [false; 2]
        {
            return Err(Errno::Perm);
        }
        let peer = self
            .endpoints
            .iter()
            .enumerate()
            .find_map(|(i, slot)| {
                let endpoint = slot.endpoint.as_deref()?;
                matches!(endpoint.kind,Kind::Connected{connection,side:other}
                if connection==index && other==side^1)
                .then_some(Handle((slot.generation << 8) | i as u64))
            })
            .ok_or(Errno::Notconn)?;
        Ok((side, peer))
    }

    /// The anonymous pair remains byte-only while its remote endpoint is
    /// in transit. Return the sole opposite holder and its live generation
    /// only after all original or temporary aliases are closed. Role
    /// admission is additionally checked by the kernel for both holders.
    #[cfg(feature = "browser-wayland-session")]
    pub fn mojo_peer(
        &self,
        creator: u32,
        owner: u32,
        handle: Handle,
    ) -> Result<(u32, Handle), Errno> {
        if self.introduced(creator, handle) {
            return Err(Errno::Perm);
        }
        let (side, other) = self.pair_peer(creator, owner, handle)?;
        let home = &self.endpoints[handle.slot()];
        let peer = &self.endpoints[other.slot()];
        let remote = self.live(other)?.owner;
        if home.exec_holders != [0; 2]
            || peer.exec_holders != [0; 2]
            || home.broker
            || peer.broker
            || owner == remote
            || (if side == 0 { owner } else { remote }) != creator
        {
            return Err(Errno::Perm);
        }
        Ok((remote, other))
    }

    pub fn peer_credentials(&self, owner: u32, handle: Handle) -> Result<PeerCredentials, Errno> {
        let (slot, side) = self.stream(owner, handle)?;
        Ok(self.connections[slot]
            .as_ref()
            .ok_or(Errno::Badf)?
            .credentials[side ^ 1])
    }
    pub fn pathname_chown(&mut self, path: &[u8], uid: u32, gid: u32) -> Result<(), Errno> {
        if uid == u32::MAX || gid == u32::MAX {
            return Err(Errno::Inval);
        }
        let path = Pathname::parse(path)?;
        if path.bytes[0] == 0 {
            return Err(Errno::Noent);
        }
        let binding = self
            .bindings
            .iter_mut()
            .flatten()
            .find(|binding| binding.path == path)
            .ok_or(Errno::Noent)?;
        binding.uid = uid;
        binding.gid = gid;
        Ok(())
    }

    /// Legacy byte-only API refuses to discard attached references. Kernel
    /// callers use shutdown_with so every detached ticket has a release sink.
    pub fn shutdown(&mut self, owner: u32, handle: Handle, how: u64) -> Result<(), Errno> {
        let (slot, side) = self.io_stream(owner, handle)?;
        if self.connections[slot].as_ref().ok_or(Errno::Badf)?.incoming[side].marker_count != 0 {
            return Err(Errno::Busy);
        }
        self.shutdown_with(owner, handle, how, &mut |_| {})
    }
    pub fn shutdown_with(
        &mut self,
        owner: u32,
        handle: Handle,
        how: u64,
        sink: &mut impl FnMut(crate::ancillary::Ticket),
    ) -> Result<(), Errno> {
        if how > 2 {
            return Err(Errno::Inval);
        }
        let (slot, side) = self.io_stream(owner, handle)?;
        let connection = self.connections[slot].as_deref_mut().ok_or(Errno::Badf)?;
        let read_changed = how != 1 && !connection.read_shutdown[side];
        let write_changed = how != 0 && !connection.write_shutdown[side];
        if how != 1 {
            connection.read_shutdown[side] = true;
            connection.incoming[side].discard(sink);
        }
        if how != 0 {
            connection.write_shutdown[side] = true;
        }
        let hung_up = connection.read_shutdown[side] && connection.write_shutdown[side];
        if read_changed {
            self.wake_connection(slot, side, IN | RDHUP);
            self.wake_connection(slot, side ^ 1, OUT);
        }
        if write_changed {
            self.wake_connection(slot, side, OUT);
            self.wake_connection(slot, side ^ 1, IN | RDHUP);
        }
        if (read_changed || write_changed) && hung_up {
            self.wake_connection(slot, side, HUP);
        }
        Ok(())
    }
    pub fn read(&mut self, owner: u32, handle: Handle, out: &mut [u8]) -> Result<usize, Errno> {
        let (slot, side) = self.io_stream(owner, handle)?;
        if self.connections[slot].as_ref().ok_or(Errno::Badf)?.incoming[side].marker_count != 0 {
            return Err(Errno::Nosys);
        }
        self.read_message(owner, handle, out)
            .map(|(count, _)| count)
    }
    /// Byte range of the next rights-bearing write relative to the read
    /// cursor. A stream recvmsg may also return earlier plain bytes. Only
    /// use this hint while holding the same pool borrow through read_message.
    #[cfg(feature = "browser-wayland-session")]
    pub fn next_rights_range(
        &self,
        owner: u32,
        handle: Handle,
    ) -> Result<Option<core::ops::Range<usize>>, Errno> {
        let (slot, side) = self.io_stream(owner, handle)?;
        let queue = &self.connections[slot].as_ref().ok_or(Errno::Badf)?.incoming[side];
        Ok(queue.markers[0]
            .map(|m| (m.start - queue.sequence) as usize..(m.end - queue.sequence) as usize))
    }
    pub fn read_message(
        &mut self,
        owner: u32,
        handle: Handle,
        out: &mut [u8],
    ) -> Result<(usize, Option<crate::ancillary::Ticket>), Errno> {
        let (slot, side) = self.io_stream(owner, handle)?;
        let connection = self.connections[slot].as_deref_mut().ok_or(Errno::Badf)?;
        if connection.read_shutdown[side] {
            return Ok((0, None));
        }
        let result = connection.incoming[side].read(
            out,
            connection.open[side ^ 1] && !connection.write_shutdown[side ^ 1],
        )?;
        if result.0 != 0 {
            self.wake_connection(slot, side ^ 1, OUT);
        }
        Ok(result)
    }
    pub fn write(&mut self, owner: u32, handle: Handle, bytes: &[u8]) -> Result<usize, Errno> {
        self.write_message(owner, handle, bytes, None)
    }
    /// Preflight a protocol prefix which must not be split at an attached
    /// descriptor. The caller retains the same pool borrow through the send.
    #[cfg(feature = "browser-wayland-session")]
    pub fn require_write_room(&self, owner: u32, handle: Handle, len: usize) -> Result<(), Errno> {
        if !(1..=BUFFER_BYTES).contains(&len) {
            return Err(Errno::Inval);
        }
        let (slot, side) = self.io_stream(owner, handle)?;
        let connection = self.connections[slot].as_ref().ok_or(Errno::Badf)?;
        if !connection.open[side ^ 1]
            || connection.write_shutdown[side]
            || connection.read_shutdown[side ^ 1]
        {
            return Err(Errno::Pipe);
        }
        if len > BUFFER_BYTES - connection.incoming[side ^ 1].len {
            return Err(Errno::Again);
        }
        Ok(())
    }
    /// A positive short write attaches exactly one ticket to the committed byte
    /// interval. Errors and zero byte operations do not acquire ticket ownership.
    pub fn write_message(
        &mut self,
        owner: u32,
        handle: Handle,
        bytes: &[u8],
        ticket: Option<crate::ancillary::Ticket>,
    ) -> Result<usize, Errno> {
        let (slot, side) = self.io_stream(owner, handle)?;
        let connection = self.connections[slot].as_deref_mut().ok_or(Errno::Badf)?;
        if bytes.is_empty() {
            return if ticket.is_some() {
                Err(Errno::Inval)
            } else {
                Ok(0)
            };
        }
        if !connection.open[side ^ 1]
            || connection.write_shutdown[side]
            || connection.read_shutdown[side ^ 1]
        {
            return Err(Errno::Pipe);
        }
        let count = connection.incoming[side ^ 1].write(bytes, ticket)?;
        if count != 0 {
            #[cfg(feature = "browser-wayland-session")]
            {
                connection.previously_used = true;
            }
            self.wake_connection(slot, side ^ 1, IN);
        }
        Ok(count)
    }
    /// HUP is also readable/writable: EOF or EPIPE must be observed immediately
    /// rather than sleeping. A listener is readable when accept can proceed.
    pub fn poll(&self, owner: u32, handle: Handle) -> Result<Ready, Errno> {
        match self.owned(owner, handle)?.kind {
            Kind::Listening(pending) => Ok(Ready {
                readable: pending.len > 0,
                ..Ready::default()
            }),
            Kind::Connected { connection, side } => {
                let connection = self.connections[connection].as_ref().ok_or(Errno::Badf)?;
                #[cfg(feature = "browser-wayland-session")]
                if let Err(e) = connection.check_io(owner, side) {
                    return if e == Errno::Again {
                        Ok(Ready::default())
                    } else {
                        Err(e)
                    };
                }
                let hangup = !connection.open[side ^ 1]
                    || (connection.read_shutdown[side] && connection.write_shutdown[side]);
                #[cfg(feature = "browser-wayland-session")]
                let hangup = hangup || connection.introduction_closed(side ^ 1);
                Ok(Ready {
                    readable: hangup
                        || connection.read_shutdown[side]
                        || connection.write_shutdown[side ^ 1]
                        || connection.incoming[side].len > 0,
                    writable: hangup
                        || connection.write_shutdown[side]
                        || connection.read_shutdown[side ^ 1]
                        || connection.incoming[side ^ 1].len < BUFFER_BYTES,
                    hangup,
                    read_hangup: !connection.open[side ^ 1]
                        || connection.write_shutdown[side ^ 1]
                        || connection.read_shutdown[side],
                })
            }
            _ => Err(Errno::Notconn),
        }
    }

    /// Remove only the directory entry; open sockets, pending accepts and live
    /// streams remain valid. Kernel pathname permissions must be checked first.
    pub fn unlink(&mut self, path: &[u8]) -> Result<(), Errno> {
        let path = Pathname::parse(path)?;
        if path.bytes[0] == 0 {
            return Err(Errno::Noent);
        }
        let slot = self
            .bindings
            .iter()
            .position(|binding| binding.is_some_and(|b| b.path == path))
            .ok_or(Errno::Noent)?;
        self.bindings[slot] = None;
        Ok(())
    }

    /// Closing a listener cancels only its unaccepted peers. Pathname entries
    /// persist until unlink; future connects to a closed binding are refused.
    pub fn close(&mut self, owner: u32, handle: Handle) -> Result<(), Errno> {
        self.owned(owner, handle)?;
        if self.has_rights() {
            return Err(Errno::Busy);
        }
        self.close_with(owner, handle, &mut |_| {})
    }
    pub fn close_with(
        &mut self,
        owner: u32,
        handle: Handle,
        sink: &mut impl FnMut(crate::ancillary::Ticket),
    ) -> Result<(), Errno> {
        self.owned(owner, handle)?;
        #[cfg(feature = "browser-wayland-session")]
        self.close_introduction(handle.slot(), owner, sink);
        #[cfg(feature = "browser-wayland-session")]
        if self.drop_exec_reference(handle.slot(), owner) {
            return Ok(());
        }
        self.close_slot(handle.slot(), sink);
        Ok(())
    }
    fn has_rights(&self) -> bool {
        self.connections
            .iter()
            .flatten()
            .any(|c| c.incoming.iter().any(|s| s.marker_count != 0))
    }
    /// Each receive queue belongs to its endpoint's OFD. Before accept, the
    /// listener is the only externally reachable owner of the reserved peer.
    pub(crate) fn rights_queues(
        &self,
    ) -> Result<[Option<RightsQueue>; crate::ancillary::MESSAGES], Errno> {
        let mut queues = [None; crate::ancillary::MESSAGES];
        let mut count = 0;
        for (index, slot) in self.endpoints.iter().enumerate() {
            let Some(endpoint) = slot.endpoint.as_deref() else {
                continue;
            };
            let (connection, side) = match endpoint.kind {
                Kind::Connected { connection, side } | Kind::PendingAccept { connection, side } => {
                    (connection, side)
                }
                _ => continue,
            };
            let incoming = &self.connections[connection]
                .as_ref()
                .ok_or(Errno::Io)?
                .incoming[side];
            if incoming.marker_count == 0 {
                continue;
            }
            let current = Handle((slot.generation << 8) | index as u64);
            let (owner, handle) = if matches!(endpoint.kind, Kind::PendingAccept { .. }) {
                self.endpoints
                    .iter()
                    .enumerate()
                    .find_map(|(i, slot)| {
                        let e = slot.endpoint.as_deref()?;
                        let Kind::Listening(pending) = e.kind else {
                            return None;
                        };
                        pending.handles[..pending.len]
                            .contains(&Some(current))
                            .then_some((e.owner, Handle((slot.generation << 8) | i as u64)))
                    })
                    .ok_or(Errno::Io)?
            } else {
                (endpoint.owner, current)
            };
            for marker in incoming.markers[..incoming.marker_count].iter().flatten() {
                if count == queues.len()
                    || queues[..count]
                        .iter()
                        .flatten()
                        .any(|q: &RightsQueue| q.ticket == marker.ticket)
                {
                    return Err(Errno::Io);
                }
                queues[count] = Some(RightsQueue {
                    owner,
                    handle,
                    ticket: marker.ticket,
                });
                count += 1;
            }
        }
        Ok(queues)
    }
    /// Detach only selected ownership markers. Payload is inaccessible once its
    /// owner is unreachable, and is zeroed by the normal endpoint close path.
    pub(crate) fn detach_rights(&mut self, tickets: &[Option<crate::ancillary::Ticket>]) {
        for connection in self.connections.iter_mut().flatten() {
            for stream in &mut connection.incoming {
                let old_count = stream.marker_count;
                let mut kept = 0;
                for index in 0..old_count {
                    let marker = stream.markers[index].expect("live message marker");
                    if !tickets.contains(&Some(marker.ticket)) {
                        stream.markers[kept] = Some(marker);
                        kept += 1;
                    }
                }
                stream.markers[kept..old_count].fill(None);
                stream.marker_count = kept;
            }
        }
    }
    pub fn close_owner(&mut self, owner: u32) {
        // Byte-only compatibility API cannot silently lose strong references.
        if self.has_rights() {
            return;
        }
        for slot in 0..ENDPOINTS {
            #[cfg(feature = "browser-wayland-session")]
            self.close_introduction(slot, owner, &mut |_| {});
            #[cfg(feature = "browser-wayland-session")]
            if self.drop_exec_reference(slot, owner) {
                continue;
            }
            if self.endpoints[slot]
                .endpoint
                .as_deref()
                .is_some_and(|endpoint| {
                    endpoint.owner == owner && !matches!(endpoint.kind, Kind::PendingAccept { .. })
                })
            {
                self.close_slot(slot, &mut |_| {});
            }
        }
    }
    fn close_slot(&mut self, slot: usize, sink: &mut impl FnMut(crate::ancillary::Ticket)) {
        let Some(endpoint) = self.endpoints[slot].endpoint.take() else {
            return;
        };
        self.endpoints[slot].wakes = 0;
        let handle = Handle((self.endpoints[slot].generation << 8) | slot as u64);
        for entry in &mut self.bindings {
            if let Some(binding) = entry.as_mut()
                && binding.target == Some(handle)
            {
                if binding.path.bytes[0] == 0 {
                    *entry = None;
                } else {
                    binding.target = None;
                }
            }
        }
        match endpoint.kind {
            Kind::Listening(pending) => {
                // Queue entries are exclusively PendingAccept endpoints. Depth
                // is exactly one: accepted endpoints have already left the queue.
                for queued in pending.handles.into_iter().flatten() {
                    if self.live(queued).is_ok() {
                        self.close_slot(queued.slot(), sink);
                    }
                }
            }
            Kind::Connected { connection, side } | Kind::PendingAccept { connection, side } => {
                if let Some(stream) = self.connections[connection].as_deref_mut() {
                    stream.open[side] = false;
                    // Discard bytes addressed to the closing endpoint. Already
                    // sent bytes in its peer's ring are preserved until drained.
                    stream.incoming[side].discard(sink);
                    if stream.open == [false, false] {
                        self.connections[connection] = None;
                    }
                }
                self.wake_connection(connection, side ^ 1, IN | OUT | HUP | RDHUP);
            }
            Kind::Unconnected => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_ring_copies_and_clears_across_the_wrap() {
        let mut stream = Stream::new(DefaultStorage::allocate(1, [0; BUFFER_BYTES]).unwrap());
        let mut out = [0u8; BUFFER_BYTES];
        assert_eq!(
            stream.write(&[3; BUFFER_BYTES - 2], None),
            Ok(BUFFER_BYTES - 2)
        );
        assert_eq!(
            stream.read(&mut out[..BUFFER_BYTES - 3], true),
            Ok((BUFFER_BYTES - 3, None))
        );
        assert!(out[..BUFFER_BYTES - 3].iter().all(|v| *v == 3));
        assert_eq!(stream.head, BUFFER_BYTES - 3);
        // Straddling write: three bytes at the tail, the rest at the front.
        assert_eq!(
            stream.write(&[9; BUFFER_BYTES - 1], None),
            Ok(BUFFER_BYTES - 1)
        );
        assert_eq!(stream.len, BUFFER_BYTES);
        // Straddling read returns the tail byte first, then the wrapped run.
        assert_eq!(stream.read(&mut out, true), Ok((BUFFER_BYTES, None)));
        assert_eq!(out[0], 3);
        assert!(out[1..].iter().all(|v| *v == 9));
        assert_eq!(stream.len, 0);
        assert!(
            stream.bytes.iter().all(|v| *v == 0),
            "consumed bytes were not cleared"
        );
    }

    #[test]
    fn wake_notifications_repeat_on_committed_io_without_level_transition() {
        use crate::epoll::{HUP, IN, OUT, RDHUP};
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(1).unwrap();
        let [c, _] = sockets.socketpair(2).unwrap();
        sockets.write(1, a, b"a").unwrap();
        assert_eq!(sockets.wake_mask(1, b), Ok(IN));
        assert_eq!(sockets.wake_mask(2, c), Ok(0));
        sockets.clear_wakes();
        sockets.write(1, a, b"b").unwrap();
        assert_eq!(sockets.wake_mask(1, b), Ok(IN));
        assert!(sockets.poll(1, b).unwrap().readable);
        sockets.clear_wakes();
        sockets.read(1, b, &mut [0; 1]).unwrap();
        assert_eq!(sockets.wake_mask(1, a), Ok(OUT));
        sockets.clear_wakes();
        assert_eq!(sockets.write(1, a, &[]), Ok(0));
        assert_eq!(sockets.read(1, b, &mut []), Ok(0));
        assert_eq!(sockets.write(2, a, b"forged"), Err(Errno::Badf));
        assert_eq!(sockets.wake_mask(1, a), Ok(0));
        assert_eq!(sockets.wake_mask(1, b), Ok(0));
        assert_eq!(sockets.wake_mask(2, a), Err(Errno::Badf));
        sockets.shutdown(1, a, 1).unwrap();
        assert_eq!(sockets.wake_mask(1, b), Ok(IN | RDHUP));
        assert_eq!(sockets.wake_mask(1, a), Ok(OUT));
        sockets.clear_wakes();
        sockets.shutdown(1, a, 1).unwrap();
        assert_eq!(sockets.wake_mask(1, b), Ok(0));
        sockets.close(1, a).unwrap();
        assert_eq!(sockets.wake_mask(1, b), Ok(IN | OUT | HUP | RDHUP));
        sockets.close(1, b).unwrap();
        let [fresh, _] = sockets.socketpair(1).unwrap();
        assert_ne!(fresh, a);
        assert_eq!(sockets.wake_mask(1, a), Err(Errno::Badf));
        assert_eq!(sockets.wake_mask(1, fresh), Ok(0));
    }

    #[test]
    fn listener_wakes_each_connect_and_close_notifies_unaccepted_client() {
        use crate::epoll::{HUP, IN, OUT, RDHUP};
        let mut sockets = UnixSockets::new();
        let listener = sockets.socket(1).unwrap();
        sockets.bind(1, listener, b"/wake-listener").unwrap();
        sockets.listen(1, listener, 2).unwrap();
        let a = sockets.socket(2).unwrap();
        let b = sockets.socket(3).unwrap();
        sockets.connect(2, a, b"/wake-listener").unwrap();
        assert_eq!(sockets.wake_mask(1, listener), Ok(IN));
        assert_eq!(sockets.wake_mask(2, a), Ok(OUT));
        sockets.clear_wakes();
        sockets.connect(3, b, b"/wake-listener").unwrap();
        assert_eq!(sockets.wake_mask(1, listener), Ok(IN));
        sockets.clear_wakes();
        let accepted = sockets.accept(1, listener).unwrap();
        assert!(sockets.poll(1, listener).unwrap().readable);
        assert_eq!(sockets.wake_mask(1, accepted), Ok(IN | OUT));
        sockets.clear_wakes();
        sockets.close(1, listener).unwrap();
        assert_eq!(sockets.wake_mask(3, b), Ok(IN | OUT | HUP | RDHUP));
        assert_eq!(sockets.wake_mask(2, a), Ok(0));
    }

    #[test]
    fn exhausted_generation_retires_slot_without_aba_reuse() {
        let mut sockets = UnixSockets::new();
        sockets.endpoints[0].generation = GENERATION_MAX - 1;
        let last = sockets.socket(1).unwrap();
        assert_eq!(last.slot(), 0);
        assert_eq!(last.generation(), GENERATION_MAX);
        sockets.close(1, last).unwrap();
        let next = sockets.socket(1).unwrap();
        assert_eq!(next.slot(), 1);
        assert_eq!(sockets.poll(1, last), Err(Errno::Badf));
        assert_eq!(sockets.capacity().free_endpoints, ENDPOINTS - 2);
        sockets.close(1, next).unwrap();
        for slot in &mut sockets.endpoints {
            slot.generation = GENERATION_MAX;
        }
        assert_eq!(sockets.socket(1), Err(Errno::Nospc));
        assert_eq!(sockets.socketpair(1), Err(Errno::Nospc));
        assert_eq!(sockets.capacity().free_endpoints, 0);
    }

    /// Negative control — out-of-view object and stale raw handle: a different
    /// authenticated owner has no view of another owner's endpoints, and a reused
    /// slot's old raw handle (old generation) never revives after close/reuse.
    #[test]
    fn out_of_view_owner_cannot_operate_and_stale_raw_handle_never_revives() {
        let mut sockets = UnixSockets::new();
        let [a, b] = sockets.socketpair(10).unwrap();
        assert_eq!(sockets.write(20, a, b"x"), Err(Errno::Badf));
        assert_eq!(sockets.read(20, b, &mut [0; 4]), Err(Errno::Badf));
        assert_eq!(sockets.poll(20, a), Err(Errno::Badf));
        assert_eq!(sockets.close(20, a), Err(Errno::Badf));
        assert_eq!(sockets.shutdown(20, a, 1), Err(Errno::Badf));
        sockets.write(10, a, b"hi").unwrap();
        sockets.close(10, a).unwrap();
        sockets.close(10, b).unwrap();
        let [c, d] = sockets.socketpair(10).unwrap();
        // Same slots may be reused, but the old generations are dead.
        assert_ne!(c, a);
        assert_ne!(d, b);
        assert_eq!(sockets.poll(10, a), Err(Errno::Badf));
        assert_eq!(sockets.write(10, a, b"late"), Err(Errno::Badf));
        assert_eq!(sockets.read(10, b, &mut [0; 4]), Err(Errno::Badf));
        // The fresh handles work; the stale ones stay dead.
        sockets.write(10, c, b"ok").unwrap();
        let mut out = [0; 4];
        assert_eq!(sockets.read(10, d, &mut out), Ok(2));
        assert_eq!(&out[..2], b"ok");
        sockets.close(10, c).unwrap();
        sockets.close(10, d).unwrap();
    }
}

#[cfg(all(
    test,
    feature = "fusion-chromium-internet",
    feature = "cosmic-applets-v1"
))]
mod page_tests;
