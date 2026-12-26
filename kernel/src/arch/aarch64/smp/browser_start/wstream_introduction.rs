//! Chromium 158 Linux ipcz broker introductions. Only an authenticated
//! launch link can name a root node. Full Chrome can refer one compositor
//! from the renderer. Each eligible pair may get one fresh stream
//! and two aliases of a single sealed link-memory description.
use super::super::STREAM;
use super::*;
use cyxia_posix::unix::Introduction;

const BYTES: u32 = 128 << 10;
type Name = [u8; 16];

const RENDERERS: usize = owner::ACTORS.len() - 4;
const LINKS: usize = 4;
const RENDERER_GPU: usize = 0;
const RENDERER_NETWORK: usize = 1;
const RENDERER_COMPOSITOR: usize = 2;
const COMPOSITOR_GPU: usize = 3;

struct LinkRequest {
    actor: u32,
    peer: u32,
    slot: usize,
    side: u8,
    guid: Name,
    // Only ConnectToReferredNonBroker carries a second memory descriptor.
    broker_memory: Option<(i32, u64)>,
}

#[derive(Clone, Copy)]
struct Node {
    actor: u32,
    channel: u64,
    broker: Name,
    name: Name,
    memory: u64,
}

#[derive(Clone, Copy)]
struct Link {
    memory: u64,
    description: u64,
    guid: Name,
    sides: u8,
}

// Browser records the node/link bindings. A receiving child records only
// its own accepted (guest descriptor, generation-qualified endpoint).
pub(in super::super) struct Introductions {
    nodes: [Option<Node>; 2 + RENDERERS],
    referral_channel: [Option<u64>; RENDERERS],
    referred: [Option<Node>; RENDERERS],
    links: [Option<Link>; LINKS * RENDERERS],
    // The renderer can receive both sides of its compositor link plus
    // the two GPU endpoints and the network endpoint.
    local: [Option<(usize, u64)>; 5 * RENDERERS],
}

impl Introductions {
    pub(in super::super) const fn new() -> Self {
        Self {
            nodes: [None; 2 + RENDERERS],
            referral_channel: [None; RENDERERS],
            referred: [None; RENDERERS],
            links: [None; LINKS * RENDERERS],
            local: [None; 5 * RENDERERS],
        }
    }

    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(in super::super) fn compositor_connected(&self) -> bool {
        self.links[COMPOSITOR_GPU].is_some_and(|link| link.sides == 3)
    }

    // Called only for a reaped renderer, before publishing its successor.
    // Forget the browser's routing metadata, never a peer's actual OFDs.
    #[cfg(feature = "fusion-chromium-internet")]
    pub(in super::super) fn forget_renderer(&mut self, index: usize, pid: u32) {
        for node in &mut self.nodes {
            if node.is_some_and(|n| n.actor == pid) {
                *node = None;
            }
        }
        self.referral_channel[index] = None;
        self.referred[index] = None;
        self.links[index * LINKS..(index + 1) * LINKS].fill(None);
    }

    pub(super) fn note_broker(&mut self, actor: u32, raw: u64, bytes: &[u8]) {
        if cfg!(feature = "v0303-browser-wayland-chrome-selftest")
            && let Some(index) = owner::renderer_slot(actor.into())
            && self.referral_channel[index].is_none()
            && refer_non_broker(bytes)
        {
            self.referral_channel[index] = Some(raw);
        }
    }

    pub(super) fn reserved(&self, memory: u64) -> bool {
        self.referred
            .iter()
            .flatten()
            .any(|node| node.memory == memory)
            || self.links.iter().flatten().any(|l| l.memory == memory)
            || self.nodes.iter().flatten().any(|n| n.memory == memory)
    }

    pub(super) fn detach(&mut self, raw: u64) -> Result<()> {
        let slot = self
            .local
            .iter_mut()
            .find(|entry| entry.is_some_and(|(_, h)| h == raw))
            .ok_or(-13i64)?;
        *slot = None;
        Ok(())
    }
}

fn role_pair(a: u32, b: u32) -> Option<usize> {
    let (renderer, service) = if owner::renderer(a.into()) {
        (a, b)
    } else {
        (b, a)
    };
    let index = owner::renderer_slot(renderer.into())?;
    match u64::from(service) {
        owner::GRAPHICS => Some(index * LINKS + RENDERER_GPU),
        owner::NETWORK => Some(index * LINKS + RENDERER_NETWORK),
        _ => None,
    }
}

// The exact Linux channel envelope (16 bytes) wraps ipcz MessageHeader
// (24 bytes). Timestamp and sequence number are opaque. Every embedded
// array offset below is relative to MessageHeader, matching node_messages.h.
fn words(bytes: &[u8], offset: usize, expected: &[u32]) -> bool {
    expected.iter().enumerate().all(|(i, w)| {
        let start = offset + 4 * i;
        bytes[start..start + 4] == w.to_le_bytes()
    })
}

fn packet(bytes: &[u8], intro: bool) -> Option<&[u8]> {
    let (size, handles, message, drivers, params) = if intro {
        (200, 2, 11, 88, 48)
    } else {
        (184, 1, 0, 104, 64)
    };
    if bytes.len() != size || !words(bytes, 0, &[16 | (handles << 16), size as u32]) {
        return None;
    }
    let m = &bytes[16..];
    // SharedBuffer driver object, unsafe RW mode and one platform handle.
    let memory = if intro { 136 } else { 120 };
    (words(m, 0, &[24 | (message << 16), 0])
        && words(m, 16, &[drivers, 0, params, 0])
        && words(m, memory, &[48, 40, 8, 1, 32, BYTES, 2, 0])
        && m[memory + 32..] != [0; 16])
        .then_some(m)
}

fn greeting(bytes: &[u8]) -> Option<(Name, Name)> {
    let m = packet(bytes, false)?;
    let broker: Name = m[32..48].try_into().ok()?;
    let name: Name = m[48..64].try_into().ok()?;
    let portals = u32::from_le_bytes(m[68..72].try_into().ok()?);
    // ConnectFromBrokerToNonBroker v1, protocol zero, 1..7 attached
    // portals plus the internal portal, legacy memory features.
    (broker != [0; 16]
        && name != [0; 16]
        && name != broker
        && (2..=8).contains(&portals)
        && words(m, 64, &[0, portals, 0, 0, 88, 0])
        && words(m, 88, &[16, 1, 0, 0])
        && words(m, 104, &[16, 1, 120, 1 << 16]))
    .then_some((broker, name))
}

fn invitation(bytes: &[u8], referred: bool) -> Option<(Name, u8, Name)> {
    let m = packet(bytes, true)?;
    let side = m[48];
    // AcceptIntroduction v1 for a normal peer. Two driver entries,
    // [Transport, SharedBuffer], each owns exactly one handle. The new
    // endpoint is not a broker. The receiving compositor is a referred
    // node and has a different transport mode from the primary renderer.
    (side <= 1
        && words(m, 48, &[256 | u32::from(side), 0, 0, 1, 72, 0])
        && words(m, 72, &[16, 1, 0, 0])
        && words(m, 88, &[24, 2, 112, 1 << 16, 136, (1 << 16) | 1])
        && words(
            m,
            112,
            &[24, 16, 8, 0, 1, if referred { 0 } else { 1 << 16 }],
        ))
    .then_some((
        m[32..48].try_into().ok()?,
        side,
        m[168..184].try_into().ok()?,
    ))
}

// Linux ipcz v1, single initial portal, referral id 0. Check the fixed
// driver array and endpoint modes as well as the outer channel lengths.
pub(super) fn refer_non_broker(bytes: &[u8]) -> bool {
    bytes.len() == 104
        && words(bytes, 0, &[0x10010, 104])
        && words(bytes, 16, &[0x20018, 0])
        && words(
            bytes,
            32,
            &[
                48, 0, 24, 0, 0, 0, 1, 0, 16, 1, 64, 0x10000, 24, 16, 8, 0, 1, 1,
            ],
        )
}

fn referred_node(bytes: &[u8], source: Node) -> Option<(Name, Name)> {
    if bytes.len() != 312
        || !words(bytes, 0, &[0x30010, 312])
        || !words(bytes, 16, &[0x40018, 0])
        || !words(bytes, 32, &[144, 0, 88, 0])
        || bytes[64..80] != source.broker
        || bytes[80..96] != source.name
        || !words(
            bytes,
            96,
            &[
                0, 0, 1, 0, 1, 2, 112, 128, 16, 1, 0, 0, 16, 1, 0, 0, 32, 3, 176, 0x10000, 224,
                0x10001, 248, 0x10002,
            ],
        )
        || !words(bytes, 192, &[48, 40, 8, 1, 32, BYTES, 2, 0])
        || !words(
            bytes,
            240,
            &[24, 16, 8, 0, 1, 0, 48, 40, 8, 1, 32, BYTES, 2, 0],
        )
    {
        return None;
    }
    let name: Name = bytes[48..64].try_into().ok()?;
    let first: Name = bytes[224..240].try_into().ok()?;
    let second: Name = bytes[296..312].try_into().ok()?;
    (name != [0; 16]
        && name != source.broker
        && first != [0; 16]
        && second != [0; 16]
        && first != second)
        .then_some((name, second))
}

fn referral_accepted(bytes: &[u8], name: Name) -> Option<Name> {
    (bytes.len() == 208
        && words(bytes, 0, &[0x20010, 208])
        && words(bytes, 16, &[0x50018, 0])
        && words(bytes, 32, &[96, 0, 56, 0, 0, 0, 0, 1])
        && bytes[64..80] == name
        && words(
            bytes,
            80,
            &[
                0, 1, 80, 0, 16, 1, 0, 0, 24, 2, 120, 0x10000, 144, 0x10001, 24, 16, 8, 0, 1,
                0x10000, 48, 40, 8, 1, 32, BYTES, 2, 0,
            ],
        ))
    .then(|| bytes[192..208].try_into().unwrap())
}

fn region(wl: &cyxia_posix::Process<'_>, fd: i32) -> Result<(u64, u64)> {
    let (memory, _, flags) = wl.memfd_position(fd, false).map_err(errno)?;
    let info = shared_memory::info(memory).map_err(errno)?;
    if wl.backend_owner(fd).map_err(errno)? != PID
        || flags & 3 != 2
        || !info.description
        || info.size != BYTES as usize
        || info.seals != FIXED_SIZE
    {
        return Err(-13);
    }
    Ok((memory, wl.description_identity(fd).map_err(errno)?))
}

impl Process<'_> {
    pub(in super::super) fn introduction_local(&self, fd: u64, raw: u64) -> bool {
        self.p.owner.mojo_handle().is_some()
            && self
                .p
                .introductions
                .local
                .contains(&Some((fd as usize, raw)))
    }

    pub(super) fn direct_peer(&self, pool: &UnixSockets, stream: Handle) -> Result<Option<u32>> {
        let actor = self.p.owner.pid as u32;
        let (peer, opposite) = match pool.introduction_peer(PID, actor, stream) {
            Ok(pair) => pair,
            Err(Errno::Again) => return Err(-11),
            Err(_) => return Ok(None),
        };
        if actor == peer && owner::renderer(actor.into()) {
            // Same-process transports need byte I/O only. No onward rights.
            return Ok(None);
        }
        role_pair(actor, peer).ok_or(-13i64)?;
        let files = self.p.wl.as_deref().ok_or(-13i64)?;
        Ok(files
            .broker_pair_pinned(PID, stream.raw(), opposite.raw())
            .then_some(peer))
    }

    pub(super) fn note_greeting(&mut self, channel: Handle, actor: u32, fd: i32, bytes: &[u8]) {
        let Some((broker, name)) = greeting(bytes) else {
            return;
        };
        let Some(wl) = self.p.wl.as_deref() else {
            return;
        };
        let Ok((memory, _)) = region(wl, fd) else {
            return;
        };
        let intro = &mut self.p.introductions;
        if !broker::role(actor.into())
            || intro.reserved(memory)
            || intro
                .referred
                .iter()
                .flatten()
                .any(|n| n.name == name || n.channel == channel.raw())
            || intro.nodes.iter().flatten().any(|n| {
                n.actor == actor
                    || n.channel == channel.raw()
                    || n.broker != broker
                    || n.name == name
            })
        {
            return;
        }
        if let Some(slot) = intro.nodes.iter_mut().find(|n| n.is_none()) {
            *slot = Some(Node {
                actor,
                channel: channel.raw(),
                broker,
                name,
                memory,
            });
            report("V5_IPCZ_NODE", actor.into(), channel.raw(), memory);
        }
    }

    pub(super) fn introduce(
        &mut self,
        pool: &mut UnixSockets,
        channel: Handle,
        actor: u32,
        bytes: &[u8],
        fds: [i32; 2],
    ) -> Result<u64> {
        let intro = &self.p.introductions;
        let source = intro
            .nodes
            .iter()
            .flatten()
            .chain(intro.referred.iter().flatten())
            .find(|n| n.actor == actor && n.channel == channel.raw())
            .ok_or(-13i64)?;
        let referred = |node: &Node| {
            intro
                .referred
                .iter()
                .flatten()
                .any(|n| n.channel == node.channel)
        };
        let (name, side, guid) = invitation(bytes, referred(source)).ok_or(-13i64)?;
        let target = intro
            .nodes
            .iter()
            .flatten()
            .chain(intro.referred.iter().flatten())
            .find(|n| n.name == name && n.broker == source.broker)
            .ok_or(-13i64)?;
        let peer = target.actor;
        let normal = role_pair(actor, peer).ok_or(-13i64)?;
        let bound = |node: &Node| {
            let handle = Handle::from_raw(node.channel);
            if referred(node) {
                self.broker_peer(pool, handle) == Some(node.actor)
            } else {
                self.mojo_peer(pool, handle) == Some(node.actor)
            }
        };
        if !bound(source) || !bound(target) {
            return Err(-13);
        }
        let slot = if referred(source) || referred(target) {
            let base = normal - normal % LINKS;
            if normal % LINKS != RENDERER_GPU
                || !intro.links[base + RENDERER_COMPOSITOR].is_some_and(|link| link.sides == 3)
            {
                return Err(-13);
            }
            base + COMPOSITOR_GPU
        } else {
            normal
        };
        self.send_link(
            pool,
            channel,
            bytes,
            fds,
            LinkRequest {
                actor,
                peer,
                slot,
                side,
                guid,
                broker_memory: None,
            },
        )
    }

    pub(super) fn refer_renderer(
        &mut self,
        pool: &mut UnixSockets,
        channel: Handle,
        actor: u32,
        bytes: &[u8],
        fds: &[i32],
    ) -> Result<u64> {
        let index = owner::renderer_slot(actor.into()).ok_or(-13i64)?;
        let intro = &self.p.introductions;
        let source = *intro
            .nodes
            .iter()
            .flatten()
            .find(|n| n.actor == actor)
            .ok_or(-13i64)?;
        if !cfg!(feature = "v0303-browser-wayland-chrome-selftest")
            || self.mojo_peer(pool, Handle::from_raw(source.channel)) != Some(actor)
        {
            return Err(-13);
        }
        match *fds {
            [extra, socket, memory] => {
                if intro.referral_channel[index] != Some(channel.raw())
                    || intro.referred[index].is_some()
                    || self.broker_peer(pool, channel) != Some(actor)
                {
                    return Err(-13);
                }
                let (name, guid) = referred_node(bytes, source).ok_or(-13i64)?;
                if intro
                    .nodes
                    .iter()
                    .chain(&intro.referred)
                    .flatten()
                    .any(|n| n.name == name)
                {
                    return Err(-13);
                }
                let file = self.get(extra as u64)?;
                if file.index != MEMFD || file.flags & 3 != 2 {
                    return Err(-13);
                }
                let wl = self.p.wl.as_deref().ok_or(-13i64)?;
                let (handle, _) = region(wl, file.pos as i32)?;
                if intro.reserved(handle) {
                    return Err(-13);
                }
                let node = Node {
                    actor,
                    channel: channel.raw(),
                    broker: source.broker,
                    name,
                    memory: handle,
                };
                let n = self.send_link(
                    pool,
                    channel,
                    bytes,
                    [socket, memory],
                    LinkRequest {
                        actor,
                        peer: actor,
                        slot: index * LINKS + RENDERER_COMPOSITOR,
                        side: 1,
                        guid,
                        broker_memory: Some((file.pos as i32, handle)),
                    },
                )?;
                self.p.introductions.referred[index] = Some(node);
                Ok(n)
            }
            [socket, memory] => {
                let node = intro.referred[index].ok_or(-13i64)?;
                if source.channel != channel.raw()
                    || self.broker_peer(pool, Handle::from_raw(node.channel)) != Some(actor)
                {
                    return Err(-13);
                }
                let guid = referral_accepted(bytes, node.name).ok_or(-13i64)?;
                self.send_link(
                    pool,
                    channel,
                    bytes,
                    [socket, memory],
                    LinkRequest {
                        actor,
                        peer: actor,
                        slot: index * LINKS + RENDERER_COMPOSITOR,
                        side: 0,
                        guid,
                        broker_memory: None,
                    },
                )
            }
            _ => Err(-13),
        }
    }

    fn send_link(
        &mut self,
        pool: &mut UnixSockets,
        channel: Handle,
        bytes: &[u8],
        fds: [i32; 2],
        request: LinkRequest,
    ) -> Result<u64> {
        let LinkRequest {
            actor,
            peer,
            slot,
            side,
            guid,
            broker_memory: extra,
        } = request;
        let intro = &self.p.introductions;
        let socket = self.get(fds[0] as u64)?;
        let file = self.get(fds[1] as u64)?;
        if self.p.owner.pid != owner::PID
            || self.p.display[fds[0] as usize]
            || socket.index != STREAM
            || socket.flags & 0x803 != 0x802
            || file.index != MEMFD
            || file.flags & 3 != 2
        {
            return Err(-13);
        }
        let wl = self.p.wl.as_deref_mut().ok_or(-13i64)?;
        let native = file.pos as i32;
        let (memory, description) = region(wl, native)?;
        if extra.is_some_and(|(_, h)| h == memory) {
            return Err(-13);
        }
        let sides = match intro.links[slot] {
            Some(l)
                if l.memory == memory
                    && l.description == description
                    && l.guid == guid
                    && l.sides & (1 << side) == 0 =>
            {
                l.sides
            }
            None if !intro.reserved(memory)
                && wl.private_link_memory(native).map_err(errno)?
                && !intro.links.iter().flatten().any(|l| l.guid == guid) =>
            {
                0
            }
            _ => return Err(-13),
        };
        let grant = Introduction {
            from: PID,
            actor,
            peer,
            stream: Handle::from_raw(socket.pos),
            side,
            memory,
            description,
        };
        if slot % LINKS == RENDERER_COMPOSITOR {
            pool.check_local_introduction(grant)
        } else {
            pool.check_introduction(grant)
        }
        .map_err(errno)?;
        pool.require_write_room(PID, channel, bytes.len())
            .map_err(errno)?;
        // Browser socketpair initially roots only its local end. Pin the
        // other end before transfer and roll it back on any failed send.
        let existing = broker::socket(wl, socket.pos);
        let endpoint = match existing {
            Some(fd) => {
                wl.set_socket_nonblocking(fd, 0x800).map_err(errno)?;
                fd
            }
            None => wl
                .install_socket(socket.pos, cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC)
                .map_err(errno)?,
        };
        let result = if let Some((first, _)) = extra {
            browser_unix::send_browser_rights(
                pool,
                wl,
                PID,
                channel,
                bytes,
                &[first, endpoint, native],
                browser_unix::Transfer::Referral(socket.pos),
            )
        } else {
            browser_unix::send_browser_rights(
                pool,
                wl,
                PID,
                channel,
                bytes,
                &[endpoint, native],
                browser_unix::Transfer::Introduction(socket.pos),
            )
        };
        let n = match result {
            Err(e) => {
                if existing.is_none()
                    && !matches!(wl.close_display_socket(endpoint).map_err(errno)?,
                    Some(Released::Socket {owner:PID,handle}) if handle==socket.pos)
                {
                    return Err(-5);
                }
                return Err(e);
            }
            Ok(n) => n,
        };
        // No other actor can run between validation and publication under
        // this pool borrow. Only the distinct launch queue has changed.
        if slot % LINKS == RENDERER_COMPOSITOR {
            pool.offer_local_introduction(grant)
        } else {
            pool.offer_introduction(grant)
        }
        .expect("preflighted browser introduction");
        self.p.introductions.links[slot] = Some(Link {
            memory,
            description,
            guid,
            sides: sides | (1 << side),
        });
        report("V5_IPCZ_SEND", actor.into(), peer.into(), socket.pos);
        Ok(n as u64)
    }
}

pub(super) fn accept(
    pool: &mut UnixSockets,
    wl: &mut cyxia_posix::Process<'_>,
    state: &mut Introductions,
    actor: u32,
    guest: usize,
    fds: [i32; 2],
    raw: u64,
) -> Result<u64> {
    let result = (|| {
        if !broker::role(actor.into()) || wl.backend_owner(fds[0]).map_err(errno)? != PID {
            return Err(-13);
        }
        let slot = state.local.iter_mut().find(|s| s.is_none()).ok_or(-13i64)?;
        let flags = wl.flags(fds[0]).map_err(errno)?;
        let (memory, description) = region(wl, fds[1])?;
        pool.accept_introduction(PID, actor, Handle::from_raw(raw), memory, description)
            .map_err(errno)?;
        *slot = Some((guest, raw));
        report("V5_IPCZ_RECV", actor.into(), raw, memory);
        Ok(u64::from(flags))
    })();
    if result.is_err() {
        let endpoint = wl.close_display_socket(fds[0]).map_err(errno)?;
        let region = wl.close_display_memfd(fds[1]).map_err(errno)?;
        for object in [endpoint, region].into_iter().flatten() {
            broker::release_in(pool, object)?;
        }
    }
    result
}
