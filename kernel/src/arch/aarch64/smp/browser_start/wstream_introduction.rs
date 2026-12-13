//! Chromium 158 Linux ipcz broker introductions. Only an authenticated
//! launch link can name a node. Each eligible pair may get one fresh stream
//! and two aliases of a single sealed link-memory description.
use super::super::STREAM;
use super::*;
use cyxia_posix::unix::Introduction;

const BYTES: u32 = 128 << 10;
type Name = [u8; 16];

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
    nodes: [Option<Node>; 3],
    links: [Option<Link>; 2],
    local: [Option<(usize, u64)>; 2],
}

impl Introductions {
    pub(in super::super) const fn new() -> Self {
        Self {
            nodes: [None; 3],
            links: [None; 2],
            local: [None; 2],
        }
    }

    pub(super) fn reserved(&self, memory: u64) -> bool {
        self.links.iter().flatten().any(|l| l.memory == memory)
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
    match (u64::from(a), u64::from(b)) {
        (owner::RENDERER, owner::GRAPHICS) | (owner::GRAPHICS, owner::RENDERER) => Some(0),
        (owner::RENDERER, owner::NETWORK) | (owner::NETWORK, owner::RENDERER) => Some(1),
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

fn invitation(bytes: &[u8]) -> Option<(Name, u8, Name)> {
    let m = packet(bytes, true)?;
    let side = m[48];
    // AcceptIntroduction v1 for a normal peer. Two driver entries,
    // [Transport, SharedBuffer], each owns exactly one handle. The new
    // endpoint is neither a broker nor trusted by its receiver.
    (side <= 1
        && words(m, 48, &[256 | u32::from(side), 0, 0, 1, 72, 0])
        && words(m, 72, &[16, 1, 0, 0])
        && words(m, 88, &[24, 2, 112, 1 << 16, 136, (1 << 16) | 1])
        && words(m, 112, &[24, 16, 8, 0, 1, 1 << 16]))
    .then_some((
        m[32..48].try_into().ok()?,
        side,
        m[168..184].try_into().ok()?,
    ))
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
        let (name, side, guid) = invitation(bytes).ok_or(-13i64)?;
        let intro = &self.p.introductions;
        let source = intro
            .nodes
            .iter()
            .flatten()
            .find(|n| n.actor == actor && n.channel == channel.raw())
            .ok_or(-13i64)?;
        let target = intro
            .nodes
            .iter()
            .flatten()
            .find(|n| n.name == name && n.broker == source.broker)
            .ok_or(-13i64)?;
        let peer = target.actor;
        let slot = role_pair(actor, peer).ok_or(-13i64)?;
        let socket = self.get(fds[0] as u64)?;
        let file = self.get(fds[1] as u64)?;
        if self.p.owner.pid != owner::PID
            || self.mojo_peer(pool, channel) != Some(actor)
            || self.mojo_peer(pool, Handle::from_raw(target.channel)) != Some(peer)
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
        pool.check_introduction(grant).map_err(errno)?;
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
        let result = browser_unix::send_browser_rights(
            pool,
            wl,
            PID,
            channel,
            bytes,
            &[endpoint, native],
            browser_unix::Transfer::Introduction(socket.pos),
        );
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
        pool.offer_introduction(grant)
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
