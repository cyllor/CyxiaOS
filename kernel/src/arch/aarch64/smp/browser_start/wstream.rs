//! Browser-only Wayland display and role-bound Mojo memory files. The guest FD is a locator
//! for a descriptor in the desktop OFD table, never a raw handle from EL0.
//! Incoming compositor memory is read-only and cannot be sent onward.
use super::{Data, Fd, Process, Result, browser_unix, owner, report, shm};
use crate::shared_memory;
#[path = "wstream_broker.rs"]
mod broker;
pub(super) use broker::Broker;
#[path = "wstream_introduction.rs"]
mod introduction;
pub(super) use introduction::Introductions;
#[path = "wstream_trace.rs"]
pub(super) mod trace;
use cyxia_posix::{
    Errno, Released,
    ancillary::{BrowserRights, MAX_RIGHTS, parse_control},
    unix::{Handle, UnixSockets},
};

pub(super) const DISPLAY: &[u8] = b"/run/user/1000/wayland-1";
pub(super) const MEMFD: usize = 1_820_000;
const CLOEXEC: u64 = cyxia_posix::O_CLOEXEC as u64;
const CONTROL: usize = 16 + 4 * MAX_RIGHTS;
const PID: u32 = owner::PID as u32;
const FIXED_SIZE: u32 = cyxia_posix::shared_memory::SEAL_SHRINK
    | cyxia_posix::shared_memory::SEAL_GROW
    | cyxia_posix::shared_memory::SEAL_SEAL;

pub(super) fn display(name: &[u8]) -> Result<u64> {
    if name == DISPLAY { Ok(3) } else { Err(-13) }
}

fn errno(e: Errno) -> i64 {
    -(e as i64)
}

fn display_peer(pool: &UnixSockets, stream: Handle) -> Result<u32> {
    let (name, len) = pool.socket_name(PID, stream, true).map_err(errno)?;
    let peer = pool.peer_credentials(PID, stream).map_err(errno)?;
    if len != DISPLAY.len() + 3
        || &name[2..len - 1] != DISPLAY
        || peer.uid != owner::USER
        || peer.gid != owner::USER
        || peer.pid == 0
        || owner::ACTORS.contains(&u64::from(peer.pid))
    {
        return Err(-13);
    }
    Ok(peer.pid)
}

/// Root incoming SCM_RIGHTS in the native socket collector. A compositor can
/// close its original keymap immediately after sendmsg, before we recvmsg.
pub(super) fn pin_display(data: &mut Data, raw: u64) -> Result<()> {
    if data.owner.pid != owner::PID {
        return Err(-13);
    }
    browser_unix::inspect(|pool| display_peer(pool, Handle::from_raw(raw)))?;
    pin(data, raw)?;
    trace::start(raw);
    Ok(())
}

// The browser and final receiver each root their own endpoint in the
// native OFD collector. This does not authorize traffic during handoff.
pub(super) fn pin_mojo(data: &mut Data, raw: u64) -> Result<()> {
    let pid = data.owner.pid;
    if !(matches!(pid, owner::PID | owner::GRAPHICS | owner::NETWORK) || owner::renderer(pid)) {
        return Err(-13);
    }
    browser_unix::inspect(|pool| {
        let handle = Handle::from_raw(raw);
        let (_, len) = pool.socket_name(pid as u32, handle, true).map_err(errno)?;
        let peer = pool.peer_credentials(pid as u32, handle).map_err(errno)?;
        if len != 2 || peer.pid != PID || peer.uid != owner::USER || peer.gid != owner::USER {
            return Err(-13);
        }
        Ok(())
    })?;
    if data.wl.is_none() && pid != owner::PID {
        let index = owner::ACTORS.iter().position(|&n| n == pid).ok_or(-13i64)?;
        data.wl = Some(browser_unix::exec_ofds(index, pid as u32, owner::USER)?);
    }
    pin(data, raw)
}

fn pin(data: &mut Data, raw: u64) -> Result<()> {
    let wl = data.wl.as_deref_mut().ok_or(-13i64)?;
    if broker::socket(wl, raw).is_some() {
        return Err(-17);
    }
    wl.install_socket(raw, cyxia_posix::O_CLOEXEC)
        .map_err(errno)?;
    Ok(())
}

pub(super) fn close_stream(data: &mut Data, raw: u64) -> Result<()> {
    let pid = data.owner.pid as u32;
    if let Some(wl) = data.wl.as_deref_mut()
        && let Some(i) = broker::socket(wl, raw)
    {
        let backend = wl.backend_owner(i).map_err(errno)?;
        if backend != pid {
            if backend == PID && broker::role(pid.into()) {
                data.introductions.detach(raw)?;
            } else if pid != PID || !broker::role(backend.into()) {
                return Err(-13);
            }
            // Relinquish only the receiver's holder. The backend root
            // survives until the last native OFD, including a queued right.
            browser_unix::close(pid, raw)?;
        }
        match wl.close_display_socket(i).map_err(errno)? {
            Some(Released::Socket { owner, handle }) if owner == backend && handle == raw => {
                trace::stop(raw);
                return browser_unix::close(owner, raw);
            }
            None => return Ok(()),
            _ => return Err(-5),
        }
    }
    browser_unix::close(pid, raw)
}

fn release(object: Option<Released>) -> Result<()> {
    match object {
        None => Ok(()),
        Some(Released::Memfd { handle }) => {
            shared_memory::release_description(handle).map_err(errno)
        }
        _ => Err(-5),
    }
}

fn close(data: &mut Data, fd: usize, native: i32) -> Result<()> {
    let object = data
        .wl
        .as_deref_mut()
        .ok_or(-13i64)?
        .close_display_memfd(native)
        .map_err(errno)?;
    data.fd[fd] = None;
    release(object)
}

pub(super) fn finish(data: &mut Data) -> Result<()> {
    for i in 0..data.fd.len() {
        if let Some(f) = data.fd[i]
            && f.index == MEMFD
        {
            close(data, i, f.pos as i32)?;
        }
    }
    if data.owner.pid != owner::PID
        && let Some(wl) = data.wl.take()
    {
        browser_unix::return_exec(wl)?;
    }
    Ok(())
}

pub(super) fn launch_fd(pid: u64) -> u64 {
    if owner::renderer(pid) {
        super::ipc::FORK_MOJO
    } else {
        5
    }
}
fn exec_files(pid: u64) -> [usize; 2] {
    if pid == owner::CHILD || owner::renderer(pid) {
        super::ipc::FORK_FILES
    } else {
        [6, 10]
    }
}

// Chromium 158's field-trial allocator and pseudonymization salt sizes.
const EXEC_BYTES: [u64; 2] = [256 << 10, core::mem::size_of::<u32>() as u64];

/// Read-only field-trial and pseudonymization salt files
/// must originate in the browser; a compositor's keymap cannot be forwarded.
pub(super) fn check_files(data: &Data, files: [u64; 2]) -> Result<()> {
    if data.owner.pid != owner::PID
        && !(data.owner.pid == owner::CHILD && files == exec_files(owner::CHILD).map(|n| n as u64))
    {
        return Err(-13);
    }
    let mut identities = [(0, 0); 2];
    for (i, fd) in files.into_iter().enumerate() {
        let slot = fd as usize;
        let f = data.fd.get(slot).copied().flatten().ok_or(-9i64)?;
        if data.display[slot] || f.flags & 3 != 0 {
            return Err(-13);
        }
        let identity = if f.index == MEMFD {
            let wl = data.wl.as_deref().ok_or(-13i64)?;
            let native = f.pos as i32;
            if wl.backend_owner(native).map_err(errno)? != PID {
                return Err(-13);
            }
            let (handle, _, flags) = wl.memfd_position(native, false).map_err(errno)?;
            let info = shared_memory::info(handle).map_err(errno)?;
            if flags & 3 != f.flags as u32 & 3
                || info.size as u64 != EXEC_BYTES[i]
                || info.seals & FIXED_SIZE != FIXED_SIZE
            {
                return Err(-13);
            }
            (MEMFD, handle)
        } else {
            if data.descriptions[slot] == 0
                || !data.store.exportable(f.index)
                || data.store.size(f.index) != EXEC_BYTES[i]
            {
                return Err(-13);
            }
            (f.index, 0)
        };
        if identities[..i].contains(&identity) {
            return Err(-13);
        }
        identities[i] = identity;
    }
    Ok(())
}

/// Import the already checked launch pair into a stopped role. No integer
/// inside the user launch request is ever interpreted as a physical address.
pub(super) fn import_files(child: &mut Data, parent: &Data, files: [u64; 2]) -> Result<()> {
    let pid = child.owner.pid;
    if !(matches!(
        (parent.owner.pid, pid),
        (owner::PID, owner::GRAPHICS | owner::NETWORK | owner::CHILD)
    ) || (parent.owner.pid == owner::CHILD && owner::renderer(pid)))
        || child.wl.is_some()
        || exec_files(pid)
            .iter()
            .any(|&i| child.fd[i].is_some() || child.display[i] || child.descriptions[i] != 0)
    {
        return Err(-13);
    }
    check_files(parent, files)?;
    let sources = files.map(|fd| parent.fd[fd as usize].unwrap());
    let memory = sources.map(|f| (f.index == MEMFD).then_some(f.pos as i32));
    let ram = sources.map(|f| (f.index != MEMFD).then_some(f.index));
    let mut store = shm::Store::new();
    store.import_from(&parent.store, ram)?;
    if memory.iter().any(Option::is_some) {
        let source = parent.wl.as_deref().ok_or(-13i64)?;
        let index = owner::ACTORS.iter().position(|&n| n == pid).ok_or(-13i64)?;
        let wl = browser_unix::exec_ofds(index, pid as u32, owner::USER)?;
        if let Err(error) = wl.inherit_browser_memfds(source, memory, PID) {
            browser_unix::return_exec(wl)?;
            return Err(errno(error));
        }
        child.wl = Some(wl);
    }
    child.store = store;
    for (i, dest) in exec_files(pid).into_iter().enumerate() {
        let mut f = sources[i];
        if f.index == MEMFD {
            f.pos = i as u64;
        } else {
            child.descriptions[dest] = parent.descriptions[files[i] as usize];
        }
        f.flags &= 3;
        child.fd[dest] = Some(f);
    }
    Ok(())
}

pub(super) fn abort_files(child: &mut Data) -> Result<()> {
    if !(matches!(
        child.owner.pid,
        owner::CHILD | owner::GRAPHICS | owner::NETWORK
    ) || owner::renderer(child.owner.pid))
    {
        return Err(-13);
    }
    finish(child)?;
    for fd in exec_files(child.owner.pid) {
        child.fd[fd] = None;
        child.descriptions[fd] = 0;
    }
    child.store = shm::Store::new();
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Control {
    address: u64,
    size: usize,
    peer: u32,
    display: bool,
    broker: bool,
    cloexec: bool,
}

impl Process<'_> {
    fn mojo_peer(&self, pool: &UnixSockets, stream: Handle) -> Option<u32> {
        let actor = self.p.owner.pid;
        let (peer, remote) = pool.mojo_peer(PID, actor as u32, stream).ok()?;
        let role = if actor == owner::PID {
            u64::from(peer)
        } else if peer == PID && self.p.owner.mojo_handle() == Some(stream.raw()) {
            actor
        } else {
            return None;
        };
        if !(matches!(role, owner::GRAPHICS | owner::NETWORK) || owner::renderer(role)) {
            return None;
        }
        self.p
            .wl
            .as_deref()?
            .browser_pair_pinned(stream.raw(), peer, remote.raw())
            .then_some(peer)
    }

    pub(super) fn wayland_control(
        &mut self,
        pool: &UnixSockets,
        stream: Handle,
        header: &[u8; 56],
        writing: bool,
        flags: u64,
        display: bool,
    ) -> Result<Option<Control>> {
        let address = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let size = u64::from_le_bytes(header[40..48].try_into().unwrap()) as usize;
        let (peer, broker) = if display {
            if self.p.owner.pid != owner::PID || self.p.wl.is_none() {
                return Err(-13);
            }
            (display_peer(pool, stream)?, false)
        } else if let Some(pid) = self.mojo_peer(pool, stream) {
            (pid, false)
        } else if let Some(pid) = self.broker_peer(pool, stream) {
            (pid, true)
        } else if let Some(pid) = self.direct_peer(pool, stream)? {
            (pid, false)
        } else if writing && size != 0 {
            report(
                "V5_MOJO_UNBOUND",
                self.p.owner.pid,
                stream.raw(),
                size as u64,
            );
            return Err(-95);
        } else {
            // Byte-only stream I/O refuses queued tickets without dequeue.
            return Ok(None);
        };
        if writing && size > MAX_RIGHTS * 24 {
            return Err(-22);
        }
        if !writing && size != 0 {
            self.writable(address, size.min(CONTROL))?;
        }
        Ok(Some(Control {
            address,
            size,
            peer,
            display,
            broker,
            cloexec: flags & 0x4000_0000 != 0,
        }))
    }

    // The browser's font service opens an immutable package asset. Send
    // a sealed snapshot with the same bytes, no directory or file authority.
    fn send_font(
        &mut self,
        pool: &mut UnixSockets,
        stream: Handle,
        payload: &[u8],
        font: &[u8],
    ) -> Result<u64> {
        use cyxia_posix::shared_memory::{SEAL_SEAL, SEAL_WRITE};
        let destination = u64::from(self.mojo_peer(pool, stream).ok_or(-13i64)?);
        if self.p.owner.pid != owner::PID || !owner::renderer(destination) {
            return Err(-13);
        }
        let wl = self.p.wl.as_deref_mut().ok_or(-13i64)?;
        let owner = cyxia_kernel_core::grants::Owner {
            task: cyxia_contracts::TaskId::new(PID).map_err(|_| -13i64)?,
            generation: cyxia_contracts::Generation::new(1).map_err(|_| -13i64)?,
        };
        let handle = shared_memory::create(owner, true).map_err(errno)?;
        let prepare = (|| {
            if shared_memory::write(handle, 0, font).map_err(errno)? != font.len() {
                return Err(-5);
            }
            shared_memory::add_seals(handle, FIXED_SIZE | SEAL_WRITE | SEAL_SEAL).map_err(errno)?;
            wl.install_memfd(handle, CLOEXEC as u32).map_err(errno)
        })();
        let writable = match prepare {
            Ok(fd) => fd,
            Err(e) => {
                shared_memory::release_description(handle).map_err(errno)?;
                return Err(e);
            }
        };
        let reader = wl.reopen_browser_memfd(writable).map_err(errno);
        release(wl.close_display_memfd(writable).map_err(errno)?)?;
        let fd = reader?;
        let sent = browser_unix::send_browser_rights(
            pool,
            wl,
            PID,
            stream,
            payload,
            &[fd],
            browser_unix::Transfer::Memfds,
        );
        release(wl.close_display_memfd(fd).map_err(errno)?)?;
        let n = sent?;
        report("V5_FONT_SEND", owner::PID, destination, font.len() as u64);
        Ok(n as u64)
    }

    pub(super) fn wayland_send(
        &mut self,
        pool: &mut UnixSockets,
        stream: Handle,
        control: Control,
        bytes: &[u8],
    ) -> Result<u64> {
        macro_rules! wl_deny {
            ($code:expr) => {{
                report(
                    "V5_WL_DENY",
                    $code as u64,
                    control.size as u64,
                    u64::from(control.peer),
                );
                return Err(-13);
            }};
        }
        let actor = self.p.owner.pid as u32;
        if control.size == 0 {
            let n = pool.write(actor, stream, bytes).map_err(errno)?;
            if control.display {
                trace::observe(stream.raw(), true, &bytes[..n], &[]);
            }
            return Ok(n as u64);
        }
        report(
            "V5_WL_TRY",
            control.size as u64,
            bytes.len() as u64,
            u64::from(control.display),
        );
        let mut wire = [0; MAX_RIGHTS * 24];
        self.read(control.address, &mut wire[..control.size])?;
        let (mut fds, count) = parse_control(&wire[..control.size]).map_err(errno)?;
        let launch = !control.display && !control.broker && actor == PID;
        if launch && count == 1 && owner::renderer(u64::from(control.peer)) {
            let source = self.get(fds[0] as u64)?;
            if let Some(font) = self.font_bytes(source)? {
                return self.send_font(pool, stream, bytes, font);
            }
        }
        let renderer = cfg!(feature = "v0303-browser-wayland-chrome-selftest")
            && actor == PID
            && owner::renderer(u64::from(control.peer))
            && !control.display;
        if renderer
            && ((control.broker && count == 3) || (launch && count == 2 && bytes.len() == 208))
        {
            return self.refer_renderer(pool, stream, control.peer, bytes, &fds[..count]);
        }
        if (launch || (control.broker && renderer))
            && count == 2
            && self.get(fds[0] as u64)?.index == super::STREAM
        {
            return self.introduce(pool, stream, control.peer, bytes, [fds[0], fds[1]]);
        }
        if !control.display && !control.broker && control.peer == PID && count == 1 {
            let f = self.get(fds[0] as u64)?;
            if f.index == super::STREAM {
                return self.offer_broker(pool, stream, f, bytes);
            }
        }
        if control.broker && actor != PID {
            wl_deny!(1);
        }
        let wl = match self.p.wl.as_deref() {
            Some(wl) => wl,
            None => wl_deny!(2),
        };
        let mut sizes = [0; MAX_RIGHTS];
        let mut transfer = browser_unix::Transfer::Memfds;
        for (i, fd) in fds[..count].iter_mut().enumerate() {
            let f = self.get(*fd as u64)?;
            // Only the GPU's live, display-bound canvas can make a second
            // hop. A numeric descriptor or a dup carries no new provenance.
            if f.index != MEMFD {
                if !control.display {
                    report("V5_MOJO_DENY", u64::from(actor), *fd as u64, f.index as u64);
                }
                wl_deny!(3);
            }
            let pos = match wl.memfd_position(f.pos as i32, false) {
                Ok(v) => v,
                Err(e) => {
                    report("V5_WL_ERR", 20, control.size as u64, f.index as u64);
                    return Err(-(e as i64));
                }
            };
            let (handle, _, flags) = pos;
            if self.p.introductions.reserved(handle) {
                wl_deny!(4);
            }
            let info = shared_memory::info(handle).map_err(errno)?;
            let backend = wl.backend_owner(f.pos as i32).map_err(errno)?;
            if backend != actor {
                if !control.display
                    || actor != PID
                    || count != 1
                    || u64::from(backend) != owner::GRAPHICS
                {
                    wl_deny!(5);
                }
                let channel = wl
                    .canvas_channel(f.pos as i32, stream.raw())
                    .map_err(errno)?;
                let peer_matches = self.mojo_peer(pool, Handle::from_raw(channel)) == Some(backend);
                let mapped = self.gpu_canvas_mapped(handle, info.size as u64);
                let prefix = trace::canvas_prefix(stream.raw(), bytes, info.size as u32);
                let canvas_diag = u64::from(peer_matches)
                    | (u64::from(info.description) << 1)
                    | (info.mappings as u64) << 2
                    | (info.writable_mappings as u64) << 4
                    | (u64::from(info.seals) << 8)
                    | (u64::from(mapped) << 24)
                    | (u64::from(prefix.is_some()) << 25);
                report("V5_WL_CANVAS", canvas_diag, info.size as u64, handle);
                let Some(required) = prefix else {
                    // Only header metadata. Never dump a client payload.
                    let header = |i: usize| bytes.get(i..i + 4)
                        .map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()) as u64);
                    report("V5_WL_PREFIX", bytes.len() as u64, header(0), header(4));
                    wl_deny!(6);
                };
                if !peer_matches
                    || !info.description
                    || info.mappings != 1
                    || info.writable_mappings != 1
                    || info.seals != FIXED_SIZE
                    || !mapped
                {
                    wl_deny!(6);
                }
                // Reserve all leading destroys atomically together with both
                // allocation requests before staging the one-use SCM_RIGHTS.
                pool.require_write_room(actor, stream, required)
                    .map_err(errno)?;
                transfer = browser_unix::Transfer::Canvas(backend);
            }
            if flags & 3 != f.flags as u32 & 3
                || (control.display && flags & 3 != 2)
                || (!control.display && (info.size == 0 || info.seals & FIXED_SIZE != FIXED_SIZE))
            {
                wl_deny!(7);
            }
            sizes[i] = info.size as u32;
            *fd = f.pos as i32;
        }
        if launch && count == 1 && bytes.len() == 184 {
            pool.require_write_room(actor, stream, bytes.len())
                .map_err(errno)?;
        }
        let n = browser_unix::send_browser_rights(
            pool,
            wl,
            actor,
            stream,
            bytes,
            &fds[..count],
            transfer,
        )?;
        if launch && count == 1 && n == bytes.len() {
            self.note_greeting(stream, control.peer, fds[0], bytes);
        }
        if control.display {
            report("V5_WL_SEND", PID as u64, count as u64, n as u64);
            trace::observe(stream.raw(), true, &bytes[..n], &sizes[..count]);
        } else {
            report(
                "V5_MOJO_SEND",
                u64::from(actor),
                u64::from(control.peer),
                count as u64,
            );
        }
        Ok(n as u64)
    }

    pub(super) fn wayland_receive(
        &mut self,
        pool: &mut UnixSockets,
        stream: Handle,
        control: Control,
        header: u64,
        bytes: &mut [u8],
    ) -> Result<usize> {
        // Reserve the guest prefix in order before the non-interleaved commit.
        // The real OFD allocator can further shorten it. Linux reports any
        // missing descriptors with MSG_CTRUNC, releasing the excess references.
        let mut slots = [0; MAX_RIGHTS];
        let mut limit = 0;
        let mut first = 3;
        for slot in slots.iter_mut().take(control.size.saturating_sub(16) / 4) {
            let Ok(fd) = self.free(first) else { break };
            *slot = fd;
            first = fd + 1;
            limit += 1;
        }
        let actor = self.p.owner.pid as u32;
        // Plain ipcz messages may precede a referral in one recvmsg. Match
        // only the complete write carrying this ticket, never a byte suffix.
        let referral_range = if cfg!(feature = "v0303-browser-wayland-chrome-selftest")
            && actor == PID
            && owner::renderer(u64::from(control.peer))
            && !control.broker
        {
            pool.next_rights_range(actor, stream).map_err(errno)?
        } else {
            None
        };
        let (n, ticket) = pool.read_message(actor, stream, bytes).map_err(errno)?;
        let mut result = [0; 12];
        if let Some(ticket) = ticket {
            let broker_payload = referral_range.and_then(|r| bytes[..n].get(r));
            let wl = self.p.wl.as_deref_mut().ok_or(-13i64)?;
            let offer = actor == PID && !control.display && !control.broker;
            let route = if offer {
                BrowserRights::Broker
            } else if control.peer == PID && !control.display && !control.broker {
                BrowserRights::Introduction
            } else if cfg!(feature = "v0303-browser-wayland-chrome-selftest")
                && control.peer == PID
                && control.broker
                && owner::renderer(u64::from(actor))
            {
                BrowserRights::Referral
            } else {
                BrowserRights::Memory
            };
            let received = browser_unix::receive_browser_rights(
                wl,
                ticket,
                control.peer,
                limit,
                control.cloexec,
                route,
            )?;
            let mut wire = [0; CONTROL];
            // Accept a three-handle referral's socket before exposing either
            // memory FD. A failed grant must release the preceding memfd too.
            let referral = route == BrowserRights::Referral
                && received.count == 3
                && wl.socket(received.fds[1]).map_err(errno)?.is_some();
            for index in 0..received.count {
                let i = if referral { [1, 0, 2][index] } else { index };
                let fd = slots[i];
                let native = received.fds[i];
                let cloexec = if control.cloexec { CLOEXEC } else { 0 };
                let f = if let Some(raw) = wl.socket(native).map_err(errno)? {
                    if matches!(route, BrowserRights::Introduction | BrowserRights::Referral) {
                        let flags = introduction::accept(
                            pool,
                            wl,
                            &mut self.p.introductions,
                            actor,
                            fd,
                            [native, received.fds[i + 1]],
                            raw,
                        );
                        if flags.is_err()
                            && referral
                            && let Some(object) =
                                wl.close_display_memfd(received.fds[0]).map_err(errno)?
                        {
                            broker::release_in(pool, object)?;
                        }
                        let flags = flags?;
                        Fd {
                            index: super::STREAM,
                            pos: raw,
                            flags: flags | cloexec,
                        }
                    } else {
                        let fd = broker::accept(pool, wl, native, raw, control.peer, cloexec)?;
                        if let Some(payload) = broker_payload {
                            if payload.len() != n {
                                report("V5_BROKER_BATCH", raw, n as u64, payload.len() as u64);
                            }
                            self.p.introductions.note_broker(control.peer, raw, payload);
                        }
                        fd
                    }
                } else {
                    let (_, _, flags) = wl.memfd_position(native, false).map_err(errno)?;
                    if offer && u64::from(control.peer) == owner::GRAPHICS {
                        let mut displays = self.p.fd.iter().zip(self.p.display.iter()).filter_map(
                            |(f, &display)| {
                                f.filter(|f| display && f.index == super::STREAM)
                                    .map(|f| f.pos)
                            },
                        );
                        let target = match (displays.next(), displays.next()) {
                            (Some(raw), None) => raw,
                            _ => 0,
                        };
                        wl.bind_canvas(native, stream.raw(), target)
                            .map_err(errno)?;
                    }
                    let mode = if control.display {
                        0
                    } else {
                        u64::from(flags & 3)
                    };
                    Fd {
                        index: MEMFD,
                        pos: native as u64,
                        flags: mode | cloexec,
                    }
                };
                self.p.fd[fd] = Some(f);
                wire[16 + 4 * i..20 + 4 * i].copy_from_slice(&(fd as i32).to_le_bytes());
            }
            for object in received.released.into_iter().flatten() {
                broker::release_in(pool, object)?;
            }
            if received.count != 0 {
                let len = 16 + received.count * 4;
                let space = ((len + 7) & !7).min(control.size);
                wire[..8].copy_from_slice(&(len as u64).to_le_bytes());
                wire[8..12].copy_from_slice(&1i32.to_le_bytes());
                wire[12..16].copy_from_slice(&1i32.to_le_bytes());
                self.write(control.address, &wire[..space])?;
                result[..8].copy_from_slice(&(space as u64).to_le_bytes());
            }
            if received.truncated {
                result[8..].copy_from_slice(&8u32.to_le_bytes());
            }
            if control.display {
                report(
                    "V5_WL_RECV",
                    u64::from(control.peer),
                    received.count as u64,
                    n as u64,
                );
            } else {
                report(
                    "V5_MOJO_RECV",
                    u64::from(actor),
                    u64::from(control.peer),
                    received.count as u64,
                );
            }
        }
        self.write(header + 8, &[0; 4])?;
        self.write(header + 40, &result)?;
        Ok(n)
    }

    pub(super) fn wayland_memfd(&self, fd: u64) -> Result<(u64, bool)> {
        let f = self.get(fd)?;
        if !(matches!(
            self.p.owner.pid,
            owner::PID | owner::GRAPHICS | owner::NETWORK
        ) || owner::renderer(self.p.owner.pid))
            || f.index != MEMFD
        {
            return Err(-13);
        }
        let wl = self.p.wl.as_deref().ok_or(-13i64)?;
        let (handle, _, flags) = wl.memfd_position(f.pos as i32, false).map_err(errno)?;
        Ok((handle, f.flags & 3 == 2 && flags & 3 == 2))
    }

    pub(super) fn wayland_fd(&mut self, n: u64, r: &[u64; 31]) -> Option<Result<u64>> {
        if n == 56
            && (self.p.owner.pid == owner::PID
                || (cfg!(feature = "v0303-browser-wayland-chrome-selftest")
                    && self.p.owner.pid == owner::GRAPHICS
                    && self.admitted()))
        {
            let mut path = [0; 288];
            let len = self.path(r[1], &mut path).ok()?;
            let fd = path[..len].strip_prefix(b"/proc/self/fd/")?;
            return Some(self.wayland_reopen(fd, r[2]));
        }
        if n == 279 {
            return Some(self.wayland_create(r[0], r[1]));
        }
        if !matches!(n, 23 | 25 | 46 | 47 | 57 | 62 | 63 | 64 | 67 | 68 | 79 | 80) {
            return None;
        }
        let f = self.get(r[0]).ok()?;
        if f.index == super::STREAM && n == 25 && r[1] == 4 {
            return self.set_stream_flags(r[0], f.pos, r[2]);
        }
        if f.index != MEMFD {
            return None;
        }
        if n == 79 {
            const AT_EMPTY_PATH: u64 = 0x1000;
            const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
            if r[3] & AT_EMPTY_PATH == 0 {
                return None;
            }
            let mut first = [0];
            if let Err(e) = self.read(r[1], &mut first) {
                return Some(Err(e));
            }
            if first[0] != 0 {
                return None;
            }
            if r[3] & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
                return Some(Err(-22));
            }
        }
        Some(self.wayland_file(n, r, f))
    }

    /// Chromium creates kWritable memory with a separate read-only OFD.
    /// This is not a general procfs open: only our sealed, locally writable
    /// region is admitted and the resulting description cannot gain write.
    fn wayland_reopen(&mut self, name: &[u8], flags: u64) -> Result<u64> {
        if flags != CLOEXEC || name.is_empty() || name.len() > 3 || name[0] == b'0' {
            return Err(-13);
        }
        let mut fd = 0;
        for &digit in name {
            if !digit.is_ascii_digit() {
                return Err(-13);
            }
            fd = fd * 10 + u64::from(digit - b'0');
        }
        let f = self.get(fd)?;
        let (handle, writable) = self.wayland_memfd(fd)?;
        let info = shared_memory::info(handle).map_err(errno)?;
        if !writable || info.size == 0 || info.seals & FIXED_SIZE != FIXED_SIZE {
            return Err(-13);
        }
        let target = self.free(3)?;
        let native = self
            .p
            .wl
            .as_deref_mut()
            .ok_or(-13i64)?
            .reopen_browser_memfd(f.pos as i32)
            .map_err(errno)?;
        self.p.fd[target] = Some(Fd {
            index: MEMFD,
            pos: native as u64,
            flags: CLOEXEC,
        });
        Ok(target as u64)
    }

    fn wayland_create(&mut self, name: u64, flags: u64) -> Result<u64> {
        // Chromium probes syscall availability with deliberately invalid flags.
        if flags & !3 != 0 {
            return Err(-22);
        }
        if self.p.wl.is_none() {
            return Err(-13);
        }
        let actor = self.p.owner.pid;
        if actor == owner::PID {
            for i in 0..250 {
                let mut ch = [0];
                self.read(name.checked_add(i).ok_or(-14i64)?, &mut ch)?;
                if ch[0] == 0 {
                    break;
                }
                if i == 249 {
                    return Err(-22);
                }
            }
        } else {
            const REGION: &[u8] = b"shared-memory-region\0";
            if !self.admitted() || flags != 3 {
                return Err(-13);
            }
            let mut actual = [0; REGION.len()];
            self.read(name, &mut actual)?;
            if actual != REGION {
                return Err(-13);
            }
        }
        let fd = self.free(3)?;
        // Same task and generation installed by the one-boot browser registration.
        let owner = cyxia_kernel_core::grants::Owner {
            task: cyxia_contracts::TaskId::new(actor as u32).map_err(|_| -13i64)?,
            generation: cyxia_contracts::Generation::new(1).map_err(|_| -13i64)?,
        };
        let wl = self.p.wl.as_deref_mut().ok_or(-13i64)?;
        let handle = shared_memory::create(owner, flags & 2 != 0)
            .map_err(errno)
            .inspect_err(|e| report("V5_MEMFD_ERROR", actor, fd as u64, e.unsigned_abs()))?;
        let cloexec = if flags & 1 != 0 { CLOEXEC } else { 0 };
        #[cfg(feature = "fusion-chromium-internet")]
        {
            let index = cyxia_posix::shared_memory::slot_index(handle);
            if matches!(index, 128 | 256 | 384) {
                report("V5_MEMFD_GROW", actor, fd as u64, index as u64);
            }
        }
        let native = match wl.install_memfd(handle, cloexec as u32) {
            Ok(v) => v,
            Err(e) => {
                shared_memory::release_description(handle).map_err(errno)?;
                return Err(errno(e));
            }
        };
        self.p.fd[fd] = Some(Fd {
            index: MEMFD,
            pos: native as u64,
            flags: cloexec | 2,
        });
        Ok(fd as u64)
    }

    fn wayland_file(&mut self, n: u64, r: &[u64; 31], f: Fd) -> Result<u64> {
        let (a, b, c, d) = (r[0], r[1], r[2], r[3]);
        let native = f.pos as i32;
        // A Zygote can relinquish an escrowed descriptor after handoff
        // without ever gaining access to the file's contents.
        if n == 57 {
            close(self.p, a as usize, native)?;
            self.unwatch(a);
            return Ok(0);
        }
        let (handle, writable) = self.wayland_memfd(a)?;
        let local = || {
            self.p
                .wl
                .as_deref()
                .is_some_and(|wl| wl.backend_owner(native) == Ok(self.p.owner.pid as u32))
        };
        match n {
            23 | 25 if n == 23 || matches!(b, 0 | 1030) => {
                let first = if n == 23 { 3 } else { c.max(3) };
                if first >= self.p.fd.len() as u64 {
                    return Err(-22);
                }
                let fd = self.free(first as usize)?;
                let cloexec = n == 25 && b == 1030;
                let inner = self
                    .p
                    .wl
                    .as_deref_mut()
                    .ok_or(-13i64)?
                    .dup_from(native, 0, cloexec)
                    .map_err(errno)?;
                self.p.fd[fd] = Some(Fd {
                    index: MEMFD,
                    pos: inner as u64,
                    flags: (f.flags & !CLOEXEC) | if cloexec { CLOEXEC } else { 0 },
                });
                Ok(fd as u64)
            }
            25 => match b {
                1 => Ok(u64::from(f.flags & CLOEXEC != 0)),
                2 if c <= 1 => {
                    self.p
                        .wl
                        .as_deref_mut()
                        .ok_or(-13i64)?
                        .set_close_on_exec(native, c != 0)
                        .map_err(errno)?;
                    self.p.fd[a as usize] = Some(Fd {
                        flags: (f.flags & !CLOEXEC) | (c * CLOEXEC),
                        ..f
                    });
                    Ok(0)
                }
                3 => Ok(f.flags & !CLOEXEC),
                1033 if writable
                    && local()
                    && (self.p.owner.pid == owner::PID || c == u64::from(FIXED_SIZE)) =>
                {
                    shared_memory::add_seals(handle, u32::try_from(c).map_err(|_| -22i64)?)
                        .map_err(errno)?;
                    Ok(0)
                }
                1034 => Ok(shared_memory::info(handle).map_err(errno)?.seals as u64),
                _ => Err(-22),
            },
            46 | 47 => {
                if !writable || !local() {
                    return Err(-13);
                }
                let length = if n == 46 {
                    b
                } else {
                    if b != 0 || d == 0 || c > i64::MAX as u64 {
                        return Err(-22);
                    }
                    let end = c.checked_add(d).ok_or(-22i64)?;
                    end.max(shared_memory::info(handle).map_err(errno)?.size as u64)
                };
                if length > i64::MAX as u64 {
                    return Err(-22);
                }
                shared_memory::resize(handle, length as usize).map_err(errno)
                    .inspect_err(|e| report("V5_RESIZE_ERR", self.p.owner.pid, length, e.unsigned_abs()))?;
                Ok(0)
            }
            62 => {
                let wl = self.p.wl.as_deref_mut().ok_or(-13i64)?;
                let base = match c {
                    0 => 0,
                    1 => wl.memfd_position(native, false).map_err(errno)?.1,
                    2 => shared_memory::info(handle).map_err(errno)?.size as u64,
                    _ => return Err(-22),
                };
                let offset = base
                    .checked_add_signed(b as i64)
                    .filter(|v| *v <= i64::MAX as u64)
                    .ok_or(-22i64)?;
                wl.set_memfd_position(native, offset).map_err(errno)?;
                Ok(offset)
            }
            63 | 64 | 67 | 68 => {
                let write = matches!(n, 64 | 68);
                if write && !writable {
                    return Err(-13);
                }
                let (_, current, flags) = self
                    .p
                    .wl
                    .as_deref()
                    .ok_or(-13i64)?
                    .memfd_position(native, write)
                    .map_err(errno)?;
                let mut offset = if n >= 67 { d } else { current };
                if offset > i64::MAX as u64 {
                    return Err(-22);
                }
                if write && flags & cyxia_posix::O_APPEND != 0 {
                    offset = shared_memory::info(handle).map_err(errno)?.size as u64;
                }
                let mut bytes = [0; 4096];
                let count = bytes.len().min(c as usize);
                let done = if write {
                    self.read(b, &mut bytes[..count])?;
                    shared_memory::write(handle, offset as usize, &bytes[..count]).map_err(errno)?
                } else {
                    let got = shared_memory::read(handle, offset as usize, &mut bytes[..count])
                        .map_err(errno)?;
                    self.write(b, &bytes[..got])?;
                    got
                };
                if n < 67 {
                    self.p
                        .wl
                        .as_deref_mut()
                        .ok_or(-13i64)?
                        .set_memfd_position(native, offset + done as u64)
                        .map_err(errno)?;
                }
                Ok(done as u64)
            }
            79 | 80 => {
                let size = shared_memory::info(handle).map_err(errno)?.size as u64;
                let mut stat = [0; 128];
                for (i, v) in [
                    (0, 1),
                    (8, (1u64 << 63) | handle),
                    (48, size),
                    (64, size.div_ceil(512)),
                ] {
                    stat[i..i + 8].copy_from_slice(&v.to_le_bytes());
                }
                for (i, v) in [
                    (16, 0o100600u32),
                    (24, owner::USER),
                    (28, owner::USER),
                    (56, 4096),
                ] {
                    stat[i..i + 4].copy_from_slice(&v.to_le_bytes());
                }
                self.write(if n == 79 { c } else { b }, &stat)?;
                Ok(0)
            }
            _ => Err(-38),
        }
    }
}
