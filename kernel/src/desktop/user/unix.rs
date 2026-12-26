//! Foreground-owned local socket pool. AI decides ordinary object admission;
//! generation/owner/path/capacity enforcement remains a kernel mechanism.
use cyxia_posix::{
    Errno, epoll,
    unix::{Handle, Ready, UnixSockets},
};
#[cfg(feature = "fusion-chromium-internet")]
static mut SOCKETS: UnixSockets =
    UnixSockets::with_provider::<crate::user_heap::socket_pages::SocketFrames>();
#[cfg(not(feature = "fusion-chromium-internet"))]
static mut SOCKETS: UnixSockets = UnixSockets::new();
#[cfg(target_arch = "x86_64")]
pub(super) fn set_boot_limits(endpoints: usize, connections: usize) -> Result<(), Errno> {
    // Initialization runs on CPU0 before any process can acquire an endpoint.
    unsafe { (&mut *core::ptr::addr_of_mut!(SOCKETS)).set_boot_limits(endpoints, connections) }
}
#[cfg(feature = "cosmic-workspace-applets-v1")]
const ADMISSION_MODEL: u64 = cyxia_ai_runtime::COSMIC_UNIX_MODEL_ID;
#[cfg(not(feature = "cosmic-workspace-applets-v1"))]
const ADMISSION_MODEL: u64 = 8193;
#[cfg(feature = "cosmic-workspace-applets-v1")]
const _: () =
    assert!(cyxia_posix::unix::ENDPOINTS >= cyxia_ai_runtime::COSMIC_UNIX_MODEL_CAPACITY as usize);

pub(super) fn status(out: &mut impl core::fmt::Write) {
    // CPU0 snapshot only: reading counters must not sample epoll or clear wakes.
    let capacity = unsafe { (&*core::ptr::addr_of!(SOCKETS)).capacity() };
    #[cfg(feature = "fusion-chromium-internet")]
    {
        let (pages, peak, refused) = crate::user_heap::socket_pages::stats();
        writeln!(out, "UNIX_PAGES live={pages} peak={peak} refused={refused} backing=FRAME_POOL\r").unwrap();
    }
    let backing = if cfg!(feature = "fusion-chromium-internet") { "FRAME_POOL" } else { "BOOTSTRAP" };
    writeln!(out, "UNIX_POOL endpoints={} free_endpoints={} connections={} free_connections={} free_bindings={} backing={backing}\r",
        capacity.endpoints, capacity.free_endpoints,
        capacity.connections, capacity.free_connections, capacity.free_bindings).unwrap();
}

pub(super) fn with<T>(f: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>) -> Result<T, Errno> {
    let result = observe_with(f);
    // A failing mutation can commit a prefix. Mark even if no FD has an
    // epoll watch, and leave pure queries on the inspection path.
    super::objects::table().publish_poll_change();
    result
}

pub(super) fn inspect<T>(f: impl FnOnce(&UnixSockets) -> Result<T, Errno>) -> Result<T, Errno> {
    observe_with(|pool| f(pool))
}

fn observe_with<T>(f: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>) -> Result<T, Errno> {
    // SAFETY: CPU0 foreground is the sole caller; IRQs and DMA never reference
    // these pools. No borrowed reference escapes this serialized operation.
    let pool = unsafe { &mut *core::ptr::addr_of_mut!(SOCKETS) };
    let result = f(pool);
    // Other backend pools are released only after this borrow ends. Socket
    // cleanup itself stays inside the safe POSIX pool operation without reentry.
    super::objects::table().observe_backend(epoll::Backend::Socket, |source| {
        let epoll::Source::Socket { owner, handle: raw } = source else {
            return None;
        };
        let ready = pool.poll(owner, handle(raw)).ok()?;
        Some((
            ready_bits(ready),
            pool.wake_mask(owner, handle(raw)).unwrap_or(0),
        ))
    });
    pool.clear_wakes();
    result
}

fn ready_bits(ready: Ready) -> u32 {
    (u32::from(ready.readable) * epoll::IN)
        | (u32::from(ready.writable) * epoll::OUT)
        | (u32::from(ready.hangup) * epoll::HUP)
        | (u32::from(ready.read_hangup) * epoll::RDHUP)
}

pub(super) fn poll(owner: u32, raw: u64) -> Result<u32, Errno> {
    // SAFETY: CPU0 foreground serializes this snapshot with pool mutations.
    let pool = unsafe { &*core::ptr::addr_of!(SOCKETS) };
    pool.poll(owner, handle(raw)).map(ready_bits)
}

/// Admit logical pool occupancy, then record the actual mechanism outcome.
/// A proposal is not a socket/binding/connection commit or a successful syscall.
pub(super) fn admit<T>(
    endpoints: u32,
    connections: u32,
    bindings: u32,
    operation: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let mut attempt = cyxia_ai_runtime::accounting::Attempt::default();
    let result = (|| {
        let capacity = inspect(|s| Ok(s.capacity()))?;
        // The foreground cannot interleave a mutation between observation and
        // operation. A multi-pool rejection reserves nothing and needs no refund.
        for (free, needed) in [
            (capacity.free_endpoints, endpoints),
            (capacity.free_connections, connections),
            (capacity.free_bindings, bindings),
        ] {
            if needed != 0 {
                attempt.proposed(ADMISSION_MODEL);
                #[cfg(feature = "cosmic-workspace-applets-v1")]
                // The model already saturates above 32. Keep its validated
                // input domain and enforce actual free slots in the pool.
                let decision = cyxia_ai_runtime::cosmic_unix_policy(
                    (free as u32).min(cyxia_ai_runtime::COSMIC_UNIX_MODEL_CAPACITY),
                    needed,
                );
                #[cfg(not(feature = "cosmic-workspace-applets-v1"))]
                let decision = cyxia_ai_runtime::user_memory_policy(free as u32, needed);
                let (allowed, model) = decision.map_err(|_| Errno::Io)?;
                attempt.decided(allowed, model);
                if !allowed {
                    return Err(Errno::Again);
                }
            }
        }
        with(operation)
    })();
    super::ai::admission(super::ai::Domain::Unix, attempt, &result);
    if result.is_ok() {
        #[cfg(not(feature = "cosmic-workspace-applets-v1"))]
        super::super::log(b"UNIX_ADMISSION AI_DIRECT model=8193 committed=true\n");
        #[cfg(feature = "cosmic-workspace-applets-v1")]
        super::super::log(b"UNIX_ADMISSION AI_DIRECT model=8202 committed=true\n");
    }
    result
}

pub(super) fn handle(raw: u64) -> Handle {
    Handle::from_raw(raw)
}

/// The diagnostic browser runs between desktop foreground turns. Finish each
/// pool operation (including epoll observation) before dispatching either guest.
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) mod browser_unix {
    use super::{Errno, UnixSockets, handle};
    use cyxia_posix::ancillary::TicketBatch;

    static mut DETACHED: TicketBatch = TicketBatch::new();

    fn errno(e: Errno) -> i64 {
        -(e as i64)
    }

    pub(crate) fn with<T>(f: impl FnOnce(&mut UnixSockets) -> Result<T, i64>) -> Result<T, i64> {
        super::with(|pool| Ok(f(pool))).map_err(errno)?
    }

    pub(crate) fn inspect<T>(f: impl FnOnce(&UnixSockets) -> Result<T, i64>) -> Result<T, i64> {
        super::inspect(|pool| Ok(f(pool))).map_err(errno)?
    }

    pub(crate) fn create<T>(
        f: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>,
    ) -> Result<T, i64> {
        super::admit(1, 0, 0, f).map_err(errno)
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub(crate) fn pages_for(actors: &[u64]) -> u64 {
        // SAFETY: read-only foreground snapshot, outside all pool calls.
        let pool = unsafe { &*core::ptr::addr_of!(super::SOCKETS) };
        actors.iter().map(|pid| pool.pages_for(*pid as u32) as u64).sum()
    }

    pub(crate) fn pair<T>(f: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>) -> Result<T, i64> {
        super::admit(2, 1, 0, f).map_err(errno)
    }

    pub(crate) fn connect<T>(
        f: impl FnOnce(&mut UnixSockets) -> Result<T, Errno>,
    ) -> Result<T, i64> {
        // The server endpoint is reserved when queued, before accept.
        super::admit(1, 1, 0, f).map_err(errno)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    use core::{
        mem::MaybeUninit,
        sync::atomic::{AtomicBool, Ordering},
    };
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    type Files = cyxia_posix::Process<'static>;
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    const OFD_BANKS: usize = if cfg!(feature = "fusion-chromium-internet") {
        12
    } else {
        5
    };
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    static TAKEN: [AtomicBool; OFD_BANKS] = [const { AtomicBool::new(false) }; OFD_BANKS];
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    static mut FILES: [MaybeUninit<Files>; OFD_BANKS] =
        [const { MaybeUninit::uninit() }; OFD_BANKS];

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) fn ofds(
        pid: u32,
        uid: u32,
    ) -> Result<&'static mut cyxia_posix::Process<'static>, i64> {
        acquire(0, pid, uid)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) fn exec_ofds(index: usize, pid: u32, uid: u32) -> Result<&'static mut Files, i64> {
        if !(1..TAKEN.len()).contains(&index) {
            return Err(-13);
        }
        acquire(index, pid, uid)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fn acquire(index: usize, pid: u32, uid: u32) -> Result<&'static mut Files, i64> {
        if pid == 0 || uid == 0 || TAKEN[index].swap(true, Ordering::AcqRel) {
            return Err(-13);
        }
        // SAFETY: CPU0 acquires a distinct slot before exposing its reference.
        // A child slot can be reused only after return_exec consumes that
        // reference. No mutable borrow of the entire array is ever formed.
        let process = unsafe {
            (&mut *core::ptr::addr_of_mut!(FILES[index])).write(cyxia_posix::Process::empty(
                super::super::objects::table(),
                pid,
            ))
        };
        process.enable_linux_credentials();
        process.credentials_mut().setgid(uid).map_err(errno)?;
        process.credentials_mut().setuid(uid).map_err(errno)?;
        Ok(process)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) fn return_exec(files: &'static mut Files) -> Result<(), i64> {
        return_bank(files, 1..TAKEN.len())
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub(crate) fn return_browser(files: &'static mut Files) -> Result<(), i64> {
        return_bank(files, 0..1)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fn return_bank(files: &'static mut Files, mut range: core::ops::Range<usize>) -> Result<(), i64> {
        if (0..files.fd_limit()).any(|i| files.backend_owner(i as i32).is_ok()) {
            return Err(-16);
        }
        let slots = core::ptr::addr_of_mut!(FILES).cast::<Files>();
        let i = range
            .find(|&i| core::ptr::eq(files, slots.wrapping_add(i)))
            .ok_or(-13i64)?;
        TAKEN[i].store(false, Ordering::Release);
        Ok(())
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) enum Transfer {
        Memfds,
        Broker(u64),
        Introduction(u64),
        Referral(u64),
        Canvas(u32),
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) fn send_browser_rights(
        pool: &mut UnixSockets,
        process: &cyxia_posix::Process<'_>,
        owner: u32,
        stream: super::Handle,
        bytes: &[u8],
        fds: &[i32],
        kind: Transfer,
    ) -> Result<usize, i64> {
        for (index, &fd) in fds.iter().enumerate() {
            let backend = process.backend_owner(fd).map_err(errno)?;
            let valid = match kind {
                Transfer::Introduction(raw) => {
                    backend == owner
                        && fds.len() == 2
                        && if index == 0 {
                            process.socket(fd).map_err(errno)? == Some(raw)
                        } else {
                            process.memfd(fd).map_err(errno)?.is_some()
                        }
                }
                Transfer::Referral(raw) => {
                    backend == owner
                        && fds.len() == 3
                        && if index == 1 {
                            process.socket(fd).map_err(errno)? == Some(raw)
                        } else {
                            process.memfd(fd).map_err(errno)?.is_some()
                        }
                }
                Transfer::Broker(raw) => {
                    backend == owner
                        && fds.len() == 1
                        && process.socket(fd).map_err(errno)? == Some(raw)
                }
                Transfer::Memfds => backend == owner && process.memfd(fd).map_err(errno)?.is_some(),
                Transfer::Canvas(gpu) => {
                    backend == gpu
                        && fds.len() == 1
                        && process.canvas_channel(fd, stream.raw()).is_ok()
                        && process.memfd(fd).map_err(errno)?.is_some()
                }
            };
            if !valid {
                return Err(-13);
            }
        }
        // The caller already holds the foreground pool borrow; do not reenter with().
        let n = super::send_rights(
            process,
            bytes,
            fds,
            |ticket| pool.write_message(owner, stream, bytes, Some(ticket)),
            |ticket| {
                process.cancel_browser_rights(ticket)?;
                super::receipt_release(fds.len(), true);
                Ok(())
            },
        )
        .map_err(errno)?;
        if matches!(kind, Transfer::Canvas(_)) {
            process
                .commit_canvas(fds[0], stream.raw())
                .expect("preflighted display target");
        }
        Ok(n)
    }

    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(crate) fn receive_browser_rights(
        process: &mut cyxia_posix::Process<'_>,
        ticket: cyxia_posix::ancillary::Ticket,
        peer: u32,
        limit: usize,
        cloexec: bool,
        route: cyxia_posix::ancillary::BrowserRights,
    ) -> Result<cyxia_posix::ancillary::Received, i64> {
        match process.receive_browser_rights(ticket, peer, limit, cloexec, route) {
            Ok(received) => {
                super::receipt_release(received.original_count, false);
                Ok(received)
            }
            Err(error) => {
                // Mixed batches may hold filesystem objects. Only the desktop
                // can safely release them on the next foreground turn.
                detach(ticket);
                Err(errno(error))
            }
        }
    }

    fn detach(ticket: cyxia_posix::ancillary::Ticket) {
        // SAFETY: CPU0 foreground serializes receive, close and drain. Detached
        // tickets stay charged to the same fixed pool until reclaimed.
        unsafe { (&mut *core::ptr::addr_of_mut!(DETACHED)).push(ticket) }
    }

    pub(crate) fn close(pid: u32, raw: u64) -> Result<(), i64> {
        super::with(|pool| close_in(pool, pid, raw)).map_err(errno)
    }
    pub(crate) fn close_in(pool: &mut UnixSockets, pid: u32, raw: u64) -> Result<(), Errno> {
        match pool.close(pid, handle(raw)) {
            // Byte-only close refuses to proceed when *any* socket has rights.
            // Close this generation now so the peer sees HUP. Only the desktop
            // can release the detached tickets, never install them in the browser.
            Err(Errno::Busy) => pool.close_with(pid, handle(raw), &mut detach),
            result => result,
        }
    }

    pub(in crate::user) fn drain(fs: &mut cyxia_ai_fs::FileSystem) -> Result<(), Errno> {
        // SAFETY: the shell owns the foreground again, before the next dispatch.
        let pending = unsafe { &mut *core::ptr::addr_of_mut!(DETACHED) };
        if pending.as_slice().is_empty() {
            return Ok(());
        }
        let tickets = core::mem::take(pending);
        let reclaimed = super::with(|pool| {
            super::super::objects::table().reclaim_socket_rights(
                fs,
                pool,
                None,
                tickets.as_slice(),
                false,
            )
        })?;
        super::super::objects::finish_reclaim(fs, reclaimed)
    }
}

/// All socket effects are drained in one borrow; external effects follow it.
fn discard(
    fs: &mut cyxia_ai_fs::FileSystem,
    ticket: cyxia_posix::ancillary::Ticket,
    cancelled: bool,
) -> Result<(), Errno> {
    let reclaimed = with(|sockets| {
        super::objects::table().reclaim_socket_rights(fs, sockets, None, &[Some(ticket)], cancelled)
    })?;
    super::objects::finish_reclaim(fs, reclaimed)
}
pub(super) fn receipt_release(count: usize, cancelled: bool) {
    for (domain, units) in [
        (super::ai::Domain::AncillaryMessages, 1),
        (super::ai::Domain::AncillaryReferences, count as u64),
    ] {
        super::ai::record(domain, |c| {
            c.release(units);
            if cancelled {
                c.cancelled();
            }
        });
    }
}
pub(super) fn read(
    fs: &mut cyxia_ai_fs::FileSystem,
    owner: u32,
    raw: u64,
    out: &mut [u8],
) -> Result<usize, Errno> {
    let (n, ticket) = with(|s| s.read_message(owner, handle(raw), out))?;
    if let Some(ticket) = ticket {
        discard(fs, ticket, false)?;
    }
    Ok(n)
}
pub(super) fn close(fs: &mut cyxia_ai_fs::FileSystem, owner: u32, raw: u64) -> Result<(), Errno> {
    let reclaimed = with(|sockets| {
        super::objects::table().reclaim_socket_rights(
            fs,
            sockets,
            Some(cyxia_posix::Released::Socket { owner, handle: raw }),
            &[],
            false,
        )
    })?;
    super::objects::finish_reclaim(fs, reclaimed)
}
pub(super) fn shutdown(
    fs: &mut cyxia_ai_fs::FileSystem,
    owner: u32,
    raw: u64,
    how: u64,
) -> Result<(), Errno> {
    let reclaimed = with(|sockets| {
        let mut detached = cyxia_posix::ancillary::TicketBatch::new();
        sockets.shutdown_with(owner, handle(raw), how, &mut |ticket| detached.push(ticket))?;
        super::objects::table().reclaim_socket_rights(fs, sockets, None, detached.as_slice(), false)
    })?;
    super::objects::finish_reclaim(fs, reclaimed)
}
pub(super) fn write_rights(
    fs: &mut cyxia_ai_fs::FileSystem,
    process: &cyxia_posix::Process<'_>,
    owner: u32,
    raw: u64,
    bytes: &[u8],
    fds: &[i32],
) -> Result<usize, Errno> {
    send_rights(
        process,
        bytes,
        fds,
        |ticket| with(|s| s.write_message(owner, handle(raw), bytes, Some(ticket))),
        |ticket| discard(fs, ticket, true),
    )
}

fn send_rights(
    process: &cyxia_posix::Process<'_>,
    bytes: &[u8],
    fds: &[i32],
    send: impl FnOnce(cyxia_posix::ancillary::Ticket) -> Result<usize, Errno>,
    cancel: impl FnOnce(cyxia_posix::ancillary::Ticket) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    use super::ai::{self, Domain};
    use cyxia_ai_runtime::accounting::Attempt;
    let mut attempts = [Attempt::default(); 2];
    let domains = [Domain::AncillaryMessages, Domain::AncillaryReferences];
    let result = (|| {
        process.validate_rights(fds)?;
        if bytes.is_empty() {
            return Err(Errno::Inval);
        }
        let capacity = super::objects::table().rights_capacity();
        for (i, (free, needed)) in [(capacity.messages, 1), (capacity.references, fds.len())]
            .into_iter()
            .enumerate()
        {
            attempts[i].proposed(8193);
            let (allowed, model) = cyxia_ai_runtime::user_memory_policy(free as u32, needed as u32)
                .map_err(|_| Errno::Io)?;
            attempts[i].decided(allowed, model);
            // Metadata pressure is explicit; ordinary POLLOUT only describes
            // byte-ring capacity and must not spin on a full ancillary pool.
            if !allowed {
                return Err(Errno::Nobufs);
            }
        }
        let ticket = process.stage_rights(fds)?;
        ai::record(domains[0], |c| c.grant(1));
        ai::record(domains[1], |c| c.grant(fds.len() as u64));
        let result = send(ticket);
        if result.is_ok() {
            // All validation/allocation was completed while staging. CPU0
            // cannot interleave a close or another ticket transition here.
            super::objects::table()
                .commit_rights(ticket)
                .expect("owned staged rights");
        } else {
            cancel(ticket)?;
        }
        result
    })();
    for (domain, attempt) in domains.into_iter().zip(attempts) {
        ai::admission(domain, attempt, &result);
    }
    result
}
