//! ipcz's BaseSharedMemoryService creates one socketpair in each accepted
//! child. The full Chrome renderer also refers its compositor node.
//! Only the far endpoint may be passed once, on that child's launch
//! connection. Both ends retain their original, generation-qualified OFDs.
use super::super::STREAM;
use super::*;

pub(in super::super) struct Broker {
    local_fd: usize,
    local: u64,
    remote: u64,
    sent: bool,
    referral: bool,
}

pub(super) fn role(pid: u64) -> bool {
    (matches!(pid, owner::GRAPHICS | owner::NETWORK) || owner::renderer(pid))
}

pub(super) fn socket(files: &cyxia_posix::Process<'_>, raw: u64) -> Option<i32> {
    (0..files.fd_limit() as i32).find(|&i| files.socket(i) == Ok(Some(raw)))
}

impl Process<'_> {
    pub(super) fn admitted(&self) -> bool {
        let fd = launch_fd(self.p.owner.pid) as usize;
        role(self.p.owner.pid)
            && !self.p.display[fd]
            && self.p.fd[fd]
                .is_some_and(|f| f.index == STREAM && self.p.owner.mojo_handle() == Some(f.pos))
    }

    pub(in super::super) fn broker_pair(
        &mut self,
        domain: u64,
        ty: u64,
        protocol: u64,
        out: u64,
    ) -> Result<u64> {
        if (domain, ty, protocol) != (1, 1, 0) || !self.admitted() {
            return Err(-13);
        }
        // TEST-ONLY T14: full Chrome opens more than one ipcz broker pair
        // during startup; keep up to four instead of only one per process.
        let slot = self
            .p
            .broker
            .iter()
            .position(Option::is_none)
            .ok_or(-13i64)?;
        let x = self.free(3)?;
        let y = self.free(x + 1)?;
        // The renderer sends pair[1] for its shared-memory service but
        // pair[0] when referring the compositor's thread-local node.
        // Keep the backend grants directed to side 1 for both protocols.
        let referral = cfg!(feature = "v0303-browser-wayland-chrome-selftest")
            && owner::renderer(self.p.owner.pid)
            && slot == 1;
        let (local_fd, remote_fd) = if referral { (y, x) } else { (x, y) };
        self.writable(out, 8)?;
        let pid = self.p.owner.pid as u32;
        let creds = self.p.wl.as_deref().ok_or(-13i64)?.credentials().peer(pid);
        let [local, remote] =
            browser_unix::pair(|pool| pool.socketpair_with_credentials(pid, creds))?;
        let (local, remote) = (local.raw(), remote.raw());
        let result = (|| {
            pin(self.p, local)?;
            pin(self.p, remote)?;
            self.write(out, &(x as u64 | (y as u64) << 32).to_le_bytes())
        })();
        if let Err(e) = result {
            let a = close_stream(self.p, local);
            let b = close_stream(self.p, remote);
            a.and(b)?;
            return Err(e);
        }
        for (fd, pos) in [(local_fd, local), (remote_fd, remote)] {
            self.p.fd[fd] = Some(Fd {
                index: STREAM,
                pos,
                flags: 2,
            });
        }
        self.p.broker[slot] = Some(Broker {
            local_fd,
            referral,
            local,
            remote,
            sent: false,
        });
        report("V5_BROKER_PAIR", self.p.owner.pid, x as u64, y as u64);
        Ok(0)
    }

    pub(in super::super) fn broker_local(&self, fd: u64, raw: u64) -> bool {
        self.p.broker.iter().flatten().any(|b| {
            // Before transfer Chrome may poll either end.
            (b.local_fd == fd as usize && b.local == raw) || (!b.sent && b.remote == raw)
        }) && self.p.owner.mojo_handle().is_some()
    }

    pub(super) fn broker_peer(&self, pool: &UnixSockets, stream: Handle) -> Option<u32> {
        let actor = self.p.owner.pid as u32;
        let (peer, opposite) = pool.broker_peer(PID, actor, stream).ok()?;
        let child = if actor == PID {
            peer
        } else {
            if peer != PID
                || !self
                    .p
                    .broker
                    .iter()
                    .flatten()
                    .any(|b| b.sent && b.local == stream.raw() && b.remote == opposite.raw())
            {
                return None;
            }
            actor
        };
        (role(u64::from(child))
            && self
                .p
                .wl
                .as_deref()?
                .broker_pair_pinned(child, stream.raw(), opposite.raw()))
        .then_some(peer)
    }

    // Keep O_NONBLOCK on the actual OFD which crosses the transport. After
    // publication the former sender can close but cannot change that endpoint.
    pub(super) fn set_stream_flags(
        &mut self,
        fd: u64,
        raw: u64,
        flags: u64,
    ) -> Option<Result<u64>> {
        if self.p.owner.pid == owner::PID {
            match browser_unix::inspect(|pool| Ok(pool.introduced(PID, Handle::from_raw(raw)))) {
                Ok(true) => return Some(Err(-13)),
                Err(e) => return Some(Err(e)),
                Ok(false) => {}
            }
        }
        let wl = self.p.wl.as_deref_mut()?;
        let i = socket(wl, raw)?;
        if self
            .p
            .broker
            .iter()
            .flatten()
            .any(|b| b.sent && b.remote == raw)
        {
            return Some(Err(-13));
        }
        Some((|| {
            if flags & !0x802 != 0 {
                return Err(-22);
            }
            wl.set_socket_nonblocking(i, (flags & 0x800) as i32)
                .map_err(errno)?;
            let f = self.p.fd[fd as usize].as_mut().ok_or(-9i64)?;
            f.flags = (f.flags & !0x800) | (flags & 0x800);
            Ok(0)
        })())
    }

    pub(super) fn offer_broker(
        &mut self,
        pool: &mut UnixSockets,
        stream: Handle,
        f: Fd,
        bytes: &[u8],
    ) -> Result<u64> {
        if !self.admitted() || self.p.owner.mojo_handle() != Some(stream.raw()) {
            return Err(-13);
        }
        let b = self
            .p
            .broker
            .iter_mut()
            .flatten()
            .find(|b| b.remote == f.pos && !b.sent)
            .ok_or(-13i64)?;
        if b.referral != introduction::refer_non_broker(bytes) {
            return Err(-13);
        }
        if !self.p.fd[b.local_fd].is_some_and(|v| v.index == STREAM && v.pos == b.local) {
            return Err(-13);
        }
        let wl = self.p.wl.as_deref().ok_or(-13i64)?;
        let fd = socket(wl, b.remote).ok_or(-9i64)?;
        let actor = self.p.owner.pid as u32;
        let n = browser_unix::send_browser_rights(
            pool,
            wl,
            actor,
            stream,
            bytes,
            &[fd],
            browser_unix::Transfer::Broker(b.remote),
        )?;
        b.sent = true;
        report("V5_BROKER_SEND", u64::from(actor), b.remote, n as u64);
        Ok(n as u64)
    }
}

pub(super) fn accept(
    pool: &mut UnixSockets,
    wl: &mut cyxia_posix::Process<'_>,
    fd: i32,
    raw: u64,
    child: u32,
    cloexec: u64,
) -> Result<Fd> {
    let flags = u64::from(wl.flags(fd).map_err(errno)?) | cloexec;
    if let Err(e) = pool.share_broker(child, Handle::from_raw(raw), PID) {
        // The native ticket has already been consumed. Releasing the last
        // reference closes its actual backend even if the child just exited.
        if let Some(object) = wl.close_display_socket(fd).map_err(errno)? {
            release_in(pool, object)?;
        }
        return Err(errno(e));
    }
    report("V5_BROKER_RECV", PID as u64, child.into(), raw);
    Ok(Fd {
        index: STREAM,
        pos: raw,
        flags,
    })
}

pub(super) fn release_in(pool: &mut UnixSockets, object: Released) -> Result<()> {
    match object {
        Released::Socket { owner, handle } => {
            browser_unix::close_in(pool, owner, handle).map_err(errno)
        }
        other => release(Some(other)),
    }
}
