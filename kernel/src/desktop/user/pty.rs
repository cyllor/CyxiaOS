//! CPU0 foreground PTY pool. IRQ and DMA never access this storage.
use cyxia_posix::{Errno, FileInfo, pty::Ptys};

static mut PTYS: Ptys = Ptys::new();

pub(super) fn with<T>(f: impl FnOnce(&mut Ptys) -> Result<T, Errno>) -> Result<T, Errno> {
    let result = observe_with(f);
    // A failing mutation can commit a prefix. Mark even if no FD has an
    // epoll watch, and leave pure queries on the inspection path.
    super::objects::table().publish_poll_change();
    result
}

pub(super) fn inspect<T>(f: impl FnOnce(&Ptys) -> Result<T, Errno>) -> Result<T, Errno> {
    observe_with(|pool| f(pool))
}

fn observe_with<T>(f: impl FnOnce(&mut Ptys) -> Result<T, Errno>) -> Result<T, Errno> {
    // SAFETY: the supervisor serializes foreground calls; no borrowed pool
    // reference may escape the callback, and IRQ handlers do not touch PTYS.
    let pool = unsafe { &mut *core::ptr::addr_of_mut!(PTYS) };
    let result = f(pool);
    super::objects::table().observe_backend(cyxia_posix::epoll::Backend::Pty, |source| {
        let cyxia_posix::epoll::Source::Pty { owner, handle } = source else {
            return None;
        };
        Some((
            u32::from(pool.poll(owner, handle).ok()?),
            pool.wake_mask(owner, handle).unwrap_or(0),
        ))
    });
    pool.clear_wakes();
    result
}

pub(super) fn poll(owner: u32, handle: u64) -> Result<u16, Errno> {
    // SAFETY: CPU0 foreground serializes this snapshot with PTY mutations.
    let pool = unsafe { &*core::ptr::addr_of!(PTYS) };
    pool.poll(owner, handle)
}

pub(super) fn open_master(owner: u32, flags: u32, uid: u32, gid: u32) -> Result<u64, Errno> {
    let mut attempt = cyxia_ai_runtime::accounting::Attempt::default();
    let result = (|| {
        let free = inspect(|p| Ok(p.free()))?;
        // Fixed backing is BOOTSTRAP; this model grants only logical occupancy.
        attempt.proposed(8193);
        let (allowed, model) =
            cyxia_ai_runtime::user_memory_policy(free as u32, 1).map_err(|_| Errno::Io)?;
        attempt.decided(allowed, model);
        if !allowed {
            return Err(Errno::Again);
        }
        with(|p| p.open_master_owned(owner, flags, uid, gid))
    })();
    super::ai::admission(super::ai::Domain::Pty, attempt, &result);
    if result.is_ok() {
        super::super::log(b"PTY_ADMISSION AI_DIRECT model=8193 committed=true\n");
    }
    result
}

pub(super) fn release_actor(actor: u32) {
    let _ = observe_with(|p| {
        p.release_actor(actor);
        Ok(())
    });
}
pub(super) fn take_group_signal() -> Option<(u32, u32, u8)> {
    observe_with(|p| Ok(p.take_group_signal())).ok().flatten()
}
pub(super) fn snapshot() -> cyxia_posix::pty::Snapshot {
    inspect(|p| Ok(p.snapshot())).expect("PTY snapshot")
}

pub(super) fn slave_index(path: &str) -> Result<usize, Errno> {
    let n = path.strip_prefix("/dev/pts/").ok_or(Errno::Noent)?;
    if n.len() != 1 || !n.as_bytes()[0].is_ascii_digit() {
        return Err(Errno::Noent);
    }
    let n = usize::from(n.as_bytes()[0] - b'0');
    if n >= cyxia_posix::pty::PTYS {
        return Err(Errno::Noent);
    }
    Ok(n)
}
pub(super) fn device_path(path: &str) -> bool {
    cyxia_posix::pty::reserved_device_path(path)
}

impl super::Runner {
    /// Check the calling thread against its own controlling terminal before
    /// any bytes or attributes change. Master endpoints and detached/non-
    /// controlling slaves remain ordinary descriptor capabilities.
    pub(super) fn pty_access(
        &mut self,
        descriptor: i32,
        access: cyxia_posix::tty_job_control::Access,
    ) -> Result<Option<u64>, Errno> {
        use cyxia_posix::tty_job_control::{Context, Decision, check};
        let Some(handle) = self.process.pty(descriptor)? else {
            return Ok(None);
        };
        let owner = self.process.backend_owner(descriptor)?;
        let flags = inspect(|pool| pool.flags(owner, handle))?;
        if (access == cyxia_posix::tty_job_control::Access::Read
            && flags & 3 == cyxia_posix::O_WRONLY)
            || (access == cyxia_posix::tty_job_control::Access::Write
                && flags & 3 == cyxia_posix::O_RDONLY)
        {
            return Err(Errno::Badf);
        }
        let identity = self.identity.ok_or(Errno::Io)?;
        if handle & 1 == 0 || identity.terminal_detached() {
            return Ok(None);
        }
        let (session, foreground, termios) = inspect(|pool| {
            Ok((
                pool.session(owner, handle)?,
                pool.foreground(owner, handle)?,
                pool.termios(owner, handle)?,
            ))
        })?;
        let signal = access.signal();
        let decision = check(
            access,
            Context {
                background: session == identity.session() && foreground != identity.group(),
                orphaned: self.threads.shared.job.orphaned(),
                blocked: self.thread.signals.mask() & (1u64 << (signal - 1)) != 0,
                ignored: self.threads.shared.actions.action(signal)?.handler == 1,
                tostop: termios.local & cyxia_posix::pty::TOSTOP != 0,
            },
        );
        match decision {
            Decision::Allow => Ok(None),
            Decision::IoError => Err(Errno::Io),
            Decision::Signal(signal) => self
                .request_terminal_group_signal(
                    descriptor,
                    identity.session(),
                    identity.group(),
                    signal,
                )
                .map(Some),
        }
    }
    fn install_pty(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        match self.process.install_pty_mode(
            handle,
            flags & (3 | cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC),
        ) {
            Ok(fd) => Ok(fd),
            Err(error) => {
                let _ = with(|p| p.close(self.status.pid, handle));
                Err(error)
            }
        }
    }
    fn pty_flags(flags: u32) -> Result<(), Errno> {
        if flags & 3 == 3
            || flags
                & !(3
                    | 0x100
                    | cyxia_posix::O_NONBLOCK
                    | cyxia_posix::O_CLOEXEC
                    | cyxia_posix::O_NOFOLLOW)
                != 0
        {
            return Err(Errno::Inval);
        }
        Ok(())
    }
    pub(super) fn pty_path_stat(&self, path: &str) -> Option<Result<FileInfo, Errno>> {
        if !self.process.is_global_root() || !device_path(path) {
            return None;
        }
        Some(if path == "/dev/ptmx" || path == "/dev/tty" {
            Ok(FileInfo {
                inode: if path == "/dev/ptmx" {
                    0x3_0000
                } else {
                    0x3_0001
                },
                mode: 0o020666,
                size: 0,
                links: 1,
                uid: 0,
                gid: 0,
            })
        } else {
            slave_index(path).and_then(|index| inspect(|p| p.slave_info(index)))
        })
    }
    pub(super) fn pty_chown_fd(
        &mut self,
        fd: i32,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Option<Result<u64, Errno>> {
        let handle = match self.process.pty(fd) {
            Ok(Some(h)) => h,
            Ok(None) => return None,
            Err(e) => return Some(Err(e)),
        };
        Some((|| {
            let owner = self.process.backend_owner(fd)?;
            let info = inspect(|p| p.stat(owner, handle))?;
            let (uid, gid) = self.process.chown_ids(info, uid, gid)?;
            with(|p| p.set_owner_handle(owner, handle, uid, gid))?;
            Ok(0)
        })())
    }
    pub(super) fn pty_chmod_fd(&mut self, fd: i32, mode: u16) -> Option<Result<u64, Errno>> {
        let handle = match self.process.pty(fd) {
            Ok(Some(h)) => h,
            Ok(None) => return None,
            Err(e) => return Some(Err(e)),
        };
        Some((|| {
            let owner = self.process.backend_owner(fd)?;
            let info = inspect(|p| p.stat(owner, handle))?;
            let mode = self.process.chmod_mode(info, mode)?;
            with(|p| p.set_mode_handle(owner, handle, mode))?;
            Ok(0)
        })())
    }
    fn open_pty_slave(&mut self, index: usize, flags: u32) -> Result<i32, Errno> {
        let info = inspect(|p| p.slave_info(index))?;
        let access = match flags & 3 {
            cyxia_posix::O_RDONLY => 4,
            cyxia_posix::O_WRONLY => 2,
            _ => 6,
        };
        self.process.check_access(info, access, false)?;
        let handle = with(|p| {
            p.open_slave_mode(
                self.status.pid,
                index,
                flags & (3 | cyxia_posix::O_NONBLOCK),
            )
        })?;
        let fd = self.install_pty(handle, flags)?;
        let identity = self.identity.ok_or(Errno::Io)?;
        if flags & 0x100 == 0
            && identity.pid() == identity.session()
            && inspect(|p| p.controlling_index(identity.session())) == Err(Errno::Nxio)
            && inspect(|p| p.session(self.status.pid, handle)) == Ok(0)
        {
            let claim = with(|p| {
                p.claim(
                    self.status.pid,
                    handle,
                    identity.pid(),
                    identity.session(),
                    identity.group(),
                )
            });
            if claim.is_ok() {
                self.identity.as_mut().ok_or(Errno::Io)?.attach_terminal();
            }
        }
        Ok(fd)
    }
    pub(super) fn pty_open(&mut self, path: &str, flags: u32) -> Result<i32, Errno> {
        Self::pty_flags(flags)?;
        if !self.process.is_global_root() {
            return Err(Errno::Noent);
        }
        if path == "/dev/ptmx" {
            if flags & 3 != cyxia_posix::O_RDWR {
                return Err(Errno::Inval);
            }
            let ids = *self.process.credentials();
            let handle = open_master(
                self.status.pid,
                flags & cyxia_posix::O_NONBLOCK,
                ids.fsuid(),
                ids.fsgid(),
            )?;
            self.install_pty(handle, flags)
        } else {
            let index = if path == "/dev/tty" {
                let identity = self.identity.ok_or(Errno::Io)?;
                if identity.terminal_detached() {
                    return Err(Errno::Nxio);
                }
                let session = identity.session();
                inspect(|p| p.controlling_index(session))?
            } else {
                slave_index(path)?
            };
            self.open_pty_slave(index, flags)
        }
    }
    pub(super) fn set_foreground_group_validated(
        &mut self,
        fd: i32,
        session: u32,
        group: u32,
    ) -> Result<(), Errno> {
        let handle = self.process.pty(fd)?.ok_or(Errno::Notty)?;
        let owner = self.process.backend_owner(fd)?;
        with(|p| p.set_foreground(owner, handle, session, group))
    }
    fn require_controlling_pty(&self, owner: u32, handle: u64) -> Result<(), Errno> {
        let identity = self.identity.ok_or(Errno::Io)?;
        if identity.terminal_detached() {
            return Err(Errno::Notty);
        }
        let sid = identity.session();
        if inspect(|p| p.session(owner, handle))? != sid {
            return Err(Errno::Notty);
        }
        Ok(())
    }
    fn pty_drain_wait(&mut self, descriptor: i32) -> Result<u64, Errno> {
        // O_NONBLOCK controls data I/O. tcdrain/TCSADRAIN/TCSAFLUSH still
        // discharge queued-output obligations before reporting completion.
        let identity = self.process.description_identity(descriptor)?;
        self.thread.context.restart_syscall()?;
        self.thread.retry_syscall = true;
        self.thread.retry_descriptor = Some((descriptor, identity));
        self.block(super::Wait::Retry(super::now().saturating_add(1)));
        Ok(descriptor as u64)
    }
    pub(super) fn pty_ioctl(
        &mut self,
        descriptor: i32,
        handle: u64,
        backend_owner: u32,
        request: u64,
        address: u64,
    ) -> Result<u64, Errno> {
        // Linux ioctl takes an unsigned 32-bit command. Musl's int request
        // prototype may sign-extend _IOR values into a 64-bit user register.
        let request = u64::from(request as u32);
        let owner = backend_owner;
        // POSIX terminal state changes obey SIGTTOU even when TOSTOP is off.
        // Include Issue 8 window changes; query ioctls do not pass this gate.
        if matches!(request, 0x5402..=0x5404 | 0x5409..=0x540b | 0x5410 | 0x5414 | 0x5425 | 0x5427 | 0x5428)
            && let Some(value) =
                self.pty_access(descriptor, cyxia_posix::tty_job_control::Access::Change)?
        {
            return Ok(value);
        }
        match request {
            0x80045430 => {
                self.validate(address, 4, true)?;
                let n = inspect(|p| p.number(owner, handle))?;
                self.copy_to(address, &(n as u32).to_le_bytes())?;
                Ok(0)
            }
            0x40045431 => {
                let mut bytes = [0; 4];
                self.copy_from(address, &mut bytes)?;
                let value = u32::from_le_bytes(bytes);
                if value > 1 {
                    return Err(Errno::Inval);
                }
                with(|p| p.lock(owner, handle, value == 1))?;
                Ok(0)
            }
            0x5441 => {
                let flags = u32::try_from(address).map_err(|_| Errno::Inval)?;
                Self::pty_flags(flags)?;
                let n = inspect(|p| p.number(owner, handle))?;
                self.open_pty_slave(n, flags).map(|fd| fd as u64)
            }
            0x5401 => {
                self.validate(address, 36, true)?;
                let t = inspect(|p| p.termios(owner, handle))?;
                let mut bytes = [0; 36];
                for (i, field) in [t.input, t.output, t.control, t.local]
                    .into_iter()
                    .enumerate()
                {
                    bytes[i * 4..i * 4 + 4].copy_from_slice(&field.to_le_bytes());
                }
                bytes[17..].copy_from_slice(&t.cc);
                self.copy_to(address, &bytes)?;
                Ok(0)
            }
            0x5402..=0x5404 => {
                let mut bytes = [0; 36];
                self.copy_from(address, &mut bytes)?;
                if bytes[16] != 0 {
                    return Err(Errno::Inval);
                }
                let mut fields = [0; 4];
                for (field, b) in fields.iter_mut().zip(bytes[..16].chunks_exact(4)) {
                    *field = u32::from_le_bytes(b.try_into().map_err(|_| Errno::Inval)?);
                }
                let mut cc = [0; 19];
                cc.copy_from_slice(&bytes[17..]);
                let t = cyxia_posix::pty::Termios {
                    input: fields[0],
                    output: fields[1],
                    control: fields[2],
                    local: fields[3],
                    cc,
                };
                let result =
                    with(|p| p.set_termios(owner, handle, t, request == 0x5404, request != 0x5402));
                if result == Err(Errno::Again)
                    && request != 0x5402
                    && inspect(|p| p.output_pending(owner, handle))? != 0
                {
                    // TCSADRAIN/TCSAFLUSH waits on the same OFD generation as
                    // read/write. A signal interrupts this real syscall and a
                    // close/reuse cannot redirect the replay to another tty.
                    return self.pty_drain_wait(descriptor);
                }
                result.map(|()| 0)
            }
            0x540b => {
                with(|p| p.flush(owner, handle, address))?;
                Ok(0)
            }
            0x540a => {
                // TCXONC: TCOOFF/TCOON and TCIOFF/TCION use real pool state.
                with(|p| p.flow(owner, handle, address))?;
                Ok(0)
            }
            0x5409 | 0x5425 => {
                // PTYs have no physical BREAK line. Linux TCSBRK (including
                // musl tcdrain's argument 1) still waits for queued output.
                if inspect(|p| p.output_pending(owner, handle))? != 0 {
                    return self.pty_drain_wait(descriptor);
                }
                Ok(0)
            }
            0x5427 | 0x5428 => Ok(0), // PTY-only TIOCSBRK/TIOCCBRK.
            0x540e => {
                if address != 0 {
                    return Err(Errno::Perm);
                }
                let id = self.identity.ok_or(Errno::Io)?;
                with(|p| p.claim(owner, handle, id.pid(), id.session(), id.group()))?;
                self.identity.as_mut().ok_or(Errno::Io)?.attach_terminal();
                Ok(0)
            }
            0x5422 => {
                self.require_controlling_pty(owner, handle)?;
                let id = self.identity.ok_or(Errno::Io)?;
                if id.pid() == id.session() {
                    // Leader detach releases the session and sends HUP/CONT.
                    with(|p| p.detach_session(owner, handle, id.pid(), id.session()))?;
                }
                // A nonleader detaches only this process. Inherited FDs stay
                // usable and the session's other processes retain their tty.
                self.identity.as_mut().ok_or(Errno::Io)?.detach_terminal();
                Ok(0)
            }
            0x5429 => {
                // TIOCGSID
                self.validate(address, 4, true)?;
                if handle & 1 != 0 {
                    self.require_controlling_pty(owner, handle)?;
                }
                let sid = inspect(|p| p.session(owner, handle))?;
                if sid == 0 {
                    return Err(Errno::Notty);
                }
                self.copy_to(address, &sid.to_le_bytes())?;
                Ok(0)
            }
            0x540f => {
                self.validate(address, 4, true)?;
                if handle & 1 != 0 {
                    self.require_controlling_pty(owner, handle)?;
                }
                let pid = inspect(|p| p.foreground(owner, handle))?;
                self.copy_to(address, &pid.to_le_bytes())?;
                Ok(0)
            }
            0x5410 => {
                let mut bytes = [0; 4];
                self.copy_from(address, &mut bytes)?;
                self.require_controlling_pty(owner, handle)?;
                self.request_foreground_group(descriptor, u32::from_le_bytes(bytes))
            }
            0x5411 | 0x541b => {
                self.validate(address, 4, true)?;
                let n = with(|p| {
                    if request == 0x541b {
                        p.pending(owner, handle)
                    } else {
                        p.output_pending(owner, handle)
                    }
                })?;
                self.copy_to(address, &(n as u32).to_le_bytes())?;
                Ok(0)
            }
            0x5413 => {
                self.validate(address, 8, true)?;
                let size = inspect(|p| p.winsize(owner, handle))?;
                let mut bytes = [0; 8];
                for (v, b) in size.iter().zip(bytes.chunks_exact_mut(2)) {
                    b.copy_from_slice(&v.to_le_bytes());
                }
                self.copy_to(address, &bytes)?;
                Ok(0)
            }
            0x5414 => {
                let mut bytes = [0; 8];
                self.copy_from(address, &mut bytes)?;
                let mut size = [0; 4];
                for (v, b) in size.iter_mut().zip(bytes.chunks_exact(2)) {
                    *v = u16::from_le_bytes([b[0], b[1]]);
                }
                with(|p| p.set_winsize(owner, handle, size))?;
                Ok(0)
            }
            _ => Err(Errno::Notty),
        }
    }
}
