//! AArch64 process queries for the five-slot trial. An exit receipt remains
//! private to its actual parent until a successful, consuming copy-out.
use super::{
    Data, Fd, Process, Result, STREAM, State, URANDOM, browser_unix, owner, role_runtime, timer,
};
use cyxia_posix::process_identity::{ExitStatus, SIGCHLD, WNOHANG, WNOWAIT};
use cyxia_posix::unix::Handle;

const WEXITED: u64 = 4;
const WAIT4: u64 = 260;
const WAITID: u64 = 95;
const ANY: u64 = 0;
const PROC_ROOT: usize = 1_800_001;
const OPEN_PROC: u64 = (cyxia_posix::O_DIRECTORY | cyxia_posix::O_CLOEXEC) as u64;
struct Wait {
    target: u64,
    output: u64,
    flags: u64,
    info: bool,
}
impl Wait {
    fn decode(n: u64, r: &[u64; 31]) -> Result<Self> {
        let info = n == WAITID;
        let (target, output, flags, usage) = if info {
            let target = match r[0] {
                0 => ANY,
                1 if r[1] != 0 => r[1],
                _ => return Err(-22),
            };
            if r[3] & WEXITED == 0 || r[3] & !(WEXITED | u64::from(WNOHANG | WNOWAIT)) != 0 {
                return Err(-22);
            }
            (target, r[2], r[3], r[4])
        } else {
            if r[2] & !u64::from(WNOHANG) != 0 {
                return Err(-22);
            }
            let target = match r[0] {
                u64::MAX | 0xffff_ffff => ANY,
                0 => return Err(-95),
                pid => pid,
            };
            (target, r[1], r[2], r[3])
        };
        if target > i32::MAX as u64 || usage != 0 {
            return Err(-95);
        }
        Ok(Self {
            target,
            output,
            flags,
            info,
        })
    }
}

impl Process<'_> {
    // base::GetUrandomFD caches an integer in the Zygote's address space.
    // Preserve exactly that read-only device number across fork. Reads use
    // the new renderer's own entropy partition and never the parent's cursor.
    pub(super) fn renderer_urandom(&self) -> Result<(usize, Fd)> {
        if !self.p.owner.ready_zygote() || !self.p.owner.alive(self.vm.root()) {
            return Err(-13);
        }
        let mut found = None;
        for (slot, f) in self.p.fd.iter().enumerate() {
            let Some(f) = f.filter(|f| f.index == URANDOM) else {
                continue;
            };
            if found.is_some()
                || slot <= 4
                || self.ipc.exists(slot as u64)
                || super::ipc::RECEIVED.contains(&(slot as u64))
                || self.p.display[slot]
                || self.p.descriptions[slot] != 0
                || f.flags & !0x20000 != cyxia_posix::O_CLOEXEC as u64
                || f.pos != 0
            {
                return Err(-13);
            }
            found = Some((
                slot,
                Fd {
                    index: URANDOM,
                    pos: 0,
                    flags: f.flags,
                },
            ));
        }
        found.ok_or(-9)
    }

    fn child_slot(&mut self, pid: u64) -> Option<&mut Data> {
        let (root, child) = if pid == owner::CHILD {
            let (vm, slot, _) = self.child.as_mut()?;
            (vm.root(), slot.as_mut()?)
        } else {
            let at = owner::actor_slot(pid)?.checked_sub(2)?;
            let stage = self.roles.as_mut()?;
            let (data, _) = stage.slots.get_mut(at)?.live.as_mut()?;
            (stage.vms.get(at)?.root(), data)
        };
        if child.owner.pid == pid
            && self
                .p
                .owner
                .direct_child(self.vm.root(), &child.owner, root)
        {
            Some(child)
        } else {
            None
        }
    }

    // Ok(None) is a live, eligible child. ECHILD must also wake a second
    // waiter when the first thread has consumed the only matching receipt.
    pub(super) fn wait_target(&mut self, target: u64) -> Result<Option<u64>> {
        let mut found = false;
        for pid in (1..owner::ACTORS.len()).map(owner::actor_at) {
            if target != ANY && target != pid {
                continue;
            }
            let Some(child) = self.child_slot(pid) else {
                continue;
            };
            if child.owner.exit_status(false)?.is_some() {
                return Ok(Some(pid));
            }
            found = true;
        }
        if found { Ok(None) } else { Err(-10) }
    }

    fn wait_child(&mut self, n: u64, r: &[u64; 31]) -> Result<u64> {
        let w = Wait::decode(n, r)?;
        let Some(pid) = self.wait_target(w.target)? else {
            if w.flags & u64::from(WNOHANG) == 0 {
                self.p.threads[self.p.current].state = State::WaitChild(w.target, r[0]);
            } else if w.info && w.output != 0 {
                self.write(w.output, &[0; 128])?;
            }
            return Ok(0);
        };
        let child = self.child_slot(pid).ok_or(-10i64)?;
        let status = child.owner.exit_status(false)?.ok_or(-10i64)?;
        if w.output != 0 {
            if w.info {
                let mut info = [0; 128];
                let (cause, code) = match (status.if_exited(), status.if_signaled()) {
                    (Some(code), _) => (1, code), // CLD_EXITED
                    (_, Some(sig)) => (2, sig),   // CLD_KILLED, no core file
                    _ => return Err(-5),
                };
                // siginfo_t on Linux/AArch64, SIGCHLD. Only
                // measured EL0 ticks count toward the child's user time.
                for (off, value) in [
                    (0, SIGCHLD as u32),
                    (8, cause),
                    (16, pid as u32),
                    (20, owner::USER),
                    (24, u32::from(code)),
                ] {
                    info[off..off + 4].copy_from_slice(&value.to_le_bytes());
                }
                let ticks: u64 = child.threads.iter().map(|t| t.ticks).sum();
                let user = ticks.saturating_mul(100) / timer::frequency();
                info[32..40].copy_from_slice(&user.to_le_bytes());
                self.write(w.output, &info)?;
            } else {
                self.write(w.output, &status.raw().to_le_bytes())?;
            }
        }
        if w.flags & u64::from(WNOWAIT) == 0 {
            self.child_slot(pid)
                .ok_or(-10i64)?
                .owner
                .exit_status(true)?;
        }
        Ok(if w.info { 0 } else { pid })
    }

    // Only SandboxLinux::StopThread's process-local task queries are
    // provided. Names outside this registered root never enter host procfs.
    fn task_path(&mut self, addr: u64, path: &mut [u8; 32]) -> Result<usize> {
        for (i, b) in path.iter_mut().enumerate() {
            self.read(
                addr.checked_add(i as u64).ok_or(-14i64)?,
                core::slice::from_mut(b),
            )?;
            if *b == 0 {
                return Ok(i);
            }
        }
        Err(-36)
    }

    fn role_stat(
        &mut self,
        addr: u64,
        device: u64,
        ino: u64,
        mode: u32,
        links: u32,
    ) -> Result<u64> {
        let mut bytes = [0; 128];
        bytes[..8].copy_from_slice(&device.to_le_bytes());
        bytes[8..16].copy_from_slice(&ino.to_le_bytes());
        for (at, value) in [
            (16, mode),
            (20, links),
            (24, owner::USER),
            (28, owner::USER),
            (56, 4096),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        self.write(addr, &bytes)?;
        Ok(0)
    }

    fn task_stat(&mut self, path: &[u8], dst: u64) -> Result<u64> {
        let path = path.strip_suffix(b"/").unwrap_or(path);
        if path == b"self/task" {
            let count = self
                .p
                .threads
                .iter()
                .filter(|t| !matches!(t.state, State::Dead | State::Unused))
                .count();
            return self.role_stat(dst, 2, 2, 0o40500, 2 + count as u32);
        }
        let digits = path.strip_prefix(b"self/task/").ok_or(-2i64)?;
        if digits.is_empty() || digits[0] == b'0' || !digits.iter().all(u8::is_ascii_digit) {
            return Err(-2);
        }
        let tid = digits
            .iter()
            .try_fold(0u64, |v, &d| {
                v.checked_mul(10)?.checked_add(u64::from(d - b'0'))
            })
            .ok_or(-2i64)?;
        if !self.live_tid(tid) {
            return Err(-2);
        }
        self.role_stat(dst, 2, tid, 0o40500, 2)
    }

    fn live_tid(&self, tid: u64) -> bool {
        self.p
            .threads
            .iter()
            .enumerate()
            .any(|(i, t)| self.id_at(i) == tid && !matches!(t.state, State::Dead | State::Unused))
    }

    // SO_PEERCRED returns credentials captured when the socket was
    // connected. A later fd transfer does not rewrite this identity.
    fn unix_query(&mut self, n: u64, r: &[u64; 31]) -> Result<u64> {
        let file = self.get(r[0])?;
        if file.index != STREAM {
            return Err(-88);
        }
        let stream = Handle::from_raw(file.pos);
        let pid = self.p.owner.pid as u32;
        let (out, size) = if n == 209 { (r[3], r[4]) } else { (r[1], r[2]) };
        let mut limit = [0; 4];
        self.read(size, &mut limit)?;
        let max = usize::try_from(i32::from_le_bytes(limit)).map_err(|_| -22i64)?;
        let (bytes, actual) = browser_unix::inspect(|pool| {
            let errno = |e| -(e as i64);
            if n != 209 {
                return pool.socket_name(pid, stream, n == 205).map_err(errno);
            }
            if r[1] != 1 || r[2] != 17 {
                return Err(-92);
            }
            let cred = pool.peer_credentials(pid, stream).map_err(errno)?;
            let mut bytes = [0; 110];
            for (chunk, field) in bytes
                .chunks_exact_mut(4)
                .zip([cred.pid, cred.uid, cred.gid])
            {
                chunk.copy_from_slice(&field.to_le_bytes());
            }
            Ok((bytes, max.min(12)))
        })?;
        if max != 0 {
            self.write(out, &bytes[..max.min(actual)])?;
        }
        self.write(size, &(actual as u32).to_le_bytes())?;
        Ok(0)
    }

    fn role_descriptor(&mut self, n: u64, r: &[u64; 31]) -> Option<Result<u64>> {
        let fd = r[0];
        let file = self.get(fd).ok();
        let directory = file.is_some_and(|f| f.index == PROC_ROOT);
        let stream = file.filter(|f| f.index == STREAM);
        if n == 56
            && self.p.owner.graphics_active(self.vm.root())
            && !self.p.owner.resource_bound(self.vm.root())
            && r[2] & !0x20000 == OPEN_PROC
        {
            let mut bytes = [0; 32];
            let len = self.task_path(r[1], &mut bytes).ok()?;
            let path = &bytes[..len];
            if path == b"/proc" || path == b"/proc/" || directory && path == b"." {
                return Some(self.free(3).map(|at| {
                    self.p.fd[at] = Some(Fd {
                        index: PROC_ROOT,
                        pos: 0,
                        flags: r[2],
                    });
                    at as u64
                }));
            }
        }
        if directory && matches!(n, 63 | 67) {
            return Some(Err(-21));
        }
        if !matches!(n, 79 | 80) || !directory && !self.ipc.exists(fd) && stream.is_none() {
            return None;
        }
        // Absolute newfstatat paths ignore dirfd. Leave those lookups to
        // the authenticated image and scratch path handlers.
        if n == 79 {
            let mut first = [0];
            if let Err(e) = self.read(r[1], &mut first) {
                return Some(Err(e));
            }
            if first[0] == b'/' {
                return None;
            }
            if !directory && first[0] != 0 {
                return Some(Err(-20));
            }
        }
        let addr = if n == 80 { r[1] } else { r[2] };
        Some((|| {
            if n == 79 {
                let mut bytes = [0; 32];
                let len = self.task_path(r[1], &mut bytes)?;
                if directory && len > 0 && r[3] == 0 {
                    return self.task_stat(&bytes[..len], addr);
                }
                if len != 0 || r[3] != 4096 {
                    return Err(-2);
                }
            }
            if directory {
                return self.role_stat(addr, 2, 1, 0o40500, 3);
            }
            if let Some(file) = stream {
                let pid = self.p.owner.pid as u32;
                browser_unix::inspect(|pool| {
                    pool.socket_name(pid, Handle::from_raw(file.pos), false)
                        .map_err(|e| -(e as i64))
                })?;
                return self.role_stat(addr, 3, file.pos, 0o140600, 1);
            }
            let (inode, packet) = self.ipc.pipe_inode(fd)?;
            self.role_stat(addr, 4, inode, if packet { 0o140600 } else { 0o10600 }, 1)
        })())
    }

    fn clock_resolution(&mut self, clock: u64, addr: u64) -> Result<u64> {
        let ns = match clock {
            0 | 5 => 1_000_000_000,
            1 | 2 | 3 | 7 => 1_000_000_000u64.div_ceil(timer::frequency()),
            6 => 1_000_000,
            _ => return Err(-22),
        };
        if addr != 0 {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            bytes[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
            self.write(addr, &bytes)?;
        }
        Ok(0)
    }

    fn sleep_until(&mut self, clock: u64, flags: u64, ptr: u64) -> Result<u64> {
        if !matches!(clock, 0 | 1 | 7) || flags > 1 {
            return Err(-22);
        }
        if ptr == 0 {
            return Err(-14);
        }
        let end = self.timeout(ptr, flags == 1, clock == 0)?;
        if timer::ticks() < end {
            self.p.threads[self.p.current].state = State::Sleep(end);
        }
        Ok(0)
    }

    fn local_nonblocking_pipe(&mut self, out: u64, flags: u64) -> Result<u64> {
        if flags & !u64::from(cyxia_posix::O_NONBLOCK | cyxia_posix::O_CLOEXEC) != 0 {
            return Err(-22);
        }
        let reader = self.free(3)?;
        let writer = self.free(reader + 1)?;
        self.ipc.nonblocking_pipe(
            reader,
            writer,
            flags & u64::from(cyxia_posix::O_CLOEXEC) != 0,
        )?;
        let packed = (reader as u64) | (writer as u64) << 32;
        if let Err(e) = self.write(out, &packed.to_le_bytes()) {
            self.ipc.shut(reader as u64, None)?;
            self.ipc.shut(writer as u64, None)?;
            return Err(e);
        }
        Ok(0)
    }

    pub(super) fn role_syscall(&mut self, n: u64, r: &[u64; 31]) -> Option<Result<u64>> {
        if !self.p.owner.alive(self.vm.root()) {
            return Some(Err(-3));
        }
        let pid = self.p.owner.pid;
        Some(match n {
            56 | 63 | 67 | 79 | 80 => return self.role_descriptor(n, r),
            59 if r[1] & u64::from(cyxia_posix::O_NONBLOCK) != 0 => {
                self.local_nonblocking_pipe(r[0], r[1])
            }
            204 | 205 | 209 if self.ipc.exists(r[0]) => Err(-95),
            204 | 205 | 209 => self.unix_query(n, r),
            101 => self.sleep_until(1, 0, r[0]),
            114 => self.clock_resolution(r[0], r[1]),
            115 => self.sleep_until(r[0], r[1], r[2]),
            // The desktop trial dispatches every task exclusively on CPU0.
            // Linux returns the bytes written, not the supplied mask size.
            123 if r[1] < 8 || r[1] % 8 != 0 => Err(-22),
            123 if r[0] != 0 && !self.live_tid(r[0]) => Err(-3),
            123 => self.write(r[2], &1u64.to_le_bytes()).map(|_| 8),
            // The signed profile installs equal real, effective and saved
            // uid/gid and permits no set*id transition.
            148 | 150 => r[..3]
                .iter()
                .try_for_each(|&p| self.write(p, &owner::USER.to_le_bytes()))
                .map(|_| 0),
            WAIT4 | WAITID => self.wait_child(n, r),
            // kill(pid,0) is a query. No group selection or signal authority.
            129 if r[1] != 0 => Err(-1),
            129 if pid == r[0] || self.child_slot(r[0]).is_some() => Ok(0),
            129 => Err(-3),
            173 => Ok(match pid {
                owner::PID => 1,
                r if owner::renderer(r) && self.ipc.zygote_retired() => 1,
                r if owner::renderer(r) => owner::CHILD,
                _ => owner::PID,
            }),
            _ => return None,
        })
    }

    pub(super) fn retire_role(&mut self, code: u8) -> Result<()> {
        self.retire_with_status(ExitStatus::exited(code))
    }

    // Only independently owned EL0 renderers can be discarded mid-session.
    // Never consume a pending publication or trust a corrupt image here.
    #[cfg(feature = "fusion-chromium-internet")]
    pub(super) fn isolate_renderer(&mut self, signal: u8, safe: bool) -> Result<bool> {
        if !safe || !matches!(signal, 5 | 6 | 11) || !owner::renderer(self.p.owner.pid) {
            return Ok(false);
        }
        let status = ExitStatus::signaled(signal, false).map_err(|e| -(e as i64))?;
        self.retire_with_status(status)?;
        Ok(true)
    }

    fn retire_with_status(&mut self, status: ExitStatus) -> Result<()> {
        let root = self.vm.root();
        if self.p.owner.pid == owner::PID || !self.p.owner.alive(root) {
            return Err(-13);
        }
        // CPU0 is not allowed to resume the process after teardown starts.
        for thread in self.p.threads.iter_mut() {
            thread.state = State::Dead;
        }
        let closed = role_runtime::close(self.p);
        self.ipc.retire_role(self.p.owner.pid)?;
        closed?;
        self.p.watches.fill(None);
        self.p.fd.fill(None);
        self.p.display.fill(false);
        self.p.descriptions.fill(0);
        self.p.owner.record_exit(root, status)?;
        #[cfg(feature = "fusion-chromium-internet")]
        // The root address and wait receipt remain stable after its frames
        // are returned. All stopped roles can give back their private pages.
        self.vm.finish();
        Ok(())
    }
}
