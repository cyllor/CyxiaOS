//! Linux fork and exec at the supervisor's serialized ownership boundary.
//!
//! The first slice accepts one live thread and no shared-memory aliases. Every
//! private image, stack and heap page receives fresh backing and fresh grants.
//! Descriptor slots are copied while their open descriptions remain shared.
//! No user CPU runs between preflight and publication; an error destroys only
//! the unpublished candidate and leaves the caller's address space unchanged.
use super::{Context, Errno, FileSystem, PORTED, Runner, Supervisor, Wait, now, spawn};
use cyxia_ai_runtime::accounting::Attempt;
use cyxia_posix::executable;

#[derive(Clone, Copy)]
pub(super) struct ForkRequest {
    pub(super) tid: u32,
}

/// All pointers are copied before deferral. The caller can never alter an
/// accepted path/vector after preflight, and no source reference crosses exec.
#[derive(Clone, Copy)]
pub(super) struct ExecRequest {
    pub(super) tid: u32,
    path: [u8; 96],
    path_len: usize,
    bytes: [u8; spawn::STRING_BYTES],
    args: [[u16; 2]; 32],
    argc: usize,
    env: [[u16; 2]; 32],
    envc: usize,
}

impl ExecRequest {
    fn decode(runner: &Runner, path: u64, argv: u64, envp: u64) -> Result<Self, Errno> {
        let mut request = Self {
            tid: runner.thread.tid,
            path: [0; 96],
            path_len: 0,
            bytes: [0; spawn::STRING_BYTES],
            args: [[0; 2]; 32],
            argc: 0,
            env: [[0; 2]; 32],
            envc: 0,
        };
        request.path_len = runner.path(path, &mut request.path)?;
        if request.path_len == 0 {
            return Err(Errno::Noent);
        }
        core::str::from_utf8(&request.path[..request.path_len]).map_err(|_| Errno::Inval)?;
        let mut used = 0;
        if argv != 0 {
            request.argc = spawn::SpawnRequest::vector(
                runner,
                argv,
                &mut request.args,
                &mut request.bytes,
                &mut used,
            )?;
        }
        // The pinned static-image stack contract requires a nonempty argv[0].
        // Linux's empty-argv extension is not silently rewritten to a new name.
        if request.argc == 0 || request.args[0][1] == 0 {
            return Err(Errno::Opnotsupp);
        }
        if envp != 0 {
            request.envc = spawn::SpawnRequest::vector(
                runner,
                envp,
                &mut request.env,
                &mut request.bytes,
                &mut used,
            )?;
        }
        Ok(request)
    }
}

impl Runner {
    pub(super) fn lifecycle_waiter(&self, tid: u32) -> bool {
        self.status.state.active()
            && self.linux
            && core::iter::once(&self.thread)
                .chain(self.threads.parked.iter())
                .any(|thread| {
                    thread.active
                        && thread.tid == tid
                        && matches!(thread.waiting, Some(Wait::Spawn))
                })
    }

    fn lifecycle_supported(&self) -> Result<(), Errno> {
        let threads = core::iter::once(&self.thread)
            .chain(self.threads.parked.iter())
            .filter(|thread| thread.active)
            .count();
        if threads != 1 || !self.thread.active || !self.shared.is_empty() {
            // These cases need additional thread/alias ownership contracts;
            // never approximate them by silently discarding live state.
            return Err(Errno::Opnotsupp);
        }
        Ok(())
    }

    pub(super) fn request_fork(&mut self) -> Result<u64, Errno> {
        if self.pending_spawn.is_some() {
            return Err(Errno::Again);
        }
        self.lifecycle_supported()?;
        self.pending_spawn = Some(spawn::Request::Fork(ForkRequest {
            tid: self.thread.tid,
        }));
        self.block(Wait::Spawn);
        Ok(0)
    }

    fn exec_supported(&self) -> Result<(), Errno> {
        self.lifecycle_supported()?;
        if self.thread.tid != self.status.pid {
            // De-threading a last surviving pthread changes its TID and must
            // also transfer its outstanding identity-bound obligations.
            return Err(Errno::Opnotsupp);
        }
        Ok(())
    }

    pub(super) fn request_exec(&mut self, path: u64, argv: u64, envp: u64) -> Result<u64, Errno> {
        if self.pending_spawn.is_some() {
            return Err(Errno::Again);
        }
        self.exec_supported()?;
        let request = ExecRequest::decode(self, path, argv, envp)?;
        self.pending_spawn = Some(spawn::Request::Exec(request));
        self.block(Wait::Spawn);
        Ok(0)
    }
}

impl Supervisor {
    #[inline(never)]
    pub(super) fn fork_process(
        &mut self,
        parent: usize,
        request: &ForkRequest,
        fs: &mut FileSystem,
    ) -> Result<u32, Errno> {
        let mut attempt = Attempt::default();
        let result = self.fork_process_accounted(parent, request, fs, &mut attempt);
        super::ai::admission(super::ai::Domain::SpawnReceipt, attempt, &result);
        result
    }

    #[inline(never)]
    fn fork_process_accounted(
        &mut self,
        parent: usize,
        request: &ForkRequest,
        fs: &mut FileSystem,
        attempt: &mut Attempt,
    ) -> Result<u32, Errno> {
        if !self.runners[parent].lifecycle_waiter(request.tid) {
            return Err(Errno::Intr);
        }
        self.runners[parent].lifecycle_supported()?;
        if self.runners[parent].process.process_creation_denied() {
            return Err(Errno::Again);
        }
        let parent_pid = self.runners[parent].status.pid;
        let receipt = self.admit_child_receipt(attempt)?;
        // A fork does not transfer foreground-terminal ownership to its child.
        let focus_pid = self.focus_pid;
        let slot = self.launch("idle", true)?;
        self.focus_pid = focus_pid;
        let child_pid = self.runners[slot].status.pid;
        let result = (|| {
            // launch() creates only these three temporary stdio references.
            // Release each backend immediately so no partial close batch loses
            // an already accepted release obligation if a later close fails.
            for fd in 0..3 {
                let released = self.runners[slot].process.close(fs, fd)?;
                super::objects::release(fs, released)?;
            }
            let (source, child) = if parent < slot {
                let (before, after) = self.runners.split_at_mut(slot);
                (&before[parent], &mut after[0])
            } else {
                let (before, after) = self.runners.split_at_mut(parent);
                (&after[0], &mut before[slot])
            };
            let context = source.thread.context.clone_for_fork()?;
            let identity = source.identity.ok_or(Errno::Io)?.child(child_pid)?;
            let owner = child.lease.ok_or(Errno::Io)?.0;
            // Install each acquired owner immediately. finish() can reclaim a
            // failed candidate without touching the parent's references.
            child.process = source.process.fork_descriptors(child_pid)?;
            child
                .executable
                .fork_from(&source.executable, slot, owner)?;
            child.heap.fork_from(&source.heap)?;
            #[cfg(target_arch = "aarch64")]
            {
                child.l2.0[0] = 0;
                for (index, root) in child.executable.roots() {
                    child.l2.0[index] = root;
                }
            }
            crate::process_arch::make_writable(
                child.arena.base_ptr() as u64,
                cyxia_posix::usermem::CODE_BYTES,
            )?;
            child.arena.clear();
            child.thread.context = context;
            child.thread.signals = source.thread.signals.for_fork();
            child.real_timer = source.real_timer.for_fork();
            child.thread.alt_stack = source.thread.alt_stack;
            // start() has already reset retry state, clear_tid, parked threads
            // and process-pending signals. Only the calling thread survives.
            child.thread.ready_since = now();
            child.thread.cpu_bound = source.thread.cpu_bound;
            child.threads.shared.actions = source.threads.shared.actions.for_fork();
            child.identity = Some(identity);
            child.linux = true;
            #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
            {
                // Accepted connections are inherited OFD capabilities. A server
                // child receives no new-listener or outbound creation authority.
                child.network_authority = match source.network_authority {
                    crate::network::NativeNetAuthority::LoopbackProbe => source.network_authority,
                    _ => crate::network::NativeNetAuthority::None,
                };
            }
            child.tee_stderr = source.tee_stderr;
            child.status.parent_pid = parent_pid;
            #[cfg(target_arch = "x86_64")]
            child.prepare_space()?;
            Ok(())
        })();
        if let Err(error) = result {
            self.kill_runner(slot, fs);
            return Err(error);
        }
        self.commit_child_receipt(receipt, parent_pid, child_pid, false);
        Ok(child_pid)
    }

    /// Prepare a new image in a stable, unoccupied Runner slot. Keeping the old
    /// slot alive until commit also keeps its user stack, TLS and CLOEXEC FDs
    /// intact when validation, grants, loader or page-table publication fails.
    #[inline(never)]
    pub(super) fn exec_process(
        &mut self,
        origin: usize,
        request: &ExecRequest,
        fs: &mut FileSystem,
    ) -> Result<(), Errno> {
        if !self.runners[origin].lifecycle_waiter(request.tid) {
            return Err(Errno::Intr);
        }
        self.runners[origin].exec_supported()?;
        let path =
            core::str::from_utf8(&request.path[..request.path_len]).map_err(|_| Errno::Inval)?;
        let resolved = self.runners[origin].process.resolved_path(fs, path)?;
        let info = self.runners[origin].resolved_stat(fs, resolved)?;
        if info.mode & 0o170000 != 0o100000 || info.mode & 0o111 == 0 {
            return Err(Errno::Access);
        }
        self.runners[origin].process.check_access(info, 1, false)?;
        if info.mode & 0o6000 != 0 {
            return Err(Errno::Opnotsupp);
        }
        // This source-port slice only admits the pinned immutable ELF catalog.
        // An existing executable script receives ENOEXEC, which permits Bash's
        // own script fallback; a missing path has already returned ENOENT.
        let (_, actual_path, bytes) = PORTED
            .iter()
            .find(|(_, p, _)| *p == resolved.as_str())
            .ok_or(Errno::Noexec)?;
        let plan = executable::parse_for_profile(
            bytes,
            crate::process_arch::IMAGE_ABI,
            super::super::exec_memory::PROFILE,
        )
        .map_err(|_| Errno::Noexec)?;
        let mut random = [0; 16];
        super::super::entropy::fill(&mut random)?;
        let candidate = self.stage_exec_runner(origin, fs)?;
        let result = (|| {
            let (source, target) = if origin < candidate {
                let (before, after) = self.runners.split_at_mut(candidate);
                (&before[origin], &mut after[0])
            } else {
                let (before, after) = self.runners.split_at_mut(origin);
                (&after[0], &mut before[candidate])
            };
            let owner = source.lease.ok_or(Errno::Io)?.0;
            // stage_exec_runner supplies an empty descriptor table. Each next
            // acquired owner is installed immediately for discard cleanup.
            target.process = source.process.prepare_exec_descriptors()?;
            let args: [&[u8]; 32] = core::array::from_fn(|i| {
                let [start, len] = request.args[i];
                &request.bytes[start as usize..(start + len) as usize]
            });
            let env: [&[u8]; 32] = core::array::from_fn(|i| {
                let [start, len] = request.env[i];
                &request.bytes[start as usize..(start + len) as usize]
            });
            let sp = target.executable.load(
                candidate,
                owner,
                &plan,
                super::super::exec_memory::StackInput {
                    random,
                    credentials: *target.process.credentials(),
                    argv: &args[..request.argc],
                    envp: &env[..request.envc],
                    execfn: actual_path.as_bytes(),
                },
            )?;
            #[cfg(target_arch = "aarch64")]
            for (index, root) in target.executable.roots() {
                target.l2.0[index] = root;
            }
            target.thread.context = Context::initialize(plan.entry, sp, true)?;
            target.thread.signals = source.thread.signals.for_exec();
            target.real_timer = source.real_timer.for_exec();
            target.threads.shared.pending = source.threads.shared.pending.for_exec();
            target.threads.shared.actions = source.threads.shared.actions.for_exec();
            target.threads.shared.job = source.threads.shared.job;
            // The reset candidate has a disabled alt stack, cleared clear_tid,
            // no retry state and no parked sibling. TLS starts at the ELF CRT.
            target.linux = true;
            #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
            {
                target.network_authority = match (source.network_authority, *actual_path) {
                    // The internet grant belongs only to the immutable
                    // `net-web-probe` launch entry; an exec into any other
                    // image drops it rather than inheriting SSH-era rules.
                    (crate::network::NativeNetAuthority::InternetClient, _) => {
                        crate::network::NativeNetAuthority::None
                    }
                    (_, "/bin/sshd" | "/bin/openssh-probe") => source.network_authority,
                    _ => crate::network::NativeNetAuthority::None,
                };
            }
            target.tee_stderr = source.tee_stderr;
            #[cfg(target_arch = "x86_64")]
            target.prepare_space()?;
            Ok(())
        })();
        if let Err(error) = result {
            self.discard_exec_runner(candidate, fs);
            return Err(error);
        }
        // Every fallible preparation step is complete. This retains PID and
        // native owner, retires old roots, and closes old FDs exactly once.
        self.commit_exec_runner(origin, candidate, fs);
        Ok(())
    }
}
