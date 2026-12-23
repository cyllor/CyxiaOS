//! Deferred process requests and waitable child receipts. Explicit Cyxia spawn
//! loads a new image; Linux fork is implemented by the process lifecycle owner.
use super::{Context, Errno, FileSystem, PORTED, Runner, Supervisor, UserState, Wait, now};
use cyxia_posix::{OPEN_MAX, executable, spawn::Mapping};

pub(super) const STRING_BYTES: usize = 4096;
/// Waitable child-receipt slots. The demo layout keeps 10 (8 occupied under the
/// demo admission reserve). The full-OS COSMIC session profile widens this to the
/// session slot count so the 13 direct children plus 18 applets (31 managed
/// children) plus headroom remain waitable; the session admission wiring selects
/// the versioned policy. Demo and existing full-os builds keep 10.
#[cfg(feature = "cosmic-session")]
const RECEIPTS: usize = 40;
#[cfg(not(feature = "cosmic-session"))]
const RECEIPTS: usize = 10;
#[derive(Clone, Copy)]
pub(super) enum Request {
    Spawn(SpawnRequest),
    Fork(super::process_lifecycle::ForkRequest),
    Exec(super::process_lifecycle::ExecRequest),
    Identity(super::process_groups::Request),
}
impl Request {
    fn tid(&self) -> u32 {
        match self {
            Self::Spawn(request) => request.tid,
            Self::Fork(request) => request.tid,
            Self::Exec(request) => request.tid,
            Self::Identity(request) => request.tid,
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct SpawnRequest {
    tid: u32,
    flags: u32,
    path: [u8; 96],
    path_len: usize,
    cwd: [u8; 96],
    cwd_len: Option<usize>,
    bytes: [u8; STRING_BYTES],
    args: [[u16; 2]; 32],
    argc: usize,
    env: [[u16; 2]; 32],
    envc: usize,
    mappings: [Mapping; OPEN_MAX],
    map_count: usize,
}
impl SpawnRequest {
    fn decode(runner: &Runner, address: u64) -> Result<Self, Errno> {
        let mut header = [0; 64];
        runner.copy_from(address, &mut header)?;
        let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
        let flags = u32::from_le_bytes(header[4..8].try_into().unwrap());
        if u32::from_le_bytes(header[..4].try_into().unwrap()) != 64
            || flags & !1 != 0
            || header[52..].iter().any(|b| *b != 0)
        {
            return Err(Errno::Inval);
        }
        let mut request = Self {
            tid: runner.thread.tid,
            flags,
            path: [0; 96],
            path_len: 0,
            cwd: [0; 96],
            cwd_len: None,
            bytes: [0; STRING_BYTES],
            args: [[0; 2]; 32],
            argc: 0,
            env: [[0; 2]; 32],
            envc: 0,
            mappings: [Mapping {
                source: -1,
                target: 0,
            }; OPEN_MAX],
            map_count: 0,
        };
        request.path_len = runner.path(word(8), &mut request.path)?;
        if request.path_len == 0 {
            return Err(Errno::Noent);
        }
        core::str::from_utf8(&request.path[..request.path_len]).map_err(|_| Errno::Inval)?;
        if word(32) != 0 {
            let n = runner.path(word(32), &mut request.cwd)?;
            core::str::from_utf8(&request.cwd[..n]).map_err(|_| Errno::Inval)?;
            request.cwd_len = Some(n);
        }
        let mut used = 0;
        request.argc = Self::vector(
            runner,
            word(16),
            &mut request.args,
            &mut request.bytes,
            &mut used,
        )?;
        request.envc = Self::vector(
            runner,
            word(24),
            &mut request.env,
            &mut request.bytes,
            &mut used,
        )?;
        if request.argc == 0 || request.args[0][1] == 0 {
            return Err(Errno::Inval);
        }
        request.map_count = u32::from_le_bytes(header[48..52].try_into().unwrap()) as usize;
        if request.map_count > OPEN_MAX {
            return Err(Errno::Inval);
        }
        let mut maps = [0; OPEN_MAX * 8];
        runner.copy_from(word(40), &mut maps[..request.map_count * 8])?;
        for (index, map) in request.mappings[..request.map_count].iter_mut().enumerate() {
            map.source = i32::from_le_bytes(maps[index * 8..index * 8 + 4].try_into().unwrap());
            map.target = i32::from_le_bytes(maps[index * 8 + 4..index * 8 + 8].try_into().unwrap());
        }
        Ok(request)
    }
    pub(super) fn vector(
        runner: &Runner,
        address: u64,
        spans: &mut [[u16; 2]; 32],
        bytes: &mut [u8; STRING_BYTES],
        used: &mut usize,
    ) -> Result<usize, Errno> {
        if address == 0 {
            return Err(Errno::Fault);
        }
        for index in 0..=spans.len() {
            let mut pointer = [0; 8];
            runner.copy_from(
                address.checked_add(index as u64 * 8).ok_or(Errno::Fault)?,
                &mut pointer,
            )?;
            let pointer = u64::from_le_bytes(pointer);
            if pointer == 0 {
                return Ok(index);
            }
            if index == spans.len() {
                return Err(Errno::TooBig);
            }
            let start = *used;
            loop {
                if *used == bytes.len() {
                    return Err(Errno::TooBig);
                }
                runner.copy_from(
                    pointer
                        .checked_add((*used - start) as u64)
                        .ok_or(Errno::Fault)?,
                    &mut bytes[*used..*used + 1],
                )?;
                let end = bytes[*used] == 0;
                *used += 1;
                if end {
                    break;
                }
            }
            spans[index] = [start as u16, (*used - start - 1) as u16];
        }
        unreachable!()
    }
}

#[derive(Clone, Copy)]
struct Receipt {
    parent: u32,
    child: u32,
    status: Option<u32>,
    auto_reap: bool,
    identity: cyxia_posix::process_identity::Identity,
    change: Option<cyxia_posix::process_identity::ChildChange>,
}
pub(super) struct Children {
    receipts: [Option<Receipt>; RECEIPTS],
}
impl Children {
    pub const fn new() -> Self {
        Self {
            receipts: [None; RECEIPTS],
        }
    }
    pub(super) fn identity(&self, pid: u32) -> Option<cyxia_posix::process_identity::Identity> {
        self.receipts
            .iter()
            .flatten()
            .find(|r| r.child == pid)
            .map(|r| r.identity)
    }
    pub(super) fn group_member(
        &self,
        group: u32,
    ) -> Option<cyxia_posix::process_identity::Identity> {
        self.receipts
            .iter()
            .flatten()
            .find(|r| r.identity.group() == group)
            .map(|r| r.identity)
    }
    pub(super) fn update_identity(&mut self, identity: cyxia_posix::process_identity::Identity) {
        if let Some(receipt) = self
            .receipts
            .iter_mut()
            .flatten()
            .find(|r| r.child == identity.pid())
        {
            receipt.identity = identity;
        }
    }
}

impl Runner {
    pub(super) fn request_spawn(&mut self, address: u64) -> Result<u64, Errno> {
        if self.pending_spawn.is_some() {
            return Err(Errno::Again);
        }
        let request = SpawnRequest::decode(self, address)?;
        self.pending_spawn = Some(Request::Spawn(request));
        self.block(Wait::Spawn);
        Ok(0)
    }
    pub(super) fn request_wait(
        &mut self,
        pid: u64,
        status: u64,
        options: u64,
        rusage: u64,
    ) -> Result<u64, Errno> {
        let target = cyxia_posix::process_identity::WaitTarget::decode(
            pid as i32,
            self.identity.ok_or(Errno::Io)?.group(),
        )?;
        if options & !(1 | 2 | 8) != 0 {
            return Err(Errno::Inval);
        }
        if rusage != 0 {
            return Err(Errno::Nosys);
        }
        if status != 0 {
            self.validate(status, 4, true)?;
        }
        self.block(Wait::Child {
            target,
            status,
            nonblock: options & 1 != 0,
            options: options as u32,
        });
        Ok(0)
    }
    pub(super) fn supervisor_result(&mut self, tid: u32, result: Result<u64, Errno>) {
        let value = result.unwrap_or_else(|e| (-(e as i64)) as u64);
        for thread in core::iter::once(&mut self.thread).chain(self.threads.parked.iter_mut()) {
            if thread.active && thread.tid == tid {
                thread.context.set_result(value);
                thread.waiting = None;
                thread.ready_since = now();
                self.status.wakeups = self.status.wakeups.saturating_add(1);
                break;
            }
        }
        self.refresh_thread_state();
    }
}

impl Supervisor {
    // Keep bounded spawn staging off the resident dispatch frame. Inlining it
    // makes every unrelated mmap syscall pay for argv/env and child metadata.
    #[inline(never)]
    fn spawn_image(
        &mut self,
        parent: usize,
        request: &SpawnRequest,
        fs: &mut FileSystem,
    ) -> Result<u32, Errno> {
        let mut attempt = cyxia_ai_runtime::accounting::Attempt::default();
        let result = self.spawn_image_accounted(parent, request, fs, &mut attempt);
        super::ai::admission(super::ai::Domain::SpawnReceipt, attempt, &result);
        result
    }
    #[inline(never)]
    fn spawn_image_accounted(
        &mut self,
        parent: usize,
        request: &SpawnRequest,
        fs: &mut FileSystem,
        attempt: &mut cyxia_ai_runtime::accounting::Attempt,
    ) -> Result<u32, Errno> {
        let path =
            core::str::from_utf8(&request.path[..request.path_len]).map_err(|_| Errno::Inval)?;
        if self.runners[parent].process.process_creation_denied() {
            return Err(Errno::Again);
        }
        let resolved = self.runners[parent].process.resolved_path(fs, path)?;
        let info = self.runners[parent].resolved_stat(fs, resolved)?;
        if info.mode & 0o170000 != 0o100000 {
            return Err(Errno::Access);
        }
        self.runners[parent].process.check_access(info, 1, false)?;
        if info.mode & 0o6000 != 0 {
            return Err(Errno::Opnotsupp);
        }
        let (_, actual_path, bytes) = PORTED
            .iter()
            .find(|(_, p, _)| *p == resolved.as_str())
            .ok_or(Errno::Noent)?;
        let plan = executable::parse_for_profile(
            bytes,
            crate::process_arch::IMAGE_ABI,
            super::super::exec_memory::PROFILE,
        )
        .map_err(|_| Errno::Inval)?;
        let cwd = request
            .cwd_len
            .map(|n| core::str::from_utf8(&request.cwd[..n]).unwrap());
        self.runners[parent].process.validate_spawn_descriptors(
            fs,
            cwd,
            &request.mappings[..request.map_count],
        )?;
        let parent_pid = self.runners[parent].status.pid;
        let parent_identity = self.runners[parent].identity.ok_or(Errno::Io)?;
        let parent_mask = self.runners[parent].thread.signals.mask();
        let child_actions = self.runners[parent].threads.shared.actions.for_exec();
        let receipt = self.admit_child_receipt(attempt)?;
        let mut random = [0; 16];
        super::super::entropy::fill(&mut random)?;
        let slot = self.launch("idle", true)?;
        let child_pid = self.runners[slot].status.pid;
        let result = (|| {
            let identity = parent_identity.child(child_pid)?.for_exec();
            // The temporary native launch owns only stdio. Close that set before
            // acquiring inherited references, so any error still has one owner.
            for released in self.runners[slot].process.close_all(fs)? {
                super::objects::release(fs, released)?;
            }
            let child_process = self.runners[parent].process.spawn_descriptors(
                fs,
                cwd,
                &request.mappings[..request.map_count],
                child_pid,
            )?;
            // All subsequent load failures are handled by finish() on this table.
            self.runners[slot].process = child_process;
            let args: [&[u8]; 32] = core::array::from_fn(|i| {
                let [start, len] = request.args[i];
                &request.bytes[start as usize..(start + len) as usize]
            });
            let env: [&[u8]; 32] = core::array::from_fn(|i| {
                let [start, len] = request.env[i];
                &request.bytes[start as usize..(start + len) as usize]
            });
            if cfg!(feature = "cosmic-session") && actual_path.as_bytes().ends_with(b"cosmic-comp")
            {
                for entry in &env[..request.envc] {
                    super::super::log(b"COMP_ENV ");
                    super::super::log(entry);
                    super::super::log(b"\n");
                }
            }
            let runner = &mut self.runners[slot];
            let owner = runner.lease.ok_or(Errno::Io)?.0;
            let sp = runner.executable.load(
                slot,
                owner,
                &plan,
                super::super::exec_memory::StackInput {
                    random,
                    credentials: *runner.process.credentials(),
                    argv: &args[..request.argc],
                    envp: &env[..request.envc],
                    execfn: actual_path.as_bytes(),
                },
            )?;
            #[cfg(target_arch = "aarch64")]
            {
                runner.l2.0[0] = 0;
                for (index, root) in runner.executable.roots() {
                    runner.l2.0[index] = root;
                }
            }
            crate::process_arch::make_writable(
                runner.arena.base_ptr() as u64,
                cyxia_posix::usermem::CODE_BYTES,
            )?;
            runner.arena.clear();
            runner.thread.context = Context::initialize(plan.entry, sp, true)?;
            runner.thread.signals.set_mask(parent_mask);
            runner.threads.shared.actions = child_actions;
            runner.identity = Some(identity);
            runner.process.enable_linux_credentials();
            runner.linux = true;
            #[cfg(feature = "v0303-desktop-chrome-selftest")]
            {
                runner.browser_button = *actual_path == "/bin/chromium-launcher";
            }
            runner.tee_stderr = cfg!(feature = "cosmic-session")
                && (actual_path.as_bytes().ends_with(b"cosmic-comp")
                    || (cfg!(feature = "v0303-desktop-chrome-selftest")
                        && matches!(*actual_path, "/bin/chromium-launcher" | "/bin/cosmic-panel" | "/bin/cosmic-bg")));
            runner.status.parent_pid = parent_pid;
            Ok(())
        })();
        if let Err(error) = result {
            self.kill_runner(slot, fs);
            return Err(error);
        }
        self.commit_child_receipt(receipt, parent_pid, child_pid, request.flags & 1 != 0);
        #[cfg(not(feature = "full-os"))]
        super::super::log(b"SPAWN_CHILD pid,parent AI_DIRECT model=8193 image_model=8195\n");
        #[cfg(feature = "full-os")]
        super::super::log(b"SPAWN_CHILD pid,parent AI_DIRECT model=8193 image_model=8197\n");
        super::super::hex(child_pid as u64);
        super::super::hex(parent_pid as u64);
        Ok(child_pid)
    }
    #[inline(never)]
    pub(super) fn service_spawn(&mut self, parent: usize, fs: &mut FileSystem) {
        let Some(request) = self.runners[parent].pending_spawn.take() else {
            return;
        };
        let tid = request.tid();
        // A signal can cancel the origin while the request waits for the
        // serialized service phase. Never publish a child for a stale waiter.
        if !self.runners[parent].lifecycle_waiter(tid) {
            return;
        }
        let result = match request {
            Request::Spawn(request) => self.spawn_image(parent, &request, fs).map(u64::from),
            Request::Fork(request) => self.fork_process(parent, &request, fs).map(u64::from),
            Request::Exec(request) => match self.exec_process(parent, &request, fs) {
                Ok(()) => return, // The old image and waiter no longer exist.
                Err(error) => Err(error),
            },
            Request::Identity(request) => self.process_identity_operation(parent, request),
        };
        // A deferred terminal-state operation can discover that its caller
        // became background and hand its replay to Wait::Signal instead.
        if self.runners[parent].lifecycle_waiter(tid) {
            self.runners[parent].supervisor_result(tid, result);
        }
    }
    /// Preflight under the supervisor's exclusive ownership. No receipt is
    /// published until the child owns all of its memory and descriptors.
    pub(super) fn admit_child_receipt(
        &mut self,
        attempt: &mut cyxia_ai_runtime::accounting::Attempt,
    ) -> Result<usize, Errno> {
        self.publish_child_exits();
        let free = self
            .children
            .receipts
            .iter()
            .filter(|r| r.is_none())
            .count();
        #[cfg(feature = "cosmic-session")]
        attempt.proposed(cyxia_ai_runtime::SESSION_PROCESS_MODEL_ID);
        #[cfg(not(feature = "cosmic-session"))]
        attempt.proposed(8193);
        #[cfg(feature = "cosmic-session")]
        let (allowed, model) = cyxia_ai_runtime::session_process_memory_policy(free as u32, 1)
            .map_err(|_| Errno::Io)?;
        #[cfg(not(feature = "cosmic-session"))]
        let (allowed, model) =
            cyxia_ai_runtime::user_memory_policy(free as u32, 1).map_err(|_| Errno::Io)?;
        attempt.decided(allowed, model);
        if !allowed {
            return Err(Errno::Again);
        }
        self.children
            .receipts
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Again)
    }
    pub(super) fn commit_child_receipt(
        &mut self,
        slot: usize,
        parent: u32,
        child: u32,
        auto_reap: bool,
    ) {
        assert!(self.children.receipts[slot].is_none());
        let identity = self
            .runners
            .iter()
            .find(|r| r.status.pid == child && r.status.state.active())
            .and_then(|r| r.identity)
            .expect("published child identity");
        self.children.receipts[slot] = Some(Receipt {
            parent,
            child,
            status: None,
            auto_reap,
            identity,
            change: None,
        });
        super::ai::record(super::ai::Domain::SpawnReceipt, |c| c.grant(1));
        self.refresh_job_control(false);
    }
    /// Freeze terminal outcomes while their Runner still owns the old PID.
    /// CPU0 calls this before any slot reuse, as well as during normal collection.
    /// No usercopy or scheduling occurs here; only the first publication sends
    /// SIGCHLD, and each removed receipt releases its one accounting charge.
    pub(super) fn publish_child_exits(&mut self) {
        // Detect lost living-parent links before receipt cleanup rewrites
        // parent_pid or a subsequent launch reuses a terminated Runner slot.
        self.refresh_job_control(true);
        for receipt in &mut self.children.receipts {
            let Some(child) = receipt else {
                continue;
            };
            let parent_alive = self
                .runners
                .iter()
                .any(|r| r.status.pid == child.parent && r.status.state.active());
            if !parent_alive {
                // Kernel-owned orphan: it may finish independently, with no
                // caller left to consume an exit receipt. PIDs never recycle.
                if let Some(orphan) = self
                    .runners
                    .iter_mut()
                    .find(|r| r.status.pid == child.child)
                {
                    orphan.status.parent_pid = 0;
                }
                *receipt = None;
                super::ai::record(super::ai::Domain::SpawnReceipt, |c| c.release(1));
                continue;
            }
            if child.status.is_none() {
                let Some(runner) = self
                    .runners
                    .iter_mut()
                    .find(|r| r.status.pid == child.child)
                else {
                    continue;
                };
                if let Some(identity) = runner.identity {
                    child.identity = identity;
                }
                let change = runner.threads.shared.job.take_change();
                if !runner.status.state.active() {
                    let signal = runner.status.exit_signal;
                    let status = if signal == 0 {
                        (runner.status.code & 255) << 8
                    } else {
                        signal & 127
                    };
                    child.status = Some(status);
                    child.change = None;
                    if let Some(parent) = self
                        .runners
                        .iter_mut()
                        .find(|r| r.status.pid == child.parent)
                    {
                        let _ = parent.threads.shared.pending.raise(
                            &parent.threads.shared.actions,
                            17,
                            cyxia_posix::signal::Info {
                                code: if signal == 0 { 1 } else { 2 },
                                sender_pid: child.child,
                                address: if signal == 0 {
                                    (status >> 8) as u64
                                } else {
                                    signal as u64
                                },
                            },
                            false,
                        );
                    }
                    if child.auto_reap {
                        *receipt = None;
                        super::ai::record(super::ai::Domain::SpawnReceipt, |c| c.release(1));
                    }
                } else if let Some(change) = change {
                    // The existing child receipt retains the latest job state
                    // without releasing its lifecycle charge. A later exit
                    // supersedes it, and a failed status copy never consumes it.
                    child.change = Some(change);
                    if let Some(parent) = self
                        .runners
                        .iter_mut()
                        .find(|r| r.status.pid == child.parent)
                    {
                        let action = parent.threads.shared.actions.action(17).expect("SIGCHLD");
                        if action.flags & cyxia_posix::signal::SA_NOCLDSTOP == 0 {
                            let (code, status) = match change {
                                cyxia_posix::process_identity::ChildChange::Stopped(signal) => {
                                    (5, u64::from(signal))
                                }
                                cyxia_posix::process_identity::ChildChange::Continued => (6, 18),
                            };
                            let _ = parent.raise_process_signal(
                                17,
                                cyxia_posix::signal::Info {
                                    code,
                                    sender_pid: child.child,
                                    address: status,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    pub(super) fn collect_children(&mut self) {
        self.publish_child_exits();
        for runner in &mut self.runners {
            if !runner.status.state.active()
                || (runner.status.state == UserState::Waiting
                    && runner
                        .threads
                        .shared
                        .idle_wait
                        .is_some_and(|idle| !idle.has_child))
            {
                continue;
            }
            // Move each parked record through the foreground usercopy context;
            // only this one process's address space is consulted.
            for index in 0..super::threads::MAX_THREADS {
                if index != 0 {
                    // Only Child waits need this selected usercopy context.
                    // Other 4KiB records retain their owner and wait state in place.
                    if !matches!(
                        runner.threads.parked[index - 1].waiting,
                        Some(Wait::Child { .. })
                    ) {
                        continue;
                    }
                    core::mem::swap(&mut runner.thread, &mut runner.threads.parked[index - 1]);
                }
                if let Some(Wait::Child {
                    target,
                    status,
                    nonblock,
                    options,
                }) = runner.thread.waiting
                {
                    let matches = |r: &Receipt| {
                        r.parent == runner.status.pid
                            && !r.auto_reap
                            && target.matches(r.child, r.identity.group())
                    };
                    let ready = self.children.receipts.iter().position(|r| {
                        r.as_ref().is_some_and(|r| {
                            matches(r)
                                && (r.status.is_some()
                                    || r.change.is_some_and(|change| change.selected(options)))
                        })
                    });
                    let exists = self.children.receipts.iter().flatten().any(matches);
                    let result = if let Some(index) = ready {
                        let receipt = self.children.receipts[index].unwrap();
                        let wait_status = receipt.status.unwrap_or_else(|| {
                            receipt.change.expect("selected child change").wait_status()
                        });
                        let copy = if status == 0 {
                            Ok(())
                        } else {
                            runner.copy_to(status, &wait_status.to_le_bytes())
                        };
                        Some(copy.map(|()| {
                            if receipt.status.is_some() {
                                self.children.receipts[index] = None;
                                super::ai::record(super::ai::Domain::SpawnReceipt, |c| {
                                    c.release(1)
                                });
                            } else {
                                self.children.receipts[index].as_mut().unwrap().change = None;
                            }
                            receipt.child as u64
                        }))
                    } else if !exists {
                        Some(Err(Errno::Child))
                    } else if nonblock {
                        Some(Ok(0))
                    } else {
                        None
                    };
                    if let Some(result) = result {
                        runner.supervisor_result(runner.thread.tid, result);
                    }
                }
                if index != 0 {
                    core::mem::swap(&mut runner.thread, &mut runner.threads.parked[index - 1]);
                }
            }
            runner.refresh_thread_state();
        }
    }
}
