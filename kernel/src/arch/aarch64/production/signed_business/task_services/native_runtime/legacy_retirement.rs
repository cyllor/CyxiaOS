//! Finite cleanup of the legacy two-context runtime. No phase waits while
//! Group metadata is borrowed. The coordinator retains the original request
//! until the Recovery grant which performed the final phase has settled.
use super::*;
use cyxia_prototype::domains::Error as SchedulerError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle, Creation, Continuation, ThreadStart, RobustPending, RobustNode, ThreadFinish,
    ChildFds, ChildForks, ChildVm, ChildRoot, ChildTask, ChildD02,
    Dynamic, PreparedFds, ParentFds, ParentForks, ParentVm, ParentRoot,
    ParentTask, Effects, Done, Published, Poisoned,
}

pub(super) struct Drain {
    phase: Phase,
    group: bool,
    actor: Identity,
    code: i32,
    child_terminal: bool,
    child_exit_at: u64,
    context: u8,
    fd: usize,
    remaining: u8,
    head: u64,
    node: u64,
    offset: u64,
    pending: u64,
}

impl Drain {
    pub(super) const fn new() -> Self {
        Self {
            phase: Phase::Idle, group: false,
            actor: Identity { id: 0, generation: 0 }, code: 0,
            child_terminal: false, child_exit_at: 0, context: 1, fd: 0,
            remaining: 0, head: 0, node: 0, offset: 0, pending: 0,
        }
    }
}

fn busy(error: RuntimeError) -> bool {
    matches!(error, RuntimeError::Retained | RuntimeError::Rejected(-11))
}
fn native(error: Errno) -> SvcError {
    if matches!(error, Errno::Again | Errno::Busy) { SvcError::Busy } else { SvcError::Stale }
}

impl Group {
    /// Start from a protected mailbox, never from an EL0 supplied completion
    /// flag. Replaying the same request preserves every phase and timestamp.
    pub(in super::super) fn runtime_legacy_begin_retirement(
        &mut self, group: bool, actor: Identity, code: i32,
    ) -> Result<(), SvcError> {
        let drain = &mut self.runtime.legacy_retirement;
        if !matches!(drain.phase, Phase::Idle | Phase::Published) {
            return if (drain.group, drain.actor, drain.code) == (group, actor, code) {
                Ok(())
            } else { Err(SvcError::Stale) };
        }
        let expected = if group { self.owner.actor } else { self.child.actor };
        if actor != expected || (!group && !self.has_child()) { return Err(SvcError::Stale); }
        self.runtime.legacy_retirement = Drain {
            phase: Phase::Creation, group, actor, code, ..Drain::new()
        };
        Ok(())
    }

    /// One phase, at most one robust node or four descriptors. VM retirement
    /// keeps its own exact stop/TLB/frame cursor; temporary absence of an ACK
    /// never completes this phase. The caller supplies an already paid turn.
    pub(in super::super) fn runtime_legacy_retirement_step(&mut self, deadline: u64) -> Result<bool, SvcError> {
        use Phase::*;
        match self.runtime.legacy_retirement.phase {
            Creation => {
                if self.runtime.legacy_retirement.group {
                    if !self.runtime_drain_creation_step() { return Ok(false); }
                    if self.receipt.is_none()
                        && try_scheduler(|scheduler| scheduler.thread_affinity(self.child_key())
                            == Err(SchedulerError::Stale)) != Some(true)
                    { return Ok(false); }
                    self.linux.close();
                    self.publish_application_retirement(1);
                }
                self.runtime.legacy_retirement.child_terminal = self.has_child();
                self.runtime.legacy_retirement.phase = Continuation;
            }
            Continuation => {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                if !self.dynamic_retirement_pending_step(
                    self.runtime.legacy_retirement.group,
                    self.runtime.legacy_retirement.actor, deadline,
                ).map_err(native)? { return Ok(false); }
                let _ = deadline;
                self.runtime.legacy_retirement.phase = ThreadStart;
            }
            ThreadStart => {
                let index = usize::from(self.runtime.legacy_retirement.context);
                if let Some(operation) = self.runtime.contexts[index].pipe_operation.as_mut() {
                    if operation.lease.finish(&mut self.runtime.pipes).is_err() { return Ok(false); }
                }
                self.runtime.contexts[index].pipe_operation = None;
                self.runtime.contexts[index].retained = false;
                let head = self.runtime.contexts[index].robust_list;
                if head == 0 {
                    self.runtime.legacy_retirement.phase = ThreadFinish;
                    return Ok(false);
                }
                let space = self.runtime_space_for(index);
                let header = [self.runtime_read_u64(space, head),
                    self.runtime_read_u64(space, head.saturating_add(8)),
                    self.runtime_read_u64(space, head.saturating_add(16))];
                if header.iter().any(|result| result.is_err_and(busy)) { return Ok(false); }
                if let [Ok(node), Ok(offset), Ok(pending)] = header {
                    let drain = &mut self.runtime.legacy_retirement;
                    drain.head = head; drain.node = node; drain.offset = offset;
                    drain.pending = pending; drain.remaining = 64; drain.phase = RobustPending;
                } else {
                    self.runtime.contexts[index].robust_list = 0;
                    self.runtime.legacy_retirement.phase = ThreadFinish;
                }
            }
            RobustPending => {
                let drain = &self.runtime.legacy_retirement;
                let (index, pending, offset) = (usize::from(drain.context), drain.pending, drain.offset);
                if pending != 0 && pending & 1 == 0 {
                    if let Some(address) = pending.checked_add_signed(offset as i64) {
                        if !self.runtime_owner_died(index, self.runtime_space_for(index), address) {
                            return Ok(false);
                        }
                    }
                }
                self.runtime.legacy_retirement.phase = RobustNode;
            }
            RobustNode => {
                let drain = &self.runtime.legacy_retirement;
                let (index, node, offset, pending) =
                    (usize::from(drain.context), drain.node, drain.offset, drain.pending);
                if drain.remaining == 0 || node == drain.head || node == 0 || node & 1 != 0 {
                    self.runtime.contexts[index].robust_list = 0;
                    self.runtime.legacy_retirement.phase = ThreadFinish;
                    return Ok(false);
                }
                let space = self.runtime_space_for(index);
                if node != pending {
                    if let Some(address) = node.checked_add_signed(offset as i64) {
                        if !self.runtime_owner_died(index, space, address) { return Ok(false); }
                    }
                }
                match self.runtime_read_u64(space, node) {
                    Ok(next) => {
                        self.runtime.legacy_retirement.node = next;
                        self.runtime.legacy_retirement.remaining -= 1;
                    }
                    Err(error) if busy(error) => return Ok(false),
                    Err(_) => {
                        self.runtime.contexts[index].robust_list = 0;
                        self.runtime.legacy_retirement.phase = ThreadFinish;
                    }
                }
            }
            ThreadFinish => {
                let index = usize::from(self.runtime.legacy_retirement.context);
                if self.runtime.contexts[index].robust_list != 0 { return Err(SvcError::Stale); }
                if !self.runtime_thread_exit(index) { return Ok(false); }
                self.runtime.contexts[index].exit_pending = false;
                if index == 1 {
                    if let Some(child) = self.runtime.child.as_mut() {
                        child.registration.retire(); child.released = false;
                    }
                    #[cfg(feature = "v0303-native-fork-vm-trial")]
                    { self.runtime.child_failure = None; }
                    self.runtime.legacy_retirement.phase = ChildFds;
                } else {
                    self.runtime.legacy_retirement.phase = Dynamic;
                }
            }
            ChildFds | PreparedFds | ParentFds => {
                let phase = self.runtime.legacy_retirement.phase;
                for _ in 0..4 {
                    let fd = self.runtime.legacy_retirement.fd;
                    if fd == cyxia_posix::OPEN_MAX { break; }
                    let table = match phase {
                        ChildFds => self.runtime.processes[1].descriptors.as_mut(),
                        PreparedFds => self.runtime.prepared_exec.as_mut(),
                        ParentFds => self.runtime.processes[0].descriptors.as_mut(),
                        _ => unreachable!(),
                    };
                    if let Some(table) = table {
                        match table.identity(fd as i32) {
                            Ok(_) => if table.close(&mut self.runtime.pipes, fd as i32).is_err() {
                                self.runtime.legacy_retirement.phase = Poisoned;
                                return Err(SvcError::Stale);
                            },
                            Err(PosixError::Badf) => (),
                            Err(_) => {
                                self.runtime.legacy_retirement.phase = Poisoned;
                                return Err(SvcError::Stale);
                            }
                        }
                    }
                    self.runtime.legacy_retirement.fd += 1;
                }
                if self.runtime.legacy_retirement.fd == cyxia_posix::OPEN_MAX {
                    match phase {
                        ChildFds => self.runtime.processes[1].descriptors = None,
                        PreparedFds => self.runtime.prepared_exec = None,
                        ParentFds => self.runtime.processes[0].descriptors = None,
                        _ => unreachable!(),
                    }
                    self.runtime.legacy_retirement.fd = 0;
                    self.runtime.legacy_retirement.phase = match phase {
                        ChildFds => ChildForks, PreparedFds => ParentFds, _ => ParentForks,
                    };
                }
            }
            ChildForks => {
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                if let Some(key) = self.vm.legacy_child_key() {
                    self.vm.drain_fork_jobs(key).map_err(native)?;
                }
                self.runtime.legacy_retirement.phase = ChildVm;
            }
            ChildVm => {
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                if let Some(key) = self.vm.legacy_child_key() {
                    self.vm.with_space(key, |view| view.try_retire_step()).map_err(native)?;
                }
                self.runtime.legacy_retirement.phase = ChildRoot;
            }
            ChildRoot => {
                if let Some(root) = self.child.tables {
                    let root = root.fixed().ok_or(SvcError::Stale)?;
                    if !root.bound_to(self.child.backing, self.child.actor, GROUP_CPU, CHILD_ASID) {
                        return Err(SvcError::Stale);
                    }
                    let clear = || with_static_table_ledger(|ledger| root.clear(ledger));
                    #[cfg(feature = "v0303-native-fork-vm-trial")]
                    {
                        let registration = self.runtime_legacy_fork_registration().ok_or(SvcError::Stale)?;
                        owner_context::with_registration(registration, clear)??;
                    }
                    #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
                    clear()?;
                    self.child.tables = None;
                }
                self.child_context = user::Context::empty(); self.child_sleep = None;
                self.runtime.legacy_retirement.phase = ChildTask;
            }
            ChildTask => {
                if self.runtime.legacy_retirement.child_terminal {
                    match try_scheduler(|scheduler| scheduler.remove(self.child_key())) {
                        Some(Ok(())) => (),
                        None | Some(Err(SchedulerError::Busy)) => return Ok(false),
                        _ => return Err(SvcError::Stale),
                    }
                }
                self.runtime.legacy_retirement.phase = ChildD02;
            }
            ChildD02 => {
                if self.runtime.legacy_retirement.child_terminal {
                    let Some(result) = try_scheduler(|scheduler| {
                        if scheduler.thread_affinity(self.child_key()) != Err(SchedulerError::Stale) {
                            return Err(SvcError::Stale);
                        }
                        let at = now_ns();
                        // SAFETY: the scheduler gate also serializes D02
                        // policy admission. Retain this exact phase on Busy.
                        unsafe { &mut *addr_of_mut!(D02) }
                            .exited(self.child.actor, at, || Ok(()))
                            .map_err(|_| SvcError::Stale)?;
                        Ok(at)
                    }) else {
                        return Ok(false);
                    };
                    let at = result?;
                    self.runtime.legacy_retirement.child_exit_at = at;
                }
                if self.runtime.legacy_retirement.group {
                    self.runtime.legacy_retirement.context = 0;
                    self.runtime.legacy_retirement.phase = ThreadStart;
                } else { self.runtime.legacy_retirement.phase = Done; }
            }
            Dynamic => {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                if !self.dynamic_finalizer_step().map_err(native)? { return Ok(false); }
                self.runtime.legacy_retirement.phase = PreparedFds;
            }
            ParentForks => {
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                self.vm.drain_fork_jobs(self.vm.root_key()).map_err(native)?;
                self.runtime.legacy_retirement.phase = ParentVm;
            }
            ParentVm => {
                let linux = &mut self.linux;
                self.vm.with_space(self.vm.root_key(), |view| {
                    view.try_retire_step()?; linux.vm_retired(view); Ok(())
                }).map_err(native)?;
                self.runtime.legacy_retirement.phase = ParentRoot;
            }
            ParentRoot => {
                if let Some(root) = self.owner.tables {
                    let root = root.fixed().ok_or(SvcError::Stale)?;
                    if !root.bound_to(self.owner.backing, self.owner.actor,
                        GROUP_CPU, 0xB0 + GROUP_CPU as u8) { return Err(SvcError::Stale); }
                    with_static_table_ledger(|ledger| root.clear(ledger))?;
                    self.owner.tables = None;
                }
                self.runtime.legacy_retirement.phase = ParentTask;
            }
            ParentTask => {
                match try_scheduler(|scheduler| scheduler.remove(thread(GROUP_CPU, self.owner.actor.generation))) {
                    Some(Ok(())) => (),
                    None | Some(Err(SchedulerError::Busy)) => return Ok(false),
                    _ => return Err(SvcError::Stale),
                }
                self.runtime.legacy_retirement.phase = Effects;
            }
            Effects => {
                if !self.runtime_legacy_effects_retired() { return Err(SvcError::Stale); }
                if !self.native_owner_legacy_shutdown_complete() { return Ok(false); }
                self.runtime.exec = None; self.runtime.exec_in_progress = None;
                self.runtime.launch = None; self.join = None; self.parallel_faults = [None; 2];
                self.runtime.legacy_retirement.phase = Done;
            }
            Done => return Ok(true),
            Idle | Published | Poisoned => return Err(SvcError::Stale),
        }
        Ok(false)
    }

    pub(in super::super) fn runtime_legacy_effects_retired(&self) -> bool {
        matches!(self.runtime.legacy_retirement.phase, Phase::Effects | Phase::Done | Phase::Published)
            && self.runtime.legacy_retirement.group && self.pending.is_none()
            && self.runtime.admission.is_none() && self.owner.tables.is_none()
            && self.child.tables.is_none() && self.runtime.prepared_exec.is_none()
            && self.runtime.processes.iter().all(|row| row.descriptors.is_none())
            && self.runtime.contexts.iter().all(|row| row.wait.is_none() && row.pipe_operation.is_none())
            && unsafe { &*addr_of!(OBJECTS) }.snapshot().references == 0
    }

    /// Only the coordinator with the successful final grant receipt calls
    /// this. D02's historical create result is retained; only live occupancy
    /// and this exact terminal child lifetime may now become reusable.
    pub(in super::super) fn runtime_legacy_publish_retirement(&mut self) {
        if self.runtime.legacy_retirement.phase != Phase::Done { fatal(BUSINESS_FAULT); }
        if self.runtime.legacy_retirement.child_terminal {
            let (code, at) = (self.runtime.legacy_retirement.code, self.runtime.legacy_retirement.child_exit_at);
            self.receipt.as_mut().unwrap_or_else(|| fatal(BUSINESS_FAULT)).terminal = Some((code, at));
            observe_child_terminal(self.child.actor, code, at); count(11, 1);
            self.runtime_child_retirement_complete();
            self.runtime.legacy_retirement.child_terminal = false;
        }
        if self.runtime.legacy_retirement.group {
            if !self.runtime_legacy_effects_retired() { fatal(BUSINESS_FAULT); }
            report(12, 0); report(13, 0); report(2, 4);
            CONTINUATION_REPORT[6].store(0, Ordering::Release);
            self.publish_application_retirement(2);
        }
        self.runtime.legacy_retirement.phase = Phase::Published;
    }
}
