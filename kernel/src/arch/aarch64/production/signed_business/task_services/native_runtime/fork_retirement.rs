//! Paid, finite retirement steps for the static legacy two-slot VM pool.
//! Existing Group records keep all original identities, tickets and resources.
use super::*;
use cyxia_prototype::domains::Error as SchedulerError;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Creation,
    ThreadStart,
    RobustPending,
    RobustNode,
    ThreadFinish,
    PreparedFds,
    ChildFds,
    ParentFds,
    ChildForks,
    ChildVm,
    ChildRoot,
    ChildTask,
    ChildD02,
    ParentForks,
    ParentVm,
    ParentRoot,
    ParentTask,
    Effects,
    Done,
    Published,
    Poisoned,
}

pub(super) struct Drain {
    phase: Phase,
    context: u8,
    fd: u8,
    remaining: u8,
    head: u64,
    node: u64,
    offset: u64,
    pending: u64,
    child_terminal: bool,
    child_exit_at: u64,
}
impl Drain {
    pub(super) const fn new() -> Self {
        Self {
            phase: Phase::Creation,
            context: 0,
            fd: 0,
            remaining: 0,
            head: 0,
            node: 0,
            offset: 0,
            pending: 0,
            child_terminal: false,
            child_exit_at: 0,
        }
    }
}

fn busy(error: RuntimeError) -> bool {
    matches!(error, RuntimeError::Retained | RuntimeError::Rejected(-11))
}
fn native(error: Errno) -> SvcError {
    if error == Errno::Again {
        SvcError::Busy
    } else {
        SvcError::Stale
    }
}

impl Group {
    /// At most one lifecycle phase, one robust node, four FD slots, or the
    /// existing single VM retirement batch. No scheduler/ledger wait loop.
    pub(in super::super) fn runtime_fork_shutdown_step(&mut self) -> Result<bool, SvcError> {
        use Phase::*;
        match self.runtime.fork_retirement.phase {
            Creation => {
                if !self.runtime_drain_creation_step() {
                    return Ok(false);
                }
                let accepted = self.has_child();
                if self.receipt.is_none()
                    && try_scheduler(|scheduler| {
                        scheduler.thread_affinity(self.child_key()) == Err(SchedulerError::Stale)
                    }) != Some(true)
                {
                    return Ok(false);
                }
                self.runtime.fork_retirement.child_terminal = accepted;
                self.publish_application_retirement(1);
                self.linux.close();
                self.runtime.fork_retirement.phase = ThreadStart;
            }
            ThreadStart => {
                let index = usize::from(self.runtime.fork_retirement.context);
                if let Some(operation) = self.runtime.contexts[index].pipe_operation.as_mut() {
                    if operation.lease.finish(&mut self.runtime.pipes).is_err() {
                        return Ok(false);
                    }
                }
                self.runtime.contexts[index].pipe_operation = None;
                self.runtime.contexts[index].retained = false;
                let head = self.runtime.contexts[index].robust_list;
                if head == 0 {
                    self.runtime.fork_retirement.phase = ThreadFinish;
                    return Ok(false);
                }
                let space = self.runtime_space_for(index);
                let header = [
                    self.runtime_read_u64(space, head),
                    self.runtime_read_u64(space, head.saturating_add(8)),
                    self.runtime_read_u64(space, head.saturating_add(16)),
                ];
                if header.iter().any(|result| result.is_err_and(busy)) {
                    return Ok(false);
                }
                if let [Ok(node), Ok(offset), Ok(pending)] = header {
                    let drain = &mut self.runtime.fork_retirement;
                    drain.head = head;
                    drain.node = node;
                    drain.offset = offset;
                    drain.pending = pending;
                    drain.remaining = 64;
                    drain.phase = RobustPending;
                } else {
                    self.runtime.contexts[index].robust_list = 0;
                    self.runtime.fork_retirement.phase = ThreadFinish;
                }
            }
            RobustPending => {
                let drain = &self.runtime.fork_retirement;
                let (index, pending, offset) =
                    (usize::from(drain.context), drain.pending, drain.offset);
                if pending != 0 && pending & 1 == 0 {
                    if let Some(address) = pending.checked_add_signed(offset as i64) {
                        if !self.runtime_owner_died(index, self.runtime_space_for(index), address) {
                            return Ok(false);
                        }
                    }
                }
                self.runtime.fork_retirement.phase = RobustNode;
            }
            RobustNode => {
                let drain = &self.runtime.fork_retirement;
                let (index, node, offset, pending) = (
                    usize::from(drain.context),
                    drain.node,
                    drain.offset,
                    drain.pending,
                );
                if drain.remaining == 0 || node == drain.head || node == 0 || node & 1 != 0 {
                    self.runtime.contexts[index].robust_list = 0;
                    self.runtime.fork_retirement.phase = ThreadFinish;
                    return Ok(false);
                }
                let space = self.runtime_space_for(index);
                if node != pending {
                    if let Some(address) = node.checked_add_signed(offset as i64) {
                        if !self.runtime_owner_died(index, space, address) {
                            return Ok(false);
                        }
                    }
                }
                match self.runtime_read_u64(space, node) {
                    Ok(next) => {
                        self.runtime.fork_retirement.node = next;
                        self.runtime.fork_retirement.remaining -= 1;
                    }
                    Err(error) if busy(error) => return Ok(false),
                    Err(_) => {
                        self.runtime.contexts[index].robust_list = 0;
                        self.runtime.fork_retirement.phase = ThreadFinish;
                    }
                }
            }
            ThreadFinish => {
                let index = usize::from(self.runtime.fork_retirement.context);
                // The retained cursor has already exhausted/finished the
                // robust list; the shared helper cannot traverse it again.
                if self.runtime.contexts[index].robust_list != 0 {
                    return Err(SvcError::Stale);
                }
                if !self.runtime_thread_exit(index) {
                    return Ok(false);
                }
                self.runtime.contexts[index].exit_pending = false;
                if index == 0 {
                    self.runtime.fork_retirement.context = 1;
                    self.runtime.fork_retirement.phase = ThreadStart;
                } else {
                    if let Some(child) = self.runtime.child.as_mut() {
                        child.registration.retire();
                        child.released = false;
                    }
                    self.runtime.child_failure = None;
                    self.runtime.fork_retirement.phase = PreparedFds;
                }
            }
            PreparedFds | ChildFds | ParentFds => {
                let phase = self.runtime.fork_retirement.phase;
                // Four FD indices per paid turn; native-owner metadata has
                // OPEN_MAX=16. A backend error after FD removal poisons this
                // drain instead of being washed into success by Badf retry.
                for _ in 0..4 {
                    let fd = usize::from(self.runtime.fork_retirement.fd);
                    if fd == cyxia_posix::OPEN_MAX {
                        break;
                    }
                    let table = match phase {
                        PreparedFds => self.runtime.prepared_exec.as_mut(),
                        ChildFds => self.runtime.processes[1].descriptors.as_mut(),
                        ParentFds => self.runtime.processes[0].descriptors.as_mut(),
                        _ => unreachable!(),
                    };
                    if let Some(table) = table {
                        match table.identity(fd as i32) {
                            Ok(_) => {
                                if table.close(&mut self.runtime.pipes, fd as i32).is_err() {
                                    self.runtime.fork_retirement.phase = Poisoned;
                                    return Err(SvcError::Stale);
                                }
                            }
                            Err(PosixError::Badf) => (),
                            Err(_) => {
                                self.runtime.fork_retirement.phase = Poisoned;
                                return Err(SvcError::Stale);
                            }
                        }
                    }
                    self.runtime.fork_retirement.fd += 1;
                }
                if usize::from(self.runtime.fork_retirement.fd) == cyxia_posix::OPEN_MAX {
                    match phase {
                        PreparedFds => self.runtime.prepared_exec = None,
                        ChildFds => self.runtime.processes[1].descriptors = None,
                        ParentFds => self.runtime.processes[0].descriptors = None,
                        _ => unreachable!(),
                    }
                    self.runtime.fork_retirement.fd = 0;
                    self.runtime.fork_retirement.phase = match phase {
                        PreparedFds => ChildFds,
                        ChildFds => ParentFds,
                        _ => ChildForks,
                    };
                }
            }
            ChildForks => {
                let key = self.vm.legacy_child_key().ok_or(SvcError::Stale)?;
                self.vm.drain_fork_jobs(key).map_err(native)?;
                self.runtime.fork_retirement.phase = ChildVm;
            }
            ChildVm => {
                // A previously retired child has already disconnected its
                // Space.tables. Retain the original pool key and ask its
                // real VM retirement state, never infer completion from the
                // missing root or reconstruct disconnected root provenance.
                let key = self.vm.legacy_child_key().ok_or(SvcError::Stale)?;
                self.vm
                    .with_space(key, |view| view.try_retire_step())
                    .map_err(native)?;
                self.runtime.fork_retirement.phase = ChildRoot;
            }
            ChildRoot => {
                if let Some(root) = self.child.tables {
                    let root = root.fixed().ok_or(SvcError::Stale)?;
                    if !root.bound_to(self.child.backing, self.child.actor, GROUP_CPU, CHILD_ASID) {
                        return Err(SvcError::Stale);
                    }
                    let registration = self
                        .runtime_legacy_fork_registration()
                        .ok_or(SvcError::Stale)?;
                    owner_context::with_registration(registration, || {
                        with_static_table_ledger(|ledger| root.clear(ledger))
                    })??;
                    self.child.tables = None;
                }
                self.child_context = user::Context::empty();
                self.child_sleep = None;
                self.runtime.fork_retirement.phase = ChildTask;
            }
            ChildTask => {
                if self.runtime.fork_retirement.child_terminal {
                    match try_scheduler(|scheduler| scheduler.remove(self.child_key())) {
                        Some(Ok(())) => (),
                        None | Some(Err(SchedulerError::Busy)) => return Ok(false),
                        _ => return Err(SvcError::Stale),
                    }
                }
                self.runtime.fork_retirement.phase = ChildD02;
            }
            ChildD02 => {
                if self.runtime.fork_retirement.child_terminal {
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
                    self.runtime.fork_retirement.child_exit_at = at;
                }
                self.runtime.fork_retirement.phase = ParentForks;
            }
            ParentForks => {
                self.vm
                    .drain_fork_jobs(self.vm.root_key())
                    .map_err(native)?;
                self.runtime.fork_retirement.phase = ParentVm;
            }
            ParentVm => {
                let linux = &mut self.linux;
                self.vm
                    .with_space(self.vm.root_key(), |view| {
                        view.try_retire_step()?;
                        linux.vm_retired(view);
                        Ok(())
                    })
                    .map_err(native)?;
                self.runtime.fork_retirement.phase = ParentRoot;
            }
            ParentRoot => {
                if let Some(root) = self.owner.tables {
                    let root = root.fixed().ok_or(SvcError::Stale)?;
                    if !root.bound_to(
                        self.owner.backing,
                        self.owner.actor,
                        GROUP_CPU,
                        0xB0 + GROUP_CPU as u8,
                    ) {
                        return Err(SvcError::Stale);
                    }
                    with_static_table_ledger(|ledger| root.clear(ledger))?;
                    self.owner.tables = None;
                }
                self.runtime.fork_retirement.phase = ParentTask;
            }
            ParentTask => {
                let task = thread(GROUP_CPU, self.owner.actor.generation);
                match try_scheduler(|scheduler| scheduler.remove(task)) {
                    Some(Ok(())) => (),
                    None | Some(Err(SchedulerError::Busy)) => return Ok(false),
                    _ => return Err(SvcError::Stale),
                }
                self.runtime.fork_retirement.phase = Effects;
            }
            Effects => {
                if !self.runtime_fork_effects_retired() {
                    return Err(SvcError::Stale);
                }
                if !self.native_owner_fork_shutdown_complete() {
                    return Ok(false);
                }
                self.runtime.exec = None;
                self.runtime.exec_in_progress = None;
                self.runtime.launch = None;
                self.join = None;
                self.parallel_faults = [None; 2];
                self.runtime.fork_retirement.phase = Done;
            }
            Done => return Ok(true),
            Published | Poisoned => return Err(SvcError::Stale),
        }
        Ok(false)
    }

    /// The monotonic phase follows actual VM/root/D01 completion. No report
    /// flag, missing task, or caller-provided boolean can create this proof.
    pub(in super::super) fn runtime_fork_effects_retired(&self) -> bool {
        matches!(
            self.runtime.fork_retirement.phase,
            Phase::Effects | Phase::Done | Phase::Published
        ) && self.pending.is_none()
            && self.runtime.admission.is_none()
            && self.owner.tables.is_none()
            && self.child.tables.is_none()
            && self.runtime.prepared_exec.is_none()
            && self
                .runtime
                .processes
                .iter()
                .all(|row| row.descriptors.is_none())
            && self
                .runtime
                .contexts
                .iter()
                .all(|row| row.wait.is_none() && row.pipe_operation.is_none())
            && unsafe { &*addr_of!(OBJECTS) }.snapshot().references == 0
    }

    /// CPU2 reaches this only after the exact final Recovery grant settled
    /// and its outer stopped Context was cleared. No DRAINED-only success.
    pub(in super::super) fn runtime_fork_publish_retirement(&mut self) {
        if self.runtime.fork_retirement.phase != Phase::Done || !self.runtime_fork_effects_retired()
        {
            fatal(BUSINESS_FAULT);
        }
        if self.runtime.fork_retirement.child_terminal {
            let at = self.runtime.fork_retirement.child_exit_at;
            self.receipt
                .as_mut()
                .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                .terminal = Some((125, at));
            observe_child_terminal(self.child.actor, 125, at);
            count(11, 1);
            self.runtime_child_retirement_complete();
            self.runtime.fork_retirement.child_terminal = false;
        }
        report(12, 0);
        report(13, 0);
        CONTINUATION_REPORT[6].store(0, Ordering::Release);
        report(2, 4);
        self.publish_application_retirement(2);
        self.runtime.fork_retirement.phase = Phase::Published;
    }
}
