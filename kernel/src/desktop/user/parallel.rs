//! Parallel CPU mechanism for the existing process/thread policy. CPU0 prepares
//! each root, transfers owned contexts, drains the complete phase, and only then
//! runs shared syscall/fault/service code. The V0.30.2 candidate allows the BSP
//! to execute a private turn in that same phase. Stopped roots retain stable mappings;
//! mapping owners revoke affected PTEs before clearing or releasing backing.
use super::*;
use crate::machine::{dispatch, runtime};
use cyxia_ai_runtime::{UserCandidate, UserDispatch};
#[cfg(feature = "v0302-candidate")]
use cyxia_kernel_core::v0302::scheduling::{
    Error as PlacementError, Execution, ExecutionState, Owner as ExecutionOwner, TaskPlacement,
};

const FIRST_PHASE_CPU: usize = if cfg!(feature = "v0302-candidate") {
    0
} else {
    1
};
const PHASE_SLOTS: usize = cyxia_arch_x86_64::interrupts::MAX_CPUS - FIRST_PHASE_CPU;

#[derive(Clone, Copy)]
struct CpuReceipt {
    entries: u64,
    cancelled: u64,
    preemptions: u64,
    syscalls: u64,
    local_syscalls: u64,
    faults: u64,
    pid: u32,
    tid: u32,
    entered_ns: u64,
    returned_ns: u64,
}
const EMPTY_RECEIPT: CpuReceipt = CpuReceipt {
    entries: 0,
    cancelled: 0,
    preemptions: 0,
    syscalls: 0,
    local_syscalls: 0,
    faults: 0,
    pid: 0,
    tid: 0,
    entered_ns: 0,
    returned_ns: 0,
};
// Every access is by CPU0, after all worker address spaces have stopped.
static mut RECEIPTS: [CpuReceipt; PHASE_SLOTS] = [EMPTY_RECEIPT; PHASE_SLOTS];
pub(super) fn status(out: &mut impl Write) {
    let receipts = unsafe { *core::ptr::addr_of!(RECEIPTS) };
    for (index, receipt) in receipts.into_iter().enumerate() {
        let cpu = index + FIRST_PHASE_CPU;
        #[cfg(feature = "v0302-candidate")]
        if let Some(target) = dispatch::target_cpu(cpu) {
            let reference = target.reference();
            writeln!(
                out,
                "USER_CPU_READY slot={cpu} apic_id={} generation={}\r",
                reference.id(),
                reference.generation()
            )
            .unwrap();
        }
        let label = if cpu == 0 { "USER_BSP" } else { "USER_AP" };
        writeln!(out, "{label} cpu={} enters={} cancelled={} preemptions={} syscalls={} faults={} last_pid={} last_tid={} entered_ns={} returned_ns={} local_syscalls={} source=HPET_WALL cpu_billing=false\r",
            cpu, receipt.entries, receipt.cancelled, receipt.preemptions,
            receipt.syscalls, receipt.faults, receipt.pid, receipt.tid,
            receipt.entered_ns, receipt.returned_ns, receipt.local_syscalls).unwrap();
    }
}
fn receipt(index: usize, pid: u32, tid: u32, done: &dispatch::ExitRecord) {
    let record = unsafe { &mut (*core::ptr::addr_of_mut!(RECEIPTS))[index] };
    if !done.entered {
        record.cancelled = record.cancelled.saturating_add(1);
        return;
    }
    record.entries = record.entries.saturating_add(1);
    record.local_syscalls = record.local_syscalls.saturating_add(done.local_syscalls);
    record.pid = pid;
    record.tid = tid;
    record.entered_ns = done.entered_ns;
    record.returned_ns = done.returned_ns;
    match done.exit {
        Ok(Exit::Syscall) => record.syscalls = record.syscalls.saturating_add(1),
        Ok(Exit::Preempted) => record.preemptions = record.preemptions.saturating_add(1),
        Ok(Exit::Fault { .. }) => record.faults = record.faults.saturating_add(1),
        Err(_) => {}
    }
}

struct Slice {
    budget_ms: u64,
    model: u64,
    #[cfg(feature = "ported")]
    thread_decision: Option<(u64, DecisionSource)>,
}
impl Runner {
    #[cfg(feature = "v0302-candidate")]
    fn start_execution(&mut self, target: dispatch::TargetCpu) -> Option<Execution> {
        let cpu = target.reference();
        let topology = runtime::user_topology();
        let requirements = runtime::USER_REQUIREMENTS;
        if self.thread.placement.is_none() {
            // PID and secondary TID ranges are disjoint and monotonically
            // allocated in this boot. Placement stays with the saved thread.
            let tid = self.thread.tid;
            let owner = ExecutionOwner {
                task: cyxia_contracts::TaskId::new(tid).ok()?,
                task_generation: cyxia_contracts::Generation::new(u64::from(tid)).ok()?,
                owner_epoch: core::num::NonZeroU64::MIN,
                cpu,
            };
            self.thread.placement = Some(TaskPlacement::new(owner, topology, requirements).ok()?);
        }
        self.thread
            .placement
            .as_mut()?
            .start_execution(cpu, topology, requirements)
            .ok()
    }

    #[cfg(feature = "v0302-candidate")]
    fn execution_unknown(&mut self) {
        let placement = self.thread.placement.as_mut().expect("dispatched thread");
        match placement.execution_state() {
            ExecutionState::InFlight(execution) | ExecutionState::Unknown(execution) => {
                placement
                    .mark_execution_unknown(execution)
                    .expect("current execution");
            }
            ExecutionState::Stopped => panic!("unresolved dispatch lost its execution"),
        }
    }

    #[cfg(feature = "v0302-candidate")]
    fn stop_execution(
        &mut self,
        execution: Execution,
        verify: impl FnOnce(Execution) -> Result<(), PlacementError>,
    ) {
        let result = self
            .thread
            .placement
            .as_mut()
            .expect("dispatched thread")
            .stop_execution(execution, verify);
        if let Err(error) = result {
            self.execution_unknown();
            panic!("user execution return unproven: {error:?}; retain backing");
        }
    }

    fn prepare_job(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
        competing: usize,
        target: dispatch::TargetCpu,
    ) -> Option<(dispatch::Job, Slice)> {
        #[cfg(not(feature = "v0302-candidate"))]
        let _ = target;
        #[cfg(feature = "v0302-candidate")]
        if self
            .thread
            .placement
            .as_ref()
            .is_some_and(|p| p.execution_state() != ExecutionState::Stopped)
        {
            return None;
        }
        if self.status.state != UserState::Running
            || !self.thread.active
            || self.thread.waiting.is_some()
        {
            return None;
        }
        if self
            .test_lifetime
            .is_some_and(|limit| now().saturating_sub(self.started) >= limit)
        {
            self.finish(fs, ledger, ipc, UserState::Timeout, 124);
            return None;
        }
        #[cfg(feature = "ported")]
        match self.deliver_signal() {
            Ok(None) => {}
            Ok(Some(code)) => {
                self.status.exit_signal = code.saturating_sub(128);
                self.finish(fs, ledger, ipc, UserState::Exited, code);
                return None;
            }
            Err(_) => {
                self.finish(fs, ledger, ipc, UserState::Fault, 139);
                return None;
            }
        }
        #[cfg(feature = "ported")]
        if self.threads.shared.job.stopped() {
            return None;
        }
        if self.prepare_space().is_err() {
            self.finish(fs, ledger, ipc, UserState::Fault, 139);
            return None;
        }
        let (budget_ms, model) =
            cyxia_ai_runtime::user_cpu_policy(self.thread.cpu_bound, competing.min(8))
                .expect("bounded existing process quantum policy");
        // The foreground services syscalls only after every dispatched peer
        // returns. Extend an isolated desktop job's quantum, but preserve the
        // model's interactive quantum when another process is ready to run.
        let budget_ms = if cfg!(feature = "cosmic-session") && competing == 0 {
            budget_ms * 8
        } else {
            budget_ms
        };
        #[cfg(feature = "v0302-candidate")]
        let execution = self.start_execution(target)?;
        ai::record(AiDomain::CpuQuantum, |c| c.proposal(model));
        Some((
            dispatch::Job {
                context: core::mem::replace(&mut self.thread.context, Context::empty()),
                space: core::mem::replace(
                    &mut self.space,
                    crate::address_space::ProcessSpace::new(),
                ),
                // Set only after all roots have been prepared, before publication.
                deadline_ns: 0,
                #[cfg(feature = "v0302-candidate")]
                execution,
                #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
                allow_local_clock: self.linux
                    // A local completion bypasses Runner::syscall. Restricted
                    // processes must return through its protected raw filter.
                    && !self.process.seccomp().no_new_privs()
                    && self.process.seccomp().mode() == 0
                    && !self.thread.retry_syscall
                    && self.thread.retry_descriptor.is_none(),
            },
            Slice {
                budget_ms,
                model,
                #[cfg(feature = "ported")]
                thread_decision: self.threads.shared.dispatch.take(),
            },
        ))
    }
    fn complete_job(
        &mut self,
        slice: Slice,
        exit: Result<Exit, Errno>,
        entered: bool,
        elapsed_ns: u64,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
    ) {
        // Supervisor already stopped ALL roots and restored ALL runner owners.
        if entered {
            self.status.last_slice_ms = slice.budget_ms;
            self.status.cpu_model = slice.model;
            self.status.ai_slices = self.status.ai_slices.saturating_add(1);
            ai::record(AiDomain::CpuQuantum, |c| {
                c.dispatch(DecisionSource::AiDirect);
                c.entered();
                c.returned();
                // This existing receipt is elapsed wall time, never CPU debit.
                c.elapsed(elapsed_ns / 1_000_000);
            });
            #[cfg(feature = "ported")]
            if let Some((model, source)) = slice.thread_decision {
                self.status.thread_rank_model = model;
                match source {
                    DecisionSource::AiDirect => {
                        self.status.thread_ai_selections =
                            self.status.thread_ai_selections.saturating_add(1)
                    }
                    DecisionSource::SafetyGuard => {
                        self.status.thread_guard_selections =
                            self.status.thread_guard_selections.saturating_add(1)
                    }
                    _ => unreachable!(),
                }
                ai::record(AiDomain::CpuThread, |c| c.dispatch(source));
            }
            self.complete_exit(exit, fs, ledger, ipc);
            self.thread.ready_since = now();
        } else {
            ai::record(AiDomain::CpuQuantum, |c| c.cancelled());
            #[cfg(feature = "ported")]
            if slice.thread_decision.is_some() {
                ai::record(AiDomain::CpuThread, |c| c.cancelled());
            }
            // Cancelled/expired before entry is not a user fault and keeps its
            // original context runnable. Real entry errors remain failures.
            if !matches!(exit, Err(Errno::Again)) {
                self.complete_exit(exit, fs, ledger, ipc);
            }
        }
    }
    fn record_selection(&mut self, decision: UserDispatch, entered: bool) {
        if entered {
            self.status.rank_model = decision.model;
            match decision.source {
                DecisionSource::AiDirect => {
                    self.status.ai_selections = self.status.ai_selections.saturating_add(1)
                }
                DecisionSource::SafetyGuard => {
                    self.status.guard_selections = self.status.guard_selections.saturating_add(1)
                }
                _ => unreachable!(),
            }
            ai::record(AiDomain::CpuProcess, |c| c.dispatch(decision.source));
        } else {
            ai::record(AiDomain::CpuProcess, |c| c.cancelled());
        }
    }
}
impl Supervisor {
    fn report_dispatch(&mut self, index: usize, out: &mut impl Write) {
        let runner = &self.runners[index];
        #[cfg(feature = "graphics")]
        if matches!(runner.thread.waiting, Some(Wait::Display)) {
            assert!(self.display_owner.is_none());
            self.display_owner = Some((runner.status.pid, runner.thread.tid));
        }
        if !runner.status.state.active() {
            self.occupied_runners &= !(1 << index);
            writeln!(out, "\r\n{PROCESS_LABEL} pid={} {:?} code={} free_pages={} {FAULT_LABEL}={:#x} far={:#x}\r",
                runner.status.pid, runner.status.state, runner.status.code,
                self.ledger.snapshot().free, runner.status.esr, runner.status.far).unwrap();
        }
    }
    pub(super) fn dispatch_parallel(
        &mut self,
        mut candidates: [Option<UserCandidate>; SLOTS],
        shell: &mut cyxia_shell::Shell,
        out: &mut impl Write,
    ) {
        let online = runtime::online_cpus();
        let ready = candidates.iter().flatten().count();
        let competing = shell
            .runtime_mut()
            .tasks()
            .filter(|t| t.state == cyxia_ai_runtime::TaskState::Ready && !t.paused)
            .count()
            + ready.saturating_sub(1);
        if online & 0b1110 == 0 && !cfg!(feature = "v0302-candidate") {
            // Single-CPU machines retain the same existing synchronous backend.
            if let Some(choice) = super::process_dispatch_policy(&candidates) {
                ai::record(AiDomain::CpuProcess, |c| c.proposal(choice.model));
                let runner = &mut self.runners[choice.index];
                let entered =
                    runner.tick(shell.fs_mut(), &mut self.ledger, &mut self.ipc, competing);
                runner.record_selection(choice, entered);
                // Age must restart after a granted slice, exactly as the AP and
                // aarch64 paths do. Otherwise the starvation guard freezes on the
                // permanently oldest candidate and CPU0 never rotates.
                runner.thread.ready_since = now();
                self.report_dispatch(choice.index, out);
                #[cfg(feature = "ported")]
                self.refresh_job_control(true);
            }
            return;
        }
        let mut jobs: [Option<dispatch::Job>; PHASE_SLOTS] = core::array::from_fn(|_| None);
        let mut slices: [Option<Slice>; PHASE_SLOTS] = core::array::from_fn(|_| None);
        let mut choices = [None; PHASE_SLOTS];
        let mut targets = [None; PHASE_SLOTS];
        for index in 0..PHASE_SLOTS {
            let cpu = index + FIRST_PHASE_CPU;
            let Some(target) = dispatch::target_cpu(cpu) else {
                continue;
            };
            let Some(choice) = super::process_dispatch_policy(&candidates) else {
                break;
            };
            candidates[choice.index] = None; // Distinct process; never sibling threads.
            ai::record(AiDomain::CpuProcess, |c| c.proposal(choice.model));
            if let Some((job, slice)) = self.runners[choice.index].prepare_job(
                shell.fs_mut(),
                &mut self.ledger,
                &mut self.ipc,
                competing,
                target,
            ) {
                jobs[index] = Some(job);
                slices[index] = Some(slice);
                choices[index] = Some(choice);
                targets[index] = Some(target);
            } else {
                ai::record(AiDomain::CpuProcess, |c| c.cancelled());
                self.report_dispatch(choice.index, out);
                #[cfg(feature = "ported")]
                self.refresh_job_control(true);
            }
        }
        // Publication starts only after every root and signal frame is complete.
        // Only exclusively held contexts may run from here to full retirement.
        // The supervisor performs no shared user-memory or service work.
        #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
        if ready != 0 {
            dispatch::begin_phase();
        }
        let mut tickets = [None; 3];
        let mut completions: [Option<dispatch::Completion>; PHASE_SLOTS] =
            core::array::from_fn(|_| None);
        let started = now_ns();
        for (job, slice) in jobs.iter_mut().zip(&slices) {
            if let Some(job) = job {
                job.deadline_ns =
                    started.saturating_add(slice.as_ref().unwrap().budget_ms * 1_000_000);
            }
        }
        for (index, ticket) in tickets.iter_mut().enumerate() {
            let cpu = index + 1;
            let slot = cpu - FIRST_PHASE_CPU;
            let Some(job) = jobs[slot].take() else {
                continue;
            };
            match dispatch::submit(targets[slot].expect("prepared CPU target"), job) {
                Ok(submission) => {
                    *ticket = Some(submission.ticket);
                    // Failed IPI delivery does not return ownership. Drain will
                    // retry the stop/wake and require actual completion.
                    let _ = submission.wake;
                }
                Err((_error, job)) => jobs[slot] = Some(job),
            }
        }
        #[cfg(feature = "v0302-candidate")]
        if let Some(job) = jobs[0].take() {
            // Peers already own their transferred jobs. The BSP uses the
            // same hardware return path and retains its own private result.
            match dispatch::execute_local(targets[0].expect("prepared BSP target"), job) {
                Ok(done) => completions[0] = Some(done),
                Err((_error, job)) => jobs[0] = Some(job),
            }
        }
        if tickets.iter().any(Option::is_some) {
            // Session workers keep their already granted, timer-bounded quanta:
            // a polling parent's syscall must not repeatedly stop a CPU-bound
            // child and force its complete address-space rebuild. Collect every
            // real completion before any service work. Other profiles retain
            // the original stop-on-first behavior and owned peer drain.
            let drain_deadline = started.saturating_add(1_000_000_000);
            'phase: loop {
                for index in 0..3 {
                    if let Some(ticket) = tickets[index] {
                        if let Some(done) =
                            dispatch::try_collect(ticket).expect("owned dispatch ticket")
                        {
                            completions[index + 1 - FIRST_PHASE_CPU] = Some(done);
                            tickets[index] = None;
                            if !cfg!(feature = "cosmic-session") {
                                break 'phase;
                            }
                        }
                    }
                }
                if tickets.iter().all(Option::is_none) {
                    break;
                }
                let current = now_ns();
                if current >= drain_deadline {
                    #[cfg(feature = "v0302-candidate")]
                    for ticket in tickets.iter().flatten() {
                        let choice =
                            choices[ticket.cpu() - FIRST_PHASE_CPU].expect("AP phase choice");
                        self.runners[choice.index].execution_unknown();
                    }
                    panic!("AP completion timeout; retain all backing");
                }
                runtime::idle_until_while(
                    drain_deadline.min(current.saturating_add(1_000_000)),
                    || {
                        tickets.iter().flatten().all(|&ticket| {
                            !dispatch::is_complete(ticket).expect("owned dispatch ticket")
                        })
                    },
                )
                .expect("AP completion wait");
            }
            let mut peers = [None; 3];
            let mut count = 0;
            for ticket in tickets.into_iter().flatten() {
                peers[count] = Some(ticket);
                count += 1;
            }
            if count > 0 {
                let raw = core::array::from_fn::<_, 3, _>(|i| {
                    peers[i].unwrap_or_else(|| peers[0].unwrap())
                });
                let drained = match dispatch::drain(&raw[..count], drain_deadline) {
                    Ok(drained) => drained,
                    Err(error) => {
                        #[cfg(feature = "v0302-candidate")]
                        for ticket in &raw[..count] {
                            let choice =
                                choices[ticket.cpu() - FIRST_PHASE_CPU].expect("AP phase choice");
                            self.runners[choice.index].execution_unknown();
                        }
                        panic!("AP drain failed; retain all backing: {error:?}");
                    }
                };
                for (index, done) in drained.completions.into_iter().enumerate() {
                    if done.is_some() {
                        completions[index + 1 - FIRST_PHASE_CPU] = done;
                    }
                }
            }
        }
        // ALL workers have returned to kernel CR3 and left residency. Keep roots
        // owned but stopped. VM owners revoke affected PTEs before freeing any
        // backing; ordinary syscalls need no page-table/alias reconstruction.
        for job in jobs.iter().flatten() {
            job.space
                .quiescent()
                .expect("unpublished root must be stopped");
        }
        for done in completions.iter().flatten() {
            done.job
                .space
                .quiescent()
                .expect("completed root must be stopped");
        }
        let mut outcomes = [None; PHASE_SLOTS];
        for index in 0..PHASE_SLOTS {
            let Some(choice) = choices[index] else {
                continue;
            };
            let (job, exit, entered, elapsed) = if let Some(done) = completions[index].take() {
                let runner = &mut self.runners[choice.index];
                #[cfg(feature = "v0302-candidate")]
                runner.stop_execution(done.job.execution, |execution| done.verify_stop(execution));
                receipt(index, runner.status.pid, runner.thread.tid, &done.record);
                runner.status.syscalls = runner
                    .status
                    .syscalls
                    .saturating_add(done.record.local_syscalls);
                (
                    done.job,
                    done.record.exit,
                    done.record.entered,
                    done.record
                        .returned_ns
                        .saturating_sub(done.record.entered_ns),
                )
            } else {
                let job = jobs[index]
                    .take()
                    .expect("rejected publication retains owner");
                #[cfg(feature = "v0302-candidate")]
                self.runners[choice.index].stop_execution(job.execution, |_| {
                    job.space.quiescent().map_err(|_| PlacementError::Unproven)
                });
                (job, Err(Errno::Again), false, 0)
            };
            self.runners[choice.index].thread.context = job.context;
            self.runners[choice.index].space = job.space;
            outcomes[index] = Some((exit, entered, elapsed));
        }
        // Restore every runner before a completion can address another process.
        #[cfg(feature = "ported")]
        self.refresh_job_control(true);
        for index in 0..PHASE_SLOTS {
            let Some(choice) = choices[index] else {
                continue;
            };
            let (exit, entered, elapsed) = outcomes[index].take().unwrap();
            let runner = &mut self.runners[choice.index];
            runner.complete_job(
                slices[index].take().unwrap(),
                exit,
                entered,
                elapsed,
                shell.fs_mut(),
                &mut self.ledger,
                &mut self.ipc,
            );
            runner.record_selection(choice, entered);
            self.report_dispatch(choice.index, out);
            #[cfg(feature = "ported")]
            self.refresh_job_control(true);
        }
    }
}
