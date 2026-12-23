//! AP execution of owned user jobs. CPU0 retains process/service/allocator policy.
//! Integration must drain the whole user phase before CPU0 accesses user bytes,
//! destroys a process, changes backing, or publishes another set of mappings.
use super::runtime;
use crate::{address_space::ProcessSpace, process_arch};
#[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
use core::sync::atomic::{AtomicBool, Ordering};
use cyxia_arch_x86_64::{cpu, dispatch::Handoff, space::Error as CpuError};
#[cfg(feature = "v0302-candidate")]
use cyxia_kernel_core::v0302::scheduling::{Error as PlacementError, Execution};
use cyxia_posix::Errno;

pub(crate) struct Job {
    pub context: process_arch::Context,
    pub space: ProcessSpace,
    pub deadline_ns: u64,
    #[cfg(feature = "v0302-candidate")]
    pub execution: Execution,
    #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
    pub allow_local_clock: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TargetCpu {
    slot: usize,
    #[cfg(feature = "v0302-candidate")]
    reference: cyxia_kernel_core::v0302::topology::CpuRef,
}
impl TargetCpu {
    #[cfg(feature = "v0302-candidate")]
    pub(crate) fn reference(self) -> cyxia_kernel_core::v0302::topology::CpuRef {
        self.reference
    }
}

pub(crate) fn target_cpu(slot: usize) -> Option<TargetCpu> {
    if slot >= cyxia_arch_x86_64::interrupts::MAX_CPUS || runtime::online_cpus() & (1 << slot) == 0
    {
        return None;
    }
    Some(TargetCpu {
        slot,
        #[cfg(feature = "v0302-candidate")]
        reference: runtime::eligible_user_cpu(slot)?,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ticket {
    target: TargetCpu,
    generation: u64,
}
impl Ticket {
    pub fn cpu(self) -> usize {
        self.target.slot
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Owner,
    Cpu,
    Deadline,
    Ticket,
    Busy,
    GenerationExhausted,
    Timeout,
    Wake(CpuError),
}
pub(crate) struct Submission {
    pub ticket: Ticket,
    /// Job ownership is published even if IPI delivery times out. In that case
    /// retain the ticket, retry wake/drain, and never recover/reuse its frames.
    pub wake: Result<(), CpuError>,
}
pub(crate) struct ExitRecord {
    pub exit: Result<process_arch::Exit, Errno>,
    /// True only after resume returned a captured user trap, IRQ or syscall.
    pub entered: bool,
    pub entered_ns: u64,
    pub returned_ns: u64,
    pub local_syscalls: u64,
}
pub(crate) struct Completion {
    pub job: Job,
    pub record: ExitRecord,
    #[cfg(feature = "v0302-candidate")]
    target: TargetCpu,
}

#[cfg(feature = "v0302-candidate")]
impl Completion {
    /// The completed mailbox generation (or synchronous BSP return) owns the
    /// exact context. Verify its architectural return before admitting it again.
    pub(crate) fn verify_stop(&self, execution: Execution) -> Result<(), PlacementError> {
        if self.job.execution != execution || execution.owner().cpu != self.target.reference {
            return Err(PlacementError::Stale);
        }
        if !matches!(self.record.exit, Err(Errno::Again))
            && self.job.context.dispatch_exit_unknown()
        {
            return Err(PlacementError::Unproven);
        }
        self.job
            .space
            .quiescent()
            .map_err(|_| PlacementError::Unproven)
    }
}
const AP_SLOTS: usize = cyxia_contracts::CPU_CAPACITY - 1;

pub(crate) struct Drained {
    /// Index = AP logical CPU slot minus one. Every requested job is returned;
    /// unused CPUs are None. Caller verifies all roots stopped before services;
    /// mapping owners revoke affected PTEs before releasing backing.
    pub completions: [Option<Completion>; AP_SLOTS],
}
struct PublishedJob {
    job: Job,
    #[cfg(feature = "v0302-candidate")]
    target: TargetCpu,
}
static SLOTS: [Handoff<PublishedJob, ExitRecord>; AP_SLOTS] = [const { Handoff::new() }; AP_SLOTS];
#[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
static CPU0_SERVICE_PENDING: AtomicBool = AtomicBool::new(false);

fn owner() -> Result<(), Error> {
    if runtime::cpu_slot() != 0 {
        return Err(Error::Owner);
    }
    Ok(())
}

/// CPU0 calls this after collecting the previous phase and before publishing
/// any job in the next one. The hint only limits optional in-worker batching.
#[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
pub(crate) fn begin_phase() {
    owner().expect("CPU0 owns parallel user phases");
    CPU0_SERVICE_PENDING.store(false, Ordering::Release);
}

fn slot(cpu: usize) -> Result<&'static Handoff<PublishedJob, ExitRecord>, Error> {
    if !(1..cyxia_contracts::CPU_CAPACITY).contains(&cpu)
        || runtime::online_cpus() & (1 << cpu) == 0
    {
        return Err(Error::Cpu);
    }
    Ok(&SLOTS[cpu - 1])
}
fn ticket_slot(ticket: Ticket) -> Result<&'static Handoff<PublishedJob, ExitRecord>, Error> {
    #[cfg(feature = "v0302-candidate")]
    if runtime::user_cpu_ref(ticket.cpu()) != Some(ticket.target.reference) {
        return Err(Error::Ticket);
    }
    slot(ticket.cpu())
}
fn ticket_error(error: cyxia_arch_x86_64::dispatch::Error) -> Error {
    use cyxia_arch_x86_64::dispatch::Error as HandoffError;
    match error {
        HandoffError::Busy => Error::Busy,
        HandoffError::Stale => Error::Ticket,
        HandoffError::GenerationExhausted => Error::GenerationExhausted,
    }
}

/// All job roots and code permissions must be prepared before publishing the
/// first job in a parallel user phase. A rejection returns ownership unchanged.
pub(crate) fn submit(target: TargetCpu, job: Job) -> Result<Submission, (Error, Job)> {
    if let Err(error) = owner() {
        return Err((error, job));
    }
    if target_cpu(target.slot) != Some(target) {
        return Err((Error::Cpu, job));
    }
    #[cfg(feature = "v0302-candidate")]
    if job.execution.owner().cpu != target.reference {
        return Err((Error::Ticket, job));
    }
    let handoff = match slot(target.slot) {
        Ok(slot) => slot,
        Err(error) => return Err((error, job)),
    };
    if job.deadline_ns <= runtime::now_ns() {
        return Err((Error::Deadline, job));
    }
    if job.space.root().is_err() {
        return Err((Error::Ticket, job));
    }
    // CPU0 relinquishes both owned values, not references into a Runner. The
    // static mailbox pins Context for the full hardware resume interval.
    let published = PublishedJob {
        job,
        #[cfg(feature = "v0302-candidate")]
        target,
    };
    let generation = unsafe { handoff.publish(published) }
        .map_err(|(error, published)| (ticket_error(error), published.job))?;
    Ok(Submission {
        ticket: Ticket { target, generation },
        wake: runtime::wake(target.slot),
    })
}
pub(crate) fn request_stop(ticket: Ticket) -> Result<(), Error> {
    owner()?;
    let handoff = ticket_slot(ticket)?;
    if unsafe { handoff.request_stop(ticket.generation) }.map_err(ticket_error)? {
        runtime::wake(ticket.cpu()).map_err(Error::Wake)?;
    }
    Ok(())
}
pub(crate) fn try_collect(ticket: Ticket) -> Result<Option<Completion>, Error> {
    owner()?;
    let handoff = ticket_slot(ticket)?;
    let Some((published, record)) =
        (unsafe { handoff.try_collect(ticket.generation) }).map_err(ticket_error)?
    else {
        return Ok(None);
    };
    #[cfg(feature = "v0302-candidate")]
    assert_eq!(published.target, ticket.target, "completed CPU instance");
    Ok(Some(Completion {
        job: published.job,
        record,
        #[cfg(feature = "v0302-candidate")]
        target: published.target,
    }))
}

/// Non-consuming readiness check for the IF-clear sleep boundary. Completion
/// ownership still transfers only through try_collect after the worker returns.
pub(crate) fn is_complete(ticket: Ticket) -> Result<bool, Error> {
    owner()?;
    ticket_slot(ticket)?
        .is_done(ticket.generation)
        .map_err(ticket_error)
}

/// Stop and recover the complete batch before foreground service work. On any
/// error every uncollected slot remains owned/pinned; timeout is never a release.
pub(crate) fn drain(tickets: &[Ticket], deadline_ns: u64) -> Result<Drained, Error> {
    owner()?;
    if tickets.len() > AP_SLOTS {
        return Err(Error::Ticket);
    }
    let mut mask = 0u64;
    for &ticket in tickets {
        let handoff = ticket_slot(ticket)?;
        if mask & (1u64 << ticket.cpu()) != 0 {
            return Err(Error::Ticket);
        }
        mask |= 1u64 << ticket.cpu();
        handoff.is_done(ticket.generation).map_err(ticket_error)?;
    }
    // Try every peer even if one delivery fails. Real completion below is the
    // authority; a failed wake cannot be treated as a successful stop ACK.
    for &ticket in tickets {
        let _ = request_stop(ticket);
    }
    loop {
        let mut all_done = true;
        for &ticket in tickets {
            all_done &= ticket_slot(ticket)?
                .is_done(ticket.generation)
                .map_err(ticket_error)?;
        }
        if all_done {
            break;
        }
        let now = runtime::now_ns();
        if now >= deadline_ns {
            return Err(Error::Timeout);
        }
        runtime::idle_until(deadline_ns.min(now.saturating_add(1_000_000))).map_err(Error::Wake)?;
    }
    let mut completions = core::array::from_fn(|_| None);
    for &ticket in tickets {
        completions[ticket.cpu() - 1] =
            Some(try_collect(ticket)?.expect("single CPU0 owner of completed dispatch"));
    }
    Ok(Drained { completions })
}

fn execute_turn(job: &mut Job, cancelled: impl Fn() -> bool) -> ExitRecord {
    let started = runtime::now_ns();
    #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
    let mut local_syscalls = 0;
    #[cfg(not(all(feature = "cosmic-session", not(feature = "abi-trace"))))]
    let local_syscalls = 0;
    let exit = if cancelled() || job.deadline_ns <= started {
        Err(Errno::Again)
    } else {
        match job.space.root() {
            // SAFETY: the phase holds exclusive Context/ProcessSpace custody.
            // Every mapped frame stays pinned until the phase finishes.
            Ok(root) => loop {
                let exit = unsafe { process_arch::enter(&mut job.context, root, job.deadline_ns) };
                // Bound private clock re-entry by the same deadline as user execution.
                #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
                if job.allow_local_clock
                    && local_syscalls < 8
                    && matches!(exit, Ok(process_arch::Exit::Syscall))
                    && !cancelled()
                    && (local_syscalls == 0 || !CPU0_SERVICE_PENDING.load(Ordering::Acquire))
                    && unsafe {
                        process_arch::complete_ap_clock(&mut job.context, root, job.deadline_ns)
                    }
                {
                    local_syscalls += 1;
                    continue;
                }
                break exit;
            },
            Err(error) => Err(error),
        }
    };
    // Keep the hint set even if a peer collects this worker early.
    #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
    if !matches!(exit, Ok(process_arch::Exit::Preempted) | Err(Errno::Again)) {
        CPU0_SERVICE_PENDING.store(true, Ordering::Release);
    }
    runtime::cancel_timer();
    let entered = exit.is_ok() || local_syscalls != 0;
    ExitRecord {
        entered,
        entered_ns: if entered { started } else { 0 },
        returned_ns: runtime::now_ns(),
        exit,
        local_syscalls,
    }
}

/// The bootstrap CPU executes the same bounded private turn as a worker.
/// Shared syscalls and other owner work wait for all phase completions.
#[cfg(feature = "v0302-candidate")]
pub(crate) fn execute_local(target: TargetCpu, mut job: Job) -> Result<Completion, (Error, Job)> {
    if let Err(error) = owner() {
        return Err((error, job));
    }
    if target.slot != 0 || target_cpu(target.slot) != Some(target) {
        return Err((Error::Cpu, job));
    }
    if job.execution.owner().cpu != target.reference {
        return Err((Error::Ticket, job));
    }
    #[cfg(all(feature = "cosmic-session", not(feature = "abi-trace")))]
    {
        job.allow_local_clock = false;
    }
    let record = execute_turn(&mut job, || false);
    Ok(Completion {
        job,
        record,
        target,
    })
}

/// Registered through runtime::release_aps. Workers touch their owned
/// context/root, private syscall output, and local timers.
pub(crate) extern "C" fn worker(cpu_slot: usize) -> ! {
    assert_eq!(runtime::cpu_slot(), cpu_slot);
    let handoff = slot(cpu_slot).expect("online worker AP");
    loop {
        // Check cancellation with IF clear immediately before resume. A WAKE
        // after this check stays pending until user IF=1; it cannot be consumed
        // in a gap before entry and then lost while the user keeps executing.
        cpu::disable_interrupts();
        let ran = unsafe {
            handoff.run(|published, cancel| {
                let eligible = {
                    #[cfg(feature = "v0302-candidate")]
                    {
                        target_cpu(cpu_slot) == Some(published.target)
                    }
                    #[cfg(not(feature = "v0302-candidate"))]
                    {
                        true
                    }
                };
                execute_turn(&mut published.job, || !eligible || cancel.is_requested())
            })
        };
        unsafe { cpu::enable_interrupts() };
        if ran {
            // Completion is already Release-published, so CPU0 polling/drain
            // remains correct if notification delivery fails.
            let _ = runtime::wake(0);
        }
        runtime::idle_while(|| !handoff.is_ready());
    }
}
