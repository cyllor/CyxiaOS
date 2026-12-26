//! Normal signed-task RT adapter and bounded observations.
//!
//! The existing Scheduler owns admission, Dispatch and CPU accounting.
//! Producers only copy fixed records; CPU0 drains them through the existing
//! accounted console path. A full trace never grants or changes task rights.
use super::native_turn::NATIVE_TURN_NS;
use super::*;
use core::sync::atomic::AtomicUsize;
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_kernel_core::console::OutputQueue;
use cyxia_kernel_core::security::realtime::VerifiedRealtime;
use cyxia_prototype::domains::{
    Error as ScheduleError,
    tasks::{Dispatch, RealtimeFailure, RealtimeStatus},
};

const MANIFEST: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-realtime.bin"
));
const SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-realtime.sig"
));
const CPUS: usize = BUSINESS_RECORDS;
const RECORDS: usize = 192;

#[path = "realtime/observation.rs"]
mod observation;
use observation::{Event, ReleaseCursor, Trace};

#[unsafe(link_section = ".bss.sec_n")]
static TRACES: [Trace<RECORDS>; CPUS] = [const { Trace::new() }; CPUS];
static LOCAL_RT: AtomicBool = AtomicBool::new(false);
static NEXT_QUEUE: AtomicUsize = AtomicUsize::new(0);
static RELEASES: [ReleaseCursor; CPUS] = [const { ReleaseCursor::new() }; CPUS];
static STOPPED: [AtomicBool; CPUS] = [const { AtomicBool::new(false) }; CPUS];
static NEXT_EVENT: [AtomicU64; CPUS] = [const { AtomicU64::new(u64::MAX) }; CPUS];
pub(super) const TRACE_BYTES: usize = core::mem::size_of::<[Trace<RECORDS>; CPUS]>()
    + core::mem::size_of::<AtomicUsize>()
    + core::mem::size_of::<[ReleaseCursor; CPUS]>()
    + core::mem::size_of::<[AtomicU64; CPUS]>()
    + core::mem::size_of::<[AtomicBool; CPUS]>();

fn emit(label: &'static str, slot: usize, b: u64, c: u64) {
    let kind = match label {
        "RT_ADMIT" => 1,
        "RT_LIMIT" => 2,
        "RT_ANCHOR" => 3,
        "RT_RELEASE" => 4,
        "RT_SETTLE" => 5,
        "RT_COMPLETE" => 6,
        "RT_STOP" => 7,
        "RT_TAIL" => 9,
        "RT_MISSED" => 10,
        _ => return,
    };
    // A worker and CPU0 recovery can settle consecutive turns of one
    // job. Drain its single FIFO in scheduler order, independent of which
    // registered CPU ran the producer. Never infer CPU custody from slot.
    if let Some(cpu) = cpu::registered_slot()
        && cpu < CPUS
        && let Some(queue) = TRACES.get(slot)
    {
        // SAFETY: activation, dispatch, cancellation and both settlement
        // paths hold the same scheduler gate across publication. Its
        // Release/Acquire handoff serializes producers. IRQs never emit.
        unsafe {
            queue.push(Event {
                kind,
                a: slot as u64,
                b,
                c,
            });
        }
    }
}

pub(super) fn update_alarm(scheduler: &Scheduler, slot: usize) {
    if let Some(alarm) = NEXT_EVENT.get(slot) {
        alarm.store(
            scheduler.next_realtime_event(slot).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }
}

pub(super) fn idle_until(slot: usize, now: u64, ordinary: u64) -> u64 {
    let next = NEXT_EVENT
        .get(slot)
        .map_or(u64::MAX, |v| v.load(Ordering::Acquire));
    // A stale hint never grants execution or creates an unbounded busy loop.
    if next > now {
        ordinary.min(next)
    } else {
        ordinary
    }
}

pub(super) fn authorize(config: &VerifiedOfflineConfig<'_>) -> Result<VerifiedRealtime, Error> {
    startup_catalog::qualify_realtime(config, MANIFEST, SIGNATURE).map_err(|_| Error::Denied)
}

pub(super) fn local_due(now: u64) -> bool {
    now >= NEXT_EVENT[0].load(Ordering::Acquire)
}

pub(super) fn local_contract() -> bool {
    LOCAL_RT.load(Ordering::Acquire)
}

pub(super) fn local_active() -> bool {
    local_contract() && !STOPPED[0].load(Ordering::Acquire)
}

pub(super) fn admitted(slot: usize, task: ObjectKey, contract: PeriodicContract) {
    if slot == 0 {
        LOCAL_RT.store(true, Ordering::Release);
    }
    RELEASES[slot].admit(contract.anchor_ns);
    emit("RT_ADMIT", slot, task.id, contract.period_ns);
    emit("RT_LIMIT", slot, contract.budget_ns, contract.deadline_ns);
    emit(
        "RT_ANCHOR",
        slot,
        contract.anchor_ns,
        u64::from(contract.priority),
    );
}

/// Only the boot owner calls this under the original Scheduler gate, after
/// control readiness and before the business epoch is published. Preparation
/// and control startup never consume a job's first period.
pub(super) fn activate(
    scheduler: &mut Scheduler,
    epoch: u64,
    activation_ns: u64,
    routes: [(u8, Option<ObjectKey>); BUSINESS_RECORDS],
) -> Result<u8, ScheduleError> {
    let count = scheduler.activate_staged_realtime(epoch, activation_ns)?;
    let mut wake = 0;
    let mut admitted_count = 0;
    for (slot, (target, task)) in unified_slots::RECORD_SLOTS.into_iter().zip(routes) {
        // The key came from the boot owner's sealed root. The scheduler
        // still provides the live contract after the common activation.
        let task = task.ok_or(ScheduleError::Stale)?;
        if let Some(status) = scheduler.realtime_status(task)? {
            // Only remote workers need a wake SGI. The resident observes
            // the local release through the same scheduler's alarm.
            if slot != 0 {
                wake |= target;
            }
            admitted_count += 1;
            admitted(slot, task, status.contract);
        }
        update_alarm(scheduler, slot);
    }
    (count != 0 && count == admitted_count).then_some(wake).ok_or(ScheduleError::Stale)
}

fn root_slot(key: ObjectKey) -> Option<usize> {
    // The group ID is not a root. Slot zero has the fourth sealed TID.
    super::unified_slots::RECORD_SLOTS.into_iter().find(|&slot| {
        super::unified_slots::thread_id(slot, BUSINESS_THREAD_ID_BASE) == Some(key.id)
    })
}

fn missed(slot: usize, status: &RealtimeStatus) {
    if let Some((first, count)) = RELEASES[slot].missed(
        status.missed_releases,
        status.contract.period_ns,
        status.next_release_ns,
        status.nominal_ns,
        status.completed,
    ) {
        emit("RT_MISSED", slot, first, count);
    }
}

pub(super) fn dispatched(scheduler: &Scheduler, dispatch: Dispatch) {
    let Some(slot) = root_slot(dispatch.thread) else {
        return;
    };
    let Ok(Some(status)) = scheduler.realtime_status(dispatch.thread) else {
        return;
    };
    missed(slot, &status);
    if let (Some(nominal), Some(deadline)) = (status.nominal_ns, status.deadline_ns)
        && RELEASES[slot].released(nominal, status.next_release_ns)
    {
        emit("RT_RELEASE", slot, nominal, deadline);
    }
}

fn stopped(slot: usize, status: RealtimeStatus) {
    let Some(failure) = status.failure else {
        return;
    };
    if STOPPED[slot].swap(true, Ordering::Relaxed) {
        return;
    }
    let reason = match failure {
        RealtimeFailure::Budget => 1,
        RealtimeFailure::Deadline => 2,
        RealtimeFailure::Revoked => 3,
        RealtimeFailure::Generation => 4,
        RealtimeFailure::Clock => 5,
        RealtimeFailure::Overflow => 6,
        RealtimeFailure::StopReserve => 7,
    };
    emit("RT_STOP", slot, reason, status.consumed_ns);
}

pub(super) fn terminal(scheduler: &Scheduler, task: ObjectKey) -> bool {
    let Some(slot) = root_slot(task) else {
        return false;
    };
    let Ok(Some(status)) = scheduler.realtime_status(task) else {
        return false;
    };
    missed(slot, &status);
    stopped(slot, status);
    status.failure.is_some()
}

/// A failed RT owner is permanently fenced for this boot. The scheduler
/// entry may already be removed by worker retirement, so CPU0 GENERAL
/// quiescence must consult the retained stop bit rather than re-deriving
/// terminal state from a possibly absent thread.
pub(super) fn stopped_any() -> bool {
    STOPPED.iter().any(|stopped| stopped.load(Ordering::Acquire))
}

/// Called after an unstarted grant was returned under the same scheduler
/// gate. A short F12 window or unrelated timer is retried. Only an actual
/// job tail can make the next native entry impossible for the whole job.
pub(super) fn unusable(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    exit_margin_ns: u64,
    cancelled_ns: u64,
) -> Result<bool, ScheduleError> {
    let Some(status) = scheduler.realtime_status(dispatch.thread)? else {
        return Ok(false);
    };
    if let Some(slot) = root_slot(dispatch.thread) {
        missed(slot, &status);
    }
    if status.contract.budget_ns.saturating_sub(status.consumed_ns) != dispatch.reserved_ns {
        return Ok(false);
    }
    let stopped =
        scheduler.exhaust_realtime_if_unusable(dispatch.thread, exit_margin_ns, NATIVE_TURN_NS)?;
    if stopped {
        if status
            .deadline_ns
            .is_some_and(|deadline| cancelled_ns < deadline)
            && dispatch.reserved_ns > exit_margin_ns
            && let Some(slot) = root_slot(dispatch.thread)
        {
            emit("RT_TAIL", slot, dispatch.reserved_ns, cancelled_ns);
        }
        terminal(scheduler, dispatch.thread);
    }
    Ok(stopped)
}

/// Only a successfully authenticated native Sleep syscall can supply this
/// boundary. A Linux syscall or generic I/O Blocked result cannot fabricate
/// completion by sharing a numeric syscall value.
pub(super) fn sleep_request(context: &user::Context, native_abi: bool) -> Option<u64> {
    if !native_abi {
        return None;
    }
    let call = decode_aarch64_lifecycle_svc_v3(ABI_VERSION, context.esr, &context.regs).ok()?;
    (call.operation == Syscall::Sleep).then_some(call.args[0])
}

pub(super) struct Turn {
    pub state: RunState,
    pub entered: bool,
    pub failed: bool,
    pub periodic_sleep: Option<u64>,
}

/// Preserve the normal policy-acknowledgement rules while distinguishing a
/// real entry that faulted from a proven no-entry cancellation. A stalled
/// counter after either kind of real entry must retain the active receipt.
pub(super) fn settle_dispatch(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    actual_ns: u64,
    finished_ns: u64,
    turn: Turn,
) -> Result<(), ScheduleError> {
    let Turn {
        state,
        entered,
        failed,
        periodic_sleep,
    } = turn;
    // The active slot authenticates the CPU, grant, key and home CPU.
    // Avoid a second roster search and a full status copy just to classify.
    let realtime = scheduler.active_is_realtime(&dispatch)?;
    let unknown_execution = realtime && entered && actual_ns == 0;
    if realtime && failed && !unknown_execution {
        // Close before charging the fault so Exited cannot acknowledge a
        // successfully completed job. Revocation retains active and debt.
        scheduler.revoke_realtime(dispatch.thread)?;
    }
    let result = scheduler.settle_dispatch(
        dispatch,
        actual_ns,
        state,
        finished_ns,
        entered && (!failed || unknown_execution),
    );
    // The gate stays held across settlement. A GENERAL thread cannot
    // acquire a new RT contract during this call.
    if !realtime {
        return result;
    }
    settled(
        scheduler,
        dispatch,
        actual_ns,
        finished_ns,
        state,
        if entered && !failed {
            periodic_sleep
        } else {
            None
        },
        result,
    )
}

pub(super) fn settled(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    actual_ns: u64,
    finished_ns: u64,
    state: RunState,
    periodic_sleep: Option<u64>,
    result: Result<(), ScheduleError>,
) -> Result<(), ScheduleError> {
    let Some(slot) = root_slot(dispatch.thread) else {
        return result;
    };
    let Ok(Some(status)) = scheduler.realtime_status(dispatch.thread) else {
        return result;
    };
    if actual_ns > 0 && scheduler.active(usize::from(dispatch.cpu)).is_none() {
        emit("RT_SETTLE", slot, actual_ns, status.consumed_ns);
    }
    let revoke = !super::is_live_epoch(dispatch.core_generation);
    if revoke {
        scheduler.revoke_realtime_publication(&dispatch)?;
    }
    let complete = result.is_ok()
        && state == RunState::Blocked
        && periodic_sleep.is_some_and(|wake| wake >= status.next_release_ns);
    let mut result = result;
    if complete {
        result =
            scheduler.finish_realtime_job(dispatch.thread, status.next_release_ns, finished_ns);
    }
    // Only these mutations can change the post-settlement observation
    // while the owner holds the gate. Even a failed finish can stop a job.
    let status = if revoke || complete {
        scheduler
            .realtime_status(dispatch.thread)?
            .ok_or(ScheduleError::Stale)?
    } else {
        status
    };
    if status.failure.is_some() {
        stopped(slot, status);
        return Err(ScheduleError::Expired);
    }
    if result.is_ok() && status.completed {
        emit("RT_COMPLETE", slot, finished_ns, status.next_release_ns);
    }
    result
}

pub(super) fn trace_pending() -> bool {
    TRACES.iter().any(Trace::pending)
}

/// One fixed-size record per call. Failed enqueue leaves the record intact;
/// the main resident loop accounts construction and output to Coordination.
/// Only the existing trusted boot console consumes these raw records. There
/// is no application/AI read, subscription, clear or audit-ACK interface.
pub(super) fn queue_trace(pending: &mut OutputQueue<128>) -> Result<(), Error> {
    if cpu::slot() != 0 {
        return Err(Error::Denied);
    }
    if pending.pending() != 0 {
        return Ok(());
    }
    let first = NEXT_QUEUE.load(Ordering::Relaxed) % CPUS;
    for step in 0..CPUS {
        let slot = (first + step) % CPUS;
        // SAFETY: the boot resident loop is the sole non-reentrant consumer.
        // enqueue_resident_frame admits a complete frame or leaves the queue
        // unchanged. A rejected frame therefore cannot retire an observation.
        let delivered = unsafe {
            TRACES[slot].try_deliver(slot, |event| {
                let label = match event.kind {
                    1 => "RT_ADMIT",
                    2 => "RT_LIMIT",
                    3 => "RT_ANCHOR",
                    4 => "RT_RELEASE",
                    5 => "RT_SETTLE",
                    6 => "RT_COMPLETE",
                    7 => "RT_STOP",
                    8 => "RT_TRACE_LOST",
                    9 => "RT_TAIL",
                    10 => "RT_MISSED",
                    _ => return Err(Error::Invalid),
                };
                let mut text = [0; 112];
                let payload =
                    super::super::report_payload(&mut text, label, event.a, event.b, event.c);
                crate::machine::enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)
            })?
        };
        if delivered {
            NEXT_QUEUE.store((slot + 1) % CPUS, Ordering::Relaxed);
            return Ok(());
        }
    }
    Ok(())
}
