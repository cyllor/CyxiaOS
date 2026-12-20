//! Independent optional CPU1 and CPU3 first-retirement records, never execution authority.
//!
//! State 0 is unclaimed, 1 is an incomplete one-shot publication, and 2
//! publishes all 37 words. No path retries, waits, allocates, or takes a lock.
//! An absent record does not prove progress or exclude a different stop path.

use super::{CpuLayout, ObjectKey, RunState, Scheduler, cpu, file_owner};
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_prototype::domains::{Error, tasks::Dispatch};

const MAGIC: u64 = 0x4359_5846_574f_4231;
const CPU1_MAGIC: u64 = 0x4359_5831_574f_4231;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_FILE_WORKER_OBSERVATION")]
static REPORT: [AtomicU64; 37] = [const { AtomicU64::new(0) }; 37];
#[used]
#[unsafe(export_name = "V0303_CPU1_WORKER_OBSERVATION")]
static CPU1_REPORT: [AtomicU64; 37] = [const { AtomicU64::new(0) }; 37];
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&REPORT) + core::mem::size_of_val(&CPU1_REPORT);

fn target(slot: usize) -> Option<(&'static [AtomicU64; 37], u64)> {
    match slot {
        1 => Some((&CPU1_REPORT, CPU1_MAGIC)),
        file_owner::CPU => Some((&REPORT, MAGIC)),
        _ => None,
    }
}

pub(super) fn observes(slot: usize) -> bool {
    target(slot).is_some()
}

#[derive(Clone, Copy)]
#[repr(u64)]
pub(super) enum Origin {
    AfterTakeEpoch = 1,
    LoopEpoch = 2,
    AfterPermitEpoch = 3,
    DispatchRejected = 4,
    SettlementFailed = 5,
    UnstartedCancelFailed = 6,
    BaseExited = 7,
    BaseFaulted = 8,
    // Reserved classification: no producer in the dynamic-runtime profile,
    // which excludes the parallel/arena executor. Those paths use fallback.
    RetirementRequested = 9,
    RetireFallback = 10,
}

/// The branch actually taken by this turn, independent of saved ESR contents.
#[derive(Clone, Copy)]
#[repr(u64)]
pub(super) enum TurnPath {
    NotEntered = 1,
    FileOwner = 2,
    GroupChild = 3,
    LinuxContinuation = 4,
    Timer = 5,
    Yield = 6,
    Emulated = 7,
    TerminateTask = 8,
    Syscall = 9,
    EntryRefused = 10,
    // This path terminates through fatal, with no ordinary publication promise.
    FailStop = 11,
}

/// Existing cumulative CPU samples and computed entry envelope. Retaining
/// these values may have a cost even though no additional counter is read.
#[derive(Clone, Copy)]
pub(super) struct Timing {
    pub(super) setup_cpu_ns: u64,
    pub(super) before_settlement_cpu_ns: u64,
    pub(super) turn_path: TurnPath,
    pub(super) wall_budget_ns: u64,
    pub(super) exit_margin_ns: u64,
}

/// Supplied values from the actual failed/completed operation. In particular,
/// actual_ns is its pre-observer CPU sample, not this record's publication cost.
#[derive(Clone, Copy)]
pub(super) struct Turn {
    pub(super) dispatch: Dispatch,
    pub(super) actual_ns: Option<u64>,
    pub(super) finished_ns: Option<u64>,
    pub(super) state: Option<RunState>,
    pub(super) entered: Option<bool>,
    pub(super) failed: Option<bool>,
    pub(super) timing: Option<Timing>,
}

/// Record only an existing whole-worker retirement. Scheduler fields may be
/// read only through the caller's already-held lock; None is UNOBSERVED.
/// context is [ESR, FAR, saved ELR/pc] of the base worker, never another actor's
/// context. An Error discriminant of zero means Format; None is UNOBSERVED.
/// Capture only scalar scheduler observations while its existing gate is held.
/// A deferred worker can publish them later on its own CPU without a new lock.
pub(super) fn snapshot(scheduler: &Scheduler, slot: usize) -> [u64; 4] {
    let mut active = 0;
    for cpu in 0..cyxia_contracts::CPU_CAPACITY {
        active |= u64::from(scheduler.active(cpu).is_some()) << cpu;
    }
    [
        active,
        scheduler.last_now_ns(),
        scheduler.quarantine_mask(),
        scheduler
            .recovery_generation_floor(slot)
            .unwrap_or(UNOBSERVED),
    ]
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record(
    slot: usize,
    origin: Origin,
    error: Option<Error>,
    expected_epoch: u64,
    observed_epoch: u64,
    operation_now_ns: u64,
    base_thread: ObjectKey,
    turn: Option<Turn>,
    placement: CpuLayout,
    scheduler: Option<&Scheduler>,
    context: Option<[u64; 3]>,
    base_turns: u64,
) {
    record_snapshot(
        slot,
        origin,
        error,
        expected_epoch,
        observed_epoch,
        operation_now_ns,
        base_thread,
        turn,
        placement,
        scheduler.map(|scheduler| snapshot(scheduler, slot)),
        context,
        base_turns,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_snapshot(
    slot: usize,
    origin: Origin,
    error: Option<Error>,
    expected_epoch: u64,
    observed_epoch: u64,
    operation_now_ns: u64,
    base_thread: ObjectKey,
    turn: Option<Turn>,
    placement: CpuLayout,
    snapshot: Option<[u64; 4]>,
    context: Option<[u64; 3]>,
    base_turns: u64,
) {
    let Some((report, magic)) = target(slot) else {
        return;
    };
    if cpu::registered_slot() != Some(slot)
        || report[0]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let [active, last_now, quarantine, recovery_floor] = snapshot.unwrap_or([UNOBSERVED; 4]);
    let dispatch = turn.map(|turn| turn.dispatch);
    let timing = turn.and_then(|turn| turn.timing);
    let [esr, far, pc] = context.unwrap_or([UNOBSERVED; 3]);
    // Schema v2: state, magic, version, origin, raw_error, cpu, expected_epoch,
    // observed_epoch, operation_now_ns, base_id, base_generation, dispatch_id,
    // dispatch_generation, sequence, reserved_ns, actual_ns, started_ns,
    // finished_ns, window, active_mask, last_now_ns, quarantine_mask,
    // recovery_floor, healthy_mask, run_state, entered, failed, ESR, FAR,
    // saved ELR/pc, base_turns, reserved(0), setup_cpu_ns,
    // before_settlement_cpu_ns, turn_path, wall_budget_ns, exit_margin_ns.
    // The original 32-word prefix retains its order. Missing values are UNOBSERVED;
    // no dispatch has sequence 0. RunState is frozen as 1/2/3, not its Rust ABI.
    let fields = [
        magic,
        2,
        origin as u64,
        error.map_or(UNOBSERVED, |error| error as u64),
        slot as u64,
        expected_epoch,
        observed_epoch,
        operation_now_ns,
        base_thread.id,
        base_thread.generation,
        dispatch.map_or(UNOBSERVED, |dispatch| dispatch.thread.id),
        dispatch.map_or(UNOBSERVED, |dispatch| dispatch.thread.generation),
        dispatch.map_or(0, |dispatch| dispatch.sequence),
        dispatch.map_or(UNOBSERVED, |dispatch| dispatch.reserved_ns),
        turn.and_then(|turn| turn.actual_ns).unwrap_or(UNOBSERVED),
        dispatch.map_or(UNOBSERVED, |dispatch| dispatch.started_ns),
        turn.and_then(|turn| turn.finished_ns).unwrap_or(UNOBSERVED),
        dispatch.map_or(UNOBSERVED, |dispatch| dispatch.window),
        active,
        last_now,
        quarantine,
        recovery_floor,
        placement.healthy_mask,
        turn.and_then(|turn| turn.state)
            .map_or(UNOBSERVED, |state| match state {
                RunState::Runnable => 1,
                RunState::Blocked => 2,
                RunState::Exited => 3,
            }),
        turn.and_then(|turn| turn.entered)
            .map_or(UNOBSERVED, u64::from),
        turn.and_then(|turn| turn.failed)
            .map_or(UNOBSERVED, u64::from),
        esr,
        far,
        pc,
        base_turns,
        0,
        timing.map_or(UNOBSERVED, |timing| timing.setup_cpu_ns),
        timing.map_or(UNOBSERVED, |timing| timing.before_settlement_cpu_ns),
        timing.map_or(UNOBSERVED, |timing| timing.turn_path as u64),
        timing.map_or(UNOBSERVED, |timing| timing.wall_budget_ns),
        timing.map_or(UNOBSERVED, |timing| timing.exit_margin_ns),
    ];
    for (cell, value) in report[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    report[0].store(2, Ordering::Release);
}
