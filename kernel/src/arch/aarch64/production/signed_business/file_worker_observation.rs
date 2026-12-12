//! Optional first CPU3 worker-retirement record, never execution authority.
//!
//! State 0 is unclaimed, 1 is an incomplete one-shot publication, and 2
//! publishes all 32 words. No path retries, waits, allocates, or takes a lock.
//! An absent record does not prove progress or exclude a different stop path.

use super::{CpuLayout, ObjectKey, RunState, Scheduler, cpu, file_owner};
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_prototype::domains::{Error, tasks::Dispatch};

const MAGIC: u64 = 0x4359_5846_574f_4231;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_FILE_WORKER_OBSERVATION")]
static REPORT: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<[AtomicU64; 32]>();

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
}

/// Record only an existing whole-worker retirement. Scheduler fields may be
/// read only through the caller's already-held lock; None is UNOBSERVED.
/// context is [ESR, FAR, saved ELR/pc] of the base worker, never another actor's
/// context. An Error discriminant of zero means Format; None is UNOBSERVED.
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
    if slot != file_owner::CPU
        || cpu::registered_slot() != Some(file_owner::CPU)
        || REPORT[0]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let [active, last_now, quarantine, recovery_floor] =
        scheduler.map_or([UNOBSERVED; 4], |scheduler| {
            let mut active = 0;
            for cpu in 0..4 {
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
        });
    let dispatch = turn.map(|turn| turn.dispatch);
    let [esr, far, pc] = context.unwrap_or([UNOBSERVED; 3]);
    // Schema v1: state, magic, version, origin, raw_error, cpu, expected_epoch,
    // observed_epoch, operation_now_ns, base_id, base_generation, dispatch_id,
    // dispatch_generation, sequence, reserved_ns, actual_ns, started_ns,
    // finished_ns, window, active_mask, last_now_ns, quarantine_mask,
    // recovery_floor, healthy_mask, run_state, entered, failed, ESR, FAR,
    // saved ELR/pc, base_turns, reserved(0). Missing values are UNOBSERVED;
    // no dispatch has sequence 0. RunState is frozen as 1/2/3, not its Rust ABI.
    let fields = [
        MAGIC,
        1,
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
    ];
    for (cell, value) in REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    REPORT[0].store(2, Ordering::Release);
}
