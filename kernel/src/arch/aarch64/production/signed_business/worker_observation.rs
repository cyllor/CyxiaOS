//! Optional first CPU2 retirement diagnostic, never execution authority.
//!
//! Sixteen scalar words are the entire storage. State 0 may be claimed once;
//! state 1 is incomplete and cannot be reclaimed; state 2 publishes all fields.
//! Neither normal exit nor a retryable pre-dispatch Busy consumes this record.

use super::{CpuLayout, GROUP_CPU, ObjectKey, Scheduler, cpu};
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_prototype::domains::Error;

const MAGIC: u64 = 0x4359_5857_4f42_5331;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_DYNAMIC_WORKER_OBSERVATION")]
static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<[AtomicU64; 16]>();

#[derive(Clone, Copy)]
#[repr(u64)]
pub(super) enum Origin {
    AfterTakeEpoch = 1,
    LoopEpoch = 2,
    AfterPermitEpoch = 3,
    DispatchRejected = 4,
    SettlementFailed = 5,
    UnstartedCancelFailed = 6,
}

/// Call only on an existing retirement branch. Scheduler fields are sampled
/// under its existing owner lock, or marked UNOBSERVED without acquiring one.
/// Error is the raw domains::Error discriminant (0 is Format, not success).
/// Layout masks are observations; they cannot grant CPU or memory ownership.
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
    thread: ObjectKey,
    dispatch_sequence: u64,
    placement: CpuLayout,
    scheduler: Option<&Scheduler>,
) {
    record_snapshot(
        slot,
        origin,
        error,
        expected_epoch,
        observed_epoch,
        operation_now_ns,
        thread,
        dispatch_sequence,
        placement,
        scheduler.map(|scheduler| snapshot(scheduler, slot)),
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
    thread: ObjectKey,
    dispatch_sequence: u64,
    placement: CpuLayout,
    snapshot: Option<[u64; 4]>,
) {
    if slot != GROUP_CPU
        || cpu::registered_slot() != Some(GROUP_CPU)
        || REPORT[0]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let [active, last_now, quarantine, recovery_floor] = snapshot.unwrap_or([UNOBSERVED; 4]);
    // Schema v1: state, magic, version, origin, raw_error, expected_epoch,
    // observed_epoch, operation_now_ns, thread_id, thread_generation, failed_seq,
    // active_mask, scheduler_last_now_ns, quarantine_mask, recovery_floor,
    // healthy_mask. Dispatch/cancel timestamps are their actual input; a
    // settlement uses its actual finished_ns, epochs use the observation time.
    let fields = [
        MAGIC,
        1,
        origin as u64,
        error.map_or(UNOBSERVED, |error| error as u64),
        expected_epoch,
        observed_epoch,
        operation_now_ns,
        thread.id,
        thread.generation,
        dispatch_sequence,
        active,
        last_now,
        quarantine,
        recovery_floor,
        placement.healthy_mask,
    ];
    for (cell, value) in REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    REPORT[0].store(2, Ordering::Release);
}
