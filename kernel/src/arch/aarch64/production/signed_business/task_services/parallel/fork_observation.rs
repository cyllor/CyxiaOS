//! First static fork executor retirement trigger, not a completion receipt.
//!
//! State 0 is empty, 1 is an unfinished writer and 2 publishes every word.
//! The first claimant wins permanently, including when stopped mid-write.
//! Later events neither overwrite this historical sample nor wait for it.
use super::{GROUP_CPU, ObjectKey, cpu, user};
use core::sync::atomic::{AtomicU64, Ordering};

const MAGIC: u64 = 0x4359_5846_5254_4f31;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_NATIVE_FORK_RETIREMENT_OBSERVATION")]
static REPORT: [AtomicU64; 24] = [const { AtomicU64::new(0) }; 24];
pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&REPORT);

#[derive(Clone, Copy)]
#[repr(u64)]
pub(in super::super::super) enum Origin {
    AfterTakeEpoch = 1,
    LoopEpoch = 2,
    AfterPermitEpoch = 3,
    DispatchRejected = 4,
    SettlementFailed = 5,
    UnstartedCancelFailed = 6,
    BaseFaulted = 7,
    BaseExited = 8,
    RetireFallback = 9,
    ParallelSettlementFailed = 10,
}

#[derive(Clone, Copy)]
pub(in super::super::super) struct Turn {
    pub sequence: u64,
    pub reserved_ns: u64,
    pub actual_ns: Option<u64>,
    pub started_ns: u64,
    pub finished_ns: Option<u64>,
    pub window: u64,
}

/// Samples only the caller's existing terminal branch. No owner lock, VM
/// lookup, scheduler scan, grant change, retry or new execution is performed.
/// A context must belong to `task`; a child dispatch cannot borrow the outer
/// worker's unrelated Context. Raw error 0 is valid; absence uses UNOBSERVED.
#[allow(clippy::too_many_arguments)]
pub(in super::super::super) fn record(
    slot: usize,
    origin: Origin,
    raw_error: Option<u64>,
    expected_epoch: u64,
    observed_epoch: u64,
    at_ns: u64,
    task: ObjectKey,
    turn: Option<Turn>,
    context: Option<&user::Context>,
) {
    let eligible = slot == GROUP_CPU + 1
        || (slot == GROUP_CPU && matches!(origin, Origin::ParallelSettlementFailed));
    if !eligible
        || cpu::registered_slot() != Some(slot)
        || expected_epoch == 0
        || task.generation != expected_epoch
        || REPORT[0]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let fields = [
        MAGIC,
        1,
        origin as u64,
        slot as u64,
        task.id,
        task.generation,
        expected_epoch,
        observed_epoch,
        at_ns,
        raw_error.unwrap_or(UNOBSERVED),
        u64::from(turn.is_some()),
        turn.map_or(0, |turn| turn.sequence),
        turn.map_or(0, |turn| turn.reserved_ns),
        turn.and_then(|turn| turn.actual_ns).unwrap_or(UNOBSERVED),
        turn.map_or(0, |turn| turn.started_ns),
        turn.and_then(|turn| turn.finished_ns).unwrap_or(UNOBSERVED),
        turn.map_or(0, |turn| turn.window),
        u64::from(context.is_some()),
        context.map_or(0, |context| context.pc),
        context.map_or(0, |context| context.esr),
        context.map_or(0, |context| context.regs[8]),
        context.map_or(0, |context| context.regs[19]),
        context.map_or(0, |context| context.kind),
    ];
    for (cell, value) in REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    REPORT[0].store(2, Ordering::Release);
}
