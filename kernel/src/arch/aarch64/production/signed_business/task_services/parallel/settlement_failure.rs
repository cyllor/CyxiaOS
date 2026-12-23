//! First failed non-IPC parallel dispatch settlement, not a completion receipt.
//!
//! The IPC trial already retains its first failed settlement in the
//! `V0303_NATIVE_IPC_FIRST_STOP` record. The other group-parallel trials only
//! returned the scheduler error, and an error other than a CPU0 coordination
//! fence could later be visible only as the conservative exit code 125. This
//! sample preserves the rejected dispatch identity, its reservation/actual
//! pair and the scheduler error enum before `request_failed_dispatch` (or
//! `request_retirement`) hands the group to its retained finalizer.
//!
//! State 0 is empty, 1 is an unfinished writer and 2 publishes every word.
//! The first claimant wins permanently; later failures neither overwrite this
//! historical sample nor wait for it. Publication is scalar atomics only: no
//! allocation, formatting, lock, scheduler lookup or retry. Missing or torn
//! samples never change a verdict.

use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_prototype::domains::Error as ScheduleError;
use cyxia_prototype::domains::tasks::Dispatch;

pub(super) const MAGIC: u64 = 0x4359_5850_5345_5431;
pub(super) const VERSION: u64 = 1;
// Same settled convention as the child-failure observation: 2 is rejected.
pub(super) const SETTLED_REJECTED: u64 = 2;

#[used]
#[unsafe(export_name = "V0303_NATIVE_PARALLEL_SETTLEMENT_DIAGNOSTIC")]
static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&REPORT);

/// Retain the first failed non-IPC parallel settlement without changing the
/// original `Result`. The caller keeps the same `Err` and uses `error` only
/// as a raw diagnostic discriminant.
pub(in super::super::super) fn record_settlement_failure(
    dispatch: Dispatch,
    error: ScheduleError,
    actual_ns: u64,
) {
    if REPORT[0]
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let fields = [
        MAGIC,
        VERSION,
        u64::from(dispatch.cpu),
        dispatch.thread.id,
        dispatch.thread.generation,
        dispatch.sequence,
        dispatch.window,
        dispatch.reserved_ns,
        actual_ns,
        error as u64,
        SETTLED_REJECTED,
        0,
        0,
        0,
        0,
    ];
    for (cell, value) in REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    REPORT[0].store(2, Ordering::Release);
}
