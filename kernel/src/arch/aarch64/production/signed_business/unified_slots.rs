//! Default-off A09/W05 candidate: explicit business CPU-slot record map.
//!
//! Compiled only with the non-default `unified-cpu-pool` feature. This module
//! is the single place that resolves a dense CPU slot (the boot-order
//! execution index reported by `cpu::slot()`) to a fixed business-table
//! record. The legacy code derives that record with `slot - 1`, which both
//! assumes slot zero is reserved and underflows on zero. The candidate uses
//! an explicit table instead; a slot with no record returns `None`, so its
//! callers fail closed instead of wrapping or indexing outside the arrays.
//!
//! The table deliberately still lists only the three existing signed worker
//! slots `[1, 2, 3]`. This slice does not add CPU0 as a fourth business slot
//! and does not change `BUSINESS_CORES`, `BUSINESS_MASK`, `PREPARED`,
//! `GATES`, `BACKING`, `CONTEXTS`, `ROOTS`, `TURNS`, the worker slot
//! assertion, or the SMP `secondary_entry` dispatch. A CPU0 business record
//! needs the same-batch object/TID/budget work; it is not present here.
//!
//! [`thread_id`] also refuses a slot whose would-be id equals the thread-id
//! base itself. For slot zero that value is the ordinary group thread id
//! (`BUSINESS_THREAD_ID_BASE`), so the candidate must not create an alias of
//! the group identity.
#![forbid(unsafe_code)]

/// Dense CPU slots that own one of the fixed business records, in record
/// order. Slot numbers are boot-order indices; they are not mask bits and
/// convey no scheduling permission.
pub(super) const RECORD_SLOTS: [usize; 3] = [1, 2, 3];

/// Number of fixed business records described by [`RECORD_SLOTS`].
pub(super) const RECORD_COUNT: usize = RECORD_SLOTS.len();

/// Resolve a dense CPU slot to its fixed business record index.
///
/// Returns `None` for slot zero and for every slot outside the explicit
/// table; those slots have no business backing, context, root or turn array
/// element in this slice.
pub(super) fn record_of(slot: usize) -> Option<usize> {
    RECORD_SLOTS.iter().position(|&candidate| candidate == slot)
}

/// CPU slot owning a fixed business record index.
pub(super) fn slot_of(record: usize) -> Option<usize> {
    RECORD_SLOTS.get(record).copied()
}

/// Business thread id for a dense CPU slot.
///
/// The value is derived from the explicit record table, not from an
/// unvalidated arithmetic stride. `base` is `BUSINESS_THREAD_ID_BASE`; an id
/// equal to the base (the ordinary group thread id) is refused.
pub(super) fn thread_id(slot: usize, base: u64) -> Option<u64> {
    record_of(slot)?;
    let id = base.checked_add(slot as u64)?;
    (id != base).then_some(id)
}
