//! The mobile root keeps its existing budget, ASID and physical home. Only
//! a completed retirement is irreversible for the rest of the signed boot.
//! A transiently closed permit or a missing sample cannot shrink affinity.

use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, Scheduler},
};

/// Caller owns the root permit and the scheduler gate, before dispatch.
/// The layout must include the resident slot even for a remote worker:
/// excluding it on a remote turn would silently prevent later exchanges.
pub(crate) fn restrict(
    scheduler: &mut Scheduler,
    task: ObjectKey,
    slot: usize,
    roster: CpuLayout,
    retired: u64,
) -> Result<(), Error> {
    if roster.generation != task.generation
        || task.generation == 0
        || scheduler.thread_cpu(task)? != slot
        || retired & (roster.business_mask | roster.healthy_mask) != 0
    {
        return Err(Error::Stale);
    }
    let previous = scheduler.thread_affinity(task)?;
    let next = previous & !retired;
    if next & (1 << slot) == 0 {
        return Err(Error::Auth);
    }
    if next == previous {
        return Ok(());
    }
    if scheduler.active(slot).is_some() || next & !(roster.business_mask & roster.healthy_mask) != 0
    {
        return Err(Error::Busy);
    }
    scheduler.bind_affinity(task, next, roster)
}
