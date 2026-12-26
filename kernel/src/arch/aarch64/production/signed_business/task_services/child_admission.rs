//! The signed Spawn owner holds the scheduler gate throughout. Its immutable
//! grant permits one fixed child on the current group worker. No disjoint
//! runtime, mobile root, or broker service can spend this grant.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, DispatchReason, Scheduler, ThreadSpec},
};

pub(super) fn admit(
    scheduler: &mut Scheduler,
    caller: ObjectKey,
    child: ThreadSpec,
    placement: CpuLayout,
    now: u64,
    revalidate: impl FnOnce() -> Result<CpuLayout, Error>,
) -> Result<(), Error> {
    let cpu = usize::from(child.cpu);
    let bit = 1u64.checked_shl(u32::from(child.cpu)).ok_or(Error::Range)?;
    let current = scheduler.active(cpu).ok_or(Error::Stale)?;
    if current.thread != caller
        || current.core_generation != placement.generation
        || caller.generation != placement.generation
        || child.key.generation != caller.generation
        || child.group.generation != caller.generation
        || scheduler.dispatch_stopped(current)?
    {
        return Err(Error::Stale);
    }
    if current.reason == DispatchReason::Service
        || current.group != child.group
        || child.allowed_mask != bit
        || child.key.id == caller.id
    {
        return Err(Error::Auth);
    }

    // No dispatch can observe this insertion before the gate is released.
    // Re-read the publication fence and the live CPU after reserving. The
    // owner installs the child registers only after this check succeeds.
    scheduler.admit(child, placement, now)?;
    let result = revalidate().and_then(|live| {
        if live.generation != placement.generation {
            Err(Error::Stale)
        } else if live.business_mask & live.healthy_mask & bit == 0 {
            Err(Error::Auth)
        } else {
            Ok(())
        }
    });
    if result.is_err() {
        // The D02 NoEffect verifier also requires this exact key to be
        // absent. Failure to unwind cannot produce a successful receipt.
        scheduler.remove(child.key)?;
    }
    result
}

/// Validate the installed grants again after the parent has yielded or
/// blocked. Only a live dispatch for this exact child may enter EL0.
pub(super) fn check_entry(
    scheduler: &Scheduler,
    caller: ObjectKey,
    child: ThreadSpec,
    placement: CpuLayout,
) -> Result<(), Error> {
    let cpu = usize::from(child.cpu);
    let bit = 1u64.checked_shl(u32::from(child.cpu)).ok_or(Error::Range)?;
    let current = scheduler.active(cpu).ok_or(Error::Stale)?;
    let parent = scheduler.live_thread_spec(caller)?;
    if current.thread != child.key
        || current.core_generation != placement.generation
        || caller.generation != placement.generation
        || child.key.generation != caller.generation
        || child.group.generation != caller.generation
        || scheduler.dispatch_stopped(current)?
        || scheduler.live_thread_spec(child.key)? != child
    {
        return Err(Error::Stale);
    }
    if current.reason == DispatchReason::Service
        || current.group != child.group
        || current.cpu != child.cpu
        || current.reserved_ns == 0
        || current.reserved_ns > child.budget_ns
        || parent.group != child.group
        || parent.cpu != child.cpu
        || parent.allowed_mask & bit == 0
        || placement.business_mask & placement.healthy_mask & bit == 0
        || child.allowed_mask != bit
        || caller.id == child.key.id
    {
        return Err(Error::Auth);
    }
    Ok(())
}
