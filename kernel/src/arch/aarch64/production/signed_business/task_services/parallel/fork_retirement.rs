//! Static two-slot fork-VM responsibility after CPU3 retirement.
//! Identity is the full immutable prepared epoch, not truncated state-tag bits.
use super::*;

static RETIREMENT: AtomicU64 = AtomicU64::new(OPEN);
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<AtomicU64>();
const OPEN: u64 = 0;
const REQUESTING: u64 = 1;
const REQUESTED: u64 = 2;
const DRAINED: u64 = 3;
const SETTLED: u64 = 4;
const OWNER_DRAIN: u64 = 5;
const OWNER_FAILING: u64 = 6;
const OWNER_FAILED: u64 = 7;
const OWNER_COMPLETE: u64 = 8;
const FENCED: u64 = 9;

fn authentic(epoch: u64) -> bool {
    epoch != 0 && prepared(epoch)
}

/// A previously claimed CPU2 normal drain keeps its original responsibility.
/// A physically completed Group cannot be reopened by unrelated base exit.
pub(in super::super::super) fn request_retirement(epoch: u64) {
    if !authentic(epoch) {
        fatal(BUSINESS_FAULT);
    }
    loop {
        let state = RETIREMENT.load(Ordering::Acquire);
        let next = match state {
            OPEN => REQUESTING,
            OWNER_DRAIN => OWNER_FAILING,
            OWNER_COMPLETE | REQUESTING | REQUESTED | DRAINED | SETTLED | OWNER_FAILING
            | OWNER_FAILED | FENCED => return,
            _ => fatal(BUSINESS_FAULT),
        };
        if RETIREMENT
            .compare_exchange(state, next, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        super::super::linux_process::retain_arena_exit_error(125);
        // New loans stop now. An already running metadata operation retains
        // its original effects until CPU0 establishes the guarded cutoff.
        CUSTODY.close();
        RETIREMENT.store(
            if next == REQUESTING {
                REQUESTED
            } else {
                OWNER_FAILED
            },
            Ordering::Release,
        );
        return;
    }
}

/// Chooses cleanup custody, never authority to dispatch or discard a grant.
pub(super) fn claim_owner_drain(epoch: u64) -> bool {
    if !authentic(epoch) {
        fatal(BUSINESS_FAULT);
    }
    match RETIREMENT.compare_exchange(OPEN, OWNER_DRAIN, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => true,
        Err(REQUESTING | REQUESTED | DRAINED | SETTLED | FENCED) => false,
        Err(_) => fatal(BUSINESS_FAULT),
    }
}

/// Only after the outer worker cleared its root/Context and removed its exact
/// scheduler record. A racing failure publisher finishes before publication.
pub(super) fn finish_owner_drain(epoch: u64) {
    if !authentic(epoch) {
        fatal(BUSINESS_FAULT);
    }
    loop {
        let old = RETIREMENT.load(Ordering::Acquire);
        match old {
            OWNER_DRAIN | OWNER_FAILED => {
                if RETIREMENT
                    .compare_exchange(old, OWNER_COMPLETE, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
            }
            OWNER_FAILING => poll_later(),
            _ => fatal(BUSINESS_FAULT),
        }
    }
}

pub(in super::super::super) fn retirement_requested(epoch: u64) -> bool {
    authentic(epoch)
        && matches!(
            RETIREMENT.load(Ordering::Acquire),
            REQUESTING | REQUESTED | DRAINED | SETTLED | FENCED
        )
}
pub(in super::super::super) fn retirement_settled(epoch: u64) -> bool {
    authentic(epoch) && RETIREMENT.load(Ordering::Acquire) == SETTLED
}
pub(in super::super::super) fn recovery_pending(epoch: u64) -> bool {
    authentic(epoch)
        && matches!(
            RETIREMENT.load(Ordering::Acquire),
            REQUESTED | DRAINED | FENCED
        )
}

/// One existing prepaid CPU0 Recovery turn, with no internal lock/wait retry.
/// The guarded quiescent observation is the cutoff for in-flight construction.
pub(in super::super::super) fn recover_retirement(
    epoch: u64,
    deadline: u64,
    ready: &mut dyn FnMut() -> Result<bool, SvcError>,
) -> Result<bool, SvcError> {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) {
        return Err(SvcError::Unauthorized);
    }
    if RETIREMENT.load(Ordering::Acquire) != REQUESTED {
        return Ok(false);
    }
    let token = owner_context::registration(actor(epoch))?;
    let _active = owner_context::activate(token)?;
    access(|group| {
        if !CUSTODY.closed() || CUSTODY.outstanding() != 0 || !ready()? {
            return Ok(false);
        }
        if now_ns() >= deadline {
            return Err(SvcError::Busy);
        }
        if group.runtime_fork_shutdown_step()? {
            RETIREMENT
                .compare_exchange(REQUESTED, DRAINED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| SvcError::Stale)?;
            REPORT[7].store(0, Ordering::Release);
            Ok(true)
        } else {
            Ok(false)
        }
    })
    .unwrap_or(Err(SvcError::Busy))
}

/// A fresh grant may not wash an unsettled drain into a terminal proof.
pub(in super::super::super) fn retirement_settlement_failed(epoch: u64) {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) {
        fatal(BUSINESS_FAULT);
    }
    let old = RETIREMENT.swap(FENCED, Ordering::AcqRel);
    if !matches!(old, REQUESTED | DRAINED) {
        fatal(BUSINESS_FAULT);
    }
}
pub(in super::super::super) fn complete_retirement(epoch: u64) {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) {
        fatal(BUSINESS_FAULT);
    }
    RETIREMENT
        .compare_exchange(DRAINED, SETTLED, Ordering::AcqRel, Ordering::Acquire)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}
pub(super) fn root_retirement_complete(task: ObjectKey) -> bool {
    if task != thread(GROUP_CPU, task.generation)
        || !retirement_settled(task.generation)
        || !CUSTODY.closed()
        || CUSTODY.outstanding() != 0
    {
        return false;
    }
    let Ok(token) = owner_context::registration(actor(task.generation)) else {
        return false;
    };
    let Ok(_active) = owner_context::activate(token) else {
        return false;
    };
    // CPU2 owns no dispatch or Context loan here. Late observation metadata
    // contention is a wait, not missing physical proof or scheduler Stale.
    finish(|group| group.runtime_fork_effects_retired())
}
