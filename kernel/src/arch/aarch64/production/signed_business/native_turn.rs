//! Stop allowance for ordinary native execution and signed periodic roots.
//! Prepayment changes neither the thread's class nor its window budget.
use super::{HEADROOM_NS, MAX_SLICE_NS, ObjectKey, Scheduler};
use cyxia_prototype::domains::tasks::Dispatch;

// Service profiles divide the root's budget among separately admitted
// owners. Their unselected roots keep the original service-specific turns.
pub(super) const PLAIN_NATIVE: bool = !cfg!(any(
    cyxia_business_task_services,
    cyxia_file_owner_package,
    cyxia_resident_net
));

pub(super) fn guarded(scheduler: &Scheduler, root: ObjectKey) -> bool {
    PLAIN_NATIVE
        || (cfg!(cyxia_business_realtime) && matches!(scheduler.realtime_status(root), Ok(Some(_))))
}

/// A plain worker has exactly one root. A mixed service worker may have
/// other runnable owners and must keep selecting them. A status error
/// follows the normal scheduler error path, never an implicit grant.
#[cfg(any(test, all(cyxia_business_realtime, cyxia_startup_catalog)))]
pub(super) fn defer_general(scheduler: &Scheduler, root: ObjectKey, paused: bool) -> bool {
    PLAIN_NATIVE && paused && matches!(scheduler.realtime_status(root), Ok(None))
}

// A timer assertion is not an EL0 stop. Prepay one extra slice for delayed
// interrupt delivery on a native root. This is part of the original F12
// and job limits, and the timer cannot use it as additional work time.
pub(super) const NATIVE_TURN_NS: u64 = MAX_SLICE_NS * 2;
const _: () = assert!(NATIVE_TURN_NS <= HEADROOM_NS);

// With just the signed root on each worker and no service/child owners,
// every selection prepays the same execution + stop amount. Let the
// scheduler cap it by the job and physical ledgers in one reservation.
// A short tail still follows the worker's exact unstarted cancellation.
// Mixed profiles must first identify the actual selected thread.
pub(super) const DISPATCH_NS: u64 = if PLAIN_NATIVE {
    NATIVE_TURN_NS
} else {
    MAX_SLICE_NS
};

/// A failed extension cannot authorize a shorter native entry. Preserve
/// the exact original receipt so the caller can cancel it under this gate.
pub(super) fn reserve_stop(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    root: ObjectKey,
) -> Dispatch {
    if dispatch.thread != root || dispatch.reserved_ns < MAX_SLICE_NS {
        return dispatch;
    }
    let target = match scheduler.realtime_status(root) {
        Ok(Some(status)) => {
            NATIVE_TURN_NS.min(status.contract.budget_ns.saturating_sub(status.consumed_ns))
        }
        Ok(None) => NATIVE_TURN_NS,
        Err(_) => return dispatch,
    };
    scheduler
        .resize_dispatch(dispatch, target)
        .unwrap_or(dispatch)
}

pub(super) fn timer_interval(usable_ns: u64) -> u64 {
    if PLAIN_NATIVE || cfg!(cyxia_business_realtime) {
        // rt-default GENERAL overruns showed a 1ms timer event arriving
        // ~3.09ms after its armed deadline, consuming the whole 4ms
        // reservation. Keep the same reservation but cap each armed window
        // at a quarter of the 2ms slice so wake-up latency has headroom.
        usable_ns.min(MAX_SLICE_NS).div_ceil(4)
    } else {
        usable_ns
    }
}
