//! Prepaid local settlement for individually signed ABI3 roots. A service
//! turn belongs to one physical dispatch, not to the movable root. No turn
//! waits for the scheduler gate: the existing paid Recovery mailbox takes
//! over on contention, without charging recovery to the stopped worker.

use cyxia_prototype::domains::Error as ScheduleError;
use cyxia_prototype::domains::tasks::{
    CompletionReceipt, CompletionReservation, CpuLayout, Dispatch, ExecutionStop, RunState,
    Scheduler,
};

// Mixed packages divide a root promise with other owners and have no
// corresponding protected completion allocation. Refuse an explicit override.
#[cfg(any(
    cyxia_business_task_services,
    cyxia_file_owner_package,
    cyxia_resident_net
))]
compile_error!("CYXIA_COMPLETION_SUPPLY requires plain signed ABI3 roots");

// The signed reference deployment leaves 1 ms per window outside each
// root's promise. Each bounded service reserves the resident settlement
// envelope. Its actual PMU debit remains in the ledger after settlement.
// When the remaining supply is too small, defer new work until replenished.
const WINDOW_RESERVE_NS: u64 = 1_000_000;
const TURN_NS: u64 = 250_000;
const _: () = assert!(TURN_NS <= WINDOW_RESERVE_NS);

pub(super) const fn admission_reserve_ns() -> u64 {
    WINDOW_RESERVE_NS
}

pub(super) const fn admission_budget_ns(budget_ns: u64) -> u64 {
    budget_ns.saturating_sub(admission_reserve_ns())
}

/// One paired dispatch reserves only its own settlement, not the whole
/// window's service budget.
pub(super) const fn admission_completion_ns() -> u64 {
    TURN_NS
}

// This native profile has immutable dense slots for one boot. The CPU's
// sealed MPIDR/context binding and the signed publication epoch are distinct
// identities. Neither is derived from the other or from a user observation.
// A topology that allows slot reuse would need a retained instance token.
#[cfg(feature = "unified-cpu-pool")]
pub(super) fn unified_qualification_allows(slot: usize, placement: CpuLayout) -> bool {
    if slot >= u64::BITS as usize
        || !super::on_signed_cpu(slot)
        || !super::is_live_epoch(placement.generation)
    {
        return false;
    }
    let Some(cpu) = super::context_cpu(slot) else {
        return false;
    };
    let bit = 1u64 << slot;
    let current = super::signed_layout(placement.generation, slot == 0);
    current.generation == placement.generation
        && current.business_mask
            & current.healthy_mask
            & placement.business_mask
            & placement.healthy_mask
            & bit
            != 0
        && super::context_cpu(slot) == Some(cpu)
        && super::is_live_epoch(placement.generation)
}

pub(super) fn dispatch(
    scheduler: &mut Scheduler,
    slot: usize,
    placement: CpuLayout,
    now: u64,
    maximum_ns: u64,
    headroom_ns: u64,
    out: &mut Option<CompletionReservation>,
) -> Result<Option<Dispatch>, ScheduleError> {
    if out.is_some() {
        return Err(ScheduleError::Busy);
    }
    #[cfg(feature = "unified-cpu-pool")]
    if !unified_qualification_allows(slot, placement) {
        // A paired deployment cannot retry through an uncharged turn.
        // Old grants remain collectible by the original settlement path.
        return Ok(None);
    }
    #[cfg(feature = "v040-signed-window")]
    // SAFETY: the signed dispatch owner exclusively holds the scheduler
    // gate. A stale window may block new work, never an old settlement.
    if !unsafe { super::window_owner::qualify(scheduler, placement.generation, now, false) } {
        return Ok(None);
    }
    let Some(pair) = scheduler.dispatch_with_completion_reserve(
        slot,
        placement,
        now,
        maximum_ns,
        headroom_ns,
        admission_completion_ns(),
    )?
    else {
        return Ok(None);
    };
    *out = Some(pair.completion());
    Ok(Some(pair.dispatch()))
}

fn confirm(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    reservation: CompletionReservation,
    stop: ExecutionStop,
    interval: Option<(u64, u64)>,
    actual_ns: Option<u64>,
) -> Result<(), ScheduleError> {
    if scheduler.active(usize::from(dispatch.cpu)) != Some(dispatch) {
        return Err(ScheduleError::Stale);
    }
    scheduler.confirm_dispatch_stopped(reservation, |observed| {
        if observed == dispatch {
            Ok(stop)
        } else {
            Err(ScheduleError::Stale)
        }
    })?;
    scheduler.check_stopped_receipt(dispatch, reservation, stop, interval, actual_ns)
}

/// Only under the original selection gate, before the dispatch is handed
/// out. The caller must cancel the exact unentered business grant next.
pub(super) fn cancel_prepayment(
    scheduler: &mut Scheduler,
    grant: Dispatch,
    reservation: Option<CompletionReservation>,
) -> Result<(), ScheduleError> {
    if let Some(reservation) = reservation {
        confirm(
            scheduler,
            grant,
            reservation,
            ExecutionStop::NotEntered,
            None,
            None,
        )?;
        scheduler.release_unused_completion(grant, reservation)?;
    }
    Ok(())
}

/// The paid mailbox consumer owns the original stopped record and a
/// different, already reserved Recovery turn. It cannot spend the worker's
/// local service allowance. Keep the business debt for the normal RT-aware
/// apply path, including the original stop fact and unknown-cost fence.
pub(super) fn recover(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    reservation: CompletionReservation,
    entered: bool,
    stopped_ns: u64,
    finished_ns: u64,
) -> Result<(), ScheduleError> {
    if stopped_ns < dispatch.started_ns || finished_ns < stopped_ns {
        return Err(ScheduleError::Range);
    }
    let stop = if entered {
        ExecutionStop::Returned
    } else {
        ExecutionStop::NotEntered
    };
    confirm(
        scheduler,
        dispatch,
        reservation,
        stop,
        Some((stopped_ns, finished_ns)),
        None,
    )?;
    scheduler.release_unused_completion(dispatch, reservation)
}

/// Frozen on the original CPU after the architectural return or a
/// proven no-entry. No live execution context crosses a mailbox boundary.
pub(super) struct Stopped {
    pub dispatch: Dispatch,
    pub reservation: CompletionReservation,
    pub state: RunState,
    pub entered: bool,
    pub failed: bool,
    pub cost_ns: u64,
    pub stopped_ns: u64,
}

/// The trusted original CPU has returned from enter_tracked or proved no
/// entry. Only this CPU can spend the allowance. A failed gate acquisition
/// never calls this function. finish is sampled after charging the business
/// interval, so a late result cannot backdate its deadline to stopped_ns.
pub(super) fn settle(
    scheduler: &mut Scheduler,
    stopped: Stopped,
    placement: CpuLayout,
    mut wall_now: impl FnMut() -> u64,
    mut cpu_now: impl FnMut() -> u64,
    service: &mut CompletionReceipt,
) -> Result<(), ScheduleError> {
    let Stopped {
        dispatch,
        reservation,
        state,
        entered,
        failed,
        cost_ns,
        stopped_ns,
    } = stopped;
    let cpu = usize::from(dispatch.cpu);
    let cpu_before = cpu_now();
    let stop = if entered {
        ExecutionStop::Returned
    } else {
        ExecutionStop::NotEntered
    };
    let begin_ns = wall_now();
    confirm(
        scheduler,
        dispatch,
        reservation,
        stop,
        Some((stopped_ns, begin_ns)),
        Some(cost_ns),
    )?;
    let turn = scheduler.begin_completion(cpu, reservation, placement, begin_ns)?;
    if failed && scheduler.active_is_realtime(&dispatch)? {
        scheduler.revoke_realtime(dispatch.thread)?;
    }
    let result =
        scheduler.settle_dispatch(dispatch, cost_ns, state, stopped_ns, entered && !failed);
    if result.is_ok() || result == Err(ScheduleError::Budget) {
        service.actual_ns = cpu_now()
            .checked_sub(cpu_before)
            .ok_or(ScheduleError::Range)?;
        service.finished_ns = wall_now();
        scheduler.complete_completion(cpu, turn, service.actual_ns, service.finished_ns)?;
    }
    result
}
