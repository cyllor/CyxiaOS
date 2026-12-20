//! F02-01/G3: GENERAL-only native caller for the paired completion reserve.
//!
//! This is the default-off candidate that connects the production
//! `Scheduler::dispatch_with_completion_reserve` / `confirm_dispatch_stopped` /
//! `begin_completion` / `complete_completion` sequence to the real signed
//! business worker. It is compiled only when the build sets
//! `CYXIA_COMPLETION_SUPPLY=1` and the signed package is the plain native
//! GENERAL-only profile (no RT policy, task services, file owner or network
//! worker). Without the gate the original dispatch and settlement path is
//! unchanged and this module is not compiled.
//!
//! Why a separate profile is required: every existing native profile spends
//! its whole `CPU_BUDGET_NS` (90 ms) on admitted thread promises. The paired
//! reservation must satisfy `spent + promised + completion <= CPU_BUDGET_NS`, so
//! with the full 90 ms root promise `dispatch_with_completion_reserve` always
//! returns `None`. This candidate therefore takes the completion amount out of
//! the plain native root budget at admission (89 ms business + 1 ms prepaid
//! completion) and only attempts the paired path when the arithmetic proves a
//! full business slice plus its completion reserve still fit.
//!
//! Native call sequence (all inside `signed_business.rs`):
//! * dispatch: `worker` -> `try_scheduler` -> [`dispatch`] prepares the paired
//!   grant at the original dispatch gate and hands the reservation back to the
//!   worker. A precondition failure or `Unsupported` (any admitted RT contract)
//!   falls back to the original `dispatch_with_window_headroom` call.
//! * stop proof: after the single native `'turn` the worker owns the exact
//!   `Dispatch` and the architectural `entered` fact, so it supplies
//!   `ExecutionStop::Returned` (entered, including a failed entered turn) or
//!   `ExecutionStop::NotEntered` (no EL0 entry). No timer or epoch change is a
//!   stop proof.
//! * settle: [`settle`] runs on the original execution CPU under the existing
//!   settlement scheduler gate (retrying only that gate, never the body):
//!   confirm the exact stop, begin the one prepaid completion turn, settle the
//!   original business receipt with its pre-`begin_completion` finish time,
//!   then settle the independently measured post-stop settlement work. The
//!   original business debt remains active until the first `settle_dispatch`
//!   succeeds; the completion debt remains until `complete_completion`.
//!
//! Residual boundary: this candidate does not run a native QEMU/board
//! acceptance, does not share a CPU with an admitted RT contract (the paired
//! API returns `Unsupported`; the worker falls back to the original path), and
//! does not claim the full F02-01 CPU0/migration/1-2-4 CPU requirements. The
//! completion interval measured here is the post-stop settlement bookkeeping on
//! the original CPU; richer completion/recovery work still needs its own
//! bounded accounting.

use super::BUSINESS_RECORDS;
use cyxia_prototype::domains::tasks::{
    CPU_BUDGET_NS, CompletionReservation, CpuLayout, Dispatch, ExecutionStop, RunState, Scheduler,
};
use cyxia_prototype::domains::{Error as ScheduleError, WINDOW_NS};

// Any of these profiles already promises the whole 90 ms to its own owners or
// has an independent completion publication deadline. The paired reserve is
// GENERAL-only; enabling the build gate for them must fail closed at compile
// time rather than silently change their accounting.
#[cfg(any(
    cyxia_business_task_services,
    cyxia_file_owner_package,
    cyxia_resident_net,
    cyxia_business_realtime
))]
compile_error!(
    "CYXIA_COMPLETION_SUPPLY is a GENERAL-only plain native candidate; \
     RT, task services, file owner and network profiles are not supported"
);

/// Independently prepaid post-stop completion interval. The plain native root
/// budget is reduced by exactly this amount at admission so the existing
/// `spent + promised + completion <= CPU_BUDGET_NS` check can admit a paired
/// grant. This is a candidate allocation, not an approved deployment profile.
#[cfg_attr(feature = "unified-cpu-pool", allow(dead_code))]
pub(super) const RESERVE_NS: u64 = 1_000_000;

/// Reserve actually carved out of the root promise at admission.
///
/// With the `unified-cpu-pool` feature on, the native candidate has no
/// protected eligibility observation source, so [`unified_qualification_allows`]
/// is always `false` and the paired path cannot run. In that build the legacy
/// fallback must keep the original 90 ms promise: deducting 1 ms without ever
/// creating the paired completion reserve would silently shrink the fallback.
/// With the feature off (and the completion gate on) the original candidate
/// still takes exactly [`RESERVE_NS`] out of the root promise.
#[cfg(feature = "unified-cpu-pool")]
pub(super) const fn admission_reserve_ns() -> u64 {
    0
}

#[cfg(not(feature = "unified-cpu-pool"))]
pub(super) const fn admission_reserve_ns() -> u64 {
    RESERVE_NS
}

/// Root budget handed to the scheduler after the admission reserve that can
/// actually be paired in this build.
pub(super) const fn admission_budget_ns(budget_ns: u64) -> u64 {
    budget_ns.saturating_sub(admission_reserve_ns())
}

/// A09/W09 fail-closed interlock with the `unified-cpu-pool` candidate.
///
/// The model adapter lives in
/// `crates/prototype/src/domains/tasks/scheduler/unified_completion_supply.rs`
/// and admits a paired grant only from a current unified CPU eligibility
/// observation. The native worker has no protected observation source yet
/// (A09-02 `ObservationGap`: no protected inventory, authoritative
/// qualification observation, frozen ISA catalogue or coherent epoch tuple),
/// so enabling `unified-cpu-pool` on this candidate must not let the old
/// unqualified paired path run. With the feature on this seam refuses the
/// paired branch and `dispatch` takes the exact original
/// `dispatch_with_window_headroom` fallback. The default feature set is off
/// and this function is not part of the default path.
#[cfg(feature = "unified-cpu-pool")]
fn unified_qualification_allows(_slot: usize, _placement: CpuLayout) -> bool {
    false
}

#[cfg(not(feature = "unified-cpu-pool"))]
fn unified_qualification_allows(_slot: usize, _placement: CpuLayout) -> bool {
    true
}

fn can_prepay(
    scheduler: &Scheduler,
    slot: usize,
    now: u64,
    maximum_ns: u64,
    headroom_ns: u64,
) -> bool {
    // These conditions make `reserved_ns == maximum_ns` hold for the single
    // root thread on `slot`: the whole business slice + completion reserve
    // must fit in the remaining aligned window, the physical ledger and the
    // remaining admitted promise.
    let reserve_ns = admission_reserve_ns();
    maximum_ns != 0
        && headroom_ns >= maximum_ns.saturating_add(reserve_ns)
        && WINDOW_NS - now % WINDOW_NS >= maximum_ns.saturating_add(reserve_ns)
        && scheduler.thread_count() == BUSINESS_RECORDS
        && scheduler.committed_ns(slot) == CPU_BUDGET_NS.saturating_sub(reserve_ns)
        && scheduler.cpu_spent_ns(slot).is_ok_and(|spent| {
            CPU_BUDGET_NS
                .saturating_sub(spent)
                .saturating_sub(reserve_ns)
                >= maximum_ns
        })
        && scheduler.admission_observation(slot).0 >= maximum_ns.saturating_add(reserve_ns)
}

/// Native dispatch adapter: try the paired completion reserve when the
/// candidate profile and remaining capacity prove it, otherwise execute the
/// exact original `dispatch_with_window_headroom` fallback.
///
/// On a paired grant `out` receives the private `CompletionReservation`; the
/// caller must carry it to the stop proof and [`settle`]. `Ok(None)` never
/// leaves a reservation behind. `Error::Unsupported` (any admitted RT contract
/// on the CPU) and a capacity deferral fall back to the original path, so RT
/// semantics are never replaced by the paired physical-stop timestamp.
pub(super) fn dispatch(
    scheduler: &mut Scheduler,
    slot: usize,
    placement: CpuLayout,
    now: u64,
    maximum_ns: u64,
    headroom_ns: u64,
    out: &mut Option<CompletionReservation>,
) -> Result<Option<Dispatch>, ScheduleError> {
    if unified_qualification_allows(slot, placement)
        && can_prepay(scheduler, slot, now, maximum_ns, headroom_ns)
    {
        match scheduler.dispatch_with_completion_reserve(
            slot,
            placement,
            now,
            maximum_ns,
            headroom_ns,
            admission_reserve_ns(),
        ) {
            Ok(Some(paired)) => {
                let dispatch = paired.dispatch();
                // The capacity conditions above bound every term of the
                // scheduler's reservation, so the business slice is complete.
                // Keep the invariant explicit; a short paired grant would make
                // the worker's unstarted-cancellation path illegal.
                debug_assert_eq!(dispatch.reserved_ns, maximum_ns);
                if dispatch.reserved_ns == maximum_ns {
                    *out = Some(paired.completion());
                    return Ok(Some(dispatch));
                }
                // Unreachable under the checked preconditions. Returning the
                // paired grant would strand the reservation because the normal
                // short-tail cancellation refuses paired dispatch; fail closed
                // before publishing it as a live turn.
                super::fatal(super::BUSINESS_FAULT);
            }
            Ok(None) => {}
            Err(ScheduleError::Unsupported) => {}
            Err(error) => return Err(error),
        }
    }
    scheduler.dispatch_with_window_headroom(slot, placement, now, maximum_ns, headroom_ns)
}

/// Native stop/settle adapter on the original execution CPU.
///
/// Caller obligations, all established by the signed worker:
/// * `dispatch` is the exact grant returned by [`dispatch`] with `reservation`;
/// * `stop` is the trusted `Returned`/`NotEntered` fact captured after the one
///   native `'turn` (`entered` is the architectural entry fact);
/// * `cost_ns` is the measured original business CPU interval and `stopped_ns`
///   the wall sample captured at that stop, so the later wait for the
///   settlement gate cannot be folded into the original receipt;
/// * `placement` is the same CPU layout used at dispatch.
///
/// The sequence is completed under one settlement scheduler gate acquisition:
/// confirm stop (exact dispatch match), begin the one completion turn at or
/// after the stop, settle the original business receipt, then account the
/// independently measured post-stop work and settle the completion receipt.
/// `wall_now`/`cpu_now` are monotone clocks supplied by the caller; the host
/// model test drives them with synthetic samples, native code passes the real
/// clock and per-CPU PMU counter.
pub(super) fn settle(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    reservation: CompletionReservation,
    stop: ExecutionStop,
    state: RunState,
    entered: bool,
    failed: bool,
    cost_ns: u64,
    stopped_ns: u64,
    placement: CpuLayout,
    mut wall_now: impl FnMut() -> u64,
    mut cpu_now: impl FnMut() -> u64,
) -> Result<(), ScheduleError> {
    let cpu = usize::from(dispatch.cpu);
    let cpu_before = cpu_now();
    scheduler.confirm_dispatch_stopped(reservation, |observed| {
        if observed == dispatch {
            Ok(stop)
        } else {
            Err(ScheduleError::Stale)
        }
    })?;
    let begin_ns = wall_now().max(stopped_ns);
    let turn = scheduler.begin_completion(cpu, reservation, placement, begin_ns)?;
    let settled =
        scheduler.settle_dispatch(dispatch, cost_ns, state, stopped_ns, entered && !failed);
    // Measure the post-stop settlement work on the original CPU. The
    // scheduler retires the original business credit before completion can be
    // settled; a measurement of zero stays an unknown receipt and is refused.
    let actual_ns = cpu_now().saturating_sub(cpu_before);
    let completion_finished = wall_now();
    settled?;
    scheduler.complete_completion(cpu, turn, actual_ns, completion_finished)
}
