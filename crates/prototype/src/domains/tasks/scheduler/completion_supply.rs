//! Scheduler/model-side wiring of the F02-01 stopped-completion supply into the
//! real dispatch/settle flow (ADR-303-001 unified CPU pool, F02 §8.1).
//!
//! F02-01 delivered the paired primitives on the production `Scheduler` but no
//! caller exercised them. This module is that caller on the host/model side: a
//! trusted owner drives one GENERAL-only business dispatch together with its
//! independently prepaid completion service through the *same* physical ledger.
//! It is also the reference sequence the native resident loop (L1,
//! `kernel/.../signed_resident.rs`) must mirror when CPU0 business admission is
//! wired; this module does not itself run a task body, capture a hardware stop,
//! or certify native execution.
//!
//! Conservation contract (delegated entirely to the scheduler, no new quota):
//! * the original business debt stays `active()` until its exact receipt settles;
//! * the completion allowance is prepaid once at dispatch and is never refreshed
//!   per window, never minted here, and never spendable before the stop proof;
//! * during the unsettled-receipt window after the business body returns, the
//!   independent completion turn still obtains supply on the *original* CPU;
//! * unique writer / generation / request identity / cumulative consumption and
//!   cycle anchors are preserved — nothing here clears or re-issues them.

use super::{
    CompletionDispatch, CompletionReservation, CompletionTurn, CpuLayout, Dispatch, Error,
    ExecutionStop, RunState, Scheduler,
};

/// Independently measured cost of the original business interval. `finished_ns`
/// must not be later than the completion turn start, so later wait/completion
/// cost cannot be folded into the original execution interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusinessReceipt {
    pub actual_ns: u64,
    pub state: RunState,
    pub finished_ns: u64,
    pub ran_workload: bool,
}

/// Independently measured cost of the completion service interval. It is a
/// separate measurement from the business receipt: reusing one clock for both
/// would either lose the original debt or sell the same physical CPU time twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionReceipt {
    pub actual_ns: u64,
    pub finished_ns: u64,
}

/// Custody of one paired business grant and its prepaid completion allowance.
/// A `Copy` handle: it holds no ledger and issues no credit. Every accounting
/// step is performed by the production `Scheduler` under the owner's gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionSupply {
    paired: CompletionDispatch,
}

impl CompletionSupply {
    /// Prepay business and completion together at the original dispatch gate.
    /// `None` leaves no reservation and no debit (capacity/headroom/RT refusal).
    /// A CPU with any admitted RT contract returns `Unsupported` (GENERAL-only).
    pub fn reserve(
        scheduler: &mut Scheduler,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
        completion_ns: u64,
    ) -> Result<Option<Self>, Error> {
        Ok(scheduler
            .dispatch_with_completion_reserve(
                cpu,
                layout,
                now,
                maximum_ns,
                headroom_ns,
                completion_ns,
            )?
            .map(|paired| Self { paired }))
    }

    pub const fn dispatch(&self) -> Dispatch {
        self.paired.dispatch()
    }

    pub const fn completion(&self) -> CompletionReservation {
        self.paired.completion()
    }

    /// Hand the exact original grant to the trusted stop callback. A failed
    /// callback retains custody; a repeated confirmation never rewrites the
    /// immutable `NotEntered`/`Returned` fact.
    pub fn confirm_stop(
        &self,
        scheduler: &mut Scheduler,
        verify_stop: impl FnOnce(Dispatch) -> Result<ExecutionStop, Error>,
    ) -> Result<(), Error> {
        scheduler.confirm_dispatch_stopped(self.paired.completion(), verify_stop)
    }

    /// Read-only: execution has been proven stopped while the original
    /// accounting receipt may still be unpaid (`active()` still shows the debt).
    pub fn is_stopped(&self, scheduler: &Scheduler) -> Result<bool, Error> {
        scheduler.dispatch_stopped(self.paired.dispatch())
    }

    /// Begin the one independently prepaid completion turn on the original,
    /// confirmed-stopped CPU. This is the supply the independent completion work
    /// consumes during the unsettled-receipt window; it debits nothing new.
    pub fn begin_completion(
        &self,
        scheduler: &mut Scheduler,
        execution_cpu: usize,
        layout: CpuLayout,
        now: u64,
    ) -> Result<CompletionTurn, Error> {
        scheduler.begin_completion(execution_cpu, self.paired.completion(), layout, now)
    }

    /// Settle the original business receipt only. The completion debt remains
    /// retained until its own measured settlement.
    pub fn settle_business(
        &self,
        scheduler: &mut Scheduler,
        receipt: BusinessReceipt,
    ) -> Result<(), Error> {
        scheduler.settle_dispatch(
            self.paired.dispatch(),
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )
    }

    /// Settle the completion service receipt only, after the business receipt.
    pub fn settle_completion(
        &self,
        scheduler: &mut Scheduler,
        execution_cpu: usize,
        turn: CompletionTurn,
        receipt: CompletionReceipt,
    ) -> Result<(), Error> {
        scheduler.complete_completion(
            execution_cpu,
            turn,
            receipt.actual_ns,
            receipt.finished_ns,
        )
    }

    /// The wired settle path: charge the original business interval first, then
    /// the independently measured completion service. Ordering is mandatory —
    /// the scheduler refuses completion settlement while the business credit is
    /// still outstanding, and refuses business settlement before the completion
    /// turn has started. Both measurements are kept separate so neither debt is
    /// lost nor the same physical CPU time sold twice. A `Budget`/`Range`/
    /// `NotReady`/identity error from either step leaves the real obligations
    /// retained; it never refunds a prepaid allowance.
    pub fn settle(
        &self,
        scheduler: &mut Scheduler,
        execution_cpu: usize,
        turn: CompletionTurn,
        business: BusinessReceipt,
        completion: CompletionReceipt,
    ) -> Result<(), Error> {
        self.settle_business(scheduler, business)?;
        self.settle_completion(scheduler, execution_cpu, turn, completion)
    }
}
