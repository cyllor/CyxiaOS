//! Trusted owner wrapper for paired GENERAL and RT_SOFT dispatches. The
//! native signed adapter uses the same scheduler primitives. A hardware
//! stop remains the responsibility of the actual context owner.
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
    CompletionDispatch, CompletionReservation, CompletionTurn, CpuCredit, CpuLayout, Dispatch,
    Error, ExecutionStop, RealtimeFailure, RunState, Scheduler,
};

impl Scheduler {
    /// Consume up to eight independently retained notifications under the
    /// caller's existing scheduler gate. A set bit acknowledges that exact
    /// input, including an already-runnable task. An outstanding dispatch
    /// or paired completion leaves only that notification with its owner.
    /// No new runnable queue, grant, or notification record is allocated.
    pub fn wake_retained_batch(
        &mut self,
        intents: &[Option<super::ObjectKey>],
        now: u64,
    ) -> Result<u8, Error> {
        if intents.len() > u8::BITS as usize {
            return Err(Error::Capacity);
        }
        // Reject stale/duplicate entries before changing any peer. The
        // exclusive gate keeps the thread incarnations stable throughout.
        for (i, &intent) in intents.iter().enumerate() {
            let Some(key) = intent else { continue };
            if intents[..i].contains(&intent) {
                return Err(Error::Conflict);
            }
            let slot = self.thread(key)?;
            if self.threads[slot].ok_or(Error::Stale)?.state == RunState::Exited {
                return Err(Error::Stale);
            }
        }
        let mut ack = 0;
        for (i, &intent) in intents.iter().enumerate() {
            let Some(key) = intent else { continue };
            match self.set_runnable(key, true, now) {
                Ok(()) => ack |= 1 << i,
                Err(Error::Busy) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(ack)
    }

    /// Validate a frozen owner record against the immutable stop proof before
    /// spending or returning a prepaid turn. Idempotent stop confirmation does
    /// not re-run its callback, so it cannot validate a later record by itself.
    /// A selection-gate cancellation has no measured interval.
    pub fn check_stopped_completion(
        &mut self,
        dispatch: Dispatch,
        reservation: CompletionReservation,
        stop: ExecutionStop,
        interval: Option<(u64, u64)>,
    ) -> Result<(), Error> {
        self.check_stopped_receipt(dispatch, reservation, stop, interval, None)
    }

    /// A local owner also has the measured business cost before it spends
    /// its sole service turn. Reject an unknown entered cost here so a
    /// later exact receipt can still settle both original reservations.
    /// A cancellation or separate recovery turn checks only the stop here.
    pub fn check_stopped_receipt(
        &mut self,
        dispatch: Dispatch,
        reservation: CompletionReservation,
        stop: ExecutionStop,
        interval: Option<(u64, u64)>,
        actual_ns: Option<u64>,
    ) -> Result<(), Error> {
        let (cpu, debt) = self.completion_debt(reservation)?;
        let slot = self.active_slot(&dispatch)?;
        if usize::from(dispatch.cpu) != cpu
            || dispatch.sequence != reservation.dispatch_sequence
            || slot != usize::from(debt.slot)
        {
            return Err(Error::Stale);
        }
        let Some(CpuCredit::Business(active)) = self.cpus[cpu].credit else {
            return Err(Error::Stale);
        };
        if active.stop.ok_or(Error::NotReady)? != stop {
            return Err(Error::Conflict);
        }
        let invalid_time = interval.is_some_and(|(stopped_ns, observed_ns)| {
            stopped_ns < dispatch.started_ns || observed_ns < stopped_ns
        });
        let unknown_cost = stop == ExecutionStop::Returned && actual_ns == Some(0);
        if invalid_time || unknown_cost {
            // Preserve the RT clock fence from settle_dispatch without first
            // consuming the only service turn on an invalid receipt.
            if let Some(rt) = self.threads[slot]
                .as_mut()
                .and_then(|t| t.realtime.as_mut())
            {
                rt.close(RealtimeFailure::Clock);
            }
            return Err(if invalid_time {
                Error::Range
            } else {
                Error::NotReady
            });
        }
        Ok(())
    }
}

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
    /// Both intervals must fit before the next RT release or deadline.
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
        self.check_turn(execution_cpu, turn)?;
        scheduler.complete_completion(execution_cpu, turn, receipt.actual_ns, receipt.finished_ns)
    }

    /// Validate the paired service measurement before a graph consumer
    /// charges its business receipt. A missing or reversed service receipt
    /// must leave the original pair available for an exact retry.
    pub(crate) fn check_completion_receipt(
        &self,
        execution_cpu: usize,
        turn: CompletionTurn,
        receipt: CompletionReceipt,
    ) -> Result<(), Error> {
        self.check_turn(execution_cpu, turn)?;
        if receipt.actual_ns == 0 {
            return Err(Error::NotReady);
        }
        if !super::completion_time_valid(turn.started_ns, receipt.finished_ns) {
            return Err(Error::Range);
        }
        Ok(())
    }

    fn check_turn(&self, execution_cpu: usize, turn: CompletionTurn) -> Result<(), Error> {
        if turn.reservation != self.completion() {
            return Err(Error::Stale);
        }
        if execution_cpu != usize::from(self.dispatch().cpu) {
            return Err(Error::Auth);
        }
        Ok(())
    }

    /// The wired settle path: charge the original business interval first, then
    /// the independently measured completion service. Ordering is mandatory —
    /// the scheduler refuses completion settlement while the business credit is
    /// still outstanding, and refuses business settlement before the completion
    /// turn has started. Both measurements are kept separate so neither debt is
    /// lost nor the same physical CPU time sold twice. Unknown receipts
    /// retain custody. A measured overrun is fully charged and quarantined.
    pub fn settle(
        &self,
        scheduler: &mut Scheduler,
        execution_cpu: usize,
        turn: CompletionTurn,
        business: BusinessReceipt,
        completion: CompletionReceipt,
    ) -> Result<(), Error> {
        self.check_turn(execution_cpu, turn)?;
        let result = self.settle_business(scheduler, business);
        // Only a measured overrun retires the original credit on error.
        if result.is_ok() || result == Err(Error::Budget) {
            self.settle_completion(scheduler, execution_cpu, turn, completion)?;
        }
        result
    }
}
