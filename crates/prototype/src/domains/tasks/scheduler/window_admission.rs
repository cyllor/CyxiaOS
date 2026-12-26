//! Opt-in F12 service-window gate for scheduler admission and
//! lifecycle accounting.
//!
//! The pure `WindowLedger` owns the window identity, supply quality and the
//! `R_close = F + P + A + Q` partition. This adapter lets a caller with real
//! F09/F12 evidence attach one already-registered window account to a fresh
//! `Scheduler`. Every ordinary `Scheduler::admit` (and `prepare_admission`)
//! must then pass both the existing profile/pool checks and
//! `WindowLedger::admit`, which enforces
//! `S + U + F_new <= C_W^lo` and fails closed on unknown supply quality.
//!
//! The same admitted promise is mirrored through the ordinary thread's
//! whole lifecycle. `dispatch` moves the reserved amount from `P` to `A`;
//! settlement consumes the measured part into `S` and retires it from `A`,
//! returns the proven-unused active remainder to `P`, and records measured
//! service above the whole admitted promise directly in `S` (the ledger's
//! explicit deficit). `cancel_unstarted` returns that dispatch's unused
//! active reservation to `P`; `remove` cancels the thread's still-unconsumed
//! promise (`P→F`) without erasing `S`. `resize_dispatch` shifts only the
//! active reservation by the same delta. The scope is fixed at construction.
//! `new_with_window_ledger` covers ordinary threads on a dedicated supply.
//! `new_with_shared_window_ledger` covers ordinary and periodic parents, plus
//! their separately prepaid completion intervals and control turns on the
//! same supply. Periodic
//! jobs still obey their own Q, D and releases. A new job never refills the
//! thread's physical promise. The two checks do not mint two spendable grants.
//!
//! No number is created here: `WindowKey`, `WindowSupply`, `C_W^lo` and
//! `R_close` all come from the caller's ledger. The default constructors and
//! the signed_business default profile never attach a window. This is not the
//! complete F12 ledger: deficit-driven supply revision, quarantine of
//! unconsumed active capacity and an automatic scheduler rollover are not
//! applied to the attached ledger yet.
//!
//! Dispatch intersects the scheduler period with the attached supply window.
//! Expiry prevents a new activation or enlargement; it does not retire any
//! old promise or prevent an eventual refund or measured settlement.
//!
//! `WindowLedger<1>` holds a single caller-chosen `[start,end)` account. The
//! adapter can move to a caller-supplied successor window through
//! [`WindowAdmission::rotate`] / [`Scheduler::rotate_window_ledger`] only at a
//! quiescent boundary: the old window has ended, no thread remains
//! and every old `U` obligation is settled or cancelled. The complete old
//! ledger stays intact (including its `S` and `deficit`) in the returned
//! [`SealedWindow`]. For late intervals without a split CPU sample, the
//! next guaranteed lower bound excludes possible overlap. An
//! outstanding `U` is refused by rotation. [`Scheduler::carry_window_promises`]
//! can transfer P and a prepaid service begun wholly in the successor after
//! the original business stopped and settled. Unproven work stays fenced.
//!
//! The opt-in signed owner calls [`Scheduler::publish_shared_window`]
//! before releasing its staged gates and for adjacent renewals. Only an
//! explicit [`Scheduler::resume_shared_window`] can cross an inactive gap.
//! It must authenticate the supply and clock separately from the budget.

use super::{Error, MAX_THREADS, ObjectKey, Scheduler, SchedulingProfile, Slots};
use cyxia_contracts::task_capacity::TaskCapacity;
use cyxia_kernel_core::v0302::budget::window_ledger::{
    SupplyQuality, WindowAccount, WindowError, WindowKey, WindowLedger,
};

/// One caller-supplied window account used as an additional admission gate
/// and for lifecycle accounting within its declared scope.
///
/// The `WindowLedger<1>` must already have this exact key registered. The
/// scheduler never registers a window or supplies a quality or capacity value.
#[derive(Clone)]
pub struct WindowAdmission {
    key: WindowKey,
    ledger: WindowLedger<1>,
    // The part of this window's `U` attributed to each scheduler thread
    // slot: its promised (not dispatched) budget plus, while a dispatch is in
    // flight, that dispatch's active-unconsumed remainder. The aggregate
    // account stays authoritative; this attribution lets dispatch, cancel
    // and removal move exactly the amount that this thread owns, never
    // another thread's promise and never the whole per-CPU quota.
    committed: [u64; MAX_THREADS],
    shared: bool,
    // A CPU sample has no split at the supply boundary. Charge it once
    // to its grant and exclude its maximum overlap from the next lower
    // bound, even if physical budgets roll on a different time scale.
    successor_overlap_ns: u64,
}

/// The retired window returned by [`WindowAdmission::rotate`].
///
/// The complete old ledger is moved out to the caller, not dropped: its old
/// `S`, `deficit` and every other account field remain inspectable and are
/// never treated as free capacity of the successor window.
pub struct SealedWindow {
    key: WindowKey,
    ledger: WindowLedger<1>,
    successor_overlap_ns: u64,
}

impl SealedWindow {
    /// The retired window identity.
    pub const fn key(&self) -> WindowKey {
        self.key
    }

    /// Read-only view of the retired ledger.
    pub fn ledger(&self) -> &WindowLedger<1> {
        &self.ledger
    }

    /// Current account for the retired key.
    pub fn account(&self) -> Option<WindowAccount> {
        self.ledger.account(self.key)
    }

    /// Consumed service (`S`) recorded in the retired window.
    pub fn consumed(&self) -> u64 {
        self.account().map_or(0, WindowAccount::consumed)
    }

    /// Conservative exclusion from the successor's certified lower bound.
    /// Already included in this window's S. Never a second CPU measurement.
    pub const fn successor_overlap_ns(&self) -> u64 {
        self.successor_overlap_ns
    }
}

impl WindowAdmission {
    /// Bind one already-registered window account to this gate.
    pub fn new(key: WindowKey, ledger: WindowLedger<1>) -> Result<Self, Error> {
        key.validate().map_err(map_window_error)?;
        if ledger.account(key).is_none() {
            return Err(Error::NotReady);
        }
        Ok(Self {
            key,
            ledger,
            committed: [0; MAX_THREADS],
            shared: false,
            successor_overlap_ns: 0,
        })
    }

    /// An ordinary-only ledger represents an independent physical partition.
    /// The shared mode cannot be toggled after construction or at rollover.
    pub(super) fn covers(&self, ordinary: bool) -> bool {
        ordinary || self.shared
    }

    /// Startup may follow staging by more than one supply window. Require
    /// the very same thread's original coverage at the publication point.
    pub(super) fn validate_activation(&self, slot: usize, now: u64) -> Result<(), Error> {
        if !self.shared {
            return Ok(());
        }
        if now < self.key.start_ns || now >= self.key.end_ns || self.committed[slot] == 0 {
            return Err(Error::NotReady);
        }
        if self.committed[slot] > self.key.end_ns - now {
            return Err(Error::Budget);
        }
        self.check_demand()
    }

    fn check_demand(&self) -> Result<(), Error> {
        let account = self.account().ok_or(Error::NotReady)?;
        let supply = account.supply();
        if supply.quality != SupplyQuality::Guaranteed {
            return Err(Error::NotReady);
        }
        if account
            .consumed()
            .checked_add(account.unconsumed())
            .ok_or(Error::Budget)?
            > supply.guaranteed_lower
        {
            return Err(Error::Budget);
        }
        Ok(())
    }

    /// Protect service independently of the parents already in P or A.
    fn reserve_service(&mut self, amount: u64) -> Result<bool, Error> {
        let mut next = self.ledger.clone();
        match next.admit(self.key, amount).map_err(map_window_error) {
            Ok(()) => {}
            Err(Error::Budget) => return Ok(false),
            Err(error) => return Err(error),
        }
        next.activate(self.key, amount).map_err(map_window_error)?;
        self.ledger = next;
        Ok(true)
    }

    pub(super) fn reserve_control(
        &mut self,
        now: u64,
        envelope: u64,
        minimum: u64,
        amount: u64,
    ) -> Result<bool, Error> {
        if !self.shared {
            return Ok(true);
        }
        if now < self.key.start_ns
            || envelope > self.key.end_ns.saturating_sub(now).saturating_sub(minimum)
        {
            return Ok(false);
        }
        self.reserve_service(amount)
    }

    /// Check the supplied interval before a physical roll could change the
    /// CPU's window and drop evidence on a rejected receipt.
    pub(super) fn accepts_control_start(&self, started: u64) -> bool {
        !self.shared || (self.key.start_ns..self.key.end_ns).contains(&started)
    }

    /// An independent control owner has already run. Record the full cost
    /// before signalling an overdraft, including when supply is unknown.
    pub(super) fn record_control(&mut self, actual: u64, through: u64) -> Result<bool, Error> {
        if !self.shared || actual == 0 {
            return Ok(false);
        }
        self.ledger
            .charge_overrun(self.key, actual)
            .map_err(map_window_error)?;
        self.note_overlap(through, actual);
        Ok(self.check_demand().is_err())
    }

    fn note_overlap(&mut self, through: u64, actual: u64) {
        if through >= self.key.end_ns {
            // Disjoint receipts have already passed checked addition to S.
            self.successor_overlap_ns = self.successor_overlap_ns.saturating_add(actual);
        }
    }

    /// Issue both debits or neither. A completion is extra CPU supply. It
    /// cannot be borrowed from any parent's unspent promise, including the
    /// parent of this particular dispatch.
    pub(super) fn activate_pair(
        &mut self,
        slot: usize,
        business: u64,
        completion: u64,
    ) -> Result<bool, Error> {
        if !self.shared || completion == 0 {
            self.activate_dispatch(slot, business)?;
            return Ok(true);
        }
        let mut next = self.clone();
        if !next.reserve_service(completion)? {
            return Ok(false);
        }
        next.activate_dispatch(slot, business)?;
        *self = next;
        Ok(true)
    }

    /// The scheduler validates the exact CompletionReservation or ControlCredit.
    /// For a paired turn only a proven cancellation can use a zero debit.
    pub(super) fn finish_service(
        &mut self,
        reserved: u64,
        actual: u64,
        through: u64,
    ) -> Result<(), Error> {
        if !self.shared {
            return Ok(());
        }
        let mut next = self.ledger.clone();
        let used = actual.min(reserved);
        if used != 0 {
            next.consume(self.key, used).map_err(map_window_error)?;
            next.complete(self.key, used).map_err(map_window_error)?;
        }
        if used < reserved {
            let unused = reserved - used;
            next.release_active_unconsumed(self.key, unused)
                .map_err(map_window_error)?;
            next.cancel(self.key, unused).map_err(map_window_error)?;
        } else if actual > reserved {
            next.charge_overrun(self.key, actual - reserved)
                .map_err(map_window_error)?;
        }
        self.ledger = next;
        self.note_overlap(through, actual);
        Ok(())
    }

    /// The exact window identity this gate consults.
    pub const fn key(&self) -> WindowKey {
        self.key
    }

    /// Read-only view of the caller-supplied window ledger.
    pub fn ledger(&self) -> &WindowLedger<1> {
        &self.ledger
    }

    /// Current account for the attached key, if it is still registered.
    pub fn account(&self) -> Option<WindowAccount> {
        self.ledger.account(self.key)
    }

    /// Admit one new commitment (`F_new`) at scheduler time `now`.
    ///
    /// The window's `[start_ns, end_ns)` must contain `now`; otherwise this
    /// fails closed instead of charging a stale window. `WindowLedger::admit`
    /// then decides on supply quality, the lower bound and the capacity
    /// partition. It mutates the account only after all checks pass.
    pub(super) fn admit(&mut self, now: u64, slot: usize, new: u64) -> Result<(), Error> {
        if now < self.key.start_ns || now >= self.key.end_ns {
            return Err(Error::NotReady);
        }
        // Match the handoff bound for a serial parent. Even a pooled
        // lower bound cannot give one thread concurrent execution.
        if self.shared && new > self.key.end_ns - now {
            return Err(Error::Budget);
        }
        match self.committed.get(slot) {
            Some(0) => {}
            Some(_) => return Err(Error::Conflict),
            None => return Err(Error::Range),
        }
        self.ledger.admit(self.key, new).map_err(map_window_error)?;
        self.committed[slot] = new;
        Ok(())
    }

    /// A rolled scheduler period does not renew this supply or its promises.
    pub(super) fn remaining_promise(&self, slot: usize) -> u64 {
        self.committed[slot]
    }

    /// Intersect both the wall deadline and the thread's own credit.
    /// An execution envelope that cannot fit leaves no time for a grant.
    pub(super) fn dispatch_bounds(
        &self,
        slot: usize,
        now: u64,
        aligned_end: u64,
        headroom_ns: u64,
        maximum_ns: u64,
    ) -> (u64, u64) {
        let end = aligned_end.min(self.key.end_ns);
        if now < self.key.start_ns || now >= end || end - now < headroom_ns {
            return (now, 0);
        }
        (end, maximum_ns.min(self.remaining_promise(slot)))
    }

    /// `P→A`: the dispatch of `slot` starts `amount` of its promise.
    ///
    /// The caller has already passed every scheduler admission check. The
    /// ledger then checks its own promised aggregate; the per-slot
    /// attribution additionally forbids activating more than this thread's
    /// own remaining promise.
    pub(super) fn activate_dispatch(&mut self, slot: usize, amount: u64) -> Result<(), Error> {
        let committed = *self.committed.get(slot).ok_or(Error::Range)?;
        if amount > committed {
            return Err(Error::Conflict);
        }
        self.ledger
            .activate(self.key, amount)
            .map_err(map_window_error)
    }

    /// Settle one tracked dispatch: consume and retire the measured part,
    /// return the unused active remainder to `P`, and record any measured
    /// overrun above the thread's whole admitted promise in `S`.
    ///
    /// Stage the whole transition on a copy, returned only on success.
    /// `reserved` is the exact dispatch reservation after any resize.
    pub(super) fn settle_dispatch(
        &self,
        slot: usize,
        reserved: u64,
        actual: u64,
        through: u64,
    ) -> Result<Self, Error> {
        let mut next = self.clone();
        next.settle_dispatch_inner(slot, reserved, actual)?;
        next.note_overlap(through, actual);
        Ok(next)
    }

    fn settle_dispatch_inner(
        &mut self,
        slot: usize,
        reserved: u64,
        actual: u64,
    ) -> Result<(), Error> {
        let committed = *self.committed.get(slot).ok_or(Error::Range)?;
        if reserved > committed {
            return Err(Error::Conflict);
        }
        // A measured actual above the reservation first uses what this same
        // thread still has promised. Only real service above the whole
        // admitted promise becomes an uncommitted overrun charge.
        let mut covered = reserved;
        if actual > reserved {
            let extra = (actual - reserved).min(committed - reserved);
            if extra != 0 {
                self.ledger
                    .activate(self.key, extra)
                    .map_err(map_window_error)?;
                covered += extra;
            }
        }
        let consumed = actual.min(covered);
        if consumed != 0 {
            self.ledger
                .consume(self.key, consumed)
                .map_err(map_window_error)?;
            self.ledger
                .complete(self.key, consumed)
                .map_err(map_window_error)?;
        }
        let unused = covered - consumed;
        if unused != 0 {
            self.ledger
                .release_active_unconsumed(self.key, unused)
                .map_err(map_window_error)?;
        }
        if actual > covered {
            self.ledger
                .charge_overrun(self.key, actual - covered)
                .map_err(map_window_error)?;
        }
        self.committed[slot] = committed - consumed;
        Ok(())
    }

    /// Move only the active reservation of one in-flight dispatch by the
    /// difference between its old and new `reserved_ns`.
    pub(super) fn resize_dispatch(
        &mut self,
        slot: usize,
        old_reserved: u64,
        new_reserved: u64,
        now: u64,
    ) -> Result<(), Error> {
        let committed = *self.committed.get(slot).ok_or(Error::Range)?;
        if old_reserved > committed || new_reserved > committed {
            return Err(Error::Conflict);
        }
        if new_reserved > old_reserved {
            // As with the scheduler's peer-minimum check, do not assume
            // any of the active grant has already executed.
            if new_reserved > self.key.end_ns.saturating_sub(now) {
                return Err(Error::Budget);
            }
            self.ledger
                .activate(self.key, new_reserved - old_reserved)
                .map_err(map_window_error)
        } else if new_reserved < old_reserved {
            self.ledger
                .release_active_unconsumed(self.key, old_reserved - new_reserved)
                .map_err(map_window_error)
        } else {
            Ok(())
        }
    }

    /// Return a selected but never entered dispatch's active reservation to
    /// `P`. It did not consume service, so `S` and `U` do not change.
    pub(super) fn release_unstarted(&mut self, slot: usize, amount: u64) -> Result<(), Error> {
        let committed = *self.committed.get(slot).ok_or(Error::Range)?;
        if amount > committed {
            return Err(Error::Conflict);
        }
        self.ledger
            .release_active_unconsumed(self.key, amount)
            .map_err(map_window_error)
    }

    /// Cancel the still-unconsumed promise of a removed thread (`P→F`).
    /// The thread's already-consumed `S` is retained in the window account.
    pub(super) fn remove_thread(&mut self, slot: usize) -> Result<(), Error> {
        let remaining = *self.committed.get(slot).ok_or(Error::Range)?;
        if remaining == 0 {
            return Ok(());
        }
        self.ledger
            .cancel(self.key, remaining)
            .map_err(map_window_error)?;
        self.committed[slot] = 0;
        Ok(())
    }

    /// Move the gate to a caller-supplied successor window at a quiescent
    /// boundary.
    ///
    /// No key, `C_W^lo` or quality is invented: the caller must have
    /// registered the exact `next_key` in `next_ledger` with its supply. The
    /// successor must be the directly following window of the same scope and
    /// clock identity (`start_ns == old.end_ns`, equal `clock_ref`,
    /// `clock_generation`, `domain`, `class` and `ancestor`, a different
    /// `window_id`), the old window must have ended and `now` must be inside
    /// the successor. The attached account must have no old obligations left:
    /// no thread attribution, `U == 0` (so no promised, active-unconsumed or
    /// carried debt), no active capacity and no custody. `WindowLedger<1>`
    /// cannot hold two accounts at once, so an outstanding old `U` is
    /// refused with `Busy` rather than lost or carried implicitly; settle or
    /// cancel it first, or use a multi-window ledger's `carry_debt` semantics
    /// outside this one-window adapter.
    ///
    /// `next_ledger`'s account for `next_key` must be fresh (never admitted,
    /// consumed, activated, quarantined or revised with a deficit). Its
    /// supply quality is the caller's: `Unknown` is accepted here and the
    /// normal admission gate keeps refusing new commitments. On success the
    /// complete old ledger, including its `S` and `deficit`, is returned in
    /// the [`SealedWindow`] and is not copied into the successor account.
    pub fn rotate(
        &mut self,
        next_key: WindowKey,
        mut next_ledger: WindowLedger<1>,
        now: u64,
    ) -> Result<SealedWindow, Error> {
        self.prepare_successor(next_key, &mut next_ledger, now)?;
        let old = self.account().ok_or(Error::NotReady)?;
        if self.committed.iter().any(|&amount| amount != 0)
            || old.unconsumed() != 0
            || old.active_unconsumed() != 0
            || old.carried_debt() != 0
            || old.promised() != 0
            || old.active() != 0
            || old.custody() != 0
        {
            return Err(Error::Busy);
        }
        Ok(self.replace_window(next_key, next_ledger))
    }

    fn prepare_successor(
        &self,
        next_key: WindowKey,
        next_ledger: &mut WindowLedger<1>,
        now: u64,
    ) -> Result<(), Error> {
        next_key.validate().map_err(map_window_error)?;
        if !next_key.follows(self.key) {
            return Err(Error::Conflict);
        }
        self.prepare_target(next_key, next_ledger, now)
    }

    fn prepare_target(
        &self,
        next_key: WindowKey,
        next_ledger: &mut WindowLedger<1>,
        now: u64,
    ) -> Result<(), Error> {
        if now < next_key.start_ns || now >= next_key.end_ns {
            return Err(Error::NotReady);
        }
        let next = next_ledger.account(next_key).ok_or(Error::NotReady)?;
        if !next.is_fresh() {
            return Err(Error::Conflict);
        }
        // Scheduler::time requires now >= every settled finish sample.
        // The target window must contain now. Subtract the entire CPU
        // sample when an earlier grant could have consumed time here.
        // Preserve quality, the diagnostic upper bound and the old S.
        if self.successor_overlap_ns != 0 {
            let mut supply = next.supply();
            supply.guaranteed_lower = supply
                .guaranteed_lower
                .saturating_sub(self.successor_overlap_ns);
            next_ledger
                .revise_supply(next_key, supply)
                .map_err(map_window_error)?;
        }
        Ok(())
    }

    fn replace_window(
        &mut self,
        next_key: WindowKey,
        next_ledger: WindowLedger<1>,
    ) -> SealedWindow {
        let old_key = self.key;
        self.key = next_key;
        let old_ledger = core::mem::replace(&mut self.ledger, next_ledger);
        SealedWindow {
            key: old_key,
            ledger: old_ledger,
            successor_overlap_ns: core::mem::take(&mut self.successor_overlap_ns),
        }
    }
}

fn map_window_error(error: WindowError) -> Error {
    match error {
        WindowError::LowerBound
        | WindowError::Capacity
        | WindowError::Overflow
        | WindowError::InvalidState => Error::Budget,
        WindowError::Invalid => Error::Range,
        WindowError::InvalidSupply
        | WindowError::UnknownWindow
        | WindowError::MissingClockGeneration
        | WindowError::UnknownQuality
        | WindowError::WindowExists
        | WindowError::ScopeMismatch
        | WindowError::Exhausted => Error::NotReady,
        // Lifecycle transition refusals are budget failures here. They
        // cannot be produced by `WindowLedger::admit`.
        WindowError::InsufficientPromised
        | WindowError::InsufficientActive
        | WindowError::InsufficientUnconsumed
        | WindowError::InsufficientCustody
        | WindowError::ForeignReceipt
        | WindowError::AlreadySettled
        | WindowError::SettlementExceedsOutstanding => Error::Budget,
    }
}

impl Scheduler {
    /// Construct a scheduler with one caller-supplied F12 window gate.
    ///
    /// This is the explicit opt-in. `Scheduler::new`, `new_with_profile` and
    /// `new_with_capacity` keep `window_admission == None` and all of their
    /// old behavior. The caller supplies the window key, supply and capacity;
    /// this function never invents a `C_W^lo` or a `DeploymentProfile` value.
    pub fn new_with_window_ledger(
        profile: SchedulingProfile,
        key: WindowKey,
        ledger: WindowLedger<1>,
    ) -> Result<Self, Error> {
        let mut scheduler = Self::new_with_capacity(profile, TaskCapacity::REFERENCE);
        scheduler.attach_window_ledger(key, ledger)?;
        Ok(scheduler)
    }

    /// Use one certified supply for all ordinary and periodic parents and
    /// their paid completion turns. A caller must supply the *common* clock,
    /// ancestor, domain, class and lower bound. Never pool disjoint supplies.
    /// Like the dedicated constructor, this creates no clock or guarantee.
    pub fn new_with_shared_window_ledger(
        profile: SchedulingProfile,
        key: WindowKey,
        ledger: WindowLedger<1>,
    ) -> Result<Self, Error> {
        let mut scheduler = Self::new_with_window_ledger(profile, key, ledger)?;
        scheduler
            .window_admission
            .as_mut()
            .ok_or(Error::NotReady)?
            .shared = true;
        Ok(scheduler)
    }

    /// Attach one window gate to a scheduler that has not admitted or spent
    /// anything yet.
    ///
    /// Refusing a non-fresh scheduler prevents prior threads and prior window
    /// charges from disappearing from the attached ledger's `S + U` view. A
    /// second attach is refused rather than replacing the ledger.
    pub fn attach_window_ledger(
        &mut self,
        key: WindowKey,
        ledger: WindowLedger<1>,
    ) -> Result<(), Error> {
        if self.window_admission.is_some() {
            return Err(Error::Conflict);
        }
        if self.occupied != Slots::EMPTY || self.ledger_cpus != 0 || self.sequence != 0 {
            return Err(Error::Busy);
        }
        self.window_admission = Some(WindowAdmission::new(key, ledger)?);
        Ok(())
    }

    /// Rotate the optional F12 window gate to a caller-supplied successor
    /// window at a quiescent boundary.
    ///
    /// This empty rollover path invents no `WindowKey` or
    /// `C_W^lo`: the caller registers the successor key and its supply in
    /// `next_ledger` first. The old window must have ended, `now` must be
    /// inside the successor, and the scheduler must have no live thread,
    /// business dispatch or completion slot (`occupied == 0`,
    /// `dispatch_cpus == 0`, `completion_slots == 0`). The attached window
    /// account must also expose no old obligation (see
    /// [`WindowAdmission::rotate`]). An outstanding old `U` is refused rather
    /// than dropped or carried implicitly. Use [`Self::carry_window_promises`]
    /// to move a complete set of inactive promises.
    ///
    /// On success the complete old ledger (its `S` included) is returned as a
    /// [`SealedWindow`]. Default constructors and the default signed path still
    /// leave the gate `None` and keep their old behavior.
    pub fn rotate_window_ledger(
        &mut self,
        next_key: WindowKey,
        next_ledger: WindowLedger<1>,
        now: u64,
    ) -> Result<SealedWindow, Error> {
        self.time(now)?;
        if self.window_admission.is_none() {
            return Err(Error::NotReady);
        }
        if self.occupied != Slots::EMPTY
            || self.dispatch_cpus != 0
            || self.completion_slots != Slots::EMPTY
        {
            return Err(Error::Busy);
        }
        self.window_admission
            .as_mut()
            .ok_or(Error::NotReady)?
            .rotate(next_key, next_ledger, now)
    }

    /// Explicitly assign all remaining tracked promises to the next
    /// window. The caller identifies each responsibility due there by its
    /// exact live thread key. Amounts come only from the scheduler slots,
    /// which stay bound to those incarnations across this operation.
    /// A shared account may carry the original completion turn if business
    /// has stopped and its exact debit is final, and the service interval
    /// began in the successor. No profile budget, RT allowance, receipt,
    /// dispatch identity or spent credit resets. Unknown work blocks handoff.
    pub fn carry_window_promises(
        &mut self,
        expected: WindowKey,
        next_key: WindowKey,
        mut next_ledger: WindowLedger<1>,
        owners: &[ObjectKey],
        now: u64,
    ) -> Result<SealedWindow, Error> {
        self.time(now)?;
        let window = self.window_admission.as_ref().ok_or(Error::NotReady)?;
        if window.key != expected {
            return Err(Error::Stale);
        }
        if self.dispatch_cpus != 0 || (!window.shared && self.completion_slots != Slots::EMPTY) {
            return Err(Error::Busy);
        }
        window.prepare_successor(next_key, &mut next_ledger, now)?;
        if owners.is_empty() || owners.len() > MAX_THREADS {
            return Err(Error::Range);
        }
        let mut seen = Slots::EMPTY;
        let mut total = 0u64;
        let mut services = 0u64;
        for &key in owners {
            let slot = self.thread(key)?;
            let promise = window.remaining_promise(slot);
            if seen.contains(slot) || (promise == 0 && !self.completion_slots.contains(slot)) {
                return Err(Error::Conflict);
            }
            let service = if self.completion_slots.contains(slot) {
                // begin_completion requires a confirmed stop on the original
                // CPU. Only settlement can retire business while retaining a
                // started turn. Recheck the original reservation and owner.
                let cpu = usize::from(self.threads[slot].ok_or(Error::Stale)?.spec.cpu);
                let c = self.cpus.get(cpu).ok_or(Error::Stale)?;
                let reservation = c.completion.ok_or(Error::Stale)?.reservation;
                let (physical, debt) = self.completion_debt(reservation)?;
                if physical != cpu || usize::from(debt.slot) != slot || debt.thread != key {
                    return Err(Error::Stale);
                }
                if c.credit.is_some()
                    || !debt
                        .started_ns
                        .is_some_and(|start| next_key.start_ns <= start && start <= now)
                {
                    return Err(Error::Busy);
                }
                reservation.reserved_ns
            } else {
                0
            };
            // A serial thread cannot consume more than the wall time left,
            // even when a pooled lower bound would allow that amount.
            if promise.checked_add(service).ok_or(Error::Budget)? > next_key.end_ns - now {
                return Err(Error::Budget);
            }
            total = total.checked_add(promise).ok_or(Error::Budget)?;
            services = services.checked_add(service).ok_or(Error::Budget)?;
            seen.insert(slot);
        }
        if self
            .completion_slots
            .indices()
            .any(|slot| !seen.contains(slot))
            || window
                .committed
                .iter()
                .enumerate()
                .any(|(slot, &amount)| amount != 0 && !seen.contains(slot))
        {
            return Err(Error::Conflict);
        }
        let old = window.account().ok_or(Error::NotReady)?;
        if old.unconsumed() != total.checked_add(services).ok_or(Error::Budget)?
            || old.active() != services
            || old.custody() != 0
        {
            return Err(Error::Busy);
        }
        let window = self.window_admission.as_mut().ok_or(Error::NotReady)?;
        window
            .ledger
            .transfer_outstanding(expected, &mut next_ledger, next_key, total, services)
            .map_err(map_window_error)?;
        Ok(window.replace_window(next_key, next_ledger))
    }

    /// Publish the complete staged roster or renew it at an aligned boundary.
    /// The owner supplies a fresh guaranteed window for the same shared scope.
    /// Staging can span many scheduler periods, but no grant may precede first
    /// publication. Subtract late physical overlap before testing the whole
    /// roster, including space for a separate completion turn on each root.
    ///
    /// Transfer outstanding P once. Only the difference up to each parent's
    /// budget is a new promise. An active or unsettled service blocks renewal.
    /// No changes to physical charges, release clocks or per-job RT budgets.
    pub fn publish_shared_window(
        &mut self,
        expected: Option<WindowKey>,
        key: WindowKey,
        ledger: WindowLedger<1>,
        now: u64,
        completion_per_root: u64,
    ) -> Result<Option<SealedWindow>, Error> {
        self.publish_roster(expected, key, ledger, now, completion_per_root, false)
    }

    /// Recover a shared roster after one or more missed renewal periods.
    /// The signed owner attests the current window independently. Expiry
    /// fenced new activations throughout the gap. No intermediate grant is
    /// constructed, and the original RT jobs, deadlines, spent service and
    /// pending overlap still apply. Work is bounded by the same roster scan
    /// as adjacent renewal, regardless of the number of missed periods.
    pub fn resume_shared_window(
        &mut self,
        expected: WindowKey,
        key: WindowKey,
        ledger: WindowLedger<1>,
        now: u64,
        completion_per_root: u64,
    ) -> Result<SealedWindow, Error> {
        self.publish_roster(Some(expected), key, ledger, now, completion_per_root, true)?
            .ok_or(Error::Stale)
    }

    fn publish_roster(
        &mut self,
        expected: Option<WindowKey>,
        key: WindowKey,
        mut ledger: WindowLedger<1>,
        now: u64,
        completion_per_root: u64,
        resume_after_gap: bool,
    ) -> Result<Option<SealedWindow>, Error> {
        self.time(now)?;
        let period = self.profile.window_ns();
        if !key.start_ns.is_multiple_of(period)
            || key.start_ns.checked_add(period) != Some(key.end_ns)
            || !(key.start_ns..key.end_ns).contains(&now)
            || !ledger.account(key).is_some_and(|a| a.is_fresh())
        {
            return Err(Error::NotReady);
        }
        if self.occupied == Slots::EMPTY
            || self.dispatch_cpus != 0
            || self.completion_slots != Slots::EMPTY
            || self
                .cpus
                .iter()
                .any(|c| c.credit.is_some() || c.completion.is_some())
            || self.domain.is_some()
            || self.recovery.is_some()
        {
            return Err(Error::Busy);
        }
        if self.window_admission.as_ref().map(WindowAdmission::key) != expected {
            return Err(Error::Stale);
        }
        let mut carried = 0u64;
        // All fallible work is private to these candidates until commit.
        let retired = match self.window_admission.as_ref() {
            None => {
                if self.sequence != 0
                    || self.cpus.iter().any(|c| c.spent != 0 || c.carry_spent != 0)
                {
                    return Err(Error::Busy);
                }
                None
            }
            Some(old) => {
                if !old.shared || old.ledger.ledger_id() == ledger.ledger_id() {
                    return Err(Error::Conflict);
                }
                if resume_after_gap {
                    if !key.resumes_after_gap(old.key) {
                        return Err(Error::Conflict);
                    }
                    if self.quarantine_mask() != 0 {
                        return Err(Error::Busy);
                    }
                    old.prepare_target(key, &mut ledger, now)?;
                } else {
                    old.prepare_successor(key, &mut ledger, now)?;
                }
                let account = old.account().ok_or(Error::NotReady)?;
                if account.active() != 0 || account.custody() != 0 {
                    return Err(Error::Busy);
                }
                for (i, &amount) in old.committed.iter().enumerate() {
                    if amount > self.threads[i].map_or(0, |t| t.spec.budget_ns) {
                        return Err(Error::Conflict);
                    }
                    carried = carried.checked_add(amount).ok_or(Error::Budget)?;
                }
                if carried != account.unconsumed() {
                    return Err(Error::Conflict);
                }
                let mut sealed = SealedWindow {
                    key: old.key,
                    ledger: old.ledger.clone(),
                    successor_overlap_ns: old.successor_overlap_ns,
                };
                if carried != 0 {
                    if resume_after_gap {
                        sealed
                            .ledger
                            .resume_promised(old.key, &mut ledger, key, carried)
                    } else {
                        sealed
                            .ledger
                            .transfer_promised(old.key, &mut ledger, key, carried)
                    }
                    .map_err(map_window_error)?;
                }
                Some(sealed)
            }
        };
        let mut next = WindowAdmission::new(key, ledger)?;
        next.shared = true;
        let mut total = 0u64;
        let mut services = 0u64;
        for i in self.occupied.indices() {
            let budget = self.threads[i].ok_or(Error::Stale)?.spec.budget_ns;
            if budget
                .checked_add(completion_per_root)
                .ok_or(Error::Budget)?
                > key.end_ns - now
            {
                return Err(Error::Budget);
            }
            total = total.checked_add(budget).ok_or(Error::Budget)?;
            services = services
                .checked_add(completion_per_root)
                .ok_or(Error::Budget)?;
            next.committed[i] = budget;
        }
        let new = total.checked_sub(carried).ok_or(Error::Conflict)?;
        if new != 0 {
            next.ledger.admit(key, new).map_err(map_window_error)?;
        }
        // Check headroom without minting prepaid turns. Each actual turn
        // still needs its own reserve under the same owner gate.
        if services != 0 {
            next.ledger
                .clone()
                .admit(key, services)
                .map_err(map_window_error)?;
        }
        next.check_demand()?;
        self.window_admission = Some(next);
        Ok(retired)
    }

    /// Read-only view of the attached window gate, if any.
    pub fn window_admission(&self) -> Option<&WindowAdmission> {
        self.window_admission.as_ref()
    }

    /// Read-only view of the attached F12 window ledger, if any.
    pub fn window_ledger(&self) -> Option<&WindowLedger<1>> {
        self.window_admission.as_ref().map(WindowAdmission::ledger)
    }
}
