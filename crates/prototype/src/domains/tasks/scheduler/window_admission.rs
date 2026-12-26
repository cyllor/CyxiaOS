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
//! their separately prepaid completion intervals on the same supply. Periodic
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
//! [`SealedWindow`]; it is never folded into the successor's supply. An
//! outstanding `U` is refused by rotation. [`Scheduler::carry_window_promises`]
//! can transfer inactive P explicitly, with all owners and both windows
//! checked. This cannot migrate active debt, completion slots or custody.
//!
//! **Still not attached to the signed business scheduler.** The signed
//! scheduler is boot-long and rolls its per-window budgets and per-thread
//! `spent`; there is no real F09/F01/F10 supply-and-window source and no
//! automatic thread-promise renewal. Do not wire this gate into the signed
//! `SCHEDULER` until those exist.

use super::{Error, MAX_THREADS, ObjectKey, Scheduler, SchedulingProfile};
use cyxia_contracts::task_capacity::TaskCapacity;
use cyxia_kernel_core::v0302::budget::window_ledger::{
    WindowAccount, WindowError, WindowKey, WindowLedger,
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
}

/// The retired window returned by [`WindowAdmission::rotate`].
///
/// The complete old ledger is moved out to the caller, not dropped: its old
/// `S`, `deficit` and every other account field remain inspectable and are
/// never treated as free capacity of the successor window.
pub struct SealedWindow {
    key: WindowKey,
    ledger: WindowLedger<1>,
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
        })
    }

    /// An ordinary-only ledger represents an independent physical partition.
    /// The shared mode cannot be toggled after construction or at rollover.
    pub(super) fn covers(&self, ordinary: bool) -> bool {
        ordinary || self.shared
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
        match next
            .ledger
            .admit(next.key, completion)
            .map_err(map_window_error)
        {
            Ok(()) => {}
            Err(Error::Budget) => return Ok(false),
            Err(error) => return Err(error),
        }
        next.activate_dispatch(slot, business)?;
        next.ledger
            .activate(next.key, completion)
            .map_err(map_window_error)?;
        *self = next;
        Ok(true)
    }

    /// The scheduler first validates the exact single-use CompletionReservation.
    /// A zero here is only issued by release_unused_completion after a proven
    /// stop and before service entry. Missing measurements retain the debt.
    pub(super) fn finish_completion(&mut self, reserved: u64, actual: u64) -> Result<(), Error> {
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
    /// The whole transition runs on a copy first, so a refused model step
    /// cannot leave a half-moved account behind. `reserved` is the exact
    /// dispatch reservation (`Dispatch::reserved_ns`, after any resize).
    pub(super) fn settle_dispatch(
        &mut self,
        slot: usize,
        reserved: u64,
        actual: u64,
    ) -> Result<(), Error> {
        let mut next = self.clone();
        next.settle_dispatch_inner(slot, reserved, actual)?;
        *self = next;
        Ok(())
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
        next_ledger: WindowLedger<1>,
        now: u64,
    ) -> Result<SealedWindow, Error> {
        self.check_successor(next_key, &next_ledger, now)?;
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

    fn check_successor(
        &self,
        next_key: WindowKey,
        next_ledger: &WindowLedger<1>,
        now: u64,
    ) -> Result<(), Error> {
        next_key.validate().map_err(map_window_error)?;
        if !next_key.follows(self.key) {
            return Err(Error::Conflict);
        }
        if now < next_key.start_ns || now >= next_key.end_ns {
            return Err(Error::NotReady);
        }
        if !next_ledger
            .account(next_key)
            .ok_or(Error::NotReady)?
            .is_fresh()
        {
            return Err(Error::Conflict);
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
        if self.occupied != 0 || self.ledger_cpus != 0 || self.sequence != 0 {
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
    /// [`SealedWindow`]. Default constructors and every signed path still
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
        if self.occupied != 0 || self.dispatch_cpus != 0 || self.completion_slots != 0 {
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
    /// Outstanding dispatches, completions, custody or unattributed credit
    /// block handoff. No profile budget, RT allowance or spent credit resets.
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
        if self.dispatch_cpus != 0 || self.completion_slots != 0 {
            return Err(Error::Busy);
        }
        window.check_successor(next_key, &next_ledger, now)?;
        if owners.is_empty() || owners.len() > MAX_THREADS {
            return Err(Error::Range);
        }
        let mut seen = 0u64;
        let mut total = 0u64;
        for &key in owners {
            let slot = self.thread(key)?;
            let bit = 1u64 << slot;
            let promise = window.remaining_promise(slot);
            if seen & bit != 0 || promise == 0 {
                return Err(Error::Conflict);
            }
            // A serial thread cannot consume more than the wall time left,
            // even when a pooled lower bound would allow that amount.
            if promise > next_key.end_ns - now {
                return Err(Error::Budget);
            }
            total = total.checked_add(promise).ok_or(Error::Budget)?;
            seen |= bit;
        }
        if window
            .committed
            .iter()
            .enumerate()
            .any(|(slot, &amount)| amount != 0 && seen & (1u64 << slot) == 0)
        {
            return Err(Error::Conflict);
        }
        let old = window.account().ok_or(Error::NotReady)?;
        if old.unconsumed() != total || old.active() != 0 || old.custody() != 0 {
            return Err(Error::Busy);
        }
        let window = self.window_admission.as_mut().ok_or(Error::NotReady)?;
        window
            .ledger
            .transfer_promised(expected, &mut next_ledger, next_key, total)
            .map_err(map_window_error)?;
        Ok(window.replace_window(next_key, next_ledger))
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
