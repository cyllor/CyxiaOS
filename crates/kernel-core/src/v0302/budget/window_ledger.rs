//! Candidate-only R7.10 close-state and service-window accounting model.
//!
//! This is a pure, source-level model for the `R_close = F + P + A + Q`
//! partition and the `S + U + F_new <= C_W^lo` window gate of
//! `docs/design/v0.4/r7.10/modules/F12_Resource_Ledger.md` (R7.9/R7.10).
//! It is **not** the complete F12 resource ledger. No default scheduler,
//! admission, accounting or syscall path calls it. The default-off signed
//! business window owner uses the prototype feature adapter
//! (`Scheduler::new_with_window_ledger` / `attach_window_ledger` /
//! `rotate_window_ledger` in `crates/prototype`) invokes [`WindowLedger::admit`]
//! for ordinary thread admission and mirrors the same ordinary thread's
//! dispatch, consumption, retirement, cancellation and removal lifecycle.
//! Empty rotation and explicit transfer require a registered successor.
//! The shared adapter can also carry original prepaid completion turns
//! after exact business stop and settlement. Custody stays with its owner.
//! Signed publication can renew inactive shared promises with an independently
//! attested supply through Scheduler::publish_shared_window. No formal gate is
//! promoted: the design remains Proposed and its runtime evidence NOT_RUN. No
//! real supply or real service measurement is fabricated here; all concrete
//! numbers used by the tests are arithmetic vectors only.
//!
//! Modelled, with checked `u64` arithmetic throughout:
//!
//! * A complete [`WindowKey`] `W = (window_id, clock_ref, clock_generation,
//!   start, end, domain, class, ancestor)`. A missing clock generation is
//!   represented by `None` and is rejected; it is never read as zero.
//! * One [`WindowAccount`] per key records the supply bounds
//!   `guaranteed_lower` (`C_W^lo`) and `diagnostic_upper` (`C_W^hi`) with
//!   their [`SupplyQuality`]. `C_W^hi` is diagnostic and is never used for
//!   admission. Unknown quality admits nothing and stays fail-closed.
//! * `S` (`consumed`) is actual consumed service; `U` (`unconsumed`) is the
//!   committed-not-consumed total, stored once. `active_unconsumed` (the
//!   unused remainder of `A`) and `carried_debt` are **subsets** of `U` and
//!   are never added a second time.
//! * [`WindowLedger::admit`] succeeds only if both
//!   `S + U + F_new <= C_W^lo` and `P + A + Q + F_new <= R_close` hold.
//! * Capacity transitions: `admit` (F→P), `activate` (P→A), `consume`
//!   (unconsumed U→S; capacity stays A), `release_active_unconsumed`
//!   (unused A→P), `complete` (A→F only for the consumed, not-yet-retired
//!   part), `quarantine` (A→Q), `settle` (Q→F, through a single-use
//!   receipt) and `cancel` (P→F). `charge_overrun` records measured service
//!   above every committed amount directly in S without inventing U, P, A,
//!   Q or supply; the resulting shortfall blocks later admission.
//! * `carry_debt` moves the active-unconsumed remainder of one window to the
//!   same responsibility slot of a later window exactly once. The old `S`
//!   and any recorded `deficit` are retained. Admissions in the new window
//!   count the carried debt through its `U` before they can succeed.
//! * `revise_supply` records an explicit deficit when `S + U` exceeds the new
//!   lower bound without erasing `S`, `U`, `P`, `A` or `Q`.
//!
//! Not modelled (still open slices): real time/F09 clock evidence and supply
//! owner proof; error, contention and fault envelopes for `C_W^lo`; quality
//! derivation; per-ancestor and per-resource-vector aggregation (a ledger
//! covers one `(domain, class, ancestor)` scope and callers must use a
//! separate ledger for each scope); an obligation/responsibility registry
//! that proves the "same responsibility key counted once" rule globally;
//! quarantine of the unconsumed active remainder; a scheduler-driven automatic
//! rollover (the separate [`WindowLedger::carry_debt`] operation still
//! requires both windows in one multi-window ledger); durable state and
//! concurrency.
//! This model cannot prove that a caller checks every actual domain and
//! ancestor atomically at the real admission gate.

use core::num::NonZeroU64;

/// Version of this pure candidate model.
pub const WINDOW_LEDGER_MODEL_VERSION: u16 = 1;

/// Identity of one actual service window `W`.
///
/// The order fields are only for deterministic lookup; both windows are
/// distinct if any field differs. `ancestor` identifies the scope (0 is the
/// root marker); this model only checks the exact key's own account.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct WindowKey {
    pub window_id: u64,
    pub clock_ref: u64,
    pub clock_generation: Option<NonZeroU64>,
    pub start_ns: u64,
    pub end_ns: u64,
    pub domain: u64,
    pub class: u64,
    pub ancestor: u64,
}

impl WindowKey {
    /// Check adjacency and scope for two validated windows.
    pub fn follows(self, previous: Self) -> bool {
        self.window_id != previous.window_id
            && self.start_ns == previous.end_ns
            && self.same_scope(previous)
    }

    fn same_scope(self, previous: Self) -> bool {
        self.clock_ref == previous.clock_ref
            && self.clock_generation == previous.clock_generation
            && self.domain == previous.domain
            && self.class == previous.class
            && self.ancestor == previous.ancestor
    }

    /// A gap between two validated, fixed-period accounts. Both the time
    /// span and sequence must describe the same number of complete periods.
    /// This checks identity only; it never certifies service in the gap.
    pub fn resumes_after_gap(self, previous: Self) -> bool {
        let Some(width) = previous.end_ns.checked_sub(previous.start_ns) else {
            return false;
        };
        width != 0
            && self.same_scope(previous)
            && self.start_ns > previous.end_ns
            && previous.start_ns.is_multiple_of(width)
            && self.end_ns.checked_sub(self.start_ns) == Some(width)
            && self
                .window_id
                .checked_sub(previous.window_id)
                .and_then(|periods| periods.checked_mul(width))
                == Some(self.start_ns - previous.start_ns)
    }

    /// Reject an incomplete or malformed window identity.
    ///
    /// A missing clock generation is distinct from `Some(0)` (not
    /// representable) and from any valid generation: it fails closed rather
    /// than being read as zero.
    pub fn validate(self) -> Result<(), WindowError> {
        if self.window_id == 0 || self.clock_ref == 0 || self.start_ns >= self.end_ns {
            return Err(WindowError::Invalid);
        }
        if self.clock_generation.is_none() {
            return Err(WindowError::MissingClockGeneration);
        }
        Ok(())
    }
}

/// Whether the supply figure is a proved guaranteed lower bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupplyQuality {
    /// No proved lower bound is available. Existing obligations may settle,
    /// but new commitments must be refused.
    Unknown,
    /// The owner has supplied evidence for `guaranteed_lower`.
    Guaranteed,
}

/// `C_W^lo` / `C_W^hi` and their quality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowSupply {
    /// `service_supply_guaranteed_lower`: the only value usable for admission.
    pub guaranteed_lower: u64,
    /// `service_supply_upper`: diagnostic only, never used for admission.
    pub diagnostic_upper: u64,
    pub quality: SupplyQuality,
}

impl WindowSupply {
    pub const fn guaranteed(guaranteed_lower: u64, diagnostic_upper: u64) -> Self {
        Self {
            guaranteed_lower,
            diagnostic_upper,
            quality: SupplyQuality::Guaranteed,
        }
    }

    pub const fn unknown(guaranteed_lower: u64, diagnostic_upper: u64) -> Self {
        Self {
            guaranteed_lower,
            diagnostic_upper,
            quality: SupplyQuality::Unknown,
        }
    }

    pub fn validate(self) -> Result<(), WindowError> {
        if self.guaranteed_lower > self.diagnostic_upper {
            return Err(WindowError::InvalidSupply);
        }
        Ok(())
    }
}

/// Why a window-model operation was refused.
///
/// This enum is local to the pure model and is not a syscall error code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowError {
    /// Malformed key, zero amount, or another invalid request.
    Invalid,
    /// `guaranteed_lower > diagnostic_upper`.
    InvalidSupply,
    /// No account with this [`WindowKey`] has been registered.
    UnknownWindow,
    /// A window with this key is already registered.
    WindowExists,
    /// A different `(domain, class, ancestor)` scope was registered earlier.
    ScopeMismatch,
    /// `clock_generation` was absent from the key.
    MissingClockGeneration,
    /// Supply quality is [`SupplyQuality::Unknown`].
    UnknownQuality,
    /// No free window slot remains.
    Exhausted,
    /// Checked arithmetic would have overflowed.
    Overflow,
    /// `S + U + F_new > C_W^lo`.
    LowerBound,
    /// `P + A + Q + F_new > R_close`.
    Capacity,
    /// An internal accounting identity did not hold.
    InvalidState,
    /// The request exceeds the promised (`P`) amount.
    InsufficientPromised,
    /// The request exceeds the active (`A`) amount eligible for this move.
    InsufficientActive,
    /// The request exceeds the unconsumed (`U`) amount eligible for this move.
    InsufficientUnconsumed,
    /// The request exceeds the custody (`Q`) amount.
    InsufficientCustody,
    /// The quarantine receipt belongs to a different ledger identity.
    ForeignReceipt,
    /// The receipt has no outstanding custody left.
    AlreadySettled,
    /// The requested settlement is larger than the receipt's outstanding part.
    SettlementExceedsOutstanding,
}

/// A read-only snapshot of the `R_close` capacity partition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapacityView {
    /// `R_close`, the protected capacity subset for this ledger scope.
    pub total: u64,
    /// `F`, derived as `total - (P + A + Q)`.
    pub free: u64,
    /// `P`, promised but not yet started.
    pub promised: u64,
    /// `A`, active/used and not yet truly retired.
    pub active: u64,
    /// `Q`, held pending independent proof.
    pub custody: u64,
}

/// Per-window service and close-state account.
///
/// All fields are private so that transitions can only happen through
/// [`WindowLedger`] methods, which check every bound and the accounting
/// identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowAccount {
    key: WindowKey,
    supply: WindowSupply,
    consumed: u64,
    unconsumed: u64,
    active_unconsumed: u64,
    carried_debt: u64,
    deficit: u64,
    promised: u64,
    active: u64,
    custody: u64,
    admitted_new: u64,
}

impl WindowAccount {
    /// An empty successor cannot contain prior consumption or obligations.
    pub fn is_fresh(self) -> bool {
        self.consumed == 0
            && self.unconsumed == 0
            && self.active_unconsumed == 0
            && self.carried_debt == 0
            && self.promised == 0
            && self.active == 0
            && self.custody == 0
            && self.admitted_new == 0
            && self.deficit == 0
    }

    pub const fn key(self) -> WindowKey {
        self.key
    }

    pub const fn supply(self) -> WindowSupply {
        self.supply
    }

    /// `S`: actual consumed service.
    pub const fn consumed(self) -> u64 {
        self.consumed
    }

    /// `U`: committed-not-consumed service, counted once. This already
    /// contains the `active_unconsumed` and `carried_debt` subsets.
    pub const fn unconsumed(self) -> u64 {
        self.unconsumed
    }

    /// The unused remainder of `A`. It is a subset of `U`, never extra.
    pub const fn active_unconsumed(self) -> u64 {
        self.active_unconsumed
    }

    /// The part of `U` carried from an earlier window. Also already in `U`.
    pub const fn carried_debt(self) -> u64 {
        self.carried_debt
    }

    /// Explicitly recorded shortfall (`max(0, S + U - C_W^lo)` seen at a
    /// supply revision, carry or measured overrun). It is a record, not an
    /// admission input.
    pub const fn deficit(self) -> u64 {
        self.deficit
    }

    /// `P`: promised capacity in this window.
    pub const fn promised(self) -> u64 {
        self.promised
    }

    /// `A`: active capacity in this window (consumed-unretired plus the
    /// active unconsumed remainder).
    pub const fn active(self) -> u64 {
        self.active
    }

    /// `Q`: custody capacity in this window.
    pub const fn custody(self) -> u64 {
        self.custody
    }

    /// Sum of `F_new` values accepted in this window (diagnostic only).
    pub const fn admitted_new(self) -> u64 {
        self.admitted_new
    }

    fn check(self) -> Result<(), WindowError> {
        let subsets = self
            .active_unconsumed
            .checked_add(self.carried_debt)
            .ok_or(WindowError::Overflow)?;
        if subsets > self.unconsumed {
            return Err(WindowError::InvalidState);
        }
        if self
            .unconsumed
            .checked_sub(subsets)
            .ok_or(WindowError::InvalidState)?
            != self.promised
        {
            return Err(WindowError::InvalidState);
        }
        if self.active_unconsumed > self.active {
            return Err(WindowError::InvalidState);
        }
        Ok(())
    }

    /// Record a real deficit if the current demand exceeds the guaranteed
    /// lower bound. Never changes `S`, `U`, `P`, `A` or `Q`.
    fn note_shortfall(&mut self) -> Result<(), WindowError> {
        let demand = self
            .consumed
            .checked_add(self.unconsumed)
            .ok_or(WindowError::Overflow)?;
        if demand > self.supply.guaranteed_lower {
            let shortfall = demand - self.supply.guaranteed_lower;
            if shortfall > self.deficit {
                self.deficit = shortfall;
            }
        }
        Ok(())
    }
}

/// A settlement receipt for custody that entered `Q` through one
/// [`WindowLedger::quarantine`] call.
///
/// It is deliberately not `Clone`/`Copy`: safe callers move the only value.
/// Settling decrements `outstanding`; a receipt with nothing left returns
/// [`WindowError::AlreadySettled`] and releases nothing. The ledger identity
/// is a caller-supplied model-instance tag, not a security capability.
#[derive(Debug, Eq, PartialEq)]
pub struct QuarantineReceipt {
    ledger_id: u64,
    serial: u64,
    key: WindowKey,
    outstanding: u64,
}

impl QuarantineReceipt {
    pub const fn key(&self) -> WindowKey {
        self.key
    }

    pub const fn outstanding(&self) -> u64 {
        self.outstanding
    }
}

/// One protected capacity subset and its service-window accounts.
///
/// `WINDOWS` is the fixed number of [`WindowAccount`] slots; no allocation
/// is used. The ledger covers exactly one `(domain, class, ancestor)` scope.
#[derive(Clone)]
pub struct WindowLedger<const WINDOWS: usize> {
    ledger_id: u64,
    capacity_total: u64,
    windows: [Option<WindowAccount>; WINDOWS],
    next_receipt: u64,
}

impl WindowLedger<1> {
    /// Transfer all inactive promises to a fresh adjacent account. The
    /// scheduler proves the exact thread identities and deadline before
    /// calling. P remains P and counts once in U. It is neither F_new nor
    /// the separate carried_debt class used by active service.
    pub fn transfer_promised(
        &mut self,
        from: WindowKey,
        next: &mut Self,
        to: WindowKey,
        amount: u64,
    ) -> Result<(), WindowError> {
        self.transfer_outstanding(from, next, to, amount, 0)
    }

    /// Move exactly P and the specified wholly unconsumed A to one adjacent
    /// window. The caller owns all the original receipts and must establish
    /// stop, settlement and service interval identity before calling. Here
    /// we check the complete old partition, clock generation, scope, fresh
    /// supply and capacity. Already consumed service, deficits and prior
    /// admission history never move. No new admission or refund is issued.
    pub fn transfer_outstanding(
        &mut self,
        from: WindowKey,
        next: &mut Self,
        to: WindowKey,
        promised: u64,
        active: u64,
    ) -> Result<(), WindowError> {
        from.validate()?;
        to.validate()?;
        if !to.follows(from) {
            return Err(WindowError::ScopeMismatch);
        }
        self.move_partition(from, next, to, promised, active)
    }

    /// Resume only the complete inactive P of a quiescent fixed-period
    /// scheduler. The caller has fenced new service since expiry and owns a
    /// fresh attestation for `to`. Neither time nor skipped periods mint U.
    /// Active service and custody cannot cross a gap by this operation.
    pub fn resume_promised(
        &mut self,
        from: WindowKey,
        next: &mut Self,
        to: WindowKey,
        promised: u64,
    ) -> Result<(), WindowError> {
        from.validate()?;
        to.validate()?;
        if !to.resumes_after_gap(from) {
            return Err(WindowError::ScopeMismatch);
        }
        self.move_partition(from, next, to, promised, 0)
    }

    fn move_partition(
        &mut self,
        from: WindowKey,
        next: &mut Self,
        to: WindowKey,
        promised: u64,
        active: u64,
    ) -> Result<(), WindowError> {
        let amount = promised.checked_add(active).ok_or(WindowError::Overflow)?;
        let mut old = self.account(from).ok_or(WindowError::UnknownWindow)?;
        old.check()?;
        if old.promised != promised
            || old.unconsumed != amount
            || old.active != active
            || old.active_unconsumed != active
            || old.custody != 0
            || !next
                .account(to)
                .ok_or(WindowError::UnknownWindow)?
                .is_fresh()
        {
            return Err(WindowError::InvalidState);
        }
        old.note_shortfall()?;
        let (_, mut moved) = next.with_promise(to, amount)?;
        moved.promised = promised;
        moved.active = active;
        moved.active_unconsumed = active;
        moved.check()?;
        old.active = 0;
        old.active_unconsumed = 0;
        old.promised = 0;
        old.unconsumed = 0;
        old.check()?;
        // Exclusive access to both ledgers. All fallible checks are done.
        self.windows[0] = Some(old);
        next.windows[0] = Some(moved);
        Ok(())
    }
}

impl<const WINDOWS: usize> WindowLedger<WINDOWS> {
    /// Create an empty ledger with capacity `R_close = capacity_total`.
    ///
    /// `ledger_id` is a caller-chosen identity tag for receipts; it must be
    /// distinct across concurrently live ledger instances.
    pub const fn new(capacity_total: u64, ledger_id: u64) -> Self {
        Self {
            ledger_id,
            capacity_total,
            windows: [None; WINDOWS],
            next_receipt: 1,
        }
    }

    pub const fn ledger_id(&self) -> u64 {
        self.ledger_id
    }

    pub const fn capacity_total(&self) -> u64 {
        self.capacity_total
    }

    /// Copy out the account for `key` (if registered).
    pub fn account(&self, key: WindowKey) -> Option<WindowAccount> {
        self.windows
            .iter()
            .flatten()
            .find(|account| account.key == key)
            .copied()
    }

    /// Current `F/P/A/Q` snapshot, summing the accounts with checked
    /// arithmetic. `F` is never stored, so it cannot drift from `R_close`.
    pub fn capacity(&self) -> Result<CapacityView, WindowError> {
        let mut promised = 0u64;
        let mut active = 0u64;
        let mut custody = 0u64;
        for account in self.windows.iter().flatten() {
            promised = promised
                .checked_add(account.promised)
                .ok_or(WindowError::Overflow)?;
            active = active
                .checked_add(account.active)
                .ok_or(WindowError::Overflow)?;
            custody = custody
                .checked_add(account.custody)
                .ok_or(WindowError::Overflow)?;
        }
        let used = promised
            .checked_add(active)
            .and_then(|value| value.checked_add(custody))
            .ok_or(WindowError::Overflow)?;
        let free = self
            .capacity_total
            .checked_sub(used)
            .ok_or(WindowError::InvalidState)?;
        Ok(CapacityView {
            total: self.capacity_total,
            free,
            promised,
            active,
            custody,
        })
    }

    fn window_index(&self, key: WindowKey) -> Result<usize, WindowError> {
        self.windows
            .iter()
            .position(|slot| slot.is_some_and(|account| account.key == key))
            .ok_or(WindowError::UnknownWindow)
    }

    /// Register a window and its supply. Registering an unknown-quality
    /// supply is allowed (existing work may settle); it admits nothing.
    pub fn register_window(
        &mut self,
        key: WindowKey,
        supply: WindowSupply,
    ) -> Result<(), WindowError> {
        key.validate()?;
        supply.validate()?;
        if self.window_index(key).is_ok() {
            return Err(WindowError::WindowExists);
        }
        if let Some(existing) = self.windows.iter().flatten().next() {
            if existing.key.domain != key.domain
                || existing.key.class != key.class
                || existing.key.ancestor != key.ancestor
            {
                return Err(WindowError::ScopeMismatch);
            }
        }
        let slot = self
            .windows
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(WindowError::Exhausted)?;
        *slot = Some(WindowAccount {
            key,
            supply,
            consumed: 0,
            unconsumed: 0,
            active_unconsumed: 0,
            carried_debt: 0,
            deficit: 0,
            promised: 0,
            active: 0,
            custody: 0,
            admitted_new: 0,
        });
        Ok(())
    }

    /// Change the declared supply and record any resulting explicit deficit.
    /// `S`, `U`, `P`, `A` and `Q` are deliberately untouched.
    pub fn revise_supply(
        &mut self,
        key: WindowKey,
        supply: WindowSupply,
    ) -> Result<(), WindowError> {
        key.validate()?;
        supply.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.supply = supply;
        account.note_shortfall()?;
        Ok(())
    }

    /// Admit `new` (`F_new`) into the window.
    ///
    /// This is the only admission gate and it fails closed unless the
    /// quality is Guaranteed, the window lower-bound sum fits, and the
    /// capacity partition has room. `diagnostic_upper` is never consulted.
    pub fn admit(&mut self, key: WindowKey, new: u64) -> Result<(), WindowError> {
        let (index, mut account) = self.with_promise(key, new)?;
        account.admitted_new = account
            .admitted_new
            .checked_add(new)
            .ok_or(WindowError::Overflow)?;
        self.windows[index] = Some(account);
        Ok(())
    }

    // New and transferred promises face the same lower-bound and capacity
    // checks. Only a new admission increments the F_new diagnostic.
    fn with_promise(
        &self,
        key: WindowKey,
        new: u64,
    ) -> Result<(usize, WindowAccount), WindowError> {
        if new == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        account.supply.validate()?;
        if account.supply.quality != SupplyQuality::Guaranteed {
            return Err(WindowError::UnknownQuality);
        }
        let demand = account
            .consumed
            .checked_add(account.unconsumed)
            .and_then(|value| value.checked_add(new))
            .ok_or(WindowError::Overflow)?;
        if demand > account.supply.guaranteed_lower {
            return Err(WindowError::LowerBound);
        }
        let view = self.capacity()?;
        let occupied = view
            .promised
            .checked_add(view.active)
            .and_then(|value| value.checked_add(view.custody))
            .and_then(|value| value.checked_add(new))
            .ok_or(WindowError::Overflow)?;
        if occupied > self.capacity_total {
            return Err(WindowError::Capacity);
        }
        let promised = account
            .promised
            .checked_add(new)
            .ok_or(WindowError::Overflow)?;
        let unconsumed = account
            .unconsumed
            .checked_add(new)
            .ok_or(WindowError::Overflow)?;
        Ok((
            index,
            WindowAccount {
                promised,
                unconsumed,
                ..account
            },
        ))
    }

    /// `P→A`: start the corresponding successor. Its unconsumed amount is
    /// still part of `U`; only its capacity class changes.
    pub fn activate(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if amount > account.promised {
            return Err(WindowError::InsufficientPromised);
        }
        let active = account
            .active
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let active_unconsumed = account
            .active_unconsumed
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let subsets = active_unconsumed
            .checked_add(account.carried_debt)
            .ok_or(WindowError::Overflow)?;
        if subsets > account.unconsumed {
            return Err(WindowError::InvalidState);
        }
        let promised = account
            .promised
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientPromised)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.promised = promised;
        account.active = active;
        account.active_unconsumed = active_unconsumed;
        Ok(())
    }

    /// `U→S` for measured service: consumed service leaves `U` and joins
    /// `S`; the capacity amount stays in `A` until `complete` retires it.
    pub fn consume(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if amount > account.active_unconsumed {
            return Err(WindowError::InsufficientUnconsumed);
        }
        let consumed = account
            .consumed
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let unconsumed = account
            .unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let active_unconsumed = account
            .active_unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.consumed = consumed;
        account.unconsumed = unconsumed;
        account.active_unconsumed = active_unconsumed;
        Ok(())
    }

    /// `A→P`: return an active-but-unconsumed reservation to the promised
    /// class without changing `S` or `U`.
    ///
    /// This is the exact inverse of [`WindowLedger::activate`] for the part
    /// that really did not run; the caller must have proved that this active
    /// amount was never consumed. Consumed active capacity is retired only
    /// through [`WindowLedger::complete`]. The `R_close` partition keeps the
    /// same `P + A` total: capacity is neither released nor counted twice,
    /// and no admission bound changes. A request above `active_unconsumed`
    /// fails closed even when consumed-unretired `A` would still cover it.
    pub fn release_active_unconsumed(
        &mut self,
        key: WindowKey,
        amount: u64,
    ) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if amount > account.active_unconsumed {
            return Err(WindowError::InsufficientUnconsumed);
        }
        let active = account
            .active
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientActive)?;
        let active_unconsumed = account
            .active_unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let promised = account
            .promised
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.active = active;
        account.active_unconsumed = active_unconsumed;
        account.promised = promised;
        Ok(())
    }

    /// `A→F`: real retirement of the consumed, not-yet-retired part. The
    /// still-unconsumed active remainder is not eligible for this move.
    pub fn complete(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        let retirable = account
            .active
            .checked_sub(account.active_unconsumed)
            .ok_or(WindowError::InvalidState)?;
        if amount > retirable {
            return Err(WindowError::InsufficientActive);
        }
        let active = account
            .active
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientActive)?;
        self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?
            .active = active;
        Ok(())
    }

    /// Record measured service beyond any active commitment directly in `S`.
    ///
    /// This is the settlement path for a real overrun: the service has
    /// already been measured, so it cannot be made to fit the previously
    /// committed amount. No `U`, `P`, `A`, `Q` or supply is created and no
    /// capacity is released. `S + U` can now exceed `C_W^lo` (the shortfall
    /// is recorded in `deficit`); every later [`WindowLedger::admit`] then
    /// fails closed on `LowerBound`. The account is only changed after the
    /// new shortfall has been computed.
    pub fn charge_overrun(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let mut account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        account.consumed = account
            .consumed
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        account.note_shortfall()?;
        self.windows[index] = Some(account);
        Ok(())
    }

    /// `A→Q`: failure/unknown keeps the capacity and the obligation. No
    /// capacity is released; `consume`/`complete` must not be used as a
    /// shortcut. Only the consumed-unretired part of `A` can enter `Q` in
    /// this minimal model.
    pub fn quarantine(
        &mut self,
        key: WindowKey,
        amount: u64,
    ) -> Result<QuarantineReceipt, WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        let retirable = account
            .active
            .checked_sub(account.active_unconsumed)
            .ok_or(WindowError::InvalidState)?;
        if amount > retirable {
            return Err(WindowError::InsufficientActive);
        }
        let active = account
            .active
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientActive)?;
        let custody = account
            .custody
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let serial = self.next_receipt;
        let next_receipt = serial.checked_add(1).ok_or(WindowError::Overflow)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.active = active;
        account.custody = custody;
        self.next_receipt = next_receipt;
        Ok(QuarantineReceipt {
            ledger_id: self.ledger_id,
            serial,
            key,
            outstanding: amount,
        })
    }

    /// `Q→F` after independent proof. The receipt can be settled in parts;
    /// once its outstanding amount is zero, any repeated/late settlement is
    /// refused and cannot release `Q` twice.
    pub fn settle(
        &mut self,
        receipt: &mut QuarantineReceipt,
        amount: u64,
    ) -> Result<(), WindowError> {
        if receipt.ledger_id != self.ledger_id
            || receipt.serial == 0
            || receipt.serial >= self.next_receipt
        {
            return Err(WindowError::ForeignReceipt);
        }
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        if receipt.outstanding == 0 {
            return Err(WindowError::AlreadySettled);
        }
        if amount > receipt.outstanding {
            return Err(WindowError::SettlementExceedsOutstanding);
        }
        let index = self.window_index(receipt.key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if receipt.outstanding > account.custody {
            return Err(WindowError::InvalidState);
        }
        if amount > account.custody {
            return Err(WindowError::InsufficientCustody);
        }
        let custody = account
            .custody
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientCustody)?;
        let outstanding = receipt
            .outstanding
            .checked_sub(amount)
            .ok_or(WindowError::SettlementExceedsOutstanding)?;
        self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?
            .custody = custody;
        receipt.outstanding = outstanding;
        Ok(())
    }

    /// `P→F`: unconsumed cancellation after it is proven that no successor
    /// was started. The promised amount and its `U` share leave together.
    pub fn cancel(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if amount > account.promised {
            return Err(WindowError::InsufficientPromised);
        }
        let promised = account
            .promised
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientPromised)?;
        let unconsumed = account
            .unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.promised = promised;
        account.unconsumed = unconsumed;
        Ok(())
    }

    /// Carry the active-unconsumed remainder of `from` into `to` as debt.
    ///
    /// The old `S`, the old `deficit` and the old capacity classes stay in
    /// place. The new window receives the debt in `U` (and its
    /// `carried_debt` subset) exactly once; any admission there must fit
    /// `S + U + F_new <= C_W^lo` with the debt present.
    pub fn carry_debt(
        &mut self,
        from: WindowKey,
        to: WindowKey,
        amount: u64,
    ) -> Result<(), WindowError> {
        if amount == 0 || from == to {
            return Err(WindowError::Invalid);
        }
        from.validate()?;
        to.validate()?;
        let from_index = self.window_index(from)?;
        let to_index = self.window_index(to)?;
        let mut old = self.windows[from_index].ok_or(WindowError::UnknownWindow)?;
        let mut new = self.windows[to_index].ok_or(WindowError::UnknownWindow)?;
        old.check()?;
        new.check()?;
        if amount > old.active_unconsumed {
            return Err(WindowError::InsufficientUnconsumed);
        }
        old.note_shortfall()?;
        old.unconsumed = old
            .unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        old.active_unconsumed = old
            .active_unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        new.unconsumed = new
            .unconsumed
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        new.carried_debt = new
            .carried_debt
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        new.note_shortfall()?;
        old.check()?;
        new.check()?;
        self.windows[from_index] = Some(old);
        self.windows[to_index] = Some(new);
        Ok(())
    }

    /// Charge measured service against carried debt in the new window:
    /// `U→S` while `carried_debt` shrinks by the same amount.
    pub fn consume_carried(&mut self, key: WindowKey, amount: u64) -> Result<(), WindowError> {
        if amount == 0 {
            return Err(WindowError::Invalid);
        }
        key.validate()?;
        let index = self.window_index(key)?;
        let account = self.windows[index].ok_or(WindowError::UnknownWindow)?;
        account.check()?;
        if amount > account.carried_debt {
            return Err(WindowError::InsufficientUnconsumed);
        }
        let consumed = account
            .consumed
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        let unconsumed = account
            .unconsumed
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let carried_debt = account
            .carried_debt
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientUnconsumed)?;
        let account = self.windows[index]
            .as_mut()
            .ok_or(WindowError::UnknownWindow)?;
        account.consumed = consumed;
        account.unconsumed = unconsumed;
        account.carried_debt = carried_debt;
        Ok(())
    }
}
