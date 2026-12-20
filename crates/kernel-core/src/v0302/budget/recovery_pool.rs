//! Default-off candidate model: an independent recovery CPU-time reserve.
//!
//! This module is the additive recovery-pool model for the REF-A53-QEMU-4
//! 8 ms recovery reference sub-budget (`REF_A53_RECOVERY_CPU_RESERVE_NS`).
//! It does not change the existing single-root [`DomainBudget`] total
//! semantics: the original reference candidate still grants its one subject
//! the full 70 ms. Only an explicit caller that seals the undelegated parent
//! remainder gets a recovery pool.
//!
//! A [`RecoveryPool`] is a separate account whose limit is the part of a
//! `DomainBudget` parent total left undelegated by ordinary subjects. The only
//! supported way to obtain its reserve from a ledger is
//! [`DomainBudget::seal_recovery_remainder`], which returns a move-only
//! [`SealedRecoveryReserve`] token. Sealing makes
//! [`DomainBudget::delegate_subject`] fail, so the same nanoseconds cannot be
//! delegated to an ordinary subject after they have been earmarked as the
//! recovery reserve. The pool never reads or borrows the ordinary subject
//! quota: its admission checks only `recovery_limit - consumed - held` and its
//! own permit count.
//!
//! The opt-in scheduler and mobile-root trial use this account under the
//! scheduler gate. No formal gate or deployed profile changes. Call [`RecoveryPool::reserve_exact`] (or
//! [`RecoveryPool::reserve`]) before dispatching recovery work and
//! [`RecoveryPool::consume`] (or [`RecoveryPool::release`]) with the measured
//! result. It also still has to enforce one executing owner per CPU across the
//! ordinary and recovery turns; that cross-pool arbitration is not part of
//! this minimal account.
//!
//! Parent-total relation (`Q = O + R`), all checked:
//! - `parent_total.cpu_ns == ordinary_limit.cpu_ns + recovery_limit.cpu_ns`
//! - `parent_total.parallel == ordinary_limit.parallel + recovery_limit.parallel`
//! - inside the pool `consumed_ns + held_ns <= recovery_limit.cpu_ns` and
//!   `permits_in_use <= recovery_limit.parallel` at all times.
//!
//! The static partition is established by [`RecoveryPool::new`] and can be
//! re-checked against the sealed ledger with
//! [`RecoveryPool::audit_against`]. Cross-ledger usage is checked there too,
//! but only on demand: it is not a live, atomic admission gate for both
//! ledgers.

use super::domain_budget::{
    DomainBudget, LedgerId, fits_period, next_ledger_id, read_time, window_bounds,
};
use super::{Cadence, Error, Limit};
use crate::v0302::time::Instant;
use core::num::NonZeroU64;
use core::ops::Range;
use cyxia_contracts::TimeNs;

/// A recovery reservation which has not been consumed or released yet.
///
/// Like a `DomainBudget` `Turn`, it carries the pool-unique ledger identity so
/// a handle from another pool instance is stale even when its slot, sequence
/// and window look equal. It is also the single-use handle for
/// [`RecoveryPool::consume`] and [`RecoveryPool::release`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryTurn {
    ledger: LedgerId,
    slot: usize,
    sequence: u64,
    timebase: NonZeroU64,
    window: u64,
    reserved_at_ns: u64,
    reserved_ns: u64,
}

impl RecoveryTurn {
    pub const fn ledger_id(self) -> LedgerId {
        self.ledger
    }

    pub const fn reserved_ns(self) -> u64 {
        self.reserved_ns
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Single-turn lease deadline, not a job deadline.
    pub const fn deadline(self) -> Instant {
        Instant {
            timebase: self.timebase,
            time: TimeNs(self.reserved_at_ns + self.reserved_ns),
        }
    }
}

/// Move-only token proving that a `DomainBudget` sealed its undelegated
/// parent remainder for the independent recovery pool.
///
/// The token has no public constructor and is not `Clone`/`Copy`: only
/// [`DomainBudget::seal_recovery_remainder`] produces one, and only once per
/// ledger. [`RecoveryPool::from_sealed`] consumes it. Its values are a
/// candidate partition of the ledger's explicitly supplied parent total; they
/// are not a signed, deployed or formally frozen Profile.
#[derive(Debug, Eq, PartialEq)]
pub struct SealedRecoveryReserve {
    parent: LedgerId,
    cadence: Cadence,
    parent_total: Limit,
    ordinary_limit: Limit,
    recovery_limit: Limit,
}

impl SealedRecoveryReserve {
    pub(super) const fn new(
        parent: LedgerId,
        cadence: Cadence,
        parent_total: Limit,
        ordinary_limit: Limit,
        recovery_limit: Limit,
    ) -> Self {
        Self {
            parent,
            cadence,
            parent_total,
            ordinary_limit,
            recovery_limit,
        }
    }

    pub const fn cadence(&self) -> Cadence {
        self.cadence
    }

    pub const fn parent_total_limit(&self) -> Limit {
        self.parent_total
    }

    /// Parent total left for ordinary admission after the recovery reserve.
    pub const fn ordinary_limit(&self) -> Limit {
        self.ordinary_limit
    }

    /// Independent recovery reserve sealed out of the parent total.
    pub const fn recovery_limit(&self) -> Limit {
        self.recovery_limit
    }
}

/// Independent recovery CPU-time and permit account for one parent total.
///
/// The pool is deliberately not `Clone`: one account is the only holder of
/// its consumable credit. All arithmetic is checked and a refused transition
/// leaves the account unchanged (except that the partial-grant `reserve`
/// path, like `DomainBudget::reserve`, observes the clock before its capacity
/// check).
pub struct RecoveryPool<const TURNS: usize> {
    ledger: LedgerId,
    parent: Option<LedgerId>,
    cadence: Cadence,
    parent_total: Limit,
    ordinary_limit: Limit,
    recovery_limit: Limit,
    window: Range<u64>,
    clock_high_water_ns: u64,
    held_ns: u64,
    consumed_ns: u64,
    permits_in_use: usize,
    turns: [Option<RecoveryTurn>; TURNS],
    sequence: u64,
    lifetime_charged_ns: u128,
}

impl<const TURNS: usize> RecoveryPool<TURNS> {
    /// Build a standalone model pool. Only a sealed pool can attach to a domain.
    ///
    /// `parent_total` is the caller-supplied parent limit, `ordinary_limit` is
    /// the limit already delegated to ordinary subjects in the companion
    /// `DomainBudget`, and `recovery_limit` is the independent reserve. The
    /// two child limits must add up to the parent total exactly on both
    /// `cpu_ns` and `parallel`; the recovery limit must be non-zero and fit
    /// within `TURNS` in-flight reservations. No deployment timing constant or
    /// DEFAULT path is changed by this constructor.
    pub fn new(
        cadence: Cadence,
        parent_total: Limit,
        ordinary_limit: Limit,
        recovery_limit: Limit,
        now: Instant,
    ) -> Result<Self, Error> {
        let period_ns = cadence.period_ns.get();
        if !fits_period(parent_total, period_ns)
            || !fits_period(ordinary_limit, period_ns)
            || !fits_period(recovery_limit, period_ns)
            || recovery_limit.cpu_ns == 0
            || recovery_limit.parallel == 0
            || recovery_limit.parallel > TURNS
            || ordinary_limit.cpu_ns.checked_add(recovery_limit.cpu_ns) != Some(parent_total.cpu_ns)
            || ordinary_limit.parallel.checked_add(recovery_limit.parallel)
                != Some(parent_total.parallel)
        {
            return Err(Error::Invalid);
        }
        let now_ns = read_time(cadence, now)?;
        let window = window_bounds(cadence, now_ns)?;
        Ok(Self {
            ledger: next_ledger_id()?,
            parent: None,
            cadence,
            parent_total,
            ordinary_limit,
            recovery_limit,
            window,
            clock_high_water_ns: now_ns,
            held_ns: 0,
            consumed_ns: 0,
            permits_in_use: 0,
            turns: [const { None }; TURNS],
            sequence: 0,
            lifetime_charged_ns: 0,
        })
    }

    /// Build the independent pool from the token returned by
    /// [`DomainBudget::seal_recovery_remainder`]. Consumes the token, so one
    /// sealed reserve can issue at most one pool through this path.
    pub fn from_sealed(reserve: SealedRecoveryReserve, now: Instant) -> Result<Self, Error> {
        let mut pool = Self::new(
            reserve.cadence,
            reserve.parent_total,
            reserve.ordinary_limit,
            reserve.recovery_limit,
            now,
        )?;
        pool.parent = Some(reserve.parent);
        Ok(pool)
    }

    pub const fn ledger_id(&self) -> LedgerId {
        self.ledger
    }

    pub const fn cadence(&self) -> Cadence {
        self.cadence
    }

    /// The complete parent limit this reserve was carved out of (`Q`).
    pub const fn parent_total_limit(&self) -> Limit {
        self.parent_total
    }

    /// The part of the parent total reserved for ordinary subjects (`O`).
    pub const fn ordinary_limit(&self) -> Limit {
        self.ordinary_limit
    }

    /// The independent recovery reserve (`R`).
    pub const fn recovery_limit(&self) -> Limit {
        self.recovery_limit
    }

    pub const fn window_start_ns(&self) -> u64 {
        self.window.start
    }

    pub const fn window_end_ns(&self) -> u64 {
        self.window.end
    }

    pub const fn consumed_ns(&self) -> u64 {
        self.consumed_ns
    }

    pub const fn held_ns(&self) -> u64 {
        self.held_ns
    }

    pub const fn permits_in_use(&self) -> usize {
        self.permits_in_use
    }

    pub const fn lifetime_charged_ns(&self) -> u128 {
        self.lifetime_charged_ns
    }

    /// Recovery credit available in the current window: only the independent
    /// reserve, never the ordinary subject quota.
    pub fn available_ns(&self) -> u64 {
        self.recovery_limit
            .cpu_ns
            .saturating_sub(self.consumed_ns)
            .saturating_sub(self.held_ns)
    }

    pub fn outstanding_turns(&self) -> usize {
        self.turns.iter().filter(|row| row.is_some()).count()
    }

    /// Reserve up to `requested_ns` from the recovery reserve only.
    ///
    /// The partial grant behaves like `DomainBudget::reserve`: it is capped by
    /// the remaining recovery credit, the remaining window and available
    /// permits. A zero grant returns `Error::Capacity`.
    pub fn reserve(&mut self, now: Instant, requested_ns: u64) -> Result<RecoveryTurn, Error> {
        let now_ns = self.observe_time(now)?;
        if now_ns >= self.window.end {
            return Err(Error::Expired);
        }
        if self.permits_in_use >= self.recovery_limit.parallel {
            return Err(Error::Capacity);
        }
        let reserved_ns = requested_ns
            .min(self.available_ns())
            .min(self.window.end - now_ns);
        if reserved_ns == 0 {
            return Err(Error::Capacity);
        }
        self.issue_turn(now_ns, reserved_ns)
    }

    /// Reserve exactly `requested_ns` or leave the pool unchanged.
    ///
    /// An admission shortfall (zero request, closed permits, insufficient
    /// recovery credit, short remaining window or no free turn slot) returns
    /// `Error::Capacity` without changing accounts, permits, sequence, clock
    /// high-water or turn slots. A stale handle is not accepted here because
    /// this method issues a fresh turn. Sequence exhaustion returns
    /// `Error::Exhausted` and also leaves the pool unchanged.
    pub fn reserve_exact(
        &mut self,
        now: Instant,
        requested_ns: u64,
    ) -> Result<RecoveryTurn, Error> {
        let now_ns = self.check_time(now)?;
        if requested_ns == 0
            || now_ns >= self.window.end
            || requested_ns > self.window.end - now_ns
            || requested_ns > self.available_ns()
            || self.permits_in_use >= self.recovery_limit.parallel
            || self.turns.iter().all(Option::is_some)
        {
            return Err(Error::Capacity);
        }
        self.issue_turn(now_ns, requested_ns)
    }

    /// Consume `actual_ns` of a recovery reservation and release the unused
    /// rest of its held credit. The charge may not exceed the turn's
    /// reservation: this minimal model has no measured-interval overrun/debt
    /// path, so a larger value is refused with `Error::Capacity` and leaves
    /// the pool unchanged. A turn can be consumed only once.
    pub fn consume(&mut self, turn: RecoveryTurn, actual_ns: u64) -> Result<(), Error> {
        let stored = self
            .turns
            .get(turn.slot)
            .and_then(Option::as_ref)
            .filter(|stored| **stored == turn)
            .copied()
            .ok_or(Error::Stale)?;
        if actual_ns > stored.reserved_ns {
            return Err(Error::Capacity);
        }
        let new_consumed = self
            .consumed_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        let new_lifetime = self
            .lifetime_charged_ns
            .checked_add(u128::from(actual_ns))
            .ok_or(Error::Exhausted)?;
        let new_held = self
            .held_ns
            .checked_sub(stored.reserved_ns)
            .ok_or(Error::Invalid)?;
        let new_permits = self.permits_in_use.checked_sub(1).ok_or(Error::Invalid)?;
        if new_consumed > self.recovery_limit.cpu_ns {
            return Err(Error::Capacity);
        }
        self.turns[turn.slot] = None;
        self.held_ns = new_held;
        self.consumed_ns = new_consumed;
        self.permits_in_use = new_permits;
        self.lifetime_charged_ns = new_lifetime;
        Ok(())
    }

    /// Cancel a reservation without charging time. The held recovery credit
    /// becomes available again in the same window.
    pub fn release(&mut self, turn: RecoveryTurn) -> Result<(), Error> {
        self.consume(turn, 0)
    }

    /// Advance to the next cadence window when no recovery reservation is
    /// outstanding. Only the per-window consumed counter is cleared; lifetime
    /// charged time and the sealed partition survive rollover. A rollover
    /// while a turn is held (or before the clock high-water mark) is refused.
    pub fn roll_window(&mut self, now: Instant) -> Result<(), Error> {
        let now_ns = self.observe_time(now)?;
        let next = window_bounds(self.cadence, now_ns)?;
        if next == self.window {
            return Ok(());
        }
        if self.turns.iter().any(Option::is_some) || self.held_ns != 0 || self.permits_in_use != 0 {
            return Err(Error::Busy);
        }
        self.window = next;
        self.consumed_ns = 0;
        Ok(())
    }

    /// Check the in-memory conservation equations of this recovery account.
    /// This is a model audit, not the independent oracle or a formal gate.
    pub fn audit(&self) -> Result<(), Error> {
        let period_ns = self.cadence.period_ns.get();
        if !fits_period(self.parent_total, period_ns)
            || !fits_period(self.ordinary_limit, period_ns)
            || !fits_period(self.recovery_limit, period_ns)
            || self.recovery_limit.cpu_ns == 0
            || self.recovery_limit.parallel == 0
            || self.recovery_limit.parallel > TURNS
            || self
                .ordinary_limit
                .cpu_ns
                .checked_add(self.recovery_limit.cpu_ns)
                != Some(self.parent_total.cpu_ns)
            || self
                .ordinary_limit
                .parallel
                .checked_add(self.recovery_limit.parallel)
                != Some(self.parent_total.parallel)
            || window_bounds(self.cadence, self.window.start).ok() != Some(self.window.clone())
        {
            return Err(Error::Invalid);
        }
        if self
            .consumed_ns
            .checked_add(self.held_ns)
            .is_none_or(|used| used > self.recovery_limit.cpu_ns)
            || self.held_ns > self.recovery_limit.cpu_ns
            || self.permits_in_use > self.recovery_limit.parallel
            || self.lifetime_charged_ns < u128::from(self.consumed_ns)
            || self.clock_high_water_ns < self.window.start
        {
            return Err(Error::Invalid);
        }
        let mut turns_held = 0u128;
        let mut turns_count = 0usize;
        for (slot, entry) in self
            .turns
            .iter()
            .enumerate()
            .filter_map(|(slot, row)| row.as_ref().map(|turn| (slot, turn)))
        {
            let turn = *entry;
            if turn.slot != slot
                || turn.ledger != self.ledger
                || turn.window != self.window.start
                || turn.timebase != self.cadence.timebase
                || turn.reserved_ns == 0
                || turn.sequence == 0
                || turn.sequence > self.sequence
                || turn
                    .reserved_at_ns
                    .checked_add(turn.reserved_ns)
                    .is_none_or(|end| end > self.window.end)
            {
                return Err(Error::Invalid);
            }
            turns_held = turns_held
                .checked_add(u128::from(turn.reserved_ns))
                .ok_or(Error::Invalid)?;
            turns_count = turns_count.checked_add(1).ok_or(Error::Invalid)?;
        }
        if turns_held != u128::from(self.held_ns)
            || turns_count != self.permits_in_use
            || turns_count != self.outstanding_turns()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Check this pool against the sealed `DomainBudget` it was carved from:
    /// the static `Q = O + R` partition must match the ledger exactly and the
    /// current-window ordinary usage plus recovery usage must fit the parent
    /// total. This is an on-demand model check, not an independent oracle; it
    /// does not reserve CPU ownership or arbitrate ordinary/recovery turns.
    pub fn audit_against<const CPUS: usize, const SUBJECTS: usize, const DOMAIN_TURNS: usize>(
        &self,
        domain: &DomainBudget<CPUS, SUBJECTS, DOMAIN_TURNS>,
    ) -> Result<(), Error> {
        self.audit()?;
        domain.audit()?;
        self.check_parent(domain)
    }

    /// Check sealed identity, partition, permits and combined spend under
    /// the owner's gate. The full audit on attachment and rollover also
    /// scans all CPU and turn slots, outside the timed mailbox operation.
    pub fn check_parent<const CPUS: usize, const SUBJECTS: usize, const DOMAIN_TURNS: usize>(
        &self,
        domain: &DomainBudget<CPUS, SUBJECTS, DOMAIN_TURNS>,
    ) -> Result<(), Error> {
        if self.parent != Some(domain.ledger_id())
            || !domain.recovery_remainder_sealed()
            || domain.cadence() != self.cadence
            || domain.window_start_ns() != self.window.start
            || domain.total_limit() != self.parent_total
            || domain.direct_account().limit != self.recovery_limit
            || domain.direct_account().consumed_ns != 0
            || domain.direct_account().held_ns != 0
            || domain.direct_account().permits_in_use != 0
            || domain.delegated_limit()? != self.ordinary_limit
        {
            return Err(Error::Invalid);
        }
        let used = domain
            .window_accounted_ns()?
            .checked_add(u128::from(self.consumed_ns))
            .and_then(|used| used.checked_add(u128::from(self.held_ns)))
            .ok_or(Error::Invalid)?;
        if used > u128::from(self.parent_total.cpu_ns) {
            return Err(Error::Invalid);
        }
        let permits = domain
            .root_permits_in_use()
            .checked_add(self.permits_in_use)
            .ok_or(Error::Invalid)?;
        if permits > self.parent_total.parallel {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn issue_turn(&mut self, now_ns: u64, reserved_ns: u64) -> Result<RecoveryTurn, Error> {
        let slot = self
            .turns
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let new_held = self
            .held_ns
            .checked_add(reserved_ns)
            .ok_or(Error::Exhausted)?;
        let new_permits = self.permits_in_use.checked_add(1).ok_or(Error::Exhausted)?;
        if new_held > self.recovery_limit.cpu_ns || new_permits > self.recovery_limit.parallel {
            return Err(Error::Capacity);
        }
        let turn = RecoveryTurn {
            ledger: self.ledger,
            slot,
            sequence,
            timebase: self.cadence.timebase,
            window: self.window.start,
            reserved_at_ns: now_ns,
            reserved_ns,
        };
        self.turns[slot] = Some(turn);
        self.held_ns = new_held;
        self.permits_in_use = new_permits;
        self.sequence = sequence;
        self.clock_high_water_ns = self.clock_high_water_ns.max(now_ns);
        Ok(turn)
    }

    fn check_time(&self, now: Instant) -> Result<u64, Error> {
        let now_ns = read_time(self.cadence, now)?;
        if now_ns < self.clock_high_water_ns {
            return Err(Error::Clock);
        }
        Ok(now_ns)
    }

    fn observe_time(&mut self, now: Instant) -> Result<u64, Error> {
        let now_ns = self.check_time(now)?;
        self.clock_high_water_ns = now_ns;
        Ok(now_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: NonZeroU64 = NonZeroU64::MIN;

    fn cadence(period_ns: u64) -> Cadence {
        Cadence {
            timebase: EPOCH,
            anchor_ns: 0,
            period_ns: NonZeroU64::new(period_ns).unwrap(),
        }
    }

    fn at(now_ns: u64) -> Instant {
        Instant {
            timebase: EPOCH,
            time: TimeNs(now_ns),
        }
    }

    fn pool() -> RecoveryPool<2> {
        RecoveryPool::new(
            cadence(1_000),
            Limit {
                cpu_ns: 1_000,
                parallel: 2,
            },
            Limit {
                cpu_ns: 600,
                parallel: 1,
            },
            Limit {
                cpu_ns: 400,
                parallel: 1,
            },
            at(0),
        )
        .unwrap()
    }

    #[test]
    fn sequence_exhaustion_leaves_the_pool_unchanged() {
        let mut pool = pool();
        pool.sequence = u64::MAX;
        assert_eq!(pool.reserve_exact(at(0), 100), Err(Error::Exhausted));
        assert_eq!(pool.current_snapshot_for_tests(), (0, 0, 0, 0, u64::MAX));
        assert!(pool.audit().is_ok());
    }

    #[test]
    fn lifetime_charge_overflow_is_rejected_without_mutation() {
        let mut pool = pool();
        let turn = pool.reserve_exact(at(0), 300).unwrap();
        pool.lifetime_charged_ns = u128::MAX;
        assert_eq!(pool.consume(turn, 100), Err(Error::Exhausted));
        assert_eq!(pool.current_snapshot_for_tests(), (300, 0, 1, u128::MAX, 1));
        assert!(pool.audit().is_ok());
        // The unconsumed reservation is still usable after the failed consume.
        pool.lifetime_charged_ns = 0;
        pool.consume(turn, 100).unwrap();
        assert_eq!(pool.consumed_ns(), 100);
    }

    #[test]
    fn held_addition_overflow_is_rejected_without_mutation() {
        let mut pool = pool();
        pool.held_ns = u64::MAX;
        // Exercise the checked held addition directly: normal admission has
        // already refused this state as Capacity because available_ns is 0.
        assert_eq!(pool.issue_turn(0, 100), Err(Error::Exhausted));
        assert_eq!(pool.outstanding_turns(), 0);
        assert_eq!(pool.held_ns(), u64::MAX);
        assert_eq!(pool.permits_in_use(), 0);
        assert_eq!(pool.sequence, 0);
    }

    impl<const TURNS: usize> RecoveryPool<TURNS> {
        fn current_snapshot_for_tests(&self) -> (u64, u64, usize, u128, u64) {
            (
                self.held_ns,
                self.consumed_ns,
                self.permits_in_use,
                self.lifetime_charged_ns,
                self.sequence,
            )
        }
    }
}

#[cfg(test)]
#[path = "recovery_pool_tests.rs"]
mod model_tests;
