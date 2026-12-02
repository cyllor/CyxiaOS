//! F12 §3.2 / §7.5.3.1: pure bounded multi-lock single-interval ordering and
//! budget accounting (candidate).
//!
//! SCOPE — this module is the ORDERING/ACCOUNTING logic the G1 lock-chain
//! freeze will bind to. It is NOT the freeze and does NOT claim it:
//! - The native owner resolves the actual gates and supplies the monotonic
//!   physical clock. This module handles their bounded atomic acquisition
//!   and rollback without masking DAIF, allocating or using unsafe code.
//!   Whole-interval metering and the frozen worst-case lock-chain call graph
//!   remain native G1 obligations under the same trust model as
//!   [`crate::control_plane::policy_lock_v0199`] and [`super::versions`].
//! - Durations are reported by the callbacks; this module never invents a
//!   duration and does not certify the design 5μs as a measured guarantee
//!   (spec L1558).
//!
//! Semantics (spec L1546–L1554, F12 §3.2/§3.5):
//! - One continuous IRQ-off interval shares ONE budget: acquisition attempts,
//!   order checks, releases, barriers and IRQ restore ≤5μs; effective held
//!   work ≤45μs; measured mask→restore total ≤50μs. Single and multiple locks
//!   use the same [`IntervalBudget`].
//! - ≤8 actual locks per interval, acquired in the deduplicated stable order
//!   [`super::locks::LockSet`] already enforces; short critical sections use
//!   try_lock and never wait under IRQ-off or while holding another lock.
//! - Any failure releases the already-held locks in REVERSE order (excluding
//!   the lock that failed to acquire) and returns Err; the caller restores
//!   IRQ. A budget overrun is a failure too.
//! - After at most 4 independent failed attempt intervals the acquirer yields
//!   ([`AttemptLoop`]) and retries within an outer absolute deadline.

#![forbid(unsafe_code)]

use super::locks::{Key, LockSet};
use crate::control_plane::{
    Error,
    policy_lock_v0199::{
        ACQUISITION_BUDGET_NS, IRQ_OFF_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, MAX_TRY_INTERVALS,
        WORK_BUDGET_NS,
    },
};
use core::sync::atomic::{AtomicBool, Ordering};

// 45+5≤50 is mandatory metering (spec L5031); the split budgets sum to the
// total cap exactly, so the per-bucket caps below already bound the total.
const _: () = assert!(ACQUISITION_BUDGET_NS + WORK_BUDGET_NS == IRQ_OFF_BUDGET_NS);

/// Compute the inclusive acquisition limit before entering the measured interval.
/// Round down so a fractional tick cannot increase the budget.
pub fn acquisition_tick_limit(frequency: u64) -> Result<u64, Error> {
    if frequency == 0 {
        return Err(Error::Clock);
    }
    let ticks = u128::from(ACQUISITION_BUDGET_NS) * u128::from(frequency) / 1_000_000_000;
    u64::try_from(ticks).map_err(|_| Error::Clock)
}

/// The last physical sample available when acquisition stopped. All
/// `held` gates have already been released when this is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcquisitionStop {
    pub reason: Error,
    pub held: usize,
    pub tick: u64,
}

/// Try each protected, pre-resolved gate exactly once in the supplied order.
/// The native owner must supply the canonical ordered gates and an ordered
/// physical counter, and measure the ending release and IRQ restore itself.
/// Success keeps all gates held and returns the last physical sample.
#[inline]
pub fn acquire_resolved(
    gates: &[&AtomicBool],
    before: u64,
    limit: u64,
    mut clock: impl FnMut() -> u64,
) -> Result<u64, AcquisitionStop> {
    if gates.is_empty() || gates.len() > MAX_LOCKS_PER_IRQ_OFF {
        return Err(AcquisitionStop {
            reason: Error::Invalid,
            held: 0,
            tick: before,
        });
    }
    let mut previous = before;
    for (index, gate) in gates.iter().enumerate() {
        if gate
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            release_resolved(&gates[..index]);
            return Err(AcquisitionStop {
                reason: Error::Busy,
                held: index,
                tick: previous,
            });
        }
        let tick = clock();
        let error = if tick < previous {
            Error::Clock
        } else if tick - before > limit {
            Error::Exhausted
        } else {
            previous = tick;
            continue;
        };
        // The current gate was acquired, so it belongs to our held prefix.
        release_resolved(&gates[..=index]);
        return Err(AcquisitionStop {
            reason: error,
            held: index + 1,
            tick,
        });
    }
    Ok(previous)
}

/// Release a held list in reverse. The caller owns every gate in the slice.
#[inline]
pub fn release_resolved(gates: &[&AtomicBool]) {
    for gate in gates.iter().rev() {
        gate.store(false, Ordering::Release);
    }
}

/// Shared budget of ONE continuous IRQ-off interval. Accumulates caller-
/// reported nanoseconds; single and multiple locks charge the same instance.
/// A charge that would exceed its bucket cap, or overflow, is refused without
/// mutating the accumulator (fail-closed, same discipline as
/// `policy_lock_v0199::CriticalSectionMeter::begin`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntervalBudget {
    acquisition_ns: u64,
    work_ns: u64,
}

impl IntervalBudget {
    pub const fn new() -> Self {
        Self {
            acquisition_ns: 0,
            work_ns: 0,
        }
    }

    /// Charge acquisition overhead (try_lock attempts, order checks, releases,
    /// barriers, IRQ restore). Cumulative ≤ [`ACQUISITION_BUDGET_NS`];
    /// `checked_add` overflow is refused. Rejection leaves the total unchanged.
    pub fn charge_acquisition(&mut self, ns: u64) -> Result<(), Error> {
        let next = self
            .acquisition_ns
            .checked_add(ns)
            .ok_or(Error::Exhausted)?;
        if next > ACQUISITION_BUDGET_NS {
            return Err(Error::Exhausted);
        }
        self.acquisition_ns = next;
        Ok(())
    }

    /// Charge effective held work. Cumulative ≤ [`WORK_BUDGET_NS`];
    /// `checked_add` overflow is refused. Rejection leaves the total unchanged.
    pub fn charge_work(&mut self, ns: u64) -> Result<(), Error> {
        let next = self.work_ns.checked_add(ns).ok_or(Error::Exhausted)?;
        if next > WORK_BUDGET_NS {
            return Err(Error::Exhausted);
        }
        self.work_ns = next;
        Ok(())
    }

    /// Whole mask→restore interval gate: acquisition + work ≤
    /// [`IRQ_OFF_BUDGET_NS`] (spec L1542/L1548). The production wrapper calls
    /// this after charging work and release/restore overhead, before restoring
    /// IRQ. Overflow is refused.
    pub fn check_total(&self) -> Result<(), Error> {
        let total = self
            .acquisition_ns
            .checked_add(self.work_ns)
            .ok_or(Error::Exhausted)?;
        if total > IRQ_OFF_BUDGET_NS {
            return Err(Error::Exhausted);
        }
        Ok(())
    }

    pub fn acquisition_ns(&self) -> u64 {
        self.acquisition_ns
    }

    pub fn work_ns(&self) -> u64 {
        self.work_ns
    }
}

impl Default for IntervalBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// Acquire the ≤8 locks of `locks` in its deduplicated stable order, charging
/// each measured `try_acquire` cost to the shared `budget`.
///
/// `try_acquire(key)` returns the nanoseconds spent on THIS attempt on success;
/// on any Err, or when a success's cost overruns the acquisition budget, the
/// already-held locks are released in REVERSE order and Err is returned (the
/// caller restores IRQ). The lock whose `try_acquire` failed is NOT released
/// (it was never held); a lock that was acquired but whose cost overran the
/// budget IS released together with the prior held locks. An empty set is
/// legal: no callback runs and Ok is returned. On success all locks stay held
/// for the caller's critical section.
///
/// Release/barrier/IRQ-restore overhead belongs to the SAME acquisition bucket
/// (spec L1546). The `release` callback reports no duration, so this function
/// charges only the measured `try_acquire` costs; the production DAIF wrapper
/// meters release/restore against the physical counter and charges it to this
/// shared `budget` via [`IntervalBudget::charge_acquisition`] after this call
/// returns, then calls [`IntervalBudget::check_total`] before restoring IRQ.
/// No duration is invented here.
pub fn acquire_ordered(
    locks: &LockSet,
    budget: &mut IntervalBudget,
    try_acquire: impl FnMut(Key) -> Result<u64, Error>,
    release: impl FnMut(Key),
) -> Result<(), Error> {
    acquire_keys(locks.keys(), budget, try_acquire, release)
}

/// Slice form of [`acquire_ordered`]. `LockSet::preflight` guarantees ≤8
/// deduplicated ordered keys and never yields an empty set; this helper keeps
/// the ordering/rollback logic in one place and makes the empty and oversized
/// paths directly testable. The ≤8 guard is defense-in-depth.
fn acquire_keys(
    keys: &[Key],
    budget: &mut IntervalBudget,
    mut try_acquire: impl FnMut(Key) -> Result<u64, Error>,
    mut release: impl FnMut(Key),
) -> Result<(), Error> {
    if keys.len() > MAX_LOCKS_PER_IRQ_OFF {
        return Err(Error::Invalid);
    }
    for (i, &key) in keys.iter().enumerate() {
        match try_acquire(key) {
            Ok(ns) => {
                if let Err(e) = budget.charge_acquisition(ns) {
                    // The lock WAS acquired but its cost overruns the interval
                    // budget: release it first, then the prior held locks in
                    // reverse order (keys[..i] are exactly the held set).
                    release(key);
                    release_reverse(&keys[..i], &mut release);
                    return Err(e);
                }
            }
            Err(e) => {
                // This lock was never held; release only the prior held locks.
                release_reverse(&keys[..i], &mut release);
                return Err(e);
            }
        }
    }
    Ok(())
}

fn release_reverse(keys: &[Key], release: &mut impl FnMut(Key)) {
    for &key in keys.iter().rev() {
        release(key);
    }
}

/// Bounded retry accounting for the ≤4 independent attempt-interval yield rule
/// (spec L1550). Sticky fail-closed: failures 1–3 return Ok (retry within the
/// outer absolute deadline); the 4th failed interval returns Err(Exhausted)
/// (yield). Once exhausted it stays exhausted and `attempts` stays at
/// [`MAX_TRY_INTERVALS`]. The yield itself and the outer deadline live in the
/// production gate layer; this only counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptLoop {
    attempts: usize,
}

impl AttemptLoop {
    pub const fn new() -> Self {
        Self { attempts: 0 }
    }

    /// Record one failed attempt interval. Ok while the count stays below
    /// [`MAX_TRY_INTERVALS`]; Err(Exhausted) once the quota is reached.
    pub fn record_failure(&mut self) -> Result<(), Error> {
        if self.attempts >= MAX_TRY_INTERVALS {
            return Err(Error::Exhausted);
        }
        self.attempts += 1;
        if self.attempts == MAX_TRY_INTERVALS {
            Err(Error::Exhausted)
        } else {
            Ok(())
        }
    }

    pub fn attempts(&self) -> usize {
        self.attempts
    }
}

impl Default for AttemptLoop {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v0301_candidate::locks::Class;
    use core::cell::Cell;

    const ROOT: Key = Key {
        class: Class::Root,
        id: 0,
    };
    const EMPTY: Key = ROOT;

    fn shard(id: u64) -> Key {
        Key {
            class: Class::Shard(1),
            id,
        }
    }

    fn set(keys: &[Key]) -> LockSet {
        LockSet::preflight(keys, ACQUISITION_BUDGET_NS, WORK_BUDGET_NS).unwrap()
    }

    /// Recorder of callback key order without allocation (Key/[Key;8] are Copy).
    struct Order {
        keys: Cell<[Key; MAX_LOCKS_PER_IRQ_OFF]>,
        len: Cell<usize>,
    }
    impl Order {
        fn new() -> Self {
            Self {
                keys: Cell::new([EMPTY; MAX_LOCKS_PER_IRQ_OFF]),
                len: Cell::new(0),
            }
        }
        fn push(&self, key: Key) {
            let mut arr = self.keys.get();
            arr[self.len.get()] = key;
            self.keys.set(arr);
            self.len.set(self.len.get() + 1);
        }
        fn slice(&self) -> [Key; MAX_LOCKS_PER_IRQ_OFF] {
            self.keys.get()
        }
    }

    #[test]
    fn budget_buckets_cap_at_5_and_45_us_and_refuse_overflow() {
        let mut b = IntervalBudget::new();
        assert_eq!(b.acquisition_ns(), 0);
        assert_eq!(b.work_ns(), 0);
        assert_eq!(b.check_total(), Ok(()));

        assert_eq!(b.charge_acquisition(ACQUISITION_BUDGET_NS), Ok(()));
        assert_eq!(b.acquisition_ns(), ACQUISITION_BUDGET_NS);
        // One more nanosecond over the cap is refused without mutating.
        assert_eq!(b.charge_acquisition(1), Err(Error::Exhausted));
        assert_eq!(b.acquisition_ns(), ACQUISITION_BUDGET_NS);
        // checked_add overflow is refused.
        assert_eq!(b.charge_acquisition(u64::MAX), Err(Error::Exhausted));
        assert_eq!(b.acquisition_ns(), ACQUISITION_BUDGET_NS);

        assert_eq!(b.charge_work(WORK_BUDGET_NS), Ok(()));
        assert_eq!(b.work_ns(), WORK_BUDGET_NS);
        assert_eq!(b.charge_work(1), Err(Error::Exhausted));
        assert_eq!(b.work_ns(), WORK_BUDGET_NS);
        assert_eq!(b.charge_work(u64::MAX), Err(Error::Exhausted));

        // 45+5≤50 mandatory metering: the full split sums to the total cap.
        assert_eq!(b.check_total(), Ok(()));
        assert_eq!(
            b.acquisition_ns() + b.work_ns(),
            IRQ_OFF_BUDGET_NS
        );
    }

    #[test]
    fn ordered_acquisition_follows_lockset_stable_order() {
        // Preflight deduplicates and stably sorts: Root before Shard, id asc.
        let locks = set(&[shard(2), ROOT, shard(1), shard(1)]);
        assert_eq!(locks.keys(), [ROOT, shard(1), shard(2)]);
        let mut budget = IntervalBudget::new();
        let acquired = Order::new();
        let released = Order::new();
        let result = acquire_ordered(
            &locks,
            &mut budget,
            |key| {
                acquired.push(key);
                Ok(100)
            },
            |key| released.push(key),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(acquired.len.get(), 3);
        assert_eq!(acquired.slice()[..3], [ROOT, shard(1), shard(2)]);
        // Success holds all locks: nothing released.
        assert_eq!(released.len.get(), 0);
        assert_eq!(budget.acquisition_ns(), 300);
        assert_eq!(budget.work_ns(), 0);
    }

    #[test]
    fn try_failure_releases_held_in_reverse_excluding_failed() {
        let locks = set(&[ROOT, shard(1), shard(2)]);
        let mut budget = IntervalBudget::new();
        let released = Order::new();
        let result = acquire_ordered(
            &locks,
            &mut budget,
            |key| {
                if key == shard(2) {
                    Err(Error::Busy)
                } else {
                    Ok(100)
                }
            },
            |key| released.push(key),
        );
        assert_eq!(result, Err(Error::Busy));
        // Held were [ROOT, shard(1)]; reverse release, failed shard(2) excluded.
        assert_eq!(released.len.get(), 2);
        assert_eq!(released.slice()[..2], [shard(1), ROOT]);
        // Only the two successful acquisitions were charged.
        assert_eq!(budget.acquisition_ns(), 200);
    }

    #[test]
    fn first_key_failure_releases_nothing() {
        let locks = set(&[ROOT, shard(1)]);
        let mut budget = IntervalBudget::new();
        let released = Order::new();
        let result = acquire_ordered(
            &locks,
            &mut budget,
            |_| Err(Error::NotReady),
            |key| released.push(key),
        );
        assert_eq!(result, Err(Error::NotReady));
        assert_eq!(released.len.get(), 0);
        assert_eq!(budget.acquisition_ns(), 0);
    }

    #[test]
    fn budget_overrun_releases_including_the_overrun_lock() {
        let locks = set(&[ROOT, shard(1), shard(2)]);
        let mut budget = IntervalBudget::new();
        let released = Order::new();
        // Each attempt costs 2000ns; the third would reach 6000 > 5000 cap.
        let result = acquire_ordered(
            &locks,
            &mut budget,
            |_| Ok(2000),
            |key| released.push(key),
        );
        assert_eq!(result, Err(Error::Exhausted));
        // The third lock WAS acquired then overrun: release it first, then the
        // prior held locks in reverse -> [shard(2), shard(1), ROOT].
        assert_eq!(released.len.get(), 3);
        assert_eq!(released.slice()[..3], [shard(2), shard(1), ROOT]);
        // The refused third charge did not mutate the accumulator.
        assert_eq!(budget.acquisition_ns(), 4000);
    }

    #[test]
    fn empty_key_slice_is_legal_and_runs_no_callbacks() {
        let mut budget = IntervalBudget::new();
        let acquired = Order::new();
        let released = Order::new();
        let result = acquire_keys(
            &[],
            &mut budget,
            |key| {
                acquired.push(key);
                Ok(1)
            },
            |key| released.push(key),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(acquired.len.get(), 0);
        assert_eq!(released.len.get(), 0);
        assert_eq!(budget, IntervalBudget::new());
    }

    #[test]
    fn oversized_slice_is_refused_before_any_callback() {
        let nine: [Key; MAX_LOCKS_PER_IRQ_OFF + 1] =
            core::array::from_fn(|i| shard(i as u64 + 1));
        let mut budget = IntervalBudget::new();
        let result = acquire_keys(
            &nine,
            &mut budget,
            |_| panic!("must not acquire over the 8-lock cap"),
            |_| panic!("must not release over the 8-lock cap"),
        );
        assert_eq!(result, Err(Error::Invalid));
        assert_eq!(budget, IntervalBudget::new());
    }

    #[test]
    fn zero_cost_acquisition_is_legal() {
        let locks = set(&[ROOT]);
        let mut budget = IntervalBudget::new();
        let result = acquire_ordered(&locks, &mut budget, |_| Ok(0), |_| {
            panic!("single legal lock must not be released")
        });
        assert_eq!(result, Ok(()));
        assert_eq!(budget.acquisition_ns(), 0);
    }

    #[test]
    fn single_and_multi_lock_share_one_interval_budget() {
        let mut budget = IntervalBudget::new();
        // Single-lock interval charges acquisition then work.
        let single = set(&[ROOT]);
        assert_eq!(
            acquire_ordered(&single, &mut budget, |_| Ok(1000), |_| {}),
            Ok(())
        );
        assert_eq!(budget.charge_work(40_000), Ok(()));
        assert_eq!(budget.check_total(), Ok(()));
        // A multi-lock acquisition continues on the SAME shared budget.
        let multi = set(&[shard(1), shard(2)]);
        assert_eq!(
            acquire_ordered(&multi, &mut budget, |_| Ok(1000), |_| {}),
            Ok(())
        );
        assert_eq!(budget.acquisition_ns(), 3000);
        assert_eq!(budget.work_ns(), 40_000);
        assert_eq!(budget.check_total(), Ok(()));
        // Pushing acquisition past its cap fails even though total < 50μs.
        assert_eq!(budget.charge_acquisition(2001), Err(Error::Exhausted));
    }

    #[test]
    fn attempt_loop_yields_after_four_failed_intervals_and_stays_exhausted() {
        let mut loop_ = AttemptLoop::new();
        assert_eq!(loop_.attempts(), 0);
        assert_eq!(loop_.record_failure(), Ok(()));
        assert_eq!(loop_.attempts(), 1);
        assert_eq!(loop_.record_failure(), Ok(()));
        assert_eq!(loop_.record_failure(), Ok(()));
        assert_eq!(loop_.attempts(), MAX_TRY_INTERVALS - 1);
        // The 4th failed interval reaches the quota: yield.
        assert_eq!(loop_.record_failure(), Err(Error::Exhausted));
        assert_eq!(loop_.attempts(), MAX_TRY_INTERVALS);
        // Sticky fail-closed: further failures stay exhausted, count bounded.
        assert_eq!(loop_.record_failure(), Err(Error::Exhausted));
        assert_eq!(loop_.attempts(), MAX_TRY_INTERVALS);
    }
}
