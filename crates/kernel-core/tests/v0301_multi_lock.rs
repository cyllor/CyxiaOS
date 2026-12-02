#![cfg(feature = "v0301-candidate")]
//! F12 §3.2 single-IRQ-off multi-lock ordered acquisition + §7.5.3.1 old-root
//! reclamation — host integration tests for the CI-004 a1 core.
//!
//! Targeted fixed API (`crate::v0301_candidate::multi_lock`, implemented in a
//! parallel lane; see plans/ci-004-bounded-atomic-publish.md):
//!   pub struct IntervalBudget;
//!     new() -> Self
//!     charge_acquisition(ns: u64) -> Result<(), Error>   // cumulative ≤ 5_000
//!     charge_work(ns: u64)        -> Result<(), Error>   // cumulative ≤ 45_000
//!     check_total()               -> Result<(), Error>   // acq + work ≤ 50_000
//!     acquisition_ns() -> u64 / work_ns() -> u64
//!   pub fn acquire_ordered(
//!       locks: &LockSet,
//!       budget: &mut IntervalBudget,
//!       try_acquire: impl FnMut(Key) -> Result<u64, Error>,
//!       release: impl FnMut(Key),
//!   ) -> Result<(), Error>;   // ordered acquire; on failure reverse-release
//!   pub struct AttemptLoop;
//!     new() -> Self
//!     record_failure() -> Result<(), Error>  // <4 Ok, reaching 4 Err(Exhausted)
//!     attempts() -> usize
//!
//! Design grounding:
//!   §3.2  — one continuous IRQ-off interval shares a single budget: all lock
//!           acquisition attempts / order checks / release / barrier / IRQ
//!           restore overhead ≤5μs, effective held work ≤45μs, measured total
//!           ≤50μs; ≤8 actual locks; failure reverse-releases then restores IRQ;
//!           yield after at most 4 independent attempt intervals.
//!   §3.1  — the old root is reclaimed OUTSIDE the locks only once it is
//!           unreachable inside the lock AND every copier has exited; root
//!           reclamation does not lift §7.3 object-version / in-flight
//!           obligations and does not release actual occupancy.
//!   §7.5.3.1 L133 — tests must include old-root reclamation.
//!
//! Mock callbacks with Cell/RefCell counters prove acquisition order, reverse
//! release, budget fail-closed, the 4-attempt yield, and old-root reclamation.
//! The resolved-gate tests acquire actual atomics with a test clock.
//! Physical timing and IRQ masking belong to the native adapter.
//!
//! NOTE on case ④ (empty LockSet): `LockSet::preflight` rejects empty input
//! (locks.rs returns Error::Invalid), and it is the only public constructor, so
//! a truly empty LockSet is unreachable through the fixed API. The "no fan-out"
//! boundary is therefore covered by the minimum legal one-lock set, and the
//! empty-input rejection is asserted at the constructor. If a1 later exposes an
//! empty constructor, extend `minimum_lock_set_acquires_cleanly` accordingly.

use std::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicBool, Ordering},
};

use cyxia_kernel_core::v0301_candidate::multi_lock::AcquisitionStop;
use cyxia_kernel_core::{
    control_plane::{
        Error,
        policy_lock_v0199::{
            ACQUISITION_BUDGET_NS, IRQ_OFF_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, MAX_TRY_INTERVALS,
            WORK_BUDGET_NS,
        },
    },
    v0301_candidate::{
        locks::{Class, Key, LockSet},
        multi_lock::{
            AttemptLoop, IntervalBudget, acquire_ordered, acquire_resolved, acquisition_tick_limit,
            release_resolved,
        },
        publish::{Action, Reject, Reservation, publish_group},
    },
};

const ROOT: Key = Key {
    class: Class::Root,
    id: 0,
};
const POLICY: Key = Key {
    class: Class::Policy,
    id: 0,
};

fn shard(shard_id: u16, id: u64) -> Key {
    Key {
        class: Class::Shard(shard_id),
        id,
    }
}
fn family(id: u64) -> Key {
    Key {
        class: Class::Family,
        id,
    }
}

/// Build a legal, deduplicated, stably ordered LockSet. The declared estimates
/// sit exactly at the acquisition/work caps so preflight admits the set; the
/// real per-attempt metering is what `acquire_ordered` charges into the budget.
fn lock_set(input: &[Key]) -> LockSet {
    match LockSet::preflight(input, ACQUISITION_BUDGET_NS, WORK_BUDGET_NS) {
        Ok(set) => set,
        Err(err) => panic!("preflight must admit the test lock set, got {err:?}"),
    }
}

/// A scrambled multi-class input so the sorted LockSet order is non-trivial.
/// Sorted order (Class then id): Family(3), Root(0), Shard(1)/2, Shard(2)/5,
/// Policy(0). Root/Policy ids must be 0 (preflight enforces).
fn scrambled_five() -> [Key; 5] {
    [shard(2, 5), ROOT, family(3), shard(1, 2), POLICY]
}

#[test]
fn resolved_tick_limit_floors_without_overflow() {
    assert_eq!(acquisition_tick_limit(0), Err(Error::Clock));
    assert_eq!(acquisition_tick_limit(199_999), Ok(0));
    assert_eq!(acquisition_tick_limit(200_000), Ok(1));
    assert_eq!(acquisition_tick_limit(62_500_000), Ok(312));
    assert_eq!(
        acquisition_tick_limit(1_000_000_000),
        Ok(ACQUISITION_BUDGET_NS)
    );
    assert_eq!(acquisition_tick_limit(u64::MAX), Ok(u64::MAX / 200_000));
}

#[test]
fn resolved_accepts_one_to_eight_gates_only_and_returns_exact_last_tick() {
    let gates = [const { AtomicBool::new(false) }; MAX_LOCKS_PER_IRQ_OFF + 1];
    let refs = gates.each_ref();
    for count in 1..=MAX_LOCKS_PER_IRQ_OFF {
        let before = 1000;
        let budget = 312;
        let mut acquired = 0;
        let last = acquire_resolved(&refs[..count], before, budget, || {
            acquired += 1;
            assert!(
                gates[..acquired]
                    .iter()
                    .all(|gate| gate.load(Ordering::Acquire))
            );
            assert!(
                gates[acquired..]
                    .iter()
                    .all(|gate| !gate.load(Ordering::Acquire))
            );
            before + budget * acquired as u64 / count as u64
        });
        assert_eq!(last, Ok(before + budget));
        assert_eq!(acquired, count);
        release_resolved(&refs[..count]);
        assert!(gates.iter().all(|gate| !gate.load(Ordering::Acquire)));
    }
    assert_eq!(
        acquire_resolved(&[], 0, 1, || panic!()),
        Err(AcquisitionStop {
            reason: Error::Invalid,
            held: 0,
            tick: 0
        })
    );
    assert_eq!(
        acquire_resolved(&refs, 0, 1, || panic!()),
        Err(AcquisitionStop {
            reason: Error::Invalid,
            held: 0,
            tick: 0
        })
    );
    assert!(gates.iter().all(|gate| !gate.load(Ordering::Acquire)));
}

#[test]
fn resolved_releases_current_and_prior_gates_on_budget_or_regressing_clock() {
    let first = AtomicBool::new(false);
    let second = AtomicBool::new(false);
    let untouched = AtomicBool::new(true);
    let gates = [&first, &second, &untouched];
    for (ticks, expected) in [
        ([502, 813], Error::Exhausted), // exact cap is tick 812
        ([501, 500], Error::Clock),     // later read falls even though it is >= before
        ([499, 813], Error::Clock),     // first sample is before the interval
    ] {
        let mut values = ticks.into_iter();
        assert_eq!(
            acquire_resolved(&gates, 500, 312, || values.next().unwrap()),
            Err(AcquisitionStop {
                reason: expected,
                held: if ticks[0] < 500 { 1 } else { 2 },
                tick: if ticks[0] < 500 { ticks[0] } else { ticks[1] }
            })
        );
        assert!(!first.load(Ordering::Acquire));
        assert!(!second.load(Ordering::Acquire));
        assert!(untouched.load(Ordering::Acquire));
        assert_eq!(values.len(), usize::from(ticks[0] < 500));
    }
    assert_eq!(
        acquire_resolved(&gates[..1], u64::MAX, 0, || 0),
        Err(AcquisitionStop {
            reason: Error::Clock,
            held: 1,
            tick: 0
        })
    );
    assert!(!first.load(Ordering::Acquire));
    assert_eq!(
        acquire_resolved(&gates[..1], u64::MAX, 0, || u64::MAX),
        Ok(u64::MAX)
    );
    release_resolved(&gates[..1]);
}

#[test]
fn resolved_contention_never_releases_the_held_gate_or_checks_later_gates() {
    let available = AtomicBool::new(false);
    let occupied = AtomicBool::new(true);
    let later = AtomicBool::new(false);
    let mut samples = 0;
    assert_eq!(
        acquire_resolved(&[&available, &occupied, &later], 33, 1, || {
            samples += 1;
            assert!(available.load(Ordering::Acquire));
            assert!(occupied.load(Ordering::Acquire));
            assert!(!later.load(Ordering::Acquire));
            34
        }),
        Err(AcquisitionStop {
            reason: Error::Busy,
            held: 1,
            tick: 34
        })
    );
    assert_eq!(samples, 1);
    assert!(!available.load(Ordering::Acquire));
    assert!(occupied.load(Ordering::Acquire));
    assert!(!later.load(Ordering::Acquire));
    assert_eq!(
        acquire_resolved(&[&occupied, &later], 0, 1, || panic!()),
        Err(AcquisitionStop {
            reason: Error::Busy,
            held: 0,
            tick: 0
        })
    );
    assert!(occupied.load(Ordering::Acquire));
}

// ---------------------------------------------------------------------------
// ① IntervalBudget — cumulative acquisition ≤5μs, work ≤45μs, total ≤50μs,
//    boundary acceptance, over-limit refusal, checked-overflow refusal.
// ---------------------------------------------------------------------------

/// Acquisition charges accumulate; the exact 5μs boundary is admissible, any
/// further positive charge is refused fail-closed (counter does not overrun).
#[test]
fn interval_budget_acquisition_boundary_and_overrun() {
    let mut budget = IntervalBudget::new();
    assert_eq!(budget.acquisition_ns(), 0);
    assert_eq!(budget.work_ns(), 0);
    assert!(budget.check_total().is_ok());

    // Accumulate in pieces up to the exact cap.
    assert!(budget.charge_acquisition(2_000).is_ok());
    assert!(budget.charge_acquisition(3_000).is_ok());
    assert_eq!(budget.acquisition_ns(), ACQUISITION_BUDGET_NS);
    assert!(budget.check_total().is_ok());

    // One more nanosecond over the cap is refused and must not mutate state.
    let before = budget.acquisition_ns();
    assert_eq!(budget.charge_acquisition(1), Err(Error::Exhausted));
    assert_eq!(
        budget.acquisition_ns(),
        before,
        "a refused charge must not debit the budget"
    );
    assert!(budget.acquisition_ns() <= ACQUISITION_BUDGET_NS);
}

/// Work charges accumulate; the exact 45μs boundary is admissible, any further
/// positive charge is refused fail-closed.
#[test]
fn interval_budget_work_boundary_and_overrun() {
    let mut budget = IntervalBudget::new();
    assert!(budget.charge_work(20_000).is_ok());
    assert!(budget.charge_work(25_000).is_ok());
    assert_eq!(budget.work_ns(), WORK_BUDGET_NS);
    assert!(budget.check_total().is_ok());

    let before = budget.work_ns();
    assert_eq!(budget.charge_work(1), Err(Error::Exhausted));
    assert_eq!(
        budget.work_ns(),
        before,
        "a refused work charge must not debit the budget"
    );
    assert!(budget.work_ns() <= WORK_BUDGET_NS);
}

/// Total gate: 5μs acquisition + 45μs work = exactly the 50μs IRQ-off budget is
/// admissible. Because the individual caps sum to the total cap, any charge
/// that would push the total over 50μs is already refused at charge time; the
/// total can never legally exceed IRQ_OFF_BUDGET_NS. Checked arithmetic must
/// refuse overflow without panicking.
#[test]
fn interval_budget_total_boundary_and_checked_overflow() {
    assert_eq!(
        ACQUISITION_BUDGET_NS + WORK_BUDGET_NS,
        IRQ_OFF_BUDGET_NS,
        "the design budgets must sum to the IRQ-off total"
    );

    let mut budget = IntervalBudget::new();
    assert!(budget.charge_acquisition(ACQUISITION_BUDGET_NS).is_ok());
    assert!(budget.charge_work(WORK_BUDGET_NS).is_ok());
    assert_eq!(
        budget.acquisition_ns() + budget.work_ns(),
        IRQ_OFF_BUDGET_NS
    );
    assert!(
        budget.check_total().is_ok(),
        "exactly 50μs total must be admissible"
    );

    // At the combined boundary, any further charge (either kind) is refused,
    // which is what keeps the total ≤50μs.
    assert_eq!(budget.charge_acquisition(1), Err(Error::Exhausted));
    assert_eq!(budget.charge_work(1), Err(Error::Exhausted));
    assert!(budget.check_total().is_ok());

    // Checked overflow: a single huge charge and an accumulating overflow must
    // both be refused without wrapping or panicking.
    let mut overflow = IntervalBudget::new();
    assert_eq!(overflow.charge_acquisition(u64::MAX), Err(Error::Exhausted));
    assert_eq!(overflow.acquisition_ns(), 0);
    assert_eq!(overflow.charge_work(u64::MAX), Err(Error::Exhausted));
    assert_eq!(overflow.work_ns(), 0);

    let mut sum_overflow = IntervalBudget::new();
    assert!(sum_overflow.charge_acquisition(4_000).is_ok());
    // 4_000 + (u64::MAX - 3_000) overflows u64; must be refused, not wrapped.
    assert_eq!(
        sum_overflow.charge_acquisition(u64::MAX - 3_000),
        Err(Error::Exhausted)
    );
    assert_eq!(sum_overflow.acquisition_ns(), 4_000);
    assert!(sum_overflow.check_total().is_ok());
}

// ---------------------------------------------------------------------------
// ② acquire_ordered — follows LockSet order; mid-failure reverse-releases the
//    already-acquired locks and never releases the failing lock.
// ---------------------------------------------------------------------------

/// Full success on a small legal set: locks are acquired in LockSet (sorted)
/// order, the acquisition budget is metered, and release is never called.
#[test]
fn acquire_ordered_full_success_follows_order_and_meters() {
    let set = lock_set(&[shard(1, 9), ROOT]);
    let expected = set.keys().to_vec();
    assert_eq!(expected, [ROOT, shard(1, 9)], "sorted: Root before Shard");

    let mut budget = IntervalBudget::new();
    let acquired: RefCell<Vec<Key>> = RefCell::new(Vec::new());
    let released: RefCell<Vec<Key>> = RefCell::new(Vec::new());

    let result = acquire_ordered(
        &set,
        &mut budget,
        |key| {
            acquired.borrow_mut().push(key);
            Ok(key.id) // opaque lock token
        },
        |key| released.borrow_mut().push(key),
    );

    assert_eq!(result, Ok(()));
    assert_eq!(
        acquired.borrow().as_slice(),
        expected.as_slice(),
        "acquisition must follow the LockSet order"
    );
    assert!(
        released.borrow().is_empty(),
        "a successful acquisition must not release anything"
    );
    assert!(
        budget.acquisition_ns() > 0,
        "acquire_ordered must meter acquisition overhead into the budget"
    );
    assert!(budget.acquisition_ns() <= ACQUISITION_BUDGET_NS);
}

/// Mid-chain try_acquire failure: the acquired prefix is released in strict
/// reverse order, the failing lock is NOT released, and no later lock is even
/// attempted. The original error propagates.
#[test]
fn acquire_ordered_mid_failure_releases_in_reverse() {
    let set = lock_set(&scrambled_five());
    let keys = set.keys().to_vec();
    assert_eq!(keys.len(), 5);
    assert!(
        keys.windows(2).all(|pair| pair[0] < pair[1]),
        "LockSet must be deduplicated and stably sorted"
    );

    // Fail on the 4th lock (index 3): indices 0,1,2 acquire, index 3 fails.
    let fail_index = 3usize;
    let failing_key = keys[fail_index];

    let mut budget = IntervalBudget::new();
    let attempts: RefCell<Vec<Key>> = RefCell::new(Vec::new());
    let acquired: RefCell<Vec<Key>> = RefCell::new(Vec::new());
    let released: RefCell<Vec<Key>> = RefCell::new(Vec::new());

    let result = acquire_ordered(
        &set,
        &mut budget,
        |key| {
            attempts.borrow_mut().push(key);
            if key == failing_key {
                Err(Error::Busy) // try_lock contention
            } else {
                acquired.borrow_mut().push(key);
                Ok(key.id)
            }
        },
        |key| released.borrow_mut().push(key),
    );

    assert_eq!(result, Err(Error::Busy), "the try_acquire error must propagate");

    // Attempts stop at the failing lock, in LockSet order.
    assert_eq!(
        attempts.borrow().as_slice(),
        &keys[..=fail_index],
        "must attempt in order and stop at the first failure"
    );
    // Only the successful prefix was acquired.
    assert_eq!(acquired.borrow().as_slice(), &keys[..fail_index]);

    // Reverse release of exactly the acquired prefix; the failing lock and any
    // un-attempted lock are never released.
    let mut expected_release = keys[..fail_index].to_vec();
    expected_release.reverse();
    assert_eq!(
        released.borrow().as_slice(),
        expected_release.as_slice(),
        "failure must reverse-release the already-acquired locks"
    );
    assert!(
        !released.borrow().contains(&failing_key),
        "the failing lock was never acquired and must not be released"
    );
    assert!(budget.acquisition_ns() <= ACQUISITION_BUDGET_NS);
}

// ---------------------------------------------------------------------------
// ③ Over-budget acquisition failure reverse-releases whatever was acquired.
// ---------------------------------------------------------------------------

/// With the acquisition budget already saturated, acquire_ordered cannot meter
/// another attempt and must fail; any lock it managed to acquire is released in
/// reverse order and nothing is left held. Robust to whether the implementation
/// charges before or after each try_acquire.
#[test]
fn acquire_ordered_over_budget_releases_in_reverse() {
    let set = lock_set(&scrambled_five());
    let keys = set.keys().to_vec();

    let mut budget = IntervalBudget::new();
    // Saturate the acquisition budget so any further positive charge overruns.
    assert!(budget.charge_acquisition(ACQUISITION_BUDGET_NS).is_ok());

    let acquired: RefCell<Vec<Key>> = RefCell::new(Vec::new());
    let released: RefCell<Vec<Key>> = RefCell::new(Vec::new());

    let result = acquire_ordered(
        &set,
        &mut budget,
        |key| {
            acquired.borrow_mut().push(key);
            Ok(key.id) // try_acquire itself always succeeds; only budget fails
        },
        |key| released.borrow_mut().push(key),
    );

    assert_eq!(
        result,
        Err(Error::Exhausted),
        "a saturated acquisition budget must refuse further acquisition"
    );

    // Whatever prefix was acquired must be fully reverse-released (no leak).
    let mut expected_release = acquired.borrow().clone();
    expected_release.reverse();
    assert_eq!(
        released.borrow().as_slice(),
        expected_release.as_slice(),
        "over-budget failure must reverse-release every acquired lock"
    );
    // The acquired prefix (if any) is a prefix of the ordered lock set.
    let acquired_len = acquired.borrow().len();
    assert_eq!(acquired.borrow().as_slice(), &keys[..acquired_len]);
    assert!(
        budget.acquisition_ns() <= ACQUISITION_BUDGET_NS,
        "fail-closed: the budget must never overrun"
    );
}

// ---------------------------------------------------------------------------
// ④ Minimum legal lock set (empty LockSet is unreachable via preflight).
// ---------------------------------------------------------------------------

/// `LockSet::preflight` rejects empty input, so an empty LockSet cannot be
/// constructed through the fixed public API; the "no fan-out" boundary is the
/// minimum legal one-lock set, which acquires and meters cleanly.
#[test]
fn minimum_lock_set_acquires_cleanly() {
    // Document the constructor boundary: empty input is refused. LockSet has no
    // PartialEq/Debug, so match on the error rather than assert_eq the Result.
    assert!(
        matches!(
            LockSet::preflight(&[], ACQUISITION_BUDGET_NS, WORK_BUDGET_NS),
            Err(Error::Invalid)
        ),
        "empty input is rejected at preflight, so acquire_ordered never sees an empty set"
    );

    let set = lock_set(&[ROOT]);
    assert_eq!(set.keys().len(), 1);
    assert!(set.keys().len() <= MAX_LOCKS_PER_IRQ_OFF);

    let mut budget = IntervalBudget::new();
    let acquired: RefCell<Vec<Key>> = RefCell::new(Vec::new());
    let released: RefCell<Vec<Key>> = RefCell::new(Vec::new());

    let result = acquire_ordered(
        &set,
        &mut budget,
        |key| {
            acquired.borrow_mut().push(key);
            Ok(key.id)
        },
        |key| released.borrow_mut().push(key),
    );

    assert_eq!(result, Ok(()));
    assert_eq!(acquired.borrow().as_slice(), &[ROOT]);
    assert!(released.borrow().is_empty());
    assert!(budget.acquisition_ns() <= ACQUISITION_BUDGET_NS);
}

// ---------------------------------------------------------------------------
// ⑤ AttemptLoop — <4 failures Ok, reaching 4 Err(Exhausted) (yield), latched.
// ---------------------------------------------------------------------------

/// The first three failures allow another attempt interval; the fourth reaches
/// MAX_TRY_INTERVALS and must yield (Err(Exhausted)). Further calls stay
/// refused (fail-closed, no wrap/reset).
#[test]
fn attempt_loop_yields_after_four_failures() {
    assert_eq!(MAX_TRY_INTERVALS, 4, "design: at most 4 attempt intervals");

    let mut loop_state = AttemptLoop::new();
    assert_eq!(loop_state.attempts(), 0);

    for expected in 1..MAX_TRY_INTERVALS {
        assert_eq!(
            loop_state.record_failure(),
            Ok(()),
            "failure {expected} (<4) must allow another attempt interval"
        );
        assert_eq!(loop_state.attempts(), expected);
    }

    // The 4th failure reaches the cap and yields.
    assert_eq!(
        loop_state.record_failure(),
        Err(Error::Exhausted),
        "reaching 4 attempt intervals must yield"
    );
    assert_eq!(loop_state.attempts(), MAX_TRY_INTERVALS);

    // Latched: a 5th call stays refused and does not reset or wrap the counter.
    assert_eq!(loop_state.record_failure(), Err(Error::Exhausted));
    assert!(loop_state.attempts() >= MAX_TRY_INTERVALS);
}

// ---------------------------------------------------------------------------
// ⑥ Old-root reclamation semantics against the landed publish::publish_group.
//    §3.1: the old root is reclaimed outside the locks only once it is
//    unreachable inside the lock AND all copiers have exited; reclamation does
//    not release actual occupancy or in-flight obligations. The orchestrator
//    must return only the NEW plan_version (never an old root) and must not
//    call release on the success path.
// ---------------------------------------------------------------------------

const ROOT_A: u64 = 100;
const ROOT_B: u64 = 200;
const ROOT_C: u64 = 300;

#[derive(Clone, Copy)]
struct RootSlot {
    id: u64,
    /// Unreachable inside the lock (no longer the current root).
    unreachable: bool,
    /// Active copiers still holding a reference to this root.
    copiers: u32,
    reclaimed: bool,
}

/// Mock authoritative root ledger + production reclamation callback. `current`
/// and `plan_version` only advance inside a successful commit. `occupied` and
/// `in_flight` model actual occupancy / §7.3 in-flight obligations that root
/// reclamation must NOT release.
struct RootLedger {
    current: Cell<u64>,
    plan_version: Cell<u64>,
    slots: RefCell<Vec<RootSlot>>,
    release_calls: Cell<u32>,
    occupied: Cell<u64>,
    in_flight: Cell<u64>,
    reclaimed: RefCell<Vec<u64>>,
}

impl RootLedger {
    fn new(initial_root: u64, initial_plan_version: u64) -> Self {
        Self {
            current: Cell::new(initial_root),
            plan_version: Cell::new(initial_plan_version),
            slots: RefCell::new(vec![RootSlot {
                id: initial_root,
                unreachable: false,
                copiers: 0,
                reclaimed: false,
            }]),
            release_calls: Cell::new(0),
            occupied: Cell::new(50),
            in_flight: Cell::new(3),
            reclaimed: RefCell::new(Vec::new()),
        }
    }

    fn slot(&self, root: u64) -> RootSlot {
        self.slots
            .borrow()
            .iter()
            .find(|slot| slot.id == root)
            .copied()
            .unwrap_or_else(|| panic!("root {root} must be registered"))
    }

    fn add_copiers(&self, root: u64, count: u32) {
        let mut slots = self.slots.borrow_mut();
        let slot = slots
            .iter_mut()
            .find(|slot| slot.id == root)
            .unwrap_or_else(|| panic!("root {root} must be registered"));
        slot.copiers += count;
    }

    fn exit_copiers(&self, root: u64, count: u32) {
        let mut slots = self.slots.borrow_mut();
        let slot = slots
            .iter_mut()
            .find(|slot| slot.id == root)
            .unwrap_or_else(|| panic!("root {root} must be registered"));
        slot.copiers = slot.copiers.saturating_sub(count);
    }

    /// A root is reclaimable only when unreachable inside the lock AND every
    /// copier has exited AND it has not already been reclaimed (§3.1).
    fn reclaimable(&self, root: u64) -> bool {
        let slot = self.slot(root);
        slot.unreachable && slot.copiers == 0 && !slot.reclaimed
    }

    /// Production reclamation sweep, run OUTSIDE the locks. Reclaims only
    /// roots that satisfy the conjunction; never touches occupancy/in-flight.
    fn reclaim_sweep(&self) -> usize {
        let mut count = 0;
        let mut slots = self.slots.borrow_mut();
        for slot in slots.iter_mut() {
            if slot.unreachable && slot.copiers == 0 && !slot.reclaimed {
                slot.reclaimed = true;
                self.reclaimed.borrow_mut().push(slot.id);
                count += 1;
            }
        }
        count
    }

    /// revalidate callback: the immutable new root was built outside the locks;
    /// under the ordered lock chain we just hand it back (opaque u64).
    fn revalidate_ok(&self, new_root: u64) -> impl FnOnce(&LockSet) -> Result<u64, Reject> + '_ {
        move |locks| {
            assert!(!locks.keys().is_empty());
            assert!(locks.keys().len() <= MAX_LOCKS_PER_IRQ_OFF);
            Ok(new_root)
        }
    }

    fn revalidate_err(&self, reject: Reject) -> impl FnOnce(&LockSet) -> Result<u64, Reject> + '_ {
        move |_locks| Err(reject)
    }

    /// commit callback: atomically swap the root and register the new
    /// plan_version. Marks the old root unreachable-in-lock but does NOT
    /// reclaim it (copiers may still hold it) and never returns the old root.
    fn commit_ok(&self) -> impl FnOnce(u64) -> Result<u64, Reject> + '_ {
        move |new_root| {
            let old_root = self.current.get();
            assert_ne!(new_root, old_root, "a new root must differ from the old");
            {
                let mut slots = self.slots.borrow_mut();
                if let Some(old) = slots.iter_mut().find(|slot| slot.id == old_root) {
                    old.unreachable = true; // unreachable inside the lock now
                }
                slots.push(RootSlot {
                    id: new_root,
                    unreachable: false,
                    copiers: 0,
                    reclaimed: false,
                });
            }
            self.current.set(new_root);
            let next_version = self.plan_version.get() + 1;
            self.plan_version.set(next_version);
            Ok(next_version) // returns the NEW plan_version, never an old root
        }
    }

    /// release callback: authoritative refund. On the success path the
    /// orchestrator must never call this.
    fn release(&self) -> impl FnOnce(&[Reservation]) + '_ {
        move |_reservations| {
            self.release_calls.set(self.release_calls.get() + 1);
        }
    }
}

fn legal_actions() -> [Action<'static>; 2] {
    const KEYS: &[Key] = &[ROOT, POLICY];
    [
        Action {
            keys: KEYS,
            reservation: Reservation {
                id: 1,
                kind: 1,
                amount: 1,
            },
            target: 11,
            target_generation: 1,
            dependency: None,
        },
        Action {
            keys: KEYS,
            reservation: Reservation {
                id: 2,
                kind: 1,
                amount: 1,
            },
            target: 12,
            target_generation: 1,
            dependency: None,
        },
    ]
}

/// Consecutive publishes: each commit returns a strictly new plan_version (never
/// an old root identifier), the success path never calls release, and each old
/// root becomes reclaimable only after it is unreachable AND its copiers exit.
/// Reclamation never releases actual occupancy or in-flight obligations.
#[test]
fn consecutive_publish_reclaims_old_roots_after_copiers_exit() {
    let actions = legal_actions();
    let ledger = RootLedger::new(ROOT_A, 1);
    ledger.add_copiers(ROOT_A, 2); // two readers still copying the old root
    let occupied_before = ledger.occupied.get();
    let in_flight_before = ledger.in_flight.get();

    // Publish #1: A -> B.
    let version1 = publish_group(
        &actions,
        ledger.plan_version.get(),
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        ledger.revalidate_ok(ROOT_B),
        ledger.commit_ok(),
        ledger.release(),
    );
    let version1 = match version1 {
        Ok(version) => version,
        Err(reject) => panic!("publish #1 must succeed, got {reject:?}"),
    };
    assert_eq!(version1, 2, "commit must return the new plan_version");
    assert!(
        version1 != ROOT_A && version1 != ROOT_B && version1 != ROOT_C,
        "commit must never return an old root identifier"
    );
    assert_eq!(ledger.current.get(), ROOT_B);
    assert_eq!(
        ledger.release_calls.get(),
        0,
        "successful publish consumes reservations; nothing is refunded"
    );

    // A is now unreachable inside the lock but still has 2 copiers: NOT
    // reclaimable. A reclamation sweep must not free it.
    assert!(ledger.slot(ROOT_A).unreachable);
    assert!(!ledger.reclaimable(ROOT_A));
    assert_eq!(ledger.reclaim_sweep(), 0);
    assert!(!ledger.slot(ROOT_A).reclaimed);

    // Copiers exit -> A becomes reclaimable and is freed outside the locks.
    ledger.exit_copiers(ROOT_A, 2);
    assert!(ledger.reclaimable(ROOT_A));
    assert_eq!(ledger.reclaim_sweep(), 1);
    assert!(ledger.slot(ROOT_A).reclaimed);
    assert_eq!(
        ledger.occupied.get(),
        occupied_before,
        "root reclamation must not release actual occupancy"
    );
    assert_eq!(
        ledger.in_flight.get(),
        in_flight_before,
        "root reclamation must not lift in-flight obligations"
    );
    assert_eq!(ledger.release_calls.get(), 0);

    // Publish #2: B -> C, with a copier still on B.
    ledger.add_copiers(ROOT_B, 1);
    let version2 = publish_group(
        &actions,
        ledger.plan_version.get(),
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        ledger.revalidate_ok(ROOT_C),
        ledger.commit_ok(),
        ledger.release(),
    );
    let version2 = match version2 {
        Ok(version) => version,
        Err(reject) => panic!("publish #2 must succeed, got {reject:?}"),
    };
    assert_eq!(version2, 3);
    assert!(version2 > version1, "plan_version must strictly advance");
    assert!(
        version2 != ROOT_A && version2 != ROOT_B && version2 != ROOT_C,
        "commit must never return an old root identifier"
    );
    assert_eq!(ledger.current.get(), ROOT_C);
    assert_eq!(ledger.release_calls.get(), 0);

    // B unreachable but copier active -> not reclaimable yet.
    assert!(ledger.slot(ROOT_B).unreachable);
    assert!(!ledger.reclaimable(ROOT_B));
    assert_eq!(ledger.reclaim_sweep(), 0);
    ledger.exit_copiers(ROOT_B, 1);
    assert!(ledger.reclaimable(ROOT_B));
    assert_eq!(ledger.reclaim_sweep(), 1);
    assert!(ledger.slot(ROOT_B).reclaimed);

    // The current root C is reachable and must never be reclaimed.
    assert!(!ledger.slot(ROOT_C).unreachable);
    assert!(!ledger.reclaimable(ROOT_C));
    assert_eq!(ledger.reclaim_sweep(), 0);
    assert_eq!(ledger.occupied.get(), occupied_before);
    assert_eq!(ledger.in_flight.get(), in_flight_before);
    assert_eq!(
        ledger.release_calls.get(),
        0,
        "no successful publish may refund reservations"
    );
    assert_eq!(ledger.reclaimed.borrow().as_slice(), &[ROOT_A, ROOT_B]);
}

/// The reclamation gate is a conjunction: unreachable-in-lock AND all copiers
/// exited. Neither condition alone is sufficient.
#[test]
fn reclamation_requires_unreachable_and_all_copiers_exited() {
    let actions = legal_actions();
    let ledger = RootLedger::new(ROOT_A, 1);

    // Reachable current root with zero copiers is NOT reclaimable.
    assert!(!ledger.slot(ROOT_A).unreachable);
    assert_eq!(ledger.slot(ROOT_A).copiers, 0);
    assert!(!ledger.reclaimable(ROOT_A));
    assert_eq!(ledger.reclaim_sweep(), 0);

    // Publish A -> B makes A unreachable, but a copier keeps it alive.
    ledger.add_copiers(ROOT_A, 1);
    let published = publish_group(
        &actions,
        ledger.plan_version.get(),
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        ledger.revalidate_ok(ROOT_B),
        ledger.commit_ok(),
        ledger.release(),
    );
    assert!(published.is_ok());
    assert!(ledger.slot(ROOT_A).unreachable);
    assert_eq!(ledger.slot(ROOT_A).copiers, 1);
    assert!(
        !ledger.reclaimable(ROOT_A),
        "unreachable alone is insufficient while a copier is active"
    );
    assert_eq!(ledger.reclaim_sweep(), 0);

    // Only after the last copier exits does A become reclaimable.
    ledger.exit_copiers(ROOT_A, 1);
    assert!(ledger.reclaimable(ROOT_A));
    assert_eq!(ledger.reclaim_sweep(), 1);
    assert!(ledger.slot(ROOT_A).reclaimed);
    // Idempotent: a second sweep does not double-reclaim.
    assert_eq!(ledger.reclaim_sweep(), 0);
}

/// Contrast: a failed publish keeps the old root reachable (never marked
/// unreachable, hence never reclaimable) and refunds the reservations exactly
/// once — the orchestrator does not leak or reclaim the old root on failure.
#[test]
fn failed_publish_keeps_old_root_reachable_and_refunds() {
    let actions = legal_actions();
    let ledger = RootLedger::new(ROOT_A, 1);
    ledger.add_copiers(ROOT_A, 1);

    let outcome = publish_group(
        &actions,
        ledger.plan_version.get(),
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        ledger.revalidate_err(Reject::Stale),
        ledger.commit_ok(),
        ledger.release(),
    );
    assert!(matches!(outcome, Err(Reject::Stale)));
    assert_eq!(
        ledger.current.get(),
        ROOT_A,
        "a failed publish must preserve the old root"
    );
    assert_eq!(ledger.plan_version.get(), 1);
    assert!(
        !ledger.slot(ROOT_A).unreachable,
        "the old root stays reachable on failure"
    );
    assert!(!ledger.reclaimable(ROOT_A));
    assert_eq!(ledger.reclaim_sweep(), 0);
    assert_eq!(
        ledger.release_calls.get(),
        1,
        "failure refunds the prepared reservations exactly once"
    );
    assert_eq!(ledger.occupied.get(), 50);
    assert_eq!(ledger.in_flight.get(), 3);
}
