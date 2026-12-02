//! F12 §7.5.3.1: bounded atomic group publication orchestrator (candidate).
//!
//! Pure bounded sequencing only: no I/O, no allocation, no lock acquisition,
//! no root construction and no wire fields. The real ordered lock chain, the
//! in-lock revalidation, the immutable root swap and the authoritative
//! reservation refund are supplied by the caller's callbacks, under the same
//! trust model as [`super::versions::capture`]. This orchestrator is not a
//! second production resource authority and does not claim the G1 freeze.
//!
//! Guarantees:
//! - Acceptance preflight derives the deduplicated, stably ordered real lock
//!   set from every action's registered keys and enforces ≤8 actual locks
//!   plus the shared IRQ-off acquisition/work budgets BEFORE any callback
//!   runs. An unsupported combination is refused with Capacity/Budget and
//!   the old legal root is preserved.
//! - Any failure (preflight, dependency structure, revalidate, commit)
//!   publishes nothing partially, keeps the old root, and hands the prepared
//!   reservations to `release`; the authoritative gate refunds only provably
//!   unused ones (UNKNOWN in-flight stays occupied).
//! - Only fixed dependency edges are registered. An atomic dependency set is
//!   never split: a declared dependency must name a target published in the
//!   same group, and cycles are refused. Domain-level dependency
//!   authorization is revalidated under the real lock chain by the callback.
//! - Single attempt per call. Busy propagates to the caller's outer retry;
//!   the ≤4 attempt-interval yield rule lives in the production gate layer.
use super::locks::{Class, Key, LockSet};
use crate::control_plane::{
    Error,
    policy_lock_v0199::{ACQUISITION_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, WORK_BUDGET_NS},
};

/// At most 16 actions per combined plan. 16 actions does NOT mean any
/// 16-object combination is acceptable; the derived lock set decides.
pub const MAX_ACTIONS: usize = 16;

/// Same input bound as `locks::preflight`: MAX_ACTIONS * MAX_LOCKS_PER_IRQ_OFF.
const MAX_INPUT_KEYS: usize = MAX_ACTIONS * MAX_LOCKS_PER_IRQ_OFF;

const EMPTY_KEY: Key = Key {
    class: Class::Root,
    id: 0,
};

/// PREPARE-stage pre-debit: unavailable but not granted, not a published
/// parameter. Refund on failure is decided by the authoritative release gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub id: u64,
    pub kind: u16,
    pub amount: u64,
}

/// One action's publication demand: real lock keys + prepared reservation +
/// target/generation + registered fixed dependency.
#[derive(Clone, Copy)]
pub struct Action<'a> {
    /// Real locks this action needs (root/family/shard/policy/object/queue).
    pub keys: &'a [Key],
    /// PREPARE already pre-debited (not granted) reservation.
    pub reservation: Reservation,
    pub target: u64,
    pub target_generation: u64,
    /// Registered fixed dependency only (D03→D04 / D09→D04 / D05→D08·D10 /
    /// D13→D01); names the target of another action in this same atomic
    /// group. None = independent. Live authorization is revalidated by the
    /// callback under the real lock chain, not re-derived here.
    pub dependency: Option<u64>,
}

/// ABI-style rejection. `Error::Exhausted` splits into Capacity (too many
/// actual locks) and Budget (acquisition/work budget exceeded) at preflight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Capacity,
    Budget,
    Stale,
    Conflict,
    Busy,
    Expired,
    Invalid,
}

/// Derive the whole group's deduplicated, stably ordered real lock set and
/// preflight ≤8 actual locks within one IRQ-off budget. Empty input or more
/// than MAX_ACTIONS actions / MAX_INPUT_KEYS keys → Invalid; budget exceeded
/// → Budget; more than 8 distinct locks → Capacity. Refusal happens before
/// acceptance: no callback runs and nothing is published.
pub fn group_lock_set(
    actions: &[Action<'_>],
    overhead_ns: u64,
    work_ns: u64,
) -> Result<LockSet, Reject> {
    if actions.is_empty() || actions.len() > MAX_ACTIONS {
        return Err(Reject::Invalid);
    }
    let mut keys = [EMPTY_KEY; MAX_INPUT_KEYS];
    let mut len = 0;
    for action in actions {
        for &key in action.keys {
            if len == MAX_INPUT_KEYS {
                return Err(Reject::Invalid);
            }
            keys[len] = key;
            len += 1;
        }
    }
    match LockSet::preflight(&keys[..len], overhead_ns, work_ns) {
        Ok(set) => Ok(set),
        // preflight checks budgets before the lock count, so an Exhausted
        // with an over-budget estimate is Budget; otherwise it is the >8
        // actual-lock capacity limit.
        Err(Error::Exhausted) => {
            if overhead_ns > ACQUISITION_BUDGET_NS || work_ns > WORK_BUDGET_NS {
                Err(Reject::Budget)
            } else {
                Err(Reject::Capacity)
            }
        }
        Err(_) => Err(Reject::Invalid),
    }
}

fn find_target(actions: &[Action<'_>], target: u64, exclude: usize) -> Option<usize> {
    actions
        .iter()
        .enumerate()
        .find(|&(j, other)| j != exclude && other.target == target)
        .map(|(j, _)| j)
}

/// Structural registration check for fixed dependency edges: a declared
/// dependency must name a target published in this same atomic group (the
/// atomic set must not be split), self-edges are invalid and cycles are
/// refused. Bounded: ≤16 nodes, ≤16 hops per walk, no allocation. Live
/// dependency authorization, object health and generations belong to the
/// in-lock revalidation callback.
fn check_dependencies(actions: &[Action<'_>]) -> Result<(), Reject> {
    for (i, action) in actions.iter().enumerate() {
        let Some(dep) = action.dependency else {
            continue;
        };
        if dep == action.target {
            return Err(Reject::Invalid);
        }
        let Some(mut cur) = find_target(actions, dep, i) else {
            return Err(Reject::Conflict);
        };
        let mut hops = 0;
        loop {
            if cur == i || hops == MAX_ACTIONS {
                return Err(Reject::Conflict);
            }
            hops += 1;
            let Some(next_dep) = actions[cur].dependency else {
                break;
            };
            let Some(next) = find_target(actions, next_dep, cur) else {
                // A missing edge target is refused when that action itself
                // is checked by the outer loop.
                break;
            };
            cur = next;
        }
    }
    Ok(())
}

/// Validate the immutable action and dependency set before acquiring locks.
/// The returned set is the exact ordered chain to acquire for live revalidation.
pub fn preflight_group(
    actions: &[Action<'_>],
    overhead_ns: u64,
    work_ns: u64,
) -> Result<LockSet, Reject> {
    let locks = group_lock_set(actions, overhead_ns, work_ns)?;
    check_dependencies(actions)?;
    Ok(locks)
}

/// Counter-tick equivalents of the observed local time and exclusive expiry.
/// The counter clock supplies floor(ticks * 1e9 / frequency) nanoseconds.
pub struct CommitWindow {
    observed: u64,
    expires: u64,
}

impl CommitWindow {
    pub fn from_ns(observed: u64, expires: u64, frequency: u64) -> Result<Self, Reject> {
        if frequency == 0 {
            return Err(Reject::Invalid);
        }
        let first_tick = |ns| {
            u64::try_from((u128::from(ns) * u128::from(frequency)).div_ceil(1_000_000_000))
                .map_err(|_| Reject::Invalid)
        };
        Ok(Self {
            observed: first_tick(observed)?,
            expires: first_tick(expires)?,
        })
    }

    pub fn check(&self, tick: u64) -> Result<(), Reject> {
        if tick < self.observed {
            return Err(Reject::Stale);
        }
        if tick >= self.expires {
            return Err(Reject::Expired);
        }
        Ok(())
    }
}

/// Atomic whole-group publication. Preflight first; only after it passes do
/// the callbacks run inside the real ordered lock chain:
/// - `revalidate`: re-check rules/mode/deadline/base_plan_version/dependency
///   authorization/object health/shard capacity/prepared reservations under
///   the ordered lock chain and return the immutable new root built outside
///   the locks (opaque u64 root identifier).
/// - `commit`: atomically swap the root, register desired_plan_version and
///   return the new plan_version.
/// - `release`: on ANY failure, refund unused reservations per the
///   authoritative record (UNKNOWN in-flight stays occupied).
///
/// Any step failing means the whole group is not published and the old root
/// is preserved; there is never a partial publication. The caller's
/// revalidate/commit closures capture `base_plan_version` themselves and
/// perform the incremental merge (uninvolved objects keep their
/// config/desired/lease): the fixed callback signatures carry no base
/// parameter, so the orchestrator only sequences the gates.
pub fn publish_group(
    actions: &[Action<'_>],
    base_plan_version: u64,
    overhead_ns: u64,
    work_ns: u64,
    revalidate: impl FnOnce(&LockSet) -> Result<u64, Reject>,
    commit: impl FnOnce(u64) -> Result<u64, Reject>,
    release: impl FnOnce(&[Reservation]),
) -> Result<u64, Reject> {
    let _ = base_plan_version; // captured by the caller's closures; see above

    let mut reservations = [Reservation {
        id: 0,
        kind: 0,
        amount: 0,
    }; MAX_ACTIONS];
    let count = actions.len().min(MAX_ACTIONS);
    for (slot, action) in reservations.iter_mut().zip(actions) {
        *slot = action.reservation;
    }
    let reservations = &reservations[..count];

    let locks = match preflight_group(actions, overhead_ns, work_ns) {
        Ok(locks) => locks,
        Err(reject) => {
            release(reservations);
            return Err(reject);
        }
    };
    let root = match revalidate(&locks) {
        Ok(root) => root,
        Err(reject) => {
            release(reservations);
            return Err(reject);
        }
    };
    match commit(root) {
        Ok(plan_version) => Ok(plan_version),
        Err(reject) => {
            release(reservations);
            Err(reject)
        }
    }
}

#[cfg(test)]
mod publish_tests {
    use super::*;
    use core::cell::Cell;

    const OVERHEAD: u64 = ACQUISITION_BUDGET_NS;
    const WORK: u64 = WORK_BUDGET_NS;
    const ROOT: Key = Key {
        class: Class::Root,
        id: 0,
    };

    fn shard(id: u64) -> Key {
        Key {
            class: Class::Shard(1),
            id,
        }
    }

    fn reservation(id: u64) -> Reservation {
        Reservation {
            id,
            kind: 1,
            amount: 10,
        }
    }

    fn action(keys: &[Key], target: u64, dependency: Option<u64>) -> Action<'_> {
        Action {
            keys,
            reservation: reservation(target),
            target,
            target_generation: 1,
            dependency,
        }
    }

    #[test]
    fn empty_and_oversized_groups_are_invalid() {
        assert!(matches!(
            group_lock_set(&[], OVERHEAD, WORK),
            Err(Reject::Invalid)
        ));
        let keys = [ROOT];
        let oversized = [action(&keys, 1, None); MAX_ACTIONS + 1];
        assert!(matches!(
            group_lock_set(&oversized, OVERHEAD, WORK),
            Err(Reject::Invalid)
        ));
        let no_keys = [action(&[], 1, None)];
        assert!(matches!(
            group_lock_set(&no_keys, OVERHEAD, WORK),
            Err(Reject::Invalid)
        ));
    }

    #[test]
    fn commit_time_uses_the_clock_after_acquisition() {
        for hz in [62_500_000, 99_999_937, 1_000_000_000, 2_500_000_000] {
            let window = CommitWindow::from_ns(17, 129, hz).unwrap();
            for ticks in 0..400 {
                let ns = u128::from(ticks) * 1_000_000_000 / u128::from(hz);
                let expected = if ns < 17 {
                    Err(Reject::Stale)
                } else if ns >= 129 {
                    Err(Reject::Expired)
                } else {
                    Ok(())
                };
                assert_eq!(window.check(ticks), expected);
            }
        }
        assert!(CommitWindow::from_ns(1, 2, 0).is_err());
        assert!(CommitWindow::from_ns(1, u64::MAX, u64::MAX).is_err());
    }

    #[test]
    fn over_eight_locks_is_capacity_and_over_budget_is_budget() {
        let nine: [Key; 9] = core::array::from_fn(|i| shard(i as u64 + 1));
        let actions = [action(&nine, 1, None)];
        assert!(matches!(
            group_lock_set(&actions, OVERHEAD, WORK),
            Err(Reject::Capacity)
        ));
        let keys = [ROOT, shard(1)];
        let ok = [action(&keys, 1, None)];
        assert!(matches!(
            group_lock_set(&ok, OVERHEAD + 1, WORK),
            Err(Reject::Budget)
        ));
        assert!(matches!(
            group_lock_set(&ok, OVERHEAD, WORK + 1),
            Err(Reject::Budget)
        ));
    }

    #[test]
    fn shared_keys_deduplicate_to_a_stable_ordered_set() {
        let keys = [shard(1), ROOT];
        let actions: [Action<'_>; MAX_ACTIONS] =
            core::array::from_fn(|i| action(&keys, i as u64 + 1, None));
        let set = group_lock_set(&actions, OVERHEAD, WORK).unwrap();
        assert_eq!(set.keys(), [ROOT, shard(1)]);
    }

    #[test]
    fn success_publishes_atomically_without_release() {
        let keys = [ROOT, shard(1)];
        let actions = [action(&keys, 10, None), action(&keys, 11, Some(10))];
        let order = Cell::new(0u8);
        let calls = Cell::new((0u8, 0u8, 0u8));
        let result = publish_group(
            &actions,
            7,
            OVERHEAD,
            WORK,
            |locks| {
                let (r, c, rel) = calls.get();
                calls.set((r + 1, c, rel));
                assert_eq!(order.get(), 0);
                order.set(1);
                assert_eq!(locks.keys(), [ROOT, shard(1)]);
                Ok(99)
            },
            |root| {
                let (r, c, rel) = calls.get();
                calls.set((r, c + 1, rel));
                assert_eq!(order.get(), 1);
                assert_eq!(root, 99);
                Ok(8)
            },
            |_| {
                let (r, c, rel) = calls.get();
                calls.set((r, c, rel + 1));
            },
        );
        assert_eq!(result, Ok(8));
        assert_eq!(calls.get(), (1, 1, 0));
    }

    #[test]
    fn sixteen_same_shard_actions_publish_atomically() {
        let keys = [ROOT, shard(1)];
        let actions: [Action<'_>; MAX_ACTIONS] =
            core::array::from_fn(|i| action(&keys, i as u64 + 1, None));
        let result = publish_group(
            &actions,
            7,
            OVERHEAD,
            WORK,
            |_| Ok(99),
            |root| {
                assert_eq!(root, 99);
                Ok(8)
            },
            |_| panic!("legal group must not release"),
        );
        assert_eq!(result, Ok(8));
    }

    #[test]
    fn preflight_failure_refunds_without_touching_callbacks() {
        let nine: [Key; 9] = core::array::from_fn(|i| shard(i as u64 + 1));
        let actions = [action(&nine, 1, None), action(&nine, 2, None)];
        let released = Cell::new(0u8);
        let result = publish_group(
            &actions,
            7,
            OVERHEAD,
            WORK,
            |_| panic!("revalidate must not run after preflight failure"),
            |_| panic!("commit must not run after preflight failure"),
            |reservations| {
                released.set(released.get() + 1);
                assert_eq!(reservations, [reservation(1), reservation(2)]);
            },
        );
        assert_eq!(result, Err(Reject::Capacity));
        assert_eq!(released.get(), 1);
    }

    #[test]
    fn revalidate_stale_keeps_old_root_and_refunds() {
        let keys = [ROOT, shard(1)];
        let actions = [action(&keys, 1, None)];
        let released = Cell::new(0u8);
        let result = publish_group(
            &actions,
            7,
            OVERHEAD,
            WORK,
            |_| Err(Reject::Stale),
            |_| panic!("commit must not run after revalidate failure"),
            |reservations| {
                released.set(released.get() + 1);
                assert_eq!(reservations, [reservation(1)]);
            },
        );
        assert_eq!(result, Err(Reject::Stale));
        assert_eq!(released.get(), 1);
    }

    #[test]
    fn commit_failure_publishes_nothing_and_refunds() {
        let keys = [ROOT, shard(1)];
        let actions = [action(&keys, 1, None)];
        let released = Cell::new(0u8);
        let result = publish_group(
            &actions,
            7,
            OVERHEAD,
            WORK,
            |_| Ok(99),
            |_| Err(Reject::Busy),
            |reservations| {
                released.set(released.get() + 1);
                assert_eq!(reservations, [reservation(1)]);
            },
        );
        assert_eq!(result, Err(Reject::Busy));
        assert_eq!(released.get(), 1);
    }

    fn expect_refused(actions: &[Action<'_>], expected: Reject) {
        let released = Cell::new(0u8);
        let result = publish_group(
            actions,
            7,
            OVERHEAD,
            WORK,
            |_| panic!("revalidate must not run on illegal dependency"),
            |_| panic!("commit must not run on illegal dependency"),
            |_| released.set(released.get() + 1),
        );
        assert_eq!(result, Err(expected));
        assert_eq!(released.get(), 1);
    }

    #[test]
    fn split_or_cyclic_dependency_sets_are_refused_before_callbacks() {
        let keys = [ROOT, shard(1)];
        let split = [action(&keys, 1, Some(42))];
        let self_edge = [action(&keys, 1, Some(1))];
        let cycle = [action(&keys, 1, Some(2)), action(&keys, 2, Some(1))];
        expect_refused(&split, Reject::Conflict);
        expect_refused(&self_edge, Reject::Invalid);
        expect_refused(&cycle, Reject::Conflict);
    }
}
