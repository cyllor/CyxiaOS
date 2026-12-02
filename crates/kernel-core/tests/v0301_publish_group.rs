#![cfg(feature = "v0301-candidate")]
//! F12 §7.5.3.1 bounded atomic publish — host integration tests for the fixed
//! CI-004 Step 1/2 contract (`v0301_candidate::publish`, see
//! plans/ci-004-bounded-atomic-publish.md). Mock callbacks with Cell counters
//! prove call counts, atomicity (no partial publish), reservation refunds and
//! old-root preservation. No real lock acquisition happens here.
//!
//! Required design cases: same-shard 16 actions, supportable cross-shard
//! dependency combination, deliberate >8-lock fan-out, revoke/completion race
//! (Stale), commit failure, 4-attempt failure with the old root kept, and at
//! least one legal combination succeeding (safety must not be faked by
//! rejecting everything).

use std::cell::{Cell, RefCell};

use cyxia_kernel_core::{
    control_plane::policy_lock_v0199::{
        ACQUISITION_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, MAX_TRY_INTERVALS, WORK_BUDGET_NS,
    },
    v0301_candidate::{
        locks::{Class, Key, LockSet},
        publish::{Action, MAX_ACTIONS, Reject, Reservation, group_lock_set, publish_group},
    },
};

const OLD_ROOT: u64 = 7;
const BASE_PLAN_VERSION: u64 = 41;
const NEW_ROOT: u64 = 9001;
const NEW_PLAN_VERSION: u64 = 42;

const ROOT: Key = Key {
    class: Class::Root,
    id: 0,
};
const POLICY: Key = Key {
    class: Class::Policy,
    id: 0,
};
const FAMILY: Key = Key {
    class: Class::Family,
    id: 7,
};
const SHARD1: Key = Key {
    class: Class::Shard(1),
    id: 0,
};
const SHARD2: Key = Key {
    class: Class::Shard(2),
    id: 0,
};
const QUEUE1: Key = Key {
    class: Class::EndpointDeviceQueue,
    id: 5,
};
const QUEUE2: Key = Key {
    class: Class::EndpointDeviceQueue,
    id: 6,
};
const FAMILY1: Key = Key {
    class: Class::Family,
    id: 1,
};
const FAMILY2: Key = Key {
    class: Class::Family,
    id: 2,
};
const FAMILY3: Key = Key {
    class: Class::Family,
    id: 3,
};
const FAMILY4: Key = Key {
    class: Class::Family,
    id: 4,
};
const FAMILY5: Key = Key {
    class: Class::Family,
    id: 5,
};
const FAMILY6: Key = Key {
    class: Class::Family,
    id: 6,
};
const FAMILY7: Key = Key {
    class: Class::Family,
    id: 7,
};

/// One shard, one shared object gate: 16 actions deduplicate to 5 real locks.
const SHARD1_KEYS: &[Key] = &[ROOT, POLICY, FAMILY, SHARD1, QUEUE1];
const SHARD2_KEYS: &[Key] = &[ROOT, POLICY, FAMILY, SHARD2, QUEUE2];
const ROOT_ONLY: &[Key] = &[ROOT];
/// Union = 9 distinct locks: deliberately over the 8-lock IRQ-off cap.
const OVER_LOCK_KEYS_A: &[Key] = &[ROOT, POLICY, FAMILY1, FAMILY2, FAMILY3, FAMILY4];
const OVER_LOCK_KEYS_B: &[Key] = &[FAMILY5, FAMILY6, FAMILY7];
/// Union = exactly 8 distinct locks: the admissible boundary.
const EIGHT_LOCK_KEYS_A: &[Key] = &[ROOT, POLICY, FAMILY1, FAMILY2, FAMILY3];
const EIGHT_LOCK_KEYS_B: &[Key] = &[FAMILY4, FAMILY5, FAMILY6];

fn action(keys: &'static [Key], target: u64, dependency: Option<u64>) -> Action<'static> {
    Action {
        keys,
        reservation: Reservation {
            id: 1000 + target,
            kind: 1,
            amount: 1,
        },
        target,
        target_generation: 1,
        dependency,
    }
}

/// Reject carries no assumed derives in the fixed contract; name variants by
/// match so diagnostics work without Debug/PartialEq.
fn reject_tag(reject: &Reject) -> &'static str {
    match reject {
        Reject::Capacity => "Capacity",
        Reject::Budget => "Budget",
        Reject::Stale => "Stale",
        Reject::Conflict => "Conflict",
        Reject::Busy => "Busy",
        Reject::Expired => "Expired",
        Reject::Invalid => "Invalid",
    }
}

fn describe<T>(result: &Result<T, Reject>) -> &'static str {
    match result {
        Ok(_) => "Ok",
        Err(reject) => reject_tag(reject),
    }
}

fn published<T>(result: Result<T, Reject>) -> T {
    match result {
        Ok(value) => value,
        Err(reject) => panic!("expected successful publish, got {}", reject_tag(&reject)),
    }
}

/// Mock authoritative state + callback counters. `root`/`plan_version` only
/// change inside a *successful* commit, so any failure path must leave them
/// at OLD_ROOT/BASE_PLAN_VERSION (old legal root preserved).
#[derive(Default)]
struct Mock {
    revalidate_calls: Cell<u32>,
    commit_calls: Cell<u32>,
    release_calls: Cell<u32>,
    commit_input: Cell<u64>,
    released_ids: RefCell<Vec<u64>>,
    released_amount: Cell<u64>,
    root: Cell<u64>,
    plan_version: Cell<u64>,
}

impl Mock {
    fn new() -> Self {
        let mock = Self::default();
        mock.root.set(OLD_ROOT);
        mock.plan_version.set(BASE_PLAN_VERSION);
        mock
    }

    fn revalidate_ok(&self) -> impl FnOnce(&LockSet) -> Result<u64, Reject> + '_ {
        move |locks| {
            self.revalidate_calls.set(self.revalidate_calls.get() + 1);
            let keys = locks.keys();
            assert!(!keys.is_empty(), "revalidate must see a non-empty lock set");
            assert!(
                keys.len() <= MAX_LOCKS_PER_IRQ_OFF,
                "lock fan-out must stay within the IRQ-off cap"
            );
            assert!(
                keys.windows(2).all(|pair| pair[0] < pair[1]),
                "lock set must be deduplicated and stably sorted"
            );
            Ok(NEW_ROOT)
        }
    }

    fn revalidate_err(&self, reject: Reject) -> impl FnOnce(&LockSet) -> Result<u64, Reject> + '_ {
        move |_locks| {
            self.revalidate_calls.set(self.revalidate_calls.get() + 1);
            Err(reject)
        }
    }

    fn commit_ok(&self) -> impl FnOnce(u64) -> Result<u64, Reject> + '_ {
        move |root| {
            self.commit_calls.set(self.commit_calls.get() + 1);
            self.commit_input.set(root);
            self.root.set(root);
            self.plan_version.set(NEW_PLAN_VERSION);
            Ok(NEW_PLAN_VERSION)
        }
    }

    fn commit_err(&self, reject: Reject) -> impl FnOnce(u64) -> Result<u64, Reject> + '_ {
        move |root| {
            self.commit_calls.set(self.commit_calls.get() + 1);
            self.commit_input.set(root);
            // Failed root switch: the authoritative root stays untouched.
            Err(reject)
        }
    }

    fn release(&self) -> impl FnOnce(&[Reservation]) + '_ {
        move |reservations| {
            self.release_calls.set(self.release_calls.get() + 1);
            let mut ids = self.released_ids.borrow_mut();
            for reservation in reservations {
                ids.push(reservation.id);
                self.released_amount
                    .set(self.released_amount.get() + reservation.amount);
            }
        }
    }
}

fn assert_old_root_preserved(mock: &Mock) {
    assert_eq!(
        mock.commit_calls.get(),
        0,
        "no partial publish: commit must never run"
    );
    assert_eq!(mock.root.get(), OLD_ROOT, "the old legal root must survive");
    assert_eq!(
        mock.plan_version.get(),
        BASE_PLAN_VERSION,
        "desired plan version must not advance"
    );
}

fn assert_full_refund(mock: &Mock, actions: &[Action]) {
    assert_eq!(
        mock.release_calls.get(),
        1,
        "unused reservations must be refunded exactly once"
    );
    let mut expected: Vec<u64> = actions.iter().map(|a| a.reservation.id).collect();
    expected.sort_unstable();
    let mut released = mock.released_ids.borrow().clone();
    released.sort_unstable();
    assert_eq!(
        released, expected,
        "release must refund every prepared reservation"
    );
    let total: u64 = actions.iter().map(|a| a.reservation.amount).sum();
    assert_eq!(
        mock.released_amount.get(),
        total,
        "refunded amount must match the prepared reservations"
    );
}

/// Case ①/⑥: 16 independent actions on one shard sharing one object gate
/// publish atomically; commit runs exactly once and returns the plan_version.
#[test]
fn same_shard_sixteen_actions_publish_atomically() {
    assert_eq!(MAX_ACTIONS, 16);
    let actions: Vec<Action> = (1..=16u64)
        .map(|target| action(SHARD1_KEYS, target, None))
        .collect();

    // Deduplicated union over all 16 actions: 5 real locks, stably sorted.
    let set = published(group_lock_set(
        &actions,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
    ));
    assert_eq!(set.keys(), &[FAMILY, ROOT, SHARD1, POLICY, QUEUE1]);

    let mock = Mock::new();
    let version = published(publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    ));
    assert_eq!(
        version, NEW_PLAN_VERSION,
        "publish_group must return the committed plan_version"
    );
    assert_eq!(mock.revalidate_calls.get(), 1);
    assert_eq!(mock.commit_calls.get(), 1);
    assert_eq!(
        mock.commit_input.get(),
        NEW_ROOT,
        "commit must switch to the root built by revalidate"
    );
    assert_eq!(
        mock.release_calls.get(),
        0,
        "successful publish consumes reservations; nothing is refunded"
    );
    assert_eq!(mock.root.get(), NEW_ROOT);
    assert_eq!(mock.plan_version.get(), NEW_PLAN_VERSION);
}

/// Case ②: a supportable cross-shard combination with a registered fixed
/// dependency (the depended-on target is present in the same group) succeeds.
#[test]
fn cross_shard_fixed_dependency_combination_publishes() {
    let actions = [
        action(SHARD1_KEYS, 11, None),
        action(SHARD2_KEYS, 21, Some(11)), // fixed cross-shard dependency
        action(SHARD1_KEYS, 12, None),
        action(SHARD2_KEYS, 22, None),
    ];
    let set = published(group_lock_set(
        &actions,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
    ));
    assert_eq!(
        set.keys(),
        &[FAMILY, ROOT, SHARD1, SHARD2, POLICY, QUEUE1, QUEUE2]
    );

    let mock = Mock::new();
    let version = published(publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    ));
    assert_eq!(version, NEW_PLAN_VERSION);
    assert_eq!(mock.revalidate_calls.get(), 1);
    assert_eq!(mock.commit_calls.get(), 1);
    assert_eq!(mock.release_calls.get(), 0);
    assert_eq!(mock.root.get(), NEW_ROOT);
}

/// Case ③: a deliberate 9-lock fan-out is rejected before admission; neither
/// revalidate nor commit runs (no partial publish), every reservation is
/// refunded and the old root survives.
#[test]
fn over_eight_locks_rejected_before_any_callback() {
    let actions = [
        action(OVER_LOCK_KEYS_A, 1, None),
        action(OVER_LOCK_KEYS_B, 2, None),
    ];
    let outcome = group_lock_set(&actions, ACQUISITION_BUDGET_NS, WORK_BUDGET_NS);
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Capacity) | Err(Reject::Budget)),
        "9 distinct locks must fail preflight, got {tag}"
    );

    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Capacity) | Err(Reject::Budget)),
        "over-lock group must be rejected before admission, got {tag}"
    );
    assert_eq!(
        mock.revalidate_calls.get(),
        0,
        "preflight failure must not enter revalidate"
    );
    assert_old_root_preserved(&mock);
    assert_full_refund(&mock, &actions);
}

/// Case ③ boundary / ⑥: exactly 8 real locks are still admissible and publish.
#[test]
fn eight_lock_boundary_is_admissible() {
    let actions = [
        action(EIGHT_LOCK_KEYS_A, 1, None),
        action(EIGHT_LOCK_KEYS_B, 2, None),
    ];
    let set = published(group_lock_set(
        &actions,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
    ));
    assert_eq!(set.keys().len(), MAX_LOCKS_PER_IRQ_OFF);

    let mock = Mock::new();
    let version = published(publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    ));
    assert_eq!(version, NEW_PLAN_VERSION);
    assert_eq!(mock.commit_calls.get(), 1);
    assert_eq!(mock.release_calls.get(), 0);
}

/// Case ④: a concurrent revoke/completion makes revalidate report Stale;
/// nothing is published and all reservations are refunded.
#[test]
fn revalidate_stale_race_aborts_without_partial_publish() {
    let actions = [action(SHARD1_KEYS, 1, None), action(SHARD1_KEYS, 2, None)];
    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_err(Reject::Stale),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Stale)),
        "stale revalidation must propagate, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 1);
    assert_old_root_preserved(&mock);
    assert_full_refund(&mock, &actions);
}

/// Case ⑤: commit fails after a successful revalidate; the whole group stays
/// unpublished, the root is not switched and reservations are refunded.
#[test]
fn commit_failure_aborts_whole_group_and_refunds() {
    let actions = [action(SHARD1_KEYS, 1, None), action(SHARD2_KEYS, 2, None)];
    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_err(Reject::Busy),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Busy)),
        "commit rejection must propagate, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 1);
    assert_eq!(mock.commit_calls.get(), 1);
    assert_eq!(mock.commit_input.get(), NEW_ROOT);
    assert_eq!(
        mock.root.get(),
        OLD_ROOT,
        "failed commit must not switch the root"
    );
    assert_eq!(mock.plan_version.get(), BASE_PLAN_VERSION);
    assert_full_refund(&mock, &actions);
}

/// Case ⑥/⑦: an independent action with no dependency may publish alone —
/// safety is not faked by rejecting every combination.
#[test]
fn single_independent_action_publishes() {
    let actions = [action(SHARD1_KEYS, 1, None)];
    let mock = Mock::new();
    let version = published(publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    ));
    assert_eq!(version, NEW_PLAN_VERSION);
    assert_eq!(mock.revalidate_calls.get(), 1);
    assert_eq!(mock.commit_calls.get(), 1);
    assert_eq!(mock.release_calls.get(), 0);
    assert_eq!(mock.root.get(), NEW_ROOT);
}

/// Case ⑦: an atomic dependency set cannot be split — a dependency whose
/// target is absent from the group is an illegal edge and must be rejected
/// before any callback; the complete pair is legal by contrast.
#[test]
fn dependency_set_cannot_be_split() {
    let actions = [
        action(SHARD1_KEYS, 11, None),
        action(SHARD2_KEYS, 21, Some(99)), // referent 99 is not in this group
    ];
    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Invalid) | Err(Reject::Conflict)),
        "split dependency set must be rejected, got {tag}"
    );
    assert_eq!(
        mock.revalidate_calls.get(),
        0,
        "illegal dependency edge must be rejected before revalidation"
    );
    assert_old_root_preserved(&mock);
    assert_full_refund(&mock, &actions);

    // Contrast: the same pair with the dependency present publishes.
    let complete = [
        action(SHARD1_KEYS, 11, None),
        action(SHARD2_KEYS, 21, Some(11)),
    ];
    let mock = Mock::new();
    let version = published(publish_group(
        &complete,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    ));
    assert_eq!(version, NEW_PLAN_VERSION);
}

/// Case ⑧: empty and over-MAX_ACTIONS groups are Invalid. The 17-action group
/// shares one lock so rejection must come from the action cap, not fan-out.
#[test]
fn empty_and_over_sixteen_actions_are_invalid() {
    let outcome = group_lock_set(&[], ACQUISITION_BUDGET_NS, WORK_BUDGET_NS);
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Invalid)),
        "empty group must be Invalid, got {tag}"
    );

    let mock = Mock::new();
    let outcome = publish_group(
        &[],
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Invalid)),
        "empty publish must be Invalid, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 0);
    assert_old_root_preserved(&mock);

    let actions: Vec<Action> = (1..=17u64)
        .map(|target| action(ROOT_ONLY, target, None))
        .collect();
    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Invalid)),
        "17 actions must exceed MAX_ACTIONS, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 0);
    assert_old_root_preserved(&mock);
}

/// Case ⑨: acquisition overhead above the 5μs budget is rejected before
/// admission with a full refund; the exact boundary stays admissible.
#[test]
fn over_acquisition_budget_rejected() {
    let actions = [action(SHARD1_KEYS, 1, None)];
    let over = ACQUISITION_BUDGET_NS + 1;

    let outcome = group_lock_set(&actions, over, WORK_BUDGET_NS);
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Budget)),
        "overhead above budget must be Budget, got {tag}"
    );

    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        over,
        WORK_BUDGET_NS,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Budget)),
        "over-budget publish must be rejected before admission, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 0);
    assert_old_root_preserved(&mock);
    assert_full_refund(&mock, &actions);

    // Exact budget boundary remains admissible.
    let set = published(group_lock_set(
        &actions,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
    ));
    assert_eq!(set.keys().len(), 5);
}

/// Case ⑨: critical-section work above the 45μs budget is rejected before
/// admission with a full refund; the exact boundary stays admissible.
#[test]
fn over_work_budget_rejected() {
    let actions = [action(SHARD1_KEYS, 1, None)];
    let over = WORK_BUDGET_NS + 1;

    let outcome = group_lock_set(&actions, ACQUISITION_BUDGET_NS, over);
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Budget)),
        "work above budget must be Budget, got {tag}"
    );

    let mock = Mock::new();
    let outcome = publish_group(
        &actions,
        BASE_PLAN_VERSION,
        ACQUISITION_BUDGET_NS,
        over,
        mock.revalidate_ok(),
        mock.commit_ok(),
        mock.release(),
    );
    let tag = describe(&outcome);
    assert!(
        matches!(outcome, Err(Reject::Budget)),
        "over-budget publish must be rejected before admission, got {tag}"
    );
    assert_eq!(mock.revalidate_calls.get(), 0);
    assert_old_root_preserved(&mock);
    assert_full_refund(&mock, &actions);

    let set = published(group_lock_set(
        &actions,
        ACQUISITION_BUDGET_NS,
        WORK_BUDGET_NS,
    ));
    assert_eq!(set.keys().len(), 5);
}

/// Design "4次尝试失败及旧根回收" at the orchestrator boundary: one attempt per
/// call (no internal retry), Busy propagates to the caller. A caller-side
/// bounded retry of MAX_TRY_INTERVALS failures never publishes, refunds every
/// attempt and keeps the old root. Production yield/retry and old-root
/// reclamation live in the policy_lock transfer layer (Step 3), not here.
#[test]
fn four_busy_attempts_never_publish_and_keep_old_root() {
    let actions = [action(SHARD1_KEYS, 1, None), action(SHARD2_KEYS, 2, None)];
    for attempt in 0..MAX_TRY_INTERVALS {
        let mock = Mock::new();
        let outcome = publish_group(
            &actions,
            BASE_PLAN_VERSION,
            ACQUISITION_BUDGET_NS,
            WORK_BUDGET_NS,
            mock.revalidate_err(Reject::Busy),
            mock.commit_ok(),
            mock.release(),
        );
        let tag = describe(&outcome);
        assert!(
            matches!(outcome, Err(Reject::Busy)),
            "attempt {attempt}: Busy must propagate, got {tag}"
        );
        assert_eq!(
            mock.revalidate_calls.get(),
            1,
            "orchestrator must not retry internally"
        );
        assert_old_root_preserved(&mock);
        assert_full_refund(&mock, &actions);
    }
}
