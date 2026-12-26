//! Execute the real D02 owner across its declared service horizon. Native
//! constructor/stop callbacks are explicit seams, not guest retirement proof.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    d02_owner_v0199::{Completion, MAX_RETAINED_RECEIPTS, Outcome, Owner, Request, State},
};
#[cfg(feature = "v0303-native-owner-trial")]
use cyxia_kernel_core::security::startup_catalog_v0199::native_owner::NATIVE_LIFECYCLE_LIMITS;

const CALLER: Identity = Identity {
    id: 1,
    generation: 5,
};
const GROUP: Identity = Identity {
    id: 2,
    generation: 5,
};
const PACKAGE: Identity = Identity {
    id: 3,
    generation: 5,
};
const WINDOW: u64 = 100_000_000;

fn request(id: u64) -> Request {
    Request {
        caller: CALLER,
        request_id: id,
        package: PACKAGE,
        group: GROUP,
        digest: [7; 32],
    }
}

fn task(id: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation: 5,
    }
}

fn owner() -> Owner {
    let mut owner = Owner::empty();
    owner.bind(5, 1, || Ok(())).unwrap();
    owner.register_group(GROUP, || Ok(())).unwrap();
    owner
}

fn complete(owner: &mut Owner, id: u64, now: u64, outcome: Outcome) -> State {
    assert_eq!(
        owner.submit(request(id), now, |_| Ok(())),
        Ok(State::Queued)
    );
    let started = owner.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
    owner
        .complete_started(
            started,
            Completion {
                outcome,
                completed_ns: now,
            },
            now,
            |_, _| Ok(()),
        )
        .unwrap()
}

#[test]
#[cfg(feature = "v0303-native-owner-trial")]
fn profile_distinguishes_lifetimes_from_receipts_and_live_slots() {
    let limits = NATIVE_LIFECYCLE_LIMITS;
    assert_eq!(limits.profile_revision, 4);
    assert_eq!(limits.child_identities_per_group_boot, 32);
    assert_eq!(limits.constructor_receipts_per_owner, MAX_RETAINED_RECEIPTS);
    assert!(!limits.reuse_retired_identity);
    assert!(!limits.evict_terminal_receipt);
    assert!(limits.retire_acknowledged_thread_receipt);
    assert!(!limits.retire_acknowledged_arena_receipt);
    let storage = cyxia_contracts::task_capacity::TaskCapacity::STORAGE;
    assert_eq!(limits.history_callers_per_owner, storage.groups());
    assert_eq!(limits.retired_task_summaries_per_owner, storage.threads());
    assert!(
        limits.constructor_receipts_per_owner > limits.child_identities_per_group_boot as usize
    );
}

#[test]
#[cfg(feature = "v0303-native-owner-trial")]
fn thirty_two_lifetimes_release_live_slots_but_retain_exact_replays() {
    let mut owner = owner();
    for id in 1..=NATIVE_LIFECYCLE_LIMITS.child_identities_per_group_boot {
        let now = id * WINDOW + 1;
        assert_eq!(
            complete(&mut owner, id, now, Outcome::Created(task(id))),
            State::Created(task(id))
        );
        assert_eq!(owner.receipt_capacity().live, 1);
        assert_eq!(owner.exited(task(id), now + 1, || Ok(())), Ok(()));
        let capacity = owner.receipt_capacity();
        assert_eq!(capacity.live, 0);
        assert_eq!(capacity.retired, id as usize);
        assert_eq!(capacity.available, MAX_RETAINED_RECEIPTS - id as usize);
    }
    let before = owner.receipt_capacity();
    for id in 1..=32 {
        assert_eq!(
            owner.submit(request(id), 33 * WINDOW, |_| Ok(())),
            Ok(State::Created(task(id)))
        );
    }
    assert_eq!(owner.receipt_capacity(), before);
    assert_eq!(
        owner.start_one(33 * WINDOW, 0, |_| panic!(
            "replay created a new constructor"
        )),
        Ok(None)
    );
}

#[test]
fn receipt_exhaustion_is_cumulative_and_does_not_erase_old_results() {
    let mut owner = owner();
    for id in 1..=MAX_RETAINED_RECEIPTS as u64 {
        let now = id * WINDOW;
        assert_eq!(
            complete(&mut owner, id, now, Outcome::Created(task(id))),
            State::Created(task(id))
        );
        owner.exited(task(id), now + 1, || Ok(())).unwrap();
    }
    let before = owner.receipt_capacity();
    assert_eq!(before.retained, MAX_RETAINED_RECEIPTS);
    assert_eq!(before.retired, MAX_RETAINED_RECEIPTS);
    assert_eq!(before.available, 0);
    assert_eq!(before.live, 0);
    let next = MAX_RETAINED_RECEIPTS as u64 + 1;
    assert_eq!(
        owner.submit(request(next), next * WINDOW, |_| Ok(())),
        Err(Error::Exhausted)
    );
    assert_eq!(
        owner.submit(request(1), next * WINDOW, |_| Ok(())),
        Ok(State::Created(task(1)))
    );
    assert_eq!(owner.receipt_capacity(), before);
}

#[test]
fn unknown_and_failed_stop_do_not_become_free_capacity() {
    let mut owner = owner();
    assert_eq!(complete(&mut owner, 1, 1, Outcome::Unknown), State::Unknown);
    assert_eq!(
        complete(&mut owner, 2, 2, Outcome::Created(task(2))),
        State::Created(task(2))
    );
    let before = owner.receipt_capacity();
    assert_eq!(
        (before.unknown, before.live, before.available),
        (1, 1, MAX_RETAINED_RECEIPTS - 2)
    );
    assert_eq!(
        owner.exited(task(2), 3, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(
        owner.exited(
            Identity {
                generation: 4,
                ..task(2)
            },
            3,
            || panic!()
        ),
        Err(Error::Stale)
    );
    assert_eq!(owner.receipt_capacity(), before);
    assert_eq!(
        owner.submit(
            Request {
                digest: [9; 32],
                ..request(1)
            },
            3,
            |_| Ok(())
        ),
        Err(Error::Denied)
    );
    assert_eq!(owner.receipt_capacity(), before);
}

#[test]
fn denied_submission_and_no_effect_completion_have_distinct_history_costs() {
    let mut owner = owner();
    assert_eq!(
        owner.submit(request(1), 1, |_| Err(Error::Denied)),
        Err(Error::Denied)
    );
    assert_eq!(owner.receipt_capacity().retained, 0);
    assert_eq!(
        complete(&mut owner, 1, 1, Outcome::NoEffect),
        State::Rejected
    );
    assert_eq!(owner.receipt_capacity().rejected, 1);
    assert_eq!(
        owner.receipt_capacity().available,
        MAX_RETAINED_RECEIPTS - 1
    );
    assert_eq!(owner.submit(request(1), 2, |_| Ok(())), Ok(State::Rejected));
    assert_eq!(owner.receipt_capacity().retained, 1);
}

#[test]
fn capacity_read_never_changes_clock_queue_or_credit() {
    let mut owner = owner();
    owner.submit(request(1), 1, |_| Ok(())).unwrap();
    let before = owner.receipt_capacity();
    assert_eq!(
        (before.queued, before.retained, before.available),
        (1, 1, MAX_RETAINED_RECEIPTS - 1)
    );
    for _ in 0..1000 {
        assert_eq!(owner.receipt_capacity(), before);
    }
    let started = owner.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, request(1));
    assert_eq!(owner.receipt_capacity().unknown, 1);
}
