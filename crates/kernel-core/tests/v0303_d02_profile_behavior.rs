//! Runtime behavior of validated D02 profiles: non-default token windows,
//! group/thread/pending caps, receipt bounds and history capacities.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    apply_report_v1::{MAX_APPLY_REPORT_BYTES, PlanKey},
    apply_work_v1::ApplyWorkV1,
    d02_owner_v0199::{Completion, D02Limits, Outcome, Owner, Request, State, WINDOW_NS},
};

const CALLER: Identity = Identity {
    id: 21,
    generation: 1,
};
const GROUP_A: Identity = Identity {
    id: 20,
    generation: 1,
};
const GROUP_B: Identity = Identity {
    id: 30,
    generation: 1,
};
const GROUP_C: Identity = Identity {
    id: 40,
    generation: 1,
};
const PACKAGE: Identity = Identity {
    id: 1,
    generation: 1,
};

fn request(caller: Identity, group: Identity, id: u64) -> Request {
    Request {
        caller,
        request_id: id,
        package: PACKAGE,
        group,
        digest: [7; 32],
    }
}

fn task(id: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation: 1,
    }
}

fn owner_with(limits: D02Limits) -> Owner {
    let mut owner = Owner::with_limits(limits).unwrap();
    owner.bind(1, 1, || Ok(())).unwrap();
    owner
}

/// A compact profile used as the base for each focused non-default case.
fn compact() -> D02Limits {
    D02Limits {
        window_ns: WINDOW_NS,
        max_threads: 4,
        max_pending: 4,
        max_groups: 2,
        max_group_threads: 2,
        max_retained_receipts: 8,
        max_history_callers: 2,
        max_retired_task_identities: 4,
        default_group_tokens: 2,
    }
}

fn spawn_work<'a>(
    target: Identity,
    plan_seq: u64,
    plan_version: u64,
    payload: &'a [u8],
) -> ApplyWorkV1<'a> {
    ApplyWorkV1 {
        key: PlanKey {
            boot_epoch: 1,
            controller_epoch: 1,
            plan_seq,
        },
        action_index: 0,
        domain: 2,
        target,
        executor_generation: 1,
        plan_version,
        payload,
    }
}

#[test]
fn non_default_window_bounds_creation_token_refill() {
    let window = 50_000_000u64;
    let limits = D02Limits {
        window_ns: window,
        default_group_tokens: 1,
        ..compact()
    };
    assert_eq!(limits.validate(), Ok(()));
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    let first = request(CALLER, GROUP_A, 1);
    let second = request(CALLER, GROUP_A, 2);
    assert_eq!(owner.submit(first, 1, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, first);
    assert_eq!(owner.submit(second, 1, |_| Ok(())), Ok(State::Queued));

    // The default token budget is one per configured window: still empty one
    // nanosecond before the 50 ms boundary.
    assert_eq!(owner.start_one(window - 1, 0, |_| panic!()), Ok(None));
    let refilled = owner.start_one(window, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(refilled.request, second);

    // The same 50 ms instant is still inside the legacy 100 ms window.
    let legacy_limits = D02Limits {
        window_ns: WINDOW_NS,
        ..limits
    };
    let mut legacy = owner_with(legacy_limits);
    legacy.register_group(GROUP_A, || Ok(())).unwrap();
    assert_eq!(legacy.submit(first, 1, |_| Ok(())), Ok(State::Queued));
    legacy.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(legacy.submit(second, 1, |_| Ok(())), Ok(State::Queued));
    assert_eq!(legacy.start_one(window, 0, |_| panic!()), Ok(None));
    let legacy_refilled = legacy.start_one(WINDOW_NS, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(legacy_refilled.request, second);
}

#[test]
fn non_default_window_sets_policy_change_cooldown() {
    let window = 50_000_000u64;
    let limits = D02Limits {
        window_ns: window,
        default_group_tokens: 2,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    let t0 = 100;
    let first_change = spawn_work(GROUP_A, 1, 1, &[4, 0]);
    owner
        .accept(&first_change, 0, t0 + 1_000_000_000, t0, || Ok(()))
        .unwrap();
    let req = request(CALLER, GROUP_A, 1);
    assert_eq!(owner.submit(req, t0 + 1, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(t0 + 1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, req);
    assert_eq!(
        owner
            .complete_started(
                started,
                Completion {
                    outcome: Outcome::Created(task(1)),
                    completed_ns: t0 + 1,
                },
                t0 + 1,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(1))
    );
    let mut out = [0; MAX_APPLY_REPORT_BYTES];
    let n = owner.report(GROUP_A, &mut out).unwrap();
    owner.retire(GROUP_A, &out[..n], || Ok(())).unwrap();

    // The 50 ms cooldown blocks one nanosecond before its boundary and opens
    // exactly at the boundary; the next accepted profile change succeeds.
    assert!(!owner.legal(GROUP_A, 8, t0 + window - 1));
    assert!(owner.legal(GROUP_A, 8, t0 + window));
    let second_change = spawn_work(GROUP_A, 2, 2, &[8, 0]);
    owner
        .accept(
            &second_change,
            1,
            t0 + window + 1_000_000_000,
            t0 + window,
            || Ok(()),
        )
        .unwrap();
    assert_eq!(owner.version(GROUP_A), Ok(2));

    // At the same instant the legacy 100 ms cooldown is still closed.
    let legacy_limits = D02Limits {
        window_ns: WINDOW_NS,
        ..limits
    };
    let mut legacy = owner_with(legacy_limits);
    legacy.register_group(GROUP_A, || Ok(())).unwrap();
    legacy
        .accept(&first_change, 0, t0 + 1_000_000_000, t0, || Ok(()))
        .unwrap();
    assert_eq!(legacy.submit(req, t0 + 1, |_| Ok(())), Ok(State::Queued));
    let started = legacy.start_one(t0 + 1, 0, |_| Ok(())).unwrap().unwrap();
    legacy
        .complete_started(
            started,
            Completion {
                outcome: Outcome::Created(task(1)),
                completed_ns: t0 + 1,
            },
            t0 + 1,
            |_, _| Ok(()),
        )
        .unwrap();
    let mut out = [0; MAX_APPLY_REPORT_BYTES];
    let n = legacy.report(GROUP_A, &mut out).unwrap();
    legacy.retire(GROUP_A, &out[..n], || Ok(())).unwrap();
    assert!(!legacy.legal(GROUP_A, 8, t0 + window));
    assert!(legacy.legal(GROUP_A, 8, t0 + WINDOW_NS));
}

#[test]
fn non_default_group_count_and_per_group_thread_caps_bind() {
    let limits = D02Limits {
        max_groups: 2,
        max_group_threads: 1,
        default_group_tokens: 8,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    owner.register_group(GROUP_B, || Ok(())).unwrap();
    assert_eq!(
        owner.register_group(GROUP_C, || Ok(())),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.register_group(GROUP_A, || Ok(())), Err(Error::Busy));

    let a1 = request(CALLER, GROUP_A, 1);
    let b1 = request(CALLER, GROUP_B, 2);
    assert_eq!(owner.submit(a1, 1, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(b1, 1, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, a1);
    assert_eq!(
        owner
            .complete_started(
                started,
                Completion {
                    outcome: Outcome::Created(task(1)),
                    completed_ns: 1,
                },
                1,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(1))
    );

    // Group A is at its configured per-group cap of one; B is still free, so
    // the next admission must pick B's oldest queued request instead of A's.
    let a2 = request(CALLER, GROUP_A, 3);
    let b2 = request(CALLER, GROUP_B, 4);
    assert_eq!(owner.submit(a2, 2, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(b2, 2, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(2, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, b1);
    assert_eq!(
        owner
            .complete_started(
                started,
                Completion {
                    outcome: Outcome::Created(task(2)),
                    completed_ns: 2,
                },
                2,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(2))
    );

    // Both groups are now at the per-group cap, so queued work cannot start
    // even though the owner-wide thread cap (4) and token budget still fit.
    let a3 = request(CALLER, GROUP_A, 5);
    let b3 = request(CALLER, GROUP_B, 6);
    assert_eq!(owner.submit(a3, 3, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(b3, 3, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.start_one(3, 0, |_| panic!()), Ok(None));

    // Releasing one A thread lets the oldest A request start.
    owner.exited(task(1), 4, || Ok(())).unwrap();
    let started = owner.start_one(4, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, a2);
    // b2, a3 and b3 remain queued; task(2) is live and a2 is now UNKNOWN.
    assert_eq!(owner.counts(), (3, 1, 1));
}

#[test]
fn non_default_thread_and_pending_caps_bind_at_exact_boundaries() {
    let limits = D02Limits {
        max_threads: 2,
        max_pending: 2,
        default_group_tokens: 8,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    let r1 = request(CALLER, GROUP_A, 1);
    let r2 = request(CALLER, GROUP_A, 2);
    let r3 = request(CALLER, GROUP_A, 3);
    let r4 = request(CALLER, GROUP_A, 4);
    assert_eq!(owner.submit(r1, 1, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(r2, 1, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(r3, 1, |_| Ok(())), Err(Error::Busy));

    let first = owner.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(first.request, r1);
    assert_eq!(owner.submit(r3, 1, |_| Ok(())), Ok(State::Queued));
    assert_eq!(owner.submit(r4, 1, |_| Ok(())), Err(Error::Busy));
    assert_eq!(
        owner
            .complete_started(
                first,
                Completion {
                    outcome: Outcome::Created(task(1)),
                    completed_ns: 1,
                },
                1,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(1))
    );

    let second = owner.start_one(2, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(second.request, r2);
    assert_eq!(
        owner
            .complete_started(
                second,
                Completion {
                    outcome: Outcome::Created(task(2)),
                    completed_ns: 2,
                },
                2,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(2))
    );
    assert_eq!(owner.counts(), (1, 2, 0));
    assert_eq!(owner.start_one(3, 0, |_| panic!()), Ok(None));

    owner.exited(task(1), 3, || Ok(())).unwrap();
    let third = owner.start_one(3, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(third.request, r3);
}

#[test]
fn profile_may_raise_thread_pending_and_group_caps_above_the_legacy_reference() {
    let limits = D02Limits {
        window_ns: 1_000_000,
        max_threads: 65,
        max_pending: 65,
        max_groups: 1,
        max_group_threads: 65,
        max_retained_receipts: 128,
        max_history_callers: 16,
        max_retired_task_identities: 64,
        default_group_tokens: 8,
    };
    assert_eq!(limits.validate(), Ok(()));
    assert!(limits.max_threads > 64);
    assert!(limits.max_pending > 64);
    assert!(limits.max_group_threads > 8);
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    for id in 1..=65u64 {
        assert_eq!(
            owner.submit(request(CALLER, GROUP_A, id), 1, |_| Ok(())),
            Ok(State::Queued)
        );
    }
    assert_eq!(owner.counts(), (65, 0, 0));
    // The pending cap is 65, not the legacy 64.
    assert_eq!(
        owner.submit(request(CALLER, GROUP_A, 66), 1, |_| Ok(())),
        Err(Error::Busy)
    );
    for id in 1..=65u64 {
        let now = 1 + (id - 1) * 1_000_000;
        let started = owner.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(started.request, request(CALLER, GROUP_A, id));
        assert_eq!(
            owner
                .complete_started(
                    started,
                    Completion {
                        outcome: Outcome::Created(task(id)),
                        completed_ns: now,
                    },
                    now,
                    |_, _| Ok(())
                )
                .unwrap(),
            State::Created(task(id))
        );
    }
    // All 65 threads are live: more than the legacy reference 64, still
    // within the configured cap and the 128 receipt rows.
    assert_eq!(owner.counts(), (0, 65, 0));
    assert_eq!(owner.receipt_capacity().retained, 65);
    assert_eq!(owner.receipt_capacity().available, 128 - 65);
    let now = 1 + 65 * 1_000_000;
    assert_eq!(
        owner.submit(request(CALLER, GROUP_A, 66), now, |_| Ok(())),
        Ok(State::Queued)
    );
    assert_eq!(owner.start_one(now, 0, |_| panic!()), Ok(None));
    assert_eq!(owner.counts(), (1, 65, 0));
}

#[test]
fn non_default_receipt_capacity_is_cumulative_and_keeps_exact_replays() {
    let limits = D02Limits {
        max_threads: 2,
        max_pending: 2,
        max_retained_receipts: 4,
        default_group_tokens: 8,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    for id in 1..=4u64 {
        assert_eq!(
            owner.submit(request(CALLER, GROUP_A, id), id, |_| Ok(())),
            Ok(State::Queued)
        );
        let started = owner.start_one(id, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(
            owner
                .complete_started(
                    started,
                    Completion {
                        outcome: Outcome::Created(task(id)),
                        completed_ns: id,
                    },
                    id,
                    |_, _| Ok(())
                )
                .unwrap(),
            State::Created(task(id))
        );
        owner.exited(task(id), id, || Ok(())).unwrap();
        let capacity = owner.receipt_capacity();
        assert_eq!(capacity.retained, id as usize);
        assert_eq!(capacity.available, 4 - id as usize);
        assert_eq!(capacity.live, 0);
        assert_eq!(capacity.retired, id as usize);
    }
    assert_eq!(
        owner.submit(request(CALLER, GROUP_A, 5), 5, |_| Ok(())),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.query(CALLER, 1), Ok(State::Created(task(1))));
    assert_eq!(
        owner.submit(request(CALLER, GROUP_A, 1), 5, |_| Ok(())),
        Ok(State::Created(task(1)))
    );
}

#[test]
fn non_default_history_caller_capacity_retains_the_exhausted_receipt() {
    let limits = D02Limits {
        max_history_callers: 2,
        max_retired_task_identities: 2,
        default_group_tokens: 8,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    for id in 1..=2u64 {
        let caller = Identity {
            id: 100 + id,
            generation: 1,
        };
        let req = request(caller, GROUP_A, 1);
        assert_eq!(owner.submit(req, id, |_| Ok(())), Ok(State::Queued));
        let started = owner.start_one(id, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(
            owner
                .complete_started(
                    started,
                    Completion {
                        outcome: Outcome::NoEffect,
                        completed_ns: id,
                    },
                    id,
                    |_, _| Ok(())
                )
                .unwrap(),
            State::Rejected
        );
        owner
            .retire_acknowledged(req, State::Rejected, id + 1, |_, _| Ok(()))
            .unwrap();
        assert_eq!(owner.history_capacity().caller_fences, id as usize);
        assert_eq!(
            owner.history_capacity().available_caller_fences,
            2 - id as usize
        );
    }
    let caller = Identity {
        id: 103,
        generation: 1,
    };
    let req = request(caller, GROUP_A, 1);
    assert_eq!(owner.submit(req, 3, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(3, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(
        owner
            .complete_started(
                started,
                Completion {
                    outcome: Outcome::NoEffect,
                    completed_ns: 3,
                },
                3,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Rejected
    );
    assert_eq!(
        owner.retire_acknowledged(req, State::Rejected, 4, |_, _| panic!()),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.query(caller, 1), Ok(State::Rejected));
    assert_eq!(owner.receipt_capacity().retained, 1);
    assert_eq!(owner.history_capacity().caller_fences, 2);
    assert_eq!(owner.history_capacity().available_caller_fences, 0);
}

#[test]
fn non_default_retired_task_history_bounds_actor_summaries() {
    let limits = D02Limits {
        max_history_callers: 2,
        max_retired_task_identities: 2,
        default_group_tokens: 8,
        ..compact()
    };
    let mut owner = owner_with(limits);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    for id in 1..=2u64 {
        let req = request(CALLER, GROUP_A, id);
        assert_eq!(owner.submit(req, id, |_| Ok(())), Ok(State::Queued));
        let started = owner.start_one(id, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(
            owner
                .complete_started(
                    started,
                    Completion {
                        outcome: Outcome::Created(task(id)),
                        completed_ns: id,
                    },
                    id,
                    |_, _| Ok(())
                )
                .unwrap(),
            State::Created(task(id))
        );
        owner.exited(task(id), id, || Ok(())).unwrap();
        owner
            .retire_acknowledged(req, State::Created(task(id)), id + 1, |_, _| Ok(()))
            .unwrap();
        assert_eq!(owner.history_capacity().retired_task_fences, id as usize);
        assert_eq!(
            owner.history_capacity().available_retired_task_fences,
            2 - id as usize
        );
    }
    let req = request(CALLER, GROUP_A, 3);
    assert_eq!(owner.submit(req, 3, |_| Ok(())), Ok(State::Queued));
    let started = owner.start_one(3, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(
        owner
            .complete_started(
                started,
                Completion {
                    outcome: Outcome::Created(task(3)),
                    completed_ns: 3,
                },
                3,
                |_, _| Ok(())
            )
            .unwrap(),
        State::Created(task(3))
    );
    owner.exited(task(3), 3, || Ok(())).unwrap();
    assert_eq!(
        owner.retire_acknowledged(req, State::Created(task(3)), 4, |_, _| panic!()),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.query(CALLER, 3), Ok(State::Created(task(3))));
    assert_eq!(owner.receipt_capacity().retained, 1);
    assert_eq!(owner.history_capacity().retired_task_fences, 2);
    assert_eq!(owner.history_capacity().available_retired_task_fences, 0);
}

#[test]
fn every_supported_task_capacity_produces_valid_d02_limits() {
    use cyxia_contracts::task_capacity::TaskCapacity;
    use cyxia_kernel_core::control_plane::d02_owner_v0199::D02Profile;

    let storage = TaskCapacity::STORAGE;
    for groups in 1..=storage.groups() {
        for threads in 1..=storage.threads() {
            for pending in 1..=storage.pending() {
                let cap = TaskCapacity::new(groups, threads, pending).unwrap();
                let profile = D02Profile::for_capacity(cap);
                let limits = profile.limits();
                assert_eq!(D02Profile::new(limits), Ok(profile));
                assert_eq!(limits.max_groups, groups);
                assert_eq!(limits.max_threads, threads);
                assert_eq!(limits.max_pending, pending);
                assert_eq!(limits.max_retained_receipts, threads + pending);
                assert_eq!(limits.max_group_threads, threads.min(8));
            }
        }
    }
}

#[test]
fn shared_capacity_drives_d02_storage_and_registry_pressure_without_recycling_receipts() {
    use cyxia_contracts::task_capacity::TaskCapacity;
    use cyxia_kernel_core::control_plane::d02_owner_v0199::D02Profile;
    use cyxia_prototype::domains::{
        ObjectKey,
        tasks::{CpuLayout, Scheduler, SchedulingProfile, ThreadSpec},
    };

    assert_eq!(
        D02Profile::for_capacity(TaskCapacity::REFERENCE),
        D02Profile::LEGACY
    );
    let cap = TaskCapacity::new(1, 1, 1).unwrap();
    let mut owner = Owner::with_profile(D02Profile::for_capacity(cap));
    owner.bind(1, 1, || Ok(())).unwrap();
    assert_eq!(owner.limits().validate(), Ok(()));
    assert_eq!(owner.limits().max_group_threads, 1);
    assert_eq!(owner.limits().max_history_callers, 1);
    assert_eq!(owner.limits().max_retired_task_identities, 1);
    assert_eq!(owner.receipt_capacity().available, 2);
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    assert_eq!(
        owner.register_group(GROUP_B, || panic!()),
        Err(Error::Exhausted)
    );
    let first = request(CALLER, GROUP_A, 1);
    let second = request(CALLER, GROUP_A, 2);
    owner.submit(first, 1, |_| Ok(())).unwrap();
    assert_eq!(owner.submit(second, 1, |_| Ok(())), Err(Error::Busy));
    // An unrelated scheduler thread occupies the one global slot even
    // though no D02 caller has started a constructor in this owner.
    let mut scheduler = Scheduler::new_with_capacity(SchedulingProfile::REFERENCE, cap);
    let group = ObjectKey {
        id: GROUP_A.id,
        generation: GROUP_A.generation,
    };
    let key = ObjectKey {
        id: 90,
        generation: 1,
    };
    let placement = CpuLayout {
        business_mask: 1,
        healthy_mask: 1,
        generation: 1,
    };
    scheduler.register_group(group).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key,
                group,
                cpu: 0,
                allowed_mask: 1,
                minimum_ns: 0,
                budget_ns: 1_000_000,
            },
            placement,
            1,
        )
        .unwrap();
    assert_eq!(
        owner.start_one(1, scheduler.thread_count(), |_| panic!()),
        Ok(None)
    );
    scheduler.remove(key).unwrap();
    let started = owner
        .start_one(1, scheduler.thread_count(), |_| Ok(()))
        .unwrap()
        .unwrap();
    owner.submit(second, 1, |_| Ok(())).unwrap();
    assert_eq!(owner.counts(), (1, 0, 1));
    assert_eq!(owner.start_one(1, 0, |_| panic!()), Ok(None));
    owner
        .complete_started(
            started,
            Completion {
                outcome: Outcome::NoEffect,
                completed_ns: 2,
            },
            2,
            |_, _| Ok(()),
        )
        .unwrap();
    assert_eq!(
        owner.start_one(2, 0, |_| Ok(())).unwrap().unwrap().request,
        second
    );
    assert_eq!(owner.receipt_capacity().available, 0);
    assert_eq!(
        owner.submit(request(CALLER, GROUP_A, 3), 2, |_| Ok(())),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.submit(first, 2, |_| Ok(())), Ok(State::Rejected));
}

#[test]
fn shared_scheduler_lends_free_slots_without_relaxing_registry_or_token_checks() {
    use cyxia_contracts::task_capacity::TaskCapacity;

    check_registry(TaskCapacity::new(2, 10, 2).unwrap());
    check_registry(TaskCapacity::STORAGE);
}

fn check_registry(cap: cyxia_contracts::task_capacity::TaskCapacity) {
    use cyxia_kernel_core::control_plane::d02_owner_v0199::D02Profile;
    let profile = D02Profile::shared_scheduler(cap);
    let mut owner = owner_with(profile.limits());
    owner.register_group(GROUP_A, || Ok(())).unwrap();
    for id in 1..cap.groups() {
        owner
            .register_group(
                Identity {
                    id: 100 + id as u64,
                    generation: 1,
                },
                || Ok(()),
            )
            .unwrap();
    }
    assert_eq!(
        owner.register_group(GROUP_B, || panic!()),
        Err(Error::Exhausted)
    );
    let full = cap.threads() as u64;
    for id in 1..full {
        let now = id * WINDOW_NS;
        let req = request(CALLER, GROUP_A, id);
        assert_eq!(owner.submit(req, now, |_| Ok(())), Ok(State::Queued));
        // One unrelated registry thread and all previously created actors.
        let ticket = owner
            .start_one_with_registry(
                now,
                id as usize,
                |actor| (1..id).any(|n| actor == task(n)),
                |_| Ok(()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(ticket.request, req);
        owner
            .complete_started(
                ticket,
                Completion {
                    outcome: Outcome::Created(task(id)),
                    completed_ns: now,
                },
                now,
                |_, _| Ok(()),
            )
            .unwrap();
    }
    let now = full * WINDOW_NS;
    let req = request(CALLER, GROUP_A, full);
    owner.submit(req, now, |_| Ok(())).unwrap();
    assert!(
        owner
            .start_one_with_registry(now, cap.threads(), |_| true, |_| panic!())
            .unwrap()
            .is_none()
    );
    assert_eq!(owner.query(CALLER, full), Ok(State::Queued));
    assert_eq!(
        profile.limits().default_group_tokens,
        D02Limits::LEGACY.default_group_tokens
    );
    assert_eq!(D02Profile::LEGACY.limits().max_group_threads, 8);
}
