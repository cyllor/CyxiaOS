//! D02 origination inputs: typed generation-bound owner observations and the
//! read-only `SpawnTokens` policy origin model derived from ActionSchema v2.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_report_v1::{MAX_APPLY_REPORT_BYTES, PlanKey},
    apply_work_v1::ApplyWorkV1,
    d02_owner_v0199::{Completion, D02Limits, GroupKey, Outcome, Owner, Request, State, WINDOW_NS},
    d02_policy_origin::{DOMAIN, MAX_CANDIDATES, Origin, Target},
};

const BOOT: u64 = 1;
const EXECUTOR: u64 = 1;
const CALLER: Identity = Identity {
    id: 21,
    generation: 1,
};
const GROUP: Identity = Identity {
    id: 20,
    generation: 1,
};
const OTHER_GROUP: Identity = Identity {
    id: 30,
    generation: 1,
};
const PACKAGE: Identity = Identity {
    id: 1,
    generation: 1,
};

const fn key() -> GroupKey {
    GroupKey {
        boot: BOOT,
        executor: EXECUTOR,
        group: GROUP,
    }
}

const fn target() -> Target {
    Target::new(BOOT, EXECUTOR, GROUP)
}

fn request(group: Identity, id: u64) -> Request {
    Request {
        caller: CALLER,
        request_id: id,
        package: PACKAGE,
        group,
        digest: [3; 32],
    }
}

fn task(id: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation: 1,
    }
}

/// Small but valid non-default profile used as the base for focused cases.
fn compact() -> D02Limits {
    D02Limits {
        window_ns: WINDOW_NS,
        max_threads: 8,
        max_pending: 8,
        max_groups: 4,
        max_group_threads: 8,
        max_retained_receipts: 16,
        max_history_callers: 4,
        max_retired_task_identities: 4,
        default_group_tokens: 2,
    }
}

fn owner_with(limits: D02Limits) -> Owner {
    assert_eq!(limits.validate(), Ok(()));
    let mut owner = Owner::with_limits(limits).unwrap();
    owner.bind(BOOT, EXECUTOR, || Ok(())).unwrap();
    owner.register_group(GROUP, || Ok(())).unwrap();
    owner
}

fn spawn_work<'a>(payload: &'a [u8], plan_seq: u64, plan_version: u64) -> ApplyWorkV1<'a> {
    ApplyWorkV1 {
        key: PlanKey {
            boot_epoch: BOOT,
            controller_epoch: 1,
            plan_seq,
        },
        action_index: 0,
        domain: DOMAIN,
        target: GROUP,
        executor_generation: EXECUTOR,
        plan_version,
        payload,
    }
}

/// Submit, start and complete one real creation so `used` advances without
/// leaving an UNKNOWN effect behind.
fn start_created(owner: &mut Owner, group: Identity, id: u64, now: u64) -> Identity {
    assert_eq!(
        owner.submit(request(group, id), now, |_| Ok(())),
        Ok(State::Queued)
    );
    let created = task(id);
    let completion = Completion {
        outcome: Outcome::Created(created),
        completed_ns: now,
    };
    assert_eq!(
        owner.service_one(now, 0, |_| Ok(()), |_| completion),
        Ok(Some(State::Created(created)))
    );
    created
}

#[test]
fn legacy_observation_reports_live_window_state_and_generation_errors() {
    // Unbound owner: no observation is fabricated and no generation matches.
    let unbound = Owner::empty();
    assert_eq!(unbound.observe_group(key(), 1), Err(Error::NotReady));

    let mut owner = owner_with(compact());
    // No accepted policy: the profile default is the live limit.
    let observed = owner.observe_group(key(), 1).unwrap();
    assert_eq!(observed.key, key());
    assert_eq!(observed.limit, 2);
    assert_eq!(observed.default_limit, 2);
    assert_eq!(observed.used, 0);
    assert_eq!(observed.available, 2);
    assert_eq!(observed.window_index, 0);
    assert_eq!(observed.window_ns, WINDOW_NS);
    assert_eq!(observed.window_remaining_ns, WINDOW_NS - 1);
    assert_eq!(observed.policy_version, 0);
    assert_eq!(observed.policy_until_ns, 0);
    assert!(observed.healthy);
    assert_eq!(
        (
            observed.occupied,
            observed.live,
            observed.queued,
            observed.unknown
        ),
        (0, 0, 0, 0)
    );
    assert!(!observed.policy_pending);
    assert!(!observed.change_blocked);

    // Exact generation binding: old generations and unknown groups are Stale.
    for stale in [
        GroupKey {
            boot: BOOT + 1,
            ..key()
        },
        GroupKey {
            executor: EXECUTOR + 1,
            ..key()
        },
        GroupKey {
            group: Identity {
                id: GROUP.id,
                generation: GROUP.generation + 1,
            },
            ..key()
        },
        GroupKey {
            group: Identity {
                id: GROUP.id + 1,
                ..GROUP
            },
            ..key()
        },
    ] {
        assert_eq!(
            owner.observe_group(stale, 1),
            Err(Error::Stale),
            "{stale:?}"
        );
    }
    // Zero generation fields are invalid, not a wildcard.
    assert_eq!(
        owner.observe_group(GroupKey { boot: 0, ..key() }, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        owner.observe_group(
            GroupKey {
                executor: 0,
                ..key()
            },
            1
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        owner.observe_group(
            GroupKey {
                group: Identity {
                    id: 0,
                    generation: 1
                },
                ..key()
            },
            1
        ),
        Err(Error::Denied)
    );
    // Zero and regressing clocks fail closed instead of reporting a window.
    assert_eq!(owner.observe_group(key(), 0), Err(Error::Clock));
    assert_eq!(
        owner.submit(request(GROUP, 1), 10, |_| Ok(())),
        Ok(State::Queued)
    );
    assert_eq!(owner.observe_group(key(), 9), Err(Error::Clock));
}

#[test]
fn non_default_window_and_accepted_policy_are_observed_from_live_state() {
    let window = 50_000_000u64;
    let mut limits = compact();
    limits.window_ns = window;
    limits.default_group_tokens = 4;
    let mut owner = owner_with(limits);

    let base = owner.observe_group(key(), 1).unwrap();
    assert_eq!(
        (base.limit, base.default_limit, base.used, base.available),
        (4, 4, 0, 4)
    );
    assert_eq!(
        (base.window_index, base.window_ns, base.window_remaining_ns),
        (0, window, window - 1)
    );

    let _ = start_created(&mut owner, GROUP, 1, 1);
    let _ = start_created(&mut owner, GROUP, 2, 1);
    let used = owner.observe_group(key(), 2).unwrap();
    assert_eq!(
        (used.used, used.available, used.live, used.occupied),
        (2, 2, 2, 2)
    );
    assert!(used.healthy);

    // A new window refills creation tokens but does not clear live threads.
    let rolled = owner.observe_group(key(), window).unwrap();
    assert_eq!(
        (
            rolled.window_index,
            rolled.used,
            rolled.available,
            rolled.live
        ),
        (1, 0, 4, 2)
    );
    assert_eq!(rolled.window_remaining_ns, window);

    let until = window + 1_000_000_000;
    let work = spawn_work(&[8, 0], 1, 1);
    assert_eq!(owner.accept(&work, 0, until, window, || Ok(())), Ok(()));
    let pending = owner.observe_group(key(), window + 1).unwrap();
    assert_eq!(
        (
            pending.limit,
            pending.default_limit,
            pending.used,
            pending.available
        ),
        (8, 4, 0, 8)
    );
    assert_eq!(pending.policy_version, 1);
    assert_eq!(pending.policy_until_ns, until);
    assert!(pending.policy_pending);
    assert!(pending.change_blocked);
    // The owner's raw stored version exists while the accepted effect is
    // still pending; origination refuses to guess a candidate set.
    assert_eq!(owner.version(GROUP), Ok(1));
    assert_eq!(
        Origin::capture(&owner, target(), window + 1),
        Err(Error::Busy)
    );

    // Expire without effect and retire the accepted work. The profile default
    // is observed again and policy_version is 0 while the raw stored version
    // is still 1: the observation reports the effective live policy, not a
    // hardcoded constant.
    assert_eq!(owner.expire(GROUP, until, || Ok(())), Ok(()));
    let mut out = [0u8; MAX_APPLY_REPORT_BYTES];
    let n = owner.report(GROUP, &mut out).unwrap();
    owner.retire(GROUP, &out[..n], || Ok(())).unwrap();
    let expired = owner.observe_group(key(), until).unwrap();
    assert_eq!(
        (
            expired.limit,
            expired.default_limit,
            expired.used,
            expired.available
        ),
        (4, 4, 0, 4)
    );
    assert_eq!(expired.policy_version, 0);
    assert_eq!(expired.policy_until_ns, until);
    assert!(!expired.policy_pending);
    assert!(!expired.change_blocked);
    assert_eq!(owner.version(GROUP), Ok(1));

    let origin = Origin::capture(&owner, target(), until).unwrap();
    assert_eq!(origin.current(), ActionV2::SpawnTokens(4));
    assert_eq!(origin.used(), Some(0));
    assert_eq!(origin.candidates(), ActionV2::values(DOMAIN).unwrap());
}

#[test]
fn accepted_policy_change_observes_cooldown_expiry_and_origin_candidates() {
    let mut owner = owner_with(compact());
    let t0 = 100u64;
    let until = 1_000_000_000u64;
    let work = spawn_work(&[4, 0], 1, 1);
    assert_eq!(owner.accept(&work, 0, until, t0, || Ok(())), Ok(()));
    let _ = start_created(&mut owner, GROUP, 1, t0 + 1);
    let mut out = [0u8; MAX_APPLY_REPORT_BYTES];
    let n = owner.report(GROUP, &mut out).unwrap();
    owner.retire(GROUP, &out[..n], || Ok(())).unwrap();

    let cooling = owner.observe_group(key(), t0 + 2).unwrap();
    assert_eq!(
        (
            cooling.limit,
            cooling.used,
            cooling.available,
            cooling.policy_version
        ),
        (4, 1, 3, 1)
    );
    assert!(cooling.change_blocked);
    assert!(!cooling.policy_pending);
    let origin = Origin::capture(&owner, target(), t0 + 2).unwrap();
    assert_eq!(origin.candidates(), &[ActionV2::SpawnTokens(4)]);
    for &value in ActionV2::values(DOMAIN).unwrap() {
        let ActionV2::SpawnTokens(limit) = value else {
            unreachable!()
        };
        assert_eq!(origin.permits(value), owner.legal(GROUP, limit, t0 + 2));
    }

    // A same-value renewal is accepted while the change cooldown is active;
    // it is not a change, so it resets no cooldown and keeps the live tier.
    let renewal = spawn_work(&[4, 0], 2, 2);
    assert_eq!(owner.accept(&renewal, 1, until, t0 + 2, || Ok(())), Ok(()));
    let _ = start_created(&mut owner, GROUP, 2, t0 + 2);
    let n = owner.report(GROUP, &mut out).unwrap();
    owner.retire(GROUP, &out[..n], || Ok(())).unwrap();
    let renewed = owner.observe_group(key(), t0 + 3).unwrap();
    assert_eq!(
        (renewed.limit, renewed.used, renewed.policy_version),
        (4, 2, 2)
    );
    assert!(renewed.change_blocked);
    assert_eq!(
        Origin::capture(&owner, target(), t0 + 3)
            .unwrap()
            .candidates(),
        &[ActionV2::SpawnTokens(4)]
    );

    // The cooldown opens at exactly one configured window; the token window
    // also rolls over, so used resets and all schema tiers are admissible.
    let open_at = t0 + WINDOW_NS;
    let open = owner.observe_group(key(), open_at).unwrap();
    assert_eq!(
        (open.window_index, open.used, open.available, open.limit),
        (1, 0, 4, 4)
    );
    assert!(!open.change_blocked);
    assert_eq!(open.policy_version, 2);
    let origin = Origin::capture(&owner, target(), open_at).unwrap();
    assert_eq!(origin.candidates(), ActionV2::values(DOMAIN).unwrap());
    for &value in ActionV2::values(DOMAIN).unwrap() {
        let ActionV2::SpawnTokens(limit) = value else {
            unreachable!()
        };
        assert_eq!(origin.permits(value), owner.legal(GROUP, limit, open_at));
    }

    // At expiry the effective version returns to 0 and the profile default
    // limit is observed; the raw stored version stays 2.
    let expired = owner.observe_group(key(), until).unwrap();
    assert_eq!((expired.limit, expired.policy_version), (2, 0));
    assert_eq!(expired.policy_until_ns, until);
    assert_eq!(owner.version(GROUP), Ok(2));
    let origin = Origin::capture(&owner, target(), until).unwrap();
    assert_eq!(origin.current(), ActionV2::SpawnTokens(2));
    assert_eq!(origin.candidates(), ActionV2::values(DOMAIN).unwrap());
}

#[test]
fn rolling_change_limit_blocks_only_changed_tiers() {
    // Short windows let the per-window cooldown pass while four changes stay
    // inside the independent one-second rolling change window.
    let mut limits = compact();
    limits.window_ns = 10_000_000;
    let mut owner = owner_with(limits);
    let until = 2_000_000_000u64;
    let mut out = [0u8; MAX_APPLY_REPORT_BYTES];
    let schedule = [
        (1u64, 4u16),
        (10_000_001, 8),
        (20_000_002, 4),
        (30_000_003, 8),
    ];
    for (i, &(at, limit)) in schedule.iter().enumerate() {
        let payload = limit.to_le_bytes();
        let work = spawn_work(&payload, i as u64 + 1, i as u64 + 1);
        assert_eq!(owner.accept(&work, i as u64, until, at, || Ok(())), Ok(()));
        let _ = start_created(&mut owner, GROUP, i as u64 + 1, at);
        let n = owner.report(GROUP, &mut out).unwrap();
        owner.retire(GROUP, &out[..n], || Ok(())).unwrap();
    }

    let blocked_at = 40_000_004u64;
    let blocked = owner.observe_group(key(), blocked_at).unwrap();
    assert_eq!(
        (blocked.limit, blocked.policy_version, blocked.used),
        (8, 4, 0)
    );
    assert!(blocked.change_blocked);
    let origin = Origin::capture(&owner, target(), blocked_at).unwrap();
    assert_eq!(origin.candidates(), &[ActionV2::SpawnTokens(8)]);
    for &value in ActionV2::values(DOMAIN).unwrap() {
        let ActionV2::SpawnTokens(limit) = value else {
            unreachable!()
        };
        assert_eq!(origin.permits(value), owner.legal(GROUP, limit, blocked_at));
    }

    // One second after the first change leaves only three changes in the
    // rolling window, so changed tiers become admissible again.
    let reopened_at = 1_000_000_010u64;
    let reopened = owner.observe_group(key(), reopened_at).unwrap();
    assert_eq!(
        (reopened.limit, reopened.policy_version, reopened.used),
        (8, 4, 0)
    );
    assert!(!reopened.change_blocked);
    assert_eq!(
        Origin::capture(&owner, target(), reopened_at)
            .unwrap()
            .candidates(),
        ActionV2::values(DOMAIN).unwrap()
    );
}

#[test]
fn unknown_effect_rejects_only_its_group_origin_until_reconciled() {
    let mut owner = owner_with(compact());
    owner.register_group(OTHER_GROUP, || Ok(())).unwrap();
    assert_eq!(
        owner.submit(request(GROUP, 1), 1, |_| Ok(())),
        Ok(State::Queued)
    );
    let started = owner.start_one(1, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(started.request, request(GROUP, 1));
    assert_eq!(
        owner.submit(request(OTHER_GROUP, 2), 1, |_| Ok(())),
        Ok(State::Queued)
    );

    let unknown = owner.observe_group(key(), 1).unwrap();
    assert_eq!((unknown.unknown, unknown.live, unknown.occupied), (1, 0, 1));
    assert_eq!((unknown.used, unknown.available), (1, 1));
    assert!(!unknown.healthy);
    assert_eq!(Origin::capture(&owner, target(), 1), Err(Error::NotReady));

    // Health is bound to the exact target group: queued work in another group
    // does not make this group's state uncertain.
    let other_key = GroupKey {
        group: OTHER_GROUP,
        ..key()
    };
    let other = owner.observe_group(other_key, 1).unwrap();
    assert!(other.healthy);
    assert_eq!((other.unknown, other.queued, other.used), (0, 1, 0));
    let other_target = Target::new(BOOT, EXECUTOR, OTHER_GROUP);
    let origin = Origin::capture(&owner, other_target, 1).unwrap();
    assert_eq!(origin.candidates(), ActionV2::values(DOMAIN).unwrap());

    // Remove the unrelated queued request so the next start belongs to GROUP.
    assert_eq!(owner.cancel_queued(CALLER, 2, 1, |_| Ok(())), Ok(()));
    // Reconcile the UNKNOWN effect: the group becomes healthy and the
    // capacity floor uses the real consumed token count.
    assert_eq!(
        owner.reconcile(
            CALLER,
            1,
            Completion {
                outcome: Outcome::Created(task(1)),
                completed_ns: 1,
            },
            1,
            |_, _, _, _| Ok(())
        ),
        Ok(State::Created(task(1)))
    );
    let reconciled = owner.observe_group(key(), 1).unwrap();
    assert!(reconciled.healthy);
    assert_eq!(
        (reconciled.live, reconciled.unknown, reconciled.used),
        (1, 0, 1)
    );
    let _ = start_created(&mut owner, GROUP, 3, 1);
    let used_two = owner.observe_group(key(), 1).unwrap();
    assert_eq!(
        (
            used_two.used,
            used_two.available,
            used_two.live,
            used_two.healthy
        ),
        (2, 0, 2, true)
    );
    let origin = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(
        origin.candidates(),
        &[
            ActionV2::SpawnTokens(2),
            ActionV2::SpawnTokens(4),
            ActionV2::SpawnTokens(8)
        ]
    );
}

#[test]
fn schema_tiers_are_filtered_by_real_used_capacity() {
    let mut limits = compact();
    limits.default_group_tokens = 8;
    let mut owner = owner_with(limits);

    let origin = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(origin.domain(), 2);
    assert_eq!(origin.target(), target());
    assert_eq!(origin.target().domain(), DOMAIN);
    assert_eq!(origin.current(), ActionV2::SpawnTokens(8));
    assert_eq!(origin.used(), Some(0));
    assert_eq!(origin.healthy(), Some(true));
    let schema = ActionV2::values(DOMAIN).unwrap();
    assert_eq!(schema.len(), MAX_CANDIDATES);
    assert_eq!(origin.candidates(), schema);
    assert!(schema.iter().all(|v| matches!(v, ActionV2::SpawnTokens(_))));
    for &value in schema {
        assert!(origin.permits(value));
        let ActionV2::SpawnTokens(limit) = value else {
            unreachable!()
        };
        let mut payload = [0u8; 6];
        let length = value.encode(DOMAIN, &mut payload).unwrap();
        assert_eq!(length, 2);
        assert_eq!(&payload[..2], &limit.to_le_bytes());
        assert_eq!(ActionV2::decode(DOMAIN, 1, &payload[..length]), Ok(value));
    }
    // Values outside the registered D02 tier inventory are never admitted.
    for unknown in [
        ActionV2::GroupWeight(1),
        ActionV2::GroupWeight(2),
        ActionV2::SpawnTokens(0),
        ActionV2::SpawnTokens(3),
        ActionV2::SpawnTokens(16),
    ] {
        assert!(!origin.permits(unknown), "{unknown:?}");
    }

    for id in 1..=2u64 {
        let _ = start_created(&mut owner, GROUP, id, 1);
    }
    let origin = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(origin.observation().used, 2);
    assert_eq!(origin.observation().available, 6);
    assert_eq!(origin.used(), Some(2));
    assert_eq!(
        origin.candidates(),
        &[
            ActionV2::SpawnTokens(2),
            ActionV2::SpawnTokens(4),
            ActionV2::SpawnTokens(8)
        ]
    );

    for id in 3..=5u64 {
        let _ = start_created(&mut owner, GROUP, id, 1);
    }
    let origin = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(
        (origin.observation().used, origin.observation().available),
        (5, 3)
    );
    assert_eq!(origin.candidates(), &[ActionV2::SpawnTokens(8)]);

    for id in 6..=8u64 {
        let _ = start_created(&mut owner, GROUP, id, 1);
    }
    let full = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(
        (
            full.observation().used,
            full.observation().available,
            full.observation().live,
            full.observation().occupied
        ),
        (8, 0, 8, 8)
    );
    assert!(full.observation().healthy);
    assert_eq!(full.candidates(), &[ActionV2::SpawnTokens(8)]);

    // Window rollover restores the full observable token capacity without
    // clearing occupied threads.
    let rolled = Origin::capture(&owner, target(), WINDOW_NS).unwrap();
    assert_eq!(
        (
            rolled.observation().window_index,
            rolled.observation().used,
            rolled.observation().available,
            rolled.observation().live
        ),
        (1, 0, 8, 8)
    );
    assert_eq!(rolled.candidates(), schema);
}

#[test]
fn old_generations_pending_work_invalid_targets_and_unknown_are_rejected() {
    // Unbound owner: capture is NotReady.
    assert_eq!(
        Origin::capture(&Owner::empty(), target(), 1),
        Err(Error::NotReady)
    );
    let mut owner = owner_with(compact());
    // Invalid target keys are Denied before any observation is fabricated.
    assert_eq!(
        Origin::capture(&owner, Target::new(0, EXECUTOR, GROUP), 1),
        Err(Error::Denied)
    );
    assert_eq!(
        Origin::capture(&owner, Target::new(BOOT, 0, GROUP), 1),
        Err(Error::Denied)
    );
    assert_eq!(
        Origin::capture(
            &owner,
            Target::new(
                BOOT,
                EXECUTOR,
                Identity {
                    id: 0,
                    generation: 1
                }
            ),
            1
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        Origin::capture(
            &owner,
            Target::new(
                BOOT,
                EXECUTOR,
                Identity {
                    id: GROUP.id,
                    generation: 0
                }
            ),
            1
        ),
        Err(Error::Denied)
    );
    // Old or unknown generations are Stale, never a reused target.
    for stale in [
        Target::new(BOOT + 1, EXECUTOR, GROUP),
        Target::new(BOOT, EXECUTOR + 1, GROUP),
        Target::new(
            BOOT,
            EXECUTOR,
            Identity {
                id: GROUP.id,
                generation: GROUP.generation + 1,
            },
        ),
        Target::new(
            BOOT,
            EXECUTOR,
            Identity {
                id: GROUP.id + 1,
                generation: GROUP.generation,
            },
        ),
    ] {
        assert_eq!(
            Origin::capture(&owner, stale, 1),
            Err(Error::Stale),
            "{stale:?}"
        );
    }

    // Pending accepted policy effect blocks every origin until terminal custody.
    let work = spawn_work(&[4, 0], 1, 1);
    assert_eq!(
        owner.accept(&work, 0, 1_000_000_000, 100, || Ok(())),
        Ok(())
    );
    assert_eq!(Origin::capture(&owner, target(), 100), Err(Error::Busy));

    // An UNKNOWN creation effect makes the exact group unhealthy and rejects
    // origin rather than treating unknown occupancy as zero.
    let mut other = owner_with(compact());
    assert_eq!(
        other.submit(request(GROUP, 1), 1, |_| Ok(())),
        Ok(State::Queued)
    );
    assert!(other.start_one(1, 0, |_| Ok(())).unwrap().is_some());
    assert_eq!(Origin::capture(&other, target(), 1), Err(Error::NotReady));
}

#[test]
fn origin_revalidation_rejects_moved_state_and_old_generation() {
    let mut limits = compact();
    limits.default_group_tokens = 8;
    let mut owner = owner_with(limits);
    let origin = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(origin.revalidate(&owner, 1), Ok(()));

    // A captured origin is stale as soon as its observation moves: a start
    // consumes a token, and a window rollover resets usage.
    let _ = start_created(&mut owner, GROUP, 1, 1);
    assert_eq!(origin.revalidate(&owner, 1), Err(Error::Stale));
    let fresh = Origin::capture(&owner, target(), 1).unwrap();
    assert_eq!(fresh.revalidate(&owner, 1), Ok(()));
    assert_eq!(fresh.revalidate(&owner, WINDOW_NS), Err(Error::Stale));

    // A newer owner/task-group generation cannot reuse the old origin.
    let mut newer = Owner::with_limits(limits).unwrap();
    newer.bind(2, 2, || Ok(())).unwrap();
    newer
        .register_group(
            Identity {
                id: GROUP.id,
                generation: 2,
            },
            || Ok(()),
        )
        .unwrap();
    assert_eq!(fresh.revalidate(&newer, 1), Err(Error::Stale));
    let newer_target = Target::new(
        2,
        2,
        Identity {
            id: GROUP.id,
            generation: 2,
        },
    );
    assert!(Origin::capture(&newer, newer_target, 1).is_ok());
    assert_eq!(Origin::capture(&newer, target(), 1), Err(Error::Stale));
}
