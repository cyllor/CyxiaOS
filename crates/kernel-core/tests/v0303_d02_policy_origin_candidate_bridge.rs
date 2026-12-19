//! The D02 policy origin feeds the existing protected candidate registry:
//! schema tiers, real used/healthy raw fields and the generation-bound target
//! are bound into one frozen candidate set without a new wire format.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    action_schema_v2::ActionV2,
    candidate_registry_v0199::{CatalogEntry, PreparedCandidates},
    d02_owner_v0199::{Completion, D02Limits, Outcome, Owner, Request, State, WINDOW_NS},
    d02_policy_origin::{DOMAIN, Origin, Target},
    snapshot_store_v3::{DomainObservation, SnapshotStore, Target as SnapshotTarget},
};

const BOOT: u64 = 1;
const CALLER: Identity = Identity {
    id: 21,
    generation: 1,
};
const GROUP: Identity = Identity {
    id: 20,
    generation: 1,
};
const PACKAGE: Identity = Identity {
    id: 1,
    generation: 1,
};

fn request(id: u64) -> Request {
    Request {
        caller: CALLER,
        request_id: id,
        package: PACKAGE,
        group: GROUP,
        digest: [3; 32],
    }
}

fn task(id: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation: 1,
    }
}

fn start_created(owner: &mut Owner, id: u64, now: u64) {
    assert_eq!(
        owner.submit(request(id), now, |_| Ok(())),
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
}

#[test]
fn d02_origin_feeds_frozen_candidates_with_real_used_and_healthy_fields() {
    let limits = D02Limits {
        window_ns: WINDOW_NS,
        max_threads: 8,
        max_pending: 8,
        max_groups: 4,
        max_group_threads: 8,
        max_retained_receipts: 16,
        max_history_callers: 4,
        max_retired_task_identities: 4,
        default_group_tokens: 4,
    };
    assert_eq!(limits.validate(), Ok(()));
    let mut owner = Owner::with_limits(limits).unwrap();
    owner.bind(BOOT, BOOT, || Ok(())).unwrap();
    owner.register_group(GROUP, || Ok(())).unwrap();
    start_created(&mut owner, 1, 1);
    start_created(&mut owner, 2, 1);

    let origin = Origin::capture(&owner, Target::new(BOOT, BOOT, GROUP), 1).unwrap();
    assert_eq!(origin.current(), ActionV2::SpawnTokens(4));
    assert_eq!(origin.used(), Some(2));
    assert_eq!(origin.healthy(), Some(true));
    assert_eq!(
        origin.candidates(),
        &[
            ActionV2::SpawnTokens(2),
            ActionV2::SpawnTokens(4),
            ActionV2::SpawnTokens(8)
        ]
    );

    let mut store = SnapshotStore::new(BOOT).unwrap();
    let snapshot_target = SnapshotTarget {
        domain: DOMAIN,
        object: GROUP,
        owner: Identity {
            id: 1,
            generation: BOOT,
        },
    };
    store
        .register_target(snapshot_target, |actual| {
            if actual == snapshot_target {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        })
        .unwrap();
    // The existing D02 domain observation fields come from the live owner and
    // stay unchanged; the typed origin only adds candidate inputs.
    let fields = owner.observation(GROUP, 0, 1).unwrap();
    assert_eq!(fields, [None, Some(2), None, Some(0)]);
    let observation = DomainObservation {
        target: snapshot_target,
        fields,
    };
    let prepare = || {
        store
            .prepare_single_capture(1, 1, 1, [None; 8], &observation, |row| {
                if row.target == snapshot_target && row.fields == fields {
                    Ok(())
                } else {
                    Err(Error::Denied)
                }
            })
            .unwrap()
    };

    let values = ActionV2::values(DOMAIN).unwrap();
    let catalog: [CatalogEntry; 4] = core::array::from_fn(|i| CatalogEntry {
        ordinal: 10 + i as u16,
        value: values[i],
    });
    let digest = [0x5a; 32];
    let draft = PreparedCandidates::derive(
        prepare(),
        &catalog,
        digest,
        origin.current(),
        origin.used(),
        origin.healthy(),
        false,
        |entries, actual| {
            if entries == catalog && actual == digest {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        },
        |value| Ok(origin.permits(value)),
    )
    .unwrap();
    let (prepared, frozen) = draft.finish();

    // Only the schema tiers surviving the origin's real capacity/health/change
    // constraints are bound: SpawnTokens(1) is filtered because used == 2.
    assert_eq!(frozen.ordinals(), &[11, 12, 13]);
    // Raw rule fields: domain f0..f3, current action ordinal, real used, real
    // healthy flag. None of the D02 inputs are absent or hardcoded.
    assert_eq!(
        frozen.rule_fields(),
        [None, Some(2), None, Some(0), Some(12), Some(2), Some(1)]
    );
    let snapshot = frozen.snapshot();
    assert_eq!(*prepared.row(), snapshot);
    assert_eq!(snapshot.domain, 2);
    assert_eq!(
        (snapshot.target_id, snapshot.target_generation),
        (GROUP.id, GROUP.generation)
    );
    assert_eq!(snapshot.fields[8..], fields);

    let view = frozen.view();
    let first = view.selected(0).unwrap();
    assert_eq!(first.domain_id, 2);
    assert_eq!(first.target, GROUP);
    assert_eq!(first.candidate_set_hash, frozen.digest());
    assert_ne!(frozen.digest(), digest);
    assert_eq!(first.static_ordinals, &[11, 12, 13]);
    assert_eq!(first.action_payload, &[2, 0]);
    assert_eq!(view.selected(1).unwrap().action_payload, &[4, 0]);
    assert_eq!(view.selected(2).unwrap().action_payload, &[8, 0]);
    assert!(view.selected(3).is_err());

    // A foreign-domain catalog (D01 GroupWeight tiers) is not a valid D02
    // origin: the candidate bridge rejects it instead of binding wrong bytes.
    let wrong_values = ActionV2::values(1).unwrap();
    let wrong: [CatalogEntry; 4] = core::array::from_fn(|i| CatalogEntry {
        ordinal: 10 + i as u16,
        value: wrong_values[i],
    });
    assert_eq!(
        PreparedCandidates::derive(
            prepare(),
            &wrong,
            digest,
            origin.current(),
            origin.used(),
            origin.healthy(),
            false,
            |_, _| Ok(()),
            |value| Ok(origin.permits(value)),
        )
        .err(),
        Some(Error::Denied)
    );

    // A current value outside the versioned D02 tier inventory is rejected.
    assert_eq!(
        PreparedCandidates::derive(
            prepare(),
            &catalog,
            digest,
            ActionV2::SpawnTokens(3),
            origin.used(),
            origin.healthy(),
            false,
            |_, _| Ok(()),
            |value| Ok(origin.permits(value)),
        )
        .err(),
        Some(Error::Invalid)
    );
}
