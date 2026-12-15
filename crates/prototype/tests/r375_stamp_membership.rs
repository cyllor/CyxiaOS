use cyxia_prototype::{
    domains::{Action, Error, ObjectKey, PolicyStamp, WINDOW_NS},
    features::RawFeatures,
    policy::{Candidate, CandidateSet, ModelBinding, Publisher, Registry, Snapshot},
    policy_wire::{Decision, Envelope},
};

const SNAPSHOT: u64 = 123_000_000;

fn setup() -> (Registry, Decision) {
    let publisher = Publisher {
        object: ObjectKey {
            id: 1,
            generation: 1,
        },
        controller_epoch: 2,
    };
    let model = ModelBinding {
        generation: 3,
        model_hash: [4; 32],
        schema_hash: [5; 32],
    };
    let mut registry = Registry::new(6, publisher, model).unwrap();
    let action = Action::CpuWeight(2);
    let set = CandidateSet::new(
        Snapshot {
            sequence: 1,
            taken_ns: SNAPSHOT,
            ledger_generation: 7,
            core_generation: 8,
        },
        ObjectKey {
            id: 9,
            generation: 10,
        },
        model,
        &[Candidate {
            action,
            features: RawFeatures::default(),
        }],
        Some(action),
    )
    .unwrap();
    registry.register(publisher, &set).unwrap();
    let decision = Decision {
        action,
        candidate_index: 0,
        envelope: Envelope {
            controller_epoch: publisher.controller_epoch,
            decision_seq: 1,
            snapshot_seq: set.snapshot.sequence,
            target: set.target,
            ledger_generation: set.snapshot.ledger_generation,
            core_generation: set.snapshot.core_generation,
            expires_local_ns: SNAPSHOT + WINDOW_NS,
            model_hash: model.model_hash,
            candidate_set_hash: set.hash(),
        },
    };
    (registry, decision)
}

#[test]
fn exact_registered_action_stamp_preserves_original_lifetime() {
    let (registry, decision) = setup();
    assert_eq!(
        registry.stamp(decision, 11, SNAPSHOT + 1),
        PolicyStamp::for_action(decision.action, 11, SNAPSHOT, SNAPSHOT + 1)
    );
}

#[test]
fn changed_local_action_cannot_borrow_registration() {
    let (registry, mut decision) = setup();
    decision.action = Action::CpuWeight(3);
    assert_eq!(
        registry.stamp(decision, 11, SNAPSHOT + 1),
        Err(Error::Conflict)
    );
}

#[test]
fn retired_placement_cannot_borrow_local_registration() {
    let (registry, mut decision) = setup();
    decision.action = Action::Placement(2);
    assert_eq!(
        registry.stamp(decision, 11, SNAPSHOT + 1),
        Err(Error::Conflict)
    );
}

#[test]
fn retired_offer_cannot_borrow_local_registration() {
    let (registry, mut decision) = setup();
    decision.action = Action::OfferCpu(1000);
    assert_eq!(
        registry.stamp(decision, 11, SNAPSHOT + 1),
        Err(Error::Conflict)
    );
}

#[test]
fn invalid_candidate_index_cannot_borrow_registration() {
    let (registry, mut decision) = setup();
    decision.candidate_index = 1;
    assert_eq!(
        registry.stamp(decision, 11, SNAPSHOT + 1),
        Err(Error::Conflict)
    );
}

#[test]
fn historical_action_stamp_interpretation_remains_available() {
    for action in [Action::Placement(2), Action::OfferCpu(1000)] {
        let stamp = PolicyStamp::for_action(action, 11, SNAPSHOT, SNAPSHOT + 1).unwrap();
        assert_eq!(stamp.validate_action(action), Ok(()));
        assert_eq!(stamp.accepts_action(action, stamp, u64::MAX), Ok(()));
    }
}
