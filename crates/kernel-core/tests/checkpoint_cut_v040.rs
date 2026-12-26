//! Host tests for the unlinked F06 cut/replay candidate model.
//!
//! These are pure host-model tests, not native/G1/TestRegistry evidence and
//! not an F06 gate. Nothing in the default build calls the model.

use cyxia_kernel_core::security::checkpoint_cut_v040::{
    CHECKPOINT_CUT_MODEL_VERSION, CUT_MAX_EDGES, CUT_MAX_OBLIGATIONS, CUT_MAX_OWNERS, CutCollector,
    CutDecision, CutDenial, CutEdge, CutManifest, CutObligation, CutParticipant, CutPending,
    DependencyNotification, EffectState, OwnerCut, REPLAY_MAX_EFFECTS, REPLAY_MAX_INPUTS,
    RecordedEffect, ReplayDenial, ReplayDomain, ReplayEffect, ReplayInput, ReplayInputKind,
    ReplayManifest,
};

const EPOCH: u64 = 11;

fn participant(owner: u64, generation: u64, required_admitted: u64) -> CutParticipant {
    CutParticipant {
        owner,
        generation,
        required_admitted,
    }
}

fn closed(owner: u64, generation: u64, seq: u64) -> OwnerCut {
    OwnerCut {
        owner,
        generation,
        admitted: seq,
        completed: seq,
        delivered: seq,
        acknowledged: seq,
    }
}

fn two_owner_cut() -> CutCollector {
    CutCollector::new(EPOCH, &[participant(1, 3, 5), participant(2, 4, 7)]).unwrap()
}

fn committed(decision: CutDecision) -> CutManifest {
    match decision {
        CutDecision::Committed(manifest) => manifest,
        other => panic!("expected Committed, got {other:?}"),
    }
}

fn simple_manifest() -> CutManifest {
    let mut cut = CutCollector::new(EPOCH, &[participant(1, 2, 3)]).unwrap();
    cut.collect(closed(1, 2, 3)).unwrap();
    committed(cut.try_commit())
}

#[test]
fn two_owner_cut_waits_for_all_watermarks_and_then_commits() {
    let mut cut = two_owner_cut();
    assert_eq!(CHECKPOINT_CUT_MODEL_VERSION, 1);
    assert!(!cut.is_published());
    assert!(cut.manifest().is_none());

    cut.collect(closed(1, 3, 5)).unwrap();
    assert_eq!(
        cut.try_commit(),
        CutDecision::Pending(CutPending::MissingOwner)
    );
    assert!(!cut.is_published());
    assert!(cut.manifest().is_none());

    cut.collect(closed(2, 4, 6)).unwrap();
    assert_eq!(
        cut.try_commit(),
        CutDecision::Pending(CutPending::AdmissionBelowTarget)
    );
    assert!(!cut.is_published());
    assert!(cut.manifest().is_none());

    cut.collect(closed(2, 4, 7)).unwrap();
    let manifest = committed(cut.try_commit());
    assert_eq!(manifest.cut_epoch(), EPOCH);
    assert_eq!(manifest.owner_count(), 2);
    assert_eq!(manifest.owners(), &[closed(1, 3, 5), closed(2, 4, 7)]);
    assert_eq!(manifest.edges().len(), 0);
    assert_eq!(manifest.obligations().len(), 0);
    assert!(!manifest.has_unknown_effects());
    assert!(cut.is_published());
    assert_eq!(cut.manifest(), Some(&manifest));
}

#[test]
fn unclosed_watermarks_are_pending_and_never_publish() {
    let mut cut = CutCollector::new(EPOCH, &[participant(1, 2, 4)]).unwrap();

    cut.collect(OwnerCut {
        owner: 1,
        generation: 2,
        admitted: 4,
        completed: 3,
        delivered: 3,
        acknowledged: 3,
    })
    .unwrap();
    assert_eq!(
        cut.try_commit(),
        CutDecision::Pending(CutPending::CompletionPending)
    );

    cut.collect(OwnerCut {
        owner: 1,
        generation: 2,
        admitted: 4,
        completed: 4,
        delivered: 3,
        acknowledged: 3,
    })
    .unwrap();
    assert_eq!(
        cut.try_commit(),
        CutDecision::Pending(CutPending::DeliveryPending)
    );

    cut.collect(OwnerCut {
        owner: 1,
        generation: 2,
        admitted: 4,
        completed: 4,
        delivered: 4,
        acknowledged: 3,
    })
    .unwrap();
    assert_eq!(
        cut.try_commit(),
        CutDecision::Pending(CutPending::AckPending)
    );
    assert!(!cut.is_published());
    assert!(cut.manifest().is_none());

    // Watermarks may not regress, and the ACK/delivery chain must be ordered.
    assert_eq!(
        cut.collect(OwnerCut {
            owner: 1,
            generation: 2,
            admitted: 4,
            completed: 4,
            delivered: 4,
            acknowledged: 2,
        }),
        Err(CutDenial::WatermarkRegression)
    );
    assert_eq!(
        cut.collect(OwnerCut {
            owner: 1,
            generation: 2,
            admitted: 4,
            completed: 4,
            delivered: 5,
            acknowledged: 5,
        }),
        Err(CutDenial::WatermarkConflict)
    );

    cut.collect(OwnerCut {
        owner: 1,
        generation: 2,
        admitted: 4,
        completed: 4,
        delivered: 4,
        acknowledged: 4,
    })
    .unwrap();
    let manifest = committed(cut.try_commit());
    assert_eq!(manifest.owners(), &[closed(1, 2, 4)]);
}

#[test]
fn causal_gap_is_refused_and_no_manifest_is_published() {
    let mut cut = two_owner_cut();
    cut.collect(closed(1, 3, 5)).unwrap();
    cut.collect(closed(2, 4, 7)).unwrap();
    cut.add_edge(CutEdge {
        source_owner: 1,
        target_owner: 2,
        source_seq: 5,
        target_consumed_seq: 6,
        notify_key: 0x51,
    })
    .unwrap();

    assert_eq!(
        cut.try_commit(),
        CutDecision::Rejected(CutDenial::CausalGap)
    );
    assert!(!cut.is_published());
    assert!(cut.manifest().is_none());

    // An edge cannot name a source sequence past the certified admission.
    let mut ahead = two_owner_cut();
    ahead.collect(closed(1, 3, 5)).unwrap();
    ahead.collect(closed(2, 4, 7)).unwrap();
    ahead
        .add_edge(CutEdge {
            source_owner: 1,
            target_owner: 2,
            source_seq: 6,
            target_consumed_seq: 0,
            notify_key: 0x52,
        })
        .unwrap();
    assert_eq!(
        ahead.try_commit(),
        CutDecision::Rejected(CutDenial::CausalGap)
    );
    assert!(!ahead.is_published());
}

#[test]
fn stale_generation_duplicate_publish_and_old_epoch_are_stale() {
    let mut cut = CutCollector::new(EPOCH, &[participant(7, 10, 2)]).unwrap();
    assert_eq!(
        cut.collect(closed(7, 9, 2)),
        Err(CutDenial::StaleGeneration)
    );
    assert_eq!(
        cut.collect(closed(7, 11, 2)),
        Err(CutDenial::StaleGeneration)
    );
    assert!(!cut.is_published());

    cut.collect(closed(7, 10, 2)).unwrap();
    let manifest = committed(cut.try_commit());
    assert_eq!(
        cut.try_commit(),
        CutDecision::Rejected(CutDenial::StalePublication)
    );
    assert_eq!(
        cut.collect(closed(7, 10, 2)),
        Err(CutDenial::StalePublication)
    );
    assert_eq!(
        cut.add_obligation(CutObligation {
            owner: 7,
            key: 0x71,
            durable_ref: 0x72,
        }),
        Err(CutDenial::StalePublication)
    );

    let domain = ReplayDomain::isolated_read_only(3);
    assert_eq!(
        ReplayManifest::new(&manifest, EPOCH + 1, domain, &[], &[]).err(),
        Some(ReplayDenial::StalePublish)
    );
    assert_eq!(
        ReplayManifest::new(&manifest, EPOCH - 1, domain, &[], &[]).err(),
        Some(ReplayDenial::StalePublish)
    );
    assert!(ReplayManifest::new(&manifest, EPOCH, domain, &[], &[]).is_ok());
}

#[test]
fn unknown_effect_is_a_marked_limitation_and_replay_is_reconcile_only() {
    let mut cut = CutCollector::new(20, &[participant(1, 2, 3)]).unwrap();
    let obligation = CutObligation {
        owner: 1,
        key: 0xE1,
        durable_ref: 0xD1,
    };
    cut.add_obligation(obligation).unwrap();
    cut.collect(closed(1, 2, 3)).unwrap();
    let manifest = committed(cut.try_commit());

    assert!(manifest.has_unknown_effects());
    assert_eq!(manifest.obligations(), &[obligation]);

    let replay =
        ReplayManifest::new(&manifest, 20, ReplayDomain::isolated_read_only(9), &[], &[]).unwrap();
    assert_eq!(replay.obligations(), &[obligation]);
    assert_eq!(replay.effects().len(), 1);
    assert_eq!(replay.effects()[0].state, EffectState::Unknown);
    assert_eq!(replay.effects()[0].receipt_ref, 0xD1);

    // The marked limitation is never reissued; the original receipt alone is
    // exposed for reconciliation.
    assert_eq!(
        replay.replay_effect(0xE1),
        Err(ReplayDenial::UnknownEffectReconcileOnly)
    );
    let reconciled = replay.reconcile_unknown(0xE1).unwrap();
    assert_eq!(reconciled.key, 0xE1);
    assert_eq!(reconciled.original_ref, 0xD1);
    assert_eq!(replay.replay_effect(0xE2), Err(ReplayDenial::NotRecorded));
    assert_eq!(
        replay.reconcile_unknown(0xE2),
        Err(ReplayDenial::NotRecorded)
    );
    assert_eq!(replay.revived_capability(), None);
}

#[test]
fn completed_effect_is_never_redone_and_old_capability_is_not_revived() {
    let manifest = simple_manifest();
    let completed = RecordedEffect {
        key: 0xA1,
        receipt_ref: 0xB1,
    };
    let replay = ReplayManifest::new(
        &manifest,
        EPOCH,
        ReplayDomain::isolated_read_only(5),
        &[],
        &[completed],
    )
    .unwrap();

    assert_eq!(
        replay.effects(),
        &[ReplayEffect {
            key: 0xA1,
            state: EffectState::Completed,
            receipt_ref: 0xB1,
        }]
    );
    assert_eq!(
        replay.replay_effect(0xA1),
        Err(ReplayDenial::AlreadyCompleted)
    );
    assert_eq!(
        replay.reconcile_unknown(0xA1),
        Err(ReplayDenial::NotUnknownEffect)
    );
    assert_eq!(replay.revived_capability(), None);
    assert!(replay.domain().read_only);
}

#[test]
fn dependency_notification_is_emitted_only_once_and_only_when_unconsumed() {
    let mut cut = two_owner_cut();
    cut.add_edge(CutEdge {
        source_owner: 1,
        target_owner: 2,
        source_seq: 5,
        target_consumed_seq: 4,
        notify_key: 0x61,
    })
    .unwrap();
    cut.add_edge(CutEdge {
        source_owner: 1,
        target_owner: 2,
        source_seq: 5,
        target_consumed_seq: 5,
        notify_key: 0x62,
    })
    .unwrap();
    cut.collect(closed(1, 3, 5)).unwrap();
    cut.collect(closed(2, 4, 7)).unwrap();
    let manifest = committed(cut.try_commit());
    assert_eq!(manifest.edges().len(), 2);

    let mut replay = ReplayManifest::new(
        &manifest,
        EPOCH,
        ReplayDomain::isolated_read_only(4),
        &[],
        &[],
    )
    .unwrap();
    let notification = replay.notify_dependency(0x61).unwrap();
    assert_eq!(
        notification,
        DependencyNotification {
            notify_key: 0x61,
            source_owner: 1,
            target_owner: 2,
            source_seq: 5,
        }
    );
    assert_eq!(replay.notification_count(), 1);
    assert_eq!(
        replay.notify_dependency(0x61),
        Err(ReplayDenial::AlreadyNotified)
    );
    assert_eq!(replay.notification_count(), 1);
    assert_eq!(
        replay.notify_dependency(0x62),
        Err(ReplayDenial::DependencyConsumed)
    );
    assert_eq!(
        replay.notify_dependency(0x63),
        Err(ReplayDenial::UnknownDependency)
    );
    assert_eq!(replay.notification_count(), 1);
}

#[test]
fn owner_count_and_capacity_bounds_are_refused() {
    let mut too_many = Vec::with_capacity(CUT_MAX_OWNERS + 1);
    for owner in 1..=(CUT_MAX_OWNERS as u64 + 1) {
        too_many.push(participant(owner, 1, 1));
    }
    assert_eq!(
        CutCollector::new(EPOCH, &too_many).err(),
        Some(CutDenial::Capacity)
    );
    assert_eq!(
        CutCollector::new(EPOCH, &[]).err(),
        Some(CutDenial::InvalidScope)
    );
    assert_eq!(
        CutCollector::new(EPOCH, &[participant(1, 1, 1), participant(1, 2, 1)]).err(),
        Some(CutDenial::DuplicateOwner)
    );
    assert_eq!(
        CutCollector::new(0, &[participant(1, 1, 1)]).err(),
        Some(CutDenial::InvalidScope)
    );

    let mut at_cap = Vec::with_capacity(CUT_MAX_OWNERS);
    for owner in 1..=CUT_MAX_OWNERS as u64 {
        at_cap.push(participant(owner, 1, 1));
    }
    let mut cut = CutCollector::new(EPOCH, &at_cap).unwrap();
    for index in 0..CUT_MAX_EDGES {
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 2,
            source_seq: 1,
            target_consumed_seq: 0,
            notify_key: 0x100 + index as u64,
        })
        .unwrap();
    }
    assert_eq!(
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 2,
            source_seq: 1,
            target_consumed_seq: 0,
            notify_key: 0x999,
        })
        .err(),
        Some(CutDenial::Capacity)
    );

    let mut obligations = CutCollector::new(EPOCH, &[participant(1, 1, 1)]).unwrap();
    for index in 0..CUT_MAX_OBLIGATIONS {
        obligations
            .add_obligation(CutObligation {
                owner: 1,
                key: 0x200 + index as u64,
                durable_ref: 0x300 + index as u64,
            })
            .unwrap();
    }
    assert_eq!(
        obligations
            .add_obligation(CutObligation {
                owner: 1,
                key: 0x999,
                durable_ref: 0x999,
            })
            .err(),
        Some(CutDenial::Capacity)
    );

    let manifest = simple_manifest();
    let many_inputs: Vec<ReplayInput> = (0..=REPLAY_MAX_INPUTS)
        .map(|index| ReplayInput {
            key: index as u64 + 1,
            kind: ReplayInputKind::Clock,
            model_version: 1,
            tool_version: 1,
            recorded: true,
        })
        .collect();
    assert_eq!(
        ReplayManifest::new(
            &manifest,
            EPOCH,
            ReplayDomain::isolated_read_only(1),
            &many_inputs,
            &[],
        )
        .err(),
        Some(ReplayDenial::Capacity)
    );
    let many_effects: Vec<RecordedEffect> = (0..=REPLAY_MAX_EFFECTS)
        .map(|index| RecordedEffect {
            key: index as u64 + 1,
            receipt_ref: index as u64 + 1,
        })
        .collect();
    assert_eq!(
        ReplayManifest::new(
            &manifest,
            EPOCH,
            ReplayDomain::isolated_read_only(1),
            &[],
            &many_effects,
        )
        .err(),
        Some(ReplayDenial::Capacity)
    );
}

#[test]
fn replay_inputs_are_recorded_and_read_only_domain_is_required() {
    let manifest = simple_manifest();
    let inputs = [
        ReplayInput {
            key: 1,
            kind: ReplayInputKind::Clock,
            model_version: 3,
            tool_version: 4,
            recorded: true,
        },
        ReplayInput {
            key: 2,
            kind: ReplayInputKind::ToolResponse,
            model_version: 3,
            tool_version: 4,
            recorded: false,
        },
    ];
    let replay = ReplayManifest::new(
        &manifest,
        EPOCH,
        ReplayDomain::isolated_read_only(7),
        &inputs,
        &[],
    )
    .unwrap();
    assert_eq!(replay.inputs().len(), 2);
    let read = replay.read_recorded_input(1).unwrap();
    assert_eq!(read.kind, ReplayInputKind::Clock);
    assert_eq!(read.model_version, 3);
    assert_eq!(read.tool_version, 4);
    assert_eq!(
        replay.read_recorded_input(2),
        Err(ReplayDenial::NotRecorded)
    );
    assert_eq!(
        replay.read_recorded_input(3),
        Err(ReplayDenial::NotRecorded)
    );

    assert_eq!(
        ReplayManifest::new(
            &manifest,
            EPOCH,
            ReplayDomain {
                id: 7,
                read_only: false,
            },
            &inputs,
            &[],
        )
        .err(),
        Some(ReplayDenial::DomainNotReadOnly)
    );
    assert_eq!(
        ReplayManifest::new(
            &manifest,
            EPOCH,
            ReplayDomain {
                id: 0,
                read_only: true,
            },
            &inputs,
            &[],
        )
        .err(),
        Some(ReplayDenial::Invalid)
    );
    let duplicated = [inputs[0], inputs[0]];
    assert_eq!(
        ReplayManifest::new(
            &manifest,
            EPOCH,
            ReplayDomain::isolated_read_only(7),
            &duplicated,
            &[],
        )
        .err(),
        Some(ReplayDenial::DuplicateKey)
    );
}

#[test]
fn malformed_edges_obligations_and_certificates_are_refused() {
    let mut cut = two_owner_cut();
    assert_eq!(cut.collect(closed(99, 1, 1)), Err(CutDenial::UnknownOwner));
    assert_eq!(
        cut.collect(OwnerCut {
            owner: 1,
            generation: 3,
            admitted: 2,
            completed: 3,
            delivered: 2,
            acknowledged: 2,
        }),
        Err(CutDenial::WatermarkConflict)
    );

    assert_eq!(
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 99,
            source_seq: 1,
            target_consumed_seq: 0,
            notify_key: 1,
        }),
        Err(CutDenial::UnknownOwner)
    );
    assert_eq!(
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 1,
            source_seq: 1,
            target_consumed_seq: 0,
            notify_key: 1,
        }),
        Err(CutDenial::InvalidEdge)
    );
    assert_eq!(
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 2,
            source_seq: 0,
            target_consumed_seq: 0,
            notify_key: 1,
        }),
        Err(CutDenial::InvalidEdge)
    );
    assert_eq!(
        cut.add_edge(CutEdge {
            source_owner: 1,
            target_owner: 2,
            source_seq: 1,
            target_consumed_seq: 0,
            notify_key: 0,
        }),
        Err(CutDenial::InvalidEdge)
    );

    let edge = CutEdge {
        source_owner: 1,
        target_owner: 2,
        source_seq: 1,
        target_consumed_seq: 0,
        notify_key: 0x44,
    };
    cut.add_edge(edge).unwrap();
    assert_eq!(cut.add_edge(edge), Err(CutDenial::DuplicateKey));
    assert_eq!(
        cut.add_obligation(CutObligation {
            owner: 1,
            key: 0x44,
            durable_ref: 7,
        }),
        Err(CutDenial::DuplicateKey)
    );
    assert_eq!(
        cut.add_obligation(CutObligation {
            owner: 99,
            key: 0x45,
            durable_ref: 7,
        }),
        Err(CutDenial::UnknownOwner)
    );
    assert_eq!(
        cut.add_obligation(CutObligation {
            owner: 1,
            key: 0,
            durable_ref: 7,
        }),
        Err(CutDenial::InvalidObligation)
    );
    assert_eq!(
        cut.add_obligation(CutObligation {
            owner: 1,
            key: 0x46,
            durable_ref: 0,
        }),
        Err(CutDenial::InvalidObligation)
    );

    assert_eq!(
        CutDenial::CausalGap.as_error(),
        cyxia_kernel_core::security::Error::Conflict
    );
    assert_eq!(
        CutDenial::StaleGeneration.as_error(),
        cyxia_kernel_core::security::Error::Stale
    );
    assert_eq!(
        CutDenial::Capacity.as_error(),
        cyxia_kernel_core::security::Error::Capacity
    );
    assert_eq!(
        ReplayDenial::StalePublish.as_error(),
        cyxia_kernel_core::security::Error::Stale
    );
    assert_eq!(
        ReplayDenial::UnknownEffectReconcileOnly.as_error(),
        cyxia_kernel_core::security::Error::Conflict
    );
}
