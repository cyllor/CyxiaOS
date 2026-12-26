//! Host tests for the unlinked F06 checkpoint-plan candidate model.
//!
//! These are pure host-model tests, not native/G1/TestRegistry evidence and
//! not an F06 gate. Nothing in the default build calls the model.

use cyxia_kernel_core::security::checkpoint_cut_v040::{
    CutCollector, CutDecision, CutManifest, CutObligation, CutParticipant, CutPending, OwnerCut,
};
use cyxia_kernel_core::security::checkpoint_plan_v040::{
    CHECKPOINT_MAX_OWNERS, CHECKPOINT_PLAN_MODEL_VERSION, CheckpointCommitRequest,
    CheckpointCoordinator, CheckpointPlanError, DispatchCloseProof, OwnerStopProof,
    PowerCheckpointPlan, PowerCheckpointRequest, PowerPath, RESTORE_ALL, RESTORE_FILE_ROOT,
    RESTORE_LOGICAL_STATE, RESTORE_MODEL_VERSION, RestoreAuthorization, RestorePlan, RestoreTarget,
    SuspendPlatformProof,
};

const CUT_EPOCH: u64 = 7;
const ROOT: u64 = 5;

fn owner_cut(owner: u64, generation: u64) -> OwnerCut {
    OwnerCut {
        owner,
        generation,
        admitted: 1,
        completed: 1,
        delivered: 1,
        acknowledged: 1,
    }
}

fn complete_cut(owners: &[(u64, u64)], obligations: &[CutObligation]) -> CutManifest {
    assert!(owners.len() <= CHECKPOINT_MAX_OWNERS);
    let mut participants = [CutParticipant {
        owner: 0,
        generation: 0,
        required_admitted: 0,
    }; CHECKPOINT_MAX_OWNERS];
    for (index, (owner, generation)) in owners.iter().enumerate() {
        participants[index] = CutParticipant {
            owner: *owner,
            generation: *generation,
            required_admitted: 1,
        };
    }
    let mut cut = CutCollector::new(CUT_EPOCH, &participants[..owners.len()]).unwrap();
    for (owner, generation) in owners {
        cut.collect(owner_cut(*owner, *generation)).unwrap();
    }
    for obligation in obligations {
        cut.add_obligation(*obligation).unwrap();
    }
    match cut.try_commit() {
        CutDecision::Committed(manifest) => manifest,
        other => panic!("expected a committed cut, got {other:?}"),
    }
}

fn target() -> RestoreTarget {
    RestoreTarget {
        profile_id: 3,
        hardware_generation: 5,
        version: 7,
    }
}

#[test]
fn checkpoint_keeps_the_consumption_boundary_even_after_the_collector_is_gone() {
    use cyxia_kernel_core::security::checkpoint_cut_v040::{
        CutEdge, ReplayDenial, ReplayDomain, ReplayManifest,
    };

    let build = |consumed| {
        let participants = [1, 2].map(|owner| CutParticipant {
            owner,
            generation: 3,
            required_admitted: 1,
        });
        let mut collector = CutCollector::new(CUT_EPOCH, &participants).unwrap();
        collector
            .add_edge(CutEdge {
                source_owner: 1,
                target_owner: 2,
                source_seq: 1,
                target_consumed_seq: consumed,
                notify_key: 61,
            })
            .unwrap();
        for participant in participants {
            collector
                .collect(owner_cut(participant.owner, participant.generation))
                .unwrap();
        }
        let CutDecision::Committed(cut) = collector.try_commit() else {
            panic!("closed cut");
        };
        let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();
        coordinator.prepare(Some(&cut), &request(&[1, 2])).unwrap();
        coordinator
            .commit(21, &commit_request(ROOT + 1, &[]))
            .unwrap()
    };
    let pending = build(0);
    let consumed = build(1);
    assert_ne!(
        pending, consumed,
        "different pending notifications collapsed at commit"
    );
    let auth = RestoreAuthorization {
        authorization_id: 1,
        authorization_epoch: 11,
        target: target(),
        allowed_scope: RESTORE_ALL,
    };
    let replay = |checkpoint| {
        let plan = RestorePlan::plan(checkpoint, &target(), Some(&auth)).unwrap();
        ReplayManifest::new(
            plan.cut(),
            CUT_EPOCH,
            ReplayDomain::isolated_read_only(4),
            &[],
            &[],
        )
        .unwrap()
    };
    let mut restored = replay(&pending);
    assert_eq!(restored.notify_dependency(61).unwrap().source_seq, 1);
    assert_eq!(
        restored.notify_dependency(61),
        Err(ReplayDenial::AlreadyNotified)
    );
    assert_eq!(
        replay(&consumed).notify_dependency(61),
        Err(ReplayDenial::DependencyConsumed)
    );
}

fn request(
    required_owners: &[u64],
) -> cyxia_kernel_core::security::checkpoint_plan_v040::CheckpointPrepareRequest<'_> {
    use cyxia_kernel_core::security::checkpoint_plan_v040::CheckpointPrepareRequest;
    CheckpointPrepareRequest {
        checkpoint_id: 21,
        root_generation: ROOT,
        scope: 9,
        required_owners,
        agent_ref: Some(9),
        deadline: 100,
        retention_budget: 8,
        restore_scope: RESTORE_LOGICAL_STATE | RESTORE_FILE_ROOT,
        target: target(),
        authorization_epoch: 10,
    }
}

fn commit_request<'a>(
    next_generation: u64,
    obligations: &'a [CutObligation],
) -> CheckpointCommitRequest<'a> {
    CheckpointCommitRequest {
        next_generation,
        workspace_root: 88,
        durable_receipt: 99,
        obligations,
    }
}

fn power_request<'a>(
    obligations: &'a [CutObligation],
    stops: &'a [OwnerStopProof],
) -> PowerCheckpointRequest<'a> {
    PowerCheckpointRequest {
        path: PowerPath::Suspend,
        platform: SuspendPlatformProof {
            profile_id: target().profile_id,
            hardware_generation: target().hardware_generation,
            evidence_ref: 500,
        },
        dispatch: DispatchCloseProof {
            hardware_generation: target().hardware_generation,
            evidence_ref: 600,
        },
        stops,
        obligations,
    }
}

#[test]
fn prepare_freezes_cut_identity_owner_set_and_budgets() {
    assert_eq!(CHECKPOINT_PLAN_MODEL_VERSION, 1);
    let obligations = [CutObligation {
        owner: 1,
        key: 70,
        durable_ref: 71,
    }];
    let cut = complete_cut(&[(1, 3), (2, 4)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();
    let request = request(&[1, 2]);

    let intent = coordinator.prepare(Some(&cut), &request).unwrap();

    assert_eq!(intent.checkpoint_id(), 21);
    assert_eq!(intent.cut_id(), CUT_EPOCH);
    assert_eq!(intent.root_generation(), ROOT);
    assert_eq!(intent.owner_count(), 2);
    assert_eq!(intent.owners(), cut.owners());
    assert_eq!(intent.obligation_count(), 1);
    assert_eq!(intent.obligations(), cut.obligations());
    assert_eq!(intent.cut(), &cut);
    assert!(intent.has_unknown_effects());
    assert_eq!(intent.scope(), 9);
    assert_eq!(intent.agent_ref(), Some(9));
    assert_eq!(intent.deadline(), 100);
    assert_eq!(intent.retention_budget(), 8);
    assert_eq!(
        intent.restore_scope(),
        RESTORE_LOGICAL_STATE | RESTORE_FILE_ROOT
    );
    assert_eq!(intent.target(), target());
    assert_eq!(intent.authorization_epoch(), 10);
    assert_eq!(coordinator.pending_count(), 1);
    assert_eq!(coordinator.pending_intent(21), Some(&intent));
    assert_eq!(coordinator.root_generation(), ROOT);
    assert_eq!(coordinator.checkpoint_count(), 0);
}

#[test]
fn prepare_requires_a_complete_cut_and_exact_owner_coverage() {
    let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();
    let two_owners = request(&[1, 2]);

    assert_eq!(
        coordinator.prepare(None, &two_owners).unwrap_err(),
        CheckpointPlanError::NoCompleteCut
    );

    let one_owner_cut = complete_cut(&[(1, 3)], &[]);
    assert_eq!(
        coordinator
            .prepare(Some(&one_owner_cut), &two_owners)
            .unwrap_err(),
        CheckpointPlanError::PartialOwnerSet
    );

    let two_owner_cut = complete_cut(&[(1, 3), (2, 4)], &[]);
    let only_one = request(&[1]);
    assert_eq!(
        coordinator
            .prepare(Some(&two_owner_cut), &only_one)
            .unwrap_err(),
        CheckpointPlanError::OwnerSetMismatch
    );
    let duplicate = request(&[1, 1]);
    assert_eq!(
        coordinator
            .prepare(Some(&two_owner_cut), &duplicate)
            .unwrap_err(),
        CheckpointPlanError::DuplicateOwner
    );
    assert_eq!(coordinator.pending_count(), 0);

    let intent = coordinator
        .prepare(Some(&two_owner_cut), &two_owners)
        .unwrap();
    assert_eq!(intent.owner_count(), 2);
}

#[test]
fn unclosed_collection_never_produces_a_preparable_cut() {
    let participants = [
        CutParticipant {
            owner: 1,
            generation: 3,
            required_admitted: 1,
        },
        CutParticipant {
            owner: 2,
            generation: 4,
            required_admitted: 1,
        },
    ];
    let mut collector = CutCollector::new(CUT_EPOCH, &participants).unwrap();
    collector.collect(owner_cut(1, 3)).unwrap();
    assert_eq!(
        collector.try_commit(),
        CutDecision::Pending(CutPending::MissingOwner)
    );
    assert!(collector.manifest().is_none());

    let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();
    assert_eq!(
        coordinator
            .prepare(collector.manifest(), &request(&[1, 2]))
            .unwrap_err(),
        CheckpointPlanError::NoCompleteCut
    );
    assert_eq!(coordinator.pending_count(), 0);
}

#[test]
fn commit_requires_a_prepared_complete_cut_and_durable_evidence() {
    let obligations = [CutObligation {
        owner: 1,
        key: 70,
        durable_ref: 71,
    }];
    let cut = complete_cut(&[(1, 3)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();

    assert_eq!(
        coordinator
            .commit(21, &commit_request(ROOT + 1, &obligations))
            .unwrap_err(),
        CheckpointPlanError::NoPreparedCheckpoint
    );
    coordinator.prepare(Some(&cut), &request(&[1])).unwrap();

    let mut no_receipt = commit_request(ROOT + 1, &obligations);
    no_receipt.durable_receipt = 0;
    assert_eq!(
        coordinator.commit(21, &no_receipt).unwrap_err(),
        CheckpointPlanError::MissingDurableReceipt
    );

    let mut no_workspace = commit_request(ROOT + 1, &obligations);
    no_workspace.workspace_root = 0;
    assert_eq!(
        coordinator.commit(21, &no_workspace).unwrap_err(),
        CheckpointPlanError::InvalidWorkspaceRoot
    );

    assert_eq!(
        coordinator
            .commit(21, &commit_request(ROOT + 2, &obligations))
            .unwrap_err(),
        CheckpointPlanError::GenerationConflict
    );
    assert_eq!(
        coordinator
            .commit(21, &commit_request(ROOT + 1, &[]))
            .unwrap_err(),
        CheckpointPlanError::ObligationMismatch
    );
    assert_eq!(coordinator.root_generation(), ROOT);
    assert_eq!(coordinator.pending_count(), 1);
    assert!(coordinator.checkpoint(21).is_none());

    let manifest = coordinator
        .commit(21, &commit_request(ROOT + 1, &obligations))
        .unwrap();
    assert_eq!(manifest.checkpoint_id(), 21);
    assert_eq!(manifest.cut_id(), CUT_EPOCH);
    assert_eq!(manifest.generation(), ROOT + 1);
    assert_eq!(manifest.parent_generation(), ROOT);
    assert_eq!(manifest.owner_count(), 1);
    assert_eq!(manifest.owners(), cut.owners());
    assert_eq!(manifest.obligations(), cut.obligations());
    assert!(manifest.has_unknown_effects());
    assert_eq!(manifest.scope(), 9);
    assert_eq!(manifest.agent_ref(), Some(9));
    assert_eq!(manifest.deadline(), 100);
    assert_eq!(manifest.retention_budget(), 8);
    assert_eq!(
        manifest.restore_scope(),
        RESTORE_LOGICAL_STATE | RESTORE_FILE_ROOT
    );
    assert_eq!(manifest.target(), target());
    assert_eq!(manifest.authorization_epoch(), 10);
    assert_eq!(manifest.workspace_root(), 88);
    assert_eq!(manifest.durable_receipt(), 99);
    assert_eq!(coordinator.root_generation(), ROOT + 1);
    assert_eq!(coordinator.pending_count(), 0);
    assert_eq!(coordinator.checkpoint_count(), 1);
    assert_eq!(coordinator.checkpoint(21), Some(&manifest));
    assert_eq!(
        coordinator
            .commit(21, &commit_request(ROOT + 2, &obligations))
            .unwrap_err(),
        CheckpointPlanError::NoPreparedCheckpoint
    );

    let mut reuse = request(&[1]);
    reuse.checkpoint_id = 21;
    reuse.root_generation = ROOT + 1;
    assert_eq!(
        coordinator.prepare(Some(&cut), &reuse).unwrap_err(),
        CheckpointPlanError::CheckpointIdInUse
    );
    assert_eq!(coordinator.checkpoint(21), Some(&manifest));
}

#[test]
fn commit_is_cas_and_rejects_old_generation() {
    let cut = complete_cut(&[(1, 3)], &[]);
    let mut coordinator = CheckpointCoordinator::new(10).unwrap();
    let mut first = request(&[1]);
    first.checkpoint_id = 30;
    first.root_generation = 10;
    let mut second = request(&[1]);
    second.checkpoint_id = 31;
    second.root_generation = 10;
    coordinator.prepare(Some(&cut), &first).unwrap();
    coordinator.prepare(Some(&cut), &second).unwrap();

    let published = coordinator.commit(30, &commit_request(11, &[])).unwrap();
    assert_eq!(published.generation(), 11);
    assert_eq!(
        coordinator
            .commit(31, &commit_request(12, &[]))
            .unwrap_err(),
        CheckpointPlanError::StaleGeneration
    );
    assert_eq!(coordinator.root_generation(), 11);
    assert_eq!(coordinator.checkpoint_count(), 1);
    assert_eq!(coordinator.pending_count(), 1);

    let mut stale = request(&[1]);
    stale.checkpoint_id = 32;
    stale.root_generation = 10;
    assert_eq!(
        coordinator.prepare(Some(&cut), &stale).unwrap_err(),
        CheckpointPlanError::StaleGeneration
    );

    let mut current = request(&[1]);
    current.checkpoint_id = 33;
    current.root_generation = 11;
    coordinator.prepare(Some(&cut), &current).unwrap();
    assert_eq!(
        coordinator
            .commit(33, &commit_request(11, &[]))
            .unwrap_err(),
        CheckpointPlanError::GenerationConflict
    );
    let next = coordinator.commit(33, &commit_request(12, &[])).unwrap();
    assert_eq!(next.generation(), 12);
    assert_eq!(next.parent_generation(), 11);
    assert_eq!(coordinator.root_generation(), 12);
    assert_eq!(coordinator.checkpoint(30), Some(&published));
}

#[test]
fn abort_releases_only_preparation_and_keeps_obligations() {
    let obligations = [
        CutObligation {
            owner: 1,
            key: 7,
            durable_ref: 70,
        },
        CutObligation {
            owner: 2,
            key: 8,
            durable_ref: 80,
        },
    ];
    let cut = complete_cut(&[(1, 3), (2, 4)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(4).unwrap();
    let mut prepare = request(&[1, 2]);
    prepare.checkpoint_id = 41;
    prepare.root_generation = 4;
    coordinator.prepare(Some(&cut), &prepare).unwrap();

    let abort = coordinator.abort_prepare(41).unwrap();
    assert_eq!(abort.checkpoint_id(), 41);
    assert_eq!(abort.cut_id(), CUT_EPOCH);
    assert_eq!(abort.retained_obligation_count(), 2);
    assert_eq!(abort.retained_obligations(), cut.obligations());
    assert_eq!(abort.cut(), &cut);
    assert!(abort.preparation_released());
    assert_eq!(coordinator.pending_count(), 0);
    assert_eq!(coordinator.checkpoint_count(), 0);
    assert_eq!(coordinator.root_generation(), 4);
    assert_eq!(
        coordinator
            .commit(41, &commit_request(5, &obligations))
            .unwrap_err(),
        CheckpointPlanError::NoPreparedCheckpoint
    );
    assert_eq!(
        coordinator.abort_prepare(41).unwrap_err(),
        CheckpointPlanError::NoPreparedCheckpoint
    );

    let mut again = request(&[1, 2]);
    again.checkpoint_id = 41;
    again.root_generation = 4;
    assert_eq!(
        coordinator.prepare(Some(&cut), &again).unwrap_err(),
        CheckpointPlanError::CheckpointIdInUse
    );

    let mut other = request(&[1, 2]);
    other.checkpoint_id = 42;
    other.root_generation = 4;
    coordinator.prepare(Some(&cut), &other).unwrap();
    let manifest = coordinator
        .commit(42, &commit_request(5, &obligations))
        .unwrap();
    assert_eq!(manifest.obligations(), cut.obligations());
    assert!(manifest.has_unknown_effects());
}

#[test]
fn restore_plan_requires_current_target_and_fresh_authorization() {
    let obligations = [CutObligation {
        owner: 1,
        key: 7,
        durable_ref: 70,
    }];
    let cut = complete_cut(&[(1, 3)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(1).unwrap();
    let mut prepare = request(&[1]);
    prepare.checkpoint_id = 51;
    prepare.root_generation = 1;
    prepare.authorization_epoch = 10;
    coordinator.prepare(Some(&cut), &prepare).unwrap();
    let manifest = coordinator
        .commit(51, &commit_request(2, &obligations))
        .unwrap();
    let current = target();

    assert_eq!(
        RestorePlan::plan(&manifest, &current, None).unwrap_err(),
        CheckpointPlanError::MissingAuthorization
    );
    let stale = RestoreAuthorization {
        authorization_id: 1,
        authorization_epoch: 10,
        target: current,
        allowed_scope: RESTORE_ALL,
    };
    assert_eq!(
        RestorePlan::plan(&manifest, &current, Some(&stale)).unwrap_err(),
        CheckpointPlanError::StaleAuthorization
    );

    let wrong_target = RestoreTarget {
        version: current.version + 1,
        ..current
    };
    let wrong_target_auth = RestoreAuthorization {
        authorization_id: 2,
        authorization_epoch: 11,
        target: wrong_target,
        allowed_scope: RESTORE_ALL,
    };
    assert_eq!(
        RestorePlan::plan(&manifest, &current, Some(&wrong_target_auth)).unwrap_err(),
        CheckpointPlanError::AuthorizationTargetMismatch
    );
    assert_eq!(
        RestorePlan::plan(&manifest, &wrong_target, Some(&wrong_target_auth)).unwrap_err(),
        CheckpointPlanError::SnapshotTargetMismatch
    );

    let no_scope = RestoreAuthorization {
        authorization_id: 3,
        authorization_epoch: 11,
        target: current,
        allowed_scope: 0,
    };
    assert_eq!(
        RestorePlan::plan(&manifest, &current, Some(&no_scope)).unwrap_err(),
        CheckpointPlanError::NothingAuthorized
    );
    let no_overlap = RestoreAuthorization {
        authorization_id: 4,
        authorization_epoch: 11,
        target: current,
        allowed_scope: RESTORE_MODEL_VERSION,
    };
    assert_eq!(
        RestorePlan::plan(&manifest, &current, Some(&no_overlap)).unwrap_err(),
        CheckpointPlanError::NothingAuthorized
    );

    let fresh = RestoreAuthorization {
        authorization_id: 5,
        authorization_epoch: 11,
        target: current,
        allowed_scope: RESTORE_LOGICAL_STATE | RESTORE_MODEL_VERSION,
    };
    let plan = RestorePlan::plan(&manifest, &current, Some(&fresh)).unwrap();
    assert_eq!(plan.checkpoint_id(), 51);
    assert_eq!(plan.checkpoint_generation(), 2);
    assert_eq!(plan.target(), current);
    assert_eq!(plan.authorization_id(), 5);
    assert_eq!(plan.authorization_epoch(), 11);
    assert_eq!(plan.restore_scope(), RESTORE_LOGICAL_STATE);
    assert_eq!(plan.obligations(), manifest.obligations());
    assert!(plan.has_unknown_effects());
    assert!(!plan.grants_capability());
}

#[test]
fn reserve_power_group_checks_live_owner_deadline_and_every_contract() {
    use cyxia_kernel_core::{
        control_plane::{
            cost_observation_v040::ScopeId,
            energy_policy_v040::{
                ConfigOwnerRef, GroupPower, ModeAuthority, ModeCapability, ModeRequest, ModeState,
                PolicyMode,
            },
        },
        security::{Error, device_query_v040::DeviceIoModel},
    };
    let obligations = [CutObligation {
        owner: 1,
        key: 7,
        durable_ref: 70,
    }];
    let cut = complete_cut(&[(1, 3)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(ROOT).unwrap();
    let request = request(&[1]);
    coordinator.prepare(Some(&cut), &request).unwrap();
    let manifest = coordinator
        .commit(
            request.checkpoint_id,
            &commit_request(ROOT + 1, &obligations),
        )
        .unwrap();
    let stops = [OwnerStopProof {
        owner: 1,
        generation: 3,
        evidence_ref: 701,
    }];
    let power = power_request(&obligations, &stops);
    let authority = ModeAuthority {
        scope: ScopeId::new(request.scope),
        owner: ConfigOwnerRef::new(1, 3),
        policy_version: 1,
        config_generation: 4,
        capability: ModeCapability::Supported,
    };
    let mut state = ModeState::new();
    state
        .submit(
            ModeRequest {
                scope: authority.scope,
                owner: authority.owner,
                policy_version: authority.policy_version,
                config_generation: authority.config_generation,
                expires_at_ns: 120,
                mode: PolicyMode::Normal,
                request_key: 41,
            },
            &authority,
            1,
        )
        .unwrap();
    state.owner_commit(&authority, 2).unwrap();
    state
        .owner_readback(&authority, PolicyMode::Normal, None)
        .unwrap();
    let mut devices = DeviceIoModel::new();
    let mut group = GroupPower::new(state, &mut devices);
    let reserve = |group: &mut GroupPower<'_>, now| {
        PowerCheckpointPlan::reserve_group(&manifest, &power, group, now)
    };
    assert_eq!(reserve(&mut group, 5), Err(Error::Conflict));
    group.admit_obligation(7).unwrap();
    assert_eq!(reserve(&mut group, request.deadline), Err(Error::Stale));
    assert!(!group.suspended());
    let plan = reserve(&mut group, 6).unwrap();
    assert!(group.suspended());
    assert!(!plan.confirms_physical_stop());
    assert_eq!(reserve(&mut group, 7), Err(Error::Busy));
    assert!(group.admit_obligation(8).is_err());
    group.set_suspended(false).unwrap();
    group.admit_obligation(8).unwrap();
    assert_eq!(reserve(&mut group, 8), Err(Error::Conflict));
    assert!(!group.suspended());
}

#[test]
fn power_checkpoint_plan_requires_verified_suspend_and_stop_evidence() {
    let obligations = [CutObligation {
        owner: 1,
        key: 7,
        durable_ref: 70,
    }];
    let cut = complete_cut(&[(1, 3), (2, 4)], &obligations);
    let mut coordinator = CheckpointCoordinator::new(1).unwrap();
    let mut prepare = request(&[1, 2]);
    prepare.checkpoint_id = 61;
    prepare.root_generation = 1;
    coordinator.prepare(Some(&cut), &prepare).unwrap();
    let manifest = coordinator
        .commit(61, &commit_request(2, &obligations))
        .unwrap();
    let stops = [
        OwnerStopProof {
            owner: 1,
            generation: 3,
            evidence_ref: 701,
        },
        OwnerStopProof {
            owner: 2,
            generation: 4,
            evidence_ref: 702,
        },
    ];
    let good = power_request(&obligations, &stops);

    let mut hibernate = good;
    hibernate.path = PowerPath::Hibernate;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &hibernate).unwrap_err(),
        CheckpointPlanError::UnsupportedPowerPath
    );
    let mut power_cut = good;
    power_cut.path = PowerPath::PowerCut;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &power_cut).unwrap_err(),
        CheckpointPlanError::UnsupportedPowerPath
    );

    let mut no_platform = good;
    no_platform.platform.evidence_ref = 0;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &no_platform).unwrap_err(),
        CheckpointPlanError::PlatformNotVerified
    );
    let mut mismatch = good;
    mismatch.platform.hardware_generation += 1;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &mismatch).unwrap_err(),
        CheckpointPlanError::PlatformMismatch
    );

    let mut open = good;
    open.dispatch.evidence_ref = 0;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &open).unwrap_err(),
        CheckpointPlanError::DispatchNotClosed
    );
    let mut wrong_dispatch = good;
    wrong_dispatch.dispatch.hardware_generation += 1;
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &wrong_dispatch).unwrap_err(),
        CheckpointPlanError::DispatchNotClosed
    );

    let missing_stop = power_request(&obligations, &stops[..1]);
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &missing_stop).unwrap_err(),
        CheckpointPlanError::StopEvidenceMissing
    );
    let zero_stop = [
        stops[0],
        OwnerStopProof {
            owner: 2,
            generation: 4,
            evidence_ref: 0,
        },
    ];
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &power_request(&obligations, &zero_stop)).unwrap_err(),
        CheckpointPlanError::StopEvidenceMissing
    );
    let wrong_generation = [
        stops[0],
        OwnerStopProof {
            owner: 2,
            generation: 9,
            evidence_ref: 702,
        },
    ];
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &power_request(&obligations, &wrong_generation))
            .unwrap_err(),
        CheckpointPlanError::StopEvidenceMissing
    );
    let extra_stop = [
        stops[0],
        stops[1],
        OwnerStopProof {
            owner: 9,
            generation: 1,
            evidence_ref: 703,
        },
    ];
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &power_request(&obligations, &extra_stop))
            .unwrap_err(),
        CheckpointPlanError::UnexpectedStopOwner
    );
    assert_eq!(
        PowerCheckpointPlan::plan(&manifest, &power_request(&[], &stops)).unwrap_err(),
        CheckpointPlanError::ObligationMismatch
    );

    let plan = PowerCheckpointPlan::plan(&manifest, &good).unwrap();
    assert_eq!(plan.cut(), &cut);
    assert_eq!(plan.checkpoint_id(), 61);
    assert_eq!(plan.cut_id(), CUT_EPOCH);
    assert_eq!(plan.checkpoint_generation(), 2);
    assert_eq!(plan.platform(), good.platform);
    assert_eq!(plan.dispatch(), good.dispatch);
    assert_eq!(plan.stop_count(), 2);
    assert_eq!(plan.stops(), &stops[..]);
    assert_eq!(plan.obligations(), manifest.obligations());
    assert!(plan.has_unknown_effects());
    assert!(!plan.confirms_physical_stop());
    assert!(plan.requires_platform_apply());
}
