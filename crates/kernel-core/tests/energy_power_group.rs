//! F10 consumes F08 group membership, generation, capability and readback
//! checks. Synthetic contract supplies prove no physical device capability.
use cyxia_kernel_core::control_plane::{
    cost_observation_v040::ScopeId,
    energy_policy_v040::{
        ConfigOwnerRef, DegradationReason, GroupPower, ModeAuthority, ModeCapability, ModeRequest,
        ModeState, PolicyMode, TransitionSupply,
    },
};
use cyxia_kernel_core::security::device_query_v040::*;

const A: DeviceIdentity = DeviceIdentity { persistent_id: 10 };
const B: DeviceIdentity = DeviceIdentity { persistent_id: 11 };
const AUTH: ModeAuthority = ModeAuthority {
    scope: ScopeId::new(13),
    owner: ConfigOwnerRef::new(22, 1),
    policy_version: 3,
    config_generation: 4,
    capability: ModeCapability::Supported,
};

fn request() -> PowerApplyRequest {
    PowerApplyRequest {
        authority: PowerAuthorization {
            principal: 22,
            group_id: 13,
            control_epoch: 8,
            authorization_generation: 9,
        },
        group_id: 13,
        control_epoch: 8,
        transition_epoch: 2,
        proposal_version: 57,
        affected_contracts: 1,
    }
}

fn intent() -> ModeRequest {
    ModeRequest {
        scope: AUTH.scope,
        owner: AUTH.owner,
        policy_version: AUTH.policy_version,
        config_generation: AUTH.config_generation,
        expires_at_ns: 100,
        mode: PolicyMode::Throttle,
        request_key: 66,
    }
}

fn supply() -> TransitionSupply {
    TransitionSupply {
        contract_key: 44,
        required_ns: 20,
        guaranteed_ns: [Some(22), Some(20), None],
    }
}

fn device() -> DeviceIoModel {
    let mut device = DeviceIoModel::new();
    for identity in [A, B] {
        device
            .register_device(DeviceRegistration {
                identity,
                instance_name: identity.persistent_id,
                generation: 1,
                capability_version: 2,
                media_limit: 1,
                queue_limit: 1,
            })
            .unwrap();
        device
            .publish_capability(
                identity,
                1,
                2,
                CAP_POWER_APPLY,
                CapabilitySupport::Supported,
            )
            .unwrap();
    }
    let apply = request();
    device
        .register_power_group(
            PowerGroup {
                group_id: apply.group_id,
                control_epoch: apply.control_epoch,
                transition_epoch: apply.transition_epoch,
                proposal_version: apply.proposal_version,
            },
            &[A, B],
        )
        .unwrap();
    device.install_power_authorization(apply.authority).unwrap();
    device
}

fn status(identity: DeviceIdentity, outcome: PowerMemberOutcome) -> PowerMemberReadback {
    PowerMemberReadback {
        identity,
        device_generation: 1,
        capability_version: 2,
        outcome,
    }
}

fn state() -> ModeState {
    let mut state = ModeState::new();
    state
        .submit(
            ModeRequest {
                mode: PolicyMode::Normal,
                request_key: 65,
                ..intent()
            },
            &AUTH,
            1,
        )
        .unwrap();
    state.owner_commit(&AUTH, 2).unwrap();
    state
        .owner_readback(&AUTH, PolicyMode::Normal, None)
        .unwrap();
    state.admit_obligation(44).unwrap();
    state
}

#[test]
fn partial_failure_protects_the_group_until_all_current_members_ack() {
    use PowerMemberOutcome::*;
    let mut devices = device();
    let mut control = GroupPower::new(state(), &mut devices);
    let old = control.state().accepted_obligation(44);
    control
        .prepare(&AUTH, intent(), request(), &[supply()], 5)
        .unwrap();
    assert!(control.admit_obligation(45).is_err());
    assert!(control.set_suspended(true).is_err());
    assert!(
        control
            .prepare(&AUTH, intent(), request(), &[supply()], 6)
            .is_err()
    );
    let partial = control
        .readback(
            &AUTH,
            &request(),
            &[status(B, Unknown), status(A, Applied)],
            7,
        )
        .unwrap();
    let held = partial.obligation_ref.unwrap();
    assert_eq!(partial.status, PowerApplyStatus::Unknown);
    assert_eq!(
        control.state().effective().unwrap().mode,
        PolicyMode::Normal
    );
    assert_eq!(
        control.state().degradation(),
        Some(DegradationReason::TransitionIncomplete)
    );
    let wrong = PowerMemberReadback {
        device_generation: 2,
        ..status(A, Applied)
    };
    assert!(
        control
            .readback(&AUTH, &request(), &[wrong, status(B, Applied)], 8)
            .is_err()
    );
    assert!(
        control
            .readback(&AUTH, &request(), &[status(A, Applied)], 8)
            .is_err()
    );
    let retry = control
        .readback(
            &AUTH,
            &request(),
            &[status(A, Applied), status(B, Failed)],
            9,
        )
        .unwrap();
    assert_eq!(retry.obligation_ref, Some(held));
    assert_eq!(control.state().admission_epoch(), 1);
    let done = control
        .readback(
            &AUTH,
            &request(),
            &[status(A, Applied), status(B, Applied)],
            10,
        )
        .unwrap();
    assert_eq!(done.status, PowerApplyStatus::Applied);
    assert_eq!(control.state().admission_epoch(), 2);
    assert_eq!(
        control.state().effective().unwrap().mode,
        PolicyMode::Throttle
    );
    assert_eq!(control.state().accepted_obligation(44), old);
    assert_eq!(control.state().degradation(), None);
    control.admit_obligation(45).unwrap();
    assert_eq!(
        control
            .state()
            .accepted_obligation(45)
            .unwrap()
            .admission_epoch,
        2
    );
    assert!(
        control
            .readback(
                &AUTH,
                &request(),
                &[status(A, Applied), status(B, Applied)],
                11
            )
            .is_err()
    );
    assert_eq!(devices.power_obligation(held), None);
}

#[test]
fn preparation_checks_each_intermediate_floor_identity_and_suspend_exclusion() {
    let mut devices = device();
    let mut control = GroupPower::new(state(), &mut devices);
    for bad in [
        TransitionSupply {
            contract_key: 9,
            ..supply()
        },
        TransitionSupply {
            guaranteed_ns: [Some(19), Some(30), None],
            ..supply()
        },
        TransitionSupply {
            guaranteed_ns: [Some(30), None, None],
            ..supply()
        },
        TransitionSupply {
            required_ns: 0,
            ..supply()
        },
    ] {
        assert!(
            control
                .prepare(&AUTH, intent(), request(), &[bad], 6)
                .is_err()
        );
    }
    for bad in [
        PowerApplyRequest {
            proposal_version: 2,
            ..request()
        },
        PowerApplyRequest {
            affected_contracts: 2,
            ..request()
        },
        PowerApplyRequest {
            control_epoch: 1,
            ..request()
        },
    ] {
        assert!(
            control
                .prepare(&AUTH, intent(), bad, &[supply()], 7)
                .is_err()
        );
    }
    control.set_suspended(true).unwrap();
    assert!(
        control
            .prepare(&AUTH, intent(), request(), &[supply()], 7)
            .is_err()
    );
    assert!(control.admit_obligation(45).is_err());
    control.set_suspended(false).unwrap();
    assert!(
        control
            .prepare(&AUTH, intent(), request(), &[supply()], 100)
            .is_err()
    );
    assert_eq!(control.state(), &state());
    control
        .prepare(&AUTH, intent(), request(), &[supply()], 8)
        .unwrap();
    let old_auth = ModeAuthority {
        config_generation: 1,
        ..AUTH
    };
    let done = [
        status(A, PowerMemberOutcome::Applied),
        status(B, PowerMemberOutcome::Applied),
    ];
    assert!(control.readback(&old_auth, &request(), &done, 18).is_err());
    assert!(control.readback(&AUTH, &request(), &done, 7).is_err());
    assert_eq!(control.state().admission_epoch(), 1);
    assert_eq!(control.state().accepted_obligation_count(), 1);
}

#[test]
fn old_or_late_evidence_cannot_open_admission_credit() {
    use PowerMemberOutcome::*;
    let mut devices = device();
    let mut control = GroupPower::new(state(), &mut devices);
    control
        .prepare(&AUTH, intent(), request(), &[supply()], 5)
        .unwrap();
    let done = [status(A, Applied), status(B, Applied)];
    let stale = PowerApplyRequest {
        transition_epoch: 1,
        ..request()
    };
    assert!(control.readback(&AUTH, &stale, &done, 10).is_err());
    assert_eq!(
        control.state().effective().unwrap().mode,
        PolicyMode::Normal
    );
    let partial = control
        .readback(
            &AUTH,
            &request(),
            &[status(A, Applied), status(B, Pending)],
            12,
        )
        .unwrap();
    let held = partial.obligation_ref.unwrap();
    let late = control.readback(&AUTH, &request(), &done, 100).unwrap();
    assert_eq!(late.status, PowerApplyStatus::Applied);
    assert_eq!(
        control.state().degradation(),
        Some(DegradationReason::LateReadback)
    );
    assert!(control.admit_obligation(45).is_err());
    assert_eq!(control.state().accepted_obligation_count(), 1);
    assert!(control.set_suspended(true).is_err());
    assert_eq!(devices.power_obligation(held), None);
}

#[test]
fn inherited_device_obligations_exclude_suspend_and_replacement() {
    use PowerMemberOutcome::*;
    let mut devices = device();
    let partial = devices
        .apply_power_readback(&request(), &[status(A, Applied), status(B, Unknown)])
        .unwrap();
    let mut control = GroupPower::new(state(), &mut devices);
    assert!(control.set_suspended(true).is_err());
    assert!(!control.suspended());
    assert!(control.admit_obligation(45).is_err());
    assert!(
        control
            .prepare(&AUTH, intent(), request(), &[supply()], 1)
            .is_err()
    );
    assert_eq!(devices.power_obligation_count(), 1);
    assert!(
        devices
            .power_obligation(partial.obligation_ref.unwrap())
            .is_some()
    );
}

#[test]
fn a_degraded_actual_mode_and_only_a_fresh_owner_plan_can_restore_admission() {
    use PowerMemberOutcome::*;
    let mut devices = device();
    let mut group = GroupPower::new(state(), &mut devices);
    let old = group.state().accepted_obligation(44);
    let first = request();
    let next = PowerGroup {
        group_id: first.group_id,
        control_epoch: first.control_epoch,
        transition_epoch: first.transition_epoch + 1,
        proposal_version: first.proposal_version + 1,
    };
    let done = [status(A, Applied), status(B, Applied)];
    group
        .prepare(&AUTH, intent(), first, &[supply()], 5)
        .unwrap();
    assert!(
        group
            .publish_transition(&AUTH, &first.authority, next)
            .is_err()
    );
    assert!(
        group
            .readback_effective(&AUTH, &first, &done, 8, PolicyMode::Conservative, None)
            .is_err()
    );
    assert_eq!(group.state().effective().unwrap().mode, PolicyMode::Normal);
    group
        .readback_effective(
            &AUTH,
            &first,
            &done,
            8,
            PolicyMode::Conservative,
            Some(DegradationReason::SensorStale),
        )
        .unwrap();
    assert_eq!(
        group.state().effective().unwrap().mode,
        PolicyMode::Conservative
    );
    assert_eq!(
        group.state().committed().unwrap().mode,
        PolicyMode::Throttle
    );
    assert_eq!(
        group.state().degradation(),
        Some(DegradationReason::SensorStale)
    );
    assert!(group.admit_obligation(77).is_err());
    assert!(group.set_suspended(true).is_err());
    let stale = ModeAuthority {
        config_generation: 3,
        ..AUTH
    };
    assert!(
        group
            .publish_transition(&stale, &first.authority, next)
            .is_err()
    );
    group
        .publish_transition(&AUTH, &first.authority, next)
        .unwrap();
    let second = PowerApplyRequest {
        transition_epoch: next.transition_epoch,
        proposal_version: next.proposal_version,
        ..first
    };
    let retry = ModeRequest {
        request_key: 67,
        mode: PolicyMode::Recover,
        ..intent()
    };
    assert!(
        group
            .prepare(
                &stale,
                ModeRequest {
                    config_generation: 3,
                    ..retry
                },
                second,
                &[supply()],
                10
            )
            .is_err()
    );
    group
        .prepare(&AUTH, retry, second, &[supply()], 10)
        .unwrap();
    assert!(group.readback(&AUTH, &first, &done, 12).is_err());
    assert_eq!(
        group.state().degradation(),
        Some(DegradationReason::SensorStale)
    );
    group.readback(&AUTH, &second, &done, 13).unwrap();
    assert_eq!(group.state().degradation(), None);
    assert_eq!(group.state().accepted_obligation(44), old);
    group.admit_obligation(77).unwrap();
    assert_eq!(
        group.state().accepted_obligation(77).unwrap().admitted_mode,
        Some(PolicyMode::Recover)
    );
}
