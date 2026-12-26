//! Host tests for the candidate-only F10 power/thermal, optional-budget,
//! edge-policy and mode pure models (R7.10). These tests exercise model
//! boundaries only: no sensor, scheduler, configuration authority, ledger,
//! syscall or runtime gate is claimed.

use cyxia_kernel_core::control_plane::cost_observation_v040::{
    MeasurementWindow, Quality, ScopeId,
};
use cyxia_kernel_core::control_plane::energy_policy_v040::{
    BudgetClass, ConfigOwnerRef, DegradationReason, EdgePolicyProposal, EffectivePolicyView,
    EnergyPolicyError, MAX_OPTIONAL_MILLI_CORE, MAX_POWER_SAMPLE_AGE_NS, ModeAuthority,
    ModeCapability, ModeRequest, ModeState, OptionalBudgetProposal, OptionalScopeAuthority,
    PolicyMode, PowerThermalKind, PowerThermalQuery, PowerThermalRead, PowerThermalSample,
    PowerThermalUnit, PowerThermalValue, ProposalDisposition, SensorId, SensorValidity,
};

const SCOPE: ScopeId = ScopeId::new(7);
const OTHER_SCOPE: ScopeId = ScopeId::new(8);
const NOW_NS: u64 = 1_000;
const OWNER: ConfigOwnerRef = ConfigOwnerRef::new(9, 2);
const SENSOR: SensorId = SensorId::new(5, 3);
const POLICY_VERSION: u64 = 4;
const CONFIG_GENERATION: u64 = 6;

fn window(start_ns: u64, end_ns: u64) -> MeasurementWindow {
    MeasurementWindow::new(start_ns, end_ns)
}

fn sample(kind: PowerThermalKind, value: u64) -> PowerThermalSample {
    PowerThermalSample {
        sensor: SENSOR,
        validity: SensorValidity::Valid,
        quality: Quality::Measured,
        window: window(100, 200),
        kind,
        value,
    }
}

fn query(kind: PowerThermalKind) -> PowerThermalQuery {
    PowerThermalQuery {
        sensor: SENSOR,
        kind,
        window: window(100, 200),
        now_ns: NOW_NS,
    }
}

#[test]
fn power_thermal_read_keeps_unit_quality_and_source() {
    let read = query(PowerThermalKind::Power).read(Some(sample(PowerThermalKind::Power, 4_200)));
    let fact = read.fact().expect("valid, fresh, matching power sample");
    assert_eq!(fact.sensor, SENSOR);
    assert_eq!(fact.quality, Quality::Measured);
    assert_eq!(fact.window, window(100, 200));
    assert_eq!(fact.value, PowerThermalValue::PowerMilliwatts(4_200));
    assert_eq!(fact.value.raw(), 4_200);
    assert_eq!(fact.value.kind(), PowerThermalKind::Power);
    assert_eq!(fact.value.kind().unit(), PowerThermalUnit::Milliwatts);
    assert_eq!(read.power_milliwatts(), Some(4_200));
    assert_eq!(read.energy_microjoules(), None);

    let temperature = query(PowerThermalKind::Temperature)
        .read(Some(sample(PowerThermalKind::Temperature, 315_000)));
    assert_eq!(
        temperature.fact().expect("temperature fact").value,
        PowerThermalValue::TemperatureMillikelvin(315_000)
    );
    assert_eq!(temperature.temperature_millikelvin(), Some(315_000));

    // Estimated quality is known and stays explicitly labelled.
    let mut estimated = sample(PowerThermalKind::Energy, 77);
    estimated.quality = Quality::Estimated;
    let read = query(PowerThermalKind::Energy).read(Some(estimated));
    assert_eq!(
        read.fact().expect("estimated energy fact").quality,
        Quality::Estimated
    );
    assert_eq!(read.energy_microjoules(), Some(77));
}

#[test]
fn power_thermal_read_requires_valid_sensor_quality_and_window() {
    let energy = query(PowerThermalKind::Energy);

    let mut unknown_quality = sample(PowerThermalKind::Energy, 7);
    unknown_quality.quality = Quality::Unknown;
    assert_eq!(
        energy.read(Some(unknown_quality)),
        PowerThermalRead::Unknown
    );

    let mut invalid_sensor = sample(PowerThermalKind::Energy, 7);
    invalid_sensor.validity = SensorValidity::Invalid;
    assert_eq!(energy.read(Some(invalid_sensor)), PowerThermalRead::Unknown);

    let mut unavailable_sensor = sample(PowerThermalKind::Energy, 7);
    unavailable_sensor.validity = SensorValidity::Unavailable;
    assert_eq!(
        energy.read(Some(unavailable_sensor)),
        PowerThermalRead::NotMeasurable
    );

    let mut wrong_window = sample(PowerThermalKind::Energy, 7);
    wrong_window.window = window(100, 201);
    assert_eq!(energy.read(Some(wrong_window)), PowerThermalRead::Unknown);

    let mut wrong_kind = sample(PowerThermalKind::Power, 7);
    assert_eq!(energy.read(Some(wrong_kind)), PowerThermalRead::Unknown);
    wrong_kind.kind = PowerThermalKind::Energy;
    assert!(matches!(
        energy.read(Some(wrong_kind)),
        PowerThermalRead::Present(_)
    ));

    let mut wrong_generation = sample(PowerThermalKind::Energy, 7);
    wrong_generation.sensor = SensorId::new(SENSOR.id, SENSOR.generation + 1);
    assert_eq!(
        energy.read(Some(wrong_generation)),
        PowerThermalRead::Unknown
    );

    let invalid_query_window = PowerThermalQuery {
        window: window(100, 100),
        ..energy
    };
    assert_eq!(
        invalid_query_window.read(Some(sample(PowerThermalKind::Energy, 7))),
        PowerThermalRead::Unknown
    );

    let invalid_query_sensor = PowerThermalQuery {
        sensor: SensorId::new(0, SENSOR.generation),
        ..energy
    };
    assert_eq!(
        invalid_query_sensor.read(Some(sample(PowerThermalKind::Energy, 7))),
        PowerThermalRead::Unknown
    );
}

#[test]
fn missing_or_stale_sensor_never_yields_energy_heat_or_savings() {
    let energy = query(PowerThermalKind::Energy);
    let before = energy.read(None);
    let after = energy.read(None);
    assert_eq!(before, PowerThermalRead::NotMeasurable);
    assert_eq!(after, PowerThermalRead::NotMeasurable);
    assert_eq!(before.value(), None);
    assert_eq!(before.energy_microjoules(), None);
    assert_eq!(before.temperature_millikelvin(), None);
    // Two missing reads cannot become an energy-saving delta.
    assert_eq!(before.energy_microjoules(), after.energy_microjoules());

    let energy_sample = sample(PowerThermalKind::Energy, 10);
    let stale = PowerThermalQuery {
        now_ns: 200 + MAX_POWER_SAMPLE_AGE_NS + 1,
        ..energy
    };
    let stale_read = stale.read(Some(energy_sample));
    assert_eq!(stale_read, PowerThermalRead::Unknown);
    assert_eq!(stale_read.value(), None);
    assert_eq!(stale_read.energy_microjoules(), None);
    assert_eq!(stale_read.temperature_millikelvin(), None);

    // The age bound itself is accepted; an unfinished window is unknown.
    let boundary = PowerThermalQuery {
        now_ns: 200 + MAX_POWER_SAMPLE_AGE_NS,
        ..energy
    };
    assert!(matches!(
        boundary.read(Some(energy_sample)),
        PowerThermalRead::Present(_)
    ));
    let unfinished = PowerThermalQuery {
        now_ns: 150,
        ..energy
    };
    assert_eq!(
        unfinished.read(Some(energy_sample)),
        PowerThermalRead::Unknown
    );

    // CPU activity is a proxy and never turns into joule, watt or heat.
    let activity =
        query(PowerThermalKind::CpuActivity).read(Some(sample(PowerThermalKind::CpuActivity, 500)));
    assert_eq!(activity.cpu_activity_nanos(), Some(500));
    assert_eq!(
        activity.value(),
        Some(PowerThermalValue::CpuActivityNanos(500))
    );
    assert_eq!(activity.energy_microjoules(), None);
    assert_eq!(activity.power_milliwatts(), None);
    assert_eq!(activity.temperature_millikelvin(), None);

    let temperature = query(PowerThermalKind::Temperature)
        .read(Some(sample(PowerThermalKind::Temperature, 300_000)));
    assert_eq!(temperature.temperature_millikelvin(), Some(300_000));
    assert_eq!(temperature.energy_microjoules(), None);
    assert_eq!(temperature.power_milliwatts(), None);
}

fn budget_authority() -> OptionalScopeAuthority {
    OptionalScopeAuthority {
        scope: SCOPE,
        max_milli_core: 200,
        window: window(2_000, 2_100),
        policy_version: POLICY_VERSION,
    }
}

fn budget_proposal() -> OptionalBudgetProposal {
    OptionalBudgetProposal {
        scope: SCOPE,
        class: BudgetClass::Optional,
        requested_milli_core: 100,
        window: window(2_000, 2_100),
        policy_version: POLICY_VERSION,
        expires_at_ns: NOW_NS + 100,
    }
}

#[test]
fn optional_budget_accepts_only_bounded_optional_scope() {
    let authority = budget_authority();
    let proposal = budget_proposal();
    assert_eq!(proposal.validate(&authority, NOW_NS), Ok(()));

    let mut at_limit = proposal;
    at_limit.requested_milli_core = authority.max_milli_core;
    assert_eq!(at_limit.validate(&authority, NOW_NS), Ok(()));

    let mut over_authority = proposal;
    over_authority.requested_milli_core = authority.max_milli_core + 1;
    assert_eq!(
        over_authority.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::ExceedsOptionalLimit)
    );

    let mut zero = proposal;
    zero.requested_milli_core = 0;
    assert_eq!(
        zero.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::InvalidValue)
    );

    let mut over_model = proposal;
    over_model.requested_milli_core = MAX_OPTIONAL_MILLI_CORE + 1;
    assert_eq!(
        over_model.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::InvalidValue)
    );

    let mut other_scope = proposal;
    other_scope.scope = OTHER_SCOPE;
    assert_eq!(
        other_scope.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::UnauthorizedScope)
    );

    let mut other_window = proposal;
    other_window.window = window(2_000, 2_101);
    assert_eq!(
        other_window.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::WindowMismatch)
    );

    let mut invalid_window = proposal;
    invalid_window.window = window(2_100, 2_100);
    assert_eq!(
        invalid_window.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::InvalidWindow)
    );

    let mut old_policy = proposal;
    old_policy.policy_version = POLICY_VERSION - 1;
    assert_eq!(
        old_policy.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::StalePolicyVersion)
    );

    let mut expired = proposal;
    expired.expires_at_ns = NOW_NS;
    assert_eq!(
        expired.validate(&authority, NOW_NS),
        Err(EnergyPolicyError::Expired)
    );

    let oversized_authority = OptionalScopeAuthority {
        max_milli_core: MAX_OPTIONAL_MILLI_CORE + 1,
        ..authority
    };
    assert_eq!(
        proposal.validate(&oversized_authority, NOW_NS),
        Err(EnergyPolicyError::InvalidAuthority)
    );
    let zero_authority = OptionalScopeAuthority {
        max_milli_core: 0,
        ..authority
    };
    assert_eq!(
        proposal.validate(&zero_authority, NOW_NS),
        Err(EnergyPolicyError::InvalidAuthority)
    );
}

#[test]
fn optional_budget_cannot_target_reserved_control_rt_or_own_quota() {
    let authority = budget_authority();
    let proposal = budget_proposal();
    for class in [
        BudgetClass::Reserved,
        BudgetClass::Control,
        BudgetClass::RealTime,
        BudgetClass::OwnQuota,
    ] {
        let mut rejected = proposal;
        rejected.class = class;
        assert_eq!(
            rejected.validate(&authority, NOW_NS),
            Err(EnergyPolicyError::BudgetClassNotOptional)
        );
    }
    // The rejected classes left the valid OPTIONAL candidate intact.
    assert_eq!(proposal.validate(&authority, NOW_NS), Ok(()));
}

fn effective_policy() -> EffectivePolicyView {
    EffectivePolicyView {
        scope: SCOPE,
        owner: OWNER,
        policy_version: POLICY_VERSION,
        config_generation: CONFIG_GENERATION,
        window: window(100, 200),
        valid_until_ns: NOW_NS + 100,
    }
}

fn edge_proposal() -> EdgePolicyProposal {
    EdgePolicyProposal {
        scope: SCOPE,
        owner: OWNER,
        policy_version: POLICY_VERSION,
        config_generation: CONFIG_GENERATION,
        snapshot_window: window(100, 200),
        mode: PolicyMode::Conservative,
        expires_at_ns: NOW_NS + 50,
    }
}

#[test]
fn edge_policy_is_advisory_only_and_requires_the_effective_owner() {
    let effective = effective_policy();
    let proposal = edge_proposal();
    assert_eq!(
        proposal.validate(&effective, NOW_NS),
        Ok(ProposalDisposition::AdvisoryOnly)
    );

    let mut wrong_owner = proposal;
    wrong_owner.owner = ConfigOwnerRef::new(OWNER.id + 1, OWNER.generation);
    assert_eq!(
        wrong_owner.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::OwnerNotEffective)
    );

    let mut wrong_scope = proposal;
    wrong_scope.scope = OTHER_SCOPE;
    assert_eq!(
        wrong_scope.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::UnauthorizedScope)
    );

    let mut old_policy = proposal;
    old_policy.policy_version = POLICY_VERSION - 1;
    assert_eq!(
        old_policy.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::StalePolicyVersion)
    );

    let mut old_configuration = proposal;
    old_configuration.config_generation = CONFIG_GENERATION - 1;
    assert_eq!(
        old_configuration.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::StaleConfigGeneration)
    );

    let mut old_snapshot = proposal;
    old_snapshot.snapshot_window = window(100, 201);
    assert_eq!(
        old_snapshot.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::StaleSnapshot)
    );

    let expired_snapshot = EffectivePolicyView {
        valid_until_ns: NOW_NS,
        ..effective
    };
    assert_eq!(
        proposal.validate(&expired_snapshot, NOW_NS),
        Err(EnergyPolicyError::StaleSnapshot)
    );

    let mut expired = proposal;
    expired.expires_at_ns = NOW_NS;
    assert_eq!(
        expired.validate(&effective, NOW_NS),
        Err(EnergyPolicyError::Expired)
    );
}

fn mode_authority(capability: ModeCapability) -> ModeAuthority {
    ModeAuthority {
        scope: SCOPE,
        owner: OWNER,
        policy_version: POLICY_VERSION,
        config_generation: CONFIG_GENERATION,
        capability,
    }
}

fn mode_request(mode: PolicyMode, request_key: u64) -> ModeRequest {
    ModeRequest {
        scope: SCOPE,
        mode,
        owner: OWNER,
        policy_version: POLICY_VERSION,
        config_generation: CONFIG_GENERATION,
        request_key,
        expires_at_ns: NOW_NS + 100,
    }
}

fn state_with_effective_normal() -> ModeState {
    let authority = mode_authority(ModeCapability::Supported);
    let mut state = ModeState::new();
    state
        .submit(mode_request(PolicyMode::Normal, 1), &authority, NOW_NS)
        .expect("valid request");
    state
        .owner_commit(&authority, NOW_NS)
        .expect("matching authority commit");
    state
        .owner_readback(&authority, PolicyMode::Normal, None)
        .expect("owner readback");
    state
}

#[test]
fn mode_desired_committed_and_effective_are_separate() {
    let authority = mode_authority(ModeCapability::Supported);
    let mut state = ModeState::new();
    assert_eq!(state.desired(), None);
    assert_eq!(state.committed(), None);
    assert_eq!(state.effective(), None);

    state
        .submit(mode_request(PolicyMode::Normal, 1), &authority, NOW_NS)
        .expect("desired request");
    assert_eq!(state.desired().expect("desired").mode, PolicyMode::Normal);
    assert_eq!(state.committed(), None);
    assert_eq!(state.effective(), None);

    state.owner_commit(&authority, NOW_NS).expect("commit");
    assert_eq!(
        state.committed().expect("committed").mode,
        PolicyMode::Normal
    );
    assert_eq!(state.effective(), None);

    state
        .owner_readback(&authority, PolicyMode::Normal, None)
        .expect("readback");
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Normal
    );

    state
        .submit(mode_request(PolicyMode::Throttle, 2), &authority, NOW_NS)
        .expect("second desired request");
    assert_eq!(state.desired().expect("desired").mode, PolicyMode::Throttle);
    assert_eq!(
        state.committed().expect("committed").mode,
        PolicyMode::Normal
    );
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Normal
    );

    state
        .owner_commit(&authority, NOW_NS)
        .expect("second commit");
    assert_eq!(
        state.committed().expect("committed").mode,
        PolicyMode::Throttle
    );
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Normal
    );

    state
        .owner_readback(&authority, PolicyMode::Throttle, None)
        .expect("second readback");
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Throttle
    );
}

#[test]
fn mode_request_requires_matching_authority_fresh_generation_and_expiry() {
    let authority = mode_authority(ModeCapability::Supported);
    let mut state = ModeState::new();
    let before = state;

    let mut old_policy = mode_request(PolicyMode::Normal, 1);
    old_policy.policy_version = POLICY_VERSION - 1;
    assert_eq!(
        state.submit(old_policy, &authority, NOW_NS),
        Err(EnergyPolicyError::StalePolicyVersion)
    );

    let mut old_configuration = mode_request(PolicyMode::Normal, 1);
    old_configuration.config_generation = CONFIG_GENERATION - 1;
    assert_eq!(
        state.submit(old_configuration, &authority, NOW_NS),
        Err(EnergyPolicyError::StaleConfigGeneration)
    );

    let mut wrong_owner = mode_request(PolicyMode::Normal, 1);
    wrong_owner.owner = ConfigOwnerRef::new(OWNER.id + 1, OWNER.generation);
    assert_eq!(
        state.submit(wrong_owner, &authority, NOW_NS),
        Err(EnergyPolicyError::AuthorityMismatch)
    );

    let mut wrong_scope = mode_request(PolicyMode::Normal, 1);
    wrong_scope.scope = OTHER_SCOPE;
    assert_eq!(
        state.submit(wrong_scope, &authority, NOW_NS),
        Err(EnergyPolicyError::UnauthorizedScope)
    );

    let mut expired = mode_request(PolicyMode::Normal, 1);
    expired.expires_at_ns = NOW_NS;
    assert_eq!(
        state.submit(expired, &authority, NOW_NS),
        Err(EnergyPolicyError::Expired)
    );

    let mut zero_key = mode_request(PolicyMode::Normal, 0);
    zero_key.request_key = 0;
    assert_eq!(
        state.submit(zero_key, &authority, NOW_NS),
        Err(EnergyPolicyError::InvalidRequestKey)
    );

    assert_eq!(state, before);
    state
        .submit(mode_request(PolicyMode::Normal, 1), &authority, NOW_NS)
        .expect("matching fresh request");
}

#[test]
fn mode_unknown_capability_does_not_switch_or_change_state() {
    let supported = mode_authority(ModeCapability::Supported);
    let unknown = mode_authority(ModeCapability::Unknown);
    let unsupported = mode_authority(ModeCapability::Unsupported);
    let mut state = state_with_effective_normal();

    let before = state;
    assert_eq!(
        state.submit(mode_request(PolicyMode::Throttle, 2), &unknown, NOW_NS),
        Err(EnergyPolicyError::CapabilityUnknown)
    );
    assert_eq!(state, before);
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Normal
    );

    assert_eq!(
        state.submit(mode_request(PolicyMode::Throttle, 2), &unsupported, NOW_NS),
        Err(EnergyPolicyError::CapabilityUnsupported)
    );
    assert_eq!(state, before);

    state
        .submit(mode_request(PolicyMode::Throttle, 2), &supported, NOW_NS)
        .expect("desired request under supported capability");
    let before = state;
    assert_eq!(
        state.owner_commit(&unknown, NOW_NS),
        Err(EnergyPolicyError::CapabilityUnknown)
    );
    assert_eq!(state, before);

    state.owner_commit(&supported, NOW_NS).expect("commit");
    let before = state;
    assert_eq!(
        state.owner_readback(&unknown, PolicyMode::Throttle, None),
        Err(EnergyPolicyError::CapabilityUnknown)
    );
    assert_eq!(state, before);
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Normal
    );
}

#[test]
fn mode_readback_needs_a_reason_when_effective_differs_from_committed() {
    let authority = mode_authority(ModeCapability::Supported);
    let mut state = ModeState::new();
    assert_eq!(
        state.owner_commit(&authority, NOW_NS),
        Err(EnergyPolicyError::NoDesiredRequest)
    );
    assert_eq!(
        state.owner_readback(&authority, PolicyMode::Normal, None),
        Err(EnergyPolicyError::NoCommittedRequest)
    );

    state
        .submit(mode_request(PolicyMode::Throttle, 1), &authority, NOW_NS)
        .expect("desired");
    state.owner_commit(&authority, NOW_NS).expect("commit");
    let before = state;
    assert_eq!(
        state.owner_readback(&authority, PolicyMode::Conservative, None),
        Err(EnergyPolicyError::DegradationRequired)
    );
    assert_eq!(state, before);
    assert_eq!(state.effective(), None);

    state
        .owner_readback(
            &authority,
            PolicyMode::Conservative,
            Some(DegradationReason::TransitionIncomplete),
        )
        .expect("degraded readback with a reason");
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Conservative
    );
    assert_eq!(
        state.degradation(),
        Some(DegradationReason::TransitionIncomplete)
    );
}

#[test]
fn mode_switch_keeps_accepted_obligations_and_retains_degradation_reason() {
    let authority = mode_authority(ModeCapability::Supported);
    let mut state = state_with_effective_normal();
    let first_epoch = state.admission_epoch();
    state.admit_obligation(11).expect("already-accepted work");
    let accepted_before = state.accepted_obligation(11).expect("witness");
    assert_eq!(accepted_before.admitted_mode, Some(PolicyMode::Normal));
    assert_eq!(accepted_before.admission_epoch, first_epoch);

    state
        .submit(mode_request(PolicyMode::Throttle, 2), &authority, NOW_NS)
        .expect("desired throttle");
    state
        .owner_commit(&authority, NOW_NS)
        .expect("commit throttle");
    state
        .owner_readback(
            &authority,
            PolicyMode::Conservative,
            Some(DegradationReason::SensorStale),
        )
        .expect("owner reports conservative effective mode");

    assert_eq!(state.desired().expect("desired").mode, PolicyMode::Throttle);
    assert_eq!(
        state.committed().expect("committed").mode,
        PolicyMode::Throttle
    );
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Conservative
    );
    assert_eq!(state.degradation(), Some(DegradationReason::SensorStale));
    let second_epoch = state.admission_epoch();
    assert!(second_epoch > first_epoch);
    assert_eq!(state.accepted_obligation(11), Some(accepted_before));
    assert_eq!(state.accepted_obligation_count(), 1);

    // A new desired request and owner commit do not erase the reason.
    state
        .submit(mode_request(PolicyMode::Normal, 3), &authority, NOW_NS)
        .expect("desired normal");
    state
        .owner_commit(&authority, NOW_NS)
        .expect("commit normal");
    assert_eq!(state.degradation(), Some(DegradationReason::SensorStale));
    assert_eq!(
        state.effective().expect("effective").mode,
        PolicyMode::Conservative
    );

    // Only newly admitted work gets the new epoch/effective mode.
    state.admit_obligation(12).expect("new work");
    let accepted_after = state.accepted_obligation(12).expect("witness");
    assert_eq!(accepted_after.admitted_mode, Some(PolicyMode::Conservative));
    assert_eq!(accepted_after.admission_epoch, second_epoch);
    assert_eq!(state.accepted_obligation(11), Some(accepted_before));
}
