//! F07 delivery, F14 request/terminal facts and F10 group readback.
//! All times and sensor inputs below are host arithmetic vectors.
#![cfg(feature = "edge-observation")]
use cyxia_kernel_core::control_plane::{
    Identity,
    cost_observation_v040::{MeasurementStatus, MeasurementWindow, Quality, ScopeId},
    energy_policy_v040::{
        ConfigOwnerRef, DegradationReason, EnergyObservation, GroupPower, ModeAuthority,
        ModeCapability, ModeRequest, ModeState, PolicyMode, PowerThermalKind, PowerThermalRead,
        PowerThermalSample, SensorId, SensorValidity, TransitionSupply,
    },
};
use cyxia_kernel_core::security::{
    device_query_v040::*,
    edge_experience_v040::{
        ClockDomain, ClockQuality, EdgeExperienceView, ProbeKind, ProbeSet, RequestId, RequestKey,
        RequestProgress, Selection, TerminalKind, TimeDelta, Timestamp, ViewScope,
    },
};
use cyxia_net_transport::{
    connection_pool::{ConnectionKey, ConnectionPool},
    stream_window::{
        Chunk, Error, StreamKey, StreamLimits, StreamWindow,
        experience::{ObservationError, OutputBinding, OutputObservation},
    },
};

const OWNER: ModeAuthority = ModeAuthority {
    owner: ConfigOwnerRef::new(71, 5),
    scope: ScopeId::new(8),
    policy_version: 1,
    config_generation: 6,
    capability: ModeCapability::Supported,
};
const SENSOR: SensorId = SensorId::new(23, 9);
const DEVICE: DeviceIdentity = DeviceIdentity { persistent_id: 17 };
const SUBJECT: Identity = Identity {
    id: 4,
    generation: 9,
};

fn observation() -> OutputObservation {
    OutputObservation {
        key: RequestKey::new(ViewScope::new(SUBJECT, 7), RequestId::new(19)),
        connection: ConnectionKey {
            security_domain: 7,
            subject: 4,
            protocol: 6,
            address: [127, 0, 0, 1],
            port: 44,
            trust_generation: 1,
            authorization_generation: 2,
            network: 1,
        },
        clock: ClockDomain(5),
        quality: ClockQuality::Sampled,
        outcome: TerminalKind::Success,
    }
}

fn stamp(ns: u64) -> Timestamp {
    Timestamp::new(ns, ClockDomain(5), ClockQuality::Sampled)
}

fn view(obs: OutputObservation, generation: u64) -> EdgeExperienceView {
    let mut probes = ProbeSet::new();
    for probe in [
        ProbeKind::Arrival,
        ProbeKind::FirstValidByte,
        ProbeKind::TerminalOutcome,
    ] {
        probes.bind(probe, SUBJECT, generation).unwrap();
    }
    let mut view = EdgeExperienceView::new(obs.key.view, Selection::Selected, probes).unwrap();
    view.record_offered(obs.key, stamp(5)).unwrap();
    view.record_admitted(obs.key, stamp(6)).unwrap();
    view
}

fn intent(mode: PolicyMode, request_key: u64) -> ModeRequest {
    ModeRequest {
        mode,
        request_key,
        owner: OWNER.owner,
        scope: OWNER.scope,
        policy_version: OWNER.policy_version,
        config_generation: OWNER.config_generation,
        expires_at_ns: 20,
    }
}

fn group(devices: &mut DeviceIoModel) -> GroupPower<'_> {
    let mut mode = ModeState::new();
    mode.submit(intent(PolicyMode::Normal, 1), &OWNER, 1)
        .unwrap();
    mode.owner_commit(&OWNER, 2).unwrap();
    mode.owner_readback(&OWNER, PolicyMode::Normal, None)
        .unwrap();
    mode.admit_obligation(81).unwrap();
    GroupPower::new(mode, devices)
}

fn stream() -> (ConnectionPool<1>, StreamWindow<1, 2>, OutputBinding) {
    let obs = observation();
    let mut pool = ConnectionPool::new();
    let ticket = pool.acquire(obs.connection).unwrap().ticket;
    let mut window = StreamWindow::new();
    let stream = window
        .open_checked(
            &pool,
            ticket,
            StreamKey {
                request_key: obs.key.request.raw(),
                effect_key: 12,
            },
            StreamLimits {
                send_credit: 8,
                recv_credit: 8,
            },
        )
        .unwrap();
    (
        pool,
        window,
        OutputBinding {
            stream,
            key: obs.key,
            connection: obs.connection,
        },
    )
}

fn energy() -> EnergyObservation {
    EnergyObservation {
        sample: PowerThermalSample {
            sensor: SENSOR,
            validity: SensorValidity::Valid,
            quality: Quality::Measured,
            window: MeasurementWindow::new(5, 14),
            kind: PowerThermalKind::Energy,
            value: 612,
        },
        now: stamp(16),
    }
}

#[test]
fn publication_requires_the_matching_stream_scope_generation_and_actual_delivery() {
    let (mut pool, mut window, binding) = stream();
    let mut devices = DeviceIoModel::new();
    let mut power = group(&mut devices);
    let obs = observation();
    let mut live = view(obs, 1);
    let stream = binding.stream;
    window
        .submit(
            stream,
            stream.connection(),
            stream.key(),
            20,
            0,
            Chunk {
                digest: 11,
                len: 3,
                terminal: true,
            },
            30,
            7,
        )
        .unwrap();
    assert!(
        power
            .bind_request(&OWNER, 99, &live, obs.key, None)
            .is_err()
    );
    assert_eq!(
        window.observe_power_output(stream, &pool, obs, &mut live, &power, None),
        Err(ObservationError::Binding)
    );
    power
        .bind_request(&OWNER, 81, &live, obs.key, Some(SENSOR))
        .unwrap();
    assert!(
        power
            .bind_request(&OWNER, 81, &live, obs.key, None)
            .is_err()
    );
    assert_eq!(
        window.deliver_observed_to(binding, &pool, stamp(9), &mut live, |_| Err(
            Error::Capacity
        )),
        Err(Error::Capacity)
    );
    assert_eq!(
        window.observe_power_output(stream, &pool, obs, &mut live, &power, None),
        Err(ObservationError::Incomplete)
    );
    assert_eq!(
        power
            .request_status(&live, obs.key, None)
            .unwrap()
            .first_byte,
        None
    );
    for t in [11, 14] {
        window
            .deliver_observed_to(binding, &pool, stamp(t), &mut live, |_| Ok(()))
            .unwrap()
            .observation
            .unwrap();
    }
    let mut changed = view(obs, 2);
    assert_eq!(
        window.observe_power_output(stream, &pool, obs, &mut changed, &power, None),
        Err(ObservationError::Binding)
    );
    assert_eq!(changed.counts().still_inflight, 1);
    let mut other = obs;
    other.key.view.subject.generation += 1;
    let mut stale = view(other, 1);
    assert_eq!(
        window.observe_power_output(stream, &pool, other, &mut stale, &power, None),
        Err(ObservationError::Binding)
    );
    assert_eq!(stale.counts().still_inflight, 1);
    let facts = window
        .observe_power_output(stream, &pool, obs, &mut live, &power, Some(energy()))
        .unwrap();
    assert_eq!(facts.progress, RequestProgress::Terminal);
    assert_eq!(
        facts.first_byte,
        Some(TimeDelta::Ordered {
            ns: 6,
            quality: ClockQuality::Sampled
        })
    );
    assert_eq!(
        facts.correct_completion,
        Some(TimeDelta::Ordered {
            ns: 9,
            quality: ClockQuality::Sampled
        })
    );
    assert_eq!(facts.domain_energy.energy_microjoules(), Some(612));
    assert_eq!(facts.first_byte_status(), MeasurementStatus::Present);
    assert_eq!(
        facts.correct_completion_status(),
        MeasurementStatus::Present
    );
    assert_eq!(facts.energy_status(), MeasurementStatus::Present);
    assert!(matches!(
        window.observe_power_output(stream, &pool, obs, &mut live, &power, None),
        Err(ObservationError::View(_))
    ));
    assert_eq!(live.counts().correct_terminal, 1);
    pool.invalidate(obs.connection);
    assert_eq!(
        window.observe_power_output(stream, &pool, obs, &mut live, &power, None),
        Err(ObservationError::Binding)
    );
    {
        let mut invalid = energy();
        invalid.sample.quality = Quality::Estimated;
        assert_eq!(
            power
                .request_status(&live, obs.key, Some(invalid))
                .unwrap()
                .domain_energy,
            PowerThermalRead::Unknown
        );
        invalid.sample.quality = Quality::Measured;
        invalid.sample.sensor.generation += 1;
        assert_eq!(
            power
                .request_status(&live, obs.key, Some(invalid))
                .unwrap()
                .domain_energy,
            PowerThermalRead::Unknown
        );
    }
    live.record_observation_loss(1).unwrap();
    let lost = power
        .request_status(&live, obs.key, Some(energy()))
        .unwrap();
    assert_eq!(lost.first_byte, None);
    assert_eq!(lost.correct_completion, None);
    assert_eq!(lost.terminal, Some(TerminalKind::Success));
    assert_eq!(lost.domain_energy, PowerThermalRead::Unknown);
}

fn register_control_group(devices: &mut DeviceIoModel) -> PowerApplyRequest {
    devices
        .register_device(DeviceRegistration {
            identity: DEVICE,
            instance_name: 1,
            generation: 3,
            capability_version: 5,
            media_limit: 1,
            queue_limit: 1,
        })
        .unwrap();
    devices
        .publish_capability(DEVICE, 3, 5, CAP_POWER_APPLY, CapabilitySupport::Supported)
        .unwrap();
    let group = PowerGroup {
        group_id: OWNER.scope.raw(),
        control_epoch: 7,
        transition_epoch: 4,
        proposal_version: 6,
    };
    devices.register_power_group(group, &[DEVICE]).unwrap();
    let authority = PowerAuthorization {
        principal: OWNER.owner.id,
        group_id: group.group_id,
        control_epoch: group.control_epoch,
        authorization_generation: 11,
    };
    devices.install_power_authorization(authority).unwrap();
    PowerApplyRequest {
        authority,
        group_id: group.group_id,
        control_epoch: group.control_epoch,
        transition_epoch: group.transition_epoch,
        proposal_version: group.proposal_version,
        affected_contracts: 1,
    }
}

#[test]
fn empty_or_timed_out_delivery_preserves_the_actual_degraded_mode_and_original_admission() {
    for outcome in [
        TerminalKind::Timeout,
        TerminalKind::Unknown,
        TerminalKind::Success,
    ] {
        let (pool, mut window, binding) = stream();
        let mut obs = observation();
        obs.outcome = outcome;
        let mut live = view(obs, 1);
        let mut devices = DeviceIoModel::new();
        let request = register_control_group(&mut devices);
        let mut power = group(&mut devices);
        power
            .bind_request(&OWNER, 81, &live, obs.key, None)
            .unwrap();
        let floor = TransitionSupply {
            contract_key: 81,
            required_ns: 5,
            guaranteed_ns: [Some(7), None, None],
        };
        power
            .prepare(
                &OWNER,
                intent(PolicyMode::Throttle, 2),
                request,
                &[floor],
                7,
            )
            .unwrap();
        let read = |outcome| PowerMemberReadback {
            identity: DEVICE,
            device_generation: 3,
            capability_version: 5,
            outcome,
        };
        power
            .readback(&OWNER, &request, &[read(PowerMemberOutcome::Unknown)], 8)
            .unwrap();
        let pending = power.request_status(&live, obs.key, None).unwrap();
        assert_eq!(pending.transition, Some((7, 4)));
        assert_eq!(pending.readback, Some(PowerApplyStatus::Unknown));
        assert_eq!(pending.last_effective, Some(PolicyMode::Normal));
        assert_eq!(
            pending.degradation,
            Some(DegradationReason::TransitionIncomplete)
        );
        assert!(pending.protected);
        assert_eq!(pending.first_byte_status(), MeasurementStatus::NotRun);
        power
            .readback_effective(
                &OWNER,
                &request,
                &[read(PowerMemberOutcome::Applied)],
                9,
                PolicyMode::Conservative,
                Some(DegradationReason::SensorUnavailable),
            )
            .unwrap();
        let stream = binding.stream;
        window
            .submit(
                stream,
                stream.connection(),
                stream.key(),
                20,
                0,
                Chunk {
                    digest: 11,
                    len: 0,
                    terminal: true,
                },
                30,
                10,
            )
            .unwrap();
        for t in [11, 14] {
            window
                .deliver_observed_to(binding, &pool, stamp(t), &mut live, |_| Ok(()))
                .unwrap()
                .observation
                .unwrap();
        }
        let facts = window
            .observe_power_output(stream, &pool, obs, &mut live, &power, Some(energy()))
            .unwrap();
        assert_eq!(facts.desired, Some(PolicyMode::Throttle));
        assert_eq!(facts.committed, Some(PolicyMode::Throttle));
        assert_eq!(facts.admitted_mode, Some(PolicyMode::Normal));
        assert_eq!(facts.last_effective, Some(PolicyMode::Conservative));
        assert_eq!(
            facts.degradation,
            Some(DegradationReason::SensorUnavailable)
        );
        assert_eq!(facts.readback, Some(PowerApplyStatus::Applied));
        assert!(facts.protected);
        assert_eq!(facts.first_byte, None);
        assert_eq!(facts.first_byte_status(), MeasurementStatus::NotMeasurable);
        assert_eq!(facts.energy_status(), MeasurementStatus::NotMeasurable);
        assert_eq!(
            facts.correct_completion.is_some(),
            outcome == TerminalKind::Success
        );
        assert_eq!(facts.terminal, Some(outcome));
        assert_eq!(facts.confirmed_empty, outcome != TerminalKind::Unknown);
        assert_eq!(facts.domain_energy, PowerThermalRead::NotMeasurable);
        assert_eq!(power.state().accepted_obligation_count(), 1);
        assert!(power.admit_obligation(82).is_err());
    }
}

#[test]
fn incomparable_clocks_and_missing_probes_have_no_latency_or_energy_claim() {
    for probes in [false, true] {
        let mut devices = DeviceIoModel::new();
        let mut power = group(&mut devices);
        let obs = observation();
        let mut live = if probes {
            view(obs, 1)
        } else {
            let mut row =
                EdgeExperienceView::new(obs.key.view, Selection::Selected, ProbeSet::new())
                    .unwrap();
            row.record_offered(obs.key, stamp(5)).unwrap();
            row.record_admitted(obs.key, stamp(6)).unwrap();
            row
        };
        power
            .bind_request(&OWNER, 81, &live, obs.key, Some(SENSOR))
            .unwrap();
        live.record_first_valid_byte(
            obs.key,
            Timestamp::new(10, obs.clock, ClockQuality::Unknown),
        )
        .unwrap();
        live.record_terminal(
            obs.key,
            TerminalKind::Success,
            Timestamp::new(14, ClockDomain(7), ClockQuality::Sampled),
        )
        .unwrap();
        let result = power
            .request_status(&live, obs.key, Some(energy()))
            .unwrap();
        assert_eq!(
            result.first_byte,
            probes.then_some(TimeDelta::MissingClockQuality)
        );
        assert_eq!(
            result.correct_completion,
            probes.then_some(TimeDelta::DifferentClockDomain)
        );
        assert_eq!(result.first_byte_status(), MeasurementStatus::NotMeasurable);
        assert_eq!(
            result.correct_completion_status(),
            MeasurementStatus::NotMeasurable
        );
        assert_eq!(result.energy_status(), MeasurementStatus::NotMeasurable);
        assert_eq!(result.domain_energy.energy_microjoules(), None);
    }
}
