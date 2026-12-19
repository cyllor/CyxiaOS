#![cfg(feature = "unified-cpu-pool")]
//! Host tests for the default-off eligibility observation adapter (A09-07 S1).
//!
//! These tests exercise a pure candidate model boundary only. They do not
//! touch the native scheduler, `authorize_business_core`, the role manifest or
//! any default dispatch path, and they are not a G1 acceptance claim.

use cyxia_kernel_core::security::unified_cpu::{
    CpuAdmissionState, CpuAffinity, CpuEligibilityDenial, CpuEligibilityRequest, CpuHealthState,
    CpuId, CpuIsaCapability, CpuOnlineState, CpuProfileError, IsaFeatures, PartitionAccess,
    PartitionId, UNIFIED_CPU_PROFILE_VERSION, UnifiedCpuProfile, UnifiedCpuRecord,
};
use cyxia_kernel_core::security::unified_cpu_observation::{
    CpuEvidenceInputs, EligibilityObservation, OBSERVATION_GAPS, ObservationDenial,
    ObservationEpochField, ObservationEpochs, ObservationError, ObservationGap,
};

const PROFILE_GENERATION: u64 = 21;
const EPOCHS: ObservationEpochs = ObservationEpochs {
    topology_epoch: 5,
    config_epoch: 6,
    snapshot_seq: 7,
};
const PART_A: PartitionId = PartitionId::new(2);
const BASE_FEATURES: IsaFeatures = IsaFeatures::BASE
    .union(IsaFeatures::FP)
    .union(IsaFeatures::ATOMICS);

const CPU0: CpuId = CpuId::new(0);
const CPU1: CpuId = CpuId::new(1);
const CPU2: CpuId = CpuId::new(2);
const CPU3: CpuId = CpuId::new(3);
const CPU7: CpuId = CpuId::new(7);

fn cpu_generation(id: CpuId) -> u64 {
    100 + u64::from(id.raw())
}

fn record(id: CpuId) -> UnifiedCpuRecord {
    UnifiedCpuRecord {
        cpu: id,
        generation: cpu_generation(id),
        online: CpuOnlineState::Online,
        health: CpuHealthState::Healthy,
        admission: CpuAdmissionState::Admitted,
        isa: CpuIsaCapability::Known(BASE_FEATURES),
        partition: PART_A,
    }
}

fn request(id: CpuId) -> CpuEligibilityRequest<'static> {
    CpuEligibilityRequest {
        cpu: id,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: cpu_generation(id),
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Any,
        partitions: PartitionAccess::Any,
    }
}

fn request_for(record: &UnifiedCpuRecord) -> CpuEligibilityRequest<'static> {
    CpuEligibilityRequest {
        cpu: record.cpu,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: record.generation,
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Any,
        partitions: PartitionAccess::Any,
    }
}

fn observation(records: &[UnifiedCpuRecord]) -> EligibilityObservation<'_> {
    EligibilityObservation::new(PROFILE_GENERATION, EPOCHS, records).expect("valid observation")
}

fn denied_for(mutation: impl FnOnce(&mut UnifiedCpuRecord)) -> ObservationDenial {
    let mut changed = record(CPU0);
    mutation(&mut changed);
    let records = [changed];
    observation(&records)
        .authorize(EPOCHS, request(CPU0))
        .expect_err("mutated CPU must be denied")
}

#[test]
fn four_cpu_observation_admits_cpu0_cpu1_and_cpu3_uniformly() {
    let mut draining = record(CPU2);
    draining.health = CpuHealthState::Draining;
    let records = [record(CPU0), record(CPU1), draining, record(CPU3)];
    let view = observation(&records);

    for id in [CPU0, CPU1, CPU3] {
        let eligible = view.authorize(EPOCHS, request(id)).expect("eligible CPU");
        assert_eq!(eligible.cpu(), id);
        assert_eq!(eligible.version(), UNIFIED_CPU_PROFILE_VERSION);
        assert_eq!(eligible.profile_generation(), PROFILE_GENERATION);
        assert_eq!(eligible.cpu_generation(), cpu_generation(id));
    }
    assert_eq!(
        view.authorize(EPOCHS, request(CPU2)),
        Err(ObservationDenial::Model(CpuEligibilityDenial::Draining))
    );
}

#[test]
fn one_and_two_cpu_observations_use_the_same_gate() {
    let single = [record(CPU7)];
    assert_eq!(
        observation(&single)
            .authorize(EPOCHS, request(CPU7))
            .map(|eligible| eligible.cpu()),
        Ok(CPU7)
    );

    let pair = [record(CPU0), record(CPU3)];
    let view = observation(&pair);
    for id in [CPU0, CPU3] {
        assert_eq!(
            view.authorize(EPOCHS, request(id))
                .map(|eligible| eligible.cpu()),
            Ok(id)
        );
    }
}

#[test]
fn sparse_locator_is_ordinary_but_absent_locator_is_not_declared() {
    let records = [record(CPU0), record(CPU7)];
    let view = observation(&records);
    assert_eq!(
        view.authorize(EPOCHS, request(CPU7))
            .map(|eligible| eligible.cpu()),
        Ok(CPU7)
    );
    assert_eq!(
        view.authorize(EPOCHS, request(CPU3)),
        Err(ObservationDenial::NotDeclared)
    );
}

#[test]
fn empty_observation_is_a_valid_no_candidate() {
    let none: [UnifiedCpuRecord; 0] = [];
    let empty = observation(&none);
    assert!(empty.is_empty());
    assert_eq!(
        empty.authorize(EPOCHS, request(CPU0)),
        Err(ObservationDenial::NoCandidate)
    );
    // An empty snapshot is not an empty-truth ALLOW even when every optional
    // constraint is universal.
    assert_eq!(
        empty.profile(),
        UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, PROFILE_GENERATION, &none).unwrap()
    );
}

#[test]
fn unknown_observations_and_missing_guest_evidence_fail_closed() {
    assert_eq!(
        denied_for(|entry| entry.online = CpuOnlineState::Unknown),
        ObservationDenial::Model(CpuEligibilityDenial::OnlineUnknown)
    );
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Unknown),
        ObservationDenial::Model(CpuEligibilityDenial::HealthUnknown)
    );
    assert_eq!(
        denied_for(|entry| entry.admission = CpuAdmissionState::Unknown),
        ObservationDenial::Model(CpuEligibilityDenial::AdmissionUnknown)
    );
    assert_eq!(
        denied_for(|entry| entry.isa = CpuIsaCapability::Unknown),
        ObservationDenial::Model(CpuEligibilityDenial::CapabilityUnknown)
    );
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Suspect),
        ObservationDenial::Model(CpuEligibilityDenial::Suspect)
    );
    assert_eq!(
        denied_for(|entry| entry.online = CpuOnlineState::Offline),
        ObservationDenial::Model(CpuEligibilityDenial::Offline)
    );
}

#[test]
fn stale_epochs_generations_and_empty_requests_are_denied() {
    let records = [record(CPU0)];
    let view = observation(&records);

    let stale_cases = [
        (
            ObservationEpochs {
                topology_epoch: EPOCHS.topology_epoch - 1,
                ..EPOCHS
            },
            ObservationEpochField::Topology,
        ),
        (
            ObservationEpochs {
                config_epoch: EPOCHS.config_epoch + 1,
                ..EPOCHS
            },
            ObservationEpochField::Config,
        ),
        (
            ObservationEpochs {
                snapshot_seq: EPOCHS.snapshot_seq + 1,
                ..EPOCHS
            },
            ObservationEpochField::SnapshotSequence,
        ),
    ];
    for (current, field) in stale_cases {
        assert_eq!(
            view.authorize(current, request(CPU0)),
            Err(ObservationDenial::Stale(field))
        );
    }

    let mut stale_profile = request(CPU0);
    stale_profile.profile_generation = PROFILE_GENERATION - 1;
    assert_eq!(
        view.authorize(EPOCHS, stale_profile),
        Err(ObservationDenial::Model(
            CpuEligibilityDenial::StaleProfileGeneration
        ))
    );

    let mut stale_cpu = request(CPU0);
    stale_cpu.cpu_generation -= 1;
    assert_eq!(
        view.authorize(EPOCHS, stale_cpu),
        Err(ObservationDenial::Model(
            CpuEligibilityDenial::StaleCpuGeneration
        ))
    );

    let mut zero_profile = request(CPU0);
    zero_profile.profile_generation = 0;
    assert_eq!(
        view.authorize(EPOCHS, zero_profile),
        Err(ObservationDenial::Model(
            CpuEligibilityDenial::ZeroProfileGeneration
        ))
    );
}

#[test]
fn construction_rejects_zero_epochs_and_invalid_model_profiles() {
    let records = [record(CPU0)];
    assert_eq!(
        EligibilityObservation::new(
            PROFILE_GENERATION,
            ObservationEpochs {
                topology_epoch: 0,
                ..EPOCHS
            },
            &records
        )
        .unwrap_err(),
        ObservationError::ZeroEpoch(ObservationEpochField::Topology)
    );
    assert_eq!(
        EligibilityObservation::new(
            PROFILE_GENERATION,
            ObservationEpochs {
                config_epoch: 0,
                ..EPOCHS
            },
            &records
        )
        .unwrap_err(),
        ObservationError::ZeroEpoch(ObservationEpochField::Config)
    );
    assert_eq!(
        EligibilityObservation::new(
            PROFILE_GENERATION,
            ObservationEpochs {
                snapshot_seq: 0,
                ..EPOCHS
            },
            &records
        )
        .unwrap_err(),
        ObservationError::ZeroEpoch(ObservationEpochField::SnapshotSequence)
    );
    assert_eq!(
        EligibilityObservation::new(0, EPOCHS, &records).unwrap_err(),
        ObservationError::Profile(CpuProfileError::ZeroProfileGeneration)
    );
    let duplicate = [record(CPU0), record(CPU0)];
    assert_eq!(
        EligibilityObservation::new(PROFILE_GENERATION, EPOCHS, &duplicate).unwrap_err(),
        ObservationError::Profile(CpuProfileError::DuplicateCpu)
    );
}

#[test]
fn adapter_gap_list_remains_explicit() {
    for gap in [
        ObservationGap::NoProtectedCpuInventory,
        ObservationGap::NoAuthoritativeQualificationObservation,
        ObservationGap::NoFrozenCapabilityCatalogue,
        ObservationGap::NoCoherentObservationEpochs,
        ObservationGap::NoPlacementPolicySource,
        ObservationGap::ModelLacksA0901Predicates,
    ] {
        assert!(OBSERVATION_GAPS.contains(&gap));
    }
}

#[cfg(any(feature = "v0302-candidate", feature = "v0303-realtime"))]
mod v0302_bridge {
    use super::*;
    use core::num::NonZeroU64;

    use cyxia_kernel_core::security::unified_cpu_observation::observe_v0302_cpu;
    use cyxia_kernel_core::v0302::topology::{
        CpuRef, CpuState, CpuTopology, Qualification, Requirements,
    };

    const CODE_ACK: NonZeroU64 = NonZeroU64::new(9).unwrap();

    fn qualified<const N: usize>(ids: [u64; N]) -> (CpuTopology<N>, [CpuRef; N]) {
        let mut topology = CpuTopology::<N>::new(0, NonZeroU64::new(1).unwrap());
        let mut refs = [CpuRef::new(0, NonZeroU64::MIN); N];
        for (slot, id) in refs.iter_mut().zip(ids) {
            let reference = topology.discover(id, 1).unwrap();
            topology
                .qualify(Qualification {
                    cpu: reference,
                    protection_verified: true,
                    clock_verified: true,
                    resources_reserved: true,
                    code_ack: CODE_ACK,
                })
                .unwrap();
            *slot = reference;
        }
        (topology, refs)
    }

    fn evidence() -> CpuEvidenceInputs {
        CpuEvidenceInputs {
            isa: CpuIsaCapability::Known(BASE_FEATURES),
            admission: CpuAdmissionState::Admitted,
            partition: PART_A,
        }
    }

    fn observe<const N: usize>(
        topology: &CpuTopology<N>,
        refs: &[CpuRef; N],
    ) -> [UnifiedCpuRecord; N] {
        core::array::from_fn(|index| {
            let cpu = topology.cpu(refs[index]).expect("declared CPU");
            observe_v0302_cpu(&cpu, evidence()).expect("locator fits the model")
        })
    }

    fn epochs_for<const N: usize>(topology: &CpuTopology<N>) -> ObservationEpochs {
        ObservationEpochs {
            topology_epoch: topology.epoch().get(),
            config_epoch: EPOCHS.config_epoch,
            snapshot_seq: EPOCHS.snapshot_seq,
        }
    }

    #[test]
    fn qualified_v0302_cpus_project_to_unified_records() {
        let (topology, refs) = qualified([0, 1, 3, 13]);
        let records = observe(&topology, &refs);
        let epochs = epochs_for(&topology);
        let view = EligibilityObservation::new(PROFILE_GENERATION, epochs, &records).unwrap();

        for record in &records {
            assert_eq!(
                view.authorize(epochs, request_for(record))
                    .map(|eligible| eligible.cpu()),
                Ok(record.cpu)
            );
        }

        // Sparse ID 13 is a normal locator, not a dense array index.
        assert_eq!(records[3].cpu, CpuId::new(13));
        assert_eq!(
            topology.cpu(refs[3]).map(|cpu| cpu.state),
            Some(CpuState::Online)
        );
    }

    #[test]
    fn v0302_lifecycle_states_are_projected_to_denials() {
        let (mut topology, refs) = qualified([0, 1, 3, 7]);
        topology.begin_drain(refs[1]).unwrap();
        topology.mark_suspect(refs[2]).unwrap();
        topology.mark_suspect(refs[3]).unwrap();
        topology.quarantine(refs[3]).unwrap();

        let records = observe(&topology, &refs);
        let epochs = epochs_for(&topology);
        let view = EligibilityObservation::new(PROFILE_GENERATION, epochs, &records).unwrap();

        assert_eq!(
            view.authorize(epochs, request_for(&records[1])),
            Err(ObservationDenial::Model(CpuEligibilityDenial::Draining))
        );
        assert_eq!(
            view.authorize(epochs, request_for(&records[2])),
            Err(ObservationDenial::Model(CpuEligibilityDenial::Suspect))
        );
        assert_eq!(
            view.authorize(epochs, request_for(&records[3])),
            Err(ObservationDenial::Model(CpuEligibilityDenial::Unhealthy))
        );
    }

    #[test]
    fn verifying_cpu_and_missing_capability_are_unknown() {
        let mut topology = CpuTopology::<1>::new(0, NonZeroU64::new(1).unwrap());
        let reference = topology.discover(0, 1).unwrap();
        let cpu = topology.cpu(reference).unwrap();
        let record = observe_v0302_cpu(&cpu, evidence()).unwrap();
        assert_eq!(record.online, CpuOnlineState::Unknown);
        assert_eq!(record.health, CpuHealthState::Unknown);
        let records = [record];
        assert_eq!(
            observation(&records).authorize(EPOCHS, request_for(&records[0])),
            Err(ObservationDenial::Model(
                CpuEligibilityDenial::OnlineUnknown
            ))
        );

        let (topology, refs) = qualified([0]);
        let cpu = topology.cpu(refs[0]).unwrap();
        let record = observe_v0302_cpu(
            &cpu,
            CpuEvidenceInputs {
                isa: CpuIsaCapability::Unknown,
                ..evidence()
            },
        )
        .unwrap();
        let records = [record];
        assert_eq!(
            observation(&records).authorize(EPOCHS, request_for(&records[0])),
            Err(ObservationDenial::Model(
                CpuEligibilityDenial::CapabilityUnknown
            ))
        );
    }

    #[test]
    fn locators_above_the_model_width_are_rejected_not_truncated() {
        let mut topology = CpuTopology::<1>::new(0, NonZeroU64::new(1).unwrap());
        let raw = 1u64 << 39;
        let reference = topology.discover(raw, 1).unwrap();
        let cpu = topology.cpu(reference).unwrap();
        assert_eq!(
            observe_v0302_cpu(&cpu, evidence()),
            Err(ObservationError::LocatorOutOfRange(raw))
        );
    }

    #[test]
    fn a0902_model_does_not_evaluate_code_ack_so_it_is_not_a_permit() {
        let (mut topology, refs) = qualified([0]);
        let next_code_ack = CODE_ACK.checked_add(1).unwrap();
        topology.acknowledge_code(refs[0], next_code_ack).unwrap();

        let requirements = Requirements {
            features: 0,
            code_generation: CODE_ACK,
            affinity: None,
            partition: None,
        };
        assert!(!topology.permits(refs[0], requirements));

        // The A09-02 model has no code_ack field, so the projection is still
        // eligible. This witness pins the gap; it is not a dispatch decision.
        let records = observe(&topology, &refs);
        let epochs = epochs_for(&topology);
        let view = EligibilityObservation::new(PROFILE_GENERATION, epochs, &records).unwrap();
        assert_eq!(
            view.authorize(epochs, request_for(&records[0]))
                .map(|e| e.cpu()),
            Ok(CPU0)
        );
    }
}
