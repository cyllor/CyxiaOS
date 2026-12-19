#![cfg(feature = "unified-cpu-pool")]
//! Host tests for the W08 default-off route adapter and its model-minted
//! eligibility input seam.
//!
//! These tests exercise only pure models. No hardware access, GIC/SGIR,
//! `signed_business`, `smp`, scheduler, budget or receipt is involved. They
//! are not a G1, native or acceptance result.

use cyxia_contracts::CpuId as RouteCpuId;
use cyxia_kernel_core::security::unified_cpu::{
    CpuAdmissionState, CpuAffinity, CpuEligibilityRequest, CpuHealthState, CpuId as ModelCpuId,
    CpuIsaCapability, CpuOnlineState, IsaFeatures, PartitionAccess, PartitionId, UnifiedCpuRecord,
};
use cyxia_kernel_core::security::unified_cpu_observation::{
    EligibilityObservation, ObservationEpochField, ObservationEpochs,
};
use cyxia_kernel_core::security::unified_cpu_wake_route::{
    MAX_WAKE_TARGETS, UNIFIED_CPU_WAKE_ROUTE_VERSION, WakeAudience, WakeNoticeKind, WakeRouteError,
    WakeRouteTable, WakeTargetRegistration,
};
use cyxia_kernel_core::security::unified_cpu_wake_route_adapter::{
    WakeRouteAdapterError, plan_from_eligible, plan_from_observation, wake_cpu_from_eligible,
};

const PROFILE_GEN: u64 = 7;
const EPOCHS: ObservationEpochs = ObservationEpochs {
    topology_epoch: 3,
    config_epoch: 4,
    snapshot_seq: 5,
};

fn record(cpu: u32, generation: u64) -> UnifiedCpuRecord {
    UnifiedCpuRecord {
        cpu: ModelCpuId::new(cpu),
        generation,
        online: CpuOnlineState::Online,
        health: CpuHealthState::Healthy,
        admission: CpuAdmissionState::Admitted,
        isa: CpuIsaCapability::Known(IsaFeatures::BASE | IsaFeatures::ATOMICS),
        partition: PartitionId::new(1),
    }
}

fn request(cpu: u32, generation: u64) -> CpuEligibilityRequest<'static> {
    CpuEligibilityRequest {
        cpu: ModelCpuId::new(cpu),
        profile_generation: PROFILE_GEN,
        cpu_generation: generation,
        required_features: IsaFeatures::BASE,
        affinity: CpuAffinity::Any,
        partitions: PartitionAccess::Any,
    }
}

fn registration(cpu: u16, generation: u64, target: u8) -> WakeTargetRegistration {
    WakeTargetRegistration {
        cpu: RouteCpuId(cpu),
        cpu_generation: generation,
        target,
    }
}

fn table(registrations: &[WakeTargetRegistration]) -> WakeRouteTable<'_> {
    WakeRouteTable::new(UNIFIED_CPU_WAKE_ROUTE_VERSION, registrations)
        .expect("valid wake registration snapshot")
}

fn observation(records: &[UnifiedCpuRecord]) -> EligibilityObservation<'_> {
    EligibilityObservation::new(PROFILE_GEN, EPOCHS, records).expect("valid observation")
}

fn recipients(
    plan: &cyxia_kernel_core::security::unified_cpu_wake_route::WakeHintPlan,
) -> Vec<u16> {
    plan.recipients().map(|cpu| cpu.0).collect()
}

#[test]
fn observation_admits_only_eligible_records_and_routes_them() {
    let records = [
        record(0, 11),
        UnifiedCpuRecord {
            health: CpuHealthState::Draining,
            ..record(1, 12)
        },
        record(2, 13),
        UnifiedCpuRecord {
            online: CpuOnlineState::Offline,
            ..record(3, 14)
        },
    ];
    let registrations = [
        registration(0, 11, 0b0001),
        registration(1, 12, 0b0010),
        registration(2, 13, 0b0100),
        registration(3, 14, 0b1000),
    ];
    let seen = observation(&records);
    let routes = table(&registrations);
    let requests = [
        request(0, 11),
        request(1, 12),
        request(2, 13),
        request(3, 14),
    ];

    let plan = plan_from_observation(
        &routes,
        WakeNoticeKind::SettlementHint,
        &seen,
        EPOCHS,
        &requests,
        WakeAudience::AllEligible,
    )
    .expect("two eligible CPUs route");
    assert_eq!(plan.kind(), WakeNoticeKind::SettlementHint);
    assert_eq!(plan.recipient_count(), 2);
    assert_eq!(recipients(&plan), vec![0, 2]);
    assert_eq!(plan.target_mask(), 0b0101);
    assert!(!plan.includes(RouteCpuId(1)));
    assert!(!plan.includes(RouteCpuId(3)));

    // A denied (draining) CPU is not in the eligible set, so naming it as an
    // explicit recipient is rejected rather than widening the route.
    let subset = [RouteCpuId(1)];
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &requests,
            WakeAudience::EligibleSubset(&subset),
        ),
        Err(WakeRouteAdapterError::Route(
            WakeRouteError::RecipientNotEligible(RouteCpuId(1))
        ))
    );

    // Sender exclusion is still just audience selection: a sender that is not
    // itself eligible does not widen or narrow eligibility.
    let without_sender = plan_from_observation(
        &routes,
        WakeNoticeKind::RealtimeReleaseHint,
        &seen,
        EPOCHS,
        &requests,
        WakeAudience::AllEligibleExcept(RouteCpuId(9)),
    )
    .expect("sender need not be eligible");
    assert_eq!(recipients(&without_sender), vec![0, 2]);
}

#[test]
fn stale_observation_epochs_refuse_the_whole_route() {
    let records = [record(0, 11), record(2, 13)];
    let registrations = [registration(0, 11, 0b0001), registration(2, 13, 0b0100)];
    let seen = observation(&records);
    let routes = table(&registrations);
    let requests = [request(0, 11), request(2, 13)];

    let stale_topology = ObservationEpochs {
        topology_epoch: EPOCHS.topology_epoch + 1,
        ..EPOCHS
    };
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            stale_topology,
            &requests,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::Topology
        ))
    );
    let stale_config = ObservationEpochs {
        config_epoch: EPOCHS.config_epoch + 1,
        ..EPOCHS
    };
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            stale_config,
            &requests,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::Config
        ))
    );
    let stale_sequence = ObservationEpochs {
        snapshot_seq: EPOCHS.snapshot_seq + 1,
        ..EPOCHS
    };
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            stale_sequence,
            &requests,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::SnapshotSequence
        ))
    );
}

#[test]
fn wrong_generation_and_unknown_requests_never_become_eligible() {
    let records = [record(0, 11), record(2, 13)];
    let registrations = [registration(0, 11, 0b0001), registration(2, 13, 0b0100)];
    let seen = observation(&records);
    let routes = table(&registrations);

    // CPU 0's generation is stale (12 != 11): it is omitted from the route.
    let plan = plan_from_observation(
        &routes,
        WakeNoticeKind::SettlementHint,
        &seen,
        EPOCHS,
        &[request(0, 12), request(2, 13)],
        WakeAudience::AllEligible,
    )
    .expect("only the matching generation is eligible");
    assert_eq!(recipients(&plan), vec![2]);
    assert_eq!(plan.target_mask(), 0b0100);

    // Unknown-locator requests are denied by the observation, not trusted.
    let plan = plan_from_observation(
        &routes,
        WakeNoticeKind::SettlementHint,
        &seen,
        EPOCHS,
        &[request(99, 1), request(2, 13)],
        WakeAudience::AllEligible,
    )
    .expect("unknown locator is simply ineligible");
    assert_eq!(recipients(&plan), vec![2]);

    // No admitted verdict means no route at all, not a broadcast fallback.
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &[request(0, 12), request(99, 1)],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::Route(
            WakeRouteError::EmptyEligibleSet
        ))
    );
}

#[test]
fn registration_generation_must_match_the_model_verdict() {
    let records = [record(0, 11)];
    let seen = observation(&records);
    let wrong_generation = [registration(0, 99, 0b0001)];
    let routes = table(&wrong_generation);
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &[request(0, 11)],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::Route(
            WakeRouteError::GenerationMismatch(RouteCpuId(0))
        ))
    );

    // A missing registration still fails the whole route.
    let missing = [registration(2, 13, 0b0100)];
    let routes = table(&missing);
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &[request(0, 11)],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::Route(WakeRouteError::NotRegistered(
            RouteCpuId(0)
        )))
    );
}

#[test]
fn eligibility_locator_wider_than_the_route_locator_is_rejected_not_truncated() {
    let records = [record(65_536, 9)];
    let seen = observation(&records);
    let routes = table(&[]);
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &[request(65_536, 9)],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::LocatorOutOfRange(65_536))
    );

    // The same check holds on the model-minted-verdict seam directly.
    let verdict = seen
        .profile()
        .authorize(request(65_536, 9))
        .expect("model admits the wide locator");
    assert_eq!(
        wake_cpu_from_eligible(verdict),
        Err(WakeRouteAdapterError::LocatorOutOfRange(65_536))
    );
}

#[test]
fn model_minted_verdicts_from_one_profile_only() {
    let first_records = [record(0, 11)];
    let second_records = [record(2, 13)];
    let first = observation(&first_records);
    let second = EligibilityObservation::new(PROFILE_GEN + 1, EPOCHS, &second_records)
        .expect("second coherent observation");
    let one = first
        .authorize(EPOCHS, request(0, 11))
        .expect("first verdict");
    let second_request = CpuEligibilityRequest {
        profile_generation: PROFILE_GEN + 1,
        ..request(2, 13)
    };
    let two = second
        .authorize(EPOCHS, second_request)
        .expect("second verdict");
    let registrations = [registration(0, 11, 0b0001), registration(2, 13, 0b0100)];
    let routes = table(&registrations);

    assert_eq!(
        plan_from_eligible(
            &routes,
            WakeNoticeKind::SettlementHint,
            &[one, two],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::MixedProfileGeneration)
    );

    let same_profile = [one];
    let plan = plan_from_eligible(
        &routes,
        WakeNoticeKind::SettlementHint,
        &same_profile,
        WakeAudience::AllEligible,
    )
    .expect("one profile generation routes");
    assert_eq!(plan.recipient_count(), 1);
    assert_eq!(plan.target_mask(), 0b0001);
}

#[test]
fn request_and_verdict_bounds_fail_closed() {
    let many: Vec<UnifiedCpuRecord> = (0..=MAX_WAKE_TARGETS)
        .map(|cpu| record(cpu as u32, cpu as u64 + 1))
        .collect();
    let seen = observation(&many);
    let routes = table(&[]);
    let requests: Vec<CpuEligibilityRequest<'static>> = (0..=MAX_WAKE_TARGETS)
        .map(|cpu| request(cpu as u32, cpu as u64 + 1))
        .collect();
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &requests,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::TooManyRequests(MAX_WAKE_TARGETS + 1))
    );

    let verdicts: Vec<_> = requests
        .iter()
        .map(|request| {
            seen.authorize(EPOCHS, *request)
                .expect("model admits every synthetic record")
        })
        .collect();
    assert_eq!(
        plan_from_eligible(
            &routes,
            WakeNoticeKind::SettlementHint,
            &verdicts,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::TooManyEligible(MAX_WAKE_TARGETS + 1))
    );

    // Empty input stays empty: the adapter never invents a recipient.
    assert_eq!(
        plan_from_observation(
            &routes,
            WakeNoticeKind::SettlementHint,
            &seen,
            EPOCHS,
            &[],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteAdapterError::Route(
            WakeRouteError::EmptyEligibleSet
        ))
    );
}
