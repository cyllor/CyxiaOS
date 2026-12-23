#![cfg(feature = "unified-cpu-pool")]
//! V0.30.3 G1-direction candidate: unified CPU eligibility model tests.
//!
//! These tests pin the F02 §4 intersection
//! `A = online ∩ healthy ∩ admitted` and
//! `Eligible = A ∩ affinity ∩ feature_compatible ∩ partition_allowed`, including
//! CPU 0 as an ordinary locator, single-core and sparse CPU ids, and every
//! required fail-closed denial. They exercise a model-layer candidate only;
//! no native scheduler or signed_business path is wired or claimed.

use cyxia_kernel_core::security::unified_cpu::{
    CpuAdmissionState, CpuAffinity, CpuEligibilityDenial, CpuEligibilityRequest, CpuHealthState,
    CpuId, CpuIsaCapability, CpuOnlineState, CpuProfileError, IsaFeatures, PartitionAccess,
    PartitionId, UNIFIED_CPU_PROFILE_VERSION, UnifiedCpuProfile, UnifiedCpuRecord,
};

const PROFILE_GENERATION: u64 = 17;
const CPU0: CpuId = CpuId::new(0);
const CPU1: CpuId = CpuId::new(1);
const CPU7: CpuId = CpuId::new(7);
const PART_A: PartitionId = PartitionId::new(2);
const PART_B: PartitionId = PartitionId::new(9);

static CPU0_AFFINITY: [CpuId; 1] = [CPU0];
static CPU7_AFFINITY: [CpuId; 1] = [CPU7];
static PART_A_ONLY: [PartitionId; 1] = [PART_A];
static PART_B_ONLY: [PartitionId; 1] = [PART_B];
static NO_CPUS: [CpuId; 0] = [];
static NO_PARTITIONS: [PartitionId; 0] = [];

const BASE_FEATURES: IsaFeatures = IsaFeatures::BASE
    .union(IsaFeatures::FP)
    .union(IsaFeatures::ATOMICS);

fn cpu_generation(id: CpuId) -> u64 {
    1_000 + u64::from(id.raw())
}

/// An otherwise fully eligible CPU record: healthy, online, admitted, with
/// the baseline feature set and partition A.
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

fn profile_of(records: &[UnifiedCpuRecord]) -> UnifiedCpuProfile<'_> {
    UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, PROFILE_GENERATION, records)
        .expect("valid CPU profile snapshot")
}

fn cpu0_request() -> CpuEligibilityRequest<'static> {
    CpuEligibilityRequest {
        cpu: CPU0,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: cpu_generation(CPU0),
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Only(&CPU0_AFFINITY),
        partitions: PartitionAccess::Only(&PART_A_ONLY),
    }
}

/// Apply one record mutation to an otherwise eligible CPU0 and return the
/// denial. Any single failing gate must deny.
fn denied_for(mutation: impl FnOnce(&mut UnifiedCpuRecord)) -> CpuEligibilityDenial {
    let mut changed = record(CPU0);
    mutation(&mut changed);
    let records = [changed];
    profile_of(&records)
        .authorize(cpu0_request())
        .expect_err("mutated CPU must be denied")
}

fn denied_for_request(
    mutation: impl FnOnce(&mut CpuEligibilityRequest<'static>),
) -> CpuEligibilityDenial {
    let records = [record(CPU0)];
    let profile = profile_of(&records);
    let mut request = cpu0_request();
    mutation(&mut request);
    profile
        .authorize(request)
        .expect_err("mutated request must be denied")
}

#[test]
fn cpu0_is_an_ordinary_eligible_business_cpu() {
    let records = [record(CPU0), record(CPU1)];
    let profile = profile_of(&records);
    let eligible = profile
        .authorize(cpu0_request())
        .expect("CPU0 satisfies every gate");

    assert_eq!(eligible.cpu(), CPU0);
    assert_eq!(eligible.cpu_generation(), cpu_generation(CPU0));
    assert_eq!(eligible.profile_generation(), PROFILE_GENERATION);
    assert_eq!(eligible.version(), UNIFIED_CPU_PROFILE_VERSION);
    // CPU0 is not excluded, remapped or treated specially: the profile record
    // and the result carry the same opaque locator.
    assert_eq!(profile.record(CPU0).map(|entry| entry.cpu), Some(CPU0));
    assert_eq!(profile.version(), UNIFIED_CPU_PROFILE_VERSION);
    assert_eq!(profile.generation(), PROFILE_GENERATION);
    assert_eq!(profile.records().len(), 2);
}

#[test]
fn single_core_profile_admits_its_only_cpu() {
    for raw in [0u32, 11] {
        let id = CpuId::new(raw);
        let records = [record(id)];
        let profile = profile_of(&records);
        let affinity = [id];
        let request = CpuEligibilityRequest {
            cpu: id,
            profile_generation: PROFILE_GENERATION,
            cpu_generation: cpu_generation(id),
            required_features: IsaFeatures::NONE,
            affinity: CpuAffinity::Only(&affinity),
            partitions: PartitionAccess::Only(&PART_A_ONLY),
        };
        assert_eq!(profile.authorize(request).map(|entry| entry.cpu()), Ok(id));
        assert_eq!(profile.records().len(), 1);
    }
}

#[test]
fn sparse_cpu_ids_are_first_class_locators() {
    let raw_ids = [0u32, 7, 40, 1024, u32::MAX];
    let records = [
        record(CpuId::new(0)),
        record(CpuId::new(7)),
        record(CpuId::new(40)),
        record(CpuId::new(1024)),
        record(CpuId::new(u32::MAX)),
    ];
    assert_eq!(records.len(), raw_ids.len());
    let profile = profile_of(&records);

    for raw in raw_ids {
        let id = CpuId::new(raw);
        let affinity = [id];
        let request = CpuEligibilityRequest {
            cpu: id,
            profile_generation: PROFILE_GENERATION,
            cpu_generation: cpu_generation(id),
            required_features: IsaFeatures::FP,
            affinity: CpuAffinity::Only(&affinity),
            partitions: PartitionAccess::Only(&PART_A_ONLY),
        };
        let eligible = profile
            .authorize(request)
            .expect("sparse non-negative locator is an ordinary CPU");
        assert_eq!(eligible.cpu(), id);
        assert_eq!(eligible.cpu_generation(), cpu_generation(id));
    }

    // A sparse locator absent from the snapshot is unknown, never coerced to
    // a dense slot index.
    let missing = CpuId::new(8);
    let affinity = [missing];
    let request = CpuEligibilityRequest {
        cpu: missing,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: cpu_generation(missing),
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Only(&affinity),
        partitions: PartitionAccess::Only(&PART_A_ONLY),
    };
    assert_eq!(
        profile.authorize(request),
        Err(CpuEligibilityDenial::UnknownCpu)
    );
}

#[test]
fn profile_construction_requires_a_supported_version() {
    let records = [record(CPU0)];
    for version in [0u16, UNIFIED_CPU_PROFILE_VERSION + 1, u16::MAX] {
        assert_eq!(
            UnifiedCpuProfile::new(version, PROFILE_GENERATION, &records).unwrap_err(),
            CpuProfileError::UnsupportedVersion
        );
    }
}

#[test]
fn profile_construction_rejects_zero_generations() {
    let records = [record(CPU0)];
    assert_eq!(
        UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, 0, &records).unwrap_err(),
        CpuProfileError::ZeroProfileGeneration
    );

    let mut zero_cpu = record(CPU0);
    zero_cpu.generation = 0;
    let records = [zero_cpu];
    assert_eq!(
        UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, PROFILE_GENERATION, &records)
            .unwrap_err(),
        CpuProfileError::ZeroCpuGeneration
    );
}

#[test]
fn profile_construction_rejects_duplicates_but_accepts_sparse_order() {
    let duplicate = [record(CPU7), record(CPU7)];
    assert_eq!(
        UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, PROFILE_GENERATION, &duplicate)
            .unwrap_err(),
        CpuProfileError::DuplicateCpu
    );

    let out_of_order = [record(CpuId::new(40)), record(CPU0), record(CPU7)];
    assert!(
        UnifiedCpuProfile::new(
            UNIFIED_CPU_PROFILE_VERSION,
            PROFILE_GENERATION,
            &out_of_order
        )
        .is_ok()
    );
}

#[test]
fn online_must_be_positively_observed() {
    assert_eq!(
        denied_for(|entry| entry.online = CpuOnlineState::Offline),
        CpuEligibilityDenial::Offline
    );
    assert_eq!(
        denied_for(|entry| entry.online = CpuOnlineState::Unknown),
        CpuEligibilityDenial::OnlineUnknown
    );
}

#[test]
fn unhealthy_cpu_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Unhealthy),
        CpuEligibilityDenial::Unhealthy
    );
}

#[test]
fn draining_cpu_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Draining),
        CpuEligibilityDenial::Draining
    );
}

#[test]
fn suspect_cpu_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Suspect),
        CpuEligibilityDenial::Suspect
    );
}

#[test]
fn unknown_health_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.health = CpuHealthState::Unknown),
        CpuEligibilityDenial::HealthUnknown
    );
}

#[test]
fn not_admitted_cpu_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.admission = CpuAdmissionState::NotAdmitted),
        CpuEligibilityDenial::NotAdmitted
    );
}

#[test]
fn unknown_admission_is_denied() {
    assert_eq!(
        denied_for(|entry| entry.admission = CpuAdmissionState::Unknown),
        CpuEligibilityDenial::AdmissionUnknown
    );
}

#[test]
fn unknown_capability_is_denied_even_without_feature_requirement() {
    assert_eq!(
        denied_for(|entry| entry.isa = CpuIsaCapability::Unknown),
        CpuEligibilityDenial::CapabilityUnknown
    );

    let records = [UnifiedCpuRecord {
        isa: CpuIsaCapability::Unknown,
        ..record(CPU0)
    }];
    let mut request = cpu0_request();
    request.required_features = IsaFeatures::NONE;
    assert_eq!(
        profile_of(&records).authorize(request),
        Err(CpuEligibilityDenial::CapabilityUnknown)
    );
}

#[test]
fn unclassified_capability_and_requirement_bits_are_denied() {
    let unclassified = IsaFeatures::from_bits(1 << 63);
    assert_eq!(
        denied_for(|entry| entry.isa = CpuIsaCapability::Known(unclassified)),
        CpuEligibilityDenial::CapabilityUnclassified
    );
    assert_eq!(
        denied_for_request(|request| request.required_features = unclassified),
        CpuEligibilityDenial::UnknownIsaRequirement
    );
}

#[test]
fn isa_requirement_must_be_a_subset_of_known_capability() {
    // Baseline CPU reports BASE | FP | ATOMICS.
    for required in [
        IsaFeatures::NONE,
        IsaFeatures::BASE,
        IsaFeatures::BASE | IsaFeatures::ATOMICS,
    ] {
        let records = [record(CPU0)];
        let mut request = cpu0_request();
        request.required_features = required;
        assert_eq!(
            profile_of(&records)
                .authorize(request)
                .map(|entry| entry.cpu()),
            Ok(CPU0),
            "subset {required:?} must be eligible"
        );
    }

    for required in [
        IsaFeatures::SIMD,
        IsaFeatures::CRYPTO,
        IsaFeatures::BASE | IsaFeatures::SIMD,
    ] {
        let records = [record(CPU0)];
        let mut request = cpu0_request();
        request.required_features = required;
        assert_eq!(
            profile_of(&records).authorize(request),
            Err(CpuEligibilityDenial::IsaIncompatible),
            "missing feature {required:?} must be denied"
        );
    }
}

#[test]
fn affinity_not_allowed_is_denied() {
    assert_eq!(
        denied_for_request(|request| request.affinity = CpuAffinity::Only(&CPU7_AFFINITY)),
        CpuEligibilityDenial::AffinityDenied
    );
    assert_eq!(
        denied_for_request(|request| request.affinity = CpuAffinity::Only(&NO_CPUS)),
        CpuEligibilityDenial::AffinityDenied
    );
}

#[test]
fn partition_not_allowed_is_denied() {
    assert_eq!(
        denied_for_request(|request| request.partitions = PartitionAccess::Only(&PART_B_ONLY)),
        CpuEligibilityDenial::PartitionDenied
    );
    assert_eq!(
        denied_for_request(|request| request.partitions = PartitionAccess::Only(&NO_PARTITIONS)),
        CpuEligibilityDenial::PartitionDenied
    );
}

#[test]
fn universal_affinity_and_partition_never_bypass_the_pool_or_isa_gates() {
    let offline = [UnifiedCpuRecord {
        online: CpuOnlineState::Offline,
        ..record(CPU0)
    }];
    let mut request = cpu0_request();
    request.affinity = CpuAffinity::Any;
    request.partitions = PartitionAccess::Any;
    assert_eq!(
        profile_of(&offline).authorize(request),
        Err(CpuEligibilityDenial::Offline)
    );

    let no_fp = [UnifiedCpuRecord {
        isa: CpuIsaCapability::Known(IsaFeatures::BASE),
        ..record(CPU0)
    }];
    let request = CpuEligibilityRequest {
        affinity: CpuAffinity::Any,
        partitions: PartitionAccess::Any,
        required_features: IsaFeatures::FP,
        ..cpu0_request()
    };
    assert_eq!(
        profile_of(&no_fp).authorize(request),
        Err(CpuEligibilityDenial::IsaIncompatible)
    );

    // With every gate satisfied, universal sets are a legitimate absence of
    // a workload-side restriction, not an authority grant.
    let records = [record(CPU0), record(CPU7)];
    let profile = profile_of(&records);
    for id in [CPU0, CPU7] {
        let request = CpuEligibilityRequest {
            cpu: id,
            profile_generation: PROFILE_GENERATION,
            cpu_generation: cpu_generation(id),
            required_features: IsaFeatures::FP,
            affinity: CpuAffinity::Any,
            partitions: PartitionAccess::Any,
        };
        assert_eq!(profile.authorize(request).map(|entry| entry.cpu()), Ok(id));
    }
}

#[test]
fn zero_profile_generation_is_rejected() {
    assert_eq!(
        denied_for_request(|request| request.profile_generation = 0),
        CpuEligibilityDenial::ZeroProfileGeneration
    );
}

#[test]
fn zero_cpu_generation_is_rejected() {
    assert_eq!(
        denied_for_request(|request| request.cpu_generation = 0),
        CpuEligibilityDenial::ZeroCpuGeneration
    );
}

#[test]
fn stale_profile_generation_is_rejected() {
    for generation in [PROFILE_GENERATION - 1, PROFILE_GENERATION + 1] {
        assert_eq!(
            denied_for_request(|request| request.profile_generation = generation),
            CpuEligibilityDenial::StaleProfileGeneration
        );
    }
}

#[test]
fn stale_cpu_generation_is_rejected() {
    let current = cpu_generation(CPU0);
    for generation in [current - 1, current + 1] {
        assert_eq!(
            denied_for_request(|request| request.cpu_generation = generation),
            CpuEligibilityDenial::StaleCpuGeneration
        );
    }
}

#[test]
fn unknown_cpu_is_rejected() {
    let records = [record(CPU0)];
    let profile = profile_of(&records);
    let affinity = [CPU7];
    let request = CpuEligibilityRequest {
        cpu: CPU7,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: cpu_generation(CPU7),
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Only(&affinity),
        partitions: PartitionAccess::Only(&PART_A_ONLY),
    };
    assert_eq!(
        profile.authorize(request),
        Err(CpuEligibilityDenial::UnknownCpu)
    );

    // An empty snapshot declares no CPU, so every locator is unknown.
    let empty: [UnifiedCpuRecord; 0] = [];
    assert_eq!(
        profile_of(&empty).authorize(cpu0_request()),
        Err(CpuEligibilityDenial::UnknownCpu)
    );
}

#[test]
fn isa_feature_algebra_is_bounded_to_classified_bits() {
    assert_eq!(IsaFeatures::NONE.bits(), 0);
    assert_eq!(IsaFeatures::KNOWN.bits(), 0b1_1111);
    assert!(IsaFeatures::KNOWN.is_classified());
    assert!(!IsaFeatures::from_bits(1 << 63).is_classified());

    let set = IsaFeatures::BASE | IsaFeatures::FP;
    assert_eq!(set.bits(), 0b11);
    assert!(set.contains(IsaFeatures::BASE));
    assert!(!set.contains(IsaFeatures::ATOMICS));
    assert!(set.contains(IsaFeatures::NONE));
}

#[test]
fn cpu_and_partition_locators_are_opaque_raw_values() {
    assert_eq!(CpuId::new(0).raw(), 0);
    assert_eq!(CpuId::new(1024).raw(), 1024);
    assert_eq!(CpuId::new(u32::MAX).raw(), u32::MAX);
    assert_ne!(CpuId::new(0), CpuId::new(1));
    assert_eq!(PartitionId::new(9).raw(), 9);
}
