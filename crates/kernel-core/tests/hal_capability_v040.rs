//! Host tests for the unlinked F01 HAL R7.10 candidate model.
//!
//! These are pure host-model tests, not native/QEMU/G1/TestRegistry evidence
//! and not an F01 gate. The design remains Proposed and runtime NOT_RUN.
//! Nothing in the default build calls the model and no syscall is added.

use cyxia_kernel_core::security::hal_capability_v040::SupportState::{
    Supported, Unknown, Unsupported,
};
use cyxia_kernel_core::security::hal_capability_v040::{
    AdmissionState, Affinity, AiPathId, AiPathView, CapabilityFact, CapabilityId, CapabilityQuery,
    CapabilitySnapshot, CpuId, CpuRecord, DevicePresence, EligibilityQuery, FactQuality,
    FactSource, FeatureReport, FeatureSet, HAL_CAPABILITY_FACTS_MAX, HAL_CAPABILITY_MODEL_VERSION,
    HAL_ELIGIBILITY_CANDIDATES_MAX, HAL_TOPOLOGY_CPUS_MAX, HalError, HealthState, OnlineState,
    PlatformId, SupportState, TopologyPublisher, TopologyView,
};

const PLATFORM: PlatformId = PlatformId::new(0xA1);
const OTHER_PLATFORM: PlatformId = PlatformId::new(0xA2);
const CAP_SIMD: CapabilityId = CapabilityId::new(1);
const CAP_ATOMICS: CapabilityId = CapabilityId::new(2);
const CAP_CRYPTO: CapabilityId = CapabilityId::new(3);
const CAP_AI: CapabilityId = CapabilityId::new(4);
const PATH: AiPathId = AiPathId::new(1);

fn fact(capability: CapabilityId, state: SupportState) -> CapabilityFact {
    CapabilityFact {
        capability,
        state,
        platform: PLATFORM,
        generation: 5,
        source: FactSource::BootFact,
        quality: FactQuality::Measured,
    }
}

fn cpu(id: u32) -> CpuRecord {
    CpuRecord {
        cpu: CpuId::new(id),
        generation: 0x10 + u64::from(id),
        online: OnlineState::Online,
        health: HealthState::Healthy,
        admission: AdmissionState::Admitted,
        features: FeatureReport::Known(FeatureSet::SCALAR.union(FeatureSet::SIMD)),
    }
}

fn eligible_gen(generation: u64) -> EligibilityQuery<'static> {
    EligibilityQuery {
        expected_generation: generation,
        required_features: FeatureSet::SIMD,
        affinity: Affinity::Any,
    }
}

fn capability_query(capability: CapabilityId, generation: u64) -> CapabilityQuery {
    CapabilityQuery {
        capability,
        platform: PLATFORM,
        expected_generation: generation,
    }
}

#[test]
fn capability_snapshot_marks_unknown_and_carries_provenance() {
    let facts = [
        CapabilityFact {
            capability: CAP_SIMD,
            state: Supported,
            platform: PLATFORM,
            generation: 3,
            source: FactSource::BootFact,
            quality: FactQuality::Measured,
        },
        fact(CAP_ATOMICS, Unsupported),
        fact(CAP_CRYPTO, Unknown),
    ];
    let snapshot = CapabilitySnapshot::new(1, PLATFORM, 9, &facts).unwrap();

    assert_eq!(snapshot.version(), 1);
    assert_eq!(snapshot.platform(), PLATFORM);
    assert_eq!(snapshot.generation(), 9);
    assert_eq!(snapshot.facts().len(), 3);
    assert_eq!(snapshot.facts()[0].platform, PLATFORM);
    assert_eq!(snapshot.facts()[0].generation, 3);
    assert_eq!(snapshot.facts()[0].source, FactSource::BootFact);
    assert_eq!(snapshot.facts()[0].quality, FactQuality::Measured);

    let simd = snapshot.query(&capability_query(CAP_SIMD, 9)).unwrap();
    assert_eq!(simd.state, Supported);
    assert!(simd.is_supported());
    assert_eq!(simd.fact_generation, Some(3));
    assert_eq!(simd.source, Some(FactSource::BootFact));
    assert_eq!(simd.quality, Some(FactQuality::Measured));
    assert_eq!(simd.snapshot_generation, 9);
    assert_eq!(simd.snapshot_version, 1);

    assert_eq!(
        snapshot
            .query(&capability_query(CAP_ATOMICS, 9))
            .unwrap()
            .state,
        Unsupported
    );
    assert_eq!(
        snapshot
            .query(&capability_query(CAP_CRYPTO, 9))
            .unwrap()
            .state,
        Unknown
    );

    let absent = snapshot
        .query(&capability_query(CapabilityId::new(77), 9))
        .unwrap();
    assert_eq!(absent.state, Unknown);
    assert_eq!(absent.fact_generation, None);
    assert_eq!(absent.source, None);
    assert_eq!(absent.quality, None);
    assert!(!absent.is_supported());
}

#[test]
fn capability_snapshot_validates_version_metadata_and_capacity() {
    let base = [fact(CAP_SIMD, Supported)];

    assert_eq!(
        CapabilitySnapshot::new(2, PLATFORM, 1, &base).unwrap_err(),
        HalError::UnsupportedVersion
    );
    assert_eq!(
        CapabilitySnapshot::new(1, PlatformId::new(0), 1, &base).unwrap_err(),
        HalError::InvalidPlatform
    );
    assert_eq!(
        CapabilitySnapshot::new(1, PLATFORM, 0, &base).unwrap_err(),
        HalError::ZeroGeneration
    );

    let mut wrong_platform = base[0];
    wrong_platform.platform = OTHER_PLATFORM;
    assert_eq!(
        CapabilitySnapshot::new(1, PLATFORM, 1, &[wrong_platform]).unwrap_err(),
        HalError::PlatformMismatch
    );

    let mut zero_fact_generation = base[0];
    zero_fact_generation.generation = 0;
    assert_eq!(
        CapabilitySnapshot::new(1, PLATFORM, 1, &[zero_fact_generation]).unwrap_err(),
        HalError::ZeroGeneration
    );

    assert_eq!(
        CapabilitySnapshot::new(1, PLATFORM, 1, &[base[0], base[0]]).unwrap_err(),
        HalError::DuplicateCapability
    );

    let over_capacity = [base[0]; HAL_CAPABILITY_FACTS_MAX + 1];
    assert_eq!(
        CapabilitySnapshot::new(1, PLATFORM, 1, &over_capacity).unwrap_err(),
        HalError::CapacityExceeded
    );
}

#[test]
fn capability_query_refuses_stale_generation_and_foreign_platform() {
    let facts = [fact(CAP_SIMD, Supported)];
    let snapshot = CapabilitySnapshot::new(1, PLATFORM, 9, &facts).unwrap();

    assert_eq!(
        snapshot.query(&capability_query(CAP_SIMD, 8)).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(
        snapshot.query(&capability_query(CAP_SIMD, 0)).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(
        snapshot
            .query(&CapabilityQuery {
                capability: CAP_SIMD,
                platform: OTHER_PLATFORM,
                expected_generation: 9,
            })
            .unwrap_err(),
        HalError::PlatformMismatch
    );
    assert_eq!(
        snapshot
            .query(&capability_query(CAP_SIMD, 9))
            .unwrap()
            .state,
        Supported
    );
}

#[test]
fn unverified_support_claims_are_reported_unknown() {
    let mut caller = fact(CAP_SIMD, Supported);
    caller.source = FactSource::CallerDeclaration;
    assert_eq!(caller.effective_state(), Unknown);
    assert!(!caller.is_supported());

    let mut low_quality = fact(CAP_ATOMICS, Supported);
    low_quality.quality = FactQuality::Unknown;
    assert_eq!(low_quality.effective_state(), Unknown);
    assert!(!low_quality.is_supported());

    let mut enumerated = fact(CAP_CRYPTO, Supported);
    enumerated.quality = FactQuality::Enumerated;
    assert_eq!(enumerated.effective_state(), Supported);

    let facts = [caller, low_quality, enumerated];
    let snapshot = CapabilitySnapshot::new(1, PLATFORM, 5, &facts).unwrap();
    assert_eq!(
        snapshot
            .query(&capability_query(CAP_SIMD, 5))
            .unwrap()
            .state,
        Unknown
    );
    assert_eq!(
        snapshot
            .query(&capability_query(CAP_ATOMICS, 5))
            .unwrap()
            .state,
        Unknown
    );
    assert_eq!(
        snapshot
            .query(&capability_query(CAP_CRYPTO, 5))
            .unwrap()
            .state,
        Supported
    );
}

#[test]
fn eligibility_filters_all_required_axes() {
    let mut records: Vec<CpuRecord> = (0..15).map(cpu).collect();
    records[1].online = OnlineState::Offline;
    records[2].health = HealthState::Unhealthy;
    records[3].admission = AdmissionState::NotAdmitted;
    records[4].features = FeatureReport::Known(FeatureSet::SCALAR);
    records[5].features = FeatureReport::Unknown;
    // records[6] is otherwise eligible but is excluded by affinity below.
    records[7].health = HealthState::Unknown;
    records[8].admission = AdmissionState::Unknown;
    // records[9] remains eligible.
    records[10].online = OnlineState::Unknown;
    records[11].health = HealthState::Suspect;
    records[12].features = FeatureReport::Known(
        FeatureSet::SCALAR
            .union(FeatureSet::SIMD)
            .union(FeatureSet::from_bits(1 << 9)),
    );
    // records[13] remains eligible.
    records[14].health = HealthState::Draining;

    let affinity = [CpuId::new(0), CpuId::new(9), CpuId::new(13)];
    let view = TopologyView::new(1, PLATFORM, 42, &records).unwrap();
    let query = EligibilityQuery {
        expected_generation: 42,
        required_features: FeatureSet::SIMD,
        affinity: Affinity::Only(&affinity),
    };
    let set = view.eligibility(&query).unwrap();

    assert_eq!(set.version(), 1);
    assert_eq!(set.topology_generation(), 42);
    assert_eq!(set.len(), 3);
    assert!(!set.is_empty());
    let candidates = set.candidates();
    assert_eq!(candidates[0].cpu, CpuId::new(0));
    assert_eq!(candidates[1].cpu, CpuId::new(9));
    assert_eq!(candidates[2].cpu, CpuId::new(13));
    assert_eq!(candidates[0].generation, records[0].generation);
    assert_eq!(candidates[1].generation, records[9].generation);
    assert_eq!(candidates[2].generation, records[13].generation);
    assert!(set.contains(CpuId::new(0)));
    assert!(!set.contains(CpuId::new(6)));
    for excluded in [1u32, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 14] {
        assert!(
            !set.contains(CpuId::new(excluded)),
            "cpu {excluded} must be filtered out"
        );
    }
}

#[test]
fn eligibility_refuses_empty_candidate_and_unknown_requirements() {
    let records = [cpu(0), cpu(1)];
    let view = TopologyView::new(1, PLATFORM, 5, &records).unwrap();

    let unclassified = EligibilityQuery {
        expected_generation: 5,
        required_features: FeatureSet::from_bits(1 << 9),
        affinity: Affinity::Any,
    };
    assert_eq!(
        view.eligibility(&unclassified).unwrap_err(),
        HalError::UnknownIsaRequirement
    );

    let crypto = EligibilityQuery {
        expected_generation: 5,
        required_features: FeatureSet::CRYPTO,
        affinity: Affinity::Any,
    };
    assert_eq!(
        view.eligibility(&crypto).unwrap_err(),
        HalError::NoEligibleCandidate
    );

    let empty_affinity = EligibilityQuery {
        expected_generation: 5,
        required_features: FeatureSet::NONE,
        affinity: Affinity::Only(&[]),
    };
    assert_eq!(
        view.eligibility(&empty_affinity).unwrap_err(),
        HalError::NoEligibleCandidate
    );

    let unknown_features = [
        CpuRecord {
            features: FeatureReport::Unknown,
            ..cpu(0)
        },
        CpuRecord {
            features: FeatureReport::Unknown,
            ..cpu(1)
        },
    ];
    let unknown_view = TopologyView::new(1, PLATFORM, 5, &unknown_features).unwrap();
    let no_requirement = EligibilityQuery {
        expected_generation: 5,
        required_features: FeatureSet::NONE,
        affinity: Affinity::Any,
    };
    // Unknown ISA capability fails closed even when nothing is required.
    assert_eq!(
        unknown_view.eligibility(&no_requirement).unwrap_err(),
        HalError::NoEligibleCandidate
    );

    let offline = [
        CpuRecord {
            online: OnlineState::Offline,
            ..cpu(0)
        },
        CpuRecord {
            online: OnlineState::Offline,
            ..cpu(1)
        },
    ];
    let offline_view = TopologyView::new(1, PLATFORM, 5, &offline).unwrap();
    assert_eq!(
        offline_view.eligibility(&eligible_gen(5)).unwrap_err(),
        HalError::NoEligibleCandidate
    );
}

#[test]
fn eligibility_capacity_overflow_is_refused_not_truncated() {
    let records: Vec<CpuRecord> = (0..=(HAL_ELIGIBILITY_CANDIDATES_MAX as u32))
        .map(cpu)
        .collect();
    let view = TopologyView::new(1, PLATFORM, 3, &records).unwrap();
    assert_eq!(
        view.eligibility(&eligible_gen(3)).unwrap_err(),
        HalError::CapacityExceeded
    );

    let at_limit = records[..HAL_ELIGIBILITY_CANDIDATES_MAX].to_vec();
    let view = TopologyView::new(1, PLATFORM, 3, &at_limit).unwrap();
    let set = view.eligibility(&eligible_gen(3)).unwrap();
    assert_eq!(set.len(), HAL_ELIGIBILITY_CANDIDATES_MAX);
}

#[test]
fn topology_view_validates_generation_duplicates_and_capacity() {
    let base = [cpu(0)];
    assert_eq!(
        TopologyView::new(2, PLATFORM, 1, &base).unwrap_err(),
        HalError::UnsupportedVersion
    );
    assert_eq!(
        TopologyView::new(1, PlatformId::new(0), 1, &base).unwrap_err(),
        HalError::InvalidPlatform
    );
    assert_eq!(
        TopologyView::new(1, PLATFORM, 0, &base).unwrap_err(),
        HalError::ZeroGeneration
    );

    let mut zero_cpu_generation = cpu(0);
    zero_cpu_generation.generation = 0;
    assert_eq!(
        TopologyView::new(1, PLATFORM, 1, &[zero_cpu_generation]).unwrap_err(),
        HalError::ZeroGeneration
    );

    assert_eq!(
        TopologyView::new(1, PLATFORM, 1, &[cpu(0), cpu(0)]).unwrap_err(),
        HalError::DuplicateCpu
    );

    let over_capacity: Vec<CpuRecord> = (0..=(HAL_TOPOLOGY_CPUS_MAX as u32)).map(cpu).collect();
    assert_eq!(
        TopologyView::new(1, PLATFORM, 1, &over_capacity).unwrap_err(),
        HalError::CapacityExceeded
    );

    let view = TopologyView::new(1, PLATFORM, 7, &base).unwrap();
    assert_eq!(view.version(), 1);
    assert_eq!(view.platform(), PLATFORM);
    assert_eq!(view.generation(), 7);
    assert_eq!(view.cpus().len(), 1);
    assert!(view.cpu(CpuId::new(0)).is_some());
    assert!(view.cpu(CpuId::new(99)).is_none());
}

#[test]
fn topology_publish_is_monotonic_and_old_view_has_no_new_execution_right() {
    let old_records = [cpu(0)];
    let old = TopologyView::new(1, PLATFORM, 10, &old_records).unwrap();
    let new_records = [
        CpuRecord {
            online: OnlineState::Offline,
            ..cpu(0)
        },
        cpu(1),
    ];
    let new = TopologyView::new(1, PLATFORM, 11, &new_records).unwrap();

    let mut publisher = TopologyPublisher::bootstrap(&old);
    assert_eq!(publisher.version(), HAL_CAPABILITY_MODEL_VERSION);
    assert_eq!(publisher.platform(), PLATFORM);
    assert_eq!(publisher.current_generation(), 10);
    assert!(publisher.is_current(&old));
    let old_query = eligible_gen(10);
    assert_eq!(
        publisher
            .eligibility(&old, &old_query)
            .unwrap()
            .candidates()[0]
            .cpu,
        CpuId::new(0)
    );

    assert_eq!(publisher.publish(10, &new), Ok(11));
    assert_eq!(publisher.current_generation(), 11);
    assert!(!publisher.is_current(&old));
    assert!(publisher.is_current(&new));

    // The old reader still observes exactly the old immutable view.
    assert_eq!(old.generation(), 10);
    assert_eq!(old.cpus()[0].online, OnlineState::Online);
    assert_eq!(old.cpu(CpuId::new(0)).unwrap().online, OnlineState::Online);
    assert_eq!(old.eligibility(&old_query).unwrap().len(), 1);

    // It cannot obtain new execution right after the newer view exists.
    assert_eq!(
        publisher.eligibility(&old, &old_query).unwrap_err(),
        HalError::StaleGeneration
    );

    let new_query = eligible_gen(11);
    let set = publisher.eligibility(&new, &new_query).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(set.candidates()[0].cpu, CpuId::new(1));

    assert_eq!(
        publisher.publish(10, &new).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(
        publisher.publish(11, &new).unwrap_err(),
        HalError::NonMonotonicGeneration
    );
    assert_eq!(
        publisher.publish(11, &old).unwrap_err(),
        HalError::NonMonotonicGeneration
    );
    assert_eq!(publisher.current_generation(), 11);

    let third_records = [cpu(0), cpu(1)];
    let third = TopologyView::new(1, PLATFORM, 12, &third_records).unwrap();
    assert_eq!(publisher.publish(11, &third), Ok(12));
    assert_eq!(
        publisher.eligibility(&new, &new_query).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(
        publisher
            .eligibility(&third, &eligible_gen(12))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn topology_publish_rejects_foreign_platform_and_stale_expected_generation() {
    let records = [cpu(0)];
    let initial = TopologyView::new(1, PLATFORM, 1, &records).unwrap();
    let mut publisher = TopologyPublisher::bootstrap(&initial);

    let foreign = TopologyView::new(1, OTHER_PLATFORM, 2, &records).unwrap();
    assert_eq!(
        publisher.publish(1, &foreign).unwrap_err(),
        HalError::PlatformMismatch
    );
    assert_eq!(publisher.current_generation(), 1);

    let next = TopologyView::new(1, PLATFORM, 2, &records).unwrap();
    assert_eq!(
        publisher.publish(0, &next).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(publisher.current_generation(), 1);
    assert_eq!(publisher.publish(1, &next), Ok(2));
}

#[test]
fn ai_path_without_device_is_explicitly_unavailable() {
    let no_facts: &[CapabilityFact] = &[];
    let absent = AiPathView::new(
        1,
        PLATFORM,
        7,
        PATH,
        DevicePresence::Absent,
        Unsupported,
        FactQuality::Unknown,
        no_facts,
    )
    .unwrap();
    assert_eq!(absent.state(), Unsupported);
    assert_eq!(absent.device(), DevicePresence::Absent);
    assert_eq!(absent.quality(), FactQuality::Unknown);
    assert_eq!(absent.topology_generation(), 7);
    assert!(!absent.is_supported());
    assert_eq!(absent.capability_state(CAP_AI), Unknown);
    assert!(absent.fact(CAP_AI).is_none());
    assert!(absent.facts().is_empty());

    let unknown = AiPathView::new(
        1,
        PLATFORM,
        7,
        PATH,
        DevicePresence::Unknown,
        Unknown,
        FactQuality::Unknown,
        no_facts,
    )
    .unwrap();
    assert_eq!(unknown.state(), Unknown);
    assert!(!unknown.is_supported());
    assert!(unknown.facts().is_empty());
    assert_eq!(unknown.capability_state(CAP_AI), Unknown);
}

#[test]
fn ai_path_supported_claim_requires_device_quality_and_supported_fact() {
    let supported_fact = fact(CAP_AI, Supported);

    assert_eq!(
        AiPathView::new(
            1,
            PLATFORM,
            7,
            PATH,
            DevicePresence::Absent,
            Supported,
            FactQuality::Measured,
            &[supported_fact],
        )
        .unwrap_err(),
        HalError::UnverifiedPath
    );
    assert_eq!(
        AiPathView::new(
            1,
            PLATFORM,
            7,
            PATH,
            DevicePresence::Present,
            Supported,
            FactQuality::Unknown,
            &[supported_fact],
        )
        .unwrap_err(),
        HalError::UnverifiedPath
    );
    assert_eq!(
        AiPathView::new(
            1,
            PLATFORM,
            7,
            PATH,
            DevicePresence::Present,
            Supported,
            FactQuality::Measured,
            &[],
        )
        .unwrap_err(),
        HalError::UnverifiedPath
    );

    let unknown_fact = fact(CAP_CRYPTO, Unknown);
    assert_eq!(
        AiPathView::new(
            1,
            PLATFORM,
            7,
            PATH,
            DevicePresence::Present,
            Supported,
            FactQuality::Measured,
            &[supported_fact, unknown_fact],
        )
        .unwrap_err(),
        HalError::UnverifiedPath
    );

    let mut caller = supported_fact;
    caller.source = FactSource::CallerDeclaration;
    assert_eq!(
        AiPathView::new(
            1,
            PLATFORM,
            7,
            PATH,
            DevicePresence::Present,
            Supported,
            FactQuality::Measured,
            &[caller],
        )
        .unwrap_err(),
        HalError::UnverifiedPath
    );

    let verified_facts = [supported_fact];
    let verified = AiPathView::new(
        1,
        PLATFORM,
        7,
        PATH,
        DevicePresence::Present,
        Supported,
        FactQuality::Measured,
        &verified_facts,
    )
    .unwrap();
    assert!(verified.is_supported());
    assert_eq!(verified.capability_state(CAP_AI), Supported);
}

#[test]
fn ai_path_support_requires_current_topology_and_verified_facts() {
    let topology_records = [cpu(0)];
    let topology = TopologyView::new(1, PLATFORM, 20, &topology_records).unwrap();
    let mut publisher = TopologyPublisher::bootstrap(&topology);
    let supported_fact = fact(CAP_AI, Supported);
    let supported_facts = [supported_fact];
    let supported = AiPathView::new(
        1,
        PLATFORM,
        20,
        PATH,
        DevicePresence::Present,
        Supported,
        FactQuality::Measured,
        &supported_facts,
    )
    .unwrap();
    assert!(supported.is_supported());
    assert_eq!(publisher.validate_ai_path(&supported), Ok(()));

    let next = TopologyView::new(1, PLATFORM, 21, &topology_records).unwrap();
    assert_eq!(publisher.publish(20, &next), Ok(21));
    assert_eq!(
        publisher.validate_ai_path(&supported).unwrap_err(),
        HalError::StaleGeneration
    );
    assert_eq!(supported.topology_generation(), 20);

    let refreshed = AiPathView::new(
        1,
        PLATFORM,
        21,
        PATH,
        DevicePresence::Present,
        Supported,
        FactQuality::Measured,
        &supported_facts,
    )
    .unwrap();
    assert_eq!(publisher.validate_ai_path(&refreshed), Ok(()));

    let mut low_quality = supported_fact;
    low_quality.quality = FactQuality::Unknown;
    let low_quality_facts = [low_quality];
    let degraded = AiPathView::new(
        1,
        PLATFORM,
        21,
        PATH,
        DevicePresence::Present,
        Unknown,
        FactQuality::Unknown,
        &low_quality_facts,
    )
    .unwrap();
    assert_eq!(degraded.capability_state(CAP_AI), Unknown);
    assert!(!degraded.is_supported());

    // CPU baseline remains independently eligible while the AI path is absent.
    let cpu_only = publisher.eligibility(&next, &eligible_gen(21)).unwrap();
    assert_eq!(cpu_only.len(), 1);
    assert_eq!(cpu_only.candidates()[0].cpu, CpuId::new(0));
}
