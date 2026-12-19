#![cfg(feature = "unified-cpu-pool")]
//! V0.30.3 G1-direction candidate: legacy `authorize_business_core` contrast.
//!
//! The unified CPU profile is a candidate model and is intentionally not wired
//! into the native production path. These tests pin the status quo that the
//! legacy V0.20 fixed four-CPU gate still refuses CPU 0 for ordinary business;
//! they must not be "fixed" by editing the legacy gate. The unified model and
//! the legacy gate are expected to disagree for CPU 0 until a protected
//! production adapter is designed, frozen and wired.

use cyxia_kernel_core::security::Error;
use cyxia_kernel_core::security::process::authorize_business_core;
use cyxia_kernel_core::security::unified_cpu::{
    CpuAdmissionState, CpuAffinity, CpuEligibilityRequest, CpuHealthState, CpuId, CpuIsaCapability,
    CpuOnlineState, IsaFeatures, PartitionAccess, PartitionId, UNIFIED_CPU_PROFILE_VERSION,
    UnifiedCpuProfile, UnifiedCpuRecord,
};

const PROFILE_GENERATION: u64 = 5;
const CPU0_GENERATION: u64 = 11;
const CPU0: CpuId = CpuId::new(0);

static CPU0_AFFINITY: [CpuId; 1] = [CPU0];
static PARTITION_ONE: [PartitionId; 1] = [PartitionId::new(1)];

fn cpu0_record() -> UnifiedCpuRecord {
    UnifiedCpuRecord {
        cpu: CPU0,
        generation: CPU0_GENERATION,
        online: CpuOnlineState::Online,
        health: CpuHealthState::Healthy,
        admission: CpuAdmissionState::Admitted,
        isa: CpuIsaCapability::Known(IsaFeatures::BASE | IsaFeatures::FP),
        partition: PartitionId::new(1),
    }
}

#[test]
fn legacy_authorize_business_core_still_rejects_cpu0() {
    // CPU0 is refused before the masks are consulted, even when every mask
    // claims it is healthy business.
    assert_eq!(
        authorize_business_core(0, 7, u64::MAX, u64::MAX, 0, 0),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        authorize_business_core(0, 7, 0b1111, 0b1111, 0, 0),
        Err(Error::Unauthorized)
    );
    // The internally correct fixed layout still refuses CPU0: the legacy path
    // treats CPU numbering as the authorization boundary, not health.
    assert_eq!(
        authorize_business_core(0, 7, 0b1110, 0b1111, 0, 0),
        Err(Error::Unauthorized)
    );
}

#[test]
fn legacy_authorize_business_core_still_keeps_cpu1_through_cpu3_as_business_cpus() {
    for cpu in 1..=3u16 {
        assert_eq!(
            authorize_business_core(cpu, 7, 0b1110, 0b1110, 0, 0),
            Ok(())
        );
    }
    for cpu in [4u16, 63, 64, u16::MAX] {
        assert_eq!(
            authorize_business_core(cpu, 7, 0b1110, 0b1110, 0, 0),
            Err(Error::Unauthorized)
        );
    }

    // Existing fail-closed guards are unchanged: zero generation, draining and
    // suspect bits continue to deny.
    assert_eq!(
        authorize_business_core(1, 0, 0b1110, 0b1110, 0, 0),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        authorize_business_core(1, 7, 0b1110, 0b1110, 0b0010, 0),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        authorize_business_core(1, 7, 0b1110, 0b1110, 0, 0b0010),
        Err(Error::Unauthorized)
    );
}

#[test]
fn unified_candidate_admits_cpu0_while_legacy_gate_still_denies_it() {
    let records = [cpu0_record()];
    let profile =
        UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, PROFILE_GENERATION, &records).unwrap();
    let request = CpuEligibilityRequest {
        cpu: CPU0,
        profile_generation: PROFILE_GENERATION,
        cpu_generation: CPU0_GENERATION,
        required_features: IsaFeatures::FP,
        affinity: CpuAffinity::Only(&CPU0_AFFINITY),
        partitions: PartitionAccess::Only(&PARTITION_ONE),
    };
    let eligible = profile
        .authorize(request)
        .expect("candidate model admits a healthy, admitted CPU0");
    assert_eq!(eligible.cpu(), CPU0);

    // Production has NOT switched: the same healthy CPU0 is still denied by
    // the legacy fixed-layout gate. The candidate value is not authority.
    assert_eq!(
        authorize_business_core(0, 7, 0b1110, 0b1111, 0, 0),
        Err(Error::Unauthorized)
    );
}
