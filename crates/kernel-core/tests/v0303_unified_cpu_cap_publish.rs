#![cfg(feature = "unified-cpu-pool")]
//! Host tests for the default-off A09 capability/publish candidate.
//!
//! These are pure host-model tests, not native/G1/TestRegistry evidence. They
//! compile away unless `unified-cpu-pool` is enabled.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::cap_record_v3::{CapRecordV3, PLAN_PUBLISH};
use cyxia_kernel_core::security::unified_cap_publish::{
    AuthorityDenial, AuthorityEpoch, AuthorityGrant, CpuEligibility, CpuPlacement, PlacementDenial,
    RevocationState, UseObservation, decide_authority, decide_capability_use, decide_placement,
};

const EPOCH: u64 = 5;
const CAP_GENERATION: u64 = 1;
const OBJECT_GENERATION: u64 = 3;

fn holder() -> Identity {
    Identity {
        id: 8,
        generation: 1,
    }
}

fn epoch() -> AuthorityEpoch {
    AuthorityEpoch::new(EPOCH)
}

fn observation() -> UseObservation {
    UseObservation {
        holder: holder(),
        cap_generation: CAP_GENERATION,
        object_generation: OBJECT_GENERATION,
        current_authority_epoch: epoch(),
        current_revocation: RevocationState::Live,
    }
}

fn grant() -> AuthorityGrant {
    AuthorityGrant {
        holder: holder(),
        cap_generation: CAP_GENERATION,
        object_generation: OBJECT_GENERATION,
        authority_epoch: epoch(),
    }
}

fn record() -> CapRecordV3 {
    CapRecordV3 {
        cap_id: 17,
        holder: holder(),
        target: Identity {
            id: 90,
            generation: OBJECT_GENERATION,
        },
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 1,
        rights: PLAN_PUBLISH,
        object_kind: 7,
        state: 1,
        depth: 0,
        source_role: 8,
        owner_group: u32::MAX,
        record_generation: CAP_GENERATION,
    }
}

#[test]
fn cpu0_cpu1_cpu3_share_authority_and_only_placement_uses_cpu_identity() {
    let authorized =
        decide_capability_use(&record(), epoch(), observation()).expect("live authority");
    for cpu in [0u32, 1, 3, 7, u32::MAX] {
        let placed = decide_placement(
            authorized,
            CpuPlacement {
                cpu,
                eligibility: CpuEligibility::Eligible,
            },
        )
        .expect("eligible CPU");
        assert_eq!(placed.cpu(), cpu);
        assert_eq!(placed.authorized(), authorized);
        assert_eq!(placed.authorized().holder(), holder());
    }
    for cpu in [0u32, 1, 3] {
        assert_eq!(
            decide_placement(
                authorized,
                CpuPlacement {
                    cpu,
                    eligibility: CpuEligibility::Ineligible,
                }
            ),
            Err(PlacementDenial::Ineligible)
        );
        assert_eq!(
            decide_placement(
                authorized,
                CpuPlacement {
                    cpu,
                    eligibility: CpuEligibility::Unknown,
                }
            ),
            Err(PlacementDenial::EligibilityUnknown)
        );
    }
}

#[test]
fn forged_holder_stale_generations_epoch_and_revocation_are_denied() {
    let mut forged = observation();
    forged.holder.id = 9;
    assert_eq!(
        decide_authority(grant(), forged),
        Err(AuthorityDenial::HolderMismatch)
    );

    let mut stale_holder = observation();
    stale_holder.holder.generation = 2;
    assert_eq!(
        decide_authority(grant(), stale_holder),
        Err(AuthorityDenial::StaleHolderGeneration)
    );

    let mut stale_cap = observation();
    stale_cap.cap_generation = 0;
    assert_eq!(
        decide_authority(grant(), stale_cap),
        Err(AuthorityDenial::StaleCapabilityGeneration)
    );

    let mut stale_object = observation();
    stale_object.object_generation = 4;
    assert_eq!(
        decide_authority(grant(), stale_object),
        Err(AuthorityDenial::StaleObjectGeneration)
    );

    let mut stale_epoch = observation();
    stale_epoch.current_authority_epoch = AuthorityEpoch::new(EPOCH - 1);
    assert_eq!(
        decide_authority(grant(), stale_epoch),
        Err(AuthorityDenial::StaleAuthorityEpoch)
    );

    let mut revoked = observation();
    revoked.current_revocation = RevocationState::Revoked;
    assert_eq!(
        decide_authority(grant(), revoked),
        Err(AuthorityDenial::Revoked)
    );

    let mut unknown = observation();
    unknown.current_revocation = RevocationState::Unknown;
    assert_eq!(
        decide_authority(grant(), unknown),
        Err(AuthorityDenial::RevocationUnknown)
    );

    let mut fenced_record = record();
    fenced_record.state = 2;
    assert_eq!(
        decide_capability_use(&fenced_record, epoch(), observation()),
        Err(AuthorityDenial::Revoked)
    );
}

#[test]
fn publish_authority_uses_the_same_cpu_independent_rules() {
    let authorized = decide_authority(grant(), observation()).expect("matching publisher");
    for cpu in [0u32, 1, 3] {
        assert!(
            decide_placement(
                authorized,
                CpuPlacement {
                    cpu,
                    eligibility: CpuEligibility::Eligible,
                }
            )
            .is_ok()
        );
    }

    let mut forged_caller = observation();
    forged_caller.holder.id = 7;
    assert_eq!(
        decide_authority(grant(), forged_caller),
        Err(AuthorityDenial::HolderMismatch)
    );

    let mut invalid_epoch = grant();
    invalid_epoch.authority_epoch = AuthorityEpoch::new(0);
    assert_eq!(
        decide_authority(invalid_epoch, observation()),
        Err(AuthorityDenial::InvalidAuthorityEpoch)
    );
}
