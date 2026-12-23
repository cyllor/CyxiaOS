//! The protected placement API and the legacy IRQ/profile codec make
//! different decisions on the same bit pattern. Neither grants dispatch.
use cyxia_contracts::CPU_CAPACITY;
use cyxia_kernel_core::control_plane::{cpu0_v0199::permits_business, dispatch::MAX_GENERATION};
use cyxia_kernel_core::security::Error;
use cyxia_kernel_core::security::process::{
    BusinessAdmission, authorize_business_core, authorize_business_core_v0199,
};

#[test]
fn a_live_cpu0_needs_the_same_protected_placement_as_a_peer() {
    for cpu in 0..4 {
        let bit = 1 << cpu;
        assert!(permits_business(cpu, bit, bit, 0, 0));
        assert_eq!(authorize_business_core(cpu, 7, bit, bit, 0, 0), Ok(()));
        assert_eq!(authorize_business_core(cpu, 7, 15, 15, 0, 0), Ok(()));
        for (admitted, healthy, draining, quarantined) in [
            (0, bit, 0, 0),
            (bit, 0, 0, 0),
            (bit, bit, bit, 0),
            (bit, bit, 0, bit),
        ] {
            assert_eq!(
                authorize_business_core(cpu, 7, admitted, healthy, draining, quarantined),
                Err(Error::Unauthorized)
            );
        }
    }
    for cpu in 0..4 {
        // The fixed protocol treats a CPU0 bit in its B field as corruption.
        assert_eq!(
            authorize_business_core_v0199(cpu, 7, 15, 15, 0, 0),
            Err(Error::Unauthorized)
        );
    }
}

const GENERATION: u64 = 41;
const LIVE: BusinessAdmission = BusinessAdmission {
    generation: GENERATION,
    online: 0b1111,
    healthy: 0b1111,
    admitted: 0b1111,
    draining: 0,
    quarantined: 0,
};

#[test]
fn protected_roster_intersects_every_fact_at_every_slot() {
    // Exhaust all combinations independently for every representable slot,
    // including slot zero and slots outside the four-CPU reference boot.
    for cpu in 0..CPU_CAPACITY {
        let bit = 1u64 << cpu;
        for facts in 0..64u32 {
            let flag = |mask: u32| if facts & mask != 0 { bit } else { 0 };
            let admission = BusinessAdmission {
                generation: GENERATION,
                online: flag(1),
                healthy: flag(2),
                admitted: flag(4),
                draining: flag(8),
                quarantined: flag(16),
            };
            let expected = if facts == (1 | 2 | 4 | 32) { bit } else { 0 };
            assert_eq!(admission.eligible_mask(GENERATION, flag(32)), expected);
        }
    }
}

#[test]
fn an_offline_or_draining_slot_does_not_poison_other_eligible_cpus() {
    let observed = BusinessAdmission {
        online: 0b1101,
        healthy: 0b1101,
        draining: 0b0010,
        quarantined: 0b0100,
        ..LIVE
    };
    assert_eq!(observed.eligible_mask(GENERATION, 0b1111), 0b1001);
    assert_eq!(observed.eligible_mask(GENERATION, 0b1110), 0b1000);
    assert_eq!(observed.eligible_mask(GENERATION, 0b0001), 0b0001);
    assert_eq!(observed.eligible_mask(GENERATION, 0b0110), 0);
}

#[test]
fn invalid_generations_and_stale_publication_fail_closed() {
    for generation in [0, MAX_GENERATION + 1, u64::MAX] {
        let snapshot = BusinessAdmission { generation, ..LIVE };
        assert_eq!(snapshot.eligible_mask(generation, 15), 0);
        assert_eq!(
            authorize_business_core(0, generation, 15, 15, 0, 0),
            Err(Error::Unauthorized)
        );
    }
    assert_eq!(LIVE.eligible_mask(GENERATION - 1, 15), 0);
    assert_eq!(LIVE.eligible_mask(GENERATION + 1, 15), 0);
    assert_eq!(
        BusinessAdmission {
            generation: MAX_GENERATION,
            ..LIVE
        }
        .eligible_mask(MAX_GENERATION, 15),
        15
    );
}

#[test]
fn malformed_masks_are_rejected_before_any_intersection() {
    let bad = 1u64 << CPU_CAPACITY;
    for invalid in [bad | 1, u64::MAX] {
        for snapshot in [
            BusinessAdmission {
                online: invalid,
                ..LIVE
            },
            BusinessAdmission {
                healthy: invalid,
                ..LIVE
            },
            BusinessAdmission {
                admitted: invalid,
                ..LIVE
            },
            BusinessAdmission {
                draining: invalid,
                ..LIVE
            },
            BusinessAdmission {
                quarantined: invalid,
                ..LIVE
            },
        ] {
            assert_eq!(snapshot.eligible_mask(GENERATION, 15), 0);
        }
        assert_eq!(LIVE.eligible_mask(GENERATION, invalid), 0);
    }
    for cpu in [CPU_CAPACITY as u16, 63, 64, u16::MAX] {
        assert!(!permits_business(cpu, 15, 15, 0, 0));
    }
}
