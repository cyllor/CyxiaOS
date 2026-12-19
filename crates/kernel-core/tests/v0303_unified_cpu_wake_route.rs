#![cfg(feature = "unified-cpu-pool")]
//! Host tests for the default-off unified CPU wake-route candidate (A09-07 S2d).
//!
//! These exercise only the pure route model. No native scheduler,
//! `signed_business`, GIC MMIO, SGI delivery, receipt or budget is involved.
//! They are not a G1 or acceptance result.

use cyxia_contracts::CpuId;
use cyxia_kernel_core::security::unified_cpu_wake_route::{
    MAX_WAKE_TARGETS, UNIFIED_CPU_WAKE_ROUTE_VERSION, WakeAudience, WakeEligibleCpu, WakeHintPlan,
    WakeNoticeKind, WakeRouteError, WakeRouteTable, WakeTargetRegistration,
};

const VERSION: u16 = UNIFIED_CPU_WAKE_ROUTE_VERSION;

fn registration(cpu: u16, generation: u64, target: u8) -> WakeTargetRegistration {
    WakeTargetRegistration {
        cpu: CpuId(cpu),
        cpu_generation: generation,
        target,
    }
}

fn eligible(cpu: u16, generation: u64) -> WakeEligibleCpu {
    WakeEligibleCpu::new(CpuId(cpu), generation)
}

fn table(registrations: &[WakeTargetRegistration]) -> WakeRouteTable<'_> {
    WakeRouteTable::new(VERSION, registrations).expect("valid registration snapshot")
}

fn mask(plan: &WakeHintPlan) -> u8 {
    plan.target_mask()
}

fn recipients(plan: &WakeHintPlan) -> Vec<u16> {
    plan.recipients().map(|cpu| cpu.0).collect()
}

#[test]
fn legacy_four_slot_roles_are_selected_by_eligibility_not_cpu_class() {
    let registrations = [
        registration(0, 11, 0b0001),
        registration(1, 12, 0b0010),
        registration(2, 13, 0b0100),
        registration(3, 14, 0b1000),
    ];
    let route = table(&registrations);
    let all = [
        eligible(0, 11),
        eligible(1, 12),
        eligible(2, 13),
        eligible(3, 14),
    ];
    let business = &all[1..];

    // SGI12-shaped release notification: all business workers, sender not
    // eligible. CPU0 is excluded only because it is the sender, not by class.
    let release = route
        .plan(
            WakeNoticeKind::RealtimeReleaseHint,
            business,
            WakeAudience::AllEligibleExcept(CpuId(0)),
        )
        .unwrap();
    assert_eq!(mask(&release), 0b1110);
    assert_eq!(recipients(&release), vec![1, 2, 3]);

    // SGI11-shaped settlement hint: one consumer explicitly named from the
    // eligible set. Nothing in this model assigns that role to CPU0.
    let only_cpu0 = [CpuId(0)];
    let settlement = route
        .plan(
            WakeNoticeKind::SettlementHint,
            &all,
            WakeAudience::EligibleSubset(&only_cpu0),
        )
        .unwrap();
    assert_eq!(mask(&settlement), 0b0001);
    assert_eq!(recipients(&settlement), vec![0]);

    // CPU0 becomes a recipient whenever it is eligible.
    let with_cpu0 = route
        .plan(
            WakeNoticeKind::RealtimeReleaseHint,
            &all,
            WakeAudience::AllEligibleExcept(CpuId(9)),
        )
        .unwrap();
    assert_eq!(mask(&with_cpu0), 0b1111);
    assert_eq!(recipients(&with_cpu0), vec![0, 1, 2, 3]);
}

#[test]
fn cpu0_and_sparse_locators_are_ordinary_eligible_members() {
    let registrations = [
        registration(0, 21, 0b0000_1000),
        registration(7, 22, 0b0000_0010),
        registration(65535, 23, 0b0100_0000),
    ];
    let route = table(&registrations);
    let all = [eligible(0, 21), eligible(7, 22), eligible(65535, 23)];
    let plan = route
        .plan(WakeNoticeKind::VmTlbHint, &all, WakeAudience::AllEligible)
        .unwrap();
    assert_eq!(plan.recipient_count(), 3);
    assert_eq!(recipients(&plan), vec![0, 7, 65535]);
    assert_eq!(mask(&plan), 0b0100_1010);
    assert!(plan.includes(CpuId(0)));
    assert!(plan.includes(CpuId(7)));
    assert!(plan.includes(CpuId(65535)));

    let without_cpu0 = route
        .plan(
            WakeNoticeKind::VmStopHint,
            &all,
            WakeAudience::AllEligibleExcept(CpuId(0)),
        )
        .unwrap();
    assert_eq!(recipients(&without_cpu0), vec![7, 65535]);
    assert_eq!(mask(&without_cpu0), 0b0100_0010);
    assert!(!without_cpu0.includes(CpuId(0)));

    let named = [CpuId(0)];
    let named_plan = route
        .plan(
            WakeNoticeKind::SettlementHint,
            &all,
            WakeAudience::EligibleSubset(&named),
        )
        .unwrap();
    assert_eq!(recipients(&named_plan), vec![0]);
    assert_eq!(mask(&named_plan), 0b0000_1000);
}

#[test]
fn a_sparse_locator_never_becomes_a_hardware_target_bit() {
    let registrations = [
        registration(7, 31, 0b0000_0001),
        registration(40, 32, 0b1000_0000),
        registration(65535, 33, 0b0001_0000),
    ];
    let route = table(&registrations);
    let all = [eligible(7, 31), eligible(40, 32), eligible(65535, 33)];
    let plan = route
        .plan(WakeNoticeKind::VmTlbHint, &all, WakeAudience::AllEligible)
        .unwrap();
    assert_eq!(mask(&plan), 0b1001_0001);
    assert_ne!(mask(&plan), 1u8 << 7);
    assert_eq!(recipients(&plan), vec![7, 40, 65535]);
}

#[test]
fn every_notice_kind_uses_the_same_eligible_set_rule() {
    let registrations = [
        registration(0, 41, 0b0010),
        registration(9, 42, 0b0100),
        registration(31, 43, 0b0001),
    ];
    let route = table(&registrations);
    let all = [eligible(31, 43), eligible(0, 41), eligible(9, 42)];
    let expected_recipients = vec![31, 0, 9];
    for kind in WakeNoticeKind::ALL {
        let plan = route.plan(kind, &all, WakeAudience::AllEligible).unwrap();
        assert_eq!(plan.kind(), kind);
        assert_eq!(recipients(&plan), expected_recipients);
        assert_eq!(mask(&plan), 0b0111);
    }
}

#[test]
fn a_missing_registration_refuses_the_whole_route() {
    let registrations = [
        registration(0, 51, 0b0001),
        registration(1, 52, 0b0010),
        registration(7, 53, 0b0100),
    ];
    let route = table(&registrations);
    let all = [
        eligible(0, 51),
        eligible(1, 52),
        eligible(7, 53),
        eligible(42, 54),
    ];
    // Even a subset that does not name the unregistered CPU fails: route
    // snapshots are never partially trusted.
    let subset = [CpuId(0)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::SettlementHint,
            &all,
            WakeAudience::EligibleSubset(&subset),
        ),
        Err(WakeRouteError::NotRegistered(CpuId(42)))
    );
    assert_eq!(
        route.plan(WakeNoticeKind::VmStopHint, &all, WakeAudience::AllEligible),
        Err(WakeRouteError::NotRegistered(CpuId(42)))
    );
}

#[test]
fn empty_and_unresolvable_audiences_fail_closed() {
    let registrations = [registration(0, 61, 0b0001), registration(5, 62, 0b0010)];
    let route = table(&registrations);
    let only = [eligible(0, 61)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::SettlementHint,
            &[],
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteError::EmptyEligibleSet)
    );
    assert_eq!(
        route.plan(
            WakeNoticeKind::RealtimeReleaseHint,
            &only,
            WakeAudience::AllEligibleExcept(CpuId(0)),
        ),
        Err(WakeRouteError::NoRecipients)
    );
    let empty: [CpuId; 0] = [];
    assert_eq!(
        route.plan(
            WakeNoticeKind::VmTlbHint,
            &only,
            WakeAudience::EligibleSubset(&empty),
        ),
        Err(WakeRouteError::EmptyRecipientSubset)
    );
    let outside = [CpuId(5)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::VmTlbHint,
            &only,
            WakeAudience::EligibleSubset(&outside),
        ),
        Err(WakeRouteError::RecipientNotEligible(CpuId(5)))
    );
    let twice = [CpuId(0), CpuId(0)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::VmTlbHint,
            &only,
            WakeAudience::EligibleSubset(&twice),
        ),
        Err(WakeRouteError::DuplicateRecipient(CpuId(0)))
    );

    // A sender that is not eligible excludes nobody.
    let all = [eligible(0, 61), eligible(5, 62)];
    let plan = route
        .plan(
            WakeNoticeKind::RealtimeReleaseHint,
            &all,
            WakeAudience::AllEligibleExcept(CpuId(99)),
        )
        .unwrap();
    assert_eq!(recipients(&plan), vec![0, 5]);
    assert_eq!(mask(&plan), 0b0011);
}

#[test]
fn registration_snapshot_rejects_ambiguous_or_invalid_targets() {
    let good = [registration(0, 71, 0b0001)];
    assert!(WakeRouteTable::new(VERSION, &good).is_ok());
    assert_eq!(
        WakeRouteTable::new(VERSION + 1, &good),
        Err(WakeRouteError::UnsupportedVersion(VERSION + 1))
    );
    assert_eq!(
        WakeRouteTable::new(VERSION, &[registration(0, 71, 0)]),
        Err(WakeRouteError::InvalidTarget(0))
    );
    assert_eq!(
        WakeRouteTable::new(VERSION, &[registration(0, 71, 0b0011)]),
        Err(WakeRouteError::InvalidTarget(0b0011))
    );
    assert_eq!(
        WakeRouteTable::new(VERSION, &[registration(0, 0, 0b0001)]),
        Err(WakeRouteError::ZeroCpuGeneration(CpuId(0)))
    );
    assert_eq!(
        WakeRouteTable::new(
            VERSION,
            &[registration(0, 71, 0b0001), registration(0, 72, 0b0010),],
        ),
        Err(WakeRouteError::DuplicateRegisteredCpu(CpuId(0)))
    );
    assert_eq!(
        WakeRouteTable::new(
            VERSION,
            &[registration(1, 71, 0b0001), registration(2, 72, 0b0001),],
        ),
        Err(WakeRouteError::DuplicateTarget(0b0001))
    );

    let too_many = [
        registration(0, 1, 0b0000_0001),
        registration(1, 2, 0b0000_0010),
        registration(2, 3, 0b0000_0100),
        registration(3, 4, 0b0000_1000),
        registration(4, 5, 0b0001_0000),
        registration(5, 6, 0b0010_0000),
        registration(6, 7, 0b0100_0000),
        registration(7, 8, 0b1000_0000),
        registration(8, 9, 0b0000_0001),
    ];
    assert_eq!(too_many.len(), MAX_WAKE_TARGETS + 1);
    assert_eq!(
        WakeRouteTable::new(VERSION, &too_many),
        Err(WakeRouteError::TooManyRegistrations)
    );
}

#[test]
fn eligibility_generation_and_uniqueness_are_checked() {
    let registrations = [registration(7, 81, 0b0001), registration(9, 82, 0b0010)];
    let route = table(&registrations);
    let stale = [eligible(7, 80)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::VmStopHint,
            &stale,
            WakeAudience::AllEligible
        ),
        Err(WakeRouteError::GenerationMismatch(CpuId(7)))
    );
    let zero = [eligible(7, 0)];
    assert_eq!(
        route.plan(WakeNoticeKind::VmStopHint, &zero, WakeAudience::AllEligible),
        Err(WakeRouteError::ZeroCpuGeneration(CpuId(7)))
    );
    let duplicate = [eligible(7, 81), eligible(7, 81)];
    assert_eq!(
        route.plan(
            WakeNoticeKind::VmStopHint,
            &duplicate,
            WakeAudience::AllEligible,
        ),
        Err(WakeRouteError::DuplicateEligibleCpu(CpuId(7)))
    );
}

#[test]
fn plans_are_deterministic_pure_hints_in_eligible_order() {
    let registrations = [
        registration(7, 91, 0b0001),
        registration(0, 92, 0b0010),
        registration(42, 93, 0b0100),
    ];
    let route = table(&registrations);
    let all = [eligible(7, 91), eligible(0, 92), eligible(42, 93)];
    let subset = [CpuId(42), CpuId(7)];
    let first = route
        .plan(
            WakeNoticeKind::VmTlbHint,
            &all,
            WakeAudience::EligibleSubset(&subset),
        )
        .unwrap();
    let second = route
        .plan(
            WakeNoticeKind::VmTlbHint,
            &all,
            WakeAudience::EligibleSubset(&subset),
        )
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(recipients(&first), vec![7, 42]);
    assert_eq!(mask(&first), 0b0101);
    assert_eq!(first.recipient(0), Some(CpuId(7)));
    assert_eq!(first.recipient(2), None);
    assert_eq!(first.recipient_count(), 2);
}
