//! Round-15 host tests for the candidate F11 field-20 capacity ledger.
//!
//! These exercise a pure accounting model only. The field-20 producer
//! (`domain_tasks.rs` / `prototype_runtime/native.rs`) is still outside the
//! default AArch64 compile graph, so this is not runtime or acceptance
//! evidence and promotes no gate.

use cyxia_prototype::domains::Error;
use cyxia_prototype::domains::tasks::{
    BusinessCapacityGap::{EpochConflict, NoObservation, TopologyChanged, ZeroCapacity},
    BusinessCapacityLedger,
    BusinessCommitmentRatio::{Missing, Permille},
};

#[test]
fn geometry_and_observation_validation_fail_closed() {
    assert_eq!(
        BusinessCapacityLedger::try_new(0, 1).err(),
        Some(Error::Range)
    );
    assert_eq!(
        BusinessCapacityLedger::try_new(1_000, 0).err(),
        Some(Error::Range)
    );
    assert_eq!(
        BusinessCapacityLedger::try_new(1_000, 1_001).err(),
        Some(Error::Range)
    );

    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    assert_eq!(ledger.gap(), Some(NoObservation));
    assert_eq!(ledger.commitment_ratio(1), Missing(NoObservation));
    assert!(!ledger.new_commitments_allowed());
    assert_eq!(ledger.observe(0, 0, 1), Err(Error::Range));

    ledger.observe(100, 7, 1).expect("valid first observation");
    assert_eq!(ledger.observe(99, 7, 1), Err(Error::Stale));
    assert_eq!(ledger.observe(100, 6, 1), Err(Error::Stale));
    assert_eq!(ledger.observe(100, 7, 2), Err(Error::Conflict));
}

#[test]
fn partial_window_integrates_cpu_time_instead_of_an_instantaneous_popcount() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0b111).expect("start window");
    assert_eq!(ledger.gap(), Some(ZeroCapacity));
    assert_eq!(ledger.admissible_capacity_ns(), None);

    ledger.observe(250, 7, 0b111).expect("250 elapsed ns");
    // 250/1000 of a 1000 ns window × 3 eligible CPUs × 900 ns ceiling.
    assert_eq!(ledger.admissible_capacity_ns(), Some(675));
    assert_eq!(ledger.commitment_ratio(675), Permille(1000));
    assert_eq!(ledger.commitment_ratio(500), Permille(740));
    assert_eq!(ledger.commitment_ratio(u64::MAX), Permille(1000));
    assert!(ledger.new_commitments_allowed());

    // Same elapsed time, two eligible CPUs: a different denominator.
    let mut two = BusinessCapacityLedger::new(1_000, 900);
    two.observe(0, 7, 0b11).expect("start window");
    two.observe(250, 7, 0b11).expect("250 elapsed ns");
    assert_eq!(two.admissible_capacity_ns(), Some(450));
}

#[test]
fn window_boundary_never_carries_capacity_from_the_previous_window() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0b11).expect("start window");
    ledger.observe(300, 7, 0b11).expect("within window 0");
    assert_eq!(ledger.admissible_capacity_ns(), Some(540));
    assert_eq!(ledger.commitment_ratio(270), Permille(500));

    ledger.observe(999, 7, 0b11).expect("end of window 0");
    assert_eq!(ledger.admissible_capacity_ns(), Some(1_798));

    ledger.observe(1_000, 7, 0b11).expect("aligned boundary");
    assert_eq!(ledger.gap(), Some(ZeroCapacity));

    ledger.observe(1_100, 7, 0b11).expect("within window 1");
    assert_eq!(ledger.admissible_capacity_ns(), Some(180));
    assert_eq!(ledger.commitment_ratio(90), Permille(500));

    // Jump across window 1: only window 2's elapsed prefix counts.
    ledger.observe(2_500, 7, 0b11).expect("skip a window");
    assert_eq!(ledger.window_index(), 2);
    assert_eq!(ledger.admissible_capacity_ns(), Some(900));
}

#[test]
fn topology_change_invalidates_the_mixed_window_then_restarts_from_the_new_epoch() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0b11).expect("start");
    ledger.observe(400, 7, 0b11).expect("same epoch");
    assert_eq!(ledger.admissible_capacity_ns(), Some(720));

    ledger.observe(400, 8, 0b1).expect("new topology epoch");
    assert_eq!(ledger.gap(), Some(TopologyChanged));
    assert_eq!(ledger.commitment_ratio(1), Missing(TopologyChanged));
    assert!(!ledger.new_commitments_allowed());

    ledger
        .observe(900, 8, 0b1)
        .expect("mixed window still open");
    assert_eq!(ledger.gap(), Some(TopologyChanged));

    ledger.observe(1_000, 8, 0b1).expect("next aligned window");
    assert_eq!(ledger.gap(), Some(ZeroCapacity));
    ledger.observe(1_100, 8, 0b1).expect("new epoch elapsed");
    assert_eq!(ledger.admissible_capacity_ns(), Some(90));
    assert_eq!(ledger.commitment_ratio(45), Permille(500));
    assert_eq!(ledger.topology_epoch(), 8);
}

#[test]
fn epoch_change_on_an_aligned_boundary_needs_no_mixed_window() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0b11).expect("start");
    ledger
        .observe(1_000, 8, 0b1)
        .expect("epoch change at boundary");
    assert_eq!(ledger.gap(), Some(ZeroCapacity));
    ledger.observe(1_100, 8, 0b1).expect("new epoch elapsed");
    assert_eq!(ledger.admissible_capacity_ns(), Some(90));
    assert_eq!(ledger.commitment_ratio(45), Permille(500));
}

#[test]
fn zero_denominator_is_missing_and_closes_new_commitments() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0).expect("no eligible CPU");
    ledger.observe(500, 7, 0).expect("still no eligible CPU");
    assert_eq!(ledger.gap(), Some(ZeroCapacity));
    assert_eq!(ledger.admissible_capacity_ns(), None);
    assert_eq!(ledger.commitment_ratio(0), Missing(ZeroCapacity));
    assert_eq!(ledger.commitment_ratio(u64::MAX), Missing(ZeroCapacity));
    assert!(!ledger.new_commitments_allowed());

    // Eligibility can return only with a new topology epoch.
    ledger.observe(600, 8, 0b1).expect("new topology epoch");
    assert_eq!(ledger.gap(), Some(TopologyChanged));
    ledger.observe(1_000, 8, 0b1).expect("new window");
    ledger.observe(1_100, 8, 0b1).expect("new epoch elapsed");
    assert_eq!(ledger.admissible_capacity_ns(), Some(90));
    assert_eq!(ledger.commitment_ratio(45), Permille(500));
    assert!(ledger.new_commitments_allowed());
}

#[test]
fn same_epoch_mask_change_fails_closed_until_a_new_epoch() {
    let mut ledger = BusinessCapacityLedger::new(1_000, 900);
    ledger.observe(0, 7, 0b11).expect("start");
    ledger.observe(300, 7, 0b11).expect("valid epoch");
    assert_eq!(ledger.commitment_ratio(270), Permille(500));

    assert_eq!(ledger.observe(400, 7, 0b1), Err(Error::Conflict));
    assert_eq!(ledger.gap(), Some(EpochConflict));
    assert_eq!(ledger.commitment_ratio(0), Missing(EpochConflict));
    assert!(!ledger.new_commitments_allowed());
    assert_eq!(ledger.observe(500, 7, 0b11), Err(Error::Conflict));

    ledger.observe(500, 8, 0b1).expect("new epoch recovers");
    assert_eq!(ledger.gap(), Some(TopologyChanged));
}

#[test]
fn legacy_profile_denominator_is_integrated_over_the_observed_window() {
    const WINDOW_NS: u64 = 100_000_000;
    const BUDGET_NS: u64 = 90_000_000;
    let mut ledger = BusinessCapacityLedger::new(WINDOW_NS, BUDGET_NS);
    ledger.observe(0, 1, 0b1110).expect("start legacy window");
    ledger
        .observe(50_000_000, 1, 0b1110)
        .expect("half a healthy window");

    // Half of the window × 3 eligible CPUs × 90 ms = 135 ms, not the old
    // instantaneous 3 × 90 ms = 270 ms and not a fixed 2700 milli-core.
    assert_eq!(ledger.admissible_capacity_ns(), Some(135_000_000));
    assert_ne!(ledger.admissible_capacity_ns(), Some(270_000_000));
    assert_eq!(ledger.commitment_ratio(135_000_000), Permille(1000));
    assert_eq!(ledger.commitment_ratio(67_500_000), Permille(500));

    ledger
        .observe(99_999_999, 1, 0b1110)
        .expect("almost full window");
    assert_eq!(ledger.admissible_capacity_ns(), Some(269_999_997));
}

#[test]
fn checked_wide_arithmetic_overflows_instead_of_wrapping() {
    let mut ledger = BusinessCapacityLedger::new(u64::MAX, u64::MAX);
    ledger
        .observe(0, 1, u64::MAX)
        .expect("valid first observation");
    assert_eq!(ledger.observe(u64::MAX, 1, u64::MAX), Err(Error::Overflow));
}
