//! R-13 closure-audit guard (round 15, 2026-12-26), host-only and static.
//!
//! NOT an acceptance test and NOT evidence that the F11 field-20 metric is
//! correct. It pins the round-15 source state: the old
//! `committed / (eligible CPU count * 90 ms per-core legacy budget)` formula
//! is gone from `domain_tasks.common_metrics`; that function now feeds the
//! candidate integrated-capacity ledger and treats a missing denominator as
//! `Error::NotReady`, never the old fabricated 0/1000. The producer is still
//! outside the default AArch64 compile graph, so this remains a static guard,
//! not a runtime path claim.

use cyxia_prototype::domains::{WINDOW_NS, tasks::SchedulingProfile};

const DOMAIN_TASKS: &str = include_str!("../../../kernel/src/runtime/tasks/domain_tasks.rs");
const NATIVE: &str =
    include_str!("../../../kernel/src/runtime/control/prototype_runtime/native.rs");
const COMPOSITION: &str = include_str!("../../../kernel/src/composition/aarch64.rs");
const FEATURES: &str = include_str!("../../prototype/src/features.rs");

#[test]
fn field20_uses_integrated_capacity_and_retains_the_common4_mapping() {
    assert_eq!(WINDOW_NS, 100_000_000);
    let legacy = SchedulingProfile::LEGACY;
    assert_eq!(legacy.window_ns(), WINDOW_NS);
    assert_eq!(legacy.business_budget_ns(), 90_000_000);
    // 3 eligible business CPUs: the old formula's exactly 2700 milli-core
    // denominator is the historical defect this guard used to pin.
    assert_eq!(3u64 * legacy.business_budget_ns(), 270_000_000);
    assert_eq!(3u64 * legacy.business_budget_ns() / 100_000, 2700);

    // field 20 is common[4]: features.rs maps common[i] to feature 16 + i.
    assert!(FEATURES.contains("set(16 + i, raw.common[i], limit)?;"));
    // native.rs publishes common_metrics()[1] as common[4].
    assert!(NATIVE.contains("let metrics = crate::domain_tasks::common_metrics()?;"));
    assert!(NATIVE.contains("metrics[1],"));

    // The old instantaneous popcount * per-CPU budget denominator is gone.
    assert!(!DOMAIN_TASKS.contains("let capacity = u64::from(mask.count_ones())"));
    assert!(!DOMAIN_TASKS.contains("saturating_mul(s.scheduler.profile().business_budget_ns())"));
    assert!(!DOMAIN_TASKS.contains("ratio(committed, capacity)"));
    assert!(!DOMAIN_TASKS.contains("2700"));
    // The candidate ledger is observed with the layout epoch and eligible mask,
    // then the ratio comes from its integrated admissible capacity.
    assert!(DOMAIN_TASKS.contains("business_capacity"));
    assert!(DOMAIN_TASKS.contains(".observe(now_ns(), s.layout.generation, mask)?;"));
    assert!(DOMAIN_TASKS.contains("commitment_ratio(committed)"));
    // A missing denominator withholds publication rather than fabricating 0/1000.
    assert!(
        DOMAIN_TASKS.contains("BusinessCommitmentRatio::Missing(_) => return Err(Error::NotReady)")
    );
}

#[test]
fn r13_metric_producer_is_still_outside_the_default_aarch64_composition() {
    assert!(!COMPOSITION.contains("domain_tasks"));
    assert!(!COMPOSITION.contains("prototype_runtime"));
}
