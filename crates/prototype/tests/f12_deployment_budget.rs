//! Checked deployment-budget (`DeploymentSchedulingBudget`) to
//! `SchedulingProfile` relationship checks.
//!
//! These are host arithmetic vectors only. Nothing here is a signed deployment,
//! a measured service-supply lower bound (`C_W^lo`) or a F12 window ledger;
//! no window is attached and no default scheduler behavior changes.
//!
//! Owner decision D3 (2026-12-26) accepts the 100/10/90/70/360 ms vector built
//! by `signed_candidate` as this branch's reference deployment candidate only:
//! not a formal freeze, not the sole REF-A53 value, and it closes neither
//! R-02 nor R-03.
use cyxia_prototype::domains::{
    Error, WINDOW_NS,
    tasks::{DeploymentSchedulingBudget, SchedulingProfile},
};

const MS: u64 = 1_000_000;

/// Owner-accepted reference deployment candidate (D3, 2026-12-26).
fn signed_candidate() -> DeploymentSchedulingBudget {
    DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 4).unwrap()
}

#[test]
fn explicit_deployment_budget_derives_the_reference_candidate_profile() {
    let deployment = signed_candidate();
    assert_eq!(deployment.window_ns(), WINDOW_NS);
    assert_eq!(deployment.per_cpu_supply_ns(), 90 * MS);
    assert_eq!(deployment.irq_maintenance_reserve_ns(), 10 * MS);
    assert_eq!(deployment.control_budget_ns(), 70 * MS);
    assert_eq!(deployment.parent_budget_ns(), 360 * MS);
    assert_eq!(deployment.cpu_count(), 4);
    assert_eq!(deployment.parallel_permits(), 4);
    assert_eq!(deployment.total_supply_ns(), 360 * MS);

    let profile = deployment.scheduling_profile().unwrap();
    assert_eq!(profile, SchedulingProfile::REFERENCE);
    assert_eq!(profile.window_ns(), deployment.window_ns());
    assert_eq!(
        profile.irq_maintenance_reserve_ns(),
        deployment.irq_maintenance_reserve_ns()
    );
    assert_eq!(profile.business_budget_ns(), deployment.per_cpu_supply_ns());
    assert_eq!(profile.control_budget_ns(), deployment.control_budget_ns());
    assert_eq!(profile.parent_budget_ns(), deployment.parent_budget_ns());
    assert_eq!(
        profile.window_ns() - profile.irq_maintenance_reserve_ns(),
        deployment.per_cpu_supply_ns()
    );
    assert_eq!(
        deployment.per_cpu_supply_ns() * u64::from(deployment.cpu_count()),
        deployment.total_supply_ns()
    );
}

#[test]
fn parent_total_is_an_independent_input_bounded_by_total_supply() {
    // A parent tighter than the sum of the per-CPU supplies is accepted and is
    // carried through unchanged; the constructor never recomputes it.
    let tight =
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 250 * MS, 4, 4)
            .unwrap();
    assert_eq!(tight.parent_budget_ns(), 250 * MS);
    assert_ne!(tight.parent_budget_ns(), tight.total_supply_ns());
    let profile = tight.scheduling_profile().unwrap();
    assert_eq!(profile.parent_budget_ns(), 250 * MS);
    assert_eq!(profile.business_budget_ns(), 90 * MS);

    // Equality with the sum of the supplies is the one accepted boundary.
    assert!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 4)
            .is_ok()
    );
    // One nanosecond above the checked sum is refused, as is a missing parent.
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS + 1, 4, 4),
        Err(Error::Range)
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 0, 4, 4),
        Err(Error::Range)
    );
    // The bound follows the stated CPU count, not a fixed four.
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 2, 2),
        Err(Error::Range)
    );
    assert!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 180 * MS, 2, 2)
            .is_ok()
    );
}

#[test]
fn per_cpu_supply_window_reserve_and_control_relations_are_checked() {
    // The present profile shape derives the per-CPU business ceiling as
    // window - reserve; a deployment supply that differs is refused, not
    // rounded up.
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 89 * MS, 10 * MS, 70 * MS, 356 * MS, 4, 4),
        Err(Error::Range)
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 91 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 4),
        Err(Error::Range)
    );

    // Zero reserve, a reserve consuming the whole window and a reserve beyond
    // the window all fail closed.
    for reserve in [0, 100 * MS, 110 * MS] {
        assert_eq!(
            DeploymentSchedulingBudget::new(100 * MS, 90 * MS, reserve, 70 * MS, 360 * MS, 4, 4),
            Err(Error::Range)
        );
    }
    // A zero window cannot leave a positive business ceiling.
    assert_eq!(
        DeploymentSchedulingBudget::new(0, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 4),
        Err(Error::Range)
    );
    // A zero control ceiling is invalid; a control ceiling equal to the
    // per-CPU business supply is the accepted boundary; above it is refused.
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 0, 360 * MS, 4, 4),
        Err(Error::Range)
    );
    assert!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 90 * MS, 360 * MS, 4, 4)
            .is_ok()
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 90 * MS + 1, 360 * MS, 4, 4),
        Err(Error::Range)
    );
    // A one-nanosecond business ceiling is representable.
    assert!(DeploymentSchedulingBudget::new(10, 1, 9, 1, 4, 4, 4).is_ok());
}

#[test]
fn cpu_count_and_parallel_permits_are_bounded() {
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 0, 0),
        Err(Error::Range)
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 65, 4),
        Err(Error::Range)
    );
    assert!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 64, 64)
            .is_ok()
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 0),
        Err(Error::Range)
    );
    assert_eq!(
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 5),
        Err(Error::Range)
    );
    let fewer =
        DeploymentSchedulingBudget::new(100 * MS, 90 * MS, 10 * MS, 70 * MS, 360 * MS, 4, 3)
            .unwrap();
    assert_eq!(fewer.parallel_permits(), 3);
    assert_eq!(fewer.cpu_count(), 4);
}

#[test]
fn overflowing_supply_sum_is_reported_as_overflow_not_range() {
    // window - reserve == supply, but supply * 4 does not fit in u64.
    assert_eq!(
        DeploymentSchedulingBudget::new(u64::MAX, u64::MAX - 1, 1, 1, 1, 4, 4),
        Err(Error::Overflow)
    );
    // The same fields restricted to one CPU fit and can form a profile.
    let one = DeploymentSchedulingBudget::new(u64::MAX, u64::MAX - 1, 1, 1, 1, 1, 1).unwrap();
    assert_eq!(one.total_supply_ns(), u64::MAX - 1);
    assert!(one.scheduling_profile().is_ok());
}

#[cfg(feature = "unified-cpu-pool")]
mod reference_deployment_relation {
    use super::*;
    use cyxia_kernel_core::v0302::budget::reference_profile::{
        REF_A53_PER_CPU_SUPPLY_NS, REF_A53_PER_CPU_SYSTEM_RESERVE_NS, reference_a53_qemu4_checked,
    };

    #[test]
    fn reference_a53_domain_deployment_is_not_representable_by_the_present_profile_shape() {
        let deployment = reference_a53_qemu4_checked().expect("reference candidate is checked");
        assert_eq!(deployment.cadence().period_ns.get(), 100 * MS);
        assert_eq!(deployment.total().cpu_ns, 70 * MS);
        assert_eq!(deployment.total().parallel, 4);
        assert_eq!(deployment.cpus().len(), 4);
        for cpu in deployment.cpus() {
            assert_eq!(cpu.supply_ns, REF_A53_PER_CPU_SUPPLY_NS);
            assert_eq!(cpu.system_reserve_ns, REF_A53_PER_CPU_SYSTEM_RESERVE_NS);
            assert!(cpu.supply_ns + cpu.system_reserve_ns <= deployment.cadence().period_ns.get());
        }
        assert_eq!(REF_A53_PER_CPU_SUPPLY_NS * 4, 70 * MS);

        // Feeding this checked deployment's own fields to the scheduling
        // profile constructor is refused: the legacy profile shape has a
        // shared `window - reserve` (90 ms) per-CPU ceiling, while the
        // candidate deployment supplies 17.5 ms per CPU. The mismatch is made
        // executable instead of being silently rounded up to a 90 ms ceiling.
        let attempt = DeploymentSchedulingBudget::new(
            deployment.cadence().period_ns.get(),
            REF_A53_PER_CPU_SUPPLY_NS,
            REF_A53_PER_CPU_SYSTEM_RESERVE_NS,
            deployment.total().cpu_ns,
            deployment.total().cpu_ns,
            deployment.cpus().len() as u16,
            deployment.total().parallel as u16,
        );
        assert_eq!(attempt, Err(Error::Range));

        // The signed candidate numbers stay the distinct pre-existing
        // candidate: 70 ms total does not become the 360 ms parent, and the
        // 17.5 ms supply does not become the 90 ms per-CPU ceiling.
        assert_eq!(SchedulingProfile::REFERENCE.parent_budget_ns(), 360 * MS);
        assert_eq!(SchedulingProfile::REFERENCE.business_budget_ns(), 90 * MS);
        assert_ne!(
            SchedulingProfile::REFERENCE.parent_budget_ns(),
            deployment.total().cpu_ns
        );
        assert_ne!(
            SchedulingProfile::REFERENCE.business_budget_ns(),
            REF_A53_PER_CPU_SUPPLY_NS
        );
    }
}
