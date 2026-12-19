//! Host checks for the validated `SchedulingProfile` / `BudgetProfile`
//! construction rules and their legacy default equivalence.
use cyxia_prototype::domains::{
    Error, WINDOW_NS,
    tasks::{
        BudgetProfile, CONTROL_BUDGET_NS, CPU_BUDGET_NS, FAIR_WAIT_NS, IRQ_MAINTENANCE_RESERVE_NS,
        SCHEDULER_METADATA_LIMIT_BYTES, Scheduler, SchedulingProfile,
    },
};

const MS: u64 = 1_000_000;

#[test]
fn legacy_profile_is_the_exact_historical_relationship() {
    let legacy = SchedulingProfile::LEGACY;
    assert_eq!(legacy.window_ns(), WINDOW_NS);
    assert_eq!(WINDOW_NS, 100 * MS);
    assert_eq!(
        legacy.irq_maintenance_reserve_ns(),
        IRQ_MAINTENANCE_RESERVE_NS
    );
    assert_eq!(legacy.business_budget_ns(), CPU_BUDGET_NS);
    assert_eq!(legacy.control_budget_ns(), CONTROL_BUDGET_NS);
    assert_eq!(legacy.fair_wait_ns(), FAIR_WAIT_NS);
    assert_eq!(legacy.irq_maintenance_reserve_ns(), 10 * MS);
    assert_eq!(legacy.business_budget_ns(), 90 * MS);
    assert_eq!(legacy.control_budget_ns(), 70 * MS);
    assert_eq!(legacy.fair_wait_ns(), 100 * MS);
    assert_eq!(
        legacy.business_budget_ns() + legacy.irq_maintenance_reserve_ns(),
        WINDOW_NS
    );
    assert_eq!(legacy.budget(), BudgetProfile::LEGACY);
    assert_eq!(SchedulingProfile::default(), legacy);
    assert_eq!(BudgetProfile::default(), BudgetProfile::LEGACY);
}

#[test]
fn legacy_scheduler_construction_keeps_the_legacy_profile() {
    assert_eq!(Scheduler::new().profile(), SchedulingProfile::LEGACY);
    assert_eq!(Scheduler::default().profile(), SchedulingProfile::LEGACY);
    assert_eq!(
        Scheduler::new_with_profile(SchedulingProfile::LEGACY).profile(),
        SchedulingProfile::LEGACY
    );
    assert_eq!(
        Scheduler::new_with_profile(SchedulingProfile::default()).profile(),
        SchedulingProfile::LEGACY
    );
}

#[test]
fn custom_window_derives_coherent_legacy_ratios() {
    let profile = SchedulingProfile::from_window_ns(40 * MS).unwrap();
    assert_eq!(profile.window_ns(), 40 * MS);
    assert_eq!(profile.irq_maintenance_reserve_ns(), 4 * MS);
    assert_eq!(profile.business_budget_ns(), 36 * MS);
    assert_eq!(profile.control_budget_ns(), 28 * MS);
    assert_eq!(profile.fair_wait_ns(), 40 * MS);
    assert_eq!(
        profile.business_budget_ns() + profile.irq_maintenance_reserve_ns(),
        profile.window_ns()
    );
    assert!(profile.control_budget_ns() <= profile.business_budget_ns());

    let scheduler = Scheduler::new_with_profile(profile);
    assert_eq!(scheduler.profile(), profile);
    // A custom profile must not mutate the historical legacy default.
    assert_eq!(SchedulingProfile::LEGACY.window_ns(), WINDOW_NS);
    assert_eq!(SchedulingProfile::LEGACY.business_budget_ns(), 90 * MS);
    assert_eq!(Scheduler::new().profile(), SchedulingProfile::LEGACY);
}

#[test]
fn explicit_non_default_reserve_and_control_budgets_are_accepted() {
    let budget = BudgetProfile::new(20 * MS, 30 * MS).unwrap();
    assert_eq!(budget.irq_maintenance_reserve_ns(), 20 * MS);
    assert_eq!(budget.control_budget_ns(), 30 * MS);
    let profile = SchedulingProfile::new(100 * MS, budget).unwrap();
    assert_eq!(profile.window_ns(), 100 * MS);
    assert_eq!(profile.irq_maintenance_reserve_ns(), 20 * MS);
    assert_eq!(profile.business_budget_ns(), 80 * MS);
    assert_eq!(profile.control_budget_ns(), 30 * MS);
    assert_eq!(Scheduler::new_with_profile(profile).profile(), profile);

    // Boundary relations are valid: a one-nanosecond business budget and a
    // control ceiling equal to the shared physical business ceiling.
    let tiny_business = SchedulingProfile::new(10, BudgetProfile::new(9, 1).unwrap()).unwrap();
    assert_eq!(tiny_business.business_budget_ns(), 1);
    assert_eq!(tiny_business.control_budget_ns(), 1);
    let full_control =
        SchedulingProfile::new(100 * MS, BudgetProfile::new(10 * MS, 90 * MS).unwrap()).unwrap();
    assert_eq!(
        full_control.control_budget_ns(),
        full_control.business_budget_ns()
    );
}

#[test]
fn zero_window_and_zero_budgets_are_rejected() {
    assert_eq!(
        SchedulingProfile::new(0, BudgetProfile::LEGACY),
        Err(Error::Range)
    );
    assert_eq!(SchedulingProfile::from_window_ns(0), Err(Error::Range));
    assert_eq!(BudgetProfile::new(0, 1), Err(Error::Range));
    assert_eq!(BudgetProfile::new(1, 0), Err(Error::Range));
    assert_eq!(BudgetProfile::new(0, 0), Err(Error::Range));
}

#[test]
fn impossible_window_reserve_and_control_relations_are_rejected() {
    // A reserve that consumes the whole window leaves no business budget.
    assert_eq!(
        SchedulingProfile::new(100, BudgetProfile::new(100, 1).unwrap()),
        Err(Error::Range)
    );
    // A reserve beyond the window.
    assert_eq!(
        SchedulingProfile::new(100, BudgetProfile::new(101, 1).unwrap()),
        Err(Error::Range)
    );
    // A control ceiling above the business budget left after the reserve.
    assert_eq!(
        SchedulingProfile::new(100, BudgetProfile::new(10, 91).unwrap()),
        Err(Error::Range)
    );
    // Windows too small to derive the legacy 1/10 reserve become zero and
    // are rejected instead of silently becoming a zero-reserve profile.
    assert_eq!(SchedulingProfile::from_window_ns(9), Err(Error::Range));
    // A control budget above the representable business budget.
    assert_eq!(
        SchedulingProfile::new(u64::MAX, BudgetProfile::new(1, u64::MAX).unwrap()),
        Err(Error::Range)
    );
}

#[test]
fn unrepresentable_ratio_derivation_is_rejected_as_overflow() {
    assert_eq!(
        SchedulingProfile::from_window_ns(u64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(
        SchedulingProfile::from_window_ns(u64::MAX / 7 + 1),
        Err(Error::Overflow)
    );
    // The largest window whose legacy 7/10 control ratio still fits stays
    // usable.
    let largest = SchedulingProfile::from_window_ns(u64::MAX / 7).unwrap();
    assert_eq!(largest.window_ns(), u64::MAX / 7);
    assert_eq!(largest.control_budget_ns(), (u64::MAX / 7 * 7) / 10);
    assert!(largest.control_budget_ns() <= largest.business_budget_ns());
}

#[test]
fn profile_storage_still_fits_the_existing_scheduler_metadata_bound() {
    assert!(core::mem::size_of::<Scheduler>() <= SCHEDULER_METADATA_LIMIT_BYTES);
    assert!(core::mem::size_of::<SchedulingProfile>() <= 32);
}
