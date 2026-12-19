//! Host checks that a non-default validated `SchedulingProfile` actually
//! drives window alignment, admission, fairness, control ceilings, completion
//! reserve, overrun recovery and overflow handling. These are public-API
//! accounting cases, not native timing qualification.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        BudgetProfile, CpuLayout, DispatchReason, RunState, Scheduler, SchedulingProfile,
        ThreadSpec,
    },
};

const MS: u64 = 1_000_000;
const GEN: u64 = 7;

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b1111,
        healthy_mask: 0b1111,
        generation: GEN,
    }
}

fn control_layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0,
        healthy_mask: 0b1111,
        generation: GEN,
    }
}

fn spec(id: u64, cpu: u16, minimum_ns: u64, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(900),
        cpu,
        allowed_mask: 0b1111,
        minimum_ns,
        budget_ns,
    }
}

fn profiled(profile: SchedulingProfile) -> Scheduler {
    let mut scheduler = Scheduler::new_with_profile(profile);
    scheduler.register_group(key(900)).unwrap();
    scheduler
}

#[test]
fn non_default_window_drives_dispatch_alignment_and_stop_bound() {
    let profile = SchedulingProfile::from_window_ns(20 * MS).unwrap();
    let mut scheduler = profiled(profile);
    scheduler
        .admit(spec(10, 0, 0, profile.business_budget_ns()), layout(), 0)
        .unwrap();

    // One nanosecond before the custom window end, only that nanosecond is
    // still dispatchable even though the thread has an 18 ms budget.
    let late = profile.window_ns() - 1;
    let first = scheduler
        .dispatch(0, layout(), late, profile.business_budget_ns())
        .unwrap()
        .unwrap();
    assert_eq!(first.window, 0);
    assert_eq!(first.stop_at_ns, profile.window_ns());
    assert_eq!(first.reserved_ns, 1);
    assert_eq!(first.reason, DispatchReason::Weighted);
    scheduler
        .settle_dispatch(first, 0, RunState::Blocked, late, false)
        .unwrap();

    scheduler
        .set_runnable(key(10), true, profile.window_ns())
        .unwrap();
    let second = scheduler
        .dispatch(
            0,
            layout(),
            profile.window_ns(),
            profile.business_budget_ns(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(second.window, 1);
    assert_eq!(second.stop_at_ns, 2 * profile.window_ns());
    assert_eq!(second.reserved_ns, profile.business_budget_ns());

    // The legacy scheduler at the same instant still sees a 100 ms window
    // and can grant the thread's full budget.
    let mut legacy = profiled(SchedulingProfile::LEGACY);
    legacy
        .admit(spec(10, 0, 0, profile.business_budget_ns()), layout(), 0)
        .unwrap();
    let legacy_first = legacy
        .dispatch(0, layout(), late, profile.business_budget_ns())
        .unwrap()
        .unwrap();
    assert_eq!(legacy_first.window, 0);
    assert_eq!(legacy_first.stop_at_ns, 100 * MS);
    assert_eq!(legacy_first.reserved_ns, profile.business_budget_ns());
}

#[test]
fn custom_reserve_changes_the_business_admission_ceiling() {
    let profile =
        SchedulingProfile::new(100 * MS, BudgetProfile::new(20 * MS, 30 * MS).unwrap()).unwrap();
    assert_eq!(profile.business_budget_ns(), 80 * MS);

    let mut scheduler = profiled(profile);
    assert_eq!(
        scheduler.admit(spec(10, 0, 0, 80 * MS + 1), layout(), 0),
        Err(Error::Budget)
    );
    scheduler
        .admit(spec(11, 0, 0, 80 * MS), layout(), 0)
        .unwrap();
    assert_eq!(scheduler.committed_ns(0), 80 * MS);
    assert_eq!(
        scheduler.admit(spec(12, 0, 0, 1), layout(), 0),
        Err(Error::Capacity),
        "a full custom 80 ms commitment leaves no room for another thread"
    );

    // The legacy 90 ms ceiling still admits 80 ms + 1 ns.
    let mut legacy = profiled(SchedulingProfile::LEGACY);
    legacy
        .admit(spec(10, 0, 0, 80 * MS + 1), layout(), 0)
        .unwrap();
    assert_eq!(legacy.committed_ns(0), 80 * MS + 1);
}

#[test]
fn custom_control_budget_caps_reservation_and_second_turn() {
    let profile =
        SchedulingProfile::new(100 * MS, BudgetProfile::new(10 * MS, 30 * MS).unwrap()).unwrap();
    let mut scheduler = Scheduler::new_with_profile(profile);

    assert_eq!(
        scheduler.reserve_control(0, control_layout(), 0, 30 * MS + 1),
        Err(Error::Range)
    );
    let credit = scheduler
        .reserve_control(0, control_layout(), 0, 30 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(credit.window, 0);
    assert_eq!(credit.control_total_ns, 30 * MS);
    assert_eq!(credit.physical_total_ns, 30 * MS);
    scheduler
        .complete_control(credit, 30 * MS, 30 * MS)
        .unwrap();
    assert_eq!(
        scheduler.reserve_control(0, control_layout(), 30 * MS, 1),
        Ok(None),
        "the custom 30 ms control ceiling is exhausted in the same window"
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(30 * MS));

    // The legacy 70 ms control ceiling still admits 30 ms + 1 ns.
    let mut legacy = Scheduler::new();
    assert!(
        legacy
            .reserve_control(0, control_layout(), 0, 30 * MS + 1)
            .unwrap()
            .is_some()
    );
}

#[test]
fn custom_control_budget_bounds_the_completion_reserve() {
    let profile =
        SchedulingProfile::new(100 * MS, BudgetProfile::new(10 * MS, 30 * MS).unwrap()).unwrap();
    let mut scheduler = profiled(profile);
    scheduler
        .admit(spec(10, 0, 0, 50 * MS), layout(), 0)
        .unwrap();

    assert_eq!(
        scheduler.dispatch_with_completion_reserve(0, layout(), 0, 10 * MS, 10 * MS, 30 * MS + 1),
        Err(Error::Range)
    );
    let completion = scheduler
        .dispatch_with_completion_reserve(0, layout(), 0, 10 * MS, 10 * MS, 30 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(completion.dispatch().reserved_ns, 10 * MS);
    assert_eq!(completion.dispatch().stop_at_ns, 70 * MS);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(40 * MS));

    // The legacy 70 ms ceiling still accepts a 30 ms + 1 ns completion
    // reserve with the same thread and physical headroom.
    let mut legacy = profiled(SchedulingProfile::LEGACY);
    legacy.admit(spec(10, 0, 0, 50 * MS), layout(), 0).unwrap();
    assert!(
        legacy
            .dispatch_with_completion_reserve(0, layout(), 0, 10 * MS, 10 * MS, 30 * MS + 1)
            .unwrap()
            .is_some()
    );
}

#[test]
fn custom_window_drives_fair_recovery_and_wall_tail_admission() {
    let profile = SchedulingProfile::from_window_ns(20 * MS).unwrap();
    let now = profile.fair_wait_ns() + 1;

    let mut scheduler = profiled(profile);
    scheduler
        .admit(spec(10, 0, 0, 10 * MS), layout(), 0)
        .unwrap();
    let recovered = scheduler.dispatch(0, layout(), now, 1).unwrap().unwrap();
    assert_eq!(recovered.reason, DispatchReason::FairRecovery);
    assert_eq!(recovered.waited_ns, now);

    let mut legacy = profiled(SchedulingProfile::LEGACY);
    legacy.admit(spec(10, 0, 0, 10 * MS), layout(), 0).unwrap();
    let waited = legacy.dispatch(0, layout(), now, 1).unwrap().unwrap();
    assert_eq!(
        waited.reason,
        DispatchReason::Weighted,
        "the legacy window still has 80 ms of fairness wait left"
    );

    // Five milliseconds before the custom window end there is room for a
    // 10 ms budget but not for its 7 ms runnable minimum.
    let tail = profile.window_ns() - 5 * MS;
    let mut custom_tail = profiled(profile);
    assert_eq!(
        custom_tail.admit(spec(11, 1, 7 * MS, 10 * MS), layout(), tail),
        Err(Error::Budget)
    );
    let mut legacy_tail = profiled(SchedulingProfile::LEGACY);
    legacy_tail
        .admit(spec(11, 1, 7 * MS, 10 * MS), layout(), tail)
        .unwrap();
}

#[test]
fn custom_window_bounds_dispatch_window_headroom() {
    let profile = SchedulingProfile::from_window_ns(20 * MS).unwrap();
    let mut scheduler = profiled(profile);
    assert_eq!(
        scheduler.dispatch_with_window_headroom(0, layout(), 0, 1, 21 * MS),
        Err(Error::Range),
        "headroom beyond the custom window is rejected"
    );

    let mut legacy = profiled(SchedulingProfile::LEGACY);
    assert_eq!(
        legacy.dispatch_with_window_headroom(0, layout(), 0, 1, 21 * MS),
        Ok(None),
        "the legacy window still covers 21 ms of headroom"
    );
}

#[test]
fn custom_window_aligns_overrun_quarantine_recovery() {
    let profile = SchedulingProfile::from_window_ns(20 * MS).unwrap();
    let mut scheduler = profiled(profile);
    scheduler
        .admit(spec(10, 0, 0, 5 * MS), layout(), 0)
        .unwrap();
    let grant = scheduler.dispatch(0, layout(), 0, 5 * MS).unwrap().unwrap();
    assert_eq!(grant.stop_at_ns, 20 * MS);
    assert_eq!(
        scheduler.complete(grant, 6 * MS, RunState::Runnable, 21 * MS),
        Err(Error::Budget)
    );
    assert_eq!(scheduler.quarantine_mask(), 1);

    let recovery = CpuLayout {
        generation: GEN + 1,
        ..layout()
    };
    // 21 ms is not aligned to the 20 ms window, so the failed core waits
    // until 40 ms, not merely until its finish time.
    assert_eq!(
        scheduler.recover_cpu(0, recovery, 21 * MS),
        Err(Error::Busy)
    );
    assert_eq!(scheduler.recover_cpu(0, recovery, 40 * MS), Ok(()));

    // The legacy 100 ms window aligns the same failure to its finish time.
    let mut legacy = profiled(SchedulingProfile::LEGACY);
    legacy.admit(spec(10, 0, 0, 5 * MS), layout(), 0).unwrap();
    let grant = legacy.dispatch(0, layout(), 0, 5 * MS).unwrap().unwrap();
    assert_eq!(grant.stop_at_ns, 100 * MS);
    assert_eq!(
        legacy.complete(grant, 6 * MS, RunState::Runnable, 21 * MS),
        Err(Error::Budget)
    );
    assert_eq!(legacy.recover_cpu(0, recovery, 21 * MS), Ok(()));
}

#[test]
fn custom_window_end_overflow_is_reported_instead_of_panicking() {
    // Ten equal windows of this size fit in a u64, but the next aligned end
    // for `u64::MAX` does not.
    let window_ns = u64::MAX / 10;
    let profile = SchedulingProfile::new(window_ns, BudgetProfile::new(1, 1).unwrap()).unwrap();
    let mut scheduler = profiled(profile);
    scheduler.admit(spec(10, 0, 0, 1), layout(), 0).unwrap();
    assert_eq!(
        scheduler.dispatch(0, layout(), u64::MAX, 1),
        Err(Error::Overflow)
    );
}
