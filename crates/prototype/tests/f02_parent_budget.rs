//! Explicit parent-domain CPU-time grant for the scheduler's per-window
//! physical ledger. These host checks cover only the new explicit entry; the
//! legacy `SchedulingProfile::LEGACY` / `REFERENCE` aggregates (and their
//! per-core derivation) stay available for existing callers.
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{BudgetProfile, CpuLayout, RunState, Scheduler, SchedulingProfile, ThreadSpec},
};

const MS: u64 = 1_000_000;
const ALL: CpuLayout = CpuLayout {
    business_mask: 0b1111,
    healthy_mask: 0b1111,
    generation: 7,
};
const CONTROL: CpuLayout = CpuLayout {
    business_mask: 0,
    ..ALL
};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 3 }
}

fn task(id: u64, slot: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(50),
        cpu: slot,
        allowed_mask: 0b1111,
        minimum_ns: 0,
        budget_ns,
    }
}

fn parent(parent_ns: u64) -> SchedulingProfile {
    SchedulingProfile::new_with_parent_budget(WINDOW_NS, BudgetProfile::LEGACY, parent_ns).unwrap()
}

fn scheduler(parent_ns: u64) -> Scheduler {
    let mut scheduler = Scheduler::new_with_profile(parent(parent_ns));
    scheduler.register_group(key(50)).unwrap();
    scheduler
}

#[test]
fn explicit_parent_total_is_not_derived_from_four_per_core_ceilings() {
    let p = parent(250 * MS);
    assert_eq!(p.window_ns(), WINDOW_NS);
    assert_eq!(p.business_budget_ns(), 90 * MS);
    assert_eq!(p.control_budget_ns(), 70 * MS);
    assert_eq!(p.parent_budget_ns(), 250 * MS);
    assert_eq!(p.pool_budget_ns(), p.parent_budget_ns());
    // 4 CPUs at a 90 ms per-CPU ceiling do not add up to the parent grant.
    assert_ne!(p.parent_budget_ns(), 4 * p.business_budget_ns());

    // The historical constructors still fill the aggregate from the 64-slot
    // CPU mask. That value is a legacy compatibility ceiling, not a grant
    // derived from actual CPUs.
    let derived = SchedulingProfile::new(WINDOW_NS, BudgetProfile::LEGACY).unwrap();
    assert_eq!(derived.pool_budget_ns(), 64 * 90 * MS);
    assert_ne!(derived.pool_budget_ns(), p.parent_budget_ns());
    assert_eq!(
        SchedulingProfile::from_window_ns(WINDOW_NS)
            .unwrap()
            .pool_budget_ns(),
        64 * 90 * MS
    );

    // The explicit entry validates its window/budget pair as before and
    // rejects a missing (zero) parent total.
    assert_eq!(
        SchedulingProfile::new_with_parent_budget(WINDOW_NS, BudgetProfile::LEGACY, 0),
        Err(Error::Range)
    );
    assert_eq!(
        SchedulingProfile::new_with_parent_budget(0, BudgetProfile::LEGACY, 1),
        Err(Error::Range)
    );
    assert_eq!(
        SchedulingProfile::new_with_parent_budget(
            WINDOW_NS,
            BudgetProfile::new(10 * MS, 91 * MS).unwrap(),
            1
        ),
        Err(Error::Range)
    );
}

#[test]
fn explicit_parent_entry_preserves_the_reference_candidate_profile() {
    let budget = BudgetProfile::new(10 * MS, 70 * MS).unwrap();
    let explicit = SchedulingProfile::new_with_parent_budget(WINDOW_NS, budget, 360 * MS).unwrap();
    assert_eq!(explicit, SchedulingProfile::REFERENCE);
    assert_eq!(explicit.window_ns(), 100 * MS);
    assert_eq!(explicit.irq_maintenance_reserve_ns(), 10 * MS);
    assert_eq!(explicit.business_budget_ns(), 90 * MS);
    assert_eq!(explicit.control_budget_ns(), 70 * MS);
    assert_eq!(explicit.parent_budget_ns(), 360 * MS);
}

#[test]
fn explicit_parent_bounds_four_cores_instead_of_summing_their_ceilings() {
    let mut scheduler = scheduler(300 * MS);
    for (id, slot, budget) in [
        (101, 0, 90 * MS),
        (102, 1, 90 * MS),
        (103, 2, 70 * MS),
        (104, 3, 50 * MS),
    ] {
        scheduler.admit(task(id, slot, budget), ALL, 0).unwrap();
    }
    assert_eq!(scheduler.pool_remaining_ns(0), Ok(300 * MS));

    let a = scheduler.dispatch(0, ALL, 0, 90 * MS).unwrap().unwrap();
    let b = scheduler.dispatch(1, ALL, 0, 90 * MS).unwrap().unwrap();
    let c = scheduler.dispatch(2, ALL, 0, 70 * MS).unwrap().unwrap();
    assert_eq!(
        (a.reserved_ns, b.reserved_ns, c.reserved_ns),
        (90 * MS, 90 * MS, 70 * MS)
    );
    assert_eq!(scheduler.pool_remaining_ns(0), Ok(50 * MS));
    assert_eq!(scheduler.stats().dispatches, 3);

    // CPU3 still has a full 90 ms local business ceiling and 70 ms control
    // ceiling. The parent's remaining 50 ms is already promised to the CPU3
    // thread, so neither a control turn nor a paired completion may borrow it.
    assert_eq!(scheduler.reserve_control(3, CONTROL, 0, 1), Ok(None));
    assert_eq!(
        scheduler.dispatch_with_completion_reserve(3, ALL, 0, 90 * MS, 0, 1),
        Ok(None)
    );
    assert_eq!(scheduler.stats().dispatches, 3);
    assert_eq!(scheduler.active(3), None);
    assert_eq!(scheduler.cpu_spent_ns(3), Ok(0));

    // The parent's remaining 50 ms, not CPU3's 90 ms local ceiling, is the
    // grant that can still be dispatched.
    let d = scheduler.dispatch(3, ALL, 0, 90 * MS).unwrap().unwrap();
    assert_eq!(d.reserved_ns, 50 * MS);
    assert_eq!(scheduler.pool_remaining_ns(0), Ok(0));
    assert_eq!(scheduler.stats().dispatches, 4);

    // Local headroom cannot admit more work once the parent is spent.
    assert_eq!(
        scheduler.admit(task(99, 0, 1), ALL, 0),
        Err(Error::Capacity)
    );
    assert_eq!(scheduler.thread_count(), 4);

    for (dispatch, actual) in [(a, 90 * MS), (b, 90 * MS), (c, 70 * MS), (d, 50 * MS)] {
        scheduler
            .complete(dispatch, actual, RunState::Runnable, actual)
            .unwrap();
    }
    assert_eq!(scheduler.pool_remaining_ns(90 * MS), Ok(0));
}

#[test]
fn exchanging_runnable_threads_keeps_the_parent_total_and_its_promises() {
    let mut scheduler = scheduler(250 * MS);
    scheduler.admit(task(101, 0, 90 * MS), ALL, 0).unwrap();
    scheduler.admit(task(102, 1, 90 * MS), ALL, 0).unwrap();
    assert_eq!(scheduler.pool_remaining_ns(0), Ok(250 * MS));
    assert_eq!(
        scheduler.admit(task(99, 2, 90 * MS), ALL, 0),
        Err(Error::Capacity)
    );

    scheduler
        .exchange_runnable(key(101), 0, key(102), 1, ALL, 0)
        .unwrap();

    assert_eq!(scheduler.pool_remaining_ns(0), Ok(250 * MS));
    assert_eq!(
        scheduler.admit(task(99, 2, 90 * MS), ALL, 0),
        Err(Error::Capacity)
    );
    let d = scheduler.dispatch(0, ALL, 0, 90 * MS).unwrap().unwrap();
    assert_eq!(d.thread, key(102));
    assert_eq!(d.reserved_ns, 90 * MS);
    assert_eq!(scheduler.pool_remaining_ns(0), Ok(160 * MS));
    scheduler
        .complete(d, 90 * MS, RunState::Runnable, 90 * MS)
        .unwrap();
    assert_eq!(scheduler.pool_remaining_ns(90 * MS), Ok(160 * MS));
    assert_eq!(
        scheduler.admit(task(99, 2, 90 * MS), ALL, 90 * MS),
        Err(Error::Capacity)
    );
}

#[test]
fn carried_parent_usage_survives_a_window_roll() {
    let mut scheduler = scheduler(250 * MS);
    scheduler.admit(task(101, 0, 90 * MS), ALL, 0).unwrap();
    let started = WINDOW_NS - 10 * MS;
    let d = scheduler
        .dispatch(0, ALL, started, 90 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(d.reserved_ns, 10 * MS);
    assert_eq!(scheduler.pool_remaining_ns(started), Ok(240 * MS));

    // The turn ends just after the boundary: its measured cost is carried
    // into the next window instead of releasing the parent usage.
    let finish = WINDOW_NS + 1;
    scheduler
        .complete(d, 10 * MS, RunState::Runnable, finish)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, finish), Ok((10 * MS, 0)));
    assert_eq!(scheduler.thread_cpu_ns(key(101)), Ok(10 * MS));
    assert_eq!(scheduler.pool_remaining_ns(finish), Ok(240 * MS));

    let next = scheduler
        .dispatch(0, ALL, finish, 90 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(next.window, finish / WINDOW_NS);
    assert_eq!(next.reserved_ns, 80 * MS);
    assert_eq!(scheduler.pool_remaining_ns(finish), Ok(160 * MS));
}
