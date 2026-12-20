//! Aggregate time is a parent limit on the physical ledger. Narrowing the
//! visible roster must never refund a neighbour's outstanding reservation.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, RunState, Scheduler, SchedulingProfile, ThreadSpec},
};

const ALL: CpuLayout = CpuLayout {
    business_mask: 15,
    healthy_mask: 15,
    generation: 7,
};
const CONTROL: CpuLayout = CpuLayout {
    business_mask: 0,
    ..ALL
};
const fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 3 }
}
fn task(slot: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(u64::from(slot) + 1),
        group: key(50),
        cpu: slot,
        allowed_mask: 15,
        minimum_ns: 0,
        budget_ns,
    }
}
fn pool(cap: u64) -> Scheduler {
    let p = SchedulingProfile::from_window_ns(1_000)
        .unwrap()
        .with_pool_budget_ns(cap)
        .unwrap();
    let mut s = Scheduler::new_with_profile(p);
    s.register_group(key(50)).unwrap();
    s
}

#[test]
fn checked_profile_is_a_ceiling_not_new_credit() {
    let p = SchedulingProfile::REFERENCE;
    assert_eq!(p.window_ns(), cyxia_prototype::domains::WINDOW_NS);
    assert_eq!(p.pool_budget_ns(), 360_000_000);
    assert_eq!(p.with_pool_budget_ns(0), Err(Error::Range));
    assert_eq!(
        p.with_pool_budget_ns(p.pool_budget_ns() + 1),
        Err(Error::Range)
    );
    let q = p.with_pool_budget_ns(9).unwrap();
    assert_eq!(q.with_pool_budget_ns(10), Err(Error::Range));
}

#[test]
fn outstanding_credit_and_actual_survive_partial_layout_and_removal() {
    let mut s = pool(700);
    let a = task(0, 500);
    s.admit(a, ALL, 0).unwrap();
    let single = CpuLayout {
        business_mask: 2,
        healthy_mask: 2,
        ..ALL
    };
    assert_eq!(s.admit(task(1, 201), single, 0), Err(Error::Capacity));
    let d = s.dispatch(0, ALL, 1, 300).unwrap().unwrap();
    assert_eq!(s.pool_remaining_ns(1), Ok(400));
    assert!(s.reserve_control(3, CONTROL, 1, 201).unwrap().is_none());
    s.complete(d, 100, RunState::Blocked, 2).unwrap();
    s.remove(a.key).unwrap();
    assert_eq!(s.pool_remaining_ns(2), Ok(600));
    assert_eq!(s.admit(task(1, 601), single, 2), Err(Error::Budget));
    s.admit(task(1, 600), single, 2).unwrap();
    let d = s.dispatch(1, single, 3, 700).unwrap().unwrap();
    assert_eq!(d.reserved_ns, 600);
    assert_eq!(s.pool_remaining_ns(3), Ok(0));
    assert_eq!(s.pool_remaining_ns(1_000), Ok(100));
    s.complete(d, 90, RunState::Runnable, 1_001).unwrap();
    assert_eq!(s.pool_remaining_ns(1_001), Ok(610));
    assert_eq!(s.pool_remaining_ns(2), Err(Error::Stale));
}

#[test]
fn broker_and_control_charge_one_pool_and_cancel_refunds_once() {
    let mut s = pool(500);
    let a = task(0, 300);
    s.admit(a, ALL, 0).unwrap();
    s.set_runnable(a.key, false, 1).unwrap();
    let grant = s.dispatch_service(a.key, 2, ALL, 2, 120).unwrap().unwrap();
    assert_eq!(s.pool_remaining_ns(2), Ok(380));
    let control = s.reserve_control(3, CONTROL, 2, 200).unwrap().unwrap();
    assert_eq!(s.pool_remaining_ns(2), Ok(180));
    let resized = s.resize_dispatch(grant, 300).unwrap();
    assert_eq!(s.pool_remaining_ns(2), Ok(0));
    s.cancel_unstarted(resized, 3).unwrap();
    assert!(s.cancel_unstarted(resized, 3).is_err());
    assert_eq!(s.pool_remaining_ns(3), Ok(300));
    s.complete_control(control, 70, 4).unwrap();
    assert_eq!(s.pool_remaining_ns(4), Ok(430));
    assert!(s.reserve_control(1, CONTROL, 5, 131).unwrap().is_none());
}

#[test]
fn completion_cannot_borrow_another_roots_promise() {
    let mut s = pool(500);
    s.admit(task(0, 200), ALL, 0).unwrap();
    s.admit(task(1, 200), ALL, 0).unwrap();
    assert!(
        s.dispatch_with_completion_reserve(0, ALL, 0, 150, 0, 101)
            .unwrap()
            .is_none()
    );
    assert_eq!(s.pool_remaining_ns(0), Ok(500));
    assert!(
        s.dispatch_with_completion_reserve(0, ALL, 0, 150, 0, 100)
            .unwrap()
            .is_some()
    );
    assert_eq!(s.pool_remaining_ns(0), Ok(250));
    assert!(s.reserve_control(2, CONTROL, 0, 1).unwrap().is_none());
}

#[test]
fn exchange_preserves_the_parent_limit_with_a_third_cpu_in_flight() {
    let mut s = pool(600);
    let a = task(0, 100);
    let b = task(3, 300);
    s.admit(a, ALL, 0).unwrap();
    s.admit(b, ALL, 0).unwrap();
    let other = s.reserve_control(2, CONTROL, 0, 200).unwrap().unwrap();
    let reduced = CpuLayout {
        business_mask: 9,
        healthy_mask: 9,
        ..ALL
    };
    s.exchange_runnable(a.key, 0, b.key, 3, reduced, 1).unwrap();
    assert_eq!(s.pool_remaining_ns(1), Ok(400));
    let first = s.dispatch(0, reduced, 1, 500).unwrap().unwrap();
    let second = s.dispatch(3, reduced, 1, 500).unwrap().unwrap();
    assert_eq!((first.thread, first.reserved_ns), (b.key, 300));
    assert_eq!((second.thread, second.reserved_ns), (a.key, 100));
    assert_eq!(s.pool_remaining_ns(1), Ok(0));
    assert!(s.reserve_control(1, CONTROL, 1, 1).unwrap().is_none());
    s.complete(second, 80, RunState::Runnable, 81).unwrap();
    s.complete_control(other, 150, 151).unwrap();
    s.complete(first, 210, RunState::Runnable, 211).unwrap();
    assert_eq!(s.pool_remaining_ns(211), Ok(600 - 80 - 150 - 210));
    assert_eq!(s.pool_remaining_ns(1_000), Ok(600));
}

#[test]
fn impossible_grants_fail_before_transient_pressure_can_hide_them() {
    let mut s = pool(300);
    s.admit(task(0, 200), ALL, 0).unwrap();
    // This request can fit once the other owner retires.
    assert!(s.prepare_admission(task(1, 101), ALL, 0).unwrap().is_none());
    // These cannot fit during this scheduler incarnation, even in an
    // otherwise empty window. Do not keep them on the retry queue.
    assert!(matches!(
        s.prepare_admission(task(1, 301), ALL, 0),
        Err(Error::Budget)
    ));
    assert!(matches!(
        s.reserve_control(2, CONTROL, 0, 301),
        Err(Error::Range)
    ));
    assert!(matches!(
        s.dispatch_with_completion_reserve(0, ALL, 0, 100, 0, 300),
        Err(Error::Range)
    ));
    assert_eq!(s.pool_remaining_ns(0), Ok(300));
    assert_eq!(s.thread_count(), 1);
}
