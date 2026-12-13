use cyxia_prototype::domains::tasks::{CpuLayout, RunState, Scheduler, ThreadSpec};
use cyxia_prototype::domains::{Error, ObjectKey, WINDOW_NS};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 1,
    }
}
fn spec(id: u64, group: u64, cpu: u16) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(group),
        cpu,
        allowed_mask: 1 << cpu,
        minimum_ns: 0,
        budget_ns: 20_000_000,
    }
}

#[test]
fn exact_membership_includes_blocked_and_draining_threads() {
    let mut s = Scheduler::new();
    s.register_group(key(1)).unwrap();
    s.register_group(key(2)).unwrap();
    for t in [
        spec(10, 1, 0),
        spec(11, 1, 1),
        spec(12, 1, 2),
        spec(20, 2, 3),
    ] {
        s.admit(t, layout(), 0).unwrap();
    }
    s.set_runnable(key(11), false, 0).unwrap();
    let d = s.dispatch(2, layout(), 0, 10).unwrap().unwrap();
    s.complete(d, 4, RunState::Exited, 4).unwrap();
    let v = s.group_resource_observation(key(1), 4).unwrap();
    assert_eq!(
        (
            v.group.threads,
            v.group.runnable,
            v.blocked,
            v.exited_retained
        ),
        (3, 1, 1, 1)
    );
    assert_eq!(v.retained_actual_ns, Some(4));
    assert_eq!(
        s.group_resource_observation(
            ObjectKey {
                id: 1,
                generation: 2
            },
            4
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        s.group_resource_observation(key(2), 4)
            .unwrap()
            .retained_actual_ns,
        Some(0)
    );
    s.remove(key(12)).unwrap();
    assert_eq!(
        s.group_resource_observation(key(1), 4)
            .unwrap()
            .retained_actual_ns,
        Some(0)
    );
    assert_eq!(s.cpu_spent_ns(2), Ok(4));
}

#[test]
fn active_grants_stay_separate_and_reading_does_not_settle_or_roll_time() {
    let mut s = Scheduler::new();
    s.register_group(key(1)).unwrap();
    s.admit(spec(10, 1, 0), layout(), 0).unwrap();
    s.admit(spec(11, 1, 1), layout(), 0).unwrap();
    let a = s.dispatch(0, layout(), 0, 20).unwrap().unwrap();
    let b = s.dispatch(1, layout(), 0, 30).unwrap().unwrap();
    let before = (
        s.stats(),
        s.last_now_ns(),
        s.cpu_spent_ns(0),
        s.admission_observation(0),
    );
    for now in [0, WINDOW_NS * 3, u64::MAX] {
        let v = s.group_resource_observation(key(1), now).unwrap();
        assert_eq!((v.active_reserved_ns, v.active_cpus), (50, 3));
        assert_eq!(v.retained_actual_ns, Some(0));
        assert_eq!((v.queued_runnable, v.queued_wait_union_ns), (0, Some(0)));
        assert_eq!(
            (
                s.stats(),
                s.last_now_ns(),
                s.cpu_spent_ns(0),
                s.admission_observation(0)
            ),
            before
        );
        assert_eq!(s.active(0), Some(a));
        assert_eq!(s.active(1), Some(b));
    }
    s.complete(a, 7, RunState::Runnable, 7).unwrap();
    s.complete(b, 9, RunState::Blocked, 9).unwrap();
    let v = s.group_resource_observation(key(1), 9).unwrap();
    assert_eq!((v.active_reserved_ns, v.active_cpus), (0, 0));
    assert_eq!(v.retained_actual_ns, Some(16));
}

#[test]
fn overlapping_ready_episodes_have_union_and_task_time_not_cpu_usage() {
    let mut s = Scheduler::new();
    s.register_group(key(1)).unwrap();
    s.admit(spec(10, 1, 0), layout(), 10).unwrap();
    s.admit(spec(11, 1, 1), layout(), 20).unwrap();
    let v = s.group_resource_observation(key(1), 30).unwrap();
    assert_eq!(v.queued_runnable, 2);
    assert_eq!(v.queued_wait_union_ns, Some(20));
    assert_eq!(v.queued_wait_task_ns, Some(30));
    assert_eq!(v.retained_actual_ns, Some(0));
    let old = s.group_resource_observation(key(1), 19).unwrap();
    assert_eq!(old.queued_wait_union_ns, None);
    assert_eq!(old.queued_wait_task_ns, None);
    assert_eq!(s.last_now_ns(), 20);
    let a = s.dispatch(0, layout(), 30, 1).unwrap().unwrap();
    let active = s.group_resource_observation(key(1), 30).unwrap();
    assert_eq!(
        (active.queued_runnable, active.queued_wait_union_ns),
        (1, Some(10))
    );
    s.cancel_unstarted(a, 30).unwrap();
    assert_eq!(
        s.group_resource_observation(key(1), 30)
            .unwrap()
            .queued_wait_union_ns,
        Some(20)
    );
}

#[test]
fn observation_cannot_activate_refresh_or_refund_realtime_contracts() {
    use cyxia_contracts::realtime::PeriodicContract;
    let mut s = Scheduler::new();
    s.register_group(key(1)).unwrap();
    let contract = PeriodicContract {
        anchor_ns: 10_000_000,
        period_ns: 50_000_000,
        deadline_ns: 20_000_000,
        budget_ns: 5_000_000,
        priority: 3,
    };
    s.admit_realtime(spec(10, 1, 0), contract, layout(), 0)
        .unwrap();
    let before = s.realtime_status(key(10)).unwrap();
    let v = s.group_resource_observation(key(1), 0).unwrap();
    assert_eq!(v.realtime_members, 1);
    assert_eq!(v.queued_wait_union_ns, None);
    s.group_resource_observation(key(1), u64::MAX).unwrap();
    assert_eq!(s.realtime_status(key(10)).unwrap(), before);
    assert_eq!(s.last_now_ns(), 0);
    let d = s
        .dispatch(0, layout(), 10_000_000, 1_000_000)
        .unwrap()
        .unwrap();
    let active = s.realtime_status(key(10)).unwrap();
    let promises = s.admission_observation(0);
    let v = s.group_resource_observation(key(1), u64::MAX).unwrap();
    assert_eq!(v.active_reserved_ns, 1_000_000);
    assert_eq!(s.realtime_status(key(10)).unwrap(), active);
    assert_eq!(s.admission_observation(0), promises);
    assert_eq!(s.active(0), Some(d));
    s.complete(d, 500_000, RunState::Blocked, 11_000_000)
        .unwrap();
    assert_eq!(
        s.realtime_status(key(10)).unwrap().unwrap().consumed_ns,
        500_000
    );
}
