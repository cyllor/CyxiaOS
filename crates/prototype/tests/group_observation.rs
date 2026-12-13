//! The application projection reads the scheduler owner without acquiring any
//! scheduling or accounting authority, including across policy/window expiry.
use cyxia_prototype::domains::tasks::{
    CpuLayout, Dispatch, GroupObservation, RunState, Scheduler, SchedulerStats, ThreadSpec,
};
use cyxia_prototype::domains::{Error, ObjectKey, POLICY_NS, PolicyStamp, WINDOW_NS};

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
fn group_observation_requires_the_exact_registered_incarnation() {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(1)).unwrap();
    scheduler.register_group(key(2)).unwrap();
    scheduler.admit(spec(10, 2, 0), layout(), 0).unwrap();
    assert_eq!(
        scheduler.group_observation(key(1), 7),
        Ok(GroupObservation {
            group: key(1),
            sampled_ns: 7,
            threads: 0,
            runnable: 0,
            current_weight: 1,
            weight_version: 0,
        })
    );
    let populated = scheduler.group_observation(key(2), 7).unwrap();
    assert_eq!(populated.group, key(2));
    assert_eq!((populated.threads, populated.runnable), (1, 1));
    for stale in [
        ObjectKey {
            id: 1,
            generation: 2,
        },
        ObjectKey {
            id: 1,
            generation: 0,
        },
        key(3),
        ObjectKey::default(),
    ] {
        assert_eq!(scheduler.group_observation(stale, 7), Err(Error::Stale));
        assert_eq!(scheduler.group_threads(stale), Err(Error::Stale));
        assert_eq!(scheduler.weight(stale, 7), Err(Error::Stale));
    }
}

#[test]
fn group_observation_distinguishes_runnable_from_retained_members() {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(1)).unwrap();
    scheduler.register_group(key(2)).unwrap();
    for thread in [
        spec(10, 1, 0),
        spec(11, 1, 1),
        spec(12, 1, 2),
        spec(20, 2, 3),
    ] {
        scheduler.admit(thread, layout(), 0).unwrap();
    }
    scheduler.set_runnable(key(11), false, 0).unwrap();
    let exit = scheduler.dispatch(2, layout(), 0, 1).unwrap().unwrap();
    scheduler.complete(exit, 1, RunState::Exited, 1).unwrap();
    let group = scheduler.group_observation(key(1), 1).unwrap();
    assert_eq!((group.threads, group.runnable), (3, 1));
    assert_eq!(scheduler.group_threads(key(1)), Ok((3, 1)));
    let peer = scheduler.group_observation(key(2), 1).unwrap();
    assert_eq!((peer.threads, peer.runnable), (1, 1));

    scheduler.remove(key(12)).unwrap();
    scheduler.set_runnable(key(11), true, 1).unwrap();
    let group = scheduler.group_observation(key(1), 1).unwrap();
    assert_eq!((group.threads, group.runnable), (2, 2));
    assert_eq!(scheduler.group_threads(key(1)), Ok((2, 2)));
    assert_eq!(scheduler.group_observation(key(2), 1), Ok(peer));
}

#[test]
fn group_observation_expiry_changes_only_the_effective_weight() {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(1)).unwrap();
    let stamp = PolicyStamp::new(7, 10, 10).unwrap();
    scheduler.install_weight(key(1), 4, stamp, 10).unwrap();
    for (sampled_ns, expected) in [
        (9, 1),
        (10, 4),
        (10 + POLICY_NS - 1, 4),
        (10 + POLICY_NS, 1),
    ] {
        let group = scheduler.group_observation(key(1), sampled_ns).unwrap();
        assert_eq!(group.sampled_ns, sampled_ns);
        assert_eq!(group.current_weight, expected);
        assert_eq!(group.weight_version, 7);
        assert_eq!(scheduler.weight(key(1), sampled_ns), Ok(expected));
        assert_eq!(scheduler.weight_version(key(1)), Ok(7));
    }
    assert_eq!(scheduler.last_now_ns(), 10);
    // Looking beyond expiry neither erases the installed policy nor renews it.
    assert_eq!(
        scheduler
            .group_observation(key(1), 10)
            .unwrap()
            .current_weight,
        4
    );
    assert_eq!(scheduler.policy_receipt(key(1)), Ok(0));
}

#[derive(Debug, PartialEq, Eq)]
struct Accounting {
    stats: SchedulerStats,
    last_now: u64,
    active: Option<Dispatch>,
    cpu_spent: u64,
    window_usage: (u64, u64),
    thread_actual: u64,
    promises: (u64, u64),
    committed: u64,
    minimum: u64,
    policy_receipt: u64,
}

fn accounting(scheduler: &Scheduler, now: u64) -> Accounting {
    Accounting {
        stats: scheduler.stats(),
        last_now: scheduler.last_now_ns(),
        active: scheduler.active(0),
        cpu_spent: scheduler.cpu_spent_ns(0).unwrap(),
        window_usage: scheduler.cpu_window_usage(0, now).unwrap(),
        thread_actual: scheduler.thread_cpu_ns(key(10)).unwrap(),
        promises: scheduler.admission_observation(0),
        committed: scheduler.committed_ns(0),
        minimum: scheduler.minimum_ns(0),
        policy_receipt: scheduler.policy_receipt(key(1)).unwrap(),
    }
}

#[test]
fn group_observation_does_not_retire_active_credit_or_advance_time() {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(1)).unwrap();
    scheduler.admit(spec(10, 1, 0), layout(), 0).unwrap();
    let dispatch = scheduler.dispatch(0, layout(), 0, 10).unwrap().unwrap();
    let before = accounting(&scheduler, 0);
    assert_eq!(before.window_usage, (0, 10));
    for sampled_ns in [0, 2 * WINDOW_NS, u64::MAX] {
        let view = scheduler.group_observation(key(1), sampled_ns).unwrap();
        assert_eq!((view.threads, view.runnable), (1, 1));
        assert_eq!(accounting(&scheduler, 0), before);
    }
    scheduler
        .complete(dispatch, 4, RunState::Runnable, 4)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, 4), Ok((4, 0)));
    assert_eq!(scheduler.thread_cpu_ns(key(10)), Ok(4));
    assert_eq!(
        scheduler.complete(dispatch, 4, RunState::Runnable, 4),
        Err(Error::Stale)
    );
}

#[test]
fn group_observation_preserves_carried_cost_and_overrun_quarantine() {
    for actual in [1_000_000, 2_000_000] {
        let mut scheduler = Scheduler::new();
        scheduler.register_group(key(1)).unwrap();
        scheduler.admit(spec(10, 1, 0), layout(), 0).unwrap();
        let dispatch = scheduler
            .dispatch(0, layout(), WINDOW_NS - 1_000_000, 1_000_000)
            .unwrap()
            .unwrap();
        let finished = WINDOW_NS + 1;
        assert_eq!(
            scheduler.complete(dispatch, actual, RunState::Runnable, finished),
            if actual > 1_000_000 {
                Err(Error::Budget)
            } else {
                Ok(())
            }
        );
        let before = accounting(&scheduler, finished);
        assert_eq!(before.window_usage, (actual, 0));
        assert_eq!(before.thread_actual, actual);
        assert_eq!(before.stats.quarantine_mask, u64::from(actual > 1_000_000));
        for sampled_ns in [finished, 3 * WINDOW_NS, u64::MAX] {
            scheduler.group_observation(key(1), sampled_ns).unwrap();
            assert_eq!(accounting(&scheduler, finished), before);
        }
        if actual == 1_000_000 {
            let next = scheduler
                .dispatch(0, layout(), finished, 20_000_000)
                .unwrap()
                .unwrap();
            assert_eq!(next.reserved_ns, 19_000_000);
        } else {
            assert_eq!(
                scheduler.dispatch(0, layout(), finished, 1),
                Err(Error::NotReady)
            );
        }
    }
}
