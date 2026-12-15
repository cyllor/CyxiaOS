//! The actual D01 scheduler owns these facts; snapshots cannot change debt.
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{
        CpuLayout, D01_OBSERVATION_PROFILE, D01_WAIT_SAMPLE_CAPACITY, GroupSchedulingObservation,
        RunState, SCHEDULER_METADATA_LIMIT_BYTES, Scheduler, ThreadSpec,
    },
};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b1001,
        healthy_mask: 0b1001,
        generation: 7,
    }
}
fn spec(id: u64, group: u64, cpu: u16) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(group),
        cpu,
        allowed_mask: 0b1001,
        minimum_ns: 0,
        budget_ns: 20_000_000,
    }
}
fn scheduler() -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(100)).unwrap();
    scheduler.register_group(key(200)).unwrap();
    scheduler
}
fn observe(s: &Scheduler, now: u64) -> GroupSchedulingObservation {
    s.group_scheduling_snapshot(key(100), now)
        .unwrap()
        .summarize()
}

#[test]
fn empty_samples_and_missing_group_are_never_fabricated_metrics() {
    let s = scheduler();
    let o = observe(&s, 0);
    assert_eq!(o.profile, D01_OBSERVATION_PROFILE);
    assert_eq!(o.wait_p99_ns, None);
    assert_eq!(o.cumulative_actual_ns, Some(0));
    assert_eq!(o.cumulative_wakeups, Some(0));
    assert_eq!(o.legacy_d01_fields(None, 2), [Some(0), None, None, None]);
    assert!(matches!(
        s.group_scheduling_snapshot(key(300), 0),
        Err(Error::Stale)
    ));
    assert!(matches!(
        s.group_scheduling_snapshot(
            ObjectKey {
                id: 100,
                generation: 8
            },
            0
        ),
        Err(Error::Stale)
    ));
}

#[test]
fn capture_is_pure_and_never_counts_reserved_or_cancelled_time() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    s.admit(spec(2, 100, 3), layout(), 0).unwrap();
    let d = s.dispatch(0, layout(), 100, 1_000).unwrap().unwrap();
    let stats = s.stats();
    let outstanding = s.cpu_window_usage(0, 100).unwrap();
    let o = observe(&s, 100);
    assert_eq!(o.queued_runnable, 1);
    assert_eq!(o.active_cpus, 1);
    assert_eq!(o.cumulative_actual_ns, Some(0));
    assert_eq!(o.wait_samples_recorded, Some(0));
    for now in [100, WINDOW_NS, u64::MAX] {
        let _ = observe(&s, now);
        assert_eq!(s.active(0), Some(d));
        assert_eq!(s.stats(), stats);
        assert_eq!(s.last_now_ns(), 100);
        assert_eq!(s.cpu_window_usage(0, 100).unwrap(), outstanding);
    }
    assert!(matches!(
        s.group_scheduling_snapshot(key(100), 99),
        Err(Error::Stale)
    ));
    s.cancel_unstarted(d, 200).unwrap();
    let after = observe(&s, 200);
    assert_eq!(after.cumulative_actual_ns, Some(0));
    assert_eq!(after.wait_samples_recorded, Some(0));
    assert_eq!(after.queued_runnable, 2);
}

#[test]
fn real_cpu_aggregates_across_sparse_cpus_and_survives_exit_slot_reuse() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    s.admit(spec(2, 100, 3), layout(), 0).unwrap();
    let a = s.dispatch(0, layout(), 100, 1_000).unwrap().unwrap();
    let b = s.dispatch(3, layout(), 200, 1_000).unwrap().unwrap();
    s.complete(b, 300, RunState::Exited, 500).unwrap();
    // Receipts may arrive in another order than their actual end timestamps.
    s.complete(a, 200, RunState::Exited, 300).unwrap();
    assert_eq!(observe(&s, 500).cumulative_actual_ns, Some(500));
    assert_eq!(s.complete(a, 200, RunState::Exited, 300), Err(Error::Stale));
    s.remove(key(1)).unwrap();
    s.remove(key(2)).unwrap();
    assert_eq!(observe(&s, 500).cumulative_actual_ns, Some(500));
    assert_eq!(
        s.group_resource_observation(key(100), 500)
            .unwrap()
            .retained_actual_ns,
        Some(0)
    );
    assert_eq!(
        s.group_scheduling_snapshot(key(200), 500)
            .unwrap()
            .summarize()
            .cumulative_actual_ns,
        Some(0)
    );
    s.admit(spec(3, 100, 3), layout(), WINDOW_NS).unwrap();
    let c = s.dispatch(3, layout(), WINDOW_NS, 100).unwrap().unwrap();
    s.complete(c, 50, RunState::Exited, WINDOW_NS + 50).unwrap();
    assert_eq!(observe(&s, WINDOW_NS + 50).cumulative_actual_ns, Some(550));
}

#[test]
fn wakeups_are_real_state_changes_and_include_completed_broker_wakes() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    s.set_runnable(key(1), true, 0).unwrap();
    s.set_runnable(key(1), false, 1).unwrap();
    s.set_runnable(key(1), false, 2).unwrap();
    s.set_runnable(key(1), true, 3).unwrap();
    s.set_runnable(key(1), true, 4).unwrap();
    assert_eq!(observe(&s, 4).cumulative_wakeups, Some(1));
    s.set_runnable(key(1), false, 5).unwrap();
    let d = s
        .dispatch_service(key(1), 3, layout(), 6, 1_000)
        .unwrap()
        .unwrap();
    assert_eq!(s.set_runnable(key(1), true, 7), Err(Error::Busy));
    s.complete(d, 30, RunState::Runnable, 40).unwrap();
    let o = observe(&s, 40);
    assert_eq!(o.cumulative_wakeups, Some(2));
    assert_eq!(o.cumulative_actual_ns, Some(30));
    assert_eq!(
        o.wait_samples_recorded,
        Some(0),
        "service was not a runnable queue sample"
    );
}

#[test]
fn p99_uses_exact_nearest_rank_over_only_the_latest_bounded_samples() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    let mut now = 0;
    for wait in 1..=130 {
        now += wait;
        let d = s.dispatch(0, layout(), now, 10).unwrap().unwrap();
        now += 1;
        s.complete(d, 1, RunState::Runnable, now).unwrap();
    }
    let o = observe(&s, now);
    assert_eq!(o.wait_samples_retained, D01_WAIT_SAMPLE_CAPACITY as u16);
    assert_eq!(o.wait_samples_recorded, Some(130));
    assert_eq!(o.wait_samples_unavailable, Some(0));
    assert_eq!(o.wait_p99_ns, Some(129)); // newest 128 = 3..130, rank 127
    assert_eq!(o.legacy_d01_fields(None, 2)[1], Some(1)); // round up, never lose sub-us waits
}

#[test]
fn failed_turn_overhead_is_actual_cpu_but_does_not_finish_a_wait_episode() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    let d = s.dispatch(0, layout(), 100, 10).unwrap().unwrap();
    s.settle_dispatch(d, 5, RunState::Runnable, 105, false)
        .unwrap();
    let o = observe(&s, 105);
    assert_eq!(o.cumulative_actual_ns, Some(5));
    assert_eq!(o.wait_p99_ns, None);
    let next = s.dispatch(0, layout(), 110, 10).unwrap().unwrap();
    s.complete(next, 5, RunState::Blocked, 115).unwrap();
    let o = observe(&s, 115);
    assert_eq!(o.wait_p99_ns, Some(110));
    assert_eq!(o.cumulative_actual_ns, Some(10));
}

#[test]
fn periodic_phase_delay_is_not_counted_as_runnable_wait() {
    let mut s = scheduler();
    s.admit_realtime(
        spec(1, 100, 0),
        PeriodicContract {
            anchor_ns: 10_000_000,
            period_ns: 50_000_000,
            deadline_ns: 20_000_000,
            budget_ns: 5_000_000,
            priority: 3,
        },
        layout(),
        0,
    )
    .unwrap();
    assert_eq!(observe(&s, 0).queued_runnable, 0);
    let d = s.dispatch(0, layout(), 10_010_000, 1_000).unwrap().unwrap();
    s.complete(d, 500, RunState::Blocked, 10_010_500).unwrap();
    let o = observe(&s, 10_010_500);
    assert_eq!(o.wait_p99_ns, Some(10_000));
    assert_eq!(o.cumulative_actual_ns, Some(500));
}

#[test]
fn relocation_keeps_the_same_cumulative_owner_and_fairness_episode() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    let a = s.dispatch(0, layout(), 100, 1_000).unwrap().unwrap();
    s.complete(a, 200, RunState::Blocked, 300).unwrap();
    s.relocate(key(1), 3, layout(), 300).unwrap();
    assert_eq!(observe(&s, 300).cumulative_actual_ns, Some(200));
    s.set_runnable(key(1), true, 400).unwrap();
    let b = s.dispatch(3, layout(), 1_400, 1_000).unwrap().unwrap();
    s.complete(b, 400, RunState::Exited, 1_800).unwrap();
    let o = observe(&s, 1_800);
    assert_eq!(o.cumulative_actual_ns, Some(600));
    assert_eq!(o.cumulative_wakeups, Some(1));
    assert_eq!(o.wait_p99_ns, Some(1_000));
}

#[test]
fn overrun_receipts_count_once_and_counter_overflow_is_sticky_missing() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    s.admit(spec(2, 100, 3), layout(), 0).unwrap();
    let a = s.dispatch(0, layout(), 0, 1).unwrap().unwrap();
    let b = s.dispatch(3, layout(), 0, 1).unwrap().unwrap();
    assert_eq!(
        s.complete(a, u64::MAX, RunState::Exited, 1),
        Err(Error::Budget)
    );
    assert_eq!(observe(&s, 1).cumulative_actual_ns, Some(u64::MAX));
    s.complete(b, 1, RunState::Exited, 1).unwrap();
    let o = observe(&s, 1);
    assert_eq!(o.cumulative_actual_ns, None);
    assert_eq!(
        s.complete(a, u64::MAX, RunState::Exited, 1),
        Err(Error::Stale)
    );
    s.remove(key(1)).unwrap();
    s.remove(key(2)).unwrap();
    assert_eq!(observe(&s, WINDOW_NS).cumulative_actual_ns, None);
}

#[test]
fn missing_wait_sample_stays_partial_until_it_leaves_the_declared_window() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    let d = s.dispatch(0, layout(), 1, 1).unwrap().unwrap();
    s.complete(d, 0, RunState::Runnable, 1).unwrap();
    let partial = observe(&s, 1);
    assert_eq!(partial.wait_samples_missing, 1);
    assert_eq!(partial.wait_samples_unavailable, Some(1));
    assert_eq!(partial.wait_p99_ns, None);
    assert_eq!(partial.cumulative_actual_ns, None);
    for i in 0..D01_WAIT_SAMPLE_CAPACITY {
        let now = 2 + i as u64 * 2;
        let d = s.dispatch(0, layout(), now, 1).unwrap().unwrap();
        s.complete(d, 1, RunState::Runnable, now + 1).unwrap();
        let o = observe(&s, now + 1);
        if i + 1 < D01_WAIT_SAMPLE_CAPACITY {
            assert_eq!(o.wait_p99_ns, None);
        }
    }
    let repaired = observe(&s, s.last_now_ns());
    assert_eq!(repaired.wait_samples_missing, 0);
    assert_eq!(repaired.wait_samples_unavailable, Some(1));
    assert_eq!(repaired.wait_p99_ns, Some(1));
    // Wait samples age out; a missing lifetime CPU interval cannot be recovered.
    assert_eq!(repaired.cumulative_actual_ns, None);
}

#[test]
fn legacy_units_use_protected_deltas_and_keep_invalid_intervals_missing() {
    let mut s = scheduler();
    s.admit(spec(1, 100, 0), layout(), 0).unwrap();
    let before = observe(&s, 0);
    let d = s.dispatch(0, layout(), 10_000, 100_000).unwrap().unwrap();
    s.complete(d, 50_000, RunState::Blocked, 60_000).unwrap();
    s.set_runnable(key(1), true, 100_000).unwrap();
    let after = observe(&s, 1_000_000);
    assert_eq!(
        after.legacy_d01_fields(Some(&before), 2),
        [Some(1), Some(10), Some(25), Some(1_000)]
    );
    assert_eq!(after.legacy_d01_fields(Some(&after), 2)[2..], [None, None]);
    assert_eq!(before.legacy_d01_fields(Some(&after), 2)[2..], [None, None]);
    assert_eq!(after.legacy_d01_fields(Some(&before), 0)[2], None);
    let mut wrong = before;
    wrong.group.group.generation += 1;
    assert_eq!(after.legacy_d01_fields(Some(&wrong), 2)[2..], [None, None]);
    let mut overflow = after;
    overflow.cumulative_actual_ns = None;
    overflow.cumulative_wakeups = Some(u64::MAX);
    overflow.wait_p99_ns = Some(u64::MAX);
    assert_eq!(
        overflow.legacy_d01_fields(Some(&before), 2)[1..],
        [None, None, None]
    );
    let mut pending = before;
    pending.active_cpus = 1;
    assert_eq!(after.legacy_d01_fields(Some(&pending), 2)[2], None);
    assert_eq!(after.legacy_d01_fields(Some(&pending), 2)[3], Some(1_000));
}

#[test]
fn observation_storage_is_in_the_admitted_scheduler_metadata_bound() {
    assert!(core::mem::size_of::<Scheduler>() <= SCHEDULER_METADATA_LIMIT_BYTES);
    println!(
        "scheduler_metadata_bytes={}",
        core::mem::size_of::<Scheduler>()
    );
    println!("scheduler_metadata_limit_bytes={SCHEDULER_METADATA_LIMIT_BYTES}");
}
