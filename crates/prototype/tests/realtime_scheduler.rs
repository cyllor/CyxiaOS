//! Exercise the production Scheduler: RT constraints share its exact dispatch
//! and CPU ledger with ordinary threads. These are host behavioral tests.
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{CpuLayout, DispatchReason, RealtimeFailure, RunState, Scheduler, ThreadSpec},
};

const MS: u64 = 1_000_000;

#[test]
fn realtime_extension_preserves_existing_diagnostic_reason_values() {
    assert_eq!(DispatchReason::Minimum as u64, 0);
    assert_eq!(DispatchReason::Weighted as u64, 1);
    assert_eq!(DispatchReason::FairRecovery as u64, 2);
    assert_eq!(DispatchReason::Service as u64, 3);
}

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b101,
        healthy_mask: 0b101,
        generation: 1,
    }
}
fn spec(id: u64, budget: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(100),
        cpu: 0,
        allowed_mask: 0b101,
        minimum_ns: 0,
        budget_ns: budget,
    }
}
fn rt(anchor: u64, priority: u8) -> PeriodicContract {
    PeriodicContract {
        anchor_ns: anchor,
        period_ns: 50 * MS,
        deadline_ns: 20 * MS,
        budget_ns: 10 * MS,
        priority,
    }
}
fn scheduler() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(100)).unwrap();
    s
}

#[test]
fn default_scheduler_admits_rt_atomically_and_keeps_one_cpu_budget() {
    let mut s = scheduler();
    s.admit(spec(1, 60 * MS), layout(), 0).unwrap();
    assert_eq!(
        s.admit_realtime(spec(2, 40 * MS), rt(0, 8), layout(), 0),
        Err(Error::Capacity)
    );
    assert_eq!(s.thread_count(), 1);
    assert_eq!(s.realtime_status(key(2)), Err(Error::Stale));
    s.admit_realtime(spec(2, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!((d.thread, d.reason), (key(2), DispatchReason::Realtime));
    assert_eq!(s.cpu_spent_ns(0), Ok(MS));
    s.complete(d, MS / 2, RunState::Runnable, MS).unwrap();
    assert_eq!(s.cpu_spent_ns(0), Ok(MS / 2));
    assert_eq!(
        s.realtime_status(key(2)).unwrap().unwrap().consumed_ns,
        MS / 2
    );
}

#[test]
fn ordinary_dispatch_stops_for_future_release_and_rt_priority_wins() {
    let mut s = scheduler();
    s.admit(spec(1, 30 * MS), layout(), 0).unwrap();
    s.admit_realtime(spec(2, 30 * MS), rt(5 * MS, 2), layout(), 0)
        .unwrap();
    s.admit_realtime(spec(3, 30 * MS), rt(5 * MS, 9), layout(), 0)
        .unwrap();
    let general = s.dispatch(0, layout(), 0, 10 * MS).unwrap().unwrap();
    assert_eq!(general.thread, key(1));
    assert_eq!(general.stop_at_ns, 5 * MS);
    assert!(general.reserved_ns <= 5 * MS);
    s.complete(general, MS, RunState::Runnable, 5 * MS).unwrap();
    let urgent = s.dispatch(0, layout(), 5 * MS, MS).unwrap().unwrap();
    assert_eq!(urgent.thread, key(3));
    assert_eq!(urgent.stop_at_ns, 25 * MS);
}

#[test]
fn blocking_is_not_completion_and_wakeup_keeps_job_debt() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 40 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, 6 * MS).unwrap().unwrap();
    s.complete(d, 6 * MS, RunState::Blocked, 6 * MS).unwrap();
    s.set_runnable(key(1), true, 7 * MS).unwrap();
    let resumed = s.dispatch(0, layout(), 7 * MS, 8 * MS).unwrap().unwrap();
    assert_eq!(resumed.reserved_ns, 4 * MS);
    s.complete(resumed, MS, RunState::Blocked, 8 * MS).unwrap();
    let status = s.realtime_status(key(1)).unwrap().unwrap();
    assert_eq!(status.consumed_ns, 7 * MS);
    assert!(!status.completed);
}

#[test]
fn exact_sleep_completes_job_and_next_period_does_not_refund_window() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 20 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!(s.finish_realtime_job(key(1), 50 * MS, 0), Err(Error::Busy));
    s.complete(d, MS, RunState::Blocked, MS).unwrap();
    assert_eq!(
        s.finish_realtime_job(key(1), 51 * MS, MS),
        Err(Error::Range)
    );
    s.finish_realtime_job(key(1), 50 * MS, MS).unwrap();
    s.set_runnable(key(1), true, 2 * MS).unwrap();
    assert_eq!(s.dispatch(0, layout(), 2 * MS, MS).unwrap(), None);
    let next = s.dispatch(0, layout(), 50 * MS, MS).unwrap().unwrap();
    assert_eq!(s.cpu_spent_ns(0), Ok(2 * MS));
    assert_eq!(s.realtime_status(key(1)).unwrap().unwrap().consumed_ns, 0);
    s.complete(next, MS, RunState::Runnable, 51 * MS).unwrap();
}

#[test]
fn revoke_retains_exact_active_receipt_and_cannot_regrant_same_identity() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 2), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    s.revoke_realtime(key(1)).unwrap();
    assert_eq!(s.active(0), Some(d));
    assert_eq!(s.remove(key(1)), Err(Error::Busy));
    s.complete(d, MS, RunState::Runnable, MS).unwrap();
    assert_eq!(s.dispatch(0, layout(), MS, MS).unwrap(), None);
    s.remove(key(1)).unwrap();
    assert_eq!(
        s.admit_realtime(spec(1, 30 * MS), rt(MS, 2), layout(), MS),
        Err(Error::Stale)
    );
    assert_eq!(s.admit(spec(1, 30 * MS), layout(), MS), Err(Error::Stale));
    assert_eq!(s.cpu_spent_ns(0), Ok(MS));
}

#[test]
fn deadline_failure_closes_without_periodic_debt_reset() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    s.complete(d, MS, RunState::Blocked, MS).unwrap();
    s.set_runnable(key(1), true, 20 * MS).unwrap();
    assert_eq!(s.dispatch(0, layout(), 20 * MS, MS).unwrap(), None);
    assert!(s.realtime_status(key(1)).unwrap().unwrap().revoked);
    assert_eq!(s.dispatch(0, layout(), 50 * MS, MS).unwrap(), None);
    assert_eq!(s.realtime_status(key(1)).unwrap().unwrap().consumed_ns, MS);
}

#[test]
fn changed_generation_and_migration_do_not_refresh_rt_authority() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    assert_eq!(s.relocate(key(1), 2, layout(), 0), Err(Error::Unsupported));
    let changed = CpuLayout {
        generation: 2,
        ..layout()
    };
    assert_eq!(s.dispatch(0, changed, 0, MS).unwrap(), None);
    assert!(s.realtime_status(key(1)).unwrap().unwrap().revoked);
    assert_eq!(s.dispatch(0, layout(), MS, MS).unwrap(), None);
}

#[test]
fn service_execution_is_charged_to_same_rt_job() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, 6 * MS).unwrap().unwrap();
    s.complete(d, 6 * MS, RunState::Blocked, 6 * MS).unwrap();
    let service = s
        .dispatch_service(key(1), 2, layout(), 7 * MS, 8 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(service.reserved_ns, 4 * MS);
    assert_eq!(service.stop_at_ns, 20 * MS);
    s.complete(service, MS, RunState::Blocked, 8 * MS).unwrap();
    assert_eq!(
        s.realtime_status(key(1)).unwrap().unwrap().consumed_ns,
        7 * MS
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(6 * MS));
    assert_eq!(s.cpu_spent_ns(2), Ok(MS));
}

#[test]
fn partial_exact_service_is_cancelled_without_claiming_rt_execution() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, 6 * MS).unwrap().unwrap();
    s.complete(d, 6 * MS, RunState::Blocked, 6 * MS).unwrap();
    assert_eq!(
        s.dispatch_service_exact(key(1), 2, layout(), 7 * MS, 5 * MS),
        Ok(None)
    );
    assert_eq!(s.active(2), None);
    assert_eq!(s.cpu_spent_ns(2), Ok(0));
    assert_eq!(s.cpu_spent_ns(0), Ok(6 * MS));
    let st = s.realtime_status(key(1)).unwrap().unwrap();
    assert_eq!(st.consumed_ns, 6 * MS);
    assert_eq!(st.failure, None);
    let exact = s
        .dispatch_service_exact(key(1), 2, layout(), 7 * MS, 3 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(exact.reserved_ns, 3 * MS);
}

#[test]
fn resize_and_cancellation_cannot_bypass_rt_bound() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, 2 * MS).unwrap().unwrap();
    assert_eq!(s.resize_dispatch(d, 11 * MS), Err(Error::Budget));
    let smaller = s.resize_dispatch(d, MS).unwrap();
    s.cancel_unstarted(smaller, MS).unwrap();
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(s.realtime_status(key(1)).unwrap().unwrap().consumed_ns, 0);
}

#[test]
fn rt_overrun_still_records_all_cpu_and_quarantines() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!(
        s.complete(d, 2 * MS, RunState::Runnable, 2 * MS),
        Err(Error::Budget)
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(2 * MS));
    assert_eq!(
        s.realtime_status(key(1)).unwrap().unwrap().consumed_ns,
        2 * MS
    );
    assert_eq!(s.active(0), None);
    assert_eq!(s.quarantine_mask(), 1);
    assert_eq!(
        s.realtime_status(key(1)).unwrap().unwrap().failure,
        Some(RealtimeFailure::Budget)
    );
}

#[test]
fn an_overdrawn_dispatch_cannot_publish_a_successful_exit() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!(
        s.complete(d, MS + 1, RunState::Exited, 2 * MS),
        Err(Error::Budget)
    );
    let status = s.realtime_status(key(1)).unwrap().unwrap();
    assert!(!status.completed);
    assert_eq!(status.failure, Some(RealtimeFailure::Budget));
    assert_eq!(status.consumed_ns, MS + 1);
}

#[test]
fn only_one_entered_blocked_receipt_can_finish_the_job() {
    for (ran, state) in [
        (true, RunState::Runnable),
        (false, RunState::Blocked),
        (true, RunState::Blocked),
    ] {
        let mut s = scheduler();
        s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
            .unwrap();
        let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
        s.settle_dispatch(d, MS, state, MS, ran).unwrap();
        let can_finish = ran && state == RunState::Blocked;
        assert_eq!(
            s.finish_realtime_job(key(1), 50 * MS, MS).is_ok(),
            can_finish
        );
        assert!(s.finish_realtime_job(key(1), 50 * MS, MS).is_err());
        assert_eq!(s.cpu_spent_ns(0), Ok(MS));
        assert_eq!(
            s.realtime_status(key(1)).unwrap().unwrap().completed,
            can_finish
        );
    }
}

#[test]
fn waking_and_parking_again_does_not_reuse_a_blocked_receipt() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let grant = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    s.complete(grant, MS, RunState::Blocked, MS).unwrap();
    s.set_runnable(key(1), true, 2 * MS).unwrap();
    s.set_runnable(key(1), false, 3 * MS).unwrap();
    assert_eq!(
        s.finish_realtime_job(key(1), 50 * MS, 3 * MS),
        Err(Error::NotReady)
    );
    assert_eq!(s.realtime_status(key(1)).unwrap().unwrap().consumed_ns, MS);
}

#[test]
fn regressed_rt_receipt_clock_preserves_the_active_debit() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), MS, MS).unwrap().unwrap();
    assert_eq!(s.complete(d, MS, RunState::Exited, 0), Err(Error::Range));
    assert_eq!(s.active(0), Some(d));
    assert_eq!(s.cpu_spent_ns(0), Ok(MS));
    let status = s.realtime_status(key(1)).unwrap().unwrap();
    assert_eq!(status.failure, Some(RealtimeFailure::Clock));
    assert!(!status.completed);
}

#[test]
fn missed_inactive_releases_skip_forward_without_catchup() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s
        .dispatch(0, layout(), WINDOW_NS + 5 * MS, MS)
        .unwrap()
        .unwrap();
    let st = s.realtime_status(key(1)).unwrap().unwrap();
    assert_eq!(st.nominal_ns, Some(WINDOW_NS));
    assert_eq!(st.missed_releases, 2);
    assert_eq!(d.stop_at_ns, WINDOW_NS + 20 * MS);
}

#[test]
fn malformed_rt_contract_leaves_no_thread_or_identity_reservation() {
    let mut s = scheduler();
    let good = rt(0, 2);
    for bad in [
        PeriodicContract {
            period_ns: 0,
            ..good
        },
        PeriodicContract {
            deadline_ns: 60 * MS,
            ..good
        },
        PeriodicContract {
            budget_ns: 21 * MS,
            ..good
        },
        PeriodicContract {
            priority: 0,
            ..good
        },
        PeriodicContract {
            anchor_ns: u64::MAX - 1,
            ..good
        },
    ] {
        assert!(
            s.admit_realtime(spec(1, 30 * MS), bad, layout(), 0)
                .is_err()
        );
        assert_eq!(s.thread_count(), 0);
    }
    s.admit_realtime(spec(1, 30 * MS), good, layout(), 0)
        .unwrap();
}

#[test]
fn completion_at_deadline_is_valid_but_late_completion_keeps_debt_and_fences() {
    for late in [false, true] {
        let mut s = scheduler();
        s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
            .unwrap();
        let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
        let end = 20 * MS + u64::from(late);
        s.complete(d, MS, RunState::Blocked, end).unwrap();
        let result = s.finish_realtime_job(key(1), 50 * MS, end);
        assert_eq!(result.is_ok(), !late);
        let status = s.realtime_status(key(1)).unwrap().unwrap();
        assert_eq!(status.consumed_ns, MS);
        assert_eq!(status.revoked, late);
        assert_eq!(status.completed, !late);
    }
}

#[test]
fn releases_never_wake_an_io_blocked_thread() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    s.complete(d, MS, RunState::Blocked, MS).unwrap();
    s.finish_realtime_job(key(1), 50 * MS, MS).unwrap();
    assert_eq!(s.dispatch(0, layout(), 50 * MS, MS).unwrap(), None);
    s.set_runnable(key(1), true, 51 * MS).unwrap();
    assert!(s.dispatch(0, layout(), 51 * MS, MS).unwrap().is_some());
}

#[test]
fn late_finish_of_an_earlier_cpu_receipt_is_not_global_clock_regression() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let mut other = spec(2, 30 * MS);
    other.cpu = 2;
    s.admit(other, layout(), 0).unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    let peer = s.dispatch(2, layout(), 0, MS).unwrap().unwrap();
    s.complete(peer, MS, RunState::Runnable, 5 * MS).unwrap();
    s.complete(d, MS, RunState::Blocked, MS).unwrap();
    s.finish_realtime_job(key(1), 50 * MS, MS).unwrap();
    assert!(!s.realtime_status(key(1)).unwrap().unwrap().revoked);
}

#[test]
fn exhausted_margin_fences_only_true_job_cpu_shortage_after_cancel() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, 10 * MS).unwrap().unwrap();
    assert_eq!(
        s.exhaust_realtime_if_unusable(key(1), MS, MS),
        Err(Error::Busy)
    );
    s.complete(d, 9 * MS, RunState::Runnable, 9 * MS).unwrap();
    let tail = s.dispatch(0, layout(), 9 * MS, 10 * MS).unwrap().unwrap();
    s.cancel_unstarted(tail, 9 * MS).unwrap();
    assert!(!s.exhaust_realtime_if_unusable(key(1), MS / 2, MS).unwrap());
    assert!(s.exhaust_realtime_if_unusable(key(1), MS, MS).unwrap());
    assert_eq!(
        s.realtime_status(key(1)).unwrap().unwrap().consumed_ns,
        9 * MS
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(9 * MS));
}

#[test]
fn exactly_exhausted_job_can_finish_before_next_selection_fences_it() {
    for finished in [false, true] {
        let mut s = scheduler();
        s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
            .unwrap();
        let d = s.dispatch(0, layout(), 0, 10 * MS).unwrap().unwrap();
        s.complete(d, 10 * MS, RunState::Blocked, 10 * MS).unwrap();
        if finished {
            s.finish_realtime_job(key(1), 50 * MS, 10 * MS).unwrap();
        }
        assert_eq!(s.dispatch(0, layout(), 10 * MS, MS).unwrap(), None);
        assert_eq!(
            s.realtime_status(key(1)).unwrap().unwrap().revoked,
            !finished
        );
    }
}

#[test]
fn new_rt_admission_waits_for_old_armed_dispatch_and_preserves_failures() {
    let mut s = scheduler();
    s.admit(spec(1, 30 * MS), layout(), 0).unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!(
        s.prepare_admission_realtime(spec(2, 30 * MS), rt(0, 3), layout(), 0)
            .unwrap(),
        None
    );
    let invalid = ThreadSpec {
        allowed_mask: 0,
        ..spec(2, 30 * MS)
    };
    assert_eq!(
        s.admit_realtime(invalid, rt(0, 3), layout(), 0),
        Err(Error::Auth)
    );
    s.cancel_unstarted(d, 0).unwrap();
    s.admit_realtime(spec(2, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
}

#[test]
fn soft_priority_cannot_displace_an_existing_minimum_in_the_window_tail() {
    let mut s = scheduler();
    s.admit(
        ThreadSpec {
            minimum_ns: 60 * MS,
            ..spec(1, 60 * MS)
        },
        layout(),
        0,
    )
    .unwrap();
    s.admit_realtime(
        spec(2, 30 * MS),
        PeriodicContract {
            anchor_ns: 40 * MS,
            period_ns: 100 * MS,
            ..rt(0, 9)
        },
        layout(),
        0,
    )
    .unwrap();
    let d = s.dispatch(0, layout(), 40 * MS, 10 * MS).unwrap().unwrap();
    assert_eq!((d.thread, d.reason), (key(1), DispatchReason::Minimum));
    s.complete(d, 10 * MS, RunState::Runnable, 50 * MS).unwrap();
    let next = s.dispatch(0, layout(), 50 * MS, 10 * MS).unwrap().unwrap();
    assert_eq!(next.thread, key(1));
}

#[test]
fn short_rt_event_limits_a_general_lease_instead_of_blocking_the_cpu() {
    let mut s = scheduler();
    s.admit(spec(1, 30 * MS), layout(), 0).unwrap();
    s.admit_realtime(
        spec(2, 30 * MS),
        PeriodicContract {
            anchor_ns: 0,
            period_ns: 2 * MS,
            deadline_ns: MS,
            budget_ns: MS / 2,
            priority: 3,
        },
        layout(),
        0,
    )
    .unwrap();
    let d = s
        .dispatch_with_window_headroom(0, layout(), MS + MS / 2, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(d.thread, key(1));
    assert_eq!(d.reserved_ns, MS / 2);
    assert_eq!(d.stop_at_ns, 2 * MS);
    assert_eq!(s.next_realtime_event(0), Some(2 * MS));
    s.complete(d, MS / 4, RunState::Runnable, 2 * MS).unwrap();
    let released = s
        .dispatch_with_window_headroom(0, layout(), 2 * MS, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(released.thread, key(2));
}

#[test]
fn completed_sleep_skips_inactive_releases_independently_of_peer_dispatch() {
    let mut observed = scheduler();
    let mut idle = scheduler();
    for s in [&mut observed, &mut idle] {
        s.admit(spec(1, 30 * MS), layout(), 0).unwrap();
        s.admit_realtime(spec(2, 30 * MS), rt(0, 3), layout(), 0)
            .unwrap();
        let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
        assert_eq!(d.thread, key(2));
        s.complete(d, MS, RunState::Blocked, MS).unwrap();
        s.finish_realtime_job(key(2), 50 * MS, MS).unwrap();
        // The owner retains the requested later wake; a completed sleeping
        // task neither acquires a new job nor creates a release timer.
        assert_eq!(s.next_realtime_event(0), None);
    }
    for now in [50 * MS, 70 * MS, 100 * MS] {
        let d = observed.dispatch(0, layout(), now, MS).unwrap().unwrap();
        assert_eq!(d.thread, key(1));
        observed.cancel_unstarted(d, now).unwrap();
    }
    for s in [&mut observed, &mut idle] {
        s.set_runnable(key(2), true, 101 * MS).unwrap();
        let d = s.dispatch(0, layout(), 101 * MS, MS).unwrap().unwrap();
        assert_eq!(d.thread, key(2));
        let st = s.realtime_status(key(2)).unwrap().unwrap();
        assert_eq!(st.nominal_ns, Some(100 * MS));
        assert_eq!(st.missed_releases, 1);
        assert_eq!(st.failure, None);
    }
    assert_eq!(
        observed.realtime_status(key(2)),
        idle.realtime_status(key(2))
    );
}

#[test]
fn entered_rt_with_zero_measurement_keeps_the_entire_active_reservation() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    assert_eq!(
        s.settle_dispatch(d, 0, RunState::Blocked, MS, true),
        Err(Error::NotReady)
    );
    assert_eq!(s.active(0), Some(d));
    assert_eq!(s.cpu_spent_ns(0), Ok(MS));
    assert_eq!(s.finish_realtime_job(key(1), 50 * MS, MS), Err(Error::Busy));
    assert_eq!(
        s.realtime_status(key(1)).unwrap().unwrap().failure,
        Some(cyxia_prototype::domains::tasks::RealtimeFailure::Clock)
    );

    let mut no_entry = scheduler();
    no_entry
        .admit_realtime(spec(1, 30 * MS), rt(0, 3), layout(), 0)
        .unwrap();
    let d = no_entry.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    no_entry
        .settle_dispatch(d, 0, RunState::Blocked, MS, false)
        .unwrap();
    assert_eq!(no_entry.active(0), None);
    assert_eq!(no_entry.cpu_spent_ns(0), Ok(0));
    assert_eq!(
        no_entry.finish_realtime_job(key(1), 50 * MS, MS),
        Err(Error::NotReady)
    );
}

#[test]
fn staged_realtime_waits_for_shared_activation_after_arbitrary_startup_delay() {
    let mut s = scheduler();
    s.stage_realtime(spec(1, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    s.stage_realtime(spec(2, 30 * MS), rt(5 * MS, 4), layout(), 0)
        .unwrap();
    s.admit(spec(3, 30 * MS), layout(), 0).unwrap();
    let startup_done = 10_000 * MS;
    let general = s.dispatch(0, layout(), startup_done, MS).unwrap().unwrap();
    assert_eq!(general.thread, key(3));
    assert_eq!(s.next_realtime_event(0), None);
    for id in [1, 2] {
        let st = s.realtime_status(key(id)).unwrap().unwrap();
        assert!(st.pending_activation);
        assert_eq!(
            (st.nominal_ns, st.missed_releases, st.consumed_ns),
            (None, 0, 0)
        );
    }
    s.complete(general, MS / 2, RunState::Runnable, startup_done + MS)
        .unwrap();
    let origin = startup_done + MS;
    assert_eq!(s.activate_staged_realtime(1, origin), Ok(2));
    assert_eq!(s.cpu_spent_ns(0), Ok(MS / 2));
    for (id, phase) in [(1, 0), (2, 5 * MS)] {
        let st = s.realtime_status(key(id)).unwrap().unwrap();
        assert!(!st.pending_activation);
        assert_eq!(st.contract.anchor_ns, origin + phase);
        assert_eq!(st.next_release_ns, origin + phase);
        assert_eq!(st.missed_releases, 0);
    }
    let first = s.dispatch(0, layout(), origin, MS).unwrap().unwrap();
    assert_eq!(first.thread, key(1));
    assert_eq!(first.stop_at_ns, origin + 5 * MS);
}

#[test]
fn sparse_activation_keeps_the_highest_slot_after_peer_removal() {
    let mut s = scheduler();
    let last = cyxia_prototype::domains::tasks::MAX_THREADS as u64;
    // Keep the aggregate budget within one CPU even on wider deployments.
    let filler = MS.min(70 * MS / last);
    for id in 1..last {
        s.admit(spec(id, filler), layout(), 0).unwrap();
    }
    s.stage_realtime(spec(last, 10 * MS), rt(5 * MS, 8), layout(), 0)
        .unwrap();
    for id in 1..last {
        s.remove(key(id)).unwrap();
    }
    s.admit(spec(1, MS), layout(), 0).unwrap();
    assert_eq!(s.activate_staged_realtime(1, 3 * MS), Ok(1));
    assert_eq!(s.realtime_status(key(1)), Ok(None));
    assert_eq!(s.next_realtime_event(0), Some(8 * MS));
    let activated = s.realtime_status(key(last)).unwrap().unwrap();
    assert!(!activated.pending_activation);
    assert_eq!(activated.contract.anchor_ns, 8 * MS);
}

#[test]
fn staged_activation_is_once_only_and_never_reanchors_existing_absolute_jobs() {
    let mut s = scheduler();
    s.admit_realtime(spec(1, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    let d = s.dispatch(0, layout(), 0, MS).unwrap().unwrap();
    s.complete(d, MS, RunState::Blocked, MS).unwrap();
    s.stage_realtime(spec(2, 30 * MS), rt(5 * MS, 4), layout(), MS)
        .unwrap();
    let old = s.realtime_status(key(1)).unwrap();
    assert_eq!(s.activate_staged_realtime(1, 2 * MS), Ok(1));
    assert_eq!(s.realtime_status(key(1)).unwrap(), old);
    let activated = s.realtime_status(key(2)).unwrap();
    assert_eq!(s.activate_staged_realtime(1, 3 * MS), Err(Error::Stale));
    assert_eq!(s.realtime_status(key(2)).unwrap(), activated);
    assert_eq!(s.realtime_status(key(1)).unwrap(), old);
    assert_eq!(s.cpu_spent_ns(0), Ok(MS));
    assert_eq!(
        s.stage_realtime(spec(3, 30 * MS), rt(0, 1), layout(), 3 * MS),
        Err(Error::Stale)
    );
    assert_eq!(s.thread_count(), 2);
}

#[test]
fn staged_activation_overflow_is_atomic_and_does_not_advance_time_or_supply() {
    let mut s = scheduler();
    s.stage_realtime(spec(1, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    s.stage_realtime(spec(2, 30 * MS), rt(10 * MS, 4), layout(), 0)
        .unwrap();
    let before = [s.realtime_status(key(1)), s.realtime_status(key(2))];
    // The first anchor plus its period fits exactly; the second does not.
    assert_eq!(
        s.activate_staged_realtime(1, u64::MAX - 50 * MS),
        Err(Error::Overflow)
    );
    assert_eq!(
        [s.realtime_status(key(1)), s.realtime_status(key(2))],
        before
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(s.dispatch(0, layout(), 0, MS), Ok(None));
    assert_eq!(s.activate_staged_realtime(1, 2 * MS), Ok(2));
}

#[test]
fn staged_activation_waits_for_all_cpu_and_control_receipts() {
    let mut s = scheduler();
    s.stage_realtime(spec(1, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    s.admit(
        ThreadSpec {
            cpu: 2,
            ..spec(2, 30 * MS)
        },
        layout(),
        0,
    )
    .unwrap();
    let peer = s.dispatch(2, layout(), 0, MS).unwrap().unwrap();
    let control = s
        .reserve_control(
            1,
            CpuLayout {
                healthy_mask: 0b111,
                ..layout()
            },
            0,
            MS,
        )
        .unwrap()
        .unwrap();
    assert_eq!(s.activate_staged_realtime(1, MS), Err(Error::Busy));
    assert_eq!(s.active(2), Some(peer));
    assert_eq!(s.control_active(1), Some(control));
    s.complete(peer, MS / 2, RunState::Runnable, MS).unwrap();
    assert_eq!(s.activate_staged_realtime(1, MS), Err(Error::Busy));
    s.complete_control(control, MS / 2, MS).unwrap();
    assert_eq!(s.activate_staged_realtime(1, MS), Ok(1));
    assert_eq!(s.cpu_spent_ns(1), Ok(MS / 2));
    assert_eq!(s.cpu_spent_ns(2), Ok(MS / 2));
}

#[test]
fn staged_phase_and_generation_validation_cannot_partially_activate() {
    let mut s = scheduler();
    assert_eq!(
        s.stage_realtime(spec(1, 30 * MS), rt(50 * MS, 8), layout(), 0),
        Err(Error::Range)
    );
    assert_eq!(s.thread_count(), 0);
    s.stage_realtime(spec(1, 30 * MS), rt(0, 8), layout(), 0)
        .unwrap();
    s.stage_realtime(
        ThreadSpec {
            cpu: 2,
            ..spec(2, 30 * MS)
        },
        rt(5 * MS, 4),
        CpuLayout {
            generation: 2,
            ..layout()
        },
        0,
    )
    .unwrap();
    let before = [s.realtime_status(key(1)), s.realtime_status(key(2))];
    assert_eq!(s.activate_staged_realtime(1, MS), Err(Error::Stale));
    assert_eq!(s.activate_staged_realtime(2, MS), Err(Error::Stale));
    assert_eq!(
        [s.realtime_status(key(1)), s.realtime_status(key(2))],
        before
    );
    assert_eq!(s.next_realtime_event(0), None);
    assert_eq!(s.next_realtime_event(2), None);
}

#[test]
fn publication_checks_actual_home_and_exact_actor_without_mutating_the_ledger() {
    for cpu in [0, 2, 63] {
        let mut s = scheduler();
        let bit = 1u64 << cpu;
        let pool = CpuLayout {
            business_mask: bit,
            healthy_mask: bit,
            generation: 7,
        };
        let t = ThreadSpec {
            cpu: cpu as u16,
            allowed_mask: bit,
            ..spec(1, 20 * MS)
        };
        s.admit(t, pool, 12).unwrap();
        assert_eq!(s.check_initial_placement(t.key, cpu, bit, pool), Ok(()));
        assert_eq!(
            s.check_initial_placement(
                ObjectKey {
                    generation: 2,
                    ..t.key
                },
                cpu,
                bit,
                pool
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            s.check_initial_placement(t.key, cpu, !bit, pool),
            Err(Error::Auth)
        );
        for denied in [
            CpuLayout {
                healthy_mask: 0,
                ..pool
            },
            CpuLayout {
                generation: 0,
                ..pool
            },
            CpuLayout {
                business_mask: 0,
                ..pool
            },
        ] {
            assert_eq!(
                s.check_initial_placement(t.key, cpu, bit, denied),
                Err(Error::Auth)
            );
        }
        assert_eq!(
            s.check_initial_placement(t.key, 64, bit, pool),
            Err(Error::Auth)
        );
        assert_eq!(s.cpu_window_usage(cpu, 12), Ok((0, 0)));
        assert_eq!(s.last_now_ns(), 12);
        s.set_runnable(t.key, false, 13).unwrap();
        assert_eq!(
            s.check_initial_placement(t.key, cpu, bit, pool),
            Err(Error::Conflict)
        );
        s.set_runnable(t.key, true, 14).unwrap();
        let grant = s.dispatch(cpu, pool, 14, MS).unwrap().unwrap();
        assert_eq!(
            s.check_initial_placement(t.key, cpu, bit, pool),
            Err(Error::Busy)
        );
        assert_eq!(s.active(cpu), Some(grant));
        s.complete(grant, MS, RunState::Runnable, MS + 14).unwrap();
        assert_eq!(
            s.check_initial_placement(t.key, cpu, bit, pool),
            Err(Error::Conflict)
        );
        assert_eq!(s.thread_cpu_ns(t.key), Ok(MS));
    }
}

#[test]
fn publication_refuses_wrong_home_quarantine_and_retired_layout() {
    let mut s = scheduler();
    let t = spec(1, 20 * MS);
    s.admit(t, layout(), 0).unwrap();
    assert_eq!(
        s.check_initial_placement(t.key, 2, t.allowed_mask, layout()),
        Err(Error::Auth)
    );
    let grant = s.dispatch(0, layout(), 0, 10).unwrap().unwrap();
    assert_eq!(
        s.complete(grant, 11, RunState::Runnable, 11),
        Err(Error::Budget)
    );
    assert_eq!(
        s.check_initial_placement(t.key, 0, t.allowed_mask, layout()),
        Err(Error::NotReady)
    );
    s.recover_cpu(
        0,
        CpuLayout {
            generation: 2,
            ..layout()
        },
        WINDOW_NS,
    )
    .unwrap();
    assert_eq!(
        s.check_initial_placement(t.key, 0, t.allowed_mask, layout()),
        Err(Error::Stale)
    );
}

#[test]
fn publication_does_not_activate_or_reopen_a_realtime_job() {
    let mut s = scheduler();
    let t = spec(1, 20 * MS);
    s.stage_realtime(t, rt(100, 9), layout(), 0).unwrap();
    assert_eq!(
        s.check_initial_placement(t.key, 0, t.allowed_mask, layout()),
        Ok(())
    );
    assert_eq!(
        s.check_initial_placement(
            t.key,
            0,
            t.allowed_mask,
            CpuLayout {
                generation: 2,
                ..layout()
            }
        ),
        Err(Error::Conflict)
    );
    assert!(
        s.realtime_status(t.key)
            .unwrap()
            .unwrap()
            .pending_activation
    );
    assert_eq!(s.activate_staged_realtime(1, 200), Ok(1));
    assert_eq!(
        s.check_initial_placement(t.key, 0, t.allowed_mask, layout()),
        Err(Error::Conflict)
    );
    assert_eq!(
        s.realtime_status(t.key)
            .unwrap()
            .unwrap()
            .contract
            .anchor_ns,
        300
    );
}
