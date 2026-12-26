//! Signed publication logic on a real scheduler with synthetic service inputs.
#![cfg(feature = "unified-cpu-pool")]

use core::num::NonZeroU64;
use cyxia_kernel_core::v0302::budget::window_ledger::{WindowKey, WindowLedger, WindowSupply};
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, ExecutionStop, RunState, Scheduler, SchedulingProfile, ThreadSpec},
};

const ALL: CpuLayout = CpuLayout {
    business_mask: 15,
    healthy_mask: 15,
    generation: 9,
};

fn window(id: u64) -> WindowKey {
    WindowKey {
        window_id: id,
        clock_ref: 1,
        clock_generation: NonZeroU64::new(9),
        start_ns: (id - 1) * 1_000,
        end_ns: id * 1_000,
        domain: 15,
        class: 1,
        ancestor: 0,
    }
}

fn ledger(id: u64, lower: u64) -> WindowLedger<1> {
    let mut l = WindowLedger::new(100, id);
    let supply = if lower == 0 {
        WindowSupply::unknown(100, 100)
    } else {
        WindowSupply::guaranteed(lower, 100)
    };
    l.register_window(window(id), supply).unwrap();
    l
}

fn staged() -> Scheduler {
    let mut scheduler =
        Scheduler::new_with_profile(SchedulingProfile::from_window_ns(1_000).unwrap());
    let group = ObjectKey {
        id: 100,
        generation: 9,
    };
    scheduler.register_group(group).unwrap();
    for cpu in 0..4 {
        let spec = ThreadSpec {
            key: ObjectKey {
                id: u64::from(cpu) + 1,
                generation: 9,
            },
            group,
            cpu,
            allowed_mask: 1 << cpu,
            minimum_ns: 0,
            budget_ns: 20,
        };
        scheduler.admit(spec, ALL, 0).unwrap();
    }
    scheduler
}

#[test]
fn publish_whole_roster_once_and_require_completion_headroom() {
    let mut s = staged();
    for (lower, error) in [
        (0, Error::NotReady),
        (60, Error::Budget),
        (87, Error::Budget),
    ] {
        assert_eq!(
            s.publish_shared_window(None, window(2), ledger(2, lower), 1_000, 2)
                .err(),
            Some(error)
        );
        assert!(s.window_admission().is_none());
    }
    assert!(
        s.publish_shared_window(None, window(2), ledger(2, 88), 1_000, 2)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.publish_shared_window(None, window(2), ledger(2, 88), 1_000, 2)
            .err(),
        Some(Error::Stale)
    );
    let a = s.window_admission().unwrap().account().unwrap();
    assert_eq!((a.unconsumed(), a.admitted_new()), (80, 80));
}

#[test]
fn refusal_keeps_old_cost_and_debt_renewal_only_tops_up_measured_service() {
    let mut s = staged();
    s.publish_shared_window(None, window(1), ledger(1, 88), 0, 2)
        .unwrap();
    let pair = s
        .dispatch_with_completion_reserve(0, ALL, 1, 10, 0, 2)
        .unwrap()
        .unwrap();
    s.confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let receipt = s.begin_completion(0, pair.completion(), ALL, 8).unwrap();
    s.settle_dispatch(pair.dispatch(), 7, RunState::Runnable, 8, true)
        .unwrap();
    let renew = |s: &mut Scheduler, lower| {
        s.publish_shared_window(Some(window(1)), window(2), ledger(2, lower), 1_000, 2)
    };
    assert_eq!(renew(&mut s, 100).err(), Some(Error::Busy));
    s.complete_completion(0, receipt, 1, 1_000).unwrap();
    let old = s.window_admission().unwrap().account().unwrap();
    assert_eq!((old.consumed(), old.unconsumed()), (8, 73));
    assert_eq!(renew(&mut s, 87).err(), Some(Error::Budget));
    assert_eq!(s.window_admission().unwrap().account(), Some(old));
    let sealed = renew(&mut s, 100).unwrap().unwrap();
    assert_eq!(sealed.consumed(), 8);
    assert_eq!(sealed.account().unwrap().unconsumed(), 0);
    let live = s.window_admission().unwrap().account().unwrap();
    assert_eq!(
        (live.consumed(), live.unconsumed(), live.admitted_new()),
        (0, 80, 7)
    );
    assert_eq!(renew(&mut s, 100).err(), Some(Error::Stale));
    assert_eq!(s.window_admission().unwrap().account(), Some(live));
}

#[test]
fn no_retroactive_publish_no_skipping_no_renewal_of_an_active_grant() {
    let mut s = staged();
    let grant = s.dispatch(0, ALL, 0, 10).unwrap().unwrap();
    s.complete(grant, 5, RunState::Runnable, 5).unwrap();
    assert_eq!(
        s.publish_shared_window(None, window(1), ledger(1, 100), 5, 2)
            .err(),
        Some(Error::Busy)
    );
    let mut s = staged();
    s.publish_shared_window(None, window(1), ledger(1, 100), 0, 2)
        .unwrap();
    let grant = s.dispatch(1, ALL, 999, 1).unwrap().unwrap();
    assert_eq!(
        s.publish_shared_window(Some(window(1)), window(2), ledger(2, 100), 1_000, 2)
            .err(),
        Some(Error::Busy)
    );
    assert_eq!(
        s.resume_shared_window(window(1), window(3), ledger(3, 100), 2_000, 2)
            .err(),
        Some(Error::Busy)
    );
    assert_eq!(s.active(1), Some(grant));
    s.cancel_unstarted(grant, 2_000).unwrap();
    assert_eq!(
        s.publish_shared_window(Some(window(1)), window(3), ledger(3, 100), 2_000, 2)
            .err(),
        Some(Error::Conflict)
    );
    assert_eq!(s.window_admission().unwrap().key(), window(1));
}

#[test]
fn certified_gap_resumes_only_inactive_promises_once_without_backfill() {
    let mut s = staged();
    s.publish_shared_window(None, window(1), ledger(1, 88), 0, 2)
        .unwrap();
    let d = s.dispatch(0, ALL, 1, 10).unwrap().unwrap();
    s.complete(d, 7, RunState::Runnable, 8).unwrap();
    let old = s.window_admission().unwrap().account().unwrap();
    assert_eq!((old.consumed(), old.unconsumed()), (7, 73));
    // A delayed adjacent renewal has no time left for the promised service.
    assert_eq!(
        s.publish_shared_window(Some(window(1)), window(2), ledger(2, 100), 1_999, 2)
            .err(),
        Some(Error::Budget)
    );
    for (lower, err) in [(0, Error::NotReady), (87, Error::Budget)] {
        assert_eq!(
            s.resume_shared_window(window(1), window(3), ledger(3, lower), 2_001, 2)
                .err(),
            Some(err)
        );
        assert_eq!(s.window_admission().unwrap().account(), Some(old));
    }
    let sealed = s
        .resume_shared_window(window(1), window(3), ledger(3, 88), 2_001, 2)
        .unwrap();
    assert_eq!(sealed.key(), window(1));
    assert_eq!(sealed.consumed(), 7);
    assert_eq!(sealed.account().unwrap().unconsumed(), 0);
    let fresh = s.window_admission().unwrap().account().unwrap();
    assert_eq!(
        (fresh.consumed(), fresh.unconsumed(), fresh.admitted_new()),
        (0, 80, 7)
    );
    assert_eq!(
        s.resume_shared_window(window(1), window(3), ledger(3, 100), 2_002, 2)
            .err(),
        Some(Error::Stale)
    );
    assert_eq!(s.window_admission().unwrap().account(), Some(fresh));
    // A very long inactive period is one transfer, with no intermediate grant.
    let id = 1_000_003;
    s.resume_shared_window(
        window(3),
        window(id),
        ledger(id, 88),
        window(id).start_ns,
        2,
    )
    .unwrap();
    let last = s.window_admission().unwrap().account().unwrap();
    assert_eq!((last.unconsumed(), last.admitted_new()), (80, 0));
}

#[test]
fn gap_keeps_late_service_debit_and_waits_for_positive_completion() {
    let mut s = staged();
    s.publish_shared_window(None, window(1), ledger(1, 100), 0, 2)
        .unwrap();
    let pair = s
        .dispatch_with_completion_reserve(0, ALL, 1, 10, 0, 2)
        .unwrap()
        .unwrap();
    let resume = |s: &mut Scheduler, lower| {
        s.resume_shared_window(window(1), window(3), ledger(3, lower), 2_002, 2)
    };
    s.confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let receipt = s.begin_completion(0, pair.completion(), ALL, 8).unwrap();
    s.settle_dispatch(pair.dispatch(), 7, RunState::Runnable, 8, true)
        .unwrap();
    assert_eq!(resume(&mut s, 100).err(), Some(Error::Busy));
    assert_eq!(
        s.complete_completion(0, receipt, 0, 2_002),
        Err(Error::NotReady)
    );
    assert_eq!(resume(&mut s, 100).err(), Some(Error::Busy));
    s.complete_completion(0, receipt, 1, 2_002).unwrap();
    assert_eq!(resume(&mut s, 88).err(), Some(Error::Budget));
    let sealed = resume(&mut s, 89).unwrap();
    assert_eq!((sealed.consumed(), sealed.successor_overlap_ns()), (8, 1));
    assert_eq!(
        s.window_admission()
            .unwrap()
            .account()
            .unwrap()
            .supply()
            .guaranteed_lower,
        88
    );
}

#[test]
fn gap_recovery_cannot_revive_an_overdue_realtime_job() {
    use cyxia_prototype::domains::tasks::{PeriodicContract, RealtimeFailure};

    let mut s = Scheduler::new_with_profile(SchedulingProfile::from_window_ns(1_000).unwrap());
    let group = ObjectKey {
        id: 100,
        generation: 9,
    };
    let key = ObjectKey {
        id: 1,
        generation: 9,
    };
    s.register_group(group).unwrap();
    s.admit_realtime(
        ThreadSpec {
            key,
            group,
            cpu: 0,
            allowed_mask: 1,
            minimum_ns: 0,
            budget_ns: 20,
        },
        PeriodicContract {
            anchor_ns: 0,
            period_ns: 1_000,
            deadline_ns: 200,
            budget_ns: 10,
            priority: 2,
        },
        ALL,
        0,
    )
    .unwrap();
    s.publish_shared_window(None, window(1), ledger(1, 100), 0, 2)
        .unwrap();
    let d = s.dispatch(0, ALL, 1, 5).unwrap().unwrap();
    s.complete(d, 3, RunState::Runnable, 4).unwrap();
    let job = s.realtime_status(key).unwrap().unwrap();
    assert_eq!((job.consumed_ns, job.deadline_ns), (3, Some(200)));
    s.resume_shared_window(window(1), window(3), ledger(3, 100), 2_001, 2)
        .unwrap();
    assert_eq!(s.realtime_status(key).unwrap(), Some(job));
    assert_eq!(s.dispatch(0, ALL, 2_002, 5).unwrap(), None);
    let final_job = s.realtime_status(key).unwrap().unwrap();
    assert_eq!(final_job.failure, Some(RealtimeFailure::Deadline));
    assert_eq!(final_job.consumed_ns, 3);
}
