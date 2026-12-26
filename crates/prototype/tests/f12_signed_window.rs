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
    s.cancel_unstarted(grant, 1_000).unwrap();
    assert_eq!(
        s.publish_shared_window(Some(window(1)), window(3), ledger(3, 100), 2_000, 2)
            .err(),
        Some(Error::Conflict)
    );
    assert_eq!(s.window_admission().unwrap().key(), window(1));
}
