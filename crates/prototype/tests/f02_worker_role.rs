//! Physical admission for a fixed worker handing its CPU to a signed role.
#![cfg(feature = "unified-cpu-pool")]

use cyxia_contracts::realtime::PeriodicContract;
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{CpuLayout, RunState, Scheduler, ThreadSpec},
};

const MS: u64 = 1_000_000;
const ROOT: ObjectKey = ObjectKey {
    id: 17,
    generation: 5,
};
const LAYOUT: CpuLayout = CpuLayout {
    business_mask: 15,
    healthy_mask: 15,
    generation: 5,
};

fn spec() -> ThreadSpec {
    ThreadSpec {
        key: ROOT,
        group: ObjectKey {
            id: 100,
            generation: 5,
        },
        cpu: 1,
        allowed_mask: 2,
        minimum_ns: 0,
        budget_ns: 88 * MS,
    }
}

fn scheduler(thread: ThreadSpec) -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(thread.group).unwrap();
    s.admit(thread, LAYOUT, 0).unwrap();
    s
}

#[test]
fn prepay_blocks_dispatch_then_refunds_only_the_executing_cpu() {
    let mut s = scheduler(spec());
    assert_eq!(s.reserve_control(1, LAYOUT, 1, MS), Err(Error::Auth));
    let credit = s
        .reserve_worker_role(1, ROOT, LAYOUT, 1, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(s.cpu_window_usage(1, 2), Ok((0, 2 * MS)));
    assert_eq!(s.control_active(1), Some(credit));
    assert_eq!(s.dispatch(1, LAYOUT, 2, MS), Err(Error::Busy));
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, 2, 2 * MS, 5 * MS),
        Err(Error::Busy)
    );
    let mut wrong = credit;
    wrong.cpu = 0;
    assert_eq!(s.complete_control(wrong, MS, MS + 1), Err(Error::Stale));
    s.complete_control(credit, MS, MS + 1).unwrap();
    assert_eq!(s.complete_control(credit, MS, MS + 1), Err(Error::Stale));
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(s.cpu_spent_ns(1), Ok(MS));
    assert_eq!(s.thread_cpu_ns(ROOT), Ok(0));
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, MS + 1, 2 * MS, 5 * MS),
        Ok(None)
    );
    let ordinary = s.dispatch(1, LAYOUT, MS + 1, MS).unwrap().unwrap();
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, MS + 2, 2 * MS, 5 * MS),
        Err(Error::Busy)
    );
    s.complete(ordinary, MS, RunState::Runnable, 2 * MS + 1)
        .unwrap();
    assert!(
        s.reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS, 2 * MS, 5 * MS)
            .unwrap()
            .is_some()
    );
}

#[test]
fn only_a_live_healthy_fixed_home_with_unpromised_supply() {
    let mut s = scheduler(spec());
    for (cpu, layout) in [
        (0, LAYOUT),
        (2, LAYOUT),
        (64, LAYOUT),
        (
            1,
            CpuLayout {
                healthy_mask: 13,
                ..LAYOUT
            },
        ),
        (
            1,
            CpuLayout {
                business_mask: 13,
                ..LAYOUT
            },
        ),
        (
            1,
            CpuLayout {
                generation: 6,
                ..LAYOUT
            },
        ),
    ] {
        assert!(
            s.reserve_worker_role(cpu, ROOT, layout, 1, 2 * MS, 5 * MS)
                .is_err()
        );
    }
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS - 5 * MS + 1, 2 * MS, 5 * MS),
        Ok(None)
    );
    let mut mobile = scheduler(ThreadSpec {
        allowed_mask: 15,
        ..spec()
    });
    assert!(
        mobile
            .reserve_worker_role(1, ROOT, LAYOUT, 1, 2 * MS, 5 * MS)
            .is_err()
    );
    let mut full = scheduler(ThreadSpec {
        budget_ns: 90 * MS,
        ..spec()
    });
    assert_eq!(
        full.reserve_worker_role(1, ROOT, LAYOUT, 1, 2 * MS, 5 * MS),
        Ok(None)
    );
}

#[test]
fn realtime_home_excluded_even_between_releases() {
    let mut s = scheduler(ThreadSpec {
        budget_ns: 60 * MS,
        ..spec()
    });
    let contract = PeriodicContract {
        anchor_ns: 30 * MS,
        period_ns: 50 * MS,
        deadline_ns: 20 * MS,
        budget_ns: 10 * MS,
        priority: 8,
    };
    let rt = ThreadSpec {
        key: ObjectKey { id: 18, ..ROOT },
        budget_ns: 20 * MS,
        ..spec()
    };
    s.admit_realtime(rt, contract, LAYOUT, 0).unwrap();
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, 1, 2 * MS, 5 * MS),
        Err(Error::Unsupported)
    );
    assert_eq!(s.cpu_spent_ns(1), Ok(0));
}

#[test]
fn known_overrun_is_charged_and_quarantines_only_the_worker() {
    let mut s = scheduler(spec());
    let credit = s
        .reserve_worker_role(1, ROOT, LAYOUT, 0, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(
        s.complete_control(credit, 3 * MS, 3 * MS),
        Err(Error::Budget)
    );
    assert_eq!(s.cpu_spent_ns(1), Ok(3 * MS));
    assert_eq!(s.quarantine_mask(), 2);
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS, 2 * MS, 5 * MS),
        Err(Error::NotReady)
    );
}

#[path = "support/f02_worker_role.rs"]
mod adapter;
use adapter::{machine, signed_resident};

#[test]
fn concurrent_fixture_workers_keep_child_and_file_promises_and_exclude_migration() {
    let mut s = Scheduler::new();
    s.register_group(spec().group).unwrap();
    // fixture7 ordinary allocations, plus the CPU2 child and CPU3 FILE owner.
    for (cpu, id, budget) in [(1, 1, 88), (2, 2, 68), (2, 20, 20), (3, 3, 76), (3, 30, 12)] {
        s.admit(
            ThreadSpec {
                key: ObjectKey { id, ..ROOT },
                cpu,
                allowed_mask: 1 << cpu,
                budget_ns: budget * MS,
                ..spec()
            },
            LAYOUT,
            0,
        )
        .unwrap();
    }
    let mobile = ObjectKey { id: 4, ..ROOT };
    s.admit(
        ThreadSpec {
            key: mobile,
            cpu: 0,
            allowed_mask: 15,
            budget_ns: MS,
            ..spec()
        },
        LAYOUT,
        0,
    )
    .unwrap();
    let credits = [1usize, 2, 3].map(|cpu| {
        let root = ObjectKey {
            id: cpu as u64,
            ..ROOT
        };
        s.reserve_worker_role(cpu, root, LAYOUT, 1, 2 * MS, 5 * MS)
            .unwrap()
            .unwrap()
    });
    for cpu in 1..=3 {
        assert_eq!(s.relocate(mobile, cpu, LAYOUT, 2), Err(Error::Busy));
        assert_eq!(s.admission_observation(cpu), (88 * MS, 0));
        assert_eq!(s.cpu_window_usage(cpu, 2), Ok((0, 2 * MS)));
    }
    for receipt in credits.into_iter().rev() {
        s.complete_control(receipt, MS / 2, MS + 1).unwrap();
        assert_eq!(
            s.cpu_window_usage(usize::from(receipt.cpu), MS + 1),
            Ok((MS / 2, 0))
        );
    }
    assert_eq!(s.cpu_window_usage(0, MS + 1), Ok((0, 0)));
}

#[test]
fn blocked_child_headroom_cannot_be_resold_and_other_cpus_may_run_rt() {
    // A child has not yet materialized its 20 ms entitlement.
    let mut s = scheduler(ThreadSpec {
        budget_ns: 68 * MS,
        ..spec()
    });
    let contract = PeriodicContract {
        anchor_ns: 0,
        period_ns: 50 * MS,
        deadline_ns: 20 * MS,
        budget_ns: 10 * MS,
        priority: 8,
    };
    let rt = ThreadSpec {
        key: ObjectKey { id: 18, ..ROOT },
        cpu: 2,
        allowed_mask: 4,
        budget_ns: 20 * MS,
        ..spec()
    };
    s.admit_realtime(rt, contract, LAYOUT, 0).unwrap();
    let first = s
        .reserve_worker_role(1, ROOT, LAYOUT, 0, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    let active = s.dispatch(2, LAYOUT, 1, 4 * MS).unwrap().unwrap();
    assert_eq!(active.thread, rt.key);
    let before = s.realtime_status(rt.key).unwrap();
    s.complete_control(first, MS / 2, MS).unwrap();
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, MS, 2 * MS, 5 * MS),
        Ok(None)
    );
    let second = s
        .reserve_worker_role(1, ROOT, LAYOUT, MS, 3 * MS / 2, 5 * MS)
        .unwrap()
        .unwrap();
    s.complete_control(second, 3 * MS / 2, 3 * MS).unwrap();
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, 3 * MS, 1, 5 * MS),
        Ok(None)
    );
    assert_eq!(s.active(2), Some(active));
    assert_eq!(s.realtime_status(rt.key).unwrap(), before);
    s.complete(active, MS, RunState::Runnable, 3 * MS).unwrap();
    assert_eq!(s.cpu_spent_ns(1), Ok(2 * MS));
    s.admit(
        ThreadSpec {
            key: ObjectKey { id: 19, ..ROOT },
            budget_ns: 20 * MS,
            ..spec()
        },
        LAYOUT,
        3 * MS,
    )
    .unwrap();
    assert_eq!(s.admission_observation(1), (88 * MS, 0));
}

#[test]
fn role_allowance_never_erases_late_control_or_stale_debt() {
    let mut s = scheduler(spec());
    let first = s
        .reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS - 5 * MS, 2 * MS, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(s.worker_role_remaining_ns(1, WINDOW_NS), Err(Error::Busy));
    s.complete_control(first, MS / 2, WINDOW_NS + MS).unwrap();
    assert_eq!(s.worker_role_remaining_ns(1, WINDOW_NS), Err(Error::Stale));
    assert_eq!(
        s.worker_role_remaining_ns(1, WINDOW_NS + MS),
        Ok(3 * MS / 2)
    );
    assert_eq!(
        s.reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS + MS, 2 * MS, 5 * MS),
        Ok(None)
    );
    let remaining = s
        .reserve_worker_role(1, ROOT, LAYOUT, WINDOW_NS + MS, 3 * MS / 2, 5 * MS)
        .unwrap()
        .unwrap();
    assert_eq!(remaining.control_total_ns, 2 * MS);
    assert_eq!(
        s.complete_control(first, 1, WINDOW_NS + MS + 1),
        Err(Error::Stale)
    );
    assert_eq!(s.control_active(1), Some(remaining));
    assert_eq!(
        s.complete_control(remaining, 3 * MS / 2 + 1, WINDOW_NS + 3 * MS),
        Err(Error::Budget)
    );
    assert_eq!(s.quarantine_mask(), 2);
    assert_eq!(s.cpu_spent_ns(1), Ok(2 * MS + 1));
}
