//! Actual scheduler regression for a recycled native thread context.
//!
//! The native fixture reserves 70 ms for its parent and 20 ms for one child.
//! Retiring the child's identity must retain its spent CPU time. A later
//! child therefore waits for budget instead of acquiring a second promise
//! from that spent credit. These tests execute the actual Scheduler; they
//! do not claim native D02, Context, TLS or guest execution.

use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{CPU_BUDGET_NS, CpuLayout, Dispatch, RunState, Scheduler, ThreadSpec},
};

const CPU: usize = 2;
const PARENT: ObjectKey = ObjectKey {
    id: 0x102,
    generation: 1,
};
const FIRST_CHILD: ObjectKey = ObjectKey {
    id: 0x120,
    generation: 1,
};
const NEXT_CHILD: ObjectKey = ObjectKey {
    id: 0x121,
    generation: 1,
};
const GROUP: ObjectKey = ObjectKey {
    id: 0x2000,
    generation: 1,
};
const CHILD_BUDGET: u64 = 20_000_000;
const CHILD_SPENT: u64 = 100_000;
const PARENT_SPENT: u64 = 80_000;

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 1 << CPU,
        healthy_mask: 1 << CPU,
        generation: 1,
    }
}

fn spec(key: ObjectKey, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key,
        group: GROUP,
        cpu: CPU as u16,
        allowed_mask: 1 << CPU,
        minimum_ns: 0,
        budget_ns,
    }
}

fn after_first_child_exit() -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(GROUP).unwrap();
    scheduler
        .admit(spec(PARENT, CPU_BUDGET_NS - CHILD_BUDGET), layout(), 0)
        .unwrap();
    scheduler
        .admit(spec(FIRST_CHILD, CHILD_BUDGET), layout(), 0)
        .unwrap();
    scheduler.set_runnable(PARENT, false, 0).unwrap();
    let child = scheduler
        .dispatch(CPU, layout(), 1, 1_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(child.thread, FIRST_CHILD);
    scheduler
        .settle_dispatch(child, CHILD_SPENT, RunState::Exited, 200_001, true)
        .unwrap();
    scheduler.remove(FIRST_CHILD).unwrap();
    assert_eq!(scheduler.thread_affinity(FIRST_CHILD), Err(Error::Stale));
    assert_eq!(scheduler.thread_count(), 1);
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(CHILD_SPENT));
    assert_eq!(scheduler.committed_ns(CPU), CPU_BUDGET_NS - CHILD_BUDGET);
    scheduler.set_runnable(PARENT, true, 200_002).unwrap();
    scheduler
}

fn parent_turn(scheduler: &mut Scheduler, now: u64) -> Dispatch {
    let dispatch = scheduler
        .dispatch(CPU, layout(), now, 2_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(dispatch.thread, PARENT);
    assert_eq!(dispatch.reserved_ns, 2_000_000);
    dispatch
}

#[test]
fn recycled_child_waits_for_next_window_without_refunding_previous_child_cpu() {
    let mut scheduler = after_first_child_exit();
    let parent = parent_turn(&mut scheduler, 300_000);
    let next = spec(NEXT_CHILD, CHILD_BUDGET);
    let charged = scheduler.cpu_spent_ns(CPU).unwrap();
    let promises = scheduler.admission_observation(CPU).0;
    assert_eq!(charged, CHILD_SPENT + parent.reserved_ns);
    assert_eq!(
        charged + promises + CHILD_BUDGET,
        CPU_BUDGET_NS + CHILD_SPENT
    );

    // This is a real no-reservation deferral, including while the caller
    // holds an exact dispatch credit. Its original credit is not changed.
    assert_eq!(
        scheduler.prepare_admission(next, layout(), 300_001),
        Ok(None)
    );
    assert_eq!(scheduler.active(CPU), Some(parent));
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(charged));
    assert_eq!(scheduler.admission_observation(CPU).0, promises);
    assert_eq!(scheduler.thread_affinity(NEXT_CHILD), Err(Error::Stale));
    assert_eq!(scheduler.thread_count(), 1);

    scheduler
        .settle_dispatch(parent, PARENT_SPENT, RunState::Runnable, 400_000, true)
        .unwrap();
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(CHILD_SPENT + PARENT_SPENT));
    assert_eq!(
        scheduler.prepare_admission(next, layout(), 500_000),
        Ok(None)
    );
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(CHILD_SPENT + PARENT_SPENT));

    // The same next identity becomes admissible only after the real aligned
    // window roll. No new task identity or user retry is needed by this API.
    let reservation = scheduler
        .prepare_admission(next, layout(), WINDOW_NS)
        .unwrap()
        .unwrap();
    assert_eq!(reservation.key(), NEXT_CHILD);
    assert_eq!(reservation.cpu(), CPU as u16);
    assert_eq!(reservation.core_generation(), 1);
    assert_eq!(reservation.admitted_ns(), WINDOW_NS);
    assert_eq!(scheduler.thread_affinity(NEXT_CHILD), Ok(1 << CPU));
    assert_eq!(scheduler.thread_count(), 2);
    assert_eq!(scheduler.committed_ns(CPU), CPU_BUDGET_NS);
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(0));
    assert_eq!(
        scheduler.prepare_admission(next, layout(), WINDOW_NS),
        Err(Error::Exists)
    );
    assert_eq!(scheduler.thread_count(), 2);
}

#[test]
fn window_roll_cannot_discard_the_unsettled_parent_dispatch() {
    let mut scheduler = after_first_child_exit();
    let parent = parent_turn(&mut scheduler, WINDOW_NS - 2_000_000);
    let next = spec(NEXT_CHILD, CHILD_BUDGET);
    let charged = scheduler.cpu_spent_ns(CPU).unwrap();

    // Reaching the next wall window alone cannot grant capacity while the
    // caller's original dispatch still owns an unsettled reservation.
    assert_eq!(
        scheduler.prepare_admission(next, layout(), WINDOW_NS + 1),
        Ok(None)
    );
    assert_eq!(scheduler.active(CPU), Some(parent));
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(charged));
    assert_eq!(scheduler.thread_count(), 1);
    assert_eq!(scheduler.thread_affinity(NEXT_CHILD), Err(Error::Stale));

    scheduler
        .settle_dispatch(
            parent,
            PARENT_SPENT,
            RunState::Runnable,
            WINDOW_NS + 2,
            true,
        )
        .unwrap();
    let reservation = scheduler
        .prepare_admission(next, layout(), WINDOW_NS + 3)
        .unwrap()
        .unwrap();
    assert_eq!(reservation.key(), NEXT_CHILD);
    assert_eq!(scheduler.active(CPU), None);
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(PARENT_SPENT));
    assert_eq!(
        scheduler.cpu_spent_ns(CPU).unwrap() + scheduler.admission_observation(CPU).0,
        CPU_BUDGET_NS
    );
    assert_eq!(scheduler.thread_count(), 2);
}

#[test]
fn peer_child_needs_credit_on_its_actual_cpu_and_keeps_independent_dispatches() {
    const PEER: usize = 3;
    let placement = CpuLayout {
        business_mask: 0xC,
        healthy_mask: 0xC,
        generation: 1,
    };
    let ordinary = ObjectKey {
        id: 0x103,
        generation: 1,
    };
    let on_peer = |key, budget| ThreadSpec {
        key,
        group: GROUP,
        cpu: PEER as u16,
        allowed_mask: 1 << PEER,
        minimum_ns: 0,
        budget_ns: budget,
    };
    let make = |peer_budget| {
        let mut scheduler = Scheduler::new();
        scheduler.register_group(GROUP).unwrap();
        scheduler
            .admit(spec(PARENT, CPU_BUDGET_NS - CHILD_BUDGET), placement, 0)
            .unwrap();
        scheduler
            .admit(on_peer(ordinary, peer_budget), placement, 0)
            .unwrap();
        scheduler
    };
    // Leaving spare credit only on the parent's CPU never makes the peer's
    // child admissible, even after a physical budget-window roll.
    let mut wrong_cpu = make(CPU_BUDGET_NS);
    assert_eq!(
        wrong_cpu.prepare_admission(on_peer(FIRST_CHILD, CHILD_BUDGET), placement, 1),
        Ok(None)
    );
    assert_eq!(
        wrong_cpu.prepare_admission(on_peer(FIRST_CHILD, CHILD_BUDGET), placement, WINDOW_NS),
        Ok(None)
    );
    assert_eq!(wrong_cpu.thread_affinity(FIRST_CHILD), Err(Error::Stale));

    let mut scheduler = make(CPU_BUDGET_NS - CHILD_BUDGET);
    let admitted = scheduler
        .prepare_admission(on_peer(FIRST_CHILD, CHILD_BUDGET), placement, 1)
        .unwrap()
        .unwrap();
    assert_eq!(admitted.cpu(), PEER as u16);
    assert_eq!(scheduler.committed_ns(PEER), CPU_BUDGET_NS);
    scheduler.set_runnable(ordinary, false, 2).unwrap();
    scheduler.set_runnable(FIRST_CHILD, true, 2).unwrap();
    let parent = scheduler
        .dispatch(CPU, placement, 3, 1_000_000)
        .unwrap()
        .unwrap();
    let child = scheduler
        .dispatch(PEER, placement, 4, 1_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(parent.thread, PARENT);
    assert_eq!(child.thread, FIRST_CHILD);
    assert_eq!(scheduler.active(CPU), Some(parent));
    assert_eq!(scheduler.active(PEER), Some(child));
    scheduler
        .settle_dispatch(child, 500, RunState::Exited, 1_000, true)
        .unwrap();
    scheduler.remove(FIRST_CHILD).unwrap();
    assert_eq!(scheduler.active(CPU), Some(parent));
    assert_eq!(scheduler.cpu_spent_ns(PEER), Ok(500));
    scheduler
        .settle_dispatch(parent, 800, RunState::Runnable, 1_001, true)
        .unwrap();
    assert_eq!(scheduler.cpu_spent_ns(CPU), Ok(800));
}
