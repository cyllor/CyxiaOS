#![cfg(feature = "v0302-candidate")]
//! L5 (S5) migration-protocol host behavior evidence (F02 §8.1 / SAD-00 §4.1,
//! ADR-303-001). The ordered handoff is: target reservation -> fence new source
//! dispatch -> source stop proof -> atomic owner switch -> target runnable.
//! An unknown source stop never executes on the target; a provably unused target
//! reservation may be withdrawn without releasing the source's unknown
//! obligation. Cumulative consumption, generation and identity anchors survive
//! the move. These are host interleavings of the two owners; they do NOT
//! establish native wiring, an actual CPU stop, or a formal verdict. Native
//! migration / CPU0 business run remains NOT_RUN (L1 `signed_resident.rs`).
use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TaskId};
use cyxia_kernel_core::v0302::{scheduling as sched, topology::*};
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, RunState, Scheduler, ThreadSpec},
};

const FIRST: NonZeroU64 = NonZeroU64::MIN;
const MS: u64 = 1_000_000;
const REQ: Requirements<'static> = Requirements {
    features: 1,
    code_generation: FIRST,
    affinity: None,
    partition: None,
};

fn qualification(cpu: CpuRef) -> Qualification {
    Qualification {
        cpu,
        protection_verified: true,
        clock_verified: true,
        resources_reserved: true,
        code_ack: FIRST,
    }
}
fn pair() -> (CpuTopology<2>, CpuRef, CpuRef) {
    let mut topology = CpuTopology::new(0, FIRST);
    let zero = topology.discover(0, 3).unwrap();
    let sparse = topology.discover(1 << 39, 1).unwrap();
    for cpu in [zero, sparse] {
        topology.qualify(qualification(cpu)).unwrap();
    }
    (topology, zero, sparse)
}
fn owner(cpu: CpuRef) -> sched::Owner {
    sched::Owner {
        task: TaskId::new(4).unwrap(),
        task_generation: Generation::new(10).unwrap(),
        owner_epoch: FIRST,
        cpu,
    }
}
fn layout(top: &CpuTopology<2>, slots: [CpuRef; 2]) -> CpuLayout {
    let mut healthy_mask = 0;
    for cpu in top.eligible(REQ) {
        healthy_mask |= 1 << slots.iter().position(|&slot| slot == cpu).unwrap();
    }
    CpuLayout {
        business_mask: 3,
        healthy_mask,
        generation: top.epoch().get(),
    }
}
fn spec(source: sched::Owner, slot: usize, allowed_mask: u64) -> ThreadSpec {
    ThreadSpec {
        key: ObjectKey {
            id: u64::from(source.task.get()),
            generation: source.task_generation.get(),
        },
        group: ObjectKey {
            id: 77,
            generation: 1,
        },
        cpu: slot as u16,
        allowed_mask,
        minimum_ns: 0,
        budget_ns: 8 * MS,
    }
}

#[test]
fn ordered_migration_reserves_target_fences_source_then_switches_owner_atomically() {
    let (top, zero, other) = pair();
    let slots = [zero, other];
    let lay = layout(&top, slots);
    let source = owner(zero);
    let mut placement = sched::TaskPlacement::new(source, &top, REQ).unwrap();
    let mut s = Scheduler::new();
    let t = spec(source, 0, lay.business_mask);
    s.register_group(t.group).unwrap();
    s.admit(t, lay, 0).unwrap();
    let d = s.dispatch(0, lay, 0, 4 * MS).unwrap().unwrap();
    let execution = placement.start_execution(zero, &top, REQ).unwrap();

    // 1. Target reservation is recorded before new source dispatch is fenced.
    let target = sched::TargetReservation {
        cpu: other,
        receipt: FIRST,
    };
    let migration = placement.begin_migration(target, &top, REQ).unwrap();
    assert_eq!(migration.source_execution, Some(execution));
    assert!(!placement.permits_dispatch(source, &top, REQ));

    // 2. Source stop not yet proven: no execution on the target, and the
    //    prototype receipt still fences relocation.
    assert_eq!(
        placement.commit_migration(migration, &top, REQ),
        Err(sched::Error::Unproven)
    );
    assert_eq!(
        placement.start_execution(other, &top, REQ),
        Err(sched::Error::Busy)
    );
    assert_eq!(s.relocate(t.key, 1, lay, MS), Err(Error::Busy));

    // 3. Source stop proof. Physical stop alone cannot retire the scheduler
    //    receipt; the exact accounting must still settle.
    placement.stop_execution(execution, |_| Ok(())).unwrap();
    assert_eq!(s.relocate(t.key, 1, lay, 2 * MS), Err(Error::Busy));
    s.complete(d, 2 * MS, RunState::Runnable, 2 * MS).unwrap();
    s.relocate(t.key, 1, lay, 2 * MS).unwrap();

    // 4. Atomic owner switch: epoch advances once, identity/generation kept.
    let moved = placement.commit_migration(migration, &top, REQ).unwrap();
    assert_eq!(moved.cpu, other);
    assert_eq!(moved.task, source.task);
    assert_eq!(moved.task_generation, source.task_generation);
    assert_eq!(moved.owner_epoch, FIRST.checked_add(1).unwrap());
    assert!(!placement.permits_dispatch(source, &top, REQ));

    // 5. Target runnable; a single effective commit replays, never doubles.
    assert!(placement.permits_dispatch(moved, &top, REQ));
    let current = placement.start_execution(other, &top, REQ).unwrap();
    assert_eq!(current.owner(), moved);
    assert_eq!(placement.commit_migration(migration, &top, REQ), Ok(moved));

    // Debt conservation: source retains its debit, destination carries the
    // consumption, and the next dispatch sees the prior spend (no reset).
    assert_eq!(s.cpu_spent_ns(0), Ok(2 * MS));
    assert_eq!(s.cpu_spent_ns(1), Ok(2 * MS));
    assert_eq!(s.thread_cpu_ns(t.key), Ok(2 * MS));
    let resumed = s.dispatch(1, lay, 2 * MS, t.budget_ns).unwrap().unwrap();
    assert_eq!(resumed.reserved_ns, t.budget_ns - 2 * MS);
    assert_eq!(resumed.core_generation, lay.generation);
}

#[test]
fn unknown_source_stop_withdraws_unused_target_but_retains_source_obligation() {
    let (top, zero, other) = pair();
    let slots = [zero, other];
    let lay = layout(&top, slots);
    let source = owner(zero);
    let mut placement = sched::TaskPlacement::new(source, &top, REQ).unwrap();
    let mut s = Scheduler::new();
    let t = spec(source, 0, lay.business_mask);
    s.register_group(t.group).unwrap();
    s.admit(t, lay, 0).unwrap();
    let d = s.dispatch(0, lay, 0, 4 * MS).unwrap().unwrap();
    let execution = placement.start_execution(zero, &top, REQ).unwrap();
    placement.mark_execution_unknown(execution).unwrap();

    let target = sched::TargetReservation {
        cpu: other,
        receipt: FIRST,
    };
    let migration = placement.begin_migration(target, &top, REQ).unwrap();
    assert_eq!(migration.source_execution, Some(execution));
    // Unknown source stop: never execute on the target.
    assert_eq!(
        placement.commit_migration(migration, &top, REQ),
        Err(sched::Error::Unproven)
    );
    assert_eq!(
        placement.start_execution(other, &top, REQ),
        Err(sched::Error::Busy)
    );

    // The provably unused target reservation is returned in its own local
    // transaction; the source's unknown obligation is NOT released by this.
    let mut held = Some(target);
    placement
        .withdraw_target(migration, |checked| {
            assert_eq!(checked.source_execution, Some(execution));
            assert_eq!(held, Some(checked.target));
            held.take();
            Ok(())
        })
        .unwrap();
    assert!(held.is_none());
    assert_eq!(placement.owner(), source);
    assert_eq!(
        placement.execution_state(),
        sched::ExecutionState::Unknown(execution)
    );
    for cpu in [zero, other] {
        assert_eq!(
            placement.start_execution(cpu, &top, REQ),
            Err(sched::Error::Busy)
        );
    }
    assert_eq!(
        placement.finish_target_withdrawal(migration),
        Err(sched::Error::Unproven)
    );
    // The prototype accounting receipt is still outstanding: withdrawing the
    // target did not refund or erase the source debt.
    assert_eq!(s.active(0), Some(d));
    assert_eq!(s.relocate(t.key, 1, lay, MS), Err(Error::Busy));

    // Only after the source's own stop is proven can the retained obligation be
    // resolved back to the source owner (epoch advances, identity preserved).
    placement.stop_execution(execution, |_| Ok(())).unwrap();
    let returned = placement.finish_target_withdrawal(migration).unwrap();
    assert_eq!(returned.cpu, zero);
    assert_eq!(returned.task, source.task);
    assert_eq!(returned.task_generation, source.task_generation);
    assert!(returned.owner_epoch > source.owner_epoch);
    assert!(placement.permits_dispatch(returned, &top, REQ));
    s.complete(d, 2 * MS, RunState::Runnable, 2 * MS).unwrap();
    assert_eq!(s.thread_cpu_ns(t.key), Ok(2 * MS));
    assert_eq!(s.cpu_spent_ns(0), Ok(2 * MS));
}
