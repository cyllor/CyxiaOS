//! E02-02, SEC-P06 revised in V0.30.3 (2026-12-14), F02 §8.1.
//! F02 SHA-256 8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b
//! 03 SHA-256 8dd4db1726a0c1f6b3fc4e90483c6c9ec0d31527bca2eec2b9d84f7ed7566f00
//! Host interleavings of the two owners. The fixture supplies slot mapping,
//! target custody and stop evidence. It cannot establish native wiring, actual
//! CPU stop or a formal verdict, and does not reuse the old SEC-P06 verdict.
use super::{
    DEFAULT_REQUIREMENTS as REQ, FIRST, Fault, Impact, Incident, owner, pair, qualification, sched,
};
use cyxia_kernel_core::v0302::topology::{CpuRef, CpuTopology};
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, RunState, Scheduler, ThreadSpec},
};

const MS: u64 = 1_000_000;

// Preserve dense slot identities across a drain. Never compact the survivors
// or use an opaque CPU ID (possibly greater than 63) as a mask index.
fn layout<const N: usize>(top: &CpuTopology<N>, slots: [CpuRef; N]) -> CpuLayout {
    let mut healthy_mask = 0;
    for cpu in top.eligible(REQ) {
        healthy_mask |= 1 << slots.iter().position(|&slot| slot == cpu).unwrap();
    }
    CpuLayout {
        business_mask: (1 << N) - 1,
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

fn drain<const N: usize>(ids: [u64; N]) {
    let mut top = CpuTopology::<N>::new(0, FIRST);
    let slots = ids.map(|id| {
        let cpu = top.discover(id, 1).unwrap();
        top.qualify(qualification(cpu)).unwrap();
        cpu
    });
    let before = layout(&top, slots);
    assert_eq!(before.healthy_mask, before.business_mask);
    let src = N - 1;
    let source = owner(slots[src]);
    let mut placement = sched::TaskPlacement::new(source, &top, REQ).unwrap();
    let mut s = Scheduler::new();
    let t = spec(source, src, before.business_mask);
    s.register_group(t.group).unwrap();
    s.admit(t, before, 0).unwrap();
    let d = s.dispatch(src, before, 0, 4 * MS).unwrap().unwrap();
    let execution = placement.start_execution(source.cpu, &top, REQ).unwrap();
    assert_eq!((d.thread, d.cpu), (t.key, t.cpu));

    // In the four-CPU case, unrelated live dispatches retain their original
    // receipts through the topology change and the migrating task's replay.
    let mut peers = Vec::new();
    for slot in 1..src {
        let mut peer = t;
        peer.key.id += 10 + slot as u64;
        peer.cpu = slot as u16;
        peer.group.id += slot as u64;
        s.register_group(peer.group).unwrap();
        s.admit(peer, before, 0).unwrap();
        peers.push(s.dispatch(slot, before, 0, 4 * MS).unwrap().unwrap());
    }
    top.begin_drain(source.cpu).unwrap();
    let after = layout(&top, slots);
    let mut new = t;
    new.key.id += 1;
    assert_eq!(s.prepare_admission(new, after, MS), Err(Error::Auth));
    assert_eq!(s.thread_count(), 1 + peers.len());
    assert_eq!(s.dispatch(src, after, MS, MS), Err(Error::Auth));
    assert_eq!(s.active(src), Some(d));
    placement.mark_execution_unknown(execution).unwrap();
    assert_eq!(
        placement.stop_execution(execution, |_| Err(sched::Error::Unproven)),
        Err(sched::Error::Unproven)
    );
    if N == 1 {
        assert_eq!(after.healthy_mask, 0);
        assert_eq!(s.cpu_window_usage(0, MS), Ok((0, 4 * MS)));
        placement.stop_execution(execution, |_| Ok(())).unwrap();
        s.complete(d, 2 * MS, RunState::Runnable, 2 * MS).unwrap();
        assert_eq!(s.dispatch(0, after, 2 * MS, MS), Err(Error::Auth));
        assert_eq!(s.cpu_window_usage(0, 2 * MS), Ok((2 * MS, 0)));
        return;
    }

    let target = sched::TargetReservation {
        cpu: slots[0],
        receipt: FIRST,
    };
    let migration = placement.begin_migration(target, &top, REQ).unwrap();
    assert_eq!(migration.source_execution, Some(execution));
    assert_eq!(
        placement.commit_migration(migration, &top, REQ),
        Err(sched::Error::Unproven)
    );
    assert_eq!(
        placement.start_execution(target.cpu, &top, REQ),
        Err(sched::Error::Busy)
    );
    assert_eq!(s.relocate(t.key, 0, after, MS), Err(Error::Busy));
    assert_eq!(s.dispatch(0, after, MS, MS), Ok(None));

    placement.stop_execution(execution, |_| Ok(())).unwrap();
    // Physical stop alone cannot retire the pending scheduler receipt.
    assert_eq!(s.relocate(t.key, 0, after, 2 * MS), Err(Error::Busy));
    s.complete(d, 2 * MS, RunState::Runnable, 2 * MS).unwrap();
    s.relocate(t.key, 0, after, 2 * MS).unwrap();
    let moved = placement.commit_migration(migration, &top, REQ).unwrap();
    assert_eq!(
        moved,
        sched::Owner {
            cpu: slots[0],
            owner_epoch: FIRST.checked_add(1).unwrap(),
            ..source
        }
    );
    assert!(!placement.permits_dispatch(source, &top, REQ));
    assert_eq!(s.cpu_spent_ns(src), Ok(2 * MS));
    assert_eq!(s.cpu_spent_ns(0), Ok(2 * MS));
    let resumed = s.dispatch(0, after, 2 * MS, t.budget_ns).unwrap().unwrap();
    assert_eq!((resumed.thread, resumed.reserved_ns), (t.key, 6 * MS));
    let current = placement.start_execution(moved.cpu, &top, REQ).unwrap();
    assert_eq!(placement.commit_migration(migration, &top, REQ), Ok(moved));
    assert_eq!(
        placement.execution_state(),
        sched::ExecutionState::InFlight(current)
    );
    assert_eq!(
        s.complete(d, 2 * MS, RunState::Runnable, 2 * MS),
        Err(Error::Stale)
    );
    assert_eq!(s.active(0), Some(resumed));
    assert_eq!(s.active(src), None);
    for peer in peers {
        assert_eq!(s.active(usize::from(peer.cpu)), Some(peer));
        s.complete(peer, 3 * MS, RunState::Blocked, 3 * MS).unwrap();
    }
    placement.stop_execution(current, |_| Ok(())).unwrap();
    s.complete(resumed, 6 * MS, RunState::Runnable, 8 * MS)
        .unwrap();
    assert_eq!(s.dispatch(0, after, 8 * MS, MS), Ok(None));
    assert_eq!(s.thread_cpu_ns(t.key), Ok(t.budget_ns));
    let observed = s
        .group_scheduling_snapshot(t.group, 8 * MS)
        .unwrap()
        .summarize();
    assert_eq!(observed.cumulative_actual_ns, Some(t.budget_ns));
    assert_eq!(observed.active_cpus, 0);
}

#[test]
fn single_cpu_zero_drain_retains_debt_and_closes_new_admission() {
    drain([0]);
}

#[test]
fn sparse_pair_drain_moves_to_zero_once() {
    drain([0, 1 << 39]);
}

#[test]
fn sparse_four_cpu_drain_moves_to_zero_once() {
    drain([0, 0x100, 1 << 32, 1 << 39]);
}

#[test]
fn revoked_target_cannot_receive_the_stopped_context_or_its_promise() {
    let (mut top, zero, other) = pair();
    let slots = [zero, other];
    let before = layout(&top, slots);
    let source = owner(other);
    let mut placement = sched::TaskPlacement::new(source, &top, REQ).unwrap();
    let mut s = Scheduler::new();
    let t = spec(source, 1, before.business_mask);
    s.register_group(t.group).unwrap();
    s.admit(t, before, 0).unwrap();
    let target = sched::TargetReservation {
        cpu: zero,
        receipt: FIRST,
    };
    let migration = placement.begin_migration(target, &top, REQ).unwrap();
    let mut denied = |top: &CpuTopology<2>, slots| {
        let current = layout(top, slots);
        assert_eq!(current.healthy_mask, 0b10);
        let mut new = t;
        new.key.id += 1;
        new.cpu = 0;
        assert_eq!(s.prepare_admission(new, current, 0), Err(Error::Auth));
        assert_eq!(s.relocate(t.key, 0, current, 0), Err(Error::Auth));
        assert_eq!(
            placement.commit_migration(migration, top, REQ),
            Err(sched::Error::Ineligible)
        );
        assert_eq!(placement.owner(), source);
        assert_eq!(s.committed_ns(0), 0);
        assert_eq!(s.committed_ns(1), t.budget_ns);
    };
    top.begin_drain(zero).unwrap();
    denied(&top, slots);
    top.mark_suspect(zero).unwrap();
    denied(&top, slots);
    top.quarantine(zero).unwrap();
    denied(&top, slots);
    let incident = Incident {
        boot_epoch: FIRST,
        sequence: FIRST,
    };
    let mut impact = Impact::<1>::capture(incident, Fault::Cpu(zero), &[]).unwrap();
    impact.confirm_physical_stop(incident, zero).unwrap();
    impact.seal_cpu_census(incident, zero, &[]).unwrap();
    top.retire(&impact.cpu_retirement().unwrap(), true).unwrap();
    denied(&top, slots);

    // Reusing the same ID and slot cannot validate the old target receipt.
    let replacement = top.discover(zero.id(), 1).unwrap();
    let slots = [replacement, other];
    denied(&top, slots);
    top.qualify(qualification(replacement)).unwrap();
    assert_eq!(layout(&top, slots).healthy_mask, 0b11);
    assert_eq!(
        placement.commit_migration(migration, &top, REQ),
        Err(sched::Error::Ineligible)
    );
    let returned = placement
        .cancel_migration(migration, |m| {
            assert_eq!(m.target, target);
            Ok(())
        })
        .unwrap();
    assert!(placement.permits_dispatch(returned, &top, REQ));
    assert_eq!(
        placement.commit_migration(migration, &top, REQ),
        Err(sched::Error::Stale)
    );
    let d = s.dispatch(1, layout(&top, slots), 0, MS).unwrap().unwrap();
    assert_eq!(d.thread, t.key);
    s.complete(d, MS, RunState::Runnable, MS).unwrap();
}
