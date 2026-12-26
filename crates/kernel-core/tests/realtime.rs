//! R1.2 soft prototype. Integer nanoseconds, non-dense CPU ids, no controller.
#![cfg(feature = "v0303-realtime")]

use core::num::NonZeroU64 as Nz;
use cyxia_contracts::{Generation, TaskId, TimeNs};
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{Cadence, GrantKey, GrantRegistry, Interval},
        scheduling::{Error as PlacementError, Owner, realtime::*},
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::{CpuRef, CpuTopology, Qualification},
    },
};

const ONE: Nz = Nz::MIN;
const HZ: Nz = Nz::new(1_000_000_000).unwrap();
fn at(t: u64) -> Instant {
    Instant {
        timebase: ONE,
        time: TimeNs(t),
    }
}

fn topology() -> (CpuTopology<3>, [CpuRef; 3]) {
    let mut topology = CpuTopology::new(0, ONE);
    let cpus = [0, 75, 2].map(|id| {
        let cpu = topology.discover(id, 0).unwrap();
        topology
            .qualify(Qualification {
                cpu,
                protection_verified: true,
                clock_verified: true,
                resources_reserved: true,
                code_ack: ONE,
            })
            .unwrap();
        cpu
    });
    (topology, cpus)
}

fn node(id: u32, cpu: CpuRef, predecessors: u64) -> Node {
    Node {
        owner: Owner {
            task: TaskId::new(id).unwrap(),
            task_generation: Generation::new(1).unwrap(),
            cpu,
            owner_epoch: ONE,
        },
        predecessors,
        priority: id as u8,
        budget_ns: 10,
        supply: 0..100,
    }
}

fn plan<const N: usize>(nodes: [Node; N]) -> Contract<N> {
    Contract {
        grant: GrantKey {
            boot_epoch: ONE,
            config_epoch: ONE,
            authority_epoch: ONE,
            grant: Identity {
                id: 8,
                generation: 1,
            },
        },
        cadence: Cadence {
            timebase: ONE,
            anchor_ns: 100,
            period_ns: Nz::new(100).unwrap(),
        },
        deadline_ns: 100,
        jitter_ns: 5,
        budget_ns: 10 * N as u64,
        max_leases: 8,
        tail_per_lease_ns: 1,
        stop_reserve_ns: 8,
        code_generation: ONE,
        counter_generation: ONE,
        frequency_hz: HZ,
        model: if N == 1 {
            Model::Serial
        } else {
            Model::Parallel { width: 2 }
        },
        nodes,
    }
}

fn start<const N: usize>(p: Contract<N>, t: &CpuTopology<3>) -> Task<N> {
    let mut task = Task::admit(p, t, &mut GrantRegistry::<1>::new(ONE), |_| true).unwrap();
    task.release(at(100)).unwrap();
    task
}

fn interval(cpu: CpuRef, start: u64, end: u64, charge: u64) -> Interval {
    let sample = |ticks| ExecutionSample {
        cpu,
        counter_generation: ONE,
        ticks,
    };
    Interval {
        start: at(start),
        end: at(end),
        execution: Some(ExecutionTime::measure(sample(start), sample(start + charge), HZ).unwrap()),
    }
}

#[test]
fn contract_checks_identity_graph_capacity_and_authority_before_registration() {
    let (top, [a, b, _]) = topology();
    let good = plan([node(1, a, 0), node(2, b, 1)]);
    let mut reg = GrantRegistry::<1>::new(ONE);
    for i in 0..14 {
        let mut p = good.clone();
        match i {
            0 => p.deadline_ns = 0,
            1 => p.deadline_ns = 101,
            2 => p.model = Model::Serial,
            3 => p.model = Model::Parallel { width: 1 },
            4 => p.nodes[0].predecessors = 2,
            5 => p.nodes[1].predecessors = 4,
            6 => p.nodes[1].owner.task = p.nodes[0].owner.task,
            7 => p.nodes[0].budget_ns = u64::MAX,
            8 => p.stop_reserve_ns -= 1,
            9 => p.nodes[1].supply = 50..50,
            10 => p.cadence.anchor_ns = u64::MAX,
            11 => p.model = Model::Parallel { width: 0 },
            12 => p.model = Model::Parallel { width: usize::MAX },
            _ => p.code_generation = Nz::new(2).unwrap(),
        }
        assert!(
            Task::admit(p, &top, &mut reg, |_| true).is_err(),
            "case {i}"
        );
    }
    assert!(Task::admit(good.clone(), &top, &mut reg, |_| false).is_err());
    let _owner = Task::admit(good.clone(), &top, &mut reg, |_| true).unwrap();
    assert!(Task::admit(good, &top, &mut reg, |_| true).is_err());
}

#[test]
fn fixed_mapping_and_predecessor_phase_can_each_make_a_graph_impossible() {
    let (_, [a, b, _]) = topology();
    let mut p = plan([node(1, a, 0), node(2, a, 0), node(3, b, 0)]);
    p.deadline_ns = 35;
    p.jitter_ns = 0;
    p.budget_ns = 50;
    for (n, cost) in p.nodes.iter_mut().zip([20, 20, 10]) {
        n.budget_ns = cost;
        n.supply = 0..35;
    }
    assert!(p.analyze().is_err()); // W=50, L=20, but 40 on CPU0.
    let mut p = plan([node(1, a, 0), node(2, b, 1)]);
    p.nodes[0].supply = 50..100;
    p.nodes[1].supply = 0..50;
    assert!(p.analyze().is_err()); // B's supply has already passed.
    p.nodes[1].supply = 60..100;
    let bounds = p.analyze().unwrap();
    assert_eq!((bounds.work_ns, bounds.critical_path_ns), (20, 20));
}

#[test]
fn overlapping_supply_is_counted_once_before_grant_registration() {
    let (top, [a, b, _]) = topology();
    let mut p = plan([node(1, a, 0), node(2, a, 0), node(3, b, 0)]);
    p.nodes[0].supply = 20..30;
    p.nodes[1].supply = 20..30;
    p.nodes[2].supply = 20..30;
    let mut registry = GrantRegistry::<1>::new(ONE);
    assert_eq!(p.analyze(), Err(Error::Supply));
    assert!(matches!(
        Task::admit(p.clone(), &top, &mut registry, |_| true),
        Err(Error::Supply)
    ));
    // Touching intervals are disjoint. A concurrent reservation on another
    // physical CPU is independent. The failed admission consumed no grant.
    p.nodes[1].supply = 30..40;
    Task::admit(p, &top, &mut registry, |_| true).unwrap();
}

#[test]
fn interval_demand_includes_jitter_predecessors_and_descendant_deadlines() {
    let (_, [a, b, _]) = topology();
    // Each of three 10 ns nodes fits individually and each pair fits, yet
    // all three must run on CPU 75 within [5,34). Ignore a wider fourth node.
    let mut p = plan([node(1, b, 0), node(2, b, 0), node(3, b, 0), node(4, b, 0)]);
    p.nodes[0].supply = 0..25;
    p.nodes[1].supply = 2..30;
    p.nodes[2].supply = 9..34;
    assert_eq!(p.analyze(), Err(Error::Supply));
    p.nodes[2].supply.end = 35;
    p.analyze().unwrap();

    // The parent on CPU 0 releases both independent successors no earlier
    // than t=15. Their join requires both completed at t=34 at the latest.
    let mut p = plan([node(1, a, 0), node(2, b, 1), node(3, b, 1), node(4, a, 6)]);
    p.nodes[3].supply.end = 44;
    assert_eq!(p.analyze(), Err(Error::Supply));
    p.nodes[3].supply.end = 45;
    p.analyze().unwrap();
}

#[test]
fn parallel_width_also_caps_the_combined_interval_across_distinct_cpus() {
    let (_, [a, b, c]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0), node(3, c, 0)]);
    for n in &mut p.nodes {
        n.supply = 60..74;
    }
    assert_eq!(p.analyze(), Err(Error::Supply));
    p.model = Model::Parallel { width: 3 };
    p.analyze().unwrap();
}

#[test]
fn width_counts_work_forced_into_a_subwindow_of_a_longer_node() {
    let (_, [a, b, c]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0), node(3, c, 0)]);
    // Two 5 ns nodes already occupy both permits throughout [25,30).
    // The wider node can consume at most 10 ns outside that interval.
    p.nodes[0].supply = 20..35;
    p.nodes[0].budget_ns = 11;
    for n in &mut p.nodes[1..] {
        n.supply = 25..30;
        n.budget_ns = 5;
    }
    assert_eq!(p.analyze(), Err(Error::Supply));
    p.nodes[0].budget_ns = 10;
    p.analyze().unwrap();
}

#[test]
fn fixed_deployment_requires_matching_clock_and_worker_capacity_before_registration() {
    let (top, [a, b, c]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0), node(3, a, 0)]);
    for node in &mut p.nodes {
        node.budget_ns = 4;
        node.supply = 20..30;
    }
    p.budget_ns = 12;
    p.analyze().unwrap();
    let workers = [
        WorkerWindow {
            cpu: a,
            supply: 20..30,
            normal_ns: 8,
        },
        WorkerWindow {
            cpu: b,
            supply: 20..30,
            normal_ns: 4,
        },
    ];
    let mut registry = GrantRegistry::<1>::new(ONE);
    let two = Nz::new(2).unwrap();
    for case in 0..17 {
        let mut slots = workers.clone();
        let mut deployment = SoftDeployment {
            grant: p.grant,
            model: p.model,
            cadence: p.cadence,
            topology_epoch: top.epoch(),
            code_generation: ONE,
            counter_generation: ONE,
            frequency_hz: HZ,
            workers: &[],
        };
        match case {
            0 => deployment.model = Model::Serial,
            1 => deployment.grant.authority_epoch = two,
            2 => deployment.cadence.timebase = two,
            3 => deployment.cadence.anchor_ns += 1,
            4 => deployment.code_generation = two,
            5 => deployment.topology_epoch = ONE,
            6 => deployment.counter_generation = two,
            7 => deployment.frequency_hz = two,
            8 => slots[0].normal_ns = 6, // 8 required, despite 10 ns wall
            9 => slots[0].supply = 21..31,
            10 => slots[1].cpu = c,
            11 => slots[1].cpu = a,
            12 => slots[0].cpu = CpuRef::new(a.id(), a.generation().checked_add(1).unwrap()),
            13 => slots[0].normal_ns = 11,
            14 => deployment.cadence.period_ns = two,
            _ => {}
        }
        deployment.workers = if case == 15 { &slots[..1] } else { &slots };
        let admitted = Task::admit_soft(p.clone(), &top, &mut registry, &deployment);
        if case < 16 {
            assert!(matches!(admitted, Err(Error::Authority)), "case {case}");
        } else {
            admitted.unwrap();
        }
    }
}

#[test]
fn changed_worker_supply_fences_the_entire_graph_before_local_entry() {
    let (mut top, [a, b, _]) = topology();
    let mut task = start(plan([node(1, a, 0), node(2, b, 0)]), &top);
    let local = task.issue(a, at(100), 10).unwrap();
    let remote = task.issue(b, at(100), 10).unwrap();
    let run = task.enter(remote, b, at(101), &top).unwrap();
    top.begin_drain(b).unwrap();
    assert_eq!(task.enter(local, a, at(102), &top), Err(Error::Ineligible));
    assert_eq!(task.state(), State::Stopping);
    assert_eq!(
        task.pending(),
        Pending {
            tickets: 1,
            running: 2
        }
    );
    assert_eq!(task.budget().held_ns, 20);
    task.cancel(local, |unused| unused == local).unwrap();
    assert_eq!(task.budget().held_ns, 10);
    assert_eq!(task.state(), State::Stopping);
    task.settle(
        run,
        interval(b, 101, 105, 4),
        Exit::Published(2),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.budget().held_ns, 0);
    assert_eq!(task.budget().consumed_ns, 4);
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.output(remote.job(), 1), None);
}

#[test]
fn serial_preemption_wait_and_skipped_periods_never_refresh_the_old_job() {
    let (top, [a, b, _]) = topology();
    let mut task = start(plan([node(1, a, 0)]), &top);
    assert!(task.issue(b, at(101), 10).is_err());
    let first = task.issue(a, at(101), 5).unwrap();
    let run = task.enter(first, a, at(102), &top).unwrap();
    task.settle(run, interval(a, 102, 106, 3), Exit::Preempted, |_| Ok(()))
        .unwrap();
    assert_eq!(task.budget().available_ns(), 7);
    assert!(task.release(at(108)).is_err());
    assert!(task.enter(first, a, at(110), &top).is_err());
    let second = task.issue(a, at(180), 10).unwrap();
    assert_eq!(second.reserved_ns(), 7);
    assert_eq!(second.job(), first.job());
    let run = task.enter(second, a, at(181), &top).unwrap();
    assert_eq!(task.deadline(), Some(at(200)));
    task.settle(run, interval(a, 181, 200, 7), Exit::Published(42), |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(task.state(), State::Complete(Verdict::OnTime));
    assert_eq!(task.budget().consumed_ns, 10);
    let job = task.release(at(200)).unwrap();
    assert_ne!(first.job(), job);
    assert_eq!(task.budget().available_ns(), 10);
    assert_eq!(task.deadline(), Some(at(300)));
    assert!(task.release(at(301)).is_err());
    assert_eq!(task.deadline(), Some(at(300)));
    assert!(task.issue(a, at(302), 1).is_err());
}

#[test]
fn fork_join_visibility_replay_and_parallel_charge_conservation() {
    let (top, [a, b, c]) = topology();
    let mut task = start(plan([node(1, a, 0), node(2, b, 0), node(3, c, 3)]), &top);
    let left = task.issue(a, at(100), 10).unwrap();
    let right = task.issue(b, at(100), 10).unwrap();
    assert_eq!(
        (task.budget().held_ns, task.budget().available_ns()),
        (20, 10)
    );
    assert!(task.issue(c, at(100), 10).is_err());
    let x = task.enter(left, a, at(101), &top).unwrap();
    let y = task.enter(right, b, at(101), &top).unwrap();
    assert!(task.enter(left, a, at(101), &top).is_err());
    task.settle(y, interval(b, 101, 107, 6), Exit::Published(17), |_| Ok(()))
        .unwrap();
    assert!(task.issue(c, at(107), 10).is_err());
    assert!(
        task.settle(y, interval(b, 101, 107, 6), Exit::Published(99), |_| Ok(()))
            .is_err()
    );
    task.settle(x, interval(a, 101, 107, 6), Exit::Published(25), |_| Ok(()))
        .unwrap();
    assert_eq!((task.budget().consumed_ns, task.budget().held_ns), (12, 0));
    let join = task.issue(c, at(108), 10).unwrap();
    assert_eq!(
        task.input(join, 0).unwrap() + task.input(join, 1).unwrap(),
        42
    );
    assert!(task.input(join, 2).is_err());
    let run = task.enter(join, c, at(108), &top).unwrap();
    task.settle(run, interval(c, 108, 109, 1), Exit::Published(42), |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(task.state(), State::Complete(Verdict::OnTime));
    assert_eq!(task.output(join.job(), 2), Some(42));
    assert_eq!(task.budget().available_ns(), 17);
    assert_eq!(task.actual_ns(), 13);
}

#[test]
fn close_covers_pending_entry_and_running_even_with_partial_ack() {
    let (top, [a, b, _]) = topology();
    let mut task = start(plan([node(1, a, 0), node(2, b, 0)]), &top);
    let first = task.issue(a, at(100), 10).unwrap();
    let second = task.issue(b, at(100), 10).unwrap();
    let run = task.enter(first, a, at(100), &top).unwrap();
    let pending = task.close();
    assert_eq!((pending.tickets, pending.running), (2, 1));
    assert!(task.enter(second, b, at(101), &top).is_err());
    assert!(task.cancel(second, |_| false).is_err());
    assert!(
        task.settle(run, interval(a, 100, 104, 3), Exit::Failed, |_| Err(
            PlacementError::Unproven
        ))
        .is_err()
    );
    assert_eq!(task.budget().held_ns, 20);
    assert!(task.release(at(200)).is_err());
    task.cancel(second, |_| true).unwrap();
    assert_eq!(task.budget().held_ns, 10);
    assert_eq!(task.state(), State::Stopping);
    task.settle(
        run,
        interval(a, 100, 104, 3),
        Exit::Published(5),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.output(first.job(), 0), None);
    assert_eq!(task.budget().consumed_ns, 3);
    assert_eq!(task.budget().held_ns, 0);
}

#[test]
fn wrong_clock_or_missing_measurement_preserves_the_entire_lease_until_reconciled() {
    let (top, [a, b, _]) = topology();
    for fault in 0..7 {
        let mut task = start(plan([node(1, a, 0)]), &top);
        let ticket = task.issue(a, at(100), 10).unwrap();
        let run = task.enter(ticket, a, at(101), &top).unwrap();
        let mut bad = interval(a, 101, 108, 5);
        match fault {
            0 => bad.execution = None,
            1 => bad.start = at(100),
            2 => bad.end.timebase = Nz::new(2).unwrap(),
            3 => bad = interval(b, 101, 108, 2),
            4 => bad = interval(a, 101, 108, 8),
            5 => bad = interval(a, 101, 108, 0),
            _ => {
                let good = bad.execution.unwrap();
                bad.execution = Some(
                    ExecutionTime::measure(
                        good.start_sample(),
                        good.end_sample(),
                        Nz::new(999_999_999).unwrap(),
                    )
                    .unwrap(),
                );
            }
        }
        assert!(
            task.settle(run, bad, Exit::Published(42), |_| Ok(()))
                .is_err()
        );
        assert_eq!(task.state(), State::Stopping);
        assert_eq!(task.budget().held_ns, 10);
        assert!(task.issue(a, at(110), 10).is_err());
        task.settle(run, interval(a, 101, 108, 5), Exit::Failed, |_| Ok(()))
            .unwrap();
        assert_eq!(task.state(), State::Failed);
        assert_eq!(task.actual_ns(), 5);
    }
}

#[test]
fn deadline_guard_is_not_a_miss_and_does_not_restore_side_effects() {
    let (top, [a, _, _]) = topology();
    for (end, expected) in [
        (199, Verdict::OnTime),
        (200, Verdict::OnTime),
        (201, Verdict::Miss),
    ] {
        let mut task = start(plan([node(1, a, 0)]), &top);
        let ticket = task.issue(a, at(100), 10).unwrap();
        let run = task.enter(ticket, a, at(101), &top).unwrap();
        assert!(task.check_deadline(at(200)).is_err());
        assert_eq!(task.state(), State::Stopping);
        assert_eq!(task.budget().held_ns, 10);
        task.settle(
            run,
            interval(a, 101, end, 4),
            Exit::Published(1),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(task.state(), State::Complete(expected));
        assert_eq!(
            task.output(ticket.job(), 0).is_some(),
            expected == Verdict::OnTime
        );
    }
    assert_eq!(verdict(at(200), at(199), at(201)), Verdict::Unknown);
    assert_eq!(verdict(at(200), at(199), at(200)), Verdict::OnTime);
    assert_eq!(verdict(at(200), at(201), at(202)), Verdict::Miss);
    assert_eq!(verdict(at(200), at(201), at(200)), Verdict::Unknown);
}

#[test]
fn maximum_parallelism_and_one_unfinished_job_are_independent() {
    let (top, [a, b, c]) = topology();
    let mut task = start(plan([node(1, a, 0), node(2, b, 0), node(3, c, 0)]), &top);
    let first = task.issue(a, at(100), 10).unwrap();
    task.issue(b, at(100), 10).unwrap();
    assert!(task.issue(c, at(100), 10).is_err());
    assert_eq!(task.budget().held_ns, 20);
    task.cancel(first, |_| true).unwrap();
    task.issue(c, at(100), 10).unwrap();
    assert!(task.cancel(first, |_| true).is_err());
    assert!(task.release(at(200)).is_err());
    assert_eq!(task.budget().held_ns, 20);
}

#[test]
fn tails_are_cumulative_and_violations_do_not_truncate_physical_debit() {
    let (top, [a, _, _]) = topology();
    let mut task = start(plan([node(1, a, 0)]), &top);
    for (t, cost) in [(100, 3), (105, 3), (110, 12)] {
        let ticket = task.issue(a, at(t), 2).unwrap();
        let run = task.enter(ticket, a, at(t), &top).unwrap();
        task.settle(run, interval(a, t, t + cost, cost), Exit::Preempted, |_| {
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(task.actual_ns(), 18);
    assert_eq!(task.budget().consumed_ns, 6);
    assert_eq!(task.state(), State::Failed);
    assert!(task.issue(a, at(123), 2).is_err());
    assert!(task.release(at(200)).is_err());
}

#[test]
fn priority_ties_use_index_and_requalification_cannot_retarget_an_issued_ticket() {
    let (mut top, [a, b, _]) = topology();
    let mut p = plan([node(1, a, 0), node(2, a, 0), node(3, a, 0), node(4, b, 0)]);
    p.nodes[1].priority = 3;
    let mut task = start(p, &top);
    let ticket = task.issue(a, at(100), 2).unwrap();
    assert_eq!(ticket.node(), 1);
    assert!(task.issue(a, at(100), 2).is_err());
    assert!(task.enter(ticket, b, at(100), &top).is_err());
    top.begin_drain(a).unwrap();
    assert!(task.enter(ticket, a, at(100), &top).is_err());
    assert_eq!(task.pending().tickets, 2);
    task.cancel(ticket, |t| t == ticket).unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.budget().held_ns, 0);
}

#[test]
fn missed_phases_do_not_trigger_replay_and_lease_count_is_finite() {
    let (top, [a, _, _]) = topology();
    let mut p = plan([node(1, a, 0)]);
    p.max_leases = 1;
    let mut task = Task::admit(p, &top, &mut GrantRegistry::<1>::new(ONE), |_| true).unwrap();
    assert!(task.release(at(99)).is_err());
    assert!(task.release(at(106)).is_err());
    assert_eq!(task.release(at(405)).unwrap().sequence.get(), 4);
    assert_eq!(task.missed_releases(), 3);
    assert_eq!(task.deadline(), Some(at(500)));
    let ticket = task.issue(a, at(405), 10).unwrap();
    let run = task.enter(ticket, a, at(405), &top).unwrap();
    task.settle(run, interval(a, 405, 410, 4), Exit::Preempted, |_| Ok(()))
        .unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.budget().available_ns(), 6);
}

#[test]
fn a_later_cpu_interval_cannot_replay_the_counter_from_an_earlier_node() {
    let (top, [a, b, _]) = topology();
    let mut task = start(plan([node(1, a, 0), node(2, a, 1), node(3, b, 2)]), &top);
    let t = task.issue(a, at(100), 10).unwrap();
    let first = task.enter(t, a, at(100), &top).unwrap();
    let old = interval(a, 100, 105, 5);
    task.settle(first, old, Exit::Published(3), |_| Ok(()))
        .unwrap();
    let t = task.issue(a, at(110), 10).unwrap();
    let run = task.enter(t, a, at(110), &top).unwrap();
    let replay = Interval {
        start: at(110),
        end: at(115),
        ..old
    };
    assert!(
        task.settle(run, replay, Exit::Published(5), |_| Ok(()))
            .is_err()
    );
    assert_eq!(task.state(), State::Stopping);
    assert_eq!(task.budget().held_ns, 10);
}

#[test]
fn revoking_future_work_does_not_erase_an_already_sealed_output() {
    let (top, [a, _, _]) = topology();
    let mut task = start(plan([node(1, a, 0)]), &top);
    let ticket = task.issue(a, at(100), 10).unwrap();
    let run = task.enter(ticket, a, at(100), &top).unwrap();
    task.settle(
        run,
        interval(a, 100, 105, 5),
        Exit::Published(3),
        |_| Ok(()),
    )
    .unwrap();
    task.close();
    assert!(task.release(at(200)).is_err());
    assert_eq!(task.output(ticket.job(), 0), Some(3));
    assert_eq!(task.state(), State::Complete(Verdict::OnTime));
}

#[test]
fn stop_reserve_does_not_buy_a_successful_completion_beyond_the_lease() {
    let (top, [a, _, _]) = topology();
    let mut task = start(plan([node(1, a, 0)]), &top);
    let ticket = task.issue(a, at(100), 10).unwrap();
    let run = task.enter(ticket, a, at(100), &top).unwrap();
    task.settle(run, interval(a, 100, 111, 11), Exit::Published(1), |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(task.actual_ns(), 11);
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.output(ticket.job(), 0), None);
}

#[test]
fn existing_and_realtime_grants_share_the_same_registry_in_both_orders() {
    use cyxia_kernel_core::v0302::budget::Limit;
    let (top, [a, _, _]) = topology();
    let p = plan([node(1, a, 0)]);
    let ordinary = |reg: &mut GrantRegistry<2>| {
        reg.register::<0, 1, 0>(
            p.grant,
            ONE,
            p.cadence,
            Limit {
                cpu_ns: 10,
                parallel: 1,
            },
            Limit {
                cpu_ns: 0,
                parallel: 0,
            },
            at(100),
        )
    };
    let mut reg = GrantRegistry::<2>::new(ONE);
    ordinary(&mut reg).unwrap();
    assert!(Task::admit(p.clone(), &top, &mut reg, |_| true).is_err());
    let mut reg = GrantRegistry::<2>::new(ONE);
    Task::admit(p.clone(), &top, &mut reg, |_| true).unwrap();
    assert!(ordinary(&mut reg).is_err());
}

#[test]
fn expired_unentered_node_fences_other_cpus_and_keeps_old_window_debts() {
    let (top, [a, b, c]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0), node(3, c, 0)]);
    p.model = Model::Parallel { width: 3 };
    p.nodes[0].supply.end = 20;
    let mut task = start(p, &top);
    let pending = task.issue(a, at(100), 10).unwrap();
    let remote = task.issue(b, at(100), 10).unwrap();
    let run = task.enter(remote, b, at(101), &top).unwrap();
    assert_eq!(task.issue(c, at(120), 10), Err(Error::Supply));
    assert_eq!(task.state(), State::Stopping);
    assert_eq!(
        task.pending(),
        Pending {
            tickets: 1,
            running: 2
        }
    );
    for boundary in [200, 300, 400] {
        assert_eq!(task.release(at(boundary)), Err(Error::Busy));
        assert_eq!(task.budget().held_ns, 20);
    }
    task.cancel(pending, |t| t == pending).unwrap();
    assert_eq!(task.budget().held_ns, 10);
    assert_eq!(task.cancel(pending, |_| true), Err(Error::Stale));
    task.settle(
        run,
        interval(b, 101, 125, 6),
        Exit::Published(4),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.budget().held_ns, 0);
    assert_eq!(task.actual_ns(), 6);
    assert_eq!(task.output(remote.job(), 1), None);
    assert_eq!(task.release(at(500)), Err(Error::Busy));
}

#[test]
fn preemption_or_late_predecessor_cannot_reopen_a_spent_node_window() {
    let (top, [a, b, _]) = topology();
    for preempted in [true, false] {
        let mut p = plan([node(1, a, 0), node(2, b, 1)]);
        p.nodes[if preempted { 0 } else { 1 }].supply.end = 30;
        let mut task = start(p, &top);
        let ticket = task.issue(a, at(100), 10).unwrap();
        let run = task.enter(ticket, a, at(100), &top).unwrap();
        let exit = if preempted {
            Exit::Preempted
        } else {
            Exit::Published(3)
        };
        task.settle(run, interval(a, 100, 130, 4), exit, |_| Ok(()))
            .unwrap();
        assert_eq!(task.state(), State::Failed);
        assert_eq!(task.budget().consumed_ns, 4);
        assert_eq!(task.output(ticket.job(), 0), None);
    }
}

#[test]
fn pending_stop_at_a_shorter_window_holds_dispatch_until_a_sealed_return() {
    let (top, [a, b, _]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0)]);
    p.nodes[0].supply.end = 20;
    let mut task = start(p, &top);
    let local = task.issue(a, at(100), 10).unwrap();
    let run = task.enter(local, a, at(100), &top).unwrap();
    assert_eq!(task.issue(b, at(121), 10), Err(Error::Busy));
    assert_eq!(task.budget().held_ns, 10);
    // The stop arrived late. Its exact sealed endpoint is inclusive.
    task.settle(
        run,
        interval(a, 100, 120, 5),
        Exit::Published(3),
        |_| Ok(()),
    )
    .unwrap();
    let next = task.issue(b, at(122), 10).unwrap();
    let run = task.enter(next, b, at(122), &top).unwrap();
    task.settle(
        run,
        interval(b, 122, 126, 4),
        Exit::Published(4),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.output(next.job(), 1), Some(4));
    assert_eq!(task.actual_ns(), 9);
}

#[test]
fn a_pending_window_stop_cannot_defer_a_topology_revocation() {
    let (mut top, [a, b, _]) = topology();
    let mut p = plan([node(1, a, 0), node(2, b, 0)]);
    p.nodes[0].supply.end = 20;
    let mut task = start(p, &top);
    let first = task.issue(a, at(100), 10).unwrap();
    let next = task.issue(b, at(100), 10).unwrap();
    let run = task.enter(first, a, at(101), &top).unwrap();
    assert_eq!(task.enter(next, b, at(120), &top), Err(Error::Busy));
    assert_eq!(task.budget().held_ns, 20);
    top.begin_drain(a).unwrap();
    assert_eq!(task.enter(next, b, at(121), &top), Err(Error::Ineligible));
    assert_eq!(task.state(), State::Stopping);
    task.settle(
        run,
        interval(a, 101, 119, 5),
        Exit::Published(3),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.budget().held_ns, 10);
    task.cancel(next, |t| t == next).unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.actual_ns(), 5);
    assert_eq!(task.output(first.job(), 0), None);
}

#[test]
fn a_short_supply_window_bounds_entry_timer_and_result() {
    let (top, [a, _, _]) = topology();
    let mut p = plan([node(1, a, 0)]);
    p.nodes[0].supply = 20..40;
    let mut task = start(p, &top);
    assert_eq!(task.issue(a, at(119), 10), Err(Error::NotDue));
    let ticket = task.issue(a, at(120), 10).unwrap();
    let run = task.enter(ticket, a, at(120), &top).unwrap();
    assert_eq!(run.stop_at(), at(140));
    task.settle(
        run,
        interval(a, 120, 141, 4),
        Exit::Published(9),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.actual_ns(), 4);
}

#[test]
fn bounded_graph_checks_all_64_bits_and_rejects_oversized_input() {
    let (top, [a, b, _]) = topology();
    let make = |i: usize| {
        let mut n = node(i as u32 + 1, if i.is_multiple_of(2) { a } else { b }, 0);
        n.budget_ns = 1;
        n
    };
    let mut p = plan::<64>(core::array::from_fn(make));
    p.budget_ns = 64;
    p.max_leases = 64;
    p.stop_reserve_ns = 64;
    for i in 0..63 {
        p.nodes[i].predecessors = 1u64 << (i + 1);
    }
    assert_eq!(p.analyze().unwrap().critical_path_ns, 64);
    let mut task = start(p, &top);
    let t = task.issue(b, at(100), 1).unwrap();
    assert_eq!(t.node(), 63);
    assert_eq!(task.close().tickets, 1 << 63);
    task.cancel(t, |_| true).unwrap();
    assert_eq!(task.state(), State::Failed);
    assert_eq!(plan([]).analyze(), Err(Error::Invalid));
    assert_eq!(
        plan::<65>(core::array::from_fn(make)).analyze(),
        Err(Error::Invalid)
    );
}

#[test]
fn a_fragmented_fixed_job_must_still_have_one_lease_per_waiting_node() {
    let (top, [a, b, c]) = topology();
    for preempted in [false, true] {
        for enough in [false, true] {
            let mut p = plan([node(1, a, 0), node(2, b, 0), node(3, c, 3)]);
            p.max_leases = if enough { 4 } else { 3 };
            let mut task = start(p, &top);
            let first = task.issue(a, at(100), 10).unwrap();
            let remote = task.issue(b, at(100), 10).unwrap();
            let run = task.enter(remote, b, at(100), &top).unwrap();
            // Return the older serial after its peer started. The owner must
            // use total issuances, not the serial of this one reply.
            if preempted {
                let local = task.enter(first, a, at(100), &top).unwrap();
                task.settle(local, interval(a, 100, 102, 2), Exit::Preempted, |_| Ok(()))
                    .unwrap();
            } else {
                task.cancel(first, |t| t == first).unwrap();
            }
            let spent = if preempted { 2 } else { 0 };
            assert_eq!(task.budget().consumed_ns, spent);
            assert_eq!(task.budget().held_ns, 10);
            assert_eq!(
                task.pending(),
                Pending {
                    tickets: 0,
                    running: 2
                }
            );
            assert_eq!(task.cancel(first, |_| true), Err(Error::Stale));
            if !enough {
                assert_eq!(task.state(), State::Stopping);
                assert_eq!(task.issue(a, at(103), 8), Err(Error::Closed));
                assert_eq!(task.budget().held_ns, 10);
                task.settle(
                    run,
                    interval(b, 100, 104, 4),
                    Exit::Published(2),
                    |_| Ok(()),
                )
                .unwrap();
                assert_eq!(task.state(), State::Failed);
                assert_eq!(task.budget().held_ns, 0);
                assert_eq!(task.actual_ns(), u128::from(spent + 4));
                assert_eq!(task.output(first.job(), 1), None);
                assert!(task.release(at(200)).is_err());
                continue;
            }
            assert_eq!(task.state(), State::Active);
            let retry = task.issue(a, at(103), 10).unwrap();
            assert_eq!(retry.job(), first.job());
            assert_eq!(retry.reserved_ns(), 10 - spent);
            let local = task.enter(retry, a, at(103), &top).unwrap();
            task.settle(
                run,
                interval(b, 100, 104, 4),
                Exit::Published(2),
                |_| Ok(()),
            )
            .unwrap();
            task.settle(local, interval(a, 103, 106, 3), Exit::Published(1), |_| {
                Ok(())
            })
            .unwrap();
            let join = task.issue(c, at(106), 10).unwrap();
            assert_eq!(join.serial(), 4);
            let sum = task.input(join, 0).unwrap() + task.input(join, 1).unwrap();
            let last = task.enter(join, c, at(106), &top).unwrap();
            task.settle(last, interval(c, 106, 108, 2), Exit::Published(sum), |_| {
                Ok(())
            })
            .unwrap();
            assert_eq!(task.output(first.job(), 2), Some(3));
            assert_eq!(task.state(), State::Complete(Verdict::OnTime));
            assert_eq!(task.budget().held_ns, 0);
            assert_eq!(task.actual_ns(), u128::from(spent + 9));
        }
    }
}
