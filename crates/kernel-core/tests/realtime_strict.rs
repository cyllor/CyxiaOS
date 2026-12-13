//! R1.2 §7.2. Synthetic protected owner inputs, not target timing evidence.
#![cfg(feature = "v0303-realtime-trial")]
use core::num::{NonZeroU16, NonZeroU64 as Nz};
use cyxia_contracts::{Generation, TaskId, TimeNs};
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{Cadence, GrantKey, GrantRegistry, Interval},
        scheduling::{
            Owner,
            realtime::{Contract, Exit, Model, Node, strict::*},
        },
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
fn setup<const N: usize>() -> (CpuTopology<2>, Profile<N>) {
    let mut top = CpuTopology::<2>::new(0, ONE);
    let cpu = top.discover(75, 0).unwrap();
    top.qualify(Qualification {
        cpu,
        protection_verified: true,
        clock_verified: true,
        resources_reserved: true,
        code_ack: ONE,
    })
    .unwrap();
    let tasks = core::array::from_fn(|i| {
        let id = i as u64 + 1;
        Periodic {
            contract: Contract {
                grant: GrantKey {
                    boot_epoch: ONE,
                    config_epoch: ONE,
                    authority_epoch: ONE,
                    grant: Identity { id, generation: 1 },
                },
                cadence: Cadence {
                    timebase: ONE,
                    anchor_ns: 100,
                    period_ns: Nz::new(1000).unwrap(),
                },
                deadline_ns: 900,
                jitter_ns: 5,
                budget_ns: 25,
                max_leases: 12,
                tail_per_lease_ns: 1,
                stop_reserve_ns: 12,
                code_generation: ONE,
                counter_generation: ONE,
                frequency_hz: HZ,
                model: Model::Serial,
                nodes: [Node {
                    owner: Owner {
                        task: TaskId::new(id as u32).unwrap(),
                        task_generation: Generation::new(1).unwrap(),
                        cpu,
                        owner_epoch: ONE,
                    },
                    predecessors: 0,
                    priority: (N - i) as u8,
                    budget_ns: 25,
                    supply: 0..900,
                }],
            },
            wcet_ns: Nz::new(20),
            stop_lead_ns: 0,
            blocking_ns: Some(2),
            releases: NonZeroU16::new(2).unwrap(),
        }
    });
    let cost = Demand {
        cost_ns: ONE,
        period_ns: Nz::new(1000).unwrap(),
        jitter_ns: 0,
    };
    (
        top,
        Profile {
            tasks,
            irq: cost,
            maintenance: cost,
            dispatch_ns: ONE,
            stop_latency_ns: Nz::new(5).unwrap(),
            supply: Supply::Direct,
            epochs: Epochs {
                mapping: ONE,
                supply: ONE,
                authority: ONE,
                configuration: ONE,
                platform: ONE,
                counter: ONE,
            },
        },
    )
}
#[test]
fn response_includes_budget_tail_blocking_jitter_and_per_lease_overhead() {
    let (_, mut p) = setup::<2>();
    // A = Q + E_stop + 12 dispatches, plus blocking, IRQ, maintenance and jitter.
    assert_eq!(p.analyze(), Ok([58, 107]));
    p.tasks[1].contract.deadline_ns = 107;
    p.tasks[1].contract.nodes[0].supply.end = 107;
    assert!(p.analyze().is_ok());
    p.tasks[1].contract.deadline_ns = 106;
    p.tasks[1].contract.nodes[0].supply.end = 106;
    assert_eq!(p.analyze(), Err(Fault::Unschedulable));
}
#[test]
fn boot_gate_must_not_upgrade_a_trial_to_hardware() {
    let (top, p) = setup::<2>();
    let mut reg = GrantRegistry::new(ONE);
    let live = p.epochs;
    let result = Schedule::<2, 4>::admit(p.clone(), &top, &mut reg, at(0), Mode::Strict, |_, _| {
        Some(Approval::Trial(live))
    });
    assert!(matches!(result, Err(Fault::Unqualified)));
    assert!(
        Schedule::<2, 4>::admit(p, &top, &mut reg, at(0), Mode::Trial, |_, _| Some(
            Approval::Trial(live)
        ))
        .is_ok()
    );
}

fn trial<const N: usize, const S: usize>(p: &Profile<N>, top: &CpuTopology<2>) -> Schedule<N, S> {
    Schedule::admit(
        p.clone(),
        top,
        &mut GrantRegistry::new(ONE),
        at(0),
        Mode::Trial,
        |_, _| Some(Approval::Trial(p.epochs)),
    )
    .unwrap()
}

fn enter<const N: usize, const S: usize>(
    s: &mut Schedule<N, S>,
    t: &CpuTopology<2>,
    e: Epochs,
    time: u64,
) -> Dispatch {
    let Action::Enter(d) = s.dispatch(t, e, at(time)).unwrap() else {
        panic!("expected work")
    };
    d
}
fn interval(cpu: CpuRef, start: u64, end: u64, counter: u64, used: u64) -> Interval {
    let sample = |ticks| ExecutionSample {
        cpu,
        counter_generation: ONE,
        ticks,
    };
    Interval {
        start: at(start),
        end: at(end),
        execution: Some(
            ExecutionTime::measure(sample(counter), sample(counter + used), HZ).unwrap(),
        ),
    }
}
fn measured(d: Dispatch, start: u64, end: u64) -> Interval {
    interval(d.run().ticket().cpu(), start, end, start, end - start)
}

#[test]
fn ten_tasks_release_exactly_twice_in_priority_order_without_carry() {
    let (top, p) = setup::<10>();
    let e = p.epochs;
    let mut s = trial::<10, 20>(&p, &top);
    for phase in [100, 1100] {
        assert_eq!(
            s.dispatch(&top, e, at(phase - 1)),
            Ok(Action::IdleUntil(at(phase)))
        );
        for i in 0..10 {
            let t = phase + i;
            let d = enter(&mut s, &top, e, t);
            assert_eq!(d.index(), i as usize);
            assert_eq!(d.run().ticket().reserved_ns(), 25);
            assert_eq!(s.dispatch(&top, e, at(t)), Err(Fault::Busy));
            s.settle(
                &top,
                d,
                measured(d, t, t + 1),
                Exit::Published(t),
                |_| Ok(()),
                || (at(t + 1), e),
            )
            .unwrap();
            assert_eq!(
                s.settle(
                    &top,
                    d,
                    measured(d, t, t + 1),
                    Exit::Published(t),
                    |_| Ok(()),
                    || (at(t + 1), e)
                ),
                Err(Fault::Stale)
            );
        }
    }
    assert_eq!(s.dispatch(&top, e, at(2100)), Ok(Action::Finished));
    assert_eq!(s.receipts().count(), 20);
    for (n, r) in s.receipts().enumerate() {
        assert_eq!(r.job.sequence.get(), 1 + (n / 10) as u64);
        assert_eq!(r.ready, r.nominal);
        assert_eq!(r.consumed_ns, 1);
        assert_eq!(r.output, r.nominal.time.0 + (n % 10) as u64);
    }
}

#[test]
fn higher_release_preempts_then_resumes_same_key_and_credit() {
    let (top, mut p) = setup::<2>();
    p.tasks[0].contract.cadence.anchor_ns = 105;
    let e = p.epochs;
    let mut s = trial::<2, 4>(&p, &top);
    let a = enter(&mut s, &top, e, 100);
    assert_eq!(a.index(), 1);
    assert_eq!(a.alarm(), at(105));
    s.settle(
        &top,
        a,
        measured(a, 100, 105),
        Exit::Preempted,
        |_| Ok(()),
        || (at(105), e),
    )
    .unwrap();
    let b = enter(&mut s, &top, e, 105);
    assert_eq!(b.index(), 0);
    s.settle(
        &top,
        b,
        measured(b, 105, 114),
        Exit::Published(1),
        |_| Ok(()),
        || (at(115), e),
    )
    .unwrap();
    let again = enter(&mut s, &top, e, 115);
    assert_eq!(a.run().ticket().job(), again.run().ticket().job());
    assert_eq!(again.run().ticket().reserved_ns(), 20);
    assert_eq!(again.alarm(), at(135));
    s.settle(
        &top,
        again,
        measured(again, 115, 125),
        Exit::Published(2),
        |_| Ok(()),
        || (at(126), e),
    )
    .unwrap();
    assert_eq!(s.receipts().last().unwrap().consumed_ns, 15);
}

#[test]
fn jitter_ceiling_counts_second_higher_job_and_background_costs() {
    let (_, mut p) = setup::<2>();
    let h = &mut p.tasks[0].contract;
    h.cadence.period_ns = Nz::new(80).unwrap();
    h.deadline_ns = 80;
    h.nodes[0].supply.end = 80;
    assert_eq!(p.analyze(), Ok([58, 156]));
    p.irq.period_ns = Nz::new(50).unwrap();
    p.irq.jitter_ns = 3;
    assert_eq!(p.analyze(), Ok([59, 159]));
}

#[test]
fn incompatible_contracts_and_unbound_inputs_are_rejected() {
    let (_, valid) = setup::<2>();
    for n in 0..17 {
        let mut p = valid.clone();
        let [a, b] = &mut p.tasks;
        match n {
            0 => a.wcet_ns = None,
            1 => a.wcet_ns = Nz::new(26),
            2 => a.blocking_ns = None,
            3 => p.supply = Supply::Throttled,
            4 => p.supply = Supply::Unknown,
            5 => b.contract.nodes[0].owner.task = a.contract.nodes[0].owner.task,
            6 => b.contract.nodes[0].priority = a.contract.nodes[0].priority,
            7 => b.contract.nodes[0].owner.cpu = CpuRef::new(3, ONE),
            8 => b.contract.grant.grant = a.contract.grant.grant,
            9 => b.contract.nodes[0].supply.start = 1,
            10 => b.contract.cadence.timebase = Nz::new(2).unwrap(),
            11 => b.contract.model = Model::Parallel { width: 2 },
            12 => b.contract.frequency_hz = ONE,
            13 => b.contract.max_leases = 1,
            14 => b.contract.cadence.anchor_ns = u64::MAX - 950,
            15 => p.dispatch_ns = Nz::MAX,
            _ => p.maintenance.jitter_ns = u64::MAX,
        }
        assert!(p.analyze().is_err(), "case {n}");
    }
    assert_eq!(setup::<0>().1.analyze(), Err(Fault::Unsupported));
}

#[test]
fn slow_fixed_point_exhausts_work_limit_instead_of_passing() {
    let (_, mut p) = setup::<1>();
    let c = &mut p.tasks[0].contract;
    c.cadence.period_ns = Nz::new(10_000_000).unwrap();
    c.deadline_ns = 10_000_000;
    c.nodes[0].supply.end = c.deadline_ns;
    p.tasks[0].blocking_ns = Some(400);
    p.irq.cost_ns = Nz::new(999).unwrap();
    p.maintenance.period_ns = Nz::new(10_000_000).unwrap();
    assert_eq!(p.analyze(), Err(Fault::NoConvergence));
}

#[test]
fn aborts_leave_registry_clean_and_live_set_cannot_be_replaced() {
    let (top, p) = setup::<2>();
    let mut reg = GrantRegistry::new(ONE);
    let e = p.epochs;
    let changed = Epochs {
        mapping: Nz::new(2).unwrap(),
        ..e
    };
    assert!(matches!(
        Schedule::<2, 3>::admit(p.clone(), &top, &mut reg, at(0), Mode::Trial, |_, _| Some(
            Approval::Trial(e)
        )),
        Err(Fault::Capacity)
    ));
    assert!(matches!(
        Schedule::<2, 4>::admit(p.clone(), &top, &mut reg, at(0), Mode::Trial, |_, _| None),
        Err(Fault::Unauthorized)
    ));
    assert!(matches!(
        Schedule::<2, 4>::admit(p.clone(), &top, &mut reg, at(0), Mode::Trial, |_, _| Some(
            Approval::Trial(changed)
        )),
        Err(Fault::Changed)
    ));
    let mut first =
        Schedule::<2, 4>::admit(p.clone(), &top, &mut reg, at(0), Mode::Trial, |_, _| {
            Some(Approval::Trial(e))
        })
        .unwrap();
    let _d = enter(&mut first, &top, e, 100);
    assert!(matches!(
        Schedule::<2, 4>::admit(p, &top, &mut reg, at(100), Mode::Trial, |_, _| Some(
            Approval::Trial(e)
        )),
        Err(Fault::Occupied)
    ));
    assert_eq!(first.budget(0).unwrap().held_ns, 25);
}

#[test]
fn protected_owner_model_requires_exact_profile_and_evidence() {
    use ed25519_dalek::{Signer, SigningKey};
    // Synthetic offline issuer only. No deployed trust root or real evidence.
    let (top, p) = setup::<1>();
    let issuer = SigningKey::from_bytes(&[7; 32]);
    for n in 0..12 {
        let mut requested = p.clone();
        let mut target = Target {
            authority_key: issuer.verifying_key().to_bytes(),
            build: [1; 32],
            platform: [2; 32],
            workload: [3; 32],
        };
        let mut c = Certificate {
            timing: [4; 32],
            analysis: [5; 32],
            signature: [0; 64],
        };
        let mut bound = p.analyze().unwrap();
        if n == 2 {
            bound[0] += 1;
        }
        let epoch = if n == 3 { ONE } else { top.epoch() };
        c.signature = issuer
            .sign(&c.digest(&target, epoch, &p, &bound).unwrap())
            .to_bytes();
        match n {
            0 => requested.tasks[0].contract.cadence.anchor_ns += 1,
            1 => requested.epochs.mapping = Nz::new(2).unwrap(),
            4 => c.timing = [0; 32],
            5 => c.signature[0] ^= 1,
            6 => target.workload[0] ^= 1,
            7 => target.authority_key[0] ^= 1,
            8 => target.build[0] ^= 1,
            9 => target.platform[0] ^= 1,
            10 => c.analysis[0] ^= 1,
            _ => {}
        }
        let live = requested.epochs;
        let r = Schedule::<1, 2>::admit(
            requested,
            &top,
            &mut GrantRegistry::new(ONE),
            at(0),
            Mode::Strict,
            |_, _| {
                Some(Approval::Hardware {
                    live,
                    target,
                    certificate: &c,
                })
            },
        );
        if n == 11 {
            let mut strict = r.unwrap();
            assert_eq!(strict.mode(), Some(Mode::Strict));
            let d = enter(&mut strict, &top, live, 100);
            strict
                .settle(
                    &top,
                    d,
                    measured(d, 100, 110),
                    Exit::Published(42),
                    |_| Ok(()),
                    || (at(111), live),
                )
                .unwrap();
            assert_eq!(strict.receipts().next().unwrap().output, 42);
            let changed = Epochs {
                platform: Nz::new(2).unwrap(),
                ..live
            };
            assert_eq!(
                strict.dispatch(&top, changed, at(1100)),
                Err(Fault::Changed)
            );
            assert_eq!(strict.mode(), None);
        } else {
            assert!(matches!(r, Err(Fault::Unqualified)), "mutation {n}");
        }
    }
}

#[test]
fn clock_rollback_jitter_and_skipped_release_fence_the_domain() {
    let (top, p) = setup::<1>();
    for (t, reason) in [
        (50, Fault::Clock),
        (106, Fault::Jitter),
        (1100, Fault::Jitter),
    ] {
        let mut s = trial::<1, 2>(&p, &top);
        s.dispatch(&top, p.epochs, at(99)).unwrap();
        assert_eq!(s.dispatch(&top, p.epochs, at(t)), Err(reason));
        assert_eq!(s.mode(), None);
        assert_eq!(s.dispatch(&top, p.epochs, at(2100)), Err(reason));
    }
}

#[test]
fn lost_stop_proof_retains_lease_and_late_proof_cannot_publish() {
    let (top, p) = setup::<1>();
    let mut s = trial::<1, 2>(&p, &top);
    let d = enter(&mut s, &top, p.epochs, 100);
    let iv = measured(d, 100, 108);
    assert_eq!(
        s.settle(
            &top,
            d,
            iv,
            Exit::Published(5),
            |_| Err(cyxia_kernel_core::v0302::scheduling::Error::Unproven),
            || (at(109), p.epochs)
        ),
        Err(Fault::Stop)
    );
    assert_eq!(s.pending(), Some(d));
    assert_eq!(s.budget(0).unwrap().held_ns, 25);
    assert_eq!(
        s.settle(
            &top,
            d,
            iv,
            Exit::Published(5),
            |_| Ok(()),
            || (at(110), p.epochs)
        ),
        Err(Fault::Stop)
    );
    assert_eq!(s.pending(), None);
    assert_eq!(s.actual_ns(0), Some(8));
    assert_eq!(s.receipts().count(), 0);
}
#[test]
fn stale_pmu_across_different_grants_keeps_original_reservation() {
    let (top, p) = setup::<2>();
    let e = p.epochs;
    let mut s = trial::<2, 4>(&p, &top);
    let a = enter(&mut s, &top, e, 100);
    s.settle(
        &top,
        a,
        measured(a, 100, 105),
        Exit::Published(1),
        |_| Ok(()),
        || (at(105), e),
    )
    .unwrap();
    let b = enter(&mut s, &top, e, 105);
    let bad = interval(b.run().ticket().cpu(), 105, 112, 104, 5);
    assert_eq!(
        s.settle(
            &top,
            b,
            bad,
            Exit::Published(2),
            |_| Ok(()),
            || (at(113), e)
        ),
        Err(Fault::Counter)
    );
    assert_eq!(s.budget(1).unwrap().held_ns, 25);
    assert_eq!(s.receipts().count(), 1);
}
#[test]
fn deadline_is_inclusive_but_uncertain_or_late_seal_never_publishes() {
    let (top, mut p) = setup::<1>();
    p.tasks[0].contract.deadline_ns = 58;
    p.tasks[0].contract.nodes[0].supply.end = 58;
    for (seal, expected) in [(158, Ok(())), (159, Err(Fault::Uncertain))] {
        let mut s = trial::<1, 2>(&p, &top);
        let d = enter(&mut s, &top, p.epochs, 100);
        assert_eq!(
            s.settle(
                &top,
                d,
                measured(d, 100, 110),
                Exit::Published(0),
                |_| Ok(()),
                || (at(seal), p.epochs)
            ),
            expected
        );
        assert_eq!(s.receipts().count(), usize::from(expected.is_ok()));
    }
}
#[test]
fn topology_or_permission_change_closes_even_in_flight() {
    for case in 0..3 {
        let (mut top, p) = setup::<1>();
        let mut s = trial::<1, 2>(&p, &top);
        let d = enter(&mut s, &top, p.epochs, 100);
        let mut live = p.epochs;
        match case {
            0 => top.begin_drain(d.run().ticket().cpu()).unwrap(),
            1 => live.authority = Nz::new(2).unwrap(),
            _ => assert_eq!(s.revoke(), Some(d)),
        }
        assert_eq!(
            s.settle(
                &top,
                d,
                measured(d, 100, 110),
                Exit::Published(2),
                |_| Ok(()),
                || (at(110), live)
            ),
            Err(Fault::Changed)
        );
        assert_eq!(s.actual_ns(0), Some(10));
        assert_eq!(s.receipts().count(), 0);
        assert_eq!(s.mode(), None);
    }
}
#[test]
fn overrun_is_charged_to_original_job_and_invalidates_the_set() {
    let (top, p) = setup::<1>();
    for (end, seal, expected) in [
        (121, 121, Fault::Wcet),
        (126, 126, Fault::Budget),
        (132, 132, Fault::Stop),
        (110, 160, Fault::Response),
    ] {
        let mut s = trial::<1, 2>(&p, &top);
        let d = enter(&mut s, &top, p.epochs, 100);
        assert_eq!(
            s.settle(
                &top,
                d,
                measured(d, 100, end),
                Exit::Published(0),
                |_| Ok(()),
                || (at(seal), p.epochs)
            ),
            Err(expected)
        );
        assert_eq!(s.actual_ns(0), Some(u128::from(end - 100)));
        assert_eq!(s.receipts().count(), 0);
    }
}

#[test]
fn stop_lead_is_inside_q_and_cannot_eat_wcet_or_refresh_on_resume() {
    let (top, mut p) = setup::<2>();
    p.tasks[0].contract.cadence.anchor_ns = 105;
    p.tasks[1].stop_lead_ns = 5;
    assert_eq!(p.analyze(), Err(Fault::Contract));
    p.tasks[1].stop_lead_ns = 4;
    let live = p.epochs;
    let mut s = trial::<2, 4>(&p, &top);
    let low = enter(&mut s, &top, live, 100);
    s.settle(
        &top,
        low,
        measured(low, 100, 105),
        Exit::Preempted,
        |_| Ok(()),
        || (at(105), live),
    )
    .unwrap();
    let high = enter(&mut s, &top, live, 105);
    s.settle(
        &top,
        high,
        measured(high, 105, 109),
        Exit::Published(1),
        |_| Ok(()),
        || (at(109), live),
    )
    .unwrap();
    let resumed = enter(&mut s, &top, live, 109);
    assert_eq!(resumed.alarm(), at(125));
    assert_eq!(s.budget(1).unwrap().held_ns, 20);
    assert_eq!(
        s.settle(
            &top,
            resumed,
            measured(resumed, 109, 128),
            Exit::Preempted,
            |_| Ok(()),
            || (at(128), live)
        ),
        Err(Fault::Budget)
    );
    assert_eq!(s.actual_ns(1), Some(24));
    assert_eq!(s.receipts().count(), 1);
}

#[test]
fn unexpected_early_preemption_cannot_consume_the_lease_count() {
    let (top, p) = setup::<1>();
    let mut s = trial::<1, 2>(&p, &top);
    let d = enter(&mut s, &top, p.epochs, 100);
    assert_eq!(
        s.settle(
            &top,
            d,
            measured(d, 100, 103),
            Exit::Preempted,
            |_| Ok(()),
            || (at(103), p.epochs)
        ),
        Err(Fault::Execution)
    );
    assert_eq!(s.actual_ns(0), Some(3));
    assert_eq!(s.mode(), None);
}

#[test]
fn expired_release_during_a_slice_rejects_publication() {
    let (top, mut p) = setup::<2>();
    p.tasks[0].contract.cadence.anchor_ns = 105;
    let mut s = trial::<2, 4>(&p, &top);
    let d = enter(&mut s, &top, p.epochs, 100);
    assert_eq!(
        s.settle(
            &top,
            d,
            measured(d, 100, 105),
            Exit::Published(1),
            |_| Ok(()),
            || (at(111), p.epochs)
        ),
        Err(Fault::Jitter)
    );
    assert_eq!(s.receipts().count(), 0);
}

#[test]
fn missing_measurement_keeps_context_until_trusted_settlement() {
    let (top, p) = setup::<1>();
    let mut s = trial::<1, 2>(&p, &top);
    let d = enter(&mut s, &top, p.epochs, 100);
    let mut missing = measured(d, 100, 112);
    missing.execution = None;
    assert_eq!(
        s.settle(
            &top,
            d,
            missing,
            Exit::Published(1),
            |_| panic!(),
            || panic!()
        ),
        Err(Fault::Counter)
    );
    assert_eq!(s.pending(), Some(d));
    assert_eq!(s.budget(0).unwrap().held_ns, 25);
    assert_eq!(
        s.settle(
            &top,
            d,
            measured(d, 100, 112),
            Exit::Published(1),
            |_| Ok(()),
            || (at(113), p.epochs)
        ),
        Err(Fault::Counter)
    );
    assert!(s.pending().is_none());
    assert_eq!(s.receipts().count(), 0);
    assert_eq!(s.actual_ns(0), Some(12));
}
