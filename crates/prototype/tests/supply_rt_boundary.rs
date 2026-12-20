//! Paired dispatches share one scheduler with RT_SOFT contracts. A physical
//! stop is not a result publication. All intervals here use host samples.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        CompletionSupply, CpuLayout, DispatchReason, ExecutionStop, PeriodicContract, RunState,
        Scheduler, ThreadSpec,
    },
};

const JOB_NS: u64 = 2_000_000;
const COMPLETION_NS: u64 = 100_000;
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 7,
    }
}
fn contract() -> PeriodicContract {
    PeriodicContract {
        anchor_ns: 1,
        period_ns: 50_000_000,
        deadline_ns: 20_000_000,
        budget_ns: 10_000_000,
        priority: 3,
    }
}
fn rt_spec() -> ThreadSpec {
    ThreadSpec {
        key: key(257),
        group: key(900),
        cpu: 0,
        allowed_mask: 15,
        minimum_ns: 0,
        budget_ns: 30_000_000,
    }
}
fn scheduler() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(900)).unwrap();
    s.admit(
        ThreadSpec {
            key: key(256),
            group: key(900),
            cpu: 0,
            allowed_mask: 15,
            minimum_ns: 0,
            budget_ns: 50_000_000,
        },
        layout(),
        1,
    )
    .unwrap();
    s
}
fn reserve(s: &mut Scheduler, now: u64) -> Result<Option<CompletionSupply>, Error> {
    CompletionSupply::reserve(s, 0, layout(), now, JOB_NS, 5_000_000, COMPLETION_NS)
}

fn finish_general(s: &mut Scheduler, now: u64) {
    let supply = reserve(s, now).unwrap().unwrap();
    let d = supply.dispatch();
    assert_eq!(d.thread, key(256));
    assert_eq!(s.active(0), Some(d));
    assert_eq!(
        supply.begin_completion(s, 0, layout(), now),
        Err(Error::NotReady)
    );
    supply
        .confirm_stop(s, |observed| {
            assert_eq!(observed, d);
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    let turn = supply.begin_completion(s, 0, layout(), now + 10).unwrap();
    assert_eq!(turn.reserved_ns(), COMPLETION_NS);
    s.complete(d, 10, RunState::Runnable, now + 10).unwrap();
    s.complete_completion(0, turn, 20, now + 30).unwrap();
    assert_eq!(s.active(0), None);
}

#[test]
fn staged_rt_does_not_gain_a_release_from_general_completion() {
    let mut s = scheduler();
    s.stage_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    let before = s.realtime_status(key(257)).unwrap().unwrap();
    finish_general(&mut s, 1);
    assert!(before.pending_activation);
    assert_eq!(s.realtime_status(key(257)).unwrap(), Some(before));
    assert_eq!(s.cpu_spent_ns(0), Ok(30));
    s.activate_staged_realtime(7, 32).unwrap();
    assert_eq!(
        reserve(&mut s, 33).unwrap().unwrap().dispatch().reason,
        DispatchReason::Realtime
    );
}

#[test]
fn a_stopped_rt_exit_waits_for_its_service_receipt_and_cannot_backdate_completion() {
    for late in [false, true] {
        let mut s = scheduler();
        s.admit_realtime(rt_spec(), contract(), layout(), 1)
            .unwrap();
        let supply = reserve(&mut s, 1).unwrap().unwrap();
        let d = supply.dispatch();
        assert_eq!(d.reason, DispatchReason::Realtime);
        let deadline = contract().anchor_ns + contract().deadline_ns;
        assert_eq!(d.stop_at_ns, deadline - COMPLETION_NS);
        assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
        assert_eq!(
            supply.confirm_stop(&mut s, |_| Err(Error::Busy)),
            Err(Error::Busy)
        );
        assert_eq!(
            supply.begin_completion(&mut s, 0, layout(), 2),
            Err(Error::NotReady)
        );
        supply
            .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
            .unwrap();
        let turn = supply
            .begin_completion(&mut s, 0, layout(), 2_000_000)
            .unwrap();
        s.complete(d, 1_000_000, RunState::Exited, 1_000_001)
            .unwrap();
        let before = s.realtime_status(key(257)).unwrap().unwrap();
        assert!(!before.completed);
        assert_eq!(before.consumed_ns, 1_000_000);
        assert_eq!(
            s.complete_completion(0, turn, 0, deadline),
            Err(Error::NotReady)
        );
        assert_eq!(s.remove(key(257)), Err(Error::Busy));
        assert_eq!(s.cpu_spent_ns(0), Ok(1_000_000 + COMPLETION_NS));
        s.complete_completion(0, turn, 1000, deadline + u64::from(late))
            .unwrap();
        let status = s.realtime_status(key(257)).unwrap().unwrap();
        assert_eq!(status.completed, !late);
        assert_eq!(status.revoked, late);
        assert_eq!(status.consumed_ns, before.consumed_ns);
        assert_eq!(s.cpu_spent_ns(0), Ok(1_001_000));
        assert_eq!(
            s.complete_completion(0, turn, 1000, deadline),
            Err(Error::Stale)
        );
    }
}

#[test]
fn blocked_rt_keeps_its_original_deadline_while_general_receipts_advance() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    let d = s.dispatch(0, layout(), 1, JOB_NS).unwrap().unwrap();
    s.complete(d, 1_000_000, RunState::Blocked, 1_000_001)
        .unwrap();
    let before = s.realtime_status(key(257)).unwrap().unwrap();
    finish_general(&mut s, 1_000_002);
    assert_eq!(s.realtime_status(key(257)).unwrap(), Some(before));
    assert_eq!(reserve(&mut s, 19_999_999).unwrap(), None);
    assert_eq!(s.active(0), None);
    assert_eq!(s.cpu_spent_ns(0), Ok(1_000_030));
}

#[test]
fn revoked_but_retained_rt_contract_never_runs_or_is_reissued() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    s.revoke_realtime(key(257)).unwrap();
    let before = s.realtime_status(key(257)).unwrap().unwrap();
    assert!(before.revoked);
    finish_general(&mut s, 1);
    assert_eq!(s.realtime_status(key(257)).unwrap(), Some(before));
}

#[test]
fn pending_completion_supply_blocks_rt_admission_in_the_reverse_order() {
    let mut s = scheduler();
    let supply = reserve(&mut s, 1).unwrap().unwrap();
    // While the paired business credit / completion debt occupies the CPU, RT
    // admission is deferred (the converse fence).
    assert_eq!(
        s.admit_realtime(rt_spec(), contract(), layout(), 2),
        Err(Error::Busy)
    );
    assert_eq!(
        s.prepare_admission_realtime(rt_spec(), contract(), layout(), 2),
        Ok(None)
    );
    // Settle both receipts, then the same RT admission becomes eligible.
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = supply.begin_completion(&mut s, 0, layout(), 12).unwrap();
    supply
        .settle(
            &mut s,
            0,
            turn,
            cyxia_prototype::domains::tasks::BusinessReceipt {
                actual_ns: 10,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: true,
            },
            cyxia_prototype::domains::tasks::CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        )
        .unwrap();
    s.admit_realtime(rt_spec(), contract(), layout(), 33)
        .unwrap();
    let rt = reserve(&mut s, 34).unwrap().unwrap();
    assert_eq!(rt.dispatch().thread, key(257));
    assert_eq!(rt.dispatch().reason, DispatchReason::Realtime);
}

#[test]
fn supply_returns_once_the_rt_identity_is_settled_and_removed() {
    let mut s = scheduler();
    s.admit_realtime(rt_spec(), contract(), layout(), 1)
        .unwrap();
    let d = s.dispatch(0, layout(), 1, JOB_NS).unwrap().unwrap();
    s.complete(d, 1_000_000, RunState::Exited, 20_000_001)
        .unwrap();
    s.remove(key(257)).unwrap();
    // The CPU is GENERAL-only again; the boundary tracks the live contract, not
    // a permanent CPU role (ADR-303-001: CPU number is not an authorization).
    let supply = reserve(&mut s, 20_000_002).unwrap().unwrap();
    assert_eq!(supply.dispatch().thread, key(256));
}

#[test]
fn independent_staggered_jobs_keep_service_after_consuming_their_entire_job_budget() {
    for cpus in [1, 2, 4] {
        let mut s = Scheduler::new();
        let mask = (1 << cpus) - 1;
        let placement = CpuLayout {
            business_mask: mask,
            healthy_mask: mask,
            ..layout()
        };
        let mut outstanding = Vec::new();
        s.register_group(key(900)).unwrap();
        for cpu in 0..cpus {
            let mut rt = contract();
            rt.anchor_ns += cpu as u64 * 1000;
            let mut spec = rt_spec();
            spec.key = key(257 + cpu as u64);
            spec.cpu = cpu as u16;
            spec.budget_ns = rt.budget_ns;
            spec.allowed_mask = mask;
            s.admit_realtime(spec, rt, placement, 1).unwrap();
        }
        let started = 10_000;
        let job = contract().budget_ns;
        let stopped = started + job;
        for cpu in 0..cpus {
            let supply = CompletionSupply::reserve(
                &mut s,
                cpu,
                placement,
                started,
                job,
                5_000_000,
                COMPLETION_NS,
            )
            .unwrap()
            .unwrap();
            assert_eq!(supply.dispatch().reserved_ns, job);
            assert_eq!(supply.dispatch().reason, DispatchReason::Realtime);
            assert_eq!(s.cpu_spent_ns(cpu), Ok(job + COMPLETION_NS));
            outstanding.push(supply);
        }
        // Other CPUs can settle while CPU0 still owns an unconfirmed stop.
        let mut now = stopped;
        while let Some(supply) = outstanding.pop() {
            let d = supply.dispatch();
            let cpu = usize::from(d.cpu);
            if cpu != 0 {
                assert_eq!(outstanding[0].is_stopped(&s), Ok(false));
                assert_eq!(s.cpu_spent_ns(0), Ok(job + COMPLETION_NS));
            }
            supply
                .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
                .unwrap();
            let turn = supply
                .begin_completion(&mut s, cpu, placement, now)
                .unwrap();
            s.complete(d, job, RunState::Blocked, stopped).unwrap();
            let rt = s.realtime_status(d.thread).unwrap().unwrap();
            assert_eq!(rt.consumed_ns, job);
            assert_eq!(rt.nominal_ns, Some(1 + cpu as u64 * 1000));
            assert_eq!(
                s.finish_realtime_job(d.thread, rt.next_release_ns, now),
                Err(Error::Busy)
            );
            assert_eq!(
                s.exhaust_realtime_if_unusable(d.thread, 1, 1),
                Err(Error::Busy)
            );
            now += 100;
            s.complete_completion(cpu, turn, 100, now).unwrap();
            assert_eq!(
                s.finish_realtime_job(d.thread, rt.next_release_ns, now - 1),
                Err(Error::Range)
            );
            s.finish_realtime_job(d.thread, rt.next_release_ns, now)
                .unwrap();
            let rt = s.realtime_status(d.thread).unwrap().unwrap();
            assert!(rt.completed && !rt.revoked);
            assert_eq!(rt.consumed_ns, job);
            assert_eq!(s.cpu_spent_ns(cpu), Ok(job + 100));
        }
    }
}

#[test]
fn a_measured_overrun_on_either_interval_charges_both_without_publishing_success() {
    use cyxia_prototype::domains::tasks::{BusinessReceipt, CompletionReceipt};
    for (business, service) in [(JOB_NS + 1, 100), (JOB_NS, COMPLETION_NS + 1)] {
        let mut s = scheduler();
        s.admit_realtime(rt_spec(), contract(), layout(), 1)
            .unwrap();
        let supply = reserve(&mut s, 1).unwrap().unwrap();
        let d = supply.dispatch();
        supply
            .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
            .unwrap();
        let stopped = 1 + business;
        let turn = supply
            .begin_completion(&mut s, 0, layout(), stopped)
            .unwrap();
        assert_eq!(
            supply.settle(
                &mut s,
                0,
                turn,
                BusinessReceipt {
                    actual_ns: business,
                    state: RunState::Exited,
                    finished_ns: stopped,
                    ran_workload: true
                },
                CompletionReceipt {
                    actual_ns: service,
                    finished_ns: stopped + service
                },
            ),
            Err(Error::Budget)
        );
        assert_eq!(s.cpu_spent_ns(0), Ok(business + service));
        let rt = s.realtime_status(d.thread).unwrap().unwrap();
        assert!(!rt.completed && rt.revoked);
        assert_eq!(rt.consumed_ns, business);
        assert_eq!(
            s.complete_completion(0, turn, service, stopped + service),
            Err(Error::Stale)
        );
        assert_eq!(s.active(0), None);
    }
}
