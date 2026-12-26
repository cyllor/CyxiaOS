//! The production Scheduler owns both physical debits. These tests do not
//! certify native stop capture, CPU0 role accounting, placement or migration.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CPU_BUDGET_NS, CpuLayout, ExecutionStop, RunState, Scheduler, ThreadSpec},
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
fn scheduler(budget: u64) -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: key(256),
                group: key(900),
                cpu: 0,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: budget,
            },
            layout(),
            1,
        )
        .unwrap();
    scheduler
}

#[test]
fn stopped_execution_and_unsettled_debt_are_distinct_without_new_physical_credit() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = admitted.dispatch();
    let reserve = admitted.completion();
    assert_eq!(dispatch.reserved_ns, JOB_NS);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(
        scheduler.begin_completion(0, reserve, layout(), 2),
        Err(Error::NotReady)
    );
    assert_eq!(
        scheduler.confirm_dispatch_stopped(reserve, |_| Err(Error::Busy)),
        Err(Error::Busy)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    scheduler
        .confirm_dispatch_stopped(reserve, |observed| {
            assert_eq!(
                observed, dispatch,
                "stop proof consumes the exact original grant"
            );
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    scheduler
        .confirm_dispatch_stopped(reserve, |_| {
            panic!("an already confirmed stop is not replayed")
        })
        .unwrap();
    assert!(scheduler.dispatch_stopped(dispatch).unwrap());
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    let completion = scheduler
        .begin_completion(0, reserve, layout(), 10_001)
        .unwrap();
    assert_eq!(completion.reserved_ns(), COMPLETION_NS);
    assert_eq!(
        scheduler.begin_completion(0, reserve, layout(), 10_002),
        Err(Error::Busy)
    );
    scheduler
        .settle_dispatch(dispatch, 10_000, RunState::Runnable, 10_001, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000 + COMPLETION_NS));
    assert_eq!(scheduler.remove(dispatch.thread), Err(Error::Busy));
    assert_eq!(
        scheduler.relocate(dispatch.thread, 1, layout(), 10_004),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.dispatch(0, layout(), 10_005, JOB_NS),
        Err(Error::Busy)
    );
    scheduler
        .complete_completion(0, completion, 20_000, 30_003)
        .unwrap();
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(30_000));
    assert_eq!(scheduler.thread_cpu_ns(dispatch.thread), Ok(10_000));
    assert_eq!(
        scheduler.complete_completion(0, completion, 20_000, 30_003),
        Err(Error::Stale)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(30_000));
    assert!(
        scheduler
            .dispatch(0, layout(), 30_004, JOB_NS)
            .unwrap()
            .is_some()
    );
}

#[test]
fn full_existing_business_promises_cannot_hide_an_extra_completion_entitlement() {
    let mut scheduler = scheduler(CPU_BUDGET_NS);
    assert_eq!(
        scheduler.dispatch_with_completion_reserve(
            0,
            layout(),
            1,
            JOB_NS,
            5_000_000,
            COMPLETION_NS,
        ),
        Ok(None)
    );
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    assert_eq!(scheduler.stats().dispatches, 0);
    assert_eq!(scheduler.thread_cpu_ns(key(256)), Ok(0));
}

#[test]
fn completion_uses_the_existing_control_ceiling_as_well_as_physical_capacity() {
    let mut scheduler = scheduler(1_000_000);
    scheduler
        .record_control_cost(0, 69_000_000, 69_000_001, 7)
        .unwrap();
    assert_eq!(
        scheduler.dispatch_with_completion_reserve(
            0,
            layout(),
            69_000_002,
            JOB_NS,
            5_000_000,
            2_000_000,
        ),
        Ok(None)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(69_000_000));
    assert_eq!(scheduler.active(0), None);
}

#[test]
fn wrong_cpu_or_topology_cannot_spend_the_retained_reserve() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let reserve = admitted.completion();
    scheduler
        .confirm_dispatch_stopped(reserve, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    assert_eq!(
        scheduler.begin_completion(1, reserve, layout(), 2),
        Err(Error::Auth)
    );
    let unhealthy = CpuLayout {
        healthy_mask: 14,
        ..layout()
    };
    assert_eq!(
        scheduler.begin_completion(0, reserve, unhealthy, 3),
        Err(Error::Auth)
    );
    let replacement = CpuLayout {
        generation: 8,
        ..layout()
    };
    assert_eq!(
        scheduler.begin_completion(0, reserve, replacement, 4),
        Err(Error::Stale)
    );
    assert_eq!(scheduler.active(0), Some(admitted.dispatch()));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
}

#[test]
fn ordinary_apis_cannot_cancel_resize_or_consume_a_paired_grant() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = admitted.dispatch();
    assert_eq!(scheduler.cancel_unstarted(dispatch, 2), Err(Error::Busy));
    assert_eq!(
        scheduler.resize_dispatch(dispatch, JOB_NS / 2),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 10, RunState::Runnable, 12, true),
        Err(Error::NotReady)
    );
    let control_layout = CpuLayout {
        business_mask: 0,
        ..layout()
    };
    assert_eq!(
        scheduler.reserve_control(0, control_layout, 13, 100),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.record_control_cost(0, 100, 200, 7),
        Err(Error::Busy)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
}

#[test]
fn malformed_business_result_and_missing_service_clock_retain_every_obligation() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = admitted.dispatch();
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), 20)
        .unwrap();
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 10, RunState::Runnable, 0, true),
        Err(Error::Range)
    );
    assert_eq!(
        scheduler.complete_completion(0, completion, 10, 22),
        Err(Error::Busy)
    );
    assert_eq!(scheduler.active(0), Some(dispatch));
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 10, RunState::Runnable, 21, true),
        Err(Error::Range),
        "the stopped business interval must precede its completion interval"
    );
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 0, RunState::Runnable, 12, true),
        Err(Error::NotReady),
        "unknown entered GENERAL measurement cannot refund a paired grant"
    );
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::NotEntered))
        .unwrap();
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 0, RunState::Exited, 12, false),
        Err(Error::NotReady),
        "failed business outcome and repeated stop confirmation cannot rewrite Returned as NotEntered"
    );
    scheduler
        .settle_dispatch(dispatch, 10, RunState::Runnable, 12, true)
        .unwrap();
    assert_eq!(
        scheduler.complete_completion(0, completion, 0, 21),
        Err(Error::NotReady)
    );
    assert_eq!(
        scheduler.complete_completion(0, completion, 10, 19),
        Err(Error::Range)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10 + COMPLETION_NS));
    assert_eq!(scheduler.remove(dispatch.thread), Err(Error::Busy));
}

#[test]
fn service_overrun_is_fully_debited_and_quarantines_without_reopening_business() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), 12)
        .unwrap();
    scheduler
        .settle_dispatch(admitted.dispatch(), 10, RunState::Runnable, 12, true)
        .unwrap();
    assert_eq!(
        scheduler.complete_completion(0, completion, COMPLETION_NS + 1, COMPLETION_NS + 13),
        Err(Error::Budget)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10 + COMPLETION_NS + 1));
    assert_eq!(scheduler.quarantine_mask(), 1);
    assert_eq!(
        scheduler.dispatch(0, layout(), COMPLETION_NS + 14, JOB_NS),
        Err(Error::NotReady)
    );
}

#[test]
fn later_windows_never_refresh_the_original_completion_supply() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let later = 2 * cyxia_prototype::domains::WINDOW_NS + 1;
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), later + 10)
        .unwrap();
    assert_eq!(completion.reserved_ns(), COMPLETION_NS);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(
        scheduler.cpu_window_usage(0, later),
        Ok((0, JOB_NS + COMPLETION_NS))
    );
    scheduler
        .settle_dispatch(
            admitted.dispatch(),
            10,
            RunState::Runnable,
            later + 10,
            true,
        )
        .unwrap();
    assert_eq!(
        scheduler.cpu_window_usage(0, later + 11),
        Ok((10, COMPLETION_NS))
    );
    assert_eq!(
        scheduler.dispatch(0, layout(), later + 12, JOB_NS),
        Err(Error::Busy)
    );
    scheduler
        .complete_completion(0, completion, 20, later + 30)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, later + 31), Ok((30, 0)));
    assert_eq!(scheduler.thread_cpu_ns(admitted.dispatch().thread), Ok(10));
    assert_eq!(
        scheduler.begin_completion(0, admitted.completion(), layout(), later + 32),
        Err(Error::Stale)
    );
}

#[test]
fn completion_custody_blocks_reuse_and_remote_service_until_both_receipts_settle() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = admitted.dispatch();
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), 12)
        .unwrap();
    scheduler
        .settle_dispatch(dispatch, 10, RunState::Blocked, 12, true)
        .unwrap();
    assert_eq!(
        scheduler.set_runnable(dispatch.thread, true, 13),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.dispatch_service(dispatch.thread, 1, layout(), 14, 100),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.complete_completion(1, completion, 20, 32),
        Err(Error::Auth)
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10 + COMPLETION_NS));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(0));
    scheduler
        .complete_completion(0, completion, 20, 32)
        .unwrap();
    scheduler.remove(dispatch.thread).unwrap();
    let next_key = ObjectKey {
        generation: 8,
        ..dispatch.thread
    };
    scheduler
        .admit(
            ThreadSpec {
                key: next_key,
                group: dispatch.group,
                cpu: 0,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: 50_000_000,
            },
            layout(),
            33,
        )
        .unwrap();
    assert_eq!(
        scheduler.confirm_dispatch_stopped(admitted.completion(), |_| panic!("stale identity")),
        Err(Error::Stale)
    );
    assert_eq!(
        scheduler.complete_completion(0, completion, 20, 34),
        Err(Error::Stale)
    );
    assert_eq!(scheduler.thread_cpu_ns(next_key), Ok(0));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(30));
    let next = scheduler
        .dispatch_with_completion_reserve(0, layout(), 35, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    assert_eq!(
        scheduler.complete_completion(0, completion, 20, 36),
        Err(Error::Stale)
    );
    assert_eq!(scheduler.active(0), Some(next.dispatch()));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(30 + JOB_NS + COMPLETION_NS));
}

#[test]
fn a_late_business_overrun_does_not_consume_or_refresh_completion_supply() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let stopped = cyxia_prototype::domains::WINDOW_NS + 10;
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), stopped)
        .unwrap();
    assert_eq!(
        scheduler.settle_dispatch(
            admitted.dispatch(),
            JOB_NS + 1,
            RunState::Exited,
            stopped,
            true
        ),
        Err(Error::Budget)
    );
    assert_eq!(
        scheduler.cpu_window_usage(0, stopped),
        Ok((JOB_NS + 1, COMPLETION_NS))
    );
    assert_eq!(
        scheduler.recover_cpu(
            0,
            CpuLayout {
                generation: 8,
                ..layout()
            },
            stopped + 1
        ),
        Err(Error::Busy)
    );
    assert_eq!(
        scheduler.remove(admitted.dispatch().thread),
        Err(Error::Busy)
    );
    scheduler
        .complete_completion(0, completion, 20, stopped + 20)
        .unwrap();
    assert_eq!(
        scheduler.cpu_window_usage(0, stopped + 21),
        Ok((JOB_NS + 21, 0))
    );
    assert_eq!(scheduler.quarantine_mask(), 1);
    scheduler.remove(admitted.dispatch().thread).unwrap();
}

#[test]
fn wall_tail_reserves_completion_and_refusal_creates_no_receipt() {
    let mut scheduler = scheduler(50_000_000);
    let window = cyxia_prototype::domains::WINDOW_NS;
    assert_eq!(
        scheduler.dispatch_with_completion_reserve(
            0,
            layout(),
            window - 5_000_000 + 1,
            JOB_NS,
            5_000_000,
            COMPLETION_NS,
        ),
        Ok(None)
    );
    assert_eq!(scheduler.stats().dispatches, 0);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), window - 250_000, JOB_NS, 0, COMPLETION_NS)
        .unwrap()
        .unwrap();
    assert_eq!(admitted.dispatch().reserved_ns, 150_000);
    assert_eq!(admitted.dispatch().stop_at_ns, window - COMPLETION_NS);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(250_000));
}

#[test]
fn logical_completion_supply_has_no_special_cpu_number() {
    // Host owner-state coverage only; these are not native 1/2/4 CPU runs.
    for cpu in [0, 1, 3, 63] {
        let placement = CpuLayout {
            business_mask: u64::MAX,
            healthy_mask: u64::MAX,
            generation: 7,
        };
        let mut scheduler = Scheduler::new();
        scheduler.register_group(key(900)).unwrap();
        scheduler
            .admit(
                ThreadSpec {
                    key: key(256),
                    group: key(900),
                    cpu: cpu as u16,
                    allowed_mask: u64::MAX,
                    minimum_ns: 0,
                    budget_ns: 50_000_000,
                },
                placement,
                1,
            )
            .unwrap();
        let admitted = scheduler
            .dispatch_with_completion_reserve(cpu, placement, 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
        scheduler
            .confirm_dispatch_stopped(admitted.completion(), |_| Ok(ExecutionStop::Returned))
            .unwrap();
        let completion = scheduler
            .begin_completion(cpu, admitted.completion(), placement, 12)
            .unwrap();
        scheduler
            .settle_dispatch(admitted.dispatch(), 10, RunState::Exited, 12, true)
            .unwrap();
        scheduler
            .complete_completion(cpu, completion, 20, 32)
            .unwrap();
        assert_eq!(scheduler.cpu_spent_ns(cpu), Ok(30));
        scheduler.remove(key(256)).unwrap();
    }
}

#[test]
fn paired_supply_cannot_replace_rt_completion_deadlines_with_a_stop_timestamp() {
    use cyxia_prototype::domains::tasks::{DispatchReason, PeriodicContract};
    for late in [false, true] {
        let mut scheduler = scheduler(50_000_000);
        let contract = PeriodicContract {
            anchor_ns: 1,
            period_ns: 50_000_000,
            deadline_ns: 20_000_000,
            budget_ns: 10_000_000,
            priority: 3,
        };
        scheduler
            .admit_realtime(
                ThreadSpec {
                    key: key(257),
                    group: key(900),
                    cpu: 0,
                    allowed_mask: 15,
                    minimum_ns: 0,
                    budget_ns: 30_000_000,
                },
                contract,
                layout(),
                1,
            )
            .unwrap();
        let pair = scheduler
            .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
        let dispatch = pair.dispatch();
        assert_eq!(dispatch.reason, DispatchReason::Realtime);
        let finished = contract.anchor_ns + contract.deadline_ns + u64::from(late);
        let next = contract.anchor_ns + contract.period_ns;
        scheduler
            .confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
            .unwrap();
        let turn = scheduler
            .begin_completion(0, pair.completion(), layout(), 1_000_002)
            .unwrap();
        scheduler
            .complete(dispatch, 1_000_000, RunState::Blocked, 1_000_001)
            .unwrap();
        assert_eq!(
            scheduler.finish_realtime_job(key(257), next, 1_000_003),
            Err(Error::Busy)
        );
        scheduler
            .complete_completion(0, turn, 1_000, finished)
            .unwrap();
        if !late {
            assert_eq!(
                scheduler.finish_realtime_job(key(257), next, finished - 1),
                Err(Error::Range)
            );
        }
        let result = scheduler.finish_realtime_job(
            key(257),
            contract.anchor_ns + contract.period_ns,
            finished,
        );
        assert_eq!(result.is_ok(), !late);
        let status = scheduler.realtime_status(key(257)).unwrap().unwrap();
        assert_eq!(status.consumed_ns, 1_000_000);
        assert_eq!(status.completed, !late);
        assert_eq!(status.revoked, late);
    }
    // A future release does not allow GENERAL completion to introduce a new
    // unanalysed interference interval underneath an admitted RT contract.
    let mut scheduler = scheduler(50_000_000);
    scheduler
        .admit_realtime(
            ThreadSpec {
                key: key(257),
                group: key(900),
                cpu: 0,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: 30_000_000,
            },
            PeriodicContract {
                anchor_ns: 10_000_000,
                period_ns: 50_000_000,
                deadline_ns: 20_000_000,
                budget_ns: 10_000_000,
                priority: 3,
            },
            layout(),
            1,
        )
        .unwrap();
    let general = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    assert_eq!(general.dispatch().thread, key(256));
    assert_eq!(general.dispatch().stop_at_ns, 10_000_000 - COMPLETION_NS);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
}

#[test]
fn proven_no_entry_refunds_business_only_after_paid_completion_has_started() {
    let mut scheduler = scheduler(50_000_000);
    let admitted = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = admitted.dispatch();
    assert_eq!(scheduler.cancel_unstarted(dispatch, 2), Err(Error::Busy));
    scheduler
        .confirm_dispatch_stopped(admitted.completion(), |exact| {
            assert_eq!(exact, dispatch); // Native caller also proves no entry.
            Ok(ExecutionStop::NotEntered)
        })
        .unwrap();
    let completion = scheduler
        .begin_completion(0, admitted.completion(), layout(), 12)
        .unwrap();
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 0, RunState::Runnable, 12, true),
        Err(Error::Conflict),
        "NotEntered cannot acknowledge execution of a workload"
    );
    scheduler
        .settle_dispatch(dispatch, 0, RunState::Runnable, 12, false)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, 12), Ok((0, COMPLETION_NS)));
    assert_eq!(scheduler.thread_cpu_ns(dispatch.thread), Ok(0));
    scheduler
        .complete_completion(0, completion, 20, 32)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, 32), Ok((20, 0)));
    assert_eq!(scheduler.policy_receipt(dispatch.group), Ok(0));
}

#[test]
fn last_group_and_last_slot_keep_exact_custody_until_completion() {
    use cyxia_contracts::task_capacity::TaskCapacity;
    exercise_completion_slot(TaskCapacity::STORAGE);
    // The extended build must reject the next admission at the active
    // prefix, even when the last word still holds physically backed slots.
    if TaskCapacity::STORAGE != TaskCapacity::BASELINE {
        exercise_completion_slot(TaskCapacity::new(17, 97, 64).unwrap());
    }
}

fn exercise_completion_slot(cap: cyxia_contracts::task_capacity::TaskCapacity) {
    use cyxia_prototype::domains::tasks::SchedulingProfile;
    let mut scheduler = Scheduler::new_with_capacity(SchedulingProfile::REFERENCE, cap);
    let group = |i: usize| key(1_000 + i as u64);
    for i in 0..cap.groups() {
        scheduler.register_group(group(i)).unwrap();
    }
    assert_eq!(
        scheduler.register_group(group(cap.groups())),
        Err(Error::Capacity)
    );
    // Only the last slot is runnable on CPU1. Its completion must not
    // fence the CPU0 worker with the same index in another word.
    let last = cap.threads() - 1;
    let spec = |i: usize| ThreadSpec {
        key: key(1 + i as u64),
        group: group(if i == last { cap.groups() - 1 } else { 0 }),
        cpu: u16::from(i == last),
        allowed_mask: 3,
        minimum_ns: 0,
        budget_ns: 100,
    };
    for i in 0..cap.threads() {
        scheduler.admit(spec(i), layout(), 0).unwrap();
    }
    let pending = spec(cap.threads());
    assert_eq!(scheduler.admit(pending, layout(), 0), Err(Error::Capacity));
    let tail = spec(last);
    let pair = scheduler
        .dispatch_with_completion_reserve(1, layout(), 1, 10, 0, 2)
        .unwrap()
        .unwrap();
    assert_eq!(pair.dispatch().thread, tail.key);
    assert_eq!(
        scheduler
            .group_resource_observation(tail.group, 1)
            .unwrap()
            .queued_runnable,
        0
    );
    scheduler
        .confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = scheduler
        .begin_completion(1, pair.completion(), layout(), 8)
        .unwrap();
    scheduler
        .settle_dispatch(pair.dispatch(), 7, RunState::Exited, 8, true)
        .unwrap();
    assert_eq!(scheduler.remove(tail.key), Err(Error::Busy));
    let low = spec(last % 64);
    if last >= 64 {
        scheduler.remove(low.key).unwrap();
        scheduler.admit(low, layout(), 8).unwrap();
        assert_eq!(scheduler.remove(tail.key), Err(Error::Busy));
    }
    scheduler.complete_completion(1, turn, 1, 9).unwrap();
    scheduler.remove(tail.key).unwrap();
    scheduler.admit(pending, layout(), 9).unwrap();
    assert_eq!(scheduler.thread_count(), cap.threads());
    assert_eq!(
        scheduler.complete_completion(1, turn, 1, 9),
        Err(Error::Stale)
    );
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(8));
    assert_eq!(scheduler.thread_cpu_ns(pending.key), Ok(0));
}
