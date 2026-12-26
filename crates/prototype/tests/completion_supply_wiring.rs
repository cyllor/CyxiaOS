//! L5 (S5) scheduler/model-side wiring evidence: the F02-01 stopped-completion
//! supply driven through the *real* production Scheduler dispatch/settle path by
//! `CompletionSupply`. These are host owner/accounting tests. They do NOT run a
//! native task body, capture a hardware stop, or certify CPU0 business admission,
//! role migration, or 1/2/4-CPU native placement (all NOT_RUN; the native
//! resident-loop caller is L1's `signed_resident.rs`).
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{
        BusinessReceipt, CPU_BUDGET_NS, CompletionReceipt, CompletionSupply, CpuLayout,
        ExecutionStop, PeriodicContract, RunState, Scheduler, ThreadSpec,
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
fn driver_wires_supply_through_real_dispatch_and_settle_on_the_original_cpu() {
    let mut s = scheduler(50_000_000);
    let supply =
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    let dispatch = supply.dispatch();
    assert_eq!(dispatch.reserved_ns, JOB_NS);
    assert_eq!(dispatch.core_generation, layout().generation);
    assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(s.active(0), Some(dispatch));

    // The business body returns; its receipt is not yet settled. The trusted
    // owner proves the exact stop. The original debt stays active.
    supply
        .confirm_stop(&mut s, |observed| {
            assert_eq!(observed, dispatch);
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    assert!(supply.is_stopped(&s).unwrap());
    assert_eq!(s.active(0), Some(dispatch));

    // During the unsettled-receipt window the independent completion work still
    // obtains supply on the ORIGINAL CPU, without any new debit or quota.
    let turn = supply
        .begin_completion(&mut s, 0, layout(), 10_001)
        .unwrap();
    assert_eq!(turn.reserved_ns(), COMPLETION_NS);
    assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(s.active(0), Some(dispatch));
    // Normal dispatch / control / relocation remain fenced by the unpaid debt.
    assert_eq!(s.dispatch(0, layout(), 10_002, JOB_NS), Err(Error::Busy));
    assert_eq!(
        s.relocate(dispatch.thread, 1, layout(), 10_003),
        Err(Error::Busy)
    );
    // The supply cannot be consumed on a different CPU, and a second turn on
    // the original CPU is refused (one prepaid interval, no re-issue).
    assert_eq!(
        supply.begin_completion(&mut s, 1, layout(), 10_004),
        Err(Error::Auth)
    );
    assert_eq!(
        supply.begin_completion(&mut s, 0, layout(), 10_005),
        Err(Error::Busy)
    );

    // Two independent measurements settle business first, then the service.
    supply
        .settle(
            &mut s,
            0,
            turn,
            BusinessReceipt {
                actual_ns: 10_000,
                state: RunState::Runnable,
                finished_ns: 10_001,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 20_000,
                finished_ns: 30_003,
            },
        )
        .unwrap();
    assert_eq!(s.active(0), None);
    assert_eq!(s.cpu_spent_ns(0), Ok(30_000));
    // Only the business interval is attributed to the thread; the completion
    // service is charged to the physical/control CPU ledger, not re-executed.
    assert_eq!(s.thread_cpu_ns(dispatch.thread), Ok(10_000));
    // Replaying the wired settle cannot refund or re-sell either receipt.
    assert_eq!(
        supply.settle(
            &mut s,
            0,
            turn,
            BusinessReceipt {
                actual_ns: 10_000,
                state: RunState::Runnable,
                finished_ns: 10_001,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 20_000,
                finished_ns: 30_003,
            },
        ),
        Err(Error::Stale)
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(30_000));
    assert!(s.dispatch(0, layout(), 30_004, JOB_NS).unwrap().is_some());
}

#[test]
fn driver_settle_enforces_completion_started_then_business_before_service() {
    let mut s = scheduler(50_000_000);
    let supply =
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let business = BusinessReceipt {
        actual_ns: 10,
        state: RunState::Runnable,
        finished_ns: 12,
        ran_workload: true,
    };
    // Business cannot settle before the completion turn has started.
    assert_eq!(
        supply.settle_business(&mut s, business),
        Err(Error::NotReady)
    );
    let turn = supply.begin_completion(&mut s, 0, layout(), 12).unwrap();
    // Service cannot settle while the business credit is still outstanding.
    assert_eq!(
        supply.settle_completion(
            &mut s,
            0,
            turn,
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        ),
        Err(Error::Busy)
    );
    assert_eq!(s.active(0), Some(supply.dispatch()));
    supply.settle_business(&mut s, business).unwrap();
    supply
        .settle_completion(
            &mut s,
            0,
            turn,
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        )
        .unwrap();
    assert_eq!(s.cpu_spent_ns(0), Ok(30));
}

#[test]
fn driver_proven_no_entry_settles_zero_business_then_paid_completion() {
    let mut s = scheduler(50_000_000);
    let supply =
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    let dispatch = supply.dispatch();
    supply
        .confirm_stop(&mut s, |exact| {
            assert_eq!(exact, dispatch);
            Ok(ExecutionStop::NotEntered)
        })
        .unwrap();
    let turn = supply.begin_completion(&mut s, 0, layout(), 12).unwrap();
    // NotEntered cannot acknowledge a ran workload.
    assert_eq!(
        supply.settle_business(
            &mut s,
            BusinessReceipt {
                actual_ns: 0,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: true,
            },
        ),
        Err(Error::Conflict)
    );
    supply
        .settle(
            &mut s,
            0,
            turn,
            BusinessReceipt {
                actual_ns: 0,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: false,
            },
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        )
        .unwrap();
    assert_eq!(s.thread_cpu_ns(dispatch.thread), Ok(0));
    assert_eq!(s.cpu_spent_ns(0), Ok(20));
    assert_eq!(s.policy_receipt(dispatch.group), Ok(0));
}

#[test]
fn driver_reserves_an_admitted_rt_pair_without_renewing_the_job() {
    let mut s = scheduler(50_000_000);
    s.admit_realtime(
        ThreadSpec {
            key: key(257),
            group: key(900),
            cpu: 0,
            allowed_mask: 15,
            minimum_ns: 0,
            budget_ns: 30_000_000,
        },
        PeriodicContract {
            anchor_ns: 1,
            period_ns: 50_000_000,
            deadline_ns: 20_000_000,
            budget_ns: 10_000_000,
            priority: 3,
        },
        layout(),
        1,
    )
    .unwrap();
    let supply =
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    assert_eq!(s.active(0), Some(supply.dispatch()));
    assert_eq!(supply.dispatch().thread, key(257));
    assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(s.stats().dispatches, 1);
    let before = s.realtime_status(key(257)).unwrap();
    assert_eq!(
        CompletionSupply::reserve(&mut s, 0, layout(), 2, JOB_NS, 5_000_000, COMPLETION_NS),
        Err(Error::Busy)
    );
    assert_eq!(s.realtime_status(key(257)).unwrap(), before);

    // Preflight an impossible stop before starting service. Preserve the
    // clock failure and both prepaid debits, including for a later retry.
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    assert_eq!(
        s.check_stopped_completion(
            supply.dispatch(),
            supply.completion(),
            ExecutionStop::Returned,
            Some((0, 2)),
        ),
        Err(Error::Range)
    );
    assert!(s.realtime_status(key(257)).unwrap().unwrap().revoked);
    assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(s.active(0), Some(supply.dispatch()));
}

#[test]
fn driver_preserves_generation_identity_and_cumulative_debt_anchors() {
    let mut s = scheduler(50_000_000);
    let first = CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let d1 = first.dispatch();
    first
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let t1 = first.begin_completion(&mut s, 0, layout(), 12).unwrap();
    first
        .settle(
            &mut s,
            0,
            t1,
            BusinessReceipt {
                actual_ns: 10,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: 32,
            },
        )
        .unwrap();
    // A second paired cycle on the same identity keeps the cumulative anchors:
    // sequence advances, generation is unchanged, thread consumption accumulates.
    let second =
        CompletionSupply::reserve(&mut s, 0, layout(), 33, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    let d2 = second.dispatch();
    assert!(d2.sequence > d1.sequence);
    assert_eq!(d2.core_generation, d1.core_generation);
    assert_eq!(d2.thread, d1.thread);
    second
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let t2 = second.begin_completion(&mut s, 0, layout(), 40).unwrap();
    let receipt = CompletionReceipt {
        actual_ns: 7,
        finished_ns: 48,
    };
    let business = BusinessReceipt {
        actual_ns: 5,
        state: RunState::Runnable,
        finished_ns: 40,
        ran_workload: true,
    };
    // A stale turn must not settle even the business side of a newer pair.
    assert_eq!(
        second.settle(&mut s, 0, t1, business, receipt),
        Err(Error::Stale)
    );
    assert_eq!(s.active(0), Some(d2));
    assert_eq!(
        second.settle(&mut s, 1, t2, business, receipt),
        Err(Error::Auth)
    );
    assert_eq!(s.active(0), Some(d2));
    assert_eq!(s.cpu_spent_ns(0), Ok(30 + JOB_NS + COMPLETION_NS));
    second.settle_business(&mut s, business).unwrap();
    // Conversely a stale supply handle cannot endorse the current turn.
    assert_eq!(
        first.settle_completion(&mut s, 0, t2, receipt),
        Err(Error::Stale)
    );
    second.settle_completion(&mut s, 0, t2, receipt).unwrap();
    assert_eq!(s.thread_cpu_ns(d1.thread), Ok(15));
    assert_eq!(s.cpu_spent_ns(0), Ok(30 + 12));
    // The old receipt cannot hit the new cycle's reservation.
    assert_eq!(
        first.settle_completion(
            &mut s,
            0,
            t1,
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: 49,
            },
        ),
        Err(Error::Stale)
    );
}

#[test]
fn driver_supply_survives_a_cross_window_unsettled_receipt_without_refresh() {
    let mut s = scheduler(50_000_000);
    let supply =
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS)
            .unwrap()
            .unwrap();
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let later = 2 * WINDOW_NS + 1;
    let turn = supply
        .begin_completion(&mut s, 0, layout(), later + 10)
        .unwrap();
    // The prepaid allowance is retained, not replenished, across windows.
    assert_eq!(turn.reserved_ns(), COMPLETION_NS);
    assert_eq!(s.cpu_spent_ns(0), Ok(JOB_NS + COMPLETION_NS));
    assert_eq!(
        s.cpu_window_usage(0, later),
        Ok((0, JOB_NS + COMPLETION_NS))
    );
    supply
        .settle(
            &mut s,
            0,
            turn,
            BusinessReceipt {
                actual_ns: 10,
                state: RunState::Runnable,
                finished_ns: later + 10,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 20,
                finished_ns: later + 30,
            },
        )
        .unwrap();
    assert_eq!(s.cpu_window_usage(0, later + 31), Ok((30, 0)));
    assert_eq!(s.thread_cpu_ns(supply.dispatch().thread), Ok(10));
}

#[test]
fn driver_full_root_promise_defers_without_minting_completion_credit() {
    let mut s = scheduler(CPU_BUDGET_NS);
    assert_eq!(
        CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5_000_000, COMPLETION_NS),
        Ok(None)
    );
    assert_eq!(s.active(0), None);
    assert_eq!(s.cpu_spent_ns(0), Ok(0));
    assert_eq!(s.stats().dispatches, 0);
}
