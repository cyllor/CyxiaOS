"""F02 G3 signed ABI3 stopped-completion settlement.

Exercise the production scheduler and native adapter with synthetic PMU and
wall samples. Actual guest capture is independent from these host checks.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block
from tests.host.test_native_arena_recovery import scheduler_source


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SUPPLY = BUSINESS.with_suffix("") / "completion_supply.rs"
BUILD = ROOT / "kernel/build.rs"


HARNESS = r'''
const BUSINESS_CORES: usize = 3;
const BUSINESS_RECORDS: usize = 4;
const BUSINESS_FAULT: u64 = 0x5342_0001;
fn fatal(_: u64) -> ! { panic!("fatal") }
#[path = "ACTUAL_COMPLETION_SUPPLY"]
mod completion_supply;

use std::cell::Cell;
use domains::{Error, ObjectKey, WINDOW_NS};
use domains::tasks::{
    CPU_BUDGET_NS, CompletionReceipt, CompletionReservation, CpuLayout, Dispatch, DispatchReason, ExecutionStop,
    PeriodicContract, RunState, Scheduler, ThreadSpec,
};

const CPU: usize = 2;
const MS: u64 = 1_000_000;
const NATIVE: u64 = 4 * MS;
const HEADROOM: u64 = 5 * MS;
const RESERVE: u64 = 1_000_000;
const TURN: u64 = 250_000;

fn layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1110, healthy_mask: 0b1110, generation: 7 }
}
fn cpu0_layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1111, healthy_mask: 0b1111, generation: 7 }
}
fn key(id: u64) -> ObjectKey { ObjectKey { id, generation: 7 } }
fn root_spec(cpu: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(0x100 + u64::from(cpu)),
        group: key(0x100),
        cpu,
        allowed_mask: 0b1110,
        minimum_ns: 0,
        budget_ns,
    }
}
fn cpu0_spec(budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(0x104),
        group: key(0x100),
        cpu: 0,
        allowed_mask: 1,
        minimum_ns: 0,
        budget_ns,
    }
}
fn candidate(budget_ns: u64) -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    for cpu in [1u16, 2, 3] {
        s.admit(root_spec(cpu, budget_ns), layout(), 1).unwrap();
    }
    s.admit(cpu0_spec(budget_ns), cpu0_layout(), 1).unwrap();
    s
}
fn wall(cell: &Cell<u64>, step: u64) -> u64 {
    let value = cell.get();
    cell.set(value + step);
    value
}
fn cpu(cell: &Cell<u64>, step: u64) -> u64 {
    let value = cell.get();
    cell.set(value + step);
    value
}

#[test]
fn candidate_profile_prepays_and_settles_business_then_measured_completion() {
    assert_eq!(completion_supply::admission_reserve_ns(), RESERVE);
    assert_eq!(
        completion_supply::admission_budget_ns(CPU_BUDGET_NS),
        CPU_BUDGET_NS - RESERVE,
    );
    let mut s = candidate(completion_supply::admission_budget_ns(CPU_BUDGET_NS));
    assert_eq!(s.committed_ns(CPU), CPU_BUDGET_NS - RESERVE);
    assert_eq!(s.thread_count(), BUSINESS_RECORDS);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert_eq!(d.reserved_ns, NATIVE);
    let reservation = paired.expect("candidate profile must prepay completion");
    assert_eq!(s.active(CPU), Some(d));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
    // The paired grant cannot be cancelled or resized through the old API.
    assert_eq!(s.cancel_unstarted(d, 2), Err(Error::Busy));
    assert_eq!(s.resize_dispatch(d, NATIVE / 2), Err(Error::Busy));

    let stopped = 1_500_000;
    let wall_now = Cell::new(stopped);
    let cpu_now = Cell::new(1_000);
    let mut service = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
    let result = completion_supply::settle(
        &mut s, completion_supply::Stopped {
            dispatch: d, reservation, state: RunState::Runnable,
            entered: true, failed: false, cost_ns: 1_500_000, stopped_ns: stopped,
        }, layout(), || wall(&wall_now, 10), || cpu(&cpu_now, 1_000), &mut service,
    );
    assert_eq!(service, CompletionReceipt { actual_ns: 1_000, finished_ns: stopped + 10 });
    assert_eq!(result, Ok(()));
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.thread_cpu_ns(d.thread), Ok(1_500_000));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(1_500_000 + 1_000));
    // Both debts are settled; a later window can dispatch again.
    let later = WINDOW_NS + 1;
    // `paired` is a Copy `Option`; clear it explicitly so the later-window
    // assertion cannot pass on the previous window's stale reservation.
    paired = None;
    assert!(completion_supply::dispatch(
        &mut s, CPU, layout(), later, NATIVE, HEADROOM, &mut paired,
    ).unwrap().is_some());
    let later_reservation = paired.expect(
        "the later window must acquire a fresh paired completion reservation",
    );
    assert_ne!(later_reservation, reservation);
    // The new window resets the physical ledger and then debits exactly the
    // fresh business slice plus its prepaid completion allowance.
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
}

#[test]
fn default_full_ninety_ms_promise_has_no_room_for_completion_reserve() {
    let mut s = candidate(CPU_BUDGET_NS);
    // Direct API evidence: with the whole 90 ms promised to the root, the
    // paired reservation defers and creates no debit.
    assert_eq!(
        s.dispatch_with_completion_reserve(CPU, layout(), 1, NATIVE, HEADROOM, RESERVE),
        Ok(None),
    );
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));

    // A required paired dispatch must defer, never silently downgrade.
    let mut paired = None;
    assert_eq!(completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ), Ok(None));
    assert!(paired.is_none());
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
}

#[test]
fn paired_realtime_deadline_bounds_on_cpu0_and_worker() {
    assert_eq!(completion_supply::admission_completion_ns(), TURN);
    for cpu in [0, CPU] {
        for (deadline_ns, delay, expected) in [
            (NATIVE, 0, NATIVE - TURN),
            (NATIVE + TURN - 1, 0, NATIVE - 1),
            (NATIVE + TURN, 0, NATIVE),
            (NATIVE + TURN, 1, NATIVE - 1),
            (NATIVE + TURN + 1, 1, NATIVE),
        ] {
            let mut s = Scheduler::new();
            s.register_group(key(0x100)).unwrap();
            let cap = completion_supply::admission_budget_ns(CPU_BUDGET_NS);
            let (spec, placement) = if cpu == 0 {
                (cpu0_spec(cap), cpu0_layout())
            } else {
                (root_spec(cpu as u16, cap), layout())
            };
            // Probe the dispatcher directly even for inputs now rejected by
            // the signed-root policy. A late arrival still shortens a turn.
            s.stage_realtime(
                spec, PeriodicContract {
                    anchor_ns: 0, period_ns: 100 * MS, deadline_ns,
                    budget_ns: NATIVE, priority: 3,
                }, placement, 0,
            ).unwrap();
            assert_eq!(s.activate_staged_realtime(7, 0), Ok(1));
            let mut paired = None;
            let d = completion_supply::dispatch(
                &mut s, cpu, placement, delay, NATIVE, HEADROOM, &mut paired,
            ).unwrap().unwrap();
            assert_eq!(d.reason, DispatchReason::Realtime);
            assert_eq!(d.reserved_ns, expected);
            assert_eq!(s.cpu_spent_ns(cpu), Ok(expected + TURN));
            completion_supply::cancel_prepayment(&mut s, d, paired).unwrap();
            s.cancel_unstarted(d, delay).unwrap();
            assert_eq!(s.cpu_spent_ns(cpu), Ok(0));
            assert_eq!(s.realtime_status(d.thread).unwrap().unwrap().consumed_ns, 0);
        }
    }
}

#[test]
fn admitted_rt_contract_charges_completion_without_funding_another_job() {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    for cpu in [1u16, 3] {
        s.admit(root_spec(cpu, CPU_BUDGET_NS - RESERVE), layout(), 1).unwrap();
    }
    s.admit(
        cpu0_spec(CPU_BUDGET_NS - RESERVE),
        cpu0_layout(),
        1,
    ).unwrap();
    s.admit_realtime(
        root_spec(2, CPU_BUDGET_NS - RESERVE),
        PeriodicContract {
            anchor_ns: 1,
            period_ns: 50 * MS,
            deadline_ns: 20 * MS,
            budget_ns: 10 * MS,
            priority: 3,
        },
        layout(),
        1,
    ).unwrap();
    assert_eq!(s.thread_count(), BUSINESS_RECORDS);
    assert_eq!(s.committed_ns(CPU), CPU_BUDGET_NS - RESERVE);
    let mut paired = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    assert_eq!(d.reason, DispatchReason::Realtime);
    assert_eq!(d.stop_at_ns, 20*MS + 1 - TURN);
    assert_eq!(s.active(CPU), Some(d));
    let wall_now = Cell::new(20*MS);
    let cpu_now = Cell::new(1_000);
    let mut service = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
    let result = completion_supply::settle(
        &mut s, completion_supply::Stopped {
            dispatch: d, reservation, state: RunState::Exited,
            entered: true, failed: false, cost_ns: MS, stopped_ns: MS + 1,
        }, layout(), || wall(&wall_now, 2), || cpu(&cpu_now, 1_000), &mut service,
    );
    assert_eq!(result, Ok(())); // both CPU debits are exact
    assert_eq!(s.cpu_spent_ns(CPU), Ok(MS+1_000));
    let status=s.realtime_status(d.thread).unwrap().unwrap();
    assert_eq!(status.consumed_ns,MS);
    assert!(status.revoked && !status.completed, "local publication was late");
}

#[test]
fn proven_not_entered_paired_grant_settles_zero_business_and_paid_completion() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    let wall_now = Cell::new(100);
    let cpu_now = Cell::new(1_000);
    let mut service = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
    let result = completion_supply::settle(
        &mut s, completion_supply::Stopped {
            dispatch: d, reservation, state: RunState::Runnable,
            entered: false, failed: false, cost_ns: 0, stopped_ns: 100,
        }, layout(), || wall(&wall_now, 10), || cpu(&cpu_now, 1_000), &mut service,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.thread_cpu_ns(d.thread), Ok(0));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(1_000));
}

#[test]
fn entered_paired_grant_with_unknown_zero_cost_keeps_its_reservation() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    let wall_now = Cell::new(100);
    let cpu_now = Cell::new(1_000);
    let mut service = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
    let result = completion_supply::settle(
        &mut s, completion_supply::Stopped {
            dispatch: d, reservation, state: RunState::Runnable,
            entered: true, failed: false, cost_ns: 0, stopped_ns: 100,
        }, layout(), || wall(&wall_now, 10), || cpu(&cpu_now, 1_000), &mut service,
    );
    assert_eq!(result, Err(Error::NotReady));
    assert_eq!(s.active(CPU), Some(d));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
    assert_eq!(s.dispatch_stopped(d), Ok(true));
    // The trusted owner can later supply the original measured cost. The
    // rejected record must not strand the only prepaid service interval.
    let result = completion_supply::settle(
        &mut s, completion_supply::Stopped {
            dispatch: d, reservation, state: RunState::Runnable,
            entered: true, failed: false, cost_ns: 99, stopped_ns: 100,
        }, layout(), || wall(&wall_now, 10), || cpu(&cpu_now, 1_000), &mut service,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(99 + 1_000));
    assert_eq!(s.thread_cpu_ns(d.thread), Ok(99));
}

#[test]
fn unknown_rt_cost_retains_the_original_pair_and_never_revives_the_job() {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    s.admit_realtime(
        root_spec(CPU as u16, CPU_BUDGET_NS - RESERVE),
        PeriodicContract {
            anchor_ns: 1, period_ns: 50*MS, deadline_ns: 20*MS,
            budget_ns: 10*MS, priority: 3,
        }, layout(), 1,
    ).unwrap();
    let mut paired = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    let wall_now = Cell::new(100);
    let cpu_now = Cell::new(1_000);
    let mut service = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
    for cost_ns in [0, 99] {
        let result = completion_supply::settle(
            &mut s, completion_supply::Stopped {
                dispatch: d, reservation, state: RunState::Exited,
                entered: true, failed: true, cost_ns, stopped_ns: 100,
            }, layout(), || wall(&wall_now, 10), || cpu(&cpu_now, 1_000), &mut service,
        );
        let status = s.realtime_status(d.thread).unwrap().unwrap();
        assert_eq!(status.failure, Some(domains::tasks::RealtimeFailure::Clock));
        assert!(!status.completed);
        assert_eq!(status.consumed_ns, cost_ns);
        if cost_ns == 0 {
            assert_eq!(result, Err(Error::NotReady));
            assert_eq!(s.active(CPU), Some(d));
            assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(s.active(CPU), None);
            assert_eq!(s.cpu_spent_ns(CPU), Ok(99 + 1_000));
        }
    }
}

#[test]
fn recovery_cannot_transfer_running_or_started_work_or_refund_a_returned_grant() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let r = paired.unwrap();
    assert_eq!(s.release_unused_completion(d, r), Err(Error::NotReady));
    assert_eq!(completion_supply::recover(&mut s, d, r, true, 4, 3), Err(Error::Range));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE+TURN));
    s.confirm_dispatch_stopped(r, |_| Ok(ExecutionStop::Returned)).unwrap();
    let turn = s.begin_completion(CPU, r, layout(), 4).unwrap();
    assert_eq!(s.release_unused_completion(d, r), Err(Error::Busy));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE+TURN));
    s.complete(d, 3, RunState::Runnable, 4).unwrap();
    s.complete_completion(CPU, turn, 2, 6).unwrap();
    let mut next = None;
    let d2 = completion_supply::dispatch(
        &mut s, CPU, layout(), 7, NATIVE, HEADROOM, &mut next,
    ).unwrap().unwrap();
    assert_eq!(completion_supply::recover(&mut s, d, r, true, 4, 8), Err(Error::Stale));
    completion_supply::recover(&mut s, d2, next.unwrap(), true, 8, 9).unwrap();
    assert_eq!(s.cpu_spent_ns(CPU), Ok(5+NATIVE));
    assert_eq!(s.cancel_unstarted(d2, 10), Err(Error::Busy));
    assert_eq!(s.resize_dispatch(d2, 1), Err(Error::Busy));
    assert_eq!(s.settle_dispatch(d2, 0, RunState::Exited, 10, false), Err(Error::NotReady));
    assert_eq!(s.active(CPU), Some(d2));
    s.settle_dispatch(d2, 2, RunState::Exited, 10, false).unwrap();
    assert_eq!(s.cpu_spent_ns(CPU), Ok(7));
}

#[test]
fn conflicting_stop_cannot_release_or_spend_a_prepaid_turn() {
    for entered in [false, true] {
        let mut s = candidate(CPU_BUDGET_NS - RESERVE);
        let mut paired = None;
        let d = completion_supply::dispatch(
            &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
        ).unwrap().unwrap();
        let r = paired.unwrap();
        let stop = if entered { ExecutionStop::Returned } else { ExecutionStop::NotEntered };
        s.confirm_dispatch_stopped(r, |_| Ok(stop)).unwrap();
        if entered {
            assert_eq!(completion_supply::cancel_prepayment(&mut s, d, paired), Err(Error::Conflict));
        }
        assert_eq!(
            completion_supply::recover(&mut s, d, r, !entered, 4, 5),
            Err(Error::Conflict),
        );
        let mut receipt = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
        assert_eq!(
            completion_supply::settle(
                &mut s, completion_supply::Stopped {
                    dispatch: d, reservation: r, state: RunState::Runnable,
                    entered: !entered, failed: true, cost_ns: 2, stopped_ns: 4,
                }, layout(), || 5, || 1, &mut receipt,
            ),
            Err(Error::Conflict),
        );
        assert_eq!(s.active(CPU), Some(d));
        assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
        completion_supply::recover(&mut s, d, r, entered, 4, 6).unwrap();
        assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE));
        s.settle_dispatch(d, if entered { 2 } else { 0 }, RunState::Exited, 6, entered).unwrap();
        assert_eq!(s.cpu_spent_ns(CPU), Ok(if entered { 2 } else { 0 }));
    }
}

#[test]
fn invalid_stop_order_does_not_consume_the_only_completion_turn() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 10, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    for stopped_ns in [9, 21, 20] {
        let mut receipt = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
        let pmu = Cell::new(1);
        let result = completion_supply::settle(
            &mut s, completion_supply::Stopped {
                dispatch: d, reservation, state: RunState::Runnable,
                entered: true, failed: false, cost_ns: 2, stopped_ns,
            }, layout(), || 20, || cpu(&pmu, 3), &mut receipt,
        );
        if stopped_ns == 20 {
            assert_eq!(result, Ok(()));
            assert_eq!(s.cpu_spent_ns(CPU), Ok(5));
        } else {
            assert_eq!(result, Err(Error::Range));
            // The stop remains known even though its timestamp is unusable.
            assert_eq!(s.dispatch_stopped(d), Ok(true));
            assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
        }
    }
}

#[test]
fn short_job_tail_cancels_both_debits_before_entry_with_no_reissue() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, CPU_BUDGET_NS, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert!(d.reserved_ns < CPU_BUDGET_NS);
    completion_supply::cancel_prepayment(&mut s, d, paired).unwrap();
    assert_eq!(s.cpu_spent_ns(CPU), Ok(d.reserved_ns));
    s.cancel_unstarted(d, 2).unwrap();
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
    assert_eq!(completion_supply::cancel_prepayment(&mut s, d, paired), Err(Error::Stale));
}

#[test]
fn a_late_gate_or_preemption_does_not_add_wall_delay_to_either_cpu_debit() {
    for (stopped, begin, expected_carry) in [
        (5 * MS, WINDOW_NS - 100, 1_000),
        (5 * MS, 2 * WINDOW_NS + 100, 1_000),
        (WINDOW_NS + 1, WINDOW_NS + 100, NATIVE + 1_000),
    ] {
        let mut s = candidate(completion_supply::admission_budget_ns(CPU_BUDGET_NS));
        let mut paired = None;
        let d = completion_supply::dispatch(
            &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
        ).unwrap().unwrap();
        let clock = Cell::new(begin);
        let pmu = Cell::new(1);
        let mut receipt = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
        completion_supply::settle(
            &mut s, completion_supply::Stopped {
                dispatch: d, reservation: paired.unwrap(), state: RunState::Runnable,
                entered: true, failed: false, cost_ns: NATIVE, stopped_ns: stopped,
            }, layout(), || wall(&clock, 100_000), || cpu(&pmu, 1_000), &mut receipt,
        ).unwrap();
        assert_eq!(receipt.actual_ns, 1_000);
        assert_eq!(s.stats().actual_ns, NATIVE);
        assert_eq!(s.thread_cpu_ns(d.thread), Ok(NATIVE));
        assert_eq!(s.cpu_window_usage(CPU, receipt.finished_ns), Ok((expected_carry, 0)));
        assert_eq!(s.quarantine_mask(), 0);
    }
}

#[test]
fn business_and_service_overruns_observe_distinct_recovery_boundaries() {
    for (business, service, stopped, may_recover_now) in [
        (NATIVE + 1, 50_000, 49_830_992, true),
        (NATIVE, TURN + 1, 49_830_992, false),
        (NATIVE + 1, 50_000, WINDOW_NS + 1, false),
    ] {
        let mut s = candidate(completion_supply::admission_budget_ns(CPU_BUDGET_NS));
        let mut paired = None;
        let d = completion_supply::dispatch(
            &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
        ).unwrap().unwrap();
        let clock = Cell::new(stopped);
        let pmu = Cell::new(1);
        let mut receipt = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
        let result = completion_supply::settle(
            &mut s, completion_supply::Stopped {
                dispatch: d, reservation: paired.unwrap(), state: RunState::Runnable,
                entered: true, failed: false, cost_ns: business, stopped_ns: stopped,
            }, layout(), || wall(&clock, service), || cpu(&pmu, service), &mut receipt,
        );
        assert_eq!(result, Err(Error::Budget));
        assert_eq!(s.quarantine_mask(), 1 << CPU);
        assert_eq!(s.active(CPU), None);
        assert_eq!(s.cpu_spent_ns(CPU), Ok(business + service));
        assert_eq!(s.recover_cpu(CPU, layout(), receipt.finished_ns), Err(Error::Stale));
        let next = CpuLayout { generation: layout().generation + 1, ..layout() };
        let can_recover = s.recover_cpu(CPU, next, receipt.finished_ns);
        if may_recover_now {
            assert_eq!(can_recover, Ok(()));
        } else {
            assert_eq!(can_recover, Err(Error::Busy));
            let boundary = (receipt.finished_ns / WINDOW_NS + 1) * WINDOW_NS;
            assert_eq!(s.recover_cpu(CPU, next, boundary), Ok(()));
        }
    }
}

#[test]
fn repeated_full_service_turns_defer_only_fresh_work_until_refill() {
    let mut s = candidate(completion_supply::admission_budget_ns(CPU_BUDGET_NS));
    let mut now = 1;
    let cost = 10_000;
    let mut paid = 0;
    for _ in 0..RESERVE / TURN {
        let mut paired = None;
        let d = completion_supply::dispatch(
            &mut s, CPU, layout(), now, NATIVE, HEADROOM, &mut paired,
        ).unwrap().unwrap();
        let stopped = now + cost;
        let clock = Cell::new(stopped);
        let pmu = Cell::new(1);
        let mut receipt = CompletionReceipt { actual_ns: 0, finished_ns: 0 };
        completion_supply::settle(
            &mut s, completion_supply::Stopped {
                dispatch: d, reservation: paired.unwrap(), state: RunState::Runnable,
                entered: true, failed: false, cost_ns: cost, stopped_ns: stopped,
            }, layout(), || wall(&clock, TURN), || cpu(&pmu, TURN), &mut receipt,
        ).unwrap();
        paid += cost + TURN;
        now = stopped + TURN;
        assert_eq!(s.cpu_spent_ns(CPU), Ok(paid));
        assert_eq!(receipt, CompletionReceipt { actual_ns: TURN, finished_ns: now });
    }
    assert!(paid < CPU_BUDGET_NS);
    let mut paired = None;
    assert_eq!(completion_supply::dispatch(
        &mut s, CPU, layout(), now, NATIVE, HEADROOM, &mut paired,
    ), Ok(None));
    assert!(paired.is_none() && s.active(CPU).is_none());
    assert_eq!(s.cpu_spent_ns(CPU), Ok(paid));
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), WINDOW_NS, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert_eq!(d.window, 1);
    assert!(paired.is_some());
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + TURN));
}

#[test]
fn short_window_tail_never_starts_a_paired_grant() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let now = WINDOW_NS - 4_999_999;
    let mut paired: Option<CompletionReservation> = None;
    let result = completion_supply::dispatch(
        &mut s, CPU, layout(), now, NATIVE, HEADROOM, &mut paired,
    );
    assert_eq!(result, Ok(None));
    assert!(paired.is_none());
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
}
'''


class CompletionSupplyNativeTests(unittest.TestCase):
    def scheduler_source(self):
        """Stage the shared scheduler source plus the L01 profile module.

        The shared helper in ``test_native_arena_recovery`` predates L01's
        validated ``scheduler/profile.rs``; its module declaration otherwise
        stays unresolved in this synthetic crate because only the scheduler
        file is staged at the temporary harness root.  When the profile
        module is present, bind its real source path into the ``mod profile;``
        declaration; on a tree without L01's module the declaration is absent
        and this is a no-op.
        """
        source = scheduler_source()
        profile = ROOT / "crates/prototype/src/domains/tasks/scheduler/profile.rs"
        if profile.is_file() and "mod profile;" in source and 'profile.rs"] mod profile;' not in source:
            self.assertEqual(source.count("mod profile;"), 1)
            source = source.replace(
                "mod profile;",
                '#[path = "' + str(profile) + '"] mod profile;',
                1,
            )
        return source

    def run_harness(self):
        source = self.scheduler_source()
        source += HARNESS.replace("ACTUAL_COMPLETION_SUPPLY", str(SUPPLY))
        with tempfile.TemporaryDirectory(prefix="cyx-completion-native-") as folder:
            path, binary = Path(folder) / "completion.rs", Path(folder) / "completion"
            path.write_text(source)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                 "-o", str(binary)],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"],
                text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("test result: ok.", ran.stdout)
            self.assertIn("0 failed", ran.stdout)
            for case in (
                "candidate_profile_prepays_and_settles_business_then_measured_completion",
                "default_full_ninety_ms_promise_has_no_room_for_completion_reserve",
                "paired_realtime_deadline_bounds_on_cpu0_and_worker",
                "admitted_rt_contract_charges_completion_without_funding_another_job",
                "proven_not_entered_paired_grant_settles_zero_business_and_paid_completion",
                "entered_paired_grant_with_unknown_zero_cost_keeps_its_reservation",
                "unknown_rt_cost_retains_the_original_pair_and_never_revives_the_job",
                "a_late_gate_or_preemption_does_not_add_wall_delay_to_either_cpu_debit",
                "business_and_service_overruns_observe_distinct_recovery_boundaries",
                "repeated_full_service_turns_defer_only_fresh_work_until_refill",
                "short_window_tail_never_starts_a_paired_grant",
                "recovery_cannot_transfer_running_or_started_work_or_refund_a_returned_grant",
                "short_job_tail_cancels_both_debits_before_entry_with_no_reissue",
                "conflicting_stop_cannot_release_or_spend_a_prepaid_turn",
                "invalid_stop_order_does_not_consume_the_only_completion_turn",
            ):
                self.assertIn(case + " ... ok", ran.stdout)
            print(ran.stdout, flush=True)

    def test_actual_completion_supply_adapter_on_the_real_scheduler(self):
        self.run_harness()

    def test_signed_plain_and_rt_root_calls_and_mixed_owner_fence(self):
        business = BUSINESS.read_text()
        module = SUPPLY.read_text()
        build = BUILD.read_text()
        settlement = SUPPLY.with_name("settlement.rs").read_text()
        package = BUILD.with_suffix("") / "business_package.rs"
        self.assertIn('if plain_roots && env::var_os("CYXIA_COMPLETION_SUPPLY").is_none()', package.read_text())
        self.assertIn('if plain_roots && !has_realtime', package.read_text())
        self.assertIn(
            '#[cfg(cyxia_completion_supply)]\n'
            '#[path = "signed_business/completion_supply.rs"]\n'
            'mod completion_supply;', business)
        self.assertEqual(business.count("completion_supply::dispatch("), 2)
        self.assertEqual(business.count("request.completion = paired_completion"), 2)
        self.assertIn("completion_supply::settle(", settlement)
        self.assertIn("completion_supply::recover(", settlement)
        self.assertIn("realtime::settled(", settlement)
        root_turn = block(business, "fn root_turn(")
        self.assertRegex(
            root_turn,
            r"let cost = cost\s*\.\s*checked_add\(receipt\.completion_ns\)"
            r"\s*\.ok_or\(Error::Clock\)\?;",
        )
        self.assertIn("completion_supply::admission_budget_ns(budget_ns)", business)
        self.assertIn("pub(super) const fn admission_budget_ns", module)
        self.assertIn("pub(super) const fn admission_reserve_ns", module)
        self.assertIn("dispatch_with_window_headroom(", business)
        self.assertIn("#[cfg(not(cyxia_completion_supply))]", business)
        # The four scheduler primitives are actually invoked from the candidate
        # path, not described only in comments.
        for call in (
            "scheduler.dispatch_with_completion_reserve(",
            "scheduler.confirm_dispatch_stopped(",
            "scheduler.begin_completion(",
            "scheduler.settle_dispatch(",
            "scheduler.complete_completion(",
        ):
            self.assertIn(call, module)
        # The raw production worker still keeps its original three submission
        # points and mailbox ownership for every non-candidate/fallback turn.
        worker = block(business, "pub(crate) fn worker(")
        self.assertEqual(worker.count("settlement::submit(request)"), 3)
        self.assertEqual(worker.count("pending_permit = Some(permit)"), 3)
        # The cold-build overrides are explicit and validated by build.rs.
        self.assertIn("CYXIA_COMPLETION_SUPPLY", build)
        self.assertIn("cargo:rustc-check-cfg=cfg(cyxia_completion_supply)", build)
        self.assertIn('Ok("1") => println!("cargo:rustc-cfg=cyxia_completion_supply")', build)
        # A forced mixed-owner profile must still fail at compilation.
        for incompatible in (
            "cyxia_business_task_services", "cyxia_file_owner_package",
            "cyxia_resident_net",
        ):
            self.assertIn(incompatible, module)
        self.assertIn("compile_error!", module)


if __name__ == "__main__":
    unittest.main()
