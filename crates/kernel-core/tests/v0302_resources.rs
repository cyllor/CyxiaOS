#![cfg(feature = "v0302-candidate")]

use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TimeNs};
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{Error, recovery_proof_v2::CompletionAuthority as Source},
    v0302::{
        budget::{
            BudgetLedger, Cadence, Error as BudgetError, GrantKey, GrantRegistry, Handoff,
            Interval, Limit, Pool, Shard,
        },
        recovery::{
            Evidence, Fault, Impact, Incident, Obligation, Receipt, Requirement, ScopeStatus,
        },
        time::{ExecutionSample, ExecutionTime, Instant, Timer, TimerClass, TimerKey},
        topology::{CpuRef, CpuTopology, Qualification, Requirements},
    },
};

const FIRST: NonZeroU64 = NonZeroU64::MIN;
const CPU0: CpuRef = CpuRef::new(0, FIRST);
const SECOND: CpuRef = CpuRef::new(1 << 18, FIRST);
const THIRD: CpuRef = CpuRef::new(u64::MAX, FIRST);

fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn now(ns: u64) -> Instant {
    Instant {
        timebase: FIRST,
        time: TimeNs(ns),
    }
}

fn interval(cpu: CpuRef, start: u64, end: u64, elapsed: u64) -> Interval {
    counter_interval(sample(cpu, 0), start, end, elapsed)
}

fn sample(cpu: CpuRef, ticks: u64) -> ExecutionSample {
    ExecutionSample {
        cpu,
        counter_generation: FIRST,
        ticks,
    }
}

fn counter_interval(first: ExecutionSample, start: u64, end: u64, elapsed: u64) -> Interval {
    let last = ExecutionSample {
        ticks: first.ticks + elapsed,
        ..first
    };
    Interval {
        start: now(start),
        end: now(end),
        execution: Some(
            ExecutionTime::measure(first, last, NonZeroU64::new(1_000_000_000).unwrap()).unwrap(),
        ),
    }
}

fn limits(cpu_ns: u64, parallel: usize) -> Limit {
    Limit { cpu_ns, parallel }
}

fn ledgers() -> (BudgetLedger<2, 4>, BudgetLedger<0, 1>) {
    GrantRegistry::<1>::new(FIRST)
        .register(
            key(),
            FIRST,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(0),
        )
        .unwrap()
}

fn key() -> GrantKey {
    GrantKey {
        boot_epoch: FIRST,
        grant: identity(9),
        config_epoch: FIRST,
        authority_epoch: FIRST,
    }
}

fn cadence() -> Cadence {
    Cadence {
        timebase: FIRST,
        anchor_ns: 0,
        period_ns: NonZeroU64::new(100).unwrap(),
    }
}

#[test]
fn authorizing_a_replacement_runtime_preserves_current_consumption() {
    let mut registry = GrantRegistry::<1>::new(FIRST);
    let (mut ordinary, recovery) = registry
        .register::<2, 4, 1>(
            key(),
            FIRST,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(0),
        )
        .unwrap();
    let spent = ordinary.reserve(None, CPU0, now(0), 30).unwrap();
    let other = ordinary.reserve(None, SECOND, now(0), 30).unwrap();
    ordinary
        .dispatch(spent, now(0), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    ordinary
        .dispatch(other, now(0), sample(SECOND, 0), |_, _| Ok(()))
        .unwrap();
    ordinary
        .settle(spent, CPU0, interval(CPU0, 0, 30, 30), None, |_| Ok(()))
        .unwrap();
    ordinary
        .settle(other, SECOND, interval(SECOND, 0, 30, 30), None, |_| Ok(()))
        .unwrap();

    let successor = FIRST.checked_add(1).unwrap();
    let checkpoint = ordinary.checkpoint(FIRST, successor, now(31)).ok().unwrap();
    assert!(matches!(
        registry.register::<2, 4, 1>(
            key(),
            successor,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(32)
        ),
        Err(BudgetError::Conflict),
    ));
    let mut replacement = checkpoint
        .resume(now(32), |handoff| {
            assert_eq!(
                handoff,
                Handoff {
                    key: key(),
                    pool: Pool::Ordinary,
                    previous_owner: FIRST,
                    next_owner: successor,
                    checkpointed_at: now(31),
                }
            );
            Ok(())
        })
        .ok()
        .unwrap();
    assert_eq!(replacement.owner_epoch(), successor);
    assert_eq!(recovery.owner_epoch(), FIRST);
    assert_eq!(recovery.account(None).unwrap().available_ns(), 20);
    assert_eq!(replacement.cancel(spent, CPU0), Err(BudgetError::Stale));
    assert_eq!(
        replacement.reserve(None, SECOND, now(31), 1),
        Err(BudgetError::Clock)
    );
    let next = replacement.reserve(None, SECOND, now(32), 100).unwrap();
    assert_eq!(replacement.lifetime_ns(), 60);
    assert_eq!(replacement.account(None).unwrap().consumed_ns, 60);
    assert_eq!(next.reserved_ns(), 40);
    assert_eq!(next.deadline(), now(72));
    replacement.cancel(next, SECOND).unwrap();
    replacement.roll_window(now(100)).unwrap();
    assert_eq!(replacement.lifetime_ns(), 60);
    assert_eq!(
        replacement
            .reserve(None, THIRD, now(100), 100)
            .unwrap()
            .deadline(),
        now(200)
    );
}

#[test]
fn registration_refuses_reused_logical_grants_and_keeps_failed_slots_free() {
    let mut registry = GrantRegistry::<1>::new(FIRST);
    let next = FIRST.checked_add(1).unwrap();
    let wrong_boot = GrantKey {
        boot_epoch: next,
        ..key()
    };
    assert!(matches!(
        registry.register::<2, 4, 1>(
            wrong_boot,
            FIRST,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(0),
        ),
        Err(BudgetError::Stale),
    ));
    assert!(matches!(
        registry.register::<2, 1, 1>(
            key(),
            FIRST,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(0),
        ),
        Err(BudgetError::Capacity),
    ));
    assert!(
        registry
            .register::<2, 4, 1>(
                key(),
                FIRST,
                cadence(),
                limits(120, 3),
                limits(20, 1),
                now(0),
            )
            .is_ok()
    );
    let changed = [
        GrantKey {
            config_epoch: next,
            ..key()
        },
        GrantKey {
            authority_epoch: next,
            ..key()
        },
        GrantKey {
            grant: Identity {
                generation: 2,
                ..key().grant
            },
            ..key()
        },
    ];
    for key in changed {
        assert!(matches!(
            registry.register::<2, 4, 1>(
                key,
                next,
                cadence(),
                limits(120, 3),
                limits(20, 1),
                now(1),
            ),
            Err(BudgetError::Stale),
        ));
    }
    let different_grant = GrantKey {
        grant: identity(10),
        ..key()
    };
    assert!(matches!(
        registry.register::<2, 4, 1>(
            different_grant,
            FIRST,
            cadence(),
            limits(120, 3),
            limits(20, 1),
            now(1),
        ),
        Err(BudgetError::Capacity),
    ));
}

#[test]
fn unfinished_turns_hold_checkpoint_custody_until_real_settlement() {
    let (mut ordinary, mut recovery) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(1), 10).unwrap();
    let prepared = ordinary.reserve(None, SECOND, now(1), 5).unwrap();
    ordinary
        .dispatch(turn, now(1), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    let successor = FIRST.checked_add(1).unwrap();
    let Err((BudgetError::Busy, mut ordinary)) = ordinary.checkpoint(FIRST, successor, now(2))
    else {
        panic!("a running or prepared turn was checkpointed");
    };
    assert_eq!(ordinary.account(None).unwrap().permits_in_use, 2);
    assert_eq!(ordinary.account(None).unwrap().held_ns, 15);
    assert_eq!(
        ordinary.reserve(None, THIRD, now(2), 1),
        Err(BudgetError::Busy)
    );
    assert_eq!(
        ordinary.dispatch(prepared, now(2), sample(SECOND, 0), |_, _| Ok(())),
        Err(BudgetError::Busy)
    );
    assert!(recovery.reserve(None, THIRD, now(2), 1).is_ok());
    ordinary.cancel(prepared, SECOND).unwrap();
    ordinary.mark_unknown(turn, CPU0).unwrap();
    let Err((BudgetError::Unknown, mut ordinary)) = ordinary.checkpoint(FIRST, successor, now(3))
    else {
        panic!("unknown work was checkpointed");
    };
    assert_eq!(ordinary.account(None).unwrap().held_ns, 10);
    assert_eq!(ordinary.cancel(turn, CPU0), Err(BudgetError::Busy));
    ordinary
        .settle(turn, CPU0, interval(CPU0, 1, 6, 4), None, |_| Ok(()))
        .unwrap();
    assert!(ordinary.admissions_closed());
    let checkpoint = ordinary.checkpoint(FIRST, successor, now(6)).ok().unwrap();
    let ordinary = checkpoint.resume(now(7), |_| Ok(())).ok().unwrap();
    assert_eq!(ordinary.account(None).unwrap().consumed_ns, 4);
    assert_eq!(ordinary.account(None).unwrap().held_ns, 0);
    assert!(!ordinary.admissions_closed());
}

#[test]
fn withdrawal_rejects_stale_clocks_and_recovery_verifies_the_owner_transition() {
    let (mut ordinary, _) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(9), 5).unwrap();
    ordinary.cancel(turn, CPU0).unwrap();
    let successor = FIRST.checked_add(1).unwrap();
    let Err((BudgetError::Stale, ordinary)) = ordinary.checkpoint(successor, successor, now(10))
    else {
        panic!("the present owner epoch was not required");
    };
    let Err((BudgetError::Clock, ordinary)) = ordinary.checkpoint(FIRST, successor, now(8)) else {
        panic!("accepted a checkpoint predating a known reservation");
    };
    let checkpoint = ordinary.checkpoint(FIRST, successor, now(10)).ok().unwrap();
    let wrong_clock = Instant {
        timebase: successor,
        ..now(11)
    };
    let Err((BudgetError::Clock, checkpoint)) = checkpoint.resume(wrong_clock, |_| panic!()) else {
        panic!("resumed on a different clock");
    };
    let Err((BudgetError::Clock, checkpoint)) = checkpoint.resume(now(9), |_| panic!()) else {
        panic!("resumed before the handoff");
    };
    let Err((BudgetError::Unauthorized, checkpoint)) = checkpoint.resume(now(11), |handoff| {
        assert_eq!(handoff.next_owner, successor);
        Err(BudgetError::Unauthorized)
    }) else {
        panic!("resumed without verified fencing");
    };
    let ordinary = checkpoint.resume(now(12), |_| Ok(())).ok().unwrap();
    let Err((BudgetError::Stale, _)) = ordinary.checkpoint(FIRST, successor, now(13)) else {
        panic!("the predecessor started a second handoff");
    };
}

#[test]
fn one_grant_conserves_time_and_permits_across_cpus() {
    let (mut ordinary, _) = ledgers();
    let first = ordinary.reserve(None, CPU0, now(0), 90).unwrap();
    let second = ordinary.reserve(None, SECOND, now(0), 90).unwrap();
    assert_eq!((first.reserved_ns(), second.reserved_ns()), (90, 10));
    assert_eq!(
        ordinary.reserve(None, THIRD, now(0), 1),
        Err(BudgetError::Capacity)
    );
    assert_eq!(
        ordinary.dispatch(first, now(0), sample(SECOND, 0), |_, _| Ok(())),
        Err(BudgetError::Unauthorized)
    );
    ordinary
        .dispatch(first, now(0), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    ordinary
        .dispatch(second, now(0), sample(SECOND, 0), |_, _| Ok(()))
        .unwrap();
    ordinary
        .settle(first, CPU0, interval(CPU0, 0, 40, 30), None, |_| Ok(()))
        .unwrap();
    ordinary
        .settle(second, SECOND, interval(SECOND, 0, 9, 7), None, |_| Ok(()))
        .unwrap();
    assert_eq!(
        ordinary.settle(second, SECOND, interval(SECOND, 0, 9, 7), None, |_| Ok(())),
        Err(BudgetError::Stale)
    );
    let account = ordinary.account(None).unwrap();
    assert_eq!(
        (
            account.consumed_ns,
            account.held_ns,
            account.available_ns(),
            account.permits_in_use
        ),
        (37, 0, 63, 0)
    );
    assert_eq!(ordinary.lifetime_ns(), 37);

    let a = ordinary.reserve(None, SECOND, now(40), 1).unwrap();
    let b = ordinary.reserve(None, THIRD, now(40), 1).unwrap();
    assert!(ordinary.account(None).unwrap().available_ns() > 0);
    assert_eq!(
        ordinary.reserve(None, CPU0, now(40), 1),
        Err(BudgetError::Capacity)
    );
    ordinary.cancel(a, SECOND).unwrap();
    ordinary.cancel(b, THIRD).unwrap();
}

#[test]
fn a_failed_arm_or_uncertain_stop_cannot_release_the_budget() {
    let (mut ordinary, mut recovery) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(1), 30).unwrap();
    assert_eq!(
        ordinary.dispatch(turn, now(2), sample(CPU0, 0), |cpu, deadline| {
            assert_eq!((cpu, deadline), (CPU0, now(31)));
            Err(BudgetError::Clock)
        }),
        Err(BudgetError::Clock)
    );
    assert_eq!(ordinary.account(None).unwrap().held_ns, 30);
    assert_eq!(
        ordinary.settle(turn, CPU0, interval(CPU0, 2, 3, 1), None, |_| panic!()),
        Err(BudgetError::Conflict)
    );
    let mut topology = CpuTopology::<1>::new(0, FIRST);
    assert_eq!(topology.discover(0, 0).unwrap(), CPU0);
    topology
        .qualify(Qualification {
            cpu: CPU0,
            protection_verified: true,
            clock_verified: true,
            resources_reserved: true,
            code_ack: FIRST,
        })
        .unwrap();
    let mut timer = Timer::new(TimerKey {
        id: FIRST,
        generation: Generation::new(1).unwrap(),
    });
    let mut arm = None;
    ordinary
        .dispatch(turn, now(3), sample(CPU0, 0), |cpu, deadline| {
            assert_eq!((cpu, deadline), (CPU0, now(31)));
            arm = Some(
                timer
                    .arm(
                        &topology,
                        Requirements {
                            features: 0,
                            code_generation: FIRST,
                            affinity: None,
                            partition: None,
                        },
                        cpu,
                        deadline,
                        TimerClass::HardDeadline,
                    )
                    .map_err(|_| BudgetError::Clock)?,
            );
            Ok(())
        })
        .unwrap();
    let observed = interval(CPU0, 3, 9, 4);
    assert_eq!(
        ordinary.settle(turn, CPU0, observed, None, |stopped| {
            assert_eq!(stopped, turn);
            Err(BudgetError::Unknown)
        }),
        Err(BudgetError::Unknown)
    );
    assert_eq!(ordinary.account(None).unwrap().held_ns, 30);
    assert_eq!(ordinary.lifetime_ns(), 0);
    assert!(ordinary.admissions_closed());
    let child = Shard {
        id: identity(12),
        owner_epoch: FIRST,
    };
    assert_eq!(
        ordinary.delegate(child, limits(10, 1)),
        Err(BudgetError::Busy)
    );
    let repair = recovery.reserve(None, SECOND, now(9), 20).unwrap();
    recovery.cancel(repair, SECOND).unwrap();
    let settlement = ordinary
        .settle(turn, CPU0, observed, None, |stopped| {
            assert_eq!(stopped, turn);
            timer.cancel(arm.unwrap()).map_err(|_| BudgetError::Clock)?;
            Ok(())
        })
        .unwrap();
    assert_eq!(settlement.actual_ns, 4);
    assert_eq!(ordinary.account(None).unwrap().held_ns, 0);
    assert_eq!(ordinary.account(None).unwrap().available_ns(), 96);
    assert_eq!(
        ordinary.settle(turn, CPU0, observed, None, |_| panic!()),
        Err(BudgetError::Stale)
    );
}

#[test]
fn delegating_execution_permits_preserves_a_feasible_parent_remainder() {
    let (mut ordinary, recovery) = ledgers();
    let child = Shard {
        id: identity(13),
        owner_epoch: FIRST,
    };
    assert_eq!(
        ordinary.delegate(child, limits(1, 2)),
        Err(BudgetError::Capacity)
    );
    assert_eq!(ordinary.account(None).unwrap().limit, limits(100, 2));
    assert_eq!(ordinary.account(Some(child)), Err(BudgetError::Stale));
    ordinary.delegate(child, limits(100, 2)).unwrap();
    assert_eq!(ordinary.account(None).unwrap().limit, limits(0, 0));
    assert_eq!(ordinary.account(Some(child)).unwrap().limit, limits(100, 2));
    assert_eq!(recovery.account(None).unwrap().limit, limits(20, 1));
}

#[test]
fn scope_delegation_handoff_keeps_consumption_and_excludes_recovery_reserve() {
    let (mut ordinary, mut recovery) = ledgers();
    let shard = Shard {
        id: identity(11),
        owner_epoch: FIRST,
    };
    assert_eq!(
        ordinary.delegate(shard, limits(101, 2)),
        Err(BudgetError::Capacity)
    );
    ordinary.delegate(shard, limits(50, 1)).unwrap();
    assert_eq!(ordinary.account(None).unwrap().available_ns(), 50);
    assert_eq!(recovery.account(None).unwrap().available_ns(), 20);

    let source = ordinary.reserve(Some(shard), CPU0, now(0), 50).unwrap();
    ordinary
        .dispatch(source, now(0), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    let generation = FIRST.checked_add(1).unwrap();
    assert_eq!(
        ordinary.rebind_stopped_shard(shard, generation),
        Err(BudgetError::Busy)
    );
    ordinary
        .settle(source, CPU0, interval(CPU0, 0, 25, 25), None, |_| Ok(()))
        .unwrap();
    let current = ordinary.rebind_stopped_shard(shard, generation).unwrap();
    assert_eq!(
        ordinary.reserve(Some(shard), SECOND, now(25), 50),
        Err(BudgetError::Stale)
    );
    let moved = ordinary
        .reserve(Some(current), SECOND, now(25), 50)
        .unwrap();
    assert_eq!(moved.reserved_ns(), 25);
    assert_eq!(ordinary.account(Some(current)).unwrap().consumed_ns, 25);
    ordinary.cancel(moved, SECOND).unwrap();
    let checkpoint = ordinary
        .checkpoint(FIRST, generation, now(26))
        .ok()
        .unwrap();
    let mut ordinary = checkpoint.resume(now(26), |_| Ok(())).ok().unwrap();
    let restored = ordinary.account(Some(current)).unwrap();
    assert_eq!(restored.limit, limits(50, 1));
    assert_eq!(restored.consumed_ns, 25);
    assert_eq!(restored.available_ns(), 25);
    ordinary.roll_window(now(100)).unwrap();
    assert_eq!(ordinary.account(Some(current)).unwrap().available_ns(), 50);
    assert_eq!(ordinary.lifetime_ns(), 25);

    let repair = recovery.reserve(None, THIRD, now(0), 100).unwrap();
    assert_eq!(repair.reserved_ns(), 20);
    assert_eq!(ordinary.cancel(repair, THIRD), Err(BudgetError::Stale));
    recovery.cancel(repair, THIRD).unwrap();
}

#[test]
fn unknown_execution_and_stale_cpu_do_not_return_ordinary_credit() {
    let (mut ordinary, mut recovery) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(0), 30).unwrap();
    ordinary
        .dispatch(turn, now(0), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    let new_cpu = CpuRef::new(CPU0.id(), FIRST.checked_add(1).unwrap());
    assert_eq!(
        ordinary.reserve(None, new_cpu, now(1), 3),
        Err(BudgetError::Busy)
    );
    assert_eq!(
        ordinary.cancel(turn, new_cpu),
        Err(BudgetError::Unauthorized)
    );
    let observed = interval(CPU0, 0, 23, 10);
    assert_eq!(
        ordinary.settle(
            turn,
            CPU0,
            Interval {
                execution: None,
                ..observed
            },
            None,
            |_| Ok(())
        ),
        Err(BudgetError::Unknown)
    );
    assert_eq!(ordinary.cancel(turn, CPU0), Err(BudgetError::Busy));
    assert_eq!(ordinary.account(None).unwrap().held_ns, 30);
    assert_eq!(ordinary.roll_window(now(100)), Err(BudgetError::Busy));
    assert!(recovery.reserve(None, THIRD, now(5), 1).is_ok());

    let wrong_clock = Instant {
        timebase: FIRST.checked_add(1).unwrap(),
        ..observed.end
    };
    assert_eq!(
        ordinary.settle(
            turn,
            CPU0,
            Interval {
                end: wrong_clock,
                ..observed
            },
            None,
            |_| Ok(())
        ),
        Err(BudgetError::Unknown)
    );
    assert_eq!(
        ordinary.settle(turn, CPU0, interval(SECOND, 0, 23, 10), None, |_| Ok(())),
        Err(BudgetError::Unknown)
    );
    let other_counter_start = counter_interval(sample(CPU0, 1), 0, 23, 10);
    assert_eq!(
        ordinary.settle(turn, CPU0, other_counter_start, None, |_| Ok(())),
        Err(BudgetError::Unknown)
    );
    assert!(ordinary.admissions_closed());
    ordinary
        .settle(turn, CPU0, observed, None, |_| Ok(()))
        .unwrap();
    assert!(!ordinary.admissions_closed());
    ordinary.roll_window(now(100)).unwrap();
    assert_eq!(ordinary.lifetime_ns(), 10);
}

#[test]
fn settlement_uses_the_measured_stop_even_with_a_zero_cpu_tail() {
    // Same boundary sample, with either an empty tail, a real wall-clock
    // overrun, or a shorter reservation that expired before the boundary.
    for (reserved, stopped, late) in [(5, 100, false), (5, 101, true), (4, 100, true)] {
        let (mut ordinary, _) = ledgers();
        let turn = ordinary.reserve(None, CPU0, now(95), reserved).unwrap();
        ordinary
            .dispatch(turn, now(95), sample(CPU0, 0), |_, _| Ok(()))
            .unwrap();
        let receipt = ordinary
            .settle(
                turn,
                CPU0,
                interval(CPU0, 95, 100, reserved),
                Some(counter_interval(sample(CPU0, reserved), 100, stopped, 0)),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(
            (receipt.actual_ns, receipt.debt_ns, receipt.late),
            (u128::from(reserved), 0, late)
        );
        assert_eq!(ordinary.admissions_closed(), late);
        assert_eq!(
            ordinary.roll_window(now(stopped - 1)),
            Err(BudgetError::Clock)
        );
        assert_eq!(
            ordinary.roll_window(now(stopped)),
            if late { Err(BudgetError::Busy) } else { Ok(()) }
        );
    }
}

#[test]
fn an_empty_tail_cannot_hide_subnanosecond_cpu_time() {
    let (mut ordinary, _) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(95), 5).unwrap();
    ordinary
        .dispatch(turn, now(95), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    let hz = NonZeroU64::new(2_000_000_000).unwrap();
    let measured = |start, end, first, last| Interval {
        start: now(start),
        end: now(end),
        execution: Some(
            ExecutionTime::measure(sample(CPU0, first), sample(CPU0, last), hz).unwrap(),
        ),
    };
    let before = measured(95, 100, 0, 10);
    let invalid = measured(100, 100, 10, 11);
    assert_eq!(
        ordinary.settle(turn, CPU0, before, Some(invalid), |_| panic!()),
        Err(BudgetError::Unknown)
    );
    assert_eq!(ordinary.account(None).unwrap().held_ns, 5);
    assert!(ordinary.admissions_closed());
    let valid = measured(100, 100, 10, 10);
    let receipt = ordinary
        .settle(turn, CPU0, before, Some(valid), |_| Ok(()))
        .unwrap();
    assert!(!receipt.late);
    assert!(!ordinary.admissions_closed());
}

#[test]
fn a_late_turn_requires_a_window_boundary_sample_and_preserves_debt() {
    let (mut ordinary, _) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(95), 10).unwrap();
    assert_eq!(turn.deadline(), now(100));
    ordinary
        .dispatch(turn, now(95), sample(CPU0, 0), |_, _| Ok(()))
        .unwrap();
    assert_eq!(
        ordinary.settle(turn, CPU0, interval(CPU0, 95, 105, 6), None, |_| Ok(())),
        Err(BudgetError::Unknown)
    );
    assert_eq!(ordinary.account(None).unwrap().held_ns, 5);
    assert_eq!(
        ordinary.settle(
            turn,
            CPU0,
            interval(CPU0, 95, 100, 5),
            Some(interval(CPU0, 100, 105, 2)),
            |_| Ok(())
        ),
        Err(BudgetError::Unknown)
    );
    let receipt = ordinary
        .settle(
            turn,
            CPU0,
            interval(CPU0, 95, 100, 5),
            Some(counter_interval(sample(CPU0, 5), 100, 105, 2)),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        (receipt.actual_ns, receipt.debt_ns, receipt.late),
        (7, 2, true)
    );
    assert_eq!(ordinary.lifetime_ns(), 7);
    assert_eq!(ordinary.debt_ns(), 2);
    assert_eq!(ordinary.roll_window(now(100)), Err(BudgetError::Clock));
    assert_eq!(ordinary.roll_window(now(105)), Err(BudgetError::Busy));
    assert_eq!(ordinary.account(None).unwrap().consumed_ns, 5);
    let successor = FIRST.checked_add(1).unwrap();
    let checkpoint = ordinary
        .checkpoint(FIRST, successor, now(105))
        .ok()
        .unwrap();
    let mut ordinary = checkpoint.resume(now(106), |_| Ok(())).ok().unwrap();
    assert_eq!(ordinary.lifetime_ns(), 7);
    assert_eq!(ordinary.debt_ns(), 2);
    assert_eq!(ordinary.account(None).unwrap().consumed_ns, 5);
    assert!(ordinary.admissions_closed());
    assert_eq!(ordinary.roll_window(now(106)), Err(BudgetError::Busy));
}

#[test]
fn racing_cpu_receipts_share_one_serialized_grant() {
    let (ordinary, _) = ledgers();
    let ledger = std::sync::Mutex::new(ordinary);
    let start = std::sync::Barrier::new(2);
    let turns = std::thread::scope(|scope| {
        let [first, second] = [CPU0, SECOND].map(|cpu| {
            let (ledger, start) = (&ledger, &start);
            scope.spawn(move || {
                start.wait();
                let mut ledger = ledger.lock().unwrap();
                let turn = ledger.reserve(None, cpu, now(0), 60).unwrap();
                ledger
                    .dispatch(turn, now(0), sample(cpu, 0), |_, _| Ok(()))
                    .unwrap();
                (cpu, turn)
            })
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    std::thread::scope(|scope| {
        for (cpu, turn) in turns {
            let ledger = &ledger;
            scope.spawn(move || {
                let actual = turn.reserved_ns();
                let sample = interval(cpu, 0, actual, actual);
                ledger
                    .lock()
                    .unwrap()
                    .settle(turn, cpu, sample, None, |_| Ok(()))
                    .unwrap();
            });
        }
    });
    let ledger = ledger.into_inner().unwrap();
    assert_eq!(ledger.lifetime_ns(), 100);
    assert_eq!(ledger.account(None).unwrap().available_ns(), 0);
    assert_eq!(ledger.account(None).unwrap().permits_in_use, 0);
}

#[test]
fn fractional_ticks_always_consume_credit() {
    let (mut ordinary, _) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(0), 1).unwrap();
    let first = sample(CPU0, 0);
    ordinary
        .dispatch(turn, now(0), first, |_, _| Ok(()))
        .unwrap();
    let measured = Interval {
        start: now(0),
        end: now(1),
        execution: Some(
            ExecutionTime::measure(
                first,
                sample(CPU0, 1),
                NonZeroU64::new(2_000_000_000).unwrap(),
            )
            .unwrap(),
        ),
    };
    let receipt = ordinary
        .settle(turn, CPU0, measured, None, |_| Ok(()))
        .unwrap();
    assert_eq!(receipt.actual_ns, 1);
    assert_eq!(ordinary.account(None).unwrap().available_ns(), 99);
}

fn incident() -> Incident {
    Incident {
        boot_epoch: FIRST,
        sequence: FIRST,
    }
}

fn obligation(scope: Identity, requirement: Requirement) -> Obligation {
    Obligation {
        scope,
        owner: identity(3),
        owner_epoch: FIRST,
        object: identity(7),
        operation: FIRST,
        requirement,
    }
}

fn receipt(obligation: Obligation, evidence: Evidence) -> Receipt {
    Receipt {
        incident: incident(),
        obligation,
        evidence,
    }
}

#[test]
fn cpu0_fencing_does_not_resolve_lock_dma_tlb_or_journal_custody() {
    let scope = identity(55);
    let [execution, fence, locks, tlb, dma, journal] = [
        Requirement::OwnerStopped,
        Requirement::AuthorityFenced,
        Requirement::LocksQuiescent,
        Requirement::Tlb(CPU0),
        Requirement::Dma,
        Requirement::Journal,
    ]
    .map(|kind| obligation(scope, kind));
    let mut impact = Impact::<6>::capture(
        incident(),
        Fault::Cpu(CPU0),
        &[execution, fence, locks, tlb, dma, journal],
    )
    .unwrap();
    assert_eq!(impact.scope_status(identity(56)), ScopeStatus::Unaffected);
    assert!(
        impact
            .confirm(receipt(fence, Evidence::AuthorityFenced))
            .unwrap()
    );
    assert!(
        !impact
            .confirm(receipt(fence, Evidence::AuthorityFenced))
            .unwrap()
    );
    assert_eq!(impact.scope_status(scope), ScopeStatus::Pending);
    assert_eq!(
        impact.confirm_physical_stop(incident(), SECOND),
        Err(Error::Stale)
    );
    assert_eq!(
        impact.seal_cpu_census(
            incident(),
            CPU0,
            &[execution, fence, locks, tlb, dma, journal]
        ),
        Err(Error::Busy)
    );
    impact.confirm_physical_stop(incident(), CPU0).unwrap();
    assert_eq!(impact.outstanding().count(), 5);
    assert_eq!(
        impact.confirm(receipt(locks, Evidence::OwnerStopped)),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        impact.confirm(receipt(dma, Evidence::Dma(Source::DeviceReset))),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        impact.confirm(receipt(journal, Evidence::Journal(Source::ResetProof))),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        impact.confirm(receipt(
            tlb,
            Evidence::TlbAck {
                cpu: SECOND,
                source: Source::TlbAck
            }
        )),
        Err(Error::Unauthorized)
    );
    assert_eq!(impact.scope_status(scope), ScopeStatus::Pending);

    impact
        .confirm(receipt(locks, Evidence::LocksQuiescent))
        .unwrap();
    impact
        .confirm(receipt(execution, Evidence::OwnerStopped))
        .unwrap();
    impact
        .confirm(receipt(dma, Evidence::Dma(Source::ResetProof)))
        .unwrap();
    impact
        .confirm(receipt(journal, Evidence::Journal(Source::CommitChain)))
        .unwrap();
    impact
        .confirm(receipt(
            tlb,
            Evidence::TlbAck {
                cpu: CPU0,
                source: Source::TlbAck,
            },
        ))
        .unwrap();
    assert!(matches!(impact.cpu_retirement(), Err(Error::Unknown)));
    assert_eq!(
        impact.seal_cpu_census(incident(), CPU0, &[execution, fence, locks, tlb, dma]),
        Err(Error::Conflict)
    );
    impact
        .seal_cpu_census(
            incident(),
            CPU0,
            &[execution, fence, locks, tlb, dma, journal],
        )
        .unwrap();
    assert_eq!(impact.scope_status(scope), ScopeStatus::Reconciled);
    assert_eq!(
        impact.scope_status(Identity {
            generation: 2,
            ..scope
        }),
        ScopeStatus::Pending
    );
    assert!(impact.reconciled());
    assert_eq!(impact.cpu_retirement().unwrap().cpu(), CPU0);
}

#[test]
fn authority_incidents_need_the_original_scope_and_full_receipt_key() {
    let scope = identity(55);
    let fence = obligation(scope, Requirement::AuthorityFenced);
    assert!(matches!(
        Impact::<0>::capture(incident(), Fault::Authority(scope), &[fence]),
        Err(Error::Capacity)
    ));
    assert!(matches!(
        Impact::<1>::capture(incident(), Fault::Authority(scope), &[]),
        Err(Error::Invalid)
    ));
    let mut impact = Impact::<1>::capture(incident(), Fault::Authority(scope), &[fence]).unwrap();
    let wrong_owner = Obligation {
        owner_epoch: FIRST.checked_add(1).unwrap(),
        ..fence
    };
    assert_eq!(
        impact.confirm(receipt(wrong_owner, Evidence::AuthorityFenced)),
        Err(Error::Stale)
    );
    let stale_incident = Incident {
        boot_epoch: FIRST.checked_add(1).unwrap(),
        ..incident()
    };
    assert_eq!(
        impact.confirm(Receipt {
            incident: stale_incident,
            ..receipt(fence, Evidence::AuthorityFenced)
        }),
        Err(Error::Stale)
    );
    assert!(!impact.reconciled());
    impact
        .confirm(receipt(fence, Evidence::AuthorityFenced))
        .unwrap();
    assert!(impact.reconciled());
}
