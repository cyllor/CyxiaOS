#![cfg(feature = "v0302-candidate")]

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{Error, recovery_proof_v2::CompletionAuthority as Source},
    v0302::{
        budget::{BudgetLedger, Cadence, Error as BudgetError, GrantKey, Interval, Limit, Shard},
        recovery::{
            Evidence, Fault, Impact, Incident, Obligation, Receipt, Requirement, ScopeStatus,
        },
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::CpuRef,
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
    BudgetLedger::split(
        GrantKey {
            boot_epoch: FIRST,
            grant: identity(9),
            config_epoch: FIRST,
            authority_epoch: FIRST,
        },
        Cadence {
            timebase: FIRST,
            anchor_ns: 0,
            period_ns: NonZeroU64::new(100).unwrap(),
        },
        limits(120, 3),
        limits(20, 1),
        now(0),
    )
    .unwrap()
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
        ordinary.dispatch(first, now(0), sample(SECOND, 0)),
        Err(BudgetError::Unauthorized)
    );
    ordinary.dispatch(first, now(0), sample(CPU0, 0)).unwrap();
    ordinary
        .dispatch(second, now(0), sample(SECOND, 0))
        .unwrap();
    ordinary
        .settle(first, CPU0, interval(CPU0, 0, 40, 30), None)
        .unwrap();
    ordinary
        .settle(second, SECOND, interval(SECOND, 0, 9, 7), None)
        .unwrap();
    assert_eq!(
        ordinary.settle(second, SECOND, interval(SECOND, 0, 9, 7), None),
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
    ordinary.dispatch(source, now(0), sample(CPU0, 0)).unwrap();
    let generation = FIRST.checked_add(1).unwrap();
    assert_eq!(
        ordinary.rebind_stopped_shard(shard, generation),
        Err(BudgetError::Busy)
    );
    ordinary
        .settle(source, CPU0, interval(CPU0, 0, 25, 25), None)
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
    ordinary.dispatch(turn, now(0), sample(CPU0, 0)).unwrap();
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
            None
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
            None
        ),
        Err(BudgetError::Unknown)
    );
    assert_eq!(
        ordinary.settle(turn, CPU0, interval(SECOND, 0, 23, 10), None),
        Err(BudgetError::Unknown)
    );
    let other_counter_start = counter_interval(sample(CPU0, 1), 0, 23, 10);
    assert_eq!(
        ordinary.settle(turn, CPU0, other_counter_start, None),
        Err(BudgetError::Unknown)
    );
    assert!(ordinary.admissions_closed());
    ordinary.settle(turn, CPU0, observed, None).unwrap();
    assert!(!ordinary.admissions_closed());
    ordinary.roll_window(now(100)).unwrap();
    assert_eq!(ordinary.lifetime_ns(), 10);
}

#[test]
fn a_late_turn_requires_a_window_boundary_sample_and_preserves_debt() {
    let (mut ordinary, _) = ledgers();
    let turn = ordinary.reserve(None, CPU0, now(95), 10).unwrap();
    assert_eq!(turn.deadline(), now(100));
    ordinary.dispatch(turn, now(95), sample(CPU0, 0)).unwrap();
    assert_eq!(
        ordinary.settle(turn, CPU0, interval(CPU0, 95, 105, 6), None),
        Err(BudgetError::Unknown)
    );
    assert_eq!(ordinary.account(None).unwrap().held_ns, 5);
    assert_eq!(
        ordinary.settle(
            turn,
            CPU0,
            interval(CPU0, 95, 100, 5),
            Some(interval(CPU0, 100, 105, 2)),
        ),
        Err(BudgetError::Unknown)
    );
    let receipt = ordinary
        .settle(
            turn,
            CPU0,
            interval(CPU0, 95, 100, 5),
            Some(counter_interval(sample(CPU0, 5), 100, 105, 2)),
        )
        .unwrap();
    assert_eq!(
        (receipt.actual_ns, receipt.debt_ns, receipt.late),
        (7, 2, true)
    );
    assert_eq!(ordinary.lifetime_ns(), 7);
    assert_eq!(ordinary.debt_ns(), 2);
    assert_eq!(ordinary.roll_window(now(100)), Err(BudgetError::Busy));
    assert_eq!(ordinary.account(None).unwrap().consumed_ns, 5);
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
                ledger.dispatch(turn, now(0), sample(cpu, 0)).unwrap();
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
                    .settle(turn, cpu, sample, None)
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
    ordinary.dispatch(turn, now(0), first).unwrap();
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
    let receipt = ordinary.settle(turn, CPU0, measured, None).unwrap();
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
