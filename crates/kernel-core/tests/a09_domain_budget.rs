#![cfg(feature = "unified-cpu-pool")]

//! Default-off A09-05 / S2c candidate model tests.
//!
//! These are host-model tests for the pure `DomainBudget` ledger. They do not
//! run native scheduling, QEMU, or the independent G1 oracle, and do not
//! change the production Cpu0BudgetLedger/Scheduler path.

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{
            Cadence, Error, GrantKey, GrantRegistry, Interval, Limit,
            domain_budget::{DomainBudget, Settlement, Turn},
        },
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::CpuRef,
    },
};

const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();
const S1: Identity = identity(100);
const S2: Identity = identity(101);

const fn identity(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn grant_key() -> GrantKey {
    GrantKey {
        boot_epoch: EPOCH,
        grant: identity(1),
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    }
}

fn limit(cpu_ns: u64, parallel: usize) -> Limit {
    Limit { cpu_ns, parallel }
}

fn cadence(period_ns: u64) -> Cadence {
    Cadence {
        timebase: EPOCH,
        anchor_ns: 0,
        period_ns: NonZeroU64::new(period_ns).unwrap(),
    }
}

fn cpu(id: u64) -> CpuRef {
    CpuRef::new(id, EPOCH)
}

fn at(now_ns: u64) -> Instant {
    Instant {
        timebase: EPOCH,
        time: TimeNs(now_ns),
    }
}

fn sample(cpu: CpuRef, ticks: u64) -> ExecutionSample {
    ExecutionSample {
        cpu,
        counter_generation: EPOCH,
        ticks,
    }
}

fn interval(cpu: CpuRef, start_ns: u64, end_ns: u64, actual_ns: u64) -> Interval {
    Interval {
        start: at(start_ns),
        end: at(end_ns),
        execution: Some(
            ExecutionTime::measure(sample(cpu, 0), sample(cpu, actual_ns), HZ).unwrap(),
        ),
    }
}

fn next_epoch() -> NonZeroU64 {
    NonZeroU64::new(2).unwrap()
}

type Budget = DomainBudget<4, 3, 4>;

fn budget(period_ns: u64, total: Limit) -> Budget {
    issue(period_ns, total)
}

fn issue<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>(
    period_ns: u64,
    total: Limit,
) -> DomainBudget<CPUS, SUBJECTS, TURNS> {
    let mut grants = GrantRegistry::<4>::new(EPOCH);
    grants
        .register_domain::<CPUS, SUBJECTS, TURNS>(
            grant_key(),
            cadence(period_ns),
            total,
            EPOCH,
            at(0),
        )
        .unwrap()
}

fn run_turn<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>(
    ledger: &mut DomainBudget<CPUS, SUBJECTS, TURNS>,
    subject: Identity,
    cpu: CpuRef,
    now_ns: u64,
    requested_ns: u64,
) -> Turn {
    let turn = ledger
        .reserve(subject, cpu, at(now_ns), requested_ns)
        .unwrap();
    ledger
        .dispatch(turn, at(now_ns), sample(cpu, 0), |armed_cpu, deadline| {
            assert_eq!(armed_cpu, cpu);
            assert_eq!(deadline, turn.deadline());
            Ok(())
        })
        .unwrap();
    turn
}

fn settle_clean<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>(
    ledger: &mut DomainBudget<CPUS, SUBJECTS, TURNS>,
    turn: Turn,
    cpu: CpuRef,
    start_ns: u64,
    end_ns: u64,
    actual_ns: u64,
) -> Settlement {
    ledger
        .settle(
            turn,
            cpu,
            interval(cpu, start_ns, end_ns, actual_ns),
            None,
            |_| Ok(()),
        )
        .unwrap()
}

#[test]
fn parent_subject_and_per_cpu_accounting_conserve_across_cpus() {
    let cpu_a = cpu(0); // CPU id zero is an ordinary opaque id here.
    let cpu_b = cpu(0x8000); // Sparse non-zero id.
    let mut ledger = budget(1_000, limit(1_000, 4));
    ledger.register_cpu(cpu_a, 600, 100).unwrap();
    ledger.register_cpu(cpu_b, 500, 100).unwrap();
    ledger.delegate_subject(S1, limit(600, 2)).unwrap();
    ledger.delegate_subject(S2, limit(300, 1)).unwrap();
    // The root remainder is held once and is not a per-CPU pool.
    assert_eq!(ledger.direct_account().limit, limit(100, 1));
    assert!(ledger.audit().is_ok());

    let turn_a = run_turn(&mut ledger, S1, cpu_a, 0, 200);
    assert_eq!(turn_a.reserved_ns(), 200);
    assert!(ledger.audit().is_ok());
    let first = settle_clean(&mut ledger, turn_a, cpu_a, 0, 30, 15);
    assert_eq!(
        (first.actual_ns, first.charged_ns, first.debt_ns),
        (15, 15, 0)
    );
    assert!(!first.late);
    assert!(ledger.audit().is_ok());

    let turn_b = run_turn(&mut ledger, S2, cpu_b, 40, 100);
    assert_eq!(turn_b.reserved_ns(), 100);
    let second = settle_clean(&mut ledger, turn_b, cpu_b, 40, 90, 40);
    assert_eq!(
        (second.actual_ns, second.charged_ns, second.debt_ns),
        (40, 40, 0)
    );
    assert!(ledger.audit().is_ok());

    // The same subject runs on a second CPU; consumption accumulates into
    // the single subject and parent totals rather than resetting per CPU.
    let turn_c = run_turn(&mut ledger, S1, cpu_b, 100, 300);
    assert_eq!(turn_c.reserved_ns(), 300);
    let third = settle_clean(&mut ledger, turn_c, cpu_b, 100, 200, 80);
    assert_eq!(
        (third.actual_ns, third.charged_ns, third.debt_ns),
        (80, 80, 0)
    );

    let s1 = ledger.subject_account(S1).unwrap();
    let s2 = ledger.subject_account(S2).unwrap();
    let a = ledger.cpu_account(cpu_a).unwrap();
    let b = ledger.cpu_account(cpu_b).unwrap();
    assert_eq!((s1.consumed_ns, s1.held_ns, s1.permits_in_use), (95, 0, 0));
    assert_eq!((s1.actual_ns, s1.debt_ns), (95, 0));
    assert_eq!((s2.consumed_ns, s2.actual_ns), (40, 40));
    assert_eq!((a.consumed_ns, a.actual_ns, a.debt_ns), (15, 15, 0));
    assert_eq!((b.consumed_ns, b.actual_ns, b.debt_ns), (120, 120, 0));
    assert_eq!(ledger.lifetime_actual_ns(), 135);
    assert_eq!(ledger.lifetime_charged_ns(), 135);
    assert_eq!(ledger.debt_ns(), 0);
    assert_eq!(a.actual_ns + b.actual_ns, s1.actual_ns + s2.actual_ns);
    assert_eq!(ledger.outstanding_turns(), 0);
    assert!(ledger.audit().is_ok());

    // A clean rollover clears only current-window charged counters. Lifetime
    // and per-CPU actual attribution remain intact.
    ledger.roll_window(at(1_000)).unwrap();
    assert_eq!(ledger.window_start_ns(), 1_000);
    assert_eq!(ledger.subject_account(S1).unwrap().consumed_ns, 0);
    assert_eq!(ledger.subject_account(S1).unwrap().actual_ns, 95);
    assert_eq!(ledger.cpu_account(cpu_a).unwrap().consumed_ns, 0);
    assert_eq!(ledger.cpu_account(cpu_a).unwrap().actual_ns, 15);
    assert_eq!(ledger.cpu_account(cpu_b).unwrap().actual_ns, 120);
    assert_eq!(ledger.lifetime_actual_ns(), 135);
    assert!(ledger.audit().is_ok());
}

#[test]
fn parent_permits_and_per_cpu_turns_enforce_max_parallelism() {
    let cpu_1 = cpu(10);
    let cpu_2 = cpu(20);
    let cpu_3 = cpu(30);
    let mut ledger = budget(1_000, limit(1_000, 3));
    for current in [cpu_1, cpu_2, cpu_3] {
        ledger.register_cpu(current, 1_000, 0).unwrap();
    }
    ledger.delegate_subject(S1, limit(200, 1)).unwrap();
    ledger.delegate_subject(S2, limit(800, 2)).unwrap();
    assert_eq!(ledger.direct_account().limit, limit(0, 0));

    let first = ledger.reserve(S1, cpu_1, at(0), 200).unwrap();
    assert_eq!(first.reserved_ns(), 200);
    // S1 has only one permit even though CPU 2 has supply and the root has
    // another permit. The denial leaves the ledger unchanged.
    assert_eq!(ledger.reserve(S1, cpu_2, at(0), 100), Err(Error::Capacity));
    assert_eq!(ledger.outstanding_turns(), 1);
    assert!(ledger.audit().is_ok());

    let second = ledger.reserve(S2, cpu_2, at(0), 400).unwrap();
    let third = ledger.reserve(S2, cpu_3, at(0), 400).unwrap();
    assert_eq!(second.reserved_ns(), 400);
    assert_eq!(third.reserved_ns(), 400);
    assert_eq!(ledger.outstanding_turns(), 3);
    assert!(ledger.audit().is_ok());

    // All three root permits are in use; the one-turn-per-CPU rule also
    // rejects a fourth reservation without changing any account.
    assert_eq!(ledger.reserve(S2, cpu_1, at(0), 1), Err(Error::Busy));
    assert_eq!(ledger.outstanding_turns(), 3);

    ledger.cancel(first, cpu_1).unwrap();
    ledger.cancel(second, cpu_2).unwrap();
    ledger.cancel(third, cpu_3).unwrap();
    let s1 = ledger.subject_account(S1).unwrap();
    let s2 = ledger.subject_account(S2).unwrap();
    assert_eq!((s1.held_ns, s1.permits_in_use), (0, 0));
    assert_eq!((s2.held_ns, s2.permits_in_use), (0, 0));
    assert_eq!(ledger.lifetime_actual_ns(), 0);
    assert!(ledger.audit().is_ok());
}

#[test]
fn root_permit_exhaustion_denies_a_new_turn_on_a_free_cpu_without_state_change() {
    let cpus = [cpu(10), cpu(20), cpu(30), cpu(40)];
    let mut ledger = budget(1_000, limit(1_000, 3));
    for current in cpus {
        ledger.register_cpu(current, 1_000, 0).unwrap();
    }
    // All three root permits are delegated once; the parent direct account
    // has no hidden spare permit.
    ledger.delegate_subject(S1, limit(600, 2)).unwrap();
    ledger.delegate_subject(S2, limit(400, 1)).unwrap();
    assert_eq!(ledger.direct_account().limit, limit(0, 0));

    let first = ledger.reserve(S1, cpus[0], at(0), 100).unwrap();
    let second = ledger.reserve(S1, cpus[1], at(0), 100).unwrap();
    let third = ledger.reserve(S2, cpus[2], at(0), 100).unwrap();
    assert_eq!(ledger.outstanding_turns(), 3);
    // CPU 40 is idle and has its full supply. The old test attempted a
    // reservation on a busy CPU, so per-CPU Busy masked the root permit
    // limit; this request must instead be denied by the root/subject permit
    // accounting with no account or lifetime state changed.
    let before = (
        ledger.direct_account(),
        ledger.subject_account(S1).unwrap(),
        ledger.subject_account(S2).unwrap(),
        ledger.cpu_account(cpus[3]).unwrap(),
        ledger.lifetime_actual_ns(),
        ledger.lifetime_charged_ns(),
        ledger.debt_ns(),
    );
    assert_eq!(
        ledger.reserve(S1, cpus[3], at(0), 100),
        Err(Error::Capacity)
    );
    assert_eq!(ledger.outstanding_turns(), 3);
    assert_eq!(ledger.direct_account(), before.0);
    assert_eq!(ledger.subject_account(S1).unwrap(), before.1);
    assert_eq!(ledger.subject_account(S2).unwrap(), before.2);
    assert_eq!(ledger.cpu_account(cpus[3]).unwrap(), before.3);
    assert_eq!(ledger.lifetime_actual_ns(), before.4);
    assert_eq!(ledger.lifetime_charged_ns(), before.5);
    assert_eq!(ledger.debt_ns(), before.6);
    assert_eq!(ledger.cpu_account(cpus[3]).unwrap().held_ns, 0);
    assert!(ledger.audit().is_ok());

    // Releasing one root permit lets exactly one new turn on the free CPU.
    ledger.cancel(first, cpus[0]).unwrap();
    let replacement = ledger.reserve(S1, cpus[3], at(0), 100).unwrap();
    assert_eq!(replacement.cpu(), cpus[3]);
    assert_eq!(ledger.outstanding_turns(), 3);
    assert!(ledger.audit().is_ok());
    ledger.cancel(second, cpus[1]).unwrap();
    ledger.cancel(third, cpus[2]).unwrap();
    ledger.cancel(replacement, cpus[3]).unwrap();
    assert!(ledger.audit().is_ok());
}

#[test]
fn zero_quota_is_not_unlimited_and_never_admits() {
    let mut zero = budget(1_000, limit(0, 0));
    assert!(zero.audit().is_ok());
    zero.register_cpu(cpu(1), 100, 0).unwrap();
    assert_eq!(
        zero.delegate_subject(S1, limit(10, 1)),
        Err(Error::Capacity)
    );
    assert_eq!(zero.delegate_subject(S1, limit(0, 0)), Err(Error::Invalid));
    assert_eq!(zero.reserve(S1, cpu(1), at(0), 10), Err(Error::Stale));
    assert!(zero.audit().is_ok());

    // A non-zero parallel count with zero CPU time is not a valid limit.
    let mut grants = GrantRegistry::<4>::new(EPOCH);
    assert!(matches!(
        grants.register_domain::<4, 3, 4>(grant_key(), cadence(1_000), limit(0, 1), EPOCH, at(0)),
        Err(Error::Invalid)
    ));

    // A finite zero CPU supply is still a finite zero quota.
    let mut no_supply = budget(1_000, limit(100, 1));
    no_supply.register_cpu(cpu(1), 0, 0).unwrap();
    no_supply.delegate_subject(S1, limit(100, 1)).unwrap();
    assert_eq!(
        no_supply.reserve(S1, cpu(1), at(0), 10),
        Err(Error::Capacity)
    );
    assert_eq!(
        no_supply.reserve(S1, cpu(1), at(0), 0),
        Err(Error::Capacity)
    );
    assert_eq!(no_supply.outstanding_turns(), 0);
    assert!(no_supply.audit().is_ok());
}

#[test]
fn failed_evidence_keeps_hold_and_successful_settlement_charges_once() {
    let current = cpu(1);
    let mut ledger: DomainBudget<2, 1, 2> = issue(1_000, limit(500, 1));
    ledger.register_cpu(current, 500, 100).unwrap();
    ledger.delegate_subject(S1, limit(500, 1)).unwrap();
    let turn = run_turn(&mut ledger, S1, current, 0, 100);
    assert_eq!(turn.reserved_ns(), 100);

    // Invalid/missing stop proof makes the turn UNKNOWN: the full hold remains
    // and no time is charged or discarded.
    assert_eq!(
        ledger.settle(turn, current, interval(current, 0, 80, 80), None, |_| Err(
            Error::Unknown
        )),
        Err(Error::Unknown)
    );
    assert_eq!(ledger.unknown_turns(), 1);
    let subject = ledger.subject_account(S1).unwrap();
    let account = ledger.cpu_account(current).unwrap();
    assert_eq!((subject.held_ns, subject.permits_in_use), (100, 1));
    assert_eq!((account.held_ns, account.consumed_ns), (100, 0));
    assert_eq!(ledger.lifetime_actual_ns(), 0);
    assert_eq!(ledger.debt_ns(), 0);
    assert!(ledger.admissions_closed());
    assert!(ledger.audit().is_ok());

    // The same exact turn can settle once when trustworthy evidence arrives.
    let settled = ledger
        .settle(
            turn,
            current,
            interval(current, 0, 80, 80),
            None,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(settled.actual_ns, 80);
    assert_eq!(settled.charged_ns, 80);
    assert_eq!(settled.debt_ns, 0);
    assert!(!settled.late);
    let subject = ledger.subject_account(S1).unwrap();
    let account = ledger.cpu_account(current).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.held_ns, subject.permits_in_use),
        (80, 0, 0)
    );
    assert_eq!((subject.actual_ns, subject.debt_ns), (80, 0));
    assert_eq!((account.consumed_ns, account.held_ns), (80, 0));
    assert_eq!((account.actual_ns, account.debt_ns), (80, 0));
    assert_eq!(ledger.lifetime_actual_ns(), 80);
    assert_eq!(ledger.lifetime_charged_ns(), 80);
    assert_eq!(ledger.unknown_turns(), 0);
    assert!(!ledger.admissions_closed());
    assert!(ledger.audit().is_ok());

    // Replaying the settled turn is stale; the stop proof is never consulted
    // and no second charge is applied.
    let before_subject = ledger.subject_account(S1).unwrap();
    let before_cpu = ledger.cpu_account(current).unwrap();
    assert_eq!(
        ledger.settle(
            turn,
            current,
            interval(current, 0, 80, 80),
            None,
            |_| panic!("a settled turn must not reach the stop proof")
        ),
        Err(Error::Stale)
    );
    assert_eq!(ledger.subject_account(S1).unwrap(), before_subject);
    assert_eq!(ledger.cpu_account(current).unwrap(), before_cpu);
    assert_eq!(ledger.lifetime_actual_ns(), 80);
    assert!(ledger.audit().is_ok());
}

#[test]
fn unaccounted_overrun_becomes_debt_and_blocks_admission_across_window() {
    let current = cpu(1);
    let mut ledger: DomainBudget<2, 1, 2> = issue(1_000, limit(200, 1));
    ledger.register_cpu(current, 200, 0).unwrap();
    ledger.delegate_subject(S1, limit(200, 1)).unwrap();
    let turn = run_turn(&mut ledger, S1, current, 0, 50);
    assert_eq!(turn.deadline().time.0, 50);

    // 120ns of measured CPU time against a 50ns reservation. The full
    // interval belongs to this CPU and subject; 50ns is charged and 70ns is
    // retained as debt. Stopping at 200ns is also past the turn deadline.
    let settled = settle_clean(&mut ledger, turn, current, 0, 200, 120);
    assert_eq!(settled.actual_ns, 120);
    assert_eq!(settled.charged_ns, 50);
    assert_eq!(settled.debt_ns, 70);
    assert!(settled.late);
    let subject = ledger.subject_account(S1).unwrap();
    let account = ledger.cpu_account(current).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.actual_ns, subject.debt_ns),
        (50, 120, 70)
    );
    assert_eq!(
        (account.consumed_ns, account.actual_ns, account.debt_ns),
        (50, 120, 70)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 120);
    assert_eq!(ledger.lifetime_charged_ns(), 50);
    assert_eq!(ledger.debt_ns(), 70);
    assert!(ledger.admissions_closed());
    assert_eq!(ledger.reserve(S1, current, at(200), 10), Err(Error::Busy));
    // A fresh window does not erase debt or reopen admission.
    assert_eq!(ledger.roll_window(at(1_000)), Err(Error::Busy));
    assert_eq!(ledger.window_start_ns(), 0);
    assert_eq!(ledger.debt_ns(), 70);
    assert_eq!(ledger.lifetime_actual_ns(), 120);
    assert!(ledger.audit().is_ok());
}

#[test]
fn reservation_migration_moves_hold_and_preserves_cross_cpu_consumption() {
    let cpu_10 = cpu(10);
    let cpu_20 = cpu(20);
    let cpu_30 = cpu(30);
    let cpu_40 = cpu(40);
    let mut ledger = budget(1_000, limit(600, 2));
    ledger.register_cpu(cpu_10, 300, 0).unwrap();
    ledger.register_cpu(cpu_20, 500, 0).unwrap();
    ledger.register_cpu(cpu_30, 150, 0).unwrap();
    ledger.register_cpu(cpu_40, 300, 0).unwrap();
    ledger.delegate_subject(S1, limit(600, 2)).unwrap();

    let first = run_turn(&mut ledger, S1, cpu_10, 0, 100);
    let first_settlement = settle_clean(&mut ledger, first, cpu_10, 0, 50, 40);
    assert_eq!(first_settlement.actual_ns, 40);

    let running = run_turn(&mut ledger, S1, cpu_20, 100, 200);
    let before_running_move = (
        ledger.subject_account(S1).unwrap(),
        ledger.cpu_account(cpu_20).unwrap(),
        ledger.cpu_account(cpu_40).unwrap(),
    );
    // A dispatched/running turn must stop and settle on its actual source CPU
    // before any target reservation. Refusal is atomic.
    assert_eq!(
        ledger.migrate_reserved(running, cpu_40, at(110)),
        Err(Error::Busy)
    );
    assert_eq!(ledger.subject_account(S1).unwrap(), before_running_move.0);
    assert_eq!(ledger.cpu_account(cpu_20).unwrap(), before_running_move.1);
    assert_eq!(ledger.cpu_account(cpu_40).unwrap(), before_running_move.2);
    assert!(ledger.audit().is_ok());
    let second_settlement = settle_clean(&mut ledger, running, cpu_20, 100, 150, 30);
    assert_eq!(second_settlement.actual_ns, 30);

    let reserved = ledger.reserve(S1, cpu_20, at(200), 200).unwrap();
    assert_eq!(reserved.reserved_ns(), 200);
    // Target 30 has only 150ns of free finite supply: refuse without moving
    // any hold or consumption from the source.
    let before_failed_target = (
        ledger.subject_account(S1).unwrap(),
        ledger.cpu_account(cpu_20).unwrap(),
        ledger.cpu_account(cpu_30).unwrap(),
    );
    assert_eq!(
        ledger.migrate_reserved(reserved, cpu_30, at(210)),
        Err(Error::Capacity)
    );
    assert_eq!(ledger.subject_account(S1).unwrap(), before_failed_target.0);
    assert_eq!(ledger.cpu_account(cpu_20).unwrap(), before_failed_target.1);
    assert_eq!(ledger.cpu_account(cpu_30).unwrap(), before_failed_target.2);
    assert!(ledger.audit().is_ok());

    let moved = ledger.migrate_reserved(reserved, cpu_40, at(220)).unwrap();
    assert_eq!(moved.cpu(), cpu_40);
    assert_eq!(moved.reserved_ns(), reserved.reserved_ns());
    assert_eq!(moved.sequence(), reserved.sequence());
    assert_eq!(moved.deadline(), reserved.deadline());
    assert_eq!(ledger.cpu_account(cpu_20).unwrap().held_ns, 0);
    assert_eq!(ledger.cpu_account(cpu_40).unwrap().held_ns, 200);
    let subject = ledger.subject_account(S1).unwrap();
    assert_eq!(
        (subject.held_ns, subject.consumed_ns, subject.actual_ns),
        (200, 70, 70)
    );
    assert!(ledger.audit().is_ok());

    ledger
        .dispatch(moved, at(230), sample(cpu_40, 0), |armed_cpu, deadline| {
            assert_eq!(armed_cpu, cpu_40);
            assert_eq!(deadline, reserved.deadline());
            Ok(())
        })
        .unwrap();
    let third_settlement = settle_clean(&mut ledger, moved, cpu_40, 230, 330, 100);
    assert_eq!(third_settlement.cpu, cpu_40);
    assert_eq!(third_settlement.actual_ns, 100);
    let subject = ledger.subject_account(S1).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.held_ns, subject.permits_in_use),
        (170, 0, 0)
    );
    assert_eq!((subject.actual_ns, subject.debt_ns), (170, 0));
    let cpu_10_account = ledger.cpu_account(cpu_10).unwrap();
    let cpu_20_account = ledger.cpu_account(cpu_20).unwrap();
    let cpu_40_account = ledger.cpu_account(cpu_40).unwrap();
    assert_eq!(
        (
            cpu_10_account.actual_ns,
            cpu_20_account.actual_ns,
            cpu_40_account.actual_ns
        ),
        (40, 30, 100)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 170);
    assert_eq!(ledger.lifetime_charged_ns(), 170);
    assert_eq!(ledger.debt_ns(), 0);
    // The pre-migration handle is stale and cannot dispatch or charge again.
    assert_eq!(
        ledger.migrate_reserved(reserved, cpu_30, at(400)),
        Err(Error::Stale)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 170);
    assert!(ledger.audit().is_ok());
}

#[test]
fn checkpoint_resume_retains_consumption_and_charges_exactly_once() {
    let current = cpu(1);
    let mut ledger: DomainBudget<2, 1, 2> = issue(1_000, limit(300, 1));
    ledger.register_cpu(current, 300, 0).unwrap();
    ledger.delegate_subject(S1, limit(300, 1)).unwrap();
    let previous = run_turn(&mut ledger, S1, current, 0, 100);
    let settled = settle_clean(&mut ledger, previous, current, 0, 50, 40);
    assert_eq!(settled.actual_ns, 40);

    let checkpoint = match ledger.checkpoint(EPOCH, next_epoch(), at(60)) {
        Ok(checkpoint) => checkpoint,
        Err(_) => panic!("quiescent ledger must checkpoint"),
    };
    let handoff = checkpoint.handoff();
    assert_eq!(handoff.previous_owner, EPOCH);
    assert_eq!(handoff.next_owner, next_epoch());
    assert_eq!(checkpoint.ledger().owner_epoch(), EPOCH);
    assert!(checkpoint.ledger().audit().is_ok());

    // A rejected fence keeps custody, consumption and closed admission.
    let checkpoint = match checkpoint.resume(at(70), |candidate| {
        assert_eq!(candidate, handoff);
        Err(Error::Unauthorized)
    }) {
        Ok(_) => panic!("fence rejection must not resume"),
        Err((Error::Unauthorized, checkpoint)) => checkpoint,
        Err(_) => panic!("unexpected resume error"),
    };
    assert_eq!(checkpoint.ledger().owner_epoch(), EPOCH);
    assert_eq!(checkpoint.ledger().lifetime_actual_ns(), 40);
    assert_eq!(checkpoint.ledger().lifetime_charged_ns(), 40);
    assert_eq!(
        checkpoint.ledger().subject_account(S1).unwrap().consumed_ns,
        40
    );
    assert!(checkpoint.ledger().admissions_closed());

    let mut ledger = match checkpoint.resume(at(80), |candidate| {
        assert_eq!(candidate, handoff);
        Ok(())
    }) {
        Ok(ledger) => ledger,
        Err(_) => panic!("verified fence must resume"),
    };
    assert_eq!(ledger.owner_epoch(), next_epoch());
    assert_eq!(ledger.lifetime_actual_ns(), 40);
    assert_eq!(ledger.lifetime_charged_ns(), 40);
    assert_eq!(ledger.subject_account(S1).unwrap().consumed_ns, 40);
    assert_eq!(ledger.cpu_account(current).unwrap().actual_ns, 40);
    assert!(!ledger.admissions_closed());
    assert!(ledger.audit().is_ok());

    // The already settled handle remains stale after restore.
    assert_eq!(
        ledger.settle(
            previous,
            current,
            interval(current, 0, 50, 40),
            None,
            |_| panic!("a restored ledger must not recharge a settled turn")
        ),
        Err(Error::Stale)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 40);

    let next = run_turn(&mut ledger, S1, current, 90, 100);
    let settled = settle_clean(&mut ledger, next, current, 90, 150, 60);
    assert_eq!(settled.actual_ns, 60);
    let subject = ledger.subject_account(S1).unwrap();
    let account = ledger.cpu_account(current).unwrap();
    assert_eq!((subject.consumed_ns, subject.actual_ns), (100, 100));
    assert_eq!((account.consumed_ns, account.actual_ns), (100, 100));
    assert_eq!(ledger.lifetime_actual_ns(), 100);
    assert_eq!(ledger.lifetime_charged_ns(), 100);
    assert_eq!(ledger.debt_ns(), 0);
    assert!(ledger.audit().is_ok());
    assert_eq!(
        ledger.settle(
            next,
            current,
            interval(current, 90, 150, 60),
            None,
            |_| panic!("duplicate settlement must be stale")
        ),
        Err(Error::Stale)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 100);
    assert!(ledger.audit().is_ok());
}

#[test]
fn checkpoint_preserves_debt_and_refuses_an_outstanding_turn() {
    let current = cpu(1);
    let mut ledger: DomainBudget<2, 1, 2> = issue(1_000, limit(200, 1));
    ledger.register_cpu(current, 200, 0).unwrap();
    ledger.delegate_subject(S1, limit(200, 1)).unwrap();
    let turn = run_turn(&mut ledger, S1, current, 0, 50);
    let settled = settle_clean(&mut ledger, turn, current, 0, 200, 120);
    assert_eq!(
        (settled.actual_ns, settled.charged_ns, settled.debt_ns),
        (120, 50, 70)
    );
    assert_eq!(ledger.debt_ns(), 70);
    assert!(ledger.admissions_closed());

    // No outstanding turn: custody moves with debt, actual and charged usage.
    let checkpoint = match ledger.checkpoint(EPOCH, next_epoch(), at(300)) {
        Ok(checkpoint) => checkpoint,
        Err(_) => panic!("quiescent debt ledger must checkpoint"),
    };
    let mut restored = match checkpoint.resume(at(310), |_| Ok(())) {
        Ok(ledger) => ledger,
        Err(_) => panic!("verified fence must resume a debt-holding ledger"),
    };
    assert_eq!(restored.owner_epoch(), next_epoch());
    assert_eq!(restored.lifetime_actual_ns(), 120);
    assert_eq!(restored.lifetime_charged_ns(), 50);
    assert_eq!(restored.debt_ns(), 70);
    let subject = restored.subject_account(S1).unwrap();
    let account = restored.cpu_account(current).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.actual_ns, subject.debt_ns),
        (50, 120, 70)
    );
    assert_eq!(
        (account.consumed_ns, account.actual_ns, account.debt_ns),
        (50, 120, 70)
    );
    assert!(restored.admissions_closed());
    assert_eq!(restored.reserve(S1, current, at(320), 10), Err(Error::Busy));
    assert!(restored.audit().is_ok());

    // With a live turn checkpoint returns custody and Busy, keeps the hold
    // and prior consumption, and leaves a quiescing (no-new-admission) state.
    let mut live: DomainBudget<2, 1, 2> = issue(1_000, limit(300, 1));
    live.register_cpu(current, 300, 0).unwrap();
    live.delegate_subject(S1, limit(300, 1)).unwrap();
    let prior = run_turn(&mut live, S1, current, 0, 100);
    settle_clean(&mut live, prior, current, 0, 50, 30);
    let outstanding = live.reserve(S1, current, at(100), 100).unwrap();
    let held = outstanding.reserved_ns();
    let returned = match live.checkpoint(EPOCH, next_epoch(), at(120)) {
        Err((Error::Busy, ledger)) => ledger,
        _ => panic!("outstanding turn must block checkpoint"),
    };
    assert_eq!(returned.outstanding_turns(), 1);
    assert_eq!(returned.lifetime_actual_ns(), 30);
    assert_eq!(returned.subject_account(S1).unwrap().held_ns, held);
    assert_eq!(returned.subject_account(S1).unwrap().consumed_ns, 30);
    assert_eq!(returned.cpu_account(current).unwrap().held_ns, held);
    assert!(returned.admissions_closed());
    assert!(returned.audit().is_ok());
}

#[test]
fn boundary_tail_is_attributed_once_to_the_actual_cpu() {
    let current = cpu(1);
    let mut ledger: DomainBudget<2, 1, 2> = issue(100, limit(100, 1));
    ledger.register_cpu(current, 100, 0).unwrap();
    ledger.delegate_subject(S1, limit(100, 1)).unwrap();
    let turn = run_turn(&mut ledger, S1, current, 0, 100);

    let before = interval(current, 0, 100, 90);
    let after = Interval {
        start: at(100),
        end: at(150),
        execution: Some(
            ExecutionTime::measure(sample(current, 90), sample(current, 140), HZ).unwrap(),
        ),
    };
    let settled = ledger
        .settle(turn, current, before, Some(after), |_| Ok(()))
        .unwrap();
    assert_eq!(settled.actual_ns, 140);
    assert_eq!(settled.charged_ns, 90);
    assert_eq!(settled.debt_ns, 50);
    assert!(settled.late);
    let subject = ledger.subject_account(S1).unwrap();
    let account = ledger.cpu_account(current).unwrap();
    assert_eq!(
        (subject.consumed_ns, subject.actual_ns, subject.debt_ns),
        (90, 140, 50)
    );
    assert_eq!(
        (account.consumed_ns, account.actual_ns, account.debt_ns),
        (90, 140, 50)
    );
    assert_eq!(ledger.lifetime_actual_ns(), 140);
    assert_eq!(ledger.lifetime_charged_ns(), 90);
    assert_eq!(ledger.debt_ns(), 50);
    assert!(ledger.admissions_closed());
    assert!(ledger.audit().is_ok());
}

#[test]
fn duplicate_grant_key_is_refused_by_the_shared_registry() {
    let mut grants = GrantRegistry::<4>::new(EPOCH);
    let first = grants
        .register_domain::<2, 1, 2>(grant_key(), cadence(1_000), limit(200, 1), EPOCH, at(0))
        .unwrap();
    // The same complete GrantKey cannot issue a shadow DomainBudget.
    assert!(matches!(
        grants
            .register_domain::<2, 1, 2>(grant_key(), cadence(1_000), limit(200, 1), EPOCH, at(0),),
        Err(Error::Conflict)
    ));
    // Same grant id with a different epoch is a stale generation, not a new grant.
    let mut stale = grant_key();
    stale.config_epoch = next_epoch();
    assert!(matches!(
        grants.register_domain::<2, 1, 2>(stale, cadence(1_000), limit(200, 1), EPOCH, at(0),),
        Err(Error::Stale)
    ));
    // A different boot identity is refused for a fresh grant id as well.
    let mut wrong_boot = grant_key();
    wrong_boot.grant = identity(2);
    wrong_boot.boot_epoch = next_epoch();
    assert!(matches!(
        grants.register_domain::<2, 1, 2>(wrong_boot, cadence(1_000), limit(200, 1), EPOCH, at(0),),
        Err(Error::Stale)
    ));
    // The refused attempts did not consume the registry slot: a fresh grant
    // still issues, and the first ledger is untouched.
    let mut fresh = grant_key();
    fresh.grant = identity(2);
    let second = grants
        .register_domain::<2, 1, 2>(fresh, cadence(1_000), limit(200, 1), EPOCH, at(0))
        .unwrap();
    assert_eq!(first.key(), grant_key());
    assert_eq!(second.key(), fresh);
    assert!(first.audit().is_ok());
    assert!(second.audit().is_ok());
    assert_eq!(first.lifetime_actual_ns(), 0);
}

#[test]
fn a_turn_is_bound_to_its_ledger_instance_not_just_the_grant_key() {
    let current = cpu(1);
    let mut grants_a = GrantRegistry::<4>::new(EPOCH);
    let mut grants_b = GrantRegistry::<4>::new(EPOCH);
    let mut ledger_a: DomainBudget<2, 1, 2> = grants_a
        .register_domain(grant_key(), cadence(1_000), limit(200, 1), EPOCH, at(0))
        .unwrap();
    let mut ledger_b: DomainBudget<2, 1, 2> = grants_b
        .register_domain(grant_key(), cadence(1_000), limit(200, 1), EPOCH, at(0))
        .unwrap();
    for ledger in [&mut ledger_a, &mut ledger_b] {
        ledger.register_cpu(current, 200, 0).unwrap();
        ledger.delegate_subject(S1, limit(200, 1)).unwrap();
    }
    let turn_a = ledger_a.reserve(S1, current, at(0), 100).unwrap();
    let turn_b = ledger_b.reserve(S1, current, at(0), 100).unwrap();
    // Every pre-fix Turn field is identical here: grant key, subject, CPU,
    // timebase, slot, sequence, window, reservation and deadline. Only the
    // ledger instance id differentiates the two handles.
    assert_eq!(turn_a.sequence(), turn_b.sequence());
    assert_eq!(turn_a.deadline(), turn_b.deadline());
    assert_eq!(turn_a.reserved_ns(), turn_b.reserved_ns());
    assert_ne!(turn_a.ledger_id(), turn_b.ledger_id());
    assert_eq!(turn_a.ledger_id(), ledger_a.ledger_id());

    assert_eq!(
        ledger_b.dispatch(turn_a, at(0), sample(current, 0), |_, _| panic!(
            "a cross-ledger turn must not arm a stop"
        )),
        Err(Error::Stale)
    );
    assert_eq!(ledger_b.outstanding_turns(), 1);
    assert!(ledger_b.audit().is_ok());
    ledger_a
        .dispatch(turn_a, at(0), sample(current, 0), |_, _| Ok(()))
        .unwrap();
    ledger_b
        .dispatch(turn_b, at(0), sample(current, 0), |_, _| Ok(()))
        .unwrap();

    let before_b = (
        ledger_b.subject_account(S1).unwrap(),
        ledger_b.cpu_account(current).unwrap(),
        ledger_b.lifetime_actual_ns(),
    );
    assert_eq!(
        ledger_b.settle(
            turn_a,
            current,
            interval(current, 0, 50, 40),
            None,
            |_| panic!("a cross-ledger turn must not reach the stop proof"),
        ),
        Err(Error::Stale)
    );
    assert_eq!(ledger_b.subject_account(S1).unwrap(), before_b.0);
    assert_eq!(ledger_b.cpu_account(current).unwrap(), before_b.1);
    assert_eq!(ledger_b.lifetime_actual_ns(), before_b.2);
    assert_eq!(ledger_b.outstanding_turns(), 1);

    // Each ledger's own turn still settles exactly once on its own instance.
    let settled_a = ledger_a
        .settle(turn_a, current, interval(current, 0, 50, 40), None, |_| {
            Ok(())
        })
        .unwrap();
    assert_eq!(settled_a.actual_ns, 40);
    let settled_b = ledger_b
        .settle(turn_b, current, interval(current, 0, 50, 40), None, |_| {
            Ok(())
        })
        .unwrap();
    assert_eq!(settled_b.actual_ns, 40);
    assert_eq!(ledger_a.lifetime_actual_ns(), 40);
    assert_eq!(ledger_b.lifetime_actual_ns(), 40);
    assert!(ledger_a.audit().is_ok());
    assert!(ledger_b.audit().is_ok());
}
