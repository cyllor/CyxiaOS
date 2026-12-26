use super::super::{tests::manifest, *};

fn ledger(start: u64) -> Cpu0BudgetLedger {
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    ledger
}

fn reserve(ledger: &mut Cpu0BudgetLedger, index: usize, amount: u64) -> Result<Turn, Error> {
    let mut roster = manifest();
    roster.members[index].cpu_mask = 0b111;
    let (class, domain) = match index {
        0 => (Class::Operations, 1),
        2 | 3 => (Class::Decision, 1),
        5 | 7 => (Class::Coordination, 0),
        _ => (Class::Optional, 0),
    };
    ledger.reserve_indexed_role_with_wall(
        &roster.validated().unwrap(),
        index,
        roster.members[index].actor,
        0,
        class,
        domain,
        amount,
        2_000_000,
        ledger.last_ns,
    )
}

fn sample(start_ns: u64, end_ns: u64, cpu_ns: u64) -> MeasuredSegment {
    MeasuredSegment {
        start_ns,
        end_ns,
        cpu_ns,
    }
}

// In these accounting fixtures the physical interval is exactly the role
// interval. Independent enclosing intervals are exercised separately below.
fn merge(
    b: &mut Cpu0BudgetLedger,
    cpu: usize,
    t: Turn,
    worker: usize,
    m: MeasuredSegment,
) -> Result<Settlement, Error> {
    let receipt = WorkerReceipt::finish(t, worker, m, (m.start_ns, m.end_ns, m.cpu_ns))?;
    b.merge_remote_role(cpu, t, worker, receipt)
}

#[test]
fn overlap_reserves_shared_decision_credit_and_merges_out_of_order_once() {
    let mut b = ledger(10);
    let a = reserve(&mut b, 2, 300_000).unwrap();
    b.detach_role(0, a, 1).unwrap();
    assert!(b.remote_pending(2));
    assert_eq!(reserve(&mut b, 2, 1), Err(Error::Exhausted));
    assert_eq!(reserve(&mut b, 3, 200_001), Err(Error::Exhausted));
    let c = reserve(&mut b, 3, 200_000).unwrap();
    b.detach_role(0, c, 2).unwrap();
    assert_eq!(b.decision_credit(1, 10), Ok(0));
    assert_eq!(b.lifetime_total(), Ok(0));
    let local = b.reserve_kernel(0, Class::Recovery, 200, 10).unwrap();
    b.settle(0, local, 98, 115).unwrap();
    b.account_coordination_gap(0, 115, 900_000, 11).unwrap();
    let c_receipt = sample(215, 400_001, 123_000);
    assert_eq!(
        merge(&mut b, 0, c, 2, c_receipt).unwrap().actual_ns,
        123_000
    );
    assert_eq!(merge(&mut b, 0, c, 2, c_receipt), Err(Error::Stale));
    assert_eq!(b.decision_credit(1, 900_000), Ok(77_000));
    merge(&mut b, 0, a, 1, sample(20, 350_000, 202_000)).unwrap();
    assert_eq!(b.decision_credit(1, 900_000), Ok(175_000));
    assert_eq!(b.spent(Class::Decision), 325_000);
    assert_eq!(b.remote_lifetime_ns(), 325_000);
    assert_eq!(b.remote_lifetime_spent(Class::Decision), 325_000);
    assert_eq!(b.remote_lifetime_spent(Class::Recovery), 0);
    assert_eq!(b.remote_lifetime_spent(Class::Coordination), 0);
    assert_eq!(b.lifetime_total(), Ok(325_109));
    assert_eq!(b.kernel_coordination_spent(), 11);
    assert!(!b.remote_pending(2));
    assert!(!b.remote_pending(3));
    b.account_coordination_gap(0, 900_000, 1_000_000, 0)
        .unwrap();
    assert_eq!(b.lifetime_total(), Ok(325_109));
    assert!(b.max_window_upper_ns() >= 500_109);
}

#[test]
fn expiry_blocks_new_roles_until_a_measured_stop_even_when_delivery_is_late() {
    let start = WINDOW_NS - 1_000;
    let mut b = ledger(start);
    let a = reserve(&mut b, 5, 800).unwrap();
    b.detach_role(0, a, 1).unwrap();
    b.account_coordination_gap(0, start, 2 * WINDOW_NS, 5)
        .unwrap();
    assert_eq!(reserve(&mut b, 7, 100), Err(Error::Exhausted));
    let recovery = b
        .reserve_kernel(0, Class::Recovery, 400, 2 * WINDOW_NS)
        .unwrap();
    b.settle(0, recovery, 4, 2 * WINDOW_NS + 10).unwrap();
    let receipt = merge(&mut b, 0, a, 1, sample(start + 1, WINDOW_NS, 500)).unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window);
    assert_eq!(b.spent(Class::Coordination), 0);
    assert_eq!(b.lifetime_spent(Class::Coordination), 505);
    assert_eq!(b.lifetime_total(), Ok(509));
    assert!(!b.ordinary_closed());
    assert!(reserve(&mut b, 7, 100).is_ok());
}

#[test]
fn authority_mismatch_and_bad_samples_preserve_the_original_grant() {
    let mut b = ledger(10);
    let a = reserve(&mut b, 0, 500).unwrap();
    for (cpu, worker) in [(1, 2), (0, 0), (0, 3), (0, 64)] {
        assert_eq!(b.detach_role(cpu, a, worker), Err(Error::Denied));
    }
    b.detach_role(0, a, 2).unwrap();
    assert_eq!(b.settle(0, a, 20, 70), Err(Error::Stale));
    b.account_coordination_gap(0, 10, 100, 0).unwrap();
    let mut forged = a;
    forged.actor.as_mut().unwrap().generation += 1;
    let measured = sample(15, 95, 21);
    assert_eq!(merge(&mut b, 0, forged, 2, measured), Err(Error::Stale));
    assert_eq!(merge(&mut b, 0, a, 1, measured), Err(Error::Denied));
    assert_eq!(merge(&mut b, 4, a, 2, measured), Err(Error::Denied));
    for bad in [
        sample(9, 30, 5),
        sample(10, 101, 4),
        sample(99, 80, 0),
        sample(65, 68, 4),
    ] {
        assert_eq!(merge(&mut b, 0, a, 2, bad), Err(Error::Clock));
    }
    assert_eq!(b.lifetime_total(), Ok(0));
    assert_eq!(b.spent(Class::Operations), 500);
    assert!(b.remote_pending(0));
    merge(&mut b, 0, a, 2, measured).unwrap();
    assert_eq!(b.spent(Class::Operations), 21);
    assert_eq!(reserve(&mut b, 0, 500), Err(Error::Exhausted));
}

#[test]
fn one_real_crossing_charges_the_tail_conservatively_and_keeps_cpu0_gaps_separate() {
    let start = WINDOW_NS - 1_000;
    let mut b = ledger(start);
    let a = reserve(&mut b, 7, 500).unwrap();
    b.detach_role(0, a, 1).unwrap();
    b.account_coordination_gap(0, start, WINDOW_NS + 900, 5)
        .unwrap();
    let observed = sample(start + 50, WINDOW_NS + 200, 750);
    let receipt = merge(&mut b, 0, a, 1, observed).unwrap();
    assert!(receipt.overrun && receipt.crossed_window);
    assert!(b.ordinary_closed());
    assert_eq!(b.spent(Class::Coordination), 755);
    assert_eq!(b.kernel_coordination_spent(), 5);
    assert_eq!(b.lifetime_total(), Ok(755));
    assert_eq!(b.remote_lifetime_ns(), 750);
    assert!(b.max_window_upper_ns() >= 755);
    assert_eq!(merge(&mut b, 0, a, 1, observed), Err(Error::Stale));
}

#[test]
fn cancellation_keeps_the_original_cursor_and_replayed_turn_cannot_retire_its_replacement() {
    let mut b = ledger(10);
    let a = reserve(&mut b, 2, 100).unwrap();
    b.detach_role(0, a, 1).unwrap();
    let other = reserve(&mut b, 3, 200).unwrap();
    assert_eq!(b.detach_role(0, other, 1), Err(Error::Busy));
    assert_eq!(b.withdraw_remote_role(0, a, 1), Err(Error::Busy));
    b.settle(0, other, 0, 10).unwrap();
    b.account_coordination_gap(0, 10, 250, 3).unwrap();
    b.withdraw_remote_role(0, a, 1).unwrap();
    assert_eq!(b.decision_credit(1, 250), Ok(DECISION_DOMAIN_LIMIT_NS));
    let next = reserve(&mut b, 2, 100).unwrap();
    b.detach_role(0, next, 1).unwrap();
    assert_eq!(b.withdraw_remote_role(0, a, 1), Err(Error::Stale));
    assert!(b.remote_pending(2));
    assert_eq!(b.lifetime_total(), Ok(3));
    assert_eq!(b.remote_lifetime_ns(), 0);
    b.account_coordination_gap(0, 250, 550, 10).unwrap();
    merge(&mut b, 0, next, 1, sample(300, 550, 99)).unwrap();
    assert_eq!(b.lifetime_total(), Ok(112));
    assert_eq!(b.remote_lifetime_ns(), 99);
}

#[test]
fn deadline_and_counter_overruns_are_independent_of_window_rollover() {
    for (cpu, stop) in [(99, 2_000_011), (101, 1_000)] {
        let mut b = ledger(10);
        let a = reserve(&mut b, 5, 100).unwrap();
        b.detach_role(0, a, 1).unwrap();
        b.account_coordination_gap(0, 10, 3_000_000, 0).unwrap();
        let receipt = merge(&mut b, 0, a, 1, sample(20, stop, cpu)).unwrap();
        assert!(receipt.overrun && !receipt.crossed_window);
        assert_eq!(b.spent(Class::Coordination), cpu);
        assert_eq!(b.kernel_coordination_spent(), 0);
        assert_eq!(b.lifetime_total(), Ok(cpu));
        assert_eq!(reserve(&mut b, 2, 1), Err(Error::Denied));
    }
}

#[test]
fn aggregate_overflow_retains_all_prepaid_credit_and_receipt_custody() {
    let mut b = ledger(10);
    let a = reserve(&mut b, 2, 100).unwrap();
    b.detach_role(0, a, 1).unwrap();
    b.account_coordination_gap(0, 10, 500, 0).unwrap();
    b.lifetime_spent[Class::Recovery.index()] = u64::MAX - 10;
    let measured = sample(25, 450, 11);
    assert_eq!(merge(&mut b, 0, a, 1, measured), Err(Error::Exhausted));
    assert!(b.remote_pending(2));
    assert_eq!(b.lifetime_total(), Ok(u64::MAX - 10));
    assert_eq!(b.remote_lifetime_ns(), 0);
    assert_eq!(
        b.decision_credit(1, 500),
        Ok(DECISION_DOMAIN_LIMIT_NS - 100)
    );
}

#[test]
fn all_eligible_workers_can_hold_different_roles_without_sharing_a_slot() {
    let mut b = ledger(10);
    let mut roster = manifest();
    let workers = [
        (2, 1, Class::Decision, 1),
        (5, 2, Class::Coordination, 0),
        (6, 3, Class::Optional, 0),
    ];
    for (i, cpu, _, _) in workers {
        roster.members[i].cpu_mask |= 1 << cpu;
    }
    let members = roster.validated().unwrap();
    let pending = workers.map(|(i, cpu, class, domain)| {
        let t = b
            .reserve_indexed_role_with_wall(
                &members,
                i,
                roster.members[i].actor,
                0,
                class,
                domain,
                100,
                1_000,
                10,
            )
            .unwrap();
        b.detach_role(0, t, cpu).unwrap();
        (i, cpu, t)
    });
    b.account_coordination_gap(0, 10, 410, 8).unwrap();
    for (i, cpu, t) in pending.into_iter().rev() {
        assert!(b.remote_pending(i));
        merge(&mut b, 0, t, cpu, sample(15, 405, 70)).unwrap();
        assert!(!b.remote_pending(i));
    }
    assert_eq!(b.remote_lifetime_ns(), 210);
    assert_eq!(b.lifetime_total(), Ok(218));
    assert_eq!(b.total_spent(), Ok(218));
}

#[test]
fn worker_finishes_against_an_independent_physical_counter_before_ledger_merge() {
    let mut b = ledger(10);
    let t = reserve(&mut b, 2, 100).unwrap();
    b.detach_role(0, t, 1).unwrap();
    let measured = sample(55, 185, 105);
    let physical = (30, 200, 120);
    let receipt = WorkerReceipt::finish(t, 1, measured, physical).unwrap();
    assert_eq!(receipt.end_ns(), 185);
    assert_eq!(
        receipt.settlement(),
        Settlement {
            actual_ns: 105,
            overrun: true,
            crossed_window: false
        }
    );
    assert!(b.remote_pending(2));
    assert_eq!(b.spent(Class::Decision), 100);
    assert_eq!(b.lifetime_total(), Ok(0));
    b.account_coordination_gap(0, 10, 210, 7).unwrap();
    let merged = b.merge_remote_role(1, t, 1, receipt).unwrap();
    assert!(merged.overrun && b.ordinary_closed());
    assert_eq!(b.remote_lifetime_ns(), 105);
    assert_eq!(b.lifetime_total(), Ok(112));
    assert_eq!(b.spent(Class::Decision), 105);
    assert_eq!(b.withdraw_remote_role(0, t, 1), Err(Error::Stale));
    let replay = WorkerReceipt::finish(t, 1, measured, physical).unwrap();
    assert_eq!(b.merge_remote_role(0, t, 1, replay), Err(Error::Stale));
}

#[test]
fn invalid_physical_measurement_cannot_authorize_a_release() {
    let mut b = ledger(10);
    let t = reserve(&mut b, 5, 100).unwrap();
    b.detach_role(0, t, 1).unwrap();
    let m = sample(50, 150, 80);
    for physical in [
        (50, 45, 80),
        (51, 160, 80),
        (30, 149, 80),
        (30, 160, 79),
        (30, 160, 131),
        (30, 160, 0),
    ] {
        assert!(WorkerReceipt::finish(t, 1, m, physical).is_err());
    }
    for bad in [
        sample(1, 150, 80),
        sample(50, 50, 0),
        sample(50, 150, 0),
        sample(50, 150, 101),
    ] {
        assert!(WorkerReceipt::finish(t, 1, bad, (0, 200, 120)).is_err());
    }
    for worker in [0, 3, 4, 64] {
        assert!(WorkerReceipt::finish(t, worker, m, (30, 160, 81)).is_err());
    }
    assert_eq!(b.withdraw_remote_role(1, t, 1), Err(Error::Denied));
    assert_eq!(b.withdraw_remote_role(0, t, 2), Err(Error::Denied));
    assert!(b.remote_pending(5));
    assert_eq!(b.withdraw_remote_role(0, t, 1).unwrap().actual_ns, 0);
    assert_eq!(b.total_spent(), Ok(0));
}

#[test]
fn swapping_paid_receipts_or_their_workers_cannot_retire_either_grant() {
    let mut b = ledger(10);
    let a = reserve(&mut b, 2, 120).unwrap();
    b.detach_role(0, a, 1).unwrap();
    let c = reserve(&mut b, 3, 120).unwrap();
    b.detach_role(0, c, 2).unwrap();
    let paid = || WorkerReceipt::finish(a, 1, sample(25, 100, 43), (20, 105, 50)).unwrap();
    b.account_coordination_gap(0, 10, 150, 5).unwrap();
    assert_eq!(b.merge_remote_role(0, c, 1, paid()), Err(Error::Stale));
    assert_eq!(b.merge_remote_role(0, a, 2, paid()), Err(Error::Denied));
    assert_eq!(b.merge_remote_role(64, a, 1, paid()), Err(Error::Denied));
    assert!(b.remote_pending(2) && b.remote_pending(3));
    assert_eq!(b.spent(Class::Decision), 240);
    assert_eq!(b.lifetime_total(), Ok(5));
    b.merge_remote_role(1, a, 1, paid()).unwrap();
    b.withdraw_remote_role(0, c, 2).unwrap();
    assert_eq!(b.spent(Class::Decision), 43);
    assert_eq!(b.lifetime_total(), Ok(48));
}
