//! Negative/arithmetic vectors for the candidate-only R7.10 window model.
//!
//! These are host-model tests only. They do not bind real supply, run a
//! scheduler, or promote any formal gate.

use core::num::NonZeroU64;
use cyxia_kernel_core::v0302::budget::window_ledger::{
    CapacityView, SupplyQuality, WindowError, WindowKey, WindowLedger, WindowSupply,
};

fn key(window_id: u64) -> WindowKey {
    WindowKey {
        window_id,
        clock_ref: 7,
        clock_generation: Some(NonZeroU64::new(1).unwrap()),
        start_ns: window_id * 1_000,
        end_ns: window_id * 1_000 + 500,
        domain: 3,
        class: 5,
        ancestor: 11,
    }
}

#[test]
fn window_lower_bound_rejects_eight_even_with_upper_ten() {
    let w = key(1);
    let mut ledger = WindowLedger::<2>::new(100, 1);
    ledger
        .register_window(w, WindowSupply::guaranteed(6, 10))
        .unwrap();

    // Demand 8 > guaranteed lower 6, even though diagnostic upper is 10.
    assert_eq!(ledger.admit(w, 8), Err(WindowError::LowerBound));
    let empty = ledger.account(w).unwrap();
    assert_eq!(empty.unconsumed(), 0);
    assert_eq!(empty.promised(), 0);
    assert_eq!(empty.admitted_new(), 0);
    assert_eq!(ledger.capacity().unwrap().promised, 0);

    assert_eq!(ledger.admit(w, 6), Ok(()));
    assert_eq!(ledger.admit(w, 1), Err(WindowError::LowerBound));
    assert_eq!(ledger.account(w).unwrap().unconsumed(), 6);
}

#[test]
fn capacity_ten_with_eight_active_rejects_four_and_quarantine_releases_nothing() {
    let w = key(1);
    let mut ledger = WindowLedger::<2>::new(10, 2);
    // A deliberately ample window bound: the only failing gate is capacity.
    ledger
        .register_window(w, WindowSupply::guaranteed(100, 100))
        .unwrap();
    ledger.admit(w, 8).unwrap();
    ledger.activate(w, 8).unwrap();
    ledger.consume(w, 8).unwrap();
    assert_eq!(
        ledger.capacity().unwrap(),
        CapacityView {
            total: 10,
            free: 2,
            promised: 0,
            active: 8,
            custody: 0,
        }
    );

    // Capacity 10: A=8, Q=0, D=4 => 12 > 10.
    assert_eq!(ledger.admit(w, 4), Err(WindowError::Capacity));

    // A→Q moves the capacity class but releases no capacity at all.
    let mut receipt = ledger.quarantine(w, 8).unwrap();
    let after_quarantine = ledger.capacity().unwrap();
    assert_eq!(after_quarantine.active, 0);
    assert_eq!(after_quarantine.custody, 8);
    assert_eq!(after_quarantine.free, 2);
    assert_eq!(ledger.admit(w, 4), Err(WindowError::Capacity));

    // Only a real retirement of 4 (Q→F) opens room for a new admission of 4.
    ledger.settle(&mut receipt, 4).unwrap();
    let after_retire = ledger.capacity().unwrap();
    assert_eq!(after_retire.custody, 4);
    assert_eq!(after_retire.free, 6);
    assert_eq!(ledger.admit(w, 4), Ok(()));

    let after_admit = ledger.capacity().unwrap();
    assert_eq!(after_admit.promised, 4);
    assert_eq!(after_admit.custody, 4);
    assert_eq!(after_admit.free, 2);

    let account = ledger.account(w).unwrap();
    assert_eq!(account.consumed(), 8);
    assert_eq!(account.unconsumed(), 4);
}

#[test]
fn capacity_boundary_two_still_needs_the_window_lower_bound() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 3);
    ledger
        .register_window(w, WindowSupply::guaranteed(9, 10))
        .unwrap();
    ledger.admit(w, 8).unwrap();
    ledger.activate(w, 8).unwrap();
    ledger.consume(w, 8).unwrap();

    // Capacity alone would accept D=2 exactly (8 + 2 == 10), but the window
    // sum is 8 + 0 + 2 = 10 > C_W^lo = 9.
    assert_eq!(ledger.admit(w, 2), Err(WindowError::LowerBound));
    ledger
        .revise_supply(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    assert_eq!(ledger.admit(w, 2), Ok(()));
    assert_eq!(ledger.capacity().unwrap().free, 0);
}

#[test]
fn duplicate_settlement_does_not_release_capacity_twice() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 4);
    ledger
        .register_window(w, WindowSupply::guaranteed(100, 100))
        .unwrap();
    ledger.admit(w, 8).unwrap();
    ledger.activate(w, 8).unwrap();
    ledger.consume(w, 8).unwrap();

    let mut receipt = ledger.quarantine(w, 8).unwrap();
    ledger.settle(&mut receipt, 8).unwrap();
    let settled = ledger.capacity().unwrap();
    assert_eq!(settled.custody, 0);
    assert_eq!(settled.free, 10);
    assert_eq!(receipt.outstanding(), 0);

    assert_eq!(
        ledger.settle(&mut receipt, 1),
        Err(WindowError::AlreadySettled)
    );
    assert_eq!(ledger.capacity().unwrap(), settled);
}

#[test]
fn unknown_quality_fails_closed_and_missing_clock_generation_is_not_zero() {
    let w = key(1);
    let mut ledger = WindowLedger::<2>::new(50, 5);
    ledger
        .register_window(w, WindowSupply::unknown(10, 10))
        .unwrap();
    assert_eq!(ledger.admit(w, 1), Err(WindowError::UnknownQuality));
    assert_eq!(ledger.account(w).unwrap().unconsumed(), 0);
    assert_eq!(ledger.capacity().unwrap().promised, 0);

    ledger
        .revise_supply(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    assert_eq!(ledger.admit(w, 1), Ok(()));

    let missing = WindowKey {
        window_id: 2,
        clock_generation: None,
        ..key(1)
    };
    assert_eq!(
        ledger.register_window(missing, WindowSupply::guaranteed(10, 10)),
        Err(WindowError::MissingClockGeneration)
    );
    assert_eq!(
        ledger.admit(missing, 1),
        Err(WindowError::MissingClockGeneration)
    );

    // A zero guaranteed lower bound is a real zero, not "unbounded".
    let zero = key(2);
    ledger
        .register_window(zero, WindowSupply::guaranteed(0, 10))
        .unwrap();
    assert_eq!(ledger.admit(zero, 1), Err(WindowError::LowerBound));
    assert_eq!(
        WindowSupply {
            guaranteed_lower: 11,
            diagnostic_upper: 10,
            quality: SupplyQuality::Guaranteed,
        }
        .validate(),
        Err(WindowError::InvalidSupply)
    );
}

#[test]
fn cross_window_carry_keeps_old_consumed_and_charges_new_window_u() {
    let old = key(1);
    let new = key(2);
    let mut ledger = WindowLedger::<2>::new(64, 6);
    ledger
        .register_window(old, WindowSupply::guaranteed(8, 8))
        .unwrap();
    ledger
        .register_window(new, WindowSupply::guaranteed(5, 5))
        .unwrap();
    ledger.admit(old, 6).unwrap();
    ledger.activate(old, 6).unwrap();
    ledger.consume(old, 2).unwrap();

    // Supply drops after the obligations were accepted: record the real
    // deficit but do not erase S, U, P, A or Q.
    ledger
        .revise_supply(old, WindowSupply::guaranteed(3, 8))
        .unwrap();
    let before = ledger.account(old).unwrap();
    assert_eq!(before.consumed(), 2);
    assert_eq!(before.unconsumed(), 4);
    assert_eq!(before.active_unconsumed(), 4);
    assert_eq!(before.deficit(), 3);
    assert_eq!(before.active(), 6);

    ledger.carry_debt(old, new, 4).unwrap();
    let old_after = ledger.account(old).unwrap();
    assert_eq!(old_after.consumed(), 2);
    assert_eq!(old_after.unconsumed(), 0);
    assert_eq!(old_after.deficit(), 3);
    assert_eq!(old_after.active(), 6);

    let new_after = ledger.account(new).unwrap();
    assert_eq!(new_after.unconsumed(), 4);
    assert_eq!(new_after.carried_debt(), 4);

    // The new window's U includes the carried debt before admitting.
    assert_eq!(ledger.admit(new, 2), Err(WindowError::LowerBound));
    assert_eq!(ledger.admit(new, 1), Ok(()));
    let new_after_admit = ledger.account(new).unwrap();
    assert_eq!(new_after_admit.unconsumed(), 5);
    assert_eq!(new_after_admit.carried_debt(), 4);
    assert_eq!(new_after_admit.promised(), 1);
    assert_eq!(ledger.account(old).unwrap().consumed(), 2);
}

#[test]
fn active_unconsumed_and_carried_debt_are_counted_once_in_u() {
    let old = key(1);
    let new = key(2);
    let mut ledger = WindowLedger::<2>::new(100, 7);
    ledger
        .register_window(old, WindowSupply::guaranteed(10, 10))
        .unwrap();
    ledger
        .register_window(new, WindowSupply::guaranteed(10, 10))
        .unwrap();

    ledger.admit(old, 5).unwrap();
    ledger.activate(old, 5).unwrap();
    ledger.consume(old, 3).unwrap();
    ledger.carry_debt(old, new, 2).unwrap();

    ledger.admit(new, 3).unwrap();
    ledger.activate(new, 3).unwrap();
    let account = ledger.account(new).unwrap();
    assert_eq!(account.unconsumed(), 5);
    assert_eq!(account.active_unconsumed(), 3);
    assert_eq!(account.carried_debt(), 2);

    // U=5 is counted once: 0 + 5 + 5 = 10 fits exactly. Adding the active
    // remainder (3) or the carried debt (2) again would have rejected it.
    assert_eq!(ledger.admit(new, 5), Ok(()));
    assert_eq!(ledger.account(new).unwrap().unconsumed(), 10);
    assert_eq!(ledger.admit(new, 1), Err(WindowError::LowerBound));
}

#[test]
fn complete_retires_only_consumed_active_capacity() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 8);
    ledger
        .register_window(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    ledger.admit(w, 4).unwrap();
    ledger.activate(w, 4).unwrap();

    // The unconsumed active remainder cannot be retired as if it were used.
    assert_eq!(ledger.complete(w, 1), Err(WindowError::InsufficientActive));
    ledger.consume(w, 3).unwrap();
    ledger.complete(w, 3).unwrap();
    let view = ledger.capacity().unwrap();
    assert_eq!(view.active, 1);
    assert_eq!(view.free, 9);
    assert_eq!(ledger.account(w).unwrap().consumed(), 3);
    assert_eq!(ledger.account(w).unwrap().unconsumed(), 1);

    ledger.consume(w, 1).unwrap();
    ledger.complete(w, 1).unwrap();
    let view = ledger.capacity().unwrap();
    assert_eq!(view.active, 0);
    assert_eq!(view.free, 10);
    assert_eq!(ledger.account(w).unwrap().consumed(), 4);
    assert_eq!(ledger.account(w).unwrap().unconsumed(), 0);
}

#[test]
fn checked_arithmetic_reports_overflow_without_mutation() {
    let first = key(1);
    let second = key(2);
    let mut ledger = WindowLedger::<2>::new(u64::MAX, 9);
    ledger
        .register_window(first, WindowSupply::guaranteed(u64::MAX, u64::MAX))
        .unwrap();
    ledger
        .register_window(second, WindowSupply::guaranteed(u64::MAX, u64::MAX))
        .unwrap();
    ledger.admit(first, u64::MAX).unwrap();
    let before_capacity = ledger.capacity().unwrap();
    let before_account = ledger.account(first).unwrap();

    // S + U + F_new would overflow the u64 window sum.
    assert_eq!(ledger.admit(first, 1), Err(WindowError::Overflow));
    // Capacity P + A + Q + F_new would overflow instead.
    assert_eq!(ledger.admit(second, 1), Err(WindowError::Overflow));
    assert_eq!(ledger.capacity().unwrap(), before_capacity);
    assert_eq!(ledger.account(first).unwrap(), before_account);
    assert_eq!(ledger.admit(first, 0), Err(WindowError::Invalid));
}

#[test]
fn release_active_unconsumed_returns_only_unused_active_to_promise() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 10);
    ledger
        .register_window(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    ledger.admit(w, 5).unwrap();
    ledger.activate(w, 5).unwrap();
    ledger.consume(w, 3).unwrap();

    // A=5 is 3 consumed-unretired plus a 2 active-unconsumed remainder. The
    // consumed part cannot be returned to P as if it had never run.
    let before = ledger.account(w).unwrap();
    assert_eq!(
        ledger.release_active_unconsumed(w, 3),
        Err(WindowError::InsufficientUnconsumed)
    );
    assert_eq!(
        ledger.release_active_unconsumed(w, 0),
        Err(WindowError::Invalid)
    );
    assert_eq!(ledger.account(w).unwrap(), before);

    ledger.release_active_unconsumed(w, 2).unwrap();
    let view = ledger.capacity().unwrap();
    assert_eq!(
        view,
        CapacityView {
            total: 10,
            free: 5,
            promised: 2,
            active: 3,
            custody: 0,
        }
    );
    let account = ledger.account(w).unwrap();
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.promised(),
            account.active(),
            account.active_unconsumed(),
        ),
        (3, 2, 2, 3, 0)
    );
    // Returning unused A to P neither releases nor duplicates U.
    assert_eq!(account.consumed() + account.unconsumed(), 5);

    // The returned promise is admissible again under the same window bound;
    // the consumed-retired part is still retired only through `complete`.
    assert_eq!(ledger.admit(w, 2), Ok(()));
    ledger.complete(w, 3).unwrap();
    assert_eq!(ledger.capacity().unwrap().free, 6);
    assert_eq!(
        ledger.release_active_unconsumed(key(2), 1),
        Err(WindowError::UnknownWindow)
    );
}

#[test]
fn charge_overrun_records_real_service_and_blocks_new_admission() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 11);
    ledger
        .register_window(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    ledger.admit(w, 8).unwrap();
    ledger.activate(w, 8).unwrap();
    ledger.consume(w, 8).unwrap();
    ledger.complete(w, 8).unwrap();

    // A measured overrun is real consumed service: S grows without inventing
    // U/P/A/Q or any supply. The lower-bound shortfall is recorded and all
    // new admission now fails closed.
    assert_eq!(ledger.charge_overrun(w, 3), Ok(()));
    let account = ledger.account(w).unwrap();
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.promised(),
            account.active(),
            account.active_unconsumed(),
            account.deficit(),
        ),
        (11, 0, 0, 0, 0, 1)
    );
    assert_eq!(ledger.capacity().unwrap().free, 10);
    assert_eq!(ledger.admit(w, 1), Err(WindowError::LowerBound));

    assert_eq!(ledger.charge_overrun(w, 0), Err(WindowError::Invalid));
    assert_eq!(
        ledger.charge_overrun(key(2), 1),
        Err(WindowError::UnknownWindow)
    );
    assert_eq!(ledger.account(w).unwrap(), account);
}

#[test]
fn charge_overrun_overflow_is_rejected_without_mutation() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(u64::MAX, 12);
    ledger
        .register_window(w, WindowSupply::guaranteed(u64::MAX, u64::MAX))
        .unwrap();
    ledger.admit(w, 1).unwrap();
    ledger.activate(w, 1).unwrap();
    ledger.consume(w, 1).unwrap();
    ledger.complete(w, 1).unwrap();
    ledger.charge_overrun(w, u64::MAX - 1).unwrap();
    let before = ledger.account(w).unwrap();
    assert_eq!(ledger.charge_overrun(w, 1), Err(WindowError::Overflow));
    assert_eq!(ledger.account(w).unwrap(), before);
    assert_eq!(ledger.capacity().unwrap().free, u64::MAX);
}

#[test]
fn supply_shrink_or_unknown_blocks_new_commitments_without_erasing_p_a_q() {
    let w = key(1);
    let mut ledger = WindowLedger::<1>::new(10, 21);
    ledger
        .register_window(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    ledger.admit(w, 3).unwrap();
    ledger.activate(w, 2).unwrap();
    ledger.consume(w, 1).unwrap();
    let mut receipt = ledger.quarantine(w, 1).unwrap();

    // S=1, U=2, P=1, A=1 (with one active-unconsumed), Q=1. Every class is
    // populated so that a supply revision can be checked against all of them.
    let before = ledger.account(w).unwrap();
    assert_eq!(
        (
            before.consumed(),
            before.unconsumed(),
            before.promised(),
            before.active(),
            before.active_unconsumed(),
            before.custody(),
        ),
        (1, 2, 1, 1, 1, 1)
    );

    // Supply shrinks below S + U. The ledger records the deficit and refuses
    // any new commitment, but must not rewrite the already-issued P/A/Q.
    ledger
        .revise_supply(w, WindowSupply::guaranteed(2, 10))
        .unwrap();
    let shrunk = ledger.account(w).unwrap();
    assert_eq!(shrunk.deficit(), 1);
    assert_eq!(
        (
            shrunk.consumed(),
            shrunk.unconsumed(),
            shrunk.promised(),
            shrunk.active(),
            shrunk.active_unconsumed(),
            shrunk.custody(),
        ),
        (1, 2, 1, 1, 1, 1)
    );
    assert_eq!(ledger.admit(w, 1), Err(WindowError::LowerBound));
    assert_eq!(ledger.account(w).unwrap(), shrunk);

    // Unknown quality also refuses new commitments; it does not release the
    // existing promise, active service or custody.
    ledger
        .revise_supply(w, WindowSupply::unknown(10, 10))
        .unwrap();
    let unknown = ledger.account(w).unwrap();
    assert_eq!(unknown.deficit(), 1);
    assert_eq!(
        (
            unknown.consumed(),
            unknown.unconsumed(),
            unknown.promised(),
            unknown.active(),
            unknown.active_unconsumed(),
            unknown.custody(),
        ),
        (1, 2, 1, 1, 1, 1)
    );
    assert_eq!(ledger.admit(w, 1), Err(WindowError::UnknownQuality));
    assert_eq!(ledger.account(w).unwrap(), unknown);

    // An obligation accepted before the quality loss can still be settled;
    // only a newly proved guaranteed lower bound reopens admission.
    ledger.settle(&mut receipt, 1).unwrap();
    assert_eq!(ledger.capacity().unwrap().custody, 0);
    ledger
        .revise_supply(w, WindowSupply::guaranteed(10, 10))
        .unwrap();
    assert_eq!(ledger.admit(w, 1), Ok(()));
}

#[test]
fn promised_transfer_preserves_deficit_and_checks_both_accounts_before_commit() {
    let from = key(1);
    let to = WindowKey {
        start_ns: from.end_ns,
        ..key(2)
    };
    let mut old = WindowLedger::<1>::new(8, 11);
    old.register_window(from, WindowSupply::guaranteed(8, 10))
        .unwrap();
    old.admit(from, 8).unwrap();
    old.revise_supply(from, WindowSupply::guaranteed(6, 10))
        .unwrap();
    let before = old.account(from);
    for (target, supply, error) in [
        (
            WindowKey {
                clock_generation: NonZeroU64::new(2),
                ..to
            },
            WindowSupply::guaranteed(8, 10),
            WindowError::ScopeMismatch,
        ),
        (
            WindowKey {
                start_ns: from.end_ns + 1,
                ..to
            },
            WindowSupply::guaranteed(8, 10),
            WindowError::ScopeMismatch,
        ),
        (to, WindowSupply::guaranteed(6, 10), WindowError::LowerBound),
    ] {
        let mut next = WindowLedger::<1>::new(8, 12);
        next.register_window(target, supply).unwrap();
        let initial = next.account(target);
        assert_eq!(
            old.transfer_promised(from, &mut next, target, 8),
            Err(error)
        );
        assert_eq!(old.account(from), before);
        assert_eq!(next.account(target), initial);
    }
    let mut next = WindowLedger::<1>::new(8, 12);
    next.register_window(to, WindowSupply::guaranteed(8, 8))
        .unwrap();
    assert_eq!(old.transfer_promised(from, &mut next, to, 8), Ok(()));
    let sealed = old.account(from).unwrap();
    assert_eq!(
        (sealed.deficit(), sealed.unconsumed(), sealed.admitted_new()),
        (2, 0, 8)
    );
    let moved = next.account(to).unwrap();
    assert_eq!(
        (moved.promised(), moved.unconsumed(), moved.admitted_new()),
        (8, 8, 0)
    );
    assert_eq!(next.admit(to, 1), Err(WindowError::LowerBound));
}

#[test]
fn promised_transfer_never_migrates_an_inflight_or_quarantined_item() {
    let from = key(1);
    let to = WindowKey {
        start_ns: from.end_ns,
        ..key(2)
    };
    let mut old = WindowLedger::<1>::new(10, 11);
    let mut next = WindowLedger::<1>::new(10, 12);
    old.register_window(from, WindowSupply::guaranteed(10, 10))
        .unwrap();
    next.register_window(to, WindowSupply::guaranteed(10, 10))
        .unwrap();
    old.admit(from, 10).unwrap();
    old.activate(from, 2).unwrap();
    assert_eq!(
        old.transfer_promised(from, &mut next, to, 8),
        Err(WindowError::InvalidState)
    );
    old.consume(from, 2).unwrap();
    let mut receipt = old.quarantine(from, 2).unwrap();
    assert_eq!(
        old.transfer_promised(from, &mut next, to, 8),
        Err(WindowError::InvalidState)
    );
    assert_eq!(next.account(to).unwrap().promised(), 0);
    old.settle(&mut receipt, 2).unwrap();
    old.transfer_promised(from, &mut next, to, 8).unwrap();
    assert_eq!(old.account(from).unwrap().consumed(), 2);
}

#[test]
fn exact_service_handoff_preserves_old_consumption_and_deficit_without_fresh_grants() {
    let from = key(1);
    let to = WindowKey {
        start_ns: from.end_ns,
        ..key(2)
    };
    let mut old = WindowLedger::<1>::new(10, 11);
    old.register_window(from, WindowSupply::guaranteed(10, 10))
        .unwrap();
    old.admit(from, 10).unwrap();
    old.activate(from, 6).unwrap();
    old.consume(from, 4).unwrap();
    let mut next = WindowLedger::<1>::new(6, 12);
    next.register_window(to, WindowSupply::guaranteed(6, 6))
        .unwrap();
    assert_eq!(
        old.transfer_outstanding(from, &mut next, to, 4, 2),
        Err(WindowError::InvalidState)
    );
    old.complete(from, 4).unwrap();
    old.revise_supply(from, WindowSupply::guaranteed(8, 10))
        .unwrap();
    let before = old.account(from);
    for (target, supply, cap, error) in [
        (
            WindowKey {
                clock_generation: NonZeroU64::new(2),
                ..to
            },
            WindowSupply::guaranteed(6, 6),
            6,
            WindowError::ScopeMismatch,
        ),
        (
            to,
            WindowSupply::guaranteed(5, 10),
            6,
            WindowError::LowerBound,
        ),
        (
            to,
            WindowSupply::unknown(6, 10),
            6,
            WindowError::UnknownQuality,
        ),
        (to, WindowSupply::guaranteed(6, 6), 5, WindowError::Capacity),
    ] {
        let mut invalid = WindowLedger::<1>::new(cap, 12);
        invalid.register_window(target, supply).unwrap();
        assert_eq!(
            old.transfer_outstanding(from, &mut invalid, target, 4, 2),
            Err(error)
        );
        assert_eq!(old.account(from), before);
        assert!(invalid.account(target).unwrap().is_fresh());
    }
    assert_eq!(
        old.transfer_outstanding(from, &mut next, to, 5, 1),
        Err(WindowError::InvalidState)
    );
    assert_eq!(old.transfer_outstanding(from, &mut next, to, 4, 2), Ok(()));
    let retired = old.account(from).unwrap();
    assert_eq!(
        (
            retired.consumed(),
            retired.deficit(),
            retired.unconsumed(),
            retired.active()
        ),
        (4, 2, 0, 0)
    );
    let moved = next.account(to).unwrap();
    assert_eq!(
        (
            moved.unconsumed(),
            moved.promised(),
            moved.active(),
            moved.active_unconsumed(),
            moved.admitted_new()
        ),
        (6, 4, 2, 2, 0)
    );
    assert_eq!(next.admit(to, 1), Err(WindowError::LowerBound));
    next.consume(to, 2).unwrap();
    next.complete(to, 2).unwrap();
    assert_eq!(
        next.consume(to, 2),
        Err(WindowError::InsufficientUnconsumed)
    );
}

#[test]
fn gap_resumption_binds_scope_and_sequence_and_never_moves_active_work() {
    let from = WindowKey {
        start_ns: 0,
        end_ns: 1000,
        ..key(1)
    };
    let to = WindowKey {
        start_ns: 2000,
        end_ns: 3000,
        ..key(3)
    };
    let make = |w: WindowKey| {
        let mut l = WindowLedger::<1>::new(10, w.window_id);
        l.register_window(w, WindowSupply::guaranteed(10, 10))
            .unwrap();
        l
    };
    let mut old = make(from);
    old.admit(from, 10).unwrap();
    let before = old.account(from);
    for wrong in [
        WindowKey { window_id: 2, ..to },
        WindowKey {
            window_id: u64::MAX,
            ..to
        },
        WindowKey {
            start_ns: 2001,
            end_ns: 3001,
            ..to
        },
        WindowKey { end_ns: 3001, ..to },
        WindowKey {
            clock_generation: NonZeroU64::new(8),
            ..to
        },
        WindowKey {
            clock_ref: 33,
            ..to
        },
        WindowKey { domain: 1, ..to },
        WindowKey { class: 1, ..to },
        WindowKey { ancestor: 1, ..to },
    ] {
        let mut next = make(wrong);
        assert_eq!(
            old.resume_promised(from, &mut next, wrong, 10),
            Err(WindowError::ScopeMismatch)
        );
        assert_eq!(old.account(from), before);
        assert!(next.account(wrong).unwrap().is_fresh());
    }
    let mut next = make(to);
    assert_eq!(
        old.transfer_promised(from, &mut next, to, 10),
        Err(WindowError::ScopeMismatch)
    );
    old.activate(from, 2).unwrap();
    assert_eq!(
        old.resume_promised(from, &mut next, to, 8),
        Err(WindowError::InvalidState)
    );
    old.consume(from, 2).unwrap();
    let _receipt = old.quarantine(from, 2).unwrap();
    assert_eq!(
        old.resume_promised(from, &mut next, to, 8),
        Err(WindowError::InvalidState)
    );
    assert_eq!(old.account(from).unwrap().custody(), 2);
    assert!(next.account(to).unwrap().is_fresh());
}
