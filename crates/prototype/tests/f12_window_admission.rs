//! Host vectors for the optional F12 window lower-bound admission gate.
//!
//! These are synthetic arithmetic vectors only: no real supply, clock,
//! deployment or service measurement exists here. The default signed
//! scheduler attaches no window and keeps its old behavior. The whole file is
//! compiled only with the explicit `unified-cpu-pool` feature.
#![cfg(feature = "unified-cpu-pool")]

use core::num::NonZeroU64;
use cyxia_kernel_core::v0302::budget::window_ledger::{WindowKey, WindowLedger, WindowSupply};
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, DispatchReason, RunState, Scheduler, SchedulingProfile, ThreadSpec},
};

const TEST_WINDOW_NS: u64 = 1_000;
const ALL: CpuLayout = CpuLayout {
    business_mask: 0b1111,
    healthy_mask: 0b1111,
    generation: 7,
};

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 3 }
}

fn window_key() -> WindowKey {
    WindowKey {
        window_id: 1,
        clock_ref: 7,
        clock_generation: Some(NonZeroU64::new(1).unwrap()),
        start_ns: 0,
        end_ns: TEST_WINDOW_NS,
        domain: 3,
        class: 5,
        ancestor: 11,
    }
}

fn profile() -> SchedulingProfile {
    SchedulingProfile::from_window_ns(TEST_WINDOW_NS).unwrap()
}

fn ledger(guaranteed_lower: u64, diagnostic_upper: u64) -> WindowLedger<1> {
    let mut ledger = WindowLedger::<1>::new(100, 41);
    ledger
        .register_window(
            window_key(),
            WindowSupply::guaranteed(guaranteed_lower, diagnostic_upper),
        )
        .unwrap();
    ledger
}

fn unknown_ledger(guaranteed_lower: u64, diagnostic_upper: u64) -> WindowLedger<1> {
    let mut ledger = WindowLedger::<1>::new(100, 42);
    ledger
        .register_window(
            window_key(),
            WindowSupply::unknown(guaranteed_lower, diagnostic_upper),
        )
        .unwrap();
    ledger
}

fn task(id: u64, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(50),
        cpu: 0,
        allowed_mask: 0b1111,
        minimum_ns: 0,
        budget_ns,
    }
}

fn with_window(ledger: WindowLedger<1>) -> Scheduler {
    let mut scheduler = Scheduler::new_with_window_ledger(profile(), window_key(), ledger).unwrap();
    scheduler.register_group(key(50)).unwrap();
    scheduler
}

fn next_window_key(window_id: u64) -> WindowKey {
    WindowKey {
        window_id,
        start_ns: (window_id - 1) * TEST_WINDOW_NS,
        end_ns: window_id * TEST_WINDOW_NS,
        ..window_key()
    }
}

fn window_ledger_for(key: WindowKey, guaranteed_lower: u64) -> WindowLedger<1> {
    let mut ledger = WindowLedger::<1>::new(100, 60 + key.window_id);
    ledger
        .register_window(
            key,
            WindowSupply::guaranteed(guaranteed_lower, guaranteed_lower),
        )
        .unwrap();
    ledger
}

#[test]
fn design_vector_rejects_demand_eight_with_upper_ten_lower_six() {
    let mut scheduler = with_window(ledger(6, 10));
    assert_eq!(scheduler.admit(task(1, 8), ALL, 0), Err(Error::Budget));
    assert_eq!(scheduler.thread_count(), 0);
    let account = scheduler.window_admission().unwrap().account().unwrap();
    assert_eq!((account.consumed(), account.unconsumed()), (0, 0));

    // 6 fits the guaranteed lower bound exactly; a following 1 does not.
    scheduler.admit(task(2, 6), ALL, 0).unwrap();
    assert_eq!(scheduler.admit(task(3, 1), ALL, 0), Err(Error::Budget));
}

#[test]
fn window_lower_bound_rejects_eight_ten_six_even_with_upper_and_pool_room() {
    let key = window_key();
    let mut ledger = WindowLedger::<1>::new(100, 41);
    ledger
        .register_window(key, WindowSupply::guaranteed(10, 20))
        .unwrap();
    // Pre-existing committed demand: U = 5, P = 5. The scheduler's own pool
    // still has ample room, so only the F12 lower bound can reject below.
    ledger.admit(key, 5).unwrap();

    let mut scheduler = with_window(ledger);

    for (id, budget) in [(1, 8u64), (2, 10), (3, 6)] {
        assert_eq!(
            scheduler.admit(task(id, budget), ALL, 0),
            Err(Error::Budget)
        );
    }
    assert_eq!(scheduler.thread_count(), 0);
    let account = scheduler.window_admission().unwrap().account().unwrap();
    // S=0, U=5. The diagnostic upper 20 is never used for admission.
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.admitted_new()
        ),
        (0, 5, 5)
    );

    // 5 + 5 = 10 fits the guaranteed lower bound exactly; 5 + 5 + 1 does not.
    scheduler.admit(task(4, 5), ALL, 0).unwrap();
    let account = scheduler.window_admission().unwrap().account().unwrap();
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.promised(),
            account.admitted_new()
        ),
        (0, 10, 10, 10)
    );
    assert_eq!(scheduler.admit(task(5, 1), ALL, 0), Err(Error::Budget));
    assert_eq!(scheduler.thread_count(), 1);

    // prepare_admission goes through the same gate and keeps its existing
    // "deferred = None reservation" outcome.
    assert_eq!(scheduler.prepare_admission(task(6, 1), ALL, 0), Ok(None));
}

#[test]
fn unknown_window_quality_fails_closed_without_scheduler_state_change() {
    let mut scheduler = with_window(unknown_ledger(10, 20));
    assert_eq!(scheduler.admit(task(1, 1), ALL, 0), Err(Error::NotReady));
    assert_eq!(scheduler.thread_count(), 0);
    let account = scheduler.window_admission().unwrap().account().unwrap();
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.promised(),
            account.admitted_new()
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn default_scheduler_keeps_no_window_gate_and_its_old_admission() {
    let mut plain = Scheduler::new();
    assert!(plain.window_admission().is_none());
    assert!(plain.window_ledger().is_none());
    assert_eq!(plain.profile(), SchedulingProfile::LEGACY);
    plain.register_group(key(50)).unwrap();
    plain.admit(task(1, 90_000_000), ALL, 0).unwrap();
    assert_eq!(plain.thread_count(), 1);

    // Without a window gate, the same 8 / 10 / 6 vectors that the window
    // ledger rejects above are ordinary admissible budgets.
    let mut profiled = Scheduler::new_with_profile(profile());
    profiled.register_group(key(50)).unwrap();
    for (id, budget) in [(1, 8u64), (2, 10), (3, 6)] {
        profiled.admit(task(id, budget), ALL, 0).unwrap();
    }
    assert_eq!(profiled.thread_count(), 3);
}

#[test]
fn window_gate_requires_a_fresh_scheduler_and_refuses_replacement() {
    let mut used = Scheduler::new_with_profile(profile());
    used.register_group(key(50)).unwrap();
    used.admit(task(1, 1), ALL, 0).unwrap();
    assert_eq!(
        used.attach_window_ledger(window_key(), ledger(10, 20)),
        Err(Error::Busy)
    );

    let mut attached = with_window(ledger(10, 20));
    assert_eq!(
        attached.attach_window_ledger(window_key(), ledger(10, 20)),
        Err(Error::Conflict)
    );
    assert!(attached.window_admission().is_some());
}

#[test]
fn incomplete_or_unregistered_window_identity_is_rejected() {
    let missing_generation = WindowKey {
        clock_generation: None,
        ..window_key()
    };
    assert_eq!(
        Scheduler::new_with_window_ledger(profile(), missing_generation, ledger(10, 20)).err(),
        Some(Error::NotReady)
    );

    let unregistered = WindowKey {
        window_id: 2,
        ..window_key()
    };
    assert_eq!(
        Scheduler::new_with_window_ledger(profile(), unregistered, ledger(10, 20)).err(),
        Some(Error::NotReady)
    );
}

#[test]
fn admission_outside_the_registered_window_fails_closed() {
    let mut scheduler = with_window(ledger(100, 100));
    assert_eq!(
        scheduler.admit(task(1, 1), ALL, TEST_WINDOW_NS),
        Err(Error::NotReady)
    );
    assert_eq!(scheduler.thread_count(), 0);
    let account = scheduler.window_admission().unwrap().account().unwrap();
    assert_eq!(account.unconsumed(), 0);
}

fn window_state(scheduler: &Scheduler) -> (u64, u64, u64, u64, u64, u64) {
    let account = scheduler.window_admission().unwrap().account().unwrap();
    (
        account.consumed(),
        account.unconsumed(),
        account.promised(),
        account.active(),
        account.active_unconsumed(),
        account.admitted_new(),
    )
}

fn task_on(id: u64, cpu: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        cpu,
        ..task(id, budget_ns)
    }
}

#[test]
fn dispatch_settle_and_remove_move_the_promise_through_the_window() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 50), ALL, 0).unwrap();
    assert_eq!(window_state(&scheduler), (0, 50, 50, 0, 0, 50));

    let first = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    assert_eq!(first.reserved_ns, 20);
    // P 50 -> 30, A 0 -> 20; U is the one committed total and does not move.
    assert_eq!(window_state(&scheduler), (0, 50, 30, 20, 20, 50));

    scheduler
        .settle_dispatch(first, 10, RunState::Runnable, 10, true)
        .unwrap();
    // Actual 10 leaves U for S (U 50 -> 40), the consumed part retires
    // (A 20 -> 0) and the unused active 10 returns to the promise (P -> 40).
    assert_eq!(window_state(&scheduler), (10, 40, 40, 0, 0, 50));

    let second = scheduler.dispatch(0, ALL, 10, 30).unwrap().unwrap();
    assert_eq!(second.reserved_ns, 30);
    assert_eq!(window_state(&scheduler), (10, 40, 10, 30, 30, 50));
    scheduler
        .settle_dispatch(second, 20, RunState::Runnable, 20, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (30, 20, 20, 0, 0, 50));

    // Removing the thread cancels only its remaining promise; the already
    // consumed S is retained.
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (30, 0, 0, 0, 0, 50));

    // The cancelled promise is actually free again: S=30 and F_new=70 fit
    // the 100 lower bound exactly. No per-CPU quota is used as C_W^lo.
    scheduler.admit(task(2, 70), ALL, 20).unwrap();
    assert_eq!(window_state(&scheduler), (30, 70, 70, 0, 0, 120));
}

#[test]
fn cancel_unstarted_returns_the_active_reservation_without_charging_s() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    let dispatch = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    assert_eq!(window_state(&scheduler), (0, 40, 20, 20, 20, 40));

    // A held active dispatch fenced removal and a second dispatch, and both
    // refusals leave the window account untouched.
    let held = window_state(&scheduler);
    assert_eq!(scheduler.remove(key(1)), Err(Error::Busy));
    assert_eq!(window_state(&scheduler), held);
    assert_eq!(scheduler.dispatch(0, ALL, 0, 20), Err(Error::Busy));
    assert_eq!(window_state(&scheduler), held);

    scheduler.cancel_unstarted(dispatch, 0).unwrap();
    assert_eq!(window_state(&scheduler), (0, 40, 40, 0, 0, 40));

    // The thread's promise is intact and can be activated by a later dispatch.
    let again = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    scheduler
        .settle_dispatch(again, 5, RunState::Runnable, 5, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (5, 35, 35, 0, 0, 40));

    // No runnable thread and an invalid request both leave the window alone.
    scheduler.set_runnable(key(1), false, 5).unwrap();
    let before = window_state(&scheduler);
    assert_eq!(scheduler.dispatch(0, ALL, 5, 20), Ok(None));
    assert_eq!(window_state(&scheduler), before);
    scheduler.set_runnable(key(1), true, 5).unwrap();
    assert_eq!(scheduler.dispatch(0, ALL, 5, 0), Err(Error::Range));
    assert_eq!(window_state(&scheduler), before);

    // A failed removal does not touch the window; the real removal cancels
    // only the remaining 35.
    assert_eq!(scheduler.remove(key(99)), Err(Error::Stale));
    assert_eq!(window_state(&scheduler), before);
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (5, 0, 0, 0, 0, 40));
}

#[test]
fn resize_dispatch_moves_only_the_window_active_delta() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 60), ALL, 0).unwrap();
    let dispatch = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();

    let widened = scheduler.resize_dispatch(dispatch, 40).unwrap();
    assert_eq!(window_state(&scheduler), (0, 60, 20, 40, 40, 60));
    let narrowed = scheduler.resize_dispatch(widened, 10).unwrap();
    assert_eq!(window_state(&scheduler), (0, 60, 50, 10, 10, 60));

    // The existing per-thread bound refuses a larger reservation before the
    // window account moves.
    let before = window_state(&scheduler);
    assert_eq!(
        scheduler.resize_dispatch(narrowed, 61).map(|_| ()),
        Err(Error::Budget)
    );
    assert_eq!(window_state(&scheduler), before);

    scheduler
        .settle_dispatch(narrowed, 4, RunState::Runnable, 4, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (4, 56, 56, 0, 0, 60));
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (4, 0, 0, 0, 0, 60));
}

#[test]
fn measured_overrun_uses_the_promise_then_records_the_lower_bound_deficit() {
    // C_W^lo = 50. A 30 actual against a 20 reservation is still within the
    // thread's admitted 50 promise: S becomes 30 and the unused promise 20.
    let mut window = WindowLedger::<1>::new(100, 51);
    window
        .register_window(window_key(), WindowSupply::guaranteed(50, 50))
        .unwrap();
    let mut scheduler = Scheduler::new_with_window_ledger(profile(), window_key(), window).unwrap();
    scheduler.register_group(key(50)).unwrap();
    scheduler.admit(task(1, 50), ALL, 0).unwrap();
    let dispatch = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 30, RunState::Runnable, 10, true),
        Err(Error::Budget)
    );
    assert_eq!(window_state(&scheduler), (30, 20, 20, 0, 0, 50));
    assert_eq!(
        scheduler
            .window_admission()
            .unwrap()
            .account()
            .unwrap()
            .deficit(),
        0
    );
    // S+U is exactly 50: the next 1 does not fit the lower bound.
    let before = window_state(&scheduler);
    assert_eq!(
        scheduler.admit(task_on(2, 1, 1), ALL, 10),
        Err(Error::Budget)
    );
    assert_eq!(window_state(&scheduler), before);

    // A 40 actual against the whole admitted 30 promise charges all 30 from
    // the promise and records the extra 10 as S with a real deficit of 10.
    let mut window = WindowLedger::<1>::new(100, 52);
    window
        .register_window(window_key(), WindowSupply::guaranteed(30, 30))
        .unwrap();
    let mut scheduler = Scheduler::new_with_window_ledger(profile(), window_key(), window).unwrap();
    scheduler.register_group(key(50)).unwrap();
    scheduler.admit(task(3, 30), ALL, 0).unwrap();
    let dispatch = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    assert_eq!(
        scheduler.settle_dispatch(dispatch, 40, RunState::Runnable, 10, true),
        Err(Error::Budget)
    );
    let account = scheduler.window_admission().unwrap().account().unwrap();
    assert_eq!(
        (
            account.consumed(),
            account.unconsumed(),
            account.promised(),
            account.active(),
            account.active_unconsumed(),
            account.deficit(),
        ),
        (40, 0, 0, 0, 0, 10)
    );
    // The overrun consumed real service: new admission fails on the window
    // lower bound, not by a per-CPU or pool limit.
    assert_eq!(
        scheduler.admit(task_on(4, 1, 1), ALL, 10),
        Err(Error::Budget)
    );
}

#[test]
fn ordinary_service_dispatch_uses_the_same_window_active_and_consumption() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    scheduler.set_runnable(key(1), false, 0).unwrap();
    let service = scheduler
        .dispatch_service(key(1), 1, ALL, 0, 10)
        .unwrap()
        .unwrap();
    assert_eq!(service.reserved_ns, 10);
    assert_eq!(window_state(&scheduler), (0, 40, 30, 10, 10, 40));
    scheduler
        .settle_dispatch(service, 4, RunState::Blocked, 4, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (4, 36, 36, 0, 0, 40));
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (4, 0, 0, 0, 0, 40));
}

#[test]
fn realtime_admission_and_dispatch_do_not_consult_the_ordinary_window() {
    use cyxia_contracts::realtime::PeriodicContract;

    let mut scheduler = with_window(ledger(10, 20));
    let contract = PeriodicContract {
        anchor_ns: 0,
        period_ns: 500,
        deadline_ns: 200,
        budget_ns: 100,
        priority: 1,
    };
    scheduler
        .admit_realtime(task_on(2, 0, 100), contract, ALL, 0)
        .unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
    let dispatch = scheduler.dispatch(0, ALL, 0, 100).unwrap().unwrap();
    assert_eq!(dispatch.thread, key(2));
    assert_eq!(dispatch.reason, DispatchReason::Realtime);
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
    scheduler
        .complete(dispatch, 50, RunState::Runnable, 50)
        .unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
    scheduler.remove(key(2)).unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
}

#[test]
fn rotation_refuses_a_live_window_and_seals_the_old_consumed() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 50), ALL, 0).unwrap();
    let dispatch = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    scheduler
        .settle_dispatch(dispatch, 10, RunState::Runnable, 10, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (10, 40, 40, 0, 0, 50));

    let next = next_window_key(2);
    // The live thread is still an outstanding obligation, and the old window
    // has not ended either: a quiescent rotation is refused.
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, window_ledger_for(next, 100), 10)
            .map(|_| ()),
        Err(Error::Busy)
    );
    // At the boundary the old U=40 is still an outstanding obligation. The
    // one-window ledger cannot carry it, so rotation fails closed without
    // touching the old account.
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, window_ledger_for(next, 100), TEST_WINDOW_NS)
            .map(|_| ()),
        Err(Error::Busy)
    );
    assert_eq!(scheduler.window_admission().unwrap().key(), window_key());
    assert_eq!(window_state(&scheduler), (10, 40, 40, 0, 0, 50));

    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (10, 0, 0, 0, 0, 50));
    let sealed = scheduler
        .rotate_window_ledger(next, window_ledger_for(next, 100), TEST_WINDOW_NS)
        .unwrap();
    assert_eq!(sealed.key(), window_key());
    assert_eq!(sealed.consumed(), 10);
    let old = sealed.account().unwrap();
    assert_eq!(
        (old.consumed(), old.unconsumed(), old.admitted_new()),
        (10, 0, 50)
    );
    // The successor is the caller's fresh account: old S stays only in the
    // seal and is not folded into the new window's ledger account.
    assert_eq!(scheduler.window_admission().unwrap().key(), next);
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
    assert!(
        scheduler
            .window_ledger()
            .unwrap()
            .account(window_key())
            .is_none()
    );

    scheduler.admit(task(2, 100), ALL, TEST_WINDOW_NS).unwrap();
    assert_eq!(window_state(&scheduler), (0, 100, 100, 0, 0, 100));
}

#[test]
fn rotation_checks_the_successor_identity_and_a_fresh_caller_ledger() {
    let mut scheduler = with_window(ledger(100, 100));
    let next = next_window_key(2);

    // An untouched window still cannot rotate before its own end.
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, window_ledger_for(next, 100), TEST_WINDOW_NS - 1)
            .map(|_| ()),
        Err(Error::NotReady)
    );

    let bad = [
        WindowKey {
            start_ns: TEST_WINDOW_NS + 1,
            ..next
        },
        WindowKey {
            window_id: 1,
            ..next
        },
        WindowKey {
            clock_ref: 8,
            ..next
        },
        WindowKey {
            clock_generation: Some(NonZeroU64::new(2).unwrap()),
            ..next
        },
        WindowKey { domain: 4, ..next },
        WindowKey { class: 6, ..next },
        WindowKey {
            ancestor: 12,
            ..next
        },
    ];
    for candidate in bad {
        assert_eq!(
            scheduler
                .rotate_window_ledger(candidate, window_ledger_for(candidate, 100), TEST_WINDOW_NS)
                .map(|_| ()),
            Err(Error::Conflict)
        );
    }

    // The successor must be registered in the ledger the caller hands over.
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, ledger(100, 100), TEST_WINDOW_NS)
            .map(|_| ()),
        Err(Error::NotReady)
    );
    // ... and its account must still be fresh: a prior admission there is not
    // silently adopted without per-thread attribution.
    let mut used_next = window_ledger_for(next, 100);
    used_next.admit(next, 1).unwrap();
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, used_next, TEST_WINDOW_NS)
            .map(|_| ()),
        Err(Error::Conflict)
    );
    // The successor must also contain `now`.
    assert_eq!(
        scheduler
            .rotate_window_ledger(next, window_ledger_for(next, 100), 2 * TEST_WINDOW_NS)
            .map(|_| ()),
        Err(Error::NotReady)
    );
    assert_eq!(scheduler.window_admission().unwrap().key(), window_key());
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
}

#[test]
fn rotated_window_uses_the_callers_next_supply_and_unknown_quality_fails_closed() {
    let mut scheduler = with_window(ledger(100, 100));
    let next = next_window_key(2);
    let mut next_ledger = WindowLedger::<1>::new(100, 50);
    next_ledger
        .register_window(next, WindowSupply::guaranteed(20, 20))
        .unwrap();
    scheduler
        .rotate_window_ledger(next, next_ledger, TEST_WINDOW_NS)
        .unwrap();

    // Only the caller's new C_W^lo=20 admits; the old 100 is not reused.
    scheduler.admit(task(1, 20), ALL, TEST_WINDOW_NS).unwrap();
    assert_eq!(
        scheduler.admit(task(2, 1), ALL, TEST_WINDOW_NS),
        Err(Error::Budget)
    );
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 20));

    let third = next_window_key(3);
    let mut third_ledger = WindowLedger::<1>::new(100, 51);
    third_ledger
        .register_window(third, WindowSupply::unknown(100, 200))
        .unwrap();
    scheduler
        .rotate_window_ledger(third, third_ledger, 2 * TEST_WINDOW_NS)
        .unwrap();
    assert_eq!(
        scheduler.admit(task(3, 1), ALL, 2 * TEST_WINDOW_NS),
        Err(Error::NotReady)
    );
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
}

fn scheduler_with_supply_end(end_ns: u64) -> Scheduler {
    let key_for_supply = WindowKey {
        end_ns,
        ..window_key()
    };
    let mut scheduler = Scheduler::new_with_window_ledger(
        profile(),
        key_for_supply,
        window_ledger_for(key_for_supply, 100),
    )
    .unwrap();
    scheduler.register_group(key(50)).unwrap();
    scheduler
}

#[test]
fn expired_supply_defers_ordinary_dispatch_without_moving_the_promise() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 50), ALL, 0).unwrap();
    for now in [TEST_WINDOW_NS, TEST_WINDOW_NS + 1] {
        assert_eq!(scheduler.dispatch(0, ALL, now, 20), Ok(None));
        assert_eq!(scheduler.active(0), None);
        assert_eq!(window_state(&scheduler), (0, 50, 50, 0, 0, 50));
    }
    scheduler.remove(key(1)).unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 50));
}

#[test]
fn expired_supply_defers_broker_service_without_moving_the_promise() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    scheduler.set_runnable(key(1), false, 0).unwrap();
    assert_eq!(
        scheduler.dispatch_service(key(1), 1, ALL, TEST_WINDOW_NS, 10),
        Ok(None)
    );
    assert_eq!(scheduler.active(1), None);
    assert_eq!(window_state(&scheduler), (0, 40, 40, 0, 0, 40));
}

#[test]
fn shorter_supply_bounds_the_timer_and_grant_but_not_late_settlement() {
    let mut scheduler = scheduler_with_supply_end(500);
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    let d = scheduler.dispatch(0, ALL, 499, 20).unwrap().unwrap();
    assert_eq!((d.reserved_ns, d.stop_at_ns), (1, 500));
    assert_eq!(scheduler.resize_dispatch(d, 2), Err(Error::Budget));
    scheduler
        .settle_dispatch(d, 1, RunState::Runnable, 501, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (1, 39, 39, 0, 0, 40));
    assert_eq!(scheduler.dispatch(0, ALL, 501, 1), Ok(None));
}

#[test]
fn shorter_supply_refunds_partial_exact_service_and_caps_broker_dispatch() {
    let mut scheduler = scheduler_with_supply_end(500);
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    scheduler.set_runnable(key(1), false, 0).unwrap();
    assert_eq!(
        scheduler.dispatch_service_exact(key(1), 1, ALL, 499, 2),
        Ok(None)
    );
    assert_eq!(window_state(&scheduler), (0, 40, 40, 0, 0, 40));
    let d = scheduler
        .dispatch_service(key(1), 1, ALL, 499, 20)
        .unwrap()
        .unwrap();
    assert_eq!((d.reserved_ns, d.stop_at_ns), (1, 500));
    scheduler
        .settle_dispatch(d, 1, RunState::Blocked, 500, true)
        .unwrap();
    assert_eq!(window_state(&scheduler), (1, 39, 39, 0, 0, 40));
}

#[test]
fn shorter_supply_must_fit_headroom_and_prepaid_completion() {
    let mut scheduler = scheduler_with_supply_end(500);
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    assert_eq!(
        scheduler.dispatch_with_window_headroom(0, ALL, 490, 20, 11),
        Ok(None)
    );
    assert_eq!(
        scheduler.dispatch_with_completion_reserve(0, ALL, 490, 20, 10, 10),
        Ok(None)
    );
    assert_eq!(window_state(&scheduler), (0, 40, 40, 0, 0, 40));
    let pair = scheduler
        .dispatch_with_completion_reserve(0, ALL, 490, 20, 10, 3)
        .unwrap()
        .unwrap();
    let d = pair.dispatch();
    assert_eq!((d.reserved_ns, d.stop_at_ns), (7, 497));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10));
}

#[test]
fn growing_an_active_grant_rechecks_latest_time_but_shrinking_remains_legal() {
    let mut scheduler = scheduler_with_supply_end(500);
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    let d = scheduler.dispatch(0, ALL, 480, 5).unwrap().unwrap();
    assert_eq!(scheduler.dispatch(1, ALL, 495, 10), Ok(None));
    assert_eq!(scheduler.resize_dispatch(d, 6), Err(Error::Budget));
    assert_eq!(scheduler.dispatch(1, ALL, 500, 10), Ok(None));
    assert_eq!(scheduler.resize_dispatch(d, 6), Err(Error::Budget));
    assert_eq!(window_state(&scheduler), (0, 40, 35, 5, 5, 40));
    let smaller = scheduler.resize_dispatch(d, 3).unwrap();
    scheduler.cancel_unstarted(smaller, 501).unwrap();
    assert_eq!(window_state(&scheduler), (0, 40, 40, 0, 0, 40));
}

#[test]
fn ordinary_window_expiry_does_not_defer_an_independent_periodic_release() {
    use cyxia_contracts::realtime::PeriodicContract;

    let mut scheduler = scheduler_with_supply_end(500);
    let contract = PeriodicContract {
        anchor_ns: 500,
        period_ns: 500,
        deadline_ns: 200,
        budget_ns: 100,
        priority: 1,
    };
    scheduler
        .admit_realtime(task_on(2, 0, 100), contract, ALL, 500)
        .unwrap();
    let d = scheduler.dispatch(0, ALL, 500, 50).unwrap().unwrap();
    assert_eq!(d.reason, DispatchReason::Realtime);
    assert_eq!(d.reserved_ns, 50);
    scheduler.complete(d, 50, RunState::Runnable, 550).unwrap();
    assert_eq!(window_state(&scheduler), (0, 0, 0, 0, 0, 0));
}

#[test]
fn rolling_a_shorter_scheduler_period_does_not_renew_a_supply_promise() {
    let mut scheduler = scheduler_with_supply_end(2 * TEST_WINDOW_NS);
    scheduler.admit(task(1, 40), ALL, 0).unwrap();
    scheduler.admit(task(2, 30), ALL, 0).unwrap();
    let first = scheduler.dispatch(0, ALL, 0, 30).unwrap().unwrap();
    assert_eq!(first.thread, key(1));
    scheduler
        .complete(first, 30, RunState::Blocked, 30)
        .unwrap();
    // The scheduler period rolls. Only the original 10 is still available
    // to this thread, although its profile allows a fresh 40 each period.
    let service = scheduler
        .dispatch_service(key(1), 1, ALL, TEST_WINDOW_NS, 40)
        .unwrap()
        .unwrap();
    assert_eq!(service.reserved_ns, 10);
    scheduler
        .complete(service, 10, RunState::Runnable, 1010)
        .unwrap();
    let other = scheduler.dispatch(0, ALL, 1010, 30).unwrap().unwrap();
    assert_eq!(other.thread, key(2));
    scheduler
        .complete(other, 30, RunState::Runnable, 1040)
        .unwrap();
    assert_eq!(scheduler.dispatch(0, ALL, 1040, 30), Ok(None));
    assert_eq!(window_state(&scheduler), (70, 0, 0, 0, 0, 70));
}

#[test]
fn carry_moves_each_live_promise_once_without_renewing_spent_credit() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 50), ALL, 0).unwrap();
    scheduler.admit(task_on(2, 1, 20), ALL, 0).unwrap();
    scheduler.set_runnable(key(2), false, 0).unwrap();
    let d = scheduler.dispatch(0, ALL, 0, 20).unwrap().unwrap();
    scheduler.complete(d, 10, RunState::Runnable, 10).unwrap();

    let next = next_window_key(2);
    let sealed = scheduler
        .carry_window_promises(
            window_key(),
            next,
            window_ledger_for(next, 65),
            &[key(2), key(1)],
            1000,
        )
        .unwrap();
    let old = sealed.account().unwrap();
    assert_eq!(
        (
            old.consumed(),
            old.unconsumed(),
            old.promised(),
            old.admitted_new()
        ),
        (10, 0, 0, 70)
    );
    assert_eq!(window_state(&scheduler), (0, 60, 60, 0, 0, 0));
    assert_eq!(
        scheduler
            .carry_window_promises(
                window_key(),
                next,
                window_ledger_for(next, 65),
                &[key(1), key(2)],
                1000
            )
            .err(),
        Some(Error::Stale)
    );
    assert_eq!(
        scheduler.admit(task_on(3, 2, 6), ALL, 1000),
        Err(Error::Budget)
    );
    scheduler.admit(task_on(3, 2, 5), ALL, 1000).unwrap();
    let d = scheduler.dispatch(0, ALL, 1000, 50).unwrap().unwrap();
    assert_eq!((d.thread, d.reserved_ns), (key(1), 40));
    scheduler.complete(d, 40, RunState::Runnable, 1040).unwrap();
    scheduler.remove(key(3)).unwrap();
    assert_eq!(window_state(&scheduler), (40, 20, 20, 0, 0, 5));

    let third = next_window_key(3);
    scheduler
        .carry_window_promises(next, third, window_ledger_for(third, 20), &[key(2)], 2000)
        .unwrap();
    assert_eq!(scheduler.dispatch(0, ALL, 2000, 50), Ok(None));
    let service = scheduler
        .dispatch_service(key(2), 3, ALL, 2000, 40)
        .unwrap()
        .unwrap();
    assert_eq!(service.reserved_ns, 20);
    scheduler
        .complete(service, 10, RunState::Blocked, 2010)
        .unwrap();
    scheduler.remove(key(2)).unwrap();
    assert_eq!(window_state(&scheduler), (10, 0, 0, 0, 0, 0));
}

#[test]
fn carry_rejects_partial_duplicate_and_stale_responsibility_sets() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 8), ALL, 0).unwrap();
    scheduler.admit(task(2, 8), ALL, 0).unwrap();
    let next = next_window_key(2);
    let stale = ObjectKey {
        generation: 4,
        ..key(2)
    };
    for (keys, error) in [
        (&[key(1)][..], Error::Conflict),
        (&[key(1), key(1)], Error::Conflict),
        (&[key(1), stale], Error::Stale),
    ] {
        assert_eq!(
            scheduler
                .carry_window_promises(window_key(), next, window_ledger_for(next, 16), keys, 1000)
                .err(),
            Some(error)
        );
        assert_eq!(window_state(&scheduler), (0, 16, 16, 0, 0, 16));
    }

    let mut external = ledger(100, 100);
    external.admit(window_key(), 1).unwrap();
    let mut scheduler = with_window(external);
    scheduler.admit(task(1, 8), ALL, 0).unwrap();
    assert_eq!(
        scheduler
            .carry_window_promises(
                window_key(),
                next,
                window_ledger_for(next, 100),
                &[key(1)],
                1000
            )
            .err(),
        Some(Error::Busy)
    );
    assert_eq!(window_state(&scheduler), (0, 9, 9, 0, 0, 9));
}

#[test]
fn carry_requires_an_idle_boundary_and_fresh_guaranteed_successor() {
    let mut scheduler = with_window(ledger(100, 100));
    scheduler.admit(task(1, 8), ALL, 0).unwrap();
    let next = next_window_key(2);
    let carry = |s: &mut Scheduler, ledger, now| {
        s.carry_window_promises(window_key(), next, ledger, &[key(1)], now)
            .err()
    };
    assert_eq!(
        carry(&mut scheduler, window_ledger_for(next, 8), 999),
        Some(Error::NotReady)
    );
    let d = scheduler.dispatch(0, ALL, 999, 1).unwrap().unwrap();
    assert_eq!(
        carry(&mut scheduler, window_ledger_for(next, 8), 1000),
        Some(Error::Busy)
    );
    scheduler.cancel_unstarted(d, 1000).unwrap();
    for (capacity, supply, error) in [
        (8, WindowSupply::unknown(8, 10), Error::NotReady),
        (8, WindowSupply::guaranteed(6, 10), Error::Budget),
        (7, WindowSupply::guaranteed(8, 10), Error::Budget),
    ] {
        let mut new = WindowLedger::new(capacity, 82);
        new.register_window(next, supply).unwrap();
        assert_eq!(carry(&mut scheduler, new, 1000), Some(error));
        assert_eq!(window_state(&scheduler), (0, 8, 8, 0, 0, 8));
    }
    let mut used = window_ledger_for(next, 100);
    used.admit(next, 1).unwrap();
    assert_eq!(carry(&mut scheduler, used, 1000), Some(Error::Conflict));
    assert_eq!(
        carry(&mut scheduler, window_ledger_for(next, 100), 1999),
        Some(Error::Budget)
    );
    assert_eq!(
        carry(&mut scheduler, window_ledger_for(next, 100), 2000),
        Some(Error::NotReady)
    );
    assert_eq!(scheduler.window_admission().unwrap().key(), window_key());
    assert_eq!(window_state(&scheduler), (0, 8, 8, 0, 0, 8));
}

fn shared_window(ledger: WindowLedger<1>) -> Scheduler {
    let mut s = Scheduler::new_with_shared_window_ledger(profile(), window_key(), ledger).unwrap();
    s.register_group(key(50)).unwrap();
    s
}

fn periodic(budget_ns: u64) -> cyxia_contracts::realtime::PeriodicContract {
    cyxia_contracts::realtime::PeriodicContract {
        anchor_ns: 0,
        period_ns: 1000,
        deadline_ns: 200,
        budget_ns,
        priority: 2,
    }
}

#[test]
fn shared_lower_bound_charges_periodic_parent_once_and_preserves_the_job_limit() {
    let mut s = shared_window(ledger(14, 40));
    s.admit(task(1, 6), ALL, 0).unwrap();
    // Q=4 does not make a nine-unit parent commitment fit the eight free units.
    assert_eq!(
        s.stage_realtime(task(2, 9), periodic(4), ALL, 0),
        Err(Error::Budget)
    );
    assert_eq!(s.thread_count(), 1);
    s.stage_realtime(task(2, 8), periodic(4), ALL, 0).unwrap();
    s.activate_staged_realtime(ALL.generation, 0).unwrap();
    assert_eq!(window_state(&s), (0, 14, 14, 0, 0, 14));
    let d = s.dispatch(0, ALL, 0, 50).unwrap().unwrap();
    assert_eq!((d.thread, d.reserved_ns), (key(2), 4));
    assert_eq!(window_state(&s), (0, 14, 10, 4, 4, 14));
    let d = s.resize_dispatch(d, 2).unwrap();
    assert_eq!(window_state(&s), (0, 14, 12, 2, 2, 14));
    s.cancel_unstarted(d, 0).unwrap();
    assert_eq!(window_state(&s), (0, 14, 14, 0, 0, 14));
    let d = s.dispatch(0, ALL, 0, 50).unwrap().unwrap();
    s.complete(d, 3, RunState::Blocked, 3).unwrap();
    assert_eq!(window_state(&s), (3, 11, 11, 0, 0, 14));
    s.remove(key(2)).unwrap();
    assert_eq!(window_state(&s), (3, 6, 6, 0, 0, 14));
    assert_eq!(s.admit(task(3, 6), ALL, 3), Err(Error::Budget));
}

#[test]
fn shared_lower_bound_never_treats_unknown_or_expired_supply_as_rt_credit() {
    let mut s = shared_window(unknown_ledger(60, 70));
    assert_eq!(
        s.admit_realtime(task(1, 8), periodic(8), ALL, 0),
        Err(Error::NotReady)
    );
    let mut s = shared_window(ledger(6, 10));
    s.admit(task(1, 6), ALL, 0).unwrap();
    assert_eq!(
        s.admit_realtime(task(2, 8), periodic(8), ALL, 0),
        Err(Error::Budget)
    );
    s.remove(key(1)).unwrap();
    s.admit_realtime(task(2, 6), periodic(6), ALL, 0).unwrap();
    assert_eq!(s.dispatch(0, ALL, 1000, 6), Ok(None));
    // Both accepted parents count towards cumulative admissions, even after removal.
    assert_eq!(window_state(&s), (0, 6, 6, 0, 0, 12));
    let next = next_window_key(2);
    s.carry_window_promises(
        window_key(),
        next,
        window_ledger_for(next, 6),
        &[key(2)],
        1000,
    )
    .unwrap();
    let d = s.dispatch(0, ALL, 1000, 6).unwrap().unwrap();
    assert_eq!(d.reason, DispatchReason::Realtime);
    s.complete(d, 5, RunState::Blocked, 1005).unwrap();
    assert_eq!(window_state(&s), (5, 1, 1, 0, 0, 0));
}

#[test]
fn shared_lower_bound_prepays_completion_atomically_and_keeps_it_until_settled() {
    use cyxia_prototype::domains::tasks::ExecutionStop;
    let mut s = shared_window(ledger(10, 18));
    s.admit_realtime(task(1, 8), periodic(8), ALL, 0).unwrap();
    assert_eq!(
        s.dispatch_with_completion_reserve(0, ALL, 0, 5, 0, 3),
        Ok(None)
    );
    assert_eq!(s.active(0), None);
    assert_eq!(window_state(&s), (0, 8, 8, 0, 0, 8));
    let p = s
        .dispatch_with_completion_reserve(0, ALL, 0, 5, 0, 2)
        .unwrap()
        .unwrap();
    assert_eq!(window_state(&s), (0, 10, 3, 7, 7, 10));
    s.confirm_dispatch_stopped(p.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = s.begin_completion(0, p.completion(), ALL, 4).unwrap();
    s.settle_dispatch(p.dispatch(), 4, RunState::Blocked, 4, true)
        .unwrap();
    assert_eq!(window_state(&s), (4, 6, 4, 2, 2, 10));
    assert_eq!(s.complete_completion(0, turn, 0, 5), Err(Error::NotReady));
    assert_eq!(s.remove(key(1)), Err(Error::Busy));
    assert_eq!(window_state(&s), (4, 6, 4, 2, 2, 10));
    s.complete_completion(0, turn, 1, 5).unwrap();
    assert_eq!(s.complete_completion(0, turn, 1, 5), Err(Error::Stale));
    assert_eq!(window_state(&s), (5, 4, 4, 0, 0, 10));
}

#[test]
fn shared_lower_bound_returns_only_unused_service_on_proven_cancellation() {
    use cyxia_prototype::domains::tasks::ExecutionStop;
    let mut s = shared_window(ledger(10, 16));
    s.admit(task(1, 8), ALL, 0).unwrap();
    let p = s
        .dispatch_with_completion_reserve(0, ALL, 0, 6, 0, 2)
        .unwrap()
        .unwrap();
    assert_eq!(
        s.release_unused_completion(p.dispatch(), p.completion()),
        Err(Error::NotReady)
    );
    assert_eq!(window_state(&s), (0, 10, 2, 8, 8, 10));
    s.confirm_dispatch_stopped(p.completion(), |_| Ok(ExecutionStop::NotEntered))
        .unwrap();
    s.release_unused_completion(p.dispatch(), p.completion())
        .unwrap();
    s.cancel_unstarted(p.dispatch(), 0).unwrap();
    assert_eq!(window_state(&s), (0, 8, 8, 0, 0, 10));
    s.admit(task(2, 2), ALL, 0).unwrap();
}

const CONTROL_ONLY: CpuLayout = CpuLayout {
    business_mask: 0b1110,
    ..ALL
};

#[test]
fn shared_control_competes_with_real_time_general_and_cleanup_before_execution() {
    let mut s = shared_window(ledger(16, 50));
    s.admit(task_on(1, 1, 6), ALL, 0).unwrap();
    s.admit_realtime(task_on(2, 2, 4), periodic(4), ALL, 0)
        .unwrap();
    assert_eq!(s.reserve_control(0, CONTROL_ONLY, 0, 7), Ok(None));
    assert_eq!(s.control_active(0), None);
    let c = s.reserve_control(0, CONTROL_ONLY, 0, 5).unwrap().unwrap();
    assert_eq!(window_state(&s), (0, 15, 10, 5, 5, 15));
    assert_eq!(
        s.dispatch_with_completion_reserve(2, ALL, 0, 4, 0, 2),
        Ok(None)
    );
    s.complete_control(c, 4, 4).unwrap();
    assert_eq!(s.complete_control(c, 4, 4), Err(Error::Stale));
    assert_eq!(window_state(&s), (4, 10, 10, 0, 0, 15));
    let pair = s
        .dispatch_with_completion_reserve(2, ALL, 4, 4, 0, 2)
        .unwrap()
        .unwrap();
    assert_eq!(pair.dispatch().thread, key(2));
    assert_eq!(window_state(&s), (4, 12, 6, 6, 6, 17));
    assert_eq!(s.reserve_control(0, CONTROL_ONLY, 4, 1), Ok(None));
}

#[test]
fn shared_control_respects_unknown_and_short_supply_and_charges_external_cost() {
    let mut s = shared_window(unknown_ledger(20, 20));
    assert_eq!(
        s.reserve_control(0, CONTROL_ONLY, 0, 1),
        Err(Error::NotReady)
    );
    let k = WindowKey {
        end_ns: 20,
        ..window_key()
    };
    let mut s =
        Scheduler::new_with_shared_window_ledger(profile(), k, window_ledger_for(k, 8)).unwrap();
    s.register_group(key(50)).unwrap();
    assert_eq!(
        s.reserve_control_with_window_headroom(0, CONTROL_ONLY, 10, 2, 11),
        Ok(None)
    );
    s.admit(task_on(1, 1, 5), ALL, 10).unwrap();
    assert_eq!(
        s.record_control_cost(0, 4, 14, ALL.generation),
        Err(Error::Budget)
    );
    assert_eq!(window_state(&s), (4, 5, 5, 0, 0, 5));
    assert_eq!(
        s.window_admission().unwrap().account().unwrap().deficit(),
        1
    );
    assert_eq!(s.admit(task_on(2, 2, 1), ALL, 14), Err(Error::Budget));
    assert_eq!(
        s.record_control_cost(3, 1, 21, ALL.generation),
        Err(Error::Stale)
    );
    assert_eq!(window_state(&s), (4, 5, 5, 0, 0, 5));
}

#[test]
fn shared_startup_refuses_to_publish_against_an_expired_supply() {
    let mut s = shared_window(ledger(10, 18));
    s.stage_realtime(task(1, 8), periodic(4), ALL, 0).unwrap();
    assert_eq!(
        s.activate_staged_realtime(ALL.generation, 1000),
        Err(Error::NotReady)
    );
    let next = next_window_key(2);
    s.carry_window_promises(
        window_key(),
        next,
        window_ledger_for(next, 8),
        &[key(1)],
        1000,
    )
    .unwrap();
    assert_eq!(s.activate_staged_realtime(ALL.generation, 1000), Ok(1));
    assert_eq!(window_state(&s), (0, 8, 8, 0, 0, 0));
}

#[test]
fn shared_completion_transfers_only_after_an_exact_stopped_business_receipt() {
    use cyxia_prototype::domains::tasks::ExecutionStop;
    let mut s = shared_window(ledger(10, 18));
    s.admit(task(1, 4), ALL, 0).unwrap();
    s.admit(task_on(2, 1, 4), ALL, 0).unwrap();
    let pair = s
        .dispatch_with_completion_reserve(0, ALL, 990, 4, 0, 2)
        .unwrap()
        .unwrap();
    let next = next_window_key(2);
    let carry = |s: &mut Scheduler, lo, owners: &[ObjectKey]| {
        s.carry_window_promises(
            window_key(),
            next,
            window_ledger_for(next, lo),
            owners,
            1000,
        )
    };
    let owners = [key(1), key(2)];
    assert_eq!(carry(&mut s, 10, &owners).err(), Some(Error::Busy));
    s.confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    assert_eq!(carry(&mut s, 10, &owners).err(), Some(Error::Busy));
    let turn = s.begin_completion(0, pair.completion(), ALL, 1000).unwrap();
    assert_eq!(
        s.settle_dispatch(pair.dispatch(), 0, RunState::Blocked, 994, true),
        Err(Error::NotReady)
    );
    assert_eq!(carry(&mut s, 10, &owners).err(), Some(Error::Busy));
    s.settle_dispatch(pair.dispatch(), 4, RunState::Blocked, 994, true)
        .unwrap();
    assert_eq!(carry(&mut s, 10, &[key(2)]).err(), Some(Error::Conflict));
    assert_eq!(carry(&mut s, 5, &owners).err(), Some(Error::Budget));
    assert_eq!(window_state(&s), (4, 6, 4, 2, 2, 10));
    let sealed = carry(&mut s, 6, &owners).unwrap();
    let old = sealed.account().unwrap();
    assert_eq!((old.consumed(), old.unconsumed(), old.active()), (4, 0, 0));
    assert_eq!(window_state(&s), (0, 6, 4, 2, 2, 0));
    assert_eq!(s.remove(key(1)), Err(Error::Busy));
    assert_eq!(s.admit(task_on(3, 2, 1), ALL, 1000), Err(Error::Budget));
    assert_eq!(
        s.complete_completion(0, turn, 0, 1001),
        Err(Error::NotReady)
    );
    s.complete_completion(0, turn, 1, 1001).unwrap();
    assert_eq!(s.complete_completion(0, turn, 1, 1001), Err(Error::Stale));
    assert_eq!(window_state(&s), (1, 4, 4, 0, 0, 0));
    s.admit(task_on(3, 2, 1), ALL, 1001).unwrap();
}

#[test]
fn late_business_receipt_fences_pooled_supply_in_the_successor_without_duplicate_charging() {
    for (finished, hold) in [(1000, 0), (1001, 4)] {
        let mut s = shared_window(ledger(8, 12));
        s.admit(task(1, 8), ALL, 0).unwrap();
        let d = s.dispatch(0, ALL, 996, 4).unwrap().unwrap();
        s.complete(d, 4, RunState::Blocked, finished).unwrap();
        let next = next_window_key(2);
        if hold != 0 {
            assert_eq!(
                s.carry_window_promises(
                    window_key(),
                    next,
                    window_ledger_for(next, 7),
                    &[key(1)],
                    finished
                )
                .err(),
                Some(Error::Budget)
            );
            assert_eq!(window_state(&s), (4, 4, 4, 0, 0, 8));
        }
        let sealed = s
            .carry_window_promises(
                window_key(),
                next,
                window_ledger_for(next, 8),
                &[key(1)],
                finished,
            )
            .unwrap();
        assert_eq!(sealed.consumed(), 4);
        assert_eq!(sealed.successor_overlap_ns(), hold);
        assert_eq!(window_state(&s), (0, 4, 4, 0, 0, 0));
        let supply = s.window_admission().unwrap().account().unwrap().supply();
        assert_eq!(supply, WindowSupply::guaranteed(8 - hold, 8));
        // A distinct CPU cannot spend the old grant's possible overlap.
        assert_eq!(
            s.admit(task_on(2, 1, 4), ALL, finished),
            if hold == 0 {
                Ok(())
            } else {
                Err(Error::Budget)
            }
        );
    }
}

#[test]
fn control_receipts_overlap_once_and_never_move_an_unsettled_control_credit() {
    let mut s = shared_window(ledger(8, 12));
    let credit = s.reserve_control(0, CONTROL_ONLY, 996, 4).unwrap().unwrap();
    let next = next_window_key(2);
    assert_eq!(
        s.rotate_window_ledger(next, window_ledger_for(next, 8), 1000)
            .err(),
        Some(Error::Busy)
    );
    s.complete_control(credit, 3, 1001).unwrap();
    assert_eq!(s.complete_control(credit, 3, 1001), Err(Error::Stale));
    assert_eq!(
        s.record_control_cost(1, 2, 1001, ALL.generation),
        Err(Error::Budget)
    );
    let sealed = s
        .rotate_window_ledger(next, window_ledger_for(next, 8), 1001)
        .unwrap();
    assert_eq!(sealed.consumed(), 5);
    assert_eq!(sealed.successor_overlap_ns(), 5);
    assert_eq!(s.reserve_control(0, CONTROL_ONLY, 1001, 4), Ok(None));
    let c = s
        .reserve_control(0, CONTROL_ONLY, 1001, 3)
        .unwrap()
        .unwrap();
    s.complete_control(c, 3, 1004).unwrap();
    assert_eq!(window_state(&s), (3, 0, 0, 0, 0, 3));
    let third = next_window_key(3);
    s.rotate_window_ledger(third, window_ledger_for(third, 8), 2000)
        .unwrap();
    assert!(
        s.reserve_control(0, CONTROL_ONLY, 2000, 8)
            .unwrap()
            .is_some()
    );
}

#[test]
fn service_started_in_the_old_window_stays_with_its_original_turn_until_measured() {
    use cyxia_prototype::domains::tasks::ExecutionStop;
    let mut s = shared_window(ledger(10, 18));
    s.admit(task(1, 8), ALL, 0).unwrap();
    let pair = s
        .dispatch_with_completion_reserve(0, ALL, 990, 4, 0, 2)
        .unwrap()
        .unwrap();
    s.confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = s.begin_completion(0, pair.completion(), ALL, 999).unwrap();
    s.settle_dispatch(pair.dispatch(), 4, RunState::Blocked, 994, true)
        .unwrap();
    let next = next_window_key(2);
    assert_eq!(
        s.carry_window_promises(
            window_key(),
            next,
            window_ledger_for(next, 8),
            &[key(1)],
            1000
        )
        .err(),
        Some(Error::Busy)
    );
    assert_eq!(window_state(&s), (4, 6, 4, 2, 2, 10));
    s.complete_completion(0, turn, 2, 1001).unwrap();
    let old = s
        .carry_window_promises(
            window_key(),
            next,
            window_ledger_for(next, 8),
            &[key(1)],
            1001,
        )
        .unwrap();
    assert_eq!(old.consumed(), 6);
    assert_eq!(old.successor_overlap_ns(), 2);
    assert_eq!(s.admit(task_on(2, 1, 3), ALL, 1001), Err(Error::Budget));
    s.admit(task_on(2, 1, 2), ALL, 1001).unwrap();
    assert_eq!(window_state(&s), (0, 6, 6, 0, 0, 2));
}

#[test]
fn stale_control_cost_cannot_roll_the_physical_cpu_before_the_supply_gate() {
    let mut s = shared_window(ledger(10, 20));
    s.record_control_cost(0, 2, 2, ALL.generation).unwrap();
    assert_eq!(s.cpu_spent_ns(0), Ok(2));
    assert_eq!(
        s.record_control_cost(0, 2, 1002, ALL.generation),
        Err(Error::Stale)
    );
    assert_eq!(s.cpu_spent_ns(0), Ok(2));
    assert_eq!(window_state(&s), (2, 0, 0, 0, 0, 0));
    let c = s.reserve_control(0, CONTROL_ONLY, 3, 8).unwrap().unwrap();
    assert_eq!(c.physical_total_ns, 10);
}

#[test]
fn shared_serial_parent_cannot_use_two_cpus_to_fill_a_short_wall_tail() {
    let mut s = shared_window(ledger(20, 40));
    assert_eq!(s.prepare_admission(task(1, 6), ALL, 995), Ok(None));
    assert_eq!(
        s.stage_realtime(task(2, 6), periodic(4), ALL, 995),
        Err(Error::Budget)
    );
    assert_eq!(window_state(&s), (0, 0, 0, 0, 0, 0));
    s.stage_realtime(task(2, 5), periodic(4), ALL, 995).unwrap();
    assert_eq!(
        s.activate_staged_realtime(ALL.generation, 996),
        Err(Error::Budget)
    );
    assert!(
        s.realtime_status(key(2))
            .unwrap()
            .unwrap()
            .pending_activation
    );
    assert_eq!(window_state(&s), (0, 5, 5, 0, 0, 5));
}

#[test]
fn carry_includes_the_first_owner_across_the_word_boundary() {
    let mut scheduler = with_window(ledger(100, 100));
    let count = scheduler.capacity().threads().min(65);
    let mut owners = Vec::new();
    for i in 0..count {
        let spec = task(1000 + i as u64, 1);
        scheduler.admit(spec, ALL, 0).unwrap();
        owners.push(spec.key);
    }
    let next = next_window_key(2);
    let carry = |s: &mut Scheduler, owners: &[ObjectKey]| {
        s.carry_window_promises(
            window_key(),
            next,
            window_ledger_for(next, 100),
            owners,
            1000,
        )
    };
    let before = window_state(&scheduler);
    assert_eq!(
        carry(&mut scheduler, &owners[..count - 1]).err(),
        Some(Error::Conflict)
    );
    assert_eq!(window_state(&scheduler), before);
    owners.reverse();
    let sealed = carry(&mut scheduler, &owners).unwrap();
    assert_eq!(sealed.account().unwrap().unconsumed(), 0);
    let n = count as u64;
    assert_eq!(window_state(&scheduler), (0, n, n, 0, 0, 0));
}
