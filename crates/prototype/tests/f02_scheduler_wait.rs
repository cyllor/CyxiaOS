//! Owner-serialized interleavings of protected wait facts and real dispatches.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        BusinessReceipt, CompletionReceipt, CompletionSupply, CpuLayout, ExecutionStop, RunState,
        Scheduler, ThreadSpec,
        compute_result_v040::{
            Caller, Eligibility, RetainedWakeBatch, SchedulerWaits, TerminalRef, WaitRef,
            WakeOutcome,
        },
    },
};
const ACTOR: Caller = Caller {
    principal: 7,
    auth_generation: 3,
};
const GROUP: ObjectKey = ObjectKey {
    id: 0x4000,
    generation: 8,
};
const WORKER: ObjectKey = ObjectKey {
    id: 0x1_0000,
    generation: 4,
};
const LAYOUT: CpuLayout = CpuLayout {
    business_mask: 1,
    healthy_mask: 1,
    generation: 9,
};
const WAIT: WaitRef = WaitRef {
    wait_ref: 100,
    wait_generation: 43,
};
const TERMINAL: TerminalRef = TerminalRef {
    wait: WAIT,
    terminal_generation: 7,
};
fn setup() -> (Scheduler, SchedulerWaits) {
    let mut s = Scheduler::new();
    s.register_group(GROUP).unwrap();
    s.admit(
        ThreadSpec {
            key: WORKER,
            group: GROUP,
            cpu: 0,
            allowed_mask: 1,
            minimum_ns: 0,
            budget_ns: 10_000_000,
        },
        LAYOUT,
        1,
    )
    .unwrap();
    (s, SchedulerWaits::new(GROUP))
}

#[test]
fn wake_batch_rejects_overflow_and_aliases_without_a_partial_publish() {
    let (mut s, _) = setup();
    s.set_runnable(WORKER, false, 2).unwrap();
    let mut batch = RetainedWakeBatch::default();
    assert!(batch.is_empty());
    assert_eq!(
        batch.retain(ObjectKey { id: 0, ..WORKER }),
        Err(Error::Format)
    );
    for offset in 0u64..8 {
        let worker = ObjectKey {
            id: WORKER.id + offset,
            ..WORKER
        };
        assert_eq!(batch.retain(worker), Ok(1 << offset));
    }
    assert_eq!(batch.retain(WORKER), Ok(1));
    assert_eq!(
        batch.retain(ObjectKey {
            generation: 5,
            ..WORKER
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        batch.retain(ObjectKey {
            id: WORKER.id + 8,
            ..WORKER
        }),
        Err(Error::Capacity)
    );
    assert_eq!(batch.publish(&mut s, GROUP, 3), Err(Error::Stale));
    let mut batch = RetainedWakeBatch::default();
    batch.retain(WORKER).unwrap();
    let foreign = ObjectKey {
        generation: 9,
        ..GROUP
    };
    assert_eq!(batch.publish(&mut s, foreign, 4), Err(Error::Auth));
    assert_eq!(s.group_threads(GROUP).unwrap(), (1, 0));
}

#[test]
fn terminal_before_during_or_after_park_has_one_effect() {
    for order in 0..3 {
        let (mut s, mut waits) = setup();
        let supply = CompletionSupply::reserve(&mut s, 0, LAYOUT, 2, 20_000, 100_000, 5000)
            .unwrap()
            .unwrap();
        let token = waits.enroll(&s, ACTOR, WORKER, WAIT).unwrap();
        assert_eq!(token.wait, WAIT);
        assert_eq!(waits.enroll(&s, ACTOR, WORKER, WAIT), Ok(token));
        if order == 0 {
            let result = waits.notify(&mut s, ACTOR, token, TERMINAL, 3).unwrap();
            assert_eq!(result.outcome, WakeOutcome::Latched);
            assert_eq!(result.notification_ack, None);
        }
        assert_eq!(waits.commit(&mut s, ACTOR, token, 4), Err(Error::Busy));
        supply
            .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
            .unwrap();
        let turn = supply.begin_completion(&mut s, 0, LAYOUT, 10).unwrap();
        supply
            .settle_business(
                &mut s,
                BusinessReceipt {
                    actual_ns: 5,
                    state: RunState::Blocked,
                    finished_ns: 10,
                    ran_workload: true,
                },
            )
            .unwrap();
        if order == 1 {
            assert_eq!(
                waits
                    .notify(&mut s, ACTOR, token, TERMINAL, 11)
                    .unwrap()
                    .outcome,
                WakeOutcome::Latched
            );
        }
        assert_eq!(waits.commit(&mut s, ACTOR, token, 11), Err(Error::Busy));
        let mut batch = RetainedWakeBatch::default();
        assert_eq!(batch.retain(WORKER), Ok(1));
        assert_eq!(batch.publish(&mut s, GROUP, 11), Ok(0));
        assert_eq!(s.group_threads(GROUP).unwrap(), (1, 0));
        supply
            .settle_completion(
                &mut s,
                0,
                turn,
                CompletionReceipt {
                    actual_ns: 2,
                    finished_ns: 12,
                },
            )
            .unwrap();
        let commit = waits.commit(&mut s, ACTOR, token, 12).unwrap();
        if order == 2 {
            assert_eq!(commit.eligibility, Eligibility::Parked);
            assert!(s.dispatch(0, LAYOUT, 13, 100).unwrap().is_none());
            let wake = waits.notify(&mut s, ACTOR, token, TERMINAL, 14).unwrap();
            assert_eq!(wake.outcome, WakeOutcome::Enqueued);
            assert_eq!(wake.notification_ack, Some(TERMINAL));
        } else {
            assert_eq!(commit.eligibility, Eligibility::Runnable);
            assert_eq!(commit.notification_ack, Some(TERMINAL));
        }
        let repeat = waits.notify(&mut s, ACTOR, token, TERMINAL, 15).unwrap();
        assert_eq!(repeat.outcome, WakeOutcome::Duplicate);
        assert!(!repeat.enqueued);
        assert_eq!(s.group_threads(GROUP).unwrap(), (1, 1));
        let selected = s.dispatch(0, LAYOUT, 16, 100).unwrap().unwrap();
        assert_eq!(selected.thread, WORKER);
        s.complete(selected, 5, RunState::Blocked, 21).unwrap();
        waits.notify(&mut s, ACTOR, token, TERMINAL, 22).unwrap();
        assert!(s.dispatch(0, LAYOUT, 23, 100).unwrap().is_none());
    }
}

#[test]
fn stale_timer_authority_and_closure_do_not_reopen_task() {
    let (mut s, mut waits) = setup();
    let mut foreign = SchedulerWaits::new(ObjectKey {
        generation: 7,
        ..GROUP
    });
    assert_eq!(foreign.enroll(&s, ACTOR, WORKER, WAIT), Err(Error::Auth));
    let old = waits.enroll(&s, ACTOR, WORKER, WAIT).unwrap();
    waits.commit(&mut s, ACTOR, old, 2).unwrap();
    let revoked = Caller {
        auth_generation: 4,
        ..ACTOR
    };
    assert_eq!(
        waits.notify(&mut s, revoked, old, TERMINAL, 3),
        Err(Error::Auth)
    );
    assert_eq!(
        waits.notify(&mut s, ACTOR, old, TERMINAL, 1),
        Err(Error::Stale)
    );
    assert_eq!(s.group_threads(GROUP).unwrap(), (1, 0));
    assert!(
        waits
            .notify(&mut s, ACTOR, old, TERMINAL, 3)
            .unwrap()
            .enqueued
    );
    let second = WaitRef {
        wait_generation: 47,
        ..WAIT
    };
    let new = waits.enroll(&s, ACTOR, WORKER, second).unwrap();
    assert_ne!(old.park_epoch, new.park_epoch);
    waits.commit(&mut s, ACTOR, new, 4).unwrap();
    assert_eq!(
        waits.notify(&mut s, ACTOR, old, TERMINAL, 5),
        Err(Error::Stale)
    );
    waits.quiesce(&mut s, ACTOR, WORKER, 6).unwrap();
    let notify = waits
        .notify(
            &mut s,
            ACTOR,
            new,
            TerminalRef {
                wait: second,
                ..TERMINAL
            },
            7,
        )
        .unwrap();
    assert_eq!(notify.outcome, WakeOutcome::Quiescing);
    assert_eq!(notify.notification_ack, None);
    assert!(s.dispatch(0, LAYOUT, 8, 100).unwrap().is_none());
}
