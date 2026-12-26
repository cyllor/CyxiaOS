//! Host pure-model tests for the F04 R7.10 single-wait / completion slice.
//!
//! These exercise only `security::ipc_wait_v040::WaitModel`: a sequential
//! state-machine model with caller-supplied event order. They are not a
//! WaitEnroll native syscall, scheduler/notification integration, atomicity,
//! memory-order, timer, user-copy, AArch64 build or QEMU proof. The design is
//! Proposed and runtime NOT_RUN; no production path consumes this model.
use cyxia_kernel_core::{
    control_plane::control_rpc_v1::Error,
    security::ipc_wait_v040::{
        AckOutcome, COMPLETION_POLL_MAX, DeliveryRef, TerminalReason, WaitEnrollRequest,
        WaitEnrollResult, WaitModel, WaitState,
    },
};

const GEN: u64 = 7;

fn request(wait_ref: u64, seq: u64, deadline: u64) -> WaitEnrollRequest {
    WaitEnrollRequest {
        wait_ref,
        endpoint_generation: GEN,
        expected_completion_seq: seq,
        absolute_deadline: deadline,
    }
}

fn enrolled(result: WaitEnrollResult) -> u64 {
    match result {
        WaitEnrollResult::Enrolled { wait_generation } => wait_generation,
        other => panic!("expected Enrolled, got {other:?}"),
    }
}

fn terminal(result: WaitEnrollResult) -> TerminalReason {
    match result {
        WaitEnrollResult::Terminal { reason, .. } => reason,
        other => panic!("expected Terminal, got {other:?}"),
    }
}

#[test]
fn retry_before_timeout_is_idempotent_and_a_new_deadline_after_timeout_rearms() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let first = request(10, 2, 50);
    assert_eq!(enrolled(model.enroll(first, 1).unwrap()), 1);
    assert_eq!(model.wait(10).unwrap().state, WaitState::Enrolled);

    // A retry that names a later deadline must not move the original one.
    let retry = WaitEnrollRequest {
        absolute_deadline: 999,
        ..first
    };
    assert_eq!(enrolled(model.enroll(retry, 2).unwrap()), 1);
    assert_eq!(model.wait(10).unwrap().absolute_deadline, 50);
    assert_eq!(model.wait_count(), 1);

    // The fixed original deadline is what expires the wait, even though this
    // retry carried a would-be-later deadline and a much later `now`.
    assert_eq!(
        terminal(model.enroll(retry, 50).unwrap()),
        TerminalReason::TimedOut
    );
    assert_eq!(
        model.wait(10).unwrap().state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    // An exact replay of the timed-out request still returns that terminal.
    assert_eq!(
        terminal(model.enroll(first, 51).unwrap()),
        TerminalReason::TimedOut
    );
    assert_eq!(model.wait(10).unwrap().wait_generation, 1);

    // A timeout ends only this wait generation. A new absolute deadline is a
    // new wait for the same sequence: wait_generation 2 replaces the record
    // and the old generation is Stale, without touching any completion fact.
    assert_eq!(enrolled(model.enroll(retry, 51).unwrap()), 2);
    assert_eq!(model.wait(10).unwrap().wait_generation, 2);
    assert_eq!(model.wait(10).unwrap().absolute_deadline, 999);
    assert_eq!(model.cancel(10, 1), Err(Error::Stale));
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.retired_completion_seq(), 0);
}

#[test]
fn completion_is_the_single_terminal_and_cancel_cannot_overwrite_it() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let wait_generation = enrolled(model.enroll(request(11, 3, 100), 1).unwrap());
    model.complete(GEN, 3, 0x33).unwrap();
    let record = *model.wait(11).unwrap();
    assert_eq!(record.state, WaitState::Terminal(TerminalReason::Completed));
    assert_eq!(
        record.delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 3
        })
    );
    assert_eq!(
        model.completion(GEN, 3).unwrap().released_wait,
        Some(wait_generation)
    );

    // Completion already won: CancelWait returns that terminal and changes
    // neither the wait record nor its delivery.
    let cancelled = model.cancel(11, wait_generation).unwrap();
    assert_eq!(cancelled.reason, TerminalReason::Completed);
    assert_eq!(
        model.wait(11).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.wait(11).unwrap().delivery, record.delivery);
    assert_eq!(
        model.cancel(11, wait_generation).unwrap().reason,
        TerminalReason::Completed
    );
    assert_eq!(
        terminal(model.enroll(request(11, 3, 999), 2).unwrap()),
        TerminalReason::Completed
    );
    assert_eq!(model.wait(11).unwrap().wait_generation, wait_generation);

    // An exact completion replay is idempotent; a conflicting outcome is
    // rejected without rewriting the stored truth.
    model.complete(GEN, 3, 0x33).unwrap();
    assert_eq!(model.complete(GEN, 3, 0x44), Err(Error::Conflict));
    assert_eq!(model.completion(GEN, 3).unwrap().outcome, 0x33);
    assert_eq!(model.completion_count(), 1);
}

#[test]
fn complete_before_enroll_is_returned_terminal_and_releases_only_one_wait() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    model.complete(GEN, 4, 0x44).unwrap();
    assert_eq!(model.wait_count(), 0);
    assert_eq!(model.completion_count(), 1);

    let result = model.enroll(request(12, 4, 10), 999).unwrap();
    let WaitEnrollResult::Terminal {
        wait_generation,
        reason,
    } = result
    else {
        panic!("a completed fact must be returned terminal, got {result:?}");
    };
    assert_eq!(reason, TerminalReason::Completed);
    assert_eq!(wait_generation, 1);
    assert_eq!(
        model.wait(12).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(
        model.completion(GEN, 4).unwrap().released_wait,
        Some(wait_generation)
    );

    // The completion has already released its one wait: a different wait
    // key cannot also become terminal from it.
    assert_eq!(model.enroll(request(13, 4, 10), 0), Err(Error::Stale));
    assert_eq!(
        terminal(model.enroll(request(12, 4, 10), 0).unwrap()),
        TerminalReason::Completed
    );
    assert_eq!(model.wait(12).unwrap().wait_generation, wait_generation);
    assert_eq!(model.wait_count(), 1);
}

#[test]
fn out_of_order_completion_updates_only_its_own_slot() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(20, 1, 100), 0).unwrap());
    enrolled(model.enroll(request(21, 3, 100), 0).unwrap());

    model.complete(GEN, 3, 0x33).unwrap();
    assert_eq!(
        model.wait(21).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.wait(20).unwrap().state, WaitState::Enrolled);

    model.complete(GEN, 2, 0x22).unwrap();
    assert_eq!(model.wait(20).unwrap().state, WaitState::Enrolled);
    assert_eq!(model.wait_count(), 2);
    assert!(model.completion(GEN, 2).is_some());

    model.complete(GEN, 1, 0x11).unwrap();
    assert_eq!(
        model.wait(20).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.completion_count(), 3);

    // Facts are polled in publication order, never sorted or skipped by seq.
    let page = model.poll(GEN, 0, 8).unwrap();
    let seqs = page.iter().map(|c| c.completion_seq).collect::<Vec<_>>();
    assert_eq!(seqs, vec![3, 2, 1]);
    let outcomes = page.iter().map(|c| c.outcome).collect::<Vec<_>>();
    assert_eq!(outcomes, vec![0x33, 0x22, 0x11]);
    assert_eq!(page.cursor(), 3);

    // The unclaimed seq 2 fact is still usable by a later waiter, without
    // changing the waits that already own 1 and 3.
    assert_eq!(
        terminal(model.enroll(request(22, 2, 100), 0).unwrap()),
        TerminalReason::Completed
    );
}

#[test]
fn completion_poll_returns_existing_facts_cursor_and_never_invents_success() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(30, 2, 100), 0).unwrap());
    let empty = model.poll(GEN, 0, 4).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.cursor(), 0);
    assert_eq!(model.wait(30).unwrap().state, WaitState::Enrolled);

    model.complete(GEN, 2, 0x22).unwrap();
    model.complete(GEN, 3, 0x33).unwrap();
    model.complete(GEN, 4, 0x44).unwrap();

    let first = model.poll(GEN, 0, 2).unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first.get(0).unwrap().completion_seq, 2);
    assert_eq!(first.get(1).unwrap().completion_seq, 3);
    assert_eq!(first.cursor(), 2);
    assert!(first.get(2).is_none());

    let second = model.poll(GEN, first.cursor(), 2).unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second.get(0).unwrap().completion_seq, 4);
    assert_eq!(second.cursor(), 3);

    let done = model.poll(GEN, second.cursor(), 2).unwrap();
    assert!(done.is_empty());
    assert_eq!(done.cursor(), 3);

    assert_eq!(model.poll(GEN, 0, 0).unwrap_err(), Error::Format);
    assert_eq!(model.poll(GEN + 1, 0, 1).unwrap_err(), Error::Stale);
    assert_eq!(
        model.wait(30).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
}

#[test]
fn timeout_does_not_claim_the_completion_and_a_new_wait_can_still_complete() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(40, 5, 10), 0).unwrap());
    assert_eq!(model.expire(9), 0);
    assert_eq!(model.wait(40).unwrap().state, WaitState::Enrolled);
    assert_eq!(model.expire(10), 1);
    assert_eq!(
        model.wait(40).unwrap().state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    assert_eq!(model.wait(40).unwrap().delivery, None);
    assert_eq!(model.expire(100), 0);
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.retired_completion_seq(), 0);

    // The late completion fact is kept. The timed-out generation never
    // claimed it, so released_wait stays None.
    model.complete(GEN, 5, 0x55).unwrap();
    assert_eq!(
        model.wait(40).unwrap().state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    assert_eq!(model.wait(40).unwrap().delivery, None);
    assert_eq!(model.completion(GEN, 5).unwrap().released_wait, None);
    let page = model.poll(GEN, 0, 4).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page.get(0).unwrap().completion_seq, 5);

    // A new wait for the same seq, with a new absolute deadline, claims that
    // sticky fact and gets a new wait_generation; the old one is Stale.
    let result = model.enroll(request(40, 5, 1000), 200).unwrap();
    assert_eq!(terminal(result), TerminalReason::Completed);
    assert_eq!(result.wait_generation(), 2);
    assert_eq!(model.wait(40).unwrap().wait_generation, 2);
    assert_eq!(
        model.wait(40).unwrap().delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 5
        })
    );
    assert_eq!(model.completion(GEN, 5).unwrap().released_wait, Some(2));
    assert_eq!(model.cancel(40, 1), Err(Error::Stale));

    // One completion fact releases at most one wait generation.
    assert_eq!(model.enroll(request(41, 5, 100), 200), Err(Error::Stale));
}

#[test]
fn a_fresh_wait_ref_claims_a_completion_published_after_timeout() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(46, 8, 10), 0).unwrap());
    assert_eq!(model.expire(10), 1);
    model.complete(GEN, 8, 0x88).unwrap();
    assert_eq!(model.completion(GEN, 8).unwrap().released_wait, None);

    let result = model.enroll(request(47, 8, 100), 11).unwrap();
    assert_eq!(terminal(result), TerminalReason::Completed);
    assert_eq!(result.wait_generation(), 2);
    assert_eq!(model.completion(GEN, 8).unwrap().released_wait, Some(2));
}

#[test]
fn a_timed_out_wait_does_not_bar_a_fresh_wait_for_the_same_seq() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(42, 9, 10), 0).unwrap());
    assert_eq!(model.expire(10), 1);
    assert_eq!(model.completion_count(), 0);

    // A second wait (new wait_ref) for the same sequence is allowed after
    // the timeout and still completes from the later message.
    let second = enrolled(model.enroll(request(43, 9, 100), 11).unwrap());
    assert_eq!(second, 2);
    assert_eq!(
        model.wait(42).unwrap().state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    assert_eq!(model.wait(43).unwrap().state, WaitState::Enrolled);

    model.complete(GEN, 9, 0x99).unwrap();
    assert_eq!(
        model.wait(43).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(
        model.wait(42).unwrap().state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    assert_eq!(
        model.completion(GEN, 9).unwrap().released_wait,
        Some(second)
    );
}

#[test]
fn expire_wait_ends_only_the_named_generation_and_never_claims_the_seq() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let first = enrolled(model.enroll(request(45, 7, 10), 0).unwrap());
    assert_eq!(model.expire_wait(45, first, 9), Err(Error::Busy));
    assert_eq!(model.wait(45).unwrap().state, WaitState::Enrolled);
    assert_eq!(model.expire_wait(45, first + 1, 10), Err(Error::Stale));
    assert_eq!(
        model.expire_wait(45, first, 10).unwrap().reason,
        TerminalReason::TimedOut
    );
    assert_eq!(
        model.expire_wait(45, first, 11).unwrap().reason,
        TerminalReason::TimedOut
    );
    assert_eq!(model.wait(45).unwrap().delivery, None);
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.retired_completion_seq(), 0);

    let second = enrolled(model.enroll(request(45, 7, 50), 12).unwrap());
    assert_ne!(second, first);
    model.complete(GEN, 7, 0x77).unwrap();
    assert_eq!(
        model.wait(45).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.cancel(45, first), Err(Error::Stale));
    assert_eq!(
        model.completion(GEN, 7).unwrap().released_wait,
        Some(second)
    );
}

#[test]
fn cancel_wins_only_when_completion_has_not_committed_yet() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let wait_generation = enrolled(model.enroll(request(50, 6, 100), 0).unwrap());
    assert_eq!(model.cancel(50, wait_generation + 1), Err(Error::Stale));
    assert_eq!(model.wait(50).unwrap().state, WaitState::Enrolled);

    let cancelled = model.cancel(50, wait_generation).unwrap();
    assert_eq!(cancelled.reason, TerminalReason::Cancelled);
    assert_eq!(
        model.wait(50).unwrap().state,
        WaitState::Terminal(TerminalReason::Cancelled)
    );
    assert_eq!(model.wait(50).unwrap().delivery, None);
    assert_eq!(
        model.cancel(50, wait_generation).unwrap().reason,
        TerminalReason::Cancelled
    );
    assert_eq!(model.cancel(50, 0).unwrap_err(), Error::Format);

    // Cancel committed first: the late completion is stored but cannot turn
    // this wait into Completed or attach a delivery to it.
    model.complete(GEN, 6, 0x66).unwrap();
    assert_eq!(
        model.wait(50).unwrap().state,
        WaitState::Terminal(TerminalReason::Cancelled)
    );
    assert_eq!(model.wait(50).unwrap().delivery, None);
    assert_eq!(
        terminal(model.enroll(request(50, 6, 100), 0).unwrap()),
        TerminalReason::Cancelled
    );
    assert_eq!(
        model.cancel(50, wait_generation).unwrap().reason,
        TerminalReason::Cancelled
    );

    // Cancellation closes only the wait generation too. A new wait for the
    // same seq with a new deadline can claim the late completion fact, and
    // the cancelled generation is Stale.
    let result = model.enroll(request(50, 6, 200), 1).unwrap();
    assert_eq!(terminal(result), TerminalReason::Completed);
    assert_eq!(result.wait_generation(), 2);
    assert_eq!(model.wait(50).unwrap().wait_generation, 2);
    assert_eq!(
        model.wait(50).unwrap().delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 6
        })
    );
    assert_eq!(model.cancel(50, wait_generation), Err(Error::Stale));
    assert_eq!(model.completion(GEN, 6).unwrap().released_wait, Some(2));
}

#[test]
fn old_generation_and_old_sequence_requests_are_rejected() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let old_wait = enrolled(model.enroll(request(60, 1, 100), 0).unwrap());
    assert_eq!(model.cancel(60, old_wait + 1), Err(Error::Stale));
    assert_eq!(model.wait(60).unwrap().state, WaitState::Enrolled);

    assert_eq!(model.advance_generation(0), Err(Error::Format));
    assert_eq!(model.advance_generation(GEN), Err(Error::Stale));
    assert_eq!(model.advance_generation(GEN + 1), Ok(1));
    assert_eq!(
        model.wait(60).unwrap().state,
        WaitState::Terminal(TerminalReason::Cancelled)
    );
    assert_eq!(model.enroll(request(60, 1, 100), 0), Err(Error::Stale));
    assert_eq!(model.complete(GEN, 1, 0x10), Err(Error::Stale));
    assert_eq!(model.poll(GEN, 0, 4).unwrap_err(), Error::Stale);
    assert_eq!(model.completion_count(), 0);

    let new_wait = enrolled(
        model
            .enroll(
                WaitEnrollRequest {
                    endpoint_generation: GEN + 1,
                    ..request(61, 1, 100)
                },
                0,
            )
            .unwrap(),
    );
    assert_eq!(new_wait, old_wait + 1);
    assert_eq!(model.cancel(61, old_wait), Err(Error::Stale));
    assert_eq!(model.wait(61).unwrap().state, WaitState::Enrolled);
    // Retiring a still-awaited sequence cannot strand the live wait.
    assert_eq!(
        model.retire_completion_through(GEN + 1, 1),
        Err(Error::Busy)
    );
    model.complete(GEN + 1, 1, 0x11).unwrap();
    assert_eq!(
        model.wait(61).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );

    assert_eq!(model.retire_completion_through(GEN, 1), Err(Error::Stale));
    model.retire_completion_through(GEN + 1, 1).unwrap();
    // A new wait for the retired/claimed sequence is stale, but the exact
    // retry of the existing waited completion remains idempotent.
    assert_eq!(
        model.enroll(
            WaitEnrollRequest {
                endpoint_generation: GEN + 1,
                ..request(62, 1, 100)
            },
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(model.complete(GEN + 1, 1, 0x11), Ok(()));
    model.retire_completion_through(GEN + 1, 2).unwrap();
    assert_eq!(
        model.enroll(
            WaitEnrollRequest {
                endpoint_generation: GEN + 1,
                ..request(63, 2, 100)
            },
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(model.complete(GEN + 1, 2, 0x22), Err(Error::Stale));

    let retry = WaitEnrollRequest {
        endpoint_generation: GEN + 1,
        ..request(61, 1, 100)
    };
    assert_eq!(
        terminal(model.enroll(retry, 0).unwrap()),
        TerminalReason::Completed
    );
    let allowed = enrolled(
        model
            .enroll(
                WaitEnrollRequest {
                    endpoint_generation: GEN + 1,
                    ..request(64, 3, 100)
                },
                0,
            )
            .unwrap(),
    );
    assert_eq!(allowed, new_wait + 1);
    model.complete(GEN + 1, 3, 0x33).unwrap();
    assert_eq!(
        model.wait(64).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
}

#[test]
fn a_wait_key_retry_with_conflicting_expectation_is_rejected() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let wait_generation = enrolled(model.enroll(request(110, 5, 100), 0).unwrap());

    let older = WaitEnrollRequest {
        expected_completion_seq: 4,
        ..request(110, 5, 100)
    };
    assert_eq!(model.enroll(older, 0), Err(Error::Stale));
    let newer = WaitEnrollRequest {
        expected_completion_seq: 6,
        ..request(110, 5, 100)
    };
    assert_eq!(model.enroll(newer, 0), Err(Error::Conflict));
    let other_generation = WaitEnrollRequest {
        endpoint_generation: GEN + 1,
        ..request(110, 5, 100)
    };
    assert_eq!(model.enroll(other_generation, 0), Err(Error::Stale));

    // One completion can release at most one wait, so a second wait for the
    // same sequence cannot enrol alongside the live one.
    assert_eq!(model.enroll(request(111, 5, 100), 0), Err(Error::Conflict));
    assert_eq!(model.wait_count(), 1);
    assert_eq!(model.wait(110).unwrap().state, WaitState::Enrolled);
    assert_eq!(model.wait(110).unwrap().wait_generation, wait_generation);
}

#[test]
fn result_ack_is_idempotent_and_does_not_change_completion_truth() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    enrolled(model.enroll(request(70, 4, 100), 0).unwrap());
    model.complete(GEN, 4, 0x44).unwrap();
    let completion = *model.completion(GEN, 4).unwrap();
    let delivery = model.wait(70).unwrap().delivery.unwrap();

    assert_eq!(model.acknowledge(delivery), Ok(AckOutcome::Acked));
    let after = *model.completion(GEN, 4).unwrap();
    assert!(after.acked);
    assert_eq!(after.outcome, completion.outcome);
    assert_eq!(after.order, completion.order);
    assert_eq!(after.released_wait, completion.released_wait);
    assert_eq!(
        model.wait(70).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.wait(70).unwrap().delivery, Some(delivery));
    assert_eq!(model.acknowledge(delivery), Ok(AckOutcome::AlreadyAcked));

    // ACK does not remove the fact or manufacture another wait terminal.
    let page = model.poll(GEN, 0, 4).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page.get(0).unwrap().completion_seq, 4);
    assert_eq!(page.get(0).unwrap().outcome, 0x44);

    // A completion no waiter has claimed can still be acknowledged by its
    // exact delivery identity; ACK creates no waiter.
    model.complete(GEN, 5, 0x55).unwrap();
    let unreferenced = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 5,
    };
    assert_eq!(model.acknowledge(unreferenced), Ok(AckOutcome::Acked));
    assert_eq!(model.wait_count(), 1);
    assert_eq!(
        model.acknowledge(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 6
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        model.acknowledge(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 0
        }),
        Err(Error::Format)
    );
}

#[test]
fn full_wait_table_refuses_new_wait_but_keeps_completion_fact() {
    let mut model = WaitModel::<1, 2>::new(GEN);
    let first = enrolled(model.enroll(request(80, 1, 100), 0).unwrap());
    let candidate = request(81, 2, 100);
    assert_eq!(model.enroll(candidate, 0), Err(Error::Capacity));
    assert_eq!(model.wait_count(), 1);
    assert!(model.wait(81).is_none());

    // Completions have their own capacity: the refused wait did not consume a
    // completion slot, and the completion for the refused seq is retained.
    model.complete(GEN, 2, 0x22).unwrap();
    assert_eq!(model.completion_count(), 1);
    assert_eq!(
        model
            .poll(GEN, 0, 2)
            .unwrap()
            .get(0)
            .unwrap()
            .completion_seq,
        2
    );
    assert_eq!(model.enroll(candidate, 1), Err(Error::Capacity));

    // Complete the enrolled wait, then retire its terminal record; the
    // retained sticky fact turns the retry into an immediate terminal.
    model.complete(GEN, 1, 0x11).unwrap();
    assert_eq!(
        model.wait(80).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(model.retire_wait(80, first), Ok(()));
    assert!(model.wait(81).is_none());
    let result = model.enroll(candidate, 2).unwrap();
    assert_eq!(terminal(result), TerminalReason::Completed);
    assert_eq!(model.wait(81).unwrap().wait_generation, 2);
    assert_eq!(
        model.wait(81).unwrap().delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 2
        })
    );
    assert_eq!(model.completion(GEN, 2).unwrap().released_wait, Some(2));
}

#[test]
fn full_completion_table_rejects_new_fact_without_releasing_a_wait() {
    let mut model = WaitModel::<2, 1>::new(GEN);
    enrolled(model.enroll(request(90, 1, 100), 0).unwrap());
    model.complete(GEN, 1, 0x11).unwrap();
    assert_eq!(
        model.wait(90).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    enrolled(model.enroll(request(91, 2, 100), 0).unwrap());
    assert_eq!(model.complete(GEN, 2, 0x22), Err(Error::Capacity));
    assert_eq!(model.wait(91).unwrap().state, WaitState::Enrolled);
    assert_eq!(model.completion_count(), 1);
    let page = model.poll(GEN, 0, COMPLETION_POLL_MAX).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page.get(0).unwrap().completion_seq, 1);
    assert_eq!(model.completion(GEN, 2), None);
}

#[test]
fn retiring_a_terminal_wait_starts_a_new_generation_and_old_cancel_is_stale() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    let first = enrolled(model.enroll(request(100, 1, 100), 0).unwrap());
    model.complete(GEN, 1, 0x11).unwrap();
    assert_eq!(model.retire_wait(100, first + 1), Err(Error::Stale));
    assert_eq!(
        model.cancel(100, first).unwrap().reason,
        TerminalReason::Completed
    );
    assert_eq!(model.retire_wait(100, first), Ok(()));
    assert!(model.wait(100).is_none());
    // The seq was already released once; a new wait may not reuse it.
    assert_eq!(model.enroll(request(100, 1, 100), 0), Err(Error::Stale));

    let second = enrolled(model.enroll(request(100, 2, 100), 0).unwrap());
    assert_eq!(second, first + 1);
    assert_eq!(model.cancel(100, first), Err(Error::Stale));
    assert_eq!(model.wait(100).unwrap().state, WaitState::Enrolled);

    assert_eq!(model.retire_wait(100, second), Err(Error::Busy));
    model.cancel(100, second).unwrap();
    assert_eq!(model.retire_wait(100, first), Err(Error::Stale));
    assert_eq!(model.retire_wait(100, second), Ok(()));
    assert_eq!(model.retire_wait(100, second), Err(Error::Stale));
}

#[test]
fn retire_acked_completion_frees_slots_and_keeps_old_replay_stale() {
    let mut model = WaitModel::<1, 1>::new(GEN);
    let first = enrolled(model.enroll(request(100, 1, 100), 0).unwrap());
    model.complete(GEN, 1, 0x11).unwrap();
    let delivery = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 1,
    };
    assert_eq!(model.acknowledge(delivery), Ok(AckOutcome::Acked));

    // Until retirement the existing truth is unchanged: same-outcome
    // completion and duplicate ACK are idempotent and the fact is pollable.
    assert_eq!(model.complete(GEN, 1, 0x11), Ok(()));
    assert_eq!(model.complete(GEN, 1, 0x12), Err(Error::Conflict));
    assert_eq!(model.acknowledge(delivery), Ok(AckOutcome::AlreadyAcked));
    assert_eq!(model.poll(GEN, 0, 4).unwrap().len(), 1);

    assert_eq!(model.retire_acked_completion(delivery), Ok(()));
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.wait_count(), 0);
    assert_eq!(model.retired_completion_seq(), 1);
    assert!(model.completion(GEN, 1).is_none());
    assert!(model.wait(100).is_none());
    assert_eq!(model.cancel(100, first), Err(Error::Stale));
    assert_eq!(model.complete(GEN, 1, 0x11), Err(Error::Stale));
    assert_eq!(model.acknowledge(delivery), Err(Error::Stale));
    assert_eq!(model.enroll(request(100, 1, 100), 0), Err(Error::Stale));

    // The 1+1 tables are reusable for later sequences: repeated ACK
    // retirement cycles cannot exhaust them and wait generations increase.
    let mut previous = first;
    for seq in 2..=8 {
        let generation = enrolled(model.enroll(request(100, seq, 100), 0).unwrap());
        assert_eq!(generation, previous + 1);
        model.complete(GEN, seq, seq).unwrap();
        let delivery = DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: seq,
        };
        assert_eq!(model.acknowledge(delivery), Ok(AckOutcome::Acked));
        assert_eq!(model.retire_acked_completion(delivery), Ok(()));
        assert_eq!(model.completion_count(), 0);
        assert_eq!(model.wait_count(), 0);
        assert_eq!(model.retired_completion_seq(), seq);
        previous = generation;
    }
}

#[test]
fn retire_acked_completion_requires_ack_and_keeps_other_facts() {
    let mut model = WaitModel::<4, 4>::new(GEN);
    model.complete(GEN, 1, 0x11).unwrap();
    model.complete(GEN, 2, 0x22).unwrap();
    let first = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 1,
    };
    let second = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 2,
    };

    // An unacknowledged completion is retained, pollable and Busy to retire.
    assert_eq!(model.retire_acked_completion(first), Err(Error::Busy));
    assert_eq!(model.completion_count(), 2);
    assert_eq!(model.poll(GEN, 0, 4).unwrap().len(), 2);
    assert_eq!(model.acknowledge(first), Ok(AckOutcome::Acked));
    assert_eq!(model.acknowledge(second), Ok(AckOutcome::Acked));

    // Retiring seq 2 first would strand the still-stored smaller fact.
    assert_eq!(model.retire_acked_completion(second), Err(Error::Busy));
    assert_eq!(model.completion_count(), 2);

    assert_eq!(model.retire_acked_completion(first), Ok(()));
    assert_eq!(model.completion_count(), 1);
    assert!(model.completion(GEN, 1).is_none());
    assert_eq!(
        model
            .poll(GEN, 0, 4)
            .unwrap()
            .get(0)
            .unwrap()
            .completion_seq,
        2
    );
    assert_eq!(model.retire_acked_completion(second), Ok(()));
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.retired_completion_seq(), 2);

    assert_eq!(
        model.retire_acked_completion(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 3,
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        model.retire_acked_completion(DeliveryRef {
            endpoint_generation: GEN + 1,
            completion_seq: 1,
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        model.retire_acked_completion(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 0,
        }),
        Err(Error::Format)
    );
}

#[test]
fn retire_acked_completion_refuses_a_prefix_that_would_strand_work() {
    let mut model = WaitModel::<4, 4>::new(GEN);

    // A timed-out generation that later completed is removed with its seq.
    let timed_out = enrolled(model.enroll(request(201, 2, 100), 0).unwrap());
    assert_eq!(
        model.expire_wait(201, timed_out, 100).unwrap().reason,
        TerminalReason::TimedOut
    );
    let completed = enrolled(model.enroll(request(202, 2, 200), 101).unwrap());
    model.complete(GEN, 2, 0x22).unwrap();
    let two = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 2,
    };
    assert_eq!(model.acknowledge(two), Ok(AckOutcome::Acked));
    assert_eq!(model.retire_acked_completion(two), Ok(()));
    assert_eq!(model.wait_count(), 0);
    assert!(model.wait(201).is_none());
    assert!(model.wait(202).is_none());
    assert_eq!(model.cancel(201, timed_out), Err(Error::Stale));
    assert_eq!(model.cancel(202, completed), Err(Error::Stale));

    // An Enrolled wait whose sequence is at or below the candidate watermark
    // is never stranded: retirement is Busy.
    let live = enrolled(model.enroll(request(203, 3, 100), 0).unwrap());
    model.complete(GEN, 4, 0x44).unwrap();
    let four = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 4,
    };
    assert_eq!(model.acknowledge(four), Ok(AckOutcome::Acked));
    assert_eq!(model.retire_acked_completion(four), Err(Error::Busy));
    assert_eq!(model.completion_count(), 1);
    assert_eq!(model.wait(203).unwrap().state, WaitState::Enrolled);

    model.complete(GEN, 3, 0x33).unwrap();
    let three = DeliveryRef {
        endpoint_generation: GEN,
        completion_seq: 3,
    };
    assert_eq!(model.acknowledge(three), Ok(AckOutcome::Acked));
    // Lower completion seq 3 is still stored, so the prefix cannot advance.
    assert_eq!(model.retire_acked_completion(four), Err(Error::Busy));
    assert_eq!(model.completion_count(), 2);
    assert_eq!(model.retire_acked_completion(three), Ok(()));
    assert_eq!(model.wait_count(), 0);
    assert!(model.wait(203).is_none());
    assert_eq!(model.cancel(203, live), Err(Error::Stale));
    assert_eq!(model.retire_acked_completion(four), Ok(()));
    assert_eq!(model.completion_count(), 0);
    assert_eq!(model.retired_completion_seq(), 4);
}

#[derive(Clone, Copy, Debug)]
enum WaitRace {
    Complete,
    Cancel,
    Expire,
}

#[test]
fn every_completion_cancel_timeout_order_keeps_one_terminal_and_the_late_fact() {
    use WaitRace::{Cancel, Complete, Expire};
    let orders = [
        [Complete, Cancel, Expire],
        [Complete, Expire, Cancel],
        [Cancel, Complete, Expire],
        [Cancel, Expire, Complete],
        [Expire, Complete, Cancel],
        [Expire, Cancel, Complete],
    ];
    for order in orders {
        let mut model = WaitModel::<4, 4>::new(GEN);
        let wait_generation = enrolled(model.enroll(request(300, 12, 10), 0).unwrap());
        let expected = match order[0] {
            Complete => TerminalReason::Completed,
            Cancel => TerminalReason::Cancelled,
            Expire => TerminalReason::TimedOut,
        };

        // A poll observes only already-published facts. It cannot create a
        // terminal, consume a fact, or change the wait record.
        let empty = model.poll(GEN, 0, COMPLETION_POLL_MAX).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.cursor(), 0);
        assert_eq!(model.wait(300).unwrap().state, WaitState::Enrolled);

        let mut completion_committed = false;
        for (step, operation) in order.into_iter().enumerate() {
            match operation {
                Complete => {
                    model.complete(GEN, 12, 0xfeed).unwrap();
                    completion_committed = true;
                }
                Cancel => {
                    let result = model.cancel(300, wait_generation).unwrap();
                    assert_eq!(result.wait_generation, wait_generation);
                    assert_eq!(result.reason, expected, "order={order:?} step={step}");
                }
                Expire => {
                    let expired = model.expire(10);
                    assert_eq!(
                        expired,
                        usize::from(expected == TerminalReason::TimedOut),
                        "order={order:?} step={step}"
                    );
                }
            }

            // No loser overwrites the first terminal. Polling twice returns
            // the same page and leaves the wait byte-for-byte unchanged.
            let record = *model.wait(300).unwrap();
            assert_eq!(record.state, WaitState::Terminal(expected));
            assert_eq!(record.wait_generation, wait_generation);
            assert_eq!(
                record.delivery,
                if expected == TerminalReason::Completed {
                    Some(DeliveryRef {
                        endpoint_generation: GEN,
                        completion_seq: 12,
                    })
                } else {
                    None
                }
            );
            let before = *model.wait(300).unwrap();
            let first = model.poll(GEN, 0, COMPLETION_POLL_MAX).unwrap();
            let second = model.poll(GEN, 0, COMPLETION_POLL_MAX).unwrap();
            assert_eq!(first, second);
            assert_eq!(*model.wait(300).unwrap(), before);
            assert_eq!(first.len(), usize::from(completion_committed));
            if completion_committed {
                let fact = first.get(0).unwrap();
                assert_eq!(fact.completion_seq, 12);
                assert_eq!(fact.outcome, 0xfeed);
                assert_eq!(
                    fact.released_wait,
                    if expected == TerminalReason::Completed {
                        Some(wait_generation)
                    } else {
                        None
                    }
                );
                assert_eq!(first.cursor(), fact.order);
            }
        }

        assert_eq!(model.completion_count(), 1);
        assert_eq!(model.completion(GEN, 12).unwrap().outcome, 0xfeed);
        assert_eq!(model.cancel(300, wait_generation + 1), Err(Error::Stale));

        if expected != TerminalReason::Completed {
            // The timeout/cancel winner did not claim the sequence. The
            // late fact is still retained and is claimable by exactly one
            // fresh wait generation for the same wait_ref.
            let late = model.enroll(request(300, 12, 1000), 20).unwrap();
            assert_eq!(terminal(late), TerminalReason::Completed);
            assert_eq!(late.wait_generation(), wait_generation + 1);
            assert_eq!(
                model.completion(GEN, 12).unwrap().released_wait,
                Some(late.wait_generation())
            );
            assert_eq!(model.cancel(300, wait_generation), Err(Error::Stale));
            assert_eq!(model.poll(GEN, 0, COMPLETION_POLL_MAX).unwrap().len(), 1);
        }
    }
}
