//! Host tests for the candidate-only F04 bridge between the native blocking
//! `recv_seq` path and `security::ipc_wait_v040::WaitModel`.
//!
//! These exercise the actual `DirectionalEndpoint` blocking receive helper
//! and the pure WaitModel through `RecvWaitBridge`. They prove a host
//! sequential mapping only: not a WaitEnroll syscall, scheduler park, timer,
//! concurrent memory order, AArch64 build or QEMU result. No default path
//! enables the bridge; design stays Proposed and runtime NOT_RUN.
use cyxia_kernel_core::{
    control_plane::{Identity, control_rpc_v1::Error},
    security::{
        ipc_receive_v3::{DirectionalEndpoint, Endpoint, FRAME_BYTES, HEADER_BYTES},
        ipc_wait_bridge_v040::RecvWaitBridge,
        ipc_wait_v040::{
            AckOutcome, DeliveryRef, TerminalReason, WaitEnrollRequest, WaitModel, WaitState,
        },
    },
};

const SENDER: Identity = Identity {
    id: 6,
    generation: 2,
};
const RECEIVER: Identity = Identity {
    id: 2,
    generation: 3,
};
const ENDPOINT: Endpoint = Endpoint {
    id: 9,
    generation: 4,
    receiver: RECEIVER,
};
const GEN: u64 = ENDPOINT.generation;

fn endpoint<const N: usize>() -> DirectionalEndpoint<N> {
    DirectionalEndpoint::new(ENDPOINT, SENDER).unwrap()
}

fn empty_blocking_attempt(q: &mut DirectionalEndpoint<1>, seq: u64, deadline: u64, now: u64) {
    assert_eq!(
        q.reserve_receive_wait(
            RECEIVER,
            GEN,
            seq,
            FRAME_BYTES,
            false,
            deadline,
            now,
            || panic!("an empty blocking wait must not reserve completion credit")
        )
        .unwrap(),
        None
    );
}

#[test]
fn blocking_retry_same_recv_seq_is_idempotent_for_the_bridge() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<4, 4>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 10);
    let first = bridge.enroll_blocking_recv(GEN, 1, 100, 10).unwrap();
    assert_eq!(first.wait_ref, 1);
    assert_eq!(first.wait_generation, 1);
    assert_eq!(first.state, WaitState::Enrolled);

    empty_blocking_attempt(&mut q, 1, 100, 20);
    let retry = bridge.enroll_blocking_recv(GEN, 1, 100, 20).unwrap();
    assert_eq!(retry, first);
    assert_eq!(bridge.model().wait_count(), 1);
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), Some(first.wait_ref));
    let stored = bridge.model().wait(first.wait_ref).unwrap();
    assert_eq!(stored.absolute_deadline, 100);
    assert_eq!(stored.expected_completion_seq, 1);
    assert_eq!(stored.wait_generation, first.wait_generation);
    assert_eq!(stored.state, WaitState::Enrolled);

    // A changed absolute deadline is accepted by the native helper but would
    // be silently frozen by WaitModel::enroll; the adapter refuses.
    assert_eq!(
        bridge.enroll_blocking_recv(GEN, 1, 101, 20),
        Err(Error::Conflict)
    );
    assert_eq!(bridge.model().wait_count(), 1);
    assert_eq!(
        bridge
            .model()
            .wait(first.wait_ref)
            .unwrap()
            .absolute_deadline,
        100
    );
}

#[test]
fn completion_is_sticky_and_releases_exactly_one_waiter() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<2, 2>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    q.send(SENDER, GEN, 7, b"sticky").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 2, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(ticket.seq(), 1);
    assert_eq!(ticket.message().endpoint_generation(), GEN);
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 6));
    bridge.complete_recv(&ticket, 0x55).unwrap();

    let record = *bridge.model().wait(wait.wait_ref).unwrap();
    assert_eq!(record.state, WaitState::Terminal(TerminalReason::Completed));
    assert_eq!(
        record.delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 1
        })
    );
    let completion = *bridge.model().completion(GEN, 1).unwrap();
    assert_eq!(completion.outcome, 0x55);
    assert_eq!(completion.released_wait, Some(wait.wait_generation));
    assert_eq!(bridge.model().wait_count(), 1);
    assert_eq!(bridge.model().completion_count(), 1);

    // The completion fact is sticky: an exact retry is idempotent, a
    // conflicting outcome is refused, and the wait stays Completed.
    bridge.complete_recv(&ticket, 0x55).unwrap();
    assert_eq!(bridge.complete_recv(&ticket, 0x56), Err(Error::Conflict));
    assert_eq!(bridge.model().completion(GEN, 1).unwrap().outcome, 0x55);
    assert_eq!(
        bridge.model().wait(wait.wait_ref).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );

    // Retiring the terminal wait does not free its completion for a second
    // waiter: the one completion already released one wait generation.
    bridge
        .retire_terminal_wait(wait.wait_ref, wait.wait_generation)
        .unwrap();
    assert_eq!(
        bridge.enroll_blocking_recv(GEN, 1, 100, 3),
        Err(Error::Stale)
    );
    assert_eq!(bridge.model().wait_count(), 0);
    assert_eq!(bridge.model().completion_count(), 1);
    assert_eq!(
        bridge.model().completion(GEN, 1).unwrap().released_wait,
        Some(wait.wait_generation)
    );
}

#[test]
fn a_second_enrolled_waiter_for_the_same_recv_seq_is_refused() {
    let mut model: WaitModel<4, 4> = WaitModel::new(GEN);
    let first = model
        .enroll(
            WaitEnrollRequest {
                wait_ref: 1,
                endpoint_generation: GEN,
                expected_completion_seq: 1,
                absolute_deadline: 100,
            },
            0,
        )
        .unwrap();
    let second = WaitEnrollRequest {
        wait_ref: 2,
        endpoint_generation: GEN,
        expected_completion_seq: 1,
        absolute_deadline: 100,
    };
    assert_eq!(model.enroll(second, 0), Err(Error::Conflict));
    assert_eq!(model.wait_count(), 1);

    model.complete(GEN, 1, 0x21).unwrap();
    assert_eq!(
        model.completion(GEN, 1).unwrap().released_wait,
        Some(first.wait_generation())
    );
    assert!(model.wait(2).is_none());
    assert_eq!(
        model.enroll(
            WaitEnrollRequest {
                wait_ref: 3,
                ..second
            },
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(model.wait_count(), 1);
}

#[test]
fn cancel_before_complete_keeps_cancelled_terminal_and_the_late_fact() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<2, 2>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    let cancelled = bridge.cancel(wait.wait_ref, wait.wait_generation).unwrap();
    assert_eq!(cancelled.reason, TerminalReason::Cancelled);
    assert_eq!(cancelled.wait_generation, wait.wait_generation);

    q.send(SENDER, GEN, 9, b"late").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 2, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    bridge.complete_recv(&ticket, 0x99).unwrap();

    let record = *bridge.model().wait(wait.wait_ref).unwrap();
    assert_eq!(record.state, WaitState::Terminal(TerminalReason::Cancelled));
    assert_eq!(record.delivery, None);
    let completion = *bridge.model().completion(GEN, 1).unwrap();
    assert_eq!(completion.outcome, 0x99);
    assert_eq!(completion.released_wait, None);
    assert_eq!(
        bridge
            .cancel(wait.wait_ref, wait.wait_generation)
            .unwrap()
            .reason,
        TerminalReason::Cancelled
    );

    // The late completion is not lost: after retiring the cancelled wait, a
    // fresh wait claims it, and its release is that new wait generation.
    bridge
        .retire_terminal_wait(wait.wait_ref, wait.wait_generation)
        .unwrap();
    let late = bridge.enroll_blocking_recv(GEN, 1, 100, 3).unwrap();
    assert_eq!(late.state, WaitState::Terminal(TerminalReason::Completed));
    assert_eq!(
        bridge.model().completion(GEN, 1).unwrap().released_wait,
        Some(late.wait_generation)
    );
}

#[test]
fn complete_before_cancel_keeps_completed_terminal_and_delivery() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<2, 2>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    q.send(SENDER, GEN, 8, b"won").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 2, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 3));
    bridge.complete_recv(&ticket, 0x88).unwrap();

    let before = *bridge.model().wait(wait.wait_ref).unwrap();
    let cancelled = bridge.cancel(wait.wait_ref, wait.wait_generation).unwrap();
    assert_eq!(cancelled.reason, TerminalReason::Completed);
    assert_eq!(cancelled.wait_generation, wait.wait_generation);
    let after = *bridge.model().wait(wait.wait_ref).unwrap();
    assert_eq!(before, after);
    assert_eq!(
        after.delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 1,
        })
    );

    // The losing cancel with the wrong generation is refused and leaves the
    // terminal unchanged.
    assert_eq!(
        bridge.cancel(wait.wait_ref, wait.wait_generation + 1),
        Err(Error::Stale)
    );
    assert_eq!(*bridge.model().wait(wait.wait_ref).unwrap(), after);
}

#[test]
fn old_generation_and_old_seq_enrollments_are_stale() {
    let mut generation = RecvWaitBridge::<4, 4>::new(GEN);
    let old = generation.enroll_blocking_recv(GEN, 1, 100, 0).unwrap();
    assert_eq!(generation.advance_generation(GEN + 1).unwrap(), 1);
    assert_eq!(generation.endpoint_generation(), GEN + 1);
    assert_eq!(
        generation.enroll_blocking_recv(GEN, 1, 100, 0),
        Err(Error::Stale)
    );
    assert_eq!(
        generation.enroll_blocking_recv(GEN, 2, 100, 0),
        Err(Error::Stale)
    );
    let fresh = generation.enroll_blocking_recv(GEN + 1, 1, 100, 0).unwrap();
    assert_eq!(fresh.state, WaitState::Enrolled);
    assert_ne!(fresh.wait_ref, old.wait_ref);

    // Old seq after the owner's ACK retirement watermark.
    let mut q = endpoint::<1>();
    let mut seq = RecvWaitBridge::<4, 4>::new(GEN);
    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = seq.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    q.send(SENDER, GEN, 11, b"done").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 2, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    seq.complete_recv(&ticket, 0x11).unwrap();
    seq.retire_terminal_wait(wait.wait_ref, wait.wait_generation)
        .unwrap();
    seq.retire_completion_through(GEN, 1).unwrap();
    assert_eq!(seq.enroll_blocking_recv(GEN, 1, 100, 3), Err(Error::Stale));
    let next = seq.enroll_blocking_recv(GEN, 2, 100, 3).unwrap();
    assert_eq!(next.state, WaitState::Enrolled);
}

#[test]
fn incomplete_wait_has_no_terminal_and_no_completion_fact() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<4, 4>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 10);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 10).unwrap();
    assert_eq!(wait.state, WaitState::Enrolled);
    assert_eq!(bridge.model().completion_count(), 0);
    assert_eq!(bridge.model().wait(wait.wait_ref).unwrap().delivery, None);

    empty_blocking_attempt(&mut q, 1, 100, 20);
    assert_eq!(bridge.enroll_blocking_recv(GEN, 1, 100, 20).unwrap(), wait);
    assert_eq!(
        bridge.model().wait(wait.wait_ref).unwrap().state,
        WaitState::Enrolled
    );
    assert_eq!(bridge.model().completion_count(), 0);
    let page = bridge.model().poll(GEN, 0, 4).unwrap();
    assert!(page.is_empty());
    assert_eq!(bridge.model().wait_count(), 1);
}

#[test]
fn native_timeout_retires_one_wait_generation_and_late_message_still_delivers() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<4, 4>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();

    // Native: empty queue at the deadline -> Timeout; seq/hi are unchanged.
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 100, || panic!()),
        Err(Error::Timeout)
    );
    assert!(q.waits_for_message(1));
    let timed_out = bridge.timeout_blocking_recv(GEN, 1, 100).unwrap();
    assert_eq!(timed_out.wait_ref, wait.wait_ref);
    assert_eq!(timed_out.wait_generation, wait.wait_generation);
    assert_eq!(
        timed_out.state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );

    // The timeout closed only that wait generation: no completion fact was
    // created, the sequence is not retired and the old generation is Stale.
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), None);
    assert!(bridge.model().wait(wait.wait_ref).is_none());
    assert_eq!(
        bridge.cancel(wait.wait_ref, wait.wait_generation),
        Err(Error::Stale)
    );
    assert_eq!(bridge.model().completion_count(), 0);
    assert_eq!(bridge.model().retired_completion_seq(), 0);
    assert_eq!(bridge.model().wait_count(), 0);

    // The verified native path still delivers the late message after timeout.
    q.send(SENDER, GEN, 12, b"late").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 101, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    bridge.complete_recv(&ticket, 0x12).unwrap();
    let completion = *bridge.model().completion(GEN, 1).unwrap();
    assert_eq!(completion.outcome, 0x12);
    assert_eq!(completion.released_wait, None);

    // A fresh WaitRef for the same pair (new deadline) claims the sticky fact.
    let fresh = bridge.enroll_blocking_recv(GEN, 1, 200, 102).unwrap();
    assert_ne!(fresh.wait_ref, wait.wait_ref);
    assert_ne!(fresh.wait_generation, wait.wait_generation);
    assert_eq!(fresh.state, WaitState::Terminal(TerminalReason::Completed));
    assert_eq!(
        bridge.model().completion(GEN, 1).unwrap().released_wait,
        Some(fresh.wait_generation)
    );
    let page = bridge.model().poll(GEN, 0, 4).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page.get(0).unwrap().completion_seq, 1);
}

#[test]
fn timeout_then_re_enroll_before_message_uses_a_new_wait_generation() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<4, 4>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 100, || panic!()),
        Err(Error::Timeout)
    );
    bridge.timeout_blocking_recv(GEN, 1, 100).unwrap();
    assert_eq!(bridge.model().completion_count(), 0);

    // Re-enroll the same (endpoint, recv_seq) with a new deadline: the bridge
    // mints a new WaitRef and the wait model a new wait_generation.
    let second = bridge.enroll_blocking_recv(GEN, 1, 200, 101).unwrap();
    assert_ne!(second.wait_ref, wait.wait_ref);
    assert_ne!(second.wait_generation, wait.wait_generation);
    assert_eq!(second.state, WaitState::Enrolled);
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), Some(second.wait_ref));
    assert_eq!(
        bridge.cancel(wait.wait_ref, wait.wait_generation),
        Err(Error::Stale)
    );
    assert_eq!(
        bridge.cancel(second.wait_ref, wait.wait_generation),
        Err(Error::Stale)
    );

    // The message that arrives after the timeout still completes the new wait.
    q.send(SENDER, GEN, 13, b"late").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 200, 102, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    bridge.complete_recv(&ticket, 0x13).unwrap();
    let record = *bridge.model().wait(second.wait_ref).unwrap();
    assert_eq!(record.state, WaitState::Terminal(TerminalReason::Completed));
    assert_eq!(
        record.delivery,
        Some(DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: 1
        })
    );
    assert_eq!(
        bridge.model().completion(GEN, 1).unwrap().released_wait,
        Some(second.wait_generation)
    );
}

#[test]
fn cancel_then_re_enroll_for_the_same_recv_seq_uses_a_new_wait_generation() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<4, 4>::new(GEN);

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    let cancelled = bridge.cancel(wait.wait_ref, wait.wait_generation).unwrap();
    assert_eq!(cancelled.reason, TerminalReason::Cancelled);
    assert_eq!(bridge.model().completion_count(), 0);

    // Cancellation closes the wait generation, not the sequence: a new
    // blocking attempt mints a fresh WaitRef/generation.
    let second = bridge.enroll_blocking_recv(GEN, 1, 200, 2).unwrap();
    assert_ne!(second.wait_ref, wait.wait_ref);
    assert_ne!(second.wait_generation, wait.wait_generation);
    assert_eq!(second.state, WaitState::Enrolled);
    assert_eq!(
        bridge.cancel(wait.wait_ref, wait.wait_generation),
        Err(Error::Stale)
    );

    q.send(SENDER, GEN, 14, b"late").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 200, 3, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    bridge.complete_recv(&ticket, 0x14).unwrap();
    assert_eq!(
        bridge.model().wait(second.wait_ref).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
    assert_eq!(
        bridge.model().completion(GEN, 1).unwrap().released_wait,
        Some(second.wait_generation)
    );
}

#[test]
fn ack_retirement_keeps_the_bridge_alive_and_old_replay_stale() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);
    let mut previous = None;

    for seq in 1..=4u64 {
        empty_blocking_attempt(&mut q, seq, seq * 100, seq * 100 - 90);
        let wait = bridge
            .enroll_blocking_recv(GEN, seq, seq * 100, seq * 100 - 90)
            .unwrap();
        assert_eq!(wait.state, WaitState::Enrolled);
        assert_eq!(bridge.model().wait_count(), 1);
        if let Some((old_ref, old_generation, _)) = previous {
            assert_eq!(wait.wait_ref, old_ref + 1);
            assert_eq!(wait.wait_generation, old_generation + 1);
            assert_eq!(bridge.cancel(old_ref, old_generation), Err(Error::Stale));
        }

        q.send(SENDER, GEN, seq, b"ack").unwrap();
        let ticket = q
            .reserve_receive_wait(
                RECEIVER,
                GEN,
                seq,
                FRAME_BYTES,
                false,
                seq * 100,
                seq * 100 - 89,
                || Ok(()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 3));
        bridge.complete_recv(&ticket, 0x30).unwrap();
        assert_eq!(bridge.model().completion_count(), 1);

        // Before the owner ACK, an unacknowledged completion is never retired.
        let delivery = DeliveryRef {
            endpoint_generation: GEN,
            completion_seq: seq,
        };
        let mut unacked = *bridge.model();
        assert_eq!(unacked.retire_acked_completion(delivery), Err(Error::Busy));
        assert_eq!(unacked.completion_count(), 1);

        q.ack(RECEIVER, GEN, seq, || Ok(())).unwrap();
        assert_eq!(
            bridge.acknowledge_and_retire(GEN, seq),
            Ok(AckOutcome::Acked)
        );
        assert_eq!(bridge.model().wait_count(), 0);
        assert_eq!(bridge.model().completion_count(), 0);
        assert_eq!(bridge.model().retired_completion_seq(), seq);
        assert_eq!(bridge.mapped_wait_ref(GEN, seq), None);
        assert_eq!(
            bridge.enroll_blocking_recv(GEN, seq, seq * 100, seq * 100 - 80),
            Err(Error::Stale)
        );
        assert_eq!(bridge.complete_recv(&ticket, 0x30), Err(Error::Stale));
        assert_eq!(
            bridge.cancel(wait.wait_ref, wait.wait_generation),
            Err(Error::Stale)
        );
        assert_eq!(bridge.acknowledge_and_retire(GEN, seq), Err(Error::Stale));

        // The native endpoint keeps duplicate ACK idempotent without calling
        // the credit closure again; the retired mapping has nothing to do.
        q.ack(RECEIVER, GEN, seq, || {
            panic!("duplicate native ACK must not call credit")
        })
        .unwrap();
        assert_eq!(bridge.mapped_wait_ref(GEN, seq), None);
        previous = Some((wait.wait_ref, wait.wait_generation, seq));
    }
}

#[test]
fn acknowledge_and_retire_requires_a_mapped_completion() {
    let mut q = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);

    assert_eq!(bridge.acknowledge_and_retire(GEN, 1), Err(Error::Stale));

    empty_blocking_attempt(&mut q, 1, 100, 1);
    let wait = bridge.enroll_blocking_recv(GEN, 1, 100, 1).unwrap();
    // A mapped wait without a completion fact has nothing acknowledged to
    // retire; the mapping and the Enrolled wait survive.
    assert_eq!(bridge.acknowledge_and_retire(GEN, 1), Err(Error::Stale));
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), Some(wait.wait_ref));
    assert_eq!(
        bridge.model().wait(wait.wait_ref).unwrap().state,
        WaitState::Enrolled
    );
    assert_eq!(bridge.model().completion_count(), 0);
}

#[test]
fn fenced_wait_retirement_requires_closed_unreserved_owner_and_preserves_history() {
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);
    let mut queue = endpoint::<1>();
    bridge.retire_completion_through(GEN, 1).unwrap();
    let first = bridge.enroll_blocking_recv(GEN, 2, 100, 10).unwrap();
    assert_eq!(bridge.retire_fenced_receive(&queue), Err(Error::Busy));
    let mut stale = DirectionalEndpoint::<1>::new(
        Endpoint {
            generation: GEN + 1,
            ..ENDPOINT
        },
        SENDER,
    )
    .unwrap();
    stale.fence();
    assert_eq!(bridge.retire_fenced_receive(&stale), Err(Error::Stale));
    assert_eq!(bridge.current_receive().unwrap().wait_ref, first.wait_ref);
    queue.send(SENDER, GEN, 11, b"queued").unwrap();
    queue.fence();
    bridge.retire_fenced_receive(&queue).unwrap();
    bridge.retire_fenced_receive(&queue).unwrap();
    assert_eq!(queue.pending(), 1);
    assert_eq!(bridge.model().retired_completion_seq(), 1);
    assert_eq!(bridge.model().wait_count(), 0);
    assert!(bridge.mapped_wait_ref(GEN, 2).is_none());

    let mut queue = endpoint::<1>();
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);
    bridge.enroll_blocking_recv(GEN, 1, 100, 10).unwrap();
    queue.send(SENDER, GEN, 11, b"reserved").unwrap();
    let ticket = queue
        .reserve_receive(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 15, || Ok(()))
        .unwrap();
    queue.fence();
    assert_eq!(bridge.retire_fenced_receive(&queue), Err(Error::Busy));
    assert_eq!(bridge.current_receive().unwrap().state, WaitState::Enrolled);
    assert_eq!(ticket.seq(), 1);
}

#[test]
fn preflight_withdrawal_requires_exact_live_unreserved_owner_and_never_consumes_a_message() {
    let mut q = endpoint::<1>();
    let mut b = RecvWaitBridge::<1, 1>::new(GEN);
    empty_blocking_attempt(&mut q, 1, 80, 1);
    b.enroll_blocking_recv(GEN, 1, 80, 1).unwrap();
    let wait = *b.current_receive().unwrap();
    q.send(SENDER, GEN, 7, b"queued").unwrap();
    assert_eq!(
        b.withdraw_failed_preflight(&q, SENDER, wait),
        Err(Error::Auth)
    );
    let mut stale = wait;
    stale.wait_generation += 1;
    assert_eq!(
        b.withdraw_failed_preflight(&q, RECEIVER, stale),
        Err(Error::Stale)
    );
    assert_eq!(b.current_receive(), Some(&wait));
    b.withdraw_failed_preflight(&q, RECEIVER, wait).unwrap();
    assert_eq!(q.pending(), 1);
    assert_eq!(b.model().retired_completion_seq(), 0);
    assert_eq!(b.current_receive(), None);
    b.enroll_blocking_recv(GEN, 1, 120, 2).unwrap();
    let next = *b.current_receive().unwrap();
    assert_ne!(next.wait_generation, wait.wait_generation);
    assert_eq!(
        b.withdraw_failed_preflight(&q, RECEIVER, wait),
        Err(Error::Stale)
    );
    let mut expired = b;
    expired.expire_empty_receive(120);
    let timed_out = *expired.current_receive().unwrap();
    assert_eq!(
        expired.withdraw_failed_preflight(&q, RECEIVER, timed_out),
        Err(Error::Busy)
    );
    assert_eq!(expired.current_receive(), Some(&timed_out));
    let ticket = q
        .reserve_receive(RECEIVER, GEN, 1, FRAME_BYTES, false, 120, 4, || Ok(()))
        .unwrap();
    assert_eq!(
        b.withdraw_failed_preflight(&q, RECEIVER, next),
        Err(Error::Busy)
    );
    assert_eq!(b.current_receive(), Some(&next));
    assert_eq!(ticket.seq(), 1);
    q.fence();
    assert_eq!(
        b.withdraw_failed_preflight(&q, RECEIVER, next),
        Err(Error::Stale)
    );
}
