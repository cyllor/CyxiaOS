//! Host model for the default-enabled kernel trial `v040-ipc-wait-bridge-trial`.
//!
//! This exercises the same one-slot `DirectionalEndpoint` + `RecvWaitBridge<1, 1>`
//! lifecycle the catalog signed path uses: enroll on the first blocking empty
//! attempt, reuse the same wait on a same-seq retry, complete only from a
//! successful `ReceiveTicket`, retire a native timeout, and retire exactly the
//! acknowledged completion after a successful native ACK so the same bridge
//! serves the next sequence without restarting WaitRef/wait_generation. It is
//! a host protocol model only: it does not compile or run the kernel wiring
//! and claims no AArch64, QEMU or scheduler evidence. Design stays Proposed
//! and runtime NOT_RUN.
use cyxia_kernel_core::{
    control_plane::{Identity, control_rpc_v1::Error},
    security::{
        ipc_receive_v3::{DirectionalEndpoint, Endpoint, FRAME_BYTES, HEADER_BYTES},
        ipc_wait_bridge_v040::RecvWaitBridge,
        ipc_wait_v040::{AckOutcome, TerminalReason, WaitState},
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

fn endpoint() -> DirectionalEndpoint<1> {
    DirectionalEndpoint::new(ENDPOINT, SENDER).unwrap()
}

#[test]
fn trial_ack_retirement_keeps_the_same_bridge_usable_without_restarting_ids() {
    let mut q = endpoint();
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);
    let mut previous: Option<(u64, u64, u64)> = None;

    for seq in 1..=4u64 {
        let deadline = seq * 100;
        let now = deadline - 90;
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
        let wait = bridge
            .enroll_blocking_recv(GEN, seq, deadline, now)
            .unwrap();
        assert_eq!(wait.state, WaitState::Enrolled);
        assert_eq!(bridge.model().wait_count(), 1);
        assert_eq!(bridge.mapped_wait_ref(GEN, seq), Some(wait.wait_ref));
        if let Some((old_ref, old_generation, _)) = previous {
            assert_eq!(wait.wait_ref, old_ref + 1);
            assert_eq!(wait.wait_generation, old_generation + 1);
            assert_eq!(bridge.cancel(old_ref, old_generation), Err(Error::Stale));
        }

        q.send(SENDER, GEN, seq, b"wake").unwrap();
        let ticket = q
            .reserve_receive_wait(
                RECEIVER,
                GEN,
                seq,
                FRAME_BYTES,
                false,
                deadline,
                now + 1,
                || Ok(()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(ticket.seq(), seq);
        assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
        bridge
            .complete_recv(&ticket, (HEADER_BYTES + 4) as u64)
            .unwrap();
        assert_eq!(
            bridge.model().wait(wait.wait_ref).unwrap().state,
            WaitState::Terminal(TerminalReason::Completed)
        );
        assert_eq!(bridge.model().completion_count(), 1);

        q.ack(RECEIVER, GEN, seq, || Ok(())).unwrap();
        assert_eq!(
            bridge.acknowledge_and_retire(GEN, seq).unwrap(),
            AckOutcome::Acked
        );
        assert_eq!(bridge.model().wait_count(), 0);
        assert_eq!(bridge.model().completion_count(), 0);
        assert_eq!(bridge.model().retired_completion_seq(), seq);
        assert_eq!(bridge.mapped_wait_ref(GEN, seq), None);
        assert_eq!(
            bridge.enroll_blocking_recv(GEN, seq, deadline, now),
            Err(Error::Stale)
        );
        assert_eq!(
            bridge.complete_recv(&ticket, (HEADER_BYTES + 4) as u64),
            Err(Error::Stale)
        );
        previous = Some((wait.wait_ref, wait.wait_generation, seq));
    }
}

#[test]
fn trial_native_timeout_retires_only_the_current_wait_generation() {
    let mut q = endpoint();
    let mut bridge = RecvWaitBridge::<1, 1>::new(GEN);

    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 10, || panic!())
            .unwrap(),
        None
    );
    let first = bridge.enroll_blocking_recv(GEN, 1, 100, 10).unwrap();
    assert_eq!(first.state, WaitState::Enrolled);

    // A blocking retry after the original deadline with no message is the
    // native Timeout outcome; the wiring calls timeout_blocking_recv for it.
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 100, || panic!()),
        Err(Error::Timeout)
    );
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), Some(first.wait_ref));
    let timed_out = bridge.timeout_blocking_recv(GEN, 1, 100).unwrap();
    assert_eq!(timed_out.wait_ref, first.wait_ref);
    assert_eq!(
        timed_out.state,
        WaitState::Terminal(TerminalReason::TimedOut)
    );
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), None);
    assert_eq!(bridge.model().wait_count(), 0);
    assert_eq!(bridge.model().completion_count(), 0);
    // Native hi/recv_seq, queue and completion credit are unchanged.
    assert!(q.waits_for_message(1));
    assert_eq!(q.pending(), 0);

    // The next blocking attempt mints a fresh wait generation (same seq).
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 200, 120, || panic!())
            .unwrap(),
        None
    );
    let next = bridge.enroll_blocking_recv(GEN, 1, 200, 120).unwrap();
    assert_eq!(next.state, WaitState::Enrolled);
    assert_ne!(next.wait_generation, first.wait_generation);

    q.send(SENDER, GEN, 8, b"late").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 200, 130, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 4));
    bridge
        .complete_recv(&ticket, (HEADER_BYTES + 4) as u64)
        .unwrap();
    assert_eq!(
        bridge.model().wait(next.wait_ref).unwrap().state,
        WaitState::Terminal(TerminalReason::Completed)
    );
}

#[test]
fn trial_completion_without_an_enrolled_wait_is_not_recorded() {
    let mut q = endpoint();
    let bridge = RecvWaitBridge::<1, 1>::new(GEN);

    // Nonblocking empty and sequence-gap attempts are native errors, not
    // Ok(None): the wiring must not enroll a wait for them.
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, true, 0, 1, || panic!()),
        Err(Error::Again)
    );
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, GEN, 2, FRAME_BYTES, false, 100, 1, || panic!()),
        Err(Error::Again)
    );
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), None);

    // A blocking receive that finds a queued message never needs a wait.
    q.send(SENDER, GEN, 9, b"ready").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, GEN, 1, FRAME_BYTES, false, 100, 2, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(bridge.mapped_wait_ref(GEN, 1), None);
    assert_eq!(q.finish_copy(ticket, true), Ok(HEADER_BYTES + 5));
    assert_eq!(bridge.model().wait_count(), 0);
    assert_eq!(bridge.model().completion_count(), 0);
}

#[test]
fn trial_bridge_state_fits_one_route_slot() {
    // The kernel stores one of these per Route inside Services; the existing
    // Row::IpcAndCompletion charge counts Services as a whole.
    assert_eq!(core::mem::size_of::<RecvWaitBridge<1, 1>>(), 208);
    // At most MAX_ROUTES=8 signed routes: 8 * 208 = 1664 bytes.
    assert_eq!(core::mem::size_of::<RecvWaitBridge<1, 1>>() * 8, 1664);
}
