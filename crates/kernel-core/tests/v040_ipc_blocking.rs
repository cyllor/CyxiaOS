//! Host model for the native v3 blocking IPC retry slice (0x30/0x31 flags=0).
//! Only the endpoint retry classification is covered here: this is not
//! WaitEnroll, has no wait record/cancel, and claims no kernel, scheduler,
//! user-copy, AArch64 build or QEMU evidence.
use cyxia_kernel_core::{
    control_plane::{Identity, control_rpc_v1::Error},
    security::ipc_receive_v3::{
        DirectionalEndpoint, Endpoint, FRAME_BYTES, Message, ReceiveTicket,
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

fn endpoint<const N: usize>() -> DirectionalEndpoint<N> {
    DirectionalEndpoint::new(ENDPOINT, SENDER).unwrap()
}

#[test]
fn prepared_message_copies_only_the_payload_once_and_rechecks_the_exact_route() {
    let mut q = endpoint::<1>();
    q.send(SENDER, 4, 1, b"prior").unwrap();
    let mut calls = 0;
    let prepared = q
        .prepare_send(SENDER, 4, 2, 512, |payload| {
            calls += 1;
            assert_eq!(payload.len(), 512);
            payload.fill(0x71);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        q.send_prepared_wait(SENDER, &prepared, false, 7, 5),
        Ok(false)
    );
    assert_eq!(
        q.send_prepared_wait(SENDER, &prepared, false, 7, 7),
        Err(Error::Timeout)
    );
    for different in [
        Endpoint { id: 10, ..ENDPOINT },
        Endpoint {
            generation: 5,
            ..ENDPOINT
        },
        Endpoint {
            receiver: Identity {
                generation: 4,
                ..RECEIVER
            },
            ..ENDPOINT
        },
    ] {
        let mut other = DirectionalEndpoint::<1>::new(different, SENDER).unwrap();
        assert_eq!(
            other.send_prepared_wait(SENDER, &prepared, false, 8, 7),
            Err(Error::Stale)
        );
        assert_eq!(other.pending(), 0);
    }
    assert_eq!(
        q.send_prepared_wait(RECEIVER, &prepared, false, 8, 7),
        Err(Error::Auth)
    );
    let first = q
        .reserve_receive(RECEIVER, 4, 1, FRAME_BYTES, true, 0, 8, || Ok(()))
        .unwrap();
    q.finish_copy(first, true).unwrap();
    assert_eq!(
        q.send_prepared_wait(SENDER, &prepared, true, 0, 9),
        Ok(true)
    );
    assert_eq!(
        q.send_prepared_wait(SENDER, &prepared, true, 0, 10),
        Ok(true)
    );
    assert_eq!(q.pending(), 1);
    q.ack(RECEIVER, 4, 1, || Ok(())).unwrap();
    let second = q
        .reserve_receive(RECEIVER, 4, 2, FRAME_BYTES, true, 0, 11, || Ok(()))
        .unwrap();
    assert_eq!(second.message().sender(), SENDER);
    assert_eq!(second.message().request_id(), 2);
    assert_eq!(&second.message().bytes()[40..], &[0x71; 512]);
    assert_eq!(calls, 1);
    q.fence();
    assert_eq!(
        q.send_prepared_wait(SENDER, &prepared, true, 0, 12),
        Err(Error::Stale)
    );
}

#[test]
fn failed_preparation_never_enqueues_or_spends_a_request_key() {
    let mut q = endpoint::<1>();
    assert_eq!(
        q.prepare_send(SENDER, 4, 1, 513, |_| panic!()).err(),
        Some(Error::Format)
    );
    assert_eq!(
        q.prepare_send(RECEIVER, 4, 1, 2, |_| panic!()).err(),
        Some(Error::Auth)
    );
    assert_eq!(
        q.prepare_send(SENDER, 4, 1, 2, |payload| {
            payload[0] = 0xaa;
            Err(Error::Fault)
        })
        .err(),
        Some(Error::Fault)
    );
    assert_eq!(q.pending(), 0);
    q.send(SENDER, 4, 1, b"ok").unwrap();
    assert_eq!(q.pending(), 1);
}

#[test]
fn fenced_single_route_transfers_ticket_and_next_head_or_keeps_both() {
    for copied in [false, true] {
        let mut q = endpoint::<1>();
        q.send(SENDER, 4, 1, b"first").unwrap();
        let ticket = q
            .reserve_receive(RECEIVER, 4, 1, FRAME_BYTES, true, 0, 1, || Ok(()))
            .unwrap();
        if copied {
            q.finish_copy(ticket, true).unwrap();
            q.send(SENDER, 4, 2, b"second").unwrap();
        }
        assert_eq!(
            q.transfer_fenced(|_, _| panic!("open queue")),
            Err(Error::Busy)
        );
        q.fence();
        let verify = |held: Option<(&ReceiveTicket, bool)>, head: Option<&Message>| {
            assert_eq!(held, Some((&ticket, copied)));
            assert_eq!(head.unwrap().request_id(), if copied { 2 } else { 1 });
        };
        assert_eq!(
            q.transfer_fenced(|held, head| {
                verify(held, head);
                Err(Error::Capacity)
            }),
            Err(Error::Capacity)
        );
        assert_eq!(q.pending(), 1);
        assert!(!q.drained());
        assert_eq!(q.ack(RECEIVER, 4, 1, || panic!()), Err(Error::Stale));
        q.transfer_fenced(|held, head| {
            verify(held, head);
            Ok(())
        })
        .unwrap();
        assert!(q.drained());
        assert_eq!(q.recover_receive(|_, _| panic!()), Err(Error::Stale));
        assert_eq!(q.recover_head(|_| panic!()), Err(Error::Again));
    }
}

#[test]
fn blocking_receive_waits_without_consuming_sequence_until_sender_writes() {
    let mut q = endpoint::<1>();
    assert!(q.waits_for_message(1));
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 100, 10, || panic!(
            "an empty wait must not reserve completion credit"
        ))
        .unwrap(),
        None
    );
    assert_eq!(q.pending(), 0);
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 100, 20, || panic!(
            "a repeated wait must not reserve completion credit"
        ))
        .unwrap(),
        None
    );
    assert_eq!(q.pending(), 0);
    q.send(SENDER, 4, 7, b"wake").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 100, 30, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(&ticket.message().bytes()[40..], b"wake");
    assert_eq!(q.finish_copy(ticket, true), Ok(44));
    assert_eq!(q.ack(RECEIVER, 4, 1, || Ok(())), Ok(()));
    assert_eq!(q.pending(), 0);
}

#[test]
fn blocking_receive_times_out_only_when_no_message_and_keeps_the_sequence() {
    let mut q = endpoint::<1>();
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 10, || panic!()),
        Err(Error::Timeout)
    );
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 11, || panic!()),
        Err(Error::Timeout)
    );
    assert_eq!(q.pending(), 0);
    // Timeout did not advance hi: the same sequence is still admissible.
    q.send(SENDER, 4, 1, b"late").unwrap();
    // A queued message wins over an expired deadline; the deadline is not
    // a reason to strand a message that is already deliverable.
    let ticket = q
        .reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 99, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(&ticket.message().bytes()[40..], b"late");
    assert_eq!(q.finish_copy(ticket, true), Ok(44));
}

#[test]
fn receive_gap_and_nonblocking_empty_are_not_wait_results() {
    let mut q = endpoint::<1>();
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 2, FRAME_BYTES, false, 100, 1, || panic!()),
        Err(Error::Again)
    );
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, true, 0, 1, || panic!()),
        Err(Error::Again)
    );
    assert!(!q.waits_for_message(2));
    assert!(q.waits_for_message(1));
    assert_eq!(q.pending(), 0);
}

#[test]
fn blocking_retry_keeps_a_reserved_ticket_across_fault_and_expired_deadline() {
    let mut q = endpoint::<1>();
    q.send(SENDER, 4, 1, b"payload").unwrap();
    let ticket = q
        .reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 1, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(q.finish_copy(ticket, false), Err(Error::Fault));
    // The fault kept the reservation. A later blocking retry past the
    // deadline returns the same frozen ticket and must not call credit.
    let again = q
        .reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 99, || {
            panic!("must not reserve the same ticket twice")
        })
        .unwrap()
        .unwrap();
    assert_eq!(again, ticket);
    assert_eq!(q.finish_copy(again, true), Ok(47));
    // DONE re-query is still the same ticket and never dequeues twice.
    assert_eq!(
        q.reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 10, 100, || panic!())
            .unwrap()
            .unwrap(),
        ticket
    );
    // finish_copy dequeued exactly once; the DONE re-query did not.
    assert_eq!(q.pending(), 0);
    assert_eq!(q.ack(RECEIVER, 4, 1, || Ok(())), Ok(()));
    assert_eq!(q.ack(RECEIVER, 4, 1, || panic!()), Ok(()));
    assert_eq!(q.pending(), 0);
}

#[test]
fn blocking_send_waits_for_queue_space_and_times_out_without_mutation() {
    let mut q = endpoint::<1>();
    assert_eq!(q.send_wait(SENDER, 4, 1, b"first", false, 100, 1), Ok(true));
    assert_eq!(
        q.send_wait(SENDER, 4, 2, b"second", false, 100, 2),
        Ok(false)
    );
    assert_eq!(
        q.send_wait(SENDER, 4, 2, b"second", false, 100, 3),
        Ok(false)
    );
    assert_eq!(q.pending(), 1);
    // A full queue after the deadline is the only send timeout; it does not
    // admit the waiting request into the queue.
    assert_eq!(
        q.send_wait(SENDER, 4, 2, b"second", false, 4, 4),
        Err(Error::Timeout)
    );
    // A nonblocking full queue stays EAGAIN rather than a wait.
    assert_eq!(
        q.send_wait(SENDER, 4, 2, b"second", true, 0, 5),
        Err(Error::Again)
    );
    assert_eq!(q.pending(), 1);
    // The accepted send is still an exact retained replay, not a new slot.
    assert_eq!(q.send_wait(SENDER, 4, 1, b"first", false, 100, 6), Ok(true));
    assert_eq!(q.pending(), 1);
    let t = q
        .reserve_receive_wait(RECEIVER, 4, 1, FRAME_BYTES, false, 100, 7, || Ok(()))
        .unwrap()
        .unwrap();
    q.finish_copy(t, true).unwrap();
    assert_eq!(
        q.send_wait(SENDER, 4, 2, b"second", false, 100, 8),
        Ok(true)
    );
    assert_eq!(q.pending(), 1);
}

#[test]
fn v3_preflight_keeps_flags_zero_blocking_and_requires_an_absolute_deadline() {
    use cyxia_kernel_core::security::{
        Error as SecurityError,
        syscall_v3::{ABI_VERSION, decode_v3},
    };

    let recv = |flags: u64, deadline: u64| [3u64, 0x1000, FRAME_BYTES as u64, deadline, flags, 1];
    // flags=0 (blocking) with a non-zero absolute deadline is a real v3
    // argument shape; flags=1 (nonblocking) may omit the deadline.
    assert!(decode_v3(ABI_VERSION, 0x31, recv(0, 100)).is_ok());
    assert!(decode_v3(ABI_VERSION, 0x31, recv(1, 0)).is_ok());
    // Blocking receive without a deadline and reserved/undefined flag bits
    // are rejected before dispatch. The ABI timeout errno stays -6.
    assert_eq!(
        decode_v3(ABI_VERSION, 0x31, recv(0, 0)),
        Err(SecurityError::Invalid)
    );
    assert_eq!(
        decode_v3(ABI_VERSION, 0x31, recv(3, 100)),
        Err(SecurityError::Invalid)
    );
    assert_eq!(
        decode_v3(ABI_VERSION, 0x31, recv(4, 100)),
        Err(SecurityError::Invalid)
    );
    assert_eq!(Error::Timeout as i64, -6);
}
