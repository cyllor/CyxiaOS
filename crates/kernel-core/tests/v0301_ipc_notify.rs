//! Host regression for receive sequence and D05 ACK forwarding only.
use cyxia_kernel_core::{
    control_plane::{
        Error as OwnerError, Identity, control_rpc_v1::Error as RpcError, d05_owner_v0199::Owner,
    },
    security::ipc_receive_v3::{DirectionalEndpoint, Endpoint, FRAME_BYTES},
};
use std::cell::Cell;

const S: Identity = Identity {
    id: 6,
    generation: 2,
};
const R: Identity = Identity {
    id: 2,
    generation: 3,
};
const EP: Endpoint = Endpoint {
    id: 9,
    generation: 4,
    receiver: R,
};

fn gap(done: bool) {
    let mut q = DirectionalEndpoint::<2>::new(EP, S).unwrap();
    q.send(S, 4, 1, b"x").unwrap();
    q.send(S, 4, 2, b"y").unwrap();
    let t = q
        .reserve_receive(R, 4, 1, FRAME_BYTES, true, 0, 1, || Ok(()))
        .unwrap();
    if done {
        q.finish_copy(t, true).unwrap();
    }
    let before = q.pending();
    assert_eq!(
        q.reserve_receive(R, 4, 1, FRAME_BYTES, true, 0, 2, || panic!("repeat credit")),
        Ok(t)
    );
    assert_eq!(
        q.reserve_receive(R, 4, 2, FRAME_BYTES, true, 0, 2, || panic!("next credit")),
        Err(RpcError::Busy)
    );
    let got = q.reserve_receive(R, 4, 3, FRAME_BYTES, true, 0, 2, || panic!("gap credit"));
    assert_eq!(q.pending(), before);
    assert_eq!(got, Err(RpcError::Again));
}

#[test]
fn core_gap_reserved_should_again() {
    gap(false);
}

#[test]
fn core_gap_done_should_again() {
    gap(true);
}

#[test]
fn d05_retired_ack_while_next_reserved_should_be_idempotent() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(batch, first, 5, |_| Ok(())).unwrap();
    let releases = Cell::new(0);
    o.ack(
        batch,
        R,
        1,
        6,
        || Ok(()),
        || {
            releases.set(releases.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    let second = o.reserve(batch, R, 2, 7, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        o.ack(
            batch,
            R,
            1,
            8,
            || Err(OwnerError::Denied),
            || panic!("unauthorized release")
        ),
        Err(OwnerError::Denied)
    );
    assert_eq!(
        o.ack(batch, R, 3, 8, || Ok(()), || panic!("future release")),
        Err(OwnerError::Stale)
    );
    let got = o.ack(batch, R, 1, 8, || Ok(()), || panic!("duplicate release"));
    assert_eq!(o.pending(), 1);
    assert_eq!(releases.get(), 1);
    assert_eq!(o.end_batch(batch, 9), Err(OwnerError::Busy));
    assert_eq!(o.finish_copy(batch, second, 9, |_| Ok(())), Ok(41));
    o.ack(
        batch,
        R,
        2,
        10,
        || Ok(()),
        || {
            releases.set(releases.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(o.end_batch(batch, 11), Ok(2));
    assert_eq!(o.pending(), 0);
    assert_eq!(releases.get(), 2);
    assert_eq!(got, Ok(()));
}

fn owner_sequence_gap(done: bool) {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let ticket = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    if done {
        o.finish_copy(batch, ticket, 5, |_| Ok(())).unwrap();
    }
    let before = o.pending();
    assert_eq!(
        o.reserve(batch, R, 1, 6, || Ok(()), || panic!("repeat credit")),
        Ok(ticket)
    );
    assert_eq!(
        o.reserve(batch, R, 2, 7, || Ok(()), || panic!("next credit")),
        Err(OwnerError::Busy)
    );
    let result = o.reserve(batch, R, 3, 8, || Ok(()), || panic!("gap credit"));
    assert_eq!(o.pending(), before);
    assert_eq!(result, Err(OwnerError::NotReady));
}

#[test]
fn d05_owner_reserved_gap_is_not_ready() {
    owner_sequence_gap(false);
}

#[test]
fn d05_owner_done_gap_is_not_ready() {
    owner_sequence_gap(true);
}

#[test]
fn d05_owner_retired_receive_is_stale_while_next_reserved() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    o.send(S, 2, b"y", 2, || Ok(())).unwrap();
    let batch = o.start_batch(3).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 4, || Ok(()), || Ok(())).unwrap();
    o.finish_copy(batch, first, 5, |_| Ok(())).unwrap();
    o.ack(batch, R, 1, 6, || Ok(()), || Ok(())).unwrap();
    let second = o.reserve(batch, R, 2, 7, || Ok(()), || Ok(())).unwrap();
    let result = o.reserve(batch, R, 1, 8, || Ok(()), || panic!("old credit"));
    assert_eq!(o.pending(), 1);
    assert_eq!(
        o.reserve(batch, R, 2, 9, || Ok(()), || panic!("repeat credit")),
        Ok(second)
    );
    assert_eq!(result, Err(OwnerError::Stale));
}

#[test]
fn d05_owner_inflight_gap_still_requires_holder_authorization() {
    let mut o = Box::new(Owner::bind(1, 1, EP, S, |_, _| Ok(())).unwrap());
    o.send(S, 1, b"x", 1, || Ok(())).unwrap();
    let batch = o.start_batch(2).unwrap().unwrap();
    let first = o.reserve(batch, R, 1, 3, || Ok(()), || Ok(())).unwrap();
    let wrong = o.reserve(batch, S, 3, 4, || Ok(()), || panic!("wrong holder"));
    let denied = o.reserve(
        batch,
        R,
        3,
        4,
        || Err(OwnerError::Denied),
        || panic!("denied credit"),
    );
    assert_eq!(o.pending(), 1);
    assert_eq!(
        o.reserve(batch, R, 1, 5, || Ok(()), || panic!("repeat credit")),
        Ok(first)
    );
    assert_eq!(wrong, Err(OwnerError::Denied));
    assert_eq!(denied, Err(OwnerError::Denied));
}
