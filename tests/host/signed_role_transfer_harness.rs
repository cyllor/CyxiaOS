#[path = "../../kernel/src/arch/aarch64/production/signed_resident/role_transfer.rs"]
mod role_transfer;

use role_transfer::{Boundary, Transfer};

const READY: Boundary = Boundary {
    stopped: true,
    trap_active: false,
    service_pending: false,
    unsettled: false,
};

#[test]
fn all_directed_routes_require_exact_receipts() {
    static SLOT: Transfer<String, Box<usize>> = Transfer::new();
    let mut generation = 0;
    for source in 0..4 {
        for target in 0..4 {
            if source == target {
                continue;
            }
            let ticket = SLOT
                .offer(source, target, 19, READY, "payload".into())
                .unwrap();
            generation += 1;
            assert_eq!(ticket.generation(), generation);
            assert_eq!(
                (ticket.source(), ticket.target(), ticket.epoch()),
                (source, target, 19)
            );
            assert!(!SLOT.idle());
            assert_eq!(SLOT.pending(source, 19), None);
            assert_eq!(SLOT.pending(target, 20), None);
            assert_eq!(SLOT.pending(target, 19), Some(ticket));
            assert_eq!(SLOT.claim(source, 19, ticket), None);
            assert_eq!(SLOT.claim(target, 20, ticket), None);
            assert_eq!(SLOT.claim(target, 19, ticket).unwrap(), "payload");
            assert!(SLOT.claimed(ticket));
            assert_eq!(SLOT.claim(target, 19, ticket), None);
            assert_eq!(SLOT.withdraw(source, 19, ticket), None);
            assert_eq!(SLOT.take(source, 19, ticket), None);
            let reply = SLOT
                .complete(target, 19, ticket, false, Box::new(123))
                .unwrap_err();
            let reply = SLOT.complete(source, 19, ticket, true, reply).unwrap_err();
            let reply = SLOT.complete(target, 20, ticket, true, reply).unwrap_err();
            assert!(!SLOT.stopped(ticket));
            assert!(!SLOT.idle());
            SLOT.complete(target, 19, ticket, true, reply).unwrap();
            assert!(SLOT.stopped(ticket));
            assert!(SLOT.claimed(ticket));
            assert!(
                SLOT.complete(target, 19, ticket, true, Box::new(321))
                    .is_err()
            );
            assert!(!SLOT.idle());
            assert_eq!(SLOT.take(target, 19, ticket), None);
            assert_eq!(SLOT.take(source, 20, ticket), None);
            assert_eq!(SLOT.take(source, 19, ticket), Some(Box::new(123)));
            assert_eq!(SLOT.take(source, 19, ticket), None);
            assert!(SLOT.idle());
        }
    }
    assert_eq!(generation, 12);
}

#[test]
fn refusal_preserves_ownership_and_generation() {
    static SLOT: Transfer<String, String> = Transfer::new();
    let mut value = String::from("resident");
    for boundary in [
        Boundary {
            stopped: false,
            ..READY
        },
        Boundary {
            trap_active: true,
            ..READY
        },
        Boundary {
            service_pending: true,
            ..READY
        },
        Boundary {
            unsettled: true,
            ..READY
        },
    ] {
        value = SLOT.offer(1, 3, 21, boundary, value).unwrap_err();
        assert!(SLOT.idle());
    }
    for (source, target, epoch) in [(1, 1, 21), (4, 0, 21), (0, usize::MAX, 21), (1, 3, 0)] {
        value = SLOT.offer(source, target, epoch, READY, value).unwrap_err();
        assert!(SLOT.idle());
    }
    let t = SLOT.offer(1, 3, 21, READY, value).unwrap();
    assert_eq!(t.generation(), 1);
    assert_eq!(SLOT.withdraw(3, 21, t), None);
    assert_eq!(SLOT.withdraw(1, 22, t), None);
    assert!(!SLOT.claimed(t));
    assert!(!SLOT.stopped(t));
    let response = SLOT
        .complete(3, 21, t, true, "premature".into())
        .unwrap_err();
    assert_eq!(response, "premature");
    value = SLOT.withdraw(1, 21, t).unwrap();
    assert_eq!(value, "resident");
    assert_eq!(SLOT.withdraw(1, 21, t), None);
    assert_eq!(SLOT.claim(3, 21, t), None);
    assert_eq!(SLOT.offer(1, 3, 20, READY, value).unwrap_err(), "resident");
}

#[test]
fn stale_generation_and_other_roles_never_alias() {
    static A: Transfer<u32, u32> = Transfer::new();
    static B: Transfer<u32, u32> = Transfer::new();
    let stale = A.offer(0, 2, 7, READY, 1).unwrap();
    let other = B.offer(0, 2, 7, READY, 2).unwrap();
    assert_ne!(stale, other);
    assert_eq!(A.claim(2, 7, other), None);
    assert_eq!(B.withdraw(0, 7, stale), None);
    assert_eq!(A.withdraw(0, 7, stale), Some(1));
    let next = A.offer(0, 2, 7, READY, 3).unwrap();
    assert_eq!(A.claim(2, 7, stale), None);
    assert_eq!(A.withdraw(0, 7, stale), None);
    assert_eq!(A.offer(0, 1, 8, READY, 4), Err(4));
    assert_eq!(A.claim(2, 7, next), Some(3));
    assert_eq!(B.claim(2, 7, other), Some(2));
    assert_eq!(B.complete(2, 7, stale, true, 9), Err(9));
    assert_eq!(A.complete(2, 7, stale, true, 9), Err(9));
    assert!(!A.claimed(stale));
    assert_eq!(A.offer(0, 1, 8, READY, 4), Err(4));
    A.complete(2, 7, next, true, 31).unwrap();
    B.complete(2, 7, other, true, 32).unwrap();
    assert!(!A.stopped(stale));
    assert!(!B.stopped(stale));
    assert_eq!(B.take(0, 7, stale), None);
    assert_eq!(A.take(0, 7, stale), None);
    assert_eq!(A.offer(0, 1, 8, READY, 4), Err(4));
    assert_eq!(A.take(0, 7, next), Some(31));
    assert_eq!(B.take(0, 7, other), Some(32));
    let renewed = A.offer(0, 2, 8, READY, 44).unwrap();
    assert_eq!(A.pending(2, 7), None);
    assert_eq!(A.claim(2, 8, next), None);
    assert_eq!(A.withdraw(0, 8, renewed), Some(44));
}

use std::sync::Barrier;
use std::thread;

fn race<T: Send>(a: impl FnOnce() -> T + Send, b: impl FnOnce() -> T) -> (T, T) {
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            barrier.wait();
            a()
        });
        barrier.wait();
        let local = b();
        (peer.join().unwrap(), local)
    })
}

#[test]
fn cross_cpu_claim_or_withdraw() {
    static SLOT: Transfer<Box<[u64; 8]>, Box<[u64; 8]>> = Transfer::new();
    for sequence in 1..=256 {
        let request = Box::new([sequence; 8]);
        let ticket = SLOT.offer(0, 1, 42, READY, request).unwrap();
        let (claimed, withdrawn) = race(
            || SLOT.claim(1, 42, ticket),
            || SLOT.withdraw(0, 42, ticket),
        );
        let payload = match (claimed, withdrawn) {
            (Some(value), None) => {
                assert!(SLOT.claimed(ticket) && !SLOT.idle());
                SLOT.complete(1, 42, ticket, true, value).unwrap();
                SLOT.take(0, 42, ticket).unwrap()
            }
            (None, Some(value)) => value,
            _ => panic!("claim and withdrawal must have one winner"),
        };
        assert_eq!(*payload, [sequence; 8]);
        assert!(SLOT.idle());
    }
}

#[test]
fn duplicate_producers_and_consumers_preserve_unique_custody() {
    // Cell is Send but not Sync. Neither side may borrow the shared payload.
    use std::cell::Cell;
    static SLOT: Transfer<Cell<u64>, Cell<u64>> = Transfer::new();
    let (left, right) = race(
        || SLOT.offer(1, 0, 5, READY, Cell::new(10)),
        || SLOT.offer(1, 0, 5, READY, Cell::new(20)),
    );
    let (ticket, refused) = match (left, right) {
        (Ok(t), Err(q)) | (Err(q), Ok(t)) => (t, q),
        _ => panic!("only one publication may win"),
    };
    let (left, right) = race(|| SLOT.claim(0, 5, ticket), || SLOT.claim(0, 5, ticket));
    let request = left.xor(right).unwrap();
    assert_eq!(request.get() + refused.get(), 30);
    let (left, right) = race(
        || SLOT.complete(0, 5, ticket, true, Cell::new(30)),
        || SLOT.complete(0, 5, ticket, true, Cell::new(40)),
    );
    let rejected = left.err().xor(right.err()).unwrap();
    let (left, right) = race(|| SLOT.take(1, 5, ticket), || SLOT.take(1, 5, ticket));
    assert_eq!(left.xor(right).unwrap().get() + rejected.get(), 70);
    assert!(SLOT.idle());
}

#[test]
fn payload_visibility_uses_only_transfer_publication() {
    use std::time::{Duration, Instant};
    static SLOT: Transfer<Box<[u64; 16]>, Box<[u64; 16]>> = Transfer::new();
    const ROUNDS: u64 = 2048;
    // A watchdog bounds the test only. The slot has no timeout transition.
    let deadline = Instant::now() + Duration::from_secs(10);
    let retry = || {
        assert!(Instant::now() < deadline, "no progress");
        thread::yield_now();
    };
    thread::scope(|scope| {
        scope.spawn(|| {
            for sequence in 1..=ROUNDS {
                let ticket = loop {
                    if let Some(ticket) = SLOT.pending(3, sequence) {
                        break ticket;
                    }
                    retry();
                };
                assert_eq!(ticket.generation(), sequence);
                let mut payload = SLOT.claim(3, sequence, ticket).unwrap();
                assert_eq!(*payload, [sequence; 16]);
                payload.fill(!sequence);
                SLOT.complete(3, sequence, ticket, true, payload).unwrap();
            }
        });
        for sequence in 1..=ROUNDS {
            let ticket = SLOT
                .offer(0, 3, sequence, READY, Box::new([sequence; 16]))
                .unwrap();
            let response = loop {
                if let Some(response) = SLOT.take(0, sequence, ticket) {
                    break response;
                }
                retry();
            };
            assert_eq!(*response, [!sequence; 16]);
            assert!(!SLOT.claimed(ticket));
            assert!(!SLOT.stopped(ticket));
            assert!(SLOT.idle());
        }
    });
}

#[test]
fn unconfirmed_target_stop_retains_role_and_refused_reply() {
    static SLOT: Transfer<Box<usize>, Box<usize>> = Transfer::new();
    let ticket = SLOT.offer(1, 0, 8, READY, Box::new(77)).unwrap();
    let peer = thread::spawn(move || {
        let request = SLOT.claim(0, 8, ticket).unwrap();
        SLOT.complete(0, 8, ticket, false, request).unwrap_err()
    });
    let retained = peer.join().unwrap();
    assert!(SLOT.claimed(ticket));
    assert!(!SLOT.stopped(ticket));
    assert!(!SLOT.idle());
    assert_eq!(SLOT.withdraw(1, 8, ticket), None);
    assert_eq!(SLOT.take(1, 8, ticket), None);
    assert_eq!(SLOT.offer(1, 2, 9, READY, Box::new(99)), Err(Box::new(99)));
    assert_eq!(*retained, 77);
    SLOT.complete(0, 8, ticket, true, retained).unwrap();
    assert_eq!(SLOT.take(1, 8, ticket), Some(Box::new(77)));
    assert!(SLOT.idle());
}

#[test]
fn exclusive_phases_share_storage_and_drop_each_payload_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Frame([u8; 2048]);
    impl Drop for Frame {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    static SLOT: Transfer<Frame, Frame> = Transfer::new();
    assert!(core::mem::size_of_val(&SLOT) < 2 * core::mem::size_of::<Frame>());
    let first = SLOT.offer(0, 1, 1, READY, Frame([1; 2048])).ok().unwrap();
    let request = SLOT.claim(1, 1, first).unwrap();
    assert_eq!(request.0[2047], 1);
    drop(request);
    assert!(SLOT.complete(1, 1, first, true, Frame([2; 2048])).is_ok());
    let second = SLOT.offer(0, 1, 1, READY, Frame([3; 2048]));
    assert!(second.is_err());
    drop(second);
    assert_eq!(DROPS.load(Ordering::Relaxed), 2);
    let response = SLOT.take(0, 1, first).unwrap();
    assert_eq!(response.0[2047], 2);
    drop(response);
    let next = SLOT.offer(0, 1, 1, READY, Frame([4; 2048])).ok().unwrap();
    drop(SLOT.withdraw(0, 1, next).unwrap());
    assert_eq!(DROPS.load(Ordering::Relaxed), 4);
}
