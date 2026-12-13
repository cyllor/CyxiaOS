//! Exercise the actual anonymous IPC endpoints, independent of guest memory.
use super::owner;
use cyxia_posix::{
    Errno,
    unix::{Handle, Introduction, Ready, UnixSockets},
};

const BROWSER: u32 = owner::PID as u32;
const A: u32 = owner::GRAPHICS as u32;
const B: u32 = owner::RENDERER as u32;
const C: u32 = owner::NETWORK as u32;

fn grants(pool: &mut UnixSockets) -> [Introduction; 2] {
    let [local, remote] = pool.socketpair(BROWSER).unwrap();
    let first = Introduction {
        from: BROWSER,
        actor: A,
        peer: B,
        stream: local,
        memory: 0x321,
        description: 0x457,
        side: 0,
    };
    [
        first,
        Introduction {
            actor: B,
            peer: A,
            stream: remote,
            side: 1,
            ..first
        },
    ]
}

fn accept(pool: &mut UnixSockets, grant: Introduction) -> core::result::Result<(), Errno> {
    pool.accept_introduction(
        grant.from,
        grant.actor,
        grant.stream,
        grant.memory,
        grant.description,
    )
}

#[test]
fn both_grants_must_be_accepted_before_an_introduced_channel_becomes_writable() {
    let mut pool = UnixSockets::new();
    let baseline = pool.capacity();
    for first in [0, 1] {
        let both = grants(&mut pool);
        let (a, b) = (both[first], both[first ^ 1]);
        pool.check_introduction(a).unwrap();
        pool.check_introduction(a).unwrap();
        assert!(!pool.introduced(BROWSER, a.stream));
        assert!(accept(&mut pool, a).is_err());
        pool.offer_introduction(a).unwrap();
        assert!(pool.introduced(BROWSER, a.stream));
        assert!(!pool.introduced(BROWSER, b.stream));
        assert!(!pool.introduced(a.actor, a.stream));
        assert!(pool.offer_introduction(a).is_err());
        for h in [a.stream, b.stream] {
            assert!(pool.write(BROWSER, h, b"unbound").is_err());
            assert!(pool.shutdown(BROWSER, h, 2).is_err());
            assert!(pool.share_pair_for_exec(BROWSER, h, C).is_err());
            assert!(pool.share_broker(BROWSER, h, C).is_err());
        }
        accept(&mut pool, a).unwrap();
        assert!(accept(&mut pool, a).is_err());
        for _ in 0..2 {
            assert_eq!(
                pool.introduction_peer(BROWSER, a.actor, a.stream),
                Err(Errno::Again)
            );
            assert_eq!(pool.poll(a.actor, a.stream), Ok(Ready::default()));
            assert_eq!(pool.write(a.actor, a.stream, b"pending"), Err(Errno::Again));
            assert_eq!(pool.read(a.actor, a.stream, &mut [0; 8]), Err(Errno::Again));
            assert_eq!(
                pool.require_write_room(a.actor, a.stream, 3),
                Err(Errno::Again)
            );
            assert_eq!(pool.shutdown(a.actor, a.stream, 2), Err(Errno::Again));
            if !pool.introduced(BROWSER, b.stream) {
                pool.offer_introduction(b).unwrap();
            }
        }
        pool.clear_wakes();
        accept(&mut pool, b).unwrap();
        for (sender, receiver) in [(a, b), (b, a)] {
            let h = sender.stream;
            assert!(pool.poll(sender.actor, h).unwrap().writable);
            assert_ne!(pool.wake_mask(sender.actor, h).unwrap() & 4, 0);
            assert_eq!(
                pool.introduction_peer(BROWSER, sender.actor, h),
                Ok((receiver.actor, receiver.stream))
            );
            assert!(pool.introduction_peer(BROWSER, receiver.actor, h).is_err());
            assert!(pool.introduction_peer(C, sender.actor, h).is_err());
            assert!(pool.write(BROWSER, h, b"backend").is_err());
            assert!(pool.write(C, h, b"third party").is_err());
            assert!(pool.mojo_peer(BROWSER, sender.actor, h).is_err());
            assert!(pool.broker_peer(BROWSER, sender.actor, h).is_err());
            assert!(
                pool.forward_pair_for_fork(BROWSER, sender.actor, h, C)
                    .is_err()
            );
            assert_eq!(pool.write(sender.actor, h, b"ok"), Ok(2));
            let mut buf = [0; 8];
            assert_eq!(pool.read(receiver.actor, receiver.stream, &mut buf), Ok(2));
            assert_eq!(&buf[..2], b"ok");
        }
        pool.write(a.actor, a.stream, b"last").unwrap();
        pool.close(a.actor, a.stream).unwrap();
        assert_eq!(
            pool.introduction_peer(BROWSER, b.actor, b.stream),
            Err(Errno::Notconn)
        );
        assert!(pool.poll(b.actor, b.stream).unwrap().hangup);
        assert_eq!(pool.write(b.actor, b.stream, b"closed"), Err(Errno::Pipe));
        let mut data = [0; 4];
        assert_eq!(pool.read(b.actor, b.stream, &mut data), Ok(4));
        assert_eq!(&data, b"last");
        assert_eq!(pool.read(b.actor, b.stream, &mut data), Ok(0));
        pool.close_owner(b.actor);
        pool.close_owner(BROWSER);
        assert_eq!(pool.capacity(), baseline);
        assert!(!pool.introduced(BROWSER, b.stream));
        assert!(accept(&mut pool, b).is_err());
    }
}

#[test]
fn abandoned_peer_wakes_the_pending_recipient_and_releases_both_slots() {
    let mut pool = UnixSockets::new();
    let baseline = pool.capacity();
    for offered in [false, true] {
        let [a, b] = grants(&mut pool);
        pool.offer_introduction(a).unwrap();
        accept(&mut pool, a).unwrap();
        if offered {
            pool.offer_introduction(b).unwrap();
        }
        assert_eq!(pool.poll(A, a.stream), Ok(Ready::default()));
        pool.clear_wakes();
        // The second ticket is either never sent or discarded by the
        // queue's final reference. Neither case can leave A asleep.
        pool.close(BROWSER, b.stream).unwrap();
        assert!(pool.poll(A, a.stream).unwrap().hangup);
        assert_ne!(pool.wake_mask(A, a.stream).unwrap() & 0x10, 0);
        assert_eq!(pool.write(A, a.stream, b"closed"), Err(Errno::Pipe));
        assert_eq!(pool.read(A, a.stream, &mut [0; 1]), Ok(0));
        assert!(pool.offer_introduction(b).is_err());
        assert!(accept(&mut pool, b).is_err());
        assert_eq!(
            pool.introduction_peer(BROWSER, A, a.stream),
            Err(Errno::Notconn)
        );
        pool.close(A, a.stream).unwrap();
        pool.close(BROWSER, a.stream).unwrap();
        assert_eq!(pool.capacity(), baseline);
    }
}

#[test]
fn introduction_rejects_wrong_generation_memory_side_and_already_used_endpoints() {
    let mut pool = UnixSockets::new();
    let baseline = pool.capacity();
    let [a, b] = grants(&mut pool);
    for bad in [
        Introduction { from: 0, ..a },
        Introduction { from: C, ..a },
        Introduction { peer: 0, ..a },
        Introduction { actor: 0, ..a },
        Introduction {
            actor: BROWSER,
            ..a
        },
        Introduction { peer: BROWSER, ..a },
        Introduction { peer: A, ..a },
        Introduction { memory: 0, ..a },
        Introduction {
            description: 0,
            ..a
        },
        Introduction { side: 1, ..a },
        Introduction { side: 2, ..a },
        Introduction {
            stream: Handle::from_raw(a.stream.raw() + 256),
            ..a
        },
    ] {
        assert!(pool.offer_introduction(bad).is_err());
        assert!(!pool.introduced(BROWSER, a.stream));
    }
    pool.offer_introduction(a).unwrap();
    let [c, _] = grants(&mut pool);
    for bad in [
        c,
        Introduction { memory: 0x999, ..c },
        Introduction {
            description: 0x888,
            ..c
        },
        Introduction { memory: 0x999, ..b },
        Introduction {
            description: 0x888,
            ..b
        },
        Introduction { actor: C, ..b },
        Introduction { peer: C, ..b },
        Introduction { side: 0, ..b },
        Introduction {
            stream: c.stream,
            ..b
        },
    ] {
        assert!(pool.offer_introduction(bad).is_err());
    }
    pool.offer_introduction(b).unwrap();
    for bad in [
        Introduction { from: C, ..a },
        Introduction { actor: C, ..a },
        Introduction { memory: 0x999, ..a },
        Introduction {
            description: 0x888,
            ..a
        },
        Introduction {
            stream: c.stream,
            ..a
        },
        Introduction { actor: B, ..a },
    ] {
        assert!(accept(&mut pool, bad).is_err());
    }
    accept(&mut pool, a).unwrap();
    pool.close_owner(A);
    assert!(accept(&mut pool, b).is_err());
    assert!(pool.offer_introduction(a).is_err());
    pool.close_owner(BROWSER);
    assert_eq!(pool.capacity(), baseline);

    let [one, two] = grants(&mut pool);
    assert!(pool.offer_introduction(a).is_err());
    pool.write(BROWSER, one.stream, b"sent").unwrap();
    assert!(pool.offer_introduction(two).is_err());
    pool.read(BROWSER, two.stream, &mut [0; 4]).unwrap();
    assert!(pool.offer_introduction(one).is_err());
    pool.close_owner(BROWSER);
    let [one, two] = grants(&mut pool);
    pool.share_pair_for_exec(BROWSER, two.stream, C).unwrap();
    assert!(pool.offer_introduction(one).is_err());
    pool.close(C, two.stream).unwrap();
    assert!(pool.offer_introduction(one).is_err());
    pool.close_owner(BROWSER);
    let [one, two] = grants(&mut pool);
    pool.shutdown(BROWSER, one.stream, 0).unwrap();
    assert!(pool.offer_introduction(two).is_err());
    pool.close_owner(BROWSER);
    assert_eq!(pool.capacity(), baseline);
}
