use cyxia_prototype::domains::{Error, ObjectKey, tasks::*};
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}
#[derive(Default)]
struct Backend {
    deny: bool,
    fail_notify: bool,
    notices: Vec<ObjectKey>,
}
impl<const B: usize> IpcBackend<B> for Backend {
    fn authorize(&mut self, _: ObjectKey, _: ObjectKey, _: IpcOperation) -> Result<(), Error> {
        if self.deny { Err(Error::Auth) } else { Ok(()) }
    }
    fn notify(&mut self, _: ObjectKey, endpoint: ObjectKey) -> Result<(), Error> {
        if self.fail_notify {
            return Err(Error::Busy);
        }
        self.notices.push(endpoint);
        Ok(())
    }
    fn deliver(&mut self, _: ObjectKey, _: ObjectKey, _: &Message<B>) -> Result<(), Error> {
        panic!("v3 must never use the legacy direct delivery path")
    }
}
fn enqueue(q: &mut IpcV3<8>, ep: ObjectKey, seq: u64, bytes: &[u8], b: &mut Backend) {
    let g = q.reserve_send(key(2), ep, seq, 0, b).unwrap();
    q.send_reserved(g, seq, bytes, 0, b).unwrap();
}
#[test]
fn actual_fifo_copy_fault_and_lost_return_never_dequeue_twice() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    assert_eq!(
        q.prepare(key(1), ep, 1, 552, 0, &mut b, || panic!(
            "empty head reserved credit"
        )),
        Err(Error::Again)
    );
    enqueue(&mut q, ep, 1, b"first", &mut b);
    enqueue(&mut q, ep, 2, b"second", &mut b);
    assert_eq!(
        q.prepare(key(1), ep, 2, 552, 0, &mut b, || panic!("sequence gap")),
        Err(Error::Again)
    );
    assert_eq!(
        q.prepare(key(3), ep, 1, 552, 0, &mut b, || panic!("wrong holder")),
        Err(Error::Auth)
    );
    assert_eq!(
        q.prepare(key(1), ep, 1, 551, 0, &mut b, || panic!("short output")),
        Err(Error::Range)
    );
    assert_eq!(
        q.prepare(key(1), ep, 1, 552, 0, &mut b, || Err(Error::Capacity)),
        Err(Error::Capacity)
    );
    let ticket = q
        .prepare(key(1), ep, 1, 552, 0, &mut b, || Ok(7))
        .unwrap()
        .ticket();
    let mut frame = [0; 552];
    let first_copy = q.stage(ticket, &mut frame, &mut b).unwrap();
    let length = first_copy.len();
    assert_eq!(q.stage(ticket, &mut [0; 552], &mut b), Err(Error::Busy));
    assert_eq!(length, 45);
    assert_eq!(&frame[40..45], b"first");
    assert_eq!(u64::from_le_bytes(frame[0..8].try_into().unwrap()), 2);
    assert_eq!(
        u64::from_le_bytes(frame[24..32].try_into().unwrap()),
        ep.generation
    );
    assert_eq!(
        q.commit_copied(first_copy, length - 1, 0, &mut b),
        Err(Error::Range)
    );
    assert_eq!(q.stats(ep).unwrap().depth, 2);
    assert_eq!(
        q.ack(key(1), ep, 1, &mut b, |_| panic!("not DONE")),
        Err(Error::Busy)
    );
    assert_eq!(
        q.prepare(key(1), ep, 1, 552, 0, &mut b, || panic!("duplicate credit")),
        Ok(ReceivePrepared::Existing(ticket))
    );
    b.deny = true;
    assert_eq!(
        q.commit_copied(first_copy, length, 0, &mut b),
        Err(Error::Auth)
    );
    b.deny = false;
    q.abort_copy(first_copy).unwrap();
    assert_eq!(q.abort_copy(first_copy), Err(Error::Stale));
    let mut retry = [0; 552];
    let second_copy = q.stage(ticket, &mut retry, &mut b).unwrap();
    assert_ne!(first_copy, second_copy);
    assert_eq!(retry, frame);
    assert_eq!(
        q.commit_copied(first_copy, length, 0, &mut b),
        Err(Error::Stale)
    );
    assert_eq!(q.commit_copied(second_copy, length, 0, &mut b), Ok(length));
    // A lost return replays the retained DONE bytes under a new lease.
    let replay = q.stage(ticket, &mut retry, &mut b).unwrap();
    assert_eq!(retry, frame);
    assert_eq!(
        q.ack(key(1), ep, 1, &mut b, |_| panic!("copy still active")),
        Err(Error::Busy)
    );
    assert_eq!(q.commit_copied(replay, length, 0, &mut b), Ok(length));
    assert_eq!(
        q.commit_copied(replay, length, 0, &mut b),
        Err(Error::Stale)
    );
    assert_eq!(q.stats(ep).unwrap().depth, 1);
    assert_eq!(
        q.prepare(key(1), ep, 2, 552, 0, &mut b, || panic!("unacked")),
        Err(Error::Busy)
    );
    assert_eq!(
        q.ack(key(1), ep, 1, &mut b, |_| Err(Error::Busy)),
        Err(Error::Busy)
    );
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    q.ack(key(1), ep, 1, &mut b, |_| panic!("duplicate release"))
        .unwrap();
    assert_eq!(
        q.prepare(key(1), ep, 1, 552, 0, &mut b, || panic!("old seq")),
        Err(Error::Stale)
    );
    let second = q
        .prepare(key(1), ep, 2, 552, 0, &mut b, || Ok(8))
        .unwrap()
        .ticket();
    let copy = q.stage(second, &mut retry, &mut b).unwrap();
    assert_eq!(copy.len(), 46);
    assert_eq!(&retry[40..46], b"second");
    q.commit_copied(copy, 46, 0, &mut b).unwrap();
    q.ack(key(1), ep, 2, &mut b, |credit| {
        assert_eq!(credit, 8);
        Ok(())
    })
    .unwrap();
    assert_eq!(q.stats(ep).unwrap().delivered, 2);
}
#[test]
fn closed_holder_cannot_erase_reserved_or_done_custody() {
    for done in [false, true] {
        let mut q = Box::new(IpcV3::<8>::new());
        let mut b = Backend::default();
        let ep = q.open(key(1)).unwrap();
        enqueue(&mut q, ep, 1, b"x", &mut b);
        let t = q
            .prepare(key(1), ep, 1, 552, 0, &mut b, || Ok(9))
            .unwrap()
            .ticket();
        let copy = q.stage(t, &mut [0; 552], &mut b).unwrap();
        if done {
            q.commit_copied(copy, 41, 0, &mut b).unwrap();
        }
        let active = if done {
            q.stage(t, &mut [0; 552], &mut b).unwrap()
        } else {
            copy
        };
        q.close_admission(key(1), ep).unwrap();
        assert_eq!(q.stage(t, &mut [0; 552], &mut b), Err(Error::Stale));
        assert_eq!(q.reserve_send(key(2), ep, 2, 0, &mut b), Err(Error::Stale));
        assert_eq!(q.close_empty(key(1), ep, &mut b), Err(Error::Busy));
        assert_eq!(
            q.retire_closed(ep, false, true, |_| panic!("not stopped")),
            Err(Error::Busy)
        );
        assert_eq!(
            q.retire_closed(ep, true, true, |_| panic!("copy not joined")),
            Err(Error::Busy)
        );
        assert_eq!(q.commit_copied(active, 41, 0, &mut b), Err(Error::Stale));
        q.abort_copy(active).unwrap();
        if done {
            assert_eq!(
                q.retire_closed(ep, true, false, |_| panic!("not audited")),
                Err(Error::Busy)
            );
        }
        q.retire_closed(ep, true, done, |credit| {
            assert_eq!(credit, 9);
            Ok(())
        })
        .unwrap();
        assert_eq!(q.stats(ep).unwrap().depth, usize::from(!done));
        if done {
            q.close_empty(key(1), ep, &mut b).unwrap();
            let next = q.open(key(3)).unwrap();
            assert_eq!(next.id, ep.id);
            assert_ne!(next.generation, ep.generation);
            assert_eq!(q.stage(t, &mut [0; 552], &mut b), Err(Error::Stale));
        } else {
            assert_eq!(q.close_empty(key(1), ep, &mut b), Err(Error::Busy));
        }
    }
}

fn assert_active_sequence_gap(done: bool) {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    enqueue(&mut q, ep, 1, b"x", &mut b);
    enqueue(&mut q, ep, 2, b"y", &mut b);
    let ticket = q
        .prepare(key(1), ep, 1, 552, 0, &mut b, || Ok(7))
        .unwrap()
        .ticket();
    if done {
        let lease = q.stage(ticket, &mut [0; 552], &mut b).unwrap();
        q.commit_copied(lease, 41, 0, &mut b).unwrap();
    }
    let before = q.stats(ep).unwrap();
    assert_eq!(
        q.prepare(key(1), ep, 1, 552, 0, &mut b, || panic!("repeat credit")),
        Ok(ReceivePrepared::Existing(ticket))
    );
    assert_eq!(
        q.prepare(key(1), ep, 2, 552, 0, &mut b, || panic!("next credit")),
        Err(Error::Busy)
    );
    let result = q.prepare(key(1), ep, 3, 552, 0, &mut b, || panic!("gap credit"));
    assert_eq!(q.stats(ep).unwrap(), before);
    assert_eq!(result, Err(Error::Again));
}

#[test]
fn gap_while_reserved_should_again() {
    assert_active_sequence_gap(false);
}

#[test]
fn gap_while_done_should_again() {
    assert_active_sequence_gap(true);
}

fn commit_head(
    q: &mut IpcV3<8>,
    ep: ObjectKey,
    holder: ObjectKey,
    seq: u64,
    credit: u64,
    b: &mut Backend,
) -> u8 {
    let ticket = q
        .prepare(holder, ep, seq, 552, 0, b, || Ok(credit))
        .unwrap()
        .ticket();
    let mut frame = [0; 552];
    let lease = q.stage(ticket, &mut frame, b).unwrap();
    q.commit_copied(lease, lease.len(), 0, b).unwrap();
    frame[40]
}

#[test]
fn ack_rearms_only_after_tail_is_admissible() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    enqueue(&mut q, ep, 1, b"a", &mut b);
    enqueue(&mut q, ep, 2, b"b", &mut b);
    assert_eq!(b.notices, [ep]);
    b.notices.clear();
    assert_eq!(commit_head(&mut q, ep, key(1), 1, 7, &mut b), b'a');
    // Consume any premature edge while the next sequence is still Busy.
    let premature = b.notices.len();
    b.notices.clear();
    assert_eq!(
        q.prepare(key(1), ep, 2, 552, 0, &mut b, || panic!("not admitted")),
        Err(Error::Busy)
    );
    assert_eq!(
        q.ack(key(3), ep, 1, &mut b, |_| panic!("wrong holder")),
        Err(Error::Auth)
    );
    assert_eq!(
        q.ack(key(1), ep, 1, &mut b, |_| Err(Error::Busy)),
        Err(Error::Busy)
    );
    assert!(b.notices.is_empty());
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        b.notices,
        [ep],
        "ACK made the tail admissible but no wake reached the consumer"
    );
    assert_eq!(
        premature, 0,
        "do not notify a tail at copy commit while it is still Busy"
    );
    q.ack(key(1), ep, 1, &mut b, |_| panic!("duplicate release"))
        .unwrap();
    assert_eq!(b.notices, [ep]);
    b.notices.clear();
    assert_eq!(commit_head(&mut q, ep, key(1), 2, 8, &mut b), b'b');
    q.ack(key(1), ep, 2, &mut b, |credit| {
        assert_eq!(credit, 8);
        Ok(())
    })
    .unwrap();
    assert!(b.notices.is_empty());
    assert_eq!(q.stats(ep).unwrap().depth, 0);
    assert_eq!(q.stats(ep).unwrap().delivered, 2);
}

#[test]
fn ack_rearms_when_new_send_woke_receiver_during_done() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    enqueue(&mut q, ep, 1, b"a", &mut b);
    assert_eq!(commit_head(&mut q, ep, key(1), 1, 7, &mut b), b'a');
    b.notices.clear();
    enqueue(&mut q, ep, 2, b"b", &mut b);
    assert_eq!(b.notices, [ep]);
    b.notices.clear();
    assert_eq!(
        q.prepare(key(1), ep, 2, 552, 0, &mut b, || panic!("not admitted")),
        Err(Error::Busy)
    );
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        b.notices,
        [ep],
        "send edge was consumed while DONE; ACK must enable a new opportunity"
    );
    assert_eq!(q.stats(ep).unwrap().depth, 1);
    assert_eq!(commit_head(&mut q, ep, key(1), 2, 8, &mut b), b'b');
    q.ack(key(1), ep, 2, &mut b, |_| Ok(())).unwrap();
    assert_eq!(q.stats(ep).unwrap().delivered, 2);
}

#[test]
fn failed_ack_notification_is_not_a_failed_ack() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    enqueue(&mut q, ep, 1, b"a", &mut b);
    enqueue(&mut q, ep, 2, b"b", &mut b);
    assert_eq!(commit_head(&mut q, ep, key(1), 1, 7, &mut b), b'a');
    let before = q.stats(ep).unwrap();
    b.fail_notify = true;
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    let after = q.stats(ep).unwrap();
    assert_eq!(after.depth, 1);
    assert_eq!(after.delivered, 1);
    assert_eq!(
        after.notification_failures,
        before.notification_failures + 1
    );
    q.ack(key(1), ep, 1, &mut b, |_| panic!("duplicate release"))
        .unwrap();
    assert_eq!(q.stats(ep).unwrap(), after);
}

#[test]
fn independent_flush_retries_each_pending_open_ready_endpoint_once() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let a = q.open(key(1)).unwrap();
    let peer = q.open(key(2)).unwrap();
    let closed = q.open(key(3)).unwrap();
    b.fail_notify = true;
    enqueue(&mut q, a, 1, b"a", &mut b);
    enqueue(&mut q, peer, 1, b"b", &mut b);
    enqueue(&mut q, closed, 1, b"c", &mut b);
    q.close_admission(key(3), closed).unwrap();
    for n in 1..=32 {
        q.flush_notifications(&mut b);
        assert_eq!(q.stats(a).unwrap().notification_failures, 1 + n);
        assert_eq!(q.stats(peer).unwrap().notification_failures, 1 + n);
        assert_eq!(q.stats(closed).unwrap().notification_failures, 1);
        assert!(b.notices.is_empty());
    }
    b.fail_notify = false;
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, [a, peer]);
    for _ in 0..32 {
        q.flush_notifications(&mut b);
    }
    assert_eq!(b.notices, [a, peer]);
    for ep in [a, peer, closed] {
        assert_eq!(q.stats(ep).unwrap().depth, 1);
        assert_eq!(q.stats(ep).unwrap().delivered, 0);
    }
    assert_eq!(commit_head(&mut q, a, key(1), 1, 7, &mut b), b'a');
    q.ack(key(1), a, 1, &mut b, |_| Ok(())).unwrap();
    assert_eq!(commit_head(&mut q, peer, key(2), 1, 8, &mut b), b'b');
    q.ack(key(2), peer, 1, &mut b, |_| Ok(())).unwrap();
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, [a, peer]);
    assert_eq!(q.stats(closed).unwrap().depth, 1);
}

#[test]
fn flush_after_ack_failure_never_releases_or_dequeues_and_skips_active_receive() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    b.fail_notify = true;
    enqueue(&mut q, ep, 1, b"a", &mut b);
    enqueue(&mut q, ep, 2, b"b", &mut b);
    let ticket = q
        .prepare(key(1), ep, 1, 552, 0, &mut b, || Ok(7))
        .unwrap()
        .ticket();
    let before = q.stats(ep).unwrap();
    b.fail_notify = false;
    q.flush_notifications(&mut b);
    assert_eq!(q.stats(ep).unwrap(), before);
    let lease = q.stage(ticket, &mut [0; 552], &mut b).unwrap();
    q.commit_copied(lease, lease.len(), 0, &mut b).unwrap();
    q.flush_notifications(&mut b);
    assert!(b.notices.is_empty());
    b.fail_notify = true;
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    let after = q.stats(ep).unwrap();
    assert_eq!(after.depth, 1);
    assert_eq!(after.delivered, 1);
    b.fail_notify = false;
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, [ep]);
    assert_eq!(q.stats(ep).unwrap().delivered, 1);
    q.ack(key(1), ep, 1, &mut b, |_| panic!("duplicate release"))
        .unwrap();
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, [ep]);
    assert_eq!(commit_head(&mut q, ep, key(1), 2, 8, &mut b), b'b');
    q.ack(key(1), ep, 2, &mut b, |credit| {
        assert_eq!(credit, 8);
        Ok(())
    })
    .unwrap();
    q.flush_notifications(&mut b);
    assert_eq!(q.stats(ep).unwrap().depth, 0);
    assert_eq!(q.stats(ep).unwrap().delivered, 2);
    assert_eq!(b.notices, [ep]);
}

#[test]
fn bounded_flush_covers_full_endpoint_table() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let mut endpoints = Vec::new();
    b.fail_notify = true;
    for id in 1..=32 {
        let ep = q.open(key(id)).unwrap();
        enqueue(&mut q, ep, 1, b"x", &mut b);
        endpoints.push(ep);
    }
    assert_eq!(q.open(key(33)), Err(Error::Capacity));
    q.flush_notifications(&mut b);
    for &ep in &endpoints {
        let stats = q.stats(ep).unwrap();
        assert_eq!(stats.notification_failures, 2);
        assert_eq!(stats.depth, 1);
        assert_eq!(stats.delivered, 0);
    }
    b.fail_notify = false;
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, endpoints);
    q.flush_notifications(&mut b);
    assert_eq!(b.notices, endpoints);
}

#[test]
fn drained_failed_wake_does_not_follow_reused_endpoint_generation() {
    let mut q = Box::new(IpcV3::<8>::new());
    let mut b = Backend::default();
    let ep = q.open(key(1)).unwrap();
    b.fail_notify = true;
    enqueue(&mut q, ep, 1, b"a", &mut b);
    assert_eq!(commit_head(&mut q, ep, key(1), 1, 7, &mut b), b'a');
    q.ack(key(1), ep, 1, &mut b, |credit| {
        assert_eq!(credit, 7);
        Ok(())
    })
    .unwrap();
    b.fail_notify = false;
    q.flush_notifications(&mut b);
    assert!(b.notices.is_empty());
    q.close_admission(key(1), ep).unwrap();
    q.close_empty(key(1), ep, &mut b).unwrap();
    let new = q.open(key(3)).unwrap();
    assert_eq!(new.id, ep.id);
    assert_ne!(new.generation, ep.generation);
    q.flush_notifications(&mut b);
    assert!(b.notices.is_empty());
    assert_eq!(
        q.ack(key(1), ep, 1, &mut b, |_| panic!("stale release")),
        Err(Error::Stale)
    );
    enqueue(&mut q, new, 1, b"b", &mut b);
    assert_eq!(b.notices, [new]);
}
