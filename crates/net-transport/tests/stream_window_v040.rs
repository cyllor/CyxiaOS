use cyxia_net_transport::connection_pool::{ConnectionKey, ConnectionPool, ConnectionTicket};
use cyxia_net_transport::stream_window::{
    Chunk, ChunkFact, ChunkRef, DrainProgress, Error, Poll, StreamKey, StreamLimits, StreamRef,
    StreamWindow, Submitted, UnknownReceipt,
};

fn connection_key(port: u16) -> ConnectionKey {
    ConnectionKey {
        security_domain: 1,
        subject: 2,
        protocol: 6,
        address: [127, 0, 0, 1],
        port,
        trust_generation: 1,
        authorization_generation: 1,
        network: 1,
    }
}

fn two_tickets() -> (ConnectionTicket, ConnectionTicket) {
    let mut pool: ConnectionPool<2> = ConnectionPool::new();
    (
        pool.acquire(connection_key(40001)).unwrap().ticket,
        pool.acquire(connection_key(40002)).unwrap().ticket,
    )
}

fn identity(request_key: u64, effect_key: u64) -> StreamKey {
    StreamKey {
        request_key,
        effect_key,
    }
}

/// Request-level id unique inside a test window: both stream generation and
/// seq are part of the fixture's request identity.
fn sid(stream: StreamRef, seq: u64) -> u64 {
    (stream.generation() << 32) | seq
}

fn limits(send_credit: u64, recv_credit: u64) -> StreamLimits {
    StreamLimits {
        send_credit,
        recv_credit,
    }
}

fn chunk(digest: u64, len: u64, terminal: bool) -> Chunk {
    Chunk {
        digest,
        len,
        terminal,
    }
}

fn accepted(outcome: Submitted) -> ChunkRef {
    match outcome {
        Submitted::Accepted(reference) => reference,
        Submitted::Duplicate(reference) => {
            panic!("expected a fresh accept, got duplicate {reference:?}")
        }
    }
}

#[test]
fn stream_binds_connection_generation_request_and_effect_key() {
    let (connection_a, connection_b) = two_tickets();
    let mut window: StreamWindow<4, 8> = StreamWindow::new();
    let key = identity(21, 34);

    let first = window.open(connection_a, key, limits(64, 64)).unwrap();
    assert_eq!(first.connection(), connection_a);
    assert_eq!(first.generation(), 1);
    assert_eq!(first.key(), key);
    let second = window.open(connection_a, key, limits(64, 64)).unwrap();
    assert_eq!(second.generation(), 2);
    assert_ne!(first, second);

    let body = chunk(7, 3, false);
    assert_eq!(
        window.submit(
            first,
            connection_b,
            key,
            sid(first, 0),
            0,
            body,
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        window.submit(
            first,
            connection_a,
            identity(21, 35),
            sid(first, 0),
            0,
            body,
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        window.submit(
            first,
            connection_a,
            key,
            sid(first, 1),
            1,
            body,
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );

    let first_ref = accepted(
        window
            .submit(
                first,
                connection_a,
                key,
                sid(first, 0),
                0,
                body,
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(first_ref.seq(), 0);
    assert_eq!(
        window.poll(first).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first_ref,
            digest: 7,
            len: 3,
        })
    );
    assert_eq!(window.poll(second).unwrap(), Poll::Pending { next_seq: 0 });
}

#[test]
fn sequence_is_per_stream_strictly_adjacent_and_duplicate_returns_original_ref() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<4, 8> = StreamWindow::new();
    let key_a = identity(1, 1);
    let key_b = identity(2, 2);
    let stream_a = window.open(connection, key_a, limits(64, 64)).unwrap();
    let stream_b = window.open(connection, key_b, limits(64, 64)).unwrap();

    let a0 = accepted(
        window
            .submit(
                stream_a,
                connection,
                key_a,
                sid(stream_a, 0),
                0,
                chunk(10, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    let _b0 = accepted(
        window
            .submit(
                stream_b,
                connection,
                key_b,
                sid(stream_b, 0),
                0,
                chunk(20, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    let a1 = accepted(
        window
            .submit(
                stream_a,
                connection,
                key_a,
                sid(stream_a, 1),
                1,
                chunk(11, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_ne!(a0, a1);
    assert_eq!(
        window.submit(
            stream_a,
            connection,
            key_a,
            sid(stream_a, 1),
            1,
            chunk(11, 2, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Duplicate(a1))
    );
    assert_eq!(
        window.submit(
            stream_a,
            connection,
            key_a,
            sid(stream_a, 1),
            1,
            chunk(12, 2, false),
            u64::MAX,
            0
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(
            stream_a,
            connection,
            key_a,
            sid(stream_a, 3),
            3,
            chunk(13, 2, false),
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );

    let a2 = accepted(
        window
            .submit(
                stream_a,
                connection,
                key_a,
                sid(stream_a, 2),
                2,
                chunk(12, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(a2.seq(), 2);
    assert!(matches!(window.poll(stream_a).unwrap(), Poll::Chunk(fact) if fact.reference == a0));
    assert!(matches!(window.poll(stream_a).unwrap(), Poll::Chunk(fact) if fact.reference == a1));
    assert!(matches!(window.poll(stream_a).unwrap(), Poll::Chunk(fact) if fact.reference == a2));
}

#[test]
fn slow_consumer_backpressure_is_per_stream_and_credit_never_overruns() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<4, 8> = StreamWindow::new();
    let slow_key = identity(30, 1);
    let fast_key = identity(30, 2);
    let slow = window.open(connection, slow_key, limits(16, 4)).unwrap();
    let fast = window.open(connection, fast_key, limits(16, 4)).unwrap();

    let slow0 = accepted(
        window
            .submit(
                slow,
                connection,
                slow_key,
                sid(slow, 0),
                0,
                chunk(1, 4, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(
        window.submit(
            slow,
            connection,
            slow_key,
            sid(slow, 1),
            1,
            chunk(2, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Credit)
    );
    // Retrying the retained accepted fact is a duplicate, not a new charge.
    assert_eq!(
        window.submit(
            slow,
            connection,
            slow_key,
            sid(slow, 0),
            0,
            chunk(1, 4, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Duplicate(slow0))
    );

    let fast0 = accepted(
        window
            .submit(
                fast,
                connection,
                fast_key,
                sid(fast, 0),
                0,
                chunk(3, 4, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(
        window.poll(fast).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: fast0,
            digest: 3,
            len: 4,
        })
    );
    assert!(matches!(
        window.submit(
            fast,
            connection,
            fast_key,
            sid(fast, 1),
            1,
            chunk(4, 4, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));

    // The slow stream is still full while the other stream made progress.
    assert_eq!(
        window.submit(
            slow,
            connection,
            slow_key,
            sid(slow, 1),
            1,
            chunk(2, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Credit)
    );
    assert_eq!(
        window.poll(slow).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: slow0,
            digest: 1,
            len: 4,
        })
    );
    assert!(matches!(
        window.submit(
            slow,
            connection,
            slow_key,
            sid(slow, 1),
            1,
            chunk(2, 4, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
}

#[test]
fn send_credit_is_bounded_and_is_not_replenished_without_an_ack_fact() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<2, 8> = StreamWindow::new();
    let key = identity(31, 1);
    let stream = window.open(connection, key, limits(4, 64)).unwrap();
    assert!(matches!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(1, 4, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact { len: 4, .. })
    ));
    // Delivering bytes returns recv_credit, but this slice has no remote-ack
    // event that would replenish send_credit.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(2, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Credit)
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn poll_returns_only_accepted_facts_and_terminal_is_a_separate_fact() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<2, 8> = StreamWindow::new();
    let key = identity(40, 1);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();

    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 0 });
    let first = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(41, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 41,
            len: 2,
        })
    );
    // A partial prefix without an accepted terminal must never become success.
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });

    let partial = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 1),
                1,
                chunk(42, 3, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    let terminal = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 2),
                2,
                chunk(43, 4, true),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 2),
            2,
            chunk(43, 4, true),
            u64::MAX,
            0
        ),
        Ok(Submitted::Duplicate(terminal))
    );
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 3),
            3,
            chunk(44, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Closed)
    );

    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: partial,
            digest: 42,
            len: 3,
        })
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: terminal,
            digest: 43,
            len: 4,
        })
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Terminal { final_seq: 2 }
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 3 });
}

#[test]
fn submit_before_deadline_is_accepted_but_at_or_after_it_changes_nothing() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 8> = StreamWindow::new();
    let key = identity(110, 1);
    let stream = window.open(connection, key, limits(8, 64)).unwrap();
    let first = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(1, 4, false),
                100,
                99,
            )
            .unwrap(),
    );
    // At and after the absolute deadline no new submission is accepted.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(2, 4, false),
            100,
            100
        ),
        Err(Error::Deadline)
    );
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(2, 4, false),
            100,
            101
        ),
        Err(Error::Deadline)
    );
    // The refusal was atomic: the next seq is still 1 and the accepted fact
    // is neither overwritten nor delivered twice.
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 1,
            len: 4,
        })
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
    // A fresh request with a later absolute deadline is allowed, and a fourth
    // byte would now exceed send_credit 8: the two refused attempts consumed
    // neither a sequence number nor any credit.
    assert!(matches!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(3, 4, false),
            200,
            101
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 2),
            2,
            chunk(4, 1, false),
            200,
            102
        ),
        Err(Error::Credit)
    );
}

#[test]
fn accepted_fact_replays_after_deadline_but_a_later_deadline_is_not_a_duplicate() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 8> = StreamWindow::new();
    let key = identity(111, 1);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();
    let first = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(5, 2, false),
                100,
                10,
            )
            .unwrap(),
    );
    // The same seq/chunk with a later deadline is not the original request.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(5, 2, false),
            200,
            11
        ),
        Err(Error::Stale)
    );
    // Repeating the original deadline after expiry returns the original fact
    // and does not consume a second slot or credit.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(5, 2, false),
            100,
            200
        ),
        Ok(Submitted::Duplicate(first))
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 5,
            len: 2,
        })
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
    // A late new terminal chunk is refused instead of faking a terminal fact.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(6, 1, true),
            100,
            201
        ),
        Err(Error::Deadline)
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn open_checked_refuses_a_revoked_or_released_connection_but_keeps_old_facts() {
    let mut pool: ConnectionPool<2> = ConnectionPool::new();
    let revoked = pool.acquire(connection_key(41001)).unwrap();
    let live = pool.acquire(connection_key(41002)).unwrap();
    let mut window: StreamWindow<2, 4> = StreamWindow::new();
    let key = identity(120, 1);
    let old = window
        .open_checked(&pool, revoked.ticket, key, limits(16, 16))
        .unwrap();
    assert!(matches!(
        window
            .submit(
                old,
                revoked.ticket,
                key,
                sid(old, 0),
                0,
                chunk(1, 2, false),
                u64::MAX,
                0
            )
            .unwrap(),
        Submitted::Accepted(_)
    ));
    assert_eq!(pool.invalidate(connection_key(41001)), 1);
    assert_eq!(
        window.open_checked(&pool, revoked.ticket, identity(120, 2), limits(16, 16)),
        Err(Error::Closed)
    );
    let second = window
        .open_checked(&pool, live.ticket, identity(121, 1), limits(16, 16))
        .unwrap();
    assert_ne!(old, second);
    // Releasing the pool ticket makes the same checked call stale.
    pool.release(live.ticket).unwrap();
    assert_eq!(
        window.open_checked(&pool, live.ticket, identity(122, 1), limits(16, 16)),
        Err(Error::Stale)
    );
    // The already accepted stream on the revoked connection still delivers.
    assert!(matches!(
        window.poll(old).unwrap(),
        Poll::Chunk(ChunkFact { len: 2, .. })
    ));
    assert_eq!(window.poll(old).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn close_stream_stops_new_submissions_but_keeps_accepted_chunks_deliverable() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<2, 8> = StreamWindow::new();
    let key = identity(50, 1);
    let other_key = identity(50, 2);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();
    let other = window.open(connection, other_key, limits(64, 64)).unwrap();
    let first = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(51, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );

    window.close_stream(stream).unwrap();
    window.close_stream(stream).unwrap();
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(52, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Closed)
    );
    assert!(matches!(
        window.submit(
            other,
            connection,
            other_key,
            sid(other, 0),
            0,
            chunk(53, 1, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 51,
            len: 2,
        })
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
    assert_eq!(window.reclaim(stream), Ok(()));
    assert_eq!(window.poll(stream), Err(Error::Stale));
}

#[test]
fn connection_drain_closes_new_submissions_and_delivers_accepted_facts() {
    let (connection_a, connection_b) = two_tickets();
    let mut window: StreamWindow<4, 8> = StreamWindow::new();
    let key1 = identity(60, 1);
    let key2 = identity(60, 2);
    let key_b = identity(61, 1);
    let stream1 = window.open(connection_a, key1, limits(64, 64)).unwrap();
    let stream2 = window.open(connection_a, key2, limits(64, 64)).unwrap();
    let other = window.open(connection_b, key_b, limits(64, 64)).unwrap();

    assert!(matches!(
        window.submit(
            stream1,
            connection_a,
            key1,
            sid(stream1, 0),
            0,
            chunk(1, 2, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        window.submit(
            stream1,
            connection_a,
            key1,
            sid(stream1, 1),
            1,
            chunk(2, 3, true),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        window.submit(
            stream2,
            connection_a,
            key2,
            sid(stream2, 0),
            0,
            chunk(3, 4, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        window.submit(
            other,
            connection_b,
            key_b,
            sid(other, 0),
            0,
            chunk(4, 5, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));

    let pending = DrainProgress {
        pending_streams: 2,
        pending_chunks: 3,
        pending_terminals: 1,
        pending_unknowns: 0,
    };
    assert_eq!(window.drain_connection(connection_a).unwrap(), pending);
    assert_eq!(window.drain_connection(connection_a).unwrap(), pending);
    assert!(!pending.is_complete());
    assert_eq!(
        window.submit(
            stream2,
            connection_a,
            key2,
            sid(stream2, 1),
            1,
            chunk(5, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Closed)
    );
    assert_eq!(
        window.open(connection_a, identity(62, 1), limits(64, 64)),
        Err(Error::Closed)
    );
    assert!(matches!(
        window.submit(
            other,
            connection_b,
            key_b,
            sid(other, 1),
            1,
            chunk(6, 1, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));

    assert!(matches!(
        window.poll(stream1).unwrap(),
        Poll::Chunk(ChunkFact { len: 2, .. })
    ));
    assert_eq!(
        window.drain_connection(connection_a).unwrap(),
        DrainProgress {
            pending_streams: 2,
            pending_chunks: 2,
            pending_terminals: 1,
            pending_unknowns: 0,
        }
    );
    assert!(matches!(
        window.poll(stream1).unwrap(),
        Poll::Chunk(ChunkFact { len: 3, .. })
    ));
    assert_eq!(
        window.drain_connection(connection_a).unwrap(),
        DrainProgress {
            pending_streams: 2,
            pending_chunks: 1,
            pending_terminals: 1,
            pending_unknowns: 0,
        }
    );
    assert_eq!(
        window.poll(stream1).unwrap(),
        Poll::Terminal { final_seq: 1 }
    );
    assert_eq!(
        window.drain_connection(connection_a).unwrap(),
        DrainProgress {
            pending_streams: 1,
            pending_chunks: 1,
            pending_terminals: 0,
            pending_unknowns: 0,
        }
    );
    assert!(matches!(
        window.poll(stream2).unwrap(),
        Poll::Chunk(ChunkFact { len: 4, .. })
    ));
    let complete = DrainProgress {
        pending_streams: 0,
        pending_chunks: 0,
        pending_terminals: 0,
        pending_unknowns: 0,
    };
    assert_eq!(window.drain_connection(connection_a).unwrap(), complete);
    assert!(complete.is_complete());
    assert_eq!(window.poll(stream1).unwrap(), Poll::Pending { next_seq: 2 });
    assert_eq!(window.poll(stream2).unwrap(), Poll::Pending { next_seq: 1 });
    assert!(matches!(
        window.poll(other).unwrap(),
        Poll::Chunk(ChunkFact { len: 5, .. })
    ));
    assert!(matches!(
        window.poll(other).unwrap(),
        Poll::Chunk(ChunkFact { len: 1, .. })
    ));
}

#[test]
fn late_old_generation_chunk_does_not_mutate_the_new_stream() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 8> = StreamWindow::new();
    let key = identity(70, 1);
    let old = window.open(connection, key, limits(64, 64)).unwrap();
    assert_eq!(old.generation(), 1);
    assert!(matches!(
        window
            .submit(
                old,
                connection,
                key,
                sid(old, 0),
                0,
                chunk(71, 1, true),
                u64::MAX,
                0
            )
            .unwrap(),
        Submitted::Accepted(_)
    ));
    assert_eq!(window.reclaim(old), Err(Error::Pending));
    assert!(matches!(window.poll(old).unwrap(), Poll::Chunk(_)));
    assert_eq!(window.poll(old).unwrap(), Poll::Terminal { final_seq: 0 });
    assert_eq!(window.reclaim(old), Ok(()));

    let new = window.open(connection, key, limits(64, 64)).unwrap();
    assert_eq!(new.generation(), 2);
    assert_eq!(
        window.submit(
            old,
            connection,
            key,
            sid(old, 0),
            0,
            chunk(71, 1, true),
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        window.submit(
            old,
            connection,
            key,
            sid(old, 1),
            1,
            chunk(99, 5, false),
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert_eq!(window.poll(new).unwrap(), Poll::Pending { next_seq: 0 });

    let current = accepted(
        window
            .submit(
                new,
                connection,
                key,
                sid(new, 0),
                0,
                chunk(72, 2, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert_eq!(
        window.poll(new).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: current,
            digest: 72,
            len: 2,
        })
    );
    assert_eq!(window.poll(old), Err(Error::Stale));
    assert_eq!(window.poll(new).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn capacity_rejects_a_new_stream_without_burning_a_generation() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<2, 4> = StreamWindow::new();
    let key1 = identity(80, 1);
    let key2 = identity(80, 2);
    let key3 = identity(80, 3);
    let first = window.open(connection, key1, limits(64, 64)).unwrap();
    let second = window.open(connection, key2, limits(64, 64)).unwrap();
    assert_eq!(
        window.open(connection, key3, limits(64, 64)),
        Err(Error::Capacity)
    );

    window.close_stream(first).unwrap();
    window.reclaim(first).unwrap();
    let third = window.open(connection, key3, limits(64, 64)).unwrap();
    assert_eq!(third.generation(), 3);
    assert_eq!(
        window.submit(
            first,
            connection,
            key1,
            sid(first, 0),
            0,
            chunk(1, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert!(matches!(
        window.submit(
            second,
            connection,
            key2,
            sid(second, 0),
            0,
            chunk(2, 1, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        window.submit(
            third,
            connection,
            key3,
            sid(third, 0),
            0,
            chunk(3, 1, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Accepted(_))
    ));
}

#[test]
fn bounded_chunk_ring_keeps_dedup_until_a_delivered_slot_is_reused() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 2> = StreamWindow::new();
    let key = identity(90, 1);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();
    let first = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(1, 1, false),
                u64::MAX,
                0,
            )
            .unwrap(),
    );
    assert!(matches!(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 1),
                1,
                chunk(2, 1, false),
                u64::MAX,
                0
            )
            .unwrap(),
        Submitted::Accepted(_)
    ));
    // Both ring entries are undelivered, so a third accepted chunk is refused.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 2),
            2,
            chunk(3, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Capacity)
    );
    assert!(matches!(window.poll(stream).unwrap(), Poll::Chunk(_)));
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(1, 1, false),
            u64::MAX,
            0
        ),
        Ok(Submitted::Duplicate(first))
    );
    assert!(matches!(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 2),
                2,
                chunk(3, 1, false),
                u64::MAX,
                0
            )
            .unwrap(),
        Submitted::Accepted(_)
    ));
    // The delivered seq 0 entry was overwritten; its old retry is now stale,
    // never a second accept and never a mutation of the new seq 2 record.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(1, 1, false),
            u64::MAX,
            0
        ),
        Err(Error::Stale)
    );
    assert!(matches!(window.poll(stream).unwrap(), Poll::Chunk(_)));
    assert!(matches!(window.poll(stream).unwrap(), Poll::Chunk(_)));
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 3 });
}

#[test]
fn accepted_terminal_fact_replays_after_deadline_and_expiry_never_reopens_the_stream() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 8> = StreamWindow::new();
    let key = identity(112, 1);
    let stream = window.open(connection, key, limits(8, 8)).unwrap();
    let terminal = accepted(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 0),
                0,
                chunk(70, 3, true),
                100,
                10,
            )
            .unwrap(),
    );
    // The exact original terminal fact still replays after the deadline. A
    // later deadline is not the original request and cannot be a duplicate.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(70, 3, true),
            100,
            500
        ),
        Ok(Submitted::Duplicate(terminal))
    );
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 0),
            0,
            chunk(70, 3, true),
            200,
            500
        ),
        Err(Error::Stale)
    );
    // A new submission on the closed terminal stream is still Closed even
    // when its own deadline has also expired (deadline cannot reopen it).
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            sid(stream, 1),
            1,
            chunk(71, 1, false),
            200,
            500
        ),
        Err(Error::Closed)
    );
    assert_eq!(
        window
            .submit(
                stream,
                connection,
                key,
                sid(stream, 1),
                1,
                chunk(71, 1, true),
                100,
                500
            )
            .unwrap_err(),
        Error::Closed
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: terminal,
            digest: 70,
            len: 3,
        })
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Terminal { final_seq: 0 }
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn submit_id_binds_one_request_and_conflicts_on_another_summary_seq_or_effect_key() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<2, 8> = StreamWindow::new();
    let key = identity(130, 1);
    let changed_effect_key = identity(130, 2);
    let stream = window.open(connection, key, limits(8, 64)).unwrap();
    let other = window
        .open(connection, changed_effect_key, limits(8, 64))
        .unwrap();
    let first = accepted(
        window
            .submit(stream, connection, key, 500, 0, chunk(1, 4, false), 100, 10)
            .unwrap(),
    );
    // The same submit_id with the same binding replays the original ref, even
    // after the deadline: `now_ns` is not part of the binding and no credit or
    // sequence number is consumed a second time.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            500,
            0,
            chunk(1, 4, false),
            100,
            999,
        ),
        Ok(Submitted::Duplicate(first))
    );
    // Same submit_id, other summary / seq / effect key is a conflict.
    assert_eq!(
        window.submit(stream, connection, key, 500, 0, chunk(2, 4, false), 100, 10,),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(stream, connection, key, 500, 0, chunk(1, 5, false), 100, 10,),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(stream, connection, key, 500, 0, chunk(1, 4, true), 100, 10,),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(stream, connection, key, 500, 1, chunk(1, 4, false), 100, 10,),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(
            stream,
            connection,
            changed_effect_key,
            500,
            0,
            chunk(1, 4, false),
            100,
            10,
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(
            other,
            connection,
            changed_effect_key,
            500,
            0,
            chunk(2, 1, false),
            100,
            10,
        ),
        Err(Error::Conflict)
    );
    // An accepted seq cannot be claimed by a new submit_id either.
    assert_eq!(
        window.submit(stream, connection, key, 501, 0, chunk(1, 4, false), 100, 10,),
        Err(Error::Conflict)
    );
    // None of the refusals changed the accepted record or charged a second
    // time: the original chunk is next and one more 4-byte chunk still fits
    // the 8-byte send credit.
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 1,
            len: 4,
        })
    );
    assert!(matches!(
        window
            .submit(stream, connection, key, 502, 1, chunk(3, 4, false), 100, 11,)
            .unwrap(),
        Submitted::Accepted(_)
    ));
    assert_eq!(
        window.submit(stream, connection, key, 503, 2, chunk(4, 1, false), 100, 12,),
        Err(Error::Credit)
    );
}

#[test]
fn unknown_receipt_is_retained_and_never_refunds_credit_or_permits_retry() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 4> = StreamWindow::new();
    let key = identity(140, 1);
    let stream = window.open(connection, key, limits(4, 64)).unwrap();
    let first = accepted(
        window
            .submit(stream, connection, key, 700, 0, chunk(1, 4, false), 100, 10)
            .unwrap(),
    );
    let receipt = window.mark_unknown(stream, 700).unwrap();
    assert_eq!(
        receipt,
        UnknownReceipt {
            reference: first,
            submit_id: 700,
            effect_key: 1,
        }
    );
    assert_eq!(window.mark_unknown(stream, 700).unwrap(), receipt);
    assert_eq!(window.mark_unknown(stream, 701), Err(Error::Stale));

    // UNKNOWN permits no retry: the exact original binding is only a
    // duplicate (same ref, no new accept) and a new submit_id cannot claim
    // seq 0. The send credit was not refunded, so a 1-byte seq 1 is still
    // over the 4-byte limit.
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            700,
            0,
            chunk(1, 4, false),
            100,
            999,
        ),
        Ok(Submitted::Duplicate(first))
    );
    assert_eq!(
        window.submit(stream, connection, key, 702, 0, chunk(1, 4, false), 100, 10,),
        Err(Error::Conflict)
    );
    assert_eq!(
        window.submit(stream, connection, key, 703, 1, chunk(2, 1, false), 100, 11,),
        Err(Error::Credit)
    );

    // poll reads: accepted chunk fact, then the retained UNKNOWN receipt
    // once, then Pending. No terminal/success fact is fabricated.
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 1,
            len: 4,
        })
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Unknown(receipt));
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });

    // drain reads: the stream stays pending only because of the retained
    // UNKNOWN receipt (no chunks or terminal are owed after poll), even after
    // the reporting poll and after close.
    let progress = window.drain_connection(connection).unwrap();
    assert_eq!(
        progress,
        DrainProgress {
            pending_streams: 1,
            pending_chunks: 0,
            pending_terminals: 0,
            pending_unknowns: 1,
        }
    );
    assert!(!progress.is_complete());
    assert_eq!(window.drain_connection(connection).unwrap(), progress);
    window.close_stream(stream).unwrap();
    assert_eq!(window.reclaim(stream), Err(Error::Pending));
    assert_eq!(
        window.submit(
            stream,
            connection,
            key,
            700,
            0,
            chunk(1, 4, false),
            100,
            1000,
        ),
        Ok(Submitted::Duplicate(first))
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 1 });
}

#[test]
fn ring_wrap_cannot_overwrite_a_delivered_unknown_even_after_reporting() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 1> = StreamWindow::new();
    let key = identity(151, 1);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();
    let body = chunk(3, 4, false);
    let first = accepted(
        window
            .submit(stream, connection, key, 900, 0, body, 100, 1)
            .unwrap(),
    );
    assert!(matches!(window.poll(stream), Ok(Poll::Chunk(_))));
    let receipt = window.mark_unknown(stream, 900).unwrap();
    for expected in [Poll::Unknown(receipt), Poll::Pending { next_seq: 1 }] {
        assert_eq!(
            window.submit(stream, connection, key, 901, 1, body, 100, 2),
            Err(Error::Capacity)
        );
        assert_eq!(window.poll(stream), Ok(expected));
        assert_eq!(
            window.submit(stream, connection, key, 900, 0, body, 100, 101),
            Ok(Submitted::Duplicate(first))
        );
    }
    assert_eq!(
        window
            .drain_connection(connection)
            .unwrap()
            .pending_unknowns,
        1
    );
    assert_eq!(window.reclaim(stream), Err(Error::Pending));
}

#[test]
fn unknown_after_terminal_is_reported_before_the_transport_terminal_fact() {
    let (connection, _) = two_tickets();
    let mut window: StreamWindow<1, 8> = StreamWindow::new();
    let key = identity(150, 1);
    let stream = window.open(connection, key, limits(64, 64)).unwrap();
    let first = accepted(
        window
            .submit(stream, connection, key, 800, 0, chunk(1, 2, false), 100, 10)
            .unwrap(),
    );
    let terminal = accepted(
        window
            .submit(stream, connection, key, 801, 1, chunk(2, 3, true), 100, 11)
            .unwrap(),
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: first,
            digest: 1,
            len: 2,
        })
    );
    // Mark both after the terminal chunk closed the stream: UNKNOWN applies
    // to an accepted record and is not cleared by terminal or close.
    let first_receipt = window.mark_unknown(stream, 800).unwrap();
    let terminal_receipt = window.mark_unknown(stream, 801).unwrap();
    // The drain snapshot counts every still-owed kind before poll consumes
    // the delivery/report flags; the retained UNKNOWN receipts stay counted
    // after they are reported.
    assert_eq!(
        window.drain_connection(connection).unwrap(),
        DrainProgress {
            pending_streams: 1,
            pending_chunks: 1,
            pending_terminals: 1,
            pending_unknowns: 2,
        }
    );
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Chunk(ChunkFact {
            reference: terminal,
            digest: 2,
            len: 3,
        })
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Unknown(first_receipt));
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Unknown(terminal_receipt)
    );
    // The transport terminal is reported only after both UNKNOWN receipts and
    // is never a business success fact.
    assert_eq!(
        window.poll(stream).unwrap(),
        Poll::Terminal { final_seq: 1 }
    );
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 2 });
    let progress = window.drain_connection(connection).unwrap();
    assert_eq!(
        progress,
        DrainProgress {
            pending_streams: 1,
            pending_chunks: 0,
            pending_terminals: 0,
            pending_unknowns: 2,
        }
    );
    assert!(!progress.is_complete());
    assert_eq!(window.reclaim(stream), Err(Error::Pending));
    assert_eq!(window.poll(stream).unwrap(), Poll::Pending { next_seq: 2 });
}

#[test]
fn consumer_backpressure_preserves_credit_and_each_delivery_witness() {
    let (ticket, _) = two_tickets();
    let key = identity(7, 11);
    let mut window: StreamWindow<1, 1> = StreamWindow::new();
    let stream = window.open(ticket, key, limits(8, 4)).unwrap();
    window
        .submit(stream, ticket, key, 12, 0, chunk(1, 4, false), 33, 7)
        .unwrap();
    assert_eq!(
        window.deliver_to(stream, 9, |_| Err(Error::Pending)),
        Err(Error::Pending)
    );
    assert_eq!(window.delivery(stream).unwrap().first_packet_ns, Some(7));
    assert_eq!(window.delivery(stream).unwrap().first_output_ns, None);
    assert_eq!(
        window.submit(stream, ticket, key, 13, 1, chunk(2, 4, true), 33, 10),
        Err(Error::Credit)
    );
    assert!(matches!(
        window.deliver_to(stream, 11, |_| Ok(())),
        Ok(Poll::Chunk(_))
    ));
    assert_eq!(window.delivery(stream).unwrap().first_output_ns, Some(11));
    window
        .submit(stream, ticket, key, 13, 1, chunk(2, 4, true), 33, 12)
        .unwrap();
    window.mark_unknown(stream, 13).unwrap();
    assert_eq!(
        window.deliver_to(stream, 10, |_| panic!("clock regression")),
        Err(Error::Stale)
    );
    window.deliver_to(stream, 14, |_| Ok(())).unwrap();
    assert_eq!(window.delivery(stream).unwrap().bytes, 8);
    for (expected, time) in [("unknown", 15), ("terminal", 17)] {
        let mut blocked = None;
        assert_eq!(
            window.deliver_to(stream, time, |fact| {
                blocked = Some(fact);
                Err(Error::Pending)
            }),
            Err(Error::Pending)
        );
        assert_eq!(window.delivery(stream).unwrap().terminal_ns, None);
        let got = window
            .deliver_to(stream, time + 1, |fact| {
                assert_eq!(blocked, Some(fact));
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            (expected, got),
            ("unknown", Poll::Unknown(_)) | ("terminal", Poll::Terminal { .. })
        ));
    }
    let delivery = window.delivery(stream).unwrap();
    assert_eq!(
        (delivery.first_output_ns, delivery.terminal_ns),
        (Some(11), Some(18))
    );
    assert_eq!(window.drain_connection(ticket).unwrap().pending_unknowns, 1);
    assert_eq!(window.reclaim(stream), Err(Error::Pending));
}

#[test]
fn drain_retains_the_last_lease_under_pressure_without_an_extra_slot() {
    let current = connection_key(40123);
    let mut pool: ConnectionPool<1> = ConnectionPool::new();
    let mut window: StreamWindow<1, 1> = StreamWindow::new();
    let ticket = pool.acquire(current).unwrap().ticket;
    assert!(pool.acquire(current).unwrap().reused);
    let key = identity(7, 11);
    let stream = window
        .open_checked(&pool, ticket, key, limits(8, 4))
        .unwrap();
    window
        .submit(stream, ticket, key, 12, 0, chunk(1, 4, true), 33, 7)
        .unwrap();
    assert_eq!(
        window
            .drain_checked(&mut pool, ticket)
            .unwrap()
            .pending_chunks,
        1
    );
    assert_eq!(pool.draining(), 1);
    assert!(pool.acquire(current).is_err());
    assert_eq!(
        window.release_drained(&mut pool, ticket),
        Err(Error::Pending)
    );
    assert_eq!(pool.references(ticket), Ok(2));
    pool.release(ticket).unwrap();
    assert!(matches!(window.poll(stream), Ok(Poll::Chunk(_))));
    assert_eq!(
        window.release_drained(&mut pool, ticket),
        Err(Error::Pending)
    );
    assert!(matches!(window.poll(stream), Ok(Poll::Terminal { .. })));
    window.reclaim(stream).unwrap();
    window.release_drained(&mut pool, ticket).unwrap();
    assert!(pool.is_empty());
    let fresh = pool.acquire(current).unwrap().ticket;
    assert_ne!(fresh, ticket);
    assert_eq!(window.open(ticket, key, limits(8, 4)), Err(Error::Closed));
    assert!(
        window
            .drain_checked(&mut pool, fresh)
            .unwrap()
            .is_complete()
    );
    window.release_drained(&mut pool, fresh).unwrap();
    assert_eq!(window.open(ticket, key, limits(8, 4)), Err(Error::Closed));
}

#[cfg(feature = "edge-observation")]
mod edge_observation {
    use super::*;
    use cyxia_kernel_core::control_plane::Identity;
    use cyxia_kernel_core::security::edge_experience_v040::{
        ClockDomain, ClockQuality, EdgeExperienceView, ProbeSet, RequestId, RequestKey, Selection,
        TerminalKind, Timestamp, ViewError, ViewScope,
    };
    use cyxia_net_transport::stream_window::experience::{ObservationError, OutputObservation};

    fn observation() -> OutputObservation {
        let scope = ViewScope::new(
            Identity {
                id: 2,
                generation: 4,
            },
            1,
        );
        OutputObservation {
            key: RequestKey::new(scope, RequestId::new(7)),
            connection: connection_key(40001),
            clock: ClockDomain(1),
            quality: ClockQuality::Exact,
            outcome: TerminalKind::Success,
        }
    }

    fn offered(obs: OutputObservation) -> EdgeExperienceView {
        let mut view =
            EdgeExperienceView::new(obs.key.view, Selection::Selected, ProbeSet::new()).unwrap();
        view.record_offered(obs.key, Timestamp::new(2, obs.clock, obs.quality))
            .unwrap();
        view
    }

    #[test]
    fn delivery_tracks_live_progress_only_after_the_sink_commits() {
        use cyxia_kernel_core::security::edge_experience_v040::RequestProgress;
        use cyxia_net_transport::stream_window::experience::OutputBinding;

        let obs = observation();
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        let ticket = pool.acquire(obs.connection).unwrap().ticket;
        let mut view = offered(obs);
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let key = identity(7, 11);
        let stream = window.open(ticket, key, limits(16, 16)).unwrap();
        let output = OutputBinding {
            stream,
            key: obs.key,
            connection: obs.connection,
        };
        let at = |ns| Timestamp::new(ns, obs.clock, obs.quality);
        view.record_progress(obs.key, RequestProgress::Queued)
            .unwrap();
        let pending = window
            .deliver_observed_to(output, &pool, at(4), &mut view, |_| unreachable!())
            .unwrap();
        assert!(matches!(pending.poll, Poll::Pending { .. }));
        assert_eq!(
            view.observation(obs.key).unwrap().progress,
            RequestProgress::Waiting
        );
        window
            .submit(stream, ticket, key, 12, 0, chunk(1, 3, true), 33, 7)
            .unwrap();
        assert_eq!(
            window.deliver_observed_to(output, &pool, at(9), &mut view, |_| Err(Error::Capacity)),
            Err(Error::Capacity)
        );
        assert_eq!(view.counts().first_valid_byte, 0);
        let chunk = window
            .deliver_observed_to(output, &pool, at(11), &mut view, |_| Ok(()))
            .unwrap();
        assert!(matches!(chunk.poll, Poll::Chunk(_)));
        assert_eq!(chunk.observation, Ok(()));
        let live = view.observation(obs.key).unwrap();
        assert_eq!(live.progress, RequestProgress::Running);
        assert_eq!(live.first_valid_byte, Some(at(11)));
        assert!(live.first_valid_token.is_none());
        let end = window
            .deliver_observed_to(output, &pool, at(13), &mut view, |_| Ok(()))
            .unwrap();
        assert!(matches!(end.poll, Poll::Terminal { .. }));
        assert_eq!(view.counts().still_inflight, 1);
        assert_eq!(
            view.observation(obs.key).unwrap().progress,
            RequestProgress::Waiting
        );
        window
            .observe_output(stream, &pool, obs, &mut view)
            .unwrap();
        assert_eq!(
            view.observation(obs.key).unwrap().progress,
            RequestProgress::Terminal
        );
        assert_eq!(
            (
                view.counts().first_valid_byte,
                view.counts().correct_terminal
            ),
            (1, 1)
        );
    }

    #[test]
    fn broken_observation_does_not_repeat_delivery_or_reopen_cancellation() {
        use cyxia_kernel_core::security::edge_experience_v040::RequestProgress;
        use cyxia_net_transport::stream_window::experience::OutputBinding;
        let obs = observation();
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        let ticket = pool.acquire(obs.connection).unwrap().ticket;
        let mut view = offered(obs);
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let key = identity(7, 11);
        let stream = window.open(ticket, key, limits(16, 16)).unwrap();
        let output = OutputBinding {
            stream,
            key: obs.key,
            connection: obs.connection,
        };
        let at = |ns| Timestamp::new(ns, obs.clock, obs.quality);
        view.record_progress(obs.key, RequestProgress::Cancelling)
            .unwrap();
        window
            .submit(stream, ticket, key, 12, 0, chunk(1, 3, true), 33, 7)
            .unwrap();
        let mut wrong = output;
        wrong.key.view.subject.generation += 1;
        let item = window
            .deliver_observed_to(wrong, &pool, at(8), &mut view, |_| Ok(()))
            .unwrap();
        assert!(matches!(item.poll, Poll::Chunk(_)));
        assert_eq!(
            item.observation,
            Err(ObservationError::View(ViewError::OutsideViewScope))
        );
        assert_eq!(view.counts().first_valid_byte, 0);
        let end = window
            .deliver_observed_to(output, &pool, at(9), &mut view, |_| Ok(()))
            .unwrap();
        assert!(matches!(end.poll, Poll::Terminal { .. }));
        assert_eq!(end.observation, Ok(()));
        let live = view.observation(obs.key).unwrap();
        assert_eq!(live.progress, RequestProgress::Cancelling);
        assert_eq!(live.first_valid_byte, Some(at(8)));
        assert_eq!(window.delivery(stream).unwrap().bytes, 3);
    }

    #[test]
    fn later_acknowledgments_cannot_upgrade_an_earlier_clock_reading() {
        use cyxia_net_transport::stream_window::experience::OutputBinding;
        let obs = observation();
        let mut view = offered(obs);
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        let ticket = pool.acquire(obs.connection).unwrap().ticket;
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let key = identity(7, 11);
        let stream = window.open(ticket, key, limits(16, 16)).unwrap();
        let binding = OutputBinding {
            stream,
            key: obs.key,
            connection: obs.connection,
        };
        window
            .submit(stream, ticket, key, 12, 0, chunk(1, 3, true), 33, 7)
            .unwrap();
        let first = Timestamp::new(8, obs.clock, ClockQuality::Unknown);
        let end = Timestamp::new(9, obs.clock, ClockQuality::Sampled);
        for at in [first, end] {
            let delivery = window
                .deliver_observed_to(binding, &pool, at, &mut view, |_| Ok(()))
                .unwrap();
            assert_eq!(delivery.observation, Ok(()));
        }
        // The protocol can confirm success but cannot improve either timestamp.
        window
            .observe_output(stream, &pool, obs, &mut view)
            .unwrap();
        let result = view.observation(obs.key).unwrap();
        assert_eq!(result.first_valid_byte, Some(first));
        assert_eq!(result.terminal.unwrap().at, end);
    }

    #[test]
    fn only_committed_output_counts_and_an_empty_marker_is_not_a_byte_or_a_token() {
        for len in [0, 3] {
            let mut pool: ConnectionPool<1> = ConnectionPool::new();
            let obs = observation();
            let mut view = offered(obs);
            let ticket = pool.acquire(obs.connection).unwrap().ticket;
            let mut window: StreamWindow<1, 2> = StreamWindow::new();
            let key = identity(7, 11);
            let stream = window.open(ticket, key, limits(16, 16)).unwrap();
            window
                .submit(stream, ticket, key, 12, 0, chunk(1, len, true), 33, 7)
                .unwrap();
            assert_eq!(
                window.deliver_to(stream, 9, |_| Err(Error::Capacity)),
                Err(Error::Capacity)
            );
            assert_eq!(
                window.observe_output(stream, &pool, obs, &mut view),
                Err(ObservationError::Incomplete)
            );
            window.deliver_to(stream, 11, |_| Ok(())).unwrap();
            assert_eq!(
                window.observe_output(stream, &pool, obs, &mut view),
                Err(ObservationError::Incomplete)
            );
            window.deliver_to(stream, 12, |_| Ok(())).unwrap();
            let mut wrong = obs;
            wrong.key.request = RequestId::new(8);
            assert_eq!(
                window.observe_output(stream, &pool, wrong, &mut view),
                Err(ObservationError::Binding)
            );
            wrong = obs;
            wrong.connection.authorization_generation += 1;
            assert_eq!(
                window.observe_output(stream, &pool, wrong, &mut view),
                Err(ObservationError::Binding)
            );
            assert_eq!(view.counts().still_inflight, 1);
            window
                .observe_output(stream, &pool, obs, &mut view)
                .unwrap();
            assert_eq!(
                window.observe_output(stream, &pool, obs, &mut view),
                Err(ObservationError::View(ViewError::DuplicateTerminal))
            );
            let counts = view.counts();
            assert_eq!(counts.zero_output, u64::from(len == 0));
            assert_eq!(counts.first_valid_byte, u64::from(len > 0));
            assert_eq!((counts.first_valid_token, counts.correct_terminal), (0, 1));
            pool.invalidate(obs.connection);
            assert_eq!(
                window.observe_output(stream, &pool, obs, &mut view),
                Err(ObservationError::Binding)
            );
        }
    }

    #[test]
    fn an_unknown_receipt_cannot_confirm_an_empty_response() {
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        let obs = observation();
        let mut view = offered(obs);
        let ticket = pool.acquire(obs.connection).unwrap().ticket;
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let key = identity(7, 11);
        let stream = window.open(ticket, key, limits(16, 16)).unwrap();
        window
            .submit(stream, ticket, key, 12, 0, chunk(1, 0, true), 33, 7)
            .unwrap();
        window.mark_unknown(stream, 12).unwrap();
        for t in [11, 12, 13] {
            window.deliver_to(stream, t, |_| Ok(())).unwrap();
        }
        assert_eq!(
            window.observe_output(stream, &pool, obs, &mut view),
            Err(ObservationError::Incomplete)
        );
        assert_eq!(view.counts().still_inflight, 1);
        assert_eq!(view.counts().zero_output, 0);
    }
}
