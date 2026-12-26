//! Host-model tests for the unlinked F14 EventPublish / TraceQuery slice.
//!
//! These are pure host tests, not native/QEMU/TestRegistry evidence and not an
//! F14 gate. R7.10 remains Proposed and runtime NOT_RUN. Nothing in the default
//! build calls the model and no syscall is added.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::trace_events_v040::{
    ClockDomain, DetailProjection, Event, EventClass, EventDetail, EventKey, EventQuality,
    EventSource, LossWindow, QueryCursor, QueryQuality, QueryToken, TRACE_QUERY_LIMIT_MAX,
    TRACE_RING_CAPACITY_MAX, TimeWindow, TraceError, TraceQuery, TraceRing, TraceScope,
};

const OWNER: Identity = Identity {
    id: 11,
    generation: 3,
};
const SUBJECT: Identity = Identity {
    id: 22,
    generation: 4,
};
const OTHER_SUBJECT: Identity = Identity {
    id: 33,
    generation: 5,
};

const SCOPE_A: TraceScope = TraceScope {
    subject: SUBJECT,
    scope: 1,
};
const SCOPE_B: TraceScope = TraceScope {
    subject: OTHER_SUBJECT,
    scope: 2,
};

const KERNEL: ClockDomain = ClockDomain::KERNEL;
const DEVICE: ClockDomain = ClockDomain::DEVICE;

fn observation(seq: u64, time: u64) -> Event {
    Event {
        key: EventKey {
            source: EventSource {
                owner: OWNER,
                object_generation: 7,
                clock_domain: KERNEL,
            },
            seq,
        },
        scope: SCOPE_A,
        class: EventClass::Observation,
        time,
        quality: EventQuality::Exact,
        detail: EventDetail {
            kind: 1,
            object_id: 0x1000 + seq,
            request_id: 0x2000 + seq,
            attempt: seq as u32,
            value: 0x3000 + seq,
        },
    }
}

fn trace_query(
    scope: TraceScope,
    clock_domain: ClockDomain,
    from: u64,
    to: u64,
    cursor: Option<QueryCursor>,
    limit: usize,
) -> TraceQuery {
    TraceQuery {
        scope,
        window: TimeWindow::new(clock_domain, from, to).unwrap(),
        cursor,
        limit,
    }
}

fn all_fields(scope: TraceScope) -> QueryToken {
    QueryToken::new(scope, DetailProjection::ALL)
}

#[test]
fn capacity_zero_and_over_max_are_rejected() {
    assert_eq!(TraceRing::new(0).err(), Some(TraceError::ZeroCapacity));
    assert_eq!(
        TraceRing::new(TRACE_RING_CAPACITY_MAX + 1).err(),
        Some(TraceError::CapacityTooLarge)
    );
    assert!(TraceRing::new(1).is_ok());
    assert!(TraceRing::new(TRACE_RING_CAPACITY_MAX).is_ok());
}

#[test]
fn ring_wrap_reports_loss_count_window_and_retained_subset() {
    let mut ring = TraceRing::new(3).unwrap();
    for seq in 1..=5 {
        assert_eq!(ring.publish(observation(seq, 100 + seq)).unwrap(), seq);
    }

    assert_eq!(ring.capacity(), 3);
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.loss_count(), 2);
    assert_eq!(
        ring.loss_window(),
        Some(LossWindow {
            from_ordinal: 1,
            to_ordinal: 2
        })
    );
    assert_eq!(ring.loss_window().unwrap().count(), 2);
    assert_eq!(ring.oldest_retained_ordinal(), Some(3));

    let token = all_fields(SCOPE_A);
    let page = ring
        .query(&token, &trace_query(SCOPE_A, KERNEL, 0, 10_000, None, 16))
        .unwrap();
    assert_eq!(page.lost(), 2);
    assert_eq!(
        page.loss_window(),
        Some(LossWindow {
            from_ordinal: 1,
            to_ordinal: 2
        })
    );
    assert_eq!(page.quality(), QueryQuality::Partial);
    let ordinals: Vec<u64> = page.records().iter().map(|r| r.ordinal).collect();
    assert_eq!(ordinals, vec![3, 4, 5]);
    let seqs: Vec<u64> = page.records().iter().map(|r| r.key.seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    // The only observations in this window were the two overwritten ones.
    let old = ring
        .query(&token, &trace_query(SCOPE_A, KERNEL, 101, 103, None, 16))
        .unwrap();
    assert!(old.is_empty());
    assert_eq!(old.lost(), 2);
    assert_eq!(old.quality(), QueryQuality::Partial);

    // A cursor inside the lost prefix cannot be continued safely.
    let lost_cursor = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 0, 10_000, Some(QueryCursor::after(0)), 16),
        )
        .unwrap();
    assert!(lost_cursor.is_empty());
    assert_eq!(lost_cursor.lost(), 2);
    assert_eq!(lost_cursor.quality(), QueryQuality::Unavailable);

    // A cursor at the retained boundary has no loss after it.
    let resumed = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 0, 10_000, Some(QueryCursor::after(2)), 16),
        )
        .unwrap();
    assert_eq!(resumed.quality(), QueryQuality::Complete);
    assert_eq!(
        resumed
            .records()
            .iter()
            .map(|r| r.ordinal)
            .collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
}

#[test]
fn publish_rejects_bad_identity_generation_clock_and_sequence() {
    fn rejected(mut event: Event, expected: TraceError) {
        let mut ring = TraceRing::new(4).unwrap();
        assert_eq!(ring.publish(event).unwrap_err(), expected);
        assert!(ring.is_empty());
        assert_eq!(ring.loss_count(), 0);
        assert_eq!(ring.oldest_retained_ordinal(), None);

        // Make sure the state stayed usable after the refusal.
        event.key.source.owner = OWNER;
        event.key.source.object_generation = 7;
        event.key.source.clock_domain = KERNEL;
        event.key.seq = 1;
        event.scope = SCOPE_A;
        assert_eq!(ring.publish(event).unwrap(), 1);
    }

    let mut ev = observation(1, 100);
    ev.key.source.owner.id = 0;
    rejected(ev, TraceError::InvalidIdentity);

    let mut ev = observation(1, 100);
    ev.key.source.owner.generation = 0;
    rejected(ev, TraceError::InvalidIdentity);

    let mut ev = observation(1, 100);
    ev.key.source.object_generation = 0;
    rejected(ev, TraceError::InvalidGeneration);

    let mut ev = observation(1, 100);
    ev.key.source.clock_domain = ClockDomain(0);
    rejected(ev, TraceError::InvalidClockDomain);

    let mut ev = observation(1, 100);
    ev.key.seq = 0;
    rejected(ev, TraceError::InvalidSequence);

    let mut ev = observation(1, 100);
    ev.scope.scope = 0;
    rejected(ev, TraceError::InvalidScope);

    let mut ev = observation(1, 100);
    ev.scope.subject = Identity {
        id: 0,
        generation: 1,
    };
    rejected(ev, TraceError::InvalidScope);
}

#[test]
fn critical_owner_facts_never_enter_the_lossy_observation_ring() {
    let mut ring = TraceRing::new(2).unwrap();
    let mut critical = observation(1, 100);
    critical.class = EventClass::CriticalOwnerFact;
    assert_eq!(
        ring.publish(critical),
        Err(TraceError::CriticalOwnerFactRejected)
    );
    assert!(ring.is_empty());
    assert_eq!(ring.loss_count(), 0);

    ring.publish(observation(2, 101)).unwrap();
    let token = all_fields(SCOPE_A);
    let page = ring
        .query(&token, &trace_query(SCOPE_A, KERNEL, 0, 200, None, 16))
        .unwrap();
    assert_eq!(page.records().len(), 1);
    assert_eq!(page.records()[0].class, EventClass::Observation);
    assert_eq!(page.records()[0].key.seq, 2);
}

#[test]
fn query_filters_scope_clock_window_and_pages_in_deterministic_order() {
    let mut ring = TraceRing::new(8).unwrap();

    ring.publish(observation(1, 10)).unwrap(); // in: A / KERNEL / [10,20)
    ring.publish(observation(2, 15)).unwrap(); // in
    let mut wrong_clock = observation(3, 12);
    wrong_clock.key.source.clock_domain = DEVICE;
    ring.publish(wrong_clock).unwrap();
    let mut wrong_scope = observation(4, 12);
    wrong_scope.scope = SCOPE_B;
    ring.publish(wrong_scope).unwrap();
    ring.publish(observation(5, 20)).unwrap(); // boundary `to` is exclusive
    ring.publish(observation(6, 12)).unwrap(); // in, ordinal 6
    ring.publish(observation(7, 5)).unwrap(); // before `from`
    ring.publish(observation(8, 19)).unwrap(); // in, ordinal 8
    assert_eq!(ring.loss_count(), 0);

    let token = all_fields(SCOPE_A);
    let request = trace_query(SCOPE_A, KERNEL, 10, 20, None, 2);
    let first = ring.query(&token, &request).unwrap();
    assert_eq!(first.quality(), QueryQuality::Complete);
    assert_eq!(first.lost(), 0);
    assert_eq!(
        first
            .records()
            .iter()
            .map(|r| r.ordinal)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        first.records().iter().map(|r| r.time).collect::<Vec<_>>(),
        vec![10, 15]
    );
    assert_eq!(first.next_cursor(), Some(QueryCursor::after(2)));

    let second = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 10, 20, Some(QueryCursor::after(2)), 2),
        )
        .unwrap();
    assert_eq!(second.quality(), QueryQuality::Complete);
    assert_eq!(
        second
            .records()
            .iter()
            .map(|r| r.ordinal)
            .collect::<Vec<_>>(),
        vec![6, 8]
    );
    assert_eq!(second.next_cursor(), None);

    // Same input produces the same ordered facts.
    let again = ring.query(&token, &request).unwrap();
    assert_eq!(again, first);

    // The page is exhausted: a second lookup from the last ordinal is valid
    // and empty, not an invalid cursor.
    let exhausted = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 10, 20, Some(QueryCursor::after(8)), 2),
        )
        .unwrap();
    assert!(exhausted.is_empty());
    assert_eq!(exhausted.quality(), QueryQuality::Complete);
}

#[test]
fn query_token_scope_denial_and_detail_field_projection() {
    let mut ring = TraceRing::new(4).unwrap();
    let mut ev = observation(9, 500);
    ev.detail = EventDetail {
        kind: 7,
        object_id: 0x1111,
        request_id: 0x2222,
        attempt: 3,
        value: 0x3333,
    };
    ring.publish(ev).unwrap();

    let request = trace_query(SCOPE_A, KERNEL, 400, 600, None, 16);
    assert_eq!(
        ring.query(&all_fields(SCOPE_B), &request),
        Err(TraceError::PermissionDenied)
    );
    assert_eq!(
        ring.query(
            &all_fields(SCOPE_A),
            &trace_query(SCOPE_B, KERNEL, 400, 600, None, 16)
        ),
        Err(TraceError::PermissionDenied)
    );

    let object_only = QueryToken::new(SCOPE_A, DetailProjection::OBJECT);
    let page = ring.query(&object_only, &request).unwrap();
    let record = page.records()[0];
    assert_eq!(record.detail.kind, 7);
    assert_eq!(record.detail.object_id, Some(0x1111));
    assert_eq!(record.detail.request_id, None);
    assert_eq!(record.detail.attempt, None);
    assert_eq!(record.detail.value, None);

    let none = ring
        .query(&QueryToken::new(SCOPE_A, DetailProjection::NONE), &request)
        .unwrap();
    let record = none.records()[0];
    assert_eq!(record.detail.kind, 7);
    assert_eq!(record.detail.object_id, None);
    assert_eq!(record.detail.request_id, None);
    assert_eq!(record.detail.attempt, None);
    assert_eq!(record.detail.value, None);

    let all = ring.query(&all_fields(SCOPE_A), &request).unwrap();
    let detail = all.records()[0].detail;
    assert_eq!(detail.object_id, Some(0x1111));
    assert_eq!(detail.request_id, Some(0x2222));
    assert_eq!(detail.attempt, Some(3));
    assert_eq!(detail.value, Some(0x3333));

    assert_eq!(DetailProjection::from_bits(0xff), None);
    assert_eq!(
        DetailProjection::OBJECT
            .union(DetailProjection::REQUEST)
            .union(DetailProjection::ATTEMPT)
            .union(DetailProjection::VALUE),
        DetailProjection::ALL
    );
}

#[test]
fn query_result_carries_real_source_owner_generation_clock_seq_and_quality() {
    let mut ring = TraceRing::new(4).unwrap();
    let mut ev = observation(9, 500);
    ev.scope = SCOPE_B;
    ev.key.source.clock_domain = DEVICE;
    ev.quality = EventQuality::Sampled;
    ring.publish(ev).unwrap();

    let page = ring
        .query(
            &all_fields(SCOPE_B),
            &trace_query(SCOPE_B, DEVICE, 400, 600, None, 16),
        )
        .unwrap();
    let record = page.records()[0];
    assert_eq!(record.key.source.owner, OWNER);
    assert_eq!(record.key.source.object_generation, 7);
    assert_eq!(record.key.source.clock_domain, DEVICE);
    assert_eq!(record.key.seq, 9);
    assert_eq!(record.quality, EventQuality::Sampled);
    assert_eq!(record.class, EventClass::Observation);
    assert_eq!(record.time, 500);
    assert_eq!(record.scope, SCOPE_B);
}

#[test]
fn missing_history_is_partial_or_unavailable_never_a_silent_zero() {
    // A genuinely empty window before any loss is Complete with lost == 0.
    let mut ring = TraceRing::new(2).unwrap();
    ring.publish(observation(1, 100)).unwrap();
    let token = all_fields(SCOPE_A);
    let empty = ring
        .query(&token, &trace_query(SCOPE_A, KERNEL, 200, 300, None, 16))
        .unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.lost(), 0);
    assert_eq!(empty.quality(), QueryQuality::Complete);

    // Wrap: ordinal 1 is lost, ordinals 2 and 3 remain.
    ring.publish(observation(2, 101)).unwrap();
    ring.publish(observation(3, 102)).unwrap();
    assert_eq!(ring.loss_count(), 1);

    // Only the evicted observation matched this window.
    let old_window = ring
        .query(&token, &trace_query(SCOPE_A, KERNEL, 100, 101, None, 16))
        .unwrap();
    assert!(old_window.is_empty());
    assert_eq!(old_window.lost(), 1);
    assert_eq!(old_window.quality(), QueryQuality::Partial);
    assert_ne!(old_window.quality(), QueryQuality::Complete);

    let stale_cursor = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 90, 200, Some(QueryCursor::after(0)), 16),
        )
        .unwrap();
    assert!(stale_cursor.is_empty());
    assert_eq!(stale_cursor.lost(), 1);
    assert_eq!(stale_cursor.quality(), QueryQuality::Unavailable);

    // Starting after the lost prefix is a well-defined continuation.
    let after_loss = ring
        .query(
            &token,
            &trace_query(SCOPE_A, KERNEL, 90, 200, Some(QueryCursor::after(1)), 16),
        )
        .unwrap();
    assert_eq!(after_loss.quality(), QueryQuality::Complete);
    assert_eq!(after_loss.lost(), 1);
    assert_eq!(
        after_loss
            .records()
            .iter()
            .map(|r| r.ordinal)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
}

#[test]
fn query_rejects_invalid_window_limit_cursor_and_scope() {
    let mut ring = TraceRing::new(2).unwrap();
    ring.publish(observation(1, 100)).unwrap();
    let token = all_fields(SCOPE_A);

    let same_endpoints = TraceQuery {
        scope: SCOPE_A,
        window: TimeWindow {
            clock_domain: KERNEL,
            from: 5,
            to: 5,
        },
        cursor: None,
        limit: 1,
    };
    assert_eq!(
        ring.query(&token, &same_endpoints),
        Err(TraceError::InvalidWindow)
    );

    let invalid_domain = TraceQuery {
        scope: SCOPE_A,
        window: TimeWindow {
            clock_domain: ClockDomain(0),
            from: 0,
            to: 10,
        },
        cursor: None,
        limit: 1,
    };
    assert_eq!(
        ring.query(&token, &invalid_domain),
        Err(TraceError::InvalidWindow)
    );
    assert!(TimeWindow::new(ClockDomain(0), 0, 10).is_none());
    assert!(TimeWindow::new(KERNEL, 10, 10).is_none());

    let mut q = trace_query(SCOPE_A, KERNEL, 0, 200, None, 1);
    q.limit = 0;
    assert_eq!(ring.query(&token, &q), Err(TraceError::InvalidLimit));
    q.limit = TRACE_QUERY_LIMIT_MAX + 1;
    assert_eq!(ring.query(&token, &q), Err(TraceError::LimitTooLarge));

    let past_end = trace_query(SCOPE_A, KERNEL, 0, 200, Some(QueryCursor::after(2)), 1);
    assert_eq!(
        ring.query(&token, &past_end),
        Err(TraceError::InvalidCursor)
    );
    let huge = trace_query(
        SCOPE_A,
        KERNEL,
        0,
        200,
        Some(QueryCursor::after(u64::MAX)),
        1,
    );
    assert_eq!(ring.query(&token, &huge), Err(TraceError::InvalidCursor));

    let mut bad_scope = trace_query(SCOPE_A, KERNEL, 0, 200, None, 1);
    bad_scope.scope.scope = 0;
    assert_eq!(
        ring.query(&token, &bad_scope),
        Err(TraceError::InvalidScope)
    );

    // `after` at the last admitted ordinal is a valid empty continuation.
    let at_end = trace_query(SCOPE_A, KERNEL, 0, 200, Some(QueryCursor::after(1)), 1);
    assert!(ring.query(&token, &at_end).unwrap().is_empty());
}
