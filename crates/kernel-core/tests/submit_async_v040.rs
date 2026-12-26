//! Host pure-model tests for the candidate F04.SubmitAsync R7.10 slice.
//!
//! These exercise only `security::submit_async_v040::SubmitAsyncModel`: a
//! sequential state machine with caller-supplied owner, input and stream
//! facts. They are not a syscall/ABI test, a real owner or F02/F03/F12/F13
//! integration, a concurrency proof, or an AArch64/QEMU result. The design is
//! Proposed and runtime NOT_RUN; no production path consumes this model.

use cyxia_kernel_core::security::submit_async_v040::{
    AdmitStatus, DeliveryRef, EndpointRef, MAX_REQUESTS, MAX_STREAM_CREDITS, OwnerState, StableRef,
    StreamOutcome, SubmitAsyncModel, SubmitAsyncRequest, SubmitDenial, VersionRef,
};

const ENDPOINT: EndpointRef = EndpointRef {
    id: 3,
    generation: 11,
};
const POLICY: u64 = 21;
const CALLER: u64 = 101;
const INPUT: StableRef = StableRef {
    object: 51,
    version: 2,
};
const BUNDLE: u64 = 61;
const ADMISSION: u64 = 701;
const BINDING: u64 = 1201;
const GENERATION: u64 = 7;
const STREAM_ADMISSION: u64 = 801;
const CHUNK: VersionRef = VersionRef {
    object: 91,
    version: 1,
};
const CHUNK_2: VersionRef = VersionRef {
    object: 91,
    version: 2,
};
const DIGEST: u64 = 0xd1;
const DIGEST_2: u64 = 0xd2;

fn authorized_input_model() -> SubmitAsyncModel {
    let mut model = SubmitAsyncModel::new(ENDPOINT, POLICY);
    model.authorize(CALLER).unwrap();
    model.register_input(INPUT, true).unwrap();
    model
}

fn accepted_owner_model() -> SubmitAsyncModel {
    let mut model = authorized_input_model();
    model
        .report_owner_state(
            BUNDLE,
            OwnerState::Accepted {
                admission: ADMISSION,
            },
        )
        .unwrap();
    model
}

fn normal_request(key: u64) -> SubmitAsyncRequest {
    SubmitAsyncRequest {
        endpoint: ENDPOINT,
        request_key: key,
        input: INPUT,
        bundle: BUNDLE,
        stream_binding: None,
        stream_generation: None,
        seq: None,
        chunk_digest: None,
        immutable_chunk: None,
        data_policy: Some(POLICY),
    }
}

fn chunk_request(key: u64, seq: u64) -> SubmitAsyncRequest {
    SubmitAsyncRequest {
        endpoint: ENDPOINT,
        request_key: key,
        input: INPUT,
        bundle: BUNDLE,
        stream_binding: Some(BINDING),
        stream_generation: Some(GENERATION),
        seq: Some(seq),
        chunk_digest: Some(DIGEST),
        immutable_chunk: Some(CHUNK),
        data_policy: Some(POLICY),
    }
}

fn sealed_stream_model(credits: u64) -> SubmitAsyncModel {
    let mut model = authorized_input_model();
    model
        .bind_stream(BINDING, GENERATION, STREAM_ADMISSION, credits)
        .unwrap();
    model.seal_next_chunk(DIGEST, CHUNK).unwrap();
    model
}

#[test]
fn accepted_owner_produces_transport_and_admission_once() {
    let mut model = accepted_owner_model();
    let request = normal_request(1);

    let reply = model.submit(CALLER, &request).unwrap();
    assert_eq!(reply.admit_status, AdmitStatus::Accepted);
    assert!(reply.transport.is_some());
    assert_eq!(reply.admission, Some(ADMISSION));
    assert_eq!(reply.published_seq, None);
    assert_eq!(reply.delivery_ref, None);
    assert_eq!(model.request_count(), 1);

    let replay = model.submit(CALLER, &request).unwrap();
    assert_eq!(replay, reply);
    assert_eq!(model.request_count(), 1);
}

#[test]
fn pending_owner_reply_is_not_success_and_later_acceptance_is_reused() {
    let mut model = authorized_input_model();
    let request = normal_request(2);

    let pending = model.submit(CALLER, &request).unwrap();
    assert_eq!(pending.admit_status, AdmitStatus::Pending);
    assert!(pending.transport.is_none());
    assert!(pending.admission.is_none());
    assert!(pending.published_seq.is_none());
    assert!(pending.delivery_ref.is_none());
    assert_eq!(model.request_count(), 1);
    assert_eq!(model.submit(CALLER, &request).unwrap(), pending);

    model
        .report_owner_state(
            BUNDLE,
            OwnerState::Accepted {
                admission: ADMISSION,
            },
        )
        .unwrap();
    let accepted = model.submit(CALLER, &request).unwrap();
    assert_eq!(accepted.admit_status, AdmitStatus::Accepted);
    assert!(accepted.transport.is_some());
    assert_eq!(accepted.admission, Some(ADMISSION));
    assert_eq!(accepted.published_seq, None);
    assert_eq!(accepted.delivery_ref, None);
    assert_eq!(model.request_count(), 1);

    let replay = model.submit(CALLER, &request).unwrap();
    assert_eq!(replay, accepted);
    assert_eq!(model.request_count(), 1);
}

#[test]
fn rejected_and_terminal_owner_states_produce_no_transport_or_admission() {
    let mut rejected_model = authorized_input_model();
    rejected_model
        .report_owner_state(BUNDLE, OwnerState::Rejected)
        .unwrap();
    let rejected = rejected_model.submit(CALLER, &normal_request(3)).unwrap();
    assert_eq!(rejected.admit_status, AdmitStatus::Rejected);
    assert!(rejected.transport.is_none());
    assert!(rejected.admission.is_none());
    assert!(rejected.published_seq.is_none());
    assert!(rejected.delivery_ref.is_none());

    let mut terminal_model = authorized_input_model();
    terminal_model
        .report_owner_state(BUNDLE, OwnerState::Terminal)
        .unwrap();
    let terminal = terminal_model.submit(CALLER, &normal_request(4)).unwrap();
    assert_eq!(terminal.admit_status, AdmitStatus::Terminal);
    assert!(terminal.transport.is_none());
    assert!(terminal.admission.is_none());
    assert!(terminal.published_seq.is_none());
    assert!(terminal.delivery_ref.is_none());
}

#[test]
fn owner_terminal_does_not_overwrite_historical_acceptance() {
    let mut model = accepted_owner_model();
    let request = normal_request(5);
    let accepted = model.submit(CALLER, &request).unwrap();
    assert_eq!(accepted.admit_status, AdmitStatus::Accepted);

    model
        .report_owner_state(BUNDLE, OwnerState::Terminal)
        .unwrap();
    // The already accepted request is an immutable historical fact.
    assert_eq!(model.submit(CALLER, &request).unwrap(), accepted);

    // A fresh request gets the owner's current terminal state and no new
    // transport or admission.
    let fresh = model.submit(CALLER, &normal_request(6)).unwrap();
    assert_eq!(fresh.admit_status, AdmitStatus::Terminal);
    assert!(fresh.transport.is_none());
    assert!(fresh.admission.is_none());
    assert_eq!(model.request_count(), 2);
}

#[test]
fn same_key_other_request_is_conflict_and_same_request_replays() {
    let mut model = accepted_owner_model();
    let request = normal_request(7);
    let accepted = model.submit(CALLER, &request).unwrap();

    let mut other_bundle = request;
    other_bundle.bundle = 62;
    assert_eq!(
        model.submit(CALLER, &other_bundle),
        Err(SubmitDenial::Conflict)
    );

    let mut other_input = request;
    other_input.input = StableRef {
        object: 51,
        version: 9,
    };
    assert_eq!(
        model.submit(CALLER, &other_input),
        Err(SubmitDenial::Conflict)
    );

    assert_eq!(model.request_count(), 1);
    assert_eq!(model.submit(CALLER, &request).unwrap(), accepted);
}

#[test]
fn immutable_input_version_is_required_and_current() {
    let mut model = SubmitAsyncModel::new(ENDPOINT, POLICY);
    model.authorize(CALLER).unwrap();
    model
        .report_owner_state(
            BUNDLE,
            OwnerState::Accepted {
                admission: ADMISSION,
            },
        )
        .unwrap();
    let request = normal_request(8);

    // No input version at all: refused before a request record or transport.
    assert_eq!(model.submit(CALLER, &request), Err(SubmitDenial::Stale));
    assert_eq!(model.request_count(), 0);

    // A registered mutable version cannot satisfy a StableRef.
    let mutable = StableRef {
        object: 52,
        version: 1,
    };
    model.register_input(mutable, false).unwrap();
    let mut mutable_request = request;
    mutable_request.input = mutable;
    assert_eq!(
        model.submit(CALLER, &mutable_request),
        Err(SubmitDenial::Stale)
    );

    model.register_input(INPUT, true).unwrap();
    let accepted = model.submit(CALLER, &request).unwrap();
    assert_eq!(accepted.admit_status, AdmitStatus::Accepted);

    // Retiring the immutable version makes its old StableRef stale, including
    // for a same-key replay: the current gate is rechecked.
    model.retire_input(INPUT).unwrap();
    assert_eq!(model.submit(CALLER, &request), Err(SubmitDenial::Stale));
    assert_eq!(model.request_count(), 1);
}

#[test]
fn partial_stream_tuple_is_invalid() {
    let mut model = sealed_stream_model(2);

    let mut missing_digest = chunk_request(9, 0);
    missing_digest.chunk_digest = None;
    assert_eq!(
        model.submit(CALLER, &missing_digest),
        Err(SubmitDenial::Invalid)
    );

    let mut missing_generation = chunk_request(10, 0);
    missing_generation.stream_generation = None;
    assert_eq!(
        model.submit(CALLER, &missing_generation),
        Err(SubmitDenial::Invalid)
    );

    assert_eq!(model.request_count(), 0);
}

#[test]
fn stream_requires_bound_attempt_and_matching_generation() {
    let mut unbound = authorized_input_model();
    assert_eq!(
        unbound.submit(CALLER, &chunk_request(11, 0)),
        Err(SubmitDenial::Stale)
    );

    let mut model = sealed_stream_model(2);
    let mut old_generation = chunk_request(12, 0);
    old_generation.stream_generation = Some(GENERATION - 1);
    assert_eq!(
        model.submit(CALLER, &old_generation),
        Err(SubmitDenial::Stale)
    );

    let mut foreign_binding = chunk_request(13, 0);
    foreign_binding.stream_binding = Some(BINDING + 1);
    assert_eq!(
        model.submit(CALLER, &foreign_binding),
        Err(SubmitDenial::Conflict)
    );
    assert_eq!(model.request_count(), 0);
}

#[test]
fn stream_tuple_must_match_sealed_digest_chunk_and_next_seq() {
    let mut unsealed = authorized_input_model();
    unsealed
        .bind_stream(BINDING, GENERATION, STREAM_ADMISSION, 2)
        .unwrap();
    assert_eq!(
        unsealed.submit(CALLER, &chunk_request(14, 0)),
        Err(SubmitDenial::Conflict)
    );

    let mut model = sealed_stream_model(2);
    let mut wrong_digest = chunk_request(15, 0);
    wrong_digest.chunk_digest = Some(DIGEST + 1);
    assert_eq!(
        model.submit(CALLER, &wrong_digest),
        Err(SubmitDenial::Conflict)
    );

    let mut wrong_chunk = chunk_request(16, 0);
    wrong_chunk.immutable_chunk = Some(VersionRef {
        object: CHUNK.object,
        version: CHUNK.version + 1,
    });
    assert_eq!(
        model.submit(CALLER, &wrong_chunk),
        Err(SubmitDenial::Conflict)
    );

    // Skipping the sealed next seq is not a publication.
    assert_eq!(
        model.submit(CALLER, &chunk_request(17, 1)),
        Err(SubmitDenial::Conflict)
    );
    assert_eq!(model.request_count(), 0);
    assert_eq!(model.stream_view().unwrap().next_seq, 0);
    assert_eq!(model.stream_view().unwrap().credits_remaining, 2);

    let accepted = model.submit(CALLER, &chunk_request(18, 0)).unwrap();
    assert_eq!(accepted.published_seq, Some(0));

    model.seal_next_chunk(DIGEST_2, CHUNK_2).unwrap();
    assert_eq!(
        model.submit(CALLER, &chunk_request(19, 2)),
        Err(SubmitDenial::Conflict)
    );
}

#[test]
fn stream_acceptance_publishes_delivery_and_replays_without_new_credit() {
    let mut model = sealed_stream_model(2);
    let request = chunk_request(20, 0);

    let accepted = model.submit(CALLER, &request).unwrap();
    assert_eq!(accepted.admit_status, AdmitStatus::Accepted);
    assert!(accepted.transport.is_some());
    assert_eq!(accepted.admission, Some(STREAM_ADMISSION));
    assert_eq!(accepted.published_seq, Some(0));
    let delivery = accepted.delivery_ref.unwrap();
    assert_eq!(
        delivery,
        DeliveryRef {
            stream_binding: BINDING,
            stream_generation: GENERATION,
            seq: 0,
        }
    );
    assert_eq!(model.request_count(), 1);
    assert_eq!(model.stream_view().unwrap().next_seq, 1);
    assert_eq!(model.stream_view().unwrap().credits_remaining, 1);
    assert_eq!(model.stream_view().unwrap().published_chunks, 1);

    // Same key and canonical request: same reply, no new credit.
    let replay = model.submit(CALLER, &request).unwrap();
    assert_eq!(replay, accepted);
    assert_eq!(model.request_count(), 1);
    assert_eq!(model.stream_view().unwrap().credits_remaining, 1);

    // A different key naming the same published seq/digest/chunk returns the
    // recorded published reference and charges no credit again.
    let duplicate = model.submit(CALLER, &chunk_request(21, 0)).unwrap();
    assert_eq!(duplicate.admit_status, AdmitStatus::Accepted);
    assert_eq!(duplicate.published_seq, Some(0));
    assert_eq!(duplicate.delivery_ref, Some(delivery));
    assert_eq!(model.request_count(), 2);
    assert_eq!(model.stream_view().unwrap().credits_remaining, 1);

    model.seal_next_chunk(DIGEST_2, CHUNK_2).unwrap();
    let mut second = chunk_request(22, 1);
    second.chunk_digest = Some(DIGEST_2);
    second.immutable_chunk = Some(CHUNK_2);
    let accepted_second = model.submit(CALLER, &second).unwrap();
    assert_eq!(accepted_second.published_seq, Some(1));
    assert_eq!(model.stream_view().unwrap().credits_remaining, 0);
}

#[test]
fn old_sequence_with_another_digest_conflicts_and_does_not_recharge() {
    let mut model = sealed_stream_model(3);
    let first = model.submit(CALLER, &chunk_request(30, 0)).unwrap();
    let delivery = first.delivery_ref.unwrap();

    let mut old_digest = chunk_request(31, 0);
    old_digest.chunk_digest = Some(DIGEST + 1);
    assert_eq!(
        model.submit(CALLER, &old_digest),
        Err(SubmitDenial::Conflict)
    );

    let mut old_chunk = chunk_request(32, 0);
    old_chunk.immutable_chunk = Some(VersionRef {
        object: CHUNK.object,
        version: CHUNK.version + 1,
    });
    assert_eq!(
        model.submit(CALLER, &old_chunk),
        Err(SubmitDenial::Conflict)
    );
    assert_eq!(model.stream_view().unwrap().credits_remaining, 2);
    assert_eq!(model.request_count(), 1);

    let duplicate = model.submit(CALLER, &chunk_request(33, 0)).unwrap();
    assert_eq!(duplicate.published_seq, first.published_seq);
    assert_eq!(duplicate.delivery_ref, Some(delivery));
    assert_eq!(model.stream_view().unwrap().credits_remaining, 2);
    assert_eq!(model.request_count(), 2);
}

#[test]
fn stream_credit_is_bounded_and_duplicate_does_not_recharge() {
    let mut model = sealed_stream_model(1);
    let first = model.submit(CALLER, &chunk_request(40, 0)).unwrap();
    model.seal_next_chunk(DIGEST_2, CHUNK_2).unwrap();

    let mut second = chunk_request(41, 1);
    second.chunk_digest = Some(DIGEST_2);
    second.immutable_chunk = Some(CHUNK_2);
    assert_eq!(model.submit(CALLER, &second), Err(SubmitDenial::Credit));

    let view = model.stream_view().unwrap();
    assert_eq!(view.next_seq, 1);
    assert_eq!(view.credits_remaining, 0);
    assert_eq!(view.published_chunks, 1);
    assert!(view.sealed);
    assert_eq!(model.request_count(), 1);

    assert_eq!(model.submit(CALLER, &chunk_request(40, 0)).unwrap(), first);
    assert_eq!(model.stream_view().unwrap().credits_remaining, 0);
}

#[test]
fn request_table_capacity_is_bounded_without_eviction() {
    let mut model = accepted_owner_model();
    let mut first = None;
    for key in 1..=MAX_REQUESTS as u64 {
        let reply = model.submit(CALLER, &normal_request(key)).unwrap();
        if key == 1 {
            first = Some(reply);
        }
    }
    assert_eq!(model.request_count(), MAX_REQUESTS);

    let extra = normal_request(MAX_REQUESTS as u64 + 1);
    assert_eq!(model.submit(CALLER, &extra), Err(SubmitDenial::Capacity));
    assert_eq!(model.request_count(), MAX_REQUESTS);

    // A full table still answers the existing key without evicting a record.
    assert_eq!(
        model.submit(CALLER, &normal_request(1)).unwrap(),
        first.unwrap()
    );
}

#[test]
fn cross_endpoint_and_old_endpoint_generation_are_rejected() {
    let mut model = accepted_owner_model();

    let mut foreign = normal_request(50);
    foreign.endpoint = EndpointRef {
        id: 4,
        generation: ENDPOINT.generation,
    };
    assert_eq!(model.submit(CALLER, &foreign), Err(SubmitDenial::Denied));

    let mut old_generation = normal_request(51);
    old_generation.endpoint = EndpointRef {
        id: ENDPOINT.id,
        generation: ENDPOINT.generation - 1,
    };
    assert_eq!(
        model.submit(CALLER, &old_generation),
        Err(SubmitDenial::Stale)
    );
    assert_eq!(model.request_count(), 0);
}

#[test]
fn missing_or_revoked_permission_is_denied_even_on_replay() {
    let mut model = accepted_owner_model();
    model.revoke_authorization();
    assert_eq!(
        model.submit(CALLER, &normal_request(52)),
        Err(SubmitDenial::Denied)
    );
    assert_eq!(model.request_count(), 0);

    model.authorize(CALLER).unwrap();
    let request = normal_request(53);
    let accepted = model.submit(CALLER, &request).unwrap();
    assert!(accepted.transport.is_some());
    // An authorized caller is required; a different caller is denied.
    assert_eq!(
        model.submit(CALLER + 1, &request),
        Err(SubmitDenial::Denied)
    );

    // The previously returned transport is not authority: revoke, then the
    // same accepted request's replay is denied before any cached reply.
    model.revoke_authorization();
    assert_eq!(model.submit(CALLER, &request), Err(SubmitDenial::Denied));

    // Restoring the same current opportunity lets the recorded reply replay.
    model.authorize(CALLER).unwrap();
    assert_eq!(model.submit(CALLER, &request).unwrap(), accepted);
}

#[test]
fn data_policy_gate_is_rechecked_on_replay_and_tracks_current_policy() {
    let mut model = accepted_owner_model();
    let request = normal_request(60);
    let accepted = model.submit(CALLER, &request).unwrap();
    assert_eq!(accepted.admit_status, AdmitStatus::Accepted);

    let mut other_policy = normal_request(61);
    other_policy.data_policy = Some(POLICY + 1);
    assert_eq!(
        model.submit(CALLER, &other_policy),
        Err(SubmitDenial::Denied)
    );
    assert_eq!(model.request_count(), 1);

    model.set_data_policy(POLICY + 1).unwrap();
    // The old request names the old policy: current gate refuses its replay.
    assert_eq!(model.submit(CALLER, &request), Err(SubmitDenial::Denied));

    let mut current = normal_request(62);
    current.data_policy = Some(POLICY + 1);
    assert_eq!(
        model.submit(CALLER, &current).unwrap().admit_status,
        AdmitStatus::Accepted
    );
    let mut unspecified = normal_request(63);
    unspecified.data_policy = None;
    assert_eq!(
        model.submit(CALLER, &unspecified).unwrap().admit_status,
        AdmitStatus::Accepted
    );
}

#[test]
fn terminal_stream_retains_published_prefix_and_refuses_new_chunks() {
    let mut model = sealed_stream_model(2);
    let request = chunk_request(70, 0);
    let accepted = model.submit(CALLER, &request).unwrap();
    assert!(accepted.delivery_ref.is_some());

    model.finish_stream(StreamOutcome::Failed).unwrap();
    assert_eq!(
        model.stream_view().unwrap().outcome,
        Some(StreamOutcome::Failed)
    );
    assert_eq!(model.stream_view().unwrap().published_chunks, 1);
    // A previously published chunk remains a delivery fact after a failure.
    assert_eq!(model.submit(CALLER, &request).unwrap(), accepted);

    assert_eq!(
        model.submit(CALLER, &chunk_request(71, 1)),
        Err(SubmitDenial::Closed)
    );
    assert_eq!(
        model.seal_next_chunk(DIGEST_2, CHUNK_2),
        Err(SubmitDenial::Closed)
    );
    assert_eq!(model.request_count(), 1);
    assert_eq!(model.stream_view().unwrap().next_seq, 1);
}

#[test]
fn stream_success_does_not_invent_published_delivery_or_accept_chunks() {
    let mut model = authorized_input_model();
    model
        .bind_stream(BINDING, GENERATION, STREAM_ADMISSION, 2)
        .unwrap();
    model.finish_stream(StreamOutcome::Success).unwrap();

    assert_eq!(
        model.submit(CALLER, &chunk_request(72, 0)),
        Err(SubmitDenial::Closed)
    );
    let view = model.stream_view().unwrap();
    assert_eq!(view.outcome, Some(StreamOutcome::Success));
    assert_eq!(view.next_seq, 0);
    assert_eq!(view.published_chunks, 0);
    assert_eq!(model.request_count(), 0);
}

#[test]
fn new_stream_generation_after_terminal_makes_old_requests_stale() {
    let mut model = sealed_stream_model(2);
    let request = chunk_request(80, 0);
    model.submit(CALLER, &request).unwrap();
    model.finish_stream(StreamOutcome::Success).unwrap();

    model
        .bind_stream(BINDING + 1, GENERATION + 1, STREAM_ADMISSION + 1, 2)
        .unwrap();
    assert_eq!(model.submit(CALLER, &request), Err(SubmitDenial::Stale));

    model.seal_next_chunk(DIGEST_2, CHUNK_2).unwrap();
    let mut fresh = chunk_request(81, 0);
    fresh.stream_binding = Some(BINDING + 1);
    fresh.stream_generation = Some(GENERATION + 1);
    fresh.chunk_digest = Some(DIGEST_2);
    fresh.immutable_chunk = Some(CHUNK_2);
    let reply = model.submit(CALLER, &fresh).unwrap();
    assert_eq!(reply.published_seq, Some(0));
    assert_eq!(
        reply.delivery_ref.unwrap().stream_generation,
        GENERATION + 1
    );
}

#[test]
fn stream_binding_credit_capacity_and_single_attempt_are_bounded() {
    let mut model = authorized_input_model();
    assert_eq!(
        model.bind_stream(BINDING, GENERATION, STREAM_ADMISSION, 0),
        Err(SubmitDenial::Invalid)
    );
    assert_eq!(
        model.bind_stream(
            BINDING,
            GENERATION,
            STREAM_ADMISSION,
            MAX_STREAM_CREDITS + 1
        ),
        Err(SubmitDenial::Capacity)
    );
    model
        .bind_stream(BINDING, GENERATION, STREAM_ADMISSION, 1)
        .unwrap();
    assert_eq!(
        model.bind_stream(BINDING + 1, GENERATION + 1, STREAM_ADMISSION + 1, 1),
        Err(SubmitDenial::Conflict)
    );
    model.seal_next_chunk(DIGEST, CHUNK).unwrap();
    assert_eq!(
        model
            .submit(CALLER, &chunk_request(82, 0))
            .unwrap()
            .published_seq,
        Some(0)
    );
}

#[test]
fn stream_attempt_is_separate_from_the_bundle_owner_admission() {
    let mut model = authorized_input_model();
    model
        .bind_stream(BINDING, GENERATION, STREAM_ADMISSION, 2)
        .unwrap();
    model.seal_next_chunk(DIGEST, CHUNK).unwrap();

    // No bundle owner state was reported (Pending), yet the already admitted
    // unique stream attempt can publish its chunk through the stream gate.
    let chunk = model.submit(CALLER, &chunk_request(90, 0)).unwrap();
    assert_eq!(chunk.admit_status, AdmitStatus::Accepted);
    assert_eq!(chunk.admission, Some(STREAM_ADMISSION));
    assert_eq!(chunk.published_seq, Some(0));

    // A normal request still asks the bundle owner and reports Pending, with
    // no transport/admission; the stream path did not admit the ordinary one.
    let normal = model.submit(CALLER, &normal_request(91)).unwrap();
    assert_eq!(normal.admit_status, AdmitStatus::Pending);
    assert!(normal.transport.is_none());
    assert!(normal.admission.is_none());
}
