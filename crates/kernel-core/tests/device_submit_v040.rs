//! Host pure-model tests for the unlinked F08 R7.10 slice
//! (`Submit` / `QueryCompletion` / `CancelDrain`).
//!
//! These exercise `security::device_submit_v040::DeviceSubmitModel` and
//! its F03 reservation handoff with synthetic registry values. They do not touch
//! CDI, a physical device, DMA, IOMMU, IRQ, a syscall table, an ABI or any
//! native QEMU/TestRegistry gate. R7.10 stays Proposed and all formal gates
//! remain NOT_RUN. No test claims a physical stop or a real device fact.

use cyxia_kernel_core::security::device_submit_v040::*;

#[path = "device_submit_v040/access.rs"]
mod access;

const PRINCIPAL: u64 = 7;
const PUBLISHER: u64 = 99;
const A: DeviceIdentity = DeviceIdentity {
    persistent_id: 0xA001,
};
const B: DeviceIdentity = DeviceIdentity {
    persistent_id: 0xB002,
};
const GEN: u64 = 5;
const CAP_VERSION: u64 = 3;
const QUEUE_ID: u64 = 0x101;
const QUEUE_GEN: u64 = 2;
const SLOT_CAPACITY: u16 = 4;
const CREDIT_CAPACITY: u16 = 6;

fn grant(
    principal: u64,
    identity: DeviceIdentity,
    scope: u32,
    device_generation: u64,
    authorization_generation: u64,
) -> Authorization {
    Authorization {
        principal,
        scope,
        device: identity,
        device_generation,
        authorization_generation,
    }
}

fn device_auth(
    identity: DeviceIdentity,
    scope: u32,
    device_generation: u64,
    authorization_generation: u64,
) -> Authorization {
    grant(
        PRINCIPAL,
        identity,
        scope,
        device_generation,
        authorization_generation,
    )
}

fn publisher_auth(identity: DeviceIdentity, generation: u64) -> Authorization {
    grant(PUBLISHER, identity, SCOPE_DEVICE_COMPLETION, generation, 1)
}

fn add_device_without_caps(model: &mut DeviceSubmitModel, identity: DeviceIdentity) {
    model
        .register_device(SubmitDeviceRegistration {
            identity,
            generation: GEN,
            capability_version: CAP_VERSION,
        })
        .unwrap();
}

fn add_device(model: &mut DeviceSubmitModel, identity: DeviceIdentity) {
    add_device_without_caps(model, identity);
    for capability in [CAP_QUEUE, CAP_SYNC] {
        model
            .publish_capability(
                identity,
                GEN,
                CAP_VERSION,
                capability,
                CapabilitySupport::Supported,
            )
            .unwrap();
    }
}

fn install_standard_authorizations(model: &mut DeviceSubmitModel, identity: DeviceIdentity) {
    model
        .install_authorization(device_auth(identity, SCOPE_DEVICE_SUBMIT, GEN, 1))
        .unwrap();
    model
        .install_authorization(device_auth(identity, SCOPE_DEVICE_CANCEL, GEN, 1))
        .unwrap();
    model
        .install_authorization(device_auth(identity, SCOPE_DEVICE_RESET, GEN, 1))
        .unwrap();
    model
        .install_authorization(publisher_auth(identity, GEN))
        .unwrap();
}

fn register_queue(
    model: &mut DeviceSubmitModel,
    identity: DeviceIdentity,
    queue_id: u64,
    slot_capacity: u16,
    credit_capacity: u16,
) {
    model
        .register_queue(SubmitQueueRegistration {
            identity,
            device_generation: GEN,
            capability_version: CAP_VERSION,
            queue_id,
            queue_generation: QUEUE_GEN,
            owner: PRINCIPAL,
            slot_capacity,
            credit_capacity,
        })
        .unwrap();
}

fn setup_with(slot_capacity: u16, credit_capacity: u16) -> DeviceSubmitModel {
    let mut model = DeviceSubmitModel::new();
    add_device(&mut model, A);
    add_device(&mut model, B);
    for identity in [A, B] {
        install_standard_authorizations(&mut model, identity);
    }
    register_queue(&mut model, A, QUEUE_ID, slot_capacity, credit_capacity);
    model
}

fn setup() -> DeviceSubmitModel {
    setup_with(SLOT_CAPACITY, CREDIT_CAPACITY)
}

fn request_for(identity: DeviceIdentity, queue_id: u64, key: u64) -> SubmitRequest {
    SubmitRequest {
        authority: device_auth(identity, SCOPE_DEVICE_SUBMIT, GEN, 1),
        identity,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        queue_id,
        queue_generation: QUEUE_GEN,
        owner: PRINCIPAL,
        submit_key: key,
        request_digest: 0xD1,
        input_version: 0x11,
        deadline: 100,
        credits: 1,
    }
}

fn submit_request(key: u64) -> SubmitRequest {
    request_for(A, QUEUE_ID, key)
}

fn submit(model: &mut DeviceSubmitModel, key: u64) -> SubmitRef {
    model.submit(&submit_request(key)).unwrap().submit
}

fn submit_on(
    model: &mut DeviceSubmitModel,
    identity: DeviceIdentity,
    queue_id: u64,
    key: u64,
) -> SubmitRef {
    model
        .submit(&request_for(identity, queue_id, key))
        .unwrap()
        .submit
}

fn query(model: &DeviceSubmitModel, submit: SubmitRef) -> CompletionReply {
    model
        .query_completion(&CompletionQueryRequest {
            authority: device_auth(
                submit.identity,
                SCOPE_DEVICE_SUBMIT,
                submit.device_generation,
                1,
            ),
            submit,
        })
        .unwrap()
}

fn publish(
    model: &mut DeviceSubmitModel,
    submit: SubmitRef,
    seq: u64,
    outcome: CompletionOutcome,
    expected_version: u64,
) -> Result<CompletionPublicationResult, SubmitDenial> {
    model.publish_completion(&CompletionPublication {
        authority: publisher_auth(submit.identity, submit.device_generation),
        submit,
        seq,
        outcome,
        expected_version,
    })
}

fn cancel_submission_request(submit: SubmitRef, expected_version: u64) -> CancelSubmissionRequest {
    CancelSubmissionRequest {
        authority: device_auth(
            submit.identity,
            SCOPE_DEVICE_CANCEL,
            submit.device_generation,
            1,
        ),
        submit,
        expected_version,
    }
}

fn cancel_drain_request() -> CancelDrainRequest {
    CancelDrainRequest {
        authority: device_auth(A, SCOPE_DEVICE_CANCEL, GEN, 1),
        identity: A,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        queue_id: QUEUE_ID,
        queue_generation: QUEUE_GEN,
        owner: PRINCIPAL,
    }
}

fn progress(model: &DeviceSubmitModel, request: &CancelDrainRequest) -> DrainProgress {
    model.drain_progress(request).unwrap()
}

#[test]
fn submit_binds_identity_and_same_key_same_digest_replays() {
    let mut model = setup();
    assert_eq!(DEVICE_SUBMIT_MODEL_VERSION, 1);
    let request = submit_request(0x1001);
    let first = model.submit(&request).unwrap();
    assert_eq!(first.disposition, SubmitDisposition::Admitted);
    let submit = first.submit;
    assert_eq!(submit.submit_id, 1);
    assert_eq!(submit.identity, A);
    assert_eq!(submit.device_generation, GEN);
    assert_eq!(submit.capability_version, CAP_VERSION);
    assert_eq!(submit.queue_id, QUEUE_ID);
    assert_eq!(submit.queue_generation, QUEUE_GEN);
    assert_eq!(submit.owner, PRINCIPAL);
    assert_eq!(submit.submit_key, 0x1001);
    assert_eq!(submit.request_digest, 0xD1);
    assert_eq!(submit.input_version, 0x11);
    assert_eq!(submit.deadline, 100);
    assert_eq!(submit.credits, 1);

    assert_eq!(model.submission_count(), 1);
    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 1);
    assert_eq!(snapshot.pending, 1);
    assert_eq!(snapshot.slots_used, 1);
    assert_eq!(snapshot.credits_used, 1);
    assert_eq!(snapshot.next_completion_seq, 1);

    let reply = query(&model, submit);
    assert_eq!(reply.state, CompletionState::Pending);
    assert!(!reply.cancel_requested);
    assert_eq!(reply.state_version, 1);
    assert_eq!(reply.reserved_credits, 1);
    assert!(!reply.is_success());

    let replay = model.submit(&request).unwrap();
    assert_eq!(replay.disposition, SubmitDisposition::Replayed);
    assert_eq!(replay.submit, submit);
    assert_eq!(model.submission_count(), 1);
    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.slots_used, 1);
    assert_eq!(snapshot.credits_used, 1);

    let mut different_digest = request;
    different_digest.request_digest = 0xD2;
    assert_eq!(
        model.submit(&different_digest).unwrap_err(),
        SubmitDenial::Conflict
    );

    let mut different_input = request;
    different_input.input_version = 0x12;
    assert_eq!(
        model.submit(&different_input).unwrap_err(),
        SubmitDenial::Conflict
    );

    let mut different_deadline = request;
    different_deadline.deadline = 101;
    assert_eq!(
        model.submit(&different_deadline).unwrap_err(),
        SubmitDenial::Conflict
    );

    let mut different_credits = request;
    different_credits.credits = 2;
    assert_eq!(
        model.submit(&different_credits).unwrap_err(),
        SubmitDenial::Conflict
    );

    // A new key is a new request; submit ids are dense and only an admission
    // consumes one.
    let second = model.submit(&submit_request(0x1002)).unwrap();
    assert_eq!(second.disposition, SubmitDisposition::Admitted);
    assert_eq!(second.submit.submit_id, 2);
    assert_eq!(model.submission_count(), 2);
}

#[test]
fn submit_requires_current_authority_and_generation_bindings() {
    let mut model = setup();
    let base = submit_request(0x2001);

    let mut wrong_scope = base;
    wrong_scope.authority = device_auth(A, SCOPE_DEVICE_CANCEL, GEN, 1);
    assert_eq!(
        model.submit(&wrong_scope).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut wrong_device = base;
    wrong_device.authority = device_auth(B, SCOPE_DEVICE_SUBMIT, GEN, 1);
    assert_eq!(
        model.submit(&wrong_device).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut unknown_scope = base;
    unknown_scope.authority = grant(PRINCIPAL, A, 1, GEN, 1);
    assert_eq!(
        model.submit(&unknown_scope).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut uninstalled = base;
    uninstalled.authority = grant(123, A, SCOPE_DEVICE_SUBMIT, GEN, 1);
    assert_eq!(
        model.submit(&uninstalled).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut wrong_owner = base;
    wrong_owner.owner = 8;
    assert_eq!(
        model.submit(&wrong_owner).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut stale_device = base;
    stale_device.device_generation = GEN - 1;
    assert_eq!(
        model.submit(&stale_device).unwrap_err(),
        SubmitDenial::Stale
    );

    let mut stale_capability = base;
    stale_capability.capability_version = CAP_VERSION + 1;
    assert_eq!(
        model.submit(&stale_capability).unwrap_err(),
        SubmitDenial::Stale
    );

    let mut stale_queue = base;
    stale_queue.queue_generation = QUEUE_GEN + 1;
    assert_eq!(model.submit(&stale_queue).unwrap_err(), SubmitDenial::Stale);

    // Replacing the authorization generation stales the old grant.
    model
        .install_authorization(device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 2))
        .unwrap();
    assert_eq!(model.submit(&base).unwrap_err(), SubmitDenial::Stale);
    let mut current = base;
    current.authority = device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 2);
    assert_eq!(
        model.submit(&current).unwrap().disposition,
        SubmitDisposition::Admitted
    );

    assert_eq!(model.submission_count(), 1);
    assert_eq!(
        model
            .install_authorization(device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 1))
            .unwrap_err(),
        SubmitDenial::Stale
    );
}

#[test]
fn submit_requires_supported_queue_and_sync_capabilities() {
    let mut model = DeviceSubmitModel::new();
    add_device_without_caps(&mut model, A);
    install_standard_authorizations(&mut model, A);
    register_queue(&mut model, A, QUEUE_ID, SLOT_CAPACITY, CREDIT_CAPACITY);
    let request = submit_request(0x3001);

    // No facts: absence is Unknown, not permission.
    assert_eq!(model.submit(&request).unwrap_err(), SubmitDenial::Unknown);
    model
        .publish_capability(A, GEN, CAP_VERSION, CAP_QUEUE, CapabilitySupport::Supported)
        .unwrap();
    assert_eq!(model.submit(&request).unwrap_err(), SubmitDenial::Unknown);
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_SYNC,
            CapabilitySupport::Unsupported,
        )
        .unwrap();
    assert_eq!(
        model.submit(&request).unwrap_err(),
        SubmitDenial::UnsupportedCapability
    );
    model
        .publish_capability(A, GEN, CAP_VERSION, CAP_SYNC, CapabilitySupport::Supported)
        .unwrap();
    assert_eq!(
        model.submit(&request).unwrap().disposition,
        SubmitDisposition::Admitted
    );
    assert_eq!(
        model
            .publish_capability(
                A,
                GEN,
                CAP_VERSION + 1,
                CAP_QUEUE,
                CapabilitySupport::Supported
            )
            .unwrap_err(),
        SubmitDenial::Conflict
    );
}

#[test]
fn queue_slots_and_credits_are_bounded_and_full_rejection_changes_nothing() {
    let mut model = setup_with(2, 3);
    let mut first_request = submit_request(0x4001);
    first_request.credits = 2;
    let first = model.submit(&first_request).unwrap();
    assert_eq!(first.disposition, SubmitDisposition::Admitted);
    let first_submit = first.submit;

    let mut too_many_credits = submit_request(0x4002);
    too_many_credits.credits = 2;
    assert_eq!(
        model.submit(&too_many_credits).unwrap_err(),
        SubmitDenial::Capacity
    );
    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 1);
    assert_eq!(snapshot.slots_used, 1);
    assert_eq!(snapshot.credits_used, 2);
    assert_eq!(snapshot.next_completion_seq, 1);
    assert_eq!(query(&model, first_submit).state_version, 1);

    let mut second_request = submit_request(0x4003);
    second_request.credits = 1;
    let second = model.submit(&second_request).unwrap().submit;
    assert_eq!(second.submit_id, 2);

    // Slots and credits are both full now.
    let mut third_request = submit_request(0x4004);
    third_request.credits = 1;
    assert_eq!(
        model.submit(&third_request).unwrap_err(),
        SubmitDenial::Capacity
    );

    let mut zero_credits = submit_request(0x4005);
    zero_credits.credits = 0;
    assert_eq!(
        model.submit(&zero_credits).unwrap_err(),
        SubmitDenial::Invalid
    );

    // The identical key replays even while full: that is not an admission.
    let replay = model.submit(&first_request).unwrap();
    assert_eq!(replay.disposition, SubmitDisposition::Replayed);
    assert_eq!(replay.submit, first_submit);

    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 2);
    assert_eq!(snapshot.slots_used, 2);
    assert_eq!(snapshot.credits_used, 3);
    assert_eq!(snapshot.next_completion_seq, 1);
    assert_eq!(model.submission_count(), 2);

    // A credit-only refusal must not consume credit or a submit id.
    let mut credit_model = setup_with(4, 3);
    let mut oversized = submit_request(0x4010);
    oversized.credits = 4;
    assert_eq!(
        credit_model.submit(&oversized).unwrap_err(),
        SubmitDenial::Capacity
    );
    assert_eq!(credit_model.submission_count(), 0);
    let snapshot = progress(&credit_model, &cancel_drain_request());
    assert_eq!(snapshot.slots_used, 0);
    assert_eq!(snapshot.credits_used, 0);
    let mut fits = submit_request(0x4011);
    fits.credits = 3;
    let fits = credit_model.submit(&fits).unwrap();
    assert_eq!(fits.disposition, SubmitDisposition::Admitted);
    assert_eq!(fits.submit.submit_id, 1);
    let snapshot = progress(&credit_model, &cancel_drain_request());
    assert_eq!(snapshot.slots_used, 1);
    assert_eq!(snapshot.credits_used, 3);
}

#[test]
fn model_wide_submission_storage_is_bounded() {
    let capacity = MAX_SUBMISSIONS as u16;
    let mut model = setup_with(capacity, 20);
    register_queue(&mut model, B, QUEUE_ID + 1, capacity, 20);

    for index in 0..4u64 {
        let _ = submit_on(&mut model, A, QUEUE_ID, 0x4100 + index);
        let _ = submit_on(&mut model, B, QUEUE_ID + 1, 0x4110 + index);
    }
    assert_eq!(model.submission_count(), MAX_SUBMISSIONS);

    // Both queues still have a free slot and credits, but the model-wide
    // submission array is full.
    assert_eq!(
        model.submit(&submit_request(0x4120)).unwrap_err(),
        SubmitDenial::Capacity
    );
    let b_request = request_for(B, QUEUE_ID + 1, 0x4121);
    assert_eq!(
        model.submit(&b_request).unwrap_err(),
        SubmitDenial::Capacity
    );
    assert_eq!(model.submission_count(), MAX_SUBMISSIONS);
}

#[test]
fn query_completion_returns_only_published_facts_and_duplicates_do_not_change_them() {
    let mut model = setup();
    let submit = submit(&mut model, 0x5001);
    let pending = query(&model, submit);
    assert_eq!(pending.state, CompletionState::Pending);
    assert_eq!(pending.state_version, 1);

    let published = publish(
        &mut model,
        submit,
        1,
        CompletionOutcome::Success,
        pending.state_version,
    )
    .unwrap();
    assert_eq!(
        published,
        CompletionPublicationResult::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    let reply = query(&model, submit);
    assert_eq!(
        reply.state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert!(reply.is_success());
    assert_eq!(reply.state_version, 2);
    assert_eq!(reply.reserved_credits, 1);

    // The exact duplicate is idempotent even when the caller presents the
    // pre-publication CAS version.
    let duplicate = publish(
        &mut model,
        submit,
        1,
        CompletionOutcome::Success,
        pending.state_version,
    )
    .unwrap();
    assert_eq!(
        duplicate,
        CompletionPublicationResult::AlreadyPublished(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(query(&model, submit).state_version, 2);

    // A different outcome or a second completion for the same submission is
    // refused and never changes the stored result.
    assert_eq!(
        publish(&mut model, submit, 1, CompletionOutcome::Failed, 2).unwrap_err(),
        SubmitDenial::Conflict
    );
    assert_eq!(
        publish(&mut model, submit, 2, CompletionOutcome::Success, 2).unwrap_err(),
        SubmitDenial::Conflict
    );
    let still = query(&model, submit);
    assert_eq!(
        still.state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(still.state_version, 2);
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        2
    );
}

#[test]
fn unknown_completion_outcome_is_not_success_and_retains_obligations() {
    let mut model = setup();
    let first = submit(&mut model, 0x6001);
    let first_version = query(&model, first).state_version;
    publish(
        &mut model,
        first,
        1,
        CompletionOutcome::Unknown,
        first_version,
    )
    .unwrap();
    let reply = query(&model, first);
    assert_eq!(
        reply.state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Unknown,
        })
    );
    assert!(!reply.is_success());
    assert!(!CompletionOutcome::Unknown.is_success());
    assert_ne!(CompletionOutcome::Unknown, CompletionOutcome::Success);
    assert_eq!(reply.state_version, 2);

    let second = submit(&mut model, 0x6002);
    let second_version = query(&model, second).state_version;
    publish(
        &mut model,
        second,
        2,
        CompletionOutcome::Success,
        second_version,
    )
    .unwrap();

    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 2);
    assert_eq!(snapshot.unknown, 1);
    assert_eq!(snapshot.succeeded, 1);
    assert_eq!(snapshot.pending, 0);
    assert_eq!(snapshot.slots_used, 2);
    assert_eq!(snapshot.credits_used, 2);
    assert_eq!(snapshot.next_completion_seq, 3);

    // Even after cancellation the Unknown outcome remains Unknown and the
    // model never releases credit or reduces the obligation count.
    let receipt = model.cancel_drain(&cancel_drain_request()).unwrap();
    assert_eq!(receipt.progress.retained, 2);
    assert_eq!(receipt.progress.unknown, 1);
    assert_eq!(receipt.progress.credits_used, 2);
    assert_eq!(query(&model, first).state, reply.state);
}

#[test]
fn out_of_order_completions_stay_attributed_to_their_own_submit() {
    let mut model = setup();
    let first = submit(&mut model, 0x7001);
    let second = submit(&mut model, 0x7002);
    let third = submit(&mut model, 0x7003);
    let first_version = query(&model, first).state_version;
    let second_version = query(&model, second).state_version;
    let third_version = query(&model, third).state_version;

    // Finish in reverse submission order; the queue's completion sequence is
    // publication order, not submission order.
    assert_eq!(
        publish(
            &mut model,
            third,
            1,
            CompletionOutcome::Success,
            third_version
        )
        .unwrap(),
        CompletionPublicationResult::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(query(&model, second).state, CompletionState::Pending);
    assert_eq!(query(&model, first).state, CompletionState::Pending);
    assert_eq!(
        publish(
            &mut model,
            first,
            2,
            CompletionOutcome::Failed,
            first_version
        )
        .unwrap(),
        CompletionPublicationResult::Published(CompletionFact {
            seq: 2,
            outcome: CompletionOutcome::Failed,
        })
    );
    assert_eq!(
        publish(
            &mut model,
            second,
            3,
            CompletionOutcome::Success,
            second_version
        )
        .unwrap(),
        CompletionPublicationResult::Published(CompletionFact {
            seq: 3,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(
        query(&model, first).state,
        CompletionState::Published(CompletionFact {
            seq: 2,
            outcome: CompletionOutcome::Failed,
        })
    );
    assert_eq!(
        query(&model, second).state,
        CompletionState::Published(CompletionFact {
            seq: 3,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(
        query(&model, third).state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );

    let before = query(&model, second);
    assert_eq!(
        publish(
            &mut model,
            second,
            3,
            CompletionOutcome::Success,
            second_version
        )
        .unwrap(),
        CompletionPublicationResult::AlreadyPublished(CompletionFact {
            seq: 3,
            outcome: CompletionOutcome::Success,
        })
    );
    assert_eq!(
        publish(&mut model, second, 3, CompletionOutcome::Failed, 2).unwrap_err(),
        SubmitDenial::Conflict
    );
    let after = query(&model, second);
    assert_eq!(after.state, before.state);
    assert_eq!(after.state_version, before.state_version);
    assert_eq!(query(&model, first).state_version, 2);
    assert_eq!(query(&model, third).state_version, 2);

    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 3);
    assert_eq!(snapshot.succeeded, 2);
    assert_eq!(snapshot.failed, 1);
    assert_eq!(snapshot.next_completion_seq, 4);
}

#[test]
fn completion_sequence_must_be_dense_next_and_old_sequence_is_stale() {
    let mut model = setup();
    let first = submit(&mut model, 0x8001);
    let second = submit(&mut model, 0x8002);
    let first_version = query(&model, first).state_version;
    let second_version = query(&model, second).state_version;

    assert_eq!(
        publish(
            &mut model,
            first,
            0,
            CompletionOutcome::Success,
            first_version
        )
        .unwrap_err(),
        SubmitDenial::Invalid
    );
    assert_eq!(
        publish(
            &mut model,
            first,
            2,
            CompletionOutcome::Success,
            first_version
        )
        .unwrap_err(),
        SubmitDenial::Sequence
    );
    assert_eq!(query(&model, first).state, CompletionState::Pending);
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        1
    );

    publish(
        &mut model,
        first,
        1,
        CompletionOutcome::Success,
        first_version,
    )
    .unwrap();

    // A second submission cannot consume a sequence already used.
    assert_eq!(
        publish(
            &mut model,
            second,
            1,
            CompletionOutcome::Success,
            second_version
        )
        .unwrap_err(),
        SubmitDenial::Stale
    );
    // A gap is not accepted either.
    assert_eq!(
        publish(
            &mut model,
            second,
            3,
            CompletionOutcome::Success,
            second_version
        )
        .unwrap_err(),
        SubmitDenial::Sequence
    );
    // The exact duplicate of the existing fact is still idempotent.
    assert_eq!(
        publish(
            &mut model,
            first,
            1,
            CompletionOutcome::Success,
            first_version
        )
        .unwrap(),
        CompletionPublicationResult::AlreadyPublished(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );

    // A lost CAS expectation consumes no sequence.
    assert_eq!(
        publish(
            &mut model,
            second,
            2,
            CompletionOutcome::Success,
            second_version + 1
        )
        .unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(query(&model, second).state, CompletionState::Pending);
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        2
    );

    publish(
        &mut model,
        second,
        2,
        CompletionOutcome::Success,
        second_version,
    )
    .unwrap();
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        3
    );
}

#[test]
fn completion_publication_requires_a_distinct_current_publisher_authority() {
    let mut model = setup();
    let submit = submit(&mut model, 0x9001);
    let version = query(&model, submit).state_version;

    // The submitter's own grant cannot publish a completion.
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 1),
                submit,
                seq: 1,
                outcome: CompletionOutcome::Success,
                expected_version: version,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    // A publisher grant for another device cannot publish on this handle.
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: publisher_auth(B, GEN),
                submit,
                seq: 1,
                outcome: CompletionOutcome::Success,
                expected_version: version,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    // An uninstalled publisher grant is also refused.
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: grant(123, A, SCOPE_DEVICE_COMPLETION, GEN, 1),
                submit,
                seq: 1,
                outcome: CompletionOutcome::Success,
                expected_version: version,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    assert_eq!(query(&model, submit).state, CompletionState::Pending);

    // A stale CAS expectation consumes no sequence.
    assert_eq!(
        publish(
            &mut model,
            submit,
            1,
            CompletionOutcome::Success,
            version + 1
        )
        .unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        1
    );

    // A handle with a different generation/queue/digest does not match the
    // stored record and has no effect.
    let mut tampered = submit;
    tampered.queue_generation += 1;
    assert_eq!(
        publish(&mut model, tampered, 1, CompletionOutcome::Success, version).unwrap_err(),
        SubmitDenial::Stale
    );
    let mut tampered = submit;
    tampered.request_digest = 0xD2;
    assert_eq!(
        publish(&mut model, tampered, 1, CompletionOutcome::Success, version).unwrap_err(),
        SubmitDenial::Stale
    );
    let mut tampered = submit;
    tampered.device_generation = GEN - 1;
    assert_eq!(
        publish(&mut model, tampered, 1, CompletionOutcome::Success, version).unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(query(&model, submit).state, CompletionState::Pending);

    // The exact current publisher grant + handle + sequence + version works.
    assert!(matches!(
        publish(&mut model, submit, 1, CompletionOutcome::Success, version).unwrap(),
        CompletionPublicationResult::Published(_)
    ));
    assert!(query(&model, submit).is_success());
}

#[test]
fn cancel_drain_closes_admission_keeps_obligations_and_old_results() {
    let mut model = setup();
    let first = submit(&mut model, 0xA001);
    let second = submit(&mut model, 0xA002);
    let first_version = query(&model, first).state_version;
    publish(
        &mut model,
        first,
        1,
        CompletionOutcome::Success,
        first_version,
    )
    .unwrap();

    let request = cancel_drain_request();
    let receipt = model.cancel_drain(&request).unwrap();
    assert!(!receipt.already_closed);
    let snapshot = receipt.progress;
    assert!(snapshot.closed);
    assert_eq!(snapshot.retained, 2);
    assert_eq!(snapshot.succeeded, 1);
    assert_eq!(snapshot.pending, 1);
    assert_eq!(snapshot.slots_used, 2);
    assert_eq!(snapshot.credits_used, 2);
    assert_eq!(snapshot.slot_capacity, SLOT_CAPACITY);
    assert_eq!(snapshot.credit_capacity, CREDIT_CAPACITY);
    assert_eq!(snapshot.next_completion_seq, 2);

    // The already published completion stays queryable and unchanged.
    let old = query(&model, first);
    assert_eq!(
        old.state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert!(old.is_success());

    // New admission is refused; the refusal consumes no slot.
    assert_eq!(
        model.submit(&submit_request(0xA003)).unwrap_err(),
        SubmitDenial::Closed
    );
    assert_eq!(model.submission_count(), 2);

    // A same-key same-binding retry is not a new admission.
    let replay = model.submit(&submit_request(0xA001)).unwrap();
    assert_eq!(replay.disposition, SubmitDisposition::Replayed);
    assert_eq!(replay.submit, first);

    // Drain continues: the already-admitted request may still publish a real
    // completion, and the old completion is not disturbed.
    let second_version = query(&model, second).state_version;
    publish(
        &mut model,
        second,
        2,
        CompletionOutcome::Failed,
        second_version,
    )
    .unwrap();
    assert_eq!(
        query(&model, second).state,
        CompletionState::Published(CompletionFact {
            seq: 2,
            outcome: CompletionOutcome::Failed,
        })
    );
    assert_eq!(query(&model, first).state, old.state);

    let repeated = model.cancel_drain(&request).unwrap();
    assert!(repeated.already_closed);
    assert_eq!(repeated.progress.retained, 2);
    assert_eq!(repeated.progress.succeeded, 1);
    assert_eq!(repeated.progress.failed, 1);
    assert_eq!(repeated.progress.pending, 0);
    assert_eq!(repeated.progress.slots_used, 2);
    assert_eq!(repeated.progress.credits_used, 2);
    assert_eq!(repeated.progress.next_completion_seq, 3);
    assert_eq!(model.submission_count(), 2);
}

#[test]
fn cancel_drain_requires_current_cancel_authority_and_exact_binding() {
    let mut model = setup();
    model.submit(&submit_request(0xB001)).unwrap();
    let base = cancel_drain_request();

    let mut wrong_scope = base;
    wrong_scope.authority = device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 1);
    assert_eq!(
        model.cancel_drain(&wrong_scope).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut wrong_owner = base;
    wrong_owner.owner = 8;
    assert_eq!(
        model.cancel_drain(&wrong_owner).unwrap_err(),
        SubmitDenial::Denied
    );

    let mut stale_queue = base;
    stale_queue.queue_generation = QUEUE_GEN + 1;
    assert_eq!(
        model.cancel_drain(&stale_queue).unwrap_err(),
        SubmitDenial::Stale
    );

    let mut stale_device = base;
    stale_device.device_generation = GEN - 1;
    assert_eq!(
        model.cancel_drain(&stale_device).unwrap_err(),
        SubmitDenial::Stale
    );

    let mut stale_capability = base;
    stale_capability.capability_version = CAP_VERSION + 1;
    assert_eq!(
        model.cancel_drain(&stale_capability).unwrap_err(),
        SubmitDenial::Stale
    );

    assert!(!model.drain_progress(&base).unwrap().closed);
    assert_eq!(
        model.submit(&submit_request(0xB002)).unwrap().disposition,
        SubmitDisposition::Admitted
    );
    assert!(model.cancel_drain(&base).unwrap().progress.closed);
}

#[test]
fn request_cancel_is_intent_and_a_single_cas_settles_the_completion_race() {
    let mut model = setup();
    let first = submit(&mut model, 0xC001);
    let before = query(&model, first);
    assert_eq!(before.state_version, 1);

    assert_eq!(
        model
            .request_cancel(&cancel_submission_request(first, before.state_version))
            .unwrap(),
        CancelSubmissionOutcome::Requested
    );
    let after_cancel = query(&model, first);
    assert_eq!(after_cancel.state, CompletionState::Pending);
    assert!(after_cancel.cancel_requested);
    assert!(!after_cancel.is_success());
    assert_eq!(after_cancel.state_version, 2);
    assert_eq!(after_cancel.reserved_credits, 1);

    // The intent is idempotent and releases nothing.
    assert_eq!(
        model
            .request_cancel(&cancel_submission_request(first, before.state_version))
            .unwrap(),
        CancelSubmissionOutcome::AlreadyRequested
    );
    let snapshot = progress(&model, &cancel_drain_request());
    assert_eq!(snapshot.retained, 1);
    assert_eq!(snapshot.cancel_requested, 1);
    assert_eq!(snapshot.slots_used, 1);
    assert_eq!(snapshot.credits_used, 1);

    // A completion using the pre-cancel CAS expectation lost the race and
    // consumes no sequence. The intent is not a physical-stop proof.
    assert_eq!(
        publish(
            &mut model,
            first,
            1,
            CompletionOutcome::Success,
            before.state_version
        )
        .unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(query(&model, first).state, CompletionState::Pending);
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        1
    );

    // A later authenticated completion is still a real fact; the cancel
    // intent remains visible and the credit obligation stays reserved.
    assert_eq!(
        publish(
            &mut model,
            first,
            1,
            CompletionOutcome::Success,
            after_cancel.state_version
        )
        .unwrap(),
        CompletionPublicationResult::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    let after_publish = query(&model, first);
    assert_eq!(
        after_publish.state,
        CompletionState::Published(CompletionFact {
            seq: 1,
            outcome: CompletionOutcome::Success,
        })
    );
    assert!(after_publish.cancel_requested);
    assert_eq!(after_publish.state_version, 3);
    assert!(after_publish.is_success());
    assert_eq!(progress(&model, &cancel_drain_request()).credits_used, 1);

    // Completion first: a later cancel cannot overwrite the result.
    let second = submit(&mut model, 0xC002);
    let second_version = query(&model, second).state_version;
    publish(
        &mut model,
        second,
        2,
        CompletionOutcome::Failed,
        second_version,
    )
    .unwrap();
    assert_eq!(
        model
            .request_cancel(&cancel_submission_request(second, second_version))
            .unwrap(),
        CancelSubmissionOutcome::AlreadyPublished(CompletionFact {
            seq: 2,
            outcome: CompletionOutcome::Failed,
        })
    );
    let second_reply = query(&model, second);
    assert_eq!(
        second_reply.state,
        CompletionState::Published(CompletionFact {
            seq: 2,
            outcome: CompletionOutcome::Failed,
        })
    );
    assert_eq!(second_reply.state_version, second_version + 1);
    assert!(!second_reply.cancel_requested);

    // A stale CAS expectation cannot record an intent on a pending record.
    let third = submit(&mut model, 0xC003);
    let third_version = query(&model, third).state_version;
    assert_eq!(
        model
            .request_cancel(&cancel_submission_request(third, third_version + 1))
            .unwrap_err(),
        SubmitDenial::Stale
    );
    assert!(!query(&model, third).cancel_requested);
    assert_eq!(query(&model, third).state_version, third_version);
}

#[test]
fn after_cancel_a_forged_completion_cannot_masquerade_as_success() {
    let mut model = setup();
    let submit = submit(&mut model, 0xD001);
    let version = query(&model, submit).state_version;
    let close = model.cancel_drain(&cancel_drain_request()).unwrap();
    assert!(close.progress.closed);

    // The submitter's grant cannot forge a completion after cancellation.
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 1),
                submit,
                seq: 1,
                outcome: CompletionOutcome::Success,
                expected_version: version,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    // A stale CAS expectation is refused after the queue is closed.
    assert_eq!(
        publish(
            &mut model,
            submit,
            1,
            CompletionOutcome::Success,
            version + 1
        )
        .unwrap_err(),
        SubmitDenial::Stale
    );
    // A wrong sequence is refused after the queue is closed.
    assert_eq!(
        publish(&mut model, submit, 2, CompletionOutcome::Success, version).unwrap_err(),
        SubmitDenial::Sequence
    );
    // A handle copied from another device is stale; it cannot address this
    // submission even with a valid publisher grant for that other device.
    let mut cross = submit;
    cross.identity = B;
    assert_eq!(
        publish(&mut model, cross, 1, CompletionOutcome::Success, version).unwrap_err(),
        SubmitDenial::Stale
    );

    let reply = query(&model, submit);
    assert_eq!(reply.state, CompletionState::Pending);
    assert!(!reply.is_success());
    assert_eq!(
        progress(&model, &cancel_drain_request()).next_completion_seq,
        1
    );
    assert_eq!(progress(&model, &cancel_drain_request()).retained, 1);

    // Only a current publisher grant, the exact handle, the next sequence and
    // the current CAS version can publish; it does not rewrite cancel intent.
    assert!(matches!(
        publish(&mut model, submit, 1, CompletionOutcome::Success, version).unwrap(),
        CompletionPublicationResult::Published(_)
    ));
    assert!(query(&model, submit).is_success());
    assert_eq!(progress(&model, &cancel_drain_request()).retained, 1);
    assert_eq!(progress(&model, &cancel_drain_request()).credits_used, 1);
}

#[test]
fn cross_device_handles_and_submit_keys_are_rejected() {
    let mut model = setup();
    register_queue(&mut model, B, QUEUE_ID + 1, SLOT_CAPACITY, CREDIT_CAPACITY);
    let a = submit(&mut model, 0xE001);
    let b = submit_on(&mut model, B, QUEUE_ID + 1, 0xE002);
    assert_ne!(a.submit_id, b.submit_id);

    // A B-scoped authority cannot query A's handle.
    assert_eq!(
        model
            .query_completion(&CompletionQueryRequest {
                authority: device_auth(B, SCOPE_DEVICE_SUBMIT, GEN, 1),
                submit: a,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    // A B-shaped handle reusing A's submit_id does not match its record.
    let mut forged = a;
    forged.identity = B;
    assert_eq!(
        model
            .query_completion(&CompletionQueryRequest {
                authority: device_auth(B, SCOPE_DEVICE_SUBMIT, GEN, 1),
                submit: forged,
            })
            .unwrap_err(),
        SubmitDenial::Stale
    );
    // A B publisher cannot publish on A's handle, and a B cancel authority
    // cannot record intent on it.
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: publisher_auth(B, GEN),
                submit: a,
                seq: 1,
                outcome: CompletionOutcome::Success,
                expected_version: 1,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );
    assert_eq!(
        model
            .request_cancel(&CancelSubmissionRequest {
                authority: device_auth(B, SCOPE_DEVICE_CANCEL, GEN, 1),
                submit: a,
                expected_version: 1,
            })
            .unwrap_err(),
        SubmitDenial::Denied
    );

    // A submit key is model-wide: reusing A's key for B conflicts, while a
    // fresh key on B is admitted.
    assert_eq!(
        model
            .submit(&request_for(B, QUEUE_ID + 1, 0xE001))
            .unwrap_err(),
        SubmitDenial::Conflict
    );
    let b2 = model
        .submit(&request_for(B, QUEUE_ID + 1, 0xE003))
        .unwrap()
        .submit;
    assert_eq!(b2.identity, B);
    assert_eq!(model.submission_count(), 3);
    assert_eq!(query(&model, b).state, CompletionState::Pending);
    assert_eq!(query(&model, b2).state, CompletionState::Pending);
}

#[test]
fn device_generation_advance_stales_old_handles_but_keeps_obligations() {
    let mut model = setup();
    let submit = submit(&mut model, 0xF001);
    let version = query(&model, submit).state_version;
    publish(&mut model, submit, 1, CompletionOutcome::Unknown, version).unwrap();
    assert_eq!(query(&model, submit).state_version, 2);
    assert_eq!(model.submission_count(), 1);

    // Generation advance needs the separate reset scope.
    let mut advance = GenerationAdvanceRequest {
        authority: device_auth(A, SCOPE_DEVICE_SUBMIT, GEN, 1),
        identity: A,
        device_generation: GEN,
        new_device_generation: GEN + 1,
        new_capability_version: CAP_VERSION + 1,
    };
    assert_eq!(
        model.advance_device_generation(&advance).unwrap_err(),
        SubmitDenial::Denied
    );
    advance.authority = device_auth(A, SCOPE_DEVICE_RESET, GEN, 1);
    let receipt = model.advance_device_generation(&advance).unwrap();
    assert_eq!(receipt.previous_generation, GEN);
    assert_eq!(receipt.new_generation, GEN + 1);
    assert_eq!(receipt.new_capability_version, CAP_VERSION + 1);

    // The old obligation is still stored; only the old generation is stale.
    assert_eq!(model.submission_count(), 1);
    assert_eq!(
        model.submit(&submit_request(0xF002)).unwrap_err(),
        SubmitDenial::Stale
    );

    // Reinstall current-generation grants. The old handle is still refused.
    model
        .install_authorization(device_auth(A, SCOPE_DEVICE_SUBMIT, GEN + 1, 2))
        .unwrap();
    model
        .install_authorization(device_auth(A, SCOPE_DEVICE_CANCEL, GEN + 1, 2))
        .unwrap();
    model
        .install_authorization(grant(PUBLISHER, A, SCOPE_DEVICE_COMPLETION, GEN + 1, 2))
        .unwrap();
    assert_eq!(
        model
            .query_completion(&CompletionQueryRequest {
                authority: device_auth(A, SCOPE_DEVICE_SUBMIT, GEN + 1, 2),
                submit,
            })
            .unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(
        model
            .publish_completion(&CompletionPublication {
                authority: grant(PUBLISHER, A, SCOPE_DEVICE_COMPLETION, GEN + 1, 2),
                submit,
                seq: 2,
                outcome: CompletionOutcome::Success,
                expected_version: 2,
            })
            .unwrap_err(),
        SubmitDenial::Stale
    );
    assert_eq!(
        model
            .request_cancel(&CancelSubmissionRequest {
                authority: device_auth(A, SCOPE_DEVICE_CANCEL, GEN + 1, 2),
                submit,
                expected_version: 2,
            })
            .unwrap_err(),
        SubmitDenial::Stale
    );

    // Capability facts were cleared with the generation change. Republish
    // and register a new queue in the new generation to admit a fresh request.
    assert_eq!(
        model
            .publish_capability(A, GEN, CAP_VERSION, CAP_QUEUE, CapabilitySupport::Supported)
            .unwrap_err(),
        SubmitDenial::Stale
    );
    for capability in [CAP_QUEUE, CAP_SYNC] {
        model
            .publish_capability(
                A,
                GEN + 1,
                CAP_VERSION + 1,
                capability,
                CapabilitySupport::Supported,
            )
            .unwrap();
    }
    model
        .register_queue(SubmitQueueRegistration {
            identity: A,
            device_generation: GEN + 1,
            capability_version: CAP_VERSION + 1,
            queue_id: QUEUE_ID + 1,
            queue_generation: QUEUE_GEN + 1,
            owner: PRINCIPAL,
            slot_capacity: 2,
            credit_capacity: 2,
        })
        .unwrap();
    let mut fresh = submit_request(0xF003);
    fresh.authority = device_auth(A, SCOPE_DEVICE_SUBMIT, GEN + 1, 2);
    fresh.device_generation = GEN + 1;
    fresh.capability_version = CAP_VERSION + 1;
    fresh.queue_id = QUEUE_ID + 1;
    fresh.queue_generation = QUEUE_GEN + 1;
    let fresh = model.submit(&fresh).unwrap();
    assert_eq!(fresh.disposition, SubmitDisposition::Admitted);
    assert_eq!(model.submission_count(), 2);
    let fresh_reply = model
        .query_completion(&CompletionQueryRequest {
            authority: device_auth(A, SCOPE_DEVICE_SUBMIT, GEN + 1, 2),
            submit: fresh.submit,
        })
        .unwrap();
    assert_eq!(fresh_reply.state, CompletionState::Pending);
}
