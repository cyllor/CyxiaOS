//! Host pure-model tests for the F04 R7.10 `BufferTransfer` candidate slice
//! (R3-ICD-005).
//!
//! These tests exercise only `security::buffer_transfer_v040::TransferModel`:
//! a sequential state machine with caller-supplied validation facts. They are
//! not a syscall/ABI, F02/F03/F12/F13 integration, concurrency protocol,
//! memory-order proof, real copy/DMA, protected-profile evidence or QEMU
//! proof. The design remains Proposed and runtime NOT_RUN.

use cyxia_kernel_core::security::buffer_transfer_v040::{
    AccessLeaseRecord, AccessScopeRecord, AckOutcome, BufferTransferDenial, BufferViewRecord,
    BusinessOutcome, CrossDomainGateRecord, DataPolicyRecord, EndpointRecord, StopEvidence,
    TransferModel, TransferRequest, TransferState, TransportBundleRecord, UnknownResolution,
    VersionRef,
};

const SOURCE_DOMAIN: u64 = 10;
const OTHER_DOMAIN: u64 = 20;
const ENDPOINT: u64 = 1;
const ENDPOINT_GEN: u64 = 1;
const VIEW: u64 = 2;
const VIEW_VERSION: u64 = 3;
const POLICY: u64 = 3;
const POLICY_VERSION: u64 = 4;
const SCOPE: u64 = 4;
const SCOPE_GEN: u64 = 2;
const LEASE: u64 = 5;
const LEASE_GEN: u64 = 7;
const LEASE2: u64 = 15;
const LEASE2_GEN: u64 = 9;
const GATE: u64 = 7;
const GATE_GEN: u64 = 5;
const BUNDLE: u64 = 6;
const BUNDLE_GEN: u64 = 3;
const TRANSFER: u64 = 10;
const SECOND_TRANSFER: u64 = 11;
const DIGEST: [u8; 32] = [0x11; 32];
const NEW_DIGEST: [u8; 32] = [0x22; 32];
const TAG: u64 = 0x5A;
const DEADLINE: u64 = 1_000;
const LEASE_EXPIRES: u64 = 500;
const GATE_EXPIRES: u64 = 400;
const CREDITS: u64 = 2;

fn lease_record(lease_ref: u64, generation: u64) -> AccessLeaseRecord {
    AccessLeaseRecord {
        lease_ref,
        generation,
        scope_ref: SCOPE,
        scope_generation: SCOPE_GEN,
        view_ref: VIEW,
        view_version: VIEW_VERSION,
        digest: DIGEST,
        data_policy_ref: POLICY,
        data_policy_version: POLICY_VERSION,
        expires_at: LEASE_EXPIRES,
        revoked: false,
        consumed_by: None,
    }
}

fn fixture_with<const N: usize>(
    endpoint_domain: u64,
    credits: u64,
    outbound_allowed: bool,
) -> TransferModel<N> {
    let mut model = TransferModel::<N>::new();
    model
        .register_endpoint(EndpointRecord {
            endpoint_ref: ENDPOINT,
            generation: ENDPOINT_GEN,
            domain: endpoint_domain,
            closed: false,
        })
        .unwrap();
    model
        .register_policy(DataPolicyRecord {
            policy_ref: POLICY,
            version: POLICY_VERSION,
            domain: SOURCE_DOMAIN,
            tag: TAG,
            outbound_allowed,
            revoked: false,
        })
        .unwrap();
    model
        .register_view(BufferViewRecord {
            view_ref: VIEW,
            version: VIEW_VERSION,
            source_domain: SOURCE_DOMAIN,
            digest: DIGEST,
            data_policy_ref: POLICY,
            data_policy_version: POLICY_VERSION,
            published: true,
            retired: false,
            output_ceiling: 0,
        })
        .unwrap();
    model
        .register_scope(AccessScopeRecord {
            scope_ref: SCOPE,
            generation: SCOPE_GEN,
            endpoint_ref: ENDPOINT,
            endpoint_generation: ENDPOINT_GEN,
            domain: endpoint_domain,
            revoked: false,
        })
        .unwrap();
    model
        .register_lease(lease_record(LEASE, LEASE_GEN))
        .unwrap();
    model
        .register_bundle(TransportBundleRecord {
            bundle_ref: BUNDLE,
            generation: BUNDLE_GEN,
            credits,
            credit_limit: CREDITS,
            closed: false,
        })
        .unwrap();
    model
}

fn fixture<const N: usize>() -> TransferModel<N> {
    fixture_with::<N>(SOURCE_DOMAIN, CREDITS, true)
}

fn fixture_with_credits<const N: usize>(credits: u64) -> TransferModel<N> {
    fixture_with::<N>(SOURCE_DOMAIN, credits, true)
}

fn cross_domain_model<const N: usize>() -> TransferModel<N> {
    fixture_with::<N>(OTHER_DOMAIN, CREDITS, true)
}

fn request() -> TransferRequest {
    TransferRequest {
        transfer_ref: TRANSFER,
        endpoint: VersionRef::new(ENDPOINT, ENDPOINT_GEN),
        buffer_view: VersionRef::new(VIEW, VIEW_VERSION),
        digest: DIGEST,
        access_scope: VersionRef::new(SCOPE, SCOPE_GEN),
        deadline: DEADLINE,
        bundle: VersionRef::new(BUNDLE, BUNDLE_GEN),
        access_lease: VersionRef::new(LEASE, LEASE_GEN),
        data_policy: VersionRef::new(POLICY, POLICY_VERSION),
        output_version: 1,
        outbound_gate: VersionRef::none(),
    }
}

fn second_request() -> TransferRequest {
    TransferRequest {
        transfer_ref: SECOND_TRANSFER,
        access_lease: VersionRef::new(LEASE2, LEASE2_GEN),
        output_version: 2,
        ..request()
    }
}

fn cross_domain_request() -> TransferRequest {
    TransferRequest {
        outbound_gate: VersionRef::new(GATE, GATE_GEN),
        ..request()
    }
}

fn gate_record() -> CrossDomainGateRecord {
    CrossDomainGateRecord {
        gate_ref: GATE,
        generation: GATE_GEN,
        buffer_view: VersionRef::new(VIEW, VIEW_VERSION),
        digest: DIGEST,
        access_scope: VersionRef::new(SCOPE, SCOPE_GEN),
        access_lease: VersionRef::new(LEASE, LEASE_GEN),
        data_policy: VersionRef::new(POLICY, POLICY_VERSION),
        endpoint: VersionRef::new(ENDPOINT, ENDPOINT_GEN),
        source_domain: SOURCE_DOMAIN,
        destination_domain: OTHER_DOMAIN,
        expires_at: GATE_EXPIRES,
        revoked: false,
        consumed_by: None,
    }
}

fn add_second_lease<const N: usize>(model: &mut TransferModel<N>) {
    model
        .register_lease(lease_record(LEASE2, LEASE2_GEN))
        .unwrap();
}

fn assert_rejected(
    model: &mut TransferModel<4>,
    request: TransferRequest,
    expected: BufferTransferDenial,
) {
    let credits = model.bundle(BUNDLE).unwrap().credits;
    let transfer_count = model.transfer_count();
    let consumed = model.lease(LEASE).unwrap().consumed_by;
    let ceiling = model.view(VIEW).unwrap().output_ceiling;
    assert_eq!(model.submit(request, 5), Err(expected));
    assert_eq!(model.transfer_count(), transfer_count);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, credits);
    assert_eq!(model.lease(LEASE).unwrap().consumed_by, consumed);
    assert_eq!(model.view(VIEW).unwrap().output_ceiling, ceiling);
}

#[test]
fn happy_path_ack_is_idempotent_and_not_a_stop_or_business_result() {
    let mut model = fixture::<4>();
    let scope_before = *model.scope(SCOPE).unwrap();
    let lease_before = *model.lease(LEASE).unwrap();

    let receipt = model.submit(request(), 1).unwrap();
    assert_eq!(receipt.transfer_ref, TRANSFER);
    assert_eq!(receipt.transport_ref, 1);
    assert_eq!(receipt.state, TransferState::Submitted);
    assert_eq!(model.receipt(TRANSFER), Some(receipt));
    assert_eq!(model.transfer_count(), 1);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);
    assert_eq!(model.view(VIEW).unwrap().output_ceiling, 1);
    assert_eq!(model.scope_count(), 1);
    assert_eq!(model.lease_count(), 1);
    assert_eq!(*model.scope(SCOPE).unwrap(), scope_before);
    let mut expected_lease = lease_before;
    expected_lease.consumed_by = Some(TRANSFER);
    assert_eq!(*model.lease(LEASE).unwrap(), expected_lease);

    // Retrying the same submit neither consumes a second credit nor mints a
    // second transport.
    assert_eq!(model.submit(request(), 2).unwrap(), receipt);
    assert_eq!(model.transfer_count(), 1);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);

    assert_eq!(model.start(TRANSFER, 2).unwrap(), TransferState::InFlight);
    assert_eq!(model.start(TRANSFER, 2).unwrap(), TransferState::InFlight);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));

    let reference = model.deliver(TRANSFER, 3).unwrap();
    assert_eq!(reference.view_ref, VIEW);
    assert_eq!(reference.view_version, VIEW_VERSION);
    assert_eq!(reference.digest, DIGEST);
    assert_eq!(reference.data_policy_ref, POLICY);
    assert_eq!(reference.data_policy_version, POLICY_VERSION);
    assert_eq!(reference.data_tag, TAG);
    assert_eq!(reference.output_version, 1);
    assert_eq!(model.deliver(TRANSFER, 3).unwrap(), reference);
    assert_eq!(model.delivered_reference(TRANSFER), Some(reference));

    let before_ack = *model.transfer(TRANSFER).unwrap();
    assert_eq!(before_ack.state, TransferState::Delivered);
    assert_eq!(before_ack.business, BusinessOutcome::Unreported);
    assert_eq!(before_ack.stop_evidence, StopEvidence::NotProven);

    assert_eq!(model.ack(TRANSFER).unwrap(), AckOutcome::Acked);
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Acked
    );
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    let after_ack = *model.transfer(TRANSFER).unwrap();
    assert_eq!(after_ack.business, BusinessOutcome::Unreported);
    assert_eq!(after_ack.stop_evidence, StopEvidence::NotProven);

    assert_eq!(model.ack(TRANSFER).unwrap(), AckOutcome::AlreadyAcked);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Acked
    );

    // Separate facts exist, but only their own operations write them.
    model.mark_physical_stop_proven(TRANSFER).unwrap();
    model
        .record_business_outcome(TRANSFER, BusinessOutcome::Succeeded)
        .unwrap();
    assert_eq!(
        model.transfer(TRANSFER).unwrap().stop_evidence,
        StopEvidence::ProvenStopped
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().business,
        BusinessOutcome::Succeeded
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Acked
    );
}

#[test]
fn transport_and_copy_carry_only_a_protected_reference_and_keep_the_data_tag() {
    let mut model = fixture::<4>();
    let scopes = model.scope_count();
    let leases = model.lease_count();
    let scope_before = *model.scope(SCOPE).unwrap();

    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    let reference = model.deliver(TRANSFER, 3).unwrap();

    // A delivered reference is metadata only: no access record is added,
    // widened or renewed.
    assert_eq!(model.scope_count(), scopes);
    assert_eq!(model.lease_count(), leases);
    assert_eq!(*model.scope(SCOPE).unwrap(), scope_before);
    assert!(!model.lease(LEASE).unwrap().revoked);
    assert_eq!(model.lease(LEASE).unwrap().expires_at, LEASE_EXPIRES);

    let copy = model.copy_reference(TRANSFER).unwrap();
    assert_eq!(copy.copy_ref, 1);
    assert_eq!(copy.source_transport_ref, 1);
    assert_eq!(copy.data_tag, reference.data_tag);
    assert_eq!(copy.data_tag, TAG);
    assert_eq!(copy.data_policy_ref, reference.data_policy_ref);
    assert_eq!(copy.data_policy_version, reference.data_policy_version);
    assert_eq!(copy.digest, reference.digest);
    assert_eq!(copy.view_ref, reference.view_ref);
    assert_eq!(copy.view_version, reference.view_version);
    assert_eq!(copy.output_version, reference.output_version);
    assert_eq!(model.scope_count(), scopes);
    assert_eq!(model.lease_count(), leases);
    assert_eq!(*model.scope(SCOPE).unwrap(), scope_before);

    // The reference cannot be laundered into a second access: replaying its
    // single-use lease for another transfer key is rejected as stale.
    model.ack(TRANSFER).unwrap();
    let mut replay = request();
    replay.transfer_ref = SECOND_TRANSFER;
    replay.output_version = 2;
    assert_eq!(model.submit(replay, 4), Err(BufferTransferDenial::Stale));
    assert_eq!(model.transfer_count(), 1);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
}

#[test]
fn copy_requires_a_delivered_reference() {
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    assert_eq!(
        model.copy_reference(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    model.start(TRANSFER, 2).unwrap();
    assert_eq!(
        model.copy_reference(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    model.deliver(TRANSFER, 3).unwrap();
    assert!(model.copy_reference(TRANSFER).is_ok());
    assert!(model.copy_reference(TRANSFER).is_ok());
    assert_eq!(model.lease_count(), 1);
    assert_eq!(model.scope_count(), 1);
}

#[test]
fn illegal_transitions_are_rejected_and_terminals_are_immutable() {
    let mut model = fixture::<4>();
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::NotFound));
    assert_eq!(
        model.start(TRANSFER, 1),
        Err(BufferTransferDenial::NotFound)
    );
    assert_eq!(model.cancel(TRANSFER), Err(BufferTransferDenial::NotFound));
    assert_eq!(
        model.deliver(TRANSFER, 1),
        Err(BufferTransferDenial::NotFound)
    );

    model.submit(request(), 1).unwrap();
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(
        model.deliver(TRANSFER, 1),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.mark_unknown(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.resolve_unknown(TRANSFER, UnknownResolution::Failed),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.fail(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.retire(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(model.start(TRANSFER, 1).unwrap(), TransferState::InFlight);

    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Cancelled
    );
    assert_eq!(
        model.start(TRANSFER, 1),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(
        model.deliver(TRANSFER, 1),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.mark_unknown(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.fail(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.timeout(TRANSFER, DEADLINE),
        Ok(TransferState::Cancelled)
    );
    assert_eq!(model.retire(TRANSFER), Ok(()));
    assert!(model.transfer(TRANSFER).is_none());

    // fail while in flight
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    assert_eq!(model.fail(TRANSFER).unwrap(), TransferState::Failed);
    assert_eq!(model.fail(TRANSFER).unwrap(), TransferState::Failed);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(
        model.transfer(TRANSFER).unwrap().business,
        BusinessOutcome::Unreported
    );

    // timeout is tied to the original absolute deadline
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    assert_eq!(
        model.timeout(TRANSFER, DEADLINE - 1),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Submitted
    );
    assert_eq!(
        model.timeout(TRANSFER, DEADLINE).unwrap(),
        TransferState::Cancelled
    );
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));

    // delivered-but-unacknowledged can be ended by cancel or timeout; the
    // transport terminal does not retract the already delivered reference.
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    let reference = model.deliver(TRANSFER, 3).unwrap();
    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.delivered_reference(TRANSFER), Some(reference));

    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.deliver(TRANSFER, 3).unwrap();
    assert_eq!(
        model.timeout(TRANSFER, DEADLINE).unwrap(),
        TransferState::Cancelled
    );
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
}

#[test]
fn unknown_is_retained_and_resolves_exactly_once_to_a_terminal() {
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    assert_eq!(
        model.mark_unknown(TRANSFER).unwrap(),
        TransferState::Unknown
    );
    assert_eq!(
        model.mark_unknown(TRANSFER).unwrap(),
        TransferState::Unknown
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Unknown
    );
    assert_eq!(model.delivered_reference(TRANSFER), None);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(
        model.start(TRANSFER, 3),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.cancel(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.timeout(TRANSFER, DEADLINE),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.fail(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(
        model.retire(TRANSFER),
        Err(BufferTransferDenial::IllegalState)
    );

    assert_eq!(
        model
            .resolve_unknown(TRANSFER, UnknownResolution::Delivered)
            .unwrap(),
        TransferState::Delivered
    );
    assert_eq!(
        model.resolve_unknown(TRANSFER, UnknownResolution::Failed),
        Err(BufferTransferDenial::IllegalState)
    );
    assert!(model.delivered_reference(TRANSFER).is_some());
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);
    assert_eq!(model.ack(TRANSFER).unwrap(), AckOutcome::Acked);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);

    // unknown -> cancelled releases the held credit exactly once
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.mark_unknown(TRANSFER).unwrap();
    assert_eq!(
        model
            .resolve_unknown(TRANSFER, UnknownResolution::Cancelled)
            .unwrap(),
        TransferState::Cancelled
    );
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(
        model.resolve_unknown(TRANSFER, UnknownResolution::Delivered),
        Err(BufferTransferDenial::IllegalState)
    );
    assert_eq!(model.ack(TRANSFER), Err(BufferTransferDenial::IllegalState));
    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);

    // unknown -> failed
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.mark_unknown(TRANSFER).unwrap();
    assert_eq!(
        model
            .resolve_unknown(TRANSFER, UnknownResolution::Failed)
            .unwrap(),
        TransferState::Failed
    );
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.fail(TRANSFER), Ok(TransferState::Failed));
}

#[test]
fn traversal_rejects_every_mismatched_or_stale_binding_without_side_effects() {
    let mut model = fixture::<4>();
    let base = request();

    let mut r = base;
    r.endpoint.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.endpoint.version = ENDPOINT_GEN + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.buffer_view.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.buffer_view.version = VIEW_VERSION + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.digest = NEW_DIGEST;
    assert_rejected(&mut model, r, BufferTransferDenial::Denied);

    let mut r = base;
    r.access_scope.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.access_scope.version = SCOPE_GEN + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.access_lease.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.access_lease.version = LEASE_GEN + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.data_policy.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.data_policy.version = POLICY_VERSION + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.deadline = 5;
    assert_rejected(&mut model, r, BufferTransferDenial::Expired);

    let mut r = base;
    r.bundle.reference = 999;
    assert_rejected(&mut model, r, BufferTransferDenial::NotFound);

    let mut r = base;
    r.bundle.version = BUNDLE_GEN + 1;
    assert_rejected(&mut model, r, BufferTransferDenial::Stale);

    let mut r = base;
    r.output_version = 0;
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    let mut r = base;
    r.transfer_ref = 0;
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    let mut r = base;
    r.digest = [0u8; 32];
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    let mut r = base;
    r.outbound_gate = VersionRef::new(99, 1);
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    let mut r = base;
    r.outbound_gate = VersionRef::new(0, 1);
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    let mut r = base;
    r.outbound_gate = VersionRef::new(99, 0);
    assert_rejected(&mut model, r, BufferTransferDenial::Invalid);

    // Nothing above consumed a credit, lease, output version or record slot.
    assert_eq!(model.transfer_count(), 0);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    assert_eq!(model.lease(LEASE).unwrap().consumed_by, None);
    assert_eq!(model.view(VIEW).unwrap().output_ceiling, 0);
    assert!(model.submit(base, 5).is_ok());
}

#[test]
fn revoked_or_closed_records_reject_and_retired_views_are_stale() {
    let mut model = fixture::<4>();
    model.revoke_lease(LEASE).unwrap();
    assert_eq!(
        model.submit(request(), 1),
        Err(BufferTransferDenial::Denied)
    );

    let mut model = fixture::<4>();
    model.revoke_scope(SCOPE).unwrap();
    assert_eq!(
        model.submit(request(), 1),
        Err(BufferTransferDenial::Denied)
    );

    let mut model = fixture::<4>();
    model.revoke_policy(POLICY).unwrap();
    assert_eq!(
        model.submit(request(), 1),
        Err(BufferTransferDenial::Denied)
    );

    let mut model = fixture::<4>();
    model.close_endpoint(ENDPOINT).unwrap();
    assert_eq!(
        model.submit(request(), 1),
        Err(BufferTransferDenial::Denied)
    );

    let mut model = fixture::<4>();
    model.retire_view(VIEW).unwrap();
    assert_eq!(model.submit(request(), 1), Err(BufferTransferDenial::Stale));
}

#[test]
fn cross_domain_transfer_requires_one_exact_current_gate() {
    // The same request without a gate is rejected once the endpoint is in a
    // different domain, whether a gate exists or not.
    let mut model = cross_domain_model::<4>();
    assert_eq!(
        model.submit(request(), 1),
        Err(BufferTransferDenial::CrossDomain)
    );
    assert_eq!(
        model.submit(cross_domain_request(), 1),
        Err(BufferTransferDenial::CrossDomain)
    );
    assert_eq!(model.transfer_count(), 0);

    // A data policy that forbids outbound transport fails closed even when a
    // gate exists.
    let mut model = fixture_with::<4>(OTHER_DOMAIN, CREDITS, false);
    model.register_gate(gate_record()).unwrap();
    assert_eq!(
        model.submit(cross_domain_request(), 1),
        Err(BufferTransferDenial::CrossDomain)
    );
    assert_eq!(model.gate(GATE).unwrap().consumed_by, None);

    // A matching gate is consumed and enables exactly that transfer.
    let mut model = cross_domain_model::<4>();
    model.register_gate(gate_record()).unwrap();
    let receipt = model.submit(cross_domain_request(), 1).unwrap();
    assert_eq!(receipt.state, TransferState::Submitted);
    assert_eq!(model.gate(GATE).unwrap().consumed_by, Some(TRANSFER));

    add_second_lease(&mut model);
    let mut replay = second_request();
    replay.outbound_gate = VersionRef::new(GATE, GATE_GEN);
    assert_eq!(model.submit(replay, 1), Err(BufferTransferDenial::Stale));
    assert_eq!(model.lease(LEASE2).unwrap().consumed_by, None);

    // Wrong generation, wrong digest, expiry and revocation all reject.
    let mut model = cross_domain_model::<4>();
    let mut bad_generation = gate_record();
    bad_generation.generation = GATE_GEN + 1;
    model.register_gate(bad_generation).unwrap();
    assert_eq!(
        model.submit(cross_domain_request(), 1),
        Err(BufferTransferDenial::Stale)
    );

    let mut model = cross_domain_model::<4>();
    let mut bad_digest = gate_record();
    bad_digest.digest = NEW_DIGEST;
    model.register_gate(bad_digest).unwrap();
    assert_eq!(
        model.submit(cross_domain_request(), 1),
        Err(BufferTransferDenial::Denied)
    );

    let mut model = cross_domain_model::<4>();
    let mut expired = gate_record();
    expired.expires_at = 50;
    model.register_gate(expired).unwrap();
    assert_eq!(
        model.submit(cross_domain_request(), 50),
        Err(BufferTransferDenial::Expired)
    );

    let mut model = cross_domain_model::<4>();
    model.register_gate(gate_record()).unwrap();
    model.revoke_gate(GATE).unwrap();
    assert_eq!(
        model.submit(cross_domain_request(), 1),
        Err(BufferTransferDenial::Denied)
    );
}

#[test]
fn start_and_deliver_revalidate_every_current_binding() {
    // lease revoked between submit and start
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.revoke_lease(LEASE).unwrap();
    assert_eq!(model.start(TRANSFER, 2), Err(BufferTransferDenial::Denied));
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Submitted
    );
    assert_eq!(model.delivered_reference(TRANSFER), None);
    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);

    // lease expiry (before the original deadline) blocks start
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    assert_eq!(
        model.start(TRANSFER, LEASE_EXPIRES),
        Err(BufferTransferDenial::Expired)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Submitted
    );

    // the original absolute deadline blocks start once reached
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    assert_eq!(
        model.start(TRANSFER, DEADLINE),
        Err(BufferTransferDenial::Expired)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::Submitted
    );

    // scope revocation between start and deliver
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.revoke_scope(SCOPE).unwrap();
    assert_eq!(
        model.deliver(TRANSFER, 3),
        Err(BufferTransferDenial::Denied)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::InFlight
    );
    assert_eq!(model.delivered_reference(TRANSFER), None);

    // policy revocation between start and deliver
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.revoke_policy(POLICY).unwrap();
    assert_eq!(
        model.deliver(TRANSFER, 3),
        Err(BufferTransferDenial::Denied)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::InFlight
    );

    // a newer view version retires the accepted old version
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model
        .publish_view_version(VIEW, VIEW_VERSION + 1, NEW_DIGEST)
        .unwrap();
    assert_eq!(model.deliver(TRANSFER, 3), Err(BufferTransferDenial::Stale));
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::InFlight
    );

    // cross-domain gate revocation between start and deliver
    let mut model = cross_domain_model::<4>();
    model.register_gate(gate_record()).unwrap();
    model.submit(cross_domain_request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.revoke_gate(GATE).unwrap();
    assert_eq!(
        model.deliver(TRANSFER, 3),
        Err(BufferTransferDenial::Denied)
    );
    assert_eq!(
        model.transfer(TRANSFER).unwrap().state,
        TransferState::InFlight
    );
}

#[test]
fn transfer_slots_and_bundle_credit_are_bounded_and_released_once() {
    let mut model = fixture::<1>();
    add_second_lease(&mut model);
    assert_eq!(
        model.submit(request(), 1).unwrap().state,
        TransferState::Submitted
    );
    let before = *model.bundle(BUNDLE).unwrap();
    assert_eq!(
        model.submit(second_request(), 1),
        Err(BufferTransferDenial::Capacity)
    );
    assert_eq!(*model.bundle(BUNDLE).unwrap(), before);
    assert_eq!(model.lease(LEASE2).unwrap().consumed_by, None);
    assert_eq!(model.transfer_count(), 1);

    assert_eq!(model.cancel(TRANSFER).unwrap(), TransferState::Cancelled);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS);
    // A Cancelled record still occupies its slot; only retire frees it.
    assert_eq!(
        model.submit(second_request(), 1),
        Err(BufferTransferDenial::Capacity)
    );
    model.retire(TRANSFER).unwrap();
    assert_eq!(model.transfer_count(), 0);
    assert!(model.submit(second_request(), 1).is_ok());
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);

    // credit bound, independent of the slot table
    let mut model = fixture_with_credits::<4>(1);
    add_second_lease(&mut model);
    model.submit(request(), 1).unwrap();
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, 0);
    assert_eq!(
        model.submit(second_request(), 1),
        Err(BufferTransferDenial::Capacity)
    );
    assert_eq!(model.lease(LEASE2).unwrap().consumed_by, None);
    assert_eq!(model.view(VIEW).unwrap().output_ceiling, 1);
    model.cancel(TRANSFER).unwrap();
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, 1);
    assert!(model.submit(second_request(), 1).is_ok());
}

#[test]
fn submit_key_is_idempotent_and_a_different_request_conflicts() {
    let mut model = fixture::<4>();
    let receipt = model.submit(request(), 1).unwrap();
    assert_eq!(model.submit(request(), 2).unwrap(), receipt);
    assert_eq!(model.transfer_count(), 1);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);

    let mut changed = request();
    changed.deadline += 1;
    assert_eq!(
        model.submit(changed, 2),
        Err(BufferTransferDenial::Conflict)
    );
    assert_eq!(model.transfer(TRANSFER).unwrap().request, request());

    model.start(TRANSFER, 2).unwrap();
    let receipt = model.submit(request(), 2).unwrap();
    assert_eq!(receipt.state, TransferState::InFlight);
    assert_eq!(receipt.transport_ref, 1);
    assert_eq!(model.bundle(BUNDLE).unwrap().credits, CREDITS - 1);
}

#[test]
fn old_lease_view_and_output_version_cannot_be_reused() {
    // consumed lease after a normal delivered/acked transfer
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.deliver(TRANSFER, 3).unwrap();
    model.ack(TRANSFER).unwrap();
    let mut replay = request();
    replay.transfer_ref = SECOND_TRANSFER;
    replay.output_version = 2;
    assert_eq!(model.submit(replay, 4), Err(BufferTransferDenial::Stale));

    // stale view version + old lease after the owner publishes a new version
    let mut model = fixture::<4>();
    add_second_lease(&mut model);
    model
        .publish_view_version(VIEW, VIEW_VERSION + 1, NEW_DIGEST)
        .unwrap();
    assert_eq!(
        model.submit(second_request(), 1),
        Err(BufferTransferDenial::Stale)
    );

    // output_version must be strictly newer than the reserved ceiling
    let mut model = fixture::<4>();
    add_second_lease(&mut model);
    model.submit(request(), 1).unwrap();
    let mut old_output = second_request();
    old_output.output_version = 1;
    assert_eq!(
        model.submit(old_output, 1),
        Err(BufferTransferDenial::Stale)
    );
}

#[test]
fn unknown_resolved_without_delivery_does_not_expose_a_delivered_reference() {
    for (resolution, expected) in [
        (UnknownResolution::Cancelled, TransferState::Cancelled),
        (UnknownResolution::Failed, TransferState::Failed),
    ] {
        let mut model = fixture::<4>();
        model.submit(request(), 1).unwrap();
        model.start(TRANSFER, 2).unwrap();
        model.mark_unknown(TRANSFER).unwrap();
        assert!(model.transfer(TRANSFER).unwrap().reference.is_some());
        assert_eq!(model.delivered_reference(TRANSFER), None);

        assert_eq!(
            model.resolve_unknown(TRANSFER, resolution).unwrap(),
            expected
        );
        assert_eq!(
            model.delivered_reference(TRANSFER),
            None,
            "only a confirmed delivery may expose a delivered reference"
        );
        assert_eq!(
            model.copy_reference(TRANSFER),
            Err(BufferTransferDenial::IllegalState)
        );
    }

    // A positive resolution is still a confirmed delivery and can be ACKed.
    let mut model = fixture::<4>();
    model.submit(request(), 1).unwrap();
    model.start(TRANSFER, 2).unwrap();
    model.mark_unknown(TRANSFER).unwrap();
    assert_eq!(
        model
            .resolve_unknown(TRANSFER, UnknownResolution::Delivered)
            .unwrap(),
        TransferState::Delivered
    );
    assert!(model.delivered_reference(TRANSFER).is_some());
    assert_eq!(model.ack(TRANSFER).unwrap(), AckOutcome::Acked);
    assert!(model.delivered_reference(TRANSFER).is_some());
}
