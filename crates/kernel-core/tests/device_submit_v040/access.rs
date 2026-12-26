use super::*;
use cyxia_contracts::device_access::AccessReservation;
use cyxia_prototype::domains::tasks::residency_v040::*;

const CPU: u64 = 1;

fn prepared() -> (ResidencyModel, BufferView) {
    prepared_on(CPU)
}

fn prepared_on(source: u64) -> (ResidencyModel, BufferView) {
    let mut memory = ResidencyModel::new();
    memory.register_cpu_domain(CPU, 4).unwrap();
    memory
        .register_device_domain(A.persistent_id, DeviceCapability::Supported, 2)
        .unwrap();
    let version = KVVersion {
        principal: PRINCIPAL,
        key: 7,
        version: 0x11,
        generation: 1,
        length: 2 * PAGE_BYTES,
        mode: AccessMode::ReadWrite,
    };
    memory.register_version(version).unwrap();
    memory
        .residency_request(ResidencyRequest {
            request: 1,
            principal: PRINCIPAL,
            expected_generation: 1,
            version,
            target: source,
            bytes: version.length,
            mode: version.mode,
        })
        .unwrap();
    let lease = memory
        .residency_finalize(
            1,
            version,
            TargetProof {
                version,
                bytes: version.length,
                verified: true,
            },
        )
        .unwrap()
        .lease;
    let view = memory
        .ai_buffer_prepare(AiBufferPrepare {
            request: 8,
            lease_generation: lease.lease_generation,
            expected_map_generation: 0,
            layout: 6,
            offset: PAGE_BYTES,
            bytes: PAGE_BYTES,
            mode: version.mode,
            target: A.persistent_id,
        })
        .unwrap();
    (memory, view)
}

fn stop(view: BufferView) -> BufferRetireProof {
    BufferRetireProof {
        map_generation: view.map_generation,
        lease_generation: view.lease_generation,
        readers_stopped: true,
        dma_stopped: true,
        mapping_revoked: true,
        fence_acknowledged: true,
    }
}

#[test]
fn binding_is_single_use_and_late_stop_settles_only_the_original_access() {
    let (mut memory, view) = prepared();
    let mut device = setup();
    let request = submit_request(view.request);
    let (accepted, bound) = device
        .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
        .unwrap();
    assert_eq!(bound.intent.offset, PAGE_BYTES);
    assert!(bound.intent.device_writes);
    assert_eq!(bound.submit_id, accepted.submit.submit_id);
    assert_eq!(bound.queue_generation, QUEUE_GEN);
    assert_eq!(device.submit(&request), Err(SubmitDenial::Conflict));
    let (replayed, same) = device
        .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
        .unwrap();
    assert_eq!(same, bound);
    assert_eq!(replayed.disposition, SubmitDisposition::Replayed);
    assert_eq!(device.submission_count(), 1);
    assert_eq!(memory.ai_buffer_pin(&view), Err(ResidencyError::Busy));
    assert_eq!(
        memory.access_check(
            view.lease_generation,
            view.version,
            view.offset,
            view.bytes,
            AccessKind::Write
        ),
        Err(ResidencyError::Busy)
    );
    assert!(
        memory
            .access_check(
                view.lease_generation,
                view.version,
                0,
                PAGE_BYTES,
                AccessKind::Read
            )
            .is_ok()
    );
    let state = query(&device, accepted.submit);
    publish(
        &mut device,
        accepted.submit,
        1,
        CompletionOutcome::Failed,
        state.state_version,
    )
    .unwrap();
    assert_eq!(
        memory.ai_buffer_retire(&view, stop(view)),
        Err(ResidencyError::Busy)
    );
    let mut pending = stop(view);
    pending.fence_acknowledged = false;
    assert!(
        memory
            .ai_buffer_abort_staging(&view, bound, pending)
            .unwrap()
            .retained
    );
    for old in [
        cyxia_contracts::device_access::BoundAccess {
            queue_generation: QUEUE_GEN - 1,
            ..bound
        },
        cyxia_contracts::device_access::BoundAccess {
            submit_id: bound.submit_id + 1,
            ..bound
        },
    ] {
        assert_eq!(
            memory.ai_buffer_abort_staging(&view, old, stop(view)),
            Err(ResidencyError::Stale)
        );
    }
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(
        memory
            .domain_usage(A.persistent_id)
            .unwrap()
            .ai_buffer_pages,
        1
    );
    assert_eq!(
        memory
            .ai_buffer_abort_staging(&view, bound, stop(view))
            .unwrap()
            .buffer_pages_released,
        1
    );
    // A failed independent copy cannot consume the original good version.
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
    memory
        .access_check(
            view.lease_generation,
            view.version,
            view.offset,
            view.bytes,
            AccessKind::Read,
        )
        .unwrap();
    assert_eq!(memory.ai_buffer_pages(), 0);
    assert_eq!(
        memory.ai_buffer_abort_staging(&view, bound, stop(view)),
        Err(ResidencyError::Stale)
    );
    memory.access_lease_release(view.lease_generation).unwrap();
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 0);
}

#[test]
fn close_before_submit_or_pinned_view_never_crosses_the_admission_gate() {
    let (mut memory, view) = prepared();
    let mut device = setup();
    let request = submit_request(view.request);
    memory.ai_buffer_pin(&view).unwrap();
    assert!(
        device
            .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
            .is_err()
    );
    memory.ai_buffer_unpin(&view).unwrap();
    let mut reservation = memory.access_reservation(&view).unwrap();
    let wrong_input = SubmitRequest {
        input_version: 0x12,
        ..request
    };
    assert!(
        device
            .submit_with_access(&wrong_input, &mut reservation)
            .is_err()
    );
    assert_eq!(reservation.binding(), None);
    device.cancel_drain(&cancel_drain_request()).unwrap();
    assert_eq!(
        device.submit_with_access(&request, &mut reservation),
        Err(SubmitDenial::Closed)
    );
    assert_eq!(reservation.binding(), None);
    assert_eq!(device.submission_count(), 0);
    memory.ai_buffer_retire(&view, stop(view)).unwrap();
    assert!(memory.access_reservation(&view).is_err());
}

#[test]
fn superseded_preparation_rejects_binding_without_mutating_submission_or_custody() {
    let (mut memory, view) = prepared();
    let mut device = setup();
    let next = KVVersion {
        generation: 2,
        version: 0x12,
        ..view.version
    };
    memory.publish_version(next, 1).unwrap();
    let mut reservation = memory.access_reservation(&view).unwrap();
    assert!(
        device
            .submit_with_access(&submit_request(8), &mut reservation)
            .is_err()
    );
    assert_eq!(reservation.binding(), None);
    assert_eq!(device.submission_count(), 0);
    assert_eq!(memory.ai_buffer_pages(), 1);
    memory.ai_buffer_retire(&view, stop(view)).unwrap();
}

#[test]
fn staging_and_residency_share_destination_capacity_until_stop() {
    let (mut memory, view) = prepared();
    let mut device = setup();
    let (_, bound) = device
        .submit_with_access(
            &submit_request(8),
            &mut memory.access_reservation(&view).unwrap(),
        )
        .unwrap();
    let mut pending = stop(view);
    pending.dma_stopped = false;
    assert!(
        memory
            .ai_buffer_retire_bound(&view, bound, pending)
            .unwrap()
            .retained
    );
    let version = KVVersion {
        key: 9,
        ..view.version
    };
    memory.register_version(version).unwrap();
    let ask = ResidencyRequest {
        request: 2,
        principal: PRINCIPAL,
        expected_generation: 1,
        version,
        target: A.persistent_id,
        bytes: version.length,
        mode: version.mode,
    };
    let denied = memory.residency_request(ask).unwrap();
    assert_eq!(denied.denial, Some(ResidencyDenial::Capacity));
    assert_eq!(
        memory
            .domain_usage(A.persistent_id)
            .unwrap()
            .residency_pages,
        0
    );
    memory
        .ai_buffer_retire_bound(&view, bound, stop(view))
        .unwrap();
    let granted = memory
        .residency_request(ResidencyRequest { request: 3, ..ask })
        .unwrap();
    assert!(granted.granted());

    // Reverse order: a target that already holds the full grant cannot
    // accept the next staging copy. Keep the source and its old generation.
    let source = ResidencyRequest {
        request: 4,
        target: CPU,
        version: view.version,
        ..ask
    };
    assert!(memory.residency_request(source).unwrap().granted());
    let lease = memory
        .residency_finalize(
            4,
            view.version,
            TargetProof {
                version: view.version,
                bytes: view.version.length,
                verified: true,
            },
        )
        .unwrap()
        .lease;
    let prepare = AiBufferPrepare {
        request: 9,
        lease_generation: lease.lease_generation,
        expected_map_generation: view.map_generation,
        layout: view.layout,
        offset: view.offset,
        bytes: view.bytes,
        mode: view.mode,
        target: view.target,
    };
    assert_eq!(
        memory.ai_buffer_prepare(prepare),
        Err(ResidencyError::Capacity)
    );
    assert_eq!(memory.ai_buffer_pages(), 0);
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(
        memory
            .memory_describe(PRINCIPAL, view.version)
            .unwrap()
            .map_generation,
        view.map_generation
    );
}

#[test]
fn retained_completion_checks_authority_submit_and_sequence_before_retiring() {
    let (mut memory, view) = prepared();
    let mut device = setup();
    let request = submit_request(view.request);
    let (receipt, binding) = device
        .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
        .unwrap();
    let query = CompletionQueryRequest {
        authority: request.authority,
        submit: receipt.submit,
    };
    let finish = |memory: &mut ResidencyModel, device: &DeviceSubmitModel, query, sequence| {
        device.settle_access(
            &query,
            memory
                .access_retirement(&view, binding, sequence, stop(view))
                .unwrap(),
        )
    };
    assert_eq!(
        finish(&mut memory, &device, query, 1),
        Err(SubmitDenial::Unknown)
    );
    let plain = submit(&mut device, 11);
    publish(&mut device, plain, 1, CompletionOutcome::Success, 1).unwrap();
    assert_eq!(
        finish(
            &mut memory,
            &device,
            CompletionQueryRequest {
                submit: plain,
                ..query
            },
            1
        ),
        Err(SubmitDenial::Conflict)
    );
    device.cancel_drain(&cancel_drain_request()).unwrap();
    publish(
        &mut device,
        receipt.submit,
        2,
        CompletionOutcome::Success,
        1,
    )
    .unwrap();
    assert_eq!(
        finish(&mut memory, &device, query, 1),
        Err(SubmitDenial::Sequence)
    );
    let mut foreign = query;
    foreign.authority.principal += 1;
    assert!(finish(&mut memory, &device, foreign, 2).is_err());
    let mut stale = query;
    stale.submit.queue_generation += 1;
    assert_eq!(
        finish(&mut memory, &device, stale, 2),
        Err(SubmitDenial::Stale)
    );
    let mut wrong = binding;
    wrong.submit_id += 1;
    assert!(matches!(
        memory.access_retirement(&view, wrong, 2, stop(view)),
        Err(ResidencyError::Stale)
    ));
    assert_eq!(memory.buffer_view(view.request), Some(view));
    assert_eq!(memory.ai_buffer_pages(), 1);
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(
        finish(&mut memory, &device, query, 2)
            .unwrap()
            .unwrap()
            .buffer_pages_released,
        1
    );
    assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 0);
    assert!(matches!(
        memory.access_retirement(&view, binding, 2, stop(view)),
        Err(ResidencyError::Stale)
    ));
}

#[test]
fn completion_is_not_stop_and_unsuccessful_staging_preserves_the_source() {
    for outcome in [CompletionOutcome::Failed, CompletionOutcome::Unknown] {
        let (mut memory, view) = prepared();
        let mut device = setup();
        let request = submit_request(view.request);
        let (receipt, binding) = device
            .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
            .unwrap();
        let query = CompletionQueryRequest {
            authority: request.authority,
            submit: receipt.submit,
        };
        publish(&mut device, receipt.submit, 1, outcome, 1).unwrap();
        let mut pending = stop(view);
        pending.dma_stopped = false;
        let held = device
            .settle_access(
                &query,
                memory
                    .access_retirement(&view, binding, 1, pending)
                    .unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(held.state, BufferState::HoldUnknown);
        assert_eq!(memory.ai_buffer_pages(), 1);
        assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
        assert_eq!(
            memory.ai_buffer_retire_bound(&view, binding, stop(view)),
            Err(ResidencyError::Conflict)
        );
        let done = device
            .settle_access(
                &query,
                memory
                    .access_retirement(&view, binding, 1, stop(view))
                    .unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(done.buffer_pages_released, 1);
        assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 2);
        memory
            .access_check(
                view.lease_generation,
                view.version,
                view.offset,
                view.bytes,
                AccessKind::Read,
            )
            .unwrap();
        memory.access_lease_release(view.lease_generation).unwrap();
        assert_eq!(memory.domain_usage(CPU).unwrap().residency_pages, 0);
    }
}

#[test]
fn unknown_in_place_write_quarantines_the_only_copy_even_after_stop() {
    let (mut memory, view) = prepared_on(A.persistent_id);
    let mut device = setup();
    let request = submit_request(view.request);
    let (receipt, binding) = device
        .submit_with_access(&request, &mut memory.access_reservation(&view).unwrap())
        .unwrap();
    let query = CompletionQueryRequest {
        authority: request.authority,
        submit: receipt.submit,
    };
    publish(
        &mut device,
        receipt.submit,
        1,
        CompletionOutcome::Unknown,
        1,
    )
    .unwrap();
    let done = device
        .settle_access(
            &query,
            memory
                .access_retirement(&view, binding, 1, stop(view))
                .unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(done.state, BufferState::HoldUnknown);
    assert_eq!(
        memory
            .domain_usage(A.persistent_id)
            .unwrap()
            .residency_pages,
        2
    );
    assert_eq!(memory.ai_buffer_pages(), 1);
    assert_eq!(
        memory.access_check(
            view.lease_generation,
            view.version,
            view.offset,
            view.bytes,
            AccessKind::Read
        ),
        Err(ResidencyError::Busy)
    );
    assert_eq!(
        memory.access_lease_release(view.lease_generation),
        Err(ResidencyError::Busy)
    );
    // An explicit owner disposal drops both the possibly modified backing
    // and its last lease. The completion path never publishes an output.
    memory
        .ai_buffer_retire_bound(&view, binding, stop(view))
        .unwrap();
    assert_eq!(
        memory
            .domain_usage(A.persistent_id)
            .unwrap()
            .residency_pages,
        0
    );
    assert!(memory.lease(view.lease_generation).is_none());
}
