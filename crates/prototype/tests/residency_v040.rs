//! Host-only pure-model checks for the unlinked F03 R7.10 residency slice:
//! `MemoryDescribe` / `ResidencyRequest` / `ResidencyFinalize` /
//! `AIBufferPrepare` / `AIBufferRetire`.
//!
//! These tests use only `domains::tasks::residency_v040` and synthetic
//! values on a CPU-only host. They do not execute a syscall, a real mapping,
//! a device command, an F12 grant, an F13 authorization or any native gate.
//! R7.10 remains Proposed and every formal gate remains NOT_RUN.

use cyxia_prototype::domains::tasks::residency_v040::*;

const OWNER: u64 = 9;
const CPU: u64 = 1;

fn kv(key: u64, version: u64, generation: u64, pages: u64, mode: AccessMode) -> KVVersion {
    KVVersion {
        principal: OWNER,
        key,
        version,
        generation,
        length: pages * PAGE_BYTES,
        mode,
    }
}

fn request(request: u64, version: KVVersion, target: u64, mode: AccessMode) -> ResidencyRequest {
    ResidencyRequest {
        request,
        principal: version.principal,
        expected_generation: version.generation,
        version,
        target,
        bytes: version.length,
        mode,
    }
}

fn target_proof(version: KVVersion) -> TargetProof {
    TargetProof {
        version,
        bytes: version.length,
        verified: true,
    }
}

fn retire_proof(view: &BufferView) -> BufferRetireProof {
    BufferRetireProof {
        map_generation: view.map_generation,
        lease_generation: view.lease_generation,
        readers_stopped: true,
        dma_stopped: true,
        mapping_revoked: true,
        fence_acknowledged: true,
    }
}

fn prepare_request(
    request: u64,
    lease: &AccessLease,
    expected_map_generation: u64,
    bytes: u64,
    mode: AccessMode,
    target: u64,
) -> AiBufferPrepare {
    AiBufferPrepare {
        request,
        lease_generation: lease.lease_generation,
        expected_map_generation,
        layout: 1,
        offset: 0,
        bytes,
        mode,
        target,
    }
}

fn grant(
    model: &mut ResidencyModel,
    request_id: u64,
    version: KVVersion,
    target: u64,
    mode: AccessMode,
) -> AccessLease {
    let ticket = model
        .residency_request(request(request_id, version, target, mode))
        .unwrap();
    assert_eq!(ticket.state, ResidencyState::Granted);
    model
        .residency_finalize(request_id, version, target_proof(version))
        .unwrap()
        .lease
}

#[test]
fn describe_is_authorized_and_request_finalize_release_changes_state() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 8).unwrap();
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let description = model.memory_describe(OWNER, version).unwrap();
    assert_eq!(description.version, version);
    assert_eq!(description.state, VersionState::Current);
    assert_eq!(description.visibility, Visibility::SharedReadOnly);
    assert_eq!(description.leases, 0);
    assert_eq!(description.resident_pages, 0);
    assert_eq!(description.map_generation, 0);
    assert_eq!(
        model.memory_describe(OWNER + 1, version),
        Err(ResidencyError::Auth)
    );
    assert_eq!(
        model.memory_describe(OWNER, kv(1, 2, 1, 2, AccessMode::ReadOnly)),
        Err(ResidencyError::NotFound)
    );

    let req = request(10, version, CPU, AccessMode::ReadOnly);
    let ticket = model.residency_request(req).unwrap();
    assert_eq!(ticket.state, ResidencyState::Granted);
    assert_eq!(ticket.lease_generation, 0);
    assert!(ticket.granted());
    assert_eq!(ticket.denial, None);
    assert_eq!(
        model.domain_usage(CPU).unwrap(),
        DomainUsage {
            residency_pages: 2,
            ai_buffer_pages: 0
        }
    );

    // Same request key and payload is idempotent: same ticket, one charge.
    let retry = model.residency_request(req).unwrap();
    assert_eq!(retry, ticket);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(
        model
            .memory_describe(OWNER, version)
            .unwrap()
            .resident_pages,
        2
    );

    let outcome = model
        .residency_finalize(10, version, target_proof(version))
        .unwrap();
    assert_eq!(outcome.state, ResidencyState::Finalized);
    let lease = outcome.lease;
    assert_eq!(lease.lease_generation, 1);
    assert_eq!(lease.request, 10);
    assert_eq!(lease.key, version.key);
    assert_eq!(lease.version, version.version);
    assert_eq!(lease.generation, version.generation);
    assert_eq!(lease.length, version.length);
    assert_eq!(lease.mode, AccessMode::ReadOnly);
    assert_eq!(lease.state, LeaseState::Active);
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 1);
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Ok(())
    );
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Write
        ),
        Err(ResidencyError::ReadOnly)
    );

    let released = model.access_lease_release(lease.lease_generation).unwrap();
    assert_eq!(released.ticket_state, ResidencyState::Retired);
    assert_eq!(released.version_state, VersionState::Current);
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Retired);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 0);
    assert_eq!(
        model
            .memory_describe(OWNER, version)
            .unwrap()
            .resident_pages,
        0
    );
    assert!(model.lease(lease.lease_generation).is_none());
}

#[test]
fn expected_generation_is_a_stale_cas_token_and_bad_payload_conflicts() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 16).unwrap();
    let version = kv(1, 1, 3, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let mut stale = request(20, version, CPU, AccessMode::ReadOnly);
    stale.expected_generation = 2;
    assert_eq!(model.residency_request(stale), Err(ResidencyError::Stale));
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    assert!(model.ticket(20).is_none());

    let mut bad_version_generation = request(21, version, CPU, AccessMode::ReadOnly);
    bad_version_generation.version.generation = 2;
    assert_eq!(
        model.residency_request(bad_version_generation),
        Err(ResidencyError::Stale)
    );

    let mut wrong_principal = request(22, version, CPU, AccessMode::ReadOnly);
    wrong_principal.principal = OWNER + 1;
    assert_eq!(
        model.residency_request(wrong_principal),
        Err(ResidencyError::Auth)
    );

    let mut wrong_length = request(23, version, CPU, AccessMode::ReadOnly);
    wrong_length.bytes = version.length - PAGE_BYTES;
    assert_eq!(
        model.residency_request(wrong_length),
        Err(ResidencyError::Invalid)
    );

    let req = request(30, version, CPU, AccessMode::ReadOnly);
    let granted = model.residency_request(req).unwrap();
    assert_eq!(granted.state, ResidencyState::Granted);

    // Same key with a different payload is a conflict, not an idempotent hit.
    let mut changed = req;
    changed.mode = AccessMode::ReadWrite;
    assert_eq!(
        model.residency_request(changed),
        Err(ResidencyError::Conflict)
    );
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(model.ticket(30).unwrap(), granted);

    // expected_version is the finalize CAS; a changed version is Stale.
    assert_eq!(
        model.residency_finalize(
            30,
            kv(1, 2, 3, 2, AccessMode::ReadOnly),
            target_proof(version)
        ),
        Err(ResidencyError::Stale)
    );
    // An unverified proof is refused and does not consume the ticket.
    let unverified = TargetProof {
        verified: false,
        ..target_proof(version)
    };
    assert_eq!(
        model.residency_finalize(30, version, unverified),
        Err(ResidencyError::Conflict)
    );
    assert!(model.ticket(30).unwrap().granted());
    let outcome = model
        .residency_finalize(30, version, target_proof(version))
        .unwrap();
    assert_eq!(outcome.state, ResidencyState::Finalized);
}

#[test]
fn publish_retains_the_old_version_until_its_last_lease_reader_releases() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 16).unwrap();
    let old = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(old).unwrap();
    let first = grant(&mut model, 10, old, CPU, AccessMode::ReadOnly);
    let second = grant(&mut model, 11, old, CPU, AccessMode::ReadOnly);
    assert_eq!(model.memory_describe(OWNER, old).unwrap().leases, 2);
    assert_eq!(model.memory_describe(OWNER, old).unwrap().resident_pages, 4);

    let next = kv(1, 2, 2, 2, AccessMode::ReadOnly);
    model.publish_version(next, 1).unwrap();
    assert_eq!(model.version_state(&old), Some(VersionState::Retiring));
    assert_eq!(model.version_state(&next), Some(VersionState::Current));
    assert_eq!(model.memory_describe(OWNER, old).unwrap().leases, 2);
    assert_eq!(model.memory_describe(OWNER, old).unwrap().resident_pages, 4);
    assert_eq!(
        model.memory_describe(OWNER, next).unwrap().resident_pages,
        0
    );

    // Old readers remain usable and readable; a new view on the superseded
    // generation and any cross-version access are stale.
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            15,
            &first,
            0,
            old.length,
            AccessMode::ReadOnly,
            CPU,
        )),
        Err(ResidencyError::Stale)
    );
    assert_eq!(
        model.access_check(first.lease_generation, old, 0, old.length, AccessKind::Read),
        Ok(())
    );
    assert_eq!(
        model.access_check(
            second.lease_generation,
            old,
            0,
            old.length,
            AccessKind::Read
        ),
        Ok(())
    );
    assert_eq!(
        model.access_check(
            first.lease_generation,
            next,
            0,
            next.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
    assert_eq!(
        model.access_check(
            first.lease_generation,
            old,
            0,
            old.length,
            AccessKind::Write
        ),
        Err(ResidencyError::ReadOnly)
    );

    let mut stale_request = request(12, next, CPU, AccessMode::ReadOnly);
    stale_request.expected_generation = 1;
    assert_eq!(
        model.residency_request(stale_request),
        Err(ResidencyError::Stale)
    );
    let third = grant(&mut model, 13, next, CPU, AccessMode::ReadOnly);
    assert_eq!(
        model.access_check(
            third.lease_generation,
            next,
            0,
            next.length,
            AccessKind::Read
        ),
        Ok(())
    );

    let released_first = model.access_lease_release(first.lease_generation).unwrap();
    assert_eq!(released_first.version_state, VersionState::Retiring);
    assert_eq!(model.memory_describe(OWNER, old).unwrap().leases, 1);
    assert_eq!(
        model.memory_describe(OWNER, old).unwrap().state,
        VersionState::Retiring
    );
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 4);

    let released_second = model.access_lease_release(second.lease_generation).unwrap();
    assert_eq!(released_second.version_state, VersionState::Retired);
    assert_eq!(
        model.memory_describe(OWNER, old).unwrap().state,
        VersionState::Retired
    );
    assert_eq!(model.memory_describe(OWNER, old).unwrap().resident_pages, 0);
    assert_eq!(
        model.access_check(
            second.lease_generation,
            old,
            0,
            old.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(model.version_state(&next), Some(VersionState::Current));
    // A request naming the now-superseded generation is stale.
    assert_eq!(
        model.residency_request(request(14, old, CPU, AccessMode::ReadOnly)),
        Err(ResidencyError::Stale)
    );
}

#[test]
fn publish_retires_unfinalized_tickets_and_refunds_them() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 8).unwrap();
    let old = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(old).unwrap();
    let ticket = model
        .residency_request(request(10, old, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(ticket.state, ResidencyState::Granted);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);

    let next = kv(1, 2, 2, 2, AccessMode::ReadOnly);
    model.publish_version(next, 1).unwrap();
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Retired);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    assert_eq!(model.version_state(&old), Some(VersionState::Retired));
    assert_eq!(
        model.residency_finalize(10, old, target_proof(old)),
        Err(ResidencyError::Stale)
    );
    // The exact request retry still returns the same retired ticket and
    // charging stays at zero.
    let retry = model
        .residency_request(request(10, old, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(retry.state, ResidencyState::Retired);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
}

#[test]
fn residency_capacity_denial_is_recorded_without_charging() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 2).unwrap();
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let granted = model
        .residency_request(request(10, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(granted.state, ResidencyState::Granted);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);

    let denied = model
        .residency_request(request(11, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(denied.state, ResidencyState::Denied);
    assert_eq!(denied.denial, Some(ResidencyDenial::Capacity));
    assert_eq!(denied.lease_generation, 0);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
    assert_eq!(
        model.residency_finalize(11, version, target_proof(version)),
        Err(ResidencyError::Conflict)
    );
    // A denied answer is itself an idempotent recorded decision.
    assert_eq!(
        model
            .residency_request(request(11, version, CPU, AccessMode::ReadOnly))
            .unwrap(),
        denied
    );
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);

    let finalized = model
        .residency_finalize(10, version, target_proof(version))
        .unwrap();
    model
        .access_lease_release(finalized.lease.lease_generation)
        .unwrap();
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    let fresh = model
        .residency_request(request(12, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(fresh.state, ResidencyState::Granted);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
}

#[test]
fn write_mode_requires_a_writable_version_and_exclusive_lease() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    let read_only = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(read_only).unwrap();
    let denied = model
        .residency_request(request(10, read_only, CPU, AccessMode::ReadWrite))
        .unwrap();
    assert_eq!(denied.state, ResidencyState::Denied);
    assert_eq!(denied.denial, Some(ResidencyDenial::ModeNotAllowed));
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    let reader = grant(&mut model, 11, read_only, CPU, AccessMode::ReadOnly);
    assert_eq!(
        model.access_check(
            reader.lease_generation,
            read_only,
            0,
            read_only.length,
            AccessKind::Write
        ),
        Err(ResidencyError::ReadOnly)
    );

    let writable = kv(2, 1, 1, 2, AccessMode::ReadWrite);
    model.register_version(writable).unwrap();
    let writer = grant(&mut model, 20, writable, CPU, AccessMode::ReadWrite);
    assert_eq!(
        model.access_check(
            writer.lease_generation,
            writable,
            0,
            writable.length,
            AccessKind::Write
        ),
        Ok(())
    );
    assert_eq!(
        model.access_check(
            writer.lease_generation,
            writable,
            0,
            writable.length,
            AccessKind::Read
        ),
        Ok(())
    );

    // A second reader may be granted but cannot finalize while the writer is
    // live; a second writer likewise gets no lease.
    let reader_ticket = model
        .residency_request(request(21, writable, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(reader_ticket.state, ResidencyState::Granted);
    assert_eq!(
        model.residency_finalize(21, writable, target_proof(writable)),
        Err(ResidencyError::Conflict)
    );
    let writer_ticket = model
        .residency_request(request(22, writable, CPU, AccessMode::ReadWrite))
        .unwrap();
    assert_eq!(writer_ticket.state, ResidencyState::Granted);
    assert_eq!(
        model.residency_finalize(22, writable, target_proof(writable)),
        Err(ResidencyError::Conflict)
    );
    assert!(model.lease(3).is_none());

    model.access_lease_release(writer.lease_generation).unwrap();
    let later_reader = model
        .residency_finalize(21, writable, target_proof(writable))
        .unwrap()
        .lease;
    assert_eq!(later_reader.mode, AccessMode::ReadOnly);
    assert_eq!(
        model.access_check(
            later_reader.lease_generation,
            writable,
            0,
            writable.length,
            AccessKind::Read
        ),
        Ok(())
    );
    // Cross-version access with a lease bound to another version is Stale.
    assert_eq!(
        model.access_check(
            later_reader.lease_generation,
            read_only,
            0,
            read_only.length,
            AccessKind::Write
        ),
        Err(ResidencyError::Stale)
    );
}

#[test]
fn duplicate_finalize_is_at_most_once() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 8).unwrap();
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    model
        .residency_request(request(10, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    let first = model
        .residency_finalize(10, version, target_proof(version))
        .unwrap();
    let again = model
        .residency_finalize(10, version, target_proof(version))
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 1);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);
    assert!(model.lease(2).is_none());
    assert_eq!(
        model.residency_finalize(
            10,
            version,
            TargetProof {
                verified: false,
                ..target_proof(version)
            }
        ),
        Err(ResidencyError::Conflict)
    );
    assert_eq!(
        model.residency_finalize(
            10,
            kv(1, 2, 1, 2, AccessMode::ReadOnly),
            target_proof(version)
        ),
        Err(ResidencyError::Conflict)
    );
    model
        .access_lease_release(first.lease.lease_generation)
        .unwrap();
    assert_eq!(
        model.residency_finalize(10, version, target_proof(version)),
        Err(ResidencyError::Stale)
    );
}

#[test]
fn buffer_prepare_is_charged_separately_and_retire_invalidates_the_view() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 16).unwrap();
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let lease = grant(&mut model, 10, version, CPU, AccessMode::ReadOnly);
    let prepare = prepare_request(20, &lease, 0, version.length, AccessMode::ReadOnly, CPU);
    let view = model.ai_buffer_prepare(prepare).unwrap();
    assert_eq!(view.request, 20);
    assert_eq!(view.map_generation, 1);
    assert_eq!(view.lease_generation, lease.lease_generation);
    assert_eq!(view.version, version);
    assert_eq!(view.pages, 2);
    assert_eq!(view.layout, 1);
    assert_eq!(view.offset, 0);
    assert_eq!(view.bytes, version.length);
    assert_eq!(view.mode, AccessMode::ReadOnly);
    assert_eq!(view.target, CPU);
    assert_eq!(view.state, BufferState::Prepared);
    assert_eq!(model.ai_buffer_pages(), 2);
    assert_eq!(
        model.domain_usage(CPU).unwrap(),
        DomainUsage {
            residency_pages: 2,
            ai_buffer_pages: 2
        }
    );
    assert_eq!(
        model
            .memory_describe(OWNER, version)
            .unwrap()
            .map_generation,
        1
    );

    // Exact retry is idempotent, a changed payload conflicts and a stale map
    // generation CAS on a fresh key is Stale.
    assert_eq!(model.ai_buffer_prepare(prepare).unwrap(), view);
    assert_eq!(model.ai_buffer_pages(), 2);
    let mut changed = prepare;
    changed.layout = 2;
    assert_eq!(
        model.ai_buffer_prepare(changed),
        Err(ResidencyError::Conflict)
    );
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            21,
            &lease,
            0,
            version.length,
            AccessMode::ReadOnly,
            CPU
        )),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.ai_buffer_pages(), 2);

    let outcome = model.ai_buffer_retire(&view, retire_proof(&view)).unwrap();
    assert_eq!(outcome.state, BufferState::Retired);
    assert!(!outcome.retained);
    assert_eq!(outcome.buffer_pages_released, 2);
    assert_eq!(model.ai_buffer_pages(), 0);
    assert_eq!(
        model.domain_usage(CPU).unwrap(),
        DomainUsage {
            residency_pages: 0,
            ai_buffer_pages: 0
        }
    );
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Retired);
    assert!(model.lease(lease.lease_generation).is_none());
    assert_eq!(model.ai_buffer_pin(&view), Err(ResidencyError::Stale));
    assert_eq!(
        model.ai_buffer_retire(&view, retire_proof(&view)),
        Err(ResidencyError::Stale)
    );
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
}

#[test]
fn retire_is_pinned_or_held_until_all_evidence_and_pins_clear() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 16).unwrap();
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let lease = grant(&mut model, 10, version, CPU, AccessMode::ReadOnly);
    let view = model
        .ai_buffer_prepare(prepare_request(
            20,
            &lease,
            0,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(model.ai_buffer_pin(&view), Ok(1));
    assert_eq!(model.ai_buffer_pin(&view), Ok(2));
    assert_eq!(
        model.ai_buffer_retire(&view, retire_proof(&view)),
        Err(ResidencyError::Pinned)
    );
    assert_eq!(model.buffer_view(20).unwrap().state, BufferState::Prepared);
    assert_eq!(model.ai_buffer_pages(), 2);
    assert_eq!(model.ai_buffer_unpin(&view), Ok(1));
    assert_eq!(
        model.ai_buffer_retire(&view, retire_proof(&view)),
        Err(ResidencyError::Pinned)
    );
    assert_eq!(model.ai_buffer_unpin(&view), Ok(0));
    assert_eq!(model.ai_buffer_unpin(&view), Err(ResidencyError::Invalid));

    let mut partial = retire_proof(&view);
    partial.dma_stopped = false;
    let held = model.ai_buffer_retire(&view, partial).unwrap();
    assert_eq!(held.state, BufferState::HoldUnknown);
    assert!(held.retained);
    assert_eq!(held.buffer_pages_released, 0);
    assert_eq!(
        model.buffer_view(20).unwrap().state,
        BufferState::HoldUnknown
    );
    assert_eq!(model.ai_buffer_pages(), 2);
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Finalized);

    let retired = model.ai_buffer_retire(&view, retire_proof(&view)).unwrap();
    assert_eq!(retired.state, BufferState::Retired);
    assert_eq!(retired.buffer_pages_released, 2);
    assert_eq!(model.ai_buffer_pages(), 0);

    // A new view needs a new lease and the next map generation. An old
    // fence/map generation proof cannot retire it.
    let lease2 = grant(&mut model, 11, version, CPU, AccessMode::ReadOnly);
    let view2 = model
        .ai_buffer_prepare(prepare_request(
            21,
            &lease2,
            1,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view2.map_generation, 2);
    let stale_proof = BufferRetireProof {
        map_generation: 1,
        lease_generation: lease2.lease_generation,
        readers_stopped: true,
        dma_stopped: true,
        mapping_revoked: true,
        fence_acknowledged: true,
    };
    assert_eq!(
        model.ai_buffer_retire(&view2, stale_proof),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.buffer_view(21).unwrap().state, BufferState::Prepared);
    assert_eq!(
        model
            .ai_buffer_retire(&view2, retire_proof(&view2))
            .unwrap()
            .state,
        BufferState::Retired
    );
}

#[test]
fn buffer_capacity_shortage_and_page_bound_are_atomic() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 64).unwrap();
    let version = kv(1, 1, 1, 4, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let lease1 = grant(&mut model, 10, version, CPU, AccessMode::ReadOnly);
    let view1 = model
        .ai_buffer_prepare(prepare_request(
            20,
            &lease1,
            0,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view1.map_generation, 1);
    assert_eq!(model.ai_buffer_pages(), 4);
    let lease2 = grant(&mut model, 11, version, CPU, AccessMode::ReadOnly);
    let view2 = model
        .ai_buffer_prepare(prepare_request(
            21,
            &lease2,
            1,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view2.map_generation, 2);
    assert_eq!(model.ai_buffer_pages(), 8);
    let lease3 = grant(&mut model, 12, version, CPU, AccessMode::ReadOnly);
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            22,
            &lease3,
            2,
            version.length,
            AccessMode::ReadOnly,
            CPU
        )),
        Err(ResidencyError::Capacity)
    );
    assert_eq!(model.ai_buffer_pages(), 8);
    assert_eq!(model.domain_usage(CPU).unwrap().ai_buffer_pages, 8);
    assert_eq!(
        model
            .memory_describe(OWNER, version)
            .unwrap()
            .map_generation,
        2
    );
    assert!(model.buffer_view(22).is_none());

    // The refusal did not charge or bump a generation: after a retire the
    // same request payload can be admitted.
    model
        .ai_buffer_retire(&view1, retire_proof(&view1))
        .unwrap();
    assert_eq!(model.ai_buffer_pages(), 4);
    let view3 = model
        .ai_buffer_prepare(prepare_request(
            22,
            &lease3,
            2,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view3.map_generation, 3);
    model
        .ai_buffer_retire(&view2, retire_proof(&view2))
        .unwrap();
    model
        .ai_buffer_retire(&view3, retire_proof(&view3))
        .unwrap();
    assert_eq!(model.ai_buffer_pages(), 0);

    // Per-view page bound. A five-page view exceeds MAX_BUFFER_PAGES and
    // must not mutate the ledger or the map generation.
    let big = kv(2, 1, 1, 5, AccessMode::ReadOnly);
    model.register_version(big).unwrap();
    let lease4 = grant(&mut model, 13, big, CPU, AccessMode::ReadOnly);
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            23,
            &lease4,
            0,
            big.length,
            AccessMode::ReadOnly,
            CPU
        )),
        Err(ResidencyError::Capacity)
    );
    assert_eq!(model.ai_buffer_pages(), 0);
    assert_eq!(model.memory_describe(OWNER, big).unwrap().map_generation, 0);
    let mut out_of_range = prepare_request(24, &lease4, 0, big.length, AccessMode::ReadOnly, CPU);
    out_of_range.offset = PAGE_BYTES;
    assert_eq!(
        model.ai_buffer_prepare(out_of_range),
        Err(ResidencyError::Invalid)
    );
    assert_eq!(model.memory_describe(OWNER, big).unwrap().map_generation, 0);
}

#[test]
fn retired_buffer_slots_are_recycled_and_old_views_stay_stale() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let mut old_views = [None; MAX_BUFFERS];
    let mut old_prepares = [None; MAX_BUFFERS];
    for i in 0..MAX_BUFFERS as u64 {
        let lease = grant(&mut model, 10 + i, version, CPU, AccessMode::ReadOnly);
        let prepare = prepare_request(20 + i, &lease, i, PAGE_BYTES, AccessMode::ReadOnly, CPU);
        let view = model.ai_buffer_prepare(prepare).unwrap();
        assert_eq!(view.map_generation, i + 1);
        assert_eq!(
            model
                .ai_buffer_retire(&view, retire_proof(&view))
                .unwrap()
                .state,
            BufferState::Retired
        );
        old_views[i as usize] = Some(view);
        old_prepares[i as usize] = Some(prepare);
    }
    assert_eq!(model.ai_buffer_pages(), 0);
    assert_eq!(model.buffer_view(20).unwrap().state, BufferState::Retired);

    // All MAX_BUFFERS records are terminal `Retired`: a fresh prepare now
    // recycles one instead of returning `Capacity` forever.
    let lease = grant(&mut model, 14, version, CPU, AccessMode::ReadOnly);
    let view = model
        .ai_buffer_prepare(prepare_request(
            24,
            &lease,
            MAX_BUFFERS as u64,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view.map_generation, MAX_BUFFERS as u64 + 1);
    assert_eq!(view.state, BufferState::Prepared);
    assert_eq!(model.ai_buffer_pages(), 1);
    assert_eq!(model.buffer_view(24).unwrap(), view);

    // The first `Retired` record (request 20) was the one recycled. Its old
    // view and old prepare replay are both refused without any new admission.
    assert!(model.buffer_view(20).is_none());
    let old = old_views[0].unwrap();
    assert_eq!(model.ai_buffer_pin(&old), Err(ResidencyError::Stale));
    assert_eq!(model.ai_buffer_unpin(&old), Err(ResidencyError::Stale));
    assert_eq!(
        model.ai_buffer_retire(&old, retire_proof(&old)),
        Err(ResidencyError::Stale)
    );
    assert_eq!(
        model.ai_buffer_prepare(old_prepares[0].unwrap()),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.ai_buffer_pages(), 1);

    // The terminal records not yet recycled remain queryable.
    for request in 21..=23 {
        assert_eq!(
            model.buffer_view(request).unwrap().state,
            BufferState::Retired
        );
    }
}

#[test]
fn prepared_and_hold_unknown_buffers_are_not_recycled_for_capacity() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 16).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let lease0 = grant(&mut model, 10, version, CPU, AccessMode::ReadOnly);
    let view0 = model
        .ai_buffer_prepare(prepare_request(
            20,
            &lease0,
            0,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    let lease1 = grant(&mut model, 11, version, CPU, AccessMode::ReadOnly);
    let view1 = model
        .ai_buffer_prepare(prepare_request(
            21,
            &lease1,
            1,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    let mut partial = retire_proof(&view1);
    partial.dma_stopped = false;
    assert_eq!(
        model.ai_buffer_retire(&view1, partial).unwrap().state,
        BufferState::HoldUnknown
    );
    let lease2 = grant(&mut model, 12, version, CPU, AccessMode::ReadOnly);
    let view2 = model
        .ai_buffer_prepare(prepare_request(
            22,
            &lease2,
            2,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    let lease3 = grant(&mut model, 13, version, CPU, AccessMode::ReadOnly);
    let view3 = model
        .ai_buffer_prepare(prepare_request(
            23,
            &lease3,
            3,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();

    assert_eq!(
        model
            .ai_buffer_retire(&view0, retire_proof(&view0))
            .unwrap()
            .state,
        BufferState::Retired
    );
    assert_eq!(model.ai_buffer_pages(), 3); // HoldUnknown + two Prepared.

    // Only the one `Retired` record is reusable; `HoldUnknown` and `Prepared`
    // records keep their slots, pages and charges.
    let lease4 = grant(&mut model, 14, version, CPU, AccessMode::ReadOnly);
    let view4 = model
        .ai_buffer_prepare(prepare_request(
            24,
            &lease4,
            4,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view4.map_generation, 5);
    assert_eq!(model.ai_buffer_pages(), 4);
    assert!(model.buffer_view(20).is_none());
    assert_eq!(
        model.buffer_view(21).unwrap().state,
        BufferState::HoldUnknown
    );
    assert_eq!(model.buffer_view(22).unwrap(), view2);
    assert_eq!(model.buffer_view(23).unwrap(), view3);

    // With no empty and no `Retired` record left, capacity fails before any
    // charge or map-generation change.
    let lease5 = grant(&mut model, 15, version, CPU, AccessMode::ReadOnly);
    let before = model.memory_describe(OWNER, version).unwrap();
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            25,
            &lease5,
            5,
            PAGE_BYTES,
            AccessMode::ReadOnly,
            CPU,
        )),
        Err(ResidencyError::Capacity)
    );
    assert!(model.buffer_view(25).is_none());
    assert_eq!(model.ai_buffer_pages(), 4);
    assert_eq!(model.memory_describe(OWNER, version).unwrap(), before);
}

#[test]
fn device_capability_is_three_valued_and_never_falls_back_to_cpu() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    model
        .register_device_domain(2, DeviceCapability::Unknown, 32)
        .unwrap();
    model
        .register_device_domain(3, DeviceCapability::Unsupported, 32)
        .unwrap();
    model
        .register_device_domain(4, DeviceCapability::Supported, 32)
        .unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let unknown = model
        .residency_request(request(10, version, 2, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(unknown.state, ResidencyState::Denied);
    assert_eq!(unknown.denial, Some(ResidencyDenial::DeviceUnknown));
    assert_eq!(model.domain_usage(2).unwrap().residency_pages, 0);
    assert_eq!(
        model.residency_finalize(10, version, target_proof(version)),
        Err(ResidencyError::Conflict)
    );
    let unsupported = model
        .residency_request(request(11, version, 3, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(unsupported.denial, Some(ResidencyDenial::DeviceUnsupported));
    assert_eq!(model.domain_usage(3).unwrap().residency_pages, 0);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);

    let supported = model
        .residency_request(request(12, version, 4, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(supported.state, ResidencyState::Granted);
    let device_lease = model
        .residency_finalize(12, version, target_proof(version))
        .unwrap()
        .lease;
    let device_view = model
        .ai_buffer_prepare(prepare_request(
            20,
            &device_lease,
            0,
            version.length,
            AccessMode::ReadOnly,
            4,
        ))
        .unwrap();
    assert_eq!(device_view.target, 4);
    assert_eq!(device_view.state, BufferState::Prepared);

    // A CPU lease exists; a prepare naming an unknown/unsupported device is
    // refused explicitly, charges nothing and creates no CPU fallback view.
    let cpu_lease = grant(&mut model, 13, version, CPU, AccessMode::ReadOnly);
    let before_usage = model.domain_usage(CPU).unwrap();
    let before_ai_pages = model.ai_buffer_pages();
    let before_map_generation = model
        .memory_describe(OWNER, version)
        .unwrap()
        .map_generation;
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            21,
            &cpu_lease,
            before_map_generation,
            version.length,
            AccessMode::ReadOnly,
            2,
        )),
        Err(ResidencyError::Unknown)
    );
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            22,
            &cpu_lease,
            before_map_generation,
            version.length,
            AccessMode::ReadOnly,
            3,
        )),
        Err(ResidencyError::Unsupported)
    );
    assert_eq!(model.ai_buffer_pages(), before_ai_pages);
    assert_eq!(model.domain_usage(CPU).unwrap(), before_usage);
    assert_eq!(
        model
            .memory_describe(OWNER, version)
            .unwrap()
            .map_generation,
        before_map_generation
    );
    assert!(model.buffer_view(21).is_none());
    assert!(model.buffer_view(22).is_none());
    let cpu_view = model
        .ai_buffer_prepare(prepare_request(
            23,
            &cpu_lease,
            before_map_generation,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(cpu_view.target, CPU);
    assert_eq!(cpu_view.map_generation, before_map_generation + 1);
}

#[test]
fn generation_wrap_is_rejected_without_mutation() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 4).unwrap();
    let version = kv(5, 1, u64::MAX, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let next = kv(5, 2, 1, 1, AccessMode::ReadOnly);
    assert_eq!(
        model.publish_version(next, u64::MAX),
        Err(ResidencyError::GenerationExhausted)
    );
    assert_eq!(
        model.memory_describe(OWNER, version).unwrap().state,
        VersionState::Current
    );
    assert_eq!(model.version_state(&next), None);
    let ticket = model
        .residency_request(request(10, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(ticket.state, ResidencyState::Granted);
    let mut stale = request(11, version, CPU, AccessMode::ReadOnly);
    stale.expected_generation = u64::MAX - 1;
    assert_eq!(model.residency_request(stale), Err(ResidencyError::Stale));
}

#[test]
fn invalid_inputs_and_duplicate_registrations_are_rejected() {
    let mut model = ResidencyModel::new();
    assert_eq!(
        model.register_cpu_domain(0, 4),
        Err(ResidencyError::Invalid)
    );
    model.register_cpu_domain(CPU, 8).unwrap();
    assert_eq!(
        model.register_cpu_domain(CPU, 8),
        Err(ResidencyError::Exists)
    );
    let unaligned = KVVersion {
        length: 100,
        ..kv(1, 1, 1, 1, AccessMode::ReadOnly)
    };
    assert_eq!(
        model.register_version(unaligned),
        Err(ResidencyError::Invalid)
    );
    let version = kv(1, 1, 1, 2, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    assert_eq!(model.register_version(version), Err(ResidencyError::Exists));
    assert_eq!(
        model.residency_request(request(10, version, 99, AccessMode::ReadOnly)),
        Err(ResidencyError::NotFound)
    );

    let lease = grant(&mut model, 20, version, CPU, AccessMode::ReadOnly);
    let mut bad_layout = prepare_request(30, &lease, 0, version.length, AccessMode::ReadOnly, CPU);
    bad_layout.layout = 0;
    assert_eq!(
        model.ai_buffer_prepare(bad_layout),
        Err(ResidencyError::Invalid)
    );
    assert_eq!(
        model.ai_buffer_prepare(prepare_request(
            31,
            &lease,
            0,
            version.length,
            AccessMode::ReadWrite,
            CPU,
        )),
        Err(ResidencyError::ReadOnly)
    );
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            PAGE_BYTES,
            version.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Invalid)
    );
    assert_eq!(
        model.access_check(lease.lease_generation, version, 0, 0, AccessKind::Read),
        Err(ResidencyError::Invalid)
    );
    // A buffer still depends on the lease, so the lease cannot be released.
    let view = model
        .ai_buffer_prepare(prepare_request(
            32,
            &lease,
            0,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(
        model.access_lease_release(lease.lease_generation),
        Err(ResidencyError::Busy)
    );
    assert_eq!(model.buffer_view(32).unwrap(), view);
}

#[test]
fn terminal_ticket_slots_are_recycled_but_granted_and_finalized_are_kept() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let lease0 = grant(&mut model, 10, version, CPU, AccessMode::ReadOnly);
    let lease1 = grant(&mut model, 11, version, CPU, AccessMode::ReadOnly);
    // A live lease may hold a Prepared view (lease0) or a HoldUnknown view
    // (lease1); both keep their finalized ticket out of the reclaimable set.
    let prepared = model
        .ai_buffer_prepare(prepare_request(
            50,
            &lease0,
            0,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    let held = model
        .ai_buffer_prepare(prepare_request(
            51,
            &lease1,
            1,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    let mut incomplete = retire_proof(&held);
    incomplete.fence_acknowledged = false;
    assert_eq!(
        model.ai_buffer_retire(&held, incomplete).unwrap().state,
        BufferState::HoldUnknown
    );
    for id in 12..=13 {
        assert!(
            model
                .residency_request(request(id, version, CPU, AccessMode::ReadOnly))
                .unwrap()
                .granted()
        );
    }
    for id in 14..=15 {
        let denied = model
            .residency_request(request(id, version, CPU, AccessMode::ReadWrite))
            .unwrap();
        assert_eq!(denied.state, ResidencyState::Denied);
        assert_eq!(denied.denial, Some(ResidencyDenial::ModeNotAllowed));
    }
    for id in 16..=17 {
        assert!(
            model
                .residency_request(request(id, version, CPU, AccessMode::ReadOnly))
                .unwrap()
                .granted()
        );
    }
    // 2 Finalized + 4 Granted + 2 Denied fill MAX_TICKETS.
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 6);
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 2);

    // A full table recycles the first terminal record (the Denied ticket 14).
    // A granted reservation and a finalized lease are never reused.
    let fresh = model
        .residency_request(request(18, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(fresh.state, ResidencyState::Granted);
    assert!(model.ticket(14).is_none());
    assert_eq!(model.ticket(18).unwrap(), fresh);
    assert_eq!(model.ticket(15).unwrap().state, ResidencyState::Denied);
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Finalized);
    assert_eq!(model.ticket(11).unwrap().state, ResidencyState::Finalized);
    assert!(model.ticket(12).unwrap().granted());
    assert!(model.ticket(13).unwrap().granted());
    assert!(model.ticket(16).unwrap().granted());
    assert!(model.ticket(17).unwrap().granted());
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 7);

    let second = model
        .residency_request(request(19, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(second.state, ResidencyState::Granted);
    assert!(model.ticket(15).is_none());
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 8);

    // With no terminal record left, the table is full of live records:
    // refusal changes neither tickets, leases, nor the charge.
    let before = model.memory_describe(OWNER, version).unwrap();
    assert_eq!(
        model.residency_request(request(20, version, CPU, AccessMode::ReadOnly)),
        Err(ResidencyError::Capacity)
    );
    assert!(model.ticket(20).is_none());
    assert_eq!(model.memory_describe(OWNER, version).unwrap(), before);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 8);
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Finalized);
    assert_eq!(model.ticket(11).unwrap().state, ResidencyState::Finalized);
    assert_eq!(
        model.access_check(
            lease0.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Ok(())
    );
    assert_eq!(
        model.access_check(
            lease1.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Ok(())
    );

    // Retiring the Prepared view with a complete proof releases lease0 and
    // turns ticket 10 terminal; the HoldUnknown view over lease1 keeps its
    // lease and finalized ticket (ticket 11) alive.
    assert_eq!(
        model
            .ai_buffer_retire(&prepared, retire_proof(&prepared))
            .unwrap()
            .state,
        BufferState::Retired
    );
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Retired);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 7);
    assert_eq!(model.domain_usage(CPU).unwrap().ai_buffer_pages, 1);
    assert_eq!(
        model.access_check(
            lease0.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
    let after_release = model
        .residency_request(request(20, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(after_release.state, ResidencyState::Granted);
    assert!(model.ticket(10).is_none());
    assert_eq!(model.ticket(20).unwrap(), after_release);
    assert_eq!(model.ticket(11).unwrap().state, ResidencyState::Finalized);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 8);
    assert_eq!(
        model.access_check(
            lease1.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Ok(())
    );
    assert_eq!(
        model.residency_request(request(21, version, CPU, AccessMode::ReadOnly)),
        Err(ResidencyError::Capacity)
    );
    assert!(model.ticket(21).is_none());
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 8);
    assert_eq!(model.domain_usage(CPU).unwrap().ai_buffer_pages, 1);
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 1);
}

#[test]
fn recycled_ticket_fences_same_generation_replay_and_lease_generation_keeps_going() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();

    let mut old_leases = [None; MAX_TICKETS];
    for i in 0..MAX_TICKETS as u64 {
        let id = 10 + i;
        let ticket = model
            .residency_request(request(id, version, CPU, AccessMode::ReadOnly))
            .unwrap();
        assert_eq!(ticket.state, ResidencyState::Granted);
        let lease = model
            .residency_finalize(id, version, target_proof(version))
            .unwrap()
            .lease;
        assert_eq!(lease.lease_generation, i + 1);
        model.access_lease_release(lease.lease_generation).unwrap();
        assert_eq!(model.ticket(id).unwrap().state, ResidencyState::Retired);
        old_leases[i as usize] = Some(lease);
    }
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    assert_eq!(model.memory_describe(OWNER, version).unwrap().leases, 0);

    // All eight records are `Retired`; the first one is reused for request 18.
    let fresh = model
        .residency_request(request(18, version, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(fresh.state, ResidencyState::Granted);
    assert_eq!(model.ticket(18).unwrap(), fresh);
    assert!(model.ticket(10).is_none());
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 1);

    // Neither an exact replay nor a change of payload may take a new slot
    // while the very same KV generation is still current.
    for mode in [AccessMode::ReadOnly, AccessMode::ReadWrite] {
        assert_eq!(
            model.residency_request(request(10, version, CPU, mode)),
            Err(ResidencyError::Stale)
        );
    }
    assert_eq!(
        model.residency_finalize(10, version, target_proof(version)),
        Err(ResidencyError::Stale)
    );
    assert!(model.ticket(10).is_none());
    assert_eq!(model.ticket(11).unwrap().state, ResidencyState::Retired);
    assert_eq!(model.ticket(18).unwrap(), fresh);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 1);

    // Old lease tokens stay `Stale`: lease generations never restart even
    // though a ticket record was recycled.
    for old in old_leases.iter().flatten() {
        assert!(model.lease(old.lease_generation).is_none());
        assert_eq!(
            model.access_check(
                old.lease_generation,
                version,
                0,
                version.length,
                AccessKind::Read
            ),
            Err(ResidencyError::Stale)
        );
    }

    // Only the new request mints the next generation.
    let lease = model
        .residency_finalize(18, version, target_proof(version))
        .unwrap()
        .lease;
    assert_eq!(lease.lease_generation, MAX_TICKETS as u64 + 1);
    assert_eq!(model.lease(lease.lease_generation).unwrap().request, 18);
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            version,
            0,
            version.length,
            AccessKind::Read
        ),
        Ok(())
    );

    // The separate map generation is not reset by ticket recycling, and the
    // recycled-ticket lease still charges AI-buffer pages exactly once.
    let map_generation = model
        .memory_describe(OWNER, version)
        .unwrap()
        .map_generation;
    assert_eq!(map_generation, 0);
    let view = model
        .ai_buffer_prepare(prepare_request(
            20,
            &lease,
            map_generation,
            version.length,
            AccessMode::ReadOnly,
            CPU,
        ))
        .unwrap();
    assert_eq!(view.lease_generation, lease.lease_generation);
    assert_eq!(view.map_generation, 1);
    assert_eq!(model.ai_buffer_pages(), 1);
    assert_eq!(
        model
            .ai_buffer_retire(&view, retire_proof(&view))
            .unwrap()
            .state,
        BufferState::Retired
    );
    assert_eq!(model.ai_buffer_pages(), 0);
    assert_eq!(model.ticket(18).unwrap().state, ResidencyState::Retired);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
}

#[test]
fn evicted_denial_does_not_turn_into_a_grant_even_after_capacity_returns() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 1).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let lease = grant(&mut model, 1, version, CPU, AccessMode::ReadOnly);
    let ask = |id| request(id, version, CPU, AccessMode::ReadOnly);
    for id in 2..=64 {
        assert_eq!(
            model.residency_request(ask(id)).unwrap().denial,
            Some(ResidencyDenial::Capacity)
        );
    }
    assert!(model.ticket(2).is_none());
    model.access_lease_release(lease.lease_generation).unwrap();
    assert_eq!(model.residency_request(ask(2)), Err(ResidencyError::Stale));
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 0);
    let fresh = model.residency_request(ask(65)).unwrap();
    assert!(fresh.granted());
    assert_eq!(model.residency_request(ask(65)), Ok(fresh));
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 1);
}

#[test]
fn sparse_evictions_preserve_gaps_and_fail_before_forgetting_any_id() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 8).unwrap();
    let version = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(version).unwrap();
    let ask = |id| request(id, version, CPU, AccessMode::ReadOnly);
    // Hold every slot but the first. The first eviction of MAX must not
    // invalidate a lower id. Later we bridge two ranges with id 3.
    let initial = grant(&mut model, u64::MAX, version, CPU, AccessMode::ReadOnly);
    model
        .access_lease_release(initial.lease_generation)
        .unwrap();
    for id in 100..100 + MAX_TICKETS as u64 - 1 {
        assert!(model.residency_request(ask(id)).unwrap().granted());
    }
    for id in [2, 4, 3, 6, 8, 10, 12, 14, 16, 18] {
        let current = grant(&mut model, id, version, CPU, AccessMode::ReadOnly);
        model
            .access_lease_release(current.lease_generation)
            .unwrap();
    }
    let before = model.domain_usage(CPU).unwrap();
    assert_eq!(
        model.residency_request(ask(20)),
        Err(ResidencyError::Capacity)
    );
    assert_eq!(model.ticket(18).unwrap().state, ResidencyState::Retired);
    for old in [u64::MAX, 2, 3, 4, 6, 8, 10, 12, 14, 16] {
        assert_eq!(
            model.residency_request(ask(old)),
            Err(ResidencyError::Stale)
        );
    }
    assert_eq!(model.domain_usage(CPU).unwrap(), before);
}

#[test]
fn superseded_terminal_tickets_recycle_and_their_old_replay_is_stale() {
    let mut model = ResidencyModel::new();
    model.register_cpu_domain(CPU, 32).unwrap();
    let old = kv(1, 1, 1, 1, AccessMode::ReadOnly);
    model.register_version(old).unwrap();

    let old_lease = grant(&mut model, 10, old, CPU, AccessMode::ReadOnly);
    for id in 11..=17 {
        let ticket = model
            .residency_request(request(id, old, CPU, AccessMode::ReadOnly))
            .unwrap();
        assert_eq!(ticket.state, ResidencyState::Granted);
    }
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 8);

    let next = kv(1, 2, 2, 1, AccessMode::ReadOnly);
    model.publish_version(next, 1).unwrap();
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Finalized);
    for id in 11..=17 {
        assert_eq!(model.ticket(id).unwrap().state, ResidencyState::Retired);
    }
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 1);
    // The still-resident finalized ticket stays exactly idempotent.
    assert_eq!(
        model
            .residency_request(request(10, old, CPU, AccessMode::ReadOnly))
            .unwrap()
            .state,
        ResidencyState::Finalized
    );

    // Ticket 10 is still a live lease holder (never recycled). The first
    // terminal record, ticket 11, is recycled for the new generation.
    let fresh = model
        .residency_request(request(18, next, CPU, AccessMode::ReadOnly))
        .unwrap();
    assert_eq!(fresh.state, ResidencyState::Granted);
    assert!(model.ticket(11).is_none());
    assert_eq!(model.ticket(18).unwrap(), fresh);
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Finalized);
    assert_eq!(model.domain_usage(CPU).unwrap().residency_pages, 2);

    // The old generation request replay is Stale and records nothing; the
    // recycled slot did not leave an admission path for it.
    let before = model.domain_usage(CPU).unwrap();
    assert_eq!(
        model.residency_request(request(11, old, CPU, AccessMode::ReadOnly)),
        Err(ResidencyError::Stale)
    );
    assert!(model.ticket(11).is_none());
    assert_eq!(model.domain_usage(CPU).unwrap(), before);

    // The old lease token still permits a read while its version is Retiring;
    // the new ticket's lease generation continues past it.
    assert_eq!(
        model.access_check(
            old_lease.lease_generation,
            old,
            0,
            old.length,
            AccessKind::Read
        ),
        Ok(())
    );
    let lease = model
        .residency_finalize(18, next, target_proof(next))
        .unwrap()
        .lease;
    assert_eq!(lease.lease_generation, old_lease.lease_generation + 1);
    assert_eq!(
        model.access_check(
            lease.lease_generation,
            next,
            0,
            next.length,
            AccessKind::Read
        ),
        Ok(())
    );
    model
        .access_lease_release(old_lease.lease_generation)
        .unwrap();
    assert_eq!(model.version_state(&old), Some(VersionState::Retired));
    assert_eq!(
        model.access_check(
            old_lease.lease_generation,
            old,
            0,
            old.length,
            AccessKind::Read
        ),
        Err(ResidencyError::Stale)
    );
    assert_eq!(model.ticket(10).unwrap().state, ResidencyState::Retired);
}
