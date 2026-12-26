//! Host pure-model tests for the unlinked F08 R7.10 slice
//! (`DeviceQuery` / `MediaCaptureBind` / `DevicePowerApply`).
//!
//! These exercise only `security::device_query_v040::DeviceIoModel` with
//! synthetic registry values. They run on a CPU-only host and do not touch
//! CDI, a physical device, DMA, IOMMU, IRQ, a syscall table, an ABI or any
//! native QEMU/TestRegistry gate. R7.10 stays Proposed and all formal gates
//! remain NOT_RUN. A missing-device negative is modelled without hardware.

use cyxia_kernel_core::security::device_query_v040::*;

const PRINCIPAL: u64 = 7;
const A: DeviceIdentity = DeviceIdentity {
    persistent_id: 0xA001,
};
const B: DeviceIdentity = DeviceIdentity {
    persistent_id: 0xB002,
};
const GEN: u64 = 5;
const CAP_VERSION: u64 = 3;
const GROUP_ID: u64 = 0x100;
const CONTROL_EPOCH: u64 = 71;
const TRANSITION_EPOCH: u64 = 2;
const PROPOSAL_VERSION: u64 = 9;

fn add_device(
    model: &mut DeviceIoModel,
    identity: DeviceIdentity,
    instance_name: u64,
    generation: u64,
    capability_version: u64,
) {
    model
        .register_device(DeviceRegistration {
            identity,
            instance_name,
            generation,
            capability_version,
            media_limit: 4,
            queue_limit: 8,
        })
        .unwrap();
}

fn auth(
    identity: DeviceIdentity,
    scope: u32,
    device_generation: u64,
    authorization_generation: u64,
) -> Authorization {
    Authorization {
        principal: PRINCIPAL,
        scope,
        device: identity,
        device_generation,
        authorization_generation,
    }
}

fn query_grant(identity: DeviceIdentity, generation: u64) -> Authorization {
    auth(identity, SCOPE_DEVICE_QUERY, generation, 1)
}

fn media_grant(identity: DeviceIdentity, generation: u64) -> Authorization {
    auth(identity, SCOPE_MEDIA_CAPTURE, generation, 1)
}

fn query_request(
    authority: Authorization,
    identity: DeviceIdentity,
    device_generation: u64,
    capability_version: u64,
    capability: u16,
) -> DeviceQueryRequest {
    DeviceQueryRequest {
        authority,
        identity,
        device_generation,
        capability_version,
        capability,
    }
}

fn capture_request(
    authority: Authorization,
    identity: DeviceIdentity,
    device_generation: u64,
    capability_version: u64,
    buffers: u16,
) -> CaptureBindRequest {
    CaptureBindRequest {
        authority,
        identity,
        device_generation,
        capability_version,
        stream_profile_version: 11,
        source_generation: 12,
        data_policy_version: 13,
        buffers,
    }
}

fn power_group() -> PowerGroup {
    PowerGroup {
        group_id: GROUP_ID,
        control_epoch: CONTROL_EPOCH,
        transition_epoch: TRANSITION_EPOCH,
        proposal_version: PROPOSAL_VERSION,
    }
}

fn power_auth(group_id: u64, control_epoch: u64, generation: u64) -> PowerAuthorization {
    PowerAuthorization {
        principal: PRINCIPAL,
        group_id,
        control_epoch,
        authorization_generation: generation,
    }
}

fn power_request(authority: PowerAuthorization) -> PowerApplyRequest {
    PowerApplyRequest {
        authority,
        group_id: authority.group_id,
        control_epoch: authority.control_epoch,
        transition_epoch: TRANSITION_EPOCH,
        proposal_version: PROPOSAL_VERSION,
        affected_contracts: 2,
    }
}

/// Two devices with a current group, current power authorization and current
/// `CAP_POWER_APPLY` facts on both members.
fn setup_power() -> DeviceIoModel {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0xA1, GEN, CAP_VERSION);
    add_device(&mut model, B, 0xB2, GEN, CAP_VERSION);
    model.register_power_group(power_group(), &[A, B]).unwrap();
    model
        .install_power_authorization(power_auth(GROUP_ID, CONTROL_EPOCH, 1))
        .unwrap();
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_POWER_APPLY,
            CapabilitySupport::Supported,
        )
        .unwrap();
    model
        .publish_capability(
            B,
            GEN,
            CAP_VERSION,
            CAP_POWER_APPLY,
            CapabilitySupport::Supported,
        )
        .unwrap();
    model
}

#[test]
fn query_returns_versioned_facts_and_missing_fields_are_unknown() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0x77, GEN, CAP_VERSION);
    let grant = query_grant(A, GEN);
    model.install_authorization(grant).unwrap();

    let request = query_request(grant, A, GEN, CAP_VERSION, CAP_QUEUE);
    let answer = model.query(&request).unwrap();
    assert_eq!(answer.support, CapabilitySupport::Unknown);
    assert_eq!(answer.identity, A);
    assert_eq!(answer.capability, CAP_QUEUE);
    assert_eq!(answer.device_generation, GEN);
    assert_eq!(answer.capability_version, CAP_VERSION);
    assert_eq!(DEVICE_MODEL_VERSION, 1);

    // A known capability name is not proof that the capability exists.
    assert_eq!(
        model
            .query(&query_request(grant, A, GEN, CAP_VERSION, CAP_MEMORY))
            .unwrap()
            .support,
        CapabilitySupport::Unknown
    );
    // A field this model has never heard of is also explicitly Unknown.
    assert_eq!(
        model
            .query(&query_request(grant, A, GEN, CAP_VERSION, 0xBEEF))
            .unwrap()
            .support,
        CapabilitySupport::Unknown
    );

    model
        .publish_capability(A, GEN, CAP_VERSION, CAP_QUEUE, CapabilitySupport::Supported)
        .unwrap();
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_SYNC,
            CapabilitySupport::Unsupported,
        )
        .unwrap();
    let supported = model.query(&request).unwrap();
    assert_eq!(supported.support, CapabilitySupport::Supported);
    assert_eq!(supported.device_generation, GEN);
    assert_eq!(supported.capability_version, CAP_VERSION);
    assert_eq!(
        model
            .query(&query_request(grant, A, GEN, CAP_VERSION, CAP_SYNC))
            .unwrap()
            .support,
        CapabilitySupport::Unsupported
    );
}

#[test]
fn missing_device_is_unsupported_and_needs_no_hardware() {
    let model = DeviceIoModel::new();
    let fabricated = DeviceIdentity {
        persistent_id: 0xDEAD,
    };
    let query = query_request(query_grant(fabricated, GEN), fabricated, GEN, 1, CAP_QUEUE);
    assert_eq!(model.query(&query), Err(DeviceDenial::Unsupported));

    // The bind path must reject for want of a registered device before
    // looking for capability facts or touching any physical resource.
    let mut model = DeviceIoModel::new();
    let bind = capture_request(media_grant(fabricated, GEN), fabricated, GEN, 1, 1);
    assert_eq!(model.bind_capture(&bind), Err(DeviceDenial::Unsupported));
    assert_eq!(model.capture_count(), 0);
}

#[test]
fn query_rejects_stale_scope_cross_device_and_uninstalled_authority() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 1, GEN, CAP_VERSION);
    add_device(&mut model, B, 2, GEN, CAP_VERSION);
    let grant = query_grant(A, GEN);
    model.install_authorization(grant).unwrap();
    let request = query_request(grant, A, GEN, CAP_VERSION, CAP_QUEUE);
    assert!(model.query(&request).is_ok());

    assert_eq!(
        model.query(&query_request(grant, A, GEN - 1, CAP_VERSION, CAP_QUEUE)),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.query(&query_request(grant, A, GEN, CAP_VERSION - 1, CAP_QUEUE)),
        Err(DeviceDenial::Stale)
    );
    // An authorization for another scope is not a query permit.
    let wrong_scope = Authorization {
        scope: SCOPE_MEDIA_CAPTURE,
        ..grant
    };
    assert_eq!(
        model.query(&DeviceQueryRequest {
            authority: wrong_scope,
            ..request
        }),
        Err(DeviceDenial::Denied)
    );
    // Another device does not inherit A's authority.
    assert_eq!(
        model.query(&DeviceQueryRequest {
            identity: B,
            ..request
        }),
        Err(DeviceDenial::Denied)
    );
    // Plausible, never-installed fields for B are not an authorization.
    let guessed = Authorization { device: B, ..grant };
    assert_eq!(
        model.query(&DeviceQueryRequest {
            authority: guessed,
            identity: B,
            ..request
        }),
        Err(DeviceDenial::Denied)
    );
    // Replacing the authorization generation makes the old supplied value
    // stale rather than silently accepted.
    let grant2 = Authorization {
        authorization_generation: 2,
        ..grant
    };
    model.install_authorization(grant2).unwrap();
    assert_eq!(model.query(&request), Err(DeviceDenial::Stale));
    assert!(
        model
            .query(&DeviceQueryRequest {
                authority: grant2,
                ..request
            })
            .is_ok()
    );
}

#[test]
fn capture_bind_requires_supported_fact_current_generation_and_authorization() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0x77, GEN, CAP_VERSION);
    let query = query_grant(A, GEN);
    let media = media_grant(A, GEN);
    model.install_authorization(query).unwrap();
    model.install_authorization(media).unwrap();
    let request = capture_request(media, A, GEN, CAP_VERSION, 1);

    // A missing or unknown fact is never permission to bind.
    assert_eq!(model.bind_capture(&request), Err(DeviceDenial::Unknown));
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Unsupported,
        )
        .unwrap();
    assert_eq!(model.bind_capture(&request), Err(DeviceDenial::Unsupported));
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Supported,
        )
        .unwrap();
    let token = model.bind_capture(&request).unwrap();
    assert_eq!(token.identity, A);
    assert_eq!(token.device_generation, GEN);
    assert_eq!(token.authorization_generation, 1);

    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN - 1, CAP_VERSION, 1)),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION - 1, 1)),
        Err(DeviceDenial::Stale)
    );
    // A query authorization does not authorize media capture.
    assert_eq!(
        model.bind_capture(&capture_request(query, A, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Denied)
    );

    let media2 = Authorization {
        authorization_generation: 2,
        ..media
    };
    model.install_authorization(media2).unwrap();
    assert_eq!(model.bind_capture(&request), Err(DeviceDenial::Stale));
    let token2 = model
        .bind_capture(&capture_request(media2, A, GEN, CAP_VERSION, 1))
        .unwrap();
    assert_eq!(token2.capture_ref, 2);
    assert_eq!(model.capture_count(), 2);
}

#[test]
fn authorization_binds_persistent_identity_not_shared_instance_name() {
    let mut model = DeviceIoModel::new();
    // Duplicate instance names are allowed; they are labels, not authority.
    add_device(&mut model, A, 0x4242, GEN, CAP_VERSION);
    add_device(&mut model, B, 0x4242, GEN, CAP_VERSION);
    for identity in [A, B] {
        model
            .publish_capability(
                identity,
                GEN,
                CAP_VERSION,
                CAP_MEDIA_CAPTURE,
                CapabilitySupport::Supported,
            )
            .unwrap();
    }
    let grant = media_grant(A, GEN);
    model.install_authorization(grant).unwrap();

    assert!(
        model
            .bind_capture(&capture_request(grant, A, GEN, CAP_VERSION, 1))
            .is_ok()
    );
    // Same instance name as A, different persistent identity: denied.
    assert_eq!(
        model.bind_capture(&capture_request(grant, B, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Denied)
    );
    // A hand-built B authorization with identical principal/scope/generation
    // was never installed, so instance-name resemblance grants nothing.
    let fabricated = Authorization { device: B, ..grant };
    assert_eq!(
        model.bind_capture(&capture_request(fabricated, B, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Denied)
    );
    assert_eq!(model.capture_count(), 1);
    assert_eq!(model.capture(1).unwrap().identity, A);
}

#[test]
fn media_and_queue_quotas_are_bounded_and_dropped_frames_do_not_release_references() {
    let mut model = DeviceIoModel::new();
    model
        .register_device(DeviceRegistration {
            identity: A,
            instance_name: 3,
            generation: GEN,
            capability_version: CAP_VERSION,
            media_limit: 2,
            queue_limit: 3,
        })
        .unwrap();
    // Model-local quota bounds cannot exceed the fixed arrays.
    assert_eq!(
        model.register_device(DeviceRegistration {
            identity: B,
            instance_name: 4,
            generation: GEN,
            capability_version: CAP_VERSION,
            media_limit: (MAX_CAPTURES as u8) + 1,
            queue_limit: 1,
        }),
        Err(DeviceDenial::Capacity)
    );
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Supported,
        )
        .unwrap();
    let media = media_grant(A, GEN);
    model.install_authorization(media).unwrap();

    let token1 = model
        .bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 2))
        .unwrap();
    assert_eq!(model.reserved_buffers(A), 2);
    assert_eq!(model.capture_count_for(A), 1);

    // Two buffers already used of a three-buffer queue: another two is out.
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 2)),
        Err(DeviceDenial::Capacity)
    );
    assert_eq!(model.capture_count(), 1);
    assert_eq!(model.reserved_buffers(A), 2);

    // Dropping an unaccepted frame is recorded but never frees an accepted
    // reference or capture quota.
    let after_drop = model.note_unaccepted_frame_drop(&token1).unwrap();
    assert_eq!(after_drop.accepted_buffers, 2);
    assert_eq!(after_drop.unaccepted_frames_dropped, 1);
    assert_eq!(model.reserved_buffers(A), 2);
    assert_eq!(model.capture_count(), 1);

    let token2 = model
        .bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1))
        .unwrap();
    assert_eq!(token2.capture_ref, 2);
    assert_eq!(model.reserved_buffers(A), 3);
    assert_eq!(model.capture_count(), 2);
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Capacity)
    );
    assert_eq!(model.capture_count(), 2);
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 0)),
        Err(DeviceDenial::Invalid)
    );
}

#[test]
fn revoke_blocks_new_captures_but_keeps_accepted_obligations() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0x77, GEN, CAP_VERSION);
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Supported,
        )
        .unwrap();
    let media = media_grant(A, GEN);
    model.install_authorization(media).unwrap();
    let token = model
        .bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1))
        .unwrap();

    model.revoke_authorization(&media).unwrap();
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Denied)
    );
    // Revocation stops new capture admission but does not release the
    // already accepted quota or its buffers.
    assert_eq!(model.capture_count(), 1);
    assert_eq!(model.reserved_buffers(A), 1);
    assert_eq!(
        model.capture(token.capture_ref).unwrap().accepted_buffers,
        1
    );
    assert_eq!(
        model.revoke_authorization(&media),
        Err(DeviceDenial::Denied)
    );
}

#[test]
fn reset_makes_old_generation_stale_but_keeps_capture_obligations() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0x77, GEN, CAP_VERSION);
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Supported,
        )
        .unwrap();
    let query = query_grant(A, GEN);
    let media = media_grant(A, GEN);
    model.install_authorization(query).unwrap();
    model.install_authorization(media).unwrap();
    let token = model
        .bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1))
        .unwrap();

    // A normal media authorization cannot request reset.
    assert_eq!(
        model.request_reset(&DeviceResetRequest {
            authority: media,
            identity: A,
            device_generation: GEN,
        }),
        Err(DeviceDenial::Denied)
    );
    let reset = auth(A, SCOPE_DEVICE_RESET, GEN, 1);
    model.install_authorization(reset).unwrap();
    assert_eq!(
        model.request_reset(&DeviceResetRequest {
            authority: reset,
            identity: A,
            device_generation: GEN - 1,
        }),
        Err(DeviceDenial::Stale)
    );
    let receipt = model
        .request_reset(&DeviceResetRequest {
            authority: reset,
            identity: A,
            device_generation: GEN,
        })
        .unwrap();
    assert_eq!(receipt.previous_generation, GEN);
    assert_eq!(receipt.new_generation, GEN + 1);
    assert_eq!(receipt.new_capability_version, CAP_VERSION + 1);

    // Reset does not close the accepted capture: quota and buffer stay held.
    let kept = model.capture(token.capture_ref).unwrap();
    assert_eq!(kept.device_generation, GEN);
    assert_eq!(kept.accepted_buffers, 1);
    assert_eq!(model.capture_count(), 1);
    assert_eq!(model.reserved_buffers(A), 1);
    assert_eq!(
        model.note_unaccepted_frame_drop(&token),
        Err(DeviceDenial::Stale)
    );

    // Old generation/authorization is stale; new grant sees capability facts
    // cleared by the reset until the owner republishes them.
    let old_query = query_request(query, A, GEN, CAP_VERSION, CAP_MEDIA_CAPTURE);
    assert_eq!(model.query(&old_query), Err(DeviceDenial::Stale));
    // A new device generation cannot reuse an old authorization generation.
    assert_eq!(
        model.install_authorization(Authorization {
            device_generation: GEN + 1,
            ..query
        }),
        Err(DeviceDenial::Stale)
    );
    let query2 = Authorization {
        device_generation: GEN + 1,
        authorization_generation: 2,
        ..query
    };
    model.install_authorization(query2).unwrap();
    let new_query = query_request(query2, A, GEN + 1, CAP_VERSION + 1, CAP_MEDIA_CAPTURE);
    assert_eq!(
        model.query(&new_query).unwrap().support,
        CapabilitySupport::Unknown
    );
    assert_eq!(
        model.query(&DeviceQueryRequest {
            capability_version: CAP_VERSION,
            ..new_query
        }),
        Err(DeviceDenial::Stale)
    );

    let media2 = Authorization {
        device_generation: GEN + 1,
        authorization_generation: 2,
        ..media
    };
    model.install_authorization(media2).unwrap();
    assert_eq!(
        model.bind_capture(&capture_request(media, A, GEN, CAP_VERSION, 1)),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.bind_capture(&capture_request(media2, A, GEN + 1, CAP_VERSION + 1, 1)),
        Err(DeviceDenial::Unknown)
    );
    model
        .publish_capability(
            A,
            GEN + 1,
            CAP_VERSION + 1,
            CAP_MEDIA_CAPTURE,
            CapabilitySupport::Supported,
        )
        .unwrap();
    let token2 = model
        .bind_capture(&capture_request(media2, A, GEN + 1, CAP_VERSION + 1, 1))
        .unwrap();
    assert_eq!(token2.capture_ref, 2);
    assert_eq!(model.capture_count(), 2);
    assert_eq!(
        model.capture(token.capture_ref).unwrap().device_generation,
        GEN
    );
}

#[test]
fn overlapping_power_groups_require_one_owner_even_after_device_reset() {
    let mut model = setup_power();
    let c = DeviceIdentity {
        persistent_id: 0xC003,
    };
    add_device(&mut model, c, 0xC3, GEN, CAP_VERSION);
    let other = PowerGroup {
        group_id: GROUP_ID + 1,
        ..power_group()
    };
    assert_eq!(
        model.register_power_group(other, &[c, B]),
        Err(DeviceDenial::Conflict)
    );
    let reset = auth(B, SCOPE_DEVICE_RESET, GEN, 1);
    model.install_authorization(reset).unwrap();
    model
        .request_reset(&DeviceResetRequest {
            authority: reset,
            identity: B,
            device_generation: GEN,
        })
        .unwrap();
    assert_eq!(
        model.register_power_group(other, &[B]),
        Err(DeviceDenial::Conflict)
    );
    // Rejected attempts consumed neither the group ID nor the free member.
    assert_eq!(model.register_power_group(other, &[c]), Ok(()));
}

#[test]
fn power_apply_requires_current_capability_epochs_and_group_authorization() {
    let mut model = DeviceIoModel::new();
    add_device(&mut model, A, 0xA1, GEN, CAP_VERSION);
    add_device(&mut model, B, 0xB2, GEN, CAP_VERSION);
    model.register_power_group(power_group(), &[A, B]).unwrap();
    let authority = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    model.install_power_authorization(authority).unwrap();
    let request = power_request(authority);
    let outcomes = [PowerMemberOutcome::Applied, PowerMemberOutcome::Applied];

    // Missing facts are explicit Unknown; an Unsupported fact is its own
    // refusal, never "assume supported".
    assert_eq!(
        model.apply_power(&request, &outcomes),
        Err(DeviceDenial::Unknown)
    );
    model
        .publish_capability(
            A,
            GEN,
            CAP_VERSION,
            CAP_POWER_APPLY,
            CapabilitySupport::Supported,
        )
        .unwrap();
    assert_eq!(
        model.apply_power(&request, &outcomes),
        Err(DeviceDenial::Unknown)
    );
    model
        .publish_capability(
            B,
            GEN,
            CAP_VERSION,
            CAP_POWER_APPLY,
            CapabilitySupport::Unsupported,
        )
        .unwrap();
    assert_eq!(
        model.apply_power(&request, &outcomes),
        Err(DeviceDenial::Unsupported)
    );
    model
        .publish_capability(
            B,
            GEN,
            CAP_VERSION,
            CAP_POWER_APPLY,
            CapabilitySupport::Supported,
        )
        .unwrap();

    // Plausible but never-installed principal is denied.
    assert_eq!(
        model.apply_power(
            &power_request(PowerAuthorization {
                principal: PRINCIPAL + 1,
                ..authority
            }),
            &outcomes
        ),
        Err(DeviceDenial::Denied)
    );
    // Current group generation values are required.
    assert_eq!(
        model.apply_power(
            &PowerApplyRequest {
                control_epoch: CONTROL_EPOCH - 1,
                ..request
            },
            &outcomes
        ),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.apply_power(
            &PowerApplyRequest {
                transition_epoch: TRANSITION_EPOCH - 1,
                ..request
            },
            &outcomes
        ),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.apply_power(
            &PowerApplyRequest {
                proposal_version: PROPOSAL_VERSION - 1,
                ..request
            },
            &outcomes
        ),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.apply_power(
            &PowerApplyRequest {
                affected_contracts: 0,
                ..request
            },
            &outcomes
        ),
        Err(DeviceDenial::Invalid)
    );
    assert_eq!(
        model.apply_power(
            &PowerApplyRequest {
                affected_contracts: MAX_AFFECTED_CONTRACTS + 1,
                ..request
            },
            &outcomes
        ),
        Err(DeviceDenial::Capacity)
    );
    // The outcome list must cover exactly the group members.
    assert_eq!(
        model.apply_power(&request, &outcomes[..1]),
        Err(DeviceDenial::Invalid)
    );
    // Installing at a non-current epoch is refused.
    assert_eq!(
        model.install_power_authorization(power_auth(GROUP_ID, CONTROL_EPOCH - 1, 9)),
        Err(DeviceDenial::Stale)
    );
    // A newer authorization generation replaces the old one.
    let authority2 = power_auth(GROUP_ID, CONTROL_EPOCH, 2);
    model.install_power_authorization(authority2).unwrap();
    assert_eq!(
        model.apply_power(&request, &outcomes),
        Err(DeviceDenial::Stale)
    );
    let applied = model
        .apply_power(&power_request(authority2), &outcomes)
        .unwrap();
    assert_eq!(applied.status, PowerApplyStatus::Applied);
    assert_eq!(applied.applied, 2);
    assert_eq!(applied.pending + applied.unknown + applied.failed, 0);
    assert_eq!(applied.obligation_ref, None);
    assert_eq!(model.power_obligation_count(), 0);
}

#[test]
fn power_apply_partial_failure_and_unknown_keep_pending_or_unknown_obligations() {
    let mut model = setup_power();
    let authority = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    let request = power_request(authority);

    let partial = model
        .apply_power(
            &request,
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Pending],
        )
        .unwrap();
    assert_eq!(partial.status, PowerApplyStatus::Pending);
    assert_eq!(
        (
            partial.applied,
            partial.pending,
            partial.unknown,
            partial.failed
        ),
        (1, 1, 0, 0)
    );
    let obligation = model
        .power_obligation(partial.obligation_ref.expect("pending has obligation"))
        .unwrap();
    assert_eq!(obligation.member_count, 1);
    assert_eq!(obligation.affected_contracts, 2);
    assert_eq!(obligation.control_epoch, CONTROL_EPOCH);
    let pending = obligation.members[0].unwrap();
    assert_eq!(pending.identity, B);
    assert_eq!(pending.device_generation, GEN);
    assert_eq!(pending.state, PowerObligationState::Pending);

    // A known failure is still a retained responsibility, not success.
    let failed = model
        .apply_power(
            &request,
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Failed],
        )
        .unwrap();
    assert_eq!(failed.status, PowerApplyStatus::Pending);
    assert_eq!(failed.failed, 1);
    let failed_obligation = model
        .power_obligation(failed.obligation_ref.expect("failed has obligation"))
        .unwrap();
    assert_eq!(failed_obligation.member_count, 1);
    assert_eq!(
        failed_obligation.members[0].unwrap().state,
        PowerObligationState::Pending
    );

    let unknown = model
        .apply_power(
            &request,
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Unknown],
        )
        .unwrap();
    assert_eq!(unknown.status, PowerApplyStatus::Unknown);
    assert_eq!(unknown.unknown, 1);
    let unknown_obligation = model
        .power_obligation(unknown.obligation_ref.expect("unknown has obligation"))
        .unwrap();
    assert_eq!(unknown_obligation.member_count, 1);
    assert_eq!(
        unknown_obligation.members[0].unwrap().state,
        PowerObligationState::Unknown
    );

    // Mixed unknown still dominates; only all-Applied reports success.
    let mixed = model
        .apply_power(
            &request,
            &[PowerMemberOutcome::Unknown, PowerMemberOutcome::Applied],
        )
        .unwrap();
    assert_eq!(mixed.status, PowerApplyStatus::Unknown);
    assert_eq!(mixed.unknown, 1);
    assert_eq!(mixed.applied, 1);
    assert!(mixed.obligation_ref.is_some());
    assert_eq!(model.power_obligation_count(), MAX_POWER_OBLIGATIONS);

    // The obligation array is bounded; a further non-Applied result is not
    // allowed to lose its duty, so it is refused with Capacity.
    assert_eq!(
        model.apply_power(
            &request,
            &[PowerMemberOutcome::Pending, PowerMemberOutcome::Pending]
        ),
        Err(DeviceDenial::Capacity)
    );
    assert_eq!(model.power_obligation_count(), MAX_POWER_OBLIGATIONS);

    // All-Applied never needs an obligation slot and can still report success.
    let applied = model
        .apply_power(
            &request,
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Applied],
        )
        .unwrap();
    assert_eq!(applied.status, PowerApplyStatus::Applied);
    assert_eq!(applied.obligation_ref, None);
    assert_eq!(model.power_obligation_count(), MAX_POWER_OBLIGATIONS);
}

#[test]
fn reset_keeps_power_obligations_and_makes_group_generation_stale() {
    let mut model = setup_power();
    let authority = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    let receipt = model
        .apply_power(
            &power_request(authority),
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Unknown],
        )
        .unwrap();
    let obligation_ref = receipt.obligation_ref.expect("unknown has obligation");
    let before = model.power_obligation(obligation_ref).unwrap();
    assert_eq!(
        before.members[0].unwrap().state,
        PowerObligationState::Unknown
    );

    let reset = auth(A, SCOPE_DEVICE_RESET, GEN, 1);
    model.install_authorization(reset).unwrap();
    let reset_receipt = model
        .request_reset(&DeviceResetRequest {
            authority: reset,
            identity: A,
            device_generation: GEN,
        })
        .unwrap();
    assert_eq!(reset_receipt.new_generation, GEN + 1);

    // The accepted obligation is untouched, including its original generation.
    assert_eq!(model.power_obligation(obligation_ref), Some(before));
    assert_eq!(model.power_obligation_count(), 1);
    assert_eq!(before.members[0].unwrap().device_generation, GEN);

    // The control group pinned the old member generation; an old-generation
    // apply is Stale rather than silently resetting the debt.
    assert_eq!(
        model.apply_power(
            &power_request(authority),
            &[PowerMemberOutcome::Applied, PowerMemberOutcome::Applied]
        ),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(model.power_obligation_count(), 1);
}

#[test]
fn power_readback_tracks_members_and_reconciles_only_the_original_transition() {
    use PowerMemberOutcome::*;
    let mut owner = setup_power();
    let request = power_request(power_auth(GROUP_ID, CONTROL_EPOCH, 1));
    assert_eq!(owner.check_power_request(&request), Ok(2));
    assert_eq!(
        owner.check_power_request(&PowerApplyRequest {
            proposal_version: request.proposal_version + 1,
            ..request
        }),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(owner.power_obligation_count(), 0);
    let read = |identity, outcome| PowerMemberReadback {
        identity,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        outcome,
    };
    let a = read(A, Applied);
    let b = read(B, Applied);
    let receipt = owner
        .apply_power_readback(&request, &[read(B, Unknown), a])
        .unwrap();
    let key = receipt.obligation_ref.unwrap();
    let initial = owner.power_obligation(key).unwrap();
    assert_eq!(initial.members[0].unwrap().identity, B);
    for invalid in [
        &[a][..],
        &[a, a],
        &[
            a,
            PowerMemberReadback {
                device_generation: GEN + 1,
                ..b
            },
        ],
        &[
            a,
            PowerMemberReadback {
                capability_version: CAP_VERSION + 1,
                ..b
            },
        ],
    ] {
        assert!(
            owner
                .reconcile_power_readback(&request, key, invalid)
                .is_err()
        );
        assert_eq!(owner.power_obligation(key), Some(initial));
    }
    let changed = PowerApplyRequest {
        affected_contracts: 1,
        ..request
    };
    assert!(
        owner
            .reconcile_power_readback(&changed, key, &[a, b])
            .is_err()
    );
    assert!(owner.apply_power_readback(&request, &[a, b]).is_err());
    let retry = owner
        .reconcile_power_readback(&request, key, &[a, read(B, Failed)])
        .unwrap();
    assert_eq!(retry.status, PowerApplyStatus::Pending);
    assert_eq!(retry.obligation_ref, Some(key));
    assert_eq!(owner.power_obligation_count(), 1);
    let complete = owner
        .reconcile_power_readback(&request, key, &[b, a])
        .unwrap();
    assert_eq!(complete.status, PowerApplyStatus::Applied);
    assert_eq!(complete.obligation_ref, None);
    assert_eq!(owner.power_obligation_count(), 0);
    assert_eq!(
        owner.reconcile_power_readback(&request, key, &[b, a]),
        Err(DeviceDenial::Stale)
    );
}

#[test]
fn one_complete_device_readback_fences_the_proposal_until_the_owner_advances() {
    let mut model = setup_power();
    let auth = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    let request = power_request(auth);
    let done = [A, B].map(|identity| PowerMemberReadback {
        identity,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        outcome: PowerMemberOutcome::Applied,
    });
    model.apply_power_readback(&request, &done).unwrap();
    assert_eq!(
        model.apply_power_readback(&request, &done),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        model.check_power_request(&request),
        Err(DeviceDenial::Stale)
    );
}

#[test]
fn power_publication_requires_full_prior_completion_and_the_same_live_authority() {
    let mut model = setup_power();
    let auth = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    let request = power_request(auth);
    let done = [A, B].map(|identity| PowerMemberReadback {
        identity,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        outcome: PowerMemberOutcome::Applied,
    });
    let next = PowerGroup {
        transition_epoch: TRANSITION_EPOCH + 1,
        proposal_version: PROPOSAL_VERSION + 1,
        ..power_group()
    };
    assert_eq!(
        model.publish_power_transition(&auth, next),
        Err(DeviceDenial::Conflict)
    );
    let mut partial = done;
    partial[1].outcome = PowerMemberOutcome::Unknown;
    let held = model
        .apply_power_readback(&request, &partial)
        .unwrap()
        .obligation_ref
        .unwrap();
    assert_eq!(
        model.publish_power_transition(&auth, next),
        Err(DeviceDenial::Conflict)
    );
    assert_eq!(model.power_obligation_count(), 1);
    model
        .reconcile_power_readback(&request, held, &done)
        .unwrap();
    for invalid in [
        PowerGroup {
            control_epoch: CONTROL_EPOCH + 1,
            ..next
        },
        PowerGroup {
            transition_epoch: TRANSITION_EPOCH,
            ..next
        },
        PowerGroup {
            proposal_version: PROPOSAL_VERSION,
            ..next
        },
    ] {
        assert_eq!(
            model.publish_power_transition(&auth, invalid),
            Err(DeviceDenial::Stale)
        );
    }
    let other = PowerAuthorization {
        principal: PRINCIPAL + 1,
        ..auth
    };
    model.install_power_authorization(other).unwrap();
    assert_eq!(
        model.publish_power_transition(&other, next),
        Err(DeviceDenial::Denied)
    );
    let updated = PowerAuthorization {
        authorization_generation: 2,
        ..auth
    };
    model.install_power_authorization(updated).unwrap();
    assert_eq!(
        model.publish_power_transition(&auth, next),
        Err(DeviceDenial::Stale)
    );
    model.publish_power_transition(&updated, next).unwrap();
    assert_eq!(
        model.apply_power_readback(&request, &done),
        Err(DeviceDenial::Stale)
    );
    let published = PowerApplyRequest {
        authority: updated,
        transition_epoch: next.transition_epoch,
        proposal_version: next.proposal_version,
        ..request
    };
    assert_eq!(model.check_power_request(&published), Ok(2));
    assert_eq!(
        model
            .apply_power_readback(&published, &done)
            .unwrap()
            .status,
        PowerApplyStatus::Applied
    );
}

#[test]
fn revocation_blocks_replay_and_a_new_grant_can_reconcile_but_not_steal_the_ticket() {
    let mut owner = setup_power();
    let auth = power_auth(GROUP_ID, CONTROL_EPOCH, 1);
    let request = power_request(auth);
    let done = [A, B].map(|identity| PowerMemberReadback {
        identity,
        device_generation: GEN,
        capability_version: CAP_VERSION,
        outcome: PowerMemberOutcome::Applied,
    });
    let mut partial = done;
    partial[0].outcome = PowerMemberOutcome::Unknown;
    let ticket = owner
        .apply_power_readback(&request, &partial)
        .unwrap()
        .obligation_ref
        .unwrap();
    let held = owner.power_obligation(ticket).unwrap();
    owner.revoke_power_authorization(&auth).unwrap();
    assert_eq!(
        owner.install_power_authorization(auth),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        owner.check_power_request(&request),
        Err(DeviceDenial::Denied)
    );
    assert_eq!(
        owner.reconcile_power_readback(&request, ticket, &done),
        Err(DeviceDenial::Denied)
    );
    let other = PowerAuthorization {
        principal: auth.principal + 1,
        ..auth
    };
    owner.install_power_authorization(other).unwrap();
    assert_eq!(
        owner.reconcile_power_readback(&power_request(other), ticket, &done),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(owner.power_obligation(ticket), Some(held));
    let fresh = PowerAuthorization {
        authorization_generation: 2,
        ..auth
    };
    owner.install_power_authorization(fresh).unwrap();
    assert_eq!(
        owner.revoke_power_authorization(&auth),
        Err(DeviceDenial::Stale)
    );
    assert_eq!(
        owner.reconcile_power_readback(&request, ticket, &done),
        Err(DeviceDenial::Stale)
    );
    let query = power_request(fresh);
    assert_eq!(
        owner
            .reconcile_power_readback(&query, ticket, &partial)
            .unwrap()
            .obligation_ref,
        Some(ticket)
    );
    assert_eq!(owner.power_obligation(ticket), Some(held));
    assert_eq!(
        owner
            .reconcile_power_readback(&query, ticket, &done)
            .unwrap()
            .status,
        PowerApplyStatus::Applied
    );
    assert_eq!(owner.power_obligation_count(), 0);
}
