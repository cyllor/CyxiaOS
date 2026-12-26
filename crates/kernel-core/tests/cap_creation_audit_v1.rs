//! Host tests for the F13 creation-authorization and audit-projection helpers.
//! Native execution and the formal gates require separate evidence.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::cap_creation_audit_v1::{
    AUDIT_NEW_CAPACITY, AUDIT_PROJECTION_MAX, AUDIT_PROTECTED_RESERVE, AuditAction, AuditDecision,
    AuditDenial, AuditDetail, AuditFact, AuditObserver, AuditRecord, AuditResult, AuditScope,
    CreationDenial, CreationLedger, CreationRequest, CreationScope, CreationSource, CriticalAudit,
    ObjectCreationPolicy, RetentionClass, audit_projection, authorize_creation,
    validate_creation_ticket,
};
use cyxia_kernel_core::security::cap_family_v1::RootRevocation;

const SOURCE_TYPE: u16 = 21;
const TARGET_TYPE: u16 = 34;
const OTHER_TYPE: u16 = 55;
const DOMAIN: u64 = 41;

fn source_object() -> Identity {
    Identity {
        id: 100,
        generation: 3,
    }
}

fn child_object(n: u64) -> Identity {
    Identity {
        id: 1000 + n,
        generation: 1,
    }
}

fn base_source() -> CreationSource {
    CreationSource {
        object: source_object(),
        object_type: SOURCE_TYPE,
        rights: 0b0010,
        scope: CreationScope {
            domain: 7,
            resources: 0b1111,
            max_objects: 20,
        },
        revocation_generation: 5,
    }
}

fn base_policy() -> ObjectCreationPolicy {
    ObjectCreationPolicy {
        object_type: TARGET_TYPE,
        allowed_initial_rights: 0b1100,
        source_object_type: SOURCE_TYPE,
        required_source_rights: 0b0010,
    }
}

fn request(key: u64, digest: u64, n: u64) -> CreationRequest {
    CreationRequest {
        request_key: key,
        request_digest: digest,
        source: base_source(),
        object: child_object(n),
        object_type: TARGET_TYPE,
        initial_rights: 0b0100,
        scope: CreationScope {
            domain: 7,
            resources: 0b0011,
            max_objects: 8,
        },
    }
}

#[test]
fn creation_uses_object_type_policies_not_cross_type_right_intersection() {
    let policies = [base_policy()];
    let mut ledger = CreationLedger::new(8);

    // The source-right mask and the target-right mask live in different type
    // vocabularies and share no bit. Creation is still allowed because the
    // policy checks each mask in its own type; naive `source.rights &
    // initial_rights` would wrongly deny this.
    let req = request(1, 11, 1);
    assert_eq!(req.source.rights & req.initial_rights, 0);
    let ticket = authorize_creation(&req, &policies, &mut ledger).unwrap();
    assert_eq!(ticket.object_type, TARGET_TYPE);
    assert_eq!(ticket.initial_rights, 0b0100);
    assert_eq!(ticket.scope, req.scope);
    assert_eq!(ticket.source, source_object());
    assert_eq!(ticket.source_object_type, SOURCE_TYPE);
    assert_eq!(ticket.source_revocation_generation, 5);
    assert_eq!(ledger.len(), 1);

    // Conversely, a bit the source does hold is refused when the target
    // type's own allowed set does not contain it.
    let mut wrong_type_rights = request(2, 12, 2);
    wrong_type_rights.initial_rights = 0b0010;
    assert_ne!(
        wrong_type_rights.source.rights & wrong_type_rights.initial_rights,
        0
    );
    assert_eq!(
        authorize_creation(&wrong_type_rights, &policies, &mut ledger),
        Err(CreationDenial::RightsNotAllowedForType)
    );

    let mut too_wide = request(3, 13, 3);
    too_wide.initial_rights = 0b1101;
    assert_eq!(
        authorize_creation(&too_wide, &policies, &mut ledger),
        Err(CreationDenial::RightsNotAllowedForType)
    );

    let mut zero_rights = request(4, 14, 4);
    zero_rights.initial_rights = 0;
    assert_eq!(
        authorize_creation(&zero_rights, &policies, &mut ledger),
        Err(CreationDenial::RightsNotAllowedForType)
    );

    // The creation source must hold its own type's policy-required rights.
    let mut no_authority = request(5, 15, 5);
    no_authority.source.rights = 0b0001;
    assert_eq!(
        authorize_creation(&no_authority, &policies, &mut ledger),
        Err(CreationDenial::SourceRightsNotHeld)
    );

    // Source and target type mismatch is distinct from a rights mismatch.
    let mut wrong_source_type = request(6, 16, 6);
    wrong_source_type.source.object_type = OTHER_TYPE;
    assert_eq!(
        authorize_creation(&wrong_source_type, &policies, &mut ledger),
        Err(CreationDenial::SourceTypeMismatch)
    );

    // An unknown target type has no trusted policy and fails closed.
    let mut unknown = request(7, 17, 7);
    unknown.object_type = OTHER_TYPE;
    assert_eq!(
        authorize_creation(&unknown, &policies, &mut ledger),
        Err(CreationDenial::UnknownObjectType)
    );
    assert_eq!(
        authorize_creation(&request(8, 18, 8), &[], &mut ledger),
        Err(CreationDenial::UnknownObjectType)
    );

    assert_eq!(ledger.len(), 1);
}

#[test]
fn creation_scope_cannot_expand_and_a_narrower_child_scope_is_accepted() {
    let policies = [base_policy()];
    let mut ledger = CreationLedger::new(8);

    let mut wider_resources = request(1, 11, 1);
    wider_resources.scope.resources |= 1 << 4;
    assert_eq!(
        authorize_creation(&wider_resources, &policies, &mut ledger),
        Err(CreationDenial::ScopeEscalation)
    );

    let mut other_domain = request(2, 12, 2);
    other_domain.scope.domain += 1;
    assert_eq!(
        authorize_creation(&other_domain, &policies, &mut ledger),
        Err(CreationDenial::ScopeEscalation)
    );

    let mut larger_bound = request(3, 13, 3);
    larger_bound.scope.max_objects = 21;
    assert_eq!(
        authorize_creation(&larger_bound, &policies, &mut ledger),
        Err(CreationDenial::ScopeEscalation)
    );

    let mut invalid_source_scope = request(4, 14, 4);
    invalid_source_scope.source.scope.domain = 0;
    assert_eq!(
        authorize_creation(&invalid_source_scope, &policies, &mut ledger),
        Err(CreationDenial::InvalidRequest)
    );

    let mut narrower = request(5, 15, 5);
    narrower.scope.resources = 0b0001;
    narrower.scope.max_objects = 2;
    let ticket = authorize_creation(&narrower, &policies, &mut ledger).unwrap();
    assert_eq!(ticket.scope, narrower.scope);
    assert_eq!(ledger.len(), 1);
}

#[test]
fn creation_is_idempotent_for_same_key_and_digest_and_conflicts_on_another_digest() {
    let policies = [base_policy()];
    let mut ledger = CreationLedger::new(4);
    let req = request(9, 90, 9);

    let first = authorize_creation(&req, &policies, &mut ledger).unwrap();
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger.remaining(), 3);

    // Same key and digest: the exact old ticket, no second ticket or slot.
    let replay = authorize_creation(&req, &policies, &mut ledger).unwrap();
    assert_eq!(replay, first);
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger.remaining(), 3);

    // Same key with another digest: conflict, and no state changes.
    let conflict = request(9, 91, 9);
    assert_eq!(
        authorize_creation(&conflict, &policies, &mut ledger),
        Err(CreationDenial::IdempotencyConflict)
    );
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger.ticket(9), Some(&first));
    assert!(ledger.ticket(10).is_none());
}

#[test]
fn creation_quota_exhaustion_returns_no_ticket_and_replay_still_returns_the_old_ticket() {
    let policies = [base_policy()];
    let mut ledger = CreationLedger::new(2);
    let first_req = request(1, 11, 1);
    let second_req = request(2, 22, 2);
    let third_req = request(3, 33, 3);

    let first = authorize_creation(&first_req, &policies, &mut ledger).unwrap();
    let second = authorize_creation(&second_req, &policies, &mut ledger).unwrap();
    assert_ne!(first, second);
    assert_eq!(ledger.len(), 2);
    assert_eq!(ledger.remaining(), 0);

    // No ticket, no object creation preparation once creation quota is used
    // up. The ledger has not changed.
    assert_eq!(
        authorize_creation(&third_req, &policies, &mut ledger),
        Err(CreationDenial::CreationQuotaExhausted)
    );
    assert_eq!(ledger.len(), 2);
    assert!(ledger.ticket(3).is_none());
    assert_eq!(ledger.tickets().count(), 2);

    // A replay of an already accepted request is still idempotent after the
    // quota is exhausted; it must not consume a new slot.
    assert_eq!(
        authorize_creation(&first_req, &policies, &mut ledger),
        Ok(first)
    );
    assert_eq!(ledger.len(), 2);

    let mut zero_quota = CreationLedger::new(0);
    assert_eq!(
        authorize_creation(&first_req, &policies, &mut zero_quota),
        Err(CreationDenial::CreationQuotaExhausted)
    );
    assert_eq!(zero_quota.len(), 0);

    assert_eq!(
        CreationLedger::new(usize::MAX).quota(),
        cyxia_kernel_core::security::cap_creation_audit_v1::MAX_CREATION_TICKETS
    );
}

#[test]
fn creation_ticket_is_bound_to_source_and_its_revocation_watermark() {
    let policies = [base_policy()];
    let mut ledger = CreationLedger::new(4);
    let mut root = RootRevocation::new(0x500, 5);
    let mut source = base_source();
    source.revocation_generation = root.generation();
    let mut req = request(1, 11, 1);
    req.source = source;

    let ticket = authorize_creation(&req, &policies, &mut ledger).unwrap();
    assert_eq!(
        validate_creation_ticket(&ticket, &source, &base_policy()),
        Ok(())
    );

    assert_eq!(root.revoke(), Ok(6));
    source.revocation_generation = root.generation();
    assert_eq!(
        validate_creation_ticket(&ticket, &source, &base_policy()),
        Err(CreationDenial::SourceStale)
    );

    let mut other_source = source;
    other_source.object.id += 1;
    assert_eq!(
        validate_creation_ticket(&ticket, &other_source, &base_policy()),
        Err(CreationDenial::SourceBindingMismatch)
    );

    let mut downgraded = source;
    downgraded.revocation_generation = ticket.source_revocation_generation;
    downgraded.rights = 0;
    assert_eq!(
        validate_creation_ticket(&ticket, &downgraded, &base_policy()),
        Err(CreationDenial::SourceRightsNotHeld)
    );
}

fn actor_a() -> Identity {
    Identity {
        id: 11,
        generation: 1,
    }
}

fn actor_b() -> Identity {
    Identity {
        id: 12,
        generation: 1,
    }
}

fn audit_scope(scope_id: u64) -> AuditScope {
    AuditScope {
        domain: DOMAIN,
        scope_id,
    }
}

fn observer(actor: Identity, scope: AuditScope) -> AuditObserver {
    AuditObserver { actor, scope }
}

fn audit_record(
    event_id: u64,
    actor: Identity,
    scope: AuditScope,
    raw_payload: u64,
) -> AuditRecord {
    AuditRecord {
        event_id,
        actor,
        object: Identity {
            id: 9000 + event_id,
            generation: 1,
        },
        scope,
        epoch: 9,
        decision: AuditDecision::Allow,
        result: AuditResult::Accepted,
        retention: RetentionClass::Critical,
        detail: AuditDetail { raw_payload },
    }
}

fn append_audit(audit: &mut CriticalAudit, action: AuditAction, record: AuditRecord) {
    let reservation = audit.reserve(action).unwrap();
    audit.commit(reservation, record).unwrap();
}

#[test]
fn reserved_record_projection_requires_the_exact_current_actor_and_scope() {
    let mut record = audit_record(9, actor_a(), audit_scope(2), 333);
    record.result = AuditResult::Revoked;
    let allowed = observer(record.actor, record.scope);
    let mut later = allowed;
    later.actor.generation += 1;
    assert_eq!(record.project_for(&later), None);
    assert_eq!(
        record.project_for(&observer(actor_a(), audit_scope(3))),
        None
    );
    let fact = record.project_for(&allowed).unwrap();
    assert_eq!(fact.object, record.object);
    assert_eq!(fact.result, AuditResult::Revoked);
    record.detail.raw_payload += 1;
    assert_eq!(record.project_for(&allowed), Some(fact));
    record.retention = RetentionClass::Ordinary;
    assert_eq!(record.project_for(&allowed), None);
}

#[test]
fn audit_projection_is_bounded_filtered_and_redacted() {
    let s1 = audit_scope(1);
    let s2 = audit_scope(2);
    let mut audit = CriticalAudit::new();
    for event_id in 1..=4 {
        append_audit(
            &mut audit,
            AuditAction::NewSensitiveAction,
            audit_record(event_id, actor_a(), s1, 0xDEAD_0000 + event_id),
        );
    }
    append_audit(
        &mut audit,
        AuditAction::Completion,
        audit_record(5, actor_a(), s1, 0xDEAD_0005),
    );
    append_audit(
        &mut audit,
        AuditAction::Revocation,
        audit_record(6, actor_b(), s1, 0xDEAD_0006),
    );
    append_audit(
        &mut audit,
        AuditAction::Restore,
        audit_record(7, actor_a(), s2, 0xDEAD_0007),
    );

    let a_s1 = observer(actor_a(), s1);
    // Five facts match actor A + scope 1, but one projection is capped at
    // AUDIT_PROJECTION_MAX no matter how large the requested upper bound is.
    let capped = audit_projection(&audit, &a_s1, 100).unwrap();
    assert_eq!(capped.len(), AUDIT_PROJECTION_MAX);
    assert_eq!(
        capped
            .facts()
            .iter()
            .map(|fact| fact.event_id)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );

    let two = audit_projection(&audit, &a_s1, 2).unwrap();
    assert_eq!(
        two.facts()
            .iter()
            .map(|fact| fact.event_id)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    let one = audit_projection(&audit, &a_s1, 1).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one.facts()[0].event_id, 1);
    assert!(audit_projection(&audit, &a_s1, 0).unwrap().is_empty());

    // Cross-actor and cross-scope facts never leak: same actor + other scope,
    // other actor + same scope, and an unrelated actor all differ.
    let a_s2 = audit_projection(&audit, &observer(actor_a(), s2), 10).unwrap();
    assert_eq!(
        a_s2.facts()
            .iter()
            .map(|fact| fact.event_id)
            .collect::<Vec<_>>(),
        vec![7]
    );
    let b_s1 = audit_projection(&audit, &observer(actor_b(), s1), 10).unwrap();
    assert_eq!(
        b_s1.facts()
            .iter()
            .map(|fact| fact.event_id)
            .collect::<Vec<_>>(),
        vec![6]
    );
    let other_actor = Identity {
        id: 13,
        generation: 1,
    };
    assert!(
        audit_projection(&audit, &observer(other_actor, s1), 10)
            .unwrap()
            .is_empty()
    );

    let bad_observer = AuditObserver {
        actor: Identity {
            id: 0,
            generation: 1,
        },
        scope: s1,
    };
    assert_eq!(
        audit_projection(&audit, &bad_observer, 1),
        Err(AuditDenial::InvalidObserver)
    );

    // The projected fact contains only the allow-listed redacted fields; the
    // protected raw detail value never appears in the projection or its Debug
    // representation.
    assert_eq!(
        capped.facts()[0],
        AuditFact {
            event_id: 1,
            actor: actor_a(),
            object: Identity {
                id: 9001,
                generation: 1,
            },
            scope: s1,
            epoch: 9,
            decision: AuditDecision::Allow,
            result: AuditResult::Accepted,
            retention: RetentionClass::Critical,
        }
    );
    let debug = format!("{capped:?}");
    assert!(!debug.contains("raw_payload"));
    assert!(!debug.contains("DEAD"));
}

#[test]
fn ordinary_observation_is_read_only_and_cannot_put_an_ordinary_record_into_critical_audit() {
    let s1 = audit_scope(1);
    let mut audit = CriticalAudit::new();
    append_audit(
        &mut audit,
        AuditAction::NewSensitiveAction,
        audit_record(1, actor_a(), s1, 0xDEAD_0001),
    );
    let used = audit.new_action_used();
    let reserve_used = audit.protected_reserve_used();
    let view = observer(actor_a(), s1);

    let before = audit_projection(&audit, &view, 8).unwrap();
    let after = audit_projection(&audit, &view, 8).unwrap();
    assert_eq!(before, after);
    assert_eq!(audit.new_action_used(), used);
    assert_eq!(audit.protected_reserve_used(), reserve_used);
    assert_eq!(audit.new_action_remaining(), AUDIT_NEW_CAPACITY - used);

    // A record that claims ordinary retention is refused by the critical
    // ring (the reserved slot remains consumed; fail closed).
    let reservation = audit.reserve(AuditAction::NewSensitiveAction).unwrap();
    let mut ordinary = audit_record(2, actor_a(), s1, 0xDEAD_0002);
    ordinary.retention = RetentionClass::Ordinary;
    assert_eq!(
        audit.commit(reservation, ordinary),
        Err(AuditDenial::InvalidRecord)
    );
    assert_eq!(audit.new_action_remaining(), AUDIT_NEW_CAPACITY - used - 1);
}

#[test]
fn full_critical_audit_refuses_new_sensitive_actions_but_completion_revocation_restore_continue() {
    let s1 = audit_scope(1);
    let mut audit = CriticalAudit::new();
    for event_id in 1..=AUDIT_NEW_CAPACITY as u64 {
        append_audit(
            &mut audit,
            AuditAction::NewSensitiveAction,
            audit_record(event_id, actor_a(), s1, 0xDEAD_0000 + event_id),
        );
    }
    assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);
    assert_eq!(audit.new_action_remaining(), 0);
    assert_eq!(audit.protected_reserve_used(), 0);
    assert_eq!(audit.protected_reserve_remaining(), AUDIT_PROTECTED_RESERVE);

    // The new-action pool is full. A new audited sensitive action is refused
    // even though the independent protected reserve is still completely free.
    assert_eq!(
        audit.reserve(AuditAction::NewSensitiveAction),
        Err(AuditDenial::CriticalAuditFull)
    );
    assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);

    // Completion, revocation and restore still reserve and record through the
    // independent protected reserve while new actions stay blocked.
    for (offset, action) in [
        AuditAction::Completion,
        AuditAction::Revocation,
        AuditAction::Restore,
    ]
    .into_iter()
    .enumerate()
    {
        let event_id = AUDIT_NEW_CAPACITY as u64 + 1 + offset as u64;
        let reservation = audit.reserve(action).unwrap();
        let record = audit_record(event_id, actor_a(), s1, 0xDEAD_0000 + event_id);
        assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);
        audit.commit(reservation, record).unwrap();
    }
    assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);
    assert_eq!(audit.protected_reserve_used(), 3);
    assert_eq!(audit.protected_reserve_remaining(), 0);
    assert_eq!(
        audit.reserve(AuditAction::NewSensitiveAction),
        Err(AuditDenial::CriticalAuditFull)
    );
    assert_eq!(
        audit.reserve(AuditAction::Completion),
        Err(AuditDenial::ProtectedReserveExhausted)
    );

    // The continuation facts are visible to the same observer and its own
    // scope, and the new-action records were not lost.
    let projection = audit_projection(&audit, &observer(actor_a(), s1), 8).unwrap();
    assert_eq!(projection.len(), AUDIT_PROJECTION_MAX);
    assert_eq!(
        projection
            .facts()
            .iter()
            .map(|fact| fact.event_id)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
}

#[test]
fn audit_denial_maps_to_existing_error_without_changing_it() {
    use cyxia_kernel_core::security::Error;

    assert_eq!(AuditDenial::CriticalAuditFull.as_error(), Error::Capacity);
    assert_eq!(
        AuditDenial::ProtectedReserveExhausted.as_error(),
        Error::Exhausted
    );
    assert_eq!(AuditDenial::InvalidObserver.as_error(), Error::Invalid);
    assert_eq!(
        CreationDenial::CreationQuotaExhausted.as_error(),
        Error::Exhausted
    );
    assert_eq!(
        CreationDenial::IdempotencyConflict.as_error(),
        Error::Conflict
    );
    assert_eq!(CreationDenial::SourceStale.as_error(), Error::Stale);
}

#[test]
fn abandoned_and_reused_audit_reservations_keep_capacity_consumed() {
    let s1 = audit_scope(1);
    let mut audit = CriticalAudit::new();

    // A reservation that is never committed must not return its slot to the
    // new-action pool: after the other slots fill, the pool is still full
    // and a new audited sensitive action is refused.
    let _abandoned = audit.reserve(AuditAction::NewSensitiveAction).unwrap();
    assert_eq!(audit.new_action_used(), 1);
    assert_eq!(audit.new_action_remaining(), AUDIT_NEW_CAPACITY - 1);
    for event_id in 2..=(AUDIT_NEW_CAPACITY as u64) {
        append_audit(
            &mut audit,
            AuditAction::NewSensitiveAction,
            audit_record(event_id, actor_a(), s1, 0xDEAD_0000 + event_id),
        );
    }
    assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);
    assert_eq!(
        audit.reserve(AuditAction::NewSensitiveAction),
        Err(AuditDenial::CriticalAuditFull)
    );

    // The independent protected reserve still accepts and stores a
    // completion record while the new-action pool is full. Reusing the same
    // reservation is refused and the slot stays consumed.
    let reservation = audit.reserve(AuditAction::Completion).unwrap();
    let completion = audit_record(9, actor_a(), s1, 0xDEAD_0009);
    audit.commit(reservation, completion).unwrap();
    assert_eq!(audit.new_action_used(), AUDIT_NEW_CAPACITY);
    assert_eq!(audit.protected_reserve_used(), 1);
    assert_eq!(
        audit.commit(reservation, completion),
        Err(AuditDenial::InvalidReservation)
    );
    assert_eq!(audit.protected_reserve_used(), 1);
}

#[test]
fn protected_reserve_completion_is_projected_without_raw_detail() {
    let s1 = audit_scope(1);
    let mut audit = CriticalAudit::new();
    let reservation = audit.reserve(AuditAction::Completion).unwrap();
    let mut record = audit_record(7, actor_a(), s1, 0xDEAD_0007);
    record.result = AuditResult::Completed;
    audit.commit(reservation, record).unwrap();

    // Completion uses only the protected reserve; the new-action pool is
    // untouched. Its record is still visible to the exact observer/scope and
    // carries no raw protected detail.
    assert_eq!(audit.new_action_used(), 0);
    assert_eq!(audit.protected_reserve_used(), 1);
    let projection = audit_projection(&audit, &observer(actor_a(), s1), 1).unwrap();
    assert_eq!(projection.len(), 1);
    assert_eq!(projection.facts()[0].event_id, 7);
    assert_eq!(projection.facts()[0].result, AuditResult::Completed);
    assert!(!format!("{projection:?}").contains("raw_payload"));
    assert!(!format!("{projection:?}").contains("DEAD"));
    assert!(
        audit_projection(&audit, &observer(actor_b(), s1), 1)
            .unwrap()
            .is_empty()
    );
}
