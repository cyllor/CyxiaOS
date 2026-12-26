//! Host tests for the candidate-only F11 `ObservationRead` / `AdviceSubmit`
//! / `FindingSubmit` / `OutcomeRead` pure model (R7.10).
//!
//! These exercise a model boundary only: no native/EL1 path, no syscall, no
//! production authorization and no runtime gate is claimed.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::control_plane::ai_observation_v040::{
    AdviceAcceptance, AdviceAction, AdviceDecision, AdviceSubmit, AiControlModel, AiError, AiRole,
    AllowedRule, DomainId, EvidenceRef, FindingAcceptance, FindingSubmit, MAX_ADVICE,
    MAX_EVIDENCE_REFS, MAX_FIELDS, MAX_FINDINGS, MAX_SNAPSHOTS, ObservationField, ObservationGrant,
    ObservationQuality, ObservationRequest, ObservationSnapshot, ObservationWindow, OutcomeReason,
    OutcomeState, ScopeId, Severity,
};

const OPS: Identity = Identity {
    id: 6,
    generation: 1,
};
const SEC: Identity = Identity {
    id: 7,
    generation: 1,
};
const OWNER: Identity = Identity {
    id: 2,
    generation: 1,
};
const OUTSIDER: Identity = Identity {
    id: 99,
    generation: 1,
};
const TRUSTED: Identity = Identity {
    id: 40,
    generation: 1,
};
const EPOCH: u64 = 5;
const SCOPE: ScopeId = ScopeId::new(7);
const OTHER_SCOPE: ScopeId = ScopeId::new(8);
const DOMAIN: DomainId = DomainId::new(3);
const OTHER_DOMAIN: DomainId = DomainId::new(4);
const SCHEMA: u32 = 9;
const WINDOW: ObservationWindow = ObservationWindow::new(100, 200);
const EXPIRES: u64 = 300;

fn model() -> AiControlModel {
    AiControlModel::new(OPS, SEC, OWNER, EPOCH).expect("three distinct valid identities")
}

fn slot_fields(fields: &[ObservationField]) -> [Option<ObservationField>; MAX_FIELDS] {
    let mut out = [None; MAX_FIELDS];
    for (i, field) in fields.iter().enumerate() {
        out[i] = Some(*field);
    }
    out
}

fn snapshot(fields: &[ObservationField]) -> ObservationSnapshot {
    ObservationSnapshot {
        scope: SCOPE,
        domain: DOMAIN,
        schema: SCHEMA,
        generation: 1,
        window: WINDOW,
        quality: ObservationQuality::Measured,
        expires_ns: EXPIRES,
        fields: slot_fields(fields),
    }
}

fn observation_model() -> AiControlModel {
    let mut model = model();
    model
        .register_observation_grant(ObservationGrant {
            role: AiRole::Operations,
            scope: SCOPE,
            domain: DOMAIN,
            schema: SCHEMA,
            allowed_fields: 0b1110, // field ids 1, 2, 3
        })
        .expect("valid observation grant");
    model
}

fn request(limit: u8) -> ObservationRequest {
    ObservationRequest {
        scope: SCOPE,
        domain: DOMAIN,
        schema: SCHEMA,
        generation: 1,
        window: WINDOW,
        limit,
    }
}

fn f(id: u8) -> ObservationField {
    ObservationField::new(id, 100 + u64::from(id))
}

fn advice(id: u64) -> AdviceSubmit {
    AdviceSubmit {
        id,
        epoch: EPOCH,
        scope: SCOPE,
        expires_ns: 1000,
        evidence_ref: 11,
        action: AdviceAction::DeterministicRule { rule_id: 3 },
    }
}

fn advice_model() -> AiControlModel {
    let mut model = model();
    model
        .allow_deterministic_rule(AllowedRule {
            id: 3,
            scope: SCOPE,
        })
        .expect("valid deterministic rule");
    model
}

fn evidence(source: Identity, reference: u64) -> EvidenceRef {
    EvidenceRef {
        source,
        reference,
        generation: 1,
    }
}

fn finding(id: u64) -> FindingSubmit {
    let mut evidence_slots = [None; MAX_EVIDENCE_REFS];
    evidence_slots[0] = Some(evidence(TRUSTED, 17 + id));
    FindingSubmit {
        id,
        epoch: EPOCH,
        scope: SCOPE,
        expires_ns: 1000,
        severity: Severity::High,
        score: 900,
        evidence: evidence_slots,
    }
}

fn finding_model() -> AiControlModel {
    let mut model = model();
    model
        .trust_evidence_source(TRUSTED)
        .expect("valid trusted evidence source");
    model
}

#[test]
fn observation_read_is_granted_bounded_and_keeps_generation_window_quality() {
    let mut model = observation_model();
    model
        .publish_observation(OWNER, snapshot(&[f(1), f(2), f(3), f(4)]))
        .expect("valid snapshot");

    // A limit of two returns only the first two granted fields. Field 4 was
    // never granted, so it is not in the projection at all.
    let read = model
        .observation_read(OPS, request(2), 150)
        .expect("authorized query");
    assert_eq!(read.scope, SCOPE);
    assert_eq!(read.domain, DOMAIN);
    assert_eq!(read.schema, SCHEMA);
    assert_eq!(read.generation, model.generation());
    assert_eq!(read.window, WINDOW);
    assert_eq!(read.quality, ObservationQuality::Measured);
    assert_eq!(read.field_count(), 2);
    assert!(read.truncated);
    let ids: Vec<u8> = read.fields.iter().flatten().map(|field| field.id).collect();
    assert_eq!(ids, vec![1, 2]);

    // The limit is honoured without hiding that more granted fields exist.
    let read = model
        .observation_read(OPS, request(3), 150)
        .expect("authorized query");
    assert_eq!(read.field_count(), 3);
    assert!(!read.truncated);
    assert!(read.fields.iter().flatten().all(|field| field.id != 4));

    // A limit above the granted count simply returns the granted fields.
    let read = model
        .observation_read(OPS, request(MAX_FIELDS as u8), 150)
        .expect("authorized query");
    assert_eq!(read.field_count(), 3);
    assert!(!read.truncated);

    assert_eq!(model.grant_count(), 1);
    assert_eq!(model.observation_count(), 1);
}

#[test]
fn observation_read_denies_an_unauthorized_scope_domain_or_role_without_leak() {
    let mut model = observation_model();

    // Snapshots exist in an ungranted scope, an ungranted domain, and the
    // granted (scope, domain) tuple. The ungranted queries below must all be
    // the same bare `Denied` regardless of whether such a snapshot exists.
    let mut other_scope = snapshot(&[f(1)]);
    other_scope.scope = OTHER_SCOPE;
    model
        .publish_observation(OWNER, other_scope)
        .expect("valid scope snapshot");
    let mut other_domain = snapshot(&[f(1)]);
    other_domain.domain = OTHER_DOMAIN;
    model
        .publish_observation(OWNER, other_domain)
        .expect("valid domain snapshot");
    model
        .publish_observation(OWNER, snapshot(&[f(1)]))
        .expect("valid snapshot");

    let mut wrong_scope = request(1);
    wrong_scope.scope = OTHER_SCOPE;
    assert_eq!(
        model.observation_read(OPS, wrong_scope, 150),
        Err(AiError::Denied)
    );

    let mut wrong_domain = request(1);
    wrong_domain.domain = OTHER_DOMAIN;
    assert_eq!(
        model.observation_read(OPS, wrong_domain, 150),
        Err(AiError::Denied)
    );

    let mut wrong_schema = request(1);
    wrong_schema.schema = SCHEMA + 1;
    assert_eq!(
        model.observation_read(OPS, wrong_schema, 150),
        Err(AiError::Denied)
    );

    // The security role has no grant for the operations grant, and an
    // unrelated identity is denied before any grant lookup.
    assert_eq!(
        model.observation_read(SEC, request(1), 150),
        Err(AiError::Denied)
    );
    assert_eq!(
        model.observation_read(OUTSIDER, request(1), 150),
        Err(AiError::Denied)
    );

    // Only an authorized (granted) tuple can distinguish a missing snapshot;
    // that error says nothing about an ungranted domain.
    model
        .register_observation_grant(ObservationGrant {
            role: AiRole::Operations,
            scope: SCOPE,
            domain: DOMAIN,
            schema: SCHEMA + 1,
            allowed_fields: 0b10,
        })
        .expect("valid second schema grant");
    let mut missing = request(1);
    missing.schema = SCHEMA + 1;
    assert_eq!(
        model.observation_read(OPS, missing, 150),
        Err(AiError::UnknownObservation)
    );

    // All three snapshots remain published: the denials did not prove absence.
    assert_eq!(model.observation_count(), 3);
}

#[test]
fn observation_read_rejects_unknown_quality_stale_generation_wrong_window_and_expiry() {
    let mut model = observation_model();

    let mut unknown = snapshot(&[f(1)]);
    unknown.quality = ObservationQuality::Unknown;
    assert_eq!(
        model.publish_observation(OWNER, unknown),
        Err(AiError::InvalidQuality)
    );
    assert_eq!(model.observation_count(), 0);

    model
        .publish_observation(OWNER, snapshot(&[f(1)]))
        .expect("valid snapshot");

    let mut stale = request(1);
    stale.generation = 2;
    assert_eq!(
        model.observation_read(OPS, stale, 150),
        Err(AiError::StaleGeneration)
    );

    let mut wrong_window = request(1);
    wrong_window.window = ObservationWindow::new(100, 201);
    assert_eq!(
        model.observation_read(OPS, wrong_window, 150),
        Err(AiError::WindowMismatch)
    );

    let mut bad_window = request(1);
    bad_window.window = ObservationWindow::new(100, 100);
    assert_eq!(
        model.observation_read(OPS, bad_window, 150),
        Err(AiError::InvalidWindow)
    );

    assert_eq!(
        model.observation_read(OPS, request(0), 150),
        Err(AiError::InvalidLimit)
    );
    assert_eq!(
        model.observation_read(OPS, request(MAX_FIELDS as u8 + 1), 150),
        Err(AiError::InvalidLimit)
    );

    // Deadline is half-open: valid before it, expired at it.
    assert!(model.observation_read(OPS, request(1), EXPIRES - 1).is_ok());
    assert_eq!(
        model.observation_read(OPS, request(1), EXPIRES),
        Err(AiError::Expired)
    );

    // Only the configured actual owner may publish, and a snapshot from an
    // old generation or with an old-shaped window/fields is refused.
    assert_eq!(
        model.publish_observation(OPS, snapshot(&[f(1)])),
        Err(AiError::Denied)
    );

    let mut old_generation = snapshot(&[f(5)]);
    old_generation.window = ObservationWindow::new(300, 400);
    old_generation.expires_ns = 500;
    old_generation.generation = 2;
    assert_eq!(
        model.publish_observation(OWNER, old_generation),
        Err(AiError::StaleGeneration)
    );

    let mut empty_fields = snapshot(&[]);
    empty_fields.window = ObservationWindow::new(300, 400);
    empty_fields.expires_ns = 500;
    assert_eq!(
        model.publish_observation(OWNER, empty_fields),
        Err(AiError::Invalid)
    );

    let mut bad_field = snapshot(&[ObservationField::new(16, 1)]);
    bad_field.window = ObservationWindow::new(300, 400);
    bad_field.expires_ns = 500;
    assert_eq!(
        model.publish_observation(OWNER, bad_field),
        Err(AiError::Invalid)
    );

    let mut duplicate_fields = snapshot(&[f(1), f(1)]);
    duplicate_fields.window = ObservationWindow::new(300, 400);
    duplicate_fields.expires_ns = 500;
    assert_eq!(
        model.publish_observation(OWNER, duplicate_fields),
        Err(AiError::Invalid)
    );

    assert_eq!(model.observation_count(), 1);
}

#[test]
fn observation_snapshots_are_capacity_bounded() {
    let mut model = observation_model();
    for i in 0..MAX_SNAPSHOTS as u64 {
        let start = (i + 1) * 1000;
        let mut next = snapshot(&[f(1)]);
        next.window = ObservationWindow::new(start, start + 100);
        next.expires_ns = start + 200;
        model
            .publish_observation(OWNER, next)
            .expect("one bounded snapshot");
    }
    assert_eq!(model.observation_count(), MAX_SNAPSHOTS);

    let mut overflow = snapshot(&[f(1)]);
    overflow.window = ObservationWindow::new(90_000, 90_100);
    overflow.expires_ns = 90_200;
    assert_eq!(
        model.publish_observation(OWNER, overflow),
        Err(AiError::Capacity)
    );
}

#[test]
fn advice_submit_checks_role_epoch_scope_deadline_and_registered_rule() {
    let mut model = advice_model();

    assert_eq!(model.submit_advice(SEC, advice(1), 5), Err(AiError::Denied));
    assert_eq!(
        model.submit_advice(OUTSIDER, advice(1), 5),
        Err(AiError::Denied)
    );

    let mut stale = advice(2);
    stale.epoch = EPOCH - 1;
    assert_eq!(model.submit_advice(OPS, stale, 5), Err(AiError::StaleEpoch));

    let mut invalid_scope = advice(3);
    invalid_scope.scope = ScopeId::new(0);
    assert_eq!(
        model.submit_advice(OPS, invalid_scope, 5),
        Err(AiError::InvalidScope)
    );

    // Rule 3 is registered only in SCOPE. Naming it from another scope is
    // still refused, as is an unregistered rule in the right scope.
    let mut cross_scope = advice(4);
    cross_scope.scope = OTHER_SCOPE;
    assert_eq!(
        model.submit_advice(OPS, cross_scope, 5),
        Err(AiError::RuleNotAllowed)
    );
    let mut unknown_rule = advice(5);
    unknown_rule.action = AdviceAction::DeterministicRule { rule_id: 99 };
    assert_eq!(
        model.submit_advice(OPS, unknown_rule, 5),
        Err(AiError::RuleNotAllowed)
    );

    let mut late = advice(6);
    late.expires_ns = 100;
    assert_eq!(model.submit_advice(OPS, late, 100), Err(AiError::Expired));
    let mut late = advice(6);
    late.expires_ns = 100;
    assert_eq!(
        model.submit_advice(OPS, late, 99),
        Ok(AdviceAcceptance::Recorded)
    );

    let mut no_evidence = advice(7);
    no_evidence.evidence_ref = 0;
    assert_eq!(
        model.submit_advice(OPS, no_evidence, 5),
        Err(AiError::InvalidEvidence)
    );

    assert_eq!(model.advice_count(), 1);
    let outcome = model
        .outcome_read(OPS, 6, None, 99)
        .expect("recorded advice is readable");
    assert_eq!(outcome.state, OutcomeState::Pending);
    assert!(!outcome.is_applied());

    let zero_id = model.submit_advice(OPS, advice(0), 5);
    assert_eq!(zero_id, Err(AiError::InvalidId));
    assert_eq!(model.advice_count(), 1);
}

#[test]
fn advice_same_key_same_content_is_idempotent_and_changed_content_conflicts() {
    let mut model = advice_model();

    assert_eq!(
        model.submit_advice(OPS, advice(1), 5),
        Ok(AdviceAcceptance::Recorded)
    );
    assert_eq!(
        model.submit_advice(OPS, advice(1), 5),
        Ok(AdviceAcceptance::ExactRetry)
    );
    assert_eq!(model.advice_count(), 1);

    let mut changed = advice(1);
    changed.expires_ns = 1001;
    assert_eq!(model.submit_advice(OPS, changed, 5), Err(AiError::Conflict));
    let mut changed = advice(1);
    changed.evidence_ref = 12;
    assert_eq!(model.submit_advice(OPS, changed, 5), Err(AiError::Conflict));
    assert_eq!(model.advice_count(), 1);

    // Fill all remaining advice slots. The exact retry is still recognised
    // at full capacity and consumes no new row.
    for id in 2..=MAX_ADVICE as u64 {
        assert_eq!(
            model.submit_advice(OPS, advice(id), 5),
            Ok(AdviceAcceptance::Recorded)
        );
    }
    assert_eq!(model.advice_count(), MAX_ADVICE);
    assert_eq!(
        model.submit_advice(OPS, advice(1), 5),
        Ok(AdviceAcceptance::ExactRetry)
    );
    assert_eq!(
        model.submit_advice(OPS, advice(MAX_ADVICE as u64 + 1), 5),
        Err(AiError::Capacity)
    );
    assert_eq!(model.advice_count(), MAX_ADVICE);

    let mut conflict = advice(1);
    conflict.expires_ns = 1001;
    assert_eq!(
        model.submit_advice(OPS, conflict, 5),
        Err(AiError::Conflict)
    );

    // A new id with a stale epoch is refused even though the table is full,
    // and old-epoch content cannot become a new candidate.
    let mut stale = advice(MAX_ADVICE as u64 + 2);
    stale.epoch = EPOCH - 1;
    assert_eq!(model.submit_advice(OPS, stale, 5), Err(AiError::StaleEpoch));
}

#[test]
fn advice_is_only_a_candidate_and_cannot_change_authority_or_apply_itself() {
    let mut model = advice_model();
    let rules = model.rule_count();
    let grants = model.grant_count();
    let observations = model.observation_count();

    assert_eq!(
        model.submit_advice(OPS, advice(1), 5),
        Ok(AdviceAcceptance::Recorded)
    );
    assert_eq!(model.rule_count(), rules);
    assert_eq!(model.grant_count(), grants);
    assert_eq!(model.observation_count(), observations);

    let outcome = model
        .outcome_read(OPS, 1, None, 5)
        .expect("advice has an outcome");
    assert_eq!(outcome.state, OutcomeState::Pending);
    assert_eq!(outcome.decision_ref(), None);
    assert_eq!(outcome.apply_id(), None);
    assert!(!outcome.is_applied());

    // Neither AI role can record a decision or an application. Only the
    // configured actual owner can, and only after a decision exists.
    let accept = AdviceDecision::Accept { decision_ref: 41 };
    assert_eq!(model.decide_advice(OPS, 1, accept, 5), Err(AiError::Denied));
    assert_eq!(model.decide_advice(SEC, 1, accept, 5), Err(AiError::Denied));
    assert_eq!(
        model.record_application(OPS, 1, 41, 77),
        Err(AiError::Denied)
    );
    assert_eq!(
        model.record_application(OWNER, 1, 41, 77),
        Err(AiError::NotAccepted)
    );

    model
        .decide_advice(OWNER, 1, accept, 5)
        .expect("actual owner decision");
    let outcome = model.outcome_read(OPS, 1, None, 5).expect("outcome");
    assert_eq!(outcome.state, OutcomeState::Accepted { decision_ref: 41 });
    assert_eq!(outcome.actual_owner, Some(OWNER));
    assert_eq!(outcome.decision_ref(), Some(41));
    assert_eq!(outcome.apply_id(), None);
    assert!(!outcome.is_applied());

    // A decision is not an applied effect: wrong decision refs, zero apply
    // ids and the wrong caller are all refused without changing the state.
    assert_eq!(
        model.record_application(OWNER, 1, 42, 77),
        Err(AiError::NotAccepted)
    );
    assert_eq!(
        model.record_application(OWNER, 1, 41, 0),
        Err(AiError::InvalidId)
    );
    assert_eq!(
        model.record_application(SEC, 1, 41, 77),
        Err(AiError::Denied)
    );
    assert_eq!(
        model.outcome_read(OPS, 1, None, 5).expect("outcome").state,
        OutcomeState::Accepted { decision_ref: 41 }
    );

    model
        .record_application(OWNER, 1, 41, 77)
        .expect("verified application");
    let outcome = model.outcome_read(OPS, 1, None, 5).expect("outcome");
    assert_eq!(
        outcome.state,
        OutcomeState::Applied {
            decision_ref: 41,
            apply_id: 77
        }
    );
    assert!(outcome.is_applied());
    assert_eq!(outcome.apply_id(), Some(77));

    // An optional apply reference restricts the read to the verified effect.
    assert_eq!(
        model
            .outcome_read(SEC, 1, Some(77), 5)
            .expect("verified apply ref")
            .apply_id(),
        Some(77)
    );
    assert_eq!(
        model.outcome_read(OPS, 1, Some(78), 5),
        Err(AiError::UnknownApply)
    );

    // A decided or applied advice cannot be decided/applied a second time.
    assert_eq!(
        model.decide_advice(OWNER, 1, accept, 5),
        Err(AiError::NotPending)
    );
    assert_eq!(
        model.record_application(OWNER, 1, 41, 77),
        Err(AiError::NotAccepted)
    );
}

#[test]
fn outcome_read_reports_rejected_failed_expired_and_never_fabricates_applied() {
    let mut model = advice_model();
    for id in [1, 2] {
        assert_eq!(
            model.submit_advice(OPS, advice(id), 5),
            Ok(AdviceAcceptance::Recorded)
        );
    }

    model
        .decide_advice(
            OWNER,
            1,
            AdviceDecision::Reject {
                decision_ref: 51,
                reason: OutcomeReason::Budget,
            },
            5,
        )
        .expect("owner rejection");
    let rejected = model.outcome_read(OPS, 1, None, 5).expect("outcome");
    assert_eq!(
        rejected.state,
        OutcomeState::Rejected {
            decision_ref: 51,
            reason: OutcomeReason::Budget
        }
    );
    assert_eq!(rejected.actual_owner, Some(OWNER));
    assert!(!rejected.is_applied());
    assert_eq!(
        model.record_application(OWNER, 1, 51, 88),
        Err(AiError::NotAccepted)
    );

    model
        .decide_advice(OWNER, 2, AdviceDecision::Accept { decision_ref: 52 }, 5)
        .expect("owner acceptance");
    model
        .record_apply_failure(OWNER, 2, 52, OutcomeReason::ExecutionFailed)
        .expect("owner apply failure");
    let failed = model.outcome_read(OPS, 2, None, 5).expect("outcome");
    assert_eq!(
        failed.state,
        OutcomeState::ApplyFailed {
            decision_ref: 52,
            reason: OutcomeReason::ExecutionFailed
        }
    );
    assert!(!failed.is_applied());
    assert_eq!(
        model.record_application(OWNER, 2, 52, 89),
        Err(AiError::NotAccepted)
    );

    // Advice 3 expires while still pending. Reading at or after the deadline
    // must say Expired, and a late decision must not accept it.
    let mut expiring = advice(3);
    expiring.expires_ns = 100;
    assert_eq!(
        model.submit_advice(OPS, expiring, 5),
        Ok(AdviceAcceptance::Recorded)
    );
    assert_eq!(model.advice_count(), 3);
    let pending = model.outcome_read(OPS, 3, None, 99).expect("outcome");
    assert_eq!(pending.state, OutcomeState::Pending);
    let expired = model.outcome_read(OPS, 3, None, 100).expect("outcome");
    assert_eq!(expired.state, OutcomeState::Expired);
    assert!(!expired.is_applied());
    assert_eq!(
        model.decide_advice(OWNER, 3, AdviceDecision::Accept { decision_ref: 53 }, 100),
        Err(AiError::Expired)
    );
    assert_eq!(
        model
            .outcome_read(OPS, 3, None, 100)
            .expect("outcome")
            .state,
        OutcomeState::Expired
    );

    // A decision made before expiry remains a decision after expiry: it is
    // not silently rewritten as Expired or Applied.
    let mut accepted = advice(4);
    accepted.expires_ns = 100;
    assert_eq!(
        model.submit_advice(OPS, accepted, 5),
        Ok(AdviceAcceptance::Recorded)
    );
    assert_eq!(model.advice_count(), 4);
    model
        .decide_advice(OWNER, 4, AdviceDecision::Accept { decision_ref: 54 }, 99)
        .expect("decision before deadline");
    let still_accepted = model.outcome_read(OPS, 4, None, 200).expect("outcome");
    assert_eq!(
        still_accepted.state,
        OutcomeState::Accepted { decision_ref: 54 }
    );

    assert_eq!(
        model.outcome_read(OUTSIDER, 1, None, 5),
        Err(AiError::Denied)
    );
    assert_eq!(
        model.outcome_read(OPS, 999, None, 5),
        Err(AiError::UnknownAdvice)
    );
}

#[test]
fn finding_submit_is_review_only_with_trusted_evidence_and_is_idempotent() {
    let mut model = finding_model();

    // An AI role cannot make itself a trusted evidence source.
    assert_eq!(model.trust_evidence_source(OPS), Err(AiError::Denied));
    assert_eq!(model.trust_evidence_source(SEC), Err(AiError::Denied));
    assert_eq!(model.trusted_source_count(), 1);

    assert_eq!(
        model.submit_finding(OPS, finding(1), 5),
        Err(AiError::Denied)
    );
    assert_eq!(
        model.submit_finding(OWNER, finding(1), 5),
        Err(AiError::Denied)
    );

    let mut no_evidence = finding(2);
    no_evidence.evidence = [None; MAX_EVIDENCE_REFS];
    assert_eq!(
        model.submit_finding(SEC, no_evidence, 5),
        Err(AiError::InvalidEvidence)
    );

    let mut untrusted = finding(3);
    untrusted.evidence[0] = Some(evidence(OUTSIDER, 5));
    assert_eq!(
        model.submit_finding(SEC, untrusted, 5),
        Err(AiError::UntrustedEvidence)
    );

    let mut zero_ref = finding(4);
    zero_ref.evidence[0] = Some(evidence(TRUSTED, 0));
    assert_eq!(
        model.submit_finding(SEC, zero_ref, 5),
        Err(AiError::InvalidEvidence)
    );

    let mut stale_evidence = finding(5);
    stale_evidence.evidence[0] = Some(EvidenceRef {
        source: TRUSTED,
        reference: 5,
        generation: 2,
    });
    assert_eq!(
        model.submit_finding(SEC, stale_evidence, 5),
        Err(AiError::StaleGeneration)
    );

    let mut stale_epoch = finding(6);
    stale_epoch.epoch = EPOCH - 1;
    assert_eq!(
        model.submit_finding(SEC, stale_epoch, 5),
        Err(AiError::StaleEpoch)
    );

    let mut invalid_scope = finding(7);
    invalid_scope.scope = ScopeId::new(0);
    assert_eq!(
        model.submit_finding(SEC, invalid_scope, 5),
        Err(AiError::InvalidScope)
    );

    let mut late = finding(8);
    late.expires_ns = 100;
    assert_eq!(model.submit_finding(SEC, late, 100), Err(AiError::Expired));

    assert_eq!(
        model.submit_finding(SEC, finding(1), 5),
        Ok(FindingAcceptance::ReviewRequested)
    );
    assert_eq!(
        model.submit_finding(SEC, finding(1), 5),
        Ok(FindingAcceptance::ExactRetry)
    );
    assert_eq!(model.finding_count(), 1);

    let mut changed = finding(1);
    changed.severity = Severity::Critical;
    assert_eq!(
        model.submit_finding(SEC, changed, 5),
        Err(AiError::Conflict)
    );
    let mut changed = finding(1);
    changed.score = 901;
    assert_eq!(
        model.submit_finding(SEC, changed, 5),
        Err(AiError::Conflict)
    );
    assert_eq!(model.finding_count(), 1);

    // Fill the remaining finding rows; exact retry stays idempotent and a new
    // id at capacity is refused.
    for id in 2..=MAX_FINDINGS as u64 {
        assert_eq!(
            model.submit_finding(SEC, finding(id), 5),
            Ok(FindingAcceptance::ReviewRequested)
        );
    }
    assert_eq!(model.finding_count(), MAX_FINDINGS);
    assert_eq!(
        model.submit_finding(SEC, finding(1), 5),
        Ok(FindingAcceptance::ExactRetry)
    );
    assert_eq!(
        model.submit_finding(SEC, finding(MAX_FINDINGS as u64 + 1), 5),
        Err(AiError::Capacity)
    );
}

#[test]
fn finding_severity_and_score_never_create_authority() {
    let mut model = finding_model();
    let mut max = finding(1);
    max.severity = Severity::Critical;
    max.score = 32_767;
    max.evidence[1] = Some(evidence(TRUSTED, 18));

    let before = (
        model.rule_count(),
        model.advice_count(),
        model.grant_count(),
        model.observation_count(),
        model.epoch(),
        model.generation(),
    );
    assert_eq!(
        model.submit_finding(SEC, max, 5),
        Ok(FindingAcceptance::ReviewRequested)
    );
    assert_eq!(model.finding_count(), 1);
    assert_eq!(
        before,
        (
            model.rule_count(),
            model.advice_count(),
            model.grant_count(),
            model.observation_count(),
            model.epoch(),
            model.generation()
        )
    );

    // A finding is not an advice: there is no outcome or candidate for it.
    assert_eq!(
        model.outcome_read(OPS, 1, None, 5),
        Err(AiError::UnknownAdvice)
    );
    assert_eq!(model.advice_count(), 0);
    assert_eq!(model.rule_count(), 0);
    assert_eq!(model.grant_count(), 0);
}
