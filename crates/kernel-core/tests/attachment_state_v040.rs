//! Host tests for the candidate-only R7.10 F11 attachment/mode pure model.
//! They exercise a model boundary only: no control-plane process, AI runtime,
//! owner gate, syscall, scheduler path or runtime evidence is claimed here.

use cyxia_kernel_core::control_plane::attachment_state_v040::{
    Advice, AdviceDisposition, Attachment, AttachmentIntent, AttachmentModel, AttachmentState,
    Duty, Finding, FindingDisposition, MAX_ADVICE, MAX_FINDINGS, MAX_INFLIGHT, MAX_SCOPES, Mode,
    ModelError, ScopeId,
};

const A: ScopeId = ScopeId::new(7);
const B: ScopeId = ScopeId::new(8);
const NOW: u64 = 100;

fn advice(id: u64, scope: ScopeId, generation: u64) -> Advice {
    Advice {
        id,
        scope,
        generation,
        expires_at: 1_000,
    }
}

fn finding(id: u64, scope: ScopeId, generation: u64) -> Finding {
    Finding {
        id,
        scope,
        generation,
        expires_at: 1_000,
    }
}

fn attached() -> (AttachmentModel, u64) {
    let mut model = AttachmentModel::new();
    model.register_scope(A).expect("scope");
    model
        .set_attachment_intent(A, AttachmentIntent::Enabled)
        .expect("explicit enabled intent");
    let generation = model.begin_attach(A).expect("detached -> attaching");
    assert_eq!(generation, 1);
    model.attach_ready(A, generation).expect("attached");
    (model, generation)
}

#[test]
fn attachment_lifecycle_is_strict() {
    let mut attachment = Attachment::new();
    assert_eq!(attachment.state(), AttachmentState::Detached);
    assert_eq!(attachment.generation(), 0);
    assert_eq!(attachment.inflight(), 0);

    assert_eq!(
        attachment.attach_ready(0),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        attachment.attach_failed(0),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        attachment.begin_detach(),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        attachment.complete_detach(0),
        Err(ModelError::InvalidTransition)
    );

    assert_eq!(attachment.begin_attach(), Ok(1));
    assert_eq!(attachment.state(), AttachmentState::Attaching);
    assert_eq!(
        attachment.begin_attach(),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(attachment.attach_incomplete(1), Ok(()));
    assert_eq!(attachment.state(), AttachmentState::Attaching);
    assert_eq!(attachment.attach_ready(0), Err(ModelError::StaleGeneration));
    assert_eq!(attachment.state(), AttachmentState::Attaching);
    assert_eq!(attachment.attach_ready(1), Ok(()));
    assert_eq!(attachment.state(), AttachmentState::Attached);
    assert_eq!(
        attachment.attach_ready(1),
        Err(ModelError::InvalidTransition)
    );

    assert_eq!(attachment.begin_detach(), Ok(2));
    assert_eq!(attachment.state(), AttachmentState::Detaching);
    assert_eq!(attachment.detach_incomplete(2), Ok(()));
    assert_eq!(attachment.state(), AttachmentState::Detaching);
    assert_eq!(
        attachment.complete_detach(1),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        attachment.attach_ready(2),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(attachment.complete_detach(2), Ok(()));
    assert_eq!(attachment.state(), AttachmentState::Detached);
    assert_eq!(
        attachment.complete_detach(2),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        attachment.detach_incomplete(2),
        Err(ModelError::InvalidTransition)
    );
}

#[test]
fn partial_failed_and_timed_out_transitions_keep_the_original_duty() {
    let mut attachment = Attachment::new();
    let first = attachment.begin_attach().expect("attaching");
    attachment.attach_ready(first).expect("attached");
    let duty = attachment.accept_local_duty(11).expect("accepted duty");
    assert_eq!(
        duty,
        Duty {
            id: 11,
            generation: first,
        }
    );

    let detaching = attachment.begin_detach().expect("detaching");
    assert_eq!(detaching, first + 1);
    assert_eq!(attachment.inflight_in(first), 1);
    attachment.detach_incomplete(detaching).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detaching);
    attachment.detach_failed(detaching).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detaching);
    assert_eq!(attachment.inflight(), 1);
    attachment.detach_timed_out(detaching).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detaching);
    assert_eq!(attachment.duty(11), Some(duty));
    attachment.complete_detach(detaching).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detached);
    assert_eq!(attachment.inflight(), 1);
    assert_eq!(attachment.duty(11), Some(duty));

    let third = attachment.begin_attach().expect("attaching again");
    assert_eq!(third, detaching + 1);
    attachment.attach_incomplete(third).unwrap();
    assert_eq!(attachment.duty(11), Some(duty));
    attachment.attach_failed(third).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detached);
    assert_eq!(attachment.inflight(), 1);

    let fourth = attachment.begin_attach().expect("attaching again");
    assert_eq!(fourth, third + 1);
    attachment.attach_timed_out(fourth).unwrap();
    assert_eq!(attachment.state(), AttachmentState::Detached);
    assert_eq!(attachment.duty(11), Some(duty));

    // A stale success from an old attempt cannot complete a newer attempt.
    let fifth = attachment.begin_attach().expect("attaching again");
    assert_eq!(fifth, fourth + 1);
    assert_eq!(
        attachment.attach_ready(fourth),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(attachment.state(), AttachmentState::Attaching);
    attachment.attach_ready(fifth).unwrap();
    assert_eq!(attachment.complete_duty(11).unwrap(), duty);
    assert_eq!(attachment.inflight(), 0);
    assert_eq!(attachment.inflight_in(first), 0);
}

#[test]
fn mode_is_orthogonal_and_changes_only_new_advisory_intake() {
    let (mut model, generation) = attached();
    assert_eq!(model.mode(A), Some(Mode::Shadow));
    let first = model.accept_local_duty(A, 1).expect("first duty");
    let before = *model.attachment(A).expect("registered scope");

    model.set_mode(A, Mode::Assisted).unwrap();
    assert_eq!(model.mode(A), Some(Mode::Assisted));
    assert_eq!(model.attachment(A), Some(&before));
    assert_eq!(
        model.submit_advice(A, advice(1, A, generation), NOW),
        Ok(AdviceDisposition::CandidateForOwner)
    );
    assert_eq!(model.attachment(A), Some(&before));
    assert_eq!(model.advice_count(A), 1);

    let second = model.accept_local_duty(A, 2).expect("second duty");
    model.set_mode(A, Mode::Off).unwrap();
    assert_eq!(model.mode(A), Some(Mode::Off));
    assert_eq!(
        model.submit_advice(A, advice(2, A, generation), NOW),
        Err(ModelError::ModeOff)
    );
    assert_eq!(
        model.submit_finding(A, finding(1, A, generation), NOW),
        Err(ModelError::ModeOff)
    );
    // A mode change dropped only the previous mode's undecided record.
    assert_eq!(model.advice_count(A), 0);
    assert_eq!(model.attachment(A).unwrap().duty(1), Some(first));
    assert_eq!(model.attachment(A).unwrap().duty(2), Some(second));
    assert_eq!(model.complete_local_duty(A, 1).unwrap(), first);

    model.set_mode(A, Mode::Shadow).unwrap();
    assert_eq!(
        model.submit_advice(A, advice(3, A, generation), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );
    assert_eq!(model.attachment(A).unwrap().generation(), generation);
    assert_eq!(model.complete_local_duty(A, 2).unwrap(), second);
    assert_eq!(model.attachment(A).unwrap().inflight(), 0);
}

#[test]
fn advice_intake_rejects_stale_expired_duplicate_unknown_cross_scope_and_full_table() {
    let (mut model, generation) = attached();
    model.register_scope(B).unwrap();

    assert_eq!(
        model.submit_advice(
            ScopeId::new(99),
            advice(1, ScopeId::new(99), generation),
            NOW
        ),
        Err(ModelError::UnknownScope)
    );
    assert_eq!(
        model.submit_advice(A, advice(1, ScopeId::new(99), generation), NOW),
        Err(ModelError::UnknownScope)
    );
    assert_eq!(
        model.submit_advice(A, advice(1, B, generation), NOW),
        Err(ModelError::CrossScope)
    );
    assert_eq!(
        model.submit_advice(
            A,
            Advice {
                id: 1,
                scope: A,
                generation,
                expires_at: NOW,
            },
            NOW
        ),
        Err(ModelError::Expired)
    );
    assert_eq!(
        model.submit_advice(A, advice(1, A, generation - 1), NOW),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        model.submit_advice(A, advice(0, A, generation), NOW),
        Err(ModelError::InvalidId)
    );

    assert_eq!(
        model.submit_advice(A, advice(1, A, generation), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );
    assert_eq!(
        model.submit_advice(A, advice(1, A, generation), NOW),
        Err(ModelError::Duplicate)
    );
    let mut next = 2;
    while model.advice_count(A) < MAX_ADVICE {
        assert_eq!(
            model.submit_advice(A, advice(next, A, generation), NOW),
            Ok(AdviceDisposition::RecordedShadow)
        );
        next += 1;
    }
    assert_eq!(
        model.submit_advice(A, advice(next, A, generation), NOW),
        Err(ModelError::Capacity)
    );
}

#[test]
fn intent_unknown_never_attaches_and_gates_new_advisory_intake() {
    let mut model = AttachmentModel::new();
    model.register_scope(A).unwrap();
    assert_eq!(model.mode(A), Some(Mode::Shadow));
    assert_eq!(model.intent(A), Some(AttachmentIntent::Unknown));
    assert_eq!(model.begin_attach(A), Err(ModelError::NotEnabled));
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Detached
    );
    assert_eq!(
        model.submit_advice(A, advice(1, A, 0), NOW),
        Err(ModelError::NotAttached)
    );

    model
        .set_attachment_intent(A, AttachmentIntent::Disabled)
        .unwrap();
    assert_eq!(model.begin_attach(A), Err(ModelError::NotEnabled));
    model
        .set_attachment_intent(A, AttachmentIntent::Enabled)
        .unwrap();
    let generation = model.begin_attach(A).expect("explicit enabled intent");
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Attaching
    );
    assert_eq!(
        model.submit_advice(A, advice(1, A, generation), NOW),
        Err(ModelError::NotAttached)
    );
    model.attach_ready(A, generation).unwrap();
    assert_eq!(model.advice_count(A), 0);
    assert_eq!(
        model.submit_advice(A, advice(1, A, generation), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );

    // Explicit false gates a new offer even before the actual state moves.
    model
        .set_attachment_intent(A, AttachmentIntent::Disabled)
        .unwrap();
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Attached
    );
    assert_eq!(model.advice_count(A), 0);
    assert_eq!(
        model.submit_advice(A, advice(2, A, generation), NOW),
        Err(ModelError::NotEnabled)
    );

    let detaching = model.begin_detach(A).expect("detaching");
    assert_eq!(detaching, generation + 1);
    assert_eq!(
        model.submit_advice(A, advice(2, A, generation), NOW),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        model.submit_advice(A, advice(2, A, detaching), NOW),
        Err(ModelError::NotAttached)
    );
    model.complete_detach(A, detaching).unwrap();
    assert_eq!(model.intent(A), Some(AttachmentIntent::Disabled));
    assert_eq!(model.begin_attach(A), Err(ModelError::NotEnabled));

    model
        .set_attachment_intent(A, AttachmentIntent::Enabled)
        .unwrap();
    let reattached = model.begin_attach(A).expect("reattach");
    assert_eq!(reattached, detaching + 1);
    model.attach_ready(A, reattached).unwrap();
    assert_eq!(
        model.submit_advice(A, advice(2, A, reattached), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );
}

#[test]
fn generation_advance_rejects_late_advice_and_keeps_the_old_duty() {
    let (mut model, generation) = attached();
    let duty = model.accept_local_duty(A, 7).expect("accepted duty");
    assert_eq!(
        model.submit_advice(A, advice(9, A, generation), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );

    let detaching = model.begin_detach(A).expect("detaching");
    assert_eq!(detaching, generation + 1);
    assert_eq!(model.advice_count(A), 0);
    assert_eq!(model.advice_disposition(A, 9), None);
    assert_eq!(model.attachment(A).unwrap().duty(7), Some(duty));
    assert_eq!(
        model.submit_advice(A, advice(9, A, generation), NOW),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        model.submit_advice(A, advice(10, A, detaching), NOW),
        Err(ModelError::NotAttached)
    );
    model.complete_detach(A, detaching).unwrap();
    let next = model.begin_attach(A).expect("reattach");
    assert_eq!(next, generation + 2);
    model.attach_ready(A, next).unwrap();
    assert_eq!(
        model.submit_advice(A, advice(9, A, generation), NOW),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        model.submit_advice(A, advice(9, A, next), NOW),
        Ok(AdviceDisposition::RecordedShadow)
    );
    assert_eq!(model.attachment(A).unwrap().duty(7), Some(duty));
    assert_eq!(model.complete_local_duty(A, 7).unwrap(), duty);
}

#[test]
fn finding_requests_review_only_and_never_mutates_attachment_or_mode() {
    let (mut model, generation) = attached();
    let duty = model.accept_local_duty(A, 5).expect("accepted duty");
    model.set_mode(A, Mode::Assisted).unwrap();
    let before = *model.attachment(A).unwrap();
    assert_eq!(model.mode(A), Some(Mode::Assisted));

    assert_eq!(
        model.submit_finding(A, finding(1, A, generation), NOW),
        Ok(FindingDisposition::ReviewRequestOnly)
    );
    assert_eq!(
        model.finding_disposition(A, 1),
        Some(FindingDisposition::ReviewRequestOnly)
    );
    assert_eq!(model.finding_count(A), 1);
    assert_eq!(model.advice_count(A), 0);
    assert_eq!(model.attachment(A), Some(&before));
    assert_eq!(model.mode(A), Some(Mode::Assisted));
    assert_eq!(model.complete_local_duty(A, 5).unwrap(), duty);

    model.set_mode(A, Mode::Shadow).unwrap();
    assert_eq!(model.finding_count(A), 0);
    assert_eq!(
        model.submit_finding(A, finding(2, A, generation), NOW),
        Ok(FindingDisposition::RecordedShadow)
    );
    assert_eq!(model.attachment(A).unwrap().inflight(), 0);
    assert_eq!(model.attachment(A).unwrap().generation(), generation);
}

#[test]
fn finding_intake_rejects_stale_expired_duplicate_unknown_cross_scope_and_full_table() {
    let (mut model, generation) = attached();
    model.register_scope(B).unwrap();

    assert_eq!(
        model.submit_finding(
            ScopeId::new(99),
            finding(1, ScopeId::new(99), generation),
            NOW
        ),
        Err(ModelError::UnknownScope)
    );
    assert_eq!(
        model.submit_finding(A, finding(1, B, generation), NOW),
        Err(ModelError::CrossScope)
    );
    assert_eq!(
        model.submit_finding(
            A,
            Finding {
                id: 1,
                scope: A,
                generation,
                expires_at: NOW,
            },
            NOW
        ),
        Err(ModelError::Expired)
    );
    assert_eq!(
        model.submit_finding(A, finding(1, A, generation - 1), NOW),
        Err(ModelError::StaleGeneration)
    );
    assert_eq!(
        model.submit_finding(A, finding(0, A, generation), NOW),
        Err(ModelError::InvalidId)
    );

    assert_eq!(
        model.submit_finding(A, finding(1, A, generation), NOW),
        Ok(FindingDisposition::RecordedShadow)
    );
    assert_eq!(
        model.submit_finding(A, finding(1, A, generation), NOW),
        Err(ModelError::Duplicate)
    );
    let mut next = 2;
    while model.finding_count(A) < MAX_FINDINGS {
        assert_eq!(
            model.submit_finding(A, finding(next, A, generation), NOW),
            Ok(FindingDisposition::RecordedShadow)
        );
        next += 1;
    }
    assert_eq!(
        model.submit_finding(A, finding(next, A, generation), NOW),
        Err(ModelError::Capacity)
    );
}

#[test]
fn cold_off_and_attach_failure_never_block_local_work() {
    let mut model = AttachmentModel::new();
    model.register_scope(A).unwrap();
    model
        .set_attachment_intent(A, AttachmentIntent::Disabled)
        .unwrap();
    model.set_mode(A, Mode::Off).unwrap();
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Detached
    );
    assert_eq!(
        model.submit_advice(A, advice(1, A, 0), NOW),
        Err(ModelError::NotAttached)
    );

    let first = model.accept_local_duty(A, 1).expect("cold OFF local duty");
    assert_eq!(first.generation, 0);
    assert_eq!(model.complete_local_duty(A, 1).unwrap(), first);

    model
        .set_attachment_intent(A, AttachmentIntent::Enabled)
        .unwrap();
    let generation = model.begin_attach(A).expect("attaching");
    let second = model
        .accept_local_duty(A, 2)
        .expect("local duty while attaching");
    model.attach_failed(A, generation).unwrap();
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Detached
    );
    assert_eq!(model.attachment(A).unwrap().duty(2), Some(second));

    let retry = model.begin_attach(A).expect("attaching again");
    model.attach_timed_out(A, retry).unwrap();
    assert_eq!(
        model.attachment(A).unwrap().state(),
        AttachmentState::Detached
    );
    assert_eq!(model.accept_local_duty(A, 3).unwrap().generation, retry);
    assert_eq!(model.complete_local_duty(A, 2).unwrap(), second);
}

#[test]
fn inflight_is_bounded_and_completion_is_keyed_and_state_independent() {
    let mut attachment = Attachment::new();
    let mut ids = [0u64; MAX_INFLIGHT];
    for (index, id) in ids.iter_mut().enumerate() {
        *id = index as u64 + 1;
        assert_eq!(attachment.accept_local_duty(*id).unwrap().id, *id);
    }
    assert_eq!(attachment.inflight(), MAX_INFLIGHT);
    assert_eq!(attachment.accept_local_duty(99), Err(ModelError::Capacity));
    assert_eq!(attachment.accept_local_duty(1), Err(ModelError::Duplicate));
    assert_eq!(attachment.complete_duty(404), Err(ModelError::UnknownDuty));
    assert_eq!(attachment.complete_duty(1).unwrap().generation, 0);
    assert_eq!(attachment.inflight(), MAX_INFLIGHT - 1);
    assert!(attachment.accept_local_duty(99).is_ok());
    assert_eq!(attachment.inflight(), MAX_INFLIGHT);
}

#[test]
fn model_operations_reject_unknown_scopes_and_the_scope_table_is_bounded() {
    let mut model = AttachmentModel::new();
    assert_eq!(model.begin_attach(A), Err(ModelError::UnknownScope));
    assert_eq!(model.set_mode(A, Mode::Off), Err(ModelError::UnknownScope));
    assert_eq!(
        model.set_attachment_intent(A, AttachmentIntent::Enabled),
        Err(ModelError::UnknownScope)
    );
    assert_eq!(model.accept_local_duty(A, 1), Err(ModelError::UnknownScope));
    assert_eq!(model.attach_ready(A, 1), Err(ModelError::UnknownScope));
    assert_eq!(model.mode(A), None);
    assert_eq!(model.advice_count(A), 0);

    assert_eq!(
        model.register_scope(ScopeId::new(0)),
        Err(ModelError::InvalidScope)
    );
    for raw in 1..=MAX_SCOPES as u64 {
        assert!(model.register_scope(ScopeId::new(raw)).is_ok());
    }
    assert_eq!(
        model.register_scope(ScopeId::new(1)),
        Err(ModelError::Duplicate)
    );
    assert_eq!(
        model.register_scope(ScopeId::new(100)),
        Err(ModelError::Capacity)
    );
    assert!(!model.has_scope(A));
}
