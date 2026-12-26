//! Host-model tests for the unlinked F14 `RecoveryCoordinate` /
//! `ObligationQuery` slice (F14.D3).
//!
//! These are pure host tests, not native/QEMU/TestRegistry evidence and not an
//! F14 gate. R7.10 remains Proposed and runtime NOT_RUN. Nothing in the
//! default build calls the model and no syscall is added; the model is not
//! connected to F02/F05/F08/F12/F14 owners and does not persist anything.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::recovery_obligation_v040::{
    AttemptState, CoordinateOutcome, ObligationKey, ObligationQuery, ObligationState,
    ObligationView, OriginalObligation, OwnerProofRef, RECOVERY_MAX_ATTEMPTS,
    RECOVERY_MAX_OBLIGATIONS, RECOVERY_QUERY_LIMIT_MAX, RecoveryError, RecoveryLedger,
    RecoveryScope, RecoveryToken, StopProofRef,
};

const OWNER: u64 = 11;
const OTHER_OWNER: u64 = 12;
const GEN: u64 = 7;
const SUBJECT: Identity = Identity {
    id: 22,
    generation: 4,
};
const OTHER_SUBJECT: Identity = Identity {
    id: 33,
    generation: 5,
};
const SCOPE: RecoveryScope = RecoveryScope {
    subject: SUBJECT,
    domain: 1,
};
const OTHER_SCOPE: RecoveryScope = RecoveryScope {
    subject: OTHER_SUBJECT,
    domain: 2,
};

fn token_for(owner: u64) -> RecoveryToken {
    RecoveryToken {
        scope: SCOPE,
        owner,
        generation: GEN,
    }
}

fn token_at(scope: RecoveryScope, owner: u64, generation: u64) -> RecoveryToken {
    RecoveryToken {
        scope,
        owner,
        generation,
    }
}

fn obligation(
    generation: u64,
    request_key: u64,
    owner: u64,
    attempt: u64,
    state: ObligationState,
) -> OriginalObligation {
    OriginalObligation {
        request_key,
        owner,
        generation,
        attempt,
        state,
        stop_proof: None,
    }
}

fn with_proof(mut obligation: OriginalObligation, proof_ref: u64) -> OriginalObligation {
    obligation.stop_proof = StopProofRef::new(proof_ref);
    obligation
}

fn query_for(owner: u64, limit: usize) -> ObligationQuery {
    ObligationQuery {
        scope: SCOPE,
        owner,
        cursor: None,
        limit,
    }
}

/// Read the one view in a query-able ledger (used where exactly one obligation
/// exists). All reads go through the authorized query path.
fn one_view(ledger: &RecoveryLedger, token: &RecoveryToken, owner: u64) -> ObligationView {
    let page = ledger
        .query(token, &query_for(owner, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page.total(), 1);
    page.records()[0]
}

fn all_views(ledger: &RecoveryLedger, token: &RecoveryToken, owner: u64) -> Vec<ObligationView> {
    let mut views = Vec::new();
    let mut cursor = None;
    loop {
        let page = ledger
            .query(
                token,
                &ObligationQuery {
                    scope: SCOPE,
                    owner,
                    cursor,
                    limit: RECOVERY_QUERY_LIMIT_MAX,
                },
            )
            .unwrap();
        views.extend_from_slice(page.records());
        cursor = page.next_cursor();
        if cursor.is_none() {
            return views;
        }
    }
}

#[test]
fn stop_proof_is_required_before_write_takeover() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = obligation(GEN, 0x1001, OWNER, 1, ObligationState::Pending);
    let key = original.key();
    ledger.admit(original).unwrap();

    let blocked = ledger.coordinate(&token, 1, &[key]).unwrap();
    let outcome = blocked.outcome(key).unwrap();
    assert_eq!(outcome, CoordinateOutcome::BlockedNoStopProof);
    assert!(!outcome.may_take_over_write());
    assert_eq!(outcome.attempt(), None);
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 0);

    ledger
        .attach_stop_proof(&token, key, StopProofRef::new(0x5a5a).unwrap())
        .unwrap();
    let issued = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    assert!(issued.outcome(key).unwrap().may_take_over_write());
    assert_eq!(issued.retry_key(), 1);
    assert_eq!(issued.entries()[0].key, key);
    assert_eq!(issued.entries()[0].outcome.attempt(), Some(1));
}

#[test]
fn state_labels_and_zero_references_are_not_proofs() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);

    // A terminal label without owner settlement proof cannot be admitted.
    let claimed = obligation(GEN, 0x101, OWNER, 1, ObligationState::Resolved);
    assert_eq!(ledger.admit(claimed), Err(RecoveryError::InvalidObligation));
    assert_eq!(ledger.len(), 0);

    // A nonterminal state label is not stop evidence either.
    let original = obligation(GEN, 0x102, OWNER, 1, ObligationState::Unknown);
    let key = original.key();
    ledger.admit(original).unwrap();
    let blocked = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        blocked.outcome(key),
        Some(CoordinateOutcome::BlockedNoStopProof)
    );
    assert!(!blocked.outcome(key).unwrap().may_take_over_write());
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unknown
    );

    // Zero references are not proof, even when supplied directly.
    assert_eq!(
        ledger.attach_stop_proof(&token, key, StopProofRef { proof_ref: 0 }),
        Err(RecoveryError::InvalidProof)
    );
    assert_eq!(
        ledger.settle_by_owner(&token, key, 0),
        Err(RecoveryError::InvalidProof)
    );
    let zero_proof = obligation(GEN, 0x103, OWNER, 1, ObligationState::Pending);
    let mut zero_proof = with_proof(zero_proof, 0);
    zero_proof.stop_proof = Some(StopProofRef { proof_ref: 0 });
    assert_eq!(ledger.admit(zero_proof), Err(RecoveryError::InvalidProof));
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unknown
    );
}

#[test]
fn stop_proof_binds_exact_owner_and_key_and_is_append_only() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let other_token = token_for(OTHER_OWNER);

    let first = obligation(GEN, 0x201, OWNER, 1, ObligationState::Pending);
    let key = first.key();
    ledger.admit(first).unwrap();
    let second = obligation(GEN, 0x202, OTHER_OWNER, 1, ObligationState::Pending);
    let other_key = second.key();
    ledger.admit(second).unwrap();

    let proof = StopProofRef::new(0x7001).unwrap();
    assert_eq!(
        ledger.attach_stop_proof(&other_token, key, proof),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(
        ledger.attach_stop_proof(&token, other_key, proof),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(
        ledger.attach_stop_proof(
            &token,
            ObligationKey {
                request_key: 0x999,
                owner: OWNER,
                generation: GEN,
                attempt: 1,
            },
            proof
        ),
        Err(RecoveryError::UnknownObligation)
    );
    assert_eq!(
        ledger.attach_stop_proof(&token_at(OTHER_SCOPE, OWNER, GEN), key, proof),
        Err(RecoveryError::Unauthorized)
    );

    ledger.attach_stop_proof(&token, key, proof).unwrap();
    ledger.attach_stop_proof(&token, key, proof).unwrap();
    assert_eq!(
        ledger.attach_stop_proof(&token, key, StopProofRef::new(0x7002).unwrap()),
        Err(RecoveryError::Conflict)
    );

    // The other owner's record did not gain evidence and is still blocked.
    assert_eq!(
        ledger
            .coordinate(&other_token, 1, &[other_key])
            .unwrap()
            .outcome(other_key),
        Some(CoordinateOutcome::BlockedNoStopProof)
    );
    // The owner's authorized view carries the opaque reference.
    let views = all_views(&ledger, &token, OWNER);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].stop_proof, Some(proof));
}

#[test]
fn retry_mints_new_attempt_and_keeps_original_request_identity() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0x200, OWNER, 3, ObligationState::Pending),
        0x7101,
    );
    let key = original.key();
    ledger.admit(original).unwrap();

    let first = ledger.coordinate(&token, 0xaa, &[key]).unwrap();
    assert_eq!(
        first.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    for _ in 0..3 {
        let again = ledger.coordinate(&token, 0xaa, &[key]).unwrap();
        assert_eq!(
            again.outcome(key),
            Some(CoordinateOutcome::AttemptReused {
                attempt: 1,
                state: AttemptState::Issued,
            })
        );
    }
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 1);

    ledger.record_attempt_failed(&token, key, 1).unwrap();
    ledger.record_attempt_failed(&token, key, 1).unwrap();
    let view = one_view(&ledger, &token, OWNER);
    assert_eq!(view.key, key);
    assert_eq!(view.key.request_key, 0x200);
    assert_eq!(view.state, ObligationState::Pending);

    let after_failure = ledger.coordinate(&token, 0xaa, &[key]).unwrap();
    let reused = after_failure.outcome(key).unwrap();
    assert_eq!(
        reused,
        CoordinateOutcome::AttemptReused {
            attempt: 1,
            state: AttemptState::Failed,
        }
    );
    assert!(!reused.may_take_over_write());

    let second = ledger.coordinate(&token, 0xbb, &[key]).unwrap();
    assert_eq!(
        second.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 2 })
    );
    let attempts = ledger.attempts(&token, key).unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].number, 1);
    assert_eq!(attempts[1].number, 2);
    assert_eq!(attempts[1].retry_key, 0xbb);
    assert_eq!(attempts[1].state, AttemptState::Issued);

    // The new attempt still refers to the same original request key.
    let view = one_view(&ledger, &token, OWNER);
    assert_eq!(view.key, key);
    assert_eq!(view.state, ObligationState::Pending);
}

#[test]
fn failed_attempt_is_not_an_obligation_failure() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0x301, OWNER, 1, ObligationState::Unknown),
        0x7201,
    );
    let key = original.key();
    ledger.admit(original).unwrap();

    let issued = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    ledger.record_attempt_failed(&token, key, 1).unwrap();

    let page = ledger
        .query(&token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert!(page.has_unfinished());
    assert_eq!(page.records()[0].key, key);
    assert_eq!(page.records()[0].state, ObligationState::Unknown);
    assert_eq!(
        ledger.attempts(&token, key).unwrap()[0].state,
        AttemptState::Failed
    );

    // Side-effect freedom: a failure cannot be turned into a timeout, and an
    // unknown attempt cannot be addressed.
    assert_eq!(
        ledger.record_attempt_timed_out(&token, key, 1),
        Err(RecoveryError::Conflict)
    );
    assert_eq!(
        ledger.record_attempt_failed(&token, key, 99),
        Err(RecoveryError::UnknownAttempt)
    );
}

#[test]
fn unknown_stays_visible_through_coordination_and_timeout() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = obligation(GEN, 0x302, OWNER, 1, ObligationState::Unknown);
    let key = original.key();
    ledger.admit(original).unwrap();

    let blocked = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        blocked.outcome(key),
        Some(CoordinateOutcome::BlockedNoStopProof)
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unknown
    );

    ledger
        .attach_stop_proof(&token, key, StopProofRef::new(0x7301).unwrap())
        .unwrap();
    let issued = ledger.coordinate(&token, 2, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unknown
    );

    ledger.record_attempt_timed_out(&token, key, 1).unwrap();
    let page = ledger
        .query(&token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].state, ObligationState::Unknown);

    // Another attempt does not silently clear UNKNOWN either.
    let next = ledger.coordinate(&token, 3, &[key]).unwrap();
    assert_eq!(
        next.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 2 })
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unknown
    );
}

#[test]
fn timeout_retains_unresolved_obligation_and_allows_a_new_attempt() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0x401, OWNER, 1, ObligationState::Unresolved),
        0x7401,
    );
    let key = original.key();
    ledger.admit(original).unwrap();

    let issued = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    ledger.record_attempt_timed_out(&token, key, 1).unwrap();
    ledger.record_attempt_timed_out(&token, key, 1).unwrap();

    let page = ledger
        .query(&token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].key, key);
    assert_eq!(page.records()[0].state, ObligationState::Unresolved);

    let replay = ledger.coordinate(&token, 1, &[key]).unwrap();
    let outcome = replay.outcome(key).unwrap();
    assert_eq!(
        outcome,
        CoordinateOutcome::AttemptReused {
            attempt: 1,
            state: AttemptState::TimedOut,
        }
    );
    assert!(!outcome.may_take_over_write());
    assert_eq!(
        ledger.record_attempt_failed(&token, key, 1),
        Err(RecoveryError::Conflict)
    );

    // A timed-out attempt does not end the original business: a later retry
    // creates a new attempt for the same original key.
    let retried = ledger.coordinate(&token, 2, &[key]).unwrap();
    assert_eq!(
        retried.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 2 })
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Unresolved
    );

    // A pending obligation timed out by its attempt becomes UNRESOLVED and
    // stays in the inventory.
    let pending = with_proof(
        obligation(GEN, 0x402, OWNER, 1, ObligationState::Pending),
        0x7402,
    );
    let pending_key = pending.key();
    ledger.admit(pending).unwrap();
    let pending_attempt = ledger.coordinate(&token, 3, &[pending_key]).unwrap();
    let number = pending_attempt
        .outcome(pending_key)
        .unwrap()
        .attempt()
        .unwrap();
    ledger
        .record_attempt_timed_out(&token, pending_key, number)
        .unwrap();
    assert_eq!(
        all_views(&ledger, &token, OWNER)
            .into_iter()
            .find(|view| view.key == pending_key)
            .unwrap()
            .state,
        ObligationState::Unresolved
    );
}

#[test]
fn generation_advance_is_strict_and_old_generation_is_stale() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let old_token = token_for(OWNER);
    let original = obligation(GEN, 0x501, OWNER, 1, ObligationState::Unknown);
    let key = original.key();
    ledger.admit(original).unwrap();

    assert_eq!(ledger.advance_generation(GEN), Err(RecoveryError::Stale));
    assert_eq!(
        ledger.advance_generation(GEN - 1),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.advance_generation(0),
        Err(RecoveryError::InvalidGeneration)
    );
    ledger.advance_generation(GEN + 1).unwrap();
    assert_eq!(ledger.generation(), GEN + 1);

    assert_eq!(
        ledger.query(&old_token, &query_for(OWNER, 2)),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.coordinate(&old_token, 1, &[key]),
        Err(RecoveryError::Stale)
    );

    let new_token = token_at(SCOPE, OWNER, GEN + 1);
    let page = ledger.query(&new_token, &query_for(OWNER, 2)).unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].key, key);
    assert_eq!(page.records()[0].state, ObligationState::Unknown);

    // Old-generation keys are stale for state changes under the new token,
    // but stay visible above.
    assert_eq!(
        ledger.coordinate(&new_token, 1, &[key]),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.attach_stop_proof(&new_token, key, StopProofRef::new(0x7501).unwrap()),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.settle_by_owner(&new_token, key, 0x7502),
        Err(RecoveryError::Stale)
    );

    let stale_admission = obligation(GEN, 0x502, OWNER, 1, ObligationState::Pending);
    assert_eq!(ledger.admit(stale_admission), Err(RecoveryError::Stale));
    let fresh = obligation(GEN + 1, 0x502, OWNER, 1, ObligationState::Pending);
    ledger.admit(fresh).unwrap();
    let page = ledger.query(&new_token, &query_for(OWNER, 4)).unwrap();
    assert_eq!(page.total(), 2);
    assert_eq!(page.unfinished(), 2);
}

#[test]
fn old_generation_obligation_is_rebound_by_the_current_owner_with_new_proof() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let old_token = token_for(OWNER);
    let original = obligation(GEN, 0xa11, OWNER, 2, ObligationState::Unknown);
    let key = original.key();
    ledger.admit(original).unwrap();
    ledger.advance_generation(GEN + 1).unwrap();
    let new_token = token_at(SCOPE, OWNER, GEN + 1);
    let owner_proof = OwnerProofRef::new(0x7901, GEN + 1).unwrap();

    // The old-generation record stays visible at its original key and state.
    let page = ledger.query(&new_token, &query_for(OWNER, 2)).unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].key, key);
    assert_eq!(page.records()[0].key.generation, GEN);
    assert_eq!(page.records()[0].state, ObligationState::Unknown);

    // The old token is Stale for every operation, including a re-bind.
    assert_eq!(
        ledger.query(&old_token, &query_for(OWNER, 2)),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.rebind_after_restart(&old_token, key, owner_proof),
        Err(RecoveryError::Stale)
    );

    // The current token cannot touch the old key before an explicit re-bind.
    assert_eq!(
        ledger.coordinate(&new_token, 1, &[key]),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.attach_stop_proof(&new_token, key, StopProofRef::new(0x7a01).unwrap()),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.settle_by_owner(&new_token, key, 0x7b01),
        Err(RecoveryError::Stale)
    );

    // Another owner and a zero reference cannot re-adopt the old key.
    assert_eq!(
        ledger.rebind_after_restart(&token_at(SCOPE, OTHER_OWNER, GEN + 1), key, owner_proof),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(
        ledger.rebind_after_restart(
            &new_token,
            key,
            OwnerProofRef {
                proof_ref: 0,
                generation: GEN + 1,
            },
        ),
        Err(RecoveryError::InvalidProof)
    );
    assert_eq!(
        ledger.rebind_after_restart(
            &new_token,
            ObligationKey {
                request_key: 0x999,
                owner: OWNER,
                generation: GEN,
                attempt: 1,
            },
            owner_proof
        ),
        Err(RecoveryError::UnknownObligation)
    );

    // The current owner explicitly re-binds the old key; the same proof is
    // idempotent at the same generation and a different proof conflicts.
    ledger
        .rebind_after_restart(&new_token, key, owner_proof)
        .unwrap();
    ledger
        .rebind_after_restart(&new_token, key, owner_proof)
        .unwrap();
    assert_eq!(
        ledger.rebind_after_restart(
            &new_token,
            key,
            OwnerProofRef::new(0x7902, GEN + 1).unwrap()
        ),
        Err(RecoveryError::Conflict)
    );

    // Re-binding is not a stop proof: no attempt until a key-bound stop
    // proof is attached for the exact original key.
    let blocked = ledger.coordinate(&new_token, 1, &[key]).unwrap();
    assert_eq!(
        blocked.outcome(key),
        Some(CoordinateOutcome::BlockedNoStopProof)
    );
    assert!(!blocked.outcome(key).unwrap().may_take_over_write());
    assert_eq!(ledger.attempts(&new_token, key).unwrap().len(), 0);

    ledger
        .attach_stop_proof(&new_token, key, StopProofRef::new(0x7a01).unwrap())
        .unwrap();
    let issued = ledger.coordinate(&new_token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    assert!(issued.outcome(key).unwrap().may_take_over_write());

    // The old token is still Stale after the re-bind.
    assert_eq!(
        ledger.settle_by_owner(&old_token, key, 0x7b01),
        Err(RecoveryError::Stale)
    );

    // Only a non-zero owner settlement reference resolves it; the original
    // key and record remain in the inventory.
    assert_eq!(
        ledger.settle_by_owner(&new_token, key, 0),
        Err(RecoveryError::InvalidProof)
    );
    ledger.settle_by_owner(&new_token, key, 0x7b01).unwrap();
    let page = ledger.query(&new_token, &query_for(OWNER, 2)).unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 0);
    assert_eq!(page.records()[0].key, key);
    assert_eq!(page.records()[0].key.generation, GEN);
    assert_eq!(page.records()[0].state, ObligationState::Resolved);
    assert_eq!(
        ledger
            .coordinate(&new_token, 2, &[key])
            .unwrap()
            .outcome(key),
        Some(CoordinateOutcome::AlreadyResolved)
    );
}

#[test]
fn rebind_after_restart_is_bound_to_one_generation_and_keeps_prior_attempts() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let original = with_proof(
        obligation(GEN, 0xb11, OWNER, 1, ObligationState::Pending),
        0x7c01,
    );
    let key = original.key();
    ledger.admit(original).unwrap();
    ledger.advance_generation(GEN + 1).unwrap();
    let gen1_token = token_at(SCOPE, OWNER, GEN + 1);
    ledger
        .rebind_after_restart(
            &gen1_token,
            key,
            OwnerProofRef::new(0x7d01, GEN + 1).unwrap(),
        )
        .unwrap();

    // The stop proof bound to the exact original key is still required and
    // still sufficient for an attempt after the explicit re-bind.
    let issued = ledger.coordinate(&gen1_token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );

    ledger.advance_generation(GEN + 2).unwrap();
    let gen2_token = token_at(SCOPE, OWNER, GEN + 2);

    // The re-bind is invalidated by the next advance: old key changes are
    // Stale again and the previous generation token is Stale too.
    assert_eq!(
        ledger.coordinate(&gen2_token, 2, &[key]),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.settle_by_owner(&gen2_token, key, 0x7e01),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.query(&gen1_token, &query_for(OWNER, 2)),
        Err(RecoveryError::Stale)
    );

    // The record stays visible to the newest token and unfinished.
    let page = ledger.query(&gen2_token, &query_for(OWNER, 2)).unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].key, key);

    // A fresh re-bind is required at the newest generation.
    ledger
        .rebind_after_restart(
            &gen2_token,
            key,
            OwnerProofRef::new(0x7d02, GEN + 2).unwrap(),
        )
        .unwrap();

    // Attempt history for the original key is retained across the advance.
    let replay = ledger.coordinate(&gen2_token, 1, &[key]).unwrap();
    assert_eq!(
        replay.outcome(key),
        Some(CoordinateOutcome::AttemptReused {
            attempt: 1,
            state: AttemptState::Issued,
        })
    );
    let second = ledger.coordinate(&gen2_token, 2, &[key]).unwrap();
    assert_eq!(
        second.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 2 })
    );
    ledger.settle_by_owner(&gen2_token, key, 0x7e01).unwrap();
    assert_eq!(
        ledger
            .query(&gen2_token, &query_for(OWNER, 2))
            .unwrap()
            .unfinished(),
        0
    );
    assert_eq!(ledger.len(), 1);
}

#[test]
fn advance_generation_keeps_unfinished_states_and_rebind_settles_them_with_stop_proofs() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let old_token = token_for(OWNER);
    let states = [
        ObligationState::Pending,
        ObligationState::Unknown,
        ObligationState::Unresolved,
    ];
    let mut keys = Vec::new();
    for (index, state) in states.into_iter().enumerate() {
        let original = obligation(GEN, 0xa20 + index as u64, OWNER, 1, state);
        keys.push(original.key());
        ledger.admit(original).unwrap();
    }
    ledger.advance_generation(GEN + 1).unwrap();
    let new_token = token_at(SCOPE, OWNER, GEN + 1);
    let page = ledger
        .query(&new_token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 3);
    assert_eq!(page.unfinished(), 3);
    for (view, state) in page.records().iter().zip(states) {
        assert_eq!(view.key.generation, GEN);
        assert_eq!(view.state, state);
    }

    for (index, key) in keys.iter().enumerate() {
        // Neither the current-generation token alone nor an old-generation
        // re-adoption proof may unlock the old key.
        assert_eq!(
            ledger.coordinate(&new_token, 1, &[*key]),
            Err(RecoveryError::Stale)
        );
        assert_eq!(
            ledger.attach_stop_proof(
                &new_token,
                *key,
                StopProofRef::new(0x8001 + index as u64).unwrap()
            ),
            Err(RecoveryError::Stale)
        );
        assert_eq!(
            ledger.rebind_after_restart(
                &new_token,
                *key,
                OwnerProofRef::new(0x8101 + index as u64, GEN).unwrap()
            ),
            Err(RecoveryError::Stale)
        );

        ledger
            .rebind_after_restart(
                &new_token,
                *key,
                OwnerProofRef::new(0x8201 + index as u64, GEN + 1).unwrap(),
            )
            .unwrap();

        // Re-binding does not settle or authorize by itself: the key-bound
        // stop proof is still required before an attempt is issued.
        assert_eq!(
            ledger
                .coordinate(&new_token, 1, &[*key])
                .unwrap()
                .outcome(*key),
            Some(CoordinateOutcome::BlockedNoStopProof)
        );
        assert_eq!(ledger.attempts(&new_token, *key).unwrap().len(), 0);

        ledger
            .attach_stop_proof(
                &new_token,
                *key,
                StopProofRef::new(0x8301 + index as u64).unwrap(),
            )
            .unwrap();
        let issued = ledger.coordinate(&new_token, 1, &[*key]).unwrap();
        assert_eq!(
            issued.outcome(*key),
            Some(CoordinateOutcome::AttemptIssued {
                attempt: index as u32 + 1
            })
        );

        // The old token stays stale after every successful current-generation
        // transition and cannot settle the old key.
        assert_eq!(
            ledger.settle_by_owner(&old_token, *key, 0x8401 + index as u64),
            Err(RecoveryError::Stale)
        );
        ledger
            .settle_by_owner(&new_token, *key, 0x8401 + index as u64)
            .unwrap();
    }

    let page = ledger
        .query(&new_token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 3);
    assert_eq!(page.unfinished(), 0);
    for (view, key) in page.records().iter().zip(keys.iter()) {
        assert_eq!(view.key, *key);
        assert_eq!(view.key.generation, GEN);
        assert_eq!(view.state, ObligationState::Resolved);
    }
    assert_eq!(ledger.len(), 3);
    assert_eq!(
        ledger.query(&old_token, &query_for(OWNER, 1)),
        Err(RecoveryError::Stale)
    );
}

#[test]
fn stale_generation_token_cannot_mutate_or_read_an_old_obligation() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let old_token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0xa31, OWNER, 2, ObligationState::Pending),
        0x8501,
    );
    let key = original.key();
    ledger.admit(original).unwrap();
    let issued = ledger.coordinate(&old_token, 1, &[key]).unwrap();
    assert_eq!(
        issued.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    ledger.advance_generation(GEN + 1).unwrap();
    let new_token = token_at(SCOPE, OWNER, GEN + 1);

    assert_eq!(
        ledger.query(&old_token, &query_for(OWNER, 1)),
        Err(RecoveryError::Stale)
    );
    assert_eq!(ledger.attempts(&old_token, key), Err(RecoveryError::Stale));
    assert_eq!(
        ledger.coordinate(&old_token, 2, &[key]),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.attach_stop_proof(&old_token, key, StopProofRef::new(0x8502).unwrap()),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.record_owner_unknown(&old_token, key),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.mark_unresolved(&old_token, key),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.record_attempt_failed(&old_token, key, 1),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.record_attempt_timed_out(&old_token, key, 1),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.settle_by_owner(&old_token, key, 0x8503),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.rebind_after_restart(
            &old_token,
            key,
            OwnerProofRef::new(0x8504, GEN + 1).unwrap()
        ),
        Err(RecoveryError::Stale)
    );

    // The new token also cannot inspect or change the old key without a
    // current-generation re-bind.
    assert_eq!(ledger.attempts(&new_token, key), Err(RecoveryError::Stale));
    assert_eq!(
        ledger.record_attempt_failed(&new_token, key, 1),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.record_attempt_timed_out(&new_token, key, 1),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.record_owner_unknown(&new_token, key),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.mark_unresolved(&new_token, key),
        Err(RecoveryError::Stale)
    );

    // None of the stale-token calls changed the obligation or its attempt.
    let page = ledger.query(&new_token, &query_for(OWNER, 1)).unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 1);
    assert_eq!(page.records()[0].state, ObligationState::Pending);
    ledger
        .rebind_after_restart(
            &new_token,
            key,
            OwnerProofRef::new(0x8505, GEN + 1).unwrap(),
        )
        .unwrap();
    let attempts = ledger.attempts(&new_token, key).unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].state, AttemptState::Issued);
    assert_eq!(
        one_view(&ledger, &new_token, OWNER).state,
        ObligationState::Pending
    );
}

#[test]
fn owner_proof_generation_must_match_before_rebind() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let original = obligation(GEN, 0xa41, OWNER, 1, ObligationState::Unknown);
    let key = original.key();
    ledger.admit(original).unwrap();
    ledger.advance_generation(GEN + 1).unwrap();
    let gen1_token = token_at(SCOPE, OWNER, GEN + 1);

    assert_eq!(OwnerProofRef::new(0, GEN + 1), None);
    assert_eq!(OwnerProofRef::new(0x8601, 0), None);
    assert_eq!(
        ledger.rebind_after_restart(
            &gen1_token,
            key,
            OwnerProofRef {
                proof_ref: 0,
                generation: GEN + 1,
            }
        ),
        Err(RecoveryError::InvalidProof)
    );
    assert_eq!(
        ledger.rebind_after_restart(
            &gen1_token,
            key,
            OwnerProofRef {
                proof_ref: 0x8601,
                generation: 0,
            }
        ),
        Err(RecoveryError::InvalidProof)
    );
    // A non-zero owner proof issued for the previous generation cannot
    // re-bind the old key through the current-generation token.
    assert_eq!(
        ledger.rebind_after_restart(&gen1_token, key, OwnerProofRef::new(0x8601, GEN).unwrap()),
        Err(RecoveryError::Stale)
    );
    assert_eq!(
        ledger.rebind_after_restart(
            &token_at(SCOPE, OTHER_OWNER, GEN + 1),
            key,
            OwnerProofRef::new(0x8602, GEN + 1).unwrap()
        ),
        Err(RecoveryError::Unauthorized)
    );
    // A current-generation obligation does not need re-adoption; calling the
    // rebind path is a conflict, not a new authority.
    let current = obligation(GEN + 1, 0xa42, OWNER, 1, ObligationState::Pending);
    let current_key = current.key();
    ledger.admit(current).unwrap();
    assert_eq!(
        ledger.rebind_after_restart(
            &gen1_token,
            current_key,
            OwnerProofRef::new(0x8603, GEN + 1).unwrap()
        ),
        Err(RecoveryError::Conflict)
    );

    ledger
        .rebind_after_restart(
            &gen1_token,
            key,
            OwnerProofRef::new(0x8604, GEN + 1).unwrap(),
        )
        .unwrap();
    ledger.advance_generation(GEN + 2).unwrap();
    let gen2_token = token_at(SCOPE, OWNER, GEN + 2);
    assert_eq!(
        ledger.rebind_after_restart(
            &gen2_token,
            key,
            OwnerProofRef::new(0x8604, GEN + 1).unwrap()
        ),
        Err(RecoveryError::Stale)
    );
    ledger
        .rebind_after_restart(
            &gen2_token,
            key,
            OwnerProofRef::new(0x8604, GEN + 2).unwrap(),
        )
        .unwrap();
}

#[test]
fn query_pages_are_bounded_and_owner_isolated() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token_a = token_for(OWNER);
    let token_b = token_for(OTHER_OWNER);
    let mut keys_a = Vec::new();
    for index in 0..5u64 {
        let original = obligation(GEN, 0x600 + index, OWNER, 1, ObligationState::Pending);
        keys_a.push(original.key());
        ledger.admit(original).unwrap();
    }
    let mut keys_b = Vec::new();
    for index in 0..3u64 {
        let original = obligation(GEN, 0x700 + index, OTHER_OWNER, 1, ObligationState::Pending);
        keys_b.push(original.key());
        ledger.admit(original).unwrap();
    }
    ledger.settle_by_owner(&token_a, keys_a[1], 0x10).unwrap();
    ledger.settle_by_owner(&token_a, keys_a[3], 0x11).unwrap();

    let page1 = ledger.query(&token_a, &query_for(OWNER, 2)).unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page1.total(), 5);
    assert_eq!(page1.unfinished(), 3);
    assert!(page1.has_unfinished());
    assert_eq!(page1.records()[0].key, keys_a[0]);
    assert_eq!(page1.records()[0].state, ObligationState::Pending);
    assert_eq!(page1.records()[1].key, keys_a[1]);
    assert_eq!(page1.records()[1].state, ObligationState::Resolved);
    let cursor1 = page1.next_cursor().unwrap();
    assert!(cursor1.after_ordinal() >= 1);

    let page2 = ledger
        .query(
            &token_a,
            &ObligationQuery {
                scope: SCOPE,
                owner: OWNER,
                cursor: Some(cursor1),
                limit: 2,
            },
        )
        .unwrap();
    assert_eq!(page2.len(), 2);
    assert_eq!(page2.records()[0].key, keys_a[2]);
    assert_eq!(page2.records()[1].key, keys_a[3]);
    let cursor2 = page2.next_cursor().unwrap();
    assert_eq!(page2.total(), 5);
    assert_eq!(page2.unfinished(), 3);

    let page3 = ledger
        .query(
            &token_a,
            &ObligationQuery {
                scope: SCOPE,
                owner: OWNER,
                cursor: Some(cursor2),
                limit: 2,
            },
        )
        .unwrap();
    assert_eq!(page3.len(), 1);
    assert_eq!(page3.records()[0].key, keys_a[4]);
    assert_eq!(page3.next_cursor(), None);

    let seen: Vec<ObligationKey> = page1
        .records()
        .iter()
        .chain(page2.records())
        .chain(page3.records())
        .map(|view| view.key)
        .collect();
    assert_eq!(seen, keys_a);
    assert!(seen.iter().all(|key| key.owner == OWNER));

    let page_b = ledger
        .query(&token_b, &query_for(OTHER_OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page_b.len(), 3);
    assert_eq!(page_b.total(), 3);
    assert_eq!(page_b.unfinished(), 3);
    assert_eq!(page_b.next_cursor(), None);
    assert_eq!(
        page_b
            .records()
            .iter()
            .map(|view| view.key)
            .collect::<Vec<_>>(),
        keys_b
    );
    assert!(
        page_b
            .records()
            .iter()
            .all(|view| view.key.owner == OTHER_OWNER)
    );

    // A cursor is bound to its scope and owner.
    assert_eq!(
        ledger.query(
            &token_b,
            &ObligationQuery {
                scope: SCOPE,
                owner: OTHER_OWNER,
                cursor: Some(cursor1),
                limit: 1,
            }
        ),
        Err(RecoveryError::InvalidCursor)
    );

    // Owner/scope crossover is refused, not answered empty.
    assert_eq!(
        ledger.query(&token_a, &query_for(OTHER_OWNER, 1)),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(
        ledger.query(
            &token_a,
            &ObligationQuery {
                scope: OTHER_SCOPE,
                owner: OWNER,
                cursor: None,
                limit: 1,
            }
        ),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(
        ledger.query(&token_at(OTHER_SCOPE, OWNER, GEN), &query_for(OWNER, 1)),
        Err(RecoveryError::Unauthorized)
    );

    assert_eq!(
        ledger.query(&token_a, &query_for(OWNER, 0)),
        Err(RecoveryError::InvalidLimit)
    );
    assert_eq!(
        ledger.query(&token_a, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX + 1)),
        Err(RecoveryError::LimitTooLarge)
    );
}

#[test]
fn coordinate_validates_the_whole_key_set_before_issuing() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0x801, OWNER, 1, ObligationState::Pending),
        0x7601,
    );
    let key = original.key();
    ledger.admit(original).unwrap();
    let missing = ObligationKey {
        request_key: 0x999,
        owner: OWNER,
        generation: GEN,
        attempt: 1,
    };

    assert_eq!(
        ledger.coordinate(&token, 0, &[key]),
        Err(RecoveryError::InvalidRetryKey)
    );
    assert_eq!(
        ledger.coordinate(&token, 1, &[]),
        Err(RecoveryError::InvalidObligation)
    );
    assert_eq!(
        ledger.coordinate(&token, 1, &[missing]),
        Err(RecoveryError::UnknownObligation)
    );
    assert_eq!(
        ledger.coordinate(&token, 1, &[key, key]),
        Err(RecoveryError::DuplicateKey)
    );
    let many = [key; RECOVERY_MAX_OBLIGATIONS + 1];
    assert_eq!(
        ledger.coordinate(&token, 1, &many),
        Err(RecoveryError::Capacity)
    );
    assert_eq!(
        ledger.coordinate(&token_for(OTHER_OWNER), 1, &[key]),
        Err(RecoveryError::Unauthorized)
    );
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 0);

    // One invalid key invalidates the whole set before any attempt is minted.
    assert_eq!(
        ledger.coordinate(&token, 1, &[key, missing]),
        Err(RecoveryError::UnknownObligation)
    );
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 0);
    let ok = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        ok.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
}

#[test]
fn retry_budget_is_bounded_and_repeated_retries_are_idempotent() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0x901, OWNER, 1, ObligationState::Pending),
        0x7701,
    );
    let key = original.key();
    ledger.admit(original).unwrap();

    let first = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        first.outcome(key),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    for _ in 0..8 {
        let again = ledger.coordinate(&token, 1, &[key]).unwrap();
        assert_eq!(
            again.outcome(key),
            Some(CoordinateOutcome::AttemptReused {
                attempt: 1,
                state: AttemptState::Issued,
            })
        );
    }
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 1);

    for retry_key in 2..=RECOVERY_MAX_ATTEMPTS as u64 {
        let summary = ledger.coordinate(&token, retry_key, &[key]).unwrap();
        assert_eq!(
            summary.outcome(key),
            Some(CoordinateOutcome::AttemptIssued {
                attempt: retry_key as u32,
            })
        );
    }
    let attempts = ledger.attempts(&token, key).unwrap();
    assert_eq!(attempts.len(), RECOVERY_MAX_ATTEMPTS);
    assert_eq!(attempts[0].retry_key, 1);
    assert_eq!(
        attempts[RECOVERY_MAX_ATTEMPTS - 1].retry_key,
        RECOVERY_MAX_ATTEMPTS as u64
    );

    let exhausted = ledger
        .coordinate(&token, RECOVERY_MAX_ATTEMPTS as u64 + 1, &[key])
        .unwrap();
    assert_eq!(exhausted.outcome(key), Some(CoordinateOutcome::RetryLimit));
    assert_eq!(exhausted.outcome(key).unwrap().may_take_over_write(), false);
    assert_eq!(
        ledger.attempts(&token, key).unwrap().len(),
        RECOVERY_MAX_ATTEMPTS
    );

    // Reusing an earlier retry key still returns that same attempt.
    let replay = ledger.coordinate(&token, 2, &[key]).unwrap();
    assert_eq!(
        replay.outcome(key),
        Some(CoordinateOutcome::AttemptReused {
            attempt: 2,
            state: AttemptState::Issued,
        })
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Pending
    );
}

#[test]
fn owner_settlement_is_the_only_terminal_transition() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let original = with_proof(
        obligation(GEN, 0xa01, OWNER, 1, ObligationState::Pending),
        0x7801,
    );
    let key = original.key();
    ledger.admit(original).unwrap();

    assert_eq!(
        ledger.settle_by_owner(&token, key, 0),
        Err(RecoveryError::InvalidProof)
    );
    assert_eq!(
        one_view(&ledger, &token, OWNER).state,
        ObligationState::Pending
    );

    ledger.settle_by_owner(&token, key, 0x55).unwrap();
    ledger.settle_by_owner(&token, key, 0x55).unwrap();
    assert_eq!(
        ledger.settle_by_owner(&token, key, 0x56),
        Err(RecoveryError::Conflict)
    );
    let page = ledger
        .query(&token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), 1);
    assert_eq!(page.unfinished(), 0);
    assert!(!page.has_unfinished());
    assert_eq!(page.records()[0].state, ObligationState::Resolved);

    let summary = ledger.coordinate(&token, 1, &[key]).unwrap();
    assert_eq!(
        summary.outcome(key),
        Some(CoordinateOutcome::AlreadyResolved)
    );
    assert!(!summary.outcome(key).unwrap().may_take_over_write());
    assert_eq!(ledger.attempts(&token, key).unwrap().len(), 0);
    assert_eq!(
        ledger.record_owner_unknown(&token, key),
        Err(RecoveryError::Conflict)
    );
    assert_eq!(
        ledger.mark_unresolved(&token, key),
        Err(RecoveryError::Conflict)
    );
    assert_eq!(
        ledger.attach_stop_proof(&token, key, StopProofRef::new(0x7802).unwrap()),
        Err(RecoveryError::Conflict)
    );
}

#[test]
fn obligation_capacity_is_bounded_and_entries_are_not_implicitly_deleted() {
    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let mut keys = Vec::new();
    for index in 0..RECOVERY_MAX_OBLIGATIONS as u64 {
        let original = obligation(GEN, 0xb00 + index, OWNER, 1, ObligationState::Pending);
        keys.push(original.key());
        ledger.admit(original).unwrap();
    }
    assert_eq!(ledger.len(), RECOVERY_MAX_OBLIGATIONS);
    let overflow = obligation(GEN, 0xc00, OWNER, 1, ObligationState::Pending);
    assert_eq!(ledger.admit(overflow), Err(RecoveryError::Capacity));

    // Settling and timing out records does not free their slots.
    ledger.settle_by_owner(&token, keys[0], 0x20).unwrap();
    let original = obligation(GEN, 0xb01, OWNER, 1, ObligationState::Pending);
    ledger
        .attach_stop_proof(&token, original.key(), StopProofRef::new(0x20).unwrap())
        .unwrap();
    let timed = ledger.coordinate(&token, 1, &[original.key()]).unwrap();
    assert_eq!(
        timed.outcome(original.key()),
        Some(CoordinateOutcome::AttemptIssued { attempt: 1 })
    );
    ledger
        .record_attempt_timed_out(&token, original.key(), 1)
        .unwrap();

    assert_eq!(ledger.len(), RECOVERY_MAX_OBLIGATIONS);
    let page = ledger
        .query(&token, &query_for(OWNER, RECOVERY_QUERY_LIMIT_MAX))
        .unwrap();
    assert_eq!(page.total(), RECOVERY_MAX_OBLIGATIONS);
    assert_eq!(page.unfinished(), RECOVERY_MAX_OBLIGATIONS - 1);
    assert_eq!(
        ledger.admit(obligation(GEN, 0xd00, OWNER, 1, ObligationState::Pending)),
        Err(RecoveryError::Capacity)
    );
}

#[test]
fn ledger_and_token_validation_rejects_invalid_scope_and_identity() {
    let invalid_scope = RecoveryScope {
        subject: SUBJECT,
        domain: 0,
    };
    assert_eq!(
        RecoveryLedger::new(invalid_scope, GEN).err(),
        Some(RecoveryError::InvalidScope)
    );
    assert_eq!(
        RecoveryLedger::new(SCOPE, 0).err(),
        Some(RecoveryError::InvalidGeneration)
    );

    let mut ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    ledger
        .admit(obligation(GEN, 0xe01, OWNER, 1, ObligationState::Pending))
        .unwrap();

    let no_owner = token_at(SCOPE, 0, GEN);
    let wrong_subject = token_at(
        RecoveryScope {
            subject: OTHER_SUBJECT,
            domain: SCOPE.domain,
        },
        OWNER,
        GEN,
    );
    let zero_generation = token_at(SCOPE, OWNER, 0);
    for token in [no_owner, wrong_subject, zero_generation] {
        assert_eq!(
            ledger.query(&token, &query_for(OWNER, 1)),
            Err(RecoveryError::Unauthorized)
        );
        assert_eq!(
            ledger.coordinate(
                &token,
                1,
                &[obligation(GEN, 0xe01, OWNER, 1, ObligationState::Pending).key()]
            ),
            Err(RecoveryError::Unauthorized)
        );
    }
    let wrong_owner = token_at(SCOPE, OTHER_OWNER, GEN);
    assert_eq!(
        ledger.query(&wrong_owner, &query_for(OWNER, 1)),
        Err(RecoveryError::Unauthorized)
    );
}

#[test]
fn query_on_empty_ledger_is_empty_not_unfinished() {
    let ledger = RecoveryLedger::new(SCOPE, GEN).unwrap();
    let token = token_for(OWNER);
    let page = ledger.query(&token, &query_for(OWNER, 1)).unwrap();
    assert_eq!(page.len(), 0);
    assert!(page.is_empty());
    assert_eq!(page.total(), 0);
    assert_eq!(page.unfinished(), 0);
    assert!(!page.has_unfinished());
    assert_eq!(page.next_cursor(), None);
}
