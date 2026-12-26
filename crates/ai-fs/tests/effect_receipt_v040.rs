//! Candidate F05 EffectReceiptBind / ReceiptQuery pure-model checks.
//!
//! Bounded pure-model tests only. They do not exercise a native F05 owner,
//! F12 ledger, F13 authorization, file/OFD, journal or real persistence; the
//! design remains Proposed / UNBOUND / NOT_RUN.

use cyxia_ai_fs::effect_receipt::*;

const VIEW: u64 = 1;
const PRINCIPAL: u64 = 7;
const OTHER_PRINCIPAL: u64 = 8;
const SERVICE: u64 = 9;

fn caller() -> ReceiptCaller {
    caller_at(VIEW)
}

fn caller_at(view: u64) -> ReceiptCaller {
    ReceiptCaller {
        principal: PrincipalId(PRINCIPAL),
        view_generation: view,
    }
}

fn key(n: u64) -> EffectKey {
    EffectKey(n)
}

fn digest(n: u64) -> EffectDigest {
    EffectDigest(n)
}

fn digest_for(n: u64) -> EffectDigest {
    EffectDigest(0x100 + n)
}

fn bound_proof(id: u64) -> EvidenceRef {
    EvidenceRef {
        id,
        generation: VIEW,
        kind: EvidenceKind::DurableBound,
    }
}

fn completed(id: u64) -> EvidenceRef {
    EvidenceRef {
        id,
        generation: VIEW,
        kind: EvidenceKind::Completed,
    }
}

fn durable_completed(id: u64) -> EvidenceRef {
    EvidenceRef {
        id,
        generation: VIEW,
        kind: EvidenceKind::DurableCompleted,
    }
}

fn prefix(id: u64) -> EvidenceRef {
    EvidenceRef {
        id,
        generation: VIEW,
        kind: EvidenceKind::DurablePrefix,
    }
}

fn prepare_key(store: &mut EffectReceiptStore, n: u64) -> ReceiptOutcome {
    store
        .prepare(caller(), key(n), digest_for(n), ServiceRef(SERVICE))
        .unwrap()
}

fn bind_key(store: &mut EffectReceiptStore, prepared: &ReceiptOutcome) -> ReceiptOutcome {
    store
        .bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(prepared.receipt.key.0),
            Some(bound_proof(0x4000 + prepared.receipt.key.0)),
        )
        .unwrap()
}

#[test]
fn candidate_prepare_binds_effect_key_to_expected_digest_idempotently() {
    let mut store = EffectReceiptStore::new();
    assert_eq!(store.view_generation(), 1);
    assert_eq!(store.counts(), ReceiptCounts::default());

    let first = store
        .prepare(caller(), key(1), digest(10), ServiceRef(SERVICE))
        .unwrap();
    assert_eq!(first.knowledge, Knowledge::Prepared);
    assert_eq!(first.receipt.key, key(1));
    assert_eq!(first.receipt.receipt_id, 1);
    assert_eq!(first.receipt.view_generation, 1);
    assert_eq!(first.receipt.state_generation, 1);
    assert_eq!(first.expected_digest, digest(10));
    assert_eq!(first.service, ServiceRef(SERVICE));
    assert_eq!(first.transport_ref, TransportRef(0));
    assert_eq!(first.evidence, None);
    assert!(!first.reused);
    assert!(!first.durable);

    let again = store
        .prepare(caller(), key(1), digest(10), ServiceRef(SERVICE))
        .unwrap();
    assert!(again.reused);
    assert_eq!(again.receipt, first.receipt);
    assert_eq!(again.knowledge, Knowledge::Prepared);
    assert_eq!(store.counts().total, 1);

    // The key is bound to its expected digest and service: another digest or
    // service cannot silently create a second receipt.
    assert_eq!(
        store.prepare(caller(), key(1), digest(11), ServiceRef(SERVICE)),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.prepare(caller(), key(1), digest(10), ServiceRef(SERVICE + 1)),
        Err(ReceiptError::Conflict)
    );

    let query = store.query(caller(), key(1), digest(10)).unwrap();
    assert_eq!(query.receipt, first.receipt);
    assert_eq!(query.knowledge, Knowledge::Prepared);
    assert!(query.reused);
    assert_eq!(
        store.query(caller(), key(1), digest(11)),
        Err(ReceiptError::DigestMismatch)
    );
    assert_eq!(
        store.query(caller(), key(99), digest(10)),
        Err(ReceiptError::NotFound)
    );
    assert_eq!(
        store.counts(),
        ReceiptCounts {
            total: 1,
            prepared: 1,
            ..ReceiptCounts::default()
        }
    );
    assert_eq!(store.counts().pending(), 1);
}

#[test]
fn candidate_bind_requires_durable_bound_evidence_and_current_handle() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);

    // No evidence, zero id, old generation and wrong kind never bind.
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(5),
            None
        ),
        Err(ReceiptError::EvidenceRequired)
    );
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(5),
            Some(EvidenceRef {
                id: 0,
                generation: VIEW,
                kind: EvidenceKind::DurableBound,
            })
        ),
        Err(ReceiptError::EvidenceRequired)
    );
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(5),
            Some(EvidenceRef {
                id: 1,
                generation: VIEW + 1,
                kind: EvidenceKind::DurableBound,
            })
        ),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(5),
            Some(completed(1))
        ),
        Err(ReceiptError::EvidenceMismatch)
    );
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            digest(0x999),
            prepared.service,
            TransportRef(5),
            Some(bound_proof(1))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            ServiceRef(SERVICE + 1),
            TransportRef(5),
            Some(bound_proof(1))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(store.counts().prepared, 1);
    assert_eq!(store.counts().bound, 0);
    assert_eq!(
        store
            .query(caller(), key(1), digest_for(1))
            .unwrap()
            .knowledge,
        Knowledge::Prepared
    );

    let bound = store
        .bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(55),
            Some(bound_proof(77)),
        )
        .unwrap();
    assert_eq!(bound.knowledge, Knowledge::Bound);
    assert_eq!(bound.receipt.receipt_id, prepared.receipt.receipt_id);
    assert_eq!(bound.receipt.state_generation, 2);
    assert_eq!(bound.transport_ref, TransportRef(55));
    assert_eq!(bound.evidence.map(|proof| proof.id), Some(77));
    assert!(!bound.reused);
    assert!(!bound.durable);
    assert_eq!(store.counts().prepared, 0);
    assert_eq!(store.counts().bound, 1);

    // Replaying the binding observes the existing Bound state; it neither
    // allocates a new receipt nor needs a new proof.
    let replay = store
        .bind(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            bound.service,
            TransportRef(56),
            None,
        )
        .unwrap();
    assert!(replay.reused);
    assert_eq!(replay.knowledge, Knowledge::Bound);
    assert_eq!(replay.receipt, bound.receipt);
    assert_eq!(replay.transport_ref, TransportRef(55));

    // The Prepared handle is now a superseded state generation.
    assert_eq!(
        store.bind(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(57),
            Some(bound_proof(78))
        ),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.bind(
            caller(),
            &bound.receipt,
            digest(0x999),
            bound.service,
            TransportRef(57),
            Some(bound_proof(78))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store
            .query(caller(), key(1), digest_for(1))
            .unwrap()
            .knowledge,
        Knowledge::Bound
    );
}

#[test]
fn candidate_done_requires_real_completion_after_bound_and_terminal_evidence_is_sticky() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);

    // Evidence alone cannot skip the durable Bound step.
    assert_eq!(
        store.complete(
            caller(),
            &prepared.receipt,
            prepared.expected_digest,
            Some(durable_completed(1))
        ),
        Err(ReceiptError::NotBound)
    );
    assert_eq!(store.counts().prepared, 1);

    let bound = bind_key(&mut store, &prepared);
    for proof in [
        None,
        Some(EvidenceRef {
            id: 0,
            generation: VIEW,
            kind: EvidenceKind::DurableCompleted,
        }),
        Some(EvidenceRef {
            id: 1,
            generation: VIEW + 1,
            kind: EvidenceKind::DurableCompleted,
        }),
        Some(bound_proof(1)),
    ] {
        assert!(
            store
                .complete(caller(), &bound.receipt, bound.expected_digest, proof)
                .is_err()
        );
    }
    assert_eq!(store.counts().bound, 1);

    let done = store
        .complete(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            Some(completed(0xaa)),
        )
        .unwrap();
    assert_eq!(done.knowledge, Knowledge::Done);
    assert!(!done.durable);
    assert!(!done.reused);
    assert!(done.knowledge.is_success());
    assert!(done.knowledge.is_terminal());
    assert_eq!(
        done.receipt.state_generation,
        bound.receipt.state_generation + 1
    );

    // Same terminal state + same evidence is idempotent; different evidence
    // or a different terminal state conflicts.
    let replay = store
        .complete(
            caller(),
            &done.receipt,
            done.expected_digest,
            Some(completed(0xaa)),
        )
        .unwrap();
    assert!(replay.reused);
    assert_eq!(replay.receipt, done.receipt);
    assert_eq!(
        store.complete(
            caller(),
            &done.receipt,
            done.expected_digest,
            Some(completed(0xab))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.complete(
            caller(),
            &done.receipt,
            done.expected_digest,
            Some(prefix(0xaa))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.mark_unknown(caller(), &done.receipt, done.expected_digest),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.complete(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            Some(durable_completed(0xaa))
        ),
        Err(ReceiptError::Stale)
    );

    // Durable-completion evidence marks the success durable.
    let prepared2 = prepare_key(&mut store, 2);
    let bound2 = bind_key(&mut store, &prepared2);
    let done2 = store
        .complete(
            caller(),
            &bound2.receipt,
            bound2.expected_digest,
            Some(durable_completed(0xbb)),
        )
        .unwrap();
    assert_eq!(done2.knowledge, Knowledge::Done);
    assert!(done2.durable);

    // A durable prefix is only Partial: terminal, never success.
    let prepared3 = prepare_key(&mut store, 3);
    let bound3 = bind_key(&mut store, &prepared3);
    let partial = store
        .complete(
            caller(),
            &bound3.receipt,
            bound3.expected_digest,
            Some(prefix(0xcc)),
        )
        .unwrap();
    assert_eq!(partial.knowledge, Knowledge::Partial);
    assert!(!partial.durable);
    assert!(!partial.knowledge.is_success());
    assert!(partial.knowledge.is_terminal());
    assert_eq!(
        store.complete(
            caller(),
            &partial.receipt,
            partial.expected_digest,
            Some(durable_completed(0xdd))
        ),
        Err(ReceiptError::Conflict)
    );
    assert_eq!(
        store.mark_unknown(caller(), &partial.receipt, partial.expected_digest),
        Err(ReceiptError::Conflict)
    );
    assert!(
        store
            .complete(
                caller(),
                &partial.receipt,
                partial.expected_digest,
                Some(prefix(0xcc))
            )
            .unwrap()
            .reused
    );

    // A completed key is never re-executed: the same digest replays the one
    // Done receipt, while another digest conflicts.
    let retry = store
        .prepare(caller(), key(1), done.expected_digest, ServiceRef(SERVICE))
        .unwrap();
    assert!(retry.reused);
    assert_eq!(retry.knowledge, Knowledge::Done);
    assert_eq!(retry.receipt.receipt_id, done.receipt.receipt_id);
    assert_eq!(
        store.prepare(caller(), key(1), digest(0x999), ServiceRef(SERVICE)),
        Err(ReceiptError::Conflict)
    );

    let counts = store.counts();
    assert_eq!(counts.total, 3);
    assert_eq!(counts.done, 2);
    assert_eq!(counts.partial, 1);
    assert_eq!(counts.pending(), 0);
}

#[test]
fn candidate_unknown_is_retained_never_success_and_never_reexecuted() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);
    let bound = bind_key(&mut store, &prepared);
    let unknown = store
        .mark_unknown(caller(), &bound.receipt, bound.expected_digest)
        .unwrap();
    assert_eq!(unknown.knowledge, Knowledge::Unknown);
    assert!(!unknown.knowledge.is_success());
    assert!(!unknown.knowledge.is_terminal());
    assert!(!unknown.durable);
    assert_eq!(
        unknown.receipt.state_generation,
        bound.receipt.state_generation + 1
    );

    let again = store
        .mark_unknown(caller(), &unknown.receipt, unknown.expected_digest)
        .unwrap();
    assert!(again.reused);
    assert_eq!(again.receipt, unknown.receipt);

    // A repeated bind (an ACK-like observation) returns Unknown and cannot
    // erase it or turn it into a success.
    let rebind = store
        .bind(
            caller(),
            &unknown.receipt,
            unknown.expected_digest,
            unknown.service,
            TransportRef(1),
            Some(bound_proof(0x31)),
        )
        .unwrap();
    assert_eq!(rebind.knowledge, Knowledge::Unknown);
    assert!(rebind.reused);
    assert_eq!(rebind.receipt, unknown.receipt);

    // Repeating the original key must reuse the same receipt; it is not a
    // new execution and does not allocate a second receipt id.
    let redo = store
        .prepare(
            caller(),
            key(1),
            unknown.expected_digest,
            ServiceRef(SERVICE),
        )
        .unwrap();
    assert!(redo.reused);
    assert_eq!(redo.knowledge, Knowledge::Unknown);
    assert_eq!(redo.receipt.receipt_id, unknown.receipt.receipt_id);
    assert_eq!(store.counts().total, 1);

    // Missing evidence cannot publish success from Unknown.
    assert_eq!(
        store.complete(caller(), &unknown.receipt, unknown.expected_digest, None),
        Err(ReceiptError::EvidenceRequired)
    );
    assert_eq!(
        store
            .query(caller(), key(1), unknown.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );

    // Only real completion evidence resolves Unknown; this is not a redo.
    let done = store
        .complete(
            caller(),
            &unknown.receipt,
            unknown.expected_digest,
            Some(completed(0x10)),
        )
        .unwrap();
    assert_eq!(done.knowledge, Knowledge::Done);
    assert_eq!(
        store
            .query(caller(), key(1), unknown.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Done
    );

    // A Prepared receipt may also become Unknown, and evidence is still
    // required to resolve it.
    let prepared2 = prepare_key(&mut store, 2);
    let unknown2 = store
        .mark_unknown(caller(), &prepared2.receipt, prepared2.expected_digest)
        .unwrap();
    assert_eq!(unknown2.knowledge, Knowledge::Unknown);
    assert_eq!(
        store.complete(caller(), &unknown2.receipt, unknown2.expected_digest, None),
        Err(ReceiptError::EvidenceRequired)
    );
    assert_eq!(store.counts().unknown, 1);

    let resolved = store
        .complete(
            caller(),
            &unknown2.receipt,
            unknown2.expected_digest,
            Some(prefix(0x20)),
        )
        .unwrap();
    assert_eq!(resolved.knowledge, Knowledge::Partial);
    assert!(!resolved.knowledge.is_success());
    assert_eq!(store.counts().unknown, 0);
    assert_eq!(store.counts().partial, 1);
}

#[test]
fn candidate_old_digest_version_and_view_generation_are_stale_or_mismatch() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);
    let bound = bind_key(&mut store, &prepared);
    let done = store
        .complete(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            Some(durable_completed(0x77)),
        )
        .unwrap();
    assert!(done.durable);

    assert_eq!(
        store.query(caller(), key(1), digest(0x999)),
        Err(ReceiptError::DigestMismatch)
    );
    assert_eq!(
        store.reconcile(PrincipalId(PRINCIPAL), key(1), digest(0x999)),
        Err(ReceiptError::DigestMismatch)
    );
    assert_eq!(
        store.complete(
            caller(),
            &done.receipt,
            digest(0x999),
            Some(durable_completed(0x77))
        ),
        Err(ReceiptError::DigestMismatch)
    );
    assert_eq!(
        store.mark_unknown(caller(), &done.receipt, digest(0x999)),
        Err(ReceiptError::DigestMismatch)
    );

    assert_eq!(store.advance_view(1), Err(ReceiptError::InvalidGeneration));
    assert_eq!(store.advance_view(0), Err(ReceiptError::InvalidGeneration));
    assert_eq!(store.advance_view(2), Ok(2));
    assert_eq!(store.view_generation(), 2);
    assert_eq!(store.advance_view(2), Err(ReceiptError::InvalidGeneration));

    // Both the old caller stamp and a current-view lookup of the old receipt
    // are stale: the old success is not a success for the new view.
    assert_eq!(
        store.query(caller(), key(1), done.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.query(caller_at(2), key(1), done.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.prepare(
            caller_at(2),
            key(1),
            done.expected_digest,
            ServiceRef(SERVICE)
        ),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.complete(
            caller_at(2),
            &done.receipt,
            done.expected_digest,
            Some(durable_completed(0x88))
        ),
        Err(ReceiptError::Stale)
    );

    // The owning principal may still reconcile the old key as history; it
    // keeps its original view generation and cannot authorize new work.
    let historical = store
        .reconcile(PrincipalId(PRINCIPAL), key(1), done.expected_digest)
        .unwrap();
    assert_eq!(historical.knowledge, Knowledge::Done);
    assert_eq!(historical.receipt, done.receipt);
    assert_eq!(historical.receipt.view_generation, 1);
    assert_eq!(
        store.reconcile(PrincipalId(OTHER_PRINCIPAL), key(1), done.expected_digest),
        Err(ReceiptError::Denied)
    );

    // A new key in the new view works and carries the new generation.
    let prepared2 = store
        .prepare(caller_at(2), key(2), digest_for(2), ServiceRef(SERVICE))
        .unwrap();
    assert_eq!(prepared2.receipt.view_generation, 2);
    let bound2 = store
        .bind(
            caller_at(2),
            &prepared2.receipt,
            prepared2.expected_digest,
            prepared2.service,
            TransportRef(2),
            Some(EvidenceRef {
                id: 2,
                generation: 2,
                kind: EvidenceKind::DurableBound,
            }),
        )
        .unwrap();
    assert_eq!(bound2.knowledge, Knowledge::Bound);
    assert_eq!(
        store
            .query(caller_at(2), key(2), digest_for(2))
            .unwrap()
            .knowledge,
        Knowledge::Bound
    );
    assert_eq!(
        store.query(caller_at(2), key(1), done.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(store.counts().total, 2);
}

fn done_key(store: &mut EffectReceiptStore, n: u64) -> ReceiptOutcome {
    let prepared = prepare_key(store, n);
    let bound = bind_key(store, &prepared);
    store
        .complete(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            Some(durable_completed(0x500 + n)),
        )
        .unwrap()
}

fn partial_key(store: &mut EffectReceiptStore, n: u64) -> ReceiptOutcome {
    let prepared = prepare_key(store, n);
    let bound = bind_key(store, &prepared);
    store
        .complete(
            caller(),
            &bound.receipt,
            bound.expected_digest,
            Some(prefix(0x600 + n)),
        )
        .unwrap()
}

#[test]
fn candidate_terminal_retirement_releases_capacity_and_fences_the_retired_key() {
    let mut store = EffectReceiptStore::new();
    let _done1 = done_key(&mut store, 1);
    let done2 = done_key(&mut store, 2);
    let _done3 = done_key(&mut store, 3);
    let partial4 = partial_key(&mut store, 4);
    assert_eq!(store.counts().total, 4);
    assert_eq!(store.counts().done, 3);
    assert_eq!(store.counts().partial, 1);
    assert_eq!(store.counts().pending(), 0);
    assert_eq!(store.counts().retired, 0);
    assert_eq!(
        store.prepare(caller(), key(5), digest_for(5), ServiceRef(SERVICE)),
        Err(ReceiptError::Capacity)
    );

    let retired = store
        .retire_terminal(caller(), &partial4.receipt, partial4.expected_digest)
        .unwrap();
    assert!(!retired.reused);
    assert_eq!(retired.receipt, partial4.receipt);
    assert_eq!(retired.knowledge, Knowledge::Partial);
    assert!(!retired.durable);
    let counts = store.counts();
    assert_eq!(counts.total, 3);
    assert_eq!(counts.partial, 0);
    assert_eq!(counts.done, 3);
    assert_eq!(counts.retired, 1);
    assert_eq!(counts.pending(), 0);

    // The final handle and the old key are unusable for every live operation.
    assert_eq!(
        store.query(caller(), key(4), digest_for(4)),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.reconcile(PrincipalId(PRINCIPAL), key(4), digest_for(4)),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.complete(
            caller(),
            &partial4.receipt,
            partial4.expected_digest,
            Some(prefix(0x51))
        ),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.mark_unknown(caller(), &partial4.receipt, partial4.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.bind(
            caller(),
            &partial4.receipt,
            partial4.expected_digest,
            partial4.service,
            TransportRef(1),
            Some(bound_proof(0x52))
        ),
        Err(ReceiptError::Stale)
    );
    // A retired effect key can never be reissued as a fresh effect.
    assert_eq!(
        store.prepare(caller(), key(4), digest_for(4), ServiceRef(SERVICE)),
        Err(ReceiptError::Stale)
    );
    let other = ReceiptCaller {
        principal: PrincipalId(OTHER_PRINCIPAL),
        view_generation: VIEW,
    };
    assert_eq!(
        store.query(other, key(4), digest_for(4)),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.retire_terminal(other, &partial4.receipt, partial4.expected_digest),
        Err(ReceiptError::Denied)
    );

    // Repeating the exact terminal retirement is idempotent; a different
    // digest is a mismatch and allocates no fence.
    let again = store
        .retire_terminal(caller(), &partial4.receipt, partial4.expected_digest)
        .unwrap();
    assert!(again.reused);
    assert_eq!(again.receipt, partial4.receipt);
    assert_eq!(again.knowledge, Knowledge::Partial);
    assert_eq!(store.counts().retired, 1);
    assert_eq!(store.counts().total, 3);
    assert_eq!(
        store.retire_terminal(caller(), &partial4.receipt, digest(0x999)),
        Err(ReceiptError::DigestMismatch)
    );

    // The freed live slot is immediately reusable by a new effect key.
    let prepared5 = prepare_key(&mut store, 5);
    assert_eq!(prepared5.knowledge, Knowledge::Prepared);
    assert_eq!(store.counts().total, 4);
    assert_eq!(store.counts().prepared, 1);
    assert_eq!(store.counts().retired, 1);

    // A durable Done receipt is terminal too, and its retirement is fenced.
    let retired_done = store
        .retire_terminal(caller(), &done2.receipt, done2.expected_digest)
        .unwrap();
    assert_eq!(retired_done.knowledge, Knowledge::Done);
    assert!(retired_done.durable);
    assert_eq!(store.counts().total, 3);
    assert_eq!(store.counts().retired, 2);
    assert_eq!(
        store.query(caller(), key(2), digest_for(2)),
        Err(ReceiptError::Stale)
    );
}

#[test]
fn candidate_retirement_refuses_unknown_and_other_nonterminal_receipts() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);
    assert_eq!(
        store.retire_terminal(caller(), &prepared.receipt, prepared.expected_digest),
        Err(ReceiptError::NotTerminal)
    );
    assert_eq!(store.counts().total, 1);
    assert_eq!(store.counts().retired, 0);
    assert_eq!(
        store
            .query(caller(), key(1), digest_for(1))
            .unwrap()
            .knowledge,
        Knowledge::Prepared
    );

    let bound = bind_key(&mut store, &prepared);
    assert_eq!(
        store.retire_terminal(caller(), &prepared.receipt, prepared.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.retire_terminal(caller(), &bound.receipt, bound.expected_digest),
        Err(ReceiptError::NotTerminal)
    );
    assert_eq!(store.counts().bound, 1);

    let unknown = store
        .mark_unknown(caller(), &bound.receipt, bound.expected_digest)
        .unwrap();
    assert_eq!(
        store.retire_terminal(caller(), &unknown.receipt, unknown.expected_digest),
        Err(ReceiptError::NotTerminal)
    );
    let counts = store.counts();
    assert_eq!(counts.total, 1);
    assert_eq!(counts.unknown, 1);
    assert_eq!(counts.retired, 0);
    assert_eq!(counts.pending(), 1);
    assert_eq!(
        store
            .query(caller(), key(1), digest_for(1))
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );
    let replay = store
        .prepare(caller(), key(1), digest_for(1), ServiceRef(SERVICE))
        .unwrap();
    assert!(replay.reused);
    assert_eq!(replay.knowledge, Knowledge::Unknown);

    // The refused retirement changed nothing: the same Unknown receipt can
    // still be resolved by later completion evidence.
    let done = store
        .complete(
            caller(),
            &unknown.receipt,
            unknown.expected_digest,
            Some(durable_completed(0x77)),
        )
        .unwrap();
    assert_eq!(done.knowledge, Knowledge::Done);
    assert_eq!(store.counts().done, 1);
    assert_eq!(store.counts().unknown, 0);
    assert_eq!(
        store.retire_terminal(caller(), &unknown.receipt, unknown.expected_digest),
        Err(ReceiptError::Stale)
    );
    let retired = store
        .retire_terminal(caller(), &done.receipt, done.expected_digest)
        .unwrap();
    assert_eq!(retired.knowledge, Knowledge::Done);
    assert_eq!(store.counts().total, 0);
    assert_eq!(store.counts().retired, 1);
    assert_eq!(
        store.query(caller(), key(1), digest_for(1)),
        Err(ReceiptError::Stale)
    );
}

#[test]
fn candidate_retirement_requires_principal_digest_handle_and_current_view() {
    let mut store = EffectReceiptStore::new();
    let done = done_key(&mut store, 1);
    let other = ReceiptCaller {
        principal: PrincipalId(OTHER_PRINCIPAL),
        view_generation: VIEW,
    };
    assert_eq!(
        store.retire_terminal(other, &done.receipt, done.expected_digest),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.retire_terminal(caller(), &done.receipt, digest(0x999)),
        Err(ReceiptError::DigestMismatch)
    );
    let mut wrong_id = done.receipt;
    wrong_id.receipt_id += 1;
    assert_eq!(
        store.retire_terminal(caller(), &wrong_id, done.expected_digest),
        Err(ReceiptError::Stale)
    );
    let mut wrong_state = done.receipt;
    wrong_state.state_generation += 1;
    assert_eq!(
        store.retire_terminal(caller(), &wrong_state, done.expected_digest),
        Err(ReceiptError::Stale)
    );
    let mut wrong_view = done.receipt;
    wrong_view.view_generation += 1;
    assert_eq!(
        store.retire_terminal(caller(), &wrong_view, done.expected_digest),
        Err(ReceiptError::Stale)
    );
    assert_eq!(store.counts().total, 1);
    assert_eq!(store.counts().retired, 0);

    // Only a caller at the current view may retire. The terminal receipt of
    // an earlier view may be retired by its principal, and stays fenced in
    // the new view.
    assert_eq!(store.advance_view(2), Ok(2));
    assert_eq!(
        store.retire_terminal(caller_at(1), &done.receipt, done.expected_digest),
        Err(ReceiptError::Stale)
    );
    let retired = store
        .retire_terminal(caller_at(2), &done.receipt, done.expected_digest)
        .unwrap();
    assert_eq!(retired.knowledge, Knowledge::Done);
    assert_eq!(retired.receipt.view_generation, 1);
    assert_eq!(store.counts().total, 0);
    assert_eq!(store.counts().retired, 1);
    assert_eq!(
        store.prepare(caller_at(2), key(1), digest_for(1), ServiceRef(SERVICE)),
        Err(ReceiptError::Stale)
    );
    let prepared2 = store
        .prepare(caller_at(2), key(2), digest_for(2), ServiceRef(SERVICE))
        .unwrap();
    assert_eq!(prepared2.knowledge, Knowledge::Prepared);
    assert_eq!(store.counts().total, 1);
    assert!(
        store
            .retire_terminal(caller_at(2), &done.receipt, done.expected_digest)
            .unwrap()
            .reused
    );
}

#[test]
fn candidate_retirement_fence_is_bounded_and_refuses_to_forget_keys() {
    let mut store = EffectReceiptStore::new();
    for n in 1..=MAX_RETIRED_RECEIPTS as u64 {
        let done = done_key(&mut store, n);
        let retired = store
            .retire_terminal(caller(), &done.receipt, done.expected_digest)
            .unwrap();
        assert!(!retired.reused);
        assert_eq!(store.counts().total, 0);
        assert_eq!(store.counts().retired, n as usize);
        assert_eq!(
            store.query(caller(), key(n), digest_for(n)),
            Err(ReceiptError::Stale)
        );
    }

    let done9 = done_key(&mut store, 9);
    assert_eq!(store.counts().total, 1);
    assert_eq!(store.counts().retired, MAX_RETIRED_RECEIPTS);
    assert_eq!(
        store.retire_terminal(caller(), &done9.receipt, done9.expected_digest),
        Err(ReceiptError::Capacity)
    );

    // The refused retirement leaves the terminal receipt live and intact;
    // the old fenced keys were not evicted to make room for it.
    assert_eq!(store.counts().total, 1);
    assert_eq!(store.counts().done, 1);
    assert_eq!(
        store
            .query(caller(), key(9), digest_for(9))
            .unwrap()
            .knowledge,
        Knowledge::Done
    );
    assert!(
        store
            .prepare(caller(), key(9), digest_for(9), ServiceRef(SERVICE))
            .unwrap()
            .reused
    );
    assert_eq!(
        store.query(caller(), key(1), digest_for(1)),
        Err(ReceiptError::Stale)
    );
    assert_eq!(
        store.prepare(caller(), key(1), digest_for(1), ServiceRef(SERVICE)),
        Err(ReceiptError::Stale)
    );
}

#[test]
fn candidate_capacity_is_bounded_and_unknown_receipts_are_never_evicted() {
    let mut store = EffectReceiptStore::new();

    let prepared1 = prepare_key(&mut store, 1);
    let bound1 = bind_key(&mut store, &prepared1);
    let unknown1 = store
        .mark_unknown(caller(), &bound1.receipt, bound1.expected_digest)
        .unwrap();
    let prepared2 = prepare_key(&mut store, 2);
    let bound2 = bind_key(&mut store, &prepared2);
    let unknown2 = store
        .mark_unknown(caller(), &bound2.receipt, bound2.expected_digest)
        .unwrap();
    assert_eq!(store.counts().unknown, 2);
    assert_eq!(store.counts().pending(), 2);

    // Pending custody is full: a new key is refused even though total slots
    // remain. Existing unknown receipts are still queryable.
    assert_eq!(
        store.prepare(caller(), key(3), digest_for(3), ServiceRef(SERVICE)),
        Err(ReceiptError::Capacity)
    );
    assert_eq!(store.counts().total, 2);
    assert_eq!(
        store
            .query(caller(), key(1), unknown1.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );
    assert_eq!(
        store
            .query(caller(), key(2), unknown2.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );

    // Resolving one unknown to a durable Done releases pending capacity.
    assert!(
        store
            .complete(
                caller(),
                &unknown1.receipt,
                unknown1.expected_digest,
                Some(durable_completed(0x51))
            )
            .unwrap()
            .durable
    );
    let prepared3 = prepare_key(&mut store, 3);
    let bound3 = bind_key(&mut store, &prepared3);
    assert_eq!(
        store.prepare(caller(), key(4), digest_for(4), ServiceRef(SERVICE)),
        Err(ReceiptError::Capacity)
    );
    assert_eq!(store.counts().total, 3);
    assert!(
        store
            .complete(
                caller(),
                &bound3.receipt,
                bound3.expected_digest,
                Some(completed(0x52))
            )
            .unwrap()
            .knowledge
            .is_success()
    );

    // fill the fourth and last total slot with a newly unknown receipt
    let prepared4 = prepare_key(&mut store, 4);
    let unknown4 = store
        .mark_unknown(caller(), &prepared4.receipt, prepared4.expected_digest)
        .unwrap();
    assert_eq!(store.counts().total, 4);
    assert_eq!(store.counts().pending(), 2);
    assert_eq!(
        store.prepare(caller(), key(5), digest_for(5), ServiceRef(SERVICE)),
        Err(ReceiptError::Capacity)
    );
    assert_eq!(store.counts().total, 4);

    // At total capacity the original unknown key still replays idempotently
    // instead of being evicted or replaced by a new receipt.
    let replay = store
        .prepare(
            caller(),
            key(2),
            unknown2.expected_digest,
            ServiceRef(SERVICE),
        )
        .unwrap();
    assert!(replay.reused);
    assert_eq!(replay.knowledge, Knowledge::Unknown);
    assert_eq!(replay.receipt, unknown2.receipt);
    assert_eq!(
        store
            .query(caller(), key(2), unknown2.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );
    assert_eq!(
        store
            .query(caller(), key(4), unknown4.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );
    assert_eq!(
        store
            .query(caller(), key(3), digest_for(3))
            .unwrap()
            .knowledge,
        Knowledge::Done
    );
    assert_eq!(store.counts().unknown, 2);
    assert_eq!(store.counts().done, 2);
}

#[test]
fn candidate_cross_principal_queries_and_writes_are_denied() {
    let mut store = EffectReceiptStore::new();
    let prepared = prepare_key(&mut store, 1);
    let other = ReceiptCaller {
        principal: PrincipalId(OTHER_PRINCIPAL),
        view_generation: VIEW,
    };

    assert_eq!(
        store.query(other, key(1), prepared.expected_digest),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.reconcile(
            PrincipalId(OTHER_PRINCIPAL),
            key(1),
            prepared.expected_digest
        ),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.prepare(other, key(1), prepared.expected_digest, ServiceRef(SERVICE)),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.prepare(other, key(1), digest(0x999), ServiceRef(SERVICE)),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.bind(
            other,
            &prepared.receipt,
            prepared.expected_digest,
            prepared.service,
            TransportRef(1),
            Some(bound_proof(1))
        ),
        Err(ReceiptError::Denied)
    );

    let bound = bind_key(&mut store, &prepared);
    assert_eq!(
        store.query(other, key(1), bound.expected_digest),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.complete(
            other,
            &bound.receipt,
            bound.expected_digest,
            Some(durable_completed(1))
        ),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.mark_unknown(other, &bound.receipt, bound.expected_digest),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store
            .query(caller(), key(1), bound.expected_digest)
            .unwrap()
            .knowledge,
        Knowledge::Bound
    );

    // Another principal may own a different effect key, but cannot take over
    // this key or read its facts.
    let foreign = store
        .prepare(other, key(2), digest_for(2), ServiceRef(SERVICE))
        .unwrap();
    assert_eq!(foreign.knowledge, Knowledge::Prepared);
    assert_eq!(
        store.reconcile(PrincipalId(PRINCIPAL), key(2), digest_for(2)),
        Err(ReceiptError::Denied)
    );
    assert_eq!(
        store.query(caller(), key(2), digest_for(2)),
        Err(ReceiptError::Denied)
    );
    assert_eq!(store.counts().total, 2);
}
