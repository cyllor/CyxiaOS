//! F05 EffectReceiptBind and ReceiptQuery. With `file-effects`, the
//! protected owner can use a verified native FILE binding and consume the
//! FSYNC completion. The default bounded store uses opaque evidence.
//!
//! This is a bounded, no-heap, fixed-capacity state machine for the receipt
//! subset described by `F05_Workspace_FS.md` lines 27, 39, 45 and 132, and the
//! v0.30.3 F05 receipt contract (BOUND before effect, terminal evidence only
//! after real completion, UNKNOWN retained and never redone). It models:
//!
//! * an opaque logical `EffectKey` bound to one caller-supplied
//!   `expected_digest` and one service. This is deliberately not the 56-byte
//!   v0.30.3 file-system `ReceiptKey` (`fs_uuid`, `issued_boot_epoch`,
//!   `group_id`, `group_generation`, `stream_slot`, `stream_generation`,
//!   `request_seq`); none of those fields or any wire layout is present;
//! * `Prepared -> Bound -> Done` with evidence gates: binding requires a
//!   durable BOUND proof, and `Done` is published only from `Bound`/`Unknown`
//!   with a real completion attestation. A volatile `Completed` attestation
//!   gives a non-durable success; `DurableCompleted` gives `durable = true`;
//!   a durable prefix gives only `Partial`, never success;
//! * idempotence by original key: the same key and expected digest reuse the
//!   single retained receipt (same `receipt_id`), while a different digest is
//!   `Conflict` on bind/prepare and `DigestMismatch` on query/complete;
//! * `Unknown` is non-terminal, not success and not re-runnable. Repeated
//!   bind/query/prepare only observe it; only later real evidence can resolve
//!   it to `Done` or `Partial`. `Unknown` cannot be retired and
//!   binding/query/prepare never erase it;
//! * explicit terminal retirement: the owning principal may call
//!   [`EffectReceiptStore::retire_terminal`] on a `Done` or `Partial` receipt
//!   with its exact handle and digest. The live slot is freed, but a bounded
//!   per-key retirement fence keeps the old key and receipt reference
//!   `Stale` in this model: a retired effect key is never reissued or
//!   re-executed. Repeating the same retirement is idempotent; the fence is
//!   bounded and a full fence refuses retirement with `Capacity` rather than
//!   forgetting a key;
//! * a caller-supplied view generation and a per-receipt state generation.
//!   `advance_view` fences every earlier receipt from normal queries and
//!   mutations; `reconcile` is the same-principal read-only historical query
//!   for an old view. A superseded state-generation handle is `Stale`;
//! * bounded custody: at most [`MAX_RECEIPTS`] live receipts and at most
//!   [`MAX_PENDING_RECEIPTS`] non-terminal (`Prepared`/`Bound`/`Unknown`)
//!   receipts. An `Unknown` receipt stays in its slot and blocks new pending
//!   admission when the pending budget is full; no operation evicts it;
//! * an opaque `PrincipalId` on every receipt. Another principal's prepare,
//!   bind, complete, query, reconcile or retire is `Denied`.
//!
//! This is **not** wired to the default F05 owner: it adds no syscall/ABI
//! number, file or OFD, wire record, F12 ledger, F13 authorization or
//! revocation, F06 recovery, journal, media format or persistence proof.
//! [`EvidenceRef`] is trusted caller input: the model only checks that it is
//! present, non-zero, current-generation and of the right kind. It cannot
//! verify signatures, provenance, COMMIT/FLUSH or real durability; a real
//! owner must supply and verify those facts. The capacities are model bounds,
//! not frozen P-F05-04 profile values.
//!
//! `retire_terminal` is a model-local acknowledgement by the same principal,
//! not the real F05 durable ACK. This candidate has no stream sequence or
//! continuous `retired_through` waterline: each retirement leaves a bounded
//! per-key fence. Once that fence is full, retirement is refused and no
//! receipt, key or history is silently dropped. The real ACK/waterline owner
//! remains unwired.
//!
//! Design status remains Proposed / UNBOUND / NOT_RUN. These model checks are
//! not a formal gate result, native evidence or a durability claim.

#[cfg(feature = "file-effects")]
mod file;
#[cfg(feature = "file-effects")]
pub use file::FileBinding;

/// Maximum retained effect receipts (terminal and unresolved together).
pub const MAX_RECEIPTS: usize = 4;
/// Maximum non-terminal receipts (`Prepared`, `Bound`, `Unknown`).
pub const MAX_PENDING_RECEIPTS: usize = 2;
/// Maximum retired effect-key fences. A fence prevents the retired key from
/// being reissued or re-executed; it is separate from the live receipt slots.
pub const MAX_RETIRED_RECEIPTS: usize = 8;

/// Opaque logical effect key. This is not a filesystem receipt key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectKey(pub u64);

/// Caller's expected request/effect digest bound to one effect key.
///
/// A deterministic model value, not a cryptographic digest and not an
/// authorization. The real owner computes and freezes the canonical digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectDigest(pub u64);

/// Opaque subject identity supplied by the real F02/F13 owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalId(pub u64);

/// Opaque service identity bound alongside the effect key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRef(pub u64);

/// Opaque F04 transport reference recorded with the binding. The transport
/// namespace is separate and is not part of the effect identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportRef(pub u64);

/// Kind of caller-supplied evidence reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    /// A durable BOUND proof: the original key binding was durably admitted.
    DurableBound,
    /// A real completion attestation for a non-durable scope.
    Completed,
    /// A real durable completion attestation (terminal durable fact).
    DurableCompleted,
    /// A real durable prefix attestation: only `Partial` may result.
    DurablePrefix,
}

/// Opaque evidence reference. `id == 0` means "no evidence".
///
/// The model trusts the shape; it does not authenticate the proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceRef {
    pub id: u64,
    /// View generation under which this evidence was produced.
    pub generation: u64,
    pub kind: EvidenceKind,
}

/// Receipt knowledge. `Done` is the only success; `Partial` is terminal but
/// not success. `Unknown` is non-terminal and must not be treated as success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Knowledge {
    Prepared,
    Bound,
    Partial,
    Unknown,
    Done,
}

impl Knowledge {
    /// True only for a genuinely completed receipt (`Done`).
    pub fn is_success(self) -> bool {
        matches!(self, Knowledge::Done)
    }

    /// Terminal states cannot regress or change to another terminal state.
    pub fn is_terminal(self) -> bool {
        matches!(self, Knowledge::Done | Knowledge::Partial)
    }
}

/// Handle to one retained receipt at one state generation.
///
/// `receipt_id` is allocated once and never reused. `state_generation`
/// advances on every accepted state transition; passing a superseded handle to
/// a mutating call is `Stale`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptRef {
    pub key: EffectKey,
    pub receipt_id: u64,
    pub view_generation: u64,
    pub state_generation: u64,
}

/// Caller authorization facts for this pure model.
///
/// `view_generation` is the current view/object generation stamp. Principal
/// equality is a model guard only, not an F13 capability check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptCaller {
    pub principal: PrincipalId,
    pub view_generation: u64,
}

/// Result of one receipt operation.
///
/// `reused` is true when the call observed an existing receipt state without
/// creating a receipt or advancing its state generation (including every
/// query and an idempotent replay). `durable` is true only for a `Done`
/// receipt backed by `DurableCompleted` evidence. `transport_ref` is
/// `TransportRef(0)` until a successful `bind` records one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptOutcome {
    pub receipt: ReceiptRef,
    pub knowledge: Knowledge,
    pub durable: bool,
    pub reused: bool,
    pub expected_digest: EffectDigest,
    pub service: ServiceRef,
    pub transport_ref: TransportRef,
    pub evidence: Option<EvidenceRef>,
}

/// Result of [`EffectReceiptStore::retire_terminal`].
///
/// `receipt` is the receipt's final handle. It is no longer a live receipt
/// handle: queries and mutations with it return `Stale`, except that
/// repeating the identical retirement is idempotent (`reused = true`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetirementOutcome {
    pub receipt: ReceiptRef,
    pub knowledge: Knowledge,
    pub durable: bool,
    pub reused: bool,
}

/// Bounded occupancy observation. `total` counts live receipts only (retired
/// receipts no longer occupy capacity); `retired` counts the separate bounded
/// retirement fences. `pending` counts live prepared, bound and unknown
/// receipts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiptCounts {
    pub total: usize,
    pub prepared: usize,
    pub bound: usize,
    pub unknown: usize,
    pub partial: usize,
    pub done: usize,
    pub retired: usize,
}

impl ReceiptCounts {
    pub fn pending(&self) -> usize {
        self.prepared + self.bound + self.unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    /// No retained receipt has this effect key.
    NotFound,
    /// Caller principal does not own the receipt.
    Denied,
    /// Stale view generation, receipt state generation, receipt id, evidence
    /// generation or retired receipt key.
    Stale,
    /// The same key/digest binding is already fixed to another digest,
    /// service, terminal state or evidence, or a terminal receipt is regressed.
    Conflict,
    /// Only a `Done` or `Partial` receipt can be retired. A `Prepared`,
    /// `Bound` or `Unknown` receipt is not terminal and keeps its capacity.
    NotTerminal,
    /// Query/complete supplied an expected digest that is not this key's.
    DigestMismatch,
    /// A required evidence reference is absent or has id zero.
    EvidenceRequired,
    /// Evidence is present but of the wrong kind for this transition.
    EvidenceMismatch,
    /// Completion evidence cannot publish success before a durable Bound.
    NotBound,
    /// Total or pending receipt capacity, or the retirement-fence capacity, is
    /// exhausted. Nothing is evicted.
    Capacity,
    /// `advance_view` must move strictly forward.
    InvalidGeneration,
    /// The receipt id or state-generation counter would overflow.
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReceiptRecord {
    key: EffectKey,
    expected_digest: EffectDigest,
    principal: PrincipalId,
    service: ServiceRef,
    transport_ref: TransportRef,
    view_generation: u64,
    state_generation: u64,
    receipt_id: u64,
    knowledge: Knowledge,
    durable: bool,
    evidence: Option<EvidenceRef>,
    #[cfg(feature = "file-effects")]
    file: Option<FileBinding>,
}

/// Bounded effect-receipt store. Rejected calls leave every record unchanged.
pub struct EffectReceiptStore {
    records: [Option<ReceiptRecord>; MAX_RECEIPTS],
    retired: [Option<ReceiptRecord>; MAX_RETIRED_RECEIPTS],
    view_generation: u64,
    next_receipt_id: u64,
}

impl Default for EffectReceiptStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EffectReceiptStore {
    pub const fn new() -> Self {
        Self {
            records: [None; MAX_RECEIPTS],
            retired: [None; MAX_RETIRED_RECEIPTS],
            view_generation: 1,
            next_receipt_id: 1,
        }
    }

    /// Current view/object generation stamp.
    pub fn view_generation(&self) -> u64 {
        self.view_generation
    }

    /// Move to a strictly newer view generation. Earlier receipts remain
    /// physically retained (and still occupy capacity) but are `Stale` for all
    /// normal queries and mutations. `reconcile` can still read them for the
    /// owning principal as historical facts. A terminal receipt left in an
    /// earlier view may be retired by its principal while presenting the
    /// current view generation. No receipt is evicted.
    pub fn advance_view(&mut self, next_view_generation: u64) -> Result<u64, ReceiptError> {
        if next_view_generation <= self.view_generation {
            return Err(ReceiptError::InvalidGeneration);
        }
        self.view_generation = next_view_generation;
        Ok(next_view_generation)
    }

    /// Bounded occupancy counts.
    pub fn counts(&self) -> ReceiptCounts {
        let mut counts = ReceiptCounts::default();
        for record in self.records.iter().flatten() {
            counts.total += 1;
            match record.knowledge {
                Knowledge::Prepared => counts.prepared += 1,
                Knowledge::Bound => counts.bound += 1,
                Knowledge::Partial => counts.partial += 1,
                Knowledge::Unknown => counts.unknown += 1,
                Knowledge::Done => counts.done += 1,
            }
        }
        counts.retired = self.retired.iter().flatten().count();
        counts
    }

    /// F05.ReceiptQuery subset: read the original key under the current view
    /// and authorization. Reads never mutate state.
    ///
    /// Same key + same digest is idempotent. A different digest is
    /// [`ReceiptError::DigestMismatch`]; an old view or old receipt handle is
    /// [`ReceiptError::Stale`] (as is a retired key); another principal is
    /// [`ReceiptError::Denied`].
    pub fn query(
        &self,
        caller: ReceiptCaller,
        key: EffectKey,
        expected_digest: EffectDigest,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        if caller.view_generation != self.view_generation {
            return Err(ReceiptError::Stale);
        }
        let Some(index) = self.find(key) else {
            return Err(self
                .retired_lookup_error(caller.principal, key, Some(expected_digest))
                .unwrap_or(ReceiptError::NotFound));
        };
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.principal != caller.principal {
            return Err(ReceiptError::Denied);
        }
        if record.view_generation != caller.view_generation {
            return Err(ReceiptError::Stale);
        }
        if record.expected_digest != expected_digest {
            return Err(ReceiptError::DigestMismatch);
        }
        Ok(outcome_of(record, true))
    }

    /// Read-only historical reconciliation of the original key for its
    /// principal. This deliberately ignores the current view generation: an
    /// old view's receipt remains a fact about that view, but this call does
    /// not authorize a new effect, resurrect the receipt for the current view
    /// or make it a success for that view.
    pub fn reconcile(
        &self,
        principal: PrincipalId,
        key: EffectKey,
        expected_digest: EffectDigest,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        let Some(index) = self.find(key) else {
            return Err(self
                .retired_lookup_error(principal, key, Some(expected_digest))
                .unwrap_or(ReceiptError::NotFound));
        };
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.principal != principal {
            return Err(ReceiptError::Denied);
        }
        if record.expected_digest != expected_digest {
            return Err(ReceiptError::DigestMismatch);
        }
        Ok(outcome_of(record, true))
    }

    /// Prepare a new effect receipt (`Prepared`) bound to this key, expected
    /// digest and service.
    ///
    /// This is the only place a `receipt_id` is allocated. Repeating the same
    /// key/digest/service returns the existing receipt (`reused = true`) and
    /// never starts a second execution. A different digest or service is
    /// `Conflict`; an old-view existing receipt is `Stale` and is not reissued
    /// in a new view. New keys are refused with `Capacity` when the total or
    /// pending budget is full.
    pub fn prepare(
        &mut self,
        caller: ReceiptCaller,
        key: EffectKey,
        expected_digest: EffectDigest,
        service: ServiceRef,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        if caller.view_generation != self.view_generation {
            return Err(ReceiptError::Stale);
        }
        if let Some(index) = self.find(key) {
            let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
            if record.principal != caller.principal {
                return Err(ReceiptError::Denied);
            }
            if record.view_generation != caller.view_generation {
                return Err(ReceiptError::Stale);
            }
            if record.expected_digest != expected_digest || record.service != service {
                return Err(ReceiptError::Conflict);
            }
            return Ok(outcome_of(record, true));
        }
        if let Some(error) = self.retired_lookup_error(caller.principal, key, None) {
            return Err(error);
        }

        let counts = self.counts();
        if counts.total >= MAX_RECEIPTS || counts.pending() >= MAX_PENDING_RECEIPTS {
            return Err(ReceiptError::Capacity);
        }
        let slot = self
            .records
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(ReceiptError::Capacity)?;
        let receipt_id = self.next_receipt_id;
        let next_receipt_id = receipt_id.checked_add(1).ok_or(ReceiptError::Exhausted)?;
        let record = ReceiptRecord {
            key,
            expected_digest,
            principal: caller.principal,
            service,
            transport_ref: TransportRef(0),
            view_generation: caller.view_generation,
            state_generation: 1,
            receipt_id,
            knowledge: Knowledge::Prepared,
            durable: false,
            evidence: None,
            #[cfg(feature = "file-effects")]
            file: None,
        };
        self.records[slot] = Some(record);
        self.next_receipt_id = next_receipt_id;
        Ok(outcome_of(&record, false))
    }

    /// F05.EffectReceiptBind subset: advance `Prepared` to durable `Bound`.
    ///
    /// Binding requires a non-zero, current-generation `DurableBound` proof;
    /// absent evidence, wrong-generation evidence and a wrong kind are
    /// rejected without changing the receipt. On an already `Bound`, `Done`,
    /// `Partial` or `Unknown` receipt this is an idempotent observation: it
    /// returns the existing knowledge, never re-executes, and never erases
    /// `Unknown`. `expected` must be the current state-generation handle;
    /// superseded handles and old views are `Stale`.
    pub fn bind(
        &mut self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
        expected_digest: EffectDigest,
        service: ServiceRef,
        transport_ref: TransportRef,
        proof: Option<EvidenceRef>,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        let index = self.checked_record(caller, expected)?;
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.expected_digest != expected_digest || record.service != service {
            return Err(ReceiptError::Conflict);
        }
        if record.knowledge == Knowledge::Prepared {
            let proof = proof.ok_or(ReceiptError::EvidenceRequired)?;
            check_bound_proof(proof, caller.view_generation)?;
            let state_generation = record
                .state_generation
                .checked_add(1)
                .ok_or(ReceiptError::Exhausted)?;
            let mut bound = *record;
            bound.knowledge = Knowledge::Bound;
            bound.transport_ref = transport_ref;
            bound.evidence = Some(proof);
            bound.state_generation = state_generation;
            self.records[index] = Some(bound);
            return Ok(outcome_of(&bound, false));
        }
        Ok(outcome_of(record, true))
    }

    /// Publish the terminal result only from real evidence.
    ///
    /// `Bound`/`Unknown` needs `Completed` (non-durable `Done`),
    /// `DurableCompleted` (durable `Done`) or `DurablePrefix` (`Partial`).
    /// `Prepared` cannot complete before a durable Bound (`NotBound`), even
    /// with evidence. `Done` and `Partial` are terminal: repeating the same
    /// evidence is idempotent, while another terminal state or another
    /// evidence reference is `Conflict`. `Unknown` is resolved only here.
    pub fn complete(
        &mut self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
        expected_digest: EffectDigest,
        proof: Option<EvidenceRef>,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        let index = self.checked_record(caller, expected)?;
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.expected_digest != expected_digest {
            return Err(ReceiptError::DigestMismatch);
        }
        match record.knowledge {
            Knowledge::Prepared => Err(ReceiptError::NotBound),
            Knowledge::Done | Knowledge::Partial => {
                let proof = proof.ok_or(ReceiptError::EvidenceRequired)?;
                let (knowledge, durable) = completion_from_evidence(proof, caller.view_generation)?;
                if record.knowledge == knowledge
                    && record.durable == durable
                    && record.evidence == Some(proof)
                {
                    Ok(outcome_of(record, true))
                } else {
                    Err(ReceiptError::Conflict)
                }
            }
            Knowledge::Bound | Knowledge::Unknown => {
                let proof = proof.ok_or(ReceiptError::EvidenceRequired)?;
                let (knowledge, durable) = completion_from_evidence(proof, caller.view_generation)?;
                let state_generation = record
                    .state_generation
                    .checked_add(1)
                    .ok_or(ReceiptError::Exhausted)?;
                let mut completed = *record;
                completed.knowledge = knowledge;
                completed.durable = durable;
                completed.evidence = Some(proof);
                completed.state_generation = state_generation;
                self.records[index] = Some(completed);
                Ok(outcome_of(&completed, false))
            }
        }
    }

    /// Mark a `Prepared` or `Bound` receipt `Unknown` (for example after a
    /// lost completion/FLUSH acknowledgement). `Unknown` is not success, is
    /// retained, and is idempotent on repeat. Only later completion evidence
    /// can resolve it; `mark_unknown` cannot erase `Done`/`Partial`.
    pub fn mark_unknown(
        &mut self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
        expected_digest: EffectDigest,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        let index = self.checked_record(caller, expected)?;
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.expected_digest != expected_digest {
            return Err(ReceiptError::DigestMismatch);
        }
        match record.knowledge {
            Knowledge::Prepared | Knowledge::Bound => {
                let state_generation = record
                    .state_generation
                    .checked_add(1)
                    .ok_or(ReceiptError::Exhausted)?;
                let mut pending = *record;
                pending.knowledge = Knowledge::Unknown;
                pending.durable = false;
                pending.state_generation = state_generation;
                self.records[index] = Some(pending);
                Ok(outcome_of(&pending, false))
            }
            Knowledge::Unknown => Ok(outcome_of(record, true)),
            Knowledge::Done | Knowledge::Partial => Err(ReceiptError::Conflict),
        }
    }

    /// Explicitly retire one terminal (`Done` or `Partial`) receipt.
    ///
    /// The caller must carry the store's current view generation and be the
    /// receipt's principal. `expected` must be the receipt's exact final
    /// handle (key, receipt id, receipt view and state generation) and
    /// `expected_digest` its bound digest. The live receipt slot is released
    /// and one bounded retirement fence records the key. A retired key is
    /// `Stale` for query, reconcile, prepare, bind, complete and mark_unknown:
    /// it is never reissued or re-executed. Repeating the exact same
    /// retirement is idempotent (`reused = true`); another handle or digest
    /// for the retired key is `Stale` or `DigestMismatch`.
    ///
    /// `Prepared`, `Bound` and, importantly, `Unknown` are not terminal and
    /// are refused with [`ReceiptError::NotTerminal`] without changing the
    /// receipt. This is a model-local owner acknowledgement, not the real F05
    /// durable ACK waterline. A terminal receipt left behind by an earlier
    /// view may be retired by the same principal while presenting the current
    /// view generation; its handle still names the earlier view. When the
    /// bounded fence is full the retirement is refused with `Capacity` and
    /// the live receipt stays in its slot.
    pub fn retire_terminal(
        &mut self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
        expected_digest: EffectDigest,
    ) -> Result<RetirementOutcome, ReceiptError> {
        if caller.view_generation != self.view_generation {
            return Err(ReceiptError::Stale);
        }
        if let Some(index) = self.find(expected.key) {
            let record = *self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
            if record.principal != caller.principal {
                return Err(ReceiptError::Denied);
            }
            if expected.view_generation != record.view_generation
                || expected.receipt_id != record.receipt_id
                || expected.state_generation != record.state_generation
            {
                return Err(ReceiptError::Stale);
            }
            if record.expected_digest != expected_digest {
                return Err(ReceiptError::DigestMismatch);
            }
            if !record.knowledge.is_terminal() {
                return Err(ReceiptError::NotTerminal);
            }
            if self.find_retired(expected.key).is_some() {
                return Err(ReceiptError::Conflict);
            }
            let fence_slot = self
                .retired
                .iter()
                .position(|slot| slot.is_none())
                .ok_or(ReceiptError::Capacity)?;
            self.records[index] = None;
            self.retired[fence_slot] = Some(record);
            return Ok(retirement_outcome(&record, false));
        }
        match self.find_retired(expected.key) {
            Some(index) => {
                let record = self.retired[index].ok_or(ReceiptError::NotFound)?;
                if record.principal != caller.principal {
                    return Err(ReceiptError::Denied);
                }
                if expected.view_generation != record.view_generation
                    || expected.receipt_id != record.receipt_id
                    || expected.state_generation != record.state_generation
                {
                    return Err(ReceiptError::Stale);
                }
                if record.expected_digest != expected_digest {
                    return Err(ReceiptError::DigestMismatch);
                }
                Ok(retirement_outcome(&record, true))
            }
            None => Err(ReceiptError::NotFound),
        }
    }

    fn find(&self, key: EffectKey) -> Option<usize> {
        self.records
            .iter()
            .position(|slot| slot.is_some_and(|record| record.key == key))
    }

    fn find_retired(&self, key: EffectKey) -> Option<usize> {
        self.retired
            .iter()
            .position(|slot| slot.is_some_and(|record| record.key == key))
    }

    /// Error for an effect key that is no longer live but still fenced by a
    /// retirement record. `None` means the key is unknown.
    fn retired_lookup_error(
        &self,
        principal: PrincipalId,
        key: EffectKey,
        expected_digest: Option<EffectDigest>,
    ) -> Option<ReceiptError> {
        let index = self.find_retired(key)?;
        let record = self.retired[index]?;
        if record.principal != principal {
            return Some(ReceiptError::Denied);
        }
        if let Some(expected_digest) = expected_digest
            && record.expected_digest != expected_digest
        {
            return Some(ReceiptError::DigestMismatch);
        }
        Some(ReceiptError::Stale)
    }

    fn checked_record(
        &self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
    ) -> Result<usize, ReceiptError> {
        if caller.view_generation != self.view_generation {
            return Err(ReceiptError::Stale);
        }
        let Some(index) = self.find(expected.key) else {
            return Err(self
                .retired_lookup_error(caller.principal, expected.key, None)
                .unwrap_or(ReceiptError::NotFound));
        };
        let record = self.records[index].as_ref().ok_or(ReceiptError::NotFound)?;
        if record.principal != caller.principal {
            return Err(ReceiptError::Denied);
        }
        if record.view_generation != caller.view_generation
            || expected.view_generation != record.view_generation
            || expected.receipt_id != record.receipt_id
            || expected.state_generation != record.state_generation
        {
            return Err(ReceiptError::Stale);
        }
        Ok(index)
    }
}

fn outcome_of(record: &ReceiptRecord, reused: bool) -> ReceiptOutcome {
    ReceiptOutcome {
        receipt: receipt_ref_of(record),
        knowledge: record.knowledge,
        durable: record.durable,
        reused,
        expected_digest: record.expected_digest,
        service: record.service,
        transport_ref: record.transport_ref,
        evidence: record.evidence,
    }
}

fn retirement_outcome(record: &ReceiptRecord, reused: bool) -> RetirementOutcome {
    RetirementOutcome {
        receipt: receipt_ref_of(record),
        knowledge: record.knowledge,
        durable: record.durable,
        reused,
    }
}

fn receipt_ref_of(record: &ReceiptRecord) -> ReceiptRef {
    ReceiptRef {
        key: record.key,
        receipt_id: record.receipt_id,
        view_generation: record.view_generation,
        state_generation: record.state_generation,
    }
}

fn check_bound_proof(proof: EvidenceRef, view_generation: u64) -> Result<(), ReceiptError> {
    if proof.id == 0 {
        return Err(ReceiptError::EvidenceRequired);
    }
    if proof.generation != view_generation {
        return Err(ReceiptError::Stale);
    }
    if proof.kind != EvidenceKind::DurableBound {
        return Err(ReceiptError::EvidenceMismatch);
    }
    Ok(())
}

fn completion_from_evidence(
    proof: EvidenceRef,
    view_generation: u64,
) -> Result<(Knowledge, bool), ReceiptError> {
    if proof.id == 0 {
        return Err(ReceiptError::EvidenceRequired);
    }
    if proof.generation != view_generation {
        return Err(ReceiptError::Stale);
    }
    match proof.kind {
        EvidenceKind::Completed => Ok((Knowledge::Done, false)),
        EvidenceKind::DurableCompleted => Ok((Knowledge::Done, true)),
        EvidenceKind::DurablePrefix => Ok((Knowledge::Partial, false)),
        EvidenceKind::DurableBound => Err(ReceiptError::EvidenceMismatch),
    }
}
