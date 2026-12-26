//! Candidate-only F14 `RecoveryCoordinate` / `ObligationQuery` pure model
//! (R7.10).
//!
//! This is an unlinked, source-level model of the F14.D3 recovery obligation
//! slice in `docs/design/v0.4/r7.10/modules/F14_Observability_Recovery.md`
//! (24-27, 35, 141-149, 158-171). It is **not** an F14 implementation: it is
//! not connected to F02/F05/F08/F12/F13/F14 owners, admission gates,
//! scheduler, device or receipt paths, has no persistence, no syscall number,
//! no dispatcher entry and no registry binding. R7.10 remains Proposed and
//! every gate stays NOT_RUN.
//!
//! Modelled invariants:
//!
//! * A recovery input is an [`OriginalObligation`] record:
//!   `(request_key, owner, generation, attempt, state, stop_proof)`. The
//!   `(request_key, owner, generation, attempt)` tuple is its primary key.
//!   [`RecoveryLedger::coordinate`] looks obligations up in the ledger; caller
//!   supplied labels, booleans or summaries are never accepted as obligation
//!   state and never authorize a write takeover.
//! * A write takeover predicate is true only when a non-zero
//!   [`StopProofRef`] (an opaque reference to the real owner's stop evidence)
//!   is attached to that exact original obligation key, the key belongs to
//!   the caller's authorized scope and owner at the current generation (or
//!   was explicitly re-bound to it via
//!   [`RecoveryLedger::rebind_after_restart`]), and the ledger itself issued
//!   a live recovery attempt. Without such evidence
//!   [`CoordinateOutcome::BlockedNoStopProof`] is returned and no attempt or
//!   write takeover is produced.
//! * A recovery attempt always carries a ledger-minted attempt number and
//!   reuses the original `request_key` (and owner/generation/attempt key). A
//!   retry with the same `retry_key` is idempotent and returns the same
//!   attempt; a retry with a new `retry_key` mints a new attempt number while
//!   keeping the original request identity.
//! * `Unknown` obligations are never cleared by coordination, attempt failure
//!   or attempt timeout. A timeout marks only the attempt as timed out and
//!   moves a `Pending` obligation to `Unresolved`; an `Unknown` or
//!   `Unresolved` obligation stays visible and unfinished. Only an explicit
//!   owner settlement reference turns an obligation into `Resolved`.
//! * A failed recovery attempt is not an obligation failure: the obligation
//!   has no "failed" state and is not removed. Further retries may be
//!   requested with a fresh `retry_key` while the attempt budget remains.
//! * Storage is bounded by [`RECOVERY_MAX_OBLIGATIONS`] and each obligation
//!   keeps at most [`RECOVERY_MAX_ATTEMPTS`] recovery attempts. Admission
//!   beyond that capacity is refused. The ledger is a single authorized
//!   `(subject, domain)` scope; `advance_generation` is strictly increasing
//!   and makes old-generation tokens `Stale` for every operation. Old
//!   generation keys are `Stale` for state changes until the
//!   current-generation owner explicitly re-binds them with a non-zero
//!   [`OwnerProofRef`] carrying the current generation via
//!   [`RecoveryLedger::rebind_after_restart`]. A re-bind keeps the original
//!   key unchanged, is valid only for the generation that recorded it, and
//!   a later advance makes it `Stale` again; a proof from the previous
//!   generation is rejected as `Stale`. Re-binding grants no takeover: a
//!   key-bound stop proof is still required. Old obligations are never
//!   deleted or hidden: an authorized current-generation query still
//!   enumerates them as unfinished.
//! * [`ObligationQuery`] requires a scope/owner [`RecoveryToken`] matching
//!   the ledger and the requested owner, a bounded limit, and a
//!   scope/owner-bound continuation cursor. Records from another owner,
//!   subject or domain are denied or absent. Each page returns the original
//!   primary key and obligation state (plus the opaque stop-proof reference),
//!   the total and unfinished counts for that authorized owner, and a
//!   deterministic next cursor. Unfinished obligations remain visible even
//!   when they are not on the current page.
//!
//! Deliberately not modelled: real owner stop/settlement proofs and their
//! validation (F02/F05/F08/F12/F13), F13 query authority minting, validation
//! of the new-owner re-adoption proof, F09 time and deadlines, F12 charges,
//! durable obligation storage, automatic cold-boot replay, cross-owner
//! custody transfer, concurrent coordination, an actual write takeover grant,
//! or any native/QEMU evidence. The `*_MAX_*` constants are candidate model
//! bounds, not frozen design parameters. [`StopProofRef`] and
//! [`OwnerProofRef`] are only non-zero opaque references supplied by the
//! real owner; this model can bind them to a key but cannot prove that the
//! referenced evidence exists.
//!
//! The default build has no caller for this module.

use super::Error;
use crate::control_plane::Identity;

/// Schema version of this source-level candidate model (not an ABI).
pub const RECOVERY_OBLIGATION_MODEL_VERSION: u16 = 1;

/// Model-local bound on one ledger's admitted obligation inventory.
pub const RECOVERY_MAX_OBLIGATIONS: usize = 8;

/// Model-local bound on recovery attempts recorded per obligation.
pub const RECOVERY_MAX_ATTEMPTS: usize = 4;

/// Largest page returned by one [`RecoveryLedger::query`].
pub const RECOVERY_QUERY_LIMIT_MAX: usize = 4;

/// Why an obligation record, coordinate request or query was refused.
///
/// These are host-model causes only; they are not wire codes and allocate no
/// syscall or error number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    /// The scope has an invalid subject identity or a zero domain.
    InvalidScope,
    /// The generation is zero or does not match the ledger generation.
    InvalidGeneration,
    /// A key field is zero, the state is terminal without a settlement
    /// proof, or the key set is empty.
    InvalidObligation,
    /// A stop proof or owner settlement reference is zero.
    InvalidProof,
    /// The same original obligation key is supplied twice.
    DuplicateKey,
    /// An inventory, attempt or key-set bound was exceeded.
    Capacity,
    /// The token is invalid for the ledger's scope or the object's owner.
    Unauthorized,
    /// The token, key or owner re-adoption proof is from an old generation
    /// (or generation moved backwards).
    Stale,
    /// The original obligation key is not in this ledger.
    UnknownObligation,
    /// No recovery attempt with that number exists on the obligation.
    UnknownAttempt,
    /// A query limit of zero.
    InvalidLimit,
    /// A query limit above [`RECOVERY_QUERY_LIMIT_MAX`].
    LimitTooLarge,
    /// The cursor is not a valid continuation of this authorized query.
    InvalidCursor,
    /// The retry idempotency key is zero.
    InvalidRetryKey,
    /// The requested change conflicts with existing evidence or state.
    Conflict,
}

impl RecoveryError {
    /// Host-side mapping to the existing `security::Error` values. This is a
    /// convenience classification, not a wire error code.
    pub const fn as_error(self) -> Error {
        use RecoveryError::*;
        match self {
            InvalidScope | InvalidGeneration | InvalidObligation | InvalidProof | InvalidLimit
            | LimitTooLarge | InvalidCursor | InvalidRetryKey => Error::Invalid,
            DuplicateKey | UnknownAttempt | Conflict => Error::Conflict,
            Capacity => Error::Capacity,
            Unauthorized => Error::Unauthorized,
            Stale => Error::Stale,
            UnknownObligation => Error::Unknown,
        }
    }
}

/// Authorized `(subject, domain)` scope for recovery obligations.
///
/// A zero domain or an invalid subject identity is refused at every entry
/// point. The model does not mint or verify a security token; a
/// [`RecoveryToken`] value only models the per-scope/owner F13 check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryScope {
    pub subject: Identity,
    pub domain: u32,
}

impl RecoveryScope {
    /// Whether this scope names a real subject and a non-zero domain.
    pub const fn is_valid(self) -> bool {
        self.subject.valid() && self.domain != 0
    }
}

/// Authorized access value for one scope, one owner and one generation.
///
/// This is a pure value used to model the F13 authorization check; it is not
/// an authenticated credential and this model does not mint or verify one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryToken {
    pub scope: RecoveryScope,
    pub owner: u64,
    pub generation: u64,
}

impl RecoveryToken {
    pub const fn is_valid(self) -> bool {
        self.scope.is_valid() && self.owner != 0 && self.generation != 0
    }
}

/// Primary key of one original obligation:
/// `(request_key, owner, generation, attempt)`.
///
/// `request_key` is the original logical request identity and `attempt` is
/// the original owner attempt that created the obligation, not a recovery
/// attempt number. A recovery retry keeps this entire key; only its own
/// ledger-minted recovery attempt number changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationKey {
    pub request_key: u64,
    pub owner: u64,
    pub generation: u64,
    pub attempt: u64,
}

impl ObligationKey {
    pub const fn is_valid(self) -> bool {
        self.request_key != 0 && self.owner != 0 && self.generation != 0 && self.attempt != 0
    }
}

/// Obligation lifecycle state. `Resolved` is terminal and can only be set by
/// [`RecoveryLedger::settle_by_owner`] with a non-zero owner settlement
/// reference. A caller-supplied `Resolved` state is not a proof and is
/// refused at admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObligationState {
    /// Known outstanding obligation.
    Pending,
    /// Owner outcome is UNKNOWN; it must be kept and kept visible.
    Unknown,
    /// Recovery reached a deadline without a terminal proof; it is retained.
    Unresolved,
    /// Owner proved terminal settlement; no further recovery is needed.
    Resolved,
}

impl ObligationState {
    /// Anything other than `Resolved` must remain visible to authorized
    /// queries and counts as unfinished.
    pub const fn is_unfinished(self) -> bool {
        !matches!(self, Self::Resolved)
    }
}

/// Opaque reference to a real owner's stop evidence (for example an F13
/// receipt or an F02/F08 stop-proof reference). A non-zero value is required;
/// zero is refused. This model never synthesizes a reference and cannot
/// verify that the referenced evidence exists. A state label, attempt result
/// or diagnostic observation is not a stop proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopProofRef {
    pub proof_ref: u64,
}

impl StopProofRef {
    /// Build a proof reference; zero is not a proof.
    pub const fn new(proof_ref: u64) -> Option<Self> {
        if proof_ref == 0 {
            None
        } else {
            Some(Self { proof_ref })
        }
    }
}

/// Opaque reference to the current owner's post-restart re-adoption evidence
/// (for example the new-generation authority/fencing grant that names the
/// old obligation). A non-zero value and a non-zero generation are required;
/// zero is refused. The reference is generation-bound: it must carry the
/// ledger's current generation when it is presented, so a proof captured
/// before another [`RecoveryLedger::advance_generation`] is `Stale`. This is
/// not a stop proof: it authorizes the owner to address the old key at the
/// current generation, but [`RecoveryLedger::coordinate`] still requires a
/// key-bound [`StopProofRef`] before it may issue an attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerProofRef {
    pub proof_ref: u64,
    pub generation: u64,
}

impl OwnerProofRef {
    /// Build a generation-bound re-adoption proof reference; a zero reference
    /// or zero generation is not a proof.
    pub const fn new(proof_ref: u64, generation: u64) -> Option<Self> {
        if proof_ref == 0 || generation == 0 {
            None
        } else {
            Some(Self {
                proof_ref,
                generation,
            })
        }
    }
}

/// The original obligation record, the only input shape accepted by
/// [`RecoveryLedger::admit`]:
/// `(request_key, owner, generation, attempt, state, stop_proof)`.
///
/// `stop_proof` is a reference to the real owner's evidence, not a boolean
/// label. `state == Resolved` is refused at admission; terminal settlement
/// has to go through [`RecoveryLedger::settle_by_owner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginalObligation {
    pub request_key: u64,
    pub owner: u64,
    pub generation: u64,
    pub attempt: u64,
    pub state: ObligationState,
    pub stop_proof: Option<StopProofRef>,
}

impl OriginalObligation {
    pub const fn key(self) -> ObligationKey {
        ObligationKey {
            request_key: self.request_key,
            owner: self.owner,
            generation: self.generation,
            attempt: self.attempt,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.key().is_valid()
    }
}

/// State of one ledger-minted recovery attempt. There is no obligation
/// "failed" state: an attempt failure leaves the original obligation state
/// untouched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptState {
    /// Issued and still live; no failure or timeout recorded yet.
    Issued,
    /// The recovery attempt failed. The obligation is unchanged.
    Failed,
    /// The recovery attempt timed out. The obligation is retained.
    TimedOut,
}

/// One recovery attempt minted by [`RecoveryLedger::coordinate`]. It is
/// always associated with its original [`ObligationKey`]; the original
/// `request_key` is never replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryAttempt {
    /// Ledger-wide, strictly increasing recovery attempt number.
    pub number: u32,
    /// Caller idempotency key for this retry.
    pub retry_key: u64,
    pub state: AttemptState,
}

/// Per-key result of one [`RecoveryLedger::coordinate`] call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinateOutcome {
    /// The obligation is already owner-resolved; no attempt is issued.
    AlreadyResolved,
    /// The old owner has no attached, key-bound stop proof; no takeover and
    /// no attempt is issued.
    BlockedNoStopProof,
    /// A new recovery attempt was issued for the original request identity.
    AttemptIssued { attempt: u32 },
    /// An idempotent replay returned the same attempt; `state` is its state.
    AttemptReused { attempt: u32, state: AttemptState },
    /// The per-obligation attempt budget is exhausted; no new attempt was
    /// minted and the obligation is still retained.
    RetryLimit,
}

impl CoordinateOutcome {
    /// Candidate predicate only: whether this outcome allows a write
    /// takeover to be requested. Actual authority remains with F13 and the
    /// real owner. This is true only for a live attempt issued while a
    /// key-bound stop proof was attached.
    pub const fn may_take_over_write(self) -> bool {
        match self {
            Self::AttemptIssued { .. } => true,
            Self::AttemptReused {
                state: AttemptState::Issued,
                ..
            } => true,
            _ => false,
        }
    }

    /// The recovery attempt number associated with this outcome, if any.
    pub const fn attempt(self) -> Option<u32> {
        match self {
            Self::AttemptIssued { attempt } => Some(attempt),
            Self::AttemptReused { attempt, .. } => Some(attempt),
            _ => None,
        }
    }
}

/// One coordinate outcome bound to the original obligation key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoordinateEntry {
    pub key: ObligationKey,
    pub outcome: CoordinateOutcome,
}

const EMPTY_KEY: ObligationKey = ObligationKey {
    request_key: 0,
    owner: 0,
    generation: 0,
    attempt: 0,
};

const EMPTY_ENTRY: CoordinateEntry = CoordinateEntry {
    key: EMPTY_KEY,
    outcome: CoordinateOutcome::AlreadyResolved,
};

/// Bounded result of one `RecoveryCoordinate` call. It carries no capability
/// and grants no authority; it is only a summary of the candidate decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoverySummary {
    retry_key: u64,
    entries: [CoordinateEntry; RECOVERY_MAX_OBLIGATIONS],
    len: usize,
}

impl RecoverySummary {
    pub const fn retry_key(&self) -> u64 {
        self.retry_key
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Outcomes in the same order as the keys supplied to
    /// [`RecoveryLedger::coordinate`].
    pub fn entries(&self) -> &[CoordinateEntry] {
        &self.entries[..self.len]
    }

    /// The outcome for one original key in this summary.
    pub fn outcome(&self, key: ObligationKey) -> Option<CoordinateOutcome> {
        self.entries()
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.outcome)
    }
}

/// One authorized query view: original primary key, state and the opaque
/// owner stop-proof reference. It never includes another owner's records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationView {
    pub key: ObligationKey,
    pub state: ObligationState,
    pub stop_proof: Option<StopProofRef>,
}

const EMPTY_VIEW: ObligationView = ObligationView {
    key: EMPTY_KEY,
    state: ObligationState::Pending,
    stop_proof: None,
};

/// Opaque continuation cursor bound to the authorized scope and owner. It
/// points at the last returned ledger ordinal; the next page contains only
/// records with a greater ordinal. A cursor from another owner/scope is
/// refused rather than silently reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationCursor {
    scope: RecoveryScope,
    owner: u64,
    after_ordinal: u64,
}

impl ObligationCursor {
    /// Last ledger ordinal already returned to the caller.
    pub const fn after_ordinal(self) -> u64 {
        self.after_ordinal
    }
}

/// Bounded `ObligationQuery` request. `scope` and `owner` must match the
/// authorized [`RecoveryToken`]; a query spanning another owner, subject or
/// domain is unauthorized rather than empty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationQuery {
    pub scope: RecoveryScope,
    pub owner: u64,
    pub cursor: Option<ObligationCursor>,
    pub limit: usize,
}

/// Bounded page of authorized obligation views plus unfinished visibility
/// counts for the whole authorized `(scope, owner)` set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationQueryResult {
    records: [ObligationView; RECOVERY_QUERY_LIMIT_MAX],
    len: usize,
    next_cursor: Option<ObligationCursor>,
    total: usize,
    unfinished: usize,
}

impl ObligationQueryResult {
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn records(&self) -> &[ObligationView] {
        &self.records[..self.len]
    }

    pub const fn next_cursor(&self) -> Option<ObligationCursor> {
        self.next_cursor
    }

    /// Total obligations for this authorized owner/scope, including the
    /// current page and all unfinished ones.
    pub const fn total(&self) -> usize {
        self.total
    }

    /// Count of pending/unknown/unresolved obligations for this authorized
    /// owner/scope. It is never limited to the current page.
    pub const fn unfinished(&self) -> usize {
        self.unfinished
    }

    pub const fn has_unfinished(&self) -> bool {
        self.unfinished != 0
    }
}

const EMPTY_ATTEMPT: RecoveryAttempt = RecoveryAttempt {
    number: 0,
    retry_key: 0,
    state: AttemptState::Issued,
};

const EMPTY_ORIGINAL: OriginalObligation = OriginalObligation {
    request_key: 0,
    owner: 0,
    generation: 0,
    attempt: 0,
    state: ObligationState::Pending,
    stop_proof: None,
};

#[derive(Clone, Copy, Debug)]
struct Slot {
    original: OriginalObligation,
    /// Non-zero owner settlement reference once `Resolved`.
    settlement_ref: u64,
    attempts: [RecoveryAttempt; RECOVERY_MAX_ATTEMPTS],
    attempt_count: u8,
    /// Ledger generation at which this old key was explicitly re-bound by
    /// `rebind_after_restart`; zero when it was never re-bound. A later
    /// advance invalidates it because it is compared with the live
    /// generation.
    rebound_generation: u64,
    /// Generation-bound opaque owner proof recorded for the current re-bind.
    rebind_proof: Option<OwnerProofRef>,
}

const EMPTY_SLOT: Slot = Slot {
    original: EMPTY_ORIGINAL,
    settlement_ref: 0,
    attempts: [EMPTY_ATTEMPT; RECOVERY_MAX_ATTEMPTS],
    attempt_count: 0,
    rebound_generation: 0,
    rebind_proof: None,
};

/// Bounded candidate recovery obligation ledger for one authorized scope.
///
/// It keeps original obligations and key-bound owner stop evidence only. It
/// does not persist anything, does not drive an actual recovery, and never
/// decides an owner's outcome. Entries are never deleted: settling or timing
/// out a record leaves it in place and visible.
#[derive(Clone, Debug)]
pub struct RecoveryLedger {
    scope: RecoveryScope,
    generation: u64,
    slots: [Slot; RECOVERY_MAX_OBLIGATIONS],
    len: usize,
    next_attempt: u32,
}

impl RecoveryLedger {
    /// Create an empty ledger for `scope` at authority `generation`.
    pub fn new(scope: RecoveryScope, generation: u64) -> Result<Self, RecoveryError> {
        if !scope.is_valid() {
            return Err(RecoveryError::InvalidScope);
        }
        if generation == 0 {
            return Err(RecoveryError::InvalidGeneration);
        }
        Ok(Self {
            scope,
            generation,
            slots: [EMPTY_SLOT; RECOVERY_MAX_OBLIGATIONS],
            len: 0,
            next_attempt: 1,
        })
    }

    pub const fn scope(&self) -> RecoveryScope {
        self.scope
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Advance the ledger to a strictly newer authority generation. Old
    /// tokens become `Stale`; old-generation keys also become `Stale` for
    /// state changes until the current-generation owner explicitly re-binds
    /// each one with [`Self::rebind_after_restart`]. Old obligations stay
    /// stored and are still enumerated by an authorized query (they must
    /// remain visible until an owner resolves them). A previous re-bind and
    /// its generation-bound [`OwnerProofRef`] are invalidated by the next
    /// advance.
    pub fn advance_generation(&mut self, next: u64) -> Result<(), RecoveryError> {
        if next == 0 {
            return Err(RecoveryError::InvalidGeneration);
        }
        if next <= self.generation {
            return Err(RecoveryError::Stale);
        }
        self.generation = next;
        Ok(())
    }

    /// Re-bind one pre-restart obligation to the current generation.
    ///
    /// After [`Self::advance_generation`], old-generation keys are `Stale`
    /// for every state change. The authorized current-generation token of
    /// the same owner may call this method with a non-zero [`OwnerProofRef`]
    /// to re-adopt one old key at the current generation. The proof must
    /// carry the current ledger generation: a proof from an earlier
    /// generation is `Stale`, so an old-generation token or proof never
    /// gains authority by this call. The proof is recorded only as an
    /// opaque reference; this model cannot verify the referenced
    /// authority/fencing evidence.
    ///
    /// The re-bind does not change the original key or obligation state, does
    /// not attach a stop proof, and does not issue an attempt:
    /// [`Self::coordinate`] still returns
    /// [`CoordinateOutcome::BlockedNoStopProof`] until a non-zero key-bound
    /// [`StopProofRef`] is attached. A re-bind is valid only for the ledger
    /// generation that recorded it; the next [`Self::advance_generation`]
    /// makes it `Stale` again. Repeating the call with the same proof at the
    /// same generation is idempotent, a different proof is a conflict, and an
    /// obligation already at the current generation is a conflict.
    pub fn rebind_after_restart(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
        new_owner_proof: OwnerProofRef,
    ) -> Result<(), RecoveryError> {
        self.authorize(token)?;
        let index = self
            .find_index(key)
            .ok_or(RecoveryError::UnknownObligation)?;
        let slot = &mut self.slots[index];
        if slot.original.owner != token.owner {
            return Err(RecoveryError::Unauthorized);
        }
        if new_owner_proof.proof_ref == 0 || new_owner_proof.generation == 0 {
            return Err(RecoveryError::InvalidProof);
        }
        if new_owner_proof.generation != self.generation {
            return Err(RecoveryError::Stale);
        }
        if slot.original.generation == self.generation {
            return Err(RecoveryError::Conflict);
        }
        if slot.rebound_generation == self.generation {
            return if slot.rebind_proof == Some(new_owner_proof) {
                Ok(())
            } else {
                Err(RecoveryError::Conflict)
            };
        }
        slot.rebound_generation = self.generation;
        slot.rebind_proof = Some(new_owner_proof);
        Ok(())
    }

    /// Admit one original obligation record. A `Resolved` state label is
    /// refused: only [`Self::settle_by_owner`] with an owner settlement
    /// reference may create a terminal state.
    pub fn admit(&mut self, obligation: OriginalObligation) -> Result<(), RecoveryError> {
        if !obligation.is_valid() {
            return Err(RecoveryError::InvalidObligation);
        }
        if obligation.generation != self.generation {
            return Err(RecoveryError::Stale);
        }
        if obligation.state == ObligationState::Resolved {
            return Err(RecoveryError::InvalidObligation);
        }
        if obligation
            .stop_proof
            .is_some_and(|proof| proof.proof_ref == 0)
        {
            return Err(RecoveryError::InvalidProof);
        }
        let key = obligation.key();
        if self.find_index(key).is_some() {
            return Err(RecoveryError::DuplicateKey);
        }
        if self.len == RECOVERY_MAX_OBLIGATIONS {
            return Err(RecoveryError::Capacity);
        }
        self.slots[self.len] = Slot {
            original: obligation,
            settlement_ref: 0,
            attempts: [EMPTY_ATTEMPT; RECOVERY_MAX_ATTEMPTS],
            attempt_count: 0,
            rebound_generation: 0,
            rebind_proof: None,
        };
        self.len += 1;
        Ok(())
    }

    /// Attach a key-bound owner stop proof reference. The proof must be
    /// non-zero and is append-only: the same reference is idempotent and a
    /// different reference is a conflict. The obligation remains in its
    /// current state; stop evidence is not terminal settlement.
    pub fn attach_stop_proof(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
        proof: StopProofRef,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        if proof.proof_ref == 0 {
            return Err(RecoveryError::InvalidProof);
        }
        let slot = &mut self.slots[index];
        if slot.original.state == ObligationState::Resolved {
            return Err(RecoveryError::Conflict);
        }
        match slot.original.stop_proof {
            None => {
                slot.original.stop_proof = Some(proof);
                Ok(())
            }
            Some(existing) if existing == proof => Ok(()),
            Some(_) => Err(RecoveryError::Conflict),
        }
    }

    /// Record that the owner's outcome is UNKNOWN. This never clears the
    /// obligation and never removes it from the ledger.
    pub fn record_owner_unknown(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        let slot = &mut self.slots[index];
        if slot.original.state == ObligationState::Resolved {
            return Err(RecoveryError::Conflict);
        }
        slot.original.state = ObligationState::Unknown;
        Ok(())
    }

    /// Move an unfinished obligation to UNRESOLVED (for example after a
    /// deadline with no terminal proof). It is never removed or hidden.
    pub fn mark_unresolved(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        let slot = &mut self.slots[index];
        if slot.original.state == ObligationState::Resolved {
            return Err(RecoveryError::Conflict);
        }
        slot.original.state = ObligationState::Unresolved;
        Ok(())
    }

    /// Apply an owner settlement reference. A non-zero opaque reference is
    /// required. Repeating the same reference is idempotent; a different one
    /// for an already resolved obligation is a conflict.
    pub fn settle_by_owner(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
        settlement_ref: u64,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        if settlement_ref == 0 {
            return Err(RecoveryError::InvalidProof);
        }
        let slot = &mut self.slots[index];
        if slot.original.state == ObligationState::Resolved {
            return if slot.settlement_ref == settlement_ref {
                Ok(())
            } else {
                Err(RecoveryError::Conflict)
            };
        }
        slot.settlement_ref = settlement_ref;
        slot.original.state = ObligationState::Resolved;
        Ok(())
    }

    /// Candidate `F14.RecoveryCoordinate`: given the authorized scope/owner
    /// and a set of **original** obligation keys, return the recovery
    /// decision for each key.
    ///
    /// The decision is derived solely from the stored original obligations
    /// and their key-bound stop proofs. It never reads a caller-supplied
    /// label, state or boolean. Without a stop proof the outcome is
    /// [`CoordinateOutcome::BlockedNoStopProof`]: no attempt is minted and
    /// [`CoordinateOutcome::may_take_over_write`] is false. With a proof:
    /// * an already owner-resolved obligation yields `AlreadyResolved`;
    /// * a retry with a previously used `retry_key` returns the same attempt
    ///   (`AttemptReused`) and its current state;
    /// * a fresh `retry_key` mints a new ledger-wide attempt number for the
    ///   same original request key, up to [`RECOVERY_MAX_ATTEMPTS`].
    ///
    /// The key set is validated completely before any change, so an invalid
    /// or unauthorized key cannot partially issue attempts.
    pub fn coordinate(
        &mut self,
        token: &RecoveryToken,
        retry_key: u64,
        keys: &[ObligationKey],
    ) -> Result<RecoverySummary, RecoveryError> {
        self.authorize(token)?;
        if retry_key == 0 {
            return Err(RecoveryError::InvalidRetryKey);
        }
        if keys.is_empty() {
            return Err(RecoveryError::InvalidObligation);
        }
        if keys.len() > RECOVERY_MAX_OBLIGATIONS {
            return Err(RecoveryError::Capacity);
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(RecoveryError::DuplicateKey);
            }
            let slot_index = self
                .find_index(*key)
                .ok_or(RecoveryError::UnknownObligation)?;
            let slot = &self.slots[slot_index];
            if slot.original.owner != token.owner {
                return Err(RecoveryError::Unauthorized);
            }
            if !slot.is_bound_to(self.generation) {
                return Err(RecoveryError::Stale);
            }
        }

        let mut entries = [EMPTY_ENTRY; RECOVERY_MAX_OBLIGATIONS];
        for (position, key) in keys.iter().enumerate() {
            let slot_index = self.find_index(*key).expect("validated key set");
            let outcome = self.coordinate_one(slot_index, retry_key)?;
            entries[position] = CoordinateEntry { key: *key, outcome };
        }
        Ok(RecoverySummary {
            retry_key,
            entries,
            len: keys.len(),
        })
    }

    fn coordinate_one(
        &mut self,
        slot_index: usize,
        retry_key: u64,
    ) -> Result<CoordinateOutcome, RecoveryError> {
        let slot = &mut self.slots[slot_index];
        if slot.original.state == ObligationState::Resolved {
            return Ok(CoordinateOutcome::AlreadyResolved);
        }
        if slot.original.stop_proof.is_none() {
            return Ok(CoordinateOutcome::BlockedNoStopProof);
        }
        for attempt in &slot.attempts[..slot.attempt_count as usize] {
            if attempt.retry_key == retry_key {
                return Ok(CoordinateOutcome::AttemptReused {
                    attempt: attempt.number,
                    state: attempt.state,
                });
            }
        }
        if slot.attempt_count as usize == RECOVERY_MAX_ATTEMPTS {
            return Ok(CoordinateOutcome::RetryLimit);
        }
        let number = self.next_attempt;
        if number == 0 {
            return Err(RecoveryError::Capacity);
        }
        self.next_attempt = number.checked_add(1).ok_or(RecoveryError::Capacity)?;
        let position = slot.attempt_count as usize;
        slot.attempts[position] = RecoveryAttempt {
            number,
            retry_key,
            state: AttemptState::Issued,
        };
        slot.attempt_count += 1;
        Ok(CoordinateOutcome::AttemptIssued { attempt: number })
    }

    /// Record that one recovery attempt failed. This changes only the
    /// attempt state: the obligation keeps its original state and remains in
    /// the inventory. Repeating the same failure is idempotent.
    pub fn record_attempt_failed(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
        attempt: u32,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        let slot = &mut self.slots[index];
        let position = slot
            .attempt_position(attempt)
            .ok_or(RecoveryError::UnknownAttempt)?;
        match slot.attempts[position].state {
            AttemptState::Issued => {
                slot.attempts[position].state = AttemptState::Failed;
                Ok(())
            }
            AttemptState::Failed => Ok(()),
            AttemptState::TimedOut => Err(RecoveryError::Conflict),
        }
    }

    /// Record that one recovery attempt timed out. It changes only the
    /// attempt to `TimedOut`; a `Pending` obligation becomes `Unresolved`.
    /// An `Unknown` or already `Unresolved` obligation keeps that state, and
    /// nothing is deleted. Repeating the timeout is idempotent.
    pub fn record_attempt_timed_out(
        &mut self,
        token: &RecoveryToken,
        key: ObligationKey,
        attempt: u32,
    ) -> Result<(), RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        let slot = &mut self.slots[index];
        let position = slot
            .attempt_position(attempt)
            .ok_or(RecoveryError::UnknownAttempt)?;
        match slot.attempts[position].state {
            AttemptState::Issued => {
                slot.attempts[position].state = AttemptState::TimedOut;
            }
            AttemptState::TimedOut => {}
            AttemptState::Failed => return Err(RecoveryError::Conflict),
        }
        if slot.original.state == ObligationState::Pending {
            slot.original.state = ObligationState::Unresolved;
        }
        Ok(())
    }

    /// Read the recovery attempts recorded for one original obligation.
    pub fn attempts(
        &self,
        token: &RecoveryToken,
        key: ObligationKey,
    ) -> Result<&[RecoveryAttempt], RecoveryError> {
        let index = self.authorized_slot_index(token, key)?;
        let slot = &self.slots[index];
        Ok(&slot.attempts[..slot.attempt_count as usize])
    }

    /// Candidate `F14.ObligationQuery`: bounded, cursor-paged read of the
    /// authorized owner's obligations in this ledger's scope.
    ///
    /// The token authorizes exactly one scope and owner, and the request must
    /// match it. A query for another scope or owner is rejected; records of
    /// another owner are never returned. `total()` and `unfinished()` count
    /// only this authorized owner and cover the whole set, not one page, so
    /// unfinished obligations are always visible. The cursor is bound to the
    /// scope/owner that obtained it.
    pub fn query(
        &self,
        token: &RecoveryToken,
        request: &ObligationQuery,
    ) -> Result<ObligationQueryResult, RecoveryError> {
        self.authorize(token)?;
        if !request.scope.is_valid() {
            return Err(RecoveryError::InvalidScope);
        }
        if request.owner == 0 || request.owner != token.owner {
            return Err(RecoveryError::Unauthorized);
        }
        if request.scope != self.scope || request.scope != token.scope {
            return Err(RecoveryError::Unauthorized);
        }
        if request.limit == 0 {
            return Err(RecoveryError::InvalidLimit);
        }
        if request.limit > RECOVERY_QUERY_LIMIT_MAX {
            return Err(RecoveryError::LimitTooLarge);
        }

        let after = match request.cursor {
            None => 0,
            Some(cursor) => {
                if cursor.scope != request.scope
                    || cursor.owner != request.owner
                    || cursor.after_ordinal > self.len as u64
                {
                    return Err(RecoveryError::InvalidCursor);
                }
                cursor.after_ordinal
            }
        };

        let mut records = [EMPTY_VIEW; RECOVERY_QUERY_LIMIT_MAX];
        let mut count = 0usize;
        let mut total = 0usize;
        let mut unfinished = 0usize;
        let mut more = false;
        let mut last_ordinal = 0u64;
        for (index, slot) in self.slots[..self.len].iter().enumerate() {
            if slot.original.owner != request.owner {
                continue;
            }
            total += 1;
            if slot.original.state.is_unfinished() {
                unfinished += 1;
            }
            let ordinal = index as u64 + 1;
            if ordinal <= after {
                continue;
            }
            if count < request.limit {
                records[count] = ObligationView {
                    key: slot.original.key(),
                    state: slot.original.state,
                    stop_proof: slot.original.stop_proof,
                };
                count += 1;
                last_ordinal = ordinal;
            } else {
                more = true;
            }
        }

        let next_cursor = if more {
            Some(ObligationCursor {
                scope: request.scope,
                owner: request.owner,
                after_ordinal: last_ordinal,
            })
        } else {
            None
        };
        Ok(ObligationQueryResult {
            records,
            len: count,
            next_cursor,
            total,
            unfinished,
        })
    }

    fn authorize(&self, token: &RecoveryToken) -> Result<(), RecoveryError> {
        if !token.is_valid() {
            return Err(RecoveryError::Unauthorized);
        }
        if token.scope != self.scope {
            return Err(RecoveryError::Unauthorized);
        }
        if token.generation != self.generation {
            return Err(RecoveryError::Stale);
        }
        Ok(())
    }

    fn authorized_slot_index(
        &self,
        token: &RecoveryToken,
        key: ObligationKey,
    ) -> Result<usize, RecoveryError> {
        self.authorize(token)?;
        let index = self
            .find_index(key)
            .ok_or(RecoveryError::UnknownObligation)?;
        let slot = &self.slots[index];
        if slot.original.owner != token.owner {
            return Err(RecoveryError::Unauthorized);
        }
        if !slot.is_bound_to(self.generation) {
            return Err(RecoveryError::Stale);
        }
        Ok(index)
    }

    fn find_index(&self, key: ObligationKey) -> Option<usize> {
        self.slots[..self.len]
            .iter()
            .position(|slot| slot.original.key() == key)
    }
}

impl Slot {
    /// Whether this slot is addressable by a current-generation token: it
    /// was admitted at that generation or explicitly re-bound to it after a
    /// restart. A later generation change invalidates the re-bind.
    fn is_bound_to(&self, generation: u64) -> bool {
        self.original.generation == generation || self.rebound_generation == generation
    }

    fn attempt_position(&self, attempt: u32) -> Option<usize> {
        self.attempts[..self.attempt_count as usize]
            .iter()
            .position(|record| record.number == attempt)
    }
}
