//! F13 creation authorization and audit projection helpers.
//!
//! The signed task-query leaf owner keeps one protected [`AuditRecord`]
//! per grant for revocation and checks [`AuditRecord::project_for`] on
//! replay. Its records live in the boot roster, independently of the
//! candidate [`CriticalAudit`] ring. No rights or wire format change.
//! The design remains Proposed and F13 stays NOT_RUN.
//!
//! Modelled invariants:
//!
//! * Creation is authorized by a trusted per-object-type
//!   [`ObjectCreationPolicy`]. `required_source_rights` is a mask in the
//!   source object's type vocabulary and `allowed_initial_rights` is a mask
//!   in the target type's vocabulary; the two are never intersected across
//!   types. Initial rights must be a non-empty subset of the target type's
//!   allowed set, and the creation source must hold its own type's required
//!   creation rights. An unknown target type fails closed.
//! * The child scope stays inside the source scope: same domain, subset of
//!   the resource-class mask, and no larger object-count bound.
//! * Authorization is idempotent for the pair (request key, request digest):
//!   replay returns the same ticket and consumes no additional creation
//!   slot. The same key with a different digest is a conflict. An exhausted
//!   creation quota returns an error without a ticket.
//! * [`CreationTicket`] is a preparation value, not a grant. It records the
//!   source identity/type and the source revocation watermark observed at
//!   authorization; [`validate_creation_ticket`] rechecks that binding and
//!   the current policy, so a moved source watermark refuses the old ticket.
//! * [`CriticalAudit::reserve`] reserves capacity before an audited action.
//!   New sensitive actions can use only the new-action pool; when it is full
//!   they are refused. Completion, revocation and restore draw from an
//!   independent protected reserve and keep working while that pool is full.
//! * [`audit_projection`] is read-only, matches the observer's actor and
//!   scope exactly, returns at most the requested bound (capped by
//!   [`AUDIT_PROJECTION_MAX`]) and only allow-listed, redacted fields. The
//!   protected raw detail never appears in an [`AuditFact`], and there is no
//!   observer API that can reserve, append or otherwise mutate critical
//!   audit.
//!
//! Not modelled (still open): authenticated identity and provenance of the
//! caller/policy, current ACL and management rules, the protected mutable
//! ticket table and its atomicity, cross-CPU linearization, F12 capacity
//! accounting, durable protected audit storage and its own capacity,
//! RecoveryProof fallback when even the protected reserve is exhausted,
//! ordinary sampled telemetry, actual object creation/isolation installation,
//! and the final real gate check. This pure model cannot prove that a caller
//! uses it, or that an allow decision and its irreversible effect are one
//! atomic step.

use super::Error;
use crate::control_plane::Identity;

/// Schema version of this source-level candidate model.
pub const CAP_CREATION_AUDIT_MODEL_VERSION: u16 = 1;

/// Maximum number of live creation tickets in the candidate ledger.
pub const MAX_CREATION_TICKETS: usize = 8;

/// Critical-audit slots usable by a new audited sensitive action.
pub const AUDIT_NEW_CAPACITY: usize = 4;

/// Critical-audit slots held independently for completion/revocation/restore.
pub const AUDIT_PROTECTED_RESERVE: usize = 3;

/// Upper bound of facts in one [`AuditProjection`].
pub const AUDIT_PROJECTION_MAX: usize = 4;

/// Candidate authorization scope for creating a child object.
///
/// These fields are candidate model values, not a wire schema. A child scope
/// must be contained by its source scope; [`CreationScope::contains`] is the
/// only containment rule the model applies (same domain, no new resource
/// classes, no larger object bound).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationScope {
    /// Authorization domain. A child can never move to another domain.
    pub domain: u64,
    /// Bit set of resource classes that remain in scope.
    pub resources: u64,
    /// Inclusive upper bound of objects this scope may hold or create.
    pub max_objects: u32,
}

impl CreationScope {
    /// A usable creation-source scope has a domain, at least one resource
    /// class and a non-zero object bound. A child may be an empty sub-scope;
    /// containment still rejects every expansion.
    pub const fn valid(self) -> bool {
        self.domain != 0 && self.resources != 0 && self.max_objects != 0
    }

    /// True when `child` is the same or narrower than `self`.
    pub const fn contains(self, child: Self) -> bool {
        self.domain == child.domain
            && child.resources & !self.resources == 0
            && child.max_objects <= self.max_objects
    }
}

/// Trusted policy for initial authorization of one object type.
///
/// The two rights masks intentionally live in different type vocabularies.
/// They must never be bitwise-intersected with each other: the source's own
/// `required_source_rights` authorize creation, and the target's
/// `allowed_initial_rights` cap the new object's initial rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectCreationPolicy {
    /// Target object type this policy governs, matched exactly.
    pub object_type: u16,
    /// Maximum initial rights mask in the target object's own vocabulary.
    pub allowed_initial_rights: u64,
    /// Type that is allowed to act as the creation source for this target.
    pub source_object_type: u16,
    /// Creation-authority mask required on the source, in the source type's
    /// own vocabulary.
    pub required_source_rights: u64,
}

impl ObjectCreationPolicy {
    /// Structural validity of a trusted policy value. Authenticity and
    /// current ACL/management-rule approval are not established here.
    pub const fn valid(self) -> bool {
        self.object_type != 0
            && self.allowed_initial_rights != 0
            && self.source_object_type != 0
            && self.required_source_rights != 0
    }
}

/// Candidate creation source, including its typed rights and revocation
/// watermark. Identity/rights/provenance are caller-supplied model inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationSource {
    pub object: Identity,
    pub object_type: u16,
    /// Rights the source currently holds in its own object type's vocabulary.
    pub rights: u64,
    /// Scope of the source's authority; the child scope must be contained.
    pub scope: CreationScope,
    /// Current revocation watermark of the source's capability family (for
    /// example `RootRevocation::generation`). The model never mints it.
    pub revocation_generation: u64,
}

impl CreationSource {
    /// Structural validity only; no authority is implied by this predicate.
    pub const fn is_well_formed(self) -> bool {
        self.object.valid()
            && self.object_type != 0
            && self.scope.valid()
            && self.revocation_generation != 0
    }
}

/// One request to prepare initial authorization for a new object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationRequest {
    /// Request identity used for idempotency.
    pub request_key: u64,
    /// Caller-supplied fingerprint of the whole request. Same key + same
    /// digest replays; same key + different digest conflicts. This model does
    /// not recompute the digest.
    pub request_digest: u64,
    pub source: CreationSource,
    /// Fresh object identity requested for the new object.
    pub object: Identity,
    pub object_type: u16,
    /// Initial rights requested in the target object type's vocabulary.
    pub initial_rights: u64,
    /// Requested child scope; must be contained by `source.scope`.
    pub scope: CreationScope,
}

impl CreationRequest {
    /// Structural well-formedness. Policy rights, type match, scope
    /// containment and quota are checked separately by [`authorize_creation`].
    pub const fn is_well_formed(&self) -> bool {
        self.request_key != 0
            && self.request_digest != 0
            && self.object.valid()
            && (self.object.id != self.source.object.id
                || self.object.generation != self.source.object.generation)
            && self.source.is_well_formed()
    }
}

/// Why a candidate creation authorization was refused.
///
/// Richer than [`Error`] so negative vectors can assert the exact cause;
/// [`CreationDenial::as_error`] is a convenience mapping, not a wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreationDenial {
    InvalidRequest,
    InvalidPolicy,
    UnknownObjectType,
    SourceTypeMismatch,
    SourceRightsNotHeld,
    RightsNotAllowedForType,
    ScopeEscalation,
    IdempotencyConflict,
    CreationQuotaExhausted,
    SourceBindingMismatch,
    SourceStale,
}

impl CreationDenial {
    /// Host-side mapping to the existing `security::Error` values.
    pub const fn as_error(self) -> Error {
        use CreationDenial::*;
        match self {
            InvalidRequest | InvalidPolicy | UnknownObjectType => Error::Invalid,
            SourceTypeMismatch
            | SourceRightsNotHeld
            | RightsNotAllowedForType
            | ScopeEscalation
            | SourceBindingMismatch => Error::Unauthorized,
            IdempotencyConflict => Error::Conflict,
            CreationQuotaExhausted => Error::Exhausted,
            SourceStale => Error::Stale,
        }
    }
}

/// Prepared initial authorization for one new object.
///
/// This is deliberately not a capability record or a reusable admission
/// token. It carries the creation-source binding and the initial scope,
/// rights and object type; the real gate still has to install isolation and
/// make the actual creation decision. A ticket value can be copied by the
/// caller: authenticity/protected storage are not modelled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationTicket {
    pub request_key: u64,
    pub request_digest: u64,
    pub object: Identity,
    pub object_type: u16,
    pub initial_rights: u64,
    pub scope: CreationScope,
    pub source: Identity,
    pub source_object_type: u16,
    pub source_revocation_generation: u64,
}

/// Fixed-size candidate ledger of authorized creation tickets.
///
/// The quota is a count of successful authorizations. An idempotent replay
/// returns the stored ticket without consuming another slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreationLedger {
    quota: usize,
    tickets: [Option<CreationTicket>; MAX_CREATION_TICKETS],
    used: usize,
}

impl CreationLedger {
    /// Create a ledger with `quota` successful authorization slots. The
    /// quota is clamped to the fixed candidate table size.
    pub const fn new(quota: usize) -> Self {
        let quota = if quota < MAX_CREATION_TICKETS {
            quota
        } else {
            MAX_CREATION_TICKETS
        };
        Self {
            quota,
            tickets: [None; MAX_CREATION_TICKETS],
            used: 0,
        }
    }

    pub const fn quota(&self) -> usize {
        self.quota
    }

    pub const fn len(&self) -> usize {
        self.used
    }

    pub const fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub const fn remaining(&self) -> usize {
        self.quota - self.used
    }

    /// The stored ticket for a request key, if any.
    pub fn ticket(&self, request_key: u64) -> Option<&CreationTicket> {
        let mut index = 0;
        while index < self.used {
            if let Some(ticket) = &self.tickets[index] {
                if ticket.request_key == request_key {
                    return Some(ticket);
                }
            }
            index += 1;
        }
        None
    }

    /// Successful tickets in insertion order.
    pub fn tickets(&self) -> impl Iterator<Item = &CreationTicket> {
        self.tickets[..self.used].iter().flatten()
    }
}

fn check_policy_fields(
    source: &CreationSource,
    object_type: u16,
    initial_rights: u64,
    scope: CreationScope,
    policy: &ObjectCreationPolicy,
) -> Result<(), CreationDenial> {
    if object_type != policy.object_type {
        return Err(CreationDenial::InvalidPolicy);
    }
    if source.object_type != policy.source_object_type {
        return Err(CreationDenial::SourceTypeMismatch);
    }
    // Source-type vocabulary: the creation authority of the source.
    if source.rights & policy.required_source_rights != policy.required_source_rights {
        return Err(CreationDenial::SourceRightsNotHeld);
    }
    // Target-type vocabulary: the new object's allowed initial rights.
    // Deliberately no `source.rights & initial_rights` intersection here.
    if initial_rights == 0 || initial_rights & !policy.allowed_initial_rights != 0 {
        return Err(CreationDenial::RightsNotAllowedForType);
    }
    if !source.scope.contains(scope) {
        return Err(CreationDenial::ScopeEscalation);
    }
    Ok(())
}

/// `F13.AuthorizeCreation` candidate: prepare initial authorization for a new
/// object under the trusted per-type policy and the creation ledger.
///
/// This function changes only candidate ledger state. It does not create an
/// object, install isolation, issue a capability or write an audit record.
/// Replaying an already accepted request returns the stored ticket without
/// rechecking the source's current watermark; a caller must still run
/// [`validate_creation_ticket`] at the gate.
pub fn authorize_creation(
    request: &CreationRequest,
    policies: &[ObjectCreationPolicy],
    ledger: &mut CreationLedger,
) -> Result<CreationTicket, CreationDenial> {
    if !request.is_well_formed() {
        return Err(CreationDenial::InvalidRequest);
    }
    if let Some(existing) = ledger.ticket(request.request_key) {
        if existing.request_digest == request.request_digest {
            return Ok(*existing);
        }
        return Err(CreationDenial::IdempotencyConflict);
    }
    let Some(policy) = policies
        .iter()
        .find(|policy| policy.object_type == request.object_type)
    else {
        return Err(CreationDenial::UnknownObjectType);
    };
    if !policy.valid() {
        return Err(CreationDenial::InvalidPolicy);
    }
    check_policy_fields(
        &request.source,
        request.object_type,
        request.initial_rights,
        request.scope,
        policy,
    )?;
    if ledger.used >= ledger.quota {
        return Err(CreationDenial::CreationQuotaExhausted);
    }
    let ticket = CreationTicket {
        request_key: request.request_key,
        request_digest: request.request_digest,
        object: request.object,
        object_type: request.object_type,
        initial_rights: request.initial_rights,
        scope: request.scope,
        source: request.source.object,
        source_object_type: request.source.object_type,
        source_revocation_generation: request.source.revocation_generation,
    };
    ledger.tickets[ledger.used] = Some(ticket);
    ledger.used += 1;
    Ok(ticket)
}

/// Recheck a previously prepared ticket against the current creation source
/// and its policy. This binds the ticket to the creation source and its
/// revocation watermark; a stale watermark refuses the ticket.
///
/// This model does not call it and still cannot make the final admission and
/// the object creation atomic at a real gate.
pub fn validate_creation_ticket(
    ticket: &CreationTicket,
    source: &CreationSource,
    policy: &ObjectCreationPolicy,
) -> Result<(), CreationDenial> {
    if ticket.request_key == 0
        || ticket.request_digest == 0
        || !ticket.object.valid()
        || ticket.object == ticket.source
        || !ticket.source.valid()
        || ticket.source_revocation_generation == 0
        || !source.is_well_formed()
    {
        return Err(CreationDenial::InvalidRequest);
    }
    if !policy.valid() || policy.object_type != ticket.object_type {
        return Err(CreationDenial::InvalidPolicy);
    }
    if ticket.source != source.object || ticket.source_object_type != source.object_type {
        return Err(CreationDenial::SourceBindingMismatch);
    }
    if ticket.source_revocation_generation != source.revocation_generation {
        return Err(CreationDenial::SourceStale);
    }
    check_policy_fields(
        source,
        ticket.object_type,
        ticket.initial_rights,
        ticket.scope,
        policy,
    )
}

/// Actual audit decision recorded by the protected owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDecision {
    Allow,
    Deny,
}

/// Bounded result class of a recorded decision or continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditResult {
    Accepted,
    Denied,
    Completed,
    Revoked,
    Restored,
}

/// Retention class carried by a critical record. Only `Critical` records can
/// enter this protected ring; ordinary sampled telemetry is not modelled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionClass {
    Critical,
    Ordinary,
}

/// Audit scope used for the exact-match projection filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditScope {
    pub domain: u64,
    pub scope_id: u64,
}

impl AuditScope {
    pub const fn valid(self) -> bool {
        self.domain != 0
    }
}

/// Raw protected detail kept out of every projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditDetail {
    /// Candidate stand-in for secret or raw sensitive content. It is never
    /// copied into [`AuditFact`].
    pub raw_payload: u64,
}

/// One critical-audit record owned by the protected audit area.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub event_id: u64,
    pub actor: Identity,
    pub object: Identity,
    pub scope: AuditScope,
    pub epoch: u64,
    pub decision: AuditDecision,
    pub result: AuditResult,
    pub retention: RetentionClass,
    /// Never projected; see [`AuditDetail`].
    pub detail: AuditDetail,
}

impl AuditRecord {
    /// Only a structurally valid critical record can be committed.
    pub const fn is_well_formed(&self) -> bool {
        self.event_id != 0
            && self.actor.valid()
            && self.object.valid()
            && self.scope.valid()
            && self.epoch != 0
            && matches!(self.retention, RetentionClass::Critical)
    }

    /// Project a record held in either the audit ring or a dedicated
    /// owner slot. The caller supplies an already authorized observer.
    pub fn project_for(&self, observer: &AuditObserver) -> Option<AuditFact> {
        if !self.is_well_formed() || self.actor != observer.actor || self.scope != observer.scope {
            return None;
        }
        Some(AuditFact {
            event_id: self.event_id,
            actor: self.actor,
            object: self.object,
            scope: self.scope,
            epoch: self.epoch,
            decision: self.decision,
            result: self.result,
            retention: self.retention,
        })
    }
}

/// Allow-listed fact returned by [`audit_projection`]. It has no field for
/// [`AuditDetail`], so raw secrets cannot cross this boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditFact {
    pub event_id: u64,
    pub actor: Identity,
    pub object: Identity,
    pub scope: AuditScope,
    pub epoch: u64,
    pub decision: AuditDecision,
    pub result: AuditResult,
    pub retention: RetentionClass,
}

/// Authorized observation identity and its only allowed scope.
///
/// This is an observation input, not a capability record and not a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditObserver {
    pub actor: Identity,
    pub scope: AuditScope,
}

const EMPTY_FACT: AuditFact = AuditFact {
    event_id: 0,
    actor: Identity {
        id: 0,
        generation: 0,
    },
    object: Identity {
        id: 0,
        generation: 0,
    },
    scope: AuditScope {
        domain: 0,
        scope_id: 0,
    },
    epoch: 0,
    decision: AuditDecision::Deny,
    result: AuditResult::Denied,
    retention: RetentionClass::Critical,
};

/// Bounded, redacted result of `F13.AuditProjection`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditProjection {
    facts: [AuditFact; AUDIT_PROJECTION_MAX],
    len: usize,
}

impl AuditProjection {
    const EMPTY: Self = Self {
        facts: [EMPTY_FACT; AUDIT_PROJECTION_MAX],
        len: 0,
    };

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The projected facts, in critical-slot order.
    pub fn facts(&self) -> &[AuditFact] {
        &self.facts[..self.len]
    }
}

/// Capacity class of an audited action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditAction {
    /// A new audited sensitive action. It may only use the new-action pool.
    NewSensitiveAction,
    /// Completion of already accepted work.
    Completion,
    /// Revocation/containment of already accepted work.
    Revocation,
    /// Restore of protected state.
    Restore,
}

/// Why an audit reservation, commit or projection was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDenial {
    InvalidRequest,
    InvalidObserver,
    InvalidRecord,
    InvalidReservation,
    CriticalAuditFull,
    ProtectedReserveExhausted,
}

impl AuditDenial {
    /// Host-side mapping to the existing `security::Error` values.
    pub const fn as_error(self) -> Error {
        use AuditDenial::*;
        match self {
            InvalidRequest | InvalidObserver | InvalidRecord | InvalidReservation => Error::Invalid,
            CriticalAuditFull => Error::Capacity,
            ProtectedReserveExhausted => Error::Exhausted,
        }
    }
}

/// Opaque reservation for one critical-audit slot. It can only be created by
/// [`CriticalAudit::reserve`] and consumed by [`CriticalAudit::commit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditReservation {
    action: AuditAction,
    index: usize,
}

/// Candidate protected critical-audit area with a new-action pool and an
/// independent completion/revocation/restore reserve.
///
/// `reserve` consumes capacity before the sensitive action proceeds; only a
/// later `commit` stores the record. Slots stay consumed if a reservation is
/// dropped or its commit is refused (fail-closed). New sensitive actions can
/// never draw from the protected reserve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CriticalAudit {
    new_slots: [Option<AuditRecord>; AUDIT_NEW_CAPACITY],
    new_used: usize,
    protected_slots: [Option<AuditRecord>; AUDIT_PROTECTED_RESERVE],
    protected_used: usize,
}

impl CriticalAudit {
    pub const fn new() -> Self {
        Self {
            new_slots: [None; AUDIT_NEW_CAPACITY],
            new_used: 0,
            protected_slots: [None; AUDIT_PROTECTED_RESERVE],
            protected_used: 0,
        }
    }

    pub const fn new_action_used(&self) -> usize {
        self.new_used
    }

    pub const fn protected_reserve_used(&self) -> usize {
        self.protected_used
    }

    pub const fn new_action_remaining(&self) -> usize {
        AUDIT_NEW_CAPACITY - self.new_used
    }

    pub const fn protected_reserve_remaining(&self) -> usize {
        AUDIT_PROTECTED_RESERVE - self.protected_used
    }

    /// Reserve the capacity class required by `action` before its effect.
    ///
    /// A full new-action pool returns [`AuditDenial::CriticalAuditFull`].
    /// Completion, revocation and restore use the independent protected
    /// reserve, which new sensitive actions can never consume.
    pub fn reserve(&mut self, action: AuditAction) -> Result<AuditReservation, AuditDenial> {
        match action {
            AuditAction::NewSensitiveAction => {
                if self.new_used >= AUDIT_NEW_CAPACITY {
                    Err(AuditDenial::CriticalAuditFull)
                } else {
                    let index = self.new_used;
                    self.new_used += 1;
                    Ok(AuditReservation { action, index })
                }
            }
            AuditAction::Completion | AuditAction::Revocation | AuditAction::Restore => {
                if self.protected_used >= AUDIT_PROTECTED_RESERVE {
                    Err(AuditDenial::ProtectedReserveExhausted)
                } else {
                    let index = self.protected_used;
                    self.protected_used += 1;
                    Ok(AuditReservation { action, index })
                }
            }
        }
    }

    /// Store the critical record that was reserved. A reused reservation or a
    /// malformed/non-critical record leaves its slot consumed and is refused.
    pub fn commit(
        &mut self,
        reservation: AuditReservation,
        record: AuditRecord,
    ) -> Result<(), AuditDenial> {
        if !record.is_well_formed() {
            return Err(AuditDenial::InvalidRecord);
        }
        let slot = match reservation.action {
            AuditAction::NewSensitiveAction => self.new_slots.get_mut(reservation.index),
            AuditAction::Completion | AuditAction::Revocation | AuditAction::Restore => {
                self.protected_slots.get_mut(reservation.index)
            }
        }
        .ok_or(AuditDenial::InvalidReservation)?;
        if slot.is_some() {
            return Err(AuditDenial::InvalidReservation);
        }
        *slot = Some(record);
        Ok(())
    }

    fn records(&self) -> impl Iterator<Item = &AuditRecord> {
        self.new_slots
            .iter()
            .flatten()
            .chain(self.protected_slots.iter().flatten())
    }
}

/// `F13.AuditProjection` candidate: read at most `limit` (and at most
/// [`AUDIT_PROJECTION_MAX`]) redacted facts whose actor and scope exactly
/// match the authorized observer.
///
/// This takes only a shared reference to critical audit: an ordinary
/// observation cannot reserve, append, overwrite or delete a critical record.
/// Supervisor/auditor cross-actor views are not modelled; the observer sees
/// only its own actor's facts inside its own scope.
pub fn audit_projection(
    audit: &CriticalAudit,
    observer: &AuditObserver,
    limit: usize,
) -> Result<AuditProjection, AuditDenial> {
    if !observer.actor.valid() || !observer.scope.valid() {
        return Err(AuditDenial::InvalidObserver);
    }
    let cap = if limit < AUDIT_PROJECTION_MAX {
        limit
    } else {
        AUDIT_PROJECTION_MAX
    };
    let mut projection = AuditProjection::EMPTY;
    if cap == 0 {
        return Ok(projection);
    }
    for record in audit.records() {
        if let Some(fact) = record.project_for(observer) {
            projection.facts[projection.len] = fact;
            projection.len += 1;
            if projection.len == cap {
                break;
            }
        }
    }
    Ok(projection)
}
