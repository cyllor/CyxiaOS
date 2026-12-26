//! Candidate-only F11 observation / advice / finding / outcome pure model
//! (R7.10).
//!
//! This is an unlinked source-level model of one F11 slice:
//! `ObservationRead`, `AdviceSubmit`, `FindingSubmit` and `OutcomeRead`. It has
//! no production caller, no syscall or ABI entry, and is not wired to the real
//! control plane, a model runtime, a scheduler, authorization, timers, a queue
//! or any budget. The R7.10 design remains Proposed/UNBOUND and its runtime
//! evidence remains NOT_RUN. Nothing here proves a gate.
//!
//! The model is deliberately inert:
//!
//! * `observation_read` returns only fields allowed by an exact
//!   role/scope/domain/schema grant, bounded by the request limit. The owner
//!   publishes already-redacted snapshots; a snapshot carries its generation,
//!   half-open window and quality. An unauthorized scope, domain or schema is
//!   rejected before any snapshot lookup, so it cannot reveal whether a
//!   snapshot exists. Unknown quality, a missing/old generation, a different
//!   window and an expired snapshot never become a truth projection.
//! * `submit_advice` accepts only the configured operations role, current
//!   epoch, unexpired deadline and a registered deterministic rule in the same
//!   scope. The only action variant names such a rule; configuration, grant,
//!   capability and scheduler mutations are not representable. An accepted
//!   advice is a candidate row with outcome `Pending`; it is neither a
//!   decision nor an applied effect. The same id and identical content are an
//!   idempotent retry; a changed content conflicts.
//! * `submit_finding` accepts only the configured security role, current
//!   epoch and evidence references from configured trusted sources. It
//!   records only a bounded review request. Severity and score are metadata
//!   and never enter an authority, grant, decision or effect path.
//! * `outcome_read` resolves the original advice id. Pending, accepted (a
//!   decision), applied (a verified effect), rejected, apply-failed and
//!   expired remain distinct. Only the configured actual owner can record a
//!   decision or a verified application; an accepted-but-not-applied advice
//!   is never reported as applied. An optional apply reference can restrict
//!   the read to an already-recorded effect; it cannot create one.
//!
//! Bounded tables return `Capacity` when full (after an exact retry has been
//! recognised), stale epochs/generations return their specific errors, and a
//! deadline is half-open: valid only while `now < expires_ns`.
//!
//! Deliberately not modelled: authentication, real owner/controller epochs,
//! epoch/generation advancement and retirement of already-recorded rows on a
//! rebuild, attachment/mode state, RuleProfile choice policy or TrialPermit
//! gates, independent deterministic decision and publication, queue ordering,
//! process isolation, memory layout, timers, audit encoding and all runtime
//! plumbing. The `MAX_*` constants are model-local bounds, not frozen
//! parameters. `attachment_state_v040` remains a separate attachment/mode
//! slice; this module does not modify it and does not claim to connect to it.

use super::Identity;

/// Schema version of this source-level candidate model (not an ABI).
pub const AI_OBSERVATION_MODEL_VERSION: u16 = 1;

/// Largest half-open observation window this pure model accepts, in nanoseconds.
/// A model-local guard, not a frozen protocol parameter.
pub const MAX_WINDOW_NS: u64 = 1_000_000_000;

/// Model-local bound on fields per snapshot and per read.
pub const MAX_FIELDS: usize = 8;

/// Field ids must fit the 16-bit grant mask (`0..16`).
pub const FIELD_MASK_BITS: u8 = 16;

/// Model-local bound on registered observation grants.
pub const MAX_GRANTS: usize = 8;

/// Model-local bound on published observation snapshots.
pub const MAX_SNAPSHOTS: usize = 8;

/// Model-local bound on registered deterministic rules that advice may name.
pub const MAX_RULES: usize = 8;

/// Model-local bound on trusted evidence sources.
pub const MAX_TRUSTED_SOURCES: usize = 4;

/// Model-local bound on recorded advice candidates.
pub const MAX_ADVICE: usize = 8;

/// Model-local bound on recorded findings.
pub const MAX_FINDINGS: usize = 8;

/// Model-local bound on evidence references carried by one finding.
pub const MAX_EVIDENCE_REFS: usize = 4;

/// Opaque, caller-supplied scope identity. This model does not authenticate it;
/// zero is not a valid id.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ScopeId(u64);

impl ScopeId {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// One of the fifteen baseline domains (D01..D15). Zero and ids above 15 are
/// invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DomainId(u16);

impl DomainId {
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 >= 1 && self.0 <= 15
    }
}

/// The two optional AI roles. Advice belongs to the operations brain and
/// findings to the security brain; the roles never share an identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AiRole {
    Operations,
    Security,
}

/// Why a model operation was refused. These are model-level errors, not wire
/// statuses and not new ABI return codes. No variant grants authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AiError {
    Invalid,
    InvalidScope,
    InvalidDomain,
    InvalidId,
    InvalidWindow,
    InvalidLimit,
    InvalidQuality,
    InvalidEvidence,
    UntrustedEvidence,
    Denied,
    StaleEpoch,
    StaleGeneration,
    Expired,
    Duplicate,
    Conflict,
    Capacity,
    RuleNotAllowed,
    UnknownObservation,
    WindowMismatch,
    UnknownAdvice,
    UnknownApply,
    NotPending,
    NotAccepted,
}

// ---------------------------------------------------------------------------
// ObservationRead
// ---------------------------------------------------------------------------

/// Half-open observation window `[start_ns, end_ns)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationWindow {
    pub start_ns: u64,
    pub end_ns: u64,
}

impl ObservationWindow {
    pub const fn new(start_ns: u64, end_ns: u64) -> Self {
        Self { start_ns, end_ns }
    }

    /// Window length, or `None` when it is empty, reversed or too long.
    pub const fn span_ns(self) -> Option<u64> {
        match self.end_ns.checked_sub(self.start_ns) {
            Some(span) if span > 0 && span <= MAX_WINDOW_NS => Some(span),
            _ => None,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.span_ns().is_some()
    }
}

/// Quality classification of an owner-redacted observation. Only `Unknown` is
/// refused; the model does not choose a quality floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ObservationQuality {
    Unknown,
    Estimated,
    Measured,
}

impl ObservationQuality {
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// An opaque, already-redacted owner field. The model does not inspect or
/// derive authority from its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationField {
    /// Field id, `0..16`; the matching bit in a grant authorizes it.
    pub id: u8,
    pub value: u64,
}

impl ObservationField {
    pub const fn new(id: u8, value: u64) -> Self {
        Self { id, value }
    }

    pub const fn is_valid(self) -> bool {
        self.id < FIELD_MASK_BITS
    }
}

/// A trusted owner's declaration that one AI role may read selected fields of
/// one schema in one scope and domain. This is an observation-only permission;
/// it is not an F13 capability, a grant of action or a scheduler permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationGrant {
    pub role: AiRole,
    pub scope: ScopeId,
    pub domain: DomainId,
    pub schema: u32,
    /// Bit `i` authorizes field id `i`.
    pub allowed_fields: u16,
}

impl ObservationGrant {
    pub const fn is_valid(self) -> bool {
        self.scope.is_valid() && self.domain.is_valid() && self.schema != 0
    }
}

/// One owner-published, already-redacted projection. It is not an owner's
/// live state and the model does not authenticate the publisher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationSnapshot {
    pub scope: ScopeId,
    pub domain: DomainId,
    pub schema: u32,
    pub generation: u64,
    pub window: ObservationWindow,
    pub quality: ObservationQuality,
    /// Monotonic expiry: the snapshot is valid while `now < expires_ns`.
    pub expires_ns: u64,
    /// Bounded list of `Some` fields; the remaining entries are `None`.
    pub fields: [Option<ObservationField>; MAX_FIELDS],
}

impl ObservationSnapshot {
    pub fn field_count(&self) -> usize {
        self.fields.iter().flatten().count()
    }
}

/// The bounded query a role presents: scope, domain, schema, window,
/// generation and a field limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationRequest {
    pub scope: ScopeId,
    pub domain: DomainId,
    pub schema: u32,
    pub generation: u64,
    pub window: ObservationWindow,
    /// Requested field count, `1..=MAX_FIELDS`.
    pub limit: u8,
}

/// What the authorized role receives: only granted fields, plus the snapshot's
/// generation, window and quality. The full internal snapshot is never
/// returned, so ungranted fields cannot leak through this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationRead {
    pub scope: ScopeId,
    pub domain: DomainId,
    pub schema: u32,
    pub generation: u64,
    pub window: ObservationWindow,
    pub quality: ObservationQuality,
    /// Bounded list of `Some` fields; the remaining entries are `None`.
    pub fields: [Option<ObservationField>; MAX_FIELDS],
    /// True when a granted field was omitted because of the request limit.
    pub truncated: bool,
}

impl ObservationRead {
    pub fn field_count(&self) -> usize {
        self.fields.iter().flatten().count()
    }
}

// ---------------------------------------------------------------------------
// AdviceSubmit and OutcomeRead
// ---------------------------------------------------------------------------

/// The only kind of action an advice may name. There is no variant for a
/// configuration write, a grant/capability, a scheduler operation or an
/// executable command, so those cannot be requested through this interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdviceAction {
    /// Ask the owner of an already-registered deterministic rule to consider
    /// a candidate choice. Acceptance here does not run or commit the rule.
    DeterministicRule { rule_id: u32 },
}

/// A caller-trusted registration of one deterministic owner rule. Advice may
/// only name such a rule, in the same scope. This model never registers a
/// rule for an AI role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllowedRule {
    pub id: u32,
    pub scope: ScopeId,
}

impl AllowedRule {
    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.scope.is_valid()
    }
}

/// A candidate submitted by the operations brain. It carries an explicit
/// id, epoch, scope, deadline, evidence reference and the only allowed action
/// kind (one deterministic rule). It carries no configuration or grant data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdviceSubmit {
    pub id: u64,
    pub epoch: u64,
    pub scope: ScopeId,
    /// Valid only while `now < expires_ns`.
    pub expires_ns: u64,
    pub evidence_ref: u64,
    pub action: AdviceAction,
}

/// The result of an advice submission. Neither variant is a decision or an
/// applied effect; both leave the candidate in outcome state `Pending`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdviceAcceptance {
    /// A new candidate row was recorded.
    Recorded,
    /// The same id and the same complete content were submitted again; the
    /// original row is returned and no new row was consumed.
    ExactRetry,
}

/// Why an actual owner refused an advice or why an accepted apply failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutcomeReason {
    NotSelected,
    RuleNotAllowed,
    Budget,
    ExecutionFailed,
    Other,
}

/// The actual owner's decision about one pending advice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdviceDecision {
    /// A decision to accept; it is not yet a real effect.
    Accept { decision_ref: u64 },
    /// A decision to reject; no effect follows.
    Reject {
        decision_ref: u64,
        reason: OutcomeReason,
    },
}

/// Outcome of the original advice. `Pending`, `Accepted`, `Applied`,
/// `Rejected`, `ApplyFailed` and `Expired` are distinct on purpose: an advice,
/// an owner decision and a verified effect must not be conflated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutcomeState {
    /// Recorded candidate; no owner decision yet.
    Pending,
    /// The owner accepted: a decision exists, no real effect is verified yet.
    Accepted { decision_ref: u64 },
    /// The owner verified that its own apply path really applied the advice.
    Applied { decision_ref: u64, apply_id: u64 },
    /// The owner rejected the advice; no effect follows.
    Rejected {
        decision_ref: u64,
        reason: OutcomeReason,
    },
    /// The advice expired before an owner decision; no effect follows.
    Expired,
    /// The owner accepted, then its own apply path failed; no effect exists.
    ApplyFailed {
        decision_ref: u64,
        reason: OutcomeReason,
    },
}

impl OutcomeState {
    pub const fn is_applied(self) -> bool {
        matches!(self, Self::Applied { .. })
    }

    pub const fn decision_ref(self) -> Option<u64> {
        match self {
            Self::Accepted { decision_ref }
            | Self::Applied { decision_ref, .. }
            | Self::Rejected { decision_ref, .. }
            | Self::ApplyFailed { decision_ref, .. } => Some(decision_ref),
            Self::Pending | Self::Expired => None,
        }
    }

    pub const fn apply_id(self) -> Option<u64> {
        match self {
            Self::Applied { apply_id, .. } => Some(apply_id),
            _ => None,
        }
    }
}

/// Projection of the original advice and its verified outcome. `actual_owner`
/// is present only after the configured actual owner recorded a decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutcomeRead {
    pub advice_id: u64,
    pub scope: ScopeId,
    pub epoch: u64,
    pub actual_owner: Option<Identity>,
    pub state: OutcomeState,
}

impl OutcomeRead {
    pub const fn decision_ref(&self) -> Option<u64> {
        self.state.decision_ref()
    }

    pub const fn apply_id(&self) -> Option<u64> {
        self.state.apply_id()
    }

    pub const fn is_applied(&self) -> bool {
        self.state.is_applied()
    }
}

// ---------------------------------------------------------------------------
// FindingSubmit
// ---------------------------------------------------------------------------

/// Severity is model-supplied metadata only. Its ordering is never consulted
/// for a grant, decision or effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// A reference to an original evidence item held by a trusted source. The
/// model checks source trust, id and generation but cannot inspect the cited
/// bytes; it never promotes the reference to a fact by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceRef {
    pub source: Identity,
    pub reference: u64,
    pub generation: u64,
}

/// A security brain hypothesis and its evidence references. It requests only
/// a bounded independent review; it carries no grant or action payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FindingSubmit {
    pub id: u64,
    pub epoch: u64,
    pub scope: ScopeId,
    /// Valid only while `now < expires_ns`.
    pub expires_ns: u64,
    pub severity: Severity,
    /// Model-supplied score/confidence metadata only, never authority.
    pub score: i16,
    /// Bounded list of `Some` evidence references.
    pub evidence: [Option<EvidenceRef>; MAX_EVIDENCE_REFS],
}

impl FindingSubmit {
    pub fn evidence_count(&self) -> usize {
        self.evidence.iter().flatten().count()
    }
}

/// The result of a finding submission. Both variants request only review and
/// neither grants, withdraws, executes or changes any authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingAcceptance {
    /// A new finding was recorded as a bounded independent review request.
    ReviewRequested,
    /// Same finding id and complete content: idempotent, no new row.
    ExactRetry,
}

// ---------------------------------------------------------------------------
// The bounded pure model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AdviceRecord {
    advice: AdviceSubmit,
    state: OutcomeState,
    actual_owner: Option<Identity>,
}

/// A bounded, inert F11 model: role identities, observation grants/snapshots,
/// allowed deterministic rules, trusted evidence sources, candidate advice
/// and finding review requests.
///
/// There is no method that writes configuration, a capability/grant or a
/// scheduler state. An advice can only become a candidate, and only the
/// configured actual owner can record a decision or a verified application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AiControlModel {
    operations: Identity,
    security: Identity,
    actual_owner: Identity,
    epoch: u64,
    generation: u64,
    grants: [Option<ObservationGrant>; MAX_GRANTS],
    snapshots: [Option<ObservationSnapshot>; MAX_SNAPSHOTS],
    rules: [Option<AllowedRule>; MAX_RULES],
    trusted_sources: [Option<Identity>; MAX_TRUSTED_SOURCES],
    advice: [Option<AdviceRecord>; MAX_ADVICE],
    findings: [Option<FindingSubmit>; MAX_FINDINGS],
}

impl AiControlModel {
    /// Build the model with three distinct configured identities: the
    /// operations brain, the security brain and the actual deterministic
    /// owner. The caller is trusted to have authenticated them; this pure
    /// model only compares the supplied identities.
    pub fn new(
        operations: Identity,
        security: Identity,
        actual_owner: Identity,
        epoch: u64,
    ) -> Result<Self, AiError> {
        if !operations.valid() || !security.valid() || !actual_owner.valid() {
            return Err(AiError::Invalid);
        }
        if operations.id == security.id
            || operations.id == actual_owner.id
            || security.id == actual_owner.id
        {
            return Err(AiError::Invalid);
        }
        if epoch == 0 {
            return Err(AiError::Invalid);
        }
        Ok(Self {
            operations,
            security,
            actual_owner,
            epoch,
            generation: 1,
            grants: [None; MAX_GRANTS],
            snapshots: [None; MAX_SNAPSHOTS],
            rules: [None; MAX_RULES],
            trusted_sources: [None; MAX_TRUSTED_SOURCES],
            advice: [None; MAX_ADVICE],
            findings: [None; MAX_FINDINGS],
        })
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn operations(&self) -> Identity {
        self.operations
    }

    pub const fn security(&self) -> Identity {
        self.security
    }

    pub const fn actual_owner(&self) -> Identity {
        self.actual_owner
    }

    fn role_of(&self, actor: Identity) -> Option<AiRole> {
        if actor == self.operations {
            Some(AiRole::Operations)
        } else if actor == self.security {
            Some(AiRole::Security)
        } else {
            None
        }
    }

    // ----- observation grants and snapshots (trusted owner-side inputs) -----

    /// Register one observation-only grant. Re-registering the exact grant is
    /// an error, not a new permission; neither AI role can change grants.
    pub fn register_observation_grant(&mut self, grant: ObservationGrant) -> Result<(), AiError> {
        if !grant.is_valid() {
            return Err(AiError::Invalid);
        }
        if grant.allowed_fields == 0 {
            return Err(AiError::Invalid);
        }
        if self.grants.iter().flatten().any(|existing| {
            existing.role == grant.role
                && existing.scope == grant.scope
                && existing.domain == grant.domain
                && existing.schema == grant.schema
        }) {
            return Err(AiError::Duplicate);
        }
        let slot = self
            .grants
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(grant);
        Ok(())
    }

    /// Publish one owner-redacted snapshot. The caller is the trusted owner
    /// side; this is not an AI-reachable interface. Only the configured
    /// actual owner may publish, and the snapshot must be for the current
    /// generation with a valid window, known quality and unique fields.
    pub fn publish_observation(
        &mut self,
        owner: Identity,
        snapshot: ObservationSnapshot,
    ) -> Result<(), AiError> {
        if owner != self.actual_owner {
            return Err(AiError::Denied);
        }
        if !snapshot.scope.is_valid() {
            return Err(AiError::InvalidScope);
        }
        if !snapshot.domain.is_valid() {
            return Err(AiError::InvalidDomain);
        }
        if snapshot.schema == 0 || snapshot.expires_ns == 0 {
            return Err(AiError::Invalid);
        }
        if snapshot.generation != self.generation {
            return Err(AiError::StaleGeneration);
        }
        if !snapshot.window.is_valid() {
            return Err(AiError::InvalidWindow);
        }
        if !snapshot.quality.is_known() {
            return Err(AiError::InvalidQuality);
        }
        if snapshot.expires_ns < snapshot.window.end_ns {
            return Err(AiError::Invalid);
        }
        if snapshot.field_count() == 0 {
            return Err(AiError::Invalid);
        }
        let mut seen_fields = 0u16;
        for field in snapshot.fields.iter().flatten() {
            if !field.is_valid() {
                return Err(AiError::Invalid);
            }
            let bit = 1u16 << field.id;
            if seen_fields & bit != 0 {
                return Err(AiError::Invalid);
            }
            seen_fields |= bit;
        }
        if self.snapshots.iter().flatten().any(|existing| {
            existing.scope == snapshot.scope
                && existing.domain == snapshot.domain
                && existing.schema == snapshot.schema
                && existing.generation == snapshot.generation
                && existing.window == snapshot.window
        }) {
            return Err(AiError::Duplicate);
        }
        let slot = self
            .snapshots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(snapshot);
        Ok(())
    }

    /// F11.ObservationRead: authorize by exact role/scope/domain/schema grant
    /// before any snapshot lookup, then return only granted fields bounded by
    /// `limit`. An unauthorized scope, domain or schema is always `Denied`, so
    /// its existence cannot be learned from the error.
    pub fn observation_read(
        &self,
        actor: Identity,
        request: ObservationRequest,
        now: u64,
    ) -> Result<ObservationRead, AiError> {
        let role = self.role_of(actor).ok_or(AiError::Denied)?;
        let grant = self
            .grants
            .iter()
            .flatten()
            .find(|grant| {
                grant.role == role
                    && grant.scope == request.scope
                    && grant.domain == request.domain
                    && grant.schema == request.schema
            })
            .ok_or(AiError::Denied)?;
        if !request.window.is_valid() {
            return Err(AiError::InvalidWindow);
        }
        if request.limit == 0 || usize::from(request.limit) > MAX_FIELDS {
            return Err(AiError::InvalidLimit);
        }
        if request.generation != self.generation {
            return Err(AiError::StaleGeneration);
        }
        let snapshot = self
            .snapshots
            .iter()
            .flatten()
            .find(|snapshot| {
                snapshot.scope == request.scope
                    && snapshot.domain == request.domain
                    && snapshot.schema == request.schema
                    && snapshot.generation == request.generation
            })
            .ok_or(AiError::UnknownObservation)?;
        if snapshot.window != request.window {
            return Err(AiError::WindowMismatch);
        }
        if now >= snapshot.expires_ns {
            return Err(AiError::Expired);
        }
        if !snapshot.quality.is_known() {
            return Err(AiError::InvalidQuality);
        }

        let limit = usize::from(request.limit);
        let mut fields = [None; MAX_FIELDS];
        let mut index = 0usize;
        let mut truncated = false;
        for field in snapshot.fields.iter().flatten() {
            if grant.allowed_fields & (1u16 << field.id) == 0 {
                continue;
            }
            if index == limit {
                truncated = true;
                break;
            }
            fields[index] = Some(*field);
            index += 1;
        }
        Ok(ObservationRead {
            scope: snapshot.scope,
            domain: snapshot.domain,
            schema: snapshot.schema,
            generation: snapshot.generation,
            window: snapshot.window,
            quality: snapshot.quality,
            fields,
            truncated,
        })
    }

    pub fn observation_count(&self) -> usize {
        self.snapshots.iter().flatten().count()
    }

    pub fn grant_count(&self) -> usize {
        self.grants.iter().flatten().count()
    }

    // ----- allowed deterministic rules (trusted configuration) ---------------

    /// Register one existing deterministic owner rule that advice may name in
    /// this scope. This is trusted host configuration, not an AI operation;
    /// this model never changes a rule, config or scheduler on its own.
    pub fn allow_deterministic_rule(&mut self, rule: AllowedRule) -> Result<(), AiError> {
        if !rule.is_valid() {
            return Err(AiError::Invalid);
        }
        if self
            .rules
            .iter()
            .flatten()
            .any(|existing| existing.id == rule.id)
        {
            return Err(AiError::Duplicate);
        }
        let slot = self
            .rules
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(rule);
        Ok(())
    }

    pub fn rule_count(&self) -> usize {
        self.rules.iter().flatten().count()
    }

    /// True only for an explicitly registered deterministic rule in the same
    /// scope. There is no fallback that would let an unregistered target run.
    fn rule_is_allowed(&self, scope: ScopeId, rule_id: u32) -> bool {
        self.rules
            .iter()
            .flatten()
            .any(|rule| rule.id == rule_id && rule.scope == scope)
    }

    // ----- AdviceSubmit ------------------------------------------------------

    /// F11.AdviceSubmit. Only the configured operations brain may submit. The
    /// check order is: authorized role, id validity, exact-retry/conflict
    /// lookup, current epoch, scope, deadline, allowed deterministic rule in
    /// the same scope, then capacity. An accepted advice is a candidate row
    /// with outcome `Pending`; it cannot change config, grant or scheduling.
    pub fn submit_advice(
        &mut self,
        actor: Identity,
        advice: AdviceSubmit,
        now: u64,
    ) -> Result<AdviceAcceptance, AiError> {
        if self.role_of(actor) != Some(AiRole::Operations) {
            return Err(AiError::Denied);
        }
        if advice.id == 0 {
            return Err(AiError::InvalidId);
        }
        // A retained key is query-only: identical content is idempotent (the
        // original row is returned), different content conflicts. Retained
        // rows are not duplicated, so capacity is not consumed by a retry.
        if let Some(record) = self
            .advice
            .iter()
            .flatten()
            .find(|row| row.advice.id == advice.id)
        {
            return if record.advice == advice {
                Ok(AdviceAcceptance::ExactRetry)
            } else {
                Err(AiError::Conflict)
            };
        }
        if advice.epoch != self.epoch {
            return Err(AiError::StaleEpoch);
        }
        if !advice.scope.is_valid() {
            return Err(AiError::InvalidScope);
        }
        if advice.expires_ns == 0 {
            return Err(AiError::Invalid);
        }
        if now >= advice.expires_ns {
            return Err(AiError::Expired);
        }
        if advice.evidence_ref == 0 {
            return Err(AiError::InvalidEvidence);
        }
        let AdviceAction::DeterministicRule { rule_id } = advice.action;
        if !self.rule_is_allowed(advice.scope, rule_id) {
            return Err(AiError::RuleNotAllowed);
        }
        let slot = self
            .advice
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(AdviceRecord {
            advice,
            state: OutcomeState::Pending,
            actual_owner: None,
        });
        Ok(AdviceAcceptance::Recorded)
    }

    /// Record an actual owner's decision on a pending advice. The configured
    /// actual owner is the only caller; an expired pending advice cannot be
    /// newly accepted. Acceptance is only a decision; it is not an effect.
    /// Once accepted before the deadline, later settlement is not turned
    /// into `Expired` merely because the original deadline has passed.
    pub fn decide_advice(
        &mut self,
        owner: Identity,
        advice_id: u64,
        decision: AdviceDecision,
        now: u64,
    ) -> Result<(), AiError> {
        if owner != self.actual_owner {
            return Err(AiError::Denied);
        }
        let record = self
            .advice
            .iter_mut()
            .flatten()
            .find(|row| row.advice.id == advice_id)
            .ok_or(AiError::UnknownAdvice)?;
        if record.state != OutcomeState::Pending {
            return Err(AiError::NotPending);
        }
        if now >= record.advice.expires_ns {
            return Err(AiError::Expired);
        }
        let state = match decision {
            AdviceDecision::Accept { decision_ref } => {
                if decision_ref == 0 {
                    return Err(AiError::InvalidId);
                }
                OutcomeState::Accepted { decision_ref }
            }
            AdviceDecision::Reject {
                decision_ref,
                reason,
            } => {
                if decision_ref == 0 {
                    return Err(AiError::InvalidId);
                }
                OutcomeState::Rejected {
                    decision_ref,
                    reason,
                }
            }
        };
        record.state = state;
        record.actual_owner = Some(owner);
        Ok(())
    }

    /// Record a verified application of an accepted advice. Only the
    /// configured actual owner may call; the state must be the matching
    /// acceptance and `apply_id` must be a non-zero owner apply reference.
    /// There is no path from `Pending` or from an AI caller to `Applied`.
    pub fn record_application(
        &mut self,
        owner: Identity,
        advice_id: u64,
        decision_ref: u64,
        apply_id: u64,
    ) -> Result<(), AiError> {
        if owner != self.actual_owner {
            return Err(AiError::Denied);
        }
        if apply_id == 0 {
            return Err(AiError::InvalidId);
        }
        let record = self
            .advice
            .iter_mut()
            .flatten()
            .find(|row| row.advice.id == advice_id)
            .ok_or(AiError::UnknownAdvice)?;
        match record.state {
            OutcomeState::Accepted {
                decision_ref: accepted,
            } if accepted == decision_ref => {}
            _ => return Err(AiError::NotAccepted),
        }
        record.state = OutcomeState::Applied {
            decision_ref,
            apply_id,
        };
        Ok(())
    }

    /// Record that the actual owner accepted the advice but its own apply
    /// path failed. This is distinct from `Applied` and from an owner
    /// rejection; still only the configured actual owner may call it.
    pub fn record_apply_failure(
        &mut self,
        owner: Identity,
        advice_id: u64,
        decision_ref: u64,
        reason: OutcomeReason,
    ) -> Result<(), AiError> {
        if owner != self.actual_owner {
            return Err(AiError::Denied);
        }
        let record = self
            .advice
            .iter_mut()
            .flatten()
            .find(|row| row.advice.id == advice_id)
            .ok_or(AiError::UnknownAdvice)?;
        match record.state {
            OutcomeState::Accepted {
                decision_ref: accepted,
            } if accepted == decision_ref => {}
            _ => return Err(AiError::NotAccepted),
        }
        record.state = OutcomeState::ApplyFailed {
            decision_ref,
            reason,
        };
        Ok(())
    }

    /// F11.OutcomeRead, keyed by the original advice id. Any configured AI
    /// role may read the verified projection; other actors are denied.
    /// `apply_ref` may restrict the read to an already-verified apply id and
    /// can never create an `Applied` state. A pending advice past its deadline
    /// is reported as `Expired`, never `Applied`.
    pub fn outcome_read(
        &self,
        actor: Identity,
        advice_id: u64,
        apply_ref: Option<u64>,
        now: u64,
    ) -> Result<OutcomeRead, AiError> {
        if self.role_of(actor).is_none() {
            return Err(AiError::Denied);
        }
        let record = self
            .advice
            .iter()
            .flatten()
            .find(|row| row.advice.id == advice_id)
            .ok_or(AiError::UnknownAdvice)?;
        let state = if record.state == OutcomeState::Pending && now >= record.advice.expires_ns {
            OutcomeState::Expired
        } else {
            record.state
        };
        if let Some(requested) = apply_ref {
            match state {
                OutcomeState::Applied { apply_id, .. } if apply_id == requested => {}
                _ => return Err(AiError::UnknownApply),
            }
        }
        Ok(OutcomeRead {
            advice_id,
            scope: record.advice.scope,
            epoch: record.advice.epoch,
            actual_owner: record.actual_owner,
            state,
        })
    }

    pub fn advice_count(&self) -> usize {
        self.advice.iter().flatten().count()
    }

    // ----- FindingSubmit -----------------------------------------------------

    /// Declare one trusted evidence source identity. Trusted host
    /// configuration only: an AI role cannot make itself a trusted source.
    pub fn trust_evidence_source(&mut self, source: Identity) -> Result<(), AiError> {
        if !source.valid() {
            return Err(AiError::Invalid);
        }
        if source == self.operations || source == self.security {
            return Err(AiError::Denied);
        }
        if self
            .trusted_sources
            .iter()
            .flatten()
            .any(|existing| *existing == source)
        {
            return Err(AiError::Duplicate);
        }
        let slot = self
            .trusted_sources
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(source);
        Ok(())
    }

    pub fn trusted_source_count(&self) -> usize {
        self.trusted_sources.iter().flatten().count()
    }

    /// F11.FindingSubmit. Only the configured security brain may submit. An
    /// admitted finding is only a bounded independent review request: the
    /// model records no grant, decision, application or authority, and
    /// severity/score never affect any check here. Evidence must reference a
    /// configured trusted source for the current generation. Same id and
    /// content is idempotent; different content conflicts.
    pub fn submit_finding(
        &mut self,
        actor: Identity,
        finding: FindingSubmit,
        now: u64,
    ) -> Result<FindingAcceptance, AiError> {
        if self.role_of(actor) != Some(AiRole::Security) {
            return Err(AiError::Denied);
        }
        if finding.id == 0 {
            return Err(AiError::InvalidId);
        }
        if let Some(existing) = self
            .findings
            .iter()
            .flatten()
            .find(|row| row.id == finding.id)
        {
            return if *existing == finding {
                Ok(FindingAcceptance::ExactRetry)
            } else {
                Err(AiError::Conflict)
            };
        }
        if finding.epoch != self.epoch {
            return Err(AiError::StaleEpoch);
        }
        if !finding.scope.is_valid() {
            return Err(AiError::InvalidScope);
        }
        if finding.expires_ns == 0 {
            return Err(AiError::Invalid);
        }
        if now >= finding.expires_ns {
            return Err(AiError::Expired);
        }
        if finding.evidence_count() == 0 {
            return Err(AiError::InvalidEvidence);
        }
        for evidence in finding.evidence.iter().flatten() {
            if !evidence.source.valid() || evidence.reference == 0 {
                return Err(AiError::InvalidEvidence);
            }
            if !self
                .trusted_sources
                .iter()
                .flatten()
                .any(|source| *source == evidence.source)
            {
                return Err(AiError::UntrustedEvidence);
            }
            if evidence.generation != self.generation {
                return Err(AiError::StaleGeneration);
            }
        }
        let slot = self
            .findings
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(AiError::Capacity)?;
        *slot = Some(finding);
        Ok(FindingAcceptance::ReviewRequested)
    }

    pub fn finding_count(&self) -> usize {
        self.findings.iter().flatten().count()
    }
}
