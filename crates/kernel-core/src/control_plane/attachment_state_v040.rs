//! Candidate-only R7.10 F11 attachment/mode lifecycle pure model.
//!
//! This is an unlinked source-level model for the F11 `AttachmentChange`
//! interface slice: the attachment state machine, configuration intent, model
//! mode, bounded advice/finding intake and the accepted-duty record. It has no
//! production caller and is not connected to the real control plane, an AI
//! model runtime, the scheduler, authorization, timers or a queue. It adds no
//! syscall, ABI entry, policy change or budget. R7.10 remains Proposed and
//! every gate and runtime check remains NOT_RUN.
//!
//! Modelled invariants:
//!
//! * Attachment follows `Detached -> Attaching -> Attached -> Detaching ->
//!   Detached`; only the matching generation can advance an in-progress
//!   transition. A failed or timed-out attach returns to `Detached`; a partial,
//!   failed or timed-out detach stays `Detaching` and cannot claim completion.
//!   Starting an attach or a detach advances the generation and drops the
//!   previous generation's advisory records.
//! * Accepted local duties are not cancelled by attach failure/timeout, detach,
//!   mode change or a generation advance. They keep their original generation
//!   and may settle in any state. `inflight` counts these accepted, not yet
//!   settled duties.
//! * `AttachmentIntent` is trusted configuration intent, not actual state.
//!   `Unknown` (a missing or old setting) never auto-attaches; explicit
//!   `Disabled` gates new attachment, advice and finding offers while accepted
//!   duties continue. Intent never proves attachment. Trusted-initialization
//!   default policy and durable storage are caller concerns; starting at
//!   `Unknown` is the fail-closed case.
//! * `Mode` (`Off`, `Shadow`, `Assisted`) is orthogonal to attachment. A mode
//!   change drops undecided advisory records from the previous mode but never
//!   cancels a duty. Shadow records only; Assisted yields a candidate or review
//!   request only. There is no grant, permission, executor or apply operation.
//! * Advice/finding delivery rejects unknown or cross scopes, stale
//!   generations, expiry, duplicates and a full bounded table. A finding can
//!   never create a duty or change attachment state, generation, mode or the
//!   inflight count.
//! * Local duty admission and completion never consult attachment, intent or
//!   mode, so this optional control-plane model is not a runtime dependency.
//!
//! Deliberately not modelled: source or management authentication, real
//! configuration persistence, F13 authorization, owner/controller epochs,
//! RuleProfile and candidate-selection gates, independent local decision and
//! publication, executed effects, timeout machinery, memory or queue layout,
//! and any production wiring. The `MAX_*` constants are model-local bounds,
//! not frozen design parameters.

/// Schema version of this source-level candidate model (not an ABI).
pub const ATTACHMENT_STATE_MODEL_VERSION: u16 = 1;

/// Model-local bound on registered scopes.
pub const MAX_SCOPES: usize = 4;

/// Model-local bound on accepted, not yet settled local duties per scope.
pub const MAX_INFLIGHT: usize = 4;

/// Model-local bound on recorded advice entries per scope and generation.
pub const MAX_ADVICE: usize = 4;

/// Model-local bound on recorded finding entries per scope and generation.
pub const MAX_FINDINGS: usize = 4;

/// Opaque caller-supplied scope identity. This model does not authenticate it.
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

/// Trusted configuration intent for the optional control plane. Intent never
/// proves attachment: `Unknown` (or a read failure) never auto-attaches, and
/// the actual state changes only through the attachment transitions below.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentIntent {
    Unknown,
    Disabled,
    Enabled,
}

/// The actual attachment fact. Model mode is deliberately not part of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentState {
    Detached,
    Attaching,
    Attached,
    Detaching,
}

/// Model mode, orthogonal to `AttachmentState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Off,
    Shadow,
    Assisted,
}

/// Why a model operation was refused. None of these errors grants authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelError {
    InvalidScope,
    UnknownScope,
    CrossScope,
    InvalidId,
    InvalidTransition,
    StaleGeneration,
    NotAttached,
    NotEnabled,
    ModeOff,
    Expired,
    Duplicate,
    Capacity,
    UnknownDuty,
    GenerationExhausted,
}

/// One local-owner accepted duty that has not settled yet. It keeps the
/// attachment generation at which it was accepted; a later generation advance
/// does not rewrite or cancel it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Duty {
    pub id: u64,
    pub generation: u64,
}

/// Pure attachment state machine plus its accepted-duty record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attachment {
    state: AttachmentState,
    generation: u64,
    duties: [Option<Duty>; MAX_INFLIGHT],
}

impl Attachment {
    pub const fn new() -> Self {
        Self {
            state: AttachmentState::Detached,
            generation: 0,
            duties: [None; MAX_INFLIGHT],
        }
    }

    pub const fn state(&self) -> AttachmentState {
        self.state
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of accepted local duties that have not settled yet. This is not
    /// a queue, credit or budget claim.
    pub fn inflight(&self) -> usize {
        self.duties.iter().filter(|duty| duty.is_some()).count()
    }

    /// Accepted, unsettled duties that still carry the given generation.
    pub fn inflight_in(&self, generation: u64) -> usize {
        self.duties
            .iter()
            .flatten()
            .filter(|duty| duty.generation == generation)
            .count()
    }

    pub fn duty(&self, id: u64) -> Option<Duty> {
        self.duties
            .iter()
            .flatten()
            .copied()
            .find(|duty| duty.id == id)
    }

    fn matching_attaching(&self, generation: u64) -> Result<(), ModelError> {
        if self.state != AttachmentState::Attaching {
            return Err(ModelError::InvalidTransition);
        }
        if generation != self.generation {
            return Err(ModelError::StaleGeneration);
        }
        Ok(())
    }

    fn matching_detaching(&self, generation: u64) -> Result<(), ModelError> {
        if self.state != AttachmentState::Detaching {
            return Err(ModelError::InvalidTransition);
        }
        if generation != self.generation {
            return Err(ModelError::StaleGeneration);
        }
        Ok(())
    }

    /// Begin a new attach attempt. Advances the generation; old advice is
    /// stale from this point on. Accepted duties are untouched.
    pub fn begin_attach(&mut self) -> Result<u64, ModelError> {
        if self.state != AttachmentState::Detached {
            return Err(ModelError::InvalidTransition);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ModelError::GenerationExhausted)?;
        self.state = AttachmentState::Attaching;
        Ok(self.generation)
    }

    /// A partial attach still in progress; the state stays `Attaching`.
    pub fn attach_incomplete(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_attaching(generation)
    }

    /// An attach failure returns to `Detached`; it never becomes `Attached`.
    pub fn attach_failed(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_attaching(generation)?;
        self.state = AttachmentState::Detached;
        Ok(())
    }

    /// A timed-out attach returns to `Detached`; it never becomes `Attached`.
    pub fn attach_timed_out(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_attaching(generation)?;
        self.state = AttachmentState::Detached;
        Ok(())
    }

    pub fn attach_ready(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_attaching(generation)?;
        self.state = AttachmentState::Attached;
        Ok(())
    }

    /// Begin detaching. Advances the generation so advice from the attached
    /// session is stale immediately. Accepted duties keep their generation.
    pub fn begin_detach(&mut self) -> Result<u64, ModelError> {
        if self.state != AttachmentState::Attached {
            return Err(ModelError::InvalidTransition);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ModelError::GenerationExhausted)?;
        self.state = AttachmentState::Detaching;
        Ok(self.generation)
    }

    /// A partial detach stays `Detaching`; it must not claim `Detached`.
    pub fn detach_incomplete(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_detaching(generation)
    }

    /// A failed detach stays `Detaching` so the caller can report or retry it.
    pub fn detach_failed(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_detaching(generation)
    }

    /// A timed-out detach stays `Detaching`; a timeout is not completion.
    pub fn detach_timed_out(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_detaching(generation)
    }

    /// Finish detaching. Existing accepted duties may still be inflight and
    /// remain valid after this transition.
    pub fn complete_detach(&mut self, generation: u64) -> Result<(), ModelError> {
        self.matching_detaching(generation)?;
        self.state = AttachmentState::Detached;
        Ok(())
    }

    /// Record an accepted local duty. Local admission never checks attachment
    /// state, intent or mode.
    pub fn accept_local_duty(&mut self, id: u64) -> Result<Duty, ModelError> {
        if id == 0 {
            return Err(ModelError::InvalidId);
        }
        if self.duty(id).is_some() {
            return Err(ModelError::Duplicate);
        }
        if self.inflight() == MAX_INFLIGHT {
            return Err(ModelError::Capacity);
        }
        let duty = Duty {
            id,
            generation: self.generation,
        };
        let slot = self
            .duties
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(ModelError::Capacity)?;
        *slot = Some(duty);
        Ok(duty)
    }

    /// Settle an accepted local duty in any attachment and mode state, using
    /// its original key. Completion is never gated by the optional control
    /// plane.
    pub fn complete_duty(&mut self, id: u64) -> Result<Duty, ModelError> {
        let index = self
            .duties
            .iter()
            .position(|slot| slot.is_some_and(|duty| duty.id == id))
            .ok_or(ModelError::UnknownDuty)?;
        self.duties[index].take().ok_or(ModelError::UnknownDuty)
    }
}

impl Default for Attachment {
    fn default() -> Self {
        Self::new()
    }
}

/// An advice offer. It is only a candidate record and carries no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advice {
    pub id: u64,
    pub scope: ScopeId,
    pub generation: u64,
    pub expires_at: u64,
}

/// What advice intake recorded. No variant applies an effect or grants power.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdviceDisposition {
    RecordedShadow,
    CandidateForOwner,
}

/// A finding offer. It is only a bounded review input and carries no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Finding {
    pub id: u64,
    pub scope: ScopeId,
    pub generation: u64,
    pub expires_at: u64,
}

/// What finding intake recorded. No variant withdraws, grants or executes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingDisposition {
    RecordedShadow,
    ReviewRequestOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AdviceRecord {
    advice: Advice,
    disposition: AdviceDisposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FindingRecord {
    finding: Finding,
    disposition: FindingDisposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScopeControl {
    scope: ScopeId,
    intent: AttachmentIntent,
    attachment: Attachment,
    mode: Mode,
    advice: [Option<AdviceRecord>; MAX_ADVICE],
    findings: [Option<FindingRecord>; MAX_FINDINGS],
}

impl ScopeControl {
    const fn new(scope: ScopeId) -> Self {
        Self {
            scope,
            // Unknown is safe: it never lets begin_attach succeed.
            intent: AttachmentIntent::Unknown,
            attachment: Attachment::new(),
            // R7.10's post-attach default; still orthogonal to actual state.
            mode: Mode::Shadow,
            advice: [None; MAX_ADVICE],
            findings: [None; MAX_FINDINGS],
        }
    }

    fn clear_advisory_records(&mut self) {
        self.advice = [None; MAX_ADVICE];
        self.findings = [None; MAX_FINDINGS];
    }
}

/// A bounded set of scopes, each with independent attachment, intent, mode
/// and advisory tables. It owns no authority and is not a service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentModel {
    scopes: [Option<ScopeControl>; MAX_SCOPES],
}

impl AttachmentModel {
    pub const fn new() -> Self {
        Self {
            scopes: [None; MAX_SCOPES],
        }
    }

    fn slot(&self, scope: ScopeId) -> Option<&ScopeControl> {
        self.scopes
            .iter()
            .flatten()
            .find(|slot| slot.scope == scope)
    }

    fn slot_mut(&mut self, scope: ScopeId) -> Option<&mut ScopeControl> {
        self.scopes
            .iter_mut()
            .flatten()
            .find(|slot| slot.scope == scope)
    }

    pub fn register_scope(&mut self, scope: ScopeId) -> Result<(), ModelError> {
        if !scope.is_valid() {
            return Err(ModelError::InvalidScope);
        }
        if self.slot(scope).is_some() {
            return Err(ModelError::Duplicate);
        }
        let slot = self
            .scopes
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(ModelError::Capacity)?;
        *slot = Some(ScopeControl::new(scope));
        Ok(())
    }

    pub fn has_scope(&self, scope: ScopeId) -> bool {
        self.slot(scope).is_some()
    }

    pub fn attachment(&self, scope: ScopeId) -> Option<&Attachment> {
        self.slot(scope).map(|slot| &slot.attachment)
    }

    pub fn mode(&self, scope: ScopeId) -> Option<Mode> {
        self.slot(scope).map(|slot| slot.mode)
    }

    pub fn intent(&self, scope: ScopeId) -> Option<AttachmentIntent> {
        self.slot(scope).map(|slot| slot.intent)
    }

    /// Record configuration intent. Only `Enabled` permits a later
    /// `begin_attach`; the actual state is never changed here. Dropping intent
    /// removes undecided advisory records, but never an accepted duty.
    pub fn set_attachment_intent(
        &mut self,
        scope: ScopeId,
        intent: AttachmentIntent,
    ) -> Result<(), ModelError> {
        let slot = self.slot_mut(scope).ok_or(ModelError::UnknownScope)?;
        if slot.intent != intent {
            slot.intent = intent;
            if intent != AttachmentIntent::Enabled {
                slot.clear_advisory_records();
            }
        }
        Ok(())
    }

    /// Change model mode. Mode is orthogonal to attachment; this only affects
    /// later advice/finding acceptance. Undecided records from the previous
    /// mode are closed; accepted duties are untouched.
    pub fn set_mode(&mut self, scope: ScopeId, mode: Mode) -> Result<(), ModelError> {
        let slot = self.slot_mut(scope).ok_or(ModelError::UnknownScope)?;
        if slot.mode != mode {
            slot.mode = mode;
            slot.clear_advisory_records();
        }
        Ok(())
    }

    /// Request an attach. Requires explicit `Enabled` intent and `Detached`
    /// actual state. Old advisory records are dropped; duties are untouched.
    pub fn begin_attach(&mut self, scope: ScopeId) -> Result<u64, ModelError> {
        let slot = self.slot_mut(scope).ok_or(ModelError::UnknownScope)?;
        if slot.intent != AttachmentIntent::Enabled {
            return Err(ModelError::NotEnabled);
        }
        let generation = slot.attachment.begin_attach()?;
        slot.clear_advisory_records();
        Ok(generation)
    }

    pub fn attach_incomplete(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .attach_incomplete(generation)
    }

    pub fn attach_failed(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .attach_failed(generation)
    }

    pub fn attach_timed_out(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .attach_timed_out(generation)
    }

    pub fn attach_ready(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .attach_ready(generation)
    }

    /// Request a detach. Advances the generation; old advice becomes stale.
    pub fn begin_detach(&mut self, scope: ScopeId) -> Result<u64, ModelError> {
        let slot = self.slot_mut(scope).ok_or(ModelError::UnknownScope)?;
        let generation = slot.attachment.begin_detach()?;
        slot.clear_advisory_records();
        Ok(generation)
    }

    pub fn detach_incomplete(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .detach_incomplete(generation)
    }

    pub fn detach_failed(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .detach_failed(generation)
    }

    pub fn detach_timed_out(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .detach_timed_out(generation)
    }

    pub fn complete_detach(&mut self, scope: ScopeId, generation: u64) -> Result<(), ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .complete_detach(generation)
    }

    pub fn accept_local_duty(&mut self, scope: ScopeId, id: u64) -> Result<Duty, ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .accept_local_duty(id)
    }

    pub fn complete_local_duty(&mut self, scope: ScopeId, id: u64) -> Result<Duty, ModelError> {
        self.slot_mut(scope)
            .ok_or(ModelError::UnknownScope)?
            .attachment
            .complete_duty(id)
    }

    /// Record an advice offer for a known source scope. This validates the
    /// target scope and current generation, but never grants permission or
    /// changes a duty. `now >= expires_at` is expired.
    pub fn submit_advice(
        &mut self,
        from: ScopeId,
        advice: Advice,
        now: u64,
    ) -> Result<AdviceDisposition, ModelError> {
        if !self.has_scope(from) {
            return Err(ModelError::UnknownScope);
        }
        if !advice.scope.is_valid() {
            return Err(ModelError::InvalidScope);
        }
        if !self.has_scope(advice.scope) {
            return Err(ModelError::UnknownScope);
        }
        if advice.scope != from {
            return Err(ModelError::CrossScope);
        }

        let slot = self.slot_mut(from).ok_or(ModelError::UnknownScope)?;
        if advice.id == 0 {
            return Err(ModelError::InvalidId);
        }
        if now >= advice.expires_at {
            return Err(ModelError::Expired);
        }
        if advice.generation != slot.attachment.generation() {
            return Err(ModelError::StaleGeneration);
        }
        if slot.attachment.state() != AttachmentState::Attached {
            return Err(ModelError::NotAttached);
        }
        if slot.intent != AttachmentIntent::Enabled {
            return Err(ModelError::NotEnabled);
        }
        if slot.mode == Mode::Off {
            return Err(ModelError::ModeOff);
        }
        if slot
            .advice
            .iter()
            .flatten()
            .any(|record| record.advice.id == advice.id)
        {
            return Err(ModelError::Duplicate);
        }
        if slot.advice.iter().all(Option::is_some) {
            return Err(ModelError::Capacity);
        }

        let disposition = match slot.mode {
            Mode::Off => return Err(ModelError::ModeOff),
            Mode::Shadow => AdviceDisposition::RecordedShadow,
            Mode::Assisted => AdviceDisposition::CandidateForOwner,
        };
        let slot_free = slot
            .advice
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(ModelError::Capacity)?;
        *slot_free = Some(AdviceRecord {
            advice,
            disposition,
        });
        Ok(disposition)
    }

    /// Record a finding offer for a known source scope. It only requests a
    /// bounded review: there is no grant, withdrawal, execution or mode/state
    /// mutation in this path.
    pub fn submit_finding(
        &mut self,
        from: ScopeId,
        finding: Finding,
        now: u64,
    ) -> Result<FindingDisposition, ModelError> {
        if !self.has_scope(from) {
            return Err(ModelError::UnknownScope);
        }
        if !finding.scope.is_valid() {
            return Err(ModelError::InvalidScope);
        }
        if !self.has_scope(finding.scope) {
            return Err(ModelError::UnknownScope);
        }
        if finding.scope != from {
            return Err(ModelError::CrossScope);
        }

        let slot = self.slot_mut(from).ok_or(ModelError::UnknownScope)?;
        if finding.id == 0 {
            return Err(ModelError::InvalidId);
        }
        if now >= finding.expires_at {
            return Err(ModelError::Expired);
        }
        if finding.generation != slot.attachment.generation() {
            return Err(ModelError::StaleGeneration);
        }
        if slot.attachment.state() != AttachmentState::Attached {
            return Err(ModelError::NotAttached);
        }
        if slot.intent != AttachmentIntent::Enabled {
            return Err(ModelError::NotEnabled);
        }
        if slot.mode == Mode::Off {
            return Err(ModelError::ModeOff);
        }
        if slot
            .findings
            .iter()
            .flatten()
            .any(|record| record.finding.id == finding.id)
        {
            return Err(ModelError::Duplicate);
        }
        if slot.findings.iter().all(Option::is_some) {
            return Err(ModelError::Capacity);
        }

        let disposition = match slot.mode {
            Mode::Off => return Err(ModelError::ModeOff),
            Mode::Shadow => FindingDisposition::RecordedShadow,
            Mode::Assisted => FindingDisposition::ReviewRequestOnly,
        };
        let slot_free = slot
            .findings
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(ModelError::Capacity)?;
        *slot_free = Some(FindingRecord {
            finding,
            disposition,
        });
        Ok(disposition)
    }

    pub fn advice_count(&self, scope: ScopeId) -> usize {
        self.slot(scope)
            .map_or(0, |slot| slot.advice.iter().flatten().count())
    }

    pub fn finding_count(&self, scope: ScopeId) -> usize {
        self.slot(scope)
            .map_or(0, |slot| slot.findings.iter().flatten().count())
    }

    pub fn advice_disposition(&self, scope: ScopeId, id: u64) -> Option<AdviceDisposition> {
        self.slot(scope)?
            .advice
            .iter()
            .flatten()
            .find(|record| record.advice.id == id)
            .map(|record| record.disposition)
    }

    pub fn finding_disposition(&self, scope: ScopeId, id: u64) -> Option<FindingDisposition> {
        self.slot(scope)?
            .findings
            .iter()
            .flatten()
            .find(|record| record.finding.id == id)
            .map(|record| record.disposition)
    }
}

impl Default for AttachmentModel {
    fn default() -> Self {
        Self::new()
    }
}
