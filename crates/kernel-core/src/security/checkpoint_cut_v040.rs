//! Candidate-only, unlinked F06 cut-collection and replay-manifest model.
//!
//! This is a pure host-side candidate model for the R7.10 F06 slice. It is not
//! an F06 implementation: it is not connected to F02/F03/F04/F05/F08/F12/F14
//! owners or their admission gates, it has no persistence, no durability, no
//! syscall number and no dispatcher path, and it cannot mint or revive a
//! capability. The design remains Proposed and every gate stays NOT_RUN.
//!
//! Modelled invariants:
//!
//! * A cut pins one `cut_epoch` and one frozen participant set, including each
//!   owner's fence `generation` and required admission watermark. A
//!   certificate from another generation is stale; within that generation the
//!   `admitted >= completed >= delivered >= acknowledged` watermarks can only
//!   advance. A trace watermark is not accepted in place of an admission
//!   watermark.
//! * The cut commits only after every participant has certified at least its
//!   required admission and all four watermarks have closed. A missing owner,
//!   short admission, missing completion/delivery or missing ACK returns
//!   `Pending`; that decision publishes no manifest.
//! * A causal edge whose target consumed beyond the source's certified
//!   completion, or that names a sequence beyond the source's admitted
//!   watermark, is rejected as `CausalGap` and no cut is published. A
//!   committed cut records edges that were not consumed yet so a later replay
//!   can notify them with the original key. The supplied edge list is taken as
//!   the owner-declared dependency set; this pure model cannot discover an
//!   omitted edge from watermarks alone.
//! * A kept UNKNOWN external effect stays as an explicit [`CutObligation`]
//!   with its original key and durable reference. It is not counted as
//!   completed, is never reissued, and exposes only a receipt reference for
//!   reconciliation.
//! * [`ReplayManifest`] is a bounded read-only view of recorded inputs and
//!   completed/unknown effects. It refuses to replay completed effects and
//!   unknown effects, never carries a revivable capability, emits a
//!   still-unconsumed dependency notification at most once, and refuses a
//!   manifest that is not from the caller's current cut epoch.
//!
//! Deliberately not modelled: real owner barriers and admission gates, F05
//! durable publication/receipts/protection, cross-owner atomic capture or
//! lock ordering, F12/F13/F14 current authority or retention, F02/F03/F04/F08
//! owner claims, real deadlines, M2-I logs (including partially delivered
//! sets), and any persistence, storage or replay-domain enforcement. The
//! `*_MAX_*` constants below are candidate model bounds, not frozen design
//! parameters.

use super::Error;

/// Schema version of this source-level candidate model (not an ABI).
pub const CHECKPOINT_CUT_MODEL_VERSION: u16 = 1;

/// Model-local upper bound on one cut's frozen participant set.
pub const CUT_MAX_OWNERS: usize = 4;

/// Model-local bound on causal edges recorded by one cut.
pub const CUT_MAX_EDGES: usize = 4;

/// Model-local bound on kept UNKNOWN-effect obligations per cut.
pub const CUT_MAX_OBLIGATIONS: usize = 4;

/// Model-local bound on recorded inputs in one replay manifest.
pub const REPLAY_MAX_INPUTS: usize = 4;

/// Model-local bound on effect records (completed plus unknown) per replay.
pub const REPLAY_MAX_EFFECTS: usize = 8;

/// Why a cut was refused before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CutDenial {
    InvalidScope,
    DuplicateOwner,
    UnknownOwner,
    InvalidEdge,
    InvalidObligation,
    DuplicateKey,
    Capacity,
    StaleGeneration,
    StalePublication,
    WatermarkConflict,
    WatermarkRegression,
    CausalGap,
}

impl CutDenial {
    /// Host-side mapping to the existing `security::Error` values. This is a
    /// convenience classification, not a wire error code.
    pub const fn as_error(self) -> Error {
        use CutDenial::*;
        match self {
            InvalidScope | DuplicateOwner | UnknownOwner | InvalidEdge | InvalidObligation => {
                Error::Invalid
            }
            DuplicateKey | WatermarkConflict | WatermarkRegression | CausalGap => Error::Conflict,
            Capacity => Error::Capacity,
            StaleGeneration | StalePublication => Error::Stale,
        }
    }
}

/// Why a cut cannot be committed **yet**. This is not a refusal: the caller
/// may submit advancing watermarks for the same pinned generation and retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CutPending {
    MissingOwner,
    AdmissionBelowTarget,
    CompletionPending,
    DeliveryPending,
    AckPending,
}

/// Candidate `F06.CutCollect` result enum. `Pending` and `Rejected` never
/// return a manifest; only `Committed` carries the immutable cut record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CutDecision {
    Pending(CutPending),
    Committed(CutManifest),
    Rejected(CutDenial),
}

/// One participant fixed by the cut ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutParticipant {
    pub owner: u64,
    pub generation: u64,
    pub required_admitted: u64,
}

/// The incomplete watermark sequence an owner certifies for a cut.
///
/// The values are inclusive admission/completion/delivery/acknowledgement
/// high-water sequence numbers. They are caller-provided certificates, not
/// proof that a real owner gate ran; this model only checks their arithmetic
/// and generation agreement with the ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerCut {
    pub owner: u64,
    pub generation: u64,
    pub admitted: u64,
    pub completed: u64,
    pub delivered: u64,
    pub acknowledged: u64,
}

impl OwnerCut {
    /// `acknowledged <= delivered <= completed <= admitted`.
    pub const fn is_ordered(self) -> bool {
        self.acknowledged <= self.delivered
            && self.delivered <= self.completed
            && self.completed <= self.admitted
    }

    /// All admitted work has a terminal, delivered and acknowledged outcome.
    pub const fn is_closed(self) -> bool {
        self.admitted == self.completed
            && self.completed == self.delivered
            && self.delivered == self.acknowledged
    }
}

/// One causal edge from a source owner's completion to a target owner.
///
/// `target_consumed_seq < source_seq` means the target has not consumed the
/// source completion yet; the edge stays in the manifest with `notify_key` so
/// replay can notify it once. `notify_key` is the original idempotent key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutEdge {
    pub source_owner: u64,
    pub target_owner: u64,
    pub source_seq: u64,
    pub target_consumed_seq: u64,
    pub notify_key: u64,
}

/// A kept UNKNOWN external effect: original effect key plus the owner's
/// existing durable reference. This model has no other obligation class; a
/// kept UNKNOWN is a marked limitation of the cut and is never a completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutObligation {
    pub owner: u64,
    pub key: u64,
    pub durable_ref: u64,
}

/// Immutable result of a successful candidate `F06.CutCollect` attempt.
/// It contains no authority, capability or resend right.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutManifest {
    cut_epoch: u64,
    owners: [OwnerCut; CUT_MAX_OWNERS],
    owner_count: u8,
    edges: [CutEdge; CUT_MAX_EDGES],
    edge_count: u8,
    obligations: [CutObligation; CUT_MAX_OBLIGATIONS],
    obligation_count: u8,
}

impl CutManifest {
    pub const fn cut_epoch(&self) -> u64 {
        self.cut_epoch
    }

    pub const fn owner_count(&self) -> usize {
        self.owner_count as usize
    }

    pub fn owners(&self) -> &[OwnerCut] {
        &self.owners[..self.owner_count as usize]
    }

    pub const fn edge_count(&self) -> usize {
        self.edge_count as usize
    }

    pub fn edges(&self) -> &[CutEdge] {
        &self.edges[..self.edge_count as usize]
    }

    pub const fn obligation_count(&self) -> usize {
        self.obligation_count as usize
    }

    pub fn obligations(&self) -> &[CutObligation] {
        &self.obligations[..self.obligation_count as usize]
    }

    /// The cut explicitly keeps at least one UNKNOWN effect obligation and
    /// therefore does not claim a fully-known state.
    pub const fn has_unknown_effects(&self) -> bool {
        self.obligation_count != 0
    }
}

const EMPTY_PARTICIPANT: CutParticipant = CutParticipant {
    owner: 0,
    generation: 0,
    required_admitted: 0,
};

const EMPTY_OWNER_CUT: OwnerCut = OwnerCut {
    owner: 0,
    generation: 0,
    admitted: 0,
    completed: 0,
    delivered: 0,
    acknowledged: 0,
};

const EMPTY_EDGE: CutEdge = CutEdge {
    source_owner: 0,
    target_owner: 0,
    source_seq: 0,
    target_consumed_seq: 0,
    notify_key: 0,
};

const EMPTY_OBLIGATION: CutObligation = CutObligation {
    owner: 0,
    key: 0,
    durable_ref: 0,
};

/// Candidate cut collector for one pinned `cut_epoch`.
///
/// The participant set is frozen at [`CutCollector::new`]. Owners submit
/// [OwnerCut] certificates; [`CutCollector::add_edge`] and
/// [`CutCollector::add_obligation`] add bounded causal/UNKNOWN records. Only
/// [`CutCollector::try_commit`] may produce a [`CutManifest`], and only once.
#[derive(Clone, Debug)]
pub struct CutCollector {
    cut_epoch: u64,
    participants: [CutParticipant; CUT_MAX_OWNERS],
    participant_count: u8,
    collected: [Option<OwnerCut>; CUT_MAX_OWNERS],
    edges: [CutEdge; CUT_MAX_EDGES],
    edge_count: u8,
    obligations: [CutObligation; CUT_MAX_OBLIGATIONS],
    obligation_count: u8,
    published: Option<CutManifest>,
}

impl CutCollector {
    /// Freeze the cut epoch and participant set. Any malformed, duplicate or
    /// over-capacity participant list is refused before a ticket exists.
    pub fn new(cut_epoch: u64, participants: &[CutParticipant]) -> Result<Self, CutDenial> {
        if cut_epoch == 0 || participants.is_empty() {
            return Err(CutDenial::InvalidScope);
        }
        if participants.len() > CUT_MAX_OWNERS {
            return Err(CutDenial::Capacity);
        }
        let mut pinned = [EMPTY_PARTICIPANT; CUT_MAX_OWNERS];
        for (index, participant) in participants.iter().enumerate() {
            if participant.owner == 0
                || participant.generation == 0
                || participant.required_admitted == 0
            {
                return Err(CutDenial::InvalidScope);
            }
            if participants[..index]
                .iter()
                .any(|other| other.owner == participant.owner)
            {
                return Err(CutDenial::DuplicateOwner);
            }
            pinned[index] = *participant;
        }
        Ok(Self {
            cut_epoch,
            participants: pinned,
            participant_count: participants.len() as u8,
            collected: [None; CUT_MAX_OWNERS],
            edges: [EMPTY_EDGE; CUT_MAX_EDGES],
            edge_count: 0,
            obligations: [EMPTY_OBLIGATION; CUT_MAX_OBLIGATIONS],
            obligation_count: 0,
            published: None,
        })
    }

    fn participant_index(&self, owner: u64) -> Option<usize> {
        self.participants[..self.participant_count as usize]
            .iter()
            .position(|participant| participant.owner == owner)
    }

    /// Add one causal edge. Owners must be in the frozen participant set and
    /// the original notify key must be unique across edges and obligations.
    pub fn add_edge(&mut self, edge: CutEdge) -> Result<(), CutDenial> {
        if self.published.is_some() {
            return Err(CutDenial::StalePublication);
        }
        if edge.source_owner == 0
            || edge.target_owner == 0
            || edge.source_owner == edge.target_owner
            || edge.source_seq == 0
            || edge.notify_key == 0
        {
            return Err(CutDenial::InvalidEdge);
        }
        if self.participant_index(edge.source_owner).is_none()
            || self.participant_index(edge.target_owner).is_none()
        {
            return Err(CutDenial::UnknownOwner);
        }
        if self.edge_count as usize >= CUT_MAX_EDGES {
            return Err(CutDenial::Capacity);
        }
        let count = self.edge_count as usize;
        if self.edges[..count]
            .iter()
            .any(|other| other.notify_key == edge.notify_key)
            || self.obligations[..self.obligation_count as usize]
                .iter()
                .any(|obligation| obligation.key == edge.notify_key)
        {
            return Err(CutDenial::DuplicateKey);
        }
        self.edges[count] = edge;
        self.edge_count += 1;
        Ok(())
    }

    /// Keep one UNKNOWN external-effect obligation (original key + durable
    /// reference). It is a marked limitation, not a completed outcome.
    pub fn add_obligation(&mut self, obligation: CutObligation) -> Result<(), CutDenial> {
        if self.published.is_some() {
            return Err(CutDenial::StalePublication);
        }
        if obligation.owner == 0 || obligation.key == 0 || obligation.durable_ref == 0 {
            return Err(CutDenial::InvalidObligation);
        }
        if self.participant_index(obligation.owner).is_none() {
            return Err(CutDenial::UnknownOwner);
        }
        if self.obligation_count as usize >= CUT_MAX_OBLIGATIONS {
            return Err(CutDenial::Capacity);
        }
        let count = self.obligation_count as usize;
        if self.obligations[..count]
            .iter()
            .any(|other| other.key == obligation.key)
            || self.edges[..self.edge_count as usize]
                .iter()
                .any(|edge| edge.notify_key == obligation.key)
        {
            return Err(CutDenial::DuplicateKey);
        }
        self.obligations[count] = obligation;
        self.obligation_count += 1;
        Ok(())
    }

    /// Submit an owner's watermark certificate for the pinned generation.
    /// Re-submission at the same generation may only advance watermarks.
    pub fn collect(&mut self, cut: OwnerCut) -> Result<(), CutDenial> {
        if self.published.is_some() {
            return Err(CutDenial::StalePublication);
        }
        let Some(index) = self.participant_index(cut.owner) else {
            return Err(CutDenial::UnknownOwner);
        };
        if cut.generation != self.participants[index].generation {
            return Err(CutDenial::StaleGeneration);
        }
        if !cut.is_ordered() {
            return Err(CutDenial::WatermarkConflict);
        }
        if let Some(previous) = self.collected[index] {
            if cut.admitted < previous.admitted
                || cut.completed < previous.completed
                || cut.delivered < previous.delivered
                || cut.acknowledged < previous.acknowledged
            {
                return Err(CutDenial::WatermarkRegression);
            }
        }
        self.collected[index] = Some(cut);
        Ok(())
    }

    /// Attempt the single publication of this cut.
    ///
    /// Returns `Pending` until every pinned owner certificate is present and
    /// closed above its required admission watermark; a causal gap refuses the
    /// attempt. `Pending` and `Rejected` leave the collector unpublished so a
    /// caller can submit advancing evidence and retry. Once committed, every
    /// further commit or collect attempt is `StalePublication`.
    pub fn try_commit(&mut self) -> CutDecision {
        if self.published.is_some() {
            return CutDecision::Rejected(CutDenial::StalePublication);
        }
        let count = self.participant_count as usize;
        let mut certificates = [EMPTY_OWNER_CUT; CUT_MAX_OWNERS];
        for (index, slot) in self.collected[..count].iter().enumerate() {
            let Some(certificate) = *slot else {
                return CutDecision::Pending(CutPending::MissingOwner);
            };
            certificates[index] = certificate;
        }

        // Affirmative causal contradictions are checked before completeness:
        // a target cannot have consumed past its own admission or past the
        // source's certified completion, and an edge cannot name a source
        // sequence the source never admitted.
        for edge in &self.edges[..self.edge_count as usize] {
            let Some(source_index) = self.participant_index(edge.source_owner) else {
                return CutDecision::Rejected(CutDenial::CausalGap);
            };
            let Some(target_index) = self.participant_index(edge.target_owner) else {
                return CutDecision::Rejected(CutDenial::CausalGap);
            };
            let source = certificates[source_index];
            let target = certificates[target_index];
            if edge.source_seq > source.admitted
                || edge.target_consumed_seq > target.admitted
                || edge.target_consumed_seq > source.completed
            {
                return CutDecision::Rejected(CutDenial::CausalGap);
            }
        }

        for (index, certificate) in certificates[..count].iter().enumerate() {
            if certificate.admitted < self.participants[index].required_admitted {
                return CutDecision::Pending(CutPending::AdmissionBelowTarget);
            }
        }
        for certificate in &certificates[..count] {
            if certificate.completed < certificate.admitted {
                return CutDecision::Pending(CutPending::CompletionPending);
            }
        }
        for certificate in &certificates[..count] {
            if certificate.delivered < certificate.completed {
                return CutDecision::Pending(CutPending::DeliveryPending);
            }
        }
        for certificate in &certificates[..count] {
            if certificate.acknowledged < certificate.delivered {
                return CutDecision::Pending(CutPending::AckPending);
            }
        }

        let manifest = CutManifest {
            cut_epoch: self.cut_epoch,
            owners: certificates,
            owner_count: self.participant_count,
            edges: self.edges,
            edge_count: self.edge_count,
            obligations: self.obligations,
            obligation_count: self.obligation_count,
        };
        self.published = Some(manifest);
        CutDecision::Committed(manifest)
    }

    /// The manifest already published by this collector, if any.
    pub fn manifest(&self) -> Option<&CutManifest> {
        self.published.as_ref()
    }

    pub fn is_published(&self) -> bool {
        self.published.is_some()
    }
}

/// A caller-declared isolated replay domain. This candidate model only admits
/// an isolated, read-only domain; it does not implement the isolation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayDomain {
    pub id: u64,
    pub read_only: bool,
}

impl ReplayDomain {
    pub const fn isolated_read_only(id: u64) -> Self {
        Self {
            id,
            read_only: true,
        }
    }
}

/// Kind of recorded, untrusted replay input named by the design.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayInputKind {
    Clock,
    Random,
    ToolResponse,
    RecordedOutput,
}

/// One recorded input or output reference. `recorded == false` marks an input
/// that is not safely replayable; it may be listed but is never returned by
/// [`ReplayManifest::read_recorded_input`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayInput {
    pub key: u64,
    pub kind: ReplayInputKind,
    pub model_version: u64,
    pub tool_version: u64,
    pub recorded: bool,
}

/// A caller-supplied record of an effect that already completed. This model
/// does not verify the receipt; it only prevents the recorded effect from
/// being replayed or reissued.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedEffect {
    pub key: u64,
    pub receipt_ref: u64,
}

/// Candidate effect classification carried by a replay manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectState {
    Completed,
    Unknown,
}

/// One bounded effect record. A `Completed` effect is read-only history; an
/// `Unknown` effect is a cut limitation that may only be reconciled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayEffect {
    pub key: u64,
    pub state: EffectState,
    pub receipt_ref: u64,
}

/// Why a replay or dependency notification was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayDenial {
    Invalid,
    Capacity,
    DuplicateKey,
    StalePublish,
    DomainNotReadOnly,
    NotRecorded,
    AlreadyCompleted,
    UnknownEffectReconcileOnly,
    UnknownDependency,
    DependencyConsumed,
    AlreadyNotified,
    NotUnknownEffect,
}

impl ReplayDenial {
    /// Host-side mapping to the existing `security::Error` values. This is a
    /// convenience classification, not a wire error code.
    pub const fn as_error(self) -> Error {
        use ReplayDenial::*;
        match self {
            Invalid | DomainNotReadOnly | NotRecorded | NotUnknownEffect => Error::Invalid,
            Capacity => Error::Capacity,
            StalePublish | AlreadyCompleted | AlreadyNotified | DependencyConsumed => Error::Stale,
            DuplicateKey | UnknownEffectReconcileOnly | UnknownDependency => Error::Conflict,
        }
    }
}

/// The preserved original reference for an UNKNOWN effect. It is a receipt
/// reference only: no effect action, capability or resend right follows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownEffectReconcile {
    pub key: u64,
    pub original_ref: u64,
}

/// The single permitted still-unconsumed dependency notification. It carries
/// only the original key and participant references, never an effect right.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DependencyNotification {
    pub notify_key: u64,
    pub source_owner: u64,
    pub target_owner: u64,
    pub source_seq: u64,
}

const EMPTY_INPUT: ReplayInput = ReplayInput {
    key: 0,
    kind: ReplayInputKind::Clock,
    model_version: 0,
    tool_version: 0,
    recorded: false,
};

const EMPTY_EFFECT: ReplayEffect = ReplayEffect {
    key: 0,
    state: EffectState::Unknown,
    receipt_ref: 0,
};

/// Candidate `F06.ReplayManifest`: bounded, read-only recorded-input view of
/// one committed cut plus the one-shot notification/reconcile references.
///
/// It carries no execution grant. [`ReplayManifest::revived_capability`] is
/// always `None`; new authority must come from the real current F13 owner.
#[derive(Clone, Debug)]
pub struct ReplayManifest {
    cut_epoch: u64,
    domain: ReplayDomain,
    inputs: [ReplayInput; REPLAY_MAX_INPUTS],
    input_count: u8,
    effects: [ReplayEffect; REPLAY_MAX_EFFECTS],
    effect_count: u8,
    dependencies: [CutEdge; CUT_MAX_EDGES],
    dependency_count: u8,
    notified: [u64; CUT_MAX_EDGES],
    notified_count: u8,
    obligations: [CutObligation; CUT_MAX_OBLIGATIONS],
    obligation_count: u8,
}

impl ReplayManifest {
    /// Build a read-only replay view for `cut`, refusing it unless the
    /// caller's current cut epoch is the one the cut was published in.
    ///
    /// `current_cut_epoch` is the caller's current anti-rollback head; a
    /// different epoch is stale (including an older published cut). The
    /// domain must be isolated and read-only. `completed_effects` are
    /// caller-supplied records of effects that already happened; they are
    /// never reissued. Cut obligations are automatically `Unknown` effects.
    pub fn new(
        cut: &CutManifest,
        current_cut_epoch: u64,
        domain: ReplayDomain,
        inputs: &[ReplayInput],
        completed_effects: &[RecordedEffect],
    ) -> Result<Self, ReplayDenial> {
        if current_cut_epoch != cut.cut_epoch() {
            return Err(ReplayDenial::StalePublish);
        }
        if domain.id == 0 {
            return Err(ReplayDenial::Invalid);
        }
        if !domain.read_only {
            return Err(ReplayDenial::DomainNotReadOnly);
        }
        if inputs.len() > REPLAY_MAX_INPUTS {
            return Err(ReplayDenial::Capacity);
        }
        if completed_effects.len() + cut.obligations().len() > REPLAY_MAX_EFFECTS {
            return Err(ReplayDenial::Capacity);
        }

        let mut replay_inputs = [EMPTY_INPUT; REPLAY_MAX_INPUTS];
        for (index, input) in inputs.iter().enumerate() {
            if input.key == 0 || input.model_version == 0 || input.tool_version == 0 {
                return Err(ReplayDenial::Invalid);
            }
            if inputs[..index].iter().any(|other| other.key == input.key) {
                return Err(ReplayDenial::DuplicateKey);
            }
            replay_inputs[index] = *input;
        }

        let mut effects = [EMPTY_EFFECT; REPLAY_MAX_EFFECTS];
        let mut effect_count = 0usize;
        for obligation in cut.obligations() {
            effects[effect_count] = ReplayEffect {
                key: obligation.key,
                state: EffectState::Unknown,
                receipt_ref: obligation.durable_ref,
            };
            effect_count += 1;
        }
        for (index, recorded) in completed_effects.iter().enumerate() {
            if recorded.key == 0 || recorded.receipt_ref == 0 {
                return Err(ReplayDenial::Invalid);
            }
            if completed_effects[..index]
                .iter()
                .any(|other| other.key == recorded.key)
                || cut
                    .obligations()
                    .iter()
                    .any(|obligation| obligation.key == recorded.key)
            {
                return Err(ReplayDenial::DuplicateKey);
            }
            effects[effect_count] = ReplayEffect {
                key: recorded.key,
                state: EffectState::Completed,
                receipt_ref: recorded.receipt_ref,
            };
            effect_count += 1;
        }

        let mut dependencies = [EMPTY_EDGE; CUT_MAX_EDGES];
        dependencies[..cut.edge_count()].copy_from_slice(cut.edges());
        let mut obligations = [EMPTY_OBLIGATION; CUT_MAX_OBLIGATIONS];
        obligations[..cut.obligation_count()].copy_from_slice(cut.obligations());

        Ok(Self {
            cut_epoch: cut.cut_epoch(),
            domain,
            inputs: replay_inputs,
            input_count: inputs.len() as u8,
            effects,
            effect_count: effect_count as u8,
            dependencies,
            dependency_count: cut.edge_count() as u8,
            notified: [0; CUT_MAX_EDGES],
            notified_count: 0,
            obligations,
            obligation_count: cut.obligation_count() as u8,
        })
    }

    pub const fn cut_epoch(&self) -> u64 {
        self.cut_epoch
    }

    pub const fn domain(&self) -> ReplayDomain {
        self.domain
    }

    pub fn inputs(&self) -> &[ReplayInput] {
        &self.inputs[..self.input_count as usize]
    }

    pub fn effects(&self) -> &[ReplayEffect] {
        &self.effects[..self.effect_count as usize]
    }

    pub fn dependencies(&self) -> &[CutEdge] {
        &self.dependencies[..self.dependency_count as usize]
    }

    pub fn obligations(&self) -> &[CutObligation] {
        &self.obligations[..self.obligation_count as usize]
    }

    /// This candidate manifest carries recorded data only. It never contains
    /// or produces a capability that could revive an old effect; the real
    /// current F13 owner must issue any new authority outside this module.
    pub const fn revived_capability(&self) -> Option<u64> {
        None
    }

    /// Read one recorded input. An unrecorded, listed-as-uncertain input and
    /// an unknown key both stop replay with `NotRecorded`.
    pub fn read_recorded_input(&self, key: u64) -> Result<ReplayInput, ReplayDenial> {
        let Some(input) = self.inputs().iter().find(|input| input.key == key) else {
            return Err(ReplayDenial::NotRecorded);
        };
        if !input.recorded {
            return Err(ReplayDenial::NotRecorded);
        }
        Ok(*input)
    }

    /// Attempt to replay/reissue the effect at `key`. Both an already
    /// completed effect and an UNKNOWN effect are refused; only reading
    /// recorded inputs or reconciling an UNKNOWN receipt is modelled.
    pub fn replay_effect(&self, key: u64) -> Result<(), ReplayDenial> {
        match self.effects().iter().find(|effect| effect.key == key) {
            None => Err(ReplayDenial::NotRecorded),
            Some(effect) if effect.state == EffectState::Completed => {
                Err(ReplayDenial::AlreadyCompleted)
            }
            Some(_) => Err(ReplayDenial::UnknownEffectReconcileOnly),
        }
    }

    /// Return the original receipt reference for an UNKNOWN effect. This is a
    /// read-only reconciliation reference; it never resends the effect. The
    /// same reference may be queried again.
    pub fn reconcile_unknown(&self, key: u64) -> Result<UnknownEffectReconcile, ReplayDenial> {
        match self.effects().iter().find(|effect| effect.key == key) {
            Some(effect) if effect.state == EffectState::Unknown => Ok(UnknownEffectReconcile {
                key: effect.key,
                original_ref: effect.receipt_ref,
            }),
            Some(_) => Err(ReplayDenial::NotUnknownEffect),
            None => Err(ReplayDenial::NotRecorded),
        }
    }

    /// Emit the original idempotent notification for a still-unconsumed
    /// dependency. A target that already consumed the source is refused; a
    /// second notification for the same key in this manifest is refused.
    pub fn notify_dependency(
        &mut self,
        notify_key: u64,
    ) -> Result<DependencyNotification, ReplayDenial> {
        let Some(edge) = self
            .dependencies()
            .iter()
            .find(|edge| edge.notify_key == notify_key)
            .copied()
        else {
            return Err(ReplayDenial::UnknownDependency);
        };
        if edge.target_consumed_seq >= edge.source_seq {
            return Err(ReplayDenial::DependencyConsumed);
        }
        let notified = self.notified_count as usize;
        if self.notified[..notified].contains(&notify_key) {
            return Err(ReplayDenial::AlreadyNotified);
        }
        if notified >= CUT_MAX_EDGES {
            return Err(ReplayDenial::Capacity);
        }
        self.notified[notified] = notify_key;
        self.notified_count += 1;
        Ok(DependencyNotification {
            notify_key: edge.notify_key,
            source_owner: edge.source_owner,
            target_owner: edge.target_owner,
            source_seq: edge.source_seq,
        })
    }

    /// Number of dependency notifications emitted by this manifest instance.
    pub const fn notification_count(&self) -> usize {
        self.notified_count as usize
    }
}
