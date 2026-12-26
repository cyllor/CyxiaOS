//! Candidate-only, unlinked F06 checkpoint-plan pure model (R7.10).
//!
//! This is a source-level candidate for the four logical interfaces in
//! `docs/design/v0.4/r7.10/modules/F06_Checkpoint_Recovery.md` (24-27, 33,
//! 35, 47, 51-62, 93-95, 137-150): `CheckpointPrepare`, `CheckpointCommit`,
//! `RestorePlan` and `PowerCheckpointPlan`. It deliberately complements
//! [`super::checkpoint_cut_v040`] instead of duplicating it: preparation
//! consumes the already-committed [`CutManifest`] (frozen cut id, closed
//! owner watermarks, causal edges and kept UNKNOWN obligations) from `F06.CutCollect` and
//! does not reimplement cut collection or replay.
//!
//! Modelled invariants:
//!
//! * [`CheckpointCoordinator::prepare`] accepts only a committed
//!   [`CutManifest`] that covers exactly the declared required owner set.
//!   The resulting [`CheckpointIntent`] freezes the cut id, root generation,
//!   owner certificates, scope, optional agent reference, deadline,
//!   retention budget, restore scope, target and captured authorization
//!   epoch. A prepare without a complete cut, with a partial owner set or
//!   with an unexpected owner is refused. A prepared checkpoint id can never
//!   be reused, so an old checkpoint cannot be modified in place.
//! * [`CheckpointCoordinator::commit`] is compare-and-swap on the model-local
//!   root generation: the intent's frozen generation must still be current
//!   and `next_generation` must be exactly `current + 1` (no rewind, no wrap,
//!   no skip). It also requires the non-zero F05 durable receipt reference,
//!   a non-zero workspace root and the exact frozen obligation list. Only
//!   then does it publish an immutable [`CheckpointManifest`]. An intent from
//!   an old generation and any reuse of an already-used checkpoint id are
//!   rejected.
//! * [`CheckpointCoordinator::abort_prepare`] releases only the unused
//!   preparation. Its [`CheckpointAbort`] result still carries every old
//!   UNKNOWN obligation; the used checkpoint id and root generation are not
//!   rewound and no old obligation is cleared.
//! * [`RestorePlan::plan`] creates candidates only when the checkpoint was
//!   prepared for the current target Profile/hardware generation/version and
//!   the current [`RestoreAuthorization`] names that same target. The
//!   authorization must be newer than the checkpoint's captured authorization
//!   epoch. The returned plan is only the permitted restore-scope bits plus
//!   the original obligations; it never carries or mints a capability and
//!   `grants_capability()` is always false.
//! * [`PowerCheckpointPlan::plan`] is only for an explicitly verified
//!   suspend path. It requires a matching suspend-platform proof, a
//!   new-dispatch close proof for that platform generation, all old
//!   obligations unchanged, and a matching stop-evidence reference for every
//!   frozen owner. It is only a candidate plan: `confirms_physical_stop()`
//!   is always false and `requires_platform_apply()` is true. No physical
//!   stop/enter/resume state is invented.
//!
//! Deliberately not modelled: real F05 durable publication, workspace roots
//! and storage, F02/F03/F04/F08/F12/F13/F14 owner gates, real owner
//! stop/barrier proofs, F13 authorization minting or revocation, F09 time
//! and deadline expiry, F12 charges, boot/clock/power/device epochs,
//! cross-owner atomicity, concurrency and any native syscall path. Every
//! `durable_receipt` or `evidence_ref` below is an opaque non-zero reference
//! supplied by the caller; this model cannot prove that the referenced
//! evidence exists. Design remains Proposed and all gates stay NOT_RUN.
//! The `*_MAX_*` constants are candidate model bounds, not frozen design
//! parameters.

use super::Error;
use super::checkpoint_cut_v040::{CutManifest, CutObligation, OwnerCut};

/// Schema version of this source-level candidate model (not an ABI).
pub const CHECKPOINT_PLAN_MODEL_VERSION: u16 = 1;

/// Model-local bound on the frozen owner set of one checkpoint.
pub const CHECKPOINT_MAX_OWNERS: usize = 4;

/// Model-local bound on kept UNKNOWN obligations of one checkpoint.
pub const CHECKPOINT_MAX_OBLIGATIONS: usize = 4;

/// Model-local bound on prepared-but-uncommitted intents.
pub const CHECKPOINT_MAX_PENDING: usize = 4;

/// Model-local bound on published immutable checkpoints.
pub const CHECKPOINT_MAX_CHECKPOINTS: usize = 4;

/// Model-local bound on checkpoint ids ever accepted by prepare.
pub const CHECKPOINT_MAX_ATTEMPTS: usize = 8;

/// Declared restore scope: logical state only.
pub const RESTORE_LOGICAL_STATE: u32 = 1 << 0;
/// Declared restore scope: immutable file/workspace root.
pub const RESTORE_FILE_ROOT: u32 = 1 << 1;
/// Declared restore scope: trusted model version reference.
pub const RESTORE_MODEL_VERSION: u32 = 1 << 2;
/// Declared restore scope: explicitly restorable execution state.
pub const RESTORE_EXECUTION_STATE: u32 = 1 << 3;
/// Declared restore scope: diagnostic references.
pub const RESTORE_DIAGNOSTIC: u32 = 1 << 4;

/// Every restore-scope bit this candidate model knows.
pub const RESTORE_ALL: u32 = RESTORE_LOGICAL_STATE
    | RESTORE_FILE_ROOT
    | RESTORE_MODEL_VERSION
    | RESTORE_EXECUTION_STATE
    | RESTORE_DIAGNOSTIC;

/// Host-model rejection reason. These are not wire errors and allocate no
/// syscall, errno or registry identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointPlanError {
    /// A caller-supplied id, scope, target, mask, deadline or budget is zero
    /// or malformed.
    InvalidRequest,
    /// A model-local pending/published/id bound was reached.
    Capacity,
    /// Prepare was called without a committed `CutCollect` manifest, or the
    /// supplied manifest does not have a complete, ordered owner set.
    NoCompleteCut,
    /// A required participant has no certificate in the supplied cut.
    PartialOwnerSet,
    /// The cut names an owner outside the declared required owner set.
    OwnerSetMismatch,
    /// The required-owner list (or cut certificate list) repeats one owner.
    DuplicateOwner,
    /// This checkpoint id has already been used by an earlier prepare. It is
    /// never reusable, including after an abort.
    CheckpointIdInUse,
    /// The intent's frozen root generation is not the current generation.
    StaleGeneration,
    /// `next_generation` is not exactly current + 1, or the generation would
    /// overflow.
    GenerationConflict,
    /// No live prepared intent exists for the requested checkpoint id.
    NoPreparedCheckpoint,
    /// Commit did not supply a non-zero F05 durable receipt reference.
    MissingDurableReceipt,
    /// Commit did not supply a non-zero workspace root reference.
    InvalidWorkspaceRoot,
    /// A commit obligation is malformed or does not belong to a frozen owner.
    InvalidObligation,
    /// The commit obligation list is not exactly the cut's frozen list.
    ObligationMismatch,
    /// Restore was requested without a current authorization.
    MissingAuthorization,
    /// The authorization is not newer than the checkpoint's captured epoch.
    StaleAuthorization,
    /// The authorization names another target than the current target.
    AuthorizationTargetMismatch,
    /// The checkpoint target is not the current hardware/version.
    SnapshotTargetMismatch,
    /// The checkpoint declares no restorable state at all.
    SnapshotNotRestorable,
    /// No restore item is both declared by the checkpoint and allowed by the
    /// current authorization.
    NothingAuthorized,
    /// Only the verified suspend path is modelled; hibernate and power-cut
    /// may not reuse this plan.
    UnsupportedPowerPath,
    /// The suspend platform proof is absent or incomplete.
    PlatformNotVerified,
    /// The platform proof is for another Profile/hardware generation.
    PlatformMismatch,
    /// New dispatch was not closed for this platform generation with proof.
    DispatchNotClosed,
    /// At least one frozen owner has no matching stop-evidence reference.
    StopEvidenceMissing,
    /// A stop-evidence entry names an owner outside the frozen set.
    UnexpectedStopOwner,
}

impl CheckpointPlanError {
    /// Host-side mapping to the existing `security::Error` values. This is a
    /// convenience classification, not a wire error code.
    pub const fn as_error(self) -> Error {
        use CheckpointPlanError::*;
        match self {
            InvalidRequest
            | NoCompleteCut
            | PartialOwnerSet
            | OwnerSetMismatch
            | DuplicateOwner
            | InvalidWorkspaceRoot
            | InvalidObligation
            | AuthorizationTargetMismatch
            | SnapshotTargetMismatch
            | SnapshotNotRestorable
            | UnsupportedPowerPath
            | PlatformMismatch
            | DispatchNotClosed
            | UnexpectedStopOwner => Error::Invalid,
            Capacity => Error::Capacity,
            CheckpointIdInUse | GenerationConflict | ObligationMismatch => Error::Conflict,
            StaleGeneration | StaleAuthorization => Error::Stale,
            NoPreparedCheckpoint => Error::Unknown,
            MissingDurableReceipt
            | MissingAuthorization
            | NothingAuthorized
            | PlatformNotVerified
            | StopEvidenceMissing => Error::Unauthorized,
        }
    }
}

/// Target Profile, hardware generation and ABI/version this checkpoint or
/// restore is declared for. All three fields are model-local identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoreTarget {
    pub profile_id: u64,
    pub hardware_generation: u64,
    pub version: u64,
}

impl RestoreTarget {
    pub const fn is_valid(self) -> bool {
        self.profile_id != 0 && self.hardware_generation != 0 && self.version != 0
    }
}

/// Input to `F06.CheckpointPrepare`. `root_generation` is the model-local
/// CAS generation the caller expects to be current. `required_owners` is the
/// declared complete owner set for the protected scope; every listed owner
/// must have a certificate in the committed cut and the cut may not name an
/// extra owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointPrepareRequest<'a> {
    pub checkpoint_id: u64,
    pub root_generation: u64,
    pub scope: u64,
    pub required_owners: &'a [u64],
    pub agent_ref: Option<u64>,
    pub deadline: u64,
    pub retention_budget: u64,
    pub restore_scope: u32,
    pub target: RestoreTarget,
    pub authorization_epoch: u64,
}

/// Frozen result of a successful candidate `CheckpointPrepare`.
///
/// It contains no authority and cannot be constructed outside this module:
/// the only way to obtain one is [`CheckpointCoordinator::prepare`], which
/// first verifies the committed cut, its exact owner coverage and the current
/// root generation. The coordinator keeps a copy; commit is addressed by the
/// frozen checkpoint id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointIntent {
    checkpoint_id: u64,
    cut: CutManifest,
    root_generation: u64,
    scope: u64,
    agent_ref: Option<u64>,
    deadline: u64,
    retention_budget: u64,
    restore_scope: u32,
    target: RestoreTarget,
    authorization_epoch: u64,
}

impl CheckpointIntent {
    /// The exact committed owner facts, including consumed and outstanding
    /// notification keys. No second lookup by epoch can substitute a different cut.
    pub const fn cut(&self) -> &CutManifest {
        &self.cut
    }

    pub const fn checkpoint_id(&self) -> u64 {
        self.checkpoint_id
    }

    /// The committed cut id frozen from `CutManifest::cut_epoch`.
    pub const fn cut_id(&self) -> u64 {
        self.cut.cut_epoch()
    }

    pub const fn root_generation(&self) -> u64 {
        self.root_generation
    }

    pub const fn owner_count(&self) -> usize {
        self.cut.owner_count()
    }

    pub fn owners(&self) -> &[OwnerCut] {
        self.cut.owners()
    }

    pub const fn obligation_count(&self) -> usize {
        self.cut.obligation_count()
    }

    pub fn obligations(&self) -> &[CutObligation] {
        self.cut.obligations()
    }

    pub const fn has_unknown_effects(&self) -> bool {
        self.cut.has_unknown_effects()
    }

    pub const fn scope(&self) -> u64 {
        self.scope
    }

    pub const fn agent_ref(&self) -> Option<u64> {
        self.agent_ref
    }

    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    pub const fn retention_budget(&self) -> u64 {
        self.retention_budget
    }

    pub const fn restore_scope(&self) -> u32 {
        self.restore_scope
    }

    pub const fn target(&self) -> RestoreTarget {
        self.target
    }

    /// Authorization epoch captured when the checkpoint was prepared. A
    /// restore authorization must be strictly newer than this value.
    pub const fn authorization_epoch(&self) -> u64 {
        self.authorization_epoch
    }
}

/// Input to `F06.CheckpointCommit`. `next_generation` is the CAS target
/// generation and must equal the current generation + 1. `durable_receipt`
/// is an opaque non-zero F05 durable-commit reference; this model cannot
/// verify it. `obligations` must equal the exact list frozen by prepare so
/// UNKNOWN effects cannot be silently dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointCommitRequest<'a> {
    pub next_generation: u64,
    pub workspace_root: u64,
    pub durable_receipt: u64,
    pub obligations: &'a [CutObligation],
}

/// Immutable candidate checkpoint manifest, constructible only by
/// [`CheckpointCoordinator::commit`]. It has no capability, no authority and
/// no mutable state. `generation` is the newly published root generation;
/// `parent_generation` is the generation the intent was prepared against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointManifest {
    checkpoint_id: u64,
    cut: CutManifest,
    generation: u64,
    parent_generation: u64,
    scope: u64,
    agent_ref: Option<u64>,
    deadline: u64,
    retention_budget: u64,
    restore_scope: u32,
    target: RestoreTarget,
    authorization_epoch: u64,
    workspace_root: u64,
    durable_receipt: u64,
}

impl CheckpointManifest {
    /// The exact committed owner facts, including consumed and outstanding
    /// notification keys. No second lookup by epoch can substitute a different cut.
    pub const fn cut(&self) -> &CutManifest {
        &self.cut
    }

    pub const fn checkpoint_id(&self) -> u64 {
        self.checkpoint_id
    }

    pub const fn cut_id(&self) -> u64 {
        self.cut.cut_epoch()
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn parent_generation(&self) -> u64 {
        self.parent_generation
    }

    pub const fn owner_count(&self) -> usize {
        self.cut.owner_count()
    }

    pub fn owners(&self) -> &[OwnerCut] {
        self.cut.owners()
    }

    pub const fn obligation_count(&self) -> usize {
        self.cut.obligation_count()
    }

    pub fn obligations(&self) -> &[CutObligation] {
        self.cut.obligations()
    }

    pub const fn has_unknown_effects(&self) -> bool {
        self.cut.has_unknown_effects()
    }

    pub const fn scope(&self) -> u64 {
        self.scope
    }

    pub const fn agent_ref(&self) -> Option<u64> {
        self.agent_ref
    }

    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    pub const fn retention_budget(&self) -> u64 {
        self.retention_budget
    }

    pub const fn restore_scope(&self) -> u32 {
        self.restore_scope
    }

    pub const fn target(&self) -> RestoreTarget {
        self.target
    }

    pub const fn authorization_epoch(&self) -> u64 {
        self.authorization_epoch
    }

    pub const fn workspace_root(&self) -> u64 {
        self.workspace_root
    }

    pub const fn durable_receipt(&self) -> u64 {
        self.durable_receipt
    }
}

/// Result of an aborted prepare. Only the unused preparation is released;
/// every old UNKNOWN obligation from the cut is still carried here and must
/// continue to be covered by its original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointAbort {
    checkpoint_id: u64,
    cut: CutManifest,
}

impl CheckpointAbort {
    /// The exact committed owner facts, including consumed and outstanding
    /// notification keys. No second lookup by epoch can substitute a different cut.
    pub const fn cut(&self) -> &CutManifest {
        &self.cut
    }

    pub const fn checkpoint_id(&self) -> u64 {
        self.checkpoint_id
    }

    pub const fn cut_id(&self) -> u64 {
        self.cut.cut_epoch()
    }

    /// The old obligations are retained, not released by the abort.
    pub const fn retained_obligation_count(&self) -> usize {
        self.cut.obligation_count()
    }

    pub fn retained_obligations(&self) -> &[CutObligation] {
        self.cut.obligations()
    }

    /// The prepared intent itself was released; obligations were not.
    pub const fn preparation_released(&self) -> bool {
        true
    }
}

/// Single-owner, single-generation candidate checkpoint coordinator.
///
/// It is a sequential pure state machine. The caller must serialize calls in
/// the real F06 coordinator; no lock or atomic protocol is provided. The
/// coordinator only records model-local generations and ids; it never
/// persists anything.
#[derive(Clone, Debug)]
pub struct CheckpointCoordinator {
    root_generation: u64,
    used_ids: [u64; CHECKPOINT_MAX_ATTEMPTS],
    used_count: u8,
    intents: [Option<CheckpointIntent>; CHECKPOINT_MAX_PENDING],
    checkpoints: [Option<CheckpointManifest>; CHECKPOINT_MAX_CHECKPOINTS],
}

impl CheckpointCoordinator {
    /// Start at a caller-provided current root generation. Zero is invalid.
    pub fn new(root_generation: u64) -> Result<Self, CheckpointPlanError> {
        if root_generation == 0 {
            return Err(CheckpointPlanError::InvalidRequest);
        }
        Ok(Self {
            root_generation,
            used_ids: [0; CHECKPOINT_MAX_ATTEMPTS],
            used_count: 0,
            intents: [None; CHECKPOINT_MAX_PENDING],
            checkpoints: [None; CHECKPOINT_MAX_CHECKPOINTS],
        })
    }

    pub const fn root_generation(&self) -> u64 {
        self.root_generation
    }

    pub fn pending_count(&self) -> usize {
        self.intents.iter().filter(|slot| slot.is_some()).count()
    }

    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints
            .iter()
            .filter(|slot| slot.is_some())
            .count()
    }

    pub fn pending_intent(&self, checkpoint_id: u64) -> Option<&CheckpointIntent> {
        self.intents
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|intent| intent.checkpoint_id == checkpoint_id)
    }

    pub fn checkpoint(&self, checkpoint_id: u64) -> Option<&CheckpointManifest> {
        self.checkpoints
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|manifest| manifest.checkpoint_id == checkpoint_id)
    }

    /// `F06.CheckpointPrepare`: verify a committed cut and freeze one intent.
    ///
    /// A missing/committed cut, incomplete owner coverage, duplicate owner,
    /// stale generation, reused id or a full model bound rejects the attempt
    /// without creating an intent.
    pub fn prepare(
        &mut self,
        cut: Option<&CutManifest>,
        request: &CheckpointPrepareRequest<'_>,
    ) -> Result<CheckpointIntent, CheckpointPlanError> {
        if request.checkpoint_id == 0
            || request.root_generation == 0
            || request.scope == 0
            || request.required_owners.is_empty()
            || request.required_owners.len() > CHECKPOINT_MAX_OWNERS
            || request.agent_ref == Some(0)
            || request.deadline == 0
            || request.retention_budget == 0
            || request.restore_scope == 0
            || request.restore_scope & !RESTORE_ALL != 0
            || !request.target.is_valid()
            || request.authorization_epoch == 0
        {
            return Err(CheckpointPlanError::InvalidRequest);
        }

        let cut = cut.ok_or(CheckpointPlanError::NoCompleteCut)?;
        if cut.cut_epoch() == 0
            || cut.owner_count() == 0
            || cut.owner_count() > CHECKPOINT_MAX_OWNERS
            || cut.obligation_count() > CHECKPOINT_MAX_OBLIGATIONS
        {
            return Err(CheckpointPlanError::NoCompleteCut);
        }
        for (index, owner) in cut.owners().iter().enumerate() {
            if owner.owner == 0
                || owner.generation == 0
                || owner.admitted == 0
                || !owner.is_ordered()
                || cut.owners()[..index]
                    .iter()
                    .any(|other| other.owner == owner.owner)
            {
                return Err(CheckpointPlanError::NoCompleteCut);
            }
        }
        for (index, owner) in request.required_owners.iter().enumerate() {
            if *owner == 0 {
                return Err(CheckpointPlanError::InvalidRequest);
            }
            if request.required_owners[..index].contains(owner) {
                return Err(CheckpointPlanError::DuplicateOwner);
            }
            if !cut
                .owners()
                .iter()
                .any(|certificate| certificate.owner == *owner)
            {
                return Err(CheckpointPlanError::PartialOwnerSet);
            }
        }
        if cut
            .owners()
            .iter()
            .any(|certificate| !request.required_owners.contains(&certificate.owner))
        {
            return Err(CheckpointPlanError::OwnerSetMismatch);
        }
        if cut.obligations().iter().any(|obligation| {
            obligation.owner == 0
                || obligation.key == 0
                || obligation.durable_ref == 0
                || !cut
                    .owners()
                    .iter()
                    .any(|owner| owner.owner == obligation.owner)
        }) {
            return Err(CheckpointPlanError::InvalidObligation);
        }
        if request.root_generation != self.root_generation {
            return Err(CheckpointPlanError::StaleGeneration);
        }
        if self.used_ids[..self.used_count as usize].contains(&request.checkpoint_id) {
            return Err(CheckpointPlanError::CheckpointIdInUse);
        }
        if self.used_count as usize >= CHECKPOINT_MAX_ATTEMPTS
            || self.intents.iter().all(|slot| slot.is_some())
            || self.checkpoints.iter().all(|slot| slot.is_some())
        {
            return Err(CheckpointPlanError::Capacity);
        }

        let intent = CheckpointIntent {
            checkpoint_id: request.checkpoint_id,
            cut: *cut,
            root_generation: request.root_generation,
            scope: request.scope,
            agent_ref: request.agent_ref,
            deadline: request.deadline,
            retention_budget: request.retention_budget,
            restore_scope: request.restore_scope,
            target: request.target,
            authorization_epoch: request.authorization_epoch,
        };
        let slot = self
            .intents
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(CheckpointPlanError::Capacity)?;
        self.used_ids[self.used_count as usize] = request.checkpoint_id;
        self.used_count += 1;
        self.intents[slot] = Some(intent);
        Ok(intent)
    }

    /// `F06.CheckpointCommit`: compare-and-swap the root generation and
    /// publish the immutable manifest.
    ///
    /// The intent stays live after a refused commit so the caller can repair
    /// evidence and retry, except that a successful commit consumes it. A
    /// commit absent a prepared complete cut, with a stale generation, with a
    /// wrong next generation, without a durable receipt/workspace root, or
    /// with a changed obligation list never publishes.
    pub fn commit(
        &mut self,
        checkpoint_id: u64,
        request: &CheckpointCommitRequest<'_>,
    ) -> Result<CheckpointManifest, CheckpointPlanError> {
        let index = self
            .intents
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|intent| intent.checkpoint_id == checkpoint_id)
            })
            .ok_or(CheckpointPlanError::NoPreparedCheckpoint)?;
        let intent = self.intents[index].ok_or(CheckpointPlanError::NoPreparedCheckpoint)?;
        if self.root_generation != intent.root_generation {
            return Err(CheckpointPlanError::StaleGeneration);
        }
        let next = self
            .root_generation
            .checked_add(1)
            .ok_or(CheckpointPlanError::GenerationConflict)?;
        if request.next_generation != next {
            return Err(CheckpointPlanError::GenerationConflict);
        }
        if request.workspace_root == 0 {
            return Err(CheckpointPlanError::InvalidWorkspaceRoot);
        }
        if request.durable_receipt == 0 {
            return Err(CheckpointPlanError::MissingDurableReceipt);
        }
        if request.obligations != intent.obligations() {
            return Err(CheckpointPlanError::ObligationMismatch);
        }
        if request.obligations.iter().any(|obligation| {
            obligation.owner == 0
                || obligation.key == 0
                || obligation.durable_ref == 0
                || !intent
                    .owners()
                    .iter()
                    .any(|owner| owner.owner == obligation.owner)
        }) {
            return Err(CheckpointPlanError::InvalidObligation);
        }
        if self
            .checkpoints
            .iter()
            .filter_map(|slot| slot.as_ref())
            .any(|manifest| manifest.checkpoint_id == checkpoint_id)
        {
            return Err(CheckpointPlanError::CheckpointIdInUse);
        }
        let slot = self
            .checkpoints
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(CheckpointPlanError::Capacity)?;

        let manifest = CheckpointManifest {
            checkpoint_id: intent.checkpoint_id,
            cut: intent.cut,
            generation: request.next_generation,
            parent_generation: intent.root_generation,
            scope: intent.scope,
            agent_ref: intent.agent_ref,
            deadline: intent.deadline,
            retention_budget: intent.retention_budget,
            restore_scope: intent.restore_scope,
            target: intent.target,
            authorization_epoch: intent.authorization_epoch,
            workspace_root: request.workspace_root,
            durable_receipt: request.durable_receipt,
        };
        self.intents[index] = None;
        self.checkpoints[slot] = Some(manifest);
        self.root_generation = request.next_generation;
        Ok(manifest)
    }

    /// Abort an uncommitted prepare. Only the prepared intent is removed; the
    /// returned record still carries every old UNKNOWN obligation. The used
    /// checkpoint id and the current root generation are intentionally not
    /// rewound.
    pub fn abort_prepare(
        &mut self,
        checkpoint_id: u64,
    ) -> Result<CheckpointAbort, CheckpointPlanError> {
        let index = self
            .intents
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|intent| intent.checkpoint_id == checkpoint_id)
            })
            .ok_or(CheckpointPlanError::NoPreparedCheckpoint)?;
        let intent = self.intents[index].ok_or(CheckpointPlanError::NoPreparedCheckpoint)?;
        self.intents[index] = None;
        Ok(CheckpointAbort {
            checkpoint_id: intent.checkpoint_id,
            cut: intent.cut,
        })
    }
}

/// `F06.RestorePlan` authorization for the current target. This is only a
/// model-local value; it is not an F13-issued capability and cannot be
/// validated for authenticity here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoreAuthorization {
    pub authorization_id: u64,
    pub authorization_epoch: u64,
    pub target: RestoreTarget,
    pub allowed_scope: u32,
}

impl RestoreAuthorization {
    pub const fn is_valid(self) -> bool {
        self.authorization_id != 0
            && self.authorization_epoch != 0
            && self.target.is_valid()
            && self.allowed_scope & !RESTORE_ALL == 0
    }
}

/// Candidate `F06.RestorePlan` result. It is a list of permitted restore
/// candidates plus the original obligations to reconcile, not a new
/// execution identity or a capability. `grants_capability()` is always false.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestorePlan {
    checkpoint_id: u64,
    checkpoint_generation: u64,
    target: RestoreTarget,
    authorization_id: u64,
    authorization_epoch: u64,
    restore_scope: u32,
    cut: CutManifest,
}

impl RestorePlan {
    /// `F06.RestorePlan`: create restore candidates only for the current
    /// target and a current allowed authorization.
    ///
    /// The checkpoint target must equal the current target, the authorization
    /// must name the same target and be strictly newer than the checkpoint's
    /// captured authorization epoch, and only the intersection of the
    /// checkpoint's declared restore scope and the authorization's allowed
    /// scope is returned.
    pub fn plan(
        checkpoint: &CheckpointManifest,
        current_target: &RestoreTarget,
        authorization: Option<&RestoreAuthorization>,
    ) -> Result<Self, CheckpointPlanError> {
        if !current_target.is_valid() {
            return Err(CheckpointPlanError::InvalidRequest);
        }
        let authorization = authorization.ok_or(CheckpointPlanError::MissingAuthorization)?;
        if !authorization.is_valid() {
            return Err(CheckpointPlanError::InvalidRequest);
        }
        if authorization.target != *current_target {
            return Err(CheckpointPlanError::AuthorizationTargetMismatch);
        }
        if checkpoint.target() != *current_target {
            return Err(CheckpointPlanError::SnapshotTargetMismatch);
        }
        if authorization.authorization_epoch <= checkpoint.authorization_epoch() {
            return Err(CheckpointPlanError::StaleAuthorization);
        }
        if checkpoint.restore_scope() == 0 {
            return Err(CheckpointPlanError::SnapshotNotRestorable);
        }
        let restore_scope = checkpoint.restore_scope() & authorization.allowed_scope;
        if restore_scope == 0 {
            return Err(CheckpointPlanError::NothingAuthorized);
        }

        Ok(Self {
            checkpoint_id: checkpoint.checkpoint_id(),
            checkpoint_generation: checkpoint.generation(),
            target: *current_target,
            authorization_id: authorization.authorization_id,
            authorization_epoch: authorization.authorization_epoch,
            restore_scope,
            cut: checkpoint.cut,
        })
    }

    /// The exact committed owner facts, including consumed and outstanding
    /// notification keys. No second lookup by epoch can substitute a different cut.
    pub const fn cut(&self) -> &CutManifest {
        &self.cut
    }

    pub const fn checkpoint_id(&self) -> u64 {
        self.checkpoint_id
    }

    pub const fn checkpoint_generation(&self) -> u64 {
        self.checkpoint_generation
    }

    pub const fn target(&self) -> RestoreTarget {
        self.target
    }

    pub const fn authorization_id(&self) -> u64 {
        self.authorization_id
    }

    pub const fn authorization_epoch(&self) -> u64 {
        self.authorization_epoch
    }

    /// Intersection of the checkpoint's declared restore scope and the
    /// current authorization's allowed scope.
    pub const fn restore_scope(&self) -> u32 {
        self.restore_scope
    }

    pub const fn obligation_count(&self) -> usize {
        self.cut.obligation_count()
    }

    pub fn obligations(&self) -> &[CutObligation] {
        self.cut.obligations()
    }

    pub const fn has_unknown_effects(&self) -> bool {
        self.cut.has_unknown_effects()
    }

    /// A restore plan is never a capability; a new execution identity must
    /// still be authorized by the real F13 owner.
    pub const fn grants_capability(&self) -> bool {
        false
    }
}

/// Power-transition path. Only [`PowerPath::Suspend`] may use the suspend
/// checkpoint plan; hibernate and power-cut are separate real-owner paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerPath {
    Suspend,
    Hibernate,
    PowerCut,
}

/// Opaque, non-zero reference to an actual verified suspend/resume platform
/// capability. This is not an F06-issued proof and this model cannot verify
/// it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuspendPlatformProof {
    pub profile_id: u64,
    pub hardware_generation: u64,
    pub evidence_ref: u64,
}

impl SuspendPlatformProof {
    pub const fn is_valid(self) -> bool {
        self.profile_id != 0 && self.hardware_generation != 0 && self.evidence_ref != 0
    }
}

/// Opaque proof that new dispatch/submit/rearm was closed for one platform
/// generation. A non-zero reference is necessary but the model cannot verify
/// the referenced owner acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchCloseProof {
    pub hardware_generation: u64,
    pub evidence_ref: u64,
}

/// Opaque stop-evidence reference for one frozen owner generation. This is
/// only a reference; it does not assert that hardware is stopped and it is
/// not a physical-stop ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerStopProof {
    pub owner: u64,
    pub generation: u64,
    pub evidence_ref: u64,
}

/// Input to the candidate `F06.PowerCheckpointPlan`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerCheckpointRequest<'a> {
    pub path: PowerPath,
    pub platform: SuspendPlatformProof,
    pub dispatch: DispatchCloseProof,
    pub stops: &'a [OwnerStopProof],
    pub obligations: &'a [CutObligation],
}

/// Candidate `F06.PowerCheckpointPlan` for an explicitly verified suspend
/// path only.
///
/// It records the fixed checkpoint, matching suspend-platform proof, dispatch
/// close proof, per-owner stop-evidence references and unchanged UNKNOWN
/// obligations. It is not an authority, not an `ENTERED` ACK and never
/// confirms a physical stop; actual F01/F08 platform authority still applies
/// the transition after its own real checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerCheckpointPlan {
    checkpoint_id: u64,
    cut: CutManifest,
    checkpoint_generation: u64,
    platform: SuspendPlatformProof,
    dispatch: DispatchCloseProof,
    stops: [OwnerStopProof; CHECKPOINT_MAX_OWNERS],
    stop_count: u8,
}

impl PowerCheckpointPlan {
    /// Freeze a selected F10 scope whose configuration owner also holds the
    /// F06 owner certificate. The deadline and mode expiry use the same
    /// monotonic nanosecond clock. Every accepted contract in that scope
    /// needs an exact retained obligation. No physical transition occurs
    /// here. The F10 owner releases its gate after an independent safe thaw.
    pub fn reserve_group(
        checkpoint: &CheckpointManifest,
        request: &PowerCheckpointRequest<'_>,
        group: &mut crate::control_plane::energy_policy_v040::GroupPower<'_>,
        now_ns: u64,
    ) -> Result<Self, Error> {
        let plan = Self::plan(checkpoint, request).map_err(|error| error.as_error())?;
        let state = group.state();
        let effective = state.effective().ok_or(Error::Busy)?;
        if now_ns >= checkpoint.deadline() || now_ns >= effective.expires_at_ns {
            return Err(Error::Stale);
        }
        if effective.scope.raw() != checkpoint.scope()
            || !checkpoint.owners().iter().any(|owner| {
                owner.owner == effective.owner.id && owner.generation == effective.owner.generation
            })
        {
            return Err(Error::Unauthorized);
        }
        if state.desired() != Some(effective)
            || state.committed() != Some(effective)
            || state.degradation().is_some()
        {
            return Err(Error::Busy);
        }
        let mut covered = 0;
        for obligation in checkpoint
            .obligations()
            .iter()
            .filter(|o| o.owner == effective.owner.id)
        {
            if state.accepted_obligation(obligation.key).is_none() {
                return Err(Error::Conflict);
            }
            covered += 1;
        }
        if covered != state.accepted_obligation_count() {
            return Err(Error::Conflict);
        }
        group.set_suspended(true).map_err(|_| Error::Busy)?;
        Ok(plan)
    }

    /// Only a verified suspend path with a matching platform proof, a closed
    /// new-dispatch proof, unchanged obligations and complete owner stop
    /// evidence produces a plan.
    pub fn plan(
        checkpoint: &CheckpointManifest,
        request: &PowerCheckpointRequest<'_>,
    ) -> Result<Self, CheckpointPlanError> {
        if request.path != PowerPath::Suspend {
            return Err(CheckpointPlanError::UnsupportedPowerPath);
        }
        let platform = request.platform;
        if !platform.is_valid() {
            return Err(CheckpointPlanError::PlatformNotVerified);
        }
        if platform.profile_id != checkpoint.target().profile_id
            || platform.hardware_generation != checkpoint.target().hardware_generation
        {
            return Err(CheckpointPlanError::PlatformMismatch);
        }
        if request.dispatch.evidence_ref == 0
            || request.dispatch.hardware_generation != platform.hardware_generation
        {
            return Err(CheckpointPlanError::DispatchNotClosed);
        }
        if request.obligations != checkpoint.obligations() {
            return Err(CheckpointPlanError::ObligationMismatch);
        }
        if request.obligations.iter().any(|obligation| {
            obligation.owner == 0
                || obligation.key == 0
                || obligation.durable_ref == 0
                || !checkpoint
                    .owners()
                    .iter()
                    .any(|owner| owner.owner == obligation.owner)
        }) {
            return Err(CheckpointPlanError::InvalidObligation);
        }
        if request.stops.len() > CHECKPOINT_MAX_OWNERS {
            return Err(CheckpointPlanError::Capacity);
        }
        for (index, stop) in request.stops.iter().enumerate() {
            if stop.owner == 0 || stop.generation == 0 || stop.evidence_ref == 0 {
                return Err(CheckpointPlanError::StopEvidenceMissing);
            }
            if request.stops[..index]
                .iter()
                .any(|other| other.owner == stop.owner)
            {
                return Err(CheckpointPlanError::DuplicateOwner);
            }
            let Some(owner) = checkpoint
                .owners()
                .iter()
                .find(|owner| owner.owner == stop.owner)
            else {
                return Err(CheckpointPlanError::UnexpectedStopOwner);
            };
            if owner.generation != stop.generation {
                return Err(CheckpointPlanError::StopEvidenceMissing);
            }
        }
        for owner in checkpoint.owners() {
            if !request
                .stops
                .iter()
                .any(|stop| stop.owner == owner.owner && stop.generation == owner.generation)
            {
                return Err(CheckpointPlanError::StopEvidenceMissing);
            }
        }

        let mut stops = [OwnerStopProof {
            owner: 0,
            generation: 0,
            evidence_ref: 0,
        }; CHECKPOINT_MAX_OWNERS];
        stops[..request.stops.len()].copy_from_slice(request.stops);
        Ok(Self {
            checkpoint_id: checkpoint.checkpoint_id(),
            cut: checkpoint.cut,
            checkpoint_generation: checkpoint.generation(),
            platform,
            dispatch: request.dispatch,
            stops,
            stop_count: request.stops.len() as u8,
        })
    }

    /// The exact committed owner facts, including consumed and outstanding
    /// notification keys. No second lookup by epoch can substitute a different cut.
    pub const fn cut(&self) -> &CutManifest {
        &self.cut
    }

    pub const fn checkpoint_id(&self) -> u64 {
        self.checkpoint_id
    }

    pub const fn cut_id(&self) -> u64 {
        self.cut.cut_epoch()
    }

    pub const fn checkpoint_generation(&self) -> u64 {
        self.checkpoint_generation
    }

    pub const fn platform(&self) -> SuspendPlatformProof {
        self.platform
    }

    pub const fn dispatch(&self) -> DispatchCloseProof {
        self.dispatch
    }

    pub const fn stop_count(&self) -> usize {
        self.stop_count as usize
    }

    pub fn stops(&self) -> &[OwnerStopProof] {
        &self.stops[..self.stop_count as usize]
    }

    pub const fn obligation_count(&self) -> usize {
        self.cut.obligation_count()
    }

    pub fn obligations(&self) -> &[CutObligation] {
        self.cut.obligations()
    }

    pub const fn has_unknown_effects(&self) -> bool {
        self.cut.has_unknown_effects()
    }

    /// Always false: this plan is not a physical stop, an `ENTERED` fact or
    /// any other platform-owner acknowledgement.
    pub const fn confirms_physical_stop(&self) -> bool {
        false
    }

    /// Always true: an actual platform authority must still apply the
    /// transition after its own real checks.
    pub const fn requires_platform_apply(&self) -> bool {
        true
    }
}
