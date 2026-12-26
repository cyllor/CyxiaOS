//! Candidate-only F13 `CapabilityValidate` bridge for static snapshot-read roots.
//!
//! This is a source-level candidate adapter that maps **one**
//! existing `StaticControlCaps` root shape into `cap_family_v1`:
//!
//! * only a depth-0 static root (`depth == 0`, zero parent fields) whose row
//!   state is live (`state == 1`) and whose `owner_group` is the static-root
//!   issuance sentinel `u32::MAX`;
//! * only the three read-only snapshot-view labels (`OperationsView`,
//!   `SecurityView`, `ControllerView`) with `object_kind == 12` and
//!   `rights == SNAPSHOT_READ`.
//!
//! Every other cap shape -- other labels/object kinds/right sets, a delegated
//! record (`depth > 0`), the rights-free kinds 9/10 and all non-root records --
//! is [`BridgeDenial::Unsupported`] and never becomes a [`ValidatedUse`].
//!
//! The bridged fields are copied 1:1: `cap_id`, `record_generation`, `holder`,
//! `target`, `object_kind`, `rights`, plus the candidate root watermark. The
//! bridge is **not** an F13 implementation and grants no new authority: it
//! can only add a refusal after the existing checks. The
//! `authorize_cap_use` / `unified_cap_publish` functions do not call it
//! themselves, and neither do publication or audit paths. The kernel
//! default enables `v040-cap-validate-native-gate-trial` (catalog signed
//! builds only), which forwards `v040-cap-validate-bridge-trial`: the
//! snapshot-view success paths of `lookup_current` (non-unified) and, with
//! `unified-cpu-pool`, `lookup_current_unified` / `lookup_current_authorized`
//! add a candidate recheck after every old check has passed, and the native
//! `read_snapshot` path adds the candidate per-view recheck. The design
//! remains Proposed; F13 stays NOT_RUN.
//!
//! With the `v040-cap-validate-bridge-trial` feature (the kernel default
//! enables it through `v040-cap-validate-native-gate-trial`; catalog signed
//! builds only), the protected `StaticControlCaps` table owns one revocation
//! watermark per issued root row (candidate single-owner state).
//! `current_static_root_observation` and `current_static_root_revocation`
//! read the current row record, label and table-owned watermark;
//! `validate_static_root_current` / `admit_static_root_current` re-read both
//! on every call. A gate is only a binding to the row record generation and
//! the watermark it was created at, not the watermark authority.
//! `revoke_static_root_current` advances the table watermark with checked
//! arithmetic (overflow closes the root); after a bump the old permit is
//! refused at `admit` and the row's old record generation is refused for a
//! new use. Those helpers stay behind the feature gate: the snapshot-view
//! success paths (`lookup_current` when not unified; `lookup_current_unified`
//! and `lookup_current_authorized` under `unified-cpu-pool`) call them only
//! after their old checks pass. The state is not durable and not linearized
//! across CPUs.
//!
//! Without the feature the pure caller-supplied [`StaticRootCandidateGate`]
//! model is unchanged: its gate-owned [`RootRevocation`] is re-read by
//! `validate` / `admit`, and [`StaticRootCandidateGate::revoke`] is the only
//! watermark bump.
//!
//! Not modelled (still open): a production-protected current-row read with
//! the lookups' `check_policy` (confirmed boot epoch/config digest),
//! the validated manifest and `can_act` role authority, the CPU0 placement
//! check, the label's `source_role`/authority requirement, `source_role`,
//! `deny_generation`, fenced-holder reasoning, `verify_live`, object lifetime,
//! a durable or linearized revocation-watermark authority (the candidate
//! table owner is single-owner and in-memory), reissuance of a record
//! generation after revocation, descendant delegation, creation/audit, and
//! the final atomic admission with the irreversible action. The bridge itself
//! does not validate the handle's row index; under the feature the table
//! accessor resolves and checks that index and generation. `owner_group` is
//! only checked against the static root sentinel; its meaning is not modelled.
//! The native candidate path relies on the existing `check_snapshot_view`
//! for the holder/target/boot-generation/role checks; it does not add
//! `check_policy`, manifest, `can_act`, placement or `verify_live` inputs.
//!
//! With the default-enabled `v040-cap-validate-native-gate-trial` kernel
//! feature (catalog signed builds only), the native `NativeControl.views`
//! snapshot-view table owns one candidate [`NativeViewCandidateGate`] per
//! bound view. Its `read_snapshot` path calls `validate` before the protected
//! snapshot copy and `admit` again immediately before it; `retire_role` bumps
//! that view's watermark. Recovery binds the same view label and target
//! to the next holder generation and a fresh selector in the same boot.
//! The gate is candidate single-owner CPU0 state in
//! the protected control block: not durable, not cross-CPU linearized, and it
//! only adds a check.

use super::Error;
use super::cap_family_v1::{
    FamilyDenial, FamilyRecord, RootRevocation, ValidatedUse, admit_use, validate_use,
};
use super::cap_record_v3::{CapRecordV3, Label, SNAPSHOT_READ};
#[cfg(feature = "v040-cap-validate-bridge-trial")]
use super::cap_record_v3::{StaticControlCaps, StaticRootRevocationState};
use crate::control_plane::Identity;

/// Schema version of this source-level candidate adapter.
pub const CAP_VALIDATE_BRIDGE_MODEL_VERSION: u16 = 1;

/// Why a static root observation did not become a validated use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeDenial {
    /// The capability shape has no lossless candidate mapping: it is not a
    /// snapshot-view static root, or it is outside the narrow label set.
    Unsupported,
    /// The current observation is a different root record/generation than the
    /// one this gate was created from (a new generation, holder, target,
    /// rights or object kind). The earlier gate cannot be widened.
    StaleObservation,
    /// The current table could not supply a row for this handle (missing
    /// row, or handle/record generation mismatch).
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    Table(Error),
    /// The candidate `cap_family_v1` check refused the use.
    Family(FamilyDenial),
}

impl BridgeDenial {
    /// Convenience host mapping to the existing `security::Error`; this is not
    /// a wire result.
    pub const fn as_error(self) -> Error {
        match self {
            BridgeDenial::Unsupported => Error::Unauthorized,
            BridgeDenial::StaleObservation => Error::Stale,
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            BridgeDenial::Table(error) => error,
            BridgeDenial::Family(denial) => denial.as_error(),
        }
    }
}

/// One currently observed `StaticControlCaps` row supplied by a protected
/// caller. It is a value, not a token: only the protected table owner can say
/// whether it is fresh.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticRootObservation {
    /// The protected handle: low 32 bits identify the row and the high 32
    /// bits carry the record generation (`lookup_record` compares it).
    pub handle: u64,
    /// The current row record.
    pub record: CapRecordV3,
    /// The current row label, stored beside the record in the table entry.
    pub label: Label,
}

impl StaticRootObservation {
    pub const fn new(handle: u64, record: CapRecordV3, label: Label) -> Self {
        Self {
            handle,
            record,
            label,
        }
    }
}

#[cfg(feature = "v040-cap-validate-bridge-trial")]
impl<const N: usize> StaticControlCaps<N> {
    /// Candidate-only gate bound to the table's current watermark.
    ///
    /// Refuses a closed root or a row whose record generation was left
    /// behind by a watermark bump. The gate is a value binding, not the
    /// owner of the revocation watermark.
    pub fn static_root_gate_current(
        &self,
        handle: u64,
    ) -> Result<StaticRootCandidateGate, BridgeDenial> {
        let observation = self
            .current_static_root_observation(handle)
            .map_err(BridgeDenial::Table)?;
        let state = self
            .current_static_root_revocation(handle)
            .map_err(BridgeDenial::Table)?;
        if state.is_closed() {
            return Err(BridgeDenial::Family(FamilyDenial::RootClosed));
        }
        if state.record_watermark() != state.watermark() {
            return Err(BridgeDenial::Family(FamilyDenial::StaleGeneration));
        }
        StaticRootCandidateGate::new(&observation, state.watermark())
    }

    /// Candidate-only current-row `CapabilityValidate`: read the actual table
    /// record, label and table-owned current watermark, then reuse the
    /// bridge/family checks.
    ///
    /// This does not replace the default `lookup_current` policy, manifest,
    /// source-role or placement checks. Under the feature, the snapshot-view
    /// success paths (`lookup_current` when not unified; the unified lookups
    /// under `unified-cpu-pool`) call it only after those old checks pass.
    pub fn validate_static_root_current(
        &self,
        gate: &StaticRootCandidateGate,
        holder: Identity,
        handle: u64,
        target: Identity,
        required_rights: u64,
    ) -> Result<ValidatedUse, BridgeDenial> {
        let observation = self
            .current_static_root_observation(handle)
            .map_err(BridgeDenial::Table)?;
        let state = self
            .current_static_root_revocation(handle)
            .map_err(BridgeDenial::Table)?;
        gate.validate_table_state(&observation, &state, holder, target, required_rights)
    }

    /// Candidate-only second check for a validated use: re-read the current
    /// table row and table-owned watermark before the permit comparison. No
    /// ALLOW is cached here.
    pub fn admit_static_root_current(
        &self,
        gate: &StaticRootCandidateGate,
        permit: &ValidatedUse,
        handle: u64,
    ) -> Result<(), BridgeDenial> {
        let observation = self
            .current_static_root_observation(handle)
            .map_err(BridgeDenial::Table)?;
        let state = self
            .current_static_root_revocation(handle)
            .map_err(BridgeDenial::Table)?;
        gate.admit_table_state(permit, &observation, &state)
    }
}

const SNAPSHOT_VIEW_KIND: u16 = 12;

fn is_snapshot_view_label(label: Label) -> bool {
    matches!(
        label,
        Label::OperationsView | Label::SecurityView | Label::ControllerView
    )
}

fn bridge_snapshot_record(
    record: &CapRecordV3,
    label: Label,
    root_revocation_generation: u64,
) -> Result<FamilyRecord, BridgeDenial> {
    if !record.is_valid() || root_revocation_generation == 0 {
        return Err(BridgeDenial::Family(FamilyDenial::InvalidRecord));
    }
    if record.depth != 0 || record.parent_cap_id != 0 || record.parent_generation != 0 {
        return Err(BridgeDenial::Unsupported);
    }
    if record.owner_group != u32::MAX {
        return Err(BridgeDenial::Unsupported);
    }
    if record.state != 1 {
        return Err(BridgeDenial::Family(FamilyDenial::StaleGeneration));
    }
    if record.object_kind != SNAPSHOT_VIEW_KIND
        || record.rights != SNAPSHOT_READ
        || !is_snapshot_view_label(label)
    {
        return Err(BridgeDenial::Unsupported);
    }
    Ok(FamilyRecord {
        cap_id: record.cap_id,
        record_generation: record.record_generation,
        holder: record.holder,
        target: record.target,
        object_kind: record.object_kind,
        rights: record.rights,
        depth: 0,
        parent_cap_id: 0,
        parent_record_generation: 0,
        root_cap_id: record.cap_id,
        root_revocation_generation,
    })
}

/// Map one observed static snapshot-read root to a `cap_family_v1` root record.
///
/// `root_revocation_generation` is the candidate watermark at which the root
/// is being bridged (the gate stores the record once; a later watermark bump
/// therefore invalidates it). Any non-root shape or unsupported label, kind,
/// right set or owner group returns [`BridgeDenial::Unsupported`]; an invalid
/// record or non-live state fails closed with the matching family denial. The
/// handle generation must equal the record generation as in
/// `StaticControlCaps::lookup_record`.
pub fn bridge_static_root(
    observation: &StaticRootObservation,
    root_revocation_generation: u64,
) -> Result<FamilyRecord, BridgeDenial> {
    let bridged = bridge_snapshot_record(
        &observation.record,
        observation.label,
        root_revocation_generation,
    )?;
    if observation.handle >> 32 != observation.record.record_generation {
        return Err(BridgeDenial::Family(FamilyDenial::StaleGeneration));
    }
    if !bridged.is_well_formed() {
        return Err(BridgeDenial::Unsupported);
    }
    Ok(bridged)
}

/// Map one protected native `NativeControl.views` snapshot-view record to a
/// `cap_family_v1` root record.
///
/// The native view row has no `StaticControlCaps` handle: its
/// `record_generation` is the boot epoch and its selector is the `cap_id`, so
/// this entry applies the same shape checks as [`bridge_static_root`] without
/// the `handle >> 32 == record_generation` comparison. The caller supplies
/// the view-owned candidate watermark. This is a candidate adapter, not an
/// authorization.
#[cfg(feature = "v040-cap-validate-bridge-trial")]
pub fn bridge_native_snapshot_view(
    record: &CapRecordV3,
    label: Label,
    root_revocation_generation: u64,
) -> Result<FamilyRecord, BridgeDenial> {
    let bridged = bridge_snapshot_record(record, label, root_revocation_generation)?;
    // FamilyRecord does not encode source_role or deny_generation. Accept
    // only the native row shape issued by NativeControl::bind_view.
    let (role, _, _, _) = label
        .requirement(record.source_role)
        .map_err(BridgeDenial::Table)?;
    if !bridged.is_well_formed()
        || record.source_role != u32::from(role.id())
        || record.deny_generation != 0
    {
        return Err(BridgeDenial::Unsupported);
    }
    Ok(bridged)
}

/// Candidate per-view gate for one `NativeControl.views` snapshot-view row.
///
/// The native view table owns one value beside the row (see the
/// `v040-cap-validate-native-gate-trial` kernel feature). The gate owns the
/// candidate root watermark and the record bridged at that watermark, so a
/// watermark bump invalidates both the record generation and every permit.
/// It is single-owner CPU0 candidate state, not a durable or cross-CPU
/// linearized authority, and it grants no new use.
#[cfg(feature = "v040-cap-validate-bridge-trial")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeViewCandidateGate {
    root: RootRevocation,
    root_record: FamilyRecord,
    label: Label,
}

#[cfg(feature = "v040-cap-validate-bridge-trial")]
impl NativeViewCandidateGate {
    /// Bind one native snapshot-view record at the view table's candidate
    /// watermark. A zero watermark is refused. Resident recovery must use
    /// [`Self::rebind`] on the previous gate.
    pub fn new(
        record: &CapRecordV3,
        label: Label,
        initial_watermark: u64,
    ) -> Result<Self, BridgeDenial> {
        let root_record = bridge_native_snapshot_view(record, label, initial_watermark)?;
        Ok(Self {
            root: RootRevocation::new(root_record.cap_id, initial_watermark),
            root_record,
            label,
        })
    }

    /// Stage a replacement for a retired signed view. The resident allocates
    /// increasing low-16-bit selectors within the boot and advances the
    /// authenticated holder by exactly one generation. Keep the revoked gate
    /// intact until the protected store has accepted the replacement grant.
    pub fn rebind(&self, record: &CapRecordV3, label: Label) -> Result<Self, BridgeDenial> {
        if self.is_closed() {
            return Err(BridgeDenial::Family(FamilyDenial::RootClosed));
        }
        let old = self.root_record;
        if self.watermark() <= old.root_revocation_generation
            || label != self.label
            || record.record_generation != old.record_generation
            || record.target != old.target
            || record.holder.id != old.holder.id
            || old.holder.generation.checked_add(1) != Some(record.holder.generation)
            || record.cap_id <= old.cap_id
            || record.cap_id >> 16 != old.cap_id >> 16
        {
            return Err(BridgeDenial::StaleObservation);
        }
        Self::new(record, label, self.watermark())
    }

    pub const fn root_cap_id(&self) -> u64 {
        self.root_record.root_cap_id
    }

    pub const fn watermark(&self) -> u64 {
        self.root.generation()
    }

    pub const fn is_closed(&self) -> bool {
        self.root.is_closed()
    }

    pub const fn root_record(&self) -> FamilyRecord {
        self.root_record
    }

    /// Explicit view revocation: advance this view's candidate watermark so
    /// every validated use from an earlier watermark fails closed at `admit`.
    pub fn revoke(&mut self) -> Result<u64, FamilyDenial> {
        self.root.revoke()
    }

    /// The protected owner checks the exact issued row before retiring it.
    /// A replay for an already fenced row must preserve its watermark.
    pub fn needs_revocation(
        &self,
        record: &CapRecordV3,
        label: Label,
    ) -> Result<bool, BridgeDenial> {
        let current = self.current_root(record, label)?;
        Ok(!self.is_closed() && self.watermark() == current.root_revocation_generation)
    }

    fn current_root(
        &self,
        record: &CapRecordV3,
        label: Label,
    ) -> Result<FamilyRecord, BridgeDenial> {
        let current = bridge_native_snapshot_view(
            record,
            label,
            self.root_record.root_revocation_generation,
        )?;
        if label != self.label || current != self.root_record {
            return Err(BridgeDenial::StaleObservation);
        }
        Ok(current)
    }

    /// Validate a use against the view's current record shape and watermark.
    pub fn validate(
        &self,
        record: &CapRecordV3,
        label: Label,
        holder: Identity,
        target: Identity,
        required_rights: u64,
    ) -> Result<ValidatedUse, BridgeDenial> {
        let current = self.current_root(record, label)?;
        validate_use(&current, &self.root, holder, target, required_rights)
            .map_err(BridgeDenial::Family)
    }

    /// Second, current-watermark check for a previously validated use.
    pub fn admit(
        &self,
        permit: &ValidatedUse,
        record: &CapRecordV3,
        label: Label,
    ) -> Result<(), BridgeDenial> {
        let current = self.current_root(record, label)?;
        admit_use(permit, &current, &self.root).map_err(BridgeDenial::Family)
    }
}

/// Candidate static-root gate for one observed snapshot-read root.
///
/// Without the bridge feature the gate owns the candidate
/// [`RootRevocation`] it consults and stores the root record bridged at
/// construction with that watermark. Under the feature the protected table
/// state owns the watermark: `validate_static_root_current` /
/// `admit_static_root_current` use the table state and treat the gate only as
/// the binding to the record and the watermark it was created at. It is not
/// stored in a protected table and is not a security authority.
#[derive(Debug, Eq, PartialEq)]
pub struct StaticRootCandidateGate {
    root: RootRevocation,
    root_record: FamilyRecord,
}

impl StaticRootCandidateGate {
    /// Build the candidate gate for one supported current observation. The
    /// initial watermark is caller-supplied candidate input: no durable root
    /// revocation generation exists in the existing record.
    pub fn new(
        observation: &StaticRootObservation,
        initial_watermark: u64,
    ) -> Result<Self, BridgeDenial> {
        let root_record = bridge_static_root(observation, initial_watermark)?;
        Ok(Self {
            root: RootRevocation::new(root_record.cap_id, initial_watermark),
            root_record,
        })
    }

    pub const fn root_cap_id(&self) -> u64 {
        self.root_record.root_cap_id
    }

    pub const fn watermark(&self) -> u64 {
        self.root.generation()
    }

    pub const fn root_record(&self) -> FamilyRecord {
        self.root_record
    }

    /// Explicit root revocation: advance the candidate watermark so every
    /// validated use from an earlier watermark fails closed at `admit`.
    pub fn revoke(&mut self) -> Result<u64, FamilyDenial> {
        self.root.revoke()
    }

    fn current_root(
        &self,
        observation: &StaticRootObservation,
    ) -> Result<FamilyRecord, BridgeDenial> {
        let record = bridge_static_root(observation, self.root_record.root_revocation_generation)?;
        if record != self.root_record {
            return Err(BridgeDenial::StaleObservation);
        }
        Ok(record)
    }

    /// Validate a use against the current observation and the gate's current
    /// watermark. Reads the watermark again on every call.
    pub fn validate(
        &self,
        observation: &StaticRootObservation,
        holder: Identity,
        target: Identity,
        required_rights: u64,
    ) -> Result<ValidatedUse, BridgeDenial> {
        let record = self.current_root(observation)?;
        validate_use(&record, &self.root, holder, target, required_rights)
            .map_err(BridgeDenial::Family)
    }

    /// Second current-watermark check for a previously validated use. Calls
    /// `cap_family_v1::admit_use`, which refuses a permit validated before
    /// `revoke`.
    pub fn admit(
        &self,
        permit: &ValidatedUse,
        observation: &StaticRootObservation,
    ) -> Result<(), BridgeDenial> {
        let record = self.current_root(observation)?;
        admit_use(permit, &record, &self.root).map_err(BridgeDenial::Family)
    }
}

#[cfg(feature = "v040-cap-validate-bridge-trial")]
impl StaticRootCandidateGate {
    /// The table's protected state is authoritative: a closed root, a
    /// watermark bump that left the row's current record generation behind,
    /// or a gate bound to another watermark is refused before any use.
    fn check_table_watermark(
        record: &FamilyRecord,
        state: &StaticRootRevocationState,
    ) -> Result<(), BridgeDenial> {
        if record.root_cap_id != state.root_cap_id() {
            return Err(BridgeDenial::Family(FamilyDenial::RootMismatch));
        }
        if state.is_closed() {
            return Err(BridgeDenial::Family(FamilyDenial::RootClosed));
        }
        if state.record_watermark() != state.watermark()
            || record.root_revocation_generation != state.watermark()
        {
            return Err(BridgeDenial::Family(FamilyDenial::StaleGeneration));
        }
        Ok(())
    }

    fn validate_table_state(
        &self,
        observation: &StaticRootObservation,
        state: &StaticRootRevocationState,
        holder: Identity,
        target: Identity,
        required_rights: u64,
    ) -> Result<ValidatedUse, BridgeDenial> {
        let record = self.current_root(observation)?;
        Self::check_table_watermark(&record, state)?;
        validate_use(&record, state.root(), holder, target, required_rights)
            .map_err(BridgeDenial::Family)
    }

    fn admit_table_state(
        &self,
        permit: &ValidatedUse,
        observation: &StaticRootObservation,
        state: &StaticRootRevocationState,
    ) -> Result<(), BridgeDenial> {
        let record = self.current_root(observation)?;
        Self::check_table_watermark(&record, state)?;
        admit_use(permit, &record, state.root()).map_err(BridgeDenial::Family)
    }
}
