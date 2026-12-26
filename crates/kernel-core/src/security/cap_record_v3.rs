//! Canonical CapRecord v3 and protected static-control capability registry.
//! No user can manufacture a record/handle by changing wire fields. Root
//! issuance requires a confirmed durable boot, actual role registry and
//! the independently signed startup catalog. This module covers static
//! control roots, not general business object creation/derived-cap graph.
#[cfg(feature = "v040-cap-validate-bridge-trial")]
use super::cap_family_v1::{FamilyDenial, RootRevocation};
#[cfg(feature = "unified-cpu-pool")]
use super::unified_cap_publish::{
    AuthorityEpoch, CpuPlacement, CurrentAuthorityEpoch, RevocationState, UseObservation,
    decide_capability_use, decide_placement,
};
use super::{Error, durable_role_epoch_v0199::ConfirmedBootPolicy};
use crate::control_plane::{
    Identity,
    role_manifest_v0199::{self as rm, NativeRoleManifest, Role, ValidatedRoleManifest},
};
/// Validate a signed file client's existing, monotonically issued selector
/// chain under its single CPU3 owner. The lookup must return the unique live
/// parent of each child. This is not a general family gate: it neither locks
/// another owner nor performs final authorization, ACL checks or admission.
pub fn check_selector_lineage(
    root: u64,
    leaf: u64,
    mut parent_of: impl FnMut(u64) -> Result<u64, Error>,
) -> Result<(), Error> {
    if root == 0 || leaf == 0 || root == leaf {
        return Err(Error::Invalid);
    }
    let mut child = leaf;
    for _ in 0..8 {
        if child <= root {
            return Err(Error::Stale);
        }
        let parent = parent_of(child)?;
        if parent == root {
            return Ok(());
        }
        if parent <= root || parent >= child {
            return Err(Error::Stale);
        }
        child = parent;
    }
    Err(Error::Stale)
}

pub const RECORD_BYTES: usize = 128;
pub const IPC_SEND: u64 = 1 << 16;
pub const IPC_RECV: u64 = 1 << 17;
pub const PLAN_PUBLISH: u64 = 1 << 26;
pub const CONTROL_DECISION: u64 = 1 << 27;
pub const SNAPSHOT_READ: u64 = 1 << 28;
fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapRecordV3 {
    pub cap_id: u64,
    pub holder: Identity,
    pub target: Identity,
    pub parent_cap_id: u64,
    pub parent_generation: u64,
    pub deny_generation: u64,
    pub rights: u64,
    pub object_kind: u16,
    pub state: u16,
    pub depth: u16,
    pub source_role: u32,
    pub owner_group: u32,
    pub record_generation: u64,
}
impl CapRecordV3 {
    fn valid(&self) -> bool {
        if self.cap_id == 0
            || !self.holder.valid()
            || self.target.generation == 0
            || self.record_generation == 0
            || !(1..=3).contains(&self.state)
            || self.depth > 8
            || !(1..=15).contains(&self.source_role)
            || !(self.owner_group <= 15 || self.owner_group == u32::MAX)
        {
            return false;
        }
        if if self.depth == 0 {
            self.parent_cap_id != 0 || self.parent_generation != 0
        } else {
            self.parent_cap_id == 0
                || self.parent_generation == 0
                || self.parent_cap_id == self.cap_id
        } {
            return false;
        }
        let mask = match self.object_kind {
            1 => 0b1110,
            2 => (1 << 8) | (1 << 9) | (1 << 13),
            3 => (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14),
            4 => IPC_SEND | IPC_RECV,
            5 => 1 << 24,
            6 => 1 << 25,
            7 => PLAN_PUBLISH,
            8 => {
                if self.rights & CONTROL_DECISION != 0 {
                    CONTROL_DECISION
                } else {
                    IPC_SEND | IPC_RECV
                }
            }
            9 | 10 => 0,
            11 => 1,
            12 => SNAPSHOT_READ,
            _ => return false,
        };
        self.rights & !mask == 0
    }

    /// Read-only validity predicate for a record already decoded from a
    /// protected source. Does not authenticate the holder or authorize use.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.valid()
    }

    /// Match a protected snapshot record to the exact authenticated caller,
    /// generation and live native target. Deployment handle resolution is a
    /// separate step performed by the architecture capability table.
    pub fn check_snapshot_view(
        &self,
        holder: Identity,
        target: Identity,
        generation: u64,
        role: Role,
    ) -> Result<(), Error> {
        if !self.valid()
            || self.object_kind != 12
            || self.rights != SNAPSHOT_READ
            || role.allowed_caps() & rm::SNAPSHOT == 0
            || !target.valid()
            || self.source_role != u32::from(role.id())
            || self.owner_group != u32::MAX
            || self.depth != 0
            || self.holder.id != holder.id
            || self.target.id != target.id
        {
            return Err(Error::Unauthorized);
        }
        if self.state != 1
            || self.holder != holder
            || self.target != target
            || self.record_generation != generation
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Check the record returned by the native EXECUTOR_RPC lookup. The
    /// selector identifies the table slot and record generation. Reports
    /// retain the protected cap ID so that a different slot cannot take
    /// custody of accepted work.
    pub(crate) fn executor_cap_id(
        self,
        holder: Identity,
        target: Identity,
        selector: u64,
    ) -> Result<u64, Error> {
        if !self.valid()
            || self.object_kind != 8
            || self.rights != IPC_SEND
            || self.source_role as u64 != super::file_auth_v3::FILE_SERVICE_ROLE
            || self.owner_group != u32::MAX
            || self.depth != 0
            || self.holder.id != holder.id
            || self.target.id != target.id
        {
            return Err(Error::Unauthorized);
        }
        if self.state != 1
            || self.record_generation != selector >> 32
            || self.holder != holder
            || self.target != target
        {
            return Err(Error::Stale);
        }
        Ok(self.cap_id)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != 128
            || u32at(b, 0) != 0x43594350
            || u16at(b, 4) != 3
            || u16at(b, 6) != 128
            || u16at(b, 86) != 0
            || b[104..].iter().any(|&v| v != 0)
        {
            return Err(Error::Invalid);
        }
        let r = Self {
            cap_id: u64at(b, 8),
            holder: Identity {
                id: u64at(b, 16),
                generation: u64at(b, 24),
            },
            target: Identity {
                id: u64at(b, 32),
                generation: u64at(b, 40),
            },
            parent_cap_id: u64at(b, 48),
            parent_generation: u64at(b, 56),
            deny_generation: u64at(b, 64),
            rights: u64at(b, 72),
            object_kind: u16at(b, 80),
            state: u16at(b, 82),
            depth: u16at(b, 84),
            source_role: u32at(b, 88),
            owner_group: u32at(b, 92),
            record_generation: u64at(b, 96),
        };
        if !r.valid() {
            return Err(Error::Invalid);
        }
        Ok(r)
    }
    pub fn encode(self) -> Result<[u8; 128], Error> {
        if !self.valid() {
            return Err(Error::Invalid);
        }
        let mut b = [0; 128];
        put32(&mut b, 0, 0x43594350);
        put16(&mut b, 4, 3);
        put16(&mut b, 6, 128);
        for (at, v) in [
            (8, self.cap_id),
            (16, self.holder.id),
            (24, self.holder.generation),
            (32, self.target.id),
            (40, self.target.generation),
            (48, self.parent_cap_id),
            (56, self.parent_generation),
            (64, self.deny_generation),
            (72, self.rights),
            (96, self.record_generation),
        ] {
            put64(&mut b, at, v);
        }
        put16(&mut b, 80, self.object_kind);
        put16(&mut b, 82, self.state);
        put16(&mut b, 84, self.depth);
        put32(&mut b, 88, self.source_role);
        put32(&mut b, 92, self.owner_group);
        Ok(b)
    }
}
/// Internal protected labels, NOT additional wire ABI or new cap bits.
/// Distinct actual endpoint objects are allocated by the boot registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Label {
    OperationsView,
    SecurityView,
    ControllerView,
    AdviceSend,
    FindingSend,
    DecisionRegister,
    ControlAux,
    Publish,
    FindingReceive,
    AdviceReceive,
    DecisionSend,
    DecisionReceive,
}
impl Label {
    pub(super) fn requirement(self, source_role: u32) -> Result<(Role, u64, u16, u64), Error> {
        use Label::*;
        Ok(match self {
            OperationsView => (Role::Operations, rm::SNAPSHOT, 12, SNAPSHOT_READ),
            SecurityView => (Role::Security, rm::SNAPSHOT, 12, SNAPSHOT_READ),
            ControllerView => (
                Role::DeterministicController,
                rm::SNAPSHOT,
                12,
                SNAPSHOT_READ,
            ),
            AdviceSend => (Role::Operations, rm::SEND_ADVICE, 4, IPC_SEND),
            // These are the existing directional IPC flows in §2.0/6.1,
            // not new privilege bits. The signed endpoint catalog must
            // bind the exact receiver/sender object and generation.
            AdviceReceive => (
                Role::DeterministicController,
                rm::DECISION_REGISTER,
                4,
                IPC_RECV,
            ),
            DecisionSend => (
                Role::DeterministicController,
                rm::DECISION_REGISTER,
                4,
                IPC_SEND,
            ),
            DecisionReceive => (Role::Publisher, rm::READ_DECISIONS, 4, IPC_RECV),
            FindingSend => (Role::Security, rm::SEND_FINDING, 4, IPC_SEND),
            DecisionRegister => (
                Role::DeterministicController,
                rm::DECISION_REGISTER,
                8,
                CONTROL_DECISION,
            ),
            Publish => (Role::Publisher, rm::PUBLISH_PLAN, 7, PLAN_PUBLISH),
            FindingReceive => (Role::Supervisor, rm::FINDING_REVIEW, 4, IPC_RECV),
            // One canonical CONTROL_AUX label; individual ops remain
            // restricted by the real manifest and ControlRPC whitelist.
            ControlAux => match source_role {
                2 => (
                    Role::DeterministicController,
                    rm::ADVICE_DISPOSITION,
                    8,
                    IPC_SEND,
                ),
                3 => (Role::ModelManager, rm::MODEL_MANAGE, 8, IPC_SEND),
                8 => (Role::Publisher, rm::READ_DECISIONS, 8, IPC_SEND),
                9 => (Role::Validator, rm::VALIDATION_REGISTER, 8, IPC_SEND),
                10 => (Role::Learner, rm::CANDIDATE_SUBMIT, 8, IPC_SEND),
                11 => (Role::Supervisor, rm::AUDIT_READ, 8, IPC_SEND),
                _ => return Err(Error::Unauthorized),
            },
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    label: Label,
    record: CapRecordV3,
}
/// Default-off candidate authority facts for one static capability lookup.
///
/// These are candidate inputs supplied by a protected adapter, not frozen G1
/// wire fields. The grant/current authority epochs were not part of
/// `CapRecordV3`; the caller supplies both and any mismatch fails closed.
/// `placement` is the only place a CPU locator is consulted; the CPU id never
/// participates in authority.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnifiedLookupContext {
    /// Authority epoch presented by the capability grant.
    pub grant_authority_epoch: AuthorityEpoch,
    /// Current scope authority epoch from an independent protected source.
    /// `Unavailable` fails closed and must never be replaced with boot_epoch.
    pub current_authority_epoch: CurrentAuthorityEpoch,
    pub current_revocation: RevocationState,
    pub placement: CpuPlacement,
}
/// Current protected state observed at a capability-use site.
///
/// Every field is supplied by the protected owner of the current table/object
/// state, never copied from the `CapRecordV3` under validation. The grant and
/// the current snapshot therefore compare independent values; changing only
/// the current capability or object generation must yield `Stale`.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentCapabilityUse {
    /// Current scope authority epoch from an independent protected owner.
    pub authority_epoch: CurrentAuthorityEpoch,
    /// Current capability id and record generation.
    pub capability: Identity,
    /// Current object identity and generation.
    pub object: Identity,
    /// Current capability lifecycle state.
    pub capability_state: crate::control_plane::role_authority_candidate::CapabilityState,
    /// Highest fenced/revoked holder generation, if any.
    pub holder_fence: Option<Identity>,
}
/// Default-enabled F13 candidate (catalog signed builds only): table-owned
/// root revocation state for one issued static-capability row.
///
/// This is candidate single-owner state only. It is not durable and is not
/// linearized across CPUs. `record_watermark` is the root watermark at which
/// the row's current record generation was issued: after a `revoke` bump it
/// stays behind, so the old record generation cannot obtain a new use. A
/// future protected reissue path (not modelled here) would have to advance
/// it alongside a new record generation.
#[cfg(feature = "v040-cap-validate-bridge-trial")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticRootRevocationState {
    root: RootRevocation,
    record_watermark: u64,
}

#[cfg(feature = "v040-cap-validate-bridge-trial")]
impl StaticRootRevocationState {
    pub const fn root_cap_id(&self) -> u64 {
        self.root.root_cap_id()
    }

    /// Current root revocation watermark.
    pub const fn watermark(&self) -> u64 {
        self.root.generation()
    }

    /// Root watermark at which the row's current record generation was
    /// issued.
    pub const fn record_watermark(&self) -> u64 {
        self.record_watermark
    }

    pub const fn is_closed(&self) -> bool {
        self.root.is_closed()
    }

    pub const fn root(&self) -> &RootRevocation {
        &self.root
    }
}

/// Preallocated table. Retired records are tombstones until boot ends;
/// no slot reuse or old-generation handle resurrection.
pub struct StaticControlCaps<const N: usize> {
    boot: u64,
    config_digest: [u8; 32],
    rows: [Option<Entry>; N],
    // Fixed role identities, independent of whether a root was ever issued.
    fenced: [Option<Identity>; rm::ROLE_COUNT],
    /// Default-enabled F13 candidate (catalog signed builds only): per-row
    /// root revocation watermark state. Only a candidate single owner; not
    /// durable and not cross-CPU linearized.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    root_revocations: [Option<StaticRootRevocationState>; N],
}
impl<const N: usize> StaticControlCaps<N> {
    pub fn new(policy: &ConfirmedBootPolicy<'_>) -> Self {
        Self {
            boot: policy.boot_epoch(),
            config_digest: policy.config_digest(),
            rows: [None; N],
            fenced: [None; rm::ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            root_revocations: [None; N],
        }
    }
    fn check_policy(&self, policy: &ConfirmedBootPolicy<'_>) -> Result<(), Error> {
        if self.boot != policy.boot_epoch() || self.config_digest != policy.config_digest() {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn issue_checked(
        &mut self,
        manifest: &NativeRoleManifest,
        label: Label,
        r: CapRecordV3,
        verify_catalog_and_object: impl FnOnce(Label, &CapRecordV3) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let (role, authority, kind, rights) = label.requirement(r.source_role)?;
        // Issued slots, including retired tombstones, are never removed.
        let at = self.rows.partition_point(Option::is_some);
        if !r.valid()
            || !r.target.valid()
            || r.state != 1
            || r.depth != 0
            || r.object_kind != kind
            || r.rights != rights
            || r.source_role != u32::from(role.id())
            || r.owner_group != u32::MAX
            || r.record_generation != 1
            || self
                .fenced
                .iter()
                .flatten()
                .any(|a| a.id == r.holder.id && a.generation >= r.holder.generation)
            || self.rows[..at].iter().flatten().any(|e| {
                e.record.cap_id==r.cap_id
                // A fenced or retired holder generation may never gain
                // a new root, even under a previously unused cap_id.
                ||e.record.holder==r.holder&&e.record.state!=1
                // Also prevent an old generation being reintroduced
                // after a replacement has obtained any root.
                ||e.record.holder.id==r.holder.id&&(e.record.holder.generation>r.holder.generation
                    ||e.record.holder.generation<r.holder.generation&&e.record.state!=3)
            })
        {
            return Err(Error::Unauthorized);
        }
        manifest
            .can_act(role, r.holder, authority, 0)
            .map_err(|_| Error::Unauthorized)?;
        if at == N {
            return Err(Error::Capacity);
        }
        let index = u32::try_from(at).map_err(|_| Error::Capacity)?;
        verify_catalog_and_object(label, &r)?;
        self.rows[at] = Some(Entry { label, record: r });
        #[cfg(feature = "v040-cap-validate-bridge-trial")]
        {
            // Candidate initial watermark for a freshly issued root record
            // generation. This is not a wire field or a new permission bit.
            self.root_revocations[at] = Some(StaticRootRevocationState {
                root: RootRevocation::new(r.cap_id, 1),
                record_watermark: 1,
            });
        }
        Ok((1u64 << 32) | u64::from(index))
    }
    /// Actual catalog/target owner validates the exact root grant and object
    /// lifetime. Manifest permission masks alone are not an issued cap.
    pub fn issue_root(
        &mut self,
        policy: &ConfirmedBootPolicy<'_>,
        manifest: &NativeRoleManifest,
        label: Label,
        r: CapRecordV3,
        verify_catalog_and_object: impl FnOnce(Label, &CapRecordV3) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        self.check_policy(policy)?;
        let role = label.requirement(r.source_role)?.0;
        if policy.service_generation(role)? != r.holder.generation {
            return Err(Error::Stale);
        }
        self.issue_checked(manifest, label, r, verify_catalog_and_object)
    }
    /// Recheck the authenticated task, cap handle, static label and exact
    /// object generation at every use. Source-role wire fields confer nothing.
    // Stable wide cap-lookup API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    fn lookup_record(
        &self,
        holder: Identity,
        handle: u64,
        label: Label,
        target: Identity,
        require_live: bool,
    ) -> Result<CapRecordV3, Error> {
        if !holder.valid() {
            return Err(Error::Unauthorized);
        }
        let entry = self
            .rows
            .get(handle as u32 as usize)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        let r = entry.record;
        if holder.id != r.holder.id {
            return Err(Error::Unauthorized);
        }
        if holder != r.holder
            || handle >> 32 != r.record_generation
            || (require_live && r.state != 1)
            || target != r.target
        {
            return Err(Error::Stale);
        }
        if entry.label != label {
            return Err(Error::Unauthorized);
        }
        Ok(r)
    }
    /// Legacy CPU0-only capability lookup. The default build keeps this exact
    /// check; the candidate path below is feature-gated and never called here.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(feature = "unified-cpu-pool", allow(dead_code))]
    fn lookup(
        &self,
        holder: Identity,
        cpu: usize,
        handle: u64,
        label: Label,
        target: Identity,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<CapRecordV3, Error> {
        if cpu != rm::CONTROL_CPU || !holder.valid() {
            return Err(Error::Unauthorized);
        }
        let r = self.lookup_record(holder, handle, label, target, true)?;
        verify_live(&r)?;
        Ok(r)
    }
    /// Production lookup also checks the current confirmed durable epoch,
    /// signed configuration, and actual manifest. A stale in-memory root
    /// or a transaction whose outcome is UNKNOWN cannot reopen authority.
    ///
    /// With the `v040-cap-validate-bridge-trial` feature (the kernel default
    /// enables it through `v040-cap-validate-native-gate-trial`; catalog
    /// signed builds only), a successful non-unified lookup of one of the
    /// three snapshot-view labels is additionally rechecked by the candidate
    /// `cap_validate_bridge_v040` gate against the current table row and its
    /// table-owned revocation watermark. The successful
    /// `lookup_current_unified` / `lookup_current_authorized` paths apply the
    /// same candidate wrap after their own checks when both
    /// `unified-cpu-pool` and this feature are enabled. This candidate wrap
    /// adds a check only (no new authority) and is not the final atomic
    /// admission of a real F13 gate.
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_current(
        &self,
        policy: &ConfirmedBootPolicy<'_>,
        manifest: &ValidatedRoleManifest<'_>,
        holder: Identity,
        cpu: usize,
        handle: u64,
        label: Label,
        target: Identity,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<CapRecordV3, Error> {
        #[cfg(feature = "unified-cpu-pool")]
        {
            // F11 has not frozen an independent current `authority_epoch`
            // source. This legacy entry point has no epoch observation input,
            // so there is nothing to compare against the grant epoch: using
            // `policy.boot_epoch()` here made the comparison tautological.
            // Refuse every use until a protected adapter calls
            // `lookup_current_unified`/`lookup_current_authorized` with an
            // explicit `CurrentAuthorityEpoch::Observed` value.
            self.check_policy(policy)?;
            let _ = (manifest, holder, cpu, handle, label, target, verify_live);
            Err(Error::Unknown)
        }
        #[cfg(not(feature = "unified-cpu-pool"))]
        {
            self.check_policy(policy)?;
            let record = self.lookup(holder, cpu, handle, label, target, |r| {
                let (role, authority, _, _) = label.requirement(r.source_role)?;
                if policy.service_generation(role)? != holder.generation {
                    return Err(Error::Stale);
                }
                manifest
                    .can_act(role, holder, authority, cpu)
                    .map_err(|_| Error::Unauthorized)?;
                verify_live(r)
            })?;
            // Default-enabled F13 candidate wrap for snapshot-view labels;
            // see `recheck_current_snapshot_view`.
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            if matches!(
                label,
                Label::OperationsView | Label::SecurityView | Label::ControllerView
            ) {
                self.recheck_current_snapshot_view(holder, handle, target)?;
            }
            Ok(record)
        }
    }
    /// Default-enabled F13 candidate wrap (catalog signed builds only).
    ///
    /// Called only after every old `lookup_current`,
    /// `lookup_current_unified` or `lookup_current_authorized` check has
    /// passed and only for the three snapshot-view labels. Re-reads the
    /// current table row and table-owned watermark through the candidate
    /// gate, validates and admits. It adds a check only: no permit is
    /// returned, no new use is granted, and this is not the final atomic
    /// admission of a real F13 gate.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    fn recheck_current_snapshot_view(
        &self,
        holder: Identity,
        handle: u64,
        target: Identity,
    ) -> Result<(), Error> {
        use super::cap_validate_bridge_v040::BridgeDenial;
        let gate = self
            .static_root_gate_current(handle)
            .map_err(BridgeDenial::as_error)?;
        let permit = self
            .validate_static_root_current(&gate, holder, handle, target, SNAPSHOT_READ)
            .map_err(BridgeDenial::as_error)?;
        self.admit_static_root_current(&gate, &permit, handle)
            .map_err(BridgeDenial::as_error)?;
        Ok(())
    }
    /// Default-off candidate lookup path: the authority decision comes from
    /// `unified_cap_publish` (holder identity/generation, capability and
    /// object generations, authority epoch and revocation) and the CPU is
    /// only an input to the separate placement predicate.
    ///
    /// The epoch and revocation facts come from the caller because no frozen
    /// G1 field or linearized cross-CPU revocation source exists yet. The
    /// existing `lookup_current` passes the confirmed boot epoch and the
    /// record-state revocation check through this path, with the legacy CPU0
    /// predicate retained as its placement input.
    ///
    /// With `v040-cap-validate-bridge-trial`, a successful lookup of one of
    /// the three snapshot-view labels is additionally validated and admitted
    /// through the same candidate table-owned-watermark gate as
    /// `lookup_current`, after every check above has passed. The wrap can
    /// only add a refusal.
    #[cfg(feature = "unified-cpu-pool")]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_current_unified(
        &self,
        policy: &ConfirmedBootPolicy<'_>,
        manifest: &ValidatedRoleManifest<'_>,
        holder: Identity,
        handle: u64,
        label: Label,
        target: Identity,
        context: UnifiedLookupContext,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<CapRecordV3, Error> {
        self.check_policy(policy)?;
        let record = self.lookup_unified(holder, handle, label, target, context, |r| {
            let (role, authority, _, _) = label.requirement(r.source_role)?;
            if policy.service_generation(role)? != holder.generation {
                return Err(Error::Stale);
            }
            manifest
                .can_act_authority(role, holder, authority)
                .map_err(|_| Error::Unauthorized)?;
            verify_live(r)
        })?;
        #[cfg(feature = "v040-cap-validate-bridge-trial")]
        if matches!(
            label,
            Label::OperationsView | Label::SecurityView | Label::ControllerView
        ) {
            self.recheck_current_snapshot_view(holder, handle, target)?;
        }
        Ok(record)
    }
    /// Default-off `unified-cpu-pool` candidate lookup used by the IPC SVC
    /// adapter under that feature only. It keeps the legacy durable policy,
    /// handle/record-generation, exact-target and verify-live checks, but
    /// replaces the CPU0 role authority gate with `authorize_cap_use` plus
    /// its independent placement verdict. The feature-off legacy
    /// `lookup_current` is unchanged and remains the default path; its
    /// feature-on branch fails closed because it has no independent authority
    /// epoch observation input.
    ///
    /// With `v040-cap-validate-bridge-trial`, the success path for one of
    /// the three snapshot-view labels also runs the candidate
    /// table-owned-watermark gate validate/admit after all checks above; it
    /// can only add a refusal.
    #[cfg(feature = "unified-cpu-pool")]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_current_authorized(
        &self,
        policy: &ConfirmedBootPolicy<'_>,
        manifest: &ValidatedRoleManifest<'_>,
        holder: Identity,
        placement: crate::control_plane::role_authority_candidate::Placement,
        grant_authority_epoch: AuthorityEpoch,
        current_authority_epoch: CurrentAuthorityEpoch,
        handle: u64,
        label: Label,
        target: Identity,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<CapRecordV3, Error> {
        self.check_policy(policy)?;
        let record = self.lookup_record(holder, handle, label, target, false)?;
        let (role, _, _, _) = label.requirement(record.source_role)?;
        if policy.service_generation(role)? != holder.generation {
            return Err(Error::Stale);
        }
        let holder_fence = self
            .fenced
            .iter()
            .flatten()
            .find(|fence| fence.id == holder.id)
            .copied();
        let capability_state = match record.state {
            1 => crate::control_plane::role_authority_candidate::CapabilityState::Live,
            2 => crate::control_plane::role_authority_candidate::CapabilityState::Fenced,
            3 => crate::control_plane::role_authority_candidate::CapabilityState::Retired,
            _ => return Err(Error::Stale),
        };
        // Current capability generation comes from the presented handle
        // (checked against the table record by `lookup_record`), the current
        // object identity from the caller's target, and the current state
        // from the live protected table entry. The grant side is the record,
        // so `authorize_cap_use` compares independent values.
        let current = CurrentCapabilityUse {
            authority_epoch: current_authority_epoch,
            capability: Identity {
                id: record.cap_id,
                generation: handle >> 32,
            },
            object: target,
            capability_state,
            holder_fence,
        };
        authorize_cap_use(
            manifest,
            label,
            &record,
            holder,
            grant_authority_epoch,
            AuthorityEpoch::new(policy.boot_epoch()),
            current,
            placement,
        )?;
        verify_live(&record)?;
        #[cfg(feature = "v040-cap-validate-bridge-trial")]
        if matches!(
            label,
            Label::OperationsView | Label::SecurityView | Label::ControllerView
        ) {
            self.recheck_current_snapshot_view(holder, handle, target)?;
        }
        Ok(record)
    }
    #[cfg(feature = "unified-cpu-pool")]
    #[allow(clippy::too_many_arguments)]
    fn lookup_unified(
        &self,
        holder: Identity,
        handle: u64,
        label: Label,
        target: Identity,
        context: UnifiedLookupContext,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<CapRecordV3, Error> {
        if !holder.valid() {
            return Err(Error::Unauthorized);
        }
        let entry = self
            .rows
            .get(handle as u32 as usize)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        let r = entry.record;
        if entry.label != label {
            return Err(Error::Unauthorized);
        }
        // The candidate predication compares object generations only; the
        // legacy exact target identity check is still required here.
        if target.id != r.target.id {
            return Err(Error::Stale);
        }
        let current_authority_epoch = context
            .current_authority_epoch
            .observed()
            .ok_or(Error::Unknown)?;
        let observation = UseObservation {
            holder,
            cap_generation: handle >> 32,
            object_generation: target.generation,
            current_authority_epoch,
            current_revocation: context.current_revocation,
        };
        let authorized = decide_capability_use(&r, context.grant_authority_epoch, observation)
            .map_err(|denial| denial.as_error())?;
        decide_placement(authorized, context.placement).map_err(|_| Error::Unauthorized)?;
        verify_live(&r)?;
        Ok(r)
    }
    /// Fence the authenticated manifest holder even before its first root
    /// issuance. No authority derives from an untrusted numeric role ID.
    pub fn fence_registered(
        &mut self,
        manifest: &NativeRoleManifest,
        holder: Identity,
        verify_close: impl FnOnce(Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        manifest.validate().map_err(|_| Error::Unauthorized)?;
        let i = manifest
            .members
            .iter()
            .position(|m| m.actor == holder)
            .ok_or(Error::Stale)?;
        if self.fenced[i]
            .is_some_and(|old| old.id != holder.id || old.generation > holder.generation)
        {
            return Err(Error::Stale);
        }
        if self.fenced[i] == Some(holder) {
            return Ok(());
        }
        verify_close(holder)?;
        self.fenced[i] = Some(holder);
        for e in self.rows.iter_mut().flatten() {
            if e.record.holder == holder && e.record.state == 1 {
                e.record.state = 2;
            }
        }
        Ok(())
    }
    /// Seal new use before stopping/draining the role. Retirement requires
    /// independent native reference/DMA/IPC/accepted-work evidence.
    pub fn fence_holder(&mut self, holder: Identity) -> Result<(), Error> {
        let mut found = false;
        for e in self.rows.iter_mut().flatten() {
            if e.record.holder == holder && e.record.state == 1 {
                e.record.state = 2;
                found = true;
            }
        }
        if found { Ok(()) } else { Err(Error::Stale) }
    }
    pub fn retire_holder(
        &mut self,
        holder: Identity,
        mut verify_stop: impl FnMut(&CapRecordV3) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut found = false;
        for e in self
            .rows
            .iter()
            .flatten()
            .filter(|e| e.record.holder == holder)
        {
            if e.record.state == 1 {
                return Err(Error::Busy);
            }
            if e.record.state == 2 {
                verify_stop(&e.record)?;
                found = true;
            }
        }
        if !found {
            return Err(Error::Stale);
        }
        for e in self
            .rows
            .iter_mut()
            .flatten()
            .filter(|e| e.record.holder == holder && e.record.state == 2)
        {
            e.record.state = 3;
        }
        Ok(())
    }

    /// Candidate-only read seam for the F13 `CapabilityValidate` bridge.
    ///
    /// Feature-gated by `v040-cap-validate-bridge-trial`, which the kernel
    /// default enables (catalog signed builds only). It reads the current
    /// table row's record and label into a value; the bridge gate still
    /// checks the holder, target, rights and the table-owned current
    /// watermark. This is not an authorization decision, and its non-test
    /// callers are the feature-gated snapshot-view candidate wraps on the
    /// `lookup_current` (non-unified) success path and, with
    /// `unified-cpu-pool`, on the `lookup_current_unified` /
    /// `lookup_current_authorized` success paths.
    ///
    /// The handle's low 32 bits select a row and its high 32 bits must match
    /// the current record generation. A missing row or a mismatched generation
    /// is refused. The returned snapshot is not a lease or a durable
    /// observation.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    pub fn current_static_root_observation(
        &self,
        handle: u64,
    ) -> Result<super::cap_validate_bridge_v040::StaticRootObservation, Error> {
        let entry = self
            .rows
            .get(handle as u32 as usize)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        let record = entry.record;
        if handle >> 32 != record.record_generation {
            return Err(Error::Stale);
        }
        Ok(super::cap_validate_bridge_v040::StaticRootObservation::new(
            handle,
            record,
            entry.label,
        ))
    }

    /// Candidate-only protected root revocation snapshot for one row.
    ///
    /// This reads the table's current watermark state, not a copy held by a
    /// caller gate. `record_watermark` is the watermark at which the row's
    /// current record generation was issued; after `revoke` bumps the
    /// watermark the old record generation is refused for new use. It is a
    /// value snapshot from a candidate single owner, not durable and not
    /// linearized across CPUs.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    pub fn current_static_root_revocation(
        &self,
        handle: u64,
    ) -> Result<StaticRootRevocationState, Error> {
        self.static_root_revocation(handle).copied()
    }

    /// Current protected root watermark for one row.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    pub fn current_static_root_watermark(&self, handle: u64) -> Result<u64, Error> {
        Ok(self.static_root_revocation(handle)?.watermark())
    }

    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    fn static_root_revocation(&self, handle: u64) -> Result<&StaticRootRevocationState, Error> {
        let at = handle as u32 as usize;
        let entry = self
            .rows
            .get(at)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        if handle >> 32 != entry.record.record_generation {
            return Err(Error::Stale);
        }
        let state = self
            .root_revocations
            .get(at)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        if state.root_cap_id() != entry.record.cap_id {
            return Err(Error::Unauthorized);
        }
        Ok(state)
    }

    /// Candidate-only explicit root revocation, owned by the table.
    ///
    /// Advances only this row's protected watermark with checked arithmetic
    /// and returns its new value. At `u64::MAX` the root is permanently
    /// closed and `Error::Exhausted` is returned: the watermark never wraps
    /// to zero and no later use can revalidate. A bump also leaves the row's
    /// `record_watermark` behind, so its old record generation is refused
    /// for new use. This is a `&mut self` candidate single-owner operation:
    /// not durable, not linearized across CPUs, and without a reissue path.
    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    pub fn revoke_static_root_current(&mut self, handle: u64) -> Result<u64, Error> {
        let at = handle as u32 as usize;
        let entry = self
            .rows
            .get(at)
            .and_then(Option::as_ref)
            .ok_or(Error::Unauthorized)?;
        if handle >> 32 != entry.record.record_generation {
            return Err(Error::Stale);
        }
        let cap_id = entry.record.cap_id;
        let state = self
            .root_revocations
            .get_mut(at)
            .and_then(Option::as_mut)
            .ok_or(Error::Unauthorized)?;
        if state.root_cap_id() != cap_id {
            return Err(Error::Unauthorized);
        }
        state.root.revoke().map_err(FamilyDenial::as_error)
    }
}

/// Default-off `unified-cpu-pool` candidate boundary: decide a live
/// capability use from the protected record, the validated manifest and
/// explicit candidate authority/placement facts. CPU id is not consulted;
/// `placement` is the separate G1 eligibility verdict.
///
/// `grant_authority_epoch` is the epoch presented by the capability grant and
/// `boot_epoch` the confirmed boot term. `current` carries the independently
/// observed current scope epoch, capability and object identity/generation
/// and capability state from the protected owner. A missing current authority
/// epoch observation (`Unavailable`) fails closed; `boot_epoch` is never
/// substituted for it. These are candidate inputs, not frozen fields; the
/// default lookup above remains the only default path.
#[cfg(feature = "unified-cpu-pool")]
#[allow(clippy::too_many_arguments)]
pub fn authorize_cap_use(
    manifest: &ValidatedRoleManifest<'_>,
    label: Label,
    record: &CapRecordV3,
    holder: Identity,
    grant_authority_epoch: AuthorityEpoch,
    boot_epoch: AuthorityEpoch,
    current: CurrentCapabilityUse,
    placement: crate::control_plane::role_authority_candidate::Placement,
) -> Result<Role, Error> {
    use crate::control_plane::role_authority_candidate::{
        RoleAuthorityGrant, RoleAuthoritySnapshot,
    };
    if !record.is_valid() {
        return Err(Error::Invalid);
    }
    if record.state != 1 {
        return Err(Error::Stale);
    }
    if holder != record.holder {
        return Err(Error::Stale);
    }
    let current_authority_epoch = current.authority_epoch.observed().ok_or(Error::Unknown)?;
    let (role, right, _, _) = label.requirement(record.source_role)?;
    let endpoint_id = manifest
        .manifest()
        .members
        .iter()
        .find(|member| member.role == role)
        .ok_or(Error::Unauthorized)?
        .endpoint_id;
    let grant = RoleAuthorityGrant {
        role,
        holder,
        endpoint_id,
        capability: Identity {
            id: record.cap_id,
            generation: record.record_generation,
        },
        object: record.target,
        right,
        authority_epoch: grant_authority_epoch.raw(),
        boot_epoch: boot_epoch.raw(),
    };
    let snapshot = RoleAuthoritySnapshot {
        authority_epoch: current_authority_epoch.raw(),
        boot_epoch: boot_epoch.raw(),
        capability: current.capability,
        object: current.object,
        capability_state: current.capability_state,
        holder_fence: current.holder_fence,
    };
    match manifest.authorize_role(grant, snapshot) {
        Ok(role) => {
            crate::control_plane::role_authority_candidate::placement_permits(placement)
                .map_err(|_| Error::Unauthorized)?;
            Ok(role)
        }
        Err(crate::control_plane::Error::Stale) => Err(Error::Stale),
        Err(_) => Err(Error::Unauthorized),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::role_manifest_v0199::{NativeRole, PrivateRegion, ROLES};
    #[cfg(feature = "unified-cpu-pool")]
    use crate::security::unified_cap_publish::CpuEligibility;
    fn manifest() -> NativeRoleManifest {
        NativeRoleManifest {
            online_mask: 15,
            other_protected_pool_bytes: 1024,
            other_control_ns_per_100ms: 1,
            members: core::array::from_fn(|i| NativeRole {
                role: ROLES[i],
                actor: Identity {
                    id: u64::from(ROLES[i].id()),
                    generation: 1,
                },
                ttbr0_root: 0x100000 + i as u64 * 4096,
                private_rw: PrivateRegion {
                    base: 0x200000 + i as u64 * 4096,
                    bytes: 4096,
                },
                caps: ROLES[i].allowed_caps(),
                control_ns_per_100ms: 1,
                cpu_mask: 1,
                thread_count: 1,
                endpoint_id: 10 + i as u64,
            }),
        }
    }
    fn publisher() -> CapRecordV3 {
        CapRecordV3 {
            cap_id: 17,
            holder: Identity {
                id: 8,
                generation: 1,
            },
            target: Identity {
                id: 90,
                generation: 3,
            },
            parent_cap_id: 0,
            parent_generation: 0,
            deny_generation: 1,
            rights: PLAN_PUBLISH,
            object_kind: 7,
            state: 1,
            depth: 0,
            source_role: 8,
            owner_group: u32::MAX,
            record_generation: 1,
        }
    }
    #[test]
    fn preissuance_fence_survives_empty_cap_table() {
        let m = manifest();
        let r = publisher();
        let mut table = StaticControlCaps::<2> {
            boot: 1,
            config_digest: [0; 32],
            rows: [None; 2],
            fenced: [None; rm::ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            root_revocations: [None; 2],
        };
        assert_eq!(
            table.fence_registered(&m, r.holder, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        table
            .fence_registered(&m, r.holder, |a| {
                assert_eq!(a, r.holder);
                Ok(())
            })
            .unwrap();
        table.fence_registered(&m, r.holder, |_| panic!()).unwrap();
        assert_eq!(
            table.issue_checked(&m, Label::Publish, r, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        let mut next = m;
        next.members[3].actor.generation = 2;
        let replacement = CapRecordV3 {
            holder: next.members[3].actor,
            ..r
        };
        table
            .issue_checked(&next, Label::Publish, replacement, |_, _| Ok(()))
            .unwrap();
        assert_eq!(
            table.issue_checked(
                &m,
                Label::Publish,
                CapRecordV3 { cap_id: 18, ..r },
                |_, _| panic!()
            ),
            Err(Error::Unauthorized)
        );
    }
    #[test]
    fn full_static_table_keeps_exact_handles_and_duplicate_rejection() {
        let m = manifest();
        let r = publisher();
        let mut table = StaticControlCaps::<3> {
            boot: 1,
            config_digest: [0; 32],
            rows: [None; 3],
            fenced: [None; rm::ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            root_revocations: [None; 3],
        };
        for i in 0..3u64 {
            let record = CapRecordV3 {
                cap_id: r.cap_id + i,
                ..r
            };
            assert_eq!(
                table.issue_checked(&m, Label::Publish, record, |_, _| Ok(())),
                Ok((1u64 << 32) | i)
            );
        }
        assert_eq!(
            table.issue_checked(&m, Label::Publish, r, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        let extra = CapRecordV3 { cap_id: 100, ..r };
        assert_eq!(
            table.issue_checked(&m, Label::Publish, extra, |_, _| panic!()),
            Err(Error::Capacity)
        );
        table.fence_holder(r.holder).unwrap();
        table.retire_holder(r.holder, |_| Ok(())).unwrap();
        assert_eq!(
            table.issue_checked(&m, Label::Publish, extra, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        for i in 0..3u64 {
            assert_eq!(
                table.lookup(
                    r.holder,
                    0,
                    (1u64 << 32) | i,
                    Label::Publish,
                    r.target,
                    |_| panic!()
                ),
                Err(Error::Stale)
            );
        }
    }

    #[test]
    fn record_type_rights_and_exact_holder_cap_lookup() {
        let m = manifest();
        let r = publisher();
        let b = r.encode().unwrap();
        assert_eq!(CapRecordV3::decode(&b), Ok(r));
        let mut bad = b;
        bad[104] = 1;
        assert_eq!(CapRecordV3::decode(&bad), Err(Error::Invalid));
        assert!(
            CapRecordV3 {
                rights: PLAN_PUBLISH | SNAPSHOT_READ,
                ..r
            }
            .encode()
            .is_err()
        );
        // Private helper exercises the table only; no test signature or
        // durable generation is issued as a real production credential.
        let mut table = StaticControlCaps::<2> {
            boot: 1,
            config_digest: [0; 32],
            rows: [None; 2],
            fenced: [None; rm::ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            root_revocations: [None; 2],
        };
        let wrong = CapRecordV3 {
            holder: m.members[0].actor,
            source_role: 6,
            ..r
        };
        assert_eq!(
            table.issue_checked(&m, Label::Publish, wrong, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        let h = table
            .issue_checked(&m, Label::Publish, r, |_, _| Ok(()))
            .unwrap();
        assert_eq!(
            table.lookup(r.holder, 0, h, Label::Publish, r.target, |_| Ok(())),
            Ok(r)
        );
        assert_eq!(
            table.lookup(
                m.members[0].actor,
                0,
                h,
                Label::Publish,
                r.target,
                |_| panic!()
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            table.lookup(r.holder, 1, h, Label::Publish, r.target, |_| panic!()),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            table.lookup(
                r.holder,
                0,
                h,
                Label::DecisionRegister,
                r.target,
                |_| panic!()
            ),
            Err(Error::Unauthorized)
        );
        let mut replacement_manifest = m;
        replacement_manifest.members[3].actor.generation = 2;
        let early = CapRecordV3 {
            cap_id: 18,
            holder: replacement_manifest.members[3].actor,
            ..r
        };
        assert_eq!(
            table.issue_checked(
                &replacement_manifest,
                Label::Publish,
                early,
                |_, _| panic!()
            ),
            Err(Error::Unauthorized)
        );
        table.fence_holder(r.holder).unwrap();
        assert_eq!(
            table.issue_checked(
                &replacement_manifest,
                Label::Publish,
                early,
                |_, _| panic!()
            ),
            Err(Error::Unauthorized)
        );
        let fresh = CapRecordV3 { cap_id: 18, ..r };
        assert_eq!(
            table.issue_checked(&m, Label::Publish, fresh, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            table.lookup(r.holder, 0, h, Label::Publish, r.target, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            table.retire_holder(r.holder, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        table.retire_holder(r.holder, |_| Ok(())).unwrap();
        assert_eq!(
            table.issue_checked(&m, Label::Publish, r, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            table.issue_checked(&m, Label::Publish, fresh, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        let mut next = m;
        next.members[3].actor.generation = 2;
        let replacement = CapRecordV3 {
            holder: next.members[3].actor,
            ..fresh
        };
        let new_handle = table
            .issue_checked(&next, Label::Publish, replacement, |_, _| Ok(()))
            .unwrap();
        assert_ne!(h, new_handle);
        assert_eq!(
            table.lookup(r.holder, 0, h, Label::Publish, r.target, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            table.lookup(
                replacement.holder,
                0,
                new_handle,
                Label::Publish,
                r.target,
                |_| Ok(())
            ),
            Ok(replacement)
        );
    }
    #[cfg(feature = "unified-cpu-pool")]
    #[test]
    fn unified_lookup_fails_closed_without_independent_authority_epoch() {
        let m = manifest();
        let r = publisher();
        let (table, h) = unified_table(r, &m);
        let mut context = unified_context(1, CpuEligibility::Eligible, 5, 5, RevocationState::Live);
        context.current_authority_epoch = CurrentAuthorityEpoch::Unavailable;
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, context, |_| panic!()),
            Err(Error::Unknown)
        );
        // A distinct authority epoch is accepted independently of the boot
        // epoch stored in the table, and boot-era equality is not enough.
        let distinct = unified_context(1, CpuEligibility::Eligible, 5, 5, RevocationState::Live);
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, distinct, |_| Ok(())),
            Ok(r)
        );
        let stale = unified_context(1, CpuEligibility::Eligible, 5, 6, RevocationState::Live);
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, stale, |_| panic!()),
            Err(Error::Stale)
        );
    }
    #[cfg(feature = "unified-cpu-pool")]
    fn unified_context(
        cpu: u32,
        eligibility: CpuEligibility,
        grant_epoch: u64,
        current_epoch: u64,
        current_revocation: RevocationState,
    ) -> UnifiedLookupContext {
        UnifiedLookupContext {
            grant_authority_epoch: AuthorityEpoch::new(grant_epoch),
            current_authority_epoch: CurrentAuthorityEpoch::Observed(AuthorityEpoch::new(
                current_epoch,
            )),
            current_revocation,
            placement: CpuPlacement { cpu, eligibility },
        }
    }
    #[cfg(feature = "unified-cpu-pool")]
    fn unified_table(r: CapRecordV3, m: &NativeRoleManifest) -> (StaticControlCaps<2>, u64) {
        let mut table = StaticControlCaps::<2> {
            boot: 1,
            config_digest: [0; 32],
            rows: [None; 2],
            fenced: [None; rm::ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-bridge-trial")]
            root_revocations: [None; 2],
        };
        let h = table
            .issue_checked(m, Label::Publish, r, |_, _| Ok(()))
            .unwrap();
        (table, h)
    }
    #[cfg(feature = "unified-cpu-pool")]
    #[test]
    fn unified_lookup_decides_authority_without_cpu_and_places_separately() {
        let m = manifest();
        let r = publisher();
        let (table, h) = unified_table(r, &m);
        for cpu in [0u32, 1, 3, 7, u32::MAX] {
            let eligible =
                unified_context(cpu, CpuEligibility::Eligible, 1, 1, RevocationState::Live);
            assert_eq!(
                table.lookup_unified(r.holder, h, Label::Publish, r.target, eligible, |_| Ok(())),
                Ok(r)
            );
            let ineligible =
                unified_context(cpu, CpuEligibility::Ineligible, 1, 1, RevocationState::Live);
            assert_eq!(
                table.lookup_unified(
                    r.holder,
                    h,
                    Label::Publish,
                    r.target,
                    ineligible,
                    |_| panic!()
                ),
                Err(Error::Unauthorized)
            );
            let unknown =
                unified_context(cpu, CpuEligibility::Unknown, 1, 1, RevocationState::Live);
            assert_eq!(
                table.lookup_unified(r.holder, h, Label::Publish, r.target, unknown, |_| panic!()),
                Err(Error::Unauthorized)
            );
        }
    }
    #[cfg(feature = "unified-cpu-pool")]
    #[test]
    fn unified_lookup_rechecks_holder_object_epoch_and_revocation() {
        let m = manifest();
        let r = publisher();
        let (mut table, h) = unified_table(r, &m);
        let live = unified_context(1, CpuEligibility::Eligible, 1, 1, RevocationState::Live);
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, live, |_| Ok(())),
            Ok(r)
        );

        let wrong_holder = Identity { id: 7, ..r.holder };
        assert_eq!(
            table.lookup_unified(
                wrong_holder,
                h,
                Label::Publish,
                r.target,
                live,
                |_| panic!()
            ),
            Err(Error::Unauthorized)
        );
        let stale_holder = Identity {
            generation: r.holder.generation + 1,
            ..r.holder
        };
        assert_eq!(
            table.lookup_unified(
                stale_holder,
                h,
                Label::Publish,
                r.target,
                live,
                |_| panic!()
            ),
            Err(Error::Stale)
        );
        let stale_cap = (h & 0xffff_ffff) | (2u64 << 32);
        assert_eq!(
            table.lookup_unified(
                r.holder,
                stale_cap,
                Label::Publish,
                r.target,
                live,
                |_| panic!()
            ),
            Err(Error::Stale)
        );
        let stale_object = Identity {
            generation: r.target.generation + 1,
            ..r.target
        };
        assert_eq!(
            table.lookup_unified(
                r.holder,
                h,
                Label::Publish,
                stale_object,
                live,
                |_| panic!()
            ),
            Err(Error::Stale)
        );
        let other_object_id = Identity {
            id: r.target.id + 1,
            ..r.target
        };
        assert_eq!(
            table.lookup_unified(
                r.holder,
                h,
                Label::Publish,
                other_object_id,
                live,
                |_| panic!()
            ),
            Err(Error::Stale)
        );
        let stale_epoch = unified_context(1, CpuEligibility::Eligible, 1, 2, RevocationState::Live);
        assert_eq!(
            table.lookup_unified(
                r.holder,
                h,
                Label::Publish,
                r.target,
                stale_epoch,
                |_| panic!()
            ),
            Err(Error::Stale)
        );
        let invalid_epoch =
            unified_context(1, CpuEligibility::Eligible, 0, 1, RevocationState::Live);
        assert_eq!(
            table.lookup_unified(
                r.holder,
                h,
                Label::Publish,
                r.target,
                invalid_epoch,
                |_| panic!()
            ),
            Err(Error::Invalid)
        );
        let revoked = unified_context(1, CpuEligibility::Eligible, 1, 1, RevocationState::Revoked);
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, revoked, |_| panic!()),
            Err(Error::Stale)
        );
        let unknown = unified_context(1, CpuEligibility::Eligible, 1, 1, RevocationState::Unknown);
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, unknown, |_| panic!()),
            Err(Error::Unknown)
        );
        assert_eq!(
            table.lookup_unified(
                r.holder,
                h,
                Label::DecisionRegister,
                r.target,
                live,
                |_| panic!()
            ),
            Err(Error::Unauthorized)
        );
        table.fence_holder(r.holder).unwrap();
        assert_eq!(
            table.lookup_unified(r.holder, h, Label::Publish, r.target, live, |_| panic!()),
            Err(Error::Stale)
        );
    }

    #[cfg(feature = "v040-cap-validate-bridge-trial")]
    mod f13_static_root_current_table {
        use super::*;
        use crate::security::cap_family_v1::{FamilyDenial, RootRevocation};
        use crate::security::cap_validate_bridge_v040::{BridgeDenial, StaticRootCandidateGate};

        const INITIAL_WATERMARK: u64 = 1;

        fn snapshot_root_for(role: Role, cap_id: u64, target_id: u64) -> CapRecordV3 {
            let m = manifest();
            let holder = m
                .members
                .iter()
                .find(|member| member.role == role)
                .unwrap()
                .actor;
            CapRecordV3 {
                cap_id,
                holder,
                target: Identity {
                    id: target_id,
                    generation: 5,
                },
                parent_cap_id: 0,
                parent_generation: 0,
                deny_generation: 1,
                rights: SNAPSHOT_READ,
                object_kind: 12,
                state: 1,
                depth: 0,
                source_role: u32::from(role.id()),
                owner_group: u32::MAX,
                record_generation: 1,
            }
        }

        fn snapshot_root() -> CapRecordV3 {
            snapshot_root_for(Role::Operations, 0x510, 44)
        }

        fn empty_table() -> StaticControlCaps<2> {
            StaticControlCaps::<2> {
                boot: 1,
                config_digest: [0; 32],
                rows: [None; 2],
                fenced: [None; rm::ROLE_COUNT],
                root_revocations: [None; 2],
            }
        }

        fn snapshot_table() -> (StaticControlCaps<2>, CapRecordV3, u64) {
            let m = manifest();
            let record = snapshot_root();
            let mut table = empty_table();
            let handle = table
                .issue_checked(&m, Label::OperationsView, record, |_, _| Ok(()))
                .unwrap();
            (table, record, handle)
        }

        fn two_root_table() -> (StaticControlCaps<2>, CapRecordV3, u64, CapRecordV3, u64) {
            let m = manifest();
            let operations = snapshot_root();
            let security = snapshot_root_for(Role::Security, 0x511, 45);
            let mut table = empty_table();
            let operations_handle = table
                .issue_checked(&m, Label::OperationsView, operations, |_, _| Ok(()))
                .unwrap();
            let security_handle = table
                .issue_checked(&m, Label::SecurityView, security, |_, _| Ok(()))
                .unwrap();
            (
                table,
                operations,
                operations_handle,
                security,
                security_handle,
            )
        }

        fn gate(table: &StaticControlCaps<2>, handle: u64) -> StaticRootCandidateGate {
            table.static_root_gate_current(handle).unwrap()
        }

        #[test]
        fn current_row_feeds_bridge_and_watermark_is_rechecked() {
            let (mut table, record, handle) = snapshot_table();
            let observation = table.current_static_root_observation(handle).unwrap();
            assert_eq!(observation.label, Label::OperationsView);
            assert_eq!(observation.record, record);
            assert_eq!(
                table.current_static_root_watermark(handle),
                Ok(INITIAL_WATERMARK)
            );
            let state = table.current_static_root_revocation(handle).unwrap();
            assert_eq!(state.watermark(), INITIAL_WATERMARK);
            assert_eq!(state.record_watermark(), INITIAL_WATERMARK);
            let gate = gate(&table, handle);

            let permit = table
                .validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                )
                .unwrap();
            assert_eq!(permit.cap_id(), record.cap_id);
            assert_eq!(permit.record_generation(), record.record_generation);
            assert_eq!(permit.root_revocation_generation(), INITIAL_WATERMARK);
            assert_eq!(
                table.admit_static_root_current(&gate, &permit, handle),
                Ok(())
            );

            // Revocation is now a table-owned `&mut self` operation: it
            // advances this root's watermark and closes new use of the old
            // permit and of the old record generation.
            assert_eq!(
                table.revoke_static_root_current(handle),
                Ok(INITIAL_WATERMARK + 1)
            );
            assert_eq!(
                table.current_static_root_watermark(handle),
                Ok(INITIAL_WATERMARK + 1)
            );
            assert_eq!(
                table.admit_static_root_current(&gate, &permit, handle),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
            assert_eq!(
                table.validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );

            // A fresh gate bound to the bumped watermark still cannot use
            // the old record generation: the protected row marks the
            // watermark at which that generation was issued.
            let fresh_observation = table.current_static_root_observation(handle).unwrap();
            let fresh_gate =
                StaticRootCandidateGate::new(&fresh_observation, INITIAL_WATERMARK + 1).unwrap();
            assert_eq!(
                table.validate_static_root_current(
                    &fresh_gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
            assert_eq!(
                table.static_root_gate_current(handle).err(),
                Some(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );

            // The protected watermark keeps advancing; a caller cannot
            // rewind it through the gate.
            assert_eq!(
                table.revoke_static_root_current(handle),
                Ok(INITIAL_WATERMARK + 2)
            );
            assert_eq!(
                table.current_static_root_watermark(handle),
                Ok(INITIAL_WATERMARK + 2)
            );
            assert_eq!(
                table.validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
        }

        #[test]
        fn current_row_rejects_stale_handle_and_old_gate_after_generation_advance() {
            let (mut table, record, handle) = snapshot_table();
            let old_gate = gate(&table, handle);
            let slot = handle as u32 as u64;

            // Simulate the table's current row advancing to the next record
            // generation; the normal issuer only creates generation 1.
            let next_generation = record.record_generation + 1;
            table.rows[0].as_mut().unwrap().record.record_generation = next_generation;
            let next_handle = (next_generation << 32) | slot;
            let next_observation = table.current_static_root_observation(next_handle).unwrap();
            assert_eq!(next_observation.record.record_generation, next_generation);
            let next_gate = gate(&table, next_handle);

            assert_eq!(
                table.current_static_root_observation(handle),
                Err(Error::Stale)
            );
            assert_eq!(
                table.validate_static_root_current(
                    &next_gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Table(Error::Stale))
            );
            assert_eq!(
                table.validate_static_root_current(
                    &old_gate,
                    record.holder,
                    next_handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::StaleObservation)
            );
            assert!(
                table
                    .validate_static_root_current(
                        &next_gate,
                        record.holder,
                        next_handle,
                        record.target,
                        SNAPSHOT_READ,
                    )
                    .is_ok()
            );
        }

        #[test]
        fn current_row_validation_rejects_wrong_holder_target_and_rights() {
            let (table, record, handle) = snapshot_table();
            let gate = gate(&table, handle);

            for wrong_holder in [
                Identity {
                    id: record.holder.id + 1,
                    ..record.holder
                },
                Identity {
                    generation: record.holder.generation + 1,
                    ..record.holder
                },
            ] {
                assert_eq!(
                    table.validate_static_root_current(
                        &gate,
                        wrong_holder,
                        handle,
                        record.target,
                        SNAPSHOT_READ,
                    ),
                    Err(BridgeDenial::Family(FamilyDenial::HolderMismatch))
                );
            }
            assert_eq!(
                table.validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    Identity {
                        generation: record.target.generation + 1,
                        ..record.target
                    },
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleObject))
            );
            for required_rights in [0, IPC_SEND, SNAPSHOT_READ | IPC_SEND] {
                assert_eq!(
                    table.validate_static_root_current(
                        &gate,
                        record.holder,
                        handle,
                        record.target,
                        required_rights,
                    ),
                    Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
                );
            }
            assert!(
                table
                    .validate_static_root_current(
                        &gate,
                        record.holder,
                        handle,
                        record.target,
                        SNAPSHOT_READ,
                    )
                    .is_ok()
            );
        }

        #[test]
        fn revocation_watermark_is_per_root_and_does_not_leak() {
            let (mut table, operations, operations_handle, security, security_handle) =
                two_root_table();
            let operations_gate = gate(&table, operations_handle);
            let security_gate = gate(&table, security_handle);
            let operations_permit = table
                .validate_static_root_current(
                    &operations_gate,
                    operations.holder,
                    operations_handle,
                    operations.target,
                    SNAPSHOT_READ,
                )
                .unwrap();
            let security_permit = table
                .validate_static_root_current(
                    &security_gate,
                    security.holder,
                    security_handle,
                    security.target,
                    SNAPSHOT_READ,
                )
                .unwrap();
            assert_eq!(
                operations_permit.root_revocation_generation(),
                INITIAL_WATERMARK
            );
            assert_eq!(
                security_permit.root_revocation_generation(),
                INITIAL_WATERMARK
            );
            assert_eq!(
                table.admit_static_root_current(
                    &operations_gate,
                    &operations_permit,
                    operations_handle
                ),
                Ok(())
            );
            assert_eq!(
                table.admit_static_root_current(&security_gate, &security_permit, security_handle),
                Ok(())
            );

            assert_eq!(
                table.revoke_static_root_current(operations_handle),
                Ok(INITIAL_WATERMARK + 1)
            );
            assert_eq!(
                table.current_static_root_watermark(operations_handle),
                Ok(INITIAL_WATERMARK + 1)
            );
            assert_eq!(
                table.current_static_root_watermark(security_handle),
                Ok(INITIAL_WATERMARK)
            );

            // The revoked root's old permit and old record generation fail.
            assert_eq!(
                table.admit_static_root_current(
                    &operations_gate,
                    &operations_permit,
                    operations_handle
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
            assert_eq!(
                table.validate_static_root_current(
                    &operations_gate,
                    operations.holder,
                    operations_handle,
                    operations.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
            // The sibling root's watermark, permit and validation are intact.
            assert_eq!(
                table.admit_static_root_current(&security_gate, &security_permit, security_handle),
                Ok(())
            );
            assert_eq!(
                table
                    .validate_static_root_current(
                        &security_gate,
                        security.holder,
                        security_handle,
                        security.target,
                        SNAPSHOT_READ,
                    )
                    .unwrap()
                    .cap_id(),
                security.cap_id
            );
            assert_eq!(
                table
                    .current_static_root_revocation(security_handle)
                    .unwrap()
                    .record_watermark(),
                INITIAL_WATERMARK
            );

            // A stale handle cannot revoke the row it used to select.
            let stale_operations =
                ((INITIAL_WATERMARK + 1) << 32) | (operations_handle as u32 as u64);
            assert_eq!(
                table.revoke_static_root_current(stale_operations),
                Err(Error::Stale)
            );
            assert_eq!(
                table.current_static_root_watermark(operations_handle),
                Ok(INITIAL_WATERMARK + 1)
            );

            assert_eq!(
                table.revoke_static_root_current(security_handle),
                Ok(INITIAL_WATERMARK + 1)
            );
            assert_eq!(
                table.validate_static_root_current(
                    &security_gate,
                    security.holder,
                    security_handle,
                    security.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
            );
            assert_eq!(
                table.current_static_root_watermark(operations_handle),
                Ok(INITIAL_WATERMARK + 1)
            );
        }

        #[test]
        fn root_watermark_overflow_closes_the_root_without_wrapping() {
            let (mut table, record, handle) = snapshot_table();
            let at = handle as u32 as usize;
            {
                let state = table.root_revocations[at].as_mut().unwrap();
                state.root = RootRevocation::new(record.cap_id, u64::MAX);
                state.record_watermark = u64::MAX;
            }
            assert_eq!(table.current_static_root_watermark(handle), Ok(u64::MAX));
            let gate = gate(&table, handle);
            let permit = table
                .validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                )
                .unwrap();
            assert_eq!(permit.root_revocation_generation(), u64::MAX);
            assert_eq!(
                table.admit_static_root_current(&gate, &permit, handle),
                Ok(())
            );

            assert_eq!(
                table.revoke_static_root_current(handle),
                Err(Error::Exhausted)
            );
            let state = table.current_static_root_revocation(handle).unwrap();
            assert!(state.is_closed());
            assert_eq!(state.watermark(), u64::MAX);
            assert_eq!(state.record_watermark(), u64::MAX);
            assert_eq!(table.current_static_root_watermark(handle), Ok(u64::MAX));

            // No wrap to zero and no old use can revalidate.
            assert_eq!(
                table.validate_static_root_current(
                    &gate,
                    record.holder,
                    handle,
                    record.target,
                    SNAPSHOT_READ,
                ),
                Err(BridgeDenial::Family(FamilyDenial::RootClosed))
            );
            assert_eq!(
                table.admit_static_root_current(&gate, &permit, handle),
                Err(BridgeDenial::Family(FamilyDenial::RootClosed))
            );
            assert_eq!(
                table.static_root_gate_current(handle).err(),
                Some(BridgeDenial::Family(FamilyDenial::RootClosed))
            );
            assert_eq!(table.revoke_static_root_current(handle), Err(Error::Stale));
            assert_eq!(table.current_static_root_watermark(handle), Ok(u64::MAX));
        }
    }
}
