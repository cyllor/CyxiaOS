//! V0.19.9 eight-role *native EL0 launch contract* (G0/G1).
//!
//! Validation is a necessary boot-time check, NOT proof that eight page tables
//! or threads have actually been constructed or that the CPU0 migration is
//! complete. EL1 must supply VERIFIED TTBR roots, distinct page ownership,
//! actual task IDs and privileged capability table. No role number in a wire
//! message confers authority. Unverified roles fail closed; no fallback to
//! hosted agents or CPU1 controllers.
//!
//! V0.4 R-12 owner decision D5: [`ControlCpuMembership`] takes its membership
//! from the manifest's confirmed `online_mask`, not from a permanent CPU0.
//! The default entry points (`validate`, `validated`, `validated_lifecycle`,
//! `LifecycleBinding::new`, `LifecycleBinding::linux_candidate`) use that
//! online membership. The `*_with_control_cpu`/`*_with_control_membership`
//! entry points remain for an explicitly narrower placement set.
//! Membership is placement input only (it grants no role or capability), and
//! the boot manifests plus the `cpu::slot() == 0` dispatch gates in `kernel/`
//! are unchanged: these checks alone make no non-CPU0 control role schedulable.
//! V0.4 R-12 round17 adds the default-off `unified-cpu-pool` candidate gate
//! [`ControlCpuMembership::admits_cpu`]: the kernel dispatch placement checks
//! may use the validated member mask and the executing CPU; the default build
//! keeps the legacy exact-CPU0 checks.
#[cfg(feature = "unified-cpu-pool")]
use super::role_authority_candidate::{RoleAuthorityGrant, RoleAuthoritySnapshot};
use super::{Error, Identity};
use crate::security::syscall_binding::AbiBinding;
#[cfg(feature = "v0302-candidate")]
use crate::security::syscall_binding::VerifiedLinuxRuntime;

pub const CONTROL_CPU: usize = 0;
pub const CONTROL_MASK: u64 = 1u64 << CONTROL_CPU;
pub const BUSINESS_MASK: u64 = 0b1110;
pub const REQUIRED_ONLINE_MASK: u64 = 0b1111;
pub const ROLE_COUNT: usize = 8;
pub const CONTROL_POOL_LIMIT: usize = super::control_pool_v0199::CONTROL_POOL_BYTES;
pub const CONTROL_NS_PER_100MS: u64 = 70_000_000;
pub const OPERATIONS_MAX_NS: u64 = 30_000_000;
pub const SECURITY_MAX_NS: u64 = 8_000_000;
pub const PAGE_SIZE: u64 = 4096;

/// Candidate (V0.4 R-12): an explicit, single eligible control CPU.
///
/// This is placement input only, not role authority: it grants no role,
/// capability or object right and must not be used as an authority predicate.
/// It lets an explicit candidate narrow the placement set below the manifest's
/// confirmed online membership (owner decision D5); `CONTROL_CPU`/`CONTROL_MASK`
/// remain the legacy single-CPU boot mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlCpuEligibility(u64);

impl ControlCpuEligibility {
    /// Legacy default-profile placement: CPU0 only.
    pub const LEGACY_CPU0: Self = Self(CONTROL_MASK);

    /// Accept exactly one CPU bit; zero or multi-CPU masks fail closed.
    pub const fn from_mask(mask: u64) -> Result<Self, Error> {
        if mask == 0 || mask.count_ones() != 1 {
            return Err(Error::Denied);
        }
        Ok(Self(mask))
    }

    /// Accept one explicit CPU id in `0..64`.
    pub const fn from_cpu(cpu: usize) -> Result<Self, Error> {
        if cpu >= 64 {
            return Err(Error::Denied);
        }
        Self::from_mask(1u64 << cpu)
    }

    pub const fn mask(self) -> u64 {
        self.0
    }

    /// The single CPU id named by this eligibility.
    pub const fn cpu(self) -> usize {
        self.0.trailing_zeros() as usize
    }

    pub const fn permits(self, cpu: usize) -> bool {
        cpu < 64 && (self.0 & (1u64 << cpu)) != 0
    }
}

/// Candidate (V0.4 R-12): an explicit, non-empty membership mask of legal
/// control CPUs, bounded by the protected online mask.
///
/// Placement input only, like [`ControlCpuEligibility`]: it grants no role,
/// capability or object right. A validated member's own `cpu_mask` must be a
/// non-empty subset of the membership (see [`Self::admits`]). The default
/// entry points derive the membership from the manifest's `online_mask`
/// (owner decision D5); `LEGACY_CPU0` remains available for explicit callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlCpuMembership(u64);

impl ControlCpuMembership {
    /// Legacy default-profile placement: CPU0 only.
    pub const LEGACY_CPU0: Self = Self(CONTROL_MASK);

    /// Accept a non-empty mask that is entirely inside the caller's actual
    /// online mask. Empty, offline and wider-than-online masks fail closed.
    pub const fn from_mask(online: u64, mask: u64) -> Result<Self, Error> {
        if online == 0 || mask == 0 || mask & !online != 0 {
            return Err(Error::Denied);
        }
        Ok(Self(mask))
    }

    /// V0.4 R-12 D5 default: membership derived from the manifest's confirmed
    /// `online_mask` (all online CPUs), instead of a preset CPU0. Every
    /// manifest the validator accepts has `online_mask == REQUIRED_ONLINE_MASK`,
    /// so the default entry points use exactly that confirmed online set.
    pub const fn from_online_mask(online_mask: u64) -> Result<Self, Error> {
        Self::from_mask(online_mask, online_mask)
    }

    /// V0.4 R-12 round17: placement of a validated member on the CPU that is
    /// actually executing the check. The membership must admit the member's
    /// own non-empty `cpu_mask`, and that mask must contain `cpu`. This is
    /// placement only: callers keep their actor/cap/selector checks and the
    /// single-writer ownership gates. Empty or foreign masks and CPU ids
    /// outside 0..64 fail closed.
    pub const fn admits_cpu(self, member_mask: u64, cpu: usize) -> bool {
        self.admits(member_mask) && cpu < 64 && (member_mask & (1u64 << cpu)) != 0
    }

    /// The D5 confirmed online membership as a const for dispatch gates that
    /// only carry an already-validated member (no manifest argument).
    /// `validate_inventory` accepts only `online_mask == REQUIRED_ONLINE_MASK`,
    /// so this equals `from_online_mask(manifest.online_mask)` for every
    /// validated manifest. The zero fallback admits no CPU.
    pub const REQUIRED_ONLINE: Self = match Self::from_online_mask(REQUIRED_ONLINE_MASK) {
        Ok(membership) => membership,
        Err(_) => Self(0),
    };

    pub const fn mask(self) -> u64 {
        self.0
    }

    pub const fn permits(self, cpu: usize) -> bool {
        cpu < 64 && (self.0 & (1u64 << cpu)) != 0
    }

    /// Whether a member's declared `cpu_mask` is a legal membership inside
    /// this eligibility set: non-empty and fully contained.
    pub const fn admits(self, member_mask: u64) -> bool {
        member_mask != 0 && member_mask & !self.0 == 0
    }

    /// Exact-single-CPU eligibility is the one-bit membership case.
    const fn from_eligibility(control_cpu: ControlCpuEligibility) -> Self {
        Self(control_cpu.mask())
    }
}

/// CPU placement check derived from a validated member's explicit CPU mask.
/// A zero mask never permits any CPU. Callers only pass masks that a validated
/// manifest accepted as a non-empty membership inside the online mask.
const fn cpu_permits_mask(mask: u64, cpu: usize) -> bool {
    mask != 0 && cpu < 64 && (mask & (1u64 << cpu)) != 0
}

pub const SNAPSHOT: u64 = 1 << 0;
pub const SEND_ADVICE: u64 = 1 << 1;
pub const SEND_FINDING: u64 = 1 << 2;
pub const READ_RULES: u64 = 1 << 3;
pub const DECISION_REGISTER: u64 = 1 << 4;
pub const READ_DECISIONS: u64 = 1 << 5;
pub const PUBLISH_PLAN: u64 = 1 << 6;
pub const CANDIDATE_READ: u64 = 1 << 7;
pub const VALIDATION_REGISTER: u64 = 1 << 8;
pub const MODEL_MANAGE: u64 = 1 << 9;
pub const TRIAL_D15: u64 = 1 << 10;
pub const LEARNING_FEEDBACK: u64 = 1 << 11;
pub const CANDIDATE_SUBMIT: u64 = 1 << 12;
pub const AUDIT_READ: u64 = 1 << 13;
pub const FINDING_REVIEW: u64 = 1 << 14;
// Abstract manifest permissions, not the on-wire CapabilityRights bit numbers.
pub const TRIAL_NORMAL: u64 = 1 << 15;
pub const ADVICE_DISPOSITION: u64 = 1 << 16;
pub const EPOCH_ALLOC: u64 = 1 << 17;
pub const AUDIT_ACK: u64 = 1 << 18;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotView {
    Operations,
    RedactedSecurity,
    ControllerRawEvidence,
    RedactedValidation,
    RedactedSupervision,
}
/// Classification after EL1 capability lookup and canonical RPC decoding.
/// Trial domain comes from a frozen offline template, not message claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuxOperation {
    AuditRead,
    AuditAck,
    ModelPromote,
    ModelRollback,
    EpochAllocate { target: Role },
    TrialInstantiate { template_domain: u16 },
    ValidationRegister,
    CandidateSubmit,
    DecisionRead,
    AdviceDisposition,
    Ack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Operations,
    Security,
    DeterministicController,
    Publisher,
    Validator,
    ModelManager,
    Learner,
    Supervisor,
}
impl Role {
    pub const fn id(self) -> u16 {
        match self {
            Self::Operations => 6,
            Self::Security => 7,
            Self::DeterministicController => 2,
            Self::Publisher => 8,
            Self::Validator => 9,
            Self::ModelManager => 3,
            Self::Learner => 10,
            Self::Supervisor => 11,
        }
    }
    pub const fn allowed_caps(self) -> u64 {
        match self {
            Self::Operations => SNAPSHOT | SEND_ADVICE,
            Self::Security => SNAPSHOT | SEND_FINDING,
            Self::DeterministicController => {
                SNAPSHOT | READ_RULES | DECISION_REGISTER | TRIAL_NORMAL | ADVICE_DISPOSITION
            }
            Self::Publisher => READ_DECISIONS | PUBLISH_PLAN,
            Self::Validator => CANDIDATE_READ | VALIDATION_REGISTER,
            Self::ModelManager => MODEL_MANAGE | TRIAL_D15,
            Self::Learner => LEARNING_FEEDBACK | CANDIDATE_SUBMIT,
            Self::Supervisor => AUDIT_READ | AUDIT_ACK | EPOCH_ALLOC | FINDING_REVIEW,
        }
    }
}
pub const ROLES: [Role; ROLE_COUNT] = [
    Role::Operations,
    Role::Security,
    Role::DeterministicController,
    Role::Publisher,
    Role::Validator,
    Role::ModelManager,
    Role::Learner,
    Role::Supervisor,
];

/// Region is derived from EL1 owned-page metadata, not a naked model VA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateRegion {
    pub base: u64,
    pub bytes: u64,
}
impl PrivateRegion {
    fn valid(self) -> bool {
        self.base != 0
            && self.base.is_multiple_of(PAGE_SIZE)
            && self.bytes >= PAGE_SIZE
            && self.bytes.is_multiple_of(PAGE_SIZE)
            && self.base.checked_add(self.bytes).is_some()
    }
    fn overlaps(self, other: Self) -> bool {
        // Safe because caller first validates both intervals.
        self.base < other.base + other.bytes && other.base < self.base + self.bytes
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeRole {
    pub role: Role,
    pub actor: Identity,
    /// Actual, EL1-verified nonzero physical TTBR0 root, private per-role.
    pub ttbr0_root: u64,
    /// EL1-owned contiguous PHYSICAL span backing private user writable pages.
    /// Must not overlap any role's page-table root. Native registry still
    /// proves the ownership of every lower-level table and all other pages.
    pub private_rw: PrivateRegion,
    pub caps: u64,
    /// Genuine protected per-role CPU budget debit, all on CPU0.
    pub control_ns_per_100ms: u64,
    pub cpu_mask: u64,
    pub thread_count: u16,
    /// Distinct EL1 endpoint selector; cannot be self-reported by EL0.
    pub endpoint_id: u64,
}
impl NativeRole {
    /// A signed catalog identity retained solely to preserve roster order
    /// on a cold OFF boot. No address space, thread, budget or authority
    /// exists for this row. Local owners must always stage a real member.
    pub fn detached(role: Role, actor: Identity) -> Result<Self, Error> {
        if !super::attachment::optional_source(role)
            || !actor.valid()
            || actor.id != u64::from(role.id())
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            role,
            actor,
            ttbr0_root: 0,
            private_rw: PrivateRegion { base: 0, bytes: 0 },
            caps: 0,
            control_ns_per_100ms: 0,
            cpu_mask: 0,
            thread_count: 0,
            endpoint_id: 0,
        })
    }

    // This comparison is repeated for entry, SVC and each copy direction.
    // Compare every field together so AArch64 can combine the predicates.
    // Exhaustive patterns force changes to the live record to be reviewed.
    // Do not read padding or keep a match across calls.
    // Separating this reduction from the ABI lookup also prevents the
    // caller's early returns from turning each field into its own branch.
    #[inline(never)]
    fn same_registration(&self, other: &Self) -> bool {
        let NativeRole {
            role,
            actor: Identity { id, generation },
            ttbr0_root,
            private_rw: PrivateRegion { base, bytes },
            caps,
            control_ns_per_100ms,
            cpu_mask,
            thread_count,
            endpoint_id,
        } = *other;
        (self.role == role)
            & (self.actor.id == id)
            & (self.actor.generation == generation)
            & (self.ttbr0_root == ttbr0_root)
            & (self.private_rw.base == base)
            & (self.private_rw.bytes == bytes)
            & (self.caps == caps)
            & (self.control_ns_per_100ms == control_ns_per_100ms)
            & (self.cpu_mask == cpu_mask)
            & (self.thread_count == thread_count)
            & (self.endpoint_id == endpoint_id)
    }

    fn lifecycle_only(&self) -> bool {
        self.endpoint_id == 0 && self.caps == 0 && self.actor.id == u64::from(self.role.id())
    }
}

/// EL1's live ABI registration for a signed control lifecycle task. It binds
/// this exact holder generation to the staged root and hardware ASID.
#[derive(Clone, Copy)]
pub struct LifecycleBinding {
    member: NativeRole,
    abi: AbiBinding,
}
impl LifecycleBinding {
    /// Default (V0.4 R-12 D5): placement membership is the manifest's
    /// confirmed online mask. The manifest validator accepts only
    /// `REQUIRED_ONLINE_MASK`, so that is the online set this constructor
    /// (which has no manifest argument) uses. A member may narrow its own
    /// `cpu_mask`; every admitted bit is online.
    pub fn new(member: NativeRole, asid: u8, abi: u16) -> Result<Self, Error> {
        Self::new_with_control_membership(
            member,
            asid,
            abi,
            ControlCpuMembership::from_online_mask(REQUIRED_ONLINE_MASK)?,
        )
    }

    /// Candidate (V0.4 R-12): native lifecycle binding with an explicitly
    /// supplied single eligible CPU. The member's declared `cpu_mask` must
    /// equal that eligibility. Default `new` uses the online membership (D5).
    pub fn new_with_control_cpu(
        member: NativeRole,
        asid: u8,
        abi: u16,
        control_cpu: ControlCpuEligibility,
    ) -> Result<Self, Error> {
        Self::new_with_control_membership(
            member,
            asid,
            abi,
            ControlCpuMembership::from_eligibility(control_cpu),
        )
    }

    /// Candidate (V0.4 R-12): native lifecycle binding with an explicitly
    /// supplied control CPU membership mask. The member's declared `cpu_mask`
    /// must be a non-empty subset of that membership. Default `new` uses the
    /// online membership from owner decision D5.
    pub fn new_with_control_membership(
        member: NativeRole,
        asid: u8,
        abi: u16,
        membership: ControlCpuMembership,
    ) -> Result<Self, Error> {
        if !member.lifecycle_only()
            || !member.actor.valid()
            || !membership.admits(member.cpu_mask)
            || member.thread_count != 1
            || member.ttbr0_root == 0
            || member.ttbr0_root >= 1 << 48
            || !member.ttbr0_root.is_multiple_of(PAGE_SIZE)
            || asid == 0
            || abi != crate::security::syscall_v3::ABI_VERSION
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            member,
            abi: AbiBinding::native_from_registry(
                member.actor,
                member.ttbr0_root | (u64::from(asid) << 48),
                abi,
            )
            .map_err(|_| Error::Denied)?,
        })
    }

    /// Gated candidate Linux lifecycle registration (LA-T01; opt-in, NOT_RUN).
    /// The owner authenticated the frozen RuntimeBundle candidate and minted
    /// `verified` before this call; the personality is fixed by the protected
    /// constructor, never by an ABI version field. Same lifecycle/registration
    /// invariants as `new`. Default production admission (`new`) stays native
    /// ABI v3 only. A Linux binding still refuses every syscall with ENOSYS
    /// until a verified loader exists; native-only consumers fail closed on it
    /// (`authenticate` returns None because `native_version` is None).
    #[cfg(feature = "v0302-candidate")]
    pub fn linux_candidate(
        member: NativeRole,
        asid: u8,
        verified: &VerifiedLinuxRuntime,
    ) -> Result<Self, Error> {
        Self::linux_candidate_with_control_membership(
            member,
            asid,
            verified,
            ControlCpuMembership::from_online_mask(REQUIRED_ONLINE_MASK)?,
        )
    }

    /// Candidate (V0.4 R-12): Linux lifecycle binding with an explicitly
    /// supplied single eligible CPU. Same opt-in proof and invariants as
    /// `linux_candidate`; only the CPU mask is explicit.
    #[cfg(feature = "v0302-candidate")]
    pub fn linux_candidate_with_control_cpu(
        member: NativeRole,
        asid: u8,
        verified: &VerifiedLinuxRuntime,
        control_cpu: ControlCpuEligibility,
    ) -> Result<Self, Error> {
        Self::linux_candidate_with_control_membership(
            member,
            asid,
            verified,
            ControlCpuMembership::from_eligibility(control_cpu),
        )
    }

    /// Candidate (V0.4 R-12): Linux lifecycle binding with an explicitly
    /// supplied control CPU membership mask. Same opt-in proof and invariants
    /// as `linux_candidate`; the member's `cpu_mask` must be a non-empty
    /// subset of the membership.
    #[cfg(feature = "v0302-candidate")]
    pub fn linux_candidate_with_control_membership(
        member: NativeRole,
        asid: u8,
        verified: &VerifiedLinuxRuntime,
        membership: ControlCpuMembership,
    ) -> Result<Self, Error> {
        if !member.lifecycle_only()
            || !member.actor.valid()
            || !membership.admits(member.cpu_mask)
            || member.thread_count != 1
            || member.ttbr0_root == 0
            || member.ttbr0_root >= 1 << 48
            || !member.ttbr0_root.is_multiple_of(PAGE_SIZE)
            || asid == 0
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            member,
            abi: AbiBinding::linux_candidate_from_registry(
                member.actor,
                member.ttbr0_root | (u64::from(asid) << 48),
                verified,
            )
            .map_err(|_| Error::Denied)?,
        })
    }

    pub fn authenticate(&self, member: NativeRole, captured_ttbr0: u64, cpu: usize) -> Option<u16> {
        self.authenticate_binding(member, captured_ttbr0, cpu)
            .and_then(AbiBinding::native_version)
    }

    /// Preserve this registry's existing owner/full-record check. CPU placement
    /// does not select the ABI; the verified load installed that value already.
    pub fn authenticate_binding(
        &self,
        member: NativeRole,
        captured_ttbr0: u64,
        cpu: usize,
    ) -> Option<AbiBinding> {
        if !cpu_permits_mask(self.member.cpu_mask, cpu) || !self.member.same_registration(&member) {
            return None;
        }
        self.abi.authenticate(member.actor, captured_ttbr0)
    }
}

#[derive(Clone, Copy)]
pub struct NativeRoleManifest {
    pub online_mask: u64,
    pub members: [NativeRole; ROLE_COUNT],
    pub other_protected_pool_bytes: usize,
    pub other_control_ns_per_100ms: u64,
}
/// An immutable, fully validated manifest borrow. A replacement must
/// finish using this borrow before changing any registered role. Admission
/// may then avoid repeating the complete eight-role overlap scan on each
/// individual SVC without accepting unvalidated or stale manifest fields.
pub struct ValidatedRoleManifest<'a, const SERVICES: bool = true>(&'a NativeRoleManifest);

/// A signed bootstrap cohort owns private contexts and CPU turns. This
/// validation supplies no service endpoint or capability authorization.
pub type ValidatedLifecycleManifest<'a> = ValidatedRoleManifest<'a, false>;

impl<'a, const SERVICES: bool> ValidatedRoleManifest<'a, SERVICES> {
    pub fn manifest(&self) -> &'a NativeRoleManifest {
        self.0
    }

    /// Candidate (V0.4 R-12): read back the single control CPU mask carried
    /// by this already validated manifest. Mixed masks fail closed.
    pub fn control_cpu_eligibility(&self) -> Result<ControlCpuEligibility, Error> {
        let mut live = self.0.members.iter().filter(|m| m.thread_count != 0);
        let mask = live.next().ok_or(Error::Denied)?.cpu_mask;
        if live.any(|m| m.cpu_mask != mask) {
            return Err(Error::Denied);
        }
        ControlCpuEligibility::from_mask(mask)
    }

    /// Candidate (V0.4 R-12): the actual union of the validated members'
    /// `cpu_mask` memberships. Per-role masks may differ; the union is still
    /// bounded by the online mask that validation accepted.
    pub fn control_cpu_membership(&self) -> Result<ControlCpuMembership, Error> {
        let mask = self
            .0
            .members
            .iter()
            .fold(0u64, |union, member| union | member.cpu_mask);
        ControlCpuMembership::from_mask(self.0.online_mask, mask)
    }
}
impl ValidatedRoleManifest<'_> {
    pub fn can_act(&self, role: Role, actor: Identity, cap: u64, cpu: usize) -> Result<(), Error> {
        self.0.can_act_validated(role, actor, cap, cpu)
    }
    /// Default-off `unified-cpu-pool` candidate branch: role authority is
    /// decided by the holder identity+generation, capability/object
    /// generations, capability state and `authority_epoch`; placement is a
    /// separate execution condition. The legacy CPU0 `can_act` above is
    /// unchanged.
    #[cfg(feature = "unified-cpu-pool")]
    pub fn authorize_role(
        &self,
        grant: RoleAuthorityGrant,
        snapshot: RoleAuthoritySnapshot,
    ) -> Result<Role, Error> {
        super::role_authority_candidate::authorize_role(self, grant, snapshot)
    }
    /// Default-off `unified-cpu-pool` helper: the existing role, exact actor
    /// generation and capability-bit authority check without the CPU0
    /// placement predicate embedded in `can_act`. Placement is decided
    /// separately by the capability lookup candidate. The legacy `can_act`
    /// above is unchanged.
    #[cfg(feature = "unified-cpu-pool")]
    pub fn can_act_authority(&self, role: Role, actor: Identity, cap: u64) -> Result<(), Error> {
        if cap == 0 || cap.count_ones() != 1 {
            return Err(Error::Denied);
        }
        let entry = self
            .0
            .members
            .iter()
            .find(|m| m.role == role)
            .ok_or(Error::Denied)?;
        if entry.actor != actor || entry.caps & cap == 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn check_snapshot_view(
        &self,
        actor: Identity,
        endpoint: u64,
        cpu: usize,
        view: SnapshotView,
    ) -> Result<(), Error> {
        self.0
            .check_snapshot_view_validated(actor, endpoint, cpu, view)
    }
    pub fn check_aux(
        &self,
        actor: Identity,
        endpoint: u64,
        cpu: usize,
        op: AuxOperation,
    ) -> Result<Role, Error> {
        self.0.check_aux_validated(actor, endpoint, cpu, op)
    }
}
impl NativeRoleManifest {
    pub fn validated(&self) -> Result<ValidatedRoleManifest<'_>, Error> {
        self.validate()?;
        Ok(ValidatedRoleManifest(self))
    }
    pub fn validated_lifecycle(&self) -> Result<ValidatedLifecycleManifest<'_>, Error> {
        self.validate_inventory(false)?;
        Ok(ValidatedRoleManifest(self))
    }
    /// The signed boot owner selects this mode before any role is staged.
    /// Ordinary lifecycle validation and all service paths still require a
    /// complete live roster. Cold OFF requires every optional slot absent.
    pub fn validated_boot_lifecycle(
        &self,
        enabled: bool,
    ) -> Result<ValidatedLifecycleManifest<'_>, Error> {
        if enabled {
            return self.validated_lifecycle();
        }
        let membership = ControlCpuMembership::from_online_mask(self.online_mask)?;
        self.validate_members(false, membership, true)?;
        Ok(ValidatedRoleManifest(self))
    }
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_inventory(true)
    }

    /// Candidate (V0.4 R-12): validate the same inventory with an explicitly
    /// supplied single control CPU mask instead of the default online membership.
    /// Every role's `cpu_mask` must equal this mask and the CPU must be online.
    /// Default `validate()`/`validated()` use the manifest's online membership.
    pub fn validate_with_control_cpu(
        &self,
        control_cpu: ControlCpuEligibility,
    ) -> Result<(), Error> {
        self.validate_inventory_with_control_cpu(true, control_cpu)
    }

    pub fn validated_with_control_cpu(
        &self,
        control_cpu: ControlCpuEligibility,
    ) -> Result<ValidatedRoleManifest<'_>, Error> {
        self.validate_inventory_with_control_cpu(true, control_cpu)?;
        Ok(ValidatedRoleManifest(self))
    }

    pub fn validated_lifecycle_with_control_cpu(
        &self,
        control_cpu: ControlCpuEligibility,
    ) -> Result<ValidatedLifecycleManifest<'_>, Error> {
        self.validate_inventory_with_control_cpu(false, control_cpu)?;
        Ok(ValidatedRoleManifest(self))
    }

    /// Candidate (V0.4 R-12): validate the same inventory against an explicit
    /// control CPU membership mask. Every role's `cpu_mask` must be a non-empty
    /// subset of the membership, the membership must be inside `online_mask`,
    /// and the CPU ids are otherwise decided by each member's own mask.
    /// Default `validate()`/`validated()` use the manifest's online membership.
    pub fn validate_with_control_membership(
        &self,
        membership: ControlCpuMembership,
    ) -> Result<(), Error> {
        self.validate_inventory_with_control_membership(true, membership)
    }

    pub fn validated_with_control_membership(
        &self,
        membership: ControlCpuMembership,
    ) -> Result<ValidatedRoleManifest<'_>, Error> {
        self.validate_inventory_with_control_membership(true, membership)?;
        Ok(ValidatedRoleManifest(self))
    }

    pub fn validated_lifecycle_with_control_membership(
        &self,
        membership: ControlCpuMembership,
    ) -> Result<ValidatedLifecycleManifest<'_>, Error> {
        self.validate_inventory_with_control_membership(false, membership)?;
        Ok(ValidatedRoleManifest(self))
    }

    fn validate_inventory(&self, services: bool) -> Result<(), Error> {
        // V0.4 R-12 D5: the membership source is this manifest's own
        // (validated) online mask, not a fixed CPU0 constant.
        let membership = ControlCpuMembership::from_online_mask(self.online_mask)?;
        self.validate_inventory_with_control_membership(services, membership)
    }

    fn validate_inventory_with_control_cpu(
        &self,
        services: bool,
        control_cpu: ControlCpuEligibility,
    ) -> Result<(), Error> {
        self.validate_inventory_with_control_membership(
            services,
            ControlCpuMembership::from_eligibility(control_cpu),
        )
    }

    fn validate_inventory_with_control_membership(
        &self,
        services: bool,
        membership: ControlCpuMembership,
    ) -> Result<(), Error> {
        self.validate_members(services, membership, false)
    }

    fn validate_members(
        &self,
        services: bool,
        membership: ControlCpuMembership,
        cold_off: bool,
    ) -> Result<(), Error> {
        if self.online_mask != REQUIRED_ONLINE_MASK
            || membership.mask() & !self.online_mask != 0
            || self.other_control_ns_per_100ms >= CONTROL_NS_PER_100MS
            || self.other_protected_pool_bytes >= CONTROL_POOL_LIMIT
        {
            return Err(Error::Denied);
        }
        let mut charge_ns = self.other_control_ns_per_100ms;
        let mut pool = self.other_protected_pool_bytes;
        for (index, entry) in self.members.iter().enumerate() {
            if cold_off && super::attachment::optional_source(ROLES[index]) {
                if *entry != NativeRole::detached(ROLES[index], entry.actor)? {
                    return Err(Error::Denied);
                }
                continue;
            }
            let authority_valid = if services {
                entry.endpoint_id != 0 && entry.caps == entry.role.allowed_caps()
            } else {
                entry.lifecycle_only()
            };
            if entry.role != ROLES[index]
                || !entry.actor.valid()
                || entry.ttbr0_root == 0
                || entry.ttbr0_root % PAGE_SIZE != 0
                || entry.ttbr0_root.checked_add(PAGE_SIZE).is_none()
                || !membership.admits(entry.cpu_mask)
                || entry.thread_count != 1
                || !entry.private_rw.valid()
                || !authority_valid
                || entry.control_ns_per_100ms == 0
                || (entry.role == Role::Operations
                    && entry.control_ns_per_100ms > OPERATIONS_MAX_NS)
                || (entry.role == Role::Security && entry.control_ns_per_100ms > SECURITY_MAX_NS)
            {
                return Err(Error::Denied);
            }
            let root = PrivateRegion {
                base: entry.ttbr0_root,
                bytes: PAGE_SIZE,
            };
            if root.overlaps(entry.private_rw) {
                return Err(Error::Denied);
            }
            charge_ns = charge_ns
                .checked_add(entry.control_ns_per_100ms)
                .ok_or(Error::Exhausted)?;
            pool = pool
                .checked_add(usize::try_from(entry.private_rw.bytes).map_err(|_| Error::Exhausted)?)
                .ok_or(Error::Exhausted)?;
            for prior in &self.members[..index] {
                if prior.thread_count == 0 {
                    // A validated detached row has no mapping or TTBR.
                    continue;
                }
                let prior_root = PrivateRegion {
                    base: prior.ttbr0_root,
                    bytes: PAGE_SIZE,
                };
                // Two simultaneously live roles cannot be generations of the
                // same registry identity, or map each other's TTBR root RW.
                if prior.actor.id == entry.actor.id
                    || prior.ttbr0_root == entry.ttbr0_root
                    || (services && prior.endpoint_id == entry.endpoint_id)
                    || prior.private_rw.overlaps(entry.private_rw)
                    || root.overlaps(prior.private_rw)
                    || prior_root.overlaps(entry.private_rw)
                {
                    return Err(Error::Denied);
                }
            }
        }
        if charge_ns > CONTROL_NS_PER_100MS || pool > CONTROL_POOL_LIMIT {
            return Err(Error::Exhausted);
        }
        Ok(())
    }

    /// Resolve an authenticated holder against its registered endpoint.
    fn endpoint_holder(
        &self,
        actor: Identity,
        registered_endpoint: u64,
        cpu: usize,
    ) -> Result<NativeRole, Error> {
        // Called only through validated paths below.
        if !actor.valid() || registered_endpoint == 0 {
            return Err(Error::Denied);
        }
        let entry = self
            .members
            .iter()
            .copied()
            .find(|m| m.actor == actor && m.endpoint_id == registered_endpoint)
            .ok_or(Error::Denied)?;
        if !cpu_permits_mask(entry.cpu_mask, cpu) {
            return Err(Error::Denied);
        }
        Ok(entry)
    }

    /// CONTROL_AUX v1 preflight. EL1 must ALSO validate actual cap type/label,
    /// holder generation, sequence, completion credit and protected operands.
    /// A successful preflight is not execution authority or an ACK receipt.
    pub fn check_aux(
        &self,
        actor: Identity,
        registered_endpoint: u64,
        cpu: usize,
        op: AuxOperation,
    ) -> Result<Role, Error> {
        self.validated()?
            .check_aux(actor, registered_endpoint, cpu, op)
    }
    fn check_aux_validated(
        &self,
        actor: Identity,
        registered_endpoint: u64,
        cpu: usize,
        op: AuxOperation,
    ) -> Result<Role, Error> {
        let entry = self.endpoint_holder(actor, registered_endpoint, cpu)?;
        use AuxOperation::*;
        let required = match op {
            AuditRead => AUDIT_READ,
            AuditAck => AUDIT_ACK,
            ModelPromote | ModelRollback => MODEL_MANAGE,
            EpochAllocate { target } if target != Role::Supervisor => EPOCH_ALLOC,
            EpochAllocate { .. } => return Err(Error::Denied),
            TrialInstantiate {
                template_domain: 15,
            } if entry.role == Role::ModelManager => TRIAL_D15,
            TrialInstantiate {
                template_domain: 1..=14,
            } => TRIAL_NORMAL,
            TrialInstantiate { .. } => return Err(Error::Denied),
            ValidationRegister => VALIDATION_REGISTER,
            CandidateSubmit => CANDIDATE_SUBMIT,
            DecisionRead => READ_DECISIONS,
            AdviceDisposition => ADVICE_DISPOSITION,
            // ACK still needs the actual holder's existing terminal slot.
            Ack if !matches!(entry.role, Role::Operations | Role::Security) => 0,
            Ack => return Err(Error::Denied),
        };
        if required != 0 && entry.caps & required != required {
            return Err(Error::Denied);
        }
        Ok(entry.role)
    }

    /// Mandatory views only. Optional redacted validator/supervisor views
    /// require a separately registered per-view cap.
    pub fn check_snapshot_view(
        &self,
        actor: Identity,
        registered_endpoint: u64,
        cpu: usize,
        view: SnapshotView,
    ) -> Result<(), Error> {
        self.validated()?
            .check_snapshot_view(actor, registered_endpoint, cpu, view)
    }
    fn check_snapshot_view_validated(
        &self,
        actor: Identity,
        registered_endpoint: u64,
        cpu: usize,
        view: SnapshotView,
    ) -> Result<(), Error> {
        let e = self.endpoint_holder(actor, registered_endpoint, cpu)?;
        let allowed = matches!(
            (e.role, view),
            (Role::Operations, SnapshotView::Operations)
                | (Role::Security, SnapshotView::RedactedSecurity)
                | (
                    Role::DeterministicController,
                    SnapshotView::ControllerRawEvidence
                )
        );
        if !allowed || e.caps & SNAPSHOT == 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// No independent role manifests may remap the sole control CPU to a
    /// business core or grant publishers to either advisory brain.
    pub fn can_act(&self, role: Role, actor: Identity, cap: u64, cpu: usize) -> Result<(), Error> {
        self.validated()?.can_act(role, actor, cap, cpu)
    }

    /// Default-off `unified-cpu-pool` candidate branch. The manifest must
    /// still pass the full existing `validated()` inventory checks; no default
    /// path calls this method.
    #[cfg(feature = "unified-cpu-pool")]
    pub fn authorize_role(
        &self,
        grant: RoleAuthorityGrant,
        snapshot: RoleAuthoritySnapshot,
    ) -> Result<Role, Error> {
        self.validated()?.authorize_role(grant, snapshot)
    }

    fn can_act_validated(
        &self,
        role: Role,
        actor: Identity,
        cap: u64,
        cpu: usize,
    ) -> Result<(), Error> {
        if cap == 0 || cap.count_ones() != 1 {
            return Err(Error::Denied);
        }
        let entry = self
            .members
            .iter()
            .find(|m| m.role == role)
            .ok_or(Error::Denied)?;
        if entry.actor != actor || entry.caps & cap == 0 || !cpu_permits_mask(entry.cpu_mask, cpu) {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_registration_binds_a_live_holder_to_its_root_asid_and_cpu() {
        let mut member = manifest().members[0];
        member.actor.id = u64::from(member.role.id());
        member.actor.generation = 19;
        member.caps = 0;
        member.endpoint_id = 0;
        let binding = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        let captured = member.ttbr0_root | (0xa0u64 << 48);
        assert_eq!(binding.authenticate(member, captured, 0), Some(3));
        let typed = binding.authenticate_binding(member, captured, 0).unwrap();
        assert_eq!(typed.native_version(), Some(3));
        assert_eq!(binding.authenticate(member, captured, 1), None);
        assert_eq!(binding.authenticate_binding(member, captured, 1), None);
        assert_eq!(binding.authenticate(member, captured ^ (1 << 48), 0), None);
        assert_eq!(binding.authenticate(member, captured ^ 4096, 0), None);

        let mut changed = [member; 11];
        changed[0].role = Role::Publisher;
        changed[1].actor.id ^= 1;
        changed[2].actor.generation ^= 1;
        changed[3].ttbr0_root ^= PAGE_SIZE;
        changed[4].private_rw.base ^= PAGE_SIZE;
        changed[5].private_rw.bytes ^= PAGE_SIZE;
        changed[6].caps ^= 1;
        changed[7].control_ns_per_100ms ^= 1;
        changed[8].cpu_mask ^= 1;
        changed[9].thread_count ^= 1;
        changed[10].endpoint_id ^= 1;
        for candidate in changed {
            assert_ne!(candidate, member);
            assert!(!member.same_registration(&candidate));
            assert_eq!(binding.authenticate_binding(candidate, captured, 0), None);
        }

        let mut stale = member;
        stale.actor.generation -= 1;
        assert_eq!(binding.authenticate(stale, captured, 0), None);
        assert_eq!(binding.authenticate_binding(stale, captured, 0), None);
        let mut altered = member;
        altered.caps = SNAPSHOT;
        assert_eq!(binding.authenticate(altered, captured, 0), None);
        assert_eq!(binding.authenticate_binding(altered, captured, 0), None);
        assert!(LifecycleBinding::new(altered, 0xa0, 3).is_err());
        assert!(LifecycleBinding::new(member, 0xa0, 2).is_err());
    }
    fn manifest() -> NativeRoleManifest {
        let members = core::array::from_fn(|i| NativeRole {
            role: ROLES[i],
            actor: Identity {
                id: i as u64 + 1,
                generation: 1,
            },
            ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
            private_rw: PrivateRegion {
                base: 0x200000 + i as u64 * PAGE_SIZE * 16,
                bytes: PAGE_SIZE * 16,
            },
            caps: ROLES[i].allowed_caps(),
            control_ns_per_100ms: 2_000_000,
            cpu_mask: CONTROL_MASK,
            thread_count: 1,
            endpoint_id: i as u64 + 10,
        });
        NativeRoleManifest {
            online_mask: REQUIRED_ONLINE_MASK,
            members,
            other_protected_pool_bytes: 5 * 1024 * 1024,
            other_control_ns_per_100ms: 45_000_000,
        }
    }

    #[test]
    fn cold_off_requires_local_owners_and_no_live_optional_roles() {
        let mut full = manifest();
        for member in &mut full.members {
            member.actor.id = u64::from(member.role.id());
            member.caps = 0;
            member.endpoint_id = 0;
        }
        full.validated_boot_lifecycle(true).unwrap();
        assert!(full.validated_boot_lifecycle(false).is_err());
        let mut cold = full;
        for member in &mut cold.members {
            let detached = NativeRole::detached(member.role, member.actor);
            if matches!(member.role.id(), 2 | 8 | 11) {
                assert_eq!(detached, Err(Error::Denied));
            } else {
                *member = detached.unwrap();
                assert!(LifecycleBinding::new(*member, 0x80, 3).is_err());
            }
        }
        let checked = cold.validated_boot_lifecycle(false).unwrap();
        assert_eq!(
            checked.control_cpu_eligibility().unwrap().mask(),
            CONTROL_MASK
        );
        assert!(cold.validated_boot_lifecycle(true).is_err());
        assert!(cold.validated_lifecycle().is_err());
        assert!(cold.validated().is_err());
        for index in 0..ROLE_COUNT {
            let mut missing = cold;
            missing.members[index].actor.generation = 0;
            assert!(missing.validated_boot_lifecycle(false).is_err());
            let mut partial = cold;
            partial.members[index].ttbr0_root ^= full.members[index].ttbr0_root;
            assert!(partial.validated_boot_lifecycle(false).is_err());
            let mut granted = cold;
            granted.members[index].caps = SNAPSHOT;
            assert!(granted.validated_boot_lifecycle(false).is_err());
        }
        cold.members[0].actor.id = cold.members[2].actor.id;
        assert!(cold.validated_boot_lifecycle(false).is_err());
    }

    #[test]
    fn control_cpu_eligibility_accepts_exactly_one_legal_cpu() {
        assert_eq!(ControlCpuEligibility::from_mask(0), Err(Error::Denied));
        assert_eq!(ControlCpuEligibility::from_mask(0b11), Err(Error::Denied));
        assert_eq!(ControlCpuEligibility::from_cpu(64), Err(Error::Denied));
        assert_eq!(
            ControlCpuEligibility::from_cpu(63).unwrap().mask(),
            1u64 << 63
        );
        let cpu2 = ControlCpuEligibility::from_cpu(2).unwrap();
        assert_eq!(cpu2.mask(), 0b100);
        assert_eq!(cpu2.cpu(), 2);
        assert!(cpu2.permits(2));
        assert!(!cpu2.permits(0));
        assert!(!cpu2.permits(3));
        assert!(!cpu2.permits(64));
        assert_eq!(
            ControlCpuEligibility::LEGACY_CPU0,
            ControlCpuEligibility::from_cpu(0).unwrap()
        );
    }

    #[test]
    fn explicit_control_cpu_candidate_accepts_cpu2_manifest() {
        let cpu2 = ControlCpuEligibility::from_cpu(2).unwrap();
        let mut m = manifest();
        for member in &mut m.members {
            member.cpu_mask = cpu2.mask();
        }
        // D5: the default entry derives membership from the manifest's
        // online mask, so an all-CPU2 placement is legal without an
        // explicit eligibility argument.
        m.validate().unwrap();
        assert_eq!(m.validated().unwrap().control_cpu_eligibility(), Ok(cpu2));

        m.validate_with_control_cpu(cpu2).unwrap();
        let checked = m.validated_with_control_cpu(cpu2).unwrap();
        assert_eq!(checked.control_cpu_eligibility(), Ok(cpu2));

        for role in ROLES {
            let entry = m.members.iter().find(|e| e.role == role).unwrap();
            let cap = entry.caps & (!entry.caps + 1);
            assert_eq!(checked.can_act(role, entry.actor, cap, 2), Ok(()));
            assert_eq!(
                checked.can_act(role, entry.actor, cap, 0),
                Err(Error::Denied)
            );
            assert_eq!(
                checked.can_act(role, entry.actor, cap, 3),
                Err(Error::Denied)
            );
        }
        let controller = m.members[2];
        assert_eq!(
            checked.check_snapshot_view(
                controller.actor,
                controller.endpoint_id,
                2,
                SnapshotView::ControllerRawEvidence
            ),
            Ok(())
        );
        assert_eq!(
            checked.check_snapshot_view(
                controller.actor,
                controller.endpoint_id,
                0,
                SnapshotView::ControllerRawEvidence
            ),
            Err(Error::Denied)
        );
        let publisher = m.members[3];
        assert_eq!(
            checked.check_aux(
                publisher.actor,
                publisher.endpoint_id,
                2,
                AuxOperation::DecisionRead
            ),
            Ok(Role::Publisher)
        );
        assert_eq!(
            checked.check_aux(
                publisher.actor,
                publisher.endpoint_id,
                0,
                AuxOperation::DecisionRead
            ),
            Err(Error::Denied)
        );

        // Mixed masks and a CPU not present in online_mask fail closed.
        let mut mixed = m;
        mixed.members[1].cpu_mask = 1 << 3;
        assert_eq!(mixed.validate_with_control_cpu(cpu2), Err(Error::Denied));
        let cpu7 = ControlCpuEligibility::from_cpu(7).unwrap();
        let mut offline = manifest();
        for member in &mut offline.members {
            member.cpu_mask = cpu7.mask();
        }
        assert_eq!(offline.validate_with_control_cpu(cpu7), Err(Error::Denied));
    }

    #[test]
    fn explicit_control_cpu_lifecycle_binding_authenticates_only_its_cpu() {
        let cpu1 = ControlCpuEligibility::from_cpu(1).unwrap();
        let cpu2 = ControlCpuEligibility::from_cpu(2).unwrap();
        let mut member = manifest().members[0];
        member.actor.id = u64::from(member.role.id());
        member.actor.generation = 19;
        member.caps = 0;
        member.endpoint_id = 0;
        member.cpu_mask = cpu2.mask();

        // D5: the default constructor uses the manifest-confirmed online
        // membership, so this CPU2 member is admissible without an explicit
        // eligibility argument.
        let default = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        let captured = member.ttbr0_root | (0xa0u64 << 48);
        assert_eq!(default.authenticate(member, captured, 2), Some(3));
        assert_eq!(default.authenticate(member, captured, 0), None);
        assert!(LifecycleBinding::new_with_control_cpu(member, 0xa0, 3, cpu1).is_err());

        let binding = LifecycleBinding::new_with_control_cpu(member, 0xa0, 3, cpu2).unwrap();
        assert_eq!(binding.authenticate(member, captured, 2), Some(3));
        assert_eq!(binding.authenticate(member, captured, 0), None);
        assert_eq!(binding.authenticate(member, captured, 1), None);
        assert_eq!(binding.authenticate(member, captured, 3), None);

        let mut lifecycle = manifest();
        for (index, entry) in lifecycle.members.iter_mut().enumerate() {
            entry.actor.id = u64::from(ROLES[index].id());
            entry.caps = 0;
            entry.endpoint_id = 0;
            entry.cpu_mask = cpu2.mask();
        }
        let default = lifecycle.validated_lifecycle().unwrap();
        assert_eq!(default.control_cpu_eligibility(), Ok(cpu2));
        let checked = lifecycle
            .validated_lifecycle_with_control_cpu(cpu2)
            .unwrap();
        assert_eq!(checked.control_cpu_eligibility(), Ok(cpu2));
        assert!(
            lifecycle
                .validated_lifecycle_with_control_cpu(cpu1)
                .is_err()
        );
    }

    #[test]
    fn control_cpu_membership_accepts_only_a_non_empty_online_subset() {
        assert_eq!(
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0),
            Err(Error::Denied)
        );
        assert_eq!(
            ControlCpuMembership::from_mask(0, CONTROL_MASK),
            Err(Error::Denied)
        );
        assert_eq!(
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 1 << 4),
            Err(Error::Denied)
        );
        assert_eq!(
            ControlCpuMembership::from_mask(0b0111, 0b1000),
            Err(Error::Denied)
        );
        let all =
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, REQUIRED_ONLINE_MASK).unwrap();
        assert_eq!(all.mask(), REQUIRED_ONLINE_MASK);
        for cpu in 0..4 {
            assert!(all.permits(cpu));
            assert!(all.admits(1 << cpu));
        }
        assert!(!all.permits(4));
        assert!(!all.permits(64));
        assert!(!all.admits(0));
        assert!(!all.admits(1 << 4));
        assert!(all.admits(0b1100));
        assert_eq!(ControlCpuMembership::LEGACY_CPU0.mask(), CONTROL_MASK);
        assert!(ControlCpuMembership::LEGACY_CPU0.admits(CONTROL_MASK));
        assert!(!ControlCpuMembership::LEGACY_CPU0.admits(0b10));
        assert!(!ControlCpuMembership::LEGACY_CPU0.admits(0b11));
    }

    #[test]
    fn default_entry_validates_every_online_cpu_without_explicit_membership() {
        for cpu in 0..4usize {
            let mask = 1u64 << cpu;
            let mut m = manifest();
            for member in &mut m.members {
                member.cpu_mask = mask;
            }
            let eligibility = ControlCpuEligibility::from_cpu(cpu).unwrap();
            let membership = ControlCpuMembership::from_mask(m.online_mask, mask).unwrap();
            // D5: the default entry derives membership from the manifest's
            // online mask, so every online CPU is legal without an explicit
            // eligibility argument.
            m.validate().unwrap();
            let default = m.validated().unwrap();
            assert_eq!(default.control_cpu_membership(), Ok(membership));
            m.validate_with_control_cpu(eligibility).unwrap();
            m.validate_with_control_membership(membership).unwrap();
            let checked = m.validated_with_control_membership(membership).unwrap();
            assert_eq!(checked.control_cpu_membership(), Ok(membership));
            assert_eq!(checked.control_cpu_eligibility(), Ok(eligibility));
            for (index, member) in m.members.iter().enumerate() {
                let cap = member.caps & (!member.caps + 1);
                assert_eq!(
                    checked.can_act(ROLES[index], member.actor, cap, cpu),
                    Ok(())
                );
                assert_eq!(
                    checked.can_act(ROLES[index], member.actor, cap, (cpu + 1) % 4),
                    Err(Error::Denied)
                );
            }
            // A CPU0 manifest is not accepted for an explicit CPU1-3 placement.
            if cpu != 0 {
                let legacy = manifest();
                assert_eq!(
                    legacy.validate_with_control_membership(membership),
                    Err(Error::Denied)
                );
            }
        }
        let m = manifest();
        let cpu1 = ControlCpuEligibility::from_cpu(1).unwrap();
        let cpu1_membership = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b10).unwrap();
        assert_eq!(m.validate_with_control_cpu(cpu1), Err(Error::Denied));
        assert_eq!(
            m.validate_with_control_membership(cpu1_membership),
            Err(Error::Denied)
        );
    }

    #[test]
    fn default_entry_uses_the_online_mask_and_rejects_offline_members() {
        // CPU0: the existing single-core boot manifest stays valid.
        assert_eq!(manifest().validate(), Ok(()));
        // CPU1: the same manifest with its members on CPU1 is now legal by
        // default because membership comes from manifest.online_mask.
        let mut cpu1 = manifest();
        for member in &mut cpu1.members {
            member.cpu_mask = 0b10;
        }
        cpu1.validate().unwrap();
        let checked = cpu1.validated().unwrap();
        let operations = cpu1.members[0];
        let cap = operations.caps & (!operations.caps + 1);
        assert_eq!(
            checked.can_act(Role::Operations, operations.actor, cap, 1),
            Ok(())
        );
        assert_eq!(
            checked.can_act(Role::Operations, operations.actor, cap, 0),
            Err(Error::Denied)
        );
        // Multi-bit masks: every non-empty subset of the online mask is legal.
        let mut multi = manifest();
        let masks = [
            0b11u64, 0b110, 0b1100, 0b1001, 0b1111, 0b1010, 0b0101, 0b1110,
        ];
        for (member, mask) in multi.members.iter_mut().zip(masks) {
            member.cpu_mask = mask;
        }
        multi.validate().unwrap();
        let checked = multi.validated().unwrap();
        assert_eq!(
            checked.control_cpu_membership(),
            ControlCpuMembership::from_online_mask(REQUIRED_ONLINE_MASK)
        );
        assert_eq!(checked.control_cpu_eligibility(), Err(Error::Denied));
        let publisher = multi.members[3];
        let cap = publisher.caps & (!publisher.caps + 1);
        for cpu in 0..4 {
            assert_eq!(
                checked
                    .can_act(Role::Publisher, publisher.actor, cap, cpu)
                    .is_ok(),
                masks[3] & (1 << cpu) != 0
            );
        }
        // Offline negatives: zero mask, a bit outside the online mask, an
        // unconfirmed narrower or wider online_mask, and an empty online mask.
        let mut zero = manifest();
        zero.members[0].cpu_mask = 0;
        assert_eq!(zero.validate(), Err(Error::Denied));
        let mut outside = manifest();
        outside.members[0].cpu_mask = 1 << 4;
        assert_eq!(outside.validate(), Err(Error::Denied));
        let mut narrower = manifest();
        narrower.online_mask = 0b0111;
        for member in &mut narrower.members {
            member.cpu_mask = 0b0100;
        }
        assert_eq!(narrower.validate(), Err(Error::Denied));
        let mut wider = manifest();
        wider.online_mask = 0b1_1111;
        for member in &mut wider.members {
            member.cpu_mask = 1 << 4;
        }
        assert_eq!(wider.validate(), Err(Error::Denied));
        let mut empty = manifest();
        empty.online_mask = 0;
        assert_eq!(empty.validate(), Err(Error::Denied));
        // LifecycleBinding::new (no manifest argument) uses the same confirmed
        // online membership: CPU1 and multi-bit masks are admitted; zero and
        // offline masks are still refused.
        let mut member = manifest().members[0];
        member.actor.id = u64::from(member.role.id());
        member.actor.generation = 19;
        member.caps = 0;
        member.endpoint_id = 0;
        member.cpu_mask = 0b1100;
        let binding = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        let captured = member.ttbr0_root | (0xa0u64 << 48);
        assert_eq!(binding.authenticate(member, captured, 2), Some(3));
        assert_eq!(binding.authenticate(member, captured, 3), Some(3));
        assert_eq!(binding.authenticate(member, captured, 1), None);
        let mut offline_member = member;
        offline_member.cpu_mask = 1 << 4;
        assert!(LifecycleBinding::new(offline_member, 0xa0, 3).is_err());
        let mut zero_member = member;
        zero_member.cpu_mask = 0;
        assert!(LifecycleBinding::new(zero_member, 0xa0, 3).is_err());
    }

    #[test]
    fn validated_membership_uses_each_roles_declared_cpu_mask() {
        let mut m = manifest();
        let masks = [0b10u64, 0b100, 0b1000, 0b10, 0b100, 0b1000, 0b10, 0b1100];
        for (member, mask) in m.members.iter_mut().zip(masks) {
            member.cpu_mask = mask;
        }
        let membership = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b1110).unwrap();
        m.validate().unwrap();
        let checked = m.validated_with_control_membership(membership).unwrap();
        assert_eq!(checked.control_cpu_membership(), Ok(membership));
        assert_eq!(checked.control_cpu_eligibility(), Err(Error::Denied));
        assert!(
            m.validated_with_control_cpu(ControlCpuEligibility::from_cpu(1).unwrap())
                .is_err()
        );

        let operations = m.members[0];
        let cap = operations.caps & (!operations.caps + 1);
        assert_eq!(
            checked.can_act(Role::Operations, operations.actor, cap, 1),
            Ok(())
        );
        for cpu in [0usize, 2, 3] {
            assert_eq!(
                checked.can_act(Role::Operations, operations.actor, cap, cpu),
                Err(Error::Denied)
            );
        }
        let controller = m.members[2];
        assert_eq!(
            checked.check_snapshot_view(
                controller.actor,
                controller.endpoint_id,
                3,
                SnapshotView::ControllerRawEvidence
            ),
            Ok(())
        );
        assert_eq!(
            checked.check_snapshot_view(
                controller.actor,
                controller.endpoint_id,
                2,
                SnapshotView::ControllerRawEvidence
            ),
            Err(Error::Denied)
        );
        let supervisor = m.members[7];
        for cpu in [2usize, 3] {
            assert_eq!(
                checked.check_aux(
                    supervisor.actor,
                    supervisor.endpoint_id,
                    cpu,
                    AuxOperation::AuditRead
                ),
                Ok(Role::Supervisor)
            );
        }
        assert_eq!(
            checked.check_aux(
                supervisor.actor,
                supervisor.endpoint_id,
                0,
                AuxOperation::AuditRead
            ),
            Err(Error::Denied)
        );
        let publisher = m.members[3];
        assert_eq!(
            checked.check_aux(
                publisher.actor,
                publisher.endpoint_id,
                1,
                AuxOperation::DecisionRead
            ),
            Ok(Role::Publisher)
        );
        assert_eq!(
            checked.check_aux(
                publisher.actor,
                publisher.endpoint_id,
                2,
                AuxOperation::DecisionRead
            ),
            Err(Error::Denied)
        );
    }

    #[test]
    fn round17_membership_placement_gate_uses_the_validated_mask_and_current_cpu() {
        let all = ControlCpuMembership::REQUIRED_ONLINE;
        assert_eq!(all.mask(), REQUIRED_ONLINE_MASK);
        assert_eq!(
            all,
            ControlCpuMembership::from_online_mask(REQUIRED_ONLINE_MASK).unwrap()
        );

        // The default boot manifest is CPU0-only: exactly CPU0 passes.
        let default = manifest();
        assert_eq!(default.validate(), Ok(()));
        for member in default.members {
            for cpu in 0..4 {
                assert_eq!(all.admits_cpu(member.cpu_mask, cpu), cpu == 0);
            }
        }

        // A default-validated CPU1 manifest: only CPU1 passes, CPU0 does not.
        let mut cpu1 = manifest();
        for member in &mut cpu1.members {
            member.cpu_mask = 0b10;
        }
        assert_eq!(cpu1.validate(), Ok(()));
        for member in cpu1.members {
            for cpu in 0..4 {
                assert_eq!(all.admits_cpu(member.cpu_mask, cpu), cpu == 1);
            }
        }

        // Multi-bit membership: each set CPU passes and clear CPUs fail.
        let multi = 0b1100u64;
        for cpu in 0..4 {
            assert_eq!(all.admits_cpu(multi, cpu), multi & (1 << cpu) != 0);
        }

        // Fail closed: zero member mask, offline bit, and out-of-range CPU.
        assert!(!all.admits_cpu(0, 0));
        assert!(!all.admits_cpu(1 << 4, 4));
        assert!(!all.admits_cpu(CONTROL_MASK, 4));
        assert!(!all.admits_cpu(CONTROL_MASK, usize::MAX));
        assert!(!all.admits_cpu(CONTROL_MASK, 64));

        // A narrower membership cannot admit a member mask outside it, and
        // LEGACY_CPU0 still admits only CPU0.
        let cpu1_only = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b10).unwrap();
        assert!(!cpu1_only.admits_cpu(CONTROL_MASK, 0));
        assert!(cpu1_only.admits_cpu(0b10, 1));
        assert!(!cpu1_only.admits_cpu(0b110, 1));
        assert!(ControlCpuMembership::LEGACY_CPU0.admits_cpu(CONTROL_MASK, 0));
        assert!(!ControlCpuMembership::LEGACY_CPU0.admits_cpu(0b10, 1));
    }

    #[test]
    fn membership_validation_rejects_offline_empty_widened_and_legacy_masks() {
        let cpu1 = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b10).unwrap();
        let cpu2 = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b100).unwrap();
        let all_online =
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, REQUIRED_ONLINE_MASK).unwrap();

        // A CPU1 manifest is legal through the D5 default (the manifest's own
        // online mask), but a membership that does not include CPU1, or a
        // CPU2 eligibility, still rejects it. The CPU0 manifest cannot be
        // re-labelled as CPU1.
        let mut cpu1_manifest = manifest();
        for member in &mut cpu1_manifest.members {
            member.cpu_mask = 0b10;
        }
        cpu1_manifest.validate().unwrap();
        assert_eq!(
            cpu1_manifest.validate_with_control_membership(cpu2),
            Err(Error::Denied)
        );
        assert_eq!(
            cpu1_manifest.validate_with_control_cpu(ControlCpuEligibility::from_cpu(2).unwrap()),
            Err(Error::Denied)
        );
        assert_eq!(
            manifest().validate_with_control_membership(cpu1),
            Err(Error::Denied)
        );

        // A zero member mask, an offline CPU and a widened online mask all
        // fail closed; no membership outside the actual online set is legal.
        let mut zero = cpu1_manifest;
        zero.members[2].cpu_mask = 0;
        assert_eq!(zero.validate(), Err(Error::Denied));
        assert_eq!(
            zero.validate_with_control_membership(cpu1),
            Err(Error::Denied)
        );
        let mut offline = manifest();
        for member in &mut offline.members {
            member.cpu_mask = 1 << 4;
        }
        let offline_only = ControlCpuMembership::from_mask(1 << 4, 1 << 4).unwrap();
        assert_eq!(offline.validate(), Err(Error::Denied));
        assert_eq!(
            offline.validate_with_control_membership(offline_only),
            Err(Error::Denied)
        );
        let mut online_five = manifest();
        online_five.online_mask = 0b11111;
        for member in &mut online_five.members {
            member.cpu_mask = 1 << 4;
        }
        assert_eq!(online_five.validate(), Err(Error::Denied));
        assert_eq!(
            online_five.validate_with_control_membership(offline_only),
            Err(Error::Denied)
        );
        let wider = ControlCpuMembership::from_mask(0b11111, 0b11111).unwrap();
        assert_eq!(
            manifest().validate_with_control_membership(wider),
            Err(Error::Denied)
        );
        let mut member_outside = manifest();
        member_outside.members[0].cpu_mask = 1 << 5;
        assert_eq!(member_outside.validate(), Err(Error::Denied));
        assert_eq!(
            member_outside.validate_with_control_membership(all_online),
            Err(Error::Denied)
        );
        let mut narrowed_online = manifest();
        narrowed_online.online_mask = 0b0111;
        for member in &mut narrowed_online.members {
            member.cpu_mask = 0b0100;
        }
        assert_eq!(narrowed_online.validate(), Err(Error::Denied));
        let mut empty_online = manifest();
        empty_online.online_mask = 0;
        assert_eq!(empty_online.validate(), Err(Error::Denied));

        // Every online CPU is a legal membership when the manifest says so.
        let mut all = manifest();
        for member in &mut all.members {
            member.cpu_mask = REQUIRED_ONLINE_MASK;
        }
        all.validate().unwrap();
        let checked = all.validated_with_control_membership(all_online).unwrap();
        let operations = all.members[0];
        let cap = operations.caps & (!operations.caps + 1);
        for cpu in 0..4 {
            assert_eq!(
                checked.can_act(Role::Operations, operations.actor, cap, cpu),
                Ok(())
            );
        }
    }

    #[test]
    fn membership_lifecycle_binding_authenticates_each_member_cpu_only() {
        let mut member = manifest().members[0];
        member.actor.id = u64::from(member.role.id());
        member.actor.generation = 19;
        member.caps = 0;
        member.endpoint_id = 0;
        member.cpu_mask = 0b1100;

        let membership = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b1110).unwrap();
        // D5: the default constructor's membership is the manifest's online
        // mask, so this multi-bit 0b1100 member is admissible by default.
        let default = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        let captured = member.ttbr0_root | (0xa0u64 << 48);
        assert_eq!(default.authenticate(member, captured, 2), Some(3));
        assert_eq!(default.authenticate(member, captured, 3), Some(3));
        assert_eq!(default.authenticate(member, captured, 1), None);
        assert!(
            LifecycleBinding::new_with_control_cpu(
                member,
                0xa0,
                3,
                ControlCpuEligibility::from_cpu(2).unwrap()
            )
            .is_err()
        );
        assert!(
            LifecycleBinding::new_with_control_membership(
                member,
                0xa0,
                3,
                ControlCpuMembership::LEGACY_CPU0
            )
            .is_err()
        );
        let narrow = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b100).unwrap();
        assert!(LifecycleBinding::new_with_control_membership(member, 0xa0, 3, narrow).is_err());

        let binding =
            LifecycleBinding::new_with_control_membership(member, 0xa0, 3, membership).unwrap();
        assert_eq!(binding.authenticate(member, captured, 0), None);
        assert_eq!(binding.authenticate(member, captured, 1), None);
        assert_eq!(binding.authenticate(member, captured, 2), Some(3));
        assert_eq!(binding.authenticate(member, captured, 3), Some(3));
        assert_eq!(binding.authenticate(member, captured, 4), None);
        assert_eq!(
            binding
                .authenticate_binding(member, captured, 2)
                .unwrap()
                .native_version(),
            Some(3)
        );
        assert_eq!(
            binding
                .authenticate_binding(member, captured, 3)
                .unwrap()
                .native_version(),
            Some(3)
        );
        let mut changed = member;
        changed.cpu_mask = 0b0100;
        assert_eq!(binding.authenticate(changed, captured, 2), None);
    }

    #[test]
    fn membership_lifecycle_manifest_accepts_per_role_cpu_membership() {
        let mut lifecycle = manifest();
        for (index, entry) in lifecycle.members.iter_mut().enumerate() {
            entry.actor.id = u64::from(ROLES[index].id());
            entry.caps = 0;
            entry.endpoint_id = 0;
            entry.cpu_mask = 1u64 << (index % 4);
        }
        let membership =
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, REQUIRED_ONLINE_MASK).unwrap();
        let default = lifecycle.validated_lifecycle().unwrap();
        assert_eq!(default.control_cpu_membership(), Ok(membership));
        let checked = lifecycle
            .validated_lifecycle_with_control_membership(membership)
            .unwrap();
        assert_eq!(checked.control_cpu_membership(), Ok(membership));
        assert_eq!(checked.control_cpu_eligibility(), Err(Error::Denied));
        assert!(
            lifecycle
                .validated_lifecycle_with_control_cpu(ControlCpuEligibility::from_cpu(0).unwrap())
                .is_err()
        );
    }

    #[test]
    fn validated_borrow_checks_exact_holder_view_and_endpoint() {
        let mut m = manifest();
        let ops = m.members[0];
        let ctl = m.members[2];
        let checked = m.validated().unwrap();
        assert_eq!(
            checked.check_snapshot_view(ops.actor, ops.endpoint_id, 0, SnapshotView::Operations),
            Ok(())
        );
        assert_eq!(
            checked.check_snapshot_view(ops.actor, ctl.endpoint_id, 0, SnapshotView::Operations),
            Err(Error::Denied)
        );
        assert_eq!(
            checked.check_snapshot_view(ops.actor, ops.endpoint_id, 1, SnapshotView::Operations),
            Err(Error::Denied)
        );
        assert_eq!(
            checked.check_snapshot_view(
                ops.actor,
                ops.endpoint_id,
                0,
                SnapshotView::ControllerRawEvidence
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            checked.check_aux(ops.actor, ops.endpoint_id, 0, AuxOperation::DecisionRead),
            Err(Error::Denied)
        );
        // A generation/physical inventory update requires a new proof.
        m.members[2].ttbr0_root = m.members[0].ttbr0_root;
        assert!(m.validated().is_err());
    }
    #[test]
    fn v0199_requires_eight_distinct_native_el0_roles_on_cpu0() {
        let m = manifest();
        m.validate().unwrap();
        for role in ROLES {
            let entry = m.members.iter().find(|e| e.role == role).unwrap();
            m.can_act(role, entry.actor, entry.caps & (!entry.caps + 1), 0)
                .unwrap();
            assert_eq!(
                m.can_act(role, entry.actor, entry.caps & (!entry.caps + 1), 1),
                Err(Error::Denied)
            );
            assert_eq!(entry.cpu_mask, 1);
        }
        let ops = m.members[0];
        assert_eq!(
            m.can_act(Role::Operations, ops.actor, PUBLISH_PLAN, 0),
            Err(Error::Denied)
        );
        let security = m.members[1];
        assert_eq!(
            m.can_act(Role::Security, security.actor, DECISION_REGISTER, 0),
            Err(Error::Denied)
        );
        assert_eq!(
            m.can_act(Role::Publisher, ops.actor, PUBLISH_PLAN, 0),
            Err(Error::Denied)
        );
    }
    #[cfg(feature = "unified-cpu-pool")]
    #[test]
    fn unified_authority_check_does_not_encode_cpu0_placement() {
        let m = manifest();
        let checked = m.validated().unwrap();
        for role in ROLES {
            let entry = m.members.iter().find(|e| e.role == role).unwrap();
            let cap = entry.caps & (!entry.caps + 1);
            assert!(checked.can_act(role, entry.actor, cap, 0).is_ok());
            assert_eq!(
                checked.can_act(role, entry.actor, cap, 1),
                Err(Error::Denied)
            );
            assert!(checked.can_act_authority(role, entry.actor, cap).is_ok());
            let stale = Identity {
                generation: entry.actor.generation + 1,
                ..entry.actor
            };
            assert_eq!(
                checked.can_act_authority(role, stale, cap),
                Err(Error::Denied)
            );
            assert_eq!(
                checked.can_act_authority(role, entry.actor, 0),
                Err(Error::Denied)
            );
        }
        let ops = m.members[0];
        assert_eq!(
            checked.can_act_authority(Role::Operations, ops.actor, PUBLISH_PLAN),
            Err(Error::Denied)
        );
    }
    #[test]
    fn repeated_ttbr_identity_endpoint_or_rw_pages_fail_closed() {
        let m = manifest();
        let mut bad = m;
        bad.members[1].ttbr0_root = m.members[0].ttbr0_root;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].actor = m.members[0].actor;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].endpoint_id = m.members[0].endpoint_id;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].private_rw = m.members[0].private_rw;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].cpu_mask = 1 << 4;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].caps |= PUBLISH_PLAN;
        assert_eq!(bad.validate(), Err(Error::Denied));
    }
    #[test]
    fn native_role_manifest_rejects_cross_generation_and_page_table_aliases() {
        let m = manifest();
        let mut bad = m;
        bad.online_mask = 0b1_1111;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].actor.id = m.members[0].actor.id;
        bad.members[1].actor.generation = 2;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[0].ttbr0_root = m.members[0].private_rw.base;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[0].ttbr0_root = m.members[1].private_rw.base;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[1].ttbr0_root = m.members[0].private_rw.base + PAGE_SIZE;
        assert_eq!(bad.validate(), Err(Error::Denied));
        bad = m;
        bad.members[0].ttbr0_root = u64::MAX - (PAGE_SIZE - 1);
        assert_eq!(bad.validate(), Err(Error::Denied));
        assert!(m.validate().is_ok());
    }
    #[test]
    fn single_control_ledger_and_pool_fail_closed_on_overcommit() {
        let mut m = manifest();
        m.other_control_ns_per_100ms = 69_000_000;
        assert_eq!(m.validate(), Err(Error::Exhausted));
        m = manifest();
        m.other_protected_pool_bytes = 8 * 1024 * 1024 - 4096;
        assert_eq!(m.validate(), Err(Error::Exhausted));
        m = manifest();
        m.members[1].control_ns_per_100ms = 8_000_001;
        assert_eq!(m.validate(), Err(Error::Denied));
        m = manifest();
        m.online_mask = 0b0111;
        assert_eq!(m.validate(), Err(Error::Denied));
    }
    #[test]
    fn actual_holder_aux_matrix_keeps_brains_out_of_privileged_operations() {
        use AuxOperation::*;
        let m = manifest();
        let cases = [
            (AuditRead, Role::Supervisor),
            (AuditAck, Role::Supervisor),
            (ModelPromote, Role::ModelManager),
            (ModelRollback, Role::ModelManager),
            (
                EpochAllocate {
                    target: Role::Publisher,
                },
                Role::Supervisor,
            ),
            (
                TrialInstantiate { template_domain: 1 },
                Role::DeterministicController,
            ),
            (
                TrialInstantiate {
                    template_domain: 15,
                },
                Role::ModelManager,
            ),
            (ValidationRegister, Role::Validator),
            (CandidateSubmit, Role::Learner),
            (DecisionRead, Role::Publisher),
            (AdviceDisposition, Role::DeterministicController),
        ];
        for (op, owner) in cases {
            for member in m.members {
                assert_eq!(
                    m.check_aux(member.actor, member.endpoint_id, 0, op).is_ok(),
                    member.role == owner,
                    "{:?} {:?}",
                    member.role,
                    op
                );
                assert_eq!(
                    m.check_aux(member.actor, member.endpoint_id, 1, op),
                    Err(Error::Denied)
                );
                assert_eq!(
                    m.check_aux(
                        Identity {
                            id: member.actor.id,
                            generation: 2
                        },
                        member.endpoint_id,
                        0,
                        op
                    ),
                    Err(Error::Denied)
                );
            }
        }
        let s = m.members[7];
        assert_eq!(
            m.check_aux(
                s.actor,
                s.endpoint_id,
                0,
                EpochAllocate {
                    target: Role::Supervisor
                }
            ),
            Err(Error::Denied)
        );
        let ops = m.members[0];
        let controller = m.members[2];
        assert_eq!(
            m.check_aux(ops.actor, controller.endpoint_id, 0, AdviceDisposition),
            Err(Error::Denied)
        );
        assert_eq!(
            m.check_aux(ops.actor, ops.endpoint_id, 0, Ack),
            Err(Error::Denied)
        );
    }

    #[test]
    fn mandatory_snapshot_views_are_not_interchangeable() {
        let m = manifest();
        for (view, role) in [
            (SnapshotView::Operations, Role::Operations),
            (SnapshotView::RedactedSecurity, Role::Security),
            (
                SnapshotView::ControllerRawEvidence,
                Role::DeterministicController,
            ),
        ] {
            for member in m.members {
                assert_eq!(
                    m.check_snapshot_view(member.actor, member.endpoint_id, 0, view)
                        .is_ok(),
                    member.role == role
                );
            }
        }
        let v = m.members[4];
        assert_eq!(
            m.check_snapshot_view(v.actor, v.endpoint_id, 0, SnapshotView::RedactedValidation),
            Err(Error::Denied)
        );
    }

    // LA-T01 candidate Linux lifecycle registration (owner side). CANDIDATE/
    // NOT_RUN: the proof is minted only by authenticating the frozen candidate,
    // native-only consumers fail closed, and default `new` stays native v3 only.
    #[cfg(feature = "v0302-candidate")]
    mod linux_candidate {
        use super::*;
        use crate::security::abi_bridge_matrix::AbiKind;
        use crate::security::syscall_binding::{
            LinuxPackageInput, RuntimeBundleCandidate, VerifiedLinuxRuntime,
        };
        use sha2::{Digest, Sha256};

        const MANIFEST: &[u8] = b"L1-runtime-bundle-candidate";
        const IMAGE: &[u8] = b"linux-image";
        const LOADER: &[u8] = b"linux-loader";
        const LIBC: &[u8] = b"linux-libc";

        fn digest(bytes: &[u8]) -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(bytes);
            h.finalize().into()
        }

        fn proof() -> VerifiedLinuxRuntime {
            let frozen = RuntimeBundleCandidate {
                manifest_digest: digest(MANIFEST),
                loader_digest: digest(LOADER),
                libc_digest: digest(LIBC),
                image_digest: digest(IMAGE),
            };
            let input = LinuxPackageInput {
                manifest_bytes: MANIFEST,
                image_bytes: IMAGE,
                loader_bytes: LOADER,
                libc_bytes: LIBC,
            };
            VerifiedLinuxRuntime::verify(&frozen, &input).unwrap()
        }

        fn lifecycle_member() -> NativeRole {
            let mut member = manifest().members[0];
            member.actor.id = u64::from(member.role.id());
            member.actor.generation = 19;
            member.caps = 0;
            member.endpoint_id = 0;
            member
        }

        #[test]
        fn linux_candidate_binds_live_holder_and_native_consumers_fail_closed() {
            let member = lifecycle_member();
            let binding = LifecycleBinding::linux_candidate(member, 0xa0, &proof()).unwrap();
            let captured = member.ttbr0_root | (0xa0u64 << 48);
            let typed = binding.authenticate_binding(member, captured, 0).unwrap();
            assert_eq!(typed.abi_kind(), AbiKind::LinuxAarch64);
            assert_eq!(typed.native_version(), None);
            // Native-only consumers fail closed: authenticate() returns None.
            assert_eq!(binding.authenticate(member, captured, 0), None);
            // CPU placement / stale generation / altered record cannot authenticate.
            assert_eq!(binding.authenticate_binding(member, captured, 1), None);
            assert_eq!(
                binding.authenticate_binding(member, captured ^ (1 << 48), 0),
                None
            );
            assert_eq!(
                binding.authenticate_binding(member, captured ^ 4096, 0),
                None
            );
            let mut stale = member;
            stale.actor.generation -= 1;
            assert_eq!(binding.authenticate_binding(stale, captured, 0), None);
            let mut altered = member;
            altered.caps = SNAPSHOT;
            assert_eq!(binding.authenticate_binding(altered, captured, 0), None);
        }

        #[test]
        fn linux_candidate_registration_invariants_fail_closed() {
            let member = lifecycle_member();
            let proof = proof();
            assert!(LifecycleBinding::linux_candidate(member, 0, &proof).is_err());
            let mut service = member;
            service.caps = SNAPSHOT;
            assert!(LifecycleBinding::linux_candidate(service, 0xa0, &proof).is_err());
            let mut endpoint = member;
            endpoint.endpoint_id = 7;
            assert!(LifecycleBinding::linux_candidate(endpoint, 0xa0, &proof).is_err());
            let mut bad_root = member;
            bad_root.ttbr0_root = 0;
            assert!(LifecycleBinding::linux_candidate(bad_root, 0xa0, &proof).is_err());
            bad_root.ttbr0_root = member.ttbr0_root + 1;
            assert!(LifecycleBinding::linux_candidate(bad_root, 0xa0, &proof).is_err());
            let mut bad_cpu = member;
            bad_cpu.cpu_mask = 1 << 4;
            assert!(LifecycleBinding::linux_candidate(bad_cpu, 0xa0, &proof).is_err());
            let mut multi = member;
            multi.thread_count = 2;
            assert!(LifecycleBinding::linux_candidate(multi, 0xa0, &proof).is_err());
            // Default native admission still rejects a non-v3 ABI unchanged.
            assert!(LifecycleBinding::new(member, 0xa0, 2).is_err());
        }

        #[test]
        fn linux_candidate_membership_binding_authenticates_member_cpus() {
            let mut member = lifecycle_member();
            member.cpu_mask = 0b1100;
            let membership = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b1110).unwrap();
            let proof = proof();
            // D5: the default linux candidate uses the manifest's online
            // membership, so this 0b1100 member is admissible by default.
            let default = LifecycleBinding::linux_candidate(member, 0xa0, &proof).unwrap();
            let captured = member.ttbr0_root | (0xa0u64 << 48);
            assert_eq!(
                default
                    .authenticate_binding(member, captured, 3)
                    .unwrap()
                    .abi_kind(),
                AbiKind::LinuxAarch64
            );
            assert_eq!(default.authenticate_binding(member, captured, 1), None);
            let binding = LifecycleBinding::linux_candidate_with_control_membership(
                member, 0xa0, &proof, membership,
            )
            .unwrap();
            for cpu in [2usize, 3] {
                assert_eq!(
                    binding
                        .authenticate_binding(member, captured, cpu)
                        .unwrap()
                        .abi_kind(),
                    AbiKind::LinuxAarch64
                );
            }
            assert_eq!(binding.authenticate_binding(member, captured, 0), None);
            assert_eq!(binding.authenticate_binding(member, captured, 1), None);
            let narrow = ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b100).unwrap();
            assert!(
                LifecycleBinding::linux_candidate_with_control_membership(
                    member, 0xa0, &proof, narrow
                )
                .is_err()
            );
        }

        #[test]
        fn unbound_runtime_candidate_mints_no_proof_for_the_owner() {
            // The owner cannot obtain a proof from an UNBOUND candidate, so it
            // cannot reach the Linux constructor at all.
            let frozen = RuntimeBundleCandidate {
                manifest_digest: [0; 32],
                loader_digest: digest(LOADER),
                libc_digest: digest(LIBC),
                image_digest: digest(IMAGE),
            };
            let input = LinuxPackageInput {
                manifest_bytes: MANIFEST,
                image_bytes: IMAGE,
                loader_bytes: LOADER,
                libc_bytes: LIBC,
            };
            assert!(VerifiedLinuxRuntime::verify(&frozen, &input).is_err());
        }
    }
}
