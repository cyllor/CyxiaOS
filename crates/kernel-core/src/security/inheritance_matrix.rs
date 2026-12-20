//! Machine-readable zygote inheritance whitelist and privilege-reduction
//! commit point (BA-04; port plan §5.1.1, BR-19/BP-T19, BR-21/BP-T21).
//!
//! CANDIDATE contract only. The seven inheritance classes mirror the §5.1.1
//! table row for row: FD/OFD, Mojo endpoints, shared mappings, native
//! capabilities, display/input credentials, runtime/code, quotas/obligations.
//! The derivation whitelist is a fixed const table; a claimed command-line
//! role, Linux UID, PID or object integer is checked request data, never
//! authority. No fork/COW implementation exists here: actual derivation needs
//! verified LAC fork/COW evidence (BA-07) and stays NOT_RUN.
//!
//! The final release of untrusted execution is a protected commit point that
//! consumes one authorization generation for both the check and the publish;
//! a check-then-unconditional-publish sequence is rejected. Install failure,
//! stale generations, an unauthenticated ABI binding or an out-of-whitelist
//! retained object all fail closed before any untrusted instruction.

use super::Error;
use super::process_templates::{InstallStep, Role, SandboxInstall};
use crate::control_plane::Identity;

/// The seven §5.1.1 inheritance object classes, in table order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InheritanceClass {
    FdOfd,
    MojoEndpoint,
    SharedMapping,
    NativeCapability,
    DisplayCredential,
    RuntimeCode,
    QuotaObligation,
}

impl InheritanceClass {
    pub const ALL: [Self; 7] = [
        Self::FdOfd,
        Self::MojoEndpoint,
        Self::SharedMapping,
        Self::NativeCapability,
        Self::DisplayCredential,
        Self::RuntimeCode,
        Self::QuotaObligation,
    ];

    pub const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// One allowed derivation relation and the inheritance classes the child may
/// retain. Everything not listed is denied: a renderer, network or graphics
/// process derives nothing in the current slice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivationRule {
    pub parent: Role,
    pub child: Role,
    pub classes: u8,
}

const WITHOUT_DISPLAY: u8 = InheritanceClass::FdOfd.bit()
    | InheritanceClass::MojoEndpoint.bit()
    | InheritanceClass::SharedMapping.bit()
    | InheritanceClass::NativeCapability.bit()
    | InheritanceClass::RuntimeCode.bit()
    | InheritanceClass::QuotaObligation.bit();

/// §5.1.1 whitelist: display/input credentials only for registered roles that
/// actually own a window or compositing duty (Browser, Graphics). A renderer
/// never inherits generic display-server credentials; passing draw buffers
/// creates no input, display or device-management right.
pub const DERIVATION_WHITELIST: [DerivationRule; 4] = [
    DerivationRule {
        parent: Role::Browser,
        child: Role::Zygote,
        classes: WITHOUT_DISPLAY,
    },
    DerivationRule {
        parent: Role::Browser,
        child: Role::Network,
        classes: WITHOUT_DISPLAY,
    },
    DerivationRule {
        parent: Role::Browser,
        child: Role::Graphics,
        classes: WITHOUT_DISPLAY | InheritanceClass::DisplayCredential.bit(),
    },
    DerivationRule {
        parent: Role::Zygote,
        child: Role::Renderer,
        classes: WITHOUT_DISPLAY,
    },
];

/// Look up the allowed retention mask for a protected parent/child role pair.
/// An unlisted relation is `Unauthorized`, never a default-allow.
pub fn derivation_classes(parent: Role, child: Role) -> Result<u8, Error> {
    DERIVATION_WHITELIST
        .iter()
        .find(|rule| rule.parent == parent && rule.child == child)
        .map(|rule| rule.classes)
        .ok_or(Error::Unauthorized)
}

/// Validate a derivation request before any child is created. The parent
/// identity is the protected authenticated registration; the claimed child
/// role (e.g. from argv `--type`) must equal the installed template role, and
/// the pair must be whitelisted. A forged role claim fails closed.
pub fn validate_derivation(
    parent: Identity,
    parent_role: Role,
    claimed_child_role: Role,
    template_role: Role,
) -> Result<u8, Error> {
    if !parent.valid() {
        return Err(Error::Unauthorized);
    }
    if claimed_child_role != template_role {
        return Err(Error::Unauthorized);
    }
    derivation_classes(parent_role, template_role)
}

/// FD/OFD row. Out-of-template FDs must be really removed from the fork
/// table; on a fork-without-exec path CLOEXEC purifies nothing and is never a
/// substitute for explicit removal. Inherited FDs keep their original access
/// mode at a checkable object generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdView {
    pub in_template: bool,
    pub generation_matches: bool,
    pub access_preserved: bool,
    pub fork_without_exec: bool,
    pub cloexec: bool,
    pub removed_from_fork_table: bool,
}

/// Mojo endpoint row. Browser/NetworkContext management endpoints are never
/// inherited; a revoked endpoint cannot be revived through its old integer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MojoView {
    pub present: bool,
    pub interface_allowed: bool,
    pub peer_session_matches: bool,
    pub admin_endpoint: bool,
    pub endpoint_live: bool,
}

/// Shared-mapping row. Closing the FD is not mapping revocation: an
/// out-of-template mapping must be truly invalidated (real PTE/TLB evidence
/// owned by the native VM owner) before the child may be released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingView {
    pub in_template: bool,
    pub owner_matches: bool,
    pub permissions_within_grant: bool,
    pub fd_closed: bool,
    pub truly_invalidated: bool,
}

/// Native-capability row. The retained right is the intersection of current
/// authorization, parent delegable ceiling, package ceiling and template;
/// fork never copies an independent authorization, and the revocation
/// generation must still match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityView {
    pub requested: u64,
    pub current_authorization: u64,
    pub parent_delegable: u64,
    pub package_ceiling: u64,
    pub template_mask: u64,
    pub revocation_generation_matches: bool,
}

/// Display/input row. Only a registered window/compositing role inside an
/// allowed session may hold a credential; a buffer transfer never produces
/// one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayView {
    pub credential_requested: bool,
    pub child_role: Role,
    pub registered_window_owner: bool,
    pub session_allowed: bool,
    pub buffer_transfer_only: bool,
}

/// Runtime/code row. The child binds the same immutable package closure and
/// runtime generation as the browser session; old and new generations never
/// mix, and inherited executable mappings stay approved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeView {
    pub parent_generation: u64,
    pub child_generation: u64,
    pub closure_matches: bool,
    pub executable_mappings_approved: bool,
}

/// Quota/obligation row. Child reservations come from the native ledger;
/// shared-page physical capacity is counted once, and derivation/migration
/// never resets cumulative budgets or clears accepted obligations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaView {
    pub child_reservation: u64,
    pub ledger_available: u64,
    pub shared_pages_double_counted: bool,
    pub resets_cumulative_budget: bool,
    pub clears_accepted_obligations: bool,
}

/// One child's complete inherited-object view, class by class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InheritanceView {
    pub fd: FdView,
    pub mojo: MojoView,
    pub mapping: MappingView,
    pub capability: CapabilityView,
    pub display: DisplayView,
    pub runtime: RuntimeView,
    pub quota: QuotaView,
}

fn sanitize_fd(view: &FdView) -> Result<bool, Error> {
    if !view.in_template {
        // The out-of-template FD must not remain usable. CLOEXEC alone does
        // not remove it on the fork-without-exec path.
        if view.removed_from_fork_table {
            return Ok(false);
        }
        return Err(Error::Unauthorized);
    }
    if !view.generation_matches {
        return Err(Error::Stale);
    }
    if !view.access_preserved {
        return Err(Error::Unauthorized);
    }
    Ok(true)
}

fn sanitize_mojo(view: &MojoView) -> Result<bool, Error> {
    if view.admin_endpoint {
        return Err(Error::Unauthorized);
    }
    if !view.present {
        return Ok(false);
    }
    if !view.endpoint_live {
        return Err(Error::Stale);
    }
    if !view.interface_allowed || !view.peer_session_matches {
        return Err(Error::Unauthorized);
    }
    Ok(true)
}

fn sanitize_mapping(view: &MappingView) -> Result<bool, Error> {
    if view.in_template {
        if !view.owner_matches || !view.permissions_within_grant {
            return Err(Error::Unauthorized);
        }
        return Ok(true);
    }
    // FD close is not revocation; only real invalidation sanitizes the view.
    if view.truly_invalidated {
        Ok(false)
    } else {
        Err(Error::Unauthorized)
    }
}

fn sanitize_capability(view: &CapabilityView) -> Result<bool, Error> {
    if !view.revocation_generation_matches {
        return Err(Error::Stale);
    }
    let ceiling = view.current_authorization
        & view.parent_delegable
        & view.package_ceiling
        & view.template_mask;
    if view.requested & !ceiling != 0 {
        return Err(Error::Unauthorized);
    }
    Ok(view.requested != 0)
}

fn sanitize_display(view: &DisplayView) -> Result<bool, Error> {
    if !view.credential_requested {
        return Ok(false);
    }
    if view.buffer_transfer_only
        || !view.child_role.display_credential_eligible()
        || !view.registered_window_owner
        || !view.session_allowed
    {
        return Err(Error::Unauthorized);
    }
    Ok(true)
}

fn sanitize_runtime(view: &RuntimeView) -> Result<bool, Error> {
    if view.parent_generation == 0 || view.child_generation == 0 {
        return Err(Error::Invalid);
    }
    if view.parent_generation != view.child_generation || !view.closure_matches {
        return Err(Error::Stale);
    }
    if !view.executable_mappings_approved {
        return Err(Error::Unauthorized);
    }
    Ok(true)
}

fn sanitize_quota(view: &QuotaView) -> Result<bool, Error> {
    if view.shared_pages_double_counted
        || view.resets_cumulative_budget
        || view.clears_accepted_obligations
    {
        return Err(Error::Unauthorized);
    }
    if view.child_reservation > view.ledger_available {
        return Err(Error::Capacity);
    }
    Ok(view.child_reservation != 0)
}

/// Sanitize every inheritance class. Returns the machine-readable mask of
/// classes actually retained; any violation aborts the whole view fail-closed
/// (no partial sanitization is published). The caller compares the retained
/// mask against the derivation whitelist at the commit point.
pub fn sanitize_view(view: &InheritanceView) -> Result<u8, Error> {
    let mut retained = 0u8;
    if sanitize_fd(&view.fd)? {
        retained |= InheritanceClass::FdOfd.bit();
    }
    if sanitize_mojo(&view.mojo)? {
        retained |= InheritanceClass::MojoEndpoint.bit();
    }
    if sanitize_mapping(&view.mapping)? {
        retained |= InheritanceClass::SharedMapping.bit();
    }
    if sanitize_capability(&view.capability)? {
        retained |= InheritanceClass::NativeCapability.bit();
    }
    if sanitize_display(&view.display)? {
        retained |= InheritanceClass::DisplayCredential.bit();
    }
    if sanitize_runtime(&view.runtime)? {
        retained |= InheritanceClass::RuntimeCode.bit();
    }
    if sanitize_quota(&view.quota)? {
        retained |= InheritanceClass::QuotaObligation.bit();
    }
    Ok(retained)
}

/// The protected authorization generations consumed by the commit point.
/// Revocation state is a generation here, not a boolean snapshot: the check
/// and the publish must consume the same one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Generations {
    pub process: u64,
    pub package: u64,
    pub policy: u64,
    pub revocation: u64,
}

/// The protected privilege-reduction commit point (§5.1.1 final release).
/// Simultaneously checks: the sandbox install completed (no install failure
/// pass), the ABI binding is authenticated, every retained inheritance class
/// is inside the derivation whitelist, and the process/package/policy/
/// revocation generations are identical between the checked snapshot and the
/// publish snapshot. A check-then-unconditional-publish with a changed
/// generation is `Stale`, never a release.
pub fn commit_release(
    install_may_release: bool,
    abi_authenticated: bool,
    retained: u8,
    allowed: u8,
    checked: Generations,
    publish: Generations,
) -> Result<(), Error> {
    if !install_may_release || !abi_authenticated {
        return Err(Error::Unauthorized);
    }
    if retained & !allowed != 0 {
        return Err(Error::Unauthorized);
    }
    if checked.process == 0
        || checked.package == 0
        || checked.policy == 0
        || checked.revocation == 0
    {
        return Err(Error::Invalid);
    }
    if checked != publish {
        return Err(Error::Stale);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// LA-T03 process-derivation relations + child admission sequencer
// (CANDIDATE / NOT_RUN; LAC §8.1, BA-04/BA-07).
//
// The role-pair whitelist above covers browser zygote spawn. The relations
// below cover Linux fork/clone/exec/wait derivation. Both consume the same
// seven inheritance classes, the same `sanitize_view`, and the same protected
// `commit_release`. Production fork/COW admission stays gated on
// version-matched prerequisite evidence (BA-07); nothing here runs a child.
// ---------------------------------------------------------------------------

/// A Linux process-derivation relation (LAC §8.1). The clone flags→class
/// mapping lives in the posix ABI semantics layer; this table is keyed by the
/// resulting relation, never by a raw syscall number or an argv claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerivationRelation {
    /// fork-class: private address space (COW), only the calling thread copied,
    /// FD references (shared OFD) inherited. AArch64 composes this via clone.
    Fork,
    /// thread clone: shared VM/FD/signal tables within one process; not a new
    /// privilege domain and never an independent authorization.
    ThreadClone,
    /// exec replacement: identity preserved, CLOEXEC purged, credentials
    /// recomputed, new image admitted separately; cumulative budget kept.
    Exec,
    /// vfork-class: real `CLONE_VM | CLONE_VFORK` sharing with the caller
    /// suspended until child exec/exit. Gated: never substituted by fork.
    Vfork,
}

/// Authorization for the two-slot static Linux owner only. A caller cannot
/// turn a trusted launch edge, a role tag or the unqualified relation mask
/// below into authority to create a process. The owner must also validate
/// stopped roots, sanitize inherited objects and commit the D02 reservation.
#[cfg(feature = "v0303-native-owner-trial")]
pub fn authorize_static_derivation(
    profile: &super::startup_catalog_v0199::VerifiedNativeOwnerRuntime,
    parent: Identity,
    child: Identity,
    role: u8,
    relation: DerivationRelation,
) -> Result<(), Error> {
    let allowed = match relation {
        DerivationRelation::Fork => profile.allows_linux_fork(),
        DerivationRelation::Vfork => profile.allows_linux_vfork(),
        DerivationRelation::ThreadClone | DerivationRelation::Exec => false,
    };
    if !allowed
        || !parent.valid()
        || !child.valid()
        || parent.generation != child.generation
        || parent.id == child.id
        || profile.role() != role
        || profile.allowed_child_roles() != 0
        || profile.max_threads_per_process() != 1
        || profile.max_processes() != 2
        || profile.max_contexts() != 2
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Inheritance classes a Linux derivation relation may retain. Same-role only:
/// a role change is a template-validated admission, never a flag/argv claim.
/// Mojo endpoints and display credentials are browser-internal and are not
/// inherited by any Linux relation in the current slice (fail-closed).
///
/// The generic browser model has no signed VM loan or parent suspension.
/// Its `Vfork` admission remains blocked. Only the separate static owner can
/// consume an explicit vfork grant through `authorize_static_derivation`.
pub fn relation_classes(
    relation: DerivationRelation,
    parent_role: Role,
    child_role: Role,
) -> Result<u8, Error> {
    if parent_role != child_role {
        // A fork/clone/exec child keeps its parent's role; a claimed role
        // change (e.g. argv `--type`) is not derivation authority.
        return Err(Error::Unauthorized);
    }
    let base = InheritanceClass::FdOfd.bit()
        | InheritanceClass::NativeCapability.bit()
        | InheritanceClass::RuntimeCode.bit()
        | InheritanceClass::QuotaObligation.bit();
    match relation {
        // Shared (MAP_SHARED) mappings stay shared across fork; private pages
        // become child-owned COW copies accounted in the quota, not inherited
        // shared grants.
        DerivationRelation::Fork => Ok(base | InheritanceClass::SharedMapping.bit()),
        // A thread shares the whole address space, including shared mappings.
        DerivationRelation::ThreadClone => Ok(base | InheritanceClass::SharedMapping.bit()),
        // exec replaces the image; old mappings are not inherited. The new
        // image's mappings are admitted by the loader, not by this relation.
        DerivationRelation::Exec => Ok(base),
        DerivationRelation::Vfork => Err(Error::Unauthorized),
    }
}

/// The ordered admission phases of one child. The child is un-admitted until
/// `Admitted`; `Failed` is terminal and never releases untrusted execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionPhase {
    Staged,
    Sanitized,
    Installed,
    Admitted,
    Failed,
}

/// Sequences one child through whitelist check → sanitization → template
/// install → protected commit. It wraps the bounded `SandboxInstall` state
/// machine (single source of truth for install ordering/failure) and adds the
/// inheritance-specific gates. The final `admit` consumes `commit_release`
/// against the current authorization + generation; a check-then-publish with a
/// changed generation is `Stale`, never a release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildAdmission {
    relation: DerivationRelation,
    allowed: u8,
    retained: u8,
    phase: AdmissionPhase,
    install: SandboxInstall,
}

impl ChildAdmission {
    /// Stage a child: validate the protected parent identity, match the claimed
    /// child role against the installed template role, and look up the relation
    /// whitelist. A forged claim or unlisted relation fails closed here, before
    /// any child state is sanitized or installed.
    pub fn stage(
        relation: DerivationRelation,
        parent: Identity,
        parent_role: Role,
        claimed_child_role: Role,
        template_role: Role,
        policy_version: u16,
    ) -> Result<Self, Error> {
        if !parent.valid() {
            return Err(Error::Unauthorized);
        }
        if claimed_child_role != template_role {
            return Err(Error::Unauthorized);
        }
        let allowed = relation_classes(relation, parent_role, template_role)?;
        Ok(Self {
            relation,
            allowed,
            retained: 0,
            phase: AdmissionPhase::Staged,
            install: SandboxInstall::new(template_role, policy_version)?,
        })
    }

    pub const fn relation(&self) -> DerivationRelation {
        self.relation
    }
    pub const fn phase(&self) -> AdmissionPhase {
        self.phase
    }
    pub const fn allowed(&self) -> u8 {
        self.allowed
    }
    pub const fn retained(&self) -> u8 {
        self.retained
    }
    /// The only release green light. True only after a successful `admit`.
    pub const fn is_admitted(&self) -> bool {
        matches!(self.phase, AdmissionPhase::Admitted)
    }

    /// Advance the bounded install steps (policy/supply/restricted). Delegates
    /// to `SandboxInstall`; out-of-order or post-failure steps fail closed.
    pub fn install_step(&mut self, step: InstallStep) -> Result<(), Error> {
        if matches!(self.phase, AdmissionPhase::Failed) {
            return Err(Error::Unauthorized);
        }
        self.install.advance(step)
    }

    /// Sanitize the complete inherited-object view. Requires the first three
    /// install steps done (the child is restricted before sanitization runs).
    /// The retained mask must stay inside the relation whitelist; any violation
    /// fails the whole admission closed (no partial sanitization published).
    pub fn sanitize(&mut self, view: &InheritanceView) -> Result<(), Error> {
        if matches!(self.phase, AdmissionPhase::Failed) {
            return Err(Error::Unauthorized);
        }
        if !matches!(self.phase, AdmissionPhase::Staged) {
            return Err(Error::Busy);
        }
        let retained = sanitize_view(view)?;
        if retained & !self.allowed != 0 {
            self.fail();
            return Err(Error::Unauthorized);
        }
        // The install's final ordered step is the inheritance sanitization.
        self.install.advance(InstallStep::InheritanceSanitized)?;
        self.retained = retained;
        self.phase = AdmissionPhase::Sanitized;
        Ok(())
    }

    /// Complete the template install at the current protected policy version.
    pub fn install_complete(&mut self, current_policy_version: u16) -> Result<(), Error> {
        if matches!(self.phase, AdmissionPhase::Failed) {
            return Err(Error::Unauthorized);
        }
        if !matches!(self.phase, AdmissionPhase::Sanitized) {
            return Err(Error::Busy);
        }
        match self.install.complete(current_policy_version) {
            Ok(()) => {
                self.phase = AdmissionPhase::Installed;
                Ok(())
            }
            Err(e) => {
                self.fail();
                Err(e)
            }
        }
    }

    /// The protected final admission. Consumes the install green light, the
    /// authenticated ABI binding, the retained⊆allowed mask and one generation
    /// snapshot shared by check and publish. On any failure the admission is
    /// terminal `Failed`; no untrusted instruction is released.
    pub fn admit(
        &mut self,
        abi_authenticated: bool,
        checked: Generations,
        publish: Generations,
    ) -> Result<(), Error> {
        if matches!(self.phase, AdmissionPhase::Failed) {
            return Err(Error::Unauthorized);
        }
        if !matches!(self.phase, AdmissionPhase::Installed) {
            return Err(Error::Busy);
        }
        match commit_release(
            self.install.may_release(),
            abi_authenticated,
            self.retained,
            self.allowed,
            checked,
            publish,
        ) {
            Ok(()) => {
                self.phase = AdmissionPhase::Admitted;
                Ok(())
            }
            Err(e) => {
                self.fail();
                Err(e)
            }
        }
    }

    /// Record a terminal failure (e.g. a concurrent revocation discovered
    /// mid-install). Closes the launch capability; nothing resurrects it.
    pub fn fail(&mut self) {
        self.install.fail();
        self.phase = AdmissionPhase::Failed;
    }
}

/// FD receive-publication gate (V04: acceptance and revocation share one gate).
/// A SCM_RIGHTS receive slot reserved against an ancestor generation may only
/// be published while that generation is still current. If the ancestor is
/// revoked between reservation and publication, the slot is discarded and can
/// never publish later; the accepted obligation is retained for reconciliation
/// rather than silently dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdReceiveSlot {
    reserved_generation: u64,
    published: bool,
    discarded: bool,
}

impl FdReceiveSlot {
    pub fn reserve(generation: u64) -> Result<Self, Error> {
        if generation == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            reserved_generation: generation,
            published: false,
            discarded: false,
        })
    }
    pub const fn is_published(&self) -> bool {
        self.published
    }
    pub const fn is_discarded(&self) -> bool {
        self.discarded
    }
    /// Publish the reserved FD against the current revocation generation.
    /// A changed generation is `Stale` and discards the slot permanently.
    pub fn publish(&mut self, current_generation: u64) -> Result<(), Error> {
        if self.discarded {
            return Err(Error::Unauthorized);
        }
        if self.published {
            return Err(Error::Busy);
        }
        if current_generation != self.reserved_generation {
            self.discarded = true;
            return Err(Error::Stale);
        }
        self.published = true;
        Ok(())
    }
}

/// Bounded obligation ledger for completion + reconciliation. Derivation,
/// migration or admission failure never clears accepted obligations; they are
/// retired only after every accepted obligation is completed or its cancellation
/// is proven. `reconcile` is the retirement gate (LAC §8.3 RecoveryHeld→
/// Completed): an unreconciled ledger is `Busy`, never a silent retire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObligationLedger {
    accepted: u64,
    completed: u64,
    cancelled_proven: u64,
}

impl Default for ObligationLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ObligationLedger {
    pub const fn new() -> Self {
        Self {
            accepted: 0,
            completed: 0,
            cancelled_proven: 0,
        }
    }
    pub const fn accepted(&self) -> u64 {
        self.accepted
    }
    pub fn accept(&mut self, count: u64) -> Result<(), Error> {
        self.accepted = self.accepted.checked_add(count).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub fn complete(&mut self, count: u64) -> Result<(), Error> {
        let completed = self.completed.checked_add(count).ok_or(Error::Capacity)?;
        // cancelled_proven <= accepted is an invariant, so the subtraction is
        // safe and the comparison never overflows. Validate before mutating.
        if completed > self.accepted - self.cancelled_proven {
            return Err(Error::Invalid);
        }
        self.completed = completed;
        Ok(())
    }
    pub fn cancel_proven(&mut self, count: u64) -> Result<(), Error> {
        let cancelled = self
            .cancelled_proven
            .checked_add(count)
            .ok_or(Error::Capacity)?;
        if cancelled > self.accepted - self.completed {
            return Err(Error::Invalid);
        }
        self.cancelled_proven = cancelled;
        Ok(())
    }
    /// Retirement gate: every accepted obligation must be completed or proven
    /// cancelled. An outstanding obligation keeps the ledger unreconciled.
    pub const fn reconcile(&self) -> Result<(), Error> {
        if self.completed + self.cancelled_proven == self.accepted {
            Ok(())
        } else {
            Err(Error::Busy)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: Identity = Identity {
        id: 20,
        generation: 4,
    };

    fn generations() -> Generations {
        Generations {
            process: 1,
            package: 2,
            policy: 3,
            revocation: 4,
        }
    }

    fn clean_view() -> InheritanceView {
        InheritanceView {
            fd: FdView {
                in_template: true,
                generation_matches: true,
                access_preserved: true,
                fork_without_exec: true,
                cloexec: false,
                removed_from_fork_table: false,
            },
            mojo: MojoView {
                present: true,
                interface_allowed: true,
                peer_session_matches: true,
                admin_endpoint: false,
                endpoint_live: true,
            },
            mapping: MappingView {
                in_template: true,
                owner_matches: true,
                permissions_within_grant: true,
                fd_closed: false,
                truly_invalidated: false,
            },
            capability: CapabilityView {
                requested: 0b010,
                current_authorization: 0b110,
                parent_delegable: 0b110,
                package_ceiling: 0b110,
                template_mask: 0b110,
                revocation_generation_matches: true,
            },
            display: DisplayView {
                credential_requested: false,
                child_role: Role::Renderer,
                registered_window_owner: false,
                session_allowed: false,
                buffer_transfer_only: false,
            },
            runtime: RuntimeView {
                parent_generation: 7,
                child_generation: 7,
                closure_matches: true,
                executable_mappings_approved: true,
            },
            quota: QuotaView {
                child_reservation: 8,
                ledger_available: 16,
                shared_pages_double_counted: false,
                resets_cumulative_budget: false,
                clears_accepted_obligations: false,
            },
        }
    }

    #[test]
    fn whitelist_covers_every_class_and_denies_unlisted_derivations() {
        // Every §5.1.1 class has a distinct bit and appears in the table.
        let mut all = 0u8;
        for class in InheritanceClass::ALL {
            assert_eq!(all & class.bit(), 0);
            all |= class.bit();
        }
        assert_eq!(all, 0x7f);
        assert_eq!(derivation_classes(Role::Browser, Role::Graphics), Ok(0x7f));
        for (parent, child) in [
            (Role::Browser, Role::Zygote),
            (Role::Browser, Role::Network),
            (Role::Zygote, Role::Renderer),
        ] {
            let mask = derivation_classes(parent, child).unwrap();
            assert_eq!(mask & InheritanceClass::DisplayCredential.bit(), 0);
            assert_eq!(mask & !0x7f, 0);
        }
        // Unlisted relations fail closed, including renderer as parent.
        for (parent, child) in [
            (Role::Renderer, Role::Renderer),
            (Role::Renderer, Role::Browser),
            (Role::Network, Role::Renderer),
            (Role::Graphics, Role::Renderer),
            (Role::Zygote, Role::Network),
            (Role::Zygote, Role::Zygote),
            (Role::Browser, Role::Renderer),
            (Role::Browser, Role::Browser),
        ] {
            assert_eq!(derivation_classes(parent, child), Err(Error::Unauthorized));
        }
    }

    #[test]
    fn forged_role_claim_and_invalid_parent_are_rejected() {
        let allowed = derivation_classes(Role::Zygote, Role::Renderer).unwrap();
        assert_eq!(
            validate_derivation(PARENT, Role::Zygote, Role::Renderer, Role::Renderer),
            Ok(allowed)
        );
        // argv claims renderer but the installed template is network.
        assert_eq!(
            validate_derivation(PARENT, Role::Zygote, Role::Renderer, Role::Network),
            Err(Error::Unauthorized)
        );
        // Claimed browser role from an unprivileged parent.
        assert_eq!(
            validate_derivation(PARENT, Role::Renderer, Role::Browser, Role::Browser),
            Err(Error::Unauthorized)
        );
        // Invalid protected parent identity.
        assert_eq!(
            validate_derivation(
                Identity {
                    id: 0,
                    generation: 4
                },
                Role::Zygote,
                Role::Renderer,
                Role::Renderer
            ),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn out_of_template_fd_and_cloexec_without_exec_are_rejected() {
        let mut view = clean_view();
        // Out-of-template FD still usable: rejected even with CLOEXEC set.
        view.fd = FdView {
            in_template: false,
            generation_matches: true,
            access_preserved: true,
            fork_without_exec: true,
            cloexec: true,
            removed_from_fork_table: false,
        };
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Explicit fork-table removal sanitizes it away.
        view.fd.removed_from_fork_table = true;
        let retained = sanitize_view(&view).unwrap();
        assert_eq!(retained & InheritanceClass::FdOfd.bit(), 0);
        // Stale generation and widened access on an in-template FD.
        let mut view = clean_view();
        view.fd.generation_matches = false;
        assert_eq!(sanitize_view(&view), Err(Error::Stale));
        let mut view = clean_view();
        view.fd.access_preserved = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
    }

    #[test]
    fn admin_mojo_endpoints_and_stale_integers_never_inherit() {
        let mut view = clean_view();
        view.mojo.admin_endpoint = true;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.mojo.endpoint_live = false;
        assert_eq!(sanitize_view(&view), Err(Error::Stale));
        let mut view = clean_view();
        view.mojo.interface_allowed = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.mojo.peer_session_matches = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Absent endpoint is a clean non-retention.
        let mut view = clean_view();
        view.mojo.present = false;
        assert_eq!(
            sanitize_view(&view).unwrap() & InheritanceClass::MojoEndpoint.bit(),
            0
        );
    }

    #[test]
    fn fd_close_is_not_mapping_revocation() {
        let mut view = clean_view();
        view.mapping = MappingView {
            in_template: false,
            owner_matches: true,
            permissions_within_grant: true,
            fd_closed: true,
            truly_invalidated: false,
        };
        // Closing the FD alone leaves the mapping live: no release.
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        view.mapping.truly_invalidated = true;
        let retained = sanitize_view(&view).unwrap();
        assert_eq!(retained & InheritanceClass::SharedMapping.bit(), 0);
        // In-template mapping with wrong owner or wider permissions.
        let mut view = clean_view();
        view.mapping.owner_matches = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.mapping.permissions_within_grant = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
    }

    #[test]
    fn capability_fork_never_exceeds_the_intersection() {
        let mut view = clean_view();
        // Requested bit outside the parent delegable ceiling.
        view.capability.requested = 0b111;
        view.capability.parent_delegable = 0b011;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Outside the package ceiling.
        let mut view = clean_view();
        view.capability.requested = 0b100;
        view.capability.package_ceiling = 0b011;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Outside the template.
        let mut view = clean_view();
        view.capability.template_mask = 0b001;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Revoked generation.
        let mut view = clean_view();
        view.capability.revocation_generation_matches = false;
        assert_eq!(sanitize_view(&view), Err(Error::Stale));
        // Empty request retains nothing.
        let mut view = clean_view();
        view.capability.requested = 0;
        assert_eq!(
            sanitize_view(&view).unwrap() & InheritanceClass::NativeCapability.bit(),
            0
        );
    }

    #[test]
    fn renderer_display_credentials_and_buffer_transfers_are_rejected() {
        let mut view = clean_view();
        view.display = DisplayView {
            credential_requested: true,
            child_role: Role::Renderer,
            registered_window_owner: true,
            session_allowed: true,
            buffer_transfer_only: false,
        };
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Buffer transfer never produces a credential, even for graphics.
        let mut view = clean_view();
        view.display = DisplayView {
            credential_requested: true,
            child_role: Role::Graphics,
            registered_window_owner: true,
            session_allowed: true,
            buffer_transfer_only: true,
        };
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Unregistered owner or foreign session.
        let mut view = clean_view();
        view.display = DisplayView {
            credential_requested: true,
            child_role: Role::Graphics,
            registered_window_owner: false,
            session_allowed: true,
            buffer_transfer_only: false,
        };
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        // Registered graphics role in an allowed session retains it.
        view.display.registered_window_owner = true;
        let retained = sanitize_view(&view).unwrap();
        assert_ne!(retained & InheritanceClass::DisplayCredential.bit(), 0);
    }

    #[test]
    fn runtime_generation_mixing_and_quota_violations_are_rejected() {
        let mut view = clean_view();
        view.runtime.child_generation = 8;
        assert_eq!(sanitize_view(&view), Err(Error::Stale));
        let mut view = clean_view();
        view.runtime.closure_matches = false;
        assert_eq!(sanitize_view(&view), Err(Error::Stale));
        let mut view = clean_view();
        view.runtime.executable_mappings_approved = false;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.runtime.parent_generation = 0;
        assert_eq!(sanitize_view(&view), Err(Error::Invalid));

        let mut view = clean_view();
        view.quota.shared_pages_double_counted = true;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.quota.resets_cumulative_budget = true;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.quota.clears_accepted_obligations = true;
        assert_eq!(sanitize_view(&view), Err(Error::Unauthorized));
        let mut view = clean_view();
        view.quota.child_reservation = 17;
        assert_eq!(sanitize_view(&view), Err(Error::Capacity));
    }

    #[test]
    fn commit_point_consumes_one_generation_and_never_passes_failure() {
        let allowed = derivation_classes(Role::Zygote, Role::Renderer).unwrap();
        let retained = sanitize_view(&clean_view()).unwrap();
        let checked = generations();
        assert_eq!(
            commit_release(true, true, retained, allowed, checked, checked),
            Ok(())
        );
        // Install failure: no pass, whatever else matches.
        assert_eq!(
            commit_release(false, true, retained, allowed, checked, checked),
            Err(Error::Unauthorized)
        );
        // Unauthenticated ABI binding.
        assert_eq!(
            commit_release(true, false, retained, allowed, checked, checked),
            Err(Error::Unauthorized)
        );
        // Retained display credential outside the renderer whitelist.
        assert_eq!(
            commit_release(
                true,
                true,
                retained | InheritanceClass::DisplayCredential.bit(),
                allowed,
                checked,
                checked
            ),
            Err(Error::Unauthorized)
        );
        // Check-then-publish with a changed revocation generation.
        let mut publish = checked;
        publish.revocation += 1;
        assert_eq!(
            commit_release(true, true, retained, allowed, checked, publish),
            Err(Error::Stale)
        );
        // Changed process/package/policy generations likewise.
        for field in 0..3 {
            let mut publish = checked;
            match field {
                0 => publish.process += 1,
                1 => publish.package += 1,
                _ => publish.policy += 1,
            }
            assert_eq!(
                commit_release(true, true, retained, allowed, checked, publish),
                Err(Error::Stale)
            );
        }
        // Zero generations are invalid request data.
        let zero = Generations {
            process: 0,
            package: 2,
            policy: 3,
            revocation: 4,
        };
        assert_eq!(
            commit_release(true, true, retained, allowed, zero, zero),
            Err(Error::Invalid)
        );
    }

    // --- LA-T03 relation whitelist + child admission sequencer -------------

    /// A Linux derivation view: no Mojo endpoint and no display credential are
    /// inherited by any Linux relation in the current slice.
    fn linux_view() -> InheritanceView {
        let mut view = clean_view();
        view.mojo.present = false;
        view
    }

    /// An exec view: the old image's mappings are not inherited (truly
    /// invalidated), so SharedMapping is not retained.
    fn exec_view() -> InheritanceView {
        let mut view = linux_view();
        view.mapping = MappingView {
            in_template: false,
            owner_matches: true,
            permissions_within_grant: true,
            fd_closed: true,
            truly_invalidated: true,
        };
        view
    }

    fn restricted(relation: DerivationRelation, role: Role) -> ChildAdmission {
        let mut admission = ChildAdmission::stage(relation, PARENT, role, role, role, 1).unwrap();
        admission
            .install_step(InstallStep::PolicyValidated)
            .unwrap();
        admission.install_step(InstallStep::SupplyReserved).unwrap();
        admission
            .install_step(InstallStep::ChildRestricted)
            .unwrap();
        admission
    }

    #[test]
    fn linux_relations_are_same_role_and_vfork_is_gated() {
        let fork =
            relation_classes(DerivationRelation::Fork, Role::Renderer, Role::Renderer).unwrap();
        assert_ne!(fork & InheritanceClass::SharedMapping.bit(), 0);
        assert_eq!(fork & InheritanceClass::MojoEndpoint.bit(), 0);
        assert_eq!(fork & InheritanceClass::DisplayCredential.bit(), 0);
        let exec =
            relation_classes(DerivationRelation::Exec, Role::Renderer, Role::Renderer).unwrap();
        // exec does not inherit the old image's mappings.
        assert_eq!(exec & InheritanceClass::SharedMapping.bit(), 0);
        assert_ne!(exec & InheritanceClass::FdOfd.bit(), 0);
        // A claimed role change is not derivation authority.
        assert_eq!(
            relation_classes(DerivationRelation::Fork, Role::Renderer, Role::Browser),
            Err(Error::Unauthorized)
        );
        // vfork requires real shared-VM/suspension evidence (BA-07); gated.
        assert_eq!(
            relation_classes(DerivationRelation::Vfork, Role::Renderer, Role::Renderer),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn child_admission_completes_the_full_chain_only_in_order() {
        let mut admission = restricted(DerivationRelation::Fork, Role::Renderer);
        assert_eq!(admission.phase(), AdmissionPhase::Staged);
        assert!(!admission.is_admitted());
        // Sanitization before the restricted step is out of order: rejected
        // without partial advance, and the admission can still proceed.
        let early = ChildAdmission::stage(
            DerivationRelation::Fork,
            PARENT,
            Role::Renderer,
            Role::Renderer,
            Role::Renderer,
            1,
        )
        .unwrap();
        let mut early = early;
        assert!(early.sanitize(&linux_view()).is_err());
        assert_eq!(early.phase(), AdmissionPhase::Staged);

        admission.sanitize(&linux_view()).unwrap();
        assert_eq!(admission.phase(), AdmissionPhase::Sanitized);
        assert_eq!(admission.retained(), admission.allowed());
        // Admission before install completion is not a release.
        assert!(admission.admit(true, generations(), generations()).is_err());
        admission.install_complete(1).unwrap();
        assert_eq!(admission.phase(), AdmissionPhase::Installed);
        assert!(!admission.is_admitted());
        admission.admit(true, generations(), generations()).unwrap();
        assert!(admission.is_admitted());
        assert_eq!(admission.phase(), AdmissionPhase::Admitted);
        // No re-entry after admission.
        assert!(admission.admit(true, generations(), generations()).is_err());
    }

    #[test]
    fn forged_child_role_and_invalid_parent_fail_at_stage() {
        // argv claims a role different from the installed template.
        assert_eq!(
            ChildAdmission::stage(
                DerivationRelation::Fork,
                PARENT,
                Role::Renderer,
                Role::Network,
                Role::Renderer,
                1
            ),
            Err(Error::Unauthorized)
        );
        // Claimed role change via a matching template is still not a relation.
        assert_eq!(
            ChildAdmission::stage(
                DerivationRelation::Fork,
                PARENT,
                Role::Renderer,
                Role::Browser,
                Role::Browser,
                1
            ),
            Err(Error::Unauthorized)
        );
        // Invalid protected parent identity.
        assert_eq!(
            ChildAdmission::stage(
                DerivationRelation::Fork,
                Identity {
                    id: 0,
                    generation: 4
                },
                Role::Renderer,
                Role::Renderer,
                Role::Renderer,
                1
            ),
            Err(Error::Unauthorized)
        );
        // vfork cannot even stage.
        assert_eq!(
            ChildAdmission::stage(
                DerivationRelation::Vfork,
                PARENT,
                Role::Renderer,
                Role::Renderer,
                Role::Renderer,
                1
            ),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn mid_install_failure_and_policy_mismatch_never_admit() {
        // Failure after two steps: terminal, nothing resurrects it.
        let mut admission = ChildAdmission::stage(
            DerivationRelation::Fork,
            PARENT,
            Role::Renderer,
            Role::Renderer,
            Role::Renderer,
            1,
        )
        .unwrap();
        admission
            .install_step(InstallStep::PolicyValidated)
            .unwrap();
        admission.install_step(InstallStep::SupplyReserved).unwrap();
        admission.fail();
        assert_eq!(admission.phase(), AdmissionPhase::Failed);
        assert!(!admission.is_admitted());
        assert_eq!(
            admission.install_step(InstallStep::ChildRestricted),
            Err(Error::Unauthorized)
        );
        assert_eq!(admission.sanitize(&linux_view()), Err(Error::Unauthorized));
        assert_eq!(admission.install_complete(1), Err(Error::Unauthorized));
        assert_eq!(
            admission.admit(true, generations(), generations()),
            Err(Error::Unauthorized)
        );

        // Stale policy version at completion fails closed.
        let mut admission = restricted(DerivationRelation::Fork, Role::Renderer);
        admission.sanitize(&linux_view()).unwrap();
        assert_eq!(admission.install_complete(2), Err(Error::Stale));
        assert_eq!(admission.phase(), AdmissionPhase::Failed);
        assert!(!admission.is_admitted());
        assert_eq!(admission.install_complete(1), Err(Error::Unauthorized));
    }

    #[test]
    fn concurrent_revocation_between_check_and_publish_is_stale_not_release() {
        let mut admission = restricted(DerivationRelation::Fork, Role::Renderer);
        admission.sanitize(&linux_view()).unwrap();
        admission.install_complete(1).unwrap();
        let checked = generations();
        let mut publish = checked;
        publish.revocation += 1;
        assert_eq!(admission.admit(true, checked, publish), Err(Error::Stale));
        assert_eq!(admission.phase(), AdmissionPhase::Failed);
        assert!(!admission.is_admitted());
        // A retry after the terminal failure never releases.
        assert_eq!(
            admission.admit(true, checked, checked),
            Err(Error::Unauthorized)
        );
        // Unauthenticated ABI binding likewise fails closed.
        let mut admission = restricted(DerivationRelation::Fork, Role::Renderer);
        admission.sanitize(&linux_view()).unwrap();
        admission.install_complete(1).unwrap();
        assert_eq!(
            admission.admit(false, checked, checked),
            Err(Error::Unauthorized)
        );
        assert!(!admission.is_admitted());
    }

    #[test]
    fn out_of_whitelist_retention_fails_the_relation_closed() {
        // A Mojo endpoint retained on a Linux fork is outside the relation.
        let mut view = linux_view();
        view.mojo.present = true;
        let mut admission = restricted(DerivationRelation::Fork, Role::Renderer);
        assert_eq!(admission.sanitize(&view), Err(Error::Unauthorized));
        assert_eq!(admission.phase(), AdmissionPhase::Failed);
        assert!(!admission.is_admitted());
        // exec retaining an old shared mapping is outside the exec relation.
        let mut view = linux_view();
        view.mapping.in_template = true;
        let mut admission = restricted(DerivationRelation::Exec, Role::Renderer);
        assert_eq!(admission.sanitize(&view), Err(Error::Unauthorized));
        assert_eq!(admission.phase(), AdmissionPhase::Failed);
        // The clean exec view (mappings invalidated) is admitted.
        let mut admission = restricted(DerivationRelation::Exec, Role::Renderer);
        admission.sanitize(&exec_view()).unwrap();
        admission.install_complete(1).unwrap();
        admission.admit(true, generations(), generations()).unwrap();
        assert!(admission.is_admitted());
    }

    #[test]
    fn fd_receive_publish_and_revoke_interleave_share_one_gate() {
        // Reservation and publication at the same generation succeed.
        let mut slot = FdReceiveSlot::reserve(5).unwrap();
        assert!(!slot.is_published());
        slot.publish(5).unwrap();
        assert!(slot.is_published());
        assert_eq!(slot.publish(5), Err(Error::Busy));
        // Ancestor revoked between reserve and publish: stale, slot discarded.
        let mut slot = FdReceiveSlot::reserve(5).unwrap();
        assert_eq!(slot.publish(6), Err(Error::Stale));
        assert!(slot.is_discarded());
        assert!(!slot.is_published());
        // The discarded slot can never publish later, even at the old generation.
        assert_eq!(slot.publish(5), Err(Error::Unauthorized));
        assert_eq!(slot.publish(6), Err(Error::Unauthorized));
        // Zero generation is invalid request data.
        assert_eq!(FdReceiveSlot::reserve(0), Err(Error::Invalid));
    }

    #[test]
    fn accepted_obligations_complete_and_reconcile_before_retirement() {
        let mut ledger = ObligationLedger::new();
        ledger.accept(4).unwrap();
        // Outstanding obligations keep the ledger unreconciled.
        assert_eq!(ledger.reconcile(), Err(Error::Busy));
        ledger.complete(2).unwrap();
        assert_eq!(ledger.reconcile(), Err(Error::Busy));
        ledger.cancel_proven(2).unwrap();
        assert_eq!(ledger.reconcile(), Ok(()));
        // Over-completion is rejected without partial mutation.
        let mut ledger = ObligationLedger::new();
        ledger.accept(2).unwrap();
        assert_eq!(ledger.complete(3), Err(Error::Invalid));
        assert_eq!(ledger.accepted(), 2);
        assert_eq!(ledger.reconcile(), Err(Error::Busy));
        // Bounded counters: overflow is a Capacity rejection.
        let mut ledger = ObligationLedger::new();
        ledger.accept(u64::MAX).unwrap();
        assert_eq!(ledger.accept(1), Err(Error::Capacity));
        // An empty ledger is vacuously reconciled.
        assert_eq!(ObligationLedger::new().reconcile(), Ok(()));
    }
}
