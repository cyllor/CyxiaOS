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
use super::process_templates::Role;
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
}
