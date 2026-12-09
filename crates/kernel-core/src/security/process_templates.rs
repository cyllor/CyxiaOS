//! Bounded sandbox process-template candidates (BA-03/BA-04; port plan §4
//! role table, §5.1.1 inheritance, §6 sandbox enforcement).
//!
//! CANDIDATE contract only. These are pure host-checkable rules for the
//! trusted launcher/native process owner; they install no real sandbox (that
//! needs a verified Linux loader, which does not exist yet), define no syscall
//! number, wire format or reserved semantics, and grant no capability by
//! themselves. The protected registry/loader remains the only admission
//! authority. A template is a whitelist: anything outside it fails closed.
//!
//! Role values, Linux UIDs, PIDs and object integers are checked request data,
//! never authority on their own (§5.1.1). The final release of untrusted
//! execution is the protected commit point in `inheritance_matrix`, not a
//! successful template check here.

use super::Error;
use crate::control_plane::Identity;

/// Candidate process roles from the port plan §4 responsibility table.
/// Graphics covers the graphics/utility duty class of the current slice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Browser,
    Zygote,
    Renderer,
    Network,
    Graphics,
}

impl Role {
    /// Parse a claimed role tag supplied as request data (e.g. an argv
    /// `--type` string mapped to a tag by the trusted launcher). Unknown tags
    /// fail closed. The caller must still match the claim against the
    /// protected derivation whitelist and the installed template role; a
    /// parsed tag alone never authorizes a role.
    pub fn from_request_tag(tag: u8) -> Result<Self, Error> {
        match tag {
            0 => Ok(Self::Browser),
            1 => Ok(Self::Zygote),
            2 => Ok(Self::Renderer),
            3 => Ok(Self::Network),
            4 => Ok(Self::Graphics),
            _ => Err(Error::Invalid),
        }
    }

    pub const fn request_tag(self) -> u8 {
        match self {
            Self::Browser => 0,
            Self::Zygote => 1,
            Self::Renderer => 2,
            Self::Network => 3,
            Self::Graphics => 4,
        }
    }

    /// §5.1.1 display/input row: only registered roles that actually own a
    /// window or compositing duty may hold a display session credential.
    /// A renderer never holds generic display-server credentials.
    pub const fn display_credential_eligible(self) -> bool {
        matches!(self, Self::Browser | Self::Graphics)
    }
}

/// Original access mode of an inherited FD/OFD (§5.1.1 FD/OFD row). The mode
/// must be checkable against the object identity and generation; inheritance
/// never widens it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
    ReadWrite,
}

impl Access {
    pub const fn permits(self, requested: Self) -> bool {
        matches!(
            (self, requested),
            (Self::ReadWrite, _) | (Self::Read, Self::Read) | (Self::Write, Self::Write)
        )
    }
}

/// One whitelisted FD/OFD: object identity, generation and original access
/// mode. Shared offset/state responsibility stays with the native object
/// owner; this grant only names what the child may keep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdGrant {
    pub object: u64,
    pub generation: u64,
    pub access: Access,
}

/// One whitelisted mapping: explicit owner, range, permissions and write
/// source (§5.1.1 shared-mapping row). W^X holds: a template mapping is never
/// simultaneously writable and executable; executable code inheritance goes
/// through the approved runtime closure and the native publication owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingGrant {
    pub owner: Identity,
    pub start: u64,
    pub end: u64,
    pub write: bool,
    pub execute: bool,
    pub shared: bool,
}

/// One whitelisted native capability kind at a protected generation. The
/// effective right is the intersection of current authorization, parent
/// delegable ceiling, package ceiling and this template (§5.1.1); fork never
/// copies an independent authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapGrant {
    pub kind: u16,
    pub generation: u64,
}

/// Fixed-capacity process template. Capacities are compile-time bounds; an
/// oversized whitelist is a bounded `Capacity` rejection, never a silent
/// truncation or an unbounded allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessTemplate<const F: usize, const M: usize, const C: usize> {
    role: Role,
    fds: [Option<FdGrant>; F],
    mappings: [Option<MappingGrant>; M],
    caps: [Option<CapGrant>; C],
}

impl<const F: usize, const M: usize, const C: usize> ProcessTemplate<F, M, C> {
    /// Build a template from checked grant slices. Rejects zero identities,
    /// duplicate objects/kinds, unaligned/overlapping/wrapping ranges, W^X
    /// violations and capacity overflow before any child can consume it.
    pub fn new(
        role: Role,
        fds: &[FdGrant],
        mappings: &[MappingGrant],
        caps: &[CapGrant],
    ) -> Result<Self, Error> {
        if fds.len() > F || mappings.len() > M || caps.len() > C {
            return Err(Error::Capacity);
        }
        // Validate the whole whitelist before publishing any slot, so a
        // rejected template never exposes a partially filled view.
        for (index, grant) in fds.iter().enumerate() {
            if grant.object == 0 || grant.generation == 0 {
                return Err(Error::Invalid);
            }
            if fds[..index]
                .iter()
                .any(|prior| prior.object == grant.object)
            {
                return Err(Error::Conflict);
            }
        }
        for (index, grant) in mappings.iter().enumerate() {
            if !grant.owner.valid()
                || grant.start >= grant.end
                || !grant.start.is_multiple_of(4096)
                || !grant.end.is_multiple_of(4096)
                || (grant.write && grant.execute)
            {
                return Err(Error::Invalid);
            }
            // One child address space: granted ranges must be disjoint
            // regardless of owner, so a request never matches two grants.
            if mappings[..index]
                .iter()
                .any(|prior| prior.start < grant.end && grant.start < prior.end)
            {
                return Err(Error::Conflict);
            }
        }
        for (index, grant) in caps.iter().enumerate() {
            if grant.kind >= 64 || grant.generation == 0 {
                return Err(Error::Invalid);
            }
            if caps[..index].iter().any(|prior| prior.kind == grant.kind) {
                return Err(Error::Conflict);
            }
        }
        let mut template = Self {
            role,
            fds: [None; F],
            mappings: [None; M],
            caps: [None; C],
        };
        for (slot, grant) in template.fds.iter_mut().zip(fds) {
            *slot = Some(*grant);
        }
        for (slot, grant) in template.mappings.iter_mut().zip(mappings) {
            *slot = Some(*grant);
        }
        for (slot, grant) in template.caps.iter_mut().zip(caps) {
            *slot = Some(*grant);
        }
        Ok(template)
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    /// Out-of-template FDs must not remain usable in the child. A known
    /// object at a stale generation is `Stale`, never a silent re-admission;
    /// an unknown object or a widened access mode is `Unauthorized`.
    pub fn check_fd(&self, object: u64, generation: u64, requested: Access) -> Result<(), Error> {
        let grant = self
            .fds
            .iter()
            .flatten()
            .find(|grant| grant.object == object)
            .ok_or(Error::Unauthorized)?;
        if grant.generation != generation {
            return Err(Error::Stale);
        }
        if !grant.access.permits(requested) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// A mapping request must be contained in one whitelisted grant with the
    /// same owner and no wider permissions. Outside the template fails closed.
    pub fn check_mapping(
        &self,
        owner: Identity,
        start: u64,
        end: u64,
        write: bool,
        execute: bool,
    ) -> Result<(), Error> {
        if !owner.valid() || start >= end {
            return Err(Error::Invalid);
        }
        let grant = self
            .mappings
            .iter()
            .flatten()
            .find(|grant| grant.owner == owner && grant.start <= start && end <= grant.end)
            .ok_or(Error::Unauthorized)?;
        if (write && !grant.write) || (execute && !grant.execute) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Capability intersection rule (§5.1.1/§6.1): the requested kind must be
    /// present in the template at the live generation AND inside the current
    /// authorization, the parent delegable ceiling and the package ceiling.
    /// Masks are bitsets over capability kinds 0..63.
    pub fn check_cap(
        &self,
        kind: u16,
        generation: u64,
        current_authorization: u64,
        parent_delegable: u64,
        package_ceiling: u64,
    ) -> Result<(), Error> {
        if kind >= 64 {
            return Err(Error::Invalid);
        }
        let grant = self
            .caps
            .iter()
            .flatten()
            .find(|grant| grant.kind == kind)
            .ok_or(Error::Unauthorized)?;
        if grant.generation != generation {
            return Err(Error::Stale);
        }
        let bit = 1u64 << kind;
        let template_mask = self.cap_mask();
        if current_authorization & parent_delegable & package_ceiling & template_mask & bit == 0 {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Machine-readable template capability whitelist as a bitset.
    pub fn cap_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grant in self.caps.iter().flatten() {
            mask |= 1u64 << grant.kind;
        }
        mask
    }
}

/// Ordered installation steps of the candidate launch sequence (§5.1.1:
/// request validation → supply reservation → restricted unreleased child →
/// inheritance sanitization/template install). The final release is the
/// protected commit point, not a step here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallStep {
    PolicyValidated,
    SupplyReserved,
    ChildRestricted,
    InheritanceSanitized,
}

pub const INSTALL_STEPS: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallPhase {
    Pending,
    Installing,
    Installed,
    /// Terminal. An install failure closes the launch capability (§6 item 6);
    /// no later step, retry or completion may resurrect it.
    Failed,
}

/// Bounded sandbox-install state machine for one child. Fail-closed: steps
/// must run in order, a policy version mismatch at completion fails the
/// install, and `Failed` is terminal. `may_release` is the only green light
/// the commit point may consume, and it is never true after a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxInstall {
    role: Role,
    policy_version: u16,
    phase: InstallPhase,
    next_step: usize,
}

impl SandboxInstall {
    pub fn new(role: Role, policy_version: u16) -> Result<Self, Error> {
        if policy_version == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            role,
            policy_version,
            phase: InstallPhase::Pending,
            next_step: 0,
        })
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn phase(&self) -> InstallPhase {
        self.phase
    }

    /// Advance one ordered step. Out-of-order steps, steps after completion
    /// and any step after failure are rejected; a rejected step never
    /// partially advances the machine.
    pub fn advance(&mut self, step: InstallStep) -> Result<(), Error> {
        match self.phase {
            InstallPhase::Failed => return Err(Error::Unauthorized),
            InstallPhase::Installed => return Err(Error::Busy),
            _ => {}
        }
        if step as usize != self.next_step {
            return Err(Error::Invalid);
        }
        self.next_step += 1;
        self.phase = InstallPhase::Installing;
        Ok(())
    }

    /// Record an installation failure. Terminal from every phase, including
    /// after a completed install when a concurrent revocation is discovered.
    pub fn fail(&mut self) {
        self.phase = InstallPhase::Failed;
    }

    /// Complete the install only after every ordered step, and only while the
    /// policy version still matches the current protected policy. A mismatch
    /// (unknown/stale policy) fails the install closed instead of releasing.
    pub fn complete(&mut self, current_policy_version: u16) -> Result<(), Error> {
        match self.phase {
            InstallPhase::Failed => return Err(Error::Unauthorized),
            InstallPhase::Installed => return Err(Error::Busy),
            _ => {}
        }
        if self.next_step != INSTALL_STEPS {
            return Err(Error::Busy);
        }
        if current_policy_version != self.policy_version {
            self.phase = InstallPhase::Failed;
            return Err(Error::Stale);
        }
        self.phase = InstallPhase::Installed;
        Ok(())
    }

    /// The only release green light. Never true unless every step completed
    /// at the matching policy version, and never true again after failure.
    pub const fn may_release(&self) -> bool {
        matches!(self.phase, InstallPhase::Installed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Identity = Identity {
        id: 7,
        generation: 3,
    };

    fn fd(object: u64) -> FdGrant {
        FdGrant {
            object,
            generation: 5,
            access: Access::Read,
        }
    }

    fn mapping(start: u64, end: u64) -> MappingGrant {
        MappingGrant {
            owner: OWNER,
            start,
            end,
            write: false,
            execute: false,
            shared: true,
        }
    }

    fn template() -> ProcessTemplate<2, 2, 2> {
        ProcessTemplate::new(
            Role::Renderer,
            &[fd(10), fd(11)],
            &[mapping(0x1000, 0x3000), mapping(0x4000, 0x5000)],
            &[
                CapGrant {
                    kind: 1,
                    generation: 9,
                },
                CapGrant {
                    kind: 2,
                    generation: 9,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn role_tags_are_request_data_and_unknown_tags_fail_closed() {
        for role in [
            Role::Browser,
            Role::Zygote,
            Role::Renderer,
            Role::Network,
            Role::Graphics,
        ] {
            assert_eq!(Role::from_request_tag(role.request_tag()), Ok(role));
        }
        for tag in [5, 6, 255] {
            assert_eq!(Role::from_request_tag(tag), Err(Error::Invalid));
        }
        assert!(!Role::Renderer.display_credential_eligible());
        assert!(!Role::Network.display_credential_eligible());
        assert!(!Role::Zygote.display_credential_eligible());
        assert!(Role::Browser.display_credential_eligible());
        assert!(Role::Graphics.display_credential_eligible());
    }

    #[test]
    fn out_of_template_fd_mapping_and_capability_are_rejected() {
        let template = template();
        assert_eq!(template.check_fd(10, 5, Access::Read), Ok(()));
        // Unknown object: outside the whitelist.
        assert_eq!(
            template.check_fd(12, 5, Access::Read),
            Err(Error::Unauthorized)
        );
        // Stale generation never re-admits a known object.
        assert_eq!(template.check_fd(10, 6, Access::Read), Err(Error::Stale));
        // Access mode is never widened by inheritance.
        assert_eq!(
            template.check_fd(10, 5, Access::Write),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            template.check_fd(10, 5, Access::ReadWrite),
            Err(Error::Unauthorized)
        );

        assert_eq!(
            template.check_mapping(OWNER, 0x1000, 0x2000, false, false),
            Ok(())
        );
        // Outside every granted range.
        assert_eq!(
            template.check_mapping(OWNER, 0x3000, 0x4000, false, false),
            Err(Error::Unauthorized)
        );
        // Crossing two grants is not contained in one.
        assert_eq!(
            template.check_mapping(OWNER, 0x2000, 0x5000, false, false),
            Err(Error::Unauthorized)
        );
        // Wrong owner.
        assert_eq!(
            template.check_mapping(
                Identity {
                    id: 8,
                    generation: 3
                },
                0x1000,
                0x2000,
                false,
                false
            ),
            Err(Error::Unauthorized)
        );
        // Wider permissions than the grant.
        assert_eq!(
            template.check_mapping(OWNER, 0x1000, 0x2000, true, false),
            Err(Error::Unauthorized)
        );

        // Kind 1 is whitelisted inside all ceilings.
        assert_eq!(template.check_cap(1, 9, 0b110, 0b110, 0b110), Ok(()));
        // Outside the template.
        assert_eq!(
            template.check_cap(3, 9, 0b1110, 0b1110, 0b1110),
            Err(Error::Unauthorized)
        );
        // Stale capability generation.
        assert_eq!(
            template.check_cap(1, 10, 0b110, 0b110, 0b110),
            Err(Error::Stale)
        );
        // Missing from any one ceiling fails the intersection.
        assert_eq!(
            template.check_cap(1, 9, 0b000, 0b110, 0b110),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            template.check_cap(1, 9, 0b110, 0b000, 0b110),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            template.check_cap(1, 9, 0b110, 0b110, 0b000),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            template.check_cap(64, 9, u64::MAX, u64::MAX, u64::MAX),
            Err(Error::Invalid)
        );
        assert_eq!(template.cap_mask(), 0b110);
    }

    #[test]
    fn template_construction_is_bounded_checked_and_fail_closed() {
        // Capacity overflow is a bounded rejection, not truncation.
        assert_eq!(
            ProcessTemplate::<1, 1, 1>::new(Role::Renderer, &[fd(10), fd(11)], &[], &[]),
            Err(Error::Capacity)
        );
        // Zero identities/generations.
        assert_eq!(
            ProcessTemplate::<1, 0, 0>::new(Role::Renderer, &[fd(0)], &[], &[]),
            Err(Error::Invalid)
        );
        assert_eq!(
            ProcessTemplate::<1, 0, 0>::new(
                Role::Renderer,
                &[FdGrant {
                    object: 1,
                    generation: 0,
                    access: Access::Read
                }],
                &[],
                &[]
            ),
            Err(Error::Invalid)
        );
        // Duplicate FD objects and capability kinds.
        assert_eq!(
            ProcessTemplate::<2, 0, 0>::new(Role::Renderer, &[fd(10), fd(10)], &[], &[]),
            Err(Error::Conflict)
        );
        assert_eq!(
            ProcessTemplate::<0, 0, 2>::new(
                Role::Renderer,
                &[],
                &[],
                &[
                    CapGrant {
                        kind: 1,
                        generation: 9
                    },
                    CapGrant {
                        kind: 1,
                        generation: 9
                    }
                ]
            ),
            Err(Error::Conflict)
        );
        // Unaligned, empty, wrapping and W^X-violating mappings.
        for bad in [
            mapping(0x1001, 0x3000),
            mapping(0x2000, 0x2000),
            mapping(0x3000, 0x2000),
            MappingGrant {
                write: true,
                execute: true,
                ..mapping(0x1000, 0x3000)
            },
            MappingGrant {
                owner: Identity {
                    id: 0,
                    generation: 3,
                },
                ..mapping(0x1000, 0x3000)
            },
        ] {
            assert_eq!(
                ProcessTemplate::<0, 1, 0>::new(Role::Renderer, &[], &[bad], &[]),
                Err(Error::Invalid)
            );
        }
        // Overlapping same-owner ranges.
        assert_eq!(
            ProcessTemplate::<0, 2, 0>::new(
                Role::Renderer,
                &[],
                &[mapping(0x1000, 0x3000), mapping(0x2000, 0x4000)],
                &[]
            ),
            Err(Error::Conflict)
        );
        // Out-of-range capability kind.
        assert_eq!(
            ProcessTemplate::<0, 0, 1>::new(
                Role::Renderer,
                &[],
                &[],
                &[CapGrant {
                    kind: 64,
                    generation: 9
                }]
            ),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn install_steps_are_ordered_and_failure_is_terminal() {
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        assert!(!install.may_release());
        // Out-of-order step rejected without partial advance.
        assert_eq!(
            install.advance(InstallStep::ChildRestricted),
            Err(Error::Invalid)
        );
        assert_eq!(install.phase(), InstallPhase::Pending);
        for step in [
            InstallStep::PolicyValidated,
            InstallStep::SupplyReserved,
            InstallStep::ChildRestricted,
            InstallStep::InheritanceSanitized,
        ] {
            assert_eq!(install.advance(step), Ok(()));
        }
        // Completion before the policy check is still not a release.
        assert!(!install.may_release());
        assert_eq!(install.complete(1), Ok(()));
        assert!(install.may_release());
        assert_eq!(install.phase(), InstallPhase::Installed);
        // No re-entry after completion.
        assert_eq!(
            install.advance(InstallStep::PolicyValidated),
            Err(Error::Busy)
        );
        assert_eq!(install.complete(1), Err(Error::Busy));
        // A discovered concurrent revocation still closes the launch.
        install.fail();
        assert!(!install.may_release());
        assert_eq!(install.complete(1), Err(Error::Unauthorized));
    }

    #[test]
    fn mid_install_failure_and_policy_mismatch_never_release() {
        // Mid-install failure: two steps done, then fail. Nothing resurrects.
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        install.advance(InstallStep::PolicyValidated).unwrap();
        install.advance(InstallStep::SupplyReserved).unwrap();
        install.fail();
        assert_eq!(install.phase(), InstallPhase::Failed);
        assert!(!install.may_release());
        assert_eq!(
            install.advance(InstallStep::ChildRestricted),
            Err(Error::Unauthorized)
        );
        assert_eq!(install.complete(1), Err(Error::Unauthorized));
        install.fail();
        assert!(!install.may_release());

        // Unknown/stale policy version at completion fails closed.
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        for step in [
            InstallStep::PolicyValidated,
            InstallStep::SupplyReserved,
            InstallStep::ChildRestricted,
            InstallStep::InheritanceSanitized,
        ] {
            install.advance(step).unwrap();
        }
        assert_eq!(install.complete(2), Err(Error::Stale));
        assert_eq!(install.phase(), InstallPhase::Failed);
        assert!(!install.may_release());
        assert_eq!(install.complete(1), Err(Error::Unauthorized));

        // Incomplete install cannot complete early.
        let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
        assert_eq!(install.complete(1), Err(Error::Busy));
        assert!(!install.may_release());
        // Zero policy version is invalid request data.
        assert_eq!(SandboxInstall::new(Role::Renderer, 0), Err(Error::Invalid));
    }
}
