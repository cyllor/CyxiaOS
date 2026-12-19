//! Default-off candidate: CPU-id-free capability and publication authority.
//!
//! Enabled only by the `unified-cpu-pool` Cargo feature. Nothing in this
//! module is called by the default path: `StaticControlCaps::{issue_checked,
//! lookup, lookup_current}`, `syscall::{can_publish_fixed,
//! can_publish_cpu0_v0199}`, `control_plane::manager`, the signed resident and
//! the business workers keep their existing CPU0 gates and assertions intact.
//!
//! The candidate separates two decisions:
//!
//! * **Authority** depends only on the holder's authenticated identity and
//!   generation, the capability and object generations, the authority epoch
//!   and the current revocation observation.
//! * **Placement** depends only on an opaque CPU locator and an externally
//!   evaluated eligibility result. CPU 0, CPU 1/3 and sparse ids follow the
//!   same rule; a CPU id never grants or removes authority.
//!
//! # Candidate gaps (G1-IF-01 remains NOT_READY)
//!
//! This is a pure decision model, not an authority source.
//!
//! * `authority_epoch` is a candidate input with candidate equality semantics.
//!   It is not a field of `CapRecordV3` v3 (the 128-byte record is unchanged)
//!   and not of `ProtectedRole`; no frozen G1 field or protected adapter
//!   issues or proves it.
//! * The "current revocation" observation is supplied by the caller. No
//!   shared, linearized revocation gate across CPUs is implemented here; the
//!   existing `StaticControlCaps` table is still the only mutable owner.
//! * The publish path today has no capability/object generation input at all
//!   (`ProtectedRole` stores only identity and generation); those fields are
//!   candidate facts a future protected adapter must supply.
//! * Eligibility (`online ∩ healthy ∩ admitted ∩ affinity ∩ feature ∩
//!   partition`) is consumed as an already-evaluated `CpuEligibility`; this
//!   module does not authenticate or compute it.
//! * No wire/ABI/schema is added and no G1 gap is closed.

use super::Error;
use super::cap_record_v3::CapRecordV3;
use crate::control_plane::Identity;

/// Schema version of this source-level candidate decision model.
pub const UNIFIED_CAP_PUBLISH_MODEL_VERSION: u16 = 1;

/// Opaque nonzero authority epoch for a scope.
///
/// G1-IF-01 has not frozen how the value is issued, encoded or advanced. This
/// candidate requires a nonzero grant epoch equal to the current epoch and
/// fails closed on any mismatch (including an apparent rollback).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AuthorityEpoch(u64);

impl AuthorityEpoch {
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

/// Current scope authority epoch observed by an independent protected owner.
///
/// F11/G1-IF-01 has not frozen how `authority_epoch` is issued, stored,
/// transferred or advanced. `Observed` may only be built from such an
/// independent protected source; `Unavailable` means no source is wired and
/// every caller must fail closed. `boot_epoch` is never a substitute for this
/// observation: a boot-internal scope authority transfer changes only
/// `authority_epoch` and must remain distinguishable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentAuthorityEpoch {
    Observed(AuthorityEpoch),
    Unavailable,
}

impl CurrentAuthorityEpoch {
    /// `None` means the protected observation is unavailable; callers must
    /// refuse the use rather than fall back to another epoch such as boot.
    pub const fn observed(self) -> Option<AuthorityEpoch> {
        match self {
            Self::Observed(epoch) => Some(epoch),
            Self::Unavailable => None,
        }
    }
}

/// Current revocation observation for an authority or capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationState {
    /// Not currently revoked.
    Live,
    /// Currently revoked; new use is refused.
    Revoked,
    /// The protected owner could not establish the current state; refuse.
    Unknown,
}

/// Placement eligibility fact supplied by the separate unified eligibility
/// decision. It is deliberately not derived from the numeric CPU id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuEligibility {
    Eligible,
    Ineligible,
    Unknown,
}

/// CPU locator plus its externally evaluated eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuPlacement {
    /// Opaque locator: 0, 1, 3 and sparse ids all obey the same rule.
    pub cpu: u32,
    pub eligibility: CpuEligibility,
}

/// Authority facts as minted into a capability/grant by the protected owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityGrant {
    /// Exact holder identity/generation bound to the grant. For the publish
    /// gate this is the protected publisher identity/generation.
    pub holder: Identity,
    /// Capability generation (`CapRecordV3::record_generation` today).
    pub cap_generation: u64,
    /// Object generation bound to the grant (today `target.generation`).
    pub object_generation: u64,
    /// Authority epoch under which the grant is valid.
    pub authority_epoch: AuthorityEpoch,
}

/// Facts observed at the use site by a protected owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UseObservation {
    /// Authenticated caller identity/generation.
    pub holder: Identity,
    /// Presented capability generation (e.g. the handle high word today).
    pub cap_generation: u64,
    /// Currently observed object generation.
    pub object_generation: u64,
    /// Currently effective authority epoch for the same scope.
    pub current_authority_epoch: AuthorityEpoch,
    /// Current revocation observation.
    pub current_revocation: RevocationState,
}

/// Why authority was refused. Richer than the legacy `security::Error` codes
/// so that negative vectors can assert the exact cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityDenial {
    InvalidHolder,
    HolderMismatch,
    StaleHolderGeneration,
    StaleCapabilityGeneration,
    StaleObjectGeneration,
    InvalidAuthorityEpoch,
    StaleAuthorityEpoch,
    Revoked,
    RevocationUnknown,
    InvalidCapabilityRecord,
}

impl AuthorityDenial {
    /// Host-side mapping to the existing `security::Error` values. This is a
    /// convenience, not a new wire error code or acceptance identity.
    pub const fn as_error(self) -> Error {
        use AuthorityDenial::*;
        match self {
            InvalidHolder | HolderMismatch => Error::Unauthorized,
            InvalidCapabilityRecord | InvalidAuthorityEpoch => Error::Invalid,
            StaleHolderGeneration
            | StaleCapabilityGeneration
            | StaleObjectGeneration
            | StaleAuthorityEpoch
            | Revoked => Error::Stale,
            RevocationUnknown => Error::Unknown,
        }
    }
}

/// Why an already-authorized use was refused placement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementDenial {
    Ineligible,
    EligibilityUnknown,
}

impl PlacementDenial {
    pub const fn as_error(self) -> Error {
        match self {
            Self::Ineligible => Error::Busy,
            Self::EligibilityUnknown => Error::Unknown,
        }
    }
}

/// Opaque proof that the authority checks passed. It carries no CPU id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizedUse {
    holder: Identity,
    cap_generation: u64,
    object_generation: u64,
    authority_epoch: AuthorityEpoch,
}

impl AuthorizedUse {
    pub const fn holder(self) -> Identity {
        self.holder
    }
    pub const fn cap_generation(self) -> u64 {
        self.cap_generation
    }
    pub const fn object_generation(self) -> u64 {
        self.object_generation
    }
    pub const fn authority_epoch(self) -> AuthorityEpoch {
        self.authority_epoch
    }
}

/// An authorized use placed on an eligible CPU. The CPU id was not read while
/// authority was decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlacedUse {
    authorized: AuthorizedUse,
    cpu: u32,
}

impl PlacedUse {
    pub const fn authorized(self) -> AuthorizedUse {
        self.authorized
    }
    pub const fn cpu(self) -> u32 {
        self.cpu
    }
}

/// Build the candidate grant from an existing canonical `CapRecordV3` plus the
/// separately supplied candidate authority epoch.
///
/// The record validity predicate and live state are checked; the epoch has no
/// field in the record by design (candidate gap, no encoding change).
pub fn grant_from_cap_record(
    record: &CapRecordV3,
    authority_epoch: AuthorityEpoch,
) -> Result<AuthorityGrant, AuthorityDenial> {
    if !record.is_valid() {
        return Err(AuthorityDenial::InvalidCapabilityRecord);
    }
    if record.state != 1 {
        return Err(AuthorityDenial::Revoked);
    }
    Ok(AuthorityGrant {
        holder: record.holder,
        cap_generation: record.record_generation,
        object_generation: record.target.generation,
        authority_epoch,
    })
}

/// Decide authority only. No CPU id, mask or placement input is accepted.
pub fn decide_authority(
    grant: AuthorityGrant,
    observation: UseObservation,
) -> Result<AuthorizedUse, AuthorityDenial> {
    if !grant.holder.valid() || !observation.holder.valid() {
        return Err(AuthorityDenial::InvalidHolder);
    }
    if observation.holder.id != grant.holder.id {
        return Err(AuthorityDenial::HolderMismatch);
    }
    if observation.holder.generation != grant.holder.generation {
        return Err(AuthorityDenial::StaleHolderGeneration);
    }
    if grant.cap_generation == 0 || observation.cap_generation != grant.cap_generation {
        return Err(AuthorityDenial::StaleCapabilityGeneration);
    }
    if grant.object_generation == 0 || observation.object_generation != grant.object_generation {
        return Err(AuthorityDenial::StaleObjectGeneration);
    }
    if !grant.authority_epoch.is_valid() {
        return Err(AuthorityDenial::InvalidAuthorityEpoch);
    }
    if observation.current_authority_epoch != grant.authority_epoch {
        return Err(AuthorityDenial::StaleAuthorityEpoch);
    }
    match observation.current_revocation {
        RevocationState::Live => {}
        RevocationState::Revoked => return Err(AuthorityDenial::Revoked),
        RevocationState::Unknown => return Err(AuthorityDenial::RevocationUnknown),
    }
    Ok(AuthorizedUse {
        holder: observation.holder,
        cap_generation: observation.cap_generation,
        object_generation: observation.object_generation,
        authority_epoch: grant.authority_epoch,
    })
}

/// Capability lookup candidate: validate the canonical record, derive its
/// candidate grant and decide authority exactly like `decide_authority`.
pub fn decide_capability_use(
    record: &CapRecordV3,
    grant_authority_epoch: AuthorityEpoch,
    observation: UseObservation,
) -> Result<AuthorizedUse, AuthorityDenial> {
    decide_authority(
        grant_from_cap_record(record, grant_authority_epoch)?,
        observation,
    )
}

/// Decide placement separately from authority. The numeric CPU id is stored
/// only when placement succeeds; it is never compared to any special value.
pub fn decide_placement(
    authorized: AuthorizedUse,
    placement: CpuPlacement,
) -> Result<PlacedUse, PlacementDenial> {
    match placement.eligibility {
        CpuEligibility::Eligible => Ok(PlacedUse {
            authorized,
            cpu: placement.cpu,
        }),
        CpuEligibility::Ineligible => Err(PlacementDenial::Ineligible),
        CpuEligibility::Unknown => Err(PlacementDenial::EligibilityUnknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::cap_record_v3::{CapRecordV3, PLAN_PUBLISH};
    use crate::security::syscall::{ProtectedRole, can_publish_cpu0_v0199, can_publish_fixed};

    const HOLDER_ID: u64 = 8;
    const HOLDER_GENERATION: u64 = 1;
    const CAP_GENERATION: u64 = 1;
    const OBJECT_GENERATION: u64 = 3;
    const EPOCH: u64 = 5;

    fn holder() -> Identity {
        Identity {
            id: HOLDER_ID,
            generation: HOLDER_GENERATION,
        }
    }

    fn epoch() -> AuthorityEpoch {
        AuthorityEpoch::new(EPOCH)
    }

    fn grant() -> AuthorityGrant {
        AuthorityGrant {
            holder: holder(),
            cap_generation: CAP_GENERATION,
            object_generation: OBJECT_GENERATION,
            authority_epoch: epoch(),
        }
    }

    fn observation() -> UseObservation {
        UseObservation {
            holder: holder(),
            cap_generation: CAP_GENERATION,
            object_generation: OBJECT_GENERATION,
            current_authority_epoch: epoch(),
            current_revocation: RevocationState::Live,
        }
    }

    fn record() -> CapRecordV3 {
        CapRecordV3 {
            cap_id: 17,
            holder: holder(),
            target: Identity {
                id: 90,
                generation: OBJECT_GENERATION,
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
            record_generation: CAP_GENERATION,
        }
    }

    fn eligible(cpu: u32) -> CpuPlacement {
        CpuPlacement {
            cpu,
            eligibility: CpuEligibility::Eligible,
        }
    }

    #[test]
    fn cpu_id_never_gates_authority_and_cpu0_equals_cpu1_and_cpu3() {
        let authorized = decide_authority(grant(), observation()).unwrap();
        assert_eq!(authorized.holder(), holder());
        assert_eq!(authorized.cap_generation(), CAP_GENERATION);
        assert_eq!(authorized.object_generation(), OBJECT_GENERATION);
        assert_eq!(authorized.authority_epoch(), epoch());
        for cpu in [0u32, 1, 3, 7, u32::MAX] {
            let placed = decide_placement(authorized, eligible(cpu)).unwrap();
            assert_eq!(placed.cpu(), cpu);
            assert_eq!(placed.authorized(), authorized);
        }
    }

    #[test]
    fn placement_requires_explicit_eligibility_for_every_cpu_id() {
        let authorized = decide_authority(grant(), observation()).unwrap();
        for cpu in [0u32, 1, 3] {
            assert_eq!(
                decide_placement(
                    authorized,
                    CpuPlacement {
                        cpu,
                        eligibility: CpuEligibility::Ineligible,
                    }
                ),
                Err(PlacementDenial::Ineligible)
            );
            assert_eq!(
                decide_placement(
                    authorized,
                    CpuPlacement {
                        cpu,
                        eligibility: CpuEligibility::Unknown,
                    }
                ),
                Err(PlacementDenial::EligibilityUnknown)
            );
        }
    }

    #[test]
    fn forged_holder_and_old_holder_generation_are_rejected() {
        let forged = UseObservation {
            holder: Identity {
                id: 9,
                generation: HOLDER_GENERATION,
            },
            ..observation()
        };
        assert_eq!(
            decide_authority(grant(), forged),
            Err(AuthorityDenial::HolderMismatch)
        );
        let stale = UseObservation {
            holder: Identity {
                id: HOLDER_ID,
                generation: HOLDER_GENERATION + 1,
            },
            ..observation()
        };
        assert_eq!(
            decide_authority(grant(), stale),
            Err(AuthorityDenial::StaleHolderGeneration)
        );
        for (id, generation) in [(0u64, 1u64), (HOLDER_ID, 0)] {
            let invalid = UseObservation {
                holder: Identity { id, generation },
                ..observation()
            };
            assert_eq!(
                decide_authority(grant(), invalid),
                Err(AuthorityDenial::InvalidHolder)
            );
            let invalid_grant = AuthorityGrant {
                holder: Identity { id, generation },
                ..grant()
            };
            assert_eq!(
                decide_authority(invalid_grant, observation()),
                Err(AuthorityDenial::InvalidHolder)
            );
        }
    }

    #[test]
    fn old_capability_and_object_generations_are_rejected() {
        for cap_generation in [0u64, CAP_GENERATION + 1] {
            let observation = UseObservation {
                cap_generation,
                ..observation()
            };
            assert_eq!(
                decide_authority(grant(), observation),
                Err(AuthorityDenial::StaleCapabilityGeneration)
            );
        }
        for object_generation in [0u64, OBJECT_GENERATION + 1] {
            let observation = UseObservation {
                object_generation,
                ..observation()
            };
            assert_eq!(
                decide_authority(grant(), observation),
                Err(AuthorityDenial::StaleObjectGeneration)
            );
        }
        let zero_grant = AuthorityGrant {
            cap_generation: 0,
            ..grant()
        };
        assert_eq!(
            decide_authority(zero_grant, observation()),
            Err(AuthorityDenial::StaleCapabilityGeneration)
        );
        let zero_object_grant = AuthorityGrant {
            object_generation: 0,
            ..grant()
        };
        assert_eq!(
            decide_authority(zero_object_grant, observation()),
            Err(AuthorityDenial::StaleObjectGeneration)
        );
    }

    #[test]
    fn authority_epoch_must_be_nonzero_and_current() {
        let zero_grant = AuthorityGrant {
            authority_epoch: AuthorityEpoch::new(0),
            ..grant()
        };
        assert_eq!(
            decide_authority(zero_grant, observation()),
            Err(AuthorityDenial::InvalidAuthorityEpoch)
        );
        for current in [0u64, EPOCH - 1, EPOCH + 1] {
            let observation = UseObservation {
                current_authority_epoch: AuthorityEpoch::new(current),
                ..observation()
            };
            assert_eq!(
                decide_authority(grant(), observation),
                Err(AuthorityDenial::StaleAuthorityEpoch)
            );
        }
        let current = UseObservation {
            current_authority_epoch: epoch(),
            ..observation()
        };
        assert!(decide_authority(grant(), current).is_ok());
    }

    #[test]
    fn current_revocation_must_be_live() {
        for (state, expected) in [
            (RevocationState::Revoked, AuthorityDenial::Revoked),
            (RevocationState::Unknown, AuthorityDenial::RevocationUnknown),
        ] {
            let observation = UseObservation {
                current_revocation: state,
                ..observation()
            };
            assert_eq!(decide_authority(grant(), observation), Err(expected));
        }
        let live = UseObservation {
            current_revocation: RevocationState::Live,
            ..observation()
        };
        assert!(decide_authority(grant(), live).is_ok());
    }

    #[test]
    fn cap_record_decision_uses_holder_generations_epoch_and_revocation() {
        let authorized = decide_capability_use(&record(), epoch(), observation()).unwrap();
        for cpu in [0u32, 1, 3] {
            assert!(decide_placement(authorized, eligible(cpu)).is_ok());
        }

        let forged = UseObservation {
            holder: Identity {
                id: 7,
                generation: HOLDER_GENERATION,
            },
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), forged),
            Err(AuthorityDenial::HolderMismatch)
        );

        let old_generation = UseObservation {
            holder: Identity {
                id: HOLDER_ID,
                generation: HOLDER_GENERATION + 1,
            },
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), old_generation),
            Err(AuthorityDenial::StaleHolderGeneration)
        );

        let old_cap = UseObservation {
            cap_generation: CAP_GENERATION - 1,
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), old_cap),
            Err(AuthorityDenial::StaleCapabilityGeneration)
        );

        let old_object = UseObservation {
            object_generation: OBJECT_GENERATION + 1,
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), old_object),
            Err(AuthorityDenial::StaleObjectGeneration)
        );

        let old_epoch = UseObservation {
            current_authority_epoch: AuthorityEpoch::new(EPOCH - 1),
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), old_epoch),
            Err(AuthorityDenial::StaleAuthorityEpoch)
        );

        let revoked = UseObservation {
            current_revocation: RevocationState::Revoked,
            ..observation()
        };
        assert_eq!(
            decide_capability_use(&record(), epoch(), revoked),
            Err(AuthorityDenial::Revoked)
        );

        let mut fenced_record = record();
        fenced_record.state = 2;
        assert_eq!(
            decide_capability_use(&fenced_record, epoch(), observation()),
            Err(AuthorityDenial::Revoked)
        );

        let mut invalid_record = record();
        invalid_record.cap_id = 0;
        assert_eq!(
            decide_capability_use(&invalid_record, epoch(), observation()),
            Err(AuthorityDenial::InvalidCapabilityRecord)
        );
    }

    #[test]
    fn legacy_cpu0_publish_gate_is_unchanged_with_candidate_compiled() {
        let role = ProtectedRole::from_kernel(HOLDER_ID, HOLDER_GENERATION);
        let other = ProtectedRole::from_kernel(7, HOLDER_GENERATION);
        assert_eq!(can_publish_cpu0_v0199(role, role, 0, 1), Ok(()));
        assert_eq!(can_publish_fixed(role, role, 0, 1), Ok(()));
        for cpu in 1..=3 {
            assert_eq!(
                can_publish_cpu0_v0199(role, role, cpu, 1),
                Err(Error::Unauthorized)
            );
            assert_eq!(
                can_publish_fixed(role, role, cpu, 1),
                Err(Error::Unauthorized)
            );
        }
        assert_eq!(
            can_publish_cpu0_v0199(role, role, 0, 0b11),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            can_publish_cpu0_v0199(other, role, 0, 1),
            Err(Error::Unauthorized)
        );
        assert_eq!(AuthorityDenial::Revoked.as_error(), Error::Stale);
        assert_eq!(
            AuthorityDenial::RevocationUnknown.as_error(),
            Error::Unknown
        );
        assert_eq!(
            AuthorityDenial::HolderMismatch.as_error(),
            Error::Unauthorized
        );
    }
}
