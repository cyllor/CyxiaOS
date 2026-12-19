//! Default-off candidate for G1-IF-01 authority decoupling (A09-03/S3).
//!
//! CANDIDATE / HOST-ONLY. This module is compiled only with the non-default
//! `unified-cpu-pool` Cargo feature and has no production caller. It is a pure
//! decision over protected facts: the holder identity+generation, capability
//! and object generations, capability state, revocation fence and the scope
//! `authority_epoch` decide role authority. CPU placement is a separate
//! execution condition and is never an input to the authority predicate.
//!
//! These field shapes are candidate review inputs, not a frozen wire format
//! or production AuthContext. F01/F02/F11/F12/F13 still have to freeze the
//! authoritative sources, revocation/fence representation, epoch ownership
//! and shared-table linearization before any production adapter may use them.
//! The default manifest, mask and CPU0 checks are left exactly as they are.

use super::role_manifest_v0199::{Role, ValidatedRoleManifest};
use super::{Error, Identity};

/// State of the live capability record supplied by the protected capability
/// table. Only `Live` authorizes. Fenced and retired records stay denied on
/// every CPU, including CPU0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityState {
    Live,
    Fenced,
    Retired,
}

/// One protected role grant presented for a use.
///
/// Every field must come from protected adapter state, never from EL0 or wire
/// bytes. `holder` and `capability`/`object` carry their generations; a zero
/// generation is invalid rather than "missing and therefore allowed".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoleAuthorityGrant {
    pub role: Role,
    /// Subject/holder identity and generation.
    pub holder: Identity,
    /// Registered endpoint selector for this holder.
    pub endpoint_id: u64,
    /// Capability identity and record generation.
    pub capability: Identity,
    /// Target object identity and generation.
    pub object: Identity,
    /// Exactly one abstract manifest capability bit.
    pub right: u64,
    /// Scope authority term bound to this grant.
    pub authority_epoch: u64,
    /// Boot generation that minted the manifest and holder generation.
    pub boot_epoch: u64,
}

/// Current protected state against which a grant is revalidated at every use.
///
/// `authority_epoch` and the capability/object identity/generation fields must
/// come from the current protected owner, never from the grant record being
/// validated. The current authority epoch is a separate protected observation:
/// it is not `boot_epoch` and must not be copied from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoleAuthoritySnapshot {
    /// Current scope authority term from the independent protected owner.
    pub authority_epoch: u64,
    pub boot_epoch: u64,
    /// Current capability record id and generation.
    pub capability: Identity,
    /// Current target object id and generation.
    pub object: Identity,
    pub capability_state: CapabilityState,
    /// Highest fenced/revoked holder generation for the covered identity, if
    /// any. A fence covers only its own holder id; a newer generation of that
    /// id is still refused until a new manifest/grant proves it.
    pub holder_fence: Option<Identity>,
}

/// Decide role authority without consulting a CPU number.
///
/// The manifest must already be a validated services manifest; every existing
/// holder, role and capability-bit check still applies, and capability state,
/// revocation, generations and `authority_epoch` are revalidated on each use.
/// The function intentionally has no CPU argument: placement belongs to the
/// separate frozen eligibility layer and cannot grant or remove authority.
pub fn authorize_role(
    manifest: &ValidatedRoleManifest<'_>,
    grant: RoleAuthorityGrant,
    snapshot: RoleAuthoritySnapshot,
) -> Result<Role, Error> {
    if !grant.holder.valid()
        || !grant.capability.valid()
        || !grant.object.valid()
        || grant.endpoint_id == 0
        || grant.right == 0
        || grant.right.count_ones() != 1
        || grant.authority_epoch == 0
        || grant.boot_epoch == 0
    {
        return Err(Error::Denied);
    }
    if grant.authority_epoch != snapshot.authority_epoch
        || grant.boot_epoch != snapshot.boot_epoch
        || grant.capability != snapshot.capability
        || grant.object != snapshot.object
    {
        return Err(Error::Stale);
    }
    if snapshot.capability_state != CapabilityState::Live {
        return Err(Error::Stale);
    }
    if let Some(fence) = snapshot.holder_fence {
        if !fence.valid() {
            return Err(Error::Denied);
        }
        if fence.id == grant.holder.id && fence.generation >= grant.holder.generation {
            return Err(Error::Stale);
        }
    }
    let entry = manifest
        .manifest()
        .members
        .iter()
        .find(|entry| entry.role == grant.role)
        .ok_or(Error::Denied)?;
    if entry.actor != grant.holder
        || entry.endpoint_id != grant.endpoint_id
        || entry.caps & grant.right != grant.right
    {
        return Err(Error::Denied);
    }
    Ok(grant.role)
}

/// A placement verdict supplied by the separate G1 eligibility layer.
/// `eligible` is input only; this candidate does not define how it is proven
/// and the field is not a frozen wire or schema field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Placement {
    pub cpu: u64,
    pub eligible: bool,
}

/// Placement gate: only an already-eligible CPU may execute, regardless of its
/// numeric id (CPU0 is not special). `Ok(())` here is not role authority and
/// this predicate cannot authorize a role.
pub fn placement_permits(placement: Placement) -> Result<(), Error> {
    if placement.eligible {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}
