//! Candidate-only F13 capability-family delegation model.
//!
//! This is a source-level candidate model for one part of the F13
//! family (`DelegateAttenuated` / `CapabilityValidate` / `Revoke`): attenuated
//! same-object delegation, an immutable parent chain, and a root-owned
//! revocation generation that invalidates every descendant without walking
//! it. It is **not** an F13 implementation.
//! The kernel default enables `v040-cap-validate-native-gate-trial` (catalog
//! signed builds only), which forwards `v040-cap-validate-bridge-trial`: the
//! feature adds a candidate recheck from the existing
//! `StaticControlCaps::lookup_current` snapshot-view branch via the bridge,
//! and a candidate per-view `NativeControl.views` watermark validate/admit in
//! the native `read_snapshot` path. These candidate checks can only refuse.
//! The design remains Proposed and F13 stays NOT_RUN.
//!
//! Modelled invariants:
//!
//! * A child only attenuates: `child.rights ⊆ parent.rights`, the same object
//!   kind and exact object identity, `child.depth == parent.depth + 1`, and
//!   at most [`CAP_FAMILY_MAX_DEPTH`].
//! * The parent link, its record generation and the fixed root id cannot be
//!   replaced (`parent_cap_id`, `parent_record_generation`, `root_cap_id`).
//! * Every child record and validated use carries the root revocation
//!   generation observed at issue/validation. [`RootRevocation::revoke`]
//!   increments it with checked arithmetic: all descendants and all permits
//!   validated under an older watermark fail closed, and the watermark never
//!   wraps. An exhaustion overflow permanently closes the root.
//! * [`admit_use`] rechecks the current watermark, so a check result cannot be
//!   replayed across a revocation (the F13 "no cached ALLOW" rule).
//! * A [`ValidatedUse`] retains the whole [`FamilyRecord`] observed by
//!   [`validate_use`]. [`admit_use`] requires exact equality with the record
//!   presented at admission, so a well-formed reparent, depth/object-kind
//!   change, target/holder swap or any other validated-field drift is refused
//!   after the check.
//!
//! Not modelled (still open): authenticated identity/provenance of the
//! records, the protected mutable table and its admission atomicity, cross-CPU
//! linearization, durable audit, object-liveness and creation policy for new
//! object types, scope dimensions beyond object identity/kind, mid-chain
//! revocation (only the root watermark exists), generation minting for
//! `record_generation`, and cleanup of already accepted work after
//! revocation. This pure model cannot prove that a caller performs the final
//! [`admit_use`] check and the irreversible action atomically at the real
//! gate.

use super::Error;
use crate::control_plane::Identity;

/// Schema version of this source-level candidate model.
pub const CAP_FAMILY_MODEL_VERSION: u16 = 1;

/// Maximum delegation depth, matching the `CapRecordV3` depth bound.
pub const CAP_FAMILY_MAX_DEPTH: u16 = 8;

/// Why a candidate family record or request was refused.
///
/// Richer than [`Error`] so negative vectors can assert the exact cause;
/// [`FamilyDenial::as_error`] is a convenience mapping, not a wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyDenial {
    InvalidRecord,
    InvalidRequest,
    RightsEscalation,
    ScopeEscalation,
    ParentRelink,
    RootMismatch,
    DepthMismatch,
    DepthExceeded,
    StaleGeneration,
    StaleObject,
    HolderMismatch,
    RightsNotHeld,
    RootClosed,
    Exhausted,
}

impl FamilyDenial {
    /// Host-side mapping to the existing `security::Error` values.
    pub const fn as_error(self) -> Error {
        use FamilyDenial::*;
        match self {
            InvalidRecord | InvalidRequest | DepthMismatch | DepthExceeded => Error::Invalid,
            RightsEscalation | ScopeEscalation | ParentRelink | RootMismatch | HolderMismatch
            | RightsNotHeld => Error::Unauthorized,
            StaleGeneration | StaleObject | RootClosed => Error::Stale,
            Exhausted => Error::Exhausted,
        }
    }
}

/// Value-level family record for one delegated capability.
///
/// This is a candidate shape, not a wire schema, not `CapRecordV3` and not a
/// protected table entry. The holder/target identities are expected to come
/// from authenticated inputs, which this model cannot check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyRecord {
    pub cap_id: u64,
    pub record_generation: u64,
    pub holder: Identity,
    pub target: Identity,
    pub object_kind: u16,
    pub rights: u64,
    pub depth: u16,
    pub parent_cap_id: u64,
    pub parent_record_generation: u64,
    pub root_cap_id: u64,
    pub root_revocation_generation: u64,
}

impl FamilyRecord {
    /// Structural validity. It does not prove that the record was issued by a
    /// protected owner, that the parent still exists, or that its lineage was
    /// checked; see [`delegate`] and [`validate_use`].
    pub fn is_well_formed(&self) -> bool {
        if self.cap_id == 0
            || self.record_generation == 0
            || !self.holder.valid()
            || !self.target.valid()
            || self.rights == 0
            || self.depth > CAP_FAMILY_MAX_DEPTH
            || self.root_cap_id == 0
            || self.root_revocation_generation == 0
        {
            return false;
        }
        if self.depth == 0 {
            self.parent_cap_id == 0
                && self.parent_record_generation == 0
                && self.root_cap_id == self.cap_id
        } else {
            self.parent_cap_id != 0
                && self.parent_record_generation != 0
                && self.parent_cap_id != self.cap_id
                && self.root_cap_id != self.cap_id
        }
    }
}

/// Root-owned revocation watermark for one capability family.
///
/// The initial watermark is supplied by the caller (a future protected owner
/// would mint it); this candidate model does not mint or persist it. Held
/// privately so the only way to move it is [`RootRevocation::revoke`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootRevocation {
    root_cap_id: u64,
    generation: u64,
    closed: bool,
}

impl RootRevocation {
    /// Candidate owner state at a nonzero initial watermark.
    pub const fn new(root_cap_id: u64, generation: u64) -> Self {
        Self {
            root_cap_id,
            generation,
            closed: false,
        }
    }

    pub const fn root_cap_id(self) -> u64 {
        self.root_cap_id
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn is_closed(self) -> bool {
        self.closed
    }

    /// Explicit root revocation (`F13.Revoke`, candidate): advance the family
    /// watermark and return the new value.
    ///
    /// Every descendant issued under an older watermark and every permit
    /// validated under it is refused from now on without a descendant walk.
    /// A watermark of `u64::MAX` cannot be incremented: the root becomes
    /// permanently closed and `Err(Exhausted)` is returned, so a late record
    /// can never revalidate against a wrapped-to-zero watermark.
    pub fn revoke(&mut self) -> Result<u64, FamilyDenial> {
        if self.root_cap_id == 0 || self.generation == 0 {
            return Err(FamilyDenial::InvalidRecord);
        }
        if self.closed {
            return Err(FamilyDenial::RootClosed);
        }
        let Some(next) = self.generation.checked_add(1) else {
            self.closed = true;
            return Err(FamilyDenial::Exhausted);
        };
        self.generation = next;
        Ok(next)
    }
}

/// Explicit root-revocation entry point for the candidate model (the
/// `revoke_root` operation named by the F13 slice). Equivalent to
/// [`RootRevocation::revoke`]; no child-directed revoke exists in this model.
pub fn revoke_root(root: &mut RootRevocation) -> Result<u64, FamilyDenial> {
    root.revoke()
}

/// Candidate child request. It cannot name the root watermark; [`delegate`]
/// copies the root's current generation into the result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateRequest {
    pub cap_id: u64,
    pub record_generation: u64,
    pub holder: Identity,
    pub target: Identity,
    pub object_kind: u16,
    pub rights: u64,
    pub depth: u16,
    pub parent_cap_id: u64,
    pub parent_record_generation: u64,
    pub root_cap_id: u64,
}

fn check_root(
    root: &RootRevocation,
    record_root_cap_id: u64,
    observed_generation: u64,
) -> Result<(), FamilyDenial> {
    if root.root_cap_id == 0 || root.generation == 0 {
        return Err(FamilyDenial::InvalidRecord);
    }
    if root.root_cap_id != record_root_cap_id {
        return Err(FamilyDenial::RootMismatch);
    }
    if root.closed {
        return Err(FamilyDenial::RootClosed);
    }
    if root.generation != observed_generation {
        return Err(FamilyDenial::StaleGeneration);
    }
    Ok(())
}

/// Validate one attenuated delegation against its live parent record and the
/// current root watermark. Returns the candidate child record; nothing is
/// inserted, allocated or admitted here.
pub fn delegate(
    parent: &FamilyRecord,
    root: &RootRevocation,
    request: &DelegateRequest,
) -> Result<FamilyRecord, FamilyDenial> {
    if !parent.is_well_formed() {
        return Err(FamilyDenial::InvalidRecord);
    }
    check_root(root, parent.root_cap_id, parent.root_revocation_generation)?;
    // The child may only extend this exact parent, and the root id is fixed
    // for the whole family: an alternate parent/root is a relink attempt.
    if request.parent_cap_id != parent.cap_id || request.root_cap_id != parent.root_cap_id {
        return Err(FamilyDenial::ParentRelink);
    }
    if request.parent_record_generation != parent.record_generation {
        return Err(FamilyDenial::StaleGeneration);
    }
    if request.object_kind != parent.object_kind || request.target != parent.target {
        return Err(FamilyDenial::ScopeEscalation);
    }
    if request.rights == 0 || request.rights & !parent.rights != 0 {
        return Err(FamilyDenial::RightsEscalation);
    }
    let Some(expected_depth) = parent.depth.checked_add(1) else {
        return Err(FamilyDenial::DepthExceeded);
    };
    if expected_depth > CAP_FAMILY_MAX_DEPTH {
        return Err(FamilyDenial::DepthExceeded);
    }
    if request.depth != expected_depth {
        return Err(FamilyDenial::DepthMismatch);
    }
    if request.cap_id == 0
        || request.record_generation == 0
        || request.cap_id == parent.cap_id
        || request.cap_id == parent.root_cap_id
        || !request.holder.valid()
    {
        return Err(FamilyDenial::InvalidRequest);
    }
    let child = FamilyRecord {
        cap_id: request.cap_id,
        record_generation: request.record_generation,
        holder: request.holder,
        target: request.target,
        object_kind: request.object_kind,
        rights: request.rights,
        depth: request.depth,
        parent_cap_id: parent.cap_id,
        parent_record_generation: parent.record_generation,
        root_cap_id: parent.root_cap_id,
        root_revocation_generation: root.generation,
    };
    if !child.is_well_formed() {
        return Err(FamilyDenial::InvalidRequest);
    }
    Ok(child)
}

/// A successful candidate check, bound to the exact [`FamilyRecord`] and root
/// watermark it observed. Private fields: it can only come from
/// [`validate_use`]. It is not a reusable authorization token; pass it to
/// [`admit_use`] at the real gate.
///
/// The whole validated record is retained and compared at admission, not a
/// hand-maintained subset of fields. Exact snapshot equality also covers any
/// field added to [`FamilyRecord`] later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedUse {
    record: FamilyRecord,
}

impl ValidatedUse {
    pub const fn cap_id(self) -> u64 {
        self.record.cap_id
    }

    pub const fn record_generation(self) -> u64 {
        self.record.record_generation
    }

    pub const fn object_kind(self) -> u16 {
        self.record.object_kind
    }

    pub const fn rights(self) -> u64 {
        self.record.rights
    }

    pub const fn depth(self) -> u16 {
        self.record.depth
    }

    pub const fn parent_cap_id(self) -> u64 {
        self.record.parent_cap_id
    }

    pub const fn parent_record_generation(self) -> u64 {
        self.record.parent_record_generation
    }

    pub const fn root_revocation_generation(self) -> u64 {
        self.record.root_revocation_generation
    }
}

/// Validate one use of a record for the authenticated holder and exact
/// current object identity at the root's current revocation watermark.
pub fn validate_use(
    record: &FamilyRecord,
    root: &RootRevocation,
    holder: Identity,
    target: Identity,
    required_rights: u64,
) -> Result<ValidatedUse, FamilyDenial> {
    if !record.is_well_formed() {
        return Err(FamilyDenial::InvalidRecord);
    }
    check_root(root, record.root_cap_id, record.root_revocation_generation)?;
    if holder != record.holder {
        return Err(FamilyDenial::HolderMismatch);
    }
    if target != record.target {
        return Err(FamilyDenial::StaleObject);
    }
    if required_rights == 0 || required_rights & !record.rights != 0 {
        return Err(FamilyDenial::RightsNotHeld);
    }
    Ok(ValidatedUse { record: *record })
}

/// Second, current-watermark check for a [`ValidatedUse`].
///
/// A permit validated before [`RootRevocation::revoke`] is refused here once
/// the watermark moved, so an ALLOW cannot be cached across revocation. The
/// real gate must run this check and its irreversible action together; this
/// single-owner value model does not supply that cross-CPU atomicity.
pub fn admit_use(
    permit: &ValidatedUse,
    record: &FamilyRecord,
    root: &RootRevocation,
) -> Result<(), FamilyDenial> {
    if !record.is_well_formed() {
        return Err(FamilyDenial::InvalidRecord);
    }
    // Bind every field the validation step observed. Comparing the whole
    // record snapshot also catches a well-formed reparent or depth /
    // object-kind change that a seven-field comparison would miss.
    if permit.record != *record {
        return Err(FamilyDenial::InvalidRequest);
    }
    check_root(
        root,
        permit.record.root_cap_id,
        permit.record.root_revocation_generation,
    )?;
    Ok(())
}
