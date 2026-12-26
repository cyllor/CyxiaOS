//! Candidate-only, unlinked F08 R7.10 `DeviceQuery` / `MediaCaptureBind` /
//! `DevicePowerApply` pure model.
//!
//! This is a sequential, allocation-free host model for a narrow slice of
//! `docs/design/v0.4/r7.10/modules/F08_Device_Inference_IO.md` (interfaces at
//! lines 26-30 and the media/power boundary at line 235; the latter also
//! names `R3-ICD-009` and `R3-ICD-010`):
//!
//! * [`DeviceIoModel::query`] returns a capability fact carrying the exact
//!   device `generation` and `capability_version` under which the fact was
//!   published. A missing fact is [`CapabilitySupport::Unknown`]: it is never
//!   inferred from a known capability name or an enum variant. A query for an
//!   absent device returns [`DeviceDenial::Unsupported`] without requiring any
//!   hardware. The same registration/publication/query calls run on a CPU-only
//!   host.
//! * [`DeviceIoModel::bind_capture`] requires a current device generation, a
//!   current capability version with an explicitly `Supported` media-capture
//!   fact, and an installed current authorization for the persistent
//!   [`DeviceIdentity`]. The accepted capture records its persistent identity,
//!   accepted buffer count and authorization generation. Per-device media and
//!   queue/buffer quotas are bounded; a failed bind consumes nothing. Dropping
//!   an unaccepted frame only increments a dropped counter and never releases
//!   an accepted buffer reference.
//! * [`DeviceIoModel::apply_power`] requires a current control-group record,
//!   control/transition epochs, proposal version and authorization generation.
//!   It checks every member's pinned device generation and current
//!   `CAP_POWER_APPLY` fact. It only returns [`PowerApplyStatus::Applied`] when
//!   every reported member outcome is `Applied`; partial success, a known
//!   failure or an unknown result leaves per-member obligations in `Pending` or
//!   `Unknown`.
//! * [`DeviceIoModel::request_reset`] needs the separate `SCOPE_DEVICE_RESET`
//!   authority. It bumps the device generation and capability version, clears
//!   capability facts (so they must be republished), and leaves every accepted
//!   capture and power obligation in place. Old-generation queries, binds and
//!   power applies are `Stale`; reset never proves completion.
//! * An instance name (`DeviceRegistration::instance_name`) is a diagnostic
//!   label only. Authorization lookup uses the persistent [`DeviceIdentity`],
//!   the scope and the installed generation. Two devices that share an
//!   instance name do not share authority, and an authorization that was never
//!   installed is denied even when all caller-supplied fields look plausible.
//!
//! F10 group power transitions use the read-only preflight, member readback
//! and reconciliation methods. The control owner must supply real observations.
//! This module provides no hardware driver, F01 enumeration, F03 DMA mapping,
//! F12 admission, F13 revocation, F14 recovery, syscall, wire ABI or persistence. All arrays are fixed-capacity and all `*_MAX*` constants are
//! local candidate bounds, not frozen design values. Frame admission, real
//! queue scheduling, cancellation/drain, completion/retirement proofs, floor
//! and cap checks, reset-domain proof and shared-device fencing are not
//! modelled. The design remains Proposed and every formal gate is NOT_RUN.

/// Schema version of this source-level candidate model (not an ABI or wire
/// schema).
pub const DEVICE_MODEL_VERSION: u16 = 1;

/// Maximum number of registered devices in one model instance.
pub const MAX_DEVICES: usize = 4;
/// Maximum capability slots per device.
pub const MAX_CAPABILITIES_PER_DEVICE: usize = 8;
/// Maximum installed device authorizations.
pub const MAX_AUTHORIZATIONS: usize = 8;
/// Maximum simultaneously accepted media captures (also the model's total
/// media-obligation array bound).
pub const MAX_CAPTURES: usize = 4;
/// Maximum accepted capture buffers across one device's captures.
pub const MAX_RESERVED_BUFFERS: u16 = 8;
/// Maximum control groups.
pub const MAX_POWER_GROUPS: usize = 2;
/// Maximum members of one control group.
pub const MAX_POWER_MEMBERS: usize = 3;
/// Maximum installed power authorizations.
pub const MAX_POWER_AUTHORIZATIONS: usize = 4;
/// Maximum outstanding power-apply obligations.
pub const MAX_POWER_OBLIGATIONS: usize = 4;
/// Maximum bounded affected-contract-set cardinality in one power apply.
pub const MAX_AFFECTED_CONTRACTS: u16 = 8;

/// Query authorization scope (capability facts).
pub const SCOPE_DEVICE_QUERY: u32 = 1;
/// Authorization scope for `MediaCaptureBind`.
pub const SCOPE_MEDIA_CAPTURE: u32 = 2;
/// Authorization scope for `DevicePowerApply`.
pub const SCOPE_DEVICE_POWER: u32 = 3;
/// Separate recovery scope for `ResetRequest`; ordinary callers must not hold
/// this in place of a query/media/power authorization.
pub const SCOPE_DEVICE_RESET: u32 = 4;

/// Capability fact: queue support.
pub const CAP_QUEUE: u16 = 1;
/// Capability fact: memory support.
pub const CAP_MEMORY: u16 = 2;
/// Capability fact: synchronization support.
pub const CAP_SYNC: u16 = 3;
/// Capability fact: stop support.
pub const CAP_STOP: u16 = 4;
/// Capability fact required by `MediaCaptureBind`.
pub const CAP_MEDIA_CAPTURE: u16 = 5;
/// Capability fact required by `DevicePowerApply`.
pub const CAP_POWER_APPLY: u16 = 6;

const NO_DEVICE: DeviceIdentity = DeviceIdentity { persistent_id: 0 };

/// Why a model operation was refused. The variants only name model outcomes;
/// they are not an errno or an ABI mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceDenial {
    /// The request is malformed (zero-sized input, unknown group, wrong
    /// outcome-list length, ...).
    Invalid,
    /// No current installed authorization for this caller/scope/device.
    Denied,
    /// A device, authorization, epoch, proposal or capability generation is
    /// older than the model's current value.
    Stale,
    /// A device or capability fact is absent/unsupported.
    Unsupported,
    /// A registration conflicts with an existing stable identity or group.
    Conflict,
    /// A fixed model bound or a per-device quota is exhausted.
    Capacity,
    /// The capability needed for this operation is not a known supported
    /// fact. Unknown is not permission to proceed.
    Unknown,
}

/// A persistent device identity. Authorization and capture obligations bind
/// this identity; an instance name is never substituted for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub persistent_id: u64,
}

/// The result of one capability-fact query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilitySupport {
    Supported,
    Unsupported,
    Unknown,
}

/// One versioned capability fact. `version` must equal the device's current
/// `capability_version` when it is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityFact {
    pub capability: u16,
    pub support: CapabilitySupport,
    pub version: u64,
}

/// Device registration. `instance_name` is a display/diagnostic label only;
/// no authorization lookup reads it. `media_limit` and `queue_limit` are local
/// candidate quotas (they must fit the fixed model arrays).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRegistration {
    pub identity: DeviceIdentity,
    pub instance_name: u64,
    pub generation: u64,
    pub capability_version: u64,
    pub media_limit: u8,
    pub queue_limit: u16,
}

/// An installed device authorization: caller, scope, persistent device,
/// device generation and authorization generation. Changing the generation is
/// the only way to make an old supplied value stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authorization {
    pub principal: u64,
    pub scope: u32,
    pub device: DeviceIdentity,
    pub device_generation: u64,
    pub authorization_generation: u64,
}

/// `DeviceQuery` request: the caller's authorization plus the exact snapshot
/// generation/version the caller expects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceQueryRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub capability: u16,
}

/// `DeviceQuery` answer. The fact always carries the exact device generation
/// and capability version it came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceQueryAnswer {
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub capability: u16,
    pub support: CapabilitySupport,
}

/// `MediaCaptureBind` request. The stable descriptor fields must be non-zero;
/// the authorization is the current permit for this device and scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureBindRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub stream_profile_version: u64,
    pub source_generation: u64,
    pub data_policy_version: u64,
    pub buffers: u16,
}

/// Opaque capture reference returned by an accepted bind. It names an
/// obligation, not a frame or a completion receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureToken {
    pub capture_ref: u64,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub authorization_generation: u64,
    pub stream_profile_version: u64,
    pub source_generation: u64,
}

/// An accepted capture obligation. It remains in the model after a reset:
/// this slice has no completion or retirement path, so accepted buffers can
/// never be released by a spoofed local operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureObligation {
    pub capture_ref: u64,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub authorization_generation: u64,
    pub stream_profile_version: u64,
    pub source_generation: u64,
    pub data_policy_version: u64,
    pub accepted_buffers: u16,
    pub unaccepted_frames_dropped: u32,
}

/// `ResetRequest` must carry the separate recovery scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceResetRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
}

/// Model result of a reset attempt. It is not a hardware reset proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceResetReceipt {
    pub identity: DeviceIdentity,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub new_capability_version: u64,
}

/// Control-group generation values. Every apply must name the current values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerGroup {
    pub group_id: u64,
    pub control_epoch: u64,
    pub transition_epoch: u64,
    pub proposal_version: u64,
}

/// A power authorization is bound to a group, control epoch and generation.
/// It is distinct from the per-device `Authorization` above.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerAuthorization {
    pub principal: u64,
    pub group_id: u64,
    pub control_epoch: u64,
    pub authorization_generation: u64,
}

/// `DevicePowerApply` request. `affected_contracts` is the bounded size of the
/// affected contract set; the set contents are not modelled here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerApplyRequest {
    pub authority: PowerAuthorization,
    pub group_id: u64,
    pub control_epoch: u64,
    pub transition_epoch: u64,
    pub proposal_version: u64,
    pub affected_contracts: u16,
}

/// Per-member result supplied by the future real owner adapter. This model
/// does not observe hardware, so these are inputs, not evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerMemberOutcome {
    Applied,
    Failed,
    Pending,
    Unknown,
}

/// One member of a control owner's readback for a specific power request.
/// The adapter supplies a measurement or Unknown, never the proposed value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerMemberReadback {
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub outcome: PowerMemberOutcome,
}

/// Aggregate result. Partial success never becomes `Applied`; any `Unknown`
/// dominates and the rest remains `Pending`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerApplyStatus {
    Applied,
    Pending,
    Unknown,
}

/// State of one retained power-apply obligation. A known `Failed` outcome is
/// still a duty to reconcile and is kept as `Pending`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerObligationState {
    Pending,
    Unknown,
}

/// A retained per-member power-apply obligation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerObligationMember {
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub state: PowerObligationState,
}

/// A retained power-apply obligation. `members` only holds non-`Applied`
/// member entries; `member_count` is the number of populated entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerApplyObligation {
    pub obligation_ref: u64,
    pub authority: PowerAuthorization,
    pub group_id: u64,
    pub control_epoch: u64,
    pub transition_epoch: u64,
    pub proposal_version: u64,
    pub affected_contracts: u16,
    pub member_count: u8,
    pub members: [Option<PowerObligationMember>; MAX_POWER_MEMBERS],
}

/// Result of one `DevicePowerApply` call. `obligation_ref` is `Some` exactly
/// when at least one member outcome was not `Applied`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerApplyReceipt {
    pub status: PowerApplyStatus,
    pub applied: u8,
    pub pending: u8,
    pub unknown: u8,
    pub failed: u8,
    pub obligation_ref: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DeviceRecord {
    identity: DeviceIdentity,
    instance_name: u64,
    generation: u64,
    capability_version: u64,
    media_limit: u8,
    queue_limit: u16,
    capabilities: [Option<CapabilityFact>; MAX_CAPABILITIES_PER_DEVICE],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PowerGroupRecord {
    group_id: u64,
    control_epoch: u64,
    transition_epoch: u64,
    proposal_version: u64,
    member_count: u8,
    members: [DeviceIdentity; MAX_POWER_MEMBERS],
    member_generations: [u64; MAX_POWER_MEMBERS],
    // Retain finalization in the registry across F10 adapter lifetimes.
    completed: Option<PowerApplyRequest>,
}

/// The sequential pure model. No method touches a physical device, mapping,
/// interrupt or syscall table.
#[derive(Clone, Copy)]
pub struct DeviceIoModel {
    devices: [Option<DeviceRecord>; MAX_DEVICES],
    authorizations: [Option<Authorization>; MAX_AUTHORIZATIONS],
    captures: [Option<CaptureObligation>; MAX_CAPTURES],
    next_capture_ref: u64,
    power_groups: [Option<PowerGroupRecord>; MAX_POWER_GROUPS],
    power_authorizations: [Option<PowerAuthorization>; MAX_POWER_AUTHORIZATIONS],
    // Keep the last generation on revocation. Reinstalling a copied
    // authorization must not restore the right to apply or reconcile.
    power_revoked: [bool; MAX_POWER_AUTHORIZATIONS],
    power_obligations: [Option<PowerApplyObligation>; MAX_POWER_OBLIGATIONS],
    next_power_obligation_ref: u64,
}

fn is_known_scope(scope: u32) -> bool {
    matches!(
        scope,
        SCOPE_DEVICE_QUERY | SCOPE_MEDIA_CAPTURE | SCOPE_DEVICE_POWER | SCOPE_DEVICE_RESET
    )
}

fn capability_support(device: &DeviceRecord, capability: u16) -> CapabilitySupport {
    for fact in device.capabilities.iter().flatten() {
        if fact.capability == capability {
            return if fact.version == device.capability_version {
                fact.support
            } else {
                CapabilitySupport::Unknown
            };
        }
    }
    CapabilitySupport::Unknown
}

impl Default for DeviceIoModel {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceIoModel {
    /// Empty model. CPU-only; no hardware or external owner is contacted.
    pub const fn new() -> Self {
        Self {
            devices: [None; MAX_DEVICES],
            authorizations: [None; MAX_AUTHORIZATIONS],
            captures: [None; MAX_CAPTURES],
            next_capture_ref: 0,
            power_groups: [None; MAX_POWER_GROUPS],
            power_authorizations: [None; MAX_POWER_AUTHORIZATIONS],
            power_revoked: [false; MAX_POWER_AUTHORIZATIONS],
            power_obligations: [None; MAX_POWER_OBLIGATIONS],
            next_power_obligation_ref: 0,
        }
    }

    fn device_index(&self, identity: DeviceIdentity) -> Option<usize> {
        (0..MAX_DEVICES)
            .find(|&index| self.devices[index].is_some_and(|device| device.identity == identity))
    }

    fn power_group_index(&self, group_id: u64) -> Option<usize> {
        (0..MAX_POWER_GROUPS)
            .find(|&index| self.power_groups[index].is_some_and(|group| group.group_id == group_id))
    }

    fn check_authorization(
        &self,
        supplied: &Authorization,
        required_scope: u32,
        identity: DeviceIdentity,
        current_generation: u64,
    ) -> Result<(), DeviceDenial> {
        if supplied.device != identity || supplied.scope != required_scope {
            return Err(DeviceDenial::Denied);
        }
        let stored = self
            .authorizations
            .iter()
            .flatten()
            .find(|stored| {
                stored.principal == supplied.principal
                    && stored.scope == supplied.scope
                    && stored.device == supplied.device
            })
            .copied();
        let Some(stored) = stored else {
            return Err(DeviceDenial::Denied);
        };
        if stored.authorization_generation != supplied.authorization_generation
            || stored.device_generation != supplied.device_generation
        {
            return Err(DeviceDenial::Stale);
        }
        if stored.device_generation != current_generation {
            return Err(DeviceDenial::Stale);
        }
        Ok(())
    }

    fn check_power_authorization(
        &self,
        supplied: &PowerAuthorization,
        group: &PowerGroupRecord,
    ) -> Result<(), DeviceDenial> {
        if supplied.group_id != group.group_id {
            return Err(DeviceDenial::Denied);
        }
        let stored = self
            .power_authorizations
            .iter()
            .zip(self.power_revoked.iter())
            .find_map(|(entry, revoked)| {
                let stored = (*entry)?;
                (!revoked
                    && stored.principal == supplied.principal
                    && stored.group_id == supplied.group_id)
                    .then_some(stored)
            });
        let Some(stored) = stored else {
            return Err(DeviceDenial::Denied);
        };
        if stored.authorization_generation != supplied.authorization_generation
            || stored.control_epoch != supplied.control_epoch
        {
            return Err(DeviceDenial::Stale);
        }
        if stored.control_epoch != group.control_epoch {
            return Err(DeviceDenial::Stale);
        }
        Ok(())
    }

    /// Register a device and its local quota bounds. Duplicate persistent ids
    /// are refused; duplicate instance names are allowed and carry no
    /// authority.
    pub fn register_device(
        &mut self,
        registration: DeviceRegistration,
    ) -> Result<(), DeviceDenial> {
        if registration.identity.persistent_id == 0
            || registration.generation == 0
            || registration.capability_version == 0
            || registration.media_limit == 0
            || registration.queue_limit == 0
        {
            return Err(DeviceDenial::Invalid);
        }
        if registration.media_limit as usize > MAX_CAPTURES
            || registration.queue_limit > MAX_RESERVED_BUFFERS
        {
            return Err(DeviceDenial::Capacity);
        }
        if self
            .devices
            .iter()
            .flatten()
            .any(|device| device.identity == registration.identity)
        {
            return Err(DeviceDenial::Conflict);
        }
        let Some(slot) = self.devices.iter().position(|device| device.is_none()) else {
            return Err(DeviceDenial::Capacity);
        };
        self.devices[slot] = Some(DeviceRecord {
            identity: registration.identity,
            instance_name: registration.instance_name,
            generation: registration.generation,
            capability_version: registration.capability_version,
            media_limit: registration.media_limit,
            queue_limit: registration.queue_limit,
            capabilities: [None; MAX_CAPABILITIES_PER_DEVICE],
        });
        Ok(())
    }

    /// Publish one versioned capability fact as the F01/fact owner would.
    /// There is no hardware call: the caller supplies the observed fact.
    /// Capability versions are fixed by registration/reset in this model.
    pub fn publish_capability(
        &mut self,
        identity: DeviceIdentity,
        device_generation: u64,
        capability_version: u64,
        capability: u16,
        support: CapabilitySupport,
    ) -> Result<(), DeviceDenial> {
        if capability == 0 {
            return Err(DeviceDenial::Invalid);
        }
        let Some(index) = self.device_index(identity) else {
            return Err(DeviceDenial::Unsupported);
        };
        let Some(device) = self.devices[index].as_mut() else {
            return Err(DeviceDenial::Unsupported);
        };
        if device.generation != device_generation {
            return Err(DeviceDenial::Stale);
        }
        if device.capability_version != capability_version {
            return Err(DeviceDenial::Conflict);
        }
        let fact = CapabilityFact {
            capability,
            support,
            version: capability_version,
        };
        let mut free = None;
        for slot in 0..MAX_CAPABILITIES_PER_DEVICE {
            if let Some(existing) = device.capabilities[slot] {
                if existing.capability == capability {
                    device.capabilities[slot] = Some(fact);
                    return Ok(());
                }
            } else if free.is_none() {
                free = Some(slot);
            }
        }
        let Some(free) = free else {
            return Err(DeviceDenial::Capacity);
        };
        device.capabilities[free] = Some(fact);
        Ok(())
    }

    /// Install or replace a device authorization. A lower authorization
    /// generation cannot replace a higher one; a generated replacement makes
    /// copies of the previous authorization stale.
    pub fn install_authorization(
        &mut self,
        authorization: Authorization,
    ) -> Result<(), DeviceDenial> {
        if authorization.principal == 0
            || authorization.authorization_generation == 0
            || !is_known_scope(authorization.scope)
        {
            return Err(DeviceDenial::Invalid);
        }
        let Some(index) = self.device_index(authorization.device) else {
            return Err(DeviceDenial::Unsupported);
        };
        let Some(device) = self.devices[index] else {
            return Err(DeviceDenial::Unsupported);
        };
        if device.generation != authorization.device_generation {
            return Err(DeviceDenial::Stale);
        }
        let existing = self.authorizations.iter().position(|stored| {
            stored.is_some_and(|stored| {
                stored.principal == authorization.principal
                    && stored.scope == authorization.scope
                    && stored.device == authorization.device
            })
        });
        if let Some(slot) = existing {
            let stored = self.authorizations[slot].expect("matched slot is occupied");
            if authorization.authorization_generation < stored.authorization_generation {
                return Err(DeviceDenial::Stale);
            }
            if authorization.authorization_generation == stored.authorization_generation
                && authorization != stored
            {
                return Err(DeviceDenial::Stale);
            }
            self.authorizations[slot] = Some(authorization);
            return Ok(());
        }
        let Some(slot) = self.authorizations.iter().position(Option::is_none) else {
            return Err(DeviceDenial::Capacity);
        };
        self.authorizations[slot] = Some(authorization);
        Ok(())
    }

    /// Revoke exactly one installed authorization. Accepted capture and power
    /// obligations remain; only new operations lose this authority.
    pub fn revoke_authorization(
        &mut self,
        authorization: &Authorization,
    ) -> Result<(), DeviceDenial> {
        let slot = self.authorizations.iter().position(|stored| {
            stored.is_some_and(|stored| {
                stored.principal == authorization.principal
                    && stored.scope == authorization.scope
                    && stored.device == authorization.device
            })
        });
        let Some(slot) = slot else {
            return Err(DeviceDenial::Denied);
        };
        if self.authorizations[slot] != Some(*authorization) {
            return Err(DeviceDenial::Stale);
        }
        self.authorizations[slot] = None;
        Ok(())
    }

    /// `DeviceQuery`: return a capability fact with its exact generation and
    /// capability version. Missing facts are explicit `Unknown`, and an
    /// absent device is `Unsupported` with no hardware access.
    pub fn query(&self, request: &DeviceQueryRequest) -> Result<DeviceQueryAnswer, DeviceDenial> {
        let Some(index) = self.device_index(request.identity) else {
            return Err(DeviceDenial::Unsupported);
        };
        let Some(device) = self.devices[index] else {
            return Err(DeviceDenial::Unsupported);
        };
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_QUERY,
            request.identity,
            device.generation,
        )?;
        if request.device_generation != device.generation
            || request.capability_version != device.capability_version
        {
            return Err(DeviceDenial::Stale);
        }
        Ok(DeviceQueryAnswer {
            identity: device.identity,
            device_generation: device.generation,
            capability_version: device.capability_version,
            capability: request.capability,
            support: capability_support(&device, request.capability),
        })
    }

    /// `MediaCaptureBind`: validate the current capability, both generation
    /// values and the current authorization, then retain a bounded capture
    /// obligation. A failed bind consumes no quota and allocates no ref.
    pub fn bind_capture(
        &mut self,
        request: &CaptureBindRequest,
    ) -> Result<CaptureToken, DeviceDenial> {
        if request.buffers == 0
            || request.stream_profile_version == 0
            || request.source_generation == 0
            || request.data_policy_version == 0
        {
            return Err(DeviceDenial::Invalid);
        }
        let Some(index) = self.device_index(request.identity) else {
            return Err(DeviceDenial::Unsupported);
        };
        let Some(device) = self.devices[index] else {
            return Err(DeviceDenial::Unsupported);
        };
        self.check_authorization(
            &request.authority,
            SCOPE_MEDIA_CAPTURE,
            request.identity,
            device.generation,
        )?;
        if request.device_generation != device.generation
            || request.capability_version != device.capability_version
        {
            return Err(DeviceDenial::Stale);
        }
        match capability_support(&device, CAP_MEDIA_CAPTURE) {
            CapabilitySupport::Supported => {}
            CapabilitySupport::Unsupported => return Err(DeviceDenial::Unsupported),
            CapabilitySupport::Unknown => return Err(DeviceDenial::Unknown),
        }
        if self.capture_count_for(request.identity) >= device.media_limit as usize {
            return Err(DeviceDenial::Capacity);
        }
        if self
            .reserved_buffers(request.identity)
            .saturating_add(request.buffers)
            > device.queue_limit
        {
            return Err(DeviceDenial::Capacity);
        }
        let capture_ref = self
            .next_capture_ref
            .checked_add(1)
            .ok_or(DeviceDenial::Capacity)?;
        let Some(slot) = self.captures.iter().position(|capture| capture.is_none()) else {
            return Err(DeviceDenial::Capacity);
        };
        self.captures[slot] = Some(CaptureObligation {
            capture_ref,
            identity: request.identity,
            device_generation: request.device_generation,
            authorization_generation: request.authority.authorization_generation,
            stream_profile_version: request.stream_profile_version,
            source_generation: request.source_generation,
            data_policy_version: request.data_policy_version,
            accepted_buffers: request.buffers,
            unaccepted_frames_dropped: 0,
        });
        self.next_capture_ref = capture_ref;
        Ok(CaptureToken {
            capture_ref,
            identity: request.identity,
            device_generation: request.device_generation,
            authorization_generation: request.authority.authorization_generation,
            stream_profile_version: request.stream_profile_version,
            source_generation: request.source_generation,
        })
    }

    /// Read one accepted capture obligation by reference.
    pub fn capture(&self, capture_ref: u64) -> Option<CaptureObligation> {
        self.captures
            .iter()
            .flatten()
            .find(|capture| capture.capture_ref == capture_ref)
            .copied()
    }

    /// Number of accepted capture obligations in the model.
    pub fn capture_count(&self) -> usize {
        self.captures.iter().flatten().count()
    }

    /// Number of accepted captures for one persistent identity.
    pub fn capture_count_for(&self, identity: DeviceIdentity) -> usize {
        self.captures
            .iter()
            .flatten()
            .filter(|capture| capture.identity == identity)
            .count()
    }

    /// Sum of accepted capture buffers for one persistent identity.
    pub fn reserved_buffers(&self, identity: DeviceIdentity) -> u16 {
        let mut total = 0u16;
        for capture in self.captures.iter().flatten() {
            if capture.identity == identity {
                total = total.saturating_add(capture.accepted_buffers);
            }
        }
        total
    }

    /// Record that an unaccepted frame was dropped. This never changes the
    /// accepted buffer count, capture count or obligations. A token from an
    /// old device generation is stale instead of silently changing quota.
    pub fn note_unaccepted_frame_drop(
        &mut self,
        token: &CaptureToken,
    ) -> Result<CaptureObligation, DeviceDenial> {
        let Some(slot) = self.captures.iter().position(|capture| {
            capture.is_some_and(|capture| capture.capture_ref == token.capture_ref)
        }) else {
            return Err(DeviceDenial::Invalid);
        };
        let Some(record) = self.captures[slot] else {
            return Err(DeviceDenial::Invalid);
        };
        if record.identity != token.identity
            || record.device_generation != token.device_generation
            || record.authorization_generation != token.authorization_generation
            || record.stream_profile_version != token.stream_profile_version
            || record.source_generation != token.source_generation
        {
            return Err(DeviceDenial::Stale);
        }
        let Some(index) = self.device_index(record.identity) else {
            return Err(DeviceDenial::Stale);
        };
        let Some(device) = self.devices[index] else {
            return Err(DeviceDenial::Stale);
        };
        if device.generation != record.device_generation {
            return Err(DeviceDenial::Stale);
        }
        let Some(record) = self.captures[slot].as_mut() else {
            return Err(DeviceDenial::Invalid);
        };
        record.unaccepted_frames_dropped = record.unaccepted_frames_dropped.saturating_add(1);
        Ok(*record)
    }

    /// `ResetRequest`: require the separate recovery scope, bump generation
    /// and capability version, clear capability facts, and keep every accepted
    /// capture/power obligation. This is not a hardware reset proof and does
    /// not advance a real reset domain.
    pub fn request_reset(
        &mut self,
        request: &DeviceResetRequest,
    ) -> Result<DeviceResetReceipt, DeviceDenial> {
        let Some(index) = self.device_index(request.identity) else {
            return Err(DeviceDenial::Unsupported);
        };
        let Some(device) = self.devices[index] else {
            return Err(DeviceDenial::Unsupported);
        };
        if request.device_generation != device.generation {
            return Err(DeviceDenial::Stale);
        }
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_RESET,
            request.identity,
            device.generation,
        )?;
        let previous_generation = device.generation;
        let Some(new_generation) = device.generation.checked_add(1) else {
            return Err(DeviceDenial::Capacity);
        };
        let Some(new_capability_version) = device.capability_version.checked_add(1) else {
            return Err(DeviceDenial::Capacity);
        };
        let Some(device) = self.devices[index].as_mut() else {
            return Err(DeviceDenial::Unsupported);
        };
        device.generation = new_generation;
        device.capability_version = new_capability_version;
        device.capabilities = [None; MAX_CAPABILITIES_PER_DEVICE];
        Ok(DeviceResetReceipt {
            identity: request.identity,
            previous_generation,
            new_generation,
            new_capability_version,
        })
    }

    /// Register one control group with its current generation values and pin
    /// every member's persistent identity and device generation. Member
    /// membership is checked against the live device registry at apply time.
    pub fn register_power_group(
        &mut self,
        group: PowerGroup,
        members: &[DeviceIdentity],
    ) -> Result<(), DeviceDenial> {
        if group.group_id == 0
            || group.control_epoch == 0
            || group.transition_epoch == 0
            || group.proposal_version == 0
            || members.is_empty()
        {
            return Err(DeviceDenial::Invalid);
        }
        if members.len() > MAX_POWER_MEMBERS {
            return Err(DeviceDenial::Capacity);
        }
        if self.power_group_index(group.group_id).is_some() {
            return Err(DeviceDenial::Conflict);
        }
        let mut member_records = [NO_DEVICE; MAX_POWER_MEMBERS];
        let mut member_generations = [0u64; MAX_POWER_MEMBERS];
        for (slot, identity) in members.iter().enumerate() {
            if member_records[..slot].contains(identity) {
                return Err(DeviceDenial::Invalid);
            }
            // An intersecting influence set belongs to the same physical
            // control group. A reset changes the device incarnation, but
            // cannot release another group's outstanding control effects.
            if self
                .power_groups
                .iter()
                .flatten()
                .any(|held| held.members[..usize::from(held.member_count)].contains(identity))
            {
                return Err(DeviceDenial::Conflict);
            }
            let Some(index) = self.device_index(*identity) else {
                return Err(DeviceDenial::Unsupported);
            };
            let Some(device) = self.devices[index] else {
                return Err(DeviceDenial::Unsupported);
            };
            member_records[slot] = *identity;
            member_generations[slot] = device.generation;
        }
        let Some(slot) = self.power_groups.iter().position(|group| group.is_none()) else {
            return Err(DeviceDenial::Capacity);
        };
        self.power_groups[slot] = Some(PowerGroupRecord {
            group_id: group.group_id,
            control_epoch: group.control_epoch,
            transition_epoch: group.transition_epoch,
            proposal_version: group.proposal_version,
            member_count: members.len() as u8,
            members: member_records,
            member_generations,
            completed: None,
        });
        Ok(())
    }

    /// Publish the control owner's next plan for an unchanged group. Only
    /// a completed whole-group readback can advance this transition. A
    /// changed influence set or control epoch requires fresh registration.
    pub fn publish_power_transition(
        &mut self,
        authority: &PowerAuthorization,
        next: PowerGroup,
    ) -> Result<(), DeviceDenial> {
        let index = self
            .power_group_index(next.group_id)
            .ok_or(DeviceDenial::Invalid)?;
        let current = self.power_groups[index].ok_or(DeviceDenial::Invalid)?;
        self.check_power_authorization(authority, &current)?;
        if next.control_epoch != current.control_epoch
            || next.transition_epoch <= current.transition_epoch
            || next.proposal_version <= current.proposal_version
        {
            return Err(DeviceDenial::Stale);
        }
        let completed = current.completed.ok_or(DeviceDenial::Conflict)?;
        if completed.authority.principal != authority.principal {
            return Err(DeviceDenial::Denied);
        }
        if self
            .power_obligations
            .iter()
            .flatten()
            .any(|held| held.group_id == next.group_id)
        {
            return Err(DeviceDenial::Conflict);
        }
        self.check_power_members(&current)?;
        self.power_groups[index] = Some(PowerGroupRecord {
            transition_epoch: next.transition_epoch,
            proposal_version: next.proposal_version,
            completed: None,
            ..current
        });
        Ok(())
    }

    /// Install or replace a power authorization for one group at the group's
    /// current control epoch. A lower authorization generation is stale.
    pub fn install_power_authorization(
        &mut self,
        authorization: PowerAuthorization,
    ) -> Result<(), DeviceDenial> {
        if authorization.principal == 0 || authorization.authorization_generation == 0 {
            return Err(DeviceDenial::Invalid);
        }
        let Some(index) = self.power_group_index(authorization.group_id) else {
            return Err(DeviceDenial::Invalid);
        };
        let Some(group) = self.power_groups[index] else {
            return Err(DeviceDenial::Invalid);
        };
        if group.control_epoch != authorization.control_epoch {
            return Err(DeviceDenial::Stale);
        }
        let mut free = None;
        for slot in 0..MAX_POWER_AUTHORIZATIONS {
            if let Some(existing) = self.power_authorizations[slot] {
                if existing.principal == authorization.principal
                    && existing.group_id == authorization.group_id
                {
                    if authorization.authorization_generation < existing.authorization_generation
                        || (self.power_revoked[slot]
                            && authorization.authorization_generation
                                == existing.authorization_generation)
                    {
                        return Err(DeviceDenial::Stale);
                    }
                    self.power_authorizations[slot] = Some(authorization);
                    self.power_revoked[slot] = false;
                    return Ok(());
                }
            } else if free.is_none() {
                free = Some(slot);
            }
        }
        let Some(free) = free else {
            return Err(DeviceDenial::Capacity);
        };
        self.power_authorizations[free] = Some(authorization);
        Ok(())
    }

    /// Close this grant without retiring any accepted member obligation.
    /// Only a strictly newer owner grant can reopen this principal/epoch.
    pub fn revoke_power_authorization(
        &mut self,
        authorization: &PowerAuthorization,
    ) -> Result<(), DeviceDenial> {
        let slot = self
            .power_authorizations
            .iter()
            .position(|stored| {
                stored.is_some_and(|stored| {
                    stored.group_id == authorization.group_id
                        && stored.principal == authorization.principal
                })
            })
            .ok_or(DeviceDenial::Denied)?;
        if self.power_authorizations[slot] != Some(*authorization) {
            return Err(DeviceDenial::Stale);
        }
        if self.power_revoked[slot] {
            return Err(DeviceDenial::Denied);
        }
        self.power_revoked[slot] = true;
        Ok(())
    }

    /// `DevicePowerApply`: validate current group/epochs/proposal,
    /// authorization generation and every member's pinned generation plus
    /// current `CAP_POWER_APPLY` fact. Partial/unknown outcomes retain bounded
    /// per-member obligations; only all-`Applied` reports success.
    pub fn apply_power(
        &mut self,
        request: &PowerApplyRequest,
        outcomes: &[PowerMemberOutcome],
    ) -> Result<PowerApplyReceipt, DeviceDenial> {
        self.record_power(request, outcomes, None)
    }

    /// Bind readbacks by device identity, not by arrival order. Outstanding
    /// work in the group must be queried by its original obligation key.
    pub fn apply_power_readback(
        &mut self,
        request: &PowerApplyRequest,
        readbacks: &[PowerMemberReadback],
    ) -> Result<PowerApplyReceipt, DeviceDenial> {
        if self
            .power_obligations
            .iter()
            .flatten()
            .any(|held| held.group_id == request.group_id)
        {
            return Err(DeviceDenial::Conflict);
        }
        self.record_readbacks(request, readbacks, None)
    }

    /// Reconcile a fresh whole-group observation without reissuing a command
    /// or allocating a second slot. The same principal may present a newer
    /// installed grant for the same group and control epoch. Invalid
    /// observations leave custody intact.
    pub fn reconcile_power_readback(
        &mut self,
        request: &PowerApplyRequest,
        obligation_ref: u64,
        readbacks: &[PowerMemberReadback],
    ) -> Result<PowerApplyReceipt, DeviceDenial> {
        let slot = self
            .power_obligations
            .iter()
            .position(|item| {
                item.is_some_and(|held| {
                    held.obligation_ref == obligation_ref
                        && held.authority.principal == request.authority.principal
                        && held.authority.group_id == request.authority.group_id
                        && held.authority.control_epoch == request.authority.control_epoch
                        && held.authority.authorization_generation
                            <= request.authority.authorization_generation
                        && held.group_id == request.group_id
                        && held.control_epoch == request.control_epoch
                        && held.transition_epoch == request.transition_epoch
                        && held.proposal_version == request.proposal_version
                        && held.affected_contracts == request.affected_contracts
                })
            })
            .ok_or(DeviceDenial::Stale)?;
        self.record_readbacks(request, readbacks, Some((slot, obligation_ref)))
    }

    fn record_readbacks(
        &mut self,
        request: &PowerApplyRequest,
        readbacks: &[PowerMemberReadback],
        prior: Option<(usize, u64)>,
    ) -> Result<PowerApplyReceipt, DeviceDenial> {
        let index = self
            .power_group_index(request.group_id)
            .ok_or(DeviceDenial::Invalid)?;
        let group = self.power_groups[index].ok_or(DeviceDenial::Invalid)?;
        self.check_power_authorization(&request.authority, &group)?;
        let n = usize::from(group.member_count);
        if readbacks.len() != n {
            return Err(DeviceDenial::Invalid);
        }
        let mut outcomes = [PowerMemberOutcome::Unknown; MAX_POWER_MEMBERS];
        for (index, identity) in group.members[..n].iter().enumerate() {
            // The registration has no duplicate identities. Exact cardinality
            // and a match for every member also exclude duplicate readbacks.
            let read = readbacks
                .iter()
                .find(|read| read.identity == *identity)
                .ok_or(DeviceDenial::Invalid)?;
            let device = self
                .device_index(*identity)
                .and_then(|i| self.devices[i])
                .ok_or(DeviceDenial::Unsupported)?;
            if read.device_generation != device.generation
                || read.capability_version != device.capability_version
            {
                return Err(DeviceDenial::Stale);
            }
            outcomes[index] = read.outcome;
        }
        let receipt = self.record_power(request, &outcomes[..n], prior)?;
        if receipt.status == PowerApplyStatus::Applied {
            self.power_groups[index] = Some(PowerGroupRecord {
                completed: Some(*request),
                ..group
            });
        }
        Ok(receipt)
    }

    /// Read-only preflight for F10. No reservation, device command or
    /// change of effective state occurs. Revalidate at the actual readback.
    pub fn check_power_request(&self, request: &PowerApplyRequest) -> Result<usize, DeviceDenial> {
        Ok(usize::from(self.checked_power_group(request)?.member_count))
    }

    fn checked_power_group(
        &self,
        request: &PowerApplyRequest,
    ) -> Result<PowerGroupRecord, DeviceDenial> {
        let Some(index) = self.power_group_index(request.group_id) else {
            return Err(DeviceDenial::Invalid);
        };
        let Some(group) = self.power_groups[index] else {
            return Err(DeviceDenial::Invalid);
        };
        if request.authority.group_id != group.group_id {
            return Err(DeviceDenial::Denied);
        }
        self.check_power_authorization(&request.authority, &group)?;
        if group.completed.is_some()
            || request.control_epoch != group.control_epoch
            || request.transition_epoch != group.transition_epoch
            || request.proposal_version != group.proposal_version
        {
            return Err(DeviceDenial::Stale);
        }
        if request.affected_contracts == 0 {
            return Err(DeviceDenial::Invalid);
        }
        if request.affected_contracts > MAX_AFFECTED_CONTRACTS {
            return Err(DeviceDenial::Capacity);
        }
        self.check_power_members(&group)?;
        Ok(group)
    }

    fn check_power_members(&self, group: &PowerGroupRecord) -> Result<(), DeviceDenial> {
        for member in 0..group.member_count as usize {
            let identity = group.members[member];
            let Some(device_index) = self.device_index(identity) else {
                return Err(DeviceDenial::Unsupported);
            };
            let Some(device) = self.devices[device_index] else {
                return Err(DeviceDenial::Unsupported);
            };
            if device.generation != group.member_generations[member] {
                return Err(DeviceDenial::Stale);
            }
            match capability_support(&device, CAP_POWER_APPLY) {
                CapabilitySupport::Supported => {}
                CapabilitySupport::Unsupported => return Err(DeviceDenial::Unsupported),
                CapabilitySupport::Unknown => return Err(DeviceDenial::Unknown),
            }
        }

        Ok(())
    }

    fn record_power(
        &mut self,
        request: &PowerApplyRequest,
        outcomes: &[PowerMemberOutcome],
        prior: Option<(usize, u64)>,
    ) -> Result<PowerApplyReceipt, DeviceDenial> {
        let group = self.checked_power_group(request)?;
        if outcomes.len() != group.member_count as usize {
            return Err(DeviceDenial::Invalid);
        }

        let mut applied = 0u8;
        let mut pending = 0u8;
        let mut unknown = 0u8;
        let mut failed = 0u8;
        let mut member_count = 0u8;
        let mut members = [None; MAX_POWER_MEMBERS];
        for (member, outcome) in outcomes.iter().enumerate() {
            let obligation = match *outcome {
                PowerMemberOutcome::Applied => {
                    applied += 1;
                    None
                }
                PowerMemberOutcome::Pending => {
                    pending += 1;
                    Some(PowerObligationMember {
                        identity: group.members[member],
                        device_generation: group.member_generations[member],
                        state: PowerObligationState::Pending,
                    })
                }
                PowerMemberOutcome::Failed => {
                    failed += 1;
                    Some(PowerObligationMember {
                        identity: group.members[member],
                        device_generation: group.member_generations[member],
                        state: PowerObligationState::Pending,
                    })
                }
                PowerMemberOutcome::Unknown => {
                    unknown += 1;
                    Some(PowerObligationMember {
                        identity: group.members[member],
                        device_generation: group.member_generations[member],
                        state: PowerObligationState::Unknown,
                    })
                }
            };
            if let Some(obligation) = obligation {
                members[member_count as usize] = Some(obligation);
                member_count += 1;
            }
        }

        let status = if applied == group.member_count {
            PowerApplyStatus::Applied
        } else if unknown > 0 {
            PowerApplyStatus::Unknown
        } else {
            PowerApplyStatus::Pending
        };
        let obligation_ref = if applied == group.member_count {
            if let Some((slot, _)) = prior {
                self.power_obligations[slot] = None;
            }
            None
        } else {
            let (slot, obligation_ref) = if let Some(old) = prior {
                old
            } else {
                let slot = self
                    .power_obligations
                    .iter()
                    .position(Option::is_none)
                    .ok_or(DeviceDenial::Capacity)?;
                let next = self
                    .next_power_obligation_ref
                    .checked_add(1)
                    .ok_or(DeviceDenial::Capacity)?;
                self.next_power_obligation_ref = next;
                (slot, next)
            };
            let original =
                self.power_obligations[slot].map_or(request.authority, |held| held.authority);
            self.power_obligations[slot] = Some(PowerApplyObligation {
                obligation_ref,
                authority: original,
                group_id: group.group_id,
                control_epoch: group.control_epoch,
                transition_epoch: group.transition_epoch,
                proposal_version: group.proposal_version,
                affected_contracts: request.affected_contracts,
                member_count,
                members,
            });
            Some(obligation_ref)
        };

        Ok(PowerApplyReceipt {
            status,
            applied,
            pending,
            unknown,
            failed,
            obligation_ref,
        })
    }

    /// Read one retained power-apply obligation.
    pub fn power_obligation(&self, obligation_ref: u64) -> Option<PowerApplyObligation> {
        self.power_obligations
            .iter()
            .flatten()
            .find(|obligation| obligation.obligation_ref == obligation_ref)
            .copied()
    }

    /// Number of retained power-apply obligations.
    pub fn power_obligation_count(&self) -> usize {
        self.power_obligations.iter().flatten().count()
    }
}
