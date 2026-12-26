//! Candidate-only, unlinked F08 R7.10 `Submit` / `QueryCompletion` /
//! `CancelDrain` pure model.
//!
//! This is a sequential, allocation-free host model for the narrow slice of
//! `docs/design/v0.4/r7.10/modules/F08_Device_Inference_IO.md` whose interface
//! family is at lines 26-30, whose queue/credit admission text is at line 138
//! and whose cancellation boundary is at line 232:
//!
//! * [`DeviceSubmitModel::submit`] binds the device generation, capability
//!   version, queue/queue generation, queue owner, submit key, opaque request
//!   digest, immutable input version, deadline and credit cost. It requires a
//!   current `SCOPE_DEVICE_SUBMIT` authorization and current `CAP_QUEUE` /
//!   `CAP_SYNC` facts. The same submit key with the same binding returns the
//!   original [`SubmitRef`] without consuming another slot or credit; a
//!   differing field is `Conflict`. An old authorization, device or queue
//!   generation is `Stale`; a missing/unsupported capability is never
//!   permission. A full queue/credit bound rejects with no partial effect.
//! * [`DeviceSubmitModel::submit_with_access`] additionally binds a protected
//!   F03 reservation at that same admission point. An exact retry must present
//!   the original binding. A queue completion alone never settles the view.
//!   [`DeviceSubmitModel::settle_access`] checks the retained binding and
//!   completion before handing the result back to the F03 stop owner.
//! * [`DeviceSubmitModel::query_completion`] only returns a fact that was
//!   published through [`DeviceSubmitModel::publish_completion`]; otherwise
//!   the answer is `Pending`. The immutable fact is `(seq, outcome)`, and an
//!   `Unknown` outcome stays `Unknown` (it is not `Success`). A stale device
//!   generation, a stale queue generation or a submit handle whose bindings
//!   do not match the stored submission is `Stale`; another device's handle
//!   is `Denied`.
//! * [`DeviceSubmitModel::cancel_drain`] is the queue form of CancelDrain.
//!   It closes new admissions and reports retained obligations plus counts.
//!   It is an intent only: it does not prove physical stop, does not release
//!   queue slots or credits and does not make an old completion fact
//!   unqueryable. [`DeviceSubmitModel::request_cancel`] is the operation
//!   form: it records the same intent under one compare-and-swap version. If
//!   a completion fact was already published, cancel returns it and changes
//!   nothing. A later authenticated completion may still record a real fact
//!   and the cancel intent stays visible; a stale CAS or sequence attempt is
//!   rejected. Cancel never turns a published result into success.
//! * Completions are published in the queue's dense `seq` order starting at
//!   1. A publication with a gap is `Sequence`; a sequence already consumed is
//!   `Stale`; an exact duplicate is idempotent (`AlreadyPublished`) and can
//!   never change the stored outcome. Completion publication needs the
//!   separate `SCOPE_DEVICE_COMPLETION` authority, so the submit authority
//!   the caller already holds cannot forge a result. Completions for different
//!   submissions may be published out of submit order and stay attributed to
//!   their own handle.
//! * [`DeviceSubmitModel::advance_device_generation`] is a narrow owner hook
//!   for an externally evidenced new device generation (it needs
//!   `SCOPE_DEVICE_RESET`). It clears capability facts and makes old queues,
//!   handles and authorizations stale without dropping retained obligations.
//!   It is not a reset request, not a stop proof and never releases credit.
//!
//! Every `MAX_*` value is a local candidate bound, not a frozen design value.
//! This is not a gate: there is no production caller, syscall number, wire
//! structure, CDI/LKC/DPT, driver, DMA, IOMMU, IRQ, F12/F13/F14
//! integration, hardware truth, deadline/timer, retirement or credit release.
//! The design remains Proposed and formal execution is NOT_RUN.

use crate::security::device_query_v040::CapabilityFact;
pub use crate::security::device_query_v040::{
    Authorization, CAP_QUEUE, CAP_SYNC, CapabilitySupport, DeviceIdentity, SCOPE_DEVICE_RESET,
};
use cyxia_contracts::device_access::{
    AccessIntent, AccessOutcome, AccessReservation, AccessSettlement, BoundAccess,
};

/// Schema version of this source-level pure model (not an ABI or wire schema).
pub const DEVICE_SUBMIT_MODEL_VERSION: u16 = 1;

/// Maximum registered devices in one model instance.
pub const MAX_DEVICES: usize = 4;
/// Maximum capability facts per device.
pub const MAX_CAPABILITIES_PER_DEVICE: usize = 8;
/// Maximum installed authorizations.
pub const MAX_AUTHORIZATIONS: usize = 12;
/// Maximum registered queues.
pub const MAX_QUEUES: usize = 4;
/// Maximum stored submission records (the model-wide capacity bound).
pub const MAX_SUBMISSIONS: usize = 8;

/// Candidate model-local scope for F08.Submit / QueryCompletion.
pub const SCOPE_DEVICE_SUBMIT: u32 = 5;
/// Candidate model-local scope for the trusted completion publisher.
pub const SCOPE_DEVICE_COMPLETION: u32 = 6;
/// Candidate model-local scope for F08.CancelDrain.
pub const SCOPE_DEVICE_CANCEL: u32 = 7;

const INITIAL_STATE_VERSION: u64 = 1;

/// Why a model operation was refused. These names are model outcomes, not
/// errno values, permission bits or an ABI mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitDenial {
    /// A zero/invalid field or malformed handle.
    Invalid,
    /// No current authorization for this principal/scope/device, or a queue
    /// owner mismatch.
    Denied,
    /// An authorization, device, queue or handle generation is older than the
    /// model's current value (including a CAS expectation that lost).
    Stale,
    /// A device or queue record is absent.
    Unsupported,
    /// A required capability fact is missing/unknown. Unknown is not
    /// permission to proceed.
    Unknown,
    /// The capability is published as unsupported.
    UnsupportedCapability,
    /// A submit key was reused with a different binding, or a different
    /// completion tried to replace an already published fact.
    Conflict,
    /// A fixed model bound, a queue slot/credit bound or a counter is full.
    Capacity,
    /// The queue has been closed by CancelDrain; new admissions are refused.
    Closed,
    /// The completion sequence is not the queue's next dense sequence.
    Sequence,
}

/// Result of a completion publication call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionPublicationResult {
    /// The first publication of this fact.
    Published(CompletionFact),
    /// An exact retry of a stored fact; nothing changed.
    AlreadyPublished(CompletionFact),
}

/// Durable value returned by an admitted or replayed Submit. It binds all
/// inputs that make the request stable and identifies one retained record.
/// It is not a physical completion or a DMA/stop receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitRef {
    pub submit_id: u64,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub queue_id: u64,
    pub queue_generation: u64,
    pub owner: u64,
    pub submit_key: u64,
    pub request_digest: u64,
    pub input_version: u64,
    pub deadline: u64,
    pub credits: u16,
}

impl SubmitRef {
    fn bind(self, intent: AccessIntent) -> BoundAccess {
        BoundAccess {
            intent,
            submit_id: self.submit_id,
            request_digest: self.request_digest,
            device_generation: self.device_generation,
            capability_version: self.capability_version,
            queue_id: self.queue_id,
            queue_generation: self.queue_generation,
        }
    }
}

/// Whether a Submit call admitted a fresh submission or replayed one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitDisposition {
    Admitted,
    Replayed,
}

/// Result of F08.Submit. `Replayed` returns the original identity and never
/// consumes another slot or credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitReceipt {
    pub submit: SubmitRef,
    pub disposition: SubmitDisposition,
}

/// Device registration for this model. `generation` and `capability_version`
/// are the values pinned by queues and handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitDeviceRegistration {
    pub identity: DeviceIdentity,
    pub generation: u64,
    pub capability_version: u64,
}

/// Queue registration. `slot_capacity` bounds the number of admitted
/// submissions for the lifetime of this model (there is no retirement path);
/// `credit_capacity` bounds the sum of admitted credit costs. Both bounds are
/// local candidate values. `owner` is the single principal allowed to submit
/// and query on this queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitQueueRegistration {
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub queue_id: u64,
    pub queue_generation: u64,
    pub owner: u64,
    pub slot_capacity: u16,
    pub credit_capacity: u16,
}

/// Input to F08.Submit. Every field is part of the stable request identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubmitRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub queue_id: u64,
    pub queue_generation: u64,
    pub owner: u64,
    pub submit_key: u64,
    pub request_digest: u64,
    pub input_version: u64,
    pub deadline: u64,
    pub credits: u16,
}

/// Completion outcome published by the trusted device completion publisher.
/// `Unknown` is a distinct outcome and never compares equal to `Success`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionOutcome {
    Success,
    Failed,
    Unknown,
}

impl CompletionOutcome {
    /// Only an explicit `Success` is success.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// One immutable published completion fact: the dense model-local sequence
/// and the outcome. It is not a physical-stop or receipt proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionFact {
    pub seq: u64,
    pub outcome: CompletionOutcome,
}

/// QueryCompletion answer. `Pending` is the only pre-publication state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionState {
    Pending,
    Published(CompletionFact),
}

/// Input to F08.QueryCompletion. The submit handle carries the device and
/// queue generations; the authority must be the current submit grant for the
/// same owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionQueryRequest {
    pub authority: Authorization,
    pub submit: SubmitRef,
}

/// Result of F08.QueryCompletion. `state_version` is the CAS expectation for
/// the next completion publication or per-operation cancel request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionReply {
    pub submit: SubmitRef,
    pub state: CompletionState,
    pub cancel_requested: bool,
    pub state_version: u64,
    pub reserved_credits: u16,
}

impl CompletionReply {
    /// Only an explicitly published `Success` fact is success. Pending and a
    /// published `Unknown` both return false.
    pub fn is_success(&self) -> bool {
        matches!(
            self.state,
            CompletionState::Published(fact) if fact.outcome.is_success()
        )
    }
}

/// Input to the trusted completion publisher. `expected_version` is the
/// single compare-and-swap word for the target submission; `seq` must be the
/// queue's next dense completion sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionPublication {
    pub authority: Authorization,
    pub submit: SubmitRef,
    pub seq: u64,
    pub outcome: CompletionOutcome,
    pub expected_version: u64,
}

/// Input to the queue form of F08.CancelDrain. It needs a current
/// `SCOPE_DEVICE_CANCEL` authorization and the exact device/queue binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancelDrainRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub capability_version: u64,
    pub queue_id: u64,
    pub queue_generation: u64,
    pub owner: u64,
}

/// Snapshot of one queue's retained obligations. `retained` counts every
/// admitted submission (none is retired by this slice) and is the sum of
/// `pending`, `cancel_requested`, `succeeded`, `failed` and `unknown`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrainProgress {
    pub identity: DeviceIdentity,
    pub queue_id: u64,
    pub queue_generation: u64,
    pub closed: bool,
    pub retained: u16,
    pub pending: u16,
    pub cancel_requested: u16,
    pub succeeded: u16,
    pub failed: u16,
    pub unknown: u16,
    pub slot_capacity: u16,
    pub slots_used: u16,
    pub credit_capacity: u16,
    pub credits_used: u16,
    pub next_completion_seq: u64,
}

/// Result of the queue form of CancelDrain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancelDrainReceipt {
    pub already_closed: bool,
    pub progress: DrainProgress,
}

/// Input to the operation form of F08.CancelDrain. The exact submit handle
/// and CAS expectation are required; a cancel is only an intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancelSubmissionRequest {
    pub authority: Authorization,
    pub submit: SubmitRef,
    pub expected_version: u64,
}

/// Result of a per-operation cancel intent. `AlreadyPublished` returns the
/// immutable fact and never replaces it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelSubmissionOutcome {
    Requested,
    AlreadyRequested,
    AlreadyPublished(CompletionFact),
}

/// Input to the owner hook that advances a device generation. This is a
/// model transition only: it is not a reset request and proves no stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationAdvanceRequest {
    pub authority: Authorization,
    pub identity: DeviceIdentity,
    pub device_generation: u64,
    pub new_device_generation: u64,
    pub new_capability_version: u64,
}

/// Result of a model generation advance. Old queues, handles and
/// authorizations become stale; no obligation or credit is released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationAdvanceReceipt {
    pub identity: DeviceIdentity,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub new_capability_version: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SubmitDeviceRecord {
    identity: DeviceIdentity,
    generation: u64,
    capability_version: u64,
    capabilities: [Option<CapabilityFact>; MAX_CAPABILITIES_PER_DEVICE],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QueueRecord {
    identity: DeviceIdentity,
    device_generation: u64,
    capability_version: u64,
    queue_id: u64,
    queue_generation: u64,
    owner: u64,
    slot_capacity: u16,
    credit_capacity: u16,
    slots_used: u16,
    credits_used: u16,
    closed: bool,
    next_completion_seq: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SubmissionRecord {
    submit: SubmitRef,
    access: Option<AccessIntent>,
    state_version: u64,
    completion: Option<CompletionFact>,
    cancel_requested: bool,
}

fn is_model_scope(scope: u32) -> bool {
    matches!(
        scope,
        SCOPE_DEVICE_SUBMIT | SCOPE_DEVICE_COMPLETION | SCOPE_DEVICE_CANCEL | SCOPE_DEVICE_RESET
    )
}

fn capability_support(device: &SubmitDeviceRecord, capability: u16) -> CapabilitySupport {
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

fn require_supported(device: &SubmitDeviceRecord, capability: u16) -> Result<(), SubmitDenial> {
    match capability_support(device, capability) {
        CapabilitySupport::Supported => Ok(()),
        CapabilitySupport::Unsupported => Err(SubmitDenial::UnsupportedCapability),
        CapabilitySupport::Unknown => Err(SubmitDenial::Unknown),
    }
}

fn submit_matches(reference: &SubmitRef, request: &SubmitRequest) -> bool {
    reference.identity == request.identity
        && reference.device_generation == request.device_generation
        && reference.capability_version == request.capability_version
        && reference.queue_id == request.queue_id
        && reference.queue_generation == request.queue_generation
        && reference.owner == request.owner
        && reference.submit_key == request.submit_key
        && reference.request_digest == request.request_digest
        && reference.input_version == request.input_version
        && reference.deadline == request.deadline
        && reference.credits == request.credits
}

/// Sequential pure model. No method touches a device, queue memory, DMA,
/// interrupt, scheduler, syscall table or persistent store.
#[derive(Clone, Copy)]
pub struct DeviceSubmitModel {
    devices: [Option<SubmitDeviceRecord>; MAX_DEVICES],
    authorizations: [Option<Authorization>; MAX_AUTHORIZATIONS],
    queues: [Option<QueueRecord>; MAX_QUEUES],
    submissions: [Option<SubmissionRecord>; MAX_SUBMISSIONS],
    next_submit_id: u64,
}

impl Default for DeviceSubmitModel {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceSubmitModel {
    /// Empty model. CPU-only; no hardware or external owner is contacted.
    pub const fn new() -> Self {
        Self {
            devices: [None; MAX_DEVICES],
            authorizations: [None; MAX_AUTHORIZATIONS],
            queues: [None; MAX_QUEUES],
            submissions: [None; MAX_SUBMISSIONS],
            next_submit_id: 0,
        }
    }

    fn device_index(&self, identity: DeviceIdentity) -> Option<usize> {
        (0..MAX_DEVICES)
            .find(|&index| self.devices[index].is_some_and(|device| device.identity == identity))
    }

    fn queue_index(&self, identity: DeviceIdentity, queue_id: u64) -> Option<usize> {
        (0..MAX_QUEUES).find(|&index| {
            self.queues[index]
                .is_some_and(|queue| queue.identity == identity && queue.queue_id == queue_id)
        })
    }

    fn submission_index(&self, submit_id: u64) -> Option<usize> {
        (0..MAX_SUBMISSIONS).find(|&index| {
            self.submissions[index].is_some_and(|record| record.submit.submit_id == submit_id)
        })
    }

    fn submission_index_by_key(&self, submit_key: u64) -> Option<usize> {
        (0..MAX_SUBMISSIONS).find(|&index| {
            self.submissions[index].is_some_and(|record| record.submit.submit_key == submit_key)
        })
    }

    fn check_authorization(
        &self,
        supplied: &Authorization,
        required_scope: u32,
        identity: DeviceIdentity,
        current_generation: u64,
    ) -> Result<(), SubmitDenial> {
        if supplied.principal == 0 || supplied.authorization_generation == 0 {
            return Err(SubmitDenial::Invalid);
        }
        if supplied.device != identity || supplied.scope != required_scope {
            return Err(SubmitDenial::Denied);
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
            return Err(SubmitDenial::Denied);
        };
        if stored.authorization_generation != supplied.authorization_generation
            || stored.device_generation != supplied.device_generation
        {
            return Err(SubmitDenial::Stale);
        }
        if stored.device_generation != current_generation {
            return Err(SubmitDenial::Stale);
        }
        Ok(())
    }

    /// Register a device generation/capability version. Duplicate persistent
    /// ids are refused; a new generation is installed only by
    /// [`Self::advance_device_generation`].
    pub fn register_device(
        &mut self,
        registration: SubmitDeviceRegistration,
    ) -> Result<(), SubmitDenial> {
        if registration.identity.persistent_id == 0
            || registration.generation == 0
            || registration.capability_version == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        if self.device_index(registration.identity).is_some() {
            return Err(SubmitDenial::Conflict);
        }
        let Some(slot) = self.devices.iter().position(Option::is_none) else {
            return Err(SubmitDenial::Capacity);
        };
        self.devices[slot] = Some(SubmitDeviceRecord {
            identity: registration.identity,
            generation: registration.generation,
            capability_version: registration.capability_version,
            capabilities: [None; MAX_CAPABILITIES_PER_DEVICE],
        });
        Ok(())
    }

    /// Publish one versioned capability fact as the F01/fact owner would.
    /// There is no hardware call: the caller supplies the observed fact.
    pub fn publish_capability(
        &mut self,
        identity: DeviceIdentity,
        device_generation: u64,
        capability_version: u64,
        capability: u16,
        support: CapabilitySupport,
    ) -> Result<(), SubmitDenial> {
        if capability == 0 {
            return Err(SubmitDenial::Invalid);
        }
        let Some(index) = self.device_index(identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[index].as_mut() else {
            return Err(SubmitDenial::Unsupported);
        };
        if device.generation != device_generation {
            return Err(SubmitDenial::Stale);
        }
        if device.capability_version != capability_version {
            return Err(SubmitDenial::Conflict);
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
            return Err(SubmitDenial::Capacity);
        };
        device.capabilities[free] = Some(fact);
        Ok(())
    }

    /// Install or replace an authorization for this model's submit,
    /// completion, cancel or generation-advance scope. A lower authorization
    /// generation cannot replace a higher one; a new generation makes all
    /// copies of the previous authorization stale.
    pub fn install_authorization(
        &mut self,
        authorization: Authorization,
    ) -> Result<(), SubmitDenial> {
        if authorization.principal == 0
            || authorization.authorization_generation == 0
            || !is_model_scope(authorization.scope)
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(index) = self.device_index(authorization.device) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if device.generation != authorization.device_generation {
            return Err(SubmitDenial::Stale);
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
                return Err(SubmitDenial::Stale);
            }
            if authorization.authorization_generation == stored.authorization_generation
                && authorization != stored
            {
                return Err(SubmitDenial::Stale);
            }
            self.authorizations[slot] = Some(authorization);
            return Ok(());
        }
        let Some(slot) = self.authorizations.iter().position(Option::is_none) else {
            return Err(SubmitDenial::Capacity);
        };
        self.authorizations[slot] = Some(authorization);
        Ok(())
    }

    /// Register one queue pinned to the current device generation and
    /// capability version. The queue has one owner and bounded slots/credits.
    pub fn register_queue(
        &mut self,
        registration: SubmitQueueRegistration,
    ) -> Result<(), SubmitDenial> {
        if registration.identity.persistent_id == 0
            || registration.device_generation == 0
            || registration.capability_version == 0
            || registration.queue_id == 0
            || registration.queue_generation == 0
            || registration.owner == 0
            || registration.slot_capacity == 0
            || registration.credit_capacity == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        if registration.slot_capacity as usize > MAX_SUBMISSIONS {
            return Err(SubmitDenial::Capacity);
        }
        let Some(device_index) = self.device_index(registration.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if device.generation != registration.device_generation
            || device.capability_version != registration.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        if self
            .queue_index(registration.identity, registration.queue_id)
            .is_some()
        {
            return Err(SubmitDenial::Conflict);
        }
        let Some(slot) = self.queues.iter().position(Option::is_none) else {
            return Err(SubmitDenial::Capacity);
        };
        self.queues[slot] = Some(QueueRecord {
            identity: registration.identity,
            device_generation: registration.device_generation,
            capability_version: registration.capability_version,
            queue_id: registration.queue_id,
            queue_generation: registration.queue_generation,
            owner: registration.owner,
            slot_capacity: registration.slot_capacity,
            credit_capacity: registration.credit_capacity,
            slots_used: 0,
            credits_used: 0,
            closed: false,
            next_completion_seq: 1,
        });
        Ok(())
    }

    /// F08.Submit. Validate the current authorization, generation bindings
    /// and capability facts, then admit one bounded slot/credit reservation.
    /// A same-key same-binding retry replays the original identity without
    /// consuming anything; a differing binding is `Conflict`. A rejected
    /// admission changes no queue usage, counter or submission record.
    pub fn submit(&mut self, request: &SubmitRequest) -> Result<SubmitReceipt, SubmitDenial> {
        self.submit_inner(request, None)
    }

    /// The trusted F03 owner is borrowed through the original admission
    /// point. No device slot, sequence or credit is consumed on bind failure.
    pub fn submit_with_access(
        &mut self,
        request: &SubmitRequest,
        reservation: &mut impl AccessReservation,
    ) -> Result<(SubmitReceipt, BoundAccess), SubmitDenial> {
        let intent = reservation.intent();
        let receipt = self.submit_inner(request, Some((intent, reservation)))?;
        Ok((receipt, receipt.submit.bind(intent)))
    }

    fn submit_inner(
        &mut self,
        request: &SubmitRequest,
        access: Option<(AccessIntent, &mut dyn AccessReservation)>,
    ) -> Result<SubmitReceipt, SubmitDenial> {
        if request.identity.persistent_id == 0
            || request.device_generation == 0
            || request.capability_version == 0
            || request.queue_id == 0
            || request.queue_generation == 0
            || request.owner == 0
            || request.submit_key == 0
            || request.request_digest == 0
            || request.input_version == 0
            || request.deadline == 0
            || request.credits == 0
            || request.authority.principal == 0
            || request.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(request.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if device.generation != request.device_generation
            || device.capability_version != request.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_SUBMIT,
            request.identity,
            device.generation,
        )?;
        let Some(queue_index) = self.queue_index(request.identity, request.queue_id) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(queue) = self.queues[queue_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if queue.owner != request.owner || request.authority.principal != queue.owner {
            return Err(SubmitDenial::Denied);
        }
        if queue.queue_generation != request.queue_generation
            || queue.device_generation != request.device_generation
            || queue.capability_version != request.capability_version
        {
            return Err(SubmitDenial::Stale);
        }

        let intent = access.as_ref().map(|(intent, _)| *intent);
        if intent.is_some_and(|view| {
            view.owner != queue.owner
                || view.device != request.identity.persistent_id
                || view.request != request.submit_key
                || view.version != request.input_version
        }) {
            return Err(SubmitDenial::Denied);
        }

        // A retry is not a new admission: it is answered before the closed
        // and capacity checks and never reserves another slot/credit.
        if let Some(index) = self.submission_index_by_key(request.submit_key) {
            let Some(record) = self.submissions[index] else {
                return Err(SubmitDenial::Stale);
            };
            if submit_matches(&record.submit, request)
                && record.access == intent
                && access.as_ref().is_none_or(|(view, reservation)| {
                    reservation.binding() == Some(record.submit.bind(*view))
                })
            {
                return Ok(SubmitReceipt {
                    submit: record.submit,
                    disposition: SubmitDisposition::Replayed,
                });
            }
            return Err(SubmitDenial::Conflict);
        }

        require_supported(&device, CAP_QUEUE)?;
        require_supported(&device, CAP_SYNC)?;
        if queue.closed {
            return Err(SubmitDenial::Closed);
        }
        if queue.slots_used >= queue.slot_capacity {
            return Err(SubmitDenial::Capacity);
        }
        let next_credits = queue
            .credits_used
            .checked_add(request.credits)
            .ok_or(SubmitDenial::Capacity)?;
        if next_credits > queue.credit_capacity {
            return Err(SubmitDenial::Capacity);
        }
        let Some(slot) = self.submissions.iter().position(Option::is_none) else {
            return Err(SubmitDenial::Capacity);
        };
        let submit_id = self
            .next_submit_id
            .checked_add(1)
            .ok_or(SubmitDenial::Capacity)?;
        let submit = SubmitRef {
            submit_id,
            identity: request.identity,
            device_generation: request.device_generation,
            capability_version: request.capability_version,
            queue_id: request.queue_id,
            queue_generation: request.queue_generation,
            owner: request.owner,
            submit_key: request.submit_key,
            request_digest: request.request_digest,
            input_version: request.input_version,
            deadline: request.deadline,
            credits: request.credits,
        };
        // All fallible queue checks have succeeded. No callback, checkpoint
        // or further failure separates a successful bind from publication.
        if let Some((view, reservation)) = access
            && !reservation.try_bind(submit.bind(view))
        {
            return Err(SubmitDenial::Conflict);
        }
        self.submissions[slot] = Some(SubmissionRecord {
            submit,
            access: intent,
            state_version: INITIAL_STATE_VERSION,
            completion: None,
            cancel_requested: false,
        });
        self.next_submit_id = submit_id;
        let queue = self.queues[queue_index]
            .as_mut()
            .expect("queue index is valid");
        queue.slots_used += 1;
        queue.credits_used = next_credits;
        Ok(SubmitReceipt {
            submit,
            disposition: SubmitDisposition::Admitted,
        })
    }

    /// F08.QueryCompletion. Return the stored published fact or `Pending`.
    /// The exact submit handle is checked against the stored record and both
    /// current generations; an old or mismatched handle is `Stale`, and
    /// another device's handle is `Denied`. Querying never mutates state and
    /// still works after the queue is closed by CancelDrain.
    pub fn query_completion(
        &self,
        request: &CompletionQueryRequest,
    ) -> Result<CompletionReply, SubmitDenial> {
        let submit = request.submit;
        if submit.submit_id == 0
            || submit.identity.persistent_id == 0
            || submit.device_generation == 0
            || submit.capability_version == 0
            || submit.queue_id == 0
            || submit.queue_generation == 0
            || submit.owner == 0
            || submit.submit_key == 0
            || submit.request_digest == 0
            || submit.input_version == 0
            || submit.deadline == 0
            || submit.credits == 0
            || request.authority.principal == 0
            || request.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(submit.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_SUBMIT,
            submit.identity,
            device.generation,
        )?;
        let Some(index) = self.submission_index(submit.submit_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(record) = self.submissions[index] else {
            return Err(SubmitDenial::Stale);
        };
        if record.submit != submit {
            return Err(SubmitDenial::Stale);
        }
        if request.authority.principal != record.submit.owner {
            return Err(SubmitDenial::Denied);
        }
        if device.generation != submit.device_generation
            || device.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        let Some(queue_index) = self.queue_index(submit.identity, submit.queue_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(queue) = self.queues[queue_index] else {
            return Err(SubmitDenial::Stale);
        };
        if queue.queue_generation != submit.queue_generation
            || queue.device_generation != submit.device_generation
            || queue.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        Ok(CompletionReply {
            submit: record.submit,
            state: match record.completion {
                Some(fact) => CompletionState::Published(fact),
                None => CompletionState::Pending,
            },
            cancel_requested: record.cancel_requested,
            state_version: record.state_version,
            reserved_credits: record.submit.credits,
        })
    }

    /// Join the retained submission to its stop owner without consuming a
    /// queue credit or manufacturing physical evidence. Cancel and an early
    /// stop callback cannot substitute for a published completion. The outer
    /// result is the admission check, the inner result belongs to F03.
    pub fn settle_access<S: AccessSettlement>(
        &self,
        request: &CompletionQueryRequest,
        settlement: S,
    ) -> Result<S::Output, SubmitDenial> {
        let reply = self.query_completion(request)?;
        let index = self
            .submission_index(reply.submit.submit_id)
            .ok_or(SubmitDenial::Stale)?;
        let intent = self.submissions[index]
            .and_then(|record| record.access)
            .ok_or(SubmitDenial::Conflict)?;
        if reply.submit.bind(intent) != settlement.binding() {
            return Err(SubmitDenial::Conflict);
        }
        let CompletionState::Published(fact) = reply.state else {
            return Err(SubmitDenial::Unknown);
        };
        if fact.seq != settlement.completion_sequence() {
            return Err(SubmitDenial::Sequence);
        }
        Ok(settlement.settle(match fact.outcome {
            CompletionOutcome::Success => AccessOutcome::Success,
            CompletionOutcome::Failed => AccessOutcome::Failed,
            CompletionOutcome::Unknown => AccessOutcome::Unknown,
        }))
    }

    /// Publish one trusted device completion fact. A new fact must carry the
    /// queue's next dense sequence and the submission's current CAS version.
    /// An exact retry is idempotent; any different fact for an already
    /// published submission is `Conflict` and changes nothing. Closing the
    /// queue or recording a cancel intent does not block a real completion.
    pub fn publish_completion(
        &mut self,
        publication: &CompletionPublication,
    ) -> Result<CompletionPublicationResult, SubmitDenial> {
        let submit = publication.submit;
        if submit.submit_id == 0
            || submit.identity.persistent_id == 0
            || submit.device_generation == 0
            || submit.capability_version == 0
            || submit.queue_id == 0
            || submit.queue_generation == 0
            || submit.owner == 0
            || submit.submit_key == 0
            || submit.request_digest == 0
            || submit.input_version == 0
            || submit.deadline == 0
            || submit.credits == 0
            || publication.seq == 0
            || publication.expected_version == 0
            || publication.authority.principal == 0
            || publication.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(submit.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        self.check_authorization(
            &publication.authority,
            SCOPE_DEVICE_COMPLETION,
            submit.identity,
            device.generation,
        )?;
        let Some(index) = self.submission_index(submit.submit_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(record) = self.submissions[index] else {
            return Err(SubmitDenial::Stale);
        };
        if record.submit != submit {
            return Err(SubmitDenial::Stale);
        }
        if device.generation != submit.device_generation
            || device.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        let Some(queue_index) = self.queue_index(submit.identity, submit.queue_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(queue) = self.queues[queue_index] else {
            return Err(SubmitDenial::Stale);
        };
        if queue.queue_generation != submit.queue_generation
            || queue.device_generation != submit.device_generation
            || queue.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }

        if let Some(fact) = record.completion {
            if fact.seq == publication.seq && fact.outcome == publication.outcome {
                return Ok(CompletionPublicationResult::AlreadyPublished(fact));
            }
            return Err(SubmitDenial::Conflict);
        }
        if publication.seq < queue.next_completion_seq {
            return Err(SubmitDenial::Stale);
        }
        if publication.seq > queue.next_completion_seq {
            return Err(SubmitDenial::Sequence);
        }
        if publication.expected_version != record.state_version {
            return Err(SubmitDenial::Stale);
        }
        let next_version = record
            .state_version
            .checked_add(1)
            .ok_or(SubmitDenial::Capacity)?;
        let next_seq = queue
            .next_completion_seq
            .checked_add(1)
            .ok_or(SubmitDenial::Capacity)?;
        let fact = CompletionFact {
            seq: publication.seq,
            outcome: publication.outcome,
        };
        let record = self.submissions[index]
            .as_mut()
            .expect("submission index is valid");
        record.completion = Some(fact);
        record.state_version = next_version;
        self.queues[queue_index]
            .as_mut()
            .expect("queue index is valid")
            .next_completion_seq = next_seq;
        Ok(CompletionPublicationResult::Published(fact))
    }

    fn check_cancel_drain(&self, request: &CancelDrainRequest) -> Result<usize, SubmitDenial> {
        if request.identity.persistent_id == 0
            || request.device_generation == 0
            || request.capability_version == 0
            || request.queue_id == 0
            || request.queue_generation == 0
            || request.owner == 0
            || request.authority.principal == 0
            || request.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(request.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if device.generation != request.device_generation
            || device.capability_version != request.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_CANCEL,
            request.identity,
            device.generation,
        )?;
        let Some(queue_index) = self.queue_index(request.identity, request.queue_id) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(queue) = self.queues[queue_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        if queue.owner != request.owner || request.authority.principal != queue.owner {
            return Err(SubmitDenial::Denied);
        }
        if queue.queue_generation != request.queue_generation
            || queue.device_generation != request.device_generation
            || queue.capability_version != request.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        Ok(queue_index)
    }

    fn progress_for_queue(&self, queue_index: usize) -> DrainProgress {
        let queue = self.queues[queue_index].expect("queue index is valid");
        let mut progress = DrainProgress {
            identity: queue.identity,
            queue_id: queue.queue_id,
            queue_generation: queue.queue_generation,
            closed: queue.closed,
            retained: 0,
            pending: 0,
            cancel_requested: 0,
            succeeded: 0,
            failed: 0,
            unknown: 0,
            slot_capacity: queue.slot_capacity,
            slots_used: queue.slots_used,
            credit_capacity: queue.credit_capacity,
            credits_used: queue.credits_used,
            next_completion_seq: queue.next_completion_seq,
        };
        for record in self.submissions.iter().flatten() {
            if record.submit.identity != queue.identity
                || record.submit.queue_id != queue.queue_id
                || record.submit.queue_generation != queue.queue_generation
                || record.submit.device_generation != queue.device_generation
                || record.submit.capability_version != queue.capability_version
            {
                continue;
            }
            progress.retained += 1;
            match record.completion {
                Some(fact) => match fact.outcome {
                    CompletionOutcome::Success => progress.succeeded += 1,
                    CompletionOutcome::Failed => progress.failed += 1,
                    CompletionOutcome::Unknown => progress.unknown += 1,
                },
                None if record.cancel_requested => progress.cancel_requested += 1,
                None => progress.pending += 1,
            }
        }
        progress
    }

    /// Read the current drain snapshot for one queue without closing it.
    /// The same authority/binding checks as CancelDrain apply.
    pub fn drain_progress(
        &self,
        request: &CancelDrainRequest,
    ) -> Result<DrainProgress, SubmitDenial> {
        let index = self.check_cancel_drain(request)?;
        Ok(self.progress_for_queue(index))
    }

    /// F08.CancelDrain (queue form). Close new admissions and return the
    /// retained-obligation snapshot. This is an intent only: it never proves
    /// physical stop, never releases a slot/credit and never hides an old
    /// completion fact. Repeating the call is idempotent.
    pub fn cancel_drain(
        &mut self,
        request: &CancelDrainRequest,
    ) -> Result<CancelDrainReceipt, SubmitDenial> {
        let index = self.check_cancel_drain(request)?;
        let already_closed = self.queues[index].expect("queue index is valid").closed;
        if !already_closed {
            self.queues[index]
                .as_mut()
                .expect("queue index is valid")
                .closed = true;
        }
        Ok(CancelDrainReceipt {
            already_closed,
            progress: self.progress_for_queue(index),
        })
    }

    /// F08.CancelDrain (operation form). Record cancel intent for exactly one
    /// submission under a single CAS version. A completion already published
    /// is returned unchanged; otherwise a current expectation records the
    /// intent. Intent does not delete the record, release its credits or
    /// forbid a later authenticated completion fact.
    pub fn request_cancel(
        &mut self,
        request: &CancelSubmissionRequest,
    ) -> Result<CancelSubmissionOutcome, SubmitDenial> {
        let submit = request.submit;
        if submit.submit_id == 0
            || submit.identity.persistent_id == 0
            || submit.device_generation == 0
            || submit.capability_version == 0
            || submit.queue_id == 0
            || submit.queue_generation == 0
            || submit.owner == 0
            || submit.submit_key == 0
            || submit.request_digest == 0
            || submit.input_version == 0
            || submit.deadline == 0
            || submit.credits == 0
            || request.expected_version == 0
            || request.authority.principal == 0
            || request.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(submit.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_CANCEL,
            submit.identity,
            device.generation,
        )?;
        let Some(index) = self.submission_index(submit.submit_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(record) = self.submissions[index] else {
            return Err(SubmitDenial::Stale);
        };
        if record.submit != submit {
            return Err(SubmitDenial::Stale);
        }
        if request.authority.principal != record.submit.owner {
            return Err(SubmitDenial::Denied);
        }
        if device.generation != submit.device_generation
            || device.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        let Some(queue_index) = self.queue_index(submit.identity, submit.queue_id) else {
            return Err(SubmitDenial::Stale);
        };
        let Some(queue) = self.queues[queue_index] else {
            return Err(SubmitDenial::Stale);
        };
        if queue.queue_generation != submit.queue_generation
            || queue.device_generation != submit.device_generation
            || queue.capability_version != submit.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        if let Some(fact) = record.completion {
            return Ok(CancelSubmissionOutcome::AlreadyPublished(fact));
        }
        if record.cancel_requested {
            return Ok(CancelSubmissionOutcome::AlreadyRequested);
        }
        if request.expected_version != record.state_version {
            return Err(SubmitDenial::Stale);
        }
        let next_version = record
            .state_version
            .checked_add(1)
            .ok_or(SubmitDenial::Capacity)?;
        let record = self.submissions[index]
            .as_mut()
            .expect("submission index is valid");
        record.cancel_requested = true;
        record.state_version = next_version;
        Ok(CancelSubmissionOutcome::Requested)
    }

    /// Advance the device generation/capability version as an external owner
    /// event. This needs the separate generation-advance (`SCOPE_DEVICE_RESET`)
    /// authority, clears capability facts and leaves every queue, submission
    /// and credit reservation in place. Old handles and queues become stale.
    /// It is not a ResetRequest and proves no physical stop.
    pub fn advance_device_generation(
        &mut self,
        request: &GenerationAdvanceRequest,
    ) -> Result<GenerationAdvanceReceipt, SubmitDenial> {
        if request.identity.persistent_id == 0
            || request.device_generation == 0
            || request.new_device_generation == 0
            || request.new_capability_version == 0
            || request.authority.principal == 0
            || request.authority.authorization_generation == 0
        {
            return Err(SubmitDenial::Invalid);
        }
        let Some(device_index) = self.device_index(request.identity) else {
            return Err(SubmitDenial::Unsupported);
        };
        let Some(device) = self.devices[device_index] else {
            return Err(SubmitDenial::Unsupported);
        };
        self.check_authorization(
            &request.authority,
            SCOPE_DEVICE_RESET,
            request.identity,
            device.generation,
        )?;
        if device.generation != request.device_generation {
            return Err(SubmitDenial::Stale);
        }
        if request.new_device_generation <= device.generation
            || request.new_capability_version <= device.capability_version
        {
            return Err(SubmitDenial::Stale);
        }
        let previous_generation = device.generation;
        let device = self.devices[device_index]
            .as_mut()
            .expect("device index is valid");
        device.generation = request.new_device_generation;
        device.capability_version = request.new_capability_version;
        device.capabilities = [None; MAX_CAPABILITIES_PER_DEVICE];
        Ok(GenerationAdvanceReceipt {
            identity: request.identity,
            previous_generation,
            new_generation: request.new_device_generation,
            new_capability_version: request.new_capability_version,
        })
    }

    /// Number of stored submission records (all generations). This model
    /// never retires a record, so fulfilled, unknown and closed obligations
    /// remain countable.
    pub fn submission_count(&self) -> usize {
        self.submissions.iter().flatten().count()
    }
}
