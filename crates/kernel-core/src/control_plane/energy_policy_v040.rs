//! F10 pressure feedback and power/thermal, optional-budget, edge-policy
//! and mode contracts. The signed CPU0 owner uses OptionalProgress inside
//! the original grant. Physical power control requires independent owner
//! evidence. No hardware capability is established by this module.
//!
//! Modelled invariants:
//!
//! * [`PowerThermalRead`] is a typed read result: a value is present only for
//!   a valid sensor generation, known quality, matching kind and matching
//!   bounded window whose end is fresh. A missing or unavailable sensor is
//!   `NotMeasurable`; a stale, mismatched or invalid one is `Unknown`. No
//!   variant invents a joule, watt or temperature value, and CPU activity is
//!   never converted into energy. The freshness bound is a model guard, not a
//!   frozen P-F10-01 parameter; quality floors stay UNBOUND.
//! * [`OptionalBudgetProposal`] is only a candidate for an already-authorized
//!   `Optional` scope. Its target class must be `Optional` (reserved, control,
//!   real-time and own-quota attempts are refused and this module has no API
//!   to change them), its value and window are bounded, and it must match the
//!   current allowed window and policy version and not be expired. It never
//!   debits a ledger.
//! * [`EdgePolicyProposal`] is advisory only. Validation returns
//!   [`ProposalDisposition::AdvisoryOnly`] and never applies anything. It must
//!   name the effective configuration owner and match that owner's current
//!   policy version, configuration generation and snapshot window; a stale
//!   snapshot or expired proposal is refused. This model cannot authenticate
//!   the supplied effective view.
//! * [`ModeRequest`] passes through a matching configuration authority and is
//!   kept separately from committed and effective state. Only an owner
//!   readback updates the effective record; a changed effective state opens
//!   a new admission epoch for new actions and never removes an already
//!   accepted obligation. A degradation reason is retained across new
//!   requests and is required when the owner reports an effective mode that
//!   differs from the committed target. Unknown or unsupported capability
//!   refuses the request and does not switch anything.
//!
//! Deliberately not modelled: real sensor/clock acquisition and calibration,
//! F01 ownership or F09 clock quality, F12 consumption/reservation, F13
//! authorization, configuration transport, physical control-group writes,
//! per-field ABI layout, persistence, concurrency, or the actual scheduler
//! and obligation lifecycle. Accepted obligations here are only a small
//! witness that a mode change does not cancel them.

use super::cost_observation_v040::{MeasurementWindow, Quality, ScopeId};

#[path = "energy_policy_v040/experience.rs"]
mod experience;
#[path = "energy_policy_v040/group_power.rs"]
mod group_power;
pub use experience::{EnergyObservation, ModeExperience};
pub use group_power::{GroupError, GroupPower, TransitionSupply};

/// Version of this source-level candidate model (not a wire/ABI version).
pub const ENERGY_POLICY_MODEL_VERSION: u16 = 1;

/// Model-local freshness bound for a power/thermal sample, in nanoseconds.
///
/// This is not a frozen `valid_gap` or `quality_floor`: P-F10-01 remains
/// UNBOUND. It only bounds how old an accepted model sample may be.
pub const MAX_POWER_SAMPLE_AGE_NS: u64 = 1_000_000_000;

/// Model-local ceiling for an OPTIONAL proposal, in milli-core per window.
///
/// This is a capacity guard, not a DeploymentProfile parameter or a frozen
/// D13 candidate table. The actual authority decides the smaller per-scope
/// maximum.
pub const MAX_OPTIONAL_MILLI_CORE: u32 = 1_000;

/// Model-local bound on accepted-obligation witnesses retained by a
/// [`ModeState`].
pub const MAX_ACCEPTED_OBLIGATIONS: usize = 4;

/// Why a model operation was refused.
///
/// These are host-model causes only, not wire status values and not new ABI
/// or syscall error numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnergyPolicyError {
    InvalidScope,
    InvalidWindow,
    InvalidOwner,
    InvalidValue,
    InvalidRequestKey,
    InvalidAuthority,
    UnauthorizedScope,
    BudgetClassNotOptional,
    WindowMismatch,
    ExceedsOptionalLimit,
    StalePolicyVersion,
    StaleConfigGeneration,
    StaleSnapshot,
    OwnerNotEffective,
    AuthorityMismatch,
    Expired,
    CapabilityUnknown,
    CapabilityUnsupported,
    DuplicateRequestKey,
    NoDesiredRequest,
    NoCommittedRequest,
    DegradationRequired,
    DuplicateObligation,
    Capacity,
    Overflow,
}

/// Opaque, caller-supplied sensor identity and generation.
///
/// A zero id or generation is invalid. This model does not authenticate the
/// sensor or its generation; the caller supplies the real F01 fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SensorId {
    pub id: u32,
    pub generation: u64,
}

impl SensorId {
    pub const fn new(id: u32, generation: u64) -> Self {
        Self { id, generation }
    }

    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

/// Validity state of a sensor sample supplied by its real source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SensorValidity {
    Valid,
    Unavailable,
    Invalid,
}

/// Physical unit carried by a power/thermal value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerThermalUnit {
    Nanoseconds,
    DeviceActivityUnits,
    Milliwatts,
    Microjoules,
    Millikelvin,
}

/// Kind of power/thermal fact. `CpuActivity` and `DeviceActivity` are
/// activity proxies only and are never energy units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerThermalKind {
    CpuActivity,
    DeviceActivity,
    Power,
    Energy,
    Temperature,
}

impl PowerThermalKind {
    pub const fn unit(self) -> PowerThermalUnit {
        match self {
            Self::CpuActivity => PowerThermalUnit::Nanoseconds,
            Self::DeviceActivity => PowerThermalUnit::DeviceActivityUnits,
            Self::Power => PowerThermalUnit::Milliwatts,
            Self::Energy => PowerThermalUnit::Microjoules,
            Self::Temperature => PowerThermalUnit::Millikelvin,
        }
    }
}

/// A numeric value whose variant fixes its unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerThermalValue {
    CpuActivityNanos(u64),
    DeviceActivityUnits(u64),
    PowerMilliwatts(u64),
    EnergyMicrojoules(u64),
    TemperatureMillikelvin(u64),
}

impl PowerThermalValue {
    pub const fn kind(self) -> PowerThermalKind {
        match self {
            Self::CpuActivityNanos(_) => PowerThermalKind::CpuActivity,
            Self::DeviceActivityUnits(_) => PowerThermalKind::DeviceActivity,
            Self::PowerMilliwatts(_) => PowerThermalKind::Power,
            Self::EnergyMicrojoules(_) => PowerThermalKind::Energy,
            Self::TemperatureMillikelvin(_) => PowerThermalKind::Temperature,
        }
    }

    pub const fn raw(self) -> u64 {
        match self {
            Self::CpuActivityNanos(value)
            | Self::DeviceActivityUnits(value)
            | Self::PowerMilliwatts(value)
            | Self::EnergyMicrojoules(value)
            | Self::TemperatureMillikelvin(value) => value,
        }
    }
}

/// One source sample supplied to a [`PowerThermalQuery`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerThermalSample {
    pub sensor: SensorId,
    pub validity: SensorValidity,
    pub quality: Quality,
    pub window: MeasurementWindow,
    pub kind: PowerThermalKind,
    pub value: u64,
}

/// A framed, quality-labelled power/thermal reading requested by a caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerThermalQuery {
    pub sensor: SensorId,
    pub kind: PowerThermalKind,
    pub window: MeasurementWindow,
    pub now_ns: u64,
}

/// A value that passed validity, quality, window and kind checks. It keeps
/// its true quality classification and unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerThermalFact {
    pub sensor: SensorId,
    pub quality: Quality,
    pub window: MeasurementWindow,
    pub value: PowerThermalValue,
}

/// Result of a power/thermal read.
///
/// `NotMeasurable` and `Unknown` carry no number at all. A missing or
/// unavailable sensor is `NotMeasurable`; a stale, mismatched or invalid
/// sample is `Unknown`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerThermalRead {
    Present(PowerThermalFact),
    NotMeasurable,
    Unknown,
}

impl PowerThermalRead {
    pub const fn fact(self) -> Option<PowerThermalFact> {
        match self {
            Self::Present(fact) => Some(fact),
            Self::NotMeasurable | Self::Unknown => None,
        }
    }

    pub const fn value(self) -> Option<PowerThermalValue> {
        match self {
            Self::Present(fact) => Some(fact.value),
            Self::NotMeasurable | Self::Unknown => None,
        }
    }

    /// A joule value only when this read is an energy fact. A power,
    /// temperature or activity read never yields one.
    pub const fn energy_microjoules(self) -> Option<u64> {
        match self.value() {
            Some(PowerThermalValue::EnergyMicrojoules(value)) => Some(value),
            _ => None,
        }
    }

    pub const fn power_milliwatts(self) -> Option<u64> {
        match self.value() {
            Some(PowerThermalValue::PowerMilliwatts(value)) => Some(value),
            _ => None,
        }
    }

    pub const fn temperature_millikelvin(self) -> Option<u64> {
        match self.value() {
            Some(PowerThermalValue::TemperatureMillikelvin(value)) => Some(value),
            _ => None,
        }
    }

    pub const fn cpu_activity_nanos(self) -> Option<u64> {
        match self.value() {
            Some(PowerThermalValue::CpuActivityNanos(value)) => Some(value),
            _ => None,
        }
    }
}

impl PowerThermalQuery {
    /// Read one sample for this query. This only classifies the supplied
    /// sample; it does not acquire a sensor, verify calibration, derive a
    /// quality floor or estimate a missing quantity.
    pub fn read(self, sample: Option<PowerThermalSample>) -> PowerThermalRead {
        if !self.sensor.is_valid() || !self.window.is_valid() {
            return PowerThermalRead::Unknown;
        }
        let Some(sample) = sample else {
            return PowerThermalRead::NotMeasurable;
        };
        match sample.validity {
            SensorValidity::Unavailable => return PowerThermalRead::NotMeasurable,
            SensorValidity::Invalid => return PowerThermalRead::Unknown,
            SensorValidity::Valid => {}
        }
        if sample.sensor != self.sensor || sample.kind != self.kind || sample.window != self.window
        {
            return PowerThermalRead::Unknown;
        }
        if !sample.quality.is_known() {
            return PowerThermalRead::Unknown;
        }
        // A sample whose window has not ended is not a complete observation;
        // an old one is stale. Checked subtraction also rejects a clock that
        // moved backwards.
        let Some(age_ns) = self.now_ns.checked_sub(self.window.end_ns) else {
            return PowerThermalRead::Unknown;
        };
        if age_ns > MAX_POWER_SAMPLE_AGE_NS {
            return PowerThermalRead::Unknown;
        }
        let value = match self.kind {
            PowerThermalKind::CpuActivity => PowerThermalValue::CpuActivityNanos(sample.value),
            PowerThermalKind::DeviceActivity => {
                PowerThermalValue::DeviceActivityUnits(sample.value)
            }
            PowerThermalKind::Power => PowerThermalValue::PowerMilliwatts(sample.value),
            PowerThermalKind::Energy => PowerThermalValue::EnergyMicrojoules(sample.value),
            PowerThermalKind::Temperature => {
                PowerThermalValue::TemperatureMillikelvin(sample.value)
            }
        };
        PowerThermalRead::Present(PowerThermalFact {
            sensor: sample.sensor,
            quality: sample.quality,
            window: sample.window,
            value,
        })
    }
}

/// Which budget class an attempted OPTIONAL proposal names.
///
/// Only `Optional` is accepted. The other variants exist so an attempted
/// edit of reserved, control, real-time or the caller's own quota is an
/// explicit refusal; this model has no field or operation that could change
/// those classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetClass {
    Optional,
    Reserved,
    Control,
    RealTime,
    OwnQuota,
}

/// Authority supplied for one already-authorized OPTIONAL scope.
///
/// The caller asserts this record from the real authorization path; this
/// model does not authenticate it or check a live ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OptionalScopeAuthority {
    pub scope: ScopeId,
    pub max_milli_core: u32,
    pub window: MeasurementWindow,
    pub policy_version: u64,
}

impl OptionalScopeAuthority {
    pub const fn is_valid(self) -> bool {
        self.scope.is_valid()
            && self.max_milli_core > 0
            && self.max_milli_core <= MAX_OPTIONAL_MILLI_CORE
            && self.window.is_valid()
            && self.policy_version != 0
    }
}

/// Candidate OPTIONAL cap for one authorized scope and one budget window.
///
/// It is not a ledger debit, grant, reservation or applied cap. The local
/// deterministic authority and F12 ledger remain the only consumers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OptionalBudgetProposal {
    pub scope: ScopeId,
    pub class: BudgetClass,
    pub requested_milli_core: u32,
    pub window: MeasurementWindow,
    pub policy_version: u64,
    pub expires_at_ns: u64,
}

impl OptionalBudgetProposal {
    /// Validate this candidate without touching any budget. Refuses a
    /// non-OPTIONAL class, another scope, a value outside the authorized and
    /// model bounds, a different window, an old policy version and an
    /// expired proposal.
    pub fn validate(
        &self,
        authority: &OptionalScopeAuthority,
        now_ns: u64,
    ) -> Result<(), EnergyPolicyError> {
        if !authority.is_valid() {
            return Err(EnergyPolicyError::InvalidAuthority);
        }
        if !self.scope.is_valid() {
            return Err(EnergyPolicyError::InvalidScope);
        }
        if self.scope != authority.scope {
            return Err(EnergyPolicyError::UnauthorizedScope);
        }
        if self.class != BudgetClass::Optional {
            return Err(EnergyPolicyError::BudgetClassNotOptional);
        }
        if !self.window.is_valid() {
            return Err(EnergyPolicyError::InvalidWindow);
        }
        if self.window != authority.window {
            return Err(EnergyPolicyError::WindowMismatch);
        }
        if self.requested_milli_core == 0 || self.requested_milli_core > MAX_OPTIONAL_MILLI_CORE {
            return Err(EnergyPolicyError::InvalidValue);
        }
        if self.requested_milli_core > authority.max_milli_core {
            return Err(EnergyPolicyError::ExceedsOptionalLimit);
        }
        if self.policy_version != authority.policy_version {
            return Err(EnergyPolicyError::StalePolicyVersion);
        }
        if now_ns >= self.expires_at_ns {
            return Err(EnergyPolicyError::Expired);
        }
        Ok(())
    }
}

/// Opaque, caller-supplied configuration-owner identity and generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigOwnerRef {
    pub id: u64,
    pub generation: u64,
}

impl ConfigOwnerRef {
    pub const fn new(id: u64, generation: u64) -> Self {
        Self { id, generation }
    }

    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

/// Logical power/thermal mode. This is not an applied hardware state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyMode {
    Normal,
    Throttle,
    Recover,
    Conservative,
}

/// Current effective configuration snapshot reported by its real owner.
///
/// The caller supplies this view; the model does not authenticate that the
/// owner is effective. `valid_until_ns` is the snapshot's freshness bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectivePolicyView {
    pub scope: ScopeId,
    pub owner: ConfigOwnerRef,
    pub policy_version: u64,
    pub config_generation: u64,
    pub window: MeasurementWindow,
    pub valid_until_ns: u64,
}

/// Candidate edge policy for a scope. It names no hardware register and has
/// no executor; validation only returns an advisory classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgePolicyProposal {
    pub scope: ScopeId,
    pub owner: ConfigOwnerRef,
    pub policy_version: u64,
    pub config_generation: u64,
    pub snapshot_window: MeasurementWindow,
    pub mode: PolicyMode,
    pub expires_at_ns: u64,
}

/// What validation of an edge proposal permits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalDisposition {
    /// A suggestion for the effective owner only. This module exposes no
    /// apply, commit or write operation.
    AdvisoryOnly,
}

impl EdgePolicyProposal {
    /// Validate this suggestion against the real effective owner's view.
    ///
    /// The effective owner is the only applier. A different owner,
    /// configuration generation, policy version or snapshot window, a stale
    /// snapshot and an expired proposal are all refused.
    pub fn validate(
        &self,
        effective: &EffectivePolicyView,
        now_ns: u64,
    ) -> Result<ProposalDisposition, EnergyPolicyError> {
        if !self.scope.is_valid() || !effective.scope.is_valid() {
            return Err(EnergyPolicyError::InvalidScope);
        }
        if !self.owner.is_valid() || !effective.owner.is_valid() {
            return Err(EnergyPolicyError::InvalidOwner);
        }
        if self.scope != effective.scope {
            return Err(EnergyPolicyError::UnauthorizedScope);
        }
        if self.owner != effective.owner {
            return Err(EnergyPolicyError::OwnerNotEffective);
        }
        if !self.snapshot_window.is_valid() || !effective.window.is_valid() {
            return Err(EnergyPolicyError::InvalidWindow);
        }
        if self.policy_version != effective.policy_version {
            return Err(EnergyPolicyError::StalePolicyVersion);
        }
        if self.config_generation != effective.config_generation {
            return Err(EnergyPolicyError::StaleConfigGeneration);
        }
        if self.snapshot_window != effective.window {
            return Err(EnergyPolicyError::StaleSnapshot);
        }
        if now_ns >= effective.valid_until_ns {
            return Err(EnergyPolicyError::StaleSnapshot);
        }
        if now_ns >= self.expires_at_ns {
            return Err(EnergyPolicyError::Expired);
        }
        Ok(ProposalDisposition::AdvisoryOnly)
    }
}

/// Whether the capability needed for a mode switch is actually supported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModeCapability {
    Supported,
    Unsupported,
    Unknown,
}

/// Caller-supplied view of the actual configuration authority for a scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeAuthority {
    pub scope: ScopeId,
    pub owner: ConfigOwnerRef,
    pub policy_version: u64,
    pub config_generation: u64,
    pub capability: ModeCapability,
}

impl ModeAuthority {
    pub const fn is_valid(self) -> bool {
        self.scope.is_valid()
            && self.owner.is_valid()
            && self.policy_version != 0
            && self.config_generation != 0
    }
}

/// Requested mode. The request is routed through the matching existing
/// configuration authority; it is not applied by this model on submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeRequest {
    pub scope: ScopeId,
    pub mode: PolicyMode,
    pub owner: ConfigOwnerRef,
    pub policy_version: u64,
    pub config_generation: u64,
    pub request_key: u64,
    pub expires_at_ns: u64,
}

impl ModeRequest {
    /// Check identity, current generation, capability, expiry and key before
    /// the request may become desired state.
    pub fn validate(
        &self,
        authority: &ModeAuthority,
        now_ns: u64,
    ) -> Result<(), EnergyPolicyError> {
        if !authority.is_valid() {
            return Err(EnergyPolicyError::InvalidAuthority);
        }
        if !self.scope.is_valid() {
            return Err(EnergyPolicyError::InvalidScope);
        }
        if !self.owner.is_valid() {
            return Err(EnergyPolicyError::InvalidOwner);
        }
        if self.scope != authority.scope {
            return Err(EnergyPolicyError::UnauthorizedScope);
        }
        if self.owner != authority.owner {
            return Err(EnergyPolicyError::AuthorityMismatch);
        }
        if self.policy_version != authority.policy_version {
            return Err(EnergyPolicyError::StalePolicyVersion);
        }
        if self.config_generation != authority.config_generation {
            return Err(EnergyPolicyError::StaleConfigGeneration);
        }
        if self.request_key == 0 {
            return Err(EnergyPolicyError::InvalidRequestKey);
        }
        if now_ns >= self.expires_at_ns {
            return Err(EnergyPolicyError::Expired);
        }
        match authority.capability {
            ModeCapability::Supported => Ok(()),
            ModeCapability::Unsupported => Err(EnergyPolicyError::CapabilityUnsupported),
            ModeCapability::Unknown => Err(EnergyPolicyError::CapabilityUnknown),
        }
    }
}

/// A validated mode value tied to the configuration generations that produced
/// it. This is a logical record, not an applied hardware state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeRecord {
    pub scope: ScopeId,
    pub owner: ConfigOwnerRef,
    pub policy_version: u64,
    pub config_generation: u64,
    pub request_key: u64,
    pub mode: PolicyMode,
    pub expires_at_ns: u64,
}

/// Qualitative reason the effective state is below the desired/committed
/// target. It is retained in [`ModeState`] until an owner readback replaces
/// it; this model never drops it when a new mode is requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DegradationReason {
    SensorUnavailable,
    SensorStale,
    CapabilityUnknown,
    OwnerRejected,
    TransitionIncomplete,
    LateReadback,
}

/// Small witness that an already-accepted obligation keeps the mode and
/// admission epoch present when it was accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedObligation {
    pub key: u64,
    pub admitted_mode: Option<PolicyMode>,
    pub admission_epoch: u64,
}

/// Desired, committed and effective mode state for one scope.
///
/// `desired` is only a request accepted by validation. The configuration
/// authority's `owner_commit` moves it to `committed`; only the owner's
/// `owner_readback` updates `effective`. A readback also opens a new
/// admission epoch for future actions, while all accepted obligations stay
/// exactly as recorded. There is no operation here that cancels an
/// obligation or directly sets the effective mode from a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeState {
    desired: Option<ModeRecord>,
    committed: Option<ModeRecord>,
    effective: Option<ModeRecord>,
    degradation: Option<DegradationReason>,
    admission_epoch: u64,
    obligations: [Option<AcceptedObligation>; MAX_ACCEPTED_OBLIGATIONS],
    obligation_len: usize,
}

impl ModeState {
    pub const fn new() -> Self {
        Self {
            desired: None,
            committed: None,
            effective: None,
            degradation: None,
            admission_epoch: 0,
            obligations: [None; MAX_ACCEPTED_OBLIGATIONS],
            obligation_len: 0,
        }
    }

    pub const fn desired(&self) -> Option<ModeRecord> {
        self.desired
    }

    pub const fn committed(&self) -> Option<ModeRecord> {
        self.committed
    }

    pub const fn effective(&self) -> Option<ModeRecord> {
        self.effective
    }

    pub const fn degradation(&self) -> Option<DegradationReason> {
        self.degradation
    }

    pub const fn admission_epoch(&self) -> u64 {
        self.admission_epoch
    }

    pub const fn accepted_obligation_count(&self) -> usize {
        self.obligation_len
    }

    pub fn accepted_obligation(&self, key: u64) -> Option<AcceptedObligation> {
        self.obligations[..self.obligation_len]
            .iter()
            .flatten()
            .find(|obligation| obligation.key == key)
            .copied()
    }

    /// Submit a desired mode request through the current configuration
    /// authority. This only records `desired`; it never changes `committed`,
    /// `effective`, the degradation reason or any accepted obligation.
    pub fn submit(
        &mut self,
        request: ModeRequest,
        authority: &ModeAuthority,
        now_ns: u64,
    ) -> Result<(), EnergyPolicyError> {
        request.validate(authority, now_ns)?;
        let record = ModeRecord {
            scope: request.scope,
            owner: request.owner,
            policy_version: request.policy_version,
            config_generation: request.config_generation,
            request_key: request.request_key,
            mode: request.mode,
            expires_at_ns: request.expires_at_ns,
        };
        if let Some(previous) = self.desired {
            if previous.request_key == record.request_key {
                if previous == record {
                    return Ok(());
                }
                return Err(EnergyPolicyError::DuplicateRequestKey);
            }
        }
        self.desired = Some(record);
        Ok(())
    }

    /// Have the matching configuration authority accept the desired request.
    /// This records `committed` only; the effective state is still whatever
    /// the owner last read back.
    pub fn owner_commit(
        &mut self,
        authority: &ModeAuthority,
        now_ns: u64,
    ) -> Result<(), EnergyPolicyError> {
        Self::check_capability(authority)?;
        let desired = self.desired.ok_or(EnergyPolicyError::NoDesiredRequest)?;
        Self::check_record_authority(desired, authority)?;
        if now_ns >= desired.expires_at_ns {
            return Err(EnergyPolicyError::Expired);
        }
        self.committed = Some(desired);
        Ok(())
    }

    /// Record an independent owner readback of the actual effective mode.
    ///
    /// A readback that differs from the committed target must carry the
    /// degradation reason. The new effective value opens a new admission
    /// epoch; previously accepted obligations are untouched. Passing `None`
    /// for `degradation` on a matching readback records recovery.
    pub fn owner_readback(
        &mut self,
        authority: &ModeAuthority,
        effective_mode: PolicyMode,
        degradation: Option<DegradationReason>,
    ) -> Result<(), EnergyPolicyError> {
        Self::check_capability(authority)?;
        let committed = self
            .committed
            .ok_or(EnergyPolicyError::NoCommittedRequest)?;
        Self::check_record_authority(committed, authority)?;
        if effective_mode != committed.mode && degradation.is_none() {
            return Err(EnergyPolicyError::DegradationRequired);
        }
        let next_epoch = self
            .admission_epoch
            .checked_add(1)
            .ok_or(EnergyPolicyError::Overflow)?;
        self.effective = Some(ModeRecord {
            mode: effective_mode,
            ..committed
        });
        self.degradation = degradation;
        self.admission_epoch = next_epoch;
        Ok(())
    }

    /// Accept a new obligation at the current effective mode and admission
    /// epoch. This is a witness only; completing real work is outside this
    /// model. Later mode changes never remove it.
    pub fn admit_obligation(&mut self, key: u64) -> Result<(), EnergyPolicyError> {
        if key == 0 {
            return Err(EnergyPolicyError::InvalidRequestKey);
        }
        if self.accepted_obligation(key).is_some() {
            return Err(EnergyPolicyError::DuplicateObligation);
        }
        if self.obligation_len == MAX_ACCEPTED_OBLIGATIONS {
            return Err(EnergyPolicyError::Capacity);
        }
        self.obligations[self.obligation_len] = Some(AcceptedObligation {
            key,
            admitted_mode: self.effective.map(|record| record.mode),
            admission_epoch: self.admission_epoch,
        });
        self.obligation_len += 1;
        Ok(())
    }

    fn check_capability(authority: &ModeAuthority) -> Result<(), EnergyPolicyError> {
        if !authority.is_valid() {
            return Err(EnergyPolicyError::InvalidAuthority);
        }
        match authority.capability {
            ModeCapability::Supported => Ok(()),
            ModeCapability::Unsupported => Err(EnergyPolicyError::CapabilityUnsupported),
            ModeCapability::Unknown => Err(EnergyPolicyError::CapabilityUnknown),
        }
    }

    fn check_record_authority(
        record: ModeRecord,
        authority: &ModeAuthority,
    ) -> Result<(), EnergyPolicyError> {
        if record.scope != authority.scope {
            return Err(EnergyPolicyError::UnauthorizedScope);
        }
        if record.owner != authority.owner {
            return Err(EnergyPolicyError::AuthorityMismatch);
        }
        if record.policy_version != authority.policy_version {
            return Err(EnergyPolicyError::StalePolicyVersion);
        }
        if record.config_generation != authority.config_generation {
            return Err(EnergyPolicyError::StaleConfigGeneration);
        }
        Ok(())
    }
}

impl Default for ModeState {
    fn default() -> Self {
        Self::new()
    }
}

/// CPU0 pressure can bound subsequent OPTIONAL entries inside an already
/// paid turn. A pending foreground or recovery item triggers immediately.
/// Require a complete clear interval before returning to the static bound.
/// Never authorizes a grant, changes credit or stops an accepted operation.
#[derive(Default)]
pub struct OptionalProgress {
    last_window: Option<u64>,
    clear: bool,
}

impl OptionalProgress {
    pub fn limit_reentry(
        &mut self,
        window: u64,
        activity: Option<&super::cost_observation_v040::CpuActivity>,
        foreground_pending: bool,
        recovery_pending: bool,
    ) -> bool {
        if self.last_window.is_some_and(|last| window <= last) {
            self.clear = false;
            return true;
        }
        let continuous = self
            .last_window
            .replace(window)
            .and_then(|last| last.checked_add(1))
            == Some(window);
        let clear = continuous
            && !foreground_pending
            && !recovery_pending
            && activity.is_some_and(|sample| sample.covered_cpu_ns() != 0);
        let limited = !clear || !self.clear;
        self.clear = clear;
        limited
    }
}
