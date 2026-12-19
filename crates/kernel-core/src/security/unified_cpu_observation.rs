//! Default-off eligibility observation adapter for the A09-02 unified CPU
//! eligibility candidate (A09-07 S1 model boundary).
//!
//! This module is compiled only with the non-default `unified-cpu-pool`
//! Cargo feature and has no production caller. It is a pure projection of a
//! captured observation view into the `UnifiedCpuRecord` /
//! `UnifiedCpuProfile` model: it contains no authority, reserves nothing,
//! grants nothing and does not replace or feed the legacy
//! `authorize_business_core` gate, the role manifest, the scheduler or the
//! default dispatch path. The only admission-facing candidate entry point is
//! `security::process::authorize_business_core_with_snapshot`, compiled only
//! with the same feature and likewise not called by the default path.
//!
//! # What can be represented
//!
//! A caller supplies one coherent view: the model's non-zero
//! `profile_generation`, non-zero topology/config/snapshot epochs and the
//! per-CPU records. Evaluation reuses the A09-02 model's exact gates. A
//! snapshot with no records is valid but yields `NoCandidate`; an undeclared
//! locator is `NotDeclared`; a changed topology/config/snapshot epoch is
//! `Stale` and is never cached as an ALLOW.
//!
//! # What the current tree cannot supply
//!
//! See [`ObservationGap`] and [`OBSERVATION_GAPS`]. In particular the default
//! `CpuLayout` (`business_mask`/`healthy_mask`/`generation`) is a dense
//! 64-bit mask with no per-CPU instance generation, health, admission or
//! unknown state; it is deliberately not converted into records, because
//! doing so would manufacture evidence. The `v0302` topology candidate can
//! supply a `CpuRef`/`CpuState` and raw feature bits, but its feature bits
//! are not a frozen ISA/ABI catalogue and are therefore not interpreted.
//! [`observe_v0302_cpu`] projects its state only alongside caller-supplied
//! typed capability/admission/partition evidence, and it does not evaluate
//! `code_ack` or the A09-01 protection/clock/reservation predicates that the
//! A09-02 model does not contain. Its output is not a substitute for
//! `CpuTopology::permits` or any native dispatch authorization.
#![forbid(unsafe_code)]

use super::unified_cpu::{
    CpuAdmissionState, CpuEligibilityDenial, CpuEligibilityRequest, CpuIsaCapability,
    CpuProfileError, EligibleCpu, ObservationIdentity, PartitionId, UNIFIED_CPU_PROFILE_VERSION,
    UnifiedCpuProfile, UnifiedCpuRecord,
};
#[cfg(any(feature = "v0302-candidate", feature = "v0303-realtime"))]
use super::unified_cpu::{CpuHealthState, CpuId, CpuOnlineState};

/// One non-zero epoch carried by a captured observation view.
///
/// These are candidate adapter fields (A09-07 S1, aligned with the A09-01
/// semantic candidate), not a frozen G1 encoding. The profile generation is
/// carried by [`UnifiedCpuProfile::generation`]; this tuple carries the
/// remaining coherence fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationEpochs {
    /// Identifies the published topology/qualification view.
    pub topology_epoch: u64,
    /// Identifies the published configuration used by the admission facts.
    /// Publication alone is not evidence of effective admission; the
    /// per-CPU `admission` field still has to be `Admitted`.
    pub config_epoch: u64,
    /// Published-snapshot sequence used for freshness comparison.
    pub snapshot_seq: u64,
}

/// The particular observation epoch that is zero or no longer current.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationEpochField {
    /// `topology_epoch` changed (or was zero).
    Topology,
    /// `config_epoch` changed (or was zero).
    Config,
    /// `snapshot_seq` changed (or was zero).
    SnapshotSequence,
}

/// Why a captured observation view cannot be constructed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationError {
    /// One of the adapter-local epoch fields is zero.
    ZeroEpoch(ObservationEpochField),
    /// The A09-02 profile rejected the supplied schema/generations/records.
    Profile(CpuProfileError),
    /// The topology candidate's opaque `u64` locator does not fit the
    /// A09-02 model's `u32` locator. It is never truncated.
    LocatorOutOfRange(u64),
}

/// Exact fail-closed adapter result that is not an A09-02 model denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationDenial {
    /// A valid observation with zero records has no candidate; it is never an
    /// empty-truth ALLOW.
    NoCandidate,
    /// The snapshot is non-empty but has no record for the requested opaque
    /// locator. Missing evidence is never treated as eligible.
    NotDeclared,
    /// The current epoch tuple is not the captured snapshot tuple. The old
    /// ALLOW is stale and must not be consumed.
    Stale(ObservationEpochField),
    /// Exact A09-02 model denial, including unknown/offline/suspect/draining
    /// states, stale profile/CPU generations and capability/affinity/partition
    /// failures.
    Model(CpuEligibilityDenial),
}

/// A validated, coherent eligibility observation view.
///
/// Construction validates the model profile (version, non-zero generations,
/// unique CPU locators) and the non-zero adapter epochs. `authorize` rechecks
/// the current epoch tuple and the model gates for every call; no decision is
/// cached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EligibilityObservation<'a> {
    epochs: ObservationEpochs,
    profile: UnifiedCpuProfile<'a>,
}

impl<'a> EligibilityObservation<'a> {
    /// Validate and adopt a captured observation view.
    ///
    /// `profile_generation` becomes [`UnifiedCpuProfile::generation`]. The
    /// adapter epochs must all be non-zero. A slice with zero records is a
    /// valid empty observation and evaluates to
    /// [`ObservationDenial::NoCandidate`].
    pub fn new(
        profile_generation: u64,
        epochs: ObservationEpochs,
        records: &'a [UnifiedCpuRecord],
    ) -> Result<Self, ObservationError> {
        if epochs.topology_epoch == 0 {
            return Err(ObservationError::ZeroEpoch(ObservationEpochField::Topology));
        }
        if epochs.config_epoch == 0 {
            return Err(ObservationError::ZeroEpoch(ObservationEpochField::Config));
        }
        if epochs.snapshot_seq == 0 {
            return Err(ObservationError::ZeroEpoch(
                ObservationEpochField::SnapshotSequence,
            ));
        }
        let profile =
            UnifiedCpuProfile::new(UNIFIED_CPU_PROFILE_VERSION, profile_generation, records)
                .map_err(ObservationError::Profile)?;
        Ok(Self { epochs, profile })
    }

    /// Epoch tuple captured with this view.
    pub const fn epochs(&self) -> ObservationEpochs {
        self.epochs
    }

    /// Profile generation carried by the A09-02 model profile.
    pub const fn profile_generation(&self) -> u64 {
        self.profile.generation()
    }

    /// Borrow the underlying validated A09-02 profile.
    pub const fn profile(&self) -> UnifiedCpuProfile<'a> {
        self.profile
    }

    /// Declaration-order records of the captured view.
    pub const fn records(&self) -> &'a [UnifiedCpuRecord] {
        self.profile.records()
    }

    /// Whether the captured observation declares no CPU at all.
    pub fn is_empty(&self) -> bool {
        self.profile.records().is_empty()
    }

    /// Evaluate one eligibility query against the captured view and the
    /// caller's current epochs.
    ///
    /// The adapter epoch comparison runs first; a mismatch is
    /// [`ObservationDenial::Stale`] and never consults or caches an earlier
    /// ALLOW. The A09-02 model then applies its exact gate order, including
    /// the request's profile/CPU generations. `UnknownCpu` is reported as
    /// `NoCandidate` for an empty snapshot and `NotDeclared` otherwise.
    pub fn authorize(
        &self,
        current: ObservationEpochs,
        request: CpuEligibilityRequest<'_>,
    ) -> Result<EligibleCpu, ObservationDenial> {
        if current.topology_epoch != self.epochs.topology_epoch {
            return Err(ObservationDenial::Stale(ObservationEpochField::Topology));
        }
        if current.config_epoch != self.epochs.config_epoch {
            return Err(ObservationDenial::Stale(ObservationEpochField::Config));
        }
        if current.snapshot_seq != self.epochs.snapshot_seq {
            return Err(ObservationDenial::Stale(
                ObservationEpochField::SnapshotSequence,
            ));
        }
        match self.profile.authorize(request) {
            Ok(eligible) => Ok(eligible.with_observation_identity(
                ObservationIdentity::from_parts(
                    self.profile.generation(),
                    self.epochs.topology_epoch,
                    self.epochs.config_epoch,
                    self.epochs.snapshot_seq,
                ),
            )),
            Err(CpuEligibilityDenial::UnknownCpu) if self.profile.records().is_empty() => {
                Err(ObservationDenial::NoCandidate)
            }
            Err(CpuEligibilityDenial::UnknownCpu) => Err(ObservationDenial::NotDeclared),
            Err(denial) => Err(ObservationDenial::Model(denial)),
        }
    }
}

/// An eligibility snapshot captured by the protected adapter for the
/// default-off business admission candidate.
///
/// [`EligibilityObservation`] itself is a public pure model value that host
/// tests and model probes may construct directly. This wrapper is the
/// admission-facing form: its field is private and only the privileged
/// scheduler/ownership adapter (crate-internal constructor) can mint it, so a
/// task, wire record or AI decision cannot fabricate the snapshot that
/// `security::process::authorize_business_core_with_snapshot` consumes. It
/// authenticates nothing on its own; a real protected producer is still an
/// explicit [`ObservationGap`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectedEligibilitySnapshot<'a> {
    observation: EligibilityObservation<'a>,
}

impl<'a> ProtectedEligibilitySnapshot<'a> {
    /// Only the protected adapter may construct this after capturing the
    /// per-CPU records from protected state.
    #[allow(dead_code)] // Constructed by the protected adapter once integrated.
    pub(crate) const fn from_protected_adapter(observation: EligibilityObservation<'a>) -> Self {
        Self { observation }
    }

    /// Epoch tuple captured with this snapshot.
    pub const fn epochs(&self) -> ObservationEpochs {
        self.observation.epochs()
    }

    /// Profile generation carried by this snapshot.
    pub const fn profile_generation(&self) -> u64 {
        self.observation.profile_generation()
    }

    /// Whether the captured observation declares no CPU at all.
    pub fn is_empty(&self) -> bool {
        self.observation.is_empty()
    }

    /// Apply the exact unified eligibility gates to the captured snapshot and
    /// the caller's current epochs. Denials (stale epochs/generations,
    /// unknown states, an empty snapshot, an undeclared locator) are preserved
    /// from [`EligibilityObservation::authorize`]; no decision is cached.
    pub fn authorize(
        &self,
        current: ObservationEpochs,
        request: CpuEligibilityRequest<'_>,
    ) -> Result<EligibleCpu, ObservationDenial> {
        self.observation.authorize(current, request)
    }
}

/// Facts the current tree cannot supply to this adapter.
///
/// Each entry is a gap, not an assumption of TRUE. They are intentionally
/// visible in code so a reviewer and a host test can pin that the pure model
/// boundary does not silently close them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationGap {
    /// No protected live CPU inventory/enumeration is exposed by the default
    /// topology source; `CpuLayout` is a dense mask.
    NoProtectedCpuInventory,
    /// No authoritative online/health/admission observation is available for
    /// every instance. The adapter never infers it from a CPU id or mask bit.
    NoAuthoritativeQualificationObservation,
    /// No frozen ISA/ABI/feature catalogue maps raw capability bits; the
    /// `v0302` `features: u64` is deliberately not interpreted.
    NoFrozenCapabilityCatalogue,
    /// The default types carry no topology_epoch/config_epoch/snapshot_seq
    /// and no per-CPU instance generation.
    NoCoherentObservationEpochs,
    /// No protected source supplies per-CPU partition/admission policy.
    NoPlacementPolicySource,
    /// The A09-02 model has no code_ack_current, protection_verified,
    /// clock_verified or resources_reserved predicate, and its affinity is by
    /// `CpuId` rather than an exact-generation `CpuRef` set.
    ModelLacksA0901Predicates,
}

/// The complete candidate gap list for this adapter. Not a G1 closure claim.
pub const OBSERVATION_GAPS: [ObservationGap; 6] = [
    ObservationGap::NoProtectedCpuInventory,
    ObservationGap::NoAuthoritativeQualificationObservation,
    ObservationGap::NoFrozenCapabilityCatalogue,
    ObservationGap::NoCoherentObservationEpochs,
    ObservationGap::NoPlacementPolicySource,
    ObservationGap::ModelLacksA0901Predicates,
];

/// Typed per-CPU evidence accepted alongside the `v0302` topology candidate.
///
/// `isa` is a typed A09-02 capability observation. `admission` and
/// `partition` are placement facts. The current kernel-core tree has no
/// protected per-CPU source for these values; a caller must supply them from
/// a future signed observation adapter. They are never inferred from a CPU
/// id, a mask bit or the `v0302` topology `CpuState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuEvidenceInputs {
    /// Typed capability observation; `Unknown` always denies.
    pub isa: CpuIsaCapability,
    /// Effective admission observation; `Unknown`/`NotAdmitted` deny.
    pub admission: CpuAdmissionState,
    /// Workload partition assigned to this CPU.
    pub partition: PartitionId,
}

/// Project one `v0302` topology candidate CPU into the A09-02 record shape.
///
/// The `v0302` `CpuState` maps conservatively and lossily onto the A09-02
/// online/health axes:
///
/// | `CpuState` | online | health |
/// | --- | --- | --- |
/// | `Verifying` | `Unknown` | `Unknown` |
/// | `Online` | `Online` | `Healthy` |
/// | `Draining` | `Online` | `Draining` |
/// | `Suspect` | `Online` | `Suspect` |
/// | `Quarantined` | `Online` | `Unhealthy` (the model has no quarantined state) |
///
/// The raw `features` mask is not converted to `IsaFeatures`; typed `isa`
/// evidence must be supplied. `code_ack` and the A09-01 predicates are not
/// fields of the A09-02 model and are not evaluated here. A locator that
/// does not fit `u32` is rejected rather than truncated.
#[cfg(any(feature = "v0302-candidate", feature = "v0303-realtime"))]
pub fn observe_v0302_cpu(
    cpu: &crate::v0302::topology::Cpu,
    evidence: CpuEvidenceInputs,
) -> Result<UnifiedCpuRecord, ObservationError> {
    use crate::v0302::topology::CpuState;

    let raw = cpu.reference.id();
    let id = u32::try_from(raw).map_err(|_| ObservationError::LocatorOutOfRange(raw))?;
    let (online, health) = match cpu.state {
        CpuState::Verifying => (CpuOnlineState::Unknown, CpuHealthState::Unknown),
        CpuState::Online => (CpuOnlineState::Online, CpuHealthState::Healthy),
        CpuState::Draining => (CpuOnlineState::Online, CpuHealthState::Draining),
        CpuState::Suspect => (CpuOnlineState::Online, CpuHealthState::Suspect),
        CpuState::Quarantined => (CpuOnlineState::Online, CpuHealthState::Unhealthy),
    };
    Ok(UnifiedCpuRecord {
        cpu: CpuId::new(id),
        generation: cpu.reference.generation().get(),
        online,
        health,
        admission: evidence.admission,
        isa: evidence.isa,
        partition: evidence.partition,
    })
}
