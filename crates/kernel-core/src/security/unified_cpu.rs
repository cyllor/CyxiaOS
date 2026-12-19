//! G1-direction candidate: typed, versioned unified CPU eligibility profile.
//!
//! This module types the V0.30.3 F02 §4 rule
//!
//! ```text
//! A        = online ∩ healthy ∩ admitted
//! Eligible = A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t)
//! ```
//!
//! and deliberately treats a CPU id as an opaque, non-negative locator: ids
//! may be sparse, need not start at zero, and CPU 0 has no privileged role.
//! A CPU 0 that satisfies every gate is an ordinary eligible CPU; no
//! control-core/business-core classification exists in this model.
//!
//! # Candidate boundary
//!
//! This is a **model-layer candidate, not a production cutover**. It does not
//! authenticate the observations it evaluates, and an [`EligibleCpu`] is
//! evidence of a model intersection only, never a dispatch token, capacity
//! reservation or capability. The native scheduler, resident loop and
//! `signed_business` still call `security::process::authorize_business_core`
//! with its legacy fixed four-CPU layout; that legacy entry point is unchanged
//! and still rejects CPU 0 for ordinary business. G1/G2 freeze and a protected
//! adapter remain required before any production path consumes this model.
//! The V0.30.2 candidate `v0302::topology::CpuTopology` is left untouched and
//! is not a dependency of this profile model.
//!
//! The model fails closed. Zero or stale generations, unknown online, health
//! or admission states, an unknown or unclassified ISA capability,
//! unclassified required feature bits, draining and suspect CPUs are all
//! denied. Timing, reservation, migration and scheduler policy are not
//! modelled here.
//!
//! # Versioning
//!
//! [`UNIFIED_CPU_PROFILE_VERSION`] is the only schema version accepted by
//! [`UnifiedCpuProfile::new`]; callers must pass it explicitly. This is a
//! source-level candidate, not a frozen G1 wire encoding.
#![forbid(unsafe_code)]

use core::ops::BitOr;

/// The only profile schema version accepted by [`UnifiedCpuProfile::new`].
pub const UNIFIED_CPU_PROFILE_VERSION: u16 = 1;

/// Opaque, non-negative CPU locator.
///
/// The value is a locator only: `0` is legal and has no special role, and
/// sparse values such as `7`, `40` or `u32::MAX` are ordinary identifiers.
/// CPU numbering never carries authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CpuId(u32);

impl CpuId {
    /// Wrap a non-negative raw locator.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Return the raw locator value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Opaque partition locator.
///
/// A partition is workload placement policy; it is not a control/business
/// CPU class and grants no authority on its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PartitionId(u32);

impl PartitionId {
    /// Wrap a non-negative raw locator.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Return the raw locator value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Model-local ISA feature set used for `feature_compatible(t)`.
///
/// The bit assignments are candidate model classes, not a frozen hardware or
/// wire contract. Bits outside [`IsaFeatures::KNOWN`] are unclassified and
/// therefore fail closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IsaFeatures(u64);

impl IsaFeatures {
    /// Empty feature requirement, or a capability report with no modelled
    /// feature.
    pub const NONE: Self = Self(0);
    /// Baseline scalar capability.
    pub const BASE: Self = Self(1 << 0);
    /// Scalar floating-point capability.
    pub const FP: Self = Self(1 << 1);
    /// Vector/SIMD capability.
    pub const SIMD: Self = Self(1 << 2);
    /// Atomic memory-operation capability.
    pub const ATOMICS: Self = Self(1 << 3);
    /// Cryptographic extension capability.
    pub const CRYPTO: Self = Self(1 << 4);
    /// Every bit classified by this model version.
    pub const KNOWN: Self = Self((1 << 5) - 1);

    /// Wrap raw bits. Callers must check [`IsaFeatures::is_classified`] before
    /// trusting the result as a capability or requirement.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Return the raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Set union of two feature sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this set reports every feature in `required`.
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Whether every bit is classified by this model version.
    pub const fn is_classified(self) -> bool {
        self.0 & !Self::KNOWN.0 == 0
    }
}

impl BitOr for IsaFeatures {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

/// Observed ISA capability of one CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuIsaCapability {
    /// A trusted observation reported this feature set; it is still checked
    /// for unclassified bits and against the request's requirements.
    Known(IsaFeatures),
    /// Capability is unreported or unverified. This is not "supports no
    /// features": an unknown capability denies every request.
    Unknown,
}

/// Whether the CPU is currently online and able to execute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuOnlineState {
    /// Online and available for scheduling admission.
    Online,
    /// Known offline.
    Offline,
    /// No trustworthy online observation; fails closed.
    Unknown,
}

/// Health of a CPU in the snapshot.
///
/// `Healthy` is the only value that passes the A-set health gate. Draining and
/// suspect are distinct dispatch-closed states: draining lets existing work
/// finish, while a suspect CPU missed a liveness acknowledgement and may
/// still be executing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuHealthState {
    /// Healthy.
    Healthy,
    /// Reported unhealthy; no new dispatch.
    Unhealthy,
    /// Draining; no new dispatch while existing work is retired.
    Draining,
    /// Suspect; no new dispatch until protected evidence resolves it.
    Suspect,
    /// No trustworthy health observation; fails closed.
    Unknown,
}

/// Whether deployment/scheduling policy has admitted this CPU to the pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuAdmissionState {
    /// Admitted to the unified scheduling pool.
    Admitted,
    /// Explicitly not admitted.
    NotAdmitted,
    /// No trustworthy admission observation; fails closed.
    Unknown,
}

/// One immutable CPU observation inside a [`UnifiedCpuProfile`].
///
/// Fields are plain observed facts. [`UnifiedCpuProfile::new`] rejects a zero
/// `generation`; every remaining gate is evaluated by
/// [`UnifiedCpuProfile::authorize`], so one field can never silently bypass
/// another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnifiedCpuRecord {
    /// Opaque CPU locator. CPU 0 is not special.
    pub cpu: CpuId,
    /// Current incarnation generation of this CPU. Zero is never valid.
    pub generation: u64,
    /// Online observation.
    pub online: CpuOnlineState,
    /// Health observation. Only [`CpuHealthState::Healthy`] passes.
    pub health: CpuHealthState,
    /// Deployment admission observation.
    pub admission: CpuAdmissionState,
    /// Observed ISA capability.
    pub isa: CpuIsaCapability,
    /// Partition to which this CPU is assigned.
    pub partition: PartitionId,
}

/// Why a profile cannot be constructed from its declared snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuProfileError {
    /// `version` is not [`UNIFIED_CPU_PROFILE_VERSION`].
    UnsupportedVersion,
    /// The profile snapshot generation is zero; zero never names a snapshot.
    ZeroProfileGeneration,
    /// A record has generation zero; zero never names a CPU incarnation.
    ZeroCpuGeneration,
    /// Two records declare the same opaque CPU locator.
    DuplicateCpu,
}

/// A versioned, validated snapshot of CPU observations used to evaluate
/// `A = online ∩ healthy ∩ admitted` and the per-workload eligibility
/// intersection.
///
/// The snapshot borrows its records and authenticates nothing: only a
/// protected adapter may assemble one from trusted topology, health and
/// admission observations. Construction validates the schema version,
/// non-zero generations and unique CPU locators. Per-request generations and
/// all gates are rechecked by [`UnifiedCpuProfile::authorize`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnifiedCpuProfile<'a> {
    version: u16,
    generation: u64,
    records: &'a [UnifiedCpuRecord],
}

/// Workload affinity constraint.
///
/// This set can only narrow the eligible intersection. `Any` is the universal
/// set and cannot make a CPU that fails A, ISA or partition gates eligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuAffinity<'a> {
    /// No workload-side affinity restriction.
    Any,
    /// Only the listed CPU locators. An empty list allows none.
    Only(&'a [CpuId]),
}

impl CpuAffinity<'_> {
    /// Whether this affinity set contains `cpu`.
    pub fn permits(self, cpu: CpuId) -> bool {
        match self {
            Self::Any => true,
            Self::Only(cpus) => cpus.contains(&cpu),
        }
    }
}

/// Partitions allowed for one workload.
///
/// This set can only narrow the eligible intersection. `Any` is the universal
/// set and cannot make a CPU that fails A or ISA gates eligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartitionAccess<'a> {
    /// No workload-side partition restriction.
    Any,
    /// Only the listed partitions. An empty list allows none.
    Only(&'a [PartitionId]),
}

impl PartitionAccess<'_> {
    /// Whether this access set contains `partition`.
    pub fn permits(self, partition: PartitionId) -> bool {
        match self {
            Self::Any => true,
            Self::Only(partitions) => partitions.contains(&partition),
        }
    }
}

/// Typed eligibility query against one [`UnifiedCpuProfile`] snapshot.
///
/// The caller supplies the generations it observed; a zero or differing
/// generation is rejected as stale, never "repaired" by the model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuEligibilityRequest<'a> {
    /// Target CPU locator.
    pub cpu: CpuId,
    /// Generation of the CPU profile snapshot the caller observed.
    pub profile_generation: u64,
    /// Generation of the target CPU the caller observed.
    pub cpu_generation: u64,
    /// ISA features the work requires. Must be classified and a subset of the
    /// CPU's known capability.
    pub required_features: IsaFeatures,
    /// Workload affinity set; can only narrow the eligible intersection.
    pub affinity: CpuAffinity<'a>,
    /// Partitions allowed for this workload; can only narrow the
    /// intersection.
    pub partitions: PartitionAccess<'a>,
}

/// Exact fail-closed reason why a CPU was not eligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuEligibilityDenial {
    /// The requested CPU locator is not declared by this profile snapshot.
    UnknownCpu,
    /// The request supplied generation zero for the profile snapshot.
    ZeroProfileGeneration,
    /// The request supplied generation zero for the target CPU.
    ZeroCpuGeneration,
    /// The request was evaluated against a different profile generation.
    StaleProfileGeneration,
    /// The target CPU generation differs from the profile's observed one.
    StaleCpuGeneration,
    /// The CPU is known offline; A requires online.
    Offline,
    /// The CPU's online state is unknown; A requires a positive online
    /// observation.
    OnlineUnknown,
    /// The CPU health is reported unhealthy.
    Unhealthy,
    /// The CPU is draining; no new dispatch is admitted.
    Draining,
    /// The CPU is suspect; no new dispatch is admitted.
    Suspect,
    /// The CPU's health is unknown; A requires a positive healthy
    /// observation.
    HealthUnknown,
    /// The CPU has not been admitted to the scheduling pool.
    NotAdmitted,
    /// The CPU's admission state is unknown; A requires a positive admission
    /// observation.
    AdmissionUnknown,
    /// The CPU's ISA capability is unknown; this denies even a request with no
    /// feature requirement.
    CapabilityUnknown,
    /// The CPU's capability report contains bits unclassified by this model
    /// version.
    CapabilityUnclassified,
    /// The request requires a feature bit unclassified by this model version.
    UnknownIsaRequirement,
    /// The request requires a feature the CPU does not report.
    IsaIncompatible,
    /// Workload affinity does not include the target CPU.
    AffinityDenied,
    /// The target CPU's partition is not allowed for this workload.
    PartitionDenied,
}

/// Identity of the captured observation view that minted an [`EligibleCpu`].
///
/// A profile generation alone does not identify a coherent observation: the
/// same generation can be read under different topology/config/snapshot
/// epochs. Verdicts carrying different identities must never be combined into
/// one route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationIdentity {
    profile_generation: u64,
    topology_epoch: u64,
    config_epoch: u64,
    snapshot_seq: u64,
}

impl ObservationIdentity {
    /// Mint an identity from one captured observation view.
    pub(crate) const fn from_parts(
        profile_generation: u64,
        topology_epoch: u64,
        config_epoch: u64,
        snapshot_seq: u64,
    ) -> Self {
        Self {
            profile_generation,
            topology_epoch,
            config_epoch,
            snapshot_seq,
        }
    }

    /// Profile snapshot generation of the captured view.
    pub const fn profile_generation(self) -> u64 {
        self.profile_generation
    }

    /// Topology epoch of the captured view.
    pub const fn topology_epoch(self) -> u64 {
        self.topology_epoch
    }

    /// Configuration epoch of the captured view.
    pub const fn config_epoch(self) -> u64 {
        self.config_epoch
    }

    /// Published-snapshot sequence of the captured view.
    pub const fn snapshot_seq(self) -> u64 {
        self.snapshot_seq
    }
}

/// Successful model result: the CPU id, its observed generations and the
/// profile schema version at the moment of evaluation.
///
/// This is not an authority object. It reserves nothing, grants no capability
/// and must not be used as proof of native dispatch readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EligibleCpu {
    version: u16,
    cpu: CpuId,
    profile_generation: u64,
    cpu_generation: u64,
    observation: Option<ObservationIdentity>,
}

impl EligibleCpu {
    /// Profile schema version that produced this result.
    pub const fn version(self) -> u16 {
        self.version
    }

    /// Eligible CPU locator.
    pub const fn cpu(self) -> CpuId {
        self.cpu
    }

    /// Profile snapshot generation this result was evaluated against.
    pub const fn profile_generation(self) -> u64 {
        self.profile_generation
    }

    /// CPU generation this result was evaluated against.
    pub const fn cpu_generation(self) -> u64 {
        self.cpu_generation
    }

    /// Complete observation identity that minted this verdict.
    ///
    /// `None` means the verdict came directly from
    /// [`UnifiedCpuProfile::authorize`] without a captured observation view;
    /// such a verdict cannot participate in an observation-scoped route.
    pub const fn observation_identity(self) -> Option<ObservationIdentity> {
        self.observation
    }

    /// Bind the captured observation identity. Only the observation adapter
    /// (crate-internal) uses this; callers cannot mint an identity.
    pub(crate) const fn with_observation_identity(self, identity: ObservationIdentity) -> Self {
        Self {
            observation: Some(identity),
            ..self
        }
    }
}

impl<'a> UnifiedCpuProfile<'a> {
    /// Validate and adopt a CPU snapshot.
    ///
    /// Sparse or out-of-order CPU locators are accepted; only duplicates are
    /// rejected. CPU 0 is treated exactly like any other locator.
    pub fn new(
        version: u16,
        generation: u64,
        records: &'a [UnifiedCpuRecord],
    ) -> Result<Self, CpuProfileError> {
        if version != UNIFIED_CPU_PROFILE_VERSION {
            return Err(CpuProfileError::UnsupportedVersion);
        }
        if generation == 0 {
            return Err(CpuProfileError::ZeroProfileGeneration);
        }
        for (index, record) in records.iter().enumerate() {
            if record.generation == 0 {
                return Err(CpuProfileError::ZeroCpuGeneration);
            }
            if records[..index].iter().any(|prior| prior.cpu == record.cpu) {
                return Err(CpuProfileError::DuplicateCpu);
            }
        }
        Ok(Self {
            version,
            generation,
            records,
        })
    }

    /// Schema version of this validated profile.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Generation of this profile snapshot.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Borrow the declared records, in declaration order.
    pub const fn records(&self) -> &'a [UnifiedCpuRecord] {
        self.records
    }

    /// Look up one record by opaque CPU locator. This does not check
    /// eligibility and returns `None` for an undeclared locator.
    pub fn record(&self, cpu: CpuId) -> Option<&'a UnifiedCpuRecord> {
        self.records.iter().find(|record| record.cpu == cpu)
    }

    /// Evaluate `Eligible = A ∩ affinity ∩ feature_compatible ∩ partition_allowed`
    /// for one request, where `A = online ∩ healthy ∩ admitted`.
    ///
    /// Gates run in this order: profile generation (zero, then stale), CPU
    /// generation zero, CPU lookup, CPU generation match, online, health,
    /// admission, ISA compatibility, affinity, partition. The first failing
    /// gate is returned. `Ok` means only that this model found every typed
    /// gate satisfied at the supplied generations; it is not a native
    /// placement decision.
    pub fn authorize(
        &self,
        request: CpuEligibilityRequest<'_>,
    ) -> Result<EligibleCpu, CpuEligibilityDenial> {
        if request.profile_generation == 0 {
            return Err(CpuEligibilityDenial::ZeroProfileGeneration);
        }
        if request.profile_generation != self.generation {
            return Err(CpuEligibilityDenial::StaleProfileGeneration);
        }
        if request.cpu_generation == 0 {
            return Err(CpuEligibilityDenial::ZeroCpuGeneration);
        }
        let record = self
            .record(request.cpu)
            .ok_or(CpuEligibilityDenial::UnknownCpu)?;
        if request.cpu_generation != record.generation {
            return Err(CpuEligibilityDenial::StaleCpuGeneration);
        }

        // A = online ∩ healthy ∩ admitted.
        match record.online {
            CpuOnlineState::Online => {}
            CpuOnlineState::Offline => return Err(CpuEligibilityDenial::Offline),
            CpuOnlineState::Unknown => return Err(CpuEligibilityDenial::OnlineUnknown),
        }
        match record.health {
            CpuHealthState::Healthy => {}
            CpuHealthState::Unhealthy => return Err(CpuEligibilityDenial::Unhealthy),
            CpuHealthState::Draining => return Err(CpuEligibilityDenial::Draining),
            CpuHealthState::Suspect => return Err(CpuEligibilityDenial::Suspect),
            CpuHealthState::Unknown => return Err(CpuEligibilityDenial::HealthUnknown),
        }
        match record.admission {
            CpuAdmissionState::Admitted => {}
            CpuAdmissionState::NotAdmitted => return Err(CpuEligibilityDenial::NotAdmitted),
            CpuAdmissionState::Unknown => return Err(CpuEligibilityDenial::AdmissionUnknown),
        }

        // feature_compatible(t): a fully classified capability report, fully
        // classified requirement bits, and required ⊆ provided.
        let provided = match record.isa {
            CpuIsaCapability::Known(features) if features.is_classified() => features,
            CpuIsaCapability::Known(_) => {
                return Err(CpuEligibilityDenial::CapabilityUnclassified);
            }
            CpuIsaCapability::Unknown => {
                return Err(CpuEligibilityDenial::CapabilityUnknown);
            }
        };
        if !request.required_features.is_classified() {
            return Err(CpuEligibilityDenial::UnknownIsaRequirement);
        }
        if !provided.contains(request.required_features) {
            return Err(CpuEligibilityDenial::IsaIncompatible);
        }

        // affinity(t)
        if !request.affinity.permits(record.cpu) {
            return Err(CpuEligibilityDenial::AffinityDenied);
        }

        // partition_allowed(t)
        if !request.partitions.permits(record.partition) {
            return Err(CpuEligibilityDenial::PartitionDenied);
        }

        Ok(EligibleCpu {
            version: self.version,
            cpu: record.cpu,
            profile_generation: self.generation,
            cpu_generation: record.generation,
            observation: None,
        })
    }
}
