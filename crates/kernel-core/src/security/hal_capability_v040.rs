//! Candidate-only F01 HAL R7.10 pure model.
//!
//! This is an unlinked, source-level candidate model for four F01 logical
//! interfaces: `HAL.CapabilityQuery`, `HAL.EligibilityView`,
//! `HAL.TopologyPublish` and `HAL.AIPathView`. It is **not** an F01
//! implementation and is connected to no gate: no boot path, scheduler,
//! dispatcher, syscall, device path or formal evidence registry calls it.
//! The R7.10 design remains Proposed and runtime NOT_RUN. Compiling this
//! module promotes no gate, adds no syscall number and issues no authority.
//!
//! Modelled invariants:
//!
//! * A [`CapabilitySnapshot`] is versioned (an explicit schema version is
//!   required), belongs to one [`PlatformId`], carries a non-zero generation
//!   and copies only facts whose platform matches. Every fact carries a
//!   platform, generation, [`FactSource`] and [`FactQuality`]. A missing
//!   capability, an unverified source and an unknown quality all answer
//!   [`SupportState::Unknown`]; no absent field is read as "supported".
//! * [`TopologyView`] is an immutable snapshot with one generation. A
//!   [`TopologyPublisher`] advances that generation only monotonically, with
//!   an expected-generation compare-and-set. Readers of an older view still
//!   see its old facts, but the publisher refuses to turn that view into a
//!   candidate set after a newer view was published.
//! * [`TopologyView::eligibility`] intersects caller-required features with
//!   online, healthy, admitted, affinity, classified ISA capability and
//!   matching generation. It returns a bounded non-empty [`CandidateSet`];
//!   zero eligible candidates are an explicit [`HalError::NoEligibleCandidate`]
//!   refusal, and an overflow is [`HalError::CapacityExceeded`], never a
//!   silently truncated list.
//! * [`AiPathView`] is the optional AI-path view. A missing (or not yet
//!   probed) device can only be [`SupportState::Unsupported`] or
//!   [`SupportState::Unknown`]; a `Supported` path needs a present device,
//!   trustworthy observation quality and only effectively supported facts.
//!   It is bound to a topology generation and must be revalidated after a
//!   publish. No accelerator requirement is added to the CPU baseline.
//!
//! Not modelled (still open): actual MMIO/CPUID/ACPI/PCI probing and
//! authentication of its evidence; schema/wire widths and golden vectors;
//! per-fact validity scope and expiry; snapshot reader references, retired
//! version reclamation, reader pressure and generation exhaustion; parallel
//! reader/writer linearization; physical domain graphs, IOMMU/DMA/stop/reset
//! proof and control authority; real device driver/firmware/queue capability;
//! scheduler/device admission; and any consumer that would make these views
//! authoritative. This module stores no resource, issues no capability and
//! never calls hardware.

#![forbid(unsafe_code)]

/// Schema version accepted by every snapshot in this candidate model.
///
/// This is a source-level candidate version, not a frozen wire encoding.
pub const HAL_CAPABILITY_MODEL_VERSION: u16 = 1;

/// Largest number of capability facts one [`CapabilitySnapshot`] may carry.
///
/// A model bound only; the real P-F01-01 capacity is still UNBOUND.
pub const HAL_CAPABILITY_FACTS_MAX: usize = 8;

/// Largest number of CPU records one [`TopologyView`] may carry.
///
/// A model bound only; the real topology/cpu count is still UNBOUND.
pub const HAL_TOPOLOGY_CPUS_MAX: usize = 16;

/// Largest candidate set one eligibility query can return.
///
/// Overflow is refused instead of truncating the candidate set.
pub const HAL_ELIGIBILITY_CANDIDATES_MAX: usize = 8;

/// Largest number of capability facts one [`AiPathView`] may carry.
pub const HAL_AI_PATH_FACTS_MAX: usize = 8;

/// Why a candidate capability/topology/eligibility request was refused.
///
/// These are host-model causes only; they are not wire codes and allocate no
/// syscall or error number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HalError {
    /// The explicit schema version is not [`HAL_CAPABILITY_MODEL_VERSION`].
    UnsupportedVersion,
    /// A platform id is zero, which never names a real platform.
    InvalidPlatform,
    /// A snapshot, topology, fact or CPU generation is zero.
    ZeroGeneration,
    /// An AI path id is zero.
    InvalidPath,
    /// Two facts in one snapshot declare the same capability.
    DuplicateCapability,
    /// Two CPU records in one topology view declare the same CPU id.
    DuplicateCpu,
    /// A bounded record/candidate array would overflow.
    CapacityExceeded,
    /// A fact or view names a different platform than its enclosing view.
    PlatformMismatch,
    /// The supplied expected generation is not the current/observed one.
    StaleGeneration,
    /// A publish would reuse or go behind the current topology generation.
    NonMonotonicGeneration,
    /// A required feature bit is not classified by this model version.
    UnknownIsaRequirement,
    /// The filter intersection produced no eligible candidate.
    NoEligibleCandidate,
    /// A `Supported` AI path lacks a present device, trustworthy quality or
    /// an effectively supported fact for every declared capability.
    UnverifiedPath,
}

/// Typed platform identity. Zero is never a valid platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PlatformId(u64);

impl PlatformId {
    /// Wrap a raw platform locator.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Return the raw platform locator.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Opaque CPU locator. CPU 0 is an ordinary locator with no special role.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CpuId(u32);

impl CpuId {
    /// Wrap a raw CPU locator.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Return the raw CPU locator.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Opaque capability-category locator reported by a capability snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CapabilityId(u16);

impl CapabilityId {
    /// Wrap a raw capability-category locator.
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Return the raw capability-category locator.
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// Opaque AI-path locator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AiPathId(u16);

impl AiPathId {
    /// Wrap a raw AI-path locator.
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Return the raw AI-path locator.
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// Model-local ISA feature set.
///
/// The bit assignments are candidate model classes, not a frozen hardware or
/// wire contract. Bits outside [`FeatureSet::KNOWN`] are unclassified and
/// fail closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FeatureSet(u64);

impl FeatureSet {
    /// Empty feature requirement or an empty known-feature report.
    pub const NONE: Self = Self(0);
    /// Baseline scalar capability.
    pub const SCALAR: Self = Self(1 << 0);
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

    /// Wrap raw bits. Check [`FeatureSet::is_classified`] before trusting the
    /// result as a capability report or requirement.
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

    /// Whether this set contains every feature in `required`.
    pub const fn contains_all(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Whether every bit is classified by this model version.
    pub const fn is_classified(self) -> bool {
        self.0 & !Self::KNOWN.0 == 0
    }
}

/// Observed ISA feature report of one CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeatureReport {
    /// A trusted observation reported this feature set; unclassified bits and
    /// the request requirement are still checked when filtering.
    Known(FeatureSet),
    /// Capability is unreported or unverified. This is not "supports no
    /// features": an unknown report denies the candidate.
    Unknown,
}

/// Whether a capability field is supported, unsupported or explicitly unknown.
///
/// `Unsupported` and `Unknown` both never enable a path or capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupportState {
    /// Supported by an effective capability fact.
    Supported,
    /// Explicitly unsupported by the platform facts.
    Unsupported,
    /// No trustworthy answer; fail closed.
    Unknown,
}

/// Quality attached to one capability fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactQuality {
    /// A real measurement.
    Measured,
    /// A verifiable enumeration (for example a firmware table).
    Enumerated,
    /// No trustworthy quality observation; cannot support anything.
    Unknown,
}

impl FactQuality {
    /// Whether the quality can support a capability claim.
    pub const fn is_trustworthy(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Producer/source attached to one capability fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactSource {
    /// Boot-time platform fact.
    BootFact,
    /// Firmware-provided table.
    FirmwareTable,
    /// A driver probe.
    DriverProbe,
    /// A caller's self-declaration; never authoritative for support.
    CallerDeclaration,
}

impl FactSource {
    /// Whether the source is authoritative for a support claim.
    pub const fn is_authoritative(self) -> bool {
        !matches!(self, Self::CallerDeclaration)
    }
}

/// One capability fact with the provenance required by `HAL.CapabilityQuery`.
///
/// The struct is plain data. [`CapabilitySnapshot::new`] checks platform,
/// generation and uniqueness; [`CapabilityFact::effective_state`] is what
/// denies self-declared or quality-unknown support claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityFact {
    /// Capability category this fact answers.
    pub capability: CapabilityId,
    /// Raw claimed state before source/quality checks.
    pub state: SupportState,
    /// Platform this fact belongs to.
    pub platform: PlatformId,
    /// Non-zero generation of this capability observation.
    pub generation: u64,
    /// Who produced this fact.
    pub source: FactSource,
    /// Quality of the observation.
    pub quality: FactQuality,
}

impl CapabilityFact {
    /// Effective state after refusing unverified support claims.
    ///
    /// A `Supported` claim from a caller declaration or with unknown quality is
    /// reported as [`SupportState::Unknown`], never as supported. Explicit
    /// `Unsupported` and `Unknown` stay as declared.
    pub const fn effective_state(self) -> SupportState {
        match self.state {
            SupportState::Supported
                if !self.source.is_authoritative() || !self.quality.is_trustworthy() =>
            {
                SupportState::Unknown
            }
            other => other,
        }
    }

    /// Whether this fact effectively supports its capability.
    pub const fn is_supported(self) -> bool {
        matches!(self.effective_state(), SupportState::Supported)
    }
}

/// Input of one `HAL.CapabilityQuery` against a versioned snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityQuery {
    /// Capability category to ask about.
    pub capability: CapabilityId,
    /// Caller's current platform; a different platform is refused.
    pub platform: PlatformId,
    /// Generation the caller observed; a different generation is stale.
    pub expected_generation: u64,
}

/// Answer of one capability query.
///
/// Missing or unverified fields are represented by [`SupportState::Unknown`]
/// and `None` provenance, never by a supported state or a fabricated id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityAnswer {
    /// Queried capability category.
    pub capability: CapabilityId,
    /// Explicit state; absence never becomes supported.
    pub state: SupportState,
    /// Generation of the matching fact, if one was declared.
    pub fact_generation: Option<u64>,
    /// Source of the matching fact, if one was declared.
    pub source: Option<FactSource>,
    /// Quality of the matching fact, if one was declared.
    pub quality: Option<FactQuality>,
    /// Generation of the snapshot that answered.
    pub snapshot_generation: u64,
    /// Schema version of the snapshot that answered.
    pub snapshot_version: u16,
}

impl CapabilityAnswer {
    /// Whether the effective answer supports the capability.
    pub const fn is_supported(&self) -> bool {
        matches!(self.state, SupportState::Supported)
    }
}

/// Versioned, immutable capability snapshot for one platform.
///
/// The snapshot borrows its facts and validates version, platform, non-zero
/// generations, uniqueness and the bounded fact count. It is a read-only
/// projection: it never probes hardware and never receives a caller's
/// "hardware supports" field as authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilitySnapshot<'a> {
    version: u16,
    platform: PlatformId,
    generation: u64,
    facts: &'a [CapabilityFact],
}

impl<'a> CapabilitySnapshot<'a> {
    /// Validate and adopt a capability snapshot.
    pub fn new(
        version: u16,
        platform: PlatformId,
        generation: u64,
        facts: &'a [CapabilityFact],
    ) -> Result<Self, HalError> {
        if version != HAL_CAPABILITY_MODEL_VERSION {
            return Err(HalError::UnsupportedVersion);
        }
        if platform.raw() == 0 {
            return Err(HalError::InvalidPlatform);
        }
        if generation == 0 {
            return Err(HalError::ZeroGeneration);
        }
        if facts.len() > HAL_CAPABILITY_FACTS_MAX {
            return Err(HalError::CapacityExceeded);
        }
        for (index, fact) in facts.iter().enumerate() {
            if fact.platform != platform {
                return Err(HalError::PlatformMismatch);
            }
            if fact.generation == 0 {
                return Err(HalError::ZeroGeneration);
            }
            if facts[..index]
                .iter()
                .any(|prior| prior.capability == fact.capability)
            {
                return Err(HalError::DuplicateCapability);
            }
        }
        Ok(Self {
            version,
            platform,
            generation,
            facts,
        })
    }

    /// Schema version of this snapshot.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Platform this snapshot belongs to.
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Generation of this capability snapshot.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Borrow the declared facts, in declaration order.
    pub const fn facts(&self) -> &'a [CapabilityFact] {
        self.facts
    }

    /// Find one declared fact without applying source/quality fallback.
    pub fn fact(&self, capability: CapabilityId) -> Option<&'a CapabilityFact> {
        self.facts.iter().find(|fact| fact.capability == capability)
    }

    /// Query one capability after checking platform and generation.
    ///
    /// A missing category or an unverified support claim answers
    /// [`SupportState::Unknown`]; it never answers `Supported`.
    pub fn query(&self, request: &CapabilityQuery) -> Result<CapabilityAnswer, HalError> {
        if request.platform != self.platform {
            return Err(HalError::PlatformMismatch);
        }
        if request.expected_generation != self.generation {
            return Err(HalError::StaleGeneration);
        }
        Ok(match self.fact(request.capability) {
            Some(fact) => CapabilityAnswer {
                capability: request.capability,
                state: fact.effective_state(),
                fact_generation: Some(fact.generation),
                source: Some(fact.source),
                quality: Some(fact.quality),
                snapshot_generation: self.generation,
                snapshot_version: self.version,
            },
            None => CapabilityAnswer {
                capability: request.capability,
                state: SupportState::Unknown,
                fact_generation: None,
                source: None,
                quality: None,
                snapshot_generation: self.generation,
                snapshot_version: self.version,
            },
        })
    }
}

/// Online observation of one CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnlineState {
    /// Online.
    Online,
    /// Reported offline; no new dispatch on this CPU.
    Offline,
    /// No trustworthy online observation; fails closed.
    Unknown,
}

/// Health observation of one CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthState {
    /// Healthy.
    Healthy,
    /// Reported unhealthy.
    Unhealthy,
    /// Draining; no new dispatch while existing work is retired.
    Draining,
    /// Suspect; no new dispatch until protected evidence resolves it.
    Suspect,
    /// No trustworthy health observation; fails closed.
    Unknown,
}

/// Admission observation of one CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionState {
    /// Admitted to the scheduling pool.
    Admitted,
    /// Explicitly not admitted.
    NotAdmitted,
    /// No trustworthy admission observation; fails closed.
    Unknown,
}

/// One immutable CPU observation inside a [`TopologyView`].
///
/// Fields are plain observations. [`TopologyView::new`] rejects zero
/// generations and duplicate CPU ids; every eligibility gate is evaluated by
/// [`TopologyView::eligibility`], so one field cannot silently bypass another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuRecord {
    /// Opaque CPU locator. CPU 0 is not special.
    pub cpu: CpuId,
    /// Current CPU incarnation generation. Zero is never valid.
    pub generation: u64,
    /// Online observation.
    pub online: OnlineState,
    /// Health observation.
    pub health: HealthState,
    /// Admission observation.
    pub admission: AdmissionState,
    /// Observed ISA capability.
    pub features: FeatureReport,
}

/// Workload affinity constraint.
///
/// This set can only narrow the eligible intersection; it cannot make a CPU
/// that fails online, health, admission, ISA or generation gates eligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Affinity<'a> {
    /// No caller-side affinity restriction.
    Any,
    /// Only the listed CPU locators. An empty list allows none.
    Only(&'a [CpuId]),
}

impl Affinity<'_> {
    /// Whether this affinity set contains `cpu`.
    pub fn permits(self, cpu: CpuId) -> bool {
        match self {
            Self::Any => true,
            Self::Only(cpus) => cpus.contains(&cpu),
        }
    }
}

/// Typed eligibility query against one immutable topology snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EligibilityQuery<'a> {
    /// Topology generation the caller observed; anything else is stale.
    pub expected_generation: u64,
    /// Features the work requires. Must be classified and a subset of the
    /// CPU's known capability.
    pub required_features: FeatureSet,
    /// Caller affinity; can only narrow the eligible intersection.
    pub affinity: Affinity<'a>,
}

/// One eligible CPU with the CPU generation observed in the topology view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EligibleCpu {
    /// Opaque CPU locator.
    pub cpu: CpuId,
    /// CPU generation observed in the topology view.
    pub generation: u64,
}

/// Bounded, non-empty set of eligible CPU candidates for one generation.
///
/// This is a model intersection only, not a dispatch token or a reservation:
/// F02/F08 must recheck health/admission at the real dispatch gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateSet {
    version: u16,
    topology_generation: u64,
    candidates: [EligibleCpu; HAL_ELIGIBILITY_CANDIDATES_MAX],
    count: usize,
}

impl CandidateSet {
    /// Topology schema version that produced this set.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Topology generation these candidates were evaluated against.
    pub const fn topology_generation(&self) -> u64 {
        self.topology_generation
    }

    /// Borrow the candidates in topology declaration order.
    pub fn candidates(&self) -> &[EligibleCpu] {
        &self.candidates[..self.count]
    }

    /// Number of candidates.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether this set is empty. A returned set is always non-empty.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether `cpu` is one of the eligible candidates.
    pub fn contains(&self, cpu: CpuId) -> bool {
        self.candidates()
            .iter()
            .any(|candidate| candidate.cpu == cpu)
    }
}

/// Immutable topology view bound to one platform and generation.
///
/// Old readers keep their borrowed view and therefore keep the old facts.
/// A [`TopologyPublisher`] is the execution gate: after it publishes a newer
/// generation, this view's facts are still readable but the publisher refuses
/// to turn the stale view into candidates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopologyView<'a> {
    version: u16,
    platform: PlatformId,
    generation: u64,
    cpus: &'a [CpuRecord],
}

impl<'a> TopologyView<'a> {
    /// Validate and adopt an immutable topology view.
    pub fn new(
        version: u16,
        platform: PlatformId,
        generation: u64,
        cpus: &'a [CpuRecord],
    ) -> Result<Self, HalError> {
        if version != HAL_CAPABILITY_MODEL_VERSION {
            return Err(HalError::UnsupportedVersion);
        }
        if platform.raw() == 0 {
            return Err(HalError::InvalidPlatform);
        }
        if generation == 0 {
            return Err(HalError::ZeroGeneration);
        }
        if cpus.len() > HAL_TOPOLOGY_CPUS_MAX {
            return Err(HalError::CapacityExceeded);
        }
        for (index, record) in cpus.iter().enumerate() {
            if record.generation == 0 {
                return Err(HalError::ZeroGeneration);
            }
            if cpus[..index].iter().any(|prior| prior.cpu == record.cpu) {
                return Err(HalError::DuplicateCpu);
            }
        }
        Ok(Self {
            version,
            platform,
            generation,
            cpus,
        })
    }

    /// Schema version of this view.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Platform this topology belongs to.
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Generation of this topology view.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Borrow the CPU records in declaration order.
    pub const fn cpus(&self) -> &'a [CpuRecord] {
        self.cpus
    }

    /// Find one CPU record without evaluating eligibility.
    pub fn cpu(&self, cpu: CpuId) -> Option<&'a CpuRecord> {
        self.cpus.iter().find(|record| record.cpu == cpu)
    }

    /// Intersect required features with online, healthy, admitted, affinity,
    /// classified ISA capability and generation.
    ///
    /// Returns an empty-set refusal when no candidate passes, and a capacity
    /// refusal when more than [`HAL_ELIGIBILITY_CANDIDATES_MAX`] candidates
    /// pass (never a truncated list). This checks only the view's own
    /// generation; a [`TopologyPublisher`] additionally gates stale views.
    pub fn eligibility(&self, query: &EligibilityQuery<'_>) -> Result<CandidateSet, HalError> {
        if query.expected_generation != self.generation {
            return Err(HalError::StaleGeneration);
        }
        if !query.required_features.is_classified() {
            return Err(HalError::UnknownIsaRequirement);
        }
        let mut candidates = [EligibleCpu {
            cpu: CpuId::new(0),
            generation: 0,
        }; HAL_ELIGIBILITY_CANDIDATES_MAX];
        let mut count = 0usize;
        for record in self.cpus {
            if record.online != OnlineState::Online {
                continue;
            }
            if record.health != HealthState::Healthy {
                continue;
            }
            if record.admission != AdmissionState::Admitted {
                continue;
            }
            if !query.affinity.permits(record.cpu) {
                continue;
            }
            let features = match record.features {
                FeatureReport::Known(features) => features,
                FeatureReport::Unknown => continue,
            };
            if !features.is_classified() || !features.contains_all(query.required_features) {
                continue;
            }
            if count == HAL_ELIGIBILITY_CANDIDATES_MAX {
                return Err(HalError::CapacityExceeded);
            }
            candidates[count] = EligibleCpu {
                cpu: record.cpu,
                generation: record.generation,
            };
            count += 1;
        }
        if count == 0 {
            return Err(HalError::NoEligibleCandidate);
        }
        Ok(CandidateSet {
            version: self.version,
            topology_generation: self.generation,
            candidates,
            count,
        })
    }
}

/// Monotonic publisher watermark for immutable topology views.
///
/// The publisher does not own a view: it only tracks the latest generation
/// and platform, so old views remain readable while the execution gate
/// refuses them. It models neither reader references, retired versions nor
/// generation exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopologyPublisher {
    version: u16,
    platform: PlatformId,
    current_generation: u64,
}

impl TopologyPublisher {
    /// Start the watermark from an already validated initial view.
    pub fn bootstrap(initial: &TopologyView<'_>) -> Self {
        Self {
            version: initial.version,
            platform: initial.platform,
            current_generation: initial.generation,
        }
    }

    /// Schema version tracked by this publisher.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Platform tracked by this publisher.
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Current published topology generation.
    pub const fn current_generation(&self) -> u64 {
        self.current_generation
    }

    /// Whether `view` is the current, same-platform topology generation.
    pub fn is_current(&self, view: &TopologyView<'_>) -> bool {
        view.version == self.version
            && view.platform == self.platform
            && view.generation == self.current_generation
    }

    /// Publish a newer immutable view with expected-generation CAS.
    ///
    /// `expected_generation` must equal the current watermark and the new
    /// view's generation must be strictly greater; a reused or older
    /// generation is refused. This does not verify the trusted platform event
    /// or change evidence; that proof is owned by the real F01 gate.
    pub fn publish(
        &mut self,
        expected_generation: u64,
        next: &TopologyView<'_>,
    ) -> Result<u64, HalError> {
        if expected_generation != self.current_generation {
            return Err(HalError::StaleGeneration);
        }
        if next.version != self.version {
            return Err(HalError::UnsupportedVersion);
        }
        if next.platform != self.platform {
            return Err(HalError::PlatformMismatch);
        }
        if next.generation <= self.current_generation {
            return Err(HalError::NonMonotonicGeneration);
        }
        self.current_generation = next.generation;
        Ok(self.current_generation)
    }

    /// Eligibility gate for the current generation only.
    ///
    /// An old view remains readable on its own but is refused here with
    /// [`HalError::StaleGeneration`] after any newer publish.
    pub fn eligibility(
        &self,
        view: &TopologyView<'_>,
        query: &EligibilityQuery<'_>,
    ) -> Result<CandidateSet, HalError> {
        self.check_view(view)?;
        view.eligibility(query)
    }

    /// Revalidate an AI-path view against the current topology generation.
    ///
    /// This only checks topology identity. Whether the path is actually
    /// supported remains [`AiPathView::state`], which the caller must read.
    pub fn validate_ai_path(&self, view: &AiPathView<'_>) -> Result<(), HalError> {
        if view.version != self.version {
            return Err(HalError::UnsupportedVersion);
        }
        if view.platform != self.platform {
            return Err(HalError::PlatformMismatch);
        }
        if view.topology_generation != self.current_generation {
            return Err(HalError::StaleGeneration);
        }
        Ok(())
    }

    fn check_view(&self, view: &TopologyView<'_>) -> Result<(), HalError> {
        if view.version != self.version {
            return Err(HalError::UnsupportedVersion);
        }
        if view.platform != self.platform {
            return Err(HalError::PlatformMismatch);
        }
        if view.generation != self.current_generation {
            return Err(HalError::StaleGeneration);
        }
        Ok(())
    }
}

/// Device-presence observation of one optional AI path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DevicePresence {
    /// A device was observed.
    Present,
    /// No such device was observed; the path is explicitly unsupported.
    Absent,
    /// Presence could not be verified; the path is explicitly unknown.
    Unknown,
}

/// Optional capability view for one AI path.
///
/// This is not a graph admission, device binding or execution authority. It
/// reports only the declared path facts, the observed device presence, the
/// observation quality and the topology generation it was validated against.
/// A missing device can only be `Unsupported`/`Unknown`; a `Supported` view
/// cannot be constructed without a present device, trustworthy quality and
/// only effectively supported facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AiPathView<'a> {
    version: u16,
    platform: PlatformId,
    topology_generation: u64,
    path: AiPathId,
    device: DevicePresence,
    state: SupportState,
    quality: FactQuality,
    facts: &'a [CapabilityFact],
}

impl<'a> AiPathView<'a> {
    /// Validate and adopt a capability view for one AI path.
    ///
    /// A caller-declared or quality-unknown support claim does not satisfy
    /// `Supported`: such a path must be constructed as `Unknown`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        version: u16,
        platform: PlatformId,
        topology_generation: u64,
        path: AiPathId,
        device: DevicePresence,
        state: SupportState,
        quality: FactQuality,
        facts: &'a [CapabilityFact],
    ) -> Result<Self, HalError> {
        if version != HAL_CAPABILITY_MODEL_VERSION {
            return Err(HalError::UnsupportedVersion);
        }
        if platform.raw() == 0 {
            return Err(HalError::InvalidPlatform);
        }
        if topology_generation == 0 {
            return Err(HalError::ZeroGeneration);
        }
        if path.raw() == 0 {
            return Err(HalError::InvalidPath);
        }
        if facts.len() > HAL_AI_PATH_FACTS_MAX {
            return Err(HalError::CapacityExceeded);
        }
        for (index, fact) in facts.iter().enumerate() {
            if fact.platform != platform {
                return Err(HalError::PlatformMismatch);
            }
            if fact.generation == 0 {
                return Err(HalError::ZeroGeneration);
            }
            if facts[..index]
                .iter()
                .any(|prior| prior.capability == fact.capability)
            {
                return Err(HalError::DuplicateCapability);
            }
        }
        if state == SupportState::Supported {
            if device != DevicePresence::Present
                || quality == FactQuality::Unknown
                || facts.is_empty()
                || !facts.iter().all(|fact| fact.is_supported())
            {
                return Err(HalError::UnverifiedPath);
            }
        }
        Ok(Self {
            version,
            platform,
            topology_generation,
            path,
            device,
            state,
            quality,
            facts,
        })
    }

    /// Schema version of this AI path view.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Platform this path view belongs to.
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Topology generation this path view was validated against.
    pub const fn topology_generation(&self) -> u64 {
        self.topology_generation
    }

    /// Opaque AI-path locator.
    pub const fn path(&self) -> AiPathId {
        self.path
    }

    /// Observed device presence.
    pub const fn device(&self) -> DevicePresence {
        self.device
    }

    /// Overall path state. `Unsupported` and `Unknown` both never enable it.
    pub const fn state(&self) -> SupportState {
        self.state
    }

    /// Quality of the observation behind this view.
    pub const fn quality(&self) -> FactQuality {
        self.quality
    }

    /// Borrow the declared path facts, in declaration order.
    pub const fn facts(&self) -> &'a [CapabilityFact] {
        self.facts
    }

    /// Find one declared path fact without applying source/quality fallback.
    pub fn fact(&self, capability: CapabilityId) -> Option<&'a CapabilityFact> {
        self.facts.iter().find(|fact| fact.capability == capability)
    }

    /// Effective state of one path capability; an absent field is `Unknown`.
    pub fn capability_state(&self, capability: CapabilityId) -> SupportState {
        match self.fact(capability) {
            Some(fact) => fact.effective_state(),
            None => SupportState::Unknown,
        }
    }

    /// Whether the whole path is effectively supported.
    pub const fn is_supported(&self) -> bool {
        matches!(self.state, SupportState::Supported)
    }
}
