//! Candidate-only F15 pure models for the R7.10 validation slice.
//!
//! This is an unlinked, source-level model for `F15.CandidateRegister`,
//! `F15.BenchmarkManifest` and `F15.EvidenceEvaluate`
//! (`F15_Validation.md:24-26,155-181`; `16_Integration.md` §17.2/§17.4).
//! It has no production caller and does not change the formal TestRegistry,
//! the proof register, `tools/verify_r710_implementation_binding.py`,
//! `r710_implementation_binding.csv`, any gate, syscall number, ABI, profile
//! or scheduler/budget decision. The R7.10 design remains Proposed, the
//! actual registry/Judge/platform are UNBOUND and runtime evidence stays
//! NOT_RUN. Nothing here elevates a candidate result into a gate.
//!
//! Modelled:
//! * [`CandidateRegister`] binds one exact tree/commit, source digest,
//!   toolchain/config, Profile (ISA/environment), actual interface/symbol
//!   bindings and the original acceptance identity. Registration is keyed by
//!   candidate id. Re-registering the same id and same computed digest is
//!   idempotent; the same id with a different digest is `Conflict`.
//!   `Accepted` requires an explicit call. Acceptance clears only this
//!   model's local precondition: no formal TestRegistry number is created,
//!   stored or returned (the formal registry is not linked), so an accepted
//!   candidate is merely [`CandidateRegister::formal_registry_eligible`].
//! * [`BenchmarkManifestRegistry`] freezes profile, environment, workload,
//!   seed, sample count, warmup, control/experiment identity and an optional
//!   threshold. Only a manifest registered at the current generation yields
//!   a [`RunPermit`]; runs are refused before registration, after a
//!   generation advance and when the identity does not match the candidate.
//!   An unbound threshold (no threshold) is observation-only and can never
//!   produce [`BenchmarkVerdict::Pass`].
//! * [`EvidenceEvaluate`] is bound to the candidate digest, tree, semantic
//!   revision, manifest digest, generation, proof class and Judge. Evidence
//!   from another tree/candidate, another proof class or Judge is unbound
//!   and cannot be submitted. Evidence from another generation is `Stale`.
//!   A missing required slot is NOT_RUN. A reliable violation, malformed
//!   belonging evidence or known-belonging identity contradiction is FAIL,
//!   and a reliable FAIL is sealed (a later retry with a new run id is
//!   refused and cannot overwrite the verdict). Non-decisive records
//!   (unknown, unsupported, undecided, checker crash, runner loss) and a
//!   tool summary (not the original artifact) never become PASS and cannot
//!   erase an earlier reliable PASS: per-slot evidence history is bounded
//!   and a reliable result is not replaced by a later no-decision record.
//!   A slot whose frozen scope is true but whose mandatory probe is missing
//!   is `NotMeasurable`, distinct from the three formal atomic states.
//!   Aggregation follows F15-D2: reliable FAIL wins, otherwise any non-PASS
//!   applicable mandatory slot (or an empty mandatory set) gives NOT_RUN,
//!   and only all PASS gives PASS. A contradiction is FAIL only for the
//!   original artifact (`EvidenceOrigin::Original`); a summary contradiction
//!   remains non-decisive.
//!
//! The `MAX_*` constants are local model bounds, not frozen design
//! parameters. All identities and verdicts are caller-supplied claims in a
//! pure host model; no authentication, real probe, real checker or real
//! timing is provided.

use sha2::{Digest as _, Sha256};

/// Version of this source-level candidate model (not a wire/ABI version).
pub const F15_EVIDENCE_MODEL_VERSION: u16 = 1;

/// Model-local maximum number of candidates held by one register.
pub const MAX_CANDIDATES: usize = 4;

/// Model-local maximum number of interface/symbol bindings per candidate.
pub const MAX_INTERFACE_BINDINGS: usize = 4;

/// Model-local maximum number of manifest records held by one registry.
/// Old-generation records remain for audit and therefore also use capacity.
pub const MAX_MANIFESTS: usize = 4;

/// Model-local maximum number of proof slots in one evaluation.
pub const MAX_SLOTS: usize = 4;

/// Model-local maximum number of evidence records retained per proof slot.
/// History is retained so a later no-decision record cannot erase an earlier
/// reliable PASS; a new run id beyond the bound is refused with `Capacity`.
pub const MAX_RUNS_PER_SLOT: usize = 4;

/// An opaque 32-byte digest supplied by the caller. The model checks only
/// that a required digest is present (non-zero), never that it is true.
pub type Fingerprint = [u8; 32];

fn fingerprint_present(value: &Fingerprint) -> bool {
    value.iter().any(|byte| *byte != 0)
}

/// Stable id of one candidate record. Zero is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct CandidateId(u32);

impl CandidateId {
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Stable id of one benchmark manifest. Zero is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct BenchmarkId(u32);

impl BenchmarkId {
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// The Profile coordinates frozen for a candidate: specification profile,
/// target ISA and runtime environment. Values are opaque model identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileBinding {
    pub profile: u16,
    pub isa: u16,
    pub environment: u16,
}

impl ProfileBinding {
    pub const fn new(profile: u16, isa: u16, environment: u16) -> Self {
        Self {
            profile,
            isa,
            environment,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.profile != 0 && self.isa != 0 && self.environment != 0
    }
}

/// Original acceptance identity bound to a candidate. `case` is an opaque
/// case identity and `digest` is the original requirement/semantic digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptanceIdentity {
    pub case: u32,
    pub digest: Fingerprint,
}

impl AcceptanceIdentity {
    pub const fn new(case: u32, digest: Fingerprint) -> Self {
        Self { case, digest }
    }

    pub fn is_valid(self) -> bool {
        self.case != 0 && fingerprint_present(&self.digest)
    }
}

/// One logical interface bound to its actual symbol. `interface` is an
/// opaque interface id, `symbol` the digest of the actual symbol binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceBinding {
    pub interface: u16,
    pub symbol: Fingerprint,
}

impl InterfaceBinding {
    pub const fn new(interface: u16, symbol: Fingerprint) -> Self {
        Self { interface, symbol }
    }

    pub fn is_valid(self) -> bool {
        self.interface != 0 && fingerprint_present(&self.symbol)
    }
}

/// Bounded, ordered set of unique interface/symbol bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceBindings {
    entries: [InterfaceBinding; MAX_INTERFACE_BINDINGS],
    len: u8,
}

impl InterfaceBindings {
    pub const fn new() -> Self {
        Self {
            entries: [InterfaceBinding {
                interface: 0,
                symbol: [0; 32],
            }; MAX_INTERFACE_BINDINGS],
            len: 0,
        }
    }

    /// Add one non-zero, unique-interface binding. The order of accepted
    /// bindings is part of the candidate digest.
    pub fn push(&mut self, binding: InterfaceBinding) -> Result<(), CandidateError> {
        if !binding.is_valid() {
            return Err(CandidateError::InvalidBinding);
        }
        if self
            .as_slice()
            .iter()
            .any(|existing| existing.interface == binding.interface)
        {
            return Err(CandidateError::InvalidBinding);
        }
        if usize::from(self.len) == MAX_INTERFACE_BINDINGS {
            return Err(CandidateError::Capacity);
        }
        self.entries[usize::from(self.len)] = binding;
        self.len += 1;
        Ok(())
    }

    pub fn as_slice(&self) -> &[InterfaceBinding] {
        &self.entries[..usize::from(self.len)]
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for InterfaceBindings {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-supplied candidate identity. Every field is covered by the
/// computed candidate digest used for duplicate detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateSpec {
    pub id: CandidateId,
    pub tree: Fingerprint,
    pub commit: Fingerprint,
    pub source_digest: Fingerprint,
    pub toolchain: Fingerprint,
    pub config: Fingerprint,
    pub profile: ProfileBinding,
    pub semantic_revision: u32,
    pub acceptance: AcceptanceIdentity,
    pub bindings: InterfaceBindings,
}

/// A registered candidate: immutable spec plus its computed digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateRecord {
    spec: CandidateSpec,
    digest: Fingerprint,
}

impl CandidateRecord {
    pub const fn id(&self) -> CandidateId {
        self.spec.id
    }

    pub const fn digest(&self) -> Fingerprint {
        self.digest
    }

    pub const fn tree(&self) -> Fingerprint {
        self.spec.tree
    }

    pub const fn commit(&self) -> Fingerprint {
        self.spec.commit
    }

    pub const fn source_digest(&self) -> Fingerprint {
        self.spec.source_digest
    }

    pub const fn toolchain(&self) -> Fingerprint {
        self.spec.toolchain
    }

    pub const fn config(&self) -> Fingerprint {
        self.spec.config
    }

    pub const fn profile(&self) -> ProfileBinding {
        self.spec.profile
    }

    pub const fn semantic_revision(&self) -> u32 {
        self.spec.semantic_revision
    }

    pub const fn acceptance(&self) -> AcceptanceIdentity {
        self.spec.acceptance
    }

    pub fn bindings(&self) -> &InterfaceBindings {
        &self.spec.bindings
    }

    pub const fn spec(&self) -> &CandidateSpec {
        &self.spec
    }
}

/// Candidate lifecycle local to this model. `Pending` is never accepted;
/// `Accepted` is set only by [`CandidateRegister::accept`]. The formal
/// TestRegistry is not connected, so no state here is a formal number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateState {
    Pending,
    Accepted,
}

/// Outcome of applying a candidate/manifest registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterOutcome {
    Inserted,
    Unchanged,
}

/// Why a candidate operation was refused. This is a model-level error, not
/// a wire status or an ABI return code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateError {
    Invalid,
    InvalidBinding,
    Capacity,
    Conflict,
    Unknown,
}

fn candidate_spec_valid(spec: &CandidateSpec) -> Result<(), CandidateError> {
    if !spec.id.is_valid()
        || !fingerprint_present(&spec.tree)
        || !fingerprint_present(&spec.commit)
        || !fingerprint_present(&spec.source_digest)
        || !fingerprint_present(&spec.toolchain)
        || !fingerprint_present(&spec.config)
        || !spec.profile.is_valid()
        || spec.semantic_revision == 0
        || !spec.acceptance.is_valid()
    {
        return Err(CandidateError::Invalid);
    }
    if spec.bindings.is_empty() {
        return Err(CandidateError::InvalidBinding);
    }
    for binding in spec.bindings.as_slice() {
        if !binding.is_valid() {
            return Err(CandidateError::InvalidBinding);
        }
    }
    Ok(())
}

fn candidate_digest(spec: &CandidateSpec) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(b"CYX/F15/CANDIDATE/v040");
    hasher.update(spec.id.raw().to_le_bytes());
    hasher.update(spec.tree);
    hasher.update(spec.commit);
    hasher.update(spec.source_digest);
    hasher.update(spec.toolchain);
    hasher.update(spec.config);
    hasher.update(spec.profile.profile.to_le_bytes());
    hasher.update(spec.profile.isa.to_le_bytes());
    hasher.update(spec.profile.environment.to_le_bytes());
    hasher.update(spec.semantic_revision.to_le_bytes());
    hasher.update(spec.acceptance.case.to_le_bytes());
    hasher.update(spec.acceptance.digest);
    hasher.update((spec.bindings.len() as u16).to_le_bytes());
    for binding in spec.bindings.as_slice() {
        hasher.update(binding.interface.to_le_bytes());
        hasher.update(binding.symbol);
    }
    hasher.finalize().into()
}

#[derive(Clone, Copy)]
struct CandidateEntry {
    record: CandidateRecord,
    state: CandidateState,
}

/// Candidate registration independent of the formal TestRegistry.
///
/// This register never assigns a formal TestRegistry number: acceptance is
/// only a local precondition. It also never accepts evidence or runs; it
/// only records the frozen candidate identity later evaluated by
/// [`EvidenceEvaluate`].
#[derive(Clone)]
pub struct CandidateRegister {
    entries: [Option<CandidateEntry>; MAX_CANDIDATES],
    len: usize,
}

impl CandidateRegister {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_CANDIDATES],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn record(&self, id: CandidateId) -> Option<&CandidateRecord> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.record.id() == id)
            .map(|entry| &entry.record)
    }

    pub fn state(&self, id: CandidateId) -> Option<CandidateState> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.record.id() == id)
            .map(|entry| entry.state)
    }

    /// Register one candidate. Same id + same computed digest is idempotent
    /// and does not reset the lifecycle state; same id + different digest is
    /// a `Conflict`; a different id may consume remaining capacity.
    pub fn register(&mut self, spec: CandidateSpec) -> Result<RegisterOutcome, CandidateError> {
        candidate_spec_valid(&spec)?;
        let digest = candidate_digest(&spec);
        for index in 0..self.len {
            let Some(entry) = &self.entries[index] else {
                continue;
            };
            if entry.record.id() == spec.id {
                return if entry.record.digest == digest {
                    Ok(RegisterOutcome::Unchanged)
                } else {
                    Err(CandidateError::Conflict)
                };
            }
        }
        if self.len == MAX_CANDIDATES {
            return Err(CandidateError::Capacity);
        }
        self.entries[self.len] = Some(CandidateEntry {
            record: CandidateRecord { spec, digest },
            state: CandidateState::Pending,
        });
        self.len += 1;
        Ok(RegisterOutcome::Inserted)
    }

    /// Explicit local acceptance. This is the only transition from Pending.
    /// Accepting twice is idempotent; an unknown id is refused.
    pub fn accept(&mut self, id: CandidateId) -> Result<(), CandidateError> {
        for index in 0..self.len {
            if let Some(entry) = &mut self.entries[index]
                && entry.record.id() == id
            {
                entry.state = CandidateState::Accepted;
                return Ok(());
            }
        }
        Err(CandidateError::Unknown)
    }

    /// True only after the explicit local acceptance. This is the
    /// prerequisite a separate formal TestRegistry approval could consume;
    /// it is not a formal number and the formal registry is not linked.
    pub fn formal_registry_eligible(&self, id: CandidateId) -> Result<bool, CandidateError> {
        match self.state(id) {
            Some(state) => Ok(state == CandidateState::Accepted),
            None => Err(CandidateError::Unknown),
        }
    }
}

impl Default for CandidateRegister {
    fn default() -> Self {
        Self::new()
    }
}

/// Frozen threshold for one measured value. Values are model inputs, not a
/// calibrated design threshold (P-F15 and actual metrics remain UNBOUND).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Threshold {
    /// PASS when measured >= bound.
    AtLeast(u64),
    /// PASS when measured <= bound.
    AtMost(u64),
}

impl Threshold {
    pub const fn holds(self, measured: u64) -> bool {
        match self {
            Self::AtLeast(bound) => measured >= bound,
            Self::AtMost(bound) => measured <= bound,
        }
    }
}

/// Result of applying a frozen benchmark threshold. `ObservationOnly` is
/// not PASS; it is emitted whenever the threshold was not bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchmarkVerdict {
    ObservationOnly,
    NotRun,
    Pass,
    Fail,
}

/// Caller-supplied benchmark plan. It is frozen by registration at the
/// registry's current generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BenchmarkSpec {
    pub id: BenchmarkId,
    pub candidate: CandidateId,
    pub candidate_digest: Fingerprint,
    pub tree: Fingerprint,
    pub profile: u16,
    pub environment: Fingerprint,
    pub workload: Fingerprint,
    pub baseline: Fingerprint,
    pub experiment: Fingerprint,
    pub seed: u64,
    pub samples: u32,
    pub warmup: u32,
    pub threshold: Option<Threshold>,
}

/// A registered, frozen manifest at one generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BenchmarkManifest {
    spec: BenchmarkSpec,
    generation: u64,
    digest: Fingerprint,
}

impl BenchmarkManifest {
    pub const fn id(&self) -> BenchmarkId {
        self.spec.id
    }

    pub const fn candidate(&self) -> CandidateId {
        self.spec.candidate
    }

    pub const fn candidate_digest(&self) -> Fingerprint {
        self.spec.candidate_digest
    }

    pub const fn tree(&self) -> Fingerprint {
        self.spec.tree
    }

    pub const fn profile(&self) -> u16 {
        self.spec.profile
    }

    pub const fn environment(&self) -> Fingerprint {
        self.spec.environment
    }

    pub const fn workload(&self) -> Fingerprint {
        self.spec.workload
    }

    pub const fn baseline(&self) -> Fingerprint {
        self.spec.baseline
    }

    pub const fn experiment(&self) -> Fingerprint {
        self.spec.experiment
    }

    pub const fn seed(&self) -> u64 {
        self.spec.seed
    }

    pub const fn samples(&self) -> u32 {
        self.spec.samples
    }

    pub const fn warmup(&self) -> u32 {
        self.spec.warmup
    }

    pub const fn threshold(&self) -> Option<Threshold> {
        self.spec.threshold
    }

    /// Boundary: without a bound threshold only observation is reported.
    pub const fn observation_only(&self) -> bool {
        self.spec.threshold.is_none()
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn digest(&self) -> Fingerprint {
        self.digest
    }

    pub const fn spec(&self) -> &BenchmarkSpec {
        &self.spec
    }

    /// Apply the frozen threshold to one measurement. No threshold means
    /// `ObservationOnly` (never PASS); a bound threshold without a
    /// measurement is NOT_RUN.
    pub const fn judge(&self, measurement: Option<u64>) -> BenchmarkVerdict {
        match (self.spec.threshold, measurement) {
            (None, _) => BenchmarkVerdict::ObservationOnly,
            (Some(_), None) => BenchmarkVerdict::NotRun,
            (Some(threshold), Some(measured)) => {
                if threshold.holds(measured) {
                    BenchmarkVerdict::Pass
                } else {
                    BenchmarkVerdict::Fail
                }
            }
        }
    }
}

/// Permission to run one benchmark plan, issued only by a current-generation
/// [`BenchmarkManifestRegistry::begin_run`]. It carries the frozen identity
/// and never implies a PASS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunPermit {
    benchmark: BenchmarkId,
    manifest_digest: Fingerprint,
    candidate: CandidateId,
    candidate_digest: Fingerprint,
    tree: Fingerprint,
    generation: u64,
    threshold: Option<Threshold>,
}

impl RunPermit {
    pub const fn benchmark(&self) -> BenchmarkId {
        self.benchmark
    }

    pub const fn manifest_digest(&self) -> Fingerprint {
        self.manifest_digest
    }

    pub const fn candidate(&self) -> CandidateId {
        self.candidate
    }

    pub const fn candidate_digest(&self) -> Fingerprint {
        self.candidate_digest
    }

    pub const fn tree(&self) -> Fingerprint {
        self.tree
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn threshold(&self) -> Option<Threshold> {
        self.threshold
    }

    /// True when no threshold is bound: only observation may be reported.
    pub const fn observation_only(&self) -> bool {
        self.threshold.is_none()
    }
}

/// Why a manifest operation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchmarkError {
    Invalid,
    IdentityMismatch,
    Capacity,
    Conflict,
    Stale,
    Unknown,
}

fn benchmark_spec_valid(spec: &BenchmarkSpec) -> Result<(), BenchmarkError> {
    if !spec.id.is_valid()
        || !spec.candidate.is_valid()
        || !fingerprint_present(&spec.candidate_digest)
        || !fingerprint_present(&spec.tree)
        || spec.profile == 0
        || !fingerprint_present(&spec.environment)
        || !fingerprint_present(&spec.workload)
        || !fingerprint_present(&spec.baseline)
        || !fingerprint_present(&spec.experiment)
        || spec.samples == 0
    {
        return Err(BenchmarkError::Invalid);
    }
    Ok(())
}

fn benchmark_digest(spec: &BenchmarkSpec, generation: u64) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(b"CYX/F15/BENCHMARK/v040");
    hasher.update(spec.id.raw().to_le_bytes());
    hasher.update(spec.candidate.raw().to_le_bytes());
    hasher.update(spec.candidate_digest);
    hasher.update(spec.tree);
    hasher.update(spec.profile.to_le_bytes());
    hasher.update(spec.environment);
    hasher.update(spec.workload);
    hasher.update(spec.baseline);
    hasher.update(spec.experiment);
    hasher.update(spec.seed.to_le_bytes());
    hasher.update(spec.samples.to_le_bytes());
    hasher.update(spec.warmup.to_le_bytes());
    match spec.threshold {
        None => hasher.update([0u8]),
        Some(Threshold::AtLeast(bound)) => {
            hasher.update([1u8]);
            hasher.update(bound.to_le_bytes());
        }
        Some(Threshold::AtMost(bound)) => {
            hasher.update([2u8]);
            hasher.update(bound.to_le_bytes());
        }
    }
    hasher.update(generation.to_le_bytes());
    hasher.finalize().into()
}

/// Frozen benchmark manifest registry scoped to one monotonic generation.
///
/// A manifest must be registered here (with a matching registered candidate
/// record) before [`Self::begin_run`] yields a permit. Registering the same
/// id at the same generation with the same computed digest is idempotent;
/// changing any field, including the threshold, is a `Conflict`. Advancing
/// the generation leaves old manifests lookup-able for audit but stale for
/// running.
#[derive(Clone)]
pub struct BenchmarkManifestRegistry {
    generation: u64,
    entries: [Option<BenchmarkManifest>; MAX_MANIFESTS],
    len: usize,
}

impl BenchmarkManifestRegistry {
    pub fn new(generation: u64) -> Result<Self, BenchmarkError> {
        if generation == 0 {
            return Err(BenchmarkError::Invalid);
        }
        Ok(Self {
            generation,
            entries: [None; MAX_MANIFESTS],
            len: 0,
        })
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Move to a strictly newer generation. All older manifests remain in
    /// the table but no longer yield a run permit.
    pub fn advance_generation(&mut self, generation: u64) -> Result<(), BenchmarkError> {
        if generation <= self.generation {
            return Err(BenchmarkError::Stale);
        }
        self.generation = generation;
        Ok(())
    }

    /// Freeze one manifest after validating its fields and its binding to
    /// the registered candidate record.
    pub fn register(
        &mut self,
        spec: BenchmarkSpec,
        candidate: &CandidateRecord,
    ) -> Result<RegisterOutcome, BenchmarkError> {
        benchmark_spec_valid(&spec)?;
        if spec.candidate != candidate.id()
            || spec.candidate_digest != candidate.digest()
            || spec.tree != candidate.tree()
        {
            return Err(BenchmarkError::IdentityMismatch);
        }
        let digest = benchmark_digest(&spec, self.generation);
        for index in 0..self.len {
            let Some(existing) = &self.entries[index] else {
                continue;
            };
            if existing.spec.id == spec.id && existing.generation == self.generation {
                return if existing.digest == digest {
                    Ok(RegisterOutcome::Unchanged)
                } else {
                    Err(BenchmarkError::Conflict)
                };
            }
        }
        if self.len == MAX_MANIFESTS {
            return Err(BenchmarkError::Capacity);
        }
        self.entries[self.len] = Some(BenchmarkManifest {
            spec,
            generation: self.generation,
            digest,
        });
        self.len += 1;
        Ok(RegisterOutcome::Inserted)
    }

    /// Current-generation manifest for `id`, if any.
    pub fn manifest(&self, id: BenchmarkId) -> Option<&BenchmarkManifest> {
        self.entries
            .iter()
            .flatten()
            .find(|manifest| manifest.spec.id == id && manifest.generation == self.generation)
    }

    /// Exact-generation lookup for audit (including stale manifests).
    pub fn manifest_at(&self, id: BenchmarkId, generation: u64) -> Option<&BenchmarkManifest> {
        self.entries
            .iter()
            .flatten()
            .find(|manifest| manifest.spec.id == id && manifest.generation == generation)
    }

    /// Register-before-run boundary. An unknown id is `Unknown`; a manifest
    /// that exists only in an older generation is `Stale`.
    pub fn begin_run(&self, id: BenchmarkId) -> Result<RunPermit, BenchmarkError> {
        let mut saw_stale = false;
        for manifest in self.entries.iter().flatten() {
            if manifest.spec.id != id {
                continue;
            }
            if manifest.generation != self.generation {
                saw_stale = true;
                continue;
            }
            return Ok(RunPermit {
                benchmark: id,
                manifest_digest: manifest.digest,
                candidate: manifest.spec.candidate,
                candidate_digest: manifest.spec.candidate_digest,
                tree: manifest.spec.tree,
                generation: manifest.generation,
                threshold: manifest.spec.threshold,
            });
        }
        if saw_stale {
            Err(BenchmarkError::Stale)
        } else {
            Err(BenchmarkError::Unknown)
        }
    }
}

/// Existing proof classes named by the design. This is an identity label
/// only: the model does not run a proof class or claim any formal gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofClass {
    StaticEl1,
    ModelCheck,
    RuntimeQemu,
    ArchA53,
}

/// Identity to which evidence must be bound. It is built from a registered
/// candidate and a current [`RunPermit`]; the caller also supplies the proof
/// class and Judge digest. None of these facts is authenticated here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvaluationIdentity {
    pub candidate: CandidateId,
    pub candidate_digest: Fingerprint,
    pub tree: Fingerprint,
    pub semantic_revision: u32,
    pub manifest: BenchmarkId,
    pub manifest_digest: Fingerprint,
    pub generation: u64,
    pub proof_class: ProofClass,
    pub judge: Fingerprint,
}

impl EvaluationIdentity {
    /// Bind a candidate record and its current run permit into one frozen
    /// evaluation identity. A candidate/permit mismatch is `Unbound`; an
    /// absent Judge digest is `Invalid`.
    pub fn bind(
        candidate: &CandidateRecord,
        permit: &RunPermit,
        proof_class: ProofClass,
        judge: Fingerprint,
    ) -> Result<Self, EvidenceError> {
        if !fingerprint_present(&judge) {
            return Err(EvidenceError::Invalid);
        }
        if candidate.id() != permit.candidate()
            || candidate.digest() != permit.candidate_digest()
            || candidate.tree() != permit.tree()
        {
            return Err(EvidenceError::Unbound);
        }
        Ok(Self {
            candidate: candidate.id(),
            candidate_digest: candidate.digest(),
            tree: candidate.tree(),
            semantic_revision: candidate.semantic_revision(),
            manifest: permit.benchmark(),
            manifest_digest: permit.manifest_digest(),
            generation: permit.generation(),
            proof_class,
            judge,
        })
    }
}

/// Frozen applicability / observability of one proof slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeState {
    /// Scope is true and required observation is available.
    InScopeObserved,
    /// Scope is true but the mandatory probe is missing: NOT_MEASURABLE.
    InScopeProbeMissing,
    /// Frozen applicability proves the slot not applicable: NOT_RUN(NA).
    NotApplicable,
    /// Applicability or observability is unresolved: NOT_RUN.
    Unknown,
}

/// What the bound evidence says. These are caller-supplied classifications;
/// the model does not parse or check the original artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceResult {
    /// Complete required evidence and the assertion holds.
    Holds,
    /// Reliable actual applicable assertion violates.
    Violates,
    /// Known belonging evidence parsed illegal.
    Malformed,
    /// Known belonging evidence contradicts the frozen identity.
    ContradictsIdentity,
    /// Checker cannot reliably decide.
    Undecided,
    /// Checker crashed before it could deliver a reliable decision.
    CheckerCrash,
    /// CI runner/tool was lost or timed out (not a product timeout).
    RunnerLost,
    /// Unknown observation kind: never PASS.
    Unknown,
    /// Unsupported observation kind: never PASS.
    Unsupported,
}

impl EvidenceResult {
    /// Only these original-artifact outcomes can seal a slot FAIL.
    pub const fn is_reliable_failure(self) -> bool {
        matches!(
            self,
            Self::Violates | Self::Malformed | Self::ContradictsIdentity
        )
    }
}

/// Whether the evidence is the bound original artifact or only a tool
/// summary. A tool summary is not the original and never yields PASS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceOrigin {
    Original,
    ToolSummary,
}

/// One submission for one proof slot, bound to a frozen identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub identity: EvaluationIdentity,
    pub slot: u16,
    pub run_id: u64,
    pub origin: EvidenceOrigin,
    pub result: EvidenceResult,
}

impl Evidence {
    pub const fn new(
        identity: EvaluationIdentity,
        slot: u16,
        run_id: u64,
        origin: EvidenceOrigin,
        result: EvidenceResult,
    ) -> Self {
        Self {
            identity,
            slot,
            run_id,
            origin,
            result,
        }
    }
}

/// Per-slot atomic verdict. `NotMeasurable` models "scope=true but a
/// mandatory probe is missing" and is distinct from NOT_RUN/PASS/FAIL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Pass,
    Fail,
    NotRun,
    NotMeasurable,
}

/// Aggregated verdict per F15-D2: PASS / FAIL / NOT_RUN only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AggregateVerdict {
    Pass,
    Fail,
    NotRun,
}

/// Outcome of an evidence submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitOutcome {
    Recorded,
    Unchanged,
}

/// Why an evidence operation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceError {
    Invalid,
    InvalidSlot,
    InvalidRun,
    UnknownSlot,
    Capacity,
    Unbound,
    Stale,
    Conflict,
    FailureSealed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AppliedEvidence {
    run_id: u64,
    origin: EvidenceOrigin,
    result: EvidenceResult,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SlotEntry {
    slot: u16,
    scope: ScopeState,
    history: [Option<AppliedEvidence>; MAX_RUNS_PER_SLOT],
    history_len: u8,
    failure: Option<AppliedEvidence>,
}

/// Minimal evidence evaluator over required proof slots.
///
/// One identity and proof class/Judge governs the whole evaluation. A slot
/// is added with its frozen applicability/observability state. Submission is
/// refused when the identity differs (foreign tree/candidate, another
/// proof class or Judge) or is stale (another generation). A reliable
/// violation, malformed belonging record or original-artifact identity
/// contradiction seals the slot's FAIL: retries with a new run id are
/// refused and can never overwrite it. A reliable PASS is kept in the
/// bounded per-slot history; a later checker crash, runner loss, undecided,
/// unknown, unsupported or tool-summary record cannot erase it. Missing
/// applicable slots stay NOT_RUN. Aggregation follows F15-D2 exactly for
/// PASS, FAIL and NOT_RUN; the per-slot `NotMeasurable` state is preserved
/// separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceEvaluate {
    identity: EvaluationIdentity,
    slots: [Option<SlotEntry>; MAX_SLOTS],
    len: usize,
}

impl EvidenceEvaluate {
    pub const fn new(identity: EvaluationIdentity) -> Self {
        Self {
            identity,
            slots: [None; MAX_SLOTS],
            len: 0,
        }
    }

    pub const fn identity(&self) -> &EvaluationIdentity {
        &self.identity
    }

    pub const fn slot_count(&self) -> usize {
        self.len
    }

    pub fn slot_scope(&self, slot: u16) -> Option<ScopeState> {
        self.slots
            .iter()
            .flatten()
            .find(|entry| entry.slot == slot)
            .map(|entry| entry.scope)
    }

    fn index_of(&self, slot: u16) -> Option<usize> {
        self.slots
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.slot == slot))
    }

    /// Add one required proof slot. Re-adding the same slot with the same
    /// scope is idempotent; a different scope is `Conflict`.
    pub fn add_slot(&mut self, slot: u16, scope: ScopeState) -> Result<(), EvidenceError> {
        if slot == 0 {
            return Err(EvidenceError::InvalidSlot);
        }
        if let Some(index) = self.index_of(slot) {
            return match self.slots[index] {
                Some(entry) if entry.scope == scope => Ok(()),
                _ => Err(EvidenceError::Conflict),
            };
        }
        if self.len == MAX_SLOTS {
            return Err(EvidenceError::Capacity);
        }
        self.slots[self.len] = Some(SlotEntry {
            slot,
            scope,
            history: [None; MAX_RUNS_PER_SLOT],
            history_len: 0,
            failure: None,
        });
        self.len += 1;
        Ok(())
    }

    /// Submit one bound observation for a registered slot.
    pub fn submit(&mut self, evidence: Evidence) -> Result<SubmitOutcome, EvidenceError> {
        if evidence.slot == 0 {
            return Err(EvidenceError::InvalidSlot);
        }
        if evidence.run_id == 0 {
            return Err(EvidenceError::InvalidRun);
        }
        if evidence.identity.generation != self.identity.generation {
            return Err(EvidenceError::Stale);
        }
        if evidence.identity != self.identity {
            return Err(EvidenceError::Unbound);
        }
        let index = self
            .index_of(evidence.slot)
            .ok_or(EvidenceError::UnknownSlot)?;
        let applied = AppliedEvidence {
            run_id: evidence.run_id,
            origin: evidence.origin,
            result: evidence.result,
        };
        let Some(entry) = self.slots[index].as_mut() else {
            return Err(EvidenceError::UnknownSlot);
        };
        if let Some(failure) = entry.failure {
            if failure == applied {
                return Ok(SubmitOutcome::Unchanged);
            }
            return Err(EvidenceError::FailureSealed);
        }
        for previous in entry.history[..usize::from(entry.history_len)]
            .iter()
            .flatten()
        {
            if previous.run_id == applied.run_id {
                return if *previous == applied {
                    Ok(SubmitOutcome::Unchanged)
                } else {
                    Err(EvidenceError::Conflict)
                };
            }
        }
        if usize::from(entry.history_len) == MAX_RUNS_PER_SLOT {
            return Err(EvidenceError::Capacity);
        }
        entry.history[usize::from(entry.history_len)] = Some(applied);
        entry.history_len += 1;
        let seals_failure =
            applied.origin == EvidenceOrigin::Original && applied.result.is_reliable_failure();
        if seals_failure {
            entry.failure = Some(applied);
        }
        Ok(SubmitOutcome::Recorded)
    }

    /// Atomic verdict for one registered slot. Reliable FAIL is checked
    /// first (after a frozen not-applicable slot, which is not an applicable
    /// assertion), so a missing/probe-missing state can never mask it.
    pub fn verdict(&self, slot: u16) -> Option<Verdict> {
        let entry = self
            .slots
            .iter()
            .flatten()
            .find(|entry| entry.slot == slot)?;
        if entry.scope == ScopeState::NotApplicable {
            return Some(Verdict::NotRun);
        }
        if entry.failure.is_some() {
            return Some(Verdict::Fail);
        }
        Some(match entry.scope {
            ScopeState::NotApplicable => Verdict::NotRun,
            ScopeState::Unknown => Verdict::NotRun,
            ScopeState::InScopeProbeMissing => Verdict::NotMeasurable,
            ScopeState::InScopeObserved => {
                let reliable_pass = entry.history[..usize::from(entry.history_len)]
                    .iter()
                    .flatten()
                    .any(|applied| {
                        applied.origin == EvidenceOrigin::Original
                            && applied.result == EvidenceResult::Holds
                    });
                if reliable_pass {
                    Verdict::Pass
                } else {
                    Verdict::NotRun
                }
            }
        })
    }

    /// F15-D2 aggregate over applicable mandatory atomic results.
    ///
    /// Any reliable FAIL yields FAIL (even if other slots are missing or
    /// not-run); otherwise any non-PASS applicable slot or an empty
    /// applicable mandatory set yields NOT_RUN; only all-PASS yields PASS.
    /// Not-applicable slots are excluded from the mandatory set.
    pub fn aggregate(&self) -> AggregateVerdict {
        let mut applicable = 0usize;
        let mut any_fail = false;
        let mut all_pass = true;
        for entry in self.slots.iter().flatten() {
            if entry.scope == ScopeState::NotApplicable {
                continue;
            }
            applicable += 1;
            match self.verdict(entry.slot) {
                Some(Verdict::Fail) => any_fail = true,
                Some(Verdict::Pass) => {}
                _ => all_pass = false,
            }
        }
        if any_fail {
            AggregateVerdict::Fail
        } else if applicable == 0 || !all_pass {
            AggregateVerdict::NotRun
        } else {
            AggregateVerdict::Pass
        }
    }
}
