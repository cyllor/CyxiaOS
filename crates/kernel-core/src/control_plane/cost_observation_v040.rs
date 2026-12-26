//! CPU0 cost projection and the F10 CostRead / MeasurementStatus model.
//!
//! The signed resident consumes CpuActivitySampler after reconciliation of
//! the continuous CPU0 ledger. The generic fact table below is separate and
//! cannot issue credits or change the underlying account.
//!
//! Modelled: every fact is keyed by scope, unit, window and clock generation
//! and carries its source, quality and value. Windows are half-open
//! `[start, end)` and bounded by [`MAX_WINDOW_NS`]. A fact from another scope
//! or clock generation, an invalid window, an unknown-quality fact, a
//! duplicate key, and a write past the per-unit capacity are refused.
//! Reads are exact-window and per-unit. A unit declared
//! [`MeasurementStatus::NotMeasurable`] never returns a number (record is
//! refused and read reports not measurable); no value is fabricated for a
//! missing sensor. CPU nanoseconds have their own status and capacity, so an
//! optional energy failure or overload cannot remove an ordinary CPU
//! observation. Facts of different units never combine:
//! [`CostFact::checked_add`] refuses a unit mismatch.
//!
//! Not modelled: real clock/sensor acquisition, calibration and error,
//! quality floors (P-F10-01 stays UNBOUND), authorization, protected storage,
//! linearization or lifetime of the generic table.

/// Version of this source-level candidate model (not a wire/ABI version).
pub const COST_OBSERVATION_MODEL_VERSION: u16 = 1;

/// Largest window this pure model accepts, in nanoseconds.
///
/// This is a model capacity guard, not a frozen P-F10-01 parameter:
/// `sample_period`, `counter_width`, `valid_gap` and `quality_floor` remain
/// UNBOUND in R7.10.
pub const MAX_WINDOW_NS: u64 = 1_000_000_000;

/// Maximum number of facts retained for one unit of one observation.
///
/// Also a model capacity guard, not a platform contract. The bound is per
/// unit so an optional energy table cannot crowd out the CPU nanosecond table.
pub const MAX_FACTS_PER_UNIT: usize = 8;

/// Opaque, caller-supplied cost scope identity. This model does not
/// authenticate it; zero is not a valid id.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ScopeId(u64);

impl ScopeId {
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

/// Dimension of a cost fact. Joules is device/whole-system energy and is
/// never derived from CPU activity by this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unit {
    /// CPU execution time in the F09 clock domain.
    Nanoseconds,
    /// Byte quantities (memory, transfer).
    Bytes,
    /// Page-granular memory quantities.
    Pages,
    /// Device or whole-system energy; a sensor or no number at all.
    Joules,
}

impl Unit {
    /// Number of units in the fixed per-unit tables below.
    pub const COUNT: usize = 4;

    const fn index(self) -> usize {
        match self {
            Self::Nanoseconds => 0,
            Self::Bytes => 1,
            Self::Pages => 2,
            Self::Joules => 3,
        }
    }
}

/// Ordered quality classification of a measurement.
///
/// Only [`Quality::Unknown`] is rejected as a fact. Estimated samples stay
/// explicitly labelled; this model does not choose a `quality_floor` value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Quality {
    Unknown,
    Estimated,
    Measured,
}

impl Quality {
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Identity and generation of the source that produced a fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CostSource {
    pub id: u32,
    pub generation: u64,
}

impl CostSource {
    pub const fn new(id: u32, generation: u64) -> Self {
        Self { id, generation }
    }

    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

/// Half-open measurement window `[start_ns, end_ns)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasurementWindow {
    pub start_ns: u64,
    pub end_ns: u64,
}

impl MeasurementWindow {
    pub const fn new(start_ns: u64, end_ns: u64) -> Self {
        Self { start_ns, end_ns }
    }

    /// Window length, or `None` when it is empty, reversed or too long.
    /// Checked subtraction means a wrapped boundary is never accepted.
    pub const fn span_ns(self) -> Option<u64> {
        match self.end_ns.checked_sub(self.start_ns) {
            Some(span) if span > 0 && span <= MAX_WINDOW_NS => Some(span),
            _ => None,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.span_ns().is_some()
    }
}

/// Identity of one cost fact: scope, unit, window and clock generation.
/// The clock generation is the caller's clock-domain epoch, not a timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasurementKey {
    pub scope: ScopeId,
    pub unit: Unit,
    pub window: MeasurementWindow,
    pub clock_generation: u64,
}

impl MeasurementKey {
    pub const fn new(
        scope: ScopeId,
        unit: Unit,
        window: MeasurementWindow,
        clock_generation: u64,
    ) -> Self {
        Self {
            scope,
            unit,
            window,
            clock_generation,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.scope.is_valid() && self.clock_generation != 0 && self.window.is_valid()
    }
}

/// A dimensioned, sourced and quality-classified cost sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CostFact {
    pub key: MeasurementKey,
    pub source: CostSource,
    pub quality: Quality,
    pub value: u64,
}

impl CostFact {
    pub const fn new(
        key: MeasurementKey,
        source: CostSource,
        quality: Quality,
        value: u64,
    ) -> Self {
        Self {
            key,
            source,
            quality,
            value,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.key.is_valid() && self.source.is_valid() && self.quality.is_known()
    }

    /// Unit-safe checked addition of two values.
    ///
    /// This guards only unit identity and overflow. It does not prove the
    /// windows are disjoint, the scopes match, or that a caller may account
    /// for both samples in one ledger; those accounting rules stay outside
    /// this model. Different units are always refused.
    pub fn checked_add(self, other: Self) -> Result<Self, CostError> {
        if self.key.unit != other.key.unit {
            return Err(CostError::UnitMismatch);
        }
        let value = self
            .value
            .checked_add(other.value)
            .ok_or(CostError::Overflow)?;
        Ok(Self { value, ..self })
    }
}

/// Reason a model operation was refused. This is a model-level error, not a
/// wire status and not a new ABI return code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CostError {
    InvalidScope,
    InvalidClockGeneration,
    ScopeMismatch,
    ClockGenerationMismatch,
    InvalidWindow,
    InvalidSource,
    InvalidQuality,
    UnitMismatch,
    Duplicate,
    Capacity,
    Overflow,
    NotMeasurable,
}

/// Measurement classification of a unit or of a cost read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeasurementStatus {
    /// A valid fact exists for the requested window and unit.
    Present,
    /// The source is absent or not measurable, or this window has no valid
    /// sample. Never a numeric value.
    NotMeasurable,
    /// No measurement was attempted or declared for this unit yet.
    NotRun,
}

/// Result of a cost read. A numeric fact is returned only in `Present`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CostRead {
    Present(CostFact),
    NotMeasurable,
    NotRun,
}

impl CostRead {
    pub const fn status(self) -> MeasurementStatus {
        match self {
            Self::Present(_) => MeasurementStatus::Present,
            Self::NotMeasurable => MeasurementStatus::NotMeasurable,
            Self::NotRun => MeasurementStatus::NotRun,
        }
    }

    pub const fn fact(self) -> Option<CostFact> {
        match self {
            Self::Present(fact) => Some(fact),
            Self::NotMeasurable | Self::NotRun => None,
        }
    }
}

/// Bounded, scoped fact table for one scope and one clock generation.
///
/// The status inputs are declared by the caller; this pure model cannot read
/// a real sensor, verify calibration or authenticate the declaration. A
/// successful `record` moves a `NotRun` unit to `Present`. A unit declared
/// `NotMeasurable` refuses records and reads alike, so a missing energy
/// sensor can never yield a number.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CostObservation {
    scope: ScopeId,
    clock_generation: u64,
    measurement: [MeasurementStatus; Unit::COUNT],
    facts: [[Option<CostFact>; MAX_FACTS_PER_UNIT]; Unit::COUNT],
    len: [usize; Unit::COUNT],
}

impl CostObservation {
    pub fn new(scope: ScopeId, clock_generation: u64) -> Result<Self, CostError> {
        if !scope.is_valid() {
            return Err(CostError::InvalidScope);
        }
        if clock_generation == 0 {
            return Err(CostError::InvalidClockGeneration);
        }
        Ok(Self {
            scope,
            clock_generation,
            measurement: [MeasurementStatus::NotRun; Unit::COUNT],
            facts: [[None; MAX_FACTS_PER_UNIT]; Unit::COUNT],
            len: [0; Unit::COUNT],
        })
    }

    pub const fn scope(&self) -> ScopeId {
        self.scope
    }

    pub const fn clock_generation(&self) -> u64 {
        self.clock_generation
    }

    pub const fn measurement_status(&self, unit: Unit) -> MeasurementStatus {
        self.measurement[unit.index()]
    }

    /// Declare the externally-known support state of one unit. This is a
    /// model input, not a claim that a sensor was verified.
    pub fn declare_measurement_status(&mut self, unit: Unit, status: MeasurementStatus) {
        self.measurement[unit.index()] = status;
    }

    /// Record one fact after validating its scope, clock generation, window,
    /// source, quality, uniqueness and remaining capacity.
    pub fn record(&mut self, fact: CostFact) -> Result<(), CostError> {
        if fact.key.scope != self.scope {
            return Err(CostError::ScopeMismatch);
        }
        if fact.key.clock_generation != self.clock_generation {
            return Err(CostError::ClockGenerationMismatch);
        }
        if !fact.key.window.is_valid() {
            return Err(CostError::InvalidWindow);
        }
        if !fact.source.is_valid() {
            return Err(CostError::InvalidSource);
        }
        if !fact.quality.is_known() {
            return Err(CostError::InvalidQuality);
        }

        let index = fact.key.unit.index();
        if self.measurement[index] == MeasurementStatus::NotMeasurable {
            return Err(CostError::NotMeasurable);
        }
        for existing in self.facts[index][..self.len[index]].iter().flatten() {
            if existing.key == fact.key {
                return Err(CostError::Duplicate);
            }
        }
        if self.len[index] == MAX_FACTS_PER_UNIT {
            return Err(CostError::Capacity);
        }

        self.facts[index][self.len[index]] = Some(fact);
        self.len[index] += 1;
        self.measurement[index] = MeasurementStatus::Present;
        Ok(())
    }

    /// Exact-window, per-unit lookup. A missing fact, an unknown-quality
    /// fact and a declared-unmeasurable unit all return a non-numeric state.
    pub fn cost_read(&self, window: MeasurementWindow, unit: Unit) -> Result<CostRead, CostError> {
        if !window.is_valid() {
            return Err(CostError::InvalidWindow);
        }
        let index = unit.index();
        match self.measurement[index] {
            MeasurementStatus::NotMeasurable => return Ok(CostRead::NotMeasurable),
            MeasurementStatus::NotRun => return Ok(CostRead::NotRun),
            MeasurementStatus::Present => {}
        }

        for fact in self.facts[index][..self.len[index]].iter().flatten() {
            if fact.key.unit == unit && fact.key.window == window {
                return Ok(if fact.quality.is_known() {
                    CostRead::Present(*fact)
                } else {
                    CostRead::NotMeasurable
                });
            }
        }
        Ok(CostRead::NotMeasurable)
    }
}

/// A snapshot of CPU0's continuous cursor after the original ledger debit
/// has reconciled with the PMU. No field represents spendable credit.
/// `wall_ns` is the upper edge of the accounting bracket, never a deadline
/// observation. Boot identity scopes the counters to one signed session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuCounters {
    pub boot_epoch: u64,
    pub frequency_hz: u64,
    pub virtual_counter: bool,
    pub wall_ns: u64,
    pub observed_ns: u64,
    pub scheduler_ns: u64,
    pub service_ns: u64,
}

/// Non-overlapping CPU0 activity. Scheduler CPU is direct work, paid
/// resident turns are shared services, and residual EL1 costs stay
/// unattributed. These are CPU nanoseconds, never wall time or Joules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuActivity {
    pub boot_epoch: u64,
    pub frequency_hz: u64,
    pub virtual_counter: bool,
    pub window: MeasurementWindow,
    pub direct_cpu_ns: u64,
    pub shared_service_cpu_ns: u64,
    pub unattributed_cpu_ns: u64,
    covered_cpu_ns: u64,
}

impl CpuActivity {
    pub const fn covered_cpu_ns(&self) -> u64 {
        self.covered_cpu_ns
    }

    /// Accounting uses the profile's PMU conversion and charge boundaries.
    /// Neither the PMU conversion nor the generic timer is calibrated here.
    pub const fn quality(&self) -> Quality {
        Quality::Estimated
    }

    pub const fn clock_quality(&self) -> Quality {
        Quality::Unknown
    }

    pub const fn energy_status(&self) -> MeasurementStatus {
        MeasurementStatus::NotMeasurable
    }
}

/// One serialized reader per continuous accounting origin. A gap needs a
/// new baseline. Keep the prior watermark to refuse replay across a gap.
#[derive(Default)]
pub struct CpuActivitySampler {
    watermark: Option<CpuCounters>,
    gap: bool,
}

impl CpuActivitySampler {
    pub fn observe(&mut self, point: Option<CpuCounters>) -> Option<CpuActivity> {
        let contiguous = !core::mem::replace(&mut self.gap, true);
        let end = point?;
        if end.boot_epoch == 0 || end.boot_epoch == u64::MAX || end.frequency_hz == 0 {
            return None;
        }
        end.observed_ns
            .checked_sub(end.scheduler_ns)?
            .checked_sub(end.service_ns)?;
        let Some(start) = self.watermark else {
            self.watermark = Some(end);
            self.gap = false;
            return None;
        };
        if end.boot_epoch != start.boot_epoch
            || end.frequency_hz != start.frequency_hz
            || end.virtual_counter != start.virtual_counter
            || end.wall_ns <= start.wall_ns
        {
            return None;
        }
        let covered_cpu_ns = end.observed_ns.checked_sub(start.observed_ns)?;
        let direct_cpu_ns = end.scheduler_ns.checked_sub(start.scheduler_ns)?;
        let shared_service_cpu_ns = end.service_ns.checked_sub(start.service_ns)?;
        let unattributed_cpu_ns = covered_cpu_ns
            .checked_sub(direct_cpu_ns)?
            .checked_sub(shared_service_cpu_ns)?;
        self.watermark = Some(end);
        let window = MeasurementWindow::new(start.wall_ns, end.wall_ns);
        window.span_ns()?;
        self.gap = false;
        contiguous.then_some(CpuActivity {
            boot_epoch: end.boot_epoch,
            frequency_hz: end.frequency_hz,
            virtual_counter: end.virtual_counter,
            window,
            direct_cpu_ns,
            shared_service_cpu_ns,
            unattributed_cpu_ns,
            covered_cpu_ns,
        })
    }
}
