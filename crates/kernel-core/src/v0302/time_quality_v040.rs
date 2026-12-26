//! F09 R7.10 candidate `TimeRead` / `TimestampCorrelate` value model.
//!
//! Design anchors (all `Proposed`; formal gates and runtime stay `NOT_RUN`):
//! `docs/design/v0.4/r7.10/modules/F09_Time_Deadline.md` line 23 (`TimeRead`
//! returns a time value plus usable error information, reports exceptions
//! explicitly and never substitutes wall-clock), line 37 (cross-domain time
//! error is marked), lines 44-49 (correlate only within the actually
//! calibrated error; no valid error model means UNKNOWN, never a fabricated
//! precise timing), lines 58/62 (no reliable mapping keeps UNKNOWN and does
//! not refresh the original deadline), line 125 (checked conversion and
//! epoch), line 142 (an absolute deadline is bound to a trusted monotonic
//! `clock_id`/epoch; an error interval crossing a boundary is UNKNOWN) and
//! lines 145-146 (paired samples, offset plus error interval; ordering may
//! only be claimed when the intervals are disjoint). The V0.30.3 F09 "time
//! error" rule is applied the same way: equality at a deadline is on time,
//! an error interval that crosses a boundary is UNKNOWN, and an uncalibrated
//! clock is not compared.
//!
//! The signed CPU0 activity owner uses the sequential reader to qualify
//! its existing generic-timer observation. This module has no syscall,
//! wire/ABI structure, persistence or scheduler/timer state. The
//! candidate `read_clock_quality_v3` / `clock_v3_domain` adapters only convert
//! the same generic-timer ticks and frequency that the AArch64 `read_clock_v3`
//! path already reads into a `TimeRead` carrying `TimeQuality::Unknown` (the
//! platform exposes no calibrated error bound or validity span). The
//! default-off `v040-time-quality-candidate` AArch64 production policy-lock
//! meter and signed scheduler access observation both use
//! [`TimeRead::bounds_interval_with`] to decide whether a completed section
//! can count as a bounded measurement (`Unknown` goes to the existing
//! unmeasured bucket). No syscall result uses the adapters;
//! the unscoped candidate id/generation are placeholders. Signed reads bind
//! the selected counter and boot session locally, without a calibrated
//! reset epoch. The model is not wired to
//! F01 clock hardware, F02 CPU migration, F04 ABI, F08 devices, F12 budgets,
//! F14 recovery or the existing `v0302::time` timer model. It does not model
//! suspend/steal/skew drift over time, unreported frequency changes, read
//! barriers, locking, durability or capacity. A "clock jump" is
//! only expressible as a declared new [`ClockGeneration`] (or, if it goes
//! backwards without one, as [`TimeError::TimeRegression`]); a silent forward
//! jump cannot be detected from ticks alone. Every concrete number used by
//! the tests is an arithmetic vector, not a measured platform value. No
//! formal acceptance ID is claimed as passed.
//!
//! Modelled relations:
//!
//! * [`ClockDomain`] = id + generation + exact rational Hz + [`TimeQuality`].
//!   `TimeQuality::Unknown` has no error bound; `Bounded { error_ns,
//!   valid_span_ns }` carries the measured worst-case symmetric error and
//!   the validity span from the sample. Zero/degenerate frequencies cannot
//!   be constructed, and tick conversion is checked integer arithmetic.
//! * [`TimeRead`] is the result of reading one domain: it preserves the
//!   domain, generation, frequency, time, quality and (through quality) `error_ns` and
//!   `valid_span_ns`. A wrong domain is [`TimeError::CrossDomain`]; an old
//!   generation is [`TimeError::Stale`].
//! * [`ClockReader`] rejects a backwards read in one generation with
//!   [`TimeError::TimeRegression`] without moving the monotonic watermark.
//!   A declared discontinuity installs a newer generation, drops calibration,
//!   resets that watermark, and makes old reads/deadlines stale through
//!   [`TimeRead::check_current`].
//! * [`TimeRead::compare_same_domain`] requires the same domain and
//!   generation. An unknown quality, or overlapping error intervals, yields
//!   [`TimeComparison::Unknown`] rather than comparing raw numbers.
//! * [`AbsoluteDeadline`] carries its own domain and generation. Its
//!   [`AbsoluteDeadline::status`] takes the current domain: another domain
//!   is rejected (never a cross-domain "instant difference"), an old
//!   generation is stale, `Unknown` quality is `Unknown`, and a bounded
//!   error interval that straddles the deadline is `Unknown`. Equality at
//!   the deadline is [`DeadlineState::Due`].
//! * [`TimestampCorrelate::correlate`] needs a [`TimestampPair`] from two
//!   distinct current generations, both bounded sample qualities, an
//!   explicit pairing error bound, freshness in each sample's own domain,
//!   and a combined worst-case error `sample_a + sample_b + pairing` no
//!   larger than [`CorrelationPolicy::max_error_ns`]. It returns a bounded
//!   offset with `max_error_ns`, per-domain validity ends and effective
//!   span, or [`CorrelationOutcome::Unavailable`] with the reason. A missing
//!   or crossed validity bound is never turned into a precise relation.

use crate::time::ClockError;

/// Schema version of this source-level candidate model (not an ABI schema).
pub const TIME_QUALITY_MODEL_VERSION: u16 = 1;

/// Identifier of one clock domain. The caller supplies it; this model never
/// infers a domain from a CPU id or from a numeric value that happens to fit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ClockDomainId(pub u16);

/// Generation/epoch of a clock domain's time base. A declared jump or reset
/// installs a different generation; values from the old generation are stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ClockGeneration(pub u64);

/// Exact integer rational frequency: `numerator_hz / denominator` hertz.
///
/// Both parts must be non-zero. A zero Hz numerator or a zero denominator is
/// rejected at construction, so no conversion path can divide by zero.
/// Tick conversion is checked integer arithmetic and is floor-rounded; any
/// quantization is the caller's declared `error_ns` responsibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frequency {
    numerator_hz: u64,
    denominator: u64,
}

impl Frequency {
    /// `numerator_hz / denominator` Hz, or `None` for a zero numerator or a
    /// zero denominator (never silently treated as 1 Hz or infinite).
    pub const fn new(numerator_hz: u64, denominator: u64) -> Option<Self> {
        if numerator_hz == 0 || denominator == 0 {
            None
        } else {
            Some(Self {
                numerator_hz,
                denominator,
            })
        }
    }

    /// A whole-number Hz frequency.
    pub const fn hz(hz: u64) -> Option<Self> {
        Self::new(hz, 1)
    }

    pub const fn numerator_hz(self) -> u64 {
        self.numerator_hz
    }

    pub const fn denominator(self) -> u64 {
        self.denominator
    }

    /// Compare rates without rounding or requiring a reduced fraction.
    /// The product of two u64 values always fits in u128.
    fn same_rate(self, other: Self) -> bool {
        self.numerator_hz as u128 * other.denominator as u128
            == other.numerator_hz as u128 * self.denominator as u128
    }

    /// Convert `ticks` to nanoseconds with `ticks * 1e9 * denominator /
    /// numerator`, floor-rounded. `None` means the result cannot be
    /// represented as `u64`; it is never wrapped. No error bound is invented
    /// here: the caller's [`TimeQuality`] must cover conversion quantization.
    pub fn ticks_to_ns(self, ticks: u64) -> Option<u64> {
        let scaled = (ticks as u128)
            .checked_mul(1_000_000_000)?
            .checked_mul(self.denominator as u128)?;
        let ns = scaled / (self.numerator_hz as u128);
        if ns <= u64::MAX as u128 {
            Some(ns as u64)
        } else {
            None
        }
    }
}

/// Quality attached to a domain read.
///
/// `Unknown` is a missing error model, not a zero error. Such a read may be
/// reported, but this model will not order it, judge a deadline with it, or
/// correlate it. `Bounded` carries a symmetric worst-case error in ns and a
/// calibration validity span measured in that same domain from the sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeQuality {
    Unknown,
    Bounded { error_ns: u64, valid_span_ns: u64 },
}

impl TimeQuality {
    /// `None` for `Unknown`; never zero-filled.
    pub const fn error_ns(self) -> Option<u64> {
        match self {
            Self::Unknown => None,
            Self::Bounded { error_ns, .. } => Some(error_ns),
        }
    }

    /// `None` for `Unknown`; never zero-filled.
    pub const fn valid_span_ns(self) -> Option<u64> {
        match self {
            Self::Unknown => None,
            Self::Bounded { valid_span_ns, .. } => Some(valid_span_ns),
        }
    }
}

/// One clock domain snapshot: identity, generation, frequency and quality.
///
/// The struct is a value, not a live registry. Advancing a generation
/// produces a new value; old reads can then be rejected by
/// [`TimeRead::check_current`]. The caller must use the actual current value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockDomain {
    id: ClockDomainId,
    generation: ClockGeneration,
    frequency: Frequency,
    quality: TimeQuality,
    // A post-reset owner sample certifies only its original interval.
    calibration_start_ns: Option<u64>,
}

impl ClockDomain {
    pub const fn new(
        id: ClockDomainId,
        generation: ClockGeneration,
        frequency: Frequency,
        quality: TimeQuality,
    ) -> Self {
        Self {
            id,
            generation,
            frequency,
            quality,
            calibration_start_ns: None,
        }
    }

    pub const fn id(&self) -> ClockDomainId {
        self.id
    }

    pub const fn generation(&self) -> ClockGeneration {
        self.generation
    }

    pub const fn frequency(&self) -> Frequency {
        self.frequency
    }

    pub const fn quality(&self) -> TimeQuality {
        self.quality
    }

    /// A generation change alone provides no bound after a reset or resume.
    /// New reads require the owner's new calibration for that epoch.
    pub const fn with_generation(self, generation: ClockGeneration) -> Self {
        if generation.0 == self.generation.0 {
            self
        } else {
            Self {
                generation,
                quality: TimeQuality::Unknown,
                calibration_start_ns: None,
                ..self
            }
        }
    }

    // Later samples cannot refresh the end of a recovered calibration.
    const fn quality_at(&self, time_ns: u64) -> TimeQuality {
        let (
            Some(start),
            TimeQuality::Bounded {
                error_ns,
                valid_span_ns,
            },
        ) = (self.calibration_start_ns, self.quality)
        else {
            return self.quality;
        };
        if time_ns < start || time_ns - start > valid_span_ns {
            return TimeQuality::Unknown;
        }
        let remaining = valid_span_ns - (time_ns - start);
        if error_ns > remaining {
            return TimeQuality::Unknown;
        }
        TimeQuality::Bounded {
            error_ns,
            valid_span_ns: remaining,
        }
    }

    /// Read the domain at `time_ns` in that domain's own nanoseconds.
    pub const fn read_ns(&self, time_ns: u64) -> TimeRead {
        TimeRead {
            clock_domain: self.id,
            generation: self.generation,
            frequency: self.frequency,
            time_ns,
            quality: self.quality_at(time_ns),
        }
    }

    /// Read the domain from raw counter ticks using its checked rational
    /// conversion. Overflow is explicit; a zero frequency cannot exist here.
    pub fn read_ticks(&self, ticks: u64) -> Result<TimeRead, TimeError> {
        let time_ns = self
            .frequency
            .ticks_to_ns(ticks)
            .ok_or(TimeError::Overflow)?;
        Ok(self.read_ns(time_ns))
    }
}

/// Candidate-only placeholder domain id for the monotonic counter read that
/// backs the AArch64 `read_clock_v3` path. It is not a frozen F09 `clock_id`
/// and no syscall or wire value carries it; the owner decision for the real
/// domain/epoch source (D09-1) is still open.
pub const CLOCK_V3_DOMAIN: ClockDomainId = ClockDomainId(0);

/// Candidate-only placeholder generation for [`CLOCK_V3_DOMAIN`]. The current
/// clock read has no epoch/jump source, so the adapter uses this constant and
/// does not claim that a boot or timer reset keeps a generation.
pub const CLOCK_V3_GENERATION: ClockGeneration = ClockGeneration(0);

/// Internal domain identities selected from the actual counter register.
/// They are not ABI or global clock identifiers.
pub const SIGNED_CNTPCT: ClockDomainId = ClockDomainId(1);
pub const SIGNED_CNTVCT: ClockDomainId = ClockDomainId(2);

/// Candidate-only domain view for the actual generic-timer read path: the
/// supplied frequency and [`TimeQuality::Unknown`]. `None` for a zero
/// frequency. Building it does not claim a calibrated error bound or validity
/// span; the platform does not expose either.
pub fn clock_v3_domain(frequency_hz: u64) -> Option<ClockDomain> {
    Some(ClockDomain::new(
        CLOCK_V3_DOMAIN,
        CLOCK_V3_GENERATION,
        Frequency::hz(frequency_hz)?,
        TimeQuality::Unknown,
    ))
}

/// Adapt the actual `(ticks, frequency_hz)` facts consumed by the AArch64
/// `read_clock_v3` path into a F09 [`TimeRead`].
///
/// The conversion is the same checked floor arithmetic (`Frequency::ticks_to_ns`)
/// and reports the same [`ClockError`] classes: zero frequency is `Invalid`, an
/// unrepresentable nanosecond result is `Overflow`. Frequency alone is not an
/// error model: there is no measured worst-case error, calibration validity
/// span or generation source, so the result is [`TimeQuality::Unknown`] and
/// `error_ns()`/`valid_span_ns()` stay `None`. In particular this adapter does
/// not make a deadline or ordering judgement available. It is a candidate
/// internal API: the syscall result stays the v3 x0 u64 nanosecond value and
/// this does not change any register, syscall number or wire/ABI field. With
/// the same default-off feature, `production::meter::metered` reads it to
/// classify its policy-lock observation.
pub fn read_clock_quality_v3(ticks: u64, frequency_hz: u64) -> Result<TimeRead, ClockError> {
    clock_v3_domain(frequency_hz)
        .ok_or(ClockError::Invalid)?
        .read_ticks(ticks)
        .map_err(|_| ClockError::Overflow)
}

/// Result of one `TimeRead`: the time value plus its domain, generation,
/// quality and (through the quality) `error_ns`/validity span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeRead {
    clock_domain: ClockDomainId,
    generation: ClockGeneration,
    frequency: Frequency,
    time_ns: u64,
    quality: TimeQuality,
}

impl TimeRead {
    /// Scope a generic-timer diagnostic to the signed owner that sampled it.
    /// A boot epoch separates sessions. It provides no calibration or proof
    /// of continuity across a counter reset, so quality stays Unknown.
    pub fn in_signed_boot(self, boot_epoch: u64, virtual_counter: bool) -> Option<Self> {
        if boot_epoch == 0
            || boot_epoch == u64::MAX
            || self.clock_domain != CLOCK_V3_DOMAIN
            || self.generation != CLOCK_V3_GENERATION
            || self.quality != TimeQuality::Unknown
        {
            return None;
        }
        Some(Self {
            clock_domain: if virtual_counter {
                SIGNED_CNTVCT
            } else {
                SIGNED_CNTPCT
            },
            generation: ClockGeneration(boot_epoch),
            ..self
        })
    }

    pub const fn clock_domain(&self) -> ClockDomainId {
        self.clock_domain
    }

    pub const fn generation(&self) -> ClockGeneration {
        self.generation
    }

    pub const fn time_ns(&self) -> u64 {
        self.time_ns
    }

    pub const fn quality(&self) -> TimeQuality {
        self.quality
    }

    /// `Some(error_ns)` only when the quality is calibrated; `Unknown` stays
    /// `None` and is never zero-filled.
    pub const fn error_ns(&self) -> Option<u64> {
        self.quality.error_ns()
    }

    /// Validity span from the sample, in this domain's nanoseconds.
    pub const fn valid_span_ns(&self) -> Option<u64> {
        self.quality.valid_span_ns()
    }

    /// `sample_time + valid_span_ns`, checked. `None` also for Unknown quality.
    pub fn valid_until_ns(&self) -> Option<u64> {
        self.valid_span_ns()?.checked_add(self.time_ns)
    }

    /// Whether this read and a later read can bound one observation interval:
    /// same clock domain, generation and conversion rate, both carry a calibrated
    /// [`TimeQuality::Bounded`] quality, the later time does not go
    /// backwards, and the later read's whole error interval still fits in
    /// this sample's validity window.
    ///
    /// `TimeQuality::Unknown` is missing error information, not a zero error
    /// bound, so it never qualifies. The predicate does not itself derive or
    /// widen an error interval; it only checks the reads' declared validity.
    pub fn bounds_interval_with(&self, later: &TimeRead) -> bool {
        if self.clock_domain != later.clock_domain
            || self.generation != later.generation
            || !self.frequency.same_rate(later.frequency)
            || later.time_ns < self.time_ns
        {
            return false;
        }
        let (Some(error_ns), Some(valid_until_ns)) = (later.error_ns(), self.valid_until_ns())
        else {
            return false;
        };
        later
            .time_ns
            .checked_add(error_ns)
            .is_some_and(|high| high <= valid_until_ns)
    }

    /// A bound cannot survive withdrawal or replacement of the calibration,
    /// even if the owner has not advanced the generation. A sample taken
    /// without a bound stays Unknown after later calibration.
    pub fn check_current(&self, current: &ClockDomain) -> Result<(), TimeError> {
        if self.clock_domain != current.id() {
            return Err(TimeError::CrossDomain);
        }
        if self.generation != current.generation()
            || !self.frequency.same_rate(current.frequency())
            || (self.quality != TimeQuality::Unknown
                && self.quality != current.quality_at(self.time_ns))
        {
            return Err(TimeError::Stale);
        }
        Ok(())
    }

    /// Compare two reads in one domain and one generation.
    ///
    /// An unknown quality is `Unknown`, never a raw `u64` comparison. With
    /// bounded errors the two intervals must be disjoint for `Before`/`After`;
    /// overlapping intervals are `Unknown`. `Equal` is only returned when
    /// both bounded intervals are the same single point.
    pub fn compare_same_domain(&self, other: &TimeRead) -> Result<TimeComparison, TimeError> {
        if self.clock_domain != other.clock_domain {
            return Err(TimeError::CrossDomain);
        }
        if self.generation != other.generation || !self.frequency.same_rate(other.frequency) {
            return Err(TimeError::Stale);
        }
        let (Some(self_error), Some(other_error)) = (self.error_ns(), other.error_ns()) else {
            return Ok(TimeComparison::Unknown);
        };
        let (self_low, self_high) = interval(self.time_ns, self_error);
        let (other_low, other_high) = interval(other.time_ns, other_error);
        if self_high < other_low {
            Ok(TimeComparison::Before)
        } else if self_low > other_high {
            Ok(TimeComparison::After)
        } else if self_low == self_high && self_low == other_low && other_low == other_high {
            Ok(TimeComparison::Equal)
        } else {
            Ok(TimeComparison::Unknown)
        }
    }
}

/// Ordering result of two bounded readings in the same domain/generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeComparison {
    Before,
    Equal,
    After,
    /// Unknown quality, or the error intervals overlap. No ordering claim.
    Unknown,
}

/// Outcome of comparing a bounded `now` with an absolute deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeadlineState {
    /// Even the latest possible `now` is before the deadline.
    NotDue,
    /// Even the earliest possible `now` is at or after the deadline
    /// (equality at the deadline counts as due/on time).
    Due,
    /// Unknown quality, or the error interval straddles the deadline.
    Unknown,
}

/// An absolute deadline bound to one domain and its generation.
///
/// There is deliberately no subtraction API that accepts a different domain:
/// an instant in another domain is not an "amount of elapsed time".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbsoluteDeadline {
    clock_domain: ClockDomainId,
    generation: ClockGeneration,
    frequency: Option<Frequency>,
    deadline_ns: u64,
}

impl AbsoluteDeadline {
    pub const fn new(
        clock_domain: ClockDomainId,
        generation: ClockGeneration,
        deadline_ns: u64,
    ) -> Self {
        Self {
            clock_domain,
            generation,
            frequency: None,
            deadline_ns,
        }
    }

    /// Also bind the conversion rate when the original read is available.
    pub const fn from_read(read: &TimeRead, deadline_ns: u64) -> Self {
        Self {
            frequency: Some(read.frequency),
            ..Self::new(read.clock_domain(), read.generation(), deadline_ns)
        }
    }

    pub const fn clock_domain(&self) -> ClockDomainId {
        self.clock_domain
    }

    pub const fn generation(&self) -> ClockGeneration {
        self.generation
    }

    pub const fn deadline_ns(&self) -> u64 {
        self.deadline_ns
    }

    /// Judge expiry in `clock_domain` only, against the caller's current
    /// domain/generation.
    ///
    /// A different current domain is [`TimeError::CrossDomain`], an old
    /// generation is [`TimeError::Stale`], and a `now` from another domain
    /// or old generation is rejected the same way. With `Unknown` quality
    /// the answer is `DeadlineState::Unknown`. With a bounded error the
    /// answer is `Due` only if the whole error interval is at/after the
    /// deadline, `NotDue` only if the whole interval is before it, else
    /// `Unknown`. Equality at the deadline is due.
    pub fn status(
        &self,
        now: &TimeRead,
        current: &ClockDomain,
    ) -> Result<DeadlineState, TimeError> {
        if current.id() != self.clock_domain {
            return Err(TimeError::CrossDomain);
        }
        if current.generation() != self.generation
            || self
                .frequency
                .is_some_and(|rate| !rate.same_rate(current.frequency()))
        {
            return Err(TimeError::Stale);
        }
        now.check_current(current)?;
        let Some(error_ns) = now.error_ns() else {
            return Ok(DeadlineState::Unknown);
        };
        let (low, high) = interval(now.time_ns, error_ns);
        let deadline = self.deadline_ns as i128;
        if low >= deadline {
            Ok(DeadlineState::Due)
        } else if high < deadline {
            Ok(DeadlineState::NotDue)
        } else {
            Ok(DeadlineState::Unknown)
        }
    }
}

/// Explicit failure of a same-domain value operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeError {
    /// Two reads/domains were compared directly without a correlation.
    CrossDomain,
    /// The generation, conversion rate or calibration changed.
    Stale,
    /// A read went backwards in one generation.
    TimeRegression,
    /// A conversion result cannot be represented as `u64`.
    Overflow,
    /// A generation transition must name a different generation.
    SameGeneration,
}

/// Monotonicity tracker for one clock domain.
///
/// This mirrors the "counter must not go backwards within one generation"
/// check: a regressing read is rejected and the watermark is unchanged. A
/// declared discontinuity calls [`ClockReader::advance_generation`], which
/// starts a fresh watermark for the new generation; old reads are then
/// rejected as stale when checked against [`ClockReader::domain`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockReader {
    domain: ClockDomain,
    last_ns: Option<u64>,
}

impl ClockReader {
    /// Accept the signed owner's existing generic-timer observation. Keep
    /// its watermark even across missing observations. An epoch change is
    /// the only point at which the counter source or rate may change.
    /// This checks local continuity and never supplies an error bound.
    pub fn observe_signed(
        slot: &mut Option<Self>,
        observed: TimeRead,
    ) -> Result<TimeRead, TimeError> {
        if !matches!(observed.clock_domain, SIGNED_CNTPCT | SIGNED_CNTVCT)
            || matches!(observed.generation.0, 0 | u64::MAX)
            || observed.quality != TimeQuality::Unknown
        {
            return Err(TimeError::Stale);
        }
        let clock = slot.get_or_insert_with(|| {
            Self::new(ClockDomain::new(
                observed.clock_domain,
                observed.generation,
                observed.frequency,
                TimeQuality::Unknown,
            ))
        });
        if observed.generation > clock.domain.generation {
            clock.resume(observed.generation, observed.frequency)?;
            clock.domain.id = observed.clock_domain;
        }
        observed.check_current(&clock.domain)?;
        clock.accept(observed)
    }

    pub const fn new(domain: ClockDomain) -> Self {
        Self {
            domain,
            last_ns: None,
        }
    }

    pub const fn domain(&self) -> ClockDomain {
        self.domain
    }

    pub const fn last_ns(&self) -> Option<u64> {
        self.last_ns
    }

    /// Read from raw ticks; a read lower than the last accepted time in this
    /// generation fails with [`TimeError::TimeRegression`].
    pub fn read_ticks(&mut self, ticks: u64) -> Result<TimeRead, TimeError> {
        let read = self.domain.read_ticks(ticks)?;
        self.accept(read)
    }

    /// Read at a domain-local nanosecond value with the same regression rule.
    pub fn read_ns(&mut self, time_ns: u64) -> Result<TimeRead, TimeError> {
        self.accept(self.domain.read_ns(time_ns))
    }

    fn accept(&mut self, read: TimeRead) -> Result<TimeRead, TimeError> {
        if self.last_ns.is_some_and(|last| read.time_ns < last) {
            return Err(TimeError::TimeRegression);
        }
        if read.quality == TimeQuality::Unknown {
            self.domain.quality = TimeQuality::Unknown;
        }
        self.last_ns = Some(read.time_ns);
        Ok(read)
    }

    /// The counter owner declares a discontinuity after reset or unproved
    /// continuity across suspend. Never recycle a generation, even on wrap:
    /// doing so could revalidate a cached correlation or old deadline.
    pub fn advance_generation(&mut self, generation: ClockGeneration) -> Result<(), TimeError> {
        self.resume(generation, self.domain.frequency())
    }

    /// The platform owner supplies the rate observed after restart. A new
    /// rate permits conversion only. Old deadlines and calibration remain
    /// unusable even when the new counter has exactly the previous rate.
    pub fn resume(
        &mut self,
        generation: ClockGeneration,
        frequency: Frequency,
    ) -> Result<(), TimeError> {
        if generation == self.domain.generation() {
            return Err(TimeError::SameGeneration);
        }
        if generation < self.domain.generation() {
            return Err(TimeError::Stale);
        }
        self.domain = self.domain.with_generation(generation);
        self.domain.frequency = frequency;
        self.last_ns = None;
        Ok(())
    }

    /// Restore the owner's per-read error model from its first calibrated
    /// sample in this epoch. The owner supplies the actual bound and its
    /// validity span. A value from the old clock cannot certify continuity.
    /// Replacing a bound requires a new epoch, even for identical bounds.
    pub fn restore_calibration(&mut self, sample: TimeRead) -> Result<(), TimeError> {
        if sample.clock_domain != self.domain.id {
            return Err(TimeError::CrossDomain);
        }
        if sample.generation != self.domain.generation
            || !sample.frequency.same_rate(self.domain.frequency)
            || self.domain.quality != TimeQuality::Unknown
            || self.domain.calibration_start_ns.is_some()
            || sample.quality == TimeQuality::Unknown
        {
            return Err(TimeError::Stale);
        }
        sample.valid_until_ns().ok_or(TimeError::Overflow)?;
        if !sample.bounds_interval_with(&sample) {
            return Err(TimeError::Stale);
        }
        self.accept(sample)?;
        self.domain.quality = sample.quality;
        self.domain.calibration_start_ns = Some(sample.time_ns);
        Ok(())
    }
}

/// One paired timestamp sample from two different clock domains.
///
/// Both reads come from the same paired observation event. `pairing_error_ns`
/// is the additional worst-case skew of making that pairing; `None` means
/// that no pairing bound exists, in which case no relation may be produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampPair {
    pub source: TimeRead,
    pub target: TimeRead,
    pub pairing_error_ns: Option<u64>,
}

/// Maximum allowed combined error and the caller's validity-span cap for a
/// correlation. Both are nanoseconds. Their concrete values are arithmetic
/// vectors in this model, not frozen F09 parameter values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorrelationPolicy {
    /// The combined worst-case error must be `<= max_error_ns`.
    pub max_error_ns: u64,
    /// The caller's cap on how long a pair may be used, measured in the
    /// sample's own domain. The effective span is the smaller of this and the
    /// sample quality's `valid_span_ns`.
    pub valid_span_ns: u64,
}

/// Why no bounded cross-domain relation can be returned. No variant carries
/// an offset: `Unavailable` must never be read as an exact result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationUnavailable {
    /// The domains are not the two expected, distinct domains.
    DomainMismatch,
    /// At least one read has a stale generation or conversion rate.
    Stale,
    /// A `now` read is earlier than its paired sample in the same domain.
    TimeRegression,
    /// A sample or `now` read has `Unknown` quality (no error bound).
    UnknownQuality,
    /// The pair carries no pairing error bound.
    MissingPairingBound,
    /// The effective validity span has elapsed in at least one domain.
    Expired,
    /// The `now` error interval crosses a validity boundary, so freshness
    /// itself is UNKNOWN.
    ValidityUnknown,
    /// Combined worst-case error exceeds the policy maximum.
    ErrorBoundTooWide,
    /// Checked arithmetic failed.
    Overflow,
}

/// A bounded cross-domain offset, valid only for the named generations and
/// only inside both validity ends.
///
/// `target_time = source_time + offset_ns`. The offset is not exact: its
/// worst-case symmetric error is `max_error_ns`, so the reported interval is
/// `[offset_lower_ns, offset_upper_ns]`. It is not a claim that the two clocks
/// were sampled with zero skew or that a cross-domain ordering holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundedCorrelation {
    source: ClockDomain,
    target: ClockDomain,
    offset_ns: i128,
    max_error_ns: u64,
    source_sample_ns: u64,
    target_sample_ns: u64,
    source_valid_span_ns: u64,
    target_valid_span_ns: u64,
    source_valid_until_ns: u64,
    target_valid_until_ns: u64,
}

impl BoundedCorrelation {
    pub const fn source_domain(&self) -> ClockDomainId {
        self.source.id()
    }

    pub const fn source_generation(&self) -> ClockGeneration {
        self.source.generation()
    }

    pub const fn target_domain(&self) -> ClockDomainId {
        self.target.id()
    }

    pub const fn target_generation(&self) -> ClockGeneration {
        self.target.generation()
    }

    pub const fn offset_ns(&self) -> i128 {
        self.offset_ns
    }

    pub const fn max_error_ns(&self) -> u64 {
        self.max_error_ns
    }

    pub const fn offset_lower_ns(&self) -> i128 {
        self.offset_ns - self.max_error_ns as i128
    }

    pub const fn offset_upper_ns(&self) -> i128 {
        self.offset_ns + self.max_error_ns as i128
    }

    /// Effective validity span actually granted for the source sample
    /// (minimum of its calibration span and the policy cap).
    pub const fn source_valid_span_ns(&self) -> u64 {
        self.source_valid_span_ns
    }

    /// Effective validity span actually granted for the target sample.
    pub const fn target_valid_span_ns(&self) -> u64 {
        self.target_valid_span_ns
    }

    /// Source-domain time at which this relation stops being valid.
    pub const fn source_valid_until_ns(&self) -> u64 {
        self.source_valid_until_ns
    }

    /// Target-domain time at which this relation stops being valid.
    pub const fn target_valid_until_ns(&self) -> u64 {
        self.target_valid_until_ns
    }

    /// Whether this relation may still be used with the supplied `now` reads.
    ///
    /// Both `now` reads must be bounded, in the named domains/generations,
    /// not earlier than their sample, and their error intervals must fit
    /// inside the validity end. An overlapping boundary is not "valid".
    pub fn is_valid_at(&self, source_now: &TimeRead, target_now: &TimeRead) -> bool {
        if source_now.check_current(&self.source).is_err()
            || target_now.check_current(&self.target).is_err()
        {
            return false;
        }
        freshness(
            self.source_sample_ns,
            self.source_valid_until_ns,
            source_now,
        )
        .is_none()
            && freshness(
                self.target_sample_ns,
                self.target_valid_until_ns,
                target_now,
            )
            .is_none()
    }
}

/// Result of `TimestampCorrelate`: either a bounded offset, or an explicit
/// `Unavailable` reason. No variant fabricates an exact relation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationOutcome {
    Bounded(BoundedCorrelation),
    Unavailable(CorrelationUnavailable),
}

impl CorrelationOutcome {
    pub const fn bounded(self) -> Option<BoundedCorrelation> {
        match self {
            Self::Bounded(correlation) => Some(correlation),
            Self::Unavailable(_) => None,
        }
    }

    pub const fn unavailable(self) -> Option<CorrelationUnavailable> {
        match self {
            Self::Bounded(_) => None,
            Self::Unavailable(reason) => Some(reason),
        }
    }
}

/// The candidate `TimestampCorrelate` operation: a pure function over the
/// caller-supplied domain snapshots, paired sample, `now` reads and policy.
pub struct TimestampCorrelate;

impl TimestampCorrelate {
    /// Produce a bounded relation only when every condition of the model
    /// holds; otherwise return `Unavailable` with the failing condition.
    ///
    /// Checks, in order: distinct expected domains, current generations,
    /// bounded sample qualities, an explicit pairing bound, `now` not before
    /// its sample, validity in each sample's own domain (effective span =
    /// min(calibration span, policy span)), and the combined worst-case error
    /// (`source + target + pairing`) no larger than `policy.max_error_ns`.
    pub fn correlate(
        source_domain: &ClockDomain,
        target_domain: &ClockDomain,
        pair: TimestampPair,
        source_now: &TimeRead,
        target_now: &TimeRead,
        policy: CorrelationPolicy,
    ) -> CorrelationOutcome {
        use CorrelationUnavailable::*;

        if source_domain.id() == target_domain.id()
            || pair.source.clock_domain() != source_domain.id()
            || pair.target.clock_domain() != target_domain.id()
            || source_now.clock_domain() != source_domain.id()
            || target_now.clock_domain() != target_domain.id()
        {
            return CorrelationOutcome::Unavailable(DomainMismatch);
        }
        if pair.source.check_current(source_domain).is_err()
            || pair.target.check_current(target_domain).is_err()
            || source_now.check_current(source_domain).is_err()
            || target_now.check_current(target_domain).is_err()
        {
            return CorrelationOutcome::Unavailable(Stale);
        }

        let (source_error_ns, source_span_ns) = match pair.source.quality() {
            TimeQuality::Bounded {
                error_ns,
                valid_span_ns,
            } => (error_ns, valid_span_ns),
            TimeQuality::Unknown => return CorrelationOutcome::Unavailable(UnknownQuality),
        };
        let (target_error_ns, target_span_ns) = match pair.target.quality() {
            TimeQuality::Bounded {
                error_ns,
                valid_span_ns,
            } => (error_ns, valid_span_ns),
            TimeQuality::Unknown => return CorrelationOutcome::Unavailable(UnknownQuality),
        };
        let pairing_error_ns = match pair.pairing_error_ns {
            Some(error_ns) => error_ns,
            None => return CorrelationOutcome::Unavailable(MissingPairingBound),
        };

        let source_valid_span_ns = source_span_ns.min(policy.valid_span_ns);
        let target_valid_span_ns = target_span_ns.min(policy.valid_span_ns);
        let source_valid_until_ns = match pair.source.time_ns().checked_add(source_valid_span_ns) {
            Some(until) => until,
            None => return CorrelationOutcome::Unavailable(Overflow),
        };
        let target_valid_until_ns = match pair.target.time_ns().checked_add(target_valid_span_ns) {
            Some(until) => until,
            None => return CorrelationOutcome::Unavailable(Overflow),
        };
        if let Some(reason) = freshness(pair.source.time_ns(), source_valid_until_ns, source_now) {
            return CorrelationOutcome::Unavailable(reason);
        }
        if let Some(reason) = freshness(pair.target.time_ns(), target_valid_until_ns, target_now) {
            return CorrelationOutcome::Unavailable(reason);
        }

        let Some(combined_error_ns) = source_error_ns
            .checked_add(target_error_ns)
            .and_then(|error| error.checked_add(pairing_error_ns))
        else {
            return CorrelationOutcome::Unavailable(Overflow);
        };
        if combined_error_ns > policy.max_error_ns {
            return CorrelationOutcome::Unavailable(ErrorBoundTooWide);
        }

        CorrelationOutcome::Bounded(BoundedCorrelation {
            source: *source_domain,
            target: *target_domain,
            offset_ns: pair.target.time_ns() as i128 - pair.source.time_ns() as i128,
            max_error_ns: combined_error_ns,
            source_sample_ns: pair.source.time_ns(),
            target_sample_ns: pair.target.time_ns(),
            source_valid_span_ns,
            target_valid_span_ns,
            source_valid_until_ns,
            target_valid_until_ns,
        })
    }
}

/// Symmetric interval of one bounded time value, never wrapping the u64.
fn interval(time_ns: u64, error_ns: u64) -> (i128, i128) {
    let time = time_ns as i128;
    let error = error_ns as i128;
    (time - error, time + error)
}

/// `None` when `now` is provably inside the still-valid window; otherwise the
/// reason the sample cannot be treated as fresh. A boundary that is crossed
/// by the `now` error interval is `ValidityUnknown`, never "valid".
fn freshness(
    sample_ns: u64,
    valid_until_ns: u64,
    now: &TimeRead,
) -> Option<CorrelationUnavailable> {
    if now.time_ns() < sample_ns {
        return Some(CorrelationUnavailable::TimeRegression);
    }
    let Some(error_ns) = now.error_ns() else {
        return Some(CorrelationUnavailable::UnknownQuality);
    };
    let (low, high) = interval(now.time_ns(), error_ns);
    if high <= valid_until_ns as i128 {
        None
    } else if low > valid_until_ns as i128 {
        Some(CorrelationUnavailable::Expired)
    } else {
        Some(CorrelationUnavailable::ValidityUnknown)
    }
}
