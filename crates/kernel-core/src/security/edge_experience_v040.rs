//! F14 bounded experience projection for trusted request owners.
//!
//! The opt-in F07 stream adapter records acknowledged output separately
//! from protocol outcomes. F10 can query request-scoped feedback. The
//! projection grants no scheduling, CPU accounting or device authority.
//! This Rust interface does not add an ABI or establish runtime qualification.
//!
//! Modelled:
//!
//! * Scope and observability are separate declarations, matching
//!   `16_Integration.md` §17.4 and the `r710_metric_contract` shape. A selected
//!   scope (`Selection::Selected`) whose required probe is not bound is
//!   [`MetricState::NotMeasurable`] - never `NotApplicable` and never zero. A
//!   non-selected scope needs a source-bound [`ScopeExclusion`] (source
//!   identity, generation and non-zero basis class) and gives
//!   `NotApplicable`; an unknown scope gives `NotRun`.
//! * Facts are keyed by one [`RequestKey`] (view scope + request id). Every
//!   fact recorded for a request must use the same key, and a view refuses a
//!   key outside its view scope, so it cannot expose another subject.
//!   `offered` (trusted arrival), admission, valid-token deliveries, first
//!   valid byte, first valid frame, terminal kind and timing are separate
//!   fields and are never inferred from one another.
//! * TTFT is measured twice from the same first valid token delivery:
//!   arrival TTFT (`first_valid_token - offered`) and admitted TTFT
//!   (`first_valid_token - admission`). TPOT is
//!   `(last_valid_token - first_valid_token) / (token_count - 1)` and ITL is
//!   each adjacent delivery gap. One valid token yields no TPOT and no ITL
//!   (`NoSamples`), never zero. First valid bytes/frames are reported only
//!   against arrival and never substituted for token TTFT.
//! * Timestamps carry a clock domain and [`ClockQuality`]. Two timestamps
//!   are compared only when both domains are equal and both qualities are
//!   known: otherwise the metric is `NotMeasurable(DifferentClockDomain |
//!   MissingClockQuality)`, never clamped to zero. A reversed interval is
//!   `TimeNotOrdered`. Cross-domain correlation and clock-error bounds are
//!   not modelled (still UNBOUND), and no cross-domain comparison is made.
//! * Quantiles are nearest-rank p50/p95/p99/max over samples that share the
//!   projected semantic. They are produced only when the caller supplies a
//!   non-`Unbound` [`QuantileGate`] and the sample count passes it; otherwise
//!   the state is `SampleGateUnbound`, `InsufficientSamples` or `NoSamples`
//!   and there is no numeric summary. The design's minimum-sample gate and
//!   thresholds stay null/UNBOUND; a gate passed here is a caller/model-local
//!   choice, not a frozen value. The summary records the worst quality among
//!   its samples and never upgrades it.
//! * [`ExperienceCounts`] is always returned and keeps every offered /
//!   admitted / first-valid / byte / frame / terminal class / still-inflight
//!   / censored / measurement-missing count and the observation-loss count.
//!   Terminal classes partition `offered` together with still-inflight and
//!   censored requests. A success-only completion distribution does not hide
//!   the other terminal classes; they remain in the counts.
//! * Desktop latency (trusted input to actual presentation) exists only when
//!   both the trusted-input and presentation probes are bound; with the
//!   probes or timestamps missing the metric is `NotMeasurable`. The model
//!   never reports desktop/presentation latency from queue or token
//!   timestamps.
//! * The model refuses capacity overflow and duplicate facts explicitly
//!   rather than dropping or overwriting samples. Lost observations are
//!   recorded as a count and never silently converted to zero.
//!
//! Not modelled: authentication of the caller/owner, actual probe bindings,
//! sampling cost, F09 clock correlation/error bounds, thresholds, per-source
//! loss intervals, ring memory ordering, durable storage or any runtime
//! integration. None of this is proof of a formal gate, a measured claim, or
//! a native/desktop result.

use crate::control_plane::Identity;

/// Version of this source-level candidate model (not a wire/ABI version).
pub const EDGE_EXPERIENCE_MODEL_VERSION: u16 = 1;

/// Model-local maximum number of request records retained by one view.
pub const MAX_REQUESTS: usize = 12;

/// Model-local maximum number of valid-token delivery timestamps per request.
pub const MAX_TOKENS_PER_REQUEST: usize = 8;

/// Model-local sample capacity per projection. One projection considers at
/// most `MAX_REQUESTS * (MAX_TOKENS_PER_REQUEST - 1)` ITL gaps, which is
/// below this bound; the larger bound keeps the capacity check out of normal
/// arithmetic.
pub const MAX_SAMPLES: usize = MAX_REQUESTS * MAX_TOKENS_PER_REQUEST;

/// Authorised observation scope: the real subject plus its permission scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ViewScope {
    /// Subject whose request facts this view may expose.
    pub subject: Identity,
    /// Non-zero permission/domain scope id.
    pub scope: u32,
}

impl ViewScope {
    pub const fn new(subject: Identity, scope: u32) -> Self {
        Self { subject, scope }
    }

    pub const fn is_valid(self) -> bool {
        self.subject.valid() && self.scope != 0
    }
}

/// Opaque request id within one view scope. Zero is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestId(u64);

impl RequestId {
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

/// Identity of one request in one view scope. All facts of a request must use
/// this same key; a key from another subject/view scope is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestKey {
    pub view: ViewScope,
    pub request: RequestId,
}

impl RequestKey {
    pub const fn new(view: ViewScope, request: RequestId) -> Self {
        Self { view, request }
    }

    pub const fn is_valid(self) -> bool {
        self.view.is_valid() && self.request.is_valid()
    }
}

/// Source-bound ground for excluding a measurement scope (`scope = false`).
///
/// This is a caller-supplied declaration: the pure model checks that every
/// field is present and non-zero, never that the source claim is true.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScopeExclusion {
    /// Source owner that established the exclusion.
    pub source: Identity,
    /// Source generation the claim belongs to.
    pub source_generation: u64,
    /// Non-zero basis class (for example a workload exclusion); no global
    /// enum is frozen by this model.
    pub basis: u16,
}

impl ScopeExclusion {
    pub const fn new(source: Identity, source_generation: u64, basis: u16) -> Self {
        Self {
            source,
            source_generation,
            basis,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.source.valid() && self.source_generation != 0 && self.basis != 0
    }
}

/// Whether a measurement scope is selected. Scope `true` is [`Selected`];
/// `false` requires an explicit [`ScopeExclusion`]; unknown is `NOT_RUN`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    Selected,
    NotSelected(ScopeExclusion),
    Unknown,
}

/// Clock domain id of a timestamp. Zero is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockDomain(pub u16);

impl ClockDomain {
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Quality of one timestamp. `Unknown` is missing quality, never zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ClockQuality {
    Unknown,
    Estimated,
    Sampled,
    Exact,
}

impl ClockQuality {
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }

    fn worse(self, other: Self) -> Self {
        if self < other { self } else { other }
    }
}

/// A timestamp bound to one clock domain and its quality. Quality may be
/// `Unknown`; the fact is still recordable but no comparison may use it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    pub ns: u64,
    pub clock: ClockDomain,
    pub quality: ClockQuality,
}

impl Timestamp {
    pub const fn new(ns: u64, clock: ClockDomain, quality: ClockQuality) -> Self {
        Self { ns, clock, quality }
    }

    /// Ordered subtraction of two timestamps. Only same-domain, known-quality
    /// intervals are returned; otherwise the reason is explicit. The derived
    /// quality is the worse of the two endpoints.
    pub fn delta_to(self, later: Timestamp) -> TimeDelta {
        if self.clock != later.clock {
            return TimeDelta::DifferentClockDomain;
        }
        if !self.quality.is_known() || !later.quality.is_known() {
            return TimeDelta::MissingClockQuality;
        }
        match later.ns.checked_sub(self.ns) {
            Some(ns) => TimeDelta::Ordered {
                ns,
                quality: self.quality.worse(later.quality),
            },
            None => TimeDelta::NotOrdered,
        }
    }
}

/// Result of comparing two timestamps in this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeDelta {
    Ordered { ns: u64, quality: ClockQuality },
    MissingClockQuality,
    DifferentClockDomain,
    NotOrdered,
}

/// Observation probe kinds an experience claim can depend on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeKind {
    /// Trusted request arrival timestamp.
    Arrival,
    /// Actual admission timestamp.
    Admission,
    /// Actual valid-token delivery timestamps (first and following).
    TokenDelivery,
    /// Authoritative terminal outcome and its timestamp.
    TerminalOutcome,
    /// First valid byte delivery.
    FirstValidByte,
    /// First valid frame delivery.
    FirstValidFrame,
    /// Trusted user-input timestamp.
    InputCapture,
    /// Trusted actual presentation timestamp.
    Presentation,
}

impl ProbeKind {
    pub const COUNT: usize = 8;

    const fn index(self) -> usize {
        match self {
            Self::Arrival => 0,
            Self::Admission => 1,
            Self::TokenDelivery => 2,
            Self::TerminalOutcome => 3,
            Self::FirstValidByte => 4,
            Self::FirstValidFrame => 5,
            Self::InputCapture => 6,
            Self::Presentation => 7,
        }
    }
}

/// One bound observation probe: the real owner and its generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeBinding {
    pub kind: ProbeKind,
    pub owner: Identity,
    pub generation: u64,
}

/// The model's observation side. A missing binding is a missing probe, not a
/// zero measurement. The set binds each probe kind at most once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeSet {
    entries: [Option<ProbeBinding>; ProbeKind::COUNT],
}

impl ProbeSet {
    pub const fn new() -> Self {
        Self {
            entries: [None; ProbeKind::COUNT],
        }
    }

    /// Bind one probe to a real owner identity and a non-zero generation.
    pub fn bind(
        &mut self,
        kind: ProbeKind,
        owner: Identity,
        generation: u64,
    ) -> Result<(), ViewError> {
        if !owner.valid() {
            return Err(ViewError::InvalidProbeOwner);
        }
        if generation == 0 {
            return Err(ViewError::InvalidProbeGeneration);
        }
        let slot = &mut self.entries[kind.index()];
        if slot.is_some() {
            return Err(ViewError::DuplicateProbe);
        }
        *slot = Some(ProbeBinding {
            kind,
            owner,
            generation,
        });
        Ok(())
    }

    pub fn binding(&self, kind: ProbeKind) -> Option<ProbeBinding> {
        self.entries[kind.index()]
    }

    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Terminal classification of one request. `Success` is the only "correct
/// terminal" class; the rest remain distinct counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalKind {
    Success,
    Partial,
    Fail,
    Denied,
    Timeout,
    Cancel,
    Unknown,
}

/// A recorded terminal outcome and the time it was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalFact {
    pub kind: TerminalKind,
    pub at: Timestamp,
}

/// Owner-reported state at the last observation. An offered request alone
/// has no execution state. No percentage or completion is extrapolated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestProgress {
    Queued,
    Running,
    Waiting,
    Cancelling,
    Terminal,
    Unknown,
}

/// Read-only projection of one request. The caller must retain the original
/// scope. These facts confer no scheduling, admission or device authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestObservation {
    pub progress: RequestProgress,
    pub offered: Timestamp,
    pub admitted: Option<Timestamp>,
    pub first_valid_byte: Option<Timestamp>,
    pub first_valid_token: Option<Timestamp>,
    pub first_valid_frame: Option<Timestamp>,
    pub terminal: Option<TerminalFact>,
    pub censored: bool,
    pub measurement_missing: bool,
    pub zero_output: bool,
}

/// Retained fact counters for one view. Independent axes are preserved:
/// milestone counts do not partition, terminal classes do (with
/// still-inflight and censored requests they sum to `offered`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExperienceCounts {
    pub offered: u64,
    pub admitted: u64,
    pub first_valid_token: u64,
    pub first_valid_byte: u64,
    pub first_valid_frame: u64,
    /// Confirmed empty output only. Missing observations are never zeros.
    pub zero_output: u64,
    pub correct_terminal: u64,
    pub partial: u64,
    pub fail: u64,
    pub denied: u64,
    pub timeout: u64,
    pub cancel: u64,
    pub unknown: u64,
    pub still_inflight: u64,
    pub censored: u64,
    pub measurement_missing: u64,
    pub observation_lost: u64,
}

/// Latency projections this model exposes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExperienceMetric {
    TtftArrival,
    TtftAdmitted,
    TpotRequestMean,
    Itl,
    FirstValidByte,
    FirstValidFrame,
    CorrectCompletion,
    InputToPresentation,
}

impl ExperienceMetric {
    /// Probes which must be bound when the scope is selected. The first
    /// missing one is reported as [`Unmeasurable::MissingProbe`].
    pub const fn required_probes(self) -> &'static [ProbeKind] {
        match self {
            Self::TtftArrival => &[ProbeKind::Arrival, ProbeKind::TokenDelivery],
            Self::TtftAdmitted => &[ProbeKind::Admission, ProbeKind::TokenDelivery],
            Self::TpotRequestMean | Self::Itl => &[ProbeKind::TokenDelivery],
            Self::FirstValidByte => &[ProbeKind::Arrival, ProbeKind::FirstValidByte],
            Self::FirstValidFrame => &[ProbeKind::Arrival, ProbeKind::FirstValidFrame],
            Self::CorrectCompletion => &[ProbeKind::Arrival, ProbeKind::TerminalOutcome],
            Self::InputToPresentation => &[ProbeKind::InputCapture, ProbeKind::Presentation],
        }
    }
}

/// Why a selected metric could not produce a numeric claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unmeasurable {
    MissingProbe(ProbeKind),
    MissingClockQuality,
    DifferentClockDomain,
    TimeNotOrdered,
    /// Unreachable with a validated view (capacity bounds the sample count);
    /// kept explicit so no sample is ever silently dropped.
    SampleCapacityExceeded,
}

/// State of one metric projection. Only [`MetricState::Measured`] carries a
/// numeric summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricState {
    /// Measurement scope is unknown (`NOT_RUN`).
    NotRun,
    /// Scope is explicitly excluded with a source-bound basis.
    NotApplicable,
    /// Scope is selected but a required probe (or comparable time) is absent.
    NotMeasurable(Unmeasurable),
    /// Scope and probes are fine but there are no eligible samples.
    NoSamples,
    /// Samples exist but the caller did not supply a frozen sample gate.
    SampleGateUnbound { samples: u32 },
    /// Fewer samples than the caller-supplied gate requires.
    InsufficientSamples { samples: u32, minimum: u32 },
    /// Nearest-rank quantiles are reported.
    Measured { samples: u32 },
}

/// Nearest-rank latency summary. `quality` is the worst clock quality among
/// the contributing samples and is never upgraded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuantileSummary {
    pub samples: u32,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub max_ns: u64,
    pub quality: ClockQuality,
}

/// One latency projection: a state and, only for `Measured`, a summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatencyView {
    pub state: MetricState,
    pub quantiles: Option<QuantileSummary>,
}

impl LatencyView {
    fn empty(state: MetricState) -> Self {
        Self {
            state,
            quantiles: None,
        }
    }
}

/// Caller-supplied sample gate. `Unbound` mirrors the design's still-null
/// minimum-sample gate and forbids any quantile claim; a concrete value is a
/// caller/model-local choice, not a frozen design parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuantileGate {
    Unbound,
    AtLeast(u32),
}

/// The whole experience projection for one view. Counts are always present
/// and independent from the metric states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExperienceReport {
    pub scope: ViewScope,
    pub selection: Selection,
    pub counts: ExperienceCounts,
    pub ttft_arrival: LatencyView,
    pub ttft_admitted: LatencyView,
    pub tpot_request_mean: LatencyView,
    pub itl: LatencyView,
    pub first_valid_byte: LatencyView,
    pub first_valid_frame: LatencyView,
    pub correct_completion: LatencyView,
    pub input_to_presentation: LatencyView,
}

/// Why a fact was refused. These are host-model causes, not wire codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViewError {
    InvalidViewScope,
    InvalidScopeExclusion,
    InvalidRequestKey,
    OutsideViewScope,
    InvalidClockDomain,
    InvalidProbeOwner,
    InvalidProbeGeneration,
    DuplicateProbe,
    DuplicateRequest,
    RequestNotFound,
    Capacity,
    DuplicateAdmission,
    DuplicateTerminal,
    ConflictingOutput,
    InvalidProgress,
    DuplicateFirstValidByte,
    DuplicateFirstValidFrame,
    DuplicateInput,
    DuplicatePresentation,
    TokenCapacity,
    TerminalRecorded,
    AlreadyCensored,
    LossCounterExhausted,
}

const EMPTY_TIMESTAMP: Timestamp = Timestamp {
    ns: 0,
    clock: ClockDomain(0),
    quality: ClockQuality::Unknown,
};

#[derive(Clone, Copy)]
struct RequestRecord {
    key: RequestKey,
    offered: Timestamp,
    admitted: Option<Timestamp>,
    tokens: [Timestamp; MAX_TOKENS_PER_REQUEST],
    token_count: usize,
    first_valid_byte: Option<Timestamp>,
    first_valid_frame: Option<Timestamp>,
    input: Option<Timestamp>,
    presented: Option<Timestamp>,
    terminal: Option<TerminalFact>,
    censored: bool,
    measurement_missing: bool,
    confirmed_empty: bool,
    progress: RequestProgress,
}

impl RequestRecord {
    const fn new(key: RequestKey, offered: Timestamp) -> Self {
        Self {
            key,
            offered,
            admitted: None,
            tokens: [EMPTY_TIMESTAMP; MAX_TOKENS_PER_REQUEST],
            token_count: 0,
            first_valid_byte: None,
            first_valid_frame: None,
            input: None,
            presented: None,
            terminal: None,
            censored: false,
            measurement_missing: false,
            confirmed_empty: false,
            progress: RequestProgress::Unknown,
        }
    }
}

/// A single-subject experience projection. It records only facts of the
/// request keys in its own view scope, and it makes no claim that is not
/// backed by a bound probe for a selected scope.
#[derive(Clone)]
pub struct EdgeExperienceView {
    scope: ViewScope,
    selection: Selection,
    probes: ProbeSet,
    records: [Option<RequestRecord>; MAX_REQUESTS],
    record_count: usize,
    observation_lost: u64,
}

impl EdgeExperienceView {
    pub fn new(
        scope: ViewScope,
        selection: Selection,
        probes: ProbeSet,
    ) -> Result<Self, ViewError> {
        if !scope.is_valid() {
            return Err(ViewError::InvalidViewScope);
        }
        if let Selection::NotSelected(exclusion) = selection {
            if !exclusion.is_valid() {
                return Err(ViewError::InvalidScopeExclusion);
            }
        }
        Ok(Self {
            scope,
            selection,
            probes,
            records: [None; MAX_REQUESTS],
            record_count: 0,
            observation_lost: 0,
        })
    }

    pub fn scope(&self) -> ViewScope {
        self.scope
    }

    pub fn selection(&self) -> Selection {
        self.selection
    }

    pub fn probes(&self) -> ProbeSet {
        self.probes
    }

    pub fn recorded_requests(&self) -> usize {
        self.record_count
    }

    fn validate_key(&self, key: RequestKey) -> Result<(), ViewError> {
        if !key.is_valid() {
            return Err(ViewError::InvalidRequestKey);
        }
        if key.view != self.scope {
            return Err(ViewError::OutsideViewScope);
        }
        Ok(())
    }

    fn existing_mut(&mut self, key: RequestKey) -> Result<&mut RequestRecord, ViewError> {
        self.validate_key(key)?;
        self.records
            .iter_mut()
            .flatten()
            .find(|record| record.key == key)
            .ok_or(ViewError::RequestNotFound)
    }

    /// A cancellation request does not prove that the work stopped. Only
    /// record_terminal or the completed stream owner can publish an outcome.
    pub fn record_progress(
        &mut self,
        key: RequestKey,
        progress: RequestProgress,
    ) -> Result<(), ViewError> {
        let record = self.existing_mut(key)?;
        if record.terminal.is_some() {
            return Err(ViewError::TerminalRecorded);
        }
        if record.censored {
            return Err(ViewError::AlreadyCensored);
        }
        if progress == RequestProgress::Terminal
            || (record.progress == RequestProgress::Cancelling
                && progress != RequestProgress::Cancelling)
        {
            return Err(ViewError::InvalidProgress);
        }
        record.progress = progress;
        Ok(())
    }

    pub fn observation(&self, key: RequestKey) -> Result<RequestObservation, ViewError> {
        self.validate_key(key)?;
        let row = self
            .records
            .iter()
            .flatten()
            .find(|record| record.key == key)
            .ok_or(ViewError::RequestNotFound)?;
        let progress = match row.terminal {
            Some(TerminalFact {
                kind: TerminalKind::Unknown,
                ..
            }) => RequestProgress::Unknown,
            Some(_) => RequestProgress::Terminal,
            None if row.censored => RequestProgress::Unknown,
            None => row.progress,
        };
        Ok(RequestObservation {
            progress,
            offered: row.offered,
            admitted: row.admitted,
            first_valid_byte: row.first_valid_byte,
            first_valid_token: (row.token_count > 0).then_some(row.tokens[0]),
            first_valid_frame: row.first_valid_frame,
            terminal: row.terminal,
            censored: row.censored,
            measurement_missing: row.measurement_missing,
            zero_output: row.confirmed_empty,
        })
    }

    fn check_clock(at: Timestamp) -> Result<(), ViewError> {
        if at.clock.is_valid() {
            Ok(())
        } else {
            Err(ViewError::InvalidClockDomain)
        }
    }

    /// Record the trusted offered/arrival timestamp and create the request.
    pub fn record_offered(&mut self, key: RequestKey, offered: Timestamp) -> Result<(), ViewError> {
        if !key.is_valid() {
            return Err(ViewError::InvalidRequestKey);
        }
        if key.view != self.scope {
            return Err(ViewError::OutsideViewScope);
        }
        Self::check_clock(offered)?;
        if self
            .records
            .iter()
            .flatten()
            .any(|record| record.key == key)
        {
            return Err(ViewError::DuplicateRequest);
        }
        let index = match self.records.iter().position(|record| record.is_none()) {
            Some(index) => index,
            None => return Err(ViewError::Capacity),
        };
        self.records[index] = Some(RequestRecord::new(key, offered));
        self.record_count += 1;
        Ok(())
    }

    pub fn record_admitted(
        &mut self,
        key: RequestKey,
        admitted: Timestamp,
    ) -> Result<(), ViewError> {
        Self::check_clock(admitted)?;
        let record = self.existing_mut(key)?;
        if record.admitted.is_some() {
            return Err(ViewError::DuplicateAdmission);
        }
        record.admitted = Some(admitted);
        Ok(())
    }

    /// Append one actual valid-token delivery. Order of calls is the delivery
    /// order; `delta_to` later refuses reversed or incomparable intervals.
    pub fn record_valid_token(
        &mut self,
        key: RequestKey,
        delivered: Timestamp,
    ) -> Result<(), ViewError> {
        Self::check_clock(delivered)?;
        let record = self.existing_mut(key)?;
        if record.confirmed_empty {
            return Err(ViewError::ConflictingOutput);
        }
        if record.token_count == MAX_TOKENS_PER_REQUEST {
            return Err(ViewError::TokenCapacity);
        }
        record.tokens[record.token_count] = delivered;
        record.token_count += 1;
        Ok(())
    }

    pub fn record_first_valid_byte(
        &mut self,
        key: RequestKey,
        delivered: Timestamp,
    ) -> Result<(), ViewError> {
        Self::check_clock(delivered)?;
        let record = self.existing_mut(key)?;
        if record.confirmed_empty {
            return Err(ViewError::ConflictingOutput);
        }
        if record.first_valid_byte.is_some() {
            return Err(ViewError::DuplicateFirstValidByte);
        }
        record.first_valid_byte = Some(delivered);
        Ok(())
    }

    pub fn record_first_valid_frame(
        &mut self,
        key: RequestKey,
        delivered: Timestamp,
    ) -> Result<(), ViewError> {
        Self::check_clock(delivered)?;
        let record = self.existing_mut(key)?;
        if record.confirmed_empty {
            return Err(ViewError::ConflictingOutput);
        }
        if record.first_valid_frame.is_some() {
            return Err(ViewError::DuplicateFirstValidFrame);
        }
        record.first_valid_frame = Some(delivered);
        Ok(())
    }

    /// Trusted user-input timestamp for the desktop-input-to-presentation
    /// metric. Recording it alone is not presentation evidence.
    pub fn record_input(&mut self, key: RequestKey, at: Timestamp) -> Result<(), ViewError> {
        Self::check_clock(at)?;
        let record = self.existing_mut(key)?;
        if record.input.is_some() {
            return Err(ViewError::DuplicateInput);
        }
        record.input = Some(at);
        Ok(())
    }

    /// Actual presentation timestamp. Recording it alone is not a bound
    /// presentation probe and cannot produce a desktop claim.
    pub fn record_presentation(&mut self, key: RequestKey, at: Timestamp) -> Result<(), ViewError> {
        Self::check_clock(at)?;
        let record = self.existing_mut(key)?;
        if record.presented.is_some() {
            return Err(ViewError::DuplicatePresentation);
        }
        record.presented = Some(at);
        Ok(())
    }

    /// Commit one complete response from an output-only byte stream. The owner
    /// supplies the business outcome. Byte delivery alone says nothing about
    /// semantic tokens, frame presentation or business success.
    pub fn record_byte_stream_outcome(
        &mut self,
        key: RequestKey,
        kind: TerminalKind,
        at: Timestamp,
        bytes: u64,
        first: Option<Timestamp>,
    ) -> Result<(), ViewError> {
        Self::check_clock(at)?;
        if let Some(first) = first {
            Self::check_clock(first)?;
        }
        let record = self.existing_mut(key)?;
        if record.terminal.is_some() {
            return Err(ViewError::DuplicateTerminal);
        }
        if record.censored {
            return Err(ViewError::AlreadyCensored);
        }
        if (bytes == 0
            && (first.is_some()
                || record.first_valid_byte.is_some()
                || record.token_count > 0
                || record.first_valid_frame.is_some()))
            || matches!((first, record.first_valid_byte), (Some(a), Some(b)) if a != b)
        {
            return Err(ViewError::ConflictingOutput);
        }
        record.first_valid_byte = first.or(record.first_valid_byte);
        record.measurement_missing |= bytes != 0 && record.first_valid_byte.is_none();
        record.confirmed_empty = bytes == 0 && kind != TerminalKind::Unknown;
        record.terminal = Some(TerminalFact { kind, at });
        Ok(())
    }

    pub fn record_terminal(
        &mut self,
        key: RequestKey,
        kind: TerminalKind,
        at: Timestamp,
    ) -> Result<(), ViewError> {
        Self::check_clock(at)?;
        let record = self.existing_mut(key)?;
        if record.terminal.is_some() {
            return Err(ViewError::DuplicateTerminal);
        }
        if record.censored {
            return Err(ViewError::AlreadyCensored);
        }
        record.terminal = Some(TerminalFact { kind, at });
        Ok(())
    }

    /// Mark a request as truncated by the observation window (no terminal
    /// observed). This is retained as its own count, not hidden in a
    /// terminal class.
    pub fn record_censored(&mut self, key: RequestKey) -> Result<(), ViewError> {
        let record = self.existing_mut(key)?;
        if record.terminal.is_some() {
            return Err(ViewError::TerminalRecorded);
        }
        record.censored = true;
        Ok(())
    }

    /// Mark a request whose measurement is missing. This is a separate axis;
    /// it does not remove the request from the milestone/terminal counts.
    pub fn record_measurement_missing(&mut self, key: RequestKey) -> Result<(), ViewError> {
        let record = self.existing_mut(key)?;
        record.measurement_missing = true;
        Ok(())
    }

    /// Add lost observations (for example a sampler gap) to the view. A loss
    /// is never converted to zero and never silently overwrites a sample.
    pub fn record_observation_loss(&mut self, lost: u64) -> Result<(), ViewError> {
        let total = self
            .observation_lost
            .checked_add(lost)
            .ok_or(ViewError::LossCounterExhausted)?;
        self.observation_lost = total;
        Ok(())
    }

    /// Retained counts for all recorded requests. These do not depend on any
    /// probe or gate: unsuccessful and censored requests stay visible.
    pub fn counts(&self) -> ExperienceCounts {
        let mut counts = ExperienceCounts::default();
        for record in self.records.iter().flatten() {
            counts.offered += 1;
            if record.admitted.is_some() {
                counts.admitted += 1;
            }
            if record.token_count > 0 {
                counts.first_valid_token += 1;
            }
            if record.first_valid_byte.is_some() {
                counts.first_valid_byte += 1;
            }
            if record.first_valid_frame.is_some() {
                counts.first_valid_frame += 1;
            }
            if record.confirmed_empty {
                counts.zero_output += 1;
            }
            match record.terminal {
                None => {
                    if record.censored {
                        counts.censored += 1;
                    } else {
                        counts.still_inflight += 1;
                    }
                }
                Some(fact) => match fact.kind {
                    TerminalKind::Success => counts.correct_terminal += 1,
                    TerminalKind::Partial => counts.partial += 1,
                    TerminalKind::Fail => counts.fail += 1,
                    TerminalKind::Denied => counts.denied += 1,
                    TerminalKind::Timeout => counts.timeout += 1,
                    TerminalKind::Cancel => counts.cancel += 1,
                    TerminalKind::Unknown => counts.unknown += 1,
                },
            }
            if record.measurement_missing {
                counts.measurement_missing += 1;
            }
        }
        counts.observation_lost = self.observation_lost;
        counts
    }

    fn collect_samples(
        &self,
        metric: ExperienceMetric,
        samples: &mut [u64; MAX_SAMPLES],
    ) -> Result<(usize, ClockQuality), Unmeasurable> {
        let mut count = 0usize;
        let mut worst = ClockQuality::Exact;

        for record in self.records.iter().flatten() {
            match metric {
                ExperienceMetric::TtftArrival => {
                    if record.token_count == 0 {
                        continue;
                    }
                    push_delta(
                        record.offered.delta_to(record.tokens[0]),
                        samples,
                        &mut count,
                        &mut worst,
                    )?;
                }
                ExperienceMetric::TtftAdmitted => {
                    if record.token_count == 0 {
                        continue;
                    }
                    let Some(admitted) = record.admitted else {
                        continue;
                    };
                    push_delta(
                        admitted.delta_to(record.tokens[0]),
                        samples,
                        &mut count,
                        &mut worst,
                    )?;
                }
                ExperienceMetric::TpotRequestMean => {
                    if record.token_count < 2 {
                        continue;
                    }
                    let last = record.tokens[record.token_count - 1];
                    match record.tokens[0].delta_to(last) {
                        TimeDelta::Ordered { ns, quality } => {
                            let mean = ns / (record.token_count as u64 - 1);
                            push_value(mean, quality, samples, &mut count, &mut worst)?;
                        }
                        TimeDelta::MissingClockQuality => {
                            return Err(Unmeasurable::MissingClockQuality);
                        }
                        TimeDelta::DifferentClockDomain => {
                            return Err(Unmeasurable::DifferentClockDomain);
                        }
                        TimeDelta::NotOrdered => return Err(Unmeasurable::TimeNotOrdered),
                    }
                }
                ExperienceMetric::Itl => {
                    if record.token_count < 2 {
                        continue;
                    }
                    for index in 0..record.token_count - 1 {
                        push_delta(
                            record.tokens[index].delta_to(record.tokens[index + 1]),
                            samples,
                            &mut count,
                            &mut worst,
                        )?;
                    }
                }
                ExperienceMetric::FirstValidByte => {
                    let Some(byte) = record.first_valid_byte else {
                        continue;
                    };
                    push_delta(
                        record.offered.delta_to(byte),
                        samples,
                        &mut count,
                        &mut worst,
                    )?;
                }
                ExperienceMetric::FirstValidFrame => {
                    let Some(frame) = record.first_valid_frame else {
                        continue;
                    };
                    push_delta(
                        record.offered.delta_to(frame),
                        samples,
                        &mut count,
                        &mut worst,
                    )?;
                }
                ExperienceMetric::CorrectCompletion => {
                    let Some(fact) = record.terminal else {
                        continue;
                    };
                    if fact.kind != TerminalKind::Success {
                        continue;
                    }
                    push_delta(
                        record.offered.delta_to(fact.at),
                        samples,
                        &mut count,
                        &mut worst,
                    )?;
                }
                ExperienceMetric::InputToPresentation => {
                    let (Some(input), Some(presented)) = (record.input, record.presented) else {
                        continue;
                    };
                    push_delta(input.delta_to(presented), samples, &mut count, &mut worst)?;
                }
            }
        }
        Ok((count, worst))
    }

    /// Project one metric. Scope is checked before probes, then probes before
    /// samples, so a selected scope with a missing probe is never `N/A` or 0.
    pub fn metric(&self, metric: ExperienceMetric, gate: QuantileGate) -> LatencyView {
        match self.selection {
            Selection::Unknown => return LatencyView::empty(MetricState::NotRun),
            Selection::NotSelected(_) => return LatencyView::empty(MetricState::NotApplicable),
            Selection::Selected => {}
        }
        for probe in metric.required_probes() {
            if self.probes.binding(*probe).is_none() {
                return LatencyView::empty(MetricState::NotMeasurable(Unmeasurable::MissingProbe(
                    *probe,
                )));
            }
        }

        let mut samples = [0u64; MAX_SAMPLES];
        let (count, quality) = match self.collect_samples(metric, &mut samples) {
            Ok(result) => result,
            Err(reason) => return LatencyView::empty(MetricState::NotMeasurable(reason)),
        };
        if count == 0 {
            return LatencyView::empty(MetricState::NoSamples);
        }
        let minimum = match gate {
            QuantileGate::Unbound => {
                return LatencyView::empty(MetricState::SampleGateUnbound {
                    samples: count as u32,
                });
            }
            QuantileGate::AtLeast(minimum) => {
                if minimum == 0 {
                    1
                } else {
                    minimum
                }
            }
        };
        if count < minimum as usize {
            return LatencyView::empty(MetricState::InsufficientSamples {
                samples: count as u32,
                minimum,
            });
        }

        samples[..count].sort_unstable();
        let summary = QuantileSummary {
            samples: count as u32,
            p50_ns: nearest_rank(&samples[..count], 50),
            p95_ns: nearest_rank(&samples[..count], 95),
            p99_ns: nearest_rank(&samples[..count], 99),
            max_ns: samples[count - 1],
            quality,
        };
        LatencyView {
            state: MetricState::Measured {
                samples: count as u32,
            },
            quantiles: Some(summary),
        }
    }

    /// Snapshot all projections plus the always-retained counts.
    pub fn report(&self, gate: QuantileGate) -> ExperienceReport {
        ExperienceReport {
            scope: self.scope,
            selection: self.selection,
            counts: self.counts(),
            ttft_arrival: self.metric(ExperienceMetric::TtftArrival, gate),
            ttft_admitted: self.metric(ExperienceMetric::TtftAdmitted, gate),
            tpot_request_mean: self.metric(ExperienceMetric::TpotRequestMean, gate),
            itl: self.metric(ExperienceMetric::Itl, gate),
            first_valid_byte: self.metric(ExperienceMetric::FirstValidByte, gate),
            first_valid_frame: self.metric(ExperienceMetric::FirstValidFrame, gate),
            correct_completion: self.metric(ExperienceMetric::CorrectCompletion, gate),
            input_to_presentation: self.metric(ExperienceMetric::InputToPresentation, gate),
        }
    }
}

fn push_delta(
    delta: TimeDelta,
    samples: &mut [u64; MAX_SAMPLES],
    count: &mut usize,
    worst: &mut ClockQuality,
) -> Result<(), Unmeasurable> {
    match delta {
        TimeDelta::Ordered { ns, quality } => push_value(ns, quality, samples, count, worst),
        TimeDelta::MissingClockQuality => Err(Unmeasurable::MissingClockQuality),
        TimeDelta::DifferentClockDomain => Err(Unmeasurable::DifferentClockDomain),
        TimeDelta::NotOrdered => Err(Unmeasurable::TimeNotOrdered),
    }
}

fn push_value(
    value: u64,
    quality: ClockQuality,
    samples: &mut [u64; MAX_SAMPLES],
    count: &mut usize,
    worst: &mut ClockQuality,
) -> Result<(), Unmeasurable> {
    if *count >= MAX_SAMPLES {
        return Err(Unmeasurable::SampleCapacityExceeded);
    }
    samples[*count] = value;
    *count += 1;
    *worst = worst.worse(quality);
    Ok(())
}

/// Nearest-rank percentile: sort ascending and take 1-based rank
/// `ceil(p * n / 100)`. Called only with `samples.len() >= 1`.
fn nearest_rank(samples: &[u64], percentile: usize) -> u64 {
    let n = samples.len();
    let rank = (percentile * n + 99) / 100;
    let index = if rank == 0 { 0 } else { rank - 1 };
    samples[index.min(n - 1)]
}
