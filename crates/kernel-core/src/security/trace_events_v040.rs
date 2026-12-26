//! Candidate-only F14 `EventPublish` / `TraceQuery` pure model (R7.10).
//!
//! This is an unlinked, source-level model of the ordinary-observation slice
//! of F14 EventPublish and TraceQuery. It is **not** an F14 implementation and
//! is connected to no gate: no syscall, dispatcher, IRQ/scheduler hook, F13
//! audit record, admission path or evidence registry calls it. R7.10 remains
//! Proposed and runtime NOT_RUN; nothing here promotes a gate.
//!
//! Modelled invariants:
//!
//! * Every observation carries a validated [`EventSource`]: a real owner
//!   `Identity`, an object generation, a clock domain, a source sequence and
//!   an [`EventQuality`]. An observation is a source fact, not a completion
//!   or stop proof; this module has no API to mint, edit, delete or replace
//!   F13 critical audit records or an owner's completion facts. Publishing a
//!   [`EventClass::CriticalOwnerFact`] is refused.
//! * The ring is overwrite-oldest with an explicit, caller-chosen capacity in
//!   `1..=TRACE_RING_CAPACITY_MAX`. Every overwrite increments `loss_count`
//!   and exposes the contiguous lost admission-ordinal interval as a
//!   [`LossWindow`]. No API removes or edits retained events.
//! * [`TraceRing::publish`] rejects bad owner/subject identities, zero
//!   generations, an invalid clock domain, sequence zero and owner-owned
//!   critical audit/completion facts.
//! * [`TraceRing::query`] checks a [`QueryToken`] scope, one-clock-domain
//!   half-open [`TimeWindow`], a cursor and a record limit. Details are
//!   projected field by field; a redacted field is `None`, never zero.
//! * Missing data is explicit: after an overwrite a query from the start of
//!   history is [`QueryQuality::Partial`], and a cursor behind the retained
//!   boundary is [`QueryQuality::Unavailable`]. Neither is an empty successful
//!   answer. No matching retained observation with no loss is
//!   [`QueryQuality::Complete`] with `lost == 0`.
//! * Results are returned in admission-ordinal order (a deterministic total
//!   order), not in a cross-clock time order. A window names exactly one clock
//!   domain; observations from other domains are not compared with it.
//!
//! Not modelled (still open): concurrent producer/consumer memory ordering,
//! per-CPU shards, F09 clock-error bounds, F13 authority/token minting,
//! durable retention, sampling-rate accounting, per-scope/per-source loss
//! accounting, priorities/watermarks and any runtime integration. Loss is
//! counted ring-wide; a loss in another scope still marks a query non-complete
//! (conservative, never a false claim of completeness).

use crate::control_plane::Identity;

/// Schema version of this source-level candidate model.
pub const TRACE_EVENTS_MODEL_VERSION: u16 = 1;

/// Largest ring capacity this fixed-storage model can hold.
pub const TRACE_RING_CAPACITY_MAX: usize = 16;

/// Largest number of records one [`QueryResult`] can carry.
pub const TRACE_QUERY_LIMIT_MAX: usize = 16;

/// Why an event, request or cursor was refused.
///
/// These are host-model causes only; they are not wire codes and allocate no
/// syscall or error number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceError {
    /// `TraceRing::new(0)`.
    ZeroCapacity,
    /// The requested capacity exceeds [`TRACE_RING_CAPACITY_MAX`].
    CapacityTooLarge,
    /// The owner or the subject `Identity` has a zero id or generation.
    InvalidIdentity,
    /// The object generation is zero.
    InvalidGeneration,
    /// The scope is zero or its subject identity is invalid.
    InvalidScope,
    /// The clock domain is zero.
    InvalidClockDomain,
    /// The source sequence is zero.
    InvalidSequence,
    /// The window has an invalid domain or `from >= to`.
    InvalidWindow,
    /// A query limit of zero.
    InvalidLimit,
    /// A query limit above [`TRACE_QUERY_LIMIT_MAX`].
    LimitTooLarge,
    /// The cursor is not in this ring's admitted ordinal history.
    InvalidCursor,
    /// The requested scope is not the scope the token was issued for.
    PermissionDenied,
    /// F13 critical audit or an owner completion/stop fact cannot enter this
    /// lossy observation ring; it belongs to its authoritative owner.
    CriticalOwnerFactRejected,
    /// The model's admission ordinal would exceed `u64::MAX`.
    OrdinalExhausted,
    /// The ring-wide loss counter would exceed `u64::MAX`.
    LossCounterExhausted,
}

/// Clock domain of a timestamp and of a query window.
///
/// A zero domain is invalid and is rejected at publication/query boundaries.
/// This model does not compare values from two different domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockDomain(pub u16);

impl ClockDomain {
    /// Conventional kernel clock-domain id for this pure model.
    pub const KERNEL: Self = Self(1);
    /// Conventional device clock-domain id for this pure model.
    pub const DEVICE: Self = Self(2);

    /// Whether this domain id is usable (`0` is the absent/invalid value).
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Authorised trace scope: the real subject plus its permission scope id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceScope {
    /// Real subject identity whose facts are being observed/queried.
    pub subject: Identity,
    /// Non-zero permission/domain scope id checked by [`QueryToken`].
    pub scope: u32,
}

impl TraceScope {
    pub const fn is_valid(self) -> bool {
        self.subject.valid() && self.scope != 0
    }
}

/// Quality of one source observation.
///
/// `Unknown` marks a missing quality, not a zero measurement. A quality flag
/// never turns an observation into completion/stop proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventQuality {
    /// Full-fidelity source observation.
    Exact,
    /// Source reporting is sampled; `sampling` is not modelled here.
    Sampled,
    /// The source reports only part of the observation.
    Partial,
    /// Quality is missing/unknown.
    Unknown,
}

/// The real origin of an event: who produced it and under which generations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventSource {
    /// Real owner identity (id and owner generation), never a model guess.
    pub owner: Identity,
    /// Generation of the object whose fact this event carries.
    pub object_generation: u64,
    /// Clock domain in which the event time is expressed.
    pub clock_domain: ClockDomain,
}

impl EventSource {
    pub const fn is_valid(self) -> bool {
        self.owner.valid() && self.object_generation != 0 && self.clock_domain.is_valid()
    }
}

/// Identity of one source fact: validated source plus its source sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventKey {
    pub source: EventSource,
    /// Monotonic sequence from the source; zero is not a valid sequence.
    pub seq: u64,
}

impl EventKey {
    pub const fn is_valid(self) -> bool {
        self.source.is_valid() && self.seq != 0
    }
}

/// Whether a record is ordinary lossy observation or an owner-owned fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventClass {
    /// Ordinary observability subject to this ring's bounded overwrite.
    Observation,
    /// F13 critical audit or an owner completion/stop proof. It is refused by
    /// this ring and never stored, evicted or rewritten here.
    CriticalOwnerFact,
}

/// Values carried by one observation, before query field projection.
///
/// `kind` is the non-sensitive classification always shown by a projection.
/// The other fields may be withheld by a [`DetailProjection`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventDetail {
    /// Source event classification. Not redacted by this model.
    pub kind: u16,
    /// Target object identity (sensitive; projected).
    pub object_id: u64,
    /// Logical request correlation id (sensitive; projected).
    pub request_id: u64,
    /// Attempt number within the request (sensitive; projected).
    pub attempt: u32,
    /// Free-form source detail value (sensitive; projected).
    pub value: u64,
}

/// One ordinary observation offered to the ring or returned by a query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    pub key: EventKey,
    pub scope: TraceScope,
    pub class: EventClass,
    /// Observed source time in `key.source.clock_domain`.
    pub time: u64,
    pub quality: EventQuality,
    pub detail: EventDetail,
}

impl Event {
    /// Structural admission validation. It cannot prove that the owner actually
    /// produced the fact; a real adapter must authenticate the source.
    pub fn validate(&self) -> Result<(), TraceError> {
        if self.class != EventClass::Observation {
            return Err(TraceError::CriticalOwnerFactRejected);
        }
        if !self.scope.is_valid() {
            return Err(TraceError::InvalidScope);
        }
        if !self.key.source.owner.valid() {
            return Err(TraceError::InvalidIdentity);
        }
        if !self.key.source.clock_domain.is_valid() {
            return Err(TraceError::InvalidClockDomain);
        }
        if self.key.source.object_generation == 0 {
            return Err(TraceError::InvalidGeneration);
        }
        if self.key.seq == 0 {
            return Err(TraceError::InvalidSequence);
        }
        Ok(())
    }
}

/// Field projection applied to [`EventDetail`] before it leaves a query.
///
/// A field not selected is returned as `None`; it is never a zero placeholder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DetailProjection(u8);

impl DetailProjection {
    pub const NONE: Self = Self(0);
    pub const OBJECT: Self = Self(1 << 0);
    pub const REQUEST: Self = Self(1 << 1);
    pub const ATTEMPT: Self = Self(1 << 2);
    pub const VALUE: Self = Self(1 << 3);
    pub const ALL: Self = Self(Self::OBJECT.0 | Self::REQUEST.0 | Self::ATTEMPT.0 | Self::VALUE.0);

    pub const fn contains(self, field: Self) -> bool {
        (self.0 & field.0) == field.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Only known projection bits are accepted.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

/// A scope-bound permission token for one query projection.
///
/// This is a pure value used to model the per-projection F13 check. It is not
/// an authenticated credential and this model does not mint or verify one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryToken {
    pub scope: TraceScope,
    pub projection: DetailProjection,
}

impl QueryToken {
    pub const fn new(scope: TraceScope, projection: DetailProjection) -> Self {
        Self { scope, projection }
    }

    pub fn allows(self, scope: TraceScope) -> bool {
        self.scope.is_valid() && self.scope == scope
    }
}

/// Half-open source-time window `[from, to)` in exactly one clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub clock_domain: ClockDomain,
    pub from: u64,
    pub to: u64,
}

impl TimeWindow {
    pub const fn new(clock_domain: ClockDomain, from: u64, to: u64) -> Option<Self> {
        if clock_domain.is_valid() && from < to {
            Some(Self {
                clock_domain,
                from,
                to,
            })
        } else {
            None
        }
    }

    pub const fn is_valid(self) -> bool {
        self.clock_domain.is_valid() && self.from < self.to
    }

    pub const fn contains(self, time: u64) -> bool {
        time >= self.from && time < self.to
    }
}

/// Opaque continuation position: return records with a greater ordinal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryCursor {
    after_ordinal: u64,
}

impl QueryCursor {
    pub const fn after(ordinal: u64) -> Self {
        Self {
            after_ordinal: ordinal,
        }
    }

    pub const fn after_ordinal(self) -> u64 {
        self.after_ordinal
    }
}

/// Bounded trace query: scope, clock-window, cursor and record count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceQuery {
    pub scope: TraceScope,
    pub window: TimeWindow,
    pub cursor: Option<QueryCursor>,
    pub limit: usize,
}

/// Detail after projection. Redacted fields are `None` (not zero).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectedDetail {
    pub kind: u16,
    pub object_id: Option<u64>,
    pub request_id: Option<u64>,
    pub attempt: Option<u32>,
    pub value: Option<u64>,
}

/// One returned fact, with admission ordinal and projected detail only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceRecord {
    /// Ring admission ordinal; also the deterministic ordering/cursor key.
    pub ordinal: u64,
    pub scope: TraceScope,
    pub key: EventKey,
    pub class: EventClass,
    pub quality: EventQuality,
    pub time: u64,
    pub detail: ProjectedDetail,
}

const EMPTY_DETAIL: ProjectedDetail = ProjectedDetail {
    kind: 0,
    object_id: None,
    request_id: None,
    attempt: None,
    value: None,
};

const EMPTY_RECORD: TraceRecord = TraceRecord {
    ordinal: 0,
    scope: TraceScope {
        subject: Identity {
            id: 0,
            generation: 0,
        },
        scope: 0,
    },
    key: EventKey {
        source: EventSource {
            owner: Identity {
                id: 0,
                generation: 0,
            },
            object_generation: 0,
            clock_domain: ClockDomain(0),
        },
        seq: 0,
    },
    class: EventClass::Observation,
    quality: EventQuality::Unknown,
    time: 0,
    detail: EMPTY_DETAIL,
};

/// Completeness of one query answer relative to its start position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryQuality {
    /// No loss stands between the starting position (or start of recorded
    /// history) and this page. An empty record list is then a genuine absence
    /// of matching retained observations.
    Complete,
    /// No cursor was supplied and the ring has already lost oldest
    /// observations. The answer is a subset; `lost > 0`.
    Partial,
    /// The supplied cursor lies before the retained boundary: records after it
    /// were lost. No records are returned so nothing is silently skipped.
    Unavailable,
}

/// Contiguous admission-ordinal interval no longer retained by the ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LossWindow {
    /// First lost admission ordinal (inclusive).
    pub from_ordinal: u64,
    /// Last lost admission ordinal (inclusive).
    pub to_ordinal: u64,
}

impl LossWindow {
    pub const fn count(self) -> u64 {
        self.to_ordinal - self.from_ordinal + 1
    }

    pub const fn contains(self, ordinal: u64) -> bool {
        ordinal >= self.from_ordinal && ordinal <= self.to_ordinal
    }
}

/// Bounded result of one query: facts plus explicit loss/completeness facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryResult {
    records: [TraceRecord; TRACE_QUERY_LIMIT_MAX],
    len: usize,
    lost: u64,
    loss_window: Option<LossWindow>,
    quality: QueryQuality,
    next_cursor: Option<QueryCursor>,
}

impl QueryResult {
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn records(&self) -> &[TraceRecord] {
        &self.records[..self.len]
    }

    /// Ring-wide cumulative count of observations overwritten at query time.
    ///
    /// This is not a per-scope/per-window census: a loss elsewhere still
    /// counts here, so it is a conservative loss flag.
    pub const fn lost(&self) -> u64 {
        self.lost
    }

    /// The contiguous lost admission-ordinal interval, if any loss exists.
    pub const fn loss_window(&self) -> Option<LossWindow> {
        self.loss_window
    }

    pub const fn quality(&self) -> QueryQuality {
        self.quality
    }

    /// Position for the next page (the last returned ordinal), if `limit`
    /// truncated matching retained records.
    pub const fn next_cursor(&self) -> Option<QueryCursor> {
        self.next_cursor
    }

    fn empty(lost: u64, loss_window: Option<LossWindow>, quality: QueryQuality) -> Self {
        Self {
            records: [EMPTY_RECORD; TRACE_QUERY_LIMIT_MAX],
            len: 0,
            lost,
            loss_window,
            quality,
            next_cursor: None,
        }
    }
}

#[derive(Clone, Copy)]
struct Slot {
    ordinal: u64,
    event: Event,
}

/// Bounded ordinary-observation ring with explicit overwrite loss accounting.
///
/// This is a single-owner value model, not a multi-producer queue; `publish`
/// requires `&mut self`. It is the overwrite-oldest policy: a valid publication
/// always succeeds, and when the ring is full the oldest retained slot is
/// replaced. Each replacement increments the loss counter and extends the lost
/// admission-ordinal interval. There is no `remove`, `clear` or record-mutating
/// API.
pub struct TraceRing {
    slots: [Option<Slot>; TRACE_RING_CAPACITY_MAX],
    capacity: usize,
    /// Index of the oldest retained slot (meaningful while `len > 0`).
    head: usize,
    len: usize,
    /// Ordinal the next accepted publication will receive (starts at 1).
    next_ordinal: u64,
    /// Total observations overwritten after the ring became full.
    loss_count: u64,
}

impl TraceRing {
    /// Create an empty ring with `1 <= capacity <= TRACE_RING_CAPACITY_MAX`.
    pub fn new(capacity: usize) -> Result<Self, TraceError> {
        if capacity == 0 {
            return Err(TraceError::ZeroCapacity);
        }
        if capacity > TRACE_RING_CAPACITY_MAX {
            return Err(TraceError::CapacityTooLarge);
        }
        Ok(Self {
            slots: [None; TRACE_RING_CAPACITY_MAX],
            capacity,
            head: 0,
            len: 0,
            next_ordinal: 1,
            loss_count: 0,
        })
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total observations overwritten so far.
    pub const fn loss_count(&self) -> u64 {
        self.loss_count
    }

    /// Lost admission-ordinal interval; all losses are a prefix because the
    /// oldest retained slot is always the one replaced.
    pub const fn loss_window(&self) -> Option<LossWindow> {
        if self.loss_count == 0 {
            None
        } else {
            Some(LossWindow {
                from_ordinal: 1,
                to_ordinal: self.loss_count,
            })
        }
    }

    /// Oldest admission ordinal still retained, if the ring is non-empty.
    pub const fn oldest_retained_ordinal(&self) -> Option<u64> {
        if self.len == 0 {
            None
        } else {
            Some(self.next_ordinal - self.len as u64)
        }
    }

    /// Validate and publish one ordinary observation, returning its ordinal.
    ///
    /// An invalid event is not assigned an ordinal and changes no state.
    pub fn publish(&mut self, event: Event) -> Result<u64, TraceError> {
        event.validate()?;
        let ordinal = self.next_ordinal;
        let next = ordinal.checked_add(1).ok_or(TraceError::OrdinalExhausted)?;
        if self.len < self.capacity {
            let index = (self.head + self.len) % self.capacity;
            self.slots[index] = Some(Slot { ordinal, event });
            self.len += 1;
        } else {
            let new_loss = self
                .loss_count
                .checked_add(1)
                .ok_or(TraceError::LossCounterExhausted)?;
            let index = self.head;
            self.slots[index] = Some(Slot { ordinal, event });
            self.head = (self.head + 1) % self.capacity;
            self.loss_count = new_loss;
        }
        self.next_ordinal = next;
        Ok(ordinal)
    }

    /// Query retained facts under `token` and `request`.
    ///
    /// The token scope must equal the requested scope. Only events in the
    /// window's clock domain and half-open time window are returned, in
    /// admission-ordinal order. At most `request.limit` records are returned;
    /// if more matching retained records exist, `next_cursor` points at the
    /// last returned ordinal.
    ///
    /// With no cursor and `loss_count > 0` the answer is
    /// [`QueryQuality::Partial`]; with a cursor older than the retained prefix
    /// it is [`QueryQuality::Unavailable`] and no records are returned.
    /// A cursor at or after the retained boundary has a loss-free continuation
    /// and is [`QueryQuality::Complete`].
    pub fn query(
        &self,
        token: &QueryToken,
        request: &TraceQuery,
    ) -> Result<QueryResult, TraceError> {
        if !request.scope.is_valid() {
            return Err(TraceError::InvalidScope);
        }
        if !token.allows(request.scope) {
            return Err(TraceError::PermissionDenied);
        }
        if !request.window.is_valid() {
            return Err(TraceError::InvalidWindow);
        }
        if request.limit == 0 {
            return Err(TraceError::InvalidLimit);
        }
        if request.limit > TRACE_QUERY_LIMIT_MAX {
            return Err(TraceError::LimitTooLarge);
        }

        let mut start = 0usize;
        if let Some(cursor) = request.cursor {
            let after = cursor.after_ordinal;
            if after >= self.next_ordinal {
                return Err(TraceError::InvalidCursor);
            }
            if after < self.loss_count {
                return Ok(QueryResult::empty(
                    self.loss_count,
                    self.loss_window(),
                    QueryQuality::Unavailable,
                ));
            }
            let oldest = self.next_ordinal - self.len as u64;
            let offset = after.saturating_add(1).saturating_sub(oldest);
            start = offset.min(self.len as u64) as usize;
        }

        let mut records = [EMPTY_RECORD; TRACE_QUERY_LIMIT_MAX];
        let mut count = 0usize;
        let mut more = false;
        for offset in start..self.len {
            let index = (self.head + offset) % self.capacity;
            let Some(slot) = self.slots[index] else {
                continue;
            };
            if slot.event.scope != request.scope
                || slot.event.key.source.clock_domain != request.window.clock_domain
                || !request.window.contains(slot.event.time)
            {
                continue;
            }
            if count < request.limit {
                records[count] = project_record(&slot, token.projection);
                count += 1;
            } else {
                more = true;
                break;
            }
        }

        let next_cursor = if more {
            Some(QueryCursor::after(records[count - 1].ordinal))
        } else {
            None
        };
        let quality = if request.cursor.is_none() && self.loss_count > 0 {
            QueryQuality::Partial
        } else {
            QueryQuality::Complete
        };
        Ok(QueryResult {
            records,
            len: count,
            lost: self.loss_count,
            loss_window: self.loss_window(),
            quality,
            next_cursor,
        })
    }
}

fn project_record(slot: &Slot, projection: DetailProjection) -> TraceRecord {
    let event = &slot.event;
    TraceRecord {
        ordinal: slot.ordinal,
        scope: event.scope,
        key: event.key,
        class: event.class,
        quality: event.quality,
        time: event.time,
        detail: ProjectedDetail {
            kind: event.detail.kind,
            object_id: projection
                .contains(DetailProjection::OBJECT)
                .then_some(event.detail.object_id),
            request_id: projection
                .contains(DetailProjection::REQUEST)
                .then_some(event.detail.request_id),
            attempt: projection
                .contains(DetailProjection::ATTEMPT)
                .then_some(event.detail.attempt),
            value: projection
                .contains(DetailProjection::VALUE)
                .then_some(event.detail.value),
        },
    }
}
