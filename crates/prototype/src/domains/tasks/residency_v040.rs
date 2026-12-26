//! F03 candidate bookkeeping for the R7.10 `MemoryDescribe`,
//! `ResidencyRequest`, `ResidencyFinalize`, `AIBufferPrepare` and
//! `AIBufferRetire` interface families.
//!
//! The explicit private CPU growth path allocates and releases ordinary
//! frames through the caller's Memory and MemoryBackend. Device reservations
//! can be joined to the F08 submission model. Neither path adds a syscall or
//! changes the native ABI. F12 admission, F13 grants, real device commands,
//! fences, stop and F01/F05 backing require their respective owners.
//!
//! The model only owns KV residency bookkeeping (`KVVersion`,
//! `ResidencyTicket`, `AccessLease`, `AIBufferPrepare`/`AIBufferRetire`) in
//! fixed arrays. All caller-supplied facts are already-verified inputs: the
//! model is not an authenticator. Its protected properties are the
//! generation/identity checks, bounded charges and terminal-refusal rules.
//!
//! # Modelled invariants
//!
//! * A `ResidencyRequest` is KV-only: it names an explicit `KVVersion`
//!   (principal, key, logical version, generation, length and read-only or
//!   read-write mode), a target domain, the exact byte length and the desired
//!   access mode. While its ticket record stays resident, the same request key
//!   is idempotent: an identical retry returns the stored ticket (in whatever
//!   state it has reached), while a different payload under the same key is
//!   `Conflict`. A successful request charges the target domain's separate
//!   residency ledger; policy denials (`Capacity`, `ModeNotAllowed`,
//!   `DeviceUnknown`, `DeviceUnsupported`) are recorded as a `Denied` ticket
//!   with no charge, lease or partial effect.
//! * `expected_generation` is a compare-and-swap token. A request whose
//!   expected value or embedded `KVVersion.generation` is not the key's
//!   current generation is `Stale`. Request bytes must equal the exact
//!   version length and be page-aligned; a read-write request for a sealed
//!   read-only version is denied as an invalid mode, and a different
//!   principal is `Auth`.
//! * `ResidencyFinalize` is the only place that mints an `AccessLease`; the
//!   ticket must be `Granted`, `expected_version` must equal the ticket's
//!   exact version and `TargetProof` must carry the same version/length and
//!   `verified`. The lease has its own monotonic `lease_generation`.
//!   Finalizing the same ticket with the same proof is idempotent (same
//!   lease, no second charge or reader); a different proof is `Conflict`.
//!   A read-write lease needs exclusive access; read-only leases may coexist.
//! * `publish_version` advances a key to the next generation (wrapping is
//!   `GenerationExhausted`), marks the previous generation `Retiring` while it
//!   still has lease readers, and `Retired` after its last reader is released.
//!   Old-version leases remain readable until released; reads/writes through
//!   a lease against a different version or generation are `Stale`.
//!   Unfinalized `Granted` tickets for the superseded generation are retired
//!   and their reservation is refunded (their finalize is `Stale`).
//! * `AIBufferPrepare` is a separate, bounded view ledger over an active
//!   lease: the charge is a page count in the model's AI-buffer ledger (not a
//!   residency charge and not an ordinary-page or device allocation). Each
//!   view needs the exact `expected_map_generation` CAS, has at most
//!   `MAX_BUFFER_PAGES` pages, and total live AI-buffer pages are capped at
//!   `MAX_AI_BUFFER_PAGES`. Any shortage is rejected before mutation.
//!   Cross-domain staging holds destination capacity while the source lease
//!   stays resident. Same-domain views do not reserve another physical copy.
//! * A device access reservation binds once at the F08 model submit gate.
//!   Its exact binding is required for retirement, even after a failed
//!   submit completion. A missing fence retains both source and target.
//!   Aborting a stopped, independent staging copy leaves its original
//!   lease active, so a failed transfer does not discard the source.
//! * A device target without a `Supported` capability fact is explicitly
//!   `Unknown` or `Unsupported`; the model never rewrites the target to a CPU
//!   domain. Invalid mode/lease/range combinations are refused rather than
//!   downgraded.
//! * `AIBufferRetire` needs a matching `BufferRetireProof` (same map and
//!   lease generation, plus all of readers stopped, DMA stopped, mapping
//!   revoked and fence acknowledged). While pinned it is `Pinned`; with an
//!   incomplete proof it becomes `HoldUnknown` and nothing is released. Only
//!   a complete proof retires the view, frees its pages and releases the
//!   lease; an old view/reference is then `Stale`.
//! * A `Retired` view is terminal, but its record no longer reserves its
//!   fixed buffer slot permanently: when the buffer table has no empty slot,
//!   `AIBufferPrepare` recycles the first `Retired` record. `Prepared` and
//!   `HoldUnknown` records are never recycled, and every old view token still
//!   fails the new record's identity check (`Stale`). Recycling forgets the
//!   old request key: the retired view's lease was already released, so an
//!   old replay is `Stale` and never a second admission. Callers must use a
//!   fresh request key after its retired record has been recycled.
//! * A terminal ticket record (`Denied` or `Retired`) no longer reserves its
//!   fixed ticket slot permanently: when the ticket table has no empty slot,
//!   `ResidencyRequest` recycles the first terminal record that has no active
//!   lease or non-retired buffer reference. `Granted` tickets (a page
//!   reservation) and `Finalized` tickets (an active lease) are never
//!   recycled. Evicted request ids are retained in an exact coalescing set
//!   and return `Stale` even if their KV generation is still current.
//!   Exhausting that set refuses replacement before charging.
//!   Lease generations never restart.
//!
//! # Not modelled (remaining gaps)
//!
//! The explicit private CPU path uses Memory's ordinary frame allocator,
//! owner quota and MemoryBackend mapping/revocation. The separate logical
//! ticket path has no real backing/page-table/TLB/cache state,
//! physical F08 submission/completion/fence evidence, F12 combined grants and
//! in-flight/peak accounting, F13 authorization revocation, F01 capability or
//! F05 persistence. There is no data-plane access implementation: `read`/
//! `write` are lease permission checks only. A ticket cannot be cancelled
//! before finalize; publishing a successor retires its still-`Granted`
//! tickets instead. Retired ids live only for this model's lifetime.
//! `HoldUnknown` has no aging/reclamation policy. All limits and
//! generations are local model constants or caller-supplied values, not
//! frozen deployment parameters or wire encodings.

mod growth;
mod transfer;
use cyxia_contracts::device_access::BoundAccess;
pub use growth::{PrivateCpuGrant, PrivateGrowth};
pub use transfer::{DeviceAccess, DeviceRetirement};

/// Version of this source-level candidate model (not an ABI/wire schema).
pub const RESIDENCY_MODEL_VERSION: u16 = 1;

/// Page size used only for this model's byte/page arithmetic.
pub const PAGE_BYTES: u64 = 4096;

/// Fixed host-model storage bounds. These are local candidate bounds, not
/// frozen design or deployment values.
pub const MAX_KV_KEYS: usize = 4;
pub const MAX_VERSIONS: usize = 8;
pub const MAX_DOMAINS: usize = 4;
pub const MAX_TICKETS: usize = 8;
pub const MAX_LEASES: usize = 8;
pub const MAX_BUFFERS: usize = 4;

/// A single KV version may occupy at most this many model pages.
pub const MAX_VERSION_PAGES: usize = 8;
/// One prepared AI-buffer view may charge at most this many pages.
pub const MAX_BUFFER_PAGES: usize = 4;
/// All live prepared AI-buffer views together may charge at most this many
/// pages (a separate ledger from residency tickets and ordinary pages).
pub const MAX_AI_BUFFER_PAGES: usize = 8;

/// Requested access mode of a KV version, lease or buffer view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

/// A single lease permission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Write,
}

/// A device capability fact supplied by the caller. It is explicitly three
/// valued: a missing fact is never treated as CPU fallback or support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCapability {
    Supported,
    Unknown,
    Unsupported,
}

/// Domain kind. A `Device` domain additionally needs a supported capability
/// fact before any request or buffer view may name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainKind {
    Cpu,
    Device,
}

/// Visibility projection of a described authorized KV version. A read-only
/// version can be shared read-only; a read-write version stays private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Private,
    SharedReadOnly,
}

/// Lifetime of a version record. `Retiring` means a successor was published
/// and the record is retained only by its live lease readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionState {
    Current,
    Retiring,
    Retired,
}

/// Ticket state: `Granted -> Finalized -> Retired`; a policy refusal is the
/// terminal `Denied` state and never has a lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidencyState {
    Granted,
    Denied,
    Finalized,
    Retired,
}

/// Recorded policy denial carried by a `Denied` ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidencyDenial {
    Capacity,
    ModeNotAllowed,
    DeviceUnknown,
    DeviceUnsupported,
}

/// Lease state. A released lease is removed from the table; an old lease
/// generation is a `Stale` reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    Active,
    Released,
}

/// AI-buffer view state. `HoldUnknown` keeps the view, its pages and its
/// lease because the required stop/mapping proof is incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferState {
    Prepared,
    HoldUnknown,
    Retired,
}

/// Host-model refusal causes. These are not wire error numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidencyError {
    /// Malformed value, zero identity, length/offset mismatch or bad range.
    Invalid,
    /// The caller-asserted principal does not own the named version.
    Auth,
    /// The named key, version, ticket, lease, domain or buffer does not exist.
    NotFound,
    /// A registration key is already used.
    Exists,
    /// Same key with a different payload, or a state/access transition that
    /// conflicts with the current owner of the record.
    Conflict,
    /// An old generation, an old version reference or a retired record.
    Stale,
    /// A bounded table or page ledger has no room; nothing was mutated.
    Capacity,
    /// A device capability fact is explicitly unsupported.
    Unsupported,
    /// A device capability fact is explicitly unknown.
    Unknown,
    /// A read-only lease or version cannot serve the requested write.
    ReadOnly,
    /// The view is pinned; retirement must wait for the pin to be released.
    Pinned,
    /// A live buffer or unresolved obligation still depends on the record.
    Busy,
    /// A generation counter would wrap; the operation is refused unchanged.
    GenerationExhausted,
}

/// Identity of one KV content version. `generation` is the per-key physical
/// publication generation; `length` is bytes and must be page-aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KVVersion {
    pub principal: u64,
    pub key: u64,
    pub version: u64,
    pub generation: u64,
    pub length: u64,
    pub mode: AccessMode,
}

/// `F03.ResidencyRequest` input for this pure model. `bytes` must equal the
/// version's `length` and `expected_generation` is a compare-and-swap token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyRequest {
    pub request: u64,
    pub principal: u64,
    pub expected_generation: u64,
    pub version: KVVersion,
    pub target: u64,
    pub bytes: u64,
    pub mode: AccessMode,
}

/// Caller-supplied target evidence for `ResidencyFinalize`. The model cannot
/// inspect a real target, so the caller must assert the exact version, byte
/// length and verification fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetProof {
    pub version: KVVersion,
    pub bytes: u64,
    pub verified: bool,
}

/// Stored finalize payload used to make an exact retry idempotent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizeRecord {
    pub expected_version: KVVersion,
    pub proof: TargetProof,
    pub lease_generation: u64,
}

/// A granted, denied, finalized or retired residency request record. The
/// request fields are retained so a retry can be compared byte-for-byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyTicket {
    pub request: u64,
    pub principal: u64,
    pub expected_generation: u64,
    pub version: KVVersion,
    pub target: u64,
    pub bytes: u64,
    pub mode: AccessMode,
    pub state: ResidencyState,
    pub denial: Option<ResidencyDenial>,
    pub lease_generation: u64,
    pub finalize: Option<FinalizeRecord>,
}

impl ResidencyTicket {
    /// True only while the ticket is an unfinalized admission.
    pub const fn granted(&self) -> bool {
        matches!(self.state, ResidencyState::Granted)
    }

    fn matches_request(&self, req: &ResidencyRequest) -> bool {
        self.request == req.request
            && self.principal == req.principal
            && self.expected_generation == req.expected_generation
            && self.version == req.version
            && self.target == req.target
            && self.bytes == req.bytes
            && self.mode == req.mode
    }
}

/// One access lease minted only by `ResidencyFinalize`. `lease_generation`
/// is globally monotonic in this model and is the token for lease checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessLease {
    pub lease_generation: u64,
    pub request: u64,
    pub principal: u64,
    pub key: u64,
    pub version: u64,
    pub generation: u64,
    pub length: u64,
    pub mode: AccessMode,
    pub target: u64,
    pub state: LeaseState,
}

/// Result of `ResidencyFinalize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyFinalizeOutcome {
    pub state: ResidencyState,
    pub lease: AccessLease,
}

/// Result of `access_lease_release`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyReleaseOutcome {
    pub ticket_state: ResidencyState,
    pub version_state: VersionState,
}

/// Authorized `MemoryDescribe` projection. `resident_pages` is computed from
/// the ticket ledger; `visibility` is a projection of the version mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryDescription {
    pub version: KVVersion,
    pub state: VersionState,
    pub visibility: Visibility,
    pub leases: u32,
    pub writers: u32,
    pub resident_pages: usize,
    pub map_generation: u64,
}

/// Separate per-domain ledgers. `residency_pages` belongs only to granted or
/// finalized KV tickets; `ai_buffer_pages` belongs only to prepared AI
/// buffers. Ordinary pages are not represented by this model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainUsage {
    pub residency_pages: usize,
    pub ai_buffer_pages: usize,
}

/// `F03.AIBufferPrepare` input. `request` is the idempotent admission key;
/// `expected_map_generation` is a compare-and-swap token over the version's
/// map generation; `offset` and `bytes` are a page-aligned range of the lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AiBufferPrepare {
    pub request: u64,
    pub lease_generation: u64,
    pub expected_map_generation: u64,
    pub layout: u64,
    pub offset: u64,
    pub bytes: u64,
    pub mode: AccessMode,
    pub target: u64,
}

/// The stable view handed back by `AIBufferPrepare`. `state` is part of the
/// view, while identity comparison for later calls ignores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferView {
    pub request: u64,
    pub lease_generation: u64,
    pub map_generation: u64,
    pub version: KVVersion,
    pub layout: u64,
    pub offset: u64,
    pub bytes: u64,
    pub pages: usize,
    pub mode: AccessMode,
    pub target: u64,
    pub state: BufferState,
}

impl BufferView {
    fn same_identity(&self, other: &BufferView) -> bool {
        self.request == other.request
            && self.lease_generation == other.lease_generation
            && self.map_generation == other.map_generation
            && self.version == other.version
            && self.layout == other.layout
            && self.offset == other.offset
            && self.bytes == other.bytes
            && self.pages == other.pages
            && self.mode == other.mode
            && self.target == other.target
    }
}

/// Caller-supplied `AIBufferRetire` evidence. A proof from an older map or
/// lease generation never releases the current view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferRetireProof {
    pub map_generation: u64,
    pub lease_generation: u64,
    pub readers_stopped: bool,
    pub dma_stopped: bool,
    pub mapping_revoked: bool,
    pub fence_acknowledged: bool,
}

impl BufferRetireProof {
    fn complete(&self) -> bool {
        self.readers_stopped && self.dma_stopped && self.mapping_revoked && self.fence_acknowledged
    }
}

/// Result of `AIBufferRetire`. `retained` is true for `HoldUnknown`; a
/// complete retirement releases only the buffer's own pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferRetireOutcome {
    pub state: BufferState,
    pub retained: bool,
    pub buffer_pages_released: usize,
}

#[derive(Clone, Copy)]
struct KeyRecord {
    key: u64,
    owner: u64,
    generation: u64,
    current: usize,
}

#[derive(Clone, Copy)]
struct VersionRecord {
    kv: KVVersion,
    state: VersionState,
    leases: u32,
    writers: u32,
    map_generation: u64,
    private_cpu: Option<growth::PrivateBacking>,
}

#[derive(Clone, Copy)]
struct DomainRecord {
    id: u64,
    kind: DomainKind,
    capability: DeviceCapability,
    capacity_pages: usize,
    residency_pages: usize,
    ai_buffer_pages: usize,
}

#[derive(Clone, Copy)]
struct BufferRecord {
    request: AiBufferPrepare,
    view: BufferView,
    pins: u16,
    staged: bool,
    abort_staging: bool,
    binding: Option<BoundAccess>,
}

enum BufferClose {
    Unbound,
    Complete(BoundAccess),
    AbortStaging(BoundAccess),
    HoldWrites(BoundAccess),
}

fn pages_for_bytes(bytes: u64) -> Result<usize, ResidencyError> {
    if bytes == 0 || !bytes.is_multiple_of(PAGE_BYTES) {
        return Err(ResidencyError::Invalid);
    }
    let pages = usize::try_from(bytes / PAGE_BYTES).map_err(|_| ResidencyError::Invalid)?;
    if pages == 0 {
        return Err(ResidencyError::Invalid);
    }
    Ok(pages)
}

fn validate_version(version: &KVVersion) -> Result<usize, ResidencyError> {
    if version.principal == 0 || version.key == 0 || version.version == 0 || version.generation == 0
    {
        return Err(ResidencyError::Invalid);
    }
    let pages = pages_for_bytes(version.length)?;
    if pages > MAX_VERSION_PAGES {
        return Err(ResidencyError::Capacity);
    }
    Ok(pages)
}

/// Same id namespace as ticket_index. Do not assume ids are issued in
/// order. A high eviction cannot invalidate a still-unused lower id.
/// Consecutive evictions consume only one inclusive range.
struct RetiredRequests([Option<(u64, u64)>; MAX_TICKETS]);

impl RetiredRequests {
    fn contains(&self, id: u64) -> bool {
        self.0
            .iter()
            .flatten()
            .any(|&(lo, hi)| lo <= id && id <= hi)
    }

    fn record(&mut self, id: u64) -> Result<(), ResidencyError> {
        let mut merged = (id, id);
        for slot in &mut self.0 {
            if let Some((lo, hi)) = *slot
                && (hi.checked_add(1) == Some(id) || id.checked_add(1) == Some(lo))
            {
                merged = (lo.min(merged.0), hi.max(merged.1));
                *slot = None;
            }
        }
        // Failure is possible only if no slot was cleared above. The set
        // and the original terminal ticket then remain unchanged.
        let free = self
            .0
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(ResidencyError::Capacity)?;
        *free = Some(merged);
        Ok(())
    }
}

/// Bounded pure model of the F03 residency and AI-buffer interface families.
pub struct ResidencyModel {
    domains: [Option<DomainRecord>; MAX_DOMAINS],
    keys: [Option<KeyRecord>; MAX_KV_KEYS],
    versions: [Option<VersionRecord>; MAX_VERSIONS],
    tickets: [Option<ResidencyTicket>; MAX_TICKETS],
    retired_requests: RetiredRequests,
    leases: [Option<AccessLease>; MAX_LEASES],
    buffers: [Option<BufferRecord>; MAX_BUFFERS],
    next_lease_generation: u64,
    ai_buffer_pages: usize,
}

impl Default for ResidencyModel {
    fn default() -> Self {
        Self::new()
    }
}

impl ResidencyModel {
    /// An empty model: no domains, keys, tickets, leases or buffers.
    pub const fn new() -> Self {
        Self {
            domains: [None; MAX_DOMAINS],
            keys: [None; MAX_KV_KEYS],
            versions: [None; MAX_VERSIONS],
            tickets: [None; MAX_TICKETS],
            retired_requests: RetiredRequests([None; MAX_TICKETS]),
            leases: [None; MAX_LEASES],
            buffers: [None; MAX_BUFFERS],
            next_lease_generation: 0,
            ai_buffer_pages: 0,
        }
    }

    fn domain_index(&self, id: u64) -> Option<usize> {
        self.domains
            .iter()
            .position(|domain| domain.is_some_and(|domain| domain.id == id))
    }

    fn key_index(&self, key: u64) -> Option<usize> {
        self.keys
            .iter()
            .position(|record| record.is_some_and(|record| record.key == key))
    }

    fn version_index(&self, version: &KVVersion) -> Option<usize> {
        self.versions
            .iter()
            .position(|record| record.is_some_and(|record| record.kv == *version))
    }

    fn version_index_by_id(&self, key: u64, version: u64, generation: u64) -> Option<usize> {
        self.versions.iter().position(|record| {
            record.is_some_and(|record| {
                record.kv.key == key
                    && record.kv.version == version
                    && record.kv.generation == generation
            })
        })
    }

    fn ticket_index(&self, request: u64) -> Option<usize> {
        self.tickets
            .iter()
            .position(|ticket| ticket.is_some_and(|ticket| ticket.request == request))
    }

    /// True when a ticket is terminal and no live object still depends on it.
    /// Only `Denied` and `Retired` are terminal: a `Granted` ticket still owns
    /// its residency reservation and a `Finalized` ticket still owns an active
    /// lease. A live lease or non-retired buffer also keeps the record.
    fn ticket_reclaimable(&self, ticket: &ResidencyTicket) -> bool {
        if !matches!(
            ticket.state,
            ResidencyState::Denied | ResidencyState::Retired
        ) {
            return false;
        }
        let lease_referenced = self.leases.iter().flatten().any(|lease| {
            lease.request == ticket.request
                || (ticket.lease_generation != 0
                    && lease.lease_generation == ticket.lease_generation)
        });
        let buffer_referenced = self.buffers.iter().flatten().any(|buffer| {
            buffer.view.state != BufferState::Retired
                && buffer.view.lease_generation == ticket.lease_generation
        });
        !lease_referenced && !buffer_referenced
    }

    /// Slot for a fresh residency ticket: an unused slot first, otherwise the
    /// first terminal unreferenced record. Retain its id immediately
    /// before publishing the replacement and its charge.
    fn ticket_slot(&self) -> Option<usize> {
        self.tickets.iter().position(Option::is_none).or_else(|| {
            self.tickets.iter().position(|ticket| {
                ticket
                    .as_ref()
                    .is_some_and(|ticket| self.ticket_reclaimable(ticket))
            })
        })
    }

    fn lease_index(&self, lease_generation: u64) -> Option<usize> {
        self.leases
            .iter()
            .position(|lease| lease.is_some_and(|lease| lease.lease_generation == lease_generation))
    }

    fn buffer_index(&self, request: u64) -> Option<usize> {
        self.buffers
            .iter()
            .position(|buffer| buffer.is_some_and(|buffer| buffer.view.request == request))
    }

    /// Slot for a fresh AI-buffer record: an unused slot first, otherwise
    /// recycle the first terminal `Retired` record. Live `Prepared` and
    /// retained `HoldUnknown` records are never reused. A recycled slot keeps
    /// its new record's identity, so every old `BufferView` still fails the
    /// identity check (`Stale`).
    fn buffer_slot(&self) -> Option<usize> {
        self.buffers.iter().position(Option::is_none).or_else(|| {
            self.buffers.iter().position(|buffer| {
                buffer.is_some_and(|buffer| buffer.view.state == BufferState::Retired)
            })
        })
    }

    /// Register a CPU domain. Its capability is implicitly `Supported`.
    pub fn register_cpu_domain(
        &mut self,
        id: u64,
        capacity_pages: usize,
    ) -> Result<(), ResidencyError> {
        self.register_domain(
            id,
            DomainKind::Cpu,
            DeviceCapability::Supported,
            capacity_pages,
        )
    }

    /// Register a device domain with an explicit three-valued capability fact.
    pub fn register_device_domain(
        &mut self,
        id: u64,
        capability: DeviceCapability,
        capacity_pages: usize,
    ) -> Result<(), ResidencyError> {
        self.register_domain(id, DomainKind::Device, capability, capacity_pages)
    }

    fn register_domain(
        &mut self,
        id: u64,
        kind: DomainKind,
        capability: DeviceCapability,
        capacity_pages: usize,
    ) -> Result<(), ResidencyError> {
        if id == 0 || capacity_pages == 0 {
            return Err(ResidencyError::Invalid);
        }
        if self.domain_index(id).is_some() {
            return Err(ResidencyError::Exists);
        }
        let slot = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(ResidencyError::Capacity)?;
        self.domains[slot] = Some(DomainRecord {
            id,
            kind,
            capability,
            capacity_pages,
            residency_pages: 0,
            ai_buffer_pages: 0,
        });
        Ok(())
    }

    pub fn domain_usage(&self, id: u64) -> Option<DomainUsage> {
        self.domain_index(id).and_then(|index| {
            self.domains[index].map(|domain| DomainUsage {
                residency_pages: domain.residency_pages,
                ai_buffer_pages: domain.ai_buffer_pages,
            })
        })
    }

    pub fn domain_capacity(&self, id: u64) -> Option<usize> {
        self.domain_index(id)
            .and_then(|index| self.domains[index])
            .map(|domain| domain.capacity_pages)
    }

    /// Register the first version for a new KV key. The supplied generation is
    /// the identity of that first publication.
    pub fn register_version(&mut self, version: KVVersion) -> Result<(), ResidencyError> {
        validate_version(&version)?;
        if self.key_index(version.key).is_some() {
            return Err(ResidencyError::Exists);
        }
        if self.version_index(&version).is_some() {
            return Err(ResidencyError::Exists);
        }
        let key_slot = self
            .keys
            .iter()
            .position(Option::is_none)
            .ok_or(ResidencyError::Capacity)?;
        let version_slot = self
            .versions
            .iter()
            .position(Option::is_none)
            .ok_or(ResidencyError::Capacity)?;
        self.versions[version_slot] = Some(VersionRecord {
            kv: version,
            state: VersionState::Current,
            leases: 0,
            writers: 0,
            map_generation: 0,
            private_cpu: None,
        });
        self.keys[key_slot] = Some(KeyRecord {
            key: version.key,
            owner: version.principal,
            generation: version.generation,
            current: version_slot,
        });
        Ok(())
    }

    /// Publish the next generation for an existing key. The previous
    /// generation becomes `Retiring` while it has live lease readers and
    /// `Retired` when none remain. Still-`Granted` tickets for the superseded
    /// generation are retired and their reservation is refunded, so a later
    /// finalize is `Stale`. Wrapping the generation is `GenerationExhausted`.
    pub fn publish_version(
        &mut self,
        next: KVVersion,
        expected_generation: u64,
    ) -> Result<(), ResidencyError> {
        validate_version(&next)?;
        let key_index = self.key_index(next.key).ok_or(ResidencyError::NotFound)?;
        let key = self.keys[key_index].ok_or(ResidencyError::NotFound)?;
        let current = key.current;
        let current_version = self.versions[current].ok_or(ResidencyError::Stale)?;
        if expected_generation != key.generation
            || expected_generation != current_version.kv.generation
        {
            return Err(ResidencyError::Stale);
        }
        if next.principal != key.owner {
            return Err(ResidencyError::Auth);
        }
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(ResidencyError::GenerationExhausted)?;
        if next.generation != next_generation {
            return Err(ResidencyError::Stale);
        }
        if next.version <= current_version.kv.version {
            return Err(ResidencyError::Stale);
        }
        let version_slot = self
            .versions
            .iter()
            .position(Option::is_none)
            .ok_or(ResidencyError::Capacity)?;

        // Retire every unfinalized ticket for the superseded generation and
        // refund its reservation before changing the key pointer.
        for index in 0..MAX_TICKETS {
            let Some(mut ticket) = self.tickets[index] else {
                continue;
            };
            if ticket.version.generation == current_version.kv.generation
                && ticket.version.key == key.key
                && ticket.state == ResidencyState::Granted
            {
                ticket.state = ResidencyState::Retired;
                self.tickets[index] = Some(ticket);
                let pages = pages_for_bytes(ticket.bytes)?;
                let domain_index = self
                    .domain_index(ticket.target)
                    .ok_or(ResidencyError::NotFound)?;
                let domain = self.domains[domain_index]
                    .as_mut()
                    .ok_or(ResidencyError::NotFound)?;
                domain.residency_pages = domain
                    .residency_pages
                    .checked_sub(pages)
                    .ok_or(ResidencyError::Stale)?;
            }
        }

        let previous_state = if current_version.leases > 0 {
            VersionState::Retiring
        } else {
            VersionState::Retired
        };
        if let Some(previous) = self.versions[current].as_mut() {
            previous.state = previous_state;
        }
        self.versions[version_slot] = Some(VersionRecord {
            kv: next,
            state: VersionState::Current,
            leases: 0,
            writers: 0,
            map_generation: 0,
            private_cpu: None,
        });
        if let Some(record) = self.keys[key_index].as_mut() {
            record.generation = next_generation;
            record.current = version_slot;
        }
        Ok(())
    }

    /// `F03.MemoryDescribe`: an authorized view only. A different principal
    /// gets `Auth`; an unknown tuple is `NotFound`.
    pub fn memory_describe(
        &self,
        caller: u64,
        version: KVVersion,
    ) -> Result<MemoryDescription, ResidencyError> {
        let version_index = self
            .version_index(&version)
            .ok_or(ResidencyError::NotFound)?;
        let record = self.versions[version_index].ok_or(ResidencyError::NotFound)?;
        if caller != record.kv.principal {
            return Err(ResidencyError::Auth);
        }
        let mut resident_pages = record.private_cpu.map_or(0, |private| private.held);
        for ticket in self.tickets.iter().flatten() {
            if ticket.version == record.kv
                && matches!(
                    ticket.state,
                    ResidencyState::Granted | ResidencyState::Finalized
                )
            {
                resident_pages += pages_for_bytes(ticket.bytes)?;
            }
        }
        let visibility = match record.kv.mode {
            AccessMode::ReadOnly => Visibility::SharedReadOnly,
            AccessMode::ReadWrite => Visibility::Private,
        };
        Ok(MemoryDescription {
            version: record.kv,
            state: record.state,
            visibility,
            leases: record.leases,
            writers: record.writers,
            resident_pages,
            map_generation: record.map_generation,
        })
    }

    pub fn version_state(&self, version: &KVVersion) -> Option<VersionState> {
        self.version_index(version)
            .and_then(|index| self.versions[index])
            .map(|record| record.state)
    }

    pub fn ticket(&self, request: u64) -> Option<ResidencyTicket> {
        self.ticket_index(request)
            .and_then(|index| self.tickets[index])
    }

    pub fn lease(&self, lease_generation: u64) -> Option<AccessLease> {
        self.lease_index(lease_generation)
            .and_then(|index| self.leases[index])
    }

    pub fn buffer_view(&self, request: u64) -> Option<BufferView> {
        self.buffer_index(request)
            .and_then(|index| self.buffers[index])
            .map(|record| record.view)
    }

    pub fn ai_buffer_pages(&self) -> usize {
        self.ai_buffer_pages
    }

    /// `F03.ResidencyRequest` in the pure model. See the module docs: a
    /// policy refusal is a recorded `Denied` ticket, while malformed, stale,
    /// unauthorized, conflicting or table-full inputs are errors. A new
    /// request takes an unused ticket slot first; when none is free it recycles
    /// the first terminal unreferenced ticket record.
    pub fn residency_request(
        &mut self,
        request: ResidencyRequest,
    ) -> Result<ResidencyTicket, ResidencyError> {
        if request.request == 0 || request.principal == 0 {
            return Err(ResidencyError::Invalid);
        }
        validate_version(&request.version)?;
        if request.bytes != request.version.length {
            return Err(ResidencyError::Invalid);
        }
        if let Some(index) = self.ticket_index(request.request) {
            let ticket = self.tickets[index].ok_or(ResidencyError::Invalid)?;
            return if ticket.matches_request(&request) {
                Ok(ticket)
            } else {
                Err(ResidencyError::Conflict)
            };
        }
        if self.retired_requests.contains(request.request) {
            return Err(ResidencyError::Stale);
        }
        let ticket_slot = self.ticket_slot().ok_or(ResidencyError::Capacity)?;
        let key_index = self
            .key_index(request.version.key)
            .ok_or(ResidencyError::NotFound)?;
        let key = self.keys[key_index].ok_or(ResidencyError::NotFound)?;
        if key.owner != request.principal {
            return Err(ResidencyError::Auth);
        }
        if request.expected_generation != key.generation
            || request.version.generation != key.generation
        {
            return Err(ResidencyError::Stale);
        }
        let current = self.versions[key.current].ok_or(ResidencyError::Stale)?;
        if current.state != VersionState::Current || current.kv != request.version {
            return Err(ResidencyError::Stale);
        }
        if current.private_cpu.is_some() {
            return Err(ResidencyError::Busy);
        }
        let domain_index = self
            .domain_index(request.target)
            .ok_or(ResidencyError::NotFound)?;
        let domain = self.domains[domain_index].ok_or(ResidencyError::NotFound)?;
        let pages = pages_for_bytes(request.bytes)?;

        let denial = if request.mode == AccessMode::ReadWrite
            && request.version.mode == AccessMode::ReadOnly
        {
            Some(ResidencyDenial::ModeNotAllowed)
        } else if domain.kind == DomainKind::Device
            && domain.capability == DeviceCapability::Unknown
        {
            Some(ResidencyDenial::DeviceUnknown)
        } else if domain.kind == DomainKind::Device
            && domain.capability == DeviceCapability::Unsupported
        {
            Some(ResidencyDenial::DeviceUnsupported)
        } else if domain
            .residency_pages
            .checked_add(pages)
            .and_then(|used| used.checked_add(self.staging_pages(request.target)))
            .is_none_or(|used| used > domain.capacity_pages)
        {
            Some(ResidencyDenial::Capacity)
        } else {
            None
        };

        let mut ticket = ResidencyTicket {
            request: request.request,
            principal: request.principal,
            expected_generation: request.expected_generation,
            version: request.version,
            target: request.target,
            bytes: request.bytes,
            mode: request.mode,
            state: ResidencyState::Granted,
            denial,
            lease_generation: 0,
            finalize: None,
        };
        if let Some(old) = self.tickets[ticket_slot] {
            self.retired_requests.record(old.request)?;
        }
        if denial.is_some() {
            ticket.state = ResidencyState::Denied;
        } else {
            if let Some(record) = self.domains[domain_index].as_mut() {
                record.residency_pages += pages;
            }
        }
        self.tickets[ticket_slot] = Some(ticket);
        Ok(ticket)
    }

    /// `F03.ResidencyFinalize`: validates the exact version CAS and target
    /// proof, then mints exactly one lease. An exact retry returns the same
    /// lease; a different payload is `Conflict`. A retired ticket is `Stale`.
    pub fn residency_finalize(
        &mut self,
        request: u64,
        expected_version: KVVersion,
        proof: TargetProof,
    ) -> Result<ResidencyFinalizeOutcome, ResidencyError> {
        if self.retired_requests.contains(request) {
            return Err(ResidencyError::Stale);
        }
        let ticket_index = self.ticket_index(request).ok_or(ResidencyError::NotFound)?;
        let ticket = self.tickets[ticket_index].ok_or(ResidencyError::NotFound)?;
        match ticket.state {
            ResidencyState::Denied => return Err(ResidencyError::Conflict),
            ResidencyState::Retired => return Err(ResidencyError::Stale),
            ResidencyState::Finalized => {
                let record = ticket.finalize.ok_or(ResidencyError::Conflict)?;
                if record.expected_version == expected_version && record.proof == proof {
                    let lease = self
                        .lease(record.lease_generation)
                        .ok_or(ResidencyError::Stale)?;
                    return Ok(ResidencyFinalizeOutcome {
                        state: ResidencyState::Finalized,
                        lease,
                    });
                }
                return Err(ResidencyError::Conflict);
            }
            ResidencyState::Granted => {}
        }
        if expected_version != ticket.version {
            return Err(ResidencyError::Stale);
        }
        if !proof.verified || proof.version != ticket.version || proof.bytes != ticket.bytes {
            return Err(ResidencyError::Conflict);
        }
        let key_index = self
            .key_index(ticket.version.key)
            .ok_or(ResidencyError::Stale)?;
        let key = self.keys[key_index].ok_or(ResidencyError::Stale)?;
        let current = self.versions[key.current].ok_or(ResidencyError::Stale)?;
        if key.generation != ticket.version.generation
            || key.generation != ticket.expected_generation
            || current.kv != ticket.version
            || current.state != VersionState::Current
        {
            return Err(ResidencyError::Stale);
        }
        let version_index = self
            .version_index(&ticket.version)
            .ok_or(ResidencyError::Stale)?;
        let version = self.versions[version_index].ok_or(ResidencyError::Stale)?;
        if ticket.mode == AccessMode::ReadWrite {
            if version.leases != 0 {
                return Err(ResidencyError::Conflict);
            }
        } else if version.writers != 0 {
            return Err(ResidencyError::Conflict);
        }
        let lease_slot = self
            .leases
            .iter()
            .position(Option::is_none)
            .ok_or(ResidencyError::Capacity)?;
        let lease_generation = self
            .next_lease_generation
            .checked_add(1)
            .ok_or(ResidencyError::GenerationExhausted)?;
        let lease = AccessLease {
            lease_generation,
            request: ticket.request,
            principal: ticket.version.principal,
            key: ticket.version.key,
            version: ticket.version.version,
            generation: ticket.version.generation,
            length: ticket.version.length,
            mode: ticket.mode,
            target: ticket.target,
            state: LeaseState::Active,
        };
        self.next_lease_generation = lease_generation;
        self.leases[lease_slot] = Some(lease);
        if let Some(record) = self.versions[version_index].as_mut() {
            record.leases = record
                .leases
                .checked_add(1)
                .ok_or(ResidencyError::Capacity)?;
            if lease.mode == AccessMode::ReadWrite {
                record.writers = record
                    .writers
                    .checked_add(1)
                    .ok_or(ResidencyError::Capacity)?;
            }
        }
        let mut finalized = ticket;
        finalized.state = ResidencyState::Finalized;
        finalized.lease_generation = lease_generation;
        finalized.finalize = Some(FinalizeRecord {
            expected_version,
            proof,
            lease_generation,
        });
        self.tickets[ticket_index] = Some(finalized);
        Ok(ResidencyFinalizeOutcome {
            state: ResidencyState::Finalized,
            lease,
        })
    }

    /// A pure lease permission check: the exact active lease, the exact
    /// version identity, an in-range page-aligned span and the mode must all
    /// agree. It does not access data. A retired or superseded-generation
    /// write and any cross-version write are `Stale`.
    pub fn access_check(
        &self,
        lease_generation: u64,
        version: KVVersion,
        offset: u64,
        bytes: u64,
        kind: AccessKind,
    ) -> Result<(), ResidencyError> {
        let lease = self.lease(lease_generation).ok_or(ResidencyError::Stale)?;
        if lease.state != LeaseState::Active {
            return Err(ResidencyError::Stale);
        }
        // `lease.mode` is the granted access permission and may be stricter
        // than the version's mode (a read-only lease over a writable version),
        // so identity compares every field except the lease's access mode.
        if lease.principal != version.principal
            || lease.key != version.key
            || lease.version != version.version
            || lease.generation != version.generation
            || lease.length != version.length
        {
            return Err(ResidencyError::Stale);
        }
        if !offset.is_multiple_of(PAGE_BYTES) || bytes == 0 || !bytes.is_multiple_of(PAGE_BYTES) {
            return Err(ResidencyError::Invalid);
        }
        let end = offset.checked_add(bytes).ok_or(ResidencyError::Invalid)?;
        if end > lease.length {
            return Err(ResidencyError::Invalid);
        }
        let version_index = self
            .version_index_by_id(version.key, version.version, version.generation)
            .ok_or(ResidencyError::Stale)?;
        let record = self.versions[version_index].ok_or(ResidencyError::Stale)?;
        if record.kv != version {
            return Err(ResidencyError::Stale);
        }
        if record.state == VersionState::Retired {
            return Err(ResidencyError::Stale);
        }
        if self.buffers.iter().flatten().any(|buffer| {
            let view = buffer.view;
            view.lease_generation == lease_generation
                && view.state != BufferState::Retired
                && buffer.binding.is_some()
                && offset < view.offset + view.bytes
                && view.offset < end
                && (kind == AccessKind::Write || view.mode == AccessMode::ReadWrite)
        }) {
            return Err(ResidencyError::Busy);
        }
        if kind == AccessKind::Write {
            if lease.mode != AccessMode::ReadWrite || record.kv.mode != AccessMode::ReadWrite {
                return Err(ResidencyError::ReadOnly);
            }
            if record.state != VersionState::Current {
                return Err(ResidencyError::Stale);
            }
        }
        Ok(())
    }

    /// Release an active lease whose buffers are all retired. The ticket
    /// becomes `Retired`, the target residency charge is refunded, and a
    /// `Retiring` version becomes `Retired` at its last lease reader.
    pub fn access_lease_release(
        &mut self,
        lease_generation: u64,
    ) -> Result<ResidencyReleaseOutcome, ResidencyError> {
        if self.buffers.iter().flatten().any(|buffer| {
            buffer.view.lease_generation == lease_generation
                && buffer.view.state != BufferState::Retired
        }) {
            return Err(ResidencyError::Busy);
        }
        let lease_index = self
            .lease_index(lease_generation)
            .ok_or(ResidencyError::Stale)?;
        let (ticket_state, version_state) = self.release_lease_inner(lease_index)?;
        Ok(ResidencyReleaseOutcome {
            ticket_state,
            version_state,
        })
    }

    fn release_lease_inner(
        &mut self,
        lease_index: usize,
    ) -> Result<(ResidencyState, VersionState), ResidencyError> {
        let lease = self.leases[lease_index].ok_or(ResidencyError::Stale)?;
        if lease.state != LeaseState::Active {
            return Err(ResidencyError::Stale);
        }
        let ticket_index = self
            .ticket_index(lease.request)
            .ok_or(ResidencyError::Stale)?;
        let mut ticket = self.tickets[ticket_index].ok_or(ResidencyError::Stale)?;
        if ticket.state != ResidencyState::Finalized
            || ticket.lease_generation != lease.lease_generation
        {
            return Err(ResidencyError::Stale);
        }
        let pages = pages_for_bytes(ticket.bytes)?;
        let domain_index = self
            .domain_index(lease.target)
            .ok_or(ResidencyError::NotFound)?;
        let domain = self.domains[domain_index]
            .as_mut()
            .ok_or(ResidencyError::NotFound)?;
        domain.residency_pages = domain
            .residency_pages
            .checked_sub(pages)
            .ok_or(ResidencyError::Stale)?;
        let version_index = self
            .version_index_by_id(lease.key, lease.version, lease.generation)
            .ok_or(ResidencyError::Stale)?;
        let version = self.versions[version_index]
            .as_mut()
            .ok_or(ResidencyError::Stale)?;
        version.leases = version.leases.checked_sub(1).ok_or(ResidencyError::Stale)?;
        if lease.mode == AccessMode::ReadWrite {
            version.writers = version
                .writers
                .checked_sub(1)
                .ok_or(ResidencyError::Stale)?;
        }
        if version.state == VersionState::Retiring && version.leases == 0 {
            version.state = VersionState::Retired;
        }
        let version_state = version.state;
        ticket.state = ResidencyState::Retired;
        self.tickets[ticket_index] = Some(ticket);
        self.leases[lease_index] = None;
        Ok((ResidencyState::Retired, version_state))
    }

    /// `F03.AIBufferPrepare`: bounded separate AI-buffer view over an active
    /// lease, with an exact map-generation CAS and explicit device capability.
    /// Every rejection happens before any ledger or record is mutated. A new
    /// view uses an unused slot, else recycles the first `Retired` record.
    pub fn ai_buffer_prepare(
        &mut self,
        request: AiBufferPrepare,
    ) -> Result<BufferView, ResidencyError> {
        if request.request == 0 || request.layout == 0 {
            return Err(ResidencyError::Invalid);
        }
        if let Some(index) = self.buffer_index(request.request) {
            let record = self.buffers[index].ok_or(ResidencyError::Invalid)?;
            return if record.request == request {
                Ok(record.view)
            } else {
                Err(ResidencyError::Conflict)
            };
        }
        let lease_index = self
            .lease_index(request.lease_generation)
            .ok_or(ResidencyError::Stale)?;
        let lease = self.leases[lease_index].ok_or(ResidencyError::Stale)?;
        if lease.state != LeaseState::Active {
            return Err(ResidencyError::Stale);
        }
        if request.mode == AccessMode::ReadWrite && lease.mode != AccessMode::ReadWrite {
            return Err(ResidencyError::ReadOnly);
        }
        if !request.offset.is_multiple_of(PAGE_BYTES)
            || request.bytes == 0
            || !request.bytes.is_multiple_of(PAGE_BYTES)
        {
            return Err(ResidencyError::Invalid);
        }
        let end = request
            .offset
            .checked_add(request.bytes)
            .ok_or(ResidencyError::Invalid)?;
        if end > lease.length {
            return Err(ResidencyError::Invalid);
        }
        let pages =
            usize::try_from(request.bytes / PAGE_BYTES).map_err(|_| ResidencyError::Invalid)?;
        if pages > MAX_BUFFER_PAGES {
            return Err(ResidencyError::Capacity);
        }
        let version_index = self
            .version_index_by_id(lease.key, lease.version, lease.generation)
            .ok_or(ResidencyError::Stale)?;
        let version = self.versions[version_index].ok_or(ResidencyError::Stale)?;
        if version.state != VersionState::Current {
            return Err(ResidencyError::Stale);
        }
        if request.expected_map_generation != version.map_generation {
            return Err(ResidencyError::Stale);
        }
        let domain_index = self
            .domain_index(request.target)
            .ok_or(ResidencyError::NotFound)?;
        let domain = self.domains[domain_index].ok_or(ResidencyError::NotFound)?;
        if domain.kind == DomainKind::Device {
            match domain.capability {
                DeviceCapability::Supported => {}
                DeviceCapability::Unknown => return Err(ResidencyError::Unknown),
                DeviceCapability::Unsupported => return Err(ResidencyError::Unsupported),
            }
        }
        if self.buffers.iter().flatten().any(|buffer| {
            buffer.view.lease_generation == request.lease_generation
                && buffer.view.state != BufferState::Retired
        }) {
            return Err(ResidencyError::Conflict);
        }
        if self
            .ai_buffer_pages
            .checked_add(pages)
            .is_none_or(|used| used > MAX_AI_BUFFER_PAGES)
        {
            return Err(ResidencyError::Capacity);
        }
        if domain
            .ai_buffer_pages
            .checked_add(pages)
            .is_none_or(|used| used > domain.capacity_pages)
        {
            return Err(ResidencyError::Capacity);
        }
        let staged = lease.target != request.target;
        if staged
            && domain
                .residency_pages
                .checked_add(self.staging_pages(request.target))
                .and_then(|used| used.checked_add(pages))
                .is_none_or(|used| used > domain.capacity_pages)
        {
            return Err(ResidencyError::Capacity);
        }
        let map_generation = request
            .expected_map_generation
            .checked_add(1)
            .ok_or(ResidencyError::GenerationExhausted)?;
        let buffer_slot = self.buffer_slot().ok_or(ResidencyError::Capacity)?;
        let view = BufferView {
            request: request.request,
            lease_generation: request.lease_generation,
            map_generation,
            version: version.kv,
            layout: request.layout,
            offset: request.offset,
            bytes: request.bytes,
            pages,
            mode: request.mode,
            target: request.target,
            state: BufferState::Prepared,
        };
        if let Some(record) = self.domains[domain_index].as_mut() {
            record.ai_buffer_pages += pages;
        }
        self.ai_buffer_pages += pages;
        if let Some(record) = self.versions[version_index].as_mut() {
            record.map_generation = map_generation;
        }
        self.buffers[buffer_slot] = Some(BufferRecord {
            request,
            view,
            pins: 0,
            staged,
            abort_staging: false,
            binding: None,
        });
        Ok(view)
    }

    /// Take one pin on a prepared or held view. A retired view is `Stale`.
    pub fn ai_buffer_pin(&mut self, view: &BufferView) -> Result<u16, ResidencyError> {
        let index = self
            .buffer_index(view.request)
            .ok_or(ResidencyError::Stale)?;
        let record = self.buffers[index].as_mut().ok_or(ResidencyError::Stale)?;
        if !record.view.same_identity(view) {
            return Err(ResidencyError::Stale);
        }
        match record.view.state {
            BufferState::Retired => return Err(ResidencyError::Stale),
            BufferState::HoldUnknown => return Err(ResidencyError::Unknown),
            BufferState::Prepared => {}
        }
        if record.binding.is_some() {
            return Err(ResidencyError::Busy);
        }
        record.pins = record.pins.checked_add(1).ok_or(ResidencyError::Capacity)?;
        Ok(record.pins)
    }

    /// Release one pin held on the view.
    pub fn ai_buffer_unpin(&mut self, view: &BufferView) -> Result<u16, ResidencyError> {
        let index = self
            .buffer_index(view.request)
            .ok_or(ResidencyError::Stale)?;
        let record = self.buffers[index].as_mut().ok_or(ResidencyError::Stale)?;
        if !record.view.same_identity(view) || record.view.state == BufferState::Retired {
            return Err(ResidencyError::Stale);
        }
        if record.pins == 0 {
            return Err(ResidencyError::Invalid);
        }
        record.pins -= 1;
        Ok(record.pins)
    }

    /// `F03.AIBufferRetire`: a matching proof is mandatory. A pinned view is
    /// `Pinned`; an incomplete proof records `HoldUnknown` and releases
    /// nothing; a complete proof retires the view, frees its pages and
    /// releases its lease. All later uses of that view are `Stale`.
    pub fn ai_buffer_retire(
        &mut self,
        view: &BufferView,
        proof: BufferRetireProof,
    ) -> Result<BufferRetireOutcome, ResidencyError> {
        self.retire_buffer(view, BufferClose::Unbound, proof)
    }

    /// Only the submitted generation may settle an admitted view. The
    /// supplied evidence still comes from the trusted stop/visibility owner.
    pub fn ai_buffer_retire_bound(
        &mut self,
        view: &BufferView,
        access: BoundAccess,
        proof: BufferRetireProof,
    ) -> Result<BufferRetireOutcome, ResidencyError> {
        self.retire_buffer(view, BufferClose::Complete(access), proof)
    }

    /// Discard a failed cross-domain copy. Only its destination is released
    /// after stop. The original source lease stays charged and usable.
    pub fn ai_buffer_abort_staging(
        &mut self,
        view: &BufferView,
        access: BoundAccess,
        proof: BufferRetireProof,
    ) -> Result<BufferRetireOutcome, ResidencyError> {
        self.retire_buffer(view, BufferClose::AbortStaging(access), proof)
    }

    fn retire_buffer(
        &mut self,
        view: &BufferView,
        close: BufferClose,
        proof: BufferRetireProof,
    ) -> Result<BufferRetireOutcome, ResidencyError> {
        let index = self
            .buffer_index(view.request)
            .ok_or(ResidencyError::Stale)?;
        let record = self.buffers[index].ok_or(ResidencyError::Stale)?;
        if !record.view.same_identity(view) {
            return Err(ResidencyError::Stale);
        }
        if record.view.state == BufferState::Retired {
            return Err(ResidencyError::Stale);
        }
        match close {
            BufferClose::Unbound if record.binding.is_some() => return Err(ResidencyError::Busy),
            BufferClose::Complete(access)
            | BufferClose::AbortStaging(access)
            | BufferClose::HoldWrites(access)
                if record.binding != Some(access) =>
            {
                return Err(ResidencyError::Stale);
            }
            BufferClose::AbortStaging(_) if !record.staged => return Err(ResidencyError::Invalid),
            BufferClose::Complete(_) if record.abort_staging => {
                return Err(ResidencyError::Conflict);
            }
            _ => {}
        }
        if proof.map_generation != record.view.map_generation
            || proof.lease_generation != record.view.lease_generation
        {
            return Err(ResidencyError::Stale);
        }
        if record.pins > 0 {
            return Err(ResidencyError::Pinned);
        }
        if !proof.complete() || matches!(close, BufferClose::HoldWrites(_)) {
            if let Some(record) = self.buffers[index].as_mut() {
                record.view.state = BufferState::HoldUnknown;
                // A late stop must still discard the failed destination.
                record.abort_staging |= matches!(close, BufferClose::AbortStaging(_));
            }
            return Ok(BufferRetireOutcome {
                state: BufferState::HoldUnknown,
                retained: true,
                buffer_pages_released: 0,
            });
        }
        let lease_index = self
            .lease_index(view.lease_generation)
            .ok_or(ResidencyError::Stale)?;
        let lease = self.leases[lease_index].ok_or(ResidencyError::Stale)?;
        if lease.state != LeaseState::Active {
            return Err(ResidencyError::Stale);
        }
        let pages = record.view.pages;
        let domain_index = self
            .domain_index(record.view.target)
            .ok_or(ResidencyError::NotFound)?;
        if let Some(record) = self.buffers[index].as_mut() {
            record.view.state = BufferState::Retired;
        }
        if !matches!(close, BufferClose::AbortStaging(_)) {
            self.release_lease_inner(lease_index)?;
        }
        self.ai_buffer_pages = self
            .ai_buffer_pages
            .checked_sub(pages)
            .ok_or(ResidencyError::Stale)?;
        if let Some(domain) = self.domains[domain_index].as_mut() {
            domain.ai_buffer_pages = domain
                .ai_buffer_pages
                .checked_sub(pages)
                .ok_or(ResidencyError::Stale)?;
        }
        Ok(BufferRetireOutcome {
            state: BufferState::Retired,
            retained: false,
            buffer_pages_released: pages,
        })
    }
}
