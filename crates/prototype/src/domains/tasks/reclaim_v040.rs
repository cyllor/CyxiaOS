//! Candidate-only F03 pure model for the R7.10 `F03.ReclaimRequest`
//! interface family (R2-ICD-013).
//!
//! This is an **unlinked host-side model**. It does not call, replace or model
//! a real allocator, page table, TLB/cache invalidation, backing store,
//! physical page zeroing, F08 DMA stop, F12 ledger or F13 authorization. No
//! production path calls it and it adds no syscall, ABI, wire schema or gate
//! result. R7.10 remains Proposed and every formal gate remains NOT_RUN.
//!
//! Design anchors: `docs/design/v0.4/r7.10/modules/F03_Memory_KV.md`
//! "F03-D4 带宽及内存压力" (pressure-order and no-reclaim classes) and
//! "共享 backing 的访问租约及写权交接" (lease/pin retain); the interface
//! contract is `interface_catalog.csv` R2-ICD-013 and its
//! `interface_cases.csv` R2-ICD-013-N/E/C rows. This file does not edit or
//! promote any design document.
//!
//! # Modelled invariants
//!
//! * A `PressureDomainRef` is a compare-and-swap: a new request must name the
//!   domain's current `generation`. A request accepted after a release
//!   advances that generation, so an old domain reference is `Stale`; the
//!   stored outcome of the old request remains queryable. An exact replay of
//!   the same request id is checked before the generation CAS and returns
//!   the identical outcome (same proof, no second release).
//! * Request identity is the caller-supplied `request_id`. A same-id retry
//!   with a byte-for-byte identical request is idempotent; a same-id request
//!   with any other field is `Conflict`. Request records are bounded.
//! * `categories` is an allow-list. Only `Rebuildable` and `Checkpointed`
//!   pages can ever be reclaimed. `Required` and `Unknown` categories, an
//!   untrusted checkpoint, `pinned`, a live access lease, `must_keep`, and any
//!   stop proof other than non-zero `Stopped` evidence are retained.
//!   `Unknown` never becomes reclaimable.
//! * Selection is deterministic: Rebuildable pages first, then Checkpointed
//!   pages (matching the design order), each ascending page id. A page is
//!   released only when its bytes fit the remaining byte limit; otherwise it
//!   is retained and later smaller pages may still fit. `released_bytes` can
//!   therefore never exceed `byte_limit`.
//! * The returned `retained_refs` list is fixed-capacity. If the retained
//!   facts do not fit the bounded list the whole request returns `Capacity`
//!   before any mutation. Request-table and proof-generation exhaustion are
//!   likewise checked before mutation. Rejected requests never partially
//!   release a page.
//! * A released page becomes `Released`; no later request selects it and its
//!   `released_by` request id is never overwritten. A page is released at
//!   most once. A request releasing nothing is a normal zero-byte outcome
//!   carrying its proof and retained facts.
//! * The proof carries a strictly monotonic non-zero id, the complete
//!   request value (domain reference, categories and byte limit) and the
//!   exact released byte count, so it is bound to the request that minted it.
//!
//! # Not modelled (remaining gaps)
//!
//! All inputs are caller assertions: the model cannot verify that a stop
//! really happened, that a checkpoint backup is trustworthy, or that a page
//! is really rebuildable. No real allocator, page table, TLB/cache shootdown,
//! page zeroing or physical release happens; no F10 watermark policy, F12
//! ledger, F13 right, F08 device stop/DMA fact, F05/F06 cold tier or real
//! access-lease record exists (`active_leases` is only a caller fact count).
//! There is no clock, deadline, retry backoff, low/high watermark hysteresis,
//! background/async progress or concurrency protocol (call surfaces are
//! sequential; lock order and memory order are unbound). The interface
//! outcomes DENIED / UNSUPPORTED / DEADLINE / PENDING / UNKNOWN are not
//! synthesized here; blocked facts are reported through `retained_refs` and
//! a real owner must decide deadline/pending/unknown policy.

/// Version of this source-level candidate model (not an ABI/wire schema).
pub const RECLAIM_MODEL_VERSION: u16 = 1;

/// Host-model fixed storage bounds. These are local candidate storage limits,
/// not frozen design or deployment values.
pub const MAX_RECLAIM_DOMAINS: usize = 4;
pub const MAX_RECLAIM_PAGES: usize = 8;
pub const MAX_RECLAIM_REQUESTS: usize = 4;
/// Maximum number of retained facts one outcome can carry.
pub const MAX_RETAINED_REFS: usize = 4;

/// Generation-bearing pressure-domain reference. `generation` is a
/// compare-and-swap token for the current domain state and is bumped by a
/// request that actually releases at least one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureDomainRef {
    pub id: u64,
    pub generation: u64,
}

/// Generation-bearing identity of one page record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRef {
    pub id: u64,
    pub generation: u64,
}

/// Working-set classification from the F03/F03-D4 design. Only the first two
/// variants can ever satisfy a reclaim selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimCategory {
    /// Rebuildable cold cache or other provably reconstructible content.
    Rebuildable,
    /// Idle content with a trusted backup/checkpoint.
    Checkpointed,
    /// The `PINNED_OR_REQUIRED` class: never reclaimable by heat.
    Required,
    /// Classification is unknown: conservatively retained.
    Unknown,
}

impl ReclaimCategory {
    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// Bounded set of requested categories, stored as a `u8` bit mask. This is
/// the `BoundedSet<Enum>` input of the contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReclaimCategorySet {
    bits: u8,
}

impl ReclaimCategorySet {
    pub const EMPTY: Self = Self { bits: 0 };

    pub const fn new() -> Self {
        Self::EMPTY
    }

    pub const fn from_category(category: ReclaimCategory) -> Self {
        let mut set = Self::EMPTY;
        set.insert(category);
        set
    }

    pub const fn insert(&mut self, category: ReclaimCategory) {
        self.bits |= category.bit();
    }

    pub const fn contains(self, category: ReclaimCategory) -> bool {
        self.bits & category.bit() != 0
    }

    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    pub const fn len(self) -> usize {
        self.bits.count_ones() as usize
    }

    pub const fn union(self, other: Self) -> Self {
        Self {
            bits: self.bits | other.bits,
        }
    }
}

/// Caller-supplied stop fact for one page. `Stopped { evidence: 0 }` is not
/// a proof; the model cannot verify the hardware/device fact itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopProof {
    Stopped { evidence: u64 },
    NotStopped,
    Unknown,
}

impl StopProof {
    pub const fn proven(self) -> bool {
        match self {
            Self::Stopped { evidence } => evidence != 0,
            Self::NotStopped | Self::Unknown => false,
        }
    }
}

/// Setup record for one page. Protection facts are caller assertions; the
/// real F03/F08 owner would have to supply and authenticate them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimPage {
    pub page: PageRef,
    pub domain: u64,
    pub bytes: u64,
    pub category: ReclaimCategory,
    pub pinned: bool,
    pub active_leases: u16,
    pub must_keep: bool,
    pub stop_proof: StopProof,
    pub trusted_backup: bool,
}

/// Lifecycle state of one page record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    Resident,
    Released,
}

/// `F03.ReclaimRequest` input for this pure model.
///
/// `request_id` is the caller's idempotency key; it is part of the request
/// value but not part of the logical interface signature. `byte_limit` is a
/// hard inclusive upper bound on `released_bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimRequest {
    pub request_id: u64,
    pub pressure_domain: PressureDomainRef,
    pub categories: ReclaimCategorySet,
    pub byte_limit: u64,
}

/// Result of one accepted request. `proof` is bound to the complete request
/// (including the domain generation and byte limit) and its released bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimProof {
    pub id: u64,
    pub request: ReclaimRequest,
    pub released_bytes: u64,
}

/// Bounded list of retained page references. Insertion order is the model's
/// deterministic selection order: Rebuildable then Checkpointed, ascending
/// page id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedRefs {
    entries: [Option<PageRef>; MAX_RETAINED_REFS],
}

impl RetainedRefs {
    const fn empty() -> Self {
        Self {
            entries: [None; MAX_RETAINED_REFS],
        }
    }

    pub fn len(&self) -> usize {
        self.entries.iter().filter(|entry| entry.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<PageRef> {
        self.entries.get(index).copied().flatten()
    }

    pub fn iter(&self) -> impl Iterator<Item = PageRef> + '_ {
        self.entries.iter().flatten().copied()
    }

    pub fn contains(&self, page: PageRef) -> bool {
        self.entries.iter().flatten().any(|entry| *entry == page)
    }

    fn push(&mut self, page: PageRef) -> bool {
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(page);
                return true;
            }
        }
        false
    }
}

/// Complete response of `F03.ReclaimRequest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimOutcome {
    pub released_bytes: u64,
    pub retained_refs: RetainedRefs,
    pub proof: ReclaimProof,
}

/// Host-model refusal causes. These are not wire error numbers; the
/// interface-level DENIED/UNSUPPORTED/DEADLINE/PENDING/UNKNOWN outcomes need
/// an owner/clock this slice does not model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimError {
    /// Zero identity, zero byte limit or an empty category set.
    InvalidInput,
    /// The pressure-domain reference generation is no longer current.
    Stale,
    /// A request id is already bound to a different request, or a duplicate
    /// domain id / page id was registered.
    Conflict,
    /// A fixed table, the bounded retained list or a counter is exhausted.
    /// The check happens before any mutation.
    Capacity,
    /// The pressure domain named by the request is not registered.
    NotFound,
}

#[derive(Clone, Copy)]
struct DomainRecord {
    id: u64,
    generation: u64,
}

#[derive(Clone, Copy)]
struct PageRecord {
    page: PageRef,
    domain: u64,
    bytes: u64,
    category: ReclaimCategory,
    pinned: bool,
    active_leases: u16,
    must_keep: bool,
    stop_proof: StopProof,
    trusted_backup: bool,
    state: PageState,
    released_by: u64,
}

#[derive(Clone, Copy)]
struct RequestRecord {
    request: ReclaimRequest,
    outcome: ReclaimOutcome,
}

/// Bounded pure model of pressure-domain reclaim selection and idempotency.
/// It is caller-sequenced: there is no lock, atomic or memory-order claim.
pub struct ReclaimModel {
    domains: [Option<DomainRecord>; MAX_RECLAIM_DOMAINS],
    pages: [Option<PageRecord>; MAX_RECLAIM_PAGES],
    requests: [Option<RequestRecord>; MAX_RECLAIM_REQUESTS],
    next_proof: u64,
    total_released: u64,
}

impl Default for ReclaimModel {
    fn default() -> Self {
        Self::new()
    }
}

impl ReclaimModel {
    pub const fn new() -> Self {
        Self {
            domains: [None; MAX_RECLAIM_DOMAINS],
            pages: [None; MAX_RECLAIM_PAGES],
            requests: [None; MAX_RECLAIM_REQUESTS],
            next_proof: 0,
            total_released: 0,
        }
    }

    /// Register a pressure domain at generation 1. A duplicate id is
    /// `Conflict`; a full table is `Capacity` and changes nothing.
    pub fn register_domain(&mut self, id: u64) -> Result<PressureDomainRef, ReclaimError> {
        if id == 0 {
            return Err(ReclaimError::InvalidInput);
        }
        if self.domains.iter().flatten().any(|domain| domain.id == id) {
            return Err(ReclaimError::Conflict);
        }
        let slot = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(ReclaimError::Capacity)?;
        self.domains[slot] = Some(DomainRecord { id, generation: 1 });
        Ok(PressureDomainRef { id, generation: 1 })
    }

    /// Current reference (and generation) of a registered domain.
    pub fn domain_ref(&self, id: u64) -> Option<PressureDomainRef> {
        self.domains
            .iter()
            .flatten()
            .find(|domain| domain.id == id)
            .map(|domain| PressureDomainRef {
                id: domain.id,
                generation: domain.generation,
            })
    }

    /// Register one resident page record for a previously registered domain.
    /// This is setup only and does not advance the domain generation.
    pub fn register_page(&mut self, page: ReclaimPage) -> Result<(), ReclaimError> {
        if page.page.id == 0 || page.page.generation == 0 || page.domain == 0 || page.bytes == 0 {
            return Err(ReclaimError::InvalidInput);
        }
        if self.domain_index(page.domain).is_none() {
            return Err(ReclaimError::NotFound);
        }
        if self
            .pages
            .iter()
            .flatten()
            .any(|record| record.page.id == page.page.id)
        {
            return Err(ReclaimError::Conflict);
        }
        let slot = self
            .pages
            .iter()
            .position(Option::is_none)
            .ok_or(ReclaimError::Capacity)?;
        self.pages[slot] = Some(PageRecord {
            page: page.page,
            domain: page.domain,
            bytes: page.bytes,
            category: page.category,
            pinned: page.pinned,
            active_leases: page.active_leases,
            must_keep: page.must_keep,
            stop_proof: page.stop_proof,
            trusted_backup: page.trusted_backup,
            state: PageState::Resident,
            released_by: 0,
        });
        Ok(())
    }

    /// Current state of an exact `PageRef`, or `None` for an unknown or
    /// wrong-generation reference.
    pub fn page_state(&self, page: PageRef) -> Option<PageState> {
        self.pages
            .iter()
            .flatten()
            .find(|record| record.page == page)
            .map(|record| record.state)
    }

    /// Request id that released this exact page, if it has been released.
    pub fn released_by(&self, page: PageRef) -> Option<u64> {
        self.pages
            .iter()
            .flatten()
            .find(|record| record.page == page && record.state == PageState::Released)
            .map(|record| record.released_by)
    }

    /// Stored outcome for a previously accepted request id. Old outcomes
    /// remain queryable after the domain generation advances.
    pub fn outcome(&self, request_id: u64) -> Option<ReclaimOutcome> {
        self.requests
            .iter()
            .flatten()
            .find(|record| record.request.request_id == request_id)
            .map(|record| record.outcome)
    }

    /// Sum of `released_bytes` over all accepted requests. A page is counted
    /// once because it is released at most once.
    pub fn total_released_bytes(&self) -> u64 {
        self.total_released
    }

    /// `F03.ReclaimRequest` for this pure model.
    ///
    /// An exact same-id replay returns the stored outcome before the domain
    /// generation check; a same-id retry with a different request is
    /// `Conflict`. A new request must name the current pressure-domain
    /// generation (`Stale` otherwise). Only requested `Rebuildable` and
    /// `Checkpointed` pages are candidates. Candidates are considered
    /// Rebuildable first and then Checkpointed, each ascending page id. A
    /// page is released only when all protection facts allow it and its
    /// bytes fit the remaining limit; all other candidates are retained.
    /// If the retained facts do not fit the bounded list, or the request
    /// table/counters are full, the request returns `Capacity` with no
    /// partial mutation.
    pub fn reclaim(&mut self, request: ReclaimRequest) -> Result<ReclaimOutcome, ReclaimError> {
        if request.request_id == 0
            || request.pressure_domain.id == 0
            || request.pressure_domain.generation == 0
            || request.byte_limit == 0
            || request.categories.is_empty()
        {
            return Err(ReclaimError::InvalidInput);
        }

        // Exact replay wins over the generation CAS: the stored result has
        // already happened and must not be released a second time. Any other
        // reuse of the request id is a conflict.
        if let Some(record) = self
            .requests
            .iter()
            .flatten()
            .find(|record| record.request.request_id == request.request_id)
        {
            return if record.request == request {
                Ok(record.outcome)
            } else {
                Err(ReclaimError::Conflict)
            };
        }

        let domain_index = self
            .domain_index(request.pressure_domain.id)
            .ok_or(ReclaimError::NotFound)?;
        let domain = self.domains[domain_index].ok_or(ReclaimError::NotFound)?;
        if domain.generation != request.pressure_domain.generation {
            return Err(ReclaimError::Stale);
        }
        let request_slot = self
            .requests
            .iter()
            .position(Option::is_none)
            .ok_or(ReclaimError::Capacity)?;

        // Deterministic candidate order: Rebuildable before Checkpointed,
        // then ascending page id. Released pages and pages outside the
        // request's category allow-list are out of scope, not retained.
        let mut order = [0usize; MAX_RECLAIM_PAGES];
        let mut order_len = 0usize;
        for (index, record) in self.pages.iter().enumerate() {
            let Some(page) = record else {
                continue;
            };
            if page.domain != request.pressure_domain.id
                || page.state != PageState::Resident
                || !request.categories.contains(page.category)
            {
                continue;
            }
            order[order_len] = index;
            order_len += 1;
        }
        order[..order_len].sort_unstable_by_key(|&index| {
            let page = self.pages[index];
            let rank = match page {
                Some(page) => match page.category {
                    ReclaimCategory::Rebuildable => 0u8,
                    ReclaimCategory::Checkpointed => 1u8,
                    ReclaimCategory::Required | ReclaimCategory::Unknown => 2u8,
                },
                None => u8::MAX,
            };
            (rank, page.map_or(u64::MAX, |page| page.page.id))
        });

        let mut remaining = request.byte_limit;
        let mut released_bytes = 0u64;
        let mut retained = RetainedRefs::empty();
        let mut to_release = [0usize; MAX_RECLAIM_PAGES];
        let mut to_release_len = 0usize;
        for &index in &order[..order_len] {
            let page = self.pages[index].ok_or(ReclaimError::NotFound)?;
            if reclaim_eligible(page) && page.bytes <= remaining {
                remaining -= page.bytes;
                released_bytes = released_bytes
                    .checked_add(page.bytes)
                    .ok_or(ReclaimError::Capacity)?;
                to_release[to_release_len] = index;
                to_release_len += 1;
            } else if !retained.push(page.page) {
                return Err(ReclaimError::Capacity);
            }
        }

        // Every fallible check happens before the first state change.
        let proof_id = self
            .next_proof
            .checked_add(1)
            .ok_or(ReclaimError::Capacity)?;
        let next_total = self
            .total_released
            .checked_add(released_bytes)
            .ok_or(ReclaimError::Capacity)?;
        let next_generation = if released_bytes == 0 {
            domain.generation
        } else {
            domain
                .generation
                .checked_add(1)
                .ok_or(ReclaimError::Capacity)?
        };
        let outcome = ReclaimOutcome {
            released_bytes,
            retained_refs: retained,
            proof: ReclaimProof {
                id: proof_id,
                request,
                released_bytes,
            },
        };

        // Commit the already-checked mutation. Every index came from this
        // array and no slot can disappear between the checks and this point,
        // so the commit has no fallible step after the first state change.
        for &index in &to_release[..to_release_len] {
            if let Some(page) = self.pages[index].as_mut() {
                page.state = PageState::Released;
                page.released_by = request.request_id;
            }
        }
        if released_bytes != 0 {
            if let Some(domain) = self.domains[domain_index].as_mut() {
                domain.generation = next_generation;
            }
            self.total_released = next_total;
        }
        self.next_proof = proof_id;
        self.requests[request_slot] = Some(RequestRecord { request, outcome });
        Ok(outcome)
    }

    fn domain_index(&self, id: u64) -> Option<usize> {
        self.domains
            .iter()
            .position(|domain| domain.is_some_and(|domain| domain.id == id))
    }
}

fn reclaim_eligible(page: PageRecord) -> bool {
    page.state == PageState::Resident
        && !page.pinned
        && page.active_leases == 0
        && !page.must_keep
        && page.stop_proof.proven()
        && match page.category {
            ReclaimCategory::Rebuildable => true,
            ReclaimCategory::Checkpointed => page.trusted_backup,
            ReclaimCategory::Required | ReclaimCategory::Unknown => false,
        }
}
