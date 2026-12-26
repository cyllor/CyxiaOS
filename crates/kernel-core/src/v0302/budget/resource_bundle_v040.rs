//! Candidate-only minimal pure model for the F12 R7.10
//! `Delegate`, `BundlePrepare`, `BundleFinalize` and `PressureView` slices.
//!
//! This is a source-level candidate model. It is not called by any scheduler,
//! admission, accounting, syscall or platform path, and it promotes no formal
//! gate: the design remains Proposed and runtime evidence stays NOT_RUN. All
//! numbers are caller-supplied arithmetic vectors, not measured supply, real
//! grants or real authorization.
//!
//! Modelled, with checked `u64` arithmetic and fixed-size storage:
//!
//! * [`DelegateLedger`] derives child quota only inside the parent's remaining
//!   quota, same exact `(domain, ancestor)` scope, equal or shorter deadline,
//!   and a current parent generation. Replaying a delegate key with the same
//!   request is idempotent; a different digest/request for that key conflicts.
//!   Reparenting is not a transition (a child id can be allocated once), and
//!   advancing a generation makes older descendants stale without releasing
//!   their reserved quota.
//! * [`BundleLedger`] prepares one multi-dimensional request atomically:
//!   `C_book` capacity, the guaranteed service lower bound `C_W^lo` and a known
//!   supply quality must all pass before `P` is written. The whole vector is
//!   checked first, so a rejected bundle leaves no partial reservation.
//!   [`BundleLedger::bind_admission`] moves the full bundle `P -> A`, and
//!   [`BundleLedger::finalize`] settles per-dimension real usage with one
//!   revision compare-and-set.
//! * [`BundleLedger::pressure_view`] returns a read-only, fixed-size snapshot
//!   of `S`, `U`, `F_new`, `C_lo`, `C_book` and deficit for exactly the
//!   requested authorized scope. It has no path back to a mutable grant.
//!
//! Boundaries (still open slices): no F13 authorization or evidence/proof
//! verification, no actual clock or capacity source, no durable state, no
//! inter-task concurrency primitives, no real bundle/admission binding, and no
//! Q follow-up settlement. Scope checks are exact-match pairs; an ancestor
//! hierarchy is not derived. This model conservatively projects `U` as the
//! whole outstanding `P + A + Q`, and treats settled usage as permanently
//! consumed from both `C_book` and `C_W^lo`. It is therefore a minimal
//! conservation model, not the complete F12 multi-shard ledger.

/// Version of this pure candidate model.
pub const RESOURCE_BUNDLE_MODEL_VERSION: u16 = 1;

/// Number of independently accounted resource dimensions in this model.
pub const RESOURCE_DIMENSIONS: usize = 3;

/// Exact `(domain, ancestor)` scope of one model ledger.
///
/// A ledger covers one scope only. The real ancestor closure and its hierarchy
/// proof are outside this minimal model; callers must use a separate ledger for
/// each actual scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ResourceScope {
    pub domain: u64,
    pub ancestor: u64,
}

impl ResourceScope {
    pub const fn new(domain: u64, ancestor: u64) -> Self {
        Self { domain, ancestor }
    }

    pub const fn is_valid(self) -> bool {
        self.domain != 0
    }
}

/// Resource dimension. Each dimension has its own fixed unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    CpuNs,
    Pages,
    Queues,
}

impl ResourceKind {
    pub const ALL: [Self; RESOURCE_DIMENSIONS] = [Self::CpuNs, Self::Pages, Self::Queues];

    pub const fn unit(self) -> ResourceUnit {
        match self {
            Self::CpuNs => ResourceUnit::Nanoseconds,
            Self::Pages => ResourceUnit::Pages,
            Self::Queues => ResourceUnit::QueueSlots,
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::CpuNs => 0,
            Self::Pages => 1,
            Self::Queues => 2,
        }
    }
}

/// Unit of one resource dimension. Dimensions are never added across units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceUnit {
    Nanoseconds,
    Pages,
    QueueSlots,
}

/// A caller-supplied quantity that names both its dimension and its unit.
///
/// Converting a slice of quantities into a [`ResourceVector`] rejects a
/// mismatched unit before that quantity can enter a delegate or bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quantity {
    pub kind: ResourceKind,
    pub unit: ResourceUnit,
    pub amount: u64,
}

impl Quantity {
    pub const fn new(kind: ResourceKind, unit: ResourceUnit, amount: u64) -> Self {
        Self { kind, unit, amount }
    }
}

/// A fixed three-dimensional resource vector: CPU ns, pages and queue slots.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceVector {
    pub cpu_ns: u64,
    pub pages: u64,
    pub queues: u64,
}

impl ResourceVector {
    pub const ZERO: Self = Self {
        cpu_ns: 0,
        pages: 0,
        queues: 0,
    };

    pub const fn new(cpu_ns: u64, pages: u64, queues: u64) -> Self {
        Self {
            cpu_ns,
            pages,
            queues,
        }
    }

    pub const fn get(self, kind: ResourceKind) -> u64 {
        match kind {
            ResourceKind::CpuNs => self.cpu_ns,
            ResourceKind::Pages => self.pages,
            ResourceKind::Queues => self.queues,
        }
    }

    pub const fn is_zero(self) -> bool {
        self.cpu_ns == 0 && self.pages == 0 && self.queues == 0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, BundleError> {
        Ok(Self {
            cpu_ns: self
                .cpu_ns
                .checked_add(rhs.cpu_ns)
                .ok_or(BundleError::Overflow)?,
            pages: self
                .pages
                .checked_add(rhs.pages)
                .ok_or(BundleError::Overflow)?,
            queues: self
                .queues
                .checked_add(rhs.queues)
                .ok_or(BundleError::Overflow)?,
        })
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, BundleError> {
        Ok(Self {
            cpu_ns: self
                .cpu_ns
                .checked_sub(rhs.cpu_ns)
                .ok_or(BundleError::InvalidState)?,
            pages: self
                .pages
                .checked_sub(rhs.pages)
                .ok_or(BundleError::InvalidState)?,
            queues: self
                .queues
                .checked_sub(rhs.queues)
                .ok_or(BundleError::InvalidState)?,
        })
    }

    /// Component-wise `self <= limit`; no cross-unit or cross-dimension sum is
    /// ever formed.
    pub const fn fits_within(self, limit: Self) -> bool {
        self.cpu_ns <= limit.cpu_ns && self.pages <= limit.pages && self.queues <= limit.queues
    }

    /// Build one vector from explicit quantities, validating every unit and
    /// rejecting a duplicated dimension. Missing dimensions are explicit zero
    /// components of the returned vector, not a measurement claim.
    pub fn from_quantities(quantities: &[Quantity]) -> Result<Self, BundleError> {
        let mut vector = Self::ZERO;
        let mut seen = [false; RESOURCE_DIMENSIONS];
        for quantity in quantities {
            if quantity.unit != quantity.kind.unit() {
                return Err(BundleError::UnitMismatch);
            }
            let index = quantity.kind.index();
            if seen[index] {
                return Err(BundleError::Invalid);
            }
            seen[index] = true;
            match quantity.kind {
                ResourceKind::CpuNs => vector.cpu_ns = quantity.amount,
                ResourceKind::Pages => vector.pages = quantity.amount,
                ResourceKind::Queues => vector.queues = quantity.amount,
            }
        }
        Ok(vector)
    }
}

/// Why a pure model operation was refused. These are local model errors, not
/// syscall error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleError {
    /// Malformed identity, zero amount where a nonzero one is required, or
    /// another invalid request.
    Invalid,
    /// A requested transition is not legal in the current state.
    InvalidState,
    /// The lower supply bound was larger than the diagnostic upper bound.
    InvalidSupply,
    /// Checked arithmetic would have overflowed.
    Overflow,
    /// A fixed-size ledger has no free slot.
    Exhausted,
    /// The named root, account or bundle does not exist.
    NotFound,
    /// The request names another `(domain, ancestor)` scope.
    ScopeMismatch,
    /// A quantity names the wrong unit for its resource dimension.
    UnitMismatch,
    /// A pressure view was requested for a scope the caller is not authorized
    /// for (the model only checks exact scope equality).
    UnauthorizedScope,
    /// A generation or revision compare failed because it is not current.
    Stale,
    /// A deadline has passed.
    Expired,
    /// An idempotency key already names a different request.
    Conflict,
    /// A capacity or parent-quota bound would be exceeded.
    Capacity,
    /// `S + U + F_new > C_W^lo`.
    LowerBound,
    /// A settlement claims more usage than was reserved for that dimension.
    InsufficientReserved,
    /// Supply quality is [`SupplyQuality::Unknown`]; new commitments fail shut.
    UnknownQuality,
}

/// Quality of the window supply lower bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupplyQuality {
    /// The owner has supplied the guaranteed lower bound.
    Guaranteed,
    /// No proved lower bound is available; new preparation fails shut.
    Unknown,
}

/// The model's `C_W^lo` and diagnostic `C_W^hi` for one scope.
///
/// `diagnostic_upper` is carried for completeness and is never used as an
/// admission bound. `guaranteed_lower` is used only when quality is guaranteed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupplyWindow {
    pub guaranteed_lower: ResourceVector,
    pub diagnostic_upper: ResourceVector,
    pub quality: SupplyQuality,
}

impl SupplyWindow {
    pub const fn guaranteed(lower: ResourceVector, upper: ResourceVector) -> Self {
        Self {
            guaranteed_lower: lower,
            diagnostic_upper: upper,
            quality: SupplyQuality::Guaranteed,
        }
    }

    pub const fn unknown(lower: ResourceVector, upper: ResourceVector) -> Self {
        Self {
            guaranteed_lower: lower,
            diagnostic_upper: upper,
            quality: SupplyQuality::Unknown,
        }
    }

    pub fn validate(self) -> Result<(), BundleError> {
        if !self.guaranteed_lower.fits_within(self.diagnostic_upper) {
            return Err(BundleError::InvalidSupply);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Delegate
// ---------------------------------------------------------------------------

/// Root account seed for [`DelegateLedger::register_root`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateRoot {
    pub id: u64,
    pub generation: u64,
    pub expires_at: u64,
    pub quota: ResourceVector,
}

/// A delegate request. `key` is the idempotency key and `digest` is the
/// caller-supplied digest of this semantic request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateRequest {
    pub key: u64,
    pub digest: u64,
    pub scope: ResourceScope,
    pub parent: u64,
    pub child: u64,
    pub expected_parent_generation: u64,
    pub generation: u64,
    pub expires_at: u64,
    pub quota: ResourceVector,
}

/// Successful delegate result. The same value is returned for an idempotent
/// replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateOutcome {
    pub key: u64,
    pub parent: u64,
    pub child: u64,
    pub quota: ResourceVector,
}

/// Read-only copy of one delegate account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateAccountView {
    pub id: u64,
    pub parent: Option<u64>,
    pub parent_generation: Option<u64>,
    pub generation: u64,
    pub expires_at: u64,
    pub limit: ResourceVector,
    pub allocated: ResourceVector,
}

impl DelegateAccountView {
    pub fn available(self) -> Result<ResourceVector, BundleError> {
        self.limit.checked_sub(self.allocated)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DelegateAccount {
    id: u64,
    parent: Option<u64>,
    parent_generation: Option<u64>,
    generation: u64,
    expires_at: u64,
    limit: ResourceVector,
    allocated: ResourceVector,
}

impl DelegateAccount {
    const fn view(self) -> DelegateAccountView {
        DelegateAccountView {
            id: self.id,
            parent: self.parent,
            parent_generation: self.parent_generation,
            generation: self.generation,
            expires_at: self.expires_at,
            limit: self.limit,
            allocated: self.allocated,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DelegateReceipt {
    request: DelegateRequest,
    outcome: DelegateOutcome,
}

/// Bounded delegate tree for one exact `(domain, ancestor)` scope.
///
/// Quota is only ever moved from a parent's remaining quota to a new child.
/// There is no release, reclaim, reparent or quota expansion transition.
pub struct DelegateLedger<const ACCOUNTS: usize> {
    scope: ResourceScope,
    accounts: [Option<DelegateAccount>; ACCOUNTS],
    receipts: [Option<DelegateReceipt>; ACCOUNTS],
}

impl<const ACCOUNTS: usize> DelegateLedger<ACCOUNTS> {
    pub const fn new(scope: ResourceScope) -> Self {
        Self {
            scope,
            accounts: [None; ACCOUNTS],
            receipts: [None; ACCOUNTS],
        }
    }

    pub const fn scope(&self) -> ResourceScope {
        self.scope
    }

    /// Copy out one account, if present.
    pub fn account(&self, id: u64) -> Option<DelegateAccountView> {
        self.accounts
            .iter()
            .flatten()
            .find(|account| account.id == id)
            .copied()
            .map(DelegateAccount::view)
    }

    fn account_index(&self, id: u64) -> Option<usize> {
        self.accounts
            .iter()
            .position(|slot| slot.is_some_and(|account| account.id == id))
    }

    /// Register an externally supplied root quota in this ledger's scope. The
    /// caller remains responsible for tying this quota to real capacity.
    pub fn register_root(
        &mut self,
        now_ns: u64,
        root: DelegateRoot,
    ) -> Result<DelegateAccountView, BundleError> {
        if !self.scope.is_valid() || root.id == 0 || root.generation == 0 || root.quota.is_zero() {
            return Err(BundleError::Invalid);
        }
        if now_ns >= root.expires_at {
            return Err(BundleError::Expired);
        }
        if self.account_index(root.id).is_some() {
            return Err(BundleError::Conflict);
        }
        let slot = self
            .accounts
            .iter()
            .position(Option::is_none)
            .ok_or(BundleError::Exhausted)?;
        let account = DelegateAccount {
            id: root.id,
            parent: None,
            parent_generation: None,
            generation: root.generation,
            expires_at: root.expires_at,
            limit: root.quota,
            allocated: ResourceVector::ZERO,
        };
        self.accounts[slot] = Some(account);
        Ok(account.view())
    }

    /// Walk the exact parent chain and require every link to still be live:
    /// each account is unexpired and every child still matches its parent's
    /// current generation. A generation advance therefore makes older
    /// descendants stale without changing their reserved quota.
    fn check_chain(&self, account: u64, now_ns: u64) -> Result<(), BundleError> {
        let mut cursor = Some(account);
        for _ in 0..ACCOUNTS {
            let Some(id) = cursor else {
                return Ok(());
            };
            let current = self
                .accounts
                .iter()
                .flatten()
                .find(|candidate| candidate.id == id)
                .ok_or(BundleError::InvalidState)?;
            if now_ns >= current.expires_at {
                return Err(BundleError::Expired);
            }
            if let Some(parent_id) = current.parent {
                let parent = self
                    .accounts
                    .iter()
                    .flatten()
                    .find(|candidate| candidate.id == parent_id)
                    .ok_or(BundleError::InvalidState)?;
                if current.parent_generation != Some(parent.generation) {
                    return Err(BundleError::Stale);
                }
            }
            cursor = current.parent;
        }
        if cursor.is_none() {
            Ok(())
        } else {
            Err(BundleError::InvalidState)
        }
    }

    /// Delegate a shrunken child quota out of a live parent's remaining quota.
    ///
    /// A request key that already holds the exact same request returns the
    /// original outcome without reserving a second time. Any different
    /// request for the same key is a conflict. A child id can be created only
    /// once, so no request can reparent an existing child.
    pub fn delegate(
        &mut self,
        now_ns: u64,
        request: DelegateRequest,
    ) -> Result<DelegateOutcome, BundleError> {
        if request.key == 0
            || request.parent == 0
            || request.child == 0
            || request.generation == 0
            || request.parent == request.child
            || request.quota.is_zero()
        {
            return Err(BundleError::Invalid);
        }

        if let Some(receipt) = self
            .receipts
            .iter()
            .flatten()
            .find(|receipt| receipt.request.key == request.key)
        {
            if receipt.request == request {
                return Ok(receipt.outcome);
            }
            return Err(BundleError::Conflict);
        }

        if !self.scope.is_valid() || request.scope != self.scope {
            return Err(BundleError::ScopeMismatch);
        }

        let parent = self.account(request.parent).ok_or(BundleError::NotFound)?;
        if self.account(request.child).is_some() {
            return Err(BundleError::Conflict);
        }
        self.check_chain(request.parent, now_ns)?;
        if parent.generation != request.expected_parent_generation {
            return Err(BundleError::Stale);
        }
        if now_ns >= request.expires_at {
            return Err(BundleError::Expired);
        }
        if request.expires_at > parent.expires_at {
            return Err(BundleError::Invalid);
        }

        let available = parent.available()?;
        if !request.quota.fits_within(available) {
            return Err(BundleError::Capacity);
        }

        let receipt_slot = self
            .receipts
            .iter()
            .position(Option::is_none)
            .ok_or(BundleError::Exhausted)?;
        let account_slot = self
            .accounts
            .iter()
            .position(Option::is_none)
            .ok_or(BundleError::Exhausted)?;
        let parent_slot = self
            .account_index(request.parent)
            .ok_or(BundleError::NotFound)?;

        let mut parent_account = self.accounts[parent_slot].ok_or(BundleError::NotFound)?;
        let next_allocated = parent_account.allocated.checked_add(request.quota)?;
        parent_account.allocated = next_allocated;
        self.accounts[parent_slot] = Some(parent_account);

        let account = DelegateAccount {
            id: request.child,
            parent: Some(request.parent),
            parent_generation: Some(request.expected_parent_generation),
            generation: request.generation,
            expires_at: request.expires_at,
            limit: request.quota,
            allocated: ResourceVector::ZERO,
        };
        self.accounts[account_slot] = Some(account);

        let outcome = DelegateOutcome {
            key: request.key,
            parent: request.parent,
            child: request.child,
            quota: request.quota,
        };
        self.receipts[receipt_slot] = Some(DelegateReceipt { request, outcome });
        Ok(outcome)
    }

    /// Advance an account's generation. Existing descendants whose
    /// `parent_generation` still names the old generation become stale; their
    /// quota stays charged to the parent chain until a future real release
    /// transition exists.
    pub fn advance_generation(
        &mut self,
        account: u64,
        new_generation: u64,
    ) -> Result<DelegateAccountView, BundleError> {
        if new_generation == 0 {
            return Err(BundleError::Invalid);
        }
        let index = self.account_index(account).ok_or(BundleError::NotFound)?;
        let mut current = self.accounts[index].ok_or(BundleError::NotFound)?;
        if new_generation <= current.generation {
            return Err(BundleError::Stale);
        }
        current.generation = new_generation;
        self.accounts[index] = Some(current);
        Ok(current.view())
    }
}

// ---------------------------------------------------------------------------
// BundlePrepare / BundleFinalize
// ---------------------------------------------------------------------------

/// Lifecycle state of one prepared bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleState {
    /// `P`: prepared, not yet bound to an admission.
    Prepared,
    /// `A`: bound to one admission, not yet settled.
    Active,
    /// A finalize decision settled the bundle using its actual usage.
    Settled,
    /// A finalize cancel decision settled the bundle (or released its `P`).
    Cancelled,
    /// `Q`: the bundle was placed in pending custody by UNKNOWN.
    Quarantined,
}

impl BundleState {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Settled | Self::Cancelled | Self::Quarantined)
    }
}

/// Finalize decision for one bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeDecision {
    /// Settle actual usage: used stays consumed, unused returns to free.
    Complete,
    /// Cancel: prepared `P` is released; an active bundle settles actual usage
    /// and records a cancelled outcome.
    Cancel,
    /// Do not claim usage: all outstanding amount moves to `Q` and is retained.
    Unknown,
}

/// Bundle prepare request for one exact scope and ledger generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundlePrepareRequest {
    pub bundle: u64,
    pub digest: u64,
    pub scope: ResourceScope,
    pub generation: u64,
    pub expires_at: u64,
    pub resources: ResourceVector,
}

/// Idempotent prepare result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundlePrepareOutcome {
    pub bundle: u64,
    pub state: BundleState,
    pub revision: u64,
}

/// Finalize request. `expected_revision` is the single compare-and-set guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleFinalizeRequest {
    pub bundle: u64,
    pub finalize_key: u64,
    pub digest: u64,
    pub admission: Option<u64>,
    pub decision: FinalizeDecision,
    pub proof: u64,
    pub expected_revision: u64,
    pub usage: ResourceVector,
}

/// Finalize result. `pending_ref` is present for `Quarantined` (the model has
/// at most one bounded pending reference per bundle; this is the finalize key).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleFinalizeOutcome {
    pub state: BundleState,
    pub revision: u64,
    pub pending_ref: Option<u64>,
}

/// Read-only snapshot of one bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleSnapshot {
    pub state: BundleState,
    pub revision: u64,
    pub admission: Option<u64>,
    pub resources: ResourceVector,
    pub expires_at: u64,
}

/// Current aggregate accounting of one bundle ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleAccounting {
    pub scope: ResourceScope,
    pub capacity: ResourceVector,
    pub guaranteed_lower: ResourceVector,
    pub diagnostic_upper: ResourceVector,
    pub quality: SupplyQuality,
    /// `S`: settled actual consumption, permanently deducted in this model.
    pub consumed: ResourceVector,
    /// `P`: prepared, not yet admitted.
    pub promised: ResourceVector,
    /// `A`: admitted and not yet settled.
    pub active: ResourceVector,
    /// `Q`: pending custody (UNKNOWN).
    pub custody: ResourceVector,
}

impl BundleAccounting {
    /// The model's committed-not-consumed `U`: outstanding `P + A + Q`.
    pub fn outstanding(self) -> Result<ResourceVector, BundleError> {
        self.promised
            .checked_add(self.active)?
            .checked_add(self.custody)
    }

    /// `S + U`; adding `F_new` is the window lower-bound demand.
    pub fn committed(self) -> Result<ResourceVector, BundleError> {
        self.consumed.checked_add(self.outstanding()?)
    }

    /// `C_book - (S + U)`.
    pub fn free(self) -> Result<ResourceVector, BundleError> {
        self.capacity.checked_sub(self.committed()?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FinalizeReceipt {
    request: BundleFinalizeRequest,
    outcome: BundleFinalizeOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BundleRecord {
    request: BundlePrepareRequest,
    state: BundleState,
    revision: u64,
    admission: Option<u64>,
    finalize: Option<FinalizeReceipt>,
}

impl BundleRecord {
    const fn snapshot(self) -> BundleSnapshot {
        BundleSnapshot {
            state: self.state,
            revision: self.revision,
            admission: self.admission,
            resources: self.request.resources,
            expires_at: self.request.expires_at,
        }
    }
}

/// Bounded bundle ledger for one exact `(domain, ancestor)` scope and one
/// generation.
///
/// Both `C_book` capacity and `C_W^lo` lower bound are checked as
/// `S + U + F_new <= bound`, where this minimal model projects `U` as the whole
/// outstanding `P + A + Q` and treats settled `S` as permanently consumed. The
/// diagnostic upper bound never participates in a gate.
pub struct BundleLedger<const BUNDLES: usize> {
    scope: ResourceScope,
    generation: u64,
    capacity: ResourceVector,
    supply: SupplyWindow,
    consumed: ResourceVector,
    promised: ResourceVector,
    active: ResourceVector,
    custody: ResourceVector,
    bundles: [Option<BundleRecord>; BUNDLES],
}

impl<const BUNDLES: usize> BundleLedger<BUNDLES> {
    pub fn new(
        scope: ResourceScope,
        generation: u64,
        capacity: ResourceVector,
        supply: SupplyWindow,
    ) -> Result<Self, BundleError> {
        if !scope.is_valid() || generation == 0 {
            return Err(BundleError::Invalid);
        }
        supply.validate()?;
        Ok(Self {
            scope,
            generation,
            capacity,
            supply,
            consumed: ResourceVector::ZERO,
            promised: ResourceVector::ZERO,
            active: ResourceVector::ZERO,
            custody: ResourceVector::ZERO,
            bundles: [None; BUNDLES],
        })
    }

    pub const fn scope(&self) -> ResourceScope {
        self.scope
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn capacity(&self) -> ResourceVector {
        self.capacity
    }

    pub fn accounting(&self) -> BundleAccounting {
        BundleAccounting {
            scope: self.scope,
            capacity: self.capacity,
            guaranteed_lower: self.supply.guaranteed_lower,
            diagnostic_upper: self.supply.diagnostic_upper,
            quality: self.supply.quality,
            consumed: self.consumed,
            promised: self.promised,
            active: self.active,
            custody: self.custody,
        }
    }

    fn bundle_index(&self, bundle: u64) -> Option<usize> {
        self.bundles
            .iter()
            .position(|slot| slot.is_some_and(|record| record.request.bundle == bundle))
    }

    pub fn snapshot(&self, bundle: u64) -> Option<BundleSnapshot> {
        self.bundle_index(bundle)
            .and_then(|index| self.bundles[index])
            .map(BundleRecord::snapshot)
    }

    /// Atomically prepare one multi-dimensional bundle and reserve its `P`.
    ///
    /// Every dimension of both bounds is checked before any accounting field
    /// is written. The request is idempotent by `bundle` key: an exact repeat
    /// returns the existing state/revision without reserving again, while a
    /// different request for that key is a conflict.
    pub fn prepare(
        &mut self,
        now_ns: u64,
        request: BundlePrepareRequest,
    ) -> Result<BundlePrepareOutcome, BundleError> {
        if request.bundle == 0 || request.generation == 0 {
            return Err(BundleError::Invalid);
        }
        if request.scope != self.scope {
            return Err(BundleError::ScopeMismatch);
        }
        if let Some(index) = self.bundle_index(request.bundle) {
            let existing = self.bundles[index].ok_or(BundleError::NotFound)?;
            if existing.request == request {
                return Ok(BundlePrepareOutcome {
                    bundle: request.bundle,
                    state: existing.state,
                    revision: existing.revision,
                });
            }
            return Err(BundleError::Conflict);
        }
        if request.generation != self.generation {
            return Err(BundleError::Stale);
        }
        if now_ns >= request.expires_at {
            return Err(BundleError::Expired);
        }
        if request.resources.is_zero() {
            return Err(BundleError::Invalid);
        }
        if self.supply.quality == SupplyQuality::Unknown {
            return Err(BundleError::UnknownQuality);
        }

        let slot = self
            .bundles
            .iter()
            .position(Option::is_none)
            .ok_or(BundleError::Exhausted)?;
        let outstanding = self.accounting().outstanding()?;
        let next_committed = self
            .consumed
            .checked_add(outstanding)?
            .checked_add(request.resources)?;
        if !next_committed.fits_within(self.capacity) {
            return Err(BundleError::Capacity);
        }
        if !next_committed.fits_within(self.supply.guaranteed_lower) {
            return Err(BundleError::LowerBound);
        }
        let next_promised = self.promised.checked_add(request.resources)?;

        self.promised = next_promised;
        self.bundles[slot] = Some(BundleRecord {
            request,
            state: BundleState::Prepared,
            revision: 1,
            admission: None,
            finalize: None,
        });
        Ok(BundlePrepareOutcome {
            bundle: request.bundle,
            state: BundleState::Prepared,
            revision: 1,
        })
    }

    /// Bind one admission to the whole prepared bundle and move `P -> A`.
    ///
    /// Repeating the same admission is idempotent. A different admission for
    /// an already active bundle conflicts; terminal bundles reject admission.
    pub fn bind_admission(
        &mut self,
        bundle: u64,
        admission: u64,
        now_ns: u64,
    ) -> Result<BundleSnapshot, BundleError> {
        if bundle == 0 || admission == 0 {
            return Err(BundleError::Invalid);
        }
        let index = self.bundle_index(bundle).ok_or(BundleError::NotFound)?;
        let mut record = self.bundles[index].ok_or(BundleError::NotFound)?;

        if record.state == BundleState::Active && record.admission == Some(admission) {
            return Ok(record.snapshot());
        }
        if record.state != BundleState::Prepared {
            return Err(if record.state == BundleState::Active {
                BundleError::Conflict
            } else {
                BundleError::InvalidState
            });
        }
        if now_ns >= record.request.expires_at {
            return Err(BundleError::Expired);
        }
        if self
            .bundles
            .iter()
            .flatten()
            .any(|other| other.request.bundle != bundle && other.admission == Some(admission))
        {
            return Err(BundleError::Conflict);
        }

        let next_promised = self.promised.checked_sub(record.request.resources)?;
        let next_active = self.active.checked_add(record.request.resources)?;
        record.state = BundleState::Active;
        record.admission = Some(admission);
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or(BundleError::Overflow)?;

        self.promised = next_promised;
        self.active = next_active;
        self.bundles[index] = Some(record);
        Ok(record.snapshot())
    }

    /// Finalize one bundle with a single revision compare-and-set.
    ///
    /// `Complete` settles actual usage (`S += usage`, unused `A -> F`), and
    /// `Cancel` releases an unadmitted `P` or settles an active bundle's usage
    /// with a cancelled outcome. `Unknown` moves the full outstanding amount to
    /// `Q` and releases nothing. Any dimension over its reservation fails the
    /// whole request before any accounting field is written.
    pub fn finalize(
        &mut self,
        request: BundleFinalizeRequest,
    ) -> Result<BundleFinalizeOutcome, BundleError> {
        if request.bundle == 0 || request.finalize_key == 0 || request.proof == 0 {
            return Err(BundleError::Invalid);
        }
        let index = self
            .bundle_index(request.bundle)
            .ok_or(BundleError::NotFound)?;
        let mut record = self.bundles[index].ok_or(BundleError::NotFound)?;

        if let Some(receipt) = record.finalize {
            if receipt.request == request {
                return Ok(receipt.outcome);
            }
            return Err(BundleError::Conflict);
        }
        if request.expected_revision != record.revision {
            return Err(BundleError::Stale);
        }

        match record.state {
            BundleState::Prepared => {
                if request.admission.is_some() {
                    return Err(BundleError::Conflict);
                }
                if request.decision == FinalizeDecision::Complete {
                    return Err(BundleError::InvalidState);
                }
                if !request.usage.is_zero() {
                    return Err(BundleError::Invalid);
                }
            }
            BundleState::Active => {
                if record.admission != request.admission {
                    return Err(BundleError::Conflict);
                }
            }
            _ => return Err(BundleError::InvalidState),
        }

        if !request.usage.fits_within(record.request.resources) {
            return Err(BundleError::InsufficientReserved);
        }
        if request.decision == FinalizeDecision::Unknown && !request.usage.is_zero() {
            return Err(BundleError::Invalid);
        }

        let allocated = record.request.resources;
        let mut next_promised = self.promised;
        let mut next_active = self.active;
        let mut next_custody = self.custody;
        let mut next_consumed = self.consumed;
        let mut pending_ref = None;
        let state;
        match request.decision {
            FinalizeDecision::Complete => {
                next_active = self.active.checked_sub(allocated)?;
                next_consumed = self.consumed.checked_add(request.usage)?;
                state = BundleState::Settled;
            }
            FinalizeDecision::Cancel => match record.state {
                BundleState::Prepared => {
                    next_promised = self.promised.checked_sub(allocated)?;
                    state = BundleState::Cancelled;
                }
                BundleState::Active => {
                    next_active = self.active.checked_sub(allocated)?;
                    next_consumed = self.consumed.checked_add(request.usage)?;
                    state = BundleState::Cancelled;
                }
                _ => return Err(BundleError::InvalidState),
            },
            FinalizeDecision::Unknown => {
                next_custody = self.custody.checked_add(allocated)?;
                match record.state {
                    BundleState::Prepared => {
                        next_promised = self.promised.checked_sub(allocated)?;
                    }
                    BundleState::Active => {
                        next_active = self.active.checked_sub(allocated)?;
                    }
                    _ => return Err(BundleError::InvalidState),
                }
                state = BundleState::Quarantined;
                pending_ref = Some(request.finalize_key);
            }
        }

        let outcome = BundleFinalizeOutcome {
            state,
            revision: record
                .revision
                .checked_add(1)
                .ok_or(BundleError::Overflow)?,
            pending_ref,
        };
        record.state = state;
        record.revision = outcome.revision;
        record.finalize = Some(FinalizeReceipt { request, outcome });

        self.promised = next_promised;
        self.active = next_active;
        self.custody = next_custody;
        self.consumed = next_consumed;
        self.bundles[index] = Some(record);
        Ok(outcome)
    }

    /// Read-only, fixed-size pressure projection for exactly one authorized
    /// scope.
    ///
    /// `S` is [`BundleAccounting::consumed`]. This minimal model projects `U`
    /// as the whole outstanding `P + A + Q`; `F_new` is the supplied probe,
    /// never a reservation. `demand` is `S + U + F_new`. `lower_bound_ok` is
    /// only `Some` for guaranteed supply quality, and an overflow produces
    /// `None` rather than a numeric zero. `capacity_ok` uses `C_book`; the
    /// diagnostic upper bound is never consulted.
    pub fn pressure_view(
        &self,
        authorized_scope: ResourceScope,
        new_commit: ResourceVector,
    ) -> Result<PressureView, BundleError> {
        if authorized_scope != self.scope {
            return Err(BundleError::UnauthorizedScope);
        }
        let outstanding = self.accounting().outstanding()?;
        let rows = ResourceKind::ALL.map(|kind| {
            let consumed = self.consumed.get(kind);
            let unconsumed = outstanding.get(kind);
            let new_commit = new_commit.get(kind);
            let guaranteed_lower = self.supply.guaranteed_lower.get(kind);
            let capacity = self.capacity.get(kind);
            let demand = consumed
                .checked_add(unconsumed)
                .and_then(|value| value.checked_add(new_commit));
            let demand_without_new = consumed.checked_add(unconsumed);
            let deficit = demand_without_new.map(|value| value.saturating_sub(guaranteed_lower));
            let lower_bound_ok = if self.supply.quality == SupplyQuality::Guaranteed {
                demand.map(|value| value <= guaranteed_lower)
            } else {
                None
            };
            PressureRow {
                kind,
                unit: kind.unit(),
                consumed,
                unconsumed,
                new_commit,
                guaranteed_lower,
                capacity,
                demand,
                deficit,
                lower_bound_ok,
                capacity_ok: demand.map(|value| value <= capacity),
            }
        });
        Ok(PressureView {
            scope: self.scope,
            generation: self.generation,
            quality: self.supply.quality,
            rows,
        })
    }
}

// ---------------------------------------------------------------------------
// PressureView
// ---------------------------------------------------------------------------

/// One read-only resource row of a [`PressureView`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PressureRow {
    pub kind: ResourceKind,
    pub unit: ResourceUnit,
    /// `S`: settled actual consumption.
    pub consumed: u64,
    /// `U`: this minimal model's conservative outstanding `P + A + Q`.
    pub unconsumed: u64,
    /// The supplied `F_new` probe; never a reservation.
    pub new_commit: u64,
    /// `C_W^lo` for this dimension.
    pub guaranteed_lower: u64,
    /// `C_book` for this dimension.
    pub capacity: u64,
    /// `S + U + F_new`; `None` means arithmetic overflow, not zero.
    pub demand: Option<u64>,
    /// `max(0, S + U - C_W^lo)`; `None` means arithmetic overflow.
    pub deficit: Option<u64>,
    /// `None` for unknown supply quality (or an overflowing demand).
    pub lower_bound_ok: Option<bool>,
    /// `None` only when demand overflowed.
    pub capacity_ok: Option<bool>,
}

/// Read-only bounded snapshot returned by [`BundleLedger::pressure_view`].
///
/// Fields are private and the value owns no reference to the ledger, so a
/// caller cannot mutate or grant through it. It is a copyable projection, not
/// an admission ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PressureView {
    scope: ResourceScope,
    generation: u64,
    quality: SupplyQuality,
    rows: [PressureRow; RESOURCE_DIMENSIONS],
}

impl PressureView {
    pub const fn scope(&self) -> ResourceScope {
        self.scope
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn quality(&self) -> SupplyQuality {
        self.quality
    }

    pub const fn rows(&self) -> [PressureRow; RESOURCE_DIMENSIONS] {
        self.rows
    }

    pub fn row(&self, kind: ResourceKind) -> Option<PressureRow> {
        self.rows.iter().find(|row| row.kind == kind).copied()
    }
}
