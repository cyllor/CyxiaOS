//! Candidate-only F12 shared physical-resource item identity model.
//!
//! This is a source-level candidate for the missing
//! `(resource_kind, instance, unit, item_key)` accounting identity and for the
//! "one physical backing is charged once" rule of the R7.9/R7.10 close-state
//! ledger. It is **not** the canonical F12 ledger: no scheduler,
//! [`super::resource_bundle_v040::BundleLedger`],
//! [`super::window_ledger::WindowLedger`], signed_business, admission or
//! syscall path calls it. It has no durable state, proof verification, real
//! clock/supply or release lifecycle. The design remains Proposed and runtime
//! evidence stays NOT_RUN.
//!
//! Modelled, with checked `u64` arithmetic and fixed-size storage:
//!
//! * [`ResourceItemKey`] is the full `(resource_kind, instance, unit,
//!   item_key)` identity. [`ResourceItemKey::validate`] requires the unit to
//!   match the kind and both `instance` and `item_key` to be non-zero.
//! * One [`SharedItemLedger`] names one exact `(domain, ancestor)` scope and
//!   one generation. A request from another scope is
//!   [`SharedItemError::ScopeMismatch`], one from another generation is
//!   [`SharedItemError::Stale`]; both leave accounting untouched.
//! * A charge belongs to the physical backing tuple
//!   `(resource_kind, instance, unit)`. The first item on that backing adds its
//!   amount once; another `item_key` (another owner or another logical item)
//!   on the same backing adds a reference but no amount.
//! * An exact replay of one item request is idempotent (same outcome, no
//!   mutation). Reusing `item_key` with a different key/owner/digest/amount,
//!   or a different digest/amount on an already charged backing, is a
//!   [`SharedItemError::Conflict`] with no partial write.
//!
//! Deduplication is deliberately ledger-local: two different ledgers (another
//! scope or another generation) each start with their own charges. This model
//! neither proves nor assumes a canonical global map across shards, and it
//! does not release a charge; both remain open F12 slices.

use super::resource_bundle_v040::{ResourceKind, ResourceScope, ResourceUnit, ResourceVector};

/// Version of this pure candidate model.
pub const SHARED_ITEM_MODEL_VERSION: u16 = 1;

/// Physical backing identity used for charge deduplication.
///
/// `instance` names the physical page/backing (or other resource instance) and
/// `unit` is fixed by `resource_kind`. No owner or logical item is part of this
/// tuple: every reference to the same backing shares the one charge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedBackingKey {
    pub resource_kind: ResourceKind,
    pub instance: u64,
    pub unit: ResourceUnit,
}

impl SharedBackingKey {
    pub const fn new(resource_kind: ResourceKind, instance: u64) -> Self {
        Self {
            resource_kind,
            instance,
            unit: resource_kind.unit(),
        }
    }

    pub fn validate(self) -> Result<(), SharedItemError> {
        if self.unit != self.resource_kind.unit() {
            return Err(SharedItemError::UnitMismatch);
        }
        if self.instance == 0 {
            return Err(SharedItemError::Invalid);
        }
        Ok(())
    }
}

/// Full ledger item identity `(resource_kind, instance, unit, item_key)`.
///
/// `item_key` is the ledger-wide idempotency key of one logical item: a retry
/// must reuse it, and it cannot be rebound to another backing or owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceItemKey {
    pub resource_kind: ResourceKind,
    pub instance: u64,
    pub unit: ResourceUnit,
    pub item_key: u64,
}

impl ResourceItemKey {
    pub const fn new(
        resource_kind: ResourceKind,
        instance: u64,
        unit: ResourceUnit,
        item_key: u64,
    ) -> Self {
        Self {
            resource_kind,
            instance,
            unit,
            item_key,
        }
    }

    pub fn validate(self) -> Result<(), SharedItemError> {
        self.backing().validate()?;
        if self.item_key == 0 {
            return Err(SharedItemError::Invalid);
        }
        Ok(())
    }

    /// Physical identity used for charge deduplication. `item_key` and the
    /// owner are deliberately absent: two owners that alias one backing share
    /// the same charge.
    pub const fn backing(self) -> SharedBackingKey {
        SharedBackingKey {
            resource_kind: self.resource_kind,
            instance: self.instance,
            unit: self.unit,
        }
    }
}

/// One caller-supplied reference to a shared item.
///
/// `owner` is the referencing owner identity inside this exact scope;
/// `digest` is the caller-supplied content digest of the backing. A digest or
/// amount mismatch on an already charged backing is refused rather than
/// silently treated as the same physical page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedItemRequest {
    pub key: ResourceItemKey,
    pub scope: ResourceScope,
    pub generation: u64,
    pub owner: u64,
    pub digest: u64,
    pub amount: u64,
}

/// Why a pure model operation was refused. These are local model errors, not
/// syscall error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedItemError {
    /// Zero instance/item/owner/digest/amount, or a malformed ledger identity.
    Invalid,
    /// The request unit is not the unit fixed by its resource kind.
    UnitMismatch,
    /// The request names another `(domain, ancestor)` scope.
    ScopeMismatch,
    /// The request names a generation that is not this ledger's generation.
    Stale,
    /// An existing item key or charged backing would be rebound to a
    /// different identity, owner, digest or amount.
    Conflict,
    /// The fixed-size ledger has no free item or backing slot.
    Exhausted,
    /// Checked charge/accounting arithmetic would have overflowed.
    Overflow,
}

/// The ledger total added by an idempotent [`SharedItemLedger::reference`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedItemOutcome {
    /// The logical item (ledger-wide idempotency key) this call addressed.
    pub item_key: u64,
    /// `true` only when this call added a new physical backing charge.
    pub newly_charged: bool,
    /// Amount this call added to the charge total (zero for replay or dedupe).
    pub charged_amount: u64,
    /// Ledger total for this item's resource kind after the call.
    pub total_charged: u64,
    /// Distinct logical items currently referencing this physical backing.
    pub backing_references: usize,
}

/// Read-only copy of one logical item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedItemView {
    pub key: ResourceItemKey,
    pub owner: u64,
    pub digest: u64,
    pub amount: u64,
}

/// Read-only copy of one physical backing charge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedBackingView {
    pub key: SharedBackingKey,
    pub digest: u64,
    pub amount: u64,
    /// Number of distinct logical item keys referencing this backing.
    pub references: usize,
}

/// Aggregate accounting for one exact scope and generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedItemAccounting {
    pub scope: ResourceScope,
    pub generation: u64,
    /// Sum of `amount` over distinct physical backing tuples only.
    pub charged: ResourceVector,
    pub item_count: usize,
    pub backing_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SharedItemRecord {
    key: ResourceItemKey,
    owner: u64,
    digest: u64,
    amount: u64,
}

impl SharedItemRecord {
    const fn view(self) -> SharedItemView {
        SharedItemView {
            key: self.key,
            owner: self.owner,
            digest: self.digest,
            amount: self.amount,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SharedBackingRecord {
    key: SharedBackingKey,
    digest: u64,
    amount: u64,
    references: usize,
}

impl SharedBackingRecord {
    const fn view(self) -> SharedBackingView {
        SharedBackingView {
            key: self.key,
            digest: self.digest,
            amount: self.amount,
            references: self.references,
        }
    }
}

/// Bounded shared-item ledger for one exact `(domain, ancestor)` scope and one
/// generation.
///
/// A physical backing tuple `(resource_kind, instance, unit)` is charged once.
/// Additional `item_key`s, including items owned by another owner in this
/// scope, add references to that same charge. Scope and generation are exact
/// match checks, so a charge in this ledger is never reused by another ledger.
pub struct SharedItemLedger<const ITEMS: usize> {
    scope: ResourceScope,
    generation: u64,
    charged: ResourceVector,
    items: [Option<SharedItemRecord>; ITEMS],
    backings: [Option<SharedBackingRecord>; ITEMS],
}

impl<const ITEMS: usize> SharedItemLedger<ITEMS> {
    pub fn new(scope: ResourceScope, generation: u64) -> Result<Self, SharedItemError> {
        if !scope.is_valid() || generation == 0 {
            return Err(SharedItemError::Invalid);
        }
        Ok(Self {
            scope,
            generation,
            charged: ResourceVector::ZERO,
            items: [None; ITEMS],
            backings: [None; ITEMS],
        })
    }

    pub const fn scope(&self) -> ResourceScope {
        self.scope
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn accounting(&self) -> SharedItemAccounting {
        SharedItemAccounting {
            scope: self.scope,
            generation: self.generation,
            charged: self.charged,
            item_count: self.items.iter().flatten().count(),
            backing_count: self.backings.iter().flatten().count(),
        }
    }

    fn item_index(&self, item_key: u64) -> Option<usize> {
        self.items
            .iter()
            .position(|slot| slot.is_some_and(|item| item.key.item_key == item_key))
    }

    fn backing_index(&self, key: SharedBackingKey) -> Option<usize> {
        self.backings
            .iter()
            .position(|slot| slot.is_some_and(|backing| backing.key == key))
    }

    /// Copy out one logical item, looked up by its ledger-wide `item_key`.
    pub fn item(&self, item_key: u64) -> Option<SharedItemView> {
        self.item_index(item_key)
            .and_then(|index| self.items[index])
            .map(SharedItemRecord::view)
    }

    /// Copy out one physical backing charge.
    pub fn backing(&self, key: SharedBackingKey) -> Option<SharedBackingView> {
        self.backing_index(key)
            .and_then(|index| self.backings[index])
            .map(SharedBackingRecord::view)
    }

    /// Reference one shared item, charging its physical backing at most once.
    ///
    /// An exact replay of an existing item returns the same snapshot without
    /// adding a reference or a charge. A new `item_key` for an already charged
    /// backing adds a reference and no charge; its digest and amount must match
    /// the backing. Every check happens before any field is written, so a
    /// refused request leaves the ledger unchanged.
    pub fn reference(
        &mut self,
        request: SharedItemRequest,
    ) -> Result<SharedItemOutcome, SharedItemError> {
        request.key.validate()?;
        if request.scope != self.scope {
            return Err(SharedItemError::ScopeMismatch);
        }
        if request.generation != self.generation {
            return Err(SharedItemError::Stale);
        }
        if request.owner == 0 || request.digest == 0 || request.amount == 0 {
            return Err(SharedItemError::Invalid);
        }

        if let Some(index) = self.item_index(request.key.item_key) {
            let item = self.items[index].ok_or(SharedItemError::Invalid)?;
            if item.key == request.key
                && item.owner == request.owner
                && item.digest == request.digest
                && item.amount == request.amount
            {
                let backing = self
                    .backing(request.key.backing())
                    .ok_or(SharedItemError::Invalid)?;
                return Ok(SharedItemOutcome {
                    item_key: request.key.item_key,
                    newly_charged: false,
                    charged_amount: 0,
                    total_charged: self.charged.get(request.key.resource_kind),
                    backing_references: backing.references,
                });
            }
            return Err(SharedItemError::Conflict);
        }

        let backing_key = request.key.backing();
        let backing_index = self.backing_index(backing_key);

        if let Some(index) = backing_index {
            let backing = self.backings[index].ok_or(SharedItemError::Invalid)?;
            if backing.digest != request.digest || backing.amount != request.amount {
                return Err(SharedItemError::Conflict);
            }
        }

        let item_slot = self
            .items
            .iter()
            .position(Option::is_none)
            .ok_or(SharedItemError::Exhausted)?;
        let item_record = SharedItemRecord {
            key: request.key,
            owner: request.owner,
            digest: request.digest,
            amount: request.amount,
        };

        if let Some(index) = backing_index {
            let mut backing = self.backings[index].ok_or(SharedItemError::Invalid)?;
            let references = backing
                .references
                .checked_add(1)
                .ok_or(SharedItemError::Overflow)?;
            backing.references = references;
            self.backings[index] = Some(backing);
            self.items[item_slot] = Some(item_record);
            return Ok(SharedItemOutcome {
                item_key: request.key.item_key,
                newly_charged: false,
                charged_amount: 0,
                total_charged: self.charged.get(request.key.resource_kind),
                backing_references: references,
            });
        }

        let backing_slot = self
            .backings
            .iter()
            .position(Option::is_none)
            .ok_or(SharedItemError::Exhausted)?;
        let next_charged = add_charge(self.charged, request.key.resource_kind, request.amount)?;
        self.charged = next_charged;
        self.backings[backing_slot] = Some(SharedBackingRecord {
            key: backing_key,
            digest: request.digest,
            amount: request.amount,
            references: 1,
        });
        self.items[item_slot] = Some(item_record);
        Ok(SharedItemOutcome {
            item_key: request.key.item_key,
            newly_charged: true,
            charged_amount: request.amount,
            total_charged: next_charged.get(request.key.resource_kind),
            backing_references: 1,
        })
    }
}

fn add_charge(
    current: ResourceVector,
    kind: ResourceKind,
    amount: u64,
) -> Result<ResourceVector, SharedItemError> {
    let mut next = current;
    match kind {
        ResourceKind::CpuNs => {
            next.cpu_ns = next
                .cpu_ns
                .checked_add(amount)
                .ok_or(SharedItemError::Overflow)?;
        }
        ResourceKind::Pages => {
            next.pages = next
                .pages
                .checked_add(amount)
                .ok_or(SharedItemError::Overflow)?;
        }
        ResourceKind::Queues => {
            next.queues = next
                .queues
                .checked_add(amount)
                .ok_or(SharedItemError::Overflow)?;
        }
    }
    Ok(next)
}
