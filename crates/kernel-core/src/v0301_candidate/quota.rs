//! F12 §7.5.1.1: local dual-dimensional accounting for one resource class.
//! Candidate only. A trusted root owner must pre-debit unique physical IDs and
//! subject allowance before initialization. Each (boot, CPU, resource) has one
//! registered instance. The real family, shard, object and completion-slot
//! gates must enclose use; this component does not establish any of them.
//! A token identifies a reserved existing request/credit slot, not an EL0 grant.
use super::capability::{Admission, VM_REGION};
use super::page_transfer::{
    Batch, Custody, FreePool, LocalPage, PoolIdentity, Receipt, State as TransferState,
};
use super::pages::FRAME_COUNT;
use crate::{
    control_plane::{Error, Identity},
    frame_meta_v0199::{Handle, Ledger, Owner as FrameOwner},
    security::Error as FrameError,
};
use core::sync::atomic::{AtomicU64, Ordering};

const GROUPS: usize = 16;
const SLOTS: usize = 64;
static NEXT_REGISTRATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    Page,
    Credit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LedgerId {
    boot: u64,
    registration: u64,
    cpu: u8,
    resource: Resource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Token {
    owner: LedgerId,
    slot: usize,
    generation: u64,
}

impl Token {
    pub fn generation(self) -> u64 {
        self.generation
    }
}

/// Preserve the resource owner's typed rejection instead of conflating it
/// with quota exhaustion or stale registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareError<E> {
    Quota(Error),
    Resource(E),
}

/// Candidate custody of one exact physical page and its accounting slot.
/// Neither half can be extracted through this adapter. The native owner must
/// retain this value (including on errors) until the real proof completes.
#[must_use = "retain the paired obligation until proved cancellation or reclaim"]
pub struct PageReservation {
    token: Token,
    page: Option<LocalPage>,
}

impl PageReservation {
    pub fn handle(&self) -> Option<Handle> {
        self.page.as_ref().map(LocalPage::handle)
    }
}

/// Frozen request and the real owner-selected slots for the page obligation
/// and ordinary completion. The holder and group come from the family gate.
#[derive(Clone, Copy)]
pub struct PageAdmissionRequest {
    pub target: Identity,
    pub request_id: u64,
    pub group_generation: u64,
    pub page_slot: usize,
    pub completion_slot: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RequestKey {
    holder: Identity,
    id: u64,
}

#[must_use = "retain both obligations until authoritative completion and reclaim"]
pub struct PageAdmission {
    page: PageReservation,
    credit: Token,
    key: RequestKey,
}

impl PageAdmission {
    pub fn handle(&self) -> Option<Handle> {
        self.page.handle()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Free,
    Reserved,
    Active,
    Unknown,
}

#[derive(Clone, Copy)]
struct Slot {
    generation: u64,
    group: usize,
    group_generation: u64,
    physical: u32,
    quota: u32,
    state: State,
    request: Option<RequestKey>,
}

impl Slot {
    const EMPTY: Self = Self {
        generation: 0,
        group: 0,
        group_generation: 0,
        physical: 0,
        quota: 0,
        state: State::Free,
        request: None,
    };
}

#[derive(Clone, Copy)]
struct Group {
    generation: u64,
    limit: u32,
    free: u32,
}

impl Group {
    const EMPTY: Self = Self {
        generation: 0,
        limit: 0,
        free: 0,
    };
}

#[derive(Clone, Copy)]
pub struct GroupDelegation {
    pub group: usize,
    pub generation: u64,
    pub pages: u32,
    pub credits: u32,
}

/// Owned by the same boot root that registers the physical pools. Only the
/// root can delegate group allowances and actual ordinary completion IDs.
pub(super) struct QuotaRoot {
    groups: [GroupQuota; GROUPS],
    shards: u8,
    credit_slots: u64,
}

#[derive(Clone, Copy)]
struct GroupQuota {
    generation: u64,
    pages: u32,
    credits: u32,
}

impl QuotaRoot {
    pub(super) const fn new() -> Self {
        Self {
            groups: [GroupQuota {
                generation: 0,
                pages: 0,
                credits: 0,
            }; GROUPS],
            shards: 0,
            credit_slots: 0,
        }
    }

    pub(super) fn bind_group(&mut self, limit: GroupDelegation) -> Result<(), Error> {
        let group = self.groups.get_mut(limit.group).ok_or(Error::Invalid)?;
        if limit.generation == 0 || limit.pages > FRAME_COUNT as u32 || limit.credits > SLOTS as u32
        {
            return Err(Error::Invalid);
        }
        if group.generation != 0 {
            return Err(Error::Busy);
        }
        *group = GroupQuota {
            generation: limit.generation,
            pages: limit.pages,
            credits: limit.credits,
        };
        Ok(())
    }

    // Called after the actual boot root has resolved the registered pool.
    pub(super) fn register<const N: usize>(
        &mut self,
        boot: u64,
        table: u32,
        cpu: u8,
        pool: &FreePool<N>,
        slots: u64,
        grants: &[GroupDelegation],
    ) -> Result<(LocalQuota, LocalQuota), Error> {
        if !(1..=3).contains(&cpu) || grants.len() > GROUPS {
            return Err(Error::Invalid);
        }
        let shard = 1 << cpu;
        if self.shards & shard != 0 || self.credit_slots & slots != 0 {
            return Err(Error::Busy);
        }
        if pool.free() != pool.owned() {
            return Err(Error::Busy);
        }
        let mut seen = 0u16;
        for grant in grants {
            let group = self.groups.get(grant.group).ok_or(Error::Invalid)?;
            let bit = 1 << grant.group;
            if seen & bit != 0 {
                return Err(Error::Invalid);
            }
            seen |= bit;
            if grant.generation == 0 || grant.generation != group.generation {
                return Err(Error::Stale);
            }
            if grant.pages > group.pages || grant.credits > group.credits {
                return Err(Error::Exhausted);
            }
        }

        let mut pages = LocalQuota::new(boot, cpu, Resource::Page, pool.owned() as u32)?;
        let mut credits = LocalQuota::new(boot, cpu, Resource::Credit, slots.count_ones())?;
        for grant in grants {
            pages.bind_group(grant.group, grant.generation, grant.pages)?;
            credits.bind_group(grant.group, grant.generation, grant.credits)?;
        }
        for grant in grants {
            let group = &mut self.groups[grant.group];
            group.pages -= grant.pages;
            group.credits -= grant.credits;
        }
        self.shards |= shard;
        self.credit_slots |= slots;
        pages.quota_table = table;
        pages.page_pool = Some(pool.identity());
        credits.quota_table = table;
        credits.completion_slots = slots;
        Ok((pages, credits))
    }
}

/// Per-shard, per-class local accounting. No root reads during local prepare.
/// Slots retain generations after release; UNKNOWN is charged until proof.
/// Real allocation, request deduplication and actual completion-slot ownership
/// remain caller obligations. Paired page operations retain the first successful
/// pool identity; no live rebind or global registration is supplied here.
pub struct LocalQuota {
    owner: LedgerId,
    physical_limit: u32,
    physical_free: u32,
    // Once a paired operation succeeds, equal counts alone cannot authorize
    // a different pool generation. Native unique registration is still required.
    page_pool: Option<PoolIdentity>,
    quota_table: u32,
    completion_slots: u64,
    groups: [Group; GROUPS],
    slots: [Slot; SLOTS],
}

// Three business shards × the two candidate resource classes. Other indexes
// and the actual linked layout still need a complete G1 budget proof.
const _: () = assert!(
    core::mem::size_of::<QuotaRoot>() + core::mem::size_of::<LocalQuota>() * 6 <= 32 * 1024
);

impl LocalQuota {
    pub fn new(boot: u64, cpu: u8, resource: Resource, physical: u32) -> Result<Self, Error> {
        let max = match resource {
            Resource::Page => FRAME_COUNT as u32,
            Resource::Credit => SLOTS as u32,
        };
        if boot == 0 || !(1..=3).contains(&cpu) || physical > max {
            return Err(Error::Invalid);
        }
        let registration = NEXT_REGISTRATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map_err(|_| Error::Exhausted)?
            + 1;
        Ok(Self {
            owner: LedgerId {
                boot,
                registration,
                cpu,
                resource,
            },
            physical_limit: physical,
            physical_free: physical,
            page_pool: None,
            quota_table: 0,
            completion_slots: u64::MAX,
            groups: [Group::EMPTY; GROUPS],
            slots: [Slot::EMPTY; SLOTS],
        })
    }

    /// Root-delegated subject quota. Slot rebinding or quota changes require a
    /// separate root reconciliation; never reset live obligations here.
    pub fn bind_group(&mut self, group: usize, generation: u64, amount: u32) -> Result<(), Error> {
        let g = self.groups.get_mut(group).ok_or(Error::Invalid)?;
        if generation == 0 {
            return Err(Error::Invalid);
        }
        if g.generation != 0 {
            return if g.generation == generation && g.limit == amount {
                Ok(())
            } else {
                Err(Error::Busy)
            };
        }
        if self.quota_table != 0 {
            return Err(Error::Denied);
        }
        *g = Group {
            generation,
            limit: amount,
            free: amount,
        };
        Ok(())
    }

    pub fn physical_free(&self) -> u32 {
        self.physical_free
    }

    fn group(&self, index: usize, generation: u64) -> Result<Group, Error> {
        let group = *self.groups.get(index).ok_or(Error::Invalid)?;
        if generation == 0 || group.generation != generation {
            return Err(Error::Stale);
        }
        Ok(group)
    }

    pub fn group_free(&self, group: usize, generation: u64) -> Result<u32, Error> {
        Ok(self.group(group, generation)?.free)
    }

    /// Atomically F→P and Ui→Pi after checking both. A shared-page reference
    /// can consume only subject allowance; this is not a second physical page.
    /// `slot` must name the real already-reserved ordinary completion slot.
    pub fn prepare(
        &mut self,
        slot: usize,
        group: usize,
        group_generation: u64,
        physical: u32,
        quota: u32,
    ) -> Result<Token, Error> {
        match self.prepare_with(slot, group, group_generation, physical, quota, || {
            Ok::<(), core::convert::Infallible>(())
        }) {
            Ok((token, ())) => Ok(token),
            Err(PrepareError::Quota(error)) => Err(error),
            Err(PrepareError::Resource(never)) => match never {},
        }
    }

    /// Candidate composition with a trusted *failure-atomic reservation*
    /// primitive, such as FreePool::reserve on a real FrameMeta ledger.
    /// All quota, slot and generation checks precede the resource call. Once
    /// it succeeds the quota update cannot fail. A resource error is allowed
    /// only if no reservation, publication, or unresolved effect has occurred;
    /// an uncertain or externally visible effect must not use this adapter.
    /// The caller holds the real gates across both parts, binds the exact
    /// resource result to this token, and must prove resource release before
    /// returning the associated quota. No lock or new grant is supplied here.
    pub fn prepare_with<T, E>(
        &mut self,
        slot: usize,
        group: usize,
        group_generation: u64,
        physical: u32,
        quota: u32,
        reserve: impl FnOnce() -> Result<T, E>,
    ) -> Result<(Token, T), PrepareError<E>> {
        // A registered ordinary completion slot represents exactly one physical
        // credit. Page accounting may still aggregate pages or charge only quota.
        if quota == 0 || (self.owner.resource == Resource::Credit && physical != 1) {
            return Err(PrepareError::Quota(Error::Invalid));
        }
        let g = self
            .group(group, group_generation)
            .map_err(PrepareError::Quota)?;
        let s = *self
            .slots
            .get(slot)
            .ok_or(PrepareError::Quota(Error::Invalid))?;
        if self.owner.resource == Resource::Credit && self.completion_slots & (1 << slot) == 0 {
            return Err(PrepareError::Quota(Error::Denied));
        }
        if s.state != State::Free {
            return Err(PrepareError::Quota(Error::Busy));
        }
        let next = s
            .generation
            .checked_add(1)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let f = self
            .physical_free
            .checked_sub(physical)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let u = g
            .free
            .checked_sub(quota)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let resource = reserve().map_err(PrepareError::Resource)?;
        self.physical_free = f;
        self.groups[group].free = u;
        self.slots[slot] = Slot {
            generation: next,
            group,
            group_generation,
            physical,
            quota,
            state: State::Reserved,
            request: None,
        };
        Ok((
            Token {
                owner: self.owner,
                slot,
                generation: next,
            },
            resource,
        ))
    }

    fn check_page_pool<const N: usize>(&self, pool: &FreePool<N>) -> Result<(), Error> {
        if self.owner.resource != Resource::Page
            || !pool
                .identity()
                .matches_business_shard(self.owner.boot, self.owner.cpu)
        {
            return Err(Error::Denied);
        }
        if self.page_pool.is_some_and(|id| id != pool.identity()) {
            return Err(Error::Denied);
        }
        if self.physical_free as usize != pool.free()
            || self.physical_limit as usize != pool.owned()
        {
            return Err(Error::NotReady);
        }
        Ok(())
    }

    /// Candidate root/source gate: debit only free physical capacity on a
    /// fresh export. Existing retained receipts are replayed without a second
    /// debit. The caller holds the real root and source gates and ensures
    /// unique pool/accounting registration; never mix raw and paired writes.
    pub fn export_pages<const R: usize, const N: usize>(
        &mut self,
        book: &mut Custody<R>,
        ledger: &Ledger<'_>,
        id: u64,
        pool: &mut FreePool<N>,
        target: PoolIdentity,
        batch: Batch,
    ) -> Result<Receipt, PrepareError<FrameError>> {
        self.check_page_pool(pool).map_err(PrepareError::Quota)?;
        if book.query(id).is_ok() {
            let receipt = book
                .export(ledger, id, pool, target, batch)
                .map_err(PrepareError::Resource)?;
            self.page_pool = Some(pool.identity());
            return Ok(receipt);
        }
        let n = batch.ids().len() as u32;
        let free = self
            .physical_free
            .checked_sub(n)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let limit = self
            .physical_limit
            .checked_sub(n)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let receipt = book
            .export(ledger, id, pool, target, batch)
            .map_err(PrepareError::Resource)?;
        self.physical_free = free;
        self.physical_limit = limit;
        self.page_pool = Some(pool.identity());
        Ok(receipt)
    }

    /// Candidate root/target gate. Physical inventory is transferred, not
    /// subject allowance; the caller must separately authorize the transfer.
    pub fn import_pages<const R: usize, const N: usize>(
        &mut self,
        book: &mut Custody<R>,
        ledger: &Ledger<'_>,
        id: u64,
        pool: &mut FreePool<N>,
    ) -> Result<Receipt, PrepareError<FrameError>> {
        self.land_pages(book, id, pool, |book, pool| book.import(ledger, id, pool))
    }

    /// Return an uncommitted export to its business source under the real gates.
    pub fn cancel_pages<const R: usize, const N: usize>(
        &mut self,
        book: &mut Custody<R>,
        ledger: &Ledger<'_>,
        id: u64,
        pool: &mut FreePool<N>,
    ) -> Result<Receipt, PrepareError<FrameError>> {
        self.land_pages(book, id, pool, |book, pool| book.cancel(ledger, id, pool))
    }

    /// UNKNOWN may land only after the existing root proof gate accepts it.
    pub fn reconcile_cancel_pages<const R: usize, const N: usize>(
        &mut self,
        book: &mut Custody<R>,
        ledger: &Ledger<'_>,
        id: u64,
        pool: &mut FreePool<N>,
        verify: impl FnOnce() -> Result<(), FrameError>,
    ) -> Result<Receipt, PrepareError<FrameError>> {
        self.land_pages(book, id, pool, |book, pool| {
            book.reconcile_cancel(ledger, id, pool, verify)
        })
    }

    fn land_pages<const R: usize, const N: usize>(
        &mut self,
        book: &mut Custody<R>,
        id: u64,
        pool: &mut FreePool<N>,
        land: impl FnOnce(&mut Custody<R>, &mut FreePool<N>) -> Result<Receipt, FrameError>,
    ) -> Result<Receipt, PrepareError<FrameError>> {
        self.check_page_pool(pool).map_err(PrepareError::Quota)?;
        let before = book.query(id).map_err(PrepareError::Resource)?;
        if matches!(
            before.state(),
            TransferState::Imported | TransferState::Cancelled
        ) {
            let receipt = land(book, pool).map_err(PrepareError::Resource)?;
            self.page_pool = Some(pool.identity());
            return Ok(receipt);
        }
        let n = before.batch().ids().len() as u32;
        let free = self
            .physical_free
            .checked_add(n)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        let limit = self
            .physical_limit
            .checked_add(n)
            .ok_or(PrepareError::Quota(Error::Exhausted))?;
        // The root book checks destination capacity, identity and exact IDs
        // before mutation. All accounting changes after that are infallible.
        let receipt = land(book, pool).map_err(PrepareError::Resource)?;
        self.physical_free = free;
        self.physical_limit = limit;
        self.page_pool = Some(pool.identity());
        Ok(receipt)
    }

    /// Exact one-page candidate reservation. Requires unique registration,
    /// authenticated subject/owner binding and all actual caller gates. The
    /// free pool and accounting inventory must agree; transfer reconciliation
    /// and shared-page references are intentionally outside this adapter.
    pub fn reserve_page<const N: usize>(
        &mut self,
        slot: usize,
        group: usize,
        group_generation: u64,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        owner: FrameOwner,
    ) -> Result<PageReservation, PrepareError<FrameError>> {
        self.check_page_pool(pool).map_err(PrepareError::Quota)?;
        let (token, page) = self.prepare_with(slot, group, group_generation, 1, 1, || {
            pool.reserve(ledger, owner)
        })?;
        self.page_pool = Some(pool.identity());
        Ok(PageReservation {
            token,
            page: Some(page),
        })
    }

    /// Publish a page and a completion obligation while holding the actual
    /// family, shard and object gates. Both accounts come from the physical
    /// custody root, with distinct registered completion slots per shard.
    /// The owner routes retries through its retained completion records.
    pub fn admit_page_with_credit<const N: usize>(
        &mut self,
        credits: &mut Self,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        authority: Admission<'_>,
        request: PageAdmissionRequest,
    ) -> Result<PageAdmission, PrepareError<FrameError>> {
        if request.request_id == 0 {
            return Err(PrepareError::Quota(Error::Invalid));
        }
        if authority.scope().object_kind != VM_REGION
            || authority.target() != request.target
            || self.owner.resource != Resource::Page
            || credits.owner.resource != Resource::Credit
            || self.quota_table == 0
            || self.quota_table != credits.quota_table
            || self.owner.boot != credits.owner.boot
            || self.owner.cpu != credits.owner.cpu
        {
            return Err(PrepareError::Quota(Error::Denied));
        }
        let holder = authority.holder();
        let key = RequestKey {
            holder,
            id: request.request_id,
        };
        if credits.slots.iter().any(|slot| slot.request == Some(key)) {
            return Err(PrepareError::Quota(Error::Busy));
        }
        let group = authority.owner_group() as usize;
        let owner = FrameOwner {
            slot: u32::try_from(holder.id).map_err(|_| PrepareError::Quota(Error::Denied))?,
            generation: holder.generation,
        };

        // The completion slot and both allowance checks precede the exact
        // FrameMeta reserve. All state publication after it is infallible.
        let (credit, page) = credits
            .prepare_with(
                request.completion_slot,
                group,
                request.group_generation,
                1,
                1,
                || {
                    self.reserve_page(
                        request.page_slot,
                        group,
                        request.group_generation,
                        pool,
                        ledger,
                        owner,
                    )
                },
            )
            .map_err(|error| match error {
                PrepareError::Quota(error) => PrepareError::Quota(error),
                PrepareError::Resource(error) => error,
            })?;
        self.slots[page.token.slot].state = State::Active;
        credits.slots[credit.slot].state = State::Active;
        credits.slots[credit.slot].request = Some(key);
        Ok(PageAdmission { page, credit, key })
    }

    fn check_admission_pair(
        &self,
        credits: &Self,
        admission: &PageAdmission,
    ) -> Result<Slot, Error> {
        let page = self.check_page_reservation(&admission.page)?;
        let credit = credits.lookup(admission.credit)?;
        if credit.request != Some(admission.key) || credit.state != page.state {
            return Err(Error::Stale);
        }
        Ok(credit)
    }

    pub fn mark_admission_unknown(
        &mut self,
        credits: &mut Self,
        admission: &PageAdmission,
    ) -> Result<(), Error> {
        let credit = self.check_admission_pair(credits, admission)?;
        if !matches!(credit.state, State::Active | State::Unknown) {
            return Err(Error::Busy);
        }
        self.slots[admission.page.token.slot].state = State::Unknown;
        credits.slots[admission.credit.slot].state = State::Unknown;
        Ok(())
    }

    /// Settle only after the actual completion owner confirms the request and
    /// the physical owner proves unmap/drain/zero for the exact frame. Either
    /// proof's failure retains all charges, including UNKNOWN work.
    pub fn reclaim_admission<const N: usize>(
        &mut self,
        credits: &mut Self,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        admission: &mut PageAdmission,
        verify: impl FnOnce(u64) -> Result<(), FrameError>,
    ) -> Result<(), PrepareError<FrameError>> {
        let credit = self
            .check_admission_pair(credits, admission)
            .map_err(PrepareError::Quota)?;
        let (physical, quota) = credits.returned(credit).map_err(PrepareError::Quota)?;
        self.reclaim_page(&mut admission.page, pool, ledger, verify)?;
        credits.release(admission.credit.slot, credit, physical, quota);
        Ok(())
    }

    /// A paired obligation belongs to its exact pool registration, not merely
    /// the same boot/shard/resource and slot generation. Check before any
    /// state transition or proof. Unique native registration remains required.
    fn check_page_reservation(&self, page: &PageReservation) -> Result<Slot, Error> {
        let slot = self.lookup(page.token)?;
        let resource = page.page.as_ref().ok_or(Error::Stale)?;
        if self.page_pool != Some(resource.pool_identity()) {
            return Err(Error::Stale);
        }
        Ok(slot)
    }

    /// Call only at the real admission linearization gate.
    pub fn activate_page(&mut self, page: &PageReservation) -> Result<(), Error> {
        self.check_page_reservation(page)?;
        self.activate(page.token)
    }

    pub fn mark_page_unknown(&mut self, page: &PageReservation) -> Result<(), Error> {
        self.check_page_reservation(page)?;
        self.mark_unknown(page.token)
    }

    /// Unused reservation cancellation still needs exact physical release.
    /// The caller must establish that no admitted external effect occurred.
    pub fn cancel_page<const N: usize>(
        &mut self,
        page: &mut PageReservation,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        verify: impl FnOnce(u64) -> Result<(), FrameError>,
    ) -> Result<(), PrepareError<FrameError>> {
        self.finish_page(page, pool, ledger, true, verify)
    }

    /// Active/UNKNOWN obligations remain charged until the authoritative
    /// FrameMeta reclaim checks quarantine, references and actual proof.
    /// The caller holds the same real locks and verifies the specific page's
    /// unmap/TLBI/DMA drain and zero evidence. No proof is fabricated here.
    pub fn reclaim_page<const N: usize>(
        &mut self,
        page: &mut PageReservation,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        verify: impl FnOnce(u64) -> Result<(), FrameError>,
    ) -> Result<(), PrepareError<FrameError>> {
        self.finish_page(page, pool, ledger, false, verify)
    }

    fn finish_page<const N: usize>(
        &mut self,
        page: &mut PageReservation,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        cancel: bool,
        verify: impl FnOnce(u64) -> Result<(), FrameError>,
    ) -> Result<(), PrepareError<FrameError>> {
        let s = self
            .check_page_reservation(page)
            .map_err(PrepareError::Quota)?;
        if (cancel && s.state != State::Reserved)
            || (!cancel && !matches!(s.state, State::Active | State::Unknown))
        {
            return Err(PrepareError::Quota(Error::Busy));
        }
        // Preserve the typed resource identity rejection for paired handles.
        if self.page_pool.is_some_and(|id| id != pool.identity()) {
            return Err(PrepareError::Resource(FrameError::Unauthorized));
        }
        self.check_page_pool(pool).map_err(PrepareError::Quota)?;
        if s.physical != 1 || s.quota != 1 {
            return Err(PrepareError::Quota(Error::Invalid));
        }
        let handle = page.handle().ok_or(PrepareError::Quota(Error::Stale))?;
        let (mut f, u) = self.returned(s).map_err(PrepareError::Quota)?;
        let mut limit = self.physical_limit;
        // FrameMeta permanently retires the last generation. Release the
        // subject allowance, but remove that page from physical capacity.
        if handle.generation() == u64::MAX {
            f = f
                .checked_sub(1)
                .ok_or(PrepareError::Quota(Error::Invalid))?;
            limit = limit
                .checked_sub(1)
                .ok_or(PrepareError::Quota(Error::Invalid))?;
        }
        if f > limit {
            return Err(PrepareError::Quota(Error::Invalid));
        }
        // The pool checks exact identity and generation. Failure preserves
        // both the paired handle and the quota; after success no fallible
        // accounting operation remains.
        pool.reclaim(ledger, &mut page.page, verify)
            .map_err(PrepareError::Resource)?;
        self.physical_limit = limit;
        self.release(page.token.slot, s, f, u);
        Ok(())
    }

    fn lookup(&self, token: Token) -> Result<Slot, Error> {
        if token.owner != self.owner {
            return Err(Error::Stale);
        }
        let s = *self.slots.get(token.slot).ok_or(Error::Stale)?;
        if s.state == State::Free || s.generation != token.generation {
            return Err(Error::Stale);
        }
        Ok(s)
    }

    /// P→A and Pi→Ai, in the real admission linearization gate.
    pub fn activate(&mut self, token: Token) -> Result<(), Error> {
        if self.lookup(token)?.state != State::Reserved {
            return Err(Error::Busy);
        }
        self.slots[token.slot].state = State::Active;
        Ok(())
    }

    /// A→Q and Ai→Qi; no credit or quota returns on uncertainty.
    pub fn mark_unknown(&mut self, token: Token) -> Result<(), Error> {
        match self.lookup(token)?.state {
            State::Active => self.slots[token.slot].state = State::Unknown,
            State::Unknown => (),
            _ => return Err(Error::Busy),
        }
        Ok(())
    }

    fn returned(&self, s: Slot) -> Result<(u32, u32), Error> {
        let g = self.group(s.group, s.group_generation)?;
        let f = self
            .physical_free
            .checked_add(s.physical)
            .ok_or(Error::Exhausted)?;
        let u = g.free.checked_add(s.quota).ok_or(Error::Exhausted)?;
        if f > self.physical_limit || u > g.limit {
            return Err(Error::Invalid);
        }
        Ok((f, u))
    }

    fn release(&mut self, slot: usize, s: Slot, f: u32, u: u32) {
        self.physical_free = f;
        self.groups[s.group].free = u;
        self.slots[slot] = Slot {
            generation: s.generation,
            ..Slot::EMPTY
        };
    }

    /// Only an unused reservation may be returned by this path.
    pub fn rollback(&mut self, token: Token) -> Result<(), Error> {
        let s = self.lookup(token)?;
        if s.state != State::Reserved {
            return Err(Error::Busy);
        }
        let (f, u) = self.returned(s)?;
        self.release(token.slot, s, f, u);
        Ok(())
    }

    /// Actual device/VM/endpoint owner must verify its typed real completion,
    /// cancellation or stop evidence under the same authoritative gate.
    /// `verify` is a trusted nonmutating adapter, not an externally supplied
    /// Boolean or an implementation of that proof protocol. Failure retains
    /// all charges. A stale token cannot invoke the proof adapter.
    pub fn complete_after_proof(
        &mut self,
        token: Token,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let s = self.lookup(token)?;
        if !matches!(s.state, State::Active | State::Unknown) {
            return Err(Error::Busy);
        }
        let (f, u) = self.returned(s)?;
        verify()?;
        self.release(token.slot, s, f, u);
        Ok(())
    }
}
