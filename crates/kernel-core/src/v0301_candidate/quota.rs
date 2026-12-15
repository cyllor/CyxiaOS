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

/// An immutable page request bound inside the holder's protected F13 gate.
pub struct AuthorizedPageRequest<'a> {
    boot: u64,
    table: u32,
    authority: Admission<'a>,
    request: PageAdmissionRequest,
}

/// Accepted logical page requests for one registered physical authority.
/// The boot owner retains the ledger across service interruptions. All shards
/// use this same ledger at admission. Returning credit or reclaiming a page
/// leaves its request key consumed until this boot's physical authority ends.
/// Capacity is a bound on accepted requests over that lifetime. A replay
/// rejection conveys no information about the original request's completion.
#[must_use = "retain the request history for the life of its physical authority"]
pub struct PageRequestLedger<const N: usize> {
    boot: u64,
    table: u32,
    accepted: [Option<RequestKey>; N],
}

impl<const N: usize> PageRequestLedger<N> {
    pub(super) fn new(boot: u64, table: u32) -> Result<Self, Error> {
        if N == 0 || core::mem::size_of::<Self>() > QUOTA_METADATA_BYTES - LOCAL_QUOTA_BYTES {
            return Err(Error::Exhausted);
        }
        Ok(Self {
            boot,
            table,
            accepted: [None; N],
        })
    }

    /// Bind the original authenticated request under its holder, family and
    /// object gates. The protected owner supplies the request ID from that
    /// original request on every retry and keeps those gates through admission.
    pub fn authorize<'a>(
        &self,
        authority: Admission<'a>,
        request: PageAdmissionRequest,
    ) -> Result<AuthorizedPageRequest<'a>, Error> {
        if request.request_id == 0 {
            return Err(Error::Invalid);
        }
        if authority.scope().object_kind != VM_REGION || authority.target() != request.target {
            return Err(Error::Denied);
        }
        Ok(AuthorizedPageRequest {
            boot: self.boot,
            table: self.table,
            authority,
            request,
        })
    }

    fn unused_slot(&mut self, key: RequestKey) -> Result<&mut Option<RequestKey>, Error> {
        for slot in &mut self.accepted {
            match slot {
                Some(accepted) if *accepted == key => return Err(Error::Stale),
                Some(_) => {}
                None => return Ok(slot),
            }
        }
        Err(Error::Exhausted)
    }
}

#[must_use = "retain both obligations until authoritative completion and reclaim"]
pub struct PageAdmission {
    page: PageReservation,
    credit: Token,
    key: RequestKey,
    target: Identity,
}

impl PageAdmission {
    pub fn handle(&self) -> Option<Handle> {
        self.page.handle()
    }
}

/// Exact identity looked up by the authoritative completion owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageCompletion {
    pub boot_epoch: u64,
    pub registration: u64,
    pub shard: u8,
    pub slot: usize,
    pub generation: u64,
    pub holder: Identity,
    pub target: Identity,
    pub request_id: u64,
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
const QUOTA_METADATA_BYTES: usize = 32 * 1024;
const LOCAL_QUOTA_BYTES: usize =
    core::mem::size_of::<QuotaRoot>() + core::mem::size_of::<LocalQuota>() * 6;
const _: () = assert!(LOCAL_QUOTA_BYTES <= QUOTA_METADATA_BYTES);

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

    /// Publish a page, a completion obligation, and the one-time use of the
    /// authorized request under its protected gates. The request ledger is
    /// shared by the shards of this physical authority. Full history refuses
    /// new requests while existing obligations can still finish or reconcile.
    pub fn admit_page_with_credit<const N: usize, const REQUESTS: usize>(
        &mut self,
        credits: &mut Self,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        authorized: AuthorizedPageRequest<'_>,
        requests: &mut PageRequestLedger<REQUESTS>,
    ) -> Result<PageAdmission, PrepareError<FrameError>> {
        if self.owner.resource != Resource::Page
            || credits.owner.resource != Resource::Credit
            || self.quota_table == 0
            || self.quota_table != credits.quota_table
            || self.owner.boot != credits.owner.boot
            || self.owner.cpu != credits.owner.cpu
        {
            return Err(PrepareError::Quota(Error::Denied));
        }
        if authorized.boot != requests.boot
            || authorized.table != requests.table
            || requests.boot != self.owner.boot
            || requests.table != self.quota_table
        {
            return Err(PrepareError::Quota(Error::Stale));
        }
        let request = authorized.request;
        let holder = authorized.authority.holder();
        let key = RequestKey {
            holder,
            id: request.request_id,
        };
        if credits.slots.iter().any(|slot| slot.request == Some(key)) {
            return Err(PrepareError::Quota(Error::Busy));
        }
        let request_slot = requests.unused_slot(key).map_err(PrepareError::Quota)?;
        let group = authorized.authority.owner_group() as usize;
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
        *request_slot = Some(key);
        Ok(PageAdmission {
            page,
            credit,
            key,
            target: request.target,
        })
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
    /// proof's failure retains all charges, including UNKNOWN work. Completion
    /// verification reads the authoritative receipt without consuming it.
    pub fn reclaim_admission<const N: usize>(
        &mut self,
        credits: &mut Self,
        pool: &mut FreePool<N>,
        ledger: &mut Ledger<'_>,
        admission: &mut PageAdmission,
        verify_completion: impl FnOnce(PageCompletion) -> Result<(), Error>,
        verify_page: impl FnOnce(u64) -> Result<(), FrameError>,
    ) -> Result<(), PrepareError<FrameError>> {
        let credit = self
            .check_admission_pair(credits, admission)
            .map_err(PrepareError::Quota)?;
        let (physical, quota) = credits.returned(credit).map_err(PrepareError::Quota)?;
        let token = admission.credit;
        verify_completion(PageCompletion {
            boot_epoch: token.owner.boot,
            registration: token.owner.registration,
            shard: token.owner.cpu,
            slot: token.slot,
            generation: token.generation,
            holder: admission.key.holder,
            target: admission.target,
            request_id: admission.key.id,
        })
        .map_err(PrepareError::Quota)?;
        self.reclaim_page(&mut admission.page, pool, ledger, verify_page)?;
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

    // A terminal ordinary completion slot cannot be reused. Page accounting
    // record generations, by contrast, do not determine FrameMeta retirement.
    fn retires_credit(&self, s: Slot) -> bool {
        self.owner.resource == Resource::Credit && s.generation == u64::MAX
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
        if self.retires_credit(s) {
            // Preflight both capacity changes before any completion proof or
            // paired resource mutation. Keep subject allowance independent.
            if s.physical != 1 {
                return Err(Error::Invalid);
            }
            let limit = self.physical_limit.checked_sub(1).ok_or(Error::Invalid)?;
            let free = f.checked_sub(1).ok_or(Error::Invalid)?;
            if free > limit {
                return Err(Error::Invalid);
            }
            return Ok((free, u));
        }
        Ok((f, u))
    }

    fn release(&mut self, slot: usize, s: Slot, f: u32, u: u32) {
        // returned() has already checked this decrement. Retain the registered
        // slot ID and terminal generation so neither it nor its old token can
        // be reused; only the local usable physical capacity decreases.
        if self.retires_credit(s) {
            self.physical_limit -= 1;
        }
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

// Test-only fixture. Inject the last reusable generation without changing
// any production transition. No hardware or native completion-owner proof.
#[cfg(test)]
mod final_gen_retirement_local_tests {
    use super::*;
    use core::cell::Cell;
    extern crate std;
    use std::println;

    fn credit_fixture() -> LocalQuota {
        // All 64 IDs are available in this standalone component fixture;
        // this is not a claim about native registration or hardware inventory.
        let mut q = LocalQuota::new(1, 1, Resource::Credit, 64).unwrap();
        q.bind_group(0, 1, 64).unwrap();
        q.slots[0].generation = u64::MAX - 1;
        q
    }

    fn assert_terminal_credit(q: &mut LocalQuota, old: Token) {
        assert_eq!(q.group_free(0, 1), Ok(64));
        assert_eq!(q.rollback(old), Err(Error::Stale));
        assert_eq!(
            q.complete_after_proof(old, || panic!("old token called proof")),
            Err(Error::Stale)
        );
        let rejected = q.prepare_with(0, 0, 1, 1, 1, || -> Result<(), Error> {
            panic!("retired slot called reserve")
        });
        assert!(matches!(
            rejected,
            Err(PrepareError::Quota(Error::Exhausted))
        ));
        let remaining = (0..64)
            .filter(|&i| {
                q.completion_slots & (1u64 << i) != 0
                    && q.slots[i].state == State::Free
                    && q.slots[i].generation != u64::MAX
            })
            .count();
        assert_eq!(remaining, 63);
        let count_before = q.physical_free();
        // Every other slot remains independently usable. Consuming them all
        // demonstrates that any leftover accounting credit is not a real slot.
        let mut live = std::vec::Vec::new();
        for i in 1..64 {
            live.push(q.prepare(i, 0, 1, 1, 1).unwrap());
        }
        assert_eq!(q.group_free(0, 1), Ok(1));
        let count_after = q.physical_free();
        for t in live {
            q.rollback(t).unwrap();
        }
        println!(
            "terminal: reported_before={count_before}, reusable={remaining}, reported_after_consuming_all_reusable={count_after}, subject_restored={:?}",
            q.group_free(0, 1)
        );
        assert_eq!(q.group_free(0, 1), Ok(64));
        assert_eq!(
            (count_before as usize, count_after),
            (remaining, 0),
            "retired slot must not contribute reusable physical credit on any release path"
        );
        assert_eq!(q.physical_limit, 63);
        assert_eq!(q.physical_free(), 63);
    }

    #[test]
    fn unused_final_generation_rollback() {
        let mut q = credit_fixture();
        let t = q.prepare(0, 0, 1, 1, 1).unwrap();
        assert_eq!(t.generation(), u64::MAX);
        assert_eq!((q.physical_free(), q.group_free(0, 1)), (63, Ok(63)));
        q.rollback(t).unwrap();
        assert_terminal_credit(&mut q, t);
    }

    #[test]
    fn active_final_generation_completion() {
        let mut q = credit_fixture();
        let t = q.prepare(0, 0, 1, 1, 1).unwrap();
        q.activate(t).unwrap();
        assert_eq!(q.rollback(t), Err(Error::Busy));
        let calls = Cell::new(0);
        q.complete_after_proof(t, || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_terminal_credit(&mut q, t);
    }

    #[test]
    fn unknown_final_generation_completion() {
        let mut q = credit_fixture();
        let t = q.prepare(0, 0, 1, 1, 1).unwrap();
        q.activate(t).unwrap();
        q.mark_unknown(t).unwrap();
        assert_eq!(q.rollback(t), Err(Error::Busy));
        let calls = Cell::new(0);
        assert_eq!(
            q.complete_after_proof(t, || {
                calls.set(calls.get() + 1);
                Err(Error::Busy)
            }),
            Err(Error::Busy)
        );
        assert_eq!(
            (
                q.physical_free(),
                q.group_free(0, 1),
                q.lookup(t).unwrap().state
            ),
            (63, Ok(63), State::Unknown)
        );
        q.complete_after_proof(t, || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.get(), 2);
        assert_terminal_credit(&mut q, t);
    }

    #[test]
    fn ordinary_credit_release_control() {
        let mut q = credit_fixture();
        let t = q.prepare(1, 0, 1, 1, 1).unwrap();
        q.rollback(t).unwrap();
        let t2 = q.prepare(1, 0, 1, 1, 1).unwrap();
        assert_eq!(t2.generation(), 2);
        q.activate(t2).unwrap();
        q.complete_after_proof(t2, || Ok(())).unwrap();
        assert_eq!((q.physical_free(), q.group_free(0, 1)), (64, Ok(64)));
    }

    #[test]
    fn page_accounting_slot_generation_is_not_physical_frame_generation() {
        let mut q = LocalQuota::new(1, 1, Resource::Page, 8).unwrap();
        q.bind_group(0, 1, 8).unwrap();
        q.slots[0].generation = u64::MAX - 1;
        let t = q.prepare(0, 0, 1, 3, 4).unwrap();
        assert_eq!(t.generation(), u64::MAX);
        q.rollback(t).unwrap();
        // An accounting record is not a FrameMeta identity: this is a mock
        // unused aggregated reservation. No physical frame is retired here.
        assert_eq!((q.physical_free(), q.group_free(0, 1)), (8, Ok(8)));
        let t2 = q.prepare(1, 0, 1, 8, 8).unwrap();
        q.rollback(t2).unwrap();
        println!(
            "page accounting control: 8 physical and 8 subject units restored, other accounting slot remains usable"
        );
    }
}

#[cfg(test)]
mod final_gen_retirement_paired_tests {

    extern crate std;
    use crate::{
        control_plane::{Error, Identity},
        frame_meta_v0199::{COUNT, FrameMeta, Ledger, PAGE, POOL_BYTES, RAM_BYTES, TABLE_BYTES},
        security::{Error as FrameError, cap_record_v3::CapRecordV3},
        v0301_candidate::{
            capability::{AdmissionScope, FamilyRecord, ObjectAuthority, check_admission},
            page_transfer::{Custody, FreePool},
            pages::Owner,
            quota::{
                AuthorizedPageRequest, GroupDelegation, LocalQuota, PageAdmissionRequest,
                PageRequestLedger, PrepareError,
            },
        },
    };
    use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
    use std::{println, vec};

    const ID: u32 = (90 * 1024 * 1024 / PAGE) as u32;
    const HOLDER: Identity = Identity {
        id: 1,
        generation: 2,
    };
    const TARGET: Identity = Identity {
        id: 3,
        generation: 4,
    };
    const SCOPE: AdmissionScope = AdmissionScope {
        holder: HOLDER,
        family_id: 1,
        cap_id: 2,
        record_generation: 3,
        target: TARGET,
        object_kind: 9,
        owner_group: 0,
        acl_generation: 1,
        rights: 0,
    };
    const OBJECT: ObjectAuthority = ObjectAuthority {
        target: TARGET,
        object_kind: 9,
        acl_generation: 1,
        rights: 0,
        open: true,
        owner: Some(HOLDER),
    };
    const FAMILY: FamilyRecord = FamilyRecord {
        family_id: SCOPE.family_id,
        record: CapRecordV3 {
            cap_id: SCOPE.cap_id,
            holder: HOLDER,
            target: TARGET,
            parent_cap_id: 0,
            parent_generation: 0,
            deny_generation: 1,
            rights: 0,
            object_kind: 9,
            state: 1,
            depth: 0,
            source_role: 5,
            owner_group: 0,
            record_generation: SCOPE.record_generation,
        },
    };
    const REQUEST: PageAdmissionRequest = PageAdmissionRequest {
        target: TARGET,
        request_id: 1,
        group_generation: 1,
        page_slot: 0,
        completion_slot: 0,
    };

    fn memory(start: u64, len: u64, kind: RegionKind) -> MemoryRegion {
        MemoryRegion {
            start: PhysAddr(start),
            len,
            kind,
        }
    }

    fn memory_ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
        Ledger::initialize(
            rows,
            memory(0, RAM_BYTES, RegionKind::Ram),
            [
                memory(0, 64 * 1024 * 1024, RegionKind::Reserved),
                memory(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
                memory(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
                memory(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            ],
            &[],
        )
        .unwrap()
    }

    fn delegated_page(
        rows: &mut [FrameMeta],
    ) -> (
        Ledger<'_>,
        FreePool<2>,
        LocalQuota,
        LocalQuota,
        PageRequestLedger<4>,
    ) {
        let ledger = memory_ledger(rows);
        let mut custody = Custody::<4>::new(1).unwrap();
        let mut root = custody
            .register::<2>(&ledger, Owner::Root, 1, &[ID, ID + 1])
            .unwrap();
        let mut cpu = custody.register::<2>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
        let batch = root.tail(2).unwrap();
        custody
            .export(&ledger, 1, &mut root, cpu.identity(), batch)
            .unwrap();
        custody.import(&ledger, 1, &mut cpu).unwrap();
        custody.bind_group_quota(0, 1, 2, 2).unwrap();
        let (pages, credits) = custody
            .register_shard_quotas(
                &cpu,
                0b11,
                &[GroupDelegation {
                    group: 0,
                    generation: 1,
                    pages: 2,
                    credits: 2,
                }],
            )
            .unwrap();
        let requests = custody.take_page_request_ledger::<4>().unwrap();
        (ledger, cpu, pages, credits, requests)
    }

    fn authorize<'a, const N: usize>(
        requests: &PageRequestLedger<N>,
        family: &'a [FamilyRecord],
        request: PageAdmissionRequest,
    ) -> AuthorizedPageRequest<'a> {
        requests
            .authorize(check_admission(family, SCOPE, &OBJECT).unwrap(), request)
            .unwrap()
    }

    use super::State;
    use core::cell::Cell;

    #[test]
    fn paired_final_credit_generation_retains_unknown_and_retires_slot() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let (mut ledger, mut pool, mut pages, mut credits, mut requests) =
            delegated_page(&mut rows);
        credits.slots[0].generation = u64::MAX - 1; // only fixture injection, no actual transition replaced
        let family = [FAMILY];
        let mut accepted = pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &family, REQUEST),
                &mut requests,
            )
            .unwrap();
        let frame = accepted.handle().unwrap();
        assert_eq!(accepted.credit.generation(), u64::MAX);
        assert_ne!(frame.generation(), u64::MAX);
        assert_eq!(
            (
                pool.free(),
                pages.physical_free(),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            (1, 1, 1, Ok(1))
        );
        pages
            .mark_admission_unknown(&mut credits, &accepted)
            .unwrap();
        ledger.quarantine(frame).unwrap();
        let calls = Cell::new(0);
        assert_eq!(
            pages.reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut accepted,
                |_| Ok(()),
                |_| {
                    calls.set(calls.get() + 1);
                    Err(FrameError::Unknown)
                }
            ),
            Err(PrepareError::Resource(FrameError::Unknown))
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(accepted.handle(), Some(frame));
        assert_eq!(
            (
                pool.free(),
                pages.physical_free(),
                pages.group_free(0, 1),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            (1, 1, Ok(1), 1, Ok(1))
        );
        assert_eq!(credits.slots[0].state, State::Unknown);
        pages
            .reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut accepted,
                |_| Ok(()),
                |address| {
                    assert_eq!(address, u64::from(frame.index()) * PAGE);
                    calls.set(calls.get() + 1);
                    Ok(()) // mock physical completion
                },
            )
            .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(accepted.handle(), None);
        assert_eq!(pool.free(), 2);
        assert_eq!(pages.physical_free(), 2);
        assert_eq!(pages.group_free(0, 1), Ok(2));
        assert_eq!(credits.group_free(0, 1), Ok(2));
        // F12 cardinality conformance: retired ordinary slots are not reusable.
        let reusable = (0..64)
            .filter(|&slot| {
                credits.completion_slots & (1u64 << slot) != 0
                    && credits.slots[slot].state == State::Free
                    && credits.slots[slot].generation != u64::MAX
            })
            .count();
        assert_eq!(reusable, 1);
        assert_eq!(
            credits.physical_free() as usize,
            reusable,
            "retired registered credit must not count as physically reusable"
        );
        assert_eq!(credits.physical_limit, 1);
        println!(
            "paired final credit: page free={}, credit free={}, subject free={:?}, reusable registered credit slots={}; rejected proof retained both charges",
            pool.free(),
            credits.physical_free(),
            credits.group_free(0, 1),
            reusable
        );
        let next = PageAdmissionRequest {
            request_id: 2,
            ..REQUEST
        };
        assert_eq!(
            pages
                .admit_page_with_credit(
                    &mut credits,
                    &mut pool,
                    &mut ledger,
                    authorize(&requests, &family, next),
                    &mut requests,
                )
                .err(),
            Some(PrepareError::Quota(Error::Exhausted))
        );
        assert_eq!(pool.free(), 2);
        let next = PageAdmissionRequest {
            completion_slot: 1,
            ..next
        };
        let mut live = pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &family, next),
                &mut requests,
            )
            .unwrap();
        let before = (
            pool.free(),
            credits.physical_free(),
            credits.group_free(0, 1),
        );
        assert_eq!(before, (1, 0, Ok(1)));
        assert_eq!(
            pages.reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut accepted,
                |_| panic!("stale completion requested"),
                |_| panic!("stale replay invoked proof")
            ),
            Err(PrepareError::Quota(Error::Stale))
        );
        assert_eq!(
            (
                pool.free(),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            before
        );
        ledger.quarantine(live.handle().unwrap()).unwrap();
        pages
            .reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut live,
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(
            (
                pool.free(),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            (2, 1, Ok(2))
        );
        println!(
            "exhausted slot denied before page reserve, other slot still works, old paired handle rejected without callback"
        );
    }

    #[test]
    fn paired_ordinary_generation_reuses_same_registered_slot() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let (mut ledger, mut pool, mut pages, mut credits, mut requests) =
            delegated_page(&mut rows);
        let family = [FAMILY];
        let mut first = pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &family, REQUEST),
                &mut requests,
            )
            .unwrap();
        ledger.quarantine(first.handle().unwrap()).unwrap();
        pages
            .reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut first,
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(
            (
                pool.free(),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            (2, 2, Ok(2))
        );
        let mut next = pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(
                    &requests,
                    &family,
                    PageAdmissionRequest {
                        request_id: 2,
                        ..REQUEST
                    },
                ),
                &mut requests,
            )
            .unwrap();
        assert_eq!(next.credit.generation(), 2);
        assert_eq!(
            pages.reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut first,
                |_| panic!("stale completion requested"),
                |_| panic!("stale proof")
            ),
            Err(PrepareError::Quota(Error::Stale))
        );
        ledger.quarantine(next.handle().unwrap()).unwrap();
        pages
            .reclaim_admission(
                &mut credits,
                &mut pool,
                &mut ledger,
                &mut next,
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(
            (
                pool.free(),
                credits.physical_free(),
                credits.group_free(0, 1)
            ),
            (2, 2, Ok(2))
        );
        println!(
            "ordinary paired generation control: slot reused at generation 2, stale proof not invoked, both charges restored"
        );
    }
}
