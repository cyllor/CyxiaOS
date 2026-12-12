//! F12 §7.5.2/7.5.6: exact physical-ID custody for a bounded delegated pool.
//!
//! FrameMeta remains the physical authority. The root owns one delegation
//! index and retained transfer records; each registered pool owns its free-ID
//! stack. EXPORT removes IDs from that stack before publishing the record;
//! only a terminal root transition can put them in another stack. Local
//! reserve/reclaim do not access the root book. The actual root/source/target
//! locks, group quota/credit gates, physical zero/drain proof, and linked
//! free-list storage still need native integration.
//! This candidate uses a bounded root inventory, not the entire RAM allocator.
use super::pages::{DelegationIndex, FRAME_COUNT, Owner};
use super::quota::{GroupDelegation, LocalQuota, PageRequestLedger, QuotaRoot};
use crate::{
    control_plane::Error as QuotaError,
    frame_meta_v0199::{Handle, Ledger, Owner as FrameOwner},
    security::Error,
};

pub const BATCH_MAX: usize = 32;
pub const RECORD_MAX: usize = 64;
pub const METADATA_BYTES: usize = 32 * 1024;

fn next(version: u64) -> Result<u64, Error> {
    version.checked_add(1).ok_or(Error::Exhausted)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Batch {
    ids: [u32; BATCH_MAX],
    len: u8,
}

impl Batch {
    pub fn new(ids: &[u32]) -> Result<Self, Error> {
        if ids.is_empty()
            || ids.len() > BATCH_MAX
            || ids.iter().any(|&id| id as usize >= FRAME_COUNT)
            || ids.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Invalid);
        }
        let mut result = Self {
            ids: [0; BATCH_MAX],
            len: ids.len() as u8,
        };
        result.ids[..ids.len()].copy_from_slice(ids);
        Ok(result)
    }

    pub fn ids(&self) -> &[u32] {
        &self.ids[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolIdentity {
    boot: u64,
    owner: Owner,
    table: u32,
    generation: u64,
}

impl PoolIdentity {
    pub(super) fn matches_business_shard(self, boot: u64, cpu: u8) -> bool {
        self.boot == boot
            && matches!(
                (self.owner, cpu),
                (Owner::Cpu1, 1) | (Owner::Cpu2, 2) | (Owner::Cpu3, 3)
            )
    }
}

#[must_use = "retain the exact physical handle until proved reclamation"]
pub struct LocalPage {
    pool: PoolIdentity,
    handle: Handle,
}

impl LocalPage {
    pub(super) fn pool_identity(&self) -> PoolIdentity {
        self.pool
    }

    pub fn handle(&self) -> Handle {
        self.handle
    }
}

/// One registered inventory, including slots for eventual return of active
/// pages. The fixed-size backing is a candidate metadata bound, not a new
/// grant, and may not be allocated dynamically on the ordinary hot path.
pub struct FreePool<const N: usize> {
    identity: PoolIdentity,
    ids: [u32; N],
    free: usize,
    owned: usize,
    sequence: u64,
}

impl<const N: usize> FreePool<N> {
    pub fn identity(&self) -> PoolIdentity {
        self.identity
    }
    pub fn free(&self) -> usize {
        self.free
    }
    pub fn owned(&self) -> usize {
        self.owned
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn tail(&self, count: usize) -> Result<Batch, Error> {
        if count == 0 || count > BATCH_MAX || count > self.free {
            return Err(Error::Invalid);
        }
        let mut ids = [0; BATCH_MAX];
        ids[..count].copy_from_slice(&self.ids[self.free - count..self.free]);
        ids[..count].sort_unstable();
        Batch::new(&ids[..count])
    }

    /// Caller holds the actual local resource, authorization and completion
    /// gates. This consumes one previously delegated ID, not a new grant.
    /// The real ledger still supplies the handle and frame generation.
    pub fn reserve(
        &mut self,
        ledger: &mut Ledger<'_>,
        owner: FrameOwner,
    ) -> Result<LocalPage, Error> {
        ledger.check_delegated(self.identity.table)?;
        let slot = self.free.checked_sub(1).ok_or(Error::Capacity)?;
        let id = self.ids[slot];
        if !ledger.exact_free(id)? {
            return Err(Error::Unknown);
        }
        let sequence = next(self.sequence)?;
        let handle = ledger.reserve_delegated_exact(self.identity.table, id, owner)?;
        self.sequence = sequence;
        self.free = slot;
        self.ids[slot] = 0;
        Ok(LocalPage {
            pool: self.identity,
            handle,
        })
    }

    /// The actual FrameMeta quarantine, references, and zero proof are
    /// authoritative. Failure retains the token and the original obligation.
    /// An exhausted generation becomes permanent rather than re-entering F.
    pub fn reclaim(
        &mut self,
        ledger: &mut Ledger<'_>,
        page: &mut Option<LocalPage>,
        verify: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let p = page.as_ref().ok_or(Error::Stale)?;
        if p.pool != self.identity {
            return Err(Error::Unauthorized);
        }
        ledger.check_delegated(self.identity.table)?;
        if self.free >= self.owned || self.owned > N {
            return Err(Error::Conflict);
        }
        let h = p.handle;
        let sequence = next(self.sequence)?;
        ledger.reclaim(h, verify)?;
        self.sequence = sequence;
        if h.generation() == u64::MAX {
            self.owned -= 1;
        } else {
            self.ids[self.free] = h.index();
            self.free += 1;
        }
        *page = None;
        Ok(())
    }

    fn can_append(&self, count: usize) -> Result<(), Error> {
        if count > N.checked_sub(self.owned).ok_or(Error::Conflict)? {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    // Both helpers follow complete validation in the root gate. No fallible
    // operations occur after the index or the source free list changes.
    fn append(&mut self, batch: Batch) {
        let n = batch.ids().len();
        self.ids[self.free..self.free + n].copy_from_slice(batch.ids());
        self.free += n;
        self.owned += n;
    }

    fn remove_tail(&mut self, n: usize) {
        self.ids[self.free - n..self.free].fill(0);
        self.free -= n;
        self.owned -= n;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Unknown,
    Imported,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    id: u64,
    source: PoolIdentity,
    target: PoolIdentity,
    batch: Batch,
    state: State,
    landed: Option<PoolIdentity>,
}

impl Receipt {
    pub fn state(self) -> State {
        self.state
    }
    pub fn batch(self) -> Batch {
        self.batch
    }
}

/// Root-owned records: all pending, unknown and unacknowledged terminal
/// transfers are retained. Only the root gate may call these methods. The
/// high-water sequence survives record acknowledgment and forbids reissue.
pub struct Custody<const R: usize> {
    boot: u64,
    table: u32,
    registrations: [u64; 4],
    index: DelegationIndex,
    records: [Option<Receipt>; R],
    high: u64,
    generation: u64,
    pool_bytes: usize,
    quotas: QuotaRoot,
    page_requests_issued: bool,
}

const _: () = assert!(
    core::mem::size_of::<Custody<RECORD_MAX>>() - core::mem::size_of::<DelegationIndex>()
        <= METADATA_BYTES
);

impl<const R: usize> Custody<R> {
    pub fn new(boot: u64) -> Result<Self, Error> {
        if boot == 0 || R == 0 || R > RECORD_MAX {
            return Err(Error::Invalid);
        }
        Ok(Self {
            boot,
            table: 0,
            registrations: [0; 4],
            index: DelegationIndex::new(),
            records: [None; R],
            high: 0,
            generation: 1,
            pool_bytes: 0,
            quotas: QuotaRoot::new(),
            page_requests_issued: false,
        })
    }

    /// Boot-time initialization only. Only root may start with an inventory;
    /// all local pools receive IDs exclusively via a transfer. Registering
    /// the root selects delegated mode on the physical ledger and excludes
    /// other books and the legacy allocator for that table. The caller holds
    /// the root boot gate. There is no live registration replacement.
    pub fn register<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        owner: Owner,
        generation: u64,
        initial: &[u32],
    ) -> Result<FreePool<N>, Error> {
        if N == 0
            || N > FRAME_COUNT
            || generation == 0
            || initial.len() > N
            || (owner != Owner::Root && !initial.is_empty())
            || initial.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Invalid);
        }
        if self.registrations[owner as usize] != 0 {
            return Err(Error::Conflict);
        }
        if owner != Owner::Root {
            ledger.check_delegated(self.table)?;
        }
        let generation_next = self.next_optional_generation(1)?;
        let pool_bytes = self
            .pool_bytes
            .checked_add(core::mem::size_of::<FreePool<N>>())
            .ok_or(Error::Capacity)?;
        if Self::book_bytes()
            .checked_add(pool_bytes)
            .ok_or(Error::Capacity)?
            > METADATA_BYTES
        {
            return Err(Error::Capacity);
        }
        for &id in initial {
            if self.owner(id)? != Owner::Root || !ledger.exact_free(id)? {
                return Err(Error::Busy);
            }
        }
        let mut ids = [0; N];
        ids[..initial.len()].copy_from_slice(initial);
        if owner == Owner::Root {
            self.table = ledger.select_delegated()?;
        }
        self.registrations[owner as usize] = generation;
        self.pool_bytes = pool_bytes;
        self.generation = generation_next;
        Ok(FreePool {
            identity: PoolIdentity {
                boot: self.boot,
                owner,
                table: self.table,
                generation,
            },
            ids,
            free: initial.len(),
            owned: initial.len(),
            sequence: 1,
        })
    }

    const fn book_bytes() -> usize {
        core::mem::size_of::<Self>() - core::mem::size_of::<DelegationIndex>()
    }

    /// Candidate transfer/queue row, including registered free-ID stack
    /// backing. The separately charged 64 KiB index is excluded. This does
    /// not account for the rest of the kernel's actual linked queue objects.
    pub fn metadata_bytes(&self) -> usize {
        Self::book_bytes() + self.pool_bytes
    }

    /// Set the real task-group limit once under the boot root gate. Both
    /// dimensions are debited when a business shard registers its accounts.
    pub fn bind_group_quota(
        &mut self,
        group: usize,
        generation: u64,
        pages: u32,
        credits: u32,
    ) -> Result<(), QuotaError> {
        if self.table == 0 {
            return Err(QuotaError::NotReady);
        }
        // Root hard-quota changes invalidate all snapshots. Check exhaustion
        // before mutating the sole root, then publish the version on success.
        let version = self
            .next_optional_generation(1)
            .map_err(|_| QuotaError::Exhausted)?;
        self.quotas.bind_group(GroupDelegation {
            group,
            generation,
            pages,
            credits,
        })?;
        self.generation = version;
        Ok(())
    }

    /// Grant a shard its boot-time allowances and a subset of the actual
    /// ordinary completion slots. The root caller supplies slots from the
    /// protected completion registry and excludes recovery/progress slots.
    pub fn register_shard_quotas<const N: usize>(
        &mut self,
        pool: &FreePool<N>,
        completion_slots: u64,
        grants: &[GroupDelegation],
    ) -> Result<(LocalQuota, LocalQuota), QuotaError> {
        let id = pool.identity();
        self.check_pool(id).map_err(|_| QuotaError::Stale)?;
        // The delegation changes root group allowances and registered slots.
        // No root mutation may occur if its next semantic version is exhausted.
        let version = self
            .next_optional_generation(1)
            .map_err(|_| QuotaError::Exhausted)?;
        let quotas = self.quotas.register(
            self.boot,
            self.table,
            id.owner as u8,
            pool,
            completion_slots,
            grants,
        )?;
        self.generation = version;
        Ok(quotas)
    }

    /// Create the one request ledger for the registered root. The boot owner
    /// retains it under the page admission gate, independently of transfer
    /// custody and local shard lifetimes.
    pub fn take_page_request_ledger<const N: usize>(
        &mut self,
    ) -> Result<PageRequestLedger<N>, QuotaError> {
        if self.table == 0 {
            return Err(QuotaError::NotReady);
        }
        if self.page_requests_issued {
            return Err(QuotaError::Busy);
        }
        let requests = PageRequestLedger::new(self.boot, self.table)?;
        self.page_requests_issued = true;
        Ok(requests)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    // Retained receipts are the sole authority for future root-version demand.
    // Pending can still become UNKNOWN, land, and ACK; UNKNOWN needs landing
    // and ACK; terminal needs ACK. Count under the existing root gate.
    fn next_optional_generation(&self, additional: u64) -> Result<u64, Error> {
        let mut demand = 0u64;
        for receipt in self.records.iter().flatten() {
            let remaining = match receipt.state {
                State::Pending => 3,
                State::Unknown => 2,
                State::Imported | State::Cancelled => 1,
            };
            demand = demand.checked_add(remaining).ok_or(Error::Exhausted)?;
        }
        let required = demand.checked_add(additional).ok_or(Error::Exhausted)?;
        if u64::MAX - self.generation < required {
            return Err(Error::Exhausted);
        }
        next(self.generation)
    }

    pub fn owner(&self, id: u32) -> Result<Owner, Error> {
        self.index.owner(id as usize).map_err(|_| Error::Invalid)
    }

    fn check_pool(&self, pool: PoolIdentity) -> Result<(), Error> {
        if pool.boot != self.boot
            || pool.table != self.table
            || pool.generation == 0
            || self.registrations[pool.owner as usize] != pool.generation
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn record_slot(&self, id: u64) -> Result<usize, Error> {
        if id == 0 {
            return Err(Error::Invalid);
        }
        self.records
            .iter()
            .position(|r| r.is_some_and(|r| r.id == id))
            .ok_or(Error::Stale)
    }

    pub fn query(&self, id: u64) -> Result<Receipt, Error> {
        Ok(self.records[self.record_slot(id)?].unwrap())
    }

    fn check_batch(&self, ledger: &Ledger<'_>, batch: Batch, source: Owner) -> Result<(), Error> {
        for &id in batch.ids() {
            if self.owner(id)? != source {
                return Err(Error::Stale);
            }
            if !ledger.exact_free(id)? {
                return Err(Error::Busy);
            }
        }
        Ok(())
    }

    /// Root→source gate: exact IDs leave source F and enter retained X.
    /// Replay returns the original state, before checking the now-changed F.
    pub fn export<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        id: u64,
        source: &mut FreePool<N>,
        target: PoolIdentity,
        batch: Batch,
    ) -> Result<Receipt, Error> {
        ledger.check_delegated(self.table)?;
        self.check_pool(source.identity)?;
        self.check_pool(target)?;
        if source.identity == target || id == 0 {
            return Err(Error::Invalid);
        }
        if let Ok(old) = self.query(id) {
            return if (old.source, old.target, old.batch) == (source.identity, target, batch) {
                Ok(old)
            } else {
                Err(Error::Conflict)
            };
        }
        if id <= self.high {
            return Err(Error::Stale);
        }
        if id != self.high.checked_add(1).ok_or(Error::Exhausted)? {
            return Err(Error::Invalid);
        }
        let slot = self
            .records
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        if source.tail(batch.ids().len())? != batch {
            return Err(Error::Conflict);
        }
        self.check_batch(ledger, batch, source.identity.owner)?;
        // New EXPORT consumes one version and commits up to three more.
        // Existing receipt replay above needs no new version reservation.
        let generation = self.next_optional_generation(4)?;
        let sequence = next(source.sequence)?;
        let record = Receipt {
            id,
            source: source.identity,
            target,
            batch,
            state: State::Pending,
            landed: None,
        };
        source.remove_tail(batch.ids().len());
        source.sequence = sequence;
        self.records[slot] = Some(record);
        self.high = id;
        self.generation = generation;
        Ok(record)
    }

    pub fn mark_unknown(&mut self, id: u64) -> Result<(), Error> {
        let slot = self.record_slot(id)?;
        let r = self.records[slot].as_mut().unwrap();
        match r.state {
            State::Pending => {
                let generation = next(self.generation)?;
                r.state = State::Unknown;
                self.generation = generation;
            }
            State::Unknown => (),
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }

    /// Root→target gate. Source is not accessed: its IDs were removed by
    /// EXPORT. Local quota/credit and target eligibility remain native gate
    /// obligations, not proof supplied by a model or by this record alone.
    pub fn import<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        id: u64,
        target: &mut FreePool<N>,
    ) -> Result<Receipt, Error> {
        let r = self.query(id)?;
        if r.target != target.identity {
            return Err(Error::Unauthorized);
        }
        self.finish(ledger, id, target, State::Imported, false, || Ok(()))
    }

    pub fn cancel<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        id: u64,
        destination: &mut FreePool<N>,
    ) -> Result<Receipt, Error> {
        self.finish(ledger, id, destination, State::Cancelled, false, || Ok(()))
    }

    /// UNKNOWN remains charged unless the actual authority establishes a
    /// reliable stop/reset or non-import proof. The verifier is a trusted
    /// nonmutating adapter called after all other fallible checks.
    pub fn reconcile_cancel<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        id: u64,
        destination: &mut FreePool<N>,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Receipt, Error> {
        self.finish(ledger, id, destination, State::Cancelled, true, verify)
    }

    fn finish<const N: usize>(
        &mut self,
        ledger: &Ledger<'_>,
        id: u64,
        destination: &mut FreePool<N>,
        terminal: State,
        reconcile: bool,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Receipt, Error> {
        ledger.check_delegated(self.table)?;
        self.check_pool(destination.identity)?;
        let slot = self.record_slot(id)?;
        let mut r = self.records[slot].unwrap();
        if terminal == State::Cancelled
            && destination.identity != r.source
            && destination.identity.owner != Owner::Root
        {
            return Err(Error::Unauthorized);
        }
        match r.state {
            State::Imported | State::Cancelled => {
                return if r.state == terminal && r.landed == Some(destination.identity) {
                    Ok(r)
                } else {
                    Err(Error::Conflict)
                };
            }
            State::Unknown if !reconcile => return Err(Error::Unknown),
            State::Pending if reconcile => return Err(Error::Conflict),
            _ => (),
        }
        destination.can_append(r.batch.ids().len())?;
        self.check_batch(ledger, r.batch, r.source.owner)?;
        let generation = next(self.generation)?;
        let sequence = next(destination.sequence)?;
        verify()?;
        if r.source.owner != destination.identity.owner {
            let mut ids = [0usize; BATCH_MAX];
            for (out, &id) in ids.iter_mut().zip(r.batch.ids()) {
                *out = id as usize;
            }
            self.index
                .reassign_from_ledger(
                    ledger,
                    &ids[..r.batch.ids().len()],
                    r.source.owner,
                    destination.identity.owner,
                )
                .map_err(|_| Error::Conflict)?;
        }
        destination.append(r.batch);
        destination.sequence = sequence;
        self.generation = generation;
        r.state = terminal;
        r.landed = Some(destination.identity);
        self.records[slot] = Some(r);
        Ok(r)
    }

    pub fn ack(&mut self, id: u64) -> Result<(), Error> {
        let slot = self.record_slot(id)?;
        if !matches!(
            self.records[slot].unwrap().state,
            State::Imported | State::Cancelled
        ) {
            return Err(Error::Busy);
        }
        let generation = next(self.generation)?;
        self.records[slot] = None;
        self.generation = generation;
        Ok(())
    }
}

#[cfg(test)]
mod root_version_tests {
    use super::*;
    use crate::frame_meta_v0199::{COUNT, FrameMeta, PAGE, POOL_BYTES, RAM_BYTES, TABLE_BYTES};
    use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
    extern crate std;
    use std::vec;

    fn region(start: u64, len: u64, kind: RegionKind) -> MemoryRegion {
        MemoryRegion {
            start: PhysAddr(start),
            len,
            kind,
        }
    }

    fn ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
        Ledger::initialize(
            rows,
            region(0, RAM_BYTES, RegionKind::Ram),
            [
                region(0, 64 * 1024 * 1024, RegionKind::Reserved),
                region(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
                region(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
                region(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            ],
            &[],
        )
        .unwrap()
    }

    fn registered(ledger: &Ledger<'_>) -> (Custody<4>, FreePool<8>) {
        let mut book = Custody::<4>::new(1).unwrap();
        let ids = [(90 * 1024 * 1024 / PAGE) as u32];
        let _root = book.register::<8>(ledger, Owner::Root, 1, &ids).unwrap();
        let cpu = book.register::<8>(ledger, Owner::Cpu1, 1, &[]).unwrap();
        (book, cpu)
    }

    #[test]
    fn root_version_group_saturation_precedes_mutation() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let (mut book, _) = registered(&l);
        // Fixture-only injection; no production API can reset a version.
        book.generation = u64::MAX;
        assert_eq!(
            book.bind_group_quota(0, 1, 1, 1),
            Err(QuotaError::Exhausted)
        );
        assert_eq!(book.generation(), u64::MAX);
        book.generation = u64::MAX - 1;
        book.bind_group_quota(0, 1, 1, 1).unwrap();
        assert_eq!(book.generation(), u64::MAX);
    }

    #[test]
    fn root_version_shard_saturation_precedes_mutation() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let (mut book, cpu) = registered(&l);
        book.bind_group_quota(0, 1, 1, 1).unwrap();
        let grant = GroupDelegation {
            group: 0,
            generation: 1,
            pages: 1,
            credits: 1,
        };
        book.generation = u64::MAX;
        assert_eq!(
            book.register_shard_quotas(&cpu, 1, &[grant]).err(),
            Some(QuotaError::Exhausted)
        );
        assert_eq!(book.generation(), u64::MAX);
        // After test-only reset, the exact same grant must still be possible.
        book.generation = u64::MAX - 1;
        let (pages, credits) = book.register_shard_quotas(&cpu, 1, &[grant]).unwrap();
        assert_eq!(
            (pages.group_free(0, 1), credits.group_free(0, 1)),
            (Ok(1), Ok(1))
        );
        assert_eq!(book.generation(), u64::MAX);
    }

    #[test]
    fn root_headroom_mixed_receipts_and_optional_changes() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let mut book = Custody::<5>::new(1).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        let mut root = book
            .register::<8>(
                &l,
                Owner::Root,
                1,
                &[first, first + 1, first + 2, first + 3],
            )
            .unwrap();
        let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
        book.bind_group_quota(0, 1, 1, 1).unwrap();
        let grant = GroupDelegation {
            group: 0,
            generation: 1,
            pages: 1,
            credits: 1,
        };
        // Fixture sets a budget, not a pre-existing invalid obligation.
        book.generation = u64::MAX - 14;
        let b = root.tail(1).unwrap();
        book.export(&l, 1, &mut root, cpu.identity(), b).unwrap();
        book.import(&l, 1, &mut cpu).unwrap();
        let b = root.tail(1).unwrap();
        book.export(&l, 2, &mut root, cpu.identity(), b).unwrap();
        book.cancel(&l, 2, &mut root).unwrap();
        let b = root.tail(1).unwrap();
        book.export(&l, 3, &mut root, cpu.identity(), b).unwrap();
        book.mark_unknown(3).unwrap();
        let b = root.tail(1).unwrap();
        let pending = book.export(&l, 4, &mut root, cpu.identity(), b).unwrap();
        let root_before = (root.free(), root.owned(), root.sequence());
        let cpu_before = (cpu.free(), cpu.owned(), cpu.sequence());
        let generation = u64::MAX - 7;
        assert_eq!(book.generation(), generation);
        // 1 Imported + 1 Cancelled + 1 UNKNOWN + 1 Pending needs 7.
        assert_eq!(
            book.register::<8>(&l, Owner::Cpu2, 1, &[]).err(),
            Some(Error::Exhausted)
        );
        assert_eq!(
            book.bind_group_quota(1, 1, 1, 1),
            Err(QuotaError::Exhausted)
        );
        assert_eq!(
            book.register_shard_quotas(&cpu, 1, &[grant]).err(),
            Some(QuotaError::Exhausted)
        );
        let new_batch = root.tail(1).unwrap();
        assert_eq!(
            book.export(&l, 5, &mut root, cpu.identity(), new_batch),
            Err(Error::Exhausted)
        );
        assert_eq!(book.query(5), Err(Error::Stale));
        assert_eq!(
            book.export(&l, 4, &mut root, cpu.identity(), b),
            Ok(pending)
        );
        assert_eq!(
            book.export(&l, 4, &mut root, cpu.identity(), new_batch),
            Err(Error::Conflict)
        );
        book.mark_unknown(3).unwrap();
        assert_eq!(
            book.reconcile_cancel(&l, 3, &mut root, || Err(Error::Busy)),
            Err(Error::Busy)
        );
        assert_eq!(book.query(3).unwrap().state(), State::Unknown);
        assert_eq!(book.generation(), generation);
        assert_eq!((root.free(), root.owned(), root.sequence()), root_before);
        assert_eq!((cpu.free(), cpu.owned(), cpu.sequence()), cpu_before);

        // Direct import skips mark_unknown and frees one optional version.
        let imported = book.import(&l, 4, &mut cpu).unwrap();
        assert_eq!(book.import(&l, 4, &mut cpu), Ok(imported));
        assert_eq!(book.generation(), u64::MAX - 6);
        book.bind_group_quota(1, 1, 1, 1).unwrap();
        book.ack(1).unwrap();
        assert_eq!(book.ack(1), Err(Error::Stale));
        book.ack(2).unwrap();
        let cancelled = book.reconcile_cancel(&l, 3, &mut root, || Ok(())).unwrap();
        assert_eq!(
            book.reconcile_cancel(&l, 3, &mut root, || panic!()),
            Ok(cancelled)
        );
        book.ack(3).unwrap();
        book.ack(4).unwrap();
        assert_eq!(book.generation(), u64::MAX);
        assert_eq!((root.free(), cpu.free()), (2, 2));
        assert!(book.records.iter().all(Option::is_none));
    }

    #[test]
    fn root_version_exhaustion_keeps_unknown_and_local_progress_separate() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut book = Custody::<4>::new(1).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        let mut root = book
            .register::<8>(&l, Owner::Root, 1, &[first, first + 1])
            .unwrap();
        let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
        let batch = root.tail(1).unwrap();
        book.export(&l, 1, &mut root, cpu.identity(), batch)
            .unwrap();
        book.import(&l, 1, &mut cpu).unwrap();
        let last = root.tail(1).unwrap();
        book.export(&l, 2, &mut root, cpu.identity(), last).unwrap();
        // Inject an inconsistent legacy/test-only state after legal admission.
        // New admission cannot create this insufficient-headroom state.
        book.generation = u64::MAX - 1;
        book.mark_unknown(2).unwrap();
        assert_eq!(book.generation(), u64::MAX);
        let seq = root.sequence();
        assert_eq!(
            book.reconcile_cancel(&l, 2, &mut root, || panic!()),
            Err(Error::Exhausted)
        );
        assert_eq!(book.ack(1), Err(Error::Exhausted));
        assert_eq!(book.query(2).unwrap().state(), State::Unknown);
        assert_eq!(book.query(1).unwrap().state(), State::Imported);
        assert_eq!((root.free(), root.sequence()), (0, seq));
        // Already delegated local work does not need a fresh root version.
        let local_seq = cpu.sequence();
        let actor = FrameOwner {
            slot: 1,
            generation: 1,
        };
        let mut page = Some(cpu.reserve(&mut l, actor).unwrap());
        l.quarantine(page.as_ref().unwrap().handle()).unwrap();
        cpu.reclaim(&mut l, &mut page, |_| Ok(())).unwrap();
        assert_eq!(
            (book.generation(), cpu.sequence(), cpu.free()),
            (u64::MAX, local_seq + 2, 1)
        );
        assert_eq!(book.query(2).unwrap().state(), State::Unknown);
    }
}
