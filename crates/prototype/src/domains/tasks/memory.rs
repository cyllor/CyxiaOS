use super::memory_cold::{
    ColdCancelOutcome, ColdKey, ColdReadTicket, ColdRefill, ColdStagedPage, ColdWaiterKey,
    ColdWaiterState,
};
use super::{UNSET, valid_key};
use crate::domains::{Action, Error, ObjectKey, PolicyStamp};
mod private_cpu;
pub const PAGE_BYTES: u64 = 4096;
const ORDINARY_OWNERS: usize = 64;
const OWNERS: usize = ORDINARY_OWNERS + 8;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheHandle {
    pub frame: usize,
    pub generation: u64,
    pub object: ObjectKey,
    pub page: u64,
}
pub trait MemoryBackend {
    fn zero(&mut self, frame: usize) -> Result<(), Error>;
    fn map(
        &mut self,
        owner: ObjectKey,
        address: u64,
        frame: usize,
        writable: bool,
    ) -> Result<(), Error>;
    /// Success certifies all CPU/DMA aliases stopped and required TLB invalidation
    /// completed. It must also succeed when an earlier revoke already completed.
    fn revoke(&mut self, owner: ObjectKey, address: u64, frame: usize) -> Result<(), Error>;
    fn load_cache(&mut self, object: ObjectKey, page: u64, frame: usize) -> Result<(), Error>;
    /// Success proves even an uncertain/failed load has no outstanding writer.
    fn drop_cache(&mut self, handle: CacheHandle) -> Result<(), Error>;
}

/// Explicit opt-in for a synchronous copy from a completed, stable staging
/// page. Verify the full ticket and content identity before copying all bytes.
/// No writer may retain the destination after this call, including on error.
pub trait ColdPageBackend: MemoryBackend {
    fn copy_refill(
        &mut self,
        ticket: ColdReadTicket,
        content: u64,
        frame: usize,
    ) -> Result<(), Error>;
}

/// Copy a stable, complete page into an unpublished frame. No CPU alias or
/// DMA writer may escape the synchronous call, including on failure.
pub trait StagedPageBackend: MemoryBackend {
    fn copy_staged(&mut self, frame: usize, bytes: &[u8; 4096]) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdMapping {
    owner: ObjectKey,
    waiter: ColdWaiterKey,
    backing: ColdKey,
}

impl ColdMapping {
    /// Use for the terminal notification and its eventual drain, after
    /// restore or cancellation has settled this region's obligation.
    pub const fn waiter(self) -> ColdWaiterKey {
        self.waiter
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Free,
    Reserved,
    Retired,
    Committed(ObjectKey),
    Anonymous {
        owner: ObjectKey,
        address: u64,
        mapped: bool,
        uncertain: bool,
    },
    LoadingCache {
        object: ObjectKey,
        page: u64,
    },
    Cache {
        object: ObjectKey,
        page: u64,
        refs: u32,
        dirty: bool,
        pinned: bool,
        stale: bool,
    },
    // One immutable physical page, charged once to its publisher and shared
    // by every read-only alias. This is a bounded F03-D1 host model only; no
    // default native entry, syscall number or KV/ACL admission is bound here.
    SharedImmutable {
        owner: ObjectKey,
        version: u64,
        digest: u64,
        refs: u32,
    },
}
#[derive(Clone, Copy)]
struct Frame {
    kind: Kind,
    generation: u64,
    progress: bool,
}
impl Frame {
    const EMPTY: Self = Self {
        kind: Kind::Free,
        generation: 0,
        progress: false,
    };
}
#[derive(Clone, Copy)]
struct Owner {
    key: ObjectKey,
    quota: usize,
    used: usize,
    progress: bool,
    committed: bool,
}
#[derive(Clone, Copy)]
struct Region {
    owner: ObjectKey,
    base: u64,
    pages: usize,
    writable: bool,
    draining: bool,
    cold: bool,
    private_cpu: bool,
    // Bumped on each read-only alias install/release. A caller's expected
    // generation is a compare-and-swap token, not a reused slot number.
    map_generation: u64,
}
#[derive(Clone, Copy)]
struct SharedAlias {
    owner: ObjectKey,
    address: u64,
    frame: usize,
    version: u64,
    digest: u64,
    map_generation: u64,
    lease_generation: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    pub free_pages: usize,
    pub progress_free_pages: usize,
    pub anonymous_pages: usize,
    pub committed_pages: usize,
    pub cache_pages: usize,
    pub dirty_pages: usize,
    pub reserved_pages: usize,
    pub faults: u64,
    pub zeroed_pages: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub reclaim_calls: u64,
    pub reclaimed_pages: u64,
    pub shared_pages: usize,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReclaimProgress {
    pub released: usize,
    pub remaining: usize,
    pub blocked: bool,
}
/// Maximum simultaneous shared read-only aliases in this bounded model.
pub const SHARED_READ_ONLY_ALIASES: usize = 8;
/// Immutable content identity supplied by the trusted producer. The digest is
/// an opaque model label; this slice neither hashes page bytes nor grants ACLs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedReadOnlyVersion {
    pub owner: ObjectKey,
    pub version: u64,
    pub digest: u64,
}
/// Token for one read-only alias. Every install mints a fresh lease and map
/// generation, so a retired or remapped alias token is always stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedReadOnlyMapping {
    pub owner: ObjectKey,
    pub address: u64,
    pub frame: usize,
    pub version: u64,
    pub digest: u64,
    pub map_generation: u64,
    pub lease_generation: u64,
}
pub struct Memory<const P: usize, const R: usize = 128> {
    frames: [Frame; P],
    owners: [Option<Owner>; OWNERS],
    regions: [Option<Region>; R],
    stamp: PolicyStamp,
    cache_budget: usize,
    cache_grant: usize,
    baseline_grant: usize,
    reclaim_batch: usize,
    reclaim_cursor: usize,
    last_now: u64,
    shared_aliases: [Option<SharedAlias>; SHARED_READ_ONLY_ALIASES],
    shared_lease: u64,
    counters: MemoryStats,
}
impl<const P: usize, const R: usize> Default for Memory<P, R> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const P: usize, const R: usize> Memory<P, R> {
    pub const fn new() -> Self {
        Self {
            frames: [Frame::EMPTY; P],
            owners: [None; OWNERS],
            regions: [None; R],
            stamp: UNSET,
            cache_budget: 256,
            cache_grant: if P < 256 { P } else { 256 },
            baseline_grant: if P < 256 { P } else { 256 },
            reclaim_batch: 16,
            reclaim_cursor: 0,
            last_now: 0,
            shared_aliases: [None; SHARED_READ_ONLY_ALIASES],
            shared_lease: 0,
            counters: MemoryStats {
                free_pages: 0,
                progress_free_pages: 0,
                anonymous_pages: 0,
                committed_pages: 0,
                cache_pages: 0,
                dirty_pages: 0,
                reserved_pages: 0,
                faults: 0,
                zeroed_pages: 0,
                cache_hits: 0,
                cache_misses: 0,
                reclaim_calls: 0,
                reclaimed_pages: 0,
                shared_pages: 0,
            },
        }
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Stale);
        }
        self.last_now = now;
        Ok(())
    }
    fn owner(&self, key: ObjectKey) -> Result<usize, Error> {
        self.owners
            .iter()
            .position(|o| o.is_some_and(|o| o.key == key))
            .ok_or(Error::Stale)
    }
    fn region(&self, key: ObjectKey, address: u64) -> Result<usize, Error> {
        self.regions
            .iter()
            .position(|r| {
                r.is_some_and(|r| {
                    r.owner == key
                        && address >= r.base
                        && address - r.base < (r.pages as u64) * PAGE_BYTES
                })
            })
            .ok_or(Error::NotFound)
    }
    fn ordinary_backing(&self) -> usize {
        self.frames
            .iter()
            .filter(|f| !f.progress && !matches!(f.kind, Kind::Reserved | Kind::Retired))
            .count()
    }
    fn free_frame(&mut self, progress: bool) -> Result<usize, Error> {
        for (i, f) in self.frames.iter_mut().enumerate() {
            if f.kind == Kind::Free && f.progress == progress {
                if let Some(generation) = f.generation.checked_add(1) {
                    f.generation = generation;
                    return Ok(i);
                }
                f.kind = Kind::Retired;
            }
        }
        Err(Error::Capacity)
    }
    pub fn reserve_frames(&mut self, start: usize, count: usize) -> Result<(), Error> {
        let end = start
            .checked_add(count)
            .filter(|end| *end <= P)
            .ok_or(Error::Range)?;
        if self.frames[start..end]
            .iter()
            .any(|f| f.kind != Kind::Free || f.progress)
        {
            return Err(Error::Busy);
        }
        for f in &mut self.frames[start..end] {
            f.kind = Kind::Reserved;
        }
        Ok(())
    }
    pub fn reserve_progress_frames(&mut self, start: usize, count: usize) -> Result<(), Error> {
        let end = start
            .checked_add(count)
            .filter(|end| *end <= P)
            .ok_or(Error::Range)?;
        if self.frames[start..end]
            .iter()
            .any(|f| f.kind != Kind::Free || f.progress)
        {
            return Err(Error::Busy);
        }
        for f in &mut self.frames[start..end] {
            f.progress = true;
        }
        Ok(())
    }
    fn register(&mut self, key: ObjectKey, quota: usize, progress: bool) -> Result<(), Error> {
        valid_key(key)?;
        if quota == 0 || quota > P {
            return Err(Error::Range);
        }
        if self.owners.iter().flatten().any(|o| o.key.id == key.id) {
            return Err(Error::Exists);
        }
        let range = if progress {
            ORDINARY_OWNERS..OWNERS
        } else {
            0..ORDINARY_OWNERS
        };
        let i = range
            .into_iter()
            .find(|i| self.owners[*i].is_none())
            .ok_or(Error::Capacity)?;
        self.owners[i] = Some(Owner {
            key,
            quota,
            used: 0,
            progress,
            committed: false,
        });
        Ok(())
    }
    pub fn register_owner(&mut self, key: ObjectKey, quota: usize) -> Result<(), Error> {
        self.register(key, quota, false)
    }
    pub fn register_progress_owner(&mut self, key: ObjectKey, quota: usize) -> Result<(), Error> {
        self.register(key, quota, true)
    }
    /// Reserve actual backing before a contract is reported Created. Unmapped
    /// committed pages remain private to this generation until owner teardown.
    pub fn commit_pages(&mut self, key: ObjectKey) -> Result<(), Error> {
        let oi = self.owner(key)?;
        let owner = self.owners[oi].ok_or(Error::Stale)?;
        if owner.used != 0 || owner.committed {
            return Err(Error::Conflict);
        }
        if self
            .frames
            .iter()
            .filter(|f| {
                f.kind == Kind::Free && f.progress == owner.progress && f.generation != u64::MAX
            })
            .take(owner.quota)
            .count()
            < owner.quota
        {
            return Err(Error::Capacity);
        }
        // Complete preflight before mutation, then stop after the exact
        // number of first-fit frames. No partial commitment on shortage.
        let mut left = owner.quota;
        for f in &mut self.frames {
            if f.kind == Kind::Free && f.progress == owner.progress && f.generation != u64::MAX {
                f.kind = Kind::Committed(key);
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        self.owners[oi].as_mut().ok_or(Error::Stale)?.committed = true;
        Ok(())
    }
    pub fn unregister_owner(&mut self, key: ObjectKey) -> Result<(), Error> {
        let oi = self.owner(key)?;
        if self.owners[oi].is_some_and(|o| o.used != 0)
            || self.regions.iter().flatten().any(|r| r.owner == key)
        {
            return Err(Error::Busy);
        }
        for f in &mut self.frames {
            if f.kind == Kind::Committed(key) {
                f.kind = Kind::Free;
            }
        }
        self.owners[oi] = None;
        Ok(())
    }
    pub fn reserve(
        &mut self,
        key: ObjectKey,
        base: u64,
        pages: usize,
        writable: bool,
    ) -> Result<(), Error> {
        self.owner(key)?;
        if base == 0 || !base.is_multiple_of(PAGE_BYTES) || pages == 0 {
            return Err(Error::Range);
        }
        let bytes = u64::try_from(pages)
            .ok()
            .and_then(|n| n.checked_mul(PAGE_BYTES))
            .ok_or(Error::Range)?;
        let end = base.checked_add(bytes).ok_or(Error::Range)?;
        if self.regions.iter().flatten().any(|r| {
            r.owner == key && base < r.base + (r.pages as u64) * PAGE_BYTES && r.base < end
        }) {
            return Err(Error::Conflict);
        }
        *self
            .regions
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Error::Capacity)? = Some(Region {
            owner: key,
            base,
            pages,
            writable,
            draining: false,
            cold: false,
            private_cpu: false,
            map_generation: 0,
        });
        Ok(())
    }
    pub fn fault(
        &mut self,
        key: ObjectKey,
        address: u64,
        write: bool,
        backend: &mut impl MemoryBackend,
    ) -> Result<usize, Error> {
        let oi = self.owner(key)?;
        let r = self.regions[self.region(key, address)?].ok_or(Error::NotFound)?;
        if r.draining {
            return Err(Error::Busy);
        }
        if write && !r.writable {
            return Err(Error::Auth);
        }
        if r.cold {
            return Err(Error::NotReady);
        }
        let page = address / PAGE_BYTES * PAGE_BYTES;
        if let Some(alias) = self
            .shared_aliases
            .iter()
            .flatten()
            .find(|a| a.owner == key && a.address == page)
        {
            // An existing read-only shared alias is the mapping itself; a
            // write is never upgraded in place and must go through a private
            // COW path that this slice does not implement.
            return if write {
                Err(Error::Auth)
            } else {
                Ok(alias.frame)
            };
        }
        for (i, f) in self.frames.iter().enumerate() {
            if let Kind::Anonymous {
                owner,
                address,
                mapped,
                uncertain,
            } = f.kind
                && owner == key
                && address == page
            {
                return if mapped && !uncertain {
                    Ok(i)
                } else {
                    Err(Error::NotReady)
                };
            }
        }
        if r.private_cpu {
            // Only the growth transaction may prepare or publish these pages.
            return Err(Error::NotReady);
        }
        self.install_anonymous(oi, r, page, backend, |backend, frame| backend.zero(frame))
    }

    fn install_anonymous<B: MemoryBackend>(
        &mut self,
        oi: usize,
        r: Region,
        page: u64,
        backend: &mut B,
        initialize: impl FnOnce(&mut B, usize) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let key = r.owner;
        let owner = self.owners[oi].ok_or(Error::Stale)?;
        if owner.used >= owner.quota {
            return Err(Error::Budget);
        }
        let frame = if owner.committed {
            let (i, f) = self
                .frames
                .iter_mut()
                .enumerate()
                .find(|(_, f)| f.kind == Kind::Committed(key))
                .ok_or(Error::Capacity)?;
            f.generation = f.generation.checked_add(1).ok_or(Error::Overflow)?;
            i
        } else {
            self.free_frame(owner.progress)?
        };
        initialize(backend, frame)?;
        if !r.cold {
            self.counters.zeroed_pages = self.counters.zeroed_pages.saturating_add(1);
        }
        self.frames[frame].kind = Kind::Anonymous {
            owner: key,
            address: page,
            mapped: false,
            uncertain: !r.private_cpu,
        };
        self.owners[oi].as_mut().ok_or(Error::Stale)?.used += 1;
        if r.private_cpu {
            return Ok(frame);
        }
        self.counters.faults = self.counters.faults.saturating_add(1);
        backend.map(key, page, frame, r.writable)?;
        self.frames[frame].kind = Kind::Anonymous {
            owner: key,
            address: page,
            mapped: true,
            uncertain: false,
        };
        Ok(frame)
    }

    /// Reserve one private ordinary page and join its existing backing read.
    /// The original region conflict check runs before any waiter admission.
    /// Until restoration or cancellation, ordinary faults cannot zero-fill it.
    pub fn reserve_cold(
        &mut self,
        owner: ObjectKey,
        address: u64,
        writable: bool,
        backing: ColdKey,
        request_key: u64,
        cold: &mut ColdRefill,
    ) -> Result<ColdMapping, Error> {
        let account = self.owners[self.owner(owner)?].ok_or(Error::Stale)?;
        if account.progress || account.committed {
            return Err(Error::Auth);
        }
        let map_gen = self.shared_lease.checked_add(1).ok_or(Error::Overflow)?;
        self.reserve(owner, address, 1, writable)?;
        let ri = self.region(owner, address)?;
        let waiter = ColdWaiterKey {
            map_id: address,
            map_gen,
            request_key,
        };
        if let Err(error) = cold.request_refill(backing, waiter) {
            self.regions[ri] = None;
            return Err(error);
        }
        let region = self.regions[ri].as_mut().ok_or(Error::Stale)?;
        region.cold = true;
        region.map_generation = map_gen;
        self.shared_lease = map_gen;
        Ok(ColdMapping {
            owner,
            waiter,
            backing,
        })
    }

    fn cold_region(&self, map: ColdMapping) -> Result<usize, Error> {
        let ri = self
            .region(map.owner, map.waiter.map_id)
            .map_err(|_| Error::Stale)?;
        let r = self.regions[ri].ok_or(Error::Stale)?;
        if !r.cold
            || r.draining
            || r.base != map.waiter.map_id
            || r.map_generation != map.waiter.map_gen
        {
            return Err(Error::Stale);
        }
        Ok(ri)
    }

    /// The staging page remains separately charged to K. This private copy
    /// uses the normal owner quota, frame allocator, publication and revoke.
    pub fn restore_cold(
        &mut self,
        map: ColdMapping,
        ticket: ColdReadTicket,
        cold: &mut ColdRefill,
        backend: &mut impl ColdPageBackend,
    ) -> Result<usize, Error> {
        self.restore_from(map, ticket, cold, backend, |backend, content, frame| {
            backend.copy_refill(ticket, content, frame)
        })
    }

    /// Use the ordinary staged-page backend with a completed cold read.
    /// The bytes cannot be substituted between ticket verification and copy.
    pub fn restore_staged_cold(
        &mut self,
        map: ColdMapping,
        source: &ColdStagedPage<'_>,
        cold: &mut ColdRefill,
        backend: &mut impl StagedPageBackend,
    ) -> Result<usize, Error> {
        self.restore_from(
            map,
            source.ticket,
            cold,
            backend,
            |backend, content, frame| {
                if source.content != content {
                    return Err(Error::Stale);
                }
                backend.copy_staged(frame, source.bytes)
            },
        )
    }

    fn restore_from<B: MemoryBackend>(
        &mut self,
        map: ColdMapping,
        ticket: ColdReadTicket,
        cold: &mut ColdRefill,
        backend: &mut B,
        copy: impl FnOnce(&mut B, u64, usize) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let ri = self.cold_region(map)?;
        let region = self.regions[ri].ok_or(Error::Stale)?;
        let oi = self.owner(map.owner)?;
        let owner = self.owners[oi].ok_or(Error::Stale)?;
        if owner.progress || owner.committed || ticket.key != map.backing {
            return Err(Error::Stale);
        }
        if self.frames.iter().any(|f| {
            matches!(f.kind,
            Kind::Anonymous { owner, address, .. } if owner == map.owner && address == region.base)
        }) {
            // A previous map may have had effects despite returning an error.
            // Require ordinary revoke before the frame can be reused.
            return Err(Error::Conflict);
        }
        let content = cold.ready_for_install(map.waiter, ticket)?;
        let frame =
            self.install_anonymous(oi, region, region.base, backend, |backend, frame| {
                copy(backend, content, frame)
            })?;
        cold.finish_waiter(map.waiter, region.map_generation, true)?;
        self.regions[ri].as_mut().ok_or(Error::Stale)?.cold = false;
        Ok(frame)
    }

    /// Close admission before normal unmap. A final in-flight cancellation
    /// leaves the original I/O owner responsible for confirming exact stop.
    pub fn cancel_cold(
        &mut self,
        map: ColdMapping,
        cold: &mut ColdRefill,
    ) -> Result<Option<ColdCancelOutcome>, Error> {
        let ri = self.cold_region(map)?;
        let outcome = match cold.waiter_state(map.waiter) {
            Some(ColdWaiterState::FaultWait | ColdWaiterState::Refilling) => {
                Some(cold.cancel_waiter(map.waiter)?)
            }
            Some(_) => None,
            None => return Err(Error::Stale),
        };
        let r = self.regions[ri].as_mut().ok_or(Error::Stale)?;
        r.draining = true;
        r.cold = false;
        Ok(outcome)
    }

    pub fn resident(&self, key: ObjectKey, address: u64) -> Result<usize, Error> {
        self.owner(key)?;
        let r = self.regions[self.region(key, address)?].ok_or(Error::NotFound)?;
        if r.draining {
            return Err(Error::Busy);
        }
        let page = address / PAGE_BYTES * PAGE_BYTES;
        if let Some(alias) = self
            .shared_aliases
            .iter()
            .flatten()
            .find(|a| a.owner == key && a.address == page)
        {
            return Ok(alias.frame);
        }
        self.frames.iter().position(|f|matches!(f.kind,Kind::Anonymous{owner,address,mapped:true,uncertain:false} if owner==key && address==page)).ok_or(Error::NotReady)
    }
    fn shared_alias(&self, mapping: SharedReadOnlyMapping) -> Result<usize, Error> {
        self.shared_aliases
            .iter()
            .position(|a| {
                a.is_some_and(|a| {
                    a.owner == mapping.owner
                        && a.address == mapping.address
                        && a.frame == mapping.frame
                        && a.version == mapping.version
                        && a.digest == mapping.digest
                        && a.map_generation == mapping.map_generation
                        && a.lease_generation == mapping.lease_generation
                })
            })
            .ok_or(Error::Stale)
    }
    /// Publish one immutable physical page for `owner`. Repeating the same
    /// version and digest is idempotent; a different digest conflicts.
    ///
    /// This is a bounded F03-D1 host model: it has no default native entry,
    /// no capability/ACL admission and no KV/ResidencyRequest state.
    pub fn publish_shared_read_only(
        &mut self,
        owner: ObjectKey,
        version: u64,
        digest: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        let oi = self.owner(owner)?;
        if version == 0 || digest == 0 {
            return Err(Error::Format);
        }
        for f in &self.frames {
            if let Kind::SharedImmutable {
                owner: existing,
                version: existing_version,
                digest: existing_digest,
                ..
            } = f.kind
                && existing == owner
                && existing_version == version
            {
                return if existing_digest == digest {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            }
        }
        let row = self.owners[oi].ok_or(Error::Stale)?;
        if row.used >= row.quota {
            return Err(Error::Budget);
        }
        let frame = self.free_frame(row.progress)?;
        backend.zero(frame)?;
        self.counters.zeroed_pages = self.counters.zeroed_pages.saturating_add(1);
        self.frames[frame].kind = Kind::SharedImmutable {
            owner,
            version,
            digest,
            refs: 0,
        };
        self.owners[oi].as_mut().ok_or(Error::Stale)?.used += 1;
        Ok(())
    }
    /// Install a read-only alias in a single-page read-only region. The
    /// expected generation is a compare-and-swap token: an old value is
    /// rejected before any mapping effect. Version and digest must match the
    /// immutable backing exactly.
    pub fn map_shared_read_only(
        &mut self,
        owner: ObjectKey,
        address: u64,
        expected_map_generation: u64,
        version: u64,
        digest: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<SharedReadOnlyMapping, Error> {
        self.owner(owner)?;
        let ri = self.region(owner, address)?;
        let region = self.regions[ri].ok_or(Error::NotFound)?;
        if region.draining || region.cold {
            return Err(Error::Busy);
        }
        if region.writable {
            return Err(Error::Auth);
        }
        if region.pages != 1 || region.base != address {
            return Err(Error::Range);
        }
        if region.map_generation != expected_map_generation {
            return Err(Error::Stale);
        }
        if self
            .shared_aliases
            .iter()
            .flatten()
            .any(|a| a.owner == owner && a.address == address)
            || self.frames.iter().any(|f| {
                matches!(f.kind, Kind::Anonymous { owner: o, address: a, .. }
                    if o == owner && a == address)
            })
        {
            return Err(Error::Conflict);
        }
        let frame = self
            .frames
            .iter()
            .position(|f| {
                matches!(f.kind, Kind::SharedImmutable { owner: o, version: v, digest: d, .. }
                    if o == owner && v == version && d == digest)
            })
            .ok_or(Error::Stale)?;
        let slot = self
            .shared_aliases
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let lease = self.shared_lease.checked_add(1).ok_or(Error::Overflow)?;
        let map_generation = expected_map_generation
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let next_refs = match &self.frames[frame].kind {
            Kind::SharedImmutable { refs, .. } => refs.checked_add(1).ok_or(Error::Overflow)?,
            _ => return Err(Error::Stale),
        };
        backend.map(owner, address, frame, false)?;
        match &mut self.frames[frame].kind {
            Kind::SharedImmutable { refs, .. } => *refs = next_refs,
            _ => return Err(Error::Stale),
        }
        self.regions[ri]
            .as_mut()
            .ok_or(Error::NotFound)?
            .map_generation = map_generation;
        self.shared_aliases[slot] = Some(SharedAlias {
            owner,
            address,
            frame,
            version,
            digest,
            map_generation,
            lease_generation: lease,
        });
        self.shared_lease = lease;
        Ok(SharedReadOnlyMapping {
            owner,
            address,
            frame,
            version,
            digest,
            map_generation,
            lease_generation: lease,
        })
    }
    /// Validate a live read-only alias token. Any write attempt is refused;
    /// a released, remapped or version-mismatched token is Stale. This host
    /// gate does not stand in for a real PTE/TLB/cache proof.
    pub fn check_shared_read_only(
        &self,
        mapping: SharedReadOnlyMapping,
        write: bool,
    ) -> Result<(), Error> {
        self.shared_alias(mapping)?;
        if write {
            return Err(Error::Auth);
        }
        let region = self
            .regions
            .iter()
            .flatten()
            .find(|r| {
                r.owner == mapping.owner
                    && mapping.address >= r.base
                    && mapping.address - r.base < (r.pages as u64) * PAGE_BYTES
            })
            .ok_or(Error::Stale)?;
        if region.writable || region.map_generation != mapping.map_generation {
            return Err(Error::Stale);
        }
        match self.frames.get(mapping.frame).map(|f| f.kind) {
            Some(Kind::SharedImmutable {
                owner,
                version,
                digest,
                refs,
            }) if owner == mapping.owner
                && version == mapping.version
                && digest == mapping.digest
                && refs != 0 =>
            {
                Ok(())
            }
            _ => Err(Error::Stale),
        }
    }
    /// Retire one alias after its revoke/invalidation is proven. The last
    /// alias returns the immutable backing to the owner's free pool; the
    /// region generation advances so no old token can be replayed.
    pub fn release_shared_read_only(
        &mut self,
        mapping: SharedReadOnlyMapping,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        let slot = self.shared_alias(mapping)?;
        let ri = self.region(mapping.owner, mapping.address)?;
        let next_generation = self.regions[ri]
            .ok_or(Error::NotFound)?
            .map_generation
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let refs = match &self.frames.get(mapping.frame).map(|f| f.kind) {
            Some(Kind::SharedImmutable { refs, .. }) => {
                refs.checked_sub(1).ok_or(Error::Conflict)?
            }
            _ => return Err(Error::Stale),
        };
        let oi = self.owner(mapping.owner)?;
        backend.revoke(mapping.owner, mapping.address, mapping.frame)?;
        self.shared_aliases[slot] = None;
        self.regions[ri]
            .as_mut()
            .ok_or(Error::NotFound)?
            .map_generation = next_generation;
        if refs == 0 {
            backend.zero(mapping.frame)?;
            self.counters.zeroed_pages = self.counters.zeroed_pages.saturating_add(1);
            self.frames[mapping.frame].kind = Kind::Free;
            self.owners[oi].as_mut().ok_or(Error::Stale)?.used -= 1;
        } else {
            match &mut self.frames[mapping.frame].kind {
                Kind::SharedImmutable { refs: current, .. } => *current = refs,
                _ => return Err(Error::Stale),
            }
        }
        Ok(())
    }
    pub fn unmap_step(
        &mut self,
        key: ObjectKey,
        base: u64,
        maximum: usize,
        backend: &mut impl MemoryBackend,
    ) -> Result<ReclaimProgress, Error> {
        self.unmap_region(key, base, maximum, None, backend)
    }

    fn unmap_region(
        &mut self,
        key: ObjectKey,
        base: u64,
        maximum: usize,
        private_generation: Option<u64>,
        backend: &mut impl MemoryBackend,
    ) -> Result<ReclaimProgress, Error> {
        let oi = self.owner(key)?;
        if maximum == 0 {
            return Err(Error::Range);
        }
        let ri = self
            .regions
            .iter()
            .position(|r| r.is_some_and(|r| r.owner == key && r.base == base))
            .ok_or(Error::NotFound)?;
        let region = self.regions[ri].ok_or(Error::Stale)?;
        if region.cold || region.private_cpu && private_generation.is_none() {
            return Err(Error::Busy);
        }
        if private_generation.is_some_and(|g| !region.private_cpu || g != region.map_generation) {
            return Err(Error::Stale);
        }
        if self.shared_aliases.iter().flatten().any(|a| {
            a.owner == key
                && a.address >= base
                && a.address < base + (self.regions[ri].map_or(0, |r| r.pages) as u64) * PAGE_BYTES
        }) {
            // A shared alias has its own release door and generation. The
            // anonymous unmap path must not drop its Mapping reference.
            return Err(Error::Busy);
        }
        self.regions[ri].as_mut().ok_or(Error::NotFound)?.draining = true;
        let r = self.regions[ri].ok_or(Error::NotFound)?;
        let end = base + (r.pages as u64) * PAGE_BYTES;
        let committed = self.owners[oi].ok_or(Error::Stale)?.committed;
        let mut released = 0;
        for i in 0..P {
            if released == maximum {
                break;
            }
            if let Kind::Anonymous {
                owner,
                address,
                mapped,
                uncertain,
            } = self.frames[i].kind
                && owner == key
                && address >= base
                && address < end
            {
                if mapped || uncertain {
                    backend.revoke(key, address, i)?;
                }
                self.frames[i].kind = Kind::Anonymous {
                    owner: key,
                    address,
                    mapped: false,
                    uncertain: true,
                };
                backend.zero(i)?;
                self.counters.zeroed_pages = self.counters.zeroed_pages.saturating_add(1);
                self.frames[i].kind = if committed {
                    Kind::Committed(key)
                } else {
                    Kind::Free
                };
                self.owners[oi].as_mut().ok_or(Error::Stale)?.used -= 1;
                released += 1;
            }
        }
        let remaining=self.frames.iter().filter(|f|matches!(f.kind,Kind::Anonymous{owner,address,..} if owner==key && address>=base && address<end)).count();
        if remaining == 0 {
            self.regions[ri] = None;
        }
        Ok(ReclaimProgress {
            released,
            remaining,
            blocked: false,
        })
    }
    pub fn configure_cache_baseline(&mut self, grant: u32) -> Result<(), Error> {
        if grant as usize > self.ordinary_backing() {
            return Err(Error::Budget);
        }
        self.baseline_grant = grant as usize;
        Ok(())
    }
    pub fn install_cache(
        &mut self,
        pages: u32,
        batch: u16,
        stamp: PolicyStamp,
        now: u64,
    ) -> Result<(), Error> {
        self.install_cache_partition(pages, batch, pages, self.baseline_grant as u32, stamp, now)
    }
    pub fn install_cache_partition(
        &mut self,
        pages: u32,
        batch: u16,
        grant: u32,
        baseline: u32,
        stamp: PolicyStamp,
        now: u64,
    ) -> Result<(), Error> {
        self.validate_cache_partition(pages, batch, grant, baseline, stamp, now)?;
        self.time(now)?;
        self.stamp = stamp;
        self.cache_budget = pages as usize;
        self.cache_grant = grant as usize;
        self.baseline_grant = baseline as usize;
        self.reclaim_batch = usize::from(batch);
        Ok(())
    }
    pub fn validate_cache_partition(
        &self,
        pages: u32,
        batch: u16,
        grant: u32,
        baseline: u32,
        stamp: PolicyStamp,
        now: u64,
    ) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Stale);
        }
        Action::Cache { pages, batch }.validate()?;
        self.stamp.accepts(stamp, now)?;
        if stamp.version == self.stamp.version
            && (pages as usize != self.cache_budget
                || grant as usize != self.cache_grant
                || baseline as usize != self.baseline_grant
                || usize::from(batch) != self.reclaim_batch)
        {
            return Err(Error::Conflict);
        }
        if grant > pages
            || grant as usize > self.ordinary_backing()
            || baseline as usize > self.ordinary_backing()
        {
            return Err(Error::Budget);
        }
        Ok(())
    }
    fn cache_limits(&self, now: u64) -> (usize, usize) {
        if self.stamp.live(now) {
            (self.cache_grant, self.reclaim_batch)
        } else {
            (self.baseline_grant, 16)
        }
    }
    fn found_cache(&self, object: ObjectKey, page: u64) -> Result<Option<CacheHandle>, Error> {
        for (i, f) in self.frames.iter().enumerate() {
            match f.kind {
                Kind::Cache {
                    object: o,
                    page: p,
                    stale: false,
                    ..
                } if object == o && page == p => {
                    return Ok(Some(CacheHandle {
                        frame: i,
                        generation: f.generation,
                        object,
                        page,
                    }));
                }
                Kind::LoadingCache { object: o, page: p } if object == o && page == p => {
                    return Err(Error::NotReady);
                }
                _ => {}
            }
        }
        Ok(None)
    }
    pub fn lookup_cache(
        &mut self,
        object: ObjectKey,
        page: u64,
        now: u64,
    ) -> Result<Option<CacheHandle>, Error> {
        self.time(now)?;
        valid_key(object)?;
        let found = self.found_cache(object, page)?;
        if found.is_some() {
            self.counters.cache_hits = self.counters.cache_hits.saturating_add(1);
        } else {
            self.counters.cache_misses = self.counters.cache_misses.saturating_add(1);
        }
        Ok(found)
    }
    pub fn cache_page(
        &mut self,
        object: ObjectKey,
        page: u64,
        now: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<CacheHandle, Error> {
        self.cache_with(object, page, now, backend, false, |backend, frame| {
            backend.load_cache(object, page, frame)
        })
    }

    /// The loader already completed outside the owner gate. On pressure,
    /// retire at most one eligible page before admitting the staged bytes.
    /// No post-load error causes another I/O or an unproved frame reuse.
    pub fn cache_staged_page(
        &mut self,
        object: ObjectKey,
        page: u64,
        now: u64,
        bytes: &[u8; 4096],
        backend: &mut impl StagedPageBackend,
    ) -> Result<CacheHandle, Error> {
        self.cache_with(object, page, now, backend, true, |backend, frame| {
            backend.copy_staged(frame, bytes)
        })
    }

    fn cache_with<B: MemoryBackend>(
        &mut self,
        object: ObjectKey,
        page: u64,
        now: u64,
        backend: &mut B,
        staged: bool,
        load: impl FnOnce(&mut B, usize) -> Result<(), Error>,
    ) -> Result<CacheHandle, Error> {
        self.time(now)?;
        valid_key(object)?;
        if let Some(handle) = self.found_cache(object, page)? {
            self.counters.cache_hits = self.counters.cache_hits.saturating_add(1);
            return Ok(handle);
        }
        self.counters.cache_misses = self.counters.cache_misses.saturating_add(1);
        let grant = self.cache_limits(now).0;
        let mut usage = self.stats();
        if staged && grant > 0 && (usage.cache_pages >= grant || usage.free_pages == 0) {
            let progress = self.reclaim_for_fault(now, backend)?;
            usage.cache_pages -= progress.released;
        }
        if usage.cache_pages >= grant {
            return Err(Error::Again);
        }
        let frame = self.free_frame(false)?;
        self.frames[frame].kind = Kind::LoadingCache { object, page };
        let handle = CacheHandle {
            frame,
            generation: self.frames[frame].generation,
            object,
            page,
        };
        load(backend, frame)?;
        self.frames[frame].kind = Kind::Cache {
            object,
            page,
            refs: 0,
            dirty: false,
            pinned: false,
            stale: false,
        };
        Ok(handle)
    }
    fn cache_mut(&mut self, h: CacheHandle) -> Result<&mut Kind, Error> {
        let f = self.frames.get_mut(h.frame).ok_or(Error::Stale)?;
        if f.generation != h.generation {
            return Err(Error::Stale);
        }
        if !matches!(f.kind,Kind::Cache{object,page,..} if object==h.object && page==h.page) {
            return Err(Error::Stale);
        }
        Ok(&mut f.kind)
    }
    pub fn hold_cache(&mut self, h: CacheHandle) -> Result<(), Error> {
        if let Kind::Cache { refs, stale, .. } = self.cache_mut(h)? {
            if *stale {
                return Err(Error::Stale);
            }
            *refs = refs.checked_add(1).ok_or(Error::Overflow)?;
        }
        Ok(())
    }
    pub fn release_cache(&mut self, h: CacheHandle) -> Result<(), Error> {
        if let Kind::Cache { refs, .. } = self.cache_mut(h)? {
            *refs = refs.checked_sub(1).ok_or(Error::Conflict)?;
        }
        Ok(())
    }
    pub fn dirty_cache(&mut self, h: CacheHandle, dirty: bool) -> Result<(), Error> {
        if let Kind::Cache { dirty: value, .. } = self.cache_mut(h)? {
            *value = dirty;
        }
        Ok(())
    }
    pub fn pin_cache(&mut self, h: CacheHandle, pinned: bool) -> Result<(), Error> {
        if let Kind::Cache { pinned: value, .. } = self.cache_mut(h)? {
            *value = pinned;
        }
        Ok(())
    }
    pub fn invalidate_cache(&mut self, key: ObjectKey) {
        for f in &mut self.frames {
            if let Kind::Cache { object, stale, .. } = &mut f.kind
                && *object == key
            {
                *stale = true;
            }
        }
    }
    pub fn invalidate_all_cache(&mut self) {
        for f in &mut self.frames {
            if let Kind::Cache { stale, .. } = &mut f.kind {
                *stale = true;
            }
        }
    }
    pub fn reclaim_step(
        &mut self,
        pressure_pages: usize,
        now: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<ReclaimProgress, Error> {
        self.reclaim_bounded(pressure_pages, now, usize::MAX, backend)
    }

    /// Synchronous fault recovery has a one-page release budget. Idle
    /// cleanup keeps its independently configured batch.
    pub fn reclaim_for_fault(
        &mut self,
        now: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<ReclaimProgress, Error> {
        self.reclaim_bounded(1, now, 1, backend)
    }

    fn reclaim_bounded(
        &mut self,
        pressure_pages: usize,
        now: u64,
        maximum: usize,
        backend: &mut impl MemoryBackend,
    ) -> Result<ReclaimProgress, Error> {
        self.time(now)?;
        let (grant, batch) = self.cache_limits(now);
        let batch = batch.min(maximum);
        // A failed synchronous load still owns its frame until drop_cache
        // proves stop. Both it and stale pages need idle cleanup even below
        // the grant. Neither debt is paid by dropping a healthy cache hit.
        let mut resident = 0usize;
        let mut cleanup = 0usize;
        for frame in &self.frames {
            match frame.kind {
                Kind::Cache { stale, .. } => cleanup += usize::from(stale),
                Kind::LoadingCache { .. } => cleanup += 1,
                _ => continue,
            }
            resident += 1;
        }
        let pressure = resident
            .saturating_sub(grant)
            .max(pressure_pages.min(resident));
        self.counters.reclaim_calls = self.counters.reclaim_calls.saturating_add(1);
        let mut released = 0;
        let start = self.reclaim_cursor;
        // Each successful cleanup also relieves pressure. Only a remaining
        // pressure target permits the second pass over clean, live pages.
        for cleanup_pass in [true, false] {
            let limit = batch.min(if cleanup_pass { cleanup } else { pressure });
            for offset in 0..P {
                if released >= limit {
                    break;
                }
                let i = (start + offset) % P;
                let f = self.frames[i];
                let (object, page) = match f.kind {
                    Kind::Cache {
                        object,
                        page,
                        refs: 0,
                        dirty: false,
                        pinned: false,
                        stale,
                    } if stale == cleanup_pass => (object, page),
                    Kind::LoadingCache { object, page } if cleanup_pass => (object, page),
                    _ => continue,
                };
                // An uncertain stop retains this exact generation. Resume
                // from the next candidate so one blocked load cannot starve
                // every other cleanup attempt.
                self.reclaim_cursor = (i + 1) % P;
                backend.drop_cache(CacheHandle {
                    frame: i,
                    generation: f.generation,
                    object,
                    page,
                })?;
                self.frames[i].kind = Kind::Free;
                cleanup -= usize::from(cleanup_pass);
                released += 1;
                self.counters.reclaimed_pages = self.counters.reclaimed_pages.saturating_add(1);
            }
        }
        let remaining = pressure.saturating_sub(released).max(cleanup);
        Ok(ReclaimProgress {
            released,
            remaining,
            blocked: remaining != 0 && released < batch,
        })
    }
    pub fn owner_pages(&self, key: ObjectKey) -> Result<usize, Error> {
        Ok(self.owners[self.owner(key)?].ok_or(Error::Stale)?.used)
    }
    pub fn owner_quota(&self, key: ObjectKey) -> Result<usize, Error> {
        Ok(self.owners[self.owner(key)?].ok_or(Error::Stale)?.quota)
    }
    pub fn cache_policy(&self, now: u64) -> (u32, u16) {
        if self.stamp.live(now) {
            (self.cache_budget as u32, self.reclaim_batch as u16)
        } else {
            (256, 16)
        }
    }
    pub fn cache_authorized_pages(&self, now: u64) -> usize {
        self.cache_limits(now).0
    }
    pub fn progress_free_pages(&self) -> usize {
        self.frames
            .iter()
            .filter(|f| f.progress && f.kind == Kind::Free)
            .count()
    }
    pub fn stats(&self) -> MemoryStats {
        let mut s = self.counters;
        for f in &self.frames {
            match f.kind {
                Kind::Free if f.progress => s.progress_free_pages += 1,
                Kind::Free => s.free_pages += 1,
                Kind::Anonymous { .. } => s.anonymous_pages += 1,
                Kind::Committed(_) => s.committed_pages += 1,
                Kind::Reserved | Kind::Retired => s.reserved_pages += 1,
                Kind::LoadingCache { .. } => s.cache_pages += 1,
                Kind::Cache { dirty, .. } => {
                    s.cache_pages += 1;
                    s.dirty_pages += usize::from(dirty);
                }
                Kind::SharedImmutable { .. } => s.shared_pages += 1,
            }
        }
        s
    }
}
