//! Bounded immutable business views over the shared ordered-data redo journal.
//! Mutable journal/disk ownership is borrowed per operation, never duplicated.
use super::{Action, Error, ObjectKey, PolicyStamp};
use crate::journal::{self, AfterImage, BlockDevice, Journal, Scratch};
use crate::storage::{
    BITMAP_START, BLOCK_SIZE, BOOT_INODE, BUSINESS_INODE_COUNT, DATA_START, DirectoryEntry, Extent,
    ExtentBlock, FIRST_BUSINESS_BLOCK, INODE_START, Inode, InodeKind, MAX_EXTENTS, MAX_FILE_SIZE,
    SYSTEM_ROOT_INODE, TOTAL_BLOCKS,
};
mod cow;
mod snapshots;
mod validation;
pub use validation::{GC_SCRATCH_BYTES, validate_volume};

pub const MAX_PATH: usize = 512;
pub const MAX_IO: usize = 65536;
pub const FIRST_ORDINARY_INODE: usize = 1;
pub const FIRST_ORDINARY_BLOCK: u32 = FIRST_BUSINESS_BLOCK;
const MAP_BYTES: usize = TOTAL_BLOCKS as usize / 8;
const TX_CAPACITY: usize = 40;
pub const BACKGROUND_RESERVATION_BYTES: u64 = (2 + 3 * TX_CAPACITY as u64) * BLOCK_SIZE as u64;
/// Already accepted dirty pages need bounded writeback when a shrinking quota
/// owns debt, or when the exact quota contains no clean replacement page.
/// This grants no new cache capacity and earns no optional policy receipt.
pub const fn cache_writeback_required(resident: u64, dirty: u64, budget: u64) -> bool {
    dirty != 0 && (resident > budget || (resident == budget && dirty == resident))
}
const EMPTY_INODE: Inode = Inode {
    kind: InodeKind::Free,
    generation: 1,
    size: 0,
    durable_write_seq: 0,
    extent_count: 0,
    parent_inode: 0,
    parent_generation: 0,
    extents: [Extent::EMPTY; 16],
    ext_block: 0,
    ext_count: 0,
};
fn journal_error<E>(error: journal::Error<E>) -> Error {
    match error {
        journal::Error::NoSpace => Error::Capacity,
        journal::Error::Counter => Error::Overflow,
        journal::Error::Io(_) | journal::Error::Poisoned => Error::Io,
        _ => Error::Format,
    }
}
fn physical(inode: &Inode, logical: u32) -> Result<u32, Error> {
    inode.extents[..usize::from(inode.extent_count)]
        .iter()
        .find(|e| logical >= e.logical_start && logical - e.logical_start < e.block_count)
        .map(|e| e.physical_start + logical - e.logical_start)
        .ok_or(Error::Range)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenMode {
    Read,
    Write,
    ReadWrite,
    Directory,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handle {
    slot: u16,
    generation: u64,
}
#[derive(Clone, Copy)]
struct Open {
    inode: usize,
    object_generation: u64,
    generation: u64,
    mode: OpenMode,
    live_epoch: u64,
    frozen: Option<usize>,
}
/// Per-slot core custody, including the vacant-slot discriminant. Native file
/// brokers must include this amount in their combined 128-byte handle budget.
pub const HANDLE_STORAGE_BYTES: usize = core::mem::size_of::<Option<Open>>();
const _: () = assert!(HANDLE_STORAGE_BYTES <= 128);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stat {
    pub object: ObjectKey,
    pub kind: InodeKind,
    pub size: u64,
    pub write_seq: u64,
    pub durable_write_seq: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub object: ObjectKey,
    pub kind: InodeKind,
    pub name: [u8; 63],
    pub name_len: u8,
    pub next_cookie: u16,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncReceipt {
    pub object: ObjectKey,
    pub write_seq: u64,
    pub transactions: u32,
    pub live_view_epoch: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlushReceipt {
    pub object: ObjectKey,
    pub pages: u16,
    pub durable_write_seq: u64,
    pub transaction: journal::TransactionKey,
    pub commit_lsn: u64,
    pub policy_version: u64,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Metrics {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub dirty_pages: u32,
    pub readahead_pages: u64,
    pub readahead_hits: u64,
    pub flushed_pages: u64,
    pub last_read_version: u64,
    pub last_flush_version: u64,
}
#[derive(Clone, Copy)]
struct Cache {
    valid: bool,
    dirty: bool,
    pinned: bool,
    prefetched: bool,
    inode: usize,
    logical: u32,
    physical: u32,
    extent_reservation: u32,
}
const _: () = assert!(core::mem::size_of::<Cache>() <= 32);
// Committed inode sizes are CoW version records alongside page reservations.
// Count every cache record, including its preexisting fields, and all inode
// version counters against the 128 KiB maximum at the 4096-page native limit.
const _: () =
    assert!(4096 * core::mem::size_of::<Cache>() + 256 * core::mem::size_of::<u64>() <= 128 * 1024);
impl Cache {
    const EMPTY: Self = Self {
        valid: false,
        dirty: false,
        pinned: false,
        prefetched: false,
        inode: 0,
        logical: 0,
        physical: 0,
        extent_reservation: 0,
    };
}
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct CachePage([u8; BLOCK_SIZE]);

pub struct FileSystem<const CACHE: usize = 64> {
    ready: bool,
    failed: bool,
    inodes: [Inode; 256],
    bitmap: [u8; MAP_BYTES],
    write_seq: [u64; 256],
    committed_size: [u64; 256],
    handles: [Option<Open>; 128],
    frozen: [Option<snapshots::Frozen>; 64],
    snapshots: crate::snapshot::Manager,
    capture_barrier: Option<crate::snapshot::FileReqKey>,
    handle_generation: u64,
    cache: [Cache; CACHE],
    resident: usize,
    evictions: u64,
    pages: [CachePage; CACHE],
    cache_budget: usize,
    reclaim_batch: usize,
    cache_baseline: (usize, usize),
    cache_selected: (usize, usize),
    cache_stamp: PolicyStamp,
    cache_policy_active: bool,
    reclaim_cursor: usize,
    evict_cursor: usize,
    tx: [[u8; BLOCK_SIZE]; TX_CAPACITY],
    homes: [u32; TX_CAPACITY],
    tx_count: usize,
    stamp: PolicyStamp,
    readahead: u16,
    flush_pages: u16,
    flush_baseline: u16,
    metrics: Metrics,
}
impl<const C: usize> Default for FileSystem<C> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const C: usize> FileSystem<C> {
    pub const fn new() -> Self {
        Self {
            ready: false,
            failed: false,
            inodes: [EMPTY_INODE; 256],
            bitmap: [0; MAP_BYTES],
            write_seq: [0; 256],
            committed_size: [0; 256],
            handles: [None; 128],
            frozen: [None; 64],
            snapshots: crate::snapshot::Manager::new(),
            capture_barrier: None,
            handle_generation: 0,
            cache: [Cache::EMPTY; C],
            resident: 0,
            evictions: 0,
            pages: [CachePage([0; BLOCK_SIZE]); C],
            cache_budget: if C < 256 { C } else { 256 },
            reclaim_batch: 16,
            cache_baseline: (if C < 256 { C } else { 256 }, 16),
            cache_selected: (if C < 256 { C } else { 256 }, 16),
            cache_stamp: PolicyStamp {
                version: 0,
                snapshot_ns: 0,
                installed_until_ns: 0,
            },
            cache_policy_active: false,
            reclaim_cursor: 0,
            evict_cursor: 0,
            tx: [[0; BLOCK_SIZE]; TX_CAPACITY],
            homes: [0; TX_CAPACITY],
            tx_count: 0,
            stamp: PolicyStamp {
                version: 0,
                snapshot_ns: 0,
                installed_until_ns: 0,
            },
            readahead: 0,
            flush_pages: 4,
            flush_baseline: 4,
            metrics: Metrics {
                read_bytes: 0,
                write_bytes: 0,
                cache_hits: 0,
                cache_misses: 0,
                dirty_pages: 0,
                readahead_pages: 0,
                readahead_hits: 0,
                flushed_pages: 0,
                last_read_version: 0,
                last_flush_version: 0,
            },
        }
    }
    fn check(&self) -> Result<(), Error> {
        if !self.ready {
            Err(Error::NotReady)
        } else if self.failed {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    fn check_journal(&mut self, j: &Journal) -> Result<(), Error> {
        self.check()?;
        if !j.is_writable() {
            self.failed = true;
            return Err(Error::Io);
        }
        Ok(())
    }
    pub fn mount<D: BlockDevice>(
        &mut self,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(), Error> {
        if self.ready {
            return Err(Error::Busy);
        }
        if !(64..=4096).contains(&C) {
            return Err(Error::Capacity);
        }
        validation::load_and_validate(
            &mut self.inodes,
            &mut self.bitmap,
            j,
            d,
            s,
            (&mut self.tx[..4]).try_into().unwrap(),
        )?;
        if self.inodes[BOOT_INODE as usize].kind == InodeKind::Free {
            return Err(Error::NotReady);
        }
        for i in 0..256 {
            self.write_seq[i] = self.inodes[i].durable_write_seq;
            self.committed_size[i] = self.inodes[i].size;
        }
        self.snapshots
            .mount(j, d, s, &mut self.tx)
            .map_err(snapshots::snapshot_error)?;
        self.validate_snapshot_roots(j, d, s)?;
        self.ready = true;
        Ok(())
    }
    pub fn metrics(&self) -> Metrics {
        self.metrics
    }
    pub fn apply(&mut self, action: Action, stamp: PolicyStamp, now: u64) -> Result<(), Error> {
        self.check()?;
        action.validate()?;
        let Action::Filesystem { readahead, flush } = action else {
            return Err(Error::Schema);
        };
        self.stamp.accepts(stamp, now)?;
        if self.stamp == stamp && (self.readahead != readahead || self.flush_pages != flush) {
            return Err(Error::Conflict);
        }
        self.stamp = stamp;
        self.readahead = readahead;
        self.flush_pages = flush;
        Ok(())
    }
    pub fn current_action(&self, now: u64) -> Action {
        if self.stamp.live(now) {
            Action::Filesystem {
                readahead: self.readahead,
                flush: self.flush_pages,
            }
        } else {
            Action::Filesystem {
                readahead: 0,
                flush: self.flush_baseline,
            }
        }
    }
    pub fn policy_deadline_ns(&self) -> u64 {
        self.stamp.installed_until_ns
    }
    pub fn cache_usage(&self) -> [usize; 4] {
        [
            self.resident,
            self.metrics.dirty_pages as usize,
            self.cache_budget,
            C,
        ]
    }
    /// A control-plane reader cannot perform the owner's TTL transition. Until
    /// that owner actually closes expired admission, do not report baseline as
    /// if it had already been installed or release any charged cache pages.
    pub fn cache_partition_status(&self, now: u64) -> Result<[usize; 4], Error> {
        if self.cache_policy_active && !self.cache_stamp.live(now) {
            return Err(Error::Busy);
        }
        Ok(self.cache_usage())
    }
    pub fn cache_partition_deadline_ns(&self) -> Option<u64> {
        self.cache_policy_active
            .then_some(self.cache_stamp.installed_until_ns)
    }
    /// Actual page-aligned backing, excluding inode and cache metadata storage.
    pub fn cache_backing(&self) -> (usize, usize) {
        (self.pages.as_ptr() as usize, C * BLOCK_SIZE)
    }
    /// Actual clean cells removed by replacement or cache reclaim.
    pub const fn cache_evictions(&self) -> u64 {
        self.evictions
    }
    pub fn set_cache_partition(&mut self, pages: usize, batch: usize) -> Result<(), Error> {
        if pages == 0 || pages > C || batch == 0 || batch > 64 {
            return Err(Error::Capacity);
        }
        self.cache_budget = pages;
        self.reclaim_batch = batch;
        self.cache_baseline = (pages, batch);
        self.cache_policy_active = false;
        Ok(())
    }
    pub fn set_cache_partition_expiring(
        &mut self,
        pages: usize,
        batch: usize,
        stamp: PolicyStamp,
        now: u64,
    ) -> Result<(), Error> {
        if pages == 0 || pages > C || batch == 0 || batch > 64 {
            return Err(Error::Capacity);
        }
        self.cache_stamp.accepts(stamp, now)?;
        self.refresh_cache_partition(now);
        if self.cache_stamp == stamp {
            return if self.cache_selected == (pages, batch) {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        self.cache_stamp = stamp;
        self.cache_selected = (pages, batch);
        self.cache_policy_active = true;
        self.cache_budget = pages;
        self.reclaim_batch = batch;
        Ok(())
    }
    /// Close expired new admission at the cache owner's gate. Existing dirty
    /// and referenced pages remain charged; only bounded clean reclaim frees them.
    pub fn refresh_cache_partition(&mut self, now: u64) {
        if self.cache_policy_active && !self.cache_stamp.live(now) {
            self.cache_policy_active = false;
            (self.cache_budget, self.reclaim_batch) = self.cache_baseline;
        }
    }
    pub fn set_cache_budget(&mut self, pages: usize) -> Result<(), Error> {
        self.set_cache_partition(pages, 64)?;
        while self.cache_usage()[0] > pages && self.reclaim_cache() != 0 {}
        Ok(())
    }
    /// Configure the boot profile's writeback baseline without manufacturing a
    /// policy version or completion receipt. A live policy still takes priority.
    pub fn set_writeback_baseline(&mut self, pages: u16) -> Result<(), Error> {
        if ![4, 8, 16, 32].contains(&pages) {
            return Err(Error::Range);
        }
        self.flush_baseline = pages;
        Ok(())
    }
    pub fn reclaim_cache(&mut self) -> usize {
        let mut resident = self.cache_usage()[0];
        let mut freed = 0;
        for _ in 0..C {
            if resident <= self.cache_budget || freed == self.reclaim_batch {
                break;
            }
            let at = self.reclaim_cursor;
            self.reclaim_cursor = (at + 1) % C;
            let page = &mut self.cache[at];
            if page.valid && !page.dirty && !page.pinned {
                *page = Cache::EMPTY;
                self.evictions = self.evictions.saturating_add(1);
                self.resident -= 1;
                resident -= 1;
                freed += 1;
            }
        }
        freed
    }
    /// Drop a bounded part of one durable object's clean cache. This is an
    /// explicit owner operation used when restoring a cold workload image;
    /// it never flushes, discards dirty data, releases pins, or changes policy.
    /// The caller retains `cursor` and must complete the scan before claiming
    /// that the object's cache is empty. A blocked cell is retried in place.
    pub fn discard_clean_object_cache(
        &mut self,
        object: ObjectKey,
        cursor: usize,
        maximum: usize,
    ) -> Result<usize, Error> {
        self.stat_object(object)?;
        if cursor > C || maximum == 0 || maximum > 64 {
            return Err(Error::Range);
        }
        let inode = usize::try_from(object.id).map_err(|_| Error::Range)?;
        let end = cursor.saturating_add(maximum).min(C);
        for at in cursor..end {
            let page = &mut self.cache[at];
            if page.valid && page.inode == inode {
                if page.dirty || page.pinned {
                    return Err(Error::Busy);
                }
                *page = Cache::EMPTY;
                self.resident = self.resident.checked_sub(1).ok_or(Error::Conflict)?;
            }
        }
        Ok(end)
    }
    fn allocated(&self, block: u32) -> bool {
        self.bitmap[block as usize / 8] & (1 << (block % 8)) != 0
    }
    fn set_allocated(&mut self, block: u32, allocated: bool) {
        let byte = &mut self.bitmap[block as usize / 8];
        let mask = 1 << (block % 8);
        if allocated {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
    fn free_block(&self, excluded: &[u32]) -> Result<u32, Error> {
        (FIRST_ORDINARY_BLOCK..TOTAL_BLOCKS)
            .find(|b| !self.allocated(*b) && !excluded.contains(b))
            .ok_or(Error::Capacity)
    }

    fn begin_tx(&mut self) {
        self.tx_count = 0;
    }
    fn tx_load<D: BlockDevice>(
        &mut self,
        home: u32,
        zero: bool,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        if let Some(at) = self.homes[..self.tx_count].iter().position(|&v| v == home) {
            return Ok(at);
        }
        if self.tx_count == TX_CAPACITY {
            return Err(Error::Capacity);
        }
        let at = self.tx_count;
        if zero {
            self.tx[at].fill(0);
        } else {
            j.read_block(d, home, &mut self.tx[at], s)
                .map_err(journal_error)?;
        }
        self.homes[at] = home;
        self.tx_count += 1;
        Ok(at)
    }
    fn tx_inode<D: BlockDevice>(
        &mut self,
        id: usize,
        inode: Inode,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(), Error> {
        let at = self.tx_load(INODE_START + id as u32 / 16, false, j, d, s)?;
        inode
            .encode(
                id as u32,
                &mut self.tx[at][id % 16 * 256..id % 16 * 256 + 256],
            )
            .map_err(|_| Error::Format)
    }
    fn tx_bit<D: BlockDevice>(
        &mut self,
        block: u32,
        allocated: bool,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(), Error> {
        let at = self.tx_load(BITMAP_START + block / 32768, false, j, d, s)?;
        let byte = &mut self.tx[at][block as usize / 8 % BLOCK_SIZE];
        if allocated {
            *byte |= 1 << (block % 8);
        } else {
            *byte &= !(1 << (block % 8));
        }
        Ok(())
    }
    fn commit<D: BlockDevice>(
        &mut self,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<journal::CommitReceipt, Error> {
        let empty = AfterImage {
            home_block: 0,
            bytes: &self.tx[0],
        };
        let mut redos = [empty; TX_CAPACITY];
        let mut ordered = [empty; TX_CAPACITY];
        let (mut redo_count, mut data_count) = (0, 0);
        for at in 0..self.tx_count {
            let image = AfterImage {
                home_block: self.homes[at],
                bytes: &self.tx[at],
            };
            if self.homes[at] >= FIRST_BUSINESS_BLOCK {
                ordered[data_count] = image;
                data_count += 1;
            } else {
                redos[redo_count] = image;
                redo_count += 1;
            }
        }
        if j.remaining_log_blocks() < 2 + 2 * redo_count as u32
            && let Err(e) = j.checkpoint(d, s)
        {
            self.failed = !j.is_writable();
            return Err(journal_error(e));
        }
        match j.commit_ordered(d, &ordered[..data_count], &redos[..redo_count], s) {
            Ok(v) => Ok(v),
            Err(e) => {
                self.failed = !j.is_writable();
                Err(journal_error(e))
            }
        }
    }
    fn refresh_reserved<D: BlockDevice>(
        &mut self,
        j: &mut Journal,
        _d: &mut D,
        _s: &mut Scratch,
    ) -> Result<(), Error> {
        // System objects have a fixed, disjoint allocation domain in v2. Their
        // updates cannot invalidate any business inode or dirty reservation.
        self.check_journal(j)
    }
    fn path(path: &str) -> Result<(), Error> {
        // SEC-F01: enforce path structure even for direct internal callers,
        // not just the EL0 file broker. Do not normalize ambiguous separators:
        // an empty component must never silently change the directory anchor.
        // Input is already UTF-8 because it is &str; limits are byte limits.
        if !path.starts_with('/') || path.len() > MAX_PATH || path.as_bytes().contains(&0) {
            return Err(Error::Range);
        }
        if path == "/" {
            return Ok(());
        }
        for part in path[1..].split('/') {
            if part.is_empty() || part.len() > 63 || part == "." || part == ".." {
                return Err(Error::Format);
            }
        }
        Ok(())
    }
    fn entry<D: BlockDevice>(
        &mut self,
        id: usize,
        index: usize,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<Entry>, Error> {
        let inode = self.inodes[id];
        if inode.kind != InodeKind::Directory {
            return Err(Error::NotDirectory);
        }
        if index >= inode.size as usize / 128 {
            return Ok(None);
        }
        j.read_block(d, physical(&inode, index as u32 / 32)?, &mut self.tx[0], s)
            .map_err(journal_error)?;
        let e = match DirectoryEntry::decode(&self.tx[0][index % 32 * 128..index % 32 * 128 + 128])
        {
            Ok(entry) => entry,
            Err(_) => return self.guard_integrity(Err(Error::Format), j, d, s),
        };
        if e == DirectoryEntry::EMPTY {
            return Ok(None);
        }
        if e.inode_id >= BUSINESS_INODE_COUNT {
            return self.guard_integrity(Err(Error::Conflict), j, d, s);
        }
        let target = self.inodes[e.inode_id as usize];
        if target.kind == InodeKind::Free || target.generation != e.inode_generation {
            return self.guard_integrity(Err(Error::Stale), j, d, s);
        }
        let mut name = [0; 63];
        name[..e.name.len()].copy_from_slice(e.name.as_bytes());
        Ok(Some(Entry {
            object: ObjectKey {
                id: u64::from(e.inode_id),
                generation: e.inode_generation,
            },
            kind: target.kind,
            name,
            name_len: e.name.len() as u8,
            next_cookie: index as u16 + 1,
        }))
    }
    fn lookup<D: BlockDevice>(
        &mut self,
        id: usize,
        name: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<(usize, usize)>, Error> {
        if self.inodes[id].kind != InodeKind::Directory {
            return Err(Error::NotDirectory);
        }
        for index in 0..self.inodes[id].size as usize / 128 {
            if let Some(e) = self.entry(id, index, j, d, s)?
                && e.name[..usize::from(e.name_len)] == *name.as_bytes()
            {
                return Ok(Some((e.object.id as usize, index)));
            }
        }
        Ok(None)
    }
    fn resolve<D: BlockDevice>(
        &mut self,
        path: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        Self::path(path)?;
        let mut id = 0;
        for part in path.split('/').filter(|v| !v.is_empty()) {
            id = self.lookup(id, part, j, d, s)?.ok_or(Error::NotFound)?.0;
        }
        Ok(id)
    }
    fn parent<'a, D: BlockDevice>(
        &mut self,
        path: &'a str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(usize, &'a str), Error> {
        Self::path(path)?;
        let path = path.trim_end_matches('/');
        let (prefix, name) = path.rsplit_once('/').ok_or(Error::Format)?;
        if name.is_empty() {
            return Err(Error::Exists);
        }
        let parent = self.resolve(if prefix.is_empty() { "/" } else { prefix }, j, d, s)?;
        if self.inodes[parent].kind != InodeKind::Directory {
            return Err(Error::NotDirectory);
        }
        if parent == 0 && (name == ".cyxia-boot" || crate::local_volume::NAMES.contains(&name)) {
            return Err(Error::Auth);
        }
        Ok((parent, name))
    }
    fn create_kind<D: BlockDevice>(
        &mut self,
        path: &str,
        kind: InodeKind,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<ObjectKey, Error> {
        self.check_writes(j)?;
        let (parent, name) = self.parent(path, j, d, s)?;
        if self.lookup(parent, name, j, d, s)?.is_some() {
            return Err(Error::Exists);
        }
        let id = (FIRST_ORDINARY_INODE..BUSINESS_INODE_COUNT as usize)
            .find(|&i| {
                self.inodes[i].kind == InodeKind::Free && self.inodes[i].generation != u64::MAX
            })
            .ok_or(Error::Capacity)?;
        let mut index = self.inodes[parent].size as usize / 128;
        for slot in 0..index {
            if self.entry(parent, slot, j, d, s)?.is_none() {
                index = slot;
                break;
            }
        }
        if index >= 256 {
            return Err(Error::Capacity);
        }
        let inode = Inode {
            kind,
            generation: self.inodes[id].generation + 1,
            parent_inode: parent as u32,
            parent_generation: self.inodes[parent].generation,
            ..EMPTY_INODE
        };
        self.begin_tx();
        let (parent_inode, block) = self.cow_directory(
            parent,
            index,
            DirectoryEntry {
                inode_id: id as u32,
                inode_generation: inode.generation,
                name,
            },
            j,
            d,
            s,
        )?;
        self.tx_inode(id, inode, j, d, s)?;
        self.commit(j, d, s)?;
        self.set_allocated(block, true);
        self.inodes[parent] = parent_inode;
        self.committed_size[parent] = parent_inode.size;
        self.write_seq[parent] = parent_inode.durable_write_seq;
        self.inodes[id] = inode;
        self.committed_size[id] = inode.size;
        self.write_seq[id] = 0;
        Ok(ObjectKey {
            id: id as u64,
            generation: inode.generation,
        })
    }
    pub fn create<D: BlockDevice>(
        &mut self,
        path: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<ObjectKey, Error> {
        self.create_kind(path, InodeKind::File, j, d, s)
    }
    pub fn mkdir<D: BlockDevice>(
        &mut self,
        path: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<ObjectKey, Error> {
        self.create_kind(path, InodeKind::Directory, j, d, s)
    }
    pub fn stat_object(&self, key: ObjectKey) -> Result<Stat, Error> {
        self.check()?;
        let id = usize::try_from(key.id).map_err(|_| Error::Stale)?;
        let inode = self
            .inodes
            .get(id)
            .filter(|i| i.kind != InodeKind::Free && i.generation == key.generation)
            .ok_or(Error::Stale)?;
        if id >= BUSINESS_INODE_COUNT as usize {
            return Err(Error::Auth);
        }
        Ok(Stat {
            object: key,
            kind: inode.kind,
            size: inode.size,
            write_seq: self.write_seq[id],
            durable_write_seq: inode.durable_write_seq,
        })
    }
    pub fn stat<D: BlockDevice>(
        &mut self,
        path: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Stat, Error> {
        self.refresh_reserved(j, d, s)?;
        let id = self.resolve(path, j, d, s)?;
        self.stat_object(ObjectKey {
            id: id as u64,
            generation: self.inodes[id].generation,
        })
    }
    pub fn open<D: BlockDevice>(
        &mut self,
        path: &str,
        mode: OpenMode,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Handle, Error> {
        let stat = self.stat(path, j, d, s)?;
        if stat.kind == InodeKind::Directory && mode != OpenMode::Directory {
            return Err(Error::IsDirectory);
        }
        if stat.kind != InodeKind::Directory && mode == OpenMode::Directory {
            return Err(Error::NotDirectory);
        }
        let at = self.handles[..112]
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        self.handle_generation = self
            .handle_generation
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        self.handles[at] = Some(Open {
            inode: stat.object.id as usize,
            object_generation: stat.object.generation,
            generation: self.handle_generation,
            mode,
            live_epoch: self.live_view_epoch(),
            frozen: None,
        });
        Ok(Handle {
            slot: at as u16,
            generation: self.handle_generation,
        })
    }
    fn opened(&self, h: Handle) -> Result<Open, Error> {
        self.check()?;
        self.handles
            .get(usize::from(h.slot))
            .and_then(|v| *v)
            .filter(|v| {
                v.generation == h.generation
                    && if let Some(frozen) = v.frozen {
                        self.frozen[frozen].is_some()
                    } else {
                        v.live_epoch == self.live_view_epoch()
                            && self.inodes[v.inode].generation == v.object_generation
                    }
            })
            .ok_or(Error::Stale)
    }
    pub fn handle_object(&self, h: Handle) -> Result<ObjectKey, Error> {
        let o = self.opened(h)?;
        if o.frozen.is_some() {
            return Err(Error::Auth);
        }
        Ok(ObjectKey {
            id: o.inode as u64,
            generation: o.object_generation,
        })
    }
    pub fn close(&mut self, h: Handle) -> Result<(), Error> {
        let slot = self
            .handles
            .get_mut(usize::from(h.slot))
            .ok_or(Error::Stale)?;
        if slot.is_none_or(|o| o.generation != h.generation) {
            return Err(Error::Stale);
        }
        if let Some(view) = slot.and_then(|o| o.frozen) {
            self.frozen[view] = None;
        }
        *slot = None;
        Ok(())
    }
    pub fn readdir<D: BlockDevice>(
        &mut self,
        h: Handle,
        cookie: u16,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<Entry>, Error> {
        let open = self.opened(h)?;
        if open.mode != OpenMode::Directory {
            return Err(Error::NotDirectory);
        }
        if let Some(view) = open.frozen {
            return self.snapshot_readdir(view, cookie, j, d, s);
        }
        self.refresh_reserved(j, d, s)?;
        for index in usize::from(cookie)..self.inodes[open.inode].size as usize / 128 {
            if let Some(e) = self.entry(open.inode, index, j, d, s)?
                && e.object.id >= FIRST_ORDINARY_INODE as u64
            {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }
    /// Search only through the resident prefix maintained by `page`/eviction.
    /// `resident` is the exact count of `valid` cells, so stopping after that
    /// many valid cells never hides a later hit and avoids scanning the empty
    /// tail of the fixed 4096-slot cache on misses.
    fn cache_position(&self, mut matches: impl FnMut(&Cache) -> bool) -> Option<usize> {
        let mut remaining = self.resident;
        if remaining == 0 {
            return None;
        }
        for (at, page) in self.cache.iter().enumerate() {
            if !page.valid {
                continue;
            }
            remaining -= 1;
            if matches(page) {
                return Some(at);
            }
            if remaining == 0 {
                break;
            }
        }
        None
    }
    fn cached(&self, id: usize, logical: u32, physical: u32) -> Option<usize> {
        self.cache_position(|p| p.inode == id && p.logical == logical && p.physical == physical)
    }
    /// Inspect a stopped caller's actual read without loading pages or changing
    /// cache recency. Pure cache hits, EOF, and cache admission blocked by dirty
    /// debt do not advertise a DMA demand to the ordinary I/O arbiter.
    pub fn read_io_demand(
        &self,
        h: Handle,
        offset: u64,
        length: usize,
        now: u64,
        prefetch_admitted: bool,
    ) -> Result<bool, Error> {
        let open = self.opened(h)?;
        if !matches!(open.mode, OpenMode::Read | OpenMode::ReadWrite) {
            return Err(Error::Auth);
        }
        if length > MAX_IO {
            return Err(Error::Range);
        }
        if let Some(view) = open.frozen {
            return Ok(length != 0 && offset < self.frozen[view].ok_or(Error::Stale)?.inode.size);
        }
        let inode = self.inodes[open.inode];
        if length == 0 || offset >= inode.size {
            return Ok(false);
        }
        let end = offset + (length as u64).min(inode.size - offset);
        let first = offset / BLOCK_SIZE as u64;
        let demand_end = end.div_ceil(BLOCK_SIZE as u64);
        let extra = if prefetch_admitted && self.stamp.live(now) {
            u64::from(self.readahead)
        } else {
            0
        };
        let last = (demand_end + extra).min(inode.size.div_ceil(BLOCK_SIZE as u64));
        self.range_io_demand(open.inode, first as u32, last as u32, false)
    }
    /// Newly extended zero-filled pages are only dirty memory until writeback.
    /// A write needs foreground disk reads solely for an uncached old page.
    pub fn write_io_demand(&self, h: Handle, offset: u64, length: usize) -> Result<bool, Error> {
        let open = self.opened(h)?;
        if open.frozen.is_some() {
            return Err(Error::ReadOnly);
        }
        if !matches!(open.mode, OpenMode::Write | OpenMode::ReadWrite) {
            return Err(Error::Auth);
        }
        let inode = self.inodes[open.inode];
        if length > MAX_IO || offset > inode.size {
            return Err(Error::Range);
        }
        let end = offset.checked_add(length as u64).ok_or(Error::Overflow)?;
        if end > MAX_FILE_SIZE {
            return Err(Error::Range);
        }
        if length == 0 {
            return Ok(false);
        }
        if inode.ext_block != 0 {
            return Ok(true);
        }
        self.range_io_demand(
            open.inode,
            (offset / BLOCK_SIZE as u64) as u32,
            end.div_ceil(BLOCK_SIZE as u64)
                .min(inode.size.div_ceil(BLOCK_SIZE as u64)) as u32,
            true,
        )
    }
    pub fn readdir_io_demand(&self, h: Handle) -> Result<bool, Error> {
        let open = self.opened(h)?;
        if open.mode != OpenMode::Directory {
            return Err(Error::NotDirectory);
        }
        // readdir always refreshes the reserved directory's durable metadata.
        Ok(true)
    }
    fn range_io_demand(&self, id: usize, first: u32, end: u32, write: bool) -> Result<bool, Error> {
        let count = end.saturating_sub(first);
        if count == 0 {
            return Ok(false);
        }
        // A 64KiB demand can cross 17 pages, with at most 64 prefetch pages.
        if count > 81 {
            return Err(Error::Range);
        }
        if self.resident > self.cache_budget {
            return Ok(false);
        }
        let mut available = self.resident < self.cache_budget;
        let mut present = 0u128;
        let complete = (1u128 << count) - 1;
        let mut remaining = self.resident;
        for page in &self.cache {
            if !page.valid {
                continue;
            }
            remaining -= 1;
            let inside = page.inode == id && (first..end).contains(&page.logical);
            if inside {
                present |= 1u128 << (page.logical - first);
            }
            // Writes pin their existing destination pages before admitting a
            // miss, so those pages cannot serve as the eviction backing.
            let evictable = !page.dirty && !page.pinned && (!write || !inside);
            available |= evictable;
            // Once all demanded pages are plainly present and admission has a
            // safe backing, no later slot can change the boolean answer.
            if available && present == complete {
                return Ok(false);
            }
            if remaining == 0 {
                break;
            }
        }
        Ok(available && present != complete)
    }
    #[allow(clippy::too_many_arguments)]
    fn page<D: BlockDevice>(
        &mut self,
        id: usize,
        logical: u32,
        home: u32,
        zero: bool,
        prefetch: bool,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        if let Some(at) = self.cached(id, logical, home) {
            if !prefetch {
                self.metrics.cache_hits += 1;
            }
            if !prefetch && self.cache[at].prefetched {
                self.cache[at].prefetched = false;
                self.metrics.readahead_hits += 1;
            }
            return Ok(at);
        }
        if !prefetch {
            self.metrics.cache_misses += 1;
        }
        let resident = self.cache_usage()[0];
        if resident > self.cache_budget {
            return Err(Error::Again);
        }
        let at = if resident < self.cache_budget {
            self.cache.iter().position(|p| !p.valid)
        } else {
            None
        }
        .or_else(|| {
            (0..C)
                .map(|n| (self.evict_cursor + n) % C)
                .find(|&i| self.cache[i].valid && !self.cache[i].dirty && !self.cache[i].pinned)
        })
        .ok_or(Error::Again)?;
        if self.cache[at].valid {
            self.resident -= 1;
            self.evictions = self.evictions.saturating_add(1);
        }
        self.cache[at] = Cache::EMPTY;
        if !zero {
            j.read_block(d, home, &mut self.pages[at].0, s)
                .map_err(journal_error)?;
        } else {
            self.pages[at].0.fill(0);
        }
        self.cache[at].valid = true;
        self.resident += 1;
        self.cache[at].inode = id;
        self.cache[at].logical = logical;
        self.cache[at].physical = home;
        self.cache[at].prefetched = prefetch;
        self.evict_cursor = (at + 1) % C;
        if prefetch {
            self.metrics.readahead_pages += 1;
        }
        Ok(at)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn read<D: BlockDevice>(
        &mut self,
        h: Handle,
        offset: u64,
        out: &mut [u8],
        now: u64,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        self.read_admitted(h, offset, out, now, true, j, d, s)
    }
    /// Dependency admission is checked by the owner before borrowing the file
    /// service. A closed prerequisite suppresses only new optional prefetch;
    /// demand reads and already owned dirty/cache pages retain their progress.
    #[allow(clippy::too_many_arguments)]
    pub fn read_admitted<D: BlockDevice>(
        &mut self,
        h: Handle,
        offset: u64,
        out: &mut [u8],
        now: u64,
        prefetch_admitted: bool,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        self.check_journal(j)?;
        let open = self.opened(h)?;
        if !matches!(open.mode, OpenMode::Read | OpenMode::ReadWrite) {
            return Err(Error::Auth);
        }
        if out.len() > MAX_IO {
            return Err(Error::Range);
        }
        if let Some(view) = open.frozen {
            return self.snapshot_read(view, offset, out, j, d, s);
        }
        let inode = self.inodes[open.inode];
        if offset >= inode.size || out.is_empty() {
            return Ok(0);
        }
        let len = out.len().min((inode.size - offset) as usize);
        let mut done = 0;
        while done < len {
            let pos = offset as usize + done;
            let logical = (pos / BLOCK_SIZE) as u32;
            let home = self.live_physical(open.inode, logical, j, d, s)?;
            let at = self.page(open.inode, logical, home, false, false, j, d, s)?;
            let n = (BLOCK_SIZE - pos % BLOCK_SIZE).min(len - done);
            out[done..done + n]
                .copy_from_slice(&self.pages[at].0[pos % BLOCK_SIZE..pos % BLOCK_SIZE + n]);
            done += n;
        }
        self.metrics.read_bytes = self.metrics.read_bytes.saturating_add(done as u64);
        let first = (offset + done as u64).div_ceil(BLOCK_SIZE as u64) as u32;
        let count = if prefetch_admitted && self.stamp.live(now) {
            self.readahead
        } else {
            0
        };
        if prefetch_admitted && self.stamp.live(now) {
            self.metrics.last_read_version = self.stamp.version;
        }
        for logical in
            first..(first + u32::from(count)).min(inode.size.div_ceil(BLOCK_SIZE as u64) as u32)
        {
            let home = self.live_physical(open.inode, logical, j, d, s)?;
            match self.page(open.inode, logical, home, false, true, j, d, s) {
                Ok(_) => (),
                Err(Error::Again) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
    pub fn read_cache_page<D: BlockDevice>(
        &mut self,
        key: ObjectKey,
        page: u64,
        out: &mut [u8; BLOCK_SIZE],
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(), Error> {
        self.check_journal(j)?;
        let stat = self.stat_object(key)?;
        if stat.kind != InodeKind::File {
            return Err(Error::IsDirectory);
        }
        let offset = page.checked_mul(BLOCK_SIZE as u64).ok_or(Error::Range)?;
        if offset >= stat.size {
            return Err(Error::Range);
        }
        let home = self.live_physical(key.id as usize, page as u32, j, d, s)?;
        if let Some(at) = self.cached(key.id as usize, page as u32, home) {
            self.metrics.cache_hits += 1;
            out.copy_from_slice(&self.pages[at].0);
        } else {
            self.metrics.cache_misses += 1;
            j.read_block(d, home, out, s).map_err(journal_error)?;
        }
        let length = (stat.size - offset).min(BLOCK_SIZE as u64) as usize;
        out[length..].fill(0);
        Ok(())
    }
    pub fn write<D: BlockDevice>(
        &mut self,
        h: Handle,
        offset: u64,
        data: &[u8],
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<usize, Error> {
        self.check_journal(j)?;
        let open = self.opened(h)?;
        if open.frozen.is_some() {
            return Err(Error::ReadOnly);
        }
        self.check_writes(j)?;
        if !matches!(open.mode, OpenMode::Write | OpenMode::ReadWrite) {
            return Err(Error::Auth);
        }
        let id = open.inode;
        let original = self.inodes[id];
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::Overflow)?;
        if data.len() > MAX_IO || offset > original.size || end > MAX_FILE_SIZE {
            return Err(Error::Range);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let seq = self.write_seq[id].checked_add(1).ok_or(Error::Overflow)?;
        let first = (offset / BLOCK_SIZE as u64) as u32;
        let last = end.div_ceil(BLOCK_SIZE as u64) as u32;
        let mut map = [0; cow::FILE_BLOCKS];
        let committed = self.committed_inode(id, j, d, s)?;
        let integrity = cow::load_map(id, &committed, j, d, s, &mut map);
        self.guard_integrity(integrity, j, d, s)?;
        let committed_map = map;
        for p in &self.cache {
            if p.valid && p.dirty && p.inode == id {
                map[p.logical as usize] = p.physical;
            }
        }
        let mut homes = [0u32; 17];
        let mut reserves = [0u32; 17];
        let mut excluded = [0u32; 34];
        let mut allocated = 0;
        for logical in first..last {
            let i = (logical - first) as usize;
            if let Some(p) = self
                .cache
                .iter()
                .find(|p| p.valid && p.dirty && p.inode == id && p.logical == logical)
            {
                homes[i] = p.physical;
                reserves[i] = p.extent_reservation;
            } else {
                homes[i] = self.reserve_block(&excluded[..allocated], j, d, s)?;
                excluded[allocated] = homes[i];
                allocated += 1;
            }
            map[logical as usize] = homes[i];
        }
        // Reserve data first so sequential payloads remain contiguous. Spare
        // indirect pages follow the batch and cannot fragment every data block.
        for reserve in &mut reserves[..(last - first) as usize] {
            if *reserve == 0 {
                *reserve = self.reserve_block(&excluded[..allocated], j, d, s)?;
                excluded[allocated] = *reserve;
                allocated += 1;
            }
        }
        let size = original.size.max(end);
        let blocks = size.div_ceil(BLOCK_SIZE as u64) as usize;
        if cow::extent_count(&map[..blocks]) > MAX_EXTENTS {
            return Err(Error::Capacity);
        }
        // Any ordered dirty prefix may be flushed by the bounded background
        // worker. Reject before acceptance if an intermediate view cannot fit.
        let mut prefix = committed_map;
        let mut prefix_blocks = committed.size.div_ceil(BLOCK_SIZE as u64) as usize;
        for logical in 0..blocks {
            if map[logical] != prefix[logical] {
                prefix[logical] = map[logical];
                prefix_blocks = prefix_blocks.max(logical + 1);
                if cow::extent_count(&prefix[..prefix_blocks]) > MAX_EXTENTS {
                    return Err(Error::Capacity);
                }
            }
        }
        // Admission may evict clean pages, but cannot alter accepted data until
        // every destination page, CoW block and extent reservation is owned.
        for p in &mut self.cache {
            if p.valid && p.inode == id && (first..last).contains(&p.logical) {
                p.pinned = true;
            }
        }
        let mut slots = [0usize; 17];
        let load = (|| -> Result<(), Error> {
            for logical in first..last {
                let i = (logical - first) as usize;
                let at = if let Some(at) = self
                    .cache
                    .iter()
                    .position(|p| p.valid && p.inode == id && p.logical == logical)
                {
                    at
                } else {
                    let old = committed_map[logical as usize];
                    self.page(id, logical, old, old == 0, false, j, d, s)?
                };
                self.cache[at].pinned = true;
                slots[i] = at;
            }
            Ok(())
        })();
        if let Err(error) = load {
            for p in &mut self.cache {
                p.pinned = false;
            }
            return Err(error);
        }
        for &block in &excluded[..allocated] {
            self.set_allocated(block, true);
        }
        let mut done = 0;
        for logical in first..last {
            let i = (logical - first) as usize;
            let at = slots[i];
            let pos = offset as usize + done;
            let n = (BLOCK_SIZE - pos % BLOCK_SIZE).min(data.len() - done);
            self.pages[at].0[pos % BLOCK_SIZE..pos % BLOCK_SIZE + n]
                .copy_from_slice(&data[done..done + n]);
            if !self.cache[at].dirty {
                self.metrics.dirty_pages += 1;
            }
            self.cache[at].dirty = true;
            self.cache[at].physical = homes[i];
            self.cache[at].extent_reservation = reserves[i];
            self.cache[at].prefetched = false;
            done += n;
        }
        for p in &mut self.cache {
            p.pinned = false;
        }
        self.inodes[id].size = size;
        self.write_seq[id] = seq;
        self.metrics.write_bytes = self.metrics.write_bytes.saturating_add(done as u64);
        Ok(done)
    }

    fn flush_inode<D: BlockDevice>(
        &mut self,
        id: usize,
        limit: usize,
        version: u64,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<FlushReceipt>, Error> {
        self.check_journal(j)?;
        let mut selected = [0usize; 32];
        let mut count = 0;
        let mut after = None;
        while count < limit.min(32) {
            let next = self
                .cache
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    p.valid && p.dirty && p.inode == id && after.is_none_or(|n| p.logical > n)
                })
                .min_by_key(|(_, p)| p.logical)
                .map(|(i, _)| i);
            let Some(at) = next else {
                break;
            };
            after = Some(self.cache[at].logical);
            selected[count] = at;
            count += 1;
        }
        if count == 0 {
            return Ok(None);
        }
        let old = self.committed_inode(id, j, d, s)?;
        let accepted_size = self.inodes[id].size;
        let size = old
            .size
            .max(accepted_size.min((u64::from(after.unwrap()) + 1) * BLOCK_SIZE as u64));
        let mut map = [0; cow::FILE_BLOCKS];
        let integrity = cow::load_map(id, &old, j, d, s, &mut map);
        self.guard_integrity(integrity, j, d, s)?;
        for &at in &selected[..count] {
            map[self.cache[at].logical as usize] = self.cache[at].physical;
        }
        let spare = self.cache[selected[0]].extent_reservation;
        let (mut published, indirect) = cow::mapped_inode(id, old, size, &map, spare)?;
        let remaining = self
            .cache
            .iter()
            .filter(|p| p.valid && p.dirty && p.inode == id)
            .count()
            - count;
        if remaining == 0 {
            published.durable_write_seq = self.write_seq[id];
        }
        self.begin_tx();
        for &at in &selected[..count] {
            let block = self.cache[at].physical;
            let slot = self.tx_load(block, true, j, d, s)?;
            self.tx[slot].copy_from_slice(&self.pages[at].0);
            self.tx_bit(block, true, j, d, s)?;
        }
        if let Some(indirect) = indirect {
            let slot = self.tx_load(spare, true, j, d, s)?;
            indirect
                .encode(&mut self.tx[slot])
                .map_err(|_| Error::Format)?;
            self.tx_bit(spare, true, j, d, s)?;
        }
        self.tx_inode(id, published, j, d, s)?;
        let receipt = self.commit(j, d, s)?;
        for &at in &selected[..count] {
            let reserve = self.cache[at].extent_reservation;
            if reserve != 0 && reserve != published.ext_block {
                self.set_allocated(reserve, false);
            }
            self.cache[at].extent_reservation = 0;
            self.cache[at].dirty = false;
            self.metrics.dirty_pages -= 1;
        }
        self.inodes[id] = published;
        self.committed_size[id] = published.size;
        self.inodes[id].size = accepted_size;
        self.metrics.flushed_pages += count as u64;
        self.metrics.last_flush_version = self.metrics.last_flush_version.max(version);
        Ok(Some(FlushReceipt {
            object: ObjectKey {
                id: id as u64,
                generation: published.generation,
            },
            pages: count as u16,
            durable_write_seq: published.durable_write_seq,
            transaction: receipt.key,
            commit_lsn: receipt.commit_lsn,
            policy_version: version,
        }))
    }
    pub fn fsync<D: BlockDevice>(
        &mut self,
        h: Handle,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<SyncReceipt, Error> {
        self.check_journal(j)?;
        let open = self.opened(h)?;
        if open.mode == OpenMode::Directory {
            return Err(Error::IsDirectory);
        }
        if open.frozen.is_some() {
            return Err(Error::ReadOnly);
        }
        let seq = self.write_seq[open.inode];
        let mut transactions = 0;
        while self.flush_inode(open.inode, 32, 0, j, d, s)?.is_some() {
            transactions += 1;
        }
        if self.inodes[open.inode].durable_write_seq < seq {
            return Err(Error::Io);
        }
        Ok(SyncReceipt {
            object: ObjectKey {
                id: open.inode as u64,
                generation: open.object_generation,
            },
            write_seq: seq,
            transactions,
            live_view_epoch: self.live_view_epoch(),
        })
    }
    pub fn background_flush<D: BlockDevice>(
        &mut self,
        now: u64,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<FlushReceipt>, Error> {
        self.check_journal(j)?;
        let Some(id) = self
            .cache
            .iter()
            .find(|p| p.valid && p.dirty)
            .map(|p| p.inode)
        else {
            return Ok(None);
        };
        let (limit, version) = if self.stamp.live(now) {
            (self.flush_pages as usize, self.stamp.version)
        } else {
            (self.flush_baseline as usize, 0)
        };
        self.flush_inode(id, limit, version, j, d, s)
    }
    /// Required cache reclamation uses the protected progress path. It cannot
    /// be stopped by an optional writeback policy or earn that policy a receipt.
    /// Recheck actual owner state: a prior observation cannot authorize a flush
    /// after debt has drained or a clean replacement page has become available.
    pub fn reclaim_flush_one<D: BlockDevice>(
        &mut self,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<Option<FlushReceipt>, Error> {
        self.check_journal(j)?;
        if !cache_writeback_required(
            self.resident as u64,
            u64::from(self.metrics.dirty_pages),
            self.cache_budget as u64,
        ) {
            return Ok(None);
        }
        let Some(id) = self
            .cache
            .iter()
            .find(|p| p.valid && p.dirty)
            .map(|p| p.inode)
        else {
            return Ok(None);
        };
        self.flush_inode(id, 32, 0, j, d, s)
    }
    pub fn unlink<D: BlockDevice>(
        &mut self,
        path: &str,
        j: &mut Journal,
        d: &mut D,
        s: &mut Scratch,
    ) -> Result<(), Error> {
        self.check_writes(j)?;
        let (parent, name) = self.parent(path, j, d, s)?;
        let (id, index) = self.lookup(parent, name, j, d, s)?.ok_or(Error::NotFound)?;
        if id < FIRST_ORDINARY_INODE || id >= BUSINESS_INODE_COUNT as usize {
            return Err(Error::Auth);
        }
        if self
            .handles
            .iter()
            .flatten()
            .any(|h| h.frozen.is_none() && h.live_epoch == self.live_view_epoch() && h.inode == id)
        {
            return Err(Error::Busy);
        }
        let inode = self.inodes[id];
        if inode.kind == InodeKind::Directory {
            for n in 0..inode.size as usize / 128 {
                if self.entry(id, n, j, d, s)?.is_some() {
                    return Err(Error::NotEmpty);
                }
            }
        }
        self.begin_tx();
        let (parent_inode, home) =
            self.cow_directory(parent, index, DirectoryEntry::EMPTY, j, d, s)?;
        let free = Inode {
            generation: inode.generation,
            ..EMPTY_INODE
        };
        self.tx_inode(id, free, j, d, s)?;
        self.commit(j, d, s)?;
        self.set_allocated(home, true);
        // Published blocks may still be owned by a historical view. Only
        // never-published dirty reservations can be returned immediately.
        for at in 0..C {
            if self.cache[at].valid && self.cache[at].inode == id {
                if self.cache[at].dirty {
                    self.set_allocated(self.cache[at].physical, false);
                    self.set_allocated(self.cache[at].extent_reservation, false);
                    self.metrics.dirty_pages -= 1;
                }
                self.cache[at] = Cache::EMPTY;
                self.resident -= 1;
            }
        }
        self.inodes[parent] = parent_inode;
        self.committed_size[parent] = parent_inode.size;
        self.write_seq[parent] = parent_inode.durable_write_seq;
        self.inodes[id] = free;
        self.committed_size[id] = 0;
        self.write_seq[id] = 0;
        Ok(())
    }
}
