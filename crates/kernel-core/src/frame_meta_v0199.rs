//! V0.19.9 1GiB RAM total ledger: exactly 262144 x 40-byte FrameMeta.
//! This is separate from the historical <=256MiB FramePool. All ranges
//! are physical, fixed and checked before initialization; the table itself
//! is a separately reserved 10MiB object. Pool suballocations and actual
//! mappings remain independently protected owner responsibilities.
//!
//! Bounded static path: `initialize_static` registers statically backed,
//! physically contiguous permanent regions (e.g. the native control pool
//! backing) into an existing caller-provided FrameMeta table. Registered
//! pages become unowned PERMANENT rows, so ordinary reservation can never
//! hand them out and no lifecycle operation can reclaim them. The static
//! table must stay within the design's 10MiB global FrameMeta reservation
//! (at most COUNT rows); it is an additional authoritative record, not a
//! replacement for the full-RAM ledger or for pool suballocation ledgers.
//!
//! Bounded pool-accounting path: `initialize_pool` mirrors a historical
//! `frames::FramePool` geometry into a table, and `PoolBridge` implements
//! `frames::FrameRecorder` so pool allocations/frees are RECORDED here with
//! owner/generation (alloc -> ALLOCATED, revoke -> QUARANTINED, free -> FREE
//! only after an explicit zero proof, failed zeroing -> QUARANTINED|DIRTY,
//! generation exhaustion -> PERMANENT). This is an accounting mirror, not a
//! replacement allocator: the general-allocator native cutover remains a
//! later gate. Unattached pools keep their historical behavior
//! bit-identically; the desktop full-OS pool attaches a mirror under its
//! own `full-os` gate (the former `full-os + v0199-local-native`
//! conjunction was never satisfiable in any build; default, host and
//! non-full-os builds stay unattached). Native boot verification of the
//! desktop attachment remains open.
//!
//! The native task pool uses the same row layout and exact-address allocation
//! transitions through `RuntimePool`. Its FrameMeta mapping and pin references
//! fence each anonymous page through confirmed revocation and reuse.
use crate::frames::{FrameError, FrameRecorder, FrameSnapshot};
use crate::security::Error;
use core::sync::atomic::{AtomicU32, Ordering};
use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind, TaskId};

#[cfg(feature = "v0301-candidate")]
use core::cell::Cell;

mod runtime_pool;
pub use runtime_pool::{Pin, RuntimePool};
mod static_pages;
pub use static_pages::StaticPage;

pub const PAGE: u64 = 4096;
pub const COUNT: usize = 262144;
pub const RAM_BYTES: u64 = COUNT as u64 * PAGE;
pub const TABLE_BYTES: usize = COUNT * 40;
pub const POOL_BYTES: u64 = 8 * 1024 * 1024;
/// Region-record capacity of a sparse static ledger.
pub const MAX_STATIC_REGIONS: usize = 16;
const NONE: u32 = u32::MAX;
const STATE: u32 = 7;
const FREE: u32 = 0;
const RESERVED: u32 = 1;
const ALLOCATED: u32 = 2;
const QUARANTINED: u32 = 3;
const PERMANENT: u32 = 4;
const DIRTY: u32 = 8;
const SECRET: u32 = 16;
// Internal custody bit, not an ABI permission. A live JIT frame has one native
// mapping; final stopped teardown can drop it while remaining pins drain.
// Neither state can acquire Mapping/Share/DMA aliases. FrameMeta stays 40 bytes.
const JIT_EXCLUSIVE: u32 = 32;
const RESERVATION_BATCH_MAX: usize = 32;

// Distinct FrameMeta tables can describe equal-looking indices and owner
// generations. A boot-local, never-reused table instance disambiguates them.
static LAST_TABLE: AtomicU32 = AtomicU32::new(0);

fn next_table() -> Result<u32, Error> {
    LAST_TABLE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map(|id| id + 1)
        .map_err(|_| Error::Exhausted)
}

fn check_batch_count<const N: usize>(count: usize) -> Result<(), Error> {
    if count == 0 || count > N || count > RESERVATION_BATCH_MAX {
        return Err(Error::Invalid);
    }
    Ok(())
}

mod dma;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameMeta {
    owner_slot: u32,
    flags: u32,
    owner_generation: u64,
    frame_generation: u64,
    refcnt: u32,
    pin_count: u32,
    dma_inflight: u32,
    share_count: u32,
}
const _: () =
    assert!(core::mem::size_of::<FrameMeta>() == 40 && core::mem::align_of::<FrameMeta>() == 8);
const _: () = assert!(TABLE_BYTES == 10 * 1024 * 1024);
impl FrameMeta {
    // Initialized backing, NOT a published frame state.
    pub const ZERO: Self = Self {
        owner_slot: 0,
        flags: 0,
        owner_generation: 0,
        frame_generation: 0,
        refcnt: 0,
        pin_count: 0,
        dma_inflight: 0,
        share_count: 0,
    };
    const fn unowned(state: u32, generation: u64) -> Self {
        Self {
            owner_slot: NONE,
            flags: state,
            owner_generation: 0,
            frame_generation: generation,
            refcnt: 0,
            pin_count: 0,
            dma_inflight: 0,
            share_count: 0,
        }
    }
    fn empty_refs(self) -> bool {
        self.only_mapping_refs(0)
    }
    fn only_mapping_refs(self, mappings: u32) -> bool {
        self.refcnt == mappings
            && self.pin_count == 0
            && self.dma_inflight == 0
            && self.share_count == 0
    }

    fn reservation(handle: Handle) -> Self {
        Self {
            owner_slot: handle.owner.slot,
            owner_generation: handle.owner.generation,
            frame_generation: handle.generation,
            flags: RESERVED | DIRTY,
            ..Self::ZERO
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner {
    pub slot: u32,
    pub generation: u64,
}
impl Owner {
    fn valid(self) -> bool {
        self.slot != NONE && self.generation != 0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handle {
    index: u32,
    table: u32,
    generation: u64,
    owner: Owner,
}
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<Handle>() == 32);
impl Handle {
    /// Stable physical owner carried by this protected ledger handle. This
    /// read-only identity does not transfer ownership or authorize a mapping;
    /// retain/release still validate the table, frame and owner generations.
    pub const fn owner(self) -> Owner {
        self.owner
    }

    pub fn index(self) -> u32 {
        self.index
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
}
/// In-memory form for a pending native page. Keeping the two generations as
/// byte arrays avoids alignment holes. The nonzero table number leaves one
/// unused representation for Option. All five identity fields round-trip.
#[cfg(any(
    feature = "v0303-native-owner-trial",
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-segmented-runtime-trial",
    feature = "v0303-group-arena-trial"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredHandle {
    table: core::num::NonZeroU32,
    index: u32,
    owner_slot: u32,
    owner_generation: [u8; 8],
    generation: [u8; 8],
}

#[cfg(any(
    feature = "v0303-native-owner-trial",
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-segmented-runtime-trial",
    feature = "v0303-group-arena-trial"
))]
impl From<Handle> for StoredHandle {
    fn from(handle: Handle) -> Self {
        Self {
            // next_table issues 1..=u32::MAX and refuses wrap.
            table: core::num::NonZeroU32::new(handle.table).expect("issued ledger table"),
            index: handle.index,
            owner_slot: handle.owner.slot,
            owner_generation: handle.owner.generation.to_le_bytes(),
            generation: handle.generation.to_le_bytes(),
        }
    }
}

#[cfg(any(
    feature = "v0303-native-owner-trial",
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-segmented-runtime-trial",
    feature = "v0303-group-arena-trial"
))]
impl From<StoredHandle> for Handle {
    fn from(stored: StoredHandle) -> Self {
        Self {
            table: stored.table.get(),
            index: stored.index,
            owner: Owner {
                slot: stored.owner_slot,
                generation: u64::from_le_bytes(stored.owner_generation),
            },
            generation: u64::from_le_bytes(stored.generation),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    Mapping,
    Pin,
    Dma,
    Share,
}
/// Owner class of a statically registered permanent region. The class is
/// recorded on the region. Arena rows may also record dedicated DMA owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaticClass {
    Arena,
    Metadata,
    Control,
    Progress,
    Firmware,
}
/// A statically backed, physically contiguous permanent region registered
/// into a bounded static FrameMeta table at initialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticRegion {
    pub region: MemoryRegion,
    pub class: StaticClass,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inventory {
    pub free: u32,
    pub reserved: u32,
    pub allocated: u32,
    pub quarantined: u32,
    pub permanent: u32,
    pub arena: u32,
    pub firmware_extra: u32,
    pub metadata: u32,
    pub control: u32,
    pub progress: u32,
}
pub struct Ledger<'a> {
    base: u64,
    rows: &'a mut [FrameMeta],
    table: u32,
    #[cfg(feature = "v0301-candidate")]
    allocation: Cell<AllocationMode>,
    // Ordinary first-fit hint, never an ownership or capacity authority.
    next_free: usize,
    arena: u32,
    firmware_extra: u32,
    fixed: [MemoryRegion; MAX_STATIC_REGIONS],
    fixed_total: u32,
    // Bounded static mode: the table covers exactly `fixed_count` registered
    // permanent regions tiling the whole row window; there is no ordinary
    // free pool. Full-RAM mode keeps its four fixed ranges first, followed by
    // optional typed subregions of the permanent boot arena.
    static_mode: bool,
    // Bounded pool-accounting mode: rows mirror a frames::FramePool geometry
    // and transition only through the PoolBridge recording helpers; the
    // ordinary reserve/handle lifecycle is refused.
    pool_mode: bool,
    fixed_count: usize,
    classes: [StaticClass; MAX_STATIC_REGIONS],
}

#[cfg(feature = "v0301-candidate")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum AllocationMode {
    Unselected,
    FirstFit,
    Delegated,
}
fn span(r: MemoryRegion, base: u64) -> Result<(usize, usize), Error> {
    let end = r.end().map_err(|_| Error::Invalid)?;
    if r.len == 0
        || !r.start.0.is_multiple_of(PAGE)
        || !r.len.is_multiple_of(PAGE)
        || r.start.0 < base
        || end > base.checked_add(RAM_BYTES).ok_or(Error::Invalid)?
    {
        return Err(Error::Invalid);
    }
    Ok((
        ((r.start.0 - base) / PAGE) as usize,
        ((end - base) / PAGE) as usize,
    ))
}
type SparseRecords = (
    [MemoryRegion; MAX_STATIC_REGIONS],
    [StaticClass; MAX_STATIC_REGIONS],
    u32,
);
/// Validate sparse static regions against `[base, limit)` and build the
/// region records; publishes nothing.
fn sparse_records(base: u64, limit: u64, regions: &[StaticRegion]) -> Result<SparseRecords, Error> {
    let mut fixed = [MemoryRegion::EMPTY; MAX_STATIC_REGIONS];
    let mut classes = [StaticClass::Arena; MAX_STATIC_REGIONS];
    let mut total = 0u32;
    for (i, sr) in regions.iter().enumerate() {
        let r = sr.region;
        let end = r.end().map_err(|_| Error::Invalid)?;
        if r.len == 0
            || !r.start.0.is_multiple_of(PAGE)
            || !r.len.is_multiple_of(PAGE)
            || r.start.0 < base
            || end > limit
            || r.kind != RegionKind::Reserved
        {
            return Err(Error::Invalid);
        }
        if fixed[..i].iter().any(|p| p.overlaps(r)) {
            return Err(Error::Conflict);
        }
        fixed[i] = r;
        classes[i] = sr.class;
        total = total
            .checked_add((r.len / PAGE) as u32)
            .ok_or(Error::Capacity)?;
    }
    Ok((fixed, classes, total))
}
const ROW_BATCH: usize = 1024;

impl<'a> Ledger<'a> {
    /// fixed = actual pinned boot/kernel/DMA arena, FrameMeta table,
    /// control pool, progress pool. Ranges must be disjoint. Firmware
    /// reservations are rounded outward and counted as a union; they
    /// must not overlap any separately reserved pool/table.
    pub fn initialize(
        rows: &'a mut [FrameMeta],
        ram: MemoryRegion,
        fixed: [MemoryRegion; 4],
        firmware: &[MemoryRegion],
    ) -> Result<Self, Error> {
        Self::initialize_checkpointed(rows, ram, fixed, firmware, &mut || Ok(()))
            .map(|(ledger, _)| ledger)
    }

    /// Report progress before every bounded row batch. A failing checkpoint
    /// leaves the caller responsible for the unpublished backing.
    pub fn initialize_checkpointed(
        rows: &'a mut [FrameMeta],
        ram: MemoryRegion,
        fixed: [MemoryRegion; 4],
        firmware: &[MemoryRegion],
        checkpoint: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<(Self, Inventory), Error> {
        checkpoint()?;
        let base = ram.start.0;
        if rows.len() != COUNT
            || ram.kind != RegionKind::Ram
            || ram.len != RAM_BYTES
            || !base.is_multiple_of(PAGE)
            || base.checked_add(RAM_BYTES).is_none()
            || firmware.len() > 32
            || fixed[1].len != TABLE_BYTES as u64
            || fixed[2].len != POOL_BYTES
            || fixed[3].len != POOL_BYTES
        {
            return Err(Error::Invalid);
        }
        for (i, r) in fixed.iter().enumerate() {
            span(*r, base)?;
            if r.kind != RegionKind::Reserved || fixed[..i].iter().any(|p| p.overlaps(*r)) {
                return Err(Error::Conflict);
            }
        }
        for r in firmware {
            let end = r.end().map_err(|_| Error::Invalid)?;
            if r.len == 0 || end.checked_add(PAGE - 1).is_none() {
                return Err(Error::Invalid);
            }
            let aligned = MemoryRegion {
                start: cyxia_contracts::PhysAddr(r.start.0 & !(PAGE - 1)),
                len: ((end + PAGE - 1) & !(PAGE - 1)) - (r.start.0 & !(PAGE - 1)),
                kind: RegionKind::Reserved,
            };
            if fixed[1..].iter().any(|p| p.overlaps(aligned)) {
                return Err(Error::Conflict);
            }
        }
        for batch in rows.chunks(ROW_BATCH) {
            checkpoint()?;
            if batch.iter().any(|r| *r != FrameMeta::ZERO) {
                return Err(Error::Busy);
            }
        }
        let table = next_table()?;
        for batch in rows.chunks_mut(ROW_BATCH) {
            checkpoint()?;
            batch.fill(FrameMeta::unowned(FREE | DIRTY, 0));
        }
        let mut total = 0u32;
        for r in fixed {
            let (a, b) = span(r, base)?;
            for batch in rows[a..b].chunks_mut(ROW_BATCH) {
                checkpoint()?;
                batch.fill(FrameMeta::unowned(PERMANENT, 0));
            }
            total = total.checked_add((b - a) as u32).ok_or(Error::Capacity)?;
        }
        let mut firmware_extra = 0u32;
        for r in firmware {
            let end = r.end().map_err(|_| Error::Invalid)?;
            let a = (r.start.0 & !(PAGE - 1)).max(base);
            let b = ((end + PAGE - 1) & !(PAGE - 1)).min(base + RAM_BYTES);
            if a >= b {
                continue;
            }
            let region = &mut rows[((a - base) / PAGE) as usize..((b - base) / PAGE) as usize];
            for batch in region.chunks_mut(ROW_BATCH) {
                checkpoint()?;
                for row in batch {
                    if row.flags != PERMANENT {
                        *row = FrameMeta::unowned(PERMANENT, 0);
                        firmware_extra += 1;
                    }
                }
            }
        }
        let arena = (fixed[0].len / PAGE) as u32;
        let mut records = [MemoryRegion::EMPTY; MAX_STATIC_REGIONS];
        records[..4].copy_from_slice(&fixed);
        let l = Self {
            base,
            rows,
            table,
            #[cfg(feature = "v0301-candidate")]
            allocation: Cell::new(AllocationMode::Unselected),
            next_free: 0,
            arena,
            firmware_extra,
            fixed: records,
            fixed_total: total + firmware_extra,
            static_mode: false,
            pool_mode: false,
            fixed_count: 4,
            classes: [StaticClass::Arena; MAX_STATIC_REGIONS],
        };
        let inventory = l.inventory_checkpointed(checkpoint)?;
        Ok((l, inventory))
    }
    /// Bounded static initialization: register physically contiguous
    /// permanent regions into an existing caller-provided FrameMeta table
    /// (static backing, no heap). The regions must be disjoint, Reserved,
    /// page-aligned, inside the table window, and must exactly tile it:
    /// a static ledger accounts only registered permanent pages and never
    /// exposes an ordinary free pool. Every covered row becomes unowned
    /// PERMANENT, so `reserve` can never hand these pages out and no
    /// lifecycle operation can transition or reclaim them. The table may
    /// not exceed the design's 10MiB global FrameMeta reservation (COUNT
    /// rows). Overlaps reject with Conflict; any other violation rejects
    /// before a row is published.
    pub fn initialize_static(
        rows: &'a mut [FrameMeta],
        base: u64,
        regions: &[StaticRegion],
    ) -> Result<Self, Error> {
        let window = (rows.len() as u64)
            .checked_mul(PAGE)
            .ok_or(Error::Invalid)?;
        if rows.is_empty()
            || rows.len() > COUNT
            || !base.is_multiple_of(PAGE)
            || base.checked_add(window).is_none()
            || regions.is_empty()
            || regions.len() > 4
        {
            return Err(Error::Invalid);
        }
        // base + window cannot overflow: checked above.
        let (fixed, classes, total) = sparse_records(base, base + window, regions)?;
        if total as usize != rows.len() {
            return Err(Error::Invalid);
        }
        if rows.iter().any(|r| *r != FrameMeta::ZERO) {
            return Err(Error::Busy);
        }
        let table = next_table()?;
        for r in fixed[..regions.len()].iter() {
            let a = ((r.start.0 - base) / PAGE) as usize;
            let b = ((r.end().map_err(|_| Error::Invalid)? - base) / PAGE) as usize;
            rows[a..b].fill(FrameMeta::unowned(PERMANENT, 0));
        }
        let l = Self {
            base,
            rows,
            table,
            #[cfg(feature = "v0301-candidate")]
            allocation: Cell::new(AllocationMode::Unselected),
            next_free: 0,
            arena: 0,
            firmware_extra: 0,
            fixed,
            fixed_total: total,
            static_mode: true,
            pool_mode: false,
            fixed_count: regions.len(),
            classes,
        };
        l.inventory()?;
        Ok(l)
    }
    /// Sparse bounded static initialization: register up to
    /// [`MAX_STATIC_REGIONS`] disjoint, Reserved, page-aligned regions
    /// (any order) inside the table window `[base, base + rows*PAGE)`. Unlike
    /// [`Self::initialize_static`] the regions need not tile the window:
    /// every gap row is also published unowned PERMANENT (so `reserve` can
    /// never hand it out), but gaps are not registered and count toward no
    /// [`StaticClass`] tally. Registered pages = sum of the class tallies.
    /// Overlaps reject with Conflict, an empty/oversized region list or any
    /// out-of-window or malformed region with Invalid, a non-empty table
    /// with Busy; no row is published on any error.
    pub fn initialize_static_sparse(
        rows: &'a mut [FrameMeta],
        base: u64,
        regions: &[StaticRegion],
    ) -> Result<Self, Error> {
        let window = (rows.len() as u64)
            .checked_mul(PAGE)
            .ok_or(Error::Invalid)?;
        let limit = base.checked_add(window).ok_or(Error::Invalid)?;
        if rows.is_empty()
            || rows.len() > COUNT
            || !base.is_multiple_of(PAGE)
            || regions.is_empty()
            || regions.len() > MAX_STATIC_REGIONS
        {
            return Err(Error::Invalid);
        }
        let (fixed, classes, total) = sparse_records(base, limit, regions)?;
        if rows.iter().any(|r| *r != FrameMeta::ZERO) {
            return Err(Error::Busy);
        }
        let table = next_table()?;
        rows.fill(FrameMeta::unowned(PERMANENT, 0));
        let l = Self {
            base,
            rows,
            table,
            #[cfg(feature = "v0301-candidate")]
            allocation: Cell::new(AllocationMode::Unselected),
            next_free: 0,
            arena: 0,
            firmware_extra: 0,
            fixed,
            fixed_total: total,
            static_mode: true,
            pool_mode: false,
            fixed_count: regions.len(),
            classes,
        };
        l.inventory()?;
        Ok(l)
    }

    /// Classify permanent pages already covered by the narrow boot arena.
    /// This grants no additional reservations and leaves inventory totals
    /// unchanged. A full-RAM ledger can install its static records once.
    pub fn register_arena_statics(&mut self, regions: &[StaticRegion]) -> Result<u32, Error> {
        if self.static_mode || self.pool_mode || self.fixed_count != 4 {
            return Err(Error::Busy);
        }
        if regions.is_empty() || regions.len() > MAX_STATIC_REGIONS - 4 {
            return Err(Error::Invalid);
        }
        let arena = self.fixed[0];
        let end = arena.end().map_err(|_| Error::Invalid)?;
        let (fixed, classes, total) = sparse_records(arena.start.0, end, regions)?;
        let count = 4 + regions.len();
        self.fixed[4..count].copy_from_slice(&fixed[..regions.len()]);
        self.classes[4..count].copy_from_slice(&classes[..regions.len()]);
        self.fixed_count = count;
        Ok(total)
    }

    /// Check that a byte span fits one registered static region of the
    /// required class and that every touched row is permanently pinned.
    /// A gap row is permanent too, but it conveys no backing authority.
    pub fn statically_pinned(&self, span: core::ops::Range<u64>, class: StaticClass) -> bool {
        if self.pool_mode || span.start >= span.end || span.start < self.base {
            return false;
        }
        let start = if self.static_mode { 0 } else { 4 };
        if !self.fixed[start..self.fixed_count]
            .iter()
            .zip(&self.classes[start..])
            .any(|(region, registered)| {
                *registered == class
                    && region.start.0 <= span.start
                    && region.end().is_ok_and(|end| span.end <= end)
            })
        {
            return false;
        }
        let first = ((span.start - self.base) / PAGE) as usize;
        let last = ((span.end - 1 - self.base) / PAGE) as usize;
        self.rows.get(first..=last).is_some_and(|rows| {
            rows.iter().all(|row| {
                *row == FrameMeta::unowned(PERMANENT, 0)
                    || (class == StaticClass::Arena && row.is_static_dma())
            })
        })
    }

    /// Bounded pool-accounting initialization: mirror a historical
    /// [`crate::frames::FramePool`] geometry into a FrameMeta table so pool
    /// transitions can be recorded through [`PoolBridge`]. RAM pages the
    /// pool would admit become unowned FREE|DIRTY rows; reserved exclusions
    /// and window gaps become unowned PERMANENT rows. Admission limits
    /// mirror the pool (<=8 RAM regions, <=32 reservations, <=65536 RAM
    /// pages, at most COUNT rows). Ordinary reserve/handle lifecycle is
    /// refused in this mode: rows transition only through the bridge, and
    /// FREE is only ever published after an explicit zero proof. This is an
    /// accounting mirror, not the general-allocator native cutover (a later
    /// gate). Any violation rejects before a row is published.
    pub fn initialize_pool(
        rows: &'a mut [FrameMeta],
        base: u64,
        ram: &[MemoryRegion],
        reserved: &[MemoryRegion],
    ) -> Result<Self, Error> {
        let window = (rows.len() as u64)
            .checked_mul(PAGE)
            .ok_or(Error::Invalid)?;
        if rows.is_empty()
            || rows.len() > COUNT
            || !base.is_multiple_of(PAGE)
            || base.checked_add(window).is_none()
            || ram.len() > 8
            || reserved.len() > 32
        {
            return Err(Error::Invalid);
        }
        let mut total = 0u32;
        for (i, r) in ram.iter().enumerate() {
            let end = r.end().map_err(|_| Error::Invalid)?;
            if r.kind != RegionKind::Ram
                || r.len == 0
                || !r.start.0.is_multiple_of(PAGE)
                || !r.len.is_multiple_of(PAGE)
                || r.start.0 < base
                || end > base + window
            {
                return Err(Error::Invalid);
            }
            if ram[..i].iter().any(|x| x.overlaps(*r)) {
                return Err(Error::Invalid);
            }
            total = total
                .checked_add((r.len / PAGE) as u32)
                .ok_or(Error::Capacity)?;
        }
        if total > 65536 {
            return Err(Error::Capacity);
        }
        for r in reserved {
            r.end().map_err(|_| Error::Invalid)?;
        }
        if rows.iter().any(|r| *r != FrameMeta::ZERO) {
            return Err(Error::Busy);
        }
        let table = next_table()?;
        for (i, row) in rows.iter_mut().enumerate() {
            let pa = base + (i as u64) * PAGE;
            let page = MemoryRegion {
                start: PhysAddr(pa),
                len: PAGE,
                kind: RegionKind::Ram,
            };
            let in_ram = ram
                .iter()
                .any(|r| r.start.0 <= pa && pa < r.start.0 + r.len);
            let excluded = reserved.iter().any(|x| x.overlaps(page));
            *row = if in_ram && !excluded {
                FrameMeta::unowned(FREE | DIRTY, 0)
            } else {
                FrameMeta::unowned(PERMANENT, 0)
            };
        }
        let l = Self {
            base,
            rows,
            table,
            #[cfg(feature = "v0301-candidate")]
            allocation: Cell::new(AllocationMode::Unselected),
            next_free: 0,
            arena: 0,
            firmware_extra: 0,
            fixed: [MemoryRegion::EMPTY; MAX_STATIC_REGIONS],
            fixed_total: 0,
            static_mode: false,
            pool_mode: true,
            fixed_count: 0,
            classes: [StaticClass::Arena; MAX_STATIC_REGIONS],
        };
        l.inventory()?;
        Ok(l)
    }
    pub fn inventory(&self) -> Result<Inventory, Error> {
        self.inventory_checkpointed(&mut || Ok(()))
    }

    fn inventory_checkpointed(
        &self,
        checkpoint: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Inventory, Error> {
        let mut counts = [0u32; 5];
        for (batch_index, batch) in self.rows.chunks(ROW_BATCH).enumerate() {
            checkpoint()?;
            for (index, r) in batch.iter().enumerate() {
                let state = r.flags & STATE;
                if r.flags & !(STATE | DIRTY | SECRET | JIT_EXCLUSIVE) != 0 || state > PERMANENT {
                    return Err(Error::Conflict);
                }
                // Reservations have no published references and have not
                // supplied a zero proof yet. An exhausted FREE row is not
                // allocatable: reject the inventory rather than inflating it
                // or retiring a row behind the allocator's back.
                if (r.flags & JIT_EXCLUSIVE != 0
                    && (state != ALLOCATED
                        || r.refcnt > 1
                        || r.dma_inflight != 0
                        || r.share_count != 0))
                    || (state == RESERVED && (r.flags != RESERVED | DIRTY || !r.empty_refs()))
                    || (state == FREE && r.frame_generation == u64::MAX)
                {
                    return Err(Error::Conflict);
                }
                // Pool-mode quarantine mirrors the pool's unowned dirty pages
                // (failed zeroing or completed revocation): fenced from reuse
                // until a zero proof, with no owner and possibly generation 0.
                if state == PERMANENT && r.owner_slot != NONE {
                    let pa = self.base + (batch_index * ROW_BATCH + index) as u64 * PAGE;
                    if !r.is_static_dma()
                        || !self.statically_pinned(pa..pa + PAGE, StaticClass::Arena)
                    {
                        return Err(Error::Conflict);
                    }
                } else if state == FREE
                    || state == PERMANENT
                    || (self.pool_mode && state == QUARANTINED && r.owner_slot == NONE)
                {
                    if r.owner_slot != NONE
                        || r.owner_generation != 0
                        || !r.empty_refs()
                        || r.flags & SECRET != 0
                        || state == PERMANENT && r.flags != PERMANENT
                    {
                        return Err(Error::Conflict);
                    }
                } else if r.owner_slot == NONE || r.owner_generation == 0 || r.frame_generation == 0
                {
                    return Err(Error::Conflict);
                }
                counts[state as usize] += 1;
            }
        }
        for r in self.fixed[..self.fixed_count].iter().copied() {
            let (a, b) = span(r, self.base)?;
            for batch in self.rows[a..b].chunks(ROW_BATCH) {
                checkpoint()?;
                if batch.iter().any(|r| r.flags != PERMANENT) {
                    return Err(Error::Conflict);
                }
            }
        }
        // A static ledger (tiled or sparse) has no ordinary pool: every row
        // in its window must be PERMANENT.
        if counts.iter().sum::<u32>() != self.rows.len() as u32
            || counts[4] < self.fixed_total
            || self.static_mode && counts[4] != self.rows.len() as u32
        {
            return Err(Error::Conflict);
        }
        let (arena, firmware_extra, metadata, control, progress) = if self.pool_mode {
            // A pool mirror has no static class breakdown; permanent rows
            // are reserved exclusions, window gaps and retired frames.
            (0, 0, 0, 0, 0)
        } else if self.static_mode {
            let mut class_pages = [0u32; 5];
            for (i, r) in self.fixed[..self.fixed_count].iter().enumerate() {
                class_pages[self.classes[i] as usize] += (r.len / PAGE) as u32;
            }
            (
                class_pages[StaticClass::Arena as usize],
                class_pages[StaticClass::Firmware as usize],
                class_pages[StaticClass::Metadata as usize],
                class_pages[StaticClass::Control as usize],
                class_pages[StaticClass::Progress as usize],
            )
        } else {
            (
                self.arena,
                self.firmware_extra,
                (TABLE_BYTES as u64 / PAGE) as u32,
                (POOL_BYTES / PAGE) as u32,
                (POOL_BYTES / PAGE) as u32,
            )
        };
        Ok(Inventory {
            free: counts[0],
            reserved: counts[1],
            allocated: counts[2],
            quarantined: counts[3],
            permanent: counts[4],
            arena,
            firmware_extra,
            metadata,
            control,
            progress,
        })
    }
    fn row(&mut self, h: Handle) -> Result<&mut FrameMeta, Error> {
        if h.table != self.table {
            return Err(Error::Stale);
        }
        let r = self.rows.get_mut(h.index as usize).ok_or(Error::Invalid)?;
        if r.owner_slot != h.owner.slot
            || r.owner_generation != h.owner.generation
            || r.frame_generation != h.generation
        {
            return Err(Error::Stale);
        }
        Ok(r)
    }
    /// Resolve a handle just issued by this ledger. Lifecycle transitions
    /// independently check the table, owner and frame generation.
    pub fn address(&self, h: Handle) -> u64 {
        self.base + u64::from(h.index) * PAGE
    }

    /// Recover the current canonical handle for an already allocated page
    /// belonging to this exact frame-owner incarnation. This is provenance,
    /// not a mapping, pin, data capability or proof of page-table purpose.
    /// Native callers must first authenticate the retained root/leaf purpose
    /// and then retain the returned handle before accessing physical bytes.
    pub fn owned_allocation(&self, owner: Owner, address: u64) -> Result<Handle, Error> {
        if !owner.valid() || !address.is_multiple_of(PAGE) {
            return Err(Error::Unauthorized);
        }
        let offset = address.checked_sub(self.base).ok_or(Error::Invalid)?;
        let index = usize::try_from(offset / PAGE).map_err(|_| Error::Invalid)?;
        let row = self.rows.get(index).ok_or(Error::Invalid)?;
        if row.flags & STATE != ALLOCATED
            || row.flags & DIRTY != 0
            || row.owner_slot != owner.slot
            || row.owner_generation != owner.generation
        {
            return Err(Error::Stale);
        }
        Ok(Handle {
            table: self.table,
            index: index as u32,
            owner,
            generation: row.frame_generation,
        })
    }

    fn check_first_fit(&self, owner: Owner) -> Result<(), Error> {
        if self.static_mode || self.pool_mode {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "v0301-candidate")]
        if self.allocation.get() == AllocationMode::Delegated {
            return Err(Error::Busy);
        }
        if !owner.valid() {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn select_first_fit(&self) {
        #[cfg(feature = "v0301-candidate")]
        self.allocation.set(AllocationMode::FirstFit);
    }

    /// COMMIT_RESERVE: reserve one actual free physical frame. A generation
    /// that cannot advance is retired permanently, never wrapped. Bounded
    /// static and pool-accounting ledgers have no ordinary pool: registered
    /// permanent pages are never reservable, and pool-mirror rows transition
    /// only through the bridge, so reservation fails closed even before
    /// scanning.
    pub fn reserve(&mut self, owner: Owner) -> Result<Handle, Error> {
        self.check_first_fit(owner)?;
        self.select_first_fit();
        for (i, r) in self.rows.iter_mut().enumerate().skip(self.next_free) {
            self.next_free = i + 1;
            if !Self::canonical_free(r) {
                continue;
            }
            let Some(generation) = r.frame_generation.checked_add(1) else {
                *r = FrameMeta::unowned(PERMANENT, r.frame_generation);
                continue;
            };
            let handle = Handle {
                index: i as u32,
                table: self.table,
                generation,
                owner,
            };
            *r = FrameMeta::reservation(handle);
            return Ok(handle);
        }
        Err(Error::Capacity)
    }

    /// Reserve a bounded first-fit batch on the native root path. A denial
    /// leaves all physical rows, generations and the first-fit cursor intact.
    pub fn reserve_batch<const N: usize>(
        &mut self,
        count: usize,
        owner: Owner,
    ) -> Result<[Option<Handle>; N], Error> {
        self.reserve_batch_after(count, owner, || Ok(()))
    }

    /// The caller holds the root allocation gate. Call `admit` once, after
    /// validating the complete physical batch and before publishing any row.
    /// `admit` must perform only its own bounded, non-reentrant gate operation.
    /// Success is followed only by the validated row and cursor writes.
    pub fn reserve_batch_after<const N: usize>(
        &mut self,
        count: usize,
        owner: Owner,
        admit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<[Option<Handle>; N], Error> {
        self.check_first_fit(owner)?;
        check_batch_count::<N>(count)?;
        let mut handles = [None; N];
        let mut found = 0;
        for (index, row) in self.rows.iter().enumerate().skip(self.next_free) {
            if !Self::canonical_free(row) {
                continue;
            }
            let Some(generation) = row.frame_generation.checked_add(1) else {
                continue;
            };
            handles[found] = Some(Handle {
                index: index as u32,
                table: self.table,
                generation,
                owner,
            });
            found += 1;
            if found == count {
                admit()?;
                self.select_first_fit();
                self.publish_reservations(&handles[..count]);
                self.next_free = index + 1;
                return Ok(handles);
            }
        }
        Err(Error::Capacity)
    }

    fn publish_reservations(&mut self, handles: &[Option<Handle>]) {
        for &handle in handles.iter().flatten() {
            self.rows[handle.index as usize] = FrameMeta::reservation(handle);
        }
    }

    fn canonical_free(r: &FrameMeta) -> bool {
        (r.flags == FREE || r.flags == FREE | DIRTY)
            && r.owner_slot == NONE
            && r.owner_generation == 0
            && r.empty_refs()
    }

    /// Read the real physical row under the existing trusted ledger gate.
    /// This is not a proof that the free frame is delegated to a given CPU
    /// or available outside a pending root transfer.
    #[cfg(feature = "v0301-candidate")]
    pub fn exact_free(&self, index: u32) -> Result<bool, Error> {
        if self.static_mode || self.pool_mode {
            return Ok(false);
        }
        let r = self.rows.get(index as usize).ok_or(Error::Invalid)?;
        Ok(Self::canonical_free(r) && r.frame_generation < u64::MAX)
    }

    /// Reference exact-ID reservation for a ledger running the root allocator.
    /// In delegated mode all exact-ID allocation must pass through its pool.
    #[cfg(feature = "v0301-candidate")]
    pub fn reserve_exact(&mut self, index: u32, owner: Owner) -> Result<Handle, Error> {
        self.check_first_fit(owner)?;
        let handle = match self.preflight_exact(index, owner) {
            Ok(handle) => handle,
            Err(Error::Exhausted) => {
                self.select_first_fit();
                self.rows[index as usize] = FrameMeta::unowned(PERMANENT, u64::MAX);
                return Err(Error::Exhausted);
            }
            Err(error) => return Err(error),
        };
        // Preserve first-fit order for lower unconsumed physical IDs.
        self.select_first_fit();
        self.rows[index as usize] = FrameMeta::reservation(handle);
        Ok(handle)
    }

    /// Check all sorted, unique actual IDs before publishing any reservation.
    /// For root-allocator mode only. The caller holds the authority gate and
    /// has preflighted the quota and authorization checks for the same batch.
    #[cfg(feature = "v0301-candidate")]
    pub fn reserve_exact_batch<const N: usize>(
        &mut self,
        indexes: &[u32],
        owner: Owner,
    ) -> Result<[Option<Handle>; N], Error> {
        self.check_first_fit(owner)?;
        check_batch_count::<N>(indexes.len())?;
        if indexes.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Invalid);
        }
        let mut handles = [None; N];
        for (out, &index) in handles.iter_mut().zip(indexes) {
            *out = Some(self.preflight_exact(index, owner)?);
        }
        self.select_first_fit();
        self.publish_reservations(&handles[..indexes.len()]);
        Ok(handles)
    }

    #[cfg(feature = "v0301-candidate")]
    fn preflight_exact(&self, index: u32, owner: Owner) -> Result<Handle, Error> {
        let row = self.rows.get(index as usize).ok_or(Error::Invalid)?;
        if !Self::canonical_free(row) {
            return Err(Error::Busy);
        }
        let generation = row
            .frame_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        Ok(Handle {
            index,
            table: self.table,
            generation,
            owner,
        })
    }

    /// Select the one registered boot-time delegation book while the caller
    /// holds the root gate. Selection is permanent for this ledger instance.
    #[cfg(feature = "v0301-candidate")]
    pub(crate) fn select_delegated(&self) -> Result<u32, Error> {
        if self.static_mode || self.pool_mode || self.allocation.get() != AllocationMode::Unselected
        {
            return Err(Error::Conflict);
        }
        self.allocation.set(AllocationMode::Delegated);
        Ok(self.table)
    }

    #[cfg(feature = "v0301-candidate")]
    pub(crate) fn check_delegated(&self, table: u32) -> Result<(), Error> {
        if self.table != table || self.allocation.get() != AllocationMode::Delegated {
            return Err(Error::Stale);
        }
        Ok(())
    }

    #[cfg(feature = "v0301-candidate")]
    pub(crate) fn reserve_delegated_exact(
        &mut self,
        table: u32,
        index: u32,
        owner: Owner,
    ) -> Result<Handle, Error> {
        self.check_delegated(table)?;
        if !owner.valid() {
            return Err(Error::Unauthorized);
        }
        let handle = self.preflight_exact(index, owner)?;
        self.rows[index as usize] = FrameMeta::reservation(handle);
        Ok(handle)
    }

    /// The native owner zeroes the exclusive actual page before it can
    /// become mapped. Failed clearing is quarantined, not returned free.
    pub fn commit(
        &mut self,
        h: Handle,
        secret: bool,
        zero: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let base = self.base;
        let r = self.row(h)?;
        if r.flags & STATE != RESERVED || !r.empty_refs() {
            return Err(Error::Busy);
        }
        let pa = base + u64::from(h.index) * PAGE;
        if let Err(e) = zero(pa) {
            r.flags = QUARANTINED | DIRTY | if secret { SECRET } else { 0 };
            return Err(e);
        }
        r.flags = ALLOCATED | if secret { SECRET } else { 0 };
        Ok(())
    }
    fn counter(r: &mut FrameMeta, kind: Reference) -> &mut u32 {
        match kind {
            Reference::Mapping => &mut r.refcnt,
            Reference::Pin => &mut r.pin_count,
            Reference::Dma => &mut r.dma_inflight,
            Reference::Share => &mut r.share_count,
        }
    }
    pub fn retain(
        &mut self,
        h: Handle,
        kind: Reference,
        verify: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let base = self.base;
        let r = self.row(h)?;
        if r.flags & STATE != ALLOCATED {
            return Err(Error::Busy);
        }
        if r.flags & JIT_EXCLUSIVE != 0 && kind != Reference::Pin {
            return Err(Error::Busy);
        }
        let c = Self::counter(r, kind);
        let n = c.checked_add(1).ok_or(Error::Capacity)?;
        let pa = base + u64::from(h.index) * PAGE;
        verify(pa)?;
        *c = n;
        Ok(())
    }
    pub fn release_ref(
        &mut self,
        h: Handle,
        kind: Reference,
        verify: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let base = self.base;
        let r = self.row(h)?;
        if !matches!(r.flags & STATE, ALLOCATED | QUARANTINED) {
            return Err(Error::Busy);
        }
        let c = Self::counter(r, kind);
        let n = c.checked_sub(1).ok_or(Error::Conflict)?;
        let pa = base + u64::from(h.index) * PAGE;
        verify(pa)?;
        *c = n;
        Ok(())
    }
    /// The immutable cache owner holds exactly one Share. A reader, extra
    /// Share, Pin or DMA still owns the page and excludes pressure reclaim.
    /// The caller retains the same ledger borrow through release and scrub.
    pub fn snapshot_cache_only(&mut self, h: Handle) -> Result<bool, Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let r = self.row(h)?;
        Ok(r.flags & STATE == ALLOCATED
            && r.flags & JIT_EXCLUSIVE == 0
            && r.refcnt == 0
            && r.pin_count == 0
            && r.dma_inflight == 0
            && r.share_count == 1)
    }

    /// One private mapping, pinned solely by its in-progress permission
    /// transition. The caller holds this same ledger borrow until retirement.
    pub fn check_cold_source(&mut self, h: Handle) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let r = self.row(h)?;
        if r.flags & STATE != ALLOCATED
            || r.flags & JIT_EXCLUSIVE != 0
            || r.refcnt != 1
            || r.pin_count != 1
            || r.dma_inflight != 0
            || r.share_count != 0
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Claim an already mapped private frame under the canonical ledger
    /// borrow. The native caller additionally proves its sole PTE, no direct
    /// alias and the address-space execution fence before changing permissions.
    pub fn can_claim_jit(&mut self, h: Handle) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let r = self.row(h)?;
        if r.flags & STATE != ALLOCATED || !r.only_mapping_refs(1) {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub fn claim_jit(&mut self, h: Handle) -> Result<(), Error> {
        self.can_claim_jit(h)?;
        self.row(h)?.flags |= JIT_EXCLUSIVE;
        Ok(())
    }

    /// Revalidate both exact frame generation and alias exclusion. Expected
    /// pins are the owner's own actual transition holds, never caller proof.
    pub fn check_jit(&mut self, h: Handle, pins: u32) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let r = self.row(h)?;
        if r.flags & STATE != ALLOCATED
            || r.flags & JIT_EXCLUSIVE == 0
            || r.refcnt != 1
            || r.pin_count != pins
            || r.dma_inflight != 0
            || r.share_count != 0
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Called only after native code retirement, NX publication and exact
    /// target ACKs. This drops the alias guard, never a mapping or page charge.
    pub fn release_jit(&mut self, h: Handle) -> Result<(), Error> {
        self.check_jit(h, 0)?;
        self.row(h)?.flags &= !JIT_EXCLUSIVE;
        Ok(())
    }

    /// Check exact-handle reference drain without changing allocation state.
    /// Shared-object owners use this while holding the same exclusive ledger
    /// borrow through quarantine/reclaim. A live borrower can still retain a
    /// new Mapping while its Share keeps retirement pending; prematurely
    /// quarantining here would revoke that borrower's allocation authority.
    pub fn check_unreferenced(&mut self, h: Handle) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let row = self.row(h)?;
        if !matches!(row.flags & STATE, ALLOCATED | RESERVED | QUARANTINED) || !row.empty_refs() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub fn quarantine(&mut self, h: Handle) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let r = self.row(h)?;
        if r.flags & STATE == QUARANTINED {
            return Ok(());
        }
        if !matches!(r.flags & STATE, ALLOCATED | RESERVED) {
            return Err(Error::Busy);
        }
        r.flags = (r.flags & SECRET) | DIRTY | QUARANTINED;
        Ok(())
    }
    /// Independent unmap/TLBI/DMA drain and explicit zero proof. Any
    /// unresolved reference or error leaves the old owner fenced.
    pub fn reclaim(
        &mut self,
        h: Handle,
        verify_and_zero: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.pool_mode {
            return Err(Error::Busy);
        }
        let base = self.base;
        let r = self.row(h)?;
        if r.flags & STATE != QUARANTINED || !r.empty_refs() {
            return Err(Error::Busy);
        }
        verify_and_zero(base + u64::from(h.index) * PAGE)?;
        // After the last possible generation, retirement must not publish
        // an unusable ID to a delegated free pool or the reference allocator.
        if h.generation == u64::MAX {
            *r = FrameMeta::unowned(PERMANENT, h.generation);
        } else {
            *r = FrameMeta::unowned(FREE, h.generation);
            self.next_free = self.next_free.min(h.index as usize);
        }
        Ok(())
    }

    /// Address-indexed row access for the bounded pool-accounting bridge.
    fn pool_row(&mut self, address: u64) -> Result<&mut FrameMeta, Error> {
        if !self.pool_mode {
            return Err(Error::Busy);
        }
        if !address.is_multiple_of(PAGE) || address < self.base {
            return Err(Error::Invalid);
        }
        let index = ((address - self.base) / PAGE) as usize;
        self.rows.get_mut(index).ok_or(Error::Invalid)
    }
    /// Record a pool ownership grant: a clean (FREE) or freshly zeroed dirty
    /// (FREE|DIRTY / unowned QUARANTINED|DIRTY) row becomes ALLOCATED under
    /// the pool's next generation. Generations must stay in lockstep with
    /// the pool; a divergent or already-owned row rejects fail-closed.
    fn record_alloc(
        &mut self,
        address: u64,
        owner: Owner,
        generation: u64,
    ) -> Result<&mut FrameMeta, Error> {
        let r = self.pool_row(address)?;
        if !owner.valid() {
            return Err(Error::Unauthorized);
        }
        let reusable =
            r.flags == FREE || r.flags == (FREE | DIRTY) || r.flags == (QUARANTINED | DIRTY);
        if !reusable || r.owner_slot != NONE || r.owner_generation != 0 || !r.empty_refs() {
            return Err(Error::Busy);
        }
        let next = r.frame_generation.checked_add(1).ok_or(Error::Capacity)?;
        if generation != next {
            return Err(Error::Conflict);
        }
        *r = FrameMeta {
            owner_slot: owner.slot,
            owner_generation: owner.generation,
            frame_generation: generation,
            flags: ALLOCATED,
            ..FrameMeta::ZERO
        };
        Ok(r)
    }
    /// Record a failed zeroing of a dirty pool candidate: the row stays
    /// unowned at the same generation but is quarantined, never free.
    fn record_zero_failed(&mut self, address: u64) -> Result<(), Error> {
        let r = self.pool_row(address)?;
        if !(r.flags == (FREE | DIRTY) || r.flags == (QUARANTINED | DIRTY))
            || r.owner_slot != NONE
            || r.owner_generation != 0
            || !r.empty_refs()
        {
            return Err(Error::Busy);
        }
        r.flags = QUARANTINED | DIRTY;
        Ok(())
    }
    /// Record revocation start: fence the exact recorded owner/generation.
    fn record_begin_revoke(
        &mut self,
        address: u64,
        owner: Owner,
        generation: u64,
    ) -> Result<(), Error> {
        let r = self.pool_row(address)?;
        if r.flags != ALLOCATED || !r.empty_refs() {
            return Err(Error::Busy);
        }
        if r.owner_slot != owner.slot
            || r.owner_generation != owner.generation
            || r.frame_generation != generation
        {
            return Err(Error::Stale);
        }
        r.flags = QUARANTINED;
        Ok(())
    }
    /// Record completed revocation: ownership is released but the row stays
    /// quarantined and dirty. FREE requires a later explicit zero proof;
    /// a second completion rejects (double-free).
    fn record_finish_revoke(&mut self, address: u64) -> Result<(), Error> {
        let r = self.pool_row(address)?;
        if r.flags != QUARANTINED || r.owner_slot == NONE || !r.empty_refs() {
            return Err(Error::Busy);
        }
        *r = FrameMeta::unowned(QUARANTINED | DIRTY, r.frame_generation);
        Ok(())
    }
    /// Record a successful `clean_one` zeroing: the zero proof that returns
    /// an unowned dirty row (initial or quarantined) to FREE, keeping the
    /// generation history.
    fn record_cleaned(&mut self, address: u64) -> Result<(), Error> {
        let r = self.pool_row(address)?;
        if !(r.flags == (FREE | DIRTY) || r.flags == (QUARANTINED | DIRTY))
            || r.owner_slot != NONE
            || r.owner_generation != 0
            || !r.empty_refs()
        {
            return Err(Error::Busy);
        }
        *r = FrameMeta::unowned(FREE, r.frame_generation);
        Ok(())
    }
    /// Record permanent retirement of an unowned pool row (generation
    /// exhaustion in the pool). Retirement is monotone and keeps history.
    fn record_retired(&mut self, address: u64) -> Result<(), Error> {
        let r = self.pool_row(address)?;
        if !matches!(r.flags & STATE, FREE | QUARANTINED)
            || r.owner_slot != NONE
            || r.owner_generation != 0
            || !r.empty_refs()
        {
            return Err(Error::Busy);
        }
        *r = FrameMeta::unowned(PERMANENT, r.frame_generation);
        Ok(())
    }
}
/// Bounded accounting bridge recording [`crate::frames::FramePool`]
/// transitions into a pool-mode V0.19.9 FrameMeta ledger.
///
/// Attach with `FramePool::attach_recorder`; every pool ownership transition
/// is then mirrored fail-closed into ledger states with owner/generation:
/// alloc -> ALLOCATED, revoke -> QUARANTINED, free -> FREE only after an
/// explicit zero proof, failed zeroing -> QUARANTINED|DIRTY, generation
/// exhaustion -> PERMANENT. Conservation: the pool's capacity always equals
/// the ledger's free + reserved + allocated + quarantined rows; permanent
/// rows mirror reserved exclusions, window gaps and retired frames.
///
/// Pool owners are bare TaskIds without a generation; the bridge pins
/// owner_generation = 1 and rejects the NONE sentinel slot (u32::MAX).
/// The pool holds a shared borrow of the bridge, so accounting uses interior
/// mutability (single-core CPU0 context); the ledger stays inspectable while
/// attached.
///
/// Scope: this is an accounting mirror for the historical <=256MiB pool,
/// not a replacement allocator. The general-allocator native cutover to the
/// V0.19.9 ledger remains a later gate. The desktop full-OS pool attaches
/// this bridge under its own `full-os` gate (the former
/// `full-os + v0199-local-native` conjunction was never satisfiable in any
/// build); default, host and non-full-os builds keep the unattached pool
/// and are bit-identical to before. Native boot verification of the desktop
/// attachment remains open.
pub struct PoolBridge<'a> {
    ledger: core::cell::RefCell<Ledger<'a>>,
}
impl<'a> PoolBridge<'a> {
    /// Wrap a pool-mode ledger (from [`Ledger::initialize_pool`]). Full-RAM
    /// and static ledgers are refused: their rows must not be driven by a
    /// historical pool mirror.
    pub fn new(ledger: Ledger<'a>) -> Result<Self, Error> {
        if !ledger.pool_mode {
            return Err(Error::Busy);
        }
        Ok(Self {
            ledger: core::cell::RefCell::new(ledger),
        })
    }
    pub fn inventory(&self) -> Result<Inventory, Error> {
        self.ledger.borrow().inventory()
    }
    /// Aggregate conservation check between the mirrored pool's snapshot
    /// and this ledger's inventory. The per-transition recording helpers
    /// already fail closed on any divergence; this is the whole-table
    /// verdict used at attach time and by diagnostics:
    ///
    /// - capacity == free + reserved + allocated + quarantined (every
    ///   non-permanent row is accounted in exactly one pool state);
    /// - permanent + capacity == the mirrored window's row count (reserved
    ///   exclusions, window gaps and retired frames are the only permanent
    ///   rows; implied by the inventory partition, kept as an explicit
    ///   guard);
    /// - used == allocated + owned quarantined: revoking frames stay used;
    /// - snapshot.free + used == capacity: unowned quarantined rows count
    ///   toward pool free capacity, but still require a zero proof for reuse.
    ///
    /// Any violation rejects with [`Error::Conflict`] without mutation.
    pub fn conservation(&self, snapshot: FrameSnapshot) -> Result<(), Error> {
        let ledger = self.ledger.borrow();
        let inv = ledger.inventory()?;
        let window = ledger.rows.len() as u64;
        let capacity = snapshot.capacity as u64;
        let used = snapshot.used as u64;
        let free = inv.free as u64;
        let reserved = inv.reserved as u64;
        let allocated = inv.allocated as u64;
        let quarantined = inv.quarantined as u64;
        let permanent = inv.permanent as u64;
        if capacity != free + reserved + allocated + quarantined {
            return Err(Error::Conflict);
        }
        if permanent + capacity != window {
            return Err(Error::Conflict);
        }
        let owned_quarantined = ledger
            .rows
            .iter()
            .filter(|r| r.flags & STATE == QUARANTINED && r.owner_slot != NONE)
            .count() as u64;
        if used != allocated + owned_quarantined
            || snapshot.free.checked_add(snapshot.used) != Some(snapshot.capacity)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
fn pool_owner(owner: TaskId) -> Result<Owner, FrameError> {
    let slot = owner.get();
    if slot == NONE {
        return Err(FrameError::Ledger);
    }
    Ok(Owner {
        slot,
        generation: 1,
    })
}
impl FrameRecorder for PoolBridge<'_> {
    fn alloc(&self, address: PhysAddr, owner: TaskId, generation: u64) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_alloc(address.0, pool_owner(owner)?, generation)
            .map(|_| ())
            .map_err(|_| FrameError::Ledger)
    }
    fn zero_failed(&self, address: PhysAddr) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_zero_failed(address.0)
            .map_err(|_| FrameError::Ledger)
    }
    fn begin_revoke(
        &self,
        address: PhysAddr,
        owner: TaskId,
        generation: u64,
    ) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_begin_revoke(address.0, pool_owner(owner)?, generation)
            .map_err(|_| FrameError::Ledger)
    }
    fn finish_revoke(&self, address: PhysAddr) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_finish_revoke(address.0)
            .map_err(|_| FrameError::Ledger)
    }
    fn cleaned(&self, address: PhysAddr) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_cleaned(address.0)
            .map_err(|_| FrameError::Ledger)
    }
    fn retired(&self, address: PhysAddr) -> Result<(), FrameError> {
        self.ledger
            .borrow_mut()
            .record_retired(address.0)
            .map_err(|_| FrameError::Ledger)
    }
}
#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use cyxia_contracts::PhysAddr;
    fn region(offset: u64, len: u64) -> MemoryRegion {
        MemoryRegion {
            start: PhysAddr(0x40000000 + offset),
            len,
            kind: RegionKind::Reserved,
        }
    }

    fn ordinary_ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
        Ledger::initialize(
            rows,
            MemoryRegion {
                kind: RegionKind::Ram,
                ..region(0, RAM_BYTES)
            },
            [
                region(0, 64 * 1024 * 1024),
                region(64 * 1024 * 1024, TABLE_BYTES as u64),
                region(74 * 1024 * 1024, POOL_BYTES),
                region(82 * 1024 * 1024, POOL_BYTES),
            ],
            &[],
        )
        .unwrap()
    }

    #[test]
    fn snapshot_cache_only_requires_the_last_share_and_no_foreign_custody() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 17,
            generation: 2,
        };
        let h = ledger.reserve(owner).unwrap();
        ledger.commit(h, false, |_| Ok(())).unwrap();
        assert!(!ledger.snapshot_cache_only(h).unwrap());
        ledger.retain(h, Reference::Share, |_| Ok(())).unwrap();
        for kind in [
            Reference::Mapping,
            Reference::Share,
            Reference::Pin,
            Reference::Dma,
        ] {
            assert!(ledger.snapshot_cache_only(h).unwrap());
            ledger.retain(h, kind, |_| Ok(())).unwrap();
            assert!(!ledger.snapshot_cache_only(h).unwrap());
            ledger.release_ref(h, kind, |_| Ok(())).unwrap();
        }
        ledger.release_ref(h, Reference::Share, |_| Ok(())).unwrap();
        ledger.check_unreferenced(h).unwrap();
        ledger.quarantine(h).unwrap();
        ledger.reclaim(h, |_| Ok(())).unwrap();
        assert_ne!(ledger.reserve(owner).unwrap(), h);
        assert!(ledger.snapshot_cache_only(h).is_err());
    }

    #[test]
    fn cold_source_requires_exactly_one_mapping_and_the_transition_pin() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let h = ledger.reserve(owner).unwrap();
        ledger.commit(h, false, |_| Ok(())).unwrap();
        ledger.retain(h, Reference::Mapping, |_| Ok(())).unwrap();
        assert_eq!(ledger.check_cold_source(h), Err(Error::Busy));
        ledger.retain(h, Reference::Pin, |_| Ok(())).unwrap();
        for kind in [
            Reference::Mapping,
            Reference::Pin,
            Reference::Dma,
            Reference::Share,
        ] {
            ledger.check_cold_source(h).unwrap();
            ledger.retain(h, kind, |_| Ok(())).unwrap();
            assert_eq!(ledger.check_cold_source(h), Err(Error::Busy));
            ledger.release_ref(h, kind, |_| Ok(())).unwrap();
        }
        ledger
            .release_ref(h, Reference::Mapping, |_| Ok(()))
            .unwrap();
        assert_eq!(ledger.check_cold_source(h), Err(Error::Busy));
        ledger.release_ref(h, Reference::Pin, |_| Ok(())).unwrap();
        ledger.quarantine(h).unwrap();
        ledger.reclaim(h, |_| Ok(())).unwrap();
        assert_ne!(ledger.reserve(owner).unwrap(), h);
        assert!(ledger.check_cold_source(h).is_err());
    }

    #[test]
    fn jit_custody_excludes_foreign_mapping_dma_and_share_until_release() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let h = ledger
            .reserve(Owner {
                slot: 7,
                generation: 2,
            })
            .unwrap();
        ledger.commit(h, false, |_| Ok(())).unwrap();
        assert_eq!(ledger.claim_jit(h), Err(Error::Busy));
        ledger.retain(h, Reference::Mapping, |_| Ok(())).unwrap();
        ledger.claim_jit(h).unwrap();
        ledger.check_jit(h, 0).unwrap();
        for kind in [Reference::Mapping, Reference::Dma, Reference::Share] {
            assert_eq!(
                ledger.retain(h, kind, |_| panic!("must not reach effect")),
                Err(Error::Busy)
            );
        }
        ledger.retain(h, Reference::Pin, |_| Ok(())).unwrap();
        assert_eq!(ledger.release_jit(h), Err(Error::Busy));
        ledger.check_jit(h, 1).unwrap();
        ledger.release_ref(h, Reference::Pin, |_| Ok(())).unwrap();
        ledger.release_jit(h).unwrap();
        ledger.retain(h, Reference::Share, |_| Ok(())).unwrap();
        assert_eq!(ledger.claim_jit(h), Err(Error::Busy));
        ledger.inventory().unwrap();
    }

    #[test]
    fn jit_retirement_keeps_alias_exclusion_until_the_last_native_pin_drains() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let h = ledger
            .reserve(Owner {
                slot: 7,
                generation: 2,
            })
            .unwrap();
        ledger.commit(h, false, |_| Ok(())).unwrap();
        ledger.retain(h, Reference::Mapping, |_| Ok(())).unwrap();
        ledger.claim_jit(h).unwrap();
        ledger.retain(h, Reference::Pin, |_| Ok(())).unwrap();
        // Native teardown reached this only after actual invalidation/ACK.
        // Ledger inventory must still represent its independently live pin.
        ledger
            .release_ref(h, Reference::Mapping, |_| Ok(()))
            .unwrap();
        ledger.inventory().unwrap();
        assert_eq!(ledger.check_unreferenced(h), Err(Error::Busy));
        assert_eq!(ledger.release_jit(h), Err(Error::Busy));
        assert_eq!(
            ledger.retain(h, Reference::Mapping, |_| panic!()),
            Err(Error::Busy)
        );
        ledger.release_ref(h, Reference::Pin, |_| Ok(())).unwrap();
        ledger.check_unreferenced(h).unwrap();
        ledger.quarantine(h).unwrap();
        ledger.reclaim(h, |_| Ok(())).unwrap();
        ledger.inventory().unwrap();
        assert_eq!(ledger.check_jit(h, 0), Err(Error::Stale));
    }

    #[test]
    fn custody_inventory_rejects_reserved_references_and_noncanonical_flags() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let h = ledger
            .reserve(Owner {
                slot: 7,
                generation: 2,
            })
            .unwrap();
        let i = h.index() as usize;
        let valid = ledger.rows[i];
        let mut invalid = [valid; 6];
        invalid[0].refcnt = 1;
        invalid[1].pin_count = 1;
        invalid[2].dma_inflight = 1;
        invalid[3].share_count = 1;
        invalid[4].flags = RESERVED;
        invalid[5].flags |= SECRET;
        for r in invalid {
            ledger.rows[i] = r;
            assert_eq!(ledger.inventory(), Err(Error::Conflict), "{r:?}");
            assert_eq!(ledger.rows[i], r);
        }
        ledger.rows[i] = valid;
        assert_eq!(ledger.inventory().unwrap().reserved, 1);
    }

    #[test]
    fn custody_inventory_does_not_count_exhausted_free_rows() {
        let base = 0x4000_0000;
        let ram = [pool_ram(base, 3)];
        let mut rows = [FrameMeta::ZERO; 3];
        let l = Ledger::initialize_pool(&mut rows, base, &ram, &[]).unwrap();
        for flags in [FREE, FREE | DIRTY] {
            let r = FrameMeta::unowned(flags, u64::MAX);
            l.rows[0] = r;
            assert_eq!(l.inventory(), Err(Error::Conflict));
            assert_eq!(l.rows[0], r);
        }
        l.rows[0] = FrameMeta::unowned(QUARANTINED | DIRTY, u64::MAX);
        let inv = l.inventory().unwrap();
        assert_eq!((inv.free, inv.quarantined), (2, 1));
        l.rows[0] = FrameMeta::unowned(PERMANENT, u64::MAX);
        let inv = l.inventory().unwrap();
        assert_eq!((inv.free, inv.permanent), (2, 1));
    }

    #[test]
    fn custody_recorder_cannot_erase_inconsistent_owner_generation() {
        let base = 0x4000_0000;
        let ram = [pool_ram(base, 2)];
        let mut rows = [FrameMeta::ZERO; 2];
        let mut l = Ledger::initialize_pool(&mut rows, base, &ram, &[]).unwrap();
        for flags in [FREE | DIRTY, QUARANTINED | DIRTY] {
            let r = FrameMeta {
                owner_generation: 7,
                ..FrameMeta::unowned(flags, 2)
            };
            for transition in [
                Ledger::record_zero_failed,
                Ledger::record_cleaned,
                Ledger::record_retired,
            ] {
                l.rows[0] = r;
                assert_eq!(transition(&mut l, base), Err(Error::Busy));
                assert_eq!(l.rows[0], r);
            }
        }
    }

    #[cfg(any(
        feature = "v0303-native-owner-trial",
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-segmented-runtime-trial",
        feature = "v0303-group-arena-trial"
    ))]
    #[test]
    fn pending_frame_preserves_every_generation_and_owner_bit() {
        assert_eq!(core::mem::size_of::<Option<StoredHandle>>(), 28);
        for (index, table, slot, generation, owner_generation) in [
            (0, 1, 0, 1, u64::MAX),
            (COUNT as u32 - 1, u32::MAX, u32::MAX - 1, u64::MAX, 1),
            (42, 0x8000_0001, 0x8000_0002, 1 << 63, 1 << 45),
        ] {
            let handle = Handle {
                index,
                table,
                generation,
                owner: Owner {
                    slot,
                    generation: owner_generation,
                },
            };
            assert_eq!(Handle::from(StoredHandle::from(handle)), handle);
        }
        let mut one = std::vec![FrameMeta::ZERO; COUNT];
        let mut two = std::vec![FrameMeta::ZERO; COUNT];
        let mut original = ordinary_ledger(&mut one);
        let mut other = ordinary_ledger(&mut two);
        let owner = Owner {
            slot: 7,
            generation: 3,
        };
        let held = StoredHandle::from(original.reserve(owner).unwrap());
        let second = other.reserve(owner).unwrap();
        assert_eq!(other.quarantine(held.into()), Err(Error::Stale));
        other.quarantine(second).unwrap();
        original.quarantine(held.into()).unwrap();
        original.reclaim(held.into(), |_| Ok(())).unwrap();
        let next = original.reserve(owner).unwrap();
        assert_eq!(next.index(), Handle::from(held).index());
        assert_ne!(next.generation(), Handle::from(held).generation());
        assert_eq!(original.quarantine(held.into()), Err(Error::Stale));
        assert_eq!(original.inventory().unwrap().reserved, 1);
    }

    #[test]
    fn frame_handle_is_bound_to_the_table_that_issued_it() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let mut other = ordinary_ledger(&mut other_rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let h = ledger.reserve(owner).unwrap();
        let other_h = other.reserve(owner).unwrap();
        assert_eq!(h.index(), other_h.index());
        assert_eq!(h.generation(), other_h.generation());
        assert_eq!(ledger.address(h), other.address(other_h));
        assert_eq!(other.quarantine(h), Err(Error::Stale));
        assert_eq!(other.inventory().unwrap().reserved, 1);
        other.quarantine(other_h).unwrap();
        assert_eq!(other.reclaim(h, |_| panic!()), Err(Error::Stale));
    }

    #[test]
    fn exact_quarantine_is_inert_on_a_retry_after_uncertain_clear() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let h = ledger.reserve(owner).unwrap();
        assert_eq!(
            ledger.commit(h, true, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        let held = ledger.rows[h.index() as usize];
        assert_eq!(ledger.quarantine(h), Ok(()));
        assert_eq!(
            ledger.reclaim(h, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(ledger.rows[h.index() as usize], held);
        ledger.reclaim(h, |_| Ok(())).unwrap();
        assert_eq!(ledger.quarantine(h), Err(Error::Stale));
    }

    #[test]
    fn native_handle_exposes_physical_owner_without_transfer() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 41,
            generation: 73,
        };
        let handle = ledger.reserve(owner).unwrap();
        assert_eq!(handle.owner(), owner);
        ledger.commit(handle, true, |_| Ok(())).unwrap();
        ledger.retain(handle, Reference::Share, |_| Ok(())).unwrap();
        assert_eq!(handle.owner(), owner);
        ledger.quarantine(handle).unwrap();
        assert_eq!(ledger.reclaim(handle, |_| Ok(())), Err(Error::Busy));
        ledger
            .release_ref(handle, Reference::Share, |_| Ok(()))
            .unwrap();
        ledger.reclaim(handle, |_| Ok(())).unwrap();
        let replacement = ledger
            .reserve(Owner {
                generation: 74,
                ..owner
            })
            .unwrap();
        assert_eq!(replacement.owner().generation, 74);
        assert_eq!(handle.owner().generation, 73);
        assert_eq!(
            ledger.retain(handle, Reference::Share, |_| Ok(())),
            Err(Error::Stale)
        );
    }

    #[test]
    fn owned_allocation_requires_live_canonical_owner_and_exact_page() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 41,
            generation: 73,
        };
        let handle = ledger.reserve(owner).unwrap();
        let address = ledger.address(handle);
        assert_eq!(ledger.owned_allocation(owner, address), Err(Error::Stale));
        ledger.commit(handle, true, |_| Ok(())).unwrap();
        let row = ledger.rows[handle.index() as usize];
        assert_eq!(ledger.owned_allocation(owner, address), Ok(handle));
        assert_eq!(ledger.rows[handle.index() as usize], row);
        assert_eq!(
            ledger.owned_allocation(
                Owner {
                    generation: 74,
                    ..owner
                },
                address
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            ledger.owned_allocation(Owner { slot: 42, ..owner }, address),
            Err(Error::Stale)
        );
        assert_eq!(
            ledger.owned_allocation(owner, address + 1),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            ledger.owned_allocation(owner, ledger.base + RAM_BYTES),
            Err(Error::Invalid)
        );
        ledger.quarantine(handle).unwrap();
        assert_eq!(ledger.owned_allocation(owner, address), Err(Error::Stale));
        ledger.reclaim(handle, |_| Ok(())).unwrap();
        assert_eq!(ledger.owned_allocation(owner, address), Err(Error::Stale));
    }

    #[test]
    fn owned_allocation_resolves_current_generation_without_reviving_old_handle() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 41,
            generation: 73,
        };
        let old = ledger.reserve(owner).unwrap();
        let address = ledger.address(old);
        ledger.commit(old, true, |_| Ok(())).unwrap();
        ledger.quarantine(old).unwrap();
        ledger.reclaim(old, |_| Ok(())).unwrap();
        let replacement = ledger.reserve(owner).unwrap();
        assert_eq!(ledger.address(replacement), address);
        ledger.commit(replacement, true, |_| Ok(())).unwrap();
        assert_eq!(ledger.owned_allocation(owner, address), Ok(replacement));
        assert_ne!(replacement.generation(), old.generation());
        assert_eq!(
            ledger.retain(old, Reference::Pin, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(ledger.reclaim(old, |_| panic!()), Err(Error::Stale));
    }

    #[test]
    fn shared_owner_retirement_preflight_preserves_live_borrower_admission() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 41,
            generation: 73,
        };
        let handle = ledger.reserve(owner).unwrap();
        ledger.commit(handle, true, |_| Ok(())).unwrap();
        ledger.retain(handle, Reference::Share, |_| Ok(())).unwrap();
        let before = ledger.rows[handle.index() as usize];
        assert_eq!(ledger.check_unreferenced(handle), Err(Error::Busy));
        assert_eq!(ledger.rows[handle.index() as usize], before);
        // An authorized borrowed object can still fault a new alias while
        // the original owner waits for its last Share to be returned.
        ledger
            .retain(handle, Reference::Mapping, |_| Ok(()))
            .unwrap();
        ledger
            .release_ref(handle, Reference::Share, |_| Ok(()))
            .unwrap();
        assert_eq!(ledger.check_unreferenced(handle), Err(Error::Busy));
        ledger
            .release_ref(handle, Reference::Mapping, |_| Ok(()))
            .unwrap();
        ledger.check_unreferenced(handle).unwrap();
        assert_eq!(
            ledger.rows[handle.index() as usize].flags & STATE,
            ALLOCATED
        );
        ledger.quarantine(handle).unwrap();
        ledger.check_unreferenced(handle).unwrap();
        ledger.reclaim(handle, |_| Ok(())).unwrap();
        assert_eq!(ledger.check_unreferenced(handle), Err(Error::Stale));
    }

    #[test]
    fn native_batch_gate_denial_preserves_frames_generations_and_cursor() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let cursor = ledger.next_free;
        let before = ledger.inventory().unwrap();
        let mut calls = 0;
        assert_eq!(
            ledger.reserve_batch_after::<8>(3, owner, || {
                calls += 1;
                Err(Error::Unauthorized)
            }),
            Err(Error::Unauthorized)
        );
        assert_eq!(calls, 1);
        assert_eq!(ledger.next_free, cursor);
        assert_eq!(ledger.inventory().unwrap(), before);
        let handles = ledger.reserve_batch::<8>(3, owner).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        for (offset, handle) in handles[..3].iter().enumerate() {
            let handle = handle.unwrap();
            assert_eq!(handle.index(), first + offset as u32);
            assert_eq!(handle.generation(), 1);
        }
        assert_eq!(handles[3..], [None; 5]);
        assert_eq!(ledger.reserve(owner).unwrap().index(), first + 3);
    }

    #[test]
    fn native_batch_exhaustion_does_not_enter_final_gate() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let first = (90 * 1024 * 1024 / PAGE) as usize;
        ledger.rows[first + 1..].fill(FrameMeta::unowned(PERMANENT, 0));
        let cursor = ledger.next_free;
        let before = ledger.rows[first];
        assert_eq!(
            ledger.reserve_batch_after::<8>(2, owner, || panic!("partial batch reached gate")),
            Err(Error::Capacity)
        );
        assert_eq!(
            ledger.reserve_batch_after::<2>(3, owner, || panic!("invalid batch reached gate")),
            Err(Error::Invalid)
        );
        assert_eq!(ledger.next_free, cursor);
        assert_eq!(ledger.rows[first], before);
        let handle = ledger.reserve_batch::<1>(1, owner).unwrap()[0].unwrap();
        assert_eq!(handle.index(), first as u32);
        assert_eq!(handle.generation(), 1);
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn exact_batch_rejects_a_blocked_final_frame_without_consuming_the_prefix() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = ordinary_ledger(&mut rows);
        let owner = Owner {
            slot: 7,
            generation: 2,
        };
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        let blocked = ledger.reserve_exact(first + 2, owner).unwrap();
        ledger.quarantine(blocked).unwrap();
        assert_eq!(
            ledger.reclaim(blocked, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        ledger.rows[(first + 3) as usize].frame_generation = u64::MAX;
        ledger.rows[(first + 4) as usize] = FrameMeta::unowned(PERMANENT, u64::MAX);
        let start = first as usize;
        let before = ledger.rows[start..start + 5].to_vec();
        let cursor = ledger.next_free;
        for (indexes, expected) in [
            ([first, first + 2], Error::Busy),
            ([first, first + 3], Error::Exhausted),
            ([first, first + 4], Error::Busy),
            ([first, COUNT as u32], Error::Invalid),
            ([first, first], Error::Invalid),
            ([first + 1, first], Error::Invalid),
        ] {
            assert_eq!(
                ledger.reserve_exact_batch::<2>(&indexes, owner),
                Err(expected)
            );
            assert_eq!(ledger.rows[start..start + 5], before);
            assert_eq!(ledger.next_free, cursor);
        }
        let handles = ledger
            .reserve_exact_batch::<3>(&[first, first + 1], owner)
            .unwrap();
        assert_eq!(handles[0].unwrap().generation(), 1);
        assert_eq!(handles[1].unwrap().generation(), 1);
        assert_eq!(handles[2], None);
        assert_eq!(ledger.next_free, cursor);
    }

    #[test]
    fn exact_layout_and_full_1g_conservation_with_retained_dma() {
        let mut rows = std::vec![FrameMeta::ZERO;COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let fw = [
            region(96 * 1024 * 1024, 4096),
            region(96 * 1024 * 1024, 4096),
        ];
        let mut l = Ledger::initialize(&mut rows, ram, fixed, &fw).unwrap();
        let before = l.inventory().unwrap();
        assert_eq!(before.permanent, 16384 + 2560 + 2048 + 2048 + 1);
        let control = static_region(PAGE, 2 * PAGE, StaticClass::Control);
        assert_eq!(
            l.register_arena_statics(&[static_region(
                64 * 1024 * 1024,
                PAGE,
                StaticClass::Control
            )]),
            Err(Error::Invalid)
        );
        assert_eq!(l.register_arena_statics(&[control]), Ok(2));
        assert_eq!(l.register_arena_statics(&[control]), Err(Error::Busy));
        let start = control.region.start.0;
        assert!(l.statically_pinned(start + PAGE - 1..start + PAGE + 1, StaticClass::Control));
        assert!(!l.statically_pinned(start - 1..start + 1, StaticClass::Control));
        assert_eq!(l.inventory().unwrap(), before);
        let h = l
            .reserve(Owner {
                slot: 1,
                generation: 1,
            })
            .unwrap();
        l.commit(h, true, |_| Ok(())).unwrap();
        l.retain(h, Reference::Dma, |_| Ok(())).unwrap();
        l.quarantine(h).unwrap();
        assert_eq!(l.reclaim(h, |_| panic!()), Err(Error::Busy));
        assert_eq!(
            l.release_ref(h, Reference::Dma, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(l.inventory().unwrap().quarantined, 1);
        l.release_ref(h, Reference::Dma, |_| Ok(())).unwrap();
        assert_eq!(l.reclaim(h, |_| Err(Error::Unknown)), Err(Error::Unknown));
        l.reclaim(h, |_| Ok(())).unwrap();
        assert_eq!(l.inventory().unwrap(), before);
        let n = l
            .reserve(Owner {
                slot: 1,
                generation: 2,
            })
            .unwrap();
        assert_eq!(n.index(), h.index());
        assert_eq!(n.generation(), h.generation() + 1);
        assert_eq!(l.commit(h, false, |_| panic!()), Err(Error::Stale));
    }
    fn static_region(offset: u64, len: u64, class: StaticClass) -> StaticRegion {
        StaticRegion {
            region: region(offset, len),
            class,
        }
    }
    #[test]
    fn reservation_first_fit_rewinds_only_after_successful_reclaim() {
        let mut rows = std::vec![FrameMeta::ZERO;COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let owner = Owner {
            slot: 1,
            generation: 1,
        };
        let a = ledger.reserve(owner).unwrap();
        let b = ledger.reserve(owner).unwrap();
        assert_eq!(b.index(), a.index() + 1);
        ledger.quarantine(a).unwrap();
        assert_eq!(
            ledger.reclaim(a, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        let c = ledger.reserve(owner).unwrap();
        assert_eq!(c.index(), b.index() + 1);
        ledger.reclaim(a, |_| Ok(())).unwrap();
        let again = ledger.reserve(owner).unwrap();
        assert_eq!(again.index(), a.index());
        assert_eq!(again.generation(), a.generation() + 1);
        assert_eq!(ledger.reserve(owner).unwrap().index(), c.index() + 1);
        assert_eq!(ledger.inventory().unwrap().reserved, 4);
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn delegated_exact_reservation_preserves_reference_first_fit_and_generations() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        let target = first + 4;
        let owner = Owner {
            slot: 1,
            generation: 1,
        };
        assert_eq!(ledger.exact_free(0), Ok(false));
        assert_eq!(ledger.reserve_exact(0, owner), Err(Error::Busy));
        assert_eq!(ledger.exact_free(COUNT as u32), Err(Error::Invalid));
        assert_eq!(ledger.exact_free(target), Ok(true));
        let h = ledger.reserve_exact(target, owner).unwrap();
        assert_eq!(h.index(), target);
        assert_eq!(ledger.exact_free(target), Ok(false));
        assert_eq!(ledger.reserve_exact(target, owner), Err(Error::Busy));
        assert_eq!(ledger.reserve(owner).unwrap().index(), first);
        ledger.quarantine(h).unwrap();
        assert_eq!(ledger.exact_free(target), Ok(false));
        assert_eq!(
            ledger.reclaim(h, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(ledger.exact_free(target), Ok(false));
        ledger.reclaim(h, |_| Ok(())).unwrap();
        assert_eq!(ledger.exact_free(target), Ok(true));
        let successor = Owner {
            slot: 1,
            generation: 2,
        };
        let next = ledger.reserve_exact(target, successor).unwrap();
        assert_eq!(next.generation(), h.generation() + 1);
        assert_eq!(ledger.commit(h, false, |_| panic!()), Err(Error::Stale));
        assert_eq!(ledger.inventory().unwrap().reserved, 2);
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn delegation_rejects_real_allocated_and_permanent_frames_atomically() {
        use crate::v0301_candidate::pages::{DelegationIndex, Owner as Shard};
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as usize;
        let h = ledger
            .reserve_exact(
                (first + 1) as u32,
                Owner {
                    slot: 1,
                    generation: 1,
                },
            )
            .unwrap();
        let mut index = DelegationIndex::new();
        assert!(
            index
                .reassign_from_ledger(&ledger, &[first, first + 1], Shard::Root, Shard::Cpu1)
                .is_err()
        );
        assert_eq!(index.owner(first), Ok(Shard::Root));
        assert!(
            index
                .reassign_from_ledger(&ledger, &[0], Shard::Root, Shard::Cpu1)
                .is_err()
        );
        ledger.quarantine(h).unwrap();
        ledger.reclaim(h, |_| Ok(())).unwrap();
        index
            .reassign_from_ledger(&ledger, &[first, first + 1], Shard::Root, Shard::Cpu1)
            .unwrap();
        assert_eq!(index.owner(first), Ok(Shard::Cpu1));
        assert_eq!(index.owner(first + 1), Ok(Shard::Cpu1));
        assert_eq!(ledger.exact_free(first as u32), Ok(true));
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn exact_reservation_retires_exhausted_generation_without_wrapping() {
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        ledger.rows[first as usize].frame_generation = u64::MAX;
        let owner = Owner {
            slot: 1,
            generation: 1,
        };
        assert_eq!(ledger.exact_free(first), Ok(false));
        assert_eq!(ledger.reserve_exact(first, owner), Err(Error::Exhausted));
        assert_eq!(ledger.rows[first as usize].flags, PERMANENT);
        assert_eq!(ledger.reserve(owner).unwrap().index(), first + 1);
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn last_generation_reclaimed_by_pool_is_permanently_retired() {
        use crate::v0301_candidate::{page_transfer::Custody, pages::Owner as Shard};
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        ledger.rows[first as usize].frame_generation = u64::MAX - 1;
        let mut custody = Custody::<1>::new(1).unwrap();
        let mut pool = custody
            .register::<1>(&ledger, Shard::Root, 1, &[first])
            .unwrap();
        let mut page = Some(
            pool.reserve(
                &mut ledger,
                Owner {
                    slot: 1,
                    generation: 1,
                },
            )
            .unwrap(),
        );
        let handle = page.as_ref().unwrap().handle();
        assert_eq!(handle.generation(), u64::MAX);
        ledger.quarantine(handle).unwrap();
        pool.reclaim(&mut ledger, &mut page, |_| Ok(())).unwrap();
        assert!(page.is_none());
        assert_eq!(pool.free(), 0);
        assert_eq!(pool.owned(), 0);
        assert_eq!(ledger.rows[first as usize].flags, PERMANENT);
        assert_eq!(ledger.exact_free(first), Ok(false));
    }

    #[cfg(feature = "v0301-candidate")]
    #[test]
    fn last_generation_bound_quota_retires_physical_capacity_only() {
        use crate::control_plane::Error as QuotaError;
        use crate::v0301_candidate::{
            page_transfer::Custody,
            pages::Owner as Shard,
            quota::{LocalQuota, PrepareError, Resource},
        };
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let ram = MemoryRegion {
            kind: RegionKind::Ram,
            ..region(0, RAM_BYTES)
        };
        let fixed = [
            region(0, 64 * 1024 * 1024),
            region(64 * 1024 * 1024, TABLE_BYTES as u64),
            region(74 * 1024 * 1024, POOL_BYTES),
            region(82 * 1024 * 1024, POOL_BYTES),
        ];
        let mut ledger = Ledger::initialize(&mut rows, ram, fixed, &[]).unwrap();
        let first = (90 * 1024 * 1024 / PAGE) as u32;
        ledger.rows[first as usize].frame_generation = u64::MAX - 1;
        let mut custody = Custody::<1>::new(1).unwrap();
        let mut root = custody
            .register::<1>(&ledger, Shard::Root, 1, &[first])
            .unwrap();
        let mut pool = custody.register::<1>(&ledger, Shard::Cpu1, 1, &[]).unwrap();
        let batch = root.tail(1).unwrap();
        custody
            .export(&ledger, 1, &mut root, pool.identity(), batch)
            .unwrap();
        custody.import(&ledger, 1, &mut pool).unwrap();
        let mut quota = LocalQuota::new(1, 1, Resource::Page, 1).unwrap();
        quota.bind_group(0, 1, 1).unwrap();
        let owner = Owner {
            slot: 1,
            generation: 1,
        };
        let mut page = quota
            .reserve_page(0, 0, 1, &mut pool, &mut ledger, owner)
            .unwrap();
        let handle = page.handle().unwrap();
        assert_eq!(handle.generation(), u64::MAX);
        quota.activate_page(&page).unwrap();
        quota.mark_page_unknown(&page).unwrap();
        ledger.quarantine(handle).unwrap();
        assert_eq!(
            quota.reclaim_page(&mut page, &mut pool, &mut ledger, |_| Err(Error::Unknown)),
            Err(PrepareError::Resource(Error::Unknown))
        );
        assert_eq!(
            (
                pool.owned(),
                pool.free(),
                quota.physical_free(),
                quota.group_free(0, 1)
            ),
            (1, 0, 0, Ok(0))
        );
        quota
            .reclaim_page(&mut page, &mut pool, &mut ledger, |_| Ok(()))
            .unwrap();
        assert_eq!(
            (
                pool.owned(),
                pool.free(),
                quota.physical_free(),
                quota.group_free(0, 1)
            ),
            (0, 0, 0, Ok(1))
        );
        assert_eq!(ledger.rows[first as usize].flags, PERMANENT);
        assert_eq!(ledger.exact_free(first), Ok(false));
        assert_eq!(
            quota
                .reserve_page(0, 0, 1, &mut pool, &mut ledger, owner)
                .err(),
            Some(PrepareError::Quota(QuotaError::Exhausted))
        );
        assert_eq!(quota.group_free(0, 1), Ok(1));
    }

    #[test]
    fn static_registration_golden_control_pool_shape() {
        // Exact native control-pool shape: one 8MiB physically contiguous
        // static backing registered as Control permanent pages.
        let pages = (POOL_BYTES / PAGE) as usize;
        let mut rows = std::vec![FrameMeta::ZERO;pages];
        let mut l = Ledger::initialize_static(
            &mut rows,
            0x40000000,
            &[static_region(0, POOL_BYTES, StaticClass::Control)],
        )
        .unwrap();
        let inv = l.inventory().unwrap();
        assert_eq!(inv.free, 0);
        assert_eq!(inv.reserved, 0);
        assert_eq!(inv.allocated, 0);
        assert_eq!(inv.quarantined, 0);
        assert_eq!(inv.permanent, pages as u32);
        assert_eq!(inv.arena, 0);
        assert_eq!(inv.firmware_extra, 0);
        assert_eq!(inv.metadata, 0);
        assert_eq!(inv.control, pages as u32);
        assert_eq!(inv.progress, 0);
        // Ordinary allocation can never hand out registered static pages.
        assert_eq!(
            l.reserve(Owner {
                slot: 1,
                generation: 1,
            }),
            Err(Error::Capacity)
        );
        assert_eq!(l.inventory().unwrap(), inv);
        // Re-initialization over published rows fails closed.
        assert!(matches!(
            Ledger::initialize_static(
                &mut rows,
                0x40000000,
                &[static_region(0, POOL_BYTES, StaticClass::Control)],
            ),
            Err(Error::Busy)
        ));
    }
    #[test]
    fn static_registration_multi_region_tiling_and_classes() {
        let mut rows = std::vec![FrameMeta::ZERO;6];
        let l = Ledger::initialize_static(
            &mut rows,
            0x40000000,
            &[
                static_region(3 * 4096, 3 * 4096, StaticClass::Progress),
                static_region(0, 4096, StaticClass::Metadata),
                static_region(4096, 2 * 4096, StaticClass::Control),
            ],
        )
        .unwrap();
        let inv = l.inventory().unwrap();
        assert_eq!(inv.permanent, 6);
        assert_eq!(inv.free, 0);
        assert_eq!(inv.metadata, 1);
        assert_eq!(inv.control, 2);
        assert_eq!(inv.progress, 3);
        assert_eq!(inv.arena, 0);
        assert_eq!(inv.firmware_extra, 0);
    }
    #[test]
    fn static_registration_rejects_overlap() {
        let mut rows = std::vec![FrameMeta::ZERO;4];
        assert!(matches!(
            Ledger::initialize_static(
                &mut rows,
                0x40000000,
                &[
                    static_region(0, 3 * 4096, StaticClass::Control),
                    static_region(2 * 4096, 2 * 4096, StaticClass::Progress),
                ],
            ),
            Err(Error::Conflict)
        ));
        // Rejected registration must not publish any row.
        assert!(rows.iter().all(|r| *r == FrameMeta::ZERO));
    }
    #[test]
    fn static_registration_rejects_invalid_geometry() {
        let mut rows = std::vec![FrameMeta::ZERO;4];
        let base = 0x40000000;
        let good = static_region(0, 4 * 4096, StaticClass::Control);
        // Misaligned base, start and length; zero length; wrong kind.
        for bad in [
            Ledger::initialize_static(&mut rows, base + 1, &[good]).err(),
            Ledger::initialize_static(
                &mut rows,
                base,
                &[static_region(1, 4 * 4096, StaticClass::Control)],
            )
            .err(),
            Ledger::initialize_static(
                &mut rows,
                base,
                &[static_region(0, 4097, StaticClass::Control)],
            )
            .err(),
            Ledger::initialize_static(
                &mut rows,
                base,
                &[static_region(0, 0, StaticClass::Control)],
            )
            .err(),
            Ledger::initialize_static(
                &mut rows,
                base,
                &[StaticRegion {
                    region: MemoryRegion {
                        kind: RegionKind::Ram,
                        ..region(0, 4 * 4096)
                    },
                    class: StaticClass::Control,
                }],
            )
            .err(),
        ] {
            assert_eq!(bad, Some(Error::Invalid));
        }
        // Outside the table window (below base and beyond the window).
        assert!(matches!(
            Ledger::initialize_static(
                &mut rows,
                base,
                &[static_region(0, 5 * 4096, StaticClass::Control)],
            ),
            Err(Error::Invalid)
        ));
        let mut low = std::vec![FrameMeta::ZERO;4];
        assert!(matches!(
            Ledger::initialize_static(
                &mut low,
                base + 4 * 4096,
                &[static_region(0, 4 * 4096, StaticClass::Control)],
            ),
            Err(Error::Invalid)
        ));
        // Incomplete coverage: a static ledger never leaves unaccounted rows.
        assert!(matches!(
            Ledger::initialize_static(
                &mut rows,
                base,
                &[static_region(0, 3 * 4096, StaticClass::Control)],
            ),
            Err(Error::Invalid)
        ));
        // Empty region list and more regions than the fixed record capacity.
        assert!(matches!(
            Ledger::initialize_static(&mut rows, base, &[]),
            Err(Error::Invalid)
        ));
        let mut five = std::vec![FrameMeta::ZERO;5];
        assert!(matches!(
            Ledger::initialize_static(
                &mut five,
                base,
                &[
                    static_region(0, 4096, StaticClass::Control),
                    static_region(4096, 4096, StaticClass::Control),
                    static_region(2 * 4096, 4096, StaticClass::Control),
                    static_region(3 * 4096, 4096, StaticClass::Control),
                    static_region(4 * 4096, 4096, StaticClass::Control),
                ],
            ),
            Err(Error::Invalid)
        ));
        // The static table must stay inside the 10MiB global reservation.
        let mut oversized = std::vec![FrameMeta::ZERO;COUNT + 1];
        assert!(matches!(
            Ledger::initialize_static(
                &mut oversized,
                base,
                &[static_region(
                    0,
                    (COUNT as u64 + 1) * 4096,
                    StaticClass::Control
                )],
            ),
            Err(Error::Invalid)
        ));
        assert!(rows.iter().all(|r| *r == FrameMeta::ZERO));
    }
    const P: u64 = 4096;
    // Production-like sparse shape: unsorted, mixed classes, three gaps.
    fn sparse_shape() -> [StaticRegion; 4] {
        [
            static_region(10 * P, 2 * P, StaticClass::Metadata),
            static_region(0, 2 * P, StaticClass::Control),
            static_region(3 * P, P, StaticClass::Control),
            static_region(6 * P, 3 * P, StaticClass::Metadata),
        ]
    }
    #[test]
    fn sparse_gaps_are_permanent_but_unregistered() {
        // Window 12 rows; registered 2+1+3+2 = 8; gaps rows 2, 4..6, 9 = 4.
        let mut rows = std::vec![FrameMeta::ZERO;12];
        let base = 0x40000000;
        let l = Ledger::initialize_static_sparse(&mut rows, base, &sparse_shape()).unwrap();
        let inv = l.inventory().unwrap();
        assert_eq!(inv.permanent, 12);
        assert_eq!(inv.free, 0);
        assert_eq!(inv.metadata, 5);
        assert_eq!(inv.control, 3);
        assert_eq!(inv.arena + inv.firmware_extra + inv.progress, 0);
        let registered = inv.arena + inv.firmware_extra + inv.metadata + inv.control + inv.progress;
        assert_eq!(registered, 8);
        assert!(l.statically_pinned(base + P - 1..base + P + 1, StaticClass::Control));
        assert!(!l.statically_pinned(base + 2 * P - 1..base + 2 * P + 1, StaticClass::Control));
        assert!(!l.statically_pinned(base + 6 * P..base + 6 * P + 1, StaticClass::Control));
        assert!(!l.statically_pinned(base..base, StaticClass::Control));
        drop(l);
        // Every row, gap or registered, is unowned PERMANENT.
        assert!(rows.iter().all(|r| *r == FrameMeta::unowned(PERMANENT, 0)));
    }
    #[test]
    fn sparse_reserve_never_returns_gap_or_registered_rows() {
        let mut rows = std::vec![FrameMeta::ZERO;12];
        let mut l =
            Ledger::initialize_static_sparse(&mut rows, 0x40000000, &sparse_shape()).unwrap();
        let before = l.inventory().unwrap();
        for slot in 1..=16 {
            assert_eq!(
                l.reserve(Owner {
                    slot,
                    generation: 1,
                }),
                Err(Error::Capacity)
            );
        }
        assert_eq!(l.inventory().unwrap(), before);
    }
    #[test]
    fn sparse_overlap_rejects_whole_registration() {
        let mut rows = std::vec![FrameMeta::ZERO;12];
        // Overlap is with an earlier-listed, higher region (unsorted input).
        assert!(matches!(
            Ledger::initialize_static_sparse(
                &mut rows,
                0x40000000,
                &[
                    static_region(6 * P, 3 * P, StaticClass::Metadata),
                    static_region(0, 2 * P, StaticClass::Control),
                    static_region(8 * P, 2 * P, StaticClass::Control),
                ],
            ),
            Err(Error::Conflict)
        ));
        assert!(rows.iter().all(|r| *r == FrameMeta::ZERO));
    }
    #[test]
    fn sparse_rejects_out_of_window_and_bad_geometry() {
        let mut rows = std::vec![FrameMeta::ZERO;4];
        let base = 0x40000000;
        for bad in [
            static_region(3 * P, 2 * P, StaticClass::Control),
            StaticRegion {
                region: MemoryRegion {
                    start: PhysAddr(base - P),
                    len: P,
                    kind: RegionKind::Reserved,
                },
                class: StaticClass::Control,
            },
            static_region(1, P, StaticClass::Control),
            static_region(0, 0, StaticClass::Control),
            StaticRegion {
                region: MemoryRegion {
                    kind: RegionKind::Ram,
                    ..region(0, P)
                },
                class: StaticClass::Control,
            },
        ] {
            assert_eq!(
                Ledger::initialize_static_sparse(&mut rows, base, &[bad]).err(),
                Some(Error::Invalid)
            );
        }
        assert_eq!(
            Ledger::initialize_static_sparse(&mut rows, base, &[]).err(),
            Some(Error::Invalid)
        );
        assert!(rows.iter().all(|r| *r == FrameMeta::ZERO));
        // Re-registration over published rows fails closed.
        let one = [static_region(0, P, StaticClass::Control)];
        assert!(Ledger::initialize_static_sparse(&mut rows, base, &one).is_ok());
        assert_eq!(
            Ledger::initialize_static_sparse(&mut rows, base, &one).err(),
            Some(Error::Busy)
        );
    }
    #[test]
    fn sparse_more_than_16_regions_rejected() {
        let mut rows = std::vec![FrameMeta::ZERO;40];
        let many: std::vec::Vec<StaticRegion> = (0..17)
            .map(|i| static_region(2 * i * P, P, StaticClass::Control))
            .collect();
        assert_eq!(
            Ledger::initialize_static_sparse(&mut rows, 0x40000000, &many).err(),
            Some(Error::Invalid)
        );
        assert!(rows.iter().all(|r| *r == FrameMeta::ZERO));
        // Exactly 16 disjoint regions are accepted.
        let l = Ledger::initialize_static_sparse(&mut rows, 0x40000000, &many[..16]).unwrap();
        let inv = l.inventory().unwrap();
        assert_eq!(inv.control, 16);
        assert_eq!(inv.permanent, 40);
    }
    #[test]
    fn static_pages_refuse_lifecycle_and_reclaim() {
        let mut rows = std::vec![FrameMeta::ZERO;2];
        let mut l = Ledger::initialize_static(
            &mut rows,
            0x40000000,
            &[static_region(0, 2 * 4096, StaticClass::Control)],
        )
        .unwrap();
        let before = l.inventory().unwrap();
        // A handle forged to match the unowned PERMANENT row exactly, and a
        // handle claiming a real owner: neither may transition or reclaim.
        for h in [
            Handle {
                index: 0,
                table: l.table,
                generation: 0,
                owner: Owner {
                    slot: NONE,
                    generation: 0,
                },
            },
            Handle {
                index: 0,
                table: l.table,
                generation: 1,
                owner: Owner {
                    slot: 1,
                    generation: 1,
                },
            },
        ] {
            let expected = if h.owner.slot == NONE {
                Error::Busy
            } else {
                Error::Stale
            };
            assert_eq!(l.commit(h, false, |_| panic!()), Err(expected));
            assert_eq!(l.retain(h, Reference::Mapping, |_| panic!()), Err(expected));
            assert_eq!(
                l.release_ref(h, Reference::Dma, |_| panic!()),
                Err(expected)
            );
            assert_eq!(l.quarantine(h), Err(expected));
            assert_eq!(l.reclaim(h, |_| panic!()), Err(expected));
        }
        assert_eq!(
            l.reserve(Owner {
                slot: 1,
                generation: 1,
            }),
            Err(Error::Capacity)
        );
        // Refcount/quarantine conservation is untouched by refused attempts.
        assert_eq!(l.inventory().unwrap(), before);
    }
    #[test]
    fn static_inventory_rejects_tampered_rows() {
        let mut rows = std::vec![FrameMeta::ZERO;2];
        let l = Ledger::initialize_static(
            &mut rows,
            0x40000000,
            &[static_region(0, 2 * 4096, StaticClass::Control)],
        )
        .unwrap();
        // A permanent row may not carry an owner or any reference.
        l.rows[0].refcnt = 1;
        assert_eq!(l.inventory(), Err(Error::Conflict));
        l.rows[0].refcnt = 0;
        l.rows[0].flags = ALLOCATED;
        l.rows[0].owner_slot = 1;
        l.rows[0].owner_generation = 1;
        l.rows[0].frame_generation = 1;
        assert_eq!(l.inventory(), Err(Error::Conflict));
    }

    use crate::frames::{FramePool, FrameSnapshot, PageZeroer, RevokeComplete};
    fn pool_ram(base: u64, pages: u64) -> MemoryRegion {
        MemoryRegion {
            start: PhysAddr(base),
            len: pages * PAGE,
            kind: RegionKind::Ram,
        }
    }
    struct OkZero;
    impl PageZeroer for OkZero {
        fn zero(&mut self, _: PhysAddr) -> Result<(), FrameError> {
            Ok(())
        }
    }
    struct FailZero;
    impl PageZeroer for FailZero {
        fn zero(&mut self, _: PhysAddr) -> Result<(), FrameError> {
            Err(FrameError::ZeroFailed)
        }
    }
    #[test]
    fn indexed_pool_bridge_preserves_zero_and_owner_custody() {
        struct BufferZero {
            bytes: std::vec::Vec<u8>,
            calls: usize,
        }
        impl PageZeroer for BufferZero {
            fn zero(&mut self, address: PhysAddr) -> Result<(), FrameError> {
                let offset = address
                    .0
                    .checked_sub(0x40000000)
                    .ok_or(FrameError::Invalid)?;
                let offset = usize::try_from(offset).map_err(|_| FrameError::Invalid)?;
                let end = offset.checked_add(4096).ok_or(FrameError::Invalid)?;
                let page = self.bytes.get_mut(offset..end).ok_or(FrameError::Invalid)?;
                page.fill(0);
                self.calls += 1;
                Ok(())
            }
        }
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut storage = crate::frames::FreeFrameIndex::EMPTY;
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        pool.attach_free_index(&mut storage).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let first = TaskId::new(7).unwrap();
        let second = TaskId::new(8).unwrap();
        let mut zero = BufferZero {
            bytes: std::vec![0xa5; 8192],
            calls: 0,
        };
        let a = pool.alloc_zeroed(first, &mut zero).unwrap();
        let b = pool.alloc_zeroed(first, &mut zero).unwrap();
        assert_eq!((a.index(), b.index()), (0, 1));
        assert!(zero.bytes.iter().all(|byte| *byte == 0));
        assert_eq!(zero.calls, 2);
        zero.bytes[4096..8192].fill(0x5a);
        pool.begin_revoke(b, first).unwrap();
        assert_eq!(pool.alloc_zeroed(second, &mut zero), Err(FrameError::Again));
        assert_eq!(zero.calls, 2);
        assert!(zero.bytes[4096..8192].iter().all(|byte| *byte == 0x5a));
        pool.finish_revoke(b, unsafe { RevokeComplete::after_unmap(b) })
            .unwrap();
        let reused = pool.alloc_zeroed(second, &mut zero).unwrap();
        assert_eq!(reused.address(), b.address());
        assert_ne!(reused, b);
        assert_eq!(zero.calls, 3);
        assert!(zero.bytes[4096..8192].iter().all(|byte| *byte == 0));
        pool.check_owned(reused, second).unwrap();
        assert_eq!(pool.check_owned(b, first), Err(FrameError::Stale));
        bridge.conservation(pool.snapshot()).unwrap();
        let row = bridge.ledger.borrow().rows[1];
        assert_eq!(row.flags, ALLOCATED);
        assert_eq!(row.owner_slot, 8);
        assert_eq!(row.frame_generation, 2);
    }

    #[test]
    fn pool_bridge_alloc_records_allocated_with_owner_and_generation() {
        let ram = [pool_ram(0x40000000, 4)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 4];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 4];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        let h = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(h.address(), PhysAddr(0x40000000));
        let h2 = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(h2.address(), PhysAddr(0x40001000));
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        assert_eq!(
            (
                inv.free,
                inv.reserved,
                inv.allocated,
                inv.quarantined,
                inv.permanent
            ),
            (2, 0, 2, 0, 0)
        );
        // Conservation: pool capacity equals the ledger's non-permanent rows.
        assert_eq!(
            pool.snapshot().capacity as u32,
            inv.free + inv.reserved + inv.allocated + inv.quarantined
        );
        assert_eq!(pool.snapshot().used as u32, inv.allocated);
        let r = bridge.ledger.borrow().rows[0];
        assert_eq!(r.flags, ALLOCATED);
        assert_eq!(r.owner_slot, 7);
        assert_eq!(r.owner_generation, 1);
        assert_eq!(r.frame_generation, 1);
        assert_eq!(bridge.ledger.borrow().rows[1].frame_generation, 1);
    }
    #[test]
    fn pool_bridge_free_requires_zero_proof_and_rejects_double_free() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        let h = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        pool.begin_revoke(h, owner).unwrap();
        pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
            .unwrap();
        // Double free is rejected at the pool level; inventory is untouched.
        assert_eq!(
            pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) }),
            Err(FrameError::Stale)
        );
        assert_eq!(pool.begin_revoke(h, owner), Err(FrameError::Owner));
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        assert_eq!((inv.free, inv.allocated, inv.quarantined), (1, 0, 1));
        assert_eq!(bridge.ledger.borrow().rows[0].flags, QUARANTINED | DIRTY);
        assert_eq!(bridge.ledger.borrow().rows[0].owner_slot, NONE);
        // A second ledger-level completion also rejects (double-free).
        assert_eq!(
            bridge.ledger.borrow_mut().record_finish_revoke(0x40000000),
            Err(Error::Busy)
        );
        // The pool counts the returned dirty page as free capacity, but the
        // ledger keeps it quarantined until zero proof; capacity conserves.
        assert_eq!(pool.snapshot().free, 2);
        assert_eq!(
            pool.snapshot().capacity as u32,
            inv.free + inv.reserved + inv.allocated + inv.quarantined
        );
        // The clean_one zero proof returns the row to FREE, keeping history.
        pool.attach_recorder(&bridge);
        assert!(pool.clean_one(&mut OkZero).unwrap());
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        assert_eq!((inv.free, inv.quarantined), (2, 0));
        assert_eq!(bridge.ledger.borrow().rows[0].flags, FREE);
        assert_eq!(bridge.ledger.borrow().rows[0].frame_generation, 1);
    }
    #[test]
    fn pool_bridge_quarantines_failed_zeroing_and_recovers() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        assert_eq!(
            pool.alloc_zeroed(owner, &mut FailZero),
            Err(FrameError::ZeroFailed)
        );
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        assert_eq!((inv.free, inv.allocated, inv.quarantined), (1, 0, 1));
        assert_eq!(bridge.ledger.borrow().rows[0].flags, QUARANTINED | DIRTY);
        assert_eq!(bridge.ledger.borrow().rows[0].frame_generation, 0);
        // The pool page stays dirty and unowned: free capacity is unchanged.
        assert_eq!(
            pool.snapshot(),
            FrameSnapshot {
                capacity: 2,
                free: 2,
                used: 0
            }
        );
        // A retried allocation re-zeroes and records ALLOCATED at generation 1.
        pool.attach_recorder(&bridge);
        let h = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(h.index(), 0);
        pool.begin_revoke(h, owner).unwrap();
        pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
            .unwrap();
        // Failed clearing during cleaning keeps the quarantine.
        assert_eq!(pool.clean_one(&mut FailZero), Err(FrameError::ZeroFailed));
        pool.detach_recorder();
        assert_eq!(bridge.inventory().unwrap().quarantined, 1);
        assert_eq!(bridge.ledger.borrow().rows[0].flags, QUARANTINED | DIRTY);
        // Successful clearing is the zero proof; the next alloc stays in
        // generation lockstep with the pool.
        pool.attach_recorder(&bridge);
        assert!(pool.clean_one(&mut OkZero).unwrap());
        let h2 = pool.alloc_clean(owner).unwrap();
        assert_eq!(h2.index(), 0);
        pool.detach_recorder();
        assert_eq!(bridge.ledger.borrow().rows[0].flags, ALLOCATED);
        assert_eq!(bridge.ledger.borrow().rows[0].frame_generation, 2);
        assert_eq!(bridge.inventory().unwrap().allocated, 1);
    }
    #[test]
    fn pool_bridge_conservation_across_mixed_lifecycle() {
        let ram = [pool_ram(0x40000000, 4)];
        let reserved = [region(4096, 4096)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 4];
        let mut pool = FramePool::from_memory(&ram, &reserved, &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 4];
        let bridge = PoolBridge::new(
            Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &reserved).unwrap(),
        )
        .unwrap();
        assert_eq!(pool.snapshot().capacity, 3);
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        let mut handles = std::vec::Vec::new();
        for _ in 0..3 {
            handles.push(pool.alloc_zeroed(owner, &mut OkZero).unwrap());
        }
        assert_eq!(
            pool.alloc_zeroed(owner, &mut OkZero),
            Err(FrameError::Exhausted)
        );
        pool.begin_revoke(handles[0], owner).unwrap();
        pool.finish_revoke(handles[0], unsafe {
            RevokeComplete::after_unmap(handles[0])
        })
        .unwrap();
        assert!(pool.clean_one(&mut OkZero).unwrap());
        let again = pool.alloc_clean(owner).unwrap();
        assert_eq!(again.index(), handles[0].index());
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        assert_eq!(inv.permanent, 1);
        assert_eq!(
            (inv.free, inv.reserved, inv.allocated, inv.quarantined),
            (0, 0, 3, 0)
        );
        assert_eq!(
            pool.snapshot().capacity as u32,
            inv.free + inv.reserved + inv.allocated + inv.quarantined
        );
        assert_eq!(pool.snapshot().used as u32, inv.allocated);
        // The excluded page can never be recorded as a pool allocation.
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x40001000,
                Owner {
                    slot: 7,
                    generation: 1
                },
                1
            ),
            Err(Error::Busy)
        );
        assert_eq!(bridge.inventory().unwrap(), inv);
    }
    #[test]
    fn pool_bridge_rejects_invalid_owner_and_divergent_rows() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        // The NONE sentinel slot can never become a ledger owner; the pool
        // allocation aborts fail-closed before publishing ownership.
        let sentinel = TaskId::new(NONE).unwrap();
        assert_eq!(
            pool.alloc_zeroed(sentinel, &mut OkZero),
            Err(FrameError::Ledger)
        );
        assert_eq!(pool.snapshot().used, 0);
        let owner = TaskId::new(7).unwrap();
        pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        pool.detach_recorder();
        let inv = bridge.inventory().unwrap();
        // Double recording, divergent generation and forged geometry all
        // fail closed without publishing anything.
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x40000000,
                Owner {
                    slot: 7,
                    generation: 1
                },
                2
            ),
            Err(Error::Busy)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x40001000,
                Owner {
                    slot: 7,
                    generation: 1
                },
                2
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x40000001,
                Owner {
                    slot: 7,
                    generation: 1
                },
                1
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x50000000,
                Owner {
                    slot: 7,
                    generation: 1
                },
                1
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().record_alloc(
                0x40001000,
                Owner {
                    slot: NONE,
                    generation: 1
                },
                1
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(bridge.inventory().unwrap(), inv);
    }
    #[test]
    fn pool_ledger_geometry_mirrors_pool_and_fails_closed() {
        // Two RAM regions with a gap; a reserved exclusion inside the first.
        let ram = [pool_ram(0x40000000, 2), pool_ram(0x40004000, 2)];
        let reserved = [region(4096, 4096)];
        let mut rows = std::vec![FrameMeta::ZERO; 6];
        let l = Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &reserved).unwrap();
        let inv = l.inventory().unwrap();
        assert_eq!((inv.free, inv.permanent), (3, 3));
        assert_eq!(l.rows[0].flags, FREE | DIRTY);
        assert_eq!(l.rows[1].flags, PERMANENT);
        assert_eq!(l.rows[2].flags, PERMANENT);
        assert_eq!(l.rows[3].flags, PERMANENT);
        assert_eq!(l.rows[4].flags, FREE | DIRTY);
        assert_eq!(l.rows[5].flags, FREE | DIRTY);
        drop(l);
        // Rejected initialization publishes nothing.
        let mut fresh = std::vec![FrameMeta::ZERO; 4];
        let good = pool_ram(0x40000000, 4);
        let overlap = [good, pool_ram(0x40001000, 4096)];
        let nine = [good; 9];
        let mut many_reserved = std::vec::Vec::new();
        for i in 0..33u64 {
            many_reserved.push(region(i * 4096, 4096));
        }
        let mut empty: [FrameMeta; 0] = [];
        for bad in [
            Ledger::initialize_pool(&mut fresh, 0x40000001, &[good], &[]).err(),
            Ledger::initialize_pool(&mut fresh, 0x40000000, &overlap, &[]).err(),
            Ledger::initialize_pool(&mut fresh, 0x40000000, &nine, &[]).err(),
            Ledger::initialize_pool(&mut fresh, 0x40000000, &[good], &many_reserved).err(),
            Ledger::initialize_pool(&mut fresh, 0x40000000, &[pool_ram(0x40000000, 5)], &[]).err(),
            Ledger::initialize_pool(&mut empty, 0x40000000, &[good], &[]).err(),
        ] {
            assert_eq!(bad, Some(Error::Invalid));
        }
        // The pool's 65536-page admission cap is mirrored.
        let mut big = std::vec![FrameMeta::ZERO; 65537];
        assert_eq!(
            Ledger::initialize_pool(&mut big, 0x40000000, &[pool_ram(0x40000000, 65537)], &[])
                .err(),
            Some(Error::Capacity)
        );
        // Published rows refuse re-initialization.
        assert_eq!(
            Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &reserved).err(),
            Some(Error::Busy)
        );
        assert!(fresh.iter().all(|r| *r == FrameMeta::ZERO));
    }
    #[test]
    fn pool_ledger_refuses_ordinary_handle_lifecycle() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let mut l = Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap();
        assert_eq!(
            l.reserve(Owner {
                slot: 1,
                generation: 1
            }),
            Err(Error::Capacity)
        );
        // Drive one row through the bridge, then forge its exact handle: the
        // ordinary lifecycle must still refuse to bypass the pool mirror.
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let bridge = PoolBridge::new(l).unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        pool.detach_recorder();
        let forged = Handle {
            index: 0,
            table: bridge.ledger.borrow().table,
            generation: 1,
            owner: Owner {
                slot: 7,
                generation: 1,
            },
        };
        assert_eq!(
            bridge
                .ledger
                .borrow_mut()
                .commit(forged, false, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(
            bridge
                .ledger
                .borrow_mut()
                .retain(forged, Reference::Mapping, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(
            bridge
                .ledger
                .borrow_mut()
                .release_ref(forged, Reference::Dma, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().quarantine(forged),
            Err(Error::Busy)
        );
        assert_eq!(
            bridge.ledger.borrow_mut().reclaim(forged, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(bridge.inventory().unwrap().allocated, 1);
        // Only pool-mode ledgers may be wrapped by the bridge.
        let mut static_rows = std::vec![FrameMeta::ZERO; 1];
        let sl = Ledger::initialize_static(
            &mut static_rows,
            0x40000000,
            &[static_region(0, 4096, StaticClass::Control)],
        )
        .unwrap();
        assert_eq!(PoolBridge::new(sl).err(), Some(Error::Busy));
    }
    #[test]
    fn pool_bridge_retirement_mirrors_permanent() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        let before = bridge.inventory().unwrap();
        assert_eq!(
            bridge.ledger.borrow_mut().record_retired(0x40000000),
            Ok(())
        );
        let inv = bridge.inventory().unwrap();
        assert_eq!(inv.free, before.free - 1);
        assert_eq!(inv.permanent, 1);
        assert_eq!(bridge.ledger.borrow().rows[0].flags, PERMANENT);
        // Retirement is monotone; owned or already-permanent rows reject.
        assert_eq!(
            bridge.ledger.borrow_mut().record_retired(0x40000000),
            Err(Error::Busy)
        );
        assert!(
            bridge
                .ledger
                .borrow_mut()
                .record_alloc(
                    0x40001000,
                    Owner {
                        slot: 7,
                        generation: 1
                    },
                    1
                )
                .is_ok()
        );
        assert_eq!(
            bridge.ledger.borrow_mut().record_retired(0x40001000),
            Err(Error::Busy)
        );
        assert_eq!(bridge.inventory().unwrap().allocated, 1);
    }
    #[test]
    fn pool_bridge_conservation_desktop_lifecycle() {
        // Exact desktop pool ordering: alloc_zeroed grants ownership;
        // release begins revocation, zeroes the page, then finishes; freed
        // pages are re-zeroed by the next alloc_zeroed (the desktop pool
        // never calls clean_one). Conservation must hold at every step.
        let ram = [pool_ram(0x40000000, 3)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 3];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 3];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        let mut handles = std::vec::Vec::new();
        for _ in 0..3 {
            handles.push(pool.alloc_zeroed(owner, &mut OkZero).unwrap());
            assert!(bridge.conservation(pool.snapshot()).is_ok());
        }
        assert_eq!(pool.snapshot().used, 3);
        assert_eq!(bridge.inventory().unwrap().allocated, 3);
        // While revoking, the frame stays used in the pool but is already
        // quarantined in the mirror; the used bound must cover that.
        let h = handles[1];
        pool.begin_revoke(h, owner).unwrap();
        let mid = bridge.inventory().unwrap();
        assert_eq!((mid.allocated, mid.quarantined), (2, 1));
        assert_eq!(pool.snapshot().used, 3);
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        OkZero.zero(h.address()).unwrap();
        pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
            .unwrap();
        // The returned dirty page is pool free capacity but stays
        // quarantined in the mirror until the next allocation's zero proof.
        let after = bridge.inventory().unwrap();
        assert_eq!((after.free, after.allocated, after.quarantined), (0, 2, 1));
        assert_eq!(pool.snapshot().free, 1);
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        // Re-allocation re-zeroes the dirty page and records generation 2.
        let again = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(again.index(), h.index());
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        assert_eq!(bridge.ledger.borrow().rows[1].frame_generation, 2);
        // Failed zeroing quarantines without consuming pool free capacity.
        pool.begin_revoke(handles[0], owner).unwrap();
        pool.finish_revoke(handles[0], unsafe {
            RevokeComplete::after_unmap(handles[0])
        })
        .unwrap();
        assert_eq!(
            pool.alloc_zeroed(owner, &mut FailZero),
            Err(FrameError::ZeroFailed)
        );
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        assert_eq!(bridge.inventory().unwrap().quarantined, 1);
        assert_eq!(pool.snapshot().free, 1);
        // Recovery: the retried allocation is the zero proof.
        let recovered = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(recovered.index(), handles[0].index());
        assert!(bridge.conservation(pool.snapshot()).is_ok());
        assert_eq!(bridge.inventory().unwrap().allocated, 3);
    }
    #[test]
    fn pool_bridge_conservation_checks_free_and_owned_quarantine() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = [crate::frames::FrameMeta::EMPTY; 2];
        let mut rows = [FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        let check = |snapshot: FrameSnapshot| {
            let before = [
                bridge.ledger.borrow().rows[0],
                bridge.ledger.borrow().rows[1],
            ];
            for used in [0, 1, 2, usize::MAX] {
                for free in [0, 1, 2, usize::MAX] {
                    let candidate = FrameSnapshot {
                        used,
                        free,
                        ..snapshot
                    };
                    assert_eq!(
                        bridge.conservation(candidate),
                        if candidate == snapshot {
                            Ok(())
                        } else {
                            Err(Error::Conflict)
                        },
                        "snapshot {snapshot:?}, candidate {candidate:?}"
                    );
                }
            }
            assert_eq!(&bridge.ledger.borrow().rows[..], &before);
        };
        check(pool.snapshot());
        assert_eq!(pool.clean_one(&mut FailZero), Err(FrameError::ZeroFailed));
        check(pool.snapshot());
        let a = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        check(pool.snapshot());
        let b = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        check(pool.snapshot());
        pool.begin_revoke(a, owner).unwrap();
        check(pool.snapshot());
        pool.begin_revoke(b, owner).unwrap();
        check(pool.snapshot());
        assert_eq!(
            pool.alloc_zeroed(owner, &mut OkZero),
            Err(FrameError::Again)
        );
        // Host-only simulated completion; no actual mapping or DMA exists.
        pool.finish_revoke(a, unsafe { RevokeComplete::after_unmap(a) })
            .unwrap();
        check(pool.snapshot());
        assert_eq!(pool.clean_one(&mut FailZero), Err(FrameError::ZeroFailed));
        check(pool.snapshot());
        assert!(pool.clean_one(&mut OkZero).unwrap());
        check(pool.snapshot());
        pool.finish_revoke(b, unsafe { RevokeComplete::after_unmap(b) })
            .unwrap();
        check(pool.snapshot());
        assert!(pool.clean_one(&mut OkZero).unwrap());
        check(pool.snapshot());
    }
    #[test]
    fn pool_bridge_conservation_rejects_divergent_snapshots() {
        let ram = [pool_ram(0x40000000, 2)];
        let mut metadata = std::vec![crate::frames::FrameMeta::EMPTY; 2];
        let mut pool = FramePool::from_memory(&ram, &[], &mut metadata).unwrap();
        let mut rows = std::vec![FrameMeta::ZERO; 2];
        let bridge =
            PoolBridge::new(Ledger::initialize_pool(&mut rows, 0x40000000, &ram, &[]).unwrap())
                .unwrap();
        pool.attach_recorder(&bridge);
        let owner = TaskId::new(7).unwrap();
        let h = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        let good = pool.snapshot();
        assert!(bridge.conservation(good).is_ok());
        // Capacity must equal the ledger's non-permanent rows exactly.
        assert_eq!(
            bridge.conservation(FrameSnapshot {
                capacity: good.capacity + 1,
                ..good
            }),
            Err(Error::Conflict)
        );
        assert_eq!(
            bridge.conservation(FrameSnapshot {
                capacity: good.capacity - 1,
                ..good
            }),
            Err(Error::Conflict)
        );
        // Used must equal allocated plus owned quarantined rows.
        assert_eq!(
            bridge.conservation(FrameSnapshot { used: 0, ..good }),
            Err(Error::Conflict)
        );
        assert_eq!(
            bridge.conservation(FrameSnapshot {
                used: good.used + 2,
                ..good
            }),
            Err(Error::Conflict)
        );
        // Divergence checks never mutate the mirror.
        assert_eq!(bridge.inventory().unwrap().allocated, 1);
        // A ledger-side retirement diverges from the unchanged pool ...
        pool.begin_revoke(h, owner).unwrap();
        pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
            .unwrap();
        assert_eq!(
            bridge.ledger.borrow_mut().record_retired(0x40000000),
            Ok(())
        );
        assert_eq!(bridge.conservation(pool.snapshot()), Err(Error::Conflict));
        // ... and conserves only with the matching capacity shrink.
        assert!(
            bridge
                .conservation(FrameSnapshot {
                    capacity: 1,
                    free: 1,
                    used: 0
                })
                .is_ok()
        );
    }
    #[test]
    fn static_attachment_pattern_matches_desktop_wiring() {
        // Compile-and-run evidence for the gated desktop pool wiring: a
        // static row table plus a static bridge slot, 'static attachment
        // through addr_of_mut!, conservation before publishing, then the
        // desktop lifecycle through the published static pool. These
        // statics are local to this test and touched nowhere else.
        const PAGES: usize = 4;
        static mut ROWS: [FrameMeta; PAGES] = [FrameMeta::ZERO; PAGES];
        static mut BRIDGE: Option<PoolBridge<'static>> = None;
        static mut META: [crate::frames::FrameMeta; PAGES] =
            [crate::frames::FrameMeta::EMPTY; PAGES];
        static mut POOL: Option<FramePool<'static>> = None;
        let base = 0x40000000u64;
        let ram = [pool_ram(base, PAGES as u64)];
        // SAFETY: single-threaded test; no aliasing access to these statics.
        let metadata: &'static mut [crate::frames::FrameMeta] =
            unsafe { &mut *core::ptr::addr_of_mut!(META) };
        let mut new_pool = FramePool::from_memory(&ram, &[], metadata).unwrap();
        let rows: &'static mut [FrameMeta] = unsafe { &mut *core::ptr::addr_of_mut!(ROWS) };
        // The desktop wiring admits a window slice of the static table.
        let ledger = Ledger::initialize_pool(&mut rows[..PAGES], base, &ram, &[]).unwrap();
        let bridge = PoolBridge::new(ledger).unwrap();
        assert!(bridge.conservation(new_pool.snapshot()).is_ok());
        let slot: &'static mut Option<PoolBridge<'static>> =
            unsafe { &mut *core::ptr::addr_of_mut!(BRIDGE) };
        *slot = Some(bridge);
        new_pool.attach_recorder(slot.as_ref().unwrap());
        let pool_slot: &'static mut Option<FramePool<'static>> =
            unsafe { &mut *core::ptr::addr_of_mut!(POOL) };
        *pool_slot = Some(new_pool);
        let pool = pool_slot.as_mut().unwrap();
        let owner = TaskId::new(7).unwrap();
        let mut handles = std::vec::Vec::new();
        for _ in 0..PAGES {
            handles.push(pool.alloc_zeroed(owner, &mut OkZero).unwrap());
            assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        }
        assert_eq!(
            pool.alloc_zeroed(owner, &mut OkZero),
            Err(FrameError::Exhausted)
        );
        for h in handles {
            pool.begin_revoke(h, owner).unwrap();
            OkZero.zero(h.address()).unwrap();
            pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
                .unwrap();
            assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        }
        let inv = slot.as_ref().unwrap().inventory().unwrap();
        assert_eq!(
            (inv.free, inv.allocated, inv.quarantined, inv.permanent),
            (0, 0, PAGES as u32, 0)
        );
        assert_eq!(pool.snapshot().free, PAGES);
        // Re-allocation after release stays in generation lockstep.
        let again = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(again.index(), 0);
        assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        assert_eq!(
            slot.as_ref().unwrap().ledger.borrow().rows[0].frame_generation,
            2
        );
    }
    #[test]
    fn desktop_init_partial_window_mirrors_and_conserves() {
        // Production init geometry (desktop pool.rs): the static ledger table
        // is sized for the maximum pool, but init admits only the reserved
        // window `bytes / 4096` by slicing `rows[..pages]`. Rows beyond the
        // admitted window must stay untouched, and conservation must be
        // measured against the admitted window, not the whole static table.
        const TABLE: usize = 8;
        const PAGES: usize = 3;
        static mut ROWS: [FrameMeta; TABLE] = [FrameMeta::ZERO; TABLE];
        static mut BRIDGE: Option<PoolBridge<'static>> = None;
        static mut META: [crate::frames::FrameMeta; TABLE] =
            [crate::frames::FrameMeta::EMPTY; TABLE];
        static mut POOL: Option<FramePool<'static>> = None;
        let base = 0x40000000u64;
        let ram = [pool_ram(base, PAGES as u64)];
        // SAFETY: single-threaded test; no aliasing access to these statics.
        let metadata: &'static mut [crate::frames::FrameMeta] =
            unsafe { &mut *core::ptr::addr_of_mut!(META) };
        let mut new_pool = FramePool::from_memory(&ram, &[], metadata).unwrap();
        let rows: &'static mut [FrameMeta] = unsafe { &mut *core::ptr::addr_of_mut!(ROWS) };
        let ledger = Ledger::initialize_pool(&mut rows[..PAGES], base, &ram, &[]).unwrap();
        let bridge = PoolBridge::new(ledger).unwrap();
        // Fail closed before publishing, exactly like the desktop init.
        assert!(bridge.conservation(new_pool.snapshot()).is_ok());
        let slot: &'static mut Option<PoolBridge<'static>> =
            unsafe { &mut *core::ptr::addr_of_mut!(BRIDGE) };
        *slot = Some(bridge);
        new_pool.attach_recorder(slot.as_ref().unwrap());
        let pool_slot: &'static mut Option<FramePool<'static>> =
            unsafe { &mut *core::ptr::addr_of_mut!(POOL) };
        *pool_slot = Some(new_pool);
        let pool = pool_slot.as_mut().unwrap();
        // The mirror describes only the admitted window; the static tail is
        // never touched (read through a fresh shared borrow of the raw static).
        let tail: &[FrameMeta] = unsafe {
            core::slice::from_raw_parts(
                core::ptr::addr_of!(ROWS).cast::<FrameMeta>().add(PAGES),
                TABLE - PAGES,
            )
        };
        assert!(tail.iter().all(|r| *r == FrameMeta::ZERO));
        let owner = TaskId::new(7).unwrap();
        let mut handles = std::vec::Vec::new();
        for _ in 0..PAGES {
            handles.push(pool.alloc_zeroed(owner, &mut OkZero).unwrap());
            assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        }
        assert_eq!(
            pool.alloc_zeroed(owner, &mut OkZero),
            Err(FrameError::Exhausted)
        );
        assert_eq!(
            slot.as_ref().unwrap().inventory().unwrap().allocated,
            PAGES as u32
        );
        // Desktop release ordering: begin_revoke, zero, finish_revoke.
        for h in handles {
            pool.begin_revoke(h, owner).unwrap();
            OkZero.zero(h.address()).unwrap();
            pool.finish_revoke(h, unsafe { RevokeComplete::after_unmap(h) })
                .unwrap();
            assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        }
        assert_eq!(pool.snapshot().free, PAGES);
        // Re-allocation re-zeroes the dirty page and stays in generation lockstep.
        let again = pool.alloc_zeroed(owner, &mut OkZero).unwrap();
        assert_eq!(again.index(), 0);
        assert!(slot.as_ref().unwrap().conservation(pool.snapshot()).is_ok());
        assert_eq!(
            slot.as_ref().unwrap().ledger.borrow().rows[0].frame_generation,
            2
        );
        // The un-admitted tail of the static table is still untouched.
        let tail: &[FrameMeta] = unsafe {
            core::slice::from_raw_parts(
                core::ptr::addr_of!(ROWS).cast::<FrameMeta>().add(PAGES),
                TABLE - PAGES,
            )
        };
        assert!(tail.iter().all(|r| *r == FrameMeta::ZERO));
    }
}
