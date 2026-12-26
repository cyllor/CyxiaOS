//! Bounded memfd backing metadata. Hardware pages, AI admission and TLB ordering
//! belong to the kernel. An OFD (including SCM in-flight references) and each
//! mapping independently keep a backing alive.
use crate::Errno;
use crate::page_slots::{BITS, PageSlots};

pub const PAGE_SIZE: usize = 4096;
pub const PAGES: usize = 4096;
// Concurrent wallpaper, applets, and Chrome buffers need separate backing.
// Extra address space lets live Wayland aliases stay put while buffers turn
// over. PAGES remains the per-process charge limit, including duplicate maps.
pub const VIRTUAL_PAGES: usize = if cfg!(feature = "fusion-chromium-internet") {
    2 * PAGES
} else {
    PAGES
};
const DESKTOP_CHROME: bool = cfg!(all(
    feature = "browser-wayland-session",
    feature = "cosmic-session"
));
// A live resize keeps old surfaces until the compositor releases them.
pub const BACKING_PAGES: usize = if cfg!(feature = "fusion-chromium-internet") {
    32_768
} else if cfg!(feature = "fusion-display-64m") {
    16_384
} else if DESKTOP_CHROME {
    8192
} else {
    PAGES
};
// Multiple tabs may retain hundreds of small buffers during compositing.
pub const OBJECTS: usize = if cfg!(feature = "fusion-chromium-internet") {
    512
} else if cfg!(feature = "fusion-display-64m") {
    256
} else if DESKTOP_CHROME {
    128
} else if cfg!(any(
    feature = "cosmic-notifications-applet-v1",
    feature = "browser-wayland-session"
)) {
    48
} else if cfg!(feature = "cosmic-applets-v1") {
    32
} else {
    16
};
const INDEX_BITS: u32 = if OBJECTS > 256 { 9 } else { 8 };
const _: () = assert!(OBJECTS <= 1 << INDEX_BITS);
/// Extract the table index only. The caller must validate the generation
/// through Backings before accessing any parallel owner table.
pub const fn slot_index(handle: u64) -> usize {
    (handle & ((1 << INDEX_BITS) - 1)) as usize
}

#[cfg(feature = "fusion-chromium-internet")]
mod blocks;
#[cfg(feature = "fusion-chromium-internet")]
const SLOTS: usize = OBJECT_PAGES.div_ceil(blocks::BLOCK);
#[cfg(not(feature = "fusion-chromium-internet"))]
const SLOTS: usize = OBJECT_PAGES;
pub const OBJECT_PAGES: usize = 2048;
#[cfg(not(feature = "cosmic-applets-v1"))]
pub const MAPPINGS: usize = 16;
#[cfg(feature = "cosmic-applets-v1")]
pub const MAPPINGS: usize = 32;
pub const BASE: u64 = 0x0600_0000;
pub const END: u64 = BASE + (VIRTUAL_PAGES * PAGE_SIZE) as u64;
pub const SEAL_SEAL: u32 = 1;
pub const SEAL_SHRINK: u32 = 2;
pub const SEAL_GROW: u32 = 4;
pub const SEAL_WRITE: u32 = 8;
const NONE: u16 = u16::MAX;
const MAX_GENERATION: u64 = u64::MAX >> INDEX_BITS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub size: usize,
    pub seals: u32,
    pub mappings: usize,
    /// Shared aliases that retain permission to become writable (VM_MAYWRITE).
    pub writable_mappings: usize,
    pub description: bool,
}
struct Object {
    generation: u64,
    live: bool,
    description: bool,
    mappings: u16,
    writable_mappings: u16,
    size: usize,
    seals: u32,
    slots: [u16; SLOTS],
}
impl Object {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        description: false,
        mappings: 0,
        writable_mappings: 0,
        size: 0,
        seals: 0,
        slots: [NONE; SLOTS],
    };
}
/// Caller-owned scratch: never return a multi-kilobyte page list on an exception stack.
pub struct Batch {
    slots: [u16; OBJECT_PAGES],
    count: usize,
}
impl Default for Batch {
    fn default() -> Self {
        Self::new()
    }
}
impl Batch {
    pub const fn new() -> Self {
        Self {
            slots: [NONE; OBJECT_PAGES],
            count: 0,
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.slots[..self.count].iter().map(|v| usize::from(*v))
    }
    pub fn count(&self) -> usize {
        self.count
    }
}
pub struct Backings {
    objects: [Object; OBJECTS],
    #[cfg(feature = "fusion-chromium-internet")]
    blocks: blocks::Blocks,
    used: PageSlots<{ BACKING_PAGES.div_ceil(BITS) }>,
    pages: usize,
    page_limit: usize,
    object_limit: usize,
}
impl Default for Backings {
    fn default() -> Self {
        Self::new()
    }
}
impl Backings {
    pub const fn new() -> Self {
        // Materialize the large fixed table once in read-only storage.
        // Debug builds must not construct a second table on the caller stack.
        const {
            Self {
                objects: [const { Object::EMPTY }; OBJECTS],
                #[cfg(feature = "fusion-chromium-internet")]
                blocks: blocks::Blocks::new(),
                used: PageSlots::new(),
                pages: 0,
                page_limit: BACKING_PAGES,
                object_limit: OBJECTS,
            }
        }
    }
    pub fn set_boot_limits(&mut self, pages: usize, objects: usize) -> Result<(), Errno> {
        if !(1..=BACKING_PAGES).contains(&pages) || !(1..=OBJECTS).contains(&objects) {
            return Err(Errno::Inval);
        }
        if self.objects.iter().any(|object| object.generation != 0) {
            return Err(Errno::Busy);
        }
        self.page_limit = pages;
        self.object_limit = objects;
        Ok(())
    }
    pub fn page_capacity(&self) -> usize {
        self.page_limit
    }
    pub fn object_capacity(&self) -> usize {
        self.object_limit
    }
    fn index(&self, handle: u64) -> Result<usize, Errno> {
        let i = slot_index(handle);
        self.objects
            .get(i)
            .filter(|o| o.live && o.generation == handle >> INDEX_BITS)
            .map(|_| i)
            .ok_or(Errno::Badf)
    }
    pub fn free_pages(&self) -> usize {
        self.page_limit - self.pages
    }
    pub fn free_objects(&self) -> usize {
        self.objects[..self.object_limit]
            .iter()
            .filter(|o| !o.live && o.generation < MAX_GENERATION)
            .count()
    }
    pub fn live_objects(&self) -> usize {
        self.objects.iter().filter(|o| o.live).count()
    }
    pub fn mapping_count(&self) -> usize {
        self.objects.iter().map(|o| usize::from(o.mappings)).sum()
    }
    pub fn description_count(&self) -> usize {
        self.objects
            .iter()
            .filter(|o| o.live && o.description)
            .count()
    }
    pub fn create(&mut self, allow_sealing: bool) -> Result<u64, Errno> {
        let i = self.objects[..self.object_limit]
            .iter()
            .position(|o| !o.live && o.generation < MAX_GENERATION)
            .ok_or(Errno::Mfile)?;
        let o = &mut self.objects[i];
        o.generation += 1;
        o.live = true;
        o.description = true;
        o.size = 0;
        o.mappings = 0;
        o.writable_mappings = 0;
        o.seals = if allow_sealing { 0 } else { SEAL_SEAL };
        Ok((o.generation << INDEX_BITS) | i as u64)
    }
    pub fn info(&self, handle: u64) -> Result<Info, Errno> {
        let o = &self.objects[self.index(handle)?];
        Ok(Info {
            size: o.size,
            seals: o.seals,
            mappings: usize::from(o.mappings),
            writable_mappings: usize::from(o.writable_mappings),
            description: o.description,
        })
    }
    pub fn add_seals(&mut self, handle: u64, seals: u32) -> Result<(), Errno> {
        let i = self.index(handle)?;
        if seals & !(SEAL_SEAL | SEAL_SHRINK | SEAL_GROW | SEAL_WRITE) != 0 {
            return Err(Errno::Inval);
        }
        let o = &mut self.objects[i];
        if o.seals & SEAL_SEAL != 0 {
            return Err(Errno::Perm);
        }
        if seals & SEAL_WRITE != 0 && o.writable_mappings != 0 {
            return Err(Errno::Busy);
        }
        o.seals |= seals;
        Ok(())
    }
    pub fn check_write(&self, handle: u64) -> Result<(), Errno> {
        let o = &self.objects[self.index(handle)?];
        if o.seals & SEAL_WRITE != 0 {
            return Err(Errno::Perm);
        }
        Ok(())
    }
    /// Decide future write capability before creating a shared alias. Current
    /// PROT_READ/PROT_NONE does not revoke an unsealed writable OFD's capability.
    /// A read-only alias created after sealing can never be upgraded by mprotect.
    pub fn mapping_permissions(
        &self,
        handle: u64,
        protection: u8,
        fd_writable: bool,
    ) -> Result<bool, Errno> {
        let o = &self.objects[self.index(handle)?];
        if !matches!(protection, 0 | 1 | 3) {
            return Err(Errno::Inval);
        }
        if protection & 2 != 0 {
            if !fd_writable {
                return Err(Errno::Access);
            }
            self.check_write(handle)?;
        }
        Ok(fd_writable && o.seals & SEAL_WRITE == 0)
    }
    /// Eager private snapshots are equivalent to private file pages only when
    /// the complete backing is immutable. Return all source bytes visible in
    /// the rounded mapping, including bytes after the requested byte length.
    pub fn private_snapshot_bytes(
        &self,
        handle: u64,
        offset: usize,
        length: usize,
        protection: u8,
    ) -> Result<usize, Errno> {
        let o = &self.objects[self.index(handle)?];
        let required = SEAL_WRITE | SEAL_SHRINK | SEAL_GROW;
        if length == 0
            || !offset.is_multiple_of(PAGE_SIZE)
            || !matches!(protection, 0 | 1 | 3)
            || offset.checked_add(length).is_none_or(|end| end > o.size)
            || o.seals & required != required
        {
            return Err(Errno::Inval);
        }
        Ok((o.size - offset).min(length.div_ceil(PAGE_SIZE) * PAGE_SIZE))
    }
    pub fn check_resize(&self, handle: u64, size: usize) -> Result<(), Errno> {
        let o = &self.objects[self.index(handle)?];
        if size > OBJECT_PAGES * PAGE_SIZE {
            return Err(Errno::Inval);
        }
        if size < o.size && o.seals & SEAL_SHRINK != 0 || size > o.size && o.seals & SEAL_GROW != 0
        {
            return Err(Errno::Perm);
        }
        if size < o.size && o.mappings != 0 {
            return Err(Errno::Busy);
        }
        let growth = size
            .div_ceil(PAGE_SIZE)
            .saturating_sub(o.size.div_ceil(PAGE_SIZE));
        if growth > self.free_pages() {
            return Err(Errno::Nomem);
        }
        Ok(())
    }
    /// Growth reports newly allocated slots; shrink reports removed slots.
    /// The caller must initialize/revoke these pages before publication/reuse.
    pub fn resize(&mut self, handle: u64, size: usize, batch: &mut Batch) -> Result<(), Errno> {
        batch.count = 0;
        self.check_resize(handle, size)?;
        let i = self.index(handle)?;
        let old = self.objects[i].size.div_ceil(PAGE_SIZE);
        let new = size.div_ceil(PAGE_SIZE);
        if new > old {
            let slots = &mut batch.slots[..new - old];
            self.used.select(self.page_limit, slots)?;
            #[cfg(feature = "fusion-chromium-internet")]
            self.blocks.append(&mut self.objects[i].slots, old, slots)?;
            #[cfg(not(feature = "fusion-chromium-internet"))]
            self.objects[i].slots[old..new].copy_from_slice(slots);
            self.used.commit(slots);
            batch.count = new - old;
            self.pages += new - old;
        } else if new < old {
            self.take_pages(i, new, old, batch);
        }
        self.objects[i].size = size;
        Ok(())
    }
    fn take_pages(&mut self, i: usize, first: usize, end: usize, batch: &mut Batch) {
        batch.count = end - first;
        let out = &mut batch.slots[..batch.count];
        let slots = &mut self.objects[i].slots;
        #[cfg(feature = "fusion-chromium-internet")]
        self.blocks.remove(slots, first, out);
        #[cfg(not(feature = "fusion-chromium-internet"))]
        {
            out.copy_from_slice(&slots[first..end]);
            slots[first..end].fill(NONE);
        }
        self.used.release(out);
        self.pages -= batch.count;
    }
    pub fn page(&self, handle: u64, index: usize) -> Result<usize, Errno> {
        let o = &self.objects[self.index(handle)?];
        #[cfg(feature = "fusion-chromium-internet")]
        let slot = self.blocks.get(&o.slots, index);
        #[cfg(not(feature = "fusion-chromium-internet"))]
        let slot = o.slots.get(index).copied();
        slot.filter(|v| *v != NONE)
            .map(usize::from)
            .ok_or(Errno::Fault)
    }
    pub fn hold_mapping(
        &mut self,
        handle: u64,
        offset: usize,
        length: usize,
        may_write: bool,
    ) -> Result<(), Errno> {
        let i = self.index(handle)?;
        let o = &mut self.objects[i];
        if length == 0
            || !offset.is_multiple_of(PAGE_SIZE)
            || offset.checked_add(length).is_none_or(|end| end > o.size)
        {
            return Err(Errno::Inval);
        }
        if may_write && o.seals & SEAL_WRITE != 0 {
            return Err(Errno::Perm);
        }
        let mappings = o.mappings.checked_add(1).ok_or(Errno::Overflow)?;
        let writable_mappings = o
            .writable_mappings
            .checked_add(u16::from(may_write))
            .ok_or(Errno::Overflow)?;
        o.mappings = mappings;
        o.writable_mappings = writable_mappings;
        Ok(())
    }
    fn reclaim(&mut self, i: usize, batch: &mut Batch) -> bool {
        batch.count = 0;
        let o = &self.objects[i];
        if o.description || o.mappings != 0 {
            return false;
        }
        let pages = o.size.div_ceil(PAGE_SIZE);
        self.take_pages(i, 0, pages, batch);
        self.objects[i].live = false;
        self.objects[i].size = 0;
        true
    }
    pub fn close_description(&mut self, handle: u64, batch: &mut Batch) -> Result<bool, Errno> {
        batch.count = 0;
        let i = self.index(handle)?;
        if !self.objects[i].description {
            return Err(Errno::Badf);
        }
        self.objects[i].description = false;
        Ok(self.reclaim(i, batch))
    }
    pub fn drop_mapping(
        &mut self,
        handle: u64,
        may_write: bool,
        batch: &mut Batch,
    ) -> Result<bool, Errno> {
        batch.count = 0;
        let i = self.index(handle)?;
        let o = &mut self.objects[i];
        if o.mappings == 0
            || (may_write && o.writable_mappings == 0)
            || (!may_write && o.mappings == o.writable_mappings)
        {
            return Err(Errno::Badf);
        }
        o.mappings -= 1;
        o.writable_mappings -= u16::from(may_write);
        Ok(self.reclaim(i, batch))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub length: usize,
    pub handle: u64,
    pub offset: usize,
    pub protection: u8,
    pub may_write: bool,
}
impl Mapping {
    pub fn pages(self) -> usize {
        self.length.div_ceil(PAGE_SIZE)
    }
}
pub struct Maps {
    slots: [Option<Mapping>; MAPPINGS],
}
impl Default for Maps {
    fn default() -> Self {
        Self::new()
    }
}
impl Maps {
    pub const fn new() -> Self {
        Self {
            slots: [None; MAPPINGS],
        }
    }
    pub fn free(&self) -> usize {
        self.slots.iter().filter(|s| s.is_none()).count()
    }
    pub fn iter(&self) -> impl Iterator<Item = Mapping> + '_ {
        self.slots.iter().flatten().copied()
    }
    pub fn prepare(
        &self,
        handle: u64,
        offset: usize,
        length: usize,
        protection: u8,
        may_write: bool,
    ) -> Result<Mapping, Errno> {
        if length == 0
            || length > (END - BASE) as usize
            || !offset.is_multiple_of(PAGE_SIZE)
            || !matches!(protection, 0 | 1 | 3)
        {
            return Err(Errno::Inval);
        }
        if protection & 2 != 0 && !may_write {
            return Err(Errno::Access);
        }
        if self.free() == 0 {
            return Err(Errno::Nomem);
        }
        let pages = length.div_ceil(PAGE_SIZE);
        if pages > self.remaining_pages() {
            return Err(Errno::Nomem);
        }
        let start = self.gap(pages).0.ok_or(Errno::Nomem)?;
        Ok(Mapping {
            start,
            length,
            handle,
            offset,
            protection,
            may_write,
        })
    }
    pub fn remaining_pages(&self) -> usize {
        PAGES - self.iter().map(|m| m.pages()).sum::<usize>()
    }
    pub fn largest_gap(&self) -> usize {
        self.gap(0).1
    }
    // Reconstruct at most MAPPINGS + 1 gaps. Whole unmaps immediately
    // coalesce both neighbours without a second, fallible free-space index.
    fn gap(&self, pages: usize) -> (Option<u64>, usize) {
        let mut ranges = [(0, 0); MAPPINGS];
        let mut n = 0;
        for m in self.iter() {
            ranges[n] = (m.start, m.start + (m.pages() * PAGE_SIZE) as u64);
            n += 1;
        }
        ranges[..n].sort_unstable();
        let large = cfg!(feature = "fusion-chromium-internet") && pages >= 128;
        let mut start = BASE;
        let mut best = None;
        let mut smallest = usize::MAX;
        let mut largest = 0;
        for (end, next) in ranges[..n].iter().copied().chain([(END, END)]) {
            let available = (end - start) as usize / PAGE_SIZE;
            largest = largest.max(available);
            // Prefer the smallest sufficient hole for a large replacement.
            // Small descriptors keep the existing low-address first fit.
            if available >= pages && (best.is_none() || (large && available <= smallest)) {
                smallest = available;
                best = Some(if large {
                    end - (pages * PAGE_SIZE) as u64
                } else {
                    start
                });
            }
            start = next;
        }
        (best, largest)
    }
    pub fn insert(&mut self, mapping: Mapping) -> Result<(), Errno> {
        let expected = self.prepare(
            mapping.handle,
            mapping.offset,
            mapping.length,
            mapping.protection,
            mapping.may_write,
        )?;
        if expected != mapping {
            return Err(Errno::Inval);
        }
        *self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Nomem)? = Some(mapping);
        Ok(())
    }
    pub fn whole(&self, start: u64, pages: usize) -> Result<Mapping, Errno> {
        self.iter()
            .find(|m| m.start == start && m.pages() == pages)
            .ok_or(Errno::Inval)
    }
    pub fn remove(&mut self, start: u64, pages: usize) -> Result<Mapping, Errno> {
        let m = self.whole(start, pages)?;
        *self
            .slots
            .iter_mut()
            .find(|s| **s == Some(m))
            .ok_or(Errno::Io)? = None;
        Ok(m)
    }
    pub fn access(&self, address: u64, length: usize, write: bool) -> Result<Mapping, Errno> {
        let end = address.checked_add(length as u64).ok_or(Errno::Fault)?;
        self.iter()
            .find(|m| {
                length != 0
                    && address >= m.start
                    && end <= m.start + (m.pages() * PAGE_SIZE) as u64
                    && m.protection & (if write { 3 } else { 1 }) == if write { 3 } else { 1 }
            })
            .ok_or(Errno::Fault)
    }
    pub fn protect(&mut self, start: u64, length: usize, protection: u8) -> Result<Mapping, Errno> {
        if length == 0 || !matches!(protection, 0 | 1 | 3) {
            return Err(Errno::Inval);
        }
        let m = self.whole(start, length.div_ceil(PAGE_SIZE))?;
        if protection & 2 != 0 && !m.may_write {
            return Err(Errno::Access);
        }
        let replacement = Mapping { protection, ..m };
        *self
            .slots
            .iter_mut()
            .find(|s| **s == Some(m))
            .ok_or(Errno::Io)? = Some(replacement);
        Ok(replacement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_boot_word_and_reopened_holes_preserve_lowest_slot_order() {
        let mut pool = Backings::new();
        pool.set_boot_limits(131, 3).unwrap();
        let mut batch = Batch::new();
        let a = pool.create(false).unwrap();
        let b = pool.create(false).unwrap();
        let c = pool.create(false).unwrap();
        pool.resize(a, 64 * PAGE_SIZE, &mut batch).unwrap();
        pool.resize(b, 65 * PAGE_SIZE, &mut batch).unwrap();
        pool.resize(c, 2 * PAGE_SIZE, &mut batch).unwrap();
        assert!(batch.iter().eq([129, 130]));
        pool.resize(a, 62 * PAGE_SIZE, &mut batch).unwrap();
        pool.resize(b, 63 * PAGE_SIZE, &mut batch).unwrap();
        assert_eq!(pool.resize(c, 7 * PAGE_SIZE, &mut batch), Err(Errno::Nomem));
        assert_eq!(batch.count(), 0);
        assert_eq!(pool.free_pages(), 4);
        pool.resize(c, 6 * PAGE_SIZE, &mut batch).unwrap();
        assert!(batch.iter().eq([62, 63, 127, 128]));
        assert_eq!(pool.page(c, 0), Ok(129));
        assert_eq!(pool.page(c, 1), Ok(130));
        assert_eq!(pool.free_pages(), 0);
        for handle in [c, a, b] {
            assert!(pool.close_description(handle, &mut batch).unwrap());
        }
        let h = pool.create(false).unwrap();
        pool.resize(h, 131 * PAGE_SIZE, &mut batch).unwrap();
        assert!(batch.iter().eq(0..131));
    }
    #[test]
    fn write_seal_without_mappings_is_supported_and_errors_are_atomic() {
        let mut backing = Backings::new();
        let handle = backing.create(true).unwrap();
        assert_eq!(backing.add_seals(handle, 8), Ok(()));
        assert_eq!(backing.info(handle).unwrap().seals, 8);
        assert_eq!(backing.add_seals(handle, 16 | SEAL_GROW), Err(Errno::Inval));
        assert_eq!(backing.info(handle).unwrap().seals, 8);
        assert_eq!(backing.add_seals(handle, SEAL_SEAL | SEAL_GROW), Ok(()));
        assert_eq!(backing.add_seals(handle, SEAL_SHRINK), Err(Errno::Perm));
        assert_eq!(
            backing.info(handle).unwrap().seals,
            8 | SEAL_SEAL | SEAL_GROW
        );
    }
    #[test]
    fn readonly_and_none_aliases_retain_future_write_capability_until_unmap() {
        let mut backing = Backings::new();
        let mut batch = Batch::new();
        let handle = backing.create(true).unwrap();
        backing.resize(handle, PAGE_SIZE, &mut batch).unwrap();
        let mut first_process = Maps::new();
        let mut second_process = Maps::new();
        for (maps, protection) in [(&mut first_process, 1), (&mut second_process, 0)] {
            let may_write = backing
                .mapping_permissions(handle, protection, true)
                .unwrap();
            assert!(may_write);
            let m = maps
                .prepare(handle, 0, PAGE_SIZE, protection, may_write)
                .unwrap();
            backing
                .hold_mapping(handle, 0, PAGE_SIZE, may_write)
                .unwrap();
            maps.insert(m).unwrap();
        }
        let before = backing.info(handle).unwrap();
        assert_eq!(before.writable_mappings, 2);
        assert_eq!(
            backing.add_seals(handle, SEAL_WRITE | SEAL_GROW),
            Err(Errno::Busy)
        );
        assert_eq!(backing.info(handle).unwrap(), before);
        first_process.protect(BASE, PAGE_SIZE, 3).unwrap();
        first_process.protect(BASE, PAGE_SIZE, 1).unwrap();
        assert_eq!(backing.add_seals(handle, SEAL_WRITE), Err(Errno::Busy));
        for maps in [&mut first_process, &mut second_process] {
            let m = maps.remove(BASE, 1).unwrap();
            assert!(
                !backing
                    .drop_mapping(handle, m.may_write, &mut batch)
                    .unwrap()
            );
        }
        backing.add_seals(handle, SEAL_WRITE).unwrap();
        assert_eq!(backing.info(handle).unwrap().writable_mappings, 0);
        assert_eq!(backing.check_write(handle), Err(Errno::Perm));
        // WRITE alone does not imply GROW or SHRINK.
        backing.resize(handle, PAGE_SIZE + 1, &mut batch).unwrap();
        backing.resize(handle, PAGE_SIZE, &mut batch).unwrap();
    }
    #[test]
    fn sealed_readonly_alias_cannot_upgrade_and_survives_description_close() {
        let mut backing = Backings::new();
        let mut maps = Maps::new();
        let mut batch = Batch::new();
        let handle = backing.create(true).unwrap();
        backing.resize(handle, PAGE_SIZE, &mut batch).unwrap();
        backing.add_seals(handle, SEAL_WRITE).unwrap();
        assert_eq!(
            backing.mapping_permissions(handle, 3, true),
            Err(Errno::Perm)
        );
        assert_eq!(
            backing.mapping_permissions(handle, 3, false),
            Err(Errno::Access)
        );
        assert_eq!(
            backing.hold_mapping(handle, 0, PAGE_SIZE, true),
            Err(Errno::Perm)
        );
        assert_eq!(backing.info(handle).unwrap().mappings, 0);
        let may_write = backing.mapping_permissions(handle, 1, true).unwrap();
        assert!(!may_write);
        let m = maps.prepare(handle, 0, PAGE_SIZE, 1, may_write).unwrap();
        backing
            .hold_mapping(handle, 0, PAGE_SIZE, may_write)
            .unwrap();
        maps.insert(m).unwrap();
        backing.add_seals(handle, SEAL_WRITE | SEAL_SEAL).unwrap();
        let before = maps.slots;
        assert_eq!(maps.protect(BASE, PAGE_SIZE, 3), Err(Errno::Access));
        assert_eq!(maps.slots, before);
        maps.protect(BASE, PAGE_SIZE, 0).unwrap();
        assert_eq!(maps.protect(BASE, PAGE_SIZE, 3), Err(Errno::Access));
        maps.protect(BASE, PAGE_SIZE, 1).unwrap();
        assert!(maps.access(BASE, PAGE_SIZE, false).is_ok());
        assert_eq!(maps.access(BASE, 1, true), Err(Errno::Fault));
        assert!(!backing.close_description(handle, &mut batch).unwrap());
        assert!(backing.page(handle, 0).is_ok());
        let m = maps.remove(BASE, 1).unwrap();
        assert!(
            backing
                .drop_mapping(handle, m.may_write, &mut batch)
                .unwrap()
        );
        assert_eq!(backing.free_pages(), BACKING_PAGES);
        assert_eq!(
            backing.mapping_permissions(handle, 1, true),
            Err(Errno::Badf)
        );
        let replacement = backing.create(true).unwrap();
        assert_ne!(replacement, handle);
        assert_eq!(backing.check_write(replacement), Ok(()));
        assert_eq!(backing.info(replacement).unwrap().writable_mappings, 0);
    }
    #[test]
    fn mapping_capability_counts_and_rejected_holds_are_atomic() {
        let mut backing = Backings::new();
        let mut batch = Batch::new();
        let handle = backing.create(true).unwrap();
        backing.resize(handle, PAGE_SIZE, &mut batch).unwrap();
        assert!(!backing.mapping_permissions(handle, 1, false).unwrap());
        backing.hold_mapping(handle, 0, PAGE_SIZE, false).unwrap();
        let before = backing.info(handle).unwrap();
        assert_eq!(
            backing.drop_mapping(handle, true, &mut batch),
            Err(Errno::Badf)
        );
        assert_eq!(
            backing.hold_mapping(handle, PAGE_SIZE, 1, true),
            Err(Errno::Inval)
        );
        assert_eq!(backing.info(handle).unwrap(), before);
        backing.hold_mapping(handle, 0, PAGE_SIZE, true).unwrap();
        backing.drop_mapping(handle, false, &mut batch).unwrap();
        let before = backing.info(handle).unwrap();
        assert_eq!(before.mappings, 1);
        assert_eq!(before.writable_mappings, 1);
        assert_eq!(
            backing.drop_mapping(handle, false, &mut batch),
            Err(Errno::Badf)
        );
        assert_eq!(backing.info(handle).unwrap(), before);
        assert_eq!(backing.add_seals(handle, SEAL_WRITE), Err(Errno::Busy));
        backing.drop_mapping(handle, true, &mut batch).unwrap();
        backing.add_seals(handle, SEAL_WRITE).unwrap();
        assert!(backing.close_description(handle, &mut batch).unwrap());
        assert_eq!(backing.live_objects(), 0);
    }
    #[test]
    fn private_snapshot_requires_immutable_file_and_includes_rounded_page_contents() {
        let mut backing = Backings::new();
        let mut batch = Batch::new();
        let handle = backing.create(true).unwrap();
        backing.resize(handle, PAGE_SIZE + 37, &mut batch).unwrap();
        for seals in [0, SEAL_WRITE, SEAL_GROW] {
            backing.add_seals(handle, seals).unwrap();
            assert_eq!(
                backing.private_snapshot_bytes(handle, 0, 1, 1),
                Err(Errno::Inval)
            );
        }
        backing.add_seals(handle, SEAL_SHRINK).unwrap();
        let before = backing.info(handle).unwrap();
        for protection in [0, 1, 3] {
            assert_eq!(
                backing.private_snapshot_bytes(handle, 0, 1, protection),
                Ok(PAGE_SIZE)
            );
            assert_eq!(
                backing.private_snapshot_bytes(handle, PAGE_SIZE, 1, protection),
                Ok(37)
            );
        }
        for (offset, length, protection) in [
            (1, 1, 1),
            (0, 0, 1),
            (0, usize::MAX, 1),
            (0, 1, 2),
            (PAGE_SIZE, 38, 1),
        ] {
            assert_eq!(
                backing.private_snapshot_bytes(handle, offset, length, protection),
                Err(Errno::Inval)
            );
        }
        assert_eq!(backing.info(handle).unwrap(), before);
        backing.close_description(handle, &mut batch).unwrap();
        assert_eq!(
            backing.private_snapshot_bytes(handle, 0, 1, 1),
            Err(Errno::Badf)
        );
    }
    #[test]
    fn lifetime_closing_description_preserves_mapped_pages_and_reclaims_last_alias() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        let h = b.create(true).unwrap();
        b.resize(h, 8192, &mut batch).unwrap();
        let first = b.page(h, 0).unwrap();
        b.hold_mapping(h, 0, 4096, true).unwrap();
        b.hold_mapping(h, 4096, 4096, true).unwrap();
        assert!(!b.close_description(h, &mut batch).unwrap());
        assert_eq!(batch.count(), 0);
        assert_eq!(b.page(h, 0), Ok(first));
        assert!(!b.drop_mapping(h, true, &mut batch).unwrap());
        assert!(b.drop_mapping(h, true, &mut batch).unwrap());
        assert_eq!(batch.count(), 2);
        assert_eq!(b.free_pages(), BACKING_PAGES);
        assert_eq!(b.info(h), Err(Errno::Badf));
        assert_ne!(b.create(false).unwrap(), h);
    }
    #[test]
    fn resize_seals_and_failures_preserve_existing_pages() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        let h = b.create(true).unwrap();
        b.resize(h, 4097, &mut batch).unwrap();
        let p = b.page(h, 0).unwrap();
        b.hold_mapping(h, 0, 4097, true).unwrap();
        assert_eq!(b.resize(h, 1, &mut batch), Err(Errno::Busy));
        assert_eq!(b.info(h).unwrap().size, 4097);
        assert_eq!(batch.count(), 0);
        b.resize(h, 8193, &mut batch).unwrap();
        assert_eq!(batch.count(), 1);
        assert_eq!(b.page(h, 0), Ok(p));
        b.drop_mapping(h, true, &mut batch).unwrap();
        b.resize(h, 1, &mut batch).unwrap();
        assert_eq!(batch.count(), 2);
        assert_eq!(b.add_seals(h, 16), Err(Errno::Inval));
        assert_eq!(b.info(h).unwrap().seals, 0);
        b.add_seals(h, SEAL_SHRINK | SEAL_GROW).unwrap();
        assert_eq!(b.resize(h, 0, &mut batch), Err(Errno::Perm));
        assert_eq!(b.resize(h, 2, &mut batch), Err(Errno::Perm));
        b.resize(h, 1, &mut batch).unwrap();
        b.add_seals(h, SEAL_SEAL).unwrap();
        assert_eq!(b.add_seals(h, 0), Err(Errno::Perm));
    }
    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn fusion_fragmented_indices_fill_the_page_budget_and_recycle() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        let mut handles = [0; OBJECTS];
        for _ in 0..2 {
            let mut seen = [false; BACKING_PAGES];
            for (i, h) in handles.iter_mut().enumerate() {
                *h = b.create(true).unwrap();
                // Almost every object has a partial block, even at full budget.
                let pages = if i % 2 == 0 { 63 } else { 65 };
                b.resize(*h, pages * PAGE_SIZE, &mut batch).unwrap();
                for j in 0..pages {
                    let slot = b.page(*h, j).unwrap();
                    assert!(!core::mem::replace(&mut seen[slot], true));
                }
            }
            assert_eq!(b.free_pages(), 0);
            assert_eq!(b.free_objects(), 0);
            assert_eq!(
                b.resize(handles[0], 64 * PAGE_SIZE, &mut batch),
                Err(Errno::Nomem)
            );
            assert_eq!(batch.count(), 0);
            assert_eq!(b.page(handles[0], 63), Err(Errno::Fault));
            for h in handles {
                assert!(b.close_description(h, &mut batch).unwrap());
            }
            assert_eq!(b.free_pages(), BACKING_PAGES);
            assert_eq!(b.free_objects(), OBJECTS);
        }
    }
    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn fusion_high_slot_and_pinned_pages_survive_repeated_resize() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        let first = b.create(true).unwrap();
        b.resize(first, PAGE_SIZE, &mut batch).unwrap();
        for _ in 1..256 {
            b.create(true).unwrap();
        }
        for _ in 0..1025 {
            let high = b.create(true).unwrap();
            assert_ne!(first, high);
            for pages in [63, 64, 65, 129, 64, 63, 129] {
                b.resize(high, pages * PAGE_SIZE, &mut batch).unwrap();
                assert_ne!(b.page(high, pages - 1).unwrap(), b.page(first, 0).unwrap());
                assert_eq!(b.page(high, pages), Err(Errno::Fault));
            }
            b.hold_mapping(high, 0, PAGE_SIZE, true).unwrap();
            assert!(!b.close_description(high, &mut batch).unwrap());
            assert!(b.page(high, 128).is_ok());
            assert!(b.drop_mapping(high, true, &mut batch).unwrap());
            assert_eq!(batch.count(), 129);
            assert_eq!(b.info(high), Err(Errno::Badf));
            assert_eq!(b.free_pages(), BACKING_PAGES - 1);
        }
        assert!(core::mem::size_of::<Backings>() <= 256 * 1024);
    }
    #[cfg(feature = "fusion-display-64m")]
    #[test]
    fn fusion_resize_keeps_old_surfaces_until_release() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        // Fill half the budget with mapped buffers whose FDs closed.
        let mut old = [0; BACKING_PAGES / (2 * OBJECT_PAGES)];
        for h in &mut old {
            *h = b.create(false).unwrap();
            let size = OBJECT_PAGES * PAGE_SIZE;
            b.resize(*h, size, &mut batch).unwrap();
            b.hold_mapping(*h, 0, size, true).unwrap();
            b.close_description(*h, &mut batch).unwrap();
        }
        let before = b.free_pages();
        for size in [2_097_152, 2_703_360] {
            let h = b.create(false).unwrap();
            b.resize(h, size, &mut batch).unwrap();
            b.hold_mapping(h, 0, size, true).unwrap();
            b.close_description(h, &mut batch).unwrap();
            assert_eq!(b.free_pages(), before - size.div_ceil(PAGE_SIZE));
            b.drop_mapping(h, true, &mut batch).unwrap();
            assert_eq!(b.free_pages(), before);
        }
        for h in old {
            b.drop_mapping(h, true, &mut batch).unwrap();
        }
        assert_eq!(b.free_pages(), BACKING_PAGES);
    }
    #[test]
    fn exhausted_pool_bad_ranges_and_stale_handles_are_atomic() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        assert_eq!(BACKING_PAGES % OBJECT_PAGES, 0);
        for _ in 0..BACKING_PAGES / OBJECT_PAGES {
            let h = b.create(false).unwrap();
            b.resize(h, OBJECT_PAGES * PAGE_SIZE, &mut batch).unwrap();
        }
        let h = b.create(true).unwrap();
        assert_eq!(b.resize(h, 1, &mut batch), Err(Errno::Nomem));
        assert_eq!(b.info(h).unwrap().size, 0);
        assert_eq!(batch.count(), 0);
        assert_eq!(b.hold_mapping(h, 0, 1, true), Err(Errno::Inval));
        assert_eq!(b.resize(h, usize::MAX, &mut batch), Err(Errno::Inval));
        b.close_description(h, &mut batch).unwrap();
        assert_eq!(b.close_description(h, &mut batch), Err(Errno::Badf));
    }
    #[test]
    fn mappings_are_private_metadata_with_whole_unmap_and_checked_permissions() {
        let mut m = Maps::new();
        let a = m.prepare(256, 0, 4097, 3, true).unwrap();
        m.insert(a).unwrap();
        let b = m.prepare(257, 4096, 4096, 1, true).unwrap();
        m.insert(b).unwrap();
        assert_eq!(b.start, BASE + 8192);
        assert_eq!(m.remove(BASE, 1), Err(Errno::Inval));
        assert_eq!(m.free(), MAPPINGS - 2);
        assert_eq!(m.access(b.start, 1, true), Err(Errno::Fault));
        assert!(m.access(b.start, 1, false).is_ok());
        assert_eq!(m.access(u64::MAX, 2, false), Err(Errno::Fault));
        assert_eq!(m.prepare(1, 1, 4096, 3, true), Err(Errno::Inval));
        assert_eq!(m.protect(BASE, 4097, 7), Err(Errno::Inval));
        m.protect(BASE, 4097, 0).unwrap();
        assert_eq!(m.access(BASE, 1, false), Err(Errno::Fault));
        m.remove(BASE, 2).unwrap();
        assert_eq!(m.prepare(1, 0, 4096, 3, true).unwrap().start, BASE);
    }
    #[cfg(feature = "fusion-display-64m")]
    #[test]
    fn fusion_resize_keeps_old_surfaces_pinned_across_the_128_slot_boundary() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        let mut old = [0; 128];
        for h in &mut old {
            *h = b.create(true).unwrap();
            b.resize(*h, PAGE_SIZE, &mut batch).unwrap();
            b.hold_mapping(*h, 0, PAGE_SIZE, true).unwrap();
            assert!(!b.close_description(*h, &mut batch).unwrap());
        }
        let mut new = [0; OBJECTS - 128];
        for h in &mut new {
            *h = b.create(true).unwrap();
        }
        assert_eq!(b.create(true), Err(Errno::Mfile));
        assert_eq!(b.free_pages(), BACKING_PAGES - old.len());
        for h in old {
            assert!(b.drop_mapping(h, true, &mut batch).unwrap());
            assert_eq!(b.info(h), Err(Errno::Badf));
        }
        for h in new {
            assert!(b.close_description(h, &mut batch).unwrap());
        }
        assert_eq!(b.free_pages(), BACKING_PAGES);
        assert_eq!(b.free_objects(), OBJECTS);
    }
    #[test]
    fn metadata_exhaustion_and_generation_retirement_never_replace_live_objects() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        b.objects[0].generation = MAX_GENERATION - 1;
        let last = b.create(true).unwrap();
        b.close_description(last, &mut batch).unwrap();
        assert_eq!(b.free_objects(), OBJECTS - 1);
        let mut handles = [0; OBJECTS - 1];
        for h in &mut handles {
            *h = b.create(false).unwrap();
        }
        assert_eq!(b.create(true), Err(Errno::Mfile));
        assert_eq!(b.description_count(), OBJECTS - 1);
        assert_eq!(b.info(last), Err(Errno::Badf));
        for h in handles {
            assert!(b.close_description(h, &mut batch).unwrap());
        }
        assert_eq!(b.live_objects(), 0);
    }
    #[test]
    fn repeated_growth_shrink_mapping_and_close_reclaim_every_slot() {
        let mut b = Backings::new();
        let mut batch = Batch::new();
        for cycle in 1..32 {
            let h = b.create(true).unwrap();
            b.resize(h, cycle * PAGE_SIZE + 13, &mut batch).unwrap();
            assert_eq!(batch.count(), cycle + 1);
            b.resize(h, PAGE_SIZE + 1, &mut batch).unwrap();
            assert_eq!(batch.count(), cycle - 1);
            b.hold_mapping(h, 0, PAGE_SIZE + 1, true).unwrap();
            b.resize(h, 4 * PAGE_SIZE, &mut batch).unwrap();
            assert_eq!(batch.count(), 2);
            assert!(!b.close_description(h, &mut batch).unwrap());
            assert_eq!(b.description_count(), 0);
            assert_eq!(b.mapping_count(), 1);
            assert!(b.drop_mapping(h, true, &mut batch).unwrap());
            assert_eq!(batch.count(), 4);
            assert_eq!(b.free_pages(), BACKING_PAGES);
            assert_eq!(b.live_objects(), 0);
        }
    }
    #[test]
    fn per_process_mapping_limit_has_no_prefix_mutation() {
        let mut maps = Maps::new();
        for _ in 0..MAPPINGS {
            let m = maps.prepare(256, 0, PAGE_SIZE, 3, true).unwrap();
            maps.insert(m).unwrap();
        }
        let before = maps.slots;
        assert_eq!(maps.prepare(256, 0, PAGE_SIZE, 3, true), Err(Errno::Nomem));
        assert_eq!(maps.slots, before);
        assert_eq!(maps.remove(BASE, 2), Err(Errno::Inval));
        assert_eq!(maps.slots, before);
        maps.remove(BASE, 1).unwrap();
        assert_eq!(
            maps.prepare(256, 0, PAGE_SIZE, 1, true).unwrap().start,
            BASE
        );
    }
    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn resize_with_fragmented_aliases_preserves_previous_frames_and_quota() {
        let mut maps = Maps::new();
        let mut live = [None; 6];
        for (i, slot) in live.iter_mut().enumerate() {
            // In a 4096-page packed window removing slots 1 and 3 leaves
            // gaps of 624, 624 and 353 pages. None can fit 664 pages.
            let pages = if i == 5 { 623 } else { 624 };
            let m = maps
                .prepare(512 + i as u64, 0, pages * PAGE_SIZE, 1, false)
                .unwrap();
            maps.insert(m).unwrap();
            *slot = Some(m);
        }
        for i in [1, 3] {
            let m = live[i].take().unwrap();
            maps.remove(m.start, m.pages()).unwrap();
        }
        assert_eq!(maps.remaining_pages(), 1601);
        let old = maps.slots;
        let new = maps.prepare(521, 0, 664 * PAGE_SIZE, 1, false).unwrap();
        maps.insert(new).unwrap();
        for m in old.into_iter().flatten() {
            assert_eq!(maps.whole(m.start, m.pages()), Ok(m));
        }
        assert_eq!(
            maps.prepare(522, 0, 938 * PAGE_SIZE, 1, false),
            Err(Errno::Nomem)
        );
        maps.remove(new.start, new.pages()).unwrap();
        assert_eq!(maps.slots, old);
        assert_eq!(maps.prepare(521, 0, new.length, 1, false), Ok(new));
        for m in old.into_iter().flatten() {
            maps.remove(m.start, m.pages()).unwrap();
        }
        assert_eq!(maps.largest_gap(), VIRTUAL_PAGES);
        assert_eq!(maps.remaining_pages(), PAGES);
    }
    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn irregular_swaps_retain_pinned_aliases_and_drain_every_reference() {
        let mut maps = Maps::new();
        let mut backing = Backings::new();
        let mut batch = Batch::new();
        let mut frames = [None::<Mapping>; 3];
        let mut anchor = [None; 8];
        for (i, slot) in anchor.iter_mut().enumerate() {
            let m = maps.prepare(9, i * PAGE_SIZE, PAGE_SIZE, 1, false).unwrap();
            maps.insert(m).unwrap();
            *slot = Some(m);
        }
        let baseline = maps.slots;
        for turn in 0..500 {
            let h = backing.create(true).unwrap();
            let len = [664, 769, 682, 662, 768, 344, 672][turn % 7] * PAGE_SIZE;
            backing.resize(h, len, &mut batch).unwrap();
            let frame = maps.prepare(h, 0, len, 1, false).unwrap();
            backing.hold_mapping(h, 0, len, false).unwrap();
            maps.insert(frame).unwrap();
            assert!(!backing.close_description(h, &mut batch).unwrap());
            for old in frames.into_iter().flatten() {
                assert!(backing.info(old.handle).is_ok());
                assert_eq!(maps.whole(old.start, old.pages()), Ok(old));
            }
            if let Some(old) = frames[turn % 3].replace(frame) {
                maps.remove(old.start, old.pages()).unwrap();
                assert!(backing.drop_mapping(old.handle, false, &mut batch).unwrap());
                assert_eq!(backing.info(old.handle), Err(Errno::Badf));
            }
        }
        for old in frames.into_iter().flatten() {
            maps.remove(old.start, old.pages()).unwrap();
            assert!(backing.drop_mapping(old.handle, false, &mut batch).unwrap());
        }
        assert_eq!(maps.slots, baseline);
        assert_eq!(backing.free_pages(), BACKING_PAGES);
        assert_eq!(backing.live_objects(), 0);
    }
}
