//! Non-migrating EL0 roots on a single CPU. While this owner is edited, user::enter
//! has switched back to the empty root and drained its dynamic ASID. Other
//! CPUs never receive this root. Table and frame pools are private to the run.
use super::media::{ELFS, FILES, Media};
use super::*;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "display_mapping.rs"]
mod display_mapping;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "native_memory.rs"]
mod native_memory;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "publication.rs"]
mod publication;
const TABLES: usize = 768;
const AREAS: usize = 4096; // TEST-ONLY T14: Chrome VMA count exceeds content_shell (1536); 8192 exceeds boot arena
const PA: u64 = 0x0000_ffff_ffff_f000;
const ROOTS: usize = owner::ACTORS.len();
const TOTAL: usize = ((PROFILE_BASE - PRIVATE) / PAGE) as usize;
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
const LIMITS: [usize; ROOTS] = [TOTAL / 2; ROOTS];
// Disjoint physical reservations in ACTORS order. Nothing in the socket or
// page-fault path may borrow another role's pages or compositor storage.
// Leave the renderer the remainder after 22/12/15/15 MiB for the browser,
// zygote, GPU and network. The context snapshot build needs more private
// pages during the first interactive paint than the default snapshot build.
#[cfg(all(feature = "v0303-browser-wayland-selftest", not(feature = "v0303-browser-wayland-chrome-selftest")))]
const LIMITS: [usize; ROOTS] = [5632, 3072, 3840, 3840, TOTAL - 16384];
// The full Chrome trial carves 16 MiB out of the otherwise idle network
// reservation for the browser's private profile. No VM maps this region.
#[cfg(feature = "fusion-chromium-internet")]
const LIMITS: [usize; ROOTS] = {
    // Only the four non-renderer roles use the linear u16 free lists.
    let mut sizes = [0; ROOTS];
    sizes[0] = 32768;
    sizes[1] = 6144;
    sizes[2] = 8192;
    sizes[3] = 6144;
    sizes
};
#[cfg(all(
    feature = "v0303-browser-wayland-chrome-selftest",
    not(feature = "fusion-chromium-internet")
))]
const LIMITS: [usize; ROOTS] = [20480, 6144, 6144, 4096, TOTAL - 36864];
const FRAMES: usize = {
    let mut i = 0;
    let mut reserved = 0;
    let mut largest = 0;
    while i < ROOTS && (!cfg!(feature = "fusion-chromium-internet") || i < 4) {
        assert!(LIMITS[i] > 0 && LIMITS[i] <= u16::MAX as usize);
        if LIMITS[i] > largest {
            largest = LIMITS[i];
        }
        reserved += LIMITS[i];
        i += 1;
    }
    assert!(reserved <= TOTAL);
    largest
};
pub(super) const LOW: u64 = 338 << 30;
pub(super) const HIGH_MAP: u64 = 344 << 30;
pub(super) const HEAP: u64 = 345 << 30;
pub(super) const STACK: u64 = 351 << 30;
// Separate measured trial profile. Leave the entire 64..320 GiB cage
// and the signed image windows disjoint from both PartitionAlloc pools.
pub(super) const POOLS: u64 = 384 << 30;
pub(super) const POOL_END: u64 = 480 << 30;
pub(super) const ANON: usize = usize::MAX;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Table([u64; 512]);
static mut TABLES_RAM: [[Table; TABLES]; ROOTS] = [[Table([0; 512]); TABLES]; ROOTS];

#[derive(Clone, Copy)]
pub(super) struct Area {
    pub(super) lo: u64,
    pub(super) hi: u64,
    pub(super) prot: u64,
    file: usize,
    origin: u64,
    offset: u64,
    end: u64,
    exec: bool,
    pub(super) readonly: bool,
    pub(super) file_map: bool,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    native: publication::Kind,
}
impl Area {
    #[cfg(feature = "fusion-chromium-internet")]
    fn can_rejoin(self, other: Self) -> bool {
        self.hi == other.lo
            && self.file == ANON
            && other.file == ANON
            && !self.exec
            && !other.exec
            && !self.file_map
            && !other.file_map
            && !self.readonly
            && !other.readonly
            && matches!(self.native, publication::Kind::Ordinary | publication::Kind::Private)
            && self.native == other.native
            && self.prot == other.prot
            && self.origin == other.origin
            && self.offset == other.offset
            && self.end == other.end
    }

    pub(super) fn new(lo: u64, hi: u64, prot: u64, file: usize, offset: u64, end: u64) -> Self {
        Self {
            lo,
            hi,
            prot,
            file,
            origin: lo,
            offset,
            end,
            exec: prot & 4 != 0,
            readonly: false,
            file_map: false,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            native: publication::Kind::Ordinary,
        }
    }
    pub(super) fn anon(lo: u64, hi: u64, prot: u64) -> Self {
        Self::new(lo, hi, prot, ANON, 0, 0)
    }
}
pub(super) fn up(v: u64) -> Result<u64> {
    v.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1)).ok_or(-22)
}
pub(super) fn down(v: u64) -> u64 {
    v & !(PAGE - 1)
}

pub(super) struct Vm {
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pins: [Option<display_mapping::Pin>; display_mapping::MAX],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    publication: publication::Publication,
    index: usize,
    view: [Area; AREAS],
    count: usize,
    tables: usize, // high-water mark, including detached tables
    free_tables: [u64; TABLES.div_ceil(64)],
    next: usize,
    free: usize,
    recycled: [u16; FRAMES],
    pub(super) private: usize,
    pub(super) peak: usize,
    pub(super) faults: usize,
    pub(super) resident: usize,
}
static mut OWNERS: [Vm; ROOTS] = [const {
    Vm {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        pins: [None; display_mapping::MAX],
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        publication: publication::Publication::empty(),
        index: 0,
        view: [Area {
            lo: 0,
            hi: 0,
            prot: 0,
            file: 0,
            origin: 0,
            offset: 0,
            end: 0,
            exec: false,
            readonly: false,
            file_map: false,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            native: publication::Kind::Ordinary,
        }; AREAS],
        count: 0,
        tables: 1,
        free_tables: [0; TABLES.div_ceil(64)],
        next: 0,
        free: 0,
        recycled: [0; FRAMES],
        private: 0,
        peak: 0,
        faults: 0,
        resident: 0,
    }
}; ROOTS];
impl Vm {
    // SAFETY: called once per session by CPU0, with the secondary gates closed.
    pub(super) unsafe fn acquire() -> &'static mut [Self; ROOTS] {
        let roots = unsafe { &mut *ptr::addr_of_mut!(OWNERS) };
        for (i, root) in roots.iter_mut().enumerate() {
            root.index = i;
        }
        roots
    }
    fn display_frame(&self, pa: u64) -> bool {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if (matches!(
            owner::ACTORS[self.index],
            owner::PID | owner::GRAPHICS | owner::NETWORK
        ) || owner::renderer(owner::ACTORS[self.index]))
            && (PRIVATE - DISPLAY_BYTES..PRIVATE).contains(&pa)
        {
            return true;
        }
        let _ = pa;
        false
    }
    fn pool(&self) -> u64 {
        assert!(LIMITS[self.index] != 0);
        PRIVATE + LIMITS[..self.index].iter().sum::<usize>() as u64 * PAGE
    }
    fn owns_private(&self, pa: u64) -> bool {
        #[cfg(feature = "fusion-chromium-internet")]
        if self.index >= 4 {
            return renderer_bank::owns(self.index, pa);
        }
        let start = self.pool();
        (start..start + LIMITS[self.index] as u64 * PAGE).contains(&pa)
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn available_private(&self) -> u64 {
        #[cfg(feature = "fusion-chromium-internet")]
        if self.index >= 4 {
            return renderer_bank::available() as u64 * PAGE;
        }
        (LIMITS[self.index] - self.private) as u64 * PAGE
    }
    fn tables(&self) -> *mut Table {
        ptr::addr_of_mut!(TABLES_RAM)
            .cast::<Table>()
            .wrapping_add(self.index * TABLES)
    }
    pub(super) fn root(&self) -> u64 {
        phys(self.tables() as u64)
    }
    // Only run on pressure. The root is inactive and its ASID drained, as
    // required for all edits in this owner. Keep the current walk's parent
    // linked even when its last empty child is detached. An inaccessible
    // leaf can still own a frame, so only a completely zero table is free.
    fn reclaim_empty_tables(&mut self, parent: u64) {
        let root = self.root();
        let end = root + self.tables as u64 * PAGE;
        let mut detached = false;
        // SAFETY: every nonzero entry in the first two levels was installed
        // by pte() as a table descriptor into this root's private bank.
        unsafe {
            for i in 0..512 {
                let top = ((HIGH + root) as *mut u64).add(i);
                let middle = top.read_volatile() & PA;
                if middle == 0 {
                    continue;
                }
                assert!(root < middle && middle < end);
                let mut empty = true;
                for j in 0..512 {
                    let entry = ((HIGH + middle) as *mut u64).add(j);
                    let leaf = entry.read_volatile() & PA;
                    if leaf == 0 {
                        continue;
                    }
                    assert!(root < leaf && leaf < end);
                    let words = (HIGH + leaf) as *const u64;
                    if (0..512).any(|k| words.add(k).read_volatile() != 0) {
                        empty = false;
                        continue;
                    }
                    entry.write_volatile(0);
                    let index = ((leaf - root) / PAGE) as usize;
                    self.free_tables[index / 64] |= 1 << (index % 64);
                    detached = true;
                }
                if empty && middle != parent {
                    top.write_volatile(0);
                    let index = ((middle - root) / PAGE) as usize;
                    self.free_tables[index / 64] |= 1 << (index % 64);
                    detached = true;
                }
            }
        }
        if detached {
            // Complete invalidation before handing a page to a new path.
            barrier();
        }
    }

    fn take_table(&mut self, parent: u64) -> Option<usize> {
        if self.tables < TABLES {
            let index = self.tables;
            self.tables += 1;
            return Some(index);
        }
        if self.free_tables.iter().all(|&word| word == 0) {
            self.reclaim_empty_tables(parent);
        }
        let (i, word) = self
            .free_tables
            .iter_mut()
            .enumerate()
            .find(|(_, w)| **w != 0)?;
        let bit = word.trailing_zeros() as usize;
        *word &= *word - 1;
        Some(i * 64 + bit)
    }

    fn pte(&mut self, va: u64, create: bool) -> Result<Option<*mut u64>> {
        if va >= 1 << 39 {
            return Err(-14);
        }
        let root = self.root();
        let mut table = root;
        for shift in [30, 21, 12] {
            let address = HIGH + table + ((va >> shift) & 511) * 8;
            let slot = address as *mut u64;
            if shift == 12 {
                return Ok(Some(slot));
            }
            let val = unsafe { slot.read_volatile() };
            if val == 0 {
                if !create {
                    return Ok(None);
                }
                let Some(index) = self.take_table(table) else {
                    report("V5_VM_FAIL", 1, self.tables as u64, va);
                    return Err(-12);
                };
                table = root + index as u64 * PAGE;
                unsafe { slot.write_volatile(table | 3) }
            } else {
                table = val & PA;
                assert!(table >= root && table < root + self.tables as u64 * PAGE);
            }
        }
        unreachable!()
    }
    fn alloc(&mut self) -> Result<u64> {
        #[cfg(feature = "fusion-chromium-internet")]
        if self.index >= 4 {
            let Some(pa) = renderer_bank::allocate(self.index) else {
                report("V5_PRIVATE_FULL", owner::ACTORS[self.index], self.private as u64, self.resident as u64);
                return Err(-12);
            };
            self.next += 1;
            self.private += 1;
            self.peak = self.peak.max(self.private);
            if self.private == 40961 {
                report("V5_POOL_GROW", owner::ACTORS[self.index], self.private as u64, renderer_bank::available() as u64);
            }
            return Ok(pa);
        }
        let i = if self.free > 0 {
            self.free -= 1;
            self.recycled[self.free] as usize
        } else {
            if self.next == LIMITS[self.index] {
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                report(
                    "V5_PRIVATE_FULL",
                    owner::ACTORS[self.index],
                    self.private as u64,
                    self.resident as u64,
                );
                return Err(-12);
            }
            self.next += 1;
            self.next - 1
        };
        self.private += 1;
        self.peak = self.peak.max(self.private);
        let pa = self.pool() + i as u64 * PAGE;
        unsafe { ptr::write_bytes((HIGH + pa) as *mut u8, 0, 4096) }
        Ok(pa)
    }
    fn slot(&self, va: u64) -> Option<usize> {
        let i = self.view[..self.count].partition_point(|a| a.hi <= va);
        (i < self.count && self.view[i].lo <= va).then_some(i)
    }
    pub(super) fn vacant(&self, lo: u64, hi: u64) -> bool {
        !self.view[..self.count]
            .iter()
            .any(|a| a.lo < hi && lo < a.hi)
    }
    pub(super) fn gap(&self, len: u64) -> Result<u64> {
        let mut p = LOW;
        for v in &self.view[..self.count] {
            if v.hi <= p {
                continue;
            }
            if v.lo >= p + len {
                break;
            }
            p = v.hi;
        }
        if p + len > HIGH_MAP {
            report("V5_VM_FAIL", 2, p, len);
            return Err(-12);
        }
        Ok(p)
    }
    // Split preserves the original reservation identity. Rejoin only its
    // adjacent, equivalent data fragments, before taking indices or splitting
    // again. Never cross a pin, file, guard, seal or code boundary.
    #[cfg(feature = "fusion-chromium-internet")]
    fn compact_data(&mut self) {
        if self.count + 3 <= AREAS {
            return;
        }
        let mut out = 0;
        for i in 0..self.count {
            let next = self.view[i];
            if out != 0 && self.view[out - 1].can_rejoin(next) {
                self.view[out - 1].hi = next.hi;
            } else {
                self.view[out] = next;
                out += 1;
            }
        }
        report("V5_VM_COMPACT", self.index as u64, self.count as u64, out as u64);
        self.count = out;
    }
    pub(super) fn insert(&mut self, a: Area) -> Result<()> {
        if a.lo >= a.hi
            || a.hi > POOL_END
            || (a.lo < 32 << 30 && a.prot != 0)
            || (a.lo | a.hi) % PAGE != 0
            || a.prot > 7
            || a.prot & 6 == 6
            || a.exec && (a.file >= ELFS || a.prot & 4 == 0)
        {
            return Err(-13);
        }
        #[cfg(feature = "fusion-chromium-internet")]
        self.compact_data();
        if self.count == AREAS || !self.vacant(a.lo, a.hi) {
            report(
                "V5_VM_FAIL",
                3,
                self.count as u64,
                u64::from(!self.vacant(a.lo, a.hi)),
            );
            return Err(-12);
        }
        let i = self.view[..self.count].partition_point(|v| v.lo < a.lo);
        self.view.copy_within(i..self.count, i + 1);
        self.view[i] = a;
        self.count += 1;
        Ok(())
    }
    fn split(&mut self, at: u64) {
        if let Some(i) = self.slot(at)
            && self.view[i].lo < at
        {
            self.view.copy_within(i..self.count, i + 1);
            self.view[i].hi = at;
            self.view[i + 1].lo = at;
            self.count += 1;
        }
    }
    fn update_leaves(&mut self, lo: u64, hi: u64, protection: Option<u64>) -> Result<()> {
        let mut va = lo;
        while va < hi {
            let Some(slot) = self.pte(va, false)? else {
                // A missing leaf table covers at least the remainder of this 2 MiB range.
                va = ((va >> 21) + 1) << 21;
                continue;
            };
            va += PAGE;
            let pa = unsafe { slot.read_volatile() } & PA;
            if pa == 0 {
                continue;
            }
            unsafe { slot.write_volatile(0) }
            if let Some(p) = protection {
                unsafe { slot.write_volatile(descriptor(pa, p)) }
            } else {
                self.resident -= 1;
                if self.owns_private(pa) {
                    #[cfg(feature = "fusion-chromium-internet")]
                    if self.index >= 4 {
                        renderer_bank::release(self.index, pa);
                        self.private -= 1;
                        continue;
                    }
                    self.recycled[self.free] = ((pa - self.pool()) / PAGE) as u16;
                    self.free += 1;
                    self.private -= 1;
                } else {
                    assert!(
                        (shm::START..ENTROPY).contains(&pa)
                            || (MEDIA..END).contains(&pa)
                            || self.display_frame(pa)
                    )
                }
            }
        }
        Ok(())
    }
    pub(super) fn discard(&mut self, lo: u64, length: u64) -> Result<u64> {
        if lo % PAGE != 0 {
            return Err(-22);
        }
        let hi = lo.checked_add(up(length)?).ok_or(-22i64)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.overlaps_native(lo, hi) {
            report("V5_DISCARD_NATIVE", lo, hi, 0);
            // TEST-ONLY T14: PartitionAlloc decommits its own Private-kind
            // native reservation via madvise(MADV_DONTNEED).
            if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {
                let private_only = self.view[..self.count]
                    .iter()
                    .filter(|a| a.native != publication::Kind::Ordinary && a.lo < hi && lo < a.hi)
                    .all(|a| a.native == publication::Kind::Private);
                if !private_only {
                    return Err(-13);
                }
            } else {
                return Err(-13);
            }
        }
        let mut cursor = lo;
        while cursor < hi {
            cursor = self.view[self.slot(cursor).ok_or(-12i64)?].hi;
        }
        // Keep the reservation and its original backing. A subsequent
        // fault zeroes an anonymous frame or reloads authenticated bytes.
        let before = self.resident;
        self.update_leaves(lo, hi, None)?;
        report(
            "V5_DISCARD",
            length,
            (before - self.resident) as u64,
            self.free as u64,
        );
        Ok(0)
    }
    // All requested changes are checked before the first mutation. EL0 is
    // quiescent, and the old translation cannot be observed between turns.
    pub(super) fn change(&mut self, lo: u64, hi: u64, protection: Option<u64>) -> Result<()> {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.overlaps_native(lo, hi) {
            report(
                "V5_MPROTECT_NATIVE",
                lo,
                hi,
                protection.unwrap_or(u64::MAX),
            );
            // TEST-ONLY T14: Chrome 158's PartitionAlloc calls mprotect on
            // its own Private-kind native reservation (0x2400000000).
            // Keep the native bookkeeping, just apply the requested access.
            if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {
                let private_only = self.view[..self.count]
                    .iter()
                    .filter(|a| a.native != publication::Kind::Ordinary && a.lo < hi && lo < a.hi)
                    .all(|a| a.native == publication::Kind::Private);
                if private_only {
                    return self.change_range(lo, hi, protection);
                }
            }
            return Err(-13);
        }
        self.change_range(lo, hi, protection)
    }
    fn change_range(&mut self, lo: u64, hi: u64, protection: Option<u64>) -> Result<()> {
        if lo >= hi
            || hi > POOL_END
            || (lo < 32 << 30 && protection.is_some())
            || (lo | hi) % PAGE != 0
        {
            return Err(-22);
        }
        #[cfg(feature = "fusion-chromium-internet")]
        self.compact_data();
        if self.count + 3 > AREAS {
            report("V5_VM_FAIL", 4, self.count as u64, 0);
            return Err(-12);
        }
        if let Some(p) = protection {
            if p > 7 || p & 6 == 6 || p != 0 && lo < 320 << 30 && (lo < 128 << 30 || hi > 256 << 30)
            {
                return Err(-13);
            }
            let mut cursor = lo;
            while cursor < hi {
                let a = self.view[self.slot(cursor).ok_or(-12i64)?];
                if p & 4 != 0 && !a.exec || p & 2 != 0 && (a.exec || a.readonly) {
                    report("V5_MPROTECT_RANGE", cursor, a.hi, p);
                    return Err(-13);
                }
                cursor = a.hi;
            }
        }
        self.split(lo);
        self.split(hi);
        let mut out = 0;
        for n in 0..self.count {
            let mut a = self.view[n];
            if a.lo >= lo && a.hi <= hi {
                self.update_leaves(a.lo, a.hi, protection)?;
                let Some(p) = protection else { continue };
                a.prot = p;
            }
            self.view[out] = a;
            out += 1;
        }
        self.count = out;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if protection.is_none() {
            self.unpin_unused()?;
        }
        Ok(())
    }
    pub(super) fn install(&mut self, file: usize, plan: &paged::Plan<Region>) -> Result<()> {
        for seg in plan.loads() {
            let lo = down(seg.address);
            let hi = up(seg.address + seg.memory_size)?;
            let rights = seg.permissions;
            let prot = u64::from(rights.read)
                | u64::from(rights.write) << 1
                | u64::from(rights.execute) << 2;
            let mut area = Area::new(
                lo,
                hi,
                prot,
                file,
                down(seg.file_offset),
                seg.file_offset + seg.file_bytes,
            );
            area.readonly = cfg!(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            )) && !rights.write;
            self.insert(area)?;
        }
        Ok(())
    }
    pub(super) fn page(&mut self, media: &mut Media, addr: u64, access: u64) -> Result<u64> {
        let va = down(addr);
        let a = self.view[self.slot(va).ok_or(-14i64)?];
        if a.prot & access == 0 {
            return Err(-13);
        }
        let slot = self.pte(va, true)?.unwrap();
        let old = unsafe { slot.read_volatile() };
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if a.native == publication::Kind::Managed && self.writer_parked() && (old == 0 || access != 1) {
            return Err(-13);
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if a.native == publication::Kind::Managed
            && ((self.writer().is_none()
                && (old == 0 || (access == 4 && !self.publication.executable(va, va + PAGE))))
                || access == 4 && self.writer().is_some())
        {
            return Err(-13);
        }
        if old != 0 {
            return Ok(old & PA);
        }
        let ft = a.offset + (va - a.origin);
        if a.file_map && ft >= a.end {
            return Err(-14);
        }
        let n = a.end.saturating_sub(ft).min(PAGE) as usize;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if let Some(pin) = display_mapping::index(a.file) {
            let pa = self.display_page(pin, ft, n)?;
            unsafe { slot.write_volatile(descriptor(pa, a.prot)) }
            self.faults += 1;
            self.resident += 1;
            return Ok(pa);
        }
        if shm::file(a.file) {
            // A non-browser RAM VMA can only originate from a read-only
            // Store::import_from grant validated at mmap. Zygote is a courier.
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            let granted = (matches!(owner::ACTORS[self.index], owner::GRAPHICS | owner::NETWORK)
                || owner::renderer(owner::ACTORS[self.index]))
                && a.file_map
                && a.readonly
                && a.prot & 6 == 0;
            #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
            let granted = false;
            if (self.index != 0 && !granted)
                || a.exec
                || n == 0
                || ft >= shm::SIZE
                || a.end > shm::SIZE
            {
                return Err(-13);
            }
            let pa = shm::START + ft;
            unsafe { slot.write_volatile(descriptor(pa, a.prot)) }
            self.faults += 1;
            self.resident += 1;
            return Ok(pa);
        }
        let data = if a.file == ANON || n == 0 {
            &[][..]
        } else {
            media.read(a.file, ft, n)?
        };
        let pa = if a.exec {
            // Every executable page is immutable until shutdown, including
            // the EL1 alias. Never grant X to a writable or anonymous page.
            if n == 0 || a.file >= ELFS || ft % PAGE != 0 {
                return Err(-13);
            }
            let pa = data.as_ptr() as u64 - HIGH;
            if pa < MEDIA || pa + PAGE > END || pa % PAGE != 0 {
                return Err(-13);
            }
            unsafe {
                for x in (HIGH + pa..HIGH + pa + PAGE).step_by(64) {
                    asm!("dc cvau, {}",in(reg)x,options(nostack))
                }
                asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
            }
            pa
        } else if cfg!(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        )) && a.readonly
            && a.file < FILES
            && n == PAGE as usize
            && a.prot & 2 == 0
            && (data.as_ptr() as u64).is_multiple_of(PAGE)
        {
            // Only verified complete pages whose region never accepts write
            // permission may alias the sealed medium. Copy partial tails.
            let pa = data.as_ptr() as u64 - HIGH;
            if pa < MEDIA || pa + PAGE > END || pa % PAGE != 0 {
                return Err(-13);
            }
            pa
        } else {
            let pa = self.alloc()?;
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), (HIGH + pa) as *mut u8, data.len()) }
            pa
        };
        self.faults += 1;
        self.resident += 1;
        unsafe { slot.write_volatile(descriptor(pa, a.prot)) }
        Ok(pa)
    }
    pub(super) fn read(&mut self, m: &mut Media, mut va: u64, mut dst: &mut [u8]) -> Result<()> {
        while !dst.is_empty() {
            let pa = self.page(m, va, 1)?;
            let off = (va % PAGE) as usize;
            let n = dst.len().min(4096 - off);
            unsafe {
                ptr::copy_nonoverlapping((HIGH + pa + off as u64) as *const u8, dst.as_mut_ptr(), n)
            }
            va += n as u64;
            dst = &mut dst[n..];
        }
        Ok(())
    }
    pub(super) fn write(&mut self, m: &mut Media, mut va: u64, mut src: &[u8]) -> Result<()> {
        while !src.is_empty() {
            let pa = self.page(m, va, 2)?;
            if !self.owns_private(pa)
                && !(self.index == 0 && (shm::START..ENTROPY).contains(&pa))
                && !self.display_frame(pa)
            {
                return Err(-13);
            }
            let off = (va % PAGE) as usize;
            let n = src.len().min(4096 - off);
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), (HIGH + pa + off as u64) as *mut u8, n)
            }
            va += n as u64;
            src = &src[n..];
        }
        Ok(())
    }
    // Both roots are quiescent on CPU0. Immutable image pages are verified
    // again on demand. A writable leaf is copied even when mprotect currently
    // hides it. An untrusted mapping never becomes executable by this path.
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn fork_into(&mut self, child: &mut Self) -> Result<()> {
        if self.writer().is_some()
            || self.view[..self.count]
                .iter()
                .any(|a| a.native != publication::Kind::Ordinary)
        {
            return Err(-13);
        }
        if owner::ACTORS[self.index] != owner::CHILD
            || !owner::renderer(owner::ACTORS[child.index])
            || child.count != 0
            || child.next != 0
            || child.tables != 1
            || self.pins.iter().any(Option::is_some)
            || self.view[..self.count].iter().any(|a| {
                a.file != ANON && a.file >= FILES || a.exec && (!a.readonly || a.file >= ELFS)
            })
        {
            return Err(-13);
        }
        child.view[..self.count].copy_from_slice(&self.view[..self.count]);
        child.count = self.count;
        for i in 0..self.count {
            let area = self.view[i];
            let mut va = area.lo;
            while va < area.hi {
                let Some(pte) = self.pte(va, false)? else {
                    va = ((va >> 21) + 1) << 21;
                    continue;
                };
                let pa = unsafe { pte.read_volatile() } & PA;
                if self.owns_private(pa) {
                    if area.exec || area.prot & 4 != 0 {
                        return Err(-13);
                    }
                    let fresh = child.alloc()?;
                    let target = child.pte(va, true)?.ok_or(-12i64)?;
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (HIGH + pa) as *const u8,
                            (HIGH + fresh) as *mut u8,
                            PAGE as usize,
                        );
                        target.write_volatile(descriptor(fresh, area.prot));
                    }
                    child.resident += 1;
                } else if pa != 0 && (!(MEDIA..END).contains(&pa) || !area.readonly) {
                    return Err(-13);
                }
                va += PAGE;
            }
        }
        report(
            "V5_FORK_COPY",
            self.root(),
            child.root(),
            child.resident as u64,
        );
        Ok(())
    }
    pub(super) fn finish(&mut self) {
        if self.count == 0 && self.next == 0 && self.tables == 1 {
            return;
        }
        report(
            "V5_PAGES",
            self.faults as u64,
            self.peak as u64,
            self.tables as u64,
        );
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        self.restore_linear_map();
        // No other root shares these tables. End the entire bounded trial,
        // including any partial installation, before returning backing.
        unsafe { ptr::write_bytes(self.tables(), 0, self.tables) }
        self.free_tables.fill(0);
        barrier();
        if LIMITS[self.index] != 0 {
            unsafe { ptr::write_bytes((HIGH + self.pool()) as *mut u8, 0, self.next * 4096) }
        } else {
            #[cfg(feature = "fusion-chromium-internet")]
            {
                let freed = renderer_bank::retire(self.index);
                assert_eq!(freed, self.private);
                report("V5_POOL_FREE", owner::ACTORS[self.index], freed as u64, renderer_bank::available() as u64);
            }
        }
        self.count = 0;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if let Err(e) = self.unpin_unused() {
            stop(7, self.index as u64, e.unsigned_abs());
        }
        self.resident = 0;
        self.private = 0;
        report("V5_RETIRED", self.next as u64, self.free as u64, 0);
        #[cfg(feature = "fusion-chromium-internet")]
        {
            self.tables = 1;
            self.next = 0;
            self.free = 0;
            self.faults = 0;
            self.peak = 0;
            self.publication = publication::Publication::empty();
        }
    }
}
fn descriptor(pa: u64, p: u64) -> u64 {
    if p == 0 {
        return pa;
    }
    mmu::encode_user_leaf(PhysAddr(pa), p & 2 != 0, p & 4 != 0).unwrap()
}
