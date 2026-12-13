//! Two non-migrating EL0 roots on a single CPU. While this owner is edited, user::enter
//! has switched back to the empty root and drained its dynamic ASID. Other
//! CPUs never receive this root. Table and frame pools are private to the run.
use super::media::{ELFS, FILES, Media};
use super::*;
const TABLES: usize = 768;
const AREAS: usize = 1536;
const PA: u64 = 0x0000_ffff_ffff_f000;
const FRAMES: usize = ((shm::START - PRIVATE) / PAGE / 2) as usize;
const POOL_BYTES: u64 = FRAMES as u64 * PAGE;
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
static mut TABLES_RAM: [[Table; TABLES]; 2] = [[Table([0; 512]); TABLES]; 2];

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
}
impl Area {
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
    index: usize,
    view: [Area; AREAS],
    count: usize,
    tables: usize,
    next: usize,
    free: usize,
    recycled: [u16; FRAMES],
    pub(super) private: usize,
    pub(super) peak: usize,
    pub(super) faults: usize,
    pub(super) resident: usize,
}
static mut OWNERS: [Vm; 2] = [const {
    Vm {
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
        }; AREAS],
        count: 0,
        tables: 1,
        next: 0,
        free: 0,
        recycled: [0; FRAMES],
        private: 0,
        peak: 0,
        faults: 0,
        resident: 0,
    }
}; 2];
impl Vm {
    // SAFETY: called exactly once by CPU0, with the secondary gates closed.
    pub(super) unsafe fn acquire() -> &'static mut [Self; 2] {
        let pair = unsafe { &mut *ptr::addr_of_mut!(OWNERS) };
        pair[1].index = 1;
        pair
    }
    fn pool(&self) -> u64 {
        PRIVATE + self.index as u64 * POOL_BYTES
    }
    fn tables(&self) -> *mut Table {
        ptr::addr_of_mut!(TABLES_RAM)
            .cast::<Table>()
            .wrapping_add(self.index * TABLES)
    }
    pub(super) fn root(&self) -> u64 {
        phys(self.tables() as u64)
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
                if self.tables >= TABLES {
                    return Err(-12);
                }
                table = root + self.tables as u64 * PAGE;
                self.tables += 1;
                unsafe { slot.write_volatile(table | 3) }
            } else {
                table = val & PA;
                assert!(table >= root && table < root + self.tables as u64 * PAGE);
            }
        }
        unreachable!()
    }
    fn alloc(&mut self) -> Result<u64> {
        let i = if self.free > 0 {
            self.free -= 1;
            self.recycled[self.free] as usize
        } else {
            if self.next == FRAMES {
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
            return Err(-12);
        }
        Ok(p)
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
        if self.count == AREAS || !self.vacant(a.lo, a.hi) {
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
                if (self.pool()..self.pool() + POOL_BYTES).contains(&pa) {
                    self.recycled[self.free] = ((pa - self.pool()) / PAGE) as u16;
                    self.free += 1;
                    self.private -= 1;
                } else {
                    assert!((shm::START..ENTROPY).contains(&pa) || (MEDIA..END).contains(&pa))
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
        if lo >= hi
            || hi > POOL_END
            || (lo < 32 << 30 && protection.is_some())
            || (lo | hi) % PAGE != 0
        {
            return Err(-22);
        }
        if self.count + 3 > AREAS {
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
            area.readonly = cfg!(feature = "v0303-browser-x11-selftest") && !rights.write;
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
        if old != 0 {
            return Ok(old & PA);
        }
        let ft = a.offset + (va - a.origin);
        if a.file_map && ft >= a.end {
            return Err(-14);
        }
        let n = a.end.saturating_sub(ft).min(PAGE) as usize;
        if shm::file(a.file) {
            if self.index != 0 || a.exec || n == 0 || ft >= shm::SIZE || a.end > shm::SIZE {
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
        } else if cfg!(feature = "v0303-browser-x11-selftest")
            && a.readonly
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
            if !(self.pool()..self.pool() + POOL_BYTES).contains(&pa)
                && !(self.index == 0 && (shm::START..ENTROPY).contains(&pa))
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
    pub(super) fn finish(&mut self) {
        report(
            "V5_PAGES",
            self.faults as u64,
            self.peak as u64,
            self.tables as u64,
        );
        // No other root shares these tables. End the entire bounded trial,
        // including any partial installation, before returning backing.
        unsafe { ptr::write_bytes(self.tables(), 0, self.tables) }
        barrier();
        unsafe { ptr::write_bytes((HIGH + self.pool()) as *mut u8, 0, self.next * 4096) }
        self.count = 0;
        self.resident = 0;
        self.private = 0;
        report("V5_RETIRED", self.next as u64, self.free as u64, 0);
    }
}
fn descriptor(pa: u64, p: u64) -> u64 {
    if p == 0 {
        return pa;
    }
    mmu::encode_user_leaf(PhysAddr(pa), p & 2 != 0, p & 4 != 0).unwrap()
}
