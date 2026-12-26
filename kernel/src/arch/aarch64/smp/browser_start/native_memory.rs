//! CPU0 native-owner memory requests. The only physical frames used here
//! are the Vm's private, non-exportable pages. Executable media, socket
//! buffers and desktop pages cannot enter the native code pool.
use super::super::owner::memory_owner::Request;
use super::publication::Kind;
use super::*;

const GIB: u64 = 1 << 30;
const CAGE: u64 = 64 * GIB;
const END_CAGE: u64 = 320 * GIB;
const AUX: u64 = 352 * GIB;
const END_AUX: u64 = 384 * GIB;

impl Vm {
    pub(in super::super) fn writer(&self) -> Option<u64> {
        self.publication.writer
    }
    pub(in super::super) fn overlaps_native(&self, lo: u64, hi: u64) -> bool {
        self.view[..self.count]
            .iter()
            .any(|a| a.native != Kind::Ordinary && a.lo < hi && lo < a.hi)
    }

    fn covered(&self, lo: u64, hi: u64, predicate: impl Fn(Kind) -> bool) -> bool {
        if lo >= hi {
            return false;
        }
        let mut cursor = lo;
        while cursor < hi {
            let Some(i) = self.slot(cursor) else {
                return false;
            };
            let area = self.view[i];
            if !predicate(area.native) {
                return false;
            }
            cursor = area.hi;
        }
        true
    }
    fn gap_aligned(&self, size: u64, alignment: u64) -> Result<u64> {
        let mut lo = AUX.next_multiple_of(alignment);
        for a in &self.view[..self.count] {
            if a.hi <= lo {
                continue;
            }
            if lo + size <= a.lo {
                break;
            }
            lo = a.hi.next_multiple_of(alignment);
        }
        if lo > END_AUX || size > END_AUX - lo {
            return Err(-12);
        }
        Ok(lo)
    }

    fn reserve_native(&mut self, q: Request) -> Result<u64> {
        let cage = q.length == END_CAGE - CAGE;
        let lo = if cage {
            if q.permission != 0 || q.flags != 0 || CAGE % q.alignment != 0 {
                return Err(-13);
            }
            CAGE
        } else if q.flags == 2 {
            q.address
        } else {
            self.gap_aligned(q.length, q.alignment)?
        };
        let hi = lo.checked_add(q.length).ok_or(-22i64)?;
        if !cage && !(AUX <= lo && hi <= END_AUX) {
            return Err(-13);
        }
        let (kind, p) = self.native_access(q.permission, lo, hi)?;
        if !self.vacant(lo, hi) {
            return Err(-17);
        }
        if cage {
            if self.count + 3 > AREAS {
                return Err(-12);
            }
            // Front and back guards have no path to a nonzero protection.
            for (start, end, kind) in [
                (lo, 128 * GIB, Kind::Guard),
                (128 * GIB, 256 * GIB, Kind::Private),
                (256 * GIB, hi, Kind::Guard),
            ] {
                let mut a = Area::anon(start, end, 0);
                a.native = kind;
                self.insert(a)?;
            }
        } else {
            let mut a = Area::anon(lo, hi, p);
            a.native = kind;
            self.insert(a)?;
        }
        Ok(lo)
    }

    fn native_access(&self, permission: u64, lo: u64, hi: u64) -> Result<(Kind, u64)> {
        match permission {
            0 => Ok((Kind::Private, 0)),
            1 => Ok((Kind::Private, 1)),
            2 => Ok((Kind::Private, 3)),
            // Keep writable and executable epochs distinct. Only the
            // registered renderer may own a code allocation.
            4 | 5 if owner::ACTORS[self.index] == owner::RENDERER && lo >= AUX && hi <= END_AUX => {
                if permission == 5 {
                    Ok((Kind::FutureCode, 0))
                } else {
                    Ok((Kind::Managed, if self.writer().is_some() { 3 } else { 0 }))
                }
            }
            _ => Err(-13),
        }
    }

    fn memory(&mut self, q: Request) -> Result<u64> {
        report(
            "V5_NMEM",
            q.op * 16 + q.action,
            q.address,
            (q.permission << 32) | (q.length & 0xffff_ffff),
        );
        let lo = q.address;
        let hi = lo + q.length;
        if q.action == 0 {
            return self.reserve_native(q);
        }
        if self.count + 3 > AREAS || self.publication.overlaps(lo, hi) {
            return Err(-16);
        }
        // PartitionAlloc supplies ordinary anonymous pages to V8 too.
        // A discard must not create an allocation or change its permissions.
        if q.action == 4 && lo >= POOLS && hi <= POOL_END && self.writer().is_none() {
            let mut cursor = lo;
            while cursor < hi {
                let a = self.view[self.slot(cursor).ok_or(-12i64)?];
                if a.native != Kind::Ordinary || a.file != ANON || a.exec || a.file_map {
                    return Err(-13);
                }
                cursor = a.hi;
            }
            self.discard(lo, q.length)?;
            return Ok(lo);
        }
        // V8 freezes its global flags in the main ELF's data segment. This
        // is a one-way RW -> R transition, outside every JIT reservation.
        if q.action == 2
            && q.permission == 1
            && owner::ACTORS[self.index] == owner::RENDERER
            && self.writer().is_none()
            && let Some(i) = self.slot(lo)
        {
            let a = self.view[i];
            if a.native == Kind::Ordinary
                && a.file == 0
                && !a.file_map
                && !a.exec
                && !a.readonly
                && a.prot == 3
                && hi <= a.hi
            {
                self.change_range(lo, hi, Some(1))?;
                let sealed = self.slot(lo).ok_or(-14i64)?;
                self.view[sealed].native = Kind::Sealed;
                self.view[sealed].readonly = true;
                report("V5_DATA_SEALED", owner::ACTORS[self.index], lo, q.length);
                return Ok(lo);
            }
        }
        let whole_cage = q.action == 1 && lo == CAGE && hi == END_CAGE;
        if !self.covered(lo, hi, |kind| match kind {
            Kind::Ordinary | Kind::Sealed => false,
            Kind::Guard => whole_cage,
            _ => true,
        }) {
            return Err(-13);
        }
        let code = self.view[..self.count]
            .iter()
            .any(|a| a.lo < hi && lo < a.hi && a.native == Kind::Managed);
        if code && self.writer().is_none() {
            // CodeRange::InitReservation discards the entire newly
            // reserved range before V8 opens its first write scope.
            // Permit that transition only on genuinely unbacked pages.
            // Any existing private frame requires a quiesced writer.
            let mut backed = false;
            self.code_leaves(|_, va, _, _| {
                backed |= lo <= va && va < hi;
            })?;
            if backed {
                // UnregisterJitPage -> EndWrite -> DiscardSystemPages.
                // Only discard an already revoked range, with no other
                // outstanding tickets or live objects. The VA remains
                // quarantined even after the frames are reclaimed.
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                if q.action == 4 && !self.publication.has_waiters()
                    && self.publication.revoked_range(lo,hi)
                    && self.covered(lo,hi,|k| k==Kind::Managed) {
                    self.check_code()?;
                    self.code_leaves(|_, va, pte, pa| {
                        if lo<=va && va<hi {unsafe {
                            pte.write_volatile(pa);
                            direct(pa).write_volatile(0);
                        }}
                    })?;
                    barrier();
                    self.code_leaves(|_, va, _, pa| {
                        if lo<=va && va<hi {unsafe {
                            direct(pa).write_volatile(pa | 0x0060_0000_0000_0703);
                        }}
                    })?;
                    barrier();
                    self.update_leaves(lo,hi,None)?;
                    report("V5_GC_DISCARD", owner::ACTORS[self.index], lo, q.length);
                    return Ok(lo);
                }
                return Err(-16);
            }
        }
        match q.action {
            1 => self.change_range(lo, hi, None)?,
            2 | 3 => {
                let (kind, p) = self.native_access(q.permission, lo, hi)?;
                // A regular heap cannot be relabelled as JIT. Fresh code
                // must be born as a JIT reservation.
                if matches!(kind, Kind::Managed | Kind::FutureCode)
                    && !self.covered(lo, hi, |k| matches!(k, Kind::Managed | Kind::FutureCode))
                {
                    return Err(-13);
                }
                self.change_range(lo, hi, Some(p))?;
                for a in &mut self.view[..self.count] {
                    if a.lo >= lo && a.hi <= hi {
                        a.native = kind;
                    }
                }
            }
            4 => self.update_leaves(lo, hi, None)?,
            5 => {
                self.change_range(lo, hi, Some(0))?;
                self.update_leaves(lo, hi, None)?;
                for a in &mut self.view[..self.count] {
                    if a.lo >= lo && a.hi <= hi && a.native == Kind::Managed {
                        a.native = Kind::FutureCode;
                    }
                }
            }
            6 if self.covered(lo, hi, |k| k == Kind::Private) => {
                self.split(lo);
                self.split(hi);
                for a in &mut self.view[..self.count] {
                    if a.lo >= lo && a.hi <= hi {
                        a.native = Kind::Sealed;
                    }
                }
            }
            _ => return Err(-95),
        }
        Ok(lo)
    }
    // Validate every resident leaf before breaking a single descriptor.
    // No shared page, device, package leaf or different root can qualify.
    fn code_leaves(&mut self, mut visit: impl FnMut(&Self, u64, *mut u64, u64)) -> Result<()> {
        for i in 0..self.count {
            let a = self.view[i];
            if a.native != Kind::Managed {
                continue;
            }
            let mut va = a.lo;
            while va < a.hi {
                let Some(pte) = self.pte(va, false)? else {
                    va = ((va >> 21) + 1) << 21;
                    continue;
                };
                let pa = unsafe { pte.read_volatile() } & PA;
                if pa != 0 {
                    if !(self.pool()..self.pool_end()).contains(&pa) {
                        return Err(-13);
                    }
                    visit(self, va, pte, pa);
                }
                va += PAGE;
            }
        }
        Ok(())
    }

    fn check_code(&mut self) -> Result<()> {
        let mut valid = true;
        self.code_leaves(|_, _, _, pa| {
            let d = unsafe { direct(pa).read_volatile() };
            valid &= d == (pa | 0x0060_0000_0000_0703) || d == (pa | 0x0060_0000_0000_0783);
        })?;
        if !valid {
            return Err(-13);
        }
        Ok(())
    }

    // TTBR0 is empty, the dynamic ASID drained and secondary CPUs parked.
    // The only other mapping is the kernel's NX linear alias.
    fn break_aliases(&mut self, write: bool) {
        self.code_leaves(|_, _, pte, pa| unsafe {
            pte.write_volatile(pa);
            direct(pa).write_volatile(0);
        })
        .expect("validated private leaves");
        barrier();
        self.code_leaves(|_, _, _, pa| unsafe {
            let attrs = if write {
                0x0060_0000_0000_0703
            } else {
                0x0060_0000_0000_0783
            };
            direct(pa).write_volatile(pa | attrs);
        })
        .expect("unchanged private leaves");
        barrier();
    }
    fn sync_code(&mut self) {
        self.code_leaves(|_, _, _, pa| {
            for line in (HIGH + pa..HIGH + pa + PAGE).step_by(64) {
                unsafe {
                    asm!("dc cvau, {}",in(reg)line,options(nostack));
                }
            }
        })
        .expect("stable private leaves");
        unsafe {
            asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
        }
    }
    fn transition(&mut self, write: bool) {
        self.break_aliases(write);
        if !write {
            self.sync_code();
        }
        self.code_leaves(|vm, va, pte, pa| {
            let prot = if write {
                3
            } else if vm.publication.overlaps(va, va + PAGE) {
                5
            } else {
                1
            };
            unsafe {
                pte.write_volatile(descriptor(pa, prot));
            }
        })
        .expect("stable private leaves");
        for area in &mut self.view[..self.count] {
            if area.native == Kind::Managed {
                area.prot = if write { 3 } else { 5 };
            }
        }
        barrier();
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(in super::super) fn writer_parked(&self) -> bool {
        self.writer().is_none() && self.publication.has_waiters()
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(in super::super) fn waiting_writer(&self,tid:u64) -> bool {
        self.publication.waiting(tid)
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub(in super::super) fn frozen_fetch(&self, tid: u64, pc: u64) -> bool {
        self.publication.frozen_fetch(tid, pc)
            && self.slot(pc).is_some_and(|i| {
                let area = self.view[i];
                area.native == Kind::Managed && area.prot == 1
            })
    }

    // A renderer may wait for the JIT page mutex while holding a write
    // ticket. Keep the ticket private and unpublishable. Before any peer
    // runs, downgrade all resident managed leaves and aliases to RO/NX.
    // The mutex holder can finish reading relocation metadata, but it
    // cannot execute it or allocate new managed leaves.
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(in super::super) fn park_writer(&mut self, tid: u64) -> Result<()> {
        self.check_code()?;
        self.publication.park(tid)?;
        self.freeze_code();
        Ok(())
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    fn freeze_code(&mut self) {
        self.break_aliases(false);
        self.code_leaves(|_, _, pte, pa| unsafe {
            pte.write_volatile(descriptor(pa, 1));
        }).expect("validated resident leaves");
        barrier();
        for area in &mut self.view[..self.count] {
            if area.native == Kind::Managed {
                area.prot = 1;
            }
        }
    }

    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(in super::super) fn resume_writer(&mut self, tid: u64) -> Result<()> {
        self.check_code()?;
        self.publication.resume(tid)?;
        self.transition(true);
        Ok(())
    }

    pub(super) fn restore_linear_map(&mut self) {
        if self.view[..self.count]
            .iter()
            .any(|a| a.native == Kind::Managed)
        {
            self.break_aliases(true);
        }
    }

    pub(in super::super) fn native_request(
        &mut self,
        tid: u64,
        q: Request,
        reply: &mut [u8; 4096],
    ) -> Result<()> {
        if !self.publication.allows(tid, q) {
            return Err(-13);
        }
        if q.op == 10 {
            #[cfg(feature = "fusion-chromium-internet")]
            self.compact_data();
            let value = self.memory(q)?;
            reply[168..176].copy_from_slice(&value.to_le_bytes());
            return Ok(());
        }
        if owner::ACTORS[self.index] != owner::RENDERER {
            return Err(-13);
        }
        let (lo, hi) = (q.address, q.address + q.length);
        if q.op >= 6 && !self.covered(lo, hi, |k| k == Kind::Managed) {
            return Err(-13);
        }
        match q.op {
            4 => {
                self.check_code()?;
                let ticket = self.publication.begin(tid, q)?;
                self.transition(true);
                for (i, value) in ticket.iter().enumerate() {
                    reply[128 + 8 * i..136 + 8 * i].copy_from_slice(&value.to_le_bytes());
                }
            }
            5 if self.writer() == Some(tid) => {
                self.check_code()?;
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                if self.publication.has_waiters() {
                    // Another unfinished write scope still owns a ticket.
                    // Don't expose partially completed code to execution.
                    self.freeze_code();
                    self.publication.end();
                    return Ok(());
                }
                self.transition(false);
                self.publication.end();
            }
            6 => {
                if self.writer().is_none() && !self.publication.overlaps(lo, hi) {
                    return Err(-13);
                }
                self.check_code()?;
                self.sync_code();
            }
            7 => self.publication.register(lo, hi)?,
            8 | 9 => self.publication.retire(lo, hi, q.op == 8)?,
            _ => return Err(-13),
        }
        Ok(())
    }
}
