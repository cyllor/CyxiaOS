//! CPU0 only. Each mmap holds one backing reference independent of dup/close.
//! VMA splits keep the same slot until the last fragment has been unmapped.
use super::*;
use crate::shared_memory as memory;

pub(super) const MAX: usize = 256; // TEST-ONLY T14: full Chrome mapped 130 display shm regions (content_shell used up to 63; 64 slots exhausted -> V5_PIN_FULL -> mmap ENOMEM -> partition_alloc OOM)
const FIRST: usize = ANON - MAX;

#[derive(Clone, Copy)]
pub(super) struct Pin {
    handle: u64,
    writable: bool,
    private: bool,
}

pub(super) fn index(file: usize) -> Option<usize> {
    file.checked_sub(FIRST).filter(|i| *i < MAX)
}

impl Vm {
    pub(in super::super) fn canvas_mapping(&self, handle: u64, size: u64) -> bool {
        if owner::actor_at(self.index) != owner::GRAPHICS || size == 0 {
            report("V5_CANVAS_WHY", 1, handle, size);
            return false;
        }
        let mut pins = self
            .pins
            .iter()
            .enumerate()
            .filter_map(|(index, pin)| pin.filter(|p| p.handle == handle).map(|p| (index, p)));
        let Some((i, pin)) = pins.next() else {
            report("V5_CANVAS_WHY", 2, handle, size);
            return false;
        };
        if pin.private || !pin.writable {
            report(
                "V5_CANVAS_WHY",
                3,
                u64::from(pin.private),
                u64::from(pin.writable),
            );
            return false;
        }
        if pins.next().is_some() {
            report("V5_CANVAS_WHY", 4, handle, size);
            return false;
        }
        let mut vmas = self.view[..self.count]
            .iter()
            .filter(|a| a.file == FIRST + i);
        let Some(a) = vmas.next() else {
            report("V5_CANVAS_WHY", 5, handle, i as u64);
            return false;
        };
        if vmas.next().is_some() {
            report("V5_CANVAS_WHY", 6, handle, size);
            return false;
        }
        if !a.file_map {
            report("V5_CANVAS_WHY", 7, handle, size);
            return false;
        }
        if a.prot != 3 || a.exec || a.readonly {
            report(
                "V5_CANVAS_WHY",
                8,
                a.prot as u64,
                u64::from(a.exec) | (u64::from(a.readonly) << 1),
            );
            return false;
        }
        if a.offset != 0 || a.origin != a.lo || a.end != size || up(size) != Ok(a.hi - a.lo) {
            report(
                "V5_CANVAS_WHY",
                9,
                a.end,
                a.offset ^ (a.origin ^ a.lo) ^ (a.hi - a.lo),
            );
            return false;
        }
        true
    }

    pub(in super::super) fn map_display(
        &mut self,
        mut area: Area,
        handle: u64,
        fd_writable: bool,
        private: bool,
    ) -> Result<u64> {
        if !(matches!(
            owner::actor_at(self.index),
            owner::PID | owner::GRAPHICS | owner::NETWORK
        ) || owner::renderer(owner::actor_at(self.index)))
            || area.exec
            || area.prot > 3
        {
            return Err(-13);
        }
        let i = match self.pins.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                report("V5_PIN_FULL", handle, area.end - area.offset, self.count as u64);
                return Err(-12);
            }
        };
        let len = area.end.checked_sub(area.offset).ok_or(-22i64)? as usize;
        let offset = area.offset as usize;
        let prot = area.prot as u8;
        let errno = |e: cyxia_posix::Errno| -(e as i64);
        let writable = if private {
            let bytes = memory::private_snapshot_bytes(handle, offset, len, prot).map_err(errno)?;
            area.end = area.offset + bytes as u64;
            false
        } else {
            memory::mapping_permissions(handle, prot, fd_writable).map_err(errno)?
        };
        area.readonly = !private && !writable;
        area.file = FIRST + i;
        area.file_map = true;
        memory::hold_mapping(handle, offset, len, writable).map_err(errno)?;
        if let Err(e) = self.insert(area) {
            memory::drop_mapping(handle, writable).map_err(errno)?;
            return Err(e);
        }
        self.pins[i] = Some(Pin {
            handle,
            writable,
            private,
        });
        report("V5_WL_MAP", len as u64, area.prot, private as u64);
        Ok(area.lo)
    }

    pub(super) fn display_page(&mut self, slot: usize, off: u64, n: usize) -> Result<u64> {
        let pin = self.pins[slot].ok_or(-14i64)?;
        if n == 0 || off % PAGE != 0 {
            return Err(-14);
        }
        let src = memory::physical(pin.handle, (off / PAGE) as usize).map_err(|e| -(e as i64))?;
        if !self.display_frame(src) || src % PAGE != 0 {
            return Err(-13);
        }
        if !pin.private {
            return Ok(src);
        }
        // Immutable sealed source. Never expose the compositor page as a
        // writable private mapping, even after a later mprotect.
        let pa = self.alloc()?;
        unsafe { ptr::copy_nonoverlapping((HIGH + src) as *const u8, (HIGH + pa) as *mut u8, n) }
        Ok(pa)
    }

    pub(super) fn unpin_unused(&mut self) -> Result<()> {
        let mut live = [false; MAX];
        for region in &self.view[..self.count] {
            if let Some(i) = index(region.file) {
                live[i] = true;
            }
        }
        for (i, slot) in self.pins.iter_mut().enumerate() {
            if !live[i]
                && let Some(pin) = *slot
            {
                barrier();
                memory::drop_mapping(pin.handle, pin.writable).map_err(|e| -(e as i64))?;
                *slot = None;
            }
        }
        Ok(())
    }
}
