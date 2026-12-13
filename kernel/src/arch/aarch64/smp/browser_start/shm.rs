//! Pinned extent RAM files for the browser. No executable mappings, remote
//! backing or descriptor export. Unlinked extents remain charged until stop,
//! so no live mapping can ever refer to a recycled object.
use super::*;
const DESKTOP: bool = cfg!(feature = "v0303-browser-x11-selftest");
const FILES: usize = if DESKTOP { 16 } else { 4 };
const EXTENT: u64 = 2 << 20;
pub(super) const SIZE: u64 = 8 << 20;
pub(super) const START: u64 = ENTROPY - SIZE;
pub(super) const DIR: usize = 1_900_000;
#[derive(Clone, Copy)]
struct Entry {
    name: [u8; 128],
    len: usize,
    bytes: u64,
    offset: u64,
}
pub(super) struct Store {
    entries: [Entry; FILES],
    used: usize,
    charged: u64,
}
pub(super) fn file(i: usize) -> bool {
    (DIR + 1..=DIR + FILES).contains(&i)
}
impl Store {
    pub(super) fn offset(&self, i: usize) -> u64 {
        self.entries[i - DIR - 1].offset
    }
    pub(super) const fn new() -> Self {
        Self {
            entries: [Entry {
                name: [0; 128],
                len: 0,
                bytes: 0,
                offset: 0,
            }; FILES],
            used: 0,
            charged: 0,
        }
    }
    pub(super) fn size(&self, i: usize) -> u64 {
        self.entries[i - DIR - 1].bytes
    }
    pub(super) fn lookup(&self, name: &[u8]) -> Option<usize> {
        if name == b"/dev/shm" {
            return Some(DIR);
        }
        if name.is_empty() {
            return None;
        }
        self.entries[..self.used]
            .iter()
            .position(|f| &f.name[..f.len] == name)
            .map(|n| DIR + 1 + n)
    }
    pub(super) fn open(&mut self, name: &[u8], flags: u64) -> Result<usize> {
        if let Some(i) = self.lookup(name) {
            if flags & 192 == 192 {
                return Err(-17);
            }
            if i == DIR && flags & 3 != 0 {
                return Err(-21);
            }
            if flags & 512 != 0 {
                return Err(-95);
            }
            return Ok(i);
        }
        if flags & 64 == 0 {
            return Err(-2);
        }
        let base = name.strip_prefix(b"/dev/shm/").ok_or(-13i64)?;
        if name.len() > 128 || base.is_empty() || base.contains(&b'/') {
            return Err(-22);
        }
        if self.used == FILES {
            return Err(-28);
        }
        let i = DIR + 1 + self.used;
        let f = &mut self.entries[self.used];
        if !DESKTOP {
            f.offset = self.charged;
            unsafe { ptr::write_bytes((HIGH + START + f.offset) as *mut u8, 0, EXTENT as usize) }
            self.charged += EXTENT;
        }
        f.name[..name.len()].copy_from_slice(name);
        f.len = name.len();
        self.used += 1;
        Ok(i)
    }
    pub(super) fn unlink(&mut self, i: usize) -> Result<u64> {
        if !file(i) {
            return Err(-13);
        }
        self.entries[i - DIR - 1].len = 0;
        Ok(0)
    }
    pub(super) fn extend(&mut self, i: usize, length: u64) -> Result<u64> {
        if length > EXTENT {
            return Err(-28);
        }
        if length < self.size(i) {
            return Err(-95);
        }
        // Allocate only whole pages on first extension. Never move a live
        // mapping or let a later file reuse a page through an unlinked alias.
        let entry = &mut self.entries[i - DIR - 1];
        if DESKTOP {
            let old = vm::up(entry.bytes)?;
            let new = vm::up(length)?;
            if new > old {
                let start = if old == 0 { self.charged } else { entry.offset };
                if start + old != self.charged || start + new > SIZE {
                    return Err(-28);
                }
                unsafe {
                    ptr::write_bytes(
                        (HIGH + START + self.charged) as *mut u8,
                        0,
                        (new - old) as usize,
                    )
                }
                self.charged = start + new;
                entry.offset = start;
                report("V5_EXTENT", (i - DIR) as u64, length, self.charged);
            }
        }
        entry.bytes = length;
        Ok(0)
    }
    pub(super) fn statfs(&self) -> [u8; 120] {
        let mut buf = [0u8; 120];
        let free = (FILES - self.used) as u64;
        let blocks = (SIZE - self.charged) / PAGE;
        for (p, n) in [
            (0, 0x01021994),
            (8, PAGE),
            (16, SIZE / PAGE),
            (24, blocks),
            (32, blocks),
            (40, FILES as u64),
            (48, free),
            (64, 119),
            (72, PAGE),
            (80, 0xe),
        ] {
            buf[p..p + 8].copy_from_slice(&n.to_le_bytes());
        }
        report("V5_SHM", SIZE, blocks * PAGE, self.used as u64);
        buf
    }
}
