//! Fixed extent RAM files for the browser. No executable mappings, remote
//! backing or descriptor export. Unlinked extents remain charged until stop,
//! so no live mapping can ever refer to a recycled object.
use super::*;
const FILES: usize = 4;
const EXTENT: u64 = 2 << 20;
pub(super) const SIZE: u64 = FILES as u64 * EXTENT;
pub(super) const START: u64 = ENTROPY - SIZE;
pub(super) const DIR: usize = 1_900_000;
#[derive(Clone, Copy)]
struct Entry {
    name: [u8; 128],
    len: usize,
    bytes: u64,
}
pub(super) struct Store {
    entries: [Entry; FILES],
    used: usize,
}
pub(super) fn file(i: usize) -> bool {
    (DIR + 1..=DIR + FILES).contains(&i)
}
pub(super) fn address(i: usize) -> u64 {
    assert!(file(i));
    START + EXTENT * (i - DIR - 1) as u64
}
impl Store {
    pub(super) const fn new() -> Self {
        Self {
            entries: [Entry {
                name: [0; 128],
                len: 0,
                bytes: 0,
            }; FILES],
            used: 0,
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
        unsafe { ptr::write_bytes((HIGH + address(i)) as *mut u8, 0, EXTENT as usize) }
        let f = &mut self.entries[self.used];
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
        self.entries[i - DIR - 1].bytes = length;
        Ok(0)
    }
    pub(super) fn statfs(&self) -> [u8; 120] {
        let mut buf = [0u8; 120];
        let free = (FILES - self.used) as u64;
        let blocks = free * EXTENT / PAGE;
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
