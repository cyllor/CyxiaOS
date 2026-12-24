//! Private, non-executable tmpfs for the complete browser self-test.
//! Slots are stable for open handles, including after unlink/replace. The
//! storage is disjoint from the V5 image, shared buffers and user VM pools.
type Result<T> = core::result::Result<T, i64>;
pub(super) const BYTES: usize = 16 << 20;
pub(super) const FIRST: usize = 1_850_000;
const NODES: usize = 512;
const BLOCK: usize = 4096;
const BLOCKS: usize = 3584;
const PER_FILE: usize = 1024;
const MAX_BYTES: usize = BLOCK * PER_FILE;
pub(super) fn owns(idx: usize) -> bool {
    (FIRST..FIRST + NODES).contains(&idx)
}
pub(super) fn confined(path: &[u8]) -> bool {
    (path == b"/tmp" || path.starts_with(b"/tmp/"))
        && path.len() <= 288
        && path[1..]
            .split(|&b| b == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b".." && !part.contains(&0))
}
struct Node {
    path: [u8; 288],
    len: usize,
    size: usize,
    opened: usize,
    dir: bool,
    blocks: [u16; PER_FILE],
}
impl Node {
    fn path(&self) -> &[u8] {
        &self.path[..self.len]
    }
    fn set(&mut self, name: &[u8]) {
        self.path[..name.len()].copy_from_slice(name);
        self.len = name.len();
    }
}
pub(super) struct Store {
    nodes: [Node; NODES],
    used: [bool; BLOCKS],
    pages: [[u8; BLOCK]; BLOCKS],
}
const _: () = assert!(core::mem::size_of::<Store>() <= BYTES);
impl Store {
    // SAFETY: the caller owns a unique aligned region of at least BYTES
    // until drop. All fields have valid all-zero representations.
    pub(super) unsafe fn initialize<'a>(region: *mut u8) -> &'a mut Self {
        unsafe {
            region.write_bytes(0, BYTES);
        }
        let s = unsafe { &mut *region.cast::<Self>() };
        s.nodes[0].set(b"/tmp");
        s.nodes[0].dir = true;
        s
    }
    #[cfg(test)]
    pub(super) fn new_test() -> &'static mut Self {
        let memory = vec![0u64; BYTES / 8].into_boxed_slice();
        unsafe { Self::initialize(Box::leak(memory).as_mut_ptr().cast()) }
    }
    pub(super) fn size(&self, id: usize) -> usize {
        self.nodes[id - FIRST].size
    }
    pub(super) fn directory(&self, id: usize) -> bool {
        self.nodes[id - FIRST].dir
    }
    pub(super) fn find(&self, path: &[u8]) -> Result<usize> {
        if !confined(path) {
            return Err(-13);
        }
        self.nodes
            .iter()
            .position(|n| n.path() == path)
            .map(|i| FIRST + i)
            .ok_or(-2)
    }
    fn parent(&self, path: &[u8]) -> Result<()> {
        if !confined(path) || path == b"/tmp" {
            return Err(-13);
        }
        let last = path.iter().rposition(|&b| b == b'/').ok_or(-22i64)?;
        if !self.directory(self.find(&path[..last])?) {
            return Err(-20);
        }
        Ok(())
    }
    fn create(&mut self, path: &[u8], dir: bool) -> Result<usize> {
        if self.find(path).is_ok() {
            return Err(-17);
        }
        self.parent(path)?;
        let i = self
            .nodes
            .iter()
            .position(|n| n.len == 0 && n.opened == 0)
            .ok_or(-28i64)?;
        self.nodes[i].set(path);
        self.nodes[i].dir = dir;
        Ok(FIRST + i)
    }
    pub(super) fn mkdir(&mut self, path: &[u8]) -> Result<()> {
        self.create(path, true).map(|_| ())
    }
    pub(super) fn open(&mut self, path: &[u8], flags: u64) -> Result<usize> {
        if flags & 3 == 3
            || flags
                & !(3
                    | 64
                    | 128
                    | 256
                    | 512
                    | 1024
                    | 2048
                    | 4096
                    | 0x4000
                    | 0x8000
                    | 0x10000
                    | 0x20000
                    | 0x40000
                    | 0x80000
                    | 0x100000)
                != 0
        {
            return Err(-22);
        }
        if flags & 512 != 0 && flags & 3 == 0 {
            return Err(-13);
        }
        let id = match self.find(path) {
            Ok(_) if flags & 192 == 192 => return Err(-17),
            Ok(i) => i,
            Err(-2) if flags & 64 != 0 && flags & 0x4000 == 0 => self.create(path, false)?,
            Err(e) => return Err(e),
        };
        if self.directory(id) && flags & (3 | 64 | 512) != 0 {
            return Err(-21);
        }
        if !self.directory(id) && flags & 0x4000 != 0 {
            return Err(-20);
        }
        if flags & 512 != 0 {
            self.truncate(id, 0)?;
        }
        self.nodes[id - FIRST].opened += 1;
        Ok(id)
    }
    fn recycle(&mut self, id: usize) {
        let n = &mut self.nodes[id - FIRST];
        if n.len == 0 && n.opened == 0 {
            for b in &mut n.blocks {
                if *b != 0 {
                    self.used[*b as usize - 1] = false;
                    *b = 0;
                }
            }
            n.size = 0;
            n.dir = false;
        }
    }
    pub(super) fn close(&mut self, id: usize) {
        self.nodes[id - FIRST].opened -= 1;
        self.recycle(id);
    }
    pub(super) fn unlink(&mut self, path: &[u8], dir: bool) -> Result<()> {
        let i = self.find(path)?;
        if i == FIRST {
            return Err(-16);
        }
        if self.directory(i) != dir {
            return Err(if dir { -20 } else { -21 });
        }
        if dir
            && self.nodes.iter().any(|n| {
                n.path()
                    .strip_prefix(path)
                    .is_some_and(|s| s.starts_with(b"/"))
            })
        {
            return Err(-39);
        }
        self.nodes[i - FIRST].len = 0;
        self.recycle(i);
        Ok(())
    }
    pub(super) fn rename(&mut self, old: &[u8], new: &[u8], exclusive: bool) -> Result<()> {
        let i = self.find(old)?;
        if self.directory(i) {
            return Err(-95);
        }
        self.parent(new)?;
        if let Ok(dest) = self.find(new) {
            if exclusive {
                return Err(-17);
            }
            if i == dest {
                return Ok(());
            }
            self.unlink(new, false)?;
        }
        self.nodes[i - FIRST].set(new);
        Ok(())
    }
    pub(super) fn truncate(&mut self, id: usize, size: usize) -> Result<()> {
        if self.directory(id) {
            return Err(-21);
        }
        if size > MAX_BYTES {
            return Err(-27);
        }
        let n = &mut self.nodes[id - FIRST];
        if size < n.size {
            if size % BLOCK != 0 && n.blocks[size / BLOCK] != 0 {
                self.pages[n.blocks[size / BLOCK] as usize - 1][size % BLOCK..].fill(0);
            }
            for b in &mut n.blocks[size.div_ceil(BLOCK)..] {
                if *b != 0 {
                    self.used[*b as usize - 1] = false;
                    *b = 0;
                }
            }
        }
        n.size = size;
        Ok(())
    }
    pub(super) fn read(&self, id: usize, mut off: usize, buf: &mut [u8]) -> Result<usize> {
        let n = &self.nodes[id - FIRST];
        if n.opened == 0 {
            return Err(-9);
        }
        if n.dir {
            return Err(-21);
        }
        let count = buf.len().min(n.size.saturating_sub(off));
        let mut rest = &mut buf[..count];
        while !rest.is_empty() {
            let pos = off % BLOCK;
            let k = rest.len().min(BLOCK - pos);
            let b = n.blocks[off / BLOCK];
            if b == 0 {
                rest[..k].fill(0);
            } else {
                rest[..k].copy_from_slice(&self.pages[b as usize - 1][pos..pos + k]);
            }
            off += k;
            rest = &mut rest[k..];
        }
        Ok(count)
    }
    pub(super) fn write(&mut self, id: usize, mut off: usize, mut src: &[u8]) -> Result<()> {
        let n = &mut self.nodes[id - FIRST];
        if n.opened == 0 {
            return Err(-9);
        }
        if n.dir {
            return Err(-21);
        }
        if src.is_empty() {
            return Ok(());
        }
        let end = off
            .checked_add(src.len())
            .filter(|&x| x <= MAX_BYTES)
            .ok_or(-27i64)?;
        let needed = n.blocks[off / BLOCK..end.div_ceil(BLOCK)]
            .iter()
            .filter(|&&b| b == 0)
            .count();
        if needed > 0 && self.used.iter().filter(|&&u| !u).take(needed).count() < needed {
            return Err(-28);
        }
        while !src.is_empty() {
            let b = &mut n.blocks[off / BLOCK];
            if *b == 0 {
                let free = self.used.iter().position(|&v| !v).ok_or(-28i64)?;
                self.used[free] = true;
                self.pages[free].fill(0);
                *b = (free + 1) as u16;
            }
            let pos = off % BLOCK;
            let k = src.len().min(BLOCK - pos);
            self.pages[*b as usize - 1][pos..pos + k].copy_from_slice(&src[..k]);
            off += k;
            src = &src[k..];
        }
        n.size = n.size.max(end);
        Ok(())
    }
    pub(super) fn dirent(
        &self,
        id: usize,
        index: usize,
        buf: &mut [u8],
    ) -> Result<Option<(usize, usize)>> {
        if !self.directory(id) {
            return Err(-20);
        }
        let parent = self.nodes[id - FIRST].path();
        for (i, n) in self.nodes.iter().enumerate().skip(index) {
            let Some(tail) = n
                .path()
                .strip_prefix(parent)
                .and_then(|p| p.strip_prefix(b"/"))
            else {
                continue;
            };
            if tail.contains(&b'/') {
                continue;
            }
            let size = (20 + tail.len()).next_multiple_of(8);
            if size > buf.len() {
                return Err(-22);
            }
            buf[..size].fill(0);
            buf[..8].copy_from_slice(&((FIRST + i + 100) as u64).to_le_bytes());
            buf[8..16].copy_from_slice(&((i + 1) as u64).to_le_bytes());
            buf[16..18].copy_from_slice(&(size as u16).to_le_bytes());
            buf[18] = if n.dir { 4 } else { 8 };
            buf[19..19 + tail.len()].copy_from_slice(tail);
            return Ok(Some((i + 1, size)));
        }
        Ok(None)
    }
}
