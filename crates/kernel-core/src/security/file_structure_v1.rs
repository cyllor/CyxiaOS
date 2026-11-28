//! Baseline-v1 and unified-v1 structural mount scans, V0.19.9 §9.2.1/9.5
//! and G1 D1.2.
//! Caller holds the actual serialized post-replay volume view, not raw
//! untrusted EL0 bytes. This scans every inode, every live directory entry,
//! and the entire allocation bitmap. A pass is not a writable mount:
//! ACL/system payloads and actual durable checkpoint must also be verified.
use super::{
    Error,
    epoch_redo_v0199::EpochBlockIo,
    file_media_unified_v1::{
        BUSINESS_INODES, RESERVED_INODE_START, SLOT_MIRROR_BLOCKS, UNIFIED_SYSTEM_OBJECTS,
        UnifiedSystemObject, catalog_candidate::CatalogRecord,
    },
    file_media_v0199::{
        BITMAP_START, BLOCK_COUNT, DATA_START, INODE_START, SuperblockV1, crc32c_zeroed,
    },
};
pub const BLOCK: usize = 4096;
pub const INODES: usize = 256;
pub const INODE_BYTES: usize = 256;
const MAX_EXTENTS: usize = 16;
const BITMAP_BYTES: usize = BLOCK_COUNT as usize / 8;
pub const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_DIR: u64 = 256 * 128;
fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    pub logical: u32,
    pub physical: u32,
    pub count: u32,
}
const EMPTY_EXTENT: Extent = Extent {
    logical: 0,
    physical: 0,
    count: 0,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inode {
    pub kind: u16,
    pub generation: u64,
    pub size: u64,
    pub durable_write_seq: u64,
    pub parent: u32,
    pub parent_generation: u64,
    pub extents: u16,
    pub runs: [Extent; MAX_EXTENTS],
}
const EMPTY: Inode = Inode {
    kind: 0,
    generation: 0,
    size: 0,
    durable_write_seq: 0,
    parent: 0,
    parent_generation: 0,
    extents: 0,
    runs: [EMPTY_EXTENT; MAX_EXTENTS],
};
impl Inode {
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != INODE_BYTES
            || u32at(b, 0) != 0x4359494e
            || u16at(b, 6) != 0
            || u16at(b, 34) != 0
            || b[240..252].iter().any(|&v| v != 0)
            || u32at(b, 252) != crc32c_zeroed(b, 252)?
        {
            return Err(Error::Invalid);
        }
        let kind = u16at(b, 4);
        let generation = u64at(b, 8);
        if kind == 0 {
            if b[16..252].iter().any(|&v| v != 0) {
                return Err(Error::Invalid);
            }
            return Ok(Inode {
                generation,
                ..EMPTY
            });
        }
        let size = u64at(b, 16);
        let n = u16at(b, 32);
        if !matches!(kind, 1 | 2)
            || generation == 0
            || size > MAX_FILE
            || kind == 2 && (size > MAX_DIR || !size.is_multiple_of(128))
            || usize::from(n) > MAX_EXTENTS
            || u32at(b, 36) >= INODES as u32
            || u64at(b, 40) == 0
        {
            return Err(Error::Invalid);
        }
        let mut runs = [EMPTY_EXTENT; MAX_EXTENTS];
        let mut covered = 0u32;
        for (i, run) in runs.iter_mut().enumerate() {
            let at = 48 + i * 12;
            let r = Extent {
                logical: u32at(b, at),
                physical: u32at(b, at + 4),
                count: u32at(b, at + 8),
            };
            if i >= usize::from(n) {
                if r != EMPTY_EXTENT {
                    return Err(Error::Invalid);
                }
                continue;
            }
            if r.logical != covered
                || r.count == 0
                || r.physical < DATA_START
                || r.physical
                    .checked_add(r.count)
                    .is_none_or(|v| v > BLOCK_COUNT)
            {
                return Err(Error::Invalid);
            }
            covered = covered.checked_add(r.count).ok_or(Error::Invalid)?;
            *run = r;
        }
        if u64::from(covered) != size.div_ceil(BLOCK as u64) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            kind,
            generation,
            size,
            durable_write_seq: u64at(b, 24),
            parent: u32at(b, 36),
            parent_generation: u64at(b, 40),
            extents: n,
            runs,
        })
    }
    pub fn physical(&self, logical: u32) -> Result<u32, Error> {
        for r in &self.runs[..usize::from(self.extents)] {
            if logical >= r.logical && logical - r.logical < r.count {
                return Ok(r.physical + logical - r.logical);
            }
        }
        Err(Error::Invalid)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemKind {
    BootEpoch,
    Receipts,
    Acl,
    Security,
}
impl SystemKind {
    fn blocks(self) -> u32 {
        match self {
            Self::BootEpoch | Self::Security => 1,
            Self::Receipts => 7,
            Self::Acl => 4,
        }
    }
}
/// Exact locations from independently authenticated boot catalog, never
/// guessed from old snapshot-v2 offsets or passed by ordinary FileCap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemObject {
    pub kind: SystemKind,
    pub inode: u16,
    pub generation: u64,
    pub first_block: u32,
}
#[derive(Clone, Copy)]
struct Name {
    len: u8,
    bytes: [u8; 63],
}
const EMPTY_NAME: Name = Name {
    len: 0,
    bytes: [0; 63],
};
pub struct Workspace {
    inodes: [Inode; INODES],
    history: [u8; BITMAP_BYTES],
    history_generations: [u64; BUSINESS_INODES as usize],
    owned: [u8; BITMAP_BYTES],
    references: [u8; INODES],
    names: [Name; INODES],
    block: [u8; BLOCK],
}
impl Workspace {
    pub const fn new() -> Self {
        Self {
            inodes: [EMPTY; INODES],
            history: [0; BITMAP_BYTES],
            history_generations: [0; BUSINESS_INODES as usize],
            owned: [0; BITMAP_BYTES],
            references: [0; INODES],
            names: [EMPTY_NAME; INODES],
            block: [0; BLOCK],
        }
    }

    pub(super) fn inodes(&self) -> &[Inode; INODES] {
        &self.inodes
    }

    pub(super) fn history_owns(&self, block: u32) -> bool {
        block < BLOCK_COUNT && self.history[(block / 8) as usize] & (1 << (block % 8)) != 0
    }

    pub(super) fn verify_allocation_bitmap(
        &self,
        io: &mut impl EpochBlockIo,
        page: &mut [u8; BLOCK],
    ) -> Result<(), Error> {
        for (i, (live, history)) in self
            .owned
            .chunks_exact(BLOCK)
            .zip(self.history.chunks_exact(BLOCK))
            .enumerate()
        {
            io.read(BITMAP_START + i as u32, page)?;
            if page
                .iter()
                .zip(live.iter().zip(history))
                .any(|(&disk, (&live, &history))| disk != (live | history))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
}
impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}
const _: () = assert!(core::mem::size_of::<Workspace>() <= 128 * 1024);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructureEvidence {
    pub live_inodes: u16,
    pub data_blocks: u32,
    pub directory_entries: u32,
}
fn mark(bits: &mut [u8; BITMAP_BYTES], block: u32) -> Result<(), Error> {
    if block >= BLOCK_COUNT {
        return Err(Error::Invalid);
    }
    let at = (block / 8) as usize;
    let bit = 1u8 << (block % 8);
    if bits[at] & bit != 0 {
        return Err(Error::Conflict);
    }
    bits[at] |= bit;
    Ok(())
}
struct SystemExtent {
    inode: u16,
    generation: u64,
    run: Extent,
}
impl SystemExtent {
    fn new(inode: u16, generation: u64, first_block: u32, blocks: u32) -> Self {
        Self {
            inode,
            generation,
            run: Extent {
                logical: 0,
                physical: first_block,
                count: blocks,
            },
        }
    }
}
fn is_system(id: usize, system: &[SystemExtent]) -> bool {
    system.iter().any(|v| usize::from(v.inode) == id)
}
pub(super) fn validate_system_layout(system: &[SystemObject; 4]) -> Result<(), Error> {
    for (i, s) in system.iter().enumerate() {
        if s.inode == 0
            || usize::from(s.inode) >= INODES
            || s.generation == 0
            || s.first_block < DATA_START
            || s.first_block
                .checked_add(s.kind.blocks())
                .is_none_or(|end| end > BLOCK_COUNT)
            || system[..i]
                .iter()
                .any(|old| old.inode == s.inode || old.kind == s.kind)
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
/// Read from the actual committed/replayed owner view under its mount
/// exclusion. Callback for system contents must validate current schema,
/// identity, generations and ACL against the entire scanned inode table.
/// This returns read-only structural evidence, never a production boot grant.
pub fn scan(
    sb: SuperblockV1,
    system: &[SystemObject; 4],
    w: &mut Workspace,
    read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    verify_system: impl FnOnce(SuperblockV1, &[SystemObject; 4], &[Inode; INODES]) -> Result<(), Error>,
) -> Result<StructureEvidence, Error> {
    let evidence = scan_baseline(sb, system, w, read)?;
    verify_system(sb, system, w.inodes())?;
    Ok(evidence)
}
pub(super) fn scan_baseline(
    sb: SuperblockV1,
    system: &[SystemObject; 4],
    w: &mut Workspace,
    read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
) -> Result<StructureEvidence, Error> {
    validate_system_layout(system)?;
    let extents =
        system.map(|s| SystemExtent::new(s.inode, s.generation, s.first_block, s.kind.blocks()));
    scan_homes(sb, &extents, INODES, w, read, None, None).map(|(live, _, _)| live)
}
/// Scan the committed homes with the validated unified manifest map.
pub(super) fn scan_unified(
    sb: SuperblockV1,
    system: &[UnifiedSystemObject; UNIFIED_SYSTEM_OBJECTS],
    w: &mut Workspace,
    read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
) -> Result<StructureEvidence, Error> {
    scan_unified_history(sb, system, w, read, None).map(|(live, _)| live)
}

/// The allocation bitmap contains the union of the live and retained slot
/// roots. Every root has its own inode tree. Aliases within a tree and across
/// the system boundary are rejected, while CoW sharing across roots is legal.
pub(super) fn scan_unified_history(
    sb: SuperblockV1,
    system: &[UnifiedSystemObject; UNIFIED_SYSTEM_OBJECTS],
    w: &mut Workspace,
    read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    catalog: Option<&CatalogRecord>,
) -> Result<(StructureEvidence, u32), Error> {
    let extents =
        system.map(|s| SystemExtent::new(s.inode, s.generation, s.first_block, s.kind.blocks()));
    scan_homes(
        sb,
        &extents,
        usize::from(RESERVED_INODE_START),
        w,
        read,
        catalog,
        None,
    )
    .map(|(live, history, _)| (live, history))
}

/// Recompute allocations after excluding the retiring root. The caller must
/// have validated the same frozen view including that root and fenced pins.
pub(super) fn scan_gc_reclaim(
    sb: SuperblockV1,
    system: &[UnifiedSystemObject; UNIFIED_SYSTEM_OBJECTS],
    w: &mut Workspace,
    read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    roots: &CatalogRecord,
    bitmap_after: &mut [[u8; BLOCK]; 4],
) -> Result<u32, Error> {
    let extents =
        system.map(|s| SystemExtent::new(s.inode, s.generation, s.first_block, s.kind.blocks()));
    scan_homes(
        sb,
        &extents,
        usize::from(RESERVED_INODE_START),
        w,
        read,
        Some(roots),
        Some(bitmap_after),
    )
    .map(|(_, _, released)| released)
}

fn scan_homes(
    sb: SuperblockV1,
    system: &[SystemExtent],
    reserved_start: usize,
    w: &mut Workspace,
    mut read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    catalog: Option<&CatalogRecord>,
    mut bitmap_after: Option<&mut [[u8; BLOCK]; 4]>,
) -> Result<(StructureEvidence, u32, u32), Error> {
    if sb.fs_uuid == [0; 16] || sb.generation == 0 || sb.log_epoch == 0 {
        return Err(Error::Invalid);
    }
    w.history.fill(0);
    w.history_generations.fill(0);
    if let Some(catalog) = catalog {
        for (binding, _) in catalog.entries.iter().filter_map(|entry| entry.binding()) {
            let block = binding.identity.descriptor_block()?;
            w.owned.fill(0);
            // Mark exact protected extents before reading the historical root.
            // Attempting to share one with a business inode fails as an alias.
            for s in system {
                for b in s.run.physical..s.run.physical + s.run.count {
                    mark(&mut w.owned, b)?;
                }
            }
            w.inodes.fill(EMPTY);
            read_inode_pages(block + 1, SLOT_MIRROR_BLOCKS, INODES, w, &mut read)?;
            check_root(w.inodes[0])?;
            scan_directories(&[], w, &mut read)?;
            for (prior, inode) in w.history_generations.iter_mut().zip(&w.inodes) {
                *prior = (*prior).max(inode.generation);
            }
            for (history, &owned) in w.history.iter_mut().zip(&w.owned) {
                *history |= owned;
            }
        }
    }
    w.owned.fill(0);
    for block in 0..DATA_START {
        mark(&mut w.owned, block)?;
    }
    let (live, data) = read_inode_pages(INODE_START, 16, reserved_start, w, &mut read)?;
    check_root(w.inodes[0])?;
    if w.history_generations
        .iter()
        .zip(&w.inodes)
        .any(|(&prior, live)| prior > live.generation)
    {
        return Err(Error::Conflict);
    }
    for s in system {
        let inode = w.inodes[usize::from(s.inode)];
        if inode.kind != 1
            || inode.generation != s.generation
            || inode.size != u64::from(s.run.count) * BLOCK as u64
            || inode.extents != 1
            || inode.runs[0] != s.run
        {
            return Err(Error::Conflict);
        }
    }
    let mut historical_only = 0;
    let mut released = 0;
    for i in 0..4 {
        read(BITMAP_START + i, &mut w.block)?;
        let range = i as usize * BLOCK..(i as usize + 1) * BLOCK;
        for (offset, ((&disk, &live), &history)) in w
            .block
            .iter()
            .zip(&w.owned[range.clone()])
            .zip(&w.history[range])
            .enumerate()
        {
            let roots = live | history;
            if let Some(after) = bitmap_after.as_deref_mut() {
                if roots & !disk != 0 {
                    return Err(Error::Conflict);
                }
                after[i as usize][offset] = roots;
                released += (disk & !roots).count_ones();
            } else if disk != roots {
                return Err(Error::Conflict);
            }
            historical_only += (history & !live).count_ones();
        }
    }

    Ok((
        StructureEvidence {
            live_inodes: live,
            data_blocks: data,
            directory_entries: scan_directories(system, w, &mut read)?,
        },
        historical_only,
        released,
    ))
}

fn check_root(root: Inode) -> Result<(), Error> {
    if root.kind == 2 && root.generation == 1 && root.parent == 0 && root.parent_generation == 1 {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

fn read_inode_pages(
    first: u32,
    pages: u32,
    reserved_start: usize,
    w: &mut Workspace,
    mut read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
) -> Result<(u16, u32), Error> {
    let mut live = 0u16;
    let mut data = 0u32;
    for page in 0..pages {
        read(first + page, &mut w.block)?;
        for (i, row) in w.block.chunks_exact(INODE_BYTES).enumerate() {
            let id = page as usize * (BLOCK / INODE_BYTES) + i;
            let inode = Inode::decode(row)?;
            if id >= reserved_start && inode != EMPTY {
                return Err(Error::Conflict);
            }
            w.inodes[id] = inode;
            if inode.kind != 0 {
                live += 1;
                for r in &inode.runs[..usize::from(inode.extents)] {
                    for b in r.physical..r.physical + r.count {
                        mark(&mut w.owned, b)?;
                    }
                    data = data.checked_add(r.count).ok_or(Error::Invalid)?;
                }
            }
        }
    }
    Ok((live, data))
}

fn scan_directories(
    system: &[SystemExtent],
    w: &mut Workspace,
    mut read: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
) -> Result<u32, Error> {
    w.references.fill(0);
    let mut entries = 0u32;
    for dir in 0..INODES {
        let inode = w.inodes[dir];
        if inode.kind != 2 {
            continue;
        }
        let mut names = 0usize;
        let slots = (inode.size / 128) as usize;
        for logical in 0..(slots.div_ceil(32)) {
            read(inode.physical(logical as u32)?, &mut w.block)?;
            for i in 0..(slots - logical * 32).min(32) {
                let b = &w.block[i * 128..(i + 1) * 128];
                if u32at(b, 124) != crc32c_zeroed(b, 124)? || u16at(b, 6) != 0 {
                    return Err(Error::Invalid);
                }
                let id = u32at(b, 0);
                if id == u32::MAX {
                    if b[4..124].iter().any(|&v| v != 0) {
                        return Err(Error::Invalid);
                    }
                    continue;
                }
                let id = id as usize;
                let len = usize::from(u16at(b, 4));
                if id == 0
                    || id >= INODES
                    || is_system(id, system)
                    || len == 0
                    || len > 63
                    || b[16 + len..124].iter().any(|&v| v != 0)
                {
                    return Err(Error::Invalid);
                }
                let name = &b[16..16 + len];
                if core::str::from_utf8(name).is_err()
                    || name == b"."
                    || name == b".."
                    || name.iter().any(|&v| v == 0 || v == b'/')
                {
                    return Err(Error::Invalid);
                }
                if w.names[..names]
                    .iter()
                    .any(|v| usize::from(v.len) == len && &v.bytes[..len] == name)
                {
                    return Err(Error::Conflict);
                }
                let child = w.inodes[id];
                if child.kind == 0
                    || child.generation != u64at(b, 8)
                    || child.parent != dir as u32
                    || child.parent_generation != inode.generation
                    || w.references[id] != 0
                {
                    return Err(Error::Conflict);
                }
                w.references[id] = 1;
                let mut n = EMPTY_NAME;
                n.len = len as u8;
                n.bytes[..len].copy_from_slice(name);
                w.names[names] = n;
                names += 1;
                entries += 1;
            }
        }
    }
    // 0 = unseen, 1 = current parent walk, 2 = verified path to root.
    // The marks are local to this complete scan, never retained across a
    // mount, a read failure or a changed inode table.
    const VISITING: u8 = 1;
    const ROOTED: u8 = 2;
    let mut reach = [0u8; INODES];
    reach[0] = ROOTED;
    for id in 1..INODES {
        if w.inodes[id].kind == 0 || is_system(id, system) {
            if w.references[id] != 0 {
                return Err(Error::Conflict);
            }
            continue;
        }
        if w.references[id] != 1 {
            return Err(Error::Conflict);
        }
        // Validate each parent edge once; encountering a visiting node
        // proves a disconnected cycle. Even already-rooted inodes still
        // pass the independent reference-count check above.
        let mut cur = id;
        while reach[cur] != ROOTED {
            if reach[cur] == VISITING {
                return Err(Error::Conflict);
            }
            reach[cur] = VISITING;
            let child = w.inodes[cur];
            let parent = child.parent as usize;
            if parent >= INODES
                || is_system(parent, system)
                || w.inodes[parent].kind != 2
                || w.inodes[parent].generation != child.parent_generation
            {
                return Err(Error::Conflict);
            }
            cur = parent;
        }
        // A verified, acyclic path is immutable under the caller's mount
        // exclusion. Mark the newly visited portion without recursion.
        cur = id;
        while reach[cur] == VISITING {
            reach[cur] = ROOTED;
            cur = w.inodes[cur].parent as usize;
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(b: &mut [u8], i: usize, v: u16) {
        b[i..i + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], i: usize, v: u32) {
        b[i..i + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], i: usize, v: u64) {
        b[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn seal(b: &mut [u8], at: usize) {
        let crc = crc32c_zeroed(b, at).unwrap();
        put32(b, at, crc);
    }
    fn inode(b: &mut [u8], kind: u16, generation: u64, size: u64, physical: u32, blocks: u32) {
        b.fill(0);
        put32(b, 0, 0x4359494e);
        put16(b, 4, kind);
        put64(b, 8, generation);
        if kind != 0 {
            put64(b, 16, size);
            put64(b, 40, 1);
            if blocks != 0 {
                put16(b, 32, 1);
                put32(b, 52, physical);
                put32(b, 56, blocks);
            }
        }
        seal(b, 252);
    }
    fn sys() -> [SystemObject; 4] {
        [
            SystemObject {
                kind: SystemKind::BootEpoch,
                inode: 2,
                generation: 1,
                first_block: DATA_START + 2,
            },
            SystemObject {
                kind: SystemKind::Receipts,
                inode: 3,
                generation: 1,
                first_block: DATA_START + 3,
            },
            SystemObject {
                kind: SystemKind::Acl,
                inode: 4,
                generation: 1,
                first_block: DATA_START + 10,
            },
            SystemObject {
                kind: SystemKind::Security,
                inode: 5,
                generation: 1,
                first_block: DATA_START + 14,
            },
        ]
    }
    fn fixture(block: u32, out: &mut [u8; BLOCK], fault: u8) -> Result<(), Error> {
        out.fill(0);
        if (BITMAP_START..INODE_START).contains(&block) {
            let base = (block - BITMAP_START) * BLOCK as u32 * 8;
            for b in base..base + BLOCK as u32 * 8 {
                if b < DATA_START + 15 && !(fault == 1 && b == DATA_START + 1) {
                    let i = b - base;
                    out[(i / 8) as usize] |= 1 << (i % 8);
                }
            }
        } else if (INODE_START..DATA_START).contains(&block) {
            for (i, slot) in out.chunks_exact_mut(256).enumerate() {
                let id = (block - INODE_START) * 16 + i as u32;
                match id {
                    0 => inode(slot, 2, 1, 128, DATA_START, 1),
                    1 => inode(
                        slot,
                        1,
                        1,
                        1,
                        if fault == 2 {
                            DATA_START
                        } else {
                            DATA_START + 1
                        },
                        1,
                    ),
                    2..=5 => {
                        let s = sys()[(id - 2) as usize];
                        inode(
                            slot,
                            1,
                            1,
                            u64::from(s.kind.blocks()) * 4096,
                            s.first_block,
                            s.kind.blocks(),
                        );
                    }
                    _ => inode(slot, 0, 0, 0, 0, 0),
                }
            }
        } else if block == DATA_START {
            let b = &mut out[..128];
            if fault == 3 {
                put32(b, 0, u32::MAX);
            } else {
                put32(b, 0, if fault == 4 { 2 } else { 1 });
                put16(b, 4, 1);
                put64(b, 8, 1);
                b[16] = if fault == 5 { 0xc0 } else { b'x' };
            }
            seal(b, 124);
        }
        Ok(())
    }
    fn chain_fixture(block: u32, out: &mut [u8; BLOCK], cycle: bool) -> Result<(), Error> {
        fixture(block, out, 0)?;
        if (BITMAP_START..INODE_START).contains(&block) {
            let base = (block - BITMAP_START) * BLOCK as u32 * 8;
            for b in DATA_START + 15..DATA_START + 265 {
                if (base..base + BLOCK as u32 * 8).contains(&b) {
                    let i = b - base;
                    out[(i / 8) as usize] |= 1 << (i % 8);
                }
            }
        } else if (INODE_START..DATA_START).contains(&block) {
            for (i, slot) in out.chunks_exact_mut(INODE_BYTES).enumerate() {
                let id = (block - INODE_START) * 16 + i as u32;
                if id == 1 && !cycle {
                    put32(slot, 36, 6);
                    seal(slot, 252);
                } else if id >= 6 {
                    inode(slot, 2, 1, 128, DATA_START + 15 + id - 6, 1);
                    let parent = if id == 255 {
                        if cycle { 6 } else { 0 }
                    } else {
                        id + 1
                    };
                    put32(slot, 36, parent);
                    seal(slot, 252);
                }
            }
        } else if block == DATA_START && !cycle {
            put32(&mut out[..128], 0, 255);
            seal(&mut out[..128], 124);
        } else if (DATA_START + 15..DATA_START + 265).contains(&block) {
            let id = block - (DATA_START + 15) + 6;
            let child = if id == 6 {
                if cycle { 255 } else { 1 }
            } else {
                id - 1
            };
            let b = &mut out[..128];
            put32(b, 0, child);
            put16(b, 4, 1);
            put64(b, 8, 1);
            b[16] = b'x';
            seal(b, 124);
        }
        Ok(())
    }

    #[test]
    fn deep_parent_chain_and_disconnected_cycle_are_distinguished() {
        let mut w = Workspace::new();
        let sb = SuperblockV1 {
            fs_uuid: [1; 16],
            generation: 1,
            checkpoint_lsn: 0,
            log_epoch: 1,
        };
        for cycle in [false, true, false] {
            let result = scan(
                sb,
                &sys(),
                &mut w,
                |block, out| chain_fixture(block, out, cycle),
                |_, _, _| {
                    assert!(!cycle);
                    Ok(())
                },
            );
            if cycle {
                assert_eq!(result, Err(Error::Conflict));
            } else {
                assert_eq!(
                    result,
                    Ok(StructureEvidence {
                        live_inodes: 256,
                        data_blocks: 265,
                        directory_entries: 251,
                    })
                );
            }
        }
    }

    #[test]
    fn all_256_inodes_bitmap_and_reachable_directory_entries_are_checked() {
        let mut w = Workspace::new();
        let sb = SuperblockV1 {
            fs_uuid: [1; 16],
            generation: 1,
            checkpoint_lsn: 0,
            log_epoch: 1,
        };
        let evidence = scan(
            sb,
            &sys(),
            &mut w,
            |block, out| fixture(block, out, 0),
            |_, _, table| {
                assert_eq!(table[1].size, 1);
                assert_eq!(table[5].kind, 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            evidence,
            StructureEvidence {
                live_inodes: 6,
                data_blocks: 15,
                directory_entries: 1
            }
        );
        for fault in 1..=5 {
            assert!(
                scan(
                    sb,
                    &sys(),
                    &mut w,
                    |block, out| fixture(block, out, fault),
                    |_, _, _| panic!("corrupt structural view cannot reach system admission")
                )
                .is_err()
            );
        }
        assert_eq!(
            scan(
                sb,
                &sys(),
                &mut w,
                |block, out| fixture(block, out, 0),
                |_, _, _| Err(Error::Unauthorized)
            ),
            Err(Error::Unauthorized)
        );
    }
}
