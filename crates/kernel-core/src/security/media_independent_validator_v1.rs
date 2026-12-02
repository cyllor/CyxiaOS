//! D7 / F15:56 independent read-only whole-image validator for the unified v1
//! snapshot medium (strategy A, eight system objects).
//!
//! Authority and byte tables:
//! - F15:56 — "文件格式须由独立只读校验器检查黄金镜像，并在新块分配、扩展、
//!   目录修改、unlink、检查点的每个写入及 FLUSH 边界注入丢失或撕裂。位图、
//!   inode、目录与 extent 必须一致，无重复分配、悬空引用或未清零泄露".
//! - F05 §9.2 / §9.2.1 — superblock, 256-byte inode, 128-byte directory slot,
//!   extent and allocation-bitmap byte layouts; §9.5 — full structural scan
//!   (unique live ownership, parent chains terminating at the root without
//!   cycles, reserved 232..255 empty, bitmap == live | history | system).
//! - F06 §9.8.1 — strategy A fixed eight-object map (4 baseline + 4 new),
//!   frozen block counts (13 + 138 = 151), fixed first blocks for the four new
//!   objects, manifest-supplied baseline positions, and the 40-byte new-object
//!   envelope (magic / version=1 / header_len=40 / fs_uuid / generation /
//!   crc32c / reserved=0).
//!
//! INDEPENDENCE DECLARATION. Every validation rule below is RE-IMPLEMENTED
//! here directly from the design byte tables. This module NEVER calls the
//! production validators:
//!   * `file_mount_v1::validate` / `validate_unified` / `validate_unified_resident`
//!     / `validate_signed`,
//!   * `file_structure_v1::scan` / `scan_baseline` / `scan_unified` /
//!     `scan_unified_history` / `scan_gc_reclaim`,
//!   * `file_media_v0199::verify_state_redo_v1` / `probe_snapshot_media_pair` /
//!     `preflight_baseline_checkpoint` / `SuperblockV1::decode`,
//!   * `file_media_unified_v1::validate_unified_system_map` /
//!     `unified_superblock_pair` / `decode_object_envelope`,
//!   * `snapshot_catalog_candidate::verify_catalog` / `CatalogRecord::decode`,
//!     `snapshot_slot_candidate::verify_slot` / `SlotDescriptor::decode`.
//! It only reuses PURE constants / geometry (block counts, offsets, the
//! `UnifiedSystemKind` const geometry methods) and re-implements its own
//! byte readers and a bitwise CRC32C. The production validators are invoked
//! ONLY inside `#[cfg(test)]` to cross-check verdicts. Production
//! FORMATTERS / codecs are used ONLY inside `#[cfg(test)]` to build images.
//!
//! Error type. This is a validator REPORT, not the ledger `Error`, so the
//! module defines its own bounded [`ValidationError`] (the T4/T6 contract
//! expects `validate_image(&[u8]) -> Result<ImageReport, ValidationError>`).
//!
//! Scope and documented divergences from the production mount path:
//! - Superblock pair: the golden-image contract freezes two BYTE-IDENTICAL
//!   adjacent superblocks (fresh format / stable checkpoint, F05 §9.5
//!   "新镜像两份初值完全相同"). The production mount additionally tolerates an
//!   adjacent-generation alternating checkpoint pair; that recovery tolerance
//!   is out of scope for the golden-image freeze and is rejected here as
//!   [`ValidationError::SuperblockPair`].
//! - Zero tail: every data-area block outside the live | history closure must
//!   be all zero (F15 "未清零泄露"). The production `validate_unified` does NOT
//!   scan unallocated block content, so this is an INDEPENDENT-ONLY guarantee.
//! - Redo region: blocks 2..4098 must be wholly zero or a structurally valid
//!   record chain (F05 §9.4). A freshly formatted golden image has an ALL-ZERO
//!   redo region (the formatter zeroes 2..4098 under its own FLUSH). The
//!   production mount separates redo preflight from `validate_unified`, so this
//!   is also an INDEPENDENT-ONLY structural guarantee. Full BEGIN/REDO/COMMIT
//!   transaction semantics need external stable records and are NOT checked
//!   here; only per-record structure, CRC, padding, epoch bound and the
//!   kind-2 opaque-block "later header" ambiguity are re-implemented.
//! - New-object payloads: catalog and slot bindings establish retained history.
//!   Request records are checked against their physical partition, high-water
//!   marks and checkpoint. Protection flags must match their proof digests.
//!   The resident mount also validates operation-specific effects and durable
//!   reopen evidence before authorizing writes.
//!   Envelope generation must equal the owning system inode generation (the
//!   frozen golden-image invariant); the resident mount's separate
//!   slot_store_generation context binding is out of scope.
//! - Baseline object payloads (BootEpoch / Receipts / Acl / Security) keep
//!   their own frozen codecs; this structural pass checks their inode / extent
//!   / map geometry and bitmap ownership, not their internal store fields.
//!
//! No heap allocation is required for the validation pass: it streams over the
//! borrowed 512 MiB slice using fixed-size tracking arrays (256 inodes, three
//! 131072-bit closure bitmaps, bounded reference / reach / name-slot tables).

use super::file_media_unified_v1::{
    BUSINESS_INODES, ENVELOPE_BYTES, ENVELOPE_VERSION, PERIODIC_SLOTS, RESERVED_INODE_START,
    SLOT_MIRROR_BLOCKS, SNAP_SLOT_MAGIC, SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_PROTECTION_BLOCK,
    SNAPSHOT_SLOT_START, SNAPSHOT_SLOTS, SNAPSHOT_STRIDE, SNAPSHOT_SYSTEM_BLOCKS,
    UNIFIED_SYSTEM_BLOCKS, UNIFIED_SYSTEM_OBJECTS, UnifiedSystemKind,
};
use super::file_media_v0199::{
    BITMAP_START, BLOCK_COUNT, DATA_START, INODE_START, SUPER_BYTES, SUPER_MAGIC, SUPER_VERSION,
};
use super::file_structure_v1::{BLOCK, INODE_BYTES, INODES, MAX_FILE};
use sha2::{Digest, Sha256};

mod request_store;

/// Exact unified v1 image size: 131072 x 4096 = 512 MiB.
pub const IMAGE_BYTES: usize = BLOCK_COUNT as usize * BLOCK;
const BITMAP_BYTES: usize = BLOCK_COUNT as usize / 8;
const MAX_EXTENTS: usize = 16;
const MAX_DIR: u64 = 256 * 128;
const DIR_SLOT_BYTES: usize = 128;
const INODE_MAGIC: u32 = 0x4359_494e;
const REDO_MAGIC: u32 = 0x4359_4c47;
// Catalog / slot-descriptor payload byte tables (F06 §9.8.1, D7 candidate
// layouts). Re-declared here so the parse never calls the production codecs.
const CATALOG_PAYLOAD_MAGIC: u32 = 0x4359_4344;
const CATALOG_PAYLOAD_VERSION: u16 = 1;
const CATALOG_HEADER_BYTES: usize = 24;
const CATALOG_ENTRY_BYTES: usize = 96;
const SLOT_DESC_MAGIC: u32 = 0x4359_5352;
const SLOT_DESC_VERSION: u16 = 3;
const SLOT_DESC_HEADER: u16 = 128;
const SLOT_DESC_CRC: usize = 120;

const _: () = assert!(IMAGE_BYTES == 536_870_912);
const _: () = assert!(BITMAP_BYTES == 16_384);

/// Counts derived from the actual scan, never from an external manifest.
///
/// * `blocks` — verified total block count (131072).
/// * `system_objects` — verified unified system object count (8).
/// * `live_blocks` — popcount of the LIVE closure: the metadata region
///   `[0, DATA_START)` plus every live inode extent (including the eight
///   system objects). Each physical block is counted once.
/// * `history_blocks` — popcount of history-only blocks (`history & !live`),
///   i.e. blocks retained solely by verified historical snapshot roots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageReport {
    pub blocks: u32,
    pub system_objects: u8,
    pub live_blocks: u32,
    pub history_blocks: u32,
}

/// Bounded validator report classes (one per frozen rule family).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationError {
    /// Image is not exactly 512 MiB.
    Size,
    /// A superblock fails magic / version / geometry / CRC / identity rules.
    Superblock,
    /// The two adjacent superblocks are not byte-identical.
    SuperblockPair,
    /// Disk allocation bitmap != live | history closure.
    Bitmap,
    /// Inode magic / CRC / kind / generation / size / parent field violation,
    /// root rule violation, or historical-generation rollback.
    Inode,
    /// Extent logical-contiguity / bounds violation, or duplicate physical
    /// allocation (live alias / historical alias against a system block).
    Extent,
    /// Directory slot CRC / name UTF-8 / uniqueness / child generation /
    /// parent-chain / unique-reference violation.
    Directory,
    /// Eight-object map geometry violation (frozen counts, fixed first blocks,
    /// disjointness, totals) or catalog / slot-descriptor binding violation.
    SystemMap,
    /// New-object envelope magic / version / header_len / uuid / generation /
    /// reserved / CRC violation.
    Envelope,
    /// A snapshot request store or protection payload is inconsistent.
    SnapshotPayload,
    /// Reserved inode 232..255 is not the empty format (generation 0).
    Reserved,
    /// A data-area block outside the closure is not all zero.
    Tail,
    /// Redo region 2..4098 is neither wholly zero nor a valid record chain.
    Redo,
}

// ---------------------------------------------------------------------------
// Independent pure byte readers and bitwise CRC32C (Castagnoli).
// ---------------------------------------------------------------------------

fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}

/// Reflected CRC32C with the 4 bytes at `zero_at` treated as zero (the stored
/// CRC field). Pass `zero_at == bytes.len()` for a plain payload CRC. Golden
/// vector: ASCII "123456789" -> 0xE3069283 (F05 §9.2).
fn crc32c(bytes: &[u8], zero_at: usize) -> u32 {
    let mut crc = u32::MAX;
    for (i, &byte) in bytes.iter().enumerate() {
        let v = if i >= zero_at && i < zero_at + 4 {
            0
        } else {
            byte
        };
        crc ^= u32::from(v);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
fn crc32c_plain(bytes: &[u8]) -> u32 {
    crc32c(bytes, bytes.len())
}

/// Borrow one 4 KiB block directly from the image slice (no copy).
fn block(image: &[u8], b: u32) -> &[u8] {
    let at = b as usize * BLOCK;
    &image[at..at + BLOCK]
}
fn inode_row(image: &[u8], id: usize) -> &[u8] {
    let page = INODE_START + (id / (BLOCK / INODE_BYTES)) as u32;
    let at = page as usize * BLOCK + (id % (BLOCK / INODE_BYTES)) * INODE_BYTES;
    &image[at..at + INODE_BYTES]
}

// ---------------------------------------------------------------------------
// Independent superblock / inode / extent decoders.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Super {
    fs_uuid: [u8; 16],
    log_epoch: u64,
    checkpoint_lsn: u64,
}

fn decode_super(b: &[u8]) -> Result<Super, ValidationError> {
    if u32at(b, 0) != SUPER_MAGIC
        || u16at(b, 4) != SUPER_VERSION
        || u16at(b, 6) != 80
        || u32at(b, 8) != BLOCK as u32
        || u32at(b, 12) != BLOCK_COUNT
        || u32at(b, 56) != BITMAP_START
        || u32at(b, 60) != INODE_START
        || u32at(b, 64) != DATA_START
        || u32at(b, 68) != INODES as u32
        || u32at(b, 72) != 0
        || b[80..].iter().any(|&v| v != 0)
        || u32at(b, 76) != crc32c(b, 76)
    {
        return Err(ValidationError::Superblock);
    }
    let fs_uuid: [u8; 16] = b[16..32].try_into().unwrap();
    let generation = u64at(b, 32);
    let log_epoch = u64at(b, 48);
    if fs_uuid == [0; 16] || generation == 0 || log_epoch == 0 {
        return Err(ValidationError::Superblock);
    }
    Ok(Super {
        fs_uuid,
        log_epoch,
        checkpoint_lsn: u64at(b, 40),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Extent {
    logical: u32,
    physical: u32,
    count: u32,
}
const EMPTY_EXTENT: Extent = Extent {
    logical: 0,
    physical: 0,
    count: 0,
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct InodeView {
    kind: u16,
    generation: u64,
    size: u64,
    parent: u32,
    parent_generation: u64,
    extents: u16,
    runs: [Extent; MAX_EXTENTS],
}
const EMPTY_INODE: InodeView = InodeView {
    kind: 0,
    generation: 0,
    size: 0,
    parent: 0,
    parent_generation: 0,
    extents: 0,
    runs: [EMPTY_EXTENT; MAX_EXTENTS],
};

impl InodeView {
    fn physical(&self, logical: u32) -> Result<u32, ValidationError> {
        for r in &self.runs[..usize::from(self.extents)] {
            if logical >= r.logical && logical - r.logical < r.count {
                return Ok(r.physical + (logical - r.logical));
            }
        }
        Err(ValidationError::Extent)
    }
}

fn decode_inode(b: &[u8]) -> Result<InodeView, ValidationError> {
    if u32at(b, 0) != INODE_MAGIC
        || u16at(b, 6) != 0
        || u16at(b, 34) != 0
        || b[240..252].iter().any(|&v| v != 0)
        || u32at(b, 252) != crc32c(b, 252)
    {
        return Err(ValidationError::Inode);
    }
    let kind = u16at(b, 4);
    let generation = u64at(b, 8);
    if kind == 0 {
        if b[16..252].iter().any(|&v| v != 0) {
            return Err(ValidationError::Inode);
        }
        return Ok(InodeView {
            generation,
            ..EMPTY_INODE
        });
    }
    let size = u64at(b, 16);
    let n = u16at(b, 32);
    if !matches!(kind, 1 | 2)
        || generation == 0
        || size > MAX_FILE
        || (kind == 2 && (size > MAX_DIR || size % 128 != 0))
        || usize::from(n) > MAX_EXTENTS
        || u32at(b, 36) >= INODES as u32
        || u64at(b, 40) == 0
    {
        return Err(ValidationError::Inode);
    }
    let mut runs = [EMPTY_EXTENT; MAX_EXTENTS];
    let mut covered = 0u32;
    for i in 0..MAX_EXTENTS {
        let at = 48 + i * 12;
        let r = Extent {
            logical: u32at(b, at),
            physical: u32at(b, at + 4),
            count: u32at(b, at + 8),
        };
        if i >= usize::from(n) {
            if r != EMPTY_EXTENT {
                return Err(ValidationError::Extent);
            }
            continue;
        }
        if r.logical != covered
            || r.count == 0
            || r.physical < DATA_START
            || r.physical
                .checked_add(r.count)
                .map_or(true, |v| v > BLOCK_COUNT)
        {
            return Err(ValidationError::Extent);
        }
        covered = covered
            .checked_add(r.count)
            .ok_or(ValidationError::Extent)?;
        runs[i] = r;
    }
    if u64::from(covered) != size.div_ceil(BLOCK as u64) {
        return Err(ValidationError::Extent);
    }
    Ok(InodeView {
        kind,
        generation,
        size,
        parent: u32at(b, 36),
        parent_generation: u64at(b, 40),
        extents: n,
        runs,
    })
}

fn check_root(root: InodeView) -> Result<(), ValidationError> {
    if root.kind == 2 && root.generation == 1 && root.parent == 0 && root.parent_generation == 1 {
        Ok(())
    } else {
        Err(ValidationError::Inode)
    }
}

// ---------------------------------------------------------------------------
// Fixed-size scan workspace (no heap).
// ---------------------------------------------------------------------------

struct Scan {
    inodes: [InodeView; INODES],
    live: [u8; BITMAP_BYTES],
    owned: [u8; BITMAP_BYTES],
    history: [u8; BITMAP_BYTES],
    history_generations: [u64; BUSINESS_INODES as usize],
    references: [u8; INODES],
    reach: [u8; INODES],
    dir_slots: [u16; 256],
}
const _: () = assert!(core::mem::size_of::<Scan>() <= 128 * 1024);

fn mark(bits: &mut [u8; BITMAP_BYTES], b: u32) -> Result<(), ValidationError> {
    if b >= BLOCK_COUNT {
        return Err(ValidationError::Extent);
    }
    let at = (b / 8) as usize;
    let bit = 1u8 << (b % 8);
    if bits[at] & bit != 0 {
        return Err(ValidationError::Extent);
    }
    bits[at] |= bit;
    Ok(())
}
fn bit_set(bits: &[u8; BITMAP_BYTES], b: u32) -> bool {
    b < BLOCK_COUNT && bits[(b / 8) as usize] & (1 << (b % 8)) != 0
}
fn popcount(bits: &[u8; BITMAP_BYTES]) -> u32 {
    bits.iter().map(|b| b.count_ones()).sum()
}

// ---------------------------------------------------------------------------
// Eight-object system map (re-derived from the inode table, F06 §9.8.1).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct SysObj {
    kind: UnifiedSystemKind,
    inode: u16,
    generation: u64,
    first_block: u32,
    count: u32,
}

fn system_map(s: &Scan) -> Result<[SysObj; UNIFIED_SYSTEM_OBJECTS], ValidationError> {
    let kinds = [
        UnifiedSystemKind::SnapshotCatalog,
        UnifiedSystemKind::BootEpoch,
        UnifiedSystemKind::SnapshotSlot,
        UnifiedSystemKind::SnapshotProtection,
        UnifiedSystemKind::SnapshotRequest,
        UnifiedSystemKind::Receipts,
        UnifiedSystemKind::Acl,
        UnifiedSystemKind::Security,
    ];
    let mut out = [SysObj {
        kind: UnifiedSystemKind::BootEpoch,
        inode: 0,
        generation: 0,
        first_block: 0,
        count: 0,
    }; UNIFIED_SYSTEM_OBJECTS];
    let mut total = 0u32;
    let mut snapshot = 0u32;
    for (i, kind) in kinds.iter().enumerate() {
        let slot = kind.inode_slot();
        let iv = s.inodes[usize::from(slot)];
        let count = kind.blocks();
        if iv.kind != 1
            || iv.generation == 0
            || iv.extents != 1
            || iv.runs[0].logical != 0
            || iv.runs[0].count != count
            || iv.size != u64::from(count) * BLOCK as u64
        {
            return Err(ValidationError::SystemMap);
        }
        let first = iv.runs[0].physical;
        let end = first.checked_add(count).ok_or(ValidationError::SystemMap)?;
        if first < DATA_START || end > BLOCK_COUNT {
            return Err(ValidationError::SystemMap);
        }
        if let Some(fixed) = kind.fixed_first_block() {
            if first != fixed {
                return Err(ValidationError::SystemMap);
            }
        }
        for old in &out[..i] {
            let old_end = old.first_block + old.count;
            if first < old_end && old.first_block < end {
                return Err(ValidationError::SystemMap);
            }
        }
        out[i] = SysObj {
            kind: *kind,
            inode: slot,
            generation: iv.generation,
            first_block: first,
            count,
        };
        total += count;
        if kind.is_new_snapshot_object() {
            snapshot += count;
        }
    }
    if total != UNIFIED_SYSTEM_BLOCKS || snapshot != SNAPSHOT_SYSTEM_BLOCKS {
        return Err(ValidationError::SystemMap);
    }
    Ok(out)
}

fn check_envelope(image: &[u8], o: &SysObj, sb: &Super, magic: u32) -> Result<(), ValidationError> {
    let b = block(image, o.first_block);
    if u32at(b, 0) != magic
        || u16at(b, 4) != ENVELOPE_VERSION
        || u16at(b, 6) != ENVELOPE_BYTES as u16
        || u32at(b, 36) != 0
        || u32at(b, 32) != crc32c(b, 32)
    {
        return Err(ValidationError::Envelope);
    }
    let uuid: [u8; 16] = b[8..24].try_into().unwrap();
    let generation = u64at(b, 24);
    if uuid != sb.fs_uuid || generation == 0 || generation != o.generation {
        return Err(ValidationError::Envelope);
    }
    Ok(())
}

fn check_protection(raw: &[u8]) -> Result<(), ValidationError> {
    if raw[ENVELOPE_BYTES..].iter().all(|&b| b == 0) {
        return Ok(());
    }
    let idle = raw[137] == 0;
    let has_reopen_proof = raw[144..176].iter().any(|&b| b != 0);
    let has_restore_obligation = raw[176..208].iter().any(|&b| b != 0);
    if u16at(raw, 40) != 1
        || u16at(raw, 42) != 168
        || u32at(raw, 44) != 0
        || u64at(raw, 48) == 0
        || u64at(raw, 56) == 0
        || raw[136] > 1
        || raw[137] > 2
        || raw[138] > 1
        || raw[139..144] != [0; 5]
        || raw[208..].iter().any(|&b| b != 0)
        || (raw[136] == 1) != has_reopen_proof
        || (!idle && has_reopen_proof)
        || idle == has_restore_obligation
    {
        return Err(ValidationError::SnapshotPayload);
    }
    Ok(())
}

fn check_snapshot_home_presence(
    image: &[u8],
    requests_occupied: bool,
) -> Result<(), ValidationError> {
    let empty = |first| {
        block(image, first)[ENVELOPE_BYTES..]
            .iter()
            .all(|&b| b == 0)
    };
    let protection_empty = empty(SNAPSHOT_PROTECTION_BLOCK);
    if protection_empty != empty(SNAPSHOT_CATALOG_BLOCK) {
        return Err(ValidationError::SnapshotPayload);
    }
    if protection_empty {
        // At genesis the SlotStore only has its shared envelope. An initialized
        // catalog governs its unbound slots in later, protected checkpoints.
        let start = SNAPSHOT_SLOT_START as usize * BLOCK + ENVELOPE_BYTES;
        let end = (SNAPSHOT_SLOT_START + UnifiedSystemKind::SnapshotSlot.blocks()) as usize * BLOCK;
        if requests_occupied || image[start..end].iter().any(|&b| b != 0) {
            return Err(ValidationError::SnapshotPayload);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Redo region structural preflight (F05 §9.4), re-implemented.
// ---------------------------------------------------------------------------

fn redo_header_epoch(b: &[u8]) -> Option<u64> {
    if b.len() < 64 {
        return None;
    }
    let kind = u16at(b, 6);
    let length = match kind {
        1 => 80usize,
        2 => 4160,
        3 => 128,
        _ => return None,
    };
    if u32at(b, 0) != REDO_MAGIC
        || u16at(b, 4) != 1
        || u32at(b, 8) != length as u32
        || u64at(b, 32) == 0
        || u64at(b, 16) == 0
        || u64at(b, 24) == 0
        || u32at(b, 60) != 0
        || u32at(b, 56) != crc32c(&b[..64], 56)
        || (kind != 2 && b[40..56].iter().any(|&v| v != 0))
    {
        return None;
    }
    Some(u64at(b, 32))
}

fn scan_redo(image: &[u8], log_epoch: u64) -> Result<(), ValidationError> {
    let mut b = 2u32;
    while b < BITMAP_START {
        let head = block(image, b);
        if u32at(head, 0) != REDO_MAGIC {
            // Only a wholly empty aligned block is absent.
            if head.iter().any(|&v| v != 0) {
                return Err(ValidationError::Redo);
            }
            b += 1;
            continue;
        }
        let kind = u16at(head, 6);
        let (length, padded) = match kind {
            1 => (80usize, SUPER_BYTES),
            2 => (4160usize, 2 * SUPER_BYTES),
            3 => (128usize, SUPER_BYTES),
            _ => return Err(ValidationError::Redo),
        };
        let epoch = u64at(head, 32);
        if u16at(head, 4) != 1
            || u32at(head, 8) != length as u32
            || epoch == 0
            || u64at(head, 16) == 0
            || u64at(head, 24) == 0
            || u32at(head, 60) != 0
            || u32at(head, 56) != crc32c(&head[..64], 56)
            || (kind != 2 && head[40..56].iter().any(|&v| v != 0))
        {
            return Err(ValidationError::Redo);
        }
        if kind == 2 {
            if b + 1 >= BITMAP_START {
                return Err(ValidationError::Redo);
            }
            let home = u64at(head, 40);
            if !(u64::from(BITMAP_START)..u64::from(BLOCK_COUNT)).contains(&home)
                || u32at(head, 52) == 0
                || u32at(head, 52) > 128
                || u32at(head, 48) >= u32at(head, 52)
            {
                return Err(ValidationError::Redo);
            }
        }
        let at = b as usize * BLOCK;
        let rec = &image[at..at + padded];
        if u32at(rec, 12) != crc32c_plain(&rec[64..length])
            || rec[length..padded].iter().any(|&v| v != 0)
        {
            return Err(ValidationError::Redo);
        }
        if epoch > log_epoch {
            return Err(ValidationError::Redo);
        }
        if kind == 2 {
            let second = &rec[SUPER_BYTES..];
            if redo_header_epoch(second).is_some_and(|e| e > epoch) {
                return Err(ValidationError::Redo);
            }
        }
        b += if kind == 2 { 2 } else { 1 };
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Directory scan (shared by the live view and each historical root).
// ---------------------------------------------------------------------------

fn is_system(id: usize, sys: &[SysObj]) -> bool {
    sys.iter().any(|o| usize::from(o.inode) == id)
}

/// Borrow the name bytes of an already-validated named directory slot.
fn dir_name(image: &[u8], dir: InodeView, slot_index: usize) -> &[u8] {
    let logical = slot_index / 32;
    let i = slot_index % 32;
    // slot_index was recorded from a valid named slot, so physical() succeeds.
    let phys = dir.physical(logical as u32).unwrap();
    let b = &block(image, phys)[i * DIR_SLOT_BYTES..(i + 1) * DIR_SLOT_BYTES];
    let len = usize::from(u16at(b, 4));
    &b[16..16 + len]
}

fn scan_directories(image: &[u8], sys: &[SysObj], s: &mut Scan) -> Result<u32, ValidationError> {
    s.references.fill(0);
    let mut entries = 0u32;
    for dir in 0..INODES {
        let inode = s.inodes[dir];
        if inode.kind != 2 {
            continue;
        }
        let slots = (inode.size / 128) as usize;
        let mut named = 0usize;
        for logical in 0..slots.div_ceil(32) {
            let phys = inode.physical(logical as u32)?;
            let blk = block(image, phys);
            for i in 0..(slots - logical * 32).min(32) {
                let b = &blk[i * DIR_SLOT_BYTES..(i + 1) * DIR_SLOT_BYTES];
                if u32at(b, 124) != crc32c(b, 124) || u16at(b, 6) != 0 {
                    return Err(ValidationError::Directory);
                }
                let id = u32at(b, 0);
                if id == u32::MAX {
                    if b[4..124].iter().any(|&v| v != 0) {
                        return Err(ValidationError::Directory);
                    }
                    continue;
                }
                let id = id as usize;
                let len = usize::from(u16at(b, 4));
                if id == 0
                    || id >= INODES
                    || is_system(id, sys)
                    || len == 0
                    || len > 63
                    || b[16 + len..124].iter().any(|&v| v != 0)
                {
                    return Err(ValidationError::Directory);
                }
                let name = &b[16..16 + len];
                if core::str::from_utf8(name).is_err()
                    || name == b"."
                    || name == b".."
                    || name.iter().any(|&v| v == 0 || v == b'/')
                {
                    return Err(ValidationError::Directory);
                }
                let slot_index = logical * 32 + i;
                for k in 0..named {
                    if dir_name(image, inode, s.dir_slots[k] as usize) == name {
                        return Err(ValidationError::Directory);
                    }
                }
                s.dir_slots[named] = slot_index as u16;
                named += 1;
                let child = s.inodes[id];
                if child.kind == 0
                    || child.generation != u64at(b, 8)
                    || child.parent != dir as u32
                    || child.parent_generation != inode.generation
                    || s.references[id] != 0
                {
                    return Err(ValidationError::Directory);
                }
                s.references[id] = 1;
                entries += 1;
            }
        }
    }
    // 0 = unseen, 1 = visiting (current parent walk), 2 = rooted.
    s.reach.fill(0);
    s.reach[0] = 2;
    for id in 1..INODES {
        if s.inodes[id].kind == 0 || is_system(id, sys) {
            if s.references[id] != 0 {
                return Err(ValidationError::Directory);
            }
            continue;
        }
        if s.references[id] != 1 {
            return Err(ValidationError::Directory);
        }
        let mut cur = id;
        while s.reach[cur] != 2 {
            if s.reach[cur] == 1 {
                return Err(ValidationError::Directory);
            }
            s.reach[cur] = 1;
            let child = s.inodes[cur];
            let parent = child.parent as usize;
            if parent >= INODES
                || is_system(parent, sys)
                || s.inodes[parent].kind != 2
                || s.inodes[parent].generation != child.parent_generation
            {
                return Err(ValidationError::Directory);
            }
            cur = parent;
        }
        cur = id;
        while s.reach[cur] == 1 {
            s.reach[cur] = 2;
            cur = s.inodes[cur].parent as usize;
        }
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// History closure: catalog -> retained slot descriptor -> mirror inode tree.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Binding {
    snapshot_id: u64,
    slot_generation: u64,
    captured_live_view_epoch: u64,
    capture_commit_lsn: u64,
    created_online_age_ns: u64,
    descriptor_sha256: [u8; 32],
}

fn parse_catalog(
    payload: &[u8],
) -> Result<[Option<Binding>; SNAPSHOT_SLOTS as usize], ValidationError> {
    const END: usize = CATALOG_HEADER_BYTES + (SNAPSHOT_SLOTS as usize) * CATALOG_ENTRY_BYTES;
    if u32at(payload, 0) != CATALOG_PAYLOAD_MAGIC
        || u16at(payload, 4) != CATALOG_PAYLOAD_VERSION
        || usize::from(u16at(payload, 6)) != CATALOG_HEADER_BYTES
        || usize::from(u16at(payload, 8)) != CATALOG_ENTRY_BYTES
        || u32::from(u16at(payload, 10)) != SNAPSHOT_SLOTS
        || payload[END..].iter().any(|&v| v != 0)
    {
        return Err(ValidationError::SystemMap);
    }
    let occupied = u32at(payload, 12);
    let next_snapshot_id = u64at(payload, 16);
    if next_snapshot_id == 0 {
        return Err(ValidationError::SystemMap);
    }
    let mut out: [Option<Binding>; SNAPSHOT_SLOTS as usize] = [None; SNAPSHOT_SLOTS as usize];
    let mut seen_ids = [0u64; SNAPSHOT_SLOTS as usize];
    let mut count = 0u32;
    for slot in 0..SNAPSHOT_SLOTS as usize {
        let at = CATALOG_HEADER_BYTES + slot * CATALOG_ENTRY_BYTES;
        let row = &payload[at..at + CATALOG_ENTRY_BYTES];
        let class = if slot < PERIODIC_SLOTS as usize {
            1u8
        } else {
            2u8
        };
        if row[1] != class || usize::from(u16at(row, 2)) != slot || u32at(row, 4) != 0 {
            return Err(ValidationError::SystemMap);
        }
        let state = row[0];
        let slot_generation = u64at(row, 8);
        if state == 0 {
            if row[16..].iter().any(|&v| v != 0) {
                return Err(ValidationError::SystemMap);
            }
            continue;
        }
        let snapshot_id = u64at(row, 16);
        let captured_live_view_epoch = u64at(row, 24);
        let capture_commit_lsn = u64at(row, 32);
        let created_online_age_ns = u64at(row, 40);
        let descriptor_block = u32at(row, 48);
        let mirror = u32at(row, 52);
        let root_drop = u64at(row, 56);
        let descriptor_sha256: [u8; 32] = row[64..96].try_into().unwrap();
        let expected = SNAPSHOT_SLOT_START + (slot as u32) * SNAPSHOT_STRIDE;
        if snapshot_id == 0
            || slot_generation == 0
            || captured_live_view_epoch == 0
            || descriptor_block != expected
            || mirror != expected + 1
            || descriptor_sha256 == [0; 32]
            || snapshot_id >= next_snapshot_id
            || seen_ids[..slot].contains(&snapshot_id)
        {
            return Err(ValidationError::SystemMap);
        }
        match state {
            1 if root_drop == 0 => {}
            2 if root_drop > capture_commit_lsn => {}
            _ => return Err(ValidationError::SystemMap),
        }
        seen_ids[slot] = snapshot_id;
        count += 1;
        out[slot] = Some(Binding {
            snapshot_id,
            slot_generation,
            captured_live_view_epoch,
            capture_commit_lsn,
            created_online_age_ns,
            descriptor_sha256,
        });
    }
    if count != occupied {
        return Err(ValidationError::SystemMap);
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct SlotDesc {
    snapshot_id: u64,
    slot_generation: u64,
    captured_live_view_epoch: u64,
    capture_commit_lsn: u64,
    created_online_age_ns: u64,
    inode_image_sha256: [u8; 32],
}

fn parse_slot_descriptor(
    raw: &[u8],
    desc_block: u32,
    sb: &Super,
) -> Result<SlotDesc, ValidationError> {
    let payload = &raw[ENVELOPE_BYTES..];
    if u32at(payload, 0) != SLOT_DESC_MAGIC
        || u16at(payload, 4) != SLOT_DESC_VERSION
        || u16at(payload, 6) != SLOT_DESC_HEADER
        || u32at(payload, 36) != 0
        || u32at(payload, 64) != BUSINESS_INODES
        || u32at(payload, 68) != SLOT_MIRROR_BLOCKS
        || u32at(payload, 76) != 0
        || u32at(payload, SLOT_DESC_CRC) != crc32c(payload, SLOT_DESC_CRC)
        || payload[124..].iter().any(|&v| v != 0)
    {
        return Err(ValidationError::SystemMap);
    }
    let uuid: [u8; 16] = payload[8..24].try_into().unwrap();
    let snapshot_id = u64at(payload, 24);
    let slot = u32at(payload, 32);
    let slot_generation = u64at(payload, 40);
    let captured_live_view_epoch = u64at(payload, 48);
    let capture_commit_lsn = u64at(payload, 56);
    let created_online_age_ns = u64at(payload, 112);
    if uuid != sb.fs_uuid
        || uuid == [0; 16]
        || snapshot_id == 0
        || slot >= SNAPSHOT_SLOTS
        || slot_generation == 0
        || captured_live_view_epoch == 0
    {
        return Err(ValidationError::SystemMap);
    }
    let expected = SNAPSHOT_SLOT_START + slot * SNAPSHOT_STRIDE;
    if expected != desc_block || u32at(payload, 72) != desc_block + 1 {
        return Err(ValidationError::SystemMap);
    }
    if slot == 0 {
        // Slot 0 carries the shared SlotStore envelope header.
        if u32at(raw, 0) != SNAP_SLOT_MAGIC
            || u16at(raw, 4) != ENVELOPE_VERSION
            || u16at(raw, 6) != ENVELOPE_BYTES as u16
            || u32at(raw, 36) != 0
            || u32at(raw, 32) != crc32c(raw, 32)
        {
            return Err(ValidationError::SystemMap);
        }
        let euuid: [u8; 16] = raw[8..24].try_into().unwrap();
        if euuid != uuid || u64at(raw, 24) == 0 {
            return Err(ValidationError::SystemMap);
        }
    } else if raw[..ENVELOPE_BYTES].iter().any(|&v| v != 0) {
        return Err(ValidationError::SystemMap);
    }
    Ok(SlotDesc {
        snapshot_id,
        slot_generation,
        captured_live_view_epoch,
        capture_commit_lsn,
        created_online_age_ns,
        inode_image_sha256: payload[80..112].try_into().unwrap(),
    })
}

fn scan_retained_root(
    image: &[u8],
    sb: &Super,
    sys: &[SysObj; UNIFIED_SYSTEM_OBJECTS],
    s: &mut Scan,
    desc_block: u32,
    binding: &Binding,
) -> Result<(), ValidationError> {
    let raw = block(image, desc_block);
    let actual: [u8; 32] = Sha256::digest(raw).into();
    if actual != binding.descriptor_sha256 {
        return Err(ValidationError::SystemMap);
    }
    let desc = parse_slot_descriptor(raw, desc_block, sb)?;
    if desc.snapshot_id != binding.snapshot_id
        || desc.slot_generation != binding.slot_generation
        || desc.captured_live_view_epoch != binding.captured_live_view_epoch
        || desc.capture_commit_lsn != binding.capture_commit_lsn
        || desc.created_online_age_ns != binding.created_online_age_ns
    {
        return Err(ValidationError::SystemMap);
    }
    // Seed the per-root ownership with the exact system extents so a historical
    // inode aliasing a system block fails as a duplicate allocation.
    s.owned.fill(0);
    for o in sys {
        for b in o.first_block..o.first_block + o.count {
            mark(&mut s.owned, b)?;
        }
    }
    s.inodes.fill(EMPTY_INODE);
    let mut digest = Sha256::new();
    for page in 0..SLOT_MIRROR_BLOCKS {
        let mirror = block(image, desc_block + 1 + page);
        digest.update(mirror);
        for index in 0..(BLOCK / INODE_BYTES) {
            let id = page as usize * (BLOCK / INODE_BYTES) + index;
            let iv = decode_inode(&mirror[index * INODE_BYTES..(index + 1) * INODE_BYTES])?;
            if iv.kind != 0 && iv.parent >= BUSINESS_INODES {
                return Err(ValidationError::Inode);
            }
            if page == 0
                && index == 0
                && (iv.kind, iv.generation, iv.parent, iv.parent_generation) != (2, 1, 0, 1)
            {
                return Err(ValidationError::Inode);
            }
            s.inodes[id] = iv;
            if iv.kind != 0 {
                for r in &iv.runs[..usize::from(iv.extents)] {
                    for b in r.physical..r.physical + r.count {
                        mark(&mut s.owned, b)?;
                    }
                }
            }
        }
    }
    let mirror_sha: [u8; 32] = digest.finalize().into();
    if mirror_sha != desc.inode_image_sha256 {
        return Err(ValidationError::SystemMap);
    }
    check_root(s.inodes[0])?;
    // The historical mirror holds business inodes only; no system exemption.
    scan_directories(image, &[], s)?;
    for i in 0..BUSINESS_INODES as usize {
        s.history_generations[i] = s.history_generations[i].max(s.inodes[i].generation);
    }
    for i in 0..BITMAP_BYTES {
        s.history[i] |= s.owned[i];
    }
    Ok(())
}

fn scan_history(
    image: &[u8],
    sb: &Super,
    sys: &[SysObj; UNIFIED_SYSTEM_OBJECTS],
    s: &mut Scan,
) -> Result<(), ValidationError> {
    s.history.fill(0);
    s.history_generations.fill(0);
    let payload = &block(image, SNAPSHOT_CATALOG_BLOCK)[ENVELOPE_BYTES..];
    // A pending (all-zero) catalog payload retains no historical root.
    if payload.iter().all(|&v| v == 0) {
        return Ok(());
    }
    let entries = parse_catalog(payload)?;
    for slot in 0..SNAPSHOT_SLOTS as usize {
        if let Some(binding) = entries[slot] {
            let desc_block = SNAPSHOT_SLOT_START + (slot as u32) * SNAPSHOT_STRIDE;
            scan_retained_root(image, sb, sys, s, desc_block, &binding)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public entry point.
// ---------------------------------------------------------------------------

/// Independently validate a full 512 MiB unified v1 image (eight system
/// objects). Read-only; streams over the borrowed slice with fixed-size
/// tracking arrays and no heap allocation. See the module docs for the rule
/// list, error classes and documented divergences from the production mount.
pub fn validate_image(image: &[u8]) -> Result<ImageReport, ValidationError> {
    if image.len() != IMAGE_BYTES {
        return Err(ValidationError::Size);
    }
    let mut s = Scan {
        inodes: [EMPTY_INODE; INODES],
        live: [0; BITMAP_BYTES],
        owned: [0; BITMAP_BYTES],
        history: [0; BITMAP_BYTES],
        history_generations: [0; BUSINESS_INODES as usize],
        references: [0; INODES],
        reach: [0; INODES],
        dir_slots: [0; 256],
    };

    // 1. Superblock pair: both independently valid and byte-identical.
    let sb = decode_super(block(image, 0))?;
    let _second = decode_super(block(image, 1))?;
    if block(image, 0) != block(image, 1) {
        return Err(ValidationError::SuperblockPair);
    }

    // 2. Redo region structural preflight.
    scan_redo(image, sb.log_epoch)?;

    // 3. Full 256-inode table; reserved 232..255 must be the empty format.
    for id in 0..INODES {
        let iv = decode_inode(inode_row(image, id))?;
        if id >= usize::from(RESERVED_INODE_START) && iv != EMPTY_INODE {
            return Err(ValidationError::Reserved);
        }
        s.inodes[id] = iv;
    }

    // 4. Root inode rule.
    check_root(s.inodes[0])?;

    // 5. Eight-object system map re-derived from the inode table.
    let sys = system_map(&s)?;

    // 6. New-object envelope headers and snapshot initialization boundary.
    let mut requests_occupied = false;
    for o in &sys {
        if let Some(magic) = o.kind.envelope_magic() {
            check_envelope(image, o, &sb, magic)?;
            match o.kind {
                UnifiedSystemKind::SnapshotProtection => {
                    check_protection(block(image, o.first_block))?
                }
                UnifiedSystemKind::SnapshotRequest => {
                    requests_occupied = request_store::check(image, o, &sb)?
                }
                _ => {}
            }
        }
    }
    check_snapshot_home_presence(image, requests_occupied)?;

    // 7. Live closure: metadata region + every live inode extent (unique).
    for b in 0..DATA_START {
        mark(&mut s.live, b)?;
    }
    for iv in &s.inodes {
        if iv.kind != 0 {
            for r in &iv.runs[..usize::from(iv.extents)] {
                for b in r.physical..r.physical + r.count {
                    mark(&mut s.live, b)?;
                }
            }
        }
    }

    // 8. Live directory scan (while the inode table still holds the live view).
    scan_directories(image, &sys, &mut s)?;
    let live_generations: [u64; INODES] = core::array::from_fn(|i| s.inodes[i].generation);

    // 9. History closure from retained catalog roots (reuses the inode table).
    scan_history(image, &sb, &sys, &mut s)?;

    // 10. Historical generations may never exceed the live view (no rollback).
    for i in 0..BUSINESS_INODES as usize {
        if s.history_generations[i] > live_generations[i] {
            return Err(ValidationError::Inode);
        }
    }

    // 11. Disk bitmap must equal the live | history closure exactly.
    let bitmap_at = BITMAP_START as usize * BLOCK;
    for i in 0..BITMAP_BYTES {
        if image[bitmap_at + i] != (s.live[i] | s.history[i]) {
            return Err(ValidationError::Bitmap);
        }
    }

    // 12. Zero tail: unallocated data-area blocks must be all zero.
    for b in DATA_START..BLOCK_COUNT {
        if !bit_set(&s.live, b)
            && !bit_set(&s.history, b)
            && block(image, b).iter().any(|&v| v != 0)
        {
            return Err(ValidationError::Tail);
        }
    }

    let history_blocks: u32 = s
        .history
        .iter()
        .zip(s.live.iter())
        .map(|(h, l)| (h & !l).count_ones())
        .sum();
    Ok(ImageReport {
        blocks: BLOCK_COUNT,
        system_objects: UNIFIED_SYSTEM_OBJECTS as u8,
        live_blocks: popcount(&s.live),
        history_blocks,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::security::{
        Error,
        epoch_redo_v0199::EpochBlockIo,
        file_format_v1::{
            FormatManifest, FormatWorkspace, format_unified, format_unified_with_scratch_file,
        },
        file_index_v0199::SecurityStateStoreV2,
        file_media_unified_v1::{
            ACL_INODE, BOOT_INODE, CANONICAL_BUSINESS_START, RECEIPTS_INODE, SECURITY_INODE,
            UnifiedSystemObject,
            catalog_candidate::{CatalogBinding, CatalogEntry, CatalogRecord},
            protection_candidate::{ProtectionRecord, RestorePhase},
            slot_candidate::{SlotDescriptor, SlotIdentity},
            unified_superblock_pair,
        },
        file_media_v0199::SuperblockV1,
        file_mount_v1::{Workspace as MountWorkspace, validate_unified, validate_unified_resident},
        file_structure_v1::{SystemKind, SystemObject},
        offline_config_v1::Principal,
    };
    use std::{collections::BTreeMap, sync::Mutex, vec::Vec};

    // Serialize the 512 MiB materializations so peak heap stays bounded.
    static IMAGE_LOCK: Mutex<()> = Mutex::new(());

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
        let c = crc32c(b, at);
        put32(b, at, c);
    }

    // Sparse build adapter: the production formatter writes only touched blocks.
    struct SparseIo {
        blocks: BTreeMap<u32, [u8; BLOCK]>,
    }
    impl EpochBlockIo for SparseIo {
        fn read(&mut self, b: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
            if b >= BLOCK_COUNT {
                return Err(Error::Invalid);
            }
            match self.blocks.get(&b) {
                Some(v) => *out = *v,
                None => out.fill(0),
            }
            Ok(())
        }
        fn write(&mut self, b: u32, data: &[u8; BLOCK]) -> Result<(), Error> {
            if b >= BLOCK_COUNT {
                return Err(Error::Invalid);
            }
            self.blocks.insert(b, *data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    // Read-only adapter over a materialized image for production cross-checks.
    struct SliceIo<'a> {
        image: &'a [u8],
    }
    impl EpochBlockIo for SliceIo<'_> {
        fn read(&mut self, b: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
            let at = b as usize * BLOCK;
            out.copy_from_slice(&self.image[at..at + BLOCK]);
            Ok(())
        }
        fn write(&mut self, _: u32, _: &[u8; BLOCK]) -> Result<(), Error> {
            Err(Error::Unauthorized)
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    fn manifest() -> FormatManifest {
        FormatManifest {
            fs_uuid: [1; 16],
            root_block: CANONICAL_BUSINESS_START,
            system: [
                SystemObject {
                    kind: SystemKind::BootEpoch,
                    inode: BOOT_INODE,
                    generation: 1,
                    first_block: DATA_START,
                },
                SystemObject {
                    kind: SystemKind::Receipts,
                    inode: RECEIPTS_INODE,
                    generation: 1,
                    first_block: DATA_START + 1,
                },
                SystemObject {
                    kind: SystemKind::Acl,
                    inode: ACL_INODE,
                    generation: 1,
                    first_block: DATA_START + 8,
                },
                SystemObject {
                    kind: SystemKind::Security,
                    inode: SECURITY_INODE,
                    generation: 1,
                    first_block: DATA_START + 12,
                },
            ],
            principals: core::array::from_fn(|i| Principal {
                id: i as u64 + 1,
                generation: 1,
            }),
            security: SecurityStateStoreV2 {
                fs_uuid: [1; 16],
                state_generation: 1,
                rule_min_generation: 1,
                security_min_generation: 1,
                key_generation: 1,
                isolated_service_bitmap: 0,
                last_boot_epoch: 0,
                offline_config_generation: 1,
                offline_config_hash: [0x5a; 32],
                service_generations: [1; 16],
            },
        }
    }

    fn snapshots() -> [UnifiedSystemObject; 4] {
        [
            UnifiedSystemKind::SnapshotCatalog,
            UnifiedSystemKind::SnapshotSlot,
            UnifiedSystemKind::SnapshotRequest,
            UnifiedSystemKind::SnapshotProtection,
        ]
        .map(|kind| UnifiedSystemObject {
            kind,
            inode: kind.inode_slot(),
            generation: 1,
            first_block: kind.fixed_first_block().unwrap(),
        })
    }

    fn build(scratch: bool) -> SparseIo {
        let m = manifest();
        let snap = snapshots();
        let mut io = SparseIo {
            blocks: BTreeMap::new(),
        };
        let mut w = FormatWorkspace::new();
        if scratch {
            format_unified_with_scratch_file(&mut io, BLOCK_COUNT, &m, &snap, &mut w).unwrap();
        } else {
            format_unified(&mut io, BLOCK_COUNT, &m, &snap, &mut w).unwrap();
        }
        io
    }

    fn materialize(io: &SparseIo) -> Vec<u8> {
        let mut img = std::vec![0u8; IMAGE_BYTES];
        for (&b, data) in &io.blocks {
            let at = b as usize * BLOCK;
            img[at..at + BLOCK].copy_from_slice(data);
        }
        img
    }

    fn fixture(scratch: bool) -> Vec<u8> {
        materialize(&build(scratch))
    }

    fn block_mut(img: &mut [u8], b: u32) -> &mut [u8] {
        let at = b as usize * BLOCK;
        &mut img[at..at + BLOCK]
    }
    fn inode_slot_mut(img: &mut [u8], id: u32) -> &mut [u8] {
        let page = INODE_START + id / 16;
        let at = page as usize * BLOCK + (id % 16) as usize * INODE_BYTES;
        &mut img[at..at + INODE_BYTES]
    }
    fn flip_bitmap(img: &mut [u8], b: u32) {
        let page = BITMAP_START + b / (BLOCK as u32 * 8);
        let within = b % (BLOCK as u32 * 8);
        let at = page as usize * BLOCK + (within / 8) as usize;
        img[at] ^= 1 << (within % 8);
    }
    fn set_sparse_bit(io: &mut SparseIo, b: u32) {
        let page = BITMAP_START + b / (BLOCK as u32 * 8);
        let within = b % (BLOCK as u32 * 8);
        let entry = io.blocks.entry(page).or_insert([0; BLOCK]);
        entry[(within / 8) as usize] |= 1 << (within % 8);
    }

    fn checkpoint() -> SuperblockV1 {
        SuperblockV1 {
            fs_uuid: [1; 16],
            generation: 1,
            checkpoint_lsn: 0,
            log_epoch: 1,
        }
    }

    // Production cross-check (TESTS ONLY): the frozen unified mount validator.
    fn production_unified(img: &[u8]) -> Result<(), Error> {
        let m = manifest();
        let snap = snapshots();
        let mut io = SliceIo { image: img };
        let mut w = MountWorkspace::new();
        validate_unified(
            &mut io,
            checkpoint(),
            &m.system,
            &snap,
            &m.principals,
            &mut w,
            |_, _, _| Ok(()),
        )
        .map(|_| ())
    }
    fn production_superblock_pair(img: &[u8]) -> Result<(), Error> {
        unified_superblock_pair(block(img, 0), block(img, 1)).map(|_| ())
    }

    #[test]
    fn crc32c_matches_the_frozen_golden_vector() {
        assert_eq!(crc32c(b"123456789", 9), 0xE306_9283);
        assert_eq!(crc32c_plain(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn valid_unified_scratch_image_passes_and_agrees_with_production() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let img = fixture(true);
        let report = validate_image(&img).unwrap();
        assert_eq!(report.blocks, BLOCK_COUNT);
        assert_eq!(report.system_objects, 8);
        // metadata 4118 + system 151 + root 1 + scratch file 1.
        assert_eq!(report.live_blocks, DATA_START + 151 + 2);
        assert_eq!(report.history_blocks, 0);
        assert!(production_unified(&img).is_ok());
        assert!(production_superblock_pair(&img).is_ok());
    }

    #[test]
    fn valid_unified_empty_root_image_passes() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let img = fixture(false);
        let report = validate_image(&img).unwrap();
        assert_eq!(report.live_blocks, DATA_START + 151 + 1);
        assert_eq!(report.history_blocks, 0);
        assert!(production_unified(&img).is_ok());
    }

    #[test]
    fn wrong_image_size_is_rejected() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let img = fixture(false);
        assert_eq!(
            validate_image(&img[..IMAGE_BYTES - 1]),
            Err(ValidationError::Size)
        );
        assert_eq!(
            validate_image(&img[..IMAGE_BYTES - 4096]),
            Err(ValidationError::Size)
        );
        assert_eq!(validate_image(&[]), Err(ValidationError::Size));
    }

    #[test]
    fn superblock_crc_flip_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        img[76] ^= 1; // block 0 CRC field
        assert_eq!(validate_image(&img), Err(ValidationError::Superblock));
        assert!(production_superblock_pair(&img).is_err());
    }

    #[test]
    fn superblock_pair_mismatch_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        // Make block 1 independently valid but different (same generation).
        let mut b0 = [0u8; BLOCK];
        b0.copy_from_slice(block(&img, 0));
        let b1 = block_mut(&mut img, 1);
        b1.copy_from_slice(&b0);
        put64(b1, 40, 99); // checkpoint_lsn differs
        seal(b1, 76);
        assert_eq!(validate_image(&img), Err(ValidationError::SuperblockPair));
        assert!(production_superblock_pair(&img).is_err());
    }

    #[test]
    fn bitmap_inode_disagreement_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(true);
        flip_bitmap(&mut img, CANONICAL_BUSINESS_START); // clear the root bit
        assert_eq!(validate_image(&img), Err(ValidationError::Bitmap));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn duplicate_extent_allocation_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(true);
        // Point the scratch file inode at the root directory block (alias).
        let slot = inode_slot_mut(&mut img, 1);
        put32(slot, 52, CANONICAL_BUSINESS_START);
        seal(slot, 252);
        assert_eq!(validate_image(&img), Err(ValidationError::Extent));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn dangling_directory_reference_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(true);
        // Grow the root to two declared slots and reference free inode 5.
        let root = inode_slot_mut(&mut img, 0);
        put64(root, 16, 256);
        seal(root, 252);
        let entry = &mut block_mut(&mut img, CANONICAL_BUSINESS_START)[128..256];
        put32(entry, 0, 5);
        put16(entry, 4, 1);
        put64(entry, 8, 1);
        entry[16] = b'z';
        seal(entry, 124);
        assert_eq!(validate_image(&img), Err(ValidationError::Directory));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn non_utf8_name_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(true);
        let entry = &mut block_mut(&mut img, CANONICAL_BUSINESS_START)[..128];
        entry[16] = 0xc0; // invalid UTF-8 lead byte in "readme.txt"
        seal(entry, 124);
        assert_eq!(validate_image(&img), Err(ValidationError::Directory));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn system_map_shift_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        // Move the Catalog inode off its fixed first block 4131.
        let slot = inode_slot_mut(
            &mut img,
            u32::from(UnifiedSystemKind::SnapshotCatalog.inode_slot()),
        );
        put32(slot, 52, SNAPSHOT_SLOT_START);
        seal(slot, 252);
        assert_eq!(validate_image(&img), Err(ValidationError::SystemMap));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn envelope_crc_flip_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        block_mut(&mut img, SNAPSHOT_CATALOG_BLOCK)[32] ^= 1;
        assert_eq!(validate_image(&img), Err(ValidationError::Envelope));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn reserved_inode_nonzero_is_rejected_by_both() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        let slot = inode_slot_mut(&mut img, u32::from(RESERVED_INODE_START));
        put64(slot, 8, 1); // generation must stay 0 for reserved slots
        seal(slot, 252);
        assert_eq!(validate_image(&img), Err(ValidationError::Reserved));
        assert!(production_unified(&img).is_err());
    }

    #[test]
    fn nonzero_tail_is_rejected_independently() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        // An unallocated data block far from any closure member.
        block_mut(&mut img, 100_000)[0] = 1;
        assert_eq!(validate_image(&img), Err(ValidationError::Tail));
        // Documented divergence: the production mount does not scan unallocated
        // block content, so the independent zero-tail guarantee is stricter.
        assert!(production_unified(&img).is_ok());
    }

    #[test]
    fn redo_garbage_is_rejected_independently() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut img = fixture(false);
        block_mut(&mut img, 2)[0] = 1; // neither zero nor a valid record
        assert_eq!(validate_image(&img), Err(ValidationError::Redo));
        // Documented divergence: redo preflight is separate from validate_unified.
        assert!(production_unified(&img).is_ok());
    }

    #[test]
    fn retained_history_root_closure_passes() {
        let _g = IMAGE_LOCK.lock().unwrap();
        let mut io = build(true); // live root @4269, scratch file inode 1 @4270
        let hist_root = CANONICAL_BUSINESS_START + 2; // 4271
        // Historical root directory reuses the live root content; the historical
        // file shares the live file block 4270 (legal CoW across roots).
        let root_bytes = *io.blocks.get(&CANONICAL_BUSINESS_START).unwrap();
        io.blocks.insert(hist_root, root_bytes);
        set_sparse_bit(&mut io, hist_root);

        let desc_block = SNAPSHOT_SLOT_START + SNAPSHOT_STRIDE; // slot 1 -> 4147
        let mut mirror_sha = Sha256::new();
        for page in 0..SLOT_MIRROR_BLOCKS {
            let mut raw = *io.blocks.get(&(INODE_START + page)).unwrap();
            if page == 0 {
                let slot = &mut raw[..INODE_BYTES];
                put32(slot, 52, hist_root); // mirror root -> historical root block
                seal(slot, 252);
            }
            mirror_sha.update(raw);
            io.blocks.insert(desc_block + 1 + page, raw);
        }
        let inode_image_sha256: [u8; 32] = mirror_sha.finalize().into();
        let identity = SlotIdentity {
            fs_uuid: [1; 16],
            snapshot_id: 1,
            slot: 1,
            slot_generation: 1,
            captured_live_view_epoch: 1,
            capture_commit_lsn: 1,
            created_online_age_ns: 10,
        };
        let mut desc_raw = [0u8; SUPER_BYTES];
        SlotDescriptor {
            identity,
            store_generation: None,
            inode_image_sha256,
        }
        .encode(&mut desc_raw)
        .unwrap();
        io.blocks.insert(desc_block, desc_raw);
        let descriptor_sha256: [u8; 32] = Sha256::digest(desc_raw).into();

        let mut entries = [CatalogEntry::Free { slot_generation: 0 }; SNAPSHOT_SLOTS as usize];
        entries[1] = CatalogEntry::Active(CatalogBinding {
            identity,
            descriptor_sha256,
        });
        let catalog = CatalogRecord {
            fs_uuid: [1; 16],
            generation: 1,
            next_snapshot_id: 2,
            entries,
        };
        let mut cat_raw = [0u8; SUPER_BYTES];
        catalog.encode(&mut cat_raw).unwrap();
        io.blocks.insert(SNAPSHOT_CATALOG_BLOCK, cat_raw);

        // Materialize the same closed, retained snapshot that the resident
        // decoder can mount at its committed checkpoint.
        let mut retention_deadlines = [0; SNAPSHOT_SLOTS as usize];
        retention_deadlines[identity.slot as usize] = 20;
        let mut protection_raw = [0; SUPER_BYTES];
        ProtectionRecord {
            fs_uuid: identity.fs_uuid,
            object_generation: 1,
            protection_generation: 1,
            live_view_epoch: identity.captured_live_view_epoch,
            online_age_ns: identity.created_online_age_ns,
            retention_deadlines,
            writes_open: false,
            restore_phase: RestorePhase::Idle,
            cleanup_frozen: false,
            reopen_proof_digest: [0; 32],
            restore_obligation_digest: [0; 32],
        }
        .encode(&mut protection_raw)
        .unwrap();
        io.blocks.insert(SNAPSHOT_PROTECTION_BLOCK, protection_raw);
        let mut sb_raw = io.blocks[&0];
        put64(&mut sb_raw, 40, identity.capture_commit_lsn);
        seal(&mut sb_raw, 76);
        io.blocks.insert(0, sb_raw);
        io.blocks.insert(1, sb_raw);

        let img = materialize(&io);
        let sb = unified_superblock_pair(block(&img, 0), block(&img, 1)).unwrap();
        let m = manifest();
        let mounted = validate_unified_resident(
            &mut SliceIo { image: &img },
            sb,
            &m.system,
            &snapshots(),
            &m.principals,
            &mut MountWorkspace::new(),
            |_, _, _| Ok(()),
        )
        .unwrap();
        let report = validate_image(&img).unwrap();
        assert_eq!(report.live_blocks, DATA_START + 151 + 2);
        assert_eq!(report.history_blocks, 1); // only the historical root block is history-only
        assert!(!mounted.writes_open());
        assert_eq!(
            mounted.snapshot.unwrap().historical_only_blocks,
            report.history_blocks
        );
    }
}
