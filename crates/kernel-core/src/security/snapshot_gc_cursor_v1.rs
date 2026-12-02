//! D7-pending CANDIDATE wire encoding for the persistent segmented GC
//! cursor of F06 §9.8.4 (GC分段).
//!
//! STATUS — EXPLICIT D7-pending: the field bytes below are a candidate
//! encoding, NOT a design-frozen layout. The magic is provisional, the
//! persistent home (which system object/block carries this record) is not
//! assigned, and nothing here declares D7 frozen. This module does not
//! change production GC: the live paths stay in
//! [`crate::security::snapshot_gc_gate`],
//! [`crate::security::recovery_v1::resident::snapshot_gc`] and
//! `file_media_unified_v1::catalog_candidate::lifecycle`. Power-loss/tear
//! runtime evidence belongs to G4 (VO-L05-1..7); only host contract tests
//! are written here.
//!
//! # Gap completed (existing machinery, verified before writing)
//! - `snapshot_gc_gate`: in-memory batch custody (Census/Maps/Batch,
//!   Prepared→Unknown→Committed, checkpoint≥commit confirm, allocator
//!   handoff). Its `BATCH = 128` is the release-transaction bound reused
//!   below. It has NO durable byte encoding.
//! - `recovery_v1::resident::snapshot_gc`: redo cold maintenance/replay of
//!   the six-home GC transaction and the DELETING expiration settlement.
//!   It replays log images; it does NOT persist a segmented cursor.
//! - `catalog_candidate::lifecycle`: `GC_HOMES` (6 homes), `gc_successor`
//!   (Deleting→Free catalog successor), `retire_deleted_snapshot` →
//!   `CheckpointedGc`. `CatalogEntry::Deleting.root_drop_commit_lsn` is
//!   the durable mark this cursor binds. No cursor wire encoding existed
//!   anywhere in the crate (verified by search), so this file implements
//!   the candidate rather than duplicating one.
//!
//! # Design mapping (F06 §9.8.4)
//! - Expiration marks DELETING durably at the file authority gate:
//!   `GcPhase::Deleting` requires a nonzero `root_drop_commit_lsn`, the
//!   exact commit LSN of the catalog `Deleting` entry.
//! - Remaining history-root set fixed during GC: `union_digest` (SHA-256
//!   of the frozen remaining history-root union) may be set once and then
//!   never changes for the whole obligation.
//! - Batches ≤16 candidate extents: `candidate_extents ≤ MAX_BATCH_EXTENTS`.
//! - Release only truly unreachable blocks in ≤128-home transactions:
//!   each released prefix unit corresponds to one candidate extent whose
//!   release transaction committed under the existing gate bound
//!   (`snapshot_gc_gate::BATCH`, and `GC_HOMES.len()` homes per GC redo).
//!   Unreachability itself is proven by the owner's census, not here.
//! - NO release before commit: `released_prefix` may advance only in
//!   Releasing/Free with the commit binding present (see below).
//! - Power loss rebuilds from the persistent cursor/roots with same-key
//!   query: `decode` + `check_gc_advance(old, rebuilt)` is idempotent Ok.
//! - Slot non-reusable until FREE after all batches + checkpoint verified:
//!   Free is terminal, requires `released_prefix == candidate_extents`
//!   (final batch fully released), and every batch advance requires the
//!   previous batch fully released. Checkpoint verification itself is
//!   external evidence (`CheckpointedGc` / `Gate::confirm`); the cursor
//!   records the owner's durable attestation, it does not re-prove it.
//!
//! # Commit-binding model (documented field semantics)
//! The fixed public struct carries no separate `phase_digest` field. The
//! commit binding is modeled by the pair (`root_drop_commit_lsn`,
//! `union_digest`): the LSN binds the durable DELETING mark at the file
//! authority gate; the union digest binds the frozen remaining history
//! root set against which unreachability was proven. Once nonzero, each
//! is immutable for the whole (slot, slot_generation) obligation.
//! `released_prefix` is a PER-BATCH prefix (≤ `candidate_extents` ≤ 16):
//! monotonic non-decreasing within one `batch_index`; a batch advance
//! (exactly +1, only from Releasing, only after the old batch is fully
//! released) restarts the prefix for the new batch.
//!
//! # Candidate layout — CURSOR_BYTES = 96, all integers little-endian
//! ```text
//! off  size  field
//! 0    4     MAGIC u32 = 0x4359_4743 ("CYGC" big-endian, PROVISIONAL D7-pending)
//! 4    2     VERSION u16 = 1
//! 6    2     reserved u16 = 0
//! 8    2     slot u16 (< SNAPSHOT_SLOTS = 8)
//! 10   1     phase u8 (0 Marking, 1 Deleting, 2 Releasing, 3 Free)
//! 11   1     reserved u8 = 0
//! 12   4     candidate_extents u32 (≤ 16)
//! 16   4     batch_index u32
//! 20   4     released_prefix u32 (per-batch)
//! 24   8     root_drop_commit_lsn u64
//! 32   8     slot_generation u64 (nonzero)
//! 40   32    union_digest [u8; 32]
//! 72   20    reserved [u8; 20] = 0
//! 92   4     CRC32C (crc32c_zeroed over the record, field itself zeroed)
//! ```
//! 96 B fits one 128 B maintenance watermark row as a sizing candidate;
//! the actual persistent home is D7-pending and NOT assigned here.
//!
//! # Reuse / deviation notes
//! - CRC32C: `file_media_unified_v1::crc32c_zeroed` was checked and is NOT
//!   publicly re-exported (its `use` is private; the `pub use` list carries
//!   only layout constants + SuperblockV1). This file therefore imports the
//!   canonical public definition `file_media_v0199::crc32c_zeroed` — the
//!   exact same function the unified module uses internally.
//! - The `le16/le32/le64/put16/put32/put64` helpers of
//!   `file_media_unified_v1` are private to that module (visible only to
//!   its `#[path]` children), so local copies with identical semantics
//!   are defined here. No heap; fixed arrays and copied slices only.
//! - Reused public constants: `SNAPSHOT_SLOTS` (slot bound),
//!   `snapshot_gc_gate::BATCH` (≤128 release-transaction bound) and
//!   `catalog_candidate::lifecycle::GC_HOMES` (pub(crate), 6-home GC redo).

use super::Error;
use crate::security::file_media_unified_v1::SNAPSHOT_SLOTS;
use crate::security::file_media_unified_v1::catalog_candidate::lifecycle::GC_HOMES;
use crate::security::file_media_v0199::crc32c_zeroed;
use crate::security::snapshot_gc_gate;

/// PROVISIONAL magic ("CYGC" read big-endian, matching the repo 0x4359_xxxx
/// family convention). D7-pending: not frozen.
const MAGIC: u32 = 0x4359_4743;
const VERSION: u16 = 1;
const CRC_OFFSET: usize = 92;

/// Fixed candidate record size in bytes (D7-pending layout, see module doc).
pub const CURSOR_BYTES: usize = 96;
/// F06 §9.8.4: a release batch carries at most 16 candidate extents.
pub const MAX_BATCH_EXTENTS: u32 = 16;

const _: () = assert!(CURSOR_BYTES == CRC_OFFSET + 4);
const _: () = assert!(CURSOR_BYTES <= 128);
const _: () = assert!(SNAPSHOT_SLOTS == 8);
// A ≤16-extent batch and the six-home GC redo both fit the existing
// 128-bound release transaction; no new transaction schema is introduced.
const _: () = assert!(MAX_BATCH_EXTENTS as usize <= snapshot_gc_gate::BATCH);
const _: () = assert!(GC_HOMES.len() <= snapshot_gc_gate::BATCH);

/// Forward-only GC phase order of F06 §9.8.4 (design sequence; the byte
/// encoding of the cursor that carries it is D7-pending).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GcPhase {
    Marking = 0,
    Deleting = 1,
    Releasing = 2,
    Free = 3,
}

impl GcPhase {
    const fn wire(self) -> u8 {
        self as u8
    }
    const fn rank(self) -> u8 {
        self as u8
    }
    const fn from_wire(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Marking),
            1 => Ok(Self::Deleting),
            2 => Ok(Self::Releasing),
            3 => Ok(Self::Free),
            _ => Err(Error::Invalid),
        }
    }
}

/// Persistent segmented GC cursor for one (slot, slot_generation)
/// retirement obligation. Candidate encoding — D7-pending, see module doc.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GcCursor {
    pub slot: u16,
    pub slot_generation: u64,
    /// Commit LSN of the durable DELETING catalog mark; the commit binding
    /// anchor. Zero only in Marking; immutable once nonzero.
    pub root_drop_commit_lsn: u64,
    pub batch_index: u32,
    /// Per-batch prefix of candidate extents already durably released
    /// (each unit backed by a committed ≤128-home release transaction).
    pub released_prefix: u32,
    pub candidate_extents: u32,
    /// SHA-256 of the frozen remaining history-root union; the second
    /// commit-binding anchor. Zero until set; immutable once nonzero.
    pub union_digest: [u8; 32],
    pub phase: GcPhase,
}

impl GcCursor {
    /// Encode the candidate 96 B record. Rejects any structurally or
    /// semantically invalid cursor before producing bytes.
    pub fn encode(&self) -> Result<[u8; CURSOR_BYTES], Error> {
        self.validate()?;
        let mut out = [0u8; CURSOR_BYTES];
        put32(&mut out, 0, MAGIC);
        put16(&mut out, 4, VERSION);
        put16(&mut out, 8, self.slot);
        out[10] = self.phase.wire();
        put32(&mut out, 12, self.candidate_extents);
        put32(&mut out, 16, self.batch_index);
        put32(&mut out, 20, self.released_prefix);
        put64(&mut out, 24, self.root_drop_commit_lsn);
        put64(&mut out, 32, self.slot_generation);
        out[40..72].copy_from_slice(&self.union_digest);
        let crc = crc32c_zeroed(&out, CRC_OFFSET)?;
        put32(&mut out, CRC_OFFSET, crc);
        Ok(out)
    }

    /// Decode exactly CURSOR_BYTES. Header/reserved/CRC violations are
    /// `Invalid`; semantic phase-gate violations are `Conflict`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CURSOR_BYTES
            || le32(bytes, 0)? != MAGIC
            || le16(bytes, 4)? != VERSION
            || le16(bytes, 6)? != 0
            || bytes[11] != 0
            || bytes[72..92].iter().any(|&byte| byte != 0)
            || le32(bytes, CRC_OFFSET)? != crc32c_zeroed(bytes, CRC_OFFSET)?
        {
            return Err(Error::Invalid);
        }
        let cursor = Self {
            slot: le16(bytes, 8)?,
            slot_generation: le64(bytes, 32)?,
            root_drop_commit_lsn: le64(bytes, 24)?,
            batch_index: le32(bytes, 16)?,
            released_prefix: le32(bytes, 20)?,
            candidate_extents: le32(bytes, 12)?,
            union_digest: bytes[40..72].try_into().map_err(|_| Error::Invalid)?,
            phase: GcPhase::from_wire(bytes[10])?,
        };
        cursor.validate()?;
        Ok(cursor)
    }

    /// Phase gates of F06 §9.8.4 (candidate semantics, D7-pending):
    /// - slot < 8, slot_generation nonzero, candidate_extents ≤ 16 always;
    /// - Marking: no durable mark, no batch, no prefix, no union yet;
    /// - Deleting: durable mark committed (nonzero LSN), no release yet;
    /// - Releasing: mark + frozen union present, prefix ≤ batch bound;
    /// - Free: mark + union present and the final batch fully released
    ///   (`released_prefix == candidate_extents`); the owner additionally
    ///   owes external all-batches + checkpoint verification evidence.
    pub fn validate(&self) -> Result<(), Error> {
        if u32::from(self.slot) >= SNAPSHOT_SLOTS {
            return Err(Error::Invalid);
        }
        if self.slot_generation == 0 {
            return Err(Error::Invalid);
        }
        if self.candidate_extents > MAX_BATCH_EXTENTS {
            return Err(Error::Invalid);
        }
        match self.phase {
            GcPhase::Marking => {
                if self.root_drop_commit_lsn != 0
                    || self.batch_index != 0
                    || self.released_prefix != 0
                    || self.union_digest != [0; 32]
                {
                    return Err(Error::Conflict);
                }
            }
            GcPhase::Deleting => {
                if self.root_drop_commit_lsn == 0
                    || self.batch_index != 0
                    || self.released_prefix != 0
                {
                    return Err(Error::Conflict);
                }
            }
            GcPhase::Releasing => {
                if self.root_drop_commit_lsn == 0
                    || self.union_digest == [0; 32]
                    || self.released_prefix > self.candidate_extents
                {
                    return Err(Error::Conflict);
                }
            }
            GcPhase::Free => {
                if self.root_drop_commit_lsn == 0
                    || self.union_digest == [0; 32]
                    || self.released_prefix != self.candidate_extents
                {
                    return Err(Error::Conflict);
                }
            }
        }
        Ok(())
    }
}

/// Durable-advance gate for one (slot, slot_generation) obligation.
///
/// - Both cursors must validate; an identical cursor is idempotent Ok
///   (power-loss rebuild + same-key query).
/// - Slot identity may never change: a different slot or slot_generation
///   is a different obligation (slot reuse before Free is rejected).
/// - Phase only forward (Marking→Deleting→Releasing→Free); Free is
///   terminal. Forward jumps are admitted only when the target phase's
///   durable-evidence gates hold; the normal path is stepwise.
/// - `root_drop_commit_lsn` and `union_digest`, once nonzero, are
///   immutable for the whole obligation (commit binding / frozen roots).
/// - `batch_index` advances exactly +1, only from Releasing, and only
///   after the previous batch is fully released (`released_prefix ==
///   candidate_extents`). Within one batch the candidate set is frozen
///   once Releasing began; Marking/Deleting may still enumerate it.
/// - `released_prefix` is monotonic non-decreasing within a batch and
///   may advance only in Releasing/Free with the commit binding present
///   (NO release before commit). A batch advance restarts the prefix.
pub fn check_gc_advance(old: &GcCursor, new: &GcCursor) -> Result<(), Error> {
    old.validate()?;
    new.validate()?;
    if old == new {
        return Ok(());
    }
    if old.slot != new.slot || old.slot_generation != new.slot_generation {
        return Err(Error::Conflict);
    }
    if new.phase.rank() < old.phase.rank() || old.phase == GcPhase::Free {
        return Err(Error::Conflict);
    }
    if old.root_drop_commit_lsn != 0 && new.root_drop_commit_lsn != old.root_drop_commit_lsn {
        return Err(Error::Conflict);
    }
    if old.union_digest != [0; 32] && new.union_digest != old.union_digest {
        return Err(Error::Conflict);
    }
    if new.batch_index < old.batch_index {
        return Err(Error::Conflict);
    }
    if new.batch_index == old.batch_index {
        if matches!(old.phase, GcPhase::Releasing | GcPhase::Free)
            && new.candidate_extents != old.candidate_extents
        {
            return Err(Error::Conflict);
        }
        if new.released_prefix < old.released_prefix {
            return Err(Error::Conflict);
        }
    } else {
        // One batch at a time, only from Releasing, previous batch fully
        // released and committed; overflow fails closed.
        if old.phase != GcPhase::Releasing
            || old.batch_index.checked_add(1) != Some(new.batch_index)
            || old.released_prefix != old.candidate_extents
        {
            return Err(Error::Conflict);
        }
    }
    if new.released_prefix > old.released_prefix
        && (!matches!(new.phase, GcPhase::Releasing | GcPhase::Free)
            || new.root_drop_commit_lsn == 0
            || new.union_digest == [0; 32]
            || new.released_prefix > new.candidate_extents)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

// Local LE helpers: identical semantics to the private helpers of
// file_media_unified_v1 (which are not visible to sibling modules).
fn le16(b: &[u8], off: usize) -> Result<u16, Error> {
    let s = b.get(off..off + 2).ok_or(Error::Invalid)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], off: usize) -> Result<u32, Error> {
    let s = b.get(off..off + 4).ok_or(Error::Invalid)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], off: usize) -> Result<u64, Error> {
    let s = b.get(off..off + 8).ok_or(Error::Invalid)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSN: u64 = 100;
    const UNION: [u8; 32] = [0x5a; 32];

    fn cursor(
        phase: GcPhase,
        batch: u32,
        prefix: u32,
        extents: u32,
        union: [u8; 32],
        lsn: u64,
    ) -> GcCursor {
        GcCursor {
            slot: 3,
            slot_generation: 5,
            root_drop_commit_lsn: lsn,
            batch_index: batch,
            released_prefix: prefix,
            candidate_extents: extents,
            union_digest: union,
            phase,
        }
    }
    fn marking() -> GcCursor {
        cursor(GcPhase::Marking, 0, 0, 0, [0; 32], 0)
    }
    fn deleting() -> GcCursor {
        cursor(GcPhase::Deleting, 0, 0, 4, [0; 32], LSN)
    }
    fn releasing(batch: u32, prefix: u32, extents: u32) -> GcCursor {
        cursor(GcPhase::Releasing, batch, prefix, extents, UNION, LSN)
    }
    fn free(batch: u32, extents: u32) -> GcCursor {
        cursor(GcPhase::Free, batch, extents, extents, UNION, LSN)
    }
    /// Recompute the CRC after a deliberate mutation so the rejection is
    /// attributable to the mutated field, not to a broken checksum.
    fn reseal(mut bytes: [u8; CURSOR_BYTES]) -> [u8; CURSOR_BYTES] {
        let crc = crc32c_zeroed(&bytes, CRC_OFFSET).unwrap();
        put32(&mut bytes, CRC_OFFSET, crc);
        bytes
    }

    #[test]
    fn roundtrip_all_phases() {
        let cases = [
            marking(),
            deleting(),
            cursor(GcPhase::Deleting, 0, 0, 4, UNION, LSN),
            releasing(0, 0, 4),
            releasing(2, 16, 16),
            releasing(u32::MAX, 0, 0),
            free(2, 16),
            free(0, 0),
        ];
        for case in cases {
            let bytes = case.encode().unwrap();
            assert_eq!(GcCursor::decode(&bytes).unwrap(), case);
            assert_eq!(case.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn crc_tamper_rejected() {
        let bytes = releasing(0, 3, 4).encode().unwrap();
        let mut bad = bytes;
        bad[CRC_OFFSET] ^= 1;
        assert_eq!(GcCursor::decode(&bad), Err(Error::Invalid));
        // Payload flip without recomputing the CRC.
        let mut bad = bytes;
        bad[8] ^= 1;
        assert_eq!(GcCursor::decode(&bad), Err(Error::Invalid));
        let mut bad = bytes;
        bad[40] ^= 1;
        assert_eq!(GcCursor::decode(&bad), Err(Error::Invalid));
    }

    #[test]
    fn reserved_and_header_tamper_rejected() {
        let bytes = releasing(0, 3, 4).encode().unwrap();
        let mut bad = bytes;
        put16(&mut bad, 6, 1);
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        let mut bad = bytes;
        bad[11] = 1;
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        let mut bad = bytes;
        bad[72] = 1;
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        let mut bad = bytes;
        put32(&mut bad, 0, MAGIC ^ 1);
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        let mut bad = bytes;
        put16(&mut bad, 4, VERSION + 1);
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        let mut bad = bytes;
        bad[10] = 4;
        assert_eq!(GcCursor::decode(&reseal(bad)), Err(Error::Invalid));
        assert_eq!(
            GcCursor::decode(&bytes[..CURSOR_BYTES - 1]),
            Err(Error::Invalid)
        );
        assert_eq!(GcCursor::decode(&[]), Err(Error::Invalid));
        let mut long = [0u8; CURSOR_BYTES + 1];
        long[..CURSOR_BYTES].copy_from_slice(&bytes);
        assert_eq!(GcCursor::decode(&long), Err(Error::Invalid));
    }

    #[test]
    fn batch_bound_sixteen_enforced() {
        let bad = releasing(0, 0, 17);
        assert_eq!(bad.validate(), Err(Error::Invalid));
        assert_eq!(bad.encode(), Err(Error::Invalid));
        assert_eq!(check_gc_advance(&bad, &bad), Err(Error::Invalid));
        let mut bytes = releasing(0, 0, 16).encode().unwrap();
        put32(&mut bytes, 12, 17);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Invalid));
        // Slot and generation bounds.
        let mut bad = marking();
        bad.slot = 8;
        assert_eq!(bad.validate(), Err(Error::Invalid));
        let mut bad = marking();
        bad.slot_generation = 0;
        assert_eq!(bad.validate(), Err(Error::Invalid));
        let mut bytes = marking().encode().unwrap();
        put16(&mut bytes, 8, 8);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Invalid));
    }

    #[test]
    fn released_prefix_monotonic_within_batch() {
        let old = releasing(1, 3, 8);
        assert_eq!(
            check_gc_advance(&old, &releasing(1, 2, 8)),
            Err(Error::Conflict)
        );
        assert_eq!(check_gc_advance(&old, &releasing(1, 3, 8)), Ok(()));
        assert_eq!(check_gc_advance(&old, &releasing(1, 4, 8)), Ok(()));
        assert_eq!(releasing(1, 9, 8).validate(), Err(Error::Conflict));
        // Prefix regression across a batch boundary is a different batch:
        // the old batch must be complete first (covered in free_requires...).
    }

    #[test]
    fn phase_order_forward_only() {
        let regressions = [
            (deleting(), marking()),
            (releasing(0, 0, 4), deleting()),
            (free(0, 4), releasing(0, 4, 4)),
            (releasing(0, 0, 4), marking()),
            (free(0, 4), marking()),
            (free(0, 4), deleting()),
        ];
        for (old, new) in regressions {
            assert_eq!(check_gc_advance(&old, &new), Err(Error::Conflict));
        }
        assert_eq!(check_gc_advance(&marking(), &deleting()), Ok(()));
        assert_eq!(check_gc_advance(&deleting(), &releasing(0, 0, 4)), Ok(()));
        assert_eq!(check_gc_advance(&releasing(0, 4, 4), &free(0, 4)), Ok(()));
        // Free is terminal; only the identical cursor rebuilds Ok.
        let done = free(1, 8);
        assert_eq!(check_gc_advance(&done, &done), Ok(()));
        assert_eq!(check_gc_advance(&done, &free(1, 8)), Ok(()));
        // A forward jump is admitted only with the target's durable evidence.
        assert_eq!(check_gc_advance(&marking(), &releasing(0, 0, 4)), Ok(()));
        assert_eq!(
            check_gc_advance(&marking(), &cursor(GcPhase::Releasing, 0, 0, 4, UNION, 0)),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn same_key_idempotent_rebuild() {
        // Power loss: the durable record is rebuilt and queried by the
        // same (slot, slot_generation) key; the advance gate is idempotent.
        let live = releasing(2, 7, 16);
        let bytes = live.encode().unwrap();
        let rebuilt = GcCursor::decode(&bytes).unwrap();
        assert_eq!(rebuilt, live);
        assert_eq!(check_gc_advance(&live, &rebuilt), Ok(()));
        assert_eq!(check_gc_advance(&rebuilt, &live), Ok(()));
        let again = GcCursor::decode(&rebuilt.encode().unwrap()).unwrap();
        assert_eq!(again, live);
    }

    #[test]
    fn release_before_commit_rejected() {
        // No prefix may exist before the durable mark / frozen union.
        assert_eq!(
            cursor(GcPhase::Marking, 0, 1, 4, [0; 32], 0).validate(),
            Err(Error::Conflict)
        );
        assert_eq!(
            cursor(GcPhase::Deleting, 0, 1, 4, [0; 32], LSN).validate(),
            Err(Error::Conflict)
        );
        assert_eq!(
            cursor(GcPhase::Releasing, 0, 1, 4, [0; 32], LSN).validate(),
            Err(Error::Conflict)
        );
        assert_eq!(
            cursor(GcPhase::Releasing, 0, 1, 4, UNION, 0).validate(),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_gc_advance(
                &marking(),
                &cursor(GcPhase::Deleting, 0, 1, 4, [0; 32], LSN)
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_gc_advance(
                &deleting(),
                &cursor(GcPhase::Releasing, 0, 0, 4, [0; 32], LSN)
            ),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn slot_reuse_before_free_rejected() {
        let old = releasing(0, 3, 8);
        // Same slot, next generation: a different obligation, never an advance.
        let reused = GcCursor {
            slot_generation: 6,
            ..marking()
        };
        assert_eq!(check_gc_advance(&old, &reused), Err(Error::Conflict));
        let other_slot = GcCursor {
            slot: 4,
            ..marking()
        };
        assert_eq!(check_gc_advance(&old, &other_slot), Err(Error::Conflict));
        // Even after Free the old cursor cannot advance into a new identity.
        let done = free(0, 4);
        assert_eq!(check_gc_advance(&done, &reused), Err(Error::Conflict));
        let same_key_restart = GcCursor { ..marking() };
        assert_eq!(
            check_gc_advance(&done, &same_key_restart),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn root_drop_commit_lsn_binding() {
        let old = deleting();
        assert_eq!(
            check_gc_advance(&old, &cursor(GcPhase::Releasing, 0, 0, 4, UNION, LSN + 1)),
            Err(Error::Conflict)
        );
        assert_eq!(check_gc_advance(&old, &releasing(0, 0, 4)), Ok(()));
        // Marking may establish the binding once.
        assert_eq!(check_gc_advance(&marking(), &deleting()), Ok(()));
        let mid = releasing(1, 2, 8);
        assert_eq!(
            check_gc_advance(&mid, &cursor(GcPhase::Releasing, 1, 3, 8, UNION, LSN + 1)),
            Err(Error::Conflict)
        );
        assert_eq!(check_gc_advance(&mid, &releasing(1, 3, 8)), Ok(()));
    }

    #[test]
    fn union_digest_nonzero_in_releasing() {
        let bad = cursor(GcPhase::Releasing, 0, 0, 4, [0; 32], LSN);
        assert_eq!(bad.validate(), Err(Error::Conflict));
        assert_eq!(bad.encode(), Err(Error::Conflict));
        let mut bytes = releasing(0, 0, 4).encode().unwrap();
        bytes[40..72].fill(0);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Conflict));
        let bad_free = cursor(GcPhase::Free, 0, 4, 4, [0; 32], LSN);
        assert_eq!(bad_free.validate(), Err(Error::Conflict));
    }

    #[test]
    fn free_requires_all_batches_committed() {
        // Final batch not fully released: Free is premature.
        assert_eq!(
            cursor(GcPhase::Free, 1, 3, 8, UNION, LSN).validate(),
            Err(Error::Conflict)
        );
        // Batch advance with an incomplete previous batch.
        assert_eq!(
            check_gc_advance(&releasing(0, 3, 8), &releasing(1, 0, 8)),
            Err(Error::Conflict)
        );
        // Batch advance is only legal from Releasing.
        let empty_deleting = cursor(GcPhase::Deleting, 0, 0, 0, [0; 32], LSN);
        assert_eq!(
            check_gc_advance(&empty_deleting, &releasing(1, 0, 4)),
            Err(Error::Conflict)
        );
        // No batch skipping: exactly +1.
        assert_eq!(
            check_gc_advance(&releasing(0, 4, 4), &releasing(2, 0, 4)),
            Err(Error::Conflict)
        );
        // Batch index overflow fails closed.
        assert_eq!(
            check_gc_advance(&releasing(u32::MAX, 4, 4), &releasing(u32::MAX, 4, 4)),
            Ok(())
        );
        assert_eq!(
            check_gc_advance(&releasing(0, 4, 4), &releasing(1, 0, 8)),
            Ok(())
        );
    }

    #[test]
    fn batch_candidate_set_frozen_once_releasing() {
        let old = releasing(1, 2, 8);
        assert_eq!(
            check_gc_advance(&old, &releasing(1, 2, 9)),
            Err(Error::Conflict)
        );
        assert_eq!(check_gc_advance(&old, &releasing(1, 3, 8)), Ok(()));
        // A new batch may carry a new candidate count.
        assert_eq!(
            check_gc_advance(&releasing(0, 4, 4), &releasing(1, 0, 8)),
            Ok(())
        );
        // Pre-release enumeration (Marking/Deleting) may still set the count.
        assert_eq!(check_gc_advance(&marking(), &deleting()), Ok(()));
        assert_eq!(check_gc_advance(&deleting(), &releasing(0, 0, 8)), Ok(()));
    }

    #[test]
    fn union_digest_frozen_during_gc() {
        let other_union = [0x6b; 32];
        let old = releasing(0, 1, 4);
        assert_eq!(
            check_gc_advance(&old, &cursor(GcPhase::Releasing, 0, 2, 4, other_union, LSN)),
            Err(Error::Conflict)
        );
        // The union may be established at Deleting and must then persist.
        let marked = cursor(GcPhase::Deleting, 0, 0, 4, UNION, LSN);
        assert_eq!(check_gc_advance(&marked, &releasing(0, 0, 4)), Ok(()));
        assert_eq!(
            check_gc_advance(
                &marked,
                &cursor(GcPhase::Releasing, 0, 0, 4, other_union, LSN)
            ),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn full_lifecycle_walk_with_rebuilds() {
        let mut current = marking();
        let steps = [
            deleting(),
            releasing(0, 0, 4),
            releasing(0, 1, 4),
            releasing(0, 4, 4),
            releasing(1, 0, 8),
            releasing(1, 8, 8),
            free(1, 8),
        ];
        for next in steps {
            assert_eq!(check_gc_advance(&current, &next), Ok(()));
            // Every intermediate state survives a power-loss rebuild.
            let rebuilt = GcCursor::decode(&next.encode().unwrap()).unwrap();
            assert_eq!(rebuilt, next);
            assert_eq!(check_gc_advance(&current, &rebuilt), Ok(()));
            current = next;
        }
        assert_eq!(current.phase, GcPhase::Free);
        assert_eq!(check_gc_advance(&current, &current), Ok(()));
    }

    #[test]
    fn decode_rejects_semantic_violations_with_valid_crc() {
        // Deleting without the durable mark.
        let mut bytes = deleting().encode().unwrap();
        put64(&mut bytes, 24, 0);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Conflict));
        // Releasing prefix beyond the batch bound.
        let mut bytes = releasing(0, 8, 8).encode().unwrap();
        put32(&mut bytes, 20, 9);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Conflict));
        // Marking carrying a durable mark.
        let mut bytes = marking().encode().unwrap();
        put64(&mut bytes, 24, LSN);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Conflict));
        // Free with an unreleased tail.
        let mut bytes = free(0, 4).encode().unwrap();
        put32(&mut bytes, 20, 3);
        assert_eq!(GcCursor::decode(&reseal(bytes)), Err(Error::Conflict));
    }
}
