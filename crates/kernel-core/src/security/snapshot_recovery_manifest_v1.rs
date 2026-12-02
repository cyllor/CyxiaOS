//! D7-PENDING candidate: F06 §9.10.2 recovery manifest + segmented cursor.
//!
//! Authority: F06 §9.10.2 (恢复身份重建与跨事务状态机) and the D7 plan
//! `plans/d7-snapshot-media-freeze.md` lane T1. The design fixes the GEOMETRY
//! (seven recovery phases, a 224 x 8 B = 1792 B target-generation vector and a
//! segmented cursor carried inside the existing SnapshotProtectionStore
//! payload, with a per-field 4 KiB capacity proof); it does NOT fix the
//! field-level bytes. Every offset, the magic and the total size below are
//! therefore a D7-PENDING candidate proposal, in the same sense as the
//! SchemaManifest `Provisional` convention (see
//! `v0301_candidate::schema_manifest`): this module does NOT declare D7
//! frozen and does NOT open production restore. Production snapshot /
//! unified writable mounts stay closed; `decode_object_envelope`'s all-zero
//! pending-payload rule is untouched.
//!
//! # Coexistence with the D6 protection record (capacity proof)
//!
//! `snapshot_protection_candidate` (D6) uses 208 B of the 4 KiB protection
//! object: 40 B envelope (CRC at 32) + 168 B payload (retention deadlines,
//! protection generation, live_view_epoch, online age, flags, two digests).
//! This manifest is a candidate for the object's RESERVED region, proposed at
//! offset 208 (`PROTECTION_RESERVED_OFFSET`), i.e. `raw[208..2256]`:
//!
//! ```text
//! 4096 B protection object = 208 (D6 used) + 2048 (this manifest) + 1840 (left)
//! ```
//!
//! The compile-time assert `MANIFEST_BYTES + 208 <= 4096` proves coexistence.
//! Integration (relaxing the D6 decoder's all-zero tail check and wiring this
//! block into the object) is a documented D7 decision; this module does NOT
//! modify `snapshot_protection_candidate` and only produces/consumes the
//! fixed-size block. The remaining 1840 B plus every field below (CRC, valid
//! identity, recovery record, retention state) must be proven field-by-field
//! by D7 before any freeze; if the budget ever fails, restore stays closed
//! and a separate format change is required (no hidden extra system object).
//!
//! # Wire layout (little-endian, explicit offsets, copied arrays)
//!
//! ```text
//! off   size  field
//! 0     4     magic = MANIFEST_MAGIC (provisional, D7-pending)
//! 4     2     version = 1
//! 6     2     length = MANIFEST_BYTES (2048)
//! 8     4     crc32c over the whole block with this field zeroed
//! 12    4     reserved (zero)
//! 16    16    fs_uuid
//! 32    8     live_view_epoch
//! 40    8     protection_generation
//! 48    1     phase (RecoveryPhase discriminant 0..=6)
//! 49    7     reserved (zero)
//! 56    32    request_key_digest
//! 88    32    snapshot_key_digest
//! 120   32    authority_manifest_hash
//! 152   32    plan_digest
//! 184   1792  target_generations[224] (u64 each; [0] == 1 always)
//! 1976  4     cursor.segment
//! 1980  4     cursor.home_index
//! 1984  4     cursor.committed_homes
//! 1988  4     reserved (zero)
//! 1992  32    cursor.phase_digest
//! 2024  24    reserved tail (zero; D7 headroom inside the manifest)
//! total 2048  = MANIFEST_BYTES
//! ```
//!
//! # Frozen rules implemented here (F06 §9.10.2)
//!
//! * Phase machine: IDLE -> CLOSING -> PREPARED -> RESTORING -> VERIFYING ->
//!   PUBLISHED_CLOSED -> OPEN. `check_phase_advance` accepts only the next
//!   frozen phase, or the identical phase (idempotent re-persist during
//!   restart replay); skips and backward moves are rejected.
//! * Identity: non-root restored objects get
//!   `generation = max(current slot generation, history generation) + 1`
//!   (checked, no wrap); root inode 0 keeps the format-constrained
//!   generation 1 and is distinguished by the new `live_view_epoch` plus the
//!   EL1 cap/cache full-view fence. `target_generations[0] == 1` always.
//! * Restart / power loss: replay the SAME frozen mapping from the persistent
//!   cursor. `decode` + `validate` is the replay path; the persisted manifest
//!   is authoritative. Never regenerate target generations and never roll
//!   back committed segments: `check_cursor_advance` keeps `committed_homes`
//!   monotonic, allows only single-step segment advances backed by committed
//!   prefix progress, and treats an identical cursor as idempotent Ok.
//! * `cursor.phase_digest` binds the cursor state (and phase). The trusted
//!   recovery authority computes it over the frozen mapping inputs; the exact
//!   digest recipe is D7-pending. This module enforces the nonzero/zero
//!   rules and that a changed cursor carries a rebound digest.
//!
//! # L05-002 design-alignment note (registered difference, not a fix)
//!
//! Production restore currently uses a restricted SAME-IDENTITY projection
//! variant (`snapshot_restore_native_v1::project_inode_page`: generation =
//! max(current, history) WITHOUT +1, identities/ACLs/allocation preserved,
//! fail-closed otherwise; see
//! `docs/architecture-review/v0301-code-conformance/gaps/L05-f05-f06.md`,
//! L05-002 OPEN_BY_DESIGN). This module implements the DESIGN-LITERAL
//! candidate rule of §9.10.2 (non-root max+1 checked, root generation 1) and
//! registers the difference for the D7 projection-selection decision. It
//! does NOT change production restore and does NOT claim the variant is
//! ratified.
//!
//! # Conventions
//!
//! Bounded-ledger error mapping: `Error::Invalid` for malformed bytes/rules,
//! `Error::Conflict` for frozen-order or mapping-rule violations,
//! `Error::Exhausted` for checked generation overflow, `Error::Stale` for a
//! changed cursor presented with an un-rebound binding digest. No heap in the
//! codec (fixed arrays only); the parent `security/mod.rs` enforces
//! `#![forbid(unsafe_code)]`. CRC32C reuses the frozen
//! `file_media_v0199::crc32c_zeroed` helper (stored CRC field reads zero).

use super::Error;
use super::file_media_v0199::crc32c_zeroed;

/// Business inode count mirrored by the target-generation vector
/// (F06 §9.10.2 candidate: 224 x 8 B = 1792 B).
pub const TARGET_GENERATIONS: usize = 224;

/// Fixed encoded size of the recovery manifest candidate (D7-pending).
pub const MANIFEST_BYTES: usize = 2048;

/// PROVISIONAL magic, D7-pending (SchemaManifest `Provisional` convention).
/// CYX family ("CYRM" read big-endian, like the SNAP_* envelope magics);
/// checked against every existing 0x4359_xxxx u32 magic in the repo — no
/// collision. D7 may re-pin this value before any freeze.
pub const MANIFEST_MAGIC: u32 = 0x4359_524d;

const MANIFEST_VERSION: u16 = 1;

/// D6 `snapshot_protection_candidate::USED_BYTES` (private there): 40 B
/// envelope + 168 B payload. Mirrored, not imported; the D6 module is not
/// modified by this candidate.
pub const PROTECTION_USED_BYTES: usize = 208;
/// Proposed placement of this manifest inside the protection object's
/// reserved region (D7 decision, not wired): `raw[208..208+MANIFEST_BYTES]`.
pub const PROTECTION_RESERVED_OFFSET: usize = PROTECTION_USED_BYTES;
/// 4 KiB capacity left after the D6 record and this manifest; D7 must prove
/// its per-field allocation (retention state, recovery records, ...) before
/// any freeze.
pub const PROTECTION_REMAINING_BYTES: usize = 4096 - PROTECTION_USED_BYTES - MANIFEST_BYTES;

// Explicit wire offsets (see the module layout table).
const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_LENGTH: usize = 6;
const OFF_CRC: usize = 8;
const OFF_RESERVED_HEADER: usize = 12;
const OFF_FS_UUID: usize = 16;
const OFF_LIVE_VIEW_EPOCH: usize = 32;
const OFF_PROTECTION_GENERATION: usize = 40;
const OFF_PHASE: usize = 48;
const OFF_RESERVED_PHASE: usize = 49;
const OFF_REQUEST_KEY_DIGEST: usize = 56;
const OFF_SNAPSHOT_KEY_DIGEST: usize = 88;
const OFF_AUTHORITY_MANIFEST_HASH: usize = 120;
const OFF_PLAN_DIGEST: usize = 152;
const OFF_TARGET_GENERATIONS: usize = 184;
const OFF_CURSOR_SEGMENT: usize = 1976;
const OFF_CURSOR_HOME_INDEX: usize = 1980;
const OFF_CURSOR_COMMITTED_HOMES: usize = 1984;
const OFF_RESERVED_CURSOR: usize = 1988;
const OFF_CURSOR_PHASE_DIGEST: usize = 1992;
const OFF_RESERVED_TAIL: usize = 2024;

// Capacity proof: this manifest coexists with the existing 208 B D6 payload
// inside the single 4 KiB protection object (F06 §9.10.2 per-field budget).
const _: () = assert!(MANIFEST_BYTES + 208 <= 4096);
const _: () = assert!(TARGET_GENERATIONS * 8 == 1792);
const _: () = assert!(PROTECTION_USED_BYTES + MANIFEST_BYTES + PROTECTION_REMAINING_BYTES == 4096);
// Layout chain: every byte of the block is accounted for exactly once.
const _: () = assert!(OFF_MAGIC + 4 == OFF_VERSION);
const _: () = assert!(OFF_VERSION + 2 == OFF_LENGTH);
const _: () = assert!(OFF_LENGTH + 2 == OFF_CRC);
const _: () = assert!(OFF_CRC + 4 == OFF_RESERVED_HEADER);
const _: () = assert!(OFF_RESERVED_HEADER + 4 == OFF_FS_UUID);
const _: () = assert!(OFF_FS_UUID + 16 == OFF_LIVE_VIEW_EPOCH);
const _: () = assert!(OFF_LIVE_VIEW_EPOCH + 8 == OFF_PROTECTION_GENERATION);
const _: () = assert!(OFF_PROTECTION_GENERATION + 8 == OFF_PHASE);
const _: () = assert!(OFF_PHASE + 1 == OFF_RESERVED_PHASE);
const _: () = assert!(OFF_RESERVED_PHASE + 7 == OFF_REQUEST_KEY_DIGEST);
const _: () = assert!(OFF_REQUEST_KEY_DIGEST + 32 == OFF_SNAPSHOT_KEY_DIGEST);
const _: () = assert!(OFF_SNAPSHOT_KEY_DIGEST + 32 == OFF_AUTHORITY_MANIFEST_HASH);
const _: () = assert!(OFF_AUTHORITY_MANIFEST_HASH + 32 == OFF_PLAN_DIGEST);
const _: () = assert!(OFF_PLAN_DIGEST + 32 == OFF_TARGET_GENERATIONS);
const _: () = assert!(OFF_TARGET_GENERATIONS + TARGET_GENERATIONS * 8 == OFF_CURSOR_SEGMENT);
const _: () = assert!(OFF_CURSOR_SEGMENT + 4 == OFF_CURSOR_HOME_INDEX);
const _: () = assert!(OFF_CURSOR_HOME_INDEX + 4 == OFF_CURSOR_COMMITTED_HOMES);
const _: () = assert!(OFF_CURSOR_COMMITTED_HOMES + 4 == OFF_RESERVED_CURSOR);
const _: () = assert!(OFF_RESERVED_CURSOR + 4 == OFF_CURSOR_PHASE_DIGEST);
const _: () = assert!(OFF_CURSOR_PHASE_DIGEST + 32 == OFF_RESERVED_TAIL);
const _: () = assert!(OFF_RESERVED_TAIL + 24 == MANIFEST_BYTES);

/// The seven frozen recovery phases of F06 §9.10.2. Discriminants are the
/// wire byte values (candidate, D7-pending).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RecoveryPhase {
    Idle = 0,
    Closing = 1,
    Prepared = 2,
    Restoring = 3,
    Verifying = 4,
    PublishedClosed = 5,
    Open = 6,
}

impl RecoveryPhase {
    fn from_u8(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Idle),
            1 => Ok(Self::Closing),
            2 => Ok(Self::Prepared),
            3 => Ok(Self::Restoring),
            4 => Ok(Self::Verifying),
            5 => Ok(Self::PublishedClosed),
            6 => Ok(Self::Open),
            _ => Err(Error::Invalid),
        }
    }
}

/// Persistent segmented restore cursor (F06 §9.10.2 RESTORING: each segment
/// advances the durable cursor and phase in the same transaction; segments
/// beyond 128 home blocks must continue segmentation with a rebuildable
/// frozen mapping). `segment` is the current segment index, `home_index` the
/// position within that segment, `committed_homes` the global durable commit
/// count (never rolls back). `phase_digest` binds the cursor state; its
/// recipe is owned by the trusted recovery authority and D7-pending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentCursor {
    pub segment: u32,
    pub home_index: u32,
    pub committed_homes: u32,
    pub phase_digest: [u8; 32],
}

impl SegmentCursor {
    /// The only cursor shape valid in `RecoveryPhase::Idle`.
    pub const ZERO: Self = Self {
        segment: 0,
        home_index: 0,
        committed_homes: 0,
        phase_digest: [0; 32],
    };
}

/// Recovery preparation manifest (F06 §9.10.2): binds the original durable
/// request, snapshot key, current live_view_epoch, protection_generation,
/// authority manifest hash, per-slot target generations and the plan digest.
/// Candidate encoding for the protection object's reserved region; D7-pending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryManifest {
    pub fs_uuid: [u8; 16],
    pub phase: RecoveryPhase,
    pub request_key_digest: [u8; 32],
    pub snapshot_key_digest: [u8; 32],
    pub live_view_epoch: u64,
    pub protection_generation: u64,
    pub authority_manifest_hash: [u8; 32],
    pub target_generations: [u64; TARGET_GENERATIONS],
    pub cursor: SegmentCursor,
    pub plan_digest: [u8; 32],
}

impl RecoveryManifest {
    /// Semantic validation (no bytes involved).
    ///
    /// * `target_generations[0] == 1` always (root format constraint).
    /// * Phase != Idle: nonzero fs_uuid, live_view_epoch,
    ///   protection_generation and all binding digests (request key,
    ///   snapshot key, authority manifest hash, plan, cursor phase digest).
    /// * Phase == Idle: all binding digests zero and the cursor fully zero
    ///   (the empty state; identity fields may be zero or populated).
    ///
    /// Non-root vector entries may be 0 (empty slot keeps its current
    /// generation watermark); the max+1 rule itself is enforced by
    /// [`check_target_generation`] against the frozen mapping inputs.
    pub fn validate(&self) -> Result<(), Error> {
        if self.target_generations[0] != 1 {
            return Err(Error::Conflict);
        }
        if self.phase == RecoveryPhase::Idle {
            if self.request_key_digest != [0; 32]
                || self.snapshot_key_digest != [0; 32]
                || self.authority_manifest_hash != [0; 32]
                || self.plan_digest != [0; 32]
                || self.cursor != SegmentCursor::ZERO
            {
                return Err(Error::Invalid);
            }
        } else if self.fs_uuid == [0; 16]
            || self.live_view_epoch == 0
            || self.protection_generation == 0
            || self.request_key_digest == [0; 32]
            || self.snapshot_key_digest == [0; 32]
            || self.authority_manifest_hash == [0; 32]
            || self.plan_digest == [0; 32]
            || self.cursor.phase_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Canonical little-endian encoding into the fixed candidate block.
    /// Validates first; CRC32C covers the whole block with the CRC field
    /// zeroed (frozen baseline pattern). No heap allocation.
    pub fn encode(&self) -> Result<[u8; MANIFEST_BYTES], Error> {
        self.validate()?;
        let mut raw = [0u8; MANIFEST_BYTES];
        put32(&mut raw, OFF_MAGIC, MANIFEST_MAGIC);
        put16(&mut raw, OFF_VERSION, MANIFEST_VERSION);
        put16(&mut raw, OFF_LENGTH, MANIFEST_BYTES as u16);
        raw[OFF_FS_UUID..OFF_FS_UUID + 16].copy_from_slice(&self.fs_uuid);
        put64(&mut raw, OFF_LIVE_VIEW_EPOCH, self.live_view_epoch);
        put64(
            &mut raw,
            OFF_PROTECTION_GENERATION,
            self.protection_generation,
        );
        raw[OFF_PHASE] = self.phase as u8;
        raw[OFF_REQUEST_KEY_DIGEST..OFF_REQUEST_KEY_DIGEST + 32]
            .copy_from_slice(&self.request_key_digest);
        raw[OFF_SNAPSHOT_KEY_DIGEST..OFF_SNAPSHOT_KEY_DIGEST + 32]
            .copy_from_slice(&self.snapshot_key_digest);
        raw[OFF_AUTHORITY_MANIFEST_HASH..OFF_AUTHORITY_MANIFEST_HASH + 32]
            .copy_from_slice(&self.authority_manifest_hash);
        raw[OFF_PLAN_DIGEST..OFF_PLAN_DIGEST + 32].copy_from_slice(&self.plan_digest);
        for (i, generation) in self.target_generations.iter().enumerate() {
            put64(&mut raw, OFF_TARGET_GENERATIONS + i * 8, *generation);
        }
        put32(&mut raw, OFF_CURSOR_SEGMENT, self.cursor.segment);
        put32(&mut raw, OFF_CURSOR_HOME_INDEX, self.cursor.home_index);
        put32(
            &mut raw,
            OFF_CURSOR_COMMITTED_HOMES,
            self.cursor.committed_homes,
        );
        raw[OFF_CURSOR_PHASE_DIGEST..OFF_CURSOR_PHASE_DIGEST + 32]
            .copy_from_slice(&self.cursor.phase_digest);
        let crc = crc32c_zeroed(&raw, OFF_CRC)?;
        put32(&mut raw, OFF_CRC, crc);
        Ok(raw)
    }

    /// Strict decode of the fixed candidate block: exact length, magic,
    /// version, length field, reserved-zero regions, known phase
    /// discriminant, CRC32C, then semantic validation. This is the restart
    /// replay entry: the persisted bytes are authoritative; nothing here
    /// regenerates target generations or rolls back committed segments.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != MANIFEST_BYTES
            || le32(bytes, OFF_MAGIC)? != MANIFEST_MAGIC
            || le16(bytes, OFF_VERSION)? != MANIFEST_VERSION
            || le16(bytes, OFF_LENGTH)? != MANIFEST_BYTES as u16
            || bytes[OFF_RESERVED_HEADER..OFF_RESERVED_HEADER + 4]
                .iter()
                .any(|&v| v != 0)
            || bytes[OFF_RESERVED_PHASE..OFF_RESERVED_PHASE + 7]
                .iter()
                .any(|&v| v != 0)
            || bytes[OFF_RESERVED_CURSOR..OFF_RESERVED_CURSOR + 4]
                .iter()
                .any(|&v| v != 0)
            || bytes[OFF_RESERVED_TAIL..MANIFEST_BYTES]
                .iter()
                .any(|&v| v != 0)
            || bytes[OFF_PHASE] > RecoveryPhase::Open as u8
            || le32(bytes, OFF_CRC)? != crc32c_zeroed(bytes, OFF_CRC)?
        {
            return Err(Error::Invalid);
        }
        let mut target_generations = [0u64; TARGET_GENERATIONS];
        for (i, generation) in target_generations.iter_mut().enumerate() {
            *generation = le64(bytes, OFF_TARGET_GENERATIONS + i * 8)?;
        }
        let manifest = Self {
            fs_uuid: bytes[OFF_FS_UUID..OFF_FS_UUID + 16]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            phase: RecoveryPhase::from_u8(bytes[OFF_PHASE])?,
            request_key_digest: bytes[OFF_REQUEST_KEY_DIGEST..OFF_REQUEST_KEY_DIGEST + 32]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            snapshot_key_digest: bytes[OFF_SNAPSHOT_KEY_DIGEST..OFF_SNAPSHOT_KEY_DIGEST + 32]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            live_view_epoch: le64(bytes, OFF_LIVE_VIEW_EPOCH)?,
            protection_generation: le64(bytes, OFF_PROTECTION_GENERATION)?,
            authority_manifest_hash: bytes
                [OFF_AUTHORITY_MANIFEST_HASH..OFF_AUTHORITY_MANIFEST_HASH + 32]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            target_generations,
            cursor: SegmentCursor {
                segment: le32(bytes, OFF_CURSOR_SEGMENT)?,
                home_index: le32(bytes, OFF_CURSOR_HOME_INDEX)?,
                committed_homes: le32(bytes, OFF_CURSOR_COMMITTED_HOMES)?,
                phase_digest: bytes[OFF_CURSOR_PHASE_DIGEST..OFF_CURSOR_PHASE_DIGEST + 32]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            },
            plan_digest: bytes[OFF_PLAN_DIGEST..OFF_PLAN_DIGEST + 32]
                .try_into()
                .map_err(|_| Error::Invalid)?,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Phase advance gate (F06 §9.10.2 frozen order). Only the immediate next
/// phase is a legal advance; the identical phase is an idempotent re-persist
/// (restart replay of the same frozen mapping). Skips and backward moves are
/// rejected with `Error::Conflict`.
pub fn check_phase_advance(old: RecoveryPhase, new: RecoveryPhase) -> Result<(), Error> {
    let (o, n) = (old as u8, new as u8);
    if n == o || n == o + 1 {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

/// Target-generation rule (F06 §9.10.2, design-literal candidate; see the
/// module's L05-002 note). Index 0 (root inode 0) must keep generation 1
/// regardless of slot/history state. Every other index must equal
/// `max(current, history).checked_add(1)`; overflow is rejected with
/// `Error::Exhausted` (no wrap), a mismatching target with `Error::Conflict`,
/// an out-of-range index with `Error::Invalid`.
pub fn check_target_generation(
    index: usize,
    current: u64,
    history: u64,
    target: u64,
) -> Result<(), Error> {
    if index >= TARGET_GENERATIONS {
        return Err(Error::Invalid);
    }
    if index == 0 {
        return if target == 1 {
            Ok(())
        } else {
            Err(Error::Conflict)
        };
    }
    let expected = current
        .max(history)
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    if target != expected {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Segmented-cursor advance gate (F06 §9.10.2 restart/replay rules).
///
/// * An identical cursor is idempotent Ok (same-key replay after power loss).
/// * `committed_homes` is monotonic: a committed prefix never regresses.
/// * `segment` never regresses and may advance by exactly one step, and only
///   when `committed_homes` strictly advanced (committed prefix progress).
/// * Within the same segment `home_index` is monotonic.
/// * Any cursor change must carry a rebound `phase_digest`; presenting a
///   changed cursor with the old binding digest is `Error::Stale`.
///
/// Ordering violations return `Error::Conflict`; segment counter exhaustion
/// returns `Error::Exhausted`.
pub fn check_cursor_advance(old: &SegmentCursor, new: &SegmentCursor) -> Result<(), Error> {
    if old == new {
        return Ok(());
    }
    if new.committed_homes < old.committed_homes || new.segment < old.segment {
        return Err(Error::Conflict);
    }
    if new.segment > old.segment {
        if new.segment != old.segment.checked_add(1).ok_or(Error::Exhausted)? {
            return Err(Error::Conflict);
        }
        if new.committed_homes == old.committed_homes {
            return Err(Error::Conflict);
        }
    } else if new.home_index < old.home_index {
        return Err(Error::Conflict);
    }
    if new.phase_digest == old.phase_digest {
        return Err(Error::Stale);
    }
    Ok(())
}

// Private LE helpers, same shape as the sibling codecs (file_media_unified_v1
// keeps its own private copies; nothing here takes unaligned references).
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

    fn sample() -> RecoveryManifest {
        let mut target_generations = [0u64; TARGET_GENERATIONS];
        target_generations[0] = 1;
        for (i, generation) in target_generations.iter_mut().enumerate().skip(1) {
            *generation = i as u64 + 1;
        }
        RecoveryManifest {
            fs_uuid: [0x11; 16],
            phase: RecoveryPhase::Restoring,
            request_key_digest: [0x21; 32],
            snapshot_key_digest: [0x22; 32],
            live_view_epoch: 7,
            protection_generation: 3,
            authority_manifest_hash: [0x23; 32],
            target_generations,
            cursor: SegmentCursor {
                segment: 2,
                home_index: 5,
                committed_homes: 261,
                phase_digest: [0x25; 32],
            },
            plan_digest: [0x24; 32],
        }
    }

    fn idle() -> RecoveryManifest {
        let mut target_generations = [0u64; TARGET_GENERATIONS];
        target_generations[0] = 1;
        RecoveryManifest {
            fs_uuid: [0; 16],
            phase: RecoveryPhase::Idle,
            request_key_digest: [0; 32],
            snapshot_key_digest: [0; 32],
            live_view_epoch: 0,
            protection_generation: 0,
            authority_manifest_hash: [0; 32],
            target_generations,
            cursor: SegmentCursor::ZERO,
            plan_digest: [0; 32],
        }
    }

    /// Re-seal the CRC after a deliberate field tamper so the test isolates
    /// the targeted rule instead of tripping the CRC check first.
    fn reseal(raw: &mut [u8; MANIFEST_BYTES]) {
        let crc = crc32c_zeroed(raw, OFF_CRC).unwrap();
        put32(raw, OFF_CRC, crc);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let manifest = sample();
        let raw = manifest.encode().unwrap();
        assert_eq!(raw.len(), MANIFEST_BYTES);
        assert_eq!(RecoveryManifest::decode(&raw).unwrap(), manifest);
        let idle_raw = idle().encode().unwrap();
        assert_eq!(RecoveryManifest::decode(&idle_raw).unwrap(), idle());
    }

    #[test]
    fn decode_rejects_wrong_length() {
        let raw = sample().encode().unwrap();
        assert!(RecoveryManifest::decode(&raw[..MANIFEST_BYTES - 1]).is_err());
        assert!(RecoveryManifest::decode(&[]).is_err());
        assert!(RecoveryManifest::decode(&[0u8; 4096]).is_err());
    }

    #[test]
    fn crc_tamper_rejected() {
        let raw = sample().encode().unwrap();
        let mut payload_tampered = raw;
        payload_tampered[OFF_TARGET_GENERATIONS + 100] ^= 0xff;
        assert_eq!(
            RecoveryManifest::decode(&payload_tampered),
            Err(Error::Invalid)
        );
        let mut crc_tampered = raw;
        crc_tampered[OFF_CRC] ^= 1;
        assert_eq!(RecoveryManifest::decode(&crc_tampered), Err(Error::Invalid));
    }

    #[test]
    fn header_magic_version_length_rejected() {
        let raw = sample().encode().unwrap();
        let mut bad = raw;
        bad[OFF_MAGIC] ^= 1;
        assert!(RecoveryManifest::decode(&bad).is_err());
        let mut bad = raw;
        put16(&mut bad, OFF_VERSION, 2);
        assert!(RecoveryManifest::decode(&bad).is_err());
        let mut bad = raw;
        put16(&mut bad, OFF_LENGTH, (MANIFEST_BYTES - 1) as u16);
        assert!(RecoveryManifest::decode(&bad).is_err());
    }

    #[test]
    fn reserved_zero_enforced() {
        let raw = sample().encode().unwrap();
        for off in [
            OFF_RESERVED_HEADER,
            OFF_RESERVED_PHASE,
            OFF_RESERVED_CURSOR,
            OFF_RESERVED_TAIL,
            MANIFEST_BYTES - 1,
        ] {
            let mut bad = raw;
            bad[off] = 1;
            reseal(&mut bad);
            assert_eq!(RecoveryManifest::decode(&bad), Err(Error::Invalid));
        }
    }

    #[test]
    fn unknown_phase_discriminant_rejected() {
        let raw = sample().encode().unwrap();
        for value in [7u8, 255] {
            let mut bad = raw;
            bad[OFF_PHASE] = value;
            reseal(&mut bad);
            assert_eq!(RecoveryManifest::decode(&bad), Err(Error::Invalid));
        }
    }

    #[test]
    fn phase_advance_only_along_frozen_order() {
        let order = [
            RecoveryPhase::Idle,
            RecoveryPhase::Closing,
            RecoveryPhase::Prepared,
            RecoveryPhase::Restoring,
            RecoveryPhase::Verifying,
            RecoveryPhase::PublishedClosed,
            RecoveryPhase::Open,
        ];
        for pair in order.windows(2) {
            assert_eq!(check_phase_advance(pair[0], pair[1]), Ok(()));
        }
        // Identical phase: idempotent re-persist during restart replay.
        for phase in order {
            assert_eq!(check_phase_advance(phase, phase), Ok(()));
        }
        // Skips.
        assert_eq!(
            check_phase_advance(RecoveryPhase::Idle, RecoveryPhase::Prepared),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_phase_advance(RecoveryPhase::Closing, RecoveryPhase::Restoring),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_phase_advance(RecoveryPhase::Idle, RecoveryPhase::Open),
            Err(Error::Conflict)
        );
        // Backward.
        assert_eq!(
            check_phase_advance(RecoveryPhase::Open, RecoveryPhase::PublishedClosed),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_phase_advance(RecoveryPhase::Prepared, RecoveryPhase::Idle),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_phase_advance(RecoveryPhase::Restoring, RecoveryPhase::Closing),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn target_generation_non_root_max_plus_one() {
        assert_eq!(check_target_generation(5, 10, 7, 11), Ok(()));
        assert_eq!(check_target_generation(5, 7, 10, 11), Ok(()));
        assert_eq!(check_target_generation(5, 10, 10, 11), Ok(()));
        assert_eq!(check_target_generation(223, 0, 0, 1), Ok(()));
        // Same-identity projection (the L05-002 production variant) is NOT
        // the design-literal rule: max without +1 must be rejected here.
        assert_eq!(check_target_generation(5, 10, 7, 10), Err(Error::Conflict));
        assert_eq!(check_target_generation(5, 10, 7, 12), Err(Error::Conflict));
        assert_eq!(check_target_generation(224, 1, 1, 2), Err(Error::Invalid));
    }

    #[test]
    fn target_generation_overflow_rejected() {
        assert_eq!(
            check_target_generation(5, u64::MAX, 0, 0),
            Err(Error::Exhausted)
        );
        assert_eq!(
            check_target_generation(5, u64::MAX, u64::MAX, 1),
            Err(Error::Exhausted)
        );
        // Boundary: MAX-1 still advances to MAX without wrapping.
        assert_eq!(
            check_target_generation(5, u64::MAX - 1, 0, u64::MAX),
            Ok(())
        );
    }

    #[test]
    fn target_generation_root_must_be_one() {
        assert_eq!(check_target_generation(0, 99, 99, 1), Ok(()));
        assert_eq!(check_target_generation(0, 0, 0, 1), Ok(()));
        assert_eq!(check_target_generation(0, 5, 5, 6), Err(Error::Conflict));
        assert_eq!(check_target_generation(0, 0, 0, 0), Err(Error::Conflict));
    }

    #[test]
    fn validate_root_generation_always_one() {
        for phase in [RecoveryPhase::Idle, RecoveryPhase::Restoring] {
            let mut manifest = if phase == RecoveryPhase::Idle {
                idle()
            } else {
                sample()
            };
            manifest.target_generations[0] = 0;
            assert_eq!(manifest.validate(), Err(Error::Conflict));
            manifest.target_generations[0] = 2;
            assert_eq!(manifest.validate(), Err(Error::Conflict));
            assert!(manifest.encode().is_err());
        }
    }

    #[test]
    fn validate_idle_zero_digests_and_cursor() {
        assert_eq!(idle().validate(), Ok(()));
        let mut manifest = idle();
        manifest.plan_digest = [1; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = idle();
        manifest.request_key_digest = [1; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = idle();
        manifest.cursor.segment = 1;
        assert!(manifest.validate().is_err());
        let mut manifest = idle();
        manifest.cursor.phase_digest = [1; 32];
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn validate_active_nonzero_identity_and_bindings() {
        assert_eq!(sample().validate(), Ok(()));
        let mut manifest = sample();
        manifest.fs_uuid = [0; 16];
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.live_view_epoch = 0;
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.protection_generation = 0;
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.request_key_digest = [0; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.snapshot_key_digest = [0; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.authority_manifest_hash = [0; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.plan_digest = [0; 32];
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.cursor.phase_digest = [0; 32];
        assert!(manifest.validate().is_err());
        assert!(manifest.encode().is_err());
    }

    #[test]
    fn cursor_same_key_idempotent() {
        let cursor = sample().cursor;
        assert_eq!(check_cursor_advance(&cursor, &cursor), Ok(()));
    }

    #[test]
    fn cursor_committed_prefix_never_regresses() {
        let old = sample().cursor;
        let mut new = old;
        new.committed_homes = old.committed_homes - 1;
        new.home_index = old.home_index + 1;
        new.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &new), Err(Error::Conflict));
        // Even a segment advance cannot mask a committed regression.
        let mut new = old;
        new.segment = old.segment + 1;
        new.committed_homes = old.committed_homes - 1;
        new.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &new), Err(Error::Conflict));
    }

    #[test]
    fn cursor_segment_advance_requires_committed_prefix() {
        let old = sample().cursor;
        // Legal: one segment forward with committed prefix progress.
        let mut new = old;
        new.segment = old.segment + 1;
        new.home_index = 0;
        new.committed_homes = old.committed_homes + 128;
        new.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &new), Ok(()));
        // No committed progress: rejected.
        let mut stalled = new;
        stalled.committed_homes = old.committed_homes;
        assert_eq!(check_cursor_advance(&old, &stalled), Err(Error::Conflict));
        // Skipping a segment: rejected.
        let mut skipped = new;
        skipped.segment = old.segment + 2;
        skipped.committed_homes = old.committed_homes + 256;
        assert_eq!(check_cursor_advance(&old, &skipped), Err(Error::Conflict));
        // Backward segment: rejected.
        let mut backward = old;
        backward.segment = old.segment - 1;
        backward.committed_homes = old.committed_homes + 1;
        backward.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &backward), Err(Error::Conflict));
    }

    #[test]
    fn cursor_home_index_monotonic_within_segment() {
        let old = sample().cursor;
        let mut new = old;
        new.home_index = old.home_index + 1;
        new.committed_homes = old.committed_homes + 1;
        new.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &new), Ok(()));
        let mut regressed = new;
        regressed.home_index = old.home_index - 1;
        assert_eq!(check_cursor_advance(&old, &regressed), Err(Error::Conflict));
    }

    #[test]
    fn cursor_changed_state_requires_rebound_digest() {
        let old = sample().cursor;
        let mut new = old;
        new.committed_homes = old.committed_homes + 1;
        // Counters moved but the binding digest did not: stale binding.
        assert_eq!(check_cursor_advance(&old, &new), Err(Error::Stale));
        new.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &new), Ok(()));
        // Digest-only rebind at unchanged counters (e.g. phase transition at
        // the same cursor position) is legal.
        let mut rebind = old;
        rebind.phase_digest = [0x26; 32];
        assert_eq!(check_cursor_advance(&old, &rebind), Ok(()));
    }

    #[test]
    fn capacity_proof_and_layout_accounting() {
        // Coexistence with the existing 208 B D6 payload inside 4 KiB.
        assert!(MANIFEST_BYTES + 208 <= 4096);
        assert_eq!(PROTECTION_USED_BYTES, 208);
        assert_eq!(PROTECTION_RESERVED_OFFSET, 208);
        assert_eq!(
            PROTECTION_USED_BYTES + MANIFEST_BYTES + PROTECTION_REMAINING_BYTES,
            4096
        );
        assert_eq!(PROTECTION_REMAINING_BYTES, 1840);
        // Design geometry: 224 x 8 B = 1792 B vector.
        assert_eq!(TARGET_GENERATIONS, 224);
        assert_eq!(TARGET_GENERATIONS * 8, 1792);
        assert_eq!(OFF_TARGET_GENERATIONS + 1792, OFF_CURSOR_SEGMENT);
        assert_eq!(OFF_RESERVED_TAIL + 24, MANIFEST_BYTES);
        assert_eq!(MANIFEST_BYTES, 2048);
    }

    #[test]
    fn restart_replay_is_deterministic_and_idempotent() {
        let manifest = sample();
        let first = manifest.encode().unwrap();
        let replayed = RecoveryManifest::decode(&first).unwrap();
        // Replay never regenerates target generations: byte-identical re-encode.
        assert_eq!(replayed.encode().unwrap(), first);
        assert_eq!(replayed.target_generations, manifest.target_generations);
        // Same-phase / same-cursor replay gates accept the persisted state.
        assert_eq!(check_phase_advance(replayed.phase, replayed.phase), Ok(()));
        assert_eq!(
            check_cursor_advance(&replayed.cursor, &replayed.cursor),
            Ok(())
        );
    }
}
