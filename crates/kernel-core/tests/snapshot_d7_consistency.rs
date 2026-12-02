#![cfg(feature = "v0301-candidate")]
//! T6 — D7 CONSISTENCY INTEGRATION gate for the snapshot-media byte-contract
//! work (external review finding: D7 快照介质字节级契约未冻结). Registers the
//! snapshot media schemas into the machine SchemaManifest, binds the
//! 8-object map <-> envelope magics <-> codec constants, checks the T4
//! golden fixture is present and well-formed, and asserts D7-pending
//! honesty: production mounts stay closed and NOTHING here declares a
//! D7/G1 freeze.
//!
//! Authority: plans/d7-snapshot-media-freeze.md (T6 lane), F06 §9.8.1 /
//! §9.9 / §9.10.2 / §9.8.4 / §9.10, docs/design/v0.20-g1-media-freeze.md
//! D1.2/D1.5 (ratified map + envelope).
//!
//! HONESTY STANCE (plan 治理边界): this file builds infrastructure and
//! candidate-encoding bindings. It is NOT a D7 freeze declaration and NOT
//! a G1 freeze declaration. `SchemaStatus::Locked` below means only "the
//! D1.5 envelope header bytes are design-pinned AND bound to the production
//! codec"; every schema whose field-level bytes F06 §9.9/§9.10.2 leave to
//! D7 carries `Provisional` — including the three new candidate modules,
//! whose own module docs explicitly mark their bytes D7-pending.
//! `decode_object_envelope`'s all-zero payload enforcement and the closed
//! write gate are asserted UNCHANGED (test 10): candidate encodings !=
//! opened production mounts. Power-loss / tear / real-FLUSH runtime
//! evidence remains G4 (VO-L05-1..7); no runtime PASS is claimed here.
//!
//! CONTRACT ALIGNMENT:
//! * T1 (snapshot_recovery_manifest_v1), T2 (snapshot_gc_cursor_v1) and
//!   T5 (snapshot_migration_wire_v1) LANDED while this file was written;
//!   the tests below bind their REAL public APIs (read from source):
//!   - T1 `check_phase_advance` accepts the next frozen phase OR the
//!     identical phase (idempotent re-persist during restart replay);
//!     skips/backward -> `Conflict`. `check_target_generation`: root
//!     (index 0) target always 1 (`Conflict` otherwise); non-root checked
//!     `max(current, history) + 1` (`Conflict` mismatch, `Exhausted`
//!     overflow, `Invalid` out-of-range index). `check_cursor_advance`
//!     takes REFERENCES and enforces committed-prefix monotonicity,
//!     single-step segment advance backed by commit progress, and a
//!     rebound `phase_digest` on any change (`Stale` otherwise).
//!   - T2 `check_gc_advance(old: &GcCursor, new: &GcCursor)` validates
//!     both cursors, is idempotent on identical cursors, forward-only
//!     (Free terminal), admits forward jumps ONLY with the target phase's
//!     durable-evidence gates, and keeps the commit binding immutable.
//!     `validate(&self)` enforces the per-phase evidence rules and the
//!     <=16-extent batch bound (`MAX_BATCH_EXTENTS`).
//!   - T5 `encode_witness`/`decode_witness` carry the frozen component
//!     headers byte-for-byte; framing violations are `Invalid`.
//! * T3 (media_independent_validator_v1) and T4 (golden fixture) were NOT
//!   landed when this file was written; those two tests code against the
//!   plan's fixed contracts: `ValidationError::Size` is the wrong-size
//!   variant (the brief pins `Err(Size)`; the plan only says "bounded
//!   enum, per class"), and `tools/fixtures/v0301-unified-golden.sha256`
//!   is created by the T4 lane — `include_str!` requires its presence at
//!   compile time. Hash VALUE equality against the regenerated image is
//!   T4's test; here only existence + well-formedness (test 8).
//! * Private production constants are transcribed as cited literals per
//!   the S1 schema_manifest convention (catalog payload MAGIC 0x43594344,
//!   request RECORD_MAGIC 0x43594652, protection PAYLOAD_BYTES 168 /
//!   USED_BYTES 208, GC cursor MAGIC 0x43594743) and, where cheap,
//!   additionally bound BEHAVIORALLY through the real encoders (tests 6
//!   and 11), so drift fails a test instead of silently rewriting the
//!   registration.
//! * Error convention: SchemaManifest uses `control_plane::Error` (digest
//!   conflict -> `Invalid`, no `Conflict` variant); the security gates use
//!   `security::Error`. Variants are pinned exactly where the landed
//!   source pins them.

use cyxia_kernel_core::control_plane::Error as CpError;
use cyxia_kernel_core::security::Error as SecError;
use cyxia_kernel_core::security::boot_epoch_v1::BootEpochStoreV1;
use cyxia_kernel_core::security::file_index_v0199::SecurityStateStoreV2;
use cyxia_kernel_core::security::file_media_unified_v1::{
    ACL_INODE, BASELINE_SYSTEM_BLOCKS, BASELINE_SYSTEM_OBJECTS, BOOT_INODE, BUSINESS_INODES,
    CANONICAL_BUSINESS_START, CATALOG_INODE, DATA_START, ENVELOPE_BYTES, ENVELOPE_VERSION,
    MigrationWitness, PROTECTION_INODE, RECEIPTS_INODE, REQUEST_INODE, RESERVED_INODE_START,
    ROOT_INODE, RetainedSnapshot, SECURITY_INODE, SLOT_DESCRIPTOR_BLOCKS, SLOT_INODE,
    SLOT_MIRROR_BLOCKS, SNAP_CATALOG_MAGIC, SNAP_PROTECTION_MAGIC, SNAP_REQUEST_MAGIC,
    SNAP_SLOT_MAGIC, SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START,
    SNAPSHOT_SLOT_START, SNAPSHOT_SLOTS, SNAPSHOT_STRIDE, SNAPSHOT_SYSTEM_BLOCKS, SUPER_BYTES,
    SYSTEM_INODE_START, SlotContinuity, UNIFIED_SYSTEM_BLOCKS, UNIFIED_SYSTEM_OBJECTS,
    UnifiedSystemKind, UnifiedSystemObject,
    catalog_candidate::{CatalogEntry, CatalogRecord},
    check_migration_continuity, decode_object_envelope, encode_object_envelope, open_writes_gate,
    protection_candidate::{ProtectionRecord, RestorePhase},
    validate_unified_system_map,
};
use cyxia_kernel_core::security::file_media_v0199::crc32c_zeroed;
use cyxia_kernel_core::security::media_independent_validator_v1::{
    ValidationError, validate_image,
};
use cyxia_kernel_core::security::snapshot_gc_cursor_v1::{
    CURSOR_BYTES, GcCursor, GcPhase, MAX_BATCH_EXTENTS, check_gc_advance,
};
use cyxia_kernel_core::security::snapshot_migration_wire_v1::{
    WITNESS_BYTES, WITNESS_MAGIC, WITNESS_VERSION, decode_witness, encode_witness,
};
use cyxia_kernel_core::security::snapshot_recovery_manifest_v1::{
    MANIFEST_BYTES, MANIFEST_MAGIC, PROTECTION_USED_BYTES as T1_PROTECTION_USED_BYTES,
    RecoveryManifest, RecoveryPhase, SegmentCursor, TARGET_GENERATIONS, check_cursor_advance,
    check_phase_advance, check_target_generation,
};
use cyxia_kernel_core::security::snapshot_request_store_v1::{
    RECORD_BYTES, RECORDS, WATERMARK_BYTES, Watermark,
};
use cyxia_kernel_core::security::snapshot_service_v4::{
    FILE_REQ_KEY_BYTES, FileReqKey, PRINCIPALS, SNAPSHOT_KEY_BYTES, SnapshotKey,
};
use cyxia_kernel_core::v0301_candidate::schema_manifest::{
    FieldKind, FieldSpec, SchemaEntry, SchemaManifest, SchemaStatus, spec_digest, v0301_inventory,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Transcribed PRIVATE production constants (S1 convention: cited literals,
// not importable; drift is caught behaviorally in tests 6/11 and by the
// S4/S5 golden-vector lanes, not at compile time).
// ---------------------------------------------------------------------------

/// `snapshot_catalog_candidate.rs` private `const MAGIC: u32 = 0x4359_4344`.
/// This is the CATALOG PAYLOAD magic (inside the envelope, offset 40). The
/// SchemaManifest registration uses the ENVELOPE magic SNAP_CATALOG_MAGIC
/// (0x43594143) from file_media_unified_v1 — the two are deliberately
/// distinct words at distinct offsets (test 11 binds both).
const CATALOG_PAYLOAD_MAGIC: u32 = 0x4359_4344;
/// `snapshot_request_store_v1.rs` private `const RECORD_MAGIC: u32`.
const REQUEST_RECORD_MAGIC: u32 = 0x4359_4652;
/// `snapshot_protection_candidate.rs` private `const PAYLOAD_BYTES: u16`.
const PROTECTION_PAYLOAD_BYTES: u16 = 168;
/// `snapshot_protection_candidate.rs` private `const USED_BYTES: usize`.
/// T1 exports a public mirror (`T1_PROTECTION_USED_BYTES`); the const block
/// cross-binds the two, and test 11 binds the D6 decoder behaviorally.
const PROTECTION_USED_BYTES: usize = 208;
/// `snapshot_gc_cursor_v1.rs` private `const MAGIC: u32 = 0x4359_4743`
/// ("CYGC" in byte order; PROVISIONAL, D7-pending — outside the 0x4359
/// CYX family by the candidate module's own choice). Bound behaviorally
/// through `GcCursor::encode` in test 6.
const GC_CURSOR_MAGIC: u32 = 0x4359_4743;

/// T4 golden-image hash fixture (ASCII hex + newline). Created by the T4
/// lane; hash VALUE equality is asserted there, not here.
const GOLDEN_SHA256: &str = include_str!("../../../tools/fixtures/v0301-unified-golden.sha256");

const UUID: [u8; 16] = *b"CYX-D7-T6-CONS01";

// ---------------------------------------------------------------------------
// Compile-time cross-binding: the REAL production constants must equal the
// ratified geometry (F06 §9.8.1, design D1.2/D1.5, F06 §9.9). Any drift
// fails the build before a single test runs.
// ---------------------------------------------------------------------------
const _: () = {
    // Ratified system inode segment 224..231; 232..255 stay reserved.
    assert!(SYSTEM_INODE_START == 224 && RESERVED_INODE_START == 232);
    assert!(CATALOG_INODE == 224 && BOOT_INODE == 225);
    assert!(SLOT_INODE == 226 && PROTECTION_INODE == 227);
    assert!(REQUEST_INODE == 228 && RECEIPTS_INODE == 229);
    assert!(ACL_INODE == 230 && SECURITY_INODE == 231);
    assert!(BUSINESS_INODES == 224 && ROOT_INODE == 0);
    // D7 fixed first blocks and range adjacency.
    assert!(SNAPSHOT_CATALOG_BLOCK == 4131);
    assert!(SNAPSHOT_SLOT_START == 4132);
    assert!(SNAPSHOT_REQUEST_START == 4252);
    assert!(SNAPSHOT_PROTECTION_BLOCK == 4268);
    assert!(CANONICAL_BUSINESS_START == 4269);
    assert!(SNAPSHOT_CATALOG_BLOCK + 1 == SNAPSHOT_SLOT_START);
    assert!(SNAPSHOT_SLOT_START + SNAPSHOT_SLOTS * SNAPSHOT_STRIDE == SNAPSHOT_REQUEST_START);
    assert!(SNAPSHOT_REQUEST_START + 16 == SNAPSHOT_PROTECTION_BLOCK);
    assert!(SNAPSHOT_PROTECTION_BLOCK + 1 == CANONICAL_BUSINESS_START);
    assert!(SNAPSHOT_CATALOG_BLOCK == DATA_START + BASELINE_SYSTEM_BLOCKS);
    // 8 slots x 15 blocks (1 descriptor + 14 mirror) = 120.
    assert!(SNAPSHOT_SLOTS == 8 && SNAPSHOT_STRIDE == 15);
    assert!(SNAPSHOT_SLOTS * SNAPSHOT_STRIDE == 120);
    assert!(SLOT_DESCRIPTOR_BLOCKS == 1 && SLOT_MIRROR_BLOCKS == 14);
    assert!(SLOT_DESCRIPTOR_BLOCKS + SLOT_MIRROR_BLOCKS == SNAPSHOT_STRIDE);
    // 13 baseline + 138 snapshot = 151 system blocks; 1+120+16+1 = 138.
    assert!(BASELINE_SYSTEM_BLOCKS == 13 && SNAPSHOT_SYSTEM_BLOCKS == 138);
    assert!(UNIFIED_SYSTEM_BLOCKS == 151);
    assert!(BASELINE_SYSTEM_BLOCKS + SNAPSHOT_SYSTEM_BLOCKS == UNIFIED_SYSTEM_BLOCKS);
    assert!(SNAPSHOT_SYSTEM_BLOCKS == 1 + 120 + 16 + 1);
    assert!(UNIFIED_SYSTEM_OBJECTS == 8 && BASELINE_SYSTEM_OBJECTS == 4);
    // D1.5 envelope: 40 B header, version 1, four ratified magics.
    assert!(ENVELOPE_BYTES == 40 && ENVELOPE_VERSION == 1);
    assert!(SNAP_CATALOG_MAGIC == 0x4359_4143 && SNAP_SLOT_MAGIC == 0x4359_4C53);
    assert!(SNAP_REQUEST_MAGIC == 0x4359_5152 && SNAP_PROTECTION_MAGIC == 0x4359_4450);
    // Ratified inode slots are the const-fn map itself.
    assert!(UnifiedSystemKind::SnapshotCatalog.inode_slot() == CATALOG_INODE);
    assert!(UnifiedSystemKind::SnapshotSlot.inode_slot() == SLOT_INODE);
    assert!(UnifiedSystemKind::SnapshotRequest.inode_slot() == REQUEST_INODE);
    assert!(UnifiedSystemKind::SnapshotProtection.inode_slot() == PROTECTION_INODE);
    assert!(UnifiedSystemKind::BootEpoch.inode_slot() == BOOT_INODE);
    assert!(UnifiedSystemKind::Receipts.inode_slot() == RECEIPTS_INODE);
    assert!(UnifiedSystemKind::Acl.inode_slot() == ACL_INODE);
    assert!(UnifiedSystemKind::Security.inode_slot() == SECURITY_INODE);
    // F06 §9.9 endpoint payload / request-store geometry (pub constants).
    assert!(FILE_REQ_KEY_BYTES == 36 && SNAPSHOT_KEY_BYTES == 40);
    assert!(RECORD_BYTES == 512 && RECORDS == 64 && WATERMARK_BYTES == 128);
    assert!(PRINCIPALS == 16);
    // Every wire_len stored in a u16 SchemaEntry field must fit.
    assert!(RECORD_BYTES <= u16::MAX as usize);
    assert!(MANIFEST_BYTES <= u16::MAX as usize);
    assert!(CURSOR_BYTES <= u16::MAX as usize && WITNESS_BYTES <= u16::MAX as usize);
    assert!(MANIFEST_BYTES > 0 && CURSOR_BYTES > 0 && WITNESS_BYTES > 0);
    // T1 capacity proof: the recovery manifest coexists with the existing
    // 208 B D6 protection payload inside one 4 KiB block (F06 §9.10.2).
    assert!(TARGET_GENERATIONS == 224);
    assert!(MANIFEST_BYTES >= TARGET_GENERATIONS * 8);
    assert!(MANIFEST_BYTES + PROTECTION_USED_BYTES <= SUPER_BYTES);
    // T1's public mirror of the private D6 USED_BYTES must not drift.
    assert!(T1_PROTECTION_USED_BYTES == PROTECTION_USED_BYTES);
    // F06 §9.8.4: a release batch carries at most 16 candidate extents;
    // the 96 B cursor is a sizing candidate for one 128 B watermark row.
    assert!(MAX_BATCH_EXTENTS == 16);
    assert!(CURSOR_BYTES <= 128);
    // T5 export-record geometry: framing 32 + boot 40 + security 248 +
    // scalars 64 + 16 x 128 watermark rows + 8 x 64 slot cells = 2944.
    assert!(WITNESS_BYTES == 32 + 40 + 248 + 64 + 16 * 128 + 8 * 64);
    // PROVISIONAL candidate magics pinned to their CURRENT landed values
    // (S1 precedent): a D7 re-pin forces a deliberate registration update
    // and status review — never a silent rewrite.
    assert!(MANIFEST_MAGIC == 0x4359_524D);
    assert!(WITNESS_MAGIC == 0x4359_4D57 && WITNESS_VERSION == 1);
    assert!(GC_CURSOR_MAGIC == 0x4359_4743);
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const fn f(offset: u16, size: u16, kind: FieldKind, name: &'static str) -> FieldSpec {
    FieldSpec {
        offset,
        size,
        kind,
        name,
    }
}

/// D1.5 envelope header byte table — design-pinned (ratified) in
/// docs/design/v0.20-g1-media-freeze.md D1.5 and bound to the production
/// encoder `encode_object_envelope`. Digest scope: the 40 B header ONLY.
/// The 40..4096 object payload is D7-pending and is deliberately outside
/// this table (and outside the Locked claim). All four envelope entries
/// share the table and are distinguished by name + magic (the S1
/// TrialPermit/TrialTemplate precedent).
const ENVELOPE_FIELDS: &[FieldSpec] = &[
    f(0, 4, FieldKind::U32, "magic"),
    f(4, 2, FieldKind::U16, "version"),
    f(6, 2, FieldKind::U16, "header_len"),
    f(8, 16, FieldKind::Bytes, "fs_uuid"),
    f(24, 8, FieldKind::U64, "object_generation"),
    f(32, 4, FieldKind::U32, "crc32c"),
    f(36, 4, FieldKind::Reserved, "reserved"),
];

/// Re-implementation of the S1 STRUCTURAL descriptor encoding documented in
/// schema_manifest.rs (domain `CYX/SCHEMA-STRUCT/v1`, name_len:u16, name,
/// version:u16, wire_len:u16, magic:u32, all LE). The landed function is
/// private; test 1 cross-checks this helper against the inventory's four
/// structural envelope entries so the two encodings cannot drift apart.
fn structural_digest(name: &str, version: u16, wire_len: u16, magic: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CYX/SCHEMA-STRUCT/v1");
    h.update(&(name.len() as u16).to_le_bytes());
    h.update(name.as_bytes());
    h.update(&version.to_le_bytes());
    h.update(&wire_len.to_le_bytes());
    h.update(&magic.to_le_bytes());
    h.finalize().into()
}

/// The D7 snapshot-media schema registration (11 entries).
///
/// Status honesty: ONLY the four D1.5 envelope headers are Locked (their
/// byte table is design-pinned and ratified). Every payload/key/candidate
/// schema whose FIELD-LEVEL bytes F06 §9.9 ("字段级待D7") and §9.10.2 leave
/// to D7 is Provisional — including the already-landed request/protection
/// candidate codecs, the endpoint keys (sizes design-pinned, field layouts
/// not frozen) and the three new candidate modules (whose own docs mark
/// their bytes D7-pending). No entry here is a freeze declaration.
///
/// Digest scope: envelopes carry the D1.5 field-table digest; everything
/// else carries a structural identity digest (name/version/len/magic) —
/// the full field-level spec digest is D7-pending and is NOT claimed.
/// Magics: the new candidate modules' provisional magics are bound (T1/T5
/// pub constants; T2 private constant transcribed + behaviorally bound).
fn d7_manifest() -> SchemaManifest {
    let mut m = SchemaManifest::new();
    for (name, magic) in [
        ("SnapshotCatalogEnvelope", SNAP_CATALOG_MAGIC),
        ("SnapshotSlotEnvelope", SNAP_SLOT_MAGIC),
        ("SnapshotRequestEnvelope", SNAP_REQUEST_MAGIC),
        ("SnapshotProtectionEnvelope", SNAP_PROTECTION_MAGIC),
    ] {
        m.register(SchemaEntry {
            name,
            version: ENVELOPE_VERSION,
            wire_len: ENVELOPE_BYTES as u16,
            magic,
            spec_digest: spec_digest(ENVELOPE_FIELDS),
            status: SchemaStatus::Locked,
        })
        .expect("unique envelope keys");
    }
    for (name, wire_len, magic) in [
        // Private RECORD_MAGIC transcribed (see const doc above).
        ("RequestRecord", RECORD_BYTES as u16, REQUEST_RECORD_MAGIC),
        // The 168 B payload carries no independent magic word; it is framed
        // by the SnapshotProtectionEnvelope (magic 0 = "no magic", S1 rule).
        ("ProtectionPayload", PROTECTION_PAYLOAD_BYTES, 0),
        // New candidate encodings: PROVISIONAL magics (D7-pending), bound
        // to the landed modules' constants.
        ("RecoveryManifest", MANIFEST_BYTES as u16, MANIFEST_MAGIC),
        ("GcCursor", CURSOR_BYTES as u16, GC_CURSOR_MAGIC),
        ("MigrationWitnessWire", WITNESS_BYTES as u16, WITNESS_MAGIC),
        // Endpoint keys: raw key structs, no magic word.
        ("FileReqKey", FILE_REQ_KEY_BYTES as u16, 0),
        ("SnapshotKey", SNAPSHOT_KEY_BYTES as u16, 0),
    ] {
        m.register(SchemaEntry {
            name,
            version: 1,
            wire_len,
            magic,
            spec_digest: structural_digest(name, 1, wire_len, magic),
            status: SchemaStatus::Provisional,
        })
        .expect("unique D7-pending keys");
    }
    m
}

/// Canonical ratified 8-object map (same shape as the production in-file
/// test): baseline four at manifest-supplied positions inside the data
/// area, snapshot four at their fixed first blocks.
fn canonical_map() -> [UnifiedSystemObject; UNIFIED_SYSTEM_OBJECTS] {
    let obj = |kind: UnifiedSystemKind, first_block: u32| UnifiedSystemObject {
        kind,
        inode: kind.inode_slot(),
        generation: 1,
        first_block,
    };
    [
        obj(UnifiedSystemKind::BootEpoch, DATA_START),
        obj(UnifiedSystemKind::Receipts, DATA_START + 1),
        obj(UnifiedSystemKind::Acl, DATA_START + 8),
        obj(UnifiedSystemKind::Security, DATA_START + 12),
        obj(UnifiedSystemKind::SnapshotCatalog, SNAPSHOT_CATALOG_BLOCK),
        obj(UnifiedSystemKind::SnapshotSlot, SNAPSHOT_SLOT_START),
        obj(UnifiedSystemKind::SnapshotRequest, SNAPSHOT_REQUEST_START),
        obj(
            UnifiedSystemKind::SnapshotProtection,
            SNAPSHOT_PROTECTION_BLOCK,
        ),
    ]
}

/// Valid migration witness, transcribed from the production in-file test
/// pattern (file_media_unified_v1.rs `tests::witness`).
fn witness() -> MigrationWitness {
    MigrationWitness {
        boot: BootEpochStoreV1 {
            fs_uuid: [1; 16],
            boot_epoch: 2,
        },
        security: SecurityStateStoreV2 {
            fs_uuid: [1; 16],
            state_generation: 5,
            rule_min_generation: 1,
            security_min_generation: 1,
            key_generation: 2,
            isolated_service_bitmap: 1,
            last_boot_epoch: 2,
            offline_config_generation: 1,
            offline_config_hash: [9; 32],
            service_generations: core::array::from_fn(|index| index as u64 + 1),
        },
        protection_generation: 3,
        live_view_epoch: 4,
        online_age_ns: 20,
        live_tree_digest: [12; 32],
        request_watermarks: core::array::from_fn(|i| Watermark {
            client_generation: 2,
            highest_accepted_seq: 100 + i as u64,
        }),
        snapshot_id_hi: 9,
        slots: core::array::from_fn(|index| SlotContinuity {
            slot_generation: 1,
            retained: Some(RetainedSnapshot {
                snapshot_id: index as u64 + 1,
                retention_deadline: 1000,
                logical_tree_digest: [index as u8 + 1; 32],
            }),
        }),
    }
}

/// Valid recovery manifest (Restoring), shaped after the landed T1 in-file
/// sample: root generation 1, populated binding digests, committed cursor.
fn recovery_sample() -> RecoveryManifest {
    let mut target_generations = [0u64; TARGET_GENERATIONS];
    target_generations[0] = 1;
    for (i, generation) in target_generations.iter_mut().enumerate().skip(1) {
        *generation = i as u64 + 1;
    }
    RecoveryManifest {
        fs_uuid: UUID,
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

// Phase-appropriate GC cursors (landed T2 per-phase evidence rules):
// Marking carries no durable evidence; Deleting the committed mark;
// Releasing mark + frozen union; Free the fully released final batch.
const GC_LSN: u64 = 100;
const GC_UNION: [u8; 32] = [0x5a; 32];

fn gc(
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
fn gc_marking() -> GcCursor {
    gc(GcPhase::Marking, 0, 0, 0, [0; 32], 0)
}
fn gc_deleting() -> GcCursor {
    gc(GcPhase::Deleting, 0, 0, 4, [0; 32], GC_LSN)
}
fn gc_releasing(batch: u32, prefix: u32, extents: u32) -> GcCursor {
    gc(GcPhase::Releasing, batch, prefix, extents, GC_UNION, GC_LSN)
}
fn gc_free(batch: u32, extents: u32) -> GcCursor {
    gc(GcPhase::Free, batch, extents, extents, GC_UNION, GC_LSN)
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Re-seal the envelope CRC after a payload mutation (CRC32C over the whole
/// 4 KiB block with bytes 32..36 zeroed — the baseline pattern).
fn reseal(block: &mut [u8; SUPER_BYTES]) {
    let crc = crc32c_zeroed(block, 32).expect("CRC over a full block");
    block[32..36].copy_from_slice(&crc.to_le_bytes());
}

// ---------------------------------------------------------------------------
// 1. Register the snapshot media schemas into the machine SchemaManifest.
// ---------------------------------------------------------------------------

/// The D7 registration binds every required schema identity to the REAL
/// production constants (or cited private literals), marks every
/// D7-pending field-level schema Provisional, and stays deterministic and
/// bounded. Also cross-checks the structural-digest helper against the
/// landed S1 inventory so the two encodings cannot drift.
#[test]
fn manifest_registers_snapshot_schemas() {
    // The helper must reproduce the landed private structural_digest:
    // the S1 inventory's four envelope entries are structural descriptors
    // with exactly these identities (wire_len 0 = variable object frame).
    let inv = v0301_inventory();
    for (name, magic) in [
        ("SnapshotCatalogEnvelope", SNAP_CATALOG_MAGIC),
        ("SnapshotSlotEnvelope", SNAP_SLOT_MAGIC),
        ("SnapshotRequestEnvelope", SNAP_REQUEST_MAGIC),
        ("SnapshotProtectionEnvelope", SNAP_PROTECTION_MAGIC),
    ] {
        let e = inv
            .lookup(name, ENVELOPE_VERSION)
            .expect("S1 inventory must carry the envelope entry");
        assert_eq!(e.magic, magic);
        assert_eq!(
            e.spec_digest,
            structural_digest(name, ENVELOPE_VERSION, 0, magic),
            "structural helper drifted from the landed S1 encoding for {name}"
        );
    }

    let m = d7_manifest();
    assert_eq!(m.len(), 11);
    // (name, version, wire_len, magic, status) — the full T6 list.
    let expected: [(&str, u16, u16, u32, SchemaStatus); 11] = [
        (
            "SnapshotCatalogEnvelope",
            ENVELOPE_VERSION,
            ENVELOPE_BYTES as u16,
            SNAP_CATALOG_MAGIC,
            SchemaStatus::Locked,
        ),
        (
            "SnapshotSlotEnvelope",
            ENVELOPE_VERSION,
            ENVELOPE_BYTES as u16,
            SNAP_SLOT_MAGIC,
            SchemaStatus::Locked,
        ),
        (
            "SnapshotRequestEnvelope",
            ENVELOPE_VERSION,
            ENVELOPE_BYTES as u16,
            SNAP_REQUEST_MAGIC,
            SchemaStatus::Locked,
        ),
        (
            "SnapshotProtectionEnvelope",
            ENVELOPE_VERSION,
            ENVELOPE_BYTES as u16,
            SNAP_PROTECTION_MAGIC,
            SchemaStatus::Locked,
        ),
        (
            "RequestRecord",
            1,
            RECORD_BYTES as u16,
            REQUEST_RECORD_MAGIC,
            SchemaStatus::Provisional,
        ),
        (
            "ProtectionPayload",
            1,
            PROTECTION_PAYLOAD_BYTES,
            0,
            SchemaStatus::Provisional,
        ),
        (
            "RecoveryManifest",
            1,
            MANIFEST_BYTES as u16,
            MANIFEST_MAGIC,
            SchemaStatus::Provisional,
        ),
        (
            "GcCursor",
            1,
            CURSOR_BYTES as u16,
            GC_CURSOR_MAGIC,
            SchemaStatus::Provisional,
        ),
        (
            "MigrationWitnessWire",
            1,
            WITNESS_BYTES as u16,
            WITNESS_MAGIC,
            SchemaStatus::Provisional,
        ),
        (
            "FileReqKey",
            1,
            FILE_REQ_KEY_BYTES as u16,
            0,
            SchemaStatus::Provisional,
        ),
        (
            "SnapshotKey",
            1,
            SNAPSHOT_KEY_BYTES as u16,
            0,
            SchemaStatus::Provisional,
        ),
    ];
    for (name, version, wire_len, magic, status) in expected {
        let e = m
            .lookup(name, version)
            .unwrap_or_else(|| panic!("D7 registration missing {name} v{version}"));
        assert_eq!(e.wire_len, wire_len, "{name} wire_len");
        assert_eq!(e.magic, magic, "{name} magic");
        assert_eq!(e.status, status, "{name} status (D7 honesty)");
        assert_ne!(e.spec_digest, [0u8; 32], "{name} digest must be bound");
    }
    // The envelope field table tiles exactly the 40 B header (no gap /
    // overlap), and its digest is deterministic.
    let mut at = 0u16;
    for field in ENVELOPE_FIELDS {
        assert_eq!(field.offset, at, "envelope table gap/overlap");
        assert!(field.size > 0);
        at += field.size;
    }
    assert_eq!(at, ENVELOPE_BYTES as u16);
    assert_eq!(spec_digest(ENVELOPE_FIELDS), spec_digest(ENVELOPE_FIELDS));

    // Deterministic rebuild + bounded canonical serialization.
    assert_eq!(m.manifest_digest(), d7_manifest().manifest_digest());
    assert_ne!(m.manifest_digest(), [0u8; 32]);
    let mut buf = [0u8; 4096];
    let n = m.canonical_bytes(&mut buf).expect("ample buffer");
    assert!(n > 0 && n <= buf.len());
    // The digest is exactly SHA-256 of the canonical stream.
    let expect: [u8; 32] = Sha256::digest(&buf[..n]).into();
    assert_eq!(m.manifest_digest(), expect);
    // Idempotent full re-registration keeps every binding (and status).
    let mut m2 = m;
    for (name, version, ..) in expected {
        let e = *m.lookup(name, version).unwrap();
        assert_eq!(m2.register(e), Ok(()));
    }
    assert_eq!(m2.len(), 11);
    assert_eq!(m2.manifest_digest(), m.manifest_digest());
}

// ---------------------------------------------------------------------------
// 2. Version-consistency gate on the D7 registration.
// ---------------------------------------------------------------------------

/// Same name+version with a different spec digest is refused (an
/// independent version bump is the only legal path, SAD-00 §1.3); the
/// identical retry is idempotent; a bump is accepted; lookup returns the
/// frozen entries. Applies to Locked and Provisional entries alike.
#[test]
fn version_consistency_gate() {
    let mut m = d7_manifest();
    let frozen = *m.lookup("RecoveryManifest", 1).unwrap();
    let mut changed = frozen;
    changed.spec_digest = [0xFF; 32];
    // control_plane::Error has no Conflict variant; the landed S1 gate
    // returns Invalid for the refused in-place rewrite.
    assert_eq!(m.register(changed), Err(CpError::Invalid));
    assert_eq!(m.lookup("RecoveryManifest", 1), Some(&frozen));
    assert_eq!(m.len(), 11);
    // Idempotent retry.
    assert_eq!(m.register(frozen), Ok(()));
    assert_eq!(m.len(), 11);
    // Independent version bump carrying the new digest: legal.
    let mut bumped = changed;
    bumped.version = 2;
    assert_eq!(m.register(bumped), Ok(()));
    assert_eq!(m.len(), 12);
    assert_eq!(
        m.lookup("RecoveryManifest", 2).unwrap().spec_digest,
        [0xFF; 32]
    );
    assert!(m.lookup("RecoveryManifest", 3).is_none());
    // The gate is not weakened for Locked envelope entries either.
    let env = *m
        .lookup("SnapshotCatalogEnvelope", ENVELOPE_VERSION)
        .unwrap();
    let mut env_changed = env;
    env_changed.spec_digest = [0xEE; 32];
    assert_eq!(m.register(env_changed), Err(CpError::Invalid));
    assert_eq!(
        m.lookup("SnapshotCatalogEnvelope", ENVELOPE_VERSION),
        Some(&env)
    );
}

// ---------------------------------------------------------------------------
// 3. Eight-object map binding (ratified geometry, real constants).
// ---------------------------------------------------------------------------

/// The compile-time const block above pins every geometry literal; here
/// the production map validator accepts exactly the canonical ratified
/// map (151 system blocks / 138 snapshot blocks) and refuses a moved
/// snapshot object. Baseline positions stay manifest-supplied.
#[test]
fn eight_object_map_binding() {
    let map = canonical_map();
    let evidence = validate_unified_system_map(&map).expect("canonical ratified map");
    assert_eq!(evidence.system_blocks, UNIFIED_SYSTEM_BLOCKS);
    assert_eq!(evidence.system_blocks, 151);
    assert_eq!(evidence.snapshot_blocks, SNAPSHOT_SYSTEM_BLOCKS);
    assert_eq!(evidence.snapshot_blocks, 138);
    // The four new objects sit at their ratified fixed first blocks.
    for object in &map[BASELINE_SYSTEM_OBJECTS..] {
        assert_eq!(
            object.first_block,
            object.kind.fixed_first_block().expect("new object"),
        );
        assert!(object.kind.is_new_snapshot_object());
    }
    // Moving any new object off its fixed block is refused.
    for i in BASELINE_SYSTEM_OBJECTS..UNIFIED_SYSTEM_OBJECTS {
        let mut moved = canonical_map();
        moved[i].first_block += 1;
        assert!(validate_unified_system_map(&moved).is_err());
    }
    // A baseline object invading the fixed snapshot range is a conflict.
    let mut overlap = canonical_map();
    overlap[0].first_block = SNAPSHOT_CATALOG_BLOCK;
    assert_eq!(
        validate_unified_system_map(&overlap),
        Err(SecError::Conflict)
    );
}

// ---------------------------------------------------------------------------
// 4. Envelope magic binding: manifest <-> production <-> kind map.
// ---------------------------------------------------------------------------

/// The four SNAP envelope magics equal both the D7 registration and the
/// landed S1 inventory entries; UnifiedSystemKind::blocks() matches the
/// ratified per-kind counts for all 8 kinds (1/7/4/1 + 1/120/16/1); the
/// envelope_magic() map is exactly the four new objects.
#[test]
fn envelope_magic_binding() {
    let m = d7_manifest();
    let inv = v0301_inventory();
    for (name, kind, magic) in [
        (
            "SnapshotCatalogEnvelope",
            UnifiedSystemKind::SnapshotCatalog,
            SNAP_CATALOG_MAGIC,
        ),
        (
            "SnapshotSlotEnvelope",
            UnifiedSystemKind::SnapshotSlot,
            SNAP_SLOT_MAGIC,
        ),
        (
            "SnapshotRequestEnvelope",
            UnifiedSystemKind::SnapshotRequest,
            SNAP_REQUEST_MAGIC,
        ),
        (
            "SnapshotProtectionEnvelope",
            UnifiedSystemKind::SnapshotProtection,
            SNAP_PROTECTION_MAGIC,
        ),
    ] {
        assert_eq!(kind.envelope_magic(), Some(magic));
        assert_eq!(m.lookup(name, ENVELOPE_VERSION).unwrap().magic, magic);
        // The S1 inventory binds the same production magic (its wire_len 0
        // marks the variable object FRAME; the D7 entry's 40 B scope is the
        // envelope HEADER — different digest scopes, one magic identity).
        assert_eq!(inv.lookup(name, ENVELOPE_VERSION).unwrap().magic, magic);
    }
    // Baseline kinds carry no new-envelope magic.
    for kind in [
        UnifiedSystemKind::BootEpoch,
        UnifiedSystemKind::Receipts,
        UnifiedSystemKind::Acl,
        UnifiedSystemKind::Security,
    ] {
        assert_eq!(kind.envelope_magic(), None);
        assert!(!kind.is_new_snapshot_object());
    }
    // Frozen per-kind block counts (design §9.2.1 baseline 1/7/4/1; D1.2
    // new 1/120/16/1) and their sums.
    let counts: [(UnifiedSystemKind, u32); 8] = [
        (UnifiedSystemKind::BootEpoch, 1),
        (UnifiedSystemKind::Receipts, 7),
        (UnifiedSystemKind::Acl, 4),
        (UnifiedSystemKind::Security, 1),
        (UnifiedSystemKind::SnapshotCatalog, 1),
        (UnifiedSystemKind::SnapshotSlot, 120),
        (UnifiedSystemKind::SnapshotRequest, 16),
        (UnifiedSystemKind::SnapshotProtection, 1),
    ];
    let mut total = 0u32;
    let mut snapshot = 0u32;
    for (kind, count) in counts {
        assert_eq!(kind.blocks(), count, "{kind:?} block count");
        total += count;
        if kind.is_new_snapshot_object() {
            snapshot += count;
        }
    }
    assert_eq!(total, UNIFIED_SYSTEM_BLOCKS);
    assert_eq!(snapshot, SNAPSHOT_SYSTEM_BLOCKS);
    assert_eq!(8 * 15, UnifiedSystemKind::SnapshotSlot.blocks());
}

// ---------------------------------------------------------------------------
// 5. Recovery manifest phase machine + generation/cursor gates (landed T1).
// ---------------------------------------------------------------------------

/// check_phase_advance accepts the six adjacent forward steps of
/// IDLE->CLOSING->PREPARED->RESTORING->VERIFYING->PUBLISHED_CLOSED->OPEN
/// plus the idempotent identical-phase re-persist (restart replay); every
/// skip and backward move is a Conflict. check_target_generation: root
/// (index 0) target always 1; non-root checked max(current, history)+1;
/// overflow Exhausted, out-of-range index Invalid. check_cursor_advance
/// keeps the committed prefix monotonic and demands a rebound digest.
/// The manifest itself roundtrips through its candidate encoding.
#[test]
fn recovery_manifest_phase_machine() {
    // The frozen discriminants (landed T1, F06 §9.10.2 order).
    assert_eq!(RecoveryPhase::Idle as u8, 0);
    assert_eq!(RecoveryPhase::Closing as u8, 1);
    assert_eq!(RecoveryPhase::Prepared as u8, 2);
    assert_eq!(RecoveryPhase::Restoring as u8, 3);
    assert_eq!(RecoveryPhase::Verifying as u8, 4);
    assert_eq!(RecoveryPhase::PublishedClosed as u8, 5);
    assert_eq!(RecoveryPhase::Open as u8, 6);
    const PHASES: [RecoveryPhase; 7] = [
        RecoveryPhase::Idle,
        RecoveryPhase::Closing,
        RecoveryPhase::Prepared,
        RecoveryPhase::Restoring,
        RecoveryPhase::Verifying,
        RecoveryPhase::PublishedClosed,
        RecoveryPhase::Open,
    ];
    let mut forward = 0;
    let mut idempotent = 0;
    for (i, &old) in PHASES.iter().enumerate() {
        for (j, &new) in PHASES.iter().enumerate() {
            let r = check_phase_advance(old, new);
            if j == i + 1 {
                assert_eq!(r, Ok(()), "forward step {i}->{j} must be accepted");
                forward += 1;
            } else if j == i {
                // Landed T1: identical phase = idempotent re-persist.
                assert_eq!(r, Ok(()), "identical phase {i} must be idempotent");
                idempotent += 1;
            } else {
                assert_eq!(r, Err(SecError::Conflict), "pair {i}->{j} refused");
            }
        }
    }
    assert_eq!(forward, 6);
    assert_eq!(idempotent, 7);

    // Root generation rule: index 0 target is always 1, whatever the
    // current/history values; anything else is a Conflict.
    for (current, history) in [(0, 0), (5, 9), (u64::MAX, u64::MAX)] {
        assert_eq!(check_target_generation(0, current, history, 1), Ok(()));
        assert_eq!(
            check_target_generation(0, current, history, 0),
            Err(SecError::Conflict)
        );
        assert_eq!(
            check_target_generation(0, current, history, 2),
            Err(SecError::Conflict)
        );
    }
    // Non-root rule: target == checked max(current, history) + 1.
    assert_eq!(check_target_generation(1, 0, 0, 1), Ok(()));
    assert_eq!(check_target_generation(1, 5, 3, 6), Ok(()));
    assert_eq!(check_target_generation(1, 3, 5, 6), Ok(()));
    assert_eq!(check_target_generation(1, 5, 5, 6), Ok(()));
    assert_eq!(check_target_generation(223, 10, 20, 21), Ok(()));
    assert_eq!(check_target_generation(1, 5, 3, 5), Err(SecError::Conflict)); // not +1
    assert_eq!(check_target_generation(1, 5, 3, 7), Err(SecError::Conflict)); // skip
    assert_eq!(check_target_generation(1, 5, 3, 0), Err(SecError::Conflict));
    // Overflow: max+1 is checked, never wraps (Exhausted).
    assert_eq!(
        check_target_generation(1, u64::MAX, 0, 0),
        Err(SecError::Exhausted)
    );
    assert_eq!(
        check_target_generation(1, 0, u64::MAX, 0),
        Err(SecError::Exhausted)
    );
    assert_eq!(
        check_target_generation(1, u64::MAX, u64::MAX, u64::MAX),
        Err(SecError::Exhausted)
    );
    // Out-of-range index is Invalid (the vector has exactly 224 entries).
    assert_eq!(TARGET_GENERATIONS, 224);
    assert_eq!(
        check_target_generation(224, 0, 0, 1),
        Err(SecError::Invalid)
    );
    assert!(MANIFEST_BYTES >= TARGET_GENERATIONS * 8);

    // Segmented cursor gate (restart/power-loss replay rules).
    let base = SegmentCursor {
        segment: 2,
        home_index: 5,
        committed_homes: 261,
        phase_digest: [0x25; 32],
    };
    assert_eq!(check_cursor_advance(&base, &base), Ok(()));
    let mut committed_back = base;
    committed_back.committed_homes = 260;
    committed_back.phase_digest = [0x26; 32];
    assert_eq!(
        check_cursor_advance(&base, &committed_back),
        Err(SecError::Conflict)
    );
    let mut home_back = base;
    home_back.home_index = 4;
    home_back.phase_digest = [0x26; 32];
    assert_eq!(
        check_cursor_advance(&base, &home_back),
        Err(SecError::Conflict)
    );
    // Segment advance requires committed-prefix progress...
    let mut seg_no_progress = base;
    seg_no_progress.segment = 3;
    seg_no_progress.phase_digest = [0x26; 32];
    assert_eq!(
        check_cursor_advance(&base, &seg_no_progress),
        Err(SecError::Conflict)
    );
    // ...and exactly one step (no segment skip).
    let mut seg_skip = base;
    seg_skip.segment = 4;
    seg_skip.committed_homes = 300;
    seg_skip.phase_digest = [0x26; 32];
    assert_eq!(
        check_cursor_advance(&base, &seg_skip),
        Err(SecError::Conflict)
    );
    let mut seg_ok = base;
    seg_ok.segment = 3;
    seg_ok.home_index = 0;
    seg_ok.committed_homes = 262;
    seg_ok.phase_digest = [0x26; 32];
    assert_eq!(check_cursor_advance(&base, &seg_ok), Ok(()));
    // Within-segment progress with a rebound digest is legal...
    let mut progress = base;
    progress.home_index = 6;
    progress.committed_homes = 262;
    progress.phase_digest = [0x26; 32];
    assert_eq!(check_cursor_advance(&base, &progress), Ok(()));
    // ...but a changed cursor with the OLD binding digest is Stale.
    let mut stale = base;
    stale.home_index = 6;
    assert_eq!(check_cursor_advance(&base, &stale), Err(SecError::Stale));

    // Candidate manifest roundtrip (Restoring sample + Idle empty state).
    let sample = recovery_sample();
    let raw = sample.encode().expect("valid manifest encodes");
    assert_eq!(raw.len(), MANIFEST_BYTES);
    assert_eq!(le32(&raw, 0), MANIFEST_MAGIC);
    assert_eq!(
        RecoveryManifest::decode(&raw).expect("manifest roundtrips"),
        sample
    );
    let mut idle = RecoveryManifest {
        fs_uuid: [0; 16],
        phase: RecoveryPhase::Idle,
        request_key_digest: [0; 32],
        snapshot_key_digest: [0; 32],
        live_view_epoch: 0,
        protection_generation: 0,
        authority_manifest_hash: [0; 32],
        target_generations: [0; TARGET_GENERATIONS],
        cursor: SegmentCursor::ZERO,
        plan_digest: [0; 32],
    };
    idle.target_generations[0] = 1;
    let idle_raw = idle.encode().expect("idle manifest encodes");
    assert_eq!(
        RecoveryManifest::decode(&idle_raw).expect("idle roundtrips"),
        idle
    );
    // Tampering with the root generation (offset 184 = vector start, landed
    // layout) is refused even with a recomputed CRC (CRC field at offset 8).
    let mut bad = raw;
    bad[184] ^= 1;
    let crc = crc32c_zeroed(&bad, 8).expect("CRC over the manifest");
    bad[8..12].copy_from_slice(&crc.to_le_bytes());
    assert!(RecoveryManifest::decode(&bad).is_err());
}

// ---------------------------------------------------------------------------
// 6. GC persistent cursor gates (landed T2).
// ---------------------------------------------------------------------------

/// check_gc_advance is forward-only (Free terminal) with same-key/same-
/// cursor idempotence; forward jumps are admitted only with the target
/// phase's durable evidence; validate enforces the <=16-extent batch bound
/// and the per-phase commit-binding rules (Free requires a committed,
/// fully released batch; no release before commit). The candidate record
/// roundtrips and rebuilds idempotently after power loss.
#[test]
fn gc_cursor_gates() {
    assert_eq!(GcPhase::Marking as u8, 0);
    assert_eq!(GcPhase::Deleting as u8, 1);
    assert_eq!(GcPhase::Releasing as u8, 2);
    assert_eq!(GcPhase::Free as u8, 3);
    assert_eq!(MAX_BATCH_EXTENTS, 16);

    // Per-phase evidence rules in validate.
    assert!(gc_marking().validate().is_ok());
    assert!(gc_deleting().validate().is_ok());
    assert!(gc_releasing(0, 0, 4).validate().is_ok());
    assert!(gc_free(0, 4).validate().is_ok());
    // Batch bound: candidate_extents <= 16 (F06 §9.8.4).
    let over = gc_releasing(0, 0, 17);
    assert_eq!(over.validate(), Err(SecError::Invalid));
    assert_eq!(over.encode(), Err(SecError::Invalid));
    assert!(gc_releasing(0, 0, 16).validate().is_ok());
    // Slot / generation bounds.
    let mut bad_slot = gc_marking();
    bad_slot.slot = 8;
    assert_eq!(bad_slot.validate(), Err(SecError::Invalid));
    let mut bad_gen = gc_marking();
    bad_gen.slot_generation = 0;
    assert_eq!(bad_gen.validate(), Err(SecError::Invalid));
    // Free requires a committed batch AND the fully released final prefix.
    assert_eq!(
        gc(GcPhase::Free, 0, 4, 4, GC_UNION, 0).validate(),
        Err(SecError::Conflict)
    );
    assert_eq!(
        gc(GcPhase::Free, 0, 3, 4, GC_UNION, GC_LSN).validate(),
        Err(SecError::Conflict)
    );
    // 提交前不释放: a released prefix needs the commit binding (LSN + union).
    assert_eq!(
        gc(GcPhase::Releasing, 0, 1, 4, GC_UNION, 0).validate(),
        Err(SecError::Conflict)
    );
    assert_eq!(
        gc(GcPhase::Releasing, 0, 1, 4, [0; 32], GC_LSN).validate(),
        Err(SecError::Conflict)
    );
    assert_eq!(
        gc(GcPhase::Deleting, 0, 1, 4, [0; 32], GC_LSN).validate(),
        Err(SecError::Conflict)
    );

    // Stepwise forward path accepted.
    assert_eq!(check_gc_advance(&gc_marking(), &gc_deleting()), Ok(()));
    assert_eq!(
        check_gc_advance(&gc_deleting(), &gc_releasing(0, 0, 4)),
        Ok(())
    );
    assert_eq!(
        check_gc_advance(&gc_releasing(0, 4, 4), &gc_free(0, 4)),
        Ok(())
    );
    // Same key, same cursor: idempotent (power-loss rebuild + same-key query).
    for case in [
        gc_marking(),
        gc_deleting(),
        gc_releasing(2, 7, 16),
        gc_free(1, 8),
    ] {
        assert_eq!(check_gc_advance(&case, &case), Ok(()));
    }
    // Backward moves refused; Free is terminal.
    for (old, new) in [
        (gc_deleting(), gc_marking()),
        (gc_releasing(0, 0, 4), gc_deleting()),
        (gc_free(0, 4), gc_releasing(0, 4, 4)),
        (gc_free(0, 4), gc_marking()),
    ] {
        assert_eq!(check_gc_advance(&old, &new), Err(SecError::Conflict));
    }
    // Forward jump admitted ONLY with the target's durable evidence.
    assert_eq!(
        check_gc_advance(&gc_marking(), &gc_releasing(0, 0, 4)),
        Ok(())
    );
    assert_eq!(
        check_gc_advance(&gc_marking(), &gc(GcPhase::Releasing, 0, 0, 4, GC_UNION, 0)),
        Err(SecError::Conflict)
    );
    // Slot identity never changes: a different generation is a different
    // obligation (slot reuse before Free rejected).
    let reused = GcCursor {
        slot_generation: 6,
        ..gc_marking()
    };
    assert_eq!(
        check_gc_advance(&gc_releasing(0, 3, 8), &reused),
        Err(SecError::Conflict)
    );
    // Released prefix monotonic within a batch.
    assert_eq!(
        check_gc_advance(&gc_releasing(1, 3, 8), &gc_releasing(1, 2, 8)),
        Err(SecError::Conflict)
    );
    assert_eq!(
        check_gc_advance(&gc_releasing(1, 3, 8), &gc_releasing(1, 4, 8)),
        Ok(())
    );
    // Batch advance: exactly +1, only from Releasing, previous batch fully
    // released; the prefix restarts for the new batch.
    assert_eq!(
        check_gc_advance(&gc_releasing(0, 4, 4), &gc_releasing(1, 0, 4)),
        Ok(())
    );
    assert_eq!(
        check_gc_advance(&gc_releasing(0, 3, 4), &gc_releasing(1, 0, 4)),
        Err(SecError::Conflict)
    );
    assert_eq!(
        check_gc_advance(&gc_releasing(0, 4, 4), &gc_releasing(2, 0, 4)),
        Err(SecError::Conflict)
    );

    // Candidate record roundtrip + private magic behavioral binding.
    let live = gc_releasing(2, 7, 16);
    let bytes = live.encode().expect("valid cursor encodes");
    assert_eq!(bytes.len(), CURSOR_BYTES);
    assert_eq!(le32(&bytes, 0), GC_CURSOR_MAGIC);
    let rebuilt = GcCursor::decode(&bytes).expect("cursor roundtrips");
    assert_eq!(rebuilt, live);
    assert_eq!(check_gc_advance(&live, &rebuilt), Ok(()));
    assert_eq!(check_gc_advance(&rebuilt, &live), Ok(()));
    // Wrong size / tampered CRC refused.
    assert_eq!(
        GcCursor::decode(&bytes[..CURSOR_BYTES - 1]),
        Err(SecError::Invalid)
    );
    let mut tampered = bytes;
    tampered[40] ^= 1;
    assert_eq!(GcCursor::decode(&tampered), Err(SecError::Invalid));
}

// ---------------------------------------------------------------------------
// 7. Migration wire roundtrip + continuity verdict invariance (landed T5).
// ---------------------------------------------------------------------------

/// encode_witness/decode_witness roundtrip a valid witness exactly; the
/// check_migration_continuity verdict is identical before and after the
/// wire roundtrip (identity Ok, monotone extension Ok, one regression
/// counterexample -> Conflict); truncated, zeroed and CRC-tampered wire
/// bytes are refused (missing evidence never materializes a witness).
#[test]
fn migration_wire_roundtrip_and_continuity() {
    let old = witness();
    // Monotone extension accepted by the production continuity gate
    // (same construction as the production in-file test).
    let mut new = witness();
    new.boot.boot_epoch += 1;
    new.security.last_boot_epoch = new.boot.boot_epoch;
    new.security.state_generation += 1;
    new.protection_generation += 1;
    new.request_watermarks[0].highest_accepted_seq += 10;
    new.security.service_generations[0] += 1;
    new.slots[0].retained.as_mut().unwrap().retention_deadline += 60;
    assert_eq!(check_migration_continuity(&old, &old), Ok(()));
    assert_eq!(check_migration_continuity(&old, &new), Ok(()));

    // Wire roundtrip is exact; the candidate framing constants are bound.
    let old_bytes = encode_witness(&old).expect("valid witness encodes");
    let new_bytes = encode_witness(&new).expect("valid witness encodes");
    assert_eq!(old_bytes.len(), WITNESS_BYTES);
    assert_eq!(le32(&old_bytes, 0), WITNESS_MAGIC);
    assert_eq!(le16(&old_bytes, 4), WITNESS_VERSION);
    let old2 = decode_witness(&old_bytes).expect("roundtrip decodes");
    let new2 = decode_witness(&new_bytes).expect("roundtrip decodes");
    assert_eq!(old2, old);
    assert_eq!(new2, new);
    // Verdicts are invariant across the wire boundary.
    assert_eq!(check_migration_continuity(&old2, &old2), Ok(()));
    assert_eq!(check_migration_continuity(&old2, &new2), Ok(()));

    // One regression counterexample: protection_generation rollback is a
    // Conflict both before and after the roundtrip.
    let mut bad = witness();
    bad.protection_generation -= 1;
    assert_eq!(
        check_migration_continuity(&old, &bad),
        Err(SecError::Conflict)
    );
    let bad_bytes = encode_witness(&bad).expect("structurally valid witness encodes");
    let bad2 = decode_witness(&bad_bytes).expect("roundtrip decodes");
    assert_eq!(bad2, bad);
    assert_eq!(
        check_migration_continuity(&old2, &bad2),
        Err(SecError::Conflict)
    );

    // Missing evidence / wrong size / tampered CRC are refused (Invalid).
    assert_eq!(
        decode_witness(&old_bytes[..WITNESS_BYTES - 1]),
        Err(SecError::Invalid)
    );
    assert_eq!(
        decode_witness(&[0u8; WITNESS_BYTES]),
        Err(SecError::Invalid)
    );
    let mut tampered = old_bytes;
    tampered[0] ^= 1;
    assert_eq!(decode_witness(&tampered), Err(SecError::Invalid));
}

// ---------------------------------------------------------------------------
// 8. Golden fixture present and well-formed (T4 hand-off).
// ---------------------------------------------------------------------------

/// The T4 fixture exists (include_str! fails the build otherwise) and is
/// exactly 64 lowercase hex characters + one newline. Hash VALUE equality
/// against the regenerated golden image is T4's test
/// (tests/snapshot_golden_image.rs) — deliberately not duplicated here.
#[test]
fn golden_fixture_present_and_wellformed() {
    let hex = GOLDEN_SHA256
        .strip_suffix('\n')
        .expect("fixture must end with a newline");
    assert_eq!(hex.len(), 64, "SHA-256 hex must be exactly 64 characters");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "fixture must be lowercase hex only (no CR, no second line, no spaces)"
    );
}

// ---------------------------------------------------------------------------
// 9. Independent validator API shape (T3, plan contract).
// ---------------------------------------------------------------------------

/// Cheap shape check: validate_image refuses wrong-size slices with
/// ValidationError::Size (assumption: the brief pins the Size variant;
/// the plan only says "bounded enum, per class" — T3 not yet landed).
/// Full golden-image validation and the double-Ok / negative-mutation
/// matrix are T4's lane.
#[test]
fn independent_validator_api_shape() {
    assert!(matches!(validate_image(&[]), Err(ValidationError::Size)));
    assert!(matches!(
        validate_image(&[0u8; 4096]),
        Err(ValidationError::Size)
    ));
    let short = [0u8; SUPER_BYTES - 1];
    assert!(matches!(validate_image(&short), Err(ValidationError::Size)));
}

// ---------------------------------------------------------------------------
// 10. D7 honesty: production mounts stay closed.
// ---------------------------------------------------------------------------

/// decode_object_envelope STILL rejects any nonzero payload for the four
/// D7-pending objects, even with a valid recomputed CRC — the all-zero
/// pending-payload enforcement (design D1.5 fail-closed) is unchanged by
/// this work. The write gate stays closed without the full proof
/// conjunction.
///
/// EXPLICIT: infrastructure / candidate encodings != a D7 freeze
/// declaration. Nothing in this lane opens production snapshot or unified
/// writable mounts, and no test here asserts a freeze verdict. The
/// populated-object codecs remain candidates until D7 field-level bytes
/// are frozen by governance; runtime mount evidence remains G4.
#[test]
fn d7_honesty_production_closed() {
    for kind in [
        UnifiedSystemKind::SnapshotCatalog,
        UnifiedSystemKind::SnapshotSlot,
        UnifiedSystemKind::SnapshotRequest,
        UnifiedSystemKind::SnapshotProtection,
    ] {
        // The canonical pending state: 40 B envelope + all-zero payload.
        let mut block = [0u8; SUPER_BYTES];
        encode_object_envelope(kind, UUID, 1, &mut block).expect("pending envelope encodes");
        assert!(block[ENVELOPE_BYTES..].iter().all(|&b| b == 0));
        let env = decode_object_envelope(kind, &block).expect("all-zero payload accepted");
        assert_eq!(env.kind, kind);
        assert_eq!(env.fs_uuid, UUID);
        assert_eq!(env.generation, 1);

        // Nonzero payload right after the header: refused even with a
        // recomputed (valid) CRC — the all-zero enforcement is the gate.
        let mut populated = block;
        populated[ENVELOPE_BYTES] = 1;
        reseal(&mut populated);
        assert!(
            decode_object_envelope(kind, &populated).is_err(),
            "{kind:?}: nonzero payload must stay refused (D7-pending)"
        );
        // Nonzero payload at the very last byte: same refusal.
        let mut tail = block;
        tail[SUPER_BYTES - 1] = 0xFF;
        reseal(&mut tail);
        assert!(decode_object_envelope(kind, &tail).is_err());
        // Cross-kind decode fails on the magic binding.
        let other = match kind {
            UnifiedSystemKind::SnapshotCatalog => UnifiedSystemKind::SnapshotSlot,
            _ => UnifiedSystemKind::SnapshotCatalog,
        };
        assert!(decode_object_envelope(other, &block).is_err());
    }
    // Baseline kinds have no new-envelope magic: the unified envelope
    // codec never acts as their baseline codec.
    let zero = [0u8; SUPER_BYTES];
    assert!(decode_object_envelope(UnifiedSystemKind::BootEpoch, &zero).is_err());
    let mut baseline_block = [0u8; SUPER_BYTES];
    assert!(
        encode_object_envelope(UnifiedSystemKind::BootEpoch, UUID, 1, &mut baseline_block).is_err()
    );

    // D6.2 write gate: only the full proof conjunction opens writes; every
    // partial combination stays Unauthorized (production mounts closed).
    for proof in [false, true] {
        for current in [false, true] {
            for authority in [false, true] {
                let r = open_writes_gate(proof, current, authority);
                if proof && current && authority {
                    assert_eq!(r, Ok(()));
                } else {
                    assert_eq!(r, Err(SecError::Unauthorized));
                }
            }
        }
    }

    // The registration honesty matches the closed production state: every
    // D7-pending schema is still Provisional (no Locked freeze claim).
    let m = d7_manifest();
    for name in [
        "RequestRecord",
        "ProtectionPayload",
        "RecoveryManifest",
        "GcCursor",
        "MigrationWitnessWire",
        "FileReqKey",
        "SnapshotKey",
    ] {
        assert_eq!(
            m.lookup(name, 1).unwrap().status,
            SchemaStatus::Provisional,
            "{name} must stay Provisional until D7 field-level freeze"
        );
    }
}

// ---------------------------------------------------------------------------
// 11. Private codec constants bound behaviorally through the real encoders.
// ---------------------------------------------------------------------------

/// The transcribed private literals (catalog payload MAGIC, protection
/// PAYLOAD_BYTES/USED_BYTES) are bound to the REAL production
/// encoders/decoders, so a production drift fails a test instead of
/// silently invalidating the registration. Endpoint key sizes (36/40) are
/// bound by encode/decode roundtrips. (The GC cursor's private magic is
/// bound the same way in test 6; the request RECORD_MAGIC's full record
/// vectors live in tests/snapshot_d7_wire.rs.)
#[test]
fn private_codec_constants_behaviorally_bound() {
    // Catalog: envelope magic at offset 0 (the REGISTERED magic), private
    // payload magic at offset 40 (transcribed literal, NOT registered).
    let catalog = CatalogRecord {
        fs_uuid: UUID,
        generation: 1,
        next_snapshot_id: 1,
        entries: [CatalogEntry::Free { slot_generation: 0 }; SNAPSHOT_SLOTS as usize],
    };
    let mut block = [0u8; SUPER_BYTES];
    catalog
        .encode(&mut block)
        .expect("all-free catalog encodes");
    assert_eq!(le32(&block, 0), SNAP_CATALOG_MAGIC);
    assert_eq!(le32(&block, ENVELOPE_BYTES), CATALOG_PAYLOAD_MAGIC);
    let decoded = CatalogRecord::decode(SNAPSHOT_CATALOG_BLOCK, &block)
        .expect("catalog roundtrips at its ratified block");
    assert_eq!(decoded, catalog);
    // The fixed-block binding is enforced by the production decoder.
    assert_eq!(
        CatalogRecord::decode(SNAPSHOT_CATALOG_BLOCK + 1, &block),
        Err(SecError::Conflict)
    );

    // Protection: payload version/len at 40/42, used region ends at 208.
    let record = ProtectionRecord {
        fs_uuid: UUID,
        object_generation: 1,
        protection_generation: 1,
        live_view_epoch: 1,
        online_age_ns: 0,
        retention_deadlines: [0; SNAPSHOT_SLOTS as usize],
        writes_open: false,
        restore_phase: RestorePhase::Idle,
        cleanup_frozen: false,
        reopen_proof_digest: [0; 32],
        restore_obligation_digest: [0; 32],
    };
    let mut block = [0u8; SUPER_BYTES];
    record
        .encode(&mut block)
        .expect("idle protection record encodes");
    assert_eq!(le32(&block, 0), SNAP_PROTECTION_MAGIC);
    assert_eq!(le16(&block, 40), 1); // PAYLOAD_VERSION
    assert_eq!(le16(&block, 42), PROTECTION_PAYLOAD_BYTES);
    assert!(block[PROTECTION_USED_BYTES..].iter().all(|&b| b == 0));
    assert_eq!(
        ProtectionRecord::decode(&block).expect("protection roundtrips"),
        record
    );
    // One byte past the used region (with a valid recomputed CRC) is
    // refused: the 208 B boundary is real, not just a transcribed number.
    let mut over = block;
    over[PROTECTION_USED_BYTES] = 1;
    reseal(&mut over);
    assert_eq!(ProtectionRecord::decode(&over), Err(SecError::Invalid));

    // Request record magic: RequestRecord carries private fields, so a
    // roundtrip is not constructible here (the record vectors live in
    // tests/snapshot_d7_wire.rs). Per the S1 convention the transcribed
    // private RECORD_MAGIC drift is caught by that vector lane; this probe
    // binds only that the record word is distinct from the REGISTERED
    // envelope magic and from the catalog payload word (no confusion).
    assert_ne!(REQUEST_RECORD_MAGIC, SNAP_REQUEST_MAGIC);
    assert_ne!(REQUEST_RECORD_MAGIC, CATALOG_PAYLOAD_MAGIC);
    assert_eq!(RECORD_BYTES, 512);

    // Endpoint keys: 36 B / 40 B roundtrips and wrong-size refusal.
    let file_key = FileReqKey {
        fs_uuid: UUID,
        client_slot: 0,
        client_generation: 1,
        request_seq: 1,
    };
    let raw = file_key.encode().expect("valid file request key");
    assert_eq!(raw.len(), FILE_REQ_KEY_BYTES);
    assert_eq!(FileReqKey::decode(&raw).expect("key roundtrips"), file_key);
    assert!(FileReqKey::decode(&raw[..FILE_REQ_KEY_BYTES - 1]).is_err());
    let snap_key = SnapshotKey {
        fs_uuid: UUID,
        snapshot_id: 1,
        slot: 0,
        slot_generation: 1,
    };
    let raw = snap_key.encode().expect("valid snapshot key");
    assert_eq!(raw.len(), SNAPSHOT_KEY_BYTES);
    assert_eq!(SnapshotKey::decode(&raw).expect("key roundtrips"), snap_key);
    assert!(SnapshotKey::decode(&raw[..SNAPSHOT_KEY_BYTES - 1]).is_err());
}
