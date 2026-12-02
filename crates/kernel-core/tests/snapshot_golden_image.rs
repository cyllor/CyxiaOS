//! D7 / SAD-00 G1 — unified eight-object golden image (media v1, 512 MiB).
//!
//! Finding: "D7 快照介质字节级契约未冻结". Acceptance artifact: a deterministic
//! unified v1 volume carrying ALL EIGHT system objects with POPULATED payloads
//! (F06 §9.8.1 strategy A: 4 baseline BootEpoch/Receipts/Acl/Security + 4 new
//! Catalog/Slot/Request/Protection). F15:109 — the legacy four-object fixture
//! evidence is labelled separately and can NOT substitute for this unified
//! eight-object volume; empty-payload fixtures are likewise insufficient.
//!
//! Construction (production codecs only, no hand-rolled object bytes):
//!   * `file_format_v1::format_unified_with_scratch_file` publishes the frozen
//!     baseline geometry (superblock pair, bitmap, 256-inode table, root
//!     directory + one immutable scratch file, the four baseline objects and
//!     the four generation-1 D1.5 snapshot envelopes with zero tails).
//!   * The four new objects are then populated through their public codecs:
//!     `catalog_candidate::CatalogRecord::encode`,
//!     `slot_candidate::SlotDescriptor::encode` (+ 14-page business inode
//!     mirror), `request_store::{RequestStoreHeader, RequestRecord}::encode`,
//!     `protection_candidate::ProtectionRecord::encode`.
//!   * The superblock pair is advanced to a committed checkpoint (generation 3,
//!     LSN 12, log epoch 3), byte-identical across both homes as the independent
//!     validator requires, so the request store's terminal records have a
//!     committed LSN ceiling. New-object envelope generations stay 1 to match
//!     their inode generations (the independent validator binds the two).
//!
//! Determinism: every value is a fixed constant or a digest of fixed bytes;
//! the image is represented as a sparse block map (absent block == all zero),
//! exactly like `tools/v020_g1_genesis.py`. SHA-256 is streamed block by block
//! with a static zero-block fast path. Two independent construction runs must
//! produce identical maps and identical hashes.
//!
//! Validation: BOTH the independent read-only validator (lane T3,
//! `media_independent_validator_v1::validate_image`, mounted unconditionally by
//! the coordinator) AND the production resident validator
//! (`file_mount_v1::validate_unified_resident`) must accept the golden image,
//! and BOTH must reject every negative mutation below.
//!
//! HASH-PIN status (honest): the pinned SHA-256 in
//! `tools/fixtures/v0301-unified-golden.sha256` is a *reference candidate*
//! computed by an independent byte-level reconstruction, NOT yet confirmed
//! against this Rust construction (cargo is not run in this lane). The
//! `golden_hash_matches_pinned_fixture` test is therefore `#[ignore]`d: the
//! coordinator runs it ONCE (`cargo test -p cyxia-kernel-core --test
//! snapshot_golden_image -- --ignored`) to confirm or re-pin the fixture from
//! the printed Rust hash. No hash is claimed verified until that run.
//!
//! Tests are WRITTEN, NOT EXECUTED in this lane (T3 module unmounted; the
//! coordinator runs everything after convergence).

use std::collections::BTreeMap;

use cyxia_kernel_core::security::{
    Error,
    boot_epoch_v1::BootEpochStoreV1,
    epoch_redo_v0199::EpochBlockIo,
    file_format_v1::{
        FormatManifest, FormatWorkspace, SCRATCH_FILE_BLOCK, SCRATCH_FILE_DATA,
        format_unified_with_scratch_file,
    },
    file_index_v0199::{FileStreamIndexV4, SecurityStateStoreV2},
    file_media_unified_v1::{
        self as unified, BUSINESS_INODES, CANONICAL_BUSINESS_START, SLOT_MIRROR_BLOCKS,
        SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START,
        SNAPSHOT_SLOT_START, SNAPSHOT_STRIDE, UnifiedSystemKind, UnifiedSystemObject,
        catalog_candidate::{CatalogBinding, CatalogEntry, CatalogRecord},
        protection_candidate::{ProtectionRecord, RestorePhase},
        request_store::{
            self, MAINTENANCE_RECORDS, ORDINARY_RECORDS, RECORD_BYTES, RECORDS, RECOVERY_RECORDS,
            RequestRecord, RequestState, RequestStoreHeader, Watermark, record_location,
            record_partition,
        },
        slot_candidate::{SlotDescriptor, SlotIdentity},
    },
    file_media_v0199::{
        BITMAP_START, BLOCK_COUNT, DATA_START, INODE_START, SUPER_BYTES, SUPER_MAGIC, SuperblockV1,
        crc32c_zeroed,
    },
    file_mount_v1::{MountEvidence, Workspace as MountWorkspace, validate_unified_resident},
    file_structure_v1::{INODE_BYTES, INODES, SystemKind, SystemObject},
    media_independent_validator_v1::{ImageReport, ValidationError, validate_image},
    offline_config_v1::Principal,
    snapshot_service_v4::{FileReqKey, RestoreMode, SnapshotKey, SnapshotRequest, encode_request},
};
use sha2::{Digest, Sha256};

/// Fixed volume identity for the unified golden image (16 ASCII bytes).
const UUID: [u8; 16] = *b"CYX-G1-UNIFIED01";

/// Committed checkpoint pair. The independent validator (T3) requires the two
/// superblock homes to be BYTE-IDENTICAL, so both carry generation 3 / LSN 12 /
/// log epoch 3. LSN ceiling 12 covers every terminal request record. The
/// production `unified_superblock_pair` accepts an identical pair as well.
const SB_GENERATION: u64 = 3;
const SB_CHECKPOINT_LSN: u64 = 12;

/// Object data generation (envelope headers). T3 binds each new object's
/// envelope generation to its inode generation, which the formatter fixes at
/// 1; the populated payloads therefore also carry generation 1. The manifest
/// minimum is 1, so the production resident gate (header >= minimum) accepts.
const OBJECT_GENERATION: u64 = 1;
const PROTECTION_GENERATION: u64 = 3;
const LIVE_VIEW_EPOCH: u64 = 3;
const ONLINE_AGE_NS: u64 = 1000;

const PINNED_HASH: &str = include_str!("../../../tools/fixtures/v0301-unified-golden.sha256");

// ---------------------------------------------------------------------------
// Sparse block map + read-only / writable EpochBlockIo adapters
// ---------------------------------------------------------------------------

type BlockMap = BTreeMap<u32, [u8; SUPER_BYTES]>;

fn block(map: &BlockMap, b: u32) -> [u8; SUPER_BYTES] {
    map.get(&b).copied().unwrap_or([0; SUPER_BYTES])
}

/// Writable sparse disk used only during construction.
#[derive(Default)]
struct SparseDisk {
    blocks: BlockMap,
}
impl EpochBlockIo for SparseDisk {
    fn read(&mut self, b: u32, out: &mut [u8; SUPER_BYTES]) -> Result<(), Error> {
        *out = block(&self.blocks, b);
        Ok(())
    }
    fn write(&mut self, b: u32, bytes: &[u8; SUPER_BYTES]) -> Result<(), Error> {
        self.blocks.insert(b, *bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Read-only view handed to the production validator (writes are refused).
struct ReadOnly<'a>(&'a BlockMap);
impl EpochBlockIo for ReadOnly<'_> {
    fn read(&mut self, b: u32, out: &mut [u8; SUPER_BYTES]) -> Result<(), Error> {
        *out = block(self.0, b);
        Ok(())
    }
    fn write(&mut self, _: u32, _: &[u8; SUPER_BYTES]) -> Result<(), Error> {
        panic!("golden-image validation is read-only");
    }
    fn flush(&mut self) -> Result<(), Error> {
        panic!("golden-image validation is read-only");
    }
}

/// Materialize the full 512 MiB contiguous image into a reused buffer. Only
/// the validators that require a contiguous slice call this; one Vec at a time.
fn materialize(map: &BlockMap, out: &mut Vec<u8>) {
    out.clear();
    out.resize(BLOCK_COUNT as usize * SUPER_BYTES, 0);
    for (&b, bytes) in map {
        let at = b as usize * SUPER_BYTES;
        out[at..at + SUPER_BYTES].copy_from_slice(bytes);
    }
}

/// Deterministic streaming SHA-256 over the whole 512 MiB, block by block,
/// hashing a static zero block for every absent (sparse) block.
fn image_sha256(map: &BlockMap) -> [u8; 32] {
    const ZERO: [u8; SUPER_BYTES] = [0; SUPER_BYTES];
    let mut hash = Sha256::new();
    for b in 0..BLOCK_COUNT {
        match map.get(&b) {
            Some(bytes) => hash.update(bytes),
            None => hash.update(ZERO),
        }
    }
    hash.finalize().into()
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Manifest inputs (fixed constants)
// ---------------------------------------------------------------------------

fn principals() -> [Principal; 16] {
    core::array::from_fn(|i| Principal {
        id: (i + 1) as u64,
        generation: 1,
    })
}

fn security_state() -> SecurityStateStoreV2 {
    SecurityStateStoreV2 {
        fs_uuid: UUID,
        state_generation: 1,
        rule_min_generation: 1,
        security_min_generation: 1,
        key_generation: 1,
        isolated_service_bitmap: 0,
        last_boot_epoch: 0,
        offline_config_generation: 1,
        offline_config_hash: Sha256::digest(b"CYXIA-G1-UNIFIED-GOLDEN-OFFLINE-CONFIG-V1").into(),
        service_generations: [1; 16],
    }
}

fn baseline_system() -> [SystemObject; 4] {
    [
        SystemObject {
            kind: SystemKind::BootEpoch,
            inode: unified::BOOT_INODE,
            generation: 1,
            first_block: DATA_START,
        },
        SystemObject {
            kind: SystemKind::Receipts,
            inode: unified::RECEIPTS_INODE,
            generation: 1,
            first_block: DATA_START + 1,
        },
        SystemObject {
            kind: SystemKind::Acl,
            inode: unified::ACL_INODE,
            generation: 1,
            first_block: DATA_START + 8,
        },
        SystemObject {
            kind: SystemKind::Security,
            inode: unified::SECURITY_INODE,
            generation: 1,
            first_block: DATA_START + 12,
        },
    ]
}

fn snapshot_objects() -> [UnifiedSystemObject; 4] {
    let obj = |kind: UnifiedSystemKind, first_block: u32| UnifiedSystemObject {
        kind,
        inode: kind.inode_slot(),
        generation: 1,
        first_block,
    };
    [
        obj(UnifiedSystemKind::SnapshotCatalog, SNAPSHOT_CATALOG_BLOCK),
        obj(UnifiedSystemKind::SnapshotSlot, SNAPSHOT_SLOT_START),
        obj(UnifiedSystemKind::SnapshotRequest, SNAPSHOT_REQUEST_START),
        obj(
            UnifiedSystemKind::SnapshotProtection,
            SNAPSHOT_PROTECTION_BLOCK,
        ),
    ]
}

fn manifest() -> FormatManifest {
    FormatManifest {
        fs_uuid: UUID,
        root_block: CANONICAL_BUSINESS_START,
        system: baseline_system(),
        principals: principals(),
        security: security_state(),
    }
}

// ---------------------------------------------------------------------------
// Snapshot payload identities (fixed constants)
// ---------------------------------------------------------------------------

fn slot_identity(slot: u32, snapshot_id: u64, capture_lsn: u64, created: u64) -> SlotIdentity {
    SlotIdentity {
        fs_uuid: UUID,
        snapshot_id,
        slot,
        slot_generation: 1,
        captured_live_view_epoch: LIVE_VIEW_EPOCH,
        capture_commit_lsn: capture_lsn,
        created_online_age_ns: created,
    }
}

fn snapshot_key(slot: u32, snapshot_id: u64) -> SnapshotKey {
    SnapshotKey {
        fs_uuid: UUID,
        snapshot_id,
        slot,
        slot_generation: 1,
    }
}

fn req_key(client_slot: u32, request_seq: u64) -> FileReqKey {
    FileReqKey {
        fs_uuid: UUID,
        client_slot,
        client_generation: 1,
        request_seq,
    }
}

/// Build a validated durable request frame through the public encoder, decode
/// it exactly as the service would, and project the pending admission record.
/// The frame is local; `RequestRecord::pending` copies everything it needs.
fn pending_record(op: u16, key: FileReqKey, live_view_epoch: u64, body: &[u8]) -> RequestRecord {
    let mut frame = [0u8; 1024];
    let n = encode_request(
        op,
        key.request_seq,
        Some(key),
        live_view_epoch,
        body,
        73,
        &mut frame,
    )
    .expect("encode request");
    let request = SnapshotRequest::decode(&frame[..n], 73).expect("decode request");
    RequestRecord::pending(&request).expect("pending admission")
}

fn create_body(retention_ns: u64, slot_class: u32) -> [u8; 16] {
    let mut body = [0u8; 16];
    body[..8].copy_from_slice(&retention_ns.to_le_bytes());
    body[8..12].copy_from_slice(&slot_class.to_le_bytes());
    body[12..16].copy_from_slice(&1u32.to_le_bytes());
    body
}

fn restore_body(key: SnapshotKey, mode: RestoreMode) -> [u8; 48] {
    let mut body = [0u8; 48];
    body[..40].copy_from_slice(&key.encode().unwrap());
    body[40..44].copy_from_slice(&(mode as u32).to_le_bytes());
    body
}

fn delete_body(key: SnapshotKey) -> [u8; 40] {
    key.encode().unwrap()
}

fn extend_body(key: SnapshotKey, retention_ns: u64) -> [u8; 48] {
    let mut body = [0u8; 48];
    body[..40].copy_from_slice(&key.encode().unwrap());
    body[40..48].copy_from_slice(&retention_ns.to_le_bytes());
    body
}

fn freeze_set_body(protection_generation: u64, reason: u32) -> [u8; 16] {
    let mut body = [0u8; 16];
    body[..8].copy_from_slice(&protection_generation.to_le_bytes());
    body[8..12].copy_from_slice(&reason.to_le_bytes());
    body
}

/// One terminal/unknown successor of a pending admission. `payload` replaces
/// the application body; terminal states seal their result digest.
fn finish(
    mut record: RequestRecord,
    state: RequestState,
    result_code: i32,
    log_epoch: u64,
    txid: u64,
    commit_lsn: u64,
    new_live_view_epoch: u64,
    payload: &[u8],
) -> RequestRecord {
    record.state = state;
    record.result_code = result_code;
    record.log_epoch = log_epoch;
    record.txid = txid;
    record.commit_lsn = commit_lsn;
    record.new_live_view_epoch = new_live_view_epoch;
    record.replace_payload(payload).unwrap();
    if state.terminal() {
        record.seal_result().unwrap();
    }
    record
}

fn put_record(map: &mut BlockMap, index: usize, record: &RequestRecord) {
    let (home, range) = record_location(index).unwrap();
    let mut page = block(map, home);
    let mut raw = [0u8; RECORD_BYTES];
    record.encode(&mut raw).unwrap();
    page[range].copy_from_slice(&raw);
    map.insert(home, page);
}

// ---------------------------------------------------------------------------
// Golden image construction
// ---------------------------------------------------------------------------

fn build_golden() -> BlockMap {
    // 1. Production formatter: baseline geometry + scratch file + gen-1 envelopes.
    let mut disk = SparseDisk::default();
    let mut format_ws = FormatWorkspace::new();
    format_unified_with_scratch_file(
        &mut disk,
        BLOCK_COUNT,
        &manifest(),
        &snapshot_objects(),
        &mut format_ws,
    )
    .expect("format unified golden baseline");
    let mut map = disk.blocks;

    // 2. The 14-page slot mirror is the exact business inode table (inodes
    //    0..223 == the first 14 inode-table pages). System segment 224..231 and
    //    reserved 232..255 never enter the mirror (F06 §9.8.1).
    let mut mirror = Vec::with_capacity(SLOT_MIRROR_BLOCKS as usize * SUPER_BYTES);
    for page in 0..SLOT_MIRROR_BLOCKS {
        mirror.extend_from_slice(&block(&map, INODE_START + page));
    }
    let mirror_sha: [u8; 32] = Sha256::digest(&mirror).into();

    // 3. Slot descriptors. Slot 0's first block doubles as the SlotStore
    //    envelope (store_generation Some); slot 1 has no envelope (None).
    let identity0 = slot_identity(0, 1, 8, 100);
    let identity1 = slot_identity(1, 2, 10, 200);
    let mut desc0 = [0u8; SUPER_BYTES];
    SlotDescriptor {
        identity: identity0,
        store_generation: Some(OBJECT_GENERATION),
        inode_image_sha256: mirror_sha,
    }
    .encode(&mut desc0)
    .unwrap();
    let desc0_sha: [u8; 32] = Sha256::digest(desc0).into();
    let mut desc1 = [0u8; SUPER_BYTES];
    SlotDescriptor {
        identity: identity1,
        store_generation: None,
        inode_image_sha256: mirror_sha,
    }
    .encode(&mut desc1)
    .unwrap();
    let desc1_sha: [u8; 32] = Sha256::digest(desc1).into();

    let desc_block0 = SNAPSHOT_SLOT_START; // slot 0 descriptor
    let desc_block1 = SNAPSHOT_SLOT_START + SNAPSHOT_STRIDE; // slot 1 descriptor
    map.insert(desc_block0, desc0);
    map.insert(desc_block1, desc1);
    for slot_desc in [desc_block0, desc_block1] {
        for page in 0..SLOT_MIRROR_BLOCKS {
            map.insert(slot_desc + 1 + page, block(&map, INODE_START + page));
        }
    }

    // 4. Catalog: 1 Active (slot 0) + 1 Deleting (slot 1) + 6 free slots.
    let catalog = CatalogRecord {
        fs_uuid: UUID,
        generation: OBJECT_GENERATION,
        next_snapshot_id: 3,
        entries: [
            CatalogEntry::Active(CatalogBinding {
                identity: identity0,
                descriptor_sha256: desc0_sha,
            }),
            CatalogEntry::Deleting {
                binding: CatalogBinding {
                    identity: identity1,
                    descriptor_sha256: desc1_sha,
                },
                root_drop_commit_lsn: 11,
            },
            CatalogEntry::Free { slot_generation: 0 },
            CatalogEntry::Free { slot_generation: 0 },
            CatalogEntry::Free { slot_generation: 0 },
            CatalogEntry::Free { slot_generation: 0 },
            CatalogEntry::Free { slot_generation: 0 },
            CatalogEntry::Free { slot_generation: 0 },
        ],
    };
    let mut catalog_block = [0u8; SUPER_BYTES];
    catalog.encode(&mut catalog_block).unwrap();
    map.insert(SNAPSHOT_CATALOG_BLOCK, catalog_block);

    // 5. Request store: header (16 principal watermarks) + 8 populated records
    //    spanning Pending/Done/Unknown/Incomplete/Failed across the 48/8/8
    //    ordinary/maintenance/recovery partitions.
    let mut watermarks = [Watermark::EMPTY; 16];
    watermarks[0] = Watermark {
        client_generation: 1,
        highest_accepted_seq: 4,
    };
    watermarks[14] = Watermark {
        client_generation: 1,
        highest_accepted_seq: 2,
    };
    watermarks[15] = Watermark {
        client_generation: 1,
        highest_accepted_seq: 2,
    };
    let header = RequestStoreHeader {
        fs_uuid: UUID,
        generation: OBJECT_GENERATION,
        watermarks,
    };
    let mut header_block = [0u8; SUPER_BYTES];
    header.encode(&mut header_block).unwrap();
    map.insert(SNAPSHOT_REQUEST_START, header_block);

    // Ordinary partition (client slot 0).
    put_record(
        &mut map,
        0,
        &pending_record(
            unified::SNAP_OP_CREATE,
            req_key(0, 1),
            LIVE_VIEW_EPOCH,
            &create_body(64800, 1),
        ),
    );

    let mut done_create = pending_record(
        unified::SNAP_OP_CREATE,
        req_key(0, 2),
        LIVE_VIEW_EPOCH,
        &create_body(64800, 1),
    );
    done_create.snapshot_key = Some(snapshot_key(0, 1));
    let mut create_payload = [0u8; 72];
    create_payload[..40].copy_from_slice(&snapshot_key(0, 1).encode().unwrap());
    create_payload[40..48].copy_from_slice(&LIVE_VIEW_EPOCH.to_le_bytes());
    create_payload[48..56].copy_from_slice(&8u64.to_le_bytes()); // capture lsn < commit 9
    create_payload[56..64].copy_from_slice(&100u64.to_le_bytes()); // created age
    create_payload[64..72].copy_from_slice(&900u64.to_le_bytes()); // deadline > created
    let done_create = finish(
        done_create,
        RequestState::Done,
        0,
        2,
        5,
        9,
        LIVE_VIEW_EPOCH,
        &create_payload,
    );
    put_record(&mut map, 1, &done_create);

    let unknown_create = finish(
        pending_record(
            unified::SNAP_OP_CREATE,
            req_key(0, 3),
            LIVE_VIEW_EPOCH,
            &create_body(64800, 1),
        ),
        RequestState::Unknown,
        -6,
        3,
        7,
        0,
        0,
        &create_body(64800, 1),
    );
    put_record(&mut map, 2, &unknown_create);

    let incomplete_extend = finish(
        pending_record(
            unified::SNAP_OP_EXTEND,
            req_key(0, 4),
            0,
            &extend_body(snapshot_key(0, 1), 64800),
        ),
        RequestState::Incomplete,
        -8,
        2,
        6,
        10,
        0,
        &[],
    );
    put_record(&mut map, 3, &incomplete_extend);

    // Maintenance partition (client slot 14).
    let mut delete_payload = [0u8; 56];
    delete_payload[..40].copy_from_slice(&snapshot_key(1, 2).encode().unwrap());
    delete_payload[40..48].copy_from_slice(&11u64.to_le_bytes()); // root drop == commit 11
    delete_payload[48..52].copy_from_slice(&1u32.to_le_bytes());
    let done_delete = finish(
        pending_record(
            unified::SNAP_OP_DELETE_EXPIRED,
            req_key(14, 1),
            0,
            &delete_body(snapshot_key(1, 2)),
        ),
        RequestState::Done,
        0,
        3,
        9,
        11,
        0,
        &delete_payload,
    );
    put_record(&mut map, 48, &done_delete);

    let failed_freeze = finish(
        pending_record(
            unified::SNAP_OP_FREEZE_SET,
            req_key(14, 2),
            0,
            &freeze_set_body(PROTECTION_GENERATION, 1),
        ),
        RequestState::Failed,
        -5,
        2,
        10,
        10,
        0,
        &[],
    );
    put_record(&mut map, 49, &failed_freeze);

    // Recovery partition (client slot 15).
    put_record(
        &mut map,
        56,
        &pending_record(
            unified::SNAP_OP_RESTORE,
            req_key(15, 1),
            LIVE_VIEW_EPOCH,
            &restore_body(snapshot_key(0, 1), RestoreMode::PreserveDirty),
        ),
    );

    let failed_restore = finish(
        pending_record(
            unified::SNAP_OP_RESTORE,
            req_key(15, 2),
            LIVE_VIEW_EPOCH,
            &restore_body(snapshot_key(0, 1), RestoreMode::PreserveDirty),
        ),
        RequestState::Failed,
        -7,
        3,
        11,
        12,
        0,
        &[],
    );
    put_record(&mut map, 57, &failed_restore);

    // 6. Protection record (D6): idle, writes closed, retention deadlines bound
    //    to the catalog (Active 900 > created 100; Deleting 800 > created 200;
    //    free slots 0). Nonzero generations prove a populated payload.
    let protection = ProtectionRecord {
        fs_uuid: UUID,
        object_generation: OBJECT_GENERATION,
        protection_generation: PROTECTION_GENERATION,
        live_view_epoch: LIVE_VIEW_EPOCH,
        online_age_ns: ONLINE_AGE_NS,
        retention_deadlines: [900, 800, 0, 0, 0, 0, 0, 0],
        writes_open: false,
        restore_phase: RestorePhase::Idle,
        cleanup_frozen: false,
        reopen_proof_digest: [0; 32],
        restore_obligation_digest: [0; 32],
    };
    let mut protection_block = [0u8; SUPER_BYTES];
    protection.encode(&mut protection_block).unwrap();
    map.insert(SNAPSHOT_PROTECTION_BLOCK, protection_block);

    // 7. Advance the superblock pair to a committed checkpoint. Both homes are
    //    byte-identical (the independent validator's pair rule).
    let checkpoint = superblock_bytes(SB_GENERATION, SB_CHECKPOINT_LSN, SB_GENERATION);
    map.insert(0, checkpoint);
    map.insert(1, checkpoint);

    // 8. Keep the map sparse: drop every all-zero block (absent == zero).
    map.retain(|_, bytes| bytes.iter().any(|&b| b != 0));
    map
}

/// Frozen v1 superblock encoding (matches `SuperblockV1::decode`).
fn superblock_bytes(generation: u64, checkpoint_lsn: u64, log_epoch: u64) -> [u8; SUPER_BYTES] {
    let mut b = [0u8; SUPER_BYTES];
    b[..4].copy_from_slice(&SUPER_MAGIC.to_le_bytes());
    b[4..6].copy_from_slice(&1u16.to_le_bytes());
    b[6..8].copy_from_slice(&80u16.to_le_bytes());
    b[8..12].copy_from_slice(&(SUPER_BYTES as u32).to_le_bytes());
    b[12..16].copy_from_slice(&BLOCK_COUNT.to_le_bytes());
    b[16..32].copy_from_slice(&UUID);
    b[32..40].copy_from_slice(&generation.to_le_bytes());
    b[40..48].copy_from_slice(&checkpoint_lsn.to_le_bytes());
    b[48..56].copy_from_slice(&log_epoch.to_le_bytes());
    b[56..60].copy_from_slice(&BITMAP_START.to_le_bytes());
    b[60..64].copy_from_slice(&INODE_START.to_le_bytes());
    b[64..68].copy_from_slice(&DATA_START.to_le_bytes());
    b[68..72].copy_from_slice(&(INODES as u32).to_le_bytes());
    let crc = crc32c_zeroed(&b, 76).unwrap();
    b[76..80].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(SuperblockV1::decode(&b).unwrap().generation, generation);
    b
}

// ---------------------------------------------------------------------------
// Validator drivers
// ---------------------------------------------------------------------------

fn production_validate(map: &BlockMap) -> Result<MountEvidence, Error> {
    let sb = unified::unified_superblock_pair(&block(map, 0), &block(map, 1))?;
    let mut io = ReadOnly(map);
    let mut workspace = MountWorkspace::new();
    validate_unified_resident(
        &mut io,
        sb,
        &baseline_system(),
        &snapshot_objects(),
        &principals(),
        &mut workspace,
        |_, _, _| Ok(()),
    )
}

fn independent_validate(
    map: &BlockMap,
    buffer: &mut Vec<u8>,
) -> Result<ImageReport, ValidationError> {
    materialize(map, buffer);
    validate_image(buffer)
}

// ---------------------------------------------------------------------------
// Mutation helpers
// ---------------------------------------------------------------------------

fn mutate(map: &BlockMap, b: u32, f: impl FnOnce(&mut [u8; SUPER_BYTES])) -> BlockMap {
    let mut next = map.clone();
    let mut bytes = block(map, b);
    f(&mut bytes);
    next.insert(b, bytes);
    next
}

fn reseal_envelope(block: &mut [u8; SUPER_BYTES]) {
    let crc = crc32c_zeroed(block, 32).unwrap();
    put32(block, 32, crc);
}

fn reseal_inode(bytes: &mut [u8; SUPER_BYTES], slot_offset: usize) {
    let slot = &mut bytes[slot_offset..slot_offset + INODE_BYTES];
    let crc = crc32c_zeroed(slot, 252).unwrap();
    slot[252..256].copy_from_slice(&crc.to_le_bytes());
}

fn mutate_request(
    map: &BlockMap,
    index: usize,
    reseal_result: bool,
    edit: impl FnOnce(&mut [u8]),
) -> BlockMap {
    let (home, range) = record_location(index).unwrap();
    mutate(map, home, |page| {
        let row = &mut page[range];
        edit(row);
        if reseal_result {
            row[184..216].fill(0);
            row[508..512].fill(0);
            let digest = Sha256::digest(&*row);
            row[184..216].copy_from_slice(&digest);
        }
        let crc = crc32c_zeroed(row, 508).unwrap();
        put32(row, 508, crc);
    })
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// inode `id` lives at block INODE_START + id/16, offset (id%16)*256.
fn inode_home(id: u32) -> (u32, usize) {
    (INODE_START + id / 16, (id % 16) as usize * INODE_BYTES)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn golden_image_is_deterministic() {
    let first = build_golden();
    let second = build_golden();
    assert_eq!(first, second, "independent construction runs must match");
    assert_eq!(
        image_sha256(&first),
        image_sha256(&second),
        "streaming SHA-256 must match across runs"
    );
    // Geometry sanity: exactly 512 MiB worth of blocks, sparse representation.
    assert_eq!(BLOCK_COUNT, 131072);
    assert!(first.keys().all(|&b| b < BLOCK_COUNT));
}

#[test]
fn golden_hash_matches_pinned_fixture() {
    // HASH-PIN: pinned from the authoritative Rust construction (production
    // codecs) at convergence; the earlier independent Python reference
    // candidate differed and was superseded. Any construction drift fails here.
    let map = build_golden();
    let computed = hex(&image_sha256(&map));
    let pinned = PINNED_HASH.trim();
    assert_eq!(
        computed, pinned,
        "unified golden SHA-256 mismatch; re-pin tools/fixtures/v0301-unified-golden.sha256 with: {computed}"
    );
}

#[test]
fn independent_validator_accepts_golden() {
    let map = build_golden();
    let mut buffer = Vec::new();
    let report = independent_validate(&map, &mut buffer).expect("independent validator accepts");
    assert_eq!(report.blocks, 131072);
    assert_eq!(report.system_objects, 8);
}

#[test]
fn production_validator_accepts_golden() {
    let map = build_golden();
    let evidence = production_validate(&map).expect("production resident validator accepts");
    assert_eq!(evidence.system_blocks, unified::UNIFIED_SYSTEM_BLOCKS);
    assert_eq!(evidence.structure.live_inodes, 10); // root + scratch file + 8 system
    assert_eq!(evidence.structure.data_blocks, 153); // 151 system + root + file
    assert!(
        evidence.snapshot.is_some(),
        "populated snapshot homes mounted"
    );
    assert!(!evidence.writes_open(), "cold mount stays write-closed");
    // The same image must also pass the independent validator (cross-check).
    let mut buffer = Vec::new();
    assert!(independent_validate(&map, &mut buffer).is_ok());
}

#[test]
fn negative_mutations_rejected_by_both() {
    let golden = build_golden();
    let mut buffer = Vec::new();
    // Each closure produces one corrupted image from the golden baseline.
    let mutations: Vec<(&str, Box<dyn Fn(&BlockMap) -> BlockMap>)> = vec![
        ("superblock_crc", Box::new(|m| mutate(m, 0, |b| b[76] ^= 1))),
        (
            "envelope_crc_catalog",
            Box::new(|m| mutate(m, SNAPSHOT_CATALOG_BLOCK, |b| b[32] ^= 1)),
        ),
        (
            "envelope_crc_slot",
            Box::new(|m| mutate(m, SNAPSHOT_SLOT_START, |b| b[32] ^= 1)),
        ),
        (
            "envelope_crc_request",
            Box::new(|m| mutate(m, SNAPSHOT_REQUEST_START, |b| b[32] ^= 1)),
        ),
        (
            "envelope_crc_protection",
            Box::new(|m| mutate(m, SNAPSHOT_PROTECTION_BLOCK, |b| b[32] ^= 1)),
        ),
        (
            "bitmap_inode_disagreement",
            Box::new(|m| {
                // Clear the allocation bit for the live root block 4269.
                let target = CANONICAL_BUSINESS_START;
                let page = BITMAP_START + target / (SUPER_BYTES as u32 * 8);
                let byte = ((target % (SUPER_BYTES as u32 * 8)) / 8) as usize;
                let bit = target % 8;
                mutate(m, page, |b| b[byte] &= !(1u8 << bit))
            }),
        ),
        (
            "system_map_block_shift",
            Box::new(|m| {
                // Move the catalog inode extent off its ratified fixed block.
                let (home, off) = inode_home(unified::CATALOG_INODE as u32);
                mutate(m, home, |b| {
                    put32(b, off + 52, SNAPSHOT_CATALOG_BLOCK + 1);
                    reseal_inode(b, off);
                })
            }),
        ),
        (
            "reserved_inode_nonzero",
            Box::new(|m| {
                // Reserved inode 232 must stay empty (generation 0).
                let (home, off) = inode_home(unified::RESERVED_INODE_START as u32);
                mutate(m, home, |b| {
                    let slot = &mut b[off..off + INODE_BYTES];
                    slot.fill(0);
                    slot[..4].copy_from_slice(&0x4359_494eu32.to_le_bytes());
                    slot[8..16].copy_from_slice(&1u64.to_le_bytes());
                    let crc = crc32c_zeroed(slot, 252).unwrap();
                    slot[252..256].copy_from_slice(&crc.to_le_bytes());
                })
            }),
        ),
        (
            "nonzero_tail",
            Box::new(|m| {
                mutate(m, SNAPSHOT_PROTECTION_BLOCK, |b| {
                    b[SUPER_BYTES - 1] = 1;
                    reseal_envelope(b);
                })
            }),
        ),
        (
            "open_without_proof",
            Box::new(|m| {
                mutate(m, SNAPSHOT_PROTECTION_BLOCK, |b| {
                    b[136] = 1;
                    b[144..176].fill(0);
                    reseal_envelope(b);
                })
            }),
        ),
        (
            "request_partition_geometry",
            Box::new(|m| {
                mutate(m, SNAPSHOT_REQUEST_START, |b| {
                    b[50] ^= 1;
                    reseal_envelope(b);
                })
            }),
        ),
        (
            "watermark_slot_resealed",
            Box::new(|m| {
                mutate(m, SNAPSHOT_REQUEST_START, |b| {
                    let row = &mut b[512..640];
                    row[8] = 1;
                    let crc = crc32c_zeroed(row, 124).unwrap();
                    row[124..].copy_from_slice(&crc.to_le_bytes());
                    reseal_envelope(b);
                })
            }),
        ),
        (
            "orphan_request_tail_page",
            Box::new(|m| mutate(m, SNAPSHOT_REQUEST_START + 15, |b| b[0] = 1)),
        ),
        (
            "duplicate_request_record",
            Box::new(|m| {
                mutate(m, SNAPSHOT_REQUEST_START + 1, |b| {
                    b.copy_within(0..512, 512);
                })
            }),
        ),
        (
            "directory_name_nul",
            Box::new(|m| {
                // NUL inside the scratch file name, CRC resealed so the UTF-8
                // / NUL rule (not the CRC) is what rejects it.
                mutate(m, CANONICAL_BUSINESS_START, |b| {
                    b[16] = 0;
                    let crc = crc32c_zeroed(&b[..128], 124).unwrap();
                    b[124..128].copy_from_slice(&crc.to_le_bytes());
                })
            }),
        ),
        (
            "extent_overlap",
            Box::new(|m| {
                // Point the scratch file inode at the root's block (alias).
                let (home, off) = inode_home(1);
                mutate(m, home, |b| {
                    put32(b, off + 52, CANONICAL_BUSINESS_START);
                    reseal_inode(b, off);
                })
            }),
        ),
    ];
    assert!(mutations.len() >= 8);
    for (name, make) in &mutations {
        let bad = make(&golden);
        assert_ne!(bad, golden, "{name}: mutation must change the image");
        assert!(
            production_validate(&bad).is_err(),
            "{name}: production validator must reject"
        );
        assert!(
            independent_validate(&bad, &mut buffer).is_err(),
            "{name}: independent validator must reject"
        );
    }
}

#[test]
fn resealed_pending_and_unknown_requests_bind_original_bytes() {
    let golden = build_golden();
    let mut buffer = Vec::new();
    for (label, index, offset, value) in [
        ("pending retention", 0, 220, 64_801),
        ("unknown live view", 2, 128, LIVE_VIEW_EPOCH + 1),
        ("restore snapshot in row", 56, 104, 2),
    ] {
        let bad = mutate_request(&golden, index, false, |row| {
            row[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        });
        assert!(production_validate(&bad).is_err(), "{label}");
        assert_eq!(
            independent_validate(&bad, &mut buffer),
            Err(ValidationError::SnapshotPayload),
            "{label}"
        );
    }
}

#[test]
fn resealed_terminal_requests_require_consistent_results() {
    let golden = build_golden();
    let mut buffer = Vec::new();
    for (label, index, offset, value) in [
        ("created snapshot in result", 1, 236, 2u64),
        ("delete root-drop LSN", 48, 260, 12),
        ("failed freeze carries output", 49, 216, 1),
    ] {
        let bad = mutate_request(&golden, index, true, |row| {
            row[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        });
        assert!(production_validate(&bad).is_err(), "{label}");
        assert_eq!(
            independent_validate(&bad, &mut buffer),
            Err(ValidationError::SnapshotPayload),
            "{label}"
        );
    }
}

#[test]
fn unprotected_snapshot_homes_allow_only_empty_slot_and_request_payloads() {
    let golden = build_golden();
    let mut unprotected = golden.clone();
    for first in [
        SNAPSHOT_CATALOG_BLOCK,
        SNAPSHOT_PROTECTION_BLOCK,
        SNAPSHOT_SLOT_START,
    ] {
        unprotected = mutate(&unprotected, first, |page| {
            page[unified::ENVELOPE_BYTES..].fill(0);
            reseal_envelope(page);
        });
    }
    for page in
        SNAPSHOT_SLOT_START + 1..SNAPSHOT_SLOT_START + UnifiedSystemKind::SnapshotSlot.blocks()
    {
        unprotected.remove(&page);
    }
    let requests_only = unprotected.clone();
    // A materialized request header with no occupied records is legitimate.
    for page in SNAPSHOT_REQUEST_START + 1
        ..SNAPSHOT_REQUEST_START + UnifiedSystemKind::SnapshotRequest.blocks()
    {
        unprotected.remove(&page);
    }
    let mut buffer = Vec::new();
    assert!(production_validate(&unprotected).is_ok());
    assert!(independent_validate(&unprotected, &mut buffer).is_ok());

    let slot_bytes_only = mutate(&unprotected, SNAPSHOT_SLOT_START + 1, |page| page[3] = 1);
    let protection_without_catalog = mutate(&golden, SNAPSHOT_CATALOG_BLOCK, |page| {
        page[unified::ENVELOPE_BYTES..].fill(0);
        reseal_envelope(page);
    });
    for (label, map) in [
        ("unprotected retained request", requests_only),
        ("unprotected slot bytes", slot_bytes_only),
        (
            "protection with uninitialized catalog",
            protection_without_catalog,
        ),
    ] {
        assert!(production_validate(&map).is_err(), "{label}");
        assert_eq!(
            independent_validate(&map, &mut buffer),
            Err(ValidationError::SnapshotPayload),
            "{label}"
        );
    }

    // With protection initialized, an unbound FREE slot can retain old
    // storage while referenced active and deleting slots are checked.
    let free_slot = SNAPSHOT_SLOT_START + 2 * SNAPSHOT_STRIDE;
    let retained_bytes = mutate(&golden, free_slot, |page| page[40] = 1);
    assert!(production_validate(&retained_bytes).is_ok());
    assert!(independent_validate(&retained_bytes, &mut buffer).is_ok());
}

#[test]
fn eight_objects_populated_not_zero() {
    let map = build_golden();
    // Baseline four carry nonzero payloads. The Receipts object's receipt
    // records are canonically empty at genesis; its populated home is the
    // FileStreamIndex at receipts_first + 6.
    for b in [
        DATA_START,      // BootEpoch
        DATA_START + 8,  // Acl
        DATA_START + 12, // Security
        DATA_START + 7,  // Receipts: FileStreamIndex (receipts first + 6)
    ] {
        assert!(
            block(&map, b).iter().any(|&v| v != 0),
            "baseline object block {b} must be populated"
        );
    }
    // Catalog: nonzero payload with both an Active and a Deleting entry.
    let catalog_raw = block(&map, SNAPSHOT_CATALOG_BLOCK);
    assert!(
        catalog_raw[unified::ENVELOPE_BYTES..]
            .iter()
            .any(|&v| v != 0)
    );
    let catalog = CatalogRecord::decode(SNAPSHOT_CATALOG_BLOCK, &catalog_raw).unwrap();
    assert!(matches!(catalog.entries[0], CatalogEntry::Active(_)));
    assert!(matches!(catalog.entries[1], CatalogEntry::Deleting { .. }));
    assert!(
        catalog.entries[2..]
            .iter()
            .all(|e| matches!(e, CatalogEntry::Free { .. }))
    );
    assert_eq!(catalog.next_snapshot_id, 3);

    // Slot: descriptor payload nonzero and the 14-page mirror nonzero.
    let desc = block(&map, SNAPSHOT_SLOT_START);
    assert!(desc[unified::ENVELOPE_BYTES..].iter().any(|&v| v != 0));
    for page in 0..SLOT_MIRROR_BLOCKS {
        assert!(
            block(&map, SNAPSHOT_SLOT_START + 1 + page)
                .iter()
                .any(|&v| v != 0)
        );
    }

    // Request: header counts/watermarks nonzero and records carry nonzero states.
    let header_raw = block(&map, SNAPSHOT_REQUEST_START);
    assert!(
        header_raw[unified::ENVELOPE_BYTES..]
            .iter()
            .any(|&v| v != 0)
    );
    let mut states = Vec::new();
    request_store::inspect_request_store(
        UUID,
        OBJECT_GENERATION,
        SB_CHECKPOINT_LSN,
        |b, out| {
            *out = block(&map, b);
            Ok(())
        },
        |record| {
            states.push(record.state);
            Ok(())
        },
    )
    .unwrap();
    assert!(states.contains(&RequestState::Pending));
    assert!(states.contains(&RequestState::Done));
    assert!(states.contains(&RequestState::Unknown));

    // Protection: nonzero generations and a populated D6 record.
    let protection_raw = block(&map, SNAPSHOT_PROTECTION_BLOCK);
    assert!(
        protection_raw[unified::ENVELOPE_BYTES..208]
            .iter()
            .any(|&v| v != 0)
    );
    let protection = ProtectionRecord::decode(&protection_raw).unwrap();
    assert_eq!(protection.protection_generation, PROTECTION_GENERATION);
    assert_eq!(protection.object_generation, OBJECT_GENERATION);
    assert_eq!(protection.live_view_epoch, LIVE_VIEW_EPOCH);
    assert_ne!(protection.retention_deadlines[0], 0);
    assert_ne!(protection.retention_deadlines[1], 0);
}

#[test]
fn slot_mirror_matches_business_inodes() {
    let map = build_golden();
    // Both populated slots mirror the exact business inode table bytes
    // (the first 14 inode-table pages, inodes 0..223). Geometry contract:
    // 224 business inodes x 256 B == 14 x 4096 B.
    assert_eq!(
        BUSINESS_INODES as usize * INODE_BYTES,
        SLOT_MIRROR_BLOCKS as usize * SUPER_BYTES
    );
    for desc in [SNAPSHOT_SLOT_START, SNAPSHOT_SLOT_START + SNAPSHOT_STRIDE] {
        for page in 0..SLOT_MIRROR_BLOCKS {
            assert_eq!(
                block(&map, desc + 1 + page),
                block(&map, INODE_START + page),
                "slot mirror page {page} must equal business inode page"
            );
        }
    }
    // The mirror digest bound into each descriptor matches the mirror bytes.
    let mut mirror = Vec::new();
    for page in 0..SLOT_MIRROR_BLOCKS {
        mirror.extend_from_slice(&block(&map, INODE_START + page));
    }
    let mirror_sha: [u8; 32] = Sha256::digest(&mirror).into();
    for desc in [SNAPSHOT_SLOT_START, SNAPSHOT_SLOT_START + SNAPSHOT_STRIDE] {
        let descriptor = SlotDescriptor::decode(desc, &block(&map, desc)).unwrap();
        assert_eq!(descriptor.inode_image_sha256, mirror_sha);
    }
}

#[test]
fn request_watermarks_and_partitions() {
    let map = build_golden();
    // Partition capacities: 48 ordinary + 8 maintenance + 8 recovery == 64.
    assert_eq!(
        ORDINARY_RECORDS + MAINTENANCE_RECORDS + RECOVERY_RECORDS,
        RECORDS
    );
    assert_eq!(record_partition(0).unwrap(), 0..ORDINARY_RECORDS);
    assert_eq!(
        record_partition(14).unwrap(),
        ORDINARY_RECORDS..ORDINARY_RECORDS + MAINTENANCE_RECORDS
    );
    assert_eq!(
        record_partition(15).unwrap(),
        ORDINARY_RECORDS + MAINTENANCE_RECORDS..RECORDS
    );
    assert_eq!(record_partition(16), None);

    // Header carries 16 principal watermarks; decode validates every row CRC.
    let header_raw = block(&map, SNAPSHOT_REQUEST_START);
    let header = RequestStoreHeader::decode(&header_raw).unwrap().unwrap();
    assert_eq!(header.watermarks.len(), 16);
    assert_eq!(header.generation, OBJECT_GENERATION);
    assert_eq!(header.fs_uuid, UUID);
    assert_eq!(header.watermarks[0].highest_accepted_seq, 4);
    assert_eq!(header.watermarks[14].highest_accepted_seq, 2);
    assert_eq!(header.watermarks[15].highest_accepted_seq, 2);
    assert_eq!(header.watermarks[1], Watermark::EMPTY);

    // Full store verify (CRCs, partitions, watermarks, commit ceiling) passes.
    let evidence = request_store::verify_request_store(
        UUID,
        OBJECT_GENERATION,
        SB_CHECKPOINT_LSN,
        |b, out| {
            *out = block(&map, b);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(evidence.occupied, 8);
    assert_eq!(evidence.nonterminal, 3); // pending CREATE, unknown CREATE, pending RESTORE

    // The populated records sit in their own partition homes.
    for index in [0usize, 1, 2, 3] {
        let (home, _) = record_location(index).unwrap();
        assert!(home >= SNAPSHOT_REQUEST_START + 1 && home < SNAPSHOT_REQUEST_START + 9);
    }
    let (maintenance_home, _) = record_location(48).unwrap();
    let (recovery_home, _) = record_location(56).unwrap();
    assert_eq!(maintenance_home, SNAPSHOT_REQUEST_START + 1 + 48 / 8);
    assert_eq!(recovery_home, SNAPSHOT_REQUEST_START + 1 + 56 / 8);
}

#[test]
fn baseline_objects_decode_and_bind_identity() {
    let map = build_golden();
    // BootEpoch and SecurityState decode and bind to the volume identity.
    let boot = BootEpochStoreV1::decode(&block(&map, DATA_START)).unwrap();
    let security = SecurityStateStoreV2::decode(&block(&map, DATA_START + 12)).unwrap();
    assert_eq!(boot.fs_uuid, UUID);
    assert!(boot.matches(&security));
    let index = FileStreamIndexV4::decode(&block(&map, DATA_START + 7)).unwrap();
    assert_eq!(index.fs_uuid, UUID);
    for (i, group) in index.groups.iter().enumerate() {
        assert_eq!(group.manifest_principal_id, principals()[i].id);
    }
    // The scratch file payload is the canonical populated business data.
    let file = block(&map, SCRATCH_FILE_BLOCK);
    assert_eq!(&file[..SCRATCH_FILE_DATA.len()], SCRATCH_FILE_DATA);
    assert!(file[SCRATCH_FILE_DATA.len()..].iter().all(|&v| v == 0));
}
