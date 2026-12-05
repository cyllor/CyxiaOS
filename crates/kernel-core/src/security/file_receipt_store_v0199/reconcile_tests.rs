extern crate std;

use super::*;
use crate::security::{
    file_format_v1::{FormatManifest, FormatWorkspace, format},
    file_index_v0199::{FileStreamIndexV4, GroupIndex, StreamIndex},
    file_media_v0199::{BLOCK_COUNT, SuperblockV1},
    file_mount_v1::{Workspace, validate_signed},
    file_receipt_query_v4::ReceiptQueryCaller,
    file_service_v4::{
        REQUEST_HEADER, REQUEST_MAGIC, REQUEST_VERSION,
        transactions::{Owner, Workspace as TxWorkspace, allocate_ticket, bind_stream},
    },
    file_structure_v1::SystemObject,
    offline_config_v1::{CatalogBindings, SIGNATURE_LABEL},
    recovery_proof_v2::EIO,
    recovery_v1::{RecoveryWorkspace, resident::Journal, retire_checkpointed_log},
};
use sha2::{Digest, Sha256};
use std::{boxed::Box, cell::Cell, collections::BTreeMap, rc::Rc};

const UUID: [u8; 16] = *b"CYX-W11-STAGING!";
const RECEIPTS: u32 = 7003;
const STATE: u32 = 7000;
const BOOT: u32 = 7001;
const SYSTEM: [SystemObject; 4] = [
    SystemObject {
        kind: SystemKind::Security,
        inode: 253,
        generation: 1,
        first_block: STATE,
    },
    SystemObject {
        kind: SystemKind::BootEpoch,
        inode: 252,
        generation: 1,
        first_block: BOOT,
    },
    SystemObject {
        kind: SystemKind::Receipts,
        inode: 254,
        generation: 1,
        first_block: RECEIPTS,
    },
    SystemObject {
        kind: SystemKind::Acl,
        inode: 255,
        generation: 1,
        first_block: 7010,
    },
];
const KEY: ReceiptKey = ReceiptKey {
    fs_uuid: UUID,
    issued_boot_epoch: 1,
    group_id: 0,
    group_generation: 1,
    stream_slot: 0,
    stream_generation: 1,
    request_seq: 1,
};
const DIGEST: [u8; 32] = [9; 32];
const SLOT: usize = 21; // spans the first two receipt blocks

#[derive(Default)]
struct Disk {
    blocks: BTreeMap<u32, [u8; BLOCK]>,
    fail_flush: Rc<Cell<bool>>,
    writes_flushes: Rc<Cell<(usize, usize)>>,
}

impl EpochBlockIo for Disk {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        *out = self.blocks.get(&block).copied().unwrap_or([0; BLOCK]);
        Ok(())
    }

    fn write(&mut self, block: u32, image: &[u8; BLOCK]) -> Result<(), Error> {
        let (writes, flushes) = self.writes_flushes.get();
        self.writes_flushes.set((writes + 1, flushes));
        if image.iter().all(|&byte| byte == 0) {
            self.blocks.remove(&block);
        } else {
            self.blocks.insert(block, *image);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let (writes, flushes) = self.writes_flushes.get();
        self.writes_flushes.set((writes, flushes + 1));
        if self.fail_flush.replace(false) {
            Err(Error::Unknown)
        } else {
            Ok(())
        }
    }
}

fn verify_config() -> VerifiedOfflineConfig<'static> {
    const WIRE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/v020-signed-scratch/config.bin"
    ));
    // The fixture is signed by RFC 8032 test vector 1.
    const PUBLIC_KEY: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    VerifiedOfflineConfig::verify(
        WIRE,
        &PUBLIC_KEY,
        CatalogBindings {
            rule_generation: 1,
            security_generation: 1,
            key_generation: 1,
            rule_hash: Sha256::digest(b"scratch/test/rules/1").into(),
            security_hash: Sha256::digest(b"scratch/test/security/1").into(),
            key_manifest_hash: Sha256::digest(b"scratch/test/keys/1").into(),
        },
        &mut [0; SIGNATURE_LABEL.len() + WIRE.len() - 64],
        |_, _, lists| {
            if lists == [0; 12] {
                Ok(())
            } else {
                Err(Error::Invalid)
            }
        },
    )
    .unwrap()
}

fn write_boot(writer: &mut RedoWriter<'_, Disk>, state: &mut SecurityStateStoreV2, epoch: u64) {
    state.state_generation += 1;
    state.last_boot_epoch = epoch;
    writer
        .append(
            writer.prepare(2).unwrap(),
            &[
                RedoImage {
                    home: STATE,
                    contents: &state.encode().unwrap(),
                },
                RedoImage {
                    home: BOOT,
                    contents: &BootEpochStoreV1 {
                        fs_uuid: UUID,
                        boot_epoch: epoch,
                    }
                    .encode()
                    .unwrap(),
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
}

fn retained_mount(
    disk: &mut Disk,
    recover: &mut RecoveryWorkspace,
    config: &VerifiedOfflineConfig<'_>,
    status: u16,
    prefix: u32,
) -> (SuperblockV1, MountEvidence, FileReceiptV4) {
    retained_mount_at(disk, recover, config, status, prefix, SLOT)
}

fn retained_mount_at(
    disk: &mut Disk,
    recover: &mut RecoveryWorkspace,
    config: &VerifiedOfflineConfig<'_>,
    status: u16,
    prefix: u32,
    slot: usize,
) -> (SuperblockV1, MountEvidence, FileReceiptV4) {
    let mut state = SecurityStateStoreV2 {
        fs_uuid: UUID,
        state_generation: 1,
        rule_min_generation: 1,
        security_min_generation: 1,
        key_generation: 1,
        isolated_service_bitmap: 0,
        last_boot_epoch: 0,
        offline_config_generation: 1,
        offline_config_hash: config.digest(),
        service_generations: [1; 16],
    };
    let formatted = format(
        disk,
        BLOCK_COUNT,
        &FormatManifest {
            fs_uuid: UUID,
            root_block: 7014,
            system: SYSTEM,
            principals: *config.principals(),
            security: state,
        },
        &mut FormatWorkspace::new(),
    )
    .unwrap();
    let mut writer = RedoWriter::open(disk, recover, formatted.superblock).unwrap();
    write_boot(&mut writer, &mut state, 1);
    let mut index_block = [0; BLOCK];
    writer
        .read_committed(RECEIPTS + 6, &mut index_block)
        .unwrap();
    let mut index = FileStreamIndexV4::decode(&index_block).unwrap();
    index.generation += 1;
    index.groups[0] = GroupIndex {
        generation: 1,
        flags: 1,
        boot_epoch: 1,
        manifest_principal_id: 1,
    };
    index.streams[0] = StreamIndex {
        generation: 1,
        flags: 1,
        issued_hi: 1,
        retired_through: 0,
    };
    index.encode_into(&mut index_block).unwrap();
    let closure = home_closure(slot).unwrap();
    let count = closure.receipt_block_count + 1;
    let plan = writer.prepare(count).unwrap();
    let record = FileReceiptV4 {
        fs_uuid: UUID,
        issued_boot_epoch: KEY.issued_boot_epoch,
        group_id: KEY.group_id,
        group_generation: KEY.group_generation,
        stream_slot: KEY.stream_slot,
        stream_generation: KEY.stream_generation,
        request_seq: KEY.request_seq,
        log_epoch: plan.log_epoch,
        txid: plan.txid,
        commit_lsn: plan.commit_lsn,
        write_seq: 7,
        status,
        result: 0,
        completed_prefix: prefix,
        operation_digest: DIGEST,
        output_digest: [0; 32],
        request_id: KEY.request_id().unwrap(),
        owner_principal_id: 1,
    };
    let mut receipts = [0; RECEIPT_STORE_BYTES];
    let at = slot * RECEIPT_BYTES;
    receipts[at..at + RECEIPT_BYTES].copy_from_slice(&record.encode().unwrap());
    let images = receipt_images(&receipts, &index_block, RECEIPTS, closure.receipt);
    writer.append(plan, &images[..count], |_| Ok(())).unwrap();
    write_boot(&mut writer, &mut state, 2);
    let mut work = Box::new(Workspace::new());
    let (_, checkpoint) = writer
        .checkpoint_verified(|io, sb| {
            validate_signed(io, sb, &SYSTEM, config, &mut work, |_, _, _| Ok(())).map(|_| ())
        })
        .unwrap();
    retire_checkpointed_log(disk, recover, checkpoint).unwrap();
    let mounted = validate_signed(disk, checkpoint, &SYSTEM, config, &mut work, |_, _, _| {
        Ok(())
    })
    .unwrap();
    (checkpoint, mounted, record)
}

#[test]
fn requires_exact_identity_and_proof_before_persisting_partial() {
    let config = verify_config();
    let mut disk = Disk::default();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, original) =
        retained_mount(&mut disk, &mut recovery, &config, UNKNOWN, 4096);
    let mut writer = RedoWriter::open(&mut disk, &mut recovery, checkpoint).unwrap();
    let mut work = ReceiptRecoveryWorkspace::new();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    let initial = writer.evidence();
    let other_key = ReceiptRecoveryJob {
        key: ReceiptKey {
            group_generation: 2,
            ..KEY
        },
        ..job
    };
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &other_key,
            &mut work,
            |_, _| panic!(),
            |_| panic!()
        ),
        Ok(ReceiptRecoveryOutcome::Unrecorded)
    ));
    let other_operation = ReceiptRecoveryJob {
        operation_digest: [3; 32],
        ..job
    };
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &other_operation,
            &mut work,
            |_, _| panic!(),
            |_| panic!()
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, old| {
                assert_eq!(*old, original);
                Ok(ReceiptDisposition::Pending)
            },
            |_| panic!()
        ),
        Ok(ReceiptRecoveryOutcome::Retained)
    ));
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, _| {
                Ok(ReceiptDisposition::FsyncPrefix {
                    bytes: 8192,
                    result: EIO,
                })
            },
            |_| panic!()
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, _| { Ok(ReceiptDisposition::NoEffect { result: EIO }) },
            |_| panic!()
        ),
        Err(Error::Conflict)
    ));
    assert_eq!(writer.evidence(), initial);

    let ReceiptRecoveryOutcome::Published { receipt, commit } = reconcile_receipt(
        &mut writer,
        &job,
        &mut work,
        |_, _| {
            Ok(ReceiptDisposition::FsyncPrefix {
                bytes: 4096,
                result: EIO,
            })
        },
        |plan| {
            assert_eq!(plan.log_blocks, 8);
            Ok(())
        },
    )
    .unwrap() else {
        panic!("expected committed partial receipt")
    };
    assert_eq!(
        receipt,
        FileReceiptV4 {
            status: PARTIAL,
            result: EIO,
            commit_lsn: commit.transaction().commit_lsn,
            log_epoch: commit.transaction().log_epoch,
            txid: commit.transaction().txid,
            ..original
        }
    );
    assert!(
        matches!(reconcile_receipt(&mut writer, &job, &mut work, |_, _| panic!(), |_| panic!()),
        Ok(ReceiptRecoveryOutcome::Confirmed(same)) if same == receipt)
    );
    assert_eq!(writer.evidence().unwrap().transactions, 1);
    let mut output = [0x99; BLOCK];
    assert_eq!(
        writer.read_committed_at_transaction(
            RECEIPTS,
            receipt.commit_lsn,
            receipt.txid + 1,
            &mut output,
        ),
        Err(Error::Conflict)
    );
    assert_eq!(output, [0x99; BLOCK]);

    let mut mount_work = Box::new(Workspace::new());
    let (_, next) = writer
        .checkpoint_verified(|io, sb| {
            validate_signed(io, sb, &SYSTEM, &config, &mut mount_work, |_, _, _| Ok(())).map(|_| ())
        })
        .unwrap();
    retire_checkpointed_log(&mut disk, &mut recovery, next).unwrap();
    let mounted = validate_signed(
        &mut disk,
        next,
        &SYSTEM,
        &config,
        &mut mount_work,
        |_, _, _| Ok(()),
    )
    .unwrap();
    assert_eq!(mounted.receipts.unresolved, 0);
    let mut writer = RedoWriter::open(&mut disk, &mut recovery, next).unwrap();
    let reopened_job = ReceiptRecoveryJob {
        mounted: &mounted,
        ..job
    };
    assert!(
        matches!(reconcile_receipt(&mut writer, &reopened_job, &mut work, |_, _| panic!(), |_| panic!()),
        Ok(ReceiptRecoveryOutcome::Confirmed(same)) if same == receipt)
    );
    assert_eq!(writer.evidence().unwrap().transactions, 0);
}

#[test]
fn uncertain_receipt_flush_retains_obligation() {
    let config = verify_config();
    let mut disk = Disk::default();
    let flush = disk.fail_flush.clone();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, _) = retained_mount(&mut disk, &mut recovery, &config, BOUND, 0);
    let mut writer = RedoWriter::open(&mut disk, &mut recovery, checkpoint).unwrap();
    let mut work = ReceiptRecoveryWorkspace::new();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, _| Ok(ReceiptDisposition::NoEffect { result: EIO }),
            |_| {
                flush.set(true);
                Ok(())
            },
        ),
        Err(Error::Unknown)
    ));
    assert!(writer.evidence().is_none());
    assert!(matches!(
        reconcile_receipt(&mut writer, &job, &mut work, |_, _| panic!(), |_| panic!(),),
        Err(Error::Unknown)
    ));
}

#[test]
fn proved_zero_effect_is_durable_without_reopening_the_operation() {
    let config = verify_config();
    let mut disk = Disk::default();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, old) = retained_mount(&mut disk, &mut recovery, &config, BOUND, 0);
    let mut writer = RedoWriter::open(&mut disk, &mut recovery, checkpoint).unwrap();
    let mut work = ReceiptRecoveryWorkspace::new();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    let before = writer.evidence();
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, _| Ok(ReceiptDisposition::NoEffect { result: EIO }),
            |_| Err(Error::Capacity),
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(writer.evidence(), before);

    let ReceiptRecoveryOutcome::Published { receipt, commit } = reconcile_receipt(
        &mut writer,
        &job,
        &mut work,
        |_, record| {
            assert_eq!(*record, old);
            Ok(ReceiptDisposition::NoEffect { result: EIO })
        },
        |_| Ok(()),
    )
    .unwrap() else {
        panic!("expected verified cancelled receipt");
    };
    assert_eq!(
        receipt,
        FileReceiptV4 {
            status: CANCELLED,
            result: EIO,
            log_epoch: commit.transaction().log_epoch,
            txid: commit.transaction().txid,
            commit_lsn: commit.transaction().commit_lsn,
            ..old
        }
    );
    assert_eq!(writer.evidence().unwrap().distinct_home_blocks, 3);
}

// A second stream's ticket changes the shared index (and potentially a
// shared receipt page), without changing the first request's exact record.
fn independent_ticket(writer: &mut RedoWriter<'_, Disk>, job: &ReceiptRecoveryJob<'_>) {
    let caller = ReceiptQueryCaller {
        principal_id: 1,
        boot_epoch: job.mounted.boot.boot_epoch,
        service_generation: job.mounted.security.service_generations[11],
    };
    let owner = Owner {
        mounted: job.mounted,
        config: job.config,
        service_generation: caller.service_generation,
        protected_inode: None,
    };
    let mut work = TxWorkspace::new();
    assert!(
        bind_stream(writer, &owner, &mut work, caller, 1, |_| Ok(()))
            .unwrap()
            .is_some()
    );
    let mut frame = [0; REQUEST_HEADER + 16];
    frame[..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
    frame[4..6].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
    frame[6..8].copy_from_slice(&(REQUEST_HEADER as u16).to_le_bytes());
    frame[8..10].copy_from_slice(&10u16.to_le_bytes());
    frame[12..16].copy_from_slice(&16u32.to_le_bytes());
    frame[REQUEST_HEADER] = 1;
    frame[REQUEST_HEADER + 8..].copy_from_slice(&1u64.to_le_bytes());
    assert!(
        allocate_ticket(writer, &owner, &mut work, caller, &frame, |_| Ok(()))
            .unwrap()
            .issued
            .is_some()
    );
}

fn current_images(writer: &mut RedoWriter<'_, Disk>) -> ([u8; RECEIPT_STORE_BYTES], [u8; BLOCK]) {
    let mut receipts = [0; RECEIPT_STORE_BYTES];
    let mut index = [0; BLOCK];
    for (n, page) in receipts.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate() {
        writer.read_committed(RECEIPTS + n as u32, page).unwrap();
    }
    writer.read_committed(RECEIPTS + 6, &mut index).unwrap();
    (receipts, index)
}

fn history_interleave(slot: usize, resident: bool) {
    let config = verify_config();
    let mut disk = Disk::default();
    let counts = disk.writes_flushes.clone();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, original) =
        retained_mount_at(&mut disk, &mut recovery, &config, BOUND, 0, slot);
    let mut writer = if resident {
        Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
            .unwrap()
            .into_writer()
            .unwrap()
    } else {
        RedoWriter::open(&mut disk, &mut recovery, checkpoint).unwrap()
    };
    let mut work = ReceiptRecoveryWorkspace::new();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    let ReceiptRecoveryOutcome::Published { receipt, .. } = reconcile_receipt(
        &mut writer,
        &job,
        &mut work,
        |_, old| {
            assert_eq!(*old, original);
            Ok(ReceiptDisposition::NoEffect { result: EIO })
        },
        |_| Ok(()),
    )
    .unwrap() else {
        panic!("terminal fixture")
    };
    let before = counts.get();
    assert!(
        matches!(reconcile_receipt(&mut writer, &job, &mut work, |_, _| panic!("repeat effect"), |_| panic!("repeat reserve")), Ok(ReceiptRecoveryOutcome::Confirmed(r)) if r == receipt)
    );
    assert_eq!(counts.get(), before);
    independent_ticket(&mut writer, &job);
    let (receipts, index) = current_images(&mut writer);
    assert_eq!(
        FileReceiptV4::decode(&receipts[slot * RECEIPT_BYTES..(slot + 1) * RECEIPT_BYTES]).unwrap(),
        receipt
    );
    let initial = writer.evidence();
    let counts_before = counts.get();
    let mismatched = ReceiptRecoveryJob {
        operation_digest: [7; 32],
        ..job
    };
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &mismatched,
            &mut work,
            |_, _| panic!(),
            |_| panic!()
        ),
        Err(Error::Conflict)
    ));
    let future = ReceiptRecoveryJob {
        key: ReceiptKey {
            issued_boot_epoch: mounted.boot.boot_epoch + 1,
            ..KEY
        },
        ..job
    };
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &future,
            &mut work,
            |_, _| panic!(),
            |_| panic!()
        ),
        Err(Error::Stale)
    ));
    let outcome = reconcile_receipt(
        &mut writer,
        &job,
        &mut work,
        |_, _| panic!("repeat effect"),
        |_| panic!("repeat reserve"),
    );
    if resident {
        assert!(
            matches!(outcome, Ok(ReceiptRecoveryOutcome::Confirmed(r)) if r == receipt),
            "resident current receipt at slot {slot} must survive unrelated shared-home updates"
        );
    } else {
        assert!(
            matches!(outcome, Ok(ReceiptRecoveryOutcome::Retained)),
            "generic writer without resident history index must retain"
        );
    }
    assert_eq!(writer.evidence(), initial);
    assert_eq!(counts.get(), counts_before);
    assert_eq!(current_images(&mut writer), (receipts, index));
    // The original checkpoint path must remain valid after log retirement.
    let mut mount_work = Box::new(Workspace::new());
    let (_, next) = writer
        .checkpoint_verified(|io, sb| {
            validate_signed(io, sb, &SYSTEM, &config, &mut mount_work, |_, _, _| Ok(())).map(|_| ())
        })
        .unwrap();
    retire_checkpointed_log(&mut disk, &mut recovery, next).unwrap();
    let new_mount = validate_signed(
        &mut disk,
        next,
        &SYSTEM,
        &config,
        &mut mount_work,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let mut writer = RedoWriter::open(&mut disk, &mut recovery, next).unwrap();
    let job = ReceiptRecoveryJob {
        mounted: &new_mount,
        ..job
    };
    let before = counts.get();
    assert!(
        matches!(reconcile_receipt(&mut writer, &job, &mut work, |_, _| panic!(), |_| panic!()), Ok(ReceiptRecoveryOutcome::Confirmed(r)) if r == receipt)
    );
    assert_eq!(counts.get(), before);
}

#[test]
fn current_receipt_survives_independent_shared_home_updates() {
    history_interleave(0, true);
}

#[test]
fn straddling_receipt_21_survives_independent_shared_home_updates() {
    history_interleave(21, true);
}

#[test]
fn straddling_receipt_42_survives_independent_shared_home_updates() {
    history_interleave(42, true);
}

#[test]
fn straddling_receipt_85_survives_independent_shared_home_updates() {
    history_interleave(85, true);
}

#[test]
fn straddling_receipt_106_survives_independent_shared_home_updates() {
    history_interleave(106, true);
}

#[test]
fn generic_writer_retains_without_resident_history_index() {
    history_interleave(21, false);
}

// Only for the negative-test fixtures: append a syntactically valid image
// whose receipt claims a selected historical identity. This is not an effect
// proof or an operation that the trusted file owner is allowed to perform.
fn project_fixture_record(
    writer: &mut RedoWriter<'_, Disk>,
    receipt: FileReceiptV4,
    slot: usize,
    omit: Option<usize>,
) -> RedoTransaction {
    let (mut receipts, index) = current_images(writer);
    let at = slot * RECEIPT_BYTES;
    receipts[at..at + RECEIPT_BYTES].copy_from_slice(&receipt.encode().unwrap());
    let closure = home_closure(slot).unwrap();
    let images = receipt_images(&receipts, &index, RECEIPTS, closure.receipt);
    let selected: std::vec::Vec<_> = images[..closure.receipt_block_count + 1]
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != omit)
        .map(|(_, image)| RedoImage {
            home: image.home,
            contents: image.contents,
        })
        .collect();
    let plan = writer.prepare(selected.len()).unwrap();
    writer.append(plan, &selected, |_| Ok(())).unwrap();
    plan
}

#[test]
fn historical_proof_rejects_missing_receipt_and_index_homes() {
    let config = verify_config();
    for slot in [21, 42, 85, 106] {
        for omit in 0..3 {
            let mut disk = Disk::default();
            let counts = disk.writes_flushes.clone();
            let mut recovery = Box::new(RecoveryWorkspace::new());
            let (checkpoint, mounted, old) =
                retained_mount_at(&mut disk, &mut recovery, &config, BOUND, 0, slot);
            let mut writer =
                Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
                    .unwrap()
                    .into_writer()
                    .unwrap();
            let job = ReceiptRecoveryJob {
                mounted: &mounted,
                config: &config,
                key: KEY,
                operation_digest: DIGEST,
            };
            let plan = writer.prepare(2).unwrap();
            let claimed = FileReceiptV4 {
                status: CANCELLED,
                result: EIO,
                log_epoch: plan.log_epoch,
                txid: plan.txid,
                commit_lsn: plan.commit_lsn,
                ..old
            };
            // The original transaction omits a required home. A subsequent
            // transaction supplies a structurally valid current view without
            // repairing the claimed historical transaction's closure.
            assert_eq!(
                project_fixture_record(&mut writer, claimed, slot, Some(omit)),
                plan
            );
            project_fixture_record(&mut writer, claimed, slot, None);
            let (receipts, index) = current_images(&mut writer);
            assert_eq!(
                MountedReceiptQuery::new(&receipts, &index, &config, &mounted.security)
                    .unwrap()
                    .exact(KEY)
                    .unwrap(),
                Some((slot, claimed))
            );
            let before = counts.get();
            let evidence = writer.evidence();
            let mut work = ReceiptRecoveryWorkspace::new();
            assert!(matches!(
                reconcile_receipt(
                    &mut writer,
                    &job,
                    &mut work,
                    |_, _| panic!("effect on unproved history"),
                    |_| panic!("reserve on unproved history")
                ),
                Ok(ReceiptRecoveryOutcome::Retained) | Err(Error::Conflict)
            ));
            assert_eq!(counts.get(), before);
            assert_eq!(writer.evidence(), evidence);
            assert_eq!(current_images(&mut writer), (receipts, index));
        }
    }
}

#[test]
fn historical_bound_cannot_prove_current_done_or_wrong_transaction_identity() {
    let config = verify_config();
    for case in 0..4 {
        let mut disk = Disk::default();
        let counts = disk.writes_flushes.clone();
        let mut recovery = Box::new(RecoveryWorkspace::new());
        let (checkpoint, mounted, old) =
            retained_mount(&mut disk, &mut recovery, &config, BOUND, 0);
        let mut writer = Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
            .unwrap()
            .into_writer()
            .unwrap();
        let plan = writer.prepare(3).unwrap();
        let bound = FileReceiptV4 {
            log_epoch: plan.log_epoch,
            txid: plan.txid,
            commit_lsn: plan.commit_lsn,
            ..old
        };
        assert_eq!(project_fixture_record(&mut writer, bound, SLOT, None), plan);
        let mut claimed = FileReceiptV4 {
            status: DONE,
            ..bound
        };
        match case {
            0 => {}
            1 => claimed.txid += 1,
            2 => claimed.commit_lsn += 1,
            _ => claimed.log_epoch += 1,
        }
        project_fixture_record(&mut writer, claimed, SLOT, None);
        let (receipts, index) = current_images(&mut writer);
        assert_eq!(
            MountedReceiptQuery::new(&receipts, &index, &config, &mounted.security)
                .unwrap()
                .exact(KEY)
                .unwrap(),
            Some((SLOT, claimed))
        );
        let job = ReceiptRecoveryJob {
            mounted: &mounted,
            config: &config,
            key: KEY,
            operation_digest: DIGEST,
        };
        let before = counts.get();
        let evidence = writer.evidence();
        let mut work = ReceiptRecoveryWorkspace::new();
        assert!(matches!(
            reconcile_receipt(
                &mut writer,
                &job,
                &mut work,
                |_, _| panic!("effect on unproved terminal"),
                |_| panic!("reserve on unproved terminal")
            ),
            Ok(ReceiptRecoveryOutcome::Retained) | Err(Error::Conflict)
        ));
        assert_eq!(counts.get(), before);
        assert_eq!(writer.evidence(), evidence);
    }
}

#[test]
fn historical_unknown_still_requires_effect_and_reservation() {
    let config = verify_config();
    let mut disk = Disk::default();
    let counts = disk.writes_flushes.clone();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, old) = retained_mount(&mut disk, &mut recovery, &config, UNKNOWN, 0);
    let mut writer = Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let plan = writer.prepare(3).unwrap();
    let retained = FileReceiptV4 {
        log_epoch: plan.log_epoch,
        txid: plan.txid,
        commit_lsn: plan.commit_lsn,
        ..old
    };
    assert_eq!(
        project_fixture_record(&mut writer, retained, SLOT, None),
        plan
    );
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    independent_ticket(&mut writer, &job);
    let mut work = ReceiptRecoveryWorkspace::new();
    let calls = Cell::new(0);
    let before = counts.get();
    let evidence = writer.evidence();
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, r| {
                assert_eq!(*r, retained);
                calls.set(calls.get() + 1);
                Ok(ReceiptDisposition::Pending)
            },
            |_| panic!("pending cannot reserve")
        ),
        Ok(ReceiptRecoveryOutcome::Retained)
    ));
    assert_eq!(calls.get(), 1);
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, r| {
                assert_eq!(*r, retained);
                Err(Error::Unknown)
            },
            |_| panic!("unknown cannot reserve")
        ),
        Err(Error::Unknown)
    ));
    let reserves = Cell::new(0);
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, r| {
                assert_eq!(*r, retained);
                Ok(ReceiptDisposition::NoEffect { result: EIO })
            },
            |_| {
                reserves.set(reserves.get() + 1);
                Err(Error::Capacity)
            }
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(reserves.get(), 1);
    assert_eq!(counts.get(), before);
    assert_eq!(writer.evidence(), evidence);
}

#[test]
fn missing_terminal_commit_cannot_reopen_writer_or_prove_terminal() {
    let config = verify_config();
    let mut disk = Disk::default();
    let counts = disk.writes_flushes.clone();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, _) = retained_mount(&mut disk, &mut recovery, &config, BOUND, 0);
    let mut writer = Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    let ReceiptRecoveryOutcome::Published { receipt, commit } = reconcile_receipt(
        &mut writer,
        &job,
        &mut ReceiptRecoveryWorkspace::new(),
        |_, _| Ok(ReceiptDisposition::NoEffect { result: EIO }),
        |_| Ok(()),
    )
    .unwrap() else {
        panic!("terminal fixture")
    };
    let plan = commit.transaction();
    drop(writer);
    // Independent simulated cold cut: leave BEGIN/REDO intact, lose COMMIT.
    assert!(
        disk.blocks
            .remove(&(plan.first_log_block + plan.log_blocks - 1))
            .is_some()
    );
    let mut fresh = Box::new(RecoveryWorkspace::new());
    let before = counts.get();
    let mut journal =
        Journal::inspect(&mut disk, &mut fresh, checkpoint, None, |_| Ok(())).unwrap();
    assert!(journal.evidence().incomplete_tail);
    assert_eq!(
        journal.verify_receipt(RECEIPTS, SLOT, &receipt),
        Err(Error::Conflict)
    );
    assert!(matches!(journal.into_writer(), Err(Error::Unknown)));
    assert_eq!(counts.get(), before);
}

#[test]
fn historical_receipt_cannot_be_confirmed_at_a_different_slot() {
    let config = verify_config();
    let mut disk = Disk::default();
    let counts = disk.writes_flushes.clone();
    let mut recovery = Box::new(RecoveryWorkspace::new());
    let (checkpoint, mounted, _) = retained_mount(&mut disk, &mut recovery, &config, BOUND, 0);
    let mut writer = Journal::inspect(&mut disk, &mut recovery, checkpoint, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let job = ReceiptRecoveryJob {
        mounted: &mounted,
        config: &config,
        key: KEY,
        operation_digest: DIGEST,
    };
    let mut work = ReceiptRecoveryWorkspace::new();
    let ReceiptRecoveryOutcome::Published { receipt, .. } = reconcile_receipt(
        &mut writer,
        &job,
        &mut work,
        |_, _| Ok(ReceiptDisposition::NoEffect { result: EIO }),
        |_| Ok(()),
    )
    .unwrap() else {
        panic!("terminal fixture")
    };
    let (mut receipts, index) = current_images(&mut writer);
    receipts[SLOT * RECEIPT_BYTES..(SLOT + 1) * RECEIPT_BYTES].fill(0);
    let other_slot = 42;
    receipts[other_slot * RECEIPT_BYTES..(other_slot + 1) * RECEIPT_BYTES]
        .copy_from_slice(&receipt.encode().unwrap());
    let pages = receipts.as_chunks::<BLOCK>().0;
    let images = [
        RedoImage {
            home: RECEIPTS,
            contents: &pages[0],
        },
        RedoImage {
            home: RECEIPTS + 1,
            contents: &pages[1],
        },
        RedoImage {
            home: RECEIPTS + 2,
            contents: &pages[2],
        },
        RedoImage {
            home: RECEIPTS + 6,
            contents: &index,
        },
    ];
    writer
        .append(writer.prepare(images.len()).unwrap(), &images, |_| Ok(()))
        .unwrap();
    assert_eq!(
        MountedReceiptQuery::new(&receipts, &index, &config, &mounted.security)
            .unwrap()
            .exact(KEY)
            .unwrap(),
        Some((other_slot, receipt))
    );
    let before = counts.get();
    let evidence = writer.evidence();
    assert!(matches!(
        reconcile_receipt(
            &mut writer,
            &job,
            &mut work,
            |_, _| panic!("effect on wrong slot"),
            |_| panic!("reserve on wrong slot")
        ),
        Ok(ReceiptRecoveryOutcome::Retained) | Err(Error::Conflict)
    ));
    assert_eq!(counts.get(), before);
    assert_eq!(writer.evidence(), evidence);
}
