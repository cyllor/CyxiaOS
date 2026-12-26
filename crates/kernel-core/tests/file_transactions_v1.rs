use cyxia_kernel_core::security::{
    Error,
    boot_epoch_v1::{BootEpochStoreV1, TlsBootPolicy},
    epoch_redo_v0199::EpochBlockIo,
    file_admission_flow_v1::FileAdmissionFlowV1,
    file_auth_context_v1::{AdmissionLedgerV1, AuthContextIssuerV1, AuthContextV1, AuthorityFacts},
    file_auth_v3::{AdmitRequestV3, FILE_SERVICE_ROLE, StepThree, TerminalState, Verdict},
    file_format_v1::{self, FormatManifest, FormatWorkspace},
    file_fsync_v1::{
        FsyncAuthorization, FsyncJob, FsyncProgress, FsyncWorkspace, commit_segment_with_floor,
    },
    file_media_unified_v1::{
        ACL_INODE, BOOT_INODE, CANONICAL_BUSINESS_START, RECEIPTS_INODE, SECURITY_INODE,
        UnifiedSystemObject,
    },
    file_media_v0199::{
        BITMAP_START, BLOCK_COUNT, DATA_START, FileReceiptV4, INODE_START, RECEIPT_BYTES,
        SuperblockV1, crc32c_zeroed,
    },
    file_mount_v1::{MountEvidence, Workspace as MountWorkspace, validate_signed},
    file_receipt_query_v4::{ReceiptKey, ReceiptQueryCaller},
    file_service_v4::{
        REQUEST_HEADER, REQUEST_MAGIC, REQUEST_VERSION,
        transactions::{
            AuthorizedNamespaceJob, NamespaceAuthorization, NamespaceJob, NamespaceProgress,
            NamespaceStaging, Object, Owner, Workspace, ack_namespace_ticket, ack_ticket,
            allocate_ticket, bind_stream, commit_authorized_namespace, commit_namespace,
            prepare_namespace,
        },
    },
    file_structure_v1::{BLOCK, INODE_BYTES, Inode, SystemKind, SystemObject},
    offline_config_v1::{CatalogBindings, MAX_SIGNED_BYTES, VerifiedOfflineConfig},
    recovery_v1::{
        RecoveryWorkspace, RedoImage, RedoWriter, recover_checkpoint, resident::Journal, scan,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Seek, SeekFrom, Write},
    path::Path,
};

const FIXTURE_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const CONFIG: &[u8] = include_bytes!("../../../tests/fixtures/v020-signed-scratch/config.bin");
const ROOT: u32 = CANONICAL_BUSINESS_START;
const BOOT: u32 = DATA_START;
const ACL: u32 = DATA_START + 8;
const SECURITY: u32 = DATA_START + 12;
const TRAVERSE: u64 = 1 << 14;
const CREATE: u64 = 1 << 10;
const REMOVE: u64 = 1 << 11;
const FILE_RIGHTS: u32 = (1 << 8) | (1 << 9) | (1 << 13);
const DIR_RIGHTS: u32 = (TRAVERSE | CREATE | REMOVE | (1 << 12)) as u32;
const CAP: u64 = 51;
const FILE_BYTES: &[u8] = b"SEC-F ordinary transactions survive the durable COMMIT boundary.\n";

const OBJECTS: [SystemObject; 4] = [
    SystemObject {
        kind: SystemKind::BootEpoch,
        inode: BOOT_INODE,
        generation: 1,
        first_block: BOOT,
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
        first_block: ACL,
    },
    SystemObject {
        kind: SystemKind::Security,
        inode: SECURITY_INODE,
        generation: 1,
        first_block: SECURITY,
    },
];

type Pages = BTreeMap<u32, Box<[u8; BLOCK]>>;

#[derive(Clone, Default)]
struct PowerDisk {
    durable: Pages,
    volatile: Pages,
    flushes_left: Option<usize>,
}

impl EpochBlockIo for PowerDisk {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        *out = self
            .volatile
            .get(&block)
            .or_else(|| self.durable.get(&block))
            .map_or([0; BLOCK], |page| **page);
        Ok(())
    }

    fn write(&mut self, block: u32, data: &[u8; BLOCK]) -> Result<(), Error> {
        self.volatile.insert(block, Box::new(*data));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if let Some(left) = self.flushes_left.as_mut() {
            if *left == 0 {
                return Err(Error::Unknown);
            }
            *left -= 1;
        }
        self.durable.append(&mut self.volatile);
        Ok(())
    }
}

impl PowerDisk {
    fn cut(&mut self) {
        self.volatile.clear();
        self.flushes_left = None;
    }

    fn export(&self, path: &Path) {
        assert!(self.volatile.is_empty());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.set_len(u64::from(BLOCK_COUNT) * BLOCK as u64).unwrap();
        for (&block, page) in &self.durable {
            if page.iter().all(|&value| value == 0) {
                continue;
            }
            file.seek(SeekFrom::Start(u64::from(block) * BLOCK as u64))
                .unwrap();
            file.write_all(page.as_ref()).unwrap();
        }
        file.sync_all().unwrap();
    }
}

fn check_policy(wire: &[u8]) -> VerifiedOfflineConfig<'_> {
    let u64at = |at: usize| u64::from_le_bytes(wire[at..at + 8].try_into().unwrap());
    let digest = |at: usize| wire[at..at + 32].try_into().unwrap();
    let catalog = CatalogBindings {
        rule_generation: u64at(40),
        security_generation: u64at(48),
        key_generation: u64at(56),
        rule_hash: digest(64),
        security_hash: digest(96),
        key_manifest_hash: digest(128),
    };
    VerifiedOfflineConfig::verify(
        wire,
        &FIXTURE_KEY,
        catalog,
        &mut vec![0; MAX_SIGNED_BYTES],
        |header, _, lists| {
            if header.mode != 0 || header.clear_isolation_bitmap != 0 || lists != [0; 12] {
                return Err(Error::Unauthorized);
            }
            Ok(())
        },
    )
    .unwrap()
}

fn initialize(config: &VerifiedOfflineConfig<'_>) -> (PowerDisk, SuperblockV1, MountEvidence) {
    let policy = TlsBootPolicy::new(config, None).unwrap();
    let mut disk = PowerDisk::default();
    let manifest = FormatManifest {
        fs_uuid: config.header().fs_uuid,
        root_block: ROOT,
        system: OBJECTS,
        principals: *config.principals(),
        security: policy.resident_state(0).unwrap(),
    };
    let initial = file_format_v1::format(
        &mut disk,
        BLOCK_COUNT,
        &manifest,
        &mut FormatWorkspace::new(),
    )
    .unwrap();
    // The test's independently admitted root FileCap has ordinary namespace
    // rights. Keep the formatter's traverse-only default for other volumes.
    let root_acl = &mut disk.durable.get_mut(&ACL).unwrap()[..64];
    root_acl[32..36].copy_from_slice(&DIR_RIGHTS.to_le_bytes());
    let crc = crc32c_zeroed(root_acl, 60).unwrap();
    root_acl[60..].copy_from_slice(&crc.to_le_bytes());

    let mut journal = Box::new(RecoveryWorkspace::new());
    let sb = initial.superblock;
    let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
    let boot = BootEpochStoreV1 {
        fs_uuid: sb.fs_uuid,
        boot_epoch: 1,
    }
    .encode()
    .unwrap();
    let state = policy.resident_state(1).unwrap().encode().unwrap();
    writer
        .append(
            writer.prepare(2).unwrap(),
            &[
                RedoImage {
                    home: SECURITY,
                    contents: &state,
                },
                RedoImage {
                    home: BOOT,
                    contents: &boot,
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
    let mounted = mount(&mut writer.committed_view(), sb, config);
    assert_eq!(mounted.boot.boot_epoch, 1);
    (disk, sb, mounted)
}

fn mount(
    io: &mut impl EpochBlockIo,
    sb: SuperblockV1,
    config: &VerifiedOfflineConfig<'_>,
) -> MountEvidence {
    validate_signed(
        io,
        sb,
        &OBJECTS,
        config,
        &mut Box::new(MountWorkspace::new()),
        |_, _, _| Ok(()),
    )
    .unwrap()
}

fn frame(op: u16, request_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; REQUEST_HEADER];
    out[..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(REQUEST_HEADER as u16).to_le_bytes());
    out[8..10].copy_from_slice(&op.to_le_bytes());
    out[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[16..24].copy_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn admit(
    owner: &Owner<'_>,
    key: ReceiptKey,
    object: Object,
    rights: u64,
    frame: &[u8],
    data: &[u8],
) -> (FileAdmissionFlowV1, AdmissionLedgerV1) {
    let ctx = AuthContextV1::new(
        17,
        owner.config.principals()[0].id,
        FILE_SERVICE_ROLE,
        1,
        owner.mounted.boot.boot_epoch,
    )
    .unwrap();
    admit_context(ctx, key, object, rights, frame, data)
}

fn admit_context(
    ctx: AuthContextV1,
    key: ReceiptKey,
    object: Object,
    rights: u64,
    frame: &[u8],
    data: &[u8],
) -> (FileAdmissionFlowV1, AdmissionLedgerV1) {
    let proposal = AdmitRequestV3 {
        auth_context_id: 0,
        target_id: u64::from(object.inode),
        target_generation: object.generation,
        required_rights: rights,
        request_seq: key.request_seq,
        prepared_version: 0,
        acl_generation: object.acl_generation,
        frozen_data_digest: [0; 32],
        operation_digest: [0; 32],
    };
    let mut admission = FileAdmissionFlowV1::freeze(ctx, frame, CAP, proposal, 0, data).unwrap();
    let mut ledger = AdmissionLedgerV1::new(ctx.boot_epoch).unwrap();
    admission
        .admit(
            &mut ledger,
            &AuthorityFacts {
                current_generation: ctx.generation,
                verdict: Verdict::Admitted,
                deny_generation: 0,
                accepted_local_ns: 1,
            },
        )
        .unwrap();
    admission.execute(&mut ledger, 1, true).unwrap();
    (admission, ledger)
}

fn issue(
    writer: &mut RedoWriter<'_, PowerDisk>,
    owner: &Owner<'_>,
    work: &mut Workspace,
    stream: u8,
) -> ReceiptKey {
    let caller = ReceiptQueryCaller {
        principal_id: owner.config.principals()[0].id,
        boot_epoch: owner.mounted.boot.boot_epoch,
        service_generation: 1,
    };
    assert!(
        bind_stream(writer, owner, work, caller, stream, |_| Ok(()))
            .unwrap()
            .is_some()
    );
    assert!(
        bind_stream(writer, owner, work, caller, stream, |_| unreachable!())
            .unwrap()
            .is_none()
    );
    let mut payload = [0; 16];
    payload[0] = stream;
    payload[8..].copy_from_slice(&1u64.to_le_bytes());
    let frame = frame(10, 0, &payload);
    let issued = allocate_ticket(writer, owner, work, caller, &frame, |_| Ok(())).unwrap();
    assert!(issued.issued.is_some());
    let replay = allocate_ticket(writer, owner, work, caller, &frame, |_| unreachable!()).unwrap();
    assert_eq!(replay.key, issued.key);
    assert!(replay.issued.is_none());
    issued.key
}

fn edit(
    writer: &mut RedoWriter<'_, PowerDisk>,
    owner: &Owner<'_>,
    work: &mut Workspace,
    parent: Object,
    op: u16,
    stream: u8,
    name: &[u8],
) -> Object {
    let key = issue(writer, owner, work, stream);
    let mut payload = (name.len() as u16).to_le_bytes().to_vec();
    payload.extend_from_slice(name);
    let rights = match op {
        7 => DIR_RIGHTS,
        1 => FILE_RIGHTS,
        _ => 0,
    };
    if op != 9 {
        payload.extend_from_slice(&rights.to_le_bytes());
    }
    payload.extend_from_slice(&[0; 4]);
    let frame = frame(op, key.request_id().unwrap(), &payload);
    let (admission, ledger) = admit(
        owner,
        key,
        parent,
        TRAVERSE | if op == 9 { REMOVE } else { CREATE },
        &frame,
        &[],
    );
    let job = NamespaceJob {
        admission: &admission,
        ledger: &ledger,
        cap_selector: CAP,
        frame: &frame,
        key,
        allocation_floor: ROOT,
    };
    let mut staged = NamespaceStaging::new();
    assert!(matches!(
        commit_namespace(
            writer,
            owner,
            &job,
            work,
            &mut staged,
            |_| Ok(()),
            |_| Ok(())
        )
        .unwrap(),
        NamespaceProgress::Bound(_)
    ));
    if op == 9 {
        assert!(matches!(
            commit_namespace(
                writer,
                owner,
                &job,
                work,
                &mut staged,
                |_| Err(Error::Busy),
                |_| unreachable!()
            ),
            Err(Error::Busy)
        ));
    }
    let NamespaceProgress::Committed {
        object,
        receipt,
        redo,
    } = commit_namespace(
        writer,
        owner,
        &job,
        work,
        &mut staged,
        |_| Ok(()),
        |_| Ok(()),
    )
    .unwrap()
    else {
        panic!("no namespace effect")
    };
    assert_eq!(receipt.commit_lsn, redo.transaction().commit_lsn);
    assert!(
        matches!(commit_namespace(writer, owner, &job, work, &mut staged, |_| unreachable!(), |_| unreachable!()).unwrap(), NamespaceProgress::AlreadyDone(r) if r == receipt)
    );
    object
}

fn stage_file(
    disk: &mut PowerDisk,
    sb: SuperblockV1,
    owner: &Owner<'_>,
) -> (Object, Object, ReceiptKey) {
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = RedoWriter::open(disk, &mut journal, sb).unwrap();
    let work = &mut Box::new(Workspace::new());
    let dir = edit(
        &mut writer,
        owner,
        work,
        Object {
            inode: 0,
            generation: 1,
            acl_generation: 1,
        },
        7,
        0,
        b"project",
    );
    let file = edit(&mut writer, owner, work, dir, 1, 1, b"notes.txt");
    let key = issue(&mut writer, owner, work, 2);
    (dir, file, key)
}

fn fsync(
    disk: &mut PowerDisk,
    sb: SuperblockV1,
    owner: &Owner<'_>,
    file: Object,
    key: ReceiptKey,
    bind: bool,
) -> Result<(), Error> {
    let frame = frame(5, key.request_id().unwrap(), &1u64.to_le_bytes());
    let mut page = [0; BLOCK];
    page[..FILE_BYTES.len()].copy_from_slice(FILE_BYTES);
    let mut frozen = (FILE_BYTES.len() as u64).to_le_bytes().to_vec();
    frozen.extend_from_slice(&page);
    let (admission, ledger) = admit(owner, key, file, 1 << 13, &frame, &frozen);
    let job = FsyncJob {
        config: owner.config,
        mounted: owner.mounted,
        admission: &admission,
        ledger: &ledger,
        inode_id: file.inode,
        cap_selector: CAP,
        frame: &frame,
        key,
        grown_size: Some(FILE_BYTES.len()),
        pages: &[&page],
    };
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = RedoWriter::open(disk, &mut journal, sb)?;
    let mut work = Box::new(FsyncWorkspace::new());
    let FsyncProgress::Committed { receipt, .. } =
        commit_segment_with_floor(&mut writer, &job, &mut work, ROOT, |_| Ok(()))?
    else {
        return Err(Error::Conflict);
    };
    assert_eq!(receipt.status, if bind { 2 } else { 3 });
    Ok(())
}

fn owner<'a>(config: &'a VerifiedOfflineConfig<'a>, mounted: &'a MountEvidence) -> Owner<'a> {
    Owner {
        config,
        mounted,
        service_generation: 1,
        protected_inode: None,
    }
}

fn verify_file(disk: &mut PowerDisk, file: Object, expected: bool) {
    let mut page = [0; BLOCK];
    let inode_offset = usize::from(file.inode) * INODE_BYTES;
    disk.read(INODE_START + (inode_offset / BLOCK) as u32, &mut page)
        .unwrap();
    let offset = inode_offset % BLOCK;
    let inode = Inode::decode(&page[offset..offset + INODE_BYTES]).unwrap();
    assert_eq!(
        inode.size,
        if expected { FILE_BYTES.len() as u64 } else { 0 }
    );
    assert_eq!(inode.durable_write_seq, u64::from(expected));
    if expected {
        disk.read(inode.runs[0].physical, &mut page).unwrap();
        assert_eq!(&page[..FILE_BYTES.len()], FILE_BYTES);
        assert!(page[FILE_BYTES.len()..].iter().all(|&byte| byte == 0));
    }
}

fn cases(config: &VerifiedOfflineConfig<'_>, export: Option<&Path>) {
    let (mut disk, sb, mounted) = initialize(config);
    let owner = owner(config, &mounted);
    let (dir, file, key) = stage_file(&mut disk, sb, &owner);
    fsync(&mut disk, sb, &owner, file, key, true).unwrap();
    for (name, n, complete) in [
        ("before-prepare-flush", 0, false),
        ("before-commit-flush", 1, false),
        ("committed", 2, true),
    ] {
        let mut case = disk.clone();
        case.flushes_left = Some(n);
        let result = fsync(&mut case, sb, &owner, file, key, false);
        if complete {
            result.unwrap();
        } else {
            assert_eq!(result, Err(Error::Unknown));
        }
        case.cut();
        if let Some(path) = export {
            case.export(&path.join(format!("{name}.raw")));
        }
        let mut journal = Box::new(RecoveryWorkspace::new());
        let scanned = scan(&mut case, &mut journal).unwrap();
        assert_eq!(scanned.incomplete_tail, n == 1);
        let checkpoint = recover_checkpoint(&mut case, &mut journal, |view, mounted_sb| {
            assert_eq!(
                mount(view, mounted_sb, config).structure.directory_entries,
                2
            );
            verify_file(view, file, complete);
            Ok(())
        })
        .unwrap();
        assert_eq!(checkpoint.checkpoint_lsn, scanned.last_commit_lsn);
        if complete {
            if let Some(path) = export {
                case.export(&path.join("checkpointed-before-retire.raw"));
            }
            let mut home_cut = disk.clone();
            fsync(&mut home_cut, sb, &owner, file, key, false).unwrap();
            // The home batch reaches durable media, the new superblock does not.
            home_cut.flushes_left = Some(1);
            let mut journal = Box::new(RecoveryWorkspace::new());
            assert_eq!(
                recover_checkpoint(&mut home_cut, &mut journal, |view, _| {
                    verify_file(view, file, true);
                    Ok(())
                }),
                Err(Error::Unknown)
            );
            home_cut.cut();
            if let Some(path) = export {
                home_cut.export(&path.join("homes-before-checkpoint.raw"));
            }
            recover_checkpoint(&mut home_cut, &mut journal, |view, _| {
                verify_file(view, file, true);
                Ok(())
            })
            .unwrap();
        }
    }
    fsync(&mut disk, sb, &owner, file, key, false).unwrap();
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
    let mut work = Box::new(Workspace::new());
    let removed = edit(&mut writer, &owner, &mut work, dir, 9, 3, b"notes.txt");
    let recreated = edit(&mut writer, &owner, &mut work, dir, 1, 4, b"notes.txt");
    assert_eq!(removed.inode, recreated.inode);
    assert_eq!(removed.generation + 1, recreated.generation);
    let mut page = [0; BLOCK];
    writer.read_committed(BOOT + 1, &mut page).unwrap();
    let receipt = page
        .chunks_exact(RECEIPT_BYTES)
        .filter_map(|raw| FileReceiptV4::decode(raw).ok())
        .find(|row| row.stream_slot == 4 && row.request_seq == 1)
        .unwrap();
    let key = ReceiptKey {
        stream_slot: 4,
        ..key
    };
    let caller = ReceiptQueryCaller {
        principal_id: config.principals()[0].id,
        boot_epoch: 1,
        service_generation: 1,
    };
    let mut payload = key.encode().to_vec();
    payload.extend_from_slice(&receipt.output_digest);
    let frame = frame(12, key.request_id().unwrap(), &payload);
    let before = writer.evidence().unwrap();
    assert!(matches!(
        ack_ticket(
            &mut writer,
            &owner,
            &mut work,
            caller,
            &frame,
            |_, _| Err(Error::Unknown),
            |_| unreachable!()
        ),
        Err(Error::Unknown)
    ));
    assert_eq!(writer.evidence(), Some(before));
    ack_ticket(
        &mut writer,
        &owner,
        &mut work,
        caller,
        &frame,
        |writer, record| {
            assert_eq!(*record, receipt);
            let mut raw = [0; BLOCK];
            writer.read_committed_at_transaction(
                BOOT + 1,
                record.commit_lsn,
                record.txid,
                &mut raw,
            )?;
            assert_eq!(raw, page);
            Ok(())
        },
        |_| Ok(()),
    )
    .unwrap();
    assert!(matches!(
        ack_ticket(
            &mut writer,
            &owner,
            &mut work,
            caller,
            &frame,
            |_, _| unreachable!(),
            |_| unreachable!()
        ),
        Err(Error::Stale)
    ));
    assert_eq!(
        mount(&mut writer.committed_view(), sb, config)
            .structure
            .directory_entries,
        2
    );
}

#[test]
fn ordinary_namespace_and_fsync_across_power_cuts() {
    cases(&check_policy(CONFIG), None);
}

#[test]
fn fsync_cannot_bind_if_only_the_bound_record_fits_in_the_log() {
    let config = check_policy(CONFIG);
    let (mut disk, sb, mounted) = initialize(&config);
    let owner = owner(&config, &mounted);
    let (_, file, key) = stage_file(&mut disk, sb, &owner);
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
    // Leave exactly six physical log blocks, enough for BOUND (one
    // receipt page plus stream index) but no joint data/terminal append.
    loop {
        let free = BITMAP_START - writer.prepare(2).unwrap().first_log_block;
        if free == 6 {
            break;
        }
        let mut span = (free - 6).min(258);
        if free - span == 8 {
            span -= 2;
        }
        let count = (span as usize - 2) / 2;
        let images: Vec<_> = (0..count)
            .map(|i| RedoImage {
                home: 12_000 + i as u32,
                contents: &[0; BLOCK],
            })
            .collect();
        writer
            .append(writer.prepare(count).unwrap(), &images, |_| Ok(()))
            .unwrap();
    }
    let before = writer.evidence().unwrap();
    drop(writer);
    assert_eq!(
        fsync(&mut disk, sb, &owner, file, key, true),
        Err(Error::Capacity)
    );
    disk.cut();
    assert_eq!(scan(&mut disk, &mut journal).unwrap(), before);
}

fn signed_page_power_cuts<T: Copy>(
    freeze: impl FnOnce(
        ReceiptKey,
        cyxia_kernel_core::security::offline_config_v1::Principal,
        &mut [u8; BLOCK],
    ) -> T,
    live: impl Fn(&mut PowerDisk, SuperblockV1, &Owner<'_>, Object, ReceiptKey, [u8; 32]),
    check: impl Fn(
        T,
        &cyxia_kernel_core::security::file_receipt_query_v4::MountedReceiptQuery<'_>,
        ReceiptQueryCaller,
        ReceiptKey,
        [u8; 32],
        Option<&[u8; BLOCK]>,
        &mut RedoWriter<'_, PowerDisk>,
        &Owner<'_>,
        Object,
    ),
) {
    use cyxia_kernel_core::security::{
        file_fsync_v1::{AuthorizedFsyncJob, DirtyFile, DirtyPage, commit_authorized_dirty},
        file_receipt_query_v4::MountedReceiptQuery,
        file_receipt_store_v0199::RECEIPT_STORE_BYTES,
    };
    let config = check_policy(CONFIG);
    let (mut initial, sb, mounted) = initialize(&config);
    let old = owner(&config, &mounted);
    let (_, file, key) = stage_file(&mut initial, sb, &old);
    let mut page = [0xa5; BLOCK];
    let retained = freeze(key, config.principals()[0], &mut page);
    let dirty = DirtyFile {
        original_size: 0,
        size: BLOCK as u64,
        pages: &[DirtyPage {
            logical: 0,
            contents: &page,
        }],
    };
    let mut frozen = b"CYX/FILE-FSYNC-DIRTY/v1".to_vec();
    frozen.extend_from_slice(&0u64.to_le_bytes());
    frozen.extend_from_slice(&(BLOCK as u64).to_le_bytes());
    frozen.extend_from_slice(&0u32.to_le_bytes());
    frozen.extend_from_slice(&page);
    assert_eq!(
        dirty.digest().unwrap(),
        <[u8; 32]>::from(Sha256::digest(&frozen))
    );
    let request = frame(5, key.request_id().unwrap(), &1u64.to_le_bytes());
    let (admission, ledger) = admit(&old, key, file, 1 << 13, &request, &frozen);
    let digest = admission.request().operation_digest;
    let job = AuthorizedFsyncJob {
        config: &config,
        mounted: &mounted,
        authorization: FsyncAuthorization::from_execution(&admission, &ledger).unwrap(),
        inode_id: file.inode,
        cap_selector: CAP,
        frame: &request,
        key,
        grown_size: None,
        pages: &[],
    };
    // Retain no writer or pending writes across any of the four flushes.
    for flushes in 0..=4 {
        let mut disk = initial.clone();
        disk.flushes_left = Some(flushes);
        let mut journal = Box::new(RecoveryWorkspace::new());
        {
            let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
            let mut work = Box::new(FsyncWorkspace::new());
            for (needed, state) in [(2, 2), (4, 3)] {
                let step = commit_authorized_dirty(
                    &mut writer,
                    &job,
                    &mut work,
                    0,
                    dirty,
                    |_| Ok(false),
                    |_| Ok(()),
                );
                if flushes < needed {
                    assert!(matches!(step, Err(Error::Unknown)));
                    break;
                }
                assert!(
                    matches!(step, Ok(FsyncProgress::Committed { receipt, .. }) if receipt.status == state)
                );
            }
        }
        if flushes == 4 {
            let mut running = disk.clone();
            running.flushes_left = None;
            live(&mut running, sb, &old, file, key, digest);
        }
        disk.cut();
        let checkpoint = recover_checkpoint(&mut disk, &mut journal, |io, sb| {
            mount(io, sb, &config);
            Ok(())
        })
        .unwrap();
        let mut writer = RedoWriter::open(&mut disk, &mut journal, checkpoint).unwrap();
        let state = TlsBootPolicy::new(&config, None)
            .unwrap()
            .resident_state(2)
            .unwrap();
        let boot = BootEpochStoreV1 {
            fs_uuid: sb.fs_uuid,
            boot_epoch: 2,
        };
        writer
            .append(
                writer.prepare(2).unwrap(),
                &[
                    RedoImage {
                        home: SECURITY,
                        contents: &state.encode().unwrap(),
                    },
                    RedoImage {
                        home: BOOT,
                        contents: &boot.encode().unwrap(),
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
        let after = mount(&mut writer.committed_view(), checkpoint, &config);
        let mut store = [0; RECEIPT_STORE_BYTES];
        for (i, part) in store.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate() {
            writer.read_committed(BOOT + 1 + i as u32, part).unwrap();
        }
        let mut index = [0; BLOCK];
        writer.read_committed(BOOT + 7, &mut index).unwrap();
        let view = MountedReceiptQuery::new(&store, &index, &config, &after.security).unwrap();
        let caller = ReceiptQueryCaller {
            principal_id: config.principals()[0].id,
            boot_epoch: 2,
            service_generation: 1,
        };
        let before = writer.evidence();
        let mut committed = [0; BLOCK];
        let data = if flushes == 4 {
            let offset = usize::from(file.inode) * INODE_BYTES;
            writer
                .read_committed(INODE_START + (offset / BLOCK) as u32, &mut committed)
                .unwrap();
            let at = offset % BLOCK;
            let inode = Inode::decode(&committed[at..at + INODE_BYTES]).unwrap();
            assert_eq!(inode.size, BLOCK as u64);
            writer
                .read_committed(inode.physical(0).unwrap(), &mut committed)
                .unwrap();
            Some(&committed)
        } else {
            None
        };
        check(
            retained,
            &view,
            caller,
            key,
            digest,
            data,
            &mut writer,
            &owner(&config, &after),
            file,
        );
        assert_eq!(writer.evidence(), before);
    }
}

#[test]
fn external_effect_binding_requires_both_file_commits_across_power_cuts() {
    use cyxia_kernel_core::{
        control_plane::Identity, security::file_receipt_query_v4::EffectBinding,
    };
    signed_page_power_cuts(
        |key, principal, page| {
            let binding = EffectBinding {
                effect_key: 47,
                digest_ref: 31,
                request_digest: Sha256::digest(b"controlled-service/request").into(),
                principal,
                service: Identity {
                    id: 12,
                    generation: 3,
                },
                object: Identity {
                    id: 15,
                    generation: 6,
                },
                transport_ref: 91,
            };
            binding.freeze_page(key, page).unwrap();
            binding
        },
        |_, _, _, _, _, _| {},
        |binding, view, caller, key, digest, committed, writer, current, object| {
            use cyxia_kernel_core::security::file_service_v4::transactions::BindingAccess;
            let access = BindingAccess {
                caller,
                object,
                live_view_epoch: 0,
            };
            let mut work = Box::new(Workspace::new());
            let result = current.bound_effect(writer, &mut work, access, key, digest, binding);
            assert_eq!(result, view.bound_effect(caller, key, digest, binding));
            if committed.is_none() {
                assert_eq!(result, Err(Error::Unknown));
            } else {
                let proof = result.unwrap();
                let stale = BindingAccess {
                    object: Object {
                        acl_generation: object.acl_generation + 1,
                        ..object
                    },
                    ..access
                };
                assert_eq!(
                    current.bound_effect(writer, &mut work, stale, key, digest, binding),
                    Err(Error::Unauthorized)
                );
                assert_eq!(proof.binding(), binding);
                assert_eq!(proof.file_receipt().issued_boot_epoch, 1);
                assert_eq!(
                    view.bound_effect(caller, key, digest, binding).unwrap(),
                    proof
                );
                let mut other = binding;
                other.service.generation += 1;
                for changed in [
                    other,
                    EffectBinding {
                        effect_key: 48,
                        ..binding
                    },
                    EffectBinding {
                        transport_ref: 92,
                        ..binding
                    },
                    EffectBinding {
                        request_digest: [0x77; 32],
                        ..binding
                    },
                ] {
                    assert_eq!(
                        view.bound_effect(caller, key, digest, changed),
                        Err(Error::Conflict)
                    );
                }
                assert_eq!(
                    view.bound_effect(caller, key, [0x61; 32], binding),
                    Err(Error::Conflict)
                );
            }
        },
    );
}

fn exercise_live_file_checkpoint(
    disk: &mut PowerDisk,
    sb: SuperblockV1,
    old: &Owner<'_>,
    object: Object,
    key: ReceiptKey,
    digest: [u8; 32],
    coordinator: &mut cyxia_kernel_core::security::checkpoint_plan_v040::CheckpointCoordinator,
) {
    use cyxia_kernel_core::{
        control_plane::{
            cost_observation_v040::ScopeId,
            energy_policy_v040::{
                ConfigOwnerRef, GroupPower, ModeAuthority, ModeCapability, ModeRequest, ModeState,
                PolicyMode,
            },
        },
        security::{
            checkpoint_plan_v040::{
                DispatchCloseProof, OwnerStopProof, PowerCheckpointRequest, PowerPath,
                SuspendPlatformProof,
            },
            device_query_v040::DeviceIoModel,
            file_receipt_query_v4::CheckpointFileRef,
            file_service_v4::transactions::BindingAccess,
        },
    };
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut work = Box::new(Workspace::new());
    let mut writer = RedoWriter::open(disk, &mut journal, sb).unwrap();
    let now = mount(&mut writer.committed_view(), sb, old.config);
    let current = owner(old.config, &now);
    let file = CheckpointFileRef {
        key,
        operation_digest: digest,
        workspace_root: 88,
        cut_epoch: 7,
    };
    let caller = ReceiptQueryCaller {
        principal_id: old.config.principals()[0].id,
        boot_epoch: 1,
        service_generation: 1,
    };
    let access = BindingAccess {
        caller,
        object,
        live_view_epoch: 0,
    };
    let before = writer.evidence();
    assert_eq!(
        old.publish_checkpoint(&mut writer, &mut work, access, file, 21, coordinator),
        Err(Error::Stale)
    );
    let wrong = CheckpointFileRef {
        workspace_root: 89,
        ..file
    };
    assert_eq!(
        current.publish_checkpoint(&mut writer, &mut work, access, wrong, 21, coordinator),
        Err(Error::Conflict)
    );
    assert_eq!(
        (coordinator.pending_count(), coordinator.root_generation()),
        (1, 5)
    );
    let mut published = current
        .publish_checkpoint(&mut writer, &mut work, access, file, 21, coordinator)
        .unwrap();
    assert_eq!(
        published.manifest().durable_receipt(),
        before.unwrap().last_commit_lsn
    );
    assert_eq!(
        (coordinator.pending_count(), coordinator.root_generation()),
        (0, 6)
    );
    let stops = [1, 2].map(|owner| OwnerStopProof {
        owner,
        generation: 3,
        evidence_ref: 700 + owner,
    });
    let manifest = *published.manifest();
    let power = PowerCheckpointRequest {
        path: PowerPath::Suspend,
        platform: SuspendPlatformProof {
            profile_id: 3,
            hardware_generation: 5,
            evidence_ref: 500,
        },
        dispatch: DispatchCloseProof {
            hardware_generation: 5,
            evidence_ref: 600,
        },
        stops: &stops,
        obligations: manifest.obligations(),
    };
    let authority = ModeAuthority {
        scope: ScopeId::new(9),
        owner: ConfigOwnerRef::new(1, 3),
        policy_version: 1,
        config_generation: 4,
        capability: ModeCapability::Supported,
    };
    let mut state = ModeState::new();
    state
        .submit(
            ModeRequest {
                scope: authority.scope,
                owner: authority.owner,
                policy_version: 1,
                config_generation: 4,
                expires_at_ns: 120,
                mode: PolicyMode::Normal,
                request_key: 41,
            },
            &authority,
            1,
        )
        .unwrap();
    state.owner_commit(&authority, 2).unwrap();
    state
        .owner_readback(&authority, PolicyMode::Normal, None)
        .unwrap();
    let mut devices = DeviceIoModel::new();
    let mut group = GroupPower::new(state, &mut devices);
    {
        let mut reserve = |group: &mut GroupPower<'_>, at| {
            published.reserve_power(
                &current,
                &mut writer,
                &mut work,
                coordinator,
                &power,
                group,
                at,
            )
        };
        assert_eq!(reserve(&mut group, 5), Err(Error::Conflict));
        group.admit_obligation(81).unwrap();
        assert_eq!(reserve(&mut group, 100), Err(Error::Stale));
        assert!(!group.suspended());
        let plan = reserve(&mut group, 6).unwrap();
        assert_eq!(plan.checkpoint_generation(), 6);
        assert!(!plan.confirms_physical_stop());
        assert!(group.suspended());
        assert_eq!(reserve(&mut group, 7), Err(Error::Busy));
        group.set_suspended(false).unwrap();
        assert_eq!(reserve(&mut group, 8), Err(Error::Busy));
        assert!(!group.suspended());
    }
    assert_eq!(writer.evidence(), before);
    issue(&mut writer, &current, &mut work, 3);
    assert_eq!(
        published.reserve_power(
            &current,
            &mut writer,
            &mut work,
            coordinator,
            &power,
            &mut group,
            9
        ),
        Err(Error::Stale)
    );
    let busy = mount(&mut writer.committed_view(), sb, old.config);
    assert_eq!(
        published.reserve_power(
            &owner(old.config, &busy),
            &mut writer,
            &mut work,
            coordinator,
            &power,
            &mut group,
            10
        ),
        Err(Error::Busy)
    );
    assert!(!group.suspended());
}

#[test]
fn cold_checkpoint_file_preserves_edges_and_unknown_across_power_cuts() {
    use cyxia_kernel_core::security::{
        checkpoint_cut_v040::{
            CutCollector, CutDecision, CutEdge, CutObligation, CutParticipant, OwnerCut,
            ReplayDenial, ReplayDomain, ReplayManifest,
        },
        checkpoint_plan_v040::{
            CheckpointCoordinator, CheckpointPrepareRequest, RESTORE_FILE_ROOT,
            RestoreAuthorization, RestorePlan, RestoreTarget,
        },
        file_receipt_query_v4::CheckpointFileRef,
        file_service_v4::transactions::BindingAccess,
    };
    let target = RestoreTarget {
        profile_id: 3,
        hardware_generation: 5,
        version: 7,
    };
    let request = CheckpointPrepareRequest {
        checkpoint_id: 21,
        root_generation: 5,
        scope: 9,
        required_owners: &[1, 2],
        agent_ref: None,
        deadline: 100,
        retention_budget: 8,
        restore_scope: RESTORE_FILE_ROOT,
        target,
        authorization_epoch: 10,
    };
    let make_cut = || {
        let participants = [1, 2].map(|owner| CutParticipant {
            owner,
            generation: 3,
            required_admitted: 2,
        });
        let mut collector = CutCollector::new(7, &participants).unwrap();
        for p in participants {
            collector
                .collect(OwnerCut {
                    owner: p.owner,
                    generation: p.generation,
                    admitted: 2,
                    completed: 2,
                    delivered: 2,
                    acknowledged: 2,
                })
                .unwrap();
        }
        for (seq, consumed, key) in [(1, 1, 61), (2, 1, 62)] {
            collector
                .add_edge(CutEdge {
                    source_owner: 1,
                    target_owner: 2,
                    source_seq: seq,
                    target_consumed_seq: consumed,
                    notify_key: key,
                })
                .unwrap();
        }
        collector
            .add_obligation(CutObligation {
                owner: 1,
                key: 81,
                durable_ref: 91,
            })
            .unwrap();
        let CutDecision::Committed(cut) = collector.try_commit() else {
            panic!()
        };
        cut
    };
    signed_page_power_cuts(
        |key, _, page| {
            let mut old = CheckpointCoordinator::new(5).unwrap();
            old.prepare(Some(&make_cut()), &request)
                .unwrap()
                .freeze_file_page(key, 88, page)
                .unwrap();
            // The old owner, collector, manifest and intent are all dropped here.
        },
        |disk, sb, old, object, key, digest| {
            let mut coordinator = CheckpointCoordinator::new(5).unwrap();
            coordinator.prepare(Some(&make_cut()), &request).unwrap();
            exercise_live_file_checkpoint(disk, sb, old, object, key, digest, &mut coordinator);
        },
        |(), view, caller, key, digest, committed, writer, current, object| {
            let mut restarted = CheckpointCoordinator::new(5).unwrap();
            let mut work = Box::new(Workspace::new());
            let access = BindingAccess {
                caller,
                object,
                live_view_epoch: 0,
            };
            let file = CheckpointFileRef {
                key,
                operation_digest: digest,
                workspace_root: 88,
                cut_epoch: 7,
            };
            let Some(page) = committed else {
                assert_eq!(
                    current.recover_checkpoint(
                        writer,
                        &mut work,
                        access,
                        file,
                        &request,
                        &mut restarted
                    ),
                    Err(Error::Unknown)
                );
                assert_eq!(
                    view.recover_checkpoint_file(
                        caller,
                        file,
                        &[0; BLOCK],
                        &request,
                        &mut restarted
                    ),
                    Err(Error::Unknown)
                );
                assert_eq!(
                    (restarted.pending_count(), restarted.checkpoint_count()),
                    (0, 0)
                );
                return;
            };
            let mut damaged = *page;
            damaged[261] ^= 1;
            assert_eq!(
                view.recover_checkpoint_file(caller, file, &damaged, &request, &mut restarted),
                Err(Error::Conflict)
            );
            let wrong = CheckpointFileRef {
                cut_epoch: 8,
                ..file
            };
            assert_eq!(
                view.recover_checkpoint_file(caller, wrong, page, &request, &mut restarted),
                Err(Error::Conflict)
            );
            assert_eq!(
                (restarted.pending_count(), restarted.checkpoint_count()),
                (0, 0)
            );
            let stale = BindingAccess {
                live_view_epoch: 1,
                ..access
            };
            assert_eq!(
                current.recover_checkpoint(
                    writer,
                    &mut work,
                    stale,
                    file,
                    &request,
                    &mut restarted
                ),
                Err(Error::Stale)
            );
            let mut reused = CheckpointCoordinator::new(5).unwrap();
            reused.prepare(Some(&make_cut()), &request).unwrap();
            assert_eq!(
                current.publish_checkpoint(writer, &mut work, access, file, 21, &mut reused),
                Err(Error::Stale)
            );
            assert_eq!(reused.pending_count(), 1);
            let recovered = current
                .recover_checkpoint(writer, &mut work, access, file, &request, &mut restarted)
                .unwrap();
            assert_eq!(recovered.generation(), 6);
            assert_eq!(recovered.workspace_root(), 88);
            assert!(recovered.durable_receipt() > 0);
            let auth = RestoreAuthorization {
                authorization_id: 1,
                authorization_epoch: 11,
                target,
                allowed_scope: RESTORE_FILE_ROOT,
            };
            let plan = RestorePlan::plan(&recovered, &target, Some(&auth)).unwrap();
            let mut replay =
                ReplayManifest::new(plan.cut(), 7, ReplayDomain::isolated_read_only(4), &[], &[])
                    .unwrap();
            assert_eq!(
                replay.notify_dependency(61),
                Err(ReplayDenial::DependencyConsumed)
            );
            assert_eq!(replay.notify_dependency(62).unwrap().source_seq, 2);
            assert_eq!(
                replay.notify_dependency(62),
                Err(ReplayDenial::AlreadyNotified)
            );
            assert_eq!(replay.reconcile_unknown(81).unwrap().original_ref, 91);
            assert!(
                view.recover_checkpoint_file(caller, file, page, &request, &mut restarted)
                    .is_err()
            );
            assert_eq!(restarted.checkpoint_count(), 1);
        },
    );
}

#[test]
fn cold_fsync_ack_proves_original_result_and_reopens_the_same_stream_once() {
    use cyxia_kernel_core::security::{
        file_receipt_query_v4::MountedReceiptQuery,
        file_receipt_store_v0199::RECEIPT_STORE_BYTES,
        file_service_v4::{
            REPLY_HEADER,
            transactions::{RetainedAck, ack_retained_ticket},
        },
    };
    let config = check_policy(CONFIG);
    let (mut initial, sb, mounted) = initialize(&config);
    let old = owner(&config, &mounted);
    let (_, file, key) = stage_file(&mut initial, sb, &old);
    fsync(&mut initial, sb, &old, file, key, true).unwrap();
    for committed in [false, true] {
        let mut disk = initial.clone();
        if committed {
            fsync(&mut disk, sb, &old, file, key, false).unwrap();
        }
        disk.cut();
        let mut journal = Box::new(RecoveryWorkspace::new());
        let checkpoint = recover_checkpoint(&mut disk, &mut journal, |io, sb| {
            mount(io, sb, &config);
            Ok(())
        })
        .unwrap();
        let mut writer = RedoWriter::open(&mut disk, &mut journal, checkpoint).unwrap();
        let state = TlsBootPolicy::new(&config, None)
            .unwrap()
            .resident_state(2)
            .unwrap();
        let boot = BootEpochStoreV1 {
            fs_uuid: sb.fs_uuid,
            boot_epoch: 2,
        };
        writer
            .append(
                writer.prepare(2).unwrap(),
                &[
                    RedoImage {
                        home: SECURITY,
                        contents: &state.encode().unwrap(),
                    },
                    RedoImage {
                        home: BOOT,
                        contents: &boot.encode().unwrap(),
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
        let mounted = mount(&mut writer.committed_view(), checkpoint, &config);
        let owner = owner(&config, &mounted);
        let caller = ReceiptQueryCaller {
            principal_id: config.principals()[0].id,
            boot_epoch: 2,
            service_generation: 1,
        };
        let mut work = Box::new(Workspace::new());
        let stream = key.stream_slot as u8;
        assert!(matches!(
            bind_stream(
                &mut writer,
                &owner,
                &mut work,
                caller,
                stream,
                |_| unreachable!()
            ),
            Err(Error::Busy)
        ));
        let mut store = [0; RECEIPT_STORE_BYTES];
        for (i, page) in store.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate() {
            writer.read_committed(BOOT + 1 + i as u32, page).unwrap();
        }
        let mut index = [0; BLOCK];
        writer.read_committed(BOOT + 7, &mut index).unwrap();
        let view = MountedReceiptQuery::new(&store, &index, &config, &state).unwrap();
        let id = key.request_id().unwrap();
        let mut reply = [0; REPLY_HEADER];
        view.serve(caller, 0, &frame(11, id, &key.encode()), &mut reply)
            .unwrap();
        assert_eq!(
            u16::from_le_bytes(reply[24..26].try_into().unwrap()),
            if committed { 3 } else { 5 }
        );
        let mut payload = key.encode().to_vec();
        payload.extend_from_slice(&reply[80..112]);
        let exact = frame(12, id, &payload);
        let before = writer.evidence();
        let mut refuse = |caller, frame: &[u8]| {
            assert!(
                ack_retained_ticket(
                    &mut writer,
                    &owner,
                    &mut work,
                    caller,
                    frame,
                    RetainedAck::PriorFile,
                    |_| unreachable!()
                )
                .is_err()
            );
            assert_eq!(writer.evidence(), before);
        };
        if !committed {
            refuse(caller, &exact);
            continue;
        }
        refuse(
            ReceiptQueryCaller {
                boot_epoch: 1,
                ..caller
            },
            &exact,
        );
        refuse(
            ReceiptQueryCaller {
                principal_id: caller.principal_id + 1,
                ..caller
            },
            &exact,
        );
        for byte in [0, 16, 28, 40, 56] {
            payload[byte] ^= 1;
            refuse(caller, &frame(12, id, &payload));
            payload[byte] ^= 1;
        }
        assert_eq!(
            ack_namespace_ticket(
                &mut writer,
                &owner,
                &mut work,
                caller,
                &exact,
                |_| unreachable!()
            ),
            Err(Error::Conflict)
        );
        // Even a proven terminal does not move the watermark if the ACK
        // append cannot obtain its own credit.
        assert_eq!(
            ack_retained_ticket(
                &mut writer,
                &owner,
                &mut work,
                caller,
                &exact,
                RetainedAck::PriorFileOrNamespace,
                |_| Err(Error::Capacity)
            ),
            Err(Error::Capacity)
        );
        assert_eq!(writer.evidence(), before);
        let receipt = ack_retained_ticket(
            &mut writer,
            &owner,
            &mut work,
            caller,
            &exact,
            RetainedAck::PriorFile,
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(receipt.write_seq, 1);
        assert_eq!(receipt.request_id, id);
        assert_eq!(
            writer.evidence().unwrap().transactions,
            before.unwrap().transactions + 1
        );
        assert_eq!(
            ack_retained_ticket(
                &mut writer,
                &owner,
                &mut work,
                caller,
                &exact,
                RetainedAck::PriorFile,
                |_| unreachable!()
            ),
            Err(Error::Stale)
        );
        assert!(
            bind_stream(&mut writer, &owner, &mut work, caller, stream, |_| Ok(()))
                .unwrap()
                .is_some()
        );
        let mut allocate = [0; 16];
        allocate[0] = stream;
        allocate[8..].copy_from_slice(&(key.request_seq + 1).to_le_bytes());
        let next = allocate_ticket(
            &mut writer,
            &owner,
            &mut work,
            caller,
            &frame(10, 0, &allocate),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(next.key.request_seq, key.request_seq + 1);
        assert_eq!(next.key.stream_generation, key.stream_generation + 1);
        assert_eq!(next.key.group_generation, key.group_generation + 1);
    }
}

fn retained_namespace_volume(
    config: &VerifiedOfflineConfig<'_>,
) -> (
    PowerDisk,
    SuperblockV1,
    MountEvidence,
    [UnifiedSystemObject; 4],
    Box<MountWorkspace>,
) {
    use cyxia_kernel_core::control_plane::Identity;
    use cyxia_kernel_core::security::{
        file_media_unified_v1::{
            SLOT_MIRROR_BLOCKS, SNAP_CAP_PROTECTION, SNAP_OP_OPEN_WRITES, SNAP_OP_RESTORE,
            SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START,
            SNAPSHOT_SLOT_START, SNAPSHOT_STRIDE, SnapshotEnrollment, UnifiedSystemKind,
            catalog_candidate::{CatalogBinding, CatalogEntry, CatalogRecord},
            protection_candidate::{ProtectionRecord, RestorePhase},
            request_store::{
                RequestRecord, RequestState, RequestStoreHeader, Watermark, record_location,
            },
            slot_candidate::{SlotDescriptor, SlotIdentity},
        },
        file_mount_v1::validate_unified_resident,
        snapshot_protection_tx_v1::open_writes,
        snapshot_service_v4::{
            CallBinding, FileReqKey, RECOVERY_SLOT, SnapshotGrant, SnapshotKey, SnapshotRequest,
            encode_request,
        },
    };
    let policy = TlsBootPolicy::new(config, None).unwrap();
    let mut disk = PowerDisk::default();
    let manifest = FormatManifest {
        fs_uuid: config.header().fs_uuid,
        root_block: ROOT,
        system: OBJECTS,
        principals: *config.principals(),
        security: policy.resident_state(0).unwrap(),
    };
    let snapshot = [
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
    });
    let old = file_format_v1::format_unified_with_writable_scratch_file(
        &mut disk,
        BLOCK_COUNT,
        &manifest,
        &snapshot,
        &mut FormatWorkspace::new(),
    )
    .unwrap()
    .superblock;
    let sb = SuperblockV1 {
        generation: 2,
        log_epoch: 2,
        checkpoint_lsn: 4,
        ..old
    };
    let superblock = disk.durable.get_mut(&1).unwrap();
    for (at, value) in [
        (32, sb.generation),
        (40, sb.checkpoint_lsn),
        (48, sb.log_epoch),
    ] {
        superblock[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let crc = crc32c_zeroed(&**superblock, 76).unwrap();
    superblock[76..80].copy_from_slice(&crc.to_le_bytes());
    let boot = BootEpochStoreV1 {
        fs_uuid: sb.fs_uuid,
        boot_epoch: 2,
    };
    disk.durable.insert(BOOT, Box::new(boot.encode().unwrap()));
    disk.durable.insert(
        SECURITY,
        Box::new(policy.resident_state(2).unwrap().encode().unwrap()),
    );
    let root_acl = &mut disk.durable.get_mut(&ACL).unwrap()[..64];
    root_acl[32..36].copy_from_slice(&DIR_RIGHTS.to_le_bytes());
    let crc = crc32c_zeroed(root_acl, 60).unwrap();
    root_acl[60..].copy_from_slice(&crc.to_le_bytes());

    let mut catalog = CatalogRecord {
        fs_uuid: sb.fs_uuid,
        generation: 2,
        entries: [CatalogEntry::Free { slot_generation: 0 }; 8],
        next_snapshot_id: 3,
    };
    for (slot, snapshot_id) in [(0, 1), (3, 2)] {
        let identity = SlotIdentity {
            fs_uuid: sb.fs_uuid,
            snapshot_id,
            slot,
            slot_generation: 1,
            captured_live_view_epoch: 1,
            capture_commit_lsn: 2,
            created_online_age_ns: 1,
        };
        let home = SNAPSHOT_SLOT_START + slot * SNAPSHOT_STRIDE;
        let mut digest = Sha256::new();
        for i in 0..SLOT_MIRROR_BLOCKS {
            let image = disk.durable[&(INODE_START + i)].clone();
            digest.update(&*image);
            disk.durable.insert(home + 1 + i, image);
        }
        let descriptor = SlotDescriptor {
            identity,
            store_generation: (slot == 0).then_some(1),
            inode_image_sha256: digest.finalize().into(),
        };
        let mut page = Box::new([0; BLOCK]);
        descriptor.encode(&mut page).unwrap();
        catalog.entries[slot as usize] = CatalogEntry::Active(CatalogBinding {
            identity,
            descriptor_sha256: Sha256::digest(&*page).into(),
        });
        disk.durable.insert(home, page);
    }
    catalog
        .encode(disk.durable.get_mut(&SNAPSHOT_CATALOG_BLOCK).unwrap())
        .unwrap();
    let generation = config.principals()[RECOVERY_SLOT as usize].generation;
    let key = FileReqKey {
        fs_uuid: sb.fs_uuid,
        client_slot: RECOVERY_SLOT,
        client_generation: generation,
        request_seq: 1,
    };
    let source = SnapshotKey {
        fs_uuid: sb.fs_uuid,
        snapshot_id: 1,
        slot: 0,
        slot_generation: 1,
    };
    let mut body = [0; 48];
    body[..40].copy_from_slice(&source.encode().unwrap());
    body[40..44].copy_from_slice(&2u32.to_le_bytes());
    let mut wire = [0; 128];
    let len = encode_request(SNAP_OP_RESTORE, 1, Some(key), 1, &body, CAP, &mut wire).unwrap();
    let mut restored =
        RequestRecord::pending(&SnapshotRequest::decode(&wire[..len], CAP).unwrap()).unwrap();
    restored.state = RequestState::Done;
    restored.new_live_view_epoch = 2;
    restored.log_epoch = 1;
    restored.txid = 2;
    restored.commit_lsn = 4;
    let mut result = [0; 96];
    result[..40].copy_from_slice(&source.encode().unwrap());
    result[40..48].copy_from_slice(&1u64.to_le_bytes());
    result[48..56].copy_from_slice(&2u64.to_le_bytes());
    result[56..72].copy_from_slice(&sb.fs_uuid);
    result[72..80].copy_from_slice(&restored.log_epoch.to_le_bytes());
    result[80..88].copy_from_slice(&restored.txid.to_le_bytes());
    result[88..92].copy_from_slice(&1u32.to_le_bytes());
    restored.replace_payload(&result).unwrap();
    restored.seal_result().unwrap();
    let (home, range) = record_location(56).unwrap();
    let mut records = Box::new([0; BLOCK]);
    restored
        .encode((&mut records[range]).try_into().unwrap())
        .unwrap();
    disk.durable.insert(home, records);
    let mut watermarks = [Watermark::EMPTY; 16];
    watermarks[RECOVERY_SLOT as usize] = Watermark {
        client_generation: generation,
        highest_accepted_seq: 1,
    };
    RequestStoreHeader {
        fs_uuid: sb.fs_uuid,
        generation: 2,
        watermarks,
    }
    .encode(disk.durable.get_mut(&SNAPSHOT_REQUEST_START).unwrap())
    .unwrap();
    let mut deadlines = [0; 8];
    deadlines[0] = 100;
    deadlines[3] = 100;
    ProtectionRecord {
        fs_uuid: sb.fs_uuid,
        object_generation: 2,
        protection_generation: 1,
        live_view_epoch: 2,
        online_age_ns: 10,
        retention_deadlines: deadlines,
        writes_open: false,
        restore_phase: RestorePhase::RestoredFrozen,
        cleanup_frozen: true,
        reopen_proof_digest: [0; 32],
        restore_obligation_digest: restored.result_digest,
    }
    .encode(disk.durable.get_mut(&SNAPSHOT_PROTECTION_BLOCK).unwrap())
    .unwrap();
    let mut census = Box::new(MountWorkspace::new());
    let mut mounted = validate_unified_resident(
        &mut disk,
        sb,
        &OBJECTS,
        &snapshot,
        config.principals(),
        &mut census,
        |_, _, _| Ok(()),
    )
    .unwrap();
    config.check_committed(&mounted.security).unwrap();
    let parent = Object {
        inode: 0,
        generation: 1,
        acl_generation: 1,
    };
    let mut open_file = (file_format_v1::SCRATCH_FILE_NAME.len() as u16)
        .to_le_bytes()
        .to_vec();
    open_file.extend_from_slice(file_format_v1::SCRATCH_FILE_NAME);
    open_file.extend_from_slice(&(1u32 << 8).to_le_bytes());
    open_file.extend_from_slice(&[0; 4]);
    let open_file = frame(2, 1, &open_file);
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = Journal::inspect(&mut disk, &mut journal, sb, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let target = prepare_namespace(
        &mut writer,
        &owner(config, &mounted),
        parent,
        config.principals()[0],
        CAP,
        &open_file,
        &mut NamespaceStaging::new(),
    )
    .unwrap();
    assert!(!mounted.writes_open());
    assert_eq!(
        (
            target.target().inode,
            target.object_kind(),
            target.required_rights()
        ),
        (1, 1, TRAVERSE)
    );
    assert_eq!(
        target.first_data_block(),
        Some(file_format_v1::SCRATCH_FILE_BLOCK)
    );
    assert!(target.matches_request(CAP, &open_file));
    assert!(!target.matches_request(CAP + 1, &open_file));

    body.fill(0);
    body[..8].copy_from_slice(&1u64.to_le_bytes());
    body[8..44].copy_from_slice(&key.encode().unwrap());
    let open_key = FileReqKey {
        request_seq: 2,
        ..key
    };
    let len = encode_request(
        SNAP_OP_OPEN_WRITES,
        2,
        Some(open_key),
        2,
        &body,
        CAP,
        &mut wire,
    )
    .unwrap();
    let open = SnapshotRequest::decode(&wire[..len], CAP).unwrap();
    let binding = CallBinding {
        holder: Identity {
            id: 11,
            generation: 1,
        },
        boot_epoch: 2,
        service_generation: 1,
        endpoint: 1,
        selector: CAP,
        fs_uuid: sb.fs_uuid,
    };
    open_writes(
        &mut writer,
        &mut mounted,
        binding,
        SnapshotGrant {
            binding,
            enrollment: SnapshotEnrollment::RecoverySupervisor,
            capability_word: SNAP_CAP_PROTECTION,
            principal: Some((RECOVERY_SLOT, generation)),
            history_prefix_sha256: None,
        },
        &open,
        &mut [[0; BLOCK]; 2],
        |_| Ok(()),
    )
    .unwrap();
    assert!(mounted.writes_open());
    assert!(census.history_owns(ROOT));
    assert!(census.history_owns(file_format_v1::SCRATCH_FILE_BLOCK));
    (disk, sb, mounted, snapshot, census)
}

fn namespace_frame(op: u16, key: ReceiptKey, name: &[u8], rights: Option<u32>) -> Vec<u8> {
    let mut payload = (name.len() as u16).to_le_bytes().to_vec();
    payload.extend_from_slice(name);
    if let Some(rights) = rights {
        payload.extend_from_slice(&rights.to_le_bytes());
    }
    payload.extend_from_slice(&[0; 4]);
    frame(op, key.request_id().unwrap(), &payload)
}

// Independent fixture ledgers deliberately reuse a local admission number.
// They exercise exact registration binding, not a second native authority.
fn export_fixture(
    op: u16,
    boot: u64,
    context_id: u64,
    seq: u64,
    target_generation: u64,
    data: &[u8],
) -> FileAdmissionFlowV1 {
    let key = ReceiptKey {
        fs_uuid: [1; 16],
        issued_boot_epoch: boot,
        group_id: 0,
        group_generation: 1,
        stream_slot: 0,
        stream_generation: 1,
        request_seq: seq,
    };
    let (wire, rights) = match op {
        5 => (
            frame(op, key.request_id().unwrap(), &1u64.to_le_bytes()),
            1 << 13,
        ),
        1 => (
            namespace_frame(op, key, data, Some(FILE_RIGHTS)),
            CREATE | TRAVERSE,
        ),
        7 => (
            namespace_frame(op, key, data, Some(DIR_RIGHTS)),
            CREATE | TRAVERSE,
        ),
        9 => (namespace_frame(op, key, data, None), REMOVE | TRAVERSE),
        _ => panic!("unexpected fixture operation"),
    };
    FileAdmissionFlowV1::freeze(
        AuthContextV1::new(context_id, 9, FILE_SERVICE_ROLE, 1, boot).unwrap(),
        &wire,
        CAP,
        AdmitRequestV3 {
            auth_context_id: 0,
            target_id: 42,
            target_generation,
            required_rights: rights,
            request_seq: seq,
            prepared_version: 0,
            acl_generation: 5,
            frozen_data_digest: [0; 32],
            operation_digest: [0; 32],
        },
        2,
        if op == 5 { data } else { &[] },
    )
    .unwrap()
}

fn export_facts(time: u64, verdict: Verdict) -> AuthorityFacts {
    AuthorityFacts {
        current_generation: 1,
        verdict,
        deny_generation: 0,
        accepted_local_ns: time,
    }
}

// Compile the exact native mailbox guard so the host exercises the same
// ordering as the production one-slot producer.
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/file_owner/mutation_credit.rs"]
mod mutation_credit;

#[test]
fn mutation_credit_is_joint_and_unknown_is_not_spendable() {
    use core::sync::atomic::{AtomicU8, Ordering};
    use cyxia_kernel_core::security::file_auth_v3::CompleteRequestV1;
    use mutation_credit::{DONE, IDLE, Mutation, PREPARED, Prepared, QUEUED};
    let phase = AtomicU8::new(IDLE);
    let caller = ReceiptQueryCaller {
        principal_id: 9,
        boot_epoch: 7,
        service_generation: 1,
    };
    let key = ReceiptKey {
        fs_uuid: [1; 16],
        issued_boot_epoch: 7,
        group_id: 0,
        group_generation: 1,
        stream_slot: 0,
        stream_generation: 1,
        request_seq: 41,
    };
    let mut flow = export_fixture(5, 7, 1, 41, 7, b"frozen");
    let mut ledger = AdmissionLedgerV1::new(7).unwrap();
    let facts = export_facts(1000, Verdict::Admitted);
    let work = Mutation {
        caller,
        key,
        flow: &flow,
        facts: &facts,
        ledger: &ledger,
        dispatch: 2,
        queued: 0,
    };
    assert!(matches!(
        Prepared::claim(
            &phase,
            Mutation {
                dispatch: u64::MAX,
                ..work
            }
        ),
        Err(Error::Exhausted)
    ));
    assert!(matches!(
        Prepared::claim(&phase, Mutation { queued: 1, ..work }),
        Err(Error::Busy)
    ));
    assert!(matches!(
        Prepared::claim(
            &phase,
            Mutation {
                caller: ReceiptQueryCaller {
                    principal_id: 10,
                    ..caller
                },
                ..work
            }
        ),
        Err(Error::Stale)
    ));
    assert!(matches!(
        Prepared::claim(
            &phase,
            Mutation {
                key: ReceiptKey {
                    request_seq: 42,
                    ..key
                },
                ..work
            }
        ),
        Err(Error::Stale)
    ));
    assert!(matches!(
        Prepared::claim(
            &phase,
            Mutation {
                facts: &AuthorityFacts {
                    current_generation: 2,
                    ..facts
                },
                ..work
            }
        ),
        Err(Error::Stale)
    ));
    assert_eq!(phase.load(Ordering::Acquire), IDLE);
    assert!(ledger.is_empty());
    for occupied in [QUEUED, DONE] {
        phase.store(occupied, Ordering::Release);
        assert!(matches!(
            Prepared::claim(&phase, Mutation { ..work }),
            Err(Error::Busy)
        ));
        assert_eq!(phase.load(Ordering::Acquire), occupied);
    }
    phase.store(IDLE, Ordering::Release);
    let unpublished = Prepared::claim(&phase, Mutation { ..work }).unwrap();
    assert_eq!(phase.load(Ordering::Acquire), PREPARED);
    assert!(matches!(
        Prepared::claim(&phase, Mutation { ..work }),
        Err(Error::Busy)
    ));
    drop(unpublished);
    assert_eq!(phase.load(Ordering::Acquire), IDLE);
    let prepared = Prepared::claim(&phase, work).unwrap();
    flow.admit(&mut ledger, &facts).unwrap();
    assert_eq!(flow.execute(&mut ledger, 3, true), Ok(StepThree::Execute));
    assert_eq!(prepared.terminal_dispatch, 3);
    prepared.publish();
    assert_eq!(phase.load(Ordering::Acquire), QUEUED);
    ledger
        .complete(
            FILE_SERVICE_ROLE,
            false,
            &CompleteRequestV1 {
                admission_id: flow.admission_id(),
                terminal_state: TerminalState::Unknown,
                evidence_digest: [0; 32],
            },
        )
        .unwrap();
    // Returning a physical mailbox cannot retire the principal's obligation.
    phase.store(IDLE, Ordering::Release);
    let second = export_fixture(5, 7, 2, 42, 7, b"other");
    assert!(matches!(
        Prepared::claim(
            &phase,
            Mutation {
                caller,
                key: ReceiptKey {
                    request_seq: 42,
                    ..key
                },
                flow: &second,
                facts: &facts,
                ledger: &ledger,
                dispatch: 4,
                queued: 0,
            }
        ),
        Err(Error::Busy)
    ));
    assert_eq!(ledger.inflight_count(), 1);
    assert_eq!(phase.load(Ordering::Acquire), IDLE);
}

fn register_export_fixture(flow: &mut FileAdmissionFlowV1, time: u64) -> AdmissionLedgerV1 {
    let mut ledger = AdmissionLedgerV1::new(flow.ctx().boot_epoch).unwrap();
    flow.admit(&mut ledger, &export_facts(time, Verdict::Admitted))
        .unwrap();
    assert_eq!(flow.admission_id(), 1);
    ledger
}

fn export_status(
    op: u16,
    flow: &FileAdmissionFlowV1,
    ledger: &AdmissionLedgerV1,
) -> Result<(), Error> {
    if op == 5 {
        FsyncAuthorization::from_execution(flow, ledger).map(|_| ())
    } else {
        NamespaceAuthorization::from_execution(flow, ledger).map(|_| ())
    }
}

fn check_export_acceptance_time(op: u16) {
    let mut original = export_fixture(op, 7, 1, 41, 7, b"frozen");
    let mut ledger = register_export_fixture(&mut original, 1000);
    let mut other = export_fixture(op, 7, 1, 41, 7, b"frozen");
    let mut alternate = register_export_fixture(&mut other, 1001);
    assert_eq!(original.request(), other.request());
    let before = *alternate.entry_by_admission(1).unwrap();
    assert_eq!(
        original.execute(&mut alternate, 3, false),
        Err(Error::Conflict)
    );
    assert_eq!(
        original.execute(&mut ledger, 3, false),
        Ok(StepThree::Execute)
    );
    assert_eq!(
        original.admit(&mut alternate, &export_facts(1001, Verdict::Admitted)),
        Err(Error::Conflict)
    );
    assert_eq!(
        original.complete(
            &mut alternate,
            FILE_SERVICE_ROLE,
            false,
            TerminalState::Done,
            [3; 32],
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        export_status(op, &original, &alternate),
        Err(Error::Unauthorized)
    );
    assert_eq!(*alternate.entry_by_admission(1).unwrap(), before);
    assert_eq!(alternate.inflight_count(), 1);
    assert_eq!(export_status(op, &original, &ledger), Ok(()));
    assert_eq!(ledger.inflight_count(), 1);
}

#[test]
fn authorization_export_fsync_binds_acceptance_time() {
    check_export_acceptance_time(5);
}

#[test]
fn authorization_export_create_binds_acceptance_time() {
    check_export_acceptance_time(1);
}

#[test]
fn authorization_export_mkdir_binds_acceptance_time() {
    check_export_acceptance_time(7);
}

#[test]
fn authorization_export_unlink_binds_acceptance_time() {
    check_export_acceptance_time(9);
}

#[test]
fn authorization_export_rejects_other_registration_bindings() {
    for op in [5, 1, 7, 9] {
        let mut original = export_fixture(op, 7, 1, 41, 7, b"frozen");
        let mut ledger = register_export_fixture(&mut original, 1000);
        assert_eq!(
            original.execute(&mut ledger, 3, false),
            Ok(StepThree::Execute)
        );
        for (boot, context_id, seq, generation, data) in [
            (8, 1, 41, 7, b"frozen".as_slice()),
            (7, 2, 41, 7, b"frozen".as_slice()),
            (7, 1, 42, 7, b"frozen".as_slice()),
            (7, 1, 41, 8, b"frozen".as_slice()),
            (7, 1, 41, 7, b"changed".as_slice()),
        ] {
            let mut other = export_fixture(op, boot, context_id, seq, generation, data);
            let alternate = register_export_fixture(&mut other, 1000);
            let before = *alternate.entry_by_admission(1).unwrap();
            assert_eq!(
                export_status(op, &original, &alternate),
                Err(Error::Unauthorized)
            );
            assert_eq!(*alternate.entry_by_admission(1).unwrap(), before);
            assert_eq!(alternate.inflight_count(), 1);
        }
        assert_eq!(
            export_status(op, &original, &AdmissionLedgerV1::new(7).unwrap()),
            Err(Error::Unauthorized)
        );
        assert_eq!(export_status(op, &original, &ledger), Ok(()));
    }
}

#[test]
fn authorization_export_requires_execute_and_inflight() {
    for op in [5, 1, 7, 9] {
        let mut flow = export_fixture(op, 7, 1, 41, 7, b"frozen");
        let mut ledger = AdmissionLedgerV1::new(7).unwrap();
        assert_eq!(export_status(op, &flow, &ledger), Err(Error::Unauthorized));
        for verdict in [
            Verdict::Deny,
            Verdict::Revoked,
            Verdict::Stale,
            Verdict::Retry,
        ] {
            let mut denied = export_fixture(op, 7, 1, 41, 7, b"frozen");
            denied
                .admit(&mut ledger, &export_facts(1000, verdict))
                .unwrap();
            assert_eq!(
                export_status(op, &denied, &ledger),
                Err(Error::Unauthorized)
            );
            assert_eq!(ledger.len(), 0);
        }
        flow.admit(&mut ledger, &export_facts(1000, Verdict::Admitted))
            .unwrap();
        assert_eq!(export_status(op, &flow, &ledger), Err(Error::Unauthorized));
        assert_eq!(flow.execute(&mut ledger, 3, false), Ok(StepThree::Execute));
        assert_eq!(export_status(op, &flow, &ledger), Ok(()));
        // Closing new admission must not cancel an exact already admitted obligation.
        ledger.close_gate();
        let mut stale = export_facts(1000, Verdict::Admitted);
        stale.current_generation = 2;
        assert_eq!(flow.admit(&mut ledger, &stale), Err(Error::Stale));
        assert_eq!(export_status(op, &flow, &ledger), Ok(()));
        flow.complete(
            &mut ledger,
            FILE_SERVICE_ROLE,
            false,
            TerminalState::Unknown,
            [1; 32],
        )
        .unwrap();
        assert_eq!(export_status(op, &flow, &ledger), Err(Error::Unauthorized));
        assert_eq!(ledger.inflight_count(), 1);
        flow.complete(
            &mut ledger,
            FILE_SERVICE_ROLE,
            false,
            TerminalState::Done,
            [2; 32],
        )
        .unwrap();
        assert_eq!(export_status(op, &flow, &ledger), Err(Error::Unauthorized));
        assert_eq!(ledger.inflight_count(), 0);
    }
}

#[test]
fn authorized_namespace_copies_shared_directory_and_preserves_unlinked_history() {
    use cyxia_kernel_core::security::file_mount_v1::{Acl, validate_unified_resident};
    let config = check_policy(CONFIG);
    let (mut disk, sb, mounted, snapshot, census) = retained_namespace_volume(&config);
    let owner = owner(&config, &mounted);
    let retained = mounted.snapshot.unwrap();
    let history = |block| census.history_owns_for(&retained, block);
    let parent = Object {
        inode: 0,
        generation: 1,
        acl_generation: 1,
    };
    let principal = config.principals()[0];
    let history_dir = disk.durable[&ROOT].clone();
    let history_file_home = file_format_v1::SCRATCH_FILE_BLOCK;
    let history_file = disk.durable[&history_file_home].clone();
    let mut journal = Box::new(RecoveryWorkspace::new());
    let mut writer = Journal::inspect(&mut disk, &mut journal, sb, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let mut work = Box::new(Workspace::new());
    let mut staged = Box::new(NamespaceStaging::new());
    let mkdir_key = issue(&mut writer, &owner, &mut work, 0);
    let unlink_key = issue(&mut writer, &owner, &mut work, 1);
    let mkdir_frame = namespace_frame(7, mkdir_key, b"project", Some(TRAVERSE as u32));
    let unlink_frame = namespace_frame(9, unlink_key, file_format_v1::SCRATCH_FILE_NAME, None);
    let mkdir = prepare_namespace(
        &mut writer,
        &owner,
        parent,
        principal,
        CAP,
        &mkdir_frame,
        &mut staged,
    )
    .unwrap();
    let old_unlink = prepare_namespace(
        &mut writer,
        &owner,
        parent,
        principal,
        CAP,
        &unlink_frame,
        &mut staged,
    )
    .unwrap();
    assert_eq!(mkdir.target(), parent);
    assert_eq!(old_unlink.target().inode, 1);
    let make_job =
        |ctx,
         prepared: cyxia_kernel_core::security::file_service_v4::transactions::NamespaceTarget,
         key: ReceiptKey,
         frame,
         rights| {
            let (flow, ledger) = admit_context(
                ctx,
                key,
                prepared.target(),
                prepared.required_rights(),
                frame,
                &[],
            );
            AuthorizedNamespaceJob {
                authorization: NamespaceAuthorization::from_execution(&flow, &ledger).unwrap(),
                prepared,
                cap_selector: CAP,
                frame,
                key,
                approved_creation_rights: rights,
            }
        };
    let mut issuer = AuthContextIssuerV1::new(mounted.boot.boot_epoch).unwrap();
    let first_context = issuer.issue(principal.id, FILE_SERVICE_ROLE).unwrap();
    assert_eq!(first_context.generation, owner.service_generation);
    let mkdir_job = make_job(
        first_context,
        mkdir,
        mkdir_key,
        &mkdir_frame,
        Some(DIR_RIGHTS),
    );
    let later_context = issuer.issue(principal.id, FILE_SERVICE_ROLE).unwrap();
    assert!(later_context.generation > owner.service_generation);
    let old_unlink_job = make_job(later_context, old_unlink, unlink_key, &unlink_frame, None);
    drop(writer);

    // The retained directory needs a fresh block; a full bitmap must
    // fail before BOUND even though the ticket and parent both match.
    let mut full = disk.clone();
    for block in BITMAP_START..INODE_START {
        full.durable.get_mut(&block).unwrap().fill(0xff);
    }
    let mut writer = Journal::inspect(&mut full, &mut journal, sb, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    let issued = writer.evidence();
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &mkdir_job,
            &mut work,
            &mut staged,
            history,
            |_| unreachable!(),
            |_| unreachable!(),
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(writer.evidence(), issued);
    drop(writer);

    let mut writer = Journal::inspect(&mut disk, &mut journal, sb, None, |_| Ok(()))
        .unwrap()
        .into_writer()
        .unwrap();
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &mkdir_job,
            &mut work,
            &mut staged,
            history,
            |_| unreachable!(),
            |_| Ok(()),
        )
        .unwrap(),
        NamespaceProgress::Bound(_)
    ));
    let NamespaceProgress::Committed {
        receipt: mkdir_receipt,
        object,
        ..
    } = commit_authorized_namespace(
        &mut writer,
        &owner,
        &mkdir_job,
        &mut work,
        &mut staged,
        history,
        |_| unreachable!(),
        |_| Ok(()),
    )
    .unwrap()
    else {
        panic!("expected mkdir completion");
    };
    assert_eq!(object.inode, 2);
    let mut page = [0; BLOCK];
    writer.read_committed(ACL, &mut page).unwrap();
    let acl = Acl::decode(&page[2 * 64..3 * 64]).unwrap();
    assert_eq!(acl.owner_rights, DIR_RIGHTS);
    writer.read_committed(ROOT, &mut page).unwrap();
    assert_eq!(&page, history_dir.as_ref());
    writer.read_committed(INODE_START, &mut page).unwrap();
    let directory = Inode::decode(&page[..INODE_BYTES]).unwrap();
    assert_eq!(
        (directory.size, directory.physical(0).unwrap()),
        (256, ROOT + 2)
    );

    let later = writer.evidence();
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &old_unlink_job,
            &mut work,
            &mut staged,
            history,
            |_| unreachable!(),
            |_| unreachable!(),
        ),
        Err(Error::Stale)
    ));
    let fresh_unlink = prepare_namespace(
        &mut writer,
        &owner,
        parent,
        principal,
        CAP,
        &unlink_frame,
        &mut staged,
    )
    .unwrap();
    assert_eq!(fresh_unlink.target(), old_unlink.target());
    let current_context = issuer.issue(principal.id, FILE_SERVICE_ROLE).unwrap();
    let unlink_job = make_job(
        current_context,
        fresh_unlink,
        unlink_key,
        &unlink_frame,
        None,
    );
    // The issuer may advance in this same boot while the independently
    // recorded file-service generation stays fixed.
    let wrong_service = Owner {
        service_generation: current_context.generation,
        ..owner
    };
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &wrong_service,
            &unlink_job,
            &mut work,
            &mut staged,
            history,
            |_| unreachable!(),
            |_| unreachable!(),
        ),
        Err(Error::Stale)
    ));
    let (legacy_flow, legacy_ledger) = admit(
        &owner,
        unlink_key,
        parent,
        TRAVERSE | REMOVE,
        &unlink_frame,
        &[],
    );
    let wrong_target = AuthorizedNamespaceJob {
        authorization: NamespaceAuthorization::from_execution(&legacy_flow, &legacy_ledger)
            .unwrap(),
        ..unlink_job
    };
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &wrong_target,
            &mut work,
            &mut staged,
            history,
            |_| unreachable!(),
            |_| unreachable!(),
        ),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &unlink_job,
            &mut work,
            &mut staged,
            history,
            |_| Err(Error::Busy),
            |_| unreachable!(),
        ),
        Err(Error::Busy)
    ));
    assert_eq!(writer.evidence(), later);
    assert!(matches!(
        commit_authorized_namespace(
            &mut writer,
            &owner,
            &unlink_job,
            &mut work,
            &mut staged,
            history,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap(),
        NamespaceProgress::Bound(_)
    ));
    drop(writer);

    // Resume the exclusive cursor without reinspection. The later
    // terminal rewrites the receipt page containing the earlier mkdir.
    {
        let mut warm = disk.clone();
        let mut writer = RedoWriter::resume_exclusive(&mut warm, &mut journal, sb).unwrap();
        assert!(matches!(
            commit_authorized_namespace(
                &mut writer,
                &owner,
                &unlink_job,
                &mut work,
                &mut staged,
                history,
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap(),
            NamespaceProgress::Committed { .. }
        ));
        let mut ack = mkdir_key.encode().to_vec();
        ack.extend_from_slice(&mkdir_receipt.output_digest);
        let caller = ReceiptQueryCaller {
            principal_id: principal.id,
            boot_epoch: mounted.boot.boot_epoch,
            service_generation: 1,
        };
        ack[56] ^= 1;
        let wrong = frame(12, mkdir_key.request_id().unwrap(), &ack);
        assert_eq!(
            ack_namespace_ticket(&mut writer, &owner, &mut work, caller, &wrong, |_| Ok(())),
            Err(Error::Conflict)
        );
        ack[56] ^= 1;
        let exact = frame(12, mkdir_key.request_id().unwrap(), &ack);
        assert_eq!(
            ack_namespace_ticket(&mut writer, &owner, &mut work, caller, &exact, |_| Ok(())),
            Ok(mkdir_receipt)
        );
    }

    for complete in [false, true] {
        let mut case = disk.clone();
        case.flushes_left = Some(if complete { 2 } else { 1 });
        let mut writer = Journal::inspect(&mut case, &mut journal, sb, None, |_| Ok(()))
            .unwrap()
            .into_writer()
            .unwrap();
        let finish = commit_authorized_namespace(
            &mut writer,
            &owner,
            &unlink_job,
            &mut work,
            &mut staged,
            history,
            |child| {
                assert_eq!(Some(child), fresh_unlink.removed());
                Ok(())
            },
            |_| Ok(()),
        );
        if complete {
            assert!(matches!(
                finish.unwrap(),
                NamespaceProgress::Committed { .. }
            ));
        } else {
            assert!(matches!(finish, Err(Error::Unknown)));
        }
        drop(writer);
        case.cut();
        let recovered = Journal::inspect(&mut case, &mut journal, sb, None, |_| Ok(())).unwrap();
        let effective = SuperblockV1 {
            checkpoint_lsn: recovered.evidence().last_commit_lsn,
            ..sb
        };
        let next = recovered
            .checkpoint(|media, _| {
                let after = validate_unified_resident(
                    media,
                    effective,
                    &OBJECTS,
                    &snapshot,
                    config.principals(),
                    &mut Box::new(MountWorkspace::new()),
                    |_, _, _| Ok(()),
                )?;
                assert_eq!(
                    after.structure.directory_entries,
                    if complete { 1 } else { 2 }
                );
                assert!(after.snapshot.unwrap().has_open_proof());
                let mut page = [0; BLOCK];
                media.read(INODE_START, &mut page)?;
                let child = Inode::decode(&page[INODE_BYTES..2 * INODE_BYTES])?;
                assert_eq!((child.kind, child.generation), (u16::from(!complete), 1));
                media.read(ROOT, &mut page)?;
                assert_eq!(&page, history_dir.as_ref());
                media.read(history_file_home, &mut page)?;
                assert_eq!(&page, history_file.as_ref());
                Ok(())
            })
            .unwrap();
        assert_eq!(next.checkpoint_lsn, effective.checkpoint_lsn);
    }
}

#[test]
#[ignore = "writes disposable cold-start inputs to an explicitly supplied directory"]
fn export_native_power_cases() {
    let catalog = std::env::var_os("CYX_SEC_F_TEST_CATALOG").unwrap();
    let output = std::env::var_os("CYX_SEC_F_TEST_OUTPUT").unwrap();
    let wire = std::fs::read(Path::new(&catalog).join("offline-config.bin")).unwrap();
    let output = Path::new(&output);
    std::fs::create_dir(output).unwrap();
    cases(&check_policy(&wire), Some(output));
}
