use super::*;
use crate::security::{
    file_media_v0199::crc32c_zeroed,
    offline_config_v1::{CatalogBindings, SIGNATURE_LABEL},
    recovery_proof_v2::{DegradedEvent, DegradedEventKind, RecoveryAccumulator},
    recovery_proof_v3::{AUDIT_SLOT_BYTES, POOL_BYTES},
};
use ed25519_dalek::{Signer, SigningKey};

const HOME: u32 = CANONICAL_BUSINESS_START + 1;
const READER: Identity = Identity {
    id: 11,
    generation: 4,
};
const DISK_BLOCKS: usize = 8;

fn locator() -> RecoveryLocatorV3 {
    RecoveryLocatorV3 {
        fs_uuid: [5; 16],
        config_digest: [6; 32],
        inode: 1,
        first_block: HOME,
        inode_generation: 1,
        metadata_digest: [7; 32],
        carrier: [9; 32],
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Io {
    Read(u32),
    Write(u32),
    Flush,
}

struct Disk {
    pending: [[u8; BLOCK]; DISK_BLOCKS],
    durable: [[u8; BLOCK]; DISK_BLOCKS],
    trace: [Option<Io>; 64],
    operations: usize,
    fail: Option<Io>,
    persist_failed_flush: bool,
}

impl Disk {
    fn new() -> Self {
        Self {
            pending: [[0; BLOCK]; DISK_BLOCKS],
            durable: [[0; BLOCK]; DISK_BLOCKS],
            trace: [None; 64],
            operations: 0,
            fail: None,
            persist_failed_flush: false,
        }
    }

    fn crash(&mut self) {
        self.pending = self.durable;
        self.clear_trace();
        self.fail = None;
        self.persist_failed_flush = false;
    }

    fn clear_trace(&mut self) {
        self.trace.fill(None);
        self.operations = 0;
    }

    fn observe(&mut self, operation: Io) -> Result<(), Error> {
        self.trace[self.operations] = Some(operation);
        self.operations += 1;
        if self.fail == Some(operation) {
            Err(Error::Unknown)
        } else {
            Ok(())
        }
    }
}

impl EpochBlockIo for Disk {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        self.observe(Io::Read(block))?;
        *out = self.pending[(block - HOME) as usize];
        Ok(())
    }

    fn write(&mut self, block: u32, bytes: &[u8; BLOCK]) -> Result<(), Error> {
        self.observe(Io::Write(block))?;
        self.pending[(block - HOME) as usize] = *bytes;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let result = self.observe(Io::Flush);
        if result.is_ok() || self.persist_failed_flush {
            self.durable = self.pending;
        }
        result
    }
}

fn page_at(blocks: &[[u8; BLOCK]; DISK_BLOCKS], first_block: u32, slot: u32) -> [u8; PAGE_BYTES] {
    let start = (first_block - HOME) as usize + slot as usize * (PAGE_BYTES / BLOCK);
    let mut page = [0u8; PAGE_BYTES];
    page[..BLOCK].copy_from_slice(&blocks[start]);
    page[BLOCK..].copy_from_slice(&blocks[start + 1]);
    page
}

fn put_page(
    blocks: &mut [[u8; BLOCK]; DISK_BLOCKS],
    first_block: u32,
    slot: u32,
    page: &[u8; PAGE_BYTES],
) {
    let start = (first_block - HOME) as usize + slot as usize * (PAGE_BYTES / BLOCK);
    blocks[start].copy_from_slice(&page[..BLOCK]);
    blocks[start + 1].copy_from_slice(&page[BLOCK..]);
}

fn bound(disk: &mut Disk, work: &mut Workspace, boot: u64, reader: Identity) -> RecoveryProofStore {
    let mut store = RecoveryProofStore::open_pages(locator(), boot - 1, disk, work).unwrap();
    store.boot = boot;
    store.writer_generation = 1;
    store.reader = Some(reader);
    store
}

fn record(acc: &mut RecoveryAccumulator, seq: u64) -> RecoveryProofV2 {
    acc.record(&DegradedEvent {
        kind: DegradedEventKind::Recovery,
        event_id: seq,
        event_digest: hash(&[&seq.to_le_bytes()]),
        object_id: 2,
        object_generation: 4,
        failure_code: 0x24,
    })
    .unwrap();
    *acc.proof()
}

fn decode_read(payload: [u8; AUDIT_PAYLOAD]) -> (u64, Hash) {
    assert_eq!(&payload[..8], &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        &payload[112..],
        &hash(&[b"CYX/AUDIT/v2", &payload[16..112]])
    );
    (u64at(&payload, 8), payload[112..].try_into().unwrap())
}

#[test]
fn delivery_ack_and_boot_takeover_keep_exact_identity() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    let proof = record(&mut RecoveryAccumulator::new(1, 0, 1).unwrap(), 1);
    disk.clear_trace();
    store.append(proof, &mut disk, &mut work).unwrap();
    assert_eq!(
        disk.trace[..5],
        [
            Some(Io::Write(HOME)),
            Some(Io::Write(HOME + 1)),
            Some(Io::Flush),
            Some(Io::Read(HOME)),
            Some(Io::Read(HOME + 1))
        ]
    );
    assert_eq!(store.inventory(), (1, 0));

    disk.crash();
    let prior_reader = READER;
    let reader = Identity {
        generation: 5,
        ..READER
    };
    let mut store = bound(&mut disk, &mut work, 2, reader);
    assert_eq!(
        disk.trace[..7],
        [
            Some(Io::Read(HOME)),
            Some(Io::Read(HOME + 1)),
            Some(Io::Read(HOME + 2)),
            Some(Io::Read(HOME + 3)),
            Some(Io::Flush),
            Some(Io::Read(HOME)),
            Some(Io::Read(HOME + 1))
        ]
    );
    assert_eq!(store.read(prior_reader, 0), Err(Error::Unauthorized));
    let audit = store.read(reader, 0).unwrap();
    assert_eq!(u64at(&audit, 24), 1); // Writer's boot epoch.
    let mut canonical = [0; RECOVERY_PROOF_BYTES];
    proof.encode(&mut canonical);
    assert_eq!(&audit[80..112], &Sha256::digest(canonical)[..]);
    let (seq, digest) = decode_read(audit);
    assert_eq!(
        store.check_ack(reader, seq, digest),
        Err(Error::Unauthorized)
    );
    store.confirm_delivery(reader, seq, digest).unwrap();
    assert_eq!(store.check_ack(reader, seq, [2; 32]), Err(Error::Conflict));
    assert_eq!(store.ack(reader, seq, digest), Err(Error::Busy));
    assert_eq!(store.read(reader, 0).unwrap(), audit);
    assert_eq!(store.persist_ack(&mut disk, &mut work), Ok(Some(seq)));
    assert_eq!(store.ack(reader, seq, digest), Ok(()));
    assert_eq!(store.read(reader, 0).unwrap(), [0; AUDIT_PAYLOAD]);

    disk.crash();
    let mut store = bound(&mut disk, &mut work, 3, reader);
    assert_eq!(store.inventory(), (0, seq));
    assert_eq!(store.ack(reader, seq, digest), Err(Error::Stale));
    assert_eq!(store.append(proof, &mut disk, &mut work), Err(Error::Stale));
}

#[test]
fn same_boot_takeover_keeps_accepted_ack_and_requires_fresh_delivery() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    let mut acc = RecoveryAccumulator::new(1, 0, 1).unwrap();
    for seq in 1..=2 {
        store
            .append(record(&mut acc, seq), &mut disk, &mut work)
            .unwrap();
    }
    let (first, first_digest) = decode_read(store.read(READER, 0).unwrap());
    let unread_ack = store.read(READER, first).unwrap();
    let (second, second_digest) = decode_read(unread_ack);
    store.confirm_delivery(READER, first, first_digest).unwrap();
    store
        .confirm_delivery(READER, second, second_digest)
        .unwrap();
    assert_eq!(store.ack(READER, first, first_digest), Err(Error::Busy));

    let next = Identity {
        generation: 5,
        ..READER
    };
    assert_eq!(
        store.replace_reader_confirmed(READER, next.generation),
        Err(Error::Busy)
    );
    store.close_reader(READER).unwrap();
    assert_eq!(store.read(READER, 0), Err(Error::Unauthorized));
    assert_eq!(
        store.confirm_delivery(READER, second, second_digest),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        store.ack(READER, first, first_digest),
        Err(Error::Unauthorized)
    );
    assert_eq!(store.read(next, 0), Err(Error::Unauthorized));
    assert_eq!(
        store.retired_ack_confirmed(READER, first, first_digest),
        Err(Error::Busy)
    );
    assert_eq!(
        store.replace_reader_confirmed(READER, next.generation),
        Err(Error::Busy)
    );

    assert_eq!(store.persist_ack(&mut disk, &mut work), Ok(Some(first)));
    assert_eq!(
        store.retired_ack_confirmed(READER, first, first_digest),
        Ok(())
    );
    assert_eq!(
        store.retired_ack_confirmed(READER, first, second_digest),
        Err(Error::Conflict)
    );
    assert_eq!(
        store.replace_reader_confirmed(READER, next.generation + 1),
        Err(Error::Stale)
    );
    store
        .replace_reader_confirmed(READER, next.generation)
        .unwrap();
    assert_eq!(store.inventory(), (1, first));
    assert_eq!(store.read(READER, first), Err(Error::Unauthorized));
    assert_eq!(store.read(next, 0), Ok(unread_ack));
    assert_eq!(
        store.ack(next, second, second_digest),
        Err(Error::Unauthorized)
    );
    store.confirm_delivery(next, second, second_digest).unwrap();
    assert_eq!(store.ack(next, second, second_digest), Err(Error::Busy));
    assert_eq!(store.persist_ack(&mut disk, &mut work), Ok(Some(second)));
}

#[test]
fn crash_before_ack_flush_retains_last_confirmed_record_and_requires_delivery() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let proof = record(&mut RecoveryAccumulator::new(1, 0, 1).unwrap(), 1);
    owner.append(proof, &mut disk, &mut work).unwrap();
    let (seq, digest) = decode_read(owner.read(READER, 0).unwrap());
    owner.confirm_delivery(READER, seq, digest).unwrap();
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Busy));
    disk.fail = Some(Io::Flush);
    assert_eq!(owner.persist_ack(&mut disk, &mut work), Err(Error::Unknown));
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Unknown));
    assert_eq!(owner.read(READER, 0), Err(Error::Unknown));
    owner.close_reader(READER).unwrap();
    assert_eq!(owner.read(READER, 0), Err(Error::Unauthorized));
    assert_eq!(
        owner.retired_ack_confirmed(READER, seq, digest),
        Err(Error::Unknown)
    );
    assert_eq!(
        owner.replace_reader_confirmed(READER, READER.generation + 1),
        Err(Error::Unknown)
    );
    disk.crash();
    let owner = bound(&mut disk, &mut work, 2, READER);
    assert_eq!(
        owner.check_ack(READER, seq, digest),
        Err(Error::Unauthorized)
    );
    assert_eq!(decode_read(owner.read(READER, 0).unwrap()), (seq, digest));
}

#[test]
fn completed_flush_without_runtime_readback_is_confirmed_only_after_reopen() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let proof = record(&mut RecoveryAccumulator::new(1, 0, 1).unwrap(), 1);
    owner.append(proof, &mut disk, &mut work).unwrap();
    let (seq, digest) = decode_read(owner.read(READER, 0).unwrap());
    owner.confirm_delivery(READER, seq, digest).unwrap();
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Busy));
    disk.fail = Some(Io::Read(HOME + 2));
    assert_eq!(owner.persist_ack(&mut disk, &mut work), Err(Error::Unknown));
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Unknown));

    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 2, READER);
    assert_eq!(owner.inventory(), (0, seq));
    assert_eq!(owner.read(READER, 0).unwrap(), [0; AUDIT_PAYLOAD]);
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Stale));
}

#[test]
fn full_custody_refuses_overwrite_and_traces_a_new_chain_after_ack() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let mut acc = RecoveryAccumulator::new(1, 0, 1).unwrap();
    for seq in 1..=RECORDS as u64 {
        disk.clear_trace();
        owner
            .append(record(&mut acc, seq), &mut disk, &mut work)
            .unwrap();
    }
    assert!(!owner.can_append());
    let next = record(&mut acc, RECORDS as u64 + 1);
    assert_eq!(
        owner.append(next, &mut disk, &mut work),
        Err(Error::Capacity)
    );
    let (seq, digest) = decode_read(owner.read(READER, 0).unwrap());
    let (seq2, digest2) = decode_read(owner.read(READER, seq).unwrap());
    owner.confirm_delivery(READER, seq2, digest2).unwrap();
    assert_eq!(owner.ack(READER, seq2, digest2), Err(Error::Stale));
    owner.confirm_delivery(READER, seq, digest).unwrap();
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Busy));
    assert_eq!(owner.persist_ack(&mut disk, &mut work), Ok(Some(seq)));
    owner.append(next, &mut disk, &mut work).unwrap();
    assert_eq!(owner.inventory(), (RECORDS as u64, seq));
    assert_eq!(owner.ack(READER, seq2, digest2), Err(Error::Busy));
    assert_eq!(owner.persist_ack(&mut disk, &mut work), Ok(Some(seq2)));
}

fn full_store(disk: &mut Disk, work: &mut Workspace) -> (RecoveryProofStore, RecoveryAccumulator) {
    let mut store = bound(disk, work, 1, READER);
    let mut acc = RecoveryAccumulator::new(1, 0, 1).unwrap();
    for count in 1..=RECORDS as u64 {
        disk.clear_trace();
        store.append(record(&mut acc, count), disk, work).unwrap();
    }
    disk.clear_trace();
    (store, acc)
}

fn record_stopped_cpu(boot: u64, cpu: u32) -> RecoveryProofV2 {
    let mut acc = RecoveryAccumulator::new(boot, cpu, 1).unwrap();
    acc.record(&DegradedEvent {
        kind: DegradedEventKind::OtherCritical,
        event_id: 1,
        event_digest: hash(&[&boot.to_le_bytes(), &cpu.to_le_bytes()]),
        object_id: BUSINESS_THREAD_ID_BASE + u64::from(cpu),
        object_generation: boot,
        failure_code: 0x24,
    })
    .unwrap();
    acc.takeover_stopped_writer(boot, cpu, 1, 1).unwrap();
    *acc.proof()
}

fn assert_fifo_saved(
    owner: &RecoveryProofStore,
    reader: Identity,
    expected: &[[u8; AUDIT_PAYLOAD]; RECORDS],
) {
    for (index, frame) in expected.iter().enumerate() {
        assert_eq!(owner.read(reader, index as u64), Ok(*frame));
    }
    assert_eq!(owner.read(reader, RECORDS as u64), Ok([0; AUDIT_PAYLOAD]));
}

fn ack_next(
    owner: &mut RecoveryProofStore,
    reader: Identity,
    disk: &mut Disk,
    work: &mut Workspace,
) -> u64 {
    let (seq, digest) = decode_read(owner.read(reader, 0).unwrap());
    owner.confirm_delivery(reader, seq, digest).unwrap();
    assert_eq!(owner.ack(reader, seq, digest), Err(Error::Busy));
    assert_eq!(owner.persist_ack(disk, work), Ok(Some(seq)));
    seq
}

#[test]
fn full_spill_survives_consumer_takeover_and_cold_reopen_in_order() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let (mut owner, mut acc) = full_store(&mut disk, &mut work);
    let original: [[u8; AUDIT_PAYLOAD]; RECORDS] =
        core::array::from_fn(|index| owner.read(READER, index as u64).unwrap());
    let (seq, digest) = decode_read(original[0]);
    owner.confirm_delivery(READER, seq, digest).unwrap();
    owner.close_reader(READER).unwrap();
    assert!(!owner.audit_status().reader_available);
    assert!(!owner.can_append());
    assert!(owner.can_persist_proof());

    let first = record(&mut acc, 9);
    assert_eq!(
        owner.persist_proof(first, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    let spill_page = page_at(&disk.durable, HOME, 0);
    assert_eq!(&spill_page[..8], &SPILL_PAGE_MAGIC[..]);
    assert_eq!(u64at(&spill_page, WRITER_END), 1);
    assert_eq!(u64at(&spill_page, SPILL_START), 9);
    let business = record_stopped_cpu(1, 2);
    assert_eq!(
        owner.persist_proof(business, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    let newest = record(&mut acc, 10);
    let invalid = RecoveryProofV2 {
        recovery_count: 2,
        ..newest
    };
    assert_eq!(
        owner.persist_proof(invalid, &mut disk, &mut work),
        Err(Error::Conflict)
    );
    assert_eq!(
        owner.persist_proof(newest, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    assert_eq!(owner.audit_status().deferred, 2);
    assert_eq!(owner.audit_status().saturated, 0);
    assert_eq!(owner.promote(&mut disk, &mut work), Ok(None));
    assert_eq!(owner.read(READER, 0), Err(Error::Unauthorized));
    assert_eq!(owner.ack(READER, seq, digest), Err(Error::Unauthorized));

    let next = Identity {
        generation: 5,
        ..READER
    };
    owner
        .replace_reader_confirmed(READER, next.generation)
        .unwrap();
    assert_fifo_saved(&owner, next, &original);
    assert_eq!(owner.ack(next, seq, digest), Err(Error::Unauthorized));

    disk.crash();
    let cold = Identity {
        generation: 6,
        ..READER
    };
    let mut owner = bound(&mut disk, &mut work, 2, cold);
    assert_fifo_saved(&owner, cold, &original);
    assert_eq!(owner.audit_status().deferred, 2);
    assert_eq!(owner.ack(next, seq, digest), Err(Error::Unauthorized));
    assert_eq!(owner.ack(cold, seq, digest), Err(Error::Unauthorized));
    assert_eq!(ack_next(&mut owner, cold, &mut disk, &mut work), seq);
    assert!(owner.can_promote());
    assert!(!owner.can_persist_proof());
    let current = record(&mut RecoveryAccumulator::new(2, 0, 1).unwrap(), 1);
    assert_eq!(
        owner.persist_proof(current, &mut disk, &mut work),
        Err(Error::Busy)
    );
    assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(9)));
    assert_eq!(owner.read(cold, 8), Ok(audit_payload(9, &newest)));
    assert_eq!(owner.read(cold, 9), Ok([0; AUDIT_PAYLOAD]));
    for index in 1..RECORDS {
        assert_eq!(owner.read(cold, index as u64), Ok(original[index]));
    }
    assert_eq!(ack_next(&mut owner, cold, &mut disk, &mut work), 2);
    assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(10)));
    assert_eq!(owner.read(cold, 9), Ok(audit_payload(10, &business)));
    assert_eq!(owner.audit_status().deferred, 0);
}

#[test]
fn repeated_boot_saturation_is_sticky_without_replacing_evidence() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let (mut owner, mut acc) = full_store(&mut disk, &mut work);
    let boot1 = record(&mut acc, 9);
    assert_eq!(
        owner.persist_proof(boot1, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 2, READER);
    let boot2 = record(&mut RecoveryAccumulator::new(2, 0, 1).unwrap(), 1);
    assert_eq!(
        owner.persist_proof(boot2, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 3, READER);
    let mut acc3 = RecoveryAccumulator::new(3, 0, 1).unwrap();
    let proof = record(&mut acc3, 1);
    assert_eq!(
        owner.persist_proof(proof, &mut disk, &mut work),
        Ok(ProofPersistence::Saturated)
    );
    assert_eq!(
        owner.persist_proof(proof, &mut disk, &mut work),
        Err(Error::Conflict)
    );
    assert_eq!(
        owner.persist_proof(record(&mut acc3, 2), &mut disk, &mut work),
        Ok(ProofPersistence::Saturated)
    );
    let business = record_stopped_cpu(3, 3);
    assert_eq!(
        owner.persist_proof(business, &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    assert_eq!(
        owner.audit_status(),
        AuditStatus {
            pending: 8,
            retired: 0,
            deferred: 3,
            saturated: 2,
            first_saturated_boot: 3,
            last_saturated_boot: 3,
            saturated_cpu_mask: 1,
            reader_available: true,
            uncertain: false,
        }
    );
    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 4, READER);
    let mut acc4 = RecoveryAccumulator::new(4, 0, 1).unwrap();
    assert_eq!(
        owner.persist_proof(record(&mut acc4, 1), &mut disk, &mut work),
        Ok(ProofPersistence::Saturated)
    );
    assert_eq!(owner.audit_status().first_saturated_boot, 3);
    assert_eq!(owner.audit_status().last_saturated_boot, 4);
    assert_eq!(owner.audit_status().saturated, 3);
    let newest = record(&mut acc4, 2);
    for (sequence, proof) in [(9, boot1), (10, boot2), (11, business), (12, newest)] {
        disk.clear_trace();
        ack_next(&mut owner, READER, &mut disk, &mut work);
        assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(sequence)));
        assert_eq!(
            owner.read(READER, sequence - 1),
            Ok(audit_payload(sequence, &proof))
        );
        if sequence == 9 {
            assert_eq!(
                owner.persist_proof(newest, &mut disk, &mut work),
                Ok(ProofPersistence::Deferred)
            );
        }
    }
    disk.crash();
    let owner = bound(&mut disk, &mut work, 5, READER);
    assert_eq!(owner.audit_status().deferred, 0);
    assert_eq!(owner.audit_status().saturated, 3);
    assert_eq!(owner.audit_status().first_saturated_boot, 3);
    assert_eq!(owner.audit_status().last_saturated_boot, 4);
}

#[test]
fn spill_write_flush_and_readback_reopen_without_overwriting_the_fifo() {
    for (cut, persist_failed_flush, committed) in SPILL_CUTS {
        let (mut disk, mut work) = (Disk::new(), Workspace::new());
        let (mut owner, mut acc) = full_store(&mut disk, &mut work);
        let original: [[u8; AUDIT_PAYLOAD]; RECORDS] =
            core::array::from_fn(|index| owner.read(READER, index as u64).unwrap());
        disk.fail = Some(cut);
        disk.persist_failed_flush = persist_failed_flush;
        assert_eq!(
            owner.persist_proof(record(&mut acc, 9), &mut disk, &mut work),
            Err(Error::Unknown)
        );
        assert!(owner.audit_status().uncertain);
        assert!(!owner.can_persist_proof());
        assert!(!owner.can_promote());
        assert_eq!(owner.read(READER, 0), Err(Error::Unknown));
        disk.crash();
        let owner = bound(&mut disk, &mut work, 2, READER);
        assert_fifo_saved(&owner, READER, &original);
        assert_eq!(owner.audit_status().deferred, u64::from(committed));
    }
}

const SPILL_CUTS: [(Io, bool, bool); 4] = [
    (Io::Write(HOME), false, false),
    (Io::Flush, false, false),
    (Io::Flush, true, true),
    (Io::Read(HOME), false, true),
];

#[test]
fn promotion_reopen_assigns_at_most_one_sequence() {
    // Generation 9 defers the proof, 10 ACKs an original and 11 promotes.
    for (cut, persist_failed_flush, committed) in SPILL_CUTS {
        let (mut disk, mut work) = (Disk::new(), Workspace::new());
        let (mut owner, mut acc) = full_store(&mut disk, &mut work);
        let proof = record(&mut acc, 9);
        owner.persist_proof(proof, &mut disk, &mut work).unwrap();
        let original_second = owner.read(READER, 1).unwrap();
        assert_eq!(ack_next(&mut owner, READER, &mut disk, &mut work), 1);
        disk.fail = Some(cut);
        disk.persist_failed_flush = persist_failed_flush;
        assert_eq!(owner.promote(&mut disk, &mut work), Err(Error::Unknown));
        disk.crash();
        let mut owner = bound(&mut disk, &mut work, 2, READER);
        assert_eq!(owner.audit_status().retired, 1);
        assert_eq!(owner.read(READER, 0), Ok(original_second));
        if committed {
            assert_eq!(owner.audit_status().deferred, 0);
            assert_eq!(owner.promote(&mut disk, &mut work), Ok(None));
        } else {
            assert_eq!(owner.audit_status().deferred, 1);
            assert_eq!(owner.read(READER, 8), Ok([0; AUDIT_PAYLOAD]));
            assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(9)));
        }
        assert_eq!(owner.read(READER, 8), Ok(audit_payload(9, &proof)));
        assert_eq!(owner.read(READER, 9), Ok([0; AUDIT_PAYLOAD]));
    }
}

#[test]
fn a_sealed_page_cannot_mount_with_a_reordered_promotion() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let (mut owner, mut acc) = full_store(&mut disk, &mut work);
    let first = record(&mut acc, 9);
    let second = record_stopped_cpu(1, 2);
    owner.persist_proof(first, &mut disk, &mut work).unwrap();
    owner.persist_proof(second, &mut disk, &mut work).unwrap();
    ack_next(&mut owner, READER, &mut disk, &mut work);
    assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(9)));
    disk.crash();

    // Each proof and the sealed page can decode independently. The paired
    // transition must still enforce the oldest unseen receipt's custody.
    let prior_bytes = page_at(&disk.durable, HOME, 0);
    let prior = Page::decode(&prior_bytes, locator().carrier, 0, 1).unwrap();
    let mut wrong = prior;
    wrong.generation += 1;
    wrong.prior_digest = prior.seal;
    wrong.proofs[wrong.count] = Some(second);
    wrong.count += 1;
    wrong.spill.deferred[2 * SPILL_PER_CPU] = None;
    let mut wrong_bytes = [0u8; PAGE_BYTES];
    wrong.encode(locator().carrier, &mut wrong_bytes);
    put_page(&mut disk.pending, HOME, 1, &wrong_bytes);
    assert!(Page::decode(&wrong_bytes, locator().carrier, 1, 1).is_ok());
    assert!(matches!(
        RecoveryProofStore::open_pages(locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
}

#[test]
fn stopped_business_writer_can_be_replayed_without_displacing_cpu0() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let mut cpu0 = RecoveryAccumulator::new(1, 0, 1).unwrap();
    owner
        .append(record(&mut cpu0, 1), &mut disk, &mut work)
        .unwrap();
    let cpu0_page = page_at(&disk.durable, HOME, 0);
    assert!(
        cpu0_page[WRITER_START + WRITER_BYTES..PAGE_SEAL]
            .iter()
            .all(|&byte| byte == 0)
    );
    let mut cpu2 = RecoveryAccumulator::new(1, 2, 1).unwrap();
    cpu2.record(&DegradedEvent {
        kind: DegradedEventKind::OtherCritical,
        event_id: 1,
        event_digest: [19; 32],
        object_id: 0x102,
        object_generation: 1,
        failure_code: 0x24,
    })
    .unwrap();
    assert!(owner.append(*cpu2.proof(), &mut disk, &mut work).is_err());
    cpu2.takeover_stopped_writer(1, 2, 1, 1).unwrap();
    let foreign = RecoveryProofV2 {
        last_object_id: BUSINESS_THREAD_ID_BASE + 3,
        ..*cpu2.proof()
    };
    assert_eq!(
        owner.append(foreign, &mut disk, &mut work),
        Err(Error::Conflict)
    );
    owner.append(*cpu2.proof(), &mut disk, &mut work).unwrap();
    assert_eq!(
        owner.append(*cpu2.proof(), &mut disk, &mut work),
        Err(Error::Conflict)
    );
    owner
        .append(record(&mut cpu0, 2), &mut disk, &mut work)
        .unwrap();

    disk.crash();
    let reader = Identity {
        generation: 5,
        ..READER
    };
    let mut owner = bound(&mut disk, &mut work, 2, reader);
    assert_eq!(owner.inventory(), (3, 0));
    let (first, digest) = decode_read(owner.read(reader, 0).unwrap());
    let business = owner.read(reader, first).unwrap();
    assert_eq!((u64at(&business, 64), u64at(&business, 72)), (2, 2));
    let mut canonical = [0; RECOVERY_PROOF_BYTES];
    cpu2.proof().encode(&mut canonical);
    assert_eq!(&business[80..112], &Sha256::digest(canonical)[..]);
    owner.confirm_delivery(reader, first, digest).unwrap();
    assert_eq!(owner.ack(reader, first, digest), Err(Error::Busy));
    assert_eq!(owner.persist_ack(&mut disk, &mut work), Ok(Some(first)));
    disk.crash();
    let owner = bound(&mut disk, &mut work, 3, reader);
    assert_eq!(owner.inventory(), (2, first));
    assert_eq!(owner.read(reader, 0).unwrap(), business);
}

#[test]
fn refuses_torn_mirrors_future_writer_and_impossible_pairs() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let mut acc = RecoveryAccumulator::new(1, 0, 1).unwrap();
    owner
        .append(record(&mut acc, 1), &mut disk, &mut work)
        .unwrap();
    assert!(matches!(
        RecoveryProofStore::open_pages(locator(), 0, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
    owner
        .append(record(&mut acc, 2), &mut disk, &mut work)
        .unwrap();
    disk.crash();
    disk.pending[1][220] ^= 1;
    assert!(matches!(
        RecoveryProofStore::open_pages(locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
    disk.crash();
    disk.pending[0].fill(0);
    assert!(matches!(
        RecoveryProofStore::open_pages(locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
    disk.crash();
    // Even a freshly sealed page has to link to its actual predecessor.
    let valid_bytes = page_at(&disk.pending, HOME, 1);
    let mut invalid = Page::decode(&valid_bytes, locator().carrier, 1, 1).unwrap();
    invalid.prior_digest = [11; 32];
    let mut invalid_bytes = [0u8; PAGE_BYTES];
    invalid.encode(locator().carrier, &mut invalid_bytes);
    put_page(&mut disk.pending, HOME, 1, &invalid_bytes);
    assert!(matches!(
        RecoveryProofStore::open_pages(locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
}

fn signed_config(key: &SigningKey, generation: u64) -> ([u8; 576], CatalogBindings) {
    let mut wire = [0; 576];
    let catalog = CatalogBindings {
        rule_generation: 1,
        security_generation: 1,
        key_generation: 1,
        rule_hash: [2; 32],
        security_hash: [3; 32],
        key_manifest_hash: [4; 32],
    };
    wire[..8].copy_from_slice(&[0x46, 0x4f, 0x59, 0x43, 1, 0, 0, 1]);
    wire[8..12].copy_from_slice(&576u32.to_le_bytes());
    wire[12..16].copy_from_slice(&256u32.to_le_bytes());
    wire[16..32].copy_from_slice(&locator().fs_uuid);
    for (at, value) in [(32, generation), (40, 1), (48, 1), (56, 1)] {
        put64(&mut wire, at, value);
    }
    wire[64..96].copy_from_slice(&catalog.rule_hash);
    wire[96..128].copy_from_slice(&catalog.security_hash);
    wire[128..160].copy_from_slice(&catalog.key_manifest_hash);
    for (i, raw) in wire[256..512].chunks_exact_mut(16).enumerate() {
        put64(raw, 0, i as u64 + 1);
        put64(raw, 8, 1);
    }
    let payload = hash(&[&wire[256..512]]);
    wire[160..192].copy_from_slice(&payload);
    let signature = key.sign(&[SIGNATURE_LABEL, &wire[..512]].concat());
    wire[512..].copy_from_slice(&signature.to_bytes());
    (wire, catalog)
}

fn locator_raw(
    config: &VerifiedOfflineConfig<'_>,
    magic: &[u8; 8],
    locator: &RecoveryLocatorV3,
) -> [u8; LOCATOR_BYTES] {
    let mut raw = [0; LOCATOR_BYTES];
    raw[..8].copy_from_slice(magic);
    raw[8..24].copy_from_slice(&config.header().fs_uuid);
    raw[24..56].copy_from_slice(&config.digest());
    raw[56..60].copy_from_slice(&locator.inode.to_le_bytes());
    raw[60..64].copy_from_slice(&locator.first_block.to_le_bytes());
    put64(&mut raw, 64, locator.inode_generation);
    raw[72..104].copy_from_slice(&locator.metadata_digest);
    raw
}

#[test]
fn rotated_locator_requires_current_signature_and_preserves_carrier_binding() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let public = key.verifying_key().to_bytes();
    let (previous, bindings) = signed_config(&key, 1);
    let (current, _) = signed_config(&key, 2);
    let mut scratch = [0; 1024];
    let verify_config = |wire, scratch: &mut [u8; 1024]| {
        VerifiedOfflineConfig::verify(wire, &public, bindings, scratch, |_, _, _| Ok(())).unwrap()
    };
    let previous = verify_config(&previous, &mut scratch);
    let current = verify_config(&current, &mut scratch);
    let mut raw = locator_raw(&previous, &LOCATOR_MAGIC, &locator());
    let sign = |domain: &[u8], raw: &[u8]| key.sign(&[domain, raw].concat()).to_bytes();
    let sig = sign(LOCATOR_DOMAIN, &raw);
    let prior = RecoveryLocator::verify(&previous, &public, &raw, &sig)
        .unwrap()
        .unwrap();
    assert_eq!(prior.version(), 3);
    assert_eq!(prior.physical_blocks(), HOME..HOME + 4);
    assert_eq!(prior.inode_slot(), locator().inode);
    assert!(prior.as_legacy_v2().is_none());
    assert!(matches!(
        RecoveryLocator::verify(&current, &public, &raw, &sig),
        Err(Error::Conflict)
    ));
    raw[24..56].copy_from_slice(&current.digest());
    assert!(matches!(
        RecoveryLocator::verify(&current, &public, &raw, &sig),
        Err(Error::Unauthorized)
    ));
    let now = RecoveryLocator::verify(&current, &public, &raw, &sign(LOCATOR_DOMAIN, &raw))
        .unwrap()
        .unwrap();
    assert!(now.same_carrier(prior));
    raw[60..64].copy_from_slice(&(HOME + 1).to_le_bytes());
    let moved = RecoveryLocator::verify(&current, &public, &raw, &sign(LOCATOR_DOMAIN, &raw))
        .unwrap()
        .unwrap();
    assert!(!moved.same_carrier(prior));

    // Legacy magic/domain selects the read-only v2 locator, never v3.
    let legacy_raw = locator_raw(&previous, &LEGACY_LOCATOR_MAGIC, &locator());
    let legacy_sig = sign(LEGACY_LOCATOR_DOMAIN, &legacy_raw);
    assert!(matches!(
        RecoveryLocatorV3::verify(&previous, &public, &legacy_raw, &legacy_sig),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        LegacyRecoveryLocatorV2::verify(
            &previous,
            &public,
            &legacy_raw,
            &sign(LOCATOR_DOMAIN, &legacy_raw)
        ),
        Err(Error::Unauthorized)
    ));
    let legacy = RecoveryLocator::verify(&previous, &public, &legacy_raw, &legacy_sig)
        .unwrap()
        .unwrap();
    assert_eq!(legacy.version(), 2);
    assert_eq!(legacy.physical_blocks(), HOME..HOME + 2);
    assert!(legacy.as_v3().is_none());
    assert!(matches!(legacy.writable_v3(), Err(Error::Conflict)));
}

#[test]
fn v3_locator_rejects_bad_magic_length_signature_and_geometry() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let public = key.verifying_key().to_bytes();
    let (wire, bindings) = signed_config(&key, 1);
    let mut scratch = [0; 1024];
    let config =
        VerifiedOfflineConfig::verify(&wire, &public, bindings, &mut scratch, |_, _, _| Ok(()))
            .unwrap();
    let base = locator_raw(&config, &LOCATOR_MAGIC, &locator());
    let sign = |raw: &[u8]| key.sign(&[LOCATOR_DOMAIN, raw].concat()).to_bytes();
    let sig = sign(&base);
    assert!(matches!(
        RecoveryLocator::verify(&config, &public, &base, &sig),
        Ok(Some(RecoveryLocator::V3(_)))
    ));
    assert!(matches!(
        RecoveryLocator::verify(&config, &public, &[], &[]),
        Ok(None)
    ));
    assert!(matches!(
        RecoveryLocator::verify(&config, &public, &base[..LOCATOR_BYTES - 1], &sig),
        Err(Error::Invalid)
    ));
    let mut raw = base;
    raw[..8].copy_from_slice(b"CYXRPF09");
    assert!(matches!(
        RecoveryLocatorV3::verify(&config, &public, &raw, &sign(&raw)),
        Err(Error::Invalid)
    ));
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    assert!(matches!(
        RecoveryLocator::verify(&config, &public, &base, &bad_sig),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        RecoveryLocator::verify(&config, &public, &base, &sig[..63]),
        Err(Error::Invalid)
    ));
    let check = |raw: &[u8]| RecoveryLocator::verify(&config, &public, raw, &sign(raw));
    for mutate in [
        (56usize, 60usize, 0u64),
        (56, 60, u64::from(BUSINESS_INODES)),
        (60, 64, u64::from(CANONICAL_BUSINESS_START - 1)),
        (60, 64, u64::from(BLOCK_COUNT - 3)),
        (64, 72, 0),
    ] {
        let mut raw = base;
        raw[mutate.0..mutate.1].copy_from_slice(&mutate.2.to_le_bytes()[..mutate.1 - mutate.0]);
        assert!(matches!(check(&raw), Err(Error::Conflict)));
    }
    // Config binding mismatches are conflicts even with a fresh signature.
    let mut raw = base;
    raw[8] ^= 1;
    assert!(matches!(check(&raw), Err(Error::Conflict)));
    let mut raw = base;
    raw[24] ^= 1;
    assert!(matches!(check(&raw), Err(Error::Conflict)));
    // An old v2 magic is never accepted by the v3 verifier, even with a v3
    // signature; the versioned dispatcher would select LegacyV2 instead.
    let mut old_magic = base;
    old_magic[..8].copy_from_slice(&LEGACY_LOCATOR_MAGIC[..]);
    assert!(matches!(check(&old_magic), Err(Error::Unauthorized)));
    assert!(matches!(
        RecoveryLocatorV3::verify(&config, &public, &old_magic, &sign(&old_magic)),
        Err(Error::Invalid)
    ));
}

fn inode_bytes(inode_generation: u64, first_block: u32, blocks: u32) -> [u8; INODE_BYTES] {
    let mut raw = [0u8; INODE_BYTES];
    raw[0..4].copy_from_slice(&0x4359_494eu32.to_le_bytes());
    raw[4..6].copy_from_slice(&1u16.to_le_bytes());
    raw[8..16].copy_from_slice(&inode_generation.to_le_bytes());
    raw[16..24].copy_from_slice(&(u64::from(blocks) * BLOCK as u64).to_le_bytes());
    raw[32..34].copy_from_slice(&1u16.to_le_bytes());
    raw[36..40].copy_from_slice(&1u32.to_le_bytes());
    raw[40..48].copy_from_slice(&1u64.to_le_bytes());
    raw[52..56].copy_from_slice(&first_block.to_le_bytes());
    raw[56..60].copy_from_slice(&blocks.to_le_bytes());
    let crc = crc32c_zeroed(&raw, 252).unwrap();
    raw[252..256].copy_from_slice(&crc.to_le_bytes());
    raw
}

fn acl_bytes(inode: u32, inode_generation: u64) -> [u8; ACL_BYTES] {
    let mut raw = [0u8; ACL_BYTES];
    raw[0..4].copy_from_slice(&inode.to_le_bytes());
    raw[4..8].copy_from_slice(&1u32.to_le_bytes());
    raw[8..16].copy_from_slice(&inode_generation.to_le_bytes());
    raw[48..52].copy_from_slice(&1u32.to_le_bytes());
    let crc = crc32c_zeroed(&raw, 60).unwrap();
    raw[60..64].copy_from_slice(&crc.to_le_bytes());
    raw
}

#[test]
fn v3_locator_file_metadata_requires_the_four_block_extent_and_legacy_keeps_two() {
    let v3_inode = inode_bytes(1, HOME, 4);
    let acl = acl_bytes(1, 1);
    let mut v3 = locator();
    v3.metadata_digest = hash(&[&v3_inode, &acl]);
    v3.verify_file_metadata(&v3_inode, &acl).unwrap();

    let old_inode = inode_bytes(1, HOME, 2);
    let old_digest = hash(&[&old_inode, &acl]);
    let two_block_v3 = RecoveryLocatorV3 {
        metadata_digest: old_digest,
        ..v3
    };
    assert!(two_block_v3.verify_file_metadata(&old_inode, &acl).is_err());
    let legacy = LegacyRecoveryLocatorV2 {
        fs_uuid: v3.fs_uuid,
        config_digest: v3.config_digest,
        inode: v3.inode,
        first_block: v3.first_block,
        inode_generation: v3.inode_generation,
        metadata_digest: old_digest,
        carrier: v3.carrier,
    };
    legacy.verify_file_metadata(&old_inode, &acl).unwrap();
    assert!(legacy.verify_file_metadata(&v3_inode, &acl).is_err());
}

fn cpu_proof(
    boot: u64,
    cpu: u32,
    cpu_generation: u64,
    event_id: u64,
    object_id: u64,
    object_generation: u64,
) -> RecoveryProofV2 {
    let mut acc = RecoveryAccumulator::new(boot, cpu, cpu_generation).unwrap();
    acc.record(&DegradedEvent {
        kind: DegradedEventKind::OtherCritical,
        event_id,
        event_digest: hash(&[
            b"cpu-proof",
            &boot.to_le_bytes(),
            &cpu.to_le_bytes(),
            &event_id.to_le_bytes(),
        ]),
        object_id,
        object_generation,
        failure_code: 0x24,
    })
    .unwrap();
    *acc.proof()
}

#[test]
fn v3_accepts_eight_cpu_slots_and_rejects_out_of_range_or_foreign_identity() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    for cpu in 0..ACCUMULATOR_COUNT as u32 {
        let object_id = capacity_writer_object_id(cpu).unwrap();
        let generation = if cpu == 0 { 1 } else { 2 };
        store
            .append(
                cpu_proof(1, cpu, generation, 1, object_id, 1),
                &mut disk,
                &mut work,
            )
            .unwrap();
    }
    assert_eq!(store.inventory(), (ACCUMULATOR_COUNT as u64, 0));
    assert_eq!(store.page.writers[0].boot, 1);
    assert_eq!(store.page.writers[7].boot, 1);
    // CPU4..7 are capacity-only writers and must not reuse the CPU0 record's
    // 0x104 identity. Their interim storage IDs are unique 0x105..0x108.
    let ids: [u64; ACCUMULATOR_COUNT] =
        core::array::from_fn(|cpu| capacity_writer_object_id(cpu as u32).unwrap());
    assert_eq!(
        ids,
        [
            BUSINESS_THREAD_ID_BASE + 4,
            BUSINESS_THREAD_ID_BASE + 1,
            BUSINESS_THREAD_ID_BASE + 2,
            BUSINESS_THREAD_ID_BASE + 3,
            BUSINESS_THREAD_ID_BASE + 5,
            BUSINESS_THREAD_ID_BASE + 6,
            BUSINESS_THREAD_ID_BASE + 7,
            BUSINESS_THREAD_ID_BASE + 8,
        ]
    );

    // CPU index 8 is rejected, never truncated/modulo or substituted by CPU0.
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    assert_eq!(
        store.append(
            cpu_proof(1, 8, 2, 1, BUSINESS_THREAD_ID_BASE + 8, 1),
            &mut disk,
            &mut work
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        store.append(
            cpu_proof(1, 0, 1, 1, BUSINESS_THREAD_ID_BASE + 1, 1),
            &mut disk,
            &mut work
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        store.append(
            cpu_proof(1, 4, 2, 1, BUSINESS_THREAD_ID_BASE + 4, 1),
            &mut disk,
            &mut work,
        ),
        Err(Error::Conflict),
        "CPU4 must not alias the CPU0 GENERAL record TID 0x104",
    );
    assert_eq!(
        store.append(
            cpu_proof(1, 2, 1, 1, BUSINESS_THREAD_ID_BASE + 2, 1),
            &mut disk,
            &mut work
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        store.append(
            cpu_proof(1, 2, 2, 1, BUSINESS_THREAD_ID_BASE + 3, 1),
            &mut disk,
            &mut work
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        store.append(
            cpu_proof(1, 2, 2, 1, BUSINESS_THREAD_ID_BASE + 2, 0),
            &mut disk,
            &mut work
        ),
        Err(Error::Conflict)
    );
    assert_eq!(store.inventory(), (0, 0));
}

#[test]
fn cpu0_general_tid_is_a_worker_only_for_cpu0_and_legacy_roles_still_work() {
    assert!(
        ROLES
            .iter()
            .all(|role| u64::from(role.id()) != BUSINESS_THREAD_ID_BASE + 4)
    );
    for object_id in [BUSINESS_THREAD_ID_BASE + 4, u64::from(ROLES[0].id())] {
        let (mut disk, mut work) = (Disk::new(), Workspace::new());
        let mut store = bound(&mut disk, &mut work, 1, READER);
        store
            .append(cpu_proof(1, 0, 1, 1, object_id, 1), &mut disk, &mut work)
            .unwrap();
        assert_eq!(store.inventory(), (1, 0));
    }
    // 0x104 with the wrong object generation is not a proof identity.
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    assert_eq!(
        store.append(
            cpu_proof(1, 0, 1, 1, BUSINESS_THREAD_ID_BASE + 4, 0),
            &mut disk,
            &mut work
        ),
        Err(Error::Conflict)
    );
}

#[test]
fn v3_geometry_uses_two_alternating_eight_kib_pages_inside_the_four_block_carrier() {
    assert_eq!(ACCUMULATOR_COUNT, 8);
    assert_eq!(PAGE_BYTES, 8192);
    assert_eq!(CARRIER_BYTES, 16384);
    assert_eq!(AUDIT_SLOT_BYTES, 8192);
    assert_eq!(POOL_BYTES, 10240);
    assert_eq!(PAGE_MAGIC, *b"CYXRPR03");
    assert_eq!(SPILL_PAGE_MAGIC, *b"CYXRPR04");
    assert_eq!(LOCATOR_MAGIC, *b"CYXRPF03");
    assert_eq!(PAGE_DOMAIN, b"CYX/RECOVERY-PROOF-PAGE/v3");
    assert_eq!(CARRIER_DOMAIN, b"CYX/RECOVERY-CARRIER/v3");
    assert_eq!(LOCATOR_DOMAIN, b"CYX/RECOVERY-STORE/v3");

    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut store = bound(&mut disk, &mut work, 1, READER);
    let mut acc = RecoveryAccumulator::new(1, 0, 1).unwrap();
    disk.clear_trace();
    store
        .append(record(&mut acc, 1), &mut disk, &mut work)
        .unwrap();
    assert_eq!(
        disk.trace[..5],
        [
            Some(Io::Write(HOME)),
            Some(Io::Write(HOME + 1)),
            Some(Io::Flush),
            Some(Io::Read(HOME)),
            Some(Io::Read(HOME + 1))
        ]
    );
    let low = page_at(&disk.durable, HOME, 0);
    assert_eq!(&low[..8], &PAGE_MAGIC[..]);
    assert_eq!(&low[8..40], &locator().carrier);
    assert_eq!(
        &hash(&[PAGE_DOMAIN, &low[..PAGE_SEAL]])[..],
        &low[PAGE_SEAL..]
    );
    assert!(Page::decode(&low, locator().carrier, 0, 1).is_ok());
    assert!(page_at(&disk.durable, HOME, 1).iter().all(|&b| b == 0));

    disk.clear_trace();
    store
        .append(record(&mut acc, 2), &mut disk, &mut work)
        .unwrap();
    assert_eq!(
        disk.trace[..5],
        [
            Some(Io::Write(HOME + 2)),
            Some(Io::Write(HOME + 3)),
            Some(Io::Flush),
            Some(Io::Read(HOME + 2)),
            Some(Io::Read(HOME + 3))
        ]
    );
    let high = page_at(&disk.durable, HOME, 1);
    assert_eq!(&high[..8], &PAGE_MAGIC[..]);
    assert_eq!(
        &hash(&[PAGE_DOMAIN, &high[..PAGE_SEAL]])[..],
        &high[PAGE_SEAL..]
    );
    assert!(Page::decode(&high, locator().carrier, 1, 1).is_ok());
    assert_eq!(locator().physical_blocks(), HOME..HOME + 4);
}

const LEGACY_CARRIER: Hash = [10; 32];
const TARGET_CARRIER: Hash = [12; 32];

fn legacy_locator() -> LegacyRecoveryLocatorV2 {
    LegacyRecoveryLocatorV2 {
        fs_uuid: [5; 16],
        config_digest: [6; 32],
        inode: 1,
        first_block: HOME,
        inode_generation: 1,
        metadata_digest: [7; 32],
        carrier: LEGACY_CARRIER,
    }
}

fn migration_target_locator() -> RecoveryLocatorV3 {
    RecoveryLocatorV3 {
        fs_uuid: [5; 16],
        config_digest: [6; 32],
        inode: 3,
        first_block: HOME + 4,
        inode_generation: 1,
        metadata_digest: [7; 32],
        carrier: TARGET_CARRIER,
    }
}

fn legacy_commit(disk: &mut Disk, page: &mut LegacyPage, proof: RecoveryProofV2) {
    let boot = if page.generation == 0 {
        proof.boot_epoch
    } else {
        page.boot
    };
    assert_eq!(proof.boot_epoch, boot);
    assert!(page.count < RECORDS);
    let mut next = *page;
    next.generation = page.generation.checked_add(1).unwrap();
    next.prior_digest = page.seal;
    next.boot = boot;
    advance_writer_legacy(&proof, boot, &mut next.writers).unwrap();
    next.proofs[page.count] = Some(proof);
    next.count = page.count + 1;
    let mut raw = [0u8; BLOCK];
    next.encode(LEGACY_CARRIER, &mut raw);
    let block = (HOME - HOME) as usize + next.home_offset() as usize;
    disk.pending[block] = raw;
    disk.durable[block] = raw;
    *page = next;
}

fn legacy_fixture(disk: &mut Disk) -> LegacyPage {
    let mut page = LegacyPage::EMPTY;
    let mut cpu0 = RecoveryAccumulator::new(1, 0, 1).unwrap();
    legacy_commit(disk, &mut page, record(&mut cpu0, 1));
    for cpu in 1..LEGACY_ACCUMULATOR_COUNT as u32 {
        legacy_commit(
            disk,
            &mut page,
            cpu_proof(1, cpu, 2, 1, BUSINESS_THREAD_ID_BASE + u64::from(cpu), 1),
        );
    }
    page
}

#[test]
fn legacy_v2_reader_verifies_old_pages_and_never_reinterprets_them_as_v3() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let built = legacy_fixture(&mut disk);
    let legacy =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    assert_eq!(legacy.inventory(), (4, 0));
    assert_eq!(legacy.accumulator_capacity(), 4);
    assert_eq!(legacy.pending_proofs().count(), 4);
    assert_eq!(legacy.deferred_proofs().count(), 0);
    assert!(legacy.saturated_proof().is_none());
    assert!(!legacy.audit_status().reader_available);
    assert_eq!(legacy.page.proofs, built.proofs);
    assert_eq!(legacy.page.writers, built.writers);

    // Old page bytes do not decode as a v3 page, even with the old carrier
    // hash; opening the old carrier as the default v3 store is a conflict.
    let mut eight_kib = [0u8; PAGE_BYTES];
    eight_kib[..BLOCK].copy_from_slice(&disk.durable[1]);
    assert!(matches!(
        Page::decode(&eight_kib, legacy_locator().carrier, 1, 1),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        RecoveryProofStoreV3::open_pages(locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
    // The legacy locator has no write authority in the versioned API.
    assert!(
        RecoveryLocator::LegacyV2(legacy_locator())
            .writable_v3()
            .is_err()
    );
}

#[test]
fn legacy_v2_torn_page_is_rejected_by_the_read_only_decoder() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    legacy_fixture(&mut disk);
    disk.durable[1][100] ^= 1;
    disk.pending[1][100] ^= 1;
    assert!(matches!(
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
}

#[test]
fn migration_seals_the_v3_pair_copies_only_existing_slots_and_switches_once() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    legacy_fixture(&mut disk);
    let old_low = disk.durable[0];
    let old_high = disk.durable[1];
    let legacy =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    let expected_writers = legacy.page.writers;
    let expected_proofs = legacy.page.proofs;
    disk.clear_trace();
    let target = migration_target_locator();
    let migration =
        RecoveryProofStoreV3::migrate_validated_legacy(&legacy, target, &mut disk, &mut work)
            .unwrap();
    assert_eq!(migration.locator.physical_blocks(), HOME + 4..HOME + 8);
    assert_eq!(migration.legacy_cpu_mask, LEGACY_CPU_MASK);
    assert_eq!(migration.unknown_cpu_mask, UNKNOWN_CPU_MASK);
    assert_eq!(migration.legacy_cpu_mask | migration.unknown_cpu_mask, 0xff);
    assert_eq!(migration.store.inventory(), (4, 0));
    assert_eq!(migration.store.page.generation, 4);
    assert_eq!(migration.store.page.proofs, expected_proofs);
    assert_eq!(migration.store.page.writers[..4], expected_writers[..]);
    assert_eq!(
        migration.store.page.writers[4..],
        [Writer::EMPTY; ACCUMULATOR_COUNT - LEGACY_ACCUMULATOR_COUNT]
    );
    assert!(
        migration
            .store
            .page
            .proofs
            .iter()
            .flatten()
            .all(|proof| proof.cpu_id < LEGACY_ACCUMULATOR_COUNT as u32)
    );
    // Every write went to the 4-block target; the old 2-block carrier is
    // byte-for-byte unchanged and still readable.
    assert_eq!(disk.durable[0], old_low);
    assert_eq!(disk.durable[1], old_high);
    for operation in disk.trace.iter().flatten() {
        if let Io::Write(block) = operation {
            assert!((HOME + 4..HOME + 8).contains(block));
        }
    }
    let after_legacy =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    assert_eq!(after_legacy.inventory(), (4, 0));
    assert_eq!(after_legacy.page.proofs, expected_proofs);
    for slot in 0..2u32 {
        let raw = page_at(&disk.durable, HOME + 4, slot);
        assert_eq!(&raw[..8], &PAGE_MAGIC[..]);
        assert_eq!(
            &hash(&[PAGE_DOMAIN, &raw[..PAGE_SEAL]])[..],
            &raw[PAGE_SEAL..]
        );
        assert!(Page::decode(&raw, target.carrier, slot as u64, 1).is_ok());
    }

    // The returned store is the single writer. CPU4..7 were absent in the
    // legacy history and may accept a fresh post-migration segment only.
    let mut store = migration.into_store();
    store.boot = 2;
    store.writer_generation = 1;
    store.reader = Some(READER);
    store
        .append(
            cpu_proof(2, 4, 2, 1, capacity_writer_object_id(4).unwrap(), 2),
            &mut disk,
            &mut work,
        )
        .unwrap();
    assert_eq!(store.inventory(), (5, 0));
    assert_eq!(store.page.proofs[4].unwrap().cpu_id, 4);
    let old_again =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    assert_eq!(old_again.inventory(), (4, 0));
}

#[test]
fn migration_failure_leaves_legacy_untouched_and_target_not_active() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    legacy_fixture(&mut disk);
    let old_low = disk.durable[0];
    let old_high = disk.durable[1];
    let legacy =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    let target = migration_target_locator();
    disk.fail = Some(Io::Write(HOME + 5));
    assert!(
        RecoveryProofStoreV3::migrate_validated_legacy(&legacy, target, &mut disk, &mut work)
            .is_err()
    );
    disk.fail = None;
    assert_eq!(disk.durable[0], old_low);
    assert_eq!(disk.durable[1], old_high);
    disk.crash();
    let immutable =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    assert_eq!(immutable.inventory(), (4, 0));
    // No migrated state is reachable at the target after the failed write:
    // the carrier is either rejected or still the empty v3 state.
    if let Ok(unfinished) = RecoveryProofStoreV3::open_pages(target, 1, &mut disk, &mut work) {
        assert_eq!(unfinished.inventory(), (0, 0));
    }
    assert!(
        RecoveryProofStoreV3::migrate_validated_legacy(
            &immutable,
            RecoveryLocatorV3 {
                first_block: HOME,
                ..target
            },
            &mut disk,
            &mut work
        )
        .is_err()
    );
    let retry =
        RecoveryProofStoreV3::migrate_validated_legacy(&immutable, target, &mut disk, &mut work)
            .unwrap();
    assert_eq!(retry.store.inventory(), (4, 0));
    // A second migration cannot overwrite the now-active v3 carrier.
    assert!(matches!(
        RecoveryProofStoreV3::migrate_validated_legacy(&immutable, target, &mut disk, &mut work),
        Err(Error::Conflict)
    ));
}

#[test]
fn migration_of_an_empty_legacy_carrier_leaves_cpu4_to_7_absent() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let legacy =
        LegacyRecoveryProofStoreV2::open_pages(legacy_locator(), 1, &mut disk, &mut work).unwrap();
    assert_eq!(legacy.inventory(), (0, 0));
    let migration = RecoveryProofStoreV3::migrate_validated_legacy(
        &legacy,
        migration_target_locator(),
        &mut disk,
        &mut work,
    )
    .unwrap();
    assert_eq!(migration.store.inventory(), (0, 0));
    assert!(
        migration
            .store
            .page
            .writers
            .iter()
            .all(|writer| *writer == Writer::EMPTY)
    );
    assert_eq!(migration.legacy_cpu_mask, LEGACY_CPU_MASK);
    assert_eq!(migration.unknown_cpu_mask, UNKNOWN_CPU_MASK);
    assert!(
        disk.durable[4..8]
            .iter()
            .all(|block| block.iter().all(|&byte| byte == 0))
    );
}

#[test]
fn v3_spill_retains_two_generations_for_each_of_eight_cpu_slots() {
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let (mut owner, mut acc0) = full_store(&mut disk, &mut work);
    assert_eq!(
        owner.persist_proof(record(&mut acc0, 9), &mut disk, &mut work),
        Ok(ProofPersistence::Deferred)
    );
    for cpu in 1..ACCUMULATOR_COUNT as u32 {
        assert_eq!(
            owner.persist_proof(
                cpu_proof(1, cpu, 2, 1, capacity_writer_object_id(cpu).unwrap(), 1),
                &mut disk,
                &mut work
            ),
            Ok(ProofPersistence::Deferred)
        );
    }
    assert_eq!(owner.audit_status().deferred, ACCUMULATOR_COUNT as u64);

    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 2, READER);
    for cpu in 0..ACCUMULATOR_COUNT as u32 {
        let object = capacity_writer_object_id(cpu).unwrap();
        assert_eq!(
            owner.persist_proof(
                cpu_proof(2, cpu, if cpu == 0 { 1 } else { 2 }, 1, object, 2),
                &mut disk,
                &mut work
            ),
            Ok(ProofPersistence::Deferred)
        );
    }
    assert_eq!(owner.audit_status().deferred, 2 * ACCUMULATOR_COUNT as u64);
    assert_eq!(owner.audit_status().saturated, 0);

    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 3, READER);
    for cpu in 0..ACCUMULATOR_COUNT as u32 {
        let object = capacity_writer_object_id(cpu).unwrap();
        assert_eq!(
            owner.persist_proof(
                cpu_proof(3, cpu, if cpu == 0 { 1 } else { 2 }, 1, object, 3),
                &mut disk,
                &mut work
            ),
            Ok(ProofPersistence::Saturated)
        );
    }
    let status = owner.audit_status();
    assert_eq!(status.deferred, 2 * ACCUMULATOR_COUNT as u64);
    assert_eq!(status.saturated, ACCUMULATOR_COUNT as u64);
    assert_eq!(status.saturated_cpu_mask, (1u32 << ACCUMULATOR_COUNT) - 1);
    assert_eq!(status.first_saturated_boot, 3);
    assert_eq!(status.last_saturated_boot, 3);
    disk.crash();
    let owner = bound(&mut disk, &mut work, 4, READER);
    let status = owner.audit_status();
    assert_eq!(status.deferred, 2 * ACCUMULATOR_COUNT as u64);
    assert_eq!(status.saturated, ACCUMULATOR_COUNT as u64);
    assert_eq!(status.saturated_cpu_mask, (1u32 << ACCUMULATOR_COUNT) - 1);
}

#[test]
fn v3_high_slot_requires_stop_matching_watermark_and_confirmed_reopen() {
    use crate::security::recovery_proof_v3::pending_writer;
    let mut saved = [0; ACCUMULATOR_COUNT];
    let mut events = [0; ACCUMULATOR_COUNT];
    events[7] = 1;
    assert_eq!(pending_writer(0, 0, 0, &saved, |i| events[i]), None);
    assert_eq!(pending_writer(8, 0, 0, &saved, |i| events[i]), None);
    assert_eq!(pending_writer(0, 0x80, 0, &saved, |i| events[i]), Some(7));
    events[0] = 1;
    assert_eq!(pending_writer(0, 0x80, 1, &saved, |i| events[i]), Some(7));
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    let mut owner = bound(&mut disk, &mut work, 1, READER);
    let proof = cpu_proof(1, 7, 1, 1, capacity_writer_object_id(7).unwrap(), 1);
    let mut acc = RecoveryAccumulator::from_decoded(proof);
    assert_eq!(
        acc.takeover_stopped_writer(1, 7, 1, 0),
        Err(Error::Conflict)
    );
    assert_eq!(acc.takeover_stopped_writer(1, 7, 2, 1), Err(Error::Stale));
    acc.takeover_stopped_writer(1, 7, 1, events[7]).unwrap();
    owner
        .persist_proof(*acc.proof(), &mut disk, &mut work)
        .unwrap();
    saved[7] = acc.proof().total_count;
    assert_eq!(pending_writer(0, 0x80, 1, &saved, |i| events[i]), Some(0));
    saved[0] = 1;
    assert_eq!(pending_writer(0, 0x80, 1, &saved, |i| events[i]), None);
    let original = owner.read(READER, 0).unwrap();
    disk.crash();
    let reader = Identity {
        generation: 5,
        ..READER
    };
    let mut next = bound(&mut disk, &mut work, 2, reader);
    assert!(next.read(READER, 0).is_err());
    assert_eq!(next.read(reader, 0).unwrap(), original);
    assert_eq!(ack_next(&mut next, reader, &mut disk, &mut work), 1);
    disk.crash();
    assert_eq!(bound(&mut disk, &mut work, 3, reader).inventory(), (0, 1));
}

/// Feed the independent page reader with actual post-FLUSH carrier bytes.
/// The optional capture is confined to a fresh host-test fixture file.
#[test]
fn v3_durable_transitions_for_independent_replay() {
    extern crate std;
    use std::io::Write;

    let mut capture = std::env::var_os("CYX_G1_V3_TEST_CAPTURE")
        .map(|path| std::fs::File::create_new(path).unwrap());
    let mut snapshot = |disk: &Disk| {
        if let Some(out) = capture.as_mut() {
            for block in &disk.durable[..CARRIER_BYTES / BLOCK] {
                out.write_all(block).unwrap();
            }
        }
    };
    let (mut disk, mut work) = (Disk::new(), Workspace::new());
    for boot in 1..=4 {
        disk.crash();
        let mut owner = bound(&mut disk, &mut work, boot, READER);
        for cpu in 0..ACCUMULATOR_COUNT as u32 {
            disk.clear_trace();
            let proof = cpu_proof(
                boot,
                cpu,
                1 + u64::from(cpu != 0),
                1,
                capacity_writer_object_id(cpu).unwrap(),
                boot,
            );
            let result = owner.persist_proof(proof, &mut disk, &mut work).unwrap();
            let expected = match boot {
                1 => ProofPersistence::Queued {
                    sequence: u64::from(cpu) + 1,
                },
                2 | 3 => ProofPersistence::Deferred,
                _ => ProofPersistence::Saturated,
            };
            assert_eq!(result, expected);
            snapshot(&disk);
        }
    }
    disk.crash();
    let mut owner = bound(&mut disk, &mut work, 5, READER);
    for seq in 1..=24 {
        disk.clear_trace();
        assert_eq!(ack_next(&mut owner, READER, &mut disk, &mut work), seq);
        snapshot(&disk);
        if seq <= 16 {
            assert_eq!(owner.promote(&mut disk, &mut work), Ok(Some(seq + 8)));
            snapshot(&disk);
        }
    }
    disk.crash();
    let final_state = bound(&mut disk, &mut work, 6, READER);
    assert_eq!(final_state.inventory(), (0, 24));
    assert_eq!(final_state.audit_status().saturated_cpu_mask, 0xff);
}
