//! Native restore of a retained business root with exact predecessor custody.
//!
//! This path preserves active inode identities, size, ACLs and the entire
//! allocation set. A root needing namespace/ACL or allocation changes requires
//! a different proven projection and is refused before admission.

use super::{
    Error,
    boot_epoch_v1::BootEpochStoreV1,
    epoch_redo_v0199::EpochBlockIo,
    file_index_v0199::SecurityStateStoreV2,
    file_media_unified_v1::{
        SLOT_MIRROR_BLOCKS, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START, STAGING_SLOT_BYTES,
        SUPER_BYTES,
        catalog_candidate::CatalogEntry,
        protection_candidate::{ProtectionRecord, RestorePhase},
        request_store::{
            RequestRecord, RequestState, RequestStoreHeader, record_location, record_partition,
        },
        slot_candidate::SlotDescriptor,
    },
    file_media_v0199::{INODE_START, SuperblockV1, crc32c_zeroed},
    file_mount_v1::{MountEvidence, MountedSnapshots},
    file_structure_v1::{Extent, INODE_BYTES, Inode, SystemKind},
    recovery_v1::{RedoImage, RedoTransaction, RedoWriter},
    snapshot_service_v4::{
        CallBinding, Operation, RECOVERY_SLOT, RestoreMode, SnapshotGrant, SnapshotKey,
        SnapshotRequest,
    },
};
use sha2::{Digest, Sha256};

type Page = [u8; SUPER_BYTES];
pub(crate) const INODE_PAGES: usize = SLOT_MIRROR_BLOCKS as usize;
pub(crate) const WITNESS_PREFIX: usize = 3;
pub(crate) const TERMINAL_PREFIX: usize = 2;
pub(crate) const WITNESS_IMAGES: usize = WITNESS_PREFIX + INODE_PAGES;
pub(crate) const ADMISSION_IMAGES: usize = 3;
pub(crate) const TERMINAL_IMAGES: usize = TERMINAL_PREFIX + INODE_PAGES;

/// The signed boot grant retains the immutable intent. Only the outer
/// acquisition boundary and an explicit pre-append FILE fence may defer it.
/// Once the writer has entered the operation, even Busy can be post-effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupRestore {
    Inactive,
    Pending,
    Held(Error),
}

impl StartupRestore {
    pub fn advance<T>(
        &mut self,
        acquire: impl FnOnce() -> Result<Result<Option<T>, Error>, Error>,
    ) -> Result<Option<T>, Error> {
        if *self != Self::Pending {
            return Err(Error::Stale);
        }
        match acquire() {
            Err(Error::Busy) | Ok(Ok(None)) => Ok(None),
            Ok(Ok(Some(receipt))) => {
                *self = Self::Inactive;
                Ok(Some(receipt))
            }
            Err(error) | Ok(Err(error)) => {
                *self = Self::Held(error);
                Err(error)
            }
        }
    }
}

/// Only committed, single-role successors may separate the verified boot
/// pair from the RESTORE witness. Both the live owner and cold observer
/// derive this count from the actual state transitions, never from an LSN.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestartPrefix(u32);

impl RestartPrefix {
    pub fn after_restart(
        self,
        previous: SecurityStateStoreV2,
        next: SecurityStateStoreV2,
    ) -> Result<Self, Error> {
        use crate::control_plane::role_manifest_v0199::ROLE_COUNT;
        let mut expected = previous;
        expected.state_generation = previous
            .state_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let slot = (0..ROLE_COUNT)
            .find(|&i| previous.service_generations[i] != next.service_generations[i])
            .ok_or(Error::Conflict)?;
        expected.service_generations[slot] = previous.service_generations[slot]
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        if next != expected {
            return Err(Error::Conflict);
        }
        Ok(Self(self.0.checked_add(1).ok_or(Error::Exhausted)?))
    }

    pub(crate) fn witness_origin(self, sb: SuperblockV1) -> Result<(u64, u64), Error> {
        let restarts = u64::from(self.0);
        let begin = sb
            .checkpoint_lsn
            .checked_add(5 + 3 * restarts)
            .ok_or(Error::Exhausted)?;
        let txid = sb
            .generation
            .checked_add(1 + restarts)
            .ok_or(Error::Exhausted)?;
        Ok((begin, txid))
    }
}

/// One bounded staging slot. Once the prior pages are witnessed, their
/// storage is reused for the replacement pages.
pub struct RestoreWorkspace {
    metadata: [Page; WITNESS_PREFIX],
    inodes: [Page; INODE_PAGES],
}

impl RestoreWorkspace {
    pub const fn new() -> Self {
        Self {
            metadata: [[0; SUPER_BYTES]; WITNESS_PREFIX],
            inodes: [[0; SUPER_BYTES]; INODE_PAGES],
        }
    }
}

const _: () = assert!(core::mem::size_of::<RestoreWorkspace>() == STAGING_SLOT_BYTES);

/// A busy pre-admission file fence returns `Ok(None)` before any journal
/// append. Errors, including an uncertain commit, are returned unchanged.
pub fn restore<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    binding: CallBinding,
    grant: SnapshotGrant,
    request: &SnapshotRequest<'_>,
    expected_protection: u64,
    protected_inode: Option<u32>,
    work: &mut RestoreWorkspace,
    history_owns: impl FnMut(u32) -> Result<bool, Error>,
    before_admission: impl FnOnce() -> Result<(), Error>,
) -> Result<Option<RequestRecord>, Error> {
    restore_after_restarts(
        writer,
        mount,
        binding,
        grant,
        request,
        expected_protection,
        protected_inode,
        work,
        history_owns,
        before_admission,
        RestartPrefix::default(),
    )
}

/// The native owner supplies only the verified service restart prefix of
/// the active checkpoint. The original boot-only entry remains strict.
pub fn restore_after_restarts<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    binding: CallBinding,
    grant: SnapshotGrant,
    request: &SnapshotRequest<'_>,
    expected_protection: u64,
    protected_inode: Option<u32>,
    work: &mut RestoreWorkspace,
    history_owns: impl FnMut(u32) -> Result<bool, Error>,
    before_admission: impl FnOnce() -> Result<(), Error>,
    prefix: RestartPrefix,
) -> Result<Option<RequestRecord>, Error> {
    let Operation::Restore { snapshot, mode } = request.operation else {
        return Err(Error::Invalid);
    };
    request.verify_grant(binding, grant, &[])?;
    let key = request
        .durable_key
        .filter(|key| key.client_slot == RECOVERY_SLOT)
        .ok_or(Error::Unauthorized)?;
    let boot_home = mount
        .baseline_system()
        .and_then(|objects| {
            objects
                .iter()
                .find(|object| object.kind == SystemKind::BootEpoch)
        })
        .ok_or(Error::Unauthorized)?
        .first_block;
    let evidence = writer.evidence().ok_or(Error::Unknown)?;
    let sb = evidence.superblock;
    let (witness_begin, witness_txid) = prefix.witness_origin(sb)?;
    if prefix.0.checked_add(1) != Some(evidence.transactions)
        || evidence.incomplete_tail
        || evidence.last_commit_lsn.checked_add(1) != Some(witness_begin)
        || evidence.distinct_home_blocks != 2
        || mode != RestoreMode::DiscardVolatile
    {
        return Err(Error::Busy);
    }
    let [protection_page, header_page, row_page] = &mut work.metadata;
    let mut current = [0; SUPER_BYTES];
    let mut historic = [0; SUPER_BYTES];
    writer.read_committed(boot_home, protection_page)?;
    if BootEpochStoreV1::decode(protection_page)? != mount.boot
        || mount.boot.boot_epoch != binding.boot_epoch
        || binding.fs_uuid != sb.fs_uuid
    {
        return Err(Error::Stale);
    }
    mount.verify_restore_receipts(&mut writer.committed_view(), protection_page)?;
    let snapshots = mount.snapshot.as_mut().ok_or(Error::Unauthorized)?;
    snapshots.verify_current(protection_page, |home, out| {
        writer.read_committed(home, out)
    })?;
    let prior = snapshots.protection.ok_or(Error::Busy)?;
    let continuing = prior.restore_phase == RestorePhase::Prepared;
    if prior.writes_open
        || !prior.cleanup_frozen
        || prior.restore_phase == RestorePhase::RestoredFrozen
        || snapshots.writes_open()
        || prior.protection_generation != expected_protection
        || snapshots.requests.nonterminal != usize::from(continuing)
    {
        return Err(Error::Busy);
    }
    request.verify_new_mutation(prior.live_view_epoch, prior.protection_generation)?;
    let descriptor = restore_descriptor(
        &mut writer.committed_view(),
        snapshots,
        snapshot,
        &mut historic,
    )?;
    let mut projected = [None; INODE_PAGES];
    restore_projection(
        &mut writer.committed_view(),
        descriptor,
        &mut current,
        &mut historic,
        history_owns,
        |home, before, after| {
            if let Some(inode) = protected_inode {
                let offset = inode as usize * INODE_BYTES;
                let at = offset % SUPER_BYTES;
                if home == INODE_START + (offset / SUPER_BYTES) as u32
                    && before[at..at + INODE_BYTES] != after[at..at + INODE_BYTES]
                {
                    return Err(Error::Unauthorized);
                }
            }
            let index = (home - INODE_START) as usize;
            work.inodes[index] = *before;
            if before != after {
                projected[index] = Some(<[u8; 32]>::from(Sha256::digest(after)));
            }
            Ok(())
        },
    )?;
    writer.read_committed(SNAPSHOT_PROTECTION_BLOCK, protection_page)?;
    writer.read_committed(SNAPSHOT_REQUEST_START, header_page)?;
    let mut header = RequestStoreHeader::decode(header_page)?.ok_or(Error::Busy)?;
    if header.generation != snapshots.requests.generation || header.fs_uuid != binding.fs_uuid {
        return Err(Error::Stale);
    }
    let row_home = recovery_row_home()?;
    writer.read_committed(row_home, row_page)?;
    let pending = RequestRecord::pending(request)?;
    let row_range = restore_row(prior, pending, &header, row_page)?;
    let intermediate = if continuing { 0 } else { ADMISSION_IMAGES + 1 };
    let total = writer.prepare(WITNESS_IMAGES + TERMINAL_IMAGES + 1 + intermediate)?;
    writer.verify_append_extent(total)?;
    let witness = writer.prepare(WITNESS_IMAGES)?;
    if witness.txid != witness_txid || witness.begin_lsn != witness_begin {
        return Err(Error::Conflict);
    }
    let (admission, prepared) = if continuing {
        (None, prior)
    } else {
        let mark = &mut header.watermarks[RECOVERY_SLOT as usize];
        *mark = mark.next(key)?;
        header.generation = header.generation.checked_add(1).ok_or(Error::Exhausted)?;
        (
            Some(transaction_after(witness, ADMISSION_IMAGES)?),
            prepared_protection(prior, pending)?,
        )
    };
    let settlement = transaction_after(admission.unwrap_or(witness), TERMINAL_IMAGES)?;
    let terminal = restore_receipt(pending, settlement)?;
    let next = restored_protection(prepared, terminal)?;

    match before_admission() {
        Err(Error::Busy) => return Ok(None),
        result => result?,
    }
    let witness_images: [RedoImage<'_>; WITNESS_IMAGES] = core::array::from_fn(|index| {
        let (home, contents) = match index {
            0 => (SNAPSHOT_PROTECTION_BLOCK, &*protection_page),
            1 => (SNAPSHOT_REQUEST_START, &*header_page),
            2 => (row_home, &*row_page),
            _ => {
                let page = index - WITNESS_PREFIX;
                (INODE_START + page as u32, &work.inodes[page])
            }
        };
        RedoImage { home, contents }
    });
    writer.append(witness, &witness_images, |_| Ok(()))?;
    // The witness is durable but has no effect. Reuse its staging pages
    // only after rederiving all changed images before durable admission.
    let first = descriptor.identity.descriptor_block()? + 1;
    for (index, expected) in projected.into_iter().enumerate() {
        let Some(expected) = expected else {
            continue;
        };
        writer.read_committed(first + index as u32, &mut historic)?;
        project_inode_page(&work.inodes[index], &mut historic, |_| Ok(()))?;
        if <[u8; 32]>::from(Sha256::digest(historic)) != expected {
            return Err(Error::Conflict);
        }
        work.inodes[index] = historic;
    }
    if let Some(admission) = admission {
        header.encode(header_page)?;
        pending.encode(
            (&mut row_page[row_range.clone()])
                .try_into()
                .map_err(|_| Error::Conflict)?,
        )?;
        prepared.encode(protection_page)?;
        writer.append(
            admission,
            &[
                RedoImage {
                    home: SNAPSHOT_REQUEST_START,
                    contents: header_page,
                },
                RedoImage {
                    home: row_home,
                    contents: row_page,
                },
                RedoImage {
                    home: SNAPSHOT_PROTECTION_BLOCK,
                    contents: protection_page,
                },
            ],
            |_| Ok(()),
        )?;
        snapshots.record_prepared_restore(prepared, protection_page, header.generation);
    }
    terminal.encode(
        (&mut row_page[row_range])
            .try_into()
            .map_err(|_| Error::Conflict)?,
    )?;
    next.encode(protection_page)?;
    let terminal_images: [RedoImage<'_>; TERMINAL_IMAGES] = core::array::from_fn(|index| {
        let (home, contents) = match index {
            0 => (row_home, &*row_page),
            1 => (SNAPSHOT_PROTECTION_BLOCK, &*protection_page),
            _ => {
                let page = index - TERMINAL_PREFIX;
                (INODE_START + page as u32, &work.inodes[page])
            }
        };
        RedoImage { home, contents }
    });
    writer.append(settlement, &terminal_images, |_| Ok(()))?;
    snapshots.record_restored(next, protection_page, terminal);
    Ok(Some(terminal))
}

pub(crate) fn recovery_row_home() -> Result<u32, Error> {
    Ok(record_location(
        record_partition(RECOVERY_SLOT)
            .ok_or(Error::Conflict)?
            .start,
    )?
    .0)
}

/// A cold continuation must possess the original exact pending row and
/// watermark. Fresh admission consumes a free row instead.
pub(crate) fn restore_row(
    prior: ProtectionRecord,
    pending: RequestRecord,
    header: &RequestStoreHeader,
    page: &Page,
) -> Result<core::ops::Range<usize>, Error> {
    if header.fs_uuid != pending.key.fs_uuid {
        return Err(Error::Conflict);
    }
    let continuing = match prior.restore_phase {
        RestorePhase::Idle => false,
        RestorePhase::Prepared
            if prior.restore_obligation_digest == pending.request_digest
                && header.watermarks[RECOVERY_SLOT as usize].client_generation
                    == pending.key.client_generation
                && header.watermarks[RECOVERY_SLOT as usize].highest_accepted_seq
                    == pending.key.request_seq =>
        {
            true
        }
        _ => return Err(Error::Conflict),
    };
    for index in record_partition(RECOVERY_SLOT).ok_or(Error::Conflict)? {
        let (_, row) = record_location(index)?;
        let bytes = &page[row.clone()];
        if bytes.iter().all(|&byte| byte == 0) {
            if !continuing {
                return Ok(row);
            }
        } else if continuing && RequestRecord::decode(bytes)? == pending {
            return Ok(row);
        }
    }
    Err(if continuing {
        Error::Conflict
    } else {
        Error::Capacity
    })
}

pub(crate) fn restore_descriptor(
    io: &mut impl EpochBlockIo,
    snapshots: &MountedSnapshots,
    key: SnapshotKey,
    page: &mut Page,
) -> Result<SlotDescriptor, Error> {
    let catalog = snapshots.catalog.as_ref().ok_or(Error::Stale)?;
    let Some(CatalogEntry::Active(binding)) = catalog.entries.get(key.slot as usize) else {
        return Err(Error::Stale);
    };
    if binding.identity.fs_uuid != key.fs_uuid
        || binding.identity.snapshot_id != key.snapshot_id
        || binding.identity.slot_generation != key.slot_generation
    {
        return Err(Error::Stale);
    }
    let home = binding.identity.descriptor_block()?;
    io.read(home, page)?;
    let descriptor = SlotDescriptor::decode(home, page)?;
    if descriptor.identity != binding.identity
        || <[u8; 32]>::from(Sha256::digest(&*page)) != binding.descriptor_sha256
    {
        return Err(Error::Conflict);
    }
    Ok(descriptor)
}

pub(crate) fn restore_projection(
    io: &mut impl EpochBlockIo,
    descriptor: SlotDescriptor,
    current: &mut Page,
    historic: &mut Page,
    mut history_owns: impl FnMut(u32) -> Result<bool, Error>,
    mut visit: impl FnMut(u32, &Page, &Page) -> Result<(), Error>,
) -> Result<(), Error> {
    let first = descriptor.identity.descriptor_block()? + 1;
    let mut checksum = Sha256::new();
    for index in 0..SLOT_MIRROR_BLOCKS {
        let home = INODE_START + index;
        io.read(first + index, historic)?;
        checksum.update(&*historic);
        io.read(home, current)?;
        project_inode_page(current, historic, |old_runs| {
            for run in old_runs {
                for home in run.physical..run.physical + run.count {
                    if !history_owns(home)? {
                        return Err(Error::Busy);
                    }
                }
            }
            Ok(())
        })?;
        visit(home, current, historic)?;
    }
    if <[u8; 32]>::from(checksum.finalize()) != descriptor.inode_image_sha256 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn project_inode_page(
    current: &Page,
    historic: &mut Page,
    mut retain_old: impl FnMut(&[Extent]) -> Result<(), Error>,
) -> Result<(), Error> {
    for (before, after) in current
        .chunks_exact(INODE_BYTES)
        .zip(historic.chunks_exact_mut(INODE_BYTES))
    {
        let now = Inode::decode(before)?;
        let original = Inode::decode(after)?;
        if now.kind != original.kind
            || now.size != original.size
            || now.kind != 0
                && (now.generation, now.parent, now.parent_generation)
                    != (
                        original.generation,
                        original.parent,
                        original.parent_generation,
                    )
        {
            return Err(Error::Unauthorized);
        }
        let generation = now.generation.max(original.generation);
        let sequence = now.durable_write_seq.max(original.durable_write_seq);
        after[8..16].copy_from_slice(&generation.to_le_bytes());
        after[24..32].copy_from_slice(&sequence.to_le_bytes());
        let crc = crc32c_zeroed(after, 252)?;
        after[252..].copy_from_slice(&crc.to_le_bytes());
        if now.runs != original.runs {
            retain_old(&now.runs[..usize::from(now.extents)])?;
        }
    }
    Ok(())
}

pub(crate) fn prepared_protection(
    prior: ProtectionRecord,
    pending: RequestRecord,
) -> Result<ProtectionRecord, Error> {
    Ok(ProtectionRecord {
        object_generation: prior
            .object_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
        restore_phase: RestorePhase::Prepared,
        restore_obligation_digest: pending.request_digest,
        ..prior
    })
}

pub(crate) fn restored_protection(
    prepared: ProtectionRecord,
    terminal: RequestRecord,
) -> Result<ProtectionRecord, Error> {
    if prepared.restore_phase != RestorePhase::Prepared
        || prepared.restore_obligation_digest != terminal.request_digest
    {
        return Err(Error::Conflict);
    }
    Ok(ProtectionRecord {
        object_generation: prepared
            .object_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
        live_view_epoch: terminal.new_live_view_epoch,
        restore_phase: RestorePhase::RestoredFrozen,
        restore_obligation_digest: terminal.result_digest,
        ..prepared
    })
}

pub(crate) fn restore_receipt(
    pending: RequestRecord,
    settlement: RedoTransaction,
) -> Result<RequestRecord, Error> {
    let mut terminal = pending;
    terminal.state = RequestState::Done;
    terminal.new_live_view_epoch = pending
        .old_live_view_epoch
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    terminal.log_epoch = settlement.log_epoch;
    terminal.txid = settlement.txid;
    terminal.commit_lsn = settlement.commit_lsn;
    let mut payload = [0; 96];
    payload[..40].copy_from_slice(&pending.snapshot_key.ok_or(Error::Invalid)?.encode()?);
    payload[40..48].copy_from_slice(&pending.old_live_view_epoch.to_le_bytes());
    payload[48..56].copy_from_slice(&terminal.new_live_view_epoch.to_le_bytes());
    payload[56..72].copy_from_slice(&pending.key.fs_uuid);
    payload[72..80].copy_from_slice(&terminal.log_epoch.to_le_bytes());
    payload[80..88].copy_from_slice(&terminal.txid.to_le_bytes());
    payload[88..92].copy_from_slice(&1u32.to_le_bytes());
    terminal.replace_payload(&payload)?;
    terminal.seal_result()?;
    pending.permits_transition(&terminal)?;
    Ok(terminal)
}

fn transaction_after(prior: RedoTransaction, images: usize) -> Result<RedoTransaction, Error> {
    Ok(RedoTransaction {
        txid: prior.txid.checked_add(1).ok_or(Error::Exhausted)?,
        begin_lsn: prior.commit_lsn.checked_add(1).ok_or(Error::Exhausted)?,
        commit_lsn: prior
            .commit_lsn
            .checked_add(images as u64 + 2)
            .ok_or(Error::Exhausted)?,
        first_log_block: prior.first_log_block + prior.log_blocks,
        log_blocks: 2 + 2 * images as u32,
        ..prior
    })
}

#[cfg(test)]
mod startup_tests {
    use super::{Error, StartupRestore};
    use crate::control_plane::role_budget_v0199::{RecoveryOrder, RecoveryWork};

    #[test]
    fn writer_contention_and_file_fence_preserve_one_restore_turn() {
        let mut order = RecoveryOrder::default();
        let mut restore = StartupRestore::Pending;
        let mut writes = 0;
        assert_eq!(
            order.select(false, true, false, true),
            Some(RecoveryWork::Role)
        );
        assert_eq!(
            order.select(false, true, false, true),
            Some(RecoveryWork::Snapshot)
        );
        assert_eq!(restore.advance::<u64>(|| Err(Error::Busy)), Ok(None));
        // The role has released the writer. An unacquired FILE fence is
        // still a reversible handoff, before the first append.
        assert_eq!(
            order.select(false, false, false, restore == StartupRestore::Pending),
            Some(RecoveryWork::Snapshot)
        );
        assert_eq!(restore.advance::<u64>(|| Ok(Ok(None))), Ok(None));
        assert_eq!(
            order.select(false, false, false, restore == StartupRestore::Pending),
            Some(RecoveryWork::Snapshot)
        );
        assert_eq!(
            restore.advance(|| {
                writes += 1;
                Ok(Ok(Some(41)))
            }),
            Ok(Some(41))
        );
        assert_eq!(writes, 1);
        assert_eq!(
            order.select(false, false, false, restore == StartupRestore::Pending),
            None
        );
        assert_eq!(restore.advance::<u64>(|| unreachable!()), Err(Error::Stale));
    }

    #[test]
    fn acquired_writer_failure_never_replays_an_uncertain_restore() {
        for error in [Error::Unknown, Error::Busy, Error::Conflict] {
            let mut restore = StartupRestore::Pending;
            assert_eq!(restore.advance::<u64>(|| Ok(Err(error))), Err(error));
            assert_eq!(restore, StartupRestore::Held(error));
            assert_eq!(restore.advance::<u64>(|| unreachable!()), Err(Error::Stale));
        }
    }
}
