//! The PROTECTION path shares the file owner's committed redo view.

use super::{
    Error,
    boot_epoch_v1::BootEpochStoreV1,
    epoch_redo_v0199::EpochBlockIo,
    file_media_unified_v1::{
        INODE_START, SLOT_MIRROR_BLOCKS, SNAP_OP_FREEZE_SET, SNAP_OP_OPEN_WRITES,
        SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START, SUPER_BYTES,
        catalog_candidate::CatalogEntry,
        protection_candidate::{ProtectionRecord, RestorePhase},
        request_store::{
            RequestRecord, RequestState, RequestStoreHeader, inspect_positioned_request_store,
            record_location, record_partition,
        },
        slot_candidate::SlotDescriptor,
    },
    file_mount_v1::{MountEvidence, MountedSnapshots},
    file_structure_v1::{INODE_BYTES, Inode, SystemKind},
    recovery_v1::{RedoImage, RedoTransaction, RedoWriter},
    snapshot_service_v4::{CallBinding, Operation, RECOVERY_SLOT, SnapshotGrant, SnapshotRequest},
};
use sha2::{Digest, Sha256};

pub(crate) fn frozen_protection(mut prior: ProtectionRecord) -> Result<ProtectionRecord, Error> {
    if prior.restore_phase == RestorePhase::Prepared {
        return Err(Error::Busy);
    }
    prior.object_generation = prior
        .object_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    prior.protection_generation = prior
        .protection_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    prior.cleanup_frozen = true;
    prior.writes_open = false;
    prior.reopen_proof_digest = [0; 32];
    Ok(prior)
}

pub(crate) fn opened_protection(mut prior: ProtectionRecord) -> Result<ProtectionRecord, Error> {
    if prior.restore_phase != RestorePhase::RestoredFrozen || prior.writes_open {
        return Err(Error::Stale);
    }
    prior.object_generation = prior
        .object_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    prior.protection_generation = prior
        .protection_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    prior.restore_phase = RestorePhase::Idle;
    prior.writes_open = true;
    prior.restore_obligation_digest = [0; 32];
    Ok(prior)
}

/// Reserve one request under this boot's distinct protection grant, then
/// commit its exact terminal row and protection generations together.
/// Exact retries preserve their key and digest. A checkpointed PENDING can
/// settle under renewed authority while its protected view remains current.
pub fn freeze_set<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    binding: CallBinding,
    grant: SnapshotGrant,
    request: &SnapshotRequest<'_>,
    pages: &mut [[u8; SUPER_BYTES]; 2],
    reserve: impl FnMut(&RedoTransaction) -> Result<(), Error>,
) -> Result<RequestRecord, Error> {
    if !matches!(request.operation, Operation::FreezeSet { .. }) {
        return Err(Error::Invalid);
    }
    commit_protection(writer, mount, binding, grant, request, pages, reserve)
}

/// Open writes for this boot's independently authorized Supervisor and the
/// exact RESTORE committed in the current journal or an earlier checkpoint.
pub fn open_writes<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    binding: CallBinding,
    grant: SnapshotGrant,
    request: &SnapshotRequest<'_>,
    pages: &mut [[u8; SUPER_BYTES]; 2],
    reserve: impl FnMut(&RedoTransaction) -> Result<(), Error>,
) -> Result<RequestRecord, Error> {
    if !matches!(request.operation, Operation::OpenWrites { .. }) {
        return Err(Error::Invalid);
    }
    commit_protection(writer, mount, binding, grant, request, pages, reserve)
}

fn commit_protection<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    binding: CallBinding,
    grant: SnapshotGrant,
    request: &SnapshotRequest<'_>,
    pages: &mut [[u8; SUPER_BYTES]; 2],
    mut reserve: impl FnMut(&RedoTransaction) -> Result<(), Error>,
) -> Result<RequestRecord, Error> {
    request.verify_grant(binding, grant, &[])?;
    let key = request.durable_key.ok_or(Error::Invalid)?;
    if key.client_slot != RECOVERY_SLOT {
        return Err(Error::Unauthorized);
    }
    let boot_home = mount
        .baseline_system()
        .and_then(|objects| {
            objects
                .iter()
                .find(|object| object.kind == SystemKind::BootEpoch)
        })
        .ok_or(Error::Unauthorized)?
        .first_block;
    let snapshots = mount.snapshot.as_mut().ok_or(Error::Unauthorized)?;
    let evidence = writer.evidence().ok_or(Error::Unknown)?;
    if evidence.incomplete_tail {
        return Err(Error::Unknown);
    }
    let [header_page, row_page] = pages;
    writer.read_committed(boot_home, header_page)?;
    if evidence.superblock.fs_uuid != binding.fs_uuid
        || mount.boot.boot_epoch != binding.boot_epoch
        || BootEpochStoreV1::decode(header_page)? != mount.boot
    {
        return Err(Error::Stale);
    }
    snapshots.verify_current(header_page, |home, page| writer.read_committed(home, page))?;
    let prior = snapshots.protection.ok_or(Error::Busy)?;

    let mut retained = None;
    let restore_key = match request.operation {
        Operation::OpenWrites { restore, .. } => Some(restore),
        _ => None,
    };
    let mut retained_restore = None;
    let mut opened_this_epoch = false;
    let mut frozen_this_epoch = false;
    let requests = inspect_positioned_request_store(
        key.fs_uuid,
        snapshots.requests.generation,
        evidence.last_commit_lsn,
        |home, page| writer.read_committed(home, page),
        |index, row| {
            if row.log_epoch > evidence.superblock.log_epoch {
                return Err(Error::Conflict);
            }
            if row.key == key {
                retained = Some((index, *row));
            }
            if Some(row.key) == restore_key {
                retained_restore = Some(*row);
            }
            if row.log_epoch == evidence.superblock.log_epoch {
                opened_this_epoch |= row.operation == SNAP_OP_OPEN_WRITES;
                frozen_this_epoch |= row.operation == SNAP_OP_FREEZE_SET;
            }
            Ok(())
        },
    )?;
    if let Some((index, record)) = retained {
        if record.request_digest != request.digest()? {
            return Err(Error::Conflict);
        }
        let (home, _) = record_location(index)?;
        if record.state != RequestState::Pending || writer.has_current_after_image(home) {
            // An idempotent OPEN retry from the authenticated current
            // Supervisor only qualifies the volatile gate if this is still
            // the open proof referenced by the checkpointed mounted state.
            if !snapshots.writes_open()
                && snapshots.has_open_proof()
                && record.operation == SNAP_OP_OPEN_WRITES
                && record.state == RequestState::Done
                && prior.reopen_proof_digest == record.result_digest
            {
                if requests != snapshots.requests
                    || requests.nonterminal != 0
                    || record.log_epoch >= evidence.superblock.log_epoch
                    || record.commit_lsn > evidence.superblock.checkpoint_lsn
                    || snapshots.completed_restore().copied() != retained_restore
                    || !snapshots
                        .catalog
                        .as_ref()
                        .is_some_and(|catalog| catalog.has_periodic_coverage())
                {
                    return Err(Error::Stale);
                }
                snapshots.requalify_open();
            }
            return Ok(record);
        }
    }
    if requests != snapshots.requests {
        return Err(Error::Stale);
    }
    let resuming = retained.is_some();
    if requests.nonterminal != usize::from(resuming)
        || frozen_this_epoch
        || matches!(request.operation, Operation::OpenWrites { .. }) && opened_this_epoch
        || matches!(request.operation, Operation::FreezeSet { .. })
            && snapshots
                .completed_restore()
                .is_some_and(|restore| restore.log_epoch == evidence.superblock.log_epoch)
    {
        return Err(Error::Busy);
    }
    request.verify_new_mutation(prior.live_view_epoch, prior.protection_generation)?;
    let mut protection = match request.operation {
        Operation::FreezeSet { .. } => frozen_protection(prior)?,
        Operation::OpenWrites { restore, .. } => {
            let record = snapshots.completed_restore().ok_or(Error::Stale)?;
            if record.key != restore || Some(record) != retained_restore.as_ref() {
                return Err(Error::Stale);
            }
            if record.log_epoch == evidence.superblock.log_epoch {
                if record.commit_lsn <= evidence.superblock.checkpoint_lsn {
                    return Err(Error::Stale);
                }
                writer.read_committed_at_transaction(
                    SNAPSHOT_PROTECTION_BLOCK,
                    record.commit_lsn,
                    record.txid,
                    header_page,
                )?;
                if ProtectionRecord::decode(header_page)? != prior {
                    return Err(Error::Conflict);
                }
            } else if record.log_epoch > evidence.superblock.log_epoch
                || record.commit_lsn > evidence.superblock.checkpoint_lsn
            {
                return Err(Error::Stale);
            }
            verify_restored_view(writer, snapshots, prior, header_page)?;
            opened_protection(prior)?
        }
        _ => return Err(Error::Invalid),
    };
    writer.read_committed(SNAPSHOT_REQUEST_START, header_page)?;
    let mut header = RequestStoreHeader::decode(header_page)?.ok_or(Error::Busy)?;
    let mark = &mut header.watermarks[RECOVERY_SLOT as usize];
    let (row_home, row, pending) = if let Some((index, prior)) = retained {
        if mark.client_generation != key.client_generation
            || mark.highest_accepted_seq != key.request_seq
        {
            return Err(Error::Conflict);
        }
        let (home, row) = record_location(index)?;
        writer.read_committed(home, row_page)?;
        (home, row, prior)
    } else {
        *mark = mark.next(key)?;
        header.generation = header.generation.checked_add(1).ok_or(Error::Exhausted)?;
        header.encode(header_page)?;
        let partition = record_partition(RECOVERY_SLOT).ok_or(Error::Conflict)?;
        let (home, _) = record_location(partition.start)?;
        if record_location(partition.end - 1)?.0 != home {
            return Err(Error::Conflict);
        }
        writer.read_committed(home, row_page)?;
        let mut free = None;
        for index in partition {
            let (_, bytes) = record_location(index)?;
            if row_page[bytes.clone()].iter().all(|&byte| byte == 0) {
                free = Some(bytes);
                break;
            }
        }
        (
            home,
            free.ok_or(Error::Capacity)?,
            RequestRecord::pending(request)?,
        )
    };

    // A new admission writes its header and row. After a cold checkpoint,
    // reassert only the existing PENDING row under this boot's authorization.
    let images = if resuming { 1 } else { 2 };
    // Two settlement images and an additional BEGIN/COMMIT occupy the
    // same total width as three added image slots in the extent preflight.
    let extent = writer.prepare(images + 3)?;
    let admission = writer.prepare(images)?;
    let settlement_blocks = writer.prepare(2)?.log_blocks;
    let settlement = RedoTransaction {
        txid: admission.txid.checked_add(1).ok_or(Error::Exhausted)?,
        begin_lsn: admission
            .commit_lsn
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
        commit_lsn: admission
            .commit_lsn
            .checked_add(4)
            .ok_or(Error::Exhausted)?,
        first_log_block: admission.first_log_block + admission.log_blocks,
        log_blocks: settlement_blocks,
        ..admission
    };
    if extent.log_blocks != admission.log_blocks + settlement.log_blocks {
        return Err(Error::Conflict);
    }
    let mut terminal = pending;
    terminal.state = RequestState::Done;
    if protection.writes_open {
        terminal.new_live_view_epoch = protection.live_view_epoch;
    }
    terminal.log_epoch = settlement.log_epoch;
    terminal.txid = settlement.txid;
    terminal.commit_lsn = settlement.commit_lsn;
    let mut payload = [0; 16];
    payload[..8].copy_from_slice(&protection.protection_generation.to_le_bytes());
    payload[8..12].copy_from_slice(&u32::from(protection.cleanup_frozen).to_le_bytes());
    payload[12..16].copy_from_slice(&u32::from(!protection.writes_open).to_le_bytes());
    terminal.replace_payload(&payload)?;
    terminal.seal_result()?;
    pending.permits_transition(&terminal)?;
    if protection.writes_open {
        protection.reopen_proof_digest = terminal.result_digest;
    }
    writer.verify_append_extent(extent)?;

    let raw = &mut row_page[row.clone()];
    if resuming {
        if RequestRecord::decode(raw)? != pending {
            return Err(Error::Conflict);
        }
    } else {
        pending.encode(raw.try_into().map_err(|_| Error::Conflict)?)?;
    }
    let images = [
        RedoImage {
            home: SNAPSHOT_REQUEST_START,
            contents: header_page,
        },
        RedoImage {
            home: row_home,
            contents: row_page,
        },
    ];
    reserve(&admission)?;
    reserve(&settlement)?;
    if matches!(request.operation, Operation::FreezeSet { .. }) {
        snapshots.close_writes();
    }
    writer.append(admission, &images[usize::from(resuming)..], |_| Ok(()))?;
    if !resuming {
        snapshots.requests.generation = header.generation;
        snapshots.requests.occupied += 1;
        snapshots.requests.nonterminal = 1;
    }

    terminal.encode(
        (&mut row_page[row])
            .try_into()
            .map_err(|_| Error::Conflict)?,
    )?;
    protection.encode(header_page)?;
    let images = [
        RedoImage {
            home: row_home,
            contents: row_page,
        },
        RedoImage {
            home: SNAPSHOT_PROTECTION_BLOCK,
            contents: header_page,
        },
    ];
    writer.append(settlement, &images, |_| Ok(()))?;
    snapshots.requests.nonterminal = 0;
    if protection.writes_open {
        snapshots.record_open(protection, header_page);
    } else {
        snapshots.record_freeze(protection, header_page);
    }
    Ok(terminal)
}

fn verify_restored_view<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    snapshots: &MountedSnapshots,
    protection: ProtectionRecord,
    page: &mut [u8; SUPER_BYTES],
) -> Result<(), Error> {
    let restore = snapshots.completed_restore().ok_or(Error::Stale)?;
    if protection.restore_phase != RestorePhase::RestoredFrozen
        || protection.writes_open
        || restore.new_live_view_epoch != protection.live_view_epoch
        || restore.result_digest != protection.restore_obligation_digest
    {
        return Err(Error::Stale);
    }
    let catalog = snapshots.catalog.as_ref().ok_or(Error::Stale)?;
    if !catalog.has_periodic_coverage() {
        return Err(Error::Busy);
    }
    let source = restore.snapshot_key.ok_or(Error::Conflict)?;
    let Some(CatalogEntry::Active(slot)) = catalog.entries.get(source.slot as usize) else {
        return Err(Error::Stale);
    };
    if source.fs_uuid != slot.identity.fs_uuid
        || source.snapshot_id != slot.identity.snapshot_id
        || source.slot_generation != slot.identity.slot_generation
    {
        return Err(Error::Stale);
    }
    let home = slot.identity.descriptor_block()?;
    writer.read_committed(home, page)?;
    let descriptor = SlotDescriptor::decode(home, page)?;
    if descriptor.identity != slot.identity
        || <[u8; 32]>::from(Sha256::digest(&*page)) != slot.descriptor_sha256
    {
        return Err(Error::Stale);
    }
    let mut live_image = Sha256::new();
    for home in INODE_START..INODE_START + SLOT_MIRROR_BLOCKS {
        writer.read_committed(home, page)?;
        live_image.update(&*page);
    }
    if <[u8; 32]>::from(live_image.finalize()) == descriptor.inode_image_sha256 {
        return Ok(());
    }
    let mut history = Sha256::new();
    let mut live = [0; SUPER_BYTES];
    for index in 0..SLOT_MIRROR_BLOCKS {
        writer.read_committed(home + 1 + index, page)?;
        history.update(&*page);
        writer.read_committed(INODE_START + index, &mut live)?;
        for (before, after) in page
            .chunks_exact(INODE_BYTES)
            .zip(live.chunks_exact(INODE_BYTES))
        {
            if !same_restored_inode(Inode::decode(before)?, Inode::decode(after)?) {
                return Err(Error::Conflict);
            }
        }
    }
    if <[u8; 32]>::from(history.finalize()) != descriptor.inode_image_sha256 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// A tombstone may keep a newer generation, and a restored file of the
/// same identity must keep its durable write sequence. Active identity or
/// parent changes need separately verified ACL continuity.
fn same_restored_inode(history: Inode, live: Inode) -> bool {
    let generation = if history.kind == 0 && live.kind == 0 {
        if live.generation < history.generation {
            return false;
        }
        history.generation
    } else {
        live.generation
    };
    live.durable_write_seq >= history.durable_write_seq
        && Inode {
            generation,
            durable_write_seq: history.durable_write_seq,
            ..live
        } == history
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_closes_a_durably_open_view_and_invalidates_its_proof() {
        let open = ProtectionRecord {
            fs_uuid: [1; 16],
            object_generation: 4,
            protection_generation: 3,
            live_view_epoch: 2,
            online_age_ns: 20,
            retention_deadlines: [21; 8],
            cleanup_frozen: false,
            writes_open: true,
            restore_phase: RestorePhase::Idle,
            reopen_proof_digest: [9; 32],
            restore_obligation_digest: [0; 32],
        };
        let frozen = frozen_protection(open).unwrap();
        assert_eq!(
            frozen,
            ProtectionRecord {
                object_generation: 5,
                protection_generation: 4,
                cleanup_frozen: true,
                writes_open: false,
                reopen_proof_digest: [0; 32],
                ..open
            }
        );
        assert!(frozen.encode(&mut [0; SUPER_BYTES]).is_ok());
    }

    #[test]
    fn restored_projection_preserves_the_tombstone_and_write_sequence() {
        use crate::security::file_structure_v1::Extent;

        let historical = Inode {
            kind: 0,
            generation: 1,
            size: 0,
            durable_write_seq: 0,
            parent: 0,
            parent_generation: 0,
            extents: 0,
            runs: [Extent {
                logical: 0,
                physical: 0,
                count: 0,
            }; 16],
        };
        let tombstone = Inode {
            generation: 2,
            ..historical
        };
        assert!(same_restored_inode(historical, tombstone));
        assert!(!same_restored_inode(tombstone, historical));
        let active = Inode {
            kind: 1,
            parent_generation: 1,
            durable_write_seq: 1,
            ..historical
        };
        let advanced = Inode {
            durable_write_seq: 2,
            ..active
        };
        assert!(same_restored_inode(active, advanced));
        assert!(!same_restored_inode(advanced, active));
        assert!(!same_restored_inode(
            active,
            Inode {
                generation: 2,
                ..active
            }
        ));
    }
}
