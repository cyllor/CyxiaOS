//! Replay of an exact signed EL1 RESTORE intent.

use super::super::{
    BLOCK, EpochBlockIo, Error, RedoTransaction, SuperblockV1, after_image_home, read_record,
};
use crate::security::{
    file_media_unified_v1::{
        INODE_START, SLOT_MIRROR_BLOCKS, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START,
        protection_candidate::{ProtectionRecord, RestorePhase},
        request_store::{RequestRecord, RequestStoreHeader},
    },
    file_mount_v1::MountedSnapshots,
    snapshot_restore_native_v1::{
        ADMISSION_IMAGES, RestartPrefix, TERMINAL_IMAGES, TERMINAL_PREFIX, WITNESS_IMAGES,
        WITNESS_PREFIX, prepared_protection, recovery_row_home, restore_descriptor,
        restore_projection, restore_receipt, restore_row, restored_protection,
    },
    snapshot_service_v4::{Operation, RECOVERY_SLOT, RestoreMode, SnapshotRequest},
};
use sha2::{Digest, Sha256};

type Page = [u8; BLOCK];
const LEGACY_WITNESS_IMAGES: usize = WITNESS_PREFIX + 1;

/// Exact authority, protection and request-store results at the end of the
/// RESTORE prefix, before any independent successor mutates them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRestore {
    pub protection: ProtectionRecord,
    pub protection_sha256: [u8; 32],
    pub header_generation: u64,
    pub header_sha256: [u8; 32],
    pub row_home: u32,
    pub row_sha256: [u8; 32],
    pub terminal: Option<RequestRecord>,
}

struct Group<const N: usize> {
    tx: RedoTransaction,
    len: usize,
    hashes: [[u8; 32]; N],
}

impl<const N: usize> Group<N> {
    fn collect(
        slot: &mut Option<Self>,
        tx: RedoTransaction,
        at: usize,
        page: &Page,
    ) -> Result<(), Error> {
        let group = slot.get_or_insert_with(|| Self {
            tx,
            len: 0,
            hashes: [[0; 32]; N],
        });
        if group.tx != tx || group.len != at || at >= N {
            return Err(Error::Conflict);
        }
        group.hashes[at] = hash(page);
        group.len += 1;
        Ok(())
    }

    fn finish(slot: &mut Option<Self>, committed: bool) -> Result<(), Error> {
        if !committed {
            *slot = None;
            return Ok(());
        }
        let group = slot.as_ref().ok_or(Error::Conflict)?;
        if group.tx.log_blocks != 2 + 2 * group.len as u32 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn load(
        &self,
        io: &mut impl EpochBlockIo,
        at: usize,
        home: u32,
        page: &mut Page,
    ) -> Result<(), Error> {
        let tx = self.tx;
        let mut raw = [0; 2 * BLOCK];
        let position = tx.first_log_block + 1 + 2 * at as u32;
        let redo = read_record(io, position, &mut raw)?.ok_or(Error::Conflict)?;
        if redo.kind != 2
            || redo.epoch != tx.log_epoch
            || redo.txid != tx.txid
            || tx.begin_lsn.checked_add(at as u64 + 1) != Some(redo.lsn)
            || after_image_home(&raw, at, self.len)? != home
        {
            return Err(Error::Conflict);
        }
        page.copy_from_slice(&raw[64..64 + BLOCK]);
        if hash(page) != self.hashes[at] {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Witness,
    Admission,
    Settlement,
}

#[derive(Default)]
pub struct RestoreReplay {
    restarts: RestartPrefix,
    predecessor: Option<Group<WITNESS_IMAGES>>,
    prepared: Option<Group<ADMISSION_IMAGES>>,
    settled: Option<Group<TERMINAL_IMAGES>>,
    stage: Option<Stage>,
    witness_prepared: bool,
    legacy_home: u32,
}

impl RestoreReplay {
    pub fn after_restarts(restarts: RestartPrefix) -> Self {
        Self {
            restarts,
            ..Self::default()
        }
    }

    pub const fn starts(tx: RedoTransaction, home: u32) -> bool {
        home == SNAPSHOT_PROTECTION_BLOCK && witness_count(tx).is_some()
    }

    pub const fn touched(&self) -> bool {
        self.predecessor.is_some()
    }

    pub const fn complete(&self) -> bool {
        self.settled.is_some() && !matches!(self.stage, Some(Stage::Settlement))
    }

    pub fn has_full_inode_witness(&self) -> bool {
        self.predecessor
            .as_ref()
            .is_some_and(|group| group.len == WITNESS_IMAGES)
            && !matches!(self.stage, Some(Stage::Witness))
    }

    pub fn commit_lsn(&self) -> Option<u64> {
        self.settled
            .as_ref()
            .filter(|_| self.complete())
            .map(|group| group.tx.commit_lsn)
    }

    pub fn image(
        &mut self,
        tx: RedoTransaction,
        index: u32,
        home: u32,
        page: &Page,
        checkpoint: SuperblockV1,
    ) -> Result<(), Error> {
        let row_home = recovery_row_home()?;
        let index = index as usize;
        let stage = match self.stage {
            Some(stage) => stage,
            None if self.predecessor.is_none() => Stage::Witness,
            None if self.prepared.is_none() && !self.witness_prepared => Stage::Admission,
            None if self.settled.is_none() => Stage::Settlement,
            None => return Err(Error::Unauthorized),
        };
        let (wanted_len, wanted_home) = match stage {
            Stage::Witness => {
                if self.restarts.witness_origin(checkpoint)? != (tx.begin_lsn, tx.txid) {
                    return Err(Error::Unauthorized);
                }
                let len = witness_count(tx).ok_or(Error::Unauthorized)?;
                if index == 0 {
                    self.witness_prepared = match ProtectionRecord::decode(page)?.restore_phase {
                        RestorePhase::Idle => false,
                        RestorePhase::Prepared => true,
                        RestorePhase::RestoredFrozen => return Err(Error::Conflict),
                    };
                }
                if len == LEGACY_WITNESS_IMAGES && index == WITNESS_PREFIX {
                    if !(INODE_START..INODE_START + SLOT_MIRROR_BLOCKS).contains(&home) {
                        return Err(Error::Unauthorized);
                    }
                    self.legacy_home = home;
                }
                (len, self.witness_home(len, index, row_home)?)
            }
            Stage::Admission => (
                ADMISSION_IMAGES,
                *[SNAPSHOT_REQUEST_START, row_home, SNAPSHOT_PROTECTION_BLOCK]
                    .get(index)
                    .ok_or(Error::Unauthorized)?,
            ),
            Stage::Settlement => {
                let previous = self.predecessor.as_ref().ok_or(Error::Conflict)?;
                let len = TERMINAL_PREFIX + previous.len - WITNESS_PREFIX;
                let home = match index {
                    0 => row_home,
                    1 => SNAPSHOT_PROTECTION_BLOCK,
                    i if i < len => self.witness_home(
                        previous.len,
                        WITNESS_PREFIX + i - TERMINAL_PREFIX,
                        row_home,
                    )?,
                    _ => return Err(Error::Unauthorized),
                };
                (len, home)
            }
        };
        if home != wanted_home || tx.log_blocks != 2 + 2 * wanted_len as u32 {
            return Err(Error::Unauthorized);
        }
        match stage {
            Stage::Witness => Group::collect(&mut self.predecessor, tx, index, page)?,
            Stage::Admission => Group::collect(&mut self.prepared, tx, index, page)?,
            Stage::Settlement => Group::collect(&mut self.settled, tx, index, page)?,
        }
        self.stage = Some(stage);
        Ok(())
    }

    pub fn finish(&mut self, committed: bool) -> Result<(), Error> {
        match self.stage.take() {
            Some(Stage::Witness) => Group::finish(&mut self.predecessor, committed),
            Some(Stage::Admission) => Group::finish(&mut self.prepared, committed),
            Some(Stage::Settlement) => Group::finish(&mut self.settled, committed),
            None => Ok(()),
        }
    }

    fn witness_home(&self, len: usize, index: usize, row_home: u32) -> Result<u32, Error> {
        Ok(match index {
            0 => SNAPSHOT_PROTECTION_BLOCK,
            1 => SNAPSHOT_REQUEST_START,
            2 => row_home,
            WITNESS_PREFIX if len == LEGACY_WITNESS_IMAGES => self.legacy_home,
            i if i < len && len == WITNESS_IMAGES => INODE_START + (i - WITNESS_PREFIX) as u32,
            _ => return Err(Error::Unauthorized),
        })
    }

    pub fn verify_raw(&self, io: &mut impl EpochBlockIo, page: &mut Page) -> Result<(), Error> {
        self.verify_raw_with_successors(page, |home, out| {
            io.read(home, out)?;
            Ok(false)
        })
    }

    /// The exclusive caller reads each physical home and proves any
    /// successor exception against an independently verified after-image.
    pub fn verify_raw_with_successors(
        &self,
        page: &mut Page,
        mut read: impl FnMut(u32, &mut Page) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        if self.stage.is_some() {
            return Err(Error::Conflict);
        }
        let Some(previous) = &self.predecessor else {
            return Ok(());
        };
        let row_home = recovery_row_home()?;
        for index in 0..previous.len {
            let home = self.witness_home(previous.len, index, row_home)?;
            let later = read(home, page)?;
            let physical = hash(page);
            let admitted = [2, 0, 1].get(index).is_some_and(|&at| {
                self.prepared
                    .as_ref()
                    .is_some_and(|group| group.hashes[at] == physical)
            });
            let settlement_index = match index {
                0 => Some(1),
                1 => None,
                2 => Some(0),
                i => Some(i - 1),
            };
            let settled = settlement_index.is_some_and(|at| {
                self.settled
                    .as_ref()
                    .is_some_and(|group| group.hashes[at] == physical)
            });
            if !later && physical != previous.hashes[index] && !admitted && !settled {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    pub fn verify(
        &self,
        io: &mut impl EpochBlockIo,
        mounted: &MountedSnapshots,
        request: &SnapshotRequest<'_>,
        expected_protection: u64,
        principal_generation: u64,
        history_owns: impl FnMut(u32) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        let Some(proof) = self.verify_prefix(
            io,
            mounted,
            request,
            expected_protection,
            principal_generation,
            history_owns,
        )?
        else {
            return Ok(());
        };
        if mounted.protection != Some(proof.protection)
            || mounted.protection_sha256 != proof.protection_sha256
            || mounted.completed_restore().copied() != proof.terminal
            || mounted.requests.generation != proof.header_generation
            || mounted.requests.nonterminal
                != usize::from(proof.protection.restore_phase == RestorePhase::Prepared)
            || mounted.writes_open()
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Reconstruct the exact RESTORE prefix using its immutable source and
    /// witnessed inode pages. The supplied mount provides the validated
    /// retained catalog, which may coexist with later protection and FILE
    /// effects.
    pub fn verify_prefix(
        &self,
        io: &mut impl EpochBlockIo,
        mounted: &MountedSnapshots,
        request: &SnapshotRequest<'_>,
        expected_protection: u64,
        principal_generation: u64,
        history_owns: impl FnMut(u32) -> Result<bool, Error>,
    ) -> Result<Option<VerifiedRestore>, Error> {
        if self.stage.is_some() {
            return Err(Error::Conflict);
        }
        let Some(previous) = &self.predecessor else {
            return Ok(None);
        };
        let Operation::Restore {
            snapshot,
            mode: RestoreMode::DiscardVolatile,
        } = request.operation
        else {
            return Err(Error::Unauthorized);
        };
        let mut pages = [[0; BLOCK]; 5];
        let [p, h, r, current, historic] = &mut pages;
        let row_home = recovery_row_home()?;
        previous.load(io, 0, SNAPSHOT_PROTECTION_BLOCK, p)?;
        let prior = ProtectionRecord::decode(p)?;
        let phase = if self.witness_prepared {
            RestorePhase::Prepared
        } else {
            RestorePhase::Idle
        };
        if prior.restore_phase != phase
            || prior.writes_open
            || !prior.cleanup_frozen
            || prior.fs_uuid != snapshot.fs_uuid
            || prior.protection_generation != expected_protection
        {
            return Err(Error::Conflict);
        }
        request.verify_new_mutation(prior.live_view_epoch, prior.protection_generation)?;
        let pending = RequestRecord::pending(request)?;
        if pending.key.client_slot != RECOVERY_SLOT
            || pending.key.client_generation != principal_generation
        {
            return Err(Error::Unauthorized);
        }
        previous.load(io, 1, SNAPSHOT_REQUEST_START, h)?;
        let mut header = RequestStoreHeader::decode(h)?.ok_or(Error::Conflict)?;
        previous.load(io, 2, row_home, r)?;
        let slot = restore_row(prior, pending, &header, r)?;
        let descriptor = restore_descriptor(io, mounted, snapshot, historic)?;
        let full = self.has_full_inode_witness();
        restore_projection(
            &mut WitnessedInodes {
                io,
                witness: previous,
                legacy_home: self.legacy_home,
            },
            descriptor,
            current,
            historic,
            history_owns,
            |home, before, after| {
                let index = if full {
                    (home - INODE_START) as usize
                } else if home == self.legacy_home {
                    // Legacy no-op projection used exactly the final
                    // business inode home as its one redundant image.
                    if before == after && home != INODE_START + SLOT_MIRROR_BLOCKS - 1 {
                        return Err(Error::Conflict);
                    }
                    0
                } else if before != after {
                    return Err(Error::Conflict);
                } else {
                    return Ok(());
                };
                if previous.hashes[WITNESS_PREFIX + index] != hash(before)
                    || self
                        .settled
                        .as_ref()
                        .is_some_and(|group| group.hashes[TERMINAL_PREFIX + index] != hash(after))
                {
                    return Err(Error::Conflict);
                }
                Ok(())
            },
        )?;
        let mut expected = prior;
        let mut terminal = None;
        if let Some(admission) = &self.prepared {
            let mark = &mut header.watermarks[RECOVERY_SLOT as usize];
            *mark = mark.next(pending.key)?;
            header.generation = header.generation.checked_add(1).ok_or(Error::Exhausted)?;
            header.encode(h)?;
            pending.encode(
                (&mut r[slot.clone()])
                    .try_into()
                    .map_err(|_| Error::Conflict)?,
            )?;
            expected = prepared_protection(prior, pending)?;
            expected.encode(p)?;
            if admission.hashes[..ADMISSION_IMAGES] != [hash(h), hash(r), hash(p)] {
                return Err(Error::Conflict);
            }
        }
        if let Some(settlement) = &self.settled {
            let receipt = restore_receipt(pending, settlement.tx)?;
            receipt.encode((&mut r[slot]).try_into().map_err(|_| Error::Conflict)?)?;
            expected = restored_protection(expected, receipt)?;
            expected.encode(p)?;
            if settlement.hashes[..TERMINAL_PREFIX] != [hash(r), hash(p)] {
                return Err(Error::Conflict);
            }
            terminal = Some(receipt);
        }
        Ok(Some(VerifiedRestore {
            protection: expected,
            protection_sha256: hash(p),
            header_generation: header.generation,
            header_sha256: hash(h),
            row_home,
            row_sha256: hash(r),
            terminal,
        }))
    }
}

struct WitnessedInodes<'a, I> {
    io: &'a mut I,
    witness: &'a Group<WITNESS_IMAGES>,
    legacy_home: u32,
}

impl<I: EpochBlockIo> EpochBlockIo for WitnessedInodes<'_, I> {
    fn read(&mut self, block: u32, page: &mut Page) -> Result<(), Error> {
        if self.witness.len == WITNESS_IMAGES
            && (INODE_START..INODE_START + SLOT_MIRROR_BLOCKS).contains(&block)
        {
            self.witness.load(
                self.io,
                WITNESS_PREFIX + (block - INODE_START) as usize,
                block,
                page,
            )
        } else if block == self.legacy_home {
            self.witness.load(self.io, WITNESS_PREFIX, block, page)
        } else {
            self.io.read(block, page)
        }
    }

    fn write(&mut self, _: u32, _: &Page) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }
    fn flush(&mut self) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }
}

const fn witness_count(tx: RedoTransaction) -> Option<usize> {
    if tx.log_blocks == 2 + 2 * WITNESS_IMAGES as u32 {
        Some(WITNESS_IMAGES)
    } else if tx.log_blocks == 2 + 2 * LEGACY_WITNESS_IMAGES as u32 {
        Some(LEGACY_WITNESS_IMAGES)
    } else {
        None
    }
}

fn hash(page: &Page) -> [u8; 32] {
    Sha256::digest(page).into()
}
