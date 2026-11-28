//! Protected volume age under CPU0's exclusive redo owner.

use super::{
    Error,
    boot_epoch_v1::BootEpochStoreV1,
    epoch_redo_v0199::EpochBlockIo,
    file_media_unified_v1::{
        ONLINE_AGE_GRANULARITY_S, SNAPSHOT_PROTECTION_BLOCK, SUPER_BYTES,
        protection_candidate::ProtectionRecord,
    },
    file_mount_v1::{MountEvidence, MountedSnapshots},
    file_structure_v1::SystemKind,
    recovery_v1::{RedoImage, RedoTransaction, RedoWriter},
};
use sha2::{Digest, Sha256};

pub const ONLINE_AGE_QUANTUM_NS: u64 = ONLINE_AGE_GRANULARITY_S * 1_000_000_000;
const SINGLE_IMAGE_LOG_BLOCKS: u32 = 4;
type Page = [u8; SUPER_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnlineAgeCommit {
    pub online_age_ns: u64,
    pub commit_lsn: u64,
}

fn successor(mut protection: ProtectionRecord) -> Result<ProtectionRecord, Error> {
    protection.object_generation = protection
        .object_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    protection.online_age_ns = protection
        .online_age_ns
        .checked_add(ONLINE_AGE_QUANTUM_NS)
        .ok_or(Error::Exhausted)?;
    Ok(protection)
}

fn effect_after(witness: RedoTransaction) -> Result<RedoTransaction, Error> {
    Ok(RedoTransaction {
        txid: witness.txid.checked_add(1).ok_or(Error::Exhausted)?,
        begin_lsn: witness.commit_lsn.checked_add(1).ok_or(Error::Exhausted)?,
        commit_lsn: witness.commit_lsn.checked_add(3).ok_or(Error::Exhausted)?,
        first_log_block: witness
            .first_log_block
            .checked_add(SINGLE_IMAGE_LOG_BLOCKS)
            .ok_or(Error::Exhausted)?,
        ..witness
    })
}

/// Credit one quantum measured by the current CPU0 owner. Before the first
/// append, check the full witness/effect extent and the current durable view.
/// Charge the caller's monotonic accumulator only on a confirmed result.
pub fn advance_online_age<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mount: &mut MountEvidence,
    boot_epoch: u64,
    elapsed_ns: u64,
    page: &mut Page,
) -> Result<Option<OnlineAgeCommit>, Error> {
    if elapsed_ns < ONLINE_AGE_QUANTUM_NS {
        return Ok(None);
    }
    if boot_epoch == 0
        || mount.boot.boot_epoch != boot_epoch
        || !mount.boot.matches(&mount.security)
    {
        return Err(Error::Stale);
    }
    let evidence = writer.evidence().ok_or(Error::Unknown)?;
    if evidence.superblock.fs_uuid != mount.boot.fs_uuid {
        return Err(Error::Stale);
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
    writer.read_committed(boot_home, page)?;
    if BootEpochStoreV1::decode(page)? != mount.boot {
        return Err(Error::Stale);
    }
    let snapshots = mount.snapshot.as_mut().ok_or(Error::Unauthorized)?;
    snapshots.verify_current(page, |home, out| writer.read_committed(home, out))?;
    let before = snapshots.protection.ok_or(Error::Busy)?;
    if ProtectionRecord::decode(page)? != before {
        return Err(Error::Stale);
    }
    let after = successor(before)?;
    let extent = writer.prepare(3)?;
    writer.verify_append_extent(extent)?;
    let witness = writer.prepare(1)?;
    let effect = effect_after(witness)?;
    writer.append(
        witness,
        &[RedoImage {
            home: SNAPSHOT_PROTECTION_BLOCK,
            contents: page,
        }],
        |_| Ok(()),
    )?;
    // An unsuccessful effect after the durable witness requires the same
    // cold reconciliation as another interrupted multi-group operation.
    after.encode(page).map_err(|_| Error::Unknown)?;
    writer
        .append(
            effect,
            &[RedoImage {
                home: SNAPSHOT_PROTECTION_BLOCK,
                contents: page,
            }],
            |_| Ok(()),
        )
        .map_err(|_| Error::Unknown)?;
    snapshots.protection = Some(after);
    snapshots.protection_sha256 = Sha256::digest(page).into();
    Ok(Some(OnlineAgeCommit {
        online_age_ns: after.online_age_ns,
        commit_lsn: effect.commit_lsn,
    }))
}

/// An isolated witness/effect pair owned by the authorized journal reader.
/// A torn effect leaves the independently checked previous age in force.
#[derive(Default)]
pub struct OnlineAgeReplay {
    before: Option<ProtectionRecord>,
    witness: Option<RedoTransaction>,
    collecting: Option<RedoTransaction>,
    committed: Option<OnlineAgeCommit>,
}

impl OnlineAgeReplay {
    pub const fn starts(tx: RedoTransaction, home: u32) -> bool {
        tx.log_blocks == SINGLE_IMAGE_LOG_BLOCKS && home == SNAPSHOT_PROTECTION_BLOCK
    }

    pub const fn touched(&self) -> bool {
        self.before.is_some()
    }

    pub const fn awaiting_effect(&self) -> bool {
        self.witness.is_some() && self.committed.is_none()
    }

    pub const fn committed_age(&self) -> Option<OnlineAgeCommit> {
        self.committed
    }

    pub fn image(
        &mut self,
        tx: RedoTransaction,
        index: u32,
        home: u32,
        page: &Page,
    ) -> Result<(), Error> {
        if !Self::starts(tx, home)
            || index != 0
            || self.collecting.is_some()
            || self.committed.is_some()
        {
            return Err(Error::Unauthorized);
        }
        let record = ProtectionRecord::decode(page)?;
        if record.fs_uuid != tx.fs_uuid {
            return Err(Error::Conflict);
        }
        if let Some(witness) = self.witness {
            if tx != effect_after(witness)?
                || record != successor(self.before.ok_or(Error::Conflict)?)?
            {
                return Err(Error::Conflict);
            }
        } else {
            self.before = Some(record);
        }
        self.collecting = Some(tx);
        Ok(())
    }

    pub fn finish(&mut self, committed: bool) -> Result<(), Error> {
        let Some(tx) = self.collecting.take() else {
            return Ok(());
        };
        if !committed {
            if self.witness.is_none() {
                self.before = None;
            }
        } else if self.witness.is_none() {
            self.witness = Some(tx);
        } else {
            let after = successor(self.before.ok_or(Error::Conflict)?)?;
            self.committed = Some(OnlineAgeCommit {
                online_age_ns: after.online_age_ns,
                commit_lsn: tx.commit_lsn,
            });
        }
        Ok(())
    }

    pub fn verify(&self, raw: &Page, mounted: &MountedSnapshots) -> Result<(), Error> {
        if self.collecting.is_some() {
            return Err(Error::Conflict);
        }
        let Some(before) = self.before else {
            return Ok(());
        };
        let after = if self.committed.is_some() {
            successor(before)?
        } else {
            before
        };
        let physical = ProtectionRecord::decode(raw)?;
        if (physical != before && physical != after) || mounted.protection != Some(after) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::file_media_unified_v1::protection_candidate::RestorePhase;

    #[test]
    fn effect_has_exact_time_and_preserves_open_authority() {
        let before = ProtectionRecord {
            fs_uuid: [1; 16],
            object_generation: 4,
            protection_generation: 2,
            live_view_epoch: 3,
            online_age_ns: 7,
            retention_deadlines: [120_000_000_000; 8],
            writes_open: true,
            restore_phase: RestorePhase::Idle,
            cleanup_frozen: false,
            reopen_proof_digest: [1; 32],
            restore_obligation_digest: [0; 32],
        };
        let after = ProtectionRecord {
            online_age_ns: before.online_age_ns + ONLINE_AGE_QUANTUM_NS,
            object_generation: before.object_generation + 1,
            ..before
        };
        assert_eq!(successor(before), Ok(after));
        assert_eq!(
            successor(ProtectionRecord {
                online_age_ns: u64::MAX,
                ..before
            }),
            Err(Error::Exhausted)
        );
        assert_eq!(
            successor(ProtectionRecord {
                object_generation: u64::MAX,
                ..before
            }),
            Err(Error::Exhausted)
        );

        let witness = RedoTransaction {
            fs_uuid: before.fs_uuid,
            log_epoch: 4,
            txid: 5,
            begin_lsn: 12,
            commit_lsn: 14,
            first_log_block: 8,
            log_blocks: SINGLE_IMAGE_LOG_BLOCKS,
        };
        let effect = effect_after(witness).unwrap();
        let mut replay = OnlineAgeReplay::default();
        let mut page = [0; SUPER_BYTES];
        before.encode(&mut page).unwrap();
        replay
            .image(witness, 0, SNAPSHOT_PROTECTION_BLOCK, &page)
            .unwrap();
        replay.finish(true).unwrap();
        for wrong in [
            before,
            ProtectionRecord {
                online_age_ns: after.online_age_ns + 1,
                ..after
            },
            ProtectionRecord {
                protection_generation: 3,
                ..after
            },
            ProtectionRecord {
                cleanup_frozen: true,
                ..after
            },
        ] {
            wrong.encode(&mut page).unwrap();
            assert_eq!(
                replay.image(effect, 0, SNAPSHOT_PROTECTION_BLOCK, &page),
                Err(Error::Conflict)
            );
        }
        after.encode(&mut page).unwrap();
        let nonadjacent = RedoTransaction {
            first_log_block: effect.first_log_block + 4,
            ..effect
        };
        assert_eq!(
            replay.image(nonadjacent, 0, SNAPSHOT_PROTECTION_BLOCK, &page),
            Err(Error::Conflict)
        );
        replay
            .image(effect, 0, SNAPSHOT_PROTECTION_BLOCK, &page)
            .unwrap();
        replay.finish(true).unwrap();
        assert_eq!(
            replay.committed_age(),
            Some(OnlineAgeCommit {
                online_age_ns: after.online_age_ns,
                commit_lsn: effect.commit_lsn
            })
        );
    }
}
