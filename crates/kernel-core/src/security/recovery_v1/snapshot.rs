//! Replay ordered, independently authorized protection admissions and settlements.
//! Cold replay restores receipt custody while the live write gate stays closed.

use super::snapshot_restore::VerifiedRestore;
use super::{BLOCK, Error, RedoTransaction, SuperblockV1};
use crate::security::{
    epoch_redo_v0199::EpochBlockIo,
    file_media_unified_v1::{
        SNAP_CONTROL_CACHE_KIB, SNAP_OP_FREEZE_SET, SNAP_OP_OPEN_WRITES, SNAP_OP_RESTORE,
        SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_PROTECTION_BLOCK, SNAPSHOT_REQUEST_START,
        catalog_candidate::CatalogEntry,
        protection_candidate::{ProtectionRecord, RestorePhase},
        request_store::{
            RECORD_BYTES, RequestRecord, RequestState, RequestStoreHeader, record_location,
            record_partition,
        },
    },
    file_mount_v1::MountedSnapshots,
    snapshot_protection_tx_v1::{frozen_protection, opened_protection},
    snapshot_service_v4::{FileReqKey, Operation, RECOVERY_SLOT, SnapshotKey, request_digest},
};
use sha2::{Digest, Sha256};

// BEGIN, two two-block REDO images, COMMIT.
const GROUP_BLOCKS: u32 = 1 + 2 * 2 + 1;
// The reassertion changes no raw request or header bytes.
const RESUME_BLOCKS: u32 = 1 + 2 + 1;
type Page = [u8; BLOCK];

struct Admission {
    header: Option<RequestStoreHeader>,
    pending: RequestRecord,
    record_home: u32,
    record_offset: usize,
    prior_page_digest: [u8; 32],
    pending_page_digest: [u8; 32],
    restore: Option<RestoreProof>,
    prior_open: Option<OpenProof>,
}

struct RestoreProof {
    source: SnapshotKey,
    log_epoch: u64,
    commit_lsn: u64,
    live_view_epoch: u64,
    digest: [u8; 32],
}

struct OpenProof {
    source: SnapshotKey,
    log_epoch: u64,
    commit_lsn: u64,
    live_view_epoch: u64,
    cleanup_frozen: bool,
    digest: [u8; 32],
}

struct Settlement {
    terminal: RequestRecord,
    page_digest: [u8; 32],
}

struct Effect {
    settlement: Settlement,
    protection: ProtectionRecord,
}

struct CommittedOpen {
    admission: Admission,
    effect: Effect,
}

enum ImagePrefix {
    Header(RequestStoreHeader),
    Admission(Admission),
    Settlement(Settlement),
    Effect(Effect),
}

/// The verified journal's observer owns a single staged prefix. Exact active
/// and retired log geometry is still checked by the surrounding journal.
#[derive(Default)]
pub struct ProtectionReplay {
    prefix: Option<ImagePrefix>,
    admission: Option<(Admission, bool)>,
    effect: Option<(Effect, bool)>,
    previous: Option<CommittedOpen>,
    settlement_blocked: bool,
}

const _: () = assert!(
    core::mem::size_of::<ProtectionReplay>() + core::mem::size_of::<MountedSnapshots>()
        <= SNAP_CONTROL_CACHE_KIB as usize * 1024
);

impl ProtectionReplay {
    pub const fn is_snapshot_home(home: u32) -> bool {
        home >= SNAPSHOT_CATALOG_BLOCK && home <= SNAPSHOT_PROTECTION_BLOCK
    }

    pub const fn in_progress(&self) -> bool {
        self.prefix.is_some()
    }

    pub const fn touched(&self) -> bool {
        self.previous.is_some() || self.admission.is_some() || self.in_progress()
    }

    pub fn role_restart(&mut self) -> Result<(), Error> {
        if self.in_progress() {
            return Err(Error::Conflict);
        }
        if self.admission.is_some() && self.effect.is_none() {
            self.settlement_blocked = true;
        }
        Ok(())
    }

    pub fn committed_operation(&self) -> Option<(u16, u64)> {
        self.effect
            .as_ref()
            .filter(|(_, committed)| *committed)
            .map(|(effect, _)| effect)
            .or_else(|| self.previous.as_ref().map(|open| &open.effect))
            .map(|effect| {
                let receipt = effect.settlement.terminal;
                (receipt.operation, receipt.commit_lsn)
            })
    }

    pub fn allows_file_replay(&self) -> bool {
        !self.touched() || self.has_committed_open()
    }

    pub fn has_committed_open(&self) -> bool {
        self.effect.as_ref().is_some_and(|(effect, committed)| {
            *committed && effect.settlement.terminal.operation == SNAP_OP_OPEN_WRITES
        })
    }

    pub fn image(
        &mut self,
        tx: RedoTransaction,
        index: u32,
        home: u32,
        page: &Page,
        principal_generation: u64,
    ) -> Result<(), Error> {
        if !matches!(tx.log_blocks, GROUP_BLOCKS | RESUME_BLOCKS) || self.settlement_blocked {
            return Err(Error::Unauthorized);
        }
        if index == 0 && self.effect.is_some() {
            self.start_freeze_after_open()?;
        }
        if self.effect.is_some() {
            return Err(Error::Unauthorized);
        }
        self.prefix =
            Some(match (index, self.prefix.take(), &self.admission) {
                (0, None, None)
                    if tx.log_blocks == GROUP_BLOCKS && home == SNAPSHOT_REQUEST_START =>
                {
                    let header = RequestStoreHeader::decode(page)?.ok_or(Error::Conflict)?;
                    if header.fs_uuid != tx.fs_uuid || header.generation <= 1 {
                        return Err(Error::Conflict);
                    }
                    ImagePrefix::Header(header)
                }
                (0, None, None) if tx.log_blocks == RESUME_BLOCKS => ImagePrefix::Admission(
                    read_admission(tx.fs_uuid, None, home, page, principal_generation)?,
                ),
                (1, Some(ImagePrefix::Header(header)), None) => ImagePrefix::Admission(
                    read_admission(tx.fs_uuid, Some(header), home, page, principal_generation)?,
                ),
                (0, None, Some((admission, true)))
                    if tx.log_blocks == GROUP_BLOCKS && home == admission.record_home =>
                {
                    let at = admission.record_offset;
                    let row = RequestRecord::decode(&page[at..at + RECORD_BYTES])?;
                    admission.pending.permits_transition(&row)?;
                    if row.state != RequestState::Done
                        || (row.key.fs_uuid, row.log_epoch, row.txid, row.commit_lsn)
                            != (tx.fs_uuid, tx.log_epoch, tx.txid, tx.commit_lsn)
                    {
                        return Err(Error::Conflict);
                    }
                    // Only the admitted row can change. All seven sibling
                    // receipts, including retired ones, keep their exact bytes.
                    let mut pending = [0; RECORD_BYTES];
                    admission.pending.encode(&mut pending)?;
                    if row_digest(page, at, &pending) != admission.pending_page_digest {
                        return Err(Error::Conflict);
                    }
                    ImagePrefix::Settlement(Settlement {
                        terminal: row,
                        page_digest: digest(page),
                    })
                }
                (1, Some(ImagePrefix::Settlement(settlement)), Some((admission, true)))
                    if home == SNAPSHOT_PROTECTION_BLOCK =>
                {
                    let protection = ProtectionRecord::decode(page)?;
                    let terminal = settlement.terminal;
                    let (prior_generation, restore) = protection_binding(&admission.pending)?;
                    let result_generation =
                        u64::from_le_bytes(terminal.payload()[..8].try_into().unwrap());
                    let cleanup = u32::from_le_bytes(terminal.payload()[8..12].try_into().unwrap());
                    if protection.fs_uuid != tx.fs_uuid
                        || protection.object_generation <= 1
                        || prior_generation.checked_add(1) != Some(protection.protection_generation)
                        || protection.protection_generation != result_generation
                        || u32::from(protection.cleanup_frozen) != cleanup
                    {
                        return Err(Error::Conflict);
                    }
                    if restore.is_some() {
                        if !protection.writes_open
                            || protection.restore_phase != RestorePhase::Idle
                            || protection.live_view_epoch != terminal.new_live_view_epoch
                            || protection.reopen_proof_digest != terminal.result_digest
                        {
                            return Err(Error::Conflict);
                        }
                    } else if !protection.cleanup_frozen
                        || protection.writes_open
                        || protection.restore_phase == RestorePhase::Prepared
                    {
                        return Err(Error::Conflict);
                    }
                    ImagePrefix::Effect(Effect {
                        settlement,
                        protection,
                    })
                }
                _ => return Err(Error::Unauthorized),
            });
        if let (Some(previous), Some(ImagePrefix::Admission(next))) = (&self.previous, &self.prefix)
        {
            if next.pending.operation != SNAP_OP_FREEZE_SET
                || next.prior_page_digest != previous.effect.settlement.page_digest
                || next.header.is_none()
                || !prior_header_matches(
                    &previous.admission,
                    predecessor_header(next.header.ok_or(Error::Conflict)?)?,
                    true,
                )
            {
                return Err(Error::Conflict);
            }
            if let Operation::FreezeSet {
                protection_generation,
                ..
            } = Operation::decode(next.pending.operation, next.pending.payload())?
                && protection_generation != previous.effect.protection.protection_generation
            {
                return Err(Error::Stale);
            }
        }
        Ok(())
    }

    fn start_freeze_after_open(&mut self) -> Result<(), Error> {
        if self.previous.is_some() || self.prefix.is_some() {
            return Err(Error::Unauthorized);
        }
        let (effect, true) = self.effect.take().ok_or(Error::Conflict)? else {
            return Err(Error::Unknown);
        };
        let (admission, true) = self.admission.take().ok_or(Error::Conflict)? else {
            return Err(Error::Conflict);
        };
        if effect.settlement.terminal.operation != SNAP_OP_OPEN_WRITES {
            return Err(Error::Unauthorized);
        }
        self.previous = Some(CommittedOpen { admission, effect });
        Ok(())
    }

    pub fn finish(&mut self, committed: bool, retiring: bool) -> Result<(), Error> {
        match self.prefix.take() {
            None => {}
            Some(ImagePrefix::Admission(admission)) => {
                self.admission = Some((admission, committed))
            }
            Some(ImagePrefix::Effect(effect)) => self.effect = Some((effect, committed)),
            Some(ImagePrefix::Header(_)) if !committed => {}
            Some(ImagePrefix::Settlement(_)) if !committed => {}
            // An obsolete, already checkpointed extent can have lost part
            // of its newest transaction during backwards retirement.
            Some(_) if retiring && !committed => {}
            Some(_) => {
                return Err(if committed {
                    Error::Conflict
                } else {
                    Error::Unknown
                });
            }
        }
        Ok(())
    }

    /// Verify a committed overlay against the protected prior checkpoint and
    /// its retained RESTORE result. On a cut during checkpoint the raw homes
    /// can be either prior or the exact committed after-images. Prepared
    /// after-images never qualify as either kind of committed home.
    pub fn verify(
        &self,
        io: &mut impl EpochBlockIo,
        checkpoint: SuperblockV1,
        mounted: Option<&MountedSnapshots>,
        page: &mut Page,
        file_changed_before_protection: bool,
    ) -> Result<(), Error> {
        let previous = self.previous.as_ref();
        let (admission, admitted, effect, before) = match (&self.admission, previous) {
            (Some((admission, admitted)), previous) => (
                admission,
                *admitted,
                self.effect.as_ref().map(|(effect, _)| effect),
                previous,
            ),
            (None, Some(previous)) => (&previous.admission, true, Some(&previous.effect), None),
            (None, None) => return Ok(()),
        };
        let committed_effect = effect.filter(|_| {
            self.admission.is_none()
                || self
                    .effect
                    .as_ref()
                    .is_some_and(|(_, committed)| *committed)
        });
        let mounted = mounted.ok_or(Error::Conflict)?;
        if mounted.writes_open() {
            return Err(Error::Conflict);
        }

        io.read(SNAPSHOT_REQUEST_START, page)?;
        let materialized = RequestStoreHeader::decode(page)?.ok_or(Error::Conflict)?;
        if !replay_header_matches(admission, materialized, admitted)?
            && !match before {
                Some(older) => replay_header_matches(&older.admission, materialized, true)?,
                None => false,
            }
        {
            return Err(Error::Conflict);
        }

        io.read(admission.record_home, page)?;
        let physical = digest(page);
        let pending_exists = admitted || admission.header.is_none();
        if !(admission.header.is_some() && physical == admission.prior_page_digest)
            && !(pending_exists && physical == admission.pending_page_digest)
            && !committed_effect.is_some_and(|effect| effect.settlement.page_digest == physical)
            && !before.is_some_and(|older| {
                older.admission.prior_page_digest == physical && older.admission.header.is_some()
                    || older.admission.pending_page_digest == physical
                    || older.effect.settlement.page_digest == physical
            })
        {
            return Err(Error::Conflict);
        }

        let visible = mounted.protection.ok_or(Error::Conflict)?;
        if mounted.requests.nonterminal != usize::from(pending_exists && committed_effect.is_none())
        {
            return Err(Error::Conflict);
        }
        io.read(SNAPSHOT_PROTECTION_BLOCK, page)?;
        let materialized = ProtectionRecord::decode(page)?;
        let (generation, restore_key) = protection_binding(&admission.pending)?;
        if restore_key.is_some() {
            if before.is_some() || file_changed_before_protection {
                return Err(Error::Conflict);
            }
            let prior = verify_open_predecessor(checkpoint, mounted, admission, effect, visible)?;
            if visible != committed_effect.map_or(prior, |effect| effect.protection)
                || mounted.has_open_proof() != committed_effect.is_some()
                || materialized != prior
                    && !committed_effect.is_some_and(|effect| effect.protection == materialized)
            {
                return Err(Error::Conflict);
            }
            return Ok(());
        }

        if let Some(older) = before {
            if file_changed_before_protection {
                return Err(Error::Conflict);
            }
            let opened = older.effect.protection;
            let original = verify_open_predecessor(
                checkpoint,
                mounted,
                &older.admission,
                Some(&older.effect),
                opened,
            )?;
            if opened.protection_generation != generation
                || effect.is_some_and(|effect| frozen_protection(opened) != Ok(effect.protection))
                || visible != committed_effect.map_or(opened, |effect| effect.protection)
                || materialized != original
                    && materialized != opened
                    && !committed_effect.is_some_and(|effect| effect.protection == materialized)
            {
                return Err(Error::Conflict);
            }
            return Ok(());
        }

        // A checkpointed OPEN proof remains in the same recovery receipt
        // page. If replay has already materialized FREEZE, those receipts
        // independently distinguish the formerly open gate from an idle
        // closed predecessor. This allows only earlier ordinary file redo.
        let prior = if let Some(open) = admission
            .prior_open
            .as_ref()
            .filter(|open| open.live_view_epoch == visible.live_view_epoch)
        {
            if open.log_epoch >= checkpoint.log_epoch
                || open.commit_lsn > checkpoint.checkpoint_lsn
                || !covered_source(mounted, open.source)
            {
                return Err(Error::Conflict);
            }
            let mut prior = visible;
            if let Some(frozen) = committed_effect {
                prior.object_generation = frozen
                    .protection
                    .object_generation
                    .checked_sub(1)
                    .ok_or(Error::Conflict)?;
                prior.protection_generation = generation;
                prior.cleanup_frozen = open.cleanup_frozen;
                prior.writes_open = true;
                prior.reopen_proof_digest = open.digest;
            }
            if prior.protection_generation != generation
                || prior.restore_phase != RestorePhase::Idle
                || !prior.writes_open
                || prior.cleanup_frozen != open.cleanup_frozen
                || prior.live_view_epoch != open.live_view_epoch
                || prior.reopen_proof_digest != open.digest
            {
                return Err(Error::Conflict);
            }
            prior
        } else {
            if file_changed_before_protection || materialized.writes_open {
                return Err(Error::Conflict);
            }
            if committed_effect.is_some_and(|effect| effect.protection == materialized)
                && visible == materialized
            {
                return Ok(());
            }
            materialized
        };
        if visible != committed_effect.map_or(prior, |effect| effect.protection)
            || materialized != prior
                && !committed_effect.is_some_and(|effect| effect.protection == materialized)
            || prior.protection_generation != generation
            || effect.is_some_and(|after| frozen_protection(prior) != Ok(after.protection))
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Extend a fully verified RESTORE prefix with one independently
    /// admitted OPEN. The final home census may also include later file redo.
    pub fn verify_after_restore(
        &self,
        checkpoint: SuperblockV1,
        mounted: &MountedSnapshots,
        restore: &VerifiedRestore,
        page: &mut Page,
    ) -> Result<(), Error> {
        let (admission, admitted) = self.admission.as_ref().ok_or(Error::Conflict)?;
        let terminal = restore.terminal.ok_or(Error::Conflict)?;
        let (generation, key) = protection_binding(&admission.pending)?;
        if self.previous.is_some()
            || key != Some(terminal.key)
            || terminal.log_epoch != checkpoint.log_epoch
            || terminal.commit_lsn <= checkpoint.checkpoint_lsn
            || admission.pending.old_live_view_epoch != terminal.new_live_view_epoch
            || generation != restore.protection.protection_generation
            || admission.record_home != restore.row_home
            || admission.prior_page_digest != restore.row_sha256
        {
            return Err(Error::Conflict);
        }
        let header = admission.header.ok_or(Error::Conflict)?;
        predecessor_header(header)?.encode(page)?;
        if digest(page) != restore.header_sha256 {
            return Err(Error::Conflict);
        }
        let mut visible = restore.protection;
        let mut open = false;
        if let Some((effect, committed)) = &self.effect {
            let receipt = effect.settlement.terminal;
            let mut expected = opened_protection(restore.protection)?;
            expected.reopen_proof_digest = receipt.result_digest;
            if receipt.commit_lsn <= terminal.commit_lsn || effect.protection != expected {
                return Err(Error::Conflict);
            }
            if *committed {
                visible = expected;
                open = true;
            }
        }
        if mounted.protection != Some(visible)
            || mounted.completed_restore() != Some(&terminal)
            || mounted.requests.generation
                != if *admitted {
                    header.generation
                } else {
                    restore.header_generation
                }
            || mounted.requests.nonterminal != usize::from(*admitted && !open)
            || mounted.has_open_proof() != open
            || mounted.writes_open()
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn verify_open_predecessor(
    checkpoint: SuperblockV1,
    mounted: &MountedSnapshots,
    admission: &Admission,
    effect: Option<&Effect>,
    visible: ProtectionRecord,
) -> Result<ProtectionRecord, Error> {
    let (generation, restore_key) = protection_binding(&admission.pending)?;
    let restore = admission.restore.as_ref().ok_or(Error::Conflict)?;
    if restore_key.is_none()
        || restore.live_view_epoch != admission.pending.old_live_view_epoch
        || restore.commit_lsn > checkpoint.checkpoint_lsn
        || restore.log_epoch >= checkpoint.log_epoch
        || !covered_source(mounted, restore.source)
    {
        return Err(Error::Conflict);
    }
    let prior = match effect {
        Some(effect) => ProtectionRecord {
            object_generation: effect
                .protection
                .object_generation
                .checked_sub(1)
                .ok_or(Error::Conflict)?,
            protection_generation: generation,
            restore_phase: RestorePhase::RestoredFrozen,
            writes_open: false,
            restore_obligation_digest: restore.digest,
            reopen_proof_digest: [0; 32],
            ..effect.protection
        },
        None => visible,
    };
    if prior.live_view_epoch != restore.live_view_epoch
        || prior.protection_generation != generation
        || prior.restore_phase != RestorePhase::RestoredFrozen
        || prior.restore_obligation_digest != restore.digest
    {
        return Err(Error::Conflict);
    }
    Ok(prior)
}

fn covered_source(mounted: &MountedSnapshots, source: SnapshotKey) -> bool {
    mounted.catalog.as_ref().is_some_and(|catalog| {
        catalog.has_periodic_coverage()
            && matches!(catalog.entries.get(source.slot as usize),
                Some(CatalogEntry::Active(entry))
                    if entry.identity.snapshot_id == source.snapshot_id
                        && entry.identity.slot_generation == source.slot_generation)
    })
}

fn predecessor_header(mut header: RequestStoreHeader) -> Result<RequestStoreHeader, Error> {
    header.generation = header.generation.checked_sub(1).ok_or(Error::Conflict)?;
    let mark = &mut header.watermarks[RECOVERY_SLOT as usize];
    mark.highest_accepted_seq = mark
        .highest_accepted_seq
        .checked_sub(1)
        .ok_or(Error::Conflict)?;
    Ok(header)
}

fn prior_header_matches(
    admission: &Admission,
    materialized: RequestStoreHeader,
    committed: bool,
) -> bool {
    if let Some(header) = admission.header {
        committed && materialized == header
    } else {
        let key = admission.pending.key;
        let mark = materialized.watermarks[RECOVERY_SLOT as usize];
        materialized.fs_uuid == key.fs_uuid
            && materialized.generation > 1
            && mark.client_generation == key.client_generation
            && mark.highest_accepted_seq == key.request_seq
    }
}

fn replay_header_matches(
    admission: &Admission,
    materialized: RequestStoreHeader,
    admitted: bool,
) -> Result<bool, Error> {
    if let Some(header) = admission.header
        && materialized == predecessor_header(header)?
    {
        return Ok(true);
    }
    Ok(prior_header_matches(admission, materialized, admitted))
}

fn digest(page: &Page) -> [u8; 32] {
    Sha256::digest(page).into()
}

fn row_digest(page: &Page, at: usize, row: &[u8; RECORD_BYTES]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(&page[..at]);
    digest.update(row);
    digest.update(&page[at + RECORD_BYTES..]);
    digest.finalize().into()
}

fn protection_binding(record: &RequestRecord) -> Result<(u64, Option<FileReqKey>), Error> {
    if record.state != RequestState::Pending
        || !matches!(record.operation, SNAP_OP_FREEZE_SET | SNAP_OP_OPEN_WRITES)
    {
        return Err(Error::Unauthorized);
    }
    match Operation::decode(record.operation, record.payload())? {
        Operation::FreezeSet {
            protection_generation,
            ..
        } => Ok((protection_generation, None)),
        Operation::OpenWrites {
            protection_generation,
            restore,
        } => Ok((protection_generation, Some(restore))),
        _ => Err(Error::Unauthorized),
    }
}

fn read_admission(
    fs_uuid: [u8; 16],
    header: Option<RequestStoreHeader>,
    home: u32,
    page: &Page,
    principal_generation: u64,
) -> Result<Admission, Error> {
    let first = record_partition(RECOVERY_SLOT).ok_or(Error::Invalid)?.start;
    if record_location(first)?.0 != home {
        return Err(Error::Unauthorized);
    }
    let mark = header.map(|header| header.watermarks[RECOVERY_SLOT as usize]);
    let mut pending = None;
    for (at, bytes) in page.chunks_exact(RECORD_BYTES).enumerate() {
        if bytes.iter().all(|&byte| byte == 0) {
            continue;
        }
        let record = RequestRecord::decode(bytes)?;
        if record.key.fs_uuid != fs_uuid || record.key.client_slot != RECOVERY_SLOT {
            return Err(Error::Unauthorized);
        }
        if !record.state.terminal() {
            protection_binding(&record)?;
            if record.key.client_generation != principal_generation
                || mark.is_some_and(|mark| {
                    record.key.client_generation != mark.client_generation
                        || record.key.request_seq != mark.highest_accepted_seq
                })
                || pending.replace((record, at * RECORD_BYTES)).is_some()
            {
                return Err(Error::Conflict);
            }
        }
    }
    let (pending, record_offset) = pending.ok_or(Error::Conflict)?;
    let (generation, restore_key) = protection_binding(&pending)?;
    let restore = restore_key
        .map(|key| restore_proof(page, |row| row.key == key))
        .transpose()?
        .flatten()
        .map(|(_, proof)| proof);
    let prior_open = if restore_key.is_none() {
        retained_open(page, generation)?
    } else {
        None
    };
    Ok(Admission {
        header,
        pending,
        record_home: home,
        record_offset,
        prior_page_digest: row_digest(page, record_offset, &[0; RECORD_BYTES]),
        pending_page_digest: digest(page),
        restore,
        prior_open,
    })
}

fn restore_proof(
    page: &Page,
    mut eligible: impl FnMut(&RequestRecord) -> bool,
) -> Result<Option<(FileReqKey, RestoreProof)>, Error> {
    let mut restore = None;
    for bytes in page
        .chunks_exact(RECORD_BYTES)
        .filter(|bytes| bytes.iter().any(|&b| b != 0))
    {
        let row = RequestRecord::decode(bytes)?;
        if row.operation == SNAP_OP_RESTORE && row.state == RequestState::Done && eligible(&row) {
            let proof = RestoreProof {
                source: row.snapshot_key.ok_or(Error::Conflict)?,
                log_epoch: row.log_epoch,
                commit_lsn: row.commit_lsn,
                live_view_epoch: row.new_live_view_epoch,
                digest: row.result_digest,
            };
            if restore.replace((row.key, proof)).is_some() {
                return Err(Error::Conflict);
            }
        }
    }
    Ok(restore)
}

fn retained_open(page: &Page, generation: u64) -> Result<Option<OpenProof>, Error> {
    let mut opened = None;
    for bytes in page
        .chunks_exact(RECORD_BYTES)
        .filter(|bytes| bytes.iter().any(|&b| b != 0))
    {
        let row = RequestRecord::decode(bytes)?;
        if row.state != RequestState::Done
            || row.operation != SNAP_OP_OPEN_WRITES
            || u64::from_le_bytes(row.payload()[..8].try_into().unwrap()) != generation
        {
            continue;
        }
        let (restore_key, restore) = restore_proof(page, |restore| {
            restore.new_live_view_epoch == row.new_live_view_epoch
        })?
        .ok_or(Error::Conflict)?;
        let mut body = [0; 48];
        let before = generation
            .checked_sub(1)
            .filter(|&value| value != 0)
            .ok_or(Error::Conflict)?;
        body[..8].copy_from_slice(&before.to_le_bytes());
        body[8..44].copy_from_slice(&restore_key.encode()?);
        if row.request_digest
            != request_digest(SNAP_OP_OPEN_WRITES, row.key, row.new_live_view_epoch, &body)?
            || restore.commit_lsn >= row.commit_lsn
            || restore.log_epoch > row.log_epoch
        {
            return Err(Error::Conflict);
        }
        let proof = OpenProof {
            source: restore.source,
            log_epoch: row.log_epoch,
            commit_lsn: row.commit_lsn,
            live_view_epoch: row.new_live_view_epoch,
            cleanup_frozen: row.payload()[8] == 1,
            digest: row.result_digest,
        };
        if opened.replace(proof).is_some() {
            return Err(Error::Conflict);
        }
    }
    Ok(opened)
}
