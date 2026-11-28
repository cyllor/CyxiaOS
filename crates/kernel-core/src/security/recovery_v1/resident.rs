//! Exact, exclusively owned resident journal and interruption-safe retirement.

use super::{
    BLOCK, END, EpochBlockIo, Error, FIRST, Header, OLD_CONTINUATION, OLD_RECORD, RecoveryEvidence,
    RecoveryWorkspace, RedoTransaction, RedoWriter, Row, Sha256, SuperblockV1, after_image_home,
    begin_count, checkpoint_scanned, has_later_log_header, hash, read_exact_image, read_record,
    read_record_with_preparation, same_superblocks, u16at, u32at, u64at, verify_commit,
};
use crate::security::{
    file_index_v0199::{FileStreamIndexV4, STREAMS_PER_GROUP},
    file_media_v0199::{BLOCK_COUNT, FileReceiptV4, RECEIPT_BYTES, probe_snapshot_media_pair},
    file_receipt_store_v0199::{RECEIPT_STORE_BYTES, home_closure},
};
use sha2::Digest;

#[path = "snapshot.rs"]
pub mod snapshot;
#[path = "snapshot_gc.rs"]
pub mod snapshot_gc;
#[path = "snapshot_restore.rs"]
pub mod snapshot_restore;

/// Exactly one bulk snapshot transaction family can own an active journal
/// prefix. Protection replay remains independent for RESTORE successors.
#[derive(Default)]
pub enum BulkSnapshotReplay {
    #[default]
    None,
    Restore(snapshot_restore::RestoreReplay),
    Gc(snapshot_gc::GcReplay),
    Expiration(snapshot_gc::ExpirationReplay),
}

impl BulkSnapshotReplay {
    pub fn finish(&mut self, committed: bool) -> Result<(), Error> {
        let retained = match self {
            Self::None => false,
            Self::Restore(replay) => {
                replay.finish(committed)?;
                replay.touched()
            }
            Self::Gc(replay) => {
                replay.finish(committed)?;
                replay.touched()
            }
            Self::Expiration(replay) => {
                replay.finish(committed)?;
                replay.touched()
            }
        };
        if !retained {
            *self = Self::None;
        }
        Ok(())
    }
}

const _: () = {
    use crate::security::{
        file_media_unified_v1::SNAP_CONTROL_CACHE_KIB, file_mount_v1::MountedSnapshots,
        snapshot_online_age_v1::OnlineAgeReplay,
    };
    use core::mem::size_of;

    assert!(
        size_of::<BulkSnapshotReplay>()
            + size_of::<snapshot::ProtectionReplay>()
            + size_of::<OnlineAgeReplay>()
            + size_of::<MountedSnapshots>()
            <= SNAP_CONTROL_CACHE_KIB as usize * 1024
    );
};

/// Classify the first block before selecting the active or checkpointed
/// inspection path. The entire extent is independently verified by inspect.
pub fn head_epoch(raw: &[u8; BLOCK]) -> Result<Option<u64>, Error> {
    if raw.iter().all(|&byte| byte == 0) {
        return Ok(None);
    }
    if u32at(raw, 0) != super::MAGIC || u16at(raw, 6) != 1 || !has_later_log_header(raw, 0) {
        return Err(Error::Conflict);
    }
    Ok(Some(u64at(raw, 32)))
}

/// A structurally verified transaction cursor and the complete images on its
/// exact contiguous extent. A preparation has no COMMIT and is never replayed.
pub enum Record<'a> {
    Begin(RedoTransaction),
    Image {
        home: u32,
        contents: &'a [u8; BLOCK],
    },
    End {
        committed: bool,
    },
}

pub struct Journal<'a, I> {
    io: &'a mut I,
    work: &'a mut RecoveryWorkspace,
    checkpoint: SuperblockV1,
    extent_end: u32,
    preparation: Option<u32>,
    retired: bool,
}

impl<'a, I: EpochBlockIo> Journal<'a, I> {
    /// The selected checkpoint is independently authorized by the caller.
    /// If `prior` is supplied, the extent is obsolete and this session can
    /// only retire it. Visit every available image before any media mutation.
    pub fn inspect(
        io: &'a mut I,
        work: &'a mut RecoveryWorkspace,
        checkpoint: SuperblockV1,
        prior: Option<SuperblockV1>,
        observe: impl FnMut(Record<'_>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::inspect_extent(io, work, checkpoint, prior, None, observe)
    }

    fn inspect_extent(
        io: &'a mut I,
        work: &'a mut RecoveryWorkspace,
        checkpoint: SuperblockV1,
        prior: Option<SuperblockV1>,
        authored_end: Option<u32>,
        mut observe: impl FnMut(Record<'_>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        work.evidence = None;
        work.count = 0;
        work.obsolete.fill(0);
        work.resident_begins.fill(0);
        io.read(0, &mut work.first)?;
        io.read(1, &mut work.second)?;
        let selected = probe_snapshot_media_pair(&work.first, &work.second)?;
        let first = SuperblockV1::decode(&work.first)?;
        let second = SuperblockV1::decode(&work.second)?;
        work.selected = u32::from(first.generation < second.generation);
        let (actual, former) = if work.selected == 0 {
            (first, second)
        } else {
            (second, first)
        };
        if actual != checkpoint
            || selected.generation != checkpoint.generation
            || prior.is_some_and(|prior| prior != former || prior == checkpoint)
        {
            return Err(Error::Conflict);
        }
        let base = prior.unwrap_or(checkpoint);
        let mut at = FIRST;
        let mut last_lsn = base.checkpoint_lsn;
        let mut txid = base.generation;
        let mut transactions = 0;
        let mut preparation = None;
        let mut extent_end = FIRST;
        let bound = authored_end.unwrap_or(END);
        'chain: while at < bound {
            let Some(begin) = exact_record(io, at, base.log_epoch, &mut work.raw)? else {
                if authored_end.is_some() {
                    return Err(Error::Conflict);
                }
                require_zero(io, at + 1, (&mut work.raw[..BLOCK]).try_into().unwrap())?;
                break;
            };
            if begin.kind != 1 || begin.txid != txid || last_lsn.checked_add(1) != Some(begin.lsn) {
                return Err(Error::Conflict);
            }
            let count = begin_count(&work.raw)?;
            let commit_at = at + 1 + 2 * count as u32;
            let commit_lsn = begin
                .lsn
                .checked_add(count as u64 + 1)
                .ok_or(Error::Exhausted)?;
            if commit_at >= bound || prior.is_some() && commit_lsn > checkpoint.checkpoint_lsn {
                return Err(Error::Conflict);
            }
            observe(Record::Begin(RedoTransaction {
                fs_uuid: base.fs_uuid,
                log_epoch: base.log_epoch,
                txid,
                begin_lsn: begin.lsn,
                commit_lsn,
                first_log_block: at,
                log_blocks: commit_at + 1 - at,
            }))?;
            work.obsolete[(at - FIRST) as usize] = OLD_RECORD;
            let mut ordered = Sha256::new();
            for i in 0..count {
                let pos = at + 1 + 2 * i as u32;
                let Some((redo, missing_continuation)) =
                    read_record_with_preparation(io, pos, &mut work.raw, true)?
                else {
                    if authored_end.is_some() {
                        return Err(Error::Conflict);
                    }
                    if work.raw[..BLOCK].iter().any(|&byte| byte != 0) {
                        return Err(Error::Conflict);
                    }
                    // The first block of a two-block record is erased first.
                    // Without it the payload tail supplies no home authority.
                    let tail: &mut [u8; BLOCK] = (&mut work.raw[..BLOCK]).try_into().unwrap();
                    io.read(pos + 1, tail)?;
                    if tail[64..].iter().any(|&byte| byte != 0)
                        || has_later_log_header(tail, base.log_epoch)
                    {
                        return Err(Error::Conflict);
                    }
                    let has_tail = tail[..64].iter().any(|&byte| byte != 0);
                    if has_tail {
                        work.obsolete[(pos + 1 - FIRST) as usize] = OLD_CONTINUATION;
                    }
                    extent_end = if has_tail { pos + 2 } else { pos };
                    require_zero(io, pos + 2, tail)?;
                    preparation = Some(at);
                    observe(Record::End { committed: false })?;
                    break 'chain;
                };
                if redo.kind != 2
                    || redo.txid != begin.txid
                    || redo.epoch != base.log_epoch
                    || has_later_log_header(&work.raw[BLOCK..], redo.epoch)
                    || begin.lsn.checked_add(i as u64 + 1) != Some(redo.lsn)
                {
                    return Err(Error::Conflict);
                }
                let home = after_image_home(&work.raw, i, count)?;
                if work.pending[..i].iter().any(|row| row.home == home) {
                    return Err(Error::Conflict);
                }
                if missing_continuation {
                    if authored_end.is_some() {
                        return Err(Error::Conflict);
                    }
                    // A first-half REDO may survive a cut before its
                    // continuation. No later bytes, including COMMIT, may
                    // survive. There is no complete image to authorize.
                    work.obsolete[(pos - FIRST) as usize] = OLD_RECORD;
                    extent_end = pos + 1;
                    require_zero(io, pos + 2, (&mut work.raw[..BLOCK]).try_into().unwrap())?;
                    preparation = Some(at);
                    observe(Record::End { committed: false })?;
                    break 'chain;
                }
                let contents = work.raw[64..4160].try_into().unwrap();
                observe(Record::Image { home, contents })?;
                ordered.update(u64::from(home).to_le_bytes());
                ordered.update(contents);
                work.pending[i] = Row {
                    home,
                    log: pos,
                    commit_lsn: 0,
                    digest: hash(&work.raw),
                };
                work.obsolete[(pos - FIRST) as usize] = OLD_RECORD;
                work.obsolete[(pos + 1 - FIRST) as usize] = OLD_CONTINUATION;
            }
            let Some(commit) = exact_record(io, commit_at, base.log_epoch, &mut work.raw)? else {
                if authored_end.is_some() {
                    return Err(Error::Conflict);
                }
                require_zero(
                    io,
                    commit_at + 1,
                    (&mut work.raw[..BLOCK]).try_into().unwrap(),
                )?;
                extent_end = commit_at;
                preparation = Some(at);
                observe(Record::End { committed: false })?;
                break;
            };
            verify_commit(&work.raw, begin, commit, count, ordered.finalize().into())?;
            observe(Record::End { committed: true })?;
            work.obsolete[(commit_at - FIRST) as usize] = OLD_RECORD;
            if prior.is_none() {
                work.remember_begin(base.generation, transactions, txid, at);
                work.publish_rows(count, commit.lsn)?;
            }
            last_lsn = commit.lsn;
            txid = txid.checked_add(1).ok_or(Error::Exhausted)?;
            transactions += 1;
            at = commit_at + 1;
            extent_end = at;
        }
        if authored_end.is_some_and(|end| end != extent_end || preparation.is_some()) {
            return Err(Error::Conflict);
        }
        work.evidence = Some(RecoveryEvidence {
            superblock: checkpoint,
            last_commit_lsn: last_lsn,
            transactions,
            distinct_home_blocks: work.count as u32,
            incomplete_tail: preparation.is_some(),
        });
        Ok(Self {
            io,
            work,
            checkpoint,
            extent_end,
            preparation,
            retired: prior.is_some(),
        })
    }

    pub fn evidence(&self) -> RecoveryEvidence {
        self.work.evidence.expect("verified resident journal")
    }

    /// Hand the clean, current resident extent to its sole append owner.
    /// Inspection already verified both superblocks and the entire suffix.
    pub fn into_writer(self) -> Result<RedoWriter<'a, I>, Error> {
        if self.retired || self.preparation.is_some() || self.work.checkpoint_required {
            return Err(Error::Unknown);
        }
        let transactions = u64::from(self.evidence().transactions);
        self.work.last_txid = self
            .checkpoint
            .generation
            .checked_add(transactions)
            .and_then(|next| next.checked_sub(1))
            .ok_or(Error::Exhausted)?;
        self.work.next_log_block = self.extent_end;
        self.work.retire_after = None;
        self.work.obsolete.fill(0);
        Ok(RedoWriter {
            io: self.io,
            workspace: self.work,
        })
    }

    /// Recheck an extent extended by this same exclusive cold owner before
    /// checkpointing. The full original inspection already observed a zero
    /// suffix. Every subsequent write was a verified append inside that
    /// suffix and the writer never exposes the raw I/O borrower.
    pub fn append_for_checkpoint(
        self,
        append: impl FnOnce(&mut RedoWriter<'_, I>) -> Result<(), Error>,
        observe: impl FnMut(Record<'_>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let checkpoint = self.checkpoint;
        let mut writer = self.into_writer()?;
        append(&mut writer)?;
        let evidence = writer.evidence().ok_or(Error::Unknown)?;
        if evidence.superblock != checkpoint || evidence.incomplete_tail {
            return Err(Error::Conflict);
        }
        let end = writer.workspace.next_log_block;
        Self::inspect_extent(
            writer.io,
            writer.workspace,
            checkpoint,
            None,
            Some(end),
            observe,
        )
    }

    pub fn view(&mut self) -> impl EpochBlockIo + '_ {
        HomeView {
            journal: self,
            overlay: true,
        }
    }

    pub fn raw_view(&mut self) -> impl EpochBlockIo + '_ {
        HomeView {
            journal: self,
            overlay: false,
        }
    }

    /// Read the physical home and prove whether it is already the exact
    /// final image of an independently admitted successor transaction.
    pub fn read_raw_home_with_successor(
        &mut self,
        home: u32,
        after_lsn: u64,
        out: &mut [u8; BLOCK],
    ) -> Result<bool, Error> {
        if self.retired || home >= BLOCK_COUNT {
            return Err(Error::Invalid);
        }
        self.io.read(home, out)?;
        let work = &mut self.work;
        let Some(&row) = work.rows[..work.count]
            .iter()
            .find(|row| row.home == home && row.commit_lsn > after_lsn)
        else {
            return Ok(false);
        };
        read_exact_image(self.io, row, self.checkpoint.log_epoch, &mut work.raw)?;
        Ok(out[..] == work.raw[64..64 + BLOCK])
    }

    pub fn check_home_targets(
        &self,
        mut verify: impl FnMut(u32) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.work.rows[..self.work.count]
            .iter()
            .try_for_each(|row| verify(row.home))
    }

    /// Prove the active receipt's full bytes are in its own independently
    /// verified transaction, including both halves of a straddling receipt
    /// and the index home. Later appends may have touched the same pages.
    pub fn verify_receipt(
        &mut self,
        receipts_home: u32,
        slot: usize,
        receipt: &FileReceiptV4,
    ) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Conflict);
        }
        verify_resident_receipt(self.io, self.work, receipts_home, slot, receipt)
    }

    pub fn checkpoint(
        self,
        verify_post_replay: impl FnOnce(&mut I, SuperblockV1) -> Result<(), Error>,
    ) -> Result<SuperblockV1, Error> {
        let e = self.evidence();
        if self.retired || e.transactions == 0 {
            return Err(Error::Conflict);
        }
        same_superblocks(self.io, self.work)?;
        let committed_end = self.preparation.unwrap_or(self.extent_end);
        retire(
            self.io,
            &self.work.obsolete,
            (&mut self.work.raw[..BLOCK]).try_into().unwrap(),
            committed_end,
            self.extent_end,
        )?;
        // A previous COMMIT's FLUSH response could have been lost.
        self.io.flush().map_err(|_| Error::Unknown)?;
        let (_, next) = checkpoint_scanned(self.io, self.work, verify_post_replay)?;
        retire(
            self.io,
            &self.work.obsolete,
            (&mut self.work.raw[..BLOCK]).try_into().unwrap(),
            FIRST,
            committed_end,
        )?;
        Ok(next)
    }

    pub fn retire_checkpointed(self) -> Result<(), Error> {
        if !self.retired {
            return Err(Error::Conflict);
        }
        same_superblocks(self.io, self.work)?;
        self.io.flush().map_err(|_| Error::Unknown)?;
        retire(
            self.io,
            &self.work.obsolete,
            (&mut self.work.raw[..BLOCK]).try_into().unwrap(),
            FIRST,
            self.extent_end,
        )
    }

    /// Retire an exact, uncommitted start after its owner has verified the
    /// existing durable homes. No transaction in this extent can be replayed.
    pub fn discard_uncommitted_start(self) -> Result<u8, Error> {
        if self.retired || self.preparation != Some(FIRST) || self.evidence().transactions != 0 {
            return Err(Error::Conflict);
        }
        same_superblocks(self.io, self.work)?;
        retire(
            self.io,
            &self.work.obsolete,
            (&mut self.work.raw[..BLOCK]).try_into().unwrap(),
            FIRST,
            self.extent_end,
        )?;
        u8::try_from(self.extent_end - FIRST).map_err(|_| Error::Exhausted)
    }
}

impl<I: EpochBlockIo> RedoWriter<'_, I> {
    /// Check an observed terminal against the exact current redo, or the
    /// already verified checkpoint covering the older receipt's commit.
    pub(crate) fn verify_receipt_commit(
        &mut self,
        receipts_home: u32,
        slot: usize,
        receipt: &FileReceiptV4,
    ) -> Result<(), Error> {
        let checkpoint = self.evidence().ok_or(Error::Unknown)?.superblock;
        if receipt.fs_uuid != checkpoint.fs_uuid
            || receipt.log_epoch == 0
            || receipt.commit_lsn == 0
        {
            return Err(Error::Conflict);
        }
        if receipt.log_epoch < checkpoint.log_epoch {
            return if receipt.commit_lsn <= checkpoint.checkpoint_lsn {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        verify_resident_receipt(self.io, self.workspace, receipts_home, slot, receipt)
    }

    /// Materialize, publish and read back one checkpoint while the sole
    /// resident owner keeps the mounted filesystem quiescent. The next log
    /// starts empty. The caller still owns its independently verified boot
    /// and must re-establish the typed resident prefix before admitting I/O.
    pub fn checkpoint_resident<T>(
        self,
        verify_homes: impl FnOnce(&mut I, SuperblockV1) -> Result<T, Error>,
    ) -> Result<(SuperblockV1, T), Error> {
        let evidence = self.evidence().ok_or(Error::Unknown)?;
        if self.workspace.checkpoint_required || evidence.incomplete_tail {
            return Err(Error::Unknown);
        }
        let old = evidence.superblock;
        let expected = SuperblockV1 {
            generation: old.generation.checked_add(1).ok_or(Error::Exhausted)?,
            log_epoch: old.log_epoch.checked_add(1).ok_or(Error::Exhausted)?,
            checkpoint_lsn: evidence.last_commit_lsn,
            ..old
        };
        let end = self.workspace.next_log_block;
        let mut verified = None;
        let selected = Journal::inspect_extent(
            &mut *self.io,
            &mut *self.workspace,
            old,
            None,
            Some(end),
            |_| Ok(()),
        )?
        .checkpoint(|io, _| {
            verified = Some(verify_homes(io, expected)?);
            Ok(())
        })?;
        if selected != expected {
            return Err(Error::Conflict);
        }
        // The verified old extent has just been zeroed newest-first. The
        // sole writer had already established the untouched suffix as zero.
        Journal::inspect_extent(self.io, self.workspace, selected, None, Some(FIRST), |_| {
            Ok(())
        })?
        .into_writer()?;
        Ok((selected, verified.ok_or(Error::Conflict)?))
    }
}

fn verify_resident_receipt(
    io: &mut impl EpochBlockIo,
    work: &mut RecoveryWorkspace,
    receipts_home: u32,
    slot: usize,
    receipt: &FileReceiptV4,
) -> Result<(), Error> {
    let evidence = work.evidence.ok_or(Error::Unknown)?;
    let checkpoint = evidence.superblock;
    if receipt.fs_uuid != checkpoint.fs_uuid
        || receipt.log_epoch != checkpoint.log_epoch
        || receipt.commit_lsn <= checkpoint.checkpoint_lsn
        || receipt.commit_lsn > evidence.last_commit_lsn
    {
        return Err(Error::Conflict);
    }
    let ordinal = receipt
        .txid
        .checked_sub(checkpoint.generation)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(Error::Conflict)?;
    let first = u32::from(*work.resident_begins.get(ordinal).ok_or(Error::Conflict)?);
    if first == 0 {
        return Err(Error::Conflict);
    }
    let raw = &mut work.raw;
    let begin = exact_record(io, first, receipt.log_epoch, raw)?.ok_or(Error::Conflict)?;
    let count = begin_count(raw)?;
    if begin.kind != 1
        || begin.txid != receipt.txid
        || first + 1 + 2 * count as u32 >= END
        || begin.lsn.checked_add(count as u64 + 1) != Some(receipt.commit_lsn)
    {
        return Err(Error::Conflict);
    }
    let closure = home_closure(slot).ok_or(Error::Invalid)?;
    let expected = receipt.encode()?;
    let at = slot * RECEIPT_BYTES % BLOCK;
    let first_len = (BLOCK - at).min(RECEIPT_BYTES);
    let base = u64::from(receipts_home);
    let wanted = [
        (
            base + closure.receipt.first as u64,
            at,
            &expected[..first_len],
        ),
        (
            closure.receipt.second.map_or(0, |page| base + page as u64),
            0,
            &expected[first_len..],
        ),
        (base + (RECEIPT_STORE_BYTES / BLOCK) as u64, 0, &[][..]),
    ];
    let mut seen = if closure.receipt.second.is_none() {
        2
    } else {
        0
    };
    for i in 0..count {
        let block = first + 1 + 2 * i as u32;
        // Only the relevant receipt/stream images need continuation
        // readback. Every record was CRC- and COMMIT-verified in inspect.
        io.read(block, (&mut raw[..BLOCK]).try_into().unwrap())?;
        let home = u64at(raw, 40);
        let Some((bit, (_, offset, bytes))) = wanted
            .iter()
            .enumerate()
            .find(|(_, (target, _, _))| *target != 0 && *target == home)
        else {
            continue;
        };
        let record = exact_record(io, block, receipt.log_epoch, raw)?.ok_or(Error::Conflict)?;
        if record.kind != 2
            || record.txid != receipt.txid
            || begin.lsn.checked_add(i as u64 + 1) != Some(record.lsn)
            || u64::from(after_image_home(raw, i, count)?) != home
            || &raw[64 + offset..64 + offset + bytes.len()] != *bytes
        {
            return Err(Error::Conflict);
        }
        if bit == 2 {
            let index = FileStreamIndexV4::decode(&raw[64..4160])?;
            let group = &index.groups[receipt.group_id as usize];
            let stream = &index.streams
                [receipt.group_id as usize * STREAMS_PER_GROUP + receipt.stream_slot as usize];
            if index.fs_uuid != receipt.fs_uuid
                || group.flags == 0
                || stream.flags == 0
                || group.manifest_principal_id != receipt.owner_principal_id
                || receipt.group_generation > group.generation
                || receipt.issued_boot_epoch > group.boot_epoch
                || receipt.group_generation == group.generation
                    && receipt.issued_boot_epoch != group.boot_epoch
                || receipt.stream_generation != u64::from(stream.generation)
                || receipt.request_seq <= stream.retired_through
                || receipt.request_seq > stream.issued_hi
            {
                return Err(Error::Conflict);
            }
        }
        seen |= 1 << bit;
        if seen == 7 {
            return Ok(());
        }
    }
    Err(Error::Conflict)
}

struct HomeView<'j, 'a, I> {
    journal: &'j mut Journal<'a, I>,
    overlay: bool,
}

impl<I: EpochBlockIo> EpochBlockIo for HomeView<'_, '_, I> {
    fn read(&mut self, home: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        if home >= BLOCK_COUNT {
            return Err(Error::Invalid);
        }
        let journal = &mut self.journal;
        let work = &mut journal.work;
        if self.overlay
            && let Some(&row) = work.rows[..work.count].iter().find(|row| row.home == home)
        {
            read_exact_image(journal.io, row, journal.checkpoint.log_epoch, &mut work.raw)?;
            out.copy_from_slice(&work.raw[64..4160]);
            Ok(())
        } else {
            journal.io.read(home, out)
        }
    }

    fn write(&mut self, _: u32, _: &[u8; BLOCK]) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }

    fn flush(&mut self) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }
}

fn exact_record(
    io: &mut impl EpochBlockIo,
    block: u32,
    epoch: u64,
    raw: &mut [u8; 2 * BLOCK],
) -> Result<Option<Header>, Error> {
    match read_record(io, block, raw)? {
        Some(h)
            if h.epoch == epoch && (h.kind != 2 || !has_later_log_header(&raw[BLOCK..], epoch)) =>
        {
            Ok(Some(h))
        }
        None if raw[..BLOCK].iter().all(|&byte| byte == 0) => Ok(None),
        _ => Err(Error::Conflict),
    }
}

fn require_zero(
    io: &mut impl EpochBlockIo,
    first: u32,
    raw: &mut [u8; BLOCK],
) -> Result<(), Error> {
    for block in first..END {
        io.read(block, raw)?;
        if raw.iter().any(|&byte| byte != 0) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

/// Retire newest records first, keeping the BEGIN geometry until all its
/// records are gone. A split REDO can leave only its inert payload tail.
fn retire(
    io: &mut impl EpochBlockIo,
    marks: &[u8],
    raw: &mut [u8; BLOCK],
    start: u32,
    mut end: u32,
) -> Result<(), Error> {
    let mut erase = |block| {
        io.write(block, &[0; BLOCK]).map_err(|_| Error::Unknown)?;
        io.flush().map_err(|_| Error::Unknown)?;
        io.read(block, raw).map_err(|_| Error::Unknown)?;
        if raw.iter().any(|&byte| byte != 0) {
            return Err(Error::Unknown);
        }
        Ok(())
    };
    while end > start {
        end -= 1;
        let mark = marks[(end - FIRST) as usize];
        if mark == OLD_CONTINUATION
            && end > start
            && marks[(end - 1 - FIRST) as usize] == OLD_RECORD
        {
            erase(end - 1)?;
            erase(end)?;
            end -= 1;
        } else if mark != 0 {
            erase(end)?;
        }
    }
    Ok(())
}
