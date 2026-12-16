//! Narrow baseline-v1 journal append for a single protected state block.
//! Caller owns the actual file mapping, free log extent, exclusive journal
//! and device completion path. This is not a general filesystem mount.
//! An error after the first write leaves an UNKNOWN obligation; do not retry
//! at a different location or release the pending durable identity.
use super::{
    Error,
    durable_role_epoch_v0199::{
        Change, CommitEvidence, DurableEpochGate, Outcome, PreparedEpoch, RedoPlacement,
        StopEvidence,
    },
    file_index_v0199::{BLOCK_BYTES, SecurityStateStoreV2},
    file_media_v0199::{
        BLOCK_COUNT, DATA_START, SuperblockV1, crc32c_payload, crc32c_zeroed, verify_state_redo_v1,
    },
};
use sha2::{Digest, Sha256};

/// Maximum read-only zero-check batch. Native owners may combine these reads
/// in their already admitted queue; no caller may skip any byte in the range.
pub const MAX_ZERO_READ_BLOCKS: usize = 4;

pub trait EpochBlockIo {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK_BYTES]) -> Result<(), Error>;
    /// Read and check every byte in this bounded range. Success means all
    /// requested blocks were read successfully and were entirely zero. An
    /// overriding owner must finish or retain its original I/O obligations on
    /// every error; a partially completed batch never proves the range zero.
    /// This default keeps the existing one-block workspace and error ordering.
    fn check_zero_blocks(&mut self, first: u32, blocks: usize) -> Result<(), Error> {
        if blocks == 0
            || blocks > MAX_ZERO_READ_BLOCKS
            || first
                .checked_add(blocks as u32)
                .is_none_or(|end| end > BLOCK_COUNT)
        {
            return Err(Error::Invalid);
        }
        let mut raw = [0; BLOCK_BYTES];
        for block in first..first + blocks as u32 {
            self.read(block, &mut raw)?;
            if raw.iter().any(|&byte| byte != 0) {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    /// Read and check every byte of a consecutive range that may span many
    /// bounded batches. Success means every requested block was read and was
    /// entirely zero; no byte may be skipped. The default keeps the existing
    /// chunked `check_zero_blocks` behavior and error ordering. An overriding
    /// I/O owner may pipeline the reads across batch boundaries to overlap
    /// device latency, but must preserve full-byte coverage, bounded per-grant
    /// CPU, and must finish or retain its original I/O obligations on every
    /// error (a partially completed range never proves the range zero).
    fn check_zero_range(&mut self, first: u32, blocks: usize) -> Result<(), Error> {
        let mut offset = 0;
        while offset < blocks {
            let count = (blocks - offset).min(MAX_ZERO_READ_BLOCKS);
            self.check_zero_blocks(first + offset as u32, count)?;
            offset += count;
        }
        Ok(())
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK_BYTES]) -> Result<(), Error>;
    /// Must represent successful completion of the actual device FLUSH,
    /// not only queue admission, a CPU barrier, or a buffered write.
    fn flush(&mut self) -> Result<(), Error>;
}
fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn seal(b: &mut [u8], kind: u16, len: usize, txid: u64, epoch: u64, lsn: u64) -> Result<(), Error> {
    put32(b, 0, 0x4359_4c47);
    put16(b, 4, 1);
    put16(b, 6, kind);
    put32(b, 8, len as u32);
    put64(b, 16, txid);
    put64(b, 24, lsn);
    put64(b, 32, epoch);
    let crc = crc32c_payload(&b[64..len]);
    put32(b, 12, crc);
    let crc = crc32c_zeroed(&b[..64], 56)?;
    put32(b, 56, crc);
    Ok(())
}

/// Record headers and counters shared by the v1 journal append paths.
pub(super) struct RedoEncoding {
    pub(super) epoch: u64,
    pub(super) txid: u64,
    pub(super) begin_lsn: u64,
    pub(super) count: u32,
}

impl RedoEncoding {
    pub(super) fn begin(&self, out: &mut [u8; BLOCK_BYTES]) -> Result<(), Error> {
        out.fill(0);
        put32(out, 64, self.count);
        put64(out, 72, u64::from(self.count) * BLOCK_BYTES as u64);
        seal(out, 1, 80, self.txid, self.epoch, self.begin_lsn)
    }

    pub(super) fn after_image(
        &self,
        out: &mut [u8; 2 * BLOCK_BYTES],
        index: u32,
        home: u32,
        image: &[u8; BLOCK_BYTES],
    ) -> Result<(), Error> {
        let lsn = self
            .begin_lsn
            .checked_add(u64::from(index) + 1)
            .ok_or(Error::Exhausted)?;
        out.fill(0);
        put64(out, 40, u64::from(home));
        put32(out, 48, index);
        put32(out, 52, self.count);
        out[64..64 + BLOCK_BYTES].copy_from_slice(image);
        seal(out, 2, 4160, self.txid, self.epoch, lsn)
    }

    pub(super) fn commit(
        &self,
        out: &mut [u8; BLOCK_BYTES],
        digest: [u8; 32],
    ) -> Result<(), Error> {
        let last_redo = self
            .begin_lsn
            .checked_add(u64::from(self.count))
            .ok_or(Error::Exhausted)?;
        let lsn = last_redo.checked_add(1).ok_or(Error::Exhausted)?;
        out.fill(0);
        put64(out, 64, self.txid);
        put64(out, 72, self.begin_lsn);
        put64(out, 80, last_redo);
        put32(out, 88, self.count);
        out[96..128].copy_from_slice(&digest);
        seal(out, 3, 128, self.txid, self.epoch, lsn)
    }
}

pub struct OneStateRedo {
    pub begin: [u8; BLOCK_BYTES],
    pub redo: [u8; 2 * BLOCK_BYTES],
    pub commit: [u8; BLOCK_BYTES],
}

/// Progress of the single CPU0-owned runtime append. An uncertain I/O
/// completion freezes this exact ticket and extent until a cold reconcile.
pub struct ServiceRestartAppend {
    ticket: PreparedEpoch,
    placement: RedoPlacement,
    phase: u8,
    verified: Option<VerifiedRestartRedo>,
}

/// One security-state REDO whose two FLUSHes and readback have completed.
pub struct VerifiedRestartRedo {
    pub(super) placement: RedoPlacement,
    pub(super) record_digest: [u8; 32],
}

impl ServiceRestartAppend {
    pub fn matches_stop(&self, stop: StopEvidence) -> bool {
        self.ticket.change == Change::Restart(stop)
    }

    pub fn verified_redo(&self) -> Option<&VerifiedRestartRedo> {
        self.verified.as_ref()
    }
}

impl OneStateRedo {
    pub const fn zeroed() -> Self {
        Self {
            begin: [0; BLOCK_BYTES],
            redo: [0; 2 * BLOCK_BYTES],
            commit: [0; BLOCK_BYTES],
        }
    }
    fn extent(first: u32) -> Result<(), Error> {
        if !(2..=4094).contains(&first) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn read(&mut self, io: &mut impl EpochBlockIo, first: u32) -> Result<(), Error> {
        Self::extent(first)?;
        io.read(first, &mut self.begin)?;
        let (left, right) = self.redo.split_at_mut(BLOCK_BYTES);
        io.read(first + 1, left.try_into().map_err(|_| Error::Invalid)?)?;
        io.read(first + 2, right.try_into().map_err(|_| Error::Invalid)?)?;
        io.read(first + 3, &mut self.commit)?;
        Ok(())
    }
    pub fn blank(&self) -> bool {
        self.begin
            .iter()
            .chain(self.redo.iter())
            .chain(self.commit.iter())
            .all(|v| *v == 0)
    }

    fn record(&self, offset: u32) -> &[u8; BLOCK_BYTES] {
        match offset {
            0 => &self.begin,
            1 => self.redo.first_chunk().unwrap(),
            2 => self.redo.last_chunk().unwrap(),
            3 => &self.commit,
            _ => unreachable!("bounded single-state redo offset"),
        }
    }

    pub(super) fn prepare_restart(
        &mut self,
        gate: &mut DurableEpochGate,
        sb: SuperblockV1,
        placement: RedoPlacement,
        stop: StopEvidence,
        verify_stop: impl FnOnce(StopEvidence) -> Result<(), Error>,
    ) -> Result<ServiceRestartAppend, Error> {
        Self::extent(placement.first)?;
        // A verified resident checkpoint can advance while the confirmed
        // boot and its service generations remain active.
        if !gate
            .boot_epoch()
            .is_some_and(|epoch| epoch != 0 && epoch <= sb.generation)
            || placement.fs_uuid != sb.fs_uuid
            || placement.log_epoch != sb.log_epoch
            || placement.boot_home.is_some()
            || placement.txid == 0
            || !(DATA_START..BLOCK_COUNT).contains(&placement.state_home)
            || placement
                .commit_lsn
                .checked_sub(2)
                .is_none_or(|lsn| lsn <= sb.checkpoint_lsn)
        {
            return Err(Error::Conflict);
        }
        let ticket = gate.prepare(Change::Restart(stop), verify_stop)?;
        let image = gate.after_image(ticket)?;
        self.encode(
            sb,
            placement.state_home,
            placement.txid,
            placement.commit_lsn,
            &image,
        )?;
        self.verify(
            sb,
            placement.first,
            placement.state_home,
            placement.txid,
            placement.commit_lsn,
        )?;
        gate.claim_redo_once(ticket, placement, |_| Ok(()))?;
        Ok(ServiceRestartAppend {
            ticket,
            placement,
            phase: 0,
            verified: None,
        })
    }

    pub(super) fn step_restart(
        &self,
        io: &mut impl EpochBlockIo,
        gate: &mut DurableEpochGate,
        work: &mut ServiceRestartAppend,
        superblock_raw: &[u8; BLOCK_BYTES],
        scratch: &mut [u8; BLOCK_BYTES],
    ) -> Result<Option<Outcome>, Error> {
        let place = work.placement;
        let step = match work.phase {
            0..=3 => {
                let block = place.first + u32::from(work.phase);
                io.read(block, scratch).and_then(|()| {
                    if scratch.iter().all(|&byte| byte == 0) {
                        Ok(())
                    } else {
                        Err(Error::Conflict)
                    }
                })
            }
            4..=6 | 8 => {
                let offset = u32::from(if work.phase == 8 { 3 } else { work.phase - 4 });
                io.write(place.first + offset, self.record(offset))
            }
            7 | 9 => io.flush(),
            10..=13 => {
                let offset = u32::from(work.phase - 10);
                io.read(place.first + offset, scratch).and_then(|()| {
                    if scratch == self.record(offset) {
                        Ok(())
                    } else {
                        Err(Error::Unknown)
                    }
                })
            }
            14 => {
                let receipt = CommitEvidence {
                    fs_uuid: place.fs_uuid,
                    log_epoch: place.log_epoch,
                    txid: place.txid,
                    commit_lsn: place.commit_lsn,
                    after_digest: work.ticket.after_digest,
                };
                // The serialized phase cursor reaches this only after both
                // device FLUSHes and byte-exact independent readback.
                work.phase = u8::MAX;
                let outcome = gate.confirm_from_redo(
                    work.ticket,
                    receipt,
                    self.image(),
                    superblock_raw,
                    place.first,
                    u64::from(place.state_home),
                    &self.begin,
                    &[&self.redo],
                    &self.commit,
                    |_, _| Ok(()),
                )?;
                work.verified = Some(VerifiedRestartRedo {
                    placement: place,
                    record_digest: Sha256::digest(self.redo).into(),
                });
                return Ok(Some(outcome));
            }
            _ => return Err(Error::Unknown),
        };
        if let Err(error) = step {
            let wrote = work.phase >= 4;
            work.phase = u8::MAX;
            return Err(if wrote { Error::Unknown } else { error });
        }
        work.phase += 1;
        Ok(None)
    }
    pub fn image(&self) -> &[u8; BLOCK_BYTES] {
        self.redo[64..64 + BLOCK_BYTES].try_into().unwrap()
    }
    pub fn verify(
        &self,
        sb: SuperblockV1,
        first: u32,
        home: u32,
        txid: u64,
        commit_lsn: u64,
    ) -> Result<SecurityStateStoreV2, Error> {
        verify_state_redo_v1(
            sb,
            first,
            u64::from(home),
            &self.begin,
            &[&self.redo],
            &self.commit,
            self.image(),
            txid,
            commit_lsn,
        )?;
        let state = SecurityStateStoreV2::decode(self.image())?;
        if state.fs_uuid != sb.fs_uuid {
            return Err(Error::Conflict);
        }
        Ok(state)
    }

    /// Check surviving bytes against the exact native encoder. A preparation
    /// has a zero COMMIT and an ordered materialized prefix. After the
    /// successor checkpoint, matching blocks may already have been retired.
    pub fn verify_materialized(
        &self,
        expected: &mut Self,
        sb: SuperblockV1,
        placement: RedoPlacement,
        state: &SecurityStateStoreV2,
        checkpointed: bool,
    ) -> Result<u8, Error> {
        Self::extent(placement.first)?;
        if placement.fs_uuid != sb.fs_uuid || placement.log_epoch != sb.log_epoch {
            return Err(Error::Conflict);
        }
        expected.encode(
            sb,
            placement.state_home,
            placement.txid,
            placement.commit_lsn,
            &state.encode()?,
        )?;
        if !checkpointed && self.commit.iter().any(|&b| b != 0) {
            return Err(Error::Conflict);
        }
        let mut present = 0;
        let mut missing = false;
        for offset in 0..4 {
            let actual = self.record(offset);
            let expected = expected.record(offset);
            if actual.iter().all(|&b| b == 0) {
                missing |= expected.iter().any(|&b| b != 0);
            } else if !checkpointed && missing || actual != expected {
                return Err(Error::Conflict);
            } else {
                present |= 1 << offset;
            }
        }
        Ok(present)
    }
    fn encode(
        &mut self,
        sb: SuperblockV1,
        home: u32,
        txid: u64,
        commit_lsn: u64,
        image: &[u8; BLOCK_BYTES],
    ) -> Result<(), Error> {
        let begin = commit_lsn.checked_sub(2).ok_or(Error::Invalid)?;
        if begin <= sb.checkpoint_lsn || txid == 0 || !(DATA_START..BLOCK_COUNT).contains(&home) {
            return Err(Error::Invalid);
        }
        let encoding = RedoEncoding {
            epoch: sb.log_epoch,
            txid,
            begin_lsn: begin,
            count: 1,
        };
        encoding.begin(&mut self.begin)?;
        encoding.after_image(&mut self.redo, 0, home, image)?;
        let mut h = Sha256::new();
        h.update(u64::from(home).to_le_bytes());
        h.update(image);
        encoding.commit(&mut self.commit, h.finalize().into())?;
        Ok(())
    }
    /// Append one transaction only to a reserved empty four-block extent.
    /// Before any write verify exact prepared identity and canonical afterimage.
    /// BEGIN/REDO -> FLUSH -> COMMIT -> FLUSH -> independent device readback.
    /// Home blocks remain untouched until the journal owner's checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn append_once(
        &mut self,
        io: &mut impl EpochBlockIo,
        gate: &mut DurableEpochGate,
        sb: SuperblockV1,
        first: u32,
        home: u32,
        txid: u64,
        commit_lsn: u64,
        ticket: PreparedEpoch,
        verify_reserved_extent: impl FnOnce(&RedoPlacement) -> Result<(), Error>,
    ) -> Result<VerifiedStateCommit, Error> {
        let image = gate.after_image(ticket)?;
        gate.claim_redo_once(
            ticket,
            RedoPlacement {
                fs_uuid: sb.fs_uuid,
                log_epoch: sb.log_epoch,
                first,
                state_home: home,
                boot_home: None,
                txid,
                commit_lsn,
            },
            verify_reserved_extent,
        )?;
        self.append(io, sb, first, home, txid, commit_lsn, ticket, &image)
    }
    #[allow(clippy::too_many_arguments)]
    fn append(
        &mut self,
        io: &mut impl EpochBlockIo,
        sb: SuperblockV1,
        first: u32,
        home: u32,
        txid: u64,
        commit_lsn: u64,
        ticket: PreparedEpoch,
        image: &[u8; BLOCK_BYTES],
    ) -> Result<VerifiedStateCommit, Error> {
        let state = SecurityStateStoreV2::decode(image)?;
        if state.fs_uuid != sb.fs_uuid
            || ticket.fs_uuid != sb.fs_uuid
            || state.state_generation != ticket.new_state_generation
            || ticket.old_state_generation.checked_add(1) != Some(ticket.new_state_generation)
            || state.last_boot_epoch != ticket.target_boot_epoch
            || digest(image) != ticket.after_digest
        {
            return Err(Error::Conflict);
        }
        self.read(io, first)?;
        if !self.blank() {
            return Err(Error::Conflict);
        }
        self.encode(sb, home, txid, commit_lsn, image)?;
        self.verify(sb, first, home, txid, commit_lsn)?;
        let (left, right) = self.redo.split_at(BLOCK_BYTES);
        io.write(first, &self.begin).map_err(|_| Error::Unknown)?;
        io.write(first + 1, left.try_into().unwrap())
            .map_err(|_| Error::Unknown)?;
        io.write(first + 2, right.try_into().unwrap())
            .map_err(|_| Error::Unknown)?;
        io.flush().map_err(|_| Error::Unknown)?;
        io.write(first + 3, &self.commit)
            .map_err(|_| Error::Unknown)?;
        io.flush().map_err(|_| Error::Unknown)?;
        self.read(io, first).map_err(|_| Error::Unknown)?;
        self.verify(sb, first, home, txid, commit_lsn)
            .map_err(|_| Error::Unknown)?;
        if self.image() != image {
            return Err(Error::Unknown);
        }
        Ok(VerifiedStateCommit {
            ticket,
            receipt: CommitEvidence {
                fs_uuid: sb.fs_uuid,
                log_epoch: sb.log_epoch,
                txid,
                commit_lsn,
                after_digest: digest(image),
            },
        })
    }
}
/// Constructed only after both ordered I/O completions and the exact log
/// readback. Its trust is no stronger than the protected BlockIo adapter.
/// A host test double is not native persistence evidence.
pub struct VerifiedStateCommit {
    ticket: PreparedEpoch,
    receipt: CommitEvidence,
}
impl VerifiedStateCommit {
    pub fn receipt(&self) -> CommitEvidence {
        self.receipt
    }
    pub fn verifies(&self, ticket: &PreparedEpoch, receipt: &CommitEvidence) -> Result<(), Error> {
        if self.ticket != *ticket || self.receipt != *receipt {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::role_manifest_v0199::{ROLES, Role};
    use crate::security::durable_role_epoch_v0199::{Change, DurableEpochGate, SlotBinding};
    struct HostDisk {
        blocks: [[u8; BLOCK_BYTES]; 4],
        events: [u8; 8],
        count: usize,
        fail_second_flush: bool,
        flushes: u8,
    }
    impl EpochBlockIo for HostDisk {
        fn read(&mut self, b: u32, out: &mut [u8; BLOCK_BYTES]) -> Result<(), Error> {
            *out = self.blocks[(b - 2) as usize];
            Ok(())
        }
        fn write(&mut self, b: u32, data: &[u8; BLOCK_BYTES]) -> Result<(), Error> {
            self.events[self.count] = b as u8;
            self.count += 1;
            self.blocks[(b - 2) as usize] = *data;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            self.events[self.count] = 9;
            self.count += 1;
            self.flushes += 1;
            if self.fail_second_flush && self.flushes == 2 {
                return Err(Error::Unknown);
            }
            Ok(())
        }
    }
    fn state() -> SecurityStateStoreV2 {
        SecurityStateStoreV2 {
            fs_uuid: [1; 16],
            state_generation: 1,
            rule_min_generation: 1,
            security_min_generation: 1,
            key_generation: 1,
            isolated_service_bitmap: 0,
            last_boot_epoch: 0,
            offline_config_generation: 1,
            offline_config_hash: [2; 32],
            service_generations: [1; 16],
        }
    }
    fn disk(fail: bool) -> HostDisk {
        HostDisk {
            blocks: [[0; BLOCK_BYTES]; 4],
            events: [0; 8],
            count: 0,
            fail_second_flush: fail,
            flushes: 0,
        }
    }

    #[test]
    fn role_restart_keeps_its_boot_after_a_resident_checkpoint() {
        let mut former = state();
        former.last_boot_epoch = 1;
        let slots = core::array::from_fn(|i| SlotBinding {
            role: ROLES[i],
            slot: i as u8,
        });
        let mut gate =
            DurableEpochGate::recovered(&former.encode().unwrap(), slots, |_| Ok(())).unwrap();
        let ticket = gate
            .prepare(Change::AllocateBoot, |_| panic!("not a stop"))
            .unwrap();
        let boot = gate.after_image(ticket).unwrap();
        let receipt = CommitEvidence {
            fs_uuid: former.fs_uuid,
            log_epoch: 2,
            txid: 2,
            commit_lsn: 8,
            after_digest: digest(&boot),
        };
        assert_eq!(
            gate.confirm(ticket, receipt, &boot, |_, _| Ok(())),
            Ok(Outcome::Boot { epoch: 2 })
        );
        let checkpoint = SuperblockV1 {
            fs_uuid: former.fs_uuid,
            generation: 3,
            checkpoint_lsn: 8,
            log_epoch: 3,
        };
        let placement = RedoPlacement {
            fs_uuid: checkpoint.fs_uuid,
            log_epoch: checkpoint.log_epoch,
            first: 8,
            state_home: 7000,
            boot_home: None,
            txid: 4,
            commit_lsn: 15,
        };
        let stop = StopEvidence {
            role: Role::Supervisor,
            generation: 1,
            digest: [0x52; 32],
        };
        let mut log = OneStateRedo::zeroed();
        let too_old = SuperblockV1 {
            generation: 1,
            checkpoint_lsn: 0,
            log_epoch: 1,
            ..checkpoint
        };
        let old_placement = RedoPlacement {
            log_epoch: 1,
            txid: 2,
            commit_lsn: 7,
            ..placement
        };
        assert_eq!(
            log.prepare_restart(&mut gate, too_old, old_placement, stop, |_| panic!(
                "stale checkpoint"
            ))
            .err(),
            Some(Error::Conflict)
        );
        log.prepare_restart(&mut gate, checkpoint, placement, stop, |actual| {
            assert_eq!(actual, stop);
            Ok(())
        })
        .unwrap();
        let mut expected = SecurityStateStoreV2::decode(&boot).unwrap();
        expected.state_generation += 1;
        let slot = ROLES.iter().position(|role| *role == stop.role).unwrap();
        expected.service_generations[slot] += 1;
        assert_eq!(
            log.verify(
                checkpoint,
                placement.first,
                placement.state_home,
                placement.txid,
                placement.commit_lsn,
            ),
            Ok(expected)
        );
    }

    #[test]
    fn write_order_and_unknown_after_second_flush() {
        let raw = state().encode().unwrap();
        let slots = core::array::from_fn(|i| SlotBinding {
            role: ROLES[i],
            slot: i as u8,
        });
        let mut gate = DurableEpochGate::recovered(&raw, slots, |_| Ok(())).unwrap();
        let ticket = gate
            .prepare(Change::AllocateBoot, |_| panic!("not a stop"))
            .unwrap();
        let sb = SuperblockV1 {
            fs_uuid: [1; 16],
            generation: 1,
            checkpoint_lsn: 0,
            log_epoch: 1,
        };
        let mut scratch = OneStateRedo::zeroed();
        let mut failing = disk(true);
        assert!(matches!(
            scratch.append_once(&mut failing, &mut gate, sb, 2, 7000, 1, 3, ticket, |_| Ok(
                ()
            )),
            Err(Error::Unknown)
        ));
        assert_eq!(failing.events[..6], [2, 3, 4, 9, 5, 9]);
        assert_eq!(gate.boot_epoch(), None);
        assert!(matches!(
            scratch.append_once(
                &mut failing,
                &mut gate,
                sb,
                2,
                7000,
                1,
                3,
                ticket,
                |_| panic!()
            ),
            Err(Error::Busy)
        ));
        // Same ticket on a different empty extent/transaction is denied
        // before any I/O, even if the first COMMIT FLUSH outcome was lost.
        let mut empty = disk(false);
        assert!(matches!(
            scratch.append_once(
                &mut empty,
                &mut gate,
                sb,
                6,
                7000,
                2,
                6,
                ticket,
                |_| panic!()
            ),
            Err(Error::Conflict)
        ));
        assert_eq!(empty.count, 0);
        assert_eq!(gate.boot_epoch(), None);
        // Separate successful scenario: never retry the unknown transaction
        // on another device or extent under the original gate.
        let mut gate = DurableEpochGate::recovered(&raw, slots, |_| Ok(())).unwrap();
        let ticket = gate
            .prepare(Change::AllocateBoot, |_| panic!("not a stop"))
            .unwrap();
        let mut ok = disk(false);
        let proof = scratch
            .append_once(&mut ok, &mut gate, sb, 2, 7000, 1, 3, ticket, |_| Ok(()))
            .unwrap();
        assert_eq!(ok.events[..6], [2, 3, 4, 9, 5, 9]);
        let receipt = proof.receipt();
        assert_eq!(
            gate.confirm(ticket, receipt, scratch.image(), |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        let mut sb_raw = [0; BLOCK_BYTES];
        put32(&mut sb_raw, 0, 0x43594653);
        put16(&mut sb_raw, 4, 1);
        put16(&mut sb_raw, 6, 80);
        put32(&mut sb_raw, 8, 4096);
        put32(&mut sb_raw, 12, 131072);
        sb_raw[16..32].fill(1);
        put64(&mut sb_raw, 32, 1);
        put64(&mut sb_raw, 48, 1);
        put32(&mut sb_raw, 56, 4098);
        put32(&mut sb_raw, 60, 4102);
        put32(&mut sb_raw, 64, 4118);
        put32(&mut sb_raw, 68, 256);
        let c = crc32c_zeroed(&sb_raw, 76).unwrap();
        put32(&mut sb_raw, 76, c);
        assert_eq!(
            gate.confirm_from_redo(
                ticket,
                receipt,
                scratch.image(),
                &sb_raw,
                6,
                7000,
                &scratch.begin,
                &[&scratch.redo],
                &scratch.commit,
                |_, _| panic!()
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            gate.confirm_from_redo(
                ticket,
                receipt,
                scratch.image(),
                &sb_raw,
                2,
                7000,
                &scratch.begin,
                &[&scratch.redo],
                &scratch.commit,
                |t, r| proof.verifies(t, r)
            ),
            Ok(crate::security::durable_role_epoch_v0199::Outcome::Boot { epoch: 1 })
        );
        assert_eq!(gate.boot_epoch(), Some(1));
    }
}
