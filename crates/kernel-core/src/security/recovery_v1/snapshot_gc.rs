//! Exact cold maintenance and replay for snapshot expiration and D7 GC.

use super::super::{
    BLOCK, EpochBlockIo, Error, RedoImage, RedoTransaction, RedoWriter, after_image_home,
    read_record,
};
use crate::security::{
    file_media_unified_v1::{
        SNAP_OP_DELETE_EXPIRED, SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_REQUEST_START,
        catalog_candidate::{
            CatalogBinding, CatalogEntry, CatalogRecord,
            lifecycle::{GC_HOMES, expiration_receipt, expiring_binding, gc_successor},
        },
        request_store::{
            MAINTENANCE_RECORDS, ORDINARY_RECORDS, RECORD_BYTES, RequestRecord, RequestState,
            RequestStoreHeader,
        },
    },
    file_mount_v1::MountEvidence,
    snapshot_service_v4::{FileReqKey, SnapshotKey, SnapshotRequest, encode_request},
};
use sha2::{Digest, Sha256};

const IMAGES: usize = GC_HOMES.len();
const LOG_BLOCKS: u32 = 2 + 2 * IMAGES as u32;

struct Group {
    transaction: RedoTransaction,
    digests: [[u8; 32]; IMAGES],
    count: usize,
}

impl Group {
    fn collect(
        group: &mut Option<Self>,
        transaction: RedoTransaction,
        index: u32,
        home: u32,
        page: &[u8; BLOCK],
        homes: &[u32],
    ) -> Result<(), Error> {
        let at = index as usize;
        if transaction.log_blocks != 2 + 2 * homes.len() as u32 || homes.get(at) != Some(&home) {
            return Err(Error::Unauthorized);
        }
        let group = group.get_or_insert_with(|| Self {
            transaction,
            digests: [[0; 32]; IMAGES],
            count: 0,
        });
        if transaction != group.transaction || group.count != at {
            return Err(Error::Conflict);
        }
        group.digests[at] = digest(page);
        group.count += 1;
        Ok(())
    }

    fn read(
        &self,
        io: &mut impl EpochBlockIo,
        index: usize,
        home: u32,
        out: &mut [u8; BLOCK],
    ) -> Result<(), Error> {
        let tx = self.transaction;
        let start = tx.first_log_block + 1 + 2 * index as u32;
        let mut raw = [0; 2 * BLOCK];
        let image = read_record(io, start, &mut raw)?.ok_or(Error::Conflict)?;
        if image.kind != 2
            || image.epoch != tx.log_epoch
            || image.txid != tx.txid
            || tx.begin_lsn.checked_add(index as u64 + 1) != Some(image.lsn)
            || after_image_home(&raw, index, self.count)? != home
        {
            return Err(Error::Conflict);
        }
        out.copy_from_slice(&raw[64..64 + BLOCK]);
        if digest(out) != self.digests[index] {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct GcReplay {
    pending: Option<Group>,
    witness: Option<Group>,
    committed: Option<Group>,
}

impl GcReplay {
    pub const fn starts(tx: RedoTransaction, home: u32) -> bool {
        tx.log_blocks == LOG_BLOCKS && home == SNAPSHOT_CATALOG_BLOCK
    }

    pub const fn touched(&self) -> bool {
        self.witness.is_some() || self.pending.is_some()
    }

    pub fn image(
        &mut self,
        transaction: RedoTransaction,
        index: u32,
        home: u32,
        page: &[u8; BLOCK],
    ) -> Result<(), Error> {
        if self.committed.is_some() {
            return Err(Error::Unauthorized);
        }
        Group::collect(&mut self.pending, transaction, index, home, page, &GC_HOMES)
    }

    pub fn finish(&mut self, committed: bool) -> Result<(), Error> {
        let Some(group) = self.pending.take() else {
            return Ok(());
        };
        if committed {
            if group.count != IMAGES {
                return Err(Error::Conflict);
            }
            if self.witness.is_none() {
                self.witness = Some(group);
            } else {
                self.committed = Some(group);
            }
        }
        Ok(())
    }

    pub fn verified_commit(&self) -> Option<u64> {
        self.committed
            .as_ref()
            .map(|group| group.transaction.commit_lsn)
    }

    /// During a cut at checkpoint materialization, each physical home must
    /// still be its exact predecessor or the exact, committed new image.
    /// An uncommitted retirement contributes no candidate new bytes.
    pub fn verify_raw(
        &self,
        io: &mut impl EpochBlockIo,
        page: &mut [u8; BLOCK],
    ) -> Result<(), Error> {
        let Some(witness) = &self.witness else {
            return Ok(());
        };
        for (index, home) in GC_HOMES.into_iter().enumerate() {
            io.read(home, page)?;
            let now = digest(page);
            if now != witness.digests[index]
                && self
                    .committed
                    .as_ref()
                    .is_none_or(|group| now != group.digests[index])
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    /// Recheck the complete predecessor from the authenticated log. The
    /// caller's overlay supplies all homes that the GC transaction never
    /// changes, including the original DELETE request.
    pub fn predecessor<'a, I: EpochBlockIo>(&'a self, overlay: I) -> impl EpochBlockIo + 'a
    where
        I: 'a,
    {
        Predecessor {
            overlay,
            witness: self.witness.as_ref(),
            homes: &GC_HOMES,
        }
    }

    pub fn verify_transition(
        &self,
        before: &MountEvidence,
        after: &MountEvidence,
        prior_checkpoint_lsn: u64,
    ) -> Result<(), Error> {
        if self.committed.is_none() {
            return if before == after {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let predecessor = before.snapshot.ok_or(Error::Conflict)?;
        let successor = after.snapshot.ok_or(Error::Conflict)?;
        let original = predecessor.catalog.ok_or(Error::Conflict)?;
        let changed = successor.catalog.ok_or(Error::Conflict)?;
        let retiring = original
            .entries
            .iter()
            .zip(changed.entries.iter())
            .find_map(|(former, later)| match former {
                CatalogEntry::Deleting { binding, .. } if former != later => Some(binding.identity),
                _ => None,
            })
            .ok_or(Error::Conflict)?;
        let (catalog, protection, _) = gc_successor(before, prior_checkpoint_lsn, retiring)?;
        if catalog != changed
            || Some(protection) != successor.protection
            || predecessor.requests != successor.requests
            || successor.historical_only_blocks > predecessor.historical_only_blocks
            || before.security != after.security
            || before.boot != after.boot
            || before.receipts != after.receipts
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn digest(page: &[u8; BLOCK]) -> [u8; 32] {
    Sha256::digest(page).into()
}

struct Predecessor<'a, I> {
    overlay: I,
    witness: Option<&'a Group>,
    homes: &'static [u32],
}

impl<I: EpochBlockIo> EpochBlockIo for Predecessor<'_, I> {
    fn read(&mut self, home: u32, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        if let Some(witness) = self.witness
            && let Some(index) = self.homes.iter().position(|&block| block == home)
        {
            return witness.read(&mut self.overlay, index, home, out);
        }
        self.overlay.read(home, out)
    }

    fn write(&mut self, _: u32, _: &[u8; BLOCK]) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }

    fn flush(&mut self) -> Result<(), Error> {
        Err(Error::Unauthorized)
    }
}

pub const MAINTENANCE_SLOT: usize = 14;
const RECORDS_PER_PAGE: usize = BLOCK / RECORD_BYTES;
const REQUEST_PAGE: u32 = SNAPSHOT_REQUEST_START + 1 + (ORDINARY_RECORDS / RECORDS_PER_PAGE) as u32;
const DELETE_HOMES: [u32; 3] = [SNAPSHOT_CATALOG_BLOCK, SNAPSHOT_REQUEST_START, REQUEST_PAGE];
const ADMIT_HOMES: [u32; 2] = [SNAPSHOT_REQUEST_START, REQUEST_PAGE];
const DROP_HOMES: [u32; 2] = [SNAPSHOT_CATALOG_BLOCK, REQUEST_PAGE];
const _: () = {
    assert!(ORDINARY_RECORDS.is_multiple_of(RECORDS_PER_PAGE));
    assert!(MAINTENANCE_RECORDS == RECORDS_PER_PAGE);
};

type DeletePages = [[u8; BLOCK]; DELETE_HOMES.len()];

struct Expiration {
    binding: CatalogBinding,
    pending: RequestRecord,
    offset: usize,
    admission: Option<RequestStoreHeader>,
}

fn snapshot_key(binding: CatalogBinding) -> SnapshotKey {
    let root = binding.identity;
    SnapshotKey {
        fs_uuid: root.fs_uuid,
        snapshot_id: root.snapshot_id,
        slot: root.slot,
        slot_generation: root.slot_generation,
    }
}

fn may_expire(before: &MountEvidence, writes_quiesced: bool) -> bool {
    before.receipts.unresolved == 0
        && before.snapshot.is_some_and(|snapshot| {
            snapshot.requests.nonterminal <= 1
                && snapshot
                    .catalog
                    .zip(snapshot.protection)
                    .is_some_and(|(catalog, protection)| {
                        // A verified mount still holds the retained OPEN and
                        // RESTORE evidence when a pending DELETE fences FILE.
                        (!protection.writes_open
                            || snapshot.has_open_proof()
                            || snapshot.requests.nonterminal == 1
                                && snapshot.completed_restore().is_some())
                            && catalog.entries.iter().any(|entry| {
                                matches!(entry, CatalogEntry::Active(binding)
                                if expiring_binding(
                                    &catalog, &protection, snapshot_key(*binding), writes_quiesced,
                                ).is_ok())
                            })
                    })
        })
}

fn pending_delete(key: FileReqKey, target: SnapshotKey) -> Result<RequestRecord, Error> {
    const INTERNAL_SELECTOR: u64 = 1;
    let mut frame = [0; 128];
    let bytes = encode_request(
        SNAP_OP_DELETE_EXPIRED,
        key.request_seq,
        Some(key),
        0,
        &target.encode()?,
        INTERNAL_SELECTOR,
        &mut frame,
    )?;
    let request =
        SnapshotRequest::decode(&frame[..bytes], INTERNAL_SELECTOR).map_err(|_| Error::Conflict)?;
    RequestRecord::pending(&request)
}

fn expiration(
    before: &MountEvidence,
    pages: &DeletePages,
    client_generation: u64,
    writes_quiesced: bool,
) -> Result<Option<Expiration>, Error> {
    if client_generation == 0 || !may_expire(before, writes_quiesced) {
        return Ok(None);
    }
    let snapshot = before.snapshot.ok_or(Error::Conflict)?;
    let (catalog, protection) = snapshot
        .catalog
        .zip(snapshot.protection)
        .ok_or(Error::Conflict)?;
    let Some(mut header) = RequestStoreHeader::decode(&pages[1])? else {
        return Ok(None);
    };
    if header.fs_uuid != catalog.fs_uuid || header.generation != snapshot.requests.generation {
        return Err(Error::Stale);
    }
    let mark = &mut header.watermarks[MAINTENANCE_SLOT];
    if mark.client_generation != client_generation {
        return Ok(None);
    }
    let mut free = None;
    for (index, row) in pages[2].chunks_exact(RECORD_BYTES).enumerate() {
        let offset = index * RECORD_BYTES;
        if row.iter().all(|&byte| byte == 0) {
            free.get_or_insert(offset);
            continue;
        }
        let record = RequestRecord::decode(row)?;
        if !record.state.terminal() {
            if snapshot.requests.nonterminal != 1
                || record.state != RequestState::Pending
                || record.operation != SNAP_OP_DELETE_EXPIRED
                || record.key.client_slot as usize != MAINTENANCE_SLOT
                || record.key.client_generation != client_generation
                || record.key.request_seq != mark.highest_accepted_seq
            {
                return Ok(None);
            }
            let target = record.snapshot_key.ok_or(Error::Conflict)?;
            let binding = match expiring_binding(&catalog, &protection, target, writes_quiesced) {
                Ok(binding) => binding,
                Err(Error::Busy | Error::Stale) => return Ok(None),
                Err(error) => return Err(error),
            };
            if pending_delete(record.key, target)? != record {
                return Err(Error::Conflict);
            }
            return Ok(Some(Expiration {
                binding,
                pending: record,
                offset,
                admission: None,
            }));
        }
    }
    let Some(offset) = free.filter(|_| snapshot.requests.nonterminal == 0) else {
        return Ok(None);
    };
    let binding = catalog
        .entries
        .iter()
        .find_map(|entry| {
            if let CatalogEntry::Active(binding) = entry
                && expiring_binding(
                    &catalog,
                    &protection,
                    snapshot_key(*binding),
                    writes_quiesced,
                )
                .is_ok()
            {
                return Some(*binding);
            }
            None
        })
        .ok_or(Error::Conflict)?;
    let key = FileReqKey {
        fs_uuid: catalog.fs_uuid,
        client_slot: MAINTENANCE_SLOT as u32,
        client_generation,
        request_seq: mark
            .highest_accepted_seq
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
    };
    *mark = mark.next(key)?;
    header.generation = header.generation.checked_add(1).ok_or(Error::Exhausted)?;
    Ok(Some(Expiration {
        binding,
        pending: pending_delete(key, snapshot_key(binding))?,
        offset,
        admission: Some(header),
    }))
}

impl Expiration {
    fn admit(&self, pages: &mut DeletePages) -> Result<(), Error> {
        self.admission
            .ok_or(Error::Conflict)?
            .encode(&mut pages[1])?;
        self.write_receipt(self.pending, pages)
    }

    fn settle(&self, pages: &mut DeletePages, tx: RedoTransaction) -> Result<(), Error> {
        let mut catalog = CatalogRecord::decode(SNAPSHOT_CATALOG_BLOCK, &pages[0])?;
        catalog.generation = catalog.generation.checked_add(1).ok_or(Error::Exhausted)?;
        catalog.entries[self.binding.identity.slot as usize] = CatalogEntry::Deleting {
            binding: self.binding,
            root_drop_commit_lsn: tx.commit_lsn,
        };
        catalog.encode(&mut pages[0])?;
        self.write_receipt(expiration_receipt(self.pending, tx)?, pages)
    }

    fn write_receipt(&self, record: RequestRecord, pages: &mut DeletePages) -> Result<(), Error> {
        record.encode(
            (&mut pages[2][self.offset..self.offset + RECORD_BYTES])
                .try_into()
                .unwrap(),
        )
    }
}

/// The caller holds the stopped device, file and history ownership on
/// cold boot, and obtains the maintenance principal from the verified
/// signed startup configuration. Expiration consumes only the maintenance
/// partition and never releases a bit.
pub fn append_checkpoint_delete<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    before: &MountEvidence,
    client_generation: u64,
) -> Result<bool, Error> {
    append_delete(writer, before, client_generation, false, || Ok(()))
}

/// Delete under the same exclusive custody after holding the live file and
/// history barriers. The callback verifies that custody before any append.
/// The durable gate and its independent OPEN evidence are preserved.
pub fn append_checkpoint_delete_quiesced<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    before: &MountEvidence,
    client_generation: u64,
    prove_quiescent: impl FnOnce() -> Result<(), Error>,
) -> Result<bool, Error> {
    append_delete(writer, before, client_generation, true, prove_quiescent)
}

#[inline(never)]
fn append_delete<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    before: &MountEvidence,
    client_generation: u64,
    writes_quiesced: bool,
    prove_quiescent: impl FnOnce() -> Result<(), Error>,
) -> Result<bool, Error> {
    if !may_expire(before, writes_quiesced) {
        return Ok(false);
    }
    let mut pages = [[0; BLOCK]; DELETE_HOMES.len()];
    let snapshot = before.snapshot.as_ref().ok_or(Error::Conflict)?;
    snapshot.verify_current(&mut pages[0], |home, out| writer.read_committed(home, out))?;
    for (home, page) in DELETE_HOMES.into_iter().zip(pages.iter_mut()) {
        writer.read_committed(home, page)?;
    }
    let Some(plan) = expiration(before, &pages, client_generation, writes_quiesced)? else {
        return Ok(false);
    };
    let effect = plan.admission.is_some();
    let images =
        DELETE_HOMES.len() + DROP_HOMES.len() + 1 + usize::from(effect) * (ADMIT_HOMES.len() + 1);
    writer.verify_append_extent(writer.prepare(images)?)?;
    let last = writer.prepare(DELETE_HOMES.len())?;
    prove_quiescent()?;
    writer.append(
        last,
        &core::array::from_fn::<_, 3, _>(|i| RedoImage {
            home: DELETE_HOMES[i],
            contents: &pages[i],
        }),
        |_| Ok(()),
    )?;
    if effect {
        plan.admit(&mut pages)?;
        writer.append(
            writer.prepare(2)?,
            &[
                RedoImage {
                    home: SNAPSHOT_REQUEST_START,
                    contents: &pages[1],
                },
                RedoImage {
                    home: REQUEST_PAGE,
                    contents: &pages[2],
                },
            ],
            |_| Ok(()),
        )?;
    }
    let tx = writer.prepare(2)?;
    plan.settle(&mut pages, tx)?;
    writer.append(
        tx,
        &[
            RedoImage {
                home: SNAPSHOT_CATALOG_BLOCK,
                contents: &pages[0],
            },
            RedoImage {
                home: REQUEST_PAGE,
                contents: &pages[2],
            },
        ],
        |_| Ok(()),
    )?;
    Ok(true)
}

#[derive(Clone, Copy)]
enum ExpireStep {
    Witness,
    Admission,
    Settlement,
}

#[derive(Default)]
pub struct ExpirationReplay {
    step: Option<ExpireStep>,
    pending: Option<Group>,
    witness: Option<Group>,
    admission: Option<Group>,
    settlement: Option<Group>,
}

impl ExpirationReplay {
    pub const fn starts(tx: RedoTransaction, home: u32) -> bool {
        tx.log_blocks == 2 + 2 * DELETE_HOMES.len() as u32 && home == SNAPSHOT_CATALOG_BLOCK
    }

    pub const fn touched(&self) -> bool {
        self.witness.is_some() || self.pending.is_some()
    }

    pub fn can_append(before: &MountEvidence) -> bool {
        may_expire(before, false)
    }

    pub fn can_append_quiesced(before: &MountEvidence) -> bool {
        may_expire(before, true)
    }

    pub fn image(
        &mut self,
        tx: RedoTransaction,
        index: u32,
        home: u32,
        page: &[u8; BLOCK],
    ) -> Result<(), Error> {
        if self.settlement.is_some() {
            return Err(Error::Unauthorized);
        }
        let step = *self.step.get_or_insert_with(|| {
            if self.witness.is_none() {
                ExpireStep::Witness
            } else if self.admission.is_none() && home == SNAPSHOT_REQUEST_START {
                ExpireStep::Admission
            } else {
                ExpireStep::Settlement
            }
        });
        let homes: &[u32] = match step {
            ExpireStep::Witness => &DELETE_HOMES,
            ExpireStep::Admission => &ADMIT_HOMES,
            ExpireStep::Settlement => &DROP_HOMES,
        };
        Group::collect(&mut self.pending, tx, index, home, page, homes)
    }

    pub fn finish(&mut self, committed: bool) -> Result<(), Error> {
        let (Some(step), Some(group)) = (self.step.take(), self.pending.take()) else {
            return Ok(());
        };
        if committed {
            let (count, destination) = match step {
                ExpireStep::Witness => (DELETE_HOMES.len(), &mut self.witness),
                ExpireStep::Admission => (ADMIT_HOMES.len(), &mut self.admission),
                ExpireStep::Settlement => (DROP_HOMES.len(), &mut self.settlement),
            };
            if group.count != count || destination.is_some() {
                return Err(Error::Conflict);
            }
            *destination = Some(group);
        }
        Ok(())
    }

    pub fn verified_commit(&self) -> Option<u64> {
        self.settlement
            .as_ref()
            .map(|group| group.transaction.commit_lsn)
    }

    pub fn predecessor<'a, I: EpochBlockIo>(&'a self, overlay: I) -> impl EpochBlockIo + 'a
    where
        I: 'a,
    {
        Predecessor {
            overlay,
            witness: self.witness.as_ref(),
            homes: &DELETE_HOMES,
        }
    }

    pub fn verify_raw(
        &self,
        io: &mut impl EpochBlockIo,
        page: &mut [u8; BLOCK],
    ) -> Result<(), Error> {
        let Some(witness) = &self.witness else {
            return Ok(());
        };
        for (index, home) in DELETE_HOMES.into_iter().enumerate() {
            io.read(home, page)?;
            let now = digest(page);
            let admitted = ADMIT_HOMES
                .iter()
                .position(|&block| block == home)
                .zip(self.admission.as_ref())
                .is_some_and(|(i, g)| now == g.digests[i]);
            let settled = DROP_HOMES
                .iter()
                .position(|&block| block == home)
                .zip(self.settlement.as_ref())
                .is_some_and(|(i, g)| now == g.digests[i]);
            if now != witness.digests[index] && !admitted && !settled {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    /// Reconstruct the authorized admission and terminal pages from the
    /// independently revalidated prior view. Uncommitted log images never
    /// qualify as an admission or a root-drop receipt.
    #[inline(never)]
    pub fn verify_transition(
        &self,
        io: &mut impl EpochBlockIo,
        before: &MountEvidence,
        after: &MountEvidence,
        client_generation: u64,
    ) -> Result<(), Error> {
        let witness = self.witness.as_ref().ok_or(Error::Conflict)?;
        let mut pages = [[0; BLOCK]; DELETE_HOMES.len()];
        for (i, home) in DELETE_HOMES.into_iter().enumerate() {
            witness.read(io, i, home, &mut pages[i])?;
        }
        let plan = expiration(before, &pages, client_generation, true)?.ok_or(Error::Conflict)?;
        let original = before.snapshot.ok_or(Error::Conflict)?;
        let final_state = after.snapshot.ok_or(Error::Conflict)?;
        if original.protection != final_state.protection
            || original.protection_sha256 != final_state.protection_sha256
            || original.completed_restore() != final_state.completed_restore()
            || before.boot != after.boot
            || before.security != after.security
            || before.receipts != after.receipts
        {
            return Err(Error::Conflict);
        }
        let newly_admitted = self.admission.is_some();
        let committed = self.settlement.is_some();
        let before_store = original.requests;
        let after_store = final_state.requests;
        if before_store
            .generation
            .checked_add(u64::from(newly_admitted))
            != Some(after_store.generation)
            || after_store.occupied != before_store.occupied + usize::from(newly_admitted)
            || after_store.nonterminal
                != if committed {
                    0
                } else if newly_admitted {
                    1
                } else {
                    before_store.nonterminal
                }
            || !committed && original.catalog != final_state.catalog
        {
            return Err(Error::Conflict);
        }
        if let Some(admission) = &self.admission {
            plan.admit(&mut pages)?;
            if admission.digests[..2] != [digest(&pages[1]), digest(&pages[2])] {
                return Err(Error::Conflict);
            }
        }
        if let Some(settlement) = &self.settlement {
            if plan.admission.is_some() != self.admission.is_some() {
                return Err(Error::Conflict);
            }
            plan.settle(&mut pages, settlement.transaction)?;
            if settlement.digests[..2] != [digest(&pages[0]), digest(&pages[2])]
                || !after.snapshot.is_some_and(|snapshot| {
                    snapshot.has_committed_deletion(plan.binding.identity.slot as usize)
                })
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
}
