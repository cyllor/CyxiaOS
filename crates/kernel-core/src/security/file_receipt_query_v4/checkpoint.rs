//! A closed F06 cut held as ordinary protected FILE data. The owner supplies
//! the original ticket, request and expected root independently after boot.
//! No capability, raw process state or receipt authority is serialized.
use super::{Error, MountedReceiptQuery, RECEIPT_KEY_BYTES, ReceiptKey, ReceiptQueryCaller};
use crate::security::{
    checkpoint_cut_v040::{
        CUT_MAX_EDGES, CUT_MAX_OBLIGATIONS, CUT_MAX_OWNERS, CutCollector, CutDecision, CutEdge,
        CutObligation, CutParticipant, OwnerCut,
    },
    checkpoint_plan_v040::{
        CheckpointCommitRequest, CheckpointCoordinator, CheckpointIntent, CheckpointManifest,
        CheckpointPrepareRequest,
    },
    file_structure_v1::BLOCK,
};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8; 16] = b"CYX/F06/CUT/0001";
const PREFIX: usize = DOMAIN.len() + RECEIPT_KEY_BYTES;
const _: () = assert!(
    PREFIX + 8 * (16 + CUT_MAX_OWNERS * 6 + CUT_MAX_EDGES * 5 + CUT_MAX_OBLIGATIONS * 3) <= BLOCK
);

/// Original file and scope selected by the recovery owner. The FSYNC ticket
/// stays retained until the checkpoint is retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointFileRef {
    pub key: ReceiptKey,
    pub operation_digest: [u8; 32],
    pub workspace_root: u64,
    pub cut_epoch: u64,
}

impl CheckpointIntent {
    /// Freeze a single initialized page before FILE admission. Publication
    /// still requires the terminal FSYNC commit and the original root CAS.
    pub fn freeze_file_page(
        &self,
        key: ReceiptKey,
        workspace_root: u64,
        page: &mut [u8; BLOCK],
    ) -> Result<(), Error> {
        key.validate()?;
        if workspace_root == 0 || self.root_generation() == u64::MAX {
            return Err(Error::Invalid);
        }
        page[..DOMAIN.len()].copy_from_slice(DOMAIN);
        page[DOMAIN.len()..PREFIX].copy_from_slice(&key.encode());
        page[PREFIX..].fill(0);
        let mut dst = page[PREFIX..].chunks_exact_mut(8);
        let mut write = |fields: &[u64]| {
            for value in fields {
                // Counts are bounded by CutCollector and the size assertion above.
                dst.next().unwrap().copy_from_slice(&value.to_le_bytes());
            }
        };
        write(&[
            self.checkpoint_id(),
            self.root_generation(),
            self.scope(),
            self.agent_ref().unwrap_or(0),
            self.deadline(),
            self.retention_budget(),
            u64::from(self.restore_scope()),
            self.target().profile_id,
            self.target().hardware_generation,
            self.target().version,
            self.authorization_epoch(),
            workspace_root,
            self.cut_id(),
            self.owner_count() as u64,
            self.cut().edge_count() as u64,
            self.obligation_count() as u64,
        ]);
        for o in self.owners() {
            write(&[
                o.owner,
                o.generation,
                o.admitted,
                o.completed,
                o.delivered,
                o.acknowledged,
            ]);
        }
        for e in self.cut().edges() {
            write(&[
                e.source_owner,
                e.target_owner,
                e.source_seq,
                e.target_consumed_seq,
                e.notify_key,
            ]);
        }
        for o in self.obligations() {
            write(&[o.owner, o.key, o.durable_ref]);
        }
        Ok(())
    }
}

impl MountedReceiptQuery<'_> {
    /// Rebuild a historical checkpoint on a new boot. The page comes from
    /// the committed file, never a prior in-memory collector. Revalidate all
    /// owner certificates and edges before touching the destination owner.
    /// RestorePlan still requires independent, current restore authorization.
    pub fn recover_checkpoint_file(
        &self,
        caller: ReceiptQueryCaller,
        file: CheckpointFileRef,
        page: &[u8; BLOCK],
        expected: &CheckpointPrepareRequest<'_>,
        coordinator: &mut CheckpointCoordinator,
    ) -> Result<CheckpointManifest, Error> {
        self.check_caller(caller)?;
        let row = self.for_principal(caller, file.key)?;
        if row.issued_boot_epoch >= self.boot_epoch {
            return Err(Error::Stale);
        }
        if row.status != 3 || row.result != 0 {
            return Err(Error::Unknown);
        }
        if row.completed_prefix as usize != BLOCK
            || row.write_seq == 0
            || row.commit_lsn == 0
            || row.log_epoch == 0
            || row.txid == 0
            || file.operation_digest == [0; 32]
            || file.operation_digest != row.operation_digest
            || row.output_digest != <[u8; 32]>::from(Sha256::digest(page))
            || &page[..DOMAIN.len()] != DOMAIN
            || page[DOMAIN.len()..PREFIX] != file.key.encode()
            || file.workspace_root == 0
        {
            return Err(Error::Conflict);
        }
        let mut src = page[PREFIX..].chunks_exact(8);
        let mut take = || {
            src.next()
                .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
                .ok_or(Error::Invalid)
        };
        for value in [
            expected.checkpoint_id,
            expected.root_generation,
            expected.scope,
            expected.agent_ref.unwrap_or(0),
            expected.deadline,
            expected.retention_budget,
            u64::from(expected.restore_scope),
            expected.target.profile_id,
            expected.target.hardware_generation,
            expected.target.version,
            expected.authorization_epoch,
            file.workspace_root,
            file.cut_epoch,
        ] {
            if take()? != value {
                return Err(Error::Conflict);
            }
        }
        let (owners, edges, obligations) = (take()?, take()?, take()?);
        if owners == 0
            || owners > CUT_MAX_OWNERS as u64
            || edges > CUT_MAX_EDGES as u64
            || obligations > CUT_MAX_OBLIGATIONS as u64
        {
            return Err(Error::Invalid);
        }
        let mut participants = [CutParticipant {
            owner: 0,
            generation: 0,
            required_admitted: 0,
        }; CUT_MAX_OWNERS];
        let mut facts = [None; CUT_MAX_OWNERS];
        for i in 0..owners as usize {
            let owner = OwnerCut {
                owner: take()?,
                generation: take()?,
                admitted: take()?,
                completed: take()?,
                delivered: take()?,
                acknowledged: take()?,
            };
            participants[i] = CutParticipant {
                owner: owner.owner,
                generation: owner.generation,
                required_admitted: owner.admitted,
            };
            facts[i] = Some(owner);
        }
        let mut collector = CutCollector::new(file.cut_epoch, &participants[..owners as usize])
            .map_err(|e| e.as_error())?;
        for owner in facts.into_iter().flatten() {
            collector.collect(owner).map_err(|e| e.as_error())?;
        }
        for _ in 0..edges {
            collector
                .add_edge(CutEdge {
                    source_owner: take()?,
                    target_owner: take()?,
                    source_seq: take()?,
                    target_consumed_seq: take()?,
                    notify_key: take()?,
                })
                .map_err(|e| e.as_error())?;
        }
        for _ in 0..obligations {
            collector
                .add_obligation(CutObligation {
                    owner: take()?,
                    key: take()?,
                    durable_ref: take()?,
                })
                .map_err(|e| e.as_error())?;
        }
        if src.any(|word| word != [0; 8]) {
            return Err(Error::Invalid);
        }
        let cut = match collector.try_commit() {
            CutDecision::Committed(cut) => cut,
            CutDecision::Rejected(error) => return Err(error.as_error()),
            CutDecision::Pending(_) => return Err(Error::Conflict),
        };
        let next_generation = expected
            .root_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        coordinator
            .prepare(Some(&cut), expected)
            .map_err(|e| e.as_error())?;
        coordinator
            .commit(
                expected.checkpoint_id,
                &CheckpointCommitRequest {
                    next_generation,
                    workspace_root: file.workspace_root,
                    durable_receipt: row.commit_lsn,
                    obligations: cut.obligations(),
                },
            )
            .map_err(|e| e.as_error())
    }
}
