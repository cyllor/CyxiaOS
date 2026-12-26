//! Read the receipt and its one-page service file from the same exclusive
//! signed journal view. The caller supplies current FILE authority and an
//! independently retained operation identity. No authority comes from disk.
use super::*;
use crate::{
    control_plane::energy_policy_v040::GroupPower,
    security::{
        checkpoint_plan_v040::{
            CheckpointCommitRequest, CheckpointCoordinator, CheckpointManifest,
            CheckpointPrepareRequest, PowerCheckpointPlan, PowerCheckpointRequest,
        },
        file_receipt_query_v4::{
            BoundEffect, CheckpointFileRef, EffectBinding, MountedReceiptQuery,
            encode_receipt_reply, verify_binding_page,
        },
        file_service_v4::REPLY_HEADER,
    },
};

/// Current holder qualified for FILE_QUERY_RESULT and FILE_READ on the
/// indicated object. On a new boot both grants must be obtained again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingAccess {
    pub caller: ReceiptQueryCaller,
    pub object: Object,
    pub live_view_epoch: u64,
}

/// Only same-boot publication produces this handle. A recovered manifest
/// cannot authorize a new power transition.
#[derive(Debug, Eq, PartialEq)]
pub struct FileCheckpoint {
    access: BindingAccess,
    file: CheckpointFileRef,
    receipt: FileReceiptV4,
    manifest: CheckpointManifest,
    power_reserved: bool,
}

struct JournalView<'a> {
    base: u32,
    ledger: MountedReceiptQuery<'a>,
    page: &'a mut [u8; BLOCK],
}

impl Owner<'_> {
    fn receipt_view<'a, I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &'a mut Workspace,
    ) -> Result<JournalView<'a>, Error> {
        let system = self.verify(writer, &mut work.scratch)?;
        let base = home(system, SystemKind::Receipts)?;
        work.read_images(writer, base)?;
        Ok(JournalView {
            base,
            ledger: MountedReceiptQuery::new(
                &work.receipts,
                &work.index,
                self.config,
                &self.mounted.security,
            )?,
            page: &mut work.scratch,
        })
    }

    /// Native FILE_QUERY_RESULT. A DONE must still have a matching redo
    /// commit or be covered by the verified checkpoint before replying.
    pub fn query_result<I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &mut Workspace,
        caller: ReceiptQueryCaller,
        frame: &[u8],
        expected_operation: Option<[u8; 32]>,
    ) -> Result<[u8; REPLY_HEADER], Error> {
        let view = self.receipt_view(writer, work)?;
        let (slot, row) = view
            .ledger
            .resolve_expected(caller, 0, frame, expected_operation)?;
        if row.status == DONE {
            writer.verify_receipt_commit(view.base, slot, &row)?;
        }
        Ok(encode_receipt_reply(caller, row))
    }

    fn binding<'a, I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &'a mut Workspace,
        access: BindingAccess,
        key: ReceiptKey,
        operation_digest: [u8; 32],
    ) -> Result<(JournalView<'a>, FileReceiptV4), Error> {
        let group = group_id(self, access.caller)?;
        let view = self.receipt_view(writer, work)?;
        let (slot, row) = view.ledger.for_principal(access.caller, key)?;
        if row.status != DONE || row.result != 0 {
            return Err(Error::Unknown);
        }
        writer.verify_receipt_commit(view.base, slot, &row)?;
        namespace::read_binding_page(
            writer,
            self,
            access.object,
            self.config.principals()[group],
            access.live_view_epoch,
            row.write_seq,
            view.page,
        )?;
        verify_binding_page(&row, operation_digest, view.page)?;
        Ok((view, row))
    }

    /// Confirm both the retained receipt and the live, still-readable
    /// binding. This grants no authority to repeat the external operation.
    pub fn bound_effect<I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &mut Workspace,
        access: BindingAccess,
        key: ReceiptKey,
        operation_digest: [u8; 32],
        effect: EffectBinding,
    ) -> Result<BoundEffect, Error> {
        let (view, _) = self.binding(writer, work, access, key, operation_digest)?;
        view.ledger
            .bound_effect(access.caller, key, operation_digest, effect)
    }

    /// Reconstitute a prior boot's cut after replay. Read the data page
    /// here so a retained caller buffer cannot mask a changed inode.
    pub fn recover_checkpoint<I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &mut Workspace,
        access: BindingAccess,
        file: CheckpointFileRef,
        expected: &CheckpointPrepareRequest<'_>,
        coordinator: &mut CheckpointCoordinator,
    ) -> Result<CheckpointManifest, Error> {
        let (view, _) = self.binding(writer, work, access, file.key, file.operation_digest)?;
        view.ledger
            .recover_checkpoint_file(access.caller, file, view.page, expected, coordinator)
    }

    /// The FSYNC terminal must be the latest commit of a fresh, quiescent
    /// mount. Use the same ledger fence as native snapshot restoration.
    fn live_checkpoint_receipt<'a, I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &'a mut Workspace,
        access: BindingAccess,
        file: CheckpointFileRef,
    ) -> Result<(&'a mut [u8; BLOCK], FileReceiptV4), Error> {
        if file.key.issued_boot_epoch != self.mounted.boot.boot_epoch {
            return Err(Error::Stale);
        }
        self.mounted
            .verify_restore_receipts(&mut writer.committed_view(), &mut work.scratch)?;
        let (view, row) = self.binding(writer, work, access, file.key, file.operation_digest)?;
        if writer.evidence().ok_or(Error::Unknown)?.last_commit_lsn != row.commit_lsn {
            return Err(Error::Stale);
        }
        Ok((view.page, row))
    }

    /// A fresh signed mount after FSYNC, the original prepared intent and
    /// the actual committed bytes must all name the same immutable cut.
    pub fn publish_checkpoint<I: EpochBlockIo>(
        &self,
        writer: &mut RedoWriter<'_, I>,
        work: &mut Workspace,
        access: BindingAccess,
        file: CheckpointFileRef,
        checkpoint_id: u64,
        coordinator: &mut CheckpointCoordinator,
    ) -> Result<FileCheckpoint, Error> {
        let intent = *coordinator
            .pending_intent(checkpoint_id)
            .ok_or(Error::Stale)?;
        if intent.cut_id() != file.cut_epoch {
            return Err(Error::Conflict);
        }
        let (page, receipt) = self.live_checkpoint_receipt(writer, work, access, file)?;
        // The actual page has passed verification. Reuse the scratch page
        // to independently verify the canonical bytes of the pending cut.
        intent.freeze_file_page(file.key, file.workspace_root, page)?;
        verify_binding_page(&receipt, file.operation_digest, page)?;
        let manifest = coordinator
            .commit(
                checkpoint_id,
                &CheckpointCommitRequest {
                    next_generation: intent
                        .root_generation()
                        .checked_add(1)
                        .ok_or(Error::Exhausted)?,
                    workspace_root: file.workspace_root,
                    durable_receipt: receipt.commit_lsn,
                    obligations: intent.obligations(),
                },
            )
            .map_err(|error| error.as_error())?;
        Ok(FileCheckpoint {
            access,
            file,
            receipt,
            manifest,
            power_reserved: false,
        })
    }
}

impl FileCheckpoint {
    pub const fn manifest(&self) -> &CheckpointManifest {
        &self.manifest
    }

    /// Recheck the current root, unretired FILE terminal, ACL and ledger
    /// under the exclusive writer before reserving the matching F10 group.
    /// The dispatch owner keeps its gate closed until independent thaw.
    /// A subsequent suspend needs a fresh cut even after the group thaws.
    pub fn reserve_power<I: EpochBlockIo>(
        &mut self,
        owner: &Owner<'_>,
        writer: &mut RedoWriter<'_, I>,
        work: &mut Workspace,
        coordinator: &CheckpointCoordinator,
        request: &PowerCheckpointRequest<'_>,
        group: &mut GroupPower<'_>,
        now_ns: u64,
    ) -> Result<PowerCheckpointPlan, Error> {
        if coordinator.root_generation() != self.manifest.generation()
            || coordinator.checkpoint(self.manifest.checkpoint_id()) != Some(&self.manifest)
        {
            return Err(Error::Stale);
        }
        let (_, row) = owner.live_checkpoint_receipt(writer, work, self.access, self.file)?;
        if row != self.receipt {
            return Err(Error::Conflict);
        }
        if self.power_reserved {
            return Err(Error::Busy);
        }
        let plan = PowerCheckpointPlan::reserve_group(&self.manifest, request, group, now_ns)?;
        self.power_reserved = true;
        Ok(plan)
    }
}
