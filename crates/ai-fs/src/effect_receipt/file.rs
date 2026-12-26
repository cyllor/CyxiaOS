//! Optional handoff from the native FILE journal owner to the existing
//! tool-effect store. Only a fresh, consumed FSYNC completion and a matching
//! mounted binding may enable a first send. A query alone only reconciles.

use super::{
    EffectReceiptStore, EvidenceKind, EvidenceRef, Knowledge, ReceiptCaller, ReceiptError,
    ReceiptOutcome, ReceiptRef, TransportRef, outcome_of,
};
use cyxia_kernel_core::security::{
    file_fsync_v1::FsyncProgress,
    file_media_v0199::FileReceiptV4,
    file_receipt_query_v4::{BoundEffect, EffectBinding},
};

/// The FILE reference and external identity stay together even after the
/// service publishes a separate terminal proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileBinding {
    pub effect: EffectBinding,
    pub receipt: FileReceiptV4,
}

impl EffectReceiptStore {
    /// Reserve with `prepare` before FSYNC. A fresh completion is consumed by
    /// value. Cold recovery supplies None and cannot re-arm a prior attempt.
    /// The trusted owner serializes both operations and retains the original
    /// FILE receipt until the external result is independently known.
    pub fn bind_file(
        &mut self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
        proof: &BoundEffect,
        completion: Option<FsyncProgress>,
    ) -> Result<ReceiptOutcome, ReceiptError> {
        let index = self.checked_record(caller, expected)?;
        let record = self.records[index].ok_or(ReceiptError::NotFound)?;
        let effect = proof.binding();
        let receipt = *proof.file_receipt();
        if effect.principal.id != caller.principal.0 {
            return Err(ReceiptError::Denied);
        }
        if effect.effect_key != record.key.0
            || effect.digest_ref != record.expected_digest.0
            || effect.service.id != record.service.0
        {
            return Err(ReceiptError::Conflict);
        }
        let binding = FileBinding { effect, receipt };
        let fresh = match completion {
            Some(FsyncProgress::Committed {
                receipt: done,
                redo,
            }) => {
                let transaction = redo.transaction();
                if receipt != done
                    || proof.verified_boot_epoch() != receipt.issued_boot_epoch
                    || transaction.fs_uuid != receipt.fs_uuid
                    || transaction.log_epoch != receipt.log_epoch
                    || transaction.txid != receipt.txid
                    || transaction.commit_lsn != receipt.commit_lsn
                {
                    return Err(ReceiptError::EvidenceMismatch);
                }
                true
            }
            Some(FsyncProgress::AlreadyDone(row)) if row != receipt => {
                return Err(ReceiptError::EvidenceMismatch);
            }
            _ => false,
        };
        if record.knowledge != Knowledge::Prepared {
            if record.file != Some(binding) {
                return Err(ReceiptError::Conflict);
            }
            if !fresh && record.knowledge == Knowledge::Bound {
                return self.mark_unknown(caller, expected, record.expected_digest);
            }
            return Ok(outcome_of(&record, true));
        }
        let outcome = self.bind(
            caller,
            expected,
            record.expected_digest,
            record.service,
            TransportRef(effect.transport_ref),
            Some(EvidenceRef {
                id: receipt.commit_lsn,
                generation: caller.view_generation,
                kind: EvidenceKind::DurableBound,
            }),
        )?;
        self.records[index]
            .as_mut()
            .ok_or(ReceiptError::NotFound)?
            .file = Some(binding);
        if fresh {
            Ok(outcome)
        } else {
            self.mark_unknown(caller, &outcome.receipt, record.expected_digest)
        }
    }

    pub fn file_binding(
        &self,
        caller: ReceiptCaller,
        expected: &ReceiptRef,
    ) -> Result<Option<FileBinding>, ReceiptError> {
        let index = self.checked_record(caller, expected)?;
        Ok(self.records[index].ok_or(ReceiptError::NotFound)?.file)
    }
}
