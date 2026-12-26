//! A controlled service can persist a binding in an ordinary, protected
//! one-page file before attempting an external effect. The page is service
//! data. Neither the FILE wire format nor the journal layout changes.
//! A FILE DONE confirms the binding only. A later query grants no authority
//! to send, repeat, complete or retire the external operation.

use super::{
    Error, FileReceiptV4, MountedReceiptQuery, RECEIPT_KEY_BYTES, ReceiptKey, ReceiptQueryCaller,
};
use crate::{
    control_plane::Identity,
    security::{file_structure_v1::BLOCK, offline_config_v1::Principal},
};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"CYX/FILE-EXTERNAL-BOUND/v1";
const PREFIX: usize = DOMAIN.len() + RECEIPT_KEY_BYTES + 9 * 8 + 32;

/// Authenticated facts frozen by the effect owner. The logical identity and
/// transport reference are independent of the FILE ticket and its boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectBinding {
    pub effect_key: u64,
    /// Owner's opaque in-memory digest reference. The full canonical
    /// request digest is stored separately and never truncated.
    pub digest_ref: u64,
    pub request_digest: [u8; 32],
    pub principal: Principal,
    pub service: Identity,
    pub object: Identity,
    pub transport_ref: u64,
}

impl EffectBinding {
    fn prefix(self, key: ReceiptKey) -> Result<[u8; PREFIX], Error> {
        key.validate()?;
        let fields = [
            self.effect_key,
            self.digest_ref,
            self.principal.id,
            self.principal.generation,
            self.service.id,
            self.service.generation,
            self.object.id,
            self.object.generation,
            self.transport_ref,
        ];
        if fields.contains(&0) || self.request_digest == [0; 32] {
            return Err(Error::Invalid);
        }
        let mut out = [0; PREFIX];
        let (domain, rest) = out.split_at_mut(DOMAIN.len());
        domain.copy_from_slice(DOMAIN);
        let (ticket, rest) = rest.split_at_mut(RECEIPT_KEY_BYTES);
        ticket.copy_from_slice(&key.encode());
        let (ids, digest) = rest.split_at_mut(fields.len() * 8);
        for (dst, field) in ids.chunks_exact_mut(8).zip(fields) {
            dst.copy_from_slice(&field.to_le_bytes());
        }
        digest.copy_from_slice(&self.request_digest);
        Ok(out)
    }

    /// Freeze the entire initialized page before FILE admission. The owner
    /// retains the original key and immutable page until reconciliation.
    pub fn freeze_page(self, key: ReceiptKey, page: &mut [u8; BLOCK]) -> Result<(), Error> {
        let prefix = self.prefix(key)?;
        page[..PREFIX].copy_from_slice(&prefix);
        page[PREFIX..].fill(0);
        Ok(())
    }
}

/// Read-only confirmation of an exact FILE commit. The business outcome
/// remains unknown until the service independently supplies its result.
#[derive(Debug, Eq, PartialEq)]
pub struct BoundEffect {
    binding: EffectBinding,
    receipt: FileReceiptV4,
    verified_boot_epoch: u64,
}

impl BoundEffect {
    pub const fn verified_boot_epoch(&self) -> u64 {
        self.verified_boot_epoch
    }

    pub const fn binding(&self) -> EffectBinding {
        self.binding
    }

    pub const fn file_receipt(&self) -> &FileReceiptV4 {
        &self.receipt
    }
}

impl MountedReceiptQuery<'_> {
    /// Match the same FILE operation and the full original binding, including
    /// an earlier boot's retained ticket. A partially written binding or a
    /// FILE BOUND record is insufficient even if its request digest matches.
    pub fn bound_effect(
        &self,
        caller: ReceiptQueryCaller,
        key: ReceiptKey,
        operation_digest: [u8; 32],
        binding: EffectBinding,
    ) -> Result<BoundEffect, Error> {
        self.check_caller(caller)?;
        if binding.principal.id != caller.principal_id {
            return Err(Error::Unauthorized);
        }
        let receipt = self.for_principal(caller, key)?;
        if self.boot_epoch == key.issued_boot_epoch
            && self.principal_generations[key.group_id as usize] != binding.principal.generation
        {
            return Err(Error::Stale);
        }
        if receipt.status != 3 || receipt.result != 0 {
            return Err(Error::Unknown);
        }
        let mut sha = Sha256::new();
        sha.update(binding.prefix(key)?);
        sha.update(&[0; BLOCK - PREFIX][..]);
        let digest: [u8; 32] = sha.finalize().into();
        if receipt.completed_prefix as usize != BLOCK
            || receipt.write_seq == 0
            || receipt.commit_lsn == 0
            || receipt.log_epoch == 0
            || receipt.txid == 0
            || operation_digest == [0; 32]
            || receipt.operation_digest != operation_digest
            || receipt.output_digest != digest
        {
            return Err(Error::Conflict);
        }
        Ok(BoundEffect {
            binding,
            receipt,
            verified_boot_epoch: self.boot_epoch,
        })
    }
}
