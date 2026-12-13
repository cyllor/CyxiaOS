//! Bounded immutable FILE custody, owned by the existing CPU3 ReadState.
//!
//! This module never reads storage or issues authority. Its parent supplies a
//! live capability binding and an independently signature-qualified object.
//! Only the parent's successfully completed, retired READ receipts contribute
//! bytes. Tokens are deliberately neither Copy nor Clone; dropping one does
//! not release custody. UNKNOWN I/O and mappings retain the pin until their
//! actual owners report completion through the private parent hooks.

use sha2::{Digest, Sha256};

// The FILE owner must size signed browser input from the same profile
// that authenticates the bundle. Legacy FILE-only builds have no SDK.
#[cfg(feature = "v0303-browser-runtime-trial")]
pub(super) const SLOTS: usize = cyxia_kernel_core::security::dynamic_runtime::ACTIVE_OBJECTS;
#[cfg(feature = "v0303-browser-runtime-trial")]
pub(super) const READ_BYTES: usize = cyxia_kernel_core::security::dynamic_runtime::ACTIVE_READ_BYTES as usize;
#[cfg(not(feature = "v0303-browser-runtime-trial"))]
pub(super) const SLOTS: usize = if cfg!(any(feature = "v0303-dynamic-runtime-trial", test)) { 3 } else { 0 };
#[cfg(not(feature = "v0303-browser-runtime-trial"))]
pub(super) const READ_BYTES: usize = 256;
#[cfg(feature = "v0303-segmented-runtime-trial")]
use cyxia_kernel_core::security::dynamic_runtime::MAX_SEGMENTED_BYTES as MAX_CONTAINER_BYTES;
#[cfg(not(feature = "v0303-segmented-runtime-trial"))]
const MAX_CONTAINER_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub(super) boot_epoch: u64,
    pub(super) live_view_epoch: u64,
    pub(super) actor: (u64, u64),
    pub(super) root: u64,
    pub(super) asid: u8,
    pub(super) principal: (u64, u64),
    pub(super) service: (u64, u64),
    pub(super) fs_uuid: [u8; 16],
    pub(super) cap: u64,
    pub(super) inode: u16,
    pub(super) inode_generation: u64,
    pub(super) acl_generation: u64,
    pub(super) file_bytes: u64,
    pub(super) write_seq: u64,
}

/// Constructible only by client_read, from VerifiedRuntimeObject getters.
#[derive(Clone, Copy)]
pub(super) struct TrustedObject {
    pub(super) manifest: [u8; 32],
    pub(super) generation: u64,
    pub(super) digest: [u8; 32],
    pub(super) offset: u64,
    pub(super) bytes: u64,
    pub(super) container_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeaseError {
    Invalid,
    Stale,
    Denied,
    Conflict,
    Pending,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Key {
    slot: u8,
    incarnation: u64,
}

pub(crate) struct VerificationToken {
    key: Key,
}
pub(crate) struct ExecutableToken {
    key: Key,
    binding: Binding,
    object: TrustedObject,
}
pub(crate) struct ExecutionMapping {
    key: Key,
    active: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Reference {
    key: Key,
}

impl Reference {
    pub(super) const fn slot(self) -> usize {
        self.key.slot as usize
    }
    pub(super) const fn incarnation(self) -> u64 {
        self.key.incarnation
    }
}

impl ExecutableToken {
    pub(super) const fn reference(&self) -> Reference {
        Reference { key: self.key }
    }
    pub(super) const fn snapshot(&self) -> (Binding, ObjectIdentity) {
        (
            self.binding,
            ObjectIdentity {
                object: self.object,
            },
        )
    }
}

impl ExecutionMapping {
    pub(super) fn reference(&self) -> Result<Reference, LeaseError> {
        if !self.active {
            return Err(LeaseError::Stale);
        }
        Ok(Reference { key: self.key })
    }
    pub(super) fn mark_released(&mut self) {
        self.active = false;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerificationCursor {
    pub(crate) cap: u64,
    pub(crate) offset: u64,
    pub(crate) len: usize,
    pub(crate) verified: u64,
}

/// Read-only information; this value is never accepted as execution authority.
pub(crate) struct ObjectIdentity {
    object: TrustedObject,
}

impl ObjectIdentity {
    pub(crate) const fn manifest_digest(&self) -> [u8; 32] {
        self.object.manifest
    }
    pub(crate) const fn generation(&self) -> u64 {
        self.object.generation
    }
    pub(crate) const fn digest(&self) -> [u8; 32] {
        self.object.digest
    }
    pub(crate) const fn offset(&self) -> u64 {
        self.object.offset
    }
    pub(crate) const fn bytes(&self) -> u64 {
        self.object.bytes
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Verifying,
    Verified,
    Executable,
    Failed,
    ClosingVerification,
    ClosingExecution,
}

struct Slot {
    key: Key,
    binding: Binding,
    object: TrustedObject,
    phase: Phase,
    verified: u64,
    hash: Sha256,
    last_ack: Option<(u64, u64, usize, [u8; 32])>,
    mappings: u32,
}

pub(super) struct Leases {
    slots: [Option<Slot>; SLOTS],
    incarnation: u64,
}

/// Fixed metadata guard for the optional runtime. The
/// existing 16 KiB FILE read/cache/admission owner budget is unchanged.
pub(super) const METADATA_BYTES: usize = if cfg!(feature = "v0303-browser-runtime-trial") {
    4096
} else {
    2048
};
const _: () = assert!(core::mem::size_of::<Leases>() <= METADATA_BYTES);

impl Leases {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { None }; SLOTS],
            incarnation: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    /// Diagnostic counts only; never an admission or retirement proof.
    pub(super) fn diagnostic_counts(&self) -> [u64; 3] {
        self.slots
            .iter()
            .flatten()
            .fold([0; 3], |mut counts, slot| {
                counts[0] += 1;
                counts[1] += u64::from(slot.mappings);
                counts[2] += slot.verified;
                counts
            })
    }

    pub(super) fn mutation_allowed(&self, inode: u16, generation: u64) -> bool {
        !self
            .slots
            .iter()
            .flatten()
            .any(|slot| (slot.binding.inode, slot.binding.inode_generation) == (inode, generation))
    }

    pub(super) fn acquire(
        &mut self,
        binding: Binding,
        object: TrustedObject,
    ) -> Result<VerificationToken, LeaseError> {
        if binding.boot_epoch == 0
            || binding.actor.0 == 0
            || binding.actor.1 == 0
            || binding.root == 0
            || binding.asid == 0
            || binding.principal.0 == 0
            || binding.principal.1 == 0
            || binding.service.0 == 0
            || binding.service.1 == 0
            || binding.fs_uuid == [0; 16]
            || binding.cap == 0
            || binding.inode_generation == 0
            || binding.acl_generation == 0
            || object.manifest == [0; 32]
            || object.generation == 0
            || object.digest == [0; 32]
            || object.bytes == 0
            || object.container_bytes == 0
            || object.container_bytes > MAX_CONTAINER_BYTES
            || object.container_bytes != binding.file_bytes
            || object
                .offset
                .checked_add(object.bytes)
                .is_none_or(|end| end > binding.file_bytes)
        {
            return Err(LeaseError::Invalid);
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(LeaseError::Capacity)?;
        let incarnation = self
            .incarnation
            .checked_add(1)
            .ok_or(LeaseError::Capacity)?;
        let key = Key {
            slot: index as u8,
            incarnation,
        };
        self.slots[index] = Some(Slot {
            key,
            binding,
            object,
            phase: Phase::Verifying,
            verified: 0,
            hash: Sha256::new(),
            last_ack: None,
            mappings: 0,
        });
        self.incarnation = incarnation;
        Ok(VerificationToken { key })
    }

    fn get(&self, key: Key, binding: Binding) -> Result<&Slot, LeaseError> {
        self.slots
            .get(usize::from(key.slot))
            .and_then(Option::as_ref)
            .filter(|slot| slot.key == key && slot.binding == binding)
            .ok_or(LeaseError::Stale)
    }

    fn get_mut(&mut self, key: Key, binding: Binding) -> Result<&mut Slot, LeaseError> {
        self.slots
            .get_mut(usize::from(key.slot))
            .and_then(Option::as_mut)
            .filter(|slot| slot.key == key && slot.binding == binding)
            .ok_or(LeaseError::Stale)
    }

    pub(super) fn cursor(
        &self,
        token: &VerificationToken,
        binding: Binding,
    ) -> Result<VerificationCursor, LeaseError> {
        let slot = self.get(token.key, binding)?;
        match slot.phase {
            Phase::Failed => return Err(LeaseError::Denied),
            Phase::Verifying | Phase::Verified => {}
            _ => return Err(LeaseError::Stale),
        }
        let offset = slot.object.offset + slot.verified;
        let remaining = (slot.object.bytes - slot.verified).min(READ_BYTES as u64);
        // A non-divisor transport width must still retire each page exactly.
        // Never let one verifier READ straddle a G1 inode or skip prefetch.
        let len = if cfg!(feature = "v0303-browser-image-trial") {
            remaining.min(4096 - offset % 4096)
        } else {
            remaining
        };
        Ok(VerificationCursor {
            cap: binding.cap,
            offset,
            len: len as usize,
            verified: slot.verified,
        })
    }

    /// Called only for a completed READ whose exact receipt has been ACKed.
    /// A hash mismatch fails this verifier without falsifying that READ result.
    pub(super) fn observe_ack(
        &mut self,
        binding: Binding,
        request_id: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), LeaseError> {
        if request_id == 0 || bytes.is_empty() || bytes.len() > READ_BYTES {
            return Err(LeaseError::Invalid);
        }
        // Ordinary reads after verification do not use this replay digest.
        // Compute it only for a saved ACK or an advancing verifier, sharing
        // the value if this receipt matches more than one bounded slot.
        let mut chunk_digest: Option<[u8; 32]> = None;
        // Preflight every matching replay before changing any slot. A later
        // conflict must not leave an earlier (possibly reused) slot advanced.
        // Both passes hold the same exclusive borrow of this bounded owner.
        for slot in self
            .slots
            .iter()
            .flatten()
            .filter(|slot| slot.binding == binding)
        {
            if let Some((id, old_offset, len, old_digest)) = slot.last_ack
                && id == request_id
            {
                let digest = *chunk_digest.get_or_insert_with(|| Sha256::digest(bytes).into());
                if (offset, bytes.len(), digest) != (old_offset, len, old_digest) {
                    return Err(LeaseError::Conflict);
                }
            }
        }
        for slot in self
            .slots
            .iter_mut()
            .flatten()
            .filter(|slot| slot.binding == binding)
        {
            if slot.last_ack.is_some_and(|(id, _, _, _)| id == request_id) {
                continue;
            }
            if slot.phase != Phase::Verifying
                || offset != slot.object.offset + slot.verified
                || bytes.len() as u64 > slot.object.bytes - slot.verified
            {
                continue;
            }
            let digest = *chunk_digest.get_or_insert_with(|| Sha256::digest(bytes).into());
            slot.hash.update(bytes);
            slot.verified += bytes.len() as u64;
            slot.last_ack = Some((request_id, offset, bytes.len(), digest));
            if slot.verified == slot.object.bytes {
                let digest: [u8; 32] = slot.hash.clone().finalize().into();
                slot.phase = if digest == slot.object.digest {
                    Phase::Verified
                } else {
                    Phase::Failed
                };
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        &mut self,
        token: &VerificationToken,
        binding: Binding,
    ) -> Result<ExecutableToken, LeaseError> {
        let slot = self.get_mut(token.key, binding)?;
        match slot.phase {
            Phase::Verifying => Err(LeaseError::Pending),
            Phase::Failed => Err(LeaseError::Denied),
            Phase::Verified => {
                slot.phase = Phase::Executable;
                Ok(ExecutableToken {
                    key: token.key,
                    binding: slot.binding,
                    object: slot.object,
                })
            }
            _ => Err(LeaseError::Stale),
        }
    }

    pub(super) fn identity(
        &self,
        token: &ExecutableToken,
        binding: Binding,
    ) -> Result<ObjectIdentity, LeaseError> {
        self.identity_reference(token.reference(), binding)
    }

    pub(super) fn identity_reference(
        &self,
        reference: Reference,
        binding: Binding,
    ) -> Result<ObjectIdentity, LeaseError> {
        let slot = self.get(reference.key, binding)?;
        if slot.phase != Phase::Executable {
            return Err(LeaseError::Stale);
        }
        Ok(ObjectIdentity {
            object: slot.object,
        })
    }

    pub(super) fn retain_mapping(
        &mut self,
        token: &ExecutableToken,
        binding: Binding,
    ) -> Result<ExecutionMapping, LeaseError> {
        self.retain_reference(token.reference(), binding)
    }

    pub(super) fn retain_reference(
        &mut self,
        reference: Reference,
        binding: Binding,
    ) -> Result<ExecutionMapping, LeaseError> {
        let slot = self.get_mut(reference.key, binding)?;
        if slot.phase != Phase::Executable {
            return Err(LeaseError::Stale);
        }
        slot.mappings = slot.mappings.checked_add(1).ok_or(LeaseError::Capacity)?;
        Ok(ExecutionMapping {
            key: reference.key,
            active: true,
        })
    }

    /// The parent calls this only after the VM owner successfully retires the
    /// whole address space. No public caller-supplied success flag is accepted.
    pub(super) fn release_mapping_after_vm_retirement(
        &mut self,
        token: &mut ExecutionMapping,
        binding: Binding,
    ) -> Result<(), LeaseError> {
        if !token.active {
            return Err(LeaseError::Stale);
        }
        self.release_reference_after_vm_retirement(Reference { key: token.key }, binding)?;
        token.active = false;
        Ok(())
    }

    pub(super) fn release_reference_after_vm_retirement(
        &mut self,
        reference: Reference,
        binding: Binding,
    ) -> Result<(), LeaseError> {
        let slot = self.get_mut(reference.key, binding)?;
        slot.mappings = slot.mappings.checked_sub(1).ok_or(LeaseError::Conflict)?;
        Ok(())
    }

    fn retire(
        &mut self,
        key: Key,
        binding: Binding,
        pending: bool,
        execution: bool,
    ) -> Result<(), LeaseError> {
        let slot = self.get_mut(key, binding)?;
        let closing = if execution {
            if !matches!(slot.phase, Phase::Executable | Phase::ClosingExecution) {
                return Err(LeaseError::Stale);
            }
            Phase::ClosingExecution
        } else {
            if !matches!(
                slot.phase,
                Phase::Verifying | Phase::Verified | Phase::Failed | Phase::ClosingVerification
            ) {
                return Err(LeaseError::Stale);
            }
            Phase::ClosingVerification
        };
        slot.phase = closing;
        if pending || slot.mappings != 0 {
            return Err(LeaseError::Pending);
        }
        self.slots[usize::from(key.slot)] = None;
        Ok(())
    }

    pub(super) fn cancel(
        &mut self,
        token: &VerificationToken,
        binding: Binding,
        pending: bool,
    ) -> Result<(), LeaseError> {
        self.retire(token.key, binding, pending, false)
    }

    pub(super) fn close(
        &mut self,
        token: &ExecutableToken,
        binding: Binding,
        pending: bool,
    ) -> Result<(), LeaseError> {
        self.close_reference(token.reference(), binding, pending)
    }

    pub(super) fn close_reference(
        &mut self,
        reference: Reference,
        binding: Binding,
        pending: bool,
    ) -> Result<(), LeaseError> {
        self.retire(reference.key, binding, pending, true)
    }
}
