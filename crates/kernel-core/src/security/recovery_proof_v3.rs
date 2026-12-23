//! RecoveryProof v3 eight-slot capacity and carrier contract.
//!
//! The 256-byte `RecoveryProofV2` record remains the canonical proof
//! payload.  v3 changes the protected accumulator capacity and the carrier
//! page geometry; it is not a reinterpretation of a v2 4 KiB page.

use super::Error;
use super::recovery_proof_v2::{RECOVERY_PROOF_BYTES, RecoveryAccumulator, RecoveryProofV2};

/// v3 accumulator slots.  This is storage capacity, not CPU qualification.
pub const ACCUMULATOR_COUNT: usize = cyxia_contracts::CPU_CAPACITY;
pub const AUDIT_SLOT_BYTES: usize = 8192;
pub const POOL_BYTES: usize = AUDIT_SLOT_BYTES + ACCUMULATOR_COUNT * RECOVERY_PROOF_BYTES;
pub const PAGE_BYTES: usize = 8192;
pub const CARRIER_BYTES: usize = 4 * 4096;
pub const PAGE_MAGIC: [u8; 8] = *b"CYXRPR03";
pub const SPILL_PAGE_MAGIC: [u8; 8] = *b"CYXRPR04";
pub const LOCATOR_MAGIC: [u8; 8] = *b"CYXRPF03";
pub const PAGE_DOMAIN: &[u8] = b"CYX/RECOVERY-PROOF-PAGE/v3";
pub const CARRIER_DOMAIN: &[u8] = b"CYX/RECOVERY-CARRIER/v3";
pub const LOCATOR_DOMAIN: &[u8] = b"CYX/RECOVERY-STORE/v3";

const _: () = assert!(ACCUMULATOR_COUNT == 8);
const _: () = assert!(POOL_BYTES == 10 * 1024);
const _: () = assert!(PAGE_BYTES == 2 * 4096);
const _: () = assert!(CARRIER_BYTES == 4 * 4096);

/// Select from distinct writer watermarks in round-robin order. The
/// protected foreground supplies its actual owner slot and an acquired
/// stop mask. Selection never transfers a writer or advances a watermark.
pub fn pending_writer(
    owner: usize,
    stopped: u64,
    first: usize,
    persisted: &[u64; ACCUMULATOR_COUNT],
    mut events: impl FnMut(usize) -> u64,
) -> Option<usize> {
    if owner >= ACCUMULATOR_COUNT || first >= ACCUMULATOR_COUNT {
        return None;
    }
    let available = stopped | (1u64 << owner);
    (0..ACCUMULATOR_COUNT)
        .map(|offset| (first + offset) % ACCUMULATOR_COUNT)
        .find(|&i| available & (1u64 << i) != 0 && events(i) > persisted[i])
}

/// v3 capacity owner.  Native page/locator integration is a later slice;
/// this type fixes the v3 slot table and leaves v2's 4-slot store untouched.
pub struct RecoveryAuthorityV3 {
    degraded: [RecoveryAccumulator; ACCUMULATOR_COUNT],
}

impl RecoveryAuthorityV3 {
    pub fn new(boot_epoch: u64, cpu_generation: u64) -> Result<Self, Error> {
        let degraded = [
            RecoveryAccumulator::new(boot_epoch, 0, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 1, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 2, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 3, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 4, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 5, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 6, cpu_generation)?,
            RecoveryAccumulator::new(boot_epoch, 7, cpu_generation)?,
        ];
        Ok(Self { degraded })
    }

    pub fn proof(&self, cpu_id: u32) -> Option<&RecoveryProofV2> {
        self.degraded
            .get(cpu_id as usize)
            .map(RecoveryAccumulator::proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_has_eight_accumulators_a_ten_kib_pool_and_v3_carrier_identity() {
        let authority = RecoveryAuthorityV3::new(7, 3).unwrap();
        for cpu in 0..ACCUMULATOR_COUNT as u32 {
            assert_eq!(authority.proof(cpu).unwrap().cpu_id, cpu);
        }
        assert!(authority.proof(ACCUMULATOR_COUNT as u32).is_none());
        assert_eq!(POOL_BYTES, 10240);
        assert_eq!(PAGE_BYTES, 8192);
        assert_eq!(CARRIER_BYTES, 16384);
        assert_ne!(PAGE_MAGIC, SPILL_PAGE_MAGIC);
        assert_eq!(&PAGE_DOMAIN[..], b"CYX/RECOVERY-PROOF-PAGE/v3");
    }
}
