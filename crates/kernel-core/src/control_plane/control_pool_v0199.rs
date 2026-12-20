//! ResourceSchema v1 protected control-pool limits (§13.7).

use super::Error;
use crate::security::file_media_unified_v1::SNAP_MGMT_CONTROL_KIB;

const KIB: usize = 1024;

#[repr(usize)]
#[derive(Clone, Copy)]
pub enum Row {
    RoleImages,
    RoleStacks,
    El1Stacks,
    OperationsModel,
    SecurityModel,
    Learning,
    DecisionRecords,
    Advice,
    RulesAndPermits,
    IpcAndCompletion,
    AuditAndRecovery,
    ModelIndex,
    Telemetry,
    ControllerAndPublisher,
    KernelMetadata,
    Runtime,
    Uncommitted,
    ProtectedContracts,
    SnapshotManagement,
}

// F11 §13.7.1. Withhold the complete candidate envelope from general
// allocation. This does not enable a shard or authorize a runtime profile.
pub const SHARD_METER_KIB: [usize; 6] = [64, 32, 64, 32, 32, 32];
pub const SHARD_METER_RESERVE_KIB: usize = sum(&SHARD_METER_KIB);
pub const NEW_CONTRACTS_KIB: usize = 68;
pub const CONTROL_POOL_KIB_ROWS: [usize; 18] = [
    1536,
    256,
    160,
    384,
    512,
    1024,
    256,
    32,
    64,
    512,
    10,
    256,
    512,
    512,
    512,
    256,
    1330,
    NEW_CONTRACTS_KIB,
];

#[repr(usize)]
#[derive(Clone, Copy)]
pub enum Contract {
    Bbm,
    Override,
    ExecutorBindings,
    ControlRpc,
    ProtectedIndexes,
}

const CONTRACT_KIB_ROWS: [usize; 5] = [8, 12, 8, 32, 8];

const fn sum(rows: &[usize]) -> usize {
    let mut total = 0;
    let mut index = 0;
    while index < rows.len() {
        total += rows[index];
        index += 1;
    }
    total
}

pub const CONTROL_POOL_BYTES: usize = sum(&CONTROL_POOL_KIB_ROWS) * KIB;

const _: () = assert!(CONTROL_POOL_BYTES == 8 * 1024 * KIB);
const _: () = assert!(sum(&CONTRACT_KIB_ROWS) == NEW_CONTRACTS_KIB);

impl Row {
    pub const fn limit_bytes(self) -> usize {
        let value = match self {
            Self::SnapshotManagement => SNAP_MGMT_CONTROL_KIB as usize,
            Self::Uncommitted => {
                CONTROL_POOL_KIB_ROWS[self as usize]
                    - SNAP_MGMT_CONTROL_KIB as usize
                    - SHARD_METER_RESERVE_KIB
            }
            _ => CONTROL_POOL_KIB_ROWS[self as usize],
        };
        value * KIB
    }
}

const _: () = assert!(SHARD_METER_RESERVE_KIB == 256);
const _: () = assert!(
    Row::Uncommitted.limit_bytes()
        + Row::SnapshotManagement.limit_bytes()
        + SHARD_METER_RESERVE_KIB * KIB
        == CONTROL_POOL_KIB_ROWS[Row::Uncommitted as usize] * KIB
);

impl Contract {
    pub const fn limit_bytes(self) -> usize {
        CONTRACT_KIB_ROWS[self as usize] * KIB
    }
}

/// Check all charges to the same owner together, including smaller objects
/// that share a sub-budget. One row cannot borrow another row's capacity.
pub fn check_charges(charges: &[(Row, usize)]) -> Result<(), Error> {
    let mut used = [0usize; CONTROL_POOL_KIB_ROWS.len() + 1];
    for &(row, bytes) in charges {
        let value = &mut used[row as usize];
        *value = value.checked_add(bytes).ok_or(Error::Exhausted)?;
        if *value > row.limit_bytes() {
            return Err(Error::Exhausted);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_rows_and_snapshot_carve_out_preserve_the_eight_mib_total() {
        assert_eq!(
            CONTROL_POOL_KIB_ROWS,
            [
                1536, 256, 160, 384, 512, 1024, 256, 32, 64, 512, 10, 256, 512, 512, 512, 256,
                1330, 68
            ],
        );
        assert_eq!(CONTROL_POOL_BYTES, 8_388_608);
        assert_eq!(Row::Uncommitted.limit_bytes(), 1022 * 1024);
        assert_eq!(Row::SnapshotManagement.limit_bytes(), 52 * 1024);
        assert_eq!(Row::ProtectedContracts.limit_bytes(), 68 * 1024);
        assert_eq!(CONTRACT_KIB_ROWS, [8, 12, 8, 32, 8]);
    }

    #[test]
    fn uncommitted_cannot_consume_the_shard_and_meter_reserve() {
        let free = Row::Uncommitted.limit_bytes();
        assert_eq!(free, 1022 * KIB);
        assert_eq!(check_charges(&[(Row::Uncommitted, free)]), Ok(()));
        assert_eq!(
            check_charges(&[(Row::Uncommitted, free), (Row::Uncommitted, 1)]),
            Err(Error::Exhausted)
        );
    }

    #[test]
    fn charges_to_one_owner_accumulate_without_borrowing() {
        use Row::{KernelMetadata, ProtectedContracts, Runtime};
        let exact = &[
            (Runtime, 96 * 1024),
            (Runtime, 160 * 1024),
            (KernelMetadata, 1),
        ];
        assert_eq!(check_charges(exact), Ok(()));
        let over = &[
            (Runtime, 96 * 1024),
            (Runtime, 160 * 1024 + 1),
            (KernelMetadata, 1),
        ];
        assert_eq!(check_charges(over), Err(Error::Exhausted));
        assert_eq!(
            check_charges(&[(ProtectedContracts, 68 * 1024 + 1)]),
            Err(Error::Exhausted)
        );
    }

    #[test]
    fn finding_reservation_reduces_the_available_security_model_workspace() {
        use crate::control_plane::security_finding::FINDING_REVIEW_POOL_BYTES;

        let mut charges = [
            (Row::SecurityModel, FINDING_REVIEW_POOL_BYTES),
            (Row::SecurityModel, 504 * 1024),
        ];
        assert_eq!(check_charges(&charges), Ok(()));
        charges[1].1 += 1;
        assert_eq!(check_charges(&charges), Err(Error::Exhausted));
    }
}
