//! F11 §13.7.1 candidate ceilings; not measured linked/peak consumption.
use crate::control_plane::Error;

const KIB: usize = 1024;
use crate::control_plane::control_pool_v0199::{
    CONTROL_POOL_BYTES, Row, SHARD_METER_KIB, SHARD_METER_RESERVE_KIB,
};
pub const CANDIDATE_BYTES: usize = SHARD_METER_RESERVE_KIB * KIB;
pub const REMAINING_BYTES: usize = Row::Uncommitted.limit_bytes();
// Fixed rows include the 576 KiB kernel metadata reservation.
const _: () = assert!(
    6926 * KIB + Row::SnapshotManagement.limit_bytes() + CANDIDATE_BYTES + REMAINING_BYTES
        == CONTROL_POOL_BYTES
);

#[repr(usize)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    PageIndex,
    SubjectQuota,
    CapabilityFamily,
    TransferQueue,
    Audit,
    VersionMeter,
}

pub fn check_charges(charges: &[(Kind, usize)]) -> Result<(), Error> {
    let mut used = [0usize; 6];
    for &(kind, bytes) in charges {
        let i = kind as usize;
        let n = used[i].checked_add(bytes).ok_or(Error::Exhausted)?;
        if n > SHARD_METER_KIB[i] * KIB {
            return Err(Error::Exhausted);
        }
        used[i] = n;
    }
    Ok(())
}
