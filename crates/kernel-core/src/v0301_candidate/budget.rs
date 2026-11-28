//! F11 §13.7.1 candidate ceilings; not measured linked/peak consumption.
use crate::control_plane::Error;

const KIB: usize = 1024;
pub const CANDIDATE_BYTES: usize = 256 * KIB;
pub const REMAINING_BYTES: usize = 1027 * KIB;
const LIMITS: [usize; 6] = [64 * KIB, 32 * KIB, 64 * KIB, 32 * KIB, 32 * KIB, 32 * KIB];
const _: () = assert!(6857 * KIB + 52 * KIB + CANDIDATE_BYTES + REMAINING_BYTES == 8192 * KIB);
const _: () = assert!(
    LIMITS[0] + LIMITS[1] + LIMITS[2] + LIMITS[3] + LIMITS[4] + LIMITS[5] == CANDIDATE_BYTES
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
        if n > LIMITS[i] {
            return Err(Error::Exhausted);
        }
        used[i] = n;
    }
    Ok(())
}
