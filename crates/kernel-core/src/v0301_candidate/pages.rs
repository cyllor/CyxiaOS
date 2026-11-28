//! F12 §7.5.6. Delegation metadata only; FrameMeta remains sole physical truth.
use crate::control_plane::Error;

pub const FRAME_COUNT: usize = 262_144;
const INDEX_BYTES: usize = FRAME_COUNT / 4;
const MAX_TRANSFER_PAGES: usize = 32;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    Root,
    Cpu1,
    Cpu2,
    Cpu3,
}

pub struct DelegationIndex {
    bytes: [u8; INDEX_BYTES],
}
const _: () = assert!(core::mem::size_of::<DelegationIndex>() == 65_536);
impl DelegationIndex {
    pub const fn new() -> Self {
        Self {
            bytes: [0; INDEX_BYTES],
        }
    }
    pub fn owner(&self, frame: usize) -> Result<Owner, Error> {
        let byte = *self.bytes.get(frame / 4).ok_or(Error::Invalid)?;
        Ok(match (byte >> ((frame % 4) * 2)) & 3 {
            0 => Owner::Root,
            1 => Owner::Cpu1,
            2 => Owner::Cpu2,
            _ => Owner::Cpu3,
        })
    }
    /// Root-gate variant using the actual canonical FrameMeta ledger.
    /// Caller still holds the exact ID transfer record and both relevant
    /// custody gates. In-flight IDs must be absent from all free lists.
    pub fn reassign_from_ledger(
        &mut self,
        ledger: &crate::frame_meta_v0199::Ledger<'_>,
        frames: &[usize],
        from: Owner,
        to: Owner,
    ) -> Result<(), Error> {
        self.reassign_free(frames, from, to, |id| {
            u32::try_from(id)
                .ok()
                .is_some_and(|id| ledger.exact_free(id) == Ok(true))
        })
    }
    /// Candidate root-gate helper. Caller MUST hold the root and relevant shard
    /// gates, ensure real FREE FrameMeta rows, freeze the exact IDs in unique
    /// transfer custody, and commit quota/ownership changes in the same gate.
    /// `proved_free` is a trusted, nonmutating authority check, NOT EL0 input.
    /// The input must be strictly sorted; no partial update on validation error.
    pub fn reassign_free(
        &mut self,
        frames: &[usize],
        from: Owner,
        to: Owner,
        mut proved_free: impl FnMut(usize) -> bool,
    ) -> Result<(), Error> {
        if frames.is_empty() || frames.len() > MAX_TRANSFER_PAGES || from == to {
            return Err(Error::Invalid);
        }
        let mut prev = None;
        for &id in frames {
            if prev.is_some_and(|p| id <= p) {
                return Err(Error::Invalid);
            }
            if self.owner(id)? != from {
                return Err(Error::Stale);
            }
            if !proved_free(id) {
                return Err(Error::NotReady);
            }
            prev = Some(id);
        }
        for &id in frames {
            let shift = (id % 4) * 2;
            let byte = &mut self.bytes[id / 4];
            *byte = (*byte & !(3 << shift)) | ((to as u8) << shift);
        }
        Ok(())
    }
}
impl Default for DelegationIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
pub enum Kind {
    Page,
    Credit,
}
/// Maximum refill under both the root and subject remainder. This is NOT a grant.
/// Caller establishes an outstanding actual demand and real free objects first.
pub fn refill_amount(kind: Kind, available: u32, root_free: u32, subject_free: u32) -> u32 {
    let (low, high, batch) = match kind {
        Kind::Page => (8u32, 32u32, 32u32),
        Kind::Credit => (1, 4, 4),
    };
    if available > low {
        return 0;
    }
    high.saturating_sub(available)
        .min(batch)
        .min(root_free)
        .min(subject_free)
}
