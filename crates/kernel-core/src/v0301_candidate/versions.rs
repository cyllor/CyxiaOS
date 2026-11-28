//! F12 §7.5.3: bounded consistent observation over the root and selected
//! business shards. No wire fields, seqlock implementation or lock authority
//! are added. The actual protected reader must copy each fact with its version
//! under a short owner gate and enforce the existing timing budget.
use crate::control_plane::Error;

const SHARDS: usize = 3;
const ATTEMPTS: usize = 2;
const MASK: u8 = 0b111;

pub fn next(generation: u64) -> Result<u64, Error> {
    if generation == 0 {
        return Err(Error::Invalid);
    }
    generation.checked_add(1).ok_or(Error::Exhausted)
}

/// Internal candidate observation; shard indices 0–2 correspond to CPU1–3.
/// Unrelated shards are not dependencies; root changes always invalidate.
#[derive(Clone, Copy)]
pub struct Snapshot<T: Copy> {
    root: u64,
    entries: [Option<(u64, T)>; SHARDS],
}

impl<T: Copy> Snapshot<T> {
    pub fn root(&self) -> u64 {
        self.root
    }
    pub fn shard(&self, index: usize) -> Option<(u64, T)> {
        self.entries.get(index).copied().flatten()
    }

    /// Called under the *real* ordered publication gates. This checks only the
    /// captured versions: rule, target generation, reservation, deadline, and
    /// all other live plan constraints must still be checked by the publisher.
    pub fn revalidate(&self, root: u64, shards: [u64; SHARDS]) -> Result<(), Error> {
        if root != self.root {
            return Err(Error::Stale);
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if let Some((seq, _)) = entry {
                if *seq != shards[index] {
                    return Err(Error::Stale);
                }
            }
        }
        Ok(())
    }
}

/// Read root, copy related shard facts, verify the same shards in order,
/// then recheck root. Only consistent copies are returned. Any owner error
/// (including missing resource/expired budget) immediately aborts; no spin.
pub fn capture<T: Copy>(
    mask: u8,
    mut root_version: impl FnMut() -> Result<u64, Error>,
    mut copy_shard: impl FnMut(usize) -> Result<(u64, T), Error>,
    mut shard_version: impl FnMut(usize) -> Result<u64, Error>,
) -> Result<Snapshot<T>, Error> {
    if mask & !MASK != 0 {
        return Err(Error::Invalid);
    }
    for _ in 0..ATTEMPTS {
        let root = root_version()?;
        if root == 0 {
            return Err(Error::NotReady);
        }
        let mut entries = [None; SHARDS];
        for (i, entry) in entries.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                let value = copy_shard(i)?;
                if value.0 == 0 {
                    return Err(Error::NotReady);
                }
                *entry = Some(value);
            }
        }
        let mut stable = true;
        for (i, entry) in entries.iter().enumerate() {
            if let Some((seq, _)) = entry {
                stable &= shard_version(i)? == *seq;
            }
        }
        stable &= root_version()? == root;
        if stable {
            return Ok(Snapshot { root, entries });
        }
    }
    Err(Error::Stale)
}
