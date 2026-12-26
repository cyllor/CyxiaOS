//! Fold simultaneous reasons to wake an existing worker into one scheduler
//! transition. Each producer keeps its own receipt until it observes the
//! returned bit. The batch itself lives only under the caller's owner gate.
use crate::domains::{
    Error, ObjectKey,
    tasks::{RunState, Scheduler},
};

/// The context owner has closed new wake sources under its own guard. Do
/// not disconnect resources until this exact GENERAL worker has settled
/// both dispatch intervals and is no longer a scheduler candidate.
pub fn quiesce_worker(
    scheduler: &mut Scheduler,
    group: ObjectKey,
    worker: ObjectKey,
    now: u64,
) -> Result<(), Error> {
    match scheduler.settled_general_worker(group, worker)? {
        RunState::Runnable => scheduler.set_runnable(worker, false, now),
        RunState::Blocked | RunState::Exited => Ok(()),
    }
}

#[derive(Default)]
pub struct RetainedWakeBatch {
    keys: [Option<ObjectKey>; u8::BITS as usize],
    len: usize,
}

impl RetainedWakeBatch {
    /// An exact peer shares the same acknowledgement even if several wait
    /// owners reported it. Never merge two incarnations of one task.
    pub fn retain(&mut self, key: ObjectKey) -> Result<u8, Error> {
        if key.id == 0 || key.generation == 0 {
            return Err(Error::Format);
        }
        for (i, peer) in self.keys[..self.len].iter().copied().enumerate() {
            if let Some(peer) = peer
                && peer.id == key.id
            {
                return if peer == key {
                    Ok(1 << i)
                } else {
                    Err(Error::Stale)
                };
            }
        }
        let slot = self.keys.get_mut(self.len).ok_or(Error::Capacity)?;
        *slot = Some(key);
        let bit = 1 << self.len;
        self.len += 1;
        Ok(bit)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Consuming the local batch prevents a retry from replaying a prior
    /// ready set. The owner must rebuild from the still-pending records.
    pub fn publish(
        self,
        scheduler: &mut Scheduler,
        group: ObjectKey,
        now: u64,
    ) -> Result<u8, Error> {
        // A key for another live group is not a notification grant. Check
        // the complete set before publishing eligibility for any member.
        for &key in self.keys[..self.len].iter().flatten() {
            if scheduler.live_thread_spec(key)?.group != group {
                return Err(Error::Auth);
            }
        }
        scheduler.wake_retained_batch(&self.keys[..self.len], now)
    }
}
