//! Synchronous, volatile backing for one exclusive private mapping. The
//! caller owns the VM gate throughout each operation. No staging borrow,
//! device writer, callback or notification survives a call.
use super::*;

pub struct ColdRam {
    bytes: [u8; 4096],
    refill: ColdRefill,
    binding: Option<(ColdWriteTicket, ColdWaiterKey)>,
    last_fence: u64,
}

impl ColdRam {
    const LIMITS: ColdResources = ColdResources {
        target_pages: 1,
        metadata: 1,
        io: 1,
        notifications: 1,
    };

    pub const EMPTY: Self = Self {
        bytes: [0; 4096],
        refill: ColdRefill::new(Self::LIMITS),
        binding: None,
        last_fence: 0,
    };

    pub fn binding(&self) -> Option<(ColdKey, ColdWaiterKey)> {
        self.binding.map(|(ticket, waiter)| (ticket.key, waiter))
    }

    /// Caller has already reserved the actual refill frame, stopped the
    /// subject and pinned the source. A failed synchronous copy leaves it
    /// resident. The backing cannot be read until source retirement.
    pub fn writeback(
        &mut self,
        key: ColdKey,
        waiter: ColdWaiterKey,
        copy: impl FnOnce(&mut [u8; 4096]) -> bool,
    ) -> Result<(), Error> {
        if self.binding.is_some() {
            return Err(Error::Capacity);
        }
        if !waiter.valid() || key.version != waiter.map_gen || key.version <= self.last_fence {
            return Err(Error::Stale);
        }
        self.refill.insert_resident(key, key.version)?;
        self.refill.prepare_evict(
            key,
            ColdEvictProof {
                backing_complete: true,
                refill_and_stop_guaranteed: true,
            },
        )?;
        let ticket = self.refill.begin_writeback(key)?;
        self.last_fence = key.version;
        if !copy(&mut self.bytes) {
            self.refill
                .fail_writeback(ticket, ColdWriteFailure::Failed)?;
            self.refill.confirm_write_stop(ticket)?;
            self.retire();
            return Err(Error::Io);
        }
        self.refill.commit_writeback(ticket)?;
        self.binding = Some((ticket, waiter));
        Ok(())
    }

    pub fn publish_after_retirement(&mut self, key: ColdKey) -> Result<(), Error> {
        let (ticket, _) = self
            .binding
            .filter(|(t, _)| t.key == key)
            .ok_or(Error::Stale)?;
        self.refill.publish_nonresident(ticket)
    }

    /// Recheck the current VM and frame generations before entering here.
    /// The private target remains unpublished until the complete copy is
    /// independently checked and the caller installs the new leaf.
    pub fn read(
        &mut self,
        key: ColdKey,
        waiter: ColdWaiterKey,
        copy_and_check: impl FnOnce(&[u8; 4096]) -> bool,
    ) -> Result<(), Error> {
        if self.binding() != Some((key, waiter)) {
            return Err(Error::Stale);
        }
        self.refill.request_refill(key, waiter)?;
        let read = self.refill.start_read(key)?;
        if !copy_and_check(&self.bytes) {
            self.refill.complete_read(read, ColdReadOutcome::Failed)?;
            return Err(Error::Io);
        }
        self.refill
            .complete_read(read, ColdReadOutcome::Ready(key.version))?;
        self.refill.ready_for_install(waiter, read)?;
        Ok(())
    }

    /// Only the successful VM publication or confirmed target retirement
    /// can release the single backing slot. No late completion can race it.
    pub fn finish(
        &mut self,
        key: ColdKey,
        waiter: ColdWaiterKey,
        installed: bool,
    ) -> Result<(), Error> {
        if self.binding() != Some((key, waiter)) {
            return Err(Error::Stale);
        }
        if installed {
            self.refill.finish_waiter(waiter, waiter.map_gen, true)?;
        } else if self
            .refill
            .waiter_state(waiter)
            .is_some_and(ColdWaiterState::pending)
            && self.refill.cancel_waiter(waiter)? == ColdCancelOutcome::StopRequired
        {
            return Err(Error::Busy);
        }
        if self.refill.waiter_state(waiter).is_some() {
            self.refill.confirm_waiter_drained(waiter)?;
        }
        self.retire();
        Ok(())
    }

    fn retire(&mut self) {
        self.bytes.fill(0);
        self.refill = ColdRefill::new(Self::LIMITS);
        self.binding = None;
    }
}
