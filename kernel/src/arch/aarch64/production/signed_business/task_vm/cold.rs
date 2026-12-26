//! Optional volatile private backing. PROT_NONE is the only selection point:
//! the normal protection transaction has already broken the exact leaf,
//! stopped every executor and received all target-written TLBI receipts.
//! One synchronous slot per VM is charged in the VM metadata budget.
//! No shared, COW, JIT, executable, file or pre-owned frame is eligible.
use super::*;
use cyxia_prototype::domains::tasks::memory_cold::{ColdKey, ColdRam, ColdWaiterKey};

// Diagnostic counters only. No VM decision consults these observations.
// Order: source retired, checked read, installed leaf, unmap cancellation.
#[unsafe(export_name = "V040_COLD_RAM_EVENTS")]
static EVENTS: [core::sync::atomic::AtomicU64; 4] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 4];

fn observe(index: usize) {
    EVENTS[index].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

pub(super) struct Slot {
    ram: ColdRam,
    target: Option<(usize, u64, Handle)>,
}

impl Slot {
    pub(super) const EMPTY: Self = Self {
        ram: ColdRam::EMPTY,
        target: None,
    };

    pub(super) fn ram_available(&self) -> bool {
        self.target.is_none()
    }

    pub(super) fn matches(&self, slot: usize, offset: u64) -> bool {
        self.target
            .is_some_and(|(row, page, _)| (row, page) == (slot, offset))
    }

    pub(super) fn publish(&mut self) {
        let (key, _) = self.ram.binding().unwrap_or_else(|| fatal(BUSINESS_FAULT));
        self.ram
            .publish_after_retirement(key)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        observe(0);
    }

    /// The original fault walker has rechecked the region, permissions,
    /// current root, missing leaf, VM budget and absence of running CPUs.
    pub(super) fn read(
        &mut self,
        ledger: &mut Ledger<'_>,
        frame: Frame,
        subject: Identity,
        address: u64,
        asid: u8,
    ) -> Result<(), SvcError> {
        let (key, waiter) = self.ram.binding().ok_or(SvcError::Stale)?;
        if self.target.map(|(_, _, h)| h) != Some(frame.handle)
            || key.backing_id != subject.id
            || key.backing_gen != subject.generation
            || key.slot_id != u64::from(frame.handle.index()) + 1
            || key.slot_gen != frame.handle.generation()
            || waiter.map_id != address
        {
            return Err(SvcError::Stale);
        }
        ledger.check_unreferenced(frame.handle)?;
        ledger.retain(frame.handle, Reference::Pin, |pa| {
            if pa != frame.address {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        let result = self.ram.read(key, waiter, |bytes| {
            // SAFETY: the exact private frame is committed, exclusively
            // pinned, not published and has no direct alias. The temporary
            // window closes before the pin is released on either outcome.
            matches!(
                unsafe {
                    crate::machine::copy_window::copy_out_and_check(
                        frame.address,
                        subject,
                        asid,
                        bytes,
                    )
                },
                Ok(true)
            )
        });
        ledger.release_ref(frame.handle, Reference::Pin, |_| Ok(()))?;
        result.map_err(|_| SvcError::Conflict)?;
        observe(1);
        Ok(())
    }

    /// Called only after leaf publication or successful ordinary retirement.
    pub(super) fn finish(&mut self, slot: usize, offset: u64, installed: bool) {
        if self.matches(slot, offset) {
            let (key, waiter) = self.ram.binding().unwrap_or_else(|| fatal(BUSINESS_FAULT));
            self.ram
                .finish(key, waiter, installed)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            self.target = None;
            observe(if installed { 2 } else { 3 });
        }
    }
}

impl Vm<'_> {
    pub(super) fn try_cold_write(
        &mut self,
        ledger: &mut Ledger<'_>,
        pending: &PendingProtect,
        offset: u64,
        source: Mapping,
    ) -> Option<Frame> {
        let slot = pending.receipt.region;
        if self.header.cold.target.is_some()
            || source.owned
            || source.shared
            || source.execute
            || !source.present
            || source.frame.handle.owner() != self.header.owner
            || self.states.get(slot, offset)?.has_reserved()
            || self.header.execution.pending_mask() != 0
            || self.header.execution.running_mask() != 0
        {
            return None;
        }
        ledger.check_cold_source(source.frame.handle).ok()?;
        self.header.pending_frames.check(1).ok()?;
        let page = self.regions[slot]?.start() + offset;
        let address = self.header.base + page * PAGE as u64;
        let subject = self.subject();
        let asid = self.asid();
        // The temporary second frame was budgeted before entering this
        // ledger turn. Exhaustion never removes the original reservation.
        let handle = ledger.reserve(self.header.owner).ok()?;
        let target = frame_for(ledger, handle);
        let key = ColdKey {
            backing_id: subject.id,
            backing_gen: subject.generation,
            slot_id: u64::from(handle.index()) + 1,
            slot_gen: handle.generation(),
            version: pending.fence,
        };
        let waiter = ColdWaiterKey {
            map_id: address,
            map_gen: pending.fence,
            request_key: pending.receipt.id,
        };
        let copied = self.header.cold.ram.writeback(key, waiter, |out| {
            // SAFETY: the BBM pin is still held. The exclusive ledger
            // confirmed no foreign mapping, DMA, share or additional pin.
            unsafe {
                crate::machine::copy_window::copy_in(source.frame.address, subject, asid, out)
            }
            .is_ok()
        });
        if copied.is_err() {
            reclaim(ledger, target).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            return None;
        }
        self.header.cold.target = Some((slot, offset, handle));
        Some(target)
    }
}
