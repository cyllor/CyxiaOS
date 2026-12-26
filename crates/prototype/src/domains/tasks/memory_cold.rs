//! Pure host model for the R7.10 AR79-04 cold anonymous refill states.
//!
//! Memory::reserve_cold/restore_cold opt in to this K/W bookkeeping and
//! copy completed content into an ordinary private frame. This module does
//! not own page tables, TLB/cache invalidation, real backing content, ABI
//! fault codes or the expected handlers. `F05` backing, `F08` real I/O and
//! stop, `F12` protection and `F14` fault results are not connected. Callers
//! supply every state-changing fact, so this is a negative-testable host slice
//! for the Proposed R7.10 candidate, not a runtime or formal gate result.
//!
//! K is `ColdKey`; at most one real read is in flight per K. W is
//! `ColdWaiterKey`; every legal mapping keeps its own authorization and final
//! state. Content is an opaque caller-supplied label: `None` means that no
//! content was installed, never a made-up zero page.

use super::Error;

/// Bounded K records in this host model.
pub const MAX_COLD_ENTRIES: usize = 8;
/// Bounded W records (the FAULT_WAIT join queue) in this host model.
pub const MAX_COLD_WAITERS: usize = 4;

/// Physical backing key `K = (backing_id, backing_gen, slot_id, slot_gen,
/// version)`. Every field is part of the identity; zero is rejected as
/// `Error::Format`. The model adds no aliasing rule of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdKey {
    pub backing_id: u64,
    pub backing_gen: u64,
    pub slot_id: u64,
    pub slot_gen: u64,
    pub version: u64,
}

impl ColdKey {
    fn valid(self) -> bool {
        self.backing_id != 0
            && self.backing_gen != 0
            && self.slot_id != 0
            && self.slot_gen != 0
            && self.version != 0
    }
}

/// Waiting mapping key `W = (map_id, map_gen, request_key)`. One W never
/// authorizes another: its generation and permission are rechecked by the
/// caller when the waiter is finalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdWaiterKey {
    pub map_id: u64,
    pub map_gen: u64,
    pub request_key: u64,
}

impl ColdWaiterKey {
    fn valid(self) -> bool {
        self.map_id != 0 && self.map_gen != 0 && self.request_key != 0
    }
}

/// The R7.10 state names. `FaultWait` and `Refilling` are distinct admission
/// points: a waiter may join either, but only a `FaultWait` K may start the
/// single real read. `FaultTerminal` has no content and is not retryable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdState {
    Resident,
    EvictPrepared,
    Writeback,
    WriteFailed,
    WriteUnknown,
    EvictCommitted,
    Nonresident,
    FaultWait,
    Refilling,
    FaultTerminal,
}

/// Per-W state. A terminal state belongs to that W only; cancelling or
/// rejecting one waiter leaves the K and every other W unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdWaiterState {
    FaultWait,
    Refilling,
    Installed,
    Cancelled,
    Unauthorized,
    Stale,
    Failed,
}

impl ColdWaiterState {
    fn pending(self) -> bool {
        matches!(self, Self::FaultWait | Self::Refilling)
    }
}

/// Caller-asserted checks before an eviction is prepared. R7.10 requires the
/// complete backing and the refill/stop guarantee to be available first; if
/// either is not asserted, `prepare_evict` returns `Budget` and the entry
/// stays `Resident`. This model cannot prove either fact itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdEvictProof {
    pub backing_complete: bool,
    pub refill_and_stop_guaranteed: bool,
}

/// The same backing and slot can be written again after a failed eviction.
/// K alone cannot identify which write was stopped or completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdWriteTicket {
    key: ColdKey,
    epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdWriteFailure {
    Failed,
    Unknown,
}

/// Opaque witness for one admitted real read. The epoch separates refill
/// generations of the same K; the read id separates attempts within a
/// generation. A superseded witness is always `Error::Stale`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdReadTicket {
    pub key: ColdKey,
    pub epoch: u64,
    pub read: u64,
}

/// Immutable bytes borrowed from the same trusted I/O completion across
/// independent mapping installs. Only a live completed read can issue it.
pub struct ColdStagedPage<'a> {
    pub(super) ticket: ColdReadTicket,
    pub(super) content: u64,
    pub(super) bytes: &'a [u8; 4096],
}

/// Result handed back by the real read owner. `Ready` carries the caller's
/// content label; `Failed` is an actual read failure and must terminate the
/// entry, never install a zero page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdReadOutcome {
    Ready(u64),
    Failed,
}

/// What happened to a completed real read. `Held` means the last waiter was
/// cancelled, so the real result was retained but not installed; a later
/// `confirm_stop` retires it. `Ready` means the target page is resident and
/// each W still needs its own `finish_waiter` confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdReadCompletion {
    Ready,
    Held,
}

/// Consequence of cancelling one W. Only `StopRequired` leaves work pending:
/// no waiter remains while the real read is still in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdCancelOutcome {
    OthersWaiting,
    Withdrawn,
    StopRequired,
    ResidentRetained,
}

/// The four separately admitted charges R7.10 names for a refill. The same
/// shape is used for limits (`ColdRefill::new`) and live usage
/// (`ColdRefill::usage`). Admission compares each field independently; no
/// field is pooled with another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColdResources {
    pub target_pages: usize,
    pub metadata: usize,
    pub io: usize,
    pub notifications: usize,
}

#[derive(Clone, Copy)]
struct ColdEntry {
    key: ColdKey,
    state: ColdState,
    epoch: u64,
    read: Option<u64>,
    content: Option<u64>,
    held: Option<u64>,
    stop_required: bool,
    target_charged: bool,
    metadata_charged: bool,
    io_charged: bool,
}

#[derive(Clone, Copy)]
struct ColdWaiter {
    key: ColdWaiterKey,
    backing: ColdKey,
    state: ColdWaiterState,
    notified: bool,
}

/// Bounded pure model of `NONRESIDENT` fault admission, single-flight read
/// and per-W finalization. A `ColdReadTicket` is the only capability that can
/// complete a read; a `ColdWaiterKey` is the only capability that can cancel
/// or finalize that waiter.
pub struct ColdRefill {
    limits: ColdResources,
    entries: [Option<ColdEntry>; MAX_COLD_ENTRIES],
    waiters: [Option<ColdWaiter>; MAX_COLD_WAITERS],
    // Keep exact terminal identities until their W-only callbacks have drained.
    // Request keys from different faults need not be ordered.
    retired: [Option<(ColdWaiterKey, ColdWaiterState)>; MAX_COLD_WAITERS],
    next_epoch: u64,
    next_read: u64,
    reads_started: u64,
}

impl ColdRefill {
    pub fn new(limits: ColdResources) -> Self {
        Self {
            limits,
            entries: [None; MAX_COLD_ENTRIES],
            waiters: [None; MAX_COLD_WAITERS],
            retired: [None; MAX_COLD_WAITERS],
            next_epoch: 0,
            next_read: 0,
            reads_started: 0,
        }
    }

    pub fn limits(&self) -> ColdResources {
        self.limits
    }

    /// Live, independently charged usage. A target page retained by a
    /// successful refill stays charged while the entry is resident; metadata
    /// and I/O retire at read completion; a notification belongs to one
    /// waiting W until that W is finalized or cancelled.
    pub fn usage(&self) -> ColdResources {
        let mut usage = ColdResources::default();
        for entry in self.entries.iter().flatten() {
            usage.target_pages += usize::from(entry.target_charged);
            usage.metadata += usize::from(entry.metadata_charged);
            usage.io += usize::from(entry.io_charged);
        }
        for waiter in self.waiters.iter().flatten() {
            usage.notifications += usize::from(waiter.notified);
        }
        usage
    }

    pub fn state(&self, key: ColdKey) -> Option<ColdState> {
        self.entry_index(key)
            .and_then(|i| self.entries[i])
            .map(|entry| entry.state)
    }

    pub fn content(&self, key: ColdKey) -> Option<u64> {
        self.entry_index(key)
            .and_then(|i| self.entries[i])
            .and_then(|entry| entry.content)
    }

    /// Content that completed after its last waiter was cancelled. It is not
    /// installed and is visible only so a stop/hold disposition can be
    /// proven; `confirm_stop` then releases it.
    pub fn held_content(&self, key: ColdKey) -> Option<u64> {
        self.entry_index(key)
            .and_then(|i| self.entries[i])
            .and_then(|entry| entry.held)
    }

    pub fn stop_required(&self, key: ColdKey) -> Option<bool> {
        self.entry_index(key)
            .and_then(|i| self.entries[i])
            .map(|entry| entry.stop_required)
    }

    pub fn waiter_state(&self, waiter: ColdWaiterKey) -> Option<ColdWaiterState> {
        self.waiter_index(waiter)
            .and_then(|i| self.waiters[i])
            .map(|entry| entry.state)
            .or_else(|| {
                self.retired_index(waiter)
                    .and_then(|i| self.retired[i])
                    .map(|(_, state)| state)
            })
    }

    /// The owner has consumed the terminal result and drained all old W-only
    /// callbacks. Only that confirmation allows the same W to be used again.
    /// It never releases K's read, stop, or resident-page obligations.
    pub fn confirm_waiter_drained(&mut self, waiter: ColdWaiterKey) -> Result<(), Error> {
        if let Some(index) = self.retired_index(waiter) {
            self.retired[index] = None;
            return Ok(());
        }
        let index = self.waiter_index(waiter).ok_or(Error::NotFound)?;
        let w = self.waiters[index].as_ref().ok_or(Error::NotFound)?;
        if w.state.pending() || w.notified {
            return Err(Error::Busy);
        }
        self.waiters[index] = None;
        Ok(())
    }

    /// Count of real reads started. This is intentionally incremented only
    /// by `start_read`, so joins can be checked for not adding a read.
    pub fn reads_started(&self) -> u64 {
        self.reads_started
    }

    fn entry_index(&self, key: ColdKey) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.key == key))
    }

    fn waiter_index(&self, waiter: ColdWaiterKey) -> Option<usize> {
        self.waiters
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.key == waiter))
    }

    fn retired_index(&self, waiter: ColdWaiterKey) -> Option<usize> {
        self.retired
            .iter()
            .position(|slot| slot.is_some_and(|(key, _)| key == waiter))
    }

    fn active_waiter_index(&self, waiter: ColdWaiterKey) -> Result<usize, Error> {
        if self.retired_index(waiter).is_some() {
            return Err(Error::Stale);
        }
        self.waiter_index(waiter).ok_or(Error::NotFound)
    }

    /// Insert a resident entry to start a lifecycle. This is setup only; no
    /// refill charge is created here.
    pub fn insert_resident(&mut self, key: ColdKey, content: u64) -> Result<(), Error> {
        if !key.valid() {
            return Err(Error::Format);
        }
        if self.entry_index(key).is_some() {
            return Err(Error::Exists);
        }
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let epoch = self.next_epoch.checked_add(1).ok_or(Error::Overflow)?;
        self.next_epoch = epoch;
        self.entries[slot] = Some(ColdEntry {
            key,
            state: ColdState::Resident,
            epoch,
            read: None,
            content: Some(content),
            held: None,
            stop_required: false,
            target_charged: false,
            metadata_charged: false,
            io_charged: false,
        });
        Ok(())
    }

    /// `RESIDENT -> EVICT_PREPARED`. The source page is retained. Without the
    /// caller's complete-backing and refill/stop assertions the entry stays
    /// `RESIDENT` and no charge is taken. A completed read still pins this
    /// content until every pending W has either finished or cancelled.
    pub fn prepare_evict(&mut self, key: ColdKey, proof: ColdEvictProof) -> Result<(), Error> {
        if self.state(key).ok_or(Error::NotFound)? != ColdState::Resident {
            return Err(Error::Conflict);
        }
        if self
            .waiters
            .iter()
            .flatten()
            .any(|w| w.backing == key && w.state.pending())
        {
            return Err(Error::Busy);
        }
        if !proof.backing_complete || !proof.refill_and_stop_guaranteed {
            return Err(Error::Budget);
        }
        self.entry_mut(key)?.state = ColdState::EvictPrepared;
        Ok(())
    }

    /// No write was admitted, so the original page can resume immediately.
    pub fn cancel_prepared_evict(&mut self, key: ColdKey) -> Result<(), Error> {
        let entry = self.entry_mut(key)?;
        if entry.state != ColdState::EvictPrepared {
            return Err(Error::Conflict);
        }
        entry.state = ColdState::Resident;
        Ok(())
    }

    /// `EVICT_PREPARED -> WRITEBACK`, charging one I/O unit first. A failed
    /// admission leaves the entry prepared and the charge unchanged.
    pub fn begin_writeback(&mut self, key: ColdKey) -> Result<ColdWriteTicket, Error> {
        if self.state(key).ok_or(Error::NotFound)? != ColdState::EvictPrepared {
            return Err(Error::Conflict);
        }
        if self.usage().io >= self.limits.io {
            return Err(Error::Budget);
        }
        let epoch = self.next_epoch.checked_add(1).ok_or(Error::Overflow)?;
        self.next_epoch = epoch;
        let entry = self.entry_mut(key)?;
        entry.epoch = epoch;
        entry.state = ColdState::Writeback;
        entry.io_charged = true;
        Ok(ColdWriteTicket { key, epoch })
    }

    fn write_entry_mut(&mut self, ticket: ColdWriteTicket) -> Result<&mut ColdEntry, Error> {
        let entry = self.entry_mut(ticket.key).map_err(|_| Error::Stale)?;
        if entry.epoch != ticket.epoch {
            return Err(Error::Stale);
        }
        Ok(entry)
    }

    /// An error or indeterminate write is not a stop. Keep the I/O slot,
    /// version and resident source, including any earlier refill charge.
    pub fn fail_writeback(
        &mut self,
        ticket: ColdWriteTicket,
        reason: ColdWriteFailure,
    ) -> Result<(), Error> {
        let entry = self.write_entry_mut(ticket)?;
        if entry.state != ColdState::Writeback {
            return Err(Error::Conflict);
        }
        entry.state = match reason {
            ColdWriteFailure::Failed => ColdState::WriteFailed,
            ColdWriteFailure::Unknown => ColdState::WriteUnknown,
        };
        entry.stop_required = true;
        Ok(())
    }

    /// Called after the I/O owner confirms that this attempt can no longer
    /// access the page or slot. Discard the uncommitted backend result.
    pub fn confirm_write_stop(&mut self, ticket: ColdWriteTicket) -> Result<(), Error> {
        let entry = self.write_entry_mut(ticket)?;
        if !matches!(
            entry.state,
            ColdState::WriteFailed | ColdState::WriteUnknown
        ) {
            return Err(Error::Conflict);
        }
        entry.io_charged = false;
        entry.stop_required = false;
        entry.state = ColdState::Resident;
        Ok(())
    }

    /// `WRITEBACK -> EVICT_COMMITTED` after the caller has confirmed the real
    /// backing content and its generation. The writeback I/O is retired; the
    /// source page is still retained until nonresident publication.
    pub fn commit_writeback(&mut self, ticket: ColdWriteTicket) -> Result<(), Error> {
        let entry = self.write_entry_mut(ticket)?;
        if entry.state != ColdState::Writeback {
            return Err(Error::Conflict);
        }
        entry.state = ColdState::EvictCommitted;
        entry.io_charged = false;
        Ok(())
    }

    /// `EVICT_COMMITTED -> NONRESIDENT`. The source page is retired, so the
    /// source content and any target-page charge retained from an earlier
    /// refill are released together. There is no zero-filled "content".
    pub fn publish_nonresident(&mut self, ticket: ColdWriteTicket) -> Result<(), Error> {
        let entry = self.write_entry_mut(ticket)?;
        if entry.state != ColdState::EvictCommitted {
            return Err(Error::Conflict);
        }
        entry.state = ColdState::Nonresident;
        entry.content = None;
        entry.held = None;
        entry.stop_required = false;
        entry.target_charged = false;
        Ok(())
    }

    /// Admit one W for `key`. With no read in flight the first W changes
    /// `NONRESIDENT -> FAULT_WAIT` and takes one target-page, metadata, I/O
    /// and notification charge. A later W joins the same K without another
    /// target-page, metadata or I/O charge. Reuse only terminal slots whose
    /// result can be retained. A full active queue or retirement history
    /// returns `Capacity`; neither that nor `Budget` retires another W.
    pub fn request_refill(&mut self, key: ColdKey, waiter: ColdWaiterKey) -> Result<(), Error> {
        if !key.valid() || !waiter.valid() {
            return Err(Error::Format);
        }
        let entry_index = self.entry_index(key).ok_or(Error::NotFound)?;
        let state = self.entries[entry_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .state;
        let joining = match state {
            ColdState::Nonresident => false,
            ColdState::FaultWait => true,
            ColdState::Refilling => {
                // The last waiter was cancelled and the read is being stopped.
                // A fresh fault must not silently adopt that dying read.
                if self.stop_required(key) == Some(true) {
                    return Err(Error::Busy);
                }
                true
            }
            _ => return Err(Error::Conflict),
        };
        if self.waiter_index(waiter).is_some() {
            return Err(Error::Exists);
        }
        if self.retired_index(waiter).is_some() {
            return Err(Error::Stale);
        }
        let waiter_index = self
            .waiters
            .iter()
            .position(Option::is_none)
            .or_else(|| {
                self.waiters
                    .iter()
                    .position(|slot| slot.is_some_and(|w| !w.state.pending() && !w.notified))
            })
            .ok_or(Error::Capacity)?;
        let usage = self.usage();
        if usage.notifications >= self.limits.notifications {
            return Err(Error::Budget);
        }
        if !joining
            && (usage.target_pages >= self.limits.target_pages
                || usage.metadata >= self.limits.metadata
                || usage.io >= self.limits.io)
        {
            return Err(Error::Budget);
        }
        if let Some(old) = self.waiters[waiter_index] {
            let slot = self
                .retired
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(Error::Capacity)?;
            *slot = Some((old.key, old.state));
        }
        if !joining {
            let entry = self.entries[entry_index].as_mut().ok_or(Error::NotFound)?;
            entry.state = ColdState::FaultWait;
            entry.stop_required = false;
            entry.held = None;
            entry.target_charged = true;
            entry.metadata_charged = true;
            entry.io_charged = true;
        }
        self.waiters[waiter_index] = Some(ColdWaiter {
            key: waiter,
            backing: key,
            state: if state == ColdState::Refilling {
                ColdWaiterState::Refilling
            } else {
                ColdWaiterState::FaultWait
            },
            notified: true,
        });
        Ok(())
    }

    /// Start the single real read for a `FAULT_WAIT` K. A second call while
    /// the read is in flight is `Busy` and never increments the read count.
    /// Every pending W moves to `REFILLING`, but each keeps its own terminal.
    pub fn start_read(&mut self, key: ColdKey) -> Result<ColdReadTicket, Error> {
        let entry_index = self.entry_index(key).ok_or(Error::NotFound)?;
        let state = self.entries[entry_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .state;
        if state == ColdState::Refilling {
            return Err(Error::Busy);
        }
        if state != ColdState::FaultWait {
            return Err(Error::Conflict);
        }
        let has_waiter = self
            .waiters
            .iter()
            .flatten()
            .any(|waiter| waiter.backing == key && waiter.state == ColdWaiterState::FaultWait);
        if !has_waiter {
            return Err(Error::Conflict);
        }
        let epoch = self.next_epoch.checked_add(1).ok_or(Error::Overflow)?;
        let read = self.next_read.checked_add(1).ok_or(Error::Overflow)?;
        let reads_started = self.reads_started.checked_add(1).ok_or(Error::Overflow)?;
        self.next_epoch = epoch;
        self.next_read = read;
        self.reads_started = reads_started;
        let entry = self.entries[entry_index].as_mut().ok_or(Error::NotFound)?;
        entry.epoch = epoch;
        entry.read = Some(read);
        entry.state = ColdState::Refilling;
        for waiter in self.waiters.iter_mut().flatten() {
            if waiter.backing == key && waiter.state == ColdWaiterState::FaultWait {
                waiter.state = ColdWaiterState::Refilling;
            }
        }
        Ok(ColdReadTicket { key, epoch, read })
    }

    // Completion and stop callbacks must identify the same read, even after
    // cancellation when a completed result is in custody pending disposal.
    fn read_entry_mut(&mut self, ticket: ColdReadTicket) -> Result<&mut ColdEntry, Error> {
        let entry = self.entry_mut(ticket.key).map_err(|_| Error::Stale)?;
        if entry.state != ColdState::Refilling
            || entry.epoch != ticket.epoch
            || entry.read != Some(ticket.read)
        {
            return Err(Error::Stale);
        }
        Ok(entry)
    }

    /// The trusted reader supplies the verified page after physical stop.
    /// A cancelled last waiter still holds the source for confirm_stop and
    /// cannot mint an installable view, even with the original ticket.
    pub fn complete_staged_read<'a>(
        &mut self,
        ticket: ColdReadTicket,
        content: u64,
        bytes: &'a [u8; 4096],
    ) -> Result<ColdStagedPage<'a>, Error> {
        match self.complete_read(ticket, ColdReadOutcome::Ready(content))? {
            ColdReadCompletion::Ready => Ok(ColdStagedPage {
                ticket,
                content,
                bytes,
            }),
            ColdReadCompletion::Held => Err(Error::Busy),
        }
    }

    /// Complete the one real read. A witness from a superseded epoch, read or
    /// key is `Stale` and changes nothing. On `Ready`, the target page becomes
    /// resident and keeps its target-page charge; each W still has to pass
    /// its own `finish_waiter` check. If the last waiter cancelled first, the
    /// content is only held (`Held`) and is never installed. On `Failed`,
    /// every pending W becomes `Failed`, every charge is released and the
    /// host result is `Error::Io` — no zero page or success exists. Mapping
    /// that terminal to the original ABI fault remains F14's unbound work.
    pub fn complete_read(
        &mut self,
        ticket: ColdReadTicket,
        outcome: ColdReadOutcome,
    ) -> Result<ColdReadCompletion, Error> {
        let entry = self.read_entry_mut(ticket)?;
        if entry.held.is_some() {
            return Err(Error::Stale);
        }
        match outcome {
            ColdReadOutcome::Ready(content) => {
                entry.io_charged = false;
                if entry.stop_required {
                    entry.held = Some(content);
                    Ok(ColdReadCompletion::Held)
                } else {
                    // Keep the exact completed read identity for a later
                    // private mapping copy. State rejects a second completion.
                    entry.state = ColdState::Resident;
                    entry.content = Some(content);
                    entry.held = None;
                    entry.stop_required = false;
                    entry.metadata_charged = false;
                    Ok(ColdReadCompletion::Ready)
                }
            }
            ColdReadOutcome::Failed => {
                entry.state = ColdState::FaultTerminal;
                // Preserve the failed read id for its own terminal waiter.
                entry.content = None;
                entry.held = None;
                entry.stop_required = false;
                entry.target_charged = false;
                entry.metadata_charged = false;
                entry.io_charged = false;
                for waiter in self.waiters.iter_mut().flatten() {
                    if waiter.backing == ticket.key && waiter.state.pending() {
                        waiter.state = ColdWaiterState::Failed;
                        waiter.notified = false;
                    }
                }
                Err(Error::Io)
            }
        }
    }

    /// Verify the exact completed source before the VM may touch its target.
    /// The exclusive VM call keeps this waiter stable through publication.
    pub(super) fn ready_for_install(
        &self,
        waiter: ColdWaiterKey,
        ticket: ColdReadTicket,
    ) -> Result<u64, Error> {
        let w = self.waiters[self.active_waiter_index(waiter)?].ok_or(Error::Stale)?;
        if w.backing != ticket.key {
            return Err(Error::Stale);
        }
        let index = self.entry_index(w.backing).ok_or(Error::Stale)?;
        let entry = self.entries[index].as_ref().ok_or(Error::Stale)?;
        if entry.epoch != ticket.epoch || entry.read != Some(ticket.read) {
            return Err(Error::Stale);
        }
        if w.state == ColdWaiterState::Failed && entry.state == ColdState::FaultTerminal {
            return Err(Error::Io);
        }
        if w.state != ColdWaiterState::Refilling {
            return Err(Error::Stale);
        }
        if entry.state != ColdState::Resident || entry.stop_required {
            return Err(Error::NotReady);
        }
        entry.content.ok_or(Error::NotReady)
    }

    /// Cancel exactly one W. Another pending W is never cancelled. If the
    /// cancelled W was the last one and no read started, the reservation is
    /// withdrawn back to `NONRESIDENT`. If the real read is in flight, the K
    /// stays `REFILLING` with `stop_required == true` until the caller either
    /// confirms the real stop or completes and holds the result.
    pub fn cancel_waiter(&mut self, waiter: ColdWaiterKey) -> Result<ColdCancelOutcome, Error> {
        let waiter_index = self.active_waiter_index(waiter)?;
        let (backing, waiter_state) = {
            let entry = self.waiters[waiter_index].as_ref().ok_or(Error::NotFound)?;
            (entry.backing, entry.state)
        };
        if !waiter_state.pending() {
            return Err(Error::Conflict);
        }
        let entry_index = self.entry_index(backing).ok_or(Error::Stale)?;
        let state = self.entries[entry_index]
            .as_ref()
            .ok_or(Error::Stale)?
            .state;
        if !matches!(
            state,
            ColdState::FaultWait | ColdState::Refilling | ColdState::Resident
        ) {
            return Err(Error::Conflict);
        }
        {
            let entry = self.waiters[waiter_index].as_mut().ok_or(Error::NotFound)?;
            entry.state = ColdWaiterState::Cancelled;
            entry.notified = false;
        }
        let remaining = self
            .waiters
            .iter()
            .flatten()
            .filter(|entry| entry.backing == backing && entry.state.pending())
            .count();
        if remaining != 0 {
            return Ok(ColdCancelOutcome::OthersWaiting);
        }
        match state {
            ColdState::FaultWait => {
                let entry = self.entries[entry_index].as_mut().ok_or(Error::Stale)?;
                entry.state = ColdState::Nonresident;
                entry.read = None;
                entry.content = None;
                entry.held = None;
                entry.stop_required = false;
                entry.target_charged = false;
                entry.metadata_charged = false;
                entry.io_charged = false;
                Ok(ColdCancelOutcome::Withdrawn)
            }
            ColdState::Refilling => {
                let entry = self.entries[entry_index].as_mut().ok_or(Error::Stale)?;
                entry.stop_required = true;
                Ok(ColdCancelOutcome::StopRequired)
            }
            ColdState::Resident => Ok(ColdCancelOutcome::ResidentRetained),
            _ => Err(Error::Conflict),
        }
    }

    /// Finalize one W from `REFILLING` after its read reached `RESIDENT`.
    /// The caller rechecks this W's map generation and permission separately:
    /// a wrong generation makes only this W `Stale` (`Error::Stale`), and a
    /// missing permission makes only this W `Unauthorized` (`Error::Auth`).
    /// Both release this W's notification, never another W's or the shared
    /// content. A successful install returns the same content label.
    pub fn finish_waiter(
        &mut self,
        waiter: ColdWaiterKey,
        current_map_gen: u64,
        allowed: bool,
    ) -> Result<u64, Error> {
        let waiter_index = self.active_waiter_index(waiter)?;
        let (backing, waiter_state, map_gen) = {
            let entry = self.waiters[waiter_index].as_ref().ok_or(Error::NotFound)?;
            (entry.backing, entry.state, entry.key.map_gen)
        };
        if waiter_state != ColdWaiterState::Refilling {
            return Err(Error::Conflict);
        }
        let entry_index = self.entry_index(backing).ok_or(Error::Stale)?;
        let current = self.entries[entry_index].as_ref().ok_or(Error::Stale)?;
        if current.state != ColdState::Resident {
            return Err(Error::NotReady);
        }
        let content = current.content.ok_or(Error::NotReady)?;
        if current_map_gen != map_gen {
            let entry = self.waiters[waiter_index].as_mut().ok_or(Error::NotFound)?;
            entry.state = ColdWaiterState::Stale;
            entry.notified = false;
            return Err(Error::Stale);
        }
        if !allowed {
            let entry = self.waiters[waiter_index].as_mut().ok_or(Error::NotFound)?;
            entry.state = ColdWaiterState::Unauthorized;
            entry.notified = false;
            return Err(Error::Auth);
        }
        let entry = self.waiters[waiter_index].as_mut().ok_or(Error::NotFound)?;
        entry.state = ColdWaiterState::Installed;
        entry.notified = false;
        Ok(content)
    }

    /// Retire a `REFILLING` stop obligation after the caller has confirmed
    /// the real read stopped, or after choosing to discard/retire the held
    /// result. Only the original read ticket can release the target-page,
    /// metadata and I/O charges. K alone is reused across cancelled reads.
    pub fn confirm_stop(&mut self, ticket: ColdReadTicket) -> Result<(), Error> {
        let entry = self.read_entry_mut(ticket)?;
        if !entry.stop_required {
            return Err(Error::Conflict);
        }
        // Clearing the ticket invalidates both callbacks. A fresh epoch is
        // allocated by start_read, so retirement needs no spare epoch.
        entry.state = ColdState::Nonresident;
        entry.read = None;
        entry.content = None;
        entry.held = None;
        entry.stop_required = false;
        entry.target_charged = false;
        entry.metadata_charged = false;
        entry.io_charged = false;
        Ok(())
    }

    fn entry_mut(&mut self, key: ColdKey) -> Result<&mut ColdEntry, Error> {
        let index = self.entry_index(key).ok_or(Error::NotFound)?;
        self.entries[index].as_mut().ok_or(Error::NotFound)
    }
}
