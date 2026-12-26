//! Native JIT execution, using the existing VM, FrameMeta and target mailboxes.
//!
//! Only private resident anonymous pages enter JIT custody. The browser
//! owner can populate its untouched JIT pages before the first write. The
//! canonical physical ledger excludes new Mapping/Share/DMA aliases throughout
//! JIT custody. A real stopped context is required before every transition;
//! neither an affinity mask nor a TLB receipt can manufacture a CPU stop.
use super::*;

// Bounded trial observation only; never authority, stop evidence or a source
// of ACKs. The native fixture pairs it with protected process exit and hashes.
#[used]
#[unsafe(export_name = "V0303_NATIVE_JIT_REPORT")]
static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
// Last returned error only: magic/version, request, session, wire command,
// stage, native RPC errno, observed start/end, supplied turn deadline. These
// timestamps never extend admission or manufacture a successful completion.
#[used]
#[unsafe(export_name = "V0303_NATIVE_JIT_DIAGNOSTIC")]
static DIAGNOSTIC: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
pub(in super::super::super) const METADATA_BYTES: usize =
    core::mem::size_of::<[AtomicU64; 16]>() + core::mem::size_of::<[AtomicU64; 9]>();
fn observe(index: usize, value: u64) { REPORT[index].store(value, Ordering::Release); }
fn increment(index: usize) { REPORT[index].fetch_add(1, Ordering::AcqRel); }

const OBJECTS: usize = 32;
pub(super) const JIT_RECEIPTS: usize = 64;
// A separate opt-in policy: retire whole private code pages, keep their VA
// unavailable for this address-space generation, and never infer that opaque
// language-runtime references disappeared. Exhaustion is a no-effect refusal.
#[cfg(feature = "v0303-jit-tombstone-trial")]
const TOMBSTONE_SLOTS: usize = 64;

#[cfg(feature = "v0303-jit-tombstone-trial")]
#[derive(Clone, Copy)]
struct Tombstone { address: u64, length: u64, generation: u64 }

#[cfg(feature = "v0303-jit-tombstone-trial")]
#[derive(Clone, Copy)]
struct PageRetirement {
    request: Request,
    fence: u64,
    phase: RetirementPhase,
    next_address: u64,
    pages: [Option<PageChange>; MAX_PAGES],
    cursor: usize,
    guard_released: bool,
    tombstone_slot: usize,
    tombstone: Tombstone,
}

#[cfg(feature = "v0303-jit-tombstone-trial")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum RetirementPhase { Validate, StartBatch, Reclaim }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in super::super::super) struct Ticket {
    pub request_id: u64,
    pub content_generation: u64,
    pub session_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super::super) enum Command {
    BeginWrite,
    EndWrite,
    Flush,
    RegisterObject,
    RetireObject,
    RetireRange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super::super) struct Request {
    pub request_id: u64,
    pub session_id: u64,
    pub writer: Identity,
    pub command: Command,
    pub address: u64,
    pub length: u64,
    pub ticket: Ticket,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super::super) enum Outcome {
    Complete(Ticket),
    Pending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super::super) struct ReferenceToken {
    object: u64,
    generation: u64,
    reference_id: u64,
}

#[derive(Clone, Copy)]
struct Object {
    address: u64,
    length: u64,
    generation: u64,
    references: u32,
    // Once user code has observed an entry address, PC/LR alone do not prove
    // every stack/heap/callback reference dead. Only native lifetime custody
    // may clear this obligation; a V8 unregister request never clears it.
    untracked_references: bool,
}
impl Object {
    fn overlaps(self, start: u64, end: u64) -> bool {
        self.address < end && start < self.address + self.length
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Break, Make, ReadyPublish, Publish, Commit, NextBatch,
    #[cfg(feature = "v0303-browser-runtime-trial")]
    Populate,
}

#[derive(Clone, Copy)]
struct PageChange {
    slot: usize,
    offset: u64,
    previous: Mapping,
    next: Mapping,
    transition: Option<TransitionKey>,
    request: Option<TransitionRequest>,
}

#[derive(Clone, Copy)]
struct Pending {
    request: Request,
    fence: u64,
    phase: Phase,
    pages: [Option<PageChange>; MAX_PAGES],
    refused: bool,
    cursor: u8,
    next_slot: usize,
    remaining: usize,
}
const _: () = assert!(MAX_PAGES <= u8::MAX as usize);

#[derive(Clone, Copy)]
struct Stopping { request: Request, key: u64 }

#[derive(Clone, Copy)]
pub(super) struct Receipt { pub(super) request: Request, pub(super) ticket: Ticket }

pub(super) struct State {
    objects: [Option<Object>; OBJECTS],
    object_generation: u64,
    content_generation: u64,
    ticket: Ticket,
    writer: Option<Identity>,
    writable: bool,
    closed: bool,
    stopping: Option<Stopping>,
    pending: Option<Pending>,
    retirement: Option<Request>,
    reference_generation: u64,
    references: [Option<ReferenceToken>; OBJECTS],
    last_session: u64,
    last_request: u64,
    #[cfg(feature = "v0303-jit-tombstone-trial")]
    tombstones: [Option<Tombstone>; TOMBSTONE_SLOTS],
    #[cfg(feature = "v0303-jit-tombstone-trial")]
    page_retirement: Option<PageRetirement>,
}
impl State {
    pub(super) const fn new() -> Self {
        Self {
            objects: [None; OBJECTS], object_generation: 0, content_generation: 0,
            ticket: Ticket { request_id: 0, content_generation: 0, session_id: 0 },
            writer: None, writable: false, closed: false, stopping: None, pending: None,
            retirement: None, reference_generation: 0, references: [None; OBJECTS],
            last_session: 0, last_request: 0,
            #[cfg(feature = "v0303-jit-tombstone-trial")]
            tombstones: [None; TOMBSTONE_SLOTS],
            #[cfg(feature = "v0303-jit-tombstone-trial")]
            page_retirement: None,
        }
    }
    /// The scheduler applies this gate to every real thread before root entry.
    /// While an RW/NX scope is open, only that protected writer can execute
    /// static code. All JIT pages remain NX even for that writer.
    pub(super) fn allows_entry(&self, thread: Identity) -> bool {
        !self.closed && self.stopping.is_none()
            && self.pending.is_none() && self.retirement.is_none()
            && (!self.writable || self.writer == Some(thread))
    }

    fn writer_matches(&self, request: Request) -> bool {
        self.writable && self.writer == Some(request.writer)
            && self.ticket == request.ticket && request.session_id == self.ticket.session_id
    }
}

impl Vm<'_> {
    fn jit_record(&mut self, request: Request, ticket: Ticket) {
        self.jit_receipts.complete(Receipt { request, ticket }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.header.jit.last_session = request.session_id;
        self.header.jit.last_request = request.request_id;
    }
    pub(super) fn jit_requires_retirement(&self) -> bool {
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.header.jit.page_retirement.is_some() { return true; }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if self.jit_populating().is_some() { return true; }
        self.header.jit.retirement.is_some()
    }

    pub(in super::super) fn jit_allows_entry(&self, thread: Identity) -> bool {
        self.header.jit.allows_entry(thread)
    }

    /// Exec may rotate the protected session only after all code and writer
    /// obligations ended. Completed receipts remain under their old session;
    /// neither a fresh user sequence nor replacing registers erases custody.
    pub(in super::super) fn jit_allows_exec(&self) -> bool {
        !self.header.jit.closed && !self.header.jit.writable && self.header.jit.writer.is_none()
            && self.header.jit.stopping.is_none() && self.header.jit.pending.is_none() && self.header.jit.retirement.is_none()
            && self.header.jit.objects.iter().all(Option::is_none)
            && self.header.jit.references.iter().all(Option::is_none)
    }

    pub(in super::super) fn jit_request_retained(&self, request_id: u64) -> bool {
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.header.jit.page_retirement.is_some_and(|p| p.request.request_id == request_id) {
            return true;
        }
        self.header.jit.stopping.is_some_and(|p| p.request.request_id == request_id)
            || self.header.jit.pending.is_some_and(|p| p.request.request_id == request_id)
            || self.header.jit.retirement.is_some_and(|r| r.request_id == request_id)
    }

    /// Called only by the protected endpoint after a successful copy-out of
    /// this exact terminal reply. User counters cannot reclaim receipts, and
    /// delivery of a newer result never erases an earlier unknown result.
    pub(in super::super) fn jit_receipt_delivered(&mut self, session: u64, request: u64)
        -> Result<(), Errno>
    {
        self.jit_receipts.delivered(session, request)?;
        // Keep the completed-request frontier even when the receipt array is
        // empty. The native endpoint authenticates every session transition.
        Ok(())
    }

    pub(in super::super) fn jit_overlaps(&self, address: u64, length: u64) -> bool {
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(r) = self.jit_populating().or(self.header.jit.retirement)
            && r.command == Command::RegisterObject
            && r.address < address.saturating_add(length) && address < r.address + r.length
        { return true; }
        self.jit_object_overlaps(address, length)
    }

    fn jit_object_overlaps(&self, address: u64, length: u64) -> bool {
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.jit_tombstone_overlaps(address, length) { return true; }
        let Some(end) = address.checked_add(length) else { return true; };
        self.header.jit.objects.iter().flatten().any(|o| o.overlaps(address, end))
    }

    /// Protected endpoint dispatch validates the RuntimeBundle and session
    /// before calling this. This method independently checks the real owner,
    /// native foreground, stopped CPU set, original key and finite capacity.
    pub(in super::super) fn jit(
        &mut self, space: Space, deadline_ns: u64, request: Request,
    ) -> Result<Outcome, Errno> {
        let started = now_ns();
        let mut stage = 1;
        let result = self.jit_execute(space, deadline_ns, request, &mut stage);
        if result.is_err() && !self.jit_request_retained(request.request_id)
            && self.execution_stop_key().is_none() {
            self.jit_receipts.cancel_unaccepted(request);
        }
        if let Err(error) = result {
            let command = match request.command {
                Command::BeginWrite => 4, Command::EndWrite => 5, Command::Flush => 6,
                Command::RegisterObject => 7, Command::RetireObject => 8, Command::RetireRange => 9,
            };
            let row = [request.request_id, request.session_id, command, stage,
                error as i64 as u64, started, now_ns(), deadline_ns];
            DIAGNOSTIC[0].store(0, Ordering::Release);
            for (cell, value) in DIAGNOSTIC[1..].iter().zip(row) {
                cell.store(value, Ordering::Relaxed);
            }
            DIAGNOSTIC[0].store(0x4359_584a_4447_3131, Ordering::Release);
        }
        result
    }

    fn jit_execute(&mut self, space: Space, deadline_ns: u64, request: Request,
        stage: &mut u64,
    ) -> Result<Outcome, Errno> {
        if space.actor != self.subject()
            || request.request_id == 0 || request.session_id == 0 || !request.writer.valid()
        { return Err(Errno::Auth); }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(layout) = self.process_layout() {
            if layout.class() != ProcessClass::V8Host {
                return Err(Errno::Auth);
            }
            // A sub-page object inherits the classification of every page
            // it touches. Only the JIT window may ever enter code custody.
            if !matches!(request.command, Command::BeginWrite | Command::EndWrite) {
                let first = request.address & !(PAGE as u64 - 1);
                let end = request.address.checked_add(request.length)
                    .and_then(|end| end.checked_next_multiple_of(PAGE as u64))
                    .ok_or(Errno::Format)?;
                if request.length == 0 { return Err(Errno::Format); }
                managed(layout.check_mapping(Purpose::JitCode, first, end - first))?;
            }
        }
        if let Some(receipt) = self.jit_receipts.completed()
            .find(|r| r.request.session_id == request.session_id
                && r.request.request_id == request.request_id)
        {
            return if receipt.request == request { Ok(Outcome::Complete(receipt.ticket)) }
                else { Err(Errno::Conflict) };
        }
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if let Some(pending) = self.header.jit.page_retirement {
            if pending.request != request { return Err(Errno::Again); }
            *stage = 25;
            return self.jit_advance_page_retirement(Some(deadline_ns));
        }
        if let Some(pending) = self.header.jit.pending {
            if pending.request != request { return Err(Errno::Again); }
            #[cfg(feature = "v0303-browser-runtime-trial")]
            if pending.phase == Phase::Populate {
                *stage = 20;
                if !self.jit_can_reopen() {
                    return Ok(self.jit_abandon_registration(request));
                }
                if self.header.execution.running_mask() != 0 || self.execution_stop_key().is_some()
                    || self.header.pending_protect.is_some() || self.header.pending_unmap.is_some()
                { return Ok(Outcome::Pending); }
                return match self.jit_register(space, request, deadline_ns) {
                    Ok(Outcome::Complete(ticket)) => {
                        self.header.jit.pending = None;
                        self.header.jit.closed = false;
                        Ok(Outcome::Complete(ticket))
                    }
                    Ok(Outcome::Pending) | Err(Errno::Again) => Ok(Outcome::Pending),
                    Err(_) => Ok(self.jit_abandon_registration(request)),
                };
            }
            *stage = 10;
            return self.jit_advance(false, Some(deadline_ns));
        }
        if self.header.jit.stopping.is_some_and(|stopping| stopping.request != request) {
            return Err(Errno::Again);
        }
        if let Some(retirement) = self.header.jit.retirement {
            if retirement != request { return Err(Errno::Again); }
            *stage = 22;
            // A revoked page-retirement request has already transferred
            // custody to VM teardown. Never replay it as object retirement.
            return if !cfg!(feature = "v0303-jit-tombstone-trial")
                && matches!(request.command, Command::RetireObject | Command::RetireRange) {
                self.jit_retire(request)
            } else { Ok(Outcome::Pending) };
        }
        if self.header.retiring || !self.live() { return Err(Errno::Auth); }
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.header.pending_vm_stop.is_some()
            || (self.execution_stop_key().is_some() && self.header.jit.stopping.is_none())
        {
            // A pending fault or ordinary VM operation owns its stop. New
            // JIT work cannot consume that key merely because every target
            // has already returned. Original JIT continuations and receipts
            // were handled above, including a matching pre-transition stop.
            return Err(Errno::Again);
        }
        if self.header.jit.last_session == request.session_id
            && request.request_id <= self.header.jit.last_request
        { return Err(Errno::Stale); }
        if self.header.pending_protect.is_some() || self.header.pending_unmap.is_some()
            || (self.header.jit.closed && self.header.jit.stopping.is_none()) {
            return Err(Errno::Again);
        }
        if self.header.execution.running_mask() != 0
            && !matches!(request.command, Command::BeginWrite | Command::EndWrite)
            && !(cfg!(feature = "v0303-jit-tombstone-trial")
                && matches!(request.command, Command::RetireObject | Command::RetireRange))
        { return Err(Errno::Auth); }
        self.jit_receipts.prepare(request)?;
        observe(0, 0x4359_584a_4954_3131);
        observe(1, 1);
        match request.command {
            Command::BeginWrite => {
                if self.header.jit.writable || self.header.jit.writer.is_some() { return Err(Errno::Busy); }
                let generation = self.header.jit.content_generation.checked_add(1).ok_or(Errno::Capacity)?;
                let ticket = Ticket { request_id: request.request_id,
                    content_generation: generation, session_id: request.session_id };
                if !self.jit_stop_before_transition(request, deadline_ns, stage)? {
                    return Ok(Outcome::Pending);
                }
                self.jit_start_stopped_transition(request, deadline_ns, true, stage)?;
                self.header.jit.ticket = ticket;
                self.header.jit.content_generation = generation;
                self.header.jit.writer = Some(request.writer);
                // The break and its recorded request own this turn. Target
                // acknowledgements and make work resume on a fresh dispatch.
                Ok(Outcome::Pending)
            }
            Command::EndWrite => {
                if !self.header.jit.writer_matches(request) { return Err(Errno::Auth); }
                if !self.jit_stop_before_transition(request, deadline_ns, stage)? {
                    return Ok(Outcome::Pending);
                }
                self.jit_start_stopped_transition(request, deadline_ns, false, stage)?;
                Ok(Outcome::Pending)
            }
            Command::RegisterObject => { *stage = 20; self.jit_register(space, request, deadline_ns) }
            Command::RetireObject | Command::RetireRange => {
                *stage = 22;
                #[cfg(feature = "v0303-jit-tombstone-trial")]
                { return self.jit_begin_page_retirement(request, deadline_ns, stage); }
                #[cfg(not(feature = "v0303-jit-tombstone-trial"))]
                { self.jit_retire(request) }
            }
            Command::Flush => {
                *stage = 21;
                let end = request.address.checked_add(request.length).ok_or(Errno::Format)?;
                if request.length == 0 || !self.header.jit.objects.iter().flatten()
                    .any(|o| o.address <= request.address && end <= o.address + o.length)
                { return Err(Errno::Auth); }
                if self.header.jit.writable && !self.header.jit.writer_matches(request) { return Err(Errno::Auth); }
                // A dirty-range hint cannot publish execution. EndWrite cleans
                // every controlled physical page after it freezes all writers.
                let ticket = self.header.jit.ticket;
                self.jit_record(request, ticket);
                Ok(Outcome::Complete(ticket))
            }
        }
    }

    /// The running set is never cleared by the requesting CPU. Close entry
    /// once, retain the exact request, and consume target-owned stop receipts
    /// only after the complete native Context has returned. No PTE or code
    /// bytes change in this phase. Existing serial callers already hold a
    /// real stopped Context and continue through the ordinary fence path.
    fn jit_stop_before_transition(&mut self, request: Request, deadline_ns: u64,
        stage: &mut u64,
    ) -> Result<bool, Errno> {
        if let Some(stopping) = self.header.jit.stopping {
            if stopping.request != request { return Err(Errno::Again); }
            *stage = 23;
            return managed(self.poll_execution_stop(stopping.key));
        }
        if self.header.execution.running_mask() == 0 { return Ok(true); }
        *stage = 23;
        // Stop, BBM and (for EndWrite) code publication each consume a distinct
        // internal key. Preflight before accepting any stop obligation.
        let phases = match request.command {
            Command::BeginWrite | Command::EndWrite => {
                let batches = SPARSE_PAGE_SLOTS.div_ceil(MAX_PAGES) as u64;
                batches * if request.command == Command::EndWrite { 2 } else { 1 }
            }
            // The exact page-retirement span was already preflighted.
            _ => 1,
        };
        self.header.fence_sequence.checked_add(1 + phases).ok_or(Errno::Capacity)?;
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        let stopped = try_metadata(self.subject(), deadline_ns, || {
            managed(admit_vm(self.subject(), Some(deadline_ns)))?;
            managed(self.begin_execution_stop())
        });
        // Even a failed SGI/metadata observation after acceptance retains the
        // original key. A later owner turn continues it rather than restarting
        // the operation or letting this stopped writer re-enter user mode.
        if let Some(key) = self.execution_stop_key() {
            self.header.jit.stopping = Some(Stopping { request, key });
            self.header.jit.closed = true;
            observe(11, request.request_id);
        }
        stopped.map(|(_, complete)| complete)
    }

    fn jit_start_stopped_transition(&mut self, request: Request, deadline_ns: u64,
        write: bool, stage: &mut u64,
    ) -> Result<(), Errno> {
        match self.jit_begin_transition(request, deadline_ns, write, stage) {
            Ok(()) => { self.header.jit.stopping = None; Ok(()) }
            Err(error) => {
                // Only a confirmed pre-break cancellation may remove stop
                // custody. Capacity/Busy before that point remains retained.
                if self.header.jit.stopping.is_some() && self.execution_stop_key().is_none() {
                    self.header.jit.stopping = None;
                    self.header.jit.closed = false;
                    observe(11, 0);
                }
                Err(error)
            }
        }
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    fn jit_populating(&self) -> Option<Request> {
        self.header.jit.pending.as_ref().filter(|p| p.phase == Phase::Populate).map(|p| p.request)
    }

    #[cfg(feature = "v0303-browser-runtime-trial")]
    fn jit_abandon_registration(&mut self, request: Request) -> Outcome {
        // No BBM has started and no frame was claimed. The ordinary VM owns
        // every RW/NX page and reservation through its final invalidation.
        // Neither user entry nor a late retry may complete this request.
        self.header.jit.retirement = Some(request);
        self.header.jit.pending = None;
        self.header.jit.closed = true;
        Outcome::Pending
    }

    fn jit_register(&mut self, _space: Space, request: Request, deadline_ns: u64) -> Result<Outcome, Errno> {
        if !self.header.jit.writer_matches(request) || request.length == 0 { return Err(Errno::Auth); }
        if now_ns() >= deadline_ns { return Err(Errno::Again); }
        let end = request.address.checked_add(request.length).ok_or(Errno::Format)?;
        if self.jit_object_overlaps(request.address, request.length) { return Err(Errno::Conflict); }
        let object_slot = self.header.jit.objects.iter().position(Option::is_none).ok_or(Errno::Capacity)?;
        let generation = self.header.jit.object_generation.checked_add(1).ok_or(Errno::Capacity)?;
        if request.address < self.header.base || !self.contains(end - 1) { return Err(Errno::Auth); }
        let first = (request.address - self.header.base) / PAGE as u64;
        let last = (end - 1 - self.header.base) / PAGE as u64;
        if last - first >= MAX_PAGES as u64 { return Err(Errno::Capacity); }
        // Complete immutable preflight before claiming any physical custody.
        let mut frames = [None; MAX_PAGES];
        #[cfg(feature = "v0303-browser-runtime-trial")]
        let (mut missing, mut needed) = (None, 0usize);
        for (at, page) in (first..=last).enumerate() {
            let Some(mapping) = self.mapping(page) else {
                #[cfg(feature = "v0303-browser-runtime-trial")]
                if self.process_layout().is_some() {
                    // The process role and rounded JIT window were checked
                    // by jit_execute. Require one live private Linux extent
                    // with explicit RW permission, including the last byte.
                    let (slot, region) = self.regions.iter().enumerate()
                        .find_map(|(i, r)| r.as_ref().filter(|r| r.owns(page)).map(|r| (i, r)))
                        .ok_or(Errno::Fault)?;
                    let offset = page - region.start();
                    let first_offset = first.checked_sub(region.start()).ok_or(Errno::Auth)?;
                    if region.range(first_offset * PAGE as u64, last - first + 1, PAGE as u64).is_err()
                        || self.regions.backing(slot).is_some()
                        || self.regions.permissions(slot).as_ref().and_then(|p| p.at(offset))
                            != Some(Protection::ReadWrite)
                    { return Err(Errno::Auth); }
                    let address = self.header.region.page_address(page).ok_or(Errno::Fault)?;
                    let Some(level @ 5..=7) = managed(self.tables.fault_level(_space, address))?
                        else { return Err(Errno::Fault); };
                    match self.states.get(slot, offset) {
                        None => needed += 1,
                        Some(state) if state.has_reserved() && level == 7 => (),
                        Some(_) => return Err(Errno::Conflict),
                    }
                    missing.get_or_insert((address, level, slot, offset));
                    continue;
                }
                return Err(Errno::Fault);
            };
            if !mapping.present || !mapping.write || mapping.execute || mapping.shared || mapping.owned {
                return Err(Errno::Auth);
            }
            #[cfg(feature = "v0303-browser-runtime-trial")]
            if self.process_layout().is_some() {
                let address = self.header.region.page_address(page).ok_or(Errno::Fault)?;
                if self.tables.leaf(_space, address)? != managed(mapping.descriptor())? {
                    return Err(Errno::Conflict);
                }
            }
            if self.regions.backings().enumerate().any(|(slot, lease)| lease.is_some()
                && self.regions[slot].as_ref().is_some_and(|r| r.owns(page)))
            { return Err(Errno::Auth); }
            if unsafe { direct_leaf(mapping.frame.address).map_err(|_| Errno::Auth)?.read_volatile() } != 0 {
                return Err(Errno::Auth);
            }
            frames[at] = Some(mapping.frame);
        }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some((address, level, slot, offset)) = missing {
            if self.states.free_capacity() < needed { return Err(Errno::NoMemory); }
            if needed != 0 && first != last {
                // The data-page owner only charges the current page. Check
                // the whole span here when more backing is still required.
                self.preflight_budget(VmUsage { committed_pages: needed as u64, ..VmUsage::ZERO })?;
            }
            // One real anonymous reservation or commit per paid dispatch.
            // A fresh walk on the next dispatch must prove residency. Busy
            // does not grant custody, and an old fault level is never reused.
            return try_metadata(self.subject(), deadline_ns, || {
                managed(admit_vm(self.subject(), Some(deadline_ns)))?;
                let starting = self.jit_populating().is_none();
                self.header.jit.closed = true;
                let retry = self.populate_data_page(_space, address, true, level, Some(deadline_ns));
                if starting && self.states.get(slot, offset).is_none() {
                    // Atomic table/frame reservation refused before the
                    // first effect. No key or empty row may strand a writer.
                    self.header.jit.closed = false;
                    return Err(if retry { Errno::Again } else { Errno::NoMemory });
                }
                if !retry {
                    return Ok(self.jit_abandon_registration(request));
                }
                if starting {
                    self.header.jit.pending = Some(Pending {
                        request, phase: Phase::Populate, fence: 0, pages: [None; MAX_PAGES],
                        refused: false, cursor: 0, next_slot: 0, remaining: 0,
                    });
                }
                Ok(Outcome::Pending)
            });
        }
        managed(with_business_ledger(|ledger| {
            // Claiming is idempotent for other code objects on the same page.
            // A refusal is retained as alias exclusion, never a physical free.
            // The exact native ledger checks every Mapping/Share/DMA counter.
            for frame in frames.iter().flatten() { ledger.can_claim_jit(frame.handle)?; }
            admit_vm(self.subject(), Some(deadline_ns))?;
            for frame in frames.iter().flatten() { ledger.claim_jit(frame.handle)?; }
            Ok(())
        }))?;
        self.header.jit.objects[object_slot] = Some(Object { address: request.address, length: request.length,
            generation, references: 0, untracked_references: false });
        self.header.jit.object_generation = generation;
        increment(4);
        let ticket = self.header.jit.ticket;
        self.jit_record(request, ticket);
        Ok(Outcome::Complete(ticket))
    }

    fn jit_begin_transition(&mut self, request: Request, deadline_ns: u64, write: bool,
        stage: &mut u64,
    ) -> Result<(), Errno> {
        *stage = 2;
        let batches = SPARSE_PAGE_SLOTS.div_ceil(MAX_PAGES) as u64;
        self.header.fence_sequence.checked_add(batches * if write { 1 } else { 2 }).ok_or(Errno::Capacity)?;
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        *stage = 3;
        managed(self.validate_leaves())?;
        self.jit_begin_transition_batch(request, deadline_ns, write, None, stage)
    }

    fn jit_begin_transition_batch(&mut self, request: Request, deadline_ns: u64, write: bool,
        previous_batch: Option<Pending>, stage: &mut u64,
    ) -> Result<(), Errno> {
        let cursor = previous_batch.map_or(0, |p| p.next_slot);
        let mut remaining = previous_batch.map_or_else(|| {
            if cfg!(feature = "v0303-browser-runtime-trial")
                && self.header.jit.objects.iter().all(Option::is_none) {
                // No registered code exists yet. The first real fence still
                // closes the actual execution set before granting a writer.
                0
            } else {
                self.states.len()
            }
        }, |p| p.remaining);
        let width = if remaining == 0 { 0 } else { MAX_PAGES.min(SPARSE_PAGE_SLOTS - cursor) };
        if remaining != 0 && width == 0 { return Err(Errno::Conflict); }
        let mut pages = [None; MAX_PAGES];
        let mut requests = [None; MAX_PAGES];
        let mut count = 0;
        for (slot, offset, state) in managed(self.states.slot_window(cursor, width))? {
            remaining = remaining.checked_sub(1).ok_or(Errno::Conflict)?;
            let region = self.regions[slot].as_ref().ok_or(Errno::Stale)?;
            let address = self.header.base + (region.start() + offset) * PAGE as u64;
            if !self.jit_overlaps(address, PAGE as u64) { continue; }
            let previous = state.mapping().ok_or(Errno::Stale)?;
            if previous.shared || previous.owned || !previous.present || count == MAX_PAGES {
                return Err(Errno::Auth);
            }
            let next = Mapping { write, execute: !write, ..previous };
            let transition_request = TransitionRequest {
                address_space_id: self.subject().id,
                address_space_generation: self.header.owner_binding.asid_generation(),
                va: address, old_pte: managed(previous.descriptor())?,
                proposed_pte: managed(next.descriptor())?,
            };
            requests[count] = Some(transition_request);
            pages[count] = Some(PageChange { slot, offset, previous, next,
                transition: None, request: Some(transition_request) });
            count += 1;
        }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if count == 0 && let Some(previous) = previous_batch {
            // The previous batch's real targets have already acknowledged
            // its final fence and every pin has been released. The gate is
            // still closed. Advance over one bounded window of unrelated
            // data without issuing empty BBM and instruction-cache rounds.
            // A final Commit revalidates live authority before reopening.
            self.header.jit.pending = Some(Pending {
                phase: if remaining == 0 { Phase::Commit } else { Phase::NextBatch },
                next_slot: cursor + width, remaining, ..previous
            });
            return Ok(());
        }
        *stage = 4;
        try_metadata(self.subject(), deadline_ns, || {
            *stage = 5;
            managed(with_business_ledger(|ledger| {
                *stage = 6;
                admit_vm(self.subject(), Some(deadline_ns))?;
                for change in pages.iter().flatten() {
                    ledger.check_jit(change.previous.frame.handle, 0)?;
                    if unsafe { direct_leaf(change.previous.frame.address)?.read_volatile() } != 0 {
                        return Err(SvcError::Unauthorized);
                    }
                }
                *stage = 7;
                with_transitions(|transitions| {
                    *stage = 8;
                    let (_, cpu, _) = owner_context::authorize(self.subject())?;
                    let (fence, targets) = if previous_batch.is_none() {
                        self.begin_execution_fence()?
                    } else {
                        (self.header.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?,
                            self.header.execution.generations())
                    };
                    let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
                    let tickets = match transitions.begin_for_targets(cpu, &mut sequence, &requests, targets) {
                        Ok(tickets) => tickets,
                        Err(error) => {
                            if previous_batch.is_some() { return Err(error); }
                            if self.execution_stop_key().is_some() {
                                self.cancel_stopped_execution_fence(fence)?;
                            } else {
                                self.header.execution.cancel_unpublished(fence)?;
                            }
                            return Err(error);
                        }
                    };
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    if let Some(previous) = previous_batch {
                        tlb_requests::finish(self.header.owner_binding, previous.fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.execution.next_phase(previous.fence, fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.fence_sequence = fence;
                    }
                    for (page, ticket) in pages.iter_mut().zip(tickets) {
                        if let Some(page) = page { page.transition = ticket; }
                    }
                    self.header.jit.pending = Some(Pending { request, fence, phase: Phase::Break, pages,
                        refused: false, cursor: 0, next_slot: cursor + width, remaining });
                    *stage = 9;
                    self.header.jit.closed = true;
                    observe(11, request.request_id);
                    observe(8, self.header.execution.seen_mask());
                    for change in pages.iter().flatten() {
                        let region = self.regions[change.slot].unwrap();
                        self.tables.with_leaf(ledger, region.start() + change.offset, |ledger, entry| {
                            ledger.retain(change.previous.frame.handle, Reference::Pin, |pa| {
                                if pa != change.previous.frame.address { return Err(SvcError::Stale); }
                                Ok(())
                            })?;
                            entry.compare_replace(change.request.unwrap().old_pte, 0)?;
                            increment(7);
                            Ok(())
                        }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    publish_breaks();
                    self.header.execution.mark_invalidated(fence).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    for ticket in tickets.into_iter().flatten() {
                        transitions.wait_ack(ticket, 0).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    Ok(())
                })
            }))
        })
    }

    fn jit_can_reopen(&self) -> bool {
        !self.header.retiring && self.live() && revalidate_vm_make(self.subject()).is_ok()
    }

    fn jit_advance(&mut self, retiring: bool, deadline_ns: Option<u64>) -> Result<Outcome, Errno> {
        let mut pending = self.header.jit.pending.ok_or(Errno::Stale)?;
        // An accepted operation retains its exact request, targets and pins
        // when this ordinary dispatch is spent. Retirement passes None and
        // still performs only the same finite step, under its existing owner.
        if deadline_ns.is_some_and(|deadline| now_ns() >= deadline) {
            return Ok(Outcome::Pending);
        }
        // An authorization refusal belongs to the accepted request. Latch it
        // before any ACK wait or fallible pin release, even on a turn which
        // cannot finish. A later successful poll only settles that old work.
        if !pending.refused && (retiring || !self.jit_can_reopen()) {
            pending.refused = true;
            self.header.jit.pending.as_mut().unwrap().refused = true;
        }
        if pending.phase == Phase::NextBatch {
            if pending.refused {
                self.header.jit.retirement = Some(pending.request);
                self.finish_execution_fence(pending.fence).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                self.header.jit.pending = None;
                self.header.jit.closed = true;
                return Ok(Outcome::Pending);
            }
            self.jit_begin_transition_batch(pending.request, deadline_ns.ok_or(Errno::Again)?,
                pending.request.command == Command::BeginWrite, Some(pending), &mut 0)?;
            return Ok(Outcome::Pending);
        }
        let mut tickets = [None; MAX_PAGES];
        for (ticket, page) in tickets.iter_mut().zip(pending.pages) {
            *ticket = page.and_then(|p| p.transition);
        }
        if pending.phase == Phase::Break {
            if pending.cursor == 0 {
                self.acknowledge_targets(pending.fence, &tickets)?;
                if self.header.execution.pending_mask() != 0 { return Ok(Outcome::Pending); }
                if deadline_ns.is_some_and(|deadline| now_ns() >= deadline) {
                    return Ok(Outcome::Pending);
                }
            }
            let next = pending.pages.iter().enumerate().skip(usize::from(pending.cursor))
                .find_map(|(index, change)| change.map(|change| (index, change)));
            if let Some((index, change)) = next {
                managed(with_business_ledger(|ledger| {
                    with_transitions(|transitions| {
                        let region = self.regions[change.slot].unwrap();
                        let observed = self.tables.read_leaf(region.start() + change.offset)?;
                        transitions.verify_invalid(change.transition.ok_or(SvcError::Conflict)?,
                            change.request.ok_or(SvcError::Conflict)?, observed)?;
                        ledger.check_jit(change.previous.frame.handle, 1)?;
                        if unsafe { direct_leaf(change.previous.frame.address)?.read_volatile() } != 0 {
                            return Err(SvcError::Unauthorized);
                        }
                        if !pending.refused && pending.request.command == Command::EndWrite {
                            // All writable leaves remain invalid. Complete
                            // every fallible RO window in this batch before
                            // making its first RX leaf, one page per turn.
                            unsafe { crate::machine::copy_window::clean_code(change.previous.frame.address,
                                self.subject(), self.asid()) }?;
                            increment(6);
                        }
                        Ok(())
                    })
                }))?;
                let cursor = (index + 1) as u8;
                if pending.pages[usize::from(cursor)..].iter().any(Option::is_some) {
                    self.header.jit.pending = Some(Pending { cursor, ..pending });
                    return Ok(Outcome::Pending);
                }
            }
            self.header.jit.pending = Some(Pending { phase: Phase::Make, cursor: 0, ..pending });
            return Ok(Outcome::Pending);
        }
        if pending.phase == Phase::Make {
            let next = pending.pages.iter().enumerate().skip(usize::from(pending.cursor))
                .find_map(|(index, change)| change.map(|change| (index, change)));
            if let Some((index, change)) = next {
                managed(with_business_ledger(|ledger| {
                    with_transitions(|transitions| {
                        let region = self.regions[change.slot].unwrap();
                        let mapping = if !pending.refused { change.next }
                            else { Mapping { present: false, write: false, execute: false, ..change.previous } };
                        self.tables.with_leaf(ledger, region.start() + change.offset, |_, entry| {
                            if mapping.present { publish_leaf(entry, mapping, self.asid())?; }
                            if !pending.refused {
                                transitions.finish(change.transition.unwrap(), change.request.unwrap(), entry.read())?;
                            } else {
                                transitions.finish_invalid(change.transition.unwrap(), change.request.unwrap(), entry.read())?;
                            }
                            Ok(())
                        }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.states.get_mut(change.slot, change.offset).unwrap().set_mapping(Some(mapping));
                        Ok(())
                    })
                }))?;
                let cursor = (index + 1) as u8;
                if pending.pages[usize::from(cursor)..].iter().any(Option::is_some) {
                    // Already-made leaves stay recorded and closed on any
                    // later refusal; final VM retirement invalidates them.
                    self.header.jit.pending = Some(Pending { cursor, ..pending });
                    return Ok(Outcome::Pending);
                }
            }
            self.header.jit.pending = Some(Pending {
                phase: if !pending.refused && pending.request.command == Command::EndWrite {
                    Phase::ReadyPublish
                } else { Phase::Commit },
                cursor: 0, ..pending
            });
            return Ok(Outcome::Pending);
        }
        if pending.phase == Phase::Commit {
            return self.jit_finish(pending);
        }
        if pending.phase == Phase::ReadyPublish {
            // A fresh key resets every actual CPU's receipt while the
            // execution gate remains frozen continuously between phases.
            let next = self.header.fence_sequence.checked_add(1).ok_or(Errno::Capacity)?;
            managed(tlb_requests::finish(self.header.owner_binding, pending.fence))?;
            self.header.execution.next_phase(pending.fence, next)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            self.header.fence_sequence = next;
            self.header.jit.pending = Some(Pending { phase: Phase::Publish, fence: next, ..pending });
            return Ok(Outcome::Pending);
        }
        let generations = self.header.execution.generations();
        managed(tlb_requests::start_code(self.header.owner_binding, pending.fence, generations))?;
        tlb_requests::service_current();
        let completed = managed(tlb_requests::completed(self.header.owner_binding, pending.fence, generations))?;
        for (cpu, generation) in generations.into_iter().enumerate() {
            if completed & (1u64 << cpu) != 0 {
                managed(self.header.execution.ack(pending.fence, cpu, generation))?;
            }
        }
        if self.header.execution.pending_mask() != 0 { return Ok(Outcome::Pending); }
        observe(9, completed);
        self.header.jit.pending = Some(Pending { phase: Phase::Commit, ..pending });
        Ok(Outcome::Pending)
    }

    fn jit_finish(&mut self, pending: Pending) -> Result<Outcome, Errno> {
        managed(with_business_ledger(|ledger| {
            for change in pending.pages.iter().flatten() {
                ledger.release_ref(change.previous.frame.handle, Reference::Pin, |_| Ok(()))
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            Ok(())
        }))?;
        if pending.refused {
            // Publish custody before finishing this architectural phase so
            // its native stop gate survives until the final VM retirement.
            self.header.jit.retirement = Some(pending.request);
        }
        if !pending.refused && pending.remaining != 0 {
            // The old targets remain frozen. Next turn starts one bounded
            // metadata/PTE batch with a new key; no partial writer grant or
            // EndWrite receipt is visible between batches.
            self.header.jit.pending = Some(Pending { phase: Phase::NextBatch,
                pages: [None; MAX_PAGES], ..pending });
            return Ok(Outcome::Pending);
        }
        self.finish_execution_fence(pending.fence).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.header.jit.pending = None;
        self.header.jit.closed = pending.refused;
        if pending.refused {
            // The process stays closed. Original accepted result remains in
            // custody; a failed authorization is never a no-effect rejection.
            return Ok(Outcome::Pending);
        }
        self.header.jit.writable = pending.request.command == Command::BeginWrite;
        if !self.header.jit.writable {
            self.header.jit.writer = None;
            for object in self.header.jit.objects.iter_mut().flatten() { object.untracked_references = true; }
        }
        let ticket = self.header.jit.ticket;
        self.jit_record(pending.request, ticket);
        increment(if self.header.jit.writable { 2 } else { 3 });
        observe(10, ticket.content_generation);
        observe(11, 0);
        observe(12, pending.request.request_id);
        Ok(Outcome::Complete(ticket))
    }

    fn jit_retire(&mut self, request: Request) -> Result<Outcome, Errno> {
        let end = request.address.checked_add(request.length).ok_or(Errno::Format)?;
        if request.length == 0 { return Err(Errno::Format); }
        let mut count = 0;
        let mut referenced = false;
        for object in self.header.jit.objects.iter().flatten().filter(|o| o.overlaps(request.address, end)) {
            if object.address < request.address || object.address + object.length > end {
                return Err(Errno::Conflict);
            }
            if request.command == Command::RetireObject
                && (object.address != request.address || object.length != request.length)
            { return Err(Errno::Conflict); }
            referenced |= object.references != 0 || object.untracked_references;
            count += 1;
        }
        if count == 0 { return Err(Errno::Stale); }
        if referenced || !self.header.jit.writer_matches(request) {
            self.header.jit.closed = true;
            self.header.jit.retirement = Some(request);
            observe(13, request.request_id);
            return Ok(Outcome::Pending);
        }
        // Every covered object is unpublished or has native reference drain.
        // Release page exclusion only if no other object shares that page.
        let old = self.header.jit.objects;
        for object in &mut self.header.jit.objects {
            if object.is_some_and(|o| o.overlaps(request.address, end)) { *object = None; }
        }
        let result = with_business_ledger(|ledger| {
            for (_, _, state) in self.states.iter() {
                let Some(mapping) = state.mapping() else { continue; };
                // Resolve page address from sparse owner metadata below.
                if mapping.execute { return Err(SvcError::Busy); }
            }
            for (slot, offset, state) in self.states.iter() {
                let address = self.header.base + (self.regions[slot].unwrap().start() + offset) * PAGE as u64;
                if old.iter().flatten().any(|o| o.overlaps(address, address + PAGE as u64))
                    && !self.jit_overlaps(address, PAGE as u64)
                {
                    ledger.check_jit(state.mapping().ok_or(SvcError::Stale)?.frame.handle, 0)?;
                }
            }
            for (slot, offset, state) in self.states.iter() {
                let address = self.header.base + (self.regions[slot].unwrap().start() + offset) * PAGE as u64;
                if old.iter().flatten().any(|o| o.overlaps(address, address + PAGE as u64))
                    && !self.jit_overlaps(address, PAGE as u64)
                {
                    ledger.release_jit(state.mapping().unwrap().frame.handle)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            self.header.jit.objects = old;
            return Err(managed::<()>(Err(error)).unwrap_err());
        }
        self.header.jit.retirement = None;
        self.header.jit.closed = false;
        increment(5);
        let ticket = self.header.jit.ticket;
        self.jit_record(request, ticket);
        Ok(Outcome::Complete(ticket))
    }

    /// Native lifetime owners may retain explicit protected code references.
    /// User-provided counters and PC/LR-only scans cannot call this proof API.
    pub(in super::super) fn jit_hold_reference(&mut self, address: u64) -> Result<ReferenceToken, Errno> {
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.header.jit.page_retirement.is_some_and(|p| p.tombstone.address <= address
            && address < p.tombstone.address + p.tombstone.length)
            || self.jit_tombstone_overlaps(address, 1)
        { return Err(Errno::Busy); }
        let slot = self.header.jit.references.iter().position(Option::is_none).ok_or(Errno::Capacity)?;
        let reference_id = self.header.jit.reference_generation.checked_add(1).ok_or(Errno::Capacity)?;
        let object = self.header.jit.objects.iter_mut().flatten()
            .find(|o| o.address <= address && address < o.address + o.length).ok_or(Errno::Stale)?;
        object.references = object.references.checked_add(1).ok_or(Errno::Capacity)?;
        let token = ReferenceToken { object: object.address, generation: object.generation, reference_id };
        self.header.jit.reference_generation = reference_id;
        self.header.jit.references[slot] = Some(token);
        observe(14, self.header.jit.references.iter().flatten().count() as u64);
        Ok(token)
    }
    pub(in super::super) fn jit_release_reference(&mut self, token: ReferenceToken) -> Result<(), Errno> {
        let slot = self.header.jit.references.iter().position(|t| *t == Some(token)).ok_or(Errno::Stale)?;
        let object = self.header.jit.objects.iter_mut().flatten()
            .find(|o| o.address == token.object && o.generation == token.generation).ok_or(Errno::Stale)?;
        object.references = object.references.checked_sub(1).ok_or(Errno::Conflict)?;
        self.header.jit.references[slot] = None;
        observe(14, self.header.jit.references.iter().flatten().count() as u64);
        Ok(())
    }

    pub(super) fn jit_observe_retired(&self) {
        if self.header.retired && self.header.jit.content_generation != 0 { observe(15, 1); }
    }

    pub(super) fn jit_drain_retirement(&mut self) -> Result<(), Errno> {
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(request) = self.jit_populating() {
            self.jit_abandon_registration(request);
        }
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.header.jit.page_retirement.is_some() {
            if self.jit_advance_page_retirement(None)? == Outcome::Pending { return Err(Errno::Again); }
        }
        if let Some(stopping) = self.header.jit.stopping {
            if !managed(self.poll_execution_stop(stopping.key))? { return Err(Errno::Again); }
            // Preserve the already-closed native gate for the VM retirement
            // fence. Clearing this JIT phase is a custody transfer, not a
            // successful write/retirement receipt or permission to re-enter.
            self.header.jit.retirement = Some(stopping.request);
            self.header.jit.stopping = None;
            observe(13, stopping.request.request_id);
        }
        if self.header.execution.running_mask() != 0
            || self.header.jit.objects.iter().flatten().any(|object| object.references != 0)
        { return Err(Errno::Again); }
        self.header.jit.closed = true;
        if self.header.jit.pending.is_some() {
            let _ = self.jit_advance(true, None)?;
            if self.header.jit.pending.is_some() { return Err(Errno::Again); }
        }
        // VM teardown owns actual stopped contexts. It performs the final NX
        // invalidation/target ACK and canonical reference/page retirement.
        // Keep JIT object/receipt records until that owner itself is destroyed.
        Ok(())
    }
}

#[cfg(feature = "v0303-jit-tombstone-trial")]
impl Vm<'_> {
    /// Hardware isolation replaces access to the retired physical object. It
    /// does not turn opaque stack/heap/callback references into a zero count.
    /// The Region remains charged and unavailable to every future mapping in
    /// this VM. Only destruction of the complete address-space ends this guard.
    pub(in super::super) fn jit_tombstone_overlaps(&self, address: u64, length: u64) -> bool {
        let Some(end) = address.checked_add(length) else { return true; };
        self.header.jit.page_retirement.is_some_and(|p| p.tombstone.address < end
            && address < p.tombstone.address + p.tombstone.length)
            || self.header.jit.tombstones.iter().flatten().any(|t| {
            t.address < end && address < t.address + t.length
        })
    }

    /// An already unmapped range may be freed again without releasing the
    /// protected VA guard. This is also used by the existing Memory/munmap
    /// endpoint after V8's real UnregisterJitPage callback has retired backing.
    pub(in super::super) fn jit_tombstone_covers(&self, address: u64, length: u64) -> bool {
        let Some(end) = address.checked_add(length) else { return false; };
        if length == 0 || address % PAGE as u64 != 0 || length % PAGE as u64 != 0 {
            return false;
        }
        let mut cursor = address;
        for _ in 0..TOMBSTONE_SLOTS {
            let Some(next) = self.header.jit.tombstones.iter().flatten()
                .filter(|t| t.address <= cursor && cursor < t.address + t.length)
                .map(|t| t.address + t.length).max()
            else { return false; };
            if next >= end { return true; }
            cursor = next;
        }
        false
    }

    fn jit_begin_page_retirement(&mut self, request: Request, deadline_ns: u64,
        stage: &mut u64,
    ) -> Result<Outcome, Errno> {
        let end = request.address.checked_add(request.length).ok_or(Errno::Format)?;
        if request.length == 0 || request.address < self.header.base || !self.contains(end - 1) {
            return Err(Errno::Format);
        }
        if request.command == Command::RetireRange
            && (request.address % PAGE as u64 != 0 || request.length % PAGE as u64 != 0)
        { return Err(Errno::Format); }
        if self.header.jit.writable && !self.header.jit.writer_matches(request) { return Err(Errno::Auth); }
        if self.jit_tombstone_covers(request.address, request.length) {
            let ticket = self.header.jit.ticket;
            self.jit_record(request, ticket);
            return Ok(Outcome::Complete(ticket));
        }
        let start = request.address / PAGE as u64 * PAGE as u64;
        let rounded_end = end.checked_add(PAGE as u64 - 1).ok_or(Errno::Format)?
            / PAGE as u64 * PAGE as u64;
        let length = rounded_end - start;
        if length / PAGE as u64 > SPARSE_PAGE_SLOTS as u64 { return Err(Errno::Capacity); }
        let mut objects = 0;
        let mut generation = 0;
        for object in self.header.jit.objects.iter().flatten().filter(|o| o.overlaps(start, rounded_end)) {
            // Hardware isolation is page-granular. Never retire a live neighbour
            // to make an untrusted subpage liveness claim appear successful.
            if object.address < request.address || object.address + object.length > end
                || (request.command == Command::RetireObject
                    && (object.address != request.address || object.length != request.length))
            { return Err(Errno::Conflict); }
            objects += 1;
            generation = generation.max(object.generation);
        }
        // V8 can unregister individual allocations before UnregisterJitPage.
        // A containing range may subsume their page guards. Never split a
        // guard or consume it until every live page has finished retirement.
        let mut covered = None;
        for (index, entry) in self.header.jit.tombstones.iter().enumerate() {
            let Some(old) = entry else { continue; };
            let old_end = old.address + old.length;
            if old.address >= rounded_end || old_end <= start { continue; }
            if request.command != Command::RetireRange || old.address < start || old_end > rounded_end {
                return Err(Errno::Conflict);
            }
            generation = generation.max(old.generation);
            covered = Some(index);
        }
        if objects == 0 {
            // The last registered allocation may have gone before V8 drops
            // the page. Only seal untouched holes in that same reservation.
            // A guard is never authority to free an unregistered live frame
            // or to consume a neighbouring reservation.
            if covered.is_none() { return Err(Errno::Stale); }
            let page = (start - self.header.base) / PAGE as u64;
            let (slot, region) = self.regions.iter().enumerate()
                .find_map(|(i, r)| r.filter(|r| r.owns(page)).map(|r| (i, r)))
                .ok_or(Errno::Stale)?;
            let offset = (page - region.start()) * PAGE as u64;
            let range = region.range(offset, length / PAGE as u64, PAGE as u64)
                .map_err(|_| Errno::Stale)?;
            if self.regions.backing(slot).is_some()
                || self.states.iter().any(|(owner, at, _)| owner == slot && range.contains(&at))
            { return Err(Errno::Stale); }
        }
        let tombstone_slot = covered.or_else(|| self.header.jit.tombstones.iter().position(Option::is_none))
            .ok_or(Errno::Capacity)?;
        let batches = (length / PAGE as u64).div_ceil(MAX_PAGES as u64);
        self.header.fence_sequence.checked_add(batches + 1).ok_or(Errno::Capacity)?;
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        managed(self.validate_leaves())?;
        if !self.jit_stop_before_transition(request, deadline_ns, stage)? {
            return Ok(Outcome::Pending);
        }
        // The same request owns all validation and architectural batches.
        // No physical page changes until every covered page passes preflight.
        self.header.jit.page_retirement = Some(PageRetirement { request, fence: 0,
            phase: RetirementPhase::Validate, next_address: start,
            pages: [None; MAX_PAGES], cursor: 0, guard_released: false, tombstone_slot,
            tombstone: Tombstone { address: start, length, generation } });
        self.header.jit.closed = true;
        self.header.jit.stopping = None;
        observe(13, request.request_id);
        Ok(Outcome::Pending)
    }

    fn jit_retirement_pages(&self, start: u64, end: u64)
        -> Result<[Option<PageChange>; MAX_PAGES], Errno>
    {
        let mut pages = [None; MAX_PAGES];
        if end <= start || end - start > (MAX_PAGES * PAGE) as u64 {
            return Err(Errno::Format);
        }
        let mut at = 0;
        for address in (start..end).step_by(PAGE) {
            let page = (address - self.header.base) / PAGE as u64;
            let (slot, region) = self.regions.iter().enumerate()
                .find_map(|(i, r)| r.filter(|r| r.owns(page)).map(|r| (i, r)))
                .ok_or(Errno::Fault)?;
            let offset = page - region.start();
            if (*self.regions.backing(slot)).is_some() { return Err(Errno::Auth); }
            if self.jit_tombstone_covers(address, PAGE as u64) {
                // A previous object's frame must already be gone. A stale
                // responsibility or hardware leaf must never be freed twice.
                if self.states.get(slot, offset).is_some() || managed(self.tables.read_leaf(page))? != 0 {
                    return Err(Errno::Conflict);
                }
                continue;
            }
            let Some(state) = self.states.get(slot, offset) else {
                if managed(self.tables.read_leaf(page))? != 0 { return Err(Errno::Conflict); }
                // A lazy anonymous hole has no physical obligation. Its VA
                // still belongs to the complete range's permanent guard.
                continue;
            };
            let previous = state.mapping().ok_or(Errno::Fault)?;
            if !previous.present || previous.owned || previous.shared || (*self.regions.backing(slot)).is_some() {
                return Err(Errno::Auth);
            }
            let transition = TransitionRequest {
                address_space_id: self.subject().id,
                address_space_generation: self.header.owner_binding.asid_generation(),
                va: address, old_pte: managed(previous.descriptor())?, proposed_pte: 0,
            };
            pages[at] = Some(PageChange { slot, offset, previous,
                next: Mapping { present: false, write: false, execute: false, ..previous },
                transition: None, request: Some(transition) });
            at += 1;
        }
        Ok(pages)
    }

    fn jit_validate_retirement_batch(&mut self, pending: PageRetirement) -> Result<Outcome, Errno> {
        let end = (pending.next_address + (MAX_PAGES * PAGE) as u64)
            .min(pending.tombstone.address + pending.tombstone.length);
        let result = (|| {
            let pages = self.jit_retirement_pages(pending.next_address, end)?;
            managed(with_business_ledger(|ledger| {
                for page in pages.iter().flatten() {
                    ledger.can_claim_jit(page.previous.frame.handle)?;
                    if unsafe { direct_leaf(page.previous.frame.address)?.read_volatile() } != 0 {
                        return Err(SvcError::Unauthorized);
                    }
                }
                Ok(())
            }))
        })();
        if let Err(error) = result {
            // Validation has made no PTE/reference change. Actual stopped
            // targets may reopen only through the original stop owner.
            if let Some(stop) = self.execution_stop_key() {
                managed(self.cancel_execution_stop(stop))?;
            }
            self.header.jit.page_retirement = None;
            self.header.jit.closed = self.header.retiring || !self.live();
            observe(13, 0);
            return Err(error);
        }
        self.header.jit.page_retirement = Some(if end == pending.tombstone.address + pending.tombstone.length {
            PageRetirement { phase: RetirementPhase::StartBatch,
                next_address: pending.tombstone.address, ..pending }
        } else { PageRetirement { next_address: end, ..pending } });
        Ok(Outcome::Pending)
    }

    fn jit_start_retirement_batch(&mut self, pending: PageRetirement, deadline_ns: Option<u64>)
        -> Result<Outcome, Errno>
    {
        let end = (pending.next_address + (MAX_PAGES * PAGE) as u64)
            .min(pending.tombstone.address + pending.tombstone.length);
        let mut pages = self.jit_retirement_pages(pending.next_address, end)?;
        let mut requests = [None; MAX_PAGES];
        for (request, page) in requests.iter_mut().zip(pages) {
            *request = page.and_then(|p| p.request);
        }
        managed(with_business_ledger(|ledger| {
            for page in pages.iter().flatten() {
                ledger.can_claim_jit(page.previous.frame.handle)?;
                if unsafe { direct_leaf(page.previous.frame.address)?.read_volatile() } != 0 {
                    return Err(SvcError::Unauthorized);
                }
            }
            Ok(())
        }))?;
        let holder = self.subject();
        let mut begin = || {
            managed(with_business_ledger(|ledger| {
                if let Some(deadline) = deadline_ns { admit_vm(self.subject(), Some(deadline))?; }
                // Recheck every resident page before claiming any extra
                // header-page guard; no alias can slip between validation
                // and this batch's canonical ledger borrow.
                for page in pages.iter().flatten() { ledger.can_claim_jit(page.previous.frame.handle)?; }
                with_transitions(|transitions| {
                    let (_, cpu, _) = owner_context::authorize(self.subject())?;
                    let (fence, targets) = if pending.fence == 0 {
                        self.begin_execution_fence()?
                    } else {
                        (self.header.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?,
                            self.header.execution.generations())
                    };
                    let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
                    let tickets = match transitions.begin_for_targets(cpu, &mut sequence, &requests, targets) {
                        Ok(tickets) => tickets,
                        Err(error) => {
                            if pending.fence == 0 { self.header.execution.cancel_unpublished(fence)?; }
                            return Err(error);
                        }
                    };
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    if pending.fence != 0 {
                        tlb_requests::finish(self.header.owner_binding, pending.fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.execution.next_phase(pending.fence, fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.fence_sequence = fence;
                    }
                    for (page, ticket) in pages.iter_mut().zip(tickets) {
                        if let Some(page) = page { page.transition = ticket; }
                    }
                    self.header.jit.page_retirement = Some(PageRetirement { fence, pages,
                        phase: RetirementPhase::Reclaim, next_address: end,
                        cursor: 0, guard_released: false, ..pending });
                    self.header.jit.closed = true;
                    self.header.jit.stopping = None;
                    observe(13, pending.request.request_id);
                    for page in pages.iter().flatten() {
                        ledger.claim_jit(page.previous.frame.handle)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        let region = self.regions[page.slot].unwrap();
                        self.tables.with_leaf(ledger, region.start() + page.offset, |ledger, leaf| {
                            ledger.retain(page.previous.frame.handle, Reference::Pin, |pa| {
                                if pa != page.previous.frame.address { return Err(SvcError::Stale); }
                                Ok(())
                            })?;
                            leaf.compare_replace(page.request.unwrap().old_pte, 0)
                        }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        increment(7);
                    }
                    publish_breaks();
                    self.header.execution.mark_invalidated(fence).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    for ticket in tickets.into_iter().flatten() {
                        transitions.wait_ack(ticket, 0).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    Ok(())
                })
            }))
        };
        if let Some(deadline) = deadline_ns { try_metadata(holder, deadline, begin)?; }
        else { begin()?; }
        Ok(Outcome::Pending)
    }

    fn jit_advance_page_retirement(&mut self, deadline_ns: Option<u64>) -> Result<Outcome, Errno> {
        let pending = self.header.jit.page_retirement.ok_or(Errno::Stale)?;
        // User turns may expire between any two phases. A retained range
        // remains closed and keeps all pins until the next paid dispatch.
        // VM teardown supplies None and drains the same bounded steps.
        if deadline_ns.is_some_and(|deadline| now_ns() >= deadline) {
            return Ok(Outcome::Pending);
        }
        match pending.phase {
            RetirementPhase::Validate => return self.jit_validate_retirement_batch(pending),
            RetirementPhase::StartBatch => return self.jit_start_retirement_batch(pending, deadline_ns),
            RetirementPhase::Reclaim => {},
        }
        // Continue invalidation and physical cleanup on revocation, retaining
        // the stop for VM teardown even if a later turn sees a live epoch.
        if !self.jit_can_reopen() {
            self.header.jit.retirement = Some(pending.request);
        }
        let mut tickets = [None; MAX_PAGES];
        for (ticket, page) in tickets.iter_mut().zip(pending.pages) {
            *ticket = page.and_then(|p| p.transition);
        }
        self.acknowledge_targets(pending.fence, &tickets)?;
        if self.header.execution.pending_mask() != 0
            || deadline_ns.is_some_and(|deadline| now_ns() >= deadline)
        { return Ok(Outcome::Pending); }
        if self.header.jit.objects.iter().flatten().any(|o| {
            o.overlaps(pending.tombstone.address, pending.tombstone.address + pending.tombstone.length)
                && o.references != 0
        }) { return Ok(Outcome::Pending); }
        if pending.cursor < MAX_PAGES {
            if let Some(page) = pending.pages[pending.cursor] {
                managed(with_business_ledger(|ledger| {
                    with_transitions(|transitions| {
                        let region = self.regions[page.slot].ok_or(SvcError::Stale)?;
                        let observed = self.tables.read_leaf(region.start() + page.offset)?;
                        transitions.verify_invalid(page.transition.ok_or(SvcError::Conflict)?,
                            page.request.ok_or(SvcError::Conflict)?, observed)?;
                        if !pending.guard_released {
                            ledger.check_jit(page.previous.frame.handle, 1)?;
                            ledger.release_ref(page.previous.frame.handle, Reference::Pin, |_| Ok(()))?;
                            ledger.release_jit(page.previous.frame.handle)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                            self.header.jit.page_retirement.as_mut().unwrap().guard_released = true;
                        }
                        Self::drop_page(ledger, &self.tables, &region, page.offset,
                            self.states.get_mut(page.slot, page.offset).ok_or(SvcError::Stale)?,
                            &mut self.header.pending_frames)?;
                        transitions.finish_invalid(page.transition.unwrap(), page.request.unwrap(), observed)?;
                        self.states.remove(page.slot, page.offset);
                        let current = self.header.jit.page_retirement.as_mut().unwrap();
                        current.cursor += 1;
                        current.guard_released = false;
                        Ok(())
                    })
                }))?;
                // At most one physical page is reclaimed per owner turn.
                // Any Busy from zeroing retains its cleanup cursor and guard.
                return Ok(Outcome::Pending);
            }
        }
        if pending.next_address < pending.tombstone.address + pending.tombstone.length {
            self.header.jit.page_retirement = Some(PageRetirement { phase: RetirementPhase::StartBatch,
                pages: [None; MAX_PAGES], cursor: 0, guard_released: false, ..pending });
            return Ok(Outcome::Pending);
        }
        let tombstone = pending.tombstone;
        let end = tombstone.address + tombstone.length;
        let contained = |old: Tombstone| {
            tombstone.address <= old.address && old.address + old.length <= end
        };
        if tombstone.generation == 0 || self.header.jit.tombstones[pending.tombstone_slot]
            .is_some_and(|old| !contained(old)) {
            return Err(Errno::Conflict);
        }
        self.header.jit.tombstones[pending.tombstone_slot] = Some(tombstone);
        for (i, slot) in self.header.jit.tombstones.iter_mut().enumerate() {
            if i != pending.tombstone_slot && slot.is_some_and(contained) { *slot = None; }
        }
        for object in &mut self.header.jit.objects {
            if object.is_some_and(|o| o.overlaps(tombstone.address, tombstone.address + tombstone.length)) {
                *object = None;
            }
        }
        // Publish the permanent VA exclusion before releasing the stop gate.
        // Closed remains set until the fence is fully settled; a revoked VM
        // can finish physical cleanup but never obtains a new entry grant.
        self.header.jit.page_retirement = None;
        self.finish_execution_fence(pending.fence).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        if self.header.jit.retirement.is_some() { return Ok(Outcome::Pending); }
        self.header.jit.closed = false;
        let ticket = self.header.jit.ticket;
        self.jit_record(pending.request, ticket);
        increment(5);
        observe(11, 0);
        observe(12, pending.request.request_id);
        observe(13, 0);
        Ok(Outcome::Complete(ticket))
    }
}
