//! Independent pinned split-ring chains, with one publication per bounded batch.
//! Prepared chains are private; published/unknown chains are never cancelled.
use crate::dma::{DmaSync, QueueDma};
use crate::{DiagnosticStage as Stage, Error, Page, Platform, Transport, transport::InstanceId};

pub const MAX_CHAINS: usize = 8;
pub const MAX_DELAY_NS: u64 = 50_000;
#[repr(C, align(4096))]
pub struct BatchMemory {
    desc: Page,
    avail: Page,
    used: Page,
    request: [Page; MAX_CHAINS],
    response: [Page; MAX_CHAINS],
}
const _: () = {
    assert!(core::mem::offset_of!(BatchMemory, desc) == 0);
    assert!(core::mem::offset_of!(BatchMemory, avail) == 4096);
    assert!(core::mem::offset_of!(BatchMemory, used) == 8192);
    assert!(core::mem::offset_of!(BatchMemory, request) == 12288);
    assert!(core::mem::offset_of!(BatchMemory, response) == (3 + MAX_CHAINS) * 4096);
};
impl BatchMemory {
    pub const fn zeroed() -> Self {
        Self {
            desc: Page::zeroed(),
            avail: Page::zeroed(),
            used: Page::zeroed(),
            request: [const { Page::zeroed() }; MAX_CHAINS],
            response: [const { Page::zeroed() }; MAX_CHAINS],
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QueueBinding {
    device: InstanceId,
    queue: InstanceId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Token {
    pub(crate) queue: InstanceId,
    pub(crate) slot: u8,
    pub(crate) generation: u64,
}
impl Token {
    pub fn slot(self) -> u8 {
        self.slot
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedState {
    Private,
    Published,
    Complete,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedChain {
    pub token: Token,
    pub state: RetainedState,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Free,
    Private,
    Published,
    Complete,
}
#[derive(Clone, Copy)]
struct Slot {
    state: State,
    generation: u64,
    // Each request and response fits one 4 KiB page.
    readable: u16,
    writable: u16,
    descriptors: u16,
    version: u64,
    started: u64,
}
const EMPTY: Slot = Slot {
    state: State::Free,
    generation: 0,
    readable: 0,
    writable: 0,
    descriptors: 0,
    version: 0,
    started: 0,
};
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NotifyStats {
    pub published: u64,
    pub completed: u64,
    pub doorbells: u64,
    pub max_batch: u8,
    pub pending: u8,
    pub inflight: u8,
    pub descriptors: u16,
    pub errors: u64,
    /// Highest policy version whose private, DMA, or completion custody is live.
    pub pending_version: u64,
    pub last_published_version: u64,
    pub last_completed_version: u64,
}
#[derive(Clone, Copy)]
pub struct NotifyPolicy {
    pub batch: u8,
    pub version: u64,
    pub until_ns: u64,
}
pub type NotifyRequest = fn(u64) -> Option<NotifyPolicy>;
pub type NotifyFeedback = fn(NotifyStats, u64, bool);

/// Three reads of the local platform clock for one checked chain. VirtIO
/// supplies no timestamp for the device's used-ring write. Preparation and
/// the first nonempty used-index observation bound that write conservatively.
/// IRQ acknowledgement includes later CPU work and is recorded separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionTiming {
    pub prepared_ns: u64,
    pub used_observed_ns: u64,
    pub ack_ns: u64,
}

impl CompletionTiming {
    /// Only for a deadline in the same validated clock domain and generation.
    /// Pass None without a proven clock-error bound, including clock granularity.
    /// This describes the used-ring event, never remote or durable completion.
    pub fn by_deadline(self, deadline_ns: u64, clock_error_ns: Option<u64>) -> Option<bool> {
        let error = clock_error_ns?;
        if self.prepared_ns > self.used_observed_ns || self.used_observed_ns > self.ack_ns {
            return None;
        }
        let latest = self.used_observed_ns.checked_add(error)?;
        if latest <= deadline_ns {
            Some(true)
        } else if self.prepared_ns.saturating_sub(error) > deadline_ns {
            Some(false)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    pub token: Token,
    pub len: usize,
    pub version: u64,
    pub latency_ns: u64,
    pub timing: CompletionTiming,
}

/// Keep a refused execution grant distinct from a transport/response fault.
/// A checkpoint error never authorizes MMIO recovery or releases DMA custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollError<E> {
    Driver(Error),
    Checkpoint(E),
}

impl<E> From<Error> for PollError<E> {
    fn from(error: Error) -> Self {
        Self::Driver(error)
    }
}

impl PollError<core::convert::Infallible> {
    pub(crate) fn into_driver(self) -> Error {
        match self {
            Self::Driver(error) => error,
            Self::Checkpoint(never) => match never {},
        }
    }
}

pub struct BatchQueue {
    instance: InstanceId,
    memory: &'static mut BatchMemory,
    dma: QueueDma<MAX_CHAINS>,
    notification: crate::transport::Notification,
    size: u16,
    stride: u16,
    available: u16,
    used: u16,
    slots: [Slot; MAX_CHAINS],
    private: [Option<Token>; MAX_CHAINS],
    count: usize,
    first: u64,
    batch: u8,
    version: u64,
    until: u64,
    frozen_batch: u8,
    frozen_version: u64,
    stats: NotifyStats,
    poisoned: bool,
    #[cfg(feature = "linux-ring-compat")]
    event_irqs: Option<bool>,
}
/// Owns the existing mutable backing. Only a stopped driver can transfer the
/// physical admission, and only to the same function and hardware queue.
pub(crate) struct BatchBacking {
    memory: &'static mut BatchMemory,
    previous: Option<(usize, u32, u32, u64)>,
}
impl BatchBacking {
    pub(crate) fn fresh(memory: &'static mut BatchMemory) -> Self {
        Self {
            memory,
            previous: None,
        }
    }
}
impl BatchQueue {
    pub(crate) fn irq_progress(
        &self,
        t: &Transport,
        mapping: usize,
    ) -> Result<(u32, u32, u64), Error> {
        if self.poisoned || t.owner() != mapping {
            return Err(Error::Queue);
        }
        let (device, queue) = t.live_queue_generations(self.notification, self.instance)?;
        Ok((device, queue, self.stats.completed))
    }
    pub fn configure(
        t: &mut Transport,
        memory: &'static mut BatchMemory,
        index: u32,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        Self::configure_backing(t, BatchBacking::fresh(memory), index, p)
    }
    pub(crate) fn configure_backing(
        t: &mut Transport,
        backing: BatchBacking,
        index: u32,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        let BatchBacking { memory, previous } = backing;
        if previous.is_some_and(|(owner, device, queue, _)| {
            (owner, device, queue) != (t.owner(), t.device_id(), index)
        }) {
            return Err(Error::Device);
        }
        t.require_batch_profile(index)?;
        t.select_queue(index)?;
        p.barrier();
        let max = t.queue_max_size();
        if t.queue_enabled() || max < 2 {
            return Err(Error::Queue);
        }
        let size = if max >= 16 {
            16
        } else if max >= 8 {
            8
        } else if max >= 4 {
            4
        } else {
            2
        };
        let notification = t.queue_notification(index)?;
        let instance = InstanceId::allocate()?;
        let bytes = core::mem::size_of::<BatchMemory>();
        let dma = QueueDma::map(
            t,
            index,
            memory as *mut _ as usize,
            bytes,
            p,
            previous.map(|(_, _, _, base)| base),
        )?;
        memory.desc.clear();
        memory.avail.clear();
        memory.used.clear();
        for v in &mut memory.request {
            v.clear();
        }
        for v in &mut memory.response {
            v.clear();
        }
        #[cfg(feature = "linux-ring-compat")]
        let event_idx = t.event_idx;
        #[cfg(not(feature = "linux-ring-compat"))]
        let event_idx = false;
        if event_idx {
            // With EVENT_IDX flags stay zero. Polling initially suppresses a
            // completion interrupt through the used_event field in avail.
            memory.avail.put16(4 + size as usize * 2, u16::MAX);
        } else {
            memory.avail.put16(0, 1);
        }
        let stride = dma.batch_stride(size as u16);
        unsafe { dma.sync(memory as *mut _ as usize, bytes, DmaSync::PrepareWrite, p) };
        t.set_queue_size(size)?;
        dma.install_rings(t);
        p.barrier();
        t.enable_queue();
        p.barrier();
        if !t.queue_enabled() {
            return Err(Error::Queue);
        }
        Ok(Self {
            instance,
            memory,
            dma,
            notification,
            size: size as u16,
            stride,
            available: 0,
            used: 0,
            slots: [EMPTY; MAX_CHAINS],
            private: [None; MAX_CHAINS],
            count: 0,
            first: 0,
            batch: 1,
            version: 0,
            until: 0,
            frozen_batch: 1,
            frozen_version: 0,
            stats: NotifyStats::default(),
            poisoned: false,
            #[cfg(feature = "linux-ring-compat")]
            event_irqs: event_idx.then_some(false),
        })
    }
    pub fn capacity(&self) -> usize {
        usize::from(self.size / self.stride)
    }
    /// The immutable original generations survive a reset for custody queries.
    /// A new transport binding or queue gets fresh boot-local IDs.
    pub(crate) fn binding(&self) -> QueueBinding {
        QueueBinding {
            device: self.notification.owner(),
            queue: self.instance,
        }
    }

    pub(crate) fn check_binding(&self, transport: &Transport) -> Result<(), Error> {
        transport.check_queue(self.notification)
    }
    /// Consume the old queue. Its owner has confirmed hardware cessation
    /// and retained any unresolved operation before reinitializing these pages.
    pub(crate) fn into_stopped_backing(self, transport: &Transport) -> BatchBacking {
        BatchBacking {
            memory: self.memory,
            previous: Some((
                transport.owner(),
                transport.device_id(),
                self.notification.index(),
                self.dma.base(),
            )),
        }
    }
    /// Only a healthy queue with every descriptor released proves that old
    /// DMA/completion custody ended. Timeout or poison never manufactures idle.
    pub fn is_quiescent(&self) -> bool {
        !self.poisoned
            && self.count == 0
            && self.slots[..self.capacity()]
                .iter()
                .all(|slot| slot.state == State::Free)
    }
    pub fn free(&self) -> usize {
        self.slots[..self.capacity()]
            .iter()
            .filter(|s| s.state == State::Free && s.generation != u64::MAX)
            .count()
    }
    pub fn stats(&self) -> NotifyStats {
        let mut s = self.stats;
        s.pending = self.count as u8;
        s.inflight = 0;
        s.descriptors = 0;
        s.pending_version = 0;
        for slot in &self.slots {
            if slot.state == State::Published {
                s.inflight += 1;
            }
            if slot.state != State::Free {
                s.descriptors += slot.descriptors;
                s.pending_version = s.pending_version.max(slot.version);
            }
        }
        s
    }
    pub fn current_batch(&self, now: u64) -> u8 {
        if now < self.until { self.batch } else { 1 }
    }
    pub fn install(&mut self, batch: u8, version: u64, until: u64, now: u64) -> Result<(), Error> {
        if !matches!(batch, 1 | 2 | 4 | 8) || usize::from(batch) > self.capacity() {
            return Err(Error::Exhausted);
        }
        if version == 0 || until <= now {
            return Err(Error::Address);
        }
        if version < self.version {
            return Err(Error::Response);
        }
        if version == self.version && (batch != self.batch || until != self.until) {
            return Err(Error::Response);
        }
        self.batch = batch;
        self.version = version;
        self.until = until;
        Ok(())
    }
    pub fn set_completion_interrupts(&mut self, enabled: bool, p: &impl Platform) {
        if self.poisoned {
            return;
        }
        #[cfg(feature = "linux-ring-compat")]
        if self.event_irqs.is_some() {
            self.event_irqs = Some(enabled);
            self.write_used_event(enabled, p);
            return;
        }
        self.memory.avail.put16(0, if enabled { 0 } else { 1 });
        unsafe {
            self.dma
                .sync(self.memory.avail.address(), 2, DmaSync::Publish, p)
        };
        p.barrier();
    }
    #[cfg(feature = "linux-ring-compat")]
    fn write_used_event(&self, enabled: bool, p: &impl Platform) {
        let at = 4 + usize::from(self.size) * 2;
        let event = if enabled {
            self.used
        } else {
            self.used.wrapping_sub(1)
        };
        self.memory.avail.put16(at, event);
        unsafe {
            self.dma
                .sync(self.memory.avail.address() + at, 2, DmaSync::Publish, p)
        };
        p.barrier();
    }

    fn device_wants_notification(&self, _old: u16, p: &impl Platform) -> bool {
        #[cfg(feature = "linux-ring-compat")]
        if self.event_irqs.is_some() {
            let at = 4 + usize::from(self.size) * 8;
            unsafe {
                self.dma
                    .sync(self.memory.used.address() + at, 2, DmaSync::Acquire, p)
            };
            p.barrier();
            let event = self.memory.used.get16(at);
            return crate::linux_ring::vring_need_event(event, self.available, _old);
        }
        unsafe {
            self.dma
                .sync(self.memory.used.address(), 4, DmaSync::Acquire, p)
        };
        p.barrier();
        self.memory.used.get16(0) & 1 == 0
    }
    pub fn poison(&mut self, t: &mut Transport, p: &impl Platform) {
        if t.check_queue(self.notification).is_err() {
            return;
        }
        if !self.poisoned {
            self.stats.errors = self.stats.errors.saturating_add(1);
        }
        self.poisoned = true;
        t.fail();
        p.barrier();
    }
    /// Close every publication path while keeping old DMA and completion custody.
    pub(crate) fn fence(&mut self) {
        self.poisoned = true;
    }
    /// Read the frozen chain table without polling DMA or releasing a slot.
    pub(crate) fn retained_chains(&self) -> [Option<RetainedChain>; MAX_CHAINS] {
        core::array::from_fn(|index| {
            let slot = &self.slots[index];
            let state = match slot.state {
                State::Free => return None,
                State::Private => RetainedState::Private,
                State::Published => RetainedState::Published,
                State::Complete => RetainedState::Complete,
            };
            Some(RetainedChain {
                token: Token {
                    queue: self.instance,
                    slot: index as u8,
                    generation: slot.generation,
                },
                state,
            })
        })
    }
    fn slot(&self, t: Token) -> Result<&Slot, Error> {
        if t.queue != self.instance {
            return Err(Error::Response);
        }
        self.slots
            .get(usize::from(t.slot))
            .filter(|s| s.state != State::Free && s.generation == t.generation)
            .ok_or(Error::Response)
    }
    fn acquire_used_index(&self, p: &impl Platform) -> u16 {
        // SAFETY: the queue owns the pinned used ring. Acquire its header
        // before the volatile index read, including on noncoherent boards.
        unsafe {
            self.dma
                .sync(self.memory.used.address(), 4, DmaSync::Acquire, p)
        };
        p.barrier();
        self.memory.used.get16(2)
    }

    /// A hint between full polls only. Never inspect an element, consume
    /// a completion, publish a private batch or acknowledge an interrupt.
    pub(crate) fn wait_for_used_hint(&self, p: &impl Platform, now_ms: u64) {
        if self.poisoned || self.count != 0 || self.available == self.used {
            return;
        }
        // Bound the pause even with a frozen clock. A changed index (also
        // a malformed one) must go straight back through the full poll.
        for _ in 0..16 {
            if self.acquire_used_index(p) != self.used || p.now_ms() != now_ms {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn validate_returned(&mut self, t: &mut Transport, p: &impl Platform) -> Result<(), Error> {
        let end = self.acquire_used_index(p);
        let delta = end.wrapping_sub(self.used);
        if delta == 0 {
            return Ok(());
        }
        let owned = self
            .slots
            .iter()
            .filter(|s| s.state == State::Published)
            .count();
        let mut seen = 0u16;
        if usize::from(delta) > owned {
            self.poison(t, p);
            return Err(Error::Queue);
        }
        for n in 0..delta {
            let at = 4 + usize::from(self.used.wrapping_add(n) % self.size) * 8;
            // used.idx is the device publication. Acquire each returned record
            // after observing that index; the rest of the 4 KiB ring is neither
            // data for this completion nor part of this ownership transition.
            unsafe {
                self.dma
                    .sync(self.memory.used.address() + at, 8, DmaSync::Acquire, p)
            };
            p.barrier();
            let id = self.memory.used.get32(at);
            let len = self.memory.used.get32(at + 4);
            if !id.is_multiple_of(u32::from(self.stride)) || id >= u32::from(self.size) {
                self.poison(t, p);
                return Err(Error::Queue);
            }
            let index = id as usize / usize::from(self.stride);
            if seen & (1 << index) != 0
                || self.slots[index].state != State::Published
                || len > u32::from(self.slots[index].writable)
            {
                self.poison(t, p);
                return Err(Error::Queue);
            }
            seen |= 1 << index;
        }
        Ok(())
    }

    fn recheck_submission(&mut self, t: &mut Transport, p: &impl Platform) -> Result<(), Error> {
        t.check_queue(self.notification)?;
        if self.poisoned {
            return Err(Error::Device);
        }
        if t.status() != 15 {
            self.poison(t, p);
            return Err(Error::Device);
        }
        self.validate_returned(t, p)
    }
    pub fn enqueue(
        &mut self,
        t: &mut Transport,
        request: &[u8],
        writable: usize,
        synchronous: bool,
        isolated: bool,
        p: &impl Platform,
    ) -> Result<Token, Error> {
        self.enqueue_parts(
            t,
            (request, &[]),
            (writable, None),
            synchronous || isolated,
            p,
            |_| {},
        )
    }

    /// Optionally initialize the final device-writable byte while the slot
    /// is still private. Block status must not inherit a successful zero
    /// from initial allocation or the preceding release. Record the exact
    /// reservation with the owner before any fallible drain can publish it.
    pub(crate) fn enqueue_parts(
        &mut self,
        t: &mut Transport,
        request: (&[u8], &[u8]),
        response: (usize, Option<u8>),
        force_publish: bool,
        p: &impl Platform,
        record: impl FnOnce(Token),
    ) -> Result<Token, Error> {
        self.enqueue_parts_with_checkpoint::<_, false>(
            t,
            request,
            response,
            force_publish,
            p,
            record,
            &mut || Ok::<(), core::convert::Infallible>(()),
        )
        .map_err(PollError::into_driver)
    }

    /// Refusal never gives DMA custody back to the caller. The block owner
    /// fences the queue; record must retain the exact token before the final
    /// checkpoint can refuse or an implicit drain can publish it.
    pub(crate) fn enqueue_parts_with_checkpoint<E, const METERED: bool>(
        &mut self,
        t: &mut Transport,
        request: (&[u8], &[u8]),
        response: (usize, Option<u8>),
        force_publish: bool,
        p: &impl Platform,
        record: impl FnOnce(Token),
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Token, PollError<E>> {
        let (writable, tail) = response;
        t.check_queue(self.notification)?;
        if self.poisoned {
            return Err(Error::Device.into());
        }
        if t.status() != 15 {
            self.poison(t, p);
            return Err(Error::Device.into());
        }
        let (header, payload) = request;
        let readable = header.len().saturating_add(payload.len());
        if readable > 4096
            || writable > 4096
            || (readable == 0 && writable == 0)
            || (tail.is_some() && writable == 0)
        {
            return Err(Error::Address.into());
        }
        // A stale used head must be rejected before its descriptor can become
        // live again under a new generation, including across partial drains.
        self.validate_returned(t, p)?;
        if METERED {
            p.diagnostic_stage(Stage::QueueSubmitValidated as u64);
            checkpoint().map_err(PollError::Checkpoint)?;
            self.recheck_submission(t, p)?;
        }
        self.flush_due(t, p)?;
        // flush_due can publish older private requests. A refusal here keeps
        // those requests published and leaves the new request unaccepted.
        if METERED {
            p.diagnostic_stage(Stage::QueueSubmitPriorBatchSettled as u64);
            checkpoint().map_err(PollError::Checkpoint)?;
            self.recheck_submission(t, p)?;
        }
        let at = self.slots[..self.capacity()]
            .iter()
            .position(|s| s.state == State::Free && s.generation != u64::MAX)
            .ok_or(Error::Busy)?;
        let m = &self.memory;
        let chain = self.dma.chain(at, readable, writable, self.stride)?;
        let head = at as u16 * self.stride;
        let desc = usize::from(head) * 16;
        m.request[at].copy_prefix_from(0, header);
        m.request[at].copy_prefix_from(header.len(), payload);
        // A Free slot is either zero-initialized or has passed through
        // release(), which clears its complete prior descriptor-owned range.
        // A later wider descriptor exposes only the still-zero initial tail,
        // so rewriting the writable buffer here is redundant and would put a
        // second full DMA-range clear in the RX completion segment.
        if let Some(value) = tail {
            m.response[at].put8(writable - 1, value);
        }
        let descriptors = chain.count;
        chain.write(&m.desc, head, self.size);
        unsafe {
            self.dma
                .sync(m.request[at].address(), readable, DmaSync::Publish, p);
            self.dma
                .sync(m.response[at].address(), writable, DmaSync::PrepareWrite, p);
            self.dma.sync(
                m.desc.address() + desc,
                usize::from(descriptors) * 16,
                DmaSync::Publish,
                p,
            );
        };
        let now = p.now_ns();
        if self.count == 0 {
            self.first = now;
            self.frozen_batch = self.current_batch(now);
            self.frozen_version = if now < self.until { self.version } else { 0 };
        }
        self.slots[at].generation += 1;
        let token = Token {
            queue: self.instance,
            slot: at as u8,
            generation: self.slots[at].generation,
        };
        self.slots[at] = Slot {
            state: State::Private,
            generation: token.generation,
            readable: readable as u16,
            writable: writable as u16,
            descriptors,
            version: self.frozen_version,
            started: now,
        };
        self.private[self.count] = Some(token);
        self.count += 1;
        record(token);
        // DMA pages are no longer clean Free storage. Establish the original
        // Private/token/owner record first so a refused grant cannot expose a
        // dirty slot to reuse or lose a token not yet returned to the caller.
        let publication_now = if METERED {
            p.diagnostic_stage(Stage::QueueSubmitPrepared as u64);
            checkpoint().map_err(PollError::Checkpoint)?;
            self.recheck_submission(t, p)?;
            // Renewal can cross the publication-age cap. Re-sample only the
            // flush decision; slot.started and the owner's request start
            // remain the values captured before the callback.
            p.now_ns()
        } else {
            now
        };
        if force_publish
            || self.count >= usize::from(self.frozen_batch)
            || publication_now.saturating_sub(self.first) >= MAX_DELAY_NS
        {
            self.drain(t, p)?;
        }
        Ok(token)
    }
    pub fn flush_due(&mut self, t: &mut Transport, p: &impl Platform) -> Result<(), Error> {
        t.check_queue(self.notification)?;
        if self.count != 0 && p.now_ns().saturating_sub(self.first) >= MAX_DELAY_NS {
            self.drain(t, p)?;
        }
        Ok(())
    }
    /// End of a producer turn: publish a partial batch, never wait for its peers.
    pub fn drain(&mut self, t: &mut Transport, p: &impl Platform) -> Result<(), Error> {
        t.check_queue(self.notification)?;
        if self.poisoned {
            return Err(Error::Device);
        }
        if self.count == 0 {
            return Ok(());
        }
        if t.status() != 15 {
            self.poison(t, p);
            return Err(Error::Device);
        }
        let count = self.count;
        for i in 0..count {
            let token = self.private[i].unwrap();
            let s = &mut self.slots[usize::from(token.slot)];
            if s.state != State::Private || s.generation != token.generation {
                self.poison(t, p);
                return Err(Error::Queue);
            }
            self.memory.avail.put16(
                4 + usize::from(self.available % self.size) * 2,
                u16::from(token.slot) * self.stride,
            );
            self.available = self.available.wrapping_add(1);
            s.state = State::Published;
        }
        // Publish complete ring elements before the release of avail.idx.
        self.dma.publish_index(
            &self.memory.avail,
            4,
            usize::from(self.size) * 2,
            self.available,
            p,
        );
        if self.device_wants_notification(self.available.wrapping_sub(count as u16), p) {
            if let Err(error) = t.notify(self.notification) {
                self.poison(t, p);
                return Err(error);
            }
            p.barrier();
            self.stats.doorbells = self.stats.doorbells.saturating_add(1);
        }
        self.stats.published = self.stats.published.saturating_add(count as u64);
        self.stats.max_batch = self.stats.max_batch.max(count as u8);
        self.stats.last_published_version = self.frozen_version;
        self.private.fill(None);
        self.count = 0;
        Ok(())
    }
    /// Consume one validated used record. DMA custody remains until release.
    pub fn poll(
        &mut self,
        t: &mut Transport,
        out: &mut [u8],
        p: &impl Platform,
    ) -> Result<Option<Completion>, Error> {
        self.poll_with_checkpoint(t, out, p, &mut || {})
    }
    /// Poll one used record with scheduler-safe boundaries after status,
    /// publication, used-index acquisition, DMA response synchronization and
    /// completion publication. The callback must not re-enter this queue;
    /// custody remains here until the caller explicitly releases the token.
    pub fn poll_with_checkpoint(
        &mut self,
        t: &mut Transport,
        out: &mut [u8],
        p: &impl Platform,
        checkpoint: &mut dyn FnMut(),
    ) -> Result<Option<Completion>, Error> {
        self.poll_completion(t, Some(out), p, &mut || {
            checkpoint();
            Ok::<(), core::convert::Infallible>(())
        })
        .map_err(PollError::into_driver)
    }
    /// Acquire and publish the completion while leaving its response in the
    /// pinned page. The caller holds the token until it finishes reading.
    pub(crate) fn poll_in_place_with_checkpoint(
        &mut self,
        t: &mut Transport,
        p: &impl Platform,
        checkpoint: &mut dyn FnMut(),
    ) -> Result<Option<Completion>, Error> {
        self.poll_completion(t, None, p, &mut || {
            checkpoint();
            Ok::<(), core::convert::Infallible>(())
        })
        .map_err(PollError::into_driver)
    }

    /// A refusal stops before the next bounded device step. The caller must
    /// fence its owner and retain the original request; it may not retry a
    /// consumed used record or infer a block result from queue completion.
    pub(crate) fn poll_in_place_metered<E>(
        &mut self,
        t: &mut Transport,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<Completion>, PollError<E>> {
        self.poll_completion(t, None, p, checkpoint)
    }

    fn poll_completion<E>(
        &mut self,
        t: &mut Transport,
        out: Option<&mut [u8]>,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<Completion>, PollError<E>> {
        t.check_queue(self.notification)?;
        p.diagnostic_stage(Stage::QueueStatus as u64);
        if self.poisoned {
            return Err(Error::Device.into());
        }
        if t.status() != 15 {
            self.poison(t, p);
            return Err(Error::Device.into());
        }
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueFlush as u64);
        self.flush_due(t, p)?;
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueUsedSync as u64);
        let end = self.acquire_used_index(p);
        // Capture a local upper bound before callbacks or response copying.
        // Empty polls do not pay for a clock read.
        let used_observed_ns = if end != self.used { p.now_ns() } else { 0 };
        checkpoint().map_err(PollError::Checkpoint)?;
        if end == self.used {
            p.diagnostic_stage(Stage::QueueIdleAck as u64);
            t.acknowledge_interrupt();
            p.barrier();
            return Ok(None);
        }
        let at = 4 + usize::from(self.used % self.size) * 8;
        p.diagnostic_stage(Stage::QueueElementSync as u64);
        unsafe {
            self.dma
                .sync(self.memory.used.address() + at, 8, DmaSync::Acquire, p)
        };
        // Cache acquisition and field decoding are independent bounded pieces.
        // No DMA slice escapes and the queue remains exclusively borrowed.
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueDecode as u64);
        p.barrier();
        let id = self.memory.used.get32(at);
        let len = self.memory.used.get32(at + 4);
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueValidate as u64);
        let owned = self
            .slots
            .iter()
            .filter(|s| s.state == State::Published)
            .count();
        if usize::from(end.wrapping_sub(self.used)) > owned
            || !id.is_multiple_of(u32::from(self.stride))
            || id >= u32::from(self.size)
        {
            self.poison(t, p);
            return Err(Error::Queue.into());
        }
        let index = id as usize / usize::from(self.stride);
        let s = self.slots[index];
        if s.state != State::Published || len > u32::from(s.writable) {
            self.poison(t, p);
            return Err(Error::Queue.into());
        }
        if out.as_ref().is_some_and(|out| out.len() < len as usize) {
            return Err(Error::Address.into());
        }
        checkpoint().map_err(PollError::Checkpoint)?;
        let acquire = self
            .dma
            .response_acquire_len(len as usize, usize::from(s.writable));
        if acquire != 0 {
            p.diagnostic_stage(Stage::QueuePayloadSync as u64);
            unsafe {
                self.dma.sync(
                    self.memory.response[index].address(),
                    acquire,
                    DmaSync::Acquire,
                    p,
                )
            };
            p.barrier();
        } else {
            p.diagnostic_stage(Stage::QueuePayloadSkipped as u64);
        }
        // DMA cache acquisition can be the cold part of a native QEMU turn.
        // Settle it before publishing completion, while the chain is owned.
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueCopyPublish as u64);
        if let Some(out) = out {
            self.memory.response[index].copy_prefix_to(out, len as usize);
        }
        self.slots[index].state = State::Complete;
        self.used = self.used.wrapping_add(1);
        #[cfg(feature = "linux-ring-compat")]
        if let Some(enabled) = self.event_irqs {
            self.write_used_event(enabled, p);
        }
        self.stats.completed = self.stats.completed.saturating_add(1);
        self.stats.last_completed_version = self.stats.last_completed_version.max(s.version);
        // Publish a complete, queryable token before paying for MMIO IRQ ACK.
        checkpoint().map_err(PollError::Checkpoint)?;
        p.diagnostic_stage(Stage::QueueCompletionAck as u64);
        t.acknowledge_interrupt();
        p.barrier();
        let ack_ns = p.now_ns();
        Ok(Some(Completion {
            token: Token {
                queue: self.instance,
                slot: index as u8,
                generation: s.generation,
            },
            len: len as usize,
            version: s.version,
            latency_ns: ack_ns.saturating_sub(s.started),
            timing: CompletionTiming {
                prepared_ns: s.started,
                used_observed_ns,
                ack_ns,
            },
        }))
    }
    /// Only the CPU-owned generation is readable. The caller must bound its
    /// accesses by the length in the matching completion.
    pub(crate) fn completed_response(&self, token: Token) -> Result<&Page, Error> {
        if self.slot(token)?.state != State::Complete {
            return Err(Error::Busy);
        }
        Ok(&self.memory.response[usize::from(token.slot)])
    }
    pub fn release(&mut self, token: Token) -> Result<(), Error> {
        if self.slot(token)?.state != State::Complete {
            return Err(Error::Busy);
        }
        let at = usize::from(token.slot);
        let slot = self.slots[at];
        // Only bytes named by this chain's descriptors ever left the private
        // queue owner. Clear those exact ranges before reuse; rewriting both
        // complete pinned pages amplifies a maximum-MTU RX completion into
        // thousands of unrelated volatile stores inside one CPU credit.
        self.memory.request[at].clear_prefix(slot.readable as usize);
        self.memory.response[at].clear_prefix(slot.writable as usize);
        self.slots[at].state = State::Free;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};
    use std::boxed::Box;
    struct Host(Cell<u64>);
    unsafe impl Platform for Host {
        fn physical(&self, a: usize, _: usize) -> Result<u64, Error> {
            Ok(a as u64)
        }
        unsafe fn sync(&self, _: usize, _: usize) {}
        fn barrier(&self) {}
        fn now_ms(&self) -> u64 {
            self.0.get() / 1_000_000
        }
        fn now_ns(&self) -> u64 {
            self.0.get()
        }
    }
    fn fixture(max: u32) -> (BatchQueue, Transport, Host) {
        let p = Host(Cell::new(0));
        let m = Box::leak(Box::new(Page::zeroed()));
        m.put32(0, 0x74726976);
        m.put32(4, 2);
        m.put32(8, 2);
        m.put32(0x34, max);
        m.put32(0x70, 15);
        let mut t = unsafe { Transport::attach(m.address(), 4096).unwrap() };
        let q = BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
            .unwrap();
        (q, t, p)
    }
    fn used(q: &mut BatchQueue, id: u32, len: u32) {
        let index = q.memory.used.get16(2);
        let at = 4 + usize::from(index % q.size) * 8;
        q.memory.used.put32(at, id);
        q.memory.used.put32(at + 4, len);
        q.memory.used.put16(2, index.wrapping_add(1));
    }

    struct MappedHost {
        cache: crate::DmaCache,
        limits: crate::DmaSegmentLimits,
        admissions: Cell<usize>,
    }

    // SAFETY: all test memory is pinned; the synchronous observer never runs
    // concurrently with the owner. The effective cache profile stays fixed.
    unsafe impl Platform for MappedHost {
        fn physical(&self, addr: usize, _: usize) -> Result<u64, Error> {
            Ok(addr as u64)
        }
        fn dma_cache(&self, _: u32) -> crate::DmaCache {
            self.cache
        }
        fn dma_segment_limits(&self, _: u32) -> crate::DmaSegmentLimits {
            self.limits
        }
        fn admit_queue_dma(&self, _: usize, _: u32, _: u32, _: u64, _: usize) -> Result<(), Error> {
            self.admissions.set(self.admissions.get() + 1);
            Ok(())
        }
        unsafe fn sync(&self, _: usize, _: usize) {
            panic!("non-coherent DMA must use its recorded maintenance operations");
        }
        fn barrier(&self) {}
        fn now_ms(&self) -> u64 {
            0
        }
    }

    std::thread_local! {
        static TRANSFERS: RefCell<std::vec::Vec<(usize, usize, DmaSync)>> = const { RefCell::new(std::vec::Vec::new()) };
        static RESPONSE: Cell<usize> = const { Cell::new(0) };
    }

    unsafe fn observe_cache(addr: usize, bytes: usize, line: usize, op: DmaSync) {
        assert_eq!(line, 64);
        assert!(addr.is_multiple_of(line) && bytes.is_multiple_of(line));
        TRANSFERS.with_borrow_mut(|log| log.push((addr, bytes, op)));
        if op == DmaSync::Acquire && addr == RESPONSE.get() {
            // The device's byte is visible to the CPU only on invalidation.
            unsafe { core::ptr::write_volatile(addr as *mut u8, 0xa5) };
        }
    }

    impl MappedHost {
        fn restricted() -> Self {
            Self {
                cache: crate::DmaCache::NonCoherent {
                    line_bytes: 64,
                    maintain: observe_cache,
                },
                limits: crate::DmaSegmentLimits {
                    max_bytes: 800,
                    boundary_bytes: 1024,
                    max_segments: 4,
                },
                admissions: Cell::new(0),
            }
        }
    }

    fn modern_block() -> (&'static Page, Transport) {
        let m = Box::leak(Box::new(Page::zeroed()));
        m.put32(0, 0x74726976);
        m.put32(4, 2);
        m.put32(8, 2);
        m.put32(0x34, 16);
        m.put32(0x70, 15);
        let t = unsafe { Transport::attach(m.address(), 4096).unwrap() };
        (m, t)
    }

    #[test]
    fn invalid_dma_profiles_cannot_claim_or_publish_device_addresses() {
        let no_cache = MappedHost {
            cache: crate::DmaCache::Unavailable,
            ..MappedHost::restricted()
        };
        let bad_line = MappedHost {
            cache: crate::DmaCache::NonCoherent {
                line_bytes: 96,
                maintain: observe_cache,
            },
            ..MappedHost::restricted()
        };
        let mut bad_boundary = MappedHost::restricted();
        bad_boundary.limits.boundary_bytes = 768;
        let mut no_segments = MappedHost::restricted();
        no_segments.limits.max_segments = 0;
        for (p, error) in [
            (no_cache, Error::Unsupported),
            (bad_line, Error::Unsupported),
            (bad_boundary, Error::Address),
            (no_segments, Error::Address),
        ] {
            let (m, mut t) = modern_block();
            let result =
                BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p);
            assert_eq!(result.err(), Some(error));
            assert_eq!(p.admissions.get(), 0);
            for address in [0x38, 0x44, 0x80, 0x90, 0xa0] {
                assert_eq!(m.get32(address), 0);
            }
        }
    }

    #[test]
    fn segmented_dma_validates_the_whole_chain_and_syncs_in_ownership_order() {
        let (_, mut t) = modern_block();
        let p = MappedHost::restricted();
        let mut q =
            BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
                .unwrap();
        assert_eq!(q.capacity(), 4);
        let request = q.memory.request[0].address();
        let response = q.memory.response[0].address();
        let desc = q.memory.desc.address();
        let avail = q.memory.avail.address();
        let used_addr = q.memory.used.address();
        RESPONSE.set(response);
        TRANSFERS.with_borrow_mut(std::vec::Vec::clear);
        assert_eq!(
            q.enqueue(&mut t, &[1; 1400], 900, false, true, &p),
            Err(Error::Exhausted)
        );
        assert_eq!(
            (
                q.memory.request[0].get8(0),
                q.memory.avail.get16(2),
                q.stats().descriptors
            ),
            (0, 0, 0)
        );
        let token = q.enqueue(&mut t, &[1; 1400], 1, false, true, &p).unwrap();
        for (idx, (address, len, flags, next)) in [
            (request, 800, 1, 1),
            (request + 800, 224, 1, 2),
            (request + 1024, 376, 1, 3),
            (response, 1, 2, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let off = 16 * idx;
            let actual =
                u64::from(q.memory.desc.get32(off)) | u64::from(q.memory.desc.get32(off + 4)) << 32;
            assert_eq!(
                (
                    actual,
                    q.memory.desc.get32(off + 8),
                    q.memory.desc.get16(off + 12),
                    q.memory.desc.get16(off + 14)
                ),
                (address as u64, len, flags, next)
            );
        }
        TRANSFERS.with_borrow(|log| {
            assert!(log.windows(5).any(|s| s
                == [
                    (request, 1408, DmaSync::Publish),
                    (response, 64, DmaSync::PrepareWrite),
                    (desc, 64, DmaSync::Publish),
                    (avail, 64, DmaSync::Publish),
                    (avail, 64, DmaSync::Publish),
                ]))
        });
        TRANSFERS.with_borrow_mut(std::vec::Vec::clear);
        used(&mut q, 0, 1);
        let mut out = [0];
        assert_eq!(q.poll(&mut t, &mut out, &p).unwrap().unwrap().token, token);
        assert_eq!(out, [0xa5]);
        TRANSFERS.with_borrow(|log| {
            assert_eq!(
                log.as_slice(),
                [
                    (used_addr, 64, DmaSync::Acquire),
                    (used_addr, 64, DmaSync::Acquire),
                    (response, 64, DmaSync::Acquire),
                ]
            )
        });
        q.release(token).unwrap();
        RESPONSE.set(0);
    }

    #[test]
    fn noncoherent_short_completion_returns_the_entire_device_write_range() {
        let (_, mut t) = modern_block();
        let p = MappedHost::restricted();
        let mut q =
            BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
                .unwrap();
        let response = q.memory.response[0].address();
        for returned in [1, 0] {
            let token = q.enqueue(&mut t, &[1], 129, false, true, &p).unwrap();
            assert_eq!(q.release(token), Err(Error::Busy));
            TRANSFERS.with_borrow_mut(std::vec::Vec::clear);
            used(&mut q, 0, returned);
            let mut out = [0x77; 2];
            let completed = q.poll(&mut t, &mut out, &p).unwrap().unwrap();
            assert_eq!(completed.token, token);
            assert_eq!(completed.len, returned as usize);
            assert!(out[completed.len..].iter().all(|b| *b == 0x77));
            TRANSFERS.with_borrow(|log| {
                assert!(log.contains(&(response, 192, DmaSync::Acquire)));
            });
            q.release(token).unwrap();
        }
    }

    #[test]
    fn normal_queue_exhaustion_preserves_each_completion_and_recovery_slot() {
        let (_, mut t) = modern_block();
        let p = MappedHost::restricted();
        let mut q =
            BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
                .unwrap();
        let tokens: std::vec::Vec<_> = (0..q.capacity())
            .map(|_| q.enqueue(&mut t, &[1; 1400], 1, false, true, &p).unwrap())
            .collect();
        assert_eq!((q.free(), q.stats().descriptors), (0, 16));
        assert_eq!(
            q.enqueue(&mut t, &[2], 1, false, true, &p),
            Err(Error::Busy)
        );
        assert_eq!(q.memory.avail.get16(2), 4);
        let (unresolved, completed) = tokens.split_last().unwrap();
        for (i, &token) in completed.iter().enumerate() {
            used(&mut q, (i * 4) as u32, 1);
            assert_eq!(q.poll(&mut t, &mut [0], &p).unwrap().unwrap().token, token);
        }
        q.fence();
        let retained = q.retained_chains();
        for &token in completed {
            assert_eq!(
                retained[usize::from(token.slot())],
                Some(RetainedChain {
                    token,
                    state: RetainedState::Complete
                })
            );
            q.release(token).unwrap();
            assert!(q.release(token).is_err());
        }
        assert_eq!(
            retained[usize::from(unresolved.slot())],
            Some(RetainedChain {
                token: *unresolved,
                state: RetainedState::Published
            })
        );
        assert_eq!(q.release(*unresolved), Err(Error::Busy));
        assert_eq!(q.stats().descriptors, 4);
    }
    #[cfg(feature = "linux-ring-compat")]
    #[test]
    fn linux_rng_requires_the_selected_registration_before_mmio_writes() {
        use crate::rng::BatchedRng;
        use cyxia_contracts::virtio::{Deployment, Registration};

        let p = Host(Cell::new(0));
        let m = Box::leak(Box::new(Page::zeroed()));
        m.put32(0, 0x74726976);
        m.put32(4, 2);
        m.put32(8, 4);
        m.put32(12, 0x554d4551);
        m.put32(0x10, (1 << 29) | 1);
        m.put32(0x34, 16);
        m.put32(0x70, 3);
        let region = crate::MappedRegion {
            base: m.address(),
            len: 0x200,
        };
        let probe = unsafe { Transport::probe_mmio(region).unwrap() };
        let linux = Registration::resolve(probe.function(), Deployment::LINUX_EVENT_INDEX).unwrap();
        let memory = || Box::leak(Box::new(BatchMemory::zeroed()));

        for t in [
            unsafe { Transport::attach(region.base, region.len).unwrap() },
            unsafe { probe.bind().unwrap() },
        ] {
            assert!(matches!(
                BatchedRng::attach_linux_event_index(t, memory(), &p),
                Err(Error::Unsupported)
            ));
            assert_eq!((m.get32(0x70), m.get32(0x44)), (3, 0));
        }
        let mut compat = unsafe { probe.bind_registered(linux).unwrap() };
        assert_eq!(compat.registered_driver_id(), Some(linux.driver_id()));
        assert_eq!(compat.negotiate(&p), Err(Error::Unsupported));
        assert!(matches!(
            BatchQueue::configure(&mut compat, memory(), 0, &p),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            crate::Queue::configure(
                &mut compat,
                Box::leak(Box::new(crate::QueueMemory::zeroed())),
                0,
                &p
            ),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            BatchedRng::attach_native(compat, memory(), &p),
            Err(Error::Unsupported)
        ));
        assert_eq!((m.get32(0x70), m.get32(0x44)), (3, 0));

        let mut changed = unsafe { probe.bind_registered(linux).unwrap() };
        m.put32(12, 0x1234);
        assert_eq!(changed.negotiate_linux_event_index(&p), Err(Error::Device));
        assert_eq!((m.get32(0x70), m.get32(0x44)), (3, 0));
    }

    #[cfg(feature = "linux-ring-compat")]
    #[test]
    fn event_index_uses_the_negotiated_fields_for_both_directions() {
        use cyxia_contracts::virtio::{Deployment, Registration};

        let p = Host(Cell::new(0));
        let m = Box::leak(Box::new(Page::zeroed()));
        m.put32(0, 0x74726976);
        m.put32(4, 2);
        m.put32(8, 4);
        m.put32(12, 0x554d4551);
        m.put32(0x34, 16);
        let probe = unsafe {
            Transport::probe_mmio(crate::MappedRegion {
                base: m.address(),
                len: 0x200,
            })
            .unwrap()
        };
        let registration =
            Registration::resolve(probe.function(), Deployment::LINUX_EVENT_INDEX).unwrap();
        let mut t = unsafe { probe.bind_registered(registration).unwrap() };
        m.put32(0x10, 1); // VERSION_1 available, EVENT_IDX absent.
        assert_eq!(t.negotiate_linux_event_index(&p), Err(Error::Features));
        assert_eq!(m.get32(0x44), 0);
        t.set_status(0);
        m.put32(0x10, (1 << 29) | 1);
        t.negotiate_linux_event_index(&p).unwrap();
        let mut q =
            BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
                .unwrap();
        t.start(&p).unwrap();
        assert_eq!(q.memory.avail.get16(0), 0);
        let used_event = 4 + usize::from(q.size) * 2;
        let avail_event = 4 + usize::from(q.size) * 8;
        assert_eq!(q.memory.avail.get16(used_event), u16::MAX);
        q.memory.used.put16(avail_event, 1);
        q.enqueue(&mut t, &[], 8, true, false, &p).unwrap();
        assert_eq!(q.stats().doorbells, 0);
        q.memory.used.put16(0, 1); // Legacy NO_NOTIFY must be ignored.
        q.enqueue(&mut t, &[], 8, true, false, &p).unwrap();
        assert_eq!(q.stats().doorbells, 1);
        q.set_completion_interrupts(true, &p);
        assert_eq!(q.memory.avail.get16(used_event), 0);
        used(&mut q, 0, 1);
        q.poll(&mut t, &mut [0; 8], &p).unwrap().unwrap();
        assert_eq!(q.memory.avail.get16(used_event), 1);
        q.set_completion_interrupts(false, &p);
        assert_eq!(q.memory.avail.get16(used_event), 0);
        t.set_status(0);
        assert!(!t.event_idx);
    }
    #[test]
    fn cdcf_completion_belongs_to_one_queue_instance() {
        let (mut a, mut ta, p) = fixture(16);
        let (mut b, mut tb, _) = fixture(16);
        let first = a.enqueue(&mut ta, &[1], 1, true, false, &p).unwrap();
        let second = b.enqueue(&mut tb, &[2], 1, true, false, &p).unwrap();
        assert_eq!(
            (first.slot, first.generation),
            (second.slot, second.generation)
        );
        used(&mut a, 0, 1);
        used(&mut b, 0, 1);
        assert_eq!(a.poll(&mut ta, &mut [0], &p).unwrap().unwrap().token, first);
        assert_eq!(
            b.poll(&mut tb, &mut [0], &p).unwrap().unwrap().token,
            second
        );
        assert_eq!(b.release(first), Err(Error::Response));
        assert_eq!(b.completed_response(first).err(), Some(Error::Response));
        assert_eq!(b.free(), b.capacity() - 1);
        b.release(second).unwrap();
        a.release(first).unwrap();
        assert!(a.is_quiescent() && b.is_quiescent());
    }

    #[test]
    fn cdcf_foreign_transport_cannot_admit_publish_or_ack() {
        let (mut q, mut owner, p) = fixture(16);
        let (_, mut other, _) = fixture(16);
        q.install(4, 1, 1_000_000, 0).unwrap();
        assert_eq!(
            q.enqueue(&mut other, &[1], 1, false, false, &p),
            Err(Error::Queue)
        );
        assert!(q.is_quiescent());
        let token = q.enqueue(&mut owner, &[1], 1, false, false, &p).unwrap();
        q.memory.used.put16(0, 1); // A suppressed doorbell still publishes DMA.
        let held = q.stats();
        assert_eq!(q.drain(&mut other, &p), Err(Error::Queue));
        assert_eq!(q.memory.avail.get16(2), 0);
        assert_eq!(q.stats(), held);
        q.drain(&mut owner, &p).unwrap();
        used(&mut q, 0, 1);
        let mut out = [0xa5];
        assert_eq!(q.poll(&mut other, &mut out, &p), Err(Error::Queue));
        assert_eq!(out, [0xa5]);
        assert_eq!(q.stats().completed, 0);
        assert_eq!(
            q.poll(&mut owner, &mut out, &p).unwrap().unwrap().token,
            token
        );
        q.release(token).unwrap();
    }

    #[test]
    fn cdcf_reset_fences_old_private_chains_on_the_same_mapping() {
        let (mut old, mut transport, p) = fixture(16);
        old.install(4, 1, 1_000_000, 0).unwrap();
        let token = old
            .enqueue(&mut transport, &[1], 1, false, false, &p)
            .unwrap();
        transport.set_status(0);
        // Emulate the backend disabling the queue on reset before rebinding it.
        unsafe { core::ptr::write_volatile((transport.owner() + 0x44) as *mut u32, 0) };
        transport.set_status(15);
        let mut new = BatchQueue::configure(
            &mut transport,
            Box::leak(Box::new(BatchMemory::zeroed())),
            0,
            &p,
        )
        .unwrap();
        assert_eq!(old.drain(&mut transport, &p), Err(Error::Queue));
        assert_eq!(old.memory.avail.get16(2), 0);
        assert_eq!(old.retained_chains()[0].unwrap().token, token);
        assert_eq!(
            old.retained_chains()[0].unwrap().state,
            RetainedState::Private
        );
        assert!(
            new.enqueue(&mut transport, &[2], 1, true, false, &p)
                .is_ok()
        );
    }
    struct RecordingHost {
        clock: Cell<u64>,
        syncs: RefCell<std::vec::Vec<(usize, usize)>>,
    }
    unsafe impl Platform for RecordingHost {
        fn physical(&self, a: usize, _: usize) -> Result<u64, Error> {
            Ok(a as u64)
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            self.syncs.borrow_mut().push((address, len));
        }
        fn barrier(&self) {}
        fn now_ms(&self) -> u64 {
            self.clock.get() / 1_000_000
        }
        fn now_ns(&self) -> u64 {
            self.clock.get()
        }
    }
    #[test]
    fn steady_state_syncs_only_shared_dma_fields() {
        let p = RecordingHost {
            clock: Cell::new(0),
            syncs: RefCell::new(std::vec::Vec::new()),
        };
        let m = Box::leak(Box::new(Page::zeroed()));
        m.put32(0, 0x74726976);
        m.put32(4, 2);
        m.put32(8, 2);
        m.put32(0x34, 16);
        m.put32(0x70, 15);
        let mut t = unsafe { Transport::attach(m.address(), 4096).unwrap() };
        let mut q =
            BatchQueue::configure(&mut t, Box::leak(Box::new(BatchMemory::zeroed())), 0, &p)
                .unwrap();
        p.syncs.borrow_mut().clear();
        q.enqueue(&mut t, &[1, 2, 3], 7, false, true, &p).unwrap();
        used(&mut q, 0, 7);
        assert!(q.poll(&mut t, &mut [0; 7], &p).unwrap().is_some());
        let syncs = p.syncs.borrow();
        assert!(syncs.iter().all(|(_, len)| *len <= 64), "{syncs:?}");
        assert!(syncs.iter().any(|(_, len)| *len == 3), "{syncs:?}");
        assert!(syncs.iter().any(|(_, len)| *len == 7), "{syncs:?}");
        assert!(syncs.iter().any(|(_, len)| *len == 8), "{syncs:?}");
    }
    #[test]
    fn wave4_queue_stats_retain_completed_descriptor_custody_until_release() {
        let (mut q, mut t, p) = fixture(16);
        q.install(4, 7, 1_000_000, 0).unwrap();
        let token = q.enqueue(&mut t, &[1], 1, false, false, &p).unwrap();
        let s = q.stats();
        assert_eq!((s.pending, s.inflight, s.descriptors), (1, 0, 2));
        assert_eq!(s.pending_version, 7);
        q.drain(&mut t, &p).unwrap();
        let s = q.stats();
        assert_eq!((s.pending, s.inflight, s.descriptors), (0, 1, 2));
        used(&mut q, 0, 1);
        let c = q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap();
        assert_eq!(c.token, token);
        let s = q.stats();
        assert_eq!((s.pending, s.inflight, s.descriptors), (0, 0, 2));
        assert_eq!(s.pending_version, 7);
        q.release(token).unwrap();
        let s = q.stats();
        assert_eq!((s.pending, s.inflight, s.descriptors), (0, 0, 0));
        assert_eq!(s.pending_version, 0);
    }

    #[test]
    fn four_chains_one_publish_and_out_of_order_custody() {
        let (mut q, mut t, p) = fixture(16);
        q.install(4, 7, 1_000_000, 0).unwrap();
        let tokens: [Token; 4] = core::array::from_fn(|i| {
            let token = q.enqueue(&mut t, &[i as u8], 1, false, false, &p).unwrap();
            assert_eq!(q.memory.avail.get16(2), if i == 3 { 4 } else { 0 });
            token
        });
        assert_eq!(q.stats().doorbells, 1);
        assert_eq!(q.stats().last_completed_version, 0);
        assert_eq!(q.free(), 4);
        used(&mut q, 6, 1);
        used(&mut q, 0, 1);
        let c = q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap();
        assert_eq!(c.token, tokens[3]);
        assert_eq!(c.version, 7);
        assert_eq!(q.free(), 4);
        q.release(c.token).unwrap();
        assert_eq!(q.free(), 5);
        assert_eq!(q.release(tokens[1]), Err(Error::Busy));
        assert_eq!(
            q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap().token,
            tokens[0]
        );
    }
    #[test]
    fn release_clears_only_the_descriptor_owned_ranges() {
        let (mut q, mut t, p) = fixture(16);
        q.memory.request[0].put8(11, 0xa5);
        q.memory.response[0].put8(15, 0x5a);
        let token = q
            .enqueue(
                &mut t,
                &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
                15,
                true,
                false,
                &p,
            )
            .unwrap();
        used(&mut q, 0, 15);
        let completion = q.poll(&mut t, &mut [0; 15], &p).unwrap().unwrap();
        assert_eq!(completion.token, token);
        q.release(token).unwrap();
        for i in 0..11 {
            assert_eq!(
                unsafe {
                    core::ptr::read_volatile((q.memory.request[0].address() + i) as *const u8)
                },
                0
            );
        }
        for i in 0..15 {
            assert_eq!(
                unsafe {
                    core::ptr::read_volatile((q.memory.response[0].address() + i) as *const u8)
                },
                0
            );
        }
        assert_eq!(
            unsafe { core::ptr::read_volatile((q.memory.request[0].address() + 11) as *const u8) },
            0xa5
        );
        assert_eq!(
            unsafe { core::ptr::read_volatile((q.memory.response[0].address() + 15) as *const u8) },
            0x5a
        );
    }
    #[test]
    fn completion_copy_uses_exact_wide_prefix_and_byte_tail() {
        let (mut q, mut t, p) = fixture(16);
        let token = q.enqueue(&mut t, &[], 15, true, false, &p).unwrap();
        for i in 0..15 {
            q.memory.response[0].put8(i, (i as u8).wrapping_add(1));
        }
        q.memory.response[0].put8(15, 0xee);
        used(&mut q, 0, 15);
        let mut out = [0xa5; 17];
        let completion = q.poll(&mut t, &mut out, &p).unwrap().unwrap();
        assert_eq!(completion.token, token);
        assert_eq!(completion.len, 15);
        assert_eq!(out[..15], core::array::from_fn::<_, 15, _>(|i| i as u8 + 1));
        assert_eq!(&out[15..], &[0xa5, 0xa5]);
    }
    #[test]
    fn poll_checkpoints_status_publication_index_record_and_validation() {
        let (mut q, mut t, p) = fixture(16);
        q.enqueue(&mut t, &[], 15, true, false, &p).unwrap();
        used(&mut q, 0, 15);
        let mut checkpoints = 0;
        let completion = q
            .poll_with_checkpoint(&mut t, &mut [0; 15], &p, &mut || checkpoints += 1)
            .unwrap()
            .unwrap();
        assert_eq!(completion.len, 15);
        assert_eq!(checkpoints, 8);
    }
    #[test]
    fn empty_poll_checkpoints_status_publication_and_used_index() {
        let (mut q, mut t, p) = fixture(16);
        let mut checkpoints = 0;
        assert!(
            q.poll_with_checkpoint(&mut t, &mut [0; 15], &p, &mut || checkpoints += 1)
                .unwrap()
                .is_none()
        );
        assert_eq!(checkpoints, 3);
    }
    #[test]
    fn first_deadline_sync_and_isolated_never_wait_for_threshold() {
        let (mut q, mut t, p) = fixture(16);
        q.install(8, 1, 1_000_000, 0).unwrap();
        q.enqueue(&mut t, &[1], 1, false, false, &p).unwrap();
        p.0.set(49_999);
        q.flush_due(&mut t, &p).unwrap();
        assert_eq!(q.stats().published, 0);
        p.0.set(50_000);
        q.flush_due(&mut t, &p).unwrap();
        assert_eq!(q.stats().published, 1);
        q.enqueue(&mut t, &[2], 1, true, false, &p).unwrap();
        q.enqueue(&mut t, &[3], 1, false, true, &p).unwrap();
        assert_eq!(q.stats().published, 3);
        assert_eq!(q.stats().doorbells, 3);
    }
    #[test]
    fn version_is_frozen_at_actual_batch_and_completion_not_install() {
        let (mut q, mut t, p) = fixture(16);
        q.install(4, 3, 100_000, 0).unwrap();
        q.enqueue(&mut t, &[1], 1, false, false, &p).unwrap();
        q.install(8, 4, 200_000, 0).unwrap();
        q.drain(&mut t, &p).unwrap();
        used(&mut q, 0, 1);
        assert_eq!(q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap().version, 3);
        p.0.set(300_000);
        q.enqueue(&mut t, &[1], 1, false, false, &p).unwrap();
        used(&mut q, 2, 1);
        assert_eq!(q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap().version, 0);
    }
    #[test]
    fn exact_capacity_and_malformed_used_quarantine() {
        let (mut q, mut t, p) = fixture(8);
        assert_eq!(q.capacity(), 4);
        assert_eq!(q.install(8, 1, 1_000_000, 0), Err(Error::Exhausted));
        for _ in 0..4 {
            q.enqueue(&mut t, &[1], 1, false, true, &p).unwrap();
        }
        assert_eq!(
            q.enqueue(&mut t, &[1], 1, false, true, &p),
            Err(Error::Busy)
        );
        used(&mut q, 3, 1);
        assert_eq!(q.poll(&mut t, &mut [0; 1], &p), Err(Error::Queue));
        assert_eq!(q.free(), 0);
        assert_eq!(
            q.release(Token {
                queue: q.instance,
                slot: 0,
                generation: 1
            }),
            Err(Error::Busy)
        );
    }
    #[test]
    fn no_notify_suppression_does_not_skip_publication() {
        let (mut q, mut t, p) = fixture(16);
        q.memory.used.put16(0, 1);
        q.enqueue(&mut t, &[1], 1, true, false, &p).unwrap();
        assert_eq!(q.stats().published, 1);
        assert_eq!(q.stats().doorbells, 0);
    }
    #[test]
    fn older_out_of_order_completion_cannot_erase_a_newer_execution_receipt() {
        let (mut q, mut t, p) = fixture(16);
        q.install(1, 3, 1_000_000, 0).unwrap();
        q.enqueue(&mut t, &[1], 1, true, false, &p).unwrap();
        q.install(1, 4, 1_000_000, 0).unwrap();
        q.enqueue(&mut t, &[2], 1, true, false, &p).unwrap();
        used(&mut q, 2, 1);
        used(&mut q, 0, 1);
        let newer = q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap();
        assert_eq!(newer.version, 4);
        q.release(newer.token).unwrap();
        let older = q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap();
        assert_eq!(older.version, 3);
        assert_eq!(q.stats().last_completed_version, 4);
        assert_eq!(q.stats().pending_version, 3);
        q.release(older.token).unwrap();
        assert_eq!(q.stats().pending_version, 0);
    }
    #[test]
    fn queued_duplicate_used_head_cannot_become_valid_after_slot_reuse() {
        let (mut q, mut t, p) = fixture(16);
        q.enqueue(&mut t, &[1], 1, true, false, &p).unwrap();
        q.enqueue(&mut t, &[2], 1, true, false, &p).unwrap();
        used(&mut q, 0, 1);
        used(&mut q, 0, 1);
        let c = q.poll(&mut t, &mut [0; 1], &p).unwrap().unwrap();
        q.release(c.token).unwrap();
        assert_eq!(
            q.enqueue(&mut t, &[3], 1, true, false, &p),
            Err(Error::Queue)
        );
        assert_eq!(q.stats().published, 2);
    }
    #[test]
    fn unsolicited_used_head_is_rejected_before_first_publication() {
        let (mut q, mut t, p) = fixture(16);
        used(&mut q, 0, 1);
        assert_eq!(
            q.enqueue(&mut t, &[1], 1, true, false, &p),
            Err(Error::Queue)
        );
        assert_eq!(q.stats().published, 0);
    }
}
