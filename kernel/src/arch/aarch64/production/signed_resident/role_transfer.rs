//! Static slots for stopped resident roles and endpoint turns. The scheduler supplies the physical CPU
//! and live boot epoch, and serializes local entry/restart with offer. An idle
//! observation alone cannot reserve execution. No timeout implies a stop.
//!
//! The low bits of one atomic carry phase and route. A never-reused generation
//! makes a delayed CAS harmless even after withdrawal and re-offer. A failed
//! call does not wait or consume the caller's value. If a CPU disappears while
//! moving or holding a role the slot stays occupied until supervised recovery.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

const IDLE: u64 = 0;
const WRITING: u64 = 1;
const OFFERED: u64 = 2;
const CLAIMING: u64 = 3;
const CLAIMED: u64 = 4;
const COMPLETING: u64 = 5;
const STOPPED: u64 = 6;
const DRAINING: u64 = 7;
const PHASE: u64 = 7;
const CPU_COUNT: usize = 4;
const SOURCE_SHIFT: u32 = 3;
const TARGET_SHIFT: u32 = 5;
const GENERATION_SHIFT: u32 = 7;
const LAST_GENERATION: u64 = u64::MAX >> GENERATION_SHIFT;

#[derive(Clone, Copy)]
pub(super) struct Boundary {
    pub(super) stopped: bool,
    pub(super) trap_active: bool,
    pub(super) service_pending: bool,
    pub(super) unsettled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ticket {
    slot: usize,
    epoch: u64,
    key: u64,
}

impl Ticket {
    pub(super) fn source(self) -> usize {
        ((self.key >> SOURCE_SHIFT) & 3) as usize
    }

    pub(super) fn target(self) -> usize {
        ((self.key >> TARGET_SHIFT) & 3) as usize
    }

    pub(super) fn generation(self) -> u64 {
        self.key >> GENERATION_SHIFT
    }

    pub(super) fn epoch(self) -> u64 {
        self.epoch
    }
}

// A response can be published only after the request has moved to the
// claimant. Share the storage, including for large endpoint queues.
enum Payload<Q, R> {
    Empty,
    Request(Q),
    Response(R),
}

pub(super) struct Transfer<Q: Send, R: Send> {
    state: AtomicU64,
    epoch: AtomicU64,
    payload: UnsafeCell<Payload<Q, R>>,
}

// SAFETY: only a successful transition into an exclusive moving phase
// accesses the payload. Release publishes an initialized value or its removal
// to the next successful Acquire CAS. No payload reference escapes.
unsafe impl<Q: Send, R: Send> Sync for Transfer<Q, R> {}

impl<Q: Send, R: Send> Transfer<Q, R> {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU64::new(IDLE),
            epoch: AtomicU64::new(0),
            payload: UnsafeCell::new(Payload::Empty),
        }
    }

    pub(super) fn idle(&self) -> bool {
        self.state.load(Ordering::Acquire) & PHASE == IDLE
    }

    fn slot(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    fn transition(&self, ticket: Ticket, from: u64, to: u64) -> bool {
        ticket.slot == self.slot()
            && self
                .state
                .compare_exchange(
                    ticket.key | from,
                    ticket.key | to,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    // Only static slots may publish, so a slot identity cannot be recycled.
    pub(super) fn offer(
        &'static self,
        source: usize,
        target: usize,
        epoch: u64,
        boundary: Boundary,
        request: Q,
    ) -> Result<Ticket, Q> {
        if source >= CPU_COUNT
            || target >= CPU_COUNT
            || target == source
            || epoch == 0
            || !boundary.stopped
            || boundary.trap_active
            || boundary.service_pending
            || boundary.unsettled
        {
            return Err(request);
        }
        let state = self.state.load(Ordering::Acquire);
        let generation = state >> GENERATION_SHIFT;
        if state & PHASE != IDLE
            || generation == LAST_GENERATION
            || epoch < self.epoch.load(Ordering::Relaxed)
        {
            return Err(request);
        }
        let key = ((generation + 1) << GENERATION_SHIFT)
            | ((source as u64) << SOURCE_SHIFT)
            | ((target as u64) << TARGET_SHIFT);
        if self
            .state
            .compare_exchange(state, key | WRITING, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Err(request);
        }
        self.epoch.store(epoch, Ordering::Release);
        // SAFETY: WRITING owns the empty slot exclusively.
        unsafe { *self.payload.get() = Payload::Request(request) };
        self.state.store(key | OFFERED, Ordering::Release);
        Ok(Ticket {
            slot: self.slot(),
            epoch,
            key,
        })
    }

    pub(super) fn pending(&self, target: usize, epoch: u64) -> Option<Ticket> {
        let state = self.state.load(Ordering::Acquire);
        if state & PHASE != OFFERED {
            return None;
        }
        let ticket = Ticket {
            slot: self.slot(),
            epoch,
            key: state & !PHASE,
        };
        // Reading a newer epoch must also see its WRITING or a later state.
        // Only the subsequent CAS arbitrates claim against withdrawal.
        (target == ticket.target()
            && epoch == self.epoch.load(Ordering::Acquire)
            && state == self.state.load(Ordering::Acquire))
        .then_some(ticket)
    }

    pub(super) fn claim(&self, target: usize, epoch: u64, ticket: Ticket) -> Option<Q> {
        if target != ticket.target()
            || epoch != ticket.epoch()
            || !self.transition(ticket, OFFERED, CLAIMING)
        {
            return None;
        }
        // SAFETY: claim and withdraw compete for the same published request.
        let Payload::Request(request) = (unsafe { self.payload.get().replace(Payload::Empty) })
        else {
            return None;
        };
        self.state.store(ticket.key | CLAIMED, Ordering::Release);
        Some(request)
    }

    pub(super) fn withdraw(&self, source: usize, epoch: u64, ticket: Ticket) -> Option<Q> {
        if source != ticket.source()
            || epoch != ticket.epoch()
            || !self.transition(ticket, OFFERED, DRAINING)
        {
            return None;
        }
        // SAFETY: DRAINING won the offered request before any target claimed.
        let Payload::Request(request) = (unsafe { self.payload.get().replace(Payload::Empty) })
        else {
            return None;
        };
        self.state.store(ticket.key | IDLE, Ordering::Release);
        Some(request)
    }

    pub(super) fn claimed(&self, ticket: Ticket) -> bool {
        let state = self.state.load(Ordering::Acquire);
        ticket.slot == self.slot()
            && state & !PHASE == ticket.key
            && matches!(state & PHASE, CLAIMED | COMPLETING | STOPPED)
    }

    /// The target supplies the stop fact only after architectural return.
    /// Refusal leaves the claim outstanding and returns custody to the caller.
    pub(super) fn complete(
        &self,
        target: usize,
        epoch: u64,
        ticket: Ticket,
        stopped: bool,
        response: R,
    ) -> Result<(), R> {
        if !stopped
            || target != ticket.target()
            || epoch != ticket.epoch()
            || !self.transition(ticket, CLAIMED, COMPLETING)
        {
            return Err(response);
        }
        // SAFETY: only the exact claim can enter COMPLETING, once.
        unsafe { *self.payload.get() = Payload::Response(response) };
        self.state.store(ticket.key | STOPPED, Ordering::Release);
        Ok(())
    }

    pub(super) fn stopped(&self, ticket: Ticket) -> bool {
        ticket.slot == self.slot() && self.state.load(Ordering::Acquire) == (ticket.key | STOPPED)
    }

    pub(super) fn take(&self, source: usize, epoch: u64, ticket: Ticket) -> Option<R> {
        if source != ticket.source()
            || epoch != ticket.epoch()
            || !self.transition(ticket, STOPPED, DRAINING)
        {
            return None;
        }
        // SAFETY: STOPPED publishes exactly one initialized response.
        let Payload::Response(response) = (unsafe { self.payload.get().replace(Payload::Empty) })
        else {
            return None;
        };
        self.state.store(ticket.key | IDLE, Ordering::Release);
        Some(response)
    }
}

// The private state is seeded only in the test build. No reset or generation
// override is exposed to a production caller.
#[cfg(test)]
#[test]
fn generation_exhaustion_rejects_reuse() {
    static SLOT: Transfer<u8, u8> = Transfer::new();
    SLOT.state
        .store((LAST_GENERATION - 1) << GENERATION_SHIFT, Ordering::Relaxed);
    let ready = Boundary {
        stopped: true,
        trap_active: false,
        service_pending: false,
        unsettled: false,
    };
    let last = SLOT.offer(3, 2, 9, ready, 41).unwrap();
    assert_eq!(last.generation(), LAST_GENERATION);
    assert_eq!(SLOT.withdraw(3, 9, last), Some(41));
    assert_eq!(SLOT.offer(0, 1, 10, ready, 42), Err(42));
    assert!(SLOT.idle());
    assert!(SLOT.claim(2, 9, last).is_none());
}
