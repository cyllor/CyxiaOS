//! Exclusive ownership of one stopped role's registration and translation
//! root. Only the serialized resident can offer or acknowledge a generation.
//! Dropping a writer without a paid receipt deliberately retains custody.
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

const LOCAL: u8 = 0;
const OFFERED: u8 = 1;
const CLAIMED: u8 = 2;
const COMPLETE: u8 = 3;

pub(super) struct Retirement {
    state: AtomicU8,
    generation: AtomicU64,
}

impl Retirement {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(LOCAL),
            generation: AtomicU64::new(0),
        }
    }

    pub(super) fn local(&self) -> bool {
        self.state.load(Ordering::Acquire) == LOCAL
    }

    pub(super) fn offered(&self) -> bool {
        self.state.load(Ordering::Acquire) == OFFERED
    }

    /// Sole publisher. The physical role index is fixed by the array slot.
    pub(super) fn offer(&self, generation: u64) -> bool {
        if !self.local() || generation <= self.generation.load(Ordering::Relaxed) {
            return false;
        }
        self.generation.store(generation, Ordering::Relaxed);
        self.state.store(OFFERED, Ordering::Release);
        true
    }

    /// A worker and the original resident may compete once. Only the winner
    /// reads the generation, so a delayed attempt cannot use an old identity.
    pub(super) fn claim(&self) -> Option<Writer<'_>> {
        self.state
            .compare_exchange(OFFERED, CLAIMED, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Writer {
            slot: self,
            generation: self.generation.load(Ordering::Relaxed),
        })
    }

    /// Only the original publisher acknowledges, after payment and TLBI.
    pub(super) fn acknowledge(&self, generation: u64) -> bool {
        self.state.load(Ordering::Acquire) == COMPLETE
            && self.generation.load(Ordering::Relaxed) == generation
            && self
                .state
                .compare_exchange(COMPLETE, LOCAL, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
    }
}

pub(super) struct Writer<'a> {
    slot: &'a Retirement,
    pub(super) generation: u64,
}

impl Writer<'_> {
    pub(super) fn complete(self) {
        self.slot.state.store(COMPLETE, Ordering::Release);
    }
}
