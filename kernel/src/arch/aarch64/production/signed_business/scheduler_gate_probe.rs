//! Opt-in contention counters for the single-owner scheduler gate.
//!
//! This module exists only when the local `scheduler-gate-probe` feature is
//! selected. Every default build compiles it out entirely: the gate and
//! `poll_later` add no counter load/store and no clock read. The counters are
//! diagnostic only; no scheduler, grant, admission, deadline, wake or mailbox
//! decision reads them. They never replace or bypass `SCHEDULER_GATE`.
//!
//! Only the owning registered CPU writes its own slot. Counters use relaxed
//! atomics; the gate's Acquire CAS and Release store are unchanged. A host
//! reads the `#[unsafe(no_mangle)]` symbol from a quiesced image.
//!
//! Layout (u64 words, little endian; symbol `V0303_SCHEDULER_GATE_PROBE`):
//!   header [0..8]:
//!     [0] magic 0x4359_5833_5347_5031  [1] version 1
//!     [2] registered slot count        [3] words per slot (16)
//!     [4..8] reserved zero
//!   slot s starts at word 8 + s * 16, one slot per `cpu::registered_slot()`:
//!     [0] attempts       CAS calls observed (settlement-only claims included)
//!     [1] acquired       CAS success
//!     [2] busy           CAS failure (the gate was held)
//!     [3] wait_ns_total  summed ns from the first failed CAS to the next
//!                        successful CAS on this CPU
//!     [4] wait_ns_max    maximum recorded wait
//!     [5] hold_ns_total  summed ns from a successful CAS to its release store
//!     [6] hold_ns_max    maximum recorded hold
//!     [7] holds          successful acquisitions followed by a release
//!     [8] poll_later     `poll_later` entries while the CPU was registered
//!     [9] waiting        private 0/1 flag for an open wait episode
//!     [10] wait_started_ns private first-failure clock (0 when not waiting)
//!     [11] holding        private 0/1 flag for the current hold
//!     [12] hold_started_ns private successful-CAS clock
//!     [13] wait_episodes  successful acquisitions that ended a wait
//!     [14..16] reserved zero
//!
//! Wait is measured between consecutive attempts on one CPU. If a caller
//! abandons a claim and later succeeds in unrelated work, that interval is
//! included: treat the field as an upper bound until paired with the caller's
//! retry denominator. A failed attempt made while this CPU already owns the
//! gate is cleared by its release and is not a wait episode. `now_ns()` is the
//! monotonic physical-timer clock used by the existing signed resident paths;
//! deltas saturate instead of wrapping. Instrumented builds include their own
//! probe cost in the measured hold, so A/B runs must report that cost too.

use core::sync::atomic::{AtomicU64, Ordering};

const MAGIC: u64 = 0x4359_5833_5347_5031;
const VERSION: u64 = 1;
const HEADER_WORDS: usize = 8;
const SLOT_WORDS: usize = 16;
const SLOTS: usize = cyxia_contracts::CPU_CAPACITY;

const ATTEMPTS: usize = 0;
const ACQUIRED: usize = 1;
const BUSY: usize = 2;
const WAIT_NS_TOTAL: usize = 3;
const WAIT_NS_MAX: usize = 4;
const HOLD_NS_TOTAL: usize = 5;
const HOLD_NS_MAX: usize = 6;
const HOLDS: usize = 7;
const POLL_LATER: usize = 8;
const WAITING: usize = 9;
const WAIT_STARTED_NS: usize = 10;
const HOLDING: usize = 11;
const HOLD_STARTED_NS: usize = 12;
const WAIT_EPISODES: usize = 13;

#[repr(C, align(64))]
pub(super) struct SchedulerGateProbe {
    pub(super) header: [AtomicU64; HEADER_WORDS],
    pub(super) slots: [[AtomicU64; SLOT_WORDS]; SLOTS],
}

#[unsafe(no_mangle)]
pub(super) static V0303_SCHEDULER_GATE_PROBE: SchedulerGateProbe = SchedulerGateProbe {
    header: [
        AtomicU64::new(MAGIC),
        AtomicU64::new(VERSION),
        AtomicU64::new(SLOTS as u64),
        AtomicU64::new(SLOT_WORDS as u64),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ],
    slots: [const { [const { AtomicU64::new(0) }; SLOT_WORDS] }; SLOTS],
};

const _: () = assert!(
    core::mem::size_of::<SchedulerGateProbe>()
        == (HEADER_WORDS + SLOTS * SLOT_WORDS) * core::mem::size_of::<u64>()
);

pub(super) fn attempt(cpu: Option<usize>, now_ns: u64, claimed: bool) {
    let Some(words) = cpu.and_then(|slot| V0303_SCHEDULER_GATE_PROBE.slots.get(slot)) else {
        return;
    };
    words[ATTEMPTS].fetch_add(1, Ordering::Relaxed);
    if claimed {
        words[ACQUIRED].fetch_add(1, Ordering::Relaxed);
        if words[WAITING].swap(0, Ordering::Relaxed) != 0 {
            let waited = now_ns.saturating_sub(words[WAIT_STARTED_NS].load(Ordering::Relaxed));
            words[WAIT_NS_TOTAL].fetch_add(waited, Ordering::Relaxed);
            words[WAIT_NS_MAX].fetch_max(waited, Ordering::Relaxed);
            words[WAIT_EPISODES].fetch_add(1, Ordering::Relaxed);
        }
        words[HOLD_STARTED_NS].store(now_ns, Ordering::Relaxed);
        words[HOLDING].store(1, Ordering::Relaxed);
    } else {
        words[BUSY].fetch_add(1, Ordering::Relaxed);
        if words[WAITING].swap(1, Ordering::Relaxed) == 0 {
            words[WAIT_STARTED_NS].store(now_ns, Ordering::Relaxed);
        }
    }
}

pub(super) fn release(cpu: Option<usize>, now_ns: u64) {
    let Some(words) = cpu.and_then(|slot| V0303_SCHEDULER_GATE_PROBE.slots.get(slot)) else {
        return;
    };
    if words[HOLDING].swap(0, Ordering::Relaxed) == 0 {
        return;
    }
    // A failed claim made by this CPU while it owned the gate is not
    // contention; do not attribute a later success to that orphaned wait.
    words[WAITING].store(0, Ordering::Relaxed);
    let held = now_ns.saturating_sub(words[HOLD_STARTED_NS].load(Ordering::Relaxed));
    words[HOLD_NS_TOTAL].fetch_add(held, Ordering::Relaxed);
    words[HOLD_NS_MAX].fetch_max(held, Ordering::Relaxed);
    words[HOLDS].fetch_add(1, Ordering::Relaxed);
}

pub(super) fn poll_later(cpu: Option<usize>) {
    if let Some(words) = cpu.and_then(|slot| V0303_SCHEDULER_GATE_PROBE.slots.get(slot)) {
        words[POLL_LATER].fetch_add(1, Ordering::Relaxed);
    }
}
