//! A single original console grant, with checkpoints and read-only diagnosis.
//!
//! The observation is never authority for a budget, retirement or admission.
//! Check-before-MMIO cannot bound one device primitive's worst-case duration.

use super::resident::ConsoleStep;
use super::{Sample, now_ns, timer};
#[cfg(feature = "v0303-group-parallel-trial")]
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_kernel_core::control_plane::role_budget_v0199::{Settlement, Turn};

pub(super) const METADATA_BYTES: usize = 32 * core::mem::size_of::<u64>();
// A single prepaid turn can cover one EL0 entry or an indivisible UART
// operation after the last checkpoint. The observed 291_198 ns / 341_088 ns
// Coordination grants still overran (297_745 / 417_922 ns actual) with a
// quarter-turn margin. Keep half of every grant, including its wall limit,
// for that in-flight tail; the dynamic workload already used this margin.
const STOP_MARGIN_NS: u64 = 50_000;
#[cfg(feature = "v0303-group-parallel-trial")]
#[unsafe(export_name = "V0303_CONSOLE_TURN_OBSERVATION")]
static REPORT: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];

pub(super) struct ConsoleTurn {
    words: [u64; 32],
    tick: u64,
    step: ConsoleStep,
}

impl ConsoleTurn {
    pub(super) fn begin(
        start: Sample,
        grant: Turn,
        queued: usize,
        command: usize,
        ready: Option<usize>,
    ) -> Self {
        let mut words = [0; 32];
        words[0] = 0x4359_5843_4f4e_3031;
        words[1] = 1;
        #[cfg(feature = "v0303-group-parallel-trial")]
        {
            words[2] = REPORT[2].load(Ordering::Relaxed).saturating_add(2);
        }
        words[3] = 1;
        words[4] = ready.map_or(u64::MAX, |index| index as u64);
        words[5] = queued as u64;
        words[6] = queued as u64;
        words[7] = command as u64;
        words[8] = command as u64;
        words[9] = start.wall;
        words[10] = start.cpu_tick;
        words[17] = grant.reserved_ns();
        words[18] = grant.deadline_ns();
        let mut this = Self {
            words,
            tick: start.cpu_tick,
            step: ConsoleStep::Encode,
        };
        this.publish();
        this
    }

    fn point(&mut self, wall: u64, tick: u64, next: ConsoleStep) {
        if let Some(delta) = tick.checked_sub(self.tick).map(timer::cpu_ns) {
            if delta > self.words[19] {
                self.words[19] = delta;
                self.words[20] = self.step as u64;
            }
            let bucket = match self.step {
                ConsoleStep::Receive => Some(28),
                ConsoleStep::TxStatus | ConsoleStep::TxData => Some(29),
                ConsoleStep::Encode | ConsoleStep::Status => Some(30),
                ConsoleStep::Settle => None,
            };
            if let Some(index) = bucket {
                self.words[index] = self.words[index].max(delta);
            }
        } else {
            self.words[27] |= 1;
        }
        self.tick = tick;
        self.step = next;
        self.words[21] = next as u64;
        self.words[25] = wall;
        self.words[26] = tick;
    }

    pub(super) fn permitted(&mut self, next: ConsoleStep) -> bool {
        let tick = timer::cpu_ticks();
        let wall = now_ns();
        self.point(wall, tick, next);
        self.words[22] = self.words[22].saturating_add(1);
        // Cover the final indivisible UART operation, queue accounting and
        // settlement inside this same grant. Half of the original grant is
        // the stop margin in every profile; neither the quarter-grant nor a
        // fixed 50 us floor absorbed the observed late checkpoint. This is
        // not a worst-case time bound.
        let margin = (self.words[17] / 2).max(STOP_MARGIN_NS);
        let allowed = tick
            .checked_sub(self.words[10])
            .map(timer::cpu_ns)
            .is_some_and(|used| used < self.words[17].saturating_sub(margin))
            && wall < self.words[18].saturating_sub(margin)
            && self.words[27] & 1 == 0;
        if !allowed {
            self.words[23] = self.words[23].saturating_add(1);
        }
        allowed
    }

    pub(super) fn encoded(&mut self, queued: usize) {
        let tick = timer::cpu_ticks();
        let wall = now_ns();
        self.point(wall, tick, ConsoleStep::TxStatus);
        self.words[11] = wall;
        self.words[12] = tick;
        self.words[6] = queued as u64;
        self.publish();
    }

    pub(super) fn io_finished(&mut self, queued: usize, command: usize) {
        let tick = timer::cpu_ticks();
        let wall = now_ns();
        self.point(wall, tick, ConsoleStep::Settle);
        self.words[13] = wall;
        self.words[14] = tick;
        self.words[6] = queued as u64;
        self.words[8] = command as u64;
        self.publish();
    }

    pub(super) fn settled(&mut self, end: Sample, receipt: Settlement) {
        self.point(end.wall, end.cpu_tick, ConsoleStep::Settle);
        self.words[3] = 0;
        self.words[15] = end.wall;
        self.words[16] = end.cpu_tick;
        self.words[24] = receipt.actual_ns;
        self.words[27] |= u64::from(receipt.overrun) << 1;
        self.words[27] |= u64::from(receipt.crossed_window) << 2;
        self.publish();
    }

    fn publish(&mut self) {
        #[cfg(feature = "v0303-group-parallel-trial")]
        {
            // One CPU0 foreground owner; QMP reads only a stopped VM. The
            // sequence still distinguishes partial copies from a full point.
            REPORT[31].store(0, Ordering::Release);
            for (slot, value) in REPORT[..31].iter().zip(self.words[..31].iter()) {
                slot.store(*value, Ordering::Relaxed);
            }
            REPORT[31].store(self.words[2], Ordering::Release);
        }
    }
}
