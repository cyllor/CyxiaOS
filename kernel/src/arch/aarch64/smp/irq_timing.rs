//! Hard-IRQ timing on the deployed IRQ stack. Each masked IRQ writes only its
//! own CPU's preallocated row. Readers inspect it after stopping the guest.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use cyxia_arch_aarch64::timer;
use cyxia_contracts::irq_handler_ticks_in_budget;
#[cfg(not(any(feature = "prototype-runtime", feature = "fusion-resident")))]
use cyxia_driver_gicv2::Gic;
use cyxia_driver_gicv2::IrqAck;

const SPURIOUS: u64 = 1024;

pub struct Arrival {
    pub entry: u64,
    #[cfg(not(feature = "prototype-runtime"))]
    pub before_iar: u64,
    #[cfg(not(feature = "prototype-runtime"))]
    pub token: u32,
    #[cfg(not(feature = "prototype-runtime"))]
    pub acknowledged: u64,
}

#[cfg(not(feature = "prototype-runtime"))]
#[cfg(not(feature = "fusion-resident"))]
#[unsafe(no_mangle)]
static CYXIA_GICC_IAR: AtomicU64 = AtomicU64::new(0);

#[cfg(not(feature = "prototype-runtime"))]
#[cfg(not(feature = "fusion-resident"))]
pub(super) fn register_iar(gic: &Gic) {
    CYXIA_GICC_IAR.store(gic.acknowledge_register() as u64, Ordering::Release);
}

#[cfg(feature = "prototype-runtime")]
pub(super) fn after_iar() -> u64 {
    let ticks;
    // Order the physical counter sample after the GICC_IAR MMIO load.
    unsafe {
        asm!("dsb ld", "isb", "mrs {}, cntpct_el0", out(reg) ticks, options(nostack, preserves_flags));
    }
    ticks
}

#[repr(C, align(64))]
struct EvidenceRow {
    sequence: AtomicU64,
    frequency: AtomicU64,
    entry: AtomicU64,
    acknowledged: AtomicU64,
    completed: AtomicU64,
    timer_compare: AtomicU64,
    irq: AtomicU64,
    ack_overruns: AtomicU64,
    handler_overruns: AtomicU64,
    invalid: AtomicU64,
    max_ack_ticks: AtomicU64,
    max_handler_ticks: AtomicU64,
    max_compare_ticks: AtomicU64,
    timer_samples: AtomicU64,
    spi_samples: AtomicU64,
    lower_el_samples: AtomicU64,
    before_iar: AtomicU64,
    max_pre_iar_ticks: AtomicU64,
    max_iar_ticks: AtomicU64,
    max_post_iar_ticks: AtomicU64,
    max_compare_to_ack_ticks: AtomicU64,
    pre_iar_overruns: AtomicU64,
    iar_overruns: AtomicU64,
    post_iar_overruns: AtomicU64,
}

impl EvidenceRow {
    const EMPTY: Self = {
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            sequence: ZERO,
            frequency: ZERO,
            entry: ZERO,
            acknowledged: ZERO,
            completed: ZERO,
            timer_compare: ZERO,
            irq: ZERO,
            ack_overruns: ZERO,
            handler_overruns: ZERO,
            invalid: ZERO,
            max_ack_ticks: ZERO,
            max_handler_ticks: ZERO,
            max_compare_ticks: ZERO,
            timer_samples: ZERO,
            spi_samples: ZERO,
            lower_el_samples: ZERO,
            before_iar: ZERO,
            max_pre_iar_ticks: ZERO,
            max_iar_ticks: ZERO,
            max_post_iar_ticks: ZERO,
            max_compare_to_ack_ticks: ZERO,
            pre_iar_overruns: ZERO,
            iar_overruns: ZERO,
            post_iar_overruns: ZERO,
        }
    };

    fn record(&self, timing: &Timing, completed: u64, frequency: u32) {
        let sequence = self.sequence.load(Ordering::Relaxed);
        self.sequence.store(sequence + 1, Ordering::Relaxed);
        fence(Ordering::Release);

        let previous_frequency = self.frequency.load(Ordering::Relaxed);
        self.frequency.store(frequency.into(), Ordering::Relaxed);
        self.entry.store(timing.entry, Ordering::Relaxed);
        self.before_iar.store(timing.before_iar, Ordering::Relaxed);
        self.acknowledged
            .store(timing.acknowledged, Ordering::Relaxed);
        self.completed.store(completed, Ordering::Relaxed);
        self.timer_compare
            .store(timing.timer_compare.unwrap_or(0), Ordering::Relaxed);
        self.irq.store(timing.irq, Ordering::Relaxed);

        if frequency == 0
            || (sequence != 0 && previous_frequency != u64::from(frequency))
            || timing.entry > timing.before_iar
            || timing.before_iar > timing.acknowledged
            || timing.acknowledged > completed
        {
            increment(&self.invalid);
        } else {
            record_bound(
                &self.max_ack_ticks,
                &self.ack_overruns,
                timing.acknowledged - timing.entry,
                frequency,
            );
            record_bound(
                &self.max_handler_ticks,
                &self.handler_overruns,
                completed - timing.entry,
                frequency,
            );
            record_bound(
                &self.max_pre_iar_ticks,
                &self.pre_iar_overruns,
                timing.before_iar - timing.entry,
                frequency,
            );
            record_bound(
                &self.max_iar_ticks,
                &self.iar_overruns,
                timing.acknowledged - timing.before_iar,
                frequency,
            );
            record_bound(
                &self.max_post_iar_ticks,
                &self.post_iar_overruns,
                completed - timing.acknowledged,
                frequency,
            );
        }
        if let Some(compare) = timing.timer_compare {
            increment(&self.timer_samples);
            if compare <= timing.entry
                && timing.entry <= timing.acknowledged
                && timing.acknowledged <= completed
            {
                set_max(
                    &self.max_compare_to_ack_ticks,
                    timing.acknowledged - compare,
                );
                set_max(&self.max_compare_ticks, completed - compare);
            } else {
                increment(&self.invalid);
            }
        }
        if (32..1020).contains(&timing.irq) {
            increment(&self.spi_samples);
        }
        if timing.lower_el {
            increment(&self.lower_el_samples);
        }
        self.sequence.store(sequence + 2, Ordering::Release);
    }
}

const _: () = assert!(core::mem::size_of::<EvidenceRow>() == 192);

#[cfg(cyxia_signed_resident)]
pub(super) const PROTECTED_BYTES: usize = core::mem::size_of_val(&V020_IRQ_TIMING)
    + if cfg!(feature = "prototype-runtime") {
        0
    } else {
        core::mem::size_of::<AtomicU64>()
    };

#[unsafe(no_mangle)]
static V020_IRQ_TIMING: [EvidenceRow; super::C] = [const { EvidenceRow::EMPTY }; super::C];

// Only the owning CPU writes a row and ordinary IRQ nesting is forbidden.
fn increment(counter: &AtomicU64) {
    counter.store(counter.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

fn set_max(counter: &AtomicU64, ticks: u64) {
    counter.store(
        counter.load(Ordering::Relaxed).max(ticks),
        Ordering::Relaxed,
    );
}

fn record_bound(maximum: &AtomicU64, overruns: &AtomicU64, ticks: u64, frequency: u32) {
    set_max(maximum, ticks);
    if !irq_handler_ticks_in_budget(frequency, ticks) {
        increment(overruns);
    }
}

pub(super) struct Timing {
    slot: usize,
    entry: u64,
    before_iar: u64,
    acknowledged: u64,
    timer_compare: Option<u64>,
    irq: u64,
    lower_el: bool,
}

impl Timing {
    #[inline(always)]
    pub(super) fn acknowledged(
        slot: usize,
        [entry, before_iar, acknowledged]: [u64; 3],
        kind: u64,
        ack: IrqAck,
        timer_irq: u32,
    ) -> Self {
        let (irq, timer_compare) = match ack {
            IrqAck::Active { id, .. } if id == timer_irq => {
                let compare;
                // Before the handler reprograms the source. This earlier
                // anchor includes delivery latency and the assembly prologue.
                unsafe {
                    #[cfg(feature = "fusion-resident")]
                    asm!("mrs {}, cntv_cval_el0", out(reg) compare, options(nostack, preserves_flags));
                    #[cfg(not(feature = "fusion-resident"))]
                    asm!("mrs {}, cntp_cval_el0", out(reg) compare, options(nostack, preserves_flags));
                }
                (u64::from(id), Some(compare))
            }
            IrqAck::Active { id, .. } => (u64::from(id), None),
            IrqAck::Spurious => (SPURIOUS, None),
        };
        Self {
            slot,
            entry,
            before_iar,
            acknowledged,
            timer_compare,
            irq,
            lower_el: kind == 9,
        }
    }
}

impl Drop for Timing {
    #[inline(always)]
    fn drop(&mut self) {
        let completed;
        // Drain EOIR and the completion event before taking the end sample.
        // Lower-EL IRQ samples also include publication of the captured frame.
        unsafe {
            #[cfg(feature = "fusion-resident")]
            asm!("dsb sy", "isb", "mrs {}, cntvct_el0", out(reg) completed, options(nostack, preserves_flags));
            #[cfg(not(feature = "fusion-resident"))]
            asm!("dsb sy", "isb", "mrs {}, cntpct_el0", out(reg) completed, options(nostack, preserves_flags));
        }
        let frequency = u32::try_from(timer::frequency()).unwrap_or(0);
        V020_IRQ_TIMING[self.slot].record(self, completed, frequency);
    }
}
