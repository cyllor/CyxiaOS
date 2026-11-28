//! CPU0-only D01 publication and action-copy intervals.

use super::super::super::signed_resident::report_recovery;
use core::{
    arch::asm,
    mem::size_of,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_arch_aarch64::timer;
use cyxia_kernel_core::control_plane::{Error, policy_lock_v0199::IrqOffTiming};

const IRQ_MASK: u64 = 1 << 7;
const RECORDS: usize = 32;

#[derive(Clone, Copy)]
#[repr(u64)]
pub(super) enum Operation {
    Replace = 1,
    Copy = 2,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Sample {
    operation: u64,
    outer_daif: u64,
    acquired: u64,
    frequency: u64,
    before: u64,
    work_start: u64,
    work_end: u64,
    after: u64,
}

impl Sample {
    const EMPTY: Self = Self {
        operation: 0,
        outer_daif: 0,
        acquired: 0,
        frequency: 0,
        before: 0,
        work_start: 0,
        work_end: 0,
        after: 0,
    };

    fn upper_bound(self) -> Result<IrqOffTiming, Error> {
        let timing = IrqOffTiming::from_ticks(
            self.before,
            self.work_start,
            self.work_end,
            self.after,
            self.frequency,
        )?;
        let tick_ns = 1_000_000_000u64.div_ceil(self.frequency);
        let work_slack = if self.acquired == 0 { 0 } else { tick_ns };
        Ok(IrqOffTiming {
            work_ns: timing.work_ns.saturating_add(work_slack),
            overhead_ns: timing.overhead_ns.saturating_add(tick_ns + work_slack),
            total_ns: timing.total_ns.saturating_add(tick_ns),
        })
    }
}

#[repr(C)]
struct Evidence {
    samples: u64,
    busy: u64,
    entered_masked: u64,
    invalid_clock: u64,
    overruns: u64,
    work_max_ns: u64,
    overhead_max_ns: u64,
    total_max_ns: u64,
    first_failure: Sample,
    sample: [Sample; RECORDS],
}

impl Evidence {
    const EMPTY: Self = Self {
        samples: 0,
        busy: 0,
        entered_masked: 0,
        invalid_clock: 0,
        overruns: 0,
        work_max_ns: 0,
        overhead_max_ns: 0,
        total_max_ns: 0,
        first_failure: Sample::EMPTY,
        sample: [Sample::EMPTY; RECORDS],
    };

    fn record(&mut self, sample: Sample) -> bool {
        let failure = match sample.upper_bound() {
            Ok(timing) => {
                self.work_max_ns = self.work_max_ns.max(timing.work_ns);
                self.overhead_max_ns = self.overhead_max_ns.max(timing.overhead_ns);
                self.total_max_ns = self.total_max_ns.max(timing.total_ns);
                let exceeded = timing.exceeded() != 0;
                self.overruns = self.overruns.saturating_add(u64::from(exceeded));
                exceeded
            }
            Err(_) => {
                self.invalid_clock = self.invalid_clock.saturating_add(1);
                true
            }
        };
        if failure && self.first_failure.operation == 0 {
            self.first_failure = sample;
        }
        self.busy = self.busy.saturating_add(u64::from(sample.acquired == 0));
        self.entered_masked = self
            .entered_masked
            .saturating_add(u64::from(sample.outer_daif & IRQ_MASK != 0));
        if self.samples < RECORDS as u64 {
            self.sample[self.samples as usize] = sample;
        }
        self.samples = self.samples.saturating_add(1);
        failure
    }
}

static POLICY_LOCK: AtomicBool = AtomicBool::new(false);
static ADMISSIONS_CLOSED: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
static mut V020_SIGNED_POLICY_LOCK: Evidence = Evidence::EMPTY;

pub(super) const PROTECTED_BYTES: usize = size_of::<Evidence>() + 2 * size_of::<AtomicBool>();

pub(super) fn admission_closed() -> bool {
    ADMISSIONS_CLOSED.load(Ordering::Acquire)
}

pub(super) fn held() -> bool {
    POLICY_LOCK.load(Ordering::Acquire)
}

#[inline(always)]
fn sample_counter() -> u64 {
    let ticks;
    // SAFETY: this ordered EL1 counter read may not move across the
    // compiler's copy or the acquire/release of the policy lock.
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) ticks, options(nostack, preserves_flags));
    }
    ticks
}

#[inline(always)]
pub(super) fn with_policy_irq_mask<T>(
    operation: Operation,
    copy: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    let frequency = timer::frequency();
    let outer_daif: u64;
    let before: u64;
    // SAFETY: the only callers execute on the serialized CPU0 foreground.
    // The operation accesses one owned policy value and cannot block.
    unsafe {
        asm!(
            "mrs {outer}, daif",
            "isb",
            "mrs {begin}, cntpct_el0",
            "tbnz {outer}, #7, 2f",
            "msr daifset, #2",
            "isb",
            "2:",
            outer = out(reg) outer_daif,
            begin = out(reg) before,
            options(nostack, preserves_flags)
        );
    }
    // CPU0 foreground excludes every other writer, including throughout
    // the publication preflight. IRQ and secondary paths never acquire it.
    let acquired = !held();
    let (work_start, work_end, result) = if acquired {
        POLICY_LOCK.store(true, Ordering::Relaxed);
        let work_start = sample_counter();
        let result = copy();
        let work_end = sample_counter();
        // The lock protects only normal memory. Release publishes the
        // copy to the next acquire without a device completion barrier.
        POLICY_LOCK.store(false, Ordering::Release);
        (work_start, work_end, result)
    } else {
        (before, before, Err(Error::Busy))
    };
    let after: u64;
    // SAFETY: restore every saved DAIF bit before sampling the end.
    unsafe {
        asm!(
            "tbnz {outer}, #7, 2f",
            "msr daif, {outer}",
            "2:",
            "isb",
            "mrs {end}, cntpct_el0",
            outer = in(reg) outer_daif,
            end = lateout(reg) after,
            options(nostack, preserves_flags)
        );
    }
    let sample = Sample {
        operation: operation as u64,
        outer_daif,
        acquired: u64::from(acquired),
        frequency,
        before,
        work_start,
        work_end,
        after,
    };
    // SAFETY: both callers hold CPU0 foreground custody and no IRQ or
    // secondary writes this evidence.
    let failed = unsafe { &mut *addr_of_mut!(V020_SIGNED_POLICY_LOCK) }.record(sample);
    if failed && !ADMISSIONS_CLOSED.swap(true, Ordering::AcqRel) {
        // A completed read or write keeps its original status. Only the
        // next registration or publication is closed by this observation.
        report_recovery(
            "V020_SIGNED_D01_LOCK_CLOSED",
            sample.operation,
            sample.after.saturating_sub(sample.before),
            sample.frequency,
        );
    }
    result
}
