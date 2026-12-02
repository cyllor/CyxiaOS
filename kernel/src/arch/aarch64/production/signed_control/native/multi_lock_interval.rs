//! Measure one ordered CPU0 lock chain under F12 §3.2. The caller resolves
//! registered lock addresses and their order outside the measured interval.
//! During acquisition the raw counter bounds cumulative elapsed time. After
//! restoring DAIF the four physical timestamps are independently converted to
//! the 45/5/50 µs limits, including every acquisition, unwind and barrier.
//! The first clock fault or overrun closes new admission for this boot.

#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

mod boundary;

use super::super::super::signed_resident::report_recovery;
use super::chain_locks::BoundChain;
use boundary::{Acquisition, Gates};
use core::{
    arch::asm,
    mem::size_of,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_arch_aarch64::{cpu, timer};
use cyxia_kernel_core::{
    control_plane::{Error, policy_lock_v0199::IrqOffTiming},
    v0301_candidate::multi_lock::{AcquisitionStop, AttemptLoop, acquisition_tick_limit},
};

/// DAIF I (IRQ) bit, identical to `policy_lock::IRQ_MASK`. Only this bit is
/// added on mask and cleared on restore; D/A/F are preserved verbatim.
const IRQ_MASK: u64 = 1 << 7;
/// Bounded diagnostic sample ring, matching `policy_lock::RECORDS`.
const RECORDS: usize = 32;

/// One measured single-interval attempt. `acquired == 1` iff the whole ordered
/// chain was acquired and `work` ran; on acquisition failure `work_start ==
/// work_end == before`, so ALL elapsed time is charged as acquisition overhead
/// (the `policy_lock` busy convention). `lock_count` is the ≤8 chain width.
#[derive(Clone, Copy)]
#[repr(C)]
struct Sample {
    outer_daif: u64,
    acquired: u64,
    lock_count: u64,
    frequency: u64,
    before: u64,
    work_start: u64,
    work_end: u64,
    after: u64,
}

impl Sample {
    const EMPTY: Self = Self {
        outer_daif: 0,
        acquired: 0,
        lock_count: 0,
        frequency: 0,
        before: 0,
        work_start: 0,
        work_end: 0,
        after: 0,
    };

    /// Conservative upper bound, identical to `policy_lock::Sample::upper_bound`:
    /// `from_ticks` validates the clock and monotonic bracket, then one tick of
    /// rounding slack is added per bucket (plus a work tick when work ran) so a
    /// boundary instruction cannot hide an overrun.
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

/// Private CPU0 metering evidence, charged to the protected control pool.
/// Mirrors `policy_lock::Evidence`; `first_failure.frequency == 0` is the empty
/// sentinel (every recorded sample has a non-zero frequency, since a zero
/// frequency is refused before any interval runs).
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

    /// Record one attempt; returns whether it FAILED (overrun or invalid clock).
    /// Diagnostic counts use `saturating_add` (spec L5826/L7424); no verdict or
    /// admission decision reads them, so saturation cannot mask an overrun.
    fn record(&mut self, sample: Sample, intermediate_clock_failed: bool) -> bool {
        // Four ordered endpoints cannot validate a regression observed while
        // acquiring the prefix, even when the counter recovers before restore.
        let timing = if intermediate_clock_failed {
            Err(Error::Clock)
        } else {
            sample.upper_bound()
        };
        let failure = match timing {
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
        if failure && self.first_failure.frequency == 0 {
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

/// Sticky fail-closed admission latch for THIS interval meter. Once an overrun
/// or invalid clock is observed it stays closed; there is deliberately NO reset
/// API (spec L1552), mirroring `policy_lock::ADMISSIONS_CLOSED`.
static ADMISSIONS_CLOSED: AtomicBool = AtomicBool::new(false);

/// Private metering evidence read back by the signed fixture / diagnostic
/// reader on the stopped guest. `no_mangle` matches `policy_lock`'s evidence.
#[unsafe(no_mangle)]
static mut V0301_SIGNED_MULTI_LOCK_INTERVAL: Evidence = Evidence::EMPTY;

/// Storage this opt-in interval meter adds to the protected control pool. The
/// coordinator charges it alongside `policy_lock::PROTECTED_BYTES`,
/// `chain_locks::CHAIN_PROTECTED_BYTES` and `group_publish::GROUP_PROTECTED_BYTES`
/// in `native::PROTECTED_BYTES`; zero in a default build.
/// First metered refusal before work ran. The stopped reader binds these
/// five words to the same raw before/after sample in the normal lock ring.
#[used]
#[unsafe(no_mangle)]
static mut V0301_SIGNED_MULTI_LOCK_REFUSAL: [u64; 5] = [0; 5];

pub(super) const INTERVAL_PROTECTED_BYTES: usize =
    size_of::<Evidence>() + size_of::<AtomicBool>() + size_of::<[u64; 5]>();

/// Whether a metering fault has closed new interval admission (fail-closed).
pub(super) fn admission_closed() -> bool {
    ADMISSIONS_CLOSED.load(Ordering::Acquire)
}

/// Read this CPU's EL1 DAIF interrupt masks.
fn daif() -> u64 {
    let value;
    // SAFETY: reads only this CPU's DAIF system register; no memory access.
    unsafe { asm!("mrs {}, daif", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Sequence surrounding memory transfers as well as the physical counter.
/// The default asm memory clobber keeps the compiler on the same boundary.
#[inline(always)]
pub(super) fn ordered_ticks() -> u64 {
    let tick;
    // SAFETY: Reads the EL1 physical counter on the current CPU.
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) tick, options(nostack, preserves_flags));
    }
    tick
}

/// Record one attempt's evidence and latch the sticky fault + one recovery
/// report on the FIRST failure. Returns whether the attempt failed.
fn record_sample(sample: Sample, stop: Option<AcquisitionStop>) -> bool {
    // SAFETY: CPU0 foreground exclusive custody (`run_interval` asserted
    // `cpu::slot() == 0`). No IRQ handler, secondary CPU or EL0 path writes this
    // private evidence; the diagnostic reader inspects the stopped guest.
    let clock_failed = stop.is_some_and(|stop| stop.reason == Error::Clock);
    let failed = unsafe { &mut *addr_of_mut!(V0301_SIGNED_MULTI_LOCK_INTERVAL) }
        .record(sample, clock_failed);
    if failed && !ADMISSIONS_CLOSED.swap(true, Ordering::AcqRel) {
        if let Some(stop) = stop {
            let reason = match stop.reason {
                Error::Busy => 1,
                Error::Exhausted => 2,
                Error::Clock => 3,
                _ => 4,
            };
            // SAFETY: CPU0 is the sole writer. All five stores occur after
            // DAIF restoration, the final counter read and the sticky fence.
            unsafe {
                addr_of_mut!(V0301_SIGNED_MULTI_LOCK_REFUSAL).write([
                    reason,
                    stop.held as u64,
                    stop.tick,
                    sample.before,
                    sample.after,
                ]);
            }
        }
        report_recovery(
            "V0301_SIGNED_MULTI_LOCK_CLOSED",
            sample.lock_count,
            sample.after.saturating_sub(sample.before),
            sample.frequency,
        );
    }
    failed
}

/// Outcome of the per-attempt body: did `work` run (and with what result), or
/// did acquisition fail before `work` was ever consumed?
enum Outcome {
    Ran(Result<u64, Error>),
    NotRun(AcquisitionStop),
}

fn close_clock() {
    if !ADMISSIONS_CLOSED.swap(true, Ordering::AcqRel) {
        report_recovery("V0301_SIGNED_MULTI_LOCK_CLOCK", 0, 0, 0);
    }
}

/// Whether the retry loop should stop (`Final`) or attempt another independent
/// IRQ-off interval (`Retry`, contention only, `work` still unconsumed).
enum Attempt {
    Final(Result<u64, Error>),
    Retry,
}

/// Run the caller's bounded critical section inside ONE continuous IRQ-off
/// interval holding the whole deduplicated ordered chain of ≤8 real locks.
///
/// Returns `work`'s value on success. Acquisition contention (`Busy`) retries up
/// to 4 independent intervals then yields `Busy`; a metering overrun or invalid
/// clock latches a sticky fault and closes new admission (fail-closed) without
/// force-releasing any lock. A completed `work` keeps its status even if the
/// meter faulted (only the NEXT interval is fenced). See the module doc for the
/// full mask→acquire→work→release→restore protocol and SAFETY contract.
///
/// # Caller contract
/// Must run on CPU0 foreground with a chain resolved by the protected registry. `work` runs exactly once, with all locks held and IRQ
/// masked; it must be bounded (≤45μs), non-blocking, and perform no allocation,
/// IPC, waiting or device operation.
pub fn run_interval(
    locks: &BoundChain,
    work: impl FnOnce() -> Result<u64, Error>,
) -> Result<u64, Error> {
    // CPU0 exclusive custody is the foundation of every SAFETY claim below.
    assert_eq!(cpu::slot(), 0);
    if admission_closed() {
        return Err(Error::Denied);
    }
    let frequency = timer::frequency();
    let limit = acquisition_tick_limit(frequency).inspect_err(|_| close_clock())?;
    let gates = Gates::from_chain(locks)?;

    // `work` is FnOnce: it is consumed only on a successful acquisition. The
    // Option lets the retry loop re-attempt acquisition without touching `work`
    // until the chain is actually held (at most once across all attempts).
    let mut work = Some(work);
    let mut attempt_loop = AttemptLoop::new();
    loop {
        if admission_closed() {
            return Err(Error::Denied);
        }
        match attempt_once(&gates, frequency, limit, &mut work) {
            Attempt::Final(result) => return result,
            Attempt::Retry => {
                // ≤4 independent failed attempt intervals, then yield Busy
                // (spec L1550). The outer absolute deadline / real yield belongs
                // to the caller; this only counts and refuses further attempts.
                if attempt_loop.record_failure().is_err() {
                    return Err(Error::Busy);
                }
            }
        }
    }
}

/// One continuous IRQ-off interval attempt. Masks DAIF once (only if IRQ is not
/// already masked), acquires the ordered chain, runs `work` on success, releases
/// in reverse, restores DAIF once, then meters the whole interval.
///
/// `#[inline(never)]` keeps the interval body a distinct unit so the volatile
/// mask/restore asm and the bracketing counter reads are never merged or
/// reordered across attempts (mirrors `policy_lock::transfer_bounded`).
#[inline(never)]
fn attempt_once<W: FnOnce() -> Result<u64, Error>>(
    gates: &Gates<'_>,
    frequency: u64,
    limit: u64,
    work: &mut Option<W>,
) -> Attempt {
    let outer_daif = daif();
    let (sample, outcome) = if outer_daif & IRQ_MASK == 0 {
        measure::<true, _>(gates, outer_daif, frequency, limit, work)
    } else {
        measure::<false, _>(gates, outer_daif, frequency, limit, work)
    };
    let stop = match outcome {
        Outcome::NotRun(stop) => Some(stop),
        Outcome::Ran(_) => None,
    };
    let failed = record_sample(sample, stop);
    match outcome {
        // A completed critical section keeps its status even when the meter
        // latched a fault; `admission_closed` fences the NEXT interval only
        // (same convention as policy_lock::transfer / group_publish::commit).
        Outcome::Ran(result) => Attempt::Final(result),
        Outcome::NotRun(stop) => {
            let e = stop.reason;
            // Only pure contention retries, and only while no fault latched.
            // Invalid (unregistered key), Exhausted (budget), Clock and any
            // other error are terminal; a latched fault closes admission.
            if e == Error::Busy && !failed {
                Attempt::Retry
            } else {
                Attempt::Final(Err(e))
            }
        }
    }
}

/// Select the masking mode before the first counter read. The refusal path
/// has already restored DAIF and sampled `after` before inspecting its status.
fn measure<const UPDATE_MASK: bool, W: FnOnce() -> Result<u64, Error>>(
    gates: &Gates<'_>,
    outer_daif: u64,
    frequency: u64,
    limit: u64,
    work: &mut Option<W>,
) -> (Sample, Outcome) {
    // SAFETY: run_interval verified CPU0. attempt_once selected this mode
    // from the same incoming DAIF. The held path below releases every gate.
    let (before, acquisition) = unsafe { gates.acquire::<UPDATE_MASK>(outer_daif, limit) };
    let (work_start, work_end, outcome, after) = match acquisition {
        Acquisition::Refused { stop, after } => (before, before, Outcome::NotRun(stop), after),
        Acquisition::Held { last_tick } => {
            let ws = ordered_ticks();
            let (start, end, outcome) = if ws < last_tick || ws - before > limit {
                let reason = if ws < last_tick {
                    Error::Clock
                } else {
                    Error::Exhausted
                };
                let stop = AcquisitionStop {
                    reason,
                    held: gates.len(),
                    tick: ws,
                };
                (before, before, Outcome::NotRun(stop))
            } else {
                let (result, end) = measured_work(work);
                (ws, end, Outcome::Ran(result))
            };
            // SAFETY: acquire returned Held. Work and the late budget check
            // leave that ownership intact. Release also restores the same DAIF.
            let after = unsafe { gates.release::<UPDATE_MASK>(outer_daif) };
            (start, end, outcome, after)
        }
    };
    let sample = Sample {
        outer_daif,
        acquired: u64::from(matches!(outcome, Outcome::Ran(_))),
        lock_count: gates.len() as u64,
        frequency,
        before,
        work_start,
        work_end,
        after,
    };
    (sample, outcome)
}

/// Both masking modes execute the same native work and end timestamp.
#[inline(never)]
fn measured_work<W: FnOnce() -> Result<u64, Error>>(
    work: &mut Option<W>,
) -> (Result<u64, Error>, u64) {
    let result = work.take().expect("one lock-chain acquisition")();
    (result, ordered_ticks())
}
