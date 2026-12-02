//! F12 §3.2 / §7.5.3.1 — opt-in SINGLE continuous IRQ-off interval for the
//! whole ordered short-lock chain (aarch64 production, CI-004 a1-prod).
//!
//! STRICTLY OPT-IN: compiled only with `v0301-sharded-tickets` AND
//! `cyxia_startup_catalog`. The default D01 single-action path is neither
//! modified, called nor shadowed here. The coordinator owns the cfg-gated
//! `mod multi_lock_interval;` declaration and the protected-pool charge
//! ([`INTERVAL_PROTECTED_BYTES`]); nothing here is reachable from a default
//! build.
//!
//! # The gap this closes (vs. the existing single-lock `policy_lock`)
//! `policy_lock::transfer_bounded` masks DAIF around ONE lock and ONE bounded
//! copy: each metered transfer is its OWN continuous IRQ-off interval holding a
//! single real lock. `group_publish`'s scaffold therefore ran the family / root
//! / shard / object gates as separate per-transfer intervals (or not at all),
//! which does NOT satisfy §7.5.3.1 / §3.2: the whole deduplicated ordered chain
//! of ≤8 real locks must be acquired, held for the effective work, and released
//! inside ONE continuous IRQ-off interval sharing ONE 50μs budget.
//!
//! This wrapper provides exactly that single interval. DAIF is masked ONCE and
//! restored ONCE, bracketing the ENTIRE acquisition + work + release:
//!
//! ```text
//! read outer DAIF
//! isb; mrs cntpct_el0 -> before            (read BEFORE the mask, per reference)
//! [if IRQ not already masked] msr daif, outer|I; isb
//!   acquire_ordered(locks, budget,         (a1-core: stable order, ≤8 locks)
//!       try_acquire = counter-bracketed chain_locks::try_lock,
//!       release     = chain_locks::release)   (failure: reverse-release prefix)
//!   [on success] mrs cntpct -> work_start; work(); mrs cntpct -> work_end
//!   [on success] reverse-release ALL held locks (counter-bracketed)
//!   charge work + release overhead to the shared IntervalBudget; check_total
//! [if we masked] msr daif, outer            (restore the exact incoming DAIF)
//! isb; mrs cntpct_el0 -> after
//! IrqOffTiming::from_ticks(before, work_start, work_end, after, freq)
//!   -> total ≤50μs / work ≤45μs / acquisition ≤5μs, else fail-closed
//! ```
//!
//! The per-lock `try_acquire` counter reads and the work/release brackets add
//! only `isb`/`mrs` — they NEVER touch DAIF. So the mask/restore pair is the
//! only DAIF write of the whole interval, exactly as the reference protocol
//! requires (single mask, single restore, one shared budget).
//!
//! # Metering and fail-closed (spec L1542/L1546/L1548/L1552)
//! The physical-counter [`IrqOffTiming`] over `before..after` is the BINDING
//! measured verdict: it brackets the entire mask→restore interval (including
//! the mask/restore instructions, barriers and every counter read), so it
//! cannot undercount. A conservative one-tick slack is added per bucket exactly
//! as `policy_lock::Sample::upper_bound` does. The a1-core [`IntervalBudget`]
//! is the in-interval accounting `acquire_ordered` requires: it charges each
//! measured `try_lock` cost (early-aborting the acquisition if the 5μs
//! acquisition bucket alone would overflow, BEFORE any work runs), then this
//! wrapper charges effective work and reverse-release overhead and calls
//! `check_total` before restoring IRQ. An overrun (or an invalid clock) latches
//! a STICKY fault, closes new admission ([`admission_closed`]) and emits one
//! recovery report. No lock is ever force-released: the held chain is always
//! released in reverse and DAIF always restored, even on overrun.
//!
//! A COMPLETED critical section keeps its original status even when metering
//! latched a fault — only the NEXT interval is fenced. This mirrors
//! `policy_lock::transfer` and `group_publish::commit`: once `work` ran and
//! returned `Ok`, the side effect is real, so reporting `Err` would mislead the
//! caller into refunding / re-publishing an already-committed group. Acquisition
//! failure (work never ran) is a clean `Err` and, for `Busy` contention only,
//! retries up to [`MAX_TRY_INTERVALS`] independent intervals before yielding
//! `Busy` (a1-core [`AttemptLoop`]).
//!
//! # Custody and safety
//! Every call runs on CPU0 foreground (`run_interval` asserts `cpu::slot() == 0`,
//! mirroring `with_control` / `chain_locks::with_chain`). No IRQ handler,
//! secondary CPU or EL0 path references the private evidence or the chain
//! registry. `work` is the caller's bounded critical section: it must perform no
//! allocation, IPC, waiting or device operation and must itself be ≤45μs; this
//! wrapper measures it and fail-closes on overrun but cannot bound an
//! uncooperative caller. `chain_locks::try_lock` is non-blocking, so it is safe
//! under IRQ-off and while holding other locks (§3.2).
//!
//! # Dependencies (fixed APIs, landed)
//! - `cyxia_kernel_core::v0301_candidate::multi_lock` (a1-core): ordering /
//!   shared-budget / attempt accounting, `#![forbid(unsafe_code)]`, host-tested.
//! - `super::chain_locks` (a1-prod registry): one real `AtomicBool` per
//!   registered `Key`; `try_lock`/`release`. The coordinator must mount BOTH
//!   `mod chain_locks;` and `mod multi_lock_interval;` and register the derived
//!   id-bearing keys (`chain_locks::register`) before acquisition; an
//!   unregistered key is `Invalid` (terminal, never retried).
//!
//! # G1 status
//! Candidate implementation evidence only. G1 is NOT frozen and no runtime PASS
//! is claimed: the reachable lock-set freeze and the measured single IRQ-off
//! full-chain proof remain G1 deliverables supplied by this production meter on
//! a real signed fixture. The design 5μs is NOT a measured guarantee (L1558).

// Belt-and-braces opt-in: even if the coordinator mounts this module without
// both gates, the whole file stays inert in a default build.
#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::super::super::signed_resident::report_recovery;
use super::chain_locks;
use core::{
    arch::asm,
    mem::size_of,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_arch_aarch64::{cpu, timer};
use cyxia_kernel_core::{
    control_plane::{Error, policy_lock_v0199::IrqOffTiming},
    v0301_candidate::{
        locks::LockSet,
        multi_lock::{AttemptLoop, IntervalBudget, acquire_ordered},
    },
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
pub(super) const INTERVAL_PROTECTED_BYTES: usize = size_of::<Evidence>() + size_of::<AtomicBool>();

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

/// Mask IRQ for the single continuous interval.
///
/// # Safety
/// The caller holds CPU0 exclusive custody (asserted in `run_interval`).
/// `inside` must be the incoming DAIF with at most the I bit added, so no other
/// mask bit changes. This writes only this CPU's interrupt masks.
unsafe fn mask_irq(inside: u64) {
    // SAFETY: writes only this CPU's DAIF; the trailing `isb` makes the mask
    // effective before any lock acquisition. `options(nostack, preserves_flags)`
    // WITHOUT `nomem` makes this a compiler memory barrier, so the surrounding
    // lock acquire/release memory operations cannot be reordered across the mask.
    unsafe { asm!("msr daif, {}", "isb", in(reg) inside, options(nostack, preserves_flags)) };
}

/// Restore the exact incoming DAIF, clearing only the I bit we added.
///
/// # Safety
/// The caller holds CPU0 exclusive custody. `restore` must be the DAIF value
/// captured before masking. This writes only this CPU's interrupt masks.
unsafe fn restore_daif(restore: u64) {
    // SAFETY: writes only this CPU's DAIF back to the incoming value. As with
    // `mask_irq`, omitting `nomem` keeps this a compiler memory barrier so the
    // preceding releases cannot be reordered past the restore. The following
    // counter read's `isb` orders the restore before the `after` sample.
    unsafe { asm!("msr daif, {}", in(reg) restore, options(nostack, preserves_flags)) };
}

/// Convert a physical-counter tick delta to nanoseconds, rounding UP
/// (`div_ceil`, the same conversion as `IrqOffTiming::from_ticks`) so a partial
/// tick is never under-charged. A zero frequency or an absurd delta saturates to
/// `u64::MAX`, which the budget refuses and the meter flags — fail-closed.
fn ticks_to_ns(ticks: u64, frequency: u64) -> u64 {
    if frequency == 0 {
        return u64::MAX;
    }
    let ns = (u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(frequency));
    u64::try_from(ns).unwrap_or(u64::MAX)
}

/// Record one attempt's evidence and latch the sticky fault + one recovery
/// report on the FIRST failure. Returns whether the attempt failed.
fn record_sample(sample: Sample) -> bool {
    // SAFETY: CPU0 foreground exclusive custody (`run_interval` asserted
    // `cpu::slot() == 0`). No IRQ handler, secondary CPU or EL0 path writes this
    // private evidence; the diagnostic reader inspects the stopped guest.
    let failed = unsafe { &mut *addr_of_mut!(V0301_SIGNED_MULTI_LOCK_INTERVAL) }.record(sample);
    if failed && !ADMISSIONS_CLOSED.swap(true, Ordering::AcqRel) {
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
    NotRun(Error),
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
/// Must run on CPU0 foreground (asserted). `locks` must be a preflighted
/// `LockSet` whose id-bearing keys are already registered via
/// `chain_locks::register`. `work` runs exactly once, with all locks held and IRQ
/// masked; it must be bounded (≤45μs), non-blocking, and perform no allocation,
/// IPC, waiting or device operation.
pub fn run_interval(
    locks: &LockSet,
    work: impl FnOnce() -> Result<u64, Error>,
) -> Result<u64, Error> {
    // CPU0 exclusive custody is the foundation of every SAFETY claim below.
    assert_eq!(cpu::slot(), 0);
    if admission_closed() {
        return Err(Error::Denied);
    }
    let frequency = timer::frequency();
    if frequency == 0 {
        // A broken physical-counter frequency cannot be metered: fail-closed
        // BEFORE any interval, so DAIF is never touched. Latch the sticky fault.
        if !ADMISSIONS_CLOSED.swap(true, Ordering::AcqRel) {
            report_recovery("V0301_SIGNED_MULTI_LOCK_CLOCK", 0, 0, 0);
        }
        return Err(Error::Clock);
    }

    // `work` is FnOnce: it is consumed only on a successful acquisition. The
    // Option lets the retry loop re-attempt acquisition without touching `work`
    // until the chain is actually held (at most once across all attempts).
    let mut work = Some(work);
    let mut attempt_loop = AttemptLoop::new();
    loop {
        if admission_closed() {
            return Err(Error::Denied);
        }
        match attempt_once(locks, frequency, &mut work) {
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
    locks: &LockSet,
    frequency: u64,
    work: &mut Option<W>,
) -> Attempt {
    let outer_daif = daif();
    let update_mask = outer_daif & IRQ_MASK == 0;

    // `before` is read BEFORE the mask write, exactly as the reference protocol
    // (isb; mrs cntpct; msr daif; isb), so the measured total includes the mask.
    let before = timer::ticks();
    if update_mask {
        // SAFETY: CPU0 exclusive custody; `outer_daif | IRQ_MASK` adds only the
        // I bit. This is the SINGLE mask of the whole acquire+work+release chain.
        unsafe { mask_irq(outer_daif | IRQ_MASK) };
    }

    // a1-core ordered acquisition over the ONE shared interval budget. Each
    // try_acquire is counter-bracketed so its measured cost is charged to the
    // acquisition bucket; on any failure acquire_ordered reverse-releases the
    // held prefix via the release callback (the failed lock was never held).
    let mut budget = IntervalBudget::new();
    let acquired = acquire_ordered(
        locks,
        &mut budget,
        |key| {
            let start = timer::ticks();
            chain_locks::try_lock(key)?;
            let end = timer::ticks();
            Ok(ticks_to_ns(end.saturating_sub(start), frequency))
        },
        |key| chain_locks::release(key),
    );
    let acquired_ok = acquired.is_ok();

    let (work_start, work_end, outcome) = match acquired {
        Ok(()) => {
            let ws = timer::ticks();
            // SAFETY contract: `work` is the caller's bounded critical section.
            // It is consumed EXACTLY ONCE here, with all ≤8 locks held and IRQ
            // masked. The invariant guarantees the Option is Some: acquisition
            // succeeds at most once (the loop returns Final immediately after).
            let f = work
                .take()
                .expect("work runs once on successful acquisition");
            let result = f();
            let we = timer::ticks();
            (ws, we, Outcome::Ran(result))
        }
        // Acquisition failed: work never ran. All elapsed time is acquisition
        // overhead, so collapse the work bracket onto `before` (busy convention).
        Err(e) => (before, before, Outcome::NotRun(e)),
    };

    // Reverse release of the held chain. On SUCCESS acquire_ordered left all
    // locks held, so release them here in reverse order (counter-bracketed to
    // charge the release overhead). On FAILURE acquire_ordered already released
    // the held prefix via the release callback — never double-release.
    let release_ns = if acquired_ok {
        let rs = timer::ticks();
        for &key in locks.keys().iter().rev() {
            chain_locks::release(key);
        }
        let re = timer::ticks();
        ticks_to_ns(re.saturating_sub(rs), frequency)
    } else {
        0
    };

    // Shared-interval accounting (a1-core contract): charge effective work and
    // reverse-release overhead, then gate the total BEFORE restoring IRQ. These
    // charges are the in-interval early gate; the BINDING measured verdict is the
    // physical-counter IrqOffTiming below, which brackets the entire mask→restore
    // interval (mask/restore instructions, barriers, every counter read) and is
    // strictly more conservative, so a refused charge here can never hide an
    // overrun there. Results are intentionally observed via the final meter.
    if acquired_ok {
        let _ = budget.charge_work(ticks_to_ns(work_end.saturating_sub(work_start), frequency));
        let _ = budget.charge_acquisition(release_ns);
        let _ = budget.check_total();
    }

    if update_mask {
        // SAFETY: restore the exact incoming DAIF captured before masking; only
        // the I bit we added is cleared. This is the SINGLE restore of the whole
        // interval. CPU0 exclusive custody; no other participant.
        unsafe { restore_daif(outer_daif) };
    }
    // `after` is read AFTER the restore (msr daif; isb; mrs cntpct), per reference.
    let after = timer::ticks();

    let sample = Sample {
        outer_daif,
        acquired: u64::from(acquired_ok),
        lock_count: locks.keys().len() as u64,
        frequency,
        before,
        work_start,
        work_end,
        after,
    };
    let failed = record_sample(sample);

    match outcome {
        // A completed critical section keeps its status even when the meter
        // latched a fault; `admission_closed` fences the NEXT interval only
        // (same convention as policy_lock::transfer / group_publish::commit).
        Outcome::Ran(result) => Attempt::Final(result),
        Outcome::NotRun(e) => {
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
