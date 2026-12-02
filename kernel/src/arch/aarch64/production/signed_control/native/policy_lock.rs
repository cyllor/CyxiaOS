//! CPU0-only D01 publication and action-copy intervals.

use super::super::super::signed_resident::report_recovery;
use super::PublishedAction;
use core::{
    arch::asm,
    mem::size_of,
    ptr::{self, addr_of_mut},
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_arch_aarch64::timer;
use cyxia_kernel_core::control_plane::{Error, policy_lock_v0199::IrqOffTiming};

const IRQ_MASK: u64 = 1 << 7;
const RECORDS: usize = 32;
const TRANSFER_BYTES: usize = size_of::<Option<PublishedAction>>();
const _: () = assert!(TRANSFER_BYTES.is_multiple_of(8) && TRANSFER_BYTES <= super::LOCK_COPY_BYTES);

#[derive(Clone, Copy)]
#[repr(u64)]
enum Operation {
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

// The cold private startup checks belong to the prepaid bootstrap turn.
// Keep their actual counter readings separate from all live lock attempts.
#[unsafe(no_mangle)]
static mut V0301_SIGNED_POLICY_PATH_INIT: [u64; 10] = [0; 10];

#[unsafe(no_mangle)]
static mut V0301_SIGNED_POLICY_MASK_PATH_INIT: [u64; 10] = [0; 10];

pub(super) const PROTECTED_BYTES: usize =
    size_of::<Evidence>() + 2 * size_of::<[u64; 10]>() + 2 * size_of::<AtomicBool>();

pub(super) fn admission_closed() -> bool {
    ADMISSIONS_CLOSED.load(Ordering::Acquire)
}

pub(super) fn held() -> bool {
    POLICY_LOCK.load(Ordering::Acquire)
}

fn daif() -> u64 {
    let value;
    // SAFETY: this only reads this CPU's EL1 interrupt masks.
    unsafe { asm!("mrs {}, daif", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// The ordered group chain and single-lock transfers share this Policy gate.
#[cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]
pub(super) fn chain_gate() -> &'static AtomicBool {
    &POLICY_LOCK
}

/// Bring the bounded native path into use before the first live publication.
/// A private occupied lock must reject the copy and retain its ownership.
/// Exercise both linked mask variants, including their contention paths.
pub(super) fn prepare() -> Result<(), Error> {
    let masks = daif();
    let frequency = timer::frequency();
    let already_masked = check_private_path::<false>(masks, frequency)?;
    let explicit_mask = check_private_path::<true>(masks, frequency)?;
    // SAFETY: only the CPU0 signed bootstrap writes these before binding,
    // and the diagnostic reader inspects the stopped guest.
    unsafe {
        addr_of_mut!(V0301_SIGNED_POLICY_PATH_INIT).write(already_masked);
        addr_of_mut!(V0301_SIGNED_POLICY_MASK_PATH_INIT).write(explicit_mask);
    }
    Ok(())
}

fn check_private_path<const UPDATE_MASK: bool>(
    masks: u64,
    frequency: u64,
) -> Result<[u64; 10], Error> {
    const WORDS: usize = TRANSFER_BYTES / 8;
    let source: [u64; WORDS] = core::array::from_fn(|i| 0x5a5a_a5a5_0123_0000 + i as u64);
    let mut destination = [0u64; WORDS];
    let private = AtomicBool::new(false);
    let mut check = |occupied: bool| {
        private.store(occupied, Ordering::Relaxed);
        destination.fill(0);
        // SAFETY: the two arrays cover TRANSFER_BYTES, are disjoint, and
        // only this CPU can access this private initialization lock.
        let (took, ticks) = unsafe {
            transfer_bounded::<UPDATE_MASK>(
                &private,
                source.as_ptr().cast(),
                destination.as_mut_ptr().cast(),
                masks | IRQ_MASK,
                masks,
            )
        };
        let expected = if occupied { &[0u64; WORDS] } else { &source };
        if took == occupied
            || private.load(Ordering::Acquire) != occupied
            || &destination != expected
            || daif() != masks
        {
            return Err(Error::Denied);
        }
        if frequency == 0 || !ticks.is_sorted() {
            return Err(Error::Clock);
        }
        Ok(ticks)
    };
    let [a, b, c, d] = check(false)?;
    let [e, f, g, h] = check(true)?;
    Ok([frequency, masks, a, b, c, d, e, f, g, h])
}

pub(super) fn replace(
    root: &mut Option<PublishedAction>,
    action: PublishedAction,
) -> Result<(), Error> {
    transfer(Operation::Replace, &Some(action), root)
}

pub(super) fn copy(root: &Option<PublishedAction>) -> Result<Option<PublishedAction>, Error> {
    let mut owned = None;
    transfer(Operation::Copy, root, &mut owned)?;
    Ok(owned)
}

fn transfer(
    operation: Operation,
    source: &Option<PublishedAction>,
    destination: &mut Option<PublishedAction>,
) -> Result<(), Error> {
    let frequency = timer::frequency();
    let outer_daif = daif();
    // SAFETY: CPU0 foreground is the sole participant and masks IRQ for
    // this attempt. The typed references prove the exact size and custody.
    let (acquired, [before, work_start, work_end, after]) = unsafe {
        let source = ptr::from_ref(source).cast();
        let destination = ptr::from_mut(destination).cast();
        if outer_daif & IRQ_MASK != 0 {
            transfer_bounded::<false>(&POLICY_LOCK, source, destination, outer_daif, outer_daif)
        } else {
            transfer_bounded::<true>(
                &POLICY_LOCK,
                source,
                destination,
                outer_daif | IRQ_MASK,
                outer_daif,
            )
        }
    };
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
    if acquired { Ok(()) } else { Err(Error::Busy) }
}

/// Initialization, Replace and Copy use the same linked path for each IRQ state.
/// The physical counter brackets all required mask changes, the attempt, work and release.
/// All elapsed time on an unsuccessful attempt is acquisition overhead.
///
/// # Safety
/// The buffers cover TRANSFER_BYTES and are disjoint. The caller owns the
/// lock protocol on CPU0: either a private lock, or the live lock with IRQ
/// masked. `restore` is the incoming DAIF and `inside` can only add I.
#[inline(never)]
unsafe fn transfer_bounded<const UPDATE_MASK: bool>(
    lock: &AtomicBool,
    source: *const u8,
    destination: *mut u8,
    inside: u64,
    restore: u64,
) -> (bool, [u64; 4]) {
    let (before, start, end, after): (u64, u64, u64, u64);
    let busy: u32;
    // SAFETY: caller establishes exclusive custody or the masked protocol.
    // On contention no buffer or lock store is performed. An acquired copy
    // transfers the entire representation, including padding, like memcpy.
    unsafe {
        asm!(
            "isb",
            "mrs {before}, cntpct_el0",
            ".if {update_mask}",
            "msr daif, {inside}",
            "isb",
            ".endif",
            "ldarb {busy:w}, [{lock}]",
            "cbnz {busy:w}, 2f",
            "strb {one:w}, [{lock}]",
            "isb",
            "mrs {start}, cntpct_el0",
            ".rept {pairs}",
            "ldp {lo}, {hi}, [{src}], #16",
            "stp {lo}, {hi}, [{dst}], #16",
            ".endr",
            ".if {tail}",
            "ldr {lo}, [{src}]",
            "str {lo}, [{dst}]",
            ".endif",
            "isb",
            "mrs {end}, cntpct_el0",
            "stlrb wzr, [{lock}]",
            "b 3f",
            "2:",
            "mov {start}, {before}",
            "mov {end}, {before}",
            "3:",
            ".if {update_mask}",
            "msr daif, {restore}",
            ".endif",
            "isb",
            "mrs {after}, cntpct_el0",
            src = inout(reg) source => _,
            dst = inout(reg) destination => _,
            lock = in(reg) lock.as_ptr(),
            inside = in(reg) inside,
            restore = in(reg) restore,
            one = in(reg) 1_u32,
            update_mask = const UPDATE_MASK as u8,
            pairs = const TRANSFER_BYTES / 16,
            tail = const TRANSFER_BYTES % 16,
            busy = out(reg) busy,
            before = out(reg) before,
            start = out(reg) start,
            end = out(reg) end,
            after = out(reg) after,
            lo = out(reg) _,
            hi = out(reg) _,
            options(nostack),
        );
    }
    (busy == 0, [before, start, end, after])
}
