//! Arm generic timer plus the prototype's per-vCPU execution clock.
//! The local HVF desktop pairs CNTVCT with CNTV and its own PPI. All other
//! builds use the physical timer by default.
//!
//! `ticks()` is the shared monotonic time source used for deadlines, leases and
//! timer programming. `cpu_ticks()` is intentionally separate: the locked QEMU
//! platform exposes translated guest execution time through PMCCNTR_EL0 and the
//! unified runtime uses it only to debit actual execution. Mixing the clocks
//! would charge time spent descheduled, translating code, servicing the QEMU
//! event loop, or running another vCPU to the current task.
pub use crate::accounting::wall_ns_from_ticks;
use core::arch::asm;

/// Select the diagnostic domain with the same cfg as the counter read.
pub const USES_VIRTUAL_COUNTER: bool = cfg!(feature = "virtual-timer");

/// Frequency of the generic timer used for monotonic time.
pub fn frequency() -> u64 {
    let value;
    unsafe {
        asm!(
            "mrs {value}, cntfrq_el0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Shared monotonic timer ticks. This is not a per-vCPU CPU clock.
#[inline(always)]
pub fn ticks() -> u64 {
    let value;
    unsafe {
        #[cfg(feature = "virtual-timer")]
        asm!(
            "isb",
            "mrs {value}, cntvct_el0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
        #[cfg(not(feature = "virtual-timer"))]
        asm!(
            "isb",
            "mrs {value}, cntpct_el0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// The locked prototype platform exposes PMCCNTR as a 1 GHz per-vCPU counter.
pub const fn cpu_frequency() -> u64 {
    1_000_000_000
}

/// Read the current CPU's execution counter.
#[inline(always)]
pub fn cpu_ticks() -> u64 {
    let value;
    unsafe {
        asm!(
            "isb",
            "mrs {value}, pmccntr_el0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Convert a per-vCPU PMU delta into nanoseconds without using the wall clock.
#[inline(always)]
pub fn cpu_ns(delta: u64) -> u64 {
    // The locked QEMU accounting counter already counts nanoseconds.
    // Exact identity conversion avoids wide arithmetic on every native
    // entry/exit, including debug builds. This is NOT an assumption that
    // physical A53 cycle counters run at 1GHz; other accounting backends
    // require independent calibration and validation.
    const _: () = assert!(cpu_frequency() == 1_000_000_000);
    delta
}

/// Return actual execution time since `start` on the same vCPU.
#[inline(always)]
pub fn cpu_elapsed_ns(start: u64) -> u64 {
    // A regressed per-vCPU counter is not zero execution time. A poisoned
    // accounting source cannot be used for another budget grant. Panic goes
    // to the native containment handler; the selected lease remains owned.
    let delta = crate::accounting::execution_delta(start, cpu_ticks())
        .expect("AArch64 execution counter regressed");
    cpu_ns(delta)
}

/// Enable the 64-bit execution counter for this CPU.
///
/// # Safety
/// The caller must run once during EL1 bring-up on the CPU being initialized.
/// The locked prototype QEMU must provide the CyxiaOS translated-TB execution
/// accounting patch and run each guest vCPU on its own MTTCG thread. Stock
/// QEMU's global virtual PMU clock, and whole host-thread CPU time that includes
/// TCG translation, are not valid CPU-accounting sources.
pub unsafe fn init_cpu_accounting() {
    const ALL_COUNTERS: u64 = u32::MAX as u64;
    const CYCLE_COUNTER: u64 = 1 << 31;

    let mut pmcr: u64;
    unsafe {
        asm!(
            "mrs {pmcr}, pmcr_el0",
            pmcr = out(reg) pmcr,
            options(nomem, nostack, preserves_flags),
        );
    }

    // E: enable counters, C: reset PMCCNTR, LC: use the 64-bit cycle counter.
    // D is cleared explicitly so a platform cannot silently divide by 64.
    pmcr = (pmcr | (1 << 0) | (1 << 2) | (1 << 6)) & !(1 << 3);
    unsafe {
        asm!(
            "msr pmuserenr_el0, xzr",
            "msr pmintenclr_el1, {all}",
            "msr pmcntenclr_el0, {all}",
            "msr pmovsclr_el0, {all}",
            "msr pmccfiltr_el0, xzr",
            "msr pmcr_el0, {pmcr}",
            "msr pmcntenset_el0, {cycle}",
            "isb",
            all = in(reg) ALL_COUNTERS,
            pmcr = in(reg) pmcr,
            cycle = in(reg) CYCLE_COUNTER,
            options(nostack, preserves_flags),
        );
    }
}

/// Read the comparator paired with ticks() and arm(). The timer owner
/// may tighten an active wakeup, but must not enable a masked interrupt.
#[inline(always)]
pub fn active_deadline() -> Option<u64> {
    let (control, deadline): (u64, u64);
    unsafe {
        #[cfg(feature = "virtual-timer")]
        asm!(
            "mrs {control}, cntv_ctl_el0",
            "mrs {deadline}, cntv_cval_el0",
            control = out(reg) control,
            deadline = out(reg) deadline,
            options(nostack, preserves_flags),
        );
        #[cfg(not(feature = "virtual-timer"))]
        asm!(
            "mrs {control}, cntp_ctl_el0",
            "mrs {deadline}, cntp_cval_el0",
            control = out(reg) control,
            deadline = out(reg) deadline,
            options(nostack, preserves_flags),
        );
    }
    // ENABLE = 1, IMASK = 0. ISTATUS is independent of those two bits.
    (control & 3 == 1).then_some(deadline)
}

/// # Safety
/// Caller owns the selected timer interrupt and has installed its handler.
#[inline(always)]
pub unsafe fn arm(deadline: u64) {
    unsafe {
        #[cfg(feature = "virtual-timer")]
        asm!(
            "msr cntv_cval_el0, {deadline}",
            "msr cntv_ctl_el0, {enabled}",
            "isb",
            deadline = in(reg) deadline,
            enabled = in(reg) 1u64,
            options(nostack, preserves_flags),
        );
        #[cfg(not(feature = "virtual-timer"))]
        asm!(
            "msr cntp_cval_el0, {deadline}",
            "mov x9, #1",
            "msr cntp_ctl_el0, x9",
            "isb",
            deadline = in(reg) deadline,
            out("x9") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Arm a relative interval without separately reading the counter.
///
/// # Safety
/// Caller owns the selected timer interrupt and has installed its handler.
#[inline(always)]
pub unsafe fn arm_after(interval: u64) {
    if interval > i32::MAX as u64 {
        // TVAL sign-extends its 32-bit input. Preserve long alarms via CVAL.
        unsafe { arm(ticks().saturating_add(interval)) };
        return;
    }
    unsafe {
        #[cfg(feature = "virtual-timer")]
        asm!(
            "msr cntv_tval_el0, {interval}", "msr cntv_ctl_el0, {enabled}", "isb",
            interval = in(reg) interval,
            enabled = in(reg) 1u64,
            options(nostack, preserves_flags),
        );
        #[cfg(not(feature = "virtual-timer"))]
        asm!(
            "msr cntp_tval_el0, {interval}", "msr cntp_ctl_el0, {enabled}", "isb",
            interval = in(reg) interval,
            enabled = in(reg) 1u64,
            options(nostack, preserves_flags),
        );
    }
}

/// # Safety
/// Exception vectors and device state must be ready for IRQ entry.
pub unsafe fn enable_irqs() {
    unsafe {
        asm!(
            "msr daifclr, #2",
            "isb",
            options(nomem, nostack, preserves_flags),
        );
    }
}

pub fn idle() {
    unsafe {
        asm!("wfi", options(nomem, nostack, preserves_flags));
    }
}
