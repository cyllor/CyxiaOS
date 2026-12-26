//! Logical slot identity installed by trusted bootstrap, not truncated MPIDR.
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

// Written by the stackless exception failure path and read before dispatch
// and EL0 entry or return. A closed latch is not a remote CPU stop ACK.
#[used]
#[unsafe(no_mangle)]
static EXCEPTION_ADMISSION_CLOSED: AtomicU64 = AtomicU64::new(0);

pub const MAX_CPUS: usize = cyxia_contracts::CPU_CAPACITY;
pub fn exception_admission_closed() -> bool {
    EXCEPTION_ADMISSION_CLOSED.load(Ordering::Acquire) != 0
}

pub fn registered_slot() -> Option<usize> {
    let value: u64;
    unsafe {
        asm!("mrs {}, tpidr_el1", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    (value < MAX_CPUS as u64).then_some(value as usize)
}
pub fn slot() -> usize {
    registered_slot().expect("unregistered CPU slot")
}
pub fn affinity() -> u64 {
    let value: u64;
    unsafe {
        asm!("mrs {}, mpidr_el1", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value & 0x0000_00ff_00ff_ffff
}

/// Execution-state and translation features observed on this CPU at EL1.
pub fn execution_features() -> (u64, u64) {
    let (pfr0, mmfr0);
    // SAFETY: These are read-only EL1 identification registers. Neither
    // instruction changes translation, trap controls or the saved context.
    unsafe {
        asm!(
            "mrs {}, id_aa64pfr0_el1",
            "mrs {}, id_aa64mmfr0_el1",
            out(reg) pfr0,
            out(reg) mmfr0,
            options(nomem, nostack, preserves_flags),
        );
    }
    (pfr0, mmfr0)
}
/// # Safety
/// Own the selected EL1 timer; call while IRQs are masked. The caller must drain
/// any banked interrupt before treating this as a complete IRQ handoff.
pub unsafe fn disable_timer() {
    unsafe {
        #[cfg(feature = "virtual-timer")]
        asm!(
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
        #[cfg(not(feature = "virtual-timer"))]
        asm!(
            "msr cntp_ctl_el0, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
    }
}
/// # Safety
/// Conduit must be verified from the DTB. Firmware owns x0-x3; the returned
/// signed value is the PSCI status. Not a success until the CPU handshake arrives.
pub unsafe fn start(
    conduit: cyxia_contracts::PsciConduit,
    affinity: u64,
    entry: u64,
    context: u64,
) -> i64 {
    let mut result = 0xc400_0003u64; // PSCI 0.2 CPU_ON, 64-bit ABI.
    unsafe {
        match conduit {
            cyxia_contracts::PsciConduit::Hvc => asm!("hvc #0", inout("x0") result,
                inout("x1") affinity => _, inout("x2") entry => _, inout("x3") context => _, options(nostack)),
            cyxia_contracts::PsciConduit::Smc => asm!("smc #0", inout("x0") result,
                inout("x1") affinity => _, inout("x2") entry => _, inout("x3") context => _, options(nostack)),
        }
    }
    result as i64
}
