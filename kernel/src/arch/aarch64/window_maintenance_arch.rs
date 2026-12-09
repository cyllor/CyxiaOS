//! Register observation and the closed no-stack maintenance backend.

use super::window_maintenance::Context;
use core::{arch::asm, ptr};

core::arch::global_asm!(include_str!("window_maintenance.S"));

unsafe extern "C" {
    static empty_l1: u8;
    fn cyxia_window_maintenance_exchange(
        normal: u64,
        bridge: u64,
        maintenance: u64,
        entry_va: u64,
        expected: u64,
        next: u64,
    ) -> u64;
}

pub(super) fn registered_slot() -> Option<usize> {
    cyxia_arch_aarch64::cpu::registered_slot()
}

pub(super) fn empty_root() -> u64 {
    ptr::addr_of!(empty_l1) as u64
}

pub(super) fn context() -> Context {
    let (ttbr0, ttbr1, daif, tcr);
    // SAFETY: read-only observations of the current CPU's translation context.
    unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, ttbr1_el1", "mrs {}, daif", "mrs {}, tcr_el1",
            out(reg) ttbr0, out(reg) ttbr1, out(reg) daif, out(reg) tcr,
            options(nomem, nostack, preserves_flags));
    }
    Context {
        ttbr0,
        ttbr1,
        daif,
        tcr,
    }
}

/// # Safety
/// Only window_maintenance calls this after validating exact boot-owned roots,
/// aliases, kernel ASID/CnP zero, masked DAIF and the one permitted slot VA.
/// The old and new words are 0->valid or valid->0, never valid->different-valid.
pub(super) unsafe fn exchange(
    normal: u64,
    bridge: u64,
    maintenance: u64,
    entry_va: u64,
    expected: u64,
    next: u64,
) -> u64 {
    // SAFETY: the caller supplies the bounded validated hardware lease. The
    // assembly body has no stack access, callback, external branch or retry.
    unsafe {
        cyxia_window_maintenance_exchange(normal, bridge, maintenance, entry_va, expected, next)
    }
}

pub(super) fn fatal() -> ! {
    crate::smp::fatal(0x5732_1659)
}
