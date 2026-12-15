//! Bounded leases for the two per-CPU copy/table window descriptors.
//!
//! Rust runs only under the normal root. A closed assembly round trip visits
//! a bridge and one maintenance root to compare/store a single descriptor.
//! This is a hardware lease boundary, never frame or table ownership authority.

use cyxia_arch_aarch64::mmu;
use cyxia_contracts::{PagePermissions, PhysAddr};
use cyxia_kernel_core::security::{Error, memory::PAGE_SIZE};
use cyxia_platform_virt::{RAM_BASE, USER_RAM_END};

use super::{
    window_maintenance_arch as arch,
    window_path::{self, CheckedGeometry, CheckedSlots, Path},
};

const DAIF_MASK: u64 = 0x3c0;
const NON_GLOBAL: u64 = 1 << 11;
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const TCR_PROFILE: u64 = 0x0000_0002_b559_3519;
const TCR_EPD0: u64 = 1 << 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Context {
    pub(super) ttbr0: u64,
    pub(super) ttbr1: u64,
    pub(super) daif: u64,
    pub(super) tcr: u64,
}

impl Context {
    fn validate(self, path: Path, empty: u64) -> Result<(), Error> {
        if empty == 0
            || !empty.is_multiple_of(PAGE_SIZE)
            || empty >= 1 << 48
            || self.ttbr0 != empty
            || self.ttbr1 != path.root()
            || self.daif & DAIF_MASK != DAIF_MASK
            || self.tcr & !TCR_EPD0 != TCR_PROFILE
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

fn validate_descriptor(index: usize, descriptor: u64) -> Result<(), Error> {
    if index != window_path::COPY_SLOT && index != window_path::TABLE_SLOT {
        return Err(Error::Invalid);
    }
    let physical = descriptor & ADDRESS_MASK;
    if !(RAM_BASE..USER_RAM_END).contains(&physical) {
        return Err(Error::Unauthorized);
    }
    let encode = |write| {
        let permissions = PagePermissions::new(write, false).map_err(|_| Error::Invalid)?;
        mmu::encode_leaf(PhysAddr(physical), permissions, mmu::MemoryAttr::Normal)
            .map(|leaf| leaf | NON_GLOBAL)
            .map_err(|_| Error::Invalid)
    };
    if descriptor != encode(true)?
        && (index == window_path::TABLE_SLOT || descriptor != encode(false)?)
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

// Keep the returned tuple in the caller's frame. Moving it out of a
// separate frame would copy all seven page addresses before publication.
#[inline(always)]
fn current() -> Result<(usize, CheckedGeometry, Context, CheckedSlots), Error> {
    let cpu = arch::registered_slot().ok_or(Error::Unauthorized)?;
    let path = window_path::for_cpu(cpu).ok_or(Error::Unauthorized)?;
    let context = arch::context();
    context.validate(path, arch::empty_root())?;
    let path = path.checked_geometry()?;
    // SAFETY: exact normal context and CPU registration precede these reads.
    let slots = unsafe { path.checked_slots() }?;
    Ok((cpu, path, context, slots))
}

/// The caller masks DAIF before observing whether both local windows are closed.
pub(super) fn closed() -> bool {
    let Ok((_, _, _, slots)) = current() else {
        return false;
    };
    // SAFETY: consume the just-checked path before any transition.
    unsafe { slots.matches(window_path::COPY_SLOT, 0) }
}

fn require_context(cpu: usize, context: Context) {
    if arch::registered_slot() != Some(cpu) || arch::context() != context {
        arch::fatal();
    }
}

fn require_slots(slots: CheckedSlots, index: usize, expected: u64) {
    // SAFETY: both callers just validated the pinned path under masked
    // DAIF. Neither crosses an exchange or callback before this read.
    if !unsafe { slots.matches(index, expected) } {
        arch::fatal();
    }
}

// All three checks use the same code, with fresh register, alias, page
// and slot reads on every call. Only the expected path and context are shared.
#[inline(never)]
fn require_state(
    cpu: usize,
    path: &CheckedGeometry,
    context: &Context,
    index: usize,
    expected: u64,
) {
    require_context(cpu, *context);
    // SAFETY: normal context was restored and the callback cannot alter the
    // boot-owned paths. A mismatch is terminal and does not manufacture ACKs.
    let Ok(slots) = (unsafe { path.checked_slots() }) else {
        arch::fatal();
    };
    require_slots(slots, index, expected);
}

/// Borrow one copy or table slot while its backing authority remains held.
///
/// # Safety
/// The caller owns and pins the descriptor's actual target according to the
/// copy or table contract, and retains that authority until this returns.
/// DAIF stays fully masked. The callback cannot block, enter EL0, change CPU,
/// alter translation registers/control pages, or reenter either window. It
/// executes only with the normal root restored and maintenance access revoked.
/// All returning callback values, including an Err value, close this lease.
/// A panic, fault or observed state mismatch is terminal, never rollback.
pub(super) unsafe fn with_slot<R>(
    index: usize,
    descriptor: u64,
    operation: impl FnOnce() -> R,
) -> Result<R, Error> {
    validate_descriptor(index, descriptor)?;
    let (cpu, geometry, context, slots) = current()?;
    let path = geometry.path();
    // current() just validated all seven pages with DAIF masked. There
    // has been no exchange or callback since that scan. Recheck both slot
    // words and the owner here, then rescan after every transition.
    require_context(cpu, context);
    require_slots(slots, index, 0);
    let entry_va = window_path::MAINTENANCE_VA + index as u64 * 8;
    // SAFETY: every root/link/alias and the exact two-slot offset were checked.
    // The backend returns only after bridge invalidation and normal restore.
    let previous = unsafe {
        arch::exchange(
            path.root(),
            path.bridge(),
            path.maintenance(),
            entry_va,
            0,
            descriptor,
        )
    };
    if previous != 0 {
        arch::fatal();
    }
    require_state(cpu, &geometry, &context, index, descriptor);
    let result = operation();
    // No recoverable branch or `?` is permitted after publication. In
    // particular, callback Err values are retained until after this revoke.
    require_state(cpu, &geometry, &context, index, descriptor);
    let previous = unsafe {
        arch::exchange(
            path.root(),
            path.bridge(),
            path.maintenance(),
            entry_va,
            descriptor,
            0,
        )
    };
    if previous != descriptor {
        arch::fatal();
    }
    require_state(cpu, &geometry, &context, index, 0);
    Ok(result)
}
