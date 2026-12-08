//! Temporary writes to an already-owned, pinned native page-table frame.
//!
//! This is a hardware access boundary, not a FrameMeta or mapping authority.
//! The native table owner proves the exact handle, root, role and lifetime
//! before calling it. The window borrows a separate descriptor in the existing
//! per-CPU TTBR1 path; it does not borrow user-copy authorization semantics.

use core::{arch::asm, marker::PhantomData, ptr};
use cyxia_arch_aarch64::{cpu, mmu};
use cyxia_contracts::{PagePermissions, PhysAddr};
use cyxia_kernel_core::security::{Error, memory::PAGE_SIZE};
use cyxia_platform_virt::{KERNEL_POOL_END, RAM_BASE, USER_RAM_END};

use super::{kernel_address::PageAliases, window_path};

// Slot zero belongs to the user-copy window. Both entry points check the
// other slot while DAIF is masked, so neither can nest inside the other.
pub(super) const TABLE_SLOT: usize = window_path::TABLE_SLOT;
const COPY_WINDOW_VA: u64 = super::HIGH + 0x8000_0000;
const WINDOW_VA: u64 = COPY_WINDOW_VA + TABLE_SLOT as u64 * PAGE_SIZE;
const LOCAL_TLBI: u64 = (WINDOW_VA >> 12) & ((1 << 44) - 1);
const PAGE_MASK: u64 = PAGE_SIZE - 1;
const ENTRIES: usize = PAGE_SIZE as usize / core::mem::size_of::<u64>();
const NON_GLOBAL: u64 = 1 << 11;
const DAIF_MASK: u64 = 0x3c0;
const TCR_A1: u64 = 1 << 22;
const FATAL_TABLE_WINDOW: u64 = 0x5732_1658;
const _: () = {
    assert!(PAGE_SIZE == 4096 && ENTRIES == 512);
    assert!(TABLE_SLOT != 0 && TABLE_SLOT < ENTRIES);
    assert!(KERNEL_POOL_END.is_multiple_of(PAGE_SIZE));
    assert!(USER_RAM_END.is_multiple_of(PAGE_SIZE));
    assert!(WINDOW_VA - super::HIGH >= USER_RAM_END);
    assert!((WINDOW_VA >> 30) & 511 == 258);
    assert!((WINDOW_VA >> 21) & 511 == 0);
};

unsafe extern "C" {
    static empty_l1: u8;
}

/// Exact direct-map and temporary-window leaves for this bounded operation.
fn descriptors(physical: u64, index: usize) -> Result<(u64, u64), Error> {
    if !physical.is_multiple_of(PAGE_SIZE) || index >= ENTRIES {
        return Err(Error::Invalid);
    }
    if !(KERNEL_POOL_END..USER_RAM_END).contains(&physical) {
        return Err(Error::Unauthorized);
    }
    let encode = |write| {
        let rights = PagePermissions::new(write, false).map_err(|_| Error::Invalid)?;
        mmu::encode_leaf(PhysAddr(physical), rights, mmu::MemoryAttr::Normal)
            .map_err(|_| Error::Invalid)
    };
    Ok((encode(false)?, encode(true)? | NON_GLOBAL))
}

/// Static tables have a distinct authority and never enter the ordinary
/// allocator's Handle/Pin path. This range check alone grants no ownership.
fn static_descriptors(physical: u64, index: usize) -> Result<(u64, u64), Error> {
    if !physical.is_multiple_of(PAGE_SIZE) || index >= ENTRIES {
        return Err(Error::Invalid);
    }
    if !(RAM_BASE..KERNEL_POOL_END).contains(&physical) {
        return Err(Error::Unauthorized);
    }
    let encode = |write| {
        let rights = PagePermissions::new(write, false).map_err(|_| Error::Invalid)?;
        mmu::encode_leaf(PhysAddr(physical), rights, mmu::MemoryAttr::Normal)
            .map_err(|_| Error::Invalid)
    };
    Ok((encode(false)?, encode(true)? | NON_GLOBAL))
}

fn validate_context(
    empty_root: u64,
    expected_root: u64,
    ttbr0: u64,
    ttbr1: u64,
    daif: u64,
    tcr: u64,
) -> Result<(), Error> {
    if empty_root == 0
        || expected_root == 0
        || (empty_root | expected_root) & PAGE_MASK != 0
        || empty_root >= 1 << 48
        || expected_root >= 1 << 48
        || ttbr0 != empty_root
        || ttbr1 != expected_root
        || daif & DAIF_MASK != DAIF_MASK
        || tcr & TCR_A1 == 0
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn validate_alias(expected: u64, observed: Option<u64>) -> Result<(), Error> {
    if observed != Some(expected) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Observe the executing CPU's actual descriptors before an EL0 entry.
/// This never resets a nonempty slot or supplies a retirement proof.
pub(crate) fn closed() -> bool {
    let _mask = MaskDaif::all();
    let Some(slot) = cpu::registered_slot() else {
        return false;
    };
    let Some(path) = window_path::for_cpu(slot) else {
        return false;
    };
    let (Ok(copy_entry), Ok(table_entry)) =
        (path.entry(window_path::COPY_SLOT), path.entry(TABLE_SLOT))
    else {
        return false;
    };
    let (root0, root1, daif, tcr): (u64, u64, u64, u64);
    // SAFETY: these are read-only observations of the current CPU.
    unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, ttbr1_el1", "mrs {}, daif", "mrs {}, tcr_el1",
             out(reg) root0, out(reg) root1, out(reg) daif, out(reg) tcr,
             options(nomem, nostack, preserves_flags));
    }
    if validate_context(
        ptr::addr_of!(empty_l1) as u64,
        path.root(),
        root0,
        root1,
        daif,
        tcr,
    )
    .is_err()
    {
        return false;
    }
    // SAFETY: the checked hardware context selected this CPU's boot-pinned
    // path with DAIF masked. Its parent links and aliases are immutable here.
    if unsafe { path.validate() }.is_err() {
        return false;
    }
    // SAFETY: path validation checked both parent links and the L3 RAM alias.
    unsafe { copy_entry.read_volatile() == 0 && table_entry.read_volatile() == 0 }
}

struct MaskDaif(u64);

impl MaskDaif {
    fn all() -> Self {
        let saved: u64;
        // SAFETY: only this CPU's interrupt mask is read and changed.
        unsafe {
            asm!("mrs {}, daif", out(reg) saved, options(nostack, preserves_flags));
            if saved & DAIF_MASK != DAIF_MASK {
                asm!("msr daifset, #15", options(nostack, preserves_flags));
            }
        }
        Self(saved)
    }
}

impl Drop for MaskDaif {
    fn drop(&mut self) {
        if self.0 & DAIF_MASK != DAIF_MASK {
            // SAFETY: every returning path has already closed the window.
            unsafe {
                asm!("msr daif, {}", in(reg) self.0, options(nostack, preserves_flags));
            }
        }
    }
}

/// One descriptor borrowed only while its table's write window is open.
/// No raw pointer, reference to the descriptor, or copyable token is exposed.
pub(crate) struct Entry<'a> {
    pointer: *mut u64,
    _window: PhantomData<&'a mut u64>,
}

impl Entry<'_> {
    pub(crate) fn read(&self) -> u64 {
        // SAFETY: construction is private to the open, pinned window below.
        unsafe { self.pointer.read_volatile() }
    }

    /// The native owner validates descriptor semantics and any BBM protocol.
    /// A mismatch performs no store; this method never supplies a TLB ACK.
    pub(crate) fn compare_replace(&mut self, expected: u64, next: u64) -> Result<(), Error> {
        if self.read() != expected {
            return Err(Error::Conflict);
        }
        // SAFETY: the exclusive table owner holds the exact frame and slot.
        unsafe { self.pointer.write_volatile(next) };
        Ok(())
    }
}

/// Edit one descriptor without exposing a persistent writable table alias.
///
/// # Safety
/// The caller uses the canonical ledger to validate and Pin an allocated
/// ordinary-pool table handle for its exact owner, root and table role, and
/// retains that Pin until this call returns. It excludes every concurrent
/// table or alias writer and controls the stopped root's publication and
/// retirement. All replacement descriptors and BBM/walk/TLB obligations
/// remain the caller's responsibility. The callback must not reenter a copy
/// or table window, enter EL0, block, or transfer control to an untrusted
/// callback. It may return an error: all returning paths revoke this window
/// before the caller can drop the Pin. Panic/fatal is fail-stop, not rollback.
pub(crate) unsafe fn with_entry<R>(
    physical: u64,
    index: usize,
    operation: impl for<'a> FnOnce(&mut Entry<'a>) -> Result<R, Error>,
) -> Result<R, Error> {
    let (readonly, writable) = descriptors(physical, index)?;
    // SAFETY: the caller retains the canonical ordinary-frame Pin and all
    // ownership, publication and callback obligations stated above.
    unsafe { with_descriptors(physical, index, readonly, writable, operation) }
}

/// Edit one permanently pinned, statically registered table descriptor.
///
/// # Safety
/// The caller holds a strict canonical `StaticPage` proof for this exact
/// permanent, non-DMA Arena page and verifies the known `Backing` table role,
/// owner, root and live epoch. It validates all supported aliases as RO/NX,
/// excludes every concurrent table/alias writer, and controls the stopped
/// root's publication and retirement. A physical address, Arena range check,
/// or generic static/DMA proof alone is insufficient. This entry point grants
/// no ordinary Handle, Pin, allocation, transfer or reclamation authority.
/// Replacement descriptors and BBM/walk/TLB obligations remain the caller's.
/// The callback must not reenter either window, enter EL0, block, or invoke
/// untrusted code. Every returning path, including callback failure, revokes
/// the temporary alias before the caller releases its static authority.
pub(crate) unsafe fn with_static_entry<R>(
    physical: u64,
    index: usize,
    operation: impl for<'a> FnOnce(&mut Entry<'a>) -> Result<R, Error>,
) -> Result<R, Error> {
    let (readonly, writable) = static_descriptors(physical, index)?;
    // SAFETY: the caller retains the distinct strict static-table authority
    // and all ownership, publication and callback obligations stated above.
    unsafe { with_descriptors(physical, index, readonly, writable, operation) }
}

/// The two authority paths share only the bounded hardware lease.
///
/// # Safety
/// Descriptors and index came from the corresponding checked helper. The
/// caller fulfills either with_entry's ordinary Pin contract or the strict
/// static-table contract of with_static_entry for this physical page.
unsafe fn with_descriptors<R>(
    physical: u64,
    index: usize,
    readonly: u64,
    writable: u64,
    operation: impl for<'a> FnOnce(&mut Entry<'a>) -> Result<R, Error>,
) -> Result<R, Error> {
    let _mask = MaskDaif::all();
    let slot = cpu::registered_slot().ok_or(Error::Unauthorized)?;
    let path = window_path::for_cpu(slot).ok_or(Error::Unauthorized)?;
    let copy_entry = path.entry(window_path::COPY_SLOT)?;
    let table_entry = path.entry(TABLE_SLOT)?;
    let (root0, root1, daif, tcr): (u64, u64, u64, u64);
    // SAFETY: these observations refer only to the executing CPU.
    unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, ttbr1_el1", "mrs {}, daif", "mrs {}, tcr_el1",
             out(reg) root0, out(reg) root1, out(reg) daif, out(reg) tcr,
             options(nomem, nostack, preserves_flags));
    }
    validate_context(
        ptr::addr_of!(empty_l1) as u64,
        path.root(),
        root0,
        root1,
        daif,
        tcr,
    )?;
    // SAFETY: the checked CPU context has the exact boot TTBR1 path, an empty
    // TTBR0 and fully masked DAIF; boot aliases and parents cannot race here.
    unsafe { path.validate() }?;
    // SAFETY: path validation checked both parents and the exact L3 alias.
    // Never tear down somebody else's already-open lease. A conflict stops
    // with its pin/descriptor obligations retained and cannot return to EL0.
    unsafe {
        if copy_entry.read_volatile() != 0 || table_entry.read_volatile() != 0 {
            crate::smp::fatal(FATAL_TABLE_WINDOW);
        }
    }
    // Ordinary frames have only the direct alias. Static Backing pages can
    // also have a relocated-image alias: PageAliases requires both to match.
    validate_alias(readonly, unsafe { PageAliases::for_page(physical).read() })?;
    // SAFETY: the caller retains the canonical ordinary Pin or strict static
    // table authority, every supported alias is exactly RO/NX, both temporary
    // slots were empty, and DAIF remains fully masked.
    unsafe {
        table_entry.write_volatile(writable);
        asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
    let result = {
        let mut entry = Entry {
            pointer: ptr::without_provenance_mut((WINDOW_VA + index as u64 * 8) as usize),
            _window: PhantomData,
        };
        operation(&mut entry)
    };
    // No returning branch or `?` is permitted between publication and this
    // revoke. Callback failure closes the same window before it is reported.
    unsafe { revoke(table_entry) };
    result
}

#[inline(never)]
unsafe fn revoke(entry: *mut u64) {
    // SAFETY: the local owner holds the window with DAIF masked. VAE1 names
    // this non-global high VA and kernel ASID 0. This closes the write alias;
    // it does not invalidate the separate user mapping changed by the caller.
    unsafe {
        entry.write_volatile(0);
        asm!("dsb ishst", "tlbi vae1, {}", "dsb ish", "isb", in(reg) LOCAL_TLBI,
             options(nostack, preserves_flags));
    }
}
