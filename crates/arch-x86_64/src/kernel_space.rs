//! Formal-kernel high mapping. Lower-half process tables never inherit boot RAM.
use crate::space::{Error, KERNEL_BASE, KernelMappings, RUNTIME_RAM_BYTES};
use core::sync::atomic::{AtomicBool, Ordering};
use cyxia_contracts::MemoryRegion;

#[path = "direct_map.rs"]
mod direct_map;
use direct_map::Coverage;

const P: u64 = 1;
const W: u64 = 2;
const NX: u64 = 1 << 63;
const MASK: u64 = 0x000f_ffff_ffff_f000;
const RAM_DIRECTORIES: usize = (RUNTIME_RAM_BYTES >> 30) as usize;
const RAM_LEAF_TABLES: usize = (RUNTIME_RAM_BYTES >> 21) as usize;
#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut ROOT: Table = Table([0; 512]);
static mut RAM_PDPT: Table = Table([0; 512]);
static mut RAM_PD: [Table; RAM_DIRECTORIES] = [const { Table([0; 512]) }; RAM_DIRECTORIES];
static mut RAM_PT: [Table; RAM_LEAF_TABLES] = [const { Table([0; 512]) }; RAM_LEAF_TABLES];
static mut MMIO_PD: Table = Table([0; 512]);
static mut LOW_PDPT: Table = Table([0; 512]);
static mut LOW_PD: Table = Table([0; 512]);
static mut LOW_PT: Table = Table([0; 512]);
// Written once by the BSP before the formal root is published to APs.
static mut COVERAGE: Option<Coverage> = None;
static COVERAGE_READY: AtomicBool = AtomicBool::new(false);
pub struct KernelLayout<'a> {
    pub text: (u64, u64),
    pub rodata: (u64, u64),
    pub guards: &'a [(u64, u64)],
    pub ram_bytes: u64,
    pub ram_regions: &'a [MemoryRegion],
}
fn physical(pointer: *const Table) -> u64 {
    (pointer as u64)
        .checked_sub(KERNEL_BASE)
        .expect("high table")
}
/// # Safety
/// BSP on temporary high+low identity root, IF clear; all supplied physical
/// ranges valid and exclusively reserved, no AP/user can access these tables.
pub unsafe fn install(layout: KernelLayout<'_>) -> Result<u64, Error> {
    if layout.ram_bytes == 0 || layout.ram_bytes > RUNTIME_RAM_BYTES || layout.ram_bytes % 4096 != 0
    {
        return Err(Error::Address);
    }
    for &(a, b) in core::iter::once(&layout.text)
        .chain(core::iter::once(&layout.rodata))
        .chain(layout.guards)
    {
        if a >= b || a % 4096 != 0 || b % 4096 != 0 || b > layout.ram_bytes {
            return Err(Error::Address);
        }
    }
    if COVERAGE_READY.load(Ordering::Acquire) {
        return Err(Error::Active);
    }
    let coverage = Coverage::from_boot_regions(layout.ram_regions, layout.guards, layout.ram_bytes)
        .ok_or(Error::Address)?;
    if !coverage.contains(layout.text.0, layout.text.1 - layout.text.0)
        || !coverage.contains(layout.rodata.0, layout.rodata.1 - layout.rodata.0)
        || !coverage.contains(crate::ap_boot::TRAMPOLINE_PHYSICAL, 8192)
    {
        return Err(Error::Address);
    }
    let root = core::ptr::addr_of_mut!(ROOT);
    let pdpt = core::ptr::addr_of_mut!(RAM_PDPT);
    let directories = core::ptr::addr_of_mut!(RAM_PD).cast::<Table>();
    let leaves = core::ptr::addr_of_mut!(RAM_PT).cast::<Table>();
    let mmio = core::ptr::addr_of_mut!(MMIO_PD);
    unsafe {
        (*root).0 = [0; 512];
        (*pdpt).0 = [0; 512];
        (*root).0[256] = physical(pdpt) | P | W;
        for index in 0..RAM_DIRECTORIES {
            (*directories.add(index)).0 = [0; 512];
            (*pdpt).0[index] = physical(directories.add(index)) | P | W;
        }
        (*pdpt).0[3] = physical(mmio) | P | W;
        for i in 0..RAM_LEAF_TABLES {
            (*directories.add(i / 512)).0[i % 512] = physical(leaves.add(i)) | P | W;
            for j in 0..512 {
                let address = (i * 512 + j) as u64 * 4096;
                let flags = if !coverage.contains(address, 4096) {
                    0
                } else if address == crate::ap_boot::TRAMPOLINE_PHYSICAL {
                    // The low AP startup mapping is RX after the boot copy.
                    // Its high direct alias must never remain writable.
                    address | P | NX
                } else if (layout.text.0..layout.text.1).contains(&address) {
                    address | P
                } else if (layout.rodata.0..layout.rodata.1).contains(&address) {
                    address | P | NX
                } else {
                    address | P | W | NX
                };
                (*leaves.add(i)).0[j] = flags;
            }
        }
        for i in 0..512 {
            (*mmio).0[i] = (0xc0000000 + i as u64 * (1 << 21)) | P | W | 0x98 | NX;
        }
        let low_pdpt = core::ptr::addr_of_mut!(LOW_PDPT);
        let low_pd = core::ptr::addr_of_mut!(LOW_PD);
        let low_pt = core::ptr::addr_of_mut!(LOW_PT);
        (*low_pdpt).0 = [0; 512];
        (*low_pd).0 = [0; 512];
        (*low_pt).0 = [0; 512];
        (*root).0[0] = physical(low_pdpt) | P | W;
        (*low_pdpt).0[0] = physical(low_pd) | P | W;
        (*low_pd).0[0] = physical(low_pt) | P | W;
        (*low_pt).0[7] = 0x7000 | P;
        (*low_pt).0[8] = 0x8000 | P | W | NX;
        let root_pa = physical(root);
        core::ptr::addr_of_mut!(COVERAGE).write(Some(coverage));
        core::arch::asm!("mov cr3,{}",in(reg)root_pa,options(nostack));
        COVERAGE_READY.store(true, Ordering::Release);
        Ok(root_pa)
    }
}
/// True only for an entire byte range in the installed ordinary RAM aliases.
/// The immutable snapshot does not grant frame ownership or device access.
pub fn contains_direct_range(physical: u64, length: u64) -> bool {
    if !COVERAGE_READY.load(Ordering::Acquire) {
        return false;
    }
    // The BSP wrote this once before release publication; it is never mutated.
    unsafe { (&*core::ptr::addr_of!(COVERAGE)).as_ref() }
        .is_some_and(|coverage| coverage.contains(physical, length))
}
pub fn mappings(ram_bytes: u64) -> Result<KernelMappings, Error> {
    let mut upper = [0; 256];
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(ROOT).cast::<u64>().add(256),
            upper.as_mut_ptr(),
            256,
        );
    }
    KernelMappings::new(upper, ram_bytes)
}
/// # Safety
/// Caller owns the frame and prevents all user/reference reuse until its real
/// cross-CPU invalidation completes. Only an existing normal RAM alias changes.
pub unsafe fn set_direct_permissions(physical: u64, writable: bool) -> Result<(), Error> {
    if physical == 0
        || physical == crate::ap_boot::TRAMPOLINE_PHYSICAL
        || physical >= RUNTIME_RAM_BYTES
        || physical % 4096 != 0
    {
        return Err(Error::Address);
    }
    let entry = unsafe {
        core::ptr::addr_of_mut!(RAM_PT)
            .cast::<u64>()
            .add((physical / 4096) as usize)
    };
    let old = unsafe { entry.read_volatile() };
    if old & P == 0 || old & MASK != physical {
        return Err(Error::Address);
    }
    unsafe {
        entry.write_volatile((old & !W) | NX | if writable { W } else { 0 });
    }
    Ok(())
}
