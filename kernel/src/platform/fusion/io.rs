//! Fusion 13 PCIe, little-endian coherent DMA. CPU0 is the sole submitting
//! thread. Pages are private to the controller for the entire VM lifetime,
//! including timeout/failure. No client can supply addresses or descriptors.
use crate::HIGH;
use core::arch::asm;
use cyxia_arch_aarch64::timer;

#[repr(C, align(4096))]
pub(super) struct Pages<const N: usize>(pub [[u8; 4096]; N]);
pub(super) fn pa(va: usize) -> u64 {
    crate::machine::kernel_address::ram_pa(va as u64, 4096).unwrap()
}
pub(super) fn barrier() {
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}
// SAFETY: all callers use driver-owned aligned offsets into the boot-mapped
// PCI configuration, BARs or the controller's pinned pages.
pub(super) fn read(p: usize) -> u32 {
    unsafe { (p as *const u32).read_volatile() }
}
pub(super) fn write(p: usize, x: u32) {
    unsafe { (p as *mut u32).write_volatile(x) }
}
pub(super) fn put64(p: usize, x: u64) {
    write(p, x as u32);
    write(p + 4, (x >> 32) as u32)
}
pub(super) fn timeout(ms: u64) -> u64 {
    timer::ticks().saturating_add(timer::frequency() / 1000 * ms)
}
pub(super) fn wait(p: usize, mask: u32, expected: u32) -> Result<(), u32> {
    let until = timeout(250);
    loop {
        if read(p) & mask == expected {
            return Ok(());
        }
        if timer::ticks() >= until {
            return Err(0x10000000 | (p as u32 & 0xffff));
        }
        core::hint::spin_loop()
    }
}
pub(super) fn pci(bus: usize, id: u32, class: u32, bar: u32) -> Result<usize, u32> {
    assert!((2..=3).contains(&bus) || (cfg!(feature = "fusion-e1000e") && bus == 4));
    let cfg = HIGH as usize + 0x10400000 + (bus - 2) * 0x100000;
    if read(cfg) != id
        || read(cfg + 8) >> 8 != class
        || read(cfg + 16) != (bar | if bus == 4 { 0 } else { 4 })
        || (bus != 4 && read(cfg + 20) != 0)
    {
        return Err(0x20000000 | bus as u32);
    }
    // Disable INTx, enable memory decoding and bus mastering. All completions polled.
    unsafe {
        let p = (cfg + 4) as *mut u16;
        p.write_volatile(p.read_volatile() | 0x406)
    }
    barrier();
    if read(cfg + 4) & 6 != 6 {
        disable_master(bus);
        return Err(0x20000010);
    }
    Ok(HIGH as usize + bar as usize)
}

pub(super) fn disable_master(bus: usize) {
    assert!((2..=3).contains(&bus) || (cfg!(feature = "fusion-e1000e") && bus == 4));
    let cmd = (HIGH as usize + 0x10400004 + (bus - 2) * 0x100000) as *mut u16;
    // SAFETY: only after matching the fixed BDF, ID and BAR. No DMA
    // page is ever released, even if stop or configuration readback fails.
    unsafe {
        cmd.write_volatile(cmd.read_volatile() & !4);
        barrier();
        let _ = cmd.read_volatile();
    }
}
