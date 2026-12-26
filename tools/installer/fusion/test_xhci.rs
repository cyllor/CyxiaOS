//! Compile the kernel's xHCI ring and HID code against ordinary host memory.
//! Controller initialization and real PCI accesses are deliberately unavailable.
#![allow(dead_code)]
extern crate self as cyxia_arch_aarch64;
#[path = "../../../kernel/src/platform/fusion/usb.rs"]
mod usb;

mod timer {
    pub fn ticks() -> u64 {
        unreachable!()
    }
}
mod io {
    #[repr(C, align(4096))]
    pub struct Pages<const N: usize>(pub [[u8; 4096]; N]);
    pub fn pa(p: usize) -> u64 {
        (p as u64) & 0xffff_ffff
    }
    pub fn barrier() {}
    pub fn read(p: usize) -> u32 {
        unsafe { (p as *const u32).read_volatile() }
    }
    pub fn write(p: usize, v: u32) {
        unsafe { (p as *mut u32).write_volatile(v) }
    }
    pub fn put64(p: usize, v: u64) {
        write(p, v as u32);
        write(p + 4, (v >> 32) as u32)
    }
    pub fn timeout(_: u64) -> u64 {
        unreachable!()
    }
    pub fn wait(_: usize, _: u32, _: u32) -> Result<(), u32> {
        unreachable!()
    }
    pub fn pci(_: usize, _: u32, _: u32, _: u32) -> Result<usize, u32> {
        unreachable!()
    }
    pub fn disable_master(_: usize) {
        unreachable!()
    }
}

// Share the stub register and DMA accessors with the E1000E ring test.
extern crate self as cyxia_net_transport;
mod device {
    pub const MTU: usize = 1514;
    #[derive(Debug, PartialEq)]
    pub enum Error {
        Frame,
        WouldBlock,
    }
    pub trait Port {
        fn tx_quiescent(&self) -> bool;
        fn send(&mut self, frame: &[u8]) -> Result<(), Error>;
        fn receive(&mut self, frame: &mut [u8; MTU]) -> Result<Option<usize>, Error>;
    }
}
#[path = "../../../kernel/src/platform/fusion/ethernet.rs"]
mod ethernet;
