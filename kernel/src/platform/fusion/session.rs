//! Single, immutable development client. No catalog, dynamic executables,
//! storage authority, DMA mappings or EL0 device mappings. CPU0 owns all
//! tables and never retires or reuses a client frame during this boot.
use crate::machine::kernel_address::ram_pa;
use crate::{HIGH, halt, hex, log};
use core::sync::atomic::Ordering;
use cyxia_arch_aarch64::{mmu, timer, user};
use cyxia_contracts::PhysAddr;
const IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/session.bin"));
#[repr(C, align(4096))]
struct Image([u8; 131072]);
static PROGRAM: Image = {
    let mut bytes = [0; 131072];
    let mut i = 0;
    while i < IMAGE.len() {
        bytes[i] = IMAGE[i];
        i += 1;
    }
    Image(bytes)
};
#[repr(C, align(4096))]
struct Space {
    root: [u64; 512],
    mid: [u64; 512],
    pages: [u64; 2048],
    stack: [u8; 65536],
    pixels: [u32; 1024 * 768],
}
static mut SPACE: Space = Space {
    root: [0; 512],
    mid: [0; 512],
    pages: [0; 2048],
    stack: [0; 65536],
    pixels: [0; 1024 * 768],
};
impl Space {
    fn map(&mut self, va: usize, pa: u64, size: usize, write: bool, exec: bool) {
        assert!(size % 4096 == 0 && va % 4096 == 0);
        for offset in (0..size).step_by(4096) {
            let p = &mut self.pages[(va + offset) / 4096];
            assert_eq!(*p, 0);
            *p = mmu::encode_user_leaf(PhysAddr(pa + offset as u64), write, exec).unwrap();
        }
    }
    fn init(&mut self) -> u64 {
        self.root[0] = ram_pa(self.mid.as_ptr() as u64, 4096).unwrap() | 3;
        for i in 0..4 {
            self.mid[i] = ram_pa(self.pages[i * 512..].as_ptr() as u64, 4096).unwrap() | 3;
        }
        let code = ram_pa(PROGRAM.0.as_ptr() as u64, 131072).unwrap();
        self.map(0x10000, code, 65536, false, true);
        self.map(0x20000, code + 65536, 65536, false, false);
        self.map(
            0x600000,
            cyxia_platform_virt::RAM_BASE + 65536,
            0x1f0000,
            false,
            false,
        );
        self.map(
            0x70000,
            ram_pa(self.stack.as_ptr() as u64, 65536).unwrap(),
            65536,
            true,
            false,
        );
        self.map(
            0x200000,
            ram_pa(self.pixels.as_ptr() as u64, 3145728).unwrap(),
            3145728,
            true,
            false,
        );
        ram_pa(self.root.as_ptr() as u64, 4096).unwrap()
    }
}
fn irqs() -> u64 {
    crate::interrupts::TEST_PROGRESS
        .irqs
        .load(Ordering::Acquire)
}
// Values received in x0 are plain rectangles, never pointers.
fn present(rect: u64) {
    let x = (rect & 65535) as usize;
    let y = (rect >> 16 & 65535) as usize;
    let width = (rect >> 32 & 65535) as usize;
    let height = (rect >> 48) as usize;
    if width == 0 || height == 0 || x + width > 1024 || y + height > 768 {
        return;
    }
    // SAFETY: the sole EL0 producer is suspended. Only the validated
    // rectangle is copied to the kernel-owned, NX framebuffer mapping.
    unsafe {
        let src = core::ptr::addr_of!(SPACE.pixels).cast::<u32>();
        let dest = (HIGH + 0x10000000) as *mut u32;
        for row in y..y + height {
            let start = row * 1024 + x;
            for i in start..start + width {
                dest.add(i).write_volatile(src.add(i).read());
            }
        }
    }
}

pub(crate) fn run() -> ! {
    log(b"Fusion development image / single client");
    let disk = super::nvme::read_boot().unwrap_or_else(|e| {
        log(b"NVMe unavailable");
        hex(e as u64);
        0
    });
    let mut host = super::usb::Host::start()
        .map_err(|e| {
            log(b"USB unavailable");
            hex(e as u64)
        })
        .ok();
    // SAFETY: CPU0 once, no active user during initialization. DMA pages
    // never overlap this statically pinned storage.
    let root = unsafe { (*core::ptr::addr_of_mut!(SPACE)).init() };
    let mut ctx = user::Context::empty();
    ctx.pc = 0x10000;
    ctx.sp = 0x80000;
    let mut calls = 0u64;
    let start = timer::ticks();
    let mut burst = 0;
    loop {
        // SAFETY: registered CPU0 owns the one immutable translation and
        // complete context. The private timer remains enabled during EL0.
        unsafe { user::enter(&mut ctx, root) };
        if ctx.kind == 9 && burst < 100 {
            burst += 1;
            continue;
        }
        if ctx.kind != 8 || ctx.status & 15 != 0 || ctx.esr >> 26 != 0x15 || ctx.esr & 65535 != 0x71
        {
            if let Some(h) = host.as_mut() {
                h.stop();
            }
            super::screen::init();
            log(b"Client stopped");
            hex(ctx.esr);
            hex(ctx.pc);
            hex(ctx.far);
            halt();
        }
        burst = 0;
        calls += 1;
        present(ctx.regs[0]);
        timer::idle();
        let mut input = 0;
        if let Some(h) = host.as_mut() {
            input = h.poll() as u64
                | (h.x as u64) << 16
                | (h.y as u64) << 32
                | (h.down as u64) << 48
                | (h.devices as u64) << 49;
        }
        ctx.regs[0] = input;
        ctx.regs[1] = irqs();
        ctx.regs[2] = calls;
        ctx.regs[3] = disk;
        ctx.regs[4] = (timer::ticks() - start) / timer::frequency();
    }
}
