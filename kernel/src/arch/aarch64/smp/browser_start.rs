//! Cold AArch64 startup. The Wayland profile admits five distinct roots.
//! This fixture has no network,
//! production catalog, user disk or authority to admit another executable.
use super::{BootInfo, PhysAddr, mmu, phys, report, timer, user};
#[cfg(feature = "v0303-browser-start-selftest")]
use super::{cpu, gic};
use crate::machine::HIGH;
use core::{arch::asm, ptr};
use cyxia_posix::{
    ImageAbi,
    executable::{Region, paged},
};

#[path = "browser_start/ipc.rs"]
mod ipc;
#[path = "browser_start/media.rs"]
mod media;
#[path = "browser_start/owner.rs"]
mod owner;

// Reserve the bootstrap pair's interleaved TIDs below 384, then one
// 64-ID bank per auxiliary actor. Thread creation enforces TASKS <= 63.
#[cfg(any(feature = "v0303-browser-x11-selftest", feature = "v0303-browser-wayland-selftest"))]
pub(crate) const RESERVED_TASK_IDS: core::ops::Range<u32> = {
    let mut end = 384;
    let mut i = 0;
    while i < owner::ACTORS.len() {
        let actor = owner::ACTORS[i];
        assert!(actor >= owner::PID && actor < 0x1000_0000 - 64);
        if actor + 64 > end {
            end = actor + 64;
        }
        i += 1;
    }
    owner::PID as u32..end as u32
};
#[path = "browser_start/process.rs"]
mod process;
#[cfg(feature = "fusion-chromium-internet")]
#[path = "browser_start/renderer_bank.rs"]
mod renderer_bank;
#[path = "browser_start/scratch.rs"]
mod scratch;
#[path = "browser_start/shm.rs"]
mod shm;
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
#[path = "browser_start/profile_store.rs"]
mod profile_store;
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
const PROFILE_BASE: u64 = shm::START - profile_store::BYTES as u64;
#[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
const PROFILE_BASE: u64 = shm::START;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "browser_start/v8_snapshot.rs"]
mod v8_snapshot;
#[cfg(feature = "v0303-browser-wayland-selftest")]
use v8_snapshot::Snapshot;
#[path = "browser_start/vm.rs"]
mod vm;

const PAGE: u64 = 4096;
const BASE: u64 = 336 << 30;
const LOADER: u64 = 337 << 30;
#[cfg(feature = "v0303-browser-start-selftest")]
const PRIVATE: u64 = cyxia_platform_virt::KERNEL_POOL_END;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
const PRIVATE: u64 = cyxia_platform_virt::KERNEL_POOL_END
    + crate::user_heap::RESERVED_BYTES
    + crate::exec_memory::RESERVED_BYTES
    + DISPLAY_BYTES;
#[cfg(feature = "v0303-browser-x11-selftest")]
const DISPLAY_BYTES: u64 = 0;
#[cfg(feature = "v0303-browser-wayland-selftest")]
const DISPLAY_BYTES: u64 = crate::shared_memory::RESERVED_BYTES;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
const _: () = assert!(PRIVATE < shm::START);
#[cfg(feature = "v0303-browser-x11-selftest")]
const _: () = assert!(PRIVATE == 0x4640_0000);
#[cfg(feature = "v0303-browser-wayland-selftest")]
const _: () = assert!(PRIVATE == crate::shared_memory::DISPLAY_END);
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
const MEDIA: u64 = if cfg!(feature = "v0303-desktop-chrome-selftest") { cyxia_platform_virt::RAM_BASE + 0x4200_0000 } else { 0x6200_0000 };
#[cfg(all(feature = "v0303-browser-wayland-selftest", not(feature = "v0303-browser-wayland-chrome-selftest")))]
const MEDIA: u64 = 0x5880_0000;
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
const MEDIA: u64 = 0x4b00_0000;
const ENTROPY: u64 = MEDIA - 65536;
const END: u64 = cyxia_platform_virt::USER_RAM_END;
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
const _: () = if cfg!(feature = "v0303-desktop-chrome-selftest") {
    assert!(END == cyxia_platform_virt::RAM_BASE + 0x8000_0000 && cyxia_platform_virt::KERNEL_POOL_END == cyxia_platform_virt::RAM_BASE + 0x1400_0000);
} else {
    assert!(END == 0xa000_0000 && cyxia_platform_virt::KERNEL_POOL_END == 0x4400_0000);
};
#[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
const _: () = assert!(END == 0x8000_0000 && cyxia_platform_virt::KERNEL_POOL_END == 0x4400_0000);
type Result<T> = core::result::Result<T, i64>;

fn stop(code: u64, a: u64, b: u64) -> ! {
    report("V5_STOP", code, a, b);
    crate::halt()
}

// Only CPU0 has a workload. Secondary CPUs remain parked from initial CPU_ON.
// These are private static TTBR1 Stage-1 leaves on this board.
fn direct(pa: u64) -> *mut u64 {
    #[cfg(feature = "fusion-chromium-internet")]
    if renderer_bank::RANGE.contains(&pa) {
        return renderer_bank::leaf(pa);
    }
    assert!(pa >= PRIVATE && pa < END && pa % PAGE == 0);
    crate::machine::kernel_address::direct_leaf(pa)
}
fn barrier() {
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        )
    }
}
fn seal_medium(info: &BootInfo) {
    let mut board = *info;
    let r = cyxia_platform_virt::reserve_user_pool(&mut board, END - PRIVATE)
        .expect("exclusive test RAM");
    assert_eq!(r.start.0, PRIVATE);
    unsafe {
        for p in (MEDIA..END).step_by(4096) {
            let d = direct(p);
            assert_eq!(d.read_volatile(), p | 0x0060000000000703);
            d.write_volatile(0);
        }
        barrier();
        for p in (MEDIA..END).step_by(4096) {
            direct(p).write_volatile(p | 0x0060000000000783);
        }
        barrier();
    }
}

#[cfg(feature = "fusion-chromium-internet")]
#[path = "browser_start/session.rs"]
mod session;
#[cfg(feature = "fusion-chromium-internet")]
static SESSION: session::Gate = session::Gate::new();

#[cfg(feature = "fusion-chromium-internet")]
pub(super) fn run(info: &BootInfo, pump: &mut impl FnMut(bool) -> bool) {
    session::run_bounded(|retry| run_once(info, pump, retry));
}

#[cfg(not(feature = "fusion-chromium-internet"))]
pub(super) use run_once as run;

pub(super) fn run_once(
    info: &BootInfo,
    #[cfg(feature = "v0303-browser-start-selftest")] irq: u32,
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    pump: &mut impl FnMut(bool) -> bool,
    #[cfg(feature = "fusion-chromium-internet")] retry: bool,
) -> bool {
    #[cfg(feature = "fusion-chromium-internet")]
    {
        // The first session owns the loader's 64 KiB record. Subsequent
        // sessions must draw a new record after the previous one was wiped.
        let Some(first) = SESSION.begin() else { return false };
        if first {
            renderer_bank::install();
            seal_medium(info);
        } else {
            // SAFETY: CPU0 owns the inactive browser arena until launch.
            let bytes = unsafe {
                core::slice::from_raw_parts_mut((HIGH + ENTROPY) as *mut u8, 65536)
            };
            if crate::entropy::fill(bytes).is_err() {
                crate::log(b"Chromium test finished. No fresh entropy. Cold boot required.");
                return false;
            }
        }
        report("V5_SESSION_START", u64::from(first), u64::from(retry), 0);
        if retry {
            report("V5_WL_RECOVERY", 2, 1, 0);
        }
    }
    #[cfg(not(feature = "fusion-chromium-internet"))]
    seal_medium(info);
    report("V5_BOOT", MEDIA, PRIVATE, END);
    let mut image = match media::Media::open() {
        Ok(s) => s,
        Err(e) => stop(1, e.unsigned_abs(), 0),
    };
    report(
        "V5_VERIFIED",
        media::FILES as u64,
        media::ELFS as u64,
        media::PAGES as u64,
    );
    let main = image
        .plan(0, BASE)
        .unwrap_or_else(|e| stop(2, e.unsigned_abs(), 0));
    let loader = image
        .plan(1, LOADER)
        .unwrap_or_else(|e| stop(2, e.unsigned_abs(), 1));
    if main.interpreter_path() != Some(image.name(1)) {
        stop(2, 8, 1)
    }
    report(
        "V5_ELF",
        main.entry(),
        loader.entry(),
        image.verified as u64,
    );
    #[cfg(feature = "v0303-browser-start-selftest")]
    gic().enable(irq).unwrap();
    let owner = unsafe { vm::Vm::acquire() };
    #[cfg(feature = "fusion-chromium-internet")]
    let mut display_oom = false;
    let result = process::launch(
        &mut image,
        owner,
        &main,
        &loader,
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        pump,
        #[cfg(feature = "fusion-chromium-internet")]
        &mut display_oom,
    );
    for vm in owner {
        vm.finish()
    }
    unsafe {
        ptr::write_bytes(
            (HIGH + PROFILE_BASE) as *mut u8,
            0,
            (MEDIA - PROFILE_BASE) as usize,
        )
    }
    match result {
        #[cfg(feature = "fusion-chromium-internet")]
        Ok(_) => {
            // SAFETY: launch returned after draining the actors. No EL0
            // context or borrow of a previous thread bank remains live.
            unsafe { process::release_threads() };
            SESSION.drained();
            if display_oom && !retry {
                // No actors or stream borrows remain. Give COSMIC turns to
                // process disconnect and drop the old client's mappings.
                for _ in 0..32 {
                    if pump(false) {
                        return false;
                    }
                }
                return true;
            }
            crate::log(b"Chromium test finished. Click Chromium or press F4 to reopen.");
            false
        }
        #[cfg(not(feature = "fusion-chromium-internet"))]
        Ok(code) => stop(0, code, image.verified as u64),
        Err(e) => stop(3, e.unsigned_abs(), image.verified as u64),
    }
}
