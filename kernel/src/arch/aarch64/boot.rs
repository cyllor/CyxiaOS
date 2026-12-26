#[cfg(all(
    feature = "selftest",
    feature = "legacy-desktop",
    not(feature = "smp-selftest")
))]
use super::exceptions::{FAULT_COUNT, fault_probe};
use super::*;

#[cfg(feature = "v020-el1-kaslr")]
#[path = "boot/kaslr.rs"]
mod kaslr;

#[cfg(all(feature = "v020-el1-kaslr", feature = "v020-production-diagnostic"))]
compile_error!("the EL1 relocation profile requires the resident startup path");

// The V0.20 aarch64 boot is either an SMP/production profile (the default
// v020-production implies smp-selftest) or the explicitly retired legacy-desktop
// reference path. A build with neither has no boot mechanism.
#[cfg(all(not(feature = "smp-selftest"), not(feature = "legacy-desktop")))]
compile_error!(
    "V0.20 aarch64 boot requires the default v020-production profile, an explicit smp-selftest fixture, or the retired legacy-desktop feature"
);

#[cfg(not(any(
    feature = "fusion-resident",
    feature = "fusion-session",
    feature = "fusion-cosmic"
)))]
fn read_boot_info() -> BootInfo {
    let ptr = (HIGH + cyxia_platform_virt::RAM_BASE) as *const u8;
    let header = unsafe { core::slice::from_raw_parts(ptr, 40) };
    let len = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
    if !(40..=0x200000).contains(&len) {
        halt()
    }
    let info = cyxia_platform_virt::fdt::parse_fdt_with_timer_frequency(
        unsafe { core::slice::from_raw_parts(ptr, len) },
        cyxia_arch_aarch64::timer::frequency(),
    )
    .unwrap();
    let u = info.uart.unwrap();
    assert_eq!(u.base.0, 0x09000000);
    assert_eq!(info.ram_count, 1);
    assert_eq!(info.ram[0].start.0, 0x40000000);
    assert_eq!(info.ram[0].len, cyxia_platform_virt::RAM_MIB * 1024 * 1024);
    info
}

#[unsafe(no_mangle)]
extern "C" fn boot_entry() -> ! {
    #[cfg(feature = "v0199-control-bringup")]
    let budget = smp::BudgetMeter::begin_boot();
    #[cfg(any(
        feature = "fusion-resident",
        feature = "fusion-session",
        feature = "fusion-cosmic"
    ))]
    let info = fusion::boot();
    #[cfg(not(any(
        feature = "fusion-resident",
        feature = "fusion-session",
        feature = "fusion-cosmic"
    )))]
    let info = read_boot_info();
    #[cfg(not(any(
        feature = "fusion-resident",
        feature = "fusion-session",
        feature = "fusion-cosmic"
    )))]
    {
        let u = info.uart.unwrap();
        UART.store(u.base.0 + HIGH, Ordering::Relaxed);
        // The only configuration write. Subsequent log/console handles attach without
        // resetting incoming bytes. All console operations run on CPU0 foreground.
        let _ = unsafe {
            cyxia_driver_pl011::Pl011::new(UartResource {
                base: PhysAddr(u.base.0 + HIGH),
                len: u.len,
            })
        }
        .unwrap();
        log(b"BOOT_ENTRY v1 EL1 CPU0 BOOTSTRAP\n");
        log(b"PLATFORM_OK DTB RAM UART GIC TIMER BOOTSTRAP\n");
    }
    #[cfg(feature = "v020-el1-kaslr")]
    log(match kaslr::relocate(&info) {
        kaslr::Failure::Entropy => b"V020_KASLR state=SECURE_DEGRADED reason=boot_entropy\n",
        kaslr::Failure::Relocations => b"V020_KASLR state=SECURE_DEGRADED reason=relocations\n",
        kaslr::Failure::Mapping => b"V020_KASLR state=SECURE_DEGRADED reason=placement\n",
    });
    boot_loaded(
        info,
        #[cfg(feature = "v0199-control-bringup")]
        budget,
    );
}

#[cfg(feature = "v020-el1-kaslr")]
#[unsafe(no_mangle)]
extern "C" fn boot_relocated() -> ! {
    kaslr::seal_placement();
    log(b"V020_KASLR state=RELOCATED\n");
    boot_loaded(read_boot_info());
}

fn boot_loaded(
    info: BootInfo,
    #[cfg(feature = "v0199-control-bringup")] budget: smp::BudgetMeter,
) -> ! {
    let sp: u64;
    let vbar: u64;
    unsafe {
        core::arch::asm!("mov {}, sp",out(reg)sp);
        core::arch::asm!("mrs {}, vbar_el1",out(reg)vbar)
    }
    let executable_low = if cfg!(feature = "v020-el1-kaslr") {
        cyxia_platform_virt::KASLR_BASE
    } else {
        HIGH
    };
    assert!(sp >= HIGH && boot_loaded as *const () as u64 >= executable_low);
    assert_eq!(vbar, core::ptr::addr_of!(exception_vectors) as u64);
    log(b"HIGH_VA_OK BOOTSTRAP\n");
    clock::init(&info);
    // Default V0.20 enters the resident startup path. The ABI3, network and
    // scratch-media evidence build selects the diagnostic entry explicitly.
    #[cfg(all(feature = "smp-selftest", feature = "v020-production"))]
    smp::production::run(&info);
    #[cfg(all(feature = "smp-selftest", not(feature = "v020-production")))]
    smp::run(
        &info,
        #[cfg(feature = "v0199-control-bringup")]
        budget,
    );
    #[cfg(all(feature = "legacy-desktop", not(feature = "smp-selftest")))]
    #[cfg(not(feature = "fusion-session"))]
    primary_services(info);
    #[cfg(feature = "fusion-session")]
    interrupts::start(&info)
}
#[cfg(all(feature = "legacy-desktop", not(feature = "smp-selftest")))]
fn primary_services(info: BootInfo) -> ! {
    #[cfg(feature = "selftest")]
    {
        fault_probe(cyxia_platform_virt::ENTRY, false);
        log(b"IDENTITY_UNMAPPED BOOTSTRAP\n");
        fault_probe(core::ptr::addr_of!(__stack_guard) as u64, false);
        fault_probe((boot_entry as *const () as u64) & !7, true);
        assert_eq!(FAULT_COUNT.load(Ordering::Relaxed), 3);
        log(b"WX_SELFTEST_OK GUARD_OK BOOTSTRAP\n");
        if selftest::pages(&info, HIGH, core::ptr::addr_of!(__kernel_end) as u64 - HIGH) {
            log(b"PAGE_SELFTEST_OK BOOTSTRAP\n")
        } else {
            panic!("pages")
        }
    }
    #[cfg(not(feature = "selftest"))]
    let info = {
        let mut info = info;
        match user_heap::init(&mut info) {
            Ok(()) => {
                #[cfg(feature = "v0303-browser-x11-selftest")]
                log(b"USER_HEAP_RESERVED 24MiB BOOTSTRAP\n");
                #[cfg(all(
                    feature = "v0303-desktop-chrome-selftest",
                    not(feature = "fusion-chromium-internet")
                ))]
                log(b"USER_HEAP_RESERVED 192MiB BOOTSTRAP\n");
                #[cfg(feature = "fusion-chromium-internet")]
                log(b"USER_HEAP_RESERVED 160MiB BOOTSTRAP\n");
                #[cfg(all(
                    feature = "v0303-browser-wayland-selftest",
                    not(feature = "v0303-desktop-chrome-selftest")
                ))]
                log(b"USER_HEAP_RESERVED 144MiB BOOTSTRAP\n");
                #[cfg(not(any(
                    feature = "large-memory",
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                )))]
                log(b"USER_HEAP_RESERVED 64MiB BOOTSTRAP\n");
                #[cfg(all(
                    feature = "large-memory",
                    not(feature = "v0303-desktop-chrome-selftest")
                ))]
                log(b"USER_HEAP_RESERVED 128MiB BOOTSTRAP\n");
            }
            Err(_) => log(b"USER_HEAP_UNAVAILABLE BOOTSTRAP\n"),
        }
        #[cfg(feature = "ported")]
        match exec_memory::init(&mut info) {
            #[cfg(feature = "fusion-chromium-internet")]
            Ok(()) => log(b"EXEC_MEMORY_RESERVED 192MiB BOOTSTRAP\n"),
            #[cfg(all(
                feature = "v0303-desktop-chrome-selftest",
                not(feature = "fusion-chromium-internet")
            ))]
            Ok(()) => log(b"EXEC_MEMORY_RESERVED 256MiB BOOTSTRAP\n"),
            #[cfg(all(
                feature = "v0303-browser-wayland-selftest",
                not(feature = "v0303-desktop-chrome-selftest")
            ))]
            Ok(()) => log(b"EXEC_MEMORY_RESERVED 64MiB BOOTSTRAP\n"),
            #[cfg(feature = "v0303-browser-x11-selftest")]
            Ok(()) => log(b"EXEC_MEMORY_RESERVED 12MiB BOOTSTRAP\n"),
            #[cfg(not(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            )))]
            Ok(()) => log(b"EXEC_MEMORY_RESERVED 128MiB BOOTSTRAP\n"),
            Err(_) => log(b"EXEC_MEMORY_UNAVAILABLE BOOTSTRAP\n"),
        }
        #[cfg(feature = "ported")]
        match shared_memory::init(&mut info) {
            Ok(()) => match cyxia_posix::shared_memory::BACKING_PAGES {
                16_384 => log(b"SHARED_MEMORY_RESERVED 64MiB BOOTSTRAP\n"),
                8192 => log(b"SHARED_MEMORY_RESERVED 32MiB BOOTSTRAP\n"),
                4096 => log(b"SHARED_MEMORY_RESERVED 16MiB BOOTSTRAP\n"),
                _ => log(b"SHARED_MEMORY_RESERVED BOOTSTRAP\n"),
            },
            Err(_) => log(b"SHARED_MEMORY_UNAVAILABLE BOOTSTRAP\n"),
        }
        info
    };
    #[cfg(feature = "graphics")]
    graphics::init(&info);
    #[cfg(all(feature = "ported", not(feature = "selftest")))]
    entropy::init(&info);
    #[cfg(not(feature = "selftest"))]
    storage::init(&info);
    interrupts::start(&info);
}
