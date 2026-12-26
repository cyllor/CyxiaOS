//! VMware Fusion 13 ARM64. The installed EFI loader validates the fixed
//! ACPI/GOP layout and reserves the entire bank before ExitBootServices.
#[cfg(all(
    feature = "fusion-cosmic",
    any(
        feature = "fusion-session",
        feature = "fusion-resident",
        feature = "smp-selftest",
        feature = "selftest",
        all(
            feature = "v0303-cosmic-net-internet",
            not(feature = "fusion-chromium-internet")
        )
    )
))]
compile_error!("incompatible Fusion profile or missing explicit fusion-chromium-internet opt-in");
use cyxia_contracts::*;
use cyxia_platform_virt::{RAM_BASE, RAM_MIB};
#[cfg(all(
    feature = "fusion-session",
    any(
        feature = "smp-selftest",
        feature = "selftest",
        feature = "ported",
        feature = "v020-production"
    )
))]
compile_error!("Fusion development session requires an isolated --no-default-features build");
#[cfg(feature = "fusion-e1000e")]
pub(crate) mod ethernet;
#[cfg(feature = "fusion-e1000e")]
pub(crate) use screen::network_info;
mod gic;
#[cfg(feature = "fusion-session")]
pub(crate) mod session;
pub(crate) use gic::Gic;
mod screen;
pub(crate) use screen::{Console, log};

#[cfg(any(
    cyxia_startup_catalog,
    feature = "v020-production-diagnostic",
    feature = "v020-el1-kaslr",
    feature = "v0302-cdcf-device-irqs"
))]
compile_error!("Fusion requires the single-CPU resident or isolated session profile");
#[cfg(feature = "fusion-cosmic")]
const _: () = assert!(RAM_MIB == 2048 && RAM_BASE == 0x1_8000_0000);
#[cfg(not(feature = "fusion-cosmic"))]
const _: () = assert!(RAM_MIB == 256 && RAM_BASE == 0x9000_0000);

pub(crate) fn boot() -> BootInfo {
    let mut info = BootInfo::EMPTY;
    info.ram[0] = MemoryRegion {
        start: PhysAddr(RAM_BASE),
        len: RAM_MIB << 20,
        kind: RegionKind::Ram,
    };
    info.ram_count = 1;
    info.reserved[0] = MemoryRegion {
        start: PhysAddr(RAM_BASE),
        len: cyxia_platform_virt::KERNEL_POOL_END - RAM_BASE,
        kind: RegionKind::Reserved,
    };
    info.reserved_count = 1;
    info.cpu_count = 1;
    info.cpus[0] = CpuResource {
        affinity: cyxia_arch_aarch64::cpu::affinity(),
        psci: false,
    };
    info.gic = Some(GicResource {
        distributor: PhysAddr(0x2c01_0000),
        distributor_len: 65536,
        cpu: PhysAddr(0x2c10_0000),
        cpu_len: 131072,
    });
    info.timer_irq = Some(27);
    screen::init();
    log(b"BOOT_ENTRY v1 EL1 CPU0");
    log(b"PLATFORM_OK ACPI  GICv3  CNTV  GOP");
    info
}

#[cfg(any(feature = "fusion-session", feature = "fusion-cosmic"))]
mod io;
#[cfg(any(feature = "fusion-session", feature = "fusion-cosmic"))]
pub(crate) mod usb;

#[cfg(feature = "fusion-session")]
mod nvme;
