//! ARM boot/exception integration. Board devices and runtime profiles are registered separately.
use crate::clock;
#[cfg(feature = "graphics")]
use crate::graphics;
#[cfg(not(feature = "fusion-resident"))]
use crate::interrupts;
#[cfg(all(feature = "selftest", not(feature = "smp-selftest")))]
use crate::selftest;
#[cfg(feature = "smp-selftest")]
use crate::smp;
#[cfg(all(feature = "ported", not(feature = "selftest")))]
use crate::{entropy, exec_memory, shared_memory};
#[cfg(not(feature = "selftest"))]
use crate::{storage, user_heap};
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_contracts::*;

mod boot;
mod console;
#[cfg(any(cyxia_startup_catalog, feature = "v020-production-diagnostic"))]
pub(crate) mod copy_window;
mod exceptions;
#[cfg(any(
    feature = "fusion-resident",
    feature = "fusion-session",
    feature = "fusion-cosmic"
))]
#[path = "../../platform/fusion/mod.rs"]
pub(crate) mod fusion;
pub(crate) mod kernel_address;
pub(crate) mod panic_stop;
#[cfg(any(cyxia_business_package, feature = "v0303-asid-retire-selftest"))]
pub(crate) mod table_window;
#[cfg(any(
    cyxia_startup_catalog,
    cyxia_business_package,
    feature = "v020-production-diagnostic",
    feature = "v0303-window-selftest"
))]
mod window_maintenance;
#[cfg(any(
    cyxia_startup_catalog,
    cyxia_business_package,
    feature = "v020-production-diagnostic",
    feature = "v0303-window-selftest"
))]
mod window_maintenance_arch;
#[cfg(any(
    cyxia_startup_catalog,
    cyxia_business_package,
    feature = "v020-production-diagnostic",
    feature = "v0303-window-selftest"
))]
mod window_path;
#[cfg(feature = "v0303-window-selftest")]
pub(crate) mod window_selftest;
#[cfg(any(
    feature = "v020-production-signed-resident",
    all(
        feature = "v020-production",
        not(feature = "v020-production-diagnostic")
    )
))]
pub(crate) use console::enqueue_resident_frame;
#[cfg(feature = "v0199-epoch-disk-selftest")]
pub(crate) use console::enqueue_v0199;
pub(crate) use console::{UART, halt, log, try_log};
pub(crate) use exceptions::ExceptionFrame;
#[cfg(not(feature = "smp-selftest"))]
pub(crate) use exceptions::hex;

pub(crate) const HIGH: u64 = cyxia_platform_virt::HIGH_BASE;
pub(crate) const SOFTWARE_PAN: u8 = cfg!(any(
    feature = "fusion-session",
    feature = "v020-production",
    feature = "v0303-browser-start-selftest",
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
)) as u8;
// Every executing secondary with pointer-bearing syscalls has a private
// TTBR1 copy descriptor and performs its own window invalidation.
pub(crate) const SECONDARY_COPY_WINDOWS: usize =
    if cfg!(any(cyxia_business_package, cyxia_file_owner_package)) {
        cyxia_contracts::BOOT_CPUS - 1
    } else {
        0
    };
const SECONDARY_COPY_ROOTS: usize = if SECONDARY_COPY_WINDOWS == 0 {
    1
} else {
    SECONDARY_COPY_WINDOWS
};
// CPU0 always has a private software-PAN window. Preserve the existing
// compiled secondary capacity even when the admitted topology is smaller.
pub(super) const WINDOW_MAINTENANCE_PATHS: usize = 1 + SECONDARY_COPY_WINDOWS;
const _: () = assert!(WINDOW_MAINTENANCE_PATHS == 1 || WINDOW_MAINTENANCE_PATHS == 8);
// The default release resident path is covered by check_v020_el1_stack.py.
// Catalog verification, diagnostics and debug builds have separate frames.
const BOUNDED_DEFAULT_STACKS: bool = cfg!(all(
    feature = "v020-production",
    not(feature = "v020-production-diagnostic"),
    not(feature = "v020-panic-stop-selftest"),
    not(cyxia_startup_catalog),
    not(debug_assertions),
));
const BOOT_EXEC_STACK_BYTES: usize = if BOUNDED_DEFAULT_STACKS {
    16 * 1024
} else if cfg!(feature = "v0303-browser-wayland-selftest") {
    // CPU0 keeps the desktop live while staging the independent child VM
    // and its descriptors. The 256 KiB diagnostic stack hits its guard here.
    512 * 1024
} else {
    256 * 1024
};
#[cfg(feature = "smp-selftest")]
pub(crate) const SMP_EXEC_STACK_BYTES: usize = if BOUNDED_DEFAULT_STACKS {
    16 * 1024
} else {
    64 * 1024
};
core::arch::global_asm!(
    include_str!("../../../../crates/arch-aarch64/src/entry.S"),
    fusion = const cfg!(any(feature = "fusion-resident", feature = "fusion-session", feature = "fusion-cosmic")) as u8,
    fusion_net = const cfg!(feature = "fusion-e1000e") as u8,
    session = const cfg!(any(feature = "fusion-session", feature = "fusion-cosmic")) as u8,
    ram_base = const cyxia_platform_virt::RAM_BASE,
    entry = const cyxia_platform_virt::ENTRY,
    gic_base = const 0x08000000,
    uart_base = const 0x09000000,
    ram_end = const cyxia_platform_virt::USER_RAM_END,
    ram_table_count = const cyxia_platform_virt::RAM_MIB / 2,
    ram_tables_bytes = const cyxia_platform_virt::RAM_MIB / 2 * 4096,
    // The larger Chromium guests need a second L2 table for the
    // direct-map L1 slot at HIGH+0x80000000; 1 GiB and smaller stay 4096.
    ram_l2_bytes = const if cyxia_platform_virt::RAM_MIB > 1024 { 8192usize } else { 4096usize },
    ram_l2_high = const (cyxia_platform_virt::RAM_MIB > 1024) as u8,
    exec_stack_bytes = const BOOT_EXEC_STACK_BYTES,
    software_pan = const SOFTWARE_PAN,
    secondary_copy_windows = const SECONDARY_COPY_WINDOWS,
    secondary_copy_roots = const SECONDARY_COPY_ROOTS,
    maintenance_paths = const WINDOW_MAINTENANCE_PATHS,
    el1_kaslr = const cfg!(feature = "v020-el1-kaslr") as u8,
);
// Versioned loader contract, retained in the ELF's read-only load segment.
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cyxia.boot")]
static CYXIA_BOOT_PROFILE: [u64; 3] = [
    1,
    cyxia_platform_virt::RAM_MIB,
    cyxia_posix::vm::PAGE_COUNT as u64,
];
core::arch::global_asm!(
    include_str!("../../../../crates/arch-aarch64/src/vectors.S"),
    fusion = const cfg!(any(feature = "fusion-resident", feature = "fusion-session", feature = "fusion-cosmic")) as u8,
    irq_timing = const cfg!(any(feature = "smp-selftest", feature = "v0303-realtime")) as u8,
    irq_vector_ack = const cfg!(all(feature = "smp-selftest", not(feature = "prototype-runtime"))) as u8,
    legacy_guard_probe = const cfg!(all(
        feature = "selftest",
        feature = "legacy-desktop",
        not(feature = "smp-selftest")
    )) as u8,
    software_pan = const SOFTWARE_PAN,
);
unsafe extern "C" {
    #[cfg(not(feature = "smp-selftest"))]
    static __kernel_end: u8;
    #[cfg(not(feature = "smp-selftest"))]
    static __stack_guard: u8;
    static exception_vectors: u8;
    #[cfg(all(feature = "selftest", not(feature = "smp-selftest")))]
    static probe_read_fault: u8;
    #[cfg(not(feature = "smp-selftest"))]
    static probe_write_fault: u8;
    #[cfg(all(feature = "selftest", not(feature = "smp-selftest")))]
    fn probe_read(p: u64);
    #[cfg(all(feature = "selftest", not(feature = "smp-selftest")))]
    fn probe_write(p: u64);
}
