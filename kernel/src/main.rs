#![no_std]
#![no_main]

/// Internal read-only ELF record used by the offline packager.
#[repr(C)]
struct DriverBuildStamp {
    inputs: [u8; 32],
    driver_features: u8,
    control_plane_enabled: u8,
}

#[unsafe(no_mangle)]
#[used]
static CYXIA_CDCF_BUILD_V1: DriverBuildStamp = DriverBuildStamp {
    inputs: *include_bytes!(concat!(env!("OUT_DIR"), "/cdcf-build.sha256")),
    driver_features: cyxia_driver_virtio::LINUX_RING_COMPAT_COMPILED as u8
        | ((cyxia_driver_virtio::PORT_RUST_RNG_COMPILED as u8) << 1),
    control_plane_enabled: !cfg!(cyxia_control_plane_disabled) as u8,
};

#[cfg(all(feature = "v0199-local-native", feature = "prototype-runtime"))]
compile_error!("prototype-runtime requires an isolated --no-default-features diagnostic build");
#[cfg(all(
    feature = "full-os",
    not(target_arch = "x86_64"),
    not(all(target_arch = "aarch64", feature = "v0303-desktop-chrome-selftest"))
))]
compile_error!("full-os is currently an explicit x86 runtime profile");

#[cfg(any(
    cyxia_signed_resident,
    all(target_arch = "x86_64", feature = "os-runtime")
))]
pub(crate) const CONTROL_PLANE_ENABLED: bool = !cfg!(cyxia_control_plane_disabled);

// CPU selection and profile wiring are the only responsibilities of this root.
#[cfg(target_arch = "aarch64")]
include!("composition/aarch64.rs");
#[cfg(all(target_arch = "x86_64", feature = "os-runtime"))]
include!("composition/x86_64.rs");
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/mod.rs"]
mod machine;
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/mod.rs"]
mod machine;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("unsupported CyxiaOS architecture");

// Integration ABI consumed by existing native modules and host harnesses.
#[cfg(all(target_arch = "aarch64", not(feature = "smp-selftest")))]
#[allow(unused_imports)]
pub(crate) use machine::hex;
#[cfg(target_arch = "aarch64")]
#[allow(unused_imports)]
pub(crate) use machine::{ExceptionFrame, HIGH, UART, halt, log, try_log};

#[cfg(any(
    target_arch = "x86_64",
    all(
        target_arch = "aarch64",
        feature = "selftest",
        not(feature = "smp-selftest")
    )
))]
#[path = "selftest/memory.rs"]
mod selftest;
