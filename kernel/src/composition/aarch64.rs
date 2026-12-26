// Feature/profile registration for the ARM integration. No runtime behavior lives here.
#[cfg(all(
    feature = "v0303-browser-wayland-selftest",
    any(
        feature = "v0303-browser-x11-selftest",
        feature = "selftest",
        all(not(feature = "v0303-desktop-chrome-selftest"), any(feature = "large-memory", feature = "full-os")),
        feature = "openssh-server"
    )
))]
compile_error!("the browser Wayland trial requires its isolated CPU0 desktop layout");
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "../desktop/wayland_session.rs"]
mod wayland_session;
#[cfg(all(
    feature = "v0303-browser-x11-selftest",
    any(
        feature = "selftest",
        feature = "large-memory",
        feature = "full-os",
        feature = "openssh-server"
    )
))]
compile_error!("the browser X11 trial requires the dedicated CPU0 guest layout");
#[cfg(all(
    feature = "v0199-cpu0-role-selftest",
    any(
        feature = "ai-control-selftest",
        feature = "prototype-runtime",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest",
        feature = "register-v15-selftest"
    )
))]
compile_error!("V0.19.9 CPU0 role fixture has a separate diagnostic profile");
#[cfg(all(
    feature = "register-v15-selftest",
    any(
        feature = "prototype-runtime",
        feature = "ai-control-selftest",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest"
    )
))]
compile_error!("register-v15-selftest has an independent evidence scope");
#[cfg(all(
    feature = "smp-selftest",
    any(feature = "ported", feature = "graphics", feature = "large-memory")
))]
compile_error!("smp-selftest cannot certify the CPU0-only desktop/ported profile");
#[cfg(all(feature = "net-selftest", feature = "ai-control-selftest"))]
compile_error!("net-selftest and ai-control-selftest have separate evidence scopes");
#[cfg(all(
    feature = "model-v13-selftest",
    any(feature = "ai-control-selftest", feature = "net-selftest")
))]
compile_error!("model-v13-selftest must run as a separate evidence profile");
#[cfg(all(
    feature = "storage-v13-selftest",
    any(
        feature = "ai-control-selftest",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "prototype-runtime"
    )
))]
compile_error!("storage-v13-selftest must run as a separate evidence profile");
#[cfg(all(
    feature = "prototype-runtime",
    any(
        feature = "ai-control-selftest",
        feature = "net-selftest",
        feature = "model-v13-selftest"
    )
))]
compile_error!("prototype-runtime must run as a separate evidence profile");
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/address_space.rs"]
mod address_space;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/ai.rs"]
mod ai;
#[cfg_attr(feature = "fusion-cosmic", path = "../platform/fusion/clock.rs")]
#[cfg_attr(not(feature = "fusion-cosmic"), path = "../platform/virt/clock.rs")]
mod clock;
#[cfg(all(feature = "ported", not(feature = "selftest")))]
#[cfg_attr(feature = "fusion-cosmic", path = "../platform/fusion/entropy.rs")]
#[cfg_attr(not(feature = "fusion-cosmic"), path = "../desktop/entropy.rs")]
mod entropy;
#[cfg(all(feature = "ported", not(feature = "selftest")))]
#[path = "../desktop/memory/exec_memory.rs"]
mod exec_memory;
#[cfg(feature = "graphics")]
#[cfg_attr(feature = "fusion-cosmic", path = "../platform/fusion/graphics.rs")]
#[cfg_attr(not(feature = "fusion-cosmic"), path = "../desktop/graphics.rs")]
mod graphics;
#[cfg_attr(feature = "smp-selftest", allow(dead_code))]
#[path = "../platform/virt/interrupts.rs"]
mod interrupts;
#[cfg(feature = "net-selftest")]
#[path = "../selftest/net_selftest.rs"]
mod net_selftest;
#[cfg(any(feature = "openssh-server", feature = "v0303-desktop-chrome-selftest"))]
#[path = "../desktop/network.rs"]
mod network;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/process_arch.rs"]
mod process_arch;
#[cfg(any(feature = "storage-v13-selftest", feature = "prototype-runtime"))]
#[path = "../platform/virt/prototype_storage.rs"]
mod prototype_storage;
#[cfg(all(feature = "ported", not(feature = "selftest")))]
#[path = "../desktop/memory/shared_memory.rs"]
mod shared_memory;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/shell.rs"]
mod shell;
#[cfg(feature = "smp-selftest")]
#[cfg_attr(
    any(
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest",
        feature = "prototype-runtime"
    ),
    allow(dead_code)
)]
#[path = "../arch/aarch64/smp.rs"]
mod smp;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/storage.rs"]
mod storage;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/user.rs"]
mod user;
#[cfg(not(feature = "selftest"))]
#[path = "../desktop/memory/user_heap.rs"]
mod user_heap;
#[cfg(any(
    feature = "graphics",
    feature = "storage-v13-selftest",
    feature = "v0199-epoch-disk-selftest",
    feature = "v0199-format-selftest",
    feature = "prototype-runtime",
    feature = "net-selftest",
    feature = "v020-production",
    feature = "v020-production-diagnostic",
    cyxia_startup_catalog,
    feature = "v0199-sec-n-selftest",
    not(feature = "selftest")
))]
#[path = "../platform/virt/virtio_platform.rs"]
mod virtio_platform;
// SEC-N production VirtIO-net device init. Gated behind the existing
// SEC-N virtio networking for the explicit V0.20 native diagnostic profile.
#[cfg(any(feature = "v020-production-diagnostic", cyxia_resident_net))]
#[path = "../platform/virt/net_device.rs"]
mod net_device;
