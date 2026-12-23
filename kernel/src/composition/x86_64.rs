// Long-running PC operating-system composition. CPU mechanics remain in machine.
#[path = "../desktop/address_space.rs"]
mod address_space;
#[path = "../desktop/ai.rs"]
mod ai;
#[path = "../platform/pc/clock.rs"]
mod clock;
#[path = "../platform/pc/devices.rs"]
mod devices;
#[path = "../desktop/entropy.rs"]
mod entropy;
#[cfg(feature = "ported")]
#[path = "../desktop/memory/exec_memory.rs"]
mod exec_memory;
#[cfg(feature = "graphics")]
#[path = "../desktop/graphics.rs"]
mod graphics;
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-state"))]
#[path = "../desktop/network.rs"]
mod network;
#[path = "../runtime/os.rs"]
mod os;
#[path = "../desktop/process_arch.rs"]
mod process_arch;
#[cfg(feature = "ported")]
#[path = "../desktop/memory/shared_memory.rs"]
mod shared_memory;
#[path = "../desktop/storage.rs"]
mod storage;
#[path = "../desktop/user.rs"]
mod user;
#[path = "../desktop/memory/user_heap.rs"]
mod user_heap;
#[path = "../platform/pc/virtio_platform.rs"]
mod virtio_platform;
pub(crate) use machine::{HIGH, halt, hex, log, try_log};

#[cfg(feature = "v0303-browser-wayland-selftest")]
compile_error!("the browser Wayland trial requires the AArch64 CPU0 guest layout");
