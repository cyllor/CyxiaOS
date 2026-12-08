//! Bounded OpenSSH compatibility network service, owned by CPU0 foreground.
//! Uses real smoltcp TCP for both packet loopback and the actual VirtIO NIC.
//! Bootstrap DMA pages remain pinned for the entire boot, including failure;
//! this profile does not claim production DMA custody or reset/reclaim proof.
#[path = "network/backend.rs"]
mod backend;
#[path = "network/service.rs"]
mod service;
pub use backend::SLOTS;
pub use service::{NativeNetAuthority, Service, Status};

#[cfg(not(test))]
#[path = "network/runtime.rs"]
mod runtime;
#[cfg(not(test))]
pub use runtime::*;
