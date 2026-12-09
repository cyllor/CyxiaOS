//! EL0 client for the opt-in application-network SVC broker (candidate,
//! G1-pending). The kernel side mirrors this wire in
//! `kernel/src/arch/aarch64/production/net_app.rs`.
//!
//! Register ABI (`user/shared/calls.rs` convention): `svc #0x46`, x8 = op,
//! x0 = fd, x1 = a, x2 = b, x3 = payload length, x4 = reserved (0). The kernel
//! answers in x0 with [`encode_status`]. Bulk bytes cross the broker page at
//! [`SHARED_VA`]: payload at offset 0, the kernel-staged [`Command`] at
//! [`COMMAND_OFFSET`].
#![cfg_attr(not(test), no_std)]

mod view;
mod wire;

pub use view::*;
pub use wire::*;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod sys;

#[cfg(test)]
mod tests;
