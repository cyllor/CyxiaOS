#![no_std]
#![no_main]
extern crate alloc;
mod arena;
mod broker;
mod guest_start;
mod runtime;
// The V0.19 local read-only ABI view is layout-compatible with the native
// broker, but neither imports the cluster task engine nor decodes its RPCs.
use cyxia_local_echo::abi;
#[path = "../../shared/calls.rs"]
mod calls;

use runtime::run;
