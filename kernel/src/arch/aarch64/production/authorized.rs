//! Default AArch64 startup with a build-pinned external catalog. Admission
//! reopens an existing compatible volume and launches the verified roster.
//! An independently signed workload may run on its admitted CPU set.

use super::*;
use crate::ExceptionFrame;
use cyxia_kernel_core::control_plane::{
    Error, Identity, cpu0_v0199 as profile,
    role_manifest_v0199::{NativeRole, NativeRoleManifest, ROLE_COUNT, ROLES, Role},
};

mod copy_window;
#[path = "frames.rs"]
pub(crate) mod frames;
#[path = "media_staging.rs"]
mod media_staging;
#[cfg(any(cyxia_business_package, cyxia_resident_net))]
mod net_entropy;
#[cfg(cyxia_resident_net)]
pub(super) mod net_resident;
#[cfg(cyxia_resident_net)]
pub(super) mod network_worker;
#[cfg(cyxia_resident_net)]
pub(crate) use network_worker::owns_slot as owns_network_slot;
#[path = "recovery.rs"]
mod recovery;
#[path = "resident.rs"]
mod resident;
#[path = "role_loader.rs"]
mod role_loader;
#[cfg(any(cyxia_business_task_services, cyxia_resident_net))]
mod service_placement;
#[cfg(cyxia_business_package)]
pub(super) mod signed_business;
mod signed_control;
#[cfg(cyxia_business_package)]
mod signed_d01;
#[cfg(cyxia_business_task_services)]
mod signed_d02;
#[path = "signed_resident.rs"]
mod signed_resident;
pub(super) use signed_resident::pause_scratch_read;
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
pub(super) use signed_resident::verify_remote_role_capture;
mod signed_syscalls;
#[path = "startup_catalog.rs"]
mod startup_catalog;

use role_loader::{
    BACKING, Backing, COPY, COPY_BUFFER, CopyBuffer, TABLES, Tables, load_role_with_identity,
    now_ns, ns_from_ticks, pie_context, role_asid, trapped_ttbr0,
};

const E_AUTH: i64 = -1;
const EFAULT: i64 = -12;

pub(crate) fn run(info: &BootInfo) -> ! {
    signed_resident::run(info)
}

pub(crate) fn exception(frame: &mut ExceptionFrame, kind: u64, irq: Option<IrqArrival>) {
    signed_resident::verify_captured_role(frame, kind);
    super::exception(frame, kind, irq);
}

#[inline(always)]
pub(super) fn timer_period_ticks() -> u64 {
    resident::timer_period_ticks()
}
