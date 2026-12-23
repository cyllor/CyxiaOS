//! V0.19 local security mechanisms (SEC-P/F/M/N/D/S).
//!
//! These bounded guards never consume AI output as authorization.  Their unit
//! tests exercise state-machine rules, not native EL1/EL0 enforcement.  Actual
//! adapters must pass authenticated identities and real completion evidence.
//! The source-bound G2/G3/G4 acceptance matrix is separate.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Stale,
    Conflict,
    Capacity,
    Busy,
    Unknown,
    Exhausted,
}

#[cfg(feature = "v0302-candidate")]
pub mod abi_bridge_matrix;
pub mod audit_denials_v2;
pub mod device;
pub mod file;
pub mod file_admission_flow_v1;
pub mod file_auth_context_v1;
pub mod file_auth_v3;
pub mod file_fsync_v1;
pub mod file_index_v0199;
pub mod file_media_v0199;
pub mod file_receipt_query_v4;
pub mod file_receipt_store_v0199;
pub mod file_service_v4;
#[cfg(feature = "v0302-candidate")]
pub mod inheritance_matrix;
pub mod memory;
pub mod network;
pub mod process;
#[cfg(feature = "v0302-candidate")]
pub mod process_templates;
pub mod realtime;
pub mod syscall;
pub mod syscall_binding;
pub mod syscall_v3;
// A09-07 S1 candidate: default-off pure model and observation adapter. No
// production caller, and no change to authorize_business_core or dispatch.
#[cfg(feature = "unified-cpu-pool")]
pub mod unified_cpu;
#[cfg(feature = "unified-cpu-pool")]
pub mod unified_cpu_observation;
pub mod verdict_v4;

#[cfg(test)]
mod integration_tests;

pub mod durable_role_epoch_v0199;

pub mod epoch_redo_v0199;

pub mod offline_config_v1;
pub mod startup_catalog_v0199;

pub mod cap_record_v3;

// Default-off A09 candidate decision helpers and W08 route adapter. The
// default build has no caller; only the feature-gated signed_business seam
// consumes the adapter, and it fails closed while the protected input is absent.
#[cfg(feature = "unified-cpu-pool")]
pub mod unified_cap_publish;
#[cfg(feature = "unified-cpu-pool")]
pub mod unified_cpu_wake_route;
#[cfg(feature = "unified-cpu-pool")]
pub mod unified_cpu_wake_route_adapter;

pub mod snapshot_cow_gate;
pub mod snapshot_gc_gate;
pub mod snapshot_list_v4;
pub mod snapshot_online_age_v1;
pub mod snapshot_protection_tx_v1;
pub mod snapshot_read_v4;
pub mod snapshot_restore_gate;
pub mod snapshot_restore_native_v1;
pub mod snapshot_service_v4;
pub use file_media_unified_v1::request_store as snapshot_request_store_v1;

pub mod ipc_receive_v3;

#[cfg(feature = "v0303-linux-process-trial")]
pub mod linux_process;
pub mod linux_vm;

#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub mod dynamic_runtime;

pub mod file_structure_v1;

pub mod recovery_proof_store;
pub mod recovery_proof_v2;
pub mod recovery_proof_v3;
pub mod recovery_v1;

pub mod boot_epoch_v1;

pub mod file_format_v1;
pub mod file_media_unified_v1;
pub mod file_mount_v1;
pub mod file_read_v4;
