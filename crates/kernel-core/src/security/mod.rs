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

// F13 candidate model: attenuated delegation, immutable parent chain and
// root revocation watermark. The default-enabled kernel feature
// v040-cap-validate-native-gate-trial (catalog signed builds only) reaches it
// through the bridge's snapshot-view candidate rechecks.
pub mod cap_creation_audit_v1;
pub mod cap_family_v1;
// F13 CapabilityValidate candidate bridge: static snapshot-view roots only.
// The default-enabled kernel feature v040-cap-validate-native-gate-trial
// (catalog signed builds only) enables the feature-gated lookup_current and
// native read_snapshot candidate rechecks; these only add a refusal.
pub mod cap_validate_bridge_v040;
pub mod checkpoint_cut_v040;
pub mod checkpoint_plan_v040;
// Unlinked F08 candidate model: versioned device facts, bounded media binds
// and retained power-apply obligations. No CDI/device/DMA/IRQ/syscall path.
pub mod device_query_v040;
pub mod device_submit_v040;
pub mod hal_capability_v040;
pub mod recovery_obligation_v040;
// Unlinked F14 candidate experience-view pure model: no caller, gate, syscall
// or ordinary CPU path uses it.
pub mod edge_experience_v040;
pub mod trace_events_v040;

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
// Candidate F04 single-wait pure model: only the default-enabled signed trial
// bridge reaches it; no syscall/scheduler path.
pub mod ipc_wait_v040;
// Candidate-only F04 bridge from native blocking recv_seq to WaitModel.
// Default-enabled kernel trial `v040-ipc-wait-bridge-trial` wires it from the
// catalog signed path; design remains Proposed / NOT_RUN.
pub mod buffer_transfer_v040;
pub mod ipc_wait_bridge_v040;
pub mod submit_async_v040;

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
