//! Deterministic control-plane contracts; no inference or allocation here.
//!
//! All management methods are called by a serialized, trusted EL1 owner, never
//! directly by EL0. The queue carries copied words, not shared mutable pointers.
//! This module does NOT start CPUs, install page tables, or authenticate an EL0
//! process. Architecture code must provide those operations and trustworthy
//! drain/handoff proofs before enabling physical isolation. See the integration
//! document; the existing CPU0-only kernel must not advertise SMP isolation.
#![forbid(unsafe_code)]

pub mod advice_disposition_v1;
pub mod advice_envelope_v1;
pub mod advice_ledger_v0199;
pub mod advisory;
pub mod ai_observation_v040;
pub mod apply_report_v1;
pub mod attachment;
pub mod attachment_state_v040;
pub mod budget;
pub mod cores;
pub mod cost_observation_v040;
pub mod decision_record_v3;
pub mod desired_plan_v0199;
pub mod energy_policy_v040;
pub mod f15_candidate_v040;
pub mod plan_wire_v2;
pub mod policy;
pub mod queue;
pub mod registered_gate_v3;
pub mod svc_bridge_v3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    Control,
    Business,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Busy,
    Stale,
    Expired,
    Denied,
    Exhausted,
    NotReady,
    Clock,
}

/// Kernel-authenticated process/thread identity, not a PID supplied by a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub id: u64,
    pub generation: u64,
}
impl Identity {
    pub const fn valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

/// The controller, publisher and independent supervisor are distinct
/// principals even when different generations share an identity slot.
pub(crate) fn distinct_control_roles(
    controller: Identity,
    publisher: Identity,
    supervisor: Option<Identity>,
) -> bool {
    controller.valid()
        && publisher.valid()
        && controller.id != publisher.id
        && supervisor.is_none_or(|owner| {
            owner.valid() && owner.id != controller.id && owner.id != publisher.id
        })
}

/// Every independent invalidation domain must match at publication AND use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epochs {
    pub boot: u64,
    pub controller: u64,
    pub model: u64,
    pub resources: u64,
    pub cores: u64,
}
impl Epochs {
    pub const fn valid(self) -> bool {
        self.boot != 0
            && self.controller != 0
            && self.model != 0
            && self.resources != 0
            && self.cores != 0
    }
}
pub mod manager;
pub mod wire;

pub mod control_pool_v0199;
pub mod cpu0_v0199;
pub mod dispatch;
pub mod exchange;
pub mod fixed;
pub mod image;
pub mod image_abi;
pub mod pie_image_v0199;
pub mod rule_profile_v2;
pub mod security_finding;
pub mod service;

pub mod service_image;
pub mod service_restart;

pub mod role_manifest_v0199;

#[cfg(feature = "unified-cpu-pool")]
pub mod role_authority_candidate;

pub mod policy_lock_v0199;
pub mod role_budget_v0199;

pub mod feedback_v0199;

pub mod action_schema_v2;

pub mod apply_work_v1;
pub mod control_rpc_v1;

pub mod snapshot_store_v3;

pub mod trial_permit_v1;

pub mod d02_owner_v0199;
pub mod d02_policy_origin;
pub mod d02_profile;
pub mod d05_owner_v0199;
pub mod d07_owner_v0199;
pub mod d15_owner_v0199;

pub mod candidate_registry_v0199;

pub mod learning_data_v0199;
pub mod model_lifecycle_v0199;
