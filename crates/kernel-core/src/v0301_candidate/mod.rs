//! V0.30.1 draft resource and transaction mechanisms.
//! These opt-in components are not a second production resource authority.
//! Shard tickets and denial observation live in the canonical existing modules.
#![forbid(unsafe_code)]

pub mod action_keys;
pub mod batch;
pub mod budget;
pub mod dependency;
pub mod group_resources;
pub mod locks;
pub mod multi_lock;
pub mod pages;
pub mod parameter_registry;
pub mod permission_matrix;
pub mod publish;
pub mod quota;
pub mod reservation;
pub mod schema_manifest;
pub mod versions;

pub mod page_transfer;

pub mod capability;
