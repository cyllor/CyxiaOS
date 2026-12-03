#![no_std]
#![forbid(unsafe_code)]
//! Versioned mechanisms for the 1.3 functional profile (approved Rust deviation).
//! Component tests are not proof of native integration or complete acceptance.
pub mod a03;
pub mod a10_budget;
pub mod boot;
pub mod boot_model;
pub mod cores;
pub mod journal;
pub mod learning;
pub mod local_volume;
pub mod model;
pub mod network_feedback_v4;
pub mod snapshot;
pub mod storage;

pub mod cluster;
pub mod domains;
pub mod features;
pub mod policy;
pub mod policy_wire;
