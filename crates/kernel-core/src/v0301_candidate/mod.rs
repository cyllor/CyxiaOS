//! V0.30.1 draft resource and transaction mechanisms.
//! These opt-in components are not a second production resource authority.
//! Shard tickets and denial observation live in the canonical existing modules.
#![forbid(unsafe_code)]

pub mod batch;
pub mod budget;
pub mod locks;
pub mod pages;
pub mod quota;
pub mod versions;

pub mod page_transfer;

pub mod capability;
