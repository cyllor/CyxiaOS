//! Optional first CPU0 containment reason, never execution or budget authority.
//!
//! The ten words are the entire storage. State 1 is an incomplete first claim;
//! state 2 publishes all fields and neither state can be claimed again.

use super::{Fault, RoleStop, cpu, FENCED, NO_MEDIA};
#[cfg(cyxia_startup_catalog)]
use super::{
    NETWORK_POLICY_REJECTED, ROLE_SERVICES_REJECTED, SNAPSHOT_AUTHORITY_REJECTED,
    UNQUALIFIED_PACKAGES,
};
#[cfg(cyxia_business_package)]
use super::UNQUALIFIED_BUSINESS;
#[cfg(feature = "v020-el1-kaslr")]
use super::KASLR_UNAVAILABLE;
use core::sync::atomic::{AtomicU64, Ordering};

const MAGIC: u64 = 0x4359_5852_464e_4331;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_RESIDENT_FENCE_OBSERVATION")]
static REPORT: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<[AtomicU64; 10]>();

/// Preserve the existing typed fault before containment closes other owners.
/// The raw Operation discriminant belongs to control_plane::Error (0 Invalid).
pub(super) fn record_fence(fault: &Fault, last_accounted_wall_ns: Option<u64>) {
    let (kind, payload) = match fault {
        Fault::Operation(error) => (1, [*error as u64, 0, 0, 0]),
        Fault::Budget { actor, used, prepaid } => (2, [*actor, *used, *prepaid, 0]),
        Fault::Deadline { actor, ended, deadline } => (3, [*actor, *ended, *deadline, 0]),
        Fault::Coordination { used, ended, crossed } => {
            (4, [*used, *ended, u64::from(*crossed), 0])
        }
        Fault::RoleStopped { actor, stop: RoleStop::Exited(status) } => {
            (5, [actor.id, actor.generation, i64::from(*status) as u64, 0])
        }
        Fault::RoleStopped { actor, stop: RoleStop::Fault { esr, far } } => {
            (6, [actor.id, actor.generation, *esr, *far])
        }
    };
    record(1, kind, payload, last_accounted_wall_ns);
}

/// Degraded entry has no Fault. Keep its existing reason in a separate origin:
/// 0 unspecified, 1 media, 2 fenced, 3 packages, 4 network, 5 role services,
/// 6 snapshot, 7 business, 8 KASLR, 9 another static reason.
pub(super) fn record_degraded(reason: Option<&'static [u8]>, last_accounted_wall_ns: Option<u64>) {
    let kind = match reason {
        None => 0,
        Some(reason) if reason == NO_MEDIA => 1,
        Some(reason) if reason == FENCED => 2,
        #[cfg(cyxia_startup_catalog)]
        Some(reason) if reason == UNQUALIFIED_PACKAGES => 3,
        #[cfg(cyxia_startup_catalog)]
        Some(reason) if reason == NETWORK_POLICY_REJECTED => 4,
        #[cfg(cyxia_startup_catalog)]
        Some(reason) if reason == ROLE_SERVICES_REJECTED => 5,
        #[cfg(cyxia_startup_catalog)]
        Some(reason) if reason == SNAPSHOT_AUTHORITY_REJECTED => 6,
        #[cfg(cyxia_business_package)]
        Some(reason) if reason == UNQUALIFIED_BUSINESS => 7,
        #[cfg(feature = "v020-el1-kaslr")]
        Some(reason) if reason == KASLR_UNAVAILABLE => 8,
        Some(_) => 9,
    };
    record(2, kind, [0; 4], last_accounted_wall_ns);
}

fn record(origin: u64, kind: u64, payload: [u64; 4], last_accounted_wall_ns: Option<u64>) {
    if cpu::registered_slot() != Some(0)
        || REPORT[0].compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err()
    {
        return;
    }
    // Schema v1: state, magic, version, origin, kind, a, b, c, d,
    // last_accounted_wall_ns. The last word is the existing cursor, not a new
    // clock sample or a claim that the failing operation was charged.
    let [a, b, c, d] = payload;
    let fields = [MAGIC, 1, origin, kind, a, b, c, d, last_accounted_wall_ns.unwrap_or(UNOBSERVED)];
    for (cell, value) in REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    REPORT[0].store(2, Ordering::Release);
}
