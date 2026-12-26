//! Optional first CPU0 containment reason, never execution or budget authority.
//!
//! V1 fence and independent coordination-debit supplements keep first claims.
//! State 1 is incomplete; state 2 publishes a tuple that cannot be overwritten.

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
use cyxia_kernel_core::control_plane::role_budget_v0199::{
    CLASS_LIMITS, Class, Cpu0BudgetLedger, KERNEL_COORDINATION_LIMIT_NS, LIMIT_NS, Settlement, WINDOW_NS,
};

const MAGIC: u64 = 0x4359_5852_464e_4331;
const UNOBSERVED: u64 = u64::MAX;
#[used]
#[unsafe(export_name = "V0303_RESIDENT_FENCE_OBSERVATION")]
static REPORT: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
// Independent failure-only accepted coordination receipt. This does not change
// the 80-byte fence record or turn either record into budget/terminal authority.
const COORD_MAGIC: u64 = 0x4359_5852_434f_4f31;
const COORD_WORDS: usize = 18;
#[used]
#[unsafe(export_name = "V040_CPU0_COORDINATION_OVERRUN")]
static COORD_REPORT: [AtomicU64; COORD_WORDS] =
    [const { AtomicU64::new(0) }; COORD_WORDS];
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&REPORT) + core::mem::size_of_val(&COORD_REPORT);

#[repr(u64)]
pub(super) enum CoordinationOrigin {
    SampleGap = 1,
    FinishCpu0Turn = 2,
    AccountIdle = 3,
}

/// Called only on the original overrun branch, after the ledger accepted and
/// charged the measured receipt. No lock, new clock sample, or mutation of the
/// ledger occurs. The cumulative fields include held remote-role reservations.
#[cold]
pub(super) fn record_coordination_overrun(
    origin: CoordinationOrigin,
    receipt: Settlement,
    ended: u64,
    ledger: &Cpu0BudgetLedger,
) {
    if cpu::registered_slot() != Some(0)
        || !receipt.overrun
        || !ledger.ordinary_closed()
        || COORD_REPORT[0]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let window = ledger.aligned_window();
    let after_total = ledger.total_spent().ok();
    let after_class = ledger.spent(Class::Coordination);
    let after_kernel = ledger.kernel_coordination_spent();
    // A crossed interval may have triggered the earlier window's upper bound.
    // Only a noncrossed receipt has exactly one accounted delta in this window;
    // a half-open ending boundary may retain the immediately preceding window.
    let after_valid = window.is_some_and(|w| {
        w == ended / WINDOW_NS || w == ended.saturating_sub(1) / WINDOW_NS
    }) && after_total.is_some_and(|total| total >= after_class && after_class >= after_kernel);
    let prior = if !receipt.crossed_window && after_valid {
        after_total
            .and_then(|total| total.checked_sub(receipt.actual_ns))
            .zip(after_class.checked_sub(receipt.actual_ns))
            .zip(after_kernel.checked_sub(receipt.actual_ns))
            .map(|((total, class), kernel)| [total, class, kernel])
    } else {
        None
    };
    let flags = u64::from(after_valid) | (u64::from(prior.is_some()) << 1);
    let [prior_total, prior_class, prior_kernel] = prior.unwrap_or([UNOBSERVED; 3]);
    let fields = [
        COORD_MAGIC,
        1,
        origin as u64,
        receipt.actual_ns,
        ended,
        u64::from(receipt.crossed_window),
        window.unwrap_or(UNOBSERVED),
        flags,
        after_total.unwrap_or(UNOBSERVED),
        after_class,
        after_kernel,
        prior_total,
        prior_class,
        prior_kernel,
        LIMIT_NS,
        CLASS_LIMITS[Class::Coordination as usize],
        KERNEL_COORDINATION_LIMIT_NS,
    ];
    for (cell, value) in COORD_REPORT[1..].iter().zip(fields) {
        cell.store(value, Ordering::Relaxed);
    }
    COORD_REPORT[0].store(2, Ordering::Release);
}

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
