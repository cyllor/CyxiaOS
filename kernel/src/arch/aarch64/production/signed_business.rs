//! Boot-admitted ABI3 business contexts with a single dispatch authority.
//!
//! CPU0 stages and seals each immutable root once. A stopped root may change
//! executing CPU without changing its actor, backing, ASID or accounting.
//! Closing the shared epoch denies new turns without discarding live grants.
//! Only a separately signed task group may create a child or map owned pages.
use super::super::{AFFINITIES, CPU_FACTS, GATES, ONLINE, Page, STOPPED, fatal, signed_exec_trap};
use super::frames::with_static_table_ledger;
#[cfg(any(cyxia_business_task_services, cyxia_file_owner_package))]
use super::role_loader::high_leaf;
use super::role_loader::{COPY_BUFFER, now_ns, read_clock_v3, sync_code, tlbi};
#[cfg(cyxia_business_task_services)]
use super::signed_resident;
#[cfg(cyxia_resident_net)]
use super::{net_entropy::Entropy, network_worker};
use super::{recovery, signed_control, startup_catalog};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use cyxia_arch_aarch64::{cpu, mmu, timer, user};
use cyxia_contracts::{BootInfo, PagePermissions, PhysAddr};
#[cfg(cyxia_file_owner_package)]
const WINDOW_NS: u64 = SIGNED_PROFILE.window_ns();
#[cfg(any(cyxia_business_task_services, cyxia_file_owner_package))]
const CPU_BUDGET_NS: u64 = SIGNED_PROFILE.business_budget_ns();
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity, Plane,
        cpu0_v0199::BUSINESS_THREAD_ID_BASE,
        dispatch::Token,
        pie_image_v0199::{PieImage, ROLE_STACK_BYTES, placement},
    },
    security::{
        Error as SvcError,
        durable_role_epoch_v0199::ConfirmedBootPolicy,
        offline_config_v1::VerifiedOfflineConfig,
        syscall::Syscall,
        syscall_v3::{
            ABI_VERSION, decode_aarch64_lifecycle_svc_v3, preflight_errno, stage_spawn_args,
        },
    },
};
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, RunState, Scheduler, ThreadSpec},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
#[path = "signed_business/linux_static.rs"]
mod linux_static;

#[cfg(feature = "v040-time-quality-candidate")]
#[path = "signed_business/capacity_observation.rs"]
mod capacity_observation;
#[cfg(feature = "v040-time-quality-candidate")]
#[path = "signed_business/clock_observation.rs"]
mod clock_observation;
#[cfg(feature = "v0303-realtime")]
#[path = "signed_business/native_turn.rs"]
mod native_turn;
#[cfg(cyxia_business_realtime)]
#[path = "signed_business/realtime.rs"]
mod realtime;
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
#[path = "signed_business/role_worker.rs"]
mod role_worker;
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
pub(super) use role_worker::{
    ROLE_WORKER_METADATA_BYTES, role_entry_quiescent, role_worker_eligible, role_worker_load,
};
#[cfg(feature = "scheduler-gate-probe")]
#[path = "signed_business/scheduler_gate_probe.rs"]
mod scheduler_gate_probe;
#[cfg(feature = "v040-time-quality-candidate")]
#[unsafe(no_mangle)]
static V040_SIGNED_SCHEDULER_OBSERVATIONS: clock_observation::AccessObservations =
    clock_observation::AccessObservations::new();
#[cfg(feature = "v040-time-quality-candidate")]
static mut CAPACITY_OBSERVATION: capacity_observation::CapacityObservation =
    capacity_observation::CapacityObservation::new();
#[cfg(feature = "v040-time-quality-candidate")]
#[unsafe(no_mangle)]
static V040_SIGNED_BUSINESS_COMMITMENT: AtomicU16 = AtomicU16::new(capacity_observation::UNSEEN);
// The resident charges the complete clock-dependent diagnostic state once,
// including the private interval and its single-word field-20 projection.
#[cfg(feature = "v040-time-quality-candidate")]
pub(super) const CLOCK_OBSERVATION_BYTES: usize =
    core::mem::size_of_val(&V040_SIGNED_SCHEDULER_OBSERVATIONS)
        + core::mem::size_of::<capacity_observation::CapacityObservation>()
        + core::mem::size_of_val(&V040_SIGNED_BUSINESS_COMMITMENT);
// The shared wake route table is charged with the settlement handshake
// state below, so GENERAL-only builds account for it as well.
#[cfg(cyxia_business_realtime)]
pub(super) const REALTIME_METADATA_BYTES: usize =
    realtime::TRACE_BYTES + core::mem::size_of::<AtomicBool>(); // LOCAL_RT

// SGI0 belongs to domain wake, 13/14 to VM stop/TLB and 15 to terminal
// stop. SGI12 announces RT release to workers. SGI11 wakes the foreground
// consumer of a newly published stopped dispatch for EVERY producer, RT or
// GENERAL. Neither carries a grant.
#[cfg(cyxia_business_realtime)]
pub(in super::super) const REALTIME_WAKE_IRQ: u32 = 12;
pub(in super::super) const SETTLEMENT_WAKE_IRQ: u32 = 11;
static WAKE_TARGETS: cyxia_driver_gicv2::CpuTargets = cyxia_driver_gicv2::CpuTargets::new();
// settlement::METADATA_BYTES charges this route table as one atomic word.
const _: () = assert!(
    core::mem::size_of::<cyxia_driver_gicv2::CpuTargets>() == core::mem::size_of::<AtomicU64>()
);

// Reliable-wake handshake state. The producer sequence advances once per
// Release(PENDING) publication, before SGIR. The bounded CPU0 IRQ path
// mirrors it into the observed word; the foreground waiter snapshots it.
// CPU0 is the sole writer of the observed/waiter words. No word here is a
// grant, a receipt or a billing input.
static SETTLEMENT_NOTIFY_SEQ: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT_WAKE_OBSERVED: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT_WAKE_COUNT: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT_WAIT_ARMED: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT_WAIT_SEQ: AtomicU64 = AtomicU64::new(0);
// settlement::METADATA_BYTES charges exactly these five words.
const _: () = assert!(
    core::mem::size_of_val(&SETTLEMENT_NOTIFY_SEQ)
        + core::mem::size_of_val(&SETTLEMENT_WAKE_OBSERVED)
        + core::mem::size_of_val(&SETTLEMENT_WAKE_COUNT)
        + core::mem::size_of_val(&SETTLEMENT_WAIT_ARMED)
        + core::mem::size_of_val(&SETTLEMENT_WAIT_SEQ)
        == 5 * core::mem::size_of::<AtomicU64>()
);

pub(in super::super) fn register_realtime_wake(gic: &cyxia_driver_gicv2::Gic, slot: usize) {
    if unified_slots::record_of(slot).is_none() || cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    let target = gic
        .local_target_mask()
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    if slot == 0 {
        gic.enable(SETTLEMENT_WAKE_IRQ)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    } else {
        #[cfg(cyxia_business_realtime)]
        gic.enable(REALTIME_WAKE_IRQ)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
    WAKE_TARGETS
        .register(slot, target)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

// The settlement SGI route is mandatory boot state: CPU0 registers before
// BOOT_READY and every worker registers before ONLINE, so it is established
// before any producer can publish. A closed exception admission is terminal
// and admits no new publication either.
pub(super) fn settlement_wake_established() -> bool {
    !cpu::exception_admission_closed() && WAKE_TARGETS.target(0).is_some()
}

// Bounded IRQ receive side: only mirror the producer sequence and count the
// wake. It takes no scheduler gate, applies nothing, publishes no receipt
// and grants no budget. Repeated or coalesced IRQs are idempotent: the
// observed word is monotone and CPU0 is its only writer.
pub(in super::super) fn observe_settlement_wake() {
    let seq = SETTLEMENT_NOTIFY_SEQ.load(Ordering::Acquire);
    SETTLEMENT_WAKE_OBSERVED.store(seq, Ordering::Release);
    SETTLEMENT_WAKE_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn settlement_wake_observed() -> u64 {
    SETTLEMENT_WAKE_OBSERVED.load(Ordering::Acquire)
}

pub(super) fn settlement_wake_count() -> u64 {
    SETTLEMENT_WAKE_COUNT.load(Ordering::Relaxed)
}

// Foreground waiter arm, once per resident loop iteration before any work
// that could unmask IRQs. The snapshot precedes the final empty check, so a
// notification consumed anywhere later in the iteration is still detectable.
pub(super) fn settlement_wait_arm() {
    SETTLEMENT_WAIT_SEQ.store(
        SETTLEMENT_WAKE_OBSERVED.load(Ordering::Acquire),
        Ordering::Release,
    );
    SETTLEMENT_WAIT_ARMED.store(1, Ordering::Release);
}

// Final check under masked IRQs, immediately before arming the sleep. True
// means a notification was consumed after the arm snapshot and a record is
// still pending: the caller must not sleep on the stale far deadline and
// must re-run the bounded policy. One-shot: the flag is consumed here, so an
// unfunded pending record can never busy-loop the resident.
pub(super) fn settlement_wait_check(pending: bool) -> bool {
    if SETTLEMENT_WAIT_ARMED.swap(0, Ordering::AcqRel) == 0 {
        return false;
    }
    pending
        && SETTLEMENT_WAKE_OBSERVED.load(Ordering::Acquire)
            != SETTLEMENT_WAIT_SEQ.load(Ordering::Acquire)
}

#[cfg(cyxia_business_realtime)]
fn realtime_routes() -> Result<[u8; BUSINESS_RECORDS], Error> {
    if cpu::exception_admission_closed() || WAKE_TARGETS.target(0).is_none() {
        return Err(Error::NotReady);
    }
    let mut routes = [0; BUSINESS_RECORDS];
    for (target, slot) in routes.iter_mut().zip(unified_slots::RECORD_SLOTS) {
        *target = WAKE_TARGETS.target(slot).ok_or(Error::NotReady)?;
    }
    Ok(routes)
}

#[cfg(cyxia_business_realtime)]
pub(in super::super) fn valid_realtime_wake(slot: usize, token: u32) -> bool {
    // GICC_IAR[12:10] identifies the sending interface, not its logical slot.
    unified_slots::remote(slot)
        && on_signed_cpu(slot)
        && WAKE_TARGETS.target(0) == Some(1u8 << ((token >> 10) & 7))
}

/// Best-effort wake hint after a recovered completion becomes visible.
/// CPU0 owns the scheduler and is the GIC source validated by the existing
/// SGI12 receiver. A missing/closed route drops only this latency hint; the
/// worker still observes the mailbox through its existing timer fallback.
#[cfg(cyxia_business_realtime)]
pub(super) fn wake_completed_worker(slot: usize) {
    if cpu::registered_slot() != Some(0)
        || !unified_slots::remote(slot)
        || WAKE_TARGETS.target(0).is_none()
    {
        return;
    }
    let Some(target) = WAKE_TARGETS.target(slot) else {
        return;
    };
    let _ = super::super::gic().send_sgi(REALTIME_WAKE_IRQ as u8, target);
}

pub(in super::super) fn valid_settlement_wake(slot: usize, token: u32) -> bool {
    let source = 1u8 << ((token >> 10) & 7);
    let worker_source = unified_slots::RECORD_SLOTS
        .into_iter()
        .any(|worker| unified_slots::remote(worker) && WAKE_TARGETS.target(worker) == Some(source));
    // A CPU0 business dispatch whose submit lost the immediate settlement
    // claim publishes its mailbox and sends the same hint to CPU0's own GIC
    // target; accept exactly that additional registered self-source too.
    let cpu0_source = WAKE_TARGETS.target(0) == Some(source);
    slot == 0 && on_signed_cpu(0) && (worker_source || cpu0_source)
}

// Exactly one notification per transition to PENDING, for RT and GENERAL
// producers alike. The Release publication precedes the sequence bump and
// GIC routing orders both before SGIR, so the IRQ side can never observe a
// sequence whose record is not yet visible. The worker cannot publish again
// until it has consumed this receipt, so at most three slots can be live.
fn notify_settlement() {
    // W08 default-off candidate: when the protected eligibility-input seam is
    // populated, plan the same single target through WakeRouteTable. With no
    // protected input the candidate returns NoInput and the original line
    // below runs unchanged; a present-but-refused input suppresses the SGI
    // instead of falling back. The sequence advance and SGIR stay in this one
    // function, so the wake remains only a hint.
    #[cfg(feature = "unified-cpu-pool")]
    let candidate = wake_route_candidate::settlement_wake_decision();
    let target = WAKE_TARGETS
        .target(0)
        .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    #[cfg(feature = "unified-cpu-pool")]
    let target = wake_route_candidate::resolve_settlement_wake_target(candidate, target);
    #[cfg(feature = "unified-cpu-pool")]
    let Some(target) = target else { return };
    SETTLEMENT_NOTIFY_SEQ.fetch_add(1, Ordering::Release);
    super::super::gic()
        .send_sgi(SETTLEMENT_WAKE_IRQ as u8, target)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

#[cfg(cyxia_business_realtime)]
pub(super) fn realtime_trace_pending() -> bool {
    realtime::trace_pending()
}
#[cfg(cyxia_business_realtime)]
pub(super) fn queue_realtime_trace(
    pending: &mut cyxia_kernel_core::console::OutputQueue<128>,
) -> Result<(), Error> {
    realtime::queue_trace(pending)
}

#[cfg(feature = "v0303-domain-budget-trial")]
#[path = "signed_business/scheduler_domain.rs"]
mod scheduler_domain;
#[path = "signed_business/settlement.rs"]
mod settlement;
#[path = "signed_business/settlement_finish.rs"]
mod settlement_finish;
#[path = "signed_business/unified_slots.rs"]
mod unified_slots;
// Plain signed roots prepay an independent post-stop service turn.
#[cfg(cyxia_completion_supply)]
#[path = "signed_business/completion_supply.rs"]
mod completion_supply;
#[cfg(all(feature = "v040-signed-window", not(cyxia_completion_supply)))]
compile_error!("v040-signed-window requires paired plain signed roots");
#[cfg(feature = "v040-signed-window")]
#[path = "signed_business/window_certificate.rs"]
mod window_certificate;
#[cfg(feature = "v040-signed-window")]
#[path = "signed_business/window_owner.rs"]
mod window_owner;
// W08 default-off candidate: protected eligibility route-adapter seam for the
// settlement wake hint. The legacy WAKE_TARGETS route and SGI numbers are not
// changed; the candidate branch runs only when the seam has an input.
#[cfg(feature = "unified-cpu-pool")]
#[path = "signed_business/wake_route_candidate.rs"]
mod wake_route_candidate;
// Charges the mailboxes, the reliable-wake handshake words above and the
// bounded wait attribution probe as one preallocated settlement table.
pub(super) const SETTLEMENT_METADATA_BYTES: usize = {
    let fixed = settlement::METADATA_BYTES + core::mem::size_of_val(&CPU_FACTS);
    #[cfg(feature = "v040-signed-window")]
    let fixed = fixed + window_owner::METADATA_BYTES;
    #[cfg(cyxia_mobile_roots)]
    {
        fixed + pool::METADATA_BYTES
    }
    #[cfg(not(cyxia_mobile_roots))]
    {
        fixed
    }
};
#[cfg(feature = "unified-cpu-pool")]
pub(super) use settlement::ServiceClass;
pub(super) use settlement::WaitAttribution;
pub(super) fn settlement_pending() -> bool {
    settlement::pending()
}
pub(super) fn settlement_recovery_step(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<settlement::Completion>, SvcError> {
    settlement::recover(checkpoint)
}
/// A09 W06 candidate: production seam for an admitted, own-paid recovery.
/// The executing CPU is read here from `cpu::registered_slot()`, never from
/// a mailbox record or a caller argument, so one CPU cannot claim another
/// CPU's supply. The argument is the actual ledger `Turn` returned by this
/// CPU's paid Recovery reservation: `ServiceSupply::from_grant` derives the
/// class, quota, deadline and CPU binding from it, and rejects an underfunded
/// or non-Recovery turn. Settlement still never replaces the ledger's payment
/// authority. The foreground caller rechecks its ledger owner on every
/// attempt. Other workers use their own scheduler supply, independently
/// of this resident ledger. An ineligible executing CPU
/// returns `Ok(None)` without claiming or applying and leaves PENDING custody
/// for a later qualified consumer; a missing slot or invalid/foreign/zero
/// supply remains `Unauthorized`.
/// Compiled only for `unified-cpu-pool`; the default CPU0
/// `settlement_recovery_step` above is unchanged.
#[cfg(feature = "unified-cpu-pool")]
pub(super) fn settlement_recovery_admitted(
    admitted: &mut dyn FnMut(usize) -> bool,
    grant: cyxia_kernel_core::control_plane::role_budget_v0199::Turn,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<settlement::Completion>, SvcError> {
    let Some(supply) = settlement::ServiceSupply::from_grant(grant) else {
        return Err(SvcError::Unauthorized);
    };
    settlement::recover_admitted(admitted, supply, checkpoint)
}
pub(super) fn settlement_recovery_complete(completion: settlement::Completion) {
    settlement::complete(completion);
}
pub(super) fn settlement_poll_needed() -> bool {
    let epoch = EPOCH.load(Ordering::Acquire);
    if !((epoch != 0 && epoch != CLOSED) || settlement::occupied()) {
        return false;
    }
    // A pending record always keeps the original bounded retry. An empty
    // mailbox may rely on the reliable SGI handshake only while that route
    // is established; otherwise the measured GENERAL backoff stays in force.
    // Occupied-but-not-pending custody needs no periodic probe once every
    // future publication is guaranteed to wake CPU0.
    settlement::pending() || !settlement_wake_established()
}

#[path = "signed_business/fixed_tables.rs"]
mod fixed_tables;
#[cfg(cyxia_mobile_roots)]
#[path = "signed_business/pool.rs"]
mod pool;
#[cfg(cyxia_business_task_services)]
#[path = "signed_business/task_services.rs"]
mod task_services;
#[cfg(cyxia_business_task_services)]
pub(super) use task_services::{
    BBM_PROTECTED_BYTES, GROUP_CPU, LOCK_TICKET_PROTECTED_BYTES, OWNER_CONTEXT_METADATA_BYTES,
};
// Protected D02 policy-boundary accessors for the signed control owner.
#[cfg(cyxia_business_task_services)]
pub(super) use task_services::{d02_target, with_d02};
#[cfg(cyxia_business_task_services)]
pub(super) fn vm_ledger_context() -> bool {
    task_services::owner_context::ledger_context()
}
#[cfg(cyxia_business_task_services)]
pub(in super::super) const VM_TLB_IRQ: u32 = task_services::tlb_requests::IRQ;
#[cfg(all(cyxia_business_task_services, feature = "v0303-native-owner-trial"))]
pub(in super::super) const VM_STOP_IRQ: u32 = task_services::stop_requests::IRQ;
#[cfg(cyxia_business_task_services)]
pub(in super::super) fn register_vm_tlb_cpu(gic: &cyxia_driver_gicv2::Gic, slot: usize) {
    // The bounded VM profile supports four execution targets. Other platform
    // CPU slots may boot, but cannot activate this profile's VM owner.
    if slot >= cyxia_kernel_core::security::memory::transitions::CPU_COUNT {
        return;
    }
    task_services::tlb_requests::register_cpu(gic, slot).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(feature = "v0303-native-owner-trial")]
    task_services::stop_requests::register_cpu(gic, slot).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}
#[cfg(cyxia_business_task_services)]
pub(in super::super) fn handle_vm_tlb_irq(slot: usize) {
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    task_services::tlb_requests::service_current();
}
#[cfg(all(cyxia_business_task_services, feature = "v0303-native-owner-trial"))]
pub(in super::super) fn handle_vm_stop_irq(slot: usize) {
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    task_services::stop_requests::service_current();
}
#[cfg(cyxia_business_task_services)]
fn vm_tlb_gic() -> &'static cyxia_driver_gicv2::Gic {
    super::super::gic()
}
#[cfg(cyxia_file_owner_package)]
#[path = "signed_business/file_owner.rs"]
mod file_owner;
#[cfg(cyxia_file_owner_package)]
#[path = "signed_business/file_owner_budget.rs"]
mod file_owner_budget;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "signed_business/worker_observation.rs"]
mod worker_observation;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) const DYNAMIC_WORKER_OBSERVATION_BYTES: usize = worker_observation::METADATA_BYTES;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "signed_business/file_worker_observation.rs"]
mod file_worker_observation;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) const FILE_WORKER_OBSERVATION_BYTES: usize = file_worker_observation::METADATA_BYTES;
#[cfg(cyxia_file_read_client)]
pub(super) use file_owner::client_read::{
    snapshot_fence as file_snapshot_fence, snapshot_maintenance as file_snapshot_maintenance,
    snapshot_rebind as file_snapshot_rebind, snapshot_writes as file_snapshot_writes,
    stage as stage_file_client,
};
#[cfg(cyxia_file_read_client)]
pub(super) use file_owner::durable::{pending as file_runtime_pending, turn as file_runtime_turn};

/// Remote-only wake targets and progress counters. The complete signed
/// record set, including the resident, is admitted by signed_layout.
pub(super) const BUSINESS_CORES: usize = unified_slots::REMOTE_COUNT;
/// Number of explicit business record rows: the three secondary roots and
/// the resident root. Only remote worker counters and SGIs are three-wide.
pub(super) const BUSINESS_RECORDS: usize = unified_slots::RECORD_COUNT;
const _: () = assert!(BUSINESS_RECORDS == 4);
const _: () = assert!(unified_slots::RECORD_MASK == 0b1111);
// Signed CPU0 budget trace versions 4/5 bind this exact GENERAL thread.
const _: () = assert!(matches!(
    unified_slots::thread_id(0, BUSINESS_THREAD_ID_BASE),
    Some(0x104)
));
const PAGE: usize = 4096;
const IMAGE_BYTES: usize = 64 * 1024;
// The optional helper is owned by the same fixed/managed root, never a new
// allocator. Placement reserves its VA even when an ABI3 root does not map it.
const ROOT_IMAGE_BYTES: usize = IMAGE_BYTES
    + if cfg!(feature = "v0303-native-owner-trial") {
        PAGE
    } else {
        0
    };
const CLOSED: u64 = u64::MAX;
const MAX_SLICE_NS: u64 = 2_000_000;
const EXIT_MARGIN_NS: u64 = 100_000;
// Signed task services reserve extra time within the same D01 charge for
// checked copies, synchronous page-table changes and dispatch settlement.
#[cfg(cyxia_business_task_services)]
const TASK_SERVICE_EXIT_MARGIN_NS: u64 = 500_000;
// The first page-fault / forced-stop turn performs its EL1 stop fence, leaf
// installation and exit bookkeeping inside the same dispatch as the faulting
// EL0. This shared path is covered for the group-parallel trials
// (v0303-group-parallel-trial: arena, fork-vm and epoll builds) and the
// dynamic-channel runtime (dynamic-epoll). The long dynamic-runtime-only
// FILE/thread trials (dynamic-sdk, dynamic-thread) stay on the original
// budget: the extra cap halved their measured progress and timed out the 120s
// case. Reserve a bounded, explicit stop headroom above the unchanged EL0
// slice for those builds. The scheduler's `actual_ns > reserved_ns` check is
// not relaxed; the EL0 wall deadline still comes from MAX_SLICE_NS (see
// task_service_el0_basis), so this reserve can only absorb EL1 stop/mutation
// work and never extends the EL0 slice itself. A signed realtime catalog
// (cyxia_business_realtime) keeps its original reservation; resident-net
// builds keep the original reservation because their network worker branch
// keys on `grant.reserved_ns == MAX_SLICE_NS`.
#[cfg(all(
    any(
        feature = "v0303-group-parallel-trial",
        feature = "v0303-dynamic-channel-trial"
    ),
    not(cyxia_business_realtime),
    not(cyxia_resident_net)
))]
const TASK_SERVICE_STOP_RESERVE_NS: u64 = 750_000;
/// EL0 deadline basis for a task-service turn. The task-service build adds
/// TASK_SERVICE_STOP_RESERVE_NS to the reservation; the timed envelope must
/// stay at the original MAX_SLICE_NS basis, capped by the actual grant so a
/// residual reservation can never extend the slice.
#[cfg(all(
    any(
        feature = "v0303-group-parallel-trial",
        feature = "v0303-dynamic-channel-trial"
    ),
    not(cyxia_business_realtime),
    not(cyxia_resident_net)
))]
const fn task_service_el0_basis(reserved_ns: u64) -> u64 {
    if reserved_ns < MAX_SLICE_NS {
        reserved_ns
    } else {
        MAX_SLICE_NS
    }
}
#[cfg(not(all(
    any(
        feature = "v0303-group-parallel-trial",
        feature = "v0303-dynamic-channel-trial"
    ),
    not(cyxia_business_realtime),
    not(cyxia_resident_net)
)))]
const fn task_service_el0_basis(reserved_ns: u64) -> u64 {
    reserved_ns
}
const HEADROOM_NS: u64 = 5_000_000;
const POLL_NS: u64 = 2_000_000;
const STARTUP_POLL_NS: u64 = 100_000_000;
const BUSINESS_FAULT: u64 = 0x5342_0001;
const PACKAGE: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-package.elf"
));
const SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-package.sig"
));

#[cfg(cyxia_linux_process)]
const LINUX_PACKAGE: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/linux-process.elf"
));
#[cfg(cyxia_linux_process)]
const LINUX_SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/linux-process.sig"
));

pub(super) struct ApprovedPackage {
    #[cfg(feature = "v040-signed-window")]
    window: window_certificate::Certificate,
    config: [u8; 32],
    digest: [u8; 32],
    #[cfg(cyxia_business_realtime)]
    realtime: cyxia_kernel_core::security::realtime::VerifiedRealtime,
    #[cfg(cyxia_linux_process)]
    linux: cyxia_kernel_core::security::startup_catalog_v0199::VerifiedLinuxPackage,
    #[cfg(cyxia_business_task_services)]
    grant: task_services::Grant,
    #[cfg(cyxia_file_owner_package)]
    file_owner: file_owner::ApprovedPackage,
    #[cfg(cyxia_file_read_client)]
    file_client: file_owner::client_read::ApprovedClient,
}

#[cfg(cyxia_file_read_client)]
impl ApprovedPackage {
    pub(super) fn install_file_client(&self) {
        self.file_client.install();
    }
}

#[derive(Clone, Copy)]
pub(super) struct Layout {
    image: u64,
    stack_top: u64,
    #[cfg(cyxia_business_task_services)]
    child: Option<(u64, u64)>,
    #[cfg(cyxia_business_task_services)]
    anonymous: Option<placement::AnonymousRegion>,
    #[cfg(cyxia_file_owner_package)]
    file_owner: Option<(u64, u64)>,
}

#[repr(C, align(4096))]
struct Backing {
    image: [u8; IMAGE_BYTES],
    stack: [u8; ROLE_STACK_BYTES],
    #[cfg(feature = "v0303-native-owner-trial")]
    sigreturn: [u8; PAGE],
    root: Page,
    image_middle: Page,
    stack_middle: Page,
    image_leaf: Page,
    stack_leaf: Page,
}

impl Backing {
    const ZERO: Self = Self {
        image: [0; IMAGE_BYTES],
        stack: [0; ROLE_STACK_BYTES],
        #[cfg(feature = "v0303-native-owner-trial")]
        sigreturn: [0; PAGE],
        root: Page::ZERO,
        image_middle: Page::ZERO,
        stack_middle: Page::ZERO,
        image_leaf: Page::ZERO,
        stack_leaf: Page::ZERO,
    };
}

// All user backing is permanently registered by the linker arena inventory.
// CPU0 owns it through preparation. Only the appointed secondary acquires
// its context and retires its root after the release publication.
#[unsafe(link_section = ".bss.sec_n")]
#[cfg_attr(
    feature = "v020-el1-kaslr",
    unsafe(export_name = "V020_SIGNED_BUSINESS_BACKING")
)]
static mut BACKING: [Backing; BUSINESS_RECORDS] = [const { Backing::ZERO }; BUSINESS_RECORDS];
static mut CONTEXTS: [user::Context; BUSINESS_RECORDS] =
    [const { user::Context::empty() }; BUSINESS_RECORDS];
static mut ROOTS: [Option<fixed_tables::Root>; BUSINESS_RECORDS] = [None; BUSINESS_RECORDS];
static PREPARED: AtomicU64 = AtomicU64::new(0);
static STAGED_EPOCH: AtomicU64 = AtomicU64::new(0);
static PUBLISHED: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(export_name = "V020_SIGNED_BUSINESS_RETIRED")]
static RETIRED: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(export_name = "V020_SIGNED_BUSINESS_RETIRE_REASON")]
static RETIRE_REASON: [AtomicU64; BUSINESS_RECORDS] =
    [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
#[cfg(target_os = "none")]
#[used]
static GENERAL_BUDGET_RECEIPT_DETAIL: [[AtomicU64; 8]; BUSINESS_RECORDS] =
    [const { [const { AtomicU64::new(0) }; 8] }; BUSINESS_RECORDS];
static ACTIVE: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
// The vector captures this while its scratch root is still valid. The exact
// enter call consumes it after user.S has saved the complete user context.
static STOPPED_ROOTS: [AtomicU64; BUSINESS_RECORDS] =
    [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
#[cfg(cyxia_business_task_services)]
const TRACKED_CPUS: usize = cyxia_kernel_core::security::memory::transitions::CPU_COUNT;
#[cfg(cyxia_business_task_services)]
static TRACKED_ACTIVE: [AtomicU64; TRACKED_CPUS] = [const { AtomicU64::new(0) }; TRACKED_CPUS];
#[cfg(cyxia_business_task_services)]
static TRACKED_STOPPED: [AtomicU64; TRACKED_CPUS] = [const { AtomicU64::new(0) }; TRACKED_CPUS];
static IDLE_ARMED: [AtomicBool; BUSINESS_RECORDS] =
    [const { AtomicBool::new(false) }; BUSINESS_RECORDS];
static TURNS: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
// One-attempt foreground gate. Retained stopped records live in the
// settlement mailbox, never in an IRQ-masked retry loop.
const SCHEDULER_HELD: u16 = 1;
// One atomic word carries HELD plus one admission bit per CPU capacity slot.
static SCHEDULER_GATE: AtomicU16 = AtomicU16::new(0);
// The deployment budget below is the pre-existing REF-A53-QEMU-4 candidate:
// one 100 ms window, a 10 ms per-CPU IRQ/maintenance reserve, a 90 ms per-CPU
// business supply, a 70 ms control ceiling and the 360 ms parent total. The
// parent total is an explicit candidate input and is not computed as
// `4 * 90 ms`; the checked constructor only requires it not to exceed the
// checked sum of the per-CPU supplies. The CPU and parallel-permit counts come
// from the fixed business record table. None of these numbers is the final
// F12 authority or a signed deployment.
//
// Owner decision D3 (2026-12-26) accepts `SIGNED_DEPLOYMENT_BUDGET` as this
// branch's owner-approved reference deployment candidate only: not a formal
// freeze, not the sole REF-A53 value, and it closes neither R-02 nor R-03.
const SIGNED_PARENT_BUDGET_NS: u64 = 360_000_000;
const SIGNED_DEPLOYMENT_BUDGET: cyxia_prototype::domains::tasks::DeploymentSchedulingBudget = {
    let Ok(budget) = cyxia_prototype::domains::tasks::DeploymentSchedulingBudget::new(
        cyxia_prototype::domains::WINDOW_NS,
        90_000_000,
        10_000_000,
        70_000_000,
        SIGNED_PARENT_BUDGET_NS,
        unified_slots::RECORD_COUNT as u16,
        unified_slots::RECORD_COUNT as u16,
    ) else {
        panic!("invalid signed business deployment budget")
    };
    budget
};
const SIGNED_PROFILE: cyxia_prototype::domains::tasks::SchedulingProfile =
    match SIGNED_DEPLOYMENT_BUDGET.scheduling_profile() {
        Ok(profile) => profile,
        Err(_) => panic!("invalid signed business scheduling profile"),
    };
const _: () = assert!(SIGNED_PROFILE.window_ns() == cyxia_prototype::domains::WINDOW_NS);
const _: () = assert!(SIGNED_PROFILE.irq_maintenance_reserve_ns() == 10_000_000);
const _: () = assert!(SIGNED_PROFILE.business_budget_ns() == 90_000_000);
const _: () = assert!(SIGNED_PROFILE.control_budget_ns() == 70_000_000);
const _: () = assert!(SIGNED_PROFILE.parent_budget_ns() == SIGNED_PARENT_BUDGET_NS);
const _: () = assert!(SIGNED_DEPLOYMENT_BUDGET.cpu_count() == 4);
const _: () = assert!(SIGNED_DEPLOYMENT_BUDGET.parallel_permits() == 4);
// D02 and the scheduler must observe the same physical registry.
const TASK_CAPACITY: cyxia_contracts::task_capacity::TaskCapacity =
    cyxia_contracts::task_capacity::TaskCapacity::STORAGE;
static mut SCHEDULER: Scheduler = Scheduler::new_with_capacity(SIGNED_PROFILE, TASK_CAPACITY);

pub(super) fn is_live_epoch(epoch: u64) -> bool {
    epoch != 0 && epoch != CLOSED && EPOCH.load(Ordering::Acquire) == epoch
}

pub(super) fn is_staged_epoch(epoch: u64) -> bool {
    epoch != 0
        && STAGED_EPOCH.load(Ordering::Acquire) == epoch
        && EPOCH.load(Ordering::Acquire) == 0
}

#[cfg(cyxia_business_task_services)]
pub(super) fn is_group_child_identity(slot: usize, actor: Identity) -> bool {
    (slot == GROUP_CPU || (cfg!(feature = "v0303-group-parallel-trial") && slot == GROUP_CPU + 1))
        && PUBLISHED.load(Ordering::Acquire) == actor.generation
        && task_services::is_child(actor)
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn is_file_owner_identity(slot: usize, actor: Identity) -> bool {
    file_owner::thread(slot, PUBLISHED.load(Ordering::Acquire))
        == Some(ObjectKey {
            id: actor.id,
            generation: actor.generation,
        })
}

pub(super) fn authorize(
    config: &VerifiedOfflineConfig<'_>,
    prepay: &mut impl FnMut() -> Result<(), Error>,
) -> Result<ApprovedPackage, Error> {
    prepay()?;
    let digest = Sha256::digest(PACKAGE).into();
    startup_catalog::qualify_business_package(config, digest, SIGNATURE)
        .map_err(|_| Error::Denied)?;
    #[cfg(cyxia_business_realtime)]
    let realtime = {
        // One independent bounded verification turn. A package approval or
        // a default Cargo feature never supplies this separate authority.
        prepay()?;
        realtime::authorize(config)?
    };
    #[cfg(cyxia_linux_process)]
    let linux = {
        prepay()?;
        startup_catalog::qualify_linux_package(
            config,
            Sha256::digest(LINUX_PACKAGE).into(),
            LINUX_SIGNATURE,
        )
        .map_err(|_| Error::Denied)?
    };
    #[cfg(all(cyxia_business_task_services, not(cyxia_linux_process)))]
    let group_digest = digest;
    #[cfg(cyxia_linux_process)]
    let group_digest = linux.digest();
    #[cfg(cyxia_file_owner_package)]
    let file_owner = {
        prepay()?;
        file_owner::qualify(config)?
    };
    #[cfg(cyxia_file_read_client)]
    let file_client = {
        prepay()?;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        let client_digest = group_digest;
        #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
        let client_digest = digest;
        file_owner::client_read::qualify(
            config,
            client_digest,
            file_owner.image_digest(),
            #[cfg(feature = "v0303-segmented-runtime-trial")]
            prepay,
        )?
    };
    #[cfg(cyxia_business_task_services)]
    let grant = {
        prepay()?;
        task_services::qualify(config, group_digest)?
    };
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let grant = {
        let mut grant = grant;
        prepay()?;
        grant.qualify_dynamic(config)?;
        grant
    };
    Ok(ApprovedPackage {
        #[cfg(feature = "v040-signed-window")]
        window: {
            prepay()?;
            window_owner::authorize(config.digest(), digest)?
        },
        config: config.digest(),
        digest,
        #[cfg(cyxia_business_realtime)]
        realtime,
        #[cfg(cyxia_linux_process)]
        linux,
        #[cfg(cyxia_business_task_services)]
        grant,
        #[cfg(cyxia_file_owner_package)]
        file_owner,
        #[cfg(cyxia_file_read_client)]
        file_client,
    })
}

pub(super) fn addresses(
    info: &BootInfo,
    policy: &ConfirmedBootPolicy<'_>,
    #[cfg(cyxia_resident_net)] network_entropy: Option<&mut Entropy>,
    checkpoint: &mut impl FnMut() -> Result<(), SvcError>,
) -> Result<[Layout; BUSINESS_RECORDS], Error> {
    const FILE_OWNER_INDEX: usize = BUSINESS_RECORDS + cfg!(cyxia_business_task_services) as usize;
    const LAYOUTS: usize = FILE_OWNER_INDEX + cfg!(cyxia_file_owner_package) as usize;
    const PAIR_DRAW_BYTES: usize = placement::MAX_RANDOM_ATTEMPTS * 16;
    const ANON_DRAW_BYTES: usize = placement::MAX_RANDOM_ATTEMPTS * 8;
    const PAIR_BYTES: usize = LAYOUTS * PAIR_DRAW_BYTES;
    const LAYOUT_DRAW_BYTES: usize =
        PAIR_BYTES + cfg!(cyxia_business_task_services) as usize * ANON_DRAW_BYTES;
    const DYNAMIC_END: usize =
        LAYOUT_DRAW_BYTES + cfg!(feature = "v0303-dynamic-runtime-trial") as usize * 272;
    const DRAW_BYTES: usize = DYNAMIC_END
        + cfg!(feature = "v0303-browser-profile") as usize
            * cyxia_kernel_core::security::network::entropy::INIT_SEED_BYTES;
    let mut randomness = Zeroizing::new([0u8; DRAW_BYTES]);
    let mut standalone = || {
        super::net_entropy::startup_aslr(info, policy.boot_epoch(), &mut randomness[..], || {
            checkpoint().map_err(|_| cyxia_driver_virtio::Error::Busy)
        })
    };
    #[cfg(cyxia_resident_net)]
    if let Some(entropy) = network_entropy {
        checkpoint().map_err(|_| Error::NotReady)?;
        entropy
            .fill_aslr(&mut randomness[..])
            .map_err(|_| Error::NotReady)?;
    } else {
        standalone().map_err(|_| Error::NotReady)?;
    }
    #[cfg(not(cyxia_resident_net))]
    standalone().map_err(|_| Error::NotReady)?;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    task_services::stage_dynamic_entropy(
        policy.boot_epoch(),
        randomness[LAYOUT_DRAW_BYTES..DYNAMIC_END]
            .try_into()
            .map_err(|_| Error::Invalid)?,
    )?;
    #[cfg(feature = "v0303-browser-profile")]
    task_services::browser_profile::stage(
        policy.boot_epoch(),
        randomness[DYNAMIC_END..]
            .try_into()
            .map_err(|_| Error::Invalid)?,
    )?;
    let limits = |index| {
        let offset = index * PAIR_DRAW_BYTES;
        let root_slot = (index < BUSINESS_RECORDS).then(|| record_slot(index));
        #[cfg(feature = "v0303-browser-profile")]
        if root_slot == Some(GROUP_CPU) {
            return placement::select_browser_image_and_stack(
                randomness[offset..offset + PAIR_DRAW_BYTES].as_chunks().0,
                ROOT_IMAGE_BYTES as u64,
            );
        }
        placement::select_image_and_stack(
            randomness[offset..offset + PAIR_DRAW_BYTES].as_chunks().0,
            ROOT_IMAGE_BYTES as u64,
        )
    };
    let layout_at = |index| -> Result<Layout, Error> {
        let root_slot = (index < BUSINESS_RECORDS).then(|| record_slot(index));
        let (image, stack_top) = limits(index)?;
        #[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
        let image = if root_slot == Some(GROUP_CPU) && linux_static::fixed(LINUX_PACKAGE)? {
            linux_static::BASE
        } else {
            image
        };
        Ok(Layout {
            image,
            stack_top,
            #[cfg(cyxia_business_task_services)]
            child: (root_slot == Some(GROUP_CPU))
                .then(|| limits(BUSINESS_RECORDS))
                .transpose()?,
            #[cfg(cyxia_business_task_services)]
            anonymous: (root_slot == Some(GROUP_CPU))
                .then(|| {
                    let geometry = if cfg!(feature = "v0303-browser-runtime-trial") {
                        placement::AnonymousGeometry::BrowserProcess352GiBV2
                    } else if cfg!(feature = "v0303-browser-vm-trial") {
                        placement::AnonymousGeometry::BrowserTrial256GiBV1
                    } else if cfg!(feature = "v0303-vm-table-trial") {
                        placement::AnonymousGeometry::Trial2GiBV1
                    } else {
                        placement::AnonymousGeometry::Legacy2MiB
                    };
                    placement::select_anonymous_region(
                        randomness[PAIR_BYTES..LAYOUT_DRAW_BYTES].as_chunks().0,
                        geometry,
                    )
                })
                .transpose()?,
            #[cfg(cyxia_file_owner_package)]
            file_owner: (root_slot == Some(file_owner::CPU))
                .then(|| limits(FILE_OWNER_INDEX))
                .transpose()?,
        })
    };
    let mut layouts: [Option<Layout>; BUSINESS_RECORDS] = [None; BUSINESS_RECORDS];
    for (index, layout) in layouts.iter_mut().enumerate() {
        *layout = Some(layout_at(index)?);
    }
    Ok(layouts.map(|layout| layout.unwrap_or_else(|| fatal(BUSINESS_FAULT))))
}

fn pa(ptr: *const u8) -> PhysAddr {
    PhysAddr(super::super::phys(ptr as u64))
}

pub(super) const fn has_business_record(slot: usize) -> bool {
    unified_slots::record_of(slot).is_some()
}

/// Resolve a dense CPU slot to its fixed business record index through the
/// explicit record table. `BUSINESS_CORES` is only the RT worker count and is
/// never used as a record bound or lookup stride.
fn business_record(slot: usize) -> usize {
    unified_slots::record_of(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))
}

/// CPU slot owned by explicit business record `record`.
pub(super) fn record_slot(record: usize) -> usize {
    unified_slots::slot_of(record).unwrap_or_else(|| fatal(BUSINESS_FAULT))
}

/// Stable low-byte ASID for a dense CPU slot, from the explicit record table.
fn business_asid(slot: usize) -> u8 {
    unified_slots::asid(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))
}

/// Business dispatch gate per explicit record. The order is record order
/// ([1, 2, 3, 0]) and never derived from the RT worker count.
fn business_gates() -> [&'static cyxia_kernel_core::control_plane::dispatch::Gate; BUSINESS_RECORDS]
{
    core::array::from_fn(|record| {
        let slot = record_slot(record);
        GATES.get(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))
    })
}

// CPU0 stages immutable backing. After publication the executing permit
// protects the current assignment. A pointer alone grants no ownership.
fn backing(index: usize) -> *mut Backing {
    // SAFETY: all callers prove `index < BUSINESS_RECORDS` before use.
    unsafe { addr_of_mut!(BACKING).cast::<Backing>().add(index) }
}

fn encode_tables(
    storage: *mut Backing,
    layout: Layout,
    image_flags: [u32; IMAGE_BYTES / PAGE],
    #[cfg(feature = "v0303-native-owner-trial")] map_sigreturn: bool,
) -> Result<u64, Error> {
    // SAFETY: this record is private to the CPU0 staging path. Descriptors
    // are not visible to an EL0 walker until the whole epoch is published.
    let (root, image_mid, stack_mid, image_l3, stack_l3, image, stack) = unsafe {
        (
            &mut (*storage).root.0,
            &mut (*storage).image_middle.0,
            &mut (*storage).stack_middle.0,
            &mut (*storage).image_leaf.0,
            &mut (*storage).stack_leaf.0,
            addr_of!((*storage).image).cast::<u8>(),
            addr_of!((*storage).stack).cast::<u8>(),
        )
    };
    let stack_va = layout.stack_top - ROLE_STACK_BYTES as u64;
    let top_index = |va: u64| (va >> 30 & 511) as usize;
    let middle_index = |va: u64| (va >> 21 & 511) as usize;
    let leaf_index = |va: u64| (va >> 12 & 511) as usize;
    let image_root_index = top_index(layout.image);
    let stack_root_index = top_index(stack_va);
    if image_root_index == stack_root_index || leaf_index(stack_va) == 0 {
        return Err(Error::Denied);
    }
    root[image_root_index] = pa(image_mid.as_ptr().cast()).0 | 3;
    root[stack_root_index] = pa(stack_mid.as_ptr().cast()).0 | 3;
    image_mid[middle_index(layout.image)] = pa(image_l3.as_ptr().cast()).0 | 3;
    stack_mid[middle_index(stack_va)] = pa(stack_l3.as_ptr().cast()).0 | 3;
    for (index, flags) in image_flags.into_iter().enumerate() {
        if flags == 0 {
            continue;
        }
        let address = image.wrapping_add(index * PAGE);
        if flags & 1 != 0 {
            sync_code(address as u64, PAGE);
        }
        install_page(
            &mut image_l3[index],
            pa(address),
            flags & 2 != 0,
            flags & 1 != 0,
        )?;
    }
    #[cfg(feature = "v0303-native-owner-trial")]
    if map_sigreturn {
        let code = unsafe { addr_of!((*storage).sigreturn).cast::<u8>() };
        sync_code(code as u64, PAGE);
        install_page(&mut image_l3[IMAGE_BYTES / PAGE], pa(code), false, true)?;
    }
    for i in 0..ROLE_STACK_BYTES / PAGE {
        install_page(
            &mut stack_l3[leaf_index(stack_va) + i],
            pa(stack.wrapping_add(i * PAGE)),
            true,
            false,
        )?;
    }
    tlbi();
    Ok(pa(root.as_ptr().cast()).0)
}

fn install_page(slot: &mut u64, frame: PhysAddr, write: bool, exec: bool) -> Result<(), Error> {
    use crate::machine::kernel_address::PageAliases;

    let permissions = PagePermissions::new(write, exec).map_err(|_| Error::Denied)?;
    let aliases = PageAliases::for_page(frame.0);
    let kernel_leaf = |writable| {
        let p = PagePermissions::new(writable, false).map_err(|_| Error::Denied)?;
        mmu::encode_leaf(frame, p, mmu::MemoryAttr::Normal).map_err(|_| Error::Denied)
    };
    let user_leaf = mmu::encode_user_leaf(frame, write, exec).map_err(|_| Error::Denied)?;
    let published = if write { 0 } else { kernel_leaf(false)? };
    // SAFETY: the loader exclusively owns the page until publication and
    // has already synchronized any instruction bytes to the point of unification.
    if unsafe { aliases.read() } != Some(kernel_leaf(true)?) || *slot != 0 {
        return Err(Error::Denied);
    }
    unsafe { aliases.write(0) };
    if !write {
        tlbi();
        unsafe { aliases.write(published) };
    }
    *slot = user_leaf;
    let observed = unsafe { aliases.read() }.ok_or(Error::Denied)?;
    mmu::checked_private_role_leaf(frame, permissions, *slot, observed).map_err(|_| Error::Denied)
}

fn stage_package(
    storage: *mut Backing,
    package: &ApprovedPackage,
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    stage_isolated_pie(storage, PACKAGE, package.digest, layout, args, binding)
}

fn stage_isolated_pie(
    storage: *mut Backing,
    package: &[u8],
    digest: [u8; 32],
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    stage_pie_with_stack(
        storage,
        package,
        digest,
        layout,
        args,
        binding,
        false,
        #[cfg(feature = "v0303-native-owner-trial")]
        None,
    )
}

fn stage_pie_with_stack(
    storage: *mut Backing,
    package: &[u8],
    digest: [u8; 32],
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
    linux_stack: bool,
    #[cfg(feature = "v0303-native-owner-trial")] owner_profile: Option<
        cyxia_kernel_core::security::startup_catalog_v0199::VerifiedNativeOwnerRuntime,
    >,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    if linux_stack && !cfg!(cyxia_linux_process) {
        return Err(Error::Denied);
    }
    let valid = placement::validate_image_and_stack(
        layout.image,
        layout.stack_top,
        ROOT_IMAGE_BYTES as u64,
    );
    #[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
    let fixed = linux_stack && linux_static::fixed(package)?;
    #[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
    let valid = if fixed {
        layout.image == linux_static::BASE && placement::validate_stack(layout.stack_top)
    } else {
        valid
    };
    if !valid {
        return Err(Error::Denied);
    }
    // Prove all five exact-purpose pages are zero and still writable before
    // taking any mutable reference to this Backing. A sealed or partially
    // encoded retry fails here, before it can touch protected image/table data.
    let staging =
        with_fixed_table_ledger(|ledger| fixed_tables::Staging::prepare(storage, binding, ledger))
            .map_err(|_| Error::Denied)?;
    let _load = super::role_loader::PACKAGE_LOAD.acquire()?;
    // SAFETY: boot's serial CPU0 loader owns this registered scratch buffer.
    let scratch = unsafe { &mut *addr_of_mut!(COPY_BUFFER.0) };
    let input = scratch.get_mut(..package.len()).ok_or(Error::Invalid)?;
    input.copy_from_slice(package);
    let result = (|| {
        #[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
        if fixed {
            // SAFETY: the ledger above granted exclusive CPU0 staging of these
            // disjoint, unpublished ranges. Publish only after a full preflight.
            let staged = unsafe {
                linux_static::stage(
                    input,
                    digest,
                    &mut (*storage).image,
                    &mut (*storage).stack,
                    layout.stack_top,
                )?
            };
            let mut context = user::Context::empty();
            context.pc = staged.pc;
            context.sp = staged.sp;
            encode_tables(storage, layout, staged.flags)?;
            let tables = with_fixed_table_ledger(|ledger| staging.seal(ledger))
                .map_err(|_| Error::Denied)?;
            return Ok((context, tables));
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        let pie = if let Some(profile) = owner_profile {
            if !linux_stack || profile.package_digest() != digest {
                return Err(Error::Denied);
            }
            PieImage::parse_verified_native_owner(input, digest, profile.execution_model())?
        } else {
            PieImage::parse_verified(input, digest)?
        };
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        let pie = PieImage::parse_verified(input, digest)?;
        // This profile only accepts statically self-relative packages. No
        // unbound relocations, dynamic symbols or loaders are consumed.
        let mut flags = [0u32; IMAGE_BYTES / PAGE];
        // SAFETY: CPU0 has the only access to this unpublished record.
        let image = unsafe { &mut *addr_of_mut!((*storage).image) };
        #[cfg(feature = "v0303-native-owner-trial")]
        pie.stage_native_owner_image(
            image,
            layout.image,
            layout.image,
            layout.image + IMAGE_BYTES as u64,
        )?;
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        pie.stage_private_image(
            image,
            layout.image,
            layout.image,
            layout.image + IMAGE_BYTES as u64,
            &[],
        )?;
        for segment in pie.loads[..pie.load_count].iter().flatten() {
            let start = (segment.virtual_address / PAGE as u64) as usize;
            let end =
                (segment.virtual_address + segment.memory_bytes).div_ceil(PAGE as u64) as usize;
            flags[start..end].fill(segment.flags);
        }
        if let Some((start, bytes)) = pie.relro {
            let end = (start + bytes).div_ceil(PAGE as u64) as usize;
            flags[(start / PAGE as u64) as usize..end].fill(4);
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        let vdso = if owner_profile.is_some() {
            // The loader still owns the unpublished RW/NX page. encode_tables
            // synchronizes instructions and removes its writable alias before
            // publishing the exact RX leaf or the root's seal token.
            unsafe {
                (*storage)
                    .sigreturn
                    .copy_from_slice(&cyxia_posix::signal::vdso_image::IMAGE);
            }
            layout.image + IMAGE_BYTES as u64
        } else {
            0
        };
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        let vdso = 0u64;
        let stack = unsafe { &mut *addr_of_mut!((*storage).stack) };
        let mut context = user::Context::empty();
        context.pc = layout.image + pie.entry;
        if linux_stack {
            // This bounded static-PIE slice has no argv/env or interpreter.
            // Linux argc/argv/envp/auxv are on the aligned EL0 stack;
            // native capability bootstrap bytes are never exposed to it.
            stack.fill(0);
            #[cfg(feature = "v0303-native-owner-trial")]
            {
                context.tpidr_el0 =
                    pie.initialize_native_tls(stack, layout.stack_top - ROLE_STACK_BYTES as u64)?;
            }
            let words = [0u64, 0, 0, 6, PAGE as u64, 9, context.pc, 33, vdso, 0, 0, 0];
            let start = stack
                .len()
                .checked_sub(words.len() * 8)
                .ok_or(Error::Invalid)?;
            for (word, out) in words.iter().zip(stack[start..].chunks_exact_mut(8)) {
                out.copy_from_slice(&word.to_le_bytes());
            }
            context.sp = layout.stack_top - (words.len() * 8) as u64;
        } else {
            let stack = stage_spawn_args(stack, layout.stack_top - ROLE_STACK_BYTES as u64, args)
                .map_err(|_| Error::Invalid)?;
            context.sp = stack.sp;
            context.regs[0] = stack.x0;
            context.regs[1] = stack.x1;
        }
        encode_tables(
            storage,
            layout,
            flags,
            #[cfg(feature = "v0303-native-owner-trial")]
            {
                owner_profile.is_some()
            },
        )?;
        let tables =
            with_fixed_table_ledger(|ledger| staging.seal(ledger)).map_err(|_| Error::Denied)?;
        Ok((context, tables))
    })();
    scratch.fill(0);
    result
}

// A signed boot has immutable dense-slot / MPIDR bindings. Even a scalar
// ABI3 task requires the complete user.S context format on its target.
fn context_cpu(slot: usize) -> Option<crate::smp::cpu_inventory::BootCpu> {
    let mpidr = AFFINITIES.get(slot)?.load(Ordering::Acquire);
    CPU_FACTS.context(slot, mpidr)
}

// Scheduler::dispatch additionally rejects quarantined CPUs and rechecks
// task affinity, credit and ownership under its exclusive gate. The
// resident passes general=true at a safe local boundary for either class.
pub(super) fn signed_layout(epoch: u64, general: bool) -> CpuLayout {
    let live = EPOCH.load(Ordering::Acquire);
    let online = ONLINE.load(Ordering::Acquire);
    let capacity = (1u64 << cyxia_contracts::CPU_CAPACITY) - 1;
    let denied = CpuLayout {
        business_mask: 0,
        healthy_mask: 0,
        generation: epoch,
    };
    if epoch == 0
        || epoch > cyxia_kernel_core::control_plane::dispatch::MAX_GENERATION
        || online & !capacity != 0
        || cpu::exception_admission_closed()
        || (live != 0 && live != epoch)
    {
        return denied;
    }
    let mut healthy = 0;
    let mut enabled = 0;
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    for slot in unified_slots::RECORD_SLOTS {
        let bit = 1u64 << slot;
        if online & bit != 0 && context_cpu(slot).is_some() {
            healthy |= bit;
        }
        let view = GATES[slot].view();
        if view.enabled && view.token == Some(token) {
            enabled |= bit;
        }
    }
    let stopped = STOPPED.load(Ordering::Acquire);
    let retired = RETIRED.load(Ordering::Acquire);
    let healthy_mask = healthy & !(stopped | retired);
    let business_mask = if live == 0 {
        // Staging only validates initial placements. No dispatch
        // can acquire a permit before publication. Never reuse this path
        // during shutdown or from a worker.
        if !on_signed_cpu(0) || PUBLISHED.load(Ordering::Acquire) != 0 {
            return denied;
        }
        let records = if general {
            unified_slots::RECORD_MASK
        } else {
            unified_slots::REMOTE_MASK
        };
        healthy_mask & records
    } else {
        // Only slots with sealed records can publish a preparation bit.
        // A wider physical inventory is legal, a fabricated record is not.
        let prepared = PREPARED.load(Ordering::Acquire);
        if prepared & !unified_slots::RECORD_MASK != 0 {
            return denied;
        }
        let facts = unified_slots::Qualification {
            online,
            healthy,
            enabled,
            stopped,
            retired,
            prepared,
            published: PUBLISHED.load(Ordering::Acquire),
        };
        facts.admitted(epoch, general)
    };
    // The service roster only proposes CPUs. Apply the same protected
    // admission as process creation to both staged and published layouts.
    let eligibility = cyxia_kernel_core::security::process::BusinessAdmission {
        generation: epoch,
        online,
        healthy,
        admitted: business_mask,
        draining: stopped,
        quarantined: retired,
    };
    let observed = EPOCH.load(Ordering::Acquire);
    if observed != live {
        return denied;
    }
    let current = if live == 0 { epoch } else { observed };
    let business_mask = eligibility.eligible_mask(current, unified_slots::RECORD_MASK);
    CpuLayout {
        business_mask,
        healthy_mask,
        generation: epoch,
    }
}

pub(super) fn layout(epoch: u64) -> CpuLayout {
    signed_layout(epoch, false)
}

fn cpu0_general_facts(epoch: u64) -> bool {
    epoch != 0 && epoch != CLOSED && on_signed_cpu(0)
}

/// Only the resident CPU can admit a local turn, at staging or after
/// proving the protected foreground has reached a stopped boundary.
fn cpu0_general_layout(epoch: u64) -> Option<CpuLayout> {
    if !cpu0_general_facts(epoch) {
        return None;
    }
    let placement = signed_layout(epoch, true);
    (placement.business_mask & 1 != 0).then_some(placement)
}

/// Temporary CPU0 layout for the pre-publication staging/validation phase.
/// Before `EPOCH` is released no dispatch or protected resident/control/
/// recovery/settlement work can be in flight, and both entry/settlement
/// mailboxes and the scheduler must still be empty.
fn cpu0_general_prepublication_layout(epoch: u64) -> Option<CpuLayout> {
    // No scheduler credit can exist before publication (`EPOCH == 0`), and
    // the caller may already hold the one scheduler gate to validate the
    // initial placement, so this path must not recursively acquire it.
    if EPOCH.load(Ordering::Acquire) != 0
        || RETIRED.load(Ordering::Acquire) & 1 != 0
        || !cpu0_entry_quiescent()
        || !cpu0_settlement_quiescent()
    {
        return None;
    }
    cpu0_general_layout(epoch)
}

/// Temporary CPU0 layout for one validated, bounded resumed turn. Requires a
/// live generation, the whole-round quiescent boundary (resident role/capture,
/// tracked entries, settlement, entry mailboxes, scheduler credit and the
/// retired bit) plus the CPU online/healthy/affinity facts above.
fn cpu0_general_turn_layout(epoch: u64) -> Option<CpuLayout> {
    if !is_live_epoch(epoch)
        || RETIRED.load(Ordering::Acquire) & 1 != 0
        || !super::signed_resident::cpu0_general_quiescent()
        || !cpu0_entry_quiescent()
        || !cpu0_settlement_quiescent()
        || !cpu0_dispatch_quiescent()
    {
        return None;
    }
    cpu0_general_layout(epoch)
}

fn thread(cpu: usize, epoch: u64) -> ObjectKey {
    // The ordinary business namespace is distinct from privileged role ids.
    let id = unified_slots::thread_id(cpu, BUSINESS_THREAD_ID_BASE)
        .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    ObjectKey {
        id,
        generation: epoch,
    }
}

fn try_claim_settlement_scheduler() -> bool {
    // Bit zero owns the scheduler; the other used bits reserve admission
    // for retained settlement slots. Existing stopped work can still apply
    // its own receipt. A concurrent mailbox reservation or release must
    // survive the claim, but cannot force this worker to wake CPU0. Only
    // test/set the ownership bit. A busy owner still gets no retry.
    #[cfg(feature = "scheduler-gate-probe")]
    let attempt_ns = now_ns();
    let state = SCHEDULER_GATE.load(Ordering::Relaxed);
    let claimed = state & SCHEDULER_HELD == 0
        && SCHEDULER_GATE.fetch_or(SCHEDULER_HELD, Ordering::Acquire) & SCHEDULER_HELD == 0;
    #[cfg(feature = "scheduler-gate-probe")]
    scheduler_gate_probe::attempt(cpu::registered_slot(), attempt_ns, claimed);
    claimed
}

fn try_claim_scheduler() -> bool {
    // The ordinary CAS is also the admission linearization point. A stopped
    // peer reserves its bit before publishing its mailbox, so a stale empty
    // scan cannot admit work after that reservation. Already admitted access
    // is not revoked by this gate.
    #[cfg(feature = "scheduler-gate-probe")]
    let attempt_ns = now_ns();
    let claimed = !settlement::occupied()
        && SCHEDULER_GATE
            .compare_exchange(0, SCHEDULER_HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
    #[cfg(feature = "scheduler-gate-probe")]
    scheduler_gate_probe::attempt(cpu::registered_slot(), attempt_ns, claimed);
    claimed
}

pub(super) fn try_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> Option<T> {
    if !try_claim_scheduler() {
        return None;
    }
    Some(access_scheduler(access))
}

fn access_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> T {
    // SAFETY: foreground code has acquired HELD. IRQs never enter this gate,
    // and no closure retains a reference to the scheduler after returning.
    let scheduler = unsafe { &mut *addr_of_mut!(SCHEDULER) };
    let run = || access(scheduler);
    #[cfg(feature = "v040-time-quality-candidate")]
    let result = {
        let mut end = None;
        let result = V040_SIGNED_SCHEDULER_OBSERVATIONS.measure(
            || {
                let epoch = EPOCH.load(Ordering::Acquire);
                end = super::role_loader::read_clock_quality_v3()
                    .ok()
                    .filter(|_| is_live_epoch(epoch))
                    .and_then(|read| read.in_signed_boot(epoch, timer::USES_VIRTUAL_COUNTER));
                end
            },
            run,
        );
        // SAFETY: only this gate owner touches the private interval. Reuse
        // the exit reading and project the full roster, even on a worker.
        let observation = unsafe { &mut *addr_of_mut!(CAPACITY_OBSERVATION) };
        let sample = observation.sample(scheduler, end, || {
            let epoch = EPOCH.load(Ordering::Acquire);
            if !is_live_epoch(epoch) || PUBLISHED.load(Ordering::Acquire) != epoch {
                return None;
            }
            let roster = signed_layout(epoch, true);
            is_live_epoch(epoch).then_some(roster)
        });
        V040_SIGNED_BUSINESS_COMMITMENT.store(sample, Ordering::Relaxed);
        result
    };
    #[cfg(not(feature = "v040-time-quality-candidate"))]
    let result = run();
    release_scheduler();
    result
}

fn release_scheduler() {
    SCHEDULER_GATE.fetch_and(!SCHEDULER_HELD, Ordering::Release);
    #[cfg(feature = "scheduler-gate-probe")]
    scheduler_gate_probe::release(cpu::registered_slot(), now_ns());
    if settlement::pending() {
        signal_scheduler_event();
    }
}

fn signal_scheduler_event() {
    // Publish a wake hint. It is neither scheduler credit nor stop evidence;
    // foreground polling also covers a CPU that is asleep in WFI.
    unsafe { core::arch::asm!("dsb ishst", "sev", options(nostack)) };
}

fn scheduler_terminal_check() {
    if cpu::exception_admission_closed() {
        fatal(BUSINESS_FAULT);
    }
}

// SMP publishes a unique, boot-first MPIDR table before releasing the workers.
// Only the dense slot indexes a mask. Compare the full affinity on this CPU.
fn on_signed_cpu(slot: usize) -> bool {
    slot < AFFINITIES.len()
        && unified_slots::record_of(slot).is_some()
        && cpu::registered_slot() == Some(slot)
        && ONLINE.load(Ordering::Acquire) & (1u64 << slot) != 0
        && AFFINITIES[slot].load(Ordering::Acquire) == cpu::affinity()
}

pub(super) fn prepare(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
    slot: usize,
    addresses: Layout,
) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    let slot_is_signed = unified_slots::record_of(slot).is_some();
    if !on_signed_cpu(0)
        || !slot_is_signed
        || epoch == CLOSED
        || !policy.matches_config_digest(package.config)
        || EPOCH.load(Ordering::Acquire) != 0
    {
        return Err(Error::Denied);
    }
    let bit = 1 << slot;
    let placement = if slot == 0 {
        cpu0_general_prepublication_layout(epoch).ok_or(Error::Denied)?
    } else {
        let placement = layout(epoch);
        if placement.business_mask & placement.healthy_mask & bit == 0 {
            return Err(Error::Denied);
        }
        placement
    };
    if PREPARED.load(Ordering::Acquire) & bit != 0 {
        return Err(Error::Stale);
    }
    #[cfg(cyxia_business_realtime)]
    let realtime_contract = {
        let digest = package.digest;
        #[cfg(cyxia_linux_process)]
        let digest = if slot == GROUP_CPU {
            package.linux.digest()
        } else {
            digest
        };
        use crate::smp::realtime::policy::{self, Admitted, Request, Root};
        #[cfg(cyxia_linux_process)]
        let linux = slot == GROUP_CPU;
        #[cfg(not(cyxia_linux_process))]
        let linux = false;
        let root = Root {
            roster: &package.realtime,
            config: package.config,
            image: digest,
            selector: slot as u16,
            linux,
            minimum_turn_ns: native_turn::NATIVE_TURN_NS,
            #[cfg(cyxia_completion_supply)]
            completion_ns: completion_supply::admission_completion_ns(),
            #[cfg(not(cyxia_completion_supply))]
            completion_ns: 0,
        };
        // One ordinary root, one receipt. Only a direct platform reservation
        // can install a serial domain; a catalog cannot consume that ledger.
        match policy::select::<1, 1, BUSINESS_RECORDS>(Request::Catalog(root))
            .map_err(|_| Error::Denied)?
        {
            Admitted::General => None,
            Admitted::Soft(contract) => Some(contract),
            Admitted::Serial(_) => return Err(Error::Denied),
        }
    };
    // Reject impossible promises before staging page tables, binding file
    // clients or preparing task services. The boot owner serializes this
    // phase; the scheduler still checks the actual placement and contract.
    let budget_ns = SIGNED_PROFILE.business_budget_ns();
    // Preserve headroom for measured settlement on every execution CPU,
    // including the resident. The signed RT budget must still fit this cap.
    #[cfg(cyxia_completion_supply)]
    let budget_ns = {
        let remaining = completion_supply::admission_budget_ns(budget_ns);
        if remaining == 0 {
            return Err(Error::Exhausted);
        }
        remaining
    };
    #[cfg(cyxia_resident_net)]
    let budget_ns = if network_worker::owns_slot(slot) && network_worker::staged(epoch) {
        budget_ns
            .checked_sub(network_worker::BUDGET_NS)
            .ok_or(Error::Exhausted)?
    } else {
        budget_ns
    };
    #[cfg(cyxia_business_task_services)]
    let budget_ns = if slot == GROUP_CPU
        || (cfg!(feature = "v0303-group-parallel-trial") && slot == GROUP_CPU + 1)
    {
        // Every non-root arena context is admitted on CPU3. Leave room for
        // the signed finite context inventory before promising this worker's
        // share; one child reserve would strand the next live descendant.
        // CPU2 retains its original reserve for the independent-child path.
        let child_slots = 1u64;
        #[cfg(feature = "v0303-group-arena-trial")]
        let child_slots = if slot == GROUP_CPU + 1 {
            u64::from(
                package
                    .grant
                    .native_owner_profile()
                    .max_contexts()
                    .checked_sub(1)
                    .ok_or(Error::Invalid)?,
            )
        } else {
            child_slots
        };
        let child_reserve = package
            .grant
            .child_budget_ns
            .checked_mul(child_slots)
            .ok_or(Error::Exhausted)?;
        budget_ns
            .checked_sub(child_reserve)
            .ok_or(Error::Exhausted)?
    } else {
        budget_ns
    };
    #[cfg(cyxia_file_owner_package)]
    let budget_ns = if slot == file_owner::CPU {
        budget_ns
            .checked_sub(package.file_owner.budget_ns())
            .ok_or(Error::Exhausted)?
    } else {
        budget_ns
    };
    // Split before admission. Existing child, FILE and completion promises
    // retain their full budgets, and no published grant changes size.
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    let (budget_ns, role_supply) = {
        #[cfg(cyxia_business_realtime)]
        let general = realtime_contract.is_none();
        #[cfg(not(cyxia_business_realtime))]
        let general = true;
        role_worker::split(slot, general, budget_ns)
    };
    // Every enabled owner has reserved from the same candidate ceiling. A
    // zero remainder must fail before registering or admitting an ordinary
    // group; it is not an independent service-supply guarantee.
    if budget_ns == 0 {
        return Err(Error::Exhausted);
    }
    #[cfg(cyxia_business_realtime)]
    if realtime_contract.is_some_and(|contract| contract.budget_ns > budget_ns) {
        return Err(Error::Denied);
    }
    let storage = backing(business_record(slot));
    let args = &[][..];
    #[cfg(cyxia_file_read_client)]
    let file_args;
    #[cfg(cyxia_file_read_client)]
    let args = if slot == file_owner::CPU && !cfg!(feature = "v0303-dynamic-runtime-trial") {
        file_args = file_owner::client_read::bootstrap(epoch)?;
        &file_args[..]
    } else {
        args
    };
    #[cfg(cyxia_business_task_services)]
    let bootstrap;
    #[cfg(cyxia_business_task_services)]
    let args = if slot == GROUP_CPU {
        bootstrap = package.grant.bootstrap(epoch)?;
        &bootstrap[..]
    } else {
        args
    };
    let task = thread(slot, epoch);
    let binding = fixed_tables::Binding {
        actor: Identity {
            id: task.id,
            generation: task.generation,
        },
        epoch,
        slot,
        asid: business_asid(slot),
    };
    #[cfg(cyxia_linux_process)]
    let (context, tables) = if slot == GROUP_CPU {
        stage_pie_with_stack(
            storage,
            LINUX_PACKAGE,
            package.linux.digest(),
            addresses,
            &[],
            binding,
            true,
            #[cfg(feature = "v0303-native-owner-trial")]
            Some(package.grant.native_owner_profile()),
        )?
    } else {
        stage_package(storage, package, addresses, args, binding)?
    };
    #[cfg(not(cyxia_linux_process))]
    let (context, tables) = stage_package(storage, package, addresses, args, binding)?;
    #[cfg(cyxia_file_read_client)]
    if slot == file_owner::CPU && !cfg!(feature = "v0303-dynamic-runtime-trial") {
        let client = task;
        let root = pa(unsafe { addr_of!((*storage).root).cast() }).0;
        file_owner::client_read::bind_client(
            epoch,
            file_owner::StoppedStack::new(
                storage,
                addresses.stack_top,
                root,
                Identity {
                    id: client.id,
                    generation: client.generation,
                },
                business_asid(slot),
            ),
            &context,
        )?;
    }
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if slot == GROUP_CPU {
        let root = pa(unsafe { addr_of!((*storage).root).cast() }).0;
        file_owner::client_read::bind_runtime_client(
            epoch,
            file_owner::StoppedStack::new(
                storage,
                addresses.stack_top,
                root,
                binding.actor,
                binding.asid,
            ),
            &package.grant.dynamic_profile()?,
        )?;
    }
    let ordinary_group = ObjectKey {
        id: BUSINESS_THREAD_ID_BASE,
        generation: epoch,
    };
    let group = ordinary_group;
    #[cfg(cyxia_business_task_services)]
    let group = if slot == GROUP_CPU {
        task_services::prepare(
            policy,
            package.grant,
            addresses,
            storage,
            tables,
            // Stable process Context storage remains the same across CPUs.
            unsafe {
                addr_of_mut!(CONTEXTS)
                    .cast::<user::Context>()
                    .add(business_record(slot))
            },
            #[cfg(cyxia_linux_process)]
            package.linux,
        )?;
        package.grant.group(epoch)
    } else {
        group
    };
    try_scheduler(|scheduler| {
        #[cfg(feature = "v040-signed-window")]
        // SAFETY: try_scheduler exclusively owns the scheduler and supply.
        if !unsafe { window_owner::stage(package.window) } {
            return Err(cyxia_prototype::domains::Error::Conflict);
        }
        if PREPARED.load(Ordering::Relaxed) == 0 {
            scheduler.register_group(ordinary_group)?;
        }
        if group != ordinary_group {
            scheduler.register_group(group)?;
        }
        let spec = ThreadSpec {
            key: task,
            group,
            cpu: slot as u16,
            allowed_mask: if cfg!(cyxia_mobile_roots) {
                unified_slots::RECORD_MASK
            } else {
                bit
            },
            minimum_ns: 0,
            budget_ns,
        };
        #[cfg(cyxia_business_realtime)]
        if let Some(contract) = realtime_contract {
            return scheduler.stage_realtime(spec, contract, placement, now_ns());
        }
        scheduler.admit(spec, placement, now_ns())
    })
    .ok_or(Error::Busy)?
    .map_err(|_| Error::Denied)?;
    publish_prepared_context(slot, bit, context, tables)?;
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    if role_supply {
        role_worker::stage(slot);
    }
    Ok(())
}

fn publish_prepared_context(
    slot: usize,
    bit: u64,
    context: user::Context,
    tables: fixed_tables::Root,
) -> Result<(), Error> {
    // SAFETY: CPU0 is the only writer before the epoch is opened. D01
    // admission succeeded before this initialized context is transferred.
    let record = business_record(slot);
    unsafe {
        addr_of_mut!(CONTEXTS)
            .cast::<user::Context>()
            .add(record)
            .write(context);
        addr_of_mut!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(record)
            .write(Some(tables));
    };
    #[cfg(feature = "v0303-group-arena-trial")]
    if slot == GROUP_CPU {
        task_services::install_prepared_root_context()?;
    }
    PREPARED.fetch_or(bit, Ordering::Release);
    Ok(())
}

#[cfg(cyxia_business_task_services)]
pub(super) fn prepare_group_child(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
) -> Result<(), Error> {
    task_services::prepare_child(policy, package)
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn prepare_file_owner(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
    layouts: [Layout; BUSINESS_RECORDS],
) -> Result<(), Error> {
    let base = layouts[business_record(file_owner::CPU)];
    let (image, stack_top) = base.file_owner.ok_or(Error::Invalid)?;
    file_owner::prepare(
        policy,
        &package.file_owner,
        Layout {
            image,
            stack_top,
            ..base
        },
    )?;
    file_owner_budget::configure(
        policy.boot_epoch(),
        policy
            .file_service_generation()
            .map_err(|_| Error::Denied)?,
        package.file_owner.budget_ns(),
    );
    Ok(())
}

/// Resolve the immutable actor that actually received this root. A CPU
/// number alone is never evidence that a task was prepared or published.
fn prepared_root(slot: usize, epoch: u64) -> Option<(fixed_tables::Root, ObjectKey)> {
    if unified_slots::record_of(slot).is_none()
        || PREPARED.load(Ordering::Acquire) & (1 << slot) == 0
    {
        return None;
    }
    // SAFETY: CPU0 initialized this element before releasing its PREPARED
    // bit. The token is Copy and never rewritten, including during teardown.
    // Reading the seal grants no access to a context or to table contents.
    let record = business_record(slot);
    let root = unsafe {
        addr_of!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(record)
            .read()
    }?;
    let actor = root.business_actor(slot, epoch)?;
    Some((
        root,
        ObjectKey {
            id: actor.id,
            generation: actor.generation,
        },
    ))
}

/// The original publication outlives EPOCH closure. Do not shrink this
/// handoff set because a gate closed, a worker retired or went offline.
pub(super) fn published_recovery_writers() -> u64 {
    if PUBLISHED.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PREPARED.load(Ordering::Acquire) & unified_slots::RECORD_MASK & !1
}

pub(super) fn is_root_identity(slot: usize, actor: Identity) -> bool {
    // A stopped turn can still be reporting after close. Use the original
    // publication, while refusing an old generation or a retired writer.
    if unified_slots::record_of(slot).is_none() {
        return false;
    }
    let epoch = PUBLISHED.load(Ordering::Acquire);
    #[cfg(cyxia_mobile_roots)]
    let logical = pool::home(slot);
    #[cfg(not(cyxia_mobile_roots))]
    let logical = slot;
    epoch != 0
        && epoch != CLOSED
        && actor.generation == epoch
        && prepared_root(logical, epoch).is_some_and(|(_, key)| {
            key.id == actor.id
                && key.generation == actor.generation
                && RETIRED.load(Ordering::Acquire) & (1 << slot) == 0
        })
}

// Cold publication requires every proposed home to exist. Additional
// online slots may have a boot identity but receive no record or authority.
fn staging_inventory_valid() -> bool {
    let online = ONLINE.load(Ordering::Acquire);
    if online >> AFFINITIES.len() != 0
        || online & unified_slots::RECORD_MASK != unified_slots::RECORD_MASK
    {
        return false;
    }
    for (i, slot) in AFFINITIES.iter().enumerate() {
        if online & (1 << i) == 0 {
            continue;
        }
        let affinity = slot.load(Ordering::Acquire);
        if affinity == u64::MAX
            || AFFINITIES[..i].iter().enumerate().any(|(j, prior)| {
                online & (1 << j) != 0 && prior.load(Ordering::Acquire) == affinity
            })
        {
            return false;
        }
    }
    true
}

pub(super) fn seal_prepared(policy: &ConfirmedBootPolicy<'_>) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if !on_signed_cpu(0)
        || !staging_inventory_valid()
        || epoch == 0
        || epoch == CLOSED
        || PREPARED.load(Ordering::Acquire) != unified_slots::RECORD_MASK
        || STAGED_EPOCH.load(Ordering::Acquire) != 0
        || EPOCH.load(Ordering::Acquire) != 0
    {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_business_task_services)]
    if !task_services::prepared(epoch) {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_file_owner_package)]
    if !file_owner::prepared(epoch) {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_resident_net)]
    if network_worker::staged(epoch) {
        try_scheduler(|scheduler| network_worker::admit(scheduler, layout(epoch)))
            .ok_or(Error::Busy)??;
    }
    STAGED_EPOCH.store(epoch, Ordering::Release);
    Ok(())
}

pub(super) fn open(policy: &ConfirmedBootPolicy<'_>) -> Result<u64, Error> {
    let epoch = policy.boot_epoch();
    if !on_signed_cpu(0)
        || !is_staged_epoch(epoch)
        || !staging_inventory_valid()
        || PREPARED.load(Ordering::Acquire) != unified_slots::RECORD_MASK
        || cpu::exception_admission_closed()
    {
        return Err(Error::Denied);
    }
    if signed_control::native_active() && signed_control::startup_ready(epoch, now_ns())?.is_none()
    {
        return Err(Error::NotReady);
    }
    #[cfg(cyxia_business_realtime)]
    // Carry just the identities from the immutable seals checked below.
    // The roster is local to this publication and cannot survive a retry.
    let mut routes = realtime_routes()?.map(|target| (target, None));
    // This boot owner is the sole writer until EPOCH is released. Recheck
    // every GENERAL and RT reservation before opening ANY gate. The current
    // signed profile binds each root to the worker holding its context.
    try_scheduler(|scheduler| {
        for slot in unified_slots::RECORD_SLOTS {
            let placement = if slot == 0 {
                // Revalidate the narrow CPU0 GENERAL admission state before
                // the shared publication. No resident work is in flight yet.
                cpu0_general_prepublication_layout(epoch).ok_or(Error::Denied)?
            } else {
                layout(epoch)
            };
            let (_, task) = prepared_root(slot, epoch).ok_or(Error::Denied)?;
            scheduler
                .check_initial_placement(
                    task,
                    slot,
                    if cfg!(cyxia_mobile_roots) {
                        unified_slots::RECORD_MASK
                    } else {
                        1 << slot
                    },
                    placement,
                )
                .map_err(|_| Error::Denied)?;
            #[cfg(cyxia_business_realtime)]
            {
                routes[business_record(slot)].1 = Some(task);
            }
        }
        #[cfg(feature = "v0303-domain-budget-trial")]
        scheduler_domain::attach(scheduler, epoch)?;
        #[cfg(feature = "v040-signed-window")]
        // SAFETY: the gate is exclusive and EPOCH has not been released.
        if !unsafe { window_owner::qualify(scheduler, epoch, now_ns(), true) } {
            return Err(Error::Denied);
        }
        Ok::<(), Error>(())
    })
    .ok_or(Error::Busy)??;
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let gates = business_gates();
    let close_unpublished = |opened: usize| {
        for gate in &gates[..opened] {
            // The worker cannot acquire a turn before EPOCH is published.
            gate.close(token).expect("unpublished business gate");
        }
    };
    for (index, gate) in gates.iter().enumerate() {
        if let Err(error) = gate.open(token) {
            close_unpublished(index);
            return Err(error);
        }
    }
    #[cfg(cyxia_business_task_services)]
    if let Err(error) = task_services::open_vm_admission(epoch) {
        close_unpublished(gates.len());
        return Err(error);
    }
    #[cfg(cyxia_business_realtime)]
    let wake = try_scheduler(|scheduler| realtime::activate(scheduler, epoch, now_ns(), routes))
        .ok_or(Error::Busy)
        .and_then(|result| result.map_err(|_| Error::Denied))
        .inspect_err(|_| {
            #[cfg(cyxia_business_task_services)]
            task_services::fence_vm_admission();
            close_unpublished(gates.len());
        })?;
    // The shared handoff is after all roots, scheduler admissions and target
    // gates have been published. No secondary can observe a partial roster.
    #[cfg(cyxia_resident_net)]
    network_worker::publish(epoch);
    PUBLISHED.store(epoch, Ordering::Release);
    EPOCH.store(epoch, Ordering::Release);
    // The GIC orders SGIR after publication. A secondary that saw zero
    // keeps IRQs masked through WFI, so a notification issued before WFI
    // remains pending. The acquire in worker(), never the IRQ, admits work.
    #[cfg(cyxia_business_realtime)]
    if wake != 0 {
        super::super::gic()
            .send_sgi(REALTIME_WAKE_IRQ as u8, wake)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
    // Report the roster just published. A worker may already have retired
    // by the time this call returns, so do not resample live eligibility.
    Ok(published_recovery_writers())
}

#[cfg(cyxia_business_task_services)]
pub(super) fn fence_vm_admission() {
    task_services::fence_vm_admission();
}

pub(super) fn close() {
    #[cfg(cyxia_business_task_services)]
    fence_vm_admission();
    #[cfg(cyxia_resident_net)]
    network_worker::close();
    // EPOCH is rechecked after acquiring each individual gate. A grant that
    // entered before this store still owns its exact completion and pages.
    let epoch = EPOCH.swap(CLOSED, Ordering::AcqRel);
    #[cfg(cyxia_business_task_services)]
    if epoch == 0 {
        task_services::abort_prepared();
    }
    if epoch == 0 || epoch == CLOSED {
        return;
    }
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let gates = business_gates();
    for gate in gates {
        // At most one already-selected dispatch may race the close on this
        // core. Its entry and return are each a potential CAS collision.
        for _ in 0..3 {
            if gate.close(token) != Err(Error::Busy) {
                break;
            }
        }
    }
}

pub(super) fn progress() -> [u64; BUSINESS_CORES] {
    core::array::from_fn(|i| TURNS[i].load(Ordering::Acquire))
}

/// Explicit record index of the CPU0 business record (record 3).
pub(super) const CPU0_GENERAL_RECORD: usize = match unified_slots::record_of(0) {
    Some(record) => record,
    None => panic!("CPU0 GENERAL business record is missing"),
};
const _: () = assert!(CPU0_GENERAL_RECORD < BUSINESS_RECORDS);

/// Physical CPU0 progress, reported independently of the three secondary
/// counters. The class is reported by the resident alongside this sample.
pub(super) fn cpu0_progress() -> [u64; 3] {
    [
        TURNS[CPU0_GENERAL_RECORD].load(Ordering::Acquire),
        CPU0_GENERAL_RECORD as u64,
        0,
    ]
}

#[cfg(feature = "v0303-group-parallel-trial")]
pub(super) fn arena_recovery_pending() -> bool {
    task_services::parallel::recovery_pending(PUBLISHED.load(Ordering::Acquire))
}

#[cfg(feature = "v0303-group-parallel-trial")]
pub(super) fn arena_recovery_step(
    deadline: u64,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<bool, SvcError> {
    if cpu::registered_slot() != Some(0) {
        return Err(SvcError::Unauthorized);
    }
    let epoch = PUBLISHED.load(Ordering::Acquire);
    if !task_services::parallel::recovery_pending(epoch) {
        return Ok(false);
    }
    checkpoint()?;
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    // CPU0 remains the unique configuration writer. Closing a gate retains
    // its active permit through the real architectural return and settlement.
    if task_services::parallel::retirement_requested(epoch) {
        for gate in &GATES[GROUP_CPU..=GROUP_CPU + 1] {
            match gate.close(token) {
                Ok(()) => (),
                Err(Error::Busy) => return Ok(false),
                Err(_) => return Err(SvcError::Stale),
            }
        }
    }
    task_services::parallel::recover_retirement(epoch, deadline, &mut || {
        checkpoint()?;
        if !task_services::parallel::retirement_requested(epoch) {
            // A returned child has its own exact loan/dispatch check in the
            // guarded finalizer. The live parent's gate stays open.
            return Ok(true);
        }
        if !GATES[GROUP_CPU..=GROUP_CPU + 1]
            .iter()
            .all(|gate| gate.quiescent())
        {
            return Ok(false);
        }
        Ok(try_scheduler(|scheduler| {
            scheduler.active(GROUP_CPU).is_none() && scheduler.active(GROUP_CPU + 1).is_none()
        }) == Some(true))
    })
}

#[cfg(feature = "v0303-group-parallel-trial")]
pub(super) fn arena_recovery_complete() {
    task_services::parallel::complete_retirement(PUBLISHED.load(Ordering::Acquire));
}

#[cfg(all(
    feature = "v0303-native-fork-vm-trial",
    not(feature = "v0303-group-arena-trial"),
    not(feature = "v0303-dynamic-runtime-trial")
))]
pub(super) fn fork_recovery_settlement_failed() {
    task_services::parallel::retirement_settlement_failed(PUBLISHED.load(Ordering::Acquire));
}

#[cfg(all(
    feature = "v0303-group-parallel-trial",
    not(feature = "v0303-group-arena-trial"),
    any(
        not(feature = "v0303-native-fork-vm-trial"),
        feature = "v0303-dynamic-runtime-trial"
    )
))]
pub(super) fn legacy_recovery_settlement_failed() {
    task_services::parallel::retirement_settlement_failed(PUBLISHED.load(Ordering::Acquire));
}

pub(crate) fn verify_captured_root(slot: usize) {
    let (active, stopped) = entry_mailboxes(slot, false);
    consume_captured_root(active, stopped);
}

/// True while the CPU0 business record has an architectural EL0 entry that has
/// not yet been consumed by the business capture vector. This is the
/// unambiguous marker that a CPU0 kind 8/9 EL0 capture belongs to the
/// ordinary business capture route, not to a role capture.
pub(in super::super) fn cpu0_business_entry_active() -> bool {
    ACTIVE[CPU0_GENERAL_RECORD].load(Ordering::Acquire) != 0
}

/// No CPU0 business root is captured, stopped-and-unconsumed, or retired
/// settlement residue.
pub(super) fn cpu0_entry_quiescent() -> bool {
    ACTIVE[CPU0_GENERAL_RECORD].load(Ordering::Acquire) == 0
        && STOPPED_ROOTS[CPU0_GENERAL_RECORD].load(Ordering::Acquire) == 0
}

/// True once the CPU0 business record has completed retirement in this boot.
/// No further turn may re-enter its cleared root.
pub(super) fn cpu0_general_retired() -> bool {
    RETIRED.load(Ordering::Acquire) & 1 != 0
}

/// The default Scheduler must have no live CPU0 credit (business, control or
/// an in-flight dispatch) and the gate must be free before bit 0 is admitted.
/// `try_scheduler` refuses while any settlement mailbox is occupied, which
/// the settlement quiescence check also requires.
pub(super) fn cpu0_dispatch_quiescent() -> bool {
    // An independently admitted local RT contract survives a peer stop.
    // A stopped RT owner is a fenced failure state. CPU0 GENERAL must not
    // start its own workload turn after that stop, even after the worker has
    // retired the RT scheduler entry; otherwise the budget-stop trial enters
    // the RT ELF through the GENERAL record and stops publishing GENERAL
    // progress. A terminal owner is permanent for this boot.
    #[cfg(cyxia_business_realtime)]
    if realtime::stopped_any() && !realtime::local_active() {
        return false;
    }
    try_scheduler(|scheduler| {
        scheduler.active(0).is_none() && scheduler.control_active(0).is_none()
    })
    .unwrap_or(false)
}

/// No settlement mailbox (any CPU) is pending or still occupied. Combined
/// with the resident's role/capture state this proves "no in-flight or
/// unfinished reserved work" before bit 0 enters the dynamic admitted set.
pub(super) fn cpu0_settlement_quiescent() -> bool {
    !settlement::pending() && !settlement::occupied()
}

/// Issuing a role ticket does not touch the business scheduler. An
/// unrelated mailbox may drain concurrently. The target still has to
/// acquire its own gate and scheduler credit before it can claim.
#[cfg(all(feature = "v040-role-handoff", cyxia_startup_catalog))]
pub(super) fn role_route_busy(source: usize, target: usize) -> bool {
    settlement::slot_occupied(source) || settlement::slot_occupied(target)
}

/// The CPU0 business settlement mailbox still holds a pending/applied/complete
/// record. Role entry must refuse while this is true.
pub(super) fn cpu0_settlement_busy() -> bool {
    settlement::slot_occupied(0)
}

fn consume_captured_root(active: &AtomicU64, stopped: &AtomicU64) {
    let captured = user::captured_user_root();
    // The local vector is the only stop publisher. A rejected capture must
    // neither erase the expected translation nor replace an unconsumed stop.
    if captured == 0
        || stopped.load(Ordering::Acquire) != 0
        || active
            .compare_exchange(captured, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        fatal(BUSINESS_FAULT);
    }
    stopped.store(captured, Ordering::Release);
}

#[cfg(cyxia_business_task_services)]
pub(super) fn tracked_cpu0_stop_pending() -> bool {
    TRACKED_STOPPED[0].load(Ordering::Acquire) != 0
}

#[cfg(cyxia_business_task_services)]
pub(in super::super) fn tracked_entry_active(slot: usize) -> bool {
    TRACKED_ACTIVE
        .get(slot)
        .is_some_and(|active| active.load(Ordering::Acquire) != 0)
}

#[cfg(cyxia_business_task_services)]
pub(in super::super) fn verify_tracked_capture(slot: usize, kind: u64, status: u64) -> bool {
    if !tracked_entry_active(slot) {
        return false;
    }
    if cpu::registered_slot() != Some(slot) || !matches!(kind, 8 | 9) || status & 0x1f != 0 {
        fatal(BUSINESS_FAULT);
    }
    let (active, stopped) = entry_mailboxes(slot, true);
    consume_captured_root(active, stopped);
    true
}

fn entry_mailboxes(slot: usize, tracked: bool) -> (&'static AtomicU64, &'static AtomicU64) {
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    if slot != 0 && super::signed_resident::role_entry_pending() {
        fatal(BUSINESS_FAULT);
    }
    if tracked {
        #[cfg(cyxia_business_task_services)]
        if let (Some(active), Some(stopped)) = (TRACKED_ACTIVE.get(slot), TRACKED_STOPPED.get(slot))
        {
            // CPU0 has one foreground publisher and its local vector. Both
            // direct and detached entries must respect the role's whole turn,
            // including the interval after capture but before consumption.
            if slot == 0 && signed_resident::role_entry_pending() {
                fatal(BUSINESS_FAULT);
            }
            return (active, stopped);
        }
        fatal(BUSINESS_FAULT);
    }
    let index = business_record(slot);
    (&ACTIVE[index], &STOPPED_ROOTS[index])
}

fn park() -> ! {
    // SAFETY: per-CPU vector and GIC interface are already installed.
    unsafe { timer::enable_irqs() };
    loop {
        timer::idle()
    }
}

fn sleep_until(deadline_ns: u64, before_publication: bool) {
    let frequency = timer::frequency();
    if frequency == 0 {
        fatal(BUSINESS_FAULT);
    }
    let ticks = (u128::from(deadline_ns) * u128::from(frequency)).div_ceil(1_000_000_000);
    if let Ok(deadline) = u64::try_from(ticks) {
        let slot = cpu::slot();
        let armed = &IDLE_ARMED[business_record(slot)];
        armed.store(!before_publication, Ordering::Relaxed);
        // SAFETY: the registered secondary owns this timer with IRQs masked.
        unsafe { timer::arm(deadline) };
        if before_publication {
            // EPOCH is sampled again on return. Until publication no dispatch
            // depends on a periodic tick. Wake once, deassert this timer PPI,
            // then admit pending SGIs even on an early or simultaneous wake.
            timer::idle();
            unsafe { cpu::disable_timer() };
        }
        unsafe { timer::enable_irqs() };
        if !before_publication && settlement::slot_occupied(slot) {
            // A stopped worker still owns the permit. COMPLETE precedes
            // DSB+SEV, so recheck after arming and after each event. The
            // first WFE may consume our own submission SEV. Bound unrelated
            // events (including a no-op WFE) before reverting to WFI.
            let waiting = || !settlement::receipt_ready(slot) && timer::ticks() < deadline;
            for _ in 0..2 {
                if !waiting() {
                    break;
                }
                // SAFETY: the fallback timer is armed and IRQs are enabled.
                unsafe { core::arch::asm!("wfe", options(nostack, preserves_flags)) };
            }
            if waiting() {
                timer::idle();
            }
        } else if !before_publication {
            // A periodic EL1 rearm covers a runtime tick delivered just
            // before WFI, including an earlier realtime deadline.
            timer::idle();
        }
        // Restore the mask and disarm before any following EL0 transition.
        unsafe {
            core::arch::asm!(
                "msr daifset, #2",
                "isb",
                options(nomem, nostack, preserves_flags)
            );
            cpu::disable_timer();
        }
        armed.store(false, Ordering::Relaxed);
    } else {
        fatal(BUSINESS_FAULT);
    }
}

/// The SMP PPI handler re-arms a secondary's idle wait. The worker masks
/// and disables that timer before entering EL0.
pub(crate) fn idle_timer_period(slot: usize) -> Option<u64> {
    let record = unified_slots::record_of(slot)?;
    IDLE_ARMED[record]
        .load(Ordering::Relaxed)
        .then(|| timer::frequency().div_ceil(500).max(1))
}

fn poll_later() {
    #[cfg(feature = "scheduler-gate-probe")]
    scheduler_gate_probe::poll_later(cpu::registered_slot());
    match cpu::registered_slot() {
        // Bootstrap or a registered CPU0 owner has no secondary idle mailbox;
        // its resident timer belongs to another service. Retry the bounded
        // foreground turn without borrowing that timer or indexing slot - 1.
        Some(0) => core::hint::spin_loop(),
        Some(slot) if slot != 0 && unified_slots::record_of(slot).is_some() => {
            let now = now_ns();
            let wake = now.saturating_add(POLL_NS);
            #[cfg(cyxia_business_realtime)]
            let wake = realtime::idle_until(slot, now, wake);
            sleep_until(wake, false);
        }
        _ => fatal(BUSINESS_FAULT),
    }
}

// Staging and retirement retain already-owned obligations while another CPU
// holds the canonical ledger. Retry only failure to acquire that gate: once
// the closure has run, even its Busy/error is returned without replaying it.
// Each secondary wait returns through its existing bounded idle/timer path;
// unpublished CPU0 has no secondary idle slot and only retries the atomic gate.
fn with_fixed_table_ledger<T>(
    operation: impl FnOnce(&cyxia_kernel_core::frame_meta_v0199::Ledger<'static>) -> Result<T, SvcError>,
) -> Result<T, SvcError> {
    let mut operation = Some(operation);
    loop {
        let result = with_static_table_ledger(|ledger| {
            operation.take().unwrap_or_else(|| fatal(BUSINESS_FAULT))(ledger)
        });
        if operation.is_none() {
            return result;
        }
        match result {
            Err(SvcError::Busy) => match cpu::registered_slot() {
                Some(0) => core::hint::spin_loop(),
                Some(_) => poll_later(),
                None => return Err(SvcError::Unauthorized),
            },
            result => return result,
        }
    }
}

fn clear_fixed_root(tables: fixed_tables::Root) {
    with_fixed_table_ledger(|ledger| tables.clear(ledger))
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

fn invalidate_user_asid(asid: u8) {
    let operand = u64::from(asid) << 48;
    // SAFETY: these ASIDs were uniquely reserved for the pinned business
    // contexts. The completion barriers cover all PEs before backing reuse.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

#[cfg(cyxia_business_task_services)]
fn invalidate_local_user_asid(asid: u16) {
    let operand = u64::from(asid) << 48;
    // SAFETY: this actual CPU services a protected request for a boot-unique
    // ASID whose owner has frozen entry and published invalid descriptors.
    // ASIDE1 is deliberately local. Its DSB/ISB precedes this CPU's ACK; a
    // broadcast from another PE is never substituted for that completion.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi aside1, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

#[cfg(all(
    feature = "v0303-native-fork-vm-trial",
    not(feature = "v0303-group-arena-trial"),
    not(feature = "v0303-dynamic-runtime-trial")
))]
#[allow(clippy::too_many_arguments)]
fn observe_fork_retirement(
    slot: usize,
    origin: task_services::parallel::fork_observation::Origin,
    error: Option<cyxia_prototype::domains::Error>,
    expected_epoch: u64,
    observed_epoch: u64,
    at_ns: u64,
    dispatch: Option<cyxia_prototype::domains::tasks::Dispatch>,
    actual_ns: Option<u64>,
    context: Option<&user::Context>,
) {
    use task_services::parallel::fork_observation::{self, Turn};
    let task = dispatch.map_or_else(|| thread(slot, expected_epoch), |grant| grant.thread);
    let turn = dispatch.map(|grant| Turn {
        sequence: grant.sequence,
        reserved_ns: grant.reserved_ns,
        actual_ns,
        started_ns: grant.started_ns,
        finished_ns: actual_ns.map(|_| at_ns),
        window: grant.window,
    });
    // The outer worker Context belongs only to its own fixed task. A
    // parallel child has already returned its Context to the Group owner.
    let context = context.filter(|_| task == thread(slot, expected_epoch));
    fork_observation::record(
        slot,
        origin,
        error.map(|error| error as u64),
        expected_epoch,
        observed_epoch,
        at_ns,
        task,
        turn,
        context,
    );
}

fn remove_retiring_worker(
    slot: usize,
    task: ObjectKey,
) -> Option<Result<(), cyxia_prototype::domains::Error>> {
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU && task_services::parallel::root_retirement_complete(task) {
        // The arena already removed this exact actor after its real Dispatch
        // settled. Its terminal proof, not a scheduler Stale error, discharges
        // this worker's duplicate removal obligation.
        return Some(Ok(()));
    }
    let _ = slot;
    if slot == 0 {
        // A peer may have queued a receipt after this root settled. Only
        // this resident can drain it, so retirement must not wait on it.
        return try_claim_settlement_scheduler().then(|| access_scheduler(|s| s.remove(task)));
    }
    try_scheduler(|scheduler| scheduler.remove(task))
}

fn retire(
    slot: usize,
    task: ObjectKey,
    storage: *mut Backing,
    context: &mut user::Context,
    #[cfg(cyxia_business_task_services)] group: &mut Option<&mut task_services::Group>,
) -> ! {
    retire_common(
        slot,
        task,
        storage,
        context,
        #[cfg(cyxia_business_task_services)]
        group,
    );
    park()
}

/// CPU0 business retirement cleanup.
///
/// The fixed worker `retire()` above still ends in `park()`, which is correct
/// for a secondary with no resident role loop but would strand CPU0 (control,
/// console, recovery and settlement foreground). This entry performs the same
/// fixed-root clear / ASID invalidation / scheduler removal / ownership
/// release / writer-stop cleanup and then returns to the resident loop. It
/// never parks and never enters the secondary stop-wait path. It is selected
/// only for the explicit CPU0 record, never by reinterpreting the worker
/// retire path.
pub(super) fn retire_cpu0(
    slot: usize,
    task: ObjectKey,
    storage: *mut Backing,
    context: &mut user::Context,
    #[cfg(cyxia_business_task_services)] group: &mut Option<&mut task_services::Group>,
) {
    if slot != 0 {
        fatal(BUSINESS_FAULT);
    }
    // A blocked CPU0 turn may have left a future Sleep deadline. Retirement
    // clears it before returning to the resident; otherwise the resident
    // would keep waking for a record that no longer exists.
    clear_cpu0_sleep();
    retire_common(
        slot,
        task,
        storage,
        context,
        #[cfg(cyxia_business_task_services)]
        group,
    );
}

fn retire_common(
    slot: usize,
    task: ObjectKey,
    storage: *mut Backing,
    context: &mut user::Context,
    #[cfg(cyxia_business_task_services)] group: &mut Option<&mut task_services::Group>,
) {
    #[cfg(all(
        feature = "v0303-native-fork-vm-trial",
        not(feature = "v0303-group-arena-trial"),
        not(feature = "v0303-dynamic-runtime-trial")
    ))]
    observe_fork_retirement(
        slot,
        task_services::parallel::fork_observation::Origin::RetireFallback,
        None,
        task.generation,
        EPOCH.load(Ordering::Acquire),
        now_ns(),
        None,
        None,
        Some(context),
    );
    // Capture entry before FILE/root/scheduler cleanup. Earlier classified
    // termination records win; this fallback cannot turn retirement into PASS.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if file_worker_observation::observes(slot) {
        let observed_turns = TURNS[business_record(slot)].load(Ordering::Acquire);
        file_worker_observation::record(
            slot,
            file_worker_observation::Origin::RetireFallback,
            None,
            task.generation,
            EPOCH.load(Ordering::Acquire),
            now_ns(),
            task,
            None,
            layout(task.generation),
            None,
            Some([context.esr, context.far, context.pc]),
            observed_turns,
        );
    }
    #[cfg(feature = "v0303-native-ipc-trial")]
    if slot == GROUP_CPU || slot == GROUP_CPU + 1 {
        task_services::native_runtime::ipc::worker_retired(slot, task, context);
    }
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU + 1 {
        // This executor also owns every admitted arena child. Publish the
        // independent drain before clearing only its unrelated fixed worker.
        task_services::parallel::request_retirement(task.generation);
    }
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU {
        task_services::parallel::retire(task.generation);
    }
    #[cfg(cyxia_file_owner_package)]
    file_owner::retire(slot, task.generation);
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = group {
        group.retire();
    }
    // The sole owner is stopped in EL1. The fixed table token remains bound
    // to its actor and ASID, and clear completes the real ASID invalidation
    // before scheduler retirement can discharge any later obligation.
    #[cfg(cyxia_mobile_roots)]
    let owner_slot = pool::home(slot);
    #[cfg(not(cyxia_mobile_roots))]
    let owner_slot = slot;
    let record = business_record(owner_slot);
    let tables = unsafe {
        addr_of!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(record)
            .read()
    }
    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    if !tables.bound_to(
        storage,
        Identity {
            id: task.id,
            generation: task.generation,
        },
        owner_slot,
        business_asid(owner_slot),
    ) {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU {
        task_services::parallel::clear_parent_root(
            Identity {
                id: task.id,
                generation: task.generation,
            },
            tables,
        );
    } else {
        clear_fixed_root(tables);
    }
    #[cfg(not(feature = "v0303-group-parallel-trial"))]
    clear_fixed_root(tables);
    *context = user::Context::empty();
    loop {
        if let Some(result) = remove_retiring_worker(slot, task) {
            if result.is_ok() {
                #[cfg(cyxia_linux_process)]
                if let Some(group) = group {
                    group.finish_linux_retirement();
                }
                #[cfg(feature = "v0303-group-parallel-trial")]
                if slot == GROUP_CPU {
                    task_services::parallel::retirement_complete(task.generation);
                }
                RETIRED.fetch_or(1 << slot, Ordering::Release);
            } else if cfg!(cyxia_mobile_roots) {
                // The mapping is no longer usable once its tables are cleared.
                fatal(BUSINESS_FAULT);
            }
            break;
        }
        poll_later();
    }
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = group {
        group.release_foreground();
    }
    recovery::stop_business_writer();
    #[cfg(cyxia_resident_net)]
    if network_worker::owns_slot(slot) {
        network_worker::after_business_exit();
    }
}

struct Stopped {
    event: signed_exec_trap::Return,
    root_asid: u64,
}

fn enter(
    index: usize,
    context: &mut user::Context,
    tables: fixed_tables::Root,
    exec: signed_exec_trap::Execution,
    deadline: u64,
) -> Option<Stopped> {
    let slot = unified_slots::slot_of(index).unwrap_or_else(|| fatal(BUSINESS_FAULT));
    enter_tracked(
        slot,
        context,
        tables,
        exec,
        deadline,
        #[cfg(cyxia_business_task_services)]
        None,
    )
}

// Diagnostic terminal reasons only. No observation storage, successful-path
// sampling, admission authority, or budget is introduced. The low byte is
// zero for an invariant or one plus the original security::Error discriminant.
#[cold]
fn entry_fault(phase: u8, error: Option<SvcError>) -> ! {
    let error = error.map_or(0, |error| match error {
        SvcError::Invalid => 1,
        SvcError::Unauthorized => 2,
        SvcError::Stale => 3,
        SvcError::Conflict => 4,
        SvcError::Capacity => 5,
        SvcError::Busy => 6,
        SvcError::Unknown => 7,
        SvcError::Exhausted => 8,
    });
    fatal(0x5345_0000 | u64::from(phase) << 8 | error)
}

fn enter_tracked(
    slot: usize,
    context: &mut user::Context,
    tables: fixed_tables::Root,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    #[cfg(cyxia_business_task_services)] mut owner: Option<&mut task_services::Group>,
) -> Option<Stopped> {
    if !on_signed_cpu(slot) {
        entry_fault(1, None);
    }
    if !crate::machine::table_window::closed() {
        entry_fault(2, None);
    }
    // Mailboxes belong to the actual executing CPU. A root's seal slot names
    // its immutable construction identity, not its current execution CPU.
    #[cfg(cyxia_business_task_services)]
    let legacy = owner.is_none();
    #[cfg(not(cyxia_business_task_services))]
    let legacy = true;
    let (active, stopped) = entry_mailboxes(slot, !legacy);
    // Legacy roots are still bound to one sealed backing. In a mobile
    // catalog the physical gate pins the assignment until stop + settlement.
    #[cfg(cyxia_mobile_roots)]
    let owner_slot = pool::home(slot);
    #[cfg(not(cyxia_mobile_roots))]
    let owner_slot = slot;
    if legacy && owner_slot != tables.slot() {
        entry_fault(3, None);
    }
    #[cfg(cyxia_business_task_services)]
    if legacy {
        match task_services::owner_context::registered_root(
            tables.address(),
            u16::from(tables.asid()),
        ) {
            Ok(None) => {}
            // An unrelated runtime registration may hold its bounded writer
            // gate. Nothing has entered EL0 or changed the entry mailboxes:
            // settle this turn and repeat every check on a later dispatch.
            Err(SvcError::Busy) => return None,
            Ok(Some(_)) => entry_fault(4, None),
            Err(error) => entry_fault(4, Some(error)),
        }
    }
    if !is_live_epoch(tables.epoch()) {
        return None;
    }
    match with_static_table_ledger(|ledger| tables.validate_for_enter(ledger)) {
        Ok(()) => {}
        // This turn has not touched ACTIVE or entered EL0. Let the caller
        // settle its actual foreground cost and retry a later dispatch.
        Err(SvcError::Busy) => return None,
        Err(SvcError::Unauthorized) if !is_live_epoch(tables.epoch()) => return None,
        Err(error) => entry_fault(5, Some(error)),
    }
    if !is_live_epoch(tables.epoch()) {
        return None;
    }
    let root = tables.address();
    let asid = tables.asid();
    if active.load(Ordering::Acquire) != 0 || stopped.load(Ordering::Acquire) != 0 {
        entry_fault(6, None);
    }
    context.kind = 0;
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = owner.as_mut() {
        match group.observe_owner_enter_diagnosed(tables, context) {
            Ok(()) => (),
            Err((_, SvcError::Busy)) => return None,
            Err((phase, error)) => entry_fault(16 + phase, Some(error)),
        }
    }
    let expected = root | u64::from(asid) << 48;
    active.store(expected, Ordering::Release);
    // SAFETY: its registered foreground alone runs this root and boot-unique
    // ASID. The tracked path records this actual CPU before enabling EL0.
    // Native VM edits occur only in its stopped EL1 turn. The table owner
    // holds parent references and completes descriptor/TLB changes before
    // returning; the actual local copy/edit slots above are empty. Retirement
    // disconnects each managed subtree before reclaim and then the root.
    // The timer still bounds the outstanding dispatch grant.
    unsafe {
        timer::arm(deadline);
        user::enter_owned_until_retired(context, root, asid);
        cpu::disable_timer();
    }
    if active.load(Ordering::Acquire) != 0 {
        entry_fault(7, None);
    }
    if context.kind == 0 {
        entry_fault(8, None);
    }
    let root_asid = stopped
        .compare_exchange(expected, 0, Ordering::AcqRel, Ordering::Acquire)
        .unwrap_or_else(|_| entry_fault(9, None));
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = owner {
        group
            .observe_owner_stopped(context)
            .unwrap_or_else(|error| entry_fault(10, Some(error)));
        #[cfg(feature = "v0303-native-owner-trial")]
        group
            .acknowledge_stop_capture(context, root_asid)
            .unwrap_or_else(|error| entry_fault(11, Some(error)));
    }
    Some(Stopped {
        event: exec.handle_return(context),
        root_asid,
    })
}

/// Outcome of a bounded resident or mobile worker turn.
pub(super) enum Cpu0Turn {
    /// No turn was started. No outstanding permit or mailbox remains.
    Idle,
    /// The turn was submitted and settled synchronously.
    Settled(u64),
    /// Keep this physical permit until the paid settlement path completes
    /// the stopped request and its original executor consumes the receipt.
    Pending(Cpu0PendingTurn, u64),
}

/// Gate permit retained across a pending settlement. Dropping it before
/// the mailbox receipt is consumed would release dispatch admission while
/// the stopped request still owns its slot.
pub(super) struct Cpu0PendingTurn {
    _permit: cyxia_kernel_core::control_plane::dispatch::Permit<'static>,
    slot: usize,
    logical: usize,
}

impl Cpu0PendingTurn {
    fn context(&mut self) -> &mut user::Context {
        let record = business_record(self.logical);
        // SAFETY: acquisition precedes reading the assignment. Exchange
        // cannot borrow either root while this physical permit is held.
        // The returned reference cannot outlive this exclusive borrow.
        unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<user::Context>().add(record) }
    }
}

// Wall-clock sleep/wake state for the single CPU0 business record. This is
// turn state, not a grant or a budget: the scheduler still owns the block
// state and every dispatch still revalidates eligibility.
static CPU0_SLEEP_EPOCH: AtomicU64 = AtomicU64::new(0);
static CPU0_SLEEP_UNTIL: AtomicU64 = AtomicU64::new(0);

/// Wall-clock wake time for a CPU0 business thread that issued `Sleep`.
pub(super) fn cpu0_sleep_deadline(epoch: u64) -> Option<u64> {
    if CPU0_SLEEP_EPOCH.load(Ordering::Acquire) != epoch {
        return None;
    }
    let deadline = CPU0_SLEEP_UNTIL.load(Ordering::Acquire);
    (deadline != 0).then_some(deadline)
}

fn clear_cpu0_sleep() {
    CPU0_SLEEP_UNTIL.store(0, Ordering::Release);
    CPU0_SLEEP_EPOCH.store(0, Ordering::Release);
}

fn set_cpu0_sleep(epoch: u64, deadline: u64) {
    CPU0_SLEEP_EPOCH.store(epoch, Ordering::Release);
    CPU0_SLEEP_UNTIL.store(deadline, Ordering::Release);
}

/// The resident remains the sole physical CPU0 caller. No user context or
/// outstanding permit is detached from it to service a migration.
pub(super) fn cpu0_general_turn(
    epoch: u64,
    exec: signed_exec_trap::Execution,
) -> Result<Cpu0Turn, Error> {
    if cpu::registered_slot() != Some(0) || cpu0_general_turn_layout(epoch).is_none() {
        return Ok(Cpu0Turn::Idle);
    }
    let mut sleep = cpu0_sleep_deadline(epoch);
    let result = root_turn(0, epoch, exec, &mut sleep)?;
    if let Some(deadline) = sleep {
        set_cpu0_sleep(epoch, deadline);
    } else {
        clear_cpu0_sleep();
    }
    Ok(result)
}

/// An offered exchange or a local soft job should not have to wait for an
/// entire diagnostic frame cycle. In-flight role entries and protected work
/// still take precedence. A hint alone cannot admit a turn.
pub(super) fn local_demand(now: u64) -> bool {
    #[cfg(cyxia_business_realtime)]
    if realtime::local_active() {
        return realtime::local_due(now)
            && cpu0_sleep_deadline(PUBLISHED.load(Ordering::Acquire))
                .is_none_or(|deadline| now >= deadline);
    }
    #[cfg(cyxia_mobile_roots)]
    if pool::due(now) {
        return true;
    }
    let _ = now;
    false
}

#[cfg(cyxia_business_realtime)]
pub(super) fn local_realtime_wake(now: u64, ordinary: u64) -> u64 {
    if !realtime::local_active() {
        return ordinary;
    }
    if realtime::local_due(now) {
        ordinary.min(now.saturating_add(4 * POLL_NS))
    } else {
        realtime::idle_until(0, now, ordinary)
    }
}

fn execution_root(slot: usize) -> usize {
    #[cfg(cyxia_mobile_roots)]
    return pool::home(slot);
    #[cfg(not(cyxia_mobile_roots))]
    slot
}

/// Only CPU0 publishes a new assignment, before selecting a grant. Its
/// current physical debit therefore still names this root at PMU readback.
pub(super) fn cpu0_trace_owner() -> (u64, bool) {
    #[cfg(cyxia_business_realtime)]
    let rt = realtime::local_contract();
    #[cfg(not(cyxia_business_realtime))]
    let rt = false;
    let id = unified_slots::thread_id(execution_root(0), BUSINESS_THREAD_ID_BASE)
        .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    (id, rt)
}

/// The receipt carries the absolute nanosecond deadline. Only the physical
/// comparator consumes the floor-rounded tick value. A zero comparison
/// refuses entry while the owner still settles this dispatch normally.
fn turn_deadline(now_ns: u64, wall_ns: u64, latest_ns: u64) -> (u64, u64) {
    let Some(end_ns) = now_ns.checked_add(wall_ns) else {
        return (latest_ns, 0);
    };
    let deadline_ns = end_ns.min(latest_ns);
    let frequency = timer::frequency();
    if frequency == 0 || deadline_ns <= now_ns {
        return (deadline_ns, 0);
    }
    let ticks = u128::from(deadline_ns) * u128::from(frequency) / 1_000_000_000;
    (deadline_ns, u64::try_from(ticks).unwrap_or(0))
}

/// One bounded native turn. All mobile roots and the local signed RT root
/// use the production Scheduler, timer capture and stopped receipt path.
fn root_turn(
    slot: usize,
    epoch: u64,
    exec: signed_exec_trap::Execution,
    sleeping: &mut Option<u64>,
) -> Result<Cpu0Turn, Error> {
    if !on_signed_cpu(slot) || !is_live_epoch(epoch) || !crate::machine::table_window::closed() {
        return Ok(Cpu0Turn::Idle);
    }
    // Apply the same coordination backpressure as the pinned workers.
    // Never suppress a stopped receipt or an admitted periodic release.
    #[cfg(all(cyxia_startup_catalog, any(
        cyxia_mobile_roots,
        all(feature = "v040-role-handoff", not(any(
            cyxia_business_realtime,
            feature = "v0303-domain-budget-trial",
            feature = "v0303-dynamic-runtime-trial"
        )))
    )))]
    if super::signed_resident::dynamic_dispatch_deferred(now_ns()) {
        return Ok(Cpu0Turn::Idle);
    }
    #[cfg(cyxia_business_realtime)]
    if realtime::local_active() && !realtime::local_due(now_ns()) {
        return Ok(Cpu0Turn::Idle);
    }
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let Ok(permit) = GATES[slot].try_enter(token) else {
        return Ok(Cpu0Turn::Idle);
    };
    if slot == 0 && !super::signed_resident::cpu0_general_quiescent() {
        return Ok(Cpu0Turn::Idle);
    }
    #[cfg(cyxia_mobile_roots)]
    if slot == 0 && sleeping.is_none() {
        pool::exchange(epoch, &permit);
    }
    let logical = execution_root(slot);
    let mut turn = Cpu0PendingTurn {
        _permit: permit,
        slot,
        logical,
    };
    #[cfg(cyxia_business_realtime)]
    let record = business_record(logical);
    let Some((tables, task)) = prepared_root(logical, epoch) else {
        return Err(Error::Denied);
    };
    if task != thread(logical, epoch)
        || tables.slot() != logical
        || tables.asid() != business_asid(logical)
    {
        return Err(Error::Denied);
    }
    // A sleeping root cannot be exchanged. Its wake remains with its owner.
    if let Some(deadline) = *sleeping {
        if now_ns() < deadline {
            return Ok(Cpu0Turn::Idle);
        }
        match try_scheduler(|scheduler| scheduler.set_runnable(task, true, now_ns())) {
            Some(Ok(())) => *sleeping = None,
            Some(Err(_)) => return Err(Error::Denied),
            None => return Ok(Cpu0Turn::Idle),
        }
    }
    #[cfg(not(feature = "v0303-domain-budget-trial"))]
    let started = timer::cpu_ticks();
    #[cfg(feature = "v0303-domain-budget-trial")]
    let mut started = 0;
    #[cfg(cyxia_completion_supply)]
    let mut paired_completion = None;
    let selected = try_scheduler(
        |scheduler| -> Result<
            Option<cyxia_prototype::domains::tasks::Dispatch>,
            cyxia_prototype::domains::Error,
        > {
            let Some(incarnation) = context_cpu(slot) else {
                return Ok(None);
            };
            let placement = signed_layout(epoch, slot == 0);
            if !is_live_epoch(epoch)
                || placement.business_mask & (1 << slot) == 0
                || scheduler.thread_cpu(task)? != slot
            {
                return Ok(None);
            }
            #[cfg(cyxia_mobile_roots)]
            {
                // RETIRED is monotone, published only after ASID invalidation
                // and scheduler removal. Keep the worker-only dispatch mask
                // separate from the full mask of possible exchange partners.
                let retired = RETIRED.load(Ordering::Acquire);
                if retired != 0 {
                    pool::affinity::restrict(
                        scheduler,
                        task,
                        slot,
                        signed_layout(epoch, true),
                        retired,
                    )?;
                }
            }
            let now = now_ns();
            #[cfg(cyxia_business_realtime)]
            let guarded = realtime::local_active() || native_turn::PLAIN_NATIVE;
            #[cfg(not(cyxia_business_realtime))]
            let guarded = cfg!(cyxia_mobile_roots);
            let maximum = if guarded {
                MAX_SLICE_NS * 2
            } else {
                MAX_SLICE_NS
            };
            #[cfg(feature = "v0303-domain-budget-trial")]
            {
                started = timer::cpu_ticks();
                scheduler_domain::stage_start(scheduler, slot, epoch, started, now, maximum)?;
            }
            #[cfg(cyxia_completion_supply)]
            let dispatch = completion_supply::dispatch(
                scheduler,
                slot,
                placement,
                now,
                maximum,
                HEADROOM_NS,
                &mut paired_completion,
            )?;
            #[cfg(not(cyxia_completion_supply))]
            let dispatch = scheduler.dispatch_with_window_headroom(
                slot,
                placement,
                now,
                maximum,
                HEADROOM_NS,
            )?;
            #[cfg(cyxia_business_realtime)]
            {
                // CPU0 keeps its first release alarm. Once released, a native
                // Sleep supplies the exact wake and unfinished work is retried.
                if dispatch.is_none() && realtime::terminal(scheduler, task) {
                    return Err(cyxia_prototype::domains::Error::Expired);
                }
            }
            // Mirror the worker short-window guard inside the same scheduler
            // gate: a tail smaller than the exit margin cannot fund one bounded
            // entry. Cancel it as unstarted instead of settling an overrun and
            // retiring CPU0 at a normal budget boundary.
            if let Some(grant) = dispatch
                && (grant.reserved_ns <= EXIT_MARGIN_NS || (guarded && grant.reserved_ns < maximum))
            {
                let cancelled = now_ns();
                #[cfg(cyxia_completion_supply)]
                completion_supply::cancel_prepayment(scheduler, grant, paired_completion)?;
                if scheduler.cancel_unstarted(grant, cancelled).is_err() {
                    fatal(BUSINESS_FAULT);
                }
                #[cfg(cyxia_business_realtime)]
                if realtime::unusable(scheduler, grant, EXIT_MARGIN_NS, cancelled)? {
                    return Err(cyxia_prototype::domains::Error::Expired);
                }
                return Ok(None);
            }
            if let Some(grant) = dispatch {
                if grant.thread != task
                    || usize::from(grant.cpu) != slot
                    || grant.core_generation != epoch
                    || context_cpu(slot) != Some(incarnation)
                    || !on_signed_cpu(slot)
                {
                    #[cfg(cyxia_completion_supply)]
                    completion_supply::cancel_prepayment(scheduler, grant, paired_completion)?;
                    scheduler.cancel_unstarted(grant, now_ns())?;
                    return Err(cyxia_prototype::domains::Error::Conflict);
                }
                #[cfg(cyxia_business_realtime)]
                realtime::dispatched(scheduler, grant);
            }
            Ok(dispatch)
        },
    );
    let dispatch = match selected {
        Some(Ok(Some(grant))) => grant,
        Some(Ok(None) | Err(cyxia_prototype::domains::Error::Busy)) | None => {
            return Ok(Cpu0Turn::Idle);
        }
        #[cfg(cyxia_business_realtime)]
        Some(Err(cyxia_prototype::domains::Error::Expired)) if slot == 0 => {
            retire_cpu0(
                0,
                task,
                backing(record),
                turn.context(),
                #[cfg(cyxia_business_task_services)]
                &mut None,
            );
            return Ok(Cpu0Turn::Idle);
        }
        _ => return Err(Error::Denied),
    };
    let remaining = task_service_el0_basis(dispatch.reserved_ns)
        .saturating_sub(EXIT_MARGIN_NS)
        .saturating_sub(timer::cpu_elapsed_ns(started));
    let now = now_ns();
    let latest = dispatch.stop_at_ns.saturating_sub(EXIT_MARGIN_NS);
    let wall = remaining.min(latest.saturating_sub(now));
    #[cfg(all(
        feature = "v0303-realtime",
        any(cyxia_business_realtime, cyxia_mobile_roots)
    ))]
    let wall = native_turn::timer_interval(wall);
    #[cfg(all(not(feature = "v0303-realtime"), cyxia_mobile_roots))]
    let wall = wall.min(MAX_SLICE_NS);
    let (deadline_ns, deadline) = turn_deadline(now, wall, latest);
    let mut entered = deadline > timer::ticks() && EPOCH.load(Ordering::Acquire) == epoch;
    let mut failed = false;
    let mut next = RunState::Runnable;
    #[cfg(cyxia_business_realtime)]
    let mut periodic_sleep = None;
    if entered {
        match enter_tracked(
            slot,
            turn.context(),
            tables,
            exec,
            deadline,
            #[cfg(cyxia_business_task_services)]
            None,
        ) {
            None => entered = false,
            Some(stopped) => match stopped.event {
                signed_exec_trap::Return::Timer
                | signed_exec_trap::Return::Yield
                | signed_exec_trap::Return::Emulated => {}
                signed_exec_trap::Return::Syscall => {
                    let context = turn.context();
                    #[cfg(cyxia_business_realtime)]
                    {
                        periodic_sleep = realtime::sleep_request(context, true);
                    }
                    next = lifecycle_syscall(context, sleeping);
                }
                signed_exec_trap::Return::TerminateTask => {
                    *sleeping = None;
                    let context = turn.context();
                    let actor = Identity {
                        id: task.id,
                        generation: task.generation,
                    };
                    // The record is owned; retain the classified failure when
                    // the recovery path accepts it, but never block retirement
                    // of a faulted CPU0 business root on that observation.
                    let _ = recovery::record_business_failure(actor, context.esr, context.far);
                    failed = true;
                    next = RunState::Exited;
                }
                signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
            },
        }
    }
    let mut request = settlement::Request::new(dispatch, next, entered);
    #[cfg(cyxia_business_realtime)]
    {
        request.periodic_sleep = periodic_sleep.filter(|wake| Some(*wake) == *sleeping);
    }
    #[cfg(not(feature = "v0303-domain-budget-trial"))]
    {
        request.cost_ns = timer::cpu_elapsed_ns(started);
    }
    #[cfg(feature = "v0303-domain-budget-trial")]
    scheduler_domain::stop(&mut request, started)?;
    #[cfg(cyxia_completion_supply)]
    {
        request.completion = paired_completion;
        request.stopped_ns = now_ns();
    }
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    {
        request.placement = layout(epoch);
    }
    request.failed = failed;
    request.wall_ns = wall;
    request.exit_margin_ns = EXIT_MARGIN_NS;
    request.deadline_ns = deadline_ns;
    // Forward the exact debit once, even when the scheduler must consume
    // the stopped request later. Taking the receipt never reopens this span.
    let cost = request.cost_ns;
    if let Some(receipt) = settlement::submit(request) {
        // Both nested PMU intervals already belong to the scheduler.
        // Exclude them exactly once from resident coordination accounting.
        #[cfg(cyxia_completion_supply)]
        let cost = cost
            .checked_add(receipt.completion_ns)
            .ok_or(Error::Clock)?;
        finish_root(&mut turn, epoch, receipt);
        Ok(Cpu0Turn::Settled(cost))
    } else {
        Ok(Cpu0Turn::Pending(turn, cost))
    }
}

/// Only the executing CPU can take the paid receipt. The original permit
/// protects the same assignment until finalization returns.
pub(super) fn cpu0_take(turn: &mut Cpu0PendingTurn, epoch: u64) -> Option<RunState> {
    if turn.slot != 0 {
        fatal(BUSINESS_FAULT);
    }
    take_root(turn, epoch)
}

fn take_root(turn: &mut Cpu0PendingTurn, epoch: u64) -> Option<RunState> {
    if cpu::registered_slot() != Some(turn.slot) {
        return None;
    }
    let receipt = settlement::take(turn.slot)?;
    let state = receipt.request.state;
    finish_root(turn, epoch, receipt);
    Some(state)
}

fn finish_root(turn: &mut Cpu0PendingTurn, epoch: u64, receipt: settlement::Receipt) {
    let slot = turn.slot;
    let logical = turn.logical;
    let record = business_record(logical);
    let task = thread(logical, epoch);
    let grant = receipt.request.dispatch;
    if execution_root(slot) != logical
        || grant.thread != task
        || usize::from(grant.cpu) != slot
        || grant.core_generation != epoch
    {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(cyxia_mobile_roots)]
    pool::observe(slot, logical, &receipt);
    #[cfg(cyxia_business_task_services)]
    let mut group: Option<&mut task_services::Group> = None;
    settlement_finish::finish(
        slot,
        epoch,
        task,
        backing(record),
        turn.context(),
        #[cfg(cyxia_business_task_services)]
        &mut group,
        receipt,
    );
}

pub(crate) fn worker(slot: usize) -> ! {
    assert!(unified_slots::remote(slot) && cpu::slot() == slot);
    // SAFETY: this registered secondary alone initializes its PMU counter.
    unsafe { timer::init_cpu_accounting() };
    let epoch = loop {
        match EPOCH.load(Ordering::Acquire) {
            0 => sleep_until(now_ns().saturating_add(STARTUP_POLL_NS), true),
            CLOSED => match PUBLISHED.load(Ordering::Acquire) {
                0 => {
                    #[cfg(cyxia_resident_net)]
                    if network_worker::owns_slot(slot) {
                        network_worker::retire_owned();
                    }
                    park()
                }
                retired_epoch => break retired_epoch,
            },
            epoch => break epoch,
        }
    };
    // A mobile executor must not retain a mutable borrow while another
    // physical CPU can acquire this root. Only pinned profiles borrow here.
    if cfg!(cyxia_mobile_roots) {
        #[cfg(cyxia_mobile_roots)]
        pool::worker(slot, epoch);
    }
    let (tables, thread) = prepared_root(slot, epoch).unwrap_or_else(|| fatal(BUSINESS_FAULT));
    let index = business_record(slot);
    let storage = backing(index);
    // SAFETY: the epoch publication handed this secondary its private context.
    let context = unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<user::Context>().add(index) };
    #[cfg(cyxia_file_read_client)]
    let root = tables.address();
    #[cfg(cyxia_file_read_client)]
    let asid = tables.asid();
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    #[cfg(cyxia_business_task_services)]
    let mut group = task_services::take(slot, epoch);
    let exit_margin = EXIT_MARGIN_NS;
    #[cfg(cyxia_file_read_client)]
    let exit_margin = if slot == file_owner::CPU {
        file_owner::EXIT_MARGIN_NS
    } else {
        exit_margin
    };
    #[cfg(cyxia_business_task_services)]
    let exit_margin = if group.is_some() {
        TASK_SERVICE_EXIT_MARGIN_NS
    } else {
        exit_margin
    };
    let observed_epoch = EPOCH.load(Ordering::Acquire);
    if observed_epoch != epoch {
        #[cfg(target_os = "none")]
        RETIRE_REASON[slot].store(0x3001, core::sync::atomic::Ordering::Release);
        #[cfg(all(
            feature = "v0303-native-fork-vm-trial",
            not(feature = "v0303-group-arena-trial"),
            not(feature = "v0303-dynamic-runtime-trial")
        ))]
        observe_fork_retirement(
            slot,
            task_services::parallel::fork_observation::Origin::AfterTakeEpoch,
            None,
            epoch,
            observed_epoch,
            now_ns(),
            None,
            None,
            Some(context),
        );
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        worker_observation::record(
            slot,
            worker_observation::Origin::AfterTakeEpoch,
            None,
            epoch,
            observed_epoch,
            now_ns(),
            thread,
            0,
            layout(epoch),
            None,
        );
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if file_worker_observation::observes(slot) {
            file_worker_observation::record(
                slot,
                file_worker_observation::Origin::AfterTakeEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                None,
                layout(epoch),
                None,
                Some([context.esr, context.far, context.pc]),
                TURNS[index].load(Ordering::Acquire),
            );
        }
        retire(
            slot,
            thread,
            storage,
            context,
            #[cfg(cyxia_business_task_services)]
            &mut group,
        );
    }
    let exec = signed_exec_trap::Execution::configure().unwrap_or_else(|| fatal(BUSINESS_FAULT));
    let mut sleeping_until = None;
    let mut pending_permit = None;
    loop {
        if pending_permit.is_some() {
            if let Some(receipt) = settlement::take(slot) {
                drop(pending_permit.take());
                settlement_finish::finish(
                    slot,
                    epoch,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                    receipt,
                );
            } else {
                // All scheduler and ordinary guards have been released. This
                // established idle path restores IRQs before its timer wait.
                poll_later();
            }
            continue;
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        if (slot == GROUP_CPU || slot == GROUP_CPU + 1)
            && task_services::parallel::retirement_requested(epoch)
        {
            #[cfg(target_os = "none")]
            RETIRE_REASON[slot].store(0x3002, core::sync::atomic::Ordering::Release);
            retire(slot, thread, storage, context, &mut group);
        }
        let observed_epoch = EPOCH.load(Ordering::Acquire);
        if observed_epoch != epoch {
            #[cfg(target_os = "none")]
            RETIRE_REASON[slot].store(0x3003, core::sync::atomic::Ordering::Release);
            #[cfg(all(
                feature = "v0303-native-fork-vm-trial",
                not(feature = "v0303-group-arena-trial"),
                not(feature = "v0303-dynamic-runtime-trial")
            ))]
            observe_fork_retirement(
                slot,
                task_services::parallel::fork_observation::Origin::LoopEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                None,
                None,
                Some(context),
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            worker_observation::record(
                slot,
                worker_observation::Origin::LoopEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                0,
                layout(epoch),
                None,
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if file_worker_observation::observes(slot) {
                file_worker_observation::record(
                    slot,
                    file_worker_observation::Origin::LoopEpoch,
                    None,
                    epoch,
                    observed_epoch,
                    now_ns(),
                    thread,
                    None,
                    layout(epoch),
                    None,
                    Some([context.esr, context.far, context.pc]),
                    TURNS[index].load(Ordering::Acquire),
                );
            }
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
        // No pending business receipt, no borrowed scheduler and no
        // ordinary permit. Sleeping roots still service a paid handoff.
        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        if role_worker::step(slot, epoch) {
            continue;
        }
        #[cfg(cyxia_business_task_services)]
        if let Some(group) = group.as_mut() {
            group.wake();
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        task_services::parallel::wake(epoch);
        #[cfg(cyxia_file_owner_package)]
        file_owner::wake(slot, epoch);
        if let Some(wake_ns) = sleeping_until {
            let start_ns = now_ns();
            if start_ns < wake_ns {
                #[cfg(cyxia_resident_net)]
                let network_ready = network_worker::running_on(slot, epoch);
                #[cfg(not(cyxia_resident_net))]
                let network_ready = false;
                let other_ready = network_ready;
                #[cfg(cyxia_business_task_services)]
                let other_ready =
                    other_ready || group.as_ref().is_some_and(|group| group.has_child());
                #[cfg(cyxia_file_owner_package)]
                let other_ready = other_ready || file_owner::thread(slot, epoch).is_some();
                if !other_ready {
                    sleep_until(wake_ns.min(start_ns.saturating_add(POLL_NS)), false);
                    continue;
                }
            } else {
                match try_scheduler(|scheduler| scheduler.set_runnable(thread, true, now_ns())) {
                    Some(Ok(())) => sleeping_until = None,
                    Some(Err(_)) => fatal(BUSINESS_FAULT),
                    None => {
                        poll_later();
                        continue;
                    }
                }
            }
        }
        let Ok(permit) = GATES[slot].try_enter(token) else {
            poll_later();
            continue;
        };
        let observed_epoch = EPOCH.load(Ordering::Acquire);
        if observed_epoch != epoch {
            #[cfg(target_os = "none")]
            RETIRE_REASON[slot].store(0x3004, core::sync::atomic::Ordering::Release);
            drop(permit);
            #[cfg(all(
                feature = "v0303-native-fork-vm-trial",
                not(feature = "v0303-group-arena-trial"),
                not(feature = "v0303-dynamic-runtime-trial")
            ))]
            observe_fork_retirement(
                slot,
                task_services::parallel::fork_observation::Origin::AfterPermitEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                None,
                None,
                Some(context),
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            worker_observation::record(
                slot,
                worker_observation::Origin::AfterPermitEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                0,
                layout(epoch),
                None,
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if file_worker_observation::observes(slot) {
                file_worker_observation::record(
                    slot,
                    file_worker_observation::Origin::AfterPermitEpoch,
                    None,
                    epoch,
                    observed_epoch,
                    now_ns(),
                    thread,
                    None,
                    layout(epoch),
                    None,
                    Some([context.esr, context.far, context.pc]),
                    TURNS[index].load(Ordering::Acquire),
                );
            }
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
        // Receipt delivery, epoch retirement and owner wakes above remain
        // live. Never hold a permit or the scheduler gate across this wait.
        // Every startup-catalog non-RT business profile shares the measured
        // GENERAL-dispatch pacing gate: a burst of short dispatches can
        // otherwise publish settlements faster than CPU0 can drain them
        // inside the unchanged 2 ms EL1 coordination envelope.
        #[cfg(all(
            cyxia_business_package,
            cyxia_startup_catalog,
            not(cyxia_business_realtime)
        ))]
        if super::signed_resident::dynamic_dispatch_deferred(now_ns()) {
            drop(permit);
            poll_later();
            continue;
        }
        let placement = layout(epoch);
        if !on_signed_cpu(slot) || placement.business_mask & (1 << slot) == 0 {
            drop(permit);
            poll_later();
            continue;
        }
        let started = timer::cpu_ticks();
        #[cfg(cyxia_completion_supply)]
        let mut paired_completion: Option<
            cyxia_prototype::domains::tasks::CompletionReservation,
        > = None;
        let dispatched = try_scheduler(|scheduler| {
            let mut operation_now_ns = now_ns();
            let mut rejected_sequence = 0;
            #[cfg(any(
                feature = "v0303-dynamic-runtime-trial",
                all(
                    feature = "v0303-native-fork-vm-trial",
                    not(feature = "v0303-group-arena-trial")
                )
            ))]
            let mut rejected_dispatch = None;
            let result = (|| {
                // Classify under the scheduler gate, before taking credit.
                // The existing no-selection path drops the permit and waits.
                #[cfg(all(cyxia_business_realtime, cyxia_startup_catalog))]
                if native_turn::defer_general(
                    scheduler,
                    thread,
                    super::signed_resident::dynamic_dispatch_deferred(operation_now_ns),
                ) {
                    return Ok(None);
                }
                #[cfg(feature = "v0303-realtime")]
                let maximum_ns = native_turn::DISPATCH_NS;
                #[cfg(not(feature = "v0303-realtime"))]
                let maximum_ns = MAX_SLICE_NS;
                // The first page-fault / forced-stop turn performs its EL1
                // stop fence and leaf installation inside the same dispatch
                // as the faulting EL0. Reserve explicit bounded stop headroom
                // for the group-parallel and dynamic-channel builds;
                // task_service_el0_basis keeps the EL0 deadline on the
                // unchanged MAX_SLICE_NS basis and the scheduler's
                // actual <= reserved check is not relaxed.
                #[cfg(all(
                    any(
                        feature = "v0303-group-parallel-trial",
                        feature = "v0303-dynamic-channel-trial"
                    ),
                    not(cyxia_business_realtime),
                    not(cyxia_resident_net)
                ))]
                let maximum_ns = maximum_ns + TASK_SERVICE_STOP_RESERVE_NS;
                #[cfg(cyxia_completion_supply)]
                let dispatch = completion_supply::dispatch(
                    scheduler,
                    slot,
                    placement,
                    operation_now_ns,
                    maximum_ns,
                    HEADROOM_NS,
                    &mut paired_completion,
                )?;
                #[cfg(not(cyxia_completion_supply))]
                let dispatch = scheduler.dispatch_with_window_headroom(
                    slot,
                    placement,
                    operation_now_ns,
                    maximum_ns,
                    HEADROOM_NS,
                )?;
                #[cfg(cyxia_business_realtime)]
                {
                    realtime::update_alarm(scheduler, slot);
                    if dispatch.is_none() && realtime::terminal(scheduler, thread) {
                        return Err(cyxia_prototype::domains::Error::Expired);
                    }
                }
                #[cfg(cyxia_resident_net)]
                let dispatch = dispatch.map(|grant| {
                    if grant.thread == network_worker::thread(epoch)
                        && grant.reserved_ns == MAX_SLICE_NS
                    {
                        scheduler
                            .resize_dispatch(grant, network_worker::MAX_SLICE_NS)
                            .unwrap_or(grant)
                    } else {
                        grant
                    }
                });
                #[cfg(feature = "v0303-realtime")]
                let guarded = native_turn::guarded(scheduler, thread);
                #[cfg(feature = "v0303-realtime")]
                let dispatch = if guarded && !native_turn::PLAIN_NATIVE {
                    dispatch.map(|grant| native_turn::reserve_stop(scheduler, grant, thread))
                } else {
                    dispatch
                };
                let too_short = |grant: cyxia_prototype::domains::tasks::Dispatch| {
                    #[cfg(feature = "v0303-realtime")]
                    if guarded && grant.thread == thread {
                        return grant.reserved_ns < native_turn::NATIVE_TURN_NS;
                    }
                    // The dynamic root also validates complete leaf tables
                    // during exit. A residual grant can clear the generic
                    // exit margin without funding a full preparation turn.
                    #[cfg(all(
                        cyxia_business_task_services,
                        any(
                            feature = "v0303-browser-image-trial",
                            all(
                                feature = "v0303-dynamic-runtime-trial",
                                not(cyxia_business_realtime)
                            )
                        )
                    ))]
                    if slot == GROUP_CPU && grant.thread == thread {
                        return grant.reserved_ns < MAX_SLICE_NS;
                    }
                    grant.reserved_ns <= exit_margin
                };
                // Do not enter a non-cooperative native root on a short
                // window tail. Service and child receipts keep their own
                // limits. Unselected roots can retry after replenishment.
                if let Some(grant) = dispatch
                    && too_short(grant)
                {
                    rejected_sequence = grant.sequence;
                    #[cfg(any(
                        feature = "v0303-dynamic-runtime-trial",
                        all(
                            feature = "v0303-native-fork-vm-trial",
                            not(feature = "v0303-group-arena-trial")
                        )
                    ))]
                    {
                        rejected_dispatch = Some(grant);
                    }
                    operation_now_ns = now_ns();
                    #[cfg(cyxia_completion_supply)]
                    completion_supply::cancel_prepayment(scheduler, grant, paired_completion)?;
                    scheduler.cancel_unstarted(grant, operation_now_ns)?;
                    #[cfg(cyxia_business_realtime)]
                    if realtime::unusable(scheduler, grant, exit_margin, operation_now_ns)? {
                        return Err(cyxia_prototype::domains::Error::Budget);
                    }
                    return Ok::<_, cyxia_prototype::domains::Error>(None);
                }
                #[cfg(cyxia_business_realtime)]
                if let Some(grant) = dispatch {
                    realtime::dispatched(scheduler, grant);
                }
                Ok(dispatch)
            })();
            #[cfg(all(
                feature = "v0303-native-fork-vm-trial",
                not(feature = "v0303-group-arena-trial"),
                not(feature = "v0303-dynamic-runtime-trial")
            ))]
            if let Err(error) = result
                && error != cyxia_prototype::domains::Error::Busy
            {
                use task_services::parallel::fork_observation::Origin;
                let origin = if rejected_sequence == 0 {
                    Origin::DispatchRejected
                } else {
                    Origin::UnstartedCancelFailed
                };
                observe_fork_retirement(
                    slot,
                    origin,
                    Some(error),
                    epoch,
                    EPOCH.load(Ordering::Acquire),
                    operation_now_ns,
                    rejected_dispatch,
                    None,
                    Some(context),
                );
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if let Err(error) = result
                && error != cyxia_prototype::domains::Error::Busy
            {
                let origin = if rejected_sequence == 0 {
                    worker_observation::Origin::DispatchRejected
                } else {
                    worker_observation::Origin::UnstartedCancelFailed
                };
                worker_observation::record(
                    slot,
                    origin,
                    Some(error),
                    epoch,
                    EPOCH.load(Ordering::Acquire),
                    operation_now_ns,
                    thread,
                    rejected_sequence,
                    placement,
                    Some(scheduler),
                );
                if file_worker_observation::observes(slot) {
                    let origin = if rejected_dispatch.is_some() {
                        file_worker_observation::Origin::UnstartedCancelFailed
                    } else {
                        file_worker_observation::Origin::DispatchRejected
                    };
                    let turn = rejected_dispatch.map(|dispatch| file_worker_observation::Turn {
                        dispatch,
                        actual_ns: None,
                        finished_ns: None,
                        state: None,
                        entered: None,
                        failed: None,
                        timing: None,
                    });
                    let base_context = rejected_dispatch
                        .is_none_or(|dispatch| dispatch.thread == thread)
                        .then_some([context.esr, context.far, context.pc]);
                    file_worker_observation::record(
                        slot,
                        origin,
                        Some(error),
                        epoch,
                        EPOCH.load(Ordering::Acquire),
                        operation_now_ns,
                        thread,
                        turn,
                        placement,
                        Some(scheduler),
                        base_context,
                        TURNS[index].load(Ordering::Acquire),
                    );
                }
            }
            result
        });
        let Some(Ok(Some(dispatch))) = dispatched else {
            drop(permit);
            // Busy is a pre-admission refusal: no new Dispatch exists to
            // settle or refund. Retain the context and original obligations
            // for the existing bounded poll, just as when the gate is held.
            if let Some(Err(error)) = dispatched {
                let code = match error {
                    cyxia_prototype::domains::Error::Budget => 6,
                    cyxia_prototype::domains::Error::Stale => 4,
                    cyxia_prototype::domains::Error::Expired => 8,
                    cyxia_prototype::domains::Error::Conflict => 7,
                    cyxia_prototype::domains::Error::Auth => 2,
                    _ => 0,
                };
                #[cfg(target_os = "none")]
                RETIRE_REASON[slot].store(0x4000 | code, core::sync::atomic::Ordering::Release);
            }
            if matches!(dispatched, Some(Err(error)) if error != cyxia_prototype::domains::Error::Busy)
            {
                retire(
                    slot,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                );
            }
            poll_later();
            continue;
        };
        #[cfg(feature = "v0303-group-parallel-trial")]
        if task_services::parallel::owns(dispatch.thread) {
            let margin = TASK_SERVICE_EXIT_MARGIN_NS;
            let remaining = task_service_el0_basis(dispatch.reserved_ns)
                .saturating_sub(margin)
                .saturating_sub(timer::cpu_elapsed_ns(started));
            let now = now_ns();
            let latest = dispatch.stop_at_ns.saturating_sub(margin);
            let wall = remaining.min(latest.saturating_sub(now));
            #[cfg(cyxia_business_realtime)]
            let wall = native_turn::timer_interval(wall);
            let (deadline_ns, deadline) = turn_deadline(now, wall, latest);
            let turn = if deadline > timer::ticks() && is_live_epoch(epoch) {
                task_services::parallel::drive(
                    slot,
                    dispatch.thread,
                    context,
                    &mut sleeping_until,
                    exec,
                    deadline,
                    deadline_ns,
                )
            } else {
                task_services::parallel::Turn {
                    state: RunState::Runnable,
                    code: 0,
                    entered: false,
                    continued: false,
                }
            };
            let mut request = settlement::Request::new(dispatch, turn.state, turn.entered);
            request.origin = settlement::Origin::Parallel;
            request.cost_ns = timer::cpu_elapsed_ns(started);
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            {
                request.placement = placement;
            }
            request.code = turn.code;
            request.continued = turn.continued;
            request.deadline_ns = deadline_ns;
            if let Some(receipt) = settlement::submit(request) {
                drop(permit);
                settlement_finish::finish(
                    slot,
                    epoch,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                    receipt,
                );
            } else {
                pending_permit = Some(permit);
            }
            continue;
        }
        #[cfg(cyxia_resident_net)]
        if dispatch.thread == network_worker::thread(epoch) {
            let state = network_worker::advance(dispatch, started);
            let mut request = settlement::Request::new(dispatch, state, true);
            request.origin = settlement::Origin::Network;
            request.cost_ns = timer::cpu_elapsed_ns(started);
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            {
                request.placement = placement;
            }
            if let Some(receipt) = settlement::submit(request) {
                drop(permit);
                settlement_finish::finish(
                    slot,
                    epoch,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                    receipt,
                );
            } else {
                pending_permit = Some(permit);
            }
            continue;
        }
        #[cfg(cyxia_business_task_services)]
        if dispatch.thread == thread
            && EPOCH.load(Ordering::Acquire) == epoch
            && let Some(group) = group.as_mut()
        {
            group.finish_owner_work(context);
        }
        #[cfg(cyxia_file_owner_package)]
        let owner_turn = file_owner::thread(slot, epoch) == Some(dispatch.thread);
        #[cfg(cyxia_file_owner_package)]
        let exit_margin = if owner_turn {
            file_owner::EXIT_MARGIN_NS
        } else {
            exit_margin
        };
        let remaining = task_service_el0_basis(dispatch.reserved_ns)
            .saturating_sub(exit_margin)
            .saturating_sub(timer::cpu_elapsed_ns(started));
        let now = now_ns();
        let latest = dispatch.stop_at_ns.saturating_sub(exit_margin);
        let wall = remaining.min(latest.saturating_sub(now));
        #[cfg(feature = "v0303-realtime")]
        let wall = native_turn::timer_interval(wall);
        let (deadline_ns, deadline) = turn_deadline(now, wall, latest);
        let mut entered = deadline > timer::ticks() && EPOCH.load(Ordering::Acquire) == epoch;
        let mut failed = false;
        #[cfg(cyxia_business_realtime)]
        let mut periodic_sleep = None;
        #[cfg(cyxia_business_task_services)]
        let mut child_exit = 0;
        #[cfg(cyxia_linux_process)]
        let linux_setup_ns = timer::cpu_elapsed_ns(started);
        #[cfg(cyxia_linux_process)]
        let mut linux_continued = false;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        let mut turn_path = file_worker_observation::TurnPath::NotEntered;
        let next = 'turn: {
            if !entered {
                break 'turn RunState::Runnable;
            }
            #[cfg(cyxia_file_owner_package)]
            if owner_turn {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::FileOwner;
                }
                let (state, ran) = file_owner::drive(
                    slot,
                    epoch,
                    exec,
                    deadline,
                    #[cfg(feature = "v0303-dynamic-runtime-trial")]
                    (started, &dispatch),
                );
                entered = ran;
                break 'turn state;
            }
            #[cfg(cyxia_business_task_services)]
            if dispatch.thread != thread {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::GroupChild;
                }
                let group = group
                    .as_mut()
                    .filter(|group| group.child_key() == dispatch.thread)
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let (state, code, ran) = group.drive_child(exec, deadline);
                entered = ran;
                child_exit = code;
                break 'turn state;
            }
            #[cfg(cyxia_linux_process)]
            if let Some(group) = group.as_mut()
                && let Some(state) = group.resume_linux(context, now.saturating_add(wall))
            {
                // Continuation work consumes this dispatch, without a
                // second EL0 entry or a replacement Linux request key.
                linux_continued = true;
                entered = false;
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::LinuxContinuation;
                }
                break 'turn state;
            }
            let returned = enter_tracked(
                slot,
                context,
                tables,
                exec,
                deadline,
                #[cfg(cyxia_business_task_services)]
                group.as_deref_mut(),
            );
            let Some(returned) = returned else {
                entered = false;
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::EntryRefused;
                }
                break 'turn RunState::Runnable;
            };
            #[cfg(cyxia_linux_process)]
            if let Some(group) = group.as_mut() {
                group.authenticate_linux_stop(returned.root_asid);
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            {
                turn_path = match &returned.event {
                    signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Timer,
                    signed_exec_trap::Return::Yield => file_worker_observation::TurnPath::Yield,
                    signed_exec_trap::Return::Emulated => {
                        file_worker_observation::TurnPath::Emulated
                    }
                    signed_exec_trap::Return::TerminateTask => {
                        file_worker_observation::TurnPath::TerminateTask
                    }
                    signed_exec_trap::Return::Syscall => file_worker_observation::TurnPath::Syscall,
                    signed_exec_trap::Return::FailStop => {
                        file_worker_observation::TurnPath::FailStop
                    }
                };
            }
            match returned.event {
                signed_exec_trap::Return::Timer
                | signed_exec_trap::Return::Yield
                | signed_exec_trap::Return::Emulated => RunState::Runnable,
                signed_exec_trap::Return::TerminateTask => {
                    #[cfg(cyxia_business_task_services)]
                    if group
                        .as_mut()
                        .is_some_and(|group| group.fault(context, returned.root_asid))
                    {
                        break 'turn RunState::Runnable;
                    }
                    let actor = Identity {
                        id: thread.id,
                        generation: thread.generation,
                    };
                    recovery::record_business_failure(actor, context.esr, context.far)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    #[cfg(feature = "v0303-dynamic-runtime-trial")]
                    if let Some(group) = group.as_mut() {
                        break 'turn group.dynamic_fault_exit(context, now.saturating_add(wall));
                    }
                    failed = true;
                    RunState::Exited
                }
                signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
                signed_exec_trap::Return::Syscall => {
                    #[cfg(cyxia_business_realtime)]
                    if dispatch.thread == thread {
                        let native_abi = true;
                        #[cfg(cyxia_linux_process)]
                        let native_abi = slot != GROUP_CPU;
                        periodic_sleep = realtime::sleep_request(context, native_abi);
                    }
                    #[cfg(cyxia_business_task_services)]
                    if let Some(group) = group.as_mut() {
                        #[cfg(cyxia_linux_process)]
                        let syscall_deadline = now.saturating_add(wall);
                        #[cfg(not(cyxia_linux_process))]
                        let syscall_deadline = latest;
                        break 'turn group.syscall(
                            context,
                            &mut sleeping_until,
                            syscall_deadline,
                            returned.root_asid,
                        );
                    }
                    #[cfg(cyxia_file_read_client)]
                    if file_owner::client_read::client_syscall(
                        epoch,
                        Identity {
                            id: thread.id,
                            generation: thread.generation,
                        },
                        root,
                        asid,
                        context,
                    ) {
                        break 'turn RunState::Runnable;
                    }
                    lifecycle_syscall(context, &mut sleeping_until)
                }
            }
        };
        #[cfg(cyxia_linux_process)]
        let linux_before_settle_ns = timer::cpu_elapsed_ns(started);
        let mut request = settlement::Request::new(dispatch, next, entered);
        request.cost_ns = timer::cpu_elapsed_ns(started);
        #[cfg(cyxia_completion_supply)]
        {
            request.completion = paired_completion;
            request.stopped_ns = now_ns();
        }
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        {
            request.placement = placement;
        }
        request.failed = failed;
        request.wall_ns = wall;
        request.exit_margin_ns = exit_margin;
        #[cfg(target_os = "none")]
        {
            request.deadline_ns = deadline_ns;
        }
        #[cfg(cyxia_business_realtime)]
        {
            request.periodic_sleep = periodic_sleep.filter(|wake| Some(*wake) == sleeping_until);
        }
        #[cfg(cyxia_business_task_services)]
        {
            request.code = child_exit;
        }
        #[cfg(cyxia_file_owner_package)]
        {
            request.owner_turn = owner_turn;
        }
        #[cfg(cyxia_linux_process)]
        {
            request.setup_ns = linux_setup_ns;
            request.before_settle_ns = linux_before_settle_ns;
            request.continued = linux_continued;
        }
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        {
            request.turn_path = turn_path;
        }
        if let Some(receipt) = settlement::submit(request) {
            drop(permit);
            settlement_finish::finish(
                slot,
                epoch,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
                receipt,
            );
        } else {
            pending_permit = Some(permit);
        }
    }
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn file_owner_active(epoch: u64) -> bool {
    is_live_epoch(epoch) && file_owner::active(epoch)
}

fn lifecycle_syscall(context: &mut user::Context, sleeping_until: &mut Option<u64>) -> RunState {
    let call = match decode_aarch64_lifecycle_svc_v3(ABI_VERSION, context.esr, &context.regs) {
        Ok(call) => call,
        Err(error) => {
            context.regs[0] = preflight_errno(error) as u64;
            return RunState::Runnable;
        }
    };
    lifecycle_call(context, sleeping_until, call)
}

fn lifecycle_call(
    context: &mut user::Context,
    sleeping_until: &mut Option<u64>,
    call: cyxia_kernel_core::security::syscall_v3::ValidatedCall,
) -> RunState {
    context.regs[0] = 0;
    match call.operation {
        Syscall::Exit => return RunState::Exited,
        Syscall::Clock => {
            context.regs[0] = read_clock_v3().unwrap_or_else(|_| fatal(BUSINESS_FAULT)) as u64;
        }
        Syscall::Sleep => {
            let now = read_clock_v3().unwrap_or_else(|_| fatal(BUSINESS_FAULT)) as u64;
            if call.args[0] > now {
                *sleeping_until = Some(call.args[0]);
                return RunState::Blocked;
            }
        }
        _ => (),
    }
    RunState::Runnable
}
