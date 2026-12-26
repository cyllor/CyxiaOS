//! Native CPU0 role lifecycle after signed boot admission.
//!
//! The signed roster starts after the disk's boot/security pair is confirmed.
//! Cold OFF stages only its local owners. Authorized network packages go to a
//! business CPU after confirmation of the same policy.
//! The locked per-vCPU QEMU PMU provides CPU debits, while the physical
//! timer enforces separate wall deadlines. The default catalog path keeps
//! one continuous CPU0 cursor from early boot through the durable media
//! handoff and the resident roles.

use super::super::IRQ_TIMING_BYTES;
#[cfg(cyxia_resident_net)]
use super::super::sec_n_broker::{BootIdentity, signer::Signer};
use super::super::signed_exec_trap::{Execution, Return};
use super::role_loader::{
    RoleLaunch, read_clock_v3, registered_role_abi, registered_role_binding, retire_stopped_role,
};
#[cfg(cyxia_business_package)]
use super::signed_business;
#[cfg(cyxia_business_package)]
use super::signed_control::DecisionServicePhase;
#[cfg(cyxia_startup_catalog)]
use super::startup_catalog::{self, NetworkDeployment};
use super::{
    BootInfo, E_AUTH, Error, ExceptionFrame, IRQS, Identity, NativeRole, NativeRoleManifest,
    Ordering, ROLE_COUNT, ROLES, Role, TIMER_IRQ, bring_up_production, cpu, frames, gic,
    load_role_with_identity, media_staging, now_ns, ns_from_ticks, pie_context, profile, recovery,
    report, report_payload, resident, role_asid, timer, trapped_ttbr0, user,
};
#[cfg(cyxia_resident_net)]
use super::{net_entropy::Entropy, net_resident::Resident, network_worker};
#[cfg(cyxia_startup_catalog)]
use super::{signed_control, signed_syscalls};
use crate::machine::enqueue_resident_frame;
#[cfg(all(cyxia_startup_catalog, not(cyxia_control_plane_disabled)))]
use core::mem::MaybeUninit;
use core::ptr::addr_of_mut;
use core::sync::atomic::AtomicU64;
#[cfg(cyxia_startup_catalog)]
use cyxia_kernel_core::control_plane::attachment::{Attachment, Session};
#[cfg(cyxia_startup_catalog)]
use cyxia_kernel_core::control_plane::role_budget_v0199::{RecoveryOrder, RecoveryWork};
#[cfg(cyxia_business_package)]
use cyxia_kernel_core::control_plane::role_budget_v0199::KERNEL_COORDINATION_LIMIT_NS;
#[cfg(all(cyxia_startup_catalog, not(cyxia_control_plane_disabled)))]
use cyxia_kernel_core::control_plane::security_finding::{
    FINDING_REVIEW_POOL_BYTES, FindingCustody,
};
#[cfg(cyxia_business_package)]
use cyxia_kernel_core::control_plane::decision_record_v3::DECISION_BYTES;
#[cfg(cyxia_startup_catalog)]
use cyxia_kernel_core::security::syscall_v3::{ABI_VERSION, ValidatedCall};
#[cfg(cyxia_startup_catalog)]
use cyxia_kernel_core::security::{Error as SvcError, durable_role_epoch_v0199::StopEvidence};
use cyxia_kernel_core::{
    console::OutputQueue,
    control_plane::{
        apply_report_v1::{BINDING_BYTES, ExecutorBindingV1, MAX_BINDINGS},
        control_pool_v0199::{Contract, Row, check_charges},
        control_rpc_v1::CONTROL_RPC_POOL_BYTES,
        cost_observation_v040::CpuCounters,
        pie_image_v0199::ROLE_STACK_BYTES,
        role_budget_v0199::{CLASS_LIMITS, Class, Cpu0BudgetLedger, Settlement, Turn, WINDOW_NS},
        role_manifest_v0199::ValidatedLifecycleManifest,
    },
    security::{
        audit_denials_v2::DenialCounters,
        durable_role_epoch_v0199::ConfirmedBootPolicy,
        offline_config_v1::VerifiedOfflineConfig,
        startup_catalog_v0199::role_services::RoleServices,
        syscall::Syscall,
        syscall_binding::{AbiBinding, Dispatch},
    },
};

#[path = "signed_budget_trace.rs"]
mod budget_trace;
#[path = "signed_resident/console_turn.rs"]
mod console_turn;
#[cfg(cyxia_startup_catalog)]
#[path = "signed_resident/snapshots.rs"]
mod snapshots;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "signed_resident/fence_observation.rs"]
mod fence_observation;
#[path = "signed_resident/activity.rs"]
mod activity;
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
#[path = "signed_resident/role_transfer.rs"]
mod role_transfer;
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
#[path = "signed_resident/role_handoff.rs"]
mod role_handoff;
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
use signed_syscalls::EndpointTurn;
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
pub(super) use role_handoff::{remote_role_pending, run_remote_role};

const fn kernel_metadata_charge() -> usize {
    let bytes = core::mem::size_of::<DenialCounters>() + IRQ_TIMING_BYTES + activity::METADATA_BYTES;
    #[cfg(feature = "v0303-group-parallel-trial")]
    let bytes = bytes + console_turn::METADATA_BYTES;
    #[cfg(cyxia_business_package)]
    let bytes = bytes + core::mem::size_of::<cyxia_prototype::domains::tasks::Scheduler>()
        + signed_business::SETTLEMENT_METADATA_BYTES;
    #[cfg(all(cyxia_business_package, feature = "v040-time-quality-candidate"))]
    let bytes = bytes + signed_business::CLOCK_OBSERVATION_BYTES;
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    let bytes = bytes + core::mem::size_of_val(&REMOTE_ROLE_TTBR0);
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    let bytes = bytes + role_handoff::METADATA_BYTES + signed_business::ROLE_WORKER_METADATA_BYTES
        + super::role_loader::HANDOFF_METADATA_BYTES;
    #[cfg(cyxia_business_realtime)]
    let bytes = bytes + signed_business::REALTIME_METADATA_BYTES;
    #[cfg(cyxia_startup_catalog)]
    let bytes = bytes + budget_trace::WAIT_TRACE_BYTES;
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    let bytes = bytes + super::role_loader::RETIREMENT_BYTES;
    #[cfg(cyxia_startup_catalog)]
    let bytes = bytes + core::mem::size_of::<AtomicU64>(); // CPU0 scratch idle request
    #[cfg(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial"))]
    let bytes = bytes + crate::virtio_platform::BLOCK_BUDGET_OBSERVATION_BYTES;
    #[cfg(cyxia_business_task_services)]
    let bytes = bytes + signed_business::LOCK_TICKET_PROTECTED_BYTES
        + signed_business::OWNER_CONTEXT_METADATA_BYTES;
    #[cfg(all(cyxia_business_package, feature = "v0303-dynamic-runtime-trial"))]
    let bytes = bytes + signed_business::DYNAMIC_WORKER_OBSERVATION_BYTES
        + signed_business::FILE_WORKER_OBSERVATION_BYTES;
    #[cfg(all(cyxia_business_package, cyxia_startup_catalog))]
    let bytes = bytes + core::mem::size_of::<AtomicU64>(); // DYNAMIC_DISPATCH_RESUME_NS
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let bytes = bytes + fence_observation::METADATA_BYTES;
    #[cfg(cyxia_business_package)]
    let bytes = bytes + core::mem::size_of::<[DecisionTotals; 2]>()
        + core::mem::size_of::<[[u64; 5]; 3]>() + core::mem::size_of::<AtomicU64>();
    bytes
}

// These compositions have a fixed aggregate allocation. Reject an image
// that cannot pass the existing runtime charge gate before it can be signed
// or booted; individual VM and runtime bounds do not prove the sum fits.
#[cfg(all(
    cyxia_business_task_services,
    any(
        feature = "v0303-browser-profile",
        feature = "v0303-group-arena-trial",
        all(
            feature = "v0303-browser-capacity-trial",
            not(feature = "v0303-dynamic-runtime-trial")
        ),
        all(
            any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
            not(any(
                feature = "v0303-browser-image-trial",
                feature = "v0303-native-fork-vm-trial"
            ))
        )
    )
))]
const _: () = assert!(kernel_metadata_charge() <= Row::KernelMetadata.limit_bytes());

// Immutable compiled-size observation. Admission below consumes this same
// value; the report never grants capacity or substitutes for check_charges.
#[cfg(any(feature = "v0303-group-parallel-trial", feature = "v0303-browser-capacity-trial"))]
#[used]
#[unsafe(export_name = "V0303_KERNEL_METADATA_REPORT")]
static KERNEL_METADATA_REPORT: [u64; 4] = [
    0x4359_584d_4554_4131, 1,
    kernel_metadata_charge() as u64,
    Row::KernelMetadata.limit_bytes() as u64,
];

// The signed scratch profile keeps its original complete lifecycle roster.
const COLD_OFF: bool = cfg!(cyxia_startup_catalog) && !crate::CONTROL_PLANE_ENABLED;

pub(super) const fn role_dispatch_enabled(role: Role, local: bool) -> bool {
    cyxia_kernel_core::control_plane::attachment::dispatch_enabled(
        role,
        crate::CONTROL_PLANE_ENABLED,
        cfg!(cyxia_business_package) && local,
    )
}

const CLOCK: u16 = 1;
const YIELD: u16 = 1 << 1;
const SLEEP: u16 = 1 << 2;
const DENIED: u16 = 1 << 3;
const EVIDENCE_WINDOWS: u64 = 4;
// One bounded recovery/RT-trace drain turn may be earned per evidence frame
// (progress, CPU, business). A slow console cadence has no natural Roles
// drain below proof_window, so up to this many drain turns can follow the
// evidence cycle before progress must run again. A fast cadence clears the
// credit on its natural drain turn, preserving the prior evidence schedule.
#[cfg(cyxia_business_realtime)]
const DRAIN_CREDIT_MAX: u8 = 3;
const RECOVERY_NS: u64 = CLASS_LIMITS[Class::Recovery as usize];
const LOAD_EVIDENCE: bool = crate::CONTROL_PLANE_ENABLED
    && cfg!(all(
        cyxia_startup_catalog,
        feature = "v020-production-sec-s-load"
    ));
const CONSOLE_TURN_NS: u64 = 1_000_000;
const CONSOLE_RETRY_NS: u64 = 1_000_000;
// Continuous EL1 gaps (timer/PMU sampling, settlement retry polling and the
// boundary wait) are charged to the same 2 ms kernel coordination envelope as
// paid console turns. Keep three quarters of a window for those unavoidable
// gaps; a console grant may only claim the remaining fourth. A full 1 ms
// grant admitted against an almost-spent window leaves the next gap no room
// and reports V020_SIGNED_RESIDENT_COORD_OVERRUN even though the same gaps
// fit the envelope on their own.
#[cfg(cyxia_business_package)]
const CONSOLE_GAP_HEADROOM_NS: u64 = KERNEL_COORDINATION_LIMIT_NS * 3 / 4;
#[cfg(cyxia_business_package)]
const MIN_CONSOLE_TURN_NS: u64 = CONSOLE_TURN_NS / 8;
const MAX_WALL_NS: u64 = 50_000_000;
#[cfg(cyxia_startup_catalog)]
const SIGNED_AUDIT_TURN_NS: u64 = 1_000_000;
#[cfg(cyxia_startup_catalog)]
const SIGNED_AUDIT_EXIT_NS: u64 = 750_000;
#[cfg(cyxia_business_package)]
const CONTROL_POLL_NS: u64 = 2_000_000;
#[cfg(cyxia_business_package)]
// A 250_000 ns control turn observed V0301_SIGNED_SNAPSHOT_PHASE
// b=252_759 c=250_000 and fenced the resident. control_turn has no
// checkpoint inside refresh_snapshot/tick_native, so give the admitted
// work enough room instead of treating the tail as a checkpoint.
const CONTROL_TURN_NS: u64 = 400_000;
#[cfg(cyxia_business_package)]
const CONTROL_SNAPSHOT_PHASES: u64 = 3;
#[cfg(cyxia_business_package)]
const CONTROL_DECISION_TURN_NS: u64 = 400_000;
#[cfg(cyxia_business_package)]
const CONTROL_DECISION_EXIT_NS: u64 = 150_000;
#[cfg(cyxia_business_package)]
const CONTROL_STARTUP_EXIT_NS: u64 = 200_000;
const DECISION_ROLE_QUANTUM_NS: u64 = 250_000;
#[cfg(cyxia_business_package)]
const FIXED_HANDOFF_ROSTER: bool = cfg!(all(
    feature = "v040-role-handoff", cyxia_startup_catalog,
    not(any(cyxia_mobile_roots, cyxia_business_realtime, feature = "v0303-domain-budget-trial"))
)) && !COLD_OFF && !LOAD_EVIDENCE;
#[cfg(cyxia_business_package)]
const CONTROL_STARTUP_ENTRY_CREDIT_NS: u64 = CONTROL_STARTUP_EXIT_NS + DECISION_ROLE_QUANTUM_NS / 2;
#[cfg(cyxia_business_package)]
const CONTROL_STARTUP_REGISTER_INGRESS_NS: u64 = 200_000;
#[cfg(cyxia_business_package)]
const CONTROL_STARTUP_NS: u64 = 2_000_000_000;
#[cfg(cyxia_startup_catalog)]
const STARTUP_OPERATION_MARGIN_NS: u64 = 2_000_000;
#[cfg(cyxia_startup_catalog)]
const MEDIA_OPERATION_MARGIN_NS: u64 = 3_500_000;
// A media turn that stops on its CPU checkpoint may leave part of the 8 ms
// Recovery class limit unspent in the current window. Reclaim only that
// measured remainder, and only when it can still fund a meaningful operation
// after its own tail margin. The full grant and the operation margin for a
// fresh turn are unchanged.
#[cfg(cyxia_startup_catalog)]
const MIN_MEDIA_TOPUP_NS: u64 = STARTUP_OPERATION_MARGIN_NS;
#[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
const FILE_RECOVERY_RETRY_NS: u64 = 2_000_000;
#[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
const MIN_FILE_RECOVERY_NS: u64 = 2 * STARTUP_OPERATION_MARGIN_NS;
const FATAL_ROLE_CONTEXT: u64 = 0x5731_1340;
const NO_MEDIA: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=signed_media_unavailable command=status\n";
const FENCED: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status\n";
#[cfg(feature = "v020-el1-kaslr")]
const KASLR_UNAVAILABLE: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=kaslr_unavailable command=status\n";
#[cfg(cyxia_startup_catalog)]
const UNQUALIFIED_PACKAGES: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=lifecycle_packages_unqualified command=status\n";
#[cfg(cyxia_startup_catalog)]
const NETWORK_POLICY_REJECTED: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=network_policy_rejected command=status\n";
#[cfg(cyxia_startup_catalog)]
const ROLE_SERVICES_REJECTED: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=role_services_unqualified command=status\n";
#[cfg(cyxia_startup_catalog)]
const SNAPSHOT_AUTHORITY_REJECTED: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=snapshot_authority_unqualified command=status\n";
#[cfg(cyxia_business_package)]
const UNQUALIFIED_BUSINESS: &[u8] =
    b"V020_STARTUP state=SECURE_DEGRADED reason=business_package_unqualified command=status\n";
// Each publisher supplies the expected root/ASID for its EL0 entry. The vector
// checks the captured translation and marks it for one foreground dispatch.
// All registered roots are page aligned and use no TTBR0 flags.
const CAPTURED: u64 = 1;
static ACTIVE_ROLE_TTBR0: AtomicU64 = AtomicU64::new(0);

// Dense registered slots 1..N have their own entry and unconsumed capture.
// A slot identifies a mailbox only. The role transfer owns authorization.
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
static REMOTE_ROLE_TTBR0: [AtomicU64; signed_business::BUSINESS_RECORDS - 1] =
    [const { AtomicU64::new(0) }; signed_business::BUSINESS_RECORDS - 1];
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
const ROLE_ROOT_MASK: u64 = 0x0000_ffff_ffff_f000;

// The PMU trace includes staged grants smaller than an ordinary Decision
// turn. A stopped-guest verifier needs the actual transition to distinguish
// those measurements from the first ordinary dispatch.
#[cfg(cyxia_business_package)]
#[unsafe(no_mangle)]
static V0301_SIGNED_ORDINARY_START_NS: AtomicU64 = AtomicU64::new(0);

// Stopped-guest evidence for the first staged Publisher ServiceCall. Each
// row follows its actual Decision grant: start, end, grant, use, generation.
#[cfg(cyxia_business_package)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V0301_SIGNED_PUBLISHER_STARTUP_PHASES: [[u64; 5]; 3] = [[0; 5]; 3];

#[cfg(cyxia_business_package)]
fn startup_publisher_sample_pending() -> bool {
    // SAFETY: This evidence belongs exclusively to the CPU0 foreground.
    unsafe { (*addr_of_mut!(V0301_SIGNED_PUBLISHER_STARTUP_PHASES))[0][0] == 0 }
}

#[cfg(cyxia_business_package)]
fn record_startup_publisher_phase(
    phase: DecisionServicePhase,
    start: Sample,
    end: Sample,
    grant: Turn,
    receipt: Settlement,
    generation: u64,
) {
    // SAFETY: Only CPU0 can settle a captured Publisher call. The external
    // reader observes this data after stopping all CPUs.
    let row = unsafe {
        &mut (*addr_of_mut!(V0301_SIGNED_PUBLISHER_STARTUP_PHASES))[(phase as usize) - 1]
    };
    if row[0] == 0 {
        *row = [
            start.wall,
            end.wall,
            grant.reserved_ns(),
            receipt.actual_ns,
            generation,
        ];
    }
}

// The dense boot trace seals at the first budget report. Count all ordinary
// Decision settlements through receipt readback, for controller then publisher.
#[cfg(cyxia_business_package)]
#[derive(Clone, Copy)]
#[repr(C)]
struct DecisionTotals {
    turns: u64,
    returns: u64,
    actual_max_ns: u64,
    grant_at_max_ns: u64,
    largest_grant_ns: u64,
    overruns: u64,
    last_finished_ns: u64,
}

#[cfg(cyxia_business_package)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V0301_SIGNED_DECISION_TOTALS: [DecisionTotals; 2] = [DecisionTotals {
    turns: 0,
    returns: 0,
    actual_max_ns: 0,
    grant_at_max_ns: 0,
    largest_grant_ns: 0,
    overruns: 0,
    last_finished_ns: 0,
}; 2];

#[cfg(cyxia_business_package)]
fn record_decision_total(grant: Turn, receipt: Settlement, returned: u64, start: u64, end: u64) {
    let (Class::Decision, Some((_, actor)), _) = grant.accounting_scope() else {
        return;
    };
    let opened = V0301_SIGNED_ORDINARY_START_NS.load(Ordering::Acquire);
    if opened == 0 || start < opened {
        return;
    }
    let slot = match actor.id {
        2 => 0,
        8 => 1,
        _ => return,
    };
    // SAFETY: only the CPU0 foreground settles these roles. The external
    // verifier reads this evidence only after stopping the whole machine.
    let row = unsafe { &mut (*addr_of_mut!(V0301_SIGNED_DECISION_TOTALS))[slot] };
    row.turns = row.turns.saturating_add(1);
    row.returns = row.returns.saturating_add(returned);
    if receipt.actual_ns > row.actual_max_ns {
        row.actual_max_ns = receipt.actual_ns;
        row.grant_at_max_ns = grant.reserved_ns();
    }
    row.largest_grant_ns = row.largest_grant_ns.max(grant.reserved_ns());
    if receipt.overrun || receipt.crossed_window {
        row.overruns = row.overruns.saturating_add(1);
    }
    row.last_finished_ns = end;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V020_SIGNED_DENIALS: DenialCounters = DenialCounters::new();

#[cfg(all(cyxia_startup_catalog, not(cyxia_control_plane_disabled)))]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V020_SIGNED_FINDING_POOL: MaybeUninit<FindingCustody> = MaybeUninit::uninit();

#[cfg(all(cyxia_startup_catalog, not(cyxia_control_plane_disabled)))]
fn with_finding_custody<T>(access: impl FnOnce(&mut FindingCustody) -> T) -> T {
    // SAFETY: only the serialized CPU0 foreground calls this after roster
    // installation. It cannot enter EL0 or another owner while borrowed.
    access(unsafe { (&mut *addr_of_mut!(V020_SIGNED_FINDING_POOL)).assume_init_mut() })
}

#[cfg(cyxia_startup_catalog)]
fn suspend_finding_role(member: NativeRole) -> Result<(), Error> {
    #[cfg(cyxia_control_plane_disabled)]
    let _ = member;
    #[cfg(not(cyxia_control_plane_disabled))]
    if matches!(member.role, Role::Security | Role::Supervisor) {
        with_finding_custody(|custody| custody.suspend_role(member.role, member.actor))?;
    }
    Ok(())
}

const _: () = assert!(core::mem::size_of::<ExecutorBindingV1>() <= BINDING_BYTES);

pub(super) fn role_entry_pending() -> bool {
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    match cpu::registered_slot() {
        None => return true,
        Some(0) => {}
        Some(slot) => {
            return remote_role_mailbox(slot)
                .is_none_or(|entry| entry.load(Ordering::Acquire) != 0);
        }
    }
    ACTIVE_ROLE_TTBR0.load(Ordering::Acquire) != 0
}

/// A queued report owns no outstanding CPU credit. In particular, the
/// RT_RELEASE and RT_SETTLE frames emitted by a Clock turn must not hold
/// its own Sleep turn behind UART backpressure. Recovery, control and
/// service requests always run first, even at a local release.
#[cfg(cyxia_business_package)]
fn local_turn_ready(protected: bool, console_quiescent: bool, timed_demand: bool) -> bool {
    !protected && (console_quiescent || timed_demand)
}

/// A fixed GENERAL root has neither a periodic release nor a migration
/// offer. Give it a short burst of probes after the normal service order,
/// even if the diagnostic frame cycle has not drained. No grant is issued
/// here. Stop probing at half the EL1 allowance, before worker backpressure.
#[cfg(cyxia_business_package)]
fn fixed_general_opportunity(
    ledger: &Cpu0BudgetLedger,
    now: u64,
    next_window: u64,
    attempts: u8,
) -> bool {
    // At most four attempts per role window, including unsuccessful claims.
    // The previous window cannot authorize extra work before roles run.
    !cfg!(any(cyxia_business_realtime, cyxia_mobile_roots))
        && attempts < 4
        && now / WINDOW_NS + 1 == next_window
        && ledger.aligned_window() == Some(now / WINDOW_NS)
        && ledger.kernel_coordination_spent() < KERNEL_COORDINATION_LIMIT_NS / 2
}

/// Required quiescent boundary for any local signed business turn.
///
/// Only the single CPU0 foreground loop calls the turn, after role,
/// console, control, recovery and settlement work. This predicate proves no
/// role capture/EL0 entry is in flight, no tracked process entry/stop is
/// pending and the CPU0 business entry/settlement mailboxes are empty. It is
/// rechecked after the turn acquires the dispatch gate.
#[cfg(cyxia_business_package)]
pub(super) fn cpu0_general_quiescent() -> bool {
    if ACTIVE_ROLE_TTBR0.load(Ordering::Acquire) != 0 {
        return false;
    }
    if signed_business::cpu0_general_retired() {
        return false;
    }
    #[cfg(cyxia_business_task_services)]
    if signed_business::tracked_entry_active(0) || signed_business::tracked_cpu0_stop_pending() {
        return false;
    }
    signed_business::cpu0_entry_quiescent()
        && signed_business::cpu0_settlement_quiescent()
        && signed_business::cpu0_dispatch_quiescent()
}

fn claim_role_entry(ttbr0: u64) -> bool {
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    if cpu::registered_slot() != Some(0) || !valid_role_root(ttbr0) {
        return false;
    }
    // CPU0 publishes its own entries before unmasking for EL0.
    // Do not start a role while a process still owns either side of its trap.
    // A CPU0 GENERAL turn (active, stopped-and-unconsumed or pending
    // settlement) is likewise mutually exclusive with a role capture.
    #[cfg(cyxia_business_package)]
    if signed_business::cpu0_business_entry_active()
        || !signed_business::cpu0_entry_quiescent()
        || signed_business::cpu0_settlement_busy()
    {
        return false;
    }
    #[cfg(cyxia_business_task_services)]
    if signed_business::tracked_entry_active(0) || signed_business::tracked_cpu0_stop_pending() {
        return false;
    }
    ACTIVE_ROLE_TTBR0
        .compare_exchange(0, ttbr0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
fn remote_role_mailbox(slot: usize) -> Option<&'static AtomicU64> {
    REMOTE_ROLE_TTBR0.get(slot.checked_sub(1)?)
}

#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
fn valid_role_root(ttbr0: u64) -> bool {
    // The loader issues a nonzero 8-bit ASID and an unflagged 4 KiB root.
    (1..=255).contains(&(ttbr0 >> 48)) && ttbr0 & ROLE_ROOT_MASK != 0 && ttbr0 & 0xfff == 0
}

/// Called by the worker holding the live transfer ticket and dispatch permit.
/// Recheck the proof and both sides of the business stop before publishing.
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
fn claim_remote_role_entry(
    ttbr0: u64,
    proof: &super::role_loader::HandoffProof,
    epoch: u64,
) -> bool {
    let slot = proof.target();
    let Some(entry) = remote_role_mailbox(slot) else {
        return false;
    };
    cpu::registered_slot() == Some(slot)
        && valid_role_root(ttbr0)
        && ttbr0 == proof.root_asid()
        && proof.authenticate(epoch).is_some()
        && signed_business::role_entry_quiescent(slot)
        && entry
            .compare_exchange(0, ttbr0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

/// Only the first lower-EL vector may tag the expected translation. A nonzero
/// marker always owns the route, even if the capture is corrupt or replayed.
/// Never fall through to a business mailbox on a role validation failure.
#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
pub(in super::super) fn verify_remote_role_capture(
    slot: usize,
    frame: &ExceptionFrame,
    kind: u64,
) -> bool {
    let Some(entry) = remote_role_mailbox(slot) else {
        return false;
    };
    if entry.load(Ordering::Acquire) == 0 {
        return false;
    }
    let captured = trapped_ttbr0();
    if cpu::registered_slot() != Some(slot)
        || !matches!(kind, 8 | 9)
        || frame.spsr & 0x1f != 0
        || !valid_role_root(captured)
        || !signed_business::role_entry_quiescent(slot)
        || entry
            .compare_exchange(captured, captured | kind, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        super::fatal(FATAL_ROLE_CONTEXT);
    }
    true
}

fn take_role_capture(ttbr0: u64, kind: u64) -> Option<u64> {
    if kind == 0 {
        return None;
    }
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    let (entry, tag) = {
        if !matches!(kind, 8 | 9) || !valid_role_root(ttbr0) {
            return None;
        }
        // Use the unused low bits to bind the exact vector to this return.
        let entry = match cpu::registered_slot()? {
            0 => &ACTIVE_ROLE_TTBR0,
            slot => remote_role_mailbox(slot)?,
        };
        (entry, kind)
    };
    #[cfg(not(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog)))]
    let (entry, tag) = (&ACTIVE_ROLE_TTBR0, CAPTURED);
    entry
        .compare_exchange(ttbr0 | tag, 0, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|capture| capture & !tag)
}

pub(super) fn verify_captured_role(frame: &ExceptionFrame, kind: u64) {
    if cpu::slot() == 0 && matches!(kind, 8 | 9) {
        #[cfg(cyxia_business_task_services)]
        {
            if signed_business::tracked_cpu0_stop_pending() {
                super::fatal(FATAL_ROLE_CONTEXT);
            }
            if signed_business::tracked_entry_active(0) {
                if role_entry_pending() {
                    super::fatal(FATAL_ROLE_CONTEXT);
                }
                // Only the unambiguous process route may defer to the SMP
                // vector for the exact root/ASID and lower-EL checks.
                return;
            }
        }
        // V0.30.3 C3: a CPU0 GENERAL business capture is an ordinary business
        // capture, never a role capture. It has no ACTIVE_ROLE_TTBR0 marker;
        // the SMP vector verifies the exact captured root/ASID and the lower-EL
        // state against record 3's ACTIVE/STOPPED_ROOTS mailboxes. Deferring
        // here keeps kind 8/9 from being fatal as a role-context mismatch.
        #[cfg(cyxia_business_package)]
        if signed_business::cpu0_business_entry_active() {
            if role_entry_pending() {
                super::fatal(FATAL_ROLE_CONTEXT);
            }
            return;
        }
        let captured = trapped_ttbr0();
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        let tag = {
            if !valid_role_root(captured) {
                super::fatal(FATAL_ROLE_CONTEXT);
            }
            kind
        };
        #[cfg(not(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog)))]
        let tag = CAPTURED;
        if captured == 0
            || captured & CAPTURED != 0
            || frame.spsr & 0x1f != 0
            || ACTIVE_ROLE_TTBR0
                .compare_exchange(
                    captured,
                    captured | tag,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        {
            super::fatal(FATAL_ROLE_CONTEXT);
        }
    }
}

struct Task {
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    remote: role_handoff::State,
    context: user::Context,
    // The context itself retains the stopped SVC registers. No borrowed
    // span, caller, capability decision or queue position survives a turn.
    #[cfg(cyxia_startup_catalog)]
    stopped_ipc: signed_syscalls::IpcRetry,
    wake_ns: u64,
    activity: u16,
    #[cfg(cyxia_business_package)]
    decision_svc: Option<StoppedDecisionSvc>,
    #[cfg(cyxia_startup_catalog)]
    recovery: RoleRecovery,
}

#[cfg(cyxia_business_package)]
#[derive(Clone, Copy)]
struct StoppedDecisionSvc {
    actor: Identity,
    root_asid: u64,
    advice_session: Option<Session>,
    phase: DecisionServicePhase,
    snapshot_read: bool,
    startup_register: bool,
    startup_publisher_sample: bool,
}

#[derive(Default)]
struct QuantumCharge {
    returns: u64,
    enter_and_return_ticks: u64,
    syscall_ticks: u64,
    slowest_syscall: u64,
    slowest_syscall_ticks: u64,
    #[cfg(cyxia_business_package)]
    service_phase: u64,
    continue_decision: bool,
}

impl QuantumCharge {
    fn record_svc(&mut self, number: u64, start: u64) {
        let elapsed = timer::cpu_ticks().saturating_sub(start);
        self.syscall_ticks += elapsed;
        if elapsed > self.slowest_syscall_ticks {
            self.slowest_syscall_ticks = elapsed;
            self.slowest_syscall = number;
        }
    }
}

/// The scheduler consumed this stopped role's vector capture exactly once.
/// A checked user span borrows it only for the synchronous syscall.
#[cfg(cyxia_startup_catalog)]
pub(super) struct SignedCaller {
    pub(super) index: usize,
    pub(super) member: NativeRole,
    root_asid: u64,
    session: Option<Session>,
    #[cfg(cyxia_business_package)]
    pub(super) advice_session: Option<Session>,
}

#[cfg(cyxia_startup_catalog)]
impl SignedCaller {
    pub(super) fn root_asid(&self) -> u64 {
        self.root_asid
    }

    pub(super) fn registered(&self) -> bool {
        registered_role_binding(self.index, &self.member, self.root_asid)
            .and_then(AbiBinding::native_version)
            == Some(ABI_VERSION)
    }
}

struct Services {
    grants: RoleServices,
    selectors: [u64; ROLE_COUNT],
    #[cfg(cyxia_startup_catalog)]
    next_selector: u32,
    #[cfg(cyxia_startup_catalog)]
    attachments: [Option<Attachment>; ROLE_COUNT],
    #[cfg(cyxia_startup_catalog)]
    objects: Option<signed_syscalls::Objects>,
    #[cfg(cyxia_startup_catalog)]
    snapshots: Option<snapshots::SnapshotEndpoint>,
    #[cfg(cyxia_business_package)]
    decision_inputs: [signed_control::DecisionServiceInput; 2],
    #[cfg(cyxia_business_package)]
    publisher_reply: signed_control::PublisherReply,
}

#[cfg(cyxia_startup_catalog)]
enum CallOwner {
    Lifecycle,
    TaskGroup,
    VirtualMemory,
    RosterObjects,
    Control,
}

#[cfg(cyxia_startup_catalog)]
const fn call_owner(operation: Syscall) -> CallOwner {
    match operation {
        Syscall::Exit | Syscall::Yield | Syscall::Sleep | Syscall::Clock => CallOwner::Lifecycle,
        Syscall::Spawn | Syscall::Join => CallOwner::TaskGroup,
        Syscall::ReserveVm | Syscall::MapOwned | Syscall::Unmap => CallOwner::VirtualMemory,
        Syscall::QueryTask
        | Syscall::RevokeCap
        | Syscall::IpcSend
        | Syscall::IpcRecv
        | Syscall::SubmitReadVector => CallOwner::RosterObjects,
        Syscall::ReadSnapshot
        | Syscall::SubmitPlan
        | Syscall::QueryPlan
        | Syscall::ReportResult
        | Syscall::ServiceCall => CallOwner::Control,
    }
}

impl Services {
    fn new(grants: RoleServices, boot_epoch: u64) -> Result<Self, Error> {
        // Low 16 bits select an endpoint; a stale startup payload cannot
        // name a fresh endpoint after a confirmed volume reopen.
        let selector_base = match boot_epoch.checked_mul(1 << 16) {
            Some(base) if base != 0 => base,
            _ if (0..ROLE_COUNT).all(|index| grants.control_caps(index) == 0) => 0,
            _ => return Err(Error::Exhausted),
        };
        let local = cyxia_kernel_core::control_plane::attachment::local_owners_granted(
            |index| grants.control_caps(index),
        );
        Ok(Self {
            grants,
            selectors: core::array::from_fn(|index| {
                if grants.control_caps(index) == 0 || !role_dispatch_enabled(ROLES[index], local) {
                    0
                } else {
                    selector_base | (0xc000 + index as u64)
                }
            }),
            #[cfg(cyxia_startup_catalog)]
            next_selector: 0xc000 + ROLE_COUNT as u32,
            #[cfg(cyxia_startup_catalog)]
            attachments: [const { None }; ROLE_COUNT],
            #[cfg(cyxia_startup_catalog)]
            objects: None,
            #[cfg(cyxia_startup_catalog)]
            snapshots: None,
            #[cfg(cyxia_business_package)]
            decision_inputs: [const { signed_control::DecisionServiceInput::empty() }; 2],
            #[cfg(cyxia_business_package)]
            publisher_reply: signed_control::PublisherReply::empty(),
        })
    }

    fn selector(&self, index: usize) -> u64 {
        self.selectors[index]
    }

    /// Mark only authenticated optional endpoints in roster order. The
    /// bitmap says nothing about advisor synchronization or policy readiness.
    #[cfg(cyxia_startup_catalog)]
    fn optional_session_mask(&self, members: &[NativeRole; ROLE_COUNT]) -> u8 {
        let mut mask = 0;
        for (index, gate) in self.attachments.iter().enumerate() {
            let member = &members[index];
            if signed_control::optional_source(member.role)
                && gate.as_ref().is_some_and(|gate| {
                    gate.capture(member.actor, self.selector(index)).is_ok()
                })
            {
                mask |= 1 << index;
            }
        }
        mask
    }

    #[cfg(cyxia_startup_catalog)]
    fn caller(&self, index: usize, member: &NativeRole, root_asid: u64) -> SignedCaller {
        SignedCaller {
            index,
            member: *member,
            root_asid,
            session: self.attachments[index]
                .as_ref()
                .and_then(|gate| gate.capture(member.actor, self.selector(index)).ok()),
            #[cfg(cyxia_business_package)]
            advice_session: None,
        }
    }

    #[cfg(cyxia_startup_catalog)]
    fn admits_control(&self, caller: &SignedCaller) -> bool {
        !signed_control::optional_source(caller.member.role)
            || self.attachments[caller.index]
                .as_ref()
                .zip(caller.session)
                .is_some_and(|(gate, captured)| gate.validate(captured).is_ok())
    }

    #[cfg(cyxia_business_package)]
    fn advice_session(&self) -> Option<Session> {
        use cyxia_kernel_core::control_plane::role_manifest_v0199::SEND_ADVICE;
        let index = ROLES.iter().position(|&role| role == Role::Operations)?;
        if self.grants.control_caps(index) & SEND_ADVICE == 0 {
            return None;
        }
        self.attachments[index].as_ref()?.current()
    }

    fn snapshot_startup_arg(&self, index: usize, boot_epoch: u64) -> u64 {
        #[cfg(cyxia_startup_catalog)]
        if let Some(endpoint) = self.snapshots.as_ref() {
            let selector = endpoint.startup_endpoint(ROLES[index]);
            if selector != 0 {
                return selector;
            }
        }
        #[cfg(cyxia_business_package)]
        if self.selector(index) != 0
            && self.grants.control_caps(index)
                & cyxia_kernel_core::control_plane::role_manifest_v0199::SNAPSHOT
                != 0
        {
            return super::signed_d01::default_target(boot_epoch).object.id;
        }
        let _ = (index, boot_epoch);
        0
    }

    #[cfg(cyxia_startup_catalog)]
    fn allocate_selector(&mut self, index: usize) -> Result<u64, SvcError> {
        let old = self.selector(index);
        if old == 0 {
            return Ok(old);
        }
        let slot = u16::try_from(self.next_selector).map_err(|_| SvcError::Exhausted)?;
        self.next_selector += 1;
        Ok((old & !u64::from(u16::MAX)) | u64::from(slot))
    }

    #[cfg(cyxia_startup_catalog)]
    fn retire(&mut self, index: usize, old: NativeRole) -> Result<(), SvcError> {
        let selector = self.selector(index);
        if let Some(gate) = &mut self.attachments[index] {
            gate.begin_detach(old.actor, selector)
                .map_err(|_| SvcError::Stale)?;
            // This legacy event describes endpoint withdrawal only. Root
            // retirement and custody are checked in finish_source_retirement.
            report_recovery(
                "V0302_SIGNED_SOURCE_DETACHED",
                old.actor.id,
                old.actor.generation,
                selector,
            );
        }
        suspend_finding_role(old).map_err(|_| SvcError::Unauthorized)?;
        if let Some(objects) = self.objects.as_mut() {
            objects.retire(index).map_err(|_| SvcError::Conflict)?;
        }
        signed_control::retire_role(index, old, self.selector(index))
    }

    /// Called only after private IPC recovery has accepted the original
    /// tickets. Closing the authenticated endpoint alone is not a stop proof.
    #[cfg(cyxia_startup_catalog)]
    fn finish_source_retirement(&mut self, index: usize, old: NativeRole) -> Result<(), Error> {
        if !signed_control::optional_source(old.role) {
            return Ok(());
        }
        let verify = |actor: Identity| {
            if actor == old.actor && super::role_loader::role_stop_verified(index, actor) {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        };
        #[cfg(not(cyxia_control_plane_disabled))]
        if old.role == Role::Security {
            with_finding_custody(|custody| custody.retire_stopped_source(old.actor, verify))?;
        }
        let selector = self.selector(index);
        if let Some(gate) = &mut self.attachments[index] {
            gate.finish_detach(old.actor, selector, verify)?;
        }
        Ok(())
    }

    #[cfg(cyxia_startup_catalog)]
    fn restore(
        &mut self,
        index: usize,
        old: NativeRole,
        next: NativeRole,
        selector: u64,
        policy: &ConfirmedBootPolicy<'_>,
    ) -> Result<(), SvcError> {
        let finding_owner = matches!(next.role, Role::Security | Role::Supervisor);
        if finding_owner
            && (next.role != old.role
                || policy.service_generation(next.role)? != next.actor.generation)
        {
            return Err(SvcError::Stale);
        }
        // A stale or still-closing attachment must fail before any
        // replacement view, custody or audit transport becomes visible.
        let staged = self.attachments[index]
            .as_ref()
            .map(|gate| gate.prepare_restore(policy.boot_epoch(), old.actor, next.actor, selector))
            .transpose()
            .map_err(|_| SvcError::Stale)?;
        signed_control::restore_role(
            index,
            old,
            next,
            self.grants.control_caps(index),
            selector,
            policy,
        )?;
        #[cfg(not(cyxia_control_plane_disabled))]
        if finding_owner {
            with_finding_custody(|custody| {
                custody.restore_role(next.role, old.actor, next.actor, policy.boot_epoch())
            })
            .map_err(|error| match error {
                Error::Exhausted => SvcError::Exhausted,
                Error::Stale => SvcError::Stale,
                _ => SvcError::Unauthorized,
            })?;
        }
        if let Some(gate) = staged {
            self.attachments[index] = Some(gate);
            report_recovery(
                "V0302_SIGNED_SOURCE_REATTACHED",
                next.actor.id,
                next.actor.generation,
                selector,
            );
        }
        self.selectors[index] = selector;
        Ok(())
    }

    #[cfg(cyxia_startup_catalog)]
    fn install(
        &mut self,
        members: &[NativeRole; ROLE_COUNT],
        policy: &ConfirmedBootPolicy<'_>,
    ) -> Result<(), Error> {
        let boot_epoch = policy.boot_epoch();
        if self.grants != RoleServices::NONE {
            // The verified roster keeps every identity. A detached role has
            // no execution turn to accept or drain a newly opened IPC route.
            let dispatch_mask = ROLES.iter().enumerate().fold(0u8, |mask, (index, role)| {
                mask | (u8::from(role_dispatch_enabled(*role, self.selector(index) != 0)) << index)
            });
            self.objects = Some(
                signed_syscalls::Objects::new(
                    Some(signed_syscalls::ObjectGrant {
                        task_query_mask: self.grants.task_query_mask & dispatch_mask,
                        ipc_peers: core::array::from_fn(|index| {
                            if dispatch_mask & (1 << index) != 0 {
                                self.grants.ipc_peers[index] & dispatch_mask
                            } else {
                                0
                            }
                        }),
                    }),
                    members,
                    boot_epoch,
                )
                .ok_or(Error::Denied)?,
            );
        }
        #[cfg(not(cyxia_control_plane_disabled))]
        {
            let [security, supervisor] = [Role::Security, Role::Supervisor].map(|role| {
                let actor = members
                    .iter()
                    .find(|member| member.role == role)
                    .ok_or(Error::Denied)?
                    .actor;
                if policy.service_generation(role) != Ok(actor.generation) {
                    return Err(Error::Denied);
                }
                Ok(actor)
            });
            let security = security?;
            let supervisor = supervisor?;
            // SAFETY: only CPU0 initializes the protected storage during the
            // one-shot signed startup, before any role or other CPU can use it.
            let storage = unsafe { &mut *addr_of_mut!(V020_SIGNED_FINDING_POOL) };
            storage.write(FindingCustody::unbound()).bind(
                security,
                supervisor,
                boot_epoch,
                security.generation,
            )?;
        }
        for (index, member) in members.iter().copied().enumerate() {
            let selector = self.selector(index);
            if COLD_OFF && signed_control::optional_source(member.role) {
                if selector != 0 || member != NativeRole::detached(ROLES[index], member.actor)? {
                    return Err(Error::Denied);
                }
                continue;
            }
            if signed_control::optional_source(member.role) && selector != 0 {
                if ROLES[index] != member.role
                    || policy.service_generation(member.role) != Ok(member.actor.generation)
                {
                    return Err(Error::Denied);
                }
                self.attachments[index] =
                    Some(Attachment::bind(boot_epoch, member.actor, selector)?);
            }
            signed_control::bind_audit(
                member,
                self.grants.control_caps(index),
                self.selector(index),
                boot_epoch,
            )
            .map_err(|_| Error::Denied)?;
        }
        Ok(())
    }

    #[cfg(cyxia_business_package)]
    fn install_control(
        &self,
        budget: &mut Budget,
        policy: &ConfirmedBootPolicy<'_>,
        (verified_config_wire, digest): (&[u8], [u8; 32]),
        members: &[NativeRole; ROLE_COUNT],
    ) -> Result<bool, Fault> {
        use cyxia_kernel_core::control_plane::role_manifest_v0199::SNAPSHOT;
        // Disabled optional sources may still have detached grants. Only
        // an issued selector can require a view or a deterministic startup.
        let has_view = (0..ROLE_COUNT).any(|index| {
            self.selector(index) != 0 && self.grants.control_caps(index) & SNAPSHOT != 0
        });
        let requires_control = crate::CONTROL_PLANE_ENABLED
            && signed_control::requires_deterministic_control(self.grants);
        if !has_view && !requires_control {
            return Ok(false);
        }
        // The deterministic controller and publisher share the initial
        // protected control instance for this durable BootEpoch.
        const CONTROLLER_EPOCH: u64 = 1;
        let control_index = signed_business::BUSINESS_RECORDS + 1;
        startup_work(budget, (3 + ROLE_COUNT + control_index) as u64, || {
            if !policy.matches_config_digest(digest) {
                return Err(SvcError::Conflict);
            }
            let rules = startup_catalog::control_rules(verified_config_wire)?;
            signed_control::install_native(
                policy.boot_epoch(),
                CONTROLLER_EPOCH,
                members,
                self.grants,
                core::array::from_fn(|index| self.selector(index)),
                digest,
                rules,
            )
        })?
        .map_err(|_| Error::Denied.into())
    }

    #[cfg(cyxia_startup_catalog)]
    fn permits(&self, caller: &SignedCaller, operation: Syscall, selector: u64) -> bool {
        if operation == Syscall::ServiceCall && snapshots::SnapshotEndpoint::recognizes(selector) {
            return self.snapshots.is_some() && caller.member.role == Role::Supervisor;
        }
        let index = caller.index;
        match call_owner(operation) {
            CallOwner::Lifecycle => true,
            // The fixed lifecycle roster has no spawn-group grant, child task
            // ownership, or VM reservation and owned-page allocator.
            CallOwner::TaskGroup | CallOwner::VirtualMemory => false,
            CallOwner::RosterObjects => self
                .objects
                .as_ref()
                .is_some_and(|objects| objects.permits(index, operation, selector)),
            CallOwner::Control => {
                self.admits_control(caller)
                    && signed_control::authorized(
                        &caller.member,
                        self.grants.control_caps(index),
                        self.selector(index),
                        operation,
                        selector,
                    )
            }
        }
    }

    #[cfg(cyxia_startup_catalog)]
    fn dispatch(
        &mut self,
        caller: &SignedCaller,
        call: ValidatedCall,
        policy: &ConfirmedBootPolicy<'_>,
    ) -> i64 {
        if call.operation == Syscall::ServiceCall
            && snapshots::SnapshotEndpoint::recognizes(call.args[0])
        {
            return self.snapshots.as_mut().map_or(E_AUTH, |endpoint| {
                endpoint.dispatch(caller, call.args, policy)
            });
        }
        let index = caller.index;
        match call_owner(call.operation) {
            CallOwner::RosterObjects => self
                .objects
                .as_mut()
                .map_or(E_AUTH, |objects| objects.dispatch(caller, call, now_ns())),
            CallOwner::Control => {
                if !self.admits_control(caller) {
                    return E_AUTH;
                }
                signed_control::dispatch(
                    caller,
                    self.grants.control_caps(index),
                    self.selector(index),
                    call,
                )
            }
            CallOwner::Lifecycle | CallOwner::TaskGroup | CallOwner::VirtualMemory => E_AUTH,
        }
    }
}

#[cfg(cyxia_startup_catalog)]
struct StartupPackages {
    #[cfg(cyxia_business_package)]
    business: signed_business::ApprovedPackage,
}

#[cfg(cyxia_startup_catalog)]
fn qualify_startup_packages(
    config: &VerifiedOfflineConfig<'_>,
    recovery: &mut RecoveryBatches<'_>,
) -> Result<StartupPackages, &'static [u8]> {
    recovery
        .prepay_signature()
        .and_then(|_| startup_catalog::verify_lifecycle_packages(config))
        .map_err(|_| UNQUALIFIED_PACKAGES)?;
    Ok(StartupPackages {
        #[cfg(cyxia_business_package)]
        business: signed_business::authorize(config, &mut || {
            recovery.prepay_signature().map_err(|_| Error::NotReady)
        })
        .map_err(|_| UNQUALIFIED_BUSINESS)?,
    })
}

enum EvidenceFrame {
    Roles,
    Budget,
    #[cfg(cyxia_business_package)]
    Business,
    #[cfg(cyxia_business_package)]
    Cpu0Business,
}

#[cfg(cyxia_startup_catalog)]
type RecoveryReport = (&'static str, [u64; 3]);

#[cfg(cyxia_startup_catalog)]
struct RecoveryReports {
    rows: [Option<RecoveryReport>; 32],
    head: usize,
    len: usize,
    dropped: u64,
}

#[cfg(cyxia_startup_catalog)]
static mut RECOVERY_REPORTS: RecoveryReports = RecoveryReports {
    rows: [None; 32],
    head: 0,
    len: 0,
    dropped: 0,
};

#[cfg(cyxia_startup_catalog)]
fn with_recovery_reports<T>(access: impl FnOnce(&mut RecoveryReports) -> T) -> T {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: CPU0 emits and transmits these reports from the serialized
    // foreground. Neither the IRQ path nor another CPU borrows this queue.
    access(unsafe { &mut *core::ptr::addr_of_mut!(RECOVERY_REPORTS) })
}

#[cfg(cyxia_startup_catalog)]
pub(super) fn report_recovery(label: &'static str, a: u64, b: u64, c: u64) {
    if LOAD_EVIDENCE {
        // The explicit load fixture reports its terminal cut before the
        // original console owner drains the final trace and status banner.
        report(label, a, b, c);
        return;
    }
    with_recovery_reports(|reports| {
        if reports.len == reports.rows.len() {
            reports.dropped = reports.dropped.saturating_add(1);
            return;
        }
        let tail = (reports.head + reports.len) % reports.rows.len();
        reports.rows[tail] = Some((label, [a, b, c]));
        reports.len += 1;
    });
}

fn console_reports_pending() -> bool {
    #[cfg(cyxia_business_realtime)]
    if signed_business::realtime_trace_pending() {
        return true;
    }
    #[cfg(cyxia_startup_catalog)]
    return with_recovery_reports(|reports| reports.len != 0 || reports.dropped != 0);
    #[cfg(not(cyxia_startup_catalog))]
    false
}

#[cfg(cyxia_startup_catalog)]
fn queue_recovery_report(pending: &mut OutputQueue<128>) -> Result<bool, Error> {
    with_recovery_reports(|reports| {
        let queued = reports.rows[reports.head];
        let Some((label, [a, b, c])) = queued.or_else(|| {
            (reports.dropped != 0)
                .then_some(("V020_SIGNED_RECOVERY_REPORT_LOSS", [reports.dropped, 0, 0]))
        }) else {
            return Ok(false);
        };
        let mut text = [0; 128];
        let payload = report_payload(&mut text, label, a, b, c);
        enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)?;
        if queued.is_some() {
            reports.rows[reports.head] = None;
            reports.head = (reports.head + 1) % reports.rows.len();
            reports.len -= 1;
        } else {
            reports.dropped = 0;
        }
        Ok(true)
    })
}

enum TaskAction {
    Resume,
    EndTurn,
    #[cfg(cyxia_business_package)]
    ContinueService(DecisionServicePhase),
    Exit(i32),
}

#[derive(Clone, Copy)]
enum RoleStop {
    Exited(i32),
    Fault { esr: u64, far: u64 },
}

#[cfg(cyxia_startup_catalog)]
#[derive(Clone, Copy)]
enum RoleRecovery {
    Live,
    Stopped(RoleStop, bool),
    Retired(StopEvidence),
    Reload(u64),
    Staged(NativeRole, u64),
    Isolated,
}

#[cfg(cyxia_startup_catalog)]
impl RoleRecovery {
    fn pending(self) -> bool {
        !matches!(self, Self::Live | Self::Isolated)
    }
}

enum Fault {
    Operation(Error),
    Budget {
        actor: u64,
        used: u64,
        prepaid: u64,
    },
    Deadline {
        actor: u64,
        ended: u64,
        deadline: u64,
    },
    Coordination {
        used: u64,
        ended: u64,
        crossed: bool,
    },
    RoleStopped {
        actor: Identity,
        stop: RoleStop,
    },
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Operation(error)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Sample {
    pub(super) wall: u64,
    cpu_tick: u64,
    before: u64,
}

impl Sample {
    // A PMU read is usable only if its entire wall bracket, including
    // the last timer quantum, identifies a single accounting window.
    fn bracket(before: u64, cpu_tick: u64, after: u64, tick_ns: u64) -> Option<Self> {
        let wall = after.checked_add(tick_ns)?;
        (before <= after && before < wall && before / WINDOW_NS == wall / WINDOW_NS)
            .then_some(Self { wall, cpu_tick, before })
    }

    fn now() -> Result<Self, Error> {
        let frequency = timer::frequency();
        if frequency == 0 {
            return Err(Error::Clock);
        }
        let tick_ns = 1_000_000_000u64.div_ceil(frequency);
        let wall = || timer::wall_ns_from_ticks(timer::ticks(), frequency).ok_or(Error::Clock);
        for _ in 0..8 {
            let before = wall()?;
            let cpu_tick = timer::cpu_ticks();
            if let Some(sample) = Self::bracket(before, cpu_tick, wall()?, tick_ns) {
                return Ok(sample);
            }
        }
        Err(Error::Clock)
    }

    fn cpu_since(&self, tick: u64) -> Result<u64, Error> {
        self.cpu_tick
            .checked_sub(tick)
            .map(timer::cpu_ns)
            .ok_or(Error::Clock)
    }

    pub(super) fn account_gap(
        &mut self,
        ledger: &mut Cpu0BudgetLedger,
    ) -> Result<Settlement, Error> {
        let end = Self::now()?;
        let actual = end.cpu_since(self.cpu_tick)?;
        let receipt = ledger.account_coordination_gap(cpu::slot(), self.wall, end.wall, actual)?;
        *self = end;
        Ok(receipt)
    }

    // A wait can straddle a window while timer programming and post-wake
    // cleanup each run in just one. Keep the normal PMU bracket discipline.
    // These observations are optional and never retry with the timer armed.
    #[cfg(cyxia_startup_catalog)]
    fn wait_edge(before: u64, cpu_tick: u64) -> Option<Self> {
        let frequency = core::num::NonZeroU64::new(timer::frequency())?;
        let quantum = 1_000_000_000u64.div_ceil(frequency.get());
        Self::bracket(before, cpu_tick, now_ns(), quantum)
    }

    #[cfg(cyxia_startup_catalog)]
    fn account_idle(
        &mut self,
        ledger: &mut Cpu0BudgetLedger,
        edges: [Option<Self>; 2],
        mut record: impl FnMut(Self),
    ) -> Result<Settlement, Error> {
        let end = Self::now()?;
        let actual_ns = end.cpu_since(self.cpu_tick)?;
        let crossed_window = self.wall / WINDOW_NS != end.wall.saturating_sub(1).max(self.wall) / WINDOW_NS;
        let pair = edges[0].zip(edges[1]).filter(|(arm, wake)| {
            crossed_window
                && self.wall <= arm.before && arm.before < arm.wall
                && arm.wall <= wake.before && wake.before < wake.wall
                && wake.wall <= end.before
                && self.wall / WINDOW_NS == arm.wall / WINDOW_NS
                && wake.before / WINDOW_NS == end.wall / WINDOW_NS
                && self.cpu_tick <= arm.cpu_tick && arm.cpu_tick <= wake.cpu_tick
                && wake.cpu_tick <= end.cpu_tick
        });
        // Without both brackets, keep the original conservative whole gap.
        // The middle interval is always bounded against BOTH windows. No
        // boundary counter is inferred from the wall clock or wake deadline.
        let mut overrun = false;
        for point in pair.into_iter().flat_map(|(a, b)| [a, b]).chain([end]) {
            let debit = point.cpu_since(self.cpu_tick)?;
            let receipt = ledger.account_coordination_gap(cpu::slot(), self.wall, point.wall, debit)?;
            // Even an overrun on the first segment must account for the
            // rest of the measured interval and leave the ledger closed.
            overrun |= receipt.overrun;
            *self = point;
            record(point);
        }
        Ok(Settlement { actual_ns, crossed_window, overrun })
    }

    pub(super) fn settle(
        &mut self,
        ledger: &mut Cpu0BudgetLedger,
        grant: Turn,
    ) -> Result<Settlement, Error> {
        let end = Self::now()?;
        let actual = end.cpu_since(self.cpu_tick)?;
        let receipt = ledger.settle(cpu::slot(), grant, actual, end.wall)?;
        *self = end;
        Ok(receipt)
    }
}

struct Continuous {
    cursor: Sample,
    initial_tick: u64,
    initial_spent: u64,
    // PMU reconciliation only. Scheduler owns the sole GENERAL debit.
    scheduler_ns: u64,
    // Sum of existing resident settlement receipts. No spending authority.
    service_ns: u64,
    limit_optional_reentry: bool,
    idle_ns: u64,
    trace: budget_trace::Trace,
}

struct Budget {
    ledger: Cpu0BudgetLedger,
    continuous: Option<Continuous>,
    // CPU0 owns all early media work; no EL0 or network worker is admitted.
    // Cleared at the media handoff before loading any lifecycle role.
    quiescent_boot: bool,
    // Completed-window EL1 gap high-water, observed by CPU0. This is only a
    // console-admission headroom estimate; it is never a grant, a debit or
    // an alternative budget source. A sudden first burst is handled by the
    // fixed reserve and the GENERAL-dispatch pacing gate.
    gap_window: u64,
    gap_window_ns: u64,
    gap_high_water_ns: u64,
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    recent_gaps: role_handoff::GapHistory,
}

impl Budget {
    #[cfg(cyxia_startup_catalog)]
    fn begin_boot(&mut self) -> Result<(Sample, Turn), Error> {
        let cursor = Sample::now()?;
        self.ledger
            .start_continuous(cpu::slot(), cursor.wall, || Ok(()))?;
        let grant = self.ledger.reserve_kernel_with_wall(
            cpu::slot(),
            Class::Recovery,
            RECOVERY_NS,
            MAX_WALL_NS,
            cursor.wall,
        )?;
        self.continuous = Some(Continuous {
            cursor,
            initial_tick: cursor.cpu_tick,
            initial_spent: 0,
            scheduler_ns: 0,
            service_ns: 0,
            limit_optional_reentry: true,
            idle_ns: 0,
            trace: budget_trace::Trace::new(cursor, 0, 0, 0),
        });
        Ok((cursor, grant))
    }

    #[cfg(not(cyxia_startup_catalog))]
    fn begin_continuous(&mut self, boot_epoch: u64) -> Result<(), Error> {
        let cursor = Sample::now()?;
        let initial_spent = self.ledger.lifetime_total()?;
        let opening_window = self.ledger.aligned_window().ok_or(Error::Clock)?;
        self.ledger
            .start_continuous_after_bootstrap_recovery(cpu::slot(), cursor.wall, || Ok(()))?;
        self.continuous = Some(Continuous {
            cursor,
            initial_tick: cursor.cpu_tick,
            initial_spent,
            scheduler_ns: 0,
            service_ns: 0,
            limit_optional_reentry: true,
            idle_ns: 0,
            trace: budget_trace::Trace::new(cursor, boot_epoch, opening_window, initial_spent),
        });
        Ok(())
    }

    fn reserve_recovery(&mut self) -> Result<(Sample, Turn), Fault> {
        loop {
            let start = self.sample_gap()?;
            let next = next_boundary(start.wall)?;
            // After a validated continuous gap, any Recovery debit in this
            // same window makes another full CLASS_LIMIT grant impossible.
            // Take the existing metered wait without a known-to-fail reserve;
            // the next real grant still passes every ledger admission check.
            let recovery_debited = self.continuous.is_some()
                && self.ledger.aligned_window() == Some(start.wall / WINDOW_NS)
                && self.ledger.spent(Class::Recovery) != 0;
            if next - start.wall < MAX_WALL_NS || recovery_debited {
                self.idle_until(next)?;
                continue;
            }
            match self.ledger.reserve_kernel_with_wall(
                cpu::slot(),
                Class::Recovery,
                RECOVERY_NS,
                MAX_WALL_NS,
                start.wall,
            ) {
                Ok(grant) => return Ok((start, grant)),
                Err(Error::Exhausted) => self.idle_until(next)?,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Nonblocking admission for an extra runtime turn or for the rest
    /// of an already settled FILE turn. Neither may borrow credit from a
    /// later window.
    #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
    fn try_reserve_runtime_recovery(
        &mut self,
        expected_window: u64,
    ) -> Result<Option<(Sample, Turn)>, Fault> {
        let start = self.sample_gap()?;
        // Sampling must not steal a new window's first turns if this
        // coordination gap crossed its boundary.
        if start.wall / WINDOW_NS != expected_window
            || next_boundary(start.wall)? - start.wall < MAX_WALL_NS
        {
            return Ok(None);
        }
        let remaining = RECOVERY_NS.saturating_sub(self.ledger.spent(Class::Recovery));
        // The admission floor covers two runtime guards and also exceeds
        // the larger startup media guard. Later CPU-limited checkpoints
        // still require the normal full refill.
        if remaining < MIN_FILE_RECOVERY_NS {
            return Ok(None);
        }
        match self.ledger.reserve_kernel_with_wall(
            cpu::slot(),
            Class::Recovery,
            remaining,
            MAX_WALL_NS,
            start.wall,
        ) {
            Ok(grant) => Ok(Some((start, grant))),
            Err(Error::Exhausted) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Reclaim only the unspent Recovery credit of the current aligned
    /// window after a CPU-limited non-startup media checkpoint. The original full
    /// 8 ms grant and the 2 ms coordination limit are unchanged; the ordinary
    /// reserve_recovery path still owns the next-window refill.
    #[cfg(all(cyxia_startup_catalog, not(any(cyxia_business_realtime, cyxia_mobile_roots))))]
    fn try_reserve_media_recovery(
        &mut self,
        expected_window: u64,
    ) -> Result<Option<(Sample, Turn)>, Fault> {
        let start = self.sample_gap()?;
        if start.wall / WINDOW_NS != expected_window
            || next_boundary(start.wall)? - start.wall < MAX_WALL_NS
        {
            return Ok(None);
        }
        let remaining = RECOVERY_NS.saturating_sub(self.ledger.spent(Class::Recovery));
        if remaining < MIN_MEDIA_TOPUP_NS {
            return Ok(None);
        }
        match self.ledger.reserve_kernel_with_wall(
            cpu::slot(),
            Class::Recovery,
            remaining,
            MAX_WALL_NS,
            start.wall,
        ) {
            Ok(grant) => Ok(Some((start, grant))),
            Err(Error::Exhausted) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn sample_gap(&mut self) -> Result<Sample, Fault> {
        let (receipt, end) = {
            let Some(continuous) = self.continuous.as_mut() else {
                return Ok(Sample::now()?);
            };
            let receipt = continuous.cursor.account_gap(&mut self.ledger)?;
            continuous.trace.record(continuous.cursor, None, 0);
            (receipt, continuous.cursor)
        };
        self.note_gap(receipt.actual_ns, end.wall);
        if receipt.overrun {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            fence_observation::record_coordination_overrun(
                fence_observation::CoordinationOrigin::SampleGap,
                receipt,
                end.wall,
                &self.ledger,
            );
            return Err(Fault::Coordination {
                used: receipt.actual_ns,
                ended: end.wall,
                crossed: receipt.crossed_window,
            });
        }
        // A roster pass can cross the pacing threshold well before
        // the console and settlement poll at the bottom of the loop.
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        if FIXED_HANDOFF_ROSTER {
            pace_dynamic_dispatch(&self.ledger, end.wall)?;
        }
        Ok(end)
    }

    /// Opening the RT catalog and reporting the boot roster happen once.
    /// Charge that interval in full, including any overrun, before collecting
    /// the recurring gap estimate for ordinary console turns. Keep previous
    /// completed-window peaks and every debit in the live ledger.
    #[cfg(all(cyxia_business_package, cyxia_business_realtime, cyxia_startup_catalog))]
    fn finish_realtime_publication(&mut self) -> Result<(), Fault> {
        self.sample_gap()?;
        self.gap_window_ns = 0;
        Ok(())
    }

    /// Advance both wall boundaries together. The scheduler interval is
    /// nested inside the two PMU samples. Admission and submission overhead
    /// outside that interval still belongs to EL1, including all idle probes.
    #[cfg(cyxia_business_package)]
    fn finish_cpu0_turn(&mut self, scheduler_ns: u64) -> Result<(), Fault> {
        if scheduler_ns == 0 {
            return self.sample_gap().map(|_| ());
        }
        let continuous = self.continuous.as_mut().ok_or(Error::NotReady)?;
        let start = continuous.cursor;
        let end = Sample::now()?;
        let coordination = end.cpu_since(start.cpu_tick)?
            .checked_sub(scheduler_ns)
            .ok_or(Error::Clock)?;
        let total = continuous.scheduler_ns.checked_add(scheduler_ns).ok_or(Error::Exhausted)?;
        let receipt = self.ledger.account_coordination_gap(
            cpu::slot(), start.wall, end.wall, coordination,
        )?;
        continuous.cursor = end;
        continuous.scheduler_ns = total;
        continuous.trace.record_general(end, scheduler_ns);
        self.note_gap(receipt.actual_ns, end.wall);
        if receipt.overrun {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            fence_observation::record_coordination_overrun(
                fence_observation::CoordinationOrigin::FinishCpu0Turn,
                receipt,
                end.wall,
                &self.ledger,
            );
            return Err(Fault::Coordination {
                used: receipt.actual_ns,
                ended: end.wall,
                crossed: receipt.crossed_window,
            });
        }
        Ok(())
    }

    fn note_gap(&mut self, actual_ns: u64, wall_ns: u64) {
        let window = wall_ns / WINDOW_NS;
        if window != self.gap_window {
            self.gap_high_water_ns = self.gap_high_water_ns.max(self.gap_window_ns);
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            self.recent_gaps.record(self.gap_window_ns);
            self.gap_window = window;
            self.gap_window_ns = 0;
        }
        self.gap_window_ns = self.gap_window_ns.saturating_add(actual_ns);
    }

    fn settle(&mut self, grant: Turn, start: Sample, returned: u64) -> Result<u64, Fault> {
        self.settle_observing(grant, start, returned, |_, _| ())
    }

    fn settle_observing(
        &mut self,
        grant: Turn,
        start: Sample,
        returned: u64,
        observe: impl FnOnce(Sample, Settlement),
    ) -> Result<u64, Fault> {
        let mut end = start;
        let receipt = end.settle(&mut self.ledger, grant)?;
        #[cfg(cyxia_business_package)]
        record_decision_total(grant, receipt, returned, start.wall, end.wall);
        if let Some(continuous) = self.continuous.as_mut() {
            continuous.cursor = end;
            continuous.service_ns = continuous.service_ns
                .checked_add(receipt.actual_ns)
                .ok_or(Error::Exhausted)?;
            continuous.trace.record(end, Some(grant), returned);
        }
        observe(end, receipt);
        let actor = || grant.accounting_scope().1.map_or(0, |(_, actor)| actor.id);
        if receipt.actual_ns > grant.reserved_ns() {
            return Err(Fault::Budget {
                actor: actor(),
                used: receipt.actual_ns,
                prepaid: grant.reserved_ns(),
            });
        }
        if receipt.overrun || receipt.crossed_window {
            return Err(Fault::Deadline {
                actor: actor(),
                ended: end.wall,
                deadline: grant.deadline_ns(),
            });
        }
        Ok(receipt.actual_ns)
    }

    fn idle_until(&mut self, deadline_ns: u64) -> Result<(), Fault> {
        let start = self.sample_gap()?;
        #[cfg(cyxia_startup_catalog)]
        let mut probe = budget_trace::WaitProbe::new(
            deadline_ns, start, super::IRQS[0].load(Ordering::Relaxed),
        );
        #[cfg(cyxia_startup_catalog)]
        let mut edges = [None; 2];
        if wait_until(
            deadline_ns, self.quiescent_boot,
            #[cfg(cyxia_startup_catalog)] &mut probe,
            #[cfg(cyxia_startup_catalog)] |i, before, tick| edges[i] = Sample::wait_edge(before, tick),
        )? {
            #[cfg(not(cyxia_startup_catalog))]
            let observed = self.sample_gap();
            #[cfg(cyxia_startup_catalog)]
            let mut idle_gap = None;
            #[cfg(cyxia_startup_catalog)]
            let observed = if let Some(c) = self.continuous.as_mut()
                && (self.quiescent_boot || edges.iter().all(Option::is_some))
            {
                let receipt = c.cursor.account_idle(&mut self.ledger, edges, |row| {
                    c.trace.record(row, None, 0);
                })?;
                idle_gap = Some((receipt.actual_ns, c.cursor.wall));
                if receipt.overrun {
                    #[cfg(feature = "v0303-dynamic-runtime-trial")]
                    fence_observation::record_coordination_overrun(
                        fence_observation::CoordinationOrigin::AccountIdle,
                        receipt,
                        c.cursor.wall,
                        &self.ledger,
                    );
                    Err(Fault::Coordination {
                        used: receipt.actual_ns,
                        ended: c.cursor.wall,
                        crossed: receipt.crossed_window,
                    })
                } else {
                    Ok(c.cursor)
                }
            } else {
                self.sample_gap()
            };
            #[cfg(cyxia_startup_catalog)]
            if let Some((actual_ns, wall)) = idle_gap {
                self.note_gap(actual_ns, wall);
            }
            #[cfg(cyxia_startup_catalog)]
            if let Some(continuous) = self.continuous.as_ref() {
                probe.finish(continuous.cursor, super::IRQS[0].load(Ordering::Relaxed), observed.is_err());
            }
            let end = observed?;
            if let Some(continuous) = self.continuous.as_mut() {
                continuous.idle_ns = continuous
                    .idle_ns
                    .checked_add(end.cpu_since(start.cpu_tick)?)
                    .ok_or(Error::Exhausted)?;
            }
        }
        Ok(())
    }

    fn evidence_debit(&self) -> Result<u64, Error> {
        let continuous = self.continuous.as_ref().ok_or(Error::NotReady)?;
        let observed = continuous.cursor.cpu_since(continuous.initial_tick)?;
        let lifetime = self.ledger.lifetime_total()?;
        // A detached role shares quota, but its PMU sample belongs to the
        // worker. Only CPU0 work can reconcile this continuous counter.
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        let lifetime = lifetime.checked_sub(self.ledger.remote_lifetime_ns()).ok_or(Error::Clock)?;
        let charged = lifetime
            .checked_sub(continuous.initial_spent)
            .and_then(|resident| resident.checked_add(continuous.scheduler_ns))
            .ok_or(Error::Clock)?;
        if observed != charged {
            return Err(Error::Clock);
        }
        Ok(charged)
    }

    fn cpu_counters(&self, boot_epoch: u64, frequency_hz: u64) -> Option<CpuCounters> {
        let continuous = self.continuous.as_ref()?;
        Some(CpuCounters {
            boot_epoch,
            frequency_hz,
            virtual_counter: timer::USES_VIRTUAL_COUNTER,
            wall_ns: continuous.cursor.wall,
            observed_ns: self.evidence_debit().ok()?,
            scheduler_ns: continuous.scheduler_ns,
            service_ns: continuous.service_ns,
        })
    }

    fn queue_evidence(&mut self, pending: &mut OutputQueue<128>) -> Result<(), Error> {
        let charged = self.evidence_debit()?;
        let continuous = self.continuous.as_mut().ok_or(Error::NotReady)?;
        if !LOAD_EVIDENCE {
            continuous.trace.maybe_seal(
                continuous.cursor,
                &self.ledger,
                charged,
                continuous.idle_ns,
            );
        }
        let mut text = [0; 96];
        let payload = report_payload(
            &mut text,
            "V020_SIGNED_RESIDENT_CPU",
            charged,
            charged,
            continuous.idle_ns,
        );
        enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)
    }

    fn seal_retirement(&mut self) -> Result<(), Fault> {
        self.sample_gap()?;
        let charged = self.evidence_debit()?;
        let continuous = self.continuous.as_mut().ok_or(Error::NotReady)?;
        let count = continuous
            .trace
            .seal(continuous.cursor, &self.ledger, charged, continuous.idle_ns)
            .ok_or(Error::Exhausted)?;
        report(
            "V020_SIGNED_RESIDENT_CPU",
            charged,
            charged,
            continuous.idle_ns,
        );
        report(
            "V020_SEC_S_TRACE_FINAL",
            continuous.cursor.wall / WINDOW_NS,
            count as u64,
            charged,
        );
        Ok(())
    }
}

/// Prepay each batch before touching startup state. The same grant covers
/// the work between checkpoints, including transport and filesystem work.
#[cfg(cyxia_startup_catalog)]
struct RecoveryBatches<'a> {
    budget: &'a mut Budget,
    active: Option<(Sample, Turn)>,
    fault: Option<Fault>,
    batches: u64,
    charged: u64,
    operation_margin_ns: u64,
    startup_media: bool,
}

#[cfg(cyxia_startup_catalog)]
impl<'a> RecoveryBatches<'a> {
    fn new(budget: &'a mut Budget) -> Self {
        Self {
            budget,
            active: None,
            fault: None,
            batches: 0,
            charged: 0,
            operation_margin_ns: STARTUP_OPERATION_MARGIN_NS,
            startup_media: false,
        }
    }

    /// Boot staging has no verified operation bound for a reduced media grant.
    /// Preserve the full, existing Recovery reservation and aligned-window wait.
    fn new_startup_media(budget: &'a mut Budget) -> Self {
        let mut work = Self::new(budget);
        work.startup_media = true;
        work
    }

    #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
    fn try_runtime(budget: &'a mut Budget, window: u64) -> Result<Option<Self>, Fault> {
        let Some(active) = budget.try_reserve_runtime_recovery(window)? else {
            return Ok(None);
        };
        let mut work = Self::new(budget);
        // Retain the original sample: construction and media-entry checks
        // after admission belong to this grant, even if FILE returns early.
        work.active = Some(active);
        Ok(Some(work))
    }

    fn settle_batch(&mut self) -> Result<(), Fault> {
        if let Some((start, grant)) = self.active.take() {
            let used = self.budget.settle_observing(grant, start, 0, |end, _| {
                crate::virtio_platform::block_budget_observation::recovery_budget_step(
                    3, end.cpu_tick, 0,
                );
            })?;
            self.batches += 1;
            self.charged = self.charged.checked_add(used).ok_or(Error::Exhausted)?;
        }
        Ok(())
    }

    fn next_operation(
        &mut self,
        separate: bool,
        wall_margin_ns: u64,
        _read_pause: Option<u64>,
    ) -> Result<(), Fault> {
        if separate {
            crate::virtio_platform::block_budget_observation::recovery_budget_step(7, 0, 0);
        }
        if let Some((start, grant)) = self.active {
            let observed_cpu = timer::cpu_ticks();
            crate::virtio_platform::block_budget_observation::recovery_budget_step(
                1, start.cpu_tick, observed_cpu,
            );
            let elapsed = observed_cpu
                .checked_sub(start.cpu_tick)
                .map(timer::cpu_ns)
                .ok_or(Error::Clock)?;
            // A read pause voluntarily gives up this paid turn. Skip the
            // hint if even an on-time wake could not refill in this window.
            // The ordinary checkpoint below still enforces both margins.
            #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
            if let Some(deadline) = _read_pause
                && !self.startup_media
                && grant.reserved_ns().saturating_sub(elapsed) >= MIN_FILE_RECOVERY_NS
                && next_boundary(start.wall)?.saturating_sub(deadline) >= MAX_WALL_NS
                && self.budget.ledger.spent(Class::Coordination) < KERNEL_COORDINATION_LIMIT_NS / 2
                && now_ns() < deadline
            {
                return self.idle_for_read(start.wall / WINDOW_NS, deadline);
            }
            // A same-window media top-up carries a smaller reservation than
            // the full Recovery turn. Keep half of that reservation as its
            // own operation/settlement tail; a full turn keeps the configured
            // media margin unchanged. Non-realtime snapshot media retains
            // that path; boot media keeps a full Recovery reservation.
            // Dynamic FILE keeps the original STARTUP margin and runtime
            // recovery floor below.
            // Mobile GENERAL roots lack a periodic contract, but hit the
            // same boot-media tail (3,579,121 ns on a 3,486,033 ns grant).
            // Both profiles must wait for a fresh window for that work.
            // Realtime keeps full 8ms turns: its periodic-on trace showed a
            // checkpoint just below the partial top-up threshold continuing
            // into the next ~1.8ms interval and exceeding the whole 3,495,664
            // ns reservation by 48,697ns. The prior passing RT baseline used
            // only full turns, which absorb the 3.54ms actual.
            let media_partial = !self.startup_media
                && cfg!(not(any(cyxia_business_realtime, cyxia_mobile_roots)))
                && self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS;
            let margin_ns = if media_partial {
                self.operation_margin_ns.min(grant.reserved_ns() / 2)
            } else {
                self.operation_margin_ns
            };
            let can_continue = !separate
                && (!self.startup_media || grant.reserved_ns() == RECOVERY_NS)
                && elapsed < grant.reserved_ns() - margin_ns;
            if can_continue {
                crate::virtio_platform::block_budget_observation::recovery_budget_step(6, 0, 0);
                let observed_wall = now_ns();
                crate::virtio_platform::block_budget_observation::recovery_budget_step(
                    2, observed_wall, 0,
                );
                if observed_wall.saturating_add(wall_margin_ns) < grant.deadline_ns() {
                    return Ok(());
                }
            }
            self.settle_batch()?;
            // Non-mobile, non-realtime non-control snapshot I/O uses this measured
            // remainder/top-up path for CPU- or wall-limited splits. The
            // operation margin is the selector: dynamic FILE keeps its
            // STARTUP margin and the original dynamic
            // try_reserve_runtime_recovery path below. The ledger still
            // enforces every Recovery and coordination admission check and
            // the 2ms top-up floor never borrows from the next aligned window.
            #[cfg(all(cyxia_startup_catalog, not(any(cyxia_business_realtime, cyxia_mobile_roots))))]
            if !separate
                && !self.startup_media
                && self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS
                && wall_margin_ns > self.operation_margin_ns
            {
                crate::virtio_platform::block_budget_observation::recovery_budget_step(8, 0, 0);
                if let Some(active) = self
                    .budget
                    .try_reserve_media_recovery(start.wall / WINDOW_NS)?
                {
                    crate::virtio_platform::block_budget_observation::recovery_budget_step(
                        5, active.0.cpu_tick, 0,
                    );
                    self.active = Some(active);
                    return Ok(());
                }
            }
            // A wall-only split must not discard the rest of this window's
            // CPU supply. Re-admit through the ledger after actual debit.
            // CPU exhaustion and signature separation still get full turns.
            #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
            if can_continue
                && !self.startup_media
                && wall_margin_ns > self.operation_margin_ns
            {
                crate::virtio_platform::block_budget_observation::recovery_budget_step(8, 0, 0);
                if let Some(active) = self
                    .budget
                    .try_reserve_runtime_recovery(start.wall / WINDOW_NS)?
                {
                    crate::virtio_platform::block_budget_observation::recovery_budget_step(
                        5, active.0.cpu_tick, 0,
                    );
                    self.active = Some(active);
                    return Ok(());
                }
            }
        }
        crate::virtio_platform::block_budget_observation::recovery_budget_step(4, 0, 0);
        let active = self.budget.reserve_recovery()?;
        crate::virtio_platform::block_budget_observation::recovery_budget_step(5, active.0.cpu_tick, 0);
        self.active = Some(active);
        Ok(())
    }

    fn checkpoint(&mut self) -> Result<(), SvcError> {
        self.prepay(false, self.operation_margin_ns, None)
    }

    /// Require half of the wall grant at boot media checkpoints, including
    /// the ordinary signed build. Never carry a paid turn into a voluntary
    /// wait for a stalled zero scan. Startup media waits for a full fresh
    /// Recovery reservation at each split; dynamic FILE retains its own
    /// wall-split top-up. The driver's original request
    /// deadline stands.
    fn checkpoint_io(&mut self) -> Result<(), SvcError> {
        let pause = (scratch_idle_deadline().load(Ordering::Relaxed) != 0)
            .then(|| scratch_idle_deadline().swap(0, Ordering::Relaxed));
        let trial = cfg!(feature = "v0303-dynamic-runtime-trial");
        let margin = if trial || self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS {
            MAX_WALL_NS / 2
        } else {
            self.operation_margin_ns
        };
        self.prepay(!trial && pause.is_some(), margin, pause)
    }

    /// Settle all prior work before yielding. The ordinary idle path
    /// charges every CPU tick (including timer delivery) to Coordination.
    /// No queue, request, owner or device timestamp is touched here.
    #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
    fn idle_for_read(&mut self, window: u64, deadline: u64) -> Result<(), Fault> {
        self.settle_batch()?;
        // Settlement itself can consume the last few ticks of headroom.
        if RECOVERY_NS.saturating_sub(self.budget.ledger.spent(Class::Recovery))
            >= MIN_FILE_RECOVERY_NS
        {
            self.budget.idle_until(deadline)?;
            self.active = self.budget.try_reserve_runtime_recovery(window)?;
        }
        if self.active.is_none() {
            self.active = Some(self.budget.reserve_recovery()?);
        }
        Ok(())
    }

    fn prepay_signature(&mut self) -> Result<(), SvcError> {
        self.prepay(true, self.operation_margin_ns, None)
    }

    fn prepay(
        &mut self,
        separate: bool,
        wall_margin_ns: u64,
        read_pause: Option<u64>,
    ) -> Result<(), SvcError> {
        if self.fault.is_some() {
            return Err(SvcError::Unknown);
        }
        self.next_operation(separate, wall_margin_ns, read_pause)
            .map_err(|fault| {
                self.fault = Some(fault);
                SvcError::Unknown
            })
    }

    fn settle_checked(&mut self) -> Result<(), Fault> {
        self.settle_batch()?;
        match self.fault.take() {
            Some(fault) => Err(fault),
            None => Ok(()),
        }
    }

    fn finish(mut self) -> Result<(u64, u64), Fault> {
        self.settle_checked()?;
        Ok((self.batches, self.charged))
    }
}

#[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
fn register_frames(info: &mut BootInfo, budget: &mut Budget) -> Result<(), Fault> {
    budget
        .continuous
        .as_ref()
        .ok_or(Error::NotReady)?
        .trace
        .begin_frames();
    let mut work = RecoveryBatches::new(budget);
    let registration = frames::prepare_signed(info, &mut || work.checkpoint());
    let (batches, used) = work.finish()?;
    let registration = registration.map_err(|_| Error::Denied)?;
    if used == 0 {
        return Err(Error::Clock.into());
    }
    budget
        .continuous
        .as_ref()
        .ok_or(Error::NotReady)?
        .trace
        .finish_frames();
    registration.publish();
    report("V020_SIGNED_FRAME_META_BUDGET", batches, used, RECOVERY_NS);
    Ok(())
}

impl Task {
    fn staged(index: usize) -> Self {
        Self {
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            remote: role_handoff::State::default(),
            context: pie_context(index),
            #[cfg(cyxia_startup_catalog)]
            stopped_ipc: signed_syscalls::IpcRetry::default(),
            wake_ns: 0,
            activity: 0,
            #[cfg(cyxia_business_package)]
            decision_svc: None,
            #[cfg(cyxia_startup_catalog)]
            recovery: if COLD_OFF && signed_control::optional_source(ROLES[index]) {
                RoleRecovery::Isolated
            } else {
                RoleRecovery::Live
            },
        }
    }

    fn record_rejection(&mut self, result: i64) {
        if result == E_AUTH {
            self.activity |= DENIED;
        }
        if result < 0 {
            // SAFETY: Only the CPU0 foreground can reach this task's
            // verified dispatch. IRQs and business CPUs never write it.
            unsafe { (&mut *addr_of_mut!(V020_SIGNED_DENIALS)).record_system(result) };
        }
    }

    fn syscall(
        &mut self,
        binding: AbiBinding,
        trap_binding: Option<AbiBinding>,
        index: usize,
        member: &NativeRole,
        services: &mut Services,
        captured_ttbr0: u64,
        policy: &ConfirmedBootPolicy<'_>,
    ) -> Result<TaskAction, Error> {
        // An immediate call consumes the just-authenticated trap. A
        // continuation has no such witness and needs a new registry read.
        let current = match trap_binding {
            Some(current) => current,
            None => registered_role_binding(index, member, captured_ttbr0).ok_or(Error::Denied)?,
        };
        #[cfg(not(cyxia_startup_catalog))]
        let _ = (services, policy);
        let ctx = &mut self.context;
        #[cfg(cyxia_startup_catalog)]
        let mut captured = None;
        #[cfg(cyxia_startup_catalog)]
        let decoded = binding.dispatch_aarch64(current, ctx.esr, &ctx.regs, |operation, first| {
            // Clock, Sleep, Yield and Exit have no RPC endpoint. Avoid
            // capturing any attachment for these local lifecycle calls.
            if matches!(call_owner(operation), CallOwner::Lifecycle) {
                return true;
            }
            let caller = services.caller(index, member, captured_ttbr0);
            let permitted = services.permits(&caller, operation, first);
            captured = Some(caller);
            permitted
        });
        #[cfg(not(cyxia_startup_catalog))]
        let decoded = binding.dispatch_aarch64(current, ctx.esr, &ctx.regs, |operation, _| {
            matches!(
                operation,
                Syscall::Exit | Syscall::Yield | Syscall::Sleep | Syscall::Clock
            )
        });
        let call = match decoded.map_err(|_| Error::Denied)? {
            Dispatch::Native(call) => call,
            Dispatch::Return(result) => {
                ctx.regs[0] = result as u64;
                self.record_rejection(result);
                return Ok(TaskAction::Resume);
            }
            // This resident authenticates only the native ABI, even when
            // dependencies were built with a different feature selection.
            #[allow(unreachable_patterns)]
            _ => return Err(Error::Denied),
        };
        match call.operation {
            Syscall::Clock => {
                ctx.regs[0] = read_clock_v3()? as u64;
                self.activity |= CLOCK;
            }
            Syscall::Yield => {
                ctx.regs[0] = 0;
                self.activity |= YIELD;
                return Ok(TaskAction::EndTurn);
            }
            Syscall::Sleep => {
                let now = read_clock_v3()? as u64;
                ctx.regs[0] = 0;
                self.activity |= SLEEP;
                if call.args[0] > now {
                    self.wake_ns = call.args[0];
                    return Ok(TaskAction::EndTurn);
                }
            }
            Syscall::Exit => return Ok(TaskAction::Exit(call.args[0] as i32)),
            _ => {
                #[cfg(cyxia_startup_catalog)]
                let caller = captured.ok_or(Error::Denied)?;
                #[cfg(cyxia_business_package)]
                let caller = {
                    let mut caller = caller;
                    // A later Operations attachment cannot bless a stopped call.
                    caller.advice_session = self.decision_svc.as_ref()
                        .and_then(|stopped| stopped.advice_session)
                        .filter(|captured| Some(*captured) == services.advice_session());
                    caller
                };
                #[cfg(cyxia_business_package)]
                let result = if let Some(stopped) = self.decision_svc
                    && call.operation == Syscall::ServiceCall
                {
                    let slot = match member.role {
                        Role::DeterministicController => 0,
                        Role::Publisher => 1,
                        _ => return Err(Error::Denied),
                    };
                    let capabilities = services.grants.control_caps(index);
                    let selector = services.selector(index);
                    let startup_reply = (member.role == Role::Publisher
                        && signed_business::is_staged_epoch(policy.boot_epoch()))
                    .then_some(&mut services.publisher_reply);
                    match signed_control::advance_decision_service(
                        &caller,
                        capabilities,
                        selector,
                        &call,
                        stopped.phase,
                        &mut services.decision_inputs[slot],
                        startup_reply,
                    ) {
                        Ok(Some(next)) => return Ok(TaskAction::ContinueService(next)),
                        Ok(None) => 0,
                        Err(code) => code,
                    }
                } else {
                    services.dispatch(&caller, call, policy)
                };
                #[cfg(all(cyxia_startup_catalog, not(cyxia_business_package)))]
                let result = services.dispatch(&caller, call, policy);
                #[cfg(not(cyxia_startup_catalog))]
                let result = E_AUTH;
                #[cfg(cyxia_startup_catalog)]
                if result == signed_syscalls::BLOCKED {
                    // The wait bridge retains the post-SVC context. Retry
                    // under fresh credit without an EL0 round trip. Legacy
                    // builds still re-execute the original SVC instruction.
                    self.stopped_ipc.retain_ipc(
                        member.actor, captured_ttbr0, call.operation, ctx.regs[8], &mut ctx.pc,
                    ).map_err(|_| Error::Denied)?;
                    return Ok(TaskAction::EndTurn);
                }
                ctx.regs[0] = result as u64;
                self.record_rejection(result);
                #[cfg(cyxia_business_package)]
                if result == 0
                    && call.operation == Syscall::ServiceCall
                    && signed_business::is_staged_epoch(policy.boot_epoch())
                    && signed_control::startup_actor_ready(member.role)
                {
                    // Yield the stopped context as soon as its startup
                    // service operation has completed.
                    return Ok(TaskAction::EndTurn);
                }
            }
        }
        Ok(TaskAction::Resume)
    }
}

fn reservation(role: Role, round: u16) -> (Class, u16, u64) {
    match role {
        Role::Operations => (Class::Operations, round, 2_000_000),
        Role::Security => (Class::Security, 12, 2_000_000),
        Role::DeterministicController | Role::Publisher => {
            (Class::Decision, 1, DECISION_ROLE_QUANTUM_NS)
        }
        Role::ModelManager | Role::Supervisor => (Class::Coordination, 0, 500_000),
        Role::Validator | Role::Learner => (Class::Optional, 0, 500_000),
    }
}

#[cfg(cyxia_business_package)]
fn publisher_input_pending(task: &Task) -> bool {
    // A captured number is only a scheduling hint. The actual SVC still
    // goes through the live ABI, rights, generation and buffer checks.
    task.decision_svc
        .is_some_and(|svc| svc.phase == DecisionServicePhase::Ingress)
        && task.context.regs[8] == 0x50
}

#[cfg(cyxia_business_package)]
fn ordinary_role_order(publisher_first: bool) -> [usize; ROLE_COUNT] {
    let mut order = core::array::from_fn(|index| index);
    if publisher_first {
        let slot = |role| ROLES.iter().position(|&r| r == role).unwrap();
        order.swap(slot(Role::DeterministicController), slot(Role::Publisher));
    }
    order
}

#[cfg(cyxia_business_package)]
fn publisher_rpc_continues(tasks: &[Task; ROLE_COUNT], resume: &[bool; ROLE_COUNT]) -> bool {
    let index = ROLES.iter().position(|&r| r == Role::Publisher).unwrap();
    // A refused turn clears its continuation, immediately yielding the
    // remaining credit to its peer. The captured number grants no rights.
    resume[index] && tasks[index].decision_svc.is_some() && tasks[index].context.regs[8] == 0x50
}

#[cfg(cyxia_business_package)]
fn minimum_decision_grant(
    boot_epoch: u64,
    role: Role,
    task: &Task,
    decision_limit_ns: u64,
) -> u64 {
    let staged = signed_business::is_staged_epoch(boot_epoch);
    match task.decision_svc {
        // The cold Publisher handshake copies a request after its entry
        // trap. A partial window can be too short for that indivisible
        // phase. Wait for a fresh grant within the same Decision quota.
        Some(_) if staged && role == Role::Publisher => decision_limit_ns,
        // Once the sample window has closed even the next full Resolve
        // grant cannot meet this row's original deadline. Do not risk
        // the indivisible input copy on a short tail. A full turn still
        // authenticates the request and returns the normal service result.
        Some(svc) if staged && svc.startup_register && signed_control::snapshot_due(now_ns()) => {
            decision_limit_ns
        }
        // Use the first window's remaining credit for the bounded input
        // copy. Its resolve can then use a fresh domain window while the
        // same snapshot is still live.
        Some(svc)
            if staged && svc.startup_register && svc.phase == DecisionServicePhase::Ingress =>
        {
            CONTROL_STARTUP_REGISTER_INGRESS_NS
        }
        Some(svc)
            if staged && svc.startup_register && svc.phase == DecisionServicePhase::Resolve =>
        {
            decision_limit_ns
        }
        Some(svc) if staged && svc.phase != DecisionServicePhase::Ingress => {
            CONTROL_STARTUP_ENTRY_CREDIT_NS
        }
        // Do not spend part of the only window available for the read,
        // EL0 computation and registration ingress on the initial trap.
        // The startup loop checks this before starting the sample clock.
        Some(svc) if staged && svc.snapshot_read => decision_limit_ns,
        // A runtime ReadSnapshot also needs an indivisible protected
        // transfer. Defer a short tail, retaining the normal turn cap.
        Some(svc) if svc.snapshot_read => CONTROL_DECISION_TURN_NS,
        // A deferred Publisher Clock starts a new deadline. Wait for a
        // fresh shared window before sampling, still capping the actual
        // grant at CONTROL_DECISION_TURN_NS. Never re-time a captured RPC.
        Some(_) if role == Role::Publisher && task.context.regs[8] == 4 => {
            decision_limit_ns
        }
        // Registration rechecks the frozen snapshot and target and copies
        // out the result in one indivisible turn. Do not begin on a short
        // tail. Waiting retains the captured SVC and its original expiry.
        Some(svc)
            if !staged
                && role == Role::DeterministicController
                && svc.phase == DecisionServicePhase::Resolve
                && task.context.regs[8] == 0x50 =>
        {
            CONTROL_DECISION_TURN_NS
        }
        // The Publisher's protected request copy also needs an entire
        // ordinary turn. Its Resolve and SubmitPlan can use short tails.
        Some(_) if role == Role::Publisher && publisher_input_pending(task) => {
            CONTROL_DECISION_TURN_NS
        }
        // A stopped SVC cannot be interrupted halfway through a checked
        // copy or publication. Fund at least a normal service grant.
        Some(_) => DECISION_ROLE_QUANTUM_NS,
        // Give a returning controller room for half a normal Decision
        // quantum plus the cold vector/settlement reserve. It can then
        // use the credit left after a snapshot read in the same window.
        None if staged => CONTROL_STARTUP_ENTRY_CREDIT_NS,
        None => CONTROL_DECISION_EXIT_NS + 1,
    }
}

fn startup_work<T>(budget: &mut Budget, step: u64, work: impl FnOnce() -> T) -> Result<T, Fault> {
    let (start, grant) = budget.reserve_recovery()?;
    let result = work();
    let used = budget.settle(grant, start, 0)?;
    if used == 0 {
        return Err(Error::Clock.into());
    }
    report("V020_SIGNED_RESIDENT_RECOVERY", step, used, RECOVERY_NS);
    Ok(result)
}

#[cfg(cyxia_startup_catalog)]
fn persist_recovery(
    budget: &mut Budget,
    retirement_cpu: u64,
    one_transaction: bool,
) -> Result<(), Fault> {
    let mut batches = u64::from(retirement_cpu != 0);
    let mut used = retirement_cpu;
    while recovery::has_pending_persistence() {
        let mut work = RecoveryBatches::new(budget);
        let result = recovery::persist_pending(&mut || work.checkpoint());
        let (persist_batches, persist_cpu) = work.finish()?;
        let committed = result.map_err(|_| Error::Denied)?;
        batches += persist_batches;
        used = used.checked_add(persist_cpu).ok_or(Error::Exhausted)?;
        if !committed || one_transaction {
            break;
        }
    }
    if batches != 0 {
        report_recovery("V020_SEC_S_RECOVERY_BUDGET", batches, used, RECOVERY_NS);
    }
    Ok(())
}

#[cfg(cyxia_business_package)]
fn business_layouts(
    info: &BootInfo,
    budget: &mut Budget,
    policy: &ConfirmedBootPolicy<'_>,
    #[cfg(cyxia_resident_net)] network_entropy: Option<&mut Entropy>,
) -> Result<[signed_business::Layout; signed_business::BUSINESS_RECORDS], Fault> {
    let mut entropy = RecoveryBatches::new(budget);
    let layouts = signed_business::addresses(
        info,
        policy,
        #[cfg(cyxia_resident_net)]
        network_entropy,
        &mut || entropy.checkpoint(),
    );
    let (batches, used) = entropy.finish()?;
    let layouts = layouts?;
    if used == 0 {
        return Err(Error::Clock.into());
    }
    report("V020_SIGNED_BUSINESS_ENTROPY", batches, used, RECOVERY_NS);
    Ok(layouts)
}

#[cfg(cyxia_business_package)]
fn prepare_business(
    budget: &mut Budget,
    policy: &ConfirmedBootPolicy<'_>,
    package: &signed_business::ApprovedPackage,
    layouts: [signed_business::Layout; signed_business::BUSINESS_RECORDS],
) -> Result<(), Fault> {
    for (index, layout) in layouts.into_iter().enumerate() {
        startup_work(budget, (3 + ROLE_COUNT + index) as u64, || {
            signed_business::prepare(policy, package, signed_business::record_slot(index), layout)
        })??;
    }
    #[cfg(cyxia_business_task_services)]
    startup_work(budget, (3 + ROLE_COUNT + signed_business::BUSINESS_RECORDS) as u64, || {
        signed_business::prepare_group_child(policy, package)
    })??;
    #[cfg(cyxia_file_owner_package)]
    startup_work(budget, (3 + ROLE_COUNT + signed_business::BUSINESS_RECORDS + 2) as u64, || {
        signed_business::prepare_file_owner(policy, package, layouts)
    })??;
    signed_business::seal_prepared(policy)?;
    Ok(())
}

#[cfg(cyxia_startup_catalog)]
fn qualify_network(
    recovery: &mut RecoveryBatches<'_>,
    config: &VerifiedOfflineConfig<'_>,
) -> Result<(Option<NetworkDeployment>, media_staging::NetworkPolicy), SvcError> {
    recovery.checkpoint()?;
    let deployment = startup_catalog::network(config, &mut || recovery.checkpoint())?;
    recovery.checkpoint()?;
    let predecessor = media_staging::verify_network_predecessor()?;
    let current = deployment.map(NetworkDeployment::manifest);
    Ok((
        deployment,
        media_staging::NetworkPolicy {
            current,
            predecessor,
        },
    ))
}

#[cfg(cyxia_startup_catalog)]
fn qualify_role_services(
    recovery: &mut RecoveryBatches<'_>,
    config: &VerifiedOfflineConfig<'_>,
) -> Result<RoleServices, SvcError> {
    #[cfg(cyxia_role_services)]
    {
        recovery.checkpoint()?;
        let grants = RoleServices::verify(
            include_bytes!(concat!(
                env!("OUT_DIR"),
                "/startup-catalog/role-services.bin"
            )),
            include_bytes!(concat!(
                env!("OUT_DIR"),
                "/startup-catalog/role-services.sig"
            )),
            include_bytes!(concat!(
                env!("OUT_DIR"),
                "/startup-catalog/offline-ed25519-pubkey.bin"
            )),
            config.digest(),
            super::role_loader::lifecycle_package_digests(),
        )?;
        if crate::CONTROL_PLANE_ENABLED
            && !cfg!(cyxia_business_package)
            && signed_control::requires_deterministic_control(grants)
        {
            return Err(SvcError::Unauthorized);
        }
        Ok(grants)
    }
    #[cfg(not(cyxia_role_services))]
    {
        let _ = (recovery, config);
        Ok(RoleServices::NONE)
    }
}

#[cfg(cyxia_resident_net)]
fn network_entropy(
    info: &BootInfo,
    budget: &mut Budget,
    identity: BootIdentity<'static>,
) -> Result<Option<Entropy>, Fault> {
    let mut work = RecoveryBatches::new(budget);
    let result = Entropy::attach_checkpointed(info, identity.boot_epoch(), &mut || {
        work.checkpoint()
            .map_err(|_| cyxia_driver_virtio::Error::Busy)
    });
    work.finish()?;
    match result {
        Ok(entropy) => Ok(Some(entropy)),
        Err(error) => {
            report(
                "V020_SIGNED_NET_OFFLINE",
                identity.boot_epoch(),
                error as u64,
                1,
            );
            Ok(None)
        }
    }
}

#[cfg(cyxia_resident_net)]
fn stage_resident_network(
    info: &BootInfo,
    budget: &mut Budget,
    identity: BootIdentity<'static>,
    entropy: Entropy,
) -> Result<(), Fault> {
    let mut work = RecoveryBatches::new(budget);
    let engine = Resident::start(info, identity, entropy, &mut || {
        work.checkpoint()
            .map_err(|_| cyxia_driver_virtio::Error::Busy)
    });
    if let Err(fault) = work.finish() {
        if let Ok(mut engine) = engine {
            engine.stop();
        }
        return Err(fault);
    }
    match engine {
        Ok(engine) => network_worker::stage(identity.boot_epoch(), engine)?,
        Err(error) => {
            report(
                "V020_SIGNED_NET_OFFLINE",
                identity.boot_epoch(),
                error as u64,
                2,
            );
        }
    }
    Ok(())
}

fn load_signed_roles(
    budget: &mut Budget,
    policy: &ConfirmedBootPolicy<'_>,
    actors: &[Identity; ROLE_COUNT],
    services: &mut Services,
) -> Result<([NativeRole; ROLE_COUNT], Execution), Fault> {
    let mut members = [None; ROLE_COUNT];
    let execution = startup_work(budget, 2, || {
        #[cfg(cyxia_startup_catalog)]
        if !frames::role_storage_registered() {
            return Err(Error::Denied);
        }
        recovery::init_signed(policy).map_err(|_| Error::Denied)?;
        // Check all absent payloads and vacant slots under this same prepaid
        // turn. They receive no role load, mapping or startup turn of their own.
        #[cfg(cyxia_startup_catalog)]
        if COLD_OFF {
            for (index, &role) in ROLES.iter().enumerate() {
                if signed_control::optional_source(role) {
                    members[index] = Some(super::role_loader::detached_role(index, actors[index])?);
                }
            }
        }
        Execution::configure().ok_or(Error::Denied)
    })??;

    // Each package owns a separate prepaid Recovery turn. The cohort stays
    // unpublished until all selected packages and the full inventory pass.
    // The final Supervisor turn also pays for service installation.
    const _: () = assert!(matches!(ROLES[ROLE_COUNT - 1], Role::Supervisor));
    for (index, actor) in actors.iter().enumerate() {
        if members[index].is_some() {
            continue;
        }
        startup_work(budget, 3 + index as u64, || {
            members[index] = Some(load_role_with_identity(
                index,
                actor.generation,
                RoleLaunch::Lifecycle {
                    cap_selector: services.selector(index),
                    snapshot_endpoint: services.snapshot_startup_arg(index, policy.boot_epoch()),
                    object_epoch: services
                        .grants
                        .uses_objects(index)
                        .then(|| policy.boot_epoch()),
                },
            )?);
            #[cfg(cyxia_startup_catalog)]
            if index + 1 == ROLE_COUNT {
                services.install(
                    &members.map(|entry| entry.expect("complete roster")),
                    policy,
                )?;
            }
            Ok::<(), Error>(())
        })??;
    }
    Ok((
        members.map(|entry| entry.expect("complete signed launch inventory")),
        execution,
    ))
}

fn turn(
    policy: &ConfirmedBootPolicy<'_>,
    manifest: &ValidatedLifecycleManifest<'_>,
    (index, round, window): (usize, u16, u64),
    task: &mut Task,
    budget: &mut Budget,
    execution: &Execution,
    services: &mut Services,
) -> Result<bool, Fault> {
    // The validated roster is immutable throughout the turn. Borrow its
    // actual row for each live registration check, including each return.
    let member = &manifest.manifest().members[index];
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    if role_handoff::busy(index, task, services) {
        return Ok(false);
    }
    if !role_dispatch_enabled(member.role, services.selector(index) != 0) {
        return Ok(false);
    }
    #[cfg(cyxia_startup_catalog)]
    if !matches!(task.recovery, RoleRecovery::Live) {
        return Ok(false);
    }
    let start = budget.sample_gap()?;
    if start.wall / WINDOW_NS != window || start.wall < task.wake_ns {
        return Ok(false);
    }
    // Under the same foreground owner as Objects::receive and send, skip
    // empty parked receivers before issuing a new role grant. A sticky queue
    // head, latched timeout or fence restores eligibility, not authority:
    // the actual SVC retry must still pass every normal dispatch check.
    // start.wall includes the final PMU bracket tick. Only a fresh counter
    // read can establish expiry, just as on send and before sleeping.
    #[cfg(cyxia_startup_catalog)]
    if services
        .objects
        .as_mut()
        .is_some_and(|objects| objects.receive_parked(index, now_ns()))
    {
        return Ok(false);
    }
    let (class, domain, quota) = reservation(member.role, round);
    // CPU-pool captures measured up to 1,823,539 ns for the Supervisor's
    // stopped-context return. Prepay that tail from the existing signed
    // Coordination credit. Smaller manifests retain their original turn.
    #[cfg(any(cyxia_mobile_roots, cyxia_business_realtime))]
    let quota = if member.role == Role::Supervisor && member.control_ns_per_100ms >= 2_000_000 {
        2_000_000
    } else {
        quota
    };
    #[cfg(cyxia_startup_catalog)]
    let quota = {
        use cyxia_kernel_core::control_plane::role_manifest_v0199::{AUDIT_ACK, AUDIT_READ};
        if member.role == Role::Supervisor
            && services.grants.control_caps(index) & (AUDIT_READ | AUDIT_ACK) != 0
        {
            SIGNED_AUDIT_TURN_NS
        } else {
            quota
        }
    };
    #[cfg(cyxia_business_package)]
    let (quota, fresh_domain) = if class == Class::Decision && signed_control::native_active() {
        let decision_limit_ns = budget.ledger.decision_limit_ns();
        let credit = budget.ledger.decision_credit(domain, start.wall)?;
        if credit < minimum_decision_grant(policy.boot_epoch(), member.role, task, decision_limit_ns)
        {
            return Ok(false);
        }
        let turn_limit = if signed_business::is_staged_epoch(policy.boot_epoch()) {
            // Startup schedules just one authorizer in each window. The
            // existing domain/role/CPU ledger remains the upper bound.
            credit
        } else {
            CONTROL_DECISION_TURN_NS.min(credit)
        };
        (turn_limit, credit == decision_limit_ns)
    } else if class == Class::Decision && FIXED_HANDOFF_ROSTER {
        // A second passive turn used 342465 ns on 252038 ns of
        // residual credit. Require the complete return margin for either
        // peer. First opportunity alternates each window.
        let credit = budget.ledger.decision_credit(domain, start.wall)?;
        if credit < CONTROL_DECISION_TURN_NS {
            return Ok(false);
        }
        (CONTROL_DECISION_TURN_NS, false)
    } else {
        (quota, false)
    };
    #[cfg(cyxia_business_package)]
    if class == Class::Decision && next_boundary(start.wall)? - start.wall < quota {
        return Ok(false);
    }
    let grant = match budget.ledger.reserve_indexed_role_with_wall(
        manifest,
        index,
        member.actor,
        0,
        class,
        domain,
        quota,
        MAX_WALL_NS,
        start.wall,
    ) {
        Ok(grant) => grant,
        Err(Error::Exhausted) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    if policy.service_generation(member.role) == Ok(member.actor.generation)
        && role_handoff::offer(index, member, task, budget, services, policy.boot_epoch(), start.wall, grant)?
    {
        return Ok(false);
    }
    // Recheck the persisted authority inside the prepaid turn. No role is
    // entered using a generation or address space from its own request.
    let mut charge = QuantumCharge::default();
    #[cfg(cyxia_business_package)]
    let startup_publisher_phase = task
        .decision_svc
        .as_ref()
        .filter(|svc| svc.startup_publisher_sample)
        .map(|svc| svc.phase);
    let result = if policy.service_generation(member.role) == Ok(member.actor.generation) {
        run_quantum(
            member,
            index,
            task,
            &grant,
            &start,
            &mut charge,
            budget.continuous.as_ref().is_none_or(|c| c.limit_optional_reentry),
            #[cfg(cyxia_business_package)]
            fresh_domain,
            execution,
            services,
            policy,
        )
    } else {
        Err(Error::Denied)
    };
    #[cfg(not(cyxia_business_package))]
    let settlement = budget.settle(grant, start, charge.returns);
    #[cfg(cyxia_business_package)]
    let settlement = budget.settle_observing(grant, start, charge.returns, |end, receipt| {
        if let Some(phase) = startup_publisher_phase
            && charge.service_phase == phase as u64
        {
            record_startup_publisher_phase(
                phase,
                start,
                end,
                grant,
                receipt,
                member.actor.generation,
            );
        }
    });
    // Do not report these per-turn details from the settlement error path.
    // report() enters the direct UART writer while the console turn may still
    // have a partially drained queued frame in pending, which interleaves and
    // corrupts both frames (domain-budget run 50930765061: frame a2 CPU was cut
    // by V020_SIGNED_TURN_PHASE_NS). The fault returned below reaches fence(),
    // whose queue drain and V020_SIGNED_RESIDENT_OVERRUN witness remain on the
    // owned console path. The QuantumCharge timing fields stay in the ledger.
    let used = settlement?;
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    role_handoff::local_settled(used);
    if let Some(stop) = result? {
        let member = *member;
        #[cfg(cyxia_startup_catalog)]
        if !LOAD_EVIDENCE {
            task.context = user::Context::empty();
            let authorizer = matches!(member.role, Role::DeterministicController | Role::Publisher);
            let closed = services
                .retire(index, member)
                .inspect_err(|&error| {
                    report_recovery(
                        "V020_SIGNED_ROLE_ISOLATED",
                        member.actor.id,
                        member.actor.generation,
                        error as u64,
                    );
                })
                .is_ok();
            if authorizer && !closed {
                return Err(Fault::RoleStopped {
                    actor: member.actor,
                    stop,
                });
            }
            #[cfg(cyxia_business_package)]
            let closed = if authorizer && signed_control::publications_fenced() {
                report_recovery(
                    "V020_SIGNED_CONTROL_FENCED",
                    member.actor.id,
                    member.actor.generation,
                    0,
                );
                false
            } else {
                closed
            };
            task.recovery = RoleRecovery::Stopped(stop, closed);
            let reason = if matches!(stop, RoleStop::Exited(_)) {
                1
            } else {
                2
            };
            report_recovery(
                "V020_SIGNED_ROLE_STOP",
                member.actor.id,
                member.actor.generation,
                reason,
            );
            return Ok(false);
        }
        // The scratch/load evidence profiles retain their terminal-cut
        // behavior. Normal signed startup accounts independent recovery.
        budget.ledger.close_ordinary();
        #[cfg(cyxia_resident_net)]
        network_worker::close();
        #[cfg(cyxia_business_package)]
        signed_business::close();
        let (recovery_start, recovery_grant) = budget.reserve_recovery()?;
        let retirement = (|| {
            if let RoleStop::Fault { esr, far } = &stop {
                recovery::record_role_failure(member.actor, *esr, *far)
                    .map_err(|_| Error::Denied)?;
            }
            #[cfg(cyxia_startup_catalog)]
            let closed = services.retire(index, member).is_ok();
            // A failed optional endpoint withdrawal must not skip root
            // invalidation or custody of the already admitted private IPC.
            retire_stopped_role(index, member)?;
            #[cfg(cyxia_startup_catalog)]
            {
                if let Some(objects) = services.objects.as_mut() {
                    if !closed {
                        objects.retire(index).map_err(|_| Error::Denied)?;
                    }
                    objects
                        .recover_stopped(index, member)
                        .map_err(|_| Error::Denied)?;
                }
                if !closed {
                    return Err(Error::Denied);
                }
                services.finish_source_retirement(index, member)?;
            }
            task.context = user::Context::empty();
            Ok::<(), Error>(())
        })();
        let retirement_cpu = budget.settle(recovery_grant, recovery_start, 0)?;
        retirement?;
        #[cfg(cyxia_business_package)]
        {
            let stopped_deadline = now_ns().checked_add(WINDOW_NS).ok_or(Error::Clock)?;
            while !recovery::business_writers_stopped() {
                let now = now_ns();
                if now >= stopped_deadline {
                    break;
                }
                budget.idle_until(stopped_deadline.min(now + CONSOLE_RETRY_NS))?;
            }
        }
        #[cfg(cyxia_startup_catalog)]
        persist_recovery(
            budget,
            if LOAD_EVIDENCE { retirement_cpu } else { 0 },
            false,
        )?;
        #[cfg(not(cyxia_startup_catalog))]
        let _ = retirement_cpu;
        if LOAD_EVIDENCE {
            budget.seal_retirement()?;
        }
        return Err(Fault::RoleStopped {
            actor: member.actor,
            stop,
        });
    }
    Ok(charge.continue_decision && used != 0)
}

#[cfg(cyxia_startup_catalog)]
fn stopped_evidence(index: usize, old: NativeRole, stop: RoleStop) -> StopEvidence {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"CYX/RESIDENT-ROLE-STOP/v1");
    digest.update(old.actor.id.to_le_bytes());
    digest.update(old.actor.generation.to_le_bytes());
    digest.update(old.ttbr0_root.to_le_bytes());
    digest.update([role_asid(index)]);
    match stop {
        RoleStop::Exited(status) => {
            digest.update([1]);
            digest.update(status.to_le_bytes());
        }
        RoleStop::Fault { esr, far } => {
            digest.update([2]);
            digest.update(esr.to_le_bytes());
            digest.update(far.to_le_bytes());
        }
    }
    StopEvidence {
        role: old.role,
        generation: old.actor.generation,
        digest: digest.finalize().into(),
    }
}

#[cfg(cyxia_startup_catalog)]
fn recover_role_step(
    index: usize,
    task: &mut Task,
    boot: &mut media_staging::SignedResidentBoot,
    manifest: &mut NativeRoleManifest,
    services: &mut Services,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<RoleRecovery, SvcError> {
    let old = manifest.members[index];
    match task.recovery {
        RoleRecovery::Stopped(stop, closed) => {
            if ACTIVE_ROLE_TTBR0.load(Ordering::Acquire) != 0 {
                return Err(SvcError::Busy);
            }
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            if REMOTE_ROLE_TTBR0.iter().any(|entry| {
                entry.load(Ordering::Acquire) & ROLE_ROOT_MASK == old.ttbr0_root
            }) {
                return Err(SvcError::Busy);
            }
            #[cfg(feature = "v0303-domain-budget-trial")]
            let delegated = super::role_loader::delegated(index);
            #[cfg(not(feature = "v0303-domain-budget-trial"))]
            let delegated = false;
            if !delegated && let RoleStop::Fault { esr, far } = stop {
                recovery::record_role_failure(old.actor, esr, far)?;
            }
            // Only a closed route and verified architectural stop can be
            // transferred. The old generation stays fenced through TLBI,
            // payment and collection. Recovery of IPC remains serialized.
            #[cfg(feature = "v0303-domain-budget-trial")]
            let transfer = closed;
            #[cfg(not(feature = "v0303-domain-budget-trial"))]
            let transfer = false;
            if !transfer {
                retire_stopped_role(index, old).map_err(|_| SvcError::Unauthorized)?;
            }
            #[cfg(feature = "v0303-domain-budget-trial")]
            if transfer && !super::role_loader::retire_or_collect(index, old)
                .map_err(|_| SvcError::Unauthorized)?
            {
                return Err(SvcError::Busy);
            }
            if let Some(objects) = services.objects.as_mut() {
                // The old root is now invalidated. Keep all receipt custody
                // inside the recovery grant, before a replacement can load.
                if !closed {
                    // An earlier independent detach may have failed before
                    // Services::retire reached the private object routes.
                    objects.retire(index).map_err(|_| SvcError::Conflict)?;
                }
                objects
                    .recover_stopped(index, old)
                    .map_err(|_| SvcError::Conflict)?;
            }
            if closed {
                services
                    .finish_source_retirement(index, old)
                    .map_err(|_| SvcError::Unauthorized)?;
                Ok(RoleRecovery::Retired(stopped_evidence(index, old, stop)))
            } else {
                Ok(RoleRecovery::Isolated)
            }
        }
        RoleRecovery::Retired(evidence) => {
            let next = boot.restart_role(evidence, checkpoint, |proved| {
                if proved != evidence || !super::role_loader::role_stop_verified(index, old.actor) {
                    return Err(SvcError::Unauthorized);
                }
                Ok(())
            })?;
            Ok(next.map_or(task.recovery, RoleRecovery::Reload))
        }
        RoleRecovery::Reload(generation) => {
            let policy = boot.policy()?;
            if old.actor.generation.checked_add(1) != Some(generation)
                || policy.service_generation(old.role)? != generation
            {
                return Err(SvcError::Stale);
            }
            let selector = services.allocate_selector(index)?;
            let member = load_role_with_identity(
                index,
                generation,
                RoleLaunch::Lifecycle {
                    cap_selector: selector,
                    snapshot_endpoint: services.snapshot_startup_arg(index, policy.boot_epoch()),
                    object_epoch: services
                        .grants
                        .uses_objects(index)
                        .then(|| policy.boot_epoch()),
                },
            )
            .map_err(|_| SvcError::Unauthorized)?;
            Ok(RoleRecovery::Staged(member, selector))
        }
        RoleRecovery::Staged(member, selector) => {
            let policy = boot.policy()?;
            let mut next = *manifest;
            next.members[index] = member;
            next.validated_boot_lifecycle(!COLD_OFF)
                .map_err(|_| SvcError::Unauthorized)?;
            services.restore(index, old, member, selector, &policy)?;
            *manifest = next;
            task.context = pie_context(index);
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            { task.remote = role_handoff::State::default(); }
            #[cfg(cyxia_startup_catalog)]
            {
                task.stopped_ipc = signed_syscalls::IpcRetry::default();
            }
            #[cfg(cyxia_business_package)]
            {
                task.decision_svc = None;
            }
            task.wake_ns = 0;
            task.activity = 0;
            Ok(RoleRecovery::Live)
        }
        RoleRecovery::Live | RoleRecovery::Isolated => Err(SvcError::Invalid),
    }
}

// Each stopped worker can generate another SGI as soon as its receipt is
// delivered. Back off new GENERAL dispatches before releasing that custody.
// The last quarter of EL1 coordination is headroom for in-flight stops,
// timer/IRQ handling and the boundary wait, not a new grant or a WCET bound.
// GENERAL roots also generate settlement interrupts in an RT image.
// Only new plain GENERAL selections observe this gate there. Live RT
// contracts, services, stopped receipts and all deadlines remain independent.
#[cfg(all(cyxia_business_package, cyxia_startup_catalog))]
static DYNAMIC_DISPATCH_RESUME_NS: AtomicU64 = AtomicU64::new(0);

#[cfg(all(cyxia_business_package, cyxia_startup_catalog))]
fn pace_dynamic_dispatch(ledger: &Cpu0BudgetLedger, now: u64) -> Result<(), Error> {
    // Leave room for collecting role tickets, in-flight stops and
    // console output. The full fixed roster emits more completions than
    // cold OFF. Dynamic and RT profiles keep their own margins.
    let threshold = if cfg!(feature = "v0303-dynamic-runtime-trial") {
        KERNEL_COORDINATION_LIMIT_NS * 3 / 4
    } else if FIXED_HANDOFF_ROSTER {
        KERNEL_COORDINATION_LIMIT_NS * 3 / 8
    } else if cfg!(all(feature = "v040-role-handoff",
        not(any(cyxia_mobile_roots, cyxia_business_realtime, feature = "v0303-domain-budget-trial")))) {
        KERNEL_COORDINATION_LIMIT_NS / 2
    } else {
        KERNEL_COORDINATION_LIMIT_NS * 2 / 3
    };
    if ledger.aligned_window() == Some(now / WINDOW_NS)
        && ledger.kernel_coordination_spent() >= threshold
    {
        // One writer. Expiry is absolute: neither a late poll nor a stale
        // debit can move the pause into a fresh accounting window.
        DYNAMIC_DISPATCH_RESUME_NS.store(next_boundary(now)?, Ordering::Release);
    }
    Ok(())
}

#[cfg(all(cyxia_business_package, cyxia_startup_catalog))]
pub(super) fn dynamic_dispatch_deferred(now: u64) -> bool {
    now < DYNAMIC_DISPATCH_RESUME_NS.load(Ordering::Acquire)
}

// One stopped dispatch per turn, using the same finite Recovery class as the
// other owners. These admission limits are not a measured WCET claim. Actual
// CPU use and late wall completion still pass the ordinary ledger settlement.
//
// The old 100_000 ns grant was below the measured recovery service cost: the
// runtime-arena trial reported V020_SIGNED_RESIDENT_OVERRUN a=0 b=119381
// c=100000 (cc8 attempt 1) and a=0 b=111724 c=100000 (e8 attempt 1). Raise
// the admission grant to 250_000 ns, 2.09x the observed 119_381 ns maximum,
// which is still 3.125% of the 8 ms/100 ms Recovery class and schedules no
// extra work in the turn. The half-grant checkpoint stays above the measured
// maximum (125_000 ns > 119_381 ns); the grant count and receipt ordering are
// unchanged, and actual > grant / late completion still fault through the
// ordinary ledger settlement below.
// L1 f8331418 then recorded V020_SIGNED_RESIDENT_OVERRUN a=0 b=330896
// c=250000 on the domain-budget migration. Raise the admission grant to
// 500_000 ns (6.25% of the 8 ms Recovery class, still 16 grants per window)
// and let the existing half-grant checkpoint bound the work. A single
// checkpoint gap can exceed the previous tail, so the larger admission
// envelope is needed; actual > grant still faults closed.
#[cfg(cyxia_business_package)]
const SETTLEMENT_CPU_NS: u64 = 500_000;
#[cfg(all(cyxia_business_package, feature = "v0303-domain-budget-trial"))]
pub(super) const DOMAIN_MAILBOX_CPU_NS: u64 = SETTLEMENT_CPU_NS;
#[cfg(all(cyxia_business_package, feature = "v0303-domain-budget-trial"))]
pub(super) const DOMAIN_MAILBOX_WALL_NS: u64 = SETTLEMENT_WALL_NS;
#[cfg(cyxia_business_package)]
const SETTLEMENT_WALL_NS: u64 = 2_000_000;
/// The foreground ledger belongs to its original owner. Workers settle
/// under their own scheduler grant, never by borrowing this ledger.
#[cfg(cyxia_business_package)]
fn settle_pending_business(budget: &mut Budget) -> Result<(), Fault> {
    if !signed_business::settlement_pending() {
        return Ok(());
    }
    #[cfg(feature = "unified-cpu-pool")]
    match cpu::registered_slot() {
        Some(0) => {}
        Some(_) => return Ok(()),
        None => return Err(Error::Denied.into()),
    }
    let start = budget.sample_gap()?;
    if next_boundary(start.wall)? - start.wall < SETTLEMENT_WALL_NS {
        return Ok(());
    }
    let grant = match budget.ledger.reserve_kernel_with_wall(
        0, Class::Recovery, SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, start.wall,
    ) {
        Ok(grant) => grant,
        Err(Error::Exhausted) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut checkpoint = || {
        let used = timer::cpu_ticks()
            .checked_sub(start.cpu_tick)
            .map(timer::cpu_ns)
            .ok_or(SvcError::Unknown)?;
        if now_ns() >= grant.deadline_ns() || used >= SETTLEMENT_CPU_NS / 2 {
            return Err(SvcError::Busy);
        }
        Ok(())
    };
    #[cfg(not(feature = "unified-cpu-pool"))]
    let result = signed_business::settlement_recovery_step(&mut checkpoint);
    #[cfg(feature = "unified-cpu-pool")]
    let result = signed_business::settlement_recovery_admitted(
        &mut |slot| slot == 0 && cpu::registered_slot() == Some(slot),
        grant,
        &mut checkpoint,
    );
    // An applied dispatch remains in retained custody if this real service
    // grant cannot settle. Do not publish a receipt or retry the application.
    budget.settle(grant, start, 0)?;
    match result {
        Ok(Some(completion)) => signed_business::settlement_recovery_complete(completion),
        Ok(None) | Err(SvcError::Busy | SvcError::Unknown) => {}
        Err(_) => return Err(Error::Denied.into()),
    }
    Ok(())
}

#[cfg(cyxia_startup_catalog)]
fn recover_one_role(
    boot: &mut media_staging::SignedResidentBoot,
    manifest: &mut NativeRoleManifest,
    tasks: &mut [Task; ROLE_COUNT],
    budget: &mut Budget,
    services: &mut Services,
    cursor: &mut usize,
) -> Result<(), Fault> {
    let slots = ROLE_COUNT + usize::from(cfg!(feature = "v0303-group-parallel-trial"));
    let Some(index) = (0..slots)
        .map(|offset| (*cursor + offset) % slots)
        .find(|&index| {
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            if index < ROLE_COUNT && role_handoff::busy(index, &tasks[index], services) {
                return false;
            }
            if index < ROLE_COUNT { return tasks[index].recovery.pending(); }
            #[cfg(feature = "v0303-group-parallel-trial")]
            return signed_business::arena_recovery_pending();
            #[cfg(not(feature = "v0303-group-parallel-trial"))]
            false
        })
    else {
        return Ok(());
    };
    let start = budget.sample_gap()?;
    if next_boundary(start.wall)? - start.wall < MAX_WALL_NS {
        return Ok(());
    }
    let grant = match budget.ledger.reserve_kernel_with_wall(
        0,
        Class::Recovery,
        RECOVERY_NS,
        MAX_WALL_NS,
        start.wall,
    ) {
        Ok(grant) => grant,
        Err(Error::Exhausted) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    *cursor = (index + 1) % slots;
    let mut checkpoint = || {
        let used = timer::cpu_ticks()
            .checked_sub(start.cpu_tick)
            .map(timer::cpu_ns)
            .ok_or(SvcError::Unknown)?;
        if now_ns() >= grant.deadline_ns() || used >= RECOVERY_NS - STARTUP_OPERATION_MARGIN_NS {
            return Err(SvcError::Busy);
        }
        Ok(())
    };
    #[cfg(feature = "v0303-group-parallel-trial")]
    if index == ROLE_COUNT {
        // The failed business CPU remains quarantined. This one finite
        // closed-Group step uses the same separately prepaid Recovery class
        // and rotation as lifecycle recovery, including when control is OFF.
        let result = signed_business::arena_recovery_step(grant.deadline_ns(), &mut checkpoint);
        let used = match budget.settle(grant, start, 0) {
            Ok(used) => used,
            Err(error) => {
                #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
                signed_business::fork_recovery_settlement_failed();
                #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
                signed_business::legacy_recovery_settlement_failed();
                return Err(error);
            }
        };
        if result == Ok(true) { signed_business::arena_recovery_complete(); }
        if used != 0 { report_recovery("V020_SEC_S_RECOVERY_BUDGET", 1, used, RECOVERY_NS); }
        return match result {
            Ok(_) | Err(SvcError::Busy | SvcError::Unknown) => Ok(()),
            Err(_) => Err(Error::Denied.into()),
        };
    }
    let result = recover_role_step(
        index,
        &mut tasks[index],
        boot,
        manifest,
        services,
        &mut checkpoint,
    );
    let used = budget.settle(grant, start, 0)?;
    if used != 0 {
        report_recovery("V020_SEC_S_RECOVERY_BUDGET", 1, used, RECOVERY_NS);
    }
    let actor = manifest.members[index].actor;
    match result {
        Ok(stage) => {
            tasks[index].recovery = stage;
            if matches!(stage, RoleRecovery::Live) {
                report_recovery(
                    "V020_SIGNED_ROLE_RESTART",
                    actor.id,
                    actor.generation,
                    u64::from(role_asid(index)),
                );
            }
        }
        Err(SvcError::Busy | SvcError::Unknown) => {}
        Err(error) => {
            if let RoleRecovery::Staged(member, _) = tasks[index].recovery {
                retire_stopped_role(index, member)?;
            }
            tasks[index].recovery = RoleRecovery::Isolated;
            report_recovery(
                "V020_SIGNED_ROLE_ISOLATED",
                actor.id,
                actor.generation,
                error as u64,
            );
        }
    }
    Ok(())
}

fn run_quantum(
    member: &NativeRole,
    index: usize,
    task: &mut Task,
    grant: &Turn,
    start: &Sample,
    charge: &mut QuantumCharge,
    limit_optional_reentry: bool,
    #[cfg(cyxia_business_package)] fresh_domain: bool,
    execution: &Execution,
    services: &mut Services,
    policy: &ConfirmedBootPolicy<'_>,
) -> Result<Option<RoleStop>, Error> {
    // A separate physical timer forces return before the prepaid bound
    // expires. Reserve exit/settlement margin using the native fixture's
    // role limits. Clock, rejection and waiting cannot refill a grant.
    #[cfg(cyxia_business_package)]
    let native_decision = grant.accounting_scope().0 == Class::Decision
        && signed_control::native_active();
    #[cfg(cyxia_business_package)]
    let staged_decision = native_decision && signed_business::is_staged_epoch(policy.boot_epoch());
    let (exit_margin_ns, trap_limit) = match grant.accounting_scope().0 {
        #[cfg(cyxia_business_package)]
        Class::Decision if staged_decision => (CONTROL_STARTUP_EXIT_NS, 4),
        #[cfg(cyxia_business_package)]
        Class::Decision if native_decision => (CONTROL_DECISION_EXIT_NS, 4),
        #[cfg(cyxia_business_package)]
        Class::Decision if FIXED_HANDOFF_ROSTER => (
            grant.reserved_ns().saturating_sub(DECISION_ROLE_QUANTUM_NS - CONTROL_DECISION_EXIT_NS),
            1,
        ),
        Class::Decision => (150_000, 1),
        // Keep the first admitted entry, original reservation, stop margin
        // and settlement. Defer only additional OPTIONAL entries on pressure.
        Class::Optional if limit_optional_reentry => (250_000, 1),
        // This role may copy and authenticate a complete audit RPC on return.
        // Leave the same EL0 time as the ordinary Supervisor turn and
        // charge the extra copy, hash and settlement to its coordination slot.
        #[cfg(cyxia_startup_catalog)]
        Class::Coordination
            if member.role == Role::Supervisor && grant.reserved_ns() == SIGNED_AUDIT_TURN_NS =>
        {
            (SIGNED_AUDIT_EXIT_NS, 4)
        }
        // A larger prepaid return must never extend the Supervisor's
        // 250 us EL0 allowance or its four-trap bound.
        Class::Coordination if member.role == Role::Supervisor => {
            (grant.reserved_ns().saturating_sub(250_000), 4)
        }
        // The load packages make frequent Clock calls during each turn.
        // Leave space for the next block and sample charged CPU at each return.
        Class::Operations | Class::Security if LOAD_EVIDENCE => (500_000, 32),
        // The 500_000 ns ModelManager Coordination turn observed
        // V020_SIGNED_RESIDENT_OVERRUN a=3 b=614_140 c=500_000. Leave
        // 250_000 ns for the return, syscall handling and settlement tail.
        _ => (250_000, 8),
    };
    let asid = role_asid(index);
    let ttbr0 = member.ttbr0_root | (u64::from(asid) << 48);
    let binding = registered_role_binding(index, member, ttbr0).ok_or(Error::Denied)?;
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    match core::mem::take(&mut task.remote.owed) {
        role_handoff::Owed::None => {}
        role_handoff::Owed::Stop(stop) => return Ok(Some(stop)),
        role_handoff::Owed::Syscall(root) => {
            if root != ttbr0 { return Err(Error::Denied); }
            let number = task.context.regs[8];
            let entry = timer::cpu_ticks();
            let answer = task.syscall(binding, None, index, member, services, root, policy);
            charge.record_svc(number, entry);
            return match answer? {
                TaskAction::Resume | TaskAction::EndTurn => Ok(None),
                TaskAction::Exit(status) => Ok(Some(RoleStop::Exited(status))),
                TaskAction::ContinueService(_) => Err(Error::Denied),
            };
        }
    }
    #[cfg(cyxia_business_package)]
    let pending_read = if let Some(stopped) = task.decision_svc {
        if stopped.actor != member.actor
            || stopped.root_asid != ttbr0
            || binding.native_version() != Some(ABI_VERSION)
        {
            return Err(Error::Denied);
        }
        // The captured role has remained stopped. The normal syscall path
        // revalidates its live binding, ABI, rights, buffers and deadline.
        let number = task.context.regs[8];
        let selector = task.context.regs[0];
        charge.service_phase = if number == 0x50 {
            stopped.phase as u64
        } else {
            0
        };
        let entry = timer::cpu_ticks();
        let action = task.syscall(binding, None, index, member, services, stopped.root_asid, policy);
        charge.record_svc(number, entry);
        match action? {
            TaskAction::ContinueService(phase) => {
                task.decision_svc = Some(StoppedDecisionSvc { phase, ..stopped });
                charge.continue_decision = true;
                return Ok(None);
            }
            TaskAction::Resume
                if staged_decision
                    && stopped.snapshot_read
                    && !stopped.startup_register
                    && stopped.phase == DecisionServicePhase::Ingress
                    && member.role == Role::DeterministicController
                    && number == 0x40
                    && task.context.regs[0] == 0 =>
            {
                // Until the first entry, the controller is still stopped.
                // Only x0 was replaced by the result of this read-only call.
                Some(selector)
            }
            TaskAction::Resume
                if !staged_decision
                    && member.role == Role::Publisher
                    && number == 4
                    && (task.context.regs[0] as i64) > 0 =>
            {
                // The real clock has just been sampled by the authenticated
                // syscall. Resume under the same timer and exit margin.
                task.decision_svc = None;
                None
            }
            completed @ (TaskAction::Resume | TaskAction::EndTurn) => {
                task.decision_svc = None;
                charge.continue_decision = matches!(completed, TaskAction::Resume);
                return Ok(None);
            }
            TaskAction::Exit(status) => {
                task.decision_svc = None;
                return Ok(Some(RoleStop::Exited(status)));
            }
        }
    } else {
        None
    };
    // The normal role grant, generation, wait eligibility and registry
    // checks all precede this retry. Count it against the same trap cap,
    // but never report a fabricated lower-EL return. A second BLOCKED
    // re-parks the same context. Only a real result can re-enter EL0.
    #[cfg(cyxia_startup_catalog)]
    let trap_limit = if task.stopped_ipc
        .take_ipc(member.actor, ttbr0, task.context.regs[8])
        .map_err(|_| Error::Denied)?
    {
        if binding.native_version() != Some(ABI_VERSION) {
            return Err(Error::Denied);
        }
        let number = task.context.regs[8];
        let entry = timer::cpu_ticks();
        let retry = task.syscall(binding, None, index, member, services, ttbr0, policy);
        charge.record_svc(number, entry);
        match retry? {
            TaskAction::Resume => trap_limit - 1,
            TaskAction::EndTurn => return Ok(None),
            _ => return Err(Error::Denied),
        }
    } else {
        trap_limit
    };
    for _ in 0..trap_limit {
        let wall_ticks = timer::ticks();
        let wall_left = grant
            .deadline_ns()
            .saturating_sub(ns_from_ticks(wall_ticks));
        let cpu_ns = timer::cpu_ticks()
            .checked_sub(start.cpu_tick)
            .map(timer::cpu_ns)
            .ok_or(Error::Clock)?;
        let cpu_left = grant.reserved_ns().saturating_sub(cpu_ns);
        #[cfg(cyxia_business_package)]
        if staged_decision
            && charge.returns > 0
            && cpu_left.min(wall_left) < CONTROL_STARTUP_ENTRY_CREDIT_NS
        {
            // A cheap Clock may leave enough of this same prepaid turn
            // for another entry. Every subsequent entry needs the full
            // cold-return margin, including its vector and root checks.
            break;
        }
        let remaining = cpu_left.min(wall_left).saturating_sub(exit_margin_ns);
        // CNTFRQ_EL0 is 32-bit and the turn is bounded. Use the same
        // floor on the common path, retaining the full-width fallback.
        let frequency = timer::frequency();
        let ticks = match remaining.checked_mul(frequency) {
            Some(product) => product / 1_000_000_000,
            None => (u128::from(remaining) * u128::from(frequency) / 1_000_000_000) as u64,
        };
        #[cfg(cyxia_business_package)]
        if charge.returns == 0
            && let Some(selector) = pending_read
        {
            if ticks == 0 && cpu_ns <= grant.reserved_ns() && wall_left != 0 {
                // No EL0 entry can fit before the exit reserve. The only
                // output is on this stopped role's private stack. Keep the
                // original read, never a span, reply or authorization. After
                // settlement, the next full grant revalidates and copies a
                // fresh row under the unchanged startup deadline.
                task.context.regs[0] = selector;
                return Ok(None);
            }
            // Consume the trap before any EL0 entry, including a timer exit.
            task.decision_svc = None;
        }
        if ticks == 0 {
            break;
        }
        let deadline = wall_ticks.checked_add(ticks).ok_or(Error::Clock)?;
        if !claim_role_entry(ttbr0) {
            return Err(Error::Denied);
        }
        task.context.kind = 0;
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        role_handoff::entering(0);
        let enter_tick = timer::cpu_ticks();
        // SAFETY: This local turn owns the verified, pinned context and
        // private ASID. No worker may enter it until a stopped handoff.
        unsafe {
            timer::arm(deadline);
            user::enter_pinned_until_retired(&mut task.context, member.ttbr0_root, asid);
            cpu::disable_timer();
        }
        charge.enter_and_return_ticks += timer::cpu_ticks().saturating_sub(enter_tick);
        // Every dispatch needs a newly captured lower-EL trap from the
        // root registered for this entry. No stale trap reaches recovery.
        let captured_ttbr0 = take_role_capture(ttbr0, task.context.kind).ok_or(Error::Denied)?;
        charge.returns += 1;
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        role_handoff::captured(0);
        // Capture the real lower-EL return before it is emulated or decoded.
        // This is charged inside the existing Decision turn, not a new grant.
        #[cfg(not(cyxia_startup_catalog))]
        if grant.accounting_scope().0 == Class::Decision {
            budget_trace::record_decision_return(start.wall, index, &task.context);
        }
        match execution.handle_return(&mut task.context) {
            Return::Timer => {
                #[cfg(cyxia_business_package)]
                {
                    charge.continue_decision = native_decision;
                }
                break;
            }
            Return::Yield => break,
            Return::Emulated => {}
            Return::Syscall => {
                let current_binding =
                    registered_role_binding(index, member, captured_ttbr0).ok_or(Error::Denied)?;
                if current_binding != binding {
                    return Err(Error::Denied);
                }
                let number = task.context.regs[8];
                #[cfg(cyxia_business_package)]
                if binding.native_version() == Some(ABI_VERSION)
                    && native_decision
                    && (matches!(number, 0x40 | 0x41 | 0x50)
                        // Keep the Clock trap stopped if a partial window
                        // would start a lookup deadline without room for
                        // its input. Leave post-publication polling alone.
                        || (number == 4
                            && member.role == Role::Publisher
                            && !staged_decision
                            && !fresh_domain
                            && !signed_control::native_pending()))
                {
                    // A real captured SVC is the boundary. No acceptance or
                    // copy happens until the same actor has fresh credit.
                    let startup_controller_call = if staged_decision
                        && member.role == Role::DeterministicController
                        && matches!(number, 0x40 | 0x50)
                    {
                        let caller = services.caller(index, member, captured_ttbr0);
                        binding
                            .dispatch_aarch64(
                                current_binding,
                                task.context.esr,
                                &task.context.regs,
                                |operation, first| {
                                    matches!(
                                        operation,
                                        Syscall::ReadSnapshot | Syscall::ServiceCall
                                    ) && services.permits(&caller, operation, first)
                                },
                            )
                            .ok()
                            .and_then(|dispatch| match dispatch {
                                Dispatch::Native(call) => Some(call),
                                _ => None,
                            })
                    } else {
                        None
                    };
                    task.decision_svc = Some(StoppedDecisionSvc {
                        actor: member.actor,
                        root_asid: captured_ttbr0,
                        advice_session: if cyxia_kernel_core::security::syscall::decode_syscall(
                            number,
                        )
                        .is_ok_and(|operation| {
                            signed_control::carries_advice(
                                member.role,
                                operation,
                                task.context.regs[2],
                            )
                        }) {
                            services.advice_session()
                        } else {
                            None
                        },
                        phase: DecisionServicePhase::Ingress,
                        // At runtime this is only a scheduling hint. Startup
                        // can start a lease, so require the validated call.
                        // Both paths authenticate again at actual dispatch.
                        snapshot_read: if staged_decision {
                            startup_controller_call
                                .is_some_and(|call| call.operation == Syscall::ReadSnapshot)
                        } else {
                            member.role == Role::DeterministicController && number == 0x40
                        },
                        startup_register: startup_controller_call.is_some_and(|call| {
                            call.operation == Syscall::ServiceCall
                                && call.args[2] == DECISION_BYTES as u64
                                && call.args[3] == 0
                                && call.args[5] >= 8
                        }),
                        startup_publisher_sample: staged_decision
                            && member.role == Role::Publisher
                            && number == 0x50
                            && startup_publisher_sample_pending(),
                    });
                    charge.continue_decision = true;
                    break;
                }
                let entry = timer::cpu_ticks();
                let action = task.syscall(
                    binding, Some(current_binding), index, member, services, captured_ttbr0, policy,
                );
                charge.record_svc(number, entry);
                match action? {
                    TaskAction::Resume => {}
                    TaskAction::EndTurn => break,
                    TaskAction::Exit(status) => return Ok(Some(RoleStop::Exited(status))),
                    #[cfg(cyxia_business_package)]
                    TaskAction::ContinueService(_) => return Err(Error::Denied),
                }
            }
            Return::TerminateTask => {
                // The lower-EL vector has just authenticated this task's
                // live root, ASID and EL0t context. Only a positively
                // classified synchronous exception can end this task.
                return Ok(Some(RoleStop::Fault {
                    esr: task.context.esr,
                    far: task.context.far,
                }));
            }
            Return::FailStop => {
                recovery::record_unattributed_sync(task.context.esr, task.context.far);
                super::fatal(FATAL_ROLE_CONTEXT);
            }
        }
    }
    Ok(None)
}

#[cfg(cyxia_business_package)]
fn control_turn(
    budget: &mut Budget,
    window: Option<u64>,
    work: impl FnOnce(u64) -> Result<(), Error>,
) -> Result<bool, Fault> {
    let start = budget.sample_gap()?;
    if window.is_some_and(|w| w != start.wall / WINDOW_NS)
        || next_boundary(start.wall)? - start.wall < CONTROL_TURN_NS
    {
        return Ok(false);
    }
    let grant = match budget.ledger.reserve_kernel_with_wall(
        0,
        Class::Coordination,
        CONTROL_TURN_NS,
        MAX_WALL_NS,
        start.wall,
    ) {
        Ok(grant) => grant,
        Err(Error::Exhausted) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let result = work(start.wall);
    budget.settle(grant, start, 0)?;
    result?;
    Ok(true)
}

#[cfg(cyxia_business_package)]
fn advance_control(budget: &mut Budget, poll_ns: &mut u64) -> Result<(), Fault> {
    control_turn(budget, None, signed_control::tick_native)?;
    *poll_ns = now_ns().checked_add(CONTROL_POLL_NS).ok_or(Error::Clock)?;
    Ok(())
}

#[cfg(cyxia_business_package)]
fn refresh_control_snapshot_if_due(budget: &mut Budget, window: u64) -> Result<(), Fault> {
    // Capture, candidate derivation, and digest/publication each reserve
    // their own Coordination grant. Readers see only the committed pair.
    for _ in 0..CONTROL_SNAPSHOT_PHASES {
        let now = now_ns();
        if now / WINDOW_NS != window {
            break;
        }
        if signed_control::snapshot_phase(now).is_none() {
            break;
        }
        // Denial cannot replenish this window. Leave the private stage
        // intact and let the next dispatch re-evaluate its freshness.
        match control_turn(budget, Some(window), signed_control::refresh_snapshot) {
            Ok(true) => {}
            Ok(false) => break,
            // Do not call report() from this error path. report() enters the
            // direct emergency UART writer, while a console turn can leave a
            // partially drained queued frame in `pending`. Interleaving the two
            // writers corrupts the framed trace (observed in run 50901450923:
            // seq-105 CPU frame interrupted by seq-106 snapshot phase report).
            // Return the Fault instead: fence() drains the retained queue and
            // emits the V020_SIGNED_RESIDENT_OVERRUN witness through the owned
            // console path.
            Err(fault) => return Err(fault),
        }
    }
    Ok(())
}

#[cfg(cyxia_business_package)]
/// Scoped owner-approved startup-only Decision headroom. The guard enables
/// the higher Decision-domain limit only for the staged cold-start control
/// await and restores the prior ledger state when the scope ends, including
/// every early return and error path. No other class, role or window limit
/// changes.
struct StartupDecisionHeadroom<'a> {
    budget: &'a mut Budget,
    previous: bool,
}

#[cfg(cyxia_business_package)]
impl<'a> StartupDecisionHeadroom<'a> {
    fn enter(budget: &'a mut Budget, active: bool) -> Self {
        let previous = budget.ledger.startup_decision_headroom();
        budget.ledger.set_startup_decision_headroom(active);
        Self { budget, previous }
    }
}

#[cfg(cyxia_business_package)]
impl core::ops::Deref for StartupDecisionHeadroom<'_> {
    type Target = Budget;
    fn deref(&self) -> &Budget {
        self.budget
    }
}

#[cfg(cyxia_business_package)]
impl core::ops::DerefMut for StartupDecisionHeadroom<'_> {
    fn deref_mut(&mut self) -> &mut Budget {
        self.budget
    }
}

#[cfg(cyxia_business_package)]
impl Drop for StartupDecisionHeadroom<'_> {
    fn drop(&mut self) {
        self.budget
            .ledger
            .set_startup_decision_headroom(self.previous);
    }
}

#[cfg(cyxia_business_package)]
fn await_deterministic_control(
    policy: &ConfirmedBootPolicy<'_>,
    manifest: &ValidatedLifecycleManifest<'_>,
    tasks: &mut [Task; ROLE_COUNT],
    budget: &mut Budget,
    execution: &Execution,
    services: &mut Services,
) -> Result<(u64, u64), Fault> {
    // Only the staged cold-start control await gets the approved Decision
    // headroom. The guard restores the prior limit on every return path.
    let mut budget = StartupDecisionHeadroom::enter(
        budget,
        signed_business::is_staged_epoch(policy.boot_epoch()),
    );
    let deadline = now_ns()
        .checked_add(CONTROL_STARTUP_NS)
        .ok_or(Error::Clock)?;
    'startup: loop {
        let now = now_ns();
        if now >= deadline {
            return Err(Error::NotReady.into());
        }
        if let Some(ready) = signed_control::startup_ready(policy.boot_epoch(), now)? {
            return Ok(ready);
        }
        if recovery::has_pending_persistence() {
            persist_recovery(&mut budget, 0, true)?;
        }
        let role = if signed_control::startup_actor_ready(Role::Publisher) {
            Role::DeterministicController
        } else {
            Role::Publisher
        };
        let window = now_ns() / WINDOW_NS;
        let index_of = |role| ROLES.iter().position(|&member| member == role).unwrap();
        if recovery::audit_degraded() {
            let index = index_of(Role::Supervisor);
            turn(
                policy,
                manifest,
                (index, 1, window),
                &mut tasks[index],
                &mut budget,
                execution,
                services,
            )?;
        }
        // The two protected roles use separate Decision windows during
        // startup. Multiple short turns still debit the same domain cap.
        let index = index_of(role);
        let member = manifest.manifest().members[index];
        for _ in 0..4 {
            let now = now_ns();
            if now >= deadline || now / WINDOW_NS != window {
                break;
            }
            let credit = budget.ledger.decision_credit(1, now)?;
            if credit
                < minimum_decision_grant(
                    policy.boot_epoch(),
                    role,
                    &tasks[index],
                    budget.ledger.decision_limit_ns(),
                )
                || now < tasks[index].wake_ns
            {
                break;
            }
            if let Some(stopped) = tasks[index].decision_svc
                && stopped.snapshot_read
                && stopped.actor == member.actor
                && policy.service_generation(role) == Ok(member.actor.generation)
                && signed_control::snapshot_due(now)
            {
                // Start the freshness interval only once the bound
                // controller actually needs a row. The midpoint leaves
                // the following window's credit available before expiry.
                let midpoint = next_boundary(now)? - WINDOW_NS / 2;
                if now < midpoint {
                    budget.idle_until(midpoint.min(deadline))?;
                    // WFI can return before the timer after another IRQ.
                    continue 'startup;
                }
                if next_boundary(now)? - now < CONTROL_SNAPSHOT_PHASES * CONTROL_TURN_NS + credit {
                    break;
                }
                refresh_control_snapshot_if_due(&mut budget, window)?;
                let now = now_ns();
                if now >= deadline || now / WINDOW_NS != window || signed_control::snapshot_due(now)
                {
                    break;
                }
            }
            turn(
                policy,
                manifest,
                (index, 1, window),
                &mut tasks[index],
                &mut budget,
                execution,
                services,
            )?;
            let now = now_ns();
            if now < deadline
                && let Some(ready) = signed_control::startup_ready(policy.boot_epoch(), now)?
            {
                return Ok(ready);
            }
            if role == Role::Publisher && signed_control::startup_actor_ready(role) {
                break;
            }
        }
        let now = now_ns();
        if now / WINDOW_NS == window && now < deadline {
            budget.idle_until(next_boundary(now)?.min(deadline))?;
        }
    }
}

/// Extra FILE work may carry an already admitted operation into a later
/// Recovery window. Keep that paid window separate from role dispatch:
/// roles still receive their first turns there before another full Recovery
/// election is allowed to wait for fresh credit.
#[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
struct RecoverySchedule {
    next_election: u64,
    extra_after: u64,
    next_poll_ns: u64,
}

#[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
impl RecoverySchedule {
    fn new(window: u64) -> Self {
        Self {
            next_election: window,
            extra_after: window,
            next_poll_ns: 0,
        }
    }

    fn election_due(&self, window: u64) -> bool {
        window >= self.next_election
    }

    fn roles_completed(&mut self, window: u64) {
        self.next_election = self.next_election.max(window + 1);
    }

    fn extra_eligible(
        &self,
        now: u64,
        next_role_window: u64,
        remaining: u64,
        competing: bool,
    ) -> bool {
        let window = now / WINDOW_NS;
        !competing
            && window + 1 == next_role_window
            && window >= self.extra_after
            && remaining >= MIN_FILE_RECOVERY_NS
            && WINDOW_NS - now % WINDOW_NS >= MAX_WALL_NS
    }

    fn poll_again(&mut self, now: u64) -> Result<(), Error> {
        self.next_poll_ns = now.checked_add(FILE_RECOVERY_RETRY_NS).ok_or(Error::Clock)?;
        Ok(())
    }

    fn attempt_extra(&mut self, window: u64) {
        // A refused first admission also spends this window's one attempt.
        self.extra_after = window + 1;
    }

    fn extra_completed(&mut self, settled_window: u64, spent: u64) {
        if spent != 0 {
            self.next_election = self.next_election.max(settled_window + 1);
            self.extra_after = self.extra_after.max(settled_window + 1);
        }
    }
}

#[cfg(cyxia_business_package)]
fn console_turn_quota(
    ledger: &Cpu0BudgetLedger,
    now: u64,
    gap_high_water_ns: u64,
) -> Option<u64> {
    // `reserve_kernel_with_wall` enters the window containing `now`; only a
    // ledger already in that window carries a debit into it. A sample that
    // ended exactly on the boundary still belongs to the previous window.
    // Never let a console turn claim the headroom the continuous gaps below
    // the ledger limit still need. The fixed reserve covers a first burst;
    // after any completed window observed more continuous gap demand, that
    // measured high-water becomes the headroom instead. A turn too small to
    // make progress is deferred to the next aligned window.
    let spent = if ledger.aligned_window() == Some(now / WINDOW_NS) {
        ledger.kernel_coordination_spent()
    } else {
        0
    };
    let available = KERNEL_COORDINATION_LIMIT_NS.saturating_sub(spent);
    let headroom = CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns);
    let quota = CONSOLE_TURN_NS.min(available.saturating_sub(headroom));
    (quota >= MIN_CONSOLE_TURN_NS).then_some(quota)
}

fn run_tasks(
    info: &BootInfo,
    boot: &mut media_staging::SignedResidentBoot,
    manifest: &mut NativeRoleManifest,
    budget: &mut Budget,
    pending: &mut OutputQueue<128>,
    execution: &Execution,
    services: &mut Services,
    tasks: &mut [Task; ROLE_COUNT],
) -> Result<core::convert::Infallible, Fault> {
    let boot_epoch = boot.policy().map_err(|_| Error::Denied)?.boot_epoch();
    #[cfg(cyxia_business_package)]
    V0301_SIGNED_ORDINARY_START_NS.store(now_ns(), Ordering::Release);
    let mut uart = resident::attach_console(info);
    let mut next_window = now_ns() / WINDOW_NS;
    let mut activity = activity::Feedback::default();
    let mut proof_window = next_window + EVIDENCE_WINDOWS;
    let mut console_window = next_window;
    let mut console_retry_after = 0;
    #[cfg(cyxia_business_realtime)]
    let mut drain_fairness = DrainFairness::new();
    #[cfg(cyxia_business_package)]
    let mut control_poll_ns = 0;
    #[cfg(cyxia_business_package)]
    let mut publisher_led = false;
    #[cfg(cyxia_startup_catalog)]
    let mut recovery_cursor = 0;
    #[cfg(cyxia_startup_catalog)]
    let mut recovery_order = RecoveryOrder::default();
    #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
    let mut recovery_schedule = RecoverySchedule::new(next_window);
    #[cfg(cyxia_startup_catalog)]
    let standalone_load =
        LOAD_EVIDENCE && services.snapshots.is_none() && !cfg!(cyxia_file_read_client);
    let mut command = 0;
    let mut next_evidence = EvidenceFrame::Roles;
    // Capture the authenticated boot roster before any live role can retire.
    // A prepared D01 decision keeps its original expiry while the console
    // drains these nine frames. Its owners can already use ordinary credit.
    let boot_actors = manifest.members.map(|member| member.actor);
    #[cfg(cyxia_business_package)]
    let control_open = signed_control::native_active();
    #[cfg(not(cyxia_business_package))]
    let control_open = false;
    let mut ready_record = Some(0);
    // A pending CPU0 turn retains its dispatch gate permit
    // here until the existing resident settlement path has applied and
    // completed its mailbox and `cpu0_take` has finished the receipt.
    #[cfg(cyxia_business_package)]
    let mut cpu0_pending: Option<signed_business::Cpu0PendingTurn> = None;
    #[cfg(cyxia_business_package)]
    let mut local_attempts = 0;
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    let mut role_batch = role_handoff::Batch::default();
    loop {
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        role_handoff::collect(tasks, manifest, budget, services, boot_epoch)?;
        let now = now_ns();
        let window = now / WINDOW_NS;
        // Arm the settlement wake handshake before any work in this
        // iteration that could unmask IRQs. The snapshot precedes every
        // later empty check, so a notification consumed during a role,
        // console or FILE turn is still detected before the resident sleeps.
        #[cfg(cyxia_business_package)]
        signed_business::settlement_wait_arm();
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        if role_batch.pending() && cpu0_pending.is_none() && signed_business::cpu0_entry_quiescent()
            && !signed_business::cpu0_settlement_busy()
            && let Some(mut index) = role_batch.take(boot_epoch, now_ns())
        {
            // An occupied batch can wake for unrelated completions. Pay
            // for the full roster walk only when a role can actually run.
            let policy = boot.policy().map_err(|_| Error::Denied)?;
            let live = manifest.validated_boot_lifecycle(!COLD_OFF)?;
            loop {
                turn(&policy, &live, (index, 1, window), &mut tasks[index], budget, execution, services)?;
                let Some(next) = role_batch.take(boot_epoch, now_ns()) else { break };
                index = next;
            }
        }
        let roster_reported = ready_record.is_none();
        let dispatch_ready = roster_reported || control_open || !crate::CONTROL_PLANE_ENABLED;
        if dispatch_ready && window >= next_window {
            #[cfg(feature = "v0303-group-parallel-trial")]
            let arena_pending = signed_business::arena_recovery_pending();
            #[cfg(not(feature = "v0303-group-parallel-trial"))]
            let arena_pending = false;
            #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
            let recovery_ready = recovery_schedule.election_due(window);
            #[cfg(all(
                cyxia_startup_catalog,
                not(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))
            ))]
            let recovery_ready = true;
            #[cfg(cyxia_startup_catalog)]
            if recovery_ready
                && (!standalone_load || arena_pending)
                && next_boundary(now)? - now >= MAX_WALL_NS
            {
                let role_pending = arena_pending || tasks.iter().any(|task| task.recovery.pending());
                let audit_pending = recovery::has_pending_persistence();
                let snapshot_pending = services
                    .snapshots
                    .as_mut()
                    .is_some_and(|s| s.pending(boot, now));
                #[cfg(cyxia_file_read_client)]
                let file_pending = signed_business::file_runtime_pending();
                #[cfg(not(cyxia_file_read_client))]
                let file_pending = false;
                match recovery_order.select(
                    audit_pending,
                    role_pending,
                    file_pending,
                    snapshot_pending,
                ) {
                    Some(RecoveryWork::File) => {
                        #[cfg(cyxia_file_read_client)]
                        {
                            let mut work = RecoveryBatches::new(budget);
                            signed_business::file_runtime_turn(boot, &mut || work.checkpoint_io());
                            let (batches, used) = work.finish()?;
                            if batches != 0 {
                                report_recovery(
                                    "V020_G1_FILE_RUNTIME_BUDGET",
                                    batches,
                                    used,
                                    RECOVERY_NS,
                                );
                            }
                        }
                    }
                    Some(RecoveryWork::Snapshot) => {
                        let mut work = RecoveryBatches::new(budget);
                        let snapshots = services.snapshots.as_mut().unwrap();
                        if !snapshots.control_pending() {
                            work.operation_margin_ns = MEDIA_OPERATION_MARGIN_NS;
                        }
                        let result = snapshots
                            .advance(boot, manifest, tasks, now, &mut || work.checkpoint());
                        let (batches, used) = work.finish()?;
                        if batches != 0 {
                            report_recovery(
                                "V020_G1_SNAPSHOT_RUNTIME_BUDGET",
                                batches,
                                used,
                                RECOVERY_NS,
                            );
                        }
                        if let Err(error) = result {
                            report_recovery(
                                "V020_G1_SNAPSHOT_RUNTIME_REFUSED",
                                boot_epoch,
                                error as u64,
                                0,
                            );
                        }
                    }
                    Some(RecoveryWork::Audit) => persist_recovery(budget, 0, true)?,
                    Some(RecoveryWork::Role) => recover_one_role(
                        boot,
                        manifest,
                        tasks,
                        budget,
                        services,
                        &mut recovery_cursor,
                    )?,
                    None => {}
                }
            }
            // Resume interrupted settlement before exposing any plan query
            // in the new window. The receipt carries the scheduler's time.
            #[cfg(cyxia_business_package)]
            if control_open && signed_control::native_pending() {
                advance_control(budget, &mut control_poll_ns)?;
            }
            #[cfg(cyxia_business_package)]
            if control_open || crate::CONTROL_PLANE_ENABLED {
                refresh_control_snapshot_if_due(budget, now_ns() / WINDOW_NS)?;
            }
            let policy = boot.policy().map_err(|_| Error::Denied)?;
            let live = manifest.validated_boot_lifecycle(!COLD_OFF)?;
            // A paid storage operation can cross a window before dispatch.
            // Schedule the roles for the actual window of their grants.
            let frequency_hz = timer::frequency();
            let cursor = budget.sample_gap()?;
            let role_now = now_ns();
            let role_window = role_now / WINDOW_NS;
            let counters = if cursor.wall / WINDOW_NS == role_window
                && frequency_hz == timer::frequency()
            {
                budget.cpu_counters(boot_epoch, frequency_hz)
            } else {
                None
            };
            let foreground = pending.pending() != 0 || command != 0;
            #[cfg(cyxia_business_package)]
            let foreground = foreground
                || signed_business::settlement_pending()
                || signed_business::local_demand(role_now)
                || (control_open && signed_control::native_pending());
            let recovering = arena_pending || budget.ledger.spent(Class::Recovery) != 0;
            #[cfg(cyxia_file_read_client)]
            let recovering = recovering || signed_business::file_runtime_pending();
            #[cfg(cyxia_startup_catalog)]
            let recovering = recovering || recovery::has_pending_persistence()
                || tasks.iter().any(|task| task.recovery.pending());
            let limited = activity.update(role_window, role_now, counters, foreground, recovering);
            if let Some(continuous) = budget.continuous.as_mut() {
                continuous.limit_optional_reentry = limited;
            }
            next_window = role_window + 1;
            #[cfg(cyxia_business_package)]
            {
                local_attempts = 0;
            }
            #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
            recovery_schedule.roles_completed(role_window);
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            role_batch.begin(role_window, role_now);
            let mut continuations = [false; ROLE_COUNT];
            #[cfg(cyxia_business_package)]
            let order = {
                // Alternate first access, including the turn that takes
                // Clock and traps into DecisionRead.
                publisher_led = (control_open || FIXED_HANDOFF_ROSTER) && !publisher_led;
                ordinary_role_order(publisher_led)
            };
            #[cfg(not(cyxia_business_package))]
            let order = 0..ROLE_COUNT;
            for index in order {
                #[cfg(cyxia_business_package)]
                if control_open && publisher_led
                    && ROLES[index] == Role::DeterministicController
                    && publisher_rpc_continues(tasks, &continuations)
                {
                    // Defer only the competing Decision peer. Reconsider it
                    // as soon as the stopped RPC completes or cannot run.
                    continuations[index] = true;
                    continue;
                }
                #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
                if !control_open && !COLD_OFF {
                    // Reuse paid mailboxes during this pass. A collection
                    // never waits for an outstanding worker.
                    if role_batch.reclaim_due() {
                        role_handoff::collect(tasks, manifest, budget, services, boot_epoch)?;
                    }
                    if role_batch.defer(index, boot_epoch, &tasks[index]) {
                        continue;
                    }
                }
                let task = &mut tasks[index];
                #[cfg(cyxia_business_package)]
                if crate::CONTROL_PLANE_ENABLED
                    && live.manifest().members[index].role == Role::Security
                    && now_ns() / WINDOW_NS == role_window
                {
                    // A busy business scheduler can defer the opening sample.
                    // Retry between role turns using Coordination credit.
                    refresh_control_snapshot_if_due(budget, role_window)?;
                }
                continuations[index] = turn(
                    &policy,
                    &live,
                    (index, 1, role_window),
                    task,
                    budget,
                    execution,
                    services,
                )?;
                #[cfg(cyxia_business_package)]
                if control_open
                    && live.manifest().members[index].role == Role::Publisher
                    && signed_control::native_pending()
                    && now_ns() >= control_poll_ns
                {
                    advance_control(budget, &mut control_poll_ns)?;
                }
            }
            // Return to the scheduler between the trap, checked copy, native
            // operation and EL0 reply. Unrelated roles receive their first
            // turn before continuations compete for the same domain credit.
            // A checked DecisionRead followed by Publish needs more than
            // four legs. Keep serving a paid, progressing continuation
            // while its real role/domain/window reservation admits it.
            while continuations.contains(&true) && now_ns() / WINDOW_NS == role_window {
                #[cfg(cyxia_business_package)]
                let order = ordinary_role_order(
                    control_open && publisher_rpc_continues(tasks, &continuations),
                );
                #[cfg(not(cyxia_business_package))]
                let order = 0..ROLE_COUNT;
                for index in order {
                    if continuations[index] {
                        #[cfg(cyxia_business_package)]
                        if control_open
                            && ROLES[index] == Role::DeterministicController
                            && publisher_rpc_continues(tasks, &continuations)
                        {
                            continue;
                        }
                        continuations[index] = turn(
                            &policy,
                            &live,
                            (index, 1, role_window),
                            &mut tasks[index],
                            budget,
                            execution,
                            services,
                        )?;
                    }
                }
                #[cfg(cyxia_business_package)]
                if control_open && signed_control::native_pending() && now_ns() >= control_poll_ns {
                    advance_control(budget, &mut control_poll_ns)?;
                }
            }
            if LOAD_EVIDENCE {
                // Give each role its first turn before dispatching the rest
                // of the prepared evaluation and security review quanta.
                for (index, task) in tasks.iter_mut().enumerate() {
                    let rounds = match live.manifest().members[index].role {
                        Role::Operations => 15,
                        Role::Security => 4,
                        _ => 1,
                    };
                    #[cfg(cyxia_business_package)]
                    if rounds > 1 && now_ns() / WINDOW_NS == role_window {
                        refresh_control_snapshot_if_due(budget, role_window)?;
                    }
                    for round in 2..=rounds {
                        if now_ns() / WINDOW_NS != role_window {
                            break;
                        }
                        turn(
                            &policy,
                            &live,
                            (index, round, role_window),
                            task,
                            budget,
                            execution,
                            services,
                        )?;
                    }
                }
            }
            // Stopped business writers and durable ACKs do not depend on
            // an EL0 role being runnable in this window.
            #[cfg(cyxia_startup_catalog)]
            if standalone_load {
                persist_recovery(budget, 0, false)?;
            }
        }
        let mut wake = next_boundary(now)?;
        if (window >= console_window
            || ready_record.is_some()
            || pending.pending() != 0
            || console_reports_pending()
            || !matches!(next_evidence, EvidenceFrame::Roles))
            && now_ns() >= console_retry_after
        {
            let start = budget.sample_gap()?;
            // The sample's debit is already in the ledger; a sample ending on
            // the boundary is still charged to its old window, while the
            // reservation below enters the new one.
            #[cfg(cyxia_business_package)]
            let console_quota = {
                let gap_high_water = budget.gap_high_water_ns;
                // Keep the lifetime peak for diagnosis. For the fixed
                // handoff roster use recent completed samples for pacing.
                // The fixed 1.5 ms floor and actual ledger are unchanged.
                #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
                let gap_high_water = if FIXED_HANDOFF_ROSTER {
                    budget.recent_gaps.peak()
                } else {
                    gap_high_water
                };
                console_turn_quota(&budget.ledger, start.wall, gap_high_water).unwrap_or(0)
            };
            #[cfg(not(cyxia_business_package))]
            let console_quota = CONSOLE_TURN_NS;
            match budget.ledger.reserve_kernel_with_wall(
                0,
                Class::Coordination,
                console_quota,
                MAX_WALL_NS,
                start.wall,
            ) {
                Ok(grant) => {
                    console_window = window + 1;
                    let mut console_turn = console_turn::ConsoleTurn::begin(
                        start, grant, pending.pending(), command, ready_record,
                    );
                    // A startup ready record uses separate paid encode and drain
                    // turns. A retained suffix is already encoded: never repeat it.
                    // Ordinary activity and command polling keep their original turn.
                    let drain_ready = ready_record.is_some() && pending.pending() != 0;
                    let encode =
                        !drain_ready && console_turn.permitted(resident::ConsoleStep::Encode);
                    let result = if !encode {
                        Ok(())
                    } else if let Some(index) = ready_record {
                        queue_ready(boot_epoch, &boot_actors, index, pending)
                    } else {
                        #[cfg(cyxia_business_realtime)]
                        let result = queue_activity(
                            tasks,
                            window,
                            &mut proof_window,
                            &mut next_evidence,
                            &mut drain_fairness,
                            budget,
                            pending,
                        );
                        #[cfg(not(cyxia_business_realtime))]
                        let result = queue_activity(
                            tasks,
                            window,
                            &mut proof_window,
                            &mut next_evidence,
                            budget,
                            pending,
                        );
                        result
                    };
                    // This is the phase boundary observation, including a denied
                    // encode or a drain-only turn; it does not prove an encode ran.
                    console_turn.encoded(pending.pending());
                    if result.is_ok() {
                        if drain_ready {
                            resident::drain_console_before(&mut uart, pending, &mut |step| {
                                console_turn.permitted(step)
                            });
                        } else if encode && ready_record.is_none() {
                            resident::poll_console_before(
                                &mut uart,
                                pending,
                                &mut command,
                                IRQS[0].load(Ordering::Acquire),
                                &mut |step| console_turn.permitted(step),
                            );
                        }
                    }
                    console_turn.io_finished(pending.pending(), command);
                    budget.settle_observing(grant, start, 0, |end, receipt| {
                        console_turn.settled(end, receipt);
                    })?;
                    result?;
                    if drain_ready && pending.pending() == 0 {
                        // Only an admitted drain with a successful settlement and
                        // no remaining bytes can advance the startup record.
                        ready_record = ready_record
                            .and_then(|index| (index < ROLE_COUNT).then_some(index + 1));
                    }
                    if !roster_reported && ready_record.is_none() {
                        proof_window = window + EVIDENCE_WINDOWS;
                        continue;
                    }
                    if ready_record.is_some()
                        || pending.pending() != 0
                        || console_reports_pending()
                        || !matches!(next_evidence, EvidenceFrame::Roles)
                    {
                        wake =
                            wake.min(now_ns().checked_add(CONSOLE_RETRY_NS).ok_or(Error::Clock)?);
                    }
                }
                Err(Error::Exhausted) => {
                    // This fixed full grant cannot regain credit or wall
                    // headroom in the same window. Use the actual sample:
                    // preceding paid work may have crossed the loop's window.
                    // Retain pending output while other owners keep running.
                    console_retry_after = next_boundary(start.wall)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(cyxia_business_package)]
        if control_open && dispatch_ready && signed_control::native_pending() {
            if now_ns() >= control_poll_ns {
                advance_control(budget, &mut control_poll_ns)?;
            }
            if signed_control::native_pending() {
                wake = wake.min(control_poll_ns);
            }
        }
        #[cfg(cyxia_business_package)]
        {
            #[cfg(all(cyxia_business_package, cyxia_startup_catalog))]
            pace_dynamic_dispatch(&budget.ledger, now)?;
            // The ordinary recovery election, roles and console above get
            // their first opportunity. Completion uses only actual remaining
            // Recovery credit, never another owner's reservation.
            settle_pending_business(budget)?;
            if signed_business::settlement_poll_needed() {
                // Every producer, RT or GENERAL, notifies CPU0 after each
                // publication once the wake route is established, and the
                // masked-WFI handshake in wait_until covers a notification
                // racing the final empty check. An empty mailbox with an
                // established route therefore needs no timer probe at all
                // (settlement_poll_needed is false). A pending record still
                // gets a bounded retry even if its interrupt coalesced, but
                // that retry shares the measured backoff below: once the
                // window's coordination balance falls, a full-rate timer
                // probe can itself consume the gap envelope before CPU0 can
                // settle the mailbox. A deferred pending record keeps its
                // mailbox custody and is handled with fresh credit in the
                // next aligned window; the SGI handshake still catches a
                // racing publication while this loop sleeps.
                let remaining = KERNEL_COORDINATION_LIMIT_NS
                    .saturating_sub(budget.ledger.kernel_coordination_spent());
                // The full Recovery grant cannot be issued again this window
                // if even one nanosecond is missing. Keep the boundary wake,
                // any earlier independent deadline and all mailbox custody.
                // Never use a previous window's debit to skip the next poll.
                let unfunded = budget.ledger.aligned_window() == Some(window)
                    && RECOVERY_NS.saturating_sub(budget.ledger.spent(Class::Recovery))
                        < SETTLEMENT_CPU_NS;
                let delay = if unfunded {
                    None
                } else if remaining > KERNEL_COORDINATION_LIMIT_NS / 2
                    || budget.ledger.aligned_window() != Some(window)
                {
                    Some(SETTLEMENT_WALL_NS)
                } else if remaining > KERNEL_COORDINATION_LIMIT_NS / 4 {
                    Some(4 * SETTLEMENT_WALL_NS)
                } else if remaining > KERNEL_COORDINATION_LIMIT_NS / 8 {
                    Some(8 * SETTLEMENT_WALL_NS)
                } else {
                    // SEV cannot interrupt WFI. A publication racing the
                    // check still has the original window-end timer or
                    // an earlier independent wake; never extend either.
                    None
                };
                if let Some(delay) = delay {
                    wake = wake.min(now_ns().checked_add(delay).ok_or(Error::Clock)?);
                }
            }
        }
        #[cfg(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))]
        // Extra FILE polling has no role in publishing the boot roster.
        // Leave the original Coordination credit to that bounded startup
        // output before adding runtime retry wakes. Primary FILE service and
        // role/control dispatch above keep their original eligibility.
        if dispatch_ready && ready_record.is_none() && signed_business::file_runtime_pending() {
            let extra_now = now_ns();
            let extra_window = extra_now / WINDOW_NS;
            let remaining = if budget.ledger.aligned_window() == Some(extra_window) {
                RECOVERY_NS.saturating_sub(budget.ledger.spent(Class::Recovery))
            } else {
                0
            };
            #[cfg(feature = "v0303-group-parallel-trial")]
            let arena_pending = signed_business::arena_recovery_pending();
            #[cfg(not(feature = "v0303-group-parallel-trial"))]
            let arena_pending = false;
            let competing = arena_pending
                || tasks.iter().any(|task| task.recovery.pending())
                || recovery::has_pending_persistence()
                || services
                    .snapshots
                    .as_mut()
                    .is_some_and(|s| s.pending(boot, extra_now));
            // Primary Recovery selection and the roles, control and console
            // have already had their opportunities. Do not advance the
            // normal owner rotation for this uncontested use of real slack.
            if recovery_schedule.extra_eligible(extra_now, next_window, remaining, competing) {
                if extra_now >= recovery_schedule.next_poll_ns {
                    recovery_schedule.poll_again(extra_now)?;
                    if signed_business::file_runtime_pending() {
                        recovery_schedule.attempt_extra(extra_window);
                        if let Some(mut work) = RecoveryBatches::try_runtime(budget, extra_window)? {
                            signed_business::file_runtime_turn(boot, &mut || work.checkpoint_io());
                            let (batches, used) = work.finish()?;
                            // Use the ledger's last real settlement, not a
                            // later clock read that might already be in an
                            // unspent window. The role gate stays unchanged.
                            recovery_schedule.extra_completed(
                                budget.ledger.aligned_window().ok_or(Error::Clock)?,
                                budget.ledger.spent(Class::Recovery),
                            );
                            if batches != 0 {
                                report_recovery(
                                    "V020_G1_FILE_RUNTIME_BUDGET",
                                    batches,
                                    used,
                                    RECOVERY_NS,
                                );
                            }
                        }
                    }
                }
                if extra_window >= recovery_schedule.extra_after {
                    // Revisit a newly queued cold read after CPU3 consumes
                    // the prior result. Every wake and foreground gap keeps
                    // the original Coordination accounting and 2 ms limit.
                    wake = wake.min(recovery_schedule.next_poll_ns);
                }
            }
        }
        // Local signed business turn. Roles, console, control,
        // recovery and the settlement mailbox above have each had their turn;
        // the next statement would sleep. The turn itself revalidates the
        // local admission and rechecks the quiescent boundary
        // after acquiring the dispatch gate.
        #[cfg(cyxia_business_package)]
        {
            // A retained Pending request owns the CPU0 mailbox and its gate
            // permit. The paid settlement path above applies/completes it; take
            // the finished receipt exactly once and only then release the permit.
            if let Some(turn) = cpu0_pending.as_mut()
                && signed_business::cpu0_take(turn, boot_epoch).is_some()
            {
                cpu0_pending = None;
            }
            // Cold OFF has already published the same verified roster to
            // the other fixed roots. Its serial ready frames may take nine
            // windows. While they drain, only the bounded post-role probe
            // below may run. Keep the original RT, mobile and ON boundary.
            if cpu0_pending.is_none() && (roster_reported || cfg!(all(
                cyxia_control_plane_disabled,
                not(any(cyxia_business_realtime, cyxia_mobile_roots))
            ))) {
                // A queued frame retains its place across a local turn.
                let console_quiescent = pending.pending() == 0
                    && ready_record.is_none()
                    && !console_reports_pending()
                    && matches!(next_evidence, EvidenceFrame::Roles);
                #[cfg(cyxia_startup_catalog)]
                let role_recovery_pending = tasks.iter().any(|task| task.recovery.pending())
                    || recovery::has_pending_persistence()
                    || services
                        .snapshots
                        .as_mut()
                        .is_some_and(|snapshots| snapshots.pending(boot, now_ns()));
                #[cfg(not(cyxia_startup_catalog))]
                let role_recovery_pending = false;
                #[cfg(cyxia_file_read_client)]
                let file_pending = signed_business::file_runtime_pending();
                #[cfg(not(cyxia_file_read_client))]
                let file_pending = false;
                #[cfg(feature = "v0303-group-parallel-trial")]
                let arena_pending = signed_business::arena_recovery_pending();
                #[cfg(not(feature = "v0303-group-parallel-trial"))]
                let arena_pending = false;
                let control_pending = control_open && signed_control::native_pending();
                let protected_pending = role_recovery_pending
                    || file_pending
                    || arena_pending
                    || control_pending;
                let local_now = now_ns();
                let timed_demand = signed_business::local_demand(local_now)
                    && (cfg!(cyxia_business_realtime) || pending.pending() == 0);
                let probe = !protected_pending
                    && fixed_general_opportunity(&budget.ledger, local_now, next_window, local_attempts)
                    && !signed_business::cpu0_general_retired()
                    && signed_business::cpu0_sleep_deadline(boot_epoch)
                        .is_none_or(|deadline| deadline <= local_now);
                if probe {
                    local_attempts += 1;
                }
                if (roster_reported || probe)
                    && local_turn_ready(protected_pending, console_quiescent, timed_demand || probe)
                    && cpu0_general_quiescent()
                {
                    budget.sample_gap()?;
                    let scheduler_ns = match signed_business::cpu0_general_turn(boot_epoch, *execution)? {
                        signed_business::Cpu0Turn::Idle => 0,
                        signed_business::Cpu0Turn::Settled(cost) => cost,
                        signed_business::Cpu0Turn::Pending(turn, cost) => {
                            cpu0_pending = Some(turn);
                            cost
                        }
                    };
                    budget.finish_cpu0_turn(scheduler_ns)?;
                }
                // A failed gate claim also needs a bounded retry. Never
                // poll a sleeping or retired root, nor duplicate settlement
                // polling. Retain all earlier independent wake deadlines.
                if probe && cpu0_pending.is_none() && !signed_business::cpu0_general_retired() {
                    let after = now_ns();
                    if fixed_general_opportunity(&budget.ledger, after, next_window, local_attempts)
                        && signed_business::cpu0_sleep_deadline(boot_epoch)
                            .is_none_or(|deadline| deadline <= after)
                    {
                        wake = wake.min(after.saturating_add(SETTLEMENT_WALL_NS));
                    }
                }
            }
            // A blocking Sleep on the local root must not be rounded
            // up to the next role/console boundary; let this iteration's wait
            // (masked IRQ handshake included) wake for the exact deadline.
            if !signed_business::cpu0_general_retired()
                && let Some(deadline) = signed_business::cpu0_sleep_deadline(boot_epoch)
                && deadline > now_ns()
            {
                wake = wake.min(deadline);
            } else {
                #[cfg(cyxia_business_realtime)]
                if roster_reported && !signed_business::cpu0_general_retired() {
                    wake = signed_business::local_realtime_wake(now_ns(), wake);
                }
            }
        }
        // Share the resident's physical timer. Latch due receives without
        // granting an extra role turn or repeating an expired timer wake.
        #[cfg(cyxia_startup_catalog)]
        if let Some(deadline) = services
            .objects
            .as_mut()
            .and_then(|objects| objects.receive_deadline(now_ns))
        {
            wake = wake.min(deadline);
        }
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        if role_batch.pending() || tasks.iter().any(|task| task.remote.in_flight()) {
            let poll_now = now_ns();
            let spent = budget.ledger.kernel_coordination_spent();
            if FIXED_HANDOFF_ROSTER && spent >= KERNEL_COORDINATION_LIMIT_NS * 3 / 8 {
                // Under pressure, skip speculative collection wakes. Still
                // honour the first pending fallback or withdrawal boundary.
                wake = wake.min(role_batch.next_check(tasks, poll_now));
            } else {
                let delay = if spent >= KERNEL_COORDINATION_LIMIT_NS / 2 { 4_000_000 } else { 2_000_000 };
                wake = wake.min(poll_now.saturating_add(delay));
            }
        }
        // Role dispatch and new console polls are once per aligned window.
        // Pending frames and accepted actions have bounded retry intervals.
        budget.idle_until(wake)?;
    }
}

fn queue_ready(
    epoch: u64,
    boot_actors: &[Identity; ROLE_COUNT],
    index: usize,
    pending: &mut OutputQueue<128>,
) -> Result<(), Error> {
    if pending.pending() != 0 {
        return Ok(());
    }
    let (label, [a, b, c]) = if index == 0 {
        ("V020_SIGNED_RESIDENT_BOOT", [epoch, ROLE_COUNT as u64, 0])
    } else {
        let actor = boot_actors[index - 1];
        (
            "V020_SIGNED_RESIDENT_ROLE",
            [(index - 1) as u64, actor.id, actor.generation],
        )
    };
    let mut text = [0; 96];
    let payload = report_payload(&mut text, label, a, b, c);
    enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)
}

/// Bounded runtime fairness between periodic evidence and the recovery/RT
/// trace drain arms. Each queued progress, CPU or business evidence frame
/// replenishes one drain slot, up to `DRAIN_CREDIT_MAX`. On a fast console
/// cadence the natural Roles drain below `proof_window` clears the slot
/// (whether or not it queued a frame), so the evidence schedule is unchanged.
/// On a slow cadence (window leaps of `EVIDENCE_WINDOWS` or more, where the
/// refreshed `proof_window` expires before every Roles turn) there is no
/// natural drain: the earned slots let up to three due Roles turns each
/// queue one recovery/trace frame before the following due Roles turn has no
/// credit and queues progress again. Queued drain work therefore cannot
/// starve progress/CPU/business and vice versa, without adding work to a
/// grant: each console turn still queues at most one frame.
#[cfg(cyxia_business_realtime)]
struct DrainFairness {
    credit: u8,
    prefer_trace: bool,
}

#[cfg(cyxia_business_realtime)]
impl DrainFairness {
    const fn new() -> Self {
        Self {
            credit: 0,
            prefer_trace: false,
        }
    }

    /// Replenish one bounded drain slot after an evidence frame.
    fn grant(&mut self) {
        self.credit = self.credit.saturating_add(1).min(DRAIN_CREDIT_MAX);
    }

    /// Spend one fair-drain slot from a due Roles turn.
    fn consume(&mut self) {
        self.credit = self.credit.saturating_sub(1);
    }

    /// A natural Roles drain below `proof_window` already ran on time; clear
    /// any accumulated credit so a fast cadence keeps its prior schedule.
    fn clear(&mut self) {
        self.credit = 0;
    }

    /// Recovery reports keep the first drain slot (`CONTROL_FENCED` /
    /// `ROLE_STOP` stay visible first); while both recovery reports and
    /// realtime trace remain pending they alternate, so a continuous
    /// recovery transaction cannot hide `RT_ADMIT..RT_COMPLETE` and vice
    /// versa. Returns whether this drain turn should queue trace.
    fn prefer_trace_next(&mut self, recovery_pending: bool, trace_pending: bool) -> bool {
        let trace = if recovery_pending && trace_pending {
            self.prefer_trace
        } else {
            trace_pending
        };
        if recovery_pending && trace_pending {
            self.prefer_trace = !trace;
        } else if trace {
            self.prefer_trace = false;
        } else if recovery_pending {
            self.prefer_trace = true;
        }
        trace
    }
}

/// Queue at most one recovery report or realtime trace record for a drain
/// turn on the existing CPU-accounted console path. This helper never loops:
/// the caller passes one console turn and receives at most one queued frame.
#[cfg(cyxia_business_realtime)]
fn queue_drain_frame(
    fairness: &mut DrainFairness,
    pending: &mut OutputQueue<128>,
) -> Result<bool, Error> {
    #[cfg(cyxia_startup_catalog)]
    let recovery_pending =
        with_recovery_reports(|reports| reports.len != 0 || reports.dropped != 0);
    #[cfg(not(cyxia_startup_catalog))]
    let recovery_pending = false;
    #[cfg(cyxia_business_realtime)]
    let trace_pending = signed_business::realtime_trace_pending();
    #[cfg(not(cyxia_business_realtime))]
    let trace_pending = false;
    if !recovery_pending && !trace_pending {
        return Ok(false);
    }
    if fairness.prefer_trace_next(recovery_pending, trace_pending) {
        #[cfg(cyxia_business_realtime)]
        signed_business::queue_realtime_trace(pending)?;
    } else if recovery_pending {
        #[cfg(cyxia_startup_catalog)]
        queue_recovery_report(pending)?;
    }
    Ok(pending.pending() != 0)
}

fn queue_activity(
    tasks: &mut [Task; ROLE_COUNT],
    window: u64,
    proof_window: &mut u64,
    next: &mut EvidenceFrame,
    #[cfg(cyxia_business_realtime)]
    fairness: &mut DrainFairness,
    budget: &mut Budget,
    pending: &mut OutputQueue<128>,
) -> Result<(), Error> {
    if pending.pending() != 0 {
        return Ok(());
    }
    match *next {
        EvidenceFrame::Roles if window >= *proof_window => {
            // The progress arm is due. A slow console cadence (a turn can
            // leap EVIDENCE_WINDOWS windows or more) otherwise reaches this
            // arm on every Roles turn after Budget/Business refreshed the
            // proof horizon, so the fallback arm below never runs (the
            // progress@W, CPU@W+4, business@W+8, Roles@W+12 fixed point).
            // Spend at most one runtime drain credit here instead; once the
            // earned slots are used, a due Roles turn has no credit and still
            // queues progress. No extra work is added to the granted turn.
            // Non-realtime builds compile exactly the original progress arm.
            #[cfg(cyxia_business_realtime)]
            if fairness.credit != 0 && queue_drain_frame(fairness, pending)? {
                fairness.consume();
                return Ok(());
            }
            queue_progress(tasks, window, pending)?;
            *proof_window = window + EVIDENCE_WINDOWS;
            *next = EvidenceFrame::Budget;
            #[cfg(cyxia_business_realtime)]
            fairness.grant();
        }
        EvidenceFrame::Budget => {
            budget.queue_evidence(pending)?;
            // A sparse console cadence (the quota headroom admits roughly
            // one turn per window) must not expire proof_window before the
            // following Business/Roles frames can run. Refresh the proof
            // horizon as each evidence frame advances so the Roles drain arm
            // below gets its bounded turn for recovery/realtime trace output
            // instead of being skipped forever by the progress arm.
            *proof_window = (*proof_window).max(window + EVIDENCE_WINDOWS);
            #[cfg(cyxia_business_package)]
            {
                *next = EvidenceFrame::Business;
            }
            #[cfg(not(cyxia_business_package))]
            {
                *next = EvidenceFrame::Roles;
            }
            #[cfg(cyxia_business_realtime)]
            fairness.grant();
        }
        #[cfg(cyxia_business_package)]
        EvidenceFrame::Business => {
            let [one, two, three] = signed_business::progress();
            let mut text = [0; 112];
            let payload =
                report_payload(&mut text, "V020_SIGNED_BUSINESS_PROGRESS", one, two, three);
            enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)?;
            *proof_window = (*proof_window).max(window + EVIDENCE_WINDOWS);
            // Keep the legacy evidence cadence for runs where CPU0 GENERAL
            // has not settled a turn. Emitting a zero-progress frame adds a
            // console turn and delays the RT trace drain on the default
            // realtime path, where protected work keeps CPU0 GENERAL idle.
            if signed_business::cpu0_progress()[0] != 0 {
                *next = EvidenceFrame::Cpu0Business;
            } else {
                *next = EvidenceFrame::Roles;
            }
            #[cfg(cyxia_business_realtime)]
            fairness.grant();
        }
        #[cfg(cyxia_business_package)]
        EvidenceFrame::Cpu0Business => {
            // These are physical CPU0 turns. Keep the execution class
            // explicit even when the logical GENERAL root has moved.
            let [turns, record, slot] = signed_business::cpu0_progress();
            let mut text = [0; 112];
            let payload = report_payload(
                &mut text,
                if signed_business::cpu0_trace_owner().1 {
                    "V0303_CPU0_RT_PROGRESS"
                } else {
                    "V0303_CPU0_GENERAL_PROGRESS"
                },
                turns,
                record,
                slot,
            );
            enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)?;
            *proof_window = (*proof_window).max(window + EVIDENCE_WINDOWS);
            *next = EvidenceFrame::Roles;
            #[cfg(cyxia_business_realtime)]
            fairness.grant();
        }
        EvidenceFrame::Roles => {
            #[cfg(cyxia_business_realtime)]
            {
                // Natural drain slot below proof_window: drain one recovery
                // report / realtime trace frame (alternating while both are
                // pending) and clear the credit granted by the preceding
                // evidence frames, so a fast cadence keeps its evidence
                // schedule: the following due Roles turn queues progress.
                queue_drain_frame(fairness, pending)?;
                fairness.clear();
            }
            // Original non-realtime fallback: recovery report first, then
            // realtime trace only when none was queued (trace is compiled out
            // without realtime).
            #[cfg(all(not(cyxia_business_realtime), cyxia_startup_catalog))]
            queue_recovery_report(pending)?;
        }
    }
    Ok(())
}

fn queue_progress(
    tasks: &mut [Task; ROLE_COUNT],
    window: u64,
    pending: &mut OutputQueue<128>,
) -> Result<(), Error> {
    let mut masks = [0u64; 4];
    for (index, task) in tasks.iter_mut().enumerate() {
        for (bit, mask) in masks.iter_mut().enumerate() {
            if task.activity & (1 << bit) != 0 {
                *mask |= 1 << index;
            }
        }
        task.activity = 0;
    }
    let mut text = [0; 96];
    let payload = report_payload(
        &mut text,
        "V020_SIGNED_RESIDENT_PROGRESS",
        window,
        masks[0] | (masks[1] << 8),
        masks[2] | (masks[3] << 8),
    );
    enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)
}

fn next_boundary(now_ns: u64) -> Result<u64, Error> {
    (now_ns / WINDOW_NS)
        .checked_add(1)
        .and_then(|window| window.checked_mul(WINDOW_NS))
        .ok_or(Error::Clock)
}

// A last startup Recovery turn can share its accounting window with the
// initial burst of worker stops. Before activate() establishes the first RT
// deadline, give that window one bounded wait. A pending control deadline
// or an early IRQ takes precedence. The existing wait charges every gap.
#[cfg(all(cyxia_business_package, cyxia_business_realtime, cyxia_startup_catalog))]
fn align_realtime_publication(
    budget: &mut Budget,
    control_required: bool,
    now: u64,
) -> Result<(), Fault> {
    if !control_required
        && budget.ledger.aligned_window() == Some(now / WINDOW_NS)
        && budget.ledger.spent(Class::Recovery) != 0
    {
        budget.idle_until(next_boundary(now)?)?;
    }
    Ok(())
}

// One synchronous CPU0 request, never a cross-CPU mailbox. No pointer
// escapes the call and no timer or DMA authority is conveyed by this slot.
#[cfg(cyxia_startup_catalog)]
fn scratch_idle_deadline() -> &'static AtomicU64 {
    static DEADLINE: AtomicU64 = AtomicU64::new(0);
    &DEADLINE
}

#[cfg(cyxia_startup_catalog)]
fn request_scratch_idle<E>(
    deadline: u64,
    checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
) -> Result<bool, E> {
    let slot = scratch_idle_deadline();
    if slot.compare_exchange(0, deadline, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return Ok(true); // A nested hint cannot replace the outer request.
    }
    let result = checkpoint();
    let consumed = slot.swap(0, Ordering::Relaxed) == 0;
    result.map(|()| consumed)
}

/// Yield only after a drained READ. The next full poll is still metered,
/// with the same queue tokens, device deadline and immutable FILE request.
#[cfg(cyxia_startup_catalog)]
pub(in super::super) fn pause_scratch_read(
    started_ns: u64,
    quiescent_boot: bool,
    checkpoint: &mut (impl FnMut() -> Result<(), SvcError> + ?Sized),
) -> Result<(), SvcError> {
    if cpu::slot() != 0 {
        return Ok(());
    }
    let Ok(start) = Sample::now() else {
        return Ok(());
    };
    let Some(deadline) = start.wall.checked_add(STARTUP_OPERATION_MARGIN_NS / 8) else {
        return Ok(());
    };
    if start.wall < started_ns || deadline - started_ns > WINDOW_NS {
        return Ok(());
    }
    if !cfg!(feature = "v0303-dynamic-runtime-trial") {
        // Only the full-grant boot scanner reaches this branch. Eight empty
        // polls alone may be very fast. Defer a slow batch once, and only
        // before its first window boundary. A crossed batch must poll again.
        if quiescent_boot
            && start.wall / WINDOW_NS == started_ns / WINDOW_NS
            && start.wall - started_ns >= STARTUP_OPERATION_MARGIN_NS
        {
            request_scratch_idle(deadline, checkpoint)?;
        }
        return Ok(());
    }
    #[cfg(cyxia_file_read_client)]
    if request_scratch_idle(deadline, checkpoint)? {
        return Ok(());
    }
    // Other metered callers keep their original paid wait. An unused
    // request has already been cleared before returning to this path.
    let mut probe = budget_trace::WaitProbe::new(
        deadline, start, super::IRQS[0].load(Ordering::Relaxed),
    );
    let _ = wait_until(deadline, quiescent_boot, &mut probe, |_, _, _| {});
    Ok(())
}

// One bounded attribution sample at the expansion site: the CPU read is
// bracketed by two wall reads at the same point, and `adr` captures the PC
// of this phase's code so a later reader can attribute each interval. The
// sample only observes; its cost stays in the surrounding metered gap.
#[cfg(cyxia_business_package)]
macro_rules! wait_attribution_phase {
    ($attribution:expr, $phase:expr) => {{
        let wall_before = now_ns();
        let cpu = timer::cpu_ticks();
        let wall_after = now_ns();
        let pc: u64;
        // SAFETY: reads only the current PC; no memory or flags are touched.
        unsafe {
            core::arch::asm!(
                "adr {pc}, .",
                pc = out(reg) pc,
                options(nomem, nostack, preserves_flags),
            );
        }
        $attribution.phase(
            $phase,
            wall_before,
            cpu,
            wall_after,
            pc,
            super::IRQS[0].load(Ordering::Relaxed),
        );
    }};
}

fn wait_until(
    deadline_ns: u64,
    quiescent_boot: bool,
    #[cfg(cyxia_startup_catalog)] probe: &mut budget_trace::WaitProbe,
    #[cfg(cyxia_startup_catalog)] mut observe: impl FnMut(usize, u64, u64),
) -> Result<bool, Error> {
    let frequency = timer::frequency();
    if frequency == 0 {
        return Err(Error::Clock);
    }
    let deadline = u64::try_from(
        (u128::from(deadline_ns) * u128::from(frequency)).div_ceil(1_000_000_000),
    )
    .map_err(|_| Error::Clock)?;
    if timer::ticks() >= deadline {
        return Ok(false);
    }
    // Final settlement handshake check, still under the entry IRQ mask and
    // before anything is armed. A notification consumed after the loop-arm
    // snapshot with a record still pending must re-run the bounded policy
    // instead of sleeping on a stale far deadline. The one-shot armed flag
    // keeps an unfunded pending record from busy-looping the resident.
    #[cfg(cyxia_business_package)]
    let (start_wall, start_cpu) = (now_ns(), timer::cpu_ticks());
    #[cfg(cyxia_business_package)]
    let mut attribution = signed_business::WaitAttribution::new(
        deadline_ns,
        start_wall,
        start_cpu,
        u64::from(quiescent_boot) | (u64::from(!cfg!(cyxia_business_realtime)) << 1),
        signed_business::settlement_wake_observed(),
        signed_business::settlement_wake_count(),
    );
    #[cfg(cyxia_business_package)]
    if signed_business::settlement_wait_check(signed_business::settlement_pending()) {
        let (end_wall, end_cpu) = (now_ns(), timer::cpu_ticks());
        attribution.finish(
            end_wall,
            end_cpu,
            signed_business::settlement_wake_observed(),
            signed_business::settlement_wake_count(),
            true,
            super::IRQS[0].load(Ordering::Relaxed),
        );
        return Ok(false);
    }
    // SAFETY: CPU0 owns the timer and enters here with IRQs masked. Before
    // the media handoff, block completions are polled and no EL0/network
    // work can run. A masked timer wake needs no timer exception or rearm.
    unsafe {
        timer::arm(deadline);
    }
    #[cfg(cyxia_startup_catalog)]
    let bracket_wait = {
        let (wall, tick) = (now_ns(), timer::cpu_ticks());
        // RT and dynamic GENERAL both wait with IRQs masked. Sample the
        // extra edge only when the armed deadline could cross a window.
        // account_idle retains the conservative charge unless both brackets
        // support a measured split.
        let bracket = quiescent_boot
            || (cfg!(any(
                cyxia_business_realtime,
                all(cyxia_business_package, feature = "v0303-dynamic-runtime-trial")
            )) && wall / WINDOW_NS < deadline_ns / WINDOW_NS);
        if bracket {
            observe(0, wall, tick);
        }
        probe.phase(0, wall, tick, super::IRQS[0].load(Ordering::Relaxed));
        bracket
    };
    #[cfg(cyxia_business_package)]
    wait_attribution_phase!(attribution, 0);
    if quiescent_boot {
        timer::idle();
        #[cfg(cyxia_startup_catalog)]
        {
            let (wall, tick) = (now_ns(), timer::cpu_ticks());
            observe(1, wall, tick);
            probe.phase(3, wall, tick, super::IRQS[0].load(Ordering::Relaxed));
        }
        #[cfg(cyxia_business_package)]
        wait_attribution_phase!(attribution, 1);
        // Deassert the level-triggered PPI before unmasking. Software
        // pending IRQs (including terminal SGIs) are not cleared by this;
        // the ordinary vector below still services them after an early or
        // simultaneous wake. Thus a pending SGI cannot cause a masked loop.
        unsafe { cpu::disable_timer() };
        #[cfg(cyxia_startup_catalog)]
        probe.phase(4, now_ns(), timer::cpu_ticks(), super::IRQS[0].load(Ordering::Relaxed));
        #[cfg(cyxia_business_package)]
        wait_attribution_phase!(attribution, 2);
    }
    // CPU0 is IRQ-masked from the final settlement check through WFI, for
    // RT and GENERAL producers alike. A notification racing that check must
    // remain pending until it wakes us; one already consumed was caught by
    // the handshake above. Keep the live timer asserted for the ordinary
    // runtime IRQ handler.
    if !quiescent_boot {
        timer::idle();
        #[cfg(cyxia_startup_catalog)]
        if bracket_wait {
            // Observe the actual WFI return with IRQs still masked. The
            // final account_idle sample includes unmask, handlers and cleanup.
            observe(1, now_ns(), timer::cpu_ticks());
        }
        #[cfg(cyxia_business_package)]
        wait_attribution_phase!(attribution, 1);
        #[cfg(cyxia_business_package)]
        wait_attribution_phase!(attribution, 2);
    }
    unsafe {
        timer::enable_irqs();
    }
    // The handlers have now consumed any pending notification. This sample
    // brackets the former phase4_timer_deasserted -> phase1_irqs_masked
    // interval together with phases 2 and 4.
    #[cfg(cyxia_business_package)]
    wait_attribution_phase!(attribution, 3);
    // Keep the EL1 idle tick out of the next role's quantum. EL0 entry
    // unmasks IRQs in its saved PSTATE after installing the private root.
    unsafe {
        core::arch::asm!(
            "msr daifset, #2",
            "isb",
            options(nomem, nostack, preserves_flags),
        );
    }
    #[cfg(cyxia_startup_catalog)]
    probe.phase(1, now_ns(), timer::cpu_ticks(), super::IRQS[0].load(Ordering::Relaxed));
    #[cfg(cyxia_business_package)]
    wait_attribution_phase!(attribution, 4);
    unsafe {
        cpu::disable_timer();
    }
    #[cfg(cyxia_startup_catalog)]
    probe.phase(2, now_ns(), timer::cpu_ticks(), super::IRQS[0].load(Ordering::Relaxed));
    #[cfg(cyxia_business_package)]
    {
        wait_attribution_phase!(attribution, 5);
        let (end_wall, end_cpu) = (now_ns(), timer::cpu_ticks());
        attribution.finish(
            end_wall,
            end_cpu,
            signed_business::settlement_wake_observed(),
            signed_business::settlement_wake_count(),
            false,
            super::IRQS[0].load(Ordering::Relaxed),
        );
    }
    Ok(true)
}

fn identities(policy: &ConfirmedBootPolicy<'_>) -> Result<[Identity; ROLE_COUNT], Error> {
    let mut identities = [Identity {
        id: 0,
        generation: 0,
    }; ROLE_COUNT];
    for (actor, role) in identities.iter_mut().zip(ROLES) {
        *actor = Identity {
            id: u64::from(role.id()),
            generation: policy.service_generation(role).map_err(|_| Error::Denied)?,
        };
    }
    Ok(identities)
}

fn fence(info: &BootInfo, budget: Budget, pending: OutputQueue<128>, fault: Fault) -> ! {
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    fence_observation::record_fence(
        &fault, budget.continuous.as_ref().map(|state| state.cursor.wall),
    );
    #[cfg(cyxia_resident_net)]
    {
        network_worker::close();
        Signer::discard_deployment_input();
    }
    #[cfg(cyxia_business_package)]
    signed_business::close();
    let witness = match fault {
        Fault::Operation(error) => ("V020_SIGNED_RESIDENT_FAULT", [error as u64, 0, 0]),
        Fault::Budget {
            actor,
            used,
            prepaid,
        } => ("V020_SIGNED_RESIDENT_OVERRUN", [actor, used, prepaid]),
        Fault::Deadline {
            actor,
            ended,
            deadline,
        } => ("V020_SIGNED_RESIDENT_DEADLINE", [actor, ended, deadline]),
        Fault::Coordination {
            used,
            ended,
            crossed,
        } => (
            "V020_SIGNED_RESIDENT_COORD_OVERRUN",
            [used, ended, u64::from(crossed)],
        ),
        Fault::RoleStopped {
            actor,
            stop: RoleStop::Exited(status),
        } => (
            "V020_SIGNED_RESIDENT_EXIT",
            [actor.id, actor.generation, i64::from(status) as u64],
        ),
        Fault::RoleStopped {
            actor,
            stop: RoleStop::Fault { esr, .. },
        } => (
            "V020_SIGNED_RESIDENT_ROLE_FAULT",
            [actor.id, actor.generation, esr],
        ),
    };
    // Finish any retained serial suffix before the read-only status banner.
    resident::serve_with_queue(
        info,
        Some(FENCED),
        budget.ledger,
        pending,
        Some(witness),
        budget.continuous.map(|continuous| continuous.cursor),
    )
}

fn degraded(info: &BootInfo, budget: Budget, reason: Option<&'static [u8]>) -> ! {
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    fence_observation::record_degraded(
        reason, budget.continuous.as_ref().map(|state| state.cursor.wall),
    );
    #[cfg(cyxia_resident_net)]
    {
        network_worker::close();
        Signer::discard_deployment_input();
    }
    #[cfg(cyxia_business_package)]
    signed_business::close();
    resident::serve_with_queue(
        info,
        reason,
        budget.ledger,
        OutputQueue::new(),
        None,
        budget.continuous.map(|continuous| continuous.cursor),
    )
}

pub(super) fn run(info: &BootInfo) -> ! {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: this opt-in diagnostic requires the pinned MTTCG PMU backend.
    // CPU0 owns its counter from EL1 and the verifier checks the host hashes.
    unsafe { timer::init_cpu_accounting() };
    let mut budget = Budget {
        ledger: Cpu0BudgetLedger::new(),
        continuous: None,
        quiescent_boot: cfg!(cyxia_startup_catalog),
        gap_window: 0,
        gap_window_ns: 0,
        gap_high_water_ns: 0,
        #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
        recent_gaps: role_handoff::GapHistory::default(),
    };
    #[cfg(feature = "v020-el1-kaslr")]
    if !crate::machine::kernel_address::relocation_active() {
        bring_up_production(info);
        degraded(
            info,
            budget,
            Some(KASLR_UNAVAILABLE),
        );
    }
    #[cfg(cyxia_startup_catalog)]
    if !cfg!(cyxia_lifecycle_package_signature) {
        // A signing-input build has no authorized service arena. Bring up
        // the console without touching media or staging any user mappings.
        bring_up_production(info);
        degraded(info, budget, Some(UNQUALIFIED_PACKAGES));
    }
    #[cfg(cyxia_startup_catalog)]
    let (early_start, early_grant) = budget.begin_boot().expect("early Recovery budget");
    #[cfg(not(all(cyxia_startup_catalog, feature = "prototype-memory")))]
    frames::register_or_fatal();
    bring_up_production(info);
    gic()
        .enable(TIMER_IRQ.load(Ordering::Acquire) as u32)
        .expect("CPU0 timer PPI");
    #[cfg(cyxia_startup_catalog)]
    match budget.settle(early_grant, early_start, 0) {
        Ok(used) => {
            // Native-owner diagnostics drain under the existing console grant.
            // The legacy signed startup retains its immediate report order.
            #[cfg(feature = "v0303-native-owner-trial")]
            report_recovery("V020_SIGNED_RESIDENT_RECOVERY", 0, used, RECOVERY_NS);
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            report("V020_SIGNED_RESIDENT_RECOVERY", 0, used, RECOVERY_NS);
        }
        Err(fault) => fence(info, budget, OutputQueue::new(), fault),
    }
    #[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
    let reserved = {
        let mut reserved = *info;
        if let Err(fault) = register_frames(&mut reserved, &mut budget) {
            fence(info, budget, OutputQueue::new(), fault);
        }
        reserved
    };
    #[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
    let info = &reserved;
    let config = match startup_work(&mut budget, 1, media_staging::verify_scratch_config) {
        Ok(Ok(config)) => config,
        Ok(Err(_)) => {
            // Authenticated catalogs with unsupported lists retain read-only diagnostics.
            let reason = if cfg!(cyxia_startup_catalog) {
                None
            } else {
                Some(FENCED)
            };
            degraded(info, budget, reason);
        }
        Err(fault) => fence(info, budget, OutputQueue::new(), fault),
    };
    #[cfg(cyxia_business_package)]
    let control_config = (config.wire(), config.digest());
    #[cfg(cyxia_startup_catalog)]
    let (_packages, deployment, grants, snapshot_authority, mut staged) = {
        budget
            .continuous
            .as_mut()
            .expect("active boot meter")
            .trace
            .begin_media();
        let mut media = RecoveryBatches::new_startup_media(&mut budget);
        // The media trace covers its authorization as well as disk access. Give
        // each independent signed package a full Recovery turn and settle the
        // last one before installing an authority or handing the disk to staging.
        let checked = qualify_startup_packages(&config, &mut media);
        if let Err(fault) = media.settle_checked() {
            fence(info, budget, OutputQueue::new(), fault);
        }
        let packages = match checked {
            Ok(packages) => packages,
            Err(reason) => degraded(info, budget, Some(reason)),
        };
        #[cfg(cyxia_file_read_client)]
        packages.business.install_file_client();
        // Leave room for redo/CRC and receipt checks between I/O operations.
        media.operation_margin_ns = MEDIA_OPERATION_MARGIN_NS;
        // Qualification determines the signed policy permitted to inspect
        // or change the volume. Debit it in the same startup Recovery span.
        let staged = (|| {
            let (deployment, policy) =
                qualify_network(&mut media, &config).map_err(|error| {
                    (
                        NETWORK_POLICY_REJECTED,
                        "V020_SEC_N_CATALOG_REJECTED",
                        error,
                    )
                })?;
            let grants = qualify_role_services(&mut media, &config)
                .map_err(|error| (ROLE_SERVICES_REJECTED, "V020_SEC_S_CATALOG_REJECTED", error))?;
            let snapshot_authority =
                startup_catalog::snapshot_authority(&config, &mut || media.checkpoint())
                    .map_err(|error| {
                        (
                            SNAPSHOT_AUTHORITY_REJECTED,
                            "V020_G1_SNAPSHOT_AUTHORITY_REJECTED",
                            error,
                        )
                    })?;
            let staged = media_staging::stage_with_policy(
                info,
                Some(config),
                policy,
                snapshot_authority,
                &mut || media.checkpoint_io(),
            );
            Ok((deployment, grants, snapshot_authority, staged))
        })();
        let (batches, used) = match media.finish() {
            Ok(debit) => debit,
            Err(fault) => fence(info, budget, OutputQueue::new(), fault),
        };
        let (deployment, grants, snapshot_authority, staged) = match staged {
            Ok(staged) => staged,
            Err((reason, label, error)) => {
                report(label, error as u64, 0, 0);
                degraded(info, budget, Some(reason));
            }
        };
        if staged.resident_boot.is_some() {
            budget
                .continuous
                .as_ref()
                .expect("active boot meter")
                .trace
                .finish_media(staged.confirmed_epoch);
            report("V020_SIGNED_MEDIA_BUDGET", batches, used, RECOVERY_NS);
        }
        (packages, deployment, grants, snapshot_authority, staged)
    };
    // No later wait may defer IRQ service: role loading, control readiness
    // and network staging follow this point and can publish runnable work.
    budget.quiescent_boot = false;
    #[cfg(not(cyxia_startup_catalog))]
    let grants = RoleServices::NONE;
    #[cfg(not(cyxia_startup_catalog))]
    let mut staged = media_staging::stage_with_policy(info, Some(config));
    let Some(mut boot) = staged.resident_boot.take() else {
        degraded(info, budget, Some(NO_MEDIA));
    };
    let Ok(policy) = boot.policy() else {
        degraded(info, budget, Some(FENCED));
    };
    if policy.boot_epoch() != staged.confirmed_epoch {
        degraded(info, budget, Some(FENCED));
    }
    #[cfg(not(cyxia_startup_catalog))]
    if let Err(error) = budget.begin_continuous(policy.boot_epoch()) {
        fence(info, budget, OutputQueue::new(), error.into());
    }
    let actors = match identities(&policy) {
        Ok(actors) => actors,
        Err(error) => fence(info, budget, OutputQueue::new(), error.into()),
    };
    let mut services = match Services::new(grants, policy.boot_epoch()) {
        Ok(services) => services,
        Err(error) => fence(info, budget, OutputQueue::new(), error.into()),
    };
    #[cfg(cyxia_startup_catalog)]
    if let Some(grant) = snapshot_authority {
        services.snapshots = match snapshots::SnapshotEndpoint::bind(grant, &policy) {
            Ok(endpoint) => Some(endpoint),
            Err(error) => {
                report("V020_G1_SNAPSHOT_AUTHORITY_REJECTED", error as u64, 0, 0);
                degraded(info, budget, Some(SNAPSHOT_AUTHORITY_REJECTED))
            }
        };
    }
    let (members, execution) = match load_signed_roles(&mut budget, &policy, &actors, &mut services)
    {
        Ok(loaded) => loaded,
        Err(fault) => fence(info, budget, OutputQueue::new(), fault),
    };
    let role_stacks = ROLE_COUNT * ROLE_STACK_BYTES;
    let role_backing = core::mem::size_of::<[super::Backing; ROLE_COUNT]>();
    let role_runtime = core::mem::size_of::<[super::Tables; ROLE_COUNT]>() + super::COPY;
    let endpoint_bytes = core::mem::size_of::<Services>();
    #[cfg(cyxia_startup_catalog)]
    let endpoint_bytes = endpoint_bytes + signed_syscalls::WAIT_OBSERVATION_BYTES;
    #[cfg(cyxia_business_task_services)]
    let bbm_bytes = signed_business::BBM_PROTECTED_BYTES;
    #[cfg(not(cyxia_business_task_services))]
    let bbm_bytes = 0;
    let kernel_metadata_bytes = kernel_metadata_charge();
    #[cfg(all(cyxia_startup_catalog, not(cyxia_control_plane_disabled)))]
    let finding_bytes = FINDING_REVIEW_POOL_BYTES;
    #[cfg(any(not(cyxia_startup_catalog), cyxia_control_plane_disabled))]
    let finding_bytes = 0;
    let executor_bytes = if cfg!(cyxia_business_package) {
        MAX_BINDINGS * BINDING_BYTES
    } else {
        0
    };
    let rpc_bytes = if cfg!(cyxia_startup_catalog) {
        CONTROL_RPC_POOL_BYTES
    } else {
        0
    };
    let contracts = [
        (Contract::Bbm, bbm_bytes),
        (Contract::ExecutorBindings, executor_bytes),
        (Contract::ControlRpc, rpc_bytes),
    ];
    // Keep the non-authoritative UART record on the existing bounded,
    // prepaid Coordination console path. Capacity checks below stay here.
    #[cfg(any(feature = "v0303-group-parallel-trial", feature = "v0303-browser-capacity-trial"))]
    report_recovery(
        "V0303_KERNEL_METADATA_CHARGE",
        kernel_metadata_bytes as u64,
        Row::KernelMetadata.limit_bytes() as u64,
        signed_business::OWNER_CONTEXT_METADATA_BYTES as u64,
    );
    if contracts
        .iter()
        .any(|(contract, bytes)| *bytes > contract.limit_bytes())
        || check_charges(&[
            (Row::RoleImages, role_backing - role_stacks),
            (Row::RoleStacks, role_stacks),
            (Row::Runtime, role_runtime),
            (Row::KernelMetadata, kernel_metadata_bytes),
            (Row::IpcAndCompletion, endpoint_bytes),
            (Row::SecurityModel, finding_bytes),
            (
                Row::ProtectedContracts,
                bbm_bytes + executor_bytes + rpc_bytes,
            ),
        ])
        .is_err()
    {
        fence(info, budget, OutputQueue::new(), Error::Exhausted.into());
    }
    // Keep the fixed physical slot layout fully charged. Detached members
    // have no private mapping to charge during manifest validation.
    let vacant_backing = members.iter().filter(|m| m.thread_count == 0).count()
        * core::mem::size_of::<super::Backing>();
    let other_protected_pool_bytes = role_runtime
        + vacant_backing
        + kernel_metadata_bytes
        + endpoint_bytes
        + bbm_bytes
        + finding_bytes
        + 1024 * 1024;
    #[cfg(cyxia_startup_catalog)]
    let other_protected_pool_bytes = other_protected_pool_bytes + signed_control::PROTECTED_BYTES;
    #[cfg(feature = "v020-production-diagnostic")]
    let other_protected_pool_bytes = other_protected_pool_bytes + super::PLAN_POOL_BYTES;
    let mut manifest = NativeRoleManifest {
        online_mask: profile::ONLINE,
        members,
        other_protected_pool_bytes,
        other_control_ns_per_100ms: 10_000_000,
    };
    if let Err(error) = manifest.validated_boot_lifecycle(!COLD_OFF) {
        fence(info, budget, OutputQueue::new(), error.into());
    }
    #[cfg(cyxia_startup_catalog)]
    {
        // Roster bit positions, independently of selectors or dispatch. An
        // absent member passed the no-payload and vacant-registration checks.
        let loaded = members.iter().enumerate().fold(0u64, |mask, (i, member)| {
            mask | (u64::from(member.thread_count) << i)
        });
        report_recovery(
            "V040_SIGNED_ROLE_LOAD",
            loaded,
            ROLE_COUNT as u64 - u64::from(loaded.count_ones()),
            policy.boot_epoch(),
        );
    }
    #[cfg(cyxia_startup_catalog)]
    if let Some(NetworkDeployment::Revoked(manifest)) = deployment {
        report(
            "V020_SIGNED_NET_REVOKED",
            policy.boot_epoch(),
            manifest.installation().key_generation,
            0,
        );
    }
    #[cfg(cyxia_resident_net)]
    let identity = match deployment {
        Some(NetworkDeployment::Active(package)) => match package.authorize(policy) {
            Ok(confirmed) => Some(BootIdentity::from_deployment(confirmed)),
            Err(error) => {
                report("V020_SEC_N_CATALOG_REJECTED", error as u64, 0, 0);
                degraded(info, budget, Some(NETWORK_POLICY_REJECTED));
            }
        },
        _ => None,
    };
    #[cfg(cyxia_resident_net)]
    #[cfg_attr(not(cyxia_business_package), allow(unused_mut))]
    let mut entropy = match identity {
        Some(identity) => match network_entropy(info, &mut budget, identity) {
            Ok(entropy) => entropy,
            Err(fault) => fence(info, budget, OutputQueue::new(), fault),
        },
        None => None,
    };
    #[cfg(cyxia_business_package)]
    let layouts = match business_layouts(
        info,
        &mut budget,
        &policy,
        #[cfg(cyxia_resident_net)]
        entropy.as_mut(),
    ) {
        Ok(layouts) => layouts,
        Err(fault) => fence(info, budget, OutputQueue::new(), fault),
    };
    #[cfg(cyxia_resident_net)]
    if let (Some(identity), Some(entropy)) = (identity, entropy)
        && let Err(fault) = stage_resident_network(info, &mut budget, identity, entropy)
    {
        fence(info, budget, OutputQueue::new(), fault);
    }
    #[cfg(cyxia_resident_net)]
    Signer::discard_deployment_input();
    let mut tasks = core::array::from_fn(Task::staged);
    #[cfg(cyxia_business_package)]
    if let Err(fault) = prepare_business(&mut budget, &policy, &_packages.business, layouts) {
        fence(info, budget, OutputQueue::new(), fault);
    }
    #[cfg(cyxia_business_package)]
    let legacy_control_ready = {
        let requires_control =
            match services.install_control(&mut budget, &policy, control_config, &manifest.members)
            {
                Ok(required) => required,
                Err(fault) => fence(info, budget, OutputQueue::new(), fault),
            };
        let control_readiness = if requires_control {
            let live = manifest
                .validated_boot_lifecycle(!COLD_OFF)
                .expect("validated startup members");
            match await_deterministic_control(
                &policy,
                &live,
                &mut tasks,
                &mut budget,
                &execution,
                &mut services,
            ) {
                Ok(ready) => Some(ready),
                Err(fault) => {
                    report("V020_SIGNED_CONTROL_UNREADY", policy.boot_epoch(), 0, 0);
                    fence(info, budget, OutputQueue::new(), fault)
                }
            }
        } else {
            None
        };
        #[cfg(all(cyxia_business_realtime, cyxia_startup_catalog))]
        if let Err(fault) = align_realtime_publication(&mut budget, requires_control, now_ns()) {
            fence(info, budget, OutputQueue::new(), fault);
        }
        match signed_business::open(&policy) {
            Ok(mask) => {
                if let Some((controller_epoch, decision_seq)) = control_readiness {
                    report(
                        if crate::CONTROL_PLANE_ENABLED {
                            "V020_SIGNED_CONTROL_READY"
                        } else {
                            "V0303_SIGNED_LOCAL_READY"
                        },
                        policy.boot_epoch(),
                        controller_epoch,
                        decision_seq,
                    );
                }
                report("V020_SIGNED_BUSINESS_READY", policy.boot_epoch(), mask, 0);
            }
            Err(error) => fence(info, budget, OutputQueue::new(), error.into()),
        }
        crate::CONTROL_PLANE_ENABLED && control_readiness.is_some()
    };
    #[cfg(not(cyxia_business_package))]
    let legacy_control_ready = false;
    #[cfg(all(cyxia_resident_net, not(cyxia_business_package)))]
    if let Err(error) = network_worker::open(policy.boot_epoch()) {
        fence(info, budget, OutputQueue::new(), error.into());
    }
    #[cfg(cyxia_resident_net)]
    if let Some(identity) = identity.filter(|_| network_worker::staged(policy.boot_epoch())) {
        report(
            "V020_SIGNED_NET_READY",
            identity.boot_epoch(),
            identity
                .confirmed_installation()
                .expect("authorized TLS")
                .key_generation,
            u64::from(identity.listener().listen_port),
        );
    }
    // Keep the historical enabled / enabled D01 ready / BootEpoch row.
    // Separately report enabled / live optional endpoint bitmap / BootEpoch.
    #[cfg(cyxia_startup_catalog)]
    let sessions = services.optional_session_mask(&manifest.members);
    #[cfg(not(cyxia_startup_catalog))]
    let sessions = 0u8;
    report(
        "V0303_SIGNED_ATTACHMENT",
        u64::from(crate::CONTROL_PLANE_ENABLED),
        u64::from(sessions),
        policy.boot_epoch(),
    );
    report(
        "CYXIA_CONTROL_PLANE",
        u64::from(crate::CONTROL_PLANE_ENABLED),
        u64::from(legacy_control_ready),
        policy.boot_epoch(),
    );
    #[cfg(all(cyxia_business_package, cyxia_business_realtime, cyxia_startup_catalog))]
    if let Err(fault) = budget.finish_realtime_publication() {
        fence(info, budget, OutputQueue::new(), fault);
    }
    let mut pending = OutputQueue::new();
    let Err(fault) = run_tasks(
        info,
        &mut boot,
        &mut manifest,
        &mut budget,
        &mut pending,
        &execution,
        &mut services,
        &mut tasks,
    );
    fence(info, budget, pending, fault)
}
