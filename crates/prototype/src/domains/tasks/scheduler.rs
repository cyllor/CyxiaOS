use super::{EMPTY_KEY, MAX_GROUPS, MAX_THREADS, UNSET, valid_key};
use crate::domains::{Action, Error, ObjectKey, PolicyStamp, WINDOW_NS};
use cyxia_contracts::task_capacity::TaskCapacity;
mod completion_supply;
#[cfg(feature = "unified-cpu-pool")]
mod domain_accounting;
mod observation;
#[cfg(feature = "unified-cpu-pool")]
mod owner_stop;
#[cfg(feature = "unified-cpu-pool")]
use owner_stop::OwnerState;
mod profile;
mod realtime;
#[cfg(feature = "unified-cpu-pool")]
mod recovery_accounting;
mod telemetry;
#[cfg(feature = "unified-cpu-pool")]
mod unified_completion_supply;
#[cfg(feature = "unified-cpu-pool")]
mod window_admission;
pub use completion_supply::{BusinessReceipt, CompletionReceipt, CompletionSupply};
#[cfg(feature = "unified-cpu-pool")]
pub use domain_accounting::{
    DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS, SchedulerDomainBudget,
};
pub use observation::GroupResourceObservation;
#[cfg(feature = "unified-cpu-pool")]
pub use owner_stop::{
    OwnedDispatch, OwnerWiringError, SettledDispatch, SettledMigration, StopReceipt,
    StoppedDispatch,
};
pub use profile::{BudgetProfile, DeploymentSchedulingBudget, SchedulingProfile};
use realtime::RealtimeState;
pub use realtime::{PeriodicContract, RealtimeFailure, RealtimeStatus};
#[cfg(feature = "unified-cpu-pool")]
pub use recovery_accounting::{
    RecoveryReservation, SCHEDULER_RECOVERY_TURNS, SchedulerRecoveryPool,
};
use telemetry::GroupTelemetry;
#[cfg(target_os = "none")]
#[used]
static SCHEDULER_BUDGET_ERROR: [[core::sync::atomic::AtomicU64; 4]; 8] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 4] }; 8];
// Bounded kernel-only diagnostic: one row per CPU, four words.
// [reserved_ns, actual_ns, flags, finished_ns]; flags bit 1/2/4
// mean overrun/carry_failed/parent_closed respectively.
#[cfg(target_os = "none")]
fn record_budget_error(cpu: usize, reserved: u64, actual: u64, flags: u64, at: u64) {
    if let Some(row) = SCHEDULER_BUDGET_ERROR.get(cpu) {
        row[0].store(reserved, core::sync::atomic::Ordering::Release);
        row[1].store(actual, core::sync::atomic::Ordering::Release);
        row[2].store(flags, core::sync::atomic::Ordering::Release);
        row[3].store(at, core::sync::atomic::Ordering::Release);
    }
}
#[cfg(target_os = "none")]
#[used]
static SCHEDULER_BUDGET_CONTEXT: [[core::sync::atomic::AtomicU64; 8]; 8] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; 8];
// Kernel-only context for the same failing settlement:
// [started_ns, stop_at_ns, window, reason_code, sequence, waited_ns,
//  core_generation, policy_version].
#[cfg(target_os = "none")]
fn record_budget_context(cpu: usize, d: Dispatch) {
    if let Some(row) = SCHEDULER_BUDGET_CONTEXT.get(cpu) {
        let reason = match d.reason {
            DispatchReason::Minimum => 0,
            DispatchReason::Weighted => 1,
            DispatchReason::FairRecovery => 2,
            DispatchReason::Service => 3,
            DispatchReason::Realtime => 4,
        };
        for (cell, word) in row.iter().zip([
            d.started_ns,
            d.stop_at_ns,
            d.window,
            reason,
            d.sequence,
            d.waited_ns,
            d.core_generation,
            d.policy_version,
        ]) {
            cell.store(word, core::sync::atomic::Ordering::Release);
        }
    }
}
pub use telemetry::{
    D01_OBSERVATION_PROFILE, D01_WAIT_SAMPLE_CAPACITY, D01ObservationProfile,
    GroupSchedulingObservation, GroupSchedulingSnapshot,
};
#[cfg(feature = "unified-cpu-pool")]
pub use unified_completion_supply::{
    PlacementDenial, ProtectedCompletionAdmission, UnifiedCompletionBinding,
    UnifiedCompletionError, UnifiedCompletionSupply,
};
#[cfg(feature = "unified-cpu-pool")]
pub use window_admission::{SealedWindow, WindowAdmission};

/// Per-business-core reserve for IRQ / unattributed kernel work / necessary
/// maintenance. Design rule (V0.20 §3): 每业务核 100 ms 窗内硬承诺 ≤90 ms，
/// 另留 10 ms 供 IRQ/未归属内核工作/必要维护；借用协议尚未实现.
/// This legacy constant is the `SchedulingProfile::LEGACY` reserve; a
/// scheduler built with a custom validated profile uses that profile's value.
pub const IRQ_MAINTENANCE_RESERVE_NS: u64 = SchedulingProfile::LEGACY.irq_maintenance_reserve_ns();
/// Hard per-window business commitment ceiling: the window minus the explicit
/// IRQ/maintenance reserve (90 ms of each 100 ms window). Legacy value of the
/// profile-driven `SchedulingProfile::business_budget_ns`.
pub const CPU_BUDGET_NS: u64 = SchedulingProfile::LEGACY.business_budget_ns();
const _: () = assert!(CPU_BUDGET_NS + IRQ_MAINTENANCE_RESERVE_NS == WINDOW_NS);
/// Legacy control ceiling (70 ms of the 100 ms window).
pub const CONTROL_BUDGET_NS: u64 = SchedulingProfile::LEGACY.control_budget_ns();
/// Legacy fairness-recovery age (one aligned window).
pub const FAIR_WAIT_NS: u64 = SchedulingProfile::LEGACY.fair_wait_ns();
// Preserve the reference metadata guard. Provisioning extra task slots
// charges every dependent array, including 64 per-CPU home sets, two
// per-CPU group ledgers and the rounded-up identity index. Telemetry and
// optional unified owner storage are accounted separately below.
const CPU_STORAGE_GROWTH: usize =
    (MAX_GROUPS - TaskCapacity::BASELINE.groups()) * 2 * core::mem::size_of::<u64>()
        + core::mem::size_of::<Slots>()
        - core::mem::size_of::<u64>();
const TASK_STORAGE_GROWTH: usize = 64 * CPU_STORAGE_GROWTH
    + (MAX_GROUPS - TaskCapacity::BASELINE.groups())
        * (core::mem::size_of::<Option<Group>>() + core::mem::size_of::<ObjectKey>())
    + (MAX_THREADS - TaskCapacity::BASELINE.threads())
        * (core::mem::size_of::<Option<Thread>>() + core::mem::size_of::<Option<ObjectKey>>())
    + (THREAD_INDEX_SLOTS - 2 * TaskCapacity::BASELINE.threads())
    + 3 * (core::mem::size_of::<Slots>() - core::mem::size_of::<u64>());

/// Provisioned scheduler storage cap, independent of admitted RT count.
/// The 64-bit baseline is 41,680 bytes. RT adds 64 x 136-byte job slots,
/// 64 x 24-byte retained identity slots and 64 x 8-byte dispatch stop times:
/// 10,752 bytes, for a total of 52,432. Native metadata admission charges the
/// actual `size_of::<Scheduler>()` within its existing aggregate quota. The
/// D01 observation records below add a separately bounded, non-spendable
/// history for each of the sixteen registered group incarnations. Paired
/// completion custody adds one fixed record per CPU and one thread-slot index;
/// it does not increase either physical or control CPU-time capacity. The
/// validated `SchedulingProfile` is part of this fixed layout and adds no
/// per-thread or per-CPU variable storage.
#[cfg(not(feature = "unified-cpu-pool"))]
pub const SCHEDULER_METADATA_LIMIT_BYTES: usize = 52_432
    + TASK_STORAGE_GROWTH
    + core::mem::size_of::<GroupTelemetry>() * MAX_GROUPS
    + core::mem::size_of::<Option<CompletionDebt>>() * 64
    + core::mem::size_of::<u64>();
/// The default-off owner candidate stores one stopped/in-flight owner custody
/// per admitted thread slot so its sequence and epoch survive across dispatch.
/// That storage is compiled and charged only with the explicit feature; the
/// default scheduler layout and its limit above stay byte-for-byte unchanged.
/// The optional F12 window-account gate is charged only with the same explicit
/// feature and is None in the default signed scheduler.
#[cfg(feature = "unified-cpu-pool")]
pub const SCHEDULER_METADATA_LIMIT_BYTES: usize = 52_432
    + TASK_STORAGE_GROWTH
    + core::mem::size_of::<GroupTelemetry>() * MAX_GROUPS
    + core::mem::size_of::<Option<CompletionDebt>>() * 64
    + core::mem::size_of::<u64>()
    + core::mem::size_of::<Option<OwnerState>>() * MAX_THREADS
    + core::mem::size_of::<Option<domain_accounting::DomainAccounting>>()
    + core::mem::size_of::<Option<recovery_accounting::RecoveryAccounting>>()
    + core::mem::size_of::<Option<WindowAdmission>>();
// CPU execution and shared monotonic time are independent native clocks. Only
// the wall-clock order is comparable here; the separately prepaid CPU
// reservation below remains the hard execution limit for `actual_ns`.
fn completion_time_valid(started_ns: u64, finished_ns: u64) -> bool {
    finished_ns >= started_ns
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuLayout {
    pub business_mask: u64,
    pub healthy_mask: u64,
    pub generation: u64,
}
impl CpuLayout {
    fn permits(self, cpu: usize) -> bool {
        cpu < 64
            && self.generation != 0
            && self.business_mask & self.healthy_mask & (1u64 << cpu) != 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSpec {
    pub key: ObjectKey,
    pub group: ObjectKey,
    pub cpu: u16,
    pub allowed_mask: u64,
    pub minimum_ns: u64,
    pub budget_ns: u64,
}
/// Proof that admission has inserted the exact thread and its budget promise.
/// The owner keeps its scheduler/resource gate held while constructing the
/// corresponding task, and removes this reservation if construction fails.
#[derive(Debug, PartialEq, Eq)]
pub struct ThreadReservation {
    key: ObjectKey,
    cpu: u16,
    core_generation: u64,
    admitted_ns: u64,
}
impl ThreadReservation {
    pub fn key(&self) -> ObjectKey {
        self.key
    }
    pub fn cpu(&self) -> u16 {
        self.cpu
    }
    pub fn core_generation(&self) -> u64 {
        self.core_generation
    }
    pub fn admitted_ns(&self) -> u64 {
        self.admitted_ns
    }
}
enum Admission {
    Reserved(ThreadReservation),
    Deferred(Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Runnable,
    Blocked,
    Exited,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchReason {
    Minimum,
    Weighted,
    FairRecovery,
    Service,
    // Append: existing diagnostic frames encode the four preceding values.
    Realtime,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dispatch {
    pub sequence: u64,
    pub thread: ObjectKey,
    pub group: ObjectKey,
    pub cpu: u16,
    pub core_generation: u64,
    pub window: u64,
    pub started_ns: u64,
    pub reserved_ns: u64,
    /// Absolute native timer bound: the aligned end, any earlier ordinary
    /// supply end or admitted RT event, less any prepaid completion time.
    /// CPU credit remains `reserved_ns`.
    pub stop_at_ns: u64,
    pub reason: DispatchReason,
    pub waited_ns: u64,
    pub policy_version: u64,
}
/// A real reservation on one current control CPU. It is independent of the
/// business thread table and survives ownership changes until exact settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlCredit {
    pub sequence: u64,
    pub cpu: u16,
    pub core_generation: u64,
    pub window: u64,
    pub started_ns: u64,
    pub reserved_ns: u64,
    pub control_total_ns: u64,
    pub physical_total_ns: u64,
}
/// Completion CPU supply debited by the same owner that issues its paired
/// business dispatch. Fields are private: a caller cannot mint or enlarge it.
/// This is one retained allowance, never a per-window replenishment contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionReservation {
    dispatch_sequence: u64,
    cpu: u16,
    core_generation: u64,
    window: u64,
    reserved_ns: u64,
}
/// Facts supplied by the trusted context owner after checking the exact grant.
/// A failed workload that did enter is still Returned; it must retain unknown
/// CPU cost instead of using a failed business result as proof of no entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStop {
    NotEntered,
    Returned,
}
/// The original business grant and its independently prepaid completion work.
/// Neither receipt may be used to dispatch the original workload a second time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionDispatch {
    dispatch: Dispatch,
    completion: CompletionReservation,
}
impl CompletionDispatch {
    pub const fn dispatch(self) -> Dispatch {
        self.dispatch
    }
    pub const fn completion(self) -> CompletionReservation {
        self.completion
    }
}
/// A single completion interval on the original, confirmed-stopped CPU. The
/// native owner must measure it separately from the frozen business result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionTurn {
    reservation: CompletionReservation,
    started_ns: u64,
}
impl CompletionTurn {
    pub const fn reserved_ns(self) -> u64 {
        self.reservation.reserved_ns
    }
}
#[derive(Clone, Copy)]
struct CompletionDebt {
    reservation: CompletionReservation,
    thread: ObjectKey,
    slot: u8,
    started_ns: Option<u64>,
    // The business debit is final, but only the service's own receipt can
    // publish an RT result. The slot stays immutable until that receipt.
    realtime_entered: bool,
}
#[derive(Clone, Copy)]
struct Group {
    weight: u16,
    stamp: PolicyStamp,
    applied_version: u64,
    applied_ns: u64,
}
impl Group {
    fn weight_at(self, now: u64) -> u16 {
        if self.stamp.live(now) { self.weight } else { 1 }
    }
}
#[derive(Clone, Copy)]
struct Thread {
    spec: ThreadSpec,
    group: usize,
    state: RunState,
    ready_since: u64,
    spent: u64,
    carry_window: u64,
    carry_spent: u64,
    actual: u64,
    last_dispatch: u64,
    realtime: Option<RealtimeState>,
}
#[derive(Clone, Copy)]
struct ActiveDispatch {
    grant: Dispatch,
    // Relocation and removal are fenced until the exact grant settles.
    // A broker CPU may be different from the caller's home CPU.
    home_cpu: u16,
    slot: u8,
    // A stopped context can still owe its exact original accounting receipt.
    // Only the trusted owner's successful stop check can publish this fact.
    stop: Option<ExecutionStop>,
}
/// A physical CPU has one ordinary outstanding reservation, even across layout
/// changes. A paired completion allowance cannot execute until business stops.
#[derive(Clone, Copy)]
enum CpuCredit {
    Business(ActiveDispatch),
    Control(ControlCredit),
}
#[derive(Clone, Copy)]
struct Cpu {
    window: u64,
    spent: u64,
    groups: [u64; MAX_GROUPS],
    credit: Option<CpuCredit>,
    // Independently debited before business starts. Retained after business
    // accounting until its own measured completion, including across windows.
    completion: Option<CompletionDebt>,
    // All assigned slots, including blocked and exited-but-not-removed threads.
    home_slots: Slots,
    control_spent: u64,
    carry_window: u64,
    carry_spent: u64,
    carry_control_spent: u64,
    carry_groups: [u64; MAX_GROUPS],
    quarantine_generation: u64,
    recovery_generation_floor: u64,
    recovery_after: u64,
}
impl Cpu {
    const EMPTY: Self = Self {
        window: u64::MAX,
        spent: 0,
        groups: [0; MAX_GROUPS],
        credit: None,
        completion: None,
        home_slots: Slots::EMPTY,
        control_spent: 0,
        carry_window: u64::MAX,
        carry_spent: 0,
        carry_control_spent: 0,
        carry_groups: [0; MAX_GROUPS],
        quarantine_generation: 0,
        recovery_generation_floor: 0,
        recovery_after: 0,
    };
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedulerStats {
    pub runnable: u16,
    pub dispatches: u64,
    pub fair_recoveries: u64,
    pub actual_ns: u64,
    pub overruns: u64,
    pub quarantine_mask: u64,
    pub maximum_wait_ns: u64,
}
/// Read-only projection of one exact scheduler group incarnation. It carries
/// no admission, dispatch, or policy authority and owns no resource counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupObservation {
    pub group: ObjectKey,
    /// Owner-supplied sampling time; observing never advances scheduler time.
    pub sampled_ns: u64,
    /// Retained members, including blocked and exited-but-not-removed threads.
    pub threads: usize,
    pub runnable: usize,
    /// Effective weight at sampled_ns, including the existing expiry fallback.
    pub current_weight: u16,
    /// Installed policy version, retained even after its weight expires.
    pub weight_version: u64,
}

// Task slot sets are distinct from CPU masks. The owner snapshots a set by
// value before walking it so state transitions can remove the current slot.
// Only valid array indices can be inserted, including in a partial last word.

const WORD_BITS: usize = u64::BITS as usize;
const WORDS: usize = MAX_THREADS.div_ceil(WORD_BITS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Slots([u64; WORDS]);

impl Slots {
    const EMPTY: Self = Self([0; WORDS]);

    fn single(slot: usize) -> Self {
        let mut result = Self::EMPTY;
        result.insert(slot);
        result
    }

    fn insert(&mut self, slot: usize) {
        assert!(slot < MAX_THREADS);
        self.0[slot / WORD_BITS] |= 1 << (slot % WORD_BITS);
    }

    fn remove(&mut self, slot: usize) {
        assert!(slot < MAX_THREADS);
        self.0[slot / WORD_BITS] &= !(1 << (slot % WORD_BITS));
    }

    fn contains(&self, slot: usize) -> bool {
        slot < MAX_THREADS && self.0[slot / WORD_BITS] & (1 << (slot % WORD_BITS)) != 0
    }

    fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// MAX_THREADS is the exhausted sentinel. The owner additionally compares
    /// against the configured prefix before reserving any CPU or receipt.
    fn first_vacant(&self) -> usize {
        for (word, &bits) in self.0.iter().enumerate() {
            if bits != u64::MAX {
                return word * WORD_BITS + bits.trailing_ones() as usize;
            }
        }
        MAX_THREADS
    }

    fn intersection(self, other: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] & other.0[i]))
    }

    fn indices(self) -> impl Iterator<Item = usize> {
        self.0
            .into_iter()
            .enumerate()
            .flat_map(|(word, bits)| indices(bits).map(move |bit| word * WORD_BITS + bit))
    }
}

// The hash table has a power-of-two mask even for partial final bitmap words.
const _: () = assert!(MAX_THREADS <= THREAD_INDEX_EMPTY as usize);

/// At least two open-addressing slots per possible thread. This is a derived index,
/// maintained only under the scheduler's exclusive owner; the thread table
/// remains authoritative and every hit is checked against its full key.
const THREAD_INDEX_SLOTS: usize = (MAX_THREADS * 2).next_power_of_two();
const THREAD_INDEX_EMPTY: u8 = u8::MAX;

fn thread_index_hash(key: ObjectKey) -> usize {
    let mut mixed = key.id ^ key.generation.rotate_left(32);
    mixed ^= mixed >> 30;
    mixed = mixed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed ^= mixed >> 27;
    mixed = mixed.wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^= mixed >> 31;
    (mixed as usize) & (THREAD_INDEX_SLOTS - 1)
}

/// Visit set bits in the same order as a forward table scan.
fn indices(mut mask: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(i)
    })
}

pub struct Scheduler {
    // Immutable after construction: every window roll and budget comparison
    // below reads this one validated relationship.
    profile: SchedulingProfile,
    groups: [Option<Group>; MAX_GROUPS],
    // Groups are append-only. Keep their identities contiguous so control
    // projection does not stride through the much larger policy records for
    // current and exact-lookahead target queries.
    group_keys: [ObjectKey; MAX_GROUPS],
    group_count: u8,
    capacity: TaskCapacity,
    // Observations belong to the original group incarnation, so removing a
    // thread or moving it between CPUs cannot erase completed usage/history.
    telemetry: [GroupTelemetry; MAX_GROUPS],
    // Derived indexes maintained under the same owner gate as the tables.
    // occupied is the disjoint union of all Cpu::home_slots. dispatch_cpus
    // includes outstanding business grants on brokers outside later layouts.
    occupied: Slots,
    dispatch_cpus: u64,
    // Fixed-size open-addressing index for the thread table. Entries are
    // hints only: thread() always checks the full key and incarnation and
    // returns Stale on a miss.
    thread_index: [u8; THREAD_INDEX_SLOTS],
    // Includes paired threads whose business result is already settled but
    // whose completion work still owns the slot and its original identity.
    completion_slots: Slots,
    // A remote receipt can leave a thread carry without a home CPU carry.
    carry_slots: Slots,
    threads: [Option<Thread>; MAX_THREADS],
    // Retained until boot ends. Removing/recreating an RT identity must not
    // create a fresh per-job allowance or revive revoked authority.
    realtime_bindings: [Option<ObjectKey>; MAX_THREADS],
    realtime_live: u8,
    // Startup staging is a one-time phase binding, never a rearm operation.
    realtime_activation_committed: bool,
    cpus: [Cpu; 64],
    // Sticky set of physical ledgers ever opened. Never derive it from a
    // caller's current layout, which may exclude a charged or draining CPU.
    ledger_cpus: u64,
    sequence: u64,
    last_now: u64,
    stats: SchedulerStats,
    #[cfg(feature = "unified-cpu-pool")]
    owners: [Option<OwnerState>; MAX_THREADS],
    #[cfg(feature = "unified-cpu-pool")]
    domain: Option<domain_accounting::DomainAccounting>,
    #[cfg(feature = "unified-cpu-pool")]
    recovery: Option<recovery_accounting::RecoveryAccounting>,
    // Optional F12 window account. The signed owner can attach it at
    // gated publication, after staging and before releasing any grant.
    #[cfg(feature = "unified-cpu-pool")]
    window_admission: Option<WindowAdmission>,
}
const _: () = assert!(core::mem::size_of::<Scheduler>() <= SCHEDULER_METADATA_LIMIT_BYTES);
impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}
impl Scheduler {
    /// Construct a scheduler with the legacy 100 ms window, 90 ms business
    /// ceiling (+10 ms IRQ/maintenance reserve) and 70 ms control ceiling.
    pub const fn new() -> Self {
        Self::new_with_profile(SchedulingProfile::LEGACY)
    }
    /// Construct a scheduler with an explicitly validated window/budget
    /// profile. The profile is fixed for the scheduler's lifetime and drives
    /// every aligned window and budget comparison; there is no setter.
    pub const fn new_with_profile(profile: SchedulingProfile) -> Self {
        Self::new_with_capacity(profile, TaskCapacity::REFERENCE)
    }
    /// Both profiles are fixed for this owner incarnation. All CPUs, including
    /// real-time callers, admit into the same active group and thread tables.
    pub const fn new_with_capacity(profile: SchedulingProfile, capacity: TaskCapacity) -> Self {
        Self {
            profile,
            capacity,
            groups: [None; MAX_GROUPS],
            group_keys: [EMPTY_KEY; MAX_GROUPS],
            group_count: 0,
            telemetry: [GroupTelemetry::EMPTY; MAX_GROUPS],
            occupied: Slots::EMPTY,
            dispatch_cpus: 0,
            thread_index: [THREAD_INDEX_EMPTY; THREAD_INDEX_SLOTS],
            completion_slots: Slots::EMPTY,
            carry_slots: Slots::EMPTY,
            threads: [None; MAX_THREADS],
            realtime_bindings: [None; MAX_THREADS],
            realtime_live: 0,
            realtime_activation_committed: false,
            cpus: [Cpu::EMPTY; 64],
            ledger_cpus: 0,
            sequence: 0,
            last_now: 0,
            stats: SchedulerStats {
                runnable: 0,
                dispatches: 0,
                fair_recoveries: 0,
                actual_ns: 0,
                overruns: 0,
                quarantine_mask: 0,
                maximum_wait_ns: 0,
            },
            #[cfg(feature = "unified-cpu-pool")]
            owners: [const { None }; MAX_THREADS],
            #[cfg(feature = "unified-cpu-pool")]
            domain: None,
            #[cfg(feature = "unified-cpu-pool")]
            recovery: None,
            #[cfg(feature = "unified-cpu-pool")]
            window_admission: None,
        }
    }
    /// Candidate-only accounting snapshot used to preflight an owner-bound
    /// transition without touching this scheduler. The copied owner custody
    /// table is deliberately empty: the preflight runs only the ordinary
    /// settle/relocate accounting transitions, which never inspect owners.
    #[cfg(feature = "unified-cpu-pool")]
    fn accounting_snapshot(&self) -> Self {
        Self {
            profile: self.profile,
            capacity: self.capacity,
            groups: self.groups,
            group_keys: self.group_keys,
            group_count: self.group_count,
            telemetry: self.telemetry,
            occupied: self.occupied,
            dispatch_cpus: self.dispatch_cpus,
            thread_index: self.thread_index,
            completion_slots: self.completion_slots,
            carry_slots: self.carry_slots,
            threads: self.threads,
            realtime_bindings: self.realtime_bindings,
            realtime_live: self.realtime_live,
            realtime_activation_committed: self.realtime_activation_committed,
            cpus: self.cpus,
            ledger_cpus: self.ledger_cpus,
            sequence: self.sequence,
            last_now: self.last_now,
            stats: self.stats,
            owners: [const { None }; MAX_THREADS],
            // Preflight only local changes. Parent grants must remain unique.
            domain: None,
            recovery: None,
            window_admission: self.window_admission.clone(),
        }
    }
    /// The validated window/budget profile in force for this scheduler.
    pub const fn profile(&self) -> SchedulingProfile {
        self.profile
    }
    pub const fn capacity(&self) -> TaskCapacity {
        self.capacity
    }
    fn active_dispatches(&self) -> impl Iterator<Item = &ActiveDispatch> {
        indices(self.dispatch_cpus).filter_map(|cpu| match &self.cpus[cpu].credit {
            Some(CpuCredit::Business(active)) => Some(active),
            _ => None,
        })
    }
    fn install_active(&mut self, grant: Dispatch, home_cpu: u16, slot: usize) {
        let cpu = usize::from(grant.cpu);
        self.cpus[cpu].credit = Some(CpuCredit::Business(ActiveDispatch {
            grant,
            home_cpu,
            slot: slot as u8,
            stop: None,
        }));
        self.dispatch_cpus |= 1 << cpu;
    }
    fn retire_active(&mut self, cpu: usize) {
        self.cpus[cpu].credit = None;
        self.dispatch_cpus &= !(1 << cpu);
    }
    // The private slot is only a lookup hint. Match the entire receipt and
    // the current thread incarnation before changing any accounting.
    fn active_slot(&self, d: &Dispatch) -> Result<usize, Error> {
        let cpu = self.cpus.get(usize::from(d.cpu)).ok_or(Error::Stale)?;
        let Some(CpuCredit::Business(active)) = &cpu.credit else {
            return Err(Error::Stale);
        };
        let i = usize::from(active.slot);
        let t = self.threads[i].as_ref().ok_or(Error::Stale)?;
        if active.grant != *d || t.spec.key != d.thread || t.spec.cpu != active.home_cpu {
            return Err(Error::Stale);
        }
        Ok(i)
    }
    fn completion_debt(
        &self,
        reservation: CompletionReservation,
    ) -> Result<(usize, CompletionDebt), Error> {
        let cpu = usize::from(reservation.cpu);
        let debt = self
            .cpus
            .get(cpu)
            .and_then(|state| state.completion)
            .filter(|debt| debt.reservation == reservation)
            .ok_or(Error::Stale)?;
        let slot = usize::from(debt.slot);
        let thread = self
            .threads
            .get(slot)
            .and_then(Option::as_ref)
            .ok_or(Error::Stale)?;
        if !self.completion_slots.contains(slot)
            || thread.spec.key != debt.thread
            || thread.spec.cpu != reservation.cpu
        {
            return Err(Error::Stale);
        }
        Ok((cpu, debt))
    }
    /// Record a trusted native owner's stop proof without retiring the
    /// original accounting obligation. The callback must check the exact
    /// context/dispatch and cannot wait while the caller holds its owner gate.
    /// Its NotEntered/Returned fact is immutable, including on a failed body.
    /// IRQ delivery, elapsed time or a changed topology is not a stop proof.
    pub fn confirm_dispatch_stopped(
        &mut self,
        reservation: CompletionReservation,
        verify_stop: impl FnOnce(Dispatch) -> Result<ExecutionStop, Error>,
    ) -> Result<(), Error> {
        let (cpu, _) = self.completion_debt(reservation)?;
        let Some(CpuCredit::Business(active)) = &mut self.cpus[cpu].credit else {
            return Err(Error::Stale);
        };
        if active.grant.sequence != reservation.dispatch_sequence
            || active.grant.core_generation != reservation.core_generation
            || active.grant.window != reservation.window
        {
            return Err(Error::Stale);
        }
        if active.stop.is_none() {
            active.stop = Some(verify_stop(active.grant)?);
        }
        Ok(())
    }
    /// Relinquish a provably unused local service interval. The trusted
    /// owner must already hold another paid recovery grant or cancel the
    /// unentered dispatch in the same gate. Never return a started turn.
    /// The stopped business credit, including its immutable stop fact,
    /// remains fenced until independently accounted or cancelled.
    pub fn release_unused_completion(
        &mut self,
        dispatch: Dispatch,
        reservation: CompletionReservation,
    ) -> Result<(), Error> {
        let (cpu, debt) = self.completion_debt(reservation)?;
        if self.active_slot(&dispatch)? != usize::from(debt.slot)
            || dispatch.sequence != reservation.dispatch_sequence
            || usize::from(dispatch.cpu) != cpu
        {
            return Err(Error::Stale);
        }
        if !self.dispatch_stopped(dispatch)? {
            return Err(Error::NotReady);
        }
        if debt.started_ns.is_some() {
            return Err(Error::Busy);
        }
        let c = &mut self.cpus[cpu];
        let spent = c
            .spent
            .checked_sub(reservation.reserved_ns)
            .ok_or(Error::Conflict)?;
        let control = c
            .control_spent
            .checked_sub(reservation.reserved_ns)
            .ok_or(Error::Conflict)?;
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut() {
            window.finish_service(reservation.reserved_ns, 0, dispatch.started_ns)?;
        }
        c.spent = spent;
        c.control_spent = control;
        c.completion = None;
        self.completion_slots.remove(usize::from(debt.slot));
        Ok(())
    }
    /// A read-only distinction between execution custody and accounting debt.
    /// `active()` deliberately continues to expose the original unpaid grant.
    pub fn dispatch_stopped(&self, dispatch: Dispatch) -> Result<bool, Error> {
        self.active_slot(&dispatch)?;
        match self.cpus[usize::from(dispatch.cpu)].credit {
            Some(CpuCredit::Business(active)) => Ok(active.stop.is_some()),
            _ => Err(Error::Stale),
        }
    }
    /// Start the one independently prepaid completion interval. No reserve is
    /// issued here, even after a wall-window change. The original workload is
    /// already stopped, and every normal dispatch remains fenced until both
    /// its receipt and this service interval have settled.
    pub fn begin_completion(
        &mut self,
        execution_cpu: usize,
        reservation: CompletionReservation,
        layout: CpuLayout,
        now: u64,
    ) -> Result<CompletionTurn, Error> {
        let (cpu, debt) = self.completion_debt(reservation)?;
        if execution_cpu != cpu || layout.healthy_mask & (1 << cpu) == 0 {
            return Err(Error::Auth);
        }
        if layout.generation != reservation.core_generation {
            return Err(Error::Stale);
        }
        let Some(CpuCredit::Business(active)) = self.cpus[cpu].credit else {
            return Err(Error::Stale);
        };
        self.active_slot(&active.grant)?;
        if active.grant.sequence != reservation.dispatch_sequence {
            return Err(Error::Stale);
        }
        if active.stop.is_none() {
            return Err(Error::NotReady);
        }
        if debt.started_ns.is_some() {
            return Err(Error::Busy);
        }
        self.time(now)?;
        self.cpus[cpu].completion.as_mut().unwrap().started_ns = Some(now);
        Ok(CompletionTurn {
            reservation,
            started_ns: now,
        })
    }
    /// Account separately measured completion CPU exactly once. Missing or
    /// malformed measurements retain the original full allowance. A known
    /// overrun is charged in full and quarantines the physical CPU; it is
    /// never clipped to its reservation or reported as a successful service.
    pub fn complete_completion(
        &mut self,
        execution_cpu: usize,
        turn: CompletionTurn,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), Error> {
        let profile = self.profile;
        let reservation = turn.reservation;
        let (cpu, debt) = self.completion_debt(reservation)?;
        if execution_cpu != cpu {
            return Err(Error::Auth);
        }
        if debt.started_ns != Some(turn.started_ns) {
            return Err(Error::Stale);
        }
        if self.cpus[cpu].credit.is_some() {
            return Err(Error::Busy);
        }
        if actual_ns == 0 {
            return Err(Error::NotReady);
        }
        if !completion_time_valid(turn.started_ns, finished_ns) {
            return Err(Error::Range);
        }
        let end = reservation
            .window
            .checked_add(1)
            .and_then(|window| window.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        let charged_through = finished_ns.saturating_sub(1).max(turn.started_ns);
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut() {
            window.finish_service(reservation.reserved_ns, actual_ns, charged_through)?;
        }
        let c = &mut self.cpus[cpu];
        c.spent = c
            .spent
            .saturating_sub(reservation.reserved_ns)
            .saturating_add(actual_ns);
        c.control_spent = c
            .control_spent
            .saturating_sub(reservation.reserved_ns)
            .saturating_add(actual_ns);
        let overrun = actual_ns > reservation.reserved_ns
            || c.spent > profile.business_budget_ns()
            || c.control_spent > profile.control_budget_ns();
        c.completion = None;
        self.completion_slots.remove(usize::from(debt.slot));
        self.last_now = self.last_now.max(finished_ns);
        // As for business accounting, preserve real late-window cost even
        // when the original interval also exceeded its own reservation.
        // A measured interval is half-open: an exact end boundary belongs
        // to the preceding window. Equal wall samples can still measure
        // real CPU cost, so never place that cost before the start sample.
        let carry_failed = charged_through >= end
            && self
                .carry_control_completion(cpu, actual_ns, charged_through)
                .is_err();
        // A physical stop, an invalid service sample, or an unfinished
        // service can never acknowledge an RT Sleep or successful exit.
        let t = self.threads[usize::from(debt.slot)]
            .as_mut()
            .ok_or(Error::Stale)?;
        if let Some(rt) = &mut t.realtime {
            if overrun || carry_failed {
                rt.close(RealtimeFailure::Budget);
            }
            rt.publish(t.state, finished_ns, debt.realtime_entered);
        }
        if overrun || carry_failed {
            let c = &mut self.cpus[cpu];
            c.quarantine_generation = c.quarantine_generation.max(reservation.core_generation);
            c.recovery_after = if finished_ns.is_multiple_of(profile.window_ns()) {
                finished_ns
            } else {
                finished_ns.saturating_add(profile.window_ns() - finished_ns % profile.window_ns())
            };
            self.stats.quarantine_mask |= 1 << cpu;
            self.stats.overruns = self.stats.overruns.saturating_add(1);
            return Err(Error::Budget);
        }
        Ok(())
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            for t in self.threads.iter_mut().flatten() {
                if let Some(rt) = &mut t.realtime {
                    rt.close(RealtimeFailure::Clock);
                }
            }
            return Err(Error::Stale);
        }
        self.last_now = now;
        Ok(())
    }
    // A successful recovery retires older placement snapshots for this CPU.
    // This is only a lower bound on the legacy layout generation, not a new
    // topology authority. Exact outstanding receipts are settled separately.
    fn check_recovery_floor(&self, cpu: usize, generation: u64) -> Result<(), Error> {
        if generation < self.cpus[cpu].recovery_generation_floor {
            return Err(Error::Stale);
        }
        Ok(())
    }
    // Staging predates the common publication instant. Recheck the physical
    // generation, isolation state and any attached shared supply together.
    fn check_activation_supply(
        &self,
        slot: usize,
        cpu: usize,
        generation: u64,
        now: u64,
    ) -> Result<(), Error> {
        self.check_recovery_floor(cpu, generation)?;
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_ref() {
            window.validate_activation(slot, now)?;
        }
        #[cfg(not(feature = "unified-cpu-pool"))]
        let _ = (slot, now);
        Ok(())
    }
    fn group(&self, key: ObjectKey) -> Result<usize, Error> {
        self.group_keys[..usize::from(self.group_count)]
            .iter()
            .position(|candidate| *candidate == key)
            .ok_or(Error::Stale)
    }
    fn thread(&self, key: ObjectKey) -> Result<usize, Error> {
        let mut at = thread_index_hash(key);
        for _ in 0..THREAD_INDEX_SLOTS {
            let slot = self.thread_index[at];
            if slot == THREAD_INDEX_EMPTY {
                return Err(Error::Stale);
            }
            let slot = usize::from(slot);
            if self.threads[slot].is_some_and(|t| t.spec.key == key) {
                return Ok(slot);
            }
            at = (at + 1) & (THREAD_INDEX_SLOTS - 1);
        }
        Err(Error::Stale)
    }
    fn thread_index_insert(&mut self, key: ObjectKey, slot: usize) {
        let mut at = thread_index_hash(key);
        loop {
            if self.thread_index[at] == THREAD_INDEX_EMPTY {
                self.thread_index[at] = slot as u8;
                return;
            }
            at = (at + 1) & (THREAD_INDEX_SLOTS - 1);
        }
    }
    /// Remove one live slot from the open-addressing cluster. Entries in the
    /// following cluster are shifted only when their probe path would
    /// otherwise cross the new hole, so lookup and insert work stay bounded
    /// by the load factor instead of rebuilding the whole index on every
    /// task exit.
    fn thread_index_remove(&mut self, slot: usize) {
        let Some(thread) = self.threads[slot] else {
            return;
        };
        let mask = THREAD_INDEX_SLOTS - 1;
        let mut hole = thread_index_hash(thread.spec.key);
        loop {
            if self.thread_index[hole] == slot as u8 {
                break;
            }
            if self.thread_index[hole] == THREAD_INDEX_EMPTY {
                return;
            }
            hole = (hole + 1) & mask;
        }
        let mut probe = (hole + 1) & mask;
        loop {
            let entry = self.thread_index[probe];
            if entry == THREAD_INDEX_EMPTY {
                self.thread_index[hole] = THREAD_INDEX_EMPTY;
                return;
            }
            let other = usize::from(entry);
            if let Some(other_thread) = self.threads[other] {
                let home = thread_index_hash(other_thread.spec.key);
                if (hole.wrapping_sub(home) & mask) < (probe.wrapping_sub(home) & mask) {
                    self.thread_index[hole] = entry;
                    hole = probe;
                }
            }
            probe = (probe + 1) & mask;
        }
    }
    fn threads_in(&self, mask: Slots) -> impl Iterator<Item = &Thread> {
        mask.indices().filter_map(|i| self.threads[i].as_ref())
    }
    fn home_threads(&self, cpu: usize) -> impl Iterator<Item = &Thread> {
        self.threads_in(self.cpus.get(cpu).map_or(Slots::EMPTY, |c| c.home_slots))
    }
    /// Unspent home-CPU promises, including any still-refundable service
    /// grant executing on another CPU. The latter debits the caller's thread
    /// immediately but not the home CPU. Only a settled actual receipt may
    /// reduce that home promise; cancellation or a short receipt can restore it.
    fn remaining_promises(&self, cpu: usize, exclude: Option<ObjectKey>) -> (u64, u64) {
        let (mut budget, minimum) = self
            .home_threads(cpu)
            .filter(|t| Some(t.spec.key) != exclude)
            .fold((0u64, 0u64), |(budget, minimum), t| {
                (
                    budget.saturating_add(t.spec.budget_ns.saturating_sub(t.spent)),
                    minimum.saturating_add(if t.state == RunState::Runnable {
                        t.spec.minimum_ns.saturating_sub(t.spent)
                    } else {
                        0
                    }),
                )
            });
        for active in self.active_dispatches() {
            let d = active.grant;
            if usize::from(active.home_cpu) == cpu
                && d.reason == DispatchReason::Service
                && usize::from(d.cpu) != cpu
                && Some(d.thread) != exclude
            {
                budget = budget.saturating_add(d.reserved_ns);
            }
        }
        (budget, minimum)
    }
    /// Read the existing physical accounts under the scheduler gate. Each
    /// spent amount already includes its pending grants. A remote service
    /// charges the executing CPU once, even if its home CPU leaves the roster.
    pub fn pool_remaining_ns(&self, now: u64) -> Result<u64, Error> {
        if now < self.last_now {
            return Err(Error::Stale);
        }
        let mut free = self.profile.pool_budget_ns();
        for cpu in indices(self.ledger_cpus) {
            let (actual, reserved) = self.cpu_window_usage(cpu, now)?;
            free = free.saturating_sub(actual).saturating_sub(reserved);
        }
        Ok(free)
    }

    /// Protect unspent promises before admitting *additional* work. For a
    /// broker grant the executing ledger already holds the refundable debit.
    /// Project pending rollovers without changing any credit or receipt.
    fn pool_unpromised_ns(&self, now: u64) -> Result<u64, Error> {
        let window = now / self.profile.window_ns();
        let mut free = self.pool_remaining_ns(now)?;
        for t in self.threads_in(self.occupied) {
            let mut spent = if self.cpus[usize::from(t.spec.cpu)].window == window {
                t.spent
            } else {
                0
            };
            if t.carry_window == window {
                spent = spent.saturating_add(t.carry_spent);
            }
            free = free.saturating_sub(t.spec.budget_ns.saturating_sub(spent));
        }
        Ok(free)
    }

    fn roll(&mut self, cpu: usize, now: u64) -> Result<(), Error> {
        let window = now / self.profile.window_ns();
        if self.cpus[cpu].window == window {
            let c = &mut self.cpus[cpu];
            if c.carry_window == window {
                c.spent = c.spent.saturating_add(c.carry_spent);
                c.control_spent = c.control_spent.saturating_add(c.carry_control_spent);
                for (spent, carry) in c.groups.iter_mut().zip(c.carry_groups) {
                    *spent = spent.saturating_add(carry);
                }
                c.carry_window = u64::MAX;
                c.carry_spent = 0;
                c.carry_control_spent = 0;
                c.carry_groups = [0; MAX_GROUPS];
            }
            for i in c.home_slots.intersection(self.carry_slots).indices() {
                let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
                if t.carry_window == window {
                    t.spent = t.spent.saturating_add(t.carry_spent);
                    t.carry_window = u64::MAX;
                    t.carry_spent = 0;
                    self.carry_slots.remove(i);
                }
            }
            return Ok(());
        }
        if self.cpus[cpu].credit.is_some()
            || self.cpus[cpu].completion.is_some()
            || self
                .active_dispatches()
                .any(|a| usize::from(a.home_cpu) == cpu)
        {
            return Err(Error::Busy);
        }
        self.ledger_cpus |= 1u64 << cpu;
        let c = &mut self.cpus[cpu];
        c.window = window;
        if c.carry_window == window {
            c.spent = c.carry_spent;
            c.control_spent = c.carry_control_spent;
            c.groups = c.carry_groups;
        } else {
            c.spent = 0;
            c.control_spent = 0;
            c.groups = [0; MAX_GROUPS];
        }
        if c.carry_window <= window {
            c.carry_window = u64::MAX;
            c.carry_spent = 0;
            c.carry_control_spent = 0;
            c.carry_groups = [0; MAX_GROUPS];
        }
        for i in c.home_slots.indices() {
            let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
            t.spent = if t.carry_window == window {
                t.carry_spent
            } else {
                0
            };
            if t.carry_window <= window {
                t.carry_window = u64::MAX;
                t.carry_spent = 0;
                self.carry_slots.remove(i);
            }
        }
        Ok(())
    }
    /// Retain a late receipt in both ledgers. The grant window already paid
    /// for the work; charging the completion window as well is deliberately
    /// conservative and prevents host scheduling latency from releasing new
    /// guest capacity.
    fn carry_business_completion(
        &mut self,
        cpu: usize,
        thread: usize,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), Error> {
        let profile = self.profile;
        let window = finished_ns / profile.window_ns();
        let (source, group, minimum_ns, budget_ns, old_thread_carry, new_thread_carry) = {
            let t = self.threads[thread].as_mut().ok_or(Error::Stale)?;
            if t.carry_window != window {
                t.carry_window = window;
                t.carry_spent = 0;
            }
            let old = t.carry_spent;
            t.carry_spent = t.carry_spent.saturating_add(actual_ns);
            self.carry_slots.insert(thread);
            (
                usize::from(t.spec.cpu),
                t.group,
                t.spec.minimum_ns,
                t.spec.budget_ns,
                old,
                t.carry_spent,
            )
        };
        let extra = new_thread_carry
            .saturating_sub(minimum_ns)
            .saturating_sub(old_thread_carry.saturating_sub(minimum_ns));
        let c = &mut self.cpus[cpu];
        if c.carry_window != window {
            c.carry_window = window;
            c.carry_spent = 0;
            c.carry_control_spent = 0;
            c.carry_groups = [0; MAX_GROUPS];
        }
        c.carry_spent = c.carry_spent.saturating_add(actual_ns);
        c.carry_groups[group] = c.carry_groups[group].saturating_add(extra);
        if c.carry_spent > profile.business_budget_ns() || new_thread_carry > budget_ns {
            return Err(Error::Budget);
        }
        // Applying may be temporarily blocked by another old-window service
        // receipt. In that case the tagged carry remains pending for the next
        // admissible roll and read-only usage still exposes it.
        let _ = self.roll(cpu, finished_ns);
        if source != cpu {
            let _ = self.roll(source, finished_ns);
        }
        Ok(())
    }

    fn carry_control_completion(
        &mut self,
        cpu: usize,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), Error> {
        let profile = self.profile;
        let window = finished_ns / profile.window_ns();
        let c = &mut self.cpus[cpu];
        if c.carry_window != window {
            c.carry_window = window;
            c.carry_spent = 0;
            c.carry_control_spent = 0;
            c.carry_groups = [0; MAX_GROUPS];
        }
        c.carry_spent = c.carry_spent.saturating_add(actual_ns);
        c.carry_control_spent = c.carry_control_spent.saturating_add(actual_ns);
        if c.carry_spent > profile.business_budget_ns()
            || c.carry_control_spent > profile.control_budget_ns()
        {
            return Err(Error::Budget);
        }
        let _ = self.roll(cpu, finished_ns);
        Ok(())
    }
    pub fn register_group(&mut self, key: ObjectKey) -> Result<(), Error> {
        valid_key(key)?;
        let count = usize::from(self.group_count);
        if self.group_keys[..count]
            .iter()
            .any(|candidate| candidate.id == key.id)
        {
            return Err(Error::Exists);
        }
        if count >= self.capacity.groups() {
            return Err(Error::Capacity);
        }
        self.groups[count] = Some(Group {
            weight: 1,
            stamp: UNSET,
            applied_version: 0,
            applied_ns: 0,
        });
        self.group_keys[count] = key;
        self.group_count = self.group_count.checked_add(1).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub fn install_weight(
        &mut self,
        key: ObjectKey,
        weight: u16,
        stamp: PolicyStamp,
        now: u64,
    ) -> Result<(), Error> {
        self.set_weight(key, weight, stamp, now, now)
    }

    /// Use the protected publication time for admission while the scheduler
    /// records the actual installation time. Publication never extends TTL.
    pub fn install_published_weight(
        &mut self,
        key: ObjectKey,
        weight: u16,
        stamp: PolicyStamp,
        published_ns: u64,
        now: u64,
    ) -> Result<(), Error> {
        if published_ns > now {
            return Err(Error::Range);
        }
        if !stamp.live(now) {
            return Err(Error::Expired);
        }
        self.set_weight(key, weight, stamp, published_ns, now)
    }

    fn set_weight(
        &mut self,
        key: ObjectKey,
        weight: u16,
        stamp: PolicyStamp,
        admitted_ns: u64,
        now: u64,
    ) -> Result<(), Error> {
        self.time(now)?;
        Action::CpuWeight(weight).validate()?;
        let i = self.group(key)?;
        let g = self.groups[i].as_mut().ok_or(Error::Stale)?;
        g.stamp.accepts(stamp, admitted_ns)?;
        if stamp.version == g.stamp.version && weight != g.weight {
            return Err(Error::Conflict);
        }
        g.stamp = stamp;
        g.weight = weight;
        Ok(())
    }
    /// Reserve actual scheduling capacity before the owner acquires task,
    /// memory, or capability custody. `None` leaves no thread reservation and
    /// permits the same queued request to wait within its original deadline.
    pub fn prepare_admission(
        &mut self,
        spec: ThreadSpec,
        layout: CpuLayout,
        now: u64,
    ) -> Result<Option<ThreadReservation>, Error> {
        match self.admit_inner(spec, layout, now, true)? {
            Admission::Reserved(reservation) => Ok(Some(reservation)),
            Admission::Deferred(_) => Ok(None),
        }
    }
    pub fn admit(&mut self, spec: ThreadSpec, layout: CpuLayout, now: u64) -> Result<(), Error> {
        match self.admit_inner(spec, layout, now, true)? {
            Admission::Reserved(_) => Ok(()),
            Admission::Deferred(error) => Err(error),
        }
    }
    fn admit_inner(
        &mut self,
        spec: ThreadSpec,
        layout: CpuLayout,
        now: u64,
        ordinary: bool,
    ) -> Result<Admission, Error> {
        #[cfg(not(feature = "unified-cpu-pool"))]
        let _ = ordinary;
        let profile = self.profile;
        self.time(now)?;
        valid_key(spec.key)?;
        if self
            .realtime_bindings
            .iter()
            .flatten()
            .any(|k| k.id == spec.key.id)
        {
            return Err(Error::Stale);
        }
        let group = self.group(spec.group)?;
        let cpu = usize::from(spec.cpu);
        if !layout.permits(cpu) || spec.allowed_mask & (1u64 << cpu) == 0 {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(cpu, layout.generation)?;
        // Permanent request/identity failures cannot be hidden by temporary
        // pressure on an otherwise usable CPU.
        if spec.budget_ns == 0
            || spec.budget_ns > profile.business_budget_ns()
            || spec.budget_ns > profile.pool_budget_ns()
            || spec.minimum_ns > spec.budget_ns
        {
            return Err(Error::Budget);
        }
        if self
            .threads_in(self.occupied)
            .any(|t| t.spec.key.id == spec.key.id)
        {
            return Err(Error::Exists);
        }
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if self.control_active(cpu).is_some() || self.cpus[cpu].completion.is_some() {
            return Ok(Admission::Deferred(Error::Busy));
        }
        match self.roll(cpu, now) {
            Ok(()) => {}
            // An outstanding exact credit must be settled by its actual owner.
            Err(Error::Busy) => return Ok(Admission::Deferred(Error::Busy)),
            Err(error) => return Err(error),
        }
        let pool_available = self
            .threads_in(self.occupied)
            .fold(profile.pool_budget_ns(), |free, t| {
                free.saturating_sub(t.spec.budget_ns)
            });
        if spec.budget_ns > pool_available
            || self.committed_ns(cpu) > profile.business_budget_ns() - spec.budget_ns
        {
            // Live thread promises are released only by real removal. Unlike
            // the retained spawn receipt table, this occupancy can clear.
            return Ok(Admission::Deferred(Error::Capacity));
        }
        if spec.budget_ns > self.pool_unpromised_ns(now)? {
            return Ok(Admission::Deferred(Error::Budget));
        }
        let (remaining, minimum) = self.remaining_promises(cpu, None);
        if self.cpus[cpu]
            .spent
            .saturating_add(remaining)
            .saturating_add(spec.budget_ns)
            > profile.business_budget_ns()
        {
            return Ok(Admission::Deferred(Error::Budget));
        }
        // Prepaid CPU time is not a completed execution receipt. Do not sell
        // the same wall-window tail to a new minimum while a slice is active.
        let active = self.active(cpu).map_or(0, |d| d.reserved_ns);
        if active
            .saturating_add(minimum)
            .saturating_add(spec.minimum_ns)
            > profile.window_ns() - now % profile.window_ns()
        {
            return Ok(Admission::Deferred(Error::Budget));
        }
        let i = self.occupied.first_vacant();
        if i >= self.capacity.threads() {
            return Ok(Admission::Deferred(Error::Capacity));
        }
        // Optional F12 window gate: `WindowLedger::admit` returns the same
        // S + U + F_new <= C_W^lo and R_close checks the pure model uses.
        // It is an extra condition; all existing profile and pool checks
        // above still apply and default schedulers keep a None gate.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && window.covers(ordinary)
            && let Err(error) = window.admit(now, i, spec.budget_ns)
        {
            return Ok(Admission::Deferred(error));
        }
        let admitted_key = spec.key;
        self.threads[i] = Some(Thread {
            spec,
            group,
            state: RunState::Runnable,
            ready_since: now,
            spent: 0,
            carry_window: u64::MAX,
            carry_spent: 0,
            actual: 0,
            last_dispatch: 0,
            realtime: None,
        });
        self.occupied.insert(i);
        self.cpus[cpu].home_slots.insert(i);
        self.thread_index_insert(admitted_key, i);
        Ok(Admission::Reserved(ThreadReservation {
            key: spec.key,
            cpu: spec.cpu,
            core_generation: layout.generation,
            admitted_ns: now,
        }))
    }
    pub fn set_runnable(&mut self, key: ObjectKey, ready: bool, now: u64) -> Result<(), Error> {
        self.time(now)?;
        let i = self.thread(key)?;
        if self.completion_slots.contains(i)
            || self.active_dispatches().any(|a| a.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        if t.state == RunState::Exited {
            return Err(Error::Stale);
        }
        if ready && t.state != RunState::Runnable {
            self.telemetry[t.group].record_wakeup();
            t.ready_since = now;
            if let Some(rt) = &mut t.realtime {
                rt.wake();
            }
        }
        t.state = if ready {
            RunState::Runnable
        } else {
            RunState::Blocked
        };
        Ok(())
    }
    pub fn remove(&mut self, key: ObjectKey) -> Result<(), Error> {
        let i = self.thread(key)?;
        let t = self.threads[i].ok_or(Error::Stale)?;
        if self.completion_slots.contains(i)
            || self.active_dispatches().any(|a| a.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        // Removing a tracked thread cancels only its still-unconsumed
        // window promise (P→F); the window's already consumed S stays put.
        // The Busy checks above prove that no active reservation remains.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut() {
            window.remove_thread(i)?;
        }
        // CPU/group spending survives slot reuse. Exit never creates free credit.
        self.thread_index_remove(i);
        self.threads[i] = None;
        self.cpus[usize::from(t.spec.cpu)].home_slots.remove(i);
        self.occupied.remove(i);
        self.carry_slots.remove(i);
        if t.realtime.is_some() {
            self.realtime_live -= 1;
        }
        Ok(())
    }
    pub fn dispatch(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
    ) -> Result<Option<Dispatch>, Error> {
        self.dispatch_with_window_headroom(cpu, layout, now, maximum_ns, 0)
    }
    /// Dispatch only when the current aligned window still contains the
    /// caller's complete wall-time execution envelope. Deferral leaves no
    /// reservation behind; CPU-time credit is still bounded independently by
    /// `maximum_ns` and the admitted thread budget.
    pub fn dispatch_with_window_headroom(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
    ) -> Result<Option<Dispatch>, Error> {
        self.dispatch_inner(cpu, layout, now, maximum_ns, headroom_ns, 0)
    }
    /// Prepay completion before the original business body may enter. Both
    /// debits use this scheduler's existing physical ledger; completion also
    /// consumes the existing control ceiling and cannot displace any unspent
    /// admitted thread promise. A full 90 ms business commitment leaves no
    /// room for this extra obligation, so that case defers without a debit.
    ///
    /// `headroom_ns` covers the complete caller-supplied wall envelope. The
    /// business stop bound additionally leaves `completion_ns` before the
    /// window end. Native timer/stop proof and measured CPU intervals remain
    /// the trusted executor's duties; this API does not itself run a task.
    /// An earlier RT event also bounds the pair. The RT receipt is published
    /// at service settlement, never at the earlier architectural stop.
    pub fn dispatch_with_completion_reserve(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
        completion_ns: u64,
    ) -> Result<Option<CompletionDispatch>, Error> {
        // The paired business grant must have at least one nanosecond.
        if completion_ns == 0
            || completion_ns > self.profile.control_budget_ns()
            || completion_ns >= self.profile.pool_budget_ns()
        {
            return Err(Error::Range);
        }
        self.dispatch_inner(cpu, layout, now, maximum_ns, headroom_ns, completion_ns)
            .map(|dispatch| {
                dispatch.map(|dispatch| CompletionDispatch {
                    dispatch,
                    // Installed atomically with the original grant below.
                    completion: self.cpus[cpu].completion.unwrap().reservation,
                })
            })
    }
    fn dispatch_inner(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
        completion_ns: u64,
    ) -> Result<Option<Dispatch>, Error> {
        let profile = self.profile;
        self.time(now)?;
        if !layout.permits(cpu) {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(cpu, layout.generation)?;
        if maximum_ns == 0 || headroom_ns > profile.window_ns() {
            return Err(Error::Range);
        }
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if self.cpus[cpu].credit.is_some() || self.cpus[cpu].completion.is_some() {
            return Err(Error::Busy);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if self.recovery_cpu_blocked(cpu) {
            return Err(Error::Busy);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(domain) = self.domain.as_ref() {
            if completion_ns != 0 || self.home_threads(cpu).any(|t| t.realtime.is_some()) {
                return Err(Error::Unsupported);
            }
            domain.preflight_dispatch(cpu, layout.generation)?;
            if self.recovery_holds_other_window(now) {
                return Err(Error::Busy);
            }
        }
        #[cfg(feature = "unified-cpu-pool")]
        let stats_before_attach = self.stats;
        self.roll(cpu, now)?;
        self.refresh_realtime(cpu, layout.generation, now);
        let realtime_event = self.realtime_event(cpu);
        if profile.window_ns() - now % profile.window_ns() < headroom_ns {
            return Ok(None);
        }
        // This is the per-CPU scheduling ceiling, not a second grant. Every
        // dispatch below is additionally bounded by the one parent aggregate
        // (`SchedulingProfile::parent_budget_ns`, read through
        // `pool_remaining_ns` / `pool_unpromised_ns`); the smaller wins.
        if self.cpus[cpu].spent >= profile.business_budget_ns() {
            return Ok(None);
        }
        if completion_ns != 0 {
            if completion_ns > self.pool_unpromised_ns(now)? {
                return Ok(None);
            }
            let (promised, _) = self.remaining_promises(cpu, None);
            if self.cpus[cpu]
                .spent
                .saturating_add(promised)
                .saturating_add(completion_ns)
                > profile.business_budget_ns()
                || self.cpus[cpu].control_spent.saturating_add(completion_ns)
                    > profile.control_budget_ns()
            {
                return Ok(None);
            }
        }
        let outstanding_minimum = if self.realtime_live == 0 {
            0
        } else {
            self.remaining_promises(cpu, None).1
        };
        let wall_remaining =
            (profile.window_ns() - now % profile.window_ns()).saturating_sub(completion_ns);
        let physical_remaining = (profile.business_budget_ns() - self.cpus[cpu].spent)
            .min(self.pool_remaining_ns(now)?)
            .saturating_sub(completion_ns);
        // Preserve the same strict tiers and tie breaks without separate
        // scans to discover whether any minimum or overdue thread exists.
        let mut chosen: Option<(usize, u8)> = None;
        for i in self.cpus[cpu].home_slots.indices() {
            let t = self.threads[i].as_ref().ok_or(Error::Stale)?;
            // The index only narrows the search. Placement remains authoritative.
            if usize::from(t.spec.cpu) != cpu {
                return Err(Error::Stale);
            }
            if t.state != RunState::Runnable
                || t.spent >= t.spec.budget_ns
                || t.realtime.as_ref().is_some_and(|rt| !rt.ready())
            {
                continue;
            }
            // A longer supply window can outlive a profile roll. A thread
            // with no remaining promise must not block an eligible peer.
            #[cfg(feature = "unified-cpu-pool")]
            if let Some(window) = &self.window_admission
                && window.covers(t.realtime.is_none())
                && window.remaining_promise(i) == 0
            {
                continue;
            }
            // Soft priority cannot displace an already admitted minimum.
            // Skip this candidate when all remaining wall/CPU supply is
            // needed by peers, then continue selecting their minimum work.
            if t.realtime.is_some() {
                let own_minimum = t.spec.minimum_ns.saturating_sub(t.spent);
                let peer_minimum = outstanding_minimum.saturating_sub(own_minimum);
                if wall_remaining <= peer_minimum || physical_remaining <= peer_minimum {
                    continue;
                }
            }
            let rank = if t.realtime.is_some() {
                0
            } else if t.spent < t.spec.minimum_ns {
                1
            } else if now.saturating_sub(t.ready_since) >= profile.fair_wait_ns() {
                2
            } else {
                3
            };
            let Some((previous, previous_rank)) = chosen else {
                chosen = Some((i, rank));
                continue;
            };
            let p = self.threads[previous].as_ref().ok_or(Error::Stale)?;
            let prefer = if rank != previous_rank {
                rank < previous_rank
            } else if rank == 0 {
                (
                    core::cmp::Reverse(t.realtime.as_ref().unwrap().priority()),
                    t.last_dispatch,
                    t.spec.key.id,
                ) < (
                    core::cmp::Reverse(p.realtime.as_ref().unwrap().priority()),
                    p.last_dispatch,
                    p.spec.key.id,
                )
            } else if rank <= 2 {
                // Within either deterministic tier, give each runnable peer
                // an opportunity before retrying one already selected. Keep
                // ready_since unchanged on cancellation or no-work settlement:
                // it still measures real wait. Minimums still precede recovery
                // and both precede weighted surplus.
                (t.last_dispatch, t.ready_since, t.spec.key.id)
                    < (p.last_dispatch, p.ready_since, p.spec.key.id)
            } else {
                let weight = |index: usize| {
                    self.groups[index].map_or(1, |g| if g.stamp.live(now) { g.weight } else { 1 })
                };
                let left = u128::from(self.cpus[cpu].groups[t.group]) * u128::from(weight(p.group));
                let right =
                    u128::from(self.cpus[cpu].groups[p.group]) * u128::from(weight(t.group));
                (left, t.last_dispatch, t.spec.key.id) < (right, p.last_dispatch, p.spec.key.id)
            };
            if prefer {
                chosen = Some((i, rank));
            }
        }
        let Some((i, rank)) = chosen else {
            return Ok(None);
        };
        let minimum = rank == 1;
        let guard = rank == 2;
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        let end = (now / profile.window_ns())
            .checked_add(1)
            .and_then(|w| w.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        #[cfg(feature = "unified-cpu-pool")]
        let (end, maximum_ns) = match &self.window_admission {
            Some(window) if window.covers(t.realtime.is_none()) => {
                window.dispatch_bounds(i, now, end, headroom_ns, maximum_ns)
            }
            _ => (end, maximum_ns),
        };
        let stop_at_ns = end.min(realtime_event).saturating_sub(completion_ns);
        let mut reserved = maximum_ns
            .min(stop_at_ns.saturating_sub(now))
            .min(physical_remaining)
            .min(t.spec.budget_ns - t.spent)
            .min(
                t.realtime
                    .as_ref()
                    .map_or(u64::MAX, RealtimeState::remaining),
            );
        if rank == 0 {
            let own_minimum = t.spec.minimum_ns.saturating_sub(t.spent);
            let peer_minimum = outstanding_minimum.saturating_sub(own_minimum);
            reserved = reserved
                .min(wall_remaining.saturating_sub(peer_minimum))
                .min(physical_remaining.saturating_sub(peer_minimum));
        }
        if minimum {
            reserved = reserved.min(t.spec.minimum_ns - t.spent);
        }
        if reserved == 0 {
            return Ok(None);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Overflow)?;
        let dispatch = Dispatch {
            sequence,
            thread: t.spec.key,
            group: t.spec.group,
            cpu: t.spec.cpu,
            core_generation: layout.generation,
            window: now / profile.window_ns(),
            started_ns: now,
            reserved_ns: reserved,
            stop_at_ns,
            reason: if rank == 0 {
                DispatchReason::Realtime
            } else if minimum {
                DispatchReason::Minimum
            } else if guard {
                DispatchReason::FairRecovery
            } else {
                DispatchReason::Weighted
            },
            waited_ns: now.saturating_sub(t.ready_since),
            // Only the weighted surplus tier actually selects by group weight.
            policy_version: if rank == 3 {
                self.groups[t.group]
                    .filter(|g| g.stamp.live(now))
                    .map_or(0, |g| g.stamp.version)
            } else {
                0
            },
        };
        // Move the selected promise into active and prepay any shared
        // completion before publishing either grant. The domain adapter
        // rejects paired dispatches before selection.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && window.covers(t.realtime.is_none())
            && !window.activate_pair(i, reserved, completion_ns)?
        {
            return Ok(None);
        }
        self.stats.maximum_wait_ns = self.stats.maximum_wait_ns.max(dispatch.waited_ns);
        let old_extra = t.spent.saturating_sub(t.spec.minimum_ns);
        t.spent += reserved;
        t.last_dispatch = sequence;
        self.cpus[cpu].spent += reserved + completion_ns;
        self.cpus[cpu].groups[t.group] += t.spent.saturating_sub(t.spec.minimum_ns) - old_extra;
        let home_cpu = t.spec.cpu;
        if completion_ns != 0 {
            self.cpus[cpu].control_spent += completion_ns;
            self.cpus[cpu].completion = Some(CompletionDebt {
                reservation: CompletionReservation {
                    dispatch_sequence: sequence,
                    cpu: cpu as u16,
                    core_generation: layout.generation,
                    window: dispatch.window,
                    reserved_ns: completion_ns,
                },
                thread: dispatch.thread,
                slot: i as u8,
                started_ns: None,
                realtime_entered: false,
            });
            self.completion_slots.insert(i);
        }
        self.install_active(dispatch, home_cpu, i);
        self.sequence = sequence;
        self.stats.dispatches = self.stats.dispatches.saturating_add(1);
        if guard {
            self.stats.fair_recoveries = self.stats.fair_recoveries.saturating_add(1);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if self.domain.is_some()
            && let Err(error) = self.attach_parent_turn(dispatch, now)
        {
            // The task has not run. Return its local reservation before
            // reporting that the parent could not grant this dispatch.
            self.cancel_unstarted_local(dispatch, now)?;
            self.stats = stats_before_attach;
            return Err(error);
        }
        Ok(Some(dispatch))
    }
    /// A trusted kernel service may execute a blocked caller's syscall on a
    /// broker CPU without migrating its user context or lending its affinity.
    /// Actual time is charged once to that physical CPU and once to the caller's
    /// thread budget. Existing broker-thread promises retain their full credit.
    pub fn dispatch_service(
        &mut self,
        caller: ObjectKey,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
    ) -> Result<Option<Dispatch>, Error> {
        #[cfg(feature = "unified-cpu-pool")]
        if self.domain.is_some() {
            return Err(Error::Unsupported);
        }
        let profile = self.profile;
        self.time(now)?;
        let i = self.thread(caller)?;
        let t = self.threads[i].ok_or(Error::Stale)?;
        let source = usize::from(t.spec.cpu);
        if !layout.permits(cpu) || !layout.permits(source) {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(source, layout.generation)?;
        self.check_recovery_floor(cpu, layout.generation)?;
        if t.state != RunState::Blocked {
            return Err(Error::Conflict);
        }
        if maximum_ns == 0 {
            return Err(Error::Range);
        }
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if self.cpus[cpu].credit.is_some()
            || self.cpus[cpu].completion.is_some()
            || self.completion_slots.contains(i)
            || self.active_dispatches().any(|a| a.grant.thread == caller)
        {
            return Err(Error::Busy);
        }
        self.roll(source, now)?;
        self.roll(cpu, now)?;
        self.refresh_realtime(source, layout.generation, now);
        if cpu != source {
            self.refresh_realtime(cpu, layout.generation, now);
        }
        let realtime_event = self.realtime_event(cpu).min(self.realtime_event(source));
        let (protected, minimum) = self.remaining_promises(cpu, Some(caller));
        let physical = profile
            .business_budget_ns()
            .saturating_sub(self.cpus[cpu].spent)
            .saturating_sub(protected)
            .min(self.pool_remaining_ns(now)?);
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        let end = (now / profile.window_ns())
            .checked_add(1)
            .and_then(|w| w.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        #[cfg(feature = "unified-cpu-pool")]
        let (end, maximum_ns) = match &self.window_admission {
            Some(window) if window.covers(t.realtime.is_none()) => {
                window.dispatch_bounds(i, now, end, 0, maximum_ns)
            }
            _ => (end, maximum_ns),
        };
        let stop_at_ns = end.min(realtime_event);
        let reserved = maximum_ns
            .min(physical)
            .min(stop_at_ns.saturating_sub(now).saturating_sub(minimum))
            .min(t.spec.budget_ns.saturating_sub(t.spent))
            .min(
                t.realtime
                    .as_ref()
                    .map_or(u64::MAX, RealtimeState::remaining),
            );
        if reserved == 0 {
            return Ok(None);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Overflow)?;
        let d = Dispatch {
            sequence,
            thread: caller,
            group: t.spec.group,
            cpu: cpu as u16,
            core_generation: layout.generation,
            window: now / profile.window_ns(),
            started_ns: now,
            reserved_ns: reserved,
            stop_at_ns,
            reason: DispatchReason::Service,
            waited_ns: 0,
            // Explicit syscall service did not choose an AI group weight.
            policy_version: 0,
        };
        // Broker service still consumes the caller's already admitted
        // thread promise. Move the same reservation into active
        // before recording the service credit.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && window.covers(t.realtime.is_none())
        {
            window.activate_dispatch(i, reserved)?;
        }
        let extra = t.spent.saturating_sub(t.spec.minimum_ns);
        t.spent += reserved;
        t.last_dispatch = sequence;
        self.cpus[cpu].spent += reserved;
        self.cpus[cpu].groups[t.group] += t.spent.saturating_sub(t.spec.minimum_ns) - extra;
        let home_cpu = t.spec.cpu;
        self.install_active(d, home_cpu, i);
        self.sequence = sequence;
        self.stats.dispatches = self.stats.dispatches.saturating_add(1);
        Ok(Some(d))
    }
    /// Reserve a complete non-preemptible service segment. A partial tail is
    /// refunded before returning and never authorizes execution of the body.
    pub fn dispatch_service_exact(
        &mut self,
        caller: ObjectKey,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        required_ns: u64,
    ) -> Result<Option<Dispatch>, Error> {
        let i = self.thread(caller)?;
        if self.threads[i].ok_or(Error::Stale)?.spec.budget_ns < required_ns {
            return Err(Error::Budget);
        }
        let Some(d) = self.dispatch_service(caller, cpu, layout, now, required_ns)? else {
            return Ok(None);
        };
        if d.reserved_ns != required_ns {
            // This API has not entered any service body. Its unused partial
            // reservation is not an entered zero-measurement RT receipt.
            self.settle_dispatch(d, 0, RunState::Blocked, now, false)?;
            return Ok(None);
        }
        Ok(Some(d))
    }
    pub fn resize_dispatch(&mut self, d: Dispatch, reserved_ns: u64) -> Result<Dispatch, Error> {
        #[cfg(feature = "unified-cpu-pool")]
        if self.domain.is_some() {
            return Err(Error::Unsupported);
        }
        let profile = self.profile;
        let cpu = usize::from(d.cpu);
        let i = self.active_slot(&d)?;
        if self.cpus[cpu].completion.is_some()
            || matches!(
                self.cpus[cpu].credit,
                Some(CpuCredit::Business(ActiveDispatch { stop: Some(_), .. }))
            )
        {
            return Err(Error::Busy);
        }
        if reserved_ns == 0 {
            return Err(Error::Range);
        }
        if reserved_ns > d.reserved_ns
            && (self.last_now / profile.window_ns() != d.window
                || reserved_ns - d.reserved_ns > self.pool_remaining_ns(self.last_now)?)
        {
            return Err(Error::Budget);
        }
        let (peer_budget, peer_minimum) = self.remaining_promises(cpu, Some(d.thread));
        let protected = if d.reason == DispatchReason::Service {
            peer_budget
        } else {
            0
        };
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        let base = t.spent.checked_sub(d.reserved_ns).ok_or(Error::Conflict)?;
        let cpu_base = self.cpus[cpu]
            .spent
            .checked_sub(d.reserved_ns)
            .ok_or(Error::Conflict)?;
        let end = d
            .window
            .checked_add(1)
            .and_then(|w| w.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        if reserved_ns > t.spec.budget_ns.saturating_sub(base)
            || reserved_ns
                > t.realtime
                    .as_ref()
                    .map_or(u64::MAX, RealtimeState::remaining)
            || reserved_ns
                > profile
                    .business_budget_ns()
                    .saturating_sub(cpu_base)
                    .saturating_sub(protected)
            || reserved_ns > end.saturating_sub(d.started_ns)
            || reserved_ns > d.stop_at_ns.saturating_sub(d.started_ns)
        {
            return Err(Error::Budget);
        }
        // Enlargement must not displace another runnable minimum. Count
        // the proposed full grant and any remaining minimum of its owner,
        // using the latest known time without assuming partial execution.
        // Shrinking an existing credit is not a new commitment.
        if reserved_ns > d.reserved_ns {
            let own_minimum = if t.state == RunState::Runnable {
                t.spec
                    .minimum_ns
                    .saturating_sub(base.saturating_add(reserved_ns))
            } else {
                0
            };
            let minimum = peer_minimum.saturating_add(own_minimum);
            if reserved_ns.saturating_add(minimum)
                > end.saturating_sub(d.started_ns.max(self.last_now))
                || (d.reason != DispatchReason::Service
                    && cpu_base.saturating_add(reserved_ns).saturating_add(minimum)
                        > profile.business_budget_ns())
            {
                return Err(Error::Budget);
            }
        }
        // The in-flight dispatch's window reservation must shrink or grow by
        // the same delta. The window scope is fixed at construction.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && window.covers(t.realtime.is_none())
        {
            window.resize_dispatch(i, d.reserved_ns, reserved_ns, self.last_now)?;
        }
        let extra = t
            .spent
            .saturating_sub(t.spec.minimum_ns)
            .saturating_sub(base.saturating_sub(t.spec.minimum_ns));
        t.spent = base + reserved_ns;
        self.cpus[cpu].spent = cpu_base + reserved_ns;
        self.cpus[cpu].groups[t.group] = self.cpus[cpu].groups[t.group]
            .saturating_sub(extra)
            .saturating_add(
                t.spent
                    .saturating_sub(t.spec.minimum_ns)
                    .saturating_sub(base.saturating_sub(t.spec.minimum_ns)),
            );
        let next = Dispatch { reserved_ns, ..d };
        let home_cpu = t.spec.cpu;
        self.install_active(next, home_cpu, i);
        Ok(next)
    }
    /// Refund a dispatch that was selected but never entered execution. This
    /// is distinct from completion: a vCPU may be descheduled after selection,
    /// so an expired, wholly unused credit must not be reported as executed
    /// across its aligned window. The caller must still own the exact active
    /// dispatch and prove that no task body ran before using this operation.
    pub fn cancel_unstarted(&mut self, d: Dispatch, now: u64) -> Result<(), Error> {
        #[cfg(feature = "unified-cpu-pool")]
        if self.domain.is_some() {
            return self.rollback_unstarted_dispatch(d, now);
        }
        self.cancel_unstarted_local(d, now)
    }

    fn cancel_unstarted_local(&mut self, d: Dispatch, now: u64) -> Result<(), Error> {
        self.time(now)?;
        let cpu = usize::from(d.cpu);
        let i = self.active_slot(&d)?;
        if self.cpus[cpu].completion.is_some()
            || matches!(
                self.cpus[cpu].credit,
                Some(CpuCredit::Business(ActiveDispatch {
                    stop: Some(ExecutionStop::Returned),
                    ..
                }))
            )
        {
            return Err(Error::Busy);
        }
        if now < d.started_ns {
            return Err(Error::Range);
        }
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        let base = t.spent.checked_sub(d.reserved_ns).ok_or(Error::Conflict)?;
        let cpu_base = self.cpus[cpu]
            .spent
            .checked_sub(d.reserved_ns)
            .ok_or(Error::Conflict)?;
        let extra = t
            .spent
            .saturating_sub(t.spec.minimum_ns)
            .saturating_sub(base.saturating_sub(t.spec.minimum_ns));
        // A dispatch that is proven not to have entered returns its window
        // active-unconsumed reservation to the thread's promise; no S is
        // charged and the thread can still be dispatched again.
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && window.covers(t.realtime.is_none())
        {
            window.release_unstarted(i, d.reserved_ns)?;
        }
        t.spent = base;
        self.cpus[cpu].spent = cpu_base;
        self.cpus[cpu].groups[t.group] = self.cpus[cpu].groups[t.group].saturating_sub(extra);
        self.retire_active(cpu);
        Ok(())
    }
    pub fn complete(
        &mut self,
        d: Dispatch,
        actual_ns: u64,
        state: RunState,
        finished_ns: u64,
    ) -> Result<(), Error> {
        self.settle_dispatch(d, actual_ns, state, finished_ns, true)
    }

    /// Charge the entire dispatch, including setup and exit. Only a dispatch
    /// that actually ran its workload can acknowledge the selected policy.
    /// An RT zero-cost refund requires the caller to prove no entry; a failed
    /// entered turn with an unknown/zero clock must retain its reservation.
    pub fn settle_dispatch(
        &mut self,
        d: Dispatch,
        actual_ns: u64,
        state: RunState,
        finished_ns: u64,
        ran_workload: bool,
    ) -> Result<(), Error> {
        let profile = self.profile;
        let cpu = usize::from(d.cpu);
        let i = self.active_slot(&d)?;
        let Some(CpuCredit::Business(active)) = self.cpus[cpu].credit else {
            return Err(Error::Stale);
        };
        let stop = active.stop;
        let completion_started = if let Some(debt) = self.cpus[cpu].completion {
            stop.ok_or(Error::NotReady)?;
            Some(debt.started_ns.ok_or(Error::NotReady)?)
        } else {
            None
        };
        if stop == Some(ExecutionStop::NotEntered) && ran_workload {
            return Err(Error::Conflict);
        }
        let t = self.threads[i].as_mut().ok_or(Error::Stale)?;
        #[cfg(feature = "unified-cpu-pool")]
        let ordinary = t.realtime.is_none();
        if !completion_time_valid(d.started_ns, finished_ns)
            || completion_started.is_some_and(|start| finished_ns > start)
        {
            if let Some(rt) = &mut t.realtime {
                rt.close(RealtimeFailure::Clock);
            }
            return Err(Error::Range);
        }
        // An entered paired turn or RT workload with no measured CPU is an
        // unknown receipt. A failed business result cannot prove no entry.
        // Hold the exact reservation instead of returning spendable credit.
        if actual_ns == 0
            && (stop == Some(ExecutionStop::Returned) || (ran_workload && t.realtime.is_some()))
        {
            if let Some(rt) = &mut t.realtime {
                rt.close(RealtimeFailure::Clock);
            }
            return Err(Error::NotReady);
        }
        let end = d
            .window
            .checked_add(1)
            .and_then(|w| w.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        let charged_through = finished_ns.saturating_sub(1).max(d.started_ns);
        // Stage the F12 window settlement on a copy before any physical
        // debit. A model refusal returns the existing error with the window
        // account untouched; the copy is committed only with the real charge
        // below (including a measured overrun, which still returns Budget).
        #[cfg(feature = "unified-cpu-pool")]
        let window_next = match self.window_admission.as_ref() {
            Some(window) if window.covers(ordinary) => {
                Some(window.settle_dispatch(i, d.reserved_ns, actual_ns, charged_through)?)
            }
            _ => None,
        };
        // No native stack copy of Scheduler: once all rejection checks
        // above pass, a real charge must be recorded even on overrun.
        #[cfg(feature = "unified-cpu-pool")]
        let parent_closed = match self.domain.as_mut() {
            Some(domain) => domain.settle(d, actual_ns, finished_ns)?,
            None => false,
        };
        self.last_now = self.last_now.max(finished_ns);
        let base = t.spent.saturating_sub(d.reserved_ns);
        let extra = t
            .spent
            .saturating_sub(t.spec.minimum_ns)
            .saturating_sub(base.saturating_sub(t.spec.minimum_ns));
        t.spent = t
            .spent
            .saturating_sub(d.reserved_ns)
            .saturating_add(actual_ns);
        self.cpus[cpu].spent = self.cpus[cpu]
            .spent
            .saturating_sub(d.reserved_ns)
            .saturating_add(actual_ns);
        self.cpus[cpu].groups[t.group] = self.cpus[cpu].groups[t.group]
            .saturating_sub(extra)
            .saturating_add(
                t.spent
                    .saturating_sub(t.spec.minimum_ns)
                    .saturating_sub(base.saturating_sub(t.spec.minimum_ns)),
            );
        t.actual = t.actual.saturating_add(actual_ns);
        let observation = &mut self.telemetry[t.group];
        observation.record_cpu((!ran_workload || actual_ns != 0).then_some(actual_ns));
        if t.state == RunState::Blocked && state == RunState::Runnable {
            observation.record_wakeup();
        }
        // A reservation/cancellation is not an executed queue-wait sample.
        // Broker services are not runnable queue episodes. RT nominal release
        // delay is likewise not queue pressure and must be clipped away.
        if ran_workload && d.reason != DispatchReason::Service {
            let ready_since = t.realtime.as_ref().map_or(Some(t.ready_since), |rt| {
                rt.observation_release_ns()
                    .map(|release| release.max(t.ready_since))
            });
            let wait = ready_since
                .filter(|_| actual_ns != 0)
                .and_then(|ready| d.started_ns.checked_sub(ready));
            observation.record_wait(wait);
        }
        // A failed or zero-work turn does not end a continuous runnable
        // episode. Charge its actual overhead, but keep its fairness age.
        // A genuine state transition or completed workload starts a new age.
        if t.state != RunState::Runnable
            || state != RunState::Runnable
            || (ran_workload && actual_ns != 0)
        {
            t.ready_since = finished_ns;
        }
        t.state = state;
        let group = t.group;
        self.retire_active(cpu);
        self.stats.actual_ns = self.stats.actual_ns.saturating_add(actual_ns);
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(next) = window_next {
            self.window_admission = Some(next);
        }
        // A late fault still incurred real CPU cost. Retain the same
        // conservative completion-window debit as a normal late receipt
        // before returning the budget error, including a delegated caller's
        // home-thread carry. Never acknowledge a failed weight application.
        let overrun = actual_ns > d.reserved_ns;
        // Account the half-open measured interval without moving the actual
        // finish used for task state, monotonic time and the RT deadline.
        let carry_failed = charged_through >= end
            && self
                .carry_business_completion(cpu, i, actual_ns, charged_through)
                .is_err();
        // The physical reservation can fail even when the job still has
        // credit. Decide both before an exit can complete a periodic job.
        if let Some(rt) = &mut self.threads[i].as_mut().ok_or(Error::Stale)?.realtime {
            if overrun || carry_failed {
                rt.close(RealtimeFailure::Budget);
            }
            let entered = ran_workload && actual_ns != 0 && d.reason == DispatchReason::Realtime;
            rt.charge(actual_ns);
            if let Some(debt) = &mut self.cpus[cpu].completion {
                debt.realtime_entered = entered;
            } else {
                rt.publish(state, finished_ns, entered);
            }
        }
        if overrun || carry_failed {
            #[cfg(target_os = "none")]
            record_budget_error(
                cpu,
                d.reserved_ns,
                actual_ns,
                u64::from(overrun) | (u64::from(carry_failed) << 1),
                finished_ns,
            );
            #[cfg(target_os = "none")]
            record_budget_context(cpu, d);
            self.cpus[cpu].quarantine_generation = d.core_generation;
            self.cpus[cpu].recovery_after = if finished_ns > end
                && !finished_ns.is_multiple_of(profile.window_ns())
            {
                finished_ns.saturating_add(profile.window_ns() - finished_ns % profile.window_ns())
            } else {
                finished_ns
            };
            self.stats.overruns = self.stats.overruns.saturating_add(1);
            self.stats.quarantine_mask |= 1u64 << cpu;
            return Err(Error::Budget);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if parent_closed {
            #[cfg(target_os = "none")]
            record_budget_error(cpu, d.reserved_ns, actual_ns, 4, finished_ns);
            #[cfg(target_os = "none")]
            record_budget_context(cpu, d);
            return Err(Error::Budget);
        }
        // Mandatory minimums and deterministic fairness recovery are not
        // applications of a group-weight policy. Still charge their CPU time.
        if ran_workload && actual_ns != 0 && d.reason == DispatchReason::Weighted {
            let g = self.groups[group].as_mut().ok_or(Error::Stale)?;
            if d.policy_version > g.applied_version {
                g.applied_version = d.policy_version;
                g.applied_ns = finished_ns;
            } else if d.policy_version == g.applied_version {
                g.applied_ns = g.applied_ns.min(finished_ns);
            }
        }
        Ok(())
    }
    pub fn recover_cpu(&mut self, cpu: usize, layout: CpuLayout, now: u64) -> Result<(), Error> {
        self.time(now)?;
        if !layout.permits(cpu) {
            return Err(Error::Auth);
        }
        let c = &self.cpus[cpu];
        if c.credit.is_some() || c.completion.is_some() {
            return Err(Error::Busy);
        }
        if c.quarantine_generation == 0
            || layout.generation <= c.quarantine_generation
            || layout.generation <= c.recovery_generation_floor
        {
            return Err(Error::Stale);
        }
        if now < c.recovery_after {
            return Err(Error::Busy);
        }
        if self.committed_ns(cpu) > self.profile.business_budget_ns() {
            return Err(Error::Capacity);
        }
        self.cpus[cpu].recovery_generation_floor = layout.generation;
        self.cpus[cpu].quarantine_generation = 0;
        self.stats.quarantine_mask &= !(1u64 << cpu);
        Ok(())
    }
    /// Ordinary callers may narrow their admitted affinity while retaining the
    /// current CPU. Moving the context and its reservations remains relocate's
    /// separate operation; this cannot grant a control or unhealthy CPU.
    pub fn bind_affinity(
        &mut self,
        key: ObjectKey,
        mask: u64,
        layout: CpuLayout,
    ) -> Result<(), Error> {
        let i = self.thread(key)?;
        let old = self.threads[i].ok_or(Error::Stale)?.spec;
        if mask == 0
            || layout.generation == 0
            || mask & !(layout.business_mask & layout.healthy_mask & old.allowed_mask) != 0
        {
            return Err(Error::Auth);
        }
        if mask & (1u64 << old.cpu) == 0 {
            return Err(Error::Busy);
        }
        let mut requested = mask;
        while requested != 0 {
            let cpu = requested.trailing_zeros() as usize;
            self.check_recovery_floor(cpu, layout.generation)?;
            // The external roster is a snapshot. Preserve the local
            // scheduler's quarantine until its exact recovery is accepted.
            if self.cpus[cpu].quarantine_generation != 0 {
                return Err(Error::NotReady);
            }
            requested &= requested - 1;
        }
        self.threads[i]
            .as_mut()
            .ok_or(Error::Stale)?
            .spec
            .allowed_mask = mask;
        Ok(())
    }
    /// Recheck a prepared context before its owner publishes the first
    /// runnable roster. The caller supplies the protected placement, never
    /// a task's requested mask. This reads the existing reservation without
    /// issuing a dispatch, advancing a window or activating an RT contract.
    pub fn check_initial_placement(
        &self,
        key: ObjectKey,
        cpu: usize,
        allowed_mask: u64,
        layout: CpuLayout,
    ) -> Result<(), Error> {
        if !layout.permits(cpu) {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(cpu, layout.generation)?;
        let i = self.thread(key)?;
        let t = self.threads[i].as_ref().ok_or(Error::Stale)?;
        let c = &self.cpus[cpu];
        if usize::from(t.spec.cpu) != cpu
            || t.spec.allowed_mask != allowed_mask
            || allowed_mask & (1 << cpu) == 0
            || !c.home_slots.contains(i)
        {
            return Err(Error::Auth);
        }
        if c.quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if c.credit.is_some()
            || c.completion.is_some()
            || self.completion_slots.contains(i)
            || self.active_dispatches().any(|a| a.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        if t.state != RunState::Runnable
            || t.last_dispatch != 0
            || t.actual != 0
            || t.spent != 0
            || t.carry_spent != 0
            || t.realtime
                .as_ref()
                .is_some_and(|rt| !rt.staged_for(layout.generation))
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Current installed grant, including a blocked parent's reservation.
    /// This snapshot alone does not authorize dispatch.
    pub fn live_thread_spec(&self, key: ObjectKey) -> Result<ThreadSpec, Error> {
        self.threads[self.thread(key)?]
            .as_ref()
            .filter(|thread| thread.state != RunState::Exited)
            .map(|thread| thread.spec)
            .ok_or(Error::Stale)
    }

    pub fn thread_affinity(&self, key: ObjectKey) -> Result<u64, Error> {
        Ok(self.threads[self.thread(key)?]
            .ok_or(Error::Stale)?
            .spec
            .allowed_mask)
    }
    /// Current home of this exact incarnation. A lookup is not a grant.
    pub fn thread_cpu(&self, key: ObjectKey) -> Result<usize, Error> {
        let t = self.threads[self.thread(key)?]
            .as_ref()
            .ok_or(Error::Stale)?;
        Ok(usize::from(t.spec.cpu))
    }

    /// Exchange two stopped GENERAL roots under the same gate as dispatch.
    /// The caller holds both execution contexts, proves their physical stop,
    /// revalidates the live layout and publishes the new ownership before
    /// releasing the gate. This operation only transfers scheduler placement.
    ///
    /// A pair of full-window promises cannot move one at a time. Require a
    /// single root on each CPU and a clean aligned window on both sides.
    /// That preserves every physical debit, including a late receipt, without
    /// cloning a budget or rolling back a partially committed relocation.
    pub fn exchange_runnable(
        &mut self,
        first: ObjectKey,
        first_cpu: usize,
        second: ObjectKey,
        second_cpu: usize,
        layout: CpuLayout,
        now: u64,
    ) -> Result<(), Error> {
        if first == second || first_cpu == second_cpu {
            return Err(Error::Conflict);
        }
        if !layout.permits(first_cpu) || !layout.permits(second_cpu) {
            return Err(Error::Auth);
        }
        // Reject a stale proposal before advancing the clock or touching
        // unrelated RT jobs, even when only the second placement is stale.
        if now < self.last_now {
            return Err(Error::Stale);
        }
        let period = self.profile.window_ns();
        let window = now / period;
        let remaining = period - now % period;
        now.checked_add(remaining).ok_or(Error::Overflow)?;
        let pair = (1u64 << first_cpu) | (1u64 << second_cpu);
        let check = |key, cpu: usize| {
            self.check_recovery_floor(cpu, layout.generation)?;
            let i = self.thread(key)?;
            let t = self.threads[i].as_ref().ok_or(Error::Stale)?;
            let c = &self.cpus[cpu];
            if usize::from(t.spec.cpu) != cpu || !c.home_slots.contains(i) {
                return Err(Error::Stale);
            }
            if t.spec.allowed_mask & pair != pair {
                return Err(Error::Auth);
            }
            if t.realtime.is_some() {
                return Err(Error::Unsupported);
            }
            // A root with an independent stop token must use the owner
            // transition that consumes it and advances the owner epoch.
            #[cfg(feature = "unified-cpu-pool")]
            if self.owners[i].as_ref().is_some_and(|owner| {
                owner.thread().id == key.id && owner.thread().generation == key.generation
            }) {
                return Err(Error::Unsupported);
            }
            if c.home_slots != Slots::single(i)
                || c.credit.is_some()
                || c.completion.is_some()
                || self.completion_slots.contains(i)
                || self.active_dispatches().any(|a| a.grant.thread == key)
            {
                return Err(Error::Busy);
            }
            if c.quarantine_generation != 0 || t.state != RunState::Runnable {
                return Err(Error::NotReady);
            }
            // Project roll() without mutating either ledger. A broker may
            // have charged a thread without spending any of its home CPU.
            if (c.window == window && (c.spent != 0 || t.spent != 0))
                || (c.carry_window == window && c.carry_spent != 0)
                || (t.carry_window == window && t.carry_spent != 0)
                || t.spec.minimum_ns > remaining
            {
                return Err(Error::Budget);
            }
            Ok(i)
        };
        let a = check(first, first_cpu)?;
        let b = check(second, second_cpu)?;
        // Both singleton sets are live, free of credit and have no remote
        // service. Their existing promises fit the same immutable profile.
        self.roll(first_cpu, now)?;
        self.roll(second_cpu, now)?;
        let [Some(left), Some(right)] = self
            .threads
            .get_disjoint_mut([a, b])
            .map_err(|_| Error::Stale)?
        else {
            return Err(Error::Stale);
        };
        core::mem::swap(&mut left.spec.cpu, &mut right.spec.cpu);
        self.cpus[first_cpu].home_slots = Slots::single(b);
        self.cpus[second_cpu].home_slots = Slots::single(a);
        self.last_now = now;
        Ok(())
    }

    pub fn relocate(
        &mut self,
        key: ObjectKey,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
    ) -> Result<(), Error> {
        self.relocate_with_owner_transition(key, cpu, layout, now, false)
    }

    fn relocate_with_owner_transition(
        &mut self,
        key: ObjectKey,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        owner_transition: bool,
    ) -> Result<(), Error> {
        #[cfg(not(feature = "unified-cpu-pool"))]
        let _ = owner_transition;
        let profile = self.profile;
        self.time(now)?;
        let i = self.thread(key)?;
        let initial = self.threads[i].ok_or(Error::Stale)?;
        let old = usize::from(initial.spec.cpu);
        if !layout.permits(cpu) || initial.spec.allowed_mask & (1u64 << cpu) == 0 {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(old, layout.generation)?;
        self.check_recovery_floor(cpu, layout.generation)?;
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if initial.state == RunState::Exited {
            return Err(Error::Stale);
        }
        // Even an affinity-preserving relocation must recheck the current
        // topology and quarantine. A no-op never certifies an illegal CPU.
        if old == cpu {
            return Ok(());
        }
        // The immutable RT profile is admitted against one CPU's supply.
        // Moving it requires a separately authorized replacement protocol;
        // an ordinary affinity change cannot reset its job or time debt.
        if initial.realtime.is_some() {
            return Err(Error::Unsupported);
        }
        if self.active_dispatches().any(|a| a.grant.thread == key)
            || self.cpus[cpu].credit.is_some()
            || self.cpus[cpu].completion.is_some()
            || self.completion_slots.contains(i)
        {
            return Err(Error::Busy);
        }
        // A settled grant does not relinquish the persistent execution owner.
        // Only the private, proof-checked owner transition may move it.
        #[cfg(feature = "unified-cpu-pool")]
        if !owner_transition
            && self.owners[i].as_ref().is_some_and(|owner| {
                owner.thread().id == key.id && owner.thread().generation == key.generation
            })
        {
            return Err(Error::Unsupported);
        }
        self.roll(old, now)?;
        self.roll(cpu, now)?;
        let t = self.threads[i].ok_or(Error::Stale)?;
        if self.committed_ns(cpu).saturating_add(t.spec.budget_ns) > profile.business_budget_ns() {
            return Err(Error::Capacity);
        }
        let (outstanding, destination_minimum) = self.remaining_promises(cpu, None);
        // The destination retains spent time plus the incoming unspent
        // promise. A faulted thread may have spent more than its budget;
        // checking only the original promise would displace existing ones.
        let incoming = t.spec.budget_ns.max(t.spent);
        if self.cpus[cpu]
            .spent
            .saturating_add(outstanding)
            .saturating_add(incoming)
            > profile.business_budget_ns()
        {
            return Err(Error::Budget);
        }
        // Like new admission, migration must leave enough wall-window
        // capacity for every runnable minimum, not just aggregate CPU quota.

        let incoming_minimum = if t.state == RunState::Runnable {
            t.spec.minimum_ns.saturating_sub(t.spent)
        } else {
            0
        };
        if destination_minimum.saturating_add(incoming_minimum)
            > profile.window_ns() - now % profile.window_ns()
        {
            return Err(Error::Budget);
        }
        // Destination accounts carried consumption; source debits are retained
        // until its aligned window ends. A move cannot manufacture free credit.
        self.cpus[cpu].spent = self.cpus[cpu].spent.saturating_add(t.spent);
        self.cpus[cpu].groups[t.group] = self.cpus[cpu].groups[t.group]
            .saturating_add(t.spent.saturating_sub(t.spec.minimum_ns));
        self.threads[i].as_mut().ok_or(Error::Stale)?.spec.cpu = cpu as u16;
        self.cpus[old].home_slots.remove(i);
        self.cpus[cpu].home_slots.insert(i);
        Ok(())
    }
    /// Constant-time trusted scheduler quarantine snapshot for native
    /// admission gates. Unlike stats(), this does not scan runnable tasks.
    pub const fn quarantine_mask(&self) -> u64 {
        self.stats.quarantine_mask
    }
    /// Read the existing monotonic admission bound without advancing time.
    /// This observation grants no dispatch or recovery authority.
    pub const fn last_now_ns(&self) -> u64 {
        self.last_now
    }
    /// Read the generation floor used by admission on this CPU. Invalid CPU
    /// indices are absent; observing a floor cannot renew or recover it.
    pub fn recovery_generation_floor(&self, cpu: usize) -> Option<u64> {
        self.cpus
            .get(cpu)
            .map(|state| state.recovery_generation_floor)
    }
    pub fn stats(&self) -> SchedulerStats {
        let mut s = self.stats;
        s.runnable = self
            .threads_in(self.occupied)
            .filter(|t| t.state == RunState::Runnable)
            .count() as u16;
        s
    }
    pub fn group_at(&self, ordinal: usize) -> Option<ObjectKey> {
        self.group_keys
            .get(..usize::from(self.group_count))?
            .get(ordinal)
            .copied()
    }
    pub fn weight(&self, key: ObjectKey, now: u64) -> Result<u16, Error> {
        let g = self.groups[self.group(key)?].ok_or(Error::Stale)?;
        Ok(g.weight_at(now))
    }
    pub fn weight_version(&self, key: ObjectKey) -> Result<u64, Error> {
        Ok(self.groups[self.group(key)?]
            .ok_or(Error::Stale)?
            .stamp
            .version)
    }
    /// Verify the exact installed value and a completed dispatch that used it.
    pub fn verify_weight_effect(
        &self,
        key: ObjectKey,
        version: u64,
        weight: u16,
        now: u64,
    ) -> Result<u64, Error> {
        let group = self.groups[self.group(key)?].ok_or(Error::Stale)?;
        if version == 0 || group.stamp.version != version || group.weight != weight {
            return Err(Error::Stale);
        }
        if !group.stamp.live(now) {
            return Err(Error::Expired);
        }
        // An observed completion must not be in the verifier's future.
        if group.applied_version != version || group.applied_ns > now {
            return Err(Error::NotReady);
        }
        Ok(group.applied_ns)
    }
    pub fn policy_receipt(&self, key: ObjectKey) -> Result<u64, Error> {
        Ok(self.groups[self.group(key)?]
            .ok_or(Error::Stale)?
            .applied_version)
    }
    pub fn group_threads(&self, key: ObjectKey) -> Result<(usize, usize), Error> {
        self.group(key)?;
        Ok(self.group_thread_counts(key))
    }
    /// Project existing group, thread and policy state under the caller's
    /// scheduler gate. This does not roll windows, settle credit, charge CPU
    /// time, or alter debt; policy expiry is evaluated only for this read.
    pub fn group_observation(&self, key: ObjectKey, now: u64) -> Result<GroupObservation, Error> {
        let group = self.groups[self.group(key)?].ok_or(Error::Stale)?;
        let (threads, runnable) = self.group_thread_counts(key);
        Ok(GroupObservation {
            group: key,
            sampled_ns: now,
            threads,
            runnable,
            current_weight: group.weight_at(now),
            weight_version: group.stamp.version,
        })
    }
    fn group_thread_counts(&self, key: ObjectKey) -> (usize, usize) {
        let mut all = 0;
        let mut ready = 0;
        for t in self
            .threads_in(self.occupied)
            .filter(|t| t.spec.group == key)
        {
            all += 1;
            ready += usize::from(t.state == RunState::Runnable);
        }
        (all, ready)
    }
    pub fn committed_ns(&self, cpu: usize) -> u64 {
        self.home_threads(cpu).map(|t| t.spec.budget_ns).sum()
    }
    pub fn minimum_ns(&self, cpu: usize) -> u64 {
        self.home_threads(cpu).map(|t| t.spec.minimum_ns).sum()
    }
    /// Actual outstanding thread promises in the current scheduler ledger.
    /// Read-only diagnostics do not roll the window or retire active credit.
    pub fn admission_observation(&self, cpu: usize) -> (u64, u64) {
        self.remaining_promises(cpu, None)
    }
    pub fn thread_count(&self) -> usize {
        self.occupied.count()
    }
    pub fn thread_cpu_ns(&self, key: ObjectKey) -> Result<u64, Error> {
        Ok(self.threads[self.thread(key)?].ok_or(Error::Stale)?.actual)
    }
    pub fn cpu_spent_ns(&self, cpu: usize) -> Result<u64, Error> {
        self.cpus.get(cpu).map(|c| c.spent).ok_or(Error::Range)
    }
    /// Physical CPU usage is not reset by a control/business ownership change.
    /// Pending control and business credits remain visible after a clock roll
    /// or ownership change until their exact completion has been accounted.
    pub fn cpu_window_usage(&self, cpu: usize, now: u64) -> Result<(u64, u64), Error> {
        let window_ns = self.profile.window_ns();
        let c = self.cpus.get(cpu).ok_or(Error::Range)?;
        if c.window == u64::MAX {
            return Ok((0, 0));
        }
        if now / window_ns < c.window {
            return Err(Error::Stale);
        }
        let reserved = match &c.credit {
            Some(CpuCredit::Business(a)) => a.grant.reserved_ns,
            Some(CpuCredit::Control(d)) => d.reserved_ns,
            None => 0,
        } + c.completion.map_or(0, |debt| debt.reservation.reserved_ns);
        if now / window_ns > c.window && now / window_ns == c.carry_window {
            return Ok((c.carry_spent, reserved));
        }
        if now / window_ns > c.window
            && c.credit.is_none()
            && c.completion.is_none()
            && now >= c.recovery_after
        {
            return Ok((0, 0));
        }
        Ok((c.spent.saturating_sub(reserved), reserved))
    }
    /// Prepay one complete bounded control turn on its actual physical CPU.
    /// Both the 70 ms control ceiling and 90 ms shared physical ceiling use the
    /// same aligned window. Returning None grants no execution rights.
    pub fn reserve_control(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        required_ns: u64,
    ) -> Result<Option<ControlCredit>, Error> {
        self.reserve_control_with_window_headroom(cpu, layout, now, required_ns, 0)
    }
    /// Prepay a complete control turn only when its aligned window also has
    /// the caller's full wall-time execution envelope. The CPU-time debit is
    /// still exactly `required_ns`; headroom is admission-only and creates no
    /// additional credit.
    pub fn reserve_control_with_window_headroom(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        required_ns: u64,
        headroom_ns: u64,
    ) -> Result<Option<ControlCredit>, Error> {
        if cpu >= 64
            || layout.generation == 0
            || layout.healthy_mask & (1u64 << cpu) == 0
            || layout.business_mask & (1u64 << cpu) != 0
        {
            return Err(Error::Auth);
        }
        self.prepay_control(cpu, layout, now, required_ns, headroom_ns)
    }

    /// A sublimit on existing physical control supply. An unmaterialized
    /// child or FILE reservation must never become extra role credit.
    #[cfg(feature = "unified-cpu-pool")]
    pub const WORKER_ROLE_LIMIT_NS: u64 = 2_000_000;

    /// Project the aligned ledger without rolling it. Paired completion
    /// charges and late control carry conservatively reduce the amount
    /// available to roles. No time sample can release an outstanding credit.
    #[cfg(feature = "unified-cpu-pool")]
    pub fn worker_role_remaining_ns(&self, cpu: usize, now: u64) -> Result<u64, Error> {
        let c = self.cpus.get(cpu).ok_or(Error::Range)?;
        if c.credit.is_some() || c.completion.is_some() || self.recovery_cpu_blocked(cpu) {
            return Err(Error::Busy);
        }
        if c.quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if now < self.last_now {
            return Err(Error::Stale);
        }
        let window = now / self.profile.window_ns();
        let mut spent = if c.window == window {
            c.control_spent
        } else {
            0
        };
        if c.carry_window == window {
            spent = spent.saturating_add(c.carry_control_spent);
        }
        Ok(Self::WORKER_ROLE_LIMIT_NS
            .min(self.profile.control_budget_ns())
            .saturating_sub(spent))
    }

    /// A fixed GENERAL worker may temporarily lend its execution permit
    /// to a signed role. The caller holds the actual worker permit through
    /// complete_control. The real business layout and root stay installed.
    /// No mobile, RT or domain reservation can be reinterpreted as supply.
    #[cfg(feature = "unified-cpu-pool")]
    pub fn reserve_worker_role(
        &mut self,
        cpu: usize,
        root: ObjectKey,
        layout: CpuLayout,
        now: u64,
        required_ns: u64,
        headroom_ns: u64,
    ) -> Result<Option<ControlCredit>, Error> {
        if cpu == 0 || !layout.permits(cpu) || layout.generation != root.generation {
            return Err(Error::Auth);
        }
        let spec = self.live_thread_spec(root)?;
        if usize::from(spec.cpu) != cpu || spec.allowed_mask != 1 << cpu {
            return Err(Error::Auth);
        }
        if self.domain.is_some() || self.home_threads(cpu).any(|t| t.realtime.is_some()) {
            return Err(Error::Unsupported);
        }
        if required_ns > self.worker_role_remaining_ns(cpu, now)? {
            return Ok(None);
        }
        self.prepay_control(cpu, layout, now, required_ns, headroom_ns)
    }

    fn prepay_control(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        required_ns: u64,
        headroom_ns: u64,
    ) -> Result<Option<ControlCredit>, Error> {
        let profile = self.profile;
        self.check_recovery_floor(cpu, layout.generation)?;
        if required_ns == 0
            || required_ns > profile.control_budget_ns()
            || required_ns > profile.pool_budget_ns()
            || headroom_ns > profile.window_ns()
        {
            return Err(Error::Range);
        }
        self.time(now)?;
        // A credit is not issuable unless the exact aligned expiry is
        // representable. Otherwise complete_control cannot settle its key.
        let end = (now / profile.window_ns())
            .checked_add(1)
            .and_then(|window| window.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        let remaining_ns = end - now;
        if self.cpus[cpu].credit.is_some() || self.cpus[cpu].completion.is_some() {
            return Err(Error::Busy);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if self.recovery_cpu_blocked(cpu) {
            return Err(Error::Busy);
        }
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        self.roll(cpu, now)?;
        // Changing a CPU's role does not retire its home threads. Protect
        // their unspent promises (including refundable remote service) and
        // the wall time needed for runnable minima. The control owner cannot
        // refresh or invalidate an RT job using its new layout generation.
        let (promised, minimum) = self.remaining_promises(cpu, None);
        let envelope = required_ns.max(headroom_ns);
        let c = self.cpus[cpu];
        if required_ns
            > profile
                .business_budget_ns()
                .saturating_sub(c.spent)
                .saturating_sub(promised)
            || required_ns > self.pool_unpromised_ns(now)?
            || required_ns > profile.control_budget_ns().saturating_sub(c.control_spent)
            || envelope > remaining_ns.saturating_sub(minimum)
            || envelope > self.realtime_event(cpu).saturating_sub(now)
            || (self.realtime_live != 0
                && self.home_threads(cpu).any(|t| {
                    t.state == RunState::Runnable
                        && t.realtime.as_ref().is_some_and(RealtimeState::ready)
                }))
        {
            return Ok(None);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Overflow)?;
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut()
            && !window.reserve_control(now, envelope, minimum, required_ns)?
        {
            return Ok(None);
        }
        let credit = ControlCredit {
            sequence,
            cpu: cpu as u16,
            core_generation: layout.generation,
            window: now / profile.window_ns(),
            started_ns: now,
            reserved_ns: required_ns,
            control_total_ns: c.control_spent + required_ns,
            physical_total_ns: c.spent + required_ns,
        };
        self.cpus[cpu].spent += required_ns;
        self.cpus[cpu].control_spent += required_ns;
        self.cpus[cpu].credit = Some(CpuCredit::Control(credit));
        self.sequence = sequence;
        Ok(Some(credit))
    }
    /// Settle exactly once, even if a later ownership context has been
    /// published. A real CPU-time overrun quarantines this CPU. A wall-late
    /// receipt is conservatively charged again in its completion window;
    /// malformed or stale receipts do not retire the real reservation.
    pub fn complete_control(
        &mut self,
        credit: ControlCredit,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), Error> {
        let profile = self.profile;
        let cpu = usize::from(credit.cpu);
        let c = self.cpus.get(cpu).ok_or(Error::Range)?;
        if !matches!(c.credit, Some(CpuCredit::Control(current)) if current == credit) {
            return Err(Error::Stale);
        }
        if !completion_time_valid(credit.started_ns, finished_ns) {
            return Err(Error::Range);
        }
        let end = credit
            .window
            .checked_add(1)
            .and_then(|w| w.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        let charged_through = finished_ns.saturating_sub(1).max(credit.started_ns);
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_mut() {
            window.finish_service(credit.reserved_ns, actual_ns, charged_through)?;
        }
        let c = &mut self.cpus[cpu];
        c.spent = c
            .spent
            .saturating_sub(credit.reserved_ns)
            .saturating_add(actual_ns);
        c.control_spent = c
            .control_spent
            .saturating_sub(credit.reserved_ns)
            .saturating_add(actual_ns);
        c.credit = None;
        self.last_now = self.last_now.max(finished_ns);
        // Capture the original-window failure before carry can roll the CPU
        // ledger. Known failed work still owes its full late-window charge;
        // quarantine alone must not let a later metered roll erase that cost.
        let overrun = actual_ns > credit.reserved_ns
            || c.spent > profile.business_budget_ns()
            || c.control_spent > profile.control_budget_ns();
        // Equal wall samples can contain positive CPU cost. Otherwise an
        // exact end boundary belongs to the preceding occupied window.
        let carry_failed = charged_through >= end
            && self
                .carry_control_completion(cpu, actual_ns, charged_through)
                .is_err();
        if overrun || carry_failed {
            let c = &mut self.cpus[cpu];
            c.quarantine_generation = c.quarantine_generation.max(credit.core_generation);
            c.recovery_after = if finished_ns.is_multiple_of(profile.window_ns()) {
                finished_ns
            } else {
                finished_ns.saturating_add(profile.window_ns() - finished_ns % profile.window_ns())
            };
            self.stats.quarantine_mask |= 1u64 << cpu;
            self.stats.overruns = self.stats.overruns.saturating_add(1);
            return Err(Error::Budget);
        }
        Ok(())
    }
    pub fn control_active(&self, cpu: usize) -> Option<ControlCredit> {
        match self.cpus.get(cpu)?.credit {
            Some(CpuCredit::Control(credit)) => Some(credit),
            _ => None,
        }
    }
    /// Record actual isolated-control CPU time after its separate control
    /// budget has prepaid it. The CPU must already be quiescent for business.
    /// Budget errors consume the receipt and quarantine only this physical CPU;
    /// Busy/Range/Stale leave it unconsumed. No task/group is charged twice.
    pub fn record_control_cost(
        &mut self,
        cpu: usize,
        actual: u64,
        finished: u64,
        generation: u64,
    ) -> Result<(), Error> {
        let profile = self.profile;
        if cpu >= 64 || generation == 0 || actual > finished {
            return Err(Error::Range);
        }
        if self.cpus[cpu].credit.is_some() || self.cpus[cpu].completion.is_some() {
            return Err(Error::Busy);
        }
        #[cfg(feature = "unified-cpu-pool")]
        if self.recovery_cpu_blocked(cpu) {
            return Err(Error::Busy);
        }
        let started = finished - actual;
        #[cfg(feature = "unified-cpu-pool")]
        if let Some(window) = self.window_admission.as_ref()
            && !window.accepts_control_start(started)
        {
            return Err(Error::Stale);
        }
        if self.cpus[cpu].window != u64::MAX
            && self.cpus[cpu].window > started / profile.window_ns()
        {
            return Err(Error::Stale);
        }
        let end = (started / profile.window_ns())
            .checked_add(1)
            .and_then(|window| window.checked_mul(profile.window_ns()))
            .ok_or(Error::Overflow)?;
        let charged_through = finished.saturating_sub(1).max(started);
        self.roll(cpu, started)?;
        #[cfg(feature = "unified-cpu-pool")]
        let supply_exceeded = match self.window_admission.as_mut() {
            Some(window) => window.record_control(actual, charged_through)?,
            None => false,
        };
        self.last_now = self.last_now.max(finished);
        self.cpus[cpu].spent = self.cpus[cpu].spent.saturating_add(actual);
        self.cpus[cpu].control_spent = self.cpus[cpu].control_spent.saturating_add(actual);
        let overrun = self.cpus[cpu].spent > profile.business_budget_ns()
            || self.cpus[cpu].control_spent > profile.control_budget_ns()
            || finished > end;
        #[cfg(feature = "unified-cpu-pool")]
        let overrun = overrun || supply_exceeded;
        // Preserve the same conservative occupied-window debit used by
        // complete_control; this does not authorize any replacement work.
        let carry_failed = charged_through >= end
            && self
                .carry_control_completion(cpu, actual, charged_through)
                .is_err();
        if overrun || carry_failed {
            self.cpus[cpu].quarantine_generation =
                self.cpus[cpu].quarantine_generation.max(generation);
            self.cpus[cpu].recovery_after = if finished.is_multiple_of(profile.window_ns()) {
                finished
            } else {
                finished.saturating_add(profile.window_ns() - finished % profile.window_ns())
            };
            self.stats.quarantine_mask |= 1u64 << cpu;
            self.stats.overruns = self.stats.overruns.saturating_add(1);
            return Err(Error::Budget);
        }
        Ok(())
    }
    pub fn active(&self, cpu: usize) -> Option<Dispatch> {
        match self.cpus.get(cpu)?.credit {
            Some(CpuCredit::Business(active)) => Some(active.grant),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Rebuild the indexes independently from the authoritative records.
    fn check_indexes(s: &Scheduler) {
        let mut occupied = Slots::EMPTY;
        let mut pending = Slots::EMPTY;
        let mut homes = [Slots::EMPTY; 64];
        for (i, entry) in s.threads.iter().enumerate() {
            if let Some(t) = entry {
                occupied.insert(i);
                if t.carry_window != u64::MAX {
                    pending.insert(i);
                }
                homes[usize::from(t.spec.cpu)].insert(i);
            }
        }
        assert_eq!(s.occupied, occupied);
        assert_eq!(s.carry_slots, pending);
        let mut active = 0u64;
        for (cpu, c) in s.cpus.iter().enumerate() {
            assert_eq!(c.home_slots, homes[cpu]);
            if let Some(d) = s.active(cpu) {
                active |= 1 << cpu;
                let i = s.active_slot(&d).unwrap();
                let t = s.threads[i].unwrap();
                assert_eq!(t.spec.key, d.thread);
                assert_eq!(usize::from(d.cpu), cpu);
            }
        }
        assert_eq!(s.dispatch_cpus, active);
        let mut indexed = 0usize;
        for index in s.thread_index.iter() {
            if *index == THREAD_INDEX_EMPTY {
                continue;
            }
            indexed += 1;
            let i = usize::from(*index);
            assert!(occupied.contains(i));
            let t = s.threads[i].unwrap();
            assert_eq!(s.thread(t.spec.key).unwrap(), i);
        }
        assert_eq!(indexed, occupied.count());
    }

    #[test]
    fn indexes_follow_admission_holes_migration_and_rejected_updates() {
        #[cfg(target_pointer_width = "64")]
        {
            assert!(core::mem::size_of::<Scheduler>() <= SCHEDULER_METADATA_LIMIT_BYTES);
            assert!(core::mem::size_of::<Option<RealtimeState>>() <= 136);
            assert!(core::mem::size_of::<Option<ObjectKey>>() <= 24);
            assert!(core::mem::size_of::<Dispatch>() <= 96 + 8);
            assert!(
                core::mem::size_of::<Cpu>()
                    <= 504
                        + 8
                        + CPU_STORAGE_GROWTH
                        + core::mem::size_of::<Option<CompletionDebt>>()
            );
        }
        let mut s = Scheduler::new();
        let layout = CpuLayout {
            business_mask: u64::MAX,
            healthy_mask: u64::MAX,
            generation: 1,
        };
        let key = |id| ObjectKey { id, generation: 1 };
        let spec = |i: usize| ThreadSpec {
            key: key(10 + i as u64),
            group: key(1),
            cpu: (i % 64) as u16,
            allowed_mask: u64::MAX,
            minimum_ns: 1,
            budget_ns: 100,
        };
        s.register_group(key(1)).unwrap();
        check_indexes(&s);
        for i in 0..MAX_THREADS {
            s.prepare_admission(spec(i), layout, 0).unwrap().unwrap();
            check_indexes(&s);
        }
        assert_eq!(s.admit(spec(0), layout, 0), Err(Error::Exists));
        let replacement = ThreadSpec {
            key: key(1000),
            ..spec(0)
        };
        assert_eq!(s.prepare_admission(replacement, layout, 0), Ok(None));
        check_indexes(&s);
        let last = MAX_THREADS - 1;
        for i in (0..last).step_by(2) {
            s.remove(spec(i).key).unwrap();
            check_indexes(&s);
        }
        s.admit(replacement, layout, 0).unwrap();
        assert_eq!(s.thread(replacement.key), Ok(0));
        let tail = spec(last);
        assert_eq!(s.thread(tail.key), Ok(last));
        let grant = s.dispatch(0, layout, 0, 1).unwrap().unwrap();
        assert_eq!(s.relocate(tail.key, 0, layout, 0), Err(Error::Busy));
        check_indexes(&s);
        s.complete(grant, 1, RunState::Exited, 1).unwrap();
        s.relocate(tail.key, 0, layout, 1).unwrap();
        check_indexes(&s);
        assert_eq!(s.committed_ns(0), 200);
        assert_eq!(s.minimum_ns(0), 2);
        let moved = s.dispatch(0, layout, 1, 1).unwrap().unwrap();
        assert_eq!(moved.thread, tail.key);
        assert_eq!(
            s.complete(moved, 101, RunState::Blocked, WINDOW_NS + 1),
            Err(Error::Budget)
        );
        assert_eq!(s.carry_slots, Slots::single(last));
        check_indexes(&s);
        s.remove(tail.key).unwrap();
        check_indexes(&s);
        assert_eq!(s.cpu_window_usage(0, WINDOW_NS + 1), Ok((101, 0)));
    }

    #[test]
    fn high_broker_remains_indexed_through_resize_and_layout_changes() {
        let mut s = Scheduler::new();
        let narrow = CpuLayout {
            business_mask: 2,
            healthy_mask: 2,
            generation: 1,
        };
        let wide = CpuLayout {
            business_mask: 2 | (1 << 63),
            healthy_mask: 2 | (1 << 63),
            ..narrow
        };
        let key = |id| ObjectKey { id, generation: 1 };
        let spec = ThreadSpec {
            key: key(10),
            group: key(1),
            cpu: 1,
            allowed_mask: 2,
            minimum_ns: 0,
            budget_ns: 100,
        };
        s.register_group(spec.group).unwrap();
        s.admit(spec, narrow, 0).unwrap();
        check_indexes(&s);
        let home = s.dispatch(1, narrow, 1, 10).unwrap().unwrap();
        check_indexes(&s);
        s.complete(home, 5, RunState::Blocked, 6).unwrap();
        let remote = s
            .dispatch_service(spec.key, 63, wide, 6, 20)
            .unwrap()
            .unwrap();
        let resized = s.resize_dispatch(remote, 10).unwrap();
        check_indexes(&s);
        assert_eq!(s.set_runnable(spec.key, true, 7), Err(Error::Busy));
        assert_eq!(s.remove(spec.key), Err(Error::Busy));
        assert_eq!(s.dispatch(1, narrow, WINDOW_NS, 5), Err(Error::Busy));
        assert_eq!(s.cancel_unstarted(remote, WINDOW_NS), Err(Error::Stale));
        assert_eq!(s.active(63), Some(resized));
        s.cancel_unstarted(resized, WINDOW_NS).unwrap();
        check_indexes(&s);
        s.set_runnable(spec.key, true, WINDOW_NS).unwrap();
        let next = s.dispatch(1, narrow, WINDOW_NS, 100).unwrap().unwrap();
        assert_eq!(next.reserved_ns, 100);
        check_indexes(&s);
        s.complete(next, 44, RunState::Runnable, 2 * WINDOW_NS + 1)
            .unwrap();
        assert_eq!(s.admission_observation(1), (56, 0));
        check_indexes(&s);
    }

    #[test]
    fn pending_broker_carries_apply_once_when_the_home_window_advances() {
        let mut s = Scheduler::new();
        let layout = CpuLayout {
            business_mask: 7,
            healthy_mask: 7,
            generation: 1,
        };
        let key = |id| ObjectKey { id, generation: 1 };
        s.register_group(key(1)).unwrap();
        for id in [10, 11, 12] {
            s.admit(
                ThreadSpec {
                    key: key(id),
                    group: key(1),
                    cpu: 1,
                    allowed_mask: 2,
                    minimum_ns: 0,
                    budget_ns: 100,
                },
                layout,
                0,
            )
            .unwrap();
            s.set_runnable(key(id), false, 0).unwrap();
        }
        let a = s
            .dispatch_service(key(10), 0, layout, 0, 10)
            .unwrap()
            .unwrap();
        let b = s
            .dispatch_service(key(11), 2, layout, 0, 10)
            .unwrap()
            .unwrap();
        let local = s
            .dispatch_service(key(12), 1, layout, 0, 10)
            .unwrap()
            .unwrap();
        let now = WINDOW_NS + 1;
        s.complete(a, 7, RunState::Blocked, now).unwrap();
        check_indexes(&s);
        s.complete(b, 9, RunState::Blocked, now).unwrap();
        check_indexes(&s);
        s.cancel_unstarted(local, now).unwrap();
        s.roll(1, now).unwrap();
        assert_eq!(s.admission_observation(1), (284, 0));

        // Separately inject a carry into an already current home window.
        // Its physical charge belongs to CPU0, so CPU1 has no CPU carry.
        s.carry_business_completion(0, s.thread(key(10)).unwrap(), 5, now)
            .unwrap();
        check_indexes(&s);
        s.roll(1, now).unwrap();
        assert_eq!(s.admission_observation(1), (279, 0));
    }

    #[test]
    fn window_splits_into_ninety_ms_business_and_ten_ms_reserve() {
        assert_eq!(WINDOW_NS, SchedulingProfile::REFERENCE.window_ns());
        assert_eq!(CPU_BUDGET_NS, 90_000_000);
        assert_eq!(IRQ_MAINTENANCE_RESERVE_NS, 10_000_000);
        assert_eq!(CPU_BUDGET_NS + IRQ_MAINTENANCE_RESERVE_NS, WINDOW_NS);
    }
    #[test]
    fn cpu_budget_matches_historical_nine_tenths_of_window() {
        // The explicit reserve must not move the historical 9/10 commitment.
        assert_eq!(CPU_BUDGET_NS, WINDOW_NS * 9 / 10);
    }
}
