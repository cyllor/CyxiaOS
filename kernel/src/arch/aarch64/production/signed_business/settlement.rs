//! Bounded settlement of a stopped dispatch, with independently paid fallback.
//!
//! The execution CPU captures its immutable receipt before yielding. A failed
//! gate attempt publishes one record; it never waits with IRQs masked or runs
//! the workload again. The resident's existing Recovery ledger pays fallback
//! work and settles that grant before publishing the result to the worker.
use super::*;
use core::sync::atomic::AtomicUsize;
#[cfg(feature = "unified-cpu-pool")]
use cyxia_kernel_core::control_plane::role_budget_v0199::{Class, Turn};
use cyxia_prototype::domains::{Error as ScheduleError, tasks::Dispatch};

#[path = "settlement/mailbox.rs"]
mod mailbox;
#[cfg(feature = "v0303-domain-budget-trial")]
#[path = "settlement/peer.rs"]
mod peer;
use mailbox::{Applied, Key, Mailbox};

// Execution slots in the admitted AArch64 profile, including bootstrap CPU0.
// This is not BUSINESS_CORES (the number of signed root images).
const CPUS: usize = cyxia_contracts::CPU_CAPACITY;
// The existing profile's slots fit above the scheduler's held bit. These
// bits are admission barriers, not receipts, CPU ownership or resource grants.
const _: () = assert!(CPUS + 1 <= u16::BITS as usize);

fn admission_bit(slot: usize) -> u16 {
    SCHEDULER_HELD << (slot + 1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    Native,
    #[cfg(feature = "v0303-group-parallel-trial")]
    Parallel,
    #[cfg(cyxia_resident_net)]
    Network,
}

#[derive(Clone, Copy)]
pub(super) struct Request {
    pub dispatch: Dispatch,
    pub cost_ns: u64,
    #[cfg(feature = "v0303-domain-budget-trial")]
    pub domain_stop: Option<(u64, u64, u64)>,
    #[cfg(cyxia_completion_supply)]
    pub completion: Option<cyxia_prototype::domains::tasks::CompletionReservation>,
    #[cfg(cyxia_completion_supply)]
    pub stopped_ns: u64,
    pub state: RunState,
    pub entered: bool,
    pub failed: bool,
    pub periodic_sleep: Option<u64>,
    pub origin: Origin,
    pub code: i32,
    pub continued: bool,
    pub deadline_ns: u64,
    pub owner_turn: bool,
    pub setup_ns: u64,
    pub before_settle_ns: u64,
    pub wall_ns: u64,
    pub exit_margin_ns: u64,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub placement: CpuLayout,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub turn_path: file_worker_observation::TurnPath,
}

impl Request {
    pub fn new(dispatch: Dispatch, state: RunState, entered: bool) -> Self {
        Self {
            dispatch,
            cost_ns: 0,
            #[cfg(feature = "v0303-domain-budget-trial")]
            domain_stop: None,
            #[cfg(cyxia_completion_supply)]
            completion: None,
            #[cfg(cyxia_completion_supply)]
            stopped_ns: 0,
            state,
            entered,
            failed: false,
            periodic_sleep: None,
            origin: Origin::Native,
            code: 0,
            continued: false,
            deadline_ns: 0,
            owner_turn: false,
            setup_ns: 0,
            before_settle_ns: 0,
            wall_ns: 0,
            exit_margin_ns: 0,
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            placement: layout(dispatch.core_generation),
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            turn_path: file_worker_observation::TurnPath::NotEntered,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Receipt {
    pub request: Request,
    pub result: Result<(), ScheduleError>,
    #[cfg(cyxia_completion_supply)]
    pub completion_ns: u64,
    pub finished_ns: u64,
    pub observed_epoch: u64,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub observation: [u64; 4],
}

static MAILBOXES: [Mailbox<Request, Receipt>; CPUS] = [const { Mailbox::new() }; CPUS];
static NEXT: AtomicUsize = AtomicUsize::new(0);
/// Explicit record-index mapping for `settlement_finish`. Every CPU in the
/// record table (including CPU0, record 3) resolves through the same table as
/// `CONTEXTS`/`ROOTS`/`TURNS`; unknown slots fail closed instead of wrapping.
pub(super) const fn settlement_record_index(slot: usize) -> Option<usize> {
    super::unified_slots::record_of(slot)
}

/// Host-harness publication seam for the mailbox identity/key mismatch
/// guards. The real producer always derives `Key` from the same dispatch;
/// this constructor lets the bounded harness exercise the fail-closed branch.
#[cfg(all(test, feature = "unified-cpu-pool"))]
#[allow(dead_code)]
pub(super) fn publish_mismatch_for_test(
    slot: usize,
    request: Request,
    key_generation: u64,
    key_sequence: u64,
) -> bool {
    slot < CPUS
        && MAILBOXES[slot]
            .publish(
                Key {
                    generation: key_generation,
                    sequence: key_sequence,
                },
                request,
            )
            .is_ok()
}
// One preallocated charge covers the mailboxes, the five reliable-wake
// handshake words owned by signed_business (producer sequence, observed
// sequence, wake count, waiter armed flag, waiter snapshot), the single-word
// wake route table and the bounded wait attribution probe below. The literal
// counts are tied to the actual statics by the const assertions that follow.
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&MAILBOXES) + core::mem::size_of_val(&NEXT)
        + 6 * core::mem::size_of::<core::sync::atomic::AtomicU64>()
        + 92 * core::mem::size_of::<core::sync::atomic::AtomicU64>();

// Bounded CPU0 wait attribution evidence. CPU0 is the sole writer and EL0
// has no mapping to this kernel-owned table. It participates in no accounting
// or admission: its own execution cost lands in the original metered scope-0
// gap that surrounds the wait. The native verifier captures the no_mangle
// symbol after stopping a failed guest, exactly like the startup wait trace.
//
// Layout (u64 words, little endian):
//   [0] magic "CYXWATT1"  [1] version 1  [2] sequence (even when stable)
//   [3] count of finished waits  [4] count at the maximum record  [5..8] zero
//   [8..50] latest record  [50..92] maximum record (by actual CPU)
// Each 42-word record:
//   [0] deadline_ns  [1] start wall  [2] start CPU tick  [3] flags
//       (bit0 quiescent boot, bit1 GENERAL-only build)
//   [4..34] six ordered phase samples, five words each:
//       wall_before, CPU tick, wall_after, sampling PC, IRQS[0] count.
//       The CPU read is bracketed by two wall reads at the same point, so a
//       pair is attributable to one instant within the printed wall bracket.
//       Phase order: 0 timer armed, 1 WFI returned, 2 timer deasserted
//       (quiescent) or pre-unmask (runtime), 3 IRQs unmasked and handlers
//       consumed, 4 IRQs masked again, 5 timer disabled. Phases 2..4 bracket
//       the former phase4_timer_deasserted -> phase1_irqs_masked interval.
//   [34..42] end wall, end CPU tick, actual CPU, observed wake sequence
//       before/after the wait, settlement IRQ count delta, aborted flag,
//       final IRQS[0] count.
pub(super) const WAIT_PROBE_PHASES: usize = 6;
const WAIT_PROBE_RECORD_WORDS: usize = 4 + WAIT_PROBE_PHASES * 5 + 8;
pub(super) const WAIT_PROBE_WORDS: usize = 8 + 2 * WAIT_PROBE_RECORD_WORDS;
const WAIT_PROBE_MAGIC: u64 = 0x4359_5857_4154_5431;

#[unsafe(no_mangle)]
pub(super) static V0303_SETTLEMENT_WAIT_ATTRIBUTION: [AtomicU64; WAIT_PROBE_WORDS] =
    [const { AtomicU64::new(0) }; WAIT_PROBE_WORDS];

const _: () = assert!(WAIT_PROBE_WORDS == 92);
const _: () = assert!(
    METADATA_BYTES
        == core::mem::size_of_val(&MAILBOXES)
            + core::mem::size_of_val(&NEXT)
            + core::mem::size_of_val(&V0303_SETTLEMENT_WAIT_ATTRIBUTION)
            + 6 * core::mem::size_of::<AtomicU64>()
);

/// Stack recorder for one wait. Phases store paired wall/CPU brackets with
/// the sampling PC; finish publishes latest and maximum records only.
pub(in super::super) struct WaitAttribution {
    words: [u64; WAIT_PROBE_RECORD_WORDS],
    seq_before: u64,
    wake_before: u64,
}

impl WaitAttribution {
    pub(in super::super) fn new(
        deadline_ns: u64,
        start_wall: u64,
        start_cpu: u64,
        flags: u64,
        seq_before: u64,
        wake_before: u64,
    ) -> Self {
        let mut words = [0; WAIT_PROBE_RECORD_WORDS];
        words[..4].copy_from_slice(&[deadline_ns, start_wall, start_cpu, flags]);
        Self { words, seq_before, wake_before }
    }

    pub(in super::super) fn phase(
        &mut self,
        phase: usize,
        wall_before: u64,
        cpu: u64,
        wall_after: u64,
        pc: u64,
        irqs: u64,
    ) {
        if phase >= WAIT_PROBE_PHASES {
            return;
        }
        let at = 4 + phase * 5;
        self.words[at..at + 5].copy_from_slice(&[wall_before, cpu, wall_after, pc, irqs]);
    }

    pub(in super::super) fn finish(
        mut self,
        end_wall: u64,
        end_cpu: u64,
        seq_after: u64,
        wake_after: u64,
        aborted: bool,
        irqs_end: u64,
    ) {
        let actual = end_cpu.checked_sub(self.words[2]).unwrap_or(u64::MAX);
        let at = 4 + WAIT_PROBE_PHASES * 5;
        self.words[at..at + 8].copy_from_slice(&[
            end_wall,
            end_cpu,
            actual,
            self.seq_before,
            seq_after,
            wake_after.checked_sub(self.wake_before).unwrap_or(0),
            u64::from(aborted),
            irqs_end,
        ]);
        let trace = &V0303_SETTLEMENT_WAIT_ATTRIBUTION;
        let sequence = trace[2].load(Ordering::Relaxed);
        trace[2].store(sequence + 1, Ordering::Release);
        let count = trace[3].load(Ordering::Relaxed) + 1;
        let latest = 8;
        let maximum = 8 + WAIT_PROBE_RECORD_WORDS;
        for (cell, value) in trace[latest..latest + WAIT_PROBE_RECORD_WORDS]
            .iter()
            .zip(self.words)
        {
            cell.store(value, Ordering::Relaxed);
        }
        if count == 1 || actual > trace[maximum + at + 2].load(Ordering::Relaxed) {
            for (cell, value) in trace[maximum..].iter().zip(self.words) {
                cell.store(value, Ordering::Relaxed);
            }
            trace[4].store(count, Ordering::Relaxed);
        }
        trace[0].store(WAIT_PROBE_MAGIC, Ordering::Relaxed);
        trace[1].store(1, Ordering::Relaxed);
        trace[3].store(count, Ordering::Relaxed);
        trace[2].store(sequence + 2, Ordering::Release);
    }
}

/// A linear, already-applied completion. Failure to settle its service grant
/// retains APPLIED custody; neither another recovery turn nor the worker can
/// repeat application or release its dispatch permit. The remaining fields
/// retain the original mailbox slot and the pre-settlement realtime
/// classification for an opt-in completion hint; neither is authority or used
/// to claim or apply a record.
pub(in super::super) struct Completion(Applied<'static, Request, Receipt>, usize, bool);

pub(super) fn pending() -> bool {
    MAILBOXES.iter().any(Mailbox::pending)
}

pub(super) fn occupied() -> bool {
    MAILBOXES.iter().any(Mailbox::occupied)
}

/// True while one specific CPU slot retains a stopped/pending/completed
/// settlement mailbox record. Used to keep a role entry out of CPU0 while
/// its own GENERAL mailbox is still live.
pub(super) fn slot_occupied(slot: usize) -> bool {
    MAILBOXES.get(slot).is_some_and(Mailbox::occupied)
}

pub(super) fn receipt_ready(slot: usize) -> bool {
    MAILBOXES.get(slot).is_some_and(Mailbox::receipt_ready)
}

/// Only the authenticated original CPU can spend the dispatch's prepayment.
/// Its single successful gate attempt covers both independent settlements.
#[cfg(cyxia_completion_supply)]
fn apply_local(
    scheduler: &mut Scheduler,
    request: Request,
    reservation: cyxia_prototype::domains::tasks::CompletionReservation,
) -> Receipt {
    let dispatch = request.dispatch;
    let mut service = cyxia_prototype::domains::tasks::CompletionReceipt {
        actual_ns: 0,
        finished_ns: now_ns(),
    };
    let result = completion_supply::settle(
        scheduler,
        completion_supply::Stopped {
            dispatch,
            reservation,
            state: request.state,
            entered: request.entered,
            failed: request.failed,
            cost_ns: request.cost_ns,
            stopped_ns: request.stopped_ns,
        },
        signed_layout(dispatch.core_generation, dispatch.cpu == 0),
        now_ns,
        || timer::cpu_ns(timer::cpu_ticks()),
        &mut service,
    );
    let finished_ns = service.finished_ns;
    #[cfg(cyxia_business_realtime)]
    let result = if dispatch.reason == cyxia_prototype::domains::tasks::DispatchReason::Realtime {
        realtime::settled(
            scheduler, dispatch, request.cost_ns, finished_ns, request.state,
            if request.entered && !request.failed { request.periodic_sleep } else { None },
            result,
        )
    } else {
        result
    };
    Receipt {
        request,
        result,
        completion_ns: service.actual_ns,
        finished_ns,
        observed_epoch: EPOCH.load(Ordering::Acquire),
    }
}

fn apply(scheduler: &mut Scheduler, request: Request) -> Receipt {
    // submit routes every paired inline turn through apply_local. Here a
    // paired request can only come from recover_current with a paid grant.
    #[cfg(not(feature = "v0303-domain-budget-trial"))]
    let finished_ns = now_ns();
    // The original execution CPU captured the wall stop after the PMU stop.
    // Waiting in the mailbox is outside that execution interval.
    #[cfg(feature = "v0303-domain-budget-trial")]
    let finished_ns = request.domain_stop.unwrap_or_else(|| fatal(BUSINESS_FAULT)).2;
    #[cfg(cyxia_completion_supply)]
    if let Some(reservation) = request.completion
        && let Err(error) = completion_supply::recover(
            scheduler, request.dispatch, reservation, request.entered, request.stopped_ns, finished_ns,
        )
    {
        return Receipt {
            request,
            result: Err(error),
            completion_ns: 0,
            finished_ns,
            observed_epoch: EPOCH.load(Ordering::Acquire),
        };
    }
    #[cfg(cyxia_resident_net)]
    if request.origin == Origin::Network {
        return Receipt {
            result: scheduler.complete(
                request.dispatch,
                request.cost_ns,
                request.state,
                finished_ns,
            ),
            request,
            finished_ns,
            observed_epoch: EPOCH.load(Ordering::Acquire),
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            observation: worker_observation::snapshot(scheduler, usize::from(request.dispatch.cpu)),
        };
    }
    #[cfg(feature = "v0303-domain-budget-trial")]
    if scheduler_domain::measure(scheduler, &request, finished_ns).is_err() {
        // Never turn an unmeasured stopped grant into a refund.
        fatal(BUSINESS_FAULT);
    }
    #[cfg(not(cyxia_business_realtime))]
    let result = scheduler.settle_dispatch(
        request.dispatch,
        request.cost_ns,
        request.state,
        finished_ns,
        request.entered && !request.failed,
    );
    #[cfg(cyxia_business_realtime)]
    let result = realtime::settle_dispatch(
        scheduler,
        request.dispatch,
        request.cost_ns,
        finished_ns,
        realtime::Turn {
            state: request.state,
            entered: request.entered,
            failed: request.failed,
            periodic_sleep: request.periodic_sleep,
        },
    );
    let observed_epoch = EPOCH.load(Ordering::Acquire);
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let observation = worker_observation::snapshot(scheduler, usize::from(request.dispatch.cpu));
    #[cfg(feature = "v0303-group-parallel-trial")]
    if request.origin == Origin::Parallel && result.is_err() {
        // As before, close the shared group's custody before releasing the
        // scheduler. This handoff is scalar atomic publication, not a drain.
        // Non-IPC trials have no first-stop record, so retain the rejected
        // dispatch and scheduler error before that custody transition. The
        // sample is fixed-size atomics only and returns the original error.
        #[cfg(not(feature = "v0303-group-arena-trial"))]
        if let Err(error) = result {
            task_services::parallel::record_settlement_failure(
                request.dispatch,
                error,
                request.cost_ns,
            );
        }
        #[cfg(feature = "v0303-native-ipc-trial")]
        if let Err(error) = result {
            task_services::native_runtime::ipc::settlement_failed(
                request.dispatch,
                error,
                request.cost_ns,
                finished_ns,
                request.deadline_ns,
                &task_services::parallel::Turn {
                    state: request.state,
                    code: request.code,
                    entered: request.entered,
                    continued: request.continued,
                },
            );
        }
        #[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
        task_services::parallel::request_failed_dispatch(request.dispatch.thread);
        #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-dynamic-runtime-trial"))))]
        task_services::parallel::request_retirement(request.dispatch.core_generation);
    }
    Receipt {
        request,
        result,
        #[cfg(cyxia_completion_supply)]
        completion_ns: 0,
        finished_ns,
        observed_epoch,
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        observation,
    }
}

/// One gate attempt. None means the stopped record is durably held in this
/// boot's preallocated mailbox; it is not a refusal and must not be resubmitted.
pub(super) fn submit(request: Request) -> Option<Receipt> {
    scheduler_terminal_check();
    let slot = usize::from(request.dispatch.cpu);
    let mailbox = MAILBOXES.get(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT));
    if cpu::registered_slot() != Some(slot) || mailbox.occupied() {
        fatal(BUSINESS_FAULT);
    }
    // Like the recovery consumer, a stopped peer needs only the settlement
    // gate. Routing this through ordinary admission would send every other
    // in-flight dispatch to CPU0 while even one receipt awaits delivery.
    // No new work can start past that mailbox, so at most the other active
    // slots can compete here, once each. Never touch another slot's custody.
    if try_claim_settlement_scheduler() {
        return Some(access_scheduler(|scheduler| {
            #[cfg(cyxia_completion_supply)]
            if let Some(reservation) = request.completion {
                return apply_local(scheduler, request, reservation);
            }
            apply(scheduler, request)
        }));
    }
    // Reserve before mailbox publication, in the same atomic word used
    // by ordinary admission. Failure keeps the barrier closed; only taking
    // the paid receipt on the original CPU releases this slot's bit.
    let bit = admission_bit(slot);
    if SCHEDULER_GATE.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        fatal(BUSINESS_FAULT);
    }
    mailbox
        .publish(
            Key {
                generation: request.dispatch.core_generation,
                sequence: request.dispatch.sequence,
            },
            request,
        )
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    // Every producer, RT or GENERAL, owes CPU0 the same reliable wake after
    // the Release publication. Only the original worker can take the receipt.
    notify_settlement();
    signal_scheduler_event();
    None
}

/// A stopped worker still holds its original dispatch permit. Once the
/// scheduler becomes available it can spend its own paired service grant,
/// even if the foreground consumer has not run. The gate excludes any other
/// consumer between checking the live dispatch and claiming the mailbox.
#[cfg(all(cyxia_completion_supply, feature = "unified-cpu-pool"))]
fn finish_prepaid(slot: usize) {
    let Some(mailbox) = MAILBOXES.get(slot) else {
        return;
    };
    if !mailbox.pending() || !try_claim_settlement_scheduler() {
        return;
    }
    let applied = access_scheduler(|scheduler| {
        let active = scheduler.active(slot)?;
        let placement = signed_layout(active.core_generation, slot == 0);
        if !completion_supply::unified_qualification_allows(slot, placement) {
            return None;
        }
        let claim = mailbox.claim()?;
        let request = claim.request();
        let key = claim.key();
        if active != request.dispatch
            || usize::from(active.cpu) != slot
            || active.sequence != key.sequence
            || active.core_generation != key.generation
        {
            // Retain CLAIMED. A substituted key cannot be replayed remotely.
            fatal(BUSINESS_FAULT);
        }
        let Some(reservation) = request.completion else {
            // Unpaired dispatches must still be serviced by Recovery.
            claim.defer();
            return None;
        };
        let receipt = apply_local(scheduler, request, reservation);
        let paid = receipt.result.is_ok();
        let applied = claim.applied(receipt);
        if !paid {
            // Custody is irreversible once a grant may have been touched.
            // Never deliver a failed accounting attempt as a completion.
            fatal(BUSINESS_FAULT);
        }
        Some(applied)
    });
    if let Some(applied) = applied {
        // The original worker is already awake and takes the receipt below.
        applied.complete().unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
}

pub(super) fn take(slot: usize) -> Option<Receipt> {
    scheduler_terminal_check();
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(all(cyxia_completion_supply, feature = "unified-cpu-pool"))]
    if slot != 0 {
        // The resident's own wall gap must remain in its foreground ledger.
        finish_prepaid(slot);
    }
    let receipt = MAILBOXES.get(slot).and_then(Mailbox::take)?;
    let bit = admission_bit(slot);
    if SCHEDULER_GATE.fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        fatal(BUSINESS_FAULT);
    }
    Some(receipt)
}

/// A09 candidate-only supply class for an admitted recovery attempt. The
/// class is derived from the paid ledger turn, never from a caller-supplied
/// label. `Cpu0BudgetLedger` has no Completion class (the paired completion
/// reserve belongs to the scheduler's separate physical ledger), so only a
/// real Recovery turn can produce a supply and the admitted entry stays
/// fail-closed for Completion.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum ServiceClass {
    Recovery,
}

/// Minimum quota one paid Recovery service turn must carry. This equals the
/// resident's existing `SETTLEMENT_CPU_NS` reservation (100 us); a token-sized
/// or otherwise underfunded turn must never authorize mailbox recovery.
#[cfg(feature = "unified-cpu-pool")]
pub(super) const MIN_RECOVERY_RESERVED_NS: u64 = 100_000;

#[cfg(feature = "unified-cpu-pool")]
impl ServiceClass {
    /// Only the ledger's Recovery class maps to a service turn. Every other
    /// class (including Coordination) is refused instead of being accepted
    /// through an empty match.
    fn from_ledger(class: Class) -> Option<Self> {
        match class {
            Class::Recovery => Some(Self::Recovery),
            _ => None,
        }
    }

    pub(super) const fn minimum_reserved_ns(self) -> u64 {
        match self {
            Self::Recovery => MIN_RECOVERY_RESERVED_NS,
        }
    }
}

/// A09 candidate-only claim of a paid service turn. It is constructible only
/// from an opaque ledger `Turn` (issued by `reserve_kernel_with_wall`) and the
/// current registered execution CPU. The class, quota and deadline are copied
/// from that turn, so a caller cannot invent a paid amount, relabel a grant as
/// Completion, or move the supply to another CPU. `recover_admitted` rejects
/// an expired, wrong-class, under-quota or foreign supply before touching a
/// mailbox; `checkpoint` remains the liveness gate. Not Copy: one paid attempt
/// consumes the supply token.
/// An ineligible executing CPU consumes nothing and returns `Ok(None)`, leaving
/// the original mailbox PENDING. An expired, wrong-class, under-quota, foreign,
/// missing or invalid supply remains `Unauthorized`.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ServiceSupply {
    cpu: usize,
    class: ServiceClass,
    turn: Turn,
    reserved_ns: u64,
    deadline_ns: u64,
}

#[cfg(feature = "unified-cpu-pool")]
impl ServiceSupply {
    /// Build a supply proof from the ledger turn that actually paid for this
    /// service attempt. The CPU is read from the registered execution slot,
    /// never from a mailbox record or a caller argument.
    pub(super) fn from_grant(turn: Turn) -> Option<Self> {
        let cpu = cpu::registered_slot()?;
        if cpu >= CPUS {
            return None;
        }
        let (ledger_class, role, domain) = turn.accounting_scope();
        if role.is_some() || domain != 0 {
            return None;
        }
        let class = ServiceClass::from_ledger(ledger_class)?;
        let reserved_ns = turn.reserved_ns();
        let deadline_ns = turn.deadline_ns();
        if reserved_ns < class.minimum_reserved_ns() || deadline_ns == 0 {
            return None;
        }
        Some(Self {
            cpu,
            class,
            turn,
            reserved_ns,
            deadline_ns,
        })
    }

    pub(super) fn class(&self) -> ServiceClass {
        self.class
    }

    pub(super) fn cpu(&self) -> usize {
        self.cpu
    }

    pub(super) fn reserved_ns(&self) -> u64 {
        self.reserved_ns
    }

    pub(super) fn deadline_ns(&self) -> u64 {
        self.deadline_ns
    }

    pub(super) fn turn(&self) -> Turn {
        self.turn
    }

    /// Re-check the carried proof against the current execution CPU and wall
    /// clock. The fields are immutable after construction, but the binding is
    /// still revalidated on every admission attempt rather than cached.
    pub(super) fn is_current(&self, executing: usize, now: u64) -> bool {
        let (ledger_class, role, domain) = self.turn.accounting_scope();
        executing < CPUS
            && self.cpu == executing
            && self.class == ServiceClass::Recovery
            && ledger_class == Class::Recovery
            && role.is_none()
            && domain == 0
            && self.turn.reserved_ns() == self.reserved_ns
            && self.turn.deadline_ns() == self.deadline_ns
            && self.reserved_ns >= self.class.minimum_reserved_ns()
            && now < self.deadline_ns
    }
}

/// One opportunistic attempt, only from a quiescent mobile GENERAL
/// worker. The permit prevents exchange or retirement of its execution
/// slot. The producer retains its own permit until it takes the receipt.
#[cfg(feature = "v0303-domain-budget-trial")]
pub(super) fn recover_peer(worker: usize, epoch: u64) {
    #[cfg(cyxia_startup_catalog)]
    let retiring = super::super::role_loader::retirement_pending();
    #[cfg(not(cyxia_startup_catalog))]
    let retiring = false;
    if !(pending() || retiring) || !on_signed_cpu(worker) || !is_live_epoch(epoch) {
        return;
    }
    let token = Token { generation: epoch, plane: Plane::Business };
    let Ok(_permit) = GATES[worker].try_enter(token) else {
        return;
    };
    let Some(instance) = context_cpu(worker) else {
        return;
    };
    if !try_claim_settlement_scheduler() {
        return;
    }
    let completion = access_scheduler(|scheduler| {
        let qualified = || {
            let layout = signed_layout(epoch, worker == 0);
            (on_signed_cpu(worker)
                && layout.business_mask & layout.healthy_mask & (1 << worker) != 0
                && context_cpu(worker) == Some(instance)
                && is_live_epoch(epoch))
                .then_some((worker, epoch))
        };
        let quota = peer::Envelope {
            cpu_ns: super::super::signed_resident::DOMAIN_MAILBOX_CPU_NS,
            wall_ns: super::super::signed_resident::DOMAIN_MAILBOX_WALL_NS,
        };
        let first = NEXT.load(Ordering::Relaxed) % CPUS;
        let Some(source) = (0..CPUS)
            .map(|n| (first + n) % CPUS)
            .find(|&slot| slot != worker && MAILBOXES[slot].pending())
        else {
            #[cfg(cyxia_startup_catalog)]
            if retiring {
                peer::retire(
                    scheduler,
                    quota,
                    qualified,
                    now_ns,
                    || timer::cpu_ns(timer::cpu_ticks()),
                    |pay| super::super::role_loader::retire_one_paid(pay).is_ok(),
                ).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            return None;
        };
        let applied = peer::recover(
            scheduler,
            source,
            &MAILBOXES[source],
            quota,
            qualified,
            now_ns,
            || timer::cpu_ns(timer::cpu_ticks()),
        )
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT))?;
        NEXT.store((source + 1) % CPUS, Ordering::Relaxed);
        Some(Completion(applied, source, false))
    });
    if let Some(completion) = completion {
        complete(completion);
    }
}

pub(super) fn recover(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    // The caller owns an actual independent Recovery grant. Its single
    // foreground consumer visits every mailbox slot and applies at most one.
    if cpu::registered_slot() != Some(0) {
        return Err(SvcError::Unauthorized);
    }
    recover_current(checkpoint)
}

/// A09 candidate: a CPU admitted by the frozen eligibility predicate may
/// consume a mailbox with its own already-paid Recovery turn.
/// `admitted` is re-evaluated on every attempt (never a cached allow) and is
/// supplied by the eventual G1 eligibility owner; this module defines no
/// eligibility encoding. An ineligible CPU consumes nothing and returns
/// `Ok(None)` so the original record stays PENDING for a later qualified
/// consumer; only a missing execution slot, a forged/foreign/zero supply or a
/// mailbox identity mismatch remains `Unauthorized`. `submit`/`take` remain
/// bound to the original CPU.
#[cfg(feature = "unified-cpu-pool")]
pub(super) fn recover_admitted(
    admitted: &mut dyn FnMut(usize) -> bool,
    supply: ServiceSupply,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    let Some(executing) = cpu::registered_slot() else {
        return Err(SvcError::Unauthorized);
    };
    if !supply.is_current(executing, now_ns()) {
        return Err(SvcError::Unauthorized);
    }
    if !admitted(executing) {
        return Ok(None);
    }
    recover_current(checkpoint)
}

fn recover_current(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    scheduler_terminal_check();
    checkpoint()?;
    let first = NEXT.load(Ordering::Relaxed) % CPUS;
    // When CPU0 owns an unpaid business grant it can only service its own
    // verified stop. Retire that debt before picking another CPU's receipt.
    #[cfg(feature = "v0303-domain-budget-trial")]
    let first = if MAILBOXES[0].pending() { 0 } else { first };
    let Some(slot) = (0..CPUS)
        .map(|n| (first + n) % CPUS)
        .find(|&slot| MAILBOXES[slot].pending())
    else {
        return Ok(None);
    };
    if !try_claim_settlement_scheduler() {
        return Ok(None);
    }
    // Slot selection and gate acquisition are charged to this same turn.
    // Check again before taking custody: apply cannot be partially retried.
    // This pre-claim checkpoint is required for every build. It previously
    // ran only for the dynamic non-realtime profile; realtime and ordinary
    // paths could cross their remaining grant while waiting for the gate.
    if let Err(error) = checkpoint() {
        release_scheduler();
        return Err(error);
    }
    let Some(claim) = MAILBOXES[slot].claim() else {
        release_scheduler();
        return Ok(None);
    };
    let request = claim.request();
    #[cfg(any(feature = "unified-cpu-pool", feature = "v0303-domain-budget-trial"))]
    {
        let key = claim.key();
        if usize::from(request.dispatch.cpu) != slot
            || request.dispatch.core_generation != key.generation
            || request.dispatch.sequence != key.sequence
        {
            // A misrouted or substituted record is not this mailbox's
            // original dispatch. Retain CLAIMED custody (single consumer, no
            // replay), release the gate and fail closed.
            release_scheduler();
            return Err(SvcError::Unauthorized);
        }
    }
    let (receipt, realtime) = access_scheduler(|scheduler| {
        // Classify the exact live dispatch before apply retires it. This is a
        // read under the scheduler gate and must never affect settlement.
        #[cfg(cyxia_business_realtime)]
        let realtime = scheduler
            .active_is_realtime(&request.dispatch)
            .unwrap_or(false);
        #[cfg(not(cyxia_business_realtime))]
        let realtime = false;
        #[cfg(feature = "v0303-domain-budget-trial")]
        {
            let receipt = scheduler_domain::recover(scheduler, request, apply)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            (receipt, realtime)
        }
        #[cfg(not(feature = "v0303-domain-budget-trial"))]
        {
            (apply(scheduler, request), realtime)
        }
    });
    #[cfg(feature = "v0303-domain-budget-trial")]
    let Some(receipt) = receipt else {
        claim.defer();
        return Ok(None);
    };
    NEXT.store((slot + 1) % CPUS, Ordering::Relaxed);
    Ok(Some(Completion(claim.applied(receipt), slot, realtime)))
}

pub(super) fn complete(completion: Completion) {
    #[cfg(cyxia_business_realtime)]
    let (slot, realtime) = (completion.1, completion.2);
    completion
        .0
        .complete()
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    signal_scheduler_event();
    // The mailbox is COMPLETE before this best-effort IPI. Send it only for a
    // dispatch classified as realtime before apply: GENERAL work consumes the
    // existing scheduler gate and must not multiply GIC traffic. All workers
    // can consume the SEV above with a timer backup. The hint never claims or
    // applies a record and the worker's POLL_NS fallback remains mandatory.
    #[cfg(cyxia_business_realtime)]
    if realtime {
        super::wake_completed_worker(slot);
    }
}
