//! Bounded settlement of a stopped dispatch, with independently paid fallback.
//!
//! The execution CPU captures its immutable receipt before yielding. A failed
//! gate attempt publishes one record; it never waits with IRQs masked or runs
//! the workload again. The resident's existing Recovery ledger pays fallback
//! work and settles that grant before publishing the result to the worker.
use super::*;
use core::sync::atomic::AtomicUsize;
use cyxia_prototype::domains::{Error as ScheduleError, tasks::Dispatch};

#[path = "settlement/mailbox.rs"]
mod mailbox;
use mailbox::{Applied, Key, Mailbox};

// Execution slots in the admitted AArch64 profile, including bootstrap CPU0.
// This is not BUSINESS_CORES (the number of signed root images).
const CPUS: usize = 4;
// The existing profile's slots fit above the scheduler's held bit. These
// bits are admission barriers, not receipts, CPU ownership or resource grants.
const _: () = assert!(CPUS < u8::BITS as usize);

fn admission_bit(slot: usize) -> u8 {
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
    pub finished_ns: u64,
    pub observed_epoch: u64,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub observation: [u64; 4],
}

static MAILBOXES: [Mailbox<Request, Receipt>; CPUS] = [const { Mailbox::new() }; CPUS];
static NEXT: AtomicUsize = AtomicUsize::new(0);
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
/// repeat application or release its dispatch permit.
pub(in super::super) struct Completion(Applied<'static, Request, Receipt>);

pub(super) fn pending() -> bool {
    MAILBOXES.iter().any(Mailbox::pending)
}

pub(super) fn occupied() -> bool {
    MAILBOXES.iter().any(Mailbox::occupied)
}

fn apply(scheduler: &mut Scheduler, request: Request) -> Receipt {
    let finished_ns = now_ns();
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
        return Some(access_scheduler(|scheduler| apply(scheduler, request)));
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
    // the Release publication. The worker's own receipt polling is unchanged.
    notify_settlement();
    signal_scheduler_event();
    None
}

pub(super) fn take(slot: usize) -> Option<Receipt> {
    scheduler_terminal_check();
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    let receipt = MAILBOXES.get(slot).and_then(Mailbox::take)?;
    let bit = admission_bit(slot);
    if SCHEDULER_GATE.fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        fatal(BUSINESS_FAULT);
    }
    Some(receipt)
}

/// A09 candidate-only supply class for an admitted recovery attempt. Both
/// classes must already be reserved and paid by the executing CPU's own
/// ledger before `recover_admitted` is entered.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum ServiceClass {
    Recovery,
    Completion,
}

/// A09 candidate-only caller claim of a paid service turn. It binds the
/// reservation to one executing CPU slot; `recover_admitted` rejects a zero
/// reservation, a foreign CPU and any ineligible slot. The caller's ledger
/// remains the payment authority and `checkpoint` remains its liveness gate.
/// Not Copy: one paid attempt consumes the token.
#[cfg(feature = "unified-cpu-pool")]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ServiceSupply {
    cpu: usize,
    class: ServiceClass,
    paid_ns: u64,
}

#[cfg(feature = "unified-cpu-pool")]
impl ServiceSupply {
    pub(super) const fn new(cpu: usize, class: ServiceClass, paid_ns: u64) -> Self {
        Self {
            cpu,
            class,
            paid_ns,
        }
    }
}

pub(super) fn recover(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    // The caller owns an actual independent Recovery grant. Its single
    // foreground consumer visits at most four slots and applies at most one.
    if cpu::registered_slot() != Some(0) {
        return Err(SvcError::Unauthorized);
    }
    recover_current(checkpoint)
}

/// A09 candidate: a CPU admitted by the frozen eligibility predicate may
/// consume a mailbox with its own already-paid Recovery/Completion turn.
/// `admitted` is re-evaluated on every attempt (never a cached allow) and is
/// supplied by the eventual G1 eligibility owner; this module defines no
/// eligibility encoding. `submit`/`take` remain bound to the original CPU.
#[cfg(feature = "unified-cpu-pool")]
pub(super) fn recover_admitted(
    admitted: &mut dyn FnMut(usize) -> bool,
    supply: ServiceSupply,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    let Some(executing) = cpu::registered_slot() else {
        return Err(SvcError::Unauthorized);
    };
    match supply.class {
        ServiceClass::Recovery | ServiceClass::Completion => {}
    }
    if executing >= CPUS || supply.cpu != executing || supply.paid_ns == 0 || !admitted(executing) {
        return Err(SvcError::Unauthorized);
    }
    recover_current(checkpoint)
}

fn recover_current(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    scheduler_terminal_check();
    checkpoint()?;
    let first = NEXT.load(Ordering::Relaxed) % CPUS;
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
    #[cfg(all(feature = "v0303-dynamic-runtime-trial", not(cyxia_business_realtime)))]
    if let Err(error) = checkpoint() {
        release_scheduler();
        return Err(error);
    }
    let Some(claim) = MAILBOXES[slot].claim() else {
        release_scheduler();
        return Ok(None);
    };
    #[cfg(feature = "unified-cpu-pool")]
    {
        let request = claim.request();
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
    let receipt = access_scheduler(|scheduler| apply(scheduler, claim.request()));
    NEXT.store((slot + 1) % CPUS, Ordering::Relaxed);
    Ok(Some(Completion(claim.applied(receipt))))
}

pub(super) fn complete(completion: Completion) {
    completion
        .0
        .complete()
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    signal_scheduler_event();
}
