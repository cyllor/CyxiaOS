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
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&MAILBOXES) + core::mem::size_of_val(&NEXT);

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
    mailbox
        .publish(
            Key {
                generation: request.dispatch.core_generation,
                sequence: request.dispatch.sequence,
            },
            request,
        )
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(cyxia_business_realtime)]
    notify_settlement();
    signal_scheduler_event();
    None
}

pub(super) fn take(slot: usize) -> Option<Receipt> {
    scheduler_terminal_check();
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    MAILBOXES.get(slot).and_then(Mailbox::take)
}

pub(super) fn recover(
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<Option<Completion>, SvcError> {
    // The caller owns an actual independent Recovery grant. Its single
    // foreground consumer visits at most four slots and applies at most one.
    if cpu::registered_slot() != Some(0) {
        return Err(SvcError::Unauthorized);
    }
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
    let Some(claim) = MAILBOXES[slot].claim() else {
        release_scheduler();
        return Ok(None);
    };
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
