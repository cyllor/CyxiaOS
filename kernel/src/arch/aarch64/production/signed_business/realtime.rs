//! Normal signed-task RT adapter and bounded observations.
//!
//! The existing Scheduler owns admission, Dispatch and CPU accounting.
//! Producers only copy fixed records; CPU0 drains them through the existing
//! accounted console path. A full trace never grants or changes task rights.
use super::native_turn::NATIVE_TURN_NS;
use super::*;
use core::cell::UnsafeCell;
use core::sync::atomic::AtomicUsize;
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_kernel_core::console::OutputQueue;
use cyxia_kernel_core::security::realtime::{REALTIME_BYTES, VerifiedRealtime};
use cyxia_prototype::domains::{
    Error as ScheduleError,
    tasks::{Dispatch, RealtimeFailure, RealtimeStatus},
};

const MANIFEST: &[u8; REALTIME_BYTES] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-realtime.bin"
));
const SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-realtime.sig"
));
const CPUS: usize = BUSINESS_CORES + 1;
const RECORDS: usize = 128;

#[derive(Clone, Copy)]
struct Event {
    kind: u64,
    a: u64,
    b: u64,
    c: u64,
}
impl Event {
    const EMPTY: Self = Self {
        kind: 0,
        a: 0,
        b: 0,
        c: 0,
    };
}

struct Trace {
    events: UnsafeCell<[Event; RECORDS]>,
    written: AtomicUsize,
    read: AtomicUsize,
    lost: AtomicU64,
    reported_loss: AtomicU64,
}
// Each registered CPU is the sole producer of its own queue; the boot CPU
// produces only into queue zero. Only CPU0 consumes. Release/Acquire keeps a
// record immutable until its consumer releases that exact slot for reuse.
unsafe impl Sync for Trace {}
impl Trace {
    const fn new() -> Self {
        Self {
            events: UnsafeCell::new([Event::EMPTY; RECORDS]),
            written: AtomicUsize::new(0),
            read: AtomicUsize::new(0),
            lost: AtomicU64::new(0),
            reported_loss: AtomicU64::new(0),
        }
    }
    fn push(&self, event: Event) {
        let written = self.written.load(Ordering::Relaxed);
        let read = self.read.load(Ordering::Acquire);
        let Some(next) = written.checked_add(1) else {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if written.saturating_sub(read) >= RECORDS {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // SAFETY: this CPU exclusively owns this non-published slot, and the
        // consumer has released it before we reuse the ring position.
        unsafe {
            (*self.events.get())[written % RECORDS] = event;
        }
        self.written.store(next, Ordering::Release);
    }
}

#[unsafe(link_section = ".bss.sec_n")]
static TRACES: [Trace; CPUS] = [const { Trace::new() }; CPUS];
static NEXT_QUEUE: AtomicUsize = AtomicUsize::new(0);
static LAST_RELEASE: [AtomicU64; CPUS] = [const { AtomicU64::new(u64::MAX) }; CPUS];
static STOPPED: [AtomicBool; CPUS] = [const { AtomicBool::new(false) }; CPUS];
static NEXT_EVENT: [AtomicU64; CPUS] = [const { AtomicU64::new(u64::MAX) }; CPUS];
pub(super) const TRACE_BYTES: usize = core::mem::size_of::<[Trace; CPUS]>()
    + core::mem::size_of::<AtomicUsize>()
    + core::mem::size_of::<[AtomicU64; CPUS]>()
    + core::mem::size_of::<[AtomicU64; CPUS]>()
    + core::mem::size_of::<[AtomicBool; CPUS]>();

fn emit(label: &'static str, slot: usize, b: u64, c: u64) {
    let kind = match label {
        "RT_ADMIT" => 1,
        "RT_LIMIT" => 2,
        "RT_ANCHOR" => 3,
        "RT_RELEASE" => 4,
        "RT_SETTLE" => 5,
        "RT_COMPLETE" => 6,
        "RT_STOP" => 7,
        "RT_TAIL" => 9,
        _ => return,
    };
    if let Some(queue) = cpu::registered_slot().and_then(|cpu| TRACES.get(cpu)) {
        queue.push(Event {
            kind,
            a: slot as u64,
            b,
            c,
        });
    }
}

pub(super) fn update_alarm(scheduler: &Scheduler, slot: usize) {
    if let Some(alarm) = NEXT_EVENT.get(slot) {
        alarm.store(
            scheduler.next_realtime_event(slot).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }
}

pub(super) fn idle_until(slot: usize, now: u64, ordinary: u64) -> u64 {
    let next = NEXT_EVENT
        .get(slot)
        .map_or(u64::MAX, |v| v.load(Ordering::Acquire));
    // A stale hint never grants execution or creates an unbounded busy loop.
    if next > now {
        ordinary.min(next)
    } else {
        ordinary
    }
}

pub(super) fn authorize(config: &VerifiedOfflineConfig<'_>) -> Result<VerifiedRealtime, Error> {
    startup_catalog::qualify_realtime(config, MANIFEST, SIGNATURE).map_err(|_| Error::Denied)
}

pub(super) fn admitted(slot: usize, task: ObjectKey, contract: PeriodicContract) {
    emit("RT_ADMIT", slot, task.id, contract.period_ns);
    emit("RT_LIMIT", slot, contract.budget_ns, contract.deadline_ns);
    emit(
        "RT_ANCHOR",
        slot,
        contract.anchor_ns,
        u64::from(contract.priority),
    );
}

/// Only the boot owner calls this under the original Scheduler gate, after
/// control readiness and before the business epoch is published. Preparation
/// and control startup never consume a job's first period.
pub(super) fn activate(
    scheduler: &mut Scheduler,
    epoch: u64,
    activation_ns: u64,
) -> Result<(), ScheduleError> {
    scheduler.activate_staged_realtime(epoch, activation_ns)?;
    for slot in 1..=BUSINESS_CORES {
        let task = thread(slot, epoch);
        if let Some(status) = scheduler.realtime_status(task)? {
            admitted(slot, task, status.contract);
        }
        update_alarm(scheduler, slot);
    }
    Ok(())
}

fn root_slot(key: ObjectKey) -> Option<usize> {
    let slot = usize::try_from(key.id.checked_sub(BUSINESS_THREAD_ID_BASE)?).ok()?;
    (1..=BUSINESS_CORES).contains(&slot).then_some(slot)
}

pub(super) fn dispatched(scheduler: &Scheduler, dispatch: Dispatch) {
    let Some(slot) = root_slot(dispatch.thread) else {
        return;
    };
    let Ok(Some(status)) = scheduler.realtime_status(dispatch.thread) else {
        return;
    };
    if let (Some(nominal), Some(deadline)) = (status.nominal_ns, status.deadline_ns)
        && LAST_RELEASE[slot].swap(nominal, Ordering::Relaxed) != nominal
    {
        emit("RT_RELEASE", slot, nominal, deadline);
    }
}

fn stopped(slot: usize, status: RealtimeStatus) {
    let Some(failure) = status.failure else {
        return;
    };
    if STOPPED[slot].swap(true, Ordering::Relaxed) {
        return;
    }
    let reason = match failure {
        RealtimeFailure::Budget => 1,
        RealtimeFailure::Deadline => 2,
        RealtimeFailure::Revoked => 3,
        RealtimeFailure::Generation => 4,
        RealtimeFailure::Clock => 5,
        RealtimeFailure::Overflow => 6,
        RealtimeFailure::StopReserve => 7,
    };
    emit("RT_STOP", slot, reason, status.consumed_ns);
}

pub(super) fn terminal(scheduler: &Scheduler, task: ObjectKey) -> bool {
    let Some(slot) = root_slot(task) else {
        return false;
    };
    let Ok(Some(status)) = scheduler.realtime_status(task) else {
        return false;
    };
    stopped(slot, status);
    status.failure.is_some()
}

/// Called after an unstarted grant was returned under the same scheduler
/// gate. A short F12 window or unrelated timer is retried. Only an actual
/// job tail can make the next native entry impossible for the whole job.
pub(super) fn unusable(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    exit_margin_ns: u64,
    cancelled_ns: u64,
) -> Result<bool, ScheduleError> {
    let Some(status) = scheduler.realtime_status(dispatch.thread)? else {
        return Ok(false);
    };
    if status.contract.budget_ns.saturating_sub(status.consumed_ns) != dispatch.reserved_ns {
        return Ok(false);
    }
    let stopped =
        scheduler.exhaust_realtime_if_unusable(dispatch.thread, exit_margin_ns, NATIVE_TURN_NS)?;
    if stopped {
        if status
            .deadline_ns
            .is_some_and(|deadline| cancelled_ns < deadline)
            && dispatch.reserved_ns > exit_margin_ns
            && let Some(slot) = root_slot(dispatch.thread)
        {
            emit("RT_TAIL", slot, dispatch.reserved_ns, cancelled_ns);
        }
        terminal(scheduler, dispatch.thread);
    }
    Ok(stopped)
}

/// Only a successfully authenticated native Sleep syscall can supply this
/// boundary. A Linux syscall or generic I/O Blocked result cannot fabricate
/// completion by sharing a numeric syscall value.
pub(super) fn sleep_request(context: &user::Context, native_abi: bool) -> Option<u64> {
    if !native_abi {
        return None;
    }
    let call = decode_aarch64_lifecycle_svc_v3(ABI_VERSION, context.esr, &context.regs).ok()?;
    (call.operation == Syscall::Sleep).then_some(call.args[0])
}

pub(super) struct Turn {
    pub state: RunState,
    pub entered: bool,
    pub failed: bool,
    pub periodic_sleep: Option<u64>,
}

/// Preserve the normal policy-acknowledgement rules while distinguishing a
/// real entry that faulted from a proven no-entry cancellation. A stalled
/// counter after either kind of real entry must retain the active receipt.
pub(super) fn settle_dispatch(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    actual_ns: u64,
    finished_ns: u64,
    turn: Turn,
) -> Result<(), ScheduleError> {
    let Turn {
        state,
        entered,
        failed,
        periodic_sleep,
    } = turn;
    if scheduler.active(usize::from(dispatch.cpu)) != Some(dispatch) {
        return Err(ScheduleError::Stale);
    }
    let realtime = scheduler.realtime_status(dispatch.thread)?.is_some();
    let unknown_execution = realtime && entered && actual_ns == 0;
    if realtime && failed && !unknown_execution {
        // Close before charging the fault so Exited cannot acknowledge a
        // successfully completed job. Revocation retains active and debt.
        scheduler.revoke_realtime(dispatch.thread)?;
    }
    let result = scheduler.settle_dispatch(
        dispatch,
        actual_ns,
        state,
        finished_ns,
        entered && (!failed || unknown_execution),
    );
    settled(
        scheduler,
        dispatch,
        actual_ns,
        finished_ns,
        state,
        if entered && !failed {
            periodic_sleep
        } else {
            None
        },
        result,
    )
}

fn settled(
    scheduler: &mut Scheduler,
    dispatch: Dispatch,
    actual_ns: u64,
    finished_ns: u64,
    state: RunState,
    periodic_sleep: Option<u64>,
    result: Result<(), ScheduleError>,
) -> Result<(), ScheduleError> {
    let Some(slot) = root_slot(dispatch.thread) else {
        return result;
    };
    let Ok(Some(status)) = scheduler.realtime_status(dispatch.thread) else {
        return result;
    };
    if actual_ns > 0 && scheduler.active(usize::from(dispatch.cpu)).is_none() {
        emit("RT_SETTLE", slot, actual_ns, status.consumed_ns);
    }
    if !super::is_live_epoch(dispatch.core_generation) {
        scheduler.revoke_realtime(dispatch.thread)?;
    }
    let mut result = result;
    if result.is_ok()
        && state == RunState::Blocked
        && periodic_sleep.is_some_and(|wake| wake >= status.next_release_ns)
    {
        result =
            scheduler.finish_realtime_job(dispatch.thread, status.next_release_ns, finished_ns);
    }
    let status = scheduler
        .realtime_status(dispatch.thread)?
        .ok_or(ScheduleError::Stale)?;
    if status.failure.is_some() {
        stopped(slot, status);
        return Err(ScheduleError::Expired);
    }
    if result.is_ok() && status.completed {
        emit("RT_COMPLETE", slot, finished_ns, status.next_release_ns);
    }
    result
}

pub(super) fn trace_pending() -> bool {
    TRACES.iter().any(|queue| {
        queue.read.load(Ordering::Relaxed) != queue.written.load(Ordering::Acquire)
            || queue.lost.load(Ordering::Relaxed) != queue.reported_loss.load(Ordering::Relaxed)
    })
}

/// One fixed-size record per call. Failed enqueue leaves the record intact;
/// the main resident loop accounts construction and output to Coordination.
pub(super) fn queue_trace(pending: &mut OutputQueue<128>) -> Result<(), Error> {
    if cpu::slot() != 0 {
        return Err(Error::Denied);
    }
    if pending.pending() != 0 {
        return Ok(());
    }
    let first = NEXT_QUEUE.load(Ordering::Relaxed) % CPUS;
    for step in 0..CPUS {
        let slot = (first + step) % CPUS;
        let queue = &TRACES[slot];
        let read = queue.read.load(Ordering::Relaxed);
        let written = queue.written.load(Ordering::Acquire);
        let lost = queue.lost.load(Ordering::Relaxed);
        let loss = lost != queue.reported_loss.load(Ordering::Relaxed);
        if read == written && !loss {
            continue;
        }
        let event = if loss {
            Event {
                kind: 8,
                a: slot as u64,
                b: lost,
                c: 0,
            }
        } else {
            // SAFETY: this published slot cannot be reused until read advances.
            unsafe { (*queue.events.get())[read % RECORDS] }
        };
        let label = match event.kind {
            1 => "RT_ADMIT",
            2 => "RT_LIMIT",
            3 => "RT_ANCHOR",
            4 => "RT_RELEASE",
            5 => "RT_SETTLE",
            6 => "RT_COMPLETE",
            7 => "RT_STOP",
            8 => "RT_TRACE_LOST",
            9 => "RT_TAIL",
            _ => return Err(Error::Invalid),
        };
        let mut text = [0; 112];
        let payload = super::super::report_payload(&mut text, label, event.a, event.b, event.c);
        crate::machine::enqueue_resident_frame(pending, payload).map_err(|_| Error::Denied)?;
        if loss {
            queue.reported_loss.store(lost, Ordering::Relaxed);
        } else {
            queue.read.store(read + 1, Ordering::Release);
        }
        NEXT_QUEUE.store((slot + 1) % CPUS, Ordering::Relaxed);
        return Ok(());
    }
    Ok(())
}
