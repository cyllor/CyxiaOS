//! Optional reference parent for mobile, signed GENERAL roots. The scheduler
//! gate protects both ledgers. Existing RT contracts, service roots and
//! paired completion grants require a different admission policy.
use super::{Error, Scheduler, now_ns, settlement::Request, timer};
use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{
            GrantKey, GrantRegistry, Interval,
            reference_profile::{REF_A53_SUBJECT, REF_A53_TIMEBASE_ID},
        },
        time::{ExecutionSample, ExecutionTime, Instant},
        topology::CpuRef,
    },
};
use cyxia_prototype::domains::Error as ScheduleError;

#[cfg(any(
    not(cyxia_mobile_roots),
    cyxia_business_realtime,
    cyxia_business_task_services,
    cyxia_resident_net,
    cyxia_completion_supply,
    feature = "unified-cpu-pool"
))]
compile_error!(
    "domain trial requires signed mobile GENERAL roots, CYXIA_COMPLETION_SUPPLY=0 and no A09 kernel candidate"
);

/// Only the boot owner can attach. A publication retry may reuse the same
/// sealed budget, but may neither mint a second grant nor reset its window.
pub(super) fn attach(scheduler: &mut Scheduler, epoch: u64) -> Result<(), Error> {
    let generation = NonZeroU64::new(epoch).ok_or(Error::Denied)?;
    let key = GrantKey {
        boot_epoch: generation,
        grant: Identity {
            id: 0xd0a1_0001,
            generation: epoch,
        },
        config_epoch: generation,
        authority_epoch: generation,
    };
    if let Some(budget) = scheduler.domain_budget() {
        if budget.key() != key || scheduler.domain_subject() != Some(REF_A53_SUBJECT) {
            return Err(Error::Denied);
        }
        return scheduler.audit_recovery_pool().map_err(|_| Error::Denied);
    }
    let instant = Instant {
        timebase: NonZeroU64::new(REF_A53_TIMEBASE_ID).ok_or(Error::Denied)?,
        time: TimeNs(now_ns()),
    };
    let mut grants = GrantRegistry::<1>::new(generation);
    let (parent, reserve) = Scheduler::reference_domain_budget_with_recovery_and_cpu_generation(
        &mut grants,
        key,
        instant,
        generation,
    )
    .map_err(|_| Error::Denied)?;
    scheduler
        .attach_domain_with_dispatch_deadline(parent, REF_A53_SUBJECT)
        .map_err(|_| Error::Denied)?;
    scheduler
        .attach_recovery_pool(reserve)
        .map_err(|_| Error::Denied)
}

fn sample(slot: usize, epoch: u64, ticks: u64) -> Result<ExecutionSample, ScheduleError> {
    let generation = NonZeroU64::new(epoch).ok_or(ScheduleError::Auth)?;
    Ok(ExecutionSample {
        cpu: CpuRef::new(slot as u64, generation),
        counter_generation: generation,
        ticks,
    })
}

pub(super) fn stage_start(
    scheduler: &mut Scheduler,
    slot: usize,
    epoch: u64,
    started: u64,
    now: u64,
    maximum: u64,
) -> Result<(), ScheduleError> {
    let first = sample(slot, epoch, started)?;
    if scheduler
        .recovery_pool()
        .ok_or(ScheduleError::NotReady)?
        .window_end_ns()
        <= now
    {
        scheduler.roll_recovery_window(now)?;
    }
    let parent = scheduler.domain_budget().ok_or(ScheduleError::NotReady)?;
    if parent.admissions_closed() {
        return Err(ScheduleError::Budget);
    }
    let cpu = parent
        .cpu_account(first.cpu)
        .map_err(|_| ScheduleError::Stale)?;
    let subject = parent
        .subject_account(REF_A53_SUBJECT)
        .map_err(|_| ScheduleError::Auth)?;
    // The native entry needs a full guarded slice. Wait without selecting a
    // local grant when the reserved recovery permit or the window limits bind.
    if subject.permits_in_use >= subject.limit.parallel
        || subject.available_ns() < maximum
        || cpu.available_ns() < maximum
        // Keep the second half for stops and paid mailbox service. There
        // is no trustworthy PMU sample at a crossed window boundary.
        || parent.window_end_ns().saturating_sub(now) < parent.cadence().period_ns.get() / 2
    {
        return Err(ScheduleError::Busy);
    }
    scheduler.stage_domain_start(slot, first)
}

pub(super) fn stop(request: &mut Request, started: u64) -> Result<(), Error> {
    let stopped = timer::cpu_ticks();
    request.cost_ns = timer::cpu_ns(stopped.checked_sub(started).ok_or(Error::Clock)?);
    request.domain_stop = Some((started, stopped, now_ns()));
    Ok(())
}

/// The mailbox carries the original CPU samples. A recovering CPU must not
/// substitute its own counter or invent an intermediate boundary sample.
pub(super) fn measure(
    scheduler: &mut Scheduler,
    request: &Request,
    finished_ns: u64,
) -> Result<(), ScheduleError> {
    let parent = scheduler.domain_budget().ok_or(ScheduleError::NotReady)?;
    let d = request.dispatch;
    let (first, last, _) = request.domain_stop.ok_or(ScheduleError::NotReady)?;
    let slot = usize::from(d.cpu);
    let elapsed = ExecutionTime::measure(
        sample(slot, d.core_generation, first)?,
        sample(slot, d.core_generation, last)?,
        NonZeroU64::new(timer::cpu_frequency()).ok_or(ScheduleError::Range)?,
    )
    .map_err(|_| ScheduleError::Stale)?;
    if elapsed.as_ns().0 != request.cost_ns || finished_ns > parent.window_end_ns() {
        return Err(ScheduleError::Budget);
    }
    let at = |ns| Instant {
        timebase: parent.cadence().timebase,
        time: TimeNs(ns),
    };
    let interval = Interval {
        start: at(d.started_ns),
        end: at(finished_ns),
        execution: Some(elapsed),
    };
    scheduler.stage_domain_measurement(d, interval, None)
}

/// The resident already pays for the whole CPU0 recovery turn. Bound the
/// mailbox application inside that turn by the domain's independent R share.
/// The caller holds the checked, unique mailbox claim and the scheduler gate.
/// None is a pre-application refusal only. Exhaustion by a concurrent peer
/// leaves the original business grant and mailbox available for a later turn.
pub(super) fn recover<T>(
    scheduler: &mut Scheduler,
    request: Request,
    apply: impl FnOnce(&mut Scheduler, Request) -> T,
) -> Result<Option<T>, ScheduleError> {
    use super::super::signed_resident::DOMAIN_MAILBOX_CPU_NS as SETTLEMENT_CPU_NS;
    use cyxia_prototype::domains::tasks::ExecutionStop;
    let d = request.dispatch;
    if request.domain_stop.is_none() || scheduler.active(usize::from(d.cpu)) != Some(d) {
        return Err(ScheduleError::Stale);
    }
    let now = now_ns();
    let grant = if d.cpu == 0 {
        scheduler.reserve_stopped_recovery(d, now, SETTLEMENT_CPU_NS, |live| {
            if live != request.dispatch {
                return Err(ScheduleError::Stale);
            }
            Ok(if request.entered {
                ExecutionStop::Returned
            } else {
                ExecutionStop::NotEntered
            })
        })
    } else {
        scheduler.reserve_recovery(0, d.core_generation, now, SETTLEMENT_CPU_NS)
    };
    let grant = match grant {
        Ok(grant) => grant,
        Err(ScheduleError::Budget | ScheduleError::Busy | ScheduleError::NotReady) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let start = timer::cpu_ticks();
    let receipt = apply(scheduler, request);
    scheduler.consume_recovery(grant, 0, d.core_generation, timer::cpu_elapsed_ns(start))?;
    Ok(Some(receipt))
}
