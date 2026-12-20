//! A GENERAL dispatch can have one local credit and one matching parent turn.
//! The boot owner attaches a kernel-core ledger before any dispatch. Local
//! selection comes first. Parent refusal refunds the unstarted local grant.
//! Settlement validates both receipts before charging the parent and committing
//! the local transition. Late execution remains charged and closes admission.
//!
//! Native mobile roots supply the original CPU's two PMU samples and wall stop.
//! Their counter generation is the opened layout generation. A crossing needs
//! a separate boundary measurement. Only the host model uses the synthetic
//! nanosecond bridge for nonzero intervals. Unstarted cancellation has zero cost.
//!
//! The scheduler trusts its caller for the stop fact, as in the local API.
//! RT, paired completion, service dispatch and resizing require other contracts
//! and are rejected with an attached domain. No qualification gate is changed.

use super::{Dispatch, Error as SchedulerError, Scheduler, SchedulingProfile};
use crate::domains::Error;
use core::num::NonZeroU64;

use cyxia_contracts::TimeNs;
use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::v0302::budget::domain_budget::{DomainBudget, DomainDeployment, Turn};
use cyxia_kernel_core::v0302::budget::reference_profile::reference_a53_qemu4_checked;
use cyxia_kernel_core::v0302::budget::{Error as BudgetError, GrantKey, GrantRegistry, Interval};
use cyxia_kernel_core::v0302::time::{ExecutionSample, ExecutionTime, Instant};
use cyxia_kernel_core::v0302::topology::CpuRef;

/// Fixed parent-ledger capacity for one domain-aware `Scheduler`.
///
/// `DomainBudget` is a const-generic type; the default scheduler is not
/// generic over CPU counts. This profile matches the scheduler's 64 CPU
/// positions and reserves eight delegated subjects and sixteen in-flight
/// parent turns.
pub const DOMAIN_SCHEDULER_CPUS: usize = 64;
pub const DOMAIN_SCHEDULER_SUBJECTS: usize = 8;
pub const DOMAIN_SCHEDULER_TURNS: usize = 16;

/// The single kernel-core parent ledger accepted by
/// `Scheduler::new_with_domain_budget`.
pub type SchedulerDomainBudget =
    DomainBudget<DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS>;

/// Frequency used by the host-model ns-equivalent bridge
/// (`Scheduler::stage_domain_measurement_ns`).
///
/// The helper adds the caller's already-measured `actual_ns` to the stored
/// start sample's `ticks` and reports this frequency to `ExecutionTime`.
/// `actual_ns` is a CPU-nanosecond value supplied by the caller, not a PMU
/// reading owned by this module. The locked QEMU AArch64 PMCCNTR is defined
/// at 1 GHz by `timer::cpu_frequency()`, which makes the arithmetic units
/// agree for that candidate only; this constant is neither a calibration nor
/// independent native timing evidence. The native AArch64 adapter stages its
/// observed start/end pair through `stage_domain_measurement` instead.
pub const DOMAIN_NS_COUNTER_HZ: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug)]
struct PendingTurn {
    turn: Turn,
    cpu: CpuRef,
    dispatch: Dispatch,
    start: ExecutionSample,
}

#[derive(Clone, Copy, Debug)]
struct StagedEvidence {
    dispatch: Dispatch,
    before: Interval,
    after: Option<Interval>,
}

pub(super) struct DomainAccounting {
    budget: SchedulerDomainBudget,
    subject: Identity,
    use_dispatch_deadline: bool,
    /// Caller-supplied starting counter sample for the next dispatch on a CPU.
    starts: [Option<ExecutionSample>; DOMAIN_SCHEDULER_CPUS],
    /// One parent turn for each exact active local dispatch.
    pending: [Option<PendingTurn>; DOMAIN_SCHEDULER_TURNS],
    /// Measured interval evidence staged for the matching pending turn.
    evidence: [Option<StagedEvidence>; DOMAIN_SCHEDULER_TURNS],
}

fn map_budget_error(error: BudgetError) -> SchedulerError {
    match error {
        BudgetError::Unauthorized => SchedulerError::Auth,
        BudgetError::Stale => SchedulerError::Stale,
        BudgetError::Conflict => SchedulerError::Conflict,
        BudgetError::Busy => SchedulerError::Busy,
        BudgetError::Unknown => SchedulerError::NotReady,
        BudgetError::Clock => SchedulerError::Stale,
        BudgetError::Capacity
        | BudgetError::Expired
        | BudgetError::Exhausted
        | BudgetError::Invalid => SchedulerError::Budget,
    }
}

fn checked_instant_ns(instant: Instant, timebase: NonZeroU64) -> Result<u64, SchedulerError> {
    if instant.timebase != timebase {
        return Err(SchedulerError::Stale);
    }
    Ok(instant.time.0)
}

/// Validate one measured interval against the exact grant's starting sample
/// and return the same rounded-up CPU nanoseconds `DomainBudget` computes.
/// This only rejects untrusted evidence before the parent turn can be moved
/// to `Unknown`; `DomainBudget::settle` remains the accounting authority.
fn measured_execution_ns(
    interval: &Interval,
    expected_start: ExecutionSample,
    cpu: CpuRef,
) -> Result<(u64, ExecutionSample), SchedulerError> {
    let execution = interval.execution.ok_or(SchedulerError::NotReady)?;
    if execution.cpu() != cpu || execution.start_sample() != expected_start {
        return Err(SchedulerError::Stale);
    }
    let end = execution.end_sample();
    if end.cpu != cpu || end.counter_generation != expected_start.counter_generation {
        return Err(SchedulerError::Stale);
    }
    let ticks = end
        .ticks
        .checked_sub(expected_start.ticks)
        .ok_or(SchedulerError::Stale)?;
    let nanos =
        (u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(execution.frequency_hz().get()));
    let nanos = u64::try_from(nanos).map_err(|_| SchedulerError::Overflow)?;
    Ok((nanos, end))
}

impl DomainAccounting {
    pub(super) fn new(
        budget: SchedulerDomainBudget,
        subject: Identity,
        profile: SchedulingProfile,
    ) -> Result<Self, SchedulerError> {
        let cadence = budget.cadence();
        if cadence.period_ns.get() != profile.window_ns() || cadence.anchor_ns != 0 {
            return Err(SchedulerError::Range);
        }
        budget.subject_account(subject).map_err(map_budget_error)?;
        budget.audit().map_err(map_budget_error)?;
        Ok(Self {
            budget,
            subject,
            use_dispatch_deadline: false,
            starts: [None; DOMAIN_SCHEDULER_CPUS],
            pending: [None; DOMAIN_SCHEDULER_TURNS],
            evidence: [None; DOMAIN_SCHEDULER_TURNS],
        })
    }

    fn pending_slot(&self, dispatch: &Dispatch) -> Option<usize> {
        self.pending
            .iter()
            .position(|slot| slot.is_some_and(|pending| pending.dispatch == *dispatch))
    }

    pub(super) fn preflight_dispatch(
        &self,
        cpu: usize,
        generation: u64,
    ) -> Result<(), SchedulerError> {
        if self
            .pending
            .iter()
            .any(|slot| slot.is_some_and(|pending| usize::from(pending.dispatch.cpu) == cpu))
        {
            return Err(SchedulerError::Busy);
        }
        let generation = NonZeroU64::new(generation).ok_or(SchedulerError::Auth)?;
        let expected_cpu = CpuRef::new(cpu as u64, generation);
        let start = self
            .starts
            .get(cpu)
            .and_then(|slot| *slot)
            .ok_or(SchedulerError::NotReady)?;
        if start.cpu != expected_cpu {
            return Err(SchedulerError::Stale);
        }
        Ok(())
    }

    /// Reserve the exact locally-granted amount only after the local scheduler
    /// issued its grant. Any refusal here leaves the parent ledger unchanged
    /// (for `reserve_exact`) and the caller refunds the local grant.
    pub(super) fn attach(&mut self, dispatch: Dispatch, now: u64) -> Result<(), SchedulerError> {
        let cpu = usize::from(dispatch.cpu);
        let generation = NonZeroU64::new(dispatch.core_generation).ok_or(SchedulerError::Auth)?;
        let cpu_ref = CpuRef::new(cpu as u64, generation);
        let start = match self.starts.get(cpu).and_then(|slot| *slot) {
            Some(start) => start,
            None => {
                return Err(SchedulerError::NotReady);
            }
        };
        if start.cpu != cpu_ref {
            return Err(SchedulerError::Stale);
        }
        if self
            .pending
            .iter()
            .any(|slot| slot.is_some_and(|pending| usize::from(pending.dispatch.cpu) == cpu))
        {
            return Err(SchedulerError::Busy);
        }
        let Some(free) = self.pending.iter().position(Option::is_none) else {
            return Err(SchedulerError::Capacity);
        };
        let timebase = self.budget.cadence().timebase;
        let at = Instant {
            timebase,
            time: TimeNs(now),
        };

        // The parent can only cross a window boundary once every previous
        // turn has settled; refusal here is propagated and the local grant is
        // refunded by the caller.
        if let Err(error) = self.budget.roll_window(at) {
            return Err(map_budget_error(error));
        }
        // Strict host turns use start + credit. A native lease uses the
        // original scheduler's independent absolute stop. Neither changes
        // the amount of measured CPU credit delegated by the parent.
        let end = if self.use_dispatch_deadline {
            dispatch.stop_at_ns
        } else {
            now.checked_add(dispatch.reserved_ns)
                .ok_or(SchedulerError::Overflow)?
        };
        let deadline = Instant {
            timebase,
            time: TimeNs(end),
        };
        let turn = self
            .budget
            .reserve_exact_until(self.subject, cpu_ref, at, dispatch.reserved_ns, deadline)
            .map_err(map_budget_error)?;
        let armed = self
            .budget
            .dispatch(turn, at, start, |got_cpu, got_deadline| {
                if got_cpu == cpu_ref && got_deadline == deadline {
                    Ok(())
                } else {
                    Err(BudgetError::Unauthorized)
                }
            });
        if let Err(error) = armed {
            // Failed arm leaves the turn Reserved and cancellable.
            let _ = self.budget.cancel(turn, cpu_ref);
            return Err(map_budget_error(error));
        }

        self.pending[free] = Some(PendingTurn {
            turn,
            cpu: cpu_ref,
            dispatch,
            start,
        });
        self.starts[cpu] = None;
        Ok(())
    }

    fn validate_evidence(
        &self,
        pending: &PendingTurn,
        evidence: &StagedEvidence,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), SchedulerError> {
        if evidence.dispatch != pending.dispatch {
            return Err(SchedulerError::Stale);
        }
        let cadence = self.budget.cadence();
        let boundary = self.budget.window_end_ns();
        let before_start_ns = checked_instant_ns(evidence.before.start, cadence.timebase)?;
        let before_end_ns = checked_instant_ns(evidence.before.end, cadence.timebase)?;
        if before_start_ns != pending.dispatch.started_ns {
            return Err(SchedulerError::Stale);
        }
        let (before_cpu_ns, before_end_sample) =
            measured_execution_ns(&evidence.before, pending.start, pending.cpu)?;
        if before_end_ns < before_start_ns
            || before_cpu_ns > before_end_ns - before_start_ns
            || before_end_ns > boundary
        {
            return Err(SchedulerError::Budget);
        }
        let (tail_cpu_ns, measured_until) = match evidence.after {
            Some(after) => {
                let after_start_ns = checked_instant_ns(after.start, cadence.timebase)?;
                let after_end_ns = checked_instant_ns(after.end, cadence.timebase)?;
                let next_boundary = boundary
                    .checked_add(cadence.period_ns.get())
                    .ok_or(SchedulerError::Overflow)?;
                if before_end_ns != boundary
                    || after_start_ns != boundary
                    || after_end_ns < after_start_ns
                    || after_end_ns > next_boundary
                {
                    return Err(SchedulerError::Budget);
                }
                let before_frequency = evidence
                    .before
                    .execution
                    .ok_or(SchedulerError::NotReady)?
                    .frequency_hz();
                if after
                    .execution
                    .ok_or(SchedulerError::NotReady)?
                    .frequency_hz()
                    != before_frequency
                {
                    return Err(SchedulerError::Budget);
                }
                let (tail_cpu_ns, _) =
                    measured_execution_ns(&after, before_end_sample, pending.cpu)?;
                if tail_cpu_ns > after_end_ns - after_start_ns {
                    return Err(SchedulerError::Budget);
                }
                (tail_cpu_ns, after_end_ns)
            }
            None => (0, before_end_ns),
        };
        let actual = before_cpu_ns
            .checked_add(tail_cpu_ns)
            .ok_or(SchedulerError::Overflow)?;
        if actual != actual_ns {
            return Err(SchedulerError::Budget);
        }
        if finished_ns != measured_until || finished_ns < pending.dispatch.started_ns {
            return Err(SchedulerError::Range);
        }
        Ok(())
    }
}

impl Scheduler {
    /// Issue the fixed 64/8/16-capacity scheduler parent ledger from a checked
    /// REF-A53-QEMU-4 candidate deployment.
    ///
    /// These are associated functions on the already-exported `Scheduler`
    /// type because the `domain_accounting` module itself is private. The
    /// deployment stays a candidate (not signed, not deployed) and the
    /// returned ledger is registered in `grants`, so a repeated grant key is
    /// refused by the boot-scoped registry. The values are copied from the
    /// checked deployment with the scheduler's larger fixed capacity
    /// (4 CPUs / 1 subject from the reference candidate, 16 turns).
    ///
    /// The `DomainBudget` issued through this path does not carry the
    /// `DomainDeployment` digest (`profile_digest()` is `None`); it uses the
    /// explicit-field registration path with the scheduler's own capacity
    /// dimensions. This remains a candidate and proves no G1/G2 gate. A
    /// failure after the registry accepted the key leaves that grant key
    /// consumed (fail closed); the checked deployment should not fail these
    /// installs.
    ///
    /// The CPU instance generation is taken from the deployment's CPUs. The
    /// native adapter uses
    /// [`Scheduler::domain_budget_from_deployment_with_cpu_generation`] to
    /// bind the same candidate supplies to the live layout generation.
    pub fn domain_budget_from_deployment(
        grants: &mut GrantRegistry<1>,
        key: GrantKey,
        deployment: &DomainDeployment<4, 1>,
        now: Instant,
    ) -> Result<SchedulerDomainBudget, SchedulerError> {
        let generation = deployment.cpus()[0].cpu.generation();
        Self::domain_budget_from_deployment_with_cpu_generation(
            grants, key, deployment, now, generation,
        )
    }

    /// Same candidate deployment supplies and subject quotas, with every
    /// registered CPU bound to the caller-supplied live execution generation.
    ///
    /// The native scheduler's `CpuLayout::generation` (and therefore every
    /// `Dispatch::core_generation`) is the opened boot epoch, not the J2
    /// candidate's `REF_A53_CPU_GENERATION`. `DomainBudget::reserve_exact`
    /// matches an exact `CpuRef`, so the adapter rebinds the four CPU
    /// instances to that epoch at `init_at_open`. The supply, reserve, subject,
    /// cadence and total values are still the checked REF-A53-QEMU-4 values.
    /// This is a candidate identity rebinding and proves no G1/G2 gate.
    pub fn domain_budget_from_deployment_with_cpu_generation(
        grants: &mut GrantRegistry<1>,
        key: GrantKey,
        deployment: &DomainDeployment<4, 1>,
        now: Instant,
        cpu_generation: NonZeroU64,
    ) -> Result<SchedulerDomainBudget, SchedulerError> {
        let mut budget = grants
            .register_domain::<
                DOMAIN_SCHEDULER_CPUS,
                DOMAIN_SCHEDULER_SUBJECTS,
                DOMAIN_SCHEDULER_TURNS,
            >(
                key,
                deployment.cadence(),
                deployment.total(),
                deployment.owner_epoch(),
                now,
            )
            .map_err(map_budget_error)?;
        for supply in deployment.cpus() {
            budget
                .register_cpu(
                    CpuRef::new(supply.cpu.id(), cpu_generation),
                    supply.supply_ns,
                    supply.system_reserve_ns,
                )
                .map_err(map_budget_error)?;
        }
        for quota in deployment.subjects() {
            budget
                .delegate_subject(quota.subject, quota.limit)
                .map_err(map_budget_error)?;
        }
        budget.audit().map_err(map_budget_error)?;
        Ok(budget)
    }

    /// Convenience wrapper around the checked REF-A53-QEMU-4 candidate
    /// (`reference_a53_qemu4_checked`). It is not a formal deployment and
    /// does not change any gate state.
    pub fn reference_domain_budget(
        grants: &mut GrantRegistry<1>,
        key: GrantKey,
        now: Instant,
    ) -> Result<SchedulerDomainBudget, SchedulerError> {
        let deployment = reference_a53_qemu4_checked().map_err(map_budget_error)?;
        Self::domain_budget_from_deployment(grants, key, &deployment, now)
    }

    /// Attach one real kernel-core `DomainBudget` parent. This is the explicit
    /// opt-in: the default `Scheduler::new()` never has a domain and keeps its
    /// old per-CPU-only accounting.
    pub fn new_with_domain_budget(
        profile: SchedulingProfile,
        limits: super::TaskCapacity,
        budget: SchedulerDomainBudget,
        subject: Identity,
    ) -> Result<Self, Error> {
        let mut scheduler = Self::new_with_capacity(profile, limits);
        scheduler.domain = Some(DomainAccounting::new(budget, subject, profile)?);
        Ok(scheduler)
    }

    /// Attach one kernel-core parent ledger to an already-created scheduler.
    ///
    /// Trusted boot-owner use only: the native `scheduler_domain::attach`
    /// helper calls this once before the business epoch is published. The
    /// default `Scheduler::new()` path never calls it and keeps `domain = None`.
    /// An already-attached scheduler is refused instead of replacing a ledger.
    ///
    /// The deployment cadence must match this scheduler's fixed profile
    /// (period == window, anchor 0), exactly as `new_with_domain_budget` does.
    pub fn attach_domain(
        &mut self,
        budget: SchedulerDomainBudget,
        subject: Identity,
    ) -> Result<(), Error> {
        if self.domain.is_some() {
            return Err(Error::Conflict);
        }
        // Every active dispatch needs an exact parent turn. Attaching a
        // ledger in the middle of a local grant would lose that invariant.
        if self
            .cpus
            .iter()
            .any(|cpu| cpu.credit.is_some() || cpu.completion.is_some())
        {
            return Err(Error::Busy);
        }
        let domain = DomainAccounting::new(budget, subject, self.profile)?;
        self.domain = Some(domain);
        Ok(())
    }

    /// Use the scheduler's wall stop for native GENERAL turns while
    /// retaining the same exact execution credit. This mode is selected
    /// once at boot, before any local or parent grant is live.
    pub fn attach_domain_with_dispatch_deadline(
        &mut self,
        budget: SchedulerDomainBudget,
        subject: Identity,
    ) -> Result<(), Error> {
        self.attach_domain(budget, subject)?;
        self.domain
            .as_mut()
            .ok_or(Error::Unsupported)?
            .use_dispatch_deadline = true;
        Ok(())
    }

    /// Read-only view of the attached parent ledger, if any. There is no
    /// mutable accessor: dispatch/settle stay the only bound transitions.
    pub fn domain_budget(&self) -> Option<&SchedulerDomainBudget> {
        self.domain.as_ref().map(|domain| &domain.budget)
    }

    pub fn domain_subject(&self) -> Option<Identity> {
        self.domain.as_ref().map(|domain| domain.subject)
    }

    /// Stage the starting execution sample for the next ordinary dispatch on
    /// this CPU. Required before a domain-aware dispatch; the sample is
    /// consumed only when a parent turn is successfully armed.
    ///
    /// The sample is stored unchanged (CPU, `counter_generation`, `ticks`).
    /// This method does not fabricate ticks or infer frequency; a native
    /// caller is expected to pass a real per-vCPU PMU sample. The prototype
    /// cannot verify the sample's provenance, nor that its
    /// `counter_generation` is an independent PMU reset generation.
    pub fn stage_domain_start(&mut self, cpu: usize, sample: ExecutionSample) -> Result<(), Error> {
        let domain = self.domain.as_mut().ok_or(Error::Unsupported)?;
        if cpu >= DOMAIN_SCHEDULER_CPUS || sample.cpu.id() != cpu as u64 {
            return Err(Error::Stale);
        }
        if domain
            .pending
            .iter()
            .any(|slot| slot.is_some_and(|pending| usize::from(pending.dispatch.cpu) == cpu))
        {
            return Err(Error::Busy);
        }
        domain.starts[cpu] = Some(sample);
        Ok(())
    }

    /// Stage the measured interval evidence for one exact active dispatch.
    /// This does not change either ledger; `settle_dispatch` validates it.
    ///
    /// This is the route for a genuinely captured start/end sample pair: the
    /// execution evidence must start at the staged sample and end on the same
    /// CPU and counter generation, with the rounded-up execution nanoseconds
    /// equal to the `actual_ns` later passed to settlement. A window-crossing
    /// interval must also supply the matching `after` interval.
    pub fn stage_domain_measurement(
        &mut self,
        dispatch: Dispatch,
        before: Interval,
        after: Option<Interval>,
    ) -> Result<(), Error> {
        if self.active(usize::from(dispatch.cpu)) != Some(dispatch) {
            return Err(Error::Stale);
        }
        let domain = self.domain.as_mut().ok_or(Error::Unsupported)?;
        let slot = domain.pending_slot(&dispatch).ok_or(Error::Stale)?;
        domain.evidence[slot] = Some(StagedEvidence {
            dispatch,
            before,
            after,
        });
        Ok(())
    }

    /// Candidate ns-equivalent bridge: build the `Interval` evidence accepted
    /// by `stage_domain_measurement` and `DomainBudget::settle` from the
    /// caller's already-measured CPU cost (`actual_ns`) and wall finish
    /// instant (`finished_ns`).
    ///
    /// The first interval reuses the pending start sample's exact `cpu`,
    /// `counter_generation` and `ticks`; every later split sample keeps the
    /// same CPU and generation and advances ticks by the attributed CPU time.
    /// The end sample is `start.ticks + actual_ns` (or the split equivalent)
    /// reported at [`DOMAIN_NS_COUNTER_HZ`] (one candidate tick per
    /// nanosecond). This keeps the identity checks deterministic and
    /// reproduces `actual_ns`, but the end is derived and is NOT an observed
    /// native PMU sample. A caller's `actual_ns` may itself be a PMU delta
    /// anchored elsewhere; this helper neither knows that anchor nor proves a
    /// same-anchor interval. The native adapter therefore uses
    /// `stage_domain_measurement` with its observed start/end pair. It must
    /// not be described as independent native timing evidence.
    ///
    /// A settlement that crosses the current parent window boundary is split
    /// into `before` (up to the boundary) and `after` (the tail). The split
    /// deterministically assigns as much of `actual_ns` to the tail as the
    /// tail's wall duration can hold, and the rest to `before`. This is a
    /// model-only attribution for the candidate interval representation, not
    /// an observation of where CPU time was actually spent. A finish beyond
    /// the next window boundary is refused (Range) instead of being clamped.
    ///
    /// Requires an attached domain (Unsupported otherwise) and a staged
    /// starting sample for this exact dispatch (Stale otherwise).
    pub fn stage_domain_measurement_ns(
        &mut self,
        dispatch: Dispatch,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<(), Error> {
        let (cadence, boundary, period, start) = {
            let domain = self.domain.as_ref().ok_or(Error::Unsupported)?;
            let cadence = domain.budget.cadence();
            let boundary = domain.budget.window_end_ns();
            let period = cadence.period_ns.get();
            let slot = domain.pending_slot(&dispatch).ok_or(Error::Stale)?;
            let start = domain.pending[slot].ok_or(Error::Stale)?.start;
            (cadence, boundary, period, start)
        };
        if finished_ns < dispatch.started_ns {
            return Err(Error::Range);
        }
        let wall_ns = finished_ns - dispatch.started_ns;
        if actual_ns > wall_ns {
            return Err(Error::Range);
        }
        let hz = NonZeroU64::new(DOMAIN_NS_COUNTER_HZ).ok_or(Error::Range)?;
        let instant = |ns: u64| Instant {
            timebase: cadence.timebase,
            time: TimeNs(ns),
        };
        let sample = |ticks: u64| ExecutionSample {
            cpu: start.cpu,
            counter_generation: start.counter_generation,
            ticks,
        };
        let interval = |from_ns: u64,
                        to_ns: u64,
                        from_ticks: u64,
                        cpu_ns: u64|
         -> Result<(Interval, u64), Error> {
            let to_ticks = from_ticks.checked_add(cpu_ns).ok_or(Error::Overflow)?;
            let execution = ExecutionTime::measure(sample(from_ticks), sample(to_ticks), hz)
                .map_err(|_| Error::Range)?;
            Ok((
                Interval {
                    start: instant(from_ns),
                    end: instant(to_ns),
                    execution: Some(execution),
                },
                to_ticks,
            ))
        };

        let (before, after) = if finished_ns <= boundary {
            (
                interval(dispatch.started_ns, finished_ns, start.ticks, actual_ns)?.0,
                None,
            )
        } else {
            let next_boundary = boundary.checked_add(period).ok_or(Error::Overflow)?;
            if finished_ns > next_boundary {
                return Err(Error::Range);
            }
            let tail_wall_ns = finished_ns - boundary;
            let tail_cpu_ns = actual_ns.min(tail_wall_ns);
            let before_cpu_ns = actual_ns - tail_cpu_ns;
            if before_cpu_ns > boundary - dispatch.started_ns {
                return Err(Error::Range);
            }
            let (before, before_end_ticks) =
                interval(dispatch.started_ns, boundary, start.ticks, before_cpu_ns)?;
            let to_ticks = before_end_ticks
                .checked_add(tail_cpu_ns)
                .ok_or(Error::Overflow)?;
            let execution = ExecutionTime::measure(sample(before_end_ticks), sample(to_ticks), hz)
                .map_err(|_| Error::Range)?;
            (
                before,
                Some(Interval {
                    start: instant(boundary),
                    end: instant(finished_ns),
                    execution: Some(execution),
                }),
            )
        };
        self.stage_domain_measurement(dispatch, before, after)
    }

    pub(super) fn attach_parent_turn(&mut self, dispatch: Dispatch, now: u64) -> Result<(), Error> {
        if self
            .recovery_pool()
            .is_some_and(|pool| now >= pool.window_end_ns())
        {
            self.roll_recovery_window(now)?;
        }
        self.domain
            .as_mut()
            .ok_or(Error::Unsupported)?
            .attach(dispatch, now)
    }

    /// Advance the parent ledger's window when no reservation, debt, unknown
    /// evidence or closed-admission latch remains. Returns `Error::Busy`
    /// otherwise; the ordinary dispatch path also performs this roll.
    pub fn roll_domain_window(&mut self, now: u64) -> Result<(), Error> {
        if self.recovery.is_some() {
            return self.roll_recovery_window(now);
        }
        self.roll_parent_only(now)
    }

    pub(super) fn roll_parent_only(&mut self, now: u64) -> Result<(), Error> {
        let domain = self.domain.as_mut().ok_or(Error::Unsupported)?;
        let timebase = domain.budget.cadence().timebase;
        domain
            .budget
            .roll_window(Instant {
                timebase,
                time: TimeNs(now),
            })
            .map_err(map_budget_error)
    }
}

impl DomainAccounting {
    /// Called after local validation, before committing the local charge.
    /// Even a late parent result represents real CPU time on both ledgers.
    pub(super) fn settle(
        &mut self,
        dispatch: Dispatch,
        actual_ns: u64,
        finished_ns: u64,
    ) -> Result<bool, Error> {
        let slot = self.pending_slot(&dispatch).ok_or(Error::Stale)?;
        let pending = self.pending[slot].ok_or(Error::Stale)?;
        let evidence = self.evidence[slot].ok_or(Error::NotReady)?;
        if pending.turn.cpu() != pending.cpu {
            return Err(Error::Stale);
        }
        self.validate_evidence(&pending, &evidence, actual_ns, finished_ns)?;
        let receipt = self
            .budget
            .settle(
                pending.turn,
                pending.cpu,
                evidence.before,
                evidence.after,
                |_| Ok(()),
            )
            .map_err(map_budget_error)?;
        debug_assert_eq!(receipt.actual_ns, u128::from(actual_ns));
        self.pending[slot] = None;
        self.evidence[slot] = None;
        Ok(receipt.late || receipt.debt_ns != 0)
    }
}
