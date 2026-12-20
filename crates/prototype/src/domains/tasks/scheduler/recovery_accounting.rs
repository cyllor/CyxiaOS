//! Recovery spends only the sealed, undelegated share of the parent.
//! The scheduler owns the single pool and binds each reservation to an
//! exact registered CPU generation. A held turn fences ordinary and control
//! work on that CPU and prevents either ledger from rolling its window.
//!
//! The default scheduler has no recovery pool. An explicit owner reserves,
//! then either consumes the measured cost or releases an unused turn.
//! The native trial separately limits CPU0 mailbox application within the
//! resident's existing Recovery grant. An owner already carrying business
//! credit must supply its exact stop proof and retain both obligations.

use super::{
    DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS,
    Error as SchedulerError, Scheduler, SchedulerDomainBudget,
};
use crate::domains::Error;
use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::v0302::budget::domain_budget::LedgerId;
use cyxia_kernel_core::v0302::budget::recovery_pool::{
    RecoveryPool, RecoveryTurn, SealedRecoveryReserve,
};
use cyxia_kernel_core::v0302::budget::reference_profile::{
    REF_A53_SUBJECT, reference_a53_qemu4_checked, reference_a53_recovery_split_checked,
};
use cyxia_kernel_core::v0302::budget::{Cadence, Error as BudgetError, GrantKey, GrantRegistry};
use cyxia_kernel_core::v0302::time::Instant;
use cyxia_kernel_core::v0302::topology::CpuRef;

/// Fixed recovery-pool turn capacity for a `Scheduler` candidate.
///
/// The pool's own `recovery_limit.parallel` (one permit in the reference
/// split) still bounds live reservations; this only matches the parent
/// scheduler's fixed turn-storage capacity.
pub const SCHEDULER_RECOVERY_TURNS: usize = DOMAIN_SCHEDULER_TURNS;

/// The independent recovery account type held by a feature-enabled
/// `Scheduler`. It is deliberately not `Clone`: one pool owns its credit.
pub type SchedulerRecoveryPool = RecoveryPool<SCHEDULER_RECOVERY_TURNS>;

/// A bound recovery reservation returned by `Scheduler::reserve_recovery`.
///
/// The kernel-core `RecoveryTurn` already pins the pool ledger, slot,
/// sequence, window and timebase. This wrapper adds the scheduler CPU and
/// layout generation that were validated at reservation time; settlement
/// checks them again. The token is copyable only for convenient retries: a
/// successful consume/release retires its binding so a second use is refused
/// as `Stale` by both the wrapper and the pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryReservation {
    turn: RecoveryTurn,
    cpu: u16,
    core_generation: u64,
}

impl RecoveryReservation {
    pub const fn cpu(self) -> u16 {
        self.cpu
    }

    pub const fn core_generation(self) -> u64 {
        self.core_generation
    }

    pub const fn reserved_ns(self) -> u64 {
        self.turn.reserved_ns()
    }

    pub const fn sequence(self) -> u64 {
        self.turn.sequence()
    }

    pub const fn ledger_id(self) -> LedgerId {
        self.turn.ledger_id()
    }
}

#[derive(Clone, Copy, Debug)]
struct RecoveryBinding {
    turn: RecoveryTurn,
    cpu: u16,
    core_generation: u64,
}

pub(super) struct RecoveryAccounting {
    pool: SchedulerRecoveryPool,
    bindings: [Option<RecoveryBinding>; SCHEDULER_RECOVERY_TURNS],
}

impl RecoveryAccounting {
    fn new(pool: SchedulerRecoveryPool) -> Self {
        Self {
            pool,
            bindings: [None; SCHEDULER_RECOVERY_TURNS],
        }
    }

    fn occupies_cpu(&self, cpu: usize) -> bool {
        self.bindings
            .iter()
            .any(|row| row.is_some_and(|binding| usize::from(binding.cpu) == cpu))
    }

    fn binding_slot(&self, reservation: RecoveryReservation) -> Option<usize> {
        self.bindings.iter().position(|row| {
            row.is_some_and(|binding| {
                binding.turn == reservation.turn
                    && binding.cpu == reservation.cpu
                    && binding.core_generation == reservation.core_generation
            })
        })
    }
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

fn window_start_ns(cadence: Cadence, now: u64) -> Result<u64, SchedulerError> {
    let elapsed = now
        .checked_sub(cadence.anchor_ns)
        .ok_or(SchedulerError::Range)?;
    Ok(now - elapsed % cadence.period_ns.get())
}

impl Scheduler {
    /// Attach one independent recovery pool that was carved from the already
    /// attached parent ledger through `DomainBudget::seal_recovery_remainder`.
    ///
    /// The scheduler must already hold a `DomainBudget`, and the pool must
    /// audit against that exact ledger (same cadence, window, parent total,
    /// sealed recovery limit and delegated ordinary limit). An already
    /// attached pool is refused instead of replaced. The pool must have no
    /// outstanding reservation; attaching a used pool with unknown bindings
    /// would make its turns un-settleable through this scheduler.
    pub fn attach_recovery_pool(&mut self, pool: SchedulerRecoveryPool) -> Result<(), Error> {
        if self.recovery.is_some() {
            return Err(Error::Conflict);
        }
        {
            let domain = self.domain_budget().ok_or(Error::Unsupported)?;
            if pool.outstanding_turns() != 0 || pool.held_ns() != 0 || pool.permits_in_use() != 0 {
                return Err(Error::Conflict);
            }
            pool.audit_against(domain).map_err(map_budget_error)?;
        }
        self.recovery = Some(RecoveryAccounting::new(pool));
        Ok(())
    }

    /// Construct a scheduler with both the parent ledger and the independent
    /// recovery pool in one explicit opt-in. `Scheduler::new()` is unchanged.
    pub fn new_with_domain_budget_and_recovery(
        profile: super::SchedulingProfile,
        limits: super::TaskCapacity,
        budget: SchedulerDomainBudget,
        subject: cyxia_kernel_core::control_plane::Identity,
        pool: SchedulerRecoveryPool,
    ) -> Result<Self, Error> {
        let mut scheduler = Self::new_with_domain_budget(profile, limits, budget, subject)?;
        scheduler.attach_recovery_pool(pool)?;
        Ok(scheduler)
    }

    /// Read-only view of the attached independent recovery account, if any.
    pub fn recovery_pool(&self) -> Option<&SchedulerRecoveryPool> {
        self.recovery.as_ref().map(|recovery| &recovery.pool)
    }

    /// Re-check the static `Q = O + R` partition and current-window totals
    /// against the attached parent ledger. This is a model audit, not an
    /// independent oracle or a formal gate. `Unsupported` means no recovery
    /// pool is attached, including every default scheduler.
    pub fn audit_recovery_pool(&self) -> Result<(), Error> {
        let recovery = self.recovery.as_ref().ok_or(Error::Unsupported)?;
        let domain = self.domain_budget().ok_or(Error::Unsupported)?;
        recovery
            .pool
            .audit_against(domain)
            .map_err(map_budget_error)
    }

    /// Reserve an exact recovery CPU amount on one exact CPU generation.
    ///
    /// This is an additive owner entry point; no existing GENERAL dispatch
    /// selects recovery work implicitly. The reservation is independent of
    /// the ordinary subject quota (it can only spend the sealed recovery
    /// limit), pins `CpuRef(cpu, generation)` which must be a registered CPU
    /// instance in the attached parent ledger, and occupies the CPU until its
    /// matching `consume_recovery` / `release_recovery`.
    ///
    /// Reserve requires the recovery pool and parent window to audit before
    /// issuing a turn. Crossing a window rolls the parent and then the
    /// recovery account in lockstep and is refused while any recovery turn is
    /// outstanding.
    pub fn reserve_recovery(
        &mut self,
        cpu: usize,
        generation: u64,
        now: u64,
        requested_ns: u64,
    ) -> Result<RecoveryReservation, Error> {
        self.reserve_recovery_inner(cpu, generation, now, requested_ns, None)
    }

    /// The execution owner may service its own stopped mailbox. An exact
    /// stop fact is required before sharing the CPU with the retained debt.
    /// The caller must hold the scheduler gate from verification through
    /// settlement. Neither the business receipt nor its credit is consumed here.
    pub fn reserve_stopped_recovery(
        &mut self,
        dispatch: super::Dispatch,
        now: u64,
        requested_ns: u64,
        verify_stop: impl FnOnce(super::Dispatch) -> Result<super::ExecutionStop, Error>,
    ) -> Result<RecoveryReservation, Error> {
        self.active_slot(&dispatch)?;
        let cpu = usize::from(dispatch.cpu);
        let stop = verify_stop(dispatch)?;
        let Some(super::CpuCredit::Business(active)) = self.cpus[cpu].credit else {
            return Err(Error::Stale);
        };
        if active.stop.is_some_and(|prior| prior != stop) {
            return Err(Error::Conflict);
        }
        let grant = self.reserve_recovery_inner(
            cpu,
            dispatch.core_generation,
            now,
            requested_ns,
            Some(dispatch),
        )?;
        if let Some(super::CpuCredit::Business(active)) = &mut self.cpus[cpu].credit {
            active.stop = Some(stop);
        }
        Ok(grant)
    }

    fn reserve_recovery_inner(
        &mut self,
        cpu: usize,
        generation: u64,
        now: u64,
        requested_ns: u64,
        stopped: Option<super::Dispatch>,
    ) -> Result<RecoveryReservation, Error> {
        if self.recovery.is_none() || self.domain.is_none() {
            return Err(Error::Unsupported);
        }
        if cpu >= 64 {
            return Err(Error::Auth);
        }
        let generation_nz = NonZeroU64::new(generation).ok_or(Error::Auth)?;
        let cpu_ref = CpuRef::new(cpu as u64, generation_nz);
        {
            let domain = self.domain_budget().ok_or(Error::Unsupported)?;
            domain.cpu_account(cpu_ref).map_err(map_budget_error)?;
        }
        self.check_recovery_floor(cpu, generation)?;
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        if self.cpus[cpu].completion.is_some()
            || (self.cpus[cpu].credit.is_some() && stopped.is_none())
        {
            return Err(Error::Busy);
        }
        let (cadence, same_window, binding_slot) = {
            let recovery = self.recovery.as_ref().ok_or(Error::Unsupported)?;
            let cadence = recovery.pool.cadence();
            let same_window = window_start_ns(cadence, now)? == recovery.pool.window_start_ns();
            if !same_window
                && (recovery.pool.outstanding_turns() != 0
                    || recovery.pool.held_ns() != 0
                    || recovery.pool.permits_in_use() != 0)
            {
                return Err(Error::Busy);
            }
            if recovery.occupies_cpu(cpu) {
                return Err(Error::Busy);
            }
            let binding_slot = recovery
                .bindings
                .iter()
                .position(Option::is_none)
                .ok_or(Error::Capacity)?;
            (cadence, same_window, binding_slot)
        };

        self.time(now)?;
        // The parent ledger is the window authority shared with the ordinary
        // path; observe its clock first so the recovery pool never advances
        // ahead of it. A parent refusal leaves the recovery pool untouched.
        self.roll_parent_only(now)?;
        let instant = Instant {
            timebase: cadence.timebase,
            time: TimeNs(now),
        };
        if !same_window {
            self.recovery
                .as_mut()
                .ok_or(Error::Unsupported)?
                .pool
                .roll_window(instant)
                .map_err(map_budget_error)?;
        }
        {
            let recovery = self.recovery.as_ref().ok_or(Error::Unsupported)?;
            let domain = self.domain_budget().ok_or(Error::Unsupported)?;
            recovery
                .pool
                .check_parent(domain)
                .map_err(map_budget_error)?;
            if domain.admissions_closed() {
                return Err(Error::Busy);
            }
        }
        let turn = self
            .recovery
            .as_mut()
            .ok_or(Error::Unsupported)?
            .pool
            .reserve_exact(instant, requested_ns)
            .map_err(map_budget_error)?;
        let reservation = RecoveryReservation {
            turn,
            cpu: cpu as u16,
            core_generation: generation,
        };
        let recovery = self.recovery.as_mut().ok_or(Error::Unsupported)?;
        debug_assert!(recovery.bindings[binding_slot].is_none());
        recovery.bindings[binding_slot] = Some(RecoveryBinding {
            turn,
            cpu: cpu as u16,
            core_generation: generation,
        });
        Ok(reservation)
    }

    /// Charge the measured actual time of one exact recovery reservation and
    /// release its unused held credit. `cpu` and `generation` must equal the
    /// reservation's validated CPU identity; any mismatch, unknown handle or
    /// repeated settlement is `Stale` and leaves both ledgers unchanged.
    /// Charging more than the reservation is `Budget` and leaves the
    /// reservation usable for a corrected settlement.
    pub fn consume_recovery(
        &mut self,
        reservation: RecoveryReservation,
        cpu: usize,
        generation: u64,
        actual_ns: u64,
    ) -> Result<(), Error> {
        let recovery = self.recovery.as_mut().ok_or(Error::Unsupported)?;
        if generation == 0
            || cpu != usize::from(reservation.cpu)
            || generation != reservation.core_generation
        {
            return Err(Error::Stale);
        }
        let slot = recovery.binding_slot(reservation).ok_or(Error::Stale)?;
        recovery
            .pool
            .consume(reservation.turn, actual_ns)
            .map_err(map_budget_error)?;
        recovery.bindings[slot] = None;
        let pool = self.recovery_pool().ok_or(Error::Unsupported)?;
        pool.check_parent(self.domain_budget().ok_or(Error::Unsupported)?)
            .map_err(map_budget_error)
    }

    /// Cancel one exact recovery reservation without charging time. The held
    /// credit becomes available again in the same window. Identity, duplicate
    /// and stale-handle checks are the same as `consume_recovery`.
    pub fn release_recovery(
        &mut self,
        reservation: RecoveryReservation,
        cpu: usize,
        generation: u64,
    ) -> Result<(), Error> {
        let recovery = self.recovery.as_mut().ok_or(Error::Unsupported)?;
        if generation == 0
            || cpu != usize::from(reservation.cpu)
            || generation != reservation.core_generation
        {
            return Err(Error::Stale);
        }
        let slot = recovery.binding_slot(reservation).ok_or(Error::Stale)?;
        recovery
            .pool
            .release(reservation.turn)
            .map_err(map_budget_error)?;
        recovery.bindings[slot] = None;
        Ok(())
    }

    /// Roll the recovery account and the attached parent ledger together to
    /// the window containing `now`. Per-window consumed counters clear on
    /// rollover; the sealed partition and lifetime charged time survive.
    ///
    /// A roll that changes window is `Busy` while any recovery turn is
    /// outstanding (and the parent ledger's own roll may refuse for its own
    /// outstanding turns, debt or unknown evidence). A same-window call only
    /// observes time.
    pub fn roll_recovery_window(&mut self, now: u64) -> Result<(), Error> {
        if self.recovery.is_none() || self.domain.is_none() {
            return Err(Error::Unsupported);
        }
        let cadence = {
            let recovery = self.recovery.as_ref().ok_or(Error::Unsupported)?;
            let cadence = recovery.pool.cadence();
            if window_start_ns(cadence, now)? != recovery.pool.window_start_ns()
                && (recovery.pool.outstanding_turns() != 0
                    || recovery.pool.held_ns() != 0
                    || recovery.pool.permits_in_use() != 0)
            {
                return Err(Error::Busy);
            }
            cadence
        };
        self.time(now)?;
        // Parent first: if it refuses (Busy/Clock), the recovery window is
        // still unchanged. The prechecks above make the subsequent recovery
        // roll unable to fail for Busy, and the parent observed `now` first.
        self.roll_parent_only(now)?;
        let instant = Instant {
            timebase: cadence.timebase,
            time: TimeNs(now),
        };
        self.recovery
            .as_mut()
            .ok_or(Error::Unsupported)?
            .pool
            .roll_window(instant)
            .map_err(map_budget_error)?;
        {
            let recovery = self.recovery.as_ref().ok_or(Error::Unsupported)?;
            let domain = self.domain_budget().ok_or(Error::Unsupported)?;
            recovery
                .pool
                .audit_against(domain)
                .map_err(map_budget_error)?;
        }
        Ok(())
    }

    /// Seal the undelegated remainder of an explicit `Q = O + R` parent
    /// partition as an independent recovery pool.
    ///
    /// The caller must already have delegated only the ordinary limit to its
    /// subject(s); sealing makes any further `delegate_subject` fail. The
    /// move-only token is consumed immediately and the resulting pool is
    /// audited against the sealed ledger.
    pub fn seal_scheduler_recovery_pool(
        budget: &mut SchedulerDomainBudget,
        now: Instant,
    ) -> Result<SchedulerRecoveryPool, Error> {
        let reserve = budget.seal_recovery_remainder().map_err(map_budget_error)?;
        let pool = RecoveryPool::from_sealed(reserve, now).map_err(map_budget_error)?;
        pool.audit_against(budget).map_err(map_budget_error)?;
        Ok(pool)
    }

    /// Consume a sealed reserve token directly, for callers that sealed a
    /// `DomainBudget` themselves. The token is move-only; one seal issues at
    /// most one pool through this path.
    pub fn recovery_pool_from_sealed(
        reserve: SealedRecoveryReserve,
        now: Instant,
    ) -> Result<SchedulerRecoveryPool, Error> {
        RecoveryPool::from_sealed(reserve, now).map_err(map_budget_error)
    }

    /// Issue the fixed-capacity scheduler parent ledger from the checked
    /// REF-A53-QEMU-4 recovery split, seal its undelegated 8 ms remainder and
    /// build the independent recovery pool.
    ///
    /// This is the additive reference-split entry point for an owner that
    /// wants both ledgers from one boot grant. It registers the same parent
    /// total (`70 ms / 4 permits`), current candidate cadence and CPU supplies
    /// as the existing reference candidate, but delegates only
    /// `62 ms / 3 permits` to `REF_A53_SUBJECT`; the remaining `8 ms / 1
    /// permit` is sealed for `RecoveryPool`. It is a host candidate, proves no
    /// formal gate, and leaves the canonical JSON artifact and both existing
    /// deployment constructors unchanged.
    pub fn reference_domain_budget_with_recovery(
        grants: &mut GrantRegistry<1>,
        key: GrantKey,
        now: Instant,
    ) -> Result<(SchedulerDomainBudget, SchedulerRecoveryPool), Error> {
        let deployment = reference_a53_qemu4_checked().map_err(map_budget_error)?;
        let generation = deployment.cpus()[0].cpu.generation();
        Self::reference_domain_budget_with_recovery_and_cpu_generation(grants, key, now, generation)
    }

    /// Same recovery-split reference candidate, with every registered CPU
    /// bound to the caller-supplied live layout generation (the boot epoch in
    /// the native adapter). This mirrors
    /// `domain_budget_from_deployment_with_cpu_generation` without changing it.
    pub fn reference_domain_budget_with_recovery_and_cpu_generation(
        grants: &mut GrantRegistry<1>,
        key: GrantKey,
        now: Instant,
        cpu_generation: NonZeroU64,
    ) -> Result<(SchedulerDomainBudget, SchedulerRecoveryPool), Error> {
        let deployment = reference_a53_qemu4_checked().map_err(map_budget_error)?;
        let split = reference_a53_recovery_split_checked().map_err(map_budget_error)?;
        if split.parent_total_limit() != deployment.total() {
            return Err(Error::Budget);
        }
        let mut budget = grants
            .register_domain::<DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS>(
                key,
                deployment.cadence(),
                split.parent_total_limit(),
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
        budget
            .delegate_subject(REF_A53_SUBJECT, split.ordinary_limit())
            .map_err(map_budget_error)?;
        let reserve = budget.seal_recovery_remainder().map_err(map_budget_error)?;
        let pool = RecoveryPool::from_sealed(reserve, now).map_err(map_budget_error)?;
        budget.audit().map_err(map_budget_error)?;
        pool.audit_against(&budget).map_err(map_budget_error)?;
        Ok((budget, pool))
    }

    /// True when an outstanding recovery reservation occupies this CPU. The
    /// ordinary dispatch/service/control paths consult this before issuing
    /// new credit so one physical CPU has at most one executing owner.
    pub(super) fn recovery_cpu_blocked(&self, cpu: usize) -> bool {
        self.recovery
            .as_ref()
            .is_some_and(|recovery| recovery.occupies_cpu(cpu))
    }

    /// True when a recovery turn is held in a different aligned window from
    /// `now`, or the parent and recovery windows already diverged while a
    /// recovery turn is held. Ordinary paths must not roll the parent across
    /// the boundary in that state.
    pub(super) fn recovery_holds_other_window(&self, now: u64) -> bool {
        let Some(recovery) = self.recovery.as_ref() else {
            return false;
        };
        if recovery.pool.outstanding_turns() == 0 {
            return false;
        }
        let Some(domain) = self.domain_budget() else {
            return true;
        };
        if recovery.pool.window_start_ns() != domain.window_start_ns() {
            return true;
        }
        match window_start_ns(recovery.pool.cadence(), now) {
            Ok(start) => start != recovery.pool.window_start_ns(),
            Err(_) => true,
        }
    }
}
