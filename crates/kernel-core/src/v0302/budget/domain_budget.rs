//! A09-05 / S2c candidate: one parent-domain budget with delegated subjects
//! and per-CPU attribution of measured execution intervals.
//!
//! This is a default-off pure model behind `unified-cpu-pool`. It has no
//! production caller and does not change `Cpu0BudgetLedger`, `Scheduler`,
//! `BudgetLedger` or their defaults. The caller supplies the cadence, the
//! parent limit, CPU supplies, system reserves and subject quotas from an
//! actual profile; this module contains no deployment timing constants.
//!
//! INVARIANTS
//! - There is one root account. Subject quotas are deducted from its direct
//!   limit; no subject or CPU has a second consumable copy of root credit.
//! - A reservation holds credit on one subject and one CPU. At most one
//!   dispatched/reserved turn occupies a CPU at a time.
//! - Settlement attributes the complete measured interval (including an
//!   overrun) to the actual CPU and to its subject exactly once. `consumed_ns`
//!   is the part charged inside the reservation; the remainder is retained as
//!   debt and as actual usage, never discarded or rounded down.
//! - Debt and late/unknown evidence close new admission and survive window
//!   rollover, checkpoints and owner migration. An ordinary window rollover
//!   clears only per-window charged counters, not lifetime actual usage or debt.
//! - A reservation may migrate only before dispatch, to a registered exact
//!   CPU generation with enough free supply. Running turns must be settled on
//!   their actual source CPU before a target reservation is made.
//!
//! `audit()` checks these conservation properties for the in-memory state.
//! It is not the independent oracle required by G1-IF-01.
//!
//! The only public constructor is [`GrantRegistry::register_domain`], which
//! records the grant key in the boot-scoped grant registry and rejects a
//! repeated key. Each issued ledger also receives a process-unique
//! [`LedgerId`]; every `Turn` carries it, so a handle from another ledger
//! instance is stale even when the grant key, window and sequence match.
//! `DomainBudget` is not `Clone`, and the legacy `Cpu0BudgetLedger` is no
//! longer `Clone`, so there is no second consumable copy of the same credit.
//!
//! ```compile_fail,E0277
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<cyxia_kernel_core::v0302::budget::domain_budget::DomainBudget<1, 1, 1>>();
//! ```
//!
//! ```compile_fail,E0277
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<
//!     cyxia_kernel_core::control_plane::role_budget_v0199::domain_candidate::DomainBudgetLedger<
//!         1,
//!         1,
//!         1,
//!     >,
//! >();
//! ```

use super::{Account, Cadence, Error, GrantKey, GrantRegistry, Interval, Limit};
use crate::control_plane::{Identity, role_budget_v0199::MeasuredSegment};
use crate::v0302::time::{ExecutionSample, ExecutionTime, Instant};
use crate::v0302::topology::CpuRef;
use core::num::NonZeroU64;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_contracts::TimeNs;

/// Process-unique identity of one issued ledger instance. A `Turn` carries
/// this in addition to the grant key, so an equal-looking handle minted by
/// another ledger instance is stale instead of debiting the wrong ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerId(NonZeroU64);

impl LedgerId {
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

static NEXT_LEDGER_ID: AtomicU64 = AtomicU64::new(1);

fn next_ledger_id() -> LedgerId {
    let mut current = NEXT_LEDGER_ID.load(Ordering::Relaxed);
    loop {
        let next = current.wrapping_add(1);
        let candidate = if next == 0 { 1 } else { next };
        match NEXT_LEDGER_ID.compare_exchange_weak(
            current,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return LedgerId(NonZeroU64::new(candidate).unwrap_or(NonZeroU64::MIN)),
            Err(actual) => current = actual,
        }
    }
}

impl<const N: usize> GrantRegistry<N> {
    /// Issue the one default-off candidate `DomainBudget` for a grant. This is
    /// the only public constructor: the grant key is recorded in the same
    /// boot-scoped registry as `BudgetLedger`, so a repeated grant identity is
    /// refused with `Conflict` (same complete key) or `Stale` (same grant id
    /// under different epochs). A failed construction leaves the slot unused.
    pub fn register_domain<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>(
        &mut self,
        key: GrantKey,
        cadence: Cadence,
        total: Limit,
        owner_epoch: NonZeroU64,
        now: Instant,
    ) -> Result<DomainBudget<CPUS, SUBJECTS, TURNS>, Error> {
        let slot = self.vacant(key)?;
        let ledger = DomainBudget::new(key, cadence, total, owner_epoch, now)?;
        *slot = Some(key);
        Ok(ledger)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Turn {
    key: GrantKey,
    ledger: LedgerId,
    subject: Identity,
    cpu: CpuRef,
    timebase: NonZeroU64,
    slot: usize,
    sequence: u64,
    window: u64,
    reserved_at_ns: u64,
    reserved_ns: u64,
}

impl Turn {
    pub const fn ledger_id(self) -> LedgerId {
        self.ledger
    }

    pub const fn subject(self) -> Identity {
        self.subject
    }

    pub const fn cpu(self) -> CpuRef {
        self.cpu
    }

    pub const fn reserved_ns(self) -> u64 {
        self.reserved_ns
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Single-turn lease deadline, not a job deadline.
    pub const fn deadline(self) -> Instant {
        Instant {
            timebase: self.timebase,
            time: TimeNs(self.reserved_at_ns + self.reserved_ns),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuAccount {
    pub cpu: CpuRef,
    /// Maximum CPU time this pool may charge to this CPU in one period.
    pub supply_ns: u64,
    /// System reserve kept outside the parent budget for the same period.
    pub system_reserve_ns: u64,
    /// Reserved charge consumed in the current accounting window.
    pub consumed_ns: u64,
    /// Outstanding reservation held in the current accounting window.
    pub held_ns: u64,
    /// Lifetime measured CPU time attributed to this CPU, including debt.
    pub actual_ns: u128,
    /// Lifetime measured CPU time outside reservations attributed to this CPU.
    pub debt_ns: u128,
}

impl CpuAccount {
    pub fn available_ns(self) -> u64 {
        self.supply_ns
            .saturating_sub(self.consumed_ns)
            .saturating_sub(self.held_ns)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectAccount {
    pub subject: Identity,
    pub limit: Limit,
    /// Reserved charge consumed in the current accounting window.
    pub consumed_ns: u64,
    /// Outstanding reservation held in the current accounting window.
    pub held_ns: u64,
    pub permits_in_use: usize,
    /// Lifetime measured CPU time attributed across every CPU.
    pub actual_ns: u128,
    /// Lifetime measured CPU time outside reservations for this subject.
    pub debt_ns: u128,
}

impl SubjectAccount {
    pub fn available_ns(self) -> u64 {
        self.limit
            .cpu_ns
            .saturating_sub(self.consumed_ns)
            .saturating_sub(self.held_ns)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch {
    start_ns: u64,
    counter: ExecutionSample,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reserved,
    Running(Dispatch),
    Unknown(Dispatch),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InFlight {
    turn: Turn,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settlement {
    pub subject: Identity,
    pub cpu: CpuRef,
    /// Complete measured interval rounded up to nanoseconds.
    pub actual_ns: u128,
    /// Part charged against the reservation held by this turn.
    pub charged_ns: u64,
    /// Actual time outside the reservation; retained and never treated as free.
    pub debt_ns: u128,
    pub late: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainHandoff {
    pub key: GrantKey,
    pub previous_owner: NonZeroU64,
    pub next_owner: NonZeroU64,
    pub checkpointed_at: Instant,
}

/// A09-05 / S2c candidate root. See the module documents for invariants.
///
/// There is no public constructor. Only
/// [`GrantRegistry::register_domain`] may issue an instance, and it refuses a
/// second ledger for the same grant identity.
///
/// ```compile_fail,E0624
/// use core::num::NonZeroU64;
/// use cyxia_kernel_core::control_plane::Identity;
/// use cyxia_kernel_core::v0302::{
///     budget::{Cadence, GrantKey, Limit},
///     time::Instant,
/// };
/// let epoch = NonZeroU64::MIN;
/// let key = GrantKey {
///     boot_epoch: epoch,
///     grant: Identity { id: 1, generation: 1 },
///     config_epoch: epoch,
///     authority_epoch: epoch,
/// };
/// let cadence = Cadence {
///     timebase: epoch,
///     anchor_ns: 0,
///     period_ns: NonZeroU64::new(1_000).unwrap(),
/// };
/// let limit = Limit { cpu_ns: 100, parallel: 1 };
/// let now: Instant = todo!();
/// let _ = DomainBudget::<1, 1, 1>::new(key, cadence, limit, epoch, now);
/// ```
pub struct DomainBudget<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize> {
    key: GrantKey,
    ledger: LedgerId,
    cadence: Cadence,
    total: Limit,
    owner_epoch: NonZeroU64,
    clock_high_water_ns: u64,
    window: Range<u64>,
    direct: Account,
    subjects: [Option<SubjectAccount>; SUBJECTS],
    cpus: [Option<CpuAccount>; CPUS],
    turns: [Option<InFlight>; TURNS],
    sequence: u64,
    lifetime_actual_ns: u128,
    lifetime_charged_ns: u128,
    debt_ns: u128,
    late: bool,
    quiescing: bool,
}

impl<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>
    DomainBudget<CPUS, SUBJECTS, TURNS>
{
    /// Private to this module: `GrantRegistry::register_domain` is the only
    /// public issuer and checks grant-key uniqueness before calling this.
    fn new(
        key: GrantKey,
        cadence: Cadence,
        total: Limit,
        owner_epoch: NonZeroU64,
        now: Instant,
    ) -> Result<Self, Error> {
        if !key.grant.valid()
            || total.parallel > TURNS
            || !fits_period(total, cadence.period_ns.get())
        {
            return Err(Error::Invalid);
        }
        let now_ns = read_time(cadence, now)?;
        let window = window_bounds(cadence, now_ns)?;
        Ok(Self {
            key,
            ledger: next_ledger_id(),
            cadence,
            total,
            owner_epoch,
            clock_high_water_ns: now_ns,
            window,
            direct: Account {
                limit: total,
                consumed_ns: 0,
                held_ns: 0,
                permits_in_use: 0,
            },
            subjects: [const { None }; SUBJECTS],
            cpus: [const { None }; CPUS],
            turns: [const { None }; TURNS],
            sequence: 0,
            lifetime_actual_ns: 0,
            lifetime_charged_ns: 0,
            debt_ns: 0,
            late: false,
            quiescing: false,
        })
    }

    pub const fn key(&self) -> GrantKey {
        self.key
    }

    pub const fn ledger_id(&self) -> LedgerId {
        self.ledger
    }

    pub const fn cadence(&self) -> Cadence {
        self.cadence
    }

    pub const fn total_limit(&self) -> Limit {
        self.total
    }

    pub const fn owner_epoch(&self) -> NonZeroU64 {
        self.owner_epoch
    }

    pub const fn window_start_ns(&self) -> u64 {
        self.window.start
    }

    pub const fn window_end_ns(&self) -> u64 {
        self.window.end
    }

    pub const fn lifetime_actual_ns(&self) -> u128 {
        self.lifetime_actual_ns
    }

    pub const fn lifetime_charged_ns(&self) -> u128 {
        self.lifetime_charged_ns
    }

    pub const fn debt_ns(&self) -> u128 {
        self.debt_ns
    }

    pub const fn direct_account(&self) -> Account {
        self.direct
    }

    pub fn subject_account(&self, subject: Identity) -> Result<SubjectAccount, Error> {
        Ok(self.subjects[self.subject_slot(subject)?].expect("registered subject"))
    }

    pub fn cpu_account(&self, cpu: CpuRef) -> Result<CpuAccount, Error> {
        Ok(self.cpus[self.cpu_slot(cpu)?].expect("registered CPU"))
    }

    pub fn outstanding_turns(&self) -> usize {
        self.turns.iter().filter(|row| row.is_some()).count()
    }

    pub fn unknown_turns(&self) -> usize {
        self.turns
            .iter()
            .flatten()
            .filter(|row| matches!(row.phase, Phase::Unknown(_)))
            .count()
    }

    /// Register one exact CPU generation and its caller-supplied finite supply.
    /// `supply_ns + system_reserve_ns` must fit the same accounting period.
    pub fn register_cpu(
        &mut self,
        cpu: CpuRef,
        supply_ns: u64,
        system_reserve_ns: u64,
    ) -> Result<(), Error> {
        if self
            .cpus
            .iter()
            .flatten()
            .any(|row| row.cpu.id() == cpu.id())
        {
            return Err(Error::Conflict);
        }
        if supply_ns
            .checked_add(system_reserve_ns)
            .is_none_or(|sum| sum > self.cadence.period_ns.get())
        {
            return Err(Error::Invalid);
        }
        let slot = self
            .cpus
            .iter_mut()
            .find(|row| row.is_none())
            .ok_or(Error::Capacity)?;
        *slot = Some(CpuAccount {
            cpu,
            supply_ns,
            system_reserve_ns,
            consumed_ns: 0,
            held_ns: 0,
            actual_ns: 0,
            debt_ns: 0,
        });
        Ok(())
    }

    /// Delegate one subject quota out of the single parent root. The quota is
    /// deducted once; it is not copied per CPU and consumes no root permit
    /// until a turn is actually reserved.
    pub fn delegate_subject(&mut self, subject: Identity, limit: Limit) -> Result<(), Error> {
        if self.admissions_closed() {
            return Err(Error::Busy);
        }
        if !subject.valid()
            || limit.parallel == 0
            || !fits_period(limit, self.cadence.period_ns.get())
        {
            return Err(Error::Invalid);
        }
        if let Some(existing) = self
            .subjects
            .iter()
            .flatten()
            .find(|account| account.subject.id == subject.id)
        {
            return Err(if existing.subject == subject {
                Error::Conflict
            } else {
                Error::Stale
            });
        }
        let slot = self
            .subjects
            .iter_mut()
            .find(|row| row.is_none())
            .ok_or(Error::Capacity)?;
        let remaining = Limit {
            cpu_ns: self
                .direct
                .limit
                .cpu_ns
                .checked_sub(limit.cpu_ns)
                .ok_or(Error::Capacity)?,
            parallel: self
                .direct
                .limit
                .parallel
                .checked_sub(limit.parallel)
                .ok_or(Error::Capacity)?,
        };
        if !fits_period(remaining, self.cadence.period_ns.get()) {
            return Err(Error::Capacity);
        }
        if limit.cpu_ns > self.direct.available_ns()
            || self.direct.permits_in_use > remaining.parallel
        {
            return Err(Error::Busy);
        }
        self.direct.limit = remaining;
        *slot = Some(SubjectAccount {
            subject,
            limit,
            consumed_ns: 0,
            held_ns: 0,
            permits_in_use: 0,
            actual_ns: 0,
            debt_ns: 0,
        });
        Ok(())
    }

    /// Backpressure while an interval lacks trustworthy evidence or an
    /// overrun/late obligation is outstanding. Debt is not treated as free.
    pub fn admissions_closed(&self) -> bool {
        self.quiescing
            || self.late
            || self.debt_ns != 0
            || self
                .turns
                .iter()
                .flatten()
                .any(|entry| matches!(entry.phase, Phase::Unknown(_)))
    }

    pub fn reserve(
        &mut self,
        subject: Identity,
        cpu: CpuRef,
        now: Instant,
        requested_ns: u64,
    ) -> Result<Turn, Error> {
        let now_ns = self.observe_time(now)?;
        if now_ns >= self.window.end {
            return Err(Error::Expired);
        }
        if self.admissions_closed() {
            return Err(Error::Busy);
        }
        if self
            .turns
            .iter()
            .flatten()
            .any(|entry| entry.turn.cpu.id() == cpu.id())
        {
            return Err(Error::Busy);
        }
        let subject_index = self.subject_slot(subject)?;
        let cpu_index = self.cpu_slot(cpu)?;
        let subject_account = self.subjects[subject_index].expect("registered subject");
        let cpu_account = self.cpus[cpu_index].expect("registered CPU");
        let reserved_ns = requested_ns
            .min(subject_account.available_ns())
            .min(cpu_account.available_ns())
            .min(self.root_available_ns())
            .min(self.window.end - now_ns);
        if reserved_ns == 0 {
            return Err(Error::Capacity);
        }
        if subject_account.permits_in_use >= subject_account.limit.parallel
            || self.root_permits_in_use() >= self.total.parallel
        {
            return Err(Error::Capacity);
        }
        let slot = self
            .turns
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let turn = Turn {
            key: self.key,
            ledger: self.ledger,
            subject,
            cpu,
            timebase: self.cadence.timebase,
            slot,
            sequence,
            window: self.window.start,
            reserved_at_ns: now_ns,
            reserved_ns,
        };
        let subject_account = self.subjects[subject_index]
            .as_mut()
            .expect("registered subject");
        subject_account.held_ns += reserved_ns;
        subject_account.permits_in_use += 1;
        let cpu_account = self.cpus[cpu_index].as_mut().expect("registered CPU");
        cpu_account.held_ns += reserved_ns;
        self.turns[slot] = Some(InFlight {
            turn,
            phase: Phase::Reserved,
        });
        self.sequence = sequence;
        Ok(turn)
    }

    fn entry_mut(&mut self, turn: Turn) -> Result<&mut InFlight, Error> {
        self.turns
            .get_mut(turn.slot)
            .and_then(Option::as_mut)
            .filter(|entry| entry.turn == turn)
            .ok_or(Error::Stale)
    }

    /// Arm the in-flight reservation on its exact CPU and deadline. A failed
    /// arm leaves the reservation unused and cancellable.
    pub fn dispatch(
        &mut self,
        turn: Turn,
        now: Instant,
        counter: ExecutionSample,
        arm_stop: impl FnOnce(CpuRef, Instant) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let now_ns = self.observe_time(now)?;
        if self.admissions_closed() {
            return Err(Error::Busy);
        }
        if counter.cpu != turn.cpu {
            return Err(Error::Unauthorized);
        }
        let entry = self.entry_mut(turn)?;
        if entry.phase != Phase::Reserved {
            return Err(Error::Conflict);
        }
        if now_ns >= turn.deadline().time.0 {
            return Err(Error::Expired);
        }
        arm_stop(turn.cpu, turn.deadline())?;
        entry.phase = Phase::Running(Dispatch {
            start_ns: now_ns,
            counter,
        });
        Ok(())
    }

    /// Return a reservation which never started. No time is charged.
    pub fn cancel(&mut self, turn: Turn, cpu: CpuRef) -> Result<(), Error> {
        if cpu != turn.cpu {
            return Err(Error::Unauthorized);
        }
        if self.entry_mut(turn)?.phase != Phase::Reserved {
            return Err(Error::Busy);
        }
        self.return_turn(turn, 0, 0, 0)
    }

    pub fn mark_unknown(&mut self, turn: Turn, cpu: CpuRef) -> Result<(), Error> {
        if cpu != turn.cpu {
            return Err(Error::Unauthorized);
        }
        let entry = self.entry_mut(turn)?;
        let (Phase::Running(dispatch) | Phase::Unknown(dispatch)) = entry.phase else {
            return Err(Error::Conflict);
        };
        entry.phase = Phase::Unknown(dispatch);
        Ok(())
    }

    /// Settle one exact turn from its actual CPU interval. The independent
    /// stop proof is required; missing or invalid evidence keeps the
    /// reservation held and closes admission. A settled turn is removed, so
    /// replaying the same handle is a stale error and cannot charge twice.
    pub fn settle(
        &mut self,
        turn: Turn,
        cpu: CpuRef,
        before: Interval,
        after: Option<Interval>,
        verify_stopped: impl FnOnce(Turn) -> Result<(), Error>,
    ) -> Result<Settlement, Error> {
        if cpu != turn.cpu {
            return Err(Error::Unauthorized);
        }
        let boundary = self.window.end;
        let cadence = self.cadence;
        let dispatch = {
            let entry = self.entry_mut(turn)?;
            match entry.phase {
                Phase::Running(dispatch) | Phase::Unknown(dispatch) => dispatch,
                Phase::Reserved => return Err(Error::Conflict),
            }
        };
        if dispatch.counter.cpu != turn.cpu {
            self.mark_unknown(turn, cpu)?;
            return Err(Error::Unknown);
        }
        let parts = measured_parts(cadence, boundary, dispatch, before, after);
        let Ok((before, after)) = parts else {
            let entry = self.entry_mut(turn)?;
            entry.phase = Phase::Unknown(dispatch);
            return Err(Error::Unknown);
        };
        if let Err(error) = verify_stopped(turn) {
            let entry = self.entry_mut(turn)?;
            entry.phase = Phase::Unknown(dispatch);
            return Err(error);
        }

        let charge = turn.reserved_ns.min(before.cpu_ns);
        let tail_ns = after.map_or(0, |later| later.cpu_ns);
        let actual_ns = u128::from(before.cpu_ns) + u128::from(tail_ns);
        let debt_ns = actual_ns - u128::from(charge);
        let measured_until = after.map_or(before.end_ns, |later| later.end_ns);
        let late = measured_until > turn.deadline().time.0;

        let new_lifetime_actual = self
            .lifetime_actual_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        let new_lifetime_charged = self
            .lifetime_charged_ns
            .checked_add(u128::from(charge))
            .ok_or(Error::Exhausted)?;
        let new_debt = self.debt_ns.checked_add(debt_ns).ok_or(Error::Exhausted)?;
        let subject_index = self.subject_slot(turn.subject)?;
        let cpu_index = self.cpu_slot(turn.cpu)?;
        let subject = self.subjects[subject_index].expect("registered subject");
        let cpu_account = self.cpus[cpu_index].expect("registered CPU");
        let new_subject_consumed = subject
            .consumed_ns
            .checked_add(charge)
            .ok_or(Error::Exhausted)?;
        let new_subject_actual = subject
            .actual_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        let new_subject_debt = subject
            .debt_ns
            .checked_add(debt_ns)
            .ok_or(Error::Exhausted)?;
        let new_cpu_consumed = cpu_account
            .consumed_ns
            .checked_add(charge)
            .ok_or(Error::Exhausted)?;
        let new_cpu_actual = cpu_account
            .actual_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        let new_cpu_debt = cpu_account
            .debt_ns
            .checked_add(debt_ns)
            .ok_or(Error::Exhausted)?;
        let subject = self.subjects[subject_index]
            .as_mut()
            .expect("registered subject");
        let held = subject
            .held_ns
            .checked_sub(turn.reserved_ns)
            .ok_or(Error::Invalid)?;
        subject.held_ns = held;
        subject.consumed_ns = new_subject_consumed;
        subject.actual_ns = new_subject_actual;
        subject.debt_ns = new_subject_debt;
        subject.permits_in_use = subject
            .permits_in_use
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        let cpu_account = self.cpus[cpu_index].as_mut().expect("registered CPU");
        let held = cpu_account
            .held_ns
            .checked_sub(turn.reserved_ns)
            .ok_or(Error::Invalid)?;
        cpu_account.held_ns = held;
        cpu_account.consumed_ns = new_cpu_consumed;
        cpu_account.actual_ns = new_cpu_actual;
        cpu_account.debt_ns = new_cpu_debt;
        self.turns[turn.slot] = None;
        self.lifetime_actual_ns = new_lifetime_actual;
        self.lifetime_charged_ns = new_lifetime_charged;
        self.debt_ns = new_debt;
        self.late |= late;
        self.clock_high_water_ns = self.clock_high_water_ns.max(measured_until);
        Ok(Settlement {
            subject: turn.subject,
            cpu: turn.cpu,
            actual_ns,
            charged_ns: charge,
            debt_ns,
            late,
        })
    }

    fn return_turn(
        &mut self,
        turn: Turn,
        charge: u64,
        actual_ns: u128,
        debt_ns: u128,
    ) -> Result<(), Error> {
        let subject_index = self.subject_slot(turn.subject)?;
        let cpu_index = self.cpu_slot(turn.cpu)?;
        let subject = self.subjects[subject_index]
            .as_mut()
            .expect("registered subject");
        subject.held_ns = subject
            .held_ns
            .checked_sub(turn.reserved_ns)
            .ok_or(Error::Invalid)?;
        subject.consumed_ns = subject
            .consumed_ns
            .checked_add(charge)
            .ok_or(Error::Exhausted)?;
        subject.actual_ns = subject
            .actual_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        subject.debt_ns = subject
            .debt_ns
            .checked_add(debt_ns)
            .ok_or(Error::Exhausted)?;
        subject.permits_in_use = subject
            .permits_in_use
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        let cpu_account = self.cpus[cpu_index].as_mut().expect("registered CPU");
        cpu_account.held_ns = cpu_account
            .held_ns
            .checked_sub(turn.reserved_ns)
            .ok_or(Error::Invalid)?;
        cpu_account.consumed_ns = cpu_account
            .consumed_ns
            .checked_add(charge)
            .ok_or(Error::Exhausted)?;
        cpu_account.actual_ns = cpu_account
            .actual_ns
            .checked_add(actual_ns)
            .ok_or(Error::Exhausted)?;
        cpu_account.debt_ns = cpu_account
            .debt_ns
            .checked_add(debt_ns)
            .ok_or(Error::Exhausted)?;
        self.turns[turn.slot] = None;
        Ok(())
    }

    /// Move an unused reservation to another registered CPU generation.
    /// This is an atomic pre-dispatch handoff: the subject, permit, sequence,
    /// deadline and reserved credit are unchanged. Running turns are refused;
    /// settle them on their actual CPU first.
    pub fn migrate_reserved(
        &mut self,
        turn: Turn,
        to: CpuRef,
        now: Instant,
    ) -> Result<Turn, Error> {
        let now_ns = self.observe_time(now)?;
        if now_ns >= self.window.end {
            return Err(Error::Expired);
        }
        if self.admissions_closed() {
            return Err(Error::Busy);
        }
        if to == turn.cpu {
            return Err(Error::Invalid);
        }
        {
            let entry = self.entry_mut(turn)?;
            if entry.phase != Phase::Reserved {
                return Err(Error::Busy);
            }
        }
        if now_ns >= turn.deadline().time.0 {
            return Err(Error::Expired);
        }
        if self
            .turns
            .iter()
            .flatten()
            .any(|entry| entry.turn.cpu.id() == to.id())
        {
            return Err(Error::Busy);
        }
        let from_index = self.cpu_slot(turn.cpu)?;
        let to_index = self.cpu_slot(to)?;
        let target = self.cpus[to_index].expect("registered CPU");
        if target.available_ns() < turn.reserved_ns {
            return Err(Error::Capacity);
        }
        let moved = Turn { cpu: to, ..turn };
        self.entry_mut(turn)?;
        let from_account = self.cpus[from_index].as_mut().expect("registered CPU");
        from_account.held_ns = from_account
            .held_ns
            .checked_sub(turn.reserved_ns)
            .ok_or(Error::Invalid)?;
        let target_account = self.cpus[to_index].as_mut().expect("registered CPU");
        target_account.held_ns = target_account
            .held_ns
            .checked_add(turn.reserved_ns)
            .ok_or(Error::Exhausted)?;
        self.turns[turn.slot].as_mut().expect("checked turn").turn = moved;
        Ok(moved)
    }

    /// Close admission and move custody retaining consumed time, per-CPU
    /// attribution, debt, quotas and window state. Outstanding turns make the
    /// handoff busy; a failed attempt leaves the ledger quiescing so a stale
    /// caller cannot keep admitting under a partial handoff.
    pub fn checkpoint(
        mut self,
        previous_owner: NonZeroU64,
        next_owner: NonZeroU64,
        at: Instant,
    ) -> Result<DomainCheckpoint<CPUS, SUBJECTS, TURNS>, (Error, Self)> {
        if previous_owner != self.owner_epoch || next_owner <= previous_owner {
            return Err((Error::Stale, self));
        }
        if let Err(error) = self.observe_time(at) {
            return Err((error, self));
        }
        self.quiescing = true;
        if let Err(error) = window_bounds(self.cadence, self.clock_high_water_ns) {
            return Err((error, self));
        }
        if self
            .turns
            .iter()
            .flatten()
            .any(|entry| matches!(entry.phase, Phase::Unknown(_)))
        {
            return Err((Error::Unknown, self));
        }
        if self.turns.iter().any(Option::is_some) {
            return Err((Error::Busy, self));
        }
        let handoff = DomainHandoff {
            key: self.key,
            previous_owner,
            next_owner,
            checkpointed_at: at,
        };
        Ok(DomainCheckpoint {
            ledger: self,
            handoff,
        })
    }

    /// Advance to the next cadence window only when no reservation, debt,
    /// unknown evidence or closed-admission latch remains. Only per-window
    /// charged counters are cleared.
    pub fn roll_window(&mut self, now: Instant) -> Result<(), Error> {
        let now_ns = self.observe_time(now)?;
        let next = window_bounds(self.cadence, now_ns)?;
        if next == self.window {
            return Ok(());
        }
        if self.admissions_closed() || self.turns.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        self.window = next;
        self.direct.consumed_ns = 0;
        for account in self.subjects.iter_mut().flatten() {
            account.consumed_ns = 0;
        }
        for account in self.cpus.iter_mut().flatten() {
            account.consumed_ns = 0;
        }
        Ok(())
    }

    fn check_time(&self, now: Instant) -> Result<u64, Error> {
        let now_ns = read_time(self.cadence, now)?;
        if now_ns < self.clock_high_water_ns {
            return Err(Error::Clock);
        }
        Ok(now_ns)
    }

    fn observe_time(&mut self, now: Instant) -> Result<u64, Error> {
        let now_ns = self.check_time(now)?;
        self.clock_high_water_ns = now_ns;
        Ok(now_ns)
    }

    fn subject_slot(&self, subject: Identity) -> Result<usize, Error> {
        let index = self
            .subjects
            .iter()
            .position(|row| row.is_some_and(|account| account.subject.id == subject.id))
            .ok_or(Error::Stale)?;
        if self.subjects[index].expect("registered subject").subject == subject {
            Ok(index)
        } else {
            Err(Error::Stale)
        }
    }

    fn cpu_slot(&self, cpu: CpuRef) -> Result<usize, Error> {
        let index = self
            .cpus
            .iter()
            .position(|row| row.is_some_and(|account| account.cpu.id() == cpu.id()))
            .ok_or(Error::Stale)?;
        if self.cpus[index].expect("registered CPU").cpu == cpu {
            Ok(index)
        } else {
            Err(Error::Stale)
        }
    }

    fn root_available_ns(&self) -> u64 {
        let mut consumed = u128::from(self.direct.consumed_ns);
        let mut held = u128::from(self.direct.held_ns);
        for account in self.subjects.iter().flatten() {
            consumed += u128::from(account.consumed_ns);
            held += u128::from(account.held_ns);
        }
        let used = consumed.saturating_add(held);
        u64::try_from(u128::from(self.total.cpu_ns).saturating_sub(used)).unwrap_or(0)
    }

    fn root_permits_in_use(&self) -> usize {
        self.subjects
            .iter()
            .flatten()
            .fold(self.direct.permits_in_use, |sum, account| {
                sum.saturating_add(account.permits_in_use)
            })
    }

    /// Check the in-memory conservation equations. This is a model audit, not
    /// the independent oracle or a formal gate.
    pub fn audit(&self) -> Result<(), Error> {
        if !fits_period(self.total, self.cadence.period_ns.get()) || self.total.parallel > TURNS {
            return Err(Error::Invalid);
        }
        let mut limit_cpu = u128::from(self.direct.limit.cpu_ns);
        let mut limit_parallel = self.direct.limit.parallel;
        let mut root_consumed = u128::from(self.direct.consumed_ns);
        let mut root_held = u128::from(self.direct.held_ns);
        let mut root_permits = self.direct.permits_in_use;
        if self
            .direct
            .consumed_ns
            .checked_add(self.direct.held_ns)
            .is_none_or(|used| used > self.direct.limit.cpu_ns)
            || self.direct.permits_in_use > self.direct.limit.parallel
        {
            return Err(Error::Invalid);
        }
        let mut subject_actual = 0u128;
        let mut subject_debt = 0u128;
        for account in self.subjects.iter().flatten() {
            limit_cpu = limit_cpu
                .checked_add(u128::from(account.limit.cpu_ns))
                .ok_or(Error::Invalid)?;
            limit_parallel = limit_parallel
                .checked_add(account.limit.parallel)
                .ok_or(Error::Invalid)?;
            root_consumed = root_consumed
                .checked_add(u128::from(account.consumed_ns))
                .ok_or(Error::Invalid)?;
            root_held = root_held
                .checked_add(u128::from(account.held_ns))
                .ok_or(Error::Invalid)?;
            root_permits = root_permits
                .checked_add(account.permits_in_use)
                .ok_or(Error::Invalid)?;
            subject_actual = subject_actual
                .checked_add(account.actual_ns)
                .ok_or(Error::Invalid)?;
            subject_debt = subject_debt
                .checked_add(account.debt_ns)
                .ok_or(Error::Invalid)?;
            if account
                .consumed_ns
                .checked_add(account.held_ns)
                .is_none_or(|used| used > account.limit.cpu_ns)
                || account.permits_in_use > account.limit.parallel
                || account.debt_ns > account.actual_ns
            {
                return Err(Error::Invalid);
            }
        }
        if limit_cpu != u128::from(self.total.cpu_ns)
            || limit_parallel != self.total.parallel
            || root_consumed
                .checked_add(root_held)
                .is_none_or(|used| used > u128::from(self.total.cpu_ns))
            || root_permits > self.total.parallel
        {
            return Err(Error::Invalid);
        }
        let mut cpu_consumed = 0u128;
        let mut cpu_held = 0u128;
        let mut cpu_actual = 0u128;
        let mut cpu_debt = 0u128;
        for account in self.cpus.iter().flatten() {
            cpu_consumed = cpu_consumed
                .checked_add(u128::from(account.consumed_ns))
                .ok_or(Error::Invalid)?;
            cpu_held = cpu_held
                .checked_add(u128::from(account.held_ns))
                .ok_or(Error::Invalid)?;
            cpu_actual = cpu_actual
                .checked_add(account.actual_ns)
                .ok_or(Error::Invalid)?;
            cpu_debt = cpu_debt
                .checked_add(account.debt_ns)
                .ok_or(Error::Invalid)?;
            if account
                .supply_ns
                .checked_add(account.system_reserve_ns)
                .is_none_or(|sum| sum > self.cadence.period_ns.get())
                || account
                    .consumed_ns
                    .checked_add(account.held_ns)
                    .is_none_or(|used| used > account.supply_ns)
                || account.debt_ns > account.actual_ns
            {
                return Err(Error::Invalid);
            }
        }
        let mut turns_held = 0u128;
        for (slot, entry) in self
            .turns
            .iter()
            .enumerate()
            .filter_map(|(slot, row)| row.as_ref().map(|entry| (slot, entry)))
        {
            let turn = entry.turn;
            if entry.turn.slot != slot
                || entry.turn.key != self.key
                || entry.turn.ledger != self.ledger
                || entry.turn.window != self.window.start
                || entry.turn.timebase != self.cadence.timebase
                || turn.reserved_ns == 0
                || turn
                    .reserved_at_ns
                    .checked_add(turn.reserved_ns)
                    .is_none_or(|end| end > self.window.end)
                || self.cpu_slot(turn.cpu).is_err()
                || self.subject_slot(turn.subject).is_err()
            {
                return Err(Error::Invalid);
            }
            if let Phase::Running(dispatch) | Phase::Unknown(dispatch) = entry.phase
                && dispatch.counter.cpu != turn.cpu
            {
                return Err(Error::Invalid);
            }
            turns_held = turns_held
                .checked_add(u128::from(turn.reserved_ns))
                .ok_or(Error::Invalid)?;
        }
        if turns_held != root_held || turns_held != cpu_held {
            return Err(Error::Invalid);
        }
        for account in self.subjects.iter().flatten() {
            let mut held = 0u64;
            let mut permits = 0usize;
            for entry in self.turns.iter().flatten() {
                if entry.turn.subject == account.subject {
                    held = held
                        .checked_add(entry.turn.reserved_ns)
                        .ok_or(Error::Invalid)?;
                    permits = permits.checked_add(1).ok_or(Error::Invalid)?;
                }
            }
            if held != account.held_ns || permits != account.permits_in_use {
                return Err(Error::Invalid);
            }
        }
        for account in self.cpus.iter().flatten() {
            let mut held = 0u64;
            let mut permits = 0usize;
            for entry in self.turns.iter().flatten() {
                if entry.turn.cpu.id() == account.cpu.id() {
                    held = held
                        .checked_add(entry.turn.reserved_ns)
                        .ok_or(Error::Invalid)?;
                    permits = permits.checked_add(1).ok_or(Error::Invalid)?;
                }
            }
            if permits > 1 || held != account.held_ns {
                return Err(Error::Invalid);
            }
        }
        if cpu_consumed != root_consumed
            || cpu_held != root_held
            || cpu_actual != self.lifetime_actual_ns
            || cpu_debt != self.debt_ns
            || subject_actual != self.lifetime_actual_ns
            || subject_debt != self.debt_ns
            || self
                .lifetime_charged_ns
                .checked_add(self.debt_ns)
                .is_none_or(|actual| actual != self.lifetime_actual_ns)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[must_use]
pub struct DomainCheckpoint<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize> {
    ledger: DomainBudget<CPUS, SUBJECTS, TURNS>,
    handoff: DomainHandoff,
}

impl<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>
    DomainCheckpoint<CPUS, SUBJECTS, TURNS>
{
    pub const fn handoff(&self) -> DomainHandoff {
        self.handoff
    }

    pub const fn ledger(&self) -> &DomainBudget<CPUS, SUBJECTS, TURNS> {
        &self.ledger
    }

    /// Resume only after the independent fence check accepts this exact
    /// handoff. Rejection returns custody; consumption, debt and window state
    /// remain unchanged and admission stays closed for a later verified retry.
    pub fn resume(
        mut self,
        now: Instant,
        verify_fenced: impl FnOnce(DomainHandoff) -> Result<(), Error>,
    ) -> Result<DomainBudget<CPUS, SUBJECTS, TURNS>, (Error, Self)> {
        let checked = self.ledger.check_time(now).and_then(|now_ns| {
            window_bounds(self.ledger.cadence, now_ns)?;
            verify_fenced(self.handoff)?;
            Ok(now_ns)
        });
        match checked {
            Ok(now_ns) => {
                self.ledger.owner_epoch = self.handoff.next_owner;
                self.ledger.clock_high_water_ns = now_ns;
                self.ledger.quiescing = false;
                Ok(self.ledger)
            }
            Err(error) => Err((error, self)),
        }
    }
}

fn fits_period(limit: Limit, period_ns: u64) -> bool {
    (limit.parallel == 0) == (limit.cpu_ns == 0)
        && limit.cpu_ns <= period_ns.saturating_mul(limit.parallel as u64)
}

fn read_time(cadence: Cadence, now: Instant) -> Result<u64, Error> {
    if now.timebase == cadence.timebase {
        Ok(now.time.0)
    } else {
        Err(Error::Clock)
    }
}

fn window_bounds(cadence: Cadence, now_ns: u64) -> Result<Range<u64>, Error> {
    let elapsed = now_ns.checked_sub(cadence.anchor_ns).ok_or(Error::Stale)?;
    let start = now_ns - elapsed % cadence.period_ns.get();
    let end = start
        .checked_add(cadence.period_ns.get())
        .ok_or(Error::Exhausted)?;
    Ok(start..end)
}

fn measured_segment(
    cadence: Cadence,
    interval: Interval,
    expected_start_sample: ExecutionSample,
) -> Result<(MeasuredSegment, ExecutionTime), Error> {
    let elapsed = interval
        .execution
        .filter(|elapsed| elapsed.start_sample() == expected_start_sample)
        .ok_or(Error::Unknown)?;
    let ticks = elapsed
        .end_sample()
        .ticks
        .checked_sub(expected_start_sample.ticks)
        .ok_or(Error::Unknown)?;
    let nanos =
        (u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(elapsed.frequency_hz().get()));
    let cpu_ns = u64::try_from(nanos).map_err(|_| Error::Exhausted)?;
    let start_ns = read_time(cadence, interval.start)?;
    let end_ns = read_time(cadence, interval.end)?;
    if end_ns < start_ns || cpu_ns > end_ns - start_ns {
        return Err(Error::Unknown);
    }
    Ok((
        MeasuredSegment {
            start_ns,
            end_ns,
            cpu_ns,
        },
        elapsed,
    ))
}

fn measured_parts(
    cadence: Cadence,
    boundary: u64,
    dispatch: Dispatch,
    before: Interval,
    after: Option<Interval>,
) -> Result<(MeasuredSegment, Option<MeasuredSegment>), Error> {
    let (before, execution) = measured_segment(cadence, before, dispatch.counter)?;
    if before.start_ns != dispatch.start_ns || before.end_ns > boundary {
        return Err(Error::Unknown);
    }
    let after = if let Some(after) = after {
        let (later, tail) = measured_segment(cadence, after, execution.end_sample())?;
        let next_boundary = boundary.saturating_add(cadence.period_ns.get());
        if before.end_ns != boundary
            || execution.frequency_hz() != tail.frequency_hz()
            || later.start_ns != boundary
            || later.end_ns > next_boundary
        {
            return Err(Error::Unknown);
        }
        Some(later)
    } else {
        None
    };
    Ok((before, after))
}
