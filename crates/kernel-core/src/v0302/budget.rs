//! F12 §7.6 CPU-time and dispatch-permit custody for one logical grant.
//!
//! The privileged scheduler registers one pair per grant and serializes access
//! to each ledger. The recovery ledger has disjoint time and permit allocations
//! and can be owned separately from the ordinary admission path. All caps in
//! this ledger share one period and phase. Supply and deadline feasibility, the
//! unique physical executor, and observations of actual CPU time are scheduler
//! adapter requirements.
use super::{
    time::{ExecutionSample, ExecutionTime, Instant},
    topology::CpuRef,
};
use crate::control_plane::{Identity, role_budget_v0199::MeasuredSegment};
use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Stale,
    Conflict,
    Capacity,
    Busy,
    Expired,
    Unknown,
    Clock,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantKey {
    pub boot_epoch: NonZeroU64,
    pub grant: Identity,
    pub config_epoch: NonZeroU64,
    pub authority_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limit {
    pub cpu_ns: u64,
    pub parallel: usize,
}

impl Limit {
    fn fits_period(self, period_ns: u64) -> bool {
        (self.parallel == 0) == (self.cpu_ns == 0)
            && self.cpu_ns <= period_ns.saturating_mul(self.parallel as u64)
    }

    fn deduct(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            cpu_ns: self
                .cpu_ns
                .checked_sub(other.cpu_ns)
                .ok_or(Error::Capacity)?,
            parallel: self
                .parallel
                .checked_sub(other.parallel)
                .ok_or(Error::Capacity)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cadence {
    pub timebase: NonZeroU64,
    pub anchor_ns: u64,
    pub period_ns: NonZeroU64,
}

impl Cadence {
    fn read(self, now: Instant) -> Result<u64, Error> {
        if now.timebase == self.timebase {
            Ok(now.time.0)
        } else {
            Err(Error::Clock)
        }
    }

    fn bounds(self, now: Instant) -> Result<core::ops::Range<u64>, Error> {
        let now_ns = self.read(now)?;
        let elapsed = now_ns.checked_sub(self.anchor_ns).ok_or(Error::Stale)?;
        let start = now_ns - elapsed % self.period_ns.get();
        let end = start
            .checked_add(self.period_ns.get())
            .ok_or(Error::Exhausted)?;
        Ok(start..end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shard {
    pub id: Identity,
    pub owner_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pool {
    Ordinary,
    Recovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Turn {
    key: GrantKey,
    pool: Pool,
    timebase: NonZeroU64,
    slot: usize,
    sequence: u64,
    window: u64,
    shard: Option<Shard>,
    cpu: CpuRef,
    reserved_at_ns: u64,
    reserved_ns: u64,
}

impl Turn {
    pub const fn reserved_ns(self) -> u64 {
        self.reserved_ns
    }

    pub const fn deadline(self) -> Instant {
        Instant {
            timebase: self.timebase,
            time: TimeNs(self.reserved_at_ns + self.reserved_ns),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reserved,
    Running(Dispatch),
    Unknown(Dispatch),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch {
    start_ns: u64,
    counter: ExecutionSample,
}

struct InFlight {
    turn: Turn,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Account {
    pub limit: Limit,
    pub consumed_ns: u64,
    pub held_ns: u64,
    pub permits_in_use: usize,
}

impl Account {
    const fn new(limit: Limit) -> Self {
        Self {
            limit,
            consumed_ns: 0,
            held_ns: 0,
            permits_in_use: 0,
        }
    }

    pub fn available_ns(self) -> u64 {
        self.limit.cpu_ns - self.consumed_ns - self.held_ns
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settlement {
    /// Measured CPU time rounded up to the ledger's nanosecond unit.
    pub actual_ns: u128,
    /// CPU time outside the reservation, retained in lifetime totals as debt.
    pub debt_ns: u128,
    pub late: bool,
}

/// The native scheduler samples a verified execution counter at the two
/// deadline-clock instants. Missing execution evidence leaves custody pending.
#[derive(Clone, Copy, Debug)]
pub struct Interval {
    pub start: Instant,
    pub end: Instant,
    pub execution: Option<ExecutionTime>,
}

impl Interval {
    fn segment(
        self,
        cadence: Cadence,
        start: ExecutionSample,
    ) -> Result<(MeasuredSegment, ExecutionTime), Error> {
        let elapsed = self
            .execution
            .filter(|elapsed| elapsed.start_sample() == start)
            .ok_or(Error::Unknown)?;
        // A sub-nanosecond remainder still consumes credit. Discarding it on
        // every dispatch could make repeated short admissions free.
        let ticks = elapsed.end_sample().ticks - start.ticks;
        let nanos =
            (u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(elapsed.frequency_hz().get()));
        Ok((
            MeasuredSegment {
                start_ns: cadence.read(self.start)?,
                end_ns: cadence.read(self.end)?,
                cpu_ns: u64::try_from(nanos).map_err(|_| Error::Exhausted)?,
            },
            elapsed,
        ))
    }
}

/// Sizes are implementation bounds. A delegate is a logical shard and one
/// level of quota delegation with the root cadence. Per-CPU turns carry the
/// shard binding and can move between CPUs after their source has settled.
pub struct BudgetLedger<const SHARDS: usize, const TURNS: usize> {
    key: GrantKey,
    cadence: Cadence,
    pool: Pool,
    window: core::ops::Range<u64>,
    direct: Account,
    shards: [Option<(Shard, Account)>; SHARDS],
    turns: [Option<InFlight>; TURNS],
    sequence: u64,
    lifetime_ns: u128,
    debt_ns: u128,
    late: bool,
}

impl<const SHARDS: usize, const TURNS: usize> BudgetLedger<SHARDS, TURNS> {
    /// Split the grant once at registration. Recovery does not call through
    /// the ordinary ledger to reserve or settle its work.
    pub fn split<const RECOVERY_TURNS: usize>(
        key: GrantKey,
        cadence: Cadence,
        total: Limit,
        recovery: Limit,
        now: Instant,
    ) -> Result<(Self, BudgetLedger<0, RECOVERY_TURNS>), Error> {
        let ordinary = total.deduct(recovery)?;
        if !key.grant.valid()
            || !ordinary.fits_period(cadence.period_ns.get())
            || !recovery.fits_period(cadence.period_ns.get())
        {
            return Err(Error::Invalid);
        }
        let window = cadence.bounds(now)?;
        Ok((
            Self::new(key, cadence, Pool::Ordinary, window.clone(), ordinary)?,
            BudgetLedger::new(key, cadence, Pool::Recovery, window, recovery)?,
        ))
    }

    fn new(
        key: GrantKey,
        cadence: Cadence,
        pool: Pool,
        window: core::ops::Range<u64>,
        limit: Limit,
    ) -> Result<Self, Error> {
        if limit.parallel > TURNS {
            return Err(Error::Capacity);
        }
        Ok(Self {
            key,
            cadence,
            pool,
            window,
            direct: Account::new(limit),
            shards: [None; SHARDS],
            turns: [const { None }; TURNS],
            sequence: 0,
            lifetime_ns: 0,
            debt_ns: 0,
            late: false,
        })
    }

    pub fn delegate(&mut self, shard: Shard, limit: Limit) -> Result<(), Error> {
        if !shard.id.valid()
            || limit.parallel == 0
            || !limit.fits_period(self.cadence.period_ns.get())
        {
            return Err(Error::Invalid);
        }
        if self
            .shards
            .iter()
            .flatten()
            .any(|(current, _)| current.id.id == shard.id.id)
        {
            return Err(Error::Conflict);
        }
        let slot = self
            .shards
            .iter_mut()
            .find(|row| row.is_none())
            .ok_or(Error::Capacity)?;
        let remaining = self.direct.limit.deduct(limit)?;
        if limit.cpu_ns > self.direct.available_ns()
            || self.direct.permits_in_use > remaining.parallel
        {
            return Err(Error::Busy);
        }
        self.direct.limit = remaining;
        *slot = Some((shard, Account::new(limit)));
        Ok(())
    }

    pub fn account(&self, shard: Option<Shard>) -> Result<Account, Error> {
        Ok(match self.shard_slot(shard)? {
            None => self.direct,
            Some(index) => self.shards[index].expect("registered shard").1,
        })
    }

    pub const fn lifetime_ns(&self) -> u128 {
        self.lifetime_ns
    }

    pub const fn debt_ns(&self) -> u128 {
        self.debt_ns
    }

    fn shard_slot(&self, shard: Option<Shard>) -> Result<Option<usize>, Error> {
        shard
            .map(|expected| {
                self.shards
                    .iter()
                    .position(|row| row.is_some_and(|(current, _)| current == expected))
                    .ok_or(Error::Stale)
            })
            .transpose()
    }

    fn account_mut(&mut self, index: Option<usize>) -> &mut Account {
        match index {
            None => &mut self.direct,
            Some(index) => &mut self.shards[index].as_mut().expect("registered shard").1,
        }
    }

    /// Rebind a quiescent shard after its previous owner has been fenced. The
    /// caller must obtain that proof independently. Accounting stays in place.
    pub fn rebind_stopped_shard(
        &mut self,
        previous: Shard,
        next_owner_epoch: NonZeroU64,
    ) -> Result<Shard, Error> {
        if next_owner_epoch <= previous.owner_epoch {
            return Err(Error::Stale);
        }
        let (binding, account) = self
            .shards
            .iter_mut()
            .flatten()
            .find(|(binding, _)| *binding == previous)
            .ok_or(Error::Stale)?;
        if account.permits_in_use != 0 {
            return Err(Error::Busy);
        }
        binding.owner_epoch = next_owner_epoch;
        Ok(*binding)
    }

    /// Backpressure while any interval in this grant lacks trustworthy time
    /// evidence. A late/over-budget turn latches closure for this grant so a
    /// fresh window cannot erase the resulting debt.
    pub fn admissions_closed(&self) -> bool {
        self.late
            || self
                .turns
                .iter()
                .flatten()
                .any(|entry| matches!(entry.phase, Phase::Unknown(_)))
    }

    pub fn reserve(
        &mut self,
        shard: Option<Shard>,
        cpu: CpuRef,
        now: Instant,
        requested_ns: u64,
    ) -> Result<Turn, Error> {
        let now_ns = self.cadence.read(now)?;
        if !self.window.contains(&now_ns) {
            return Err(if now_ns < self.window.start {
                Error::Stale
            } else {
                Error::Expired
            });
        }
        if self.admissions_closed()
            || self
                .turns
                .iter()
                .flatten()
                .any(|row| row.turn.cpu.id() == cpu.id())
        {
            return Err(Error::Busy);
        }
        let index = self.shard_slot(shard)?;
        let account = *self.account_mut(index);
        let reserved_ns = requested_ns
            .min(account.available_ns())
            .min(self.window.end - now_ns);
        if reserved_ns == 0 || account.permits_in_use == account.limit.parallel {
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
            pool: self.pool,
            timebase: self.cadence.timebase,
            slot,
            sequence,
            window: self.window.start,
            shard,
            cpu,
            reserved_at_ns: now_ns,
            reserved_ns,
        };
        let account = self.account_mut(index);
        account.held_ns += reserved_ns;
        account.permits_in_use += 1;
        self.turns[slot] = Some(InFlight {
            turn,
            phase: Phase::Reserved,
        });
        self.sequence = sequence;
        Ok(turn)
    }

    fn entry(&mut self, turn: Turn, cpu: CpuRef) -> Result<&mut InFlight, Error> {
        if turn.cpu != cpu {
            return Err(Error::Unauthorized);
        }
        self.turns
            .get_mut(turn.slot)
            .and_then(Option::as_mut)
            .filter(|entry| entry.turn == turn)
            .ok_or(Error::Stale)
    }

    /// Called before running the actual work, under the scheduler's owner gate.
    /// Programming the stop deadline must precede the actual dispatch.
    pub fn dispatch(
        &mut self,
        turn: Turn,
        now: Instant,
        counter: ExecutionSample,
    ) -> Result<(), Error> {
        let now_ns = self.cadence.read(now)?;
        if self.admissions_closed() {
            return Err(Error::Busy);
        }
        let entry = self.entry(turn, counter.cpu)?;
        if entry.phase != Phase::Reserved {
            return Err(Error::Conflict);
        }
        if now_ns < turn.reserved_at_ns {
            return Err(Error::Stale);
        }
        if now_ns >= turn.deadline().time.0 {
            return Err(Error::Expired);
        }
        entry.phase = Phase::Running(Dispatch {
            start_ns: now_ns,
            counter,
        });
        Ok(())
    }

    /// Return a reservation which never started.
    pub fn cancel(&mut self, turn: Turn, cpu: CpuRef) -> Result<(), Error> {
        if self.entry(turn, cpu)?.phase != Phase::Reserved {
            return Err(Error::Busy);
        }
        self.return_turn(turn, 0)
    }

    pub fn mark_unknown(&mut self, turn: Turn, cpu: CpuRef) -> Result<(), Error> {
        let entry = self.entry(turn, cpu)?;
        let (Phase::Running(dispatch) | Phase::Unknown(dispatch)) = entry.phase else {
            return Err(Error::Conflict);
        };
        entry.phase = Phase::Unknown(dispatch);
        Ok(())
    }

    /// Settle a stopped turn using actual CPU time from the scheduler. A late
    /// turn crossing the window needs a separate observation at the boundary.
    /// Each elapsed interval is charged once, including unreserved overrun.
    pub fn settle(
        &mut self,
        turn: Turn,
        cpu: CpuRef,
        before: Interval,
        after: Option<Interval>,
    ) -> Result<Settlement, Error> {
        let boundary = self.window.end;
        let cadence = self.cadence;
        let entry = self.entry(turn, cpu)?;
        let (Phase::Running(dispatch) | Phase::Unknown(dispatch)) = entry.phase else {
            return Err(Error::Conflict);
        };
        let Ok((before, after)) = measured_parts(cadence, boundary, dispatch, before, after) else {
            entry.phase = Phase::Unknown(dispatch);
            return Err(Error::Unknown);
        };
        let charge = turn.reserved_ns.min(before.cpu_ns);
        let settlement = Settlement {
            actual_ns: u128::from(before.cpu_ns)
                + after.map_or(0, |later| u128::from(later.cpu_ns)),
            debt_ns: u128::from(before.cpu_ns - charge)
                + after.map_or(0, |later| u128::from(later.cpu_ns)),
            late: after.is_some() || before.end_ns > turn.deadline().time.0,
        };
        let lifetime = self
            .lifetime_ns
            .checked_add(settlement.actual_ns)
            .ok_or(Error::Exhausted)?;
        let debt = self
            .debt_ns
            .checked_add(settlement.debt_ns)
            .ok_or(Error::Exhausted)?;
        self.return_turn(turn, charge)?;
        self.lifetime_ns = lifetime;
        self.debt_ns = debt;
        self.late |= settlement.late;
        Ok(settlement)
    }

    fn return_turn(&mut self, turn: Turn, charged_ns: u64) -> Result<(), Error> {
        let index = self.shard_slot(turn.shard)?;
        let account = self.account_mut(index);
        account.held_ns -= turn.reserved_ns;
        account.consumed_ns += charged_ns;
        account.permits_in_use -= 1;
        self.turns[turn.slot] = None;
        Ok(())
    }

    pub fn roll_window(&mut self, now: Instant) -> Result<(), Error> {
        let next = self.cadence.bounds(now)?;
        if next.start < self.window.start {
            return Err(Error::Stale);
        }
        if next == self.window {
            return Ok(());
        }
        if self.admissions_closed() || self.turns.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        self.window = next;
        self.direct.consumed_ns = 0;
        for (_, account) in self.shards.iter_mut().flatten() {
            account.consumed_ns = 0;
        }
        Ok(())
    }
}

fn valid_interval(interval: MeasuredSegment, expected_start: u64, bound: u64) -> bool {
    interval.measured_from(expected_start) && interval.end_ns <= bound
}

fn measured_parts(
    cadence: Cadence,
    boundary: u64,
    dispatch: Dispatch,
    before: Interval,
    after: Option<Interval>,
) -> Result<(MeasuredSegment, Option<MeasuredSegment>), Error> {
    let (before, execution) = before.segment(cadence, dispatch.counter)?;
    if !valid_interval(before, dispatch.start_ns, boundary) {
        return Err(Error::Unknown);
    }
    let after = if let Some(after) = after {
        let (later, tail) = after.segment(cadence, execution.end_sample())?;
        let next_boundary = boundary.saturating_add(cadence.period_ns.get());
        if before.end_ns != boundary
            || execution.frequency_hz() != tail.frequency_hz()
            || !valid_interval(later, boundary, next_boundary)
        {
            return Err(Error::Unknown);
        }
        Some(later)
    } else {
        None
    };
    Ok((before, after))
}
