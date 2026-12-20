//! R1.2 strict serial task set. One instance owns an entire cold-start CPU
//! supply domain. F02 retains the only executable contexts, F12 the grants.
//! The platform serializes calls with generation changes and programs the
//! earliest returned alarm before switching roots. No syscall or wire input.
//! `Mode::Production` is reachable only through the separate production
//! evidence gate; the Trial and legacy Strict paths never imply production
//! qualification.
mod analysis;
mod certificate;
pub mod production;
use super::{Exit, JobKey, Run, State, Task, Verdict, verdict};
use crate::v0302::{
    budget::{Account, GrantRegistry, Interval},
    scheduling::{Error as OwnerError, Execution},
    time::Instant,
    topology::CpuTopology,
};
pub use analysis::{Demand, Periodic, Profile, Supply};
pub use certificate::{Certificate, Target};
use core::num::NonZeroU64 as Nz;
use cyxia_contracts::TimeNs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Contract,
    Unsupported,
    Overflow,
    Capacity,
    Unschedulable,
    NoConvergence,
    Occupied,
    Unauthorized,
    Unqualified,
    Changed,
    Clock,
    Jitter,
    Deadline,
    Uncertain,
    Counter,
    Stop,
    Budget,
    Wcet,
    Response,
    Execution,
    Stale,
    Busy,
}

/// Supplied by the protected owner, including the immutable mapping, shared
/// domain reservation, platform/clock configuration and permission versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epochs {
    pub mapping: Nz,
    pub supply: Nz,
    pub authority: Nz,
    pub configuration: Nz,
    pub platform: Nz,
    pub counter: Nz,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Trial,
    /// Legacy hardware/trial admission path; not the production gate.
    Strict,
    /// Production admission. Only `Approval::Production`, produced by
    /// `production::verify` from a complete production evidence bundle, can
    /// enter this mode.
    Production,
}

/// Produced by the protected owner under the same gate. `Trial` and the
/// legacy `Hardware` certificate path remain trial/selftest approvals;
/// `Production` can only be built by `production::verify` from a complete
/// production evidence bundle and is accepted only with `Mode::Production`.
pub enum Approval<'a, const N: usize> {
    Trial(Epochs),
    Hardware {
        live: Epochs,
        target: Target,
        certificate: &'a Certificate,
    },
    Production(production::Approval<'a, N>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dispatch {
    index: usize,
    run: Run,
    alarm: Instant,
    budget_alarm: bool,
}
impl Dispatch {
    pub fn index(self) -> usize {
        self.index
    }
    pub fn run(self) -> Run {
        self.run
    }
    pub fn alarm(self) -> Instant {
        self.alarm
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    IdleUntil(Instant),
    Enter(Dispatch),
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub job: JobKey,
    pub output: u64,
    pub nominal: Instant,
    pub ready: Instant,
    pub sealed: Instant,
    pub consumed_ns: u64,
}

struct Slot {
    task: Task<1>,
    wcet_ns: Nz,
    stop_lead_ns: u64,
    remaining: u16,
    next: Option<u64>,
    ready: u64,
}

pub struct Schedule<const N: usize, const S: usize> {
    slots: [Slot; N],
    bounds: [u64; N],
    records: [Option<Receipt>; S],
    count: usize,
    ready: u64,
    flight: Option<Dispatch>,
    last: Instant,
    last_ticks: Option<u64>,
    topology_epoch: Nz,
    epochs: Epochs,
    stop_latency_ns: Nz,
    mode: Mode,
    fault: Option<Fault>,
}

impl<const N: usize, const S: usize> Schedule<N, S> {
    /// The trusted admission callback runs under the same protected gate as
    /// supply reservation. It verifies the complete workload, executable,
    /// pre-touched mappings and current authority. There is no online replace.
    pub fn admit<'a, const C: usize>(
        profile: Profile<N>,
        topology: &CpuTopology<C>,
        registry: &mut GrantRegistry<N>,
        now: Instant,
        mode: Mode,
        authorize: impl FnOnce(&Profile<N>, &[u64; N]) -> Option<Approval<'a, N>>,
    ) -> Result<Self, Fault> {
        let bounds = profile.analyze()?;
        if profile
            .tasks
            .iter()
            .map(|p| usize::from(p.releases.get()))
            .sum::<usize>()
            > S
        {
            return Err(Fault::Capacity);
        }
        let mut staged = registry.stage_initial_set().map_err(|_| Fault::Occupied)?;
        let mut prepared = [const { None }; N];
        for (entry, spec) in prepared.iter_mut().zip(&profile.tasks) {
            let c = &spec.contract;
            if now.timebase != c.cadence.timebase || now.time.0 > c.cadence.anchor_ns {
                return Err(Fault::Clock);
            }
            // Staging is private. Only the whole-set gate below publishes it.
            let task = Task::admit(c.clone(), topology, &mut staged, |_| true)
                .map_err(|_| Fault::Contract)?;
            *entry = Some(Slot {
                task,
                wcet_ns: spec.wcet_ns.ok_or(Fault::Contract)?,
                stop_lead_ns: spec.stop_lead_ns,
                remaining: spec.releases.get(),
                next: Some(c.cadence.anchor_ns),
                ready: 0,
            });
        }
        let live = match (
            mode,
            authorize(&profile, &bounds).ok_or(Fault::Unauthorized)?,
        ) {
            (Mode::Trial, Approval::Trial(live)) => live,
            (
                Mode::Strict,
                Approval::Hardware {
                    live,
                    target,
                    certificate,
                },
            ) => {
                certificate.verify(&target, topology.epoch(), &profile, &bounds)?;
                live
            }
            (Mode::Production, Approval::Production(approval)) => {
                approval.verify(topology, &profile, &bounds, now)?
            }
            _ => return Err(Fault::Unqualified),
        };
        if live != profile.epochs {
            return Err(Fault::Changed);
        }
        *registry = staged;
        Ok(Self {
            slots: prepared.map(|slot| slot.expect("all tasks staged")),
            bounds,
            records: [None; S],
            count: 0,
            ready: 0,
            flight: None,
            last: now,
            last_ticks: None,
            topology_epoch: topology.epoch(),
            epochs: live,
            stop_latency_ns: profile.stop_latency_ns,
            mode,
            fault: None,
        })
    }

    pub fn response_ns(&self) -> &[u64; N] {
        &self.bounds
    }
    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }
    pub fn mode(&self) -> Option<Mode> {
        self.fault.is_none().then_some(self.mode)
    }
    pub fn pending(&self) -> Option<Dispatch> {
        self.flight
    }
    pub fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.records[..self.count].iter().flatten()
    }
    pub fn budget(&self, i: usize) -> Option<Account> {
        self.slots.get(i).map(|s| s.task.budget())
    }
    pub fn actual_ns(&self, i: usize) -> Option<u128> {
        self.slots.get(i).map(|s| s.task.actual_ns())
    }

    /// Stop new work for the whole affected set. In-flight identity and full
    /// credit remain available for a later exact stop/measurement, never TTL.
    pub fn revoke(&mut self) -> Option<Dispatch> {
        self.fence(Fault::Changed);
        self.flight
    }

    /// Ownership was handed to the native executor, but it cannot return a
    /// stop record. Refuse further work and retain the exact F12 obligation.
    /// A late measured stop can still pay it through settle_checked.
    pub fn missing_stop(&mut self, dispatch: Dispatch) -> Fault {
        if self.flight != Some(dispatch) {
            return Fault::Stale;
        }
        self.fence(Fault::Stop)
    }

    fn fence(&mut self, cause: Fault) -> Fault {
        if let Some(first) = self.fault {
            return first;
        }
        self.fault = Some(cause);
        for slot in &mut self.slots {
            slot.task.close();
        }
        self.ready = 0;
        cause
    }

    fn guard<const C: usize>(
        &mut self,
        top: &CpuTopology<C>,
        epochs: Epochs,
        now: Instant,
    ) -> Result<(), Fault> {
        if let Some(f) = self.fault {
            return Err(f);
        }
        if top.epoch() != self.topology_epoch || epochs != self.epochs {
            return Err(self.fence(Fault::Changed));
        }
        if now.timebase != self.last.timebase || now.time < self.last.time {
            return Err(self.fence(Fault::Clock));
        }
        self.last = now;
        Ok(())
    }

    /// All releases keep their original phase. Missing a slot is a violation,
    /// never a request for another grant or a loop over elapsed periods.
    pub fn dispatch<const C: usize>(
        &mut self,
        top: &CpuTopology<C>,
        epochs: Epochs,
        now: Instant,
    ) -> Result<Action, Fault> {
        self.guard(top, epochs, now)?;
        if self.flight.is_some() {
            return Err(Fault::Busy);
        }
        match self.select(top, now) {
            Err(f) => Err(self.fence(f)),
            ok => ok,
        }
    }

    fn select<const C: usize>(
        &mut self,
        top: &CpuTopology<C>,
        now: Instant,
    ) -> Result<Action, Fault> {
        let t = now.time.0;
        let mut alarm = u64::MAX;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.task.state() == State::Active && t >= slot.task.deadline().unwrap().time.0 {
                return Err(Fault::Deadline);
            }
            if let Some(a) = slot.next
                && a <= t
            {
                if t - a > slot.task.contract.jitter_ns {
                    return Err(Fault::Jitter);
                }
                let period = slot.task.contract.cadence.period_ns.get();
                slot.task.release(now).map_err(|_| Fault::Clock)?;
                slot.ready = t;
                slot.remaining -= 1;
                // End of the complete finite horizon checked at admission.
                slot.next = (slot.remaining != 0).then(|| a + period);
                self.ready |= 1 << i;
            }
            if let Some(a) = slot.next {
                alarm = alarm.min(a);
            }
            if slot.task.state() == State::Active {
                alarm = alarm.min(slot.task.deadline().unwrap().time.0);
            }
        }
        let instant = |v| Instant {
            time: TimeNs(v),
            ..now
        };
        if self.ready == 0 {
            return Ok(if alarm == u64::MAX {
                Action::Finished
            } else {
                Action::IdleUntil(instant(alarm))
            });
        }
        let index = self.ready.trailing_zeros() as usize;
        let slot = &mut self.slots[index];
        let task = &mut slot.task;
        // The lead is part of the single Q. Never mint a second reserve,
        // deduct from settled CPU, or lend it to a resumed job.
        let remaining = task
            .budget()
            .available_ns()
            .checked_sub(slot.stop_lead_ns)
            .filter(|v| *v > 0)
            .ok_or(Fault::Budget)?;
        let cpu = task.contract.nodes[0].owner.cpu;
        let ticket = task.issue(cpu, now, u64::MAX).map_err(|_| Fault::Budget)?;
        let run = match task.enter(ticket, cpu, now, top) {
            Ok(run) => run,
            Err(_) => {
                // This function still owns the unpublished ticket.
                task.cancel(ticket, |t| t == ticket)
                    .map_err(|_| Fault::Stop)?;
                return Err(Fault::Execution);
            }
        };
        // Compare differences first. Only add when the result fits the window.
        let budget_alarm = remaining <= alarm - t;
        if budget_alarm {
            alarm = t + remaining;
        }
        let dispatch = Dispatch {
            index,
            run,
            alarm: instant(alarm),
            budget_alarm,
        };
        self.flight = Some(dispatch);
        self.ready &= !(1 << index);
        Ok(Action::Enter(dispatch))
    }

    /// A stop acknowledgment and CPU measurement are required even when the
    /// set has been revoked. Only after both succeed can the final seal sample
    /// (wall clock and live owner generations) authorize a retained result.
    pub fn settle<const C: usize>(
        &mut self,
        top: &CpuTopology<C>,
        dispatch: Dispatch,
        interval: Interval,
        exit: Exit,
        stopped: impl FnOnce(Execution) -> Result<(), OwnerError>,
        seal: impl FnOnce() -> (Instant, Epochs),
    ) -> Result<(), Fault> {
        self.settle_checked(top, dispatch, interval, exit, stopped, || Ok(seal()))
    }

    /// The native owner can lose a mapping, CPU reservation or qualification
    /// while an execution is stopping. Discharge the actual execution first,
    /// then allow the owner to veto publication without fabricating an epoch.
    pub fn settle_checked<const C: usize>(
        &mut self,
        top: &CpuTopology<C>,
        dispatch: Dispatch,
        interval: Interval,
        exit: Exit,
        stopped: impl FnOnce(Execution) -> Result<(), OwnerError>,
        seal: impl FnOnce() -> Result<(Instant, Epochs), Fault>,
    ) -> Result<(), Fault> {
        if self.flight != Some(dispatch) {
            return Err(Fault::Stale);
        }
        let Some(cpu) = interval.execution else {
            return Err(self.fence(Fault::Counter));
        };
        // F12 protects each grant. This is also the watermark across distinct
        // grants sharing the same counter.
        if self
            .last_ticks
            .is_some_and(|last| cpu.start_sample().ticks < last)
        {
            return Err(self.fence(Fault::Counter));
        }
        let i = dispatch.index;
        if self.slots[i]
            .task
            .settle(dispatch.run, interval, exit, stopped)
            .is_err()
        {
            return Err(self.fence(Fault::Stop));
        }
        self.flight = None;
        self.last_ticks = Some(cpu.end_sample().ticks);
        let (high, live) = seal().map_err(|cause| self.fence(cause))?;
        self.guard(top, live, high)?;
        if high.time < interval.end.time {
            return Err(self.fence(Fault::Clock));
        }
        let alarm = dispatch.alarm.time.0;
        if interval.end.time.0.saturating_sub(alarm) > self.stop_latency_ns.get() {
            return Err(self.fence(Fault::Stop));
        }
        // This profile only returns a preempted context for the armed
        // event. Unmodelled returns would invalidate the lease-count bound.
        if interval.start.time.0 >= alarm
            || (exit == Exit::Preempted && interval.end.time.0 < alarm)
        {
            return Err(self.fence(Fault::Execution));
        }
        // Recheck other promises before making this result visible. Do not
        // wait for a later dispatch to discover a lost release or deadline.
        for (j, other) in self.slots.iter().enumerate() {
            if other.next.is_some_and(|next| {
                high.time.0.saturating_sub(next) > other.task.contract.jitter_ns
            }) {
                return Err(self.fence(Fault::Jitter));
            }
            if j != i && other.task.state() == State::Active {
                if high.time >= other.task.deadline().expect("active job").time {
                    return Err(self.fence(Fault::Deadline));
                }
                if high.time.0 - other.task.nominal_ns > self.bounds[j] {
                    return Err(self.fence(Fault::Response));
                }
            }
        }
        let slot = &self.slots[i];
        let task = &slot.task;
        let deadline = task.deadline().expect("entered job");
        let nominal = Instant {
            time: TimeNs(task.nominal_ns),
            ..deadline
        };
        // The true CPU result endpoint is bracketed by exit and the protected
        // post-settlement read. Never infer an on-time seal from an early exit.
        match verdict(deadline, interval.end, high) {
            Verdict::Miss => return Err(self.fence(Fault::Deadline)),
            Verdict::Unknown => return Err(self.fence(Fault::Uncertain)),
            Verdict::OnTime => {}
        }
        if exit == Exit::Failed {
            return Err(self.fence(Fault::Execution));
        }
        if task.actual_ns() > u128::from(task.contract.budget_ns)
            || (dispatch.budget_alarm && (interval.end.time.0 > alarm || exit == Exit::Preempted))
            || (exit == Exit::Preempted && task.budget().available_ns() == 0)
        {
            return Err(self.fence(Fault::Budget));
        }
        if task.actual_ns() > u128::from(slot.wcet_ns.get()) {
            return Err(self.fence(Fault::Wcet));
        }
        if high.time.0 - nominal.time.0 > self.bounds[i] {
            return Err(self.fence(Fault::Response));
        }
        match exit {
            Exit::Preempted if task.state() == State::Active && high.time < deadline.time => {
                self.ready |= 1 << i;
            }
            Exit::Published(value)
                if task.output(dispatch.run.ticket().job(), 0) == Some(value) =>
            {
                self.records[self.count] = Some(Receipt {
                    job: dispatch.run.ticket().job(),
                    output: value,
                    nominal,
                    ready: Instant {
                        time: TimeNs(slot.ready),
                        ..nominal
                    },
                    sealed: high,
                    consumed_ns: task.budget().consumed_ns,
                });
                self.count += 1;
            }
            _ => return Err(self.fence(Fault::Execution)),
        }
        Ok(())
    }
}
