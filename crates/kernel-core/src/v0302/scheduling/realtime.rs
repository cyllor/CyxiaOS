//! R1.2 fixed-placement RT_SOFT policy inside the F02 owner gate.
//!
//! The protected caller serializes issue, entry, stop and publication with
//! topology changes. No job, execution right or grant can be cloned. Handles
//! may be copied for replies, but only the current exact handle can commit.
//! This trial admits a static task at boot, not online replacements or ABI input.
mod contract;
pub mod strict;
pub use contract::{Contract, Model, Node, Screen, SoftDeployment, WorkerWindow};

use super::{Execution, Owner, TaskPlacement};
pub use crate::v0302::budget::realtime::{JobKey, Ticket};
use crate::v0302::{
    budget::{Account, GrantRegistry, Interval, Limit, realtime::JobGrant},
    time::Instant,
    topology::{CpuRef, CpuTopology, Requirements},
};
use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Supply,
    Authority,
    Ineligible,
    Registration,
    Clock,
    NotDue,
    Busy,
    Stale,
    Closed,
    NoCredit,
    Unproven,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    OnTime,
    Miss,
    Unknown,
}

/// Occurrence bounds, never notification time. The deadline is inclusive.
pub fn verdict(deadline: Instant, low: Instant, high: Instant) -> Verdict {
    if low.timebase != deadline.timebase
        || high.timebase != deadline.timebase
        || low.time > high.time
    {
        Verdict::Unknown
    } else if high.time <= deadline.time {
        Verdict::OnTime
    } else if low.time > deadline.time {
        Verdict::Miss
    } else {
        Verdict::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Waiting,
    Active,
    Stopping,
    Failed,
    Complete(Verdict),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Preempted,
    /// The adapter has sealed this node's result at the trusted interval end.
    Published(u64),
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    ticket: Ticket,
    execution: Execution,
    entered_ns: u64,
    stop_at: Instant,
}

impl Run {
    pub fn ticket(self) -> Ticket {
        self.ticket
    }
    pub fn execution(self) -> Execution {
        self.execution
    }
    /// The native timer must respect the supply end even before the job deadline.
    pub fn stop_at(self) -> Instant {
        self.stop_at
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Branch {
    Waiting,
    Issued(Ticket),
    Running(Run),
    Published(u64),
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pending {
    /// Bit i names node i, not a CPU id. Running includes uncertain executions.
    pub tickets: u64,
    pub running: u64,
}

pub struct Task<const N: usize> {
    contract: Contract<N>,
    topology_epoch: NonZeroU64,
    grant: JobGrant<N>,
    placements: [TaskPlacement; N],
    branches: [Branch; N],
    published: u64,
    state: State,
    revoked: bool,
    deadline_only: bool,
    nominal_ns: u64,
    last_ns: u64,
    latest_publish_ns: u64,
    missed: u64,
}

fn requirements(code_generation: NonZeroU64) -> Requirements<'static> {
    Requirements {
        code_generation,
        features: 0,
        affinity: None,
        partition: None,
    }
}

impl<const N: usize> Task<N> {
    /// For boot-owned fixed profiles only. The grant's configuration epoch
    /// identifies the protected graph. Recheck its independently prepared
    /// workers and clock before reaching the single F12 registration point.
    pub fn admit_soft<const C: usize, const R: usize>(
        contract: Contract<N>,
        topology: &CpuTopology<C>,
        registry: &mut GrantRegistry<R>,
        deployment: &SoftDeployment<'_>,
    ) -> Result<Self, Error> {
        Self::admit(contract, topology, registry, |c| {
            c.fits(deployment, topology.epoch())
        })
    }

    /// The trusted local owner checks the exact graph, scope, mapping, CPU
    /// placement, supply and current authority under the same admission gate.
    /// Registration is last, so no failed preparation consumes a grant.
    pub fn admit<const C: usize, const R: usize>(
        contract: Contract<N>,
        topology: &CpuTopology<C>,
        registry: &mut GrantRegistry<R>,
        verify: impl FnOnce(&Contract<N>) -> bool,
    ) -> Result<Self, Error> {
        contract.analyze()?;
        let req = requirements(contract.code_generation);
        if contract.width() > topology.eligible(req).count()
            || contract
                .nodes
                .iter()
                .any(|n| !topology.permits(n.owner.cpu, req))
        {
            return Err(Error::Ineligible);
        }
        if !verify(&contract) {
            return Err(Error::Authority);
        }
        let placements = core::array::from_fn(|i| {
            TaskPlacement::new(contract.nodes[i].owner, topology, req)
                .expect("same qualified topology")
        });
        let limit = Limit {
            cpu_ns: contract.budget_ns,
            parallel: contract.width(),
        };
        let grant = JobGrant::register(registry, contract.grant, limit, contract.max_leases)
            .map_err(|_| Error::Registration)?;
        Ok(Self {
            contract,
            topology_epoch: topology.epoch(),
            grant,
            placements,
            branches: [Branch::Waiting; N],
            published: 0,
            state: State::Waiting,
            revoked: false,
            deadline_only: false,
            nominal_ns: 0,
            last_ns: 0,
            latest_publish_ns: 0,
            missed: 0,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn budget(&self) -> Account {
        self.grant.balance()
    }
    pub fn actual_ns(&self) -> u128 {
        u128::from(self.budget().consumed_ns) + self.grant.tail_ns()
    }
    pub fn missed_releases(&self) -> u64 {
        self.missed
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.grant.job().map(|_| Instant {
            timebase: self.contract.cadence.timebase,
            time: TimeNs(self.nominal_ns + self.contract.deadline_ns),
        })
    }

    /// Every fixed node is mandatory. A waiting or unentered branch has no
    /// sealed result in transit and cannot run after its only window. Use
    /// the owner's watermark even when older stops arrive out of order.
    fn lost_node_window(&self) -> bool {
        self.state == State::Active
            && self.contract.model != Model::Serial
            && self
                .branches
                .iter()
                .zip(&self.contract.nodes)
                .any(|(branch, node)| {
                    matches!(branch, Branch::Waiting | Branch::Issued(_))
                        && self.last_ns - self.nominal_ns >= node.supply.end
                })
    }

    fn observe(&mut self, now: Instant) -> Result<u64, Error> {
        if now.timebase != self.contract.cadence.timebase || now.time.0 < self.last_ns {
            self.close();
            return Err(Error::Clock);
        }
        self.last_ns = now.time.0;
        if self.state == State::Active
            && self.last_ns >= self.nominal_ns + self.contract.deadline_ns
        {
            self.fence(true);
        } else if self.lost_node_window() {
            self.close();
            return Err(Error::Supply);
        }
        Ok(self.last_ns)
    }

    /// Periodic only. Jump directly to the current slot and never catch up.
    pub fn release(&mut self, now: Instant) -> Result<JobKey, Error> {
        let t = self.observe(now)?;
        if self.revoked
            || !matches!(
                self.state,
                State::Waiting | State::Complete(Verdict::OnTime)
            )
        {
            return Err(Error::Busy);
        }
        let cadence = self.contract.cadence;
        let release = cyxia_contracts::realtime::nominal_release(
            cadence.anchor_ns,
            cadence.period_ns.get(),
            t,
        )
        .map_err(|_| Error::NotDue)?;
        let nominal = release.nominal_ns;
        let age = t - nominal;
        let index = release.index;
        let previous = self.grant.job().map_or(0, |k| k.sequence.get());
        if age > self.contract.jitter_ns || index < previous {
            return Err(Error::NotDue);
        }
        let sequence = index
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Clock)?;
        nominal
            .checked_add(self.contract.deadline_ns)
            .ok_or(Error::Clock)?;
        let job = self.grant.begin(sequence).map_err(|_| Error::Busy)?;
        self.missed += index - previous;
        self.nominal_ns = nominal;
        self.latest_publish_ns = nominal;
        self.published = 0;
        self.branches.fill(Branch::Waiting);
        self.state = State::Active;
        Ok(job)
    }

    /// Timer and dispatch paths share the same guard. Fencing does not prove
    /// a miss: an already sealed completion may still be in transit.
    pub fn check_deadline(&mut self, now: Instant) -> Result<(), Error> {
        let t = self.observe(now)?;
        if self.state != State::Active {
            return Err(Error::Closed);
        }
        // An expired running branch may already have sealed its result.
        // Pause new issues and entries pending its exact stop and debit.
        if self.contract.model != Model::Serial
            && self
                .branches
                .iter()
                .any(|branch| matches!(branch, Branch::Running(run) if t >= run.stop_at.time.0))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub fn issue(&mut self, cpu: CpuRef, now: Instant, maximum_ns: u64) -> Result<Ticket, Error> {
        self.check_deadline(now)?;
        let offset = now.time.0 - self.nominal_ns;
        let (i, n) = self
            .contract
            .nodes
            .iter()
            .enumerate()
            .filter(|(i, n)| {
                n.owner.cpu == cpu
                    && n.supply.contains(&offset)
                    && self.branches[*i] == Branch::Waiting
                    && n.predecessors & !self.published == 0
            })
            .max_by_key(|(i, n)| (n.priority, core::cmp::Reverse(*i)))
            .ok_or(Error::NotDue)?;
        let ticket = self
            .grant
            .reserve(i, cpu, n.budget_ns, maximum_ns)
            .map_err(|_| Error::NoCredit)?;
        self.branches[i] = Branch::Issued(ticket);
        Ok(ticket)
    }

    fn issued(&self, ticket: Ticket) -> bool {
        self.branches.get(ticket.node()) == Some(&Branch::Issued(ticket))
            && self.grant.holds(ticket)
    }

    /// Every waiting node, including a join with outstanding predecessors,
    /// needs at least one more lease. Running or issued nodes still own
    /// theirs. Recheck only when a retirement can add a waiting node.
    fn insufficient_leases(&self) -> bool {
        let remaining = self.grant.remaining_leases();
        if remaining >= N {
            return false;
        }
        self.branches
            .iter()
            .filter(|b| matches!(b, Branch::Waiting))
            .count()
            > remaining
    }

    pub fn input(&self, ticket: Ticket, predecessor: usize) -> Result<u64, Error> {
        if self.state != State::Active
            || !self.issued(ticket)
            || predecessor >= N
            || self.contract.nodes[ticket.node()].predecessors & (1 << predecessor) == 0
        {
            return Err(Error::Stale);
        }
        match self.branches[predecessor] {
            Branch::Published(value) => Ok(value),
            _ => Err(Error::Unproven),
        }
    }

    /// Commit entry before transferring the context. From here on even an
    /// interrupted handoff is part of the stop set, never a cancellable ticket.
    pub fn enter<const C: usize>(
        &mut self,
        ticket: Ticket,
        cpu: CpuRef,
        now: Instant,
        topology: &CpuTopology<C>,
    ) -> Result<Run, Error> {
        if !self.issued(ticket) || ticket.cpu() != cpu {
            return Err(Error::Stale);
        }
        // A local CPU can remain eligible while another worker loses supply.
        // A pending stop must not mask this revocation. Fence the whole job
        // and retain every lease until its individual stop.
        if self.contract.model != Model::Serial && topology.epoch() != self.topology_epoch {
            self.close();
            return Err(Error::Ineligible);
        }
        self.check_deadline(now)?;
        let i = ticket.node();
        if !self.contract.nodes[i]
            .supply
            .contains(&(now.time.0 - self.nominal_ns))
        {
            self.close();
            return Err(Error::Supply);
        }
        let Ok(execution) = self.placements[i].start_execution(
            cpu,
            topology,
            requirements(self.contract.code_generation),
        ) else {
            self.close();
            return Err(Error::Ineligible);
        };
        let run = Run {
            ticket,
            execution,
            entered_ns: now.time.0,
            stop_at: Instant {
                timebase: now.timebase,
                time: TimeNs(self.nominal_ns + self.contract.nodes[i].supply.end),
            },
        };
        self.branches[i] = Branch::Running(run);
        Ok(run)
    }

    /// An unused ticket requires positive proof of non-entry. Never infer
    /// this from the absence of a running bit on another CPU.
    pub fn cancel(
        &mut self,
        ticket: Ticket,
        unused: impl FnOnce(Ticket) -> bool,
    ) -> Result<(), Error> {
        if !self.issued(ticket) {
            return Err(Error::Stale);
        }
        if !unused(ticket) {
            self.close();
            return Err(Error::Unproven);
        }
        self.grant.retire(ticket, None);
        self.branches[ticket.node()] = Branch::Waiting;
        if self.insufficient_leases() {
            self.close();
        }
        self.finish_stop();
        Ok(())
    }

    pub fn pending(&self) -> Pending {
        let mut pending = Pending::default();
        for (i, branch) in self.branches.iter().enumerate() {
            match branch {
                Branch::Issued(_) => pending.tickets |= 1 << i,
                Branch::Running(_) => pending.running |= 1 << i,
                _ => {}
            }
        }
        pending
    }

    fn finish_stop(&mut self) {
        if self.state == State::Stopping && self.budget().permits_in_use == 0 {
            self.state = State::Failed;
        }
    }

    fn fence(&mut self, deadline_only: bool) {
        if self.state != State::Stopping {
            self.deadline_only = deadline_only;
        } else {
            self.deadline_only &= deadline_only;
        }
        self.state = State::Stopping;
        self.finish_stop();
    }

    /// Exclusive access is the generation fence: no issue/entry/ready
    /// publication races this snapshot. All old handles remain accountable.
    pub fn close(&mut self) -> Pending {
        self.revoked = true;
        if !matches!(self.state, State::Complete(_)) {
            self.fence(false);
        }
        self.pending()
    }

    /// Only the native adapter supplies measured execution and proof that this
    /// exact owner has left its context. Late replies may arrive out of order.
    pub fn settle(
        &mut self,
        run: Run,
        interval: Interval,
        exit: Exit,
        stopped: impl FnOnce(Execution) -> Result<(), super::Error>,
    ) -> Result<(), Error> {
        let ticket = run.ticket;
        let i = ticket.node();
        if self.branches.get(i) != Some(&Branch::Running(run)) {
            return Err(Error::Stale);
        }
        let c = &self.contract;
        let proof = self.grant.measure(
            ticket,
            interval,
            c.cadence,
            c.counter_generation,
            c.frequency_hz,
            run.entered_ns,
        );
        let Ok(actual) = proof.and_then(|ns| {
            self.placements[i]
                .stop_execution(run.execution, stopped)
                .map_err(|_| crate::v0302::budget::Error::Unknown)?;
            Ok(ns)
        }) else {
            self.placements[i]
                .mark_execution_unknown(run.execution)
                .expect("current execution");
            self.close();
            return Err(Error::Unproven);
        };
        let tail = self.grant.retire(ticket, Some(actual));
        let end = interval.end.time.0;
        self.last_ns = self.last_ns.max(end);
        let d = self.deadline().expect("running job");
        let node = &c.nodes[i];
        let expired = end >= d.time.0;
        let overrun =
            tail > c.tail_per_lease_ns || self.grant.tail_ns() > u128::from(c.stop_reserve_ns);
        self.branches[i] = Branch::Failed;
        // Tail reserve covers stopping, never additional productive work.
        if overrun
            || (tail != 0 && matches!(exit, Exit::Published(_)))
            || exit == Exit::Failed
            || (self.state == State::Stopping && !self.deadline_only)
            || (node.supply.end < c.deadline_ns && end > run.stop_at.time.0)
        {
            self.close();
            return Ok(());
        }
        match exit {
            Exit::Published(value) => {
                self.branches[i] = Branch::Published(value);
                self.latest_publish_ns = self.latest_publish_ns.max(end);
                self.published |= 1 << i;
                if self.published.count_ones() as usize == N {
                    let point = Instant {
                        timebase: d.timebase,
                        time: TimeNs(self.latest_publish_ns),
                    };
                    self.state = State::Complete(verdict(d, point, point));
                    return Ok(());
                }
            }
            Exit::Preempted if self.grant.spent(i) < node.budget_ns => {
                self.branches[i] = Branch::Waiting
            }
            _ => {
                self.close();
                return Ok(());
            }
        }
        if expired {
            self.fence(true);
        }
        if self.lost_node_window()
            || (self.branches[i] == Branch::Waiting && self.insufficient_leases())
        {
            self.close();
        }
        self.finish_stop();
        Ok(())
    }

    pub fn output(&self, job: JobKey, i: usize) -> Option<u64> {
        if self.grant.job() == Some(job)
            && self.state == State::Complete(Verdict::OnTime)
            && let Some(Branch::Published(value)) = self.branches.get(i)
        {
            return Some(*value);
        }
        None
    }
}
