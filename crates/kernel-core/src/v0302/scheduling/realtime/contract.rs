//! Immutable CPU-only profile. Indices name nodes, each with one private u64
//! output. A predecessor bit is also the only permission to read that output.
//! No mutable shared buffers, dynamic edges, self-suspension or device work.
use super::{Error, Owner};
use crate::v0302::{
    budget::{Cadence, GrantKey},
    topology::CpuRef,
};
use core::{num::NonZeroU64, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    Serial,
    Parallel { width: usize },
}

/// One prepared CPU worker in the protected soft deployment. Eligibility
/// in wall time does not imply a full window of usable execution time.
#[derive(Clone, Debug)]
pub struct WorkerWindow {
    pub cpu: CpuRef,
    pub supply: Range<u64>,
    /// Per-period allowance for normal work, excluding any stop reserve.
    pub normal_ns: u64,
}

/// The boot owner binds a frozen profile (grant/config epoch) to its actual
/// clock and worker inventory. This is a soft admission limit only. It is
/// neither an F12 credit nor a certificate of strict service.
pub struct SoftDeployment<'a> {
    pub grant: GrantKey,
    pub model: Model,
    pub cadence: Cadence,
    pub topology_epoch: NonZeroU64,
    pub code_generation: NonZeroU64,
    pub counter_generation: NonZeroU64,
    pub frequency_hz: NonZeroU64,
    pub workers: &'a [WorkerWindow],
}

#[derive(Clone, Debug)]
pub struct Node {
    pub owner: Owner,
    pub predecessors: u64,
    /// Higher wins. Stable index order breaks ties.
    pub priority: u8,
    pub budget_ns: u64,
    /// Single eligible wall interval relative to the nominal release.
    pub supply: Range<u64>,
}

#[derive(Clone, Debug)]
pub struct Contract<const N: usize> {
    /// The protected grant principal identifies the parent task. config_epoch
    /// binds the immutable graph, endpoint, mapping and profile revision.
    pub grant: GrantKey,
    pub cadence: Cadence,
    pub deadline_ns: u64,
    pub jitter_ns: u64,
    pub budget_ns: u64,
    pub max_leases: u16,
    pub tail_per_lease_ns: u64,
    pub stop_reserve_ns: u64,
    pub code_generation: NonZeroU64,
    pub counter_generation: NonZeroU64,
    pub frequency_hz: NonZeroU64,
    pub model: Model,
    pub nodes: [Node; N],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Screen {
    pub work_ns: u64,
    pub critical_path_ns: u64,
}

impl<const N: usize> Contract<N> {
    /// Called after analyze and topology validation, before grant registration.
    pub(super) fn fits(&self, deployment: &SoftDeployment<'_>, epoch: NonZeroU64) -> bool {
        let workers = deployment.workers;
        if self.grant != deployment.grant
            || self.model != deployment.model
            || self.cadence != deployment.cadence
            || self.code_generation != deployment.code_generation
            || self.counter_generation != deployment.counter_generation
            || self.frequency_hz != deployment.frequency_hz
            || epoch != deployment.topology_epoch
            || !(self.width()..=N).contains(&workers.len())
        {
            return false;
        }
        let mut mapped = 0;
        for (i, worker) in workers.iter().enumerate() {
            if worker.supply.is_empty()
                || worker.supply.end > self.cadence.period_ns.get()
                || worker.normal_ns > worker.supply.end - worker.supply.start
                || workers[..i].iter().any(|w| w.cpu.id() == worker.cpu.id())
            {
                return false;
            }
            let mut remaining = worker.normal_ns;
            for node in self.nodes.iter().filter(|n| n.owner.cpu == worker.cpu) {
                if node.supply.start < worker.supply.start
                    || node.supply.end > worker.supply.end
                    || node.budget_ns > remaining
                {
                    return false;
                }
                remaining -= node.budget_ns;
                mapped += 1;
            }
            if remaining == worker.normal_ns {
                return false;
            }
        }
        mapped == N
    }

    pub(super) fn width(&self) -> usize {
        match self.model {
            Model::Serial => 1,
            Model::Parallel { width } => width,
        }
    }

    /// Necessary rejection tests for a bounded soft trial. In particular
    /// this never grants strict service or assumes an ideal global scheduler.
    pub fn analyze(&self) -> Result<Screen, Error> {
        let width = self.width();
        let d = self.deadline_ns;
        let period = self.cadence.period_ns.get();
        if !(1..=64).contains(&N)
            || !self.grant.grant.valid()
            || !matches!(
                (self.model, N),
                (Model::Serial, 1) | (Model::Parallel { width: 2.. }, _)
            )
            || width > N
            || self.jitter_ns >= d
            || d > period
            || self.cadence.anchor_ns.checked_add(d).is_none()
            || usize::from(self.max_leases) < N
            || self.stop_reserve_ns == 0
            || self.tail_per_lease_ns == 0
            || self
                .tail_per_lease_ns
                .checked_mul(u64::from(self.max_leases))
                .is_none_or(|t| t > self.stop_reserve_ns)
        {
            return Err(Error::Invalid);
        }
        let window = d - self.jitter_ns;
        let total = self
            .budget_ns
            .checked_add(self.stop_reserve_ns)
            .ok_or(Error::Invalid)?;
        if u128::from(total) > u128::from(period) * width as u128
            || u128::from(self.budget_ns) > u128::from(window) * width as u128
        {
            return Err(Error::Supply);
        }
        let mut work = 0u64;
        for (i, node) in self.nodes.iter().enumerate() {
            if node.budget_ns == 0
                || node.supply.is_empty()
                || node.supply.end > d
                || self.nodes[..i]
                    .iter()
                    .any(|n| n.owner.task == node.owner.task)
            {
                return Err(Error::Invalid);
            }
            work = work.checked_add(node.budget_ns).ok_or(Error::Invalid)?;
        }
        if work > self.budget_ns {
            return Err(Error::Supply);
        }

        // Remove one ready vertex per step. Cycles, self edges and references
        // beyond N all leave at least one vertex that cannot be removed.
        let mut done = 0u64;
        let mut path = [0u64; N];
        let mut finish = [0u64; N];
        let mut order = [0u8; N];
        for index in &mut order {
            let (i, node) = self
                .nodes
                .iter()
                .enumerate()
                .find(|(i, n)| done & (1 << i) == 0 && n.predecessors & !done == 0)
                .ok_or(Error::Invalid)?;
            let mut ready = self.jitter_ns.max(node.supply.start);
            let mut longest = 0;
            let mut deps = node.predecessors;
            while deps != 0 {
                let p = deps.trailing_zeros() as usize;
                ready = ready.max(finish[p]);
                longest = longest.max(path[p]);
                deps &= deps - 1;
            }
            path[i] = longest + node.budget_ns; // each vertex occurs at most once
            finish[i] = ready.checked_add(node.budget_ns).ok_or(Error::Supply)?;
            if finish[i] > node.supply.end {
                return Err(Error::Supply);
            }
            *index = i as u8; // N <= 64
            done |= 1 << i;
        }
        if self.model != Model::Serial {
            self.check_interval_demand(finish, order)?;
        }
        Ok(Screen {
            work_ns: work,
            critical_path_ns: *path.iter().max().unwrap(),
        })
    }

    /// Necessary interval test at admission only. For the allowed full-cost
    /// realization, a node cannot start before all predecessors finish, or
    /// finish after the latest start of any successor. Nodes confined to a
    /// common interval cannot each consume the same CPU time in that interval.
    /// These optimistic bounds do not establish strict service or account for
    /// other contracts, priority interference, or dispatch costs.
    fn check_interval_demand(&self, mut earliest: [u64; N], order: [u8; N]) -> Result<(), Error> {
        let mut latest = self.nodes.each_ref().map(|node| node.supply.end);
        for &index in order.iter().rev() {
            let i = usize::from(index);
            let node = &self.nodes[i];
            if earliest[i] > latest[i] {
                return Err(Error::Supply);
            }
            // Convert the forward pass's earliest finishes to release times.
            earliest[i] -= node.budget_ns;
            let start = latest[i] - node.budget_ns;
            let mut deps = node.predecessors;
            while deps != 0 {
                let p = deps.trailing_zeros() as usize;
                latest[p] = latest[p].min(start);
                deps &= deps - 1;
            }
        }

        // Test release/deadline pairs, including contributions from nodes
        // whose windows extend past either endpoint. This boot-only screen
        // uses at most 64³ contributions, O(N) scratch and no heap allocation.
        for (left, first) in self.nodes.iter().enumerate() {
            let start = earliest[left];
            for (right, &end) in latest.iter().enumerate() {
                if end <= start || end - start >= self.budget_ns || latest[..right].contains(&end) {
                    continue;
                }
                let mut mapped = 0u64;
                let mut total = 0u64;
                for (i, node) in self.nodes.iter().enumerate() {
                    // One node can consume at most one CPU before and after
                    // this interval. All remaining work must fit within it.
                    let forced = node
                        .budget_ns
                        .saturating_sub(start.saturating_sub(earliest[i]))
                        .saturating_sub(latest[i].saturating_sub(end));
                    // Both sums are bounded by the checked total work.
                    total += forced;
                    if node.owner.cpu.id() == first.owner.cpu.id() {
                        mapped += forced;
                    }
                }
                let span = end - start;
                if mapped > span || u128::from(total) > u128::from(span) * self.width() as u128 {
                    return Err(Error::Supply);
                }
            }
        }
        Ok(())
    }
}
