//! Immutable CPU-only profile. Indices name nodes, each with one private u64
//! output. A predecessor bit is also the only permission to read that output.
//! No mutable shared buffers, dynamic edges, self-suspension or device work.
use super::{Error, Owner};
use crate::v0302::budget::{Cadence, GrantKey};
use core::{num::NonZeroU64, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    Serial,
    Parallel { width: usize },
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
            let mut mapped = 0u64;
            for n in &self.nodes[..=i] {
                if n.owner.cpu.id() == node.owner.cpu.id() {
                    mapped += n.budget_ns; // bounded by the checked work prefix
                }
            }
            if mapped > window {
                return Err(Error::Supply);
            }
        }
        if work > self.budget_ns {
            return Err(Error::Supply);
        }

        // Remove one ready vertex per step. Cycles, self edges and references
        // beyond N all leave at least one vertex that cannot be removed.
        let mut done = 0u64;
        let mut path = [0u64; N];
        let mut finish = [0u64; N];
        for _ in 0..N {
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
            done |= 1 << i;
        }
        Ok(Screen {
            work_ns: work,
            critical_path_ns: *path.iter().max().unwrap(),
        })
    }
}
