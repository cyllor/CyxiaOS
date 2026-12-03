//! Task dispatch ownership and migration under the protected scheduler gate.

use super::topology::{CpuRef, CpuTopology, Requirements};
use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TaskId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub task: TaskId,
    pub task_generation: Generation,
    pub cpu: CpuRef,
    pub owner_epoch: NonZeroU64,
}

/// A reservation already acquired from the target's protected execution
/// resources. This is handoff custody, never a CPU time grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetReservation {
    pub cpu: CpuRef,
    pub receipt: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    pub source: Owner,
    pub target: TargetReservation,
    attempt: NonZeroU64,
}

/// Issued by the adapter after authenticating the source return and proving
/// its context is saved and all source execution accesses are retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceStopped {
    pub migration: Migration,
    pub context_saved: bool,
    pub execution_retired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Ineligible,
    Busy,
    Stale,
    Unproven,
    Exhausted,
}

/// Neither migrations nor task dispatch rewrite deadlines, accounting
/// windows or obligations. Those remain indexed by the stable task identity.
pub struct TaskPlacement {
    owner: Owner,
    migration: Option<Migration>,
    previous_attempt: u64,
}

impl TaskPlacement {
    pub fn new<const N: usize>(
        owner: Owner,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Self, Error> {
        if !topology.permits(owner.cpu, requirements) {
            return Err(Error::Ineligible);
        }
        Ok(Self {
            owner,
            migration: None,
            previous_attempt: 0,
        })
    }

    pub const fn owner(&self) -> Owner {
        self.owner
    }

    pub fn permits_dispatch<const N: usize>(
        &self,
        owner: Owner,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> bool {
        self.migration.is_none() && self.owner == owner && topology.permits(owner.cpu, requirements)
    }

    /// Record the target reservation before fencing new source dispatch.
    /// Already running source work remains owned there until its real stop.
    pub fn begin_migration<const N: usize>(
        &mut self,
        target: TargetReservation,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Migration, Error> {
        if self.migration.is_some() {
            return Err(Error::Busy);
        }
        if target.cpu == self.owner.cpu || !topology.permits(target.cpu, requirements) {
            return Err(Error::Ineligible);
        }
        self.owner
            .owner_epoch
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let attempt = self
            .previous_attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let migration = Migration {
            source: self.owner,
            target,
            attempt,
        };
        self.migration = Some(migration);
        self.previous_attempt = attempt.get();
        Ok(migration)
    }

    fn validate_stop(&self, stop: SourceStopped) -> Result<(), Error> {
        if self.migration != Some(stop.migration) {
            return Err(Error::Stale);
        }
        if !stop.context_saved || !stop.execution_retired {
            return Err(Error::Unproven);
        }
        Ok(())
    }

    pub fn commit_migration<const N: usize>(
        &mut self,
        stop: SourceStopped,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Owner, Error> {
        self.validate_stop(stop)?;
        let target = stop.migration.target.cpu;
        if !topology.permits(target, requirements) {
            return Err(Error::Ineligible);
        }
        self.owner.owner_epoch = self
            .owner
            .owner_epoch
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.owner.cpu = target;
        self.migration = None;
        Ok(self.owner)
    }

    /// Return an unused reservation after real source stop. The source's old
    /// execution token stays fenced even when the old placement is retained.
    pub fn cancel_migration(&mut self, stop: SourceStopped) -> Result<TargetReservation, Error> {
        self.validate_stop(stop)?;
        self.owner.owner_epoch = self
            .owner
            .owner_epoch
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.migration = None;
        Ok(stop.migration.target)
    }
}
