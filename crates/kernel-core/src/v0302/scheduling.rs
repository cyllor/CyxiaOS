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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingMigration {
    Held(Migration),
    TargetWithdrawn(Migration),
}

/// Neither migrations nor task dispatch rewrite deadlines, accounting
/// windows or obligations. Those remain indexed by the stable task identity.
pub struct TaskPlacement {
    owner: Owner,
    migration: Option<PendingMigration>,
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
        self.migration = Some(PendingMigration::Held(migration));
        self.previous_attempt = attempt.get();
        Ok(migration)
    }

    /// Return the exact target reservation independently of source stop.
    /// Under the protected target owner gate, the callback verifies that the
    /// receipt was never used and has no in-flight references, then returns it
    /// in the same local transaction. On error it must retain the reservation.
    /// A repeated acknowledgment of the pending withdrawal is idempotent.
    pub fn withdraw_target(
        &mut self,
        migration: Migration,
        return_unused: impl FnOnce(Migration) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match self.migration {
            Some(PendingMigration::TargetWithdrawn(withdrawn)) if withdrawn == migration => {
                return Ok(());
            }
            Some(PendingMigration::Held(held)) if held == migration => {}
            _ => return Err(Error::Stale),
        }
        return_unused(migration)?;
        self.migration = Some(PendingMigration::TargetWithdrawn(migration));
        Ok(())
    }

    fn validate_stop(&self, stop: SourceStopped, pending: PendingMigration) -> Result<(), Error> {
        if self.migration != Some(pending) {
            return Err(Error::Stale);
        }
        if !stop.context_saved || !stop.execution_retired {
            return Err(Error::Unproven);
        }
        Ok(())
    }

    fn finish_migration(&mut self, cpu: CpuRef) -> Result<Owner, Error> {
        self.owner.owner_epoch = self
            .owner
            .owner_epoch
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.owner.cpu = cpu;
        self.migration = None;
        Ok(self.owner)
    }

    pub fn commit_migration<const N: usize>(
        &mut self,
        stop: SourceStopped,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Owner, Error> {
        self.validate_stop(stop, PendingMigration::Held(stop.migration))?;
        let target = stop.migration.target.cpu;
        if !topology.permits(target, requirements) {
            return Err(Error::Ineligible);
        }
        self.finish_migration(target)
    }

    /// Return an unused reservation after real source stop. The source's old
    /// execution token stays fenced even when the old placement is retained.
    pub fn cancel_migration(&mut self, stop: SourceStopped) -> Result<TargetReservation, Error> {
        self.validate_stop(stop, PendingMigration::Held(stop.migration))?;
        self.finish_migration(self.owner.cpu)?;
        Ok(stop.migration.target)
    }

    /// Resolve the retained source obligation once its own stop is proven.
    /// A new source epoch fences the old token. The target receipt was already
    /// returned by withdraw_target.
    pub fn finish_target_withdrawal(&mut self, stop: SourceStopped) -> Result<Owner, Error> {
        self.validate_stop(stop, PendingMigration::TargetWithdrawn(stop.migration))?;
        self.finish_migration(self.owner.cpu)
    }
}
