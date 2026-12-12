//! Task dispatch ownership and migration under the protected scheduler gate.

use super::topology::{CpuRef, CpuTopology, Requirements};
use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TaskId};

#[cfg(feature = "v0303-realtime-trial")]
pub mod realtime;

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

/// A unique execution interval granted under the scheduler's owner gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Execution {
    owner: Owner,
    sequence: NonZeroU64,
}

impl Execution {
    pub const fn owner(self) -> Owner {
        self.owner
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionState {
    Stopped,
    InFlight(Execution),
    Unknown(Execution),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    pub source: Owner,
    pub source_execution: Option<Execution>,
    pub target: TargetReservation,
    attempt: NonZeroU64,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    Committed,
    Withdrawn,
}

struct MigrationResult {
    migration: Migration,
    owner: Owner,
    disposition: Disposition,
}

/// The protected scheduler holds one placement for each task generation and
/// owns the initially stopped context. Accounting stays with the task identity.
pub struct TaskPlacement {
    owner: Owner,
    execution: ExecutionState,
    previous_execution: u64,
    migration: Option<PendingMigration>,
    previous_attempt: u64,
    terminal: Option<MigrationResult>,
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
            execution: ExecutionState::Stopped,
            previous_execution: 0,
            migration: None,
            previous_attempt: 0,
            terminal: None,
        })
    }

    pub const fn owner(&self) -> Owner {
        self.owner
    }

    pub const fn execution_state(&self) -> ExecutionState {
        self.execution
    }

    pub fn permits_dispatch<const N: usize>(
        &self,
        owner: Owner,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> bool {
        self.migration.is_none()
            && self.execution == ExecutionState::Stopped
            && self.owner == owner
            && topology.permits(owner.cpu, requirements)
    }

    fn next_owner(&self, cpu: CpuRef) -> Result<Owner, Error> {
        Ok(Owner {
            cpu,
            owner_epoch: self
                .owner
                .owner_epoch
                .checked_add(1)
                .ok_or(Error::Exhausted)?,
            ..self.owner
        })
    }

    /// Claim a stopped context for a single execution. The scheduler holds
    /// the context and the target execution slot through hardware publication.
    /// A different eligible CPU can take over an already quiesced context.
    pub fn start_execution<const N: usize>(
        &mut self,
        cpu: CpuRef,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Execution, Error> {
        if self.execution != ExecutionState::Stopped || self.migration.is_some() {
            return Err(Error::Busy);
        }
        if !topology.permits(cpu, requirements) {
            return Err(Error::Ineligible);
        }
        let sequence = self
            .previous_execution
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let owner = if cpu == self.owner.cpu {
            self.owner
        } else {
            self.next_owner(cpu)?
        };
        let execution = Execution { owner, sequence };
        self.owner = owner;
        self.previous_execution = sequence.get();
        self.execution = ExecutionState::InFlight(execution);
        Ok(execution)
    }

    pub fn mark_execution_unknown(&mut self, execution: Execution) -> Result<(), Error> {
        if !matches!(self.execution, ExecutionState::InFlight(current) | ExecutionState::Unknown(current)
            if current == execution)
        {
            return Err(Error::Stale);
        }
        self.execution = ExecutionState::Unknown(execution);
        Ok(())
    }

    /// The adapter verifies the exact execution's saved context and departure
    /// from the source root, or establishes that entry never happened.
    /// A timeout or stop request alone leaves the execution in custody.
    pub fn stop_execution(
        &mut self,
        execution: Execution,
        verify_stop: impl FnOnce(Execution) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match self.execution {
            ExecutionState::Stopped
                if self.owner == execution.owner
                    && self.previous_execution == execution.sequence.get() =>
            {
                return Ok(());
            }
            ExecutionState::InFlight(current) | ExecutionState::Unknown(current)
                if current == execution => {}
            _ => return Err(Error::Stale),
        }
        verify_stop(execution)?;
        self.execution = ExecutionState::Stopped;
        Ok(())
    }

    /// Record the target reservation before fencing new source dispatch.
    /// Keep the exact in-flight or unknown source execution in the attempt.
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
        self.next_owner(target.cpu)?;
        let attempt = self
            .previous_attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let source_execution = match self.execution {
            ExecutionState::InFlight(execution) | ExecutionState::Unknown(execution) => {
                Some(execution)
            }
            ExecutionState::Stopped => None,
        };
        let migration = Migration {
            source: self.owner,
            source_execution,
            target,
            attempt,
        };
        self.migration = Some(PendingMigration::Held(migration));
        self.previous_attempt = attempt.get();
        Ok(migration)
    }

    fn replay_result(&self, migration: Migration, disposition: Disposition) -> Option<Owner> {
        self.terminal
            .as_ref()
            .filter(|terminal| {
                terminal.migration == migration && terminal.disposition == disposition
            })
            .map(|terminal| terminal.owner)
    }

    /// Return the exact unused target reservation in the target owner's local
    /// transaction. Callback errors retain the reservation for an exact retry.
    pub fn withdraw_target(
        &mut self,
        migration: Migration,
        return_unused: impl FnOnce(Migration) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self
            .replay_result(migration, Disposition::Withdrawn)
            .is_some()
            || self.migration == Some(PendingMigration::TargetWithdrawn(migration))
        {
            return Ok(());
        }
        if self.migration != Some(PendingMigration::Held(migration)) {
            return Err(Error::Stale);
        }
        return_unused(migration)?;
        self.migration = Some(PendingMigration::TargetWithdrawn(migration));
        Ok(())
    }

    fn require_stopped(&self) -> Result<(), Error> {
        if self.execution == ExecutionState::Stopped {
            Ok(())
        } else {
            Err(Error::Unproven)
        }
    }

    fn finish_migration(
        &mut self,
        migration: Migration,
        disposition: Disposition,
        cpu: CpuRef,
    ) -> Result<Owner, Error> {
        let owner = self.next_owner(cpu)?;
        self.owner = owner;
        self.migration = None;
        self.terminal = Some(MigrationResult {
            migration,
            owner,
            disposition,
        });
        Ok(owner)
    }

    pub fn commit_migration<const N: usize>(
        &mut self,
        migration: Migration,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Owner, Error> {
        if let Some(owner) = self.replay_result(migration, Disposition::Committed) {
            return Ok(owner);
        }
        if self.migration != Some(PendingMigration::Held(migration)) {
            return Err(Error::Stale);
        }
        self.require_stopped()?;
        let target = migration.target.cpu;
        if !topology.permits(target, requirements) {
            return Err(Error::Ineligible);
        }
        self.finish_migration(migration, Disposition::Committed, target)
    }

    /// Cancel a migration with the source already stopped. The same target
    /// owner transaction handles both cancellation and independent withdrawal.
    pub fn cancel_migration(
        &mut self,
        migration: Migration,
        return_unused: impl FnOnce(Migration) -> Result<(), Error>,
    ) -> Result<Owner, Error> {
        if let Some(owner) = self.replay_result(migration, Disposition::Withdrawn) {
            return Ok(owner);
        }
        if !matches!(self.migration, Some(PendingMigration::Held(current) | PendingMigration::TargetWithdrawn(current))
            if current == migration)
        {
            return Err(Error::Stale);
        }
        self.require_stopped()?;
        self.withdraw_target(migration, return_unused)?;
        self.finish_target_withdrawal(migration)
    }

    /// Resolve the retained source obligation after its own stop is proven.
    pub fn finish_target_withdrawal(&mut self, migration: Migration) -> Result<Owner, Error> {
        if let Some(owner) = self.replay_result(migration, Disposition::Withdrawn) {
            return Ok(owner);
        }
        if self.migration != Some(PendingMigration::TargetWithdrawn(migration)) {
            return Err(Error::Stale);
        }
        self.require_stopped()?;
        self.finish_migration(migration, Disposition::Withdrawn, self.owner.cpu)
    }
}
