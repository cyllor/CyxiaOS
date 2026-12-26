//! F02 eligibility for a trusted owner holding the wait and scheduler gates.
//! The caller supplies a protected wait/terminal identity. This adapter owns
//! no deadline, IPC payload, queue, credit or second terminal decision.
use super::*;
use crate::domains::{Error, ObjectKey, tasks::Scheduler};

pub struct SchedulerWaits {
    group: ObjectKey,
    park: ParkModel,
}

fn error(e: ParkError) -> Error {
    match e {
        ParkError::Invalid => Error::Format,
        ParkError::Denied => Error::Auth,
        ParkError::NotFound | ParkError::Stale | ParkError::Quiescing => Error::Stale,
        ParkError::Capacity => Error::Capacity,
        ParkError::InvalidState => Error::Busy,
        ParkError::TerminalConflict => Error::Conflict,
        ParkError::GenerationExhausted => Error::Overflow,
    }
}

fn worker(task: TaskRef) -> ObjectKey {
    ObjectKey {
        id: task.id,
        generation: task.generation,
    }
}

fn task(key: ObjectKey) -> TaskRef {
    TaskRef {
        id: key.id,
        generation: key.generation,
    }
}

impl SchedulerWaits {
    /// One scheduler group and one monotonic wait-generation space.
    pub const fn new(group: ObjectKey) -> Self {
        Self {
            group,
            park: ParkModel::new(),
        }
    }

    /// Enroll the wait owner's generation without manufacturing another one.
    /// An active dispatch may enroll an intent, but cannot yet commit a park.
    pub fn enroll(
        &mut self,
        scheduler: &Scheduler,
        actor: Caller,
        key: ObjectKey,
        wait: WaitRef,
    ) -> Result<ParkToken, Error> {
        if wait.wait_ref == 0 || wait.wait_generation == 0 {
            return Err(Error::Format);
        }
        scheduler.general_worker(self.group, key)?;
        let task = task(key);
        self.park.register_task(actor, task).map_err(error)?;
        let index = self.park.task_index(actor, task).map_err(error)?;
        let record = self.park.tasks[index].ok_or(Error::Stale)?;
        if record.current_wait == Some(wait)
            && matches!(record.state, ParkState::ParkIntent | ParkState::Parked)
        {
            return Ok(ParkToken {
                task,
                wait,
                park_epoch: record.current_park_epoch,
            });
        }
        self.park
            .begin_wait(actor, task, wait.wait_ref, Some(wait.wait_generation))
            .map_err(error)
    }

    /// Publish the eligibility transition only after both original CPU
    /// intervals have settled. A latched terminal wins over parking.
    pub fn commit(
        &mut self,
        scheduler: &mut Scheduler,
        actor: Caller,
        token: ParkToken,
        now: u64,
    ) -> Result<ParkCommitResult, Error> {
        let index = self.park.task_index(actor, token.task).map_err(error)?;
        let before = self.park.tasks[index];
        let key = worker(token.task);
        scheduler.settled_general_worker(self.group, key)?;
        let result = self
            .park
            .park_commit(actor, token, token.task.generation)
            .map_err(error)?;
        if result.first_commit
            && let Err(e) =
                scheduler.set_runnable(key, result.eligibility == Eligibility::Runnable, now)
        {
            self.park.tasks[index] = before;
            return Err(e);
        }
        Ok(result)
    }

    /// Return an ACK only after a real transition or its duplicate. Before
    /// park, keep the wake with its sender and consume it at the commit gate.
    pub fn notify(
        &mut self,
        scheduler: &mut Scheduler,
        actor: Caller,
        token: ParkToken,
        terminal: TerminalRef,
        now: u64,
    ) -> Result<MakeRunnableResult, Error> {
        let index = self.park.task_index(actor, token.task).map_err(error)?;
        let before = self.park.tasks[index].ok_or(Error::Stale)?;
        let key = worker(token.task);
        scheduler.general_worker(self.group, key)?;
        let mut result = self
            .park
            .make_runnable(actor, token, terminal)
            .map_err(error)?;
        if before.state == ParkState::ParkIntent {
            result.notification_ack = None;
        }
        if result.enqueued
            && let Err(e) = scheduler.set_runnable(key, true, now)
        {
            self.park.tasks[index] = Some(before);
            return Err(e);
        }
        Ok(result)
    }

    /// Close intake first. A Busy return retains quiescence while the owner
    /// waits for the original dispatch and its paired service to stop.
    pub fn quiesce(
        &mut self,
        scheduler: &mut Scheduler,
        actor: Caller,
        key: ObjectKey,
        now: u64,
    ) -> Result<(), Error> {
        scheduler.general_worker(self.group, key)?;
        self.park.begin_quiesce(actor, task(key)).map_err(error)?;
        scheduler.set_runnable(key, false, now)
    }
}
