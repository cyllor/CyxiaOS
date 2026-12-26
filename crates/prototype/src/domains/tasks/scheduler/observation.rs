//! Bounded read-only views of the original scheduler records. The sums here
//! are observations, never spendable credit or a second accounting ledger.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupResourceObservation {
    pub group: GroupObservation,
    /// Last time accepted by the owner, not advanced by this query.
    pub owner_time_ns: u64,
    pub blocked: usize,
    pub exited_retained: usize,
    pub realtime_members: usize,
    /// Completed CPU time of currently retained members only. Removal loses
    /// this projection, never the owner's physical debit or RT identity.
    pub retained_actual_ns: Option<u64>,
    /// Outstanding grants are shown separately from measured CPU use.
    pub active_reserved_ns: u64,
    pub active_cpus: u64,
    pub queued_runnable: usize,
    /// Union of the current, continuous runnable-but-not-dispatched episodes,
    /// clipped at the sample. Not a historical PSI window or I/O pressure.
    /// None means the requested clock is behind owner/episode time or a
    /// retained RT member needs a release-aware pressure interval. An RT
    /// release delay must not be mislabeled as resource pressure.
    pub queued_wait_union_ns: Option<u64>,
    /// Sum of those per-task episodes; unlike the union it can exceed wall
    /// time. Neither field is charged as CPU execution.
    pub queued_wait_task_ns: Option<u64>,
}

impl Scheduler {
    fn general_worker_slot(&self, group: ObjectKey, key: ObjectKey) -> Result<usize, Error> {
        let slot = self.thread(key)?;
        let worker = self.threads[slot].ok_or(Error::Stale)?;
        if worker.spec.group != group || worker.realtime.is_some() {
            return Err(Error::Auth);
        }
        Ok(slot)
    }

    /// A wait intent may be latched while the exact worker holds CPU credit.
    pub(crate) fn general_worker(&self, group: ObjectKey, key: ObjectKey) -> Result<(), Error> {
        let slot = self.general_worker_slot(group, key)?;
        if self.threads[slot].ok_or(Error::Stale)?.state == RunState::Exited {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Read the existing worker under the dispatch gate. A returned context
    /// can still owe a paired service interval, even after business settlement.
    pub(crate) fn settled_general_worker(
        &self,
        group: ObjectKey,
        key: ObjectKey,
    ) -> Result<RunState, Error> {
        let slot = self.general_worker_slot(group, key)?;
        if self.completion_slots.contains(slot)
            || self.active_dispatches().any(|d| d.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        Ok(self.threads[slot].ok_or(Error::Stale)?.state)
    }

    pub fn group_resource_observation(
        &self,
        key: ObjectKey,
        now: u64,
    ) -> Result<GroupResourceObservation, Error> {
        let mut result = GroupResourceObservation {
            group: self.group_observation(key, now)?,
            owner_time_ns: self.last_now,
            blocked: 0,
            exited_retained: 0,
            realtime_members: 0,
            retained_actual_ns: Some(0),
            active_reserved_ns: 0,
            active_cpus: 0,
            queued_runnable: 0,
            queued_wait_union_ns: None,
            queued_wait_task_ns: None,
        };
        let mut active_slots = Slots::EMPTY;
        for active in self.active_dispatches().filter(|a| a.grant.group == key) {
            result.active_reserved_ns = result
                .active_reserved_ns
                .checked_add(active.grant.reserved_ns)
                .ok_or(Error::Overflow)?;
            result.active_cpus |= 1u64 << active.grant.cpu;
            active_slots.insert(usize::from(active.slot));
        }
        let mut oldest_ready = now;
        let mut task_wait = Some(0u64);
        let mut clock_valid = now >= self.last_now;
        for slot in self.occupied.indices() {
            let t = self.threads[slot].as_ref().ok_or(Error::Stale)?;
            if t.spec.group != key {
                continue;
            }
            result.blocked += usize::from(t.state == RunState::Blocked);
            result.exited_retained += usize::from(t.state == RunState::Exited);
            result.realtime_members += usize::from(t.realtime.is_some());
            result.retained_actual_ns = result
                .retained_actual_ns
                .filter(|_| t.actual != u64::MAX)
                .and_then(|total| total.checked_add(t.actual));
            if t.state == RunState::Runnable && !active_slots.contains(slot) {
                result.queued_runnable += 1;
                clock_valid &= t.ready_since <= now;
                clock_valid &= t.realtime.is_none();
                oldest_ready = oldest_ready.min(t.ready_since);
                task_wait =
                    task_wait.and_then(|total| total.checked_add(now.checked_sub(t.ready_since)?));
            }
        }
        if clock_valid {
            result.queued_wait_union_ns = now.checked_sub(oldest_ready);
            result.queued_wait_task_ns = task_wait;
        }
        Ok(result)
    }
}
