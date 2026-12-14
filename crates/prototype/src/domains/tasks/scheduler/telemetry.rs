//! D01 owner observations, independent of spendable CPU grants. Updates are
//! constant work at existing state transitions. Capture copies a finite sample
//! window under the owner gate; percentile sorting happens on that detached
//! copy, after the native adapter has released the scheduler gate.
use super::*;

pub const D01_WAIT_SAMPLE_CAPACITY: usize = 128;

/// In-memory observation schema/profile, not a revision of SnapshotReply v3.
/// The fixed rolling window contains the latest completed runnable dispatches
/// that actually entered work. Cumulative counters cover the group lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct D01ObservationProfile {
    pub schema_revision: u16,
    pub counter_bits: u16,
    pub wait_sample_capacity: u16,
    pub wait_unit_ns: u16,
    pub percentile: u16,
}

pub const D01_OBSERVATION_PROFILE: D01ObservationProfile = D01ObservationProfile {
    schema_revision: 1,
    counter_bits: 64,
    wait_sample_capacity: D01_WAIT_SAMPLE_CAPACITY as u16,
    wait_unit_ns: 1,
    percentile: 99,
};

#[derive(Clone, Copy)]
pub(super) struct GroupTelemetry {
    actual_ns: Option<u64>,
    wakeups: Option<u64>,
    wait_recorded: Option<u64>,
    wait_unavailable: Option<u64>,
    waits: [u64; D01_WAIT_SAMPLE_CAPACITY],
    invalid_waits: u128,
    next_wait: u8,
    wait_count: u8,
}

impl GroupTelemetry {
    pub(super) const EMPTY: Self = Self {
        actual_ns: Some(0),
        wakeups: Some(0),
        wait_recorded: Some(0),
        wait_unavailable: Some(0),
        waits: [0; D01_WAIT_SAMPLE_CAPACITY],
        invalid_waits: 0,
        next_wait: 0,
        wait_count: 0,
    };

    pub(super) fn record_cpu(&mut self, actual_ns: Option<u64>) {
        // Overflow or an entered interval without a measured clock is sticky
        // missing data, never wrapped, a fabricated zero, or a capped value.
        self.actual_ns = self
            .actual_ns
            .zip(actual_ns)
            .and_then(|(total, actual)| total.checked_add(actual));
    }

    pub(super) fn record_wakeup(&mut self) {
        self.wakeups = self.wakeups.and_then(|n| n.checked_add(1));
    }

    pub(super) fn record_wait(&mut self, wait_ns: Option<u64>) {
        let index = usize::from(self.next_wait);
        self.wait_recorded = self.wait_recorded.and_then(|n| n.checked_add(1));
        if let Some(wait) = wait_ns {
            self.waits[index] = wait;
            self.invalid_waits &= !(1u128 << index);
        } else {
            self.waits[index] = 0;
            self.invalid_waits |= 1u128 << index;
            self.wait_unavailable = self.wait_unavailable.and_then(|n| n.checked_add(1));
        }
        // Replacement is the declared rolling sample window, not a dropped
        // event. An unavailable event stays visible until it ages out of it.
        self.next_wait = ((index + 1) % D01_WAIT_SAMPLE_CAPACITY) as u8;
        self.wait_count = self
            .wait_count
            .saturating_add(1)
            .min(D01_WAIT_SAMPLE_CAPACITY as u8);
    }
}

/// Detached capture. Only the producing Scheduler can construct its sample
/// array. Calling summarize never reacquires or modifies the scheduler owner.
pub struct GroupSchedulingSnapshot {
    group: GroupObservation,
    queued_runnable: u16,
    active_cpus: u64,
    telemetry: GroupTelemetry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupSchedulingObservation {
    pub profile: D01ObservationProfile,
    pub group: GroupObservation,
    /// Runnable, released contexts without an outstanding dispatch. Active
    /// contexts, blocked tasks and dormant RT phases are not queued work.
    pub queued_runnable: u16,
    pub active_cpus: u64,
    /// Sum of exact accepted actual receipts, including delegated service,
    /// overhead and overruns. Not reset at a window, migration or removal.
    /// An entered zero-clock interval or overflow makes the total unavailable.
    pub cumulative_actual_ns: Option<u64>,
    /// Successful Blocked -> Runnable transitions, not requests to wake an
    /// already-runnable context and not admission of a new context.
    pub cumulative_wakeups: Option<u64>,
    /// Exact nearest-rank percentile over the declared rolling sample window.
    /// Empty or partly unavailable samples remain None, not a zero percentile.
    pub wait_p99_ns: Option<u64>,
    pub wait_samples_retained: u16,
    pub wait_samples_missing: u16,
    pub wait_samples_recorded: Option<u64>,
    pub wait_samples_unavailable: Option<u64>,
}

impl GroupSchedulingSnapshot {
    pub fn summarize(mut self) -> GroupSchedulingObservation {
        let count = usize::from(self.telemetry.wait_count);
        let missing = self.telemetry.invalid_waits.count_ones() as u16;
        let wait_p99_ns = if count == 0 || missing != 0 {
            None
        } else {
            let samples = &mut self.telemetry.waits[..count];
            samples.sort_unstable();
            let rank = (usize::from(D01_OBSERVATION_PROFILE.percentile) * count).div_ceil(100);
            Some(samples[rank - 1])
        };
        GroupSchedulingObservation {
            profile: D01_OBSERVATION_PROFILE,
            group: self.group,
            queued_runnable: self.queued_runnable,
            active_cpus: self.active_cpus,
            cumulative_actual_ns: self.telemetry.actual_ns,
            cumulative_wakeups: self.telemetry.wakeups,
            wait_p99_ns,
            wait_samples_retained: count as u16,
            wait_samples_missing: missing,
            wait_samples_recorded: self.telemetry.wait_recorded,
            wait_samples_unavailable: self.telemetry.wait_unavailable,
        }
    }
}

impl GroupSchedulingObservation {
    /// Explicit adapter for the old D01 feature units only: count, ceil-us,
    /// CPU occupancy per mille, wakeups/s. Raw cumulative ns never enters the
    /// legacy u16 slot. The caller binds a stable eligible CPU pool/generation
    /// across the two samples; unsupported/replaced profiles supply no prior.
    ///
    /// CPU rates require both boundaries to have no outstanding group receipt
    /// so a still-running interval cannot be mistaken for zero consumption.
    /// The observation interval is the previous published sample to this one;
    /// arbitrary reads neither move that baseline nor change native accounting.
    pub fn legacy_d01_fields(
        &self,
        previous: Option<&Self>,
        capacity_cpus: u32,
    ) -> [Option<u64>; 4] {
        let mut fields = [Some(u64::from(self.queued_runnable)), None, None, None];
        if self.profile != D01_OBSERVATION_PROFILE {
            return [None; 4];
        }
        fields[1] = self
            .wait_p99_ns
            .map(|ns| ns / 1_000 + u64::from(ns % 1_000 != 0))
            .filter(|us| *us <= u64::from(u32::MAX));
        let Some(previous) = previous.filter(|previous| {
            previous.profile == self.profile && previous.group.group == self.group.group
        }) else {
            return fields;
        };
        let Some(elapsed) = self
            .group
            .sampled_ns
            .checked_sub(previous.group.sampled_ns)
            .filter(|elapsed| *elapsed != 0)
        else {
            return fields;
        };
        if capacity_cpus != 0 && self.active_cpus == 0 && previous.active_cpus == 0 {
            fields[2] = self
                .cumulative_actual_ns
                .zip(previous.cumulative_actual_ns)
                .and_then(|(after, before)| after.checked_sub(before))
                .map(|actual| {
                    u128::from(actual) * 1_000 / (u128::from(elapsed) * u128::from(capacity_cpus))
                })
                // A contradictory capacity/time interval is missing data,
                // not a manufactured full-utilization or saturated result.
                .filter(|milli| *milli <= 1_000)
                .map(|milli| milli as u64);
        }
        fields[3] = self
            .cumulative_wakeups
            .zip(previous.cumulative_wakeups)
            .and_then(|(after, before)| after.checked_sub(before))
            .map(|count| u128::from(count) * 1_000_000_000 / u128::from(elapsed))
            .filter(|per_second| *per_second <= u128::from(u32::MAX))
            .map(|per_second| per_second as u64);
        fields
    }
}

impl Scheduler {
    /// Capture a coherent owner snapshot without changing time, reservations,
    /// windows or counters. The caller must release its gate before summarize.
    pub fn group_scheduling_snapshot(
        &self,
        key: ObjectKey,
        now: u64,
    ) -> Result<GroupSchedulingSnapshot, Error> {
        if now < self.last_now {
            return Err(Error::Stale);
        }
        let index = self.group(key)?;
        let mut active_slots = 0u64;
        let mut active_cpus = 0u64;
        for active in self.active_dispatches().filter(|a| a.grant.group == key) {
            active_slots |= 1u64 << active.slot;
            active_cpus |= 1u64 << active.grant.cpu;
        }
        let queued_runnable = indices(self.occupied & !active_slots)
            .filter(|&i| {
                self.threads[i].is_some_and(|thread| {
                    thread.spec.group == key
                        && thread.state == RunState::Runnable
                        && thread.realtime.as_ref().is_none_or(RealtimeState::ready)
                })
            })
            .count() as u16;
        Ok(GroupSchedulingSnapshot {
            group: self.group_observation(key, now)?,
            queued_runnable,
            active_cpus,
            telemetry: self.telemetry[index],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_counter_exhaustion_does_not_wrap_or_rearm() {
        let mut record = GroupTelemetry::EMPTY;
        record.actual_ns = Some(u64::MAX);
        record.wakeups = Some(u64::MAX);
        record.wait_recorded = Some(u64::MAX);
        record.wait_unavailable = Some(u64::MAX);
        record.record_cpu(Some(1));
        record.record_wakeup();
        record.record_wait(None);
        assert_eq!(record.actual_ns, None);
        assert_eq!(record.wakeups, None);
        assert_eq!(record.wait_recorded, None);
        assert_eq!(record.wait_unavailable, None);
        record.record_cpu(Some(0));
        record.record_wakeup();
        record.record_wait(Some(100));
        assert_eq!(record.actual_ns, None);
        assert_eq!(record.wakeups, None);
        assert_eq!(record.wait_recorded, None);
        assert_eq!(record.wait_unavailable, None);
        assert_eq!(record.invalid_waits, 1);
        assert_eq!(record.wait_count, 2);
    }
}
