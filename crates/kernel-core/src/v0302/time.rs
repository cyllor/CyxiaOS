//! Deadline and execution clocks are separate. Timer tokens bind the callback
//! to a CPU instance and an arm sequence under the timer owner's gate.

use super::topology::{CpuRef, CpuTopology, Requirements};
use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TimeNs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instant {
    pub timebase: NonZeroU64,
    pub time: TimeNs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionSample {
    pub cpu: CpuRef,
    pub counter_generation: NonZeroU64,
    pub ticks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionTime {
    start: ExecutionSample,
    end: ExecutionSample,
    frequency_hz: NonZeroU64,
    elapsed: TimeNs,
}

impl ExecutionTime {
    /// Both readings come from the verified execution counter on one CPU.
    /// A migration needs a new interval; readings from two CPUs cannot pair.
    pub fn measure(
        start: ExecutionSample,
        end: ExecutionSample,
        frequency_hz: NonZeroU64,
    ) -> Result<Self, Error> {
        if start.cpu != end.cpu || start.counter_generation != end.counter_generation {
            return Err(Error::Clock);
        }
        let delta = end.ticks.checked_sub(start.ticks).ok_or(Error::Clock)?;
        let elapsed =
            crate::time::ticks_to_ns(delta, frequency_hz.get()).map_err(|_| Error::Clock)?;
        Ok(Self {
            start,
            end,
            frequency_hz,
            elapsed,
        })
    }

    pub const fn as_ns(self) -> TimeNs {
        self.elapsed
    }

    pub const fn cpu(self) -> CpuRef {
        self.start.cpu
    }

    pub const fn counter_generation(self) -> NonZeroU64 {
        self.start.counter_generation
    }

    pub const fn start_sample(self) -> ExecutionSample {
        self.start
    }

    pub const fn end_sample(self) -> ExecutionSample {
        self.end
    }

    pub const fn frequency_hz(self) -> NonZeroU64 {
        self.frequency_hz
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StealTime {
    /// The platform has verified that the execution environment is native.
    NotApplicable,
    Unknown,
    Measured(TimeNs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeObservation {
    pub wall_elapsed: TimeNs,
    pub execution: Option<ExecutionTime>,
    pub steal_elapsed: StealTime,
}

impl TimeObservation {
    pub fn between(
        start: Instant,
        end: Instant,
        execution: Option<ExecutionTime>,
        steal_elapsed: StealTime,
    ) -> Result<Self, Error> {
        if start.timebase != end.timebase {
            return Err(Error::Clock);
        }
        let wall = end.time.0.checked_sub(start.time.0).ok_or(Error::Clock)?;
        let known_execution = execution.map_or(0, |elapsed| elapsed.as_ns().0);
        let known_steal = match steal_elapsed {
            StealTime::Measured(elapsed) => elapsed.0,
            StealTime::NotApplicable | StealTime::Unknown => 0,
        };
        if known_execution
            .checked_add(known_steal)
            .is_none_or(|known| known > wall)
        {
            return Err(Error::Clock);
        }
        Ok(Self {
            wall_elapsed: TimeNs(wall),
            execution,
            steal_elapsed,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerKey {
    pub id: NonZeroU64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClass {
    Deferred { slack: TimeNs },
    HardDeadline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arm {
    key: TimerKey,
    sequence: NonZeroU64,
    cpu: CpuRef,
    deadline: Instant,
    class: TimerClass,
}

impl Arm {
    pub const fn cpu(self) -> CpuRef {
        self.cpu
    }

    pub const fn deadline(self) -> Instant {
        self.deadline
    }

    pub const fn class(self) -> TimerClass {
        self.class
    }

    pub const fn key(self) -> TimerKey {
        self.key
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Clock,
    Busy,
    Stale,
    Ineligible,
    TooEarly,
    Exhausted,
    Closed,
}

/// One due arm can start exactly one callback. Completion consumes the
/// registration in the owner, even if a copy of the event arrives later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Callback(Arm);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work {
    origin: Arm,
    sequence: NonZeroU64,
}

/// A hardware owner must retain before programming, and release only after
/// its last use of the arm. Migration can overlap two backend references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendRef {
    arm: Arm,
    sequence: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shutdown(TimerKey);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownStatus {
    Draining,
    Drained,
    Retired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Open,
    Closing,
    Retired,
}

/// All transitions run under the same exclusive object gate. The owner must
/// keep this incarnation until shutdown drains, then use a fresh generation.
pub struct Timer {
    key: TimerKey,
    sequence: u64,
    active: Option<Arm>,
    gate: Gate,
    callback: Option<NonZeroU64>,
    queued: Option<NonZeroU64>,
    worker: Option<NonZeroU64>,
    backend: [Option<NonZeroU64>; 2],
    event_sequence: u64,
}

impl Timer {
    pub const fn new(key: TimerKey) -> Self {
        Self {
            key,
            sequence: 0,
            active: None,
            gate: Gate::Open,
            callback: None,
            queued: None,
            worker: None,
            backend: [None; 2],
            event_sequence: 0,
        }
    }

    fn admit(&self) -> Result<(), Error> {
        if self.gate != Gate::Open {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn next_event(&mut self) -> Result<NonZeroU64, Error> {
        self.event_sequence = self.event_sequence.checked_add(1).ok_or(Error::Exhausted)?;
        NonZeroU64::new(self.event_sequence).ok_or(Error::Exhausted)
    }

    fn issue(&mut self, cpu: CpuRef, deadline: Instant, class: TimerClass) -> Result<Arm, Error> {
        // Validate the full deferred interval before publishing a new arm or
        // consuming its sequence. Hard deadlines have implicit zero slack.
        if let TimerClass::Deferred { slack } = class {
            deadline.time.0.checked_add(slack.0).ok_or(Error::Clock)?;
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let arm = Arm {
            key: self.key,
            sequence,
            cpu,
            deadline,
            class,
        };
        self.sequence = sequence.get();
        self.active = Some(arm);
        Ok(arm)
    }

    /// Owner-initiated admission. A worker only receives a Work ticket and
    /// must submit a rearm request to this owner through rearm_from_work.
    pub fn arm<const N: usize>(
        &mut self,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
        cpu: CpuRef,
        deadline: Instant,
        class: TimerClass,
    ) -> Result<Arm, Error> {
        self.admit()?;
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if !topology.permits(cpu, requirements) {
            return Err(Error::Ineligible);
        }
        self.issue(cpu, deadline, class)
    }

    /// Transfer the callback responsibility without refreshing its deadline.
    /// The backend separately drains the old hardware arm and its references.
    pub fn retarget<const N: usize>(
        &mut self,
        old: Arm,
        cpu: CpuRef,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
    ) -> Result<Arm, Error> {
        self.admit()?;
        if self.active != Some(old) {
            return Err(Error::Stale);
        }
        if !topology.permits(cpu, requirements) {
            return Err(Error::Ineligible);
        }
        self.issue(cpu, old.deadline, old.class)
    }

    /// Withdraw only this arm. Busy means its callback still has to finish
    /// outside this gate. Hardware references are released independently.
    pub fn cancel(&mut self, arm: Arm) -> Result<(), Error> {
        if arm.key == self.key && self.callback == Some(arm.sequence) {
            return Err(Error::Busy);
        }
        if self.active != Some(arm) {
            return Err(Error::Stale);
        }
        self.active = None;
        Ok(())
    }

    /// Synchronous delivery with no escaping callback or worker. Asynchronous
    /// dispatch must keep the start_callback registration across the call.
    pub fn take_due(
        &mut self,
        arm: Arm,
        observed_cpu: CpuRef,
        now: Instant,
    ) -> Result<TimerKey, Error> {
        let callback = self.start_callback(arm, observed_cpu, now)?;
        self.finish_callback(callback)?;
        Ok(arm.key)
    }

    pub fn start_callback(
        &mut self,
        arm: Arm,
        observed_cpu: CpuRef,
        now: Instant,
    ) -> Result<Callback, Error> {
        self.admit()?;
        if self.active != Some(arm) || observed_cpu != arm.cpu {
            return Err(Error::Stale);
        }
        if now.timebase != arm.deadline.timebase {
            return Err(Error::Clock);
        }
        if now.time < arm.deadline.time {
            return Err(Error::TooEarly);
        }
        if self.callback.is_some() {
            return Err(Error::Busy);
        }
        self.active = None;
        self.callback = Some(arm.sequence);
        Ok(Callback(arm))
    }

    fn check_callback(&self, Callback(arm): Callback) -> Result<(), Error> {
        if arm.key != self.key || self.callback != Some(arm.sequence) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn finish_callback(&mut self, callback: Callback) -> Result<(), Error> {
        self.check_callback(callback)?;
        self.callback = None;
        Ok(())
    }

    pub fn queue_work(&mut self, callback: Callback) -> Result<Work, Error> {
        self.admit()?;
        self.check_callback(callback)?;
        if self.queued.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self.next_event()?;
        self.queued = Some(sequence);
        Ok(Work {
            origin: callback.0,
            sequence,
        })
    }

    /// An already-queued worker can drain even while closing. Any rearm it
    /// attempts uses the same admission gate as the original producer.
    pub fn start_work(&mut self, work: Work) -> Result<(), Error> {
        if work.origin.key != self.key || self.queued != Some(work.sequence) {
            return Err(Error::Stale);
        }
        if self.worker.is_some() {
            return Err(Error::Busy);
        }
        self.worker = self.queued.take();
        Ok(())
    }

    fn check_worker(&self, work: Work) -> Result<(), Error> {
        if work.origin.key != self.key || self.worker != Some(work.sequence) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// The owner supplies the next absolute deadline and current eligibility
    /// requirements. The worker cannot change CPU, timebase or timer class.
    pub fn rearm_from_work<const N: usize>(
        &mut self,
        work: Work,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
        deadline: Instant,
    ) -> Result<Arm, Error> {
        self.check_worker(work)?;
        self.admit()?;
        if deadline.timebase != work.origin.deadline.timebase {
            return Err(Error::Clock);
        }
        self.arm(
            topology,
            requirements,
            work.origin.cpu,
            deadline,
            work.origin.class,
        )
    }

    pub fn finish_work(&mut self, work: Work) -> Result<(), Error> {
        self.check_worker(work)?;
        self.worker = None;
        Ok(())
    }

    /// Withdraw a queued item by its exact identity. Once dispatched the
    /// worker must release its own registration, even during shutdown.
    pub fn cancel_work(&mut self, work: Work) -> Result<(), Error> {
        if self.check_worker(work).is_ok() {
            return Err(Error::Busy);
        }
        if work.origin.key != self.key || self.queued != Some(work.sequence) {
            return Err(Error::Stale);
        }
        self.queued = None;
        Ok(())
    }

    pub fn retain_backend(&mut self, arm: Arm) -> Result<BackendRef, Error> {
        self.admit()?;
        if self.active != Some(arm) {
            return Err(Error::Stale);
        }
        let slot = self
            .backend
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Busy)?;
        let sequence = self.next_event()?;
        self.backend[slot] = Some(sequence);
        Ok(BackendRef { arm, sequence })
    }

    pub fn release_backend(&mut self, reference: BackendRef) -> Result<(), Error> {
        if reference.arm.key != self.key {
            return Err(Error::Stale);
        }
        let slot = self
            .backend
            .iter_mut()
            .find(|slot| **slot == Some(reference.sequence))
            .ok_or(Error::Stale)?;
        *slot = None;
        Ok(())
    }

    /// One irreversible close per object generation. Cancel an outstanding
    /// arm by its original token after this gate closes, then drain references.
    pub fn begin_shutdown(&mut self) -> Shutdown {
        if self.gate == Gate::Open {
            self.gate = Gate::Closing;
        }
        Shutdown(self.key)
    }

    /// Never wait under the object gate. A timeout at the caller changes no
    /// state and must use the same ticket on the next bounded observation.
    pub fn poll_shutdown(&self, shutdown: Shutdown) -> Result<ShutdownStatus, Error> {
        if self.gate == Gate::Open || shutdown.0 != self.key {
            return Err(Error::Stale);
        }
        if self.gate == Gate::Retired {
            return Ok(ShutdownStatus::Retired);
        }
        if self.active.is_some()
            || self.callback.is_some()
            || self.queued.is_some()
            || self.worker.is_some()
            || self.backend.iter().any(Option::is_some)
        {
            Ok(ShutdownStatus::Draining)
        } else {
            Ok(ShutdownStatus::Drained)
        }
    }

    /// Commit release to the owner exactly once after the last reference.
    /// A different incarnation must be created with a new TimerKey.
    pub fn retire(&mut self, shutdown: Shutdown) -> Result<(), Error> {
        match self.poll_shutdown(shutdown)? {
            ShutdownStatus::Draining => Err(Error::Busy),
            ShutdownStatus::Drained => {
                self.gate = Gate::Retired;
                Ok(())
            }
            ShutdownStatus::Retired => Err(Error::Stale),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustion_preserves_the_last_arm_and_does_not_block_shutdown() {
        let key = TimerKey {
            id: NonZeroU64::MIN,
            generation: Generation::new(1).unwrap(),
        };
        let mut timer = Timer::new(key);
        let cpu = CpuRef::new(0, NonZeroU64::MIN);
        let deadline = Instant {
            timebase: NonZeroU64::MIN,
            time: TimeNs(20),
        };
        timer.sequence = u64::MAX - 1;
        timer.event_sequence = u64::MAX - 1;
        let arm = timer
            .issue(cpu, deadline, TimerClass::HardDeadline)
            .unwrap();
        let retained = timer.retain_backend(arm).unwrap();
        assert_eq!(
            timer.issue(cpu, deadline, TimerClass::HardDeadline),
            Err(Error::Exhausted)
        );
        assert_eq!(timer.retain_backend(arm), Err(Error::Exhausted));
        let callback = timer.start_callback(arm, cpu, deadline).unwrap();
        assert_eq!(timer.queue_work(callback), Err(Error::Exhausted));
        let shutdown = timer.begin_shutdown();
        timer.finish_callback(callback).unwrap();
        assert_eq!(timer.poll_shutdown(shutdown), Ok(ShutdownStatus::Draining));
        timer.release_backend(retained).unwrap();
        assert_eq!(timer.poll_shutdown(shutdown), Ok(ShutdownStatus::Drained));
    }
}
