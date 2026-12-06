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
}

pub struct Timer {
    key: TimerKey,
    sequence: u64,
    active: Option<Arm>,
}

impl Timer {
    pub const fn new(key: TimerKey) -> Self {
        Self {
            key,
            sequence: 0,
            active: None,
        }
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

    pub fn arm<const N: usize>(
        &mut self,
        topology: &CpuTopology<N>,
        requirements: Requirements<'_>,
        cpu: CpuRef,
        deadline: Instant,
        class: TimerClass,
    ) -> Result<Arm, Error> {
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
        if self.active != Some(old) {
            return Err(Error::Stale);
        }
        if !topology.permits(cpu, requirements) {
            return Err(Error::Ineligible);
        }
        self.issue(cpu, old.deadline, old.class)
    }

    pub fn cancel(&mut self, arm: Arm) -> Result<(), Error> {
        if self.active != Some(arm) {
            return Err(Error::Stale);
        }
        self.active = None;
        Ok(())
    }

    /// A real IRQ delivers its original token. A duplicate or a notification
    /// from an earlier CPU generation cannot take the callback.
    pub fn take_due(
        &mut self,
        arm: Arm,
        observed_cpu: CpuRef,
        now: Instant,
    ) -> Result<TimerKey, Error> {
        if self.active != Some(arm) || observed_cpu != arm.cpu {
            return Err(Error::Stale);
        }
        if now.timebase != arm.deadline.timebase {
            return Err(Error::Clock);
        }
        if now.time < arm.deadline.time {
            return Err(Error::TooEarly);
        }
        self.active = None;
        Ok(arm.key)
    }
}
