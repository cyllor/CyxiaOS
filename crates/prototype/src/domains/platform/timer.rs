use crate::domains::{Action, Error, ObjectKey, PolicyStamp};

pub const TIMER_CAPACITY: usize = 256;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClass {
    Soft,
    HardDeadline,
    Lease,
    Recovery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerArm {
    pub key: ObjectKey,
    pub deadline_ns: u64,
    pub programmed_ns: u64,
    pub policy_version: u64,
    /// Per-registration arm generation. It strictly increases on every
    /// successful arm (including a re-arm after cancel) and never restarts
    /// for the timer slot, so closing and re-registering the same key cannot
    /// make an old callback match a newer arm.
    pub arm_generation: u64,
}
/// Lifecycle of one registration. The F09 design names the transition
/// ARMED -> FIRING -> TERMINAL and lets cancel/close move FIRING to PENDING;
/// a registration is only retired (removed) after its in-flight callback has
/// been completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerState {
    /// Registered, no arm outstanding.
    Idle,
    Armed,
    /// The backend accepted `fire`; callback completion is still outstanding.
    Firing,
    /// cancel or close arrived while Firing; completion is still outstanding.
    Pending,
    /// The callback completed; the registration may be armed again.
    Terminal,
    /// An armed timer was cancelled; the registration may be armed again.
    Cancelled,
}
/// Result of closing one registration. `Draining` means rearm is already
/// closed but retirement must wait for `complete_fire` of the pending arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClose {
    Closed,
    Draining,
}
pub trait TimerBackend {
    /// Err preserves the preceding hardware arm, if any.
    fn arm(&mut self, arm: TimerArm) -> Result<(), Error>;
    /// Err leaves the preceding arm and the registration usable, so cancel and
    /// close can be retried.
    fn cancel(&mut self, key: ObjectKey) -> Result<(), Error>;
    /// Err has not delivered the callback; the timer remains due for retry.
    fn fire(&mut self, arm: TimerArm) -> Result<(), Error>;
}
#[derive(Clone, Copy)]
struct Timer {
    key: ObjectKey,
    class: TimerClass,
    slack: u64,
    arm: Option<TimerArm>,
    // Exactly one accepted callback may hold this slot. A replacement arm
    // updates generations[] but does not retire the outstanding callback.
    // Zero is never issued to a backend.
    firing_generation: u64,
    state: TimerState,
    // Set by close: no further arm is accepted for this registration.
    rearm_closed: bool,
    // Set with Pending when close (not plain cancel) is waiting for drain.
    retiring: bool,
}
pub struct Timers {
    entries: [Option<Timer>; TIMER_CAPACITY],
    // Per-slot arm generation. It survives cancellation, expiry, close and
    // re-registration of the slot, so a late completion cannot alias a new arm.
    // A slot whose counter reaches u64::MAX is permanently unusable: the
    // counter is never wrapped and register must not hand the slot out again.
    generations: [u64; TIMER_CAPACITY],
    // The same ObjectKey can return in another slot. A stable high-water
    // mark per id bucket prevents an old notification from matching there.
    // Collisions only skip numbers. Exhaustion closes the whole bucket.
    generation_floors: [u64; TIMER_CAPACITY],
    stamp: PolicyStamp,
    coalesce_us: u16,
    now: u64,
    cursor: usize,
    pub wakeups: u64,
    pub late_ns: u64,
    soft_wakeups: u64,
    slack_overruns: u64,
}
impl Default for Timers {
    fn default() -> Self {
        Self::new()
    }
}
impl Timers {
    pub const fn new() -> Self {
        Self {
            entries: [None; TIMER_CAPACITY],
            generations: [0; TIMER_CAPACITY],
            generation_floors: [0; TIMER_CAPACITY],
            stamp: PolicyStamp {
                version: 0,
                snapshot_ns: 0,
                installed_until_ns: 0,
            },
            coalesce_us: 0,
            now: 0,
            cursor: 0,
            wakeups: 0,
            late_ns: 0,
            soft_wakeups: 0,
            slack_overruns: 0,
        }
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::Stale);
        }
        self.now = now;
        Ok(())
    }
    fn index(&self, key: ObjectKey) -> Result<usize, Error> {
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|e| e.key == key))
            .ok_or(Error::Stale)
    }
    pub fn register(
        &mut self,
        key: ObjectKey,
        class: TimerClass,
        slack_ns: u64,
    ) -> Result<(), Error> {
        if key.id == 0 || key.generation == 0 {
            return Err(Error::Format);
        }
        if class != TimerClass::Soft && slack_ns != 0 {
            return Err(Error::Auth);
        }
        if self.entries.iter().flatten().any(|e| e.key.id == key.id) {
            return Err(Error::Exists);
        }
        if self.generation_floors[key.id as usize % TIMER_CAPACITY] == u64::MAX {
            return Err(Error::Overflow);
        }
        // A free slot whose arm-generation counter is exhausted is skipped:
        // handing it out would produce a registration that can never be armed
        // (and restarting the counter would alias a live older callback).
        let Some(i) = (0..TIMER_CAPACITY)
            .find(|&i| self.entries[i].is_none() && self.generations[i] != u64::MAX)
        else {
            return Err(Error::Capacity);
        };
        self.entries[i] = Some(Timer {
            key,
            class,
            slack: slack_ns,
            arm: None,
            firing_generation: 0,
            state: TimerState::Idle,
            rearm_closed: false,
            retiring: false,
        });
        Ok(())
    }
    pub fn unregister(&mut self, key: ObjectKey) -> Result<(), Error> {
        let i = self.index(key)?;
        let entry = self.entries[i].unwrap();
        if entry.arm.is_some() || entry.firing_generation != 0 {
            return Err(Error::Busy);
        }
        self.entries[i] = None;
        Ok(())
    }
    pub fn install(&mut self, stamp: PolicyStamp, us: u16, now: u64) -> Result<(), Error> {
        Action::SoftCoalesce(us).validate()?;
        self.time(now)?;
        self.stamp.accepts(stamp, now)?;
        if stamp.version == self.stamp.version && us != self.coalesce_us {
            return Err(Error::Conflict);
        }
        self.stamp = stamp;
        self.coalesce_us = us;
        Ok(())
    }
    pub fn arm(
        &mut self,
        key: ObjectKey,
        deadline: u64,
        now: u64,
        backend: &mut impl TimerBackend,
    ) -> Result<TimerArm, Error> {
        // A slot that already used u64::MAX generations returns Overflow: the
        // counter is never wrapped to zero and no old generation is reused.
        // The check is before backend.arm, so an existing arm, its state and
        // its generation stay intact and its callback can still drain.
        self.time(now)?;
        let i = self.index(key)?;
        let entry = self.entries[i].unwrap();
        if entry.rearm_closed {
            return Err(Error::Stale);
        }
        if entry.state == TimerState::Pending {
            return Err(Error::Busy);
        }
        let live = entry.class == TimerClass::Soft && self.stamp.live(now);
        let quantum = if live {
            u64::from(self.coalesce_us) * 1000
        } else {
            0
        };
        let programmed = if deadline > now && quantum != 0 {
            // Reject an unrepresentable slack bound before touching the backend or
            // replacing an existing arm. Rounding is wide so a representable
            // slack bound can still clamp a tick beyond u64::MAX.
            let latest = deadline.checked_add(entry.slack).ok_or(Error::Overflow)?;
            let rounded = u128::from(deadline).div_ceil(u128::from(quantum)) * u128::from(quantum);
            u64::try_from(rounded.min(u128::from(latest))).map_err(|_| Error::Overflow)?
        } else {
            deadline
        };
        let bucket = key.id as usize % TIMER_CAPACITY;
        let generation = self.generations[i]
            .max(self.generation_floors[bucket])
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let arm = TimerArm {
            key,
            deadline_ns: deadline,
            programmed_ns: programmed,
            policy_version: if live { self.stamp.version } else { 0 },
            arm_generation: generation,
        };
        backend.arm(arm)?;
        self.generations[i] = generation;
        self.generation_floors[bucket] = generation;
        let entry = self.entries[i].as_mut().unwrap();
        entry.arm = Some(arm);
        entry.state = TimerState::Armed;
        Ok(arm)
    }
    pub fn cancel(&mut self, key: ObjectKey, backend: &mut impl TimerBackend) -> Result<(), Error> {
        let i = self.index(key)?;
        match self.entries[i].unwrap().state {
            TimerState::Armed => {
                backend.cancel(key)?;
                let entry = self.entries[i].as_mut().unwrap();
                entry.arm = None;
                entry.state = if entry.firing_generation == 0 {
                    TimerState::Cancelled
                } else {
                    TimerState::Pending
                };
            }
            TimerState::Firing => {
                // A callback that is already dispatched cannot be stopped;
                // cancel records the pending drain instead.
                self.entries[i].as_mut().unwrap().state = TimerState::Pending;
            }
            _ => {}
        }
        Ok(())
    }
    /// Close the rearm path and either retire the registration now or report
    /// that an already accepted callback must drain first. A later arm for a
    /// closed registration is rejected with Error::Stale.
    ///
    /// Closing an `Armed` registration has one fallible step, the backend
    /// cancel. No close state is committed before it succeeds: on Err the
    /// entry is still exactly Armed (same arm, generation and open rearm), so
    /// the caller can retry close or keep using the timer.
    pub fn close(
        &mut self,
        key: ObjectKey,
        backend: &mut impl TimerBackend,
    ) -> Result<TimerClose, Error> {
        let i = self.index(key)?;
        let entry = self.entries[i].as_mut().unwrap();
        // An accepted callback can rearm its own timer before returning.
        // Cancel that replacement first, keeping both generations on error.
        if entry.state == TimerState::Armed {
            backend.cancel(key)?;
        }
        if entry.firing_generation != 0 {
            entry.arm = None;
            entry.rearm_closed = true;
            entry.state = TimerState::Pending;
            entry.retiring = true;
            return Ok(TimerClose::Draining);
        }
        self.entries[i] = None;
        Ok(TimerClose::Closed)
    }
    /// Report completion (or suppression) of one accepted callback. The
    /// generation must match the accepted fire. A superseded callback
    /// releases its own hold and reports Stale to the newer arm. A close
    /// waiting in Pending retires the registration here.
    pub fn complete_fire(&mut self, key: ObjectKey, generation: u64) -> Result<(), Error> {
        let i = self.index(key)?;
        let entry = self.entries[i].as_mut().unwrap();
        if generation == 0 || entry.firing_generation != generation {
            return Err(Error::Stale);
        }
        entry.firing_generation = 0;
        let retire = match entry.state {
            TimerState::Firing => {
                entry.state = TimerState::Terminal;
                entry.arm = None;
                false
            }
            TimerState::Pending => {
                entry.arm = None;
                if entry.retiring {
                    true
                } else {
                    entry.state = TimerState::Cancelled;
                    false
                }
            }
            _ => return Err(Error::Stale),
        };
        if retire {
            self.entries[i] = None;
        }
        Ok(())
    }
    /// Current lifecycle state, or None after the registration was retired.
    pub fn state(&self, key: ObjectKey) -> Option<TimerState> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.key == key)
            .map(|entry| entry.state)
    }
    /// Bound backend callback attempts, including backpressure; the returned
    /// count is successful deliveries only. A failed attempt retains its arm.
    pub fn poll(
        &mut self,
        now: u64,
        budget: usize,
        backend: &mut impl TimerBackend,
    ) -> Result<usize, Error> {
        self.time(now)?;
        let mut fired = 0;
        let mut attempted = 0;
        for _ in 0..TIMER_CAPACITY {
            if attempted == budget {
                break;
            }
            let i = self.cursor;
            self.cursor = (i + 1) % TIMER_CAPACITY;
            let Some(entry) = self.entries[i] else {
                continue;
            };
            if entry.state != TimerState::Armed || entry.firing_generation != 0 {
                continue;
            }
            let Some(arm) = entry.arm else {
                continue;
            };
            if arm.programmed_ns > now {
                continue;
            }
            attempted += 1;
            self.entries[i].as_mut().unwrap().state = TimerState::Firing;
            match backend.fire(arm) {
                Ok(()) => self.entries[i].as_mut().unwrap().firing_generation = arm.arm_generation,
                Err(Error::Busy | Error::Again) => {
                    self.entries[i].as_mut().unwrap().state = TimerState::Armed;
                    continue;
                }
                Err(e) => {
                    self.entries[i].as_mut().unwrap().state = TimerState::Armed;
                    return Err(e);
                }
            }
            fired += 1;
            self.wakeups = self.wakeups.saturating_add(1);
            self.late_ns = self
                .late_ns
                .saturating_add(now.saturating_sub(arm.deadline_ns));
            if entry.class == TimerClass::Soft {
                self.soft_wakeups = self.soft_wakeups.saturating_add(1);
                if now > arm.deadline_ns.saturating_add(entry.slack) {
                    self.slack_overruns = self.slack_overruns.saturating_add(1);
                }
            }
        }
        Ok(fired)
    }
    /// The generation of the most recent successful arm for this key. This
    /// remains readable after expiry so a queued callback can be checked
    /// against the generation that produced it.
    pub fn generation(&self, key: ObjectKey) -> Option<u64> {
        let i = self.index(key).ok()?;
        Some(if self.entries[i]?.state == TimerState::Idle {
            0
        } else {
            self.generations[i]
        })
    }
    /// Whether a queued callback from this exact generation may still notify.
    /// A plain cancel during Firing keeps Pending: it cannot undo a callback
    /// that was already dispatched. A close closes delivery as well and only
    /// waits for the drain of the outstanding callback.
    pub fn delivery_permitted(&self, key: ObjectKey, generation: u64) -> bool {
        let Some(entry) = self.entries.iter().flatten().find(|entry| entry.key == key) else {
            return false;
        };
        entry.firing_generation == generation
            && entry
                .arm
                .is_some_and(|arm| arm.arm_generation == generation)
            && matches!(entry.state, TimerState::Firing | TimerState::Pending)
            && !entry.retiring
    }
    pub fn registered(&self) -> usize {
        self.entries.iter().flatten().count()
    }
    pub fn soft_observation(&self) -> (usize, u64, u64, u64) {
        let mut count = 0;
        let mut slack = u64::MAX;
        for e in self
            .entries
            .iter()
            .flatten()
            .filter(|e| e.class == TimerClass::Soft)
        {
            count += 1;
            slack = slack.min(e.slack);
        }
        (
            count,
            if count == 0 { 0 } else { slack },
            self.soft_wakeups,
            self.slack_overruns,
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[derive(Default)]
    struct Backend {
        arms: Vec<TimerArm>,
        fired: Vec<(ObjectKey, u64)>,
        cancels: Vec<ObjectKey>,
    }

    impl TimerBackend for Backend {
        fn arm(&mut self, arm: TimerArm) -> Result<(), Error> {
            self.arms.push(arm);
            Ok(())
        }
        fn cancel(&mut self, key: ObjectKey) -> Result<(), Error> {
            self.cancels.push(key);
            Ok(())
        }
        fn fire(&mut self, arm: TimerArm) -> Result<(), Error> {
            self.fired.push((arm.key, arm.arm_generation));
            Ok(())
        }
    }

    fn key(id: u64) -> ObjectKey {
        ObjectKey { id, generation: 1 }
    }

    // Unit tests can seed the private per-slot counter at the end of its range
    // instead of iterating through 2^64 arms.
    #[test]
    fn timer_generation_wrap_is_refused_and_old_callback_drains_separately() {
        let mut timers = Timers::new();
        let mut backend = Backend::default();
        let timer = key(9700);
        timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
        let slot = timers.index(timer).unwrap();
        timers.generations[slot] = u64::MAX - 1;

        let last = timers.arm(timer, 10, 0, &mut backend).unwrap();
        assert_eq!(last.arm_generation, u64::MAX);
        assert_eq!(timers.poll(10, 1, &mut backend), Ok(1));
        assert_eq!(timers.state(timer), Some(TimerState::Firing));
        assert!(timers.delivery_permitted(timer, u64::MAX));

        // The next arm would have to wrap to generation 0. It is refused
        // before the backend call and the live callback is left untouched.
        assert_eq!(
            timers.arm(timer, 20, 10, &mut backend),
            Err(Error::Overflow)
        );
        assert_eq!(backend.arms.len(), 1);
        assert_eq!(timers.state(timer), Some(TimerState::Firing));
        assert_eq!(timers.generation(timer), Some(u64::MAX));
        assert!(timers.delivery_permitted(timer, u64::MAX));
        assert_eq!(timers.complete_fire(timer, 0), Err(Error::Stale));

        // The old callback is drained by its own exact generation.
        assert_eq!(timers.complete_fire(timer, u64::MAX), Ok(()));
        assert_eq!(timers.state(timer), Some(TimerState::Terminal));
        assert!(!timers.delivery_permitted(timer, u64::MAX));
        assert_eq!(
            timers.arm(timer, 30, 11, &mut backend),
            Err(Error::Overflow)
        );
        assert_eq!(backend.arms.len(), 1);
        assert_eq!(timers.close(timer, &mut backend), Ok(TimerClose::Closed));
        assert_eq!(timers.registered(), 0);
        assert_eq!(timers.close(timer, &mut backend), Err(Error::Stale));

        // The exhausted slot is not reused by register. A fresh slot arms at
        // generation 1 and cannot be completed by the old MAX generation.
        let other = key(9701);
        timers.register(other, TimerClass::HardDeadline, 0).unwrap();
        assert_ne!(timers.index(other).unwrap(), slot);
        let next = timers.arm(other, 20, 12, &mut backend).unwrap();
        assert_eq!(next.arm_generation, 1);
        assert_eq!(timers.complete_fire(other, u64::MAX), Err(Error::Stale));
        assert_eq!(timers.state(other), Some(TimerState::Armed));
    }

    #[test]
    fn timer_generation_wrap_skips_a_free_but_exhausted_slot_on_register() {
        let mut timers = Timers::new();
        timers.generations[0] = u64::MAX;
        let timer = key(9710);
        timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
        assert_eq!(timers.index(timer), Ok(1));
    }

    #[test]
    fn timer_generation_wrap_capacity_is_refused_when_every_slot_is_exhausted() {
        let mut timers = Timers::new();
        timers.generations = [u64::MAX; TIMER_CAPACITY];
        assert_eq!(
            timers.register(key(9720), TimerClass::HardDeadline, 0),
            Err(Error::Capacity)
        );
        timers.generations[TIMER_CAPACITY - 1] = 0;
        timers
            .register(key(9720), TimerClass::HardDeadline, 0)
            .unwrap();
        assert_eq!(timers.index(key(9720)), Ok(TIMER_CAPACITY - 1));
    }

    #[test]
    fn timer_generation_wrap_armed_overflow_keeps_the_arm_and_unregister_never_frees_the_slot() {
        let mut timers = Timers::new();
        let mut backend = Backend::default();
        let timer = key(9730);
        timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
        let slot = timers.index(timer).unwrap();
        timers.generations[slot] = u64::MAX - 1;

        let last = timers.arm(timer, 10, 0, &mut backend).unwrap();
        assert_eq!(last.arm_generation, u64::MAX);
        // Still Armed (no callback dispatched): the refused re-arm runs
        // before backend.arm and keeps the existing arm and its generation.
        assert_eq!(timers.arm(timer, 20, 1, &mut backend), Err(Error::Overflow));
        assert_eq!(timers.state(timer), Some(TimerState::Armed));
        assert_eq!(timers.generation(timer), Some(u64::MAX));
        assert_eq!(backend.arms.len(), 1);

        assert_eq!(timers.poll(10, 1, &mut backend), Ok(1));
        assert!(timers.delivery_permitted(timer, u64::MAX));
        assert_eq!(timers.complete_fire(timer, u64::MAX), Ok(()));
        assert_eq!(timers.state(timer), Some(TimerState::Terminal));
        // A plain unregister (not only close) must not hand this exhausted
        // slot out again: the next registration gets another slot.
        assert_eq!(timers.unregister(timer), Ok(()));
        let other = key(9731);
        timers.register(other, TimerClass::HardDeadline, 0).unwrap();
        assert_ne!(timers.index(other).unwrap(), slot);
        assert_eq!(
            timers
                .arm(other, 30, 20, &mut backend)
                .unwrap()
                .arm_generation,
            1
        );
    }
}
