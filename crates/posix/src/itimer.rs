//! Process-owned ITIMER_REAL driven by elapsed monotonic nanoseconds.
//! No timer ticks are fabricated. Polling is bounded even after many missed
//! periods; ordinary SIGALRM delivery coalesces in the process signal queue.
use crate::Errno;

pub const REAL: u64 = 0;
pub const ALARM: u32 = 14;

pub fn check_kind(which: u64) -> Result<(), Errno> {
    match which {
        REAL => Ok(()),
        1 | 2 => Err(Errno::Opnotsupp), // CPU-time clocks are not elapsed time.
        _ => Err(Errno::Inval),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Setting {
    pub interval: u64,
    pub value: u64,
}
impl Setting {
    /// Linux LP64 itimerval: interval timeval followed by value timeval.
    /// Both admitted ISAs use signed little-endian 64-bit seconds/useconds.
    pub fn decode(bytes: &[u8; 32]) -> Result<Self, Errno> {
        fn timeval(bytes: &[u8]) -> Result<u64, Errno> {
            let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
            let micros = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
            if seconds < 0 || !(0..1_000_000).contains(&micros) {
                return Err(Errno::Inval);
            }
            (seconds as u64)
                .checked_mul(1_000_000_000)
                .and_then(|ns| ns.checked_add(micros as u64 * 1_000))
                .ok_or(Errno::Overflow)
        }
        Ok(Self {
            interval: timeval(&bytes[..16])?,
            value: timeval(&bytes[16..])?,
        })
    }

    /// Round remaining fractions upward so an armed sub-microsecond timer is
    /// never reported as disarmed, including the carry into the next second.
    pub fn encode(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (out, ns) in bytes.chunks_exact_mut(16).zip([self.interval, self.value]) {
            let micros = ns.div_ceil(1_000);
            out[..8].copy_from_slice(&(micros / 1_000_000).to_le_bytes());
            out[8..].copy_from_slice(&(micros % 1_000_000).to_le_bytes());
        }
        bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timer {
    deadline: Option<u64>,
    interval: u64,
}
impl Default for Timer {
    fn default() -> Self {
        Self::new()
    }
}
impl Timer {
    pub const fn new() -> Self {
        Self {
            deadline: None,
            interval: 0,
        }
    }
    pub const fn for_fork(self) -> Self {
        Self::new()
    }
    pub const fn for_exec(self) -> Self {
        self
    }
    /// Build a candidate before changing live state or writing old_value.
    pub fn proposed(now: u64, setting: Setting) -> Result<Self, Errno> {
        if setting.value == 0 {
            return Ok(Self::new());
        }
        Ok(Self {
            deadline: Some(now.checked_add(setting.value).ok_or(Errno::Overflow)?),
            interval: setting.interval,
        })
    }
    pub fn get(self, now: u64) -> Setting {
        Setting {
            interval: self.interval,
            // Due but not polled remains armed. Do not lose its pending expiry
            // merely because a syscall queries it before the next poll turn.
            value: self.deadline.map_or(0, |at| at.saturating_sub(now).max(1)),
        }
    }
    /// Produce at most one SIGALRM obligation. Advance from the original phase,
    /// not from the number of foreground polls, and skip missed periods in O(1).
    pub fn expire(&mut self, now: u64) -> bool {
        let Some(deadline) = self.deadline.filter(|&at| at <= now) else {
            return false;
        };
        self.deadline = if self.interval == 0 {
            None
        } else {
            let remaining = self.interval - (now - deadline) % self.interval;
            now.checked_add(remaining)
        };
        // The finite u64 clock horizon must never wrap into an immediate storm.
        if self.deadline.is_none() {
            self.interval = 0;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{Actions, Delivery, Info, Signals};

    fn wire(interval: (i64, i64), value: (i64, i64)) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (out, number) in bytes
            .chunks_exact_mut(8)
            .zip([interval.0, interval.1, value.0, value.1])
        {
            out.copy_from_slice(&number.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn timeval_wire_validation_rejects_negative_fraction_and_overflow() {
        assert_eq!(
            Setting::decode(&wire((2, 3), (4, 5))),
            Ok(Setting {
                interval: 2_000_003_000,
                value: 4_000_005_000,
            })
        );
        for bytes in [
            wire((-1, 0), (0, 1)),
            wire((0, -1), (0, 1)),
            wire((0, 0), (-1, 0)),
            wire((0, 0), (0, -1)),
            wire((0, 1_000_000), (0, 1)),
            wire((0, 0), (0, 1_000_000)),
        ] {
            assert_eq!(Setting::decode(&bytes), Err(Errno::Inval));
        }
        assert_eq!(
            Setting::decode(&wire((0, 0), (i64::MAX, 0))),
            Err(Errno::Overflow)
        );
        assert_eq!(check_kind(1), Err(Errno::Opnotsupp));
        assert_eq!(check_kind(2), Err(Errno::Opnotsupp));
        assert_eq!(check_kind(3), Err(Errno::Inval));
    }

    #[test]
    fn one_shot_obeys_elapsed_clock_and_reports_positive_ceil_remaining() {
        let mut timer = Timer::proposed(
            101,
            Setting {
                value: 1_000,
                interval: 0,
            },
        )
        .unwrap();
        assert!(!timer.expire(1_100));
        assert_eq!(timer.get(1_100).encode(), wire((0, 0), (0, 1)));
        assert_eq!(timer.get(1_101).encode(), wire((0, 0), (0, 1)));
        assert!(timer.expire(1_101));
        assert!(!timer.expire(1_102));
        assert_eq!(timer.get(1_102), Setting::default());
        assert_eq!(
            Setting {
                value: 999_999_999,
                interval: 0
            }
            .encode(),
            wire((0, 0), (1, 0))
        );
    }

    #[test]
    fn periodic_expiry_coalesces_missed_periods_without_phase_drift() {
        let mut timer = Timer::proposed(
            100,
            Setting {
                value: 1_000,
                interval: 3_000,
            },
        )
        .unwrap();
        assert!(timer.expire(1_100));
        assert!(!timer.expire(1_100));
        assert_eq!(timer.get(1_100).value, 3_000);
        assert!(timer.expire(9_200));
        assert_eq!(timer.get(9_200).value, 900); // Next original-phase deadline 10_100.
        let far = 1_000_000_000_000_001u64;
        assert!(timer.expire(far));
        assert_eq!(timer.get(far).value, 3_000 - (far - 10_100) % 3_000);
        assert!(!timer.expire(far));
    }

    #[test]
    fn disarm_does_not_cancel_an_already_pending_blocked_alarm() {
        let actions = Actions::new();
        let mut signals = Signals::new();
        signals.set_mask(1 << (ALARM - 1));
        let mut timer = Timer::proposed(
            0,
            Setting {
                value: 1_000,
                interval: 1_000,
            },
        )
        .unwrap();
        for now in [1_000, 2_000, 100_000] {
            assert!(timer.expire(now));
            signals
                .raise(
                    &actions,
                    ALARM,
                    Info {
                        code: 128,
                        ..Info::EMPTY
                    },
                    false,
                )
                .unwrap();
        }
        assert_eq!(signals.pending().count_ones(), 1);
        assert!(!signals.ready());
        timer = Timer::proposed(
            100_000,
            Setting {
                value: 0,
                interval: 1_000,
            },
        )
        .unwrap();
        assert_eq!(timer.get(100_000), Setting::default());
        assert!(!timer.expire(200_000));
        signals.set_mask(0);
        assert_eq!(signals.next(&actions), Some(Delivery::Terminate(ALARM)));
    }

    #[test]
    fn fork_clears_timer_while_exec_keeps_absolute_deadline() {
        let original = Timer::proposed(
            100,
            Setting {
                value: 2_000,
                interval: 0,
            },
        )
        .unwrap();
        assert_eq!(original.for_fork().get(1_000), Setting::default());
        let mut exec = original.for_exec();
        assert_eq!(exec.get(1_000).value, 1_100);
        assert!(exec.expire(2_100));
    }

    #[test]
    fn deadline_overflow_is_rejected_and_periodic_horizon_never_wraps() {
        assert_eq!(
            Timer::proposed(
                u64::MAX,
                Setting {
                    value: 1,
                    interval: 0
                }
            ),
            Err(Errno::Overflow)
        );
        let mut timer = Timer::proposed(
            u64::MAX - 10,
            Setting {
                value: 5,
                interval: 9,
            },
        )
        .unwrap();
        assert!(timer.expire(u64::MAX));
        assert!(!timer.expire(u64::MAX));
        assert_eq!(timer.get(u64::MAX), Setting::default());
    }

    #[test]
    fn syscall_numbers_remain_isa_specific() {
        use crate::{
            ImageAbi,
            linux_abi::{self, Call},
        };
        for (abi, get, set) in [(ImageAbi::Aarch64, 102, 103), (ImageAbi::X86_64, 36, 38)] {
            assert_eq!(
                linux_abi::decode(abi, get, [0; 6]).unwrap().call,
                Call::Getitimer
            );
            assert_eq!(
                linux_abi::decode(abi, set, [0; 6]).unwrap().call,
                Call::Setitimer
            );
        }
    }
}
