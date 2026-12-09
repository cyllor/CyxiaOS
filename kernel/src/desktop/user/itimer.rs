//! Process-owned Linux ITIMER_REAL. User memory is checked before committing a
//! replacement timer; expiration uses the existing process-directed SIGALRM queue.
use super::{Errno, Runner};
use cyxia_posix::{
    itimer::{self, Setting, Timer},
    signal::Info,
};

impl Runner {
    pub(super) fn set_itimer(&mut self, which: u64, new: u64, old: u64) -> Result<u64, Errno> {
        itimer::check_kind(which)?;
        let setting = if new == 0 {
            // The Linux null-new_value extension disarms the timer.
            Setting::default()
        } else {
            let mut bytes = [0; 32];
            self.copy_from(new, &mut bytes)?;
            Setting::decode(&bytes)?
        };
        if old != 0 {
            self.validate(old, 32, true)?;
        }
        let now = super::now_ns();
        let next = Timer::proposed(now, setting)?;
        let previous = self.real_timer.get(now);
        // Snapshot new_value before old_value, since the buffers may alias.
        // Even an unexpected copy failure leaves the original timer unchanged.
        if old != 0 {
            self.copy_to(old, &previous.encode())?;
        }
        self.real_timer = next;
        Ok(0)
    }

    pub(super) fn get_itimer(&mut self, which: u64, old: u64) -> Result<u64, Errno> {
        itimer::check_kind(which)?;
        self.copy_to(old, &self.real_timer.get(super::now_ns()).encode())?;
        Ok(0)
    }

    pub(super) fn poll_itimer(&mut self, now: u64) {
        if !self.linux || !self.status.state.active() {
            return;
        }
        let mut next = self.real_timer;
        if next.expire(now) {
            // Process-directed, not tied to the thread currently selected by
            // the scheduler. Blocked SIGALRM remains pending; standard signals
            // coalesce, and prepare_threads chooses a thread able to receive it.
            if self
                .threads
                .shared
                .pending
                .raise(
                    &self.threads.shared.actions,
                    itimer::ALARM,
                    Info {
                        code: 128,
                        ..Info::EMPTY
                    }, // SI_KERNEL, as Linux ITIMER_REAL.
                    false,
                )
                .is_ok()
            {
                self.real_timer = next;
                self.threads.shared.idle_wait = None;
            }
        }
    }
}
