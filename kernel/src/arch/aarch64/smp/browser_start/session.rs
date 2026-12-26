//! CPU0 admits another browser only after a successful, complete teardown.
use core::sync::atomic::{AtomicU8, Ordering};

const COLD: u8 = 0;
const BUSY: u8 = 1;
const READY: u8 = 2;
pub(super) struct Gate(AtomicU8);

impl Gate {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(COLD))
    }

    /// True only for the first launch, which must seal the boot medium.
    pub(super) fn begin(&self) -> Option<bool> {
        match self.0.swap(BUSY, Ordering::AcqRel) {
            COLD => Some(true),
            READY => Some(false),
            _ => None,
        }
    }

    pub(super) fn drained(&self) {
        assert_eq!(self.0.swap(READY, Ordering::AcqRel), BUSY);
    }
}

// One user launch can create at most one fresh replacement session.
// The runner requests this only after a complete, verified drain.
pub(super) fn run_bounded(mut run: impl FnMut(bool) -> bool) {
    if run(false) {
        run(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_automatic_loop_or_reopen_after_an_orderly_exit() {
        let mut count = 0;
        run_bounded(|retry| {
            assert!(!retry);
            count += 1;
            false
        });
        assert_eq!(count, 1);
        let gate = Gate::new();
        count = 0;
        run_bounded(|retry| {
            assert_eq!(retry, count == 1);
            assert_eq!(gate.begin(), Some(!retry));
            count += 1;
            gate.drained();
            true
        });
        assert_eq!(count, 2);
    }

    #[test]
    fn boot_once_and_reopen_only_after_drain() {
        let gate = Gate::new();
        assert_eq!(gate.begin(), Some(true));
        for _ in 0..4 {
            assert_eq!(gate.begin(), None);
            gate.drained();
            assert_eq!(gate.begin(), Some(false));
        }
        // A failed setup never signals drained.
        assert_eq!(gate.begin(), None);
        assert_eq!(gate.begin(), None);
    }
}
