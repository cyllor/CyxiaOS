//! F09 observations of the signed scheduler access body. The scheduler gate
//! serializes ALL writers, including settlement. Inspect only after quiescence.
//! This measures neither lock contention nor an IRQ-off or RT service bound.
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use cyxia_kernel_core::v0302::time_quality_v040::TimeRead;

/// Counters and maximum upper duration in ns. Missing samples never lower
/// the maximum or contribute an apparent zero-duration success.
#[repr(C)]
pub(super) struct AccessObservations {
    measured: AtomicU64,
    unavailable: AtomicU64,
    maximum_upper_ns: AtomicU64,
}

impl AccessObservations {
    pub(super) const fn new() -> Self {
        Self {
            measured: AtomicU64::new(0),
            unavailable: AtomicU64::new(0),
            maximum_upper_ns: AtomicU64::new(0),
        }
    }

    pub(super) fn measure<T>(
        &self,
        mut read: impl FnMut() -> Option<TimeRead>,
        access: impl FnOnce() -> T,
    ) -> T {
        let start = read();
        let result = access();
        let end = read();
        let upper = start.zip(end).and_then(|(a, b)| {
            if !a.bounds_interval_with(&b) {
                return None;
            }
            (b.time_ns() - a.time_ns())
                .checked_add(a.error_ns()?)?
                .checked_add(b.error_ns()?)
        });
        // The owner already holds HELD. Single-writer loads/stores avoid a
        // second lock or an unbounded CAS retry inside the scheduler gate.
        let counter = if let Some(ns) = upper {
            self.maximum_upper_ns
                .store(self.maximum_upper_ns.load(Relaxed).max(ns), Relaxed);
            &self.measured
        } else {
            &self.unavailable
        };
        counter.store(counter.load(Relaxed).saturating_add(1), Relaxed);
        result
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.measured.load(Relaxed),
            self.unavailable.load(Relaxed),
            self.maximum_upper_ns.load(Relaxed),
        )
    }
}
