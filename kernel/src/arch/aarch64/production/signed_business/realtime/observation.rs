//! Bounded, passive observations for the normal signed RT execution path.
//!
//! One serialized producer owns each job stream and the boot console owner is
//! its sole consumer. No allocation, retry loop, resource grant or audit ACK
//! is performed here. Output admission is the only observation retirement
//! point. Dropped observations never change scheduler or completion facts.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// First nominal release not yet observed, in the former last-release word.
/// The scheduler gate serializes activation and all producer observations.
/// This is only a trace cursor. A dropped event advances it just like an
/// admitted one and is accounted by the queue's normal sticky loss counter.
pub(super) struct ReleaseCursor(AtomicU64);

impl ReleaseCursor {
    pub(super) const fn new() -> Self {
        Self(AtomicU64::new(u64::MAX))
    }

    pub(super) fn admit(&self, anchor: u64) {
        self.0.store(anchor, Ordering::Relaxed);
    }

    /// A scheduler refresh may skip many periods without issuing a grant.
    /// A completed job retains its old nominal time, so only an unfinished
    /// job marks the upper bound of the skipped interval before dispatch.
    pub(super) fn missed(
        &self,
        total: u64,
        period: u64,
        next: u64,
        nominal: Option<u64>,
        completed: bool,
    ) -> Option<(u64, u64)> {
        if total == 0 || period == 0 {
            return None;
        }
        let first = self.0.load(Ordering::Relaxed);
        let end = nominal.filter(|_| !completed).unwrap_or(next);
        let elapsed = end.checked_sub(first)?;
        if elapsed == 0 || !elapsed.is_multiple_of(period) {
            return None;
        }
        let count = elapsed / period;
        if count > total {
            return None;
        }
        self.0.store(end, Ordering::Relaxed);
        Some((first, count))
    }

    pub(super) fn released(&self, nominal: u64, next: u64) -> bool {
        if self.0.load(Ordering::Relaxed) != nominal || next <= nominal {
            return false;
        }
        self.0.store(next, Ordering::Relaxed);
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Event {
    pub kind: u64,
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

impl Event {
    const EMPTY: Self = Self {
        kind: 0,
        a: 0,
        b: 0,
        c: 0,
    };
}

pub(super) struct Trace<const N: usize> {
    events: UnsafeCell<[Event; N]>,
    written: AtomicUsize,
    read: AtomicUsize,
    lost: AtomicU64,
    reported_loss: AtomicU64,
    last_was_loss: AtomicBool,
}

// The only operations touching non-atomic slots are unsafe and require one
// non-reentrant producer and one non-reentrant consumer. The public-to-parent
// status query touches atomics only. Publication and retirement use the two
// matching Release/Acquire edges before either side may reuse a slot.
unsafe impl<const N: usize> Sync for Trace<N> {}

impl<const N: usize> Trace<N> {
    pub(super) const fn new() -> Self {
        assert!(N > 0);
        Self {
            events: UnsafeCell::new([Event::EMPTY; N]),
            written: AtomicUsize::new(0),
            read: AtomicUsize::new(0),
            lost: AtomicU64::new(0),
            reported_loss: AtomicU64::new(0),
            last_was_loss: AtomicBool::new(false),
        }
    }

    /// # Safety
    /// Only one non-reentrant producer may publish at a time. When the
    /// producer moves between CPUs, the previous push must happen before
    /// the next via the scheduler gate. IRQs may not publish here.
    pub(super) unsafe fn push(&self, event: Event) {
        let written = self.written.load(Ordering::Relaxed);
        let read = self.read.load(Ordering::Acquire);
        let next = written.checked_add(1);
        if next.is_none() || written.saturating_sub(read) >= N {
            // The producer alone writes this counter. Saturation is sticky:
            // a finite counter must never wrap into an apparent loss-free run.
            let lost = self.lost.load(Ordering::Relaxed);
            self.lost.store(lost.saturating_add(1), Ordering::Relaxed);
            return;
        }
        // SAFETY: the sole producer owns this unpublished slot; the consumer
        // released the preceding occupant before read advanced past it.
        unsafe {
            (*self.events.get())[written % N] = event;
        }
        self.written.store(next.unwrap(), Ordering::Release);
    }

    pub(super) fn pending(&self) -> bool {
        self.read.load(Ordering::Relaxed) != self.written.load(Ordering::Acquire)
            || self.lost.load(Ordering::Relaxed) != self.reported_loss.load(Ordering::Relaxed)
    }

    /// Try one output admission. A failed sink leaves both the record and the
    /// observed loss watermark untouched. Continuous overflow gets at most one
    /// loss report between retained records, so it cannot keep a full ring full.
    ///
    /// # Safety
    /// Only the queue's single, non-reentrant consumer may call this method.
    /// `sink` must not recursively consume this queue. It must admit the whole
    /// observation on Ok, or admit none of it on Err.
    pub(super) unsafe fn try_deliver<E>(
        &self,
        source: usize,
        sink: impl FnOnce(Event) -> Result<(), E>,
    ) -> Result<bool, E> {
        let read = self.read.load(Ordering::Relaxed);
        let written = self.written.load(Ordering::Acquire);
        let lost = self.lost.load(Ordering::Relaxed);
        let loss_pending = lost != self.reported_loss.load(Ordering::Relaxed);
        if read == written && !loss_pending {
            return Ok(false);
        }
        let report_loss =
            loss_pending && (read == written || !self.last_was_loss.load(Ordering::Relaxed));
        let event = if report_loss {
            Event {
                kind: 8,
                a: source as u64,
                b: lost,
                // A saturated count means at least this many events were lost.
                c: u64::from(lost == u64::MAX),
            }
        } else {
            // SAFETY: this published slot remains immutable until the consumer
            // releases it below, after the sink accepted its copy.
            unsafe { (*self.events.get())[read % N] }
        };
        sink(event)?;
        if report_loss {
            self.reported_loss.store(lost, Ordering::Relaxed);
        } else {
            // read < written <= usize::MAX, so the increment cannot wrap.
            self.read.store(read + 1, Ordering::Release);
        }
        self.last_was_loss.store(report_loss, Ordering::Relaxed);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{sync::Arc, thread, vec::Vec};

    fn record(value: u64) -> Event {
        Event {
            kind: 5,
            a: 1,
            b: value,
            c: !value,
        }
    }

    fn take<const N: usize>(queue: &Trace<N>) -> Option<Event> {
        let mut value = None;
        // SAFETY: each test has one consumer; the closure cannot reenter it.
        unsafe {
            queue
                .try_deliver(1, |event| {
                    value = Some(event);
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
        value
    }

    #[test]
    fn loss_saturates_and_failed_output_does_not_acknowledge_it() {
        let queue = Trace::<1>::new();
        queue.lost.store(u64::MAX - 1, Ordering::Relaxed);
        // SAFETY: this thread is the only producer.
        unsafe {
            queue.push(record(10));
            queue.push(record(11));
            queue.push(record(12));
            assert_eq!(queue.try_deliver(1, |_| Err::<(), _>(7)), Err(7));
        }
        assert_eq!(queue.lost.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(queue.reported_loss.load(Ordering::Relaxed), 0);
        let loss = take(&queue).unwrap();
        assert_eq!((loss.kind, loss.b, loss.c), (8, u64::MAX, 1));
        assert_eq!(take(&queue), Some(record(10)));
        assert_eq!(take(&queue), None);
    }

    #[test]
    fn exhausted_sequence_never_reuses_an_old_position() {
        let queue = Trace::<1>::new();
        queue.written.store(usize::MAX, Ordering::Relaxed);
        queue.read.store(usize::MAX, Ordering::Relaxed);
        // SAFETY: this thread is the only producer.
        unsafe { queue.push(record(1)) };
        assert_eq!(queue.written.load(Ordering::Relaxed), usize::MAX);
        assert_eq!(take(&queue).unwrap().kind, 8);
        assert!(!queue.pending());
    }

    #[test]
    fn concurrent_publication_preserves_record_identity_and_loss_balance() {
        const COUNT: u64 = 40_000;
        let queue = Arc::new(Trace::<8>::new());
        let done = Arc::new(AtomicBool::new(false));
        let producer = Arc::clone(&queue);
        let completed = Arc::clone(&done);
        let writer = thread::spawn(move || {
            for value in 0..COUNT {
                // SAFETY: this spawned thread is the only producer.
                unsafe { producer.push(record(value)) };
            }
            completed.store(true, Ordering::Release);
        });
        let mut records = Vec::new();
        let mut lost = 0;
        loop {
            if let Some(event) = take(&queue) {
                if event.kind == 8 {
                    assert!(event.b >= lost);
                    lost = event.b;
                } else {
                    assert_eq!(event.c, !event.b);
                    assert!(records.last().is_none_or(|last| event.b > *last));
                    records.push(event.b);
                }
            } else if done.load(Ordering::Acquire) && !queue.pending() {
                break;
            } else {
                thread::yield_now();
            }
        }
        writer.join().unwrap();
        assert_eq!(records.len() as u64 + lost, COUNT);
    }
}
