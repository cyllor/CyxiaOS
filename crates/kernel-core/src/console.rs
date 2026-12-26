//! Bounded framed writes. Retrying is legal only before any frame byte was accepted.
use cyxia_contracts::{ConsoleOps, PlatformError, transport};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitError {
    Again,
    Failed(usize),
    Invalid,
}
pub fn write_frame(
    console: &mut impl ConsoleOps,
    session: u64,
    sequence: u64,
    payload: &[u8],
) -> Result<usize, TransmitError> {
    let mut frame = [0u8; 128];
    let n = transport::encode(session, sequence, payload, &mut frame)
        .map_err(|_| TransmitError::Invalid)?;
    let mut written = 0;
    for chunk in frame[..n].chunks(64) {
        match console.try_write(chunk) {
            Ok(count) if count == chunk.len() => written += count,
            Ok(0) | Err(PlatformError::Again) if written == 0 => return Err(TransmitError::Again),
            Ok(count) if count <= chunk.len() => {
                return Err(TransmitError::Failed(written + count));
            }
            _ => return Err(TransmitError::Failed(written)),
        }
    }
    Ok(written)
}

/// CPU-owned raw stream queue. Admission is atomic; drain retains the exact
/// unwritten suffix across short writes and Again, without replaying a prefix.
pub struct OutputQueue<const N: usize> {
    bytes: [u8; N],
    head: usize,
    len: usize,
}
impl<const N: usize> OutputQueue<N> {
    pub const fn new() -> Self {
        assert!(N > 0);
        Self {
            bytes: [0; N],
            head: 0,
            len: 0,
        }
    }
    pub fn pending(&self) -> usize {
        self.len
    }
    pub fn enqueue(&mut self, bytes: &[u8]) -> Result<(), PlatformError> {
        if bytes.len() > N - self.len {
            return Err(PlatformError::Again);
        }
        // One wrap calculation and at most two contiguous copies. Capacity
        // is checked before either copy, so rejected admission has no effect.
        let tail = (self.head + self.len) % N;
        let first = bytes.len().min(N - tail);
        self.bytes[tail..tail + first].copy_from_slice(&bytes[..first]);
        self.bytes[..bytes.len() - first].copy_from_slice(&bytes[first..]);
        self.len += bytes.len();
        Ok(())
    }
    pub fn drain(
        &mut self,
        console: &mut impl ConsoleOps,
        budget: usize,
    ) -> Result<usize, PlatformError> {
        let mut done = 0;
        while self.len != 0 && done < budget {
            let count = self.len.min(N - self.head).min(budget - done).min(64);
            match console.try_write(&self.bytes[self.head..self.head + count]) {
                Ok(0) | Err(PlatformError::Again) => break,
                Ok(n) if n <= count => {
                    self.head = (self.head + n) % N;
                    self.len -= n;
                    done += n;
                }
                Ok(_) => return Err(PlatformError::Invalid),
                Err(error) => return Err(error),
            }
        }
        Ok(done)
    }
}
/// Best-effort terminal drain of an already queued, exclusively owned stream.
/// This is not a delivery receipt or WCET bound. Stop on fatal error, two
/// consecutive no-progress turns, an invalid/regressed clock or the caller's
/// finite deadline. Each actual drain is bounded to one existing 64-byte turn.
pub fn drain_terminal_diagnostics(
    initial: usize,
    time_budget_ns: u64,
    mut now_ns: impl FnMut() -> u64,
    mut drain: impl FnMut(usize) -> Result<usize, PlatformError>,
    mut idle_until: impl FnMut(u64) -> bool,
) {
    const IDLE_NS: u64 = 1_000_000;
    let mut remaining = initial;
    let mut prior = now_ns();
    let Some(stop) = prior.checked_add(time_budget_ns) else {
        return;
    };
    let mut stalled = false;
    for _ in 0..initial.saturating_mul(2) {
        let now = now_ns();
        if now < prior || now >= stop || remaining == 0 {
            break;
        }
        prior = now;
        let turn = remaining.min(64);
        match drain(turn) {
            Ok(0) if stalled => break,
            Ok(0) => stalled = true,
            Ok(n) if n <= turn => {
                remaining -= n;
                stalled = false;
            }
            _ => break,
        }
        if remaining == 0 {
            break;
        }
        let now = now_ns();
        if now < prior || now >= stop {
            break;
        }
        prior = now;
        let Some(deadline) = now.checked_add(IDLE_NS) else {
            break;
        };
        if !idle_until(deadline.min(stop)) {
            break;
        }
    }
}

impl<const N: usize> Default for OutputQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    struct Console {
        calls: usize,
        mode: u8,
        bytes: std::vec::Vec<u8>,
    }
    impl ConsoleOps for Console {
        fn try_write(&mut self, data: &[u8]) -> Result<usize, PlatformError> {
            self.calls += 1;
            if (self.mode == 0 && self.calls == 1) || (self.mode == 1 && self.calls == 2) {
                return Err(PlatformError::Again);
            }
            let n = if self.mode == 2 { 3 } else { data.len() };
            self.bytes.extend_from_slice(&data[..n]);
            Ok(n)
        }
    }
    #[test]
    fn queued_stream_keeps_partial_tail_across_again_and_wrap_without_duplication() {
        struct Short {
            calls: usize,
            bytes: std::vec::Vec<u8>,
        }
        impl ConsoleOps for Short {
            fn try_write(&mut self, data: &[u8]) -> Result<usize, PlatformError> {
                self.calls += 1;
                if self.calls % 3 == 0 {
                    return Err(PlatformError::Again);
                }
                let n = data.len().min(3);
                self.bytes.extend_from_slice(&data[..n]);
                Ok(n)
            }
        }
        let mut queue = OutputQueue::<16>::new();
        let mut c = Short {
            calls: 0,
            bytes: std::vec::Vec::new(),
        };
        queue.enqueue(b"abcdefghij").unwrap();
        assert_eq!(queue.drain(&mut c, 5), Ok(5));
        assert_eq!(queue.pending(), 5);
        assert_eq!(queue.enqueue(b"012345678901"), Err(PlatformError::Again));
        assert_eq!(queue.pending(), 5);
        queue.enqueue(b"klmnopqrst").unwrap();
        for _ in 0..32 {
            queue.drain(&mut c, 4).unwrap();
        }
        assert_eq!(queue.pending(), 0);
        assert_eq!(c.bytes, b"abcdefghijklmnopqrst");
    }
    #[test]
    fn terminal_drain_keeps_fifo_and_bounds_no_progress() {
        use core::cell::Cell;
        struct Scripted {
            writes: std::collections::VecDeque<Result<usize, PlatformError>>,
            sent: std::vec::Vec<u8>,
        }
        impl ConsoleOps for Scripted {
            fn try_write(&mut self, data: &[u8]) -> Result<usize, PlatformError> {
                let n = self.writes.pop_front().unwrap_or(Ok(0))?.min(data.len());
                self.sent.extend_from_slice(&data[..n]);
                Ok(n)
            }
        }
        for (script, budget, sent) in [
            (
                std::vec![Ok(2), Err(PlatformError::Again), Ok(0), Ok(4)],
                9_000_000,
                6,
            ),
            (std::vec![Ok(2), Ok(0), Ok(0), Ok(0), Ok(4)], 9_000_000, 2),
            (std::vec![Err(PlatformError::Invalid), Ok(6)], 9_000_000, 0),
            (
                std::vec![Ok(2), Err(PlatformError::Again), Ok(4)],
                1_000_000,
                2,
            ),
        ] {
            let mut queue = OutputQueue::<8>::new();
            queue.enqueue(b"abcdef").unwrap();
            let mut serial = Scripted {
                writes: script.into(),
                sent: std::vec::Vec::new(),
            };
            let clock = Cell::new(0);
            drain_terminal_diagnostics(
                queue.pending(),
                budget,
                || clock.get(),
                |turn| queue.drain(&mut serial, turn),
                |deadline| {
                    clock.set(deadline);
                    true
                },
            );
            assert_eq!(serial.sent, b"abcdef"[..sent]);
            assert_eq!(queue.pending(), 6 - sent);
        }
    }

    #[test]
    fn terminal_drain_stops_on_clock_regression_idle_error_and_empty_queue() {
        use core::cell::Cell;
        let calls = Cell::new(0);
        drain_terminal_diagnostics(
            0,
            10_000_000,
            || 0,
            |_| panic!("empty queue must not drain"),
            |_| panic!("empty queue must not idle"),
        );
        let clock = Cell::new(1);
        drain_terminal_diagnostics(
            4,
            10_000_000,
            || clock.get(),
            |_| {
                calls.set(calls.get() + 1);
                Ok(1)
            },
            |_| {
                clock.set(0);
                true
            },
        );
        assert_eq!(calls.get(), 1);
        calls.set(0);
        drain_terminal_diagnostics(
            4,
            10_000_000,
            || 0,
            |_| {
                calls.set(calls.get() + 1);
                Ok(0)
            },
            |_| false,
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn queued_stream_zero_budget_and_zero_progress_do_not_consume_data() {
        struct Busy;
        impl ConsoleOps for Busy {
            fn try_write(&mut self, _: &[u8]) -> Result<usize, PlatformError> {
                Ok(0)
            }
        }
        let mut queue = OutputQueue::<4>::new();
        queue.enqueue(b"full").unwrap();
        assert_eq!(queue.drain(&mut Busy, 0), Ok(0));
        assert_eq!(queue.drain(&mut Busy, 100), Ok(0));
        assert_eq!(queue.pending(), 4);
        assert_eq!(queue.enqueue(b"x"), Err(PlatformError::Again));
    }
    #[test]
    fn enqueue_matches_fifo_for_all_small_non_power_of_two_wrap_states() {
        const N: usize = 5;
        for head in 0..N {
            for len in 0..=N {
                for extra in 0..=N + 1 {
                    let mut queue = OutputQueue::<N>::new();
                    let mut c = Console {
                        calls: 0,
                        mode: 3,
                        bytes: std::vec::Vec::new(),
                    };
                    queue.enqueue(&[0; N][..head]).unwrap();
                    assert_eq!(queue.drain(&mut c, head), Ok(head));
                    c.bytes.clear();
                    let prefix = &b"abcde"[..len];
                    let incoming = &b"UVWXYZ"[..extra];
                    queue.enqueue(prefix).unwrap();
                    let mut expected = std::vec::Vec::from(prefix);
                    if extra <= N - len {
                        assert_eq!(queue.enqueue(incoming), Ok(()));
                        expected.extend_from_slice(incoming);
                    } else {
                        assert_eq!(queue.enqueue(incoming), Err(PlatformError::Again));
                    }
                    assert_eq!(queue.pending(), expected.len());
                    assert_eq!(queue.drain(&mut c, N), Ok(expected.len()));
                    assert_eq!(c.bytes, expected);
                    assert_eq!(queue.pending(), 0);
                }
            }
        }
    }

    #[test]
    fn one_byte_ring_keeps_empty_and_full_admission_distinct() {
        let mut queue = OutputQueue::<1>::new();
        let mut c = Console {
            calls: 0,
            mode: 3,
            bytes: std::vec::Vec::new(),
        };
        queue.enqueue(b"a").unwrap();
        assert_eq!(queue.enqueue(b""), Ok(()));
        assert_eq!(queue.enqueue(b"b"), Err(PlatformError::Again));
        assert_eq!(queue.drain(&mut c, 1), Ok(1));
        queue.enqueue(b"b").unwrap();
        assert_eq!(queue.drain(&mut c, 1), Ok(1));
        assert_eq!(c.bytes, b"ab");
    }

    #[test]
    fn zero_progress_can_retry_same_sequence_without_corrupting_frame() {
        let mut c = Console {
            calls: 0,
            mode: 0,
            bytes: std::vec::Vec::new(),
        };
        assert_eq!(
            write_frame(&mut c, 1, 7, b"test"),
            Err(TransmitError::Again)
        );
        assert!(c.bytes.is_empty());
        let n = write_frame(&mut c, 1, 7, b"test").unwrap();
        let mut expected = [0; 128];
        let length = transport::encode(1, 7, b"test", &mut expected).unwrap();
        assert_eq!(n, length);
        assert_eq!(c.bytes, &expected[..length]);
    }
    #[test]
    fn partial_frame_is_terminal_not_retryable() {
        let mut c = Console {
            calls: 0,
            mode: 1,
            bytes: std::vec::Vec::new(),
        };
        assert_eq!(
            write_frame(&mut c, 1, 1, &[1; 96]),
            Err(TransmitError::Failed(64))
        );
        let mut c = Console {
            calls: 0,
            mode: 2,
            bytes: std::vec::Vec::new(),
        };
        assert_eq!(
            write_frame(&mut c, 1, 1, b"hello"),
            Err(TransmitError::Failed(3))
        );
    }
}
