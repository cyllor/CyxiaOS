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
impl<const N: usize> Default for OutputQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}
/// Bounded FIFO of complete report payloads deferred while the sole CPU0
/// stream queue retained an unwritten frame suffix. The console owner admits
/// rows only at a frame boundary, so a report cannot be spliced into another
/// frame's bytes. The inbox owns no transport or sequence state; overflow is
/// counted so the owner can publish the loss instead of hiding it.
pub struct DeferredReports<const ROWS: usize, const BYTES: usize> {
    rows: [[u8; BYTES]; ROWS],
    lens: [u16; ROWS],
    head: usize,
    len: usize,
    dropped: u64,
}
impl<const ROWS: usize, const BYTES: usize> DeferredReports<ROWS, BYTES> {
    pub const fn new() -> Self {
        assert!(ROWS > 0 && BYTES > 0);
        assert!(BYTES <= u16::MAX as usize);
        Self {
            rows: [[0; BYTES]; ROWS],
            lens: [0; ROWS],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }
    pub fn pending(&self) -> usize {
        self.len
    }
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    /// Queue one already formatted payload. A payload that cannot fit is
    /// dropped and counted; earlier rows keep their order and custody.
    pub fn push(&mut self, payload: &[u8]) -> bool {
        if self.len == ROWS || payload.len() > BYTES {
            self.note_dropped();
            return false;
        }
        let tail = (self.head + self.len) % ROWS;
        self.rows[tail][..payload.len()].copy_from_slice(payload);
        self.lens[tail] = payload.len() as u16;
        self.len += 1;
        true
    }
    /// Pop the oldest queued payload. The caller copies it into a complete
    /// frame; an empty inbox returns `None` without consuming anything.
    pub fn pop(&mut self, out: &mut [u8; BYTES]) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let head = self.head;
        let len = usize::from(self.lens[head]);
        out[..len].copy_from_slice(&self.rows[head][..len]);
        self.head = (head + 1) % ROWS;
        self.len -= 1;
        Some(len)
    }
    /// Count a payload that could not be queued so the owner can report loss.
    pub fn note_dropped(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
    }
    /// Consume the number of reports dropped since the previous call.
    pub fn take_dropped(&mut self) -> u64 {
        core::mem::replace(&mut self.dropped, 0)
    }
}
impl<const ROWS: usize, const BYTES: usize> Default for DeferredReports<ROWS, BYTES> {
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
    #[test]
    fn deferred_reports_keep_fifo_order_across_wrap_and_preserve_loss_custody() {
        let mut inbox = DeferredReports::<3, 8>::new();
        assert_eq!(inbox.pending(), 0);
        assert!(inbox.push(b"one"));
        assert!(inbox.push(b"two"));
        assert!(inbox.push(b"three"));
        assert!(!inbox.push(b"four"));
        assert_eq!(inbox.pending(), 3);
        assert_eq!(inbox.dropped(), 1);
        let mut out = [0u8; 8];
        assert_eq!(inbox.pop(&mut out), Some(3));
        assert_eq!(&out[..3], b"one");
        assert!(inbox.push(b"next"));
        assert_eq!(inbox.pop(&mut out), Some(3));
        assert_eq!(&out[..3], b"two");
        assert_eq!(inbox.pop(&mut out), Some(5));
        assert_eq!(&out[..5], b"three");
        assert_eq!(inbox.pop(&mut out), Some(4));
        assert_eq!(&out[..4], b"next");
        assert_eq!(inbox.pop(&mut out), None);
        assert_eq!(inbox.take_dropped(), 1);
        assert_eq!(inbox.take_dropped(), 0);
    }
    #[test]
    fn deferred_reports_drop_oversize_payload_without_disturbing_earlier_rows() {
        let mut inbox = DeferredReports::<2, 4>::new();
        assert!(inbox.push(b"abcd"));
        assert!(!inbox.push(b"abcde"));
        assert_eq!(inbox.dropped(), 1);
        let mut out = [0u8; 4];
        assert_eq!(inbox.pop(&mut out), Some(4));
        assert_eq!(&out, b"abcd");
        assert!(inbox.pop(&mut out).is_none());
    }
    #[test]
    fn deferred_reports_note_extra_loss_and_remain_bounded() {
        let mut inbox = DeferredReports::<2, 4>::new();
        inbox.note_dropped();
        inbox.note_dropped();
        assert_eq!(inbox.dropped(), 2);
        assert_eq!(inbox.pending(), 0);
        let mut out = [0u8; 4];
        assert!(inbox.pop(&mut out).is_none());
    }
}
