//! Only a failed, unpublished AF_UNIX stream pair can be replayed. Never
//! delay a permanent error, capability denial, or a thread holding a JIT writer.
#[derive(Default)]
pub(super) struct Retry(u8);
impl Retry {
    pub(super) const fn new() -> Self {
        Self(0)
    }
    pub(super) fn pending(&self) -> bool {
        self.0 != 0
    }
    pub(super) fn delay(
        &mut self,
        result: Result<u64, i64>,
        hz: u64,
        can_park: bool,
    ) -> Option<u64> {
        if !can_park || !matches!(result, Err(-11 | -12 | -28)) || self.0 >= 8 {
            self.0 = 0;
            return None;
        }
        let ms = 1u64 << self.0;
        self.0 += 1;
        Some(hz.saturating_mul(ms).div_ceil(1000).max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retries_yield_and_stop_at_budget() {
        let mut retry = Retry::new();
        for ms in [1, 2, 4, 8, 16, 32, 64, 128] {
            assert_eq!(retry.delay(Err(-11), 1_000_000, true), Some(ms * 1000));
        }
        assert_eq!(retry.delay(Err(-11), 1_000_000, true), None);
        assert_eq!(retry.delay(Err(-12), 1, true), Some(1));
        assert_eq!(retry.delay(Ok(0), 1, true), None);
        assert_eq!(retry.delay(Err(-28), 1000, true), Some(1));
        assert!(retry.pending());
        assert_eq!(retry.delay(Err(-11), 1000, false), None);
        assert!(!retry.pending());
        for errno in [-1, -13, -14, -22, -95] {
            assert_eq!(retry.delay(Err(errno), 1000, true), None);
        }
    }
}
