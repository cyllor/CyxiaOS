//! Each owner session has its own request sequence. Full Chrome allocates
//! numbers in several threads before entering the kernel. Permit bounded
//! reordering there, while rejecting duplicates and expired numbers.
#[derive(Default)]
pub(super) struct Sequence {
    high: u64,
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    used: u128,
}
impl Sequence {
    pub(super) fn fresh(&self, seq: u64) -> bool {
        if seq > self.high {
            return true;
        }
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        {
            let age = self.high - seq;
            seq != 0 && age < 128 && self.used & (1u128 << age) == 0
        }
        #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
        { false }
    }
    // Call only at commit, following validation of the whole request.
    pub(super) fn record(&mut self, seq: u64) {
        debug_assert!(self.fresh(seq));
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        {
            if seq > self.high {
                let delta = seq - self.high;
                self.used = if delta < 128 {self.used << delta} else {0};
            }
            self.used |= 1u128 << self.high.saturating_sub(seq);
        }
        self.high = self.high.max(seq);
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn inherit(&mut self, seq: u64) {
        self.high = seq;
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        { self.used = u128::MAX; }
    }
}
