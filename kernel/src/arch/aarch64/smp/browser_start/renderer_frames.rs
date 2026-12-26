//! Private 4 KiB frames shared by the Fusion renderer roots over time.
//! Owner zero is reserved for free frames. Slot IDs are never reused during
//! a session. The free list stores indices, never pointers in user memory.
pub(super) struct Frames<const N: usize> {
    owner: [u8; N],
    stack: [u32; N],
    used: usize,
    free: usize,
}

impl<const N: usize> Frames<N> {
    pub(super) const fn new() -> Self {
        assert!(N <= u32::MAX as usize);
        Self { owner: [0; N], stack: [0; N], used: 0, free: 0 }
    }
    pub(super) fn available(&self) -> usize {
        N - self.used + self.free
    }
    pub(super) fn owns(&self, id: u8, frame: usize) -> bool {
        id != 0 && frame < self.used && self.owner[frame] == id
    }
    pub(super) fn take(&mut self, id: u8) -> Option<usize> {
        if id == 0 || self.available() == 0 {
            return None;
        }
        let frame = if self.free != 0 {
            self.free -= 1;
            self.stack[self.free] as usize
        } else {
            self.used += 1;
            self.used - 1
        };
        assert_eq!(self.owner[frame], 0);
        self.owner[frame] = id;
        Some(frame)
    }
    pub(super) fn release(&mut self, id: u8, frame: usize, clear: impl FnOnce(usize)) -> bool {
        if !self.owns(id, frame) {
            return false;
        }
        clear(frame);
        self.owner[frame] = 0;
        self.stack[self.free] = frame as u32;
        self.free += 1;
        true
    }
    pub(super) fn retire(&mut self, id: u8, mut clear: impl FnMut(usize)) -> usize {
        let before = self.free;
        for frame in 0..self.used {
            if self.owns(id, frame) {
                self.release(id, frame, &mut clear);
            }
        }
        self.free - before
    }
}

#[cfg(test)]
mod tests {
    use super::Frames;

    #[test]
    fn uneven_demand_exhaustion_and_clean_handoff() {
        let mut pool = Frames::<5>::new();
        let mut bytes = [0u8; 5];
        assert_eq!(pool.take(0), None);
        for i in 0..4 {
            assert_eq!(pool.take(4), Some(i));
        }
        let last = pool.take(5).unwrap();
        assert_eq!(pool.available(), 0);
        assert_eq!(pool.take(4), None);
        bytes[2] = 99;
        assert!(!pool.release(5, 2, |_| panic!()));
        assert!(pool.release(4, 2, |i| bytes[i] = 0));
        assert!(!pool.release(4, 2, |_| panic!()));
        assert_eq!(pool.take(5), Some(2));
        assert_eq!(bytes[2], 0);
        assert!(pool.owns(5, last) && pool.owns(5, 2));
        assert!(!pool.owns(4, 2));
        assert_eq!(pool.retire(4, |_| {}), 3);
        assert_eq!(pool.retire(4, |_| panic!()), 0);
        assert_eq!(pool.available(), 3);
        assert!(pool.owns(5, last) && pool.owns(5, 2));
        assert_eq!(pool.retire(5, |_| {}), 2);
        assert_eq!(pool.available(), 5);
        assert!(!pool.release(4, 5, |_| panic!()));
        assert!(!pool.owns(0, 0));
    }

    #[test]
    fn indices_above_u16_are_distinct() {
        let mut pool = Frames::<65538>::new();
        for i in 0..65538 {
            assert_eq!(pool.take(7), Some(i));
        }
        assert!(pool.release(7, 65536, |_| {}));
        assert_eq!(pool.take(6), Some(65536));
        assert!(pool.owns(7, 0));
        assert!(pool.owns(6, 65536));
    }
}
