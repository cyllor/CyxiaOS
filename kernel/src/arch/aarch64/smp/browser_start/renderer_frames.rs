//! One frame ledger for all browser roots. A VM slot may be reused only
//! after its old generation's private frames have been scrubbed and retired.
//! The free list contains indices, never links stored in user-visible pages.

const OWNED: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Lease {
    pub(super) slot: usize,
    generation: u64,
}

pub(super) struct Frames<const N: usize, const ROOTS: usize> {
    // High bit set: exclusive owner slot. Otherwise the one-based index
    // of the next clean frame, or zero at the end of the free list.
    tags: [u32; N],
    head: u32,
    used: usize,
    free: usize,
    // Odd while active, even after a complete retirement. Generation
    // protection costs one word per VM rather than one word per frame.
    generations: [u64; ROOTS],
}

impl<const N: usize, const ROOTS: usize> Frames<N, ROOTS> {
    pub(super) const fn new() -> Self {
        assert!(N < OWNED as usize && ROOTS <= OWNED as usize);
        Self {
            tags: [0; N],
            head: 0,
            used: 0,
            free: 0,
            generations: [0; ROOTS],
        }
    }

    pub(super) fn available(&self) -> usize {
        N - self.used + self.free
    }

    pub(super) fn bind(&mut self, slot: usize) -> Option<Lease> {
        let last = self.generations.get_mut(slot)?;
        // Leave room for retirement. An exhausted generation never wraps.
        if *last & 1 != 0 || last.checked_add(2).is_none() {
            return None;
        }
        *last += 1;
        Some(Lease {
            slot,
            generation: *last,
        })
    }

    fn active(&self, owner: Lease) -> bool {
        self.generations[owner.slot] == owner.generation && owner.generation & 1 != 0
    }

    pub(super) fn owns(&self, owner: Lease, frame: usize) -> bool {
        self.active(owner) && frame < self.used && self.tags[frame] == (OWNED | owner.slot as u32)
    }

    pub(super) fn take(&mut self, owner: Lease, init: impl FnOnce(usize)) -> Option<usize> {
        if !self.active(owner) {
            return None;
        }
        let frame = if self.head != 0 {
            let frame = self.head as usize - 1;
            assert!(frame < self.used && self.tags[frame] & OWNED == 0);
            self.head = self.tags[frame];
            self.free -= 1;
            frame
        } else {
            if self.used == N {
                return None;
            }
            // First touch may contain firmware bytes. Recycled frames have
            // already been scrubbed under their old owner's authority.
            init(self.used);
            self.used += 1;
            self.used - 1
        };
        self.tags[frame] = OWNED | owner.slot as u32;
        Some(frame)
    }

    pub(super) fn release(
        &mut self,
        owner: Lease,
        frame: usize,
        clear: impl FnOnce(usize),
    ) -> bool {
        if !self.owns(owner, frame) {
            return false;
        }
        clear(frame);
        self.tags[frame] = self.head;
        self.head = frame as u32 + 1;
        self.free += 1;
        true
    }

    // Walk only the ledger's touched prefix. This includes frames retained
    // by a failed construction even if no leaf was published for them.
    pub(super) fn retire(&mut self, owner: Lease, mut clear: impl FnMut(usize)) -> Option<usize> {
        if !self.active(owner) {
            return None;
        }
        let before = self.free;
        for frame in 0..self.used {
            if self.tags[frame] == (OWNED | owner.slot as u32) {
                assert!(self.release(owner, frame, &mut clear));
            }
        }
        self.generations[owner.slot] += 1;
        Some(self.free - before)
    }
}

#[cfg(test)]
mod tests {
    use super::Frames;

    #[test]
    fn uneven_demand_exhaustion_and_clean_handoff() {
        let mut pool = Frames::<5, 3>::new();
        let mut bytes = [99u8; 5];
        let first = pool.bind(0).unwrap();
        let second = pool.bind(1).unwrap();
        assert_eq!(pool.bind(0), None);
        assert_eq!(pool.bind(3), None);
        for i in 0..4 {
            assert_eq!(pool.take(first, |i| bytes[i] = 0), Some(i));
        }
        let last = pool.take(second, |i| bytes[i] = 0).unwrap();
        assert_eq!(bytes, [0; 5]);
        assert_eq!(pool.available(), 0);
        assert_eq!(pool.take(first, |_| panic!()), None);
        bytes[2] = 99;
        assert!(!pool.release(second, 2, |_| panic!()));
        assert!(pool.release(first, 2, |i| bytes[i] = 0));
        assert!(!pool.release(first, 2, |_| panic!()));
        assert_eq!(pool.take(second, |_| panic!()), Some(2));
        assert_eq!(bytes[2], 0);
        assert!(pool.owns(second, last) && pool.owns(second, 2));
        assert!(!pool.owns(first, 2));
        assert_eq!(pool.retire(first, |_| {}), Some(3));
        assert_eq!(pool.retire(first, |_| panic!()), None);
        assert_eq!(pool.available(), 3);
        assert!(pool.owns(second, last) && pool.owns(second, 2));
        assert_eq!(pool.retire(second, |_| {}), Some(2));
        assert_eq!(pool.available(), 5);
    }

    #[test]
    fn stale_generation_cannot_claim_or_revoke_a_reused_slot() {
        let mut pool = Frames::<1, 1>::new();
        let mut old = pool.bind(0).unwrap();
        assert_eq!(pool.take(old, |_| {}), Some(0));
        for _ in 0..1024 {
            assert_eq!(pool.retire(old, |_| {}), Some(1));
            let current = pool.bind(0).unwrap();
            assert_ne!(current, old);
            assert_eq!(pool.take(old, |_| panic!()), None);
            assert_eq!(pool.take(current, |_| panic!()), Some(0));
            assert!(!pool.owns(old, 0));
            assert!(!pool.release(old, 0, |_| panic!()));
            assert_eq!(pool.retire(old, |_| panic!()), None);
            assert!(pool.owns(current, 0));
            old = current;
        }
        pool.retire(old, |_| {}).unwrap();
        pool.generations[0] = u64::MAX - 1;
        assert_eq!(pool.bind(0), None);
    }

    #[test]
    fn indices_above_u16_are_distinct() {
        let mut pool = Frames::<65538, 2>::new();
        let first = pool.bind(0).unwrap();
        let second = pool.bind(1).unwrap();
        for i in 0..65538 {
            assert_eq!(pool.take(first, |_| {}), Some(i));
        }
        assert!(pool.release(first, 65536, |_| {}));
        assert_eq!(pool.take(second, |_| panic!()), Some(65536));
        assert!(pool.owns(first, 0));
        assert!(pool.owns(second, 65536));
    }
}
