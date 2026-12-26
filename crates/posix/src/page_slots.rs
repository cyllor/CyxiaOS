//! Lowest-free physical slot selection shared by private VM and memfd.
//! Each owner keeps a separate bitmap and serializes selection through commit.
use crate::Errno;

pub(crate) const BITS: usize = u64::BITS as usize;

#[cfg_attr(test, derive(Clone, Debug, PartialEq, Eq))]
pub(crate) struct PageSlots<const WORDS: usize> {
    used: [u64; WORDS],
    // Every earlier word is full. Release can reopen any word.
    first: usize,
}

impl<const WORDS: usize> PageSlots<WORDS> {
    pub(crate) const fn new() -> Self {
        assert!(WORDS * BITS <= u16::MAX as usize);
        Self {
            used: [0; WORDS],
            first: 0,
        }
    }

    // Selection only fills scratch. A failed preflight (including a memfd
    // block directory reservation) must not consume any physical slots.
    pub(crate) fn select(&self, limit: usize, out: &mut [u16]) -> Result<(), Errno> {
        debug_assert!(!out.is_empty() && limit <= WORDS * BITS);
        let mut selected = 0;
        for word in self.first..limit.div_ceil(BITS) {
            let mut free = !self.used[word];
            while free != 0 {
                let slot = word * BITS + free.trailing_zeros() as usize;
                if slot >= limit {
                    return Err(Errno::Nomem);
                }
                out[selected] = slot as u16;
                selected += 1;
                if selected == out.len() {
                    return Ok(());
                }
                free &= free - 1;
            }
        }
        Err(Errno::Nomem)
    }

    /// Commit exactly the sorted, nonempty selection from the same transaction.
    pub(crate) fn commit(&mut self, slots: &[u16]) {
        for &slot in slots {
            let slot = usize::from(slot);
            self.used[slot / BITS] |= 1 << (slot % BITS);
        }
        let last = usize::from(slots[slots.len() - 1]) / BITS;
        self.first = last + usize::from(self.used[last] == u64::MAX);
    }

    pub(crate) fn release(&mut self, slots: &[u16]) {
        for &slot in slots {
            let slot = usize::from(slot);
            let word = slot / BITS;
            self.used[word] &= !(1 << (slot % BITS));
            self.first = self.first.min(word);
        }
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, slot: usize) -> bool {
        self.used[slot / BITS] & (1 << (slot % BITS)) != 0
    }
}
