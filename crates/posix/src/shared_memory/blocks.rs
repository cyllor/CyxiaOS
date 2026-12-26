//! Pool page indices so an empty memfd does not reserve an entire page list.
use super::{BACKING_PAGES, Errno, NONE, OBJECTS};

pub(super) const BLOCK: usize = 64;
// At most one partial block per live object. All full blocks together
// cover at most BACKING_PAGES, even with every mapping pinned.
const COUNT: usize = BACKING_PAGES / BLOCK + OBJECTS;
const _: () = assert!(COUNT <= NONE as usize && BACKING_PAGES <= NONE as usize);

pub(super) struct Blocks {
    data: [[u16; BLOCK]; COUNT],
    free: [u16; COUNT],
    count: usize,
}

impl Blocks {
    pub(super) const fn new() -> Self {
        let mut free = [0; COUNT];
        let mut i = 0;
        while i < COUNT {
            free[i] = i as u16;
            i += 1;
        }
        Self {
            data: [[NONE; BLOCK]; COUNT],
            free,
            count: COUNT,
        }
    }

    pub(super) fn get(&self, dir: &[u16], index: usize) -> Option<u16> {
        let id = *dir.get(index / BLOCK)?;
        Some(self.data.get(usize::from(id))?[index % BLOCK])
    }

    pub(super) fn append(
        &mut self,
        dir: &mut [u16],
        old: usize,
        slots: &[u16],
    ) -> Result<(), Errno> {
        let end = (old + slots.len()).div_ceil(BLOCK);
        if end > dir.len() || end - old.div_ceil(BLOCK) > self.count {
            return Err(Errno::Nomem);
        }
        for (offset, slot) in slots.iter().enumerate() {
            let index = old + offset;
            let id = &mut dir[index / BLOCK];
            if index.is_multiple_of(BLOCK) {
                debug_assert_eq!(*id, NONE);
                self.count -= 1;
                *id = self.free[self.count];
            }
            self.data[usize::from(*id)][index % BLOCK] = *slot;
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, dir: &mut [u16], first: usize, out: &mut [u16]) {
        // Walk backwards so the first entry of a block is removed last.
        for (offset, slot) in out.iter_mut().enumerate().rev() {
            let index = first + offset;
            let id = &mut dir[index / BLOCK];
            *slot = core::mem::replace(&mut self.data[usize::from(*id)][index % BLOCK], NONE);
            if index.is_multiple_of(BLOCK) {
                self.free[self.count] = core::mem::replace(id, NONE);
                self.count += 1;
            }
        }
    }
}
