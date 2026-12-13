//! Publication state belongs to one non-migrating Vm. The CPU0 dispatcher
//! selects only the writer until End. Never recycle a published object while
//! the process can hold a return address or an external reference to it.
use super::super::owner::memory_owner::Request;

const OBJECTS: usize = 512;
type Result<T> = core::result::Result<T, i64>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Ordinary,
    Guard,
    Private,
    Sealed,
    FutureCode,
    Managed,
}

#[derive(Clone, Copy)]
struct Object {
    lo: u64,
    hi: u64,
    generation: u64,
    published: bool,
}

pub(super) struct Publication {
    pub(super) writer: Option<u64>,
    ticket: [u64; 3],
    generation: u64,
    objects: [Option<Object>; OBJECTS],
}

impl Publication {
    pub(super) const fn empty() -> Self {
        Self {
            writer: None,
            ticket: [0; 3],
            generation: 0,
            objects: [None; OBJECTS],
        }
    }
    pub(super) fn allows(&self, tid: u64, q: Request) -> bool {
        self.ticket == q.ticket
            && self.writer.is_none_or(|id| id == tid)
            && (self.writer.is_none() || q.ticket[2] == q.session)
    }
    pub(super) fn begin(&mut self, tid: u64, q: Request) -> Result<[u64; 3]> {
        if self.writer.is_some() || !self.allows(tid, q) || q.seq == 0 || q.session == 0 {
            return Err(-13);
        }
        self.generation = self.generation.checked_add(1).ok_or(-75i64)?;
        self.ticket = [q.seq, self.generation, q.session];
        self.writer = Some(tid);
        Ok(self.ticket)
    }
    pub(super) fn end(&mut self) {
        for object in self.objects.iter_mut().flatten() {
            object.published = true;
        }
        self.writer = None;
        self.ticket = [0; 3];
    }
    pub(super) fn overlaps(&self, lo: u64, hi: u64) -> bool {
        self.objects
            .iter()
            .flatten()
            .any(|o| lo < o.hi && o.lo < hi)
    }
    pub(super) fn register(&mut self, lo: u64, hi: u64) -> Result<()> {
        if lo >= hi || self.overlaps(lo, hi) {
            return Err(-13);
        }
        let entry = self
            .objects
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(-28i64)?;
        self.generation = self.generation.checked_add(1).ok_or(-75i64)?;
        *entry = Some(Object {
            lo,
            hi,
            generation: self.generation,
            published: false,
        });
        Ok(())
    }
    pub(super) fn retire(&mut self, lo: u64, hi: u64, exact: bool) -> Result<()> {
        let mut found = false;
        for o in self
            .objects
            .iter()
            .flatten()
            .filter(|o| o.lo < hi && lo < o.hi)
        {
            if o.lo < lo || o.hi > hi || (exact && (o.lo, o.hi) != (lo, hi)) || o.generation == 0 {
                return Err(-13);
            }
            // No receipt proving all references gone exists in the trial.
            // Hold published generations until the whole root is retired.
            if o.published {
                return Err(-16);
            }
            found = true;
        }
        if exact && !found {
            return Err(-2);
        }
        for entry in &mut self.objects {
            if entry.is_some_and(|o| o.lo < hi && lo < o.hi) {
                *entry = None;
            }
        }
        Ok(())
    }
}
