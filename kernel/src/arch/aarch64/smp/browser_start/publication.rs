//! Publication state belongs to one non-migrating Vm. The CPU0 dispatcher
//! selects only the writer while code pages are writable. Never recycle a published object while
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
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    parked: [Option<(u64, [u64; 3])>; 40],
    // Retired code addresses cannot acquire another executable generation in
    // this root. Metadata for individual objects can then be released by GC.
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    revoked: [(u64, u64); 64],
    ticket: [u64; 3],
    generation: u64,
    objects: [Option<Object>; OBJECTS],
}

impl Publication {
    pub(super) const fn empty() -> Self {
        Self {
            writer: None,
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            parked: [None; 40],
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            revoked: [(0, 0); 64],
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
    pub(super) fn has_waiters(&self) -> bool {
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        { self.parked.iter().any(Option::is_some) }
        #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
        { false }
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(super) fn waiting(&self, tid: u64) -> bool {
        self.parked.iter().flatten().any(|(id,_)| *id==tid)
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(super) fn park(&mut self, tid:u64) -> Result<()> {
        if self.writer != Some(tid) || self.waiting(tid) {return Err(-13);}
        let slot=self.parked.iter_mut().find(|s|s.is_none()).ok_or(-28i64)?;
        *slot=Some((tid,self.ticket));
        self.ticket=[0;3];
        self.writer=None;
        Ok(())
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(super) fn resume(&mut self,tid:u64)-> Result<()> {
        if self.writer.is_some() {return Err(-13);}
        let slot=self.parked.iter_mut().find(|s| s.is_some_and(|(id,_)|id==tid)).ok_or(-13i64)?;
        self.ticket=slot.take().unwrap().1;
        self.writer=Some(tid);
        Ok(())
    }
    pub(super) fn executable(&self,lo:u64,hi:u64)->bool {
        self.writer.is_none() && !self.has_waiters() && self.objects.iter().flatten()
            .any(|o|o.published && lo<o.hi && o.lo<hi)
    }
    pub(super) fn begin(&mut self, tid: u64, q: Request) -> Result<[u64; 3]> {
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if self.waiting(tid) {return Err(-13);}
        if self.writer.is_some() || !self.allows(tid, q) || q.seq == 0 || q.session == 0 {
            return Err(-13);
        }
        self.generation = self.generation.checked_add(1).ok_or(-75i64)?;
        self.ticket = [q.seq, self.generation, q.session];
        self.writer = Some(tid);
        Ok(self.ticket)
    }
    pub(super) fn end(&mut self) {
        if !self.has_waiters() {
            for object in self.objects.iter_mut().flatten() {
                object.published = true;
            }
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
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    pub(super) fn revoked_range(&self, lo:u64, hi:u64) -> bool {
        lo<hi && self.revoked.iter().any(|&(a,b)| a<=lo && hi<=b)
    }
    pub(super) fn register(&mut self, lo: u64, hi: u64) -> Result<()> {
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if self.revoked.iter().any(|&(a,b)| a<hi && lo<b) {return Err(-16);}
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
        if lo >= hi {return Err(-22);}
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        let mut revoke=false;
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
                #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                return Err(-16);
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                {
                    // Only a whole-page range inside an exclusive write
                    // scope can be revoked. Keep exact-object retires strict.
                    if exact || self.writer.is_none() || self.has_waiters() || (lo|hi)&4095!=0 {
                        return Err(-16);
                    }
                    revoke=true;
                }
            }
            found = true;
        }
        if exact && !found {
            return Err(-2);
        }
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if revoke {
            let entry=self.revoked.iter_mut().find(|r|r.0==r.1).ok_or(-28i64)?;
            *entry=(lo,hi);
        }
        for entry in &mut self.objects {
            if entry.is_some_and(|o| o.lo < hi && lo < o.hi) {
                *entry = None;
            }
        }
        Ok(())
    }
}
