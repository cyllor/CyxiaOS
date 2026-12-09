//! Bounded COW write-commitment accounting for the source-port VM model.
//!
//! This is the posix-side counterpart of the kernel-core `linux_vm::CowPromises`
//! candidate; the posix crate cannot depend on kernel-core in production, so the
//! contract is expressed here with posix errnos. It is accounting only: it
//! allocates no page, changes no `Vm` slot and grants no authority. The fork
//! owner (spawn) and the Linux VM backend consume it to keep shared physical
//! backing counted once while each subject's potential private writes are a
//! separate promise.
//!
//! Admission is conservative because no overcommit policy is proven: shared
//! physical pages plus every outstanding private-write promise must fit the
//! write quota. Generation tags stop a reused backing id from releasing a later
//! commitment, and a fork copies promises without duplicating physical pages.
//! Every refusal is failure-atomic.

use crate::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SharedObject {
    id: u64,
    generation: u64,
    pages: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WritePromise {
    subject: u64,
    object: u64,
    generation: u64,
    pages: u64,
}

/// Fixed-capacity ledger of shared physical objects and per-subject private
/// write promises. `N` bounds both the object and promise tables; exhaustion is
/// an explicit `Nomem` refusal, never an unbounded allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CowPromises<const N: usize> {
    limit: u64,
    objects: [Option<SharedObject>; N],
    promises: [Option<WritePromise>; N],
}

impl<const N: usize> CowPromises<N> {
    pub fn new(limit: u64) -> Result<Self, Errno> {
        if N == 0 {
            return Err(Errno::Inval);
        }
        Ok(Self {
            limit,
            objects: [None; N],
            promises: [None; N],
        })
    }

    /// Shared physical occupancy, counted once per object regardless of how
    /// many subjects map it. This is never the sum of per-process RSS.
    pub fn physical_pages(&self) -> u64 {
        self.objects
            .iter()
            .flatten()
            .map(|object| object.pages)
            .sum()
    }

    /// Total outstanding private-write commitment, separate from physical.
    pub fn promise_pages(&self) -> u64 {
        self.promises
            .iter()
            .flatten()
            .map(|promise| promise.pages)
            .sum()
    }

    pub fn subject_promise_pages(&self, subject: u64) -> u64 {
        self.promises
            .iter()
            .flatten()
            .filter(|promise| promise.subject == subject)
            .map(|promise| promise.pages)
            .sum()
    }

    fn object(&self, id: u64) -> Option<&SharedObject> {
        self.objects.iter().flatten().find(|object| object.id == id)
    }

    /// Register shared physical backing once. Re-registering the same object
    /// generation and size is idempotent; a different size is invalid and a
    /// reused id under a new generation must release the old object first.
    pub fn share(&mut self, id: u64, generation: u64, pages: u64) -> Result<(), Errno> {
        if pages == 0 || generation == 0 {
            return Err(Errno::Inval);
        }
        if let Some(existing) = self.object(id) {
            return if existing.generation != generation {
                Err(Errno::Exist)
            } else if existing.pages != pages {
                Err(Errno::Inval)
            } else {
                Ok(())
            };
        }
        if self.physical_pages() + pages + self.promise_pages() > self.limit {
            return Err(Errno::Nomem);
        }
        let slot = self
            .objects
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Nomem)?;
        self.objects[slot] = Some(SharedObject {
            id,
            generation,
            pages,
        });
        Ok(())
    }

    /// Record a subject's potential private writes against a shared object.
    /// Conservative admission requires the write quota to cover physical pages
    /// plus every promise including this one; failure leaves state unchanged.
    pub fn promise(
        &mut self,
        subject: u64,
        id: u64,
        generation: u64,
        pages: u64,
    ) -> Result<(), Errno> {
        if pages == 0 || subject == 0 {
            return Err(Errno::Inval);
        }
        let Some(object) = self.object(id) else {
            return Err(Errno::Inval);
        };
        if object.generation != generation {
            return Err(Errno::Access);
        }
        if let Some(existing) = self
            .promises
            .iter()
            .flatten()
            .find(|promise| promise.subject == subject && promise.object == id)
        {
            return if existing.generation != generation {
                Err(Errno::Access)
            } else if existing.pages != pages {
                Err(Errno::Inval)
            } else {
                Ok(())
            };
        }
        if self.physical_pages() + self.promise_pages() + pages > self.limit {
            return Err(Errno::Nomem);
        }
        let slot = self
            .promises
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Nomem)?;
        self.promises[slot] = Some(WritePromise {
            subject,
            object: id,
            generation,
            pages,
        });
        Ok(())
    }

    /// A fork copies the parent's private-write commitments to the child
    /// without duplicating shared physical pages. The whole split is atomic: a
    /// denied fork leaves no child promise behind.
    pub fn fork(&mut self, parent: u64, child: u64) -> Result<(), Errno> {
        if parent == 0 || child == 0 || parent == child {
            return Err(Errno::Inval);
        }
        let inherited: [(u64, u64, u64); N] = core::array::from_fn(|slot| {
            self.promises[slot]
                .filter(|promise| promise.subject == parent)
                .map(|promise| (promise.object, promise.generation, promise.pages))
                .unwrap_or((0, 0, 0))
        });
        let added: u64 = inherited.iter().map(|(_, _, pages)| pages).sum();
        let count = inherited.iter().filter(|(_, _, pages)| *pages != 0).count();
        if count == 0 {
            return Ok(());
        }
        if self.physical_pages() + self.promise_pages() + added > self.limit {
            return Err(Errno::Nomem);
        }
        if self.promises.iter().filter(|slot| slot.is_none()).count() < count {
            return Err(Errno::Nomem);
        }
        for (object, generation, pages) in inherited {
            if pages == 0 {
                continue;
            }
            // Preflight proved quota and capacity; the child id differs from
            // every existing subject id, so each child promise is new.
            self.promise(child, object, generation, pages)?;
        }
        Ok(())
    }

    /// Release one subject's commitment. A generation mismatch is refused
    /// rather than silently removing a later promise on a reused object id.
    pub fn release_promise(
        &mut self,
        subject: u64,
        id: u64,
        generation: u64,
        pages: u64,
    ) -> Result<(), Errno> {
        let Some(slot) = self
            .promises
            .iter()
            .position(|promise| promise.is_some_and(|p| p.subject == subject && p.object == id))
        else {
            return Err(Errno::Inval);
        };
        let promise = self.promises[slot].unwrap();
        if promise.generation != generation {
            return Err(Errno::Access);
        }
        if promise.pages != pages {
            return Err(Errno::Inval);
        }
        self.promises[slot] = None;
        Ok(())
    }

    /// Release shared physical backing only after every promise is gone, so a
    /// page still promised private writes is never freed underneath a subject.
    pub fn release_object(&mut self, id: u64, generation: u64) -> Result<(), Errno> {
        if self
            .promises
            .iter()
            .flatten()
            .any(|promise| promise.object == id && promise.generation == generation)
        {
            return Err(Errno::Again);
        }
        let Some(slot) = self
            .objects
            .iter()
            .position(|object| object.is_some_and(|o| o.id == id))
        else {
            return Err(Errno::Inval);
        };
        if self.objects[slot].unwrap().generation != generation {
            return Err(Errno::Access);
        }
        self.objects[slot] = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_pages_count_once_and_promises_are_separate() {
        let mut cow = CowPromises::<4>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.share(7, 1, 10).unwrap();
        assert_eq!(cow.physical_pages(), 10);
        cow.promise(100, 7, 1, 10).unwrap();
        cow.promise(200, 7, 1, 10).unwrap();
        assert_eq!(cow.physical_pages(), 10);
        assert_eq!(cow.promise_pages(), 20);
        assert_eq!(cow.subject_promise_pages(100), 10);
        assert_eq!(cow.subject_promise_pages(200), 10);
        assert_eq!(cow.share(7, 1, 11), Err(Errno::Inval));
        assert_eq!(cow.physical_pages(), 10);
    }

    #[test]
    fn conservative_admission_rejects_overcommit_atomically() {
        let mut cow = CowPromises::<4>::new(20).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        assert_eq!(cow.promise(200, 7, 1, 1), Err(Errno::Nomem));
        assert_eq!(cow.promise_pages(), 10);
        assert_eq!(cow.subject_promise_pages(200), 0);
        assert_eq!(cow.share(8, 1, 1), Err(Errno::Nomem));
        assert_eq!(cow.physical_pages(), 10);
    }

    #[test]
    fn fork_copies_promises_without_duplicating_physical() {
        let mut cow = CowPromises::<8>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        cow.fork(100, 200).unwrap();
        assert_eq!(cow.physical_pages(), 10);
        assert_eq!(cow.promise_pages(), 20);
        assert_eq!(cow.subject_promise_pages(200), 10);
        let mut tight = CowPromises::<8>::new(25).unwrap();
        tight.share(7, 1, 10).unwrap();
        tight.promise(100, 7, 1, 10).unwrap();
        assert_eq!(tight.fork(100, 200), Err(Errno::Nomem));
        assert_eq!(tight.subject_promise_pages(200), 0);
        assert_eq!(tight.promise_pages(), 10);
        assert_eq!(cow.fork(100, 100), Err(Errno::Inval));
    }

    #[test]
    fn generation_reuse_and_release_ordering_are_guarded() {
        let mut cow = CowPromises::<4>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        assert_eq!(cow.share(7, 2, 10), Err(Errno::Exist));
        assert_eq!(cow.promise(100, 7, 2, 10), Err(Errno::Access));
        assert_eq!(cow.release_promise(100, 7, 2, 10), Err(Errno::Access));
        assert_eq!(cow.release_object(7, 2), Err(Errno::Access));
        assert_eq!(cow.release_object(7, 1), Err(Errno::Again));
        cow.release_promise(100, 7, 1, 10).unwrap();
        assert_eq!(cow.promise_pages(), 0);
        cow.release_object(7, 1).unwrap();
        assert_eq!(cow.physical_pages(), 0);
        cow.share(7, 2, 5).unwrap();
        assert_eq!(cow.physical_pages(), 5);
        assert_eq!(cow.release_promise(100, 7, 1, 10), Err(Errno::Inval));
        assert_eq!(cow.release_object(9, 1), Err(Errno::Inval));
    }

    #[test]
    fn capacity_and_invalid_arguments_are_bounded() {
        assert_eq!(CowPromises::<0>::new(10), Err(Errno::Inval));
        let mut cow = CowPromises::<1>::new(100).unwrap();
        cow.share(7, 1, 1).unwrap();
        assert_eq!(cow.share(8, 1, 1), Err(Errno::Nomem));
        cow.promise(100, 7, 1, 1).unwrap();
        assert_eq!(cow.promise(200, 7, 1, 1), Err(Errno::Nomem));
        assert_eq!(cow.share(7, 0, 1), Err(Errno::Inval));
        assert_eq!(cow.share(7, 1, 0), Err(Errno::Inval));
        assert_eq!(cow.promise(0, 7, 1, 1), Err(Errno::Inval));
        assert_eq!(cow.promise(100, 9, 1, 1), Err(Errno::Inval));
    }
}
