//! Short metadata borrows and independent stopped-context custody.
//!
//! A dispatch owns one context until its complete architectural return has
//! been recorded. It never needs to hold the metadata guard during execution.
//! Closing admission does not manufacture a return or cancel an old loan.
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) struct Custody {
    metadata: AtomicBool,
    contexts: AtomicU64,
    closing: AtomicBool,
}

impl Custody {
    pub(super) const fn new() -> Self {
        Self {
            metadata: AtomicBool::new(false),
            contexts: AtomicU64::new(0),
            closing: AtomicBool::new(false),
        }
    }

    pub(super) fn try_metadata(&self) -> Option<Metadata<'_>> {
        self.metadata
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Metadata {
            owner: self,
            _local: PhantomData,
        })
    }

    pub(super) fn try_context(&self, index: usize) -> Option<Context<'_>> {
        let bit = 1u64.checked_shl(index.try_into().ok()?)?;
        if self.closing.load(Ordering::SeqCst) {
            return None;
        }
        let previous = self.contexts.fetch_or(bit, Ordering::SeqCst);
        if previous & bit != 0 {
            return None;
        }
        if self.closing.load(Ordering::SeqCst) {
            self.contexts.fetch_and(!bit, Ordering::SeqCst);
            return None;
        }
        Some(Context {
            owner: self,
            bit,
            _local: PhantomData,
        })
    }

    pub(super) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }
    pub(super) fn closed(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }
    pub(super) fn outstanding(&self) -> u64 {
        self.contexts.load(Ordering::SeqCst)
    }
}

pub(super) struct Metadata<'a> {
    owner: &'a Custody,
    _local: PhantomData<*mut ()>,
}
impl Drop for Metadata<'_> {
    fn drop(&mut self) {
        self.owner.metadata.store(false, Ordering::Release);
    }
}
pub(super) struct Context<'a> {
    owner: &'a Custody,
    bit: u64,
    _local: PhantomData<*mut ()>,
}
impl Drop for Context<'_> {
    fn drop(&mut self) {
        assert_ne!(
            self.owner.contexts.fetch_and(!self.bit, Ordering::SeqCst) & self.bit,
            0
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn contexts_overlap_without_aliasing_metadata_and_close_keeps_loans() {
        let custody = Custody::new();
        let owner = custody.try_context(0).unwrap();
        let child = custody.try_context(1).unwrap();
        assert!(custody.try_context(0).is_none());
        let borrow = custody.try_metadata().unwrap();
        assert!(custody.try_metadata().is_none());
        drop(borrow);
        assert!(custody.try_metadata().is_some());
        custody.close();
        assert!(custody.try_context(2).is_none());
        assert_eq!(custody.outstanding(), 3);
        drop(child);
        assert_eq!(custody.outstanding(), 1);
        drop(owner);
        assert_eq!(custody.outstanding(), 0);
    }

    #[test]
    fn competing_cpus_have_distinct_contexts_but_one_metadata_borrow() {
        let custody = Custody::new();
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let context = custody.try_context(0).unwrap();
                let metadata = custody.try_metadata().unwrap();
                barrier.wait();
                barrier.wait();
                drop(metadata);
                drop(context);
            });
            let context = custody.try_context(1).unwrap();
            barrier.wait();
            assert_eq!(custody.outstanding(), 3);
            assert!(custody.try_metadata().is_none());
            custody.close();
            assert_eq!(custody.outstanding(), 3);
            barrier.wait();
            drop(context);
        });
        assert_eq!(custody.outstanding(), 0);
        assert!(custody.try_context(0).is_none());
        assert!(
            custody.try_metadata().is_some(),
            "cleanup keeps independent metadata supply"
        );
    }
}
