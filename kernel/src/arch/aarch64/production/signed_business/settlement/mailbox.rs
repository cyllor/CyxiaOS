//! One preallocated, single-producer completion record. No method waits.
//!
//! A worker publishes only after its architectural return. The consumer may
//! apply the operation once; delivery additionally requires its paid service
//! turn to settle. Failure between those points retains APPLIED, not PENDING.
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const PENDING: u8 = 2;
const CLAIMED: u8 = 3;
const APPLIED: u8 = 4;
const COMPLETE: u8 = 5;
const READING: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Key {
    pub generation: u64,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Busy,
    Stale,
}

struct Payload<Q, R> {
    key: Key,
    request: Q,
    receipt: Option<R>,
}

pub(super) struct Mailbox<Q: Copy, R: Copy> {
    state: AtomicU8,
    payload: UnsafeCell<Option<Payload<Q, R>>>,
}

// SAFETY: WRITING/CLAIMED/READING have a unique CAS owner. Release publication
// precedes the next owner's acquire. No reference into payload escapes.
unsafe impl<Q: Copy + Send, R: Copy + Send> Sync for Mailbox<Q, R> {}

impl<Q: Copy, R: Copy> Mailbox<Q, R> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(EMPTY),
            payload: UnsafeCell::new(None),
        }
    }

    pub fn occupied(&self) -> bool {
        self.state.load(Ordering::Acquire) != EMPTY
    }

    pub fn pending(&self) -> bool {
        self.state.load(Ordering::Acquire) == PENDING
    }

    /// A wake predicate only. The original producer still needs take's CAS.
    pub fn receipt_ready(&self) -> bool {
        self.state.load(Ordering::Acquire) == COMPLETE
    }

    pub fn publish(&self, key: Key, request: Q) -> Result<(), Error> {
        self.state
            .compare_exchange(EMPTY, WRITING, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Error::Busy)?;
        // SAFETY: this producer exclusively owns WRITING until publication.
        unsafe {
            *self.payload.get() = Some(Payload {
                key,
                request,
                receipt: None,
            });
        }
        self.state.store(PENDING, Ordering::Release);
        Ok(())
    }

    pub fn claim(&self) -> Option<Claim<'_, Q, R>> {
        self.state
            .compare_exchange(PENDING, CLAIMED, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: CLAIMED has one consumer; no method other than this linear
        // Claim can change it. Dropping the Claim deliberately retains custody.
        let value = unsafe { &*self.payload.get() }.as_ref().unwrap();
        Some(Claim {
            mailbox: self,
            key: value.key,
        })
    }

    pub fn take(&self) -> Option<R> {
        self.state
            .compare_exchange(COMPLETE, READING, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: READING excludes both producer reuse and consumer access.
        let value = unsafe { &mut *self.payload.get() }.take().unwrap();
        let receipt = value.receipt.unwrap();
        self.state.store(EMPTY, Ordering::Release);
        Some(receipt)
    }
}

/// Not Clone: applying an operation consumes the only owner of CLAIMED.
pub(super) struct Claim<'a, Q: Copy, R: Copy> {
    mailbox: &'a Mailbox<Q, R>,
    key: Key,
}

impl<'a, Q: Copy, R: Copy> Claim<'a, Q, R> {
    pub fn request(&self) -> Q {
        // SAFETY: the acquired CLAIMED state excludes reuse or delivery.
        // The borrow ends here, before applied() consumes this token and
        // exclusively writes the receipt. Keep only the key in the token.
        unsafe { &*self.mailbox.payload.get() }
            .as_ref()
            .unwrap()
            .request
    }

    /// Candidate recovery checks the key against the request's original
    /// dispatch (CPU slot, generation, sequence) before applying.
    #[cfg(any(feature = "unified-cpu-pool", feature = "v0303-domain-budget-trial"))]
    pub fn key(&self) -> Key {
        self.key
    }

    /// Only before entering the settlement adapter. A consumer which lacks
    /// the required class of supply returns the unchanged stopped record.
    #[cfg(any(
        all(cyxia_completion_supply, feature = "unified-cpu-pool"),
        feature = "v0303-domain-budget-trial"
    ))]
    pub fn defer(self) {
        self.mailbox.state.store(PENDING, Ordering::Release);
    }

    pub fn applied(self, receipt: R) -> Applied<'a, Q, R> {
        // SAFETY: this non-clonable Claim is the exclusive owner of CLAIMED.
        let value = unsafe { &mut *self.mailbox.payload.get() }
            .as_mut()
            .unwrap();
        assert_eq!(value.key, self.key);
        value.receipt = Some(receipt);
        self.mailbox.state.store(APPLIED, Ordering::Release);
        Applied {
            mailbox: self.mailbox,
            key: self.key,
        }
    }
}

/// Receipt publication is separate from application. Dropping this token on
/// failed service accounting keeps APPLIED and cannot replay the operation.
pub(super) struct Applied<'a, Q: Copy, R: Copy> {
    mailbox: &'a Mailbox<Q, R>,
    key: Key,
}

impl<Q: Copy, R: Copy> Applied<'_, Q, R> {
    pub fn complete(self) -> Result<(), Error> {
        // SAFETY: APPLIED cannot change without this sole token. It is not
        // visible to take/reuse before the release transition below.
        if self.mailbox.state.load(Ordering::Acquire) != APPLIED
            || unsafe { &*self.mailbox.payload.get() }
                .as_ref()
                .unwrap()
                .key
                != self.key
        {
            return Err(Error::Stale);
        }
        self.mailbox.state.store(COMPLETE, Ordering::Release);
        Ok(())
    }
}
