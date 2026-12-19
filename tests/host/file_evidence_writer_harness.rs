//! Host model of the real FILE_SERVICE_EVIDENCE guard and seqlock entry check.
//! This is host model evidence only, not native filesystem/acceptance evidence.
#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

mod diagnostics;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Auth,
    Busy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectKey {
    pub id: u64,
    pub generation: u64,
}

static mut FILE_SERVICE_EVIDENCE: diagnostics::Capture = diagnostics::Capture::new();

mod cyxia_arch_aarch64 {
    use core::sync::atomic::AtomicUsize;

    pub static SLOT: AtomicUsize = AtomicUsize::new(0);

    pub mod cpu {
        use core::sync::atomic::Ordering;

        pub fn slot() -> usize {
            super::SLOT.load(Ordering::Acquire)
        }
    }

    pub mod timer {
        pub fn ticks() -> u64 {
            77
        }
    }
}

// WRITER_GUARD
// CREDIT_ATTEMPT

const OWNER: ObjectKey = ObjectKey {
    id: 4096,
    generation: 4,
};

fn evidence() -> [u64; 63] {
    unsafe { (*core::ptr::addr_of!(FILE_SERVICE_EVIDENCE)).words }
}

fn publication() -> u64 {
    unsafe {
        (*core::ptr::addr_of!(FILE_SERVICE_EVIDENCE))
            .publication
            .load(Ordering::Acquire)
    }
}

fn reset() {
    unsafe {
        *core::ptr::addr_of_mut!(FILE_SERVICE_EVIDENCE) = diagnostics::Capture::new();
    }
    BUSY.store(false, Ordering::Release);
    cyxia_arch_aarch64::SLOT.store(0, Ordering::Release);
}

#[test]
fn credit_attempt_is_excluded_while_dispatch_holds_busy() {
    reset();
    let dispatch_guard = acquire().expect("free guard");
    record_credit_attempt(OWNER, Ok(false));
    assert_eq!(
        evidence()[40],
        0,
        "credit attempt wrote inside an active begin..finish"
    );
    assert_eq!(evidence()[41], 0);
    assert_eq!(publication() & 1, 0);
    drop(dispatch_guard);
    record_credit_attempt(OWNER, Ok(false));
    let words = evidence();
    assert_eq!(words[40], 1);
    assert_eq!(words[41], 77);
    assert_eq!(words[42], OWNER.id);
    assert_eq!(words[43], OWNER.generation);
    assert_eq!(words[44], 1);
    assert_eq!(words[45], 0);
    assert_eq!(publication() & 1, 0);
}

#[test]
fn non_cpu0_attempt_is_not_recorded() {
    reset();
    cyxia_arch_aarch64::SLOT.store(1, Ordering::Release);
    record_credit_attempt(OWNER, Ok(true));
    assert_eq!(
        evidence()[40],
        0,
        "non-CPU0 attempt wrote the CPU0 file evidence bank"
    );
    assert!(matches!(acquire(), Err(Error::Auth)));
}

#[test]
#[cfg(debug_assertions)]
fn writer_entry_asserts_an_even_publication() {
    let mut capture = diagnostics::Capture::new();
    capture.publication.store(1, Ordering::Release);
    let attempted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        capture.credit_attempt(300, 4096, 4, 1, 0);
    }));
    assert!(attempted.is_err());
}
