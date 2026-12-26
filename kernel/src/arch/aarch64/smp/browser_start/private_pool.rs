//! CPU0 owns one private-frame ledger across the ordinary reservation
//! and, on Fusion, the extra EFI extent installed before VM acquisition.
//! The holes between the two ranges, display, profile, shared memory,
//! entropy and executable media never resolve to a ledger entry.
use super::*;
#[path = "renderer_frames.rs"]
mod frames;
use frames::Frames;
pub(super) use frames::Lease;

const ORDINARY: usize = ((PROFILE_BASE - PRIVATE) / PAGE) as usize;
#[cfg(feature = "fusion-chromium-internet")]
const EXTRA: core::ops::Range<u64> = renderer_bank::RANGE;
#[cfg(not(feature = "fusion-chromium-internet"))]
const EXTRA: core::ops::Range<u64> = 0..0;
const COUNT: usize = ORDINARY + ((EXTRA.end - EXTRA.start) / PAGE) as usize;
const _: () = {
    assert!(PRIVATE < PROFILE_BASE && EXTRA.start <= EXTRA.end && EXTRA.end <= PRIVATE);
    assert!((PRIVATE | PROFILE_BASE | EXTRA.start | EXTRA.end) % PAGE == 0);
};

// SAFETY: the sole CPU0 owner does not hold ledger borrows over EL0,
// callbacks to the scheduler or other VM operations. clear() only touches
// the validated private alias and never calls back into the ledger.
static mut FRAMES: Frames<COUNT, ROOTS> = Frames::new();

fn address(frame: usize) -> u64 {
    assert!(frame < COUNT);
    if frame < ORDINARY {
        PRIVATE + frame as u64 * PAGE
    } else {
        EXTRA.start + (frame - ORDINARY) as u64 * PAGE
    }
}

pub(super) fn contains(pa: u64) -> bool {
    (PRIVATE..PROFILE_BASE).contains(&pa) || EXTRA.contains(&pa)
}

fn index(pa: u64) -> Option<usize> {
    if !pa.is_multiple_of(PAGE) {
        return None;
    }
    if (PRIVATE..PROFILE_BASE).contains(&pa) {
        Some(((pa - PRIVATE) / PAGE) as usize)
    } else if EXTRA.contains(&pa) {
        Some(ORDINARY + ((pa - EXTRA.start) / PAGE) as usize)
    } else {
        None
    }
}

fn clear(frame: usize) {
    let pa = address(frame);
    // For managed code, publication teardown must restore the kernel's
    // writable NX alias before the ledger can return a page to any root.
    unsafe {
        assert_eq!(direct(pa).read_volatile(), pa | 0x0060_0000_0000_0703);
        ptr::write_bytes((HIGH + pa) as *mut u8, 0, PAGE as usize);
    }
}

pub(super) fn available() -> usize {
    unsafe { (*ptr::addr_of!(FRAMES)).available() }
}

pub(super) fn owns(lease: Option<Lease>, pa: u64) -> bool {
    match (lease, index(pa)) {
        (Some(owner), Some(i)) => unsafe { (*ptr::addr_of!(FRAMES)).owns(owner, i) },
        _ => false,
    }
}

pub(super) fn allocate(slot: usize, lease: &mut Option<Lease>) -> Option<u64> {
    let pool = unsafe { &mut *ptr::addr_of_mut!(FRAMES) };
    if pool.available() == 0 {
        return None;
    }
    let owner = match *lease {
        Some(owner) if owner.slot == slot => owner,
        Some(_) => return None,
        None => *lease.insert(pool.bind(slot)?),
    };
    pool.take(owner, clear).map(address)
}

pub(super) fn release(lease: Option<Lease>, pa: u64) -> bool {
    match (lease, index(pa)) {
        (Some(owner), Some(i)) => unsafe { (*ptr::addr_of_mut!(FRAMES)).release(owner, i, clear) },
        _ => false,
    }
}

pub(super) fn retire(owner: Lease) -> usize {
    unsafe { (*ptr::addr_of_mut!(FRAMES)).retire(owner, clear) }.expect("live private VM")
}
