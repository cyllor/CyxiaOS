//! Exercise the production allocator over two synthetic private extents.
//! Only the TTBR1 leaves and physical writes are modeled in this fixture.
const PAGE: u64 = 4096;
const HIGH: u64 = 0;
const PRIVATE: u64 = 16 * PAGE;
const PROFILE_BASE: u64 = 20 * PAGE;
const ROOTS: usize = 12;
const RW_NX: u64 = 0x0060_0000_0000_0703;
const RO_NX: u64 = 0x0060_0000_0000_0783;
const PAGES: usize = 24;
static mut LEAVES: [u64; PAGES] = [0; PAGES];
static mut RAM: [[u8; PAGE as usize]; PAGES] = [[0xa5; PAGE as usize]; PAGES];

#[cfg(feature = "fusion-chromium-internet")]
mod renderer_bank {
    use super::PAGE;
    pub(super) const RANGE: core::ops::Range<u64> = 4 * PAGE..7 * PAGE;
}

fn direct(pa: u64) -> *mut u64 {
    assert!(pa.is_multiple_of(PAGE) && pa < PAGES as u64 * PAGE);
    std::ptr::addr_of_mut!(LEAVES)
        .cast::<u64>()
        .wrapping_add((pa / PAGE) as usize)
}

fn page(pa: u64) -> *mut u8 {
    assert!(pa.is_multiple_of(PAGE) && pa < PAGES as u64 * PAGE);
    std::ptr::addr_of_mut!(RAM)
        .cast::<u8>()
        .wrapping_add(pa as usize)
}

mod ptr {
    pub use std::ptr::{addr_of, addr_of_mut};
    pub unsafe fn write_bytes(addr: *mut u8, byte: u8, count: usize) {
        assert_eq!(count as u64, super::PAGE);
        unsafe { std::ptr::write_bytes(super::page(addr as u64), byte, count) }
    }
}

#[path = "../../kernel/src/arch/aarch64/smp/browser_start/private_pool.rs"]
mod pool;

fn check_contents(pa: u64, expected: u8) {
    let bytes = unsafe { std::slice::from_raw_parts(page(pa), PAGE as usize) };
    assert!(bytes.iter().all(|&byte| byte == expected));
}

// Only this test accesses the static VM and simulated RAM. Ledger unit tests
// included via private_pool construct their own independent local instances.
#[test]
fn all_roles_can_use_the_entire_reservation_without_crossing_ownership() {
    let frames = (16..20).map(|i| i * PAGE);
    #[cfg(feature = "fusion-chromium-internet")]
    let frames = frames.chain(renderer_bank::RANGE.step_by(PAGE as usize));
    let frames: Vec<u64> = frames.collect();
    for pa in (0..PAGES as u64 * PAGE).step_by(PAGE as usize) {
        assert_eq!(pool::contains(pa), frames.contains(&pa));
        if pool::contains(pa) {
            unsafe { direct(pa).write_volatile(pa | RW_NX) }
        }
    }
    let total = frames.len();
    assert_eq!(pool::available(), total);
    let mut old = None;
    for slot in 0..ROOTS {
        let mut owner = None;
        let mut allocated = std::collections::BTreeSet::new();
        for _ in 0..total {
            let pa = pool::allocate(slot, &mut owner).unwrap();
            assert!(frames.contains(&pa) && allocated.insert(pa));
            assert!(pool::owns(owner, pa));
            assert!(!pool::owns(old, pa) && !pool::release(old, pa));
            assert!(!pool::release(owner, pa + 1));
            check_contents(pa, 0);
            unsafe { std::ptr::write_bytes(page(pa), 0x77, PAGE as usize) }
        }
        assert_eq!(pool::available(), 0);
        let next = (slot + 1) % ROOTS;
        let mut other = None;
        assert_eq!(pool::allocate(next, &mut other), None);
        assert!(other.is_none());
        let pa = frames[total - 1];
        // A published JIT page has a read-only direct alias. Releasing it
        // before restoring the alias must leave the entire charge intact.
        unsafe { direct(pa).write_volatile(pa | RO_NX) }
        assert!(std::panic::catch_unwind(|| pool::release(owner, pa)).is_err());
        assert!(pool::owns(owner, pa));
        assert_eq!(pool::available(), 0);
        check_contents(pa, 0x77);
        unsafe { direct(pa).write_volatile(pa | RW_NX) }
        assert!(pool::release(owner, pa));
        check_contents(pa, 0);
        assert!(!pool::release(owner, pa));
        assert_eq!(pool::allocate(next, &mut owner), None);
        assert_eq!(pool::allocate(next, &mut other), Some(pa));
        unsafe { std::ptr::write_bytes(page(pa), 0x22, PAGE as usize) }
        assert!(!pool::release(owner, pa));
        assert_eq!(pool::retire(owner.unwrap()), total - 1);
        check_contents(pa, 0x22);
        assert_eq!(pool::available(), total - 1);
        assert_eq!(pool::retire(other.unwrap()), 1);
        assert_eq!(pool::available(), total);
        old = owner;
    }
    for pa in (0..PAGES as u64 * PAGE).step_by(PAGE as usize) {
        check_contents(pa, if frames.contains(&pa) { 0 } else { 0xa5 });
    }
}
