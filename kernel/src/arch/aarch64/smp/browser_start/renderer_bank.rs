//! Fusion Internet trial only. The EFI loader reserves 960 MiB outside
//! the normal RAM bank. Only CPU0 maps it, with one leaf per private frame.
use super::*;

#[path = "renderer_frames.rs"]
mod frames;
const TOTAL: usize = 960 * 256;
const TABLES: usize = TOTAL / 512;
const BASE: u64 = 0x1_4400_0000;
pub(super) const RANGE: core::ops::Range<u64> = BASE..BASE + TOTAL as u64 * PAGE;
const FIRST: usize = ((BASE >> 21) & 511) as usize;
const _: () = assert!(
    FIRST + TABLES <= 512 && TOTAL % 512 == 0 && owner::ACTORS.len() <= 256 && RANGE.end == cyxia_platform_virt::RAM_BASE
);
#[repr(C, align(4096))]
struct Tables<const N: usize>([[u64; 512]; N]);
static mut L3: Tables<TABLES> = Tables([[0; 512]; TABLES]);

pub(super) fn leaf(pa: u64) -> *mut u64 {
    assert!(RANGE.contains(&pa) && pa.is_multiple_of(PAGE));
    ptr::addr_of_mut!(L3)
        .cast::<u64>()
        .wrapping_add(((pa - BASE) / PAGE) as usize)
}

pub(super) fn install() {
    unsafe extern "C" {
        static mut fusion_renderer_l2: [u64; 512];
    }
    // SAFETY: one-shot startup on CPU0. The old loader clears the spare
    // word, so it cannot authorize access to an unreserved guest range.
    unsafe {
        let header = (HIGH + cyxia_platform_virt::RAM_BASE + 0xe010) as *const u64;
        assert_eq!(header.read_volatile(), BASE);
        let table = ptr::without_provenance_mut::<u64>(
            (HIGH + ptr::addr_of_mut!(fusion_renderer_l2) as u64) as usize,
        );
        for n in 0..TABLES {
            assert_eq!(table.add(FIRST + n).read_volatile(), 0);
        }
        for pa in RANGE.step_by(PAGE as usize) {
            leaf(pa).write_volatile(pa | 0x0060000000000703);
        }
        asm!("dsb ishst", options(nostack, preserves_flags));
        for n in 0..TABLES {
            table
                .add(FIRST + n)
                .write_volatile(phys(leaf(BASE + n as u64 * 512 * PAGE) as u64) | 3);
        }
        barrier();
    }
}

// SAFETY: only CPU0 executes browser memory operations. No borrow is held
// over EL0 entry, callbacks into the scheduler, or another pool operation.
static mut FRAMES: frames::Frames<TOTAL> = frames::Frames::new();

fn id(index: usize) -> u8 {
    assert!((4..owner::ACTORS.len()).contains(&index));
    index as u8
}

pub(super) fn available() -> usize {
    unsafe { (*ptr::addr_of!(FRAMES)).available() }
}

pub(super) fn owns(index: usize, pa: u64) -> bool {
    RANGE.contains(&pa) && pa.is_multiple_of(PAGE)
        && unsafe { (*ptr::addr_of!(FRAMES)).owns(id(index), ((pa - BASE) / PAGE) as usize) }
}

fn clear(frame: usize) {
    let pa = BASE + frame as u64 * PAGE;
    // A released managed leaf must have regained its writable, NX kernel
    // alias before the frame can be cleared or transferred to another root.
    unsafe {
        assert_eq!(leaf(pa).read_volatile(), pa | 0x0060_0000_0000_0703);
        ptr::write_bytes((HIGH + pa) as *mut u8, 0, PAGE as usize);
    }
}

pub(super) fn allocate(index: usize) -> Option<u64> {
    let frame = unsafe { (*ptr::addr_of_mut!(FRAMES)).take(id(index)) }?;
    clear(frame);
    Some(BASE + frame as u64 * PAGE)
}

pub(super) fn release(index: usize, pa: u64) {
    assert!(RANGE.contains(&pa) && pa.is_multiple_of(PAGE));
    let frame = ((pa - BASE) / PAGE) as usize;
    assert!(unsafe { (*ptr::addr_of_mut!(FRAMES)).release(id(index), frame, clear) });
}

pub(super) fn retire(index: usize) -> usize {
    unsafe { (*ptr::addr_of_mut!(FRAMES)).retire(id(index), clear) }
}
