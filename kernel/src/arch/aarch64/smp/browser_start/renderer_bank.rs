//! Fusion Internet trial only. The EFI loader reserves 640 MiB outside
//! the normal RAM bank. Only CPU0 maps it, with one leaf per private frame.
use super::*;

pub(super) const PAGES: usize = 40960;
const COUNT: usize = owner::ACTORS.len() - 4;
const TABLES: usize = COUNT * PAGES / 512;
const BASE: u64 = 0x1_5800_0000;
pub(super) const RANGE: core::ops::Range<u64> = BASE..BASE + COUNT as u64 * PAGES as u64 * PAGE;
const FIRST: usize = ((BASE >> 21) & 511) as usize;
const _: () = assert!(
    FIRST + TABLES <= 512 && COUNT * PAGES % 512 == 0 && RANGE.end <= cyxia_platform_virt::RAM_BASE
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
