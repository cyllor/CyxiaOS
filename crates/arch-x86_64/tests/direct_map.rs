#[path = "../src/direct_map.rs"]
mod direct_map;

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use direct_map::Coverage;

const PAGE: u64 = 4096;
const LIMIT: u64 = 1 << 30;

fn ram(start: u64, len: u64) -> MemoryRegion {
    MemoryRegion {
        start: PhysAddr(start),
        len,
        kind: RegionKind::Ram,
    }
}

#[test]
fn captured_256_mib_map_rejects_holes_and_capacity_tail() {
    // Type-1 intervals from the 256 MiB reference, rounded inward by the
    // boot parser. This is a regression fixture, not a platform constant.
    let regions = [ram(0, 0x9f000), ram(0x100000, 0xfedd000)];
    let guards = [(0x200000, 0x201000)];
    let coverage = Coverage::from_boot_regions(&regions, &guards, LIMIT).unwrap();
    assert!(coverage.contains(0x7000, 2 * PAGE));
    assert!(coverage.contains(0x0ffdc000, PAGE));
    assert!(!coverage.contains(0x0ffdd000, PAGE));
    assert!(!coverage.contains(0x10000000, PAGE));
    assert!(!coverage.contains(LIMIT - PAGE, PAGE));
    assert!(!coverage.contains(0x9f000, PAGE));
    assert!(!coverage.contains(0x9efff, 2));
    assert!(!coverage.contains(0x0f0000, PAGE));
    assert!(!coverage.contains(0x1fffff, 2));
    assert!(!coverage.contains(0x200000, PAGE));
    assert!(coverage.contains(0x201000, PAGE));
    assert!(!coverage.contains(1, 1));
    assert!(!coverage.contains(PAGE, 0));
    assert!(!coverage.contains(u64::MAX - 1, 8));
}

#[test]
fn contiguous_ranges_cover_complete_byte_spans_but_not_gaps() {
    let regions = [ram(PAGE, PAGE), ram(2 * PAGE, PAGE), ram(4 * PAGE, PAGE)];
    let coverage = Coverage::from_boot_regions(&regions, &[], LIMIT).unwrap();
    assert!(coverage.contains(PAGE, 2 * PAGE));
    assert!(coverage.contains(2 * PAGE - 1, 2));
    assert!(!coverage.contains(2 * PAGE, 2 * PAGE));
    assert!(!coverage.contains(3 * PAGE, PAGE));
}

#[test]
fn malformed_or_unbounded_input_is_rejected_before_publication() {
    let cases = [
        ram(PAGE, 0),
        ram(PAGE + 1, PAGE),
        ram(LIMIT, PAGE),
        ram(u64::MAX - PAGE, 2 * PAGE),
    ];
    assert!(Coverage::from_boot_regions(&[], &[], LIMIT).is_none());
    for region in cases {
        assert!(Coverage::from_boot_regions(&[region], &[], LIMIT).is_none());
    }
    let overlap = [ram(PAGE, 2 * PAGE), ram(2 * PAGE, PAGE)];
    let reversed = [ram(2 * PAGE, PAGE), ram(PAGE, PAGE)];
    assert!(Coverage::from_boot_regions(&overlap, &[], LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&reversed, &[], LIMIT).is_none());
    let regions = [ram(PAGE, PAGE)];
    let outside = [(2 * PAGE, 3 * PAGE)];
    let unaligned = [(PAGE, PAGE + 1)];
    assert!(Coverage::from_boot_regions(&regions, &outside, LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&regions, &unaligned, LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&regions, &[], LIMIT - 1).is_none());
    let mut reserved = ram(PAGE, PAGE);
    reserved.kind = RegionKind::Reserved;
    assert!(Coverage::from_boot_regions(&[reserved], &[], LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&[ram(PAGE, PAGE); 9], &[], LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&regions, &[(PAGE, 2 * PAGE); 13], LIMIT).is_none());
    assert!(Coverage::from_boot_regions(&regions, &[(PAGE, 2 * PAGE); 2], LIMIT).is_none());
}

#[test]
fn larger_valid_profile_is_not_reduced_to_reference_256_mib() {
    let regions = [ram(PAGE, LIMIT - PAGE)];
    let coverage = Coverage::from_boot_regions(&regions, &[], LIMIT).unwrap();
    assert!(coverage.contains(LIMIT - PAGE, PAGE));
    assert!(!coverage.contains(LIMIT - PAGE, PAGE + 1));
}
