use cyxia_contracts::{BootInfo, MemoryRegion, PhysAddr, PlatformError, RegionKind};
use cyxia_platform_virt::{KERNEL_POOL_END, RAM_BASE, reserve_user_pool};

fn boot() -> BootInfo {
    let mut info =
        cyxia_platform_virt::fdt::parse_fdt(include_bytes!("../../../tests/fixtures/fdt/virt.dtb"))
            .unwrap();
    info.reserved[info.reserved_count] = MemoryRegion {
        start: PhysAddr(RAM_BASE),
        len: KERNEL_POOL_END - RAM_BASE,
        kind: RegionKind::Reserved,
    };
    info.reserved_count += 1;
    info
}

#[test]
fn eight_desktop_slots_fit_exactly_without_overlapping_boot_or_each_other() {
    let mut info = boot();
    let prior = info;
    let heap = reserve_user_pool(&mut info, 8 * 8 * 1024 * 1024).unwrap();
    let images = reserve_user_pool(&mut info, 8 * 16 * 1024 * 1024).unwrap();
    assert_eq!(heap.start.0, 0x44000000);
    assert_eq!(heap.end().unwrap(), 0x48000000);
    assert_eq!(images.start.0, 0x48000000);
    assert_eq!(images.end().unwrap(), 0x50000000);
    assert!(!heap.overlaps(images));
    assert!(
        prior.reserved[..prior.reserved_count]
            .iter()
            .all(|r| !r.overlaps(heap) && !r.overlaps(images))
    );
    assert_eq!(info.reserved_count, prior.reserved_count + 2);
    let full = info;
    assert_eq!(
        reserve_user_pool(&mut info, 4096),
        Err(PlatformError::Again)
    );
    assert_eq!(info, full);
}

#[test]
fn firmware_reservation_or_smaller_ram_cannot_be_overcommitted() {
    for last_page_reserved in [true, false] {
        let mut info = boot();
        if last_page_reserved {
            info.reserved[info.reserved_count] = MemoryRegion {
                start: PhysAddr(0x50000000 - 4096),
                len: 4096,
                kind: RegionKind::Reserved,
            };
            info.reserved_count += 1;
        } else {
            info.ram[0].len -= 4096;
        }
        reserve_user_pool(&mut info, 64 * 1024 * 1024).unwrap();
        let prior = info;
        assert_eq!(
            reserve_user_pool(&mut info, 128 * 1024 * 1024),
            Err(PlatformError::Again)
        );
        assert_eq!(info, prior);
    }
}

#[cfg(feature = "large-memory")]
#[test]
fn desktop_512m_reserves_real_larger_heaps_and_images_without_aliasing() {
    let mut info = boot();
    info.ram[0].len = 512 * 1024 * 1024;
    let heap = reserve_user_pool(&mut info, 128 * 1024 * 1024).unwrap();
    let images = reserve_user_pool(&mut info, 128 * 1024 * 1024).unwrap();
    assert_eq!(heap.start.0, KERNEL_POOL_END);
    assert_eq!(heap.end().unwrap(), images.start.0);
    assert!(images.end().unwrap() <= cyxia_platform_virt::USER_RAM_END);
    assert_eq!(images.end().unwrap(), 0x54000000);
    assert!(!heap.overlaps(images));
}

#[test]
fn invalid_or_unrecordable_pool_request_does_not_mutate_boot_info() {
    for len in [0, 4097, u64::MAX - 4095] {
        let mut info = boot();
        let prior = info;
        assert!(reserve_user_pool(&mut info, len).is_err());
        assert_eq!(info, prior);
    }
    let mut info = boot();
    info.reserved_count = info.reserved.len();
    let prior = info;
    assert_eq!(
        reserve_user_pool(&mut info, 4096),
        Err(PlatformError::Again)
    );
    assert_eq!(info, prior);
}

#[test]
fn unsorted_banks_and_unaligned_reservations_match_page_first_fit() {
    const PAGE: u64 = 4096;
    let region = |offset, len, kind| MemoryRegion {
        start: PhysAddr(KERNEL_POOL_END + offset),
        len,
        kind,
    };
    let mut info = BootInfo::EMPTY;
    info.ram_count = 4;
    info.ram[0] = region(8 * PAGE + 1, 4 * PAGE, RegionKind::Ram);
    info.ram[1] = region(0, 16 * PAGE, RegionKind::Device);
    info.ram[2] = region(4 * PAGE, 4 * PAGE, RegionKind::Ram);
    info.ram[3] = region(1, 4 * PAGE - 1, RegionKind::Ram);
    info.reserved_count = 2;
    for first in 0..12 {
        for second in 0..12 {
            info.reserved[0] = region(first * PAGE + 1, PAGE, RegionKind::Reserved);
            info.reserved[1] = region(second * PAGE, PAGE, RegionKind::Reserved);
            for pages in 1..=5 {
                let len = pages * PAGE;
                let expected = (0..12)
                    .map(|page| region(page * PAGE, len, RegionKind::Reserved))
                    .find(|pool| {
                        info.ram[..info.ram_count].iter().any(|bank| {
                            bank.kind == RegionKind::Ram
                                && bank.start.0 <= pool.start.0
                                && bank.end().unwrap() >= pool.end().unwrap()
                        }) && info.reserved[..info.reserved_count]
                            .iter()
                            .all(|r| !r.overlaps(*pool))
                    });
                let mut actual = info;
                assert_eq!(
                    reserve_user_pool(&mut actual, len),
                    expected.ok_or(PlatformError::Again)
                );
                let mut published = info;
                if let Some(pool) = expected {
                    published.reserved[published.reserved_count] = pool;
                    published.reserved_count += 1;
                }
                assert_eq!(actual, published);
            }
        }
    }
}

#[test]
fn overflowed_reservations_never_publish_a_wrapped_pool() {
    for len in [u64::MAX, u64::MAX - KERNEL_POOL_END] {
        let mut info = boot();
        info.reserved[info.reserved_count] = MemoryRegion {
            start: PhysAddr(KERNEL_POOL_END),
            len,
            kind: RegionKind::Reserved,
        };
        info.reserved_count += 1;
        let prior = info;
        assert_eq!(
            reserve_user_pool(&mut info, 4096),
            Err(PlatformError::Again)
        );
        assert_eq!(info, prior);
    }
}
