use cyxia_contracts::{MemoryRegion, RegionKind};
use cyxia_platform_pc::{
    BootError, MAX_MMAP_BYTES, MAX_PHYSICAL_MEMORY, MB_INFO_BYTES, MULTIBOOT_BOOT_MAGIC, PIT_100HZ,
    PcBootInfo, RESOURCES, memory_map_location, parse_multiboot,
};

const HEADER_PA: u64 = 0x9500;
const MAP_PA: u64 = 0x9000;
const KERNEL_START: u64 = 0x10_0000;
const KERNEL_END: u64 = 0x20_0000;

fn write_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn record(map: &mut Vec<u8>, base: u64, len: u64, kind: u32) {
    map.extend_from_slice(&20u32.to_le_bytes());
    map.extend_from_slice(&base.to_le_bytes());
    map.extend_from_slice(&len.to_le_bytes());
    map.extend_from_slice(&kind.to_le_bytes());
}

fn header(map: &[u8], address: u64) -> [u8; MB_INFO_BYTES] {
    let mut bytes = [0; MB_INFO_BYTES];
    // The flags QEMU's Multiboot loader actually supplies, including an
    // empty module list and strings which this board never dereferences.
    write_u32(&mut bytes, 0, 1 | 2 | 4 | 8 | 64 | 512);
    write_u32(&mut bytes, 4, 639);
    write_u32(&mut bytes, 8, 255 * 1024);
    write_u32(&mut bytes, 44, map.len() as u32);
    write_u32(&mut bytes, 48, address as u32);
    bytes
}

fn pc_map() -> Vec<u8> {
    let mut map = Vec::new();
    record(&mut map, 0, 0x9_fc00, 1);
    record(&mut map, 0x9_fc00, 0x400, 2);
    record(&mut map, 0xf_0000, 0x1_0000, 2);
    record(
        &mut map,
        KERNEL_START,
        MAX_PHYSICAL_MEMORY - KERNEL_START - 0x2_0000,
        1,
    );
    record(&mut map, MAX_PHYSICAL_MEMORY - 0x2_0000, 0x2_0000, 2);
    record(&mut map, 0xfffc_0000, 0x4_0000, 2);
    map
}

#[test]
fn runtime_profile_admits_full_gib_without_weakening_legacy_limit() {
    use cyxia_platform_pc::boot::{MAX_RUNTIME_PHYSICAL_MEMORY, parse_multiboot_with_limit};
    let limit = MAX_RUNTIME_PHYSICAL_MEMORY;
    let mut map = Vec::new();
    record(&mut map, 0, 0x9_fc00, 1);
    record(&mut map, KERNEL_START, limit - KERNEL_START - 0x2_0000, 1);
    record(&mut map, limit - 0x2_0000, 0x2_0000, 2);
    record(&mut map, 0xfffc_0000, 0x4_0000, 2);
    let mut h = header(&map, MAP_PA);
    write_u32(&mut h, 8, ((limit - KERNEL_START) / 1024) as u32);
    assert_eq!(
        parse_multiboot(
            MULTIBOOT_BOOT_MAGIC,
            &h,
            HEADER_PA,
            &map,
            MAP_PA,
            KERNEL_START,
            KERNEL_END
        ),
        Err(BootError::UnsupportedMemory)
    );
    let info = parse_multiboot_with_limit(
        MULTIBOOT_BOOT_MAGIC,
        &h,
        HEADER_PA,
        &map,
        MAP_PA,
        KERNEL_START,
        KERNEL_END,
        limit,
    )
    .unwrap();
    assert!(contains(info.ram_regions(), KERNEL_START, limit - 0x2_0000));
    assert!(contains(info.reserved_regions(), limit - 0x2_0000, limit));
    assert!(contains(info.reserved_regions(), 0, KERNEL_END));
    assert!(
        info.ram_regions()
            .iter()
            .all(|r| r.start.0 + r.len <= limit)
    );
}

#[test]
fn two_gib_memory_is_rejected_instead_of_silently_truncated() {
    use cyxia_platform_pc::boot::{MAX_RUNTIME_PHYSICAL_MEMORY, parse_multiboot_with_limit};
    let limit = 2 << 30;
    let mut map = Vec::new();
    record(&mut map, 0, 0x9_fc00, 1);
    record(&mut map, KERNEL_START, limit - KERNEL_START - 0x2_0000, 1);
    record(&mut map, limit - 0x2_0000, 0x2_0000, 2);
    record(&mut map, 0xfffc_0000, 0x4_0000, 2);
    let mut h = header(&map, MAP_PA);
    write_u32(&mut h, 8, ((limit - KERNEL_START) / 1024) as u32);
    for smaller in [MAX_PHYSICAL_MEMORY, MAX_RUNTIME_PHYSICAL_MEMORY] {
        assert_eq!(
            parse_multiboot_with_limit(
                MULTIBOOT_BOOT_MAGIC,
                &h,
                HEADER_PA,
                &map,
                MAP_PA,
                KERNEL_START,
                KERNEL_END,
                smaller
            ),
            Err(BootError::UnsupportedMemory)
        );
    }
    assert_eq!(
        parse_multiboot_with_limit(
            MULTIBOOT_BOOT_MAGIC,
            &h,
            HEADER_PA,
            &map,
            MAP_PA,
            KERNEL_START,
            KERNEL_END,
            limit
        ),
        Err(BootError::UnsupportedMemory)
    );
}

#[test]
fn explicit_memory_limit_rejects_invalid_limit_and_never_truncates_ram() {
    use cyxia_platform_pc::boot::{MAX_RUNTIME_PHYSICAL_MEMORY, parse_multiboot_with_limit};
    let map = pc_map();
    for limit in [
        0,
        4096,
        MAX_PHYSICAL_MEMORY + 1,
        MAX_RUNTIME_PHYSICAL_MEMORY + 4096,
    ] {
        assert_eq!(
            parse_multiboot_with_limit(
                MULTIBOOT_BOOT_MAGIC,
                &header(&map, MAP_PA),
                HEADER_PA,
                &map,
                MAP_PA,
                KERNEL_START,
                KERNEL_END,
                limit
            ),
            Err(BootError::UnsupportedMemory)
        );
    }
    let mut map = Vec::new();
    record(&mut map, KERNEL_START, MAX_RUNTIME_PHYSICAL_MEMORY, 1);
    assert_eq!(
        parse_multiboot_with_limit(
            MULTIBOOT_BOOT_MAGIC,
            &header(&map, MAP_PA),
            HEADER_PA,
            &map,
            MAP_PA,
            KERNEL_START,
            KERNEL_END,
            MAX_RUNTIME_PHYSICAL_MEMORY
        ),
        Err(BootError::UnsupportedMemory)
    );
}

#[test]
fn production_pool_reservations_exclude_firmware_kernel_and_previous_allocations() {
    let mut info = parse(&pc_map()).unwrap();
    let first = info.reserve_pool(8 * 4096, KERNEL_START).unwrap();
    let second = info.reserve_pool(128 * 4096, KERNEL_START).unwrap();
    assert_eq!(first.start.0, KERNEL_END);
    assert_eq!(second.start.0, first.start.0 + first.len);
    assert!(contains(
        info.reserved_regions(),
        first.start.0,
        second.start.0 + second.len
    ));
    assert!(!first.overlaps(second));
    let before = info;
    assert!(info.reserve_pool(1, KERNEL_START).is_err());
    assert!(
        info.reserve_pool(MAX_PHYSICAL_MEMORY, KERNEL_START)
            .is_err()
    );
    assert_eq!(info, before);
}

#[test]
fn boot_pool_plan_scales_with_unreserved_ram_and_keeps_the_system_budget() {
    use cyxia_platform_pc::boot::PoolSize;
    const MIB: u64 = 1024 * 1024;
    let info = parse(&pc_map()).unwrap();
    let plan = info
        .plan_pools(
            [
                PoolSize::fixed(4 * MIB),
                PoolSize::bounded(96 * MIB, 128 * MIB, MIB),
                PoolSize::bounded(64 * MIB, 96 * MIB, MIB),
            ],
            64 * MIB,
        )
        .unwrap();
    assert_eq!(plan.percent, 40);
    assert_eq!(plan.ranges.map(|r| r.len / MIB), [4, 108, 76]);
    assert_eq!(plan.free_bytes, 66 * MIB - 0x2_0000);
    assert!(plan.ranges.windows(2).all(|r| !r[0].overlaps(r[1])));
    assert!(plan.ranges.iter().all(|r| contains(
        plan.memory.reserved_regions(),
        r.start.0,
        r.start.0 + r.len
    )));
    assert_eq!(info, parse(&pc_map()).unwrap());
}

#[test]
fn boot_pool_plan_checks_contiguous_ranges_and_leaves_input_intact_on_failure() {
    use cyxia_platform_pc::boot::PoolSize;
    const MIB: u64 = 1024 * 1024;
    let mut map = Vec::new();
    record(&mut map, MIB, 79 * MIB, 1);
    record(&mut map, 80 * MIB, 32 * MIB, 2);
    record(&mut map, 112 * MIB, 80 * MIB, 1);
    let info = parse(&map).unwrap();
    let plan = info
        .plan_pools([PoolSize::bounded(64 * MIB, 104 * MIB, MIB)], 32 * MIB)
        .unwrap();
    assert_eq!(
        (plan.ranges[0].start.0, plan.ranges[0].len),
        (112 * MIB, 80 * MIB)
    );
    assert_eq!(
        info.plan_pools([PoolSize::fixed(81 * MIB)], 32 * MIB).err(),
        Some(BootError::NoUsableMemory)
    );
    assert_eq!(info, parse(&map).unwrap());
}

fn parse(map: &[u8]) -> Result<PcBootInfo, BootError> {
    parse_multiboot(
        MULTIBOOT_BOOT_MAGIC,
        &header(map, MAP_PA),
        HEADER_PA,
        map,
        MAP_PA,
        KERNEL_START,
        KERNEL_END,
    )
}

fn contains(regions: &[MemoryRegion], start: u64, end: u64) -> bool {
    regions
        .iter()
        .any(|r| r.start.0 <= start && end <= r.start.0 + r.len)
}

#[test]
fn qemu_map_preserves_ram_and_reserves_boot_storage() {
    let map = pc_map();
    let info = parse(&map).unwrap();
    assert_eq!(
        memory_map_location(&header(&map, MAP_PA)),
        Ok((MAP_PA, map.len()))
    );
    assert_eq!(info.resources, RESOURCES);
    assert_eq!(info.ram_regions().len(), 2);
    assert!(info.ram_regions().iter().all(|r| r.kind == RegionKind::Ram));
    assert!(
        info.reserved_regions()
            .iter()
            .all(|r| r.kind == RegionKind::Reserved)
    );
    assert!(contains(info.reserved_regions(), 0, KERNEL_END));
    assert!(contains(
        info.reserved_regions(),
        MAX_PHYSICAL_MEMORY - 0x2_0000,
        MAX_PHYSICAL_MEMORY
    ));
    assert!(!contains(info.ram_regions(), 0xa_0000, 0xf_0000));
    for region in info.ram_regions().iter().chain(info.reserved_regions()) {
        assert_eq!(region.start.0 % 4096, 0);
        assert_eq!(region.len % 4096, 0);
        assert!(region.start.0 + region.len <= MAX_PHYSICAL_MEMORY);
    }
}

#[test]
fn reserves_copied_boot_ranges_above_low_memory_outward() {
    let map = pc_map();
    let map_pa = 0x40_0ff0;
    let header_pa = 0x50_0ff0;
    let info = parse_multiboot(
        MULTIBOOT_BOOT_MAGIC,
        &header(&map, map_pa),
        header_pa,
        &map,
        map_pa,
        KERNEL_START,
        KERNEL_END + 1,
    )
    .unwrap();
    assert!(contains(info.reserved_regions(), 0x40_0000, 0x40_2000));
    assert!(contains(info.reserved_regions(), 0x50_0000, 0x50_2000));
    assert!(contains(
        info.reserved_regions(),
        KERNEL_START,
        KERNEL_END + 4096
    ));
}

#[test]
fn unordered_available_ranges_merge_and_round_inward() {
    let mut map = Vec::new();
    record(&mut map, 0x30_0000, 0x10_0801, 1);
    record(&mut map, 0x10_0001, 0x1f_ffff, 1);
    let info = parse_multiboot(
        MULTIBOOT_BOOT_MAGIC,
        &header(&map, MAP_PA),
        HEADER_PA,
        &map,
        MAP_PA,
        0x10_1000,
        KERNEL_END,
    )
    .unwrap();
    assert_eq!(info.ram_regions().len(), 1);
    assert_eq!(info.ram_regions()[0].start.0, 0x10_1000);
    assert_eq!(
        info.ram_regions()[0].start.0 + info.ram_regions()[0].len,
        0x40_0000
    );
}

#[test]
fn rejects_wrong_magic_every_header_truncation_and_missing_map_flag() {
    let map = pc_map();
    let mut bytes = header(&map, MAP_PA);
    assert_eq!(
        parse_multiboot(0, &bytes, HEADER_PA, &map, MAP_PA, KERNEL_START, KERNEL_END),
        Err(BootError::BadMagic)
    );
    for len in 0..MB_INFO_BYTES {
        assert_eq!(
            memory_map_location(&bytes[..len]),
            Err(BootError::HeaderLength)
        );
    }
    write_u32(&mut bytes, 0, 0);
    assert_eq!(
        memory_map_location(&bytes),
        Err(BootError::MissingMemoryMap)
    );
}

#[test]
fn rejects_extended_boot_structures_and_nonempty_modules() {
    let map = pc_map();
    for unsupported in [
        1 << 4,
        1 << 5,
        1 << 7,
        1 << 8,
        1 << 10,
        1 << 11,
        1 << 12,
        1 << 31,
    ] {
        let mut bytes = header(&map, MAP_PA);
        write_u32(&mut bytes, 0, 64 | unsupported);
        assert_eq!(
            memory_map_location(&bytes),
            Err(BootError::UnsupportedFlags)
        );
    }
    let mut bytes = header(&map, MAP_PA);
    write_u32(&mut bytes, 20, 1);
    assert_eq!(
        memory_map_location(&bytes),
        Err(BootError::UnsupportedModules)
    );
}

#[test]
fn boot_pointers_and_lengths_must_match_the_copied_map() {
    let map = pc_map();
    let bytes = header(&map, MAP_PA);
    assert_eq!(
        parse_multiboot(
            MULTIBOOT_BOOT_MAGIC,
            &bytes,
            HEADER_PA,
            &map,
            MAP_PA + 1,
            KERNEL_START,
            KERNEL_END
        ),
        Err(BootError::MemoryMapAddress)
    );
    for len in 0..map.len() {
        assert_eq!(
            parse_multiboot(
                MULTIBOOT_BOOT_MAGIC,
                &bytes,
                HEADER_PA,
                &map[..len],
                MAP_PA,
                KERNEL_START,
                KERNEL_END
            ),
            Err(BootError::MemoryMapLength)
        );
    }
    for address in [0, MAX_PHYSICAL_MEMORY - 1, 0xffff_fff0] {
        assert_eq!(
            memory_map_location(&header(&map, address)),
            Err(BootError::MemoryMapAddress)
        );
    }
    for address in [0, MAX_PHYSICAL_MEMORY - 1, 1u64 << 32, u64::MAX] {
        assert_eq!(
            parse_multiboot(
                MULTIBOOT_BOOT_MAGIC,
                &bytes,
                address,
                &map,
                MAP_PA,
                KERNEL_START,
                KERNEL_END
            ),
            Err(BootError::AddressRange)
        );
    }
    let mut too_large = bytes;
    write_u32(&mut too_large, 44, MAX_MMAP_BYTES as u32 + 1);
    assert_eq!(
        memory_map_location(&too_large),
        Err(BootError::MemoryMapLength)
    );
}

#[test]
fn rejects_overlapping_boot_storage_and_kernel() {
    let map = pc_map();
    for (header_pa, map_pa) in [
        (MAP_PA, MAP_PA),
        (KERNEL_START, MAP_PA),
        (HEADER_PA, KERNEL_START),
    ] {
        assert_eq!(
            parse_multiboot(
                MULTIBOOT_BOOT_MAGIC,
                &header(&map, map_pa),
                header_pa,
                &map,
                map_pa,
                KERNEL_START,
                KERNEL_END
            ),
            Err(BootError::Overlap)
        );
    }
}

#[test]
fn rejects_oversized_available_memory_even_without_basic_memory_fields() {
    let mut map = Vec::new();
    record(&mut map, KERNEL_START, MAX_PHYSICAL_MEMORY, 1);
    let mut bytes = header(&map, MAP_PA);
    write_u32(&mut bytes, 0, 64);
    assert_eq!(
        parse_multiboot(
            MULTIBOOT_BOOT_MAGIC,
            &bytes,
            HEADER_PA,
            &map,
            MAP_PA,
            KERNEL_START,
            KERNEL_END
        ),
        Err(BootError::UnsupportedMemory)
    );
    let map = pc_map();
    let mut bytes = header(&map, MAP_PA);
    write_u32(&mut bytes, 8, 256 * 1024);
    assert_eq!(
        memory_map_location(&bytes),
        Err(BootError::UnsupportedMemory)
    );
}

#[test]
fn rejects_raw_overlaps_before_rounding_can_hide_them() {
    let mut map = pc_map();
    record(&mut map, 0x30_0001, 1, 2);
    assert_eq!(parse(&map), Err(BootError::Overlap));
    let mut map = Vec::new();
    record(&mut map, 0x10_0001, 1, 1);
    record(&mut map, 0x10_0001, 1, 1);
    assert_eq!(parse(&map), Err(BootError::Overlap));
}

#[test]
fn rejects_truncated_zero_sized_and_overflowing_records() {
    for (start, len, kind) in [
        (KERNEL_START, 0, 1),
        (u64::MAX - 1, 4, 2),
        (KERNEL_START, 4096, 0),
    ] {
        let mut map = Vec::new();
        record(&mut map, start, len, kind);
        assert_eq!(parse(&map), Err(BootError::InvalidRecord));
    }
    for size in [0, 19, 21, u32::MAX] {
        let mut map = Vec::new();
        record(&mut map, KERNEL_START, 0x20_0000, 1);
        write_u32(&mut map, 0, size);
        assert_eq!(parse(&map), Err(BootError::InvalidRecord));
    }
    let mut map = pc_map();
    map.push(0);
    assert_eq!(parse(&map), Err(BootError::InvalidRecord));
}

#[test]
fn accepts_extended_map_records_without_interpreting_unknown_tail() {
    let mut map = Vec::new();
    record(&mut map, KERNEL_START, 0x40_0000, 1);
    write_u32(&mut map, 0, 24);
    map.extend_from_slice(&[0xff; 4]);
    assert!(parse(&map).is_ok());
}

#[test]
fn rejects_absent_ram_kernel_outside_ram_and_fully_reserved_ram() {
    let mut map = Vec::new();
    record(&mut map, 0, MAX_PHYSICAL_MEMORY, 2);
    assert_eq!(parse(&map), Err(BootError::NoUsableMemory));
    let mut map = Vec::new();
    record(&mut map, 0x40_0000, 0x40_0000, 1);
    assert_eq!(parse(&map), Err(BootError::KernelOutsideRam));
    let mut map = Vec::new();
    record(&mut map, KERNEL_START, KERNEL_END - KERNEL_START, 1);
    assert_eq!(parse(&map), Err(BootError::NoUsableMemory));
}

#[test]
fn rejects_excessive_fragmentation_without_truncation() {
    let mut map = Vec::new();
    record(&mut map, KERNEL_START, KERNEL_END - KERNEL_START, 1);
    for i in 0..8 {
        record(&mut map, 0x40_0000 + i * 8192, 4096, 1);
    }
    assert_eq!(parse(&map), Err(BootError::Capacity));
    let mut map = pc_map();
    for i in 0..65 {
        record(&mut map, 0x1_0000_0000 + i * 8192, 4096, 2);
    }
    // This synthetic map is larger than QEMU's 0x500-byte low-memory map
    // arena. Keep its header elsewhere so capacity is the failing condition.
    assert_eq!(
        parse_multiboot(
            MULTIBOOT_BOOT_MAGIC,
            &header(&map, MAP_PA),
            0xb000,
            &map,
            MAP_PA,
            KERNEL_START,
            KERNEL_END,
        ),
        Err(BootError::Capacity)
    );
}

#[test]
fn timer_uses_the_programmed_divisor_for_time_conversion() {
    assert_eq!(PIT_100HZ.divisor, 11932);
    assert_eq!(PIT_100HZ.input_hz, 1_193_182);
    assert_ne!(
        u64::from(PIT_100HZ.divisor) * 100,
        u64::from(PIT_100HZ.input_hz)
    );
}

#[test]
fn ap_boot_region_rejects_complete_loader_ranges_not_just_start_addresses() {
    let map = pc_map();
    let info = parse(&map).unwrap();
    const LOW: u64 = 0x7000;
    const END: u64 = 0x9000;
    let mut missed = 0;
    for tail in 1..MB_INFO_BYTES as u64 {
        let pa = LOW - tail;
        let actual = info.validate_ap_boot_region(LOW, END, pa, MAP_PA, map.len(), 0);
        if actual != Err(BootError::Overlap) {
            missed += 1;
        }
    }
    assert_eq!(
        missed, 0,
        "partially overlapping Multiboot headers accepted"
    );
    for pa in [LOW, LOW + 1, END - 1] {
        assert_eq!(
            info.validate_ap_boot_region(LOW, END, pa, MAP_PA, map.len(), 0),
            Err(BootError::Overlap)
        );
    }
    for pa in [LOW - MB_INFO_BYTES as u64, END, HEADER_PA] {
        assert_eq!(
            info.validate_ap_boot_region(LOW, END, pa, MAP_PA, map.len(), 0),
            Ok(())
        );
    }
    for pa in [LOW - 1, LOW, END - 1] {
        assert_eq!(
            info.validate_ap_boot_region(LOW, END, HEADER_PA, pa, map.len(), 0),
            Err(BootError::Overlap)
        );
    }
    assert_eq!(
        info.validate_ap_boot_region(LOW, END, u64::MAX - 10, MAP_PA, map.len(), 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(LOW, END, HEADER_PA, u64::MAX - 1, map.len(), 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(LOW, END, HEADER_PA, MAP_PA, 0, 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(0, END, HEADER_PA, MAP_PA, map.len(), 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(LOW + 1, END, HEADER_PA, MAP_PA, map.len(), 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(END, LOW, HEADER_PA, MAP_PA, map.len(), 0),
        Err(BootError::AddressRange)
    );
    assert_eq!(
        info.validate_ap_boot_region(0x9f000, 0xa0000, HEADER_PA, MAP_PA, map.len(), 0),
        Err(BootError::AddressRange)
    );
    for pa in [LOW - map.len() as u64, END] {
        assert_eq!(
            info.validate_ap_boot_region(LOW, END, HEADER_PA, pa, map.len(), 0),
            Ok(())
        );
    }
}

#[test]
fn ap_boot_region_preserves_conservative_ebda_tail() {
    let map = pc_map();
    let info = parse(&map).unwrap();
    const LOW: u64 = 0x7000;
    const END: u64 = 0x9000;
    // A nonzero BIOS EBDA segment reserves the conventional-memory tail.
    // Even a first KiB entirely below the AP pages is not proof that the
    // rest of the EBDA cannot overlap them.
    let cases = [
        (0x0100, Err(BootError::Overlap)),
        (0x0600, Err(BootError::Overlap)),
        (0x06ff, Err(BootError::Overlap)),
        (0x0700, Err(BootError::Overlap)),
        (0x08ff, Err(BootError::Overlap)),
        (0x0900, Ok(())),
        (0x9fc0, Ok(())),
        (0, Ok(())),
        (1, Err(BootError::AddressRange)),
        (0x00ff, Err(BootError::AddressRange)),
        (0xa000, Err(BootError::AddressRange)),
        (0xffff, Err(BootError::AddressRange)),
    ];
    let mismatches = cases
        .iter()
        .filter(|(segment, expected)| {
            let actual =
                info.validate_ap_boot_region(LOW, END, HEADER_PA, MAP_PA, map.len(), *segment);
            if actual != *expected {
                eprintln!("EBDA segment {segment:#06x}: expected {expected:?}, got {actual:?}");
                true
            } else {
                false
            }
        })
        .count();
    assert_eq!(mismatches, 0);
}
