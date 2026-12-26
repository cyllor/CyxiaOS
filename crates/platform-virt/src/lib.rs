#![no_std]
#![forbid(unsafe_code)]
pub mod fdt;
pub const RAM_BASE: u64 = if cfg!(all(feature = "fusion", feature = "desktop-chrome-2g")) {
    0x1_8000_0000
} else if cfg!(feature = "fusion") {
    0x9000_0000
} else {
    0x4000_0000
};
pub const ENTRY: u64 = RAM_BASE + 0x20_0000;
/// End of the pinned boot image/DMA arena (DTB occupies the first 2 MiB).
pub const KERNEL_POOL_END: u64 = if cfg!(feature = "desktop-chrome-2g") {
    RAM_BASE + 0x1400_0000
} else {
    RAM_BASE + 0x0400_0000
};
pub const HIGH_BASE: u64 = 0xffffffc000000000;
pub const KASLR_BASE: u64 = 0xffffff8002000000;
pub const KASLR_SLOTS: u16 = 256;
pub const RANDOM_ALIGNMENT: u64 = 2 * 1024 * 1024;

/// Place the relocatable image inside the first TTBR1 L1 slot. The bootstrap,
/// direct map, page tables and stacks retain their separate address ranges.
pub const fn kernel_image_base(slot: u16, image_bytes: u64) -> Option<u64> {
    const TTBR1_L1_END: u64 = 0xffffff8040000000;
    if slot >= KASLR_SLOTS
        || image_bytes == 0
        || !image_bytes.is_multiple_of(4096)
        || image_bytes > KERNEL_POOL_END - ENTRY
    {
        return None;
    }
    let base = KASLR_BASE + RANDOM_ALIGNMENT * slot as u64;
    match base.checked_add(image_bytes) {
        Some(end) if end <= TTBR1_L1_END => Some(base),
        _ => None,
    }
}

#[cfg(test)]
mod kaslr_tests {
    use super::*;

    #[test]
    fn el1_image_slots_are_aligned_and_inside_the_first_ttbr1_l1_slot() {
        let bytes = KERNEL_POOL_END - ENTRY;
        assert_eq!(kernel_image_base(0, bytes), Some(0xffffff8002000000));
        assert_eq!(kernel_image_base(255, bytes), Some(0xffffff8021e00000));
        assert_eq!(kernel_image_base(256, bytes), None);
        assert_eq!(kernel_image_base(0, bytes + 4096), None);
        assert_eq!(kernel_image_base(0, 0), None);
        assert_eq!(kernel_image_base(0, 4097), None);
    }
}
/// Explicit board profile: initial 256 MiB, desktop 512 MiB, prototype 1 GiB,
/// TEST-ONLY Chrome V5 trial 1.5 GiB (full unstripped closure, no pruning).
pub const RAM_MIB: u64 = if cfg!(feature = "desktop-chrome-2g") {
    2048
} else if cfg!(feature = "browser-chrome-1g5") {
    1536
} else if cfg!(feature = "prototype-memory") {
    1024
} else if cfg!(feature = "large-memory") {
    512
} else {
    256
};
pub const USER_RAM_END: u64 = RAM_BASE + RAM_MIB * 1024 * 1024;

// A first fit is either at the first usable page of a RAM bank or just
// past a reservation. Otherwise moving it one page earlier within the
// same bank would still fit. Bound probes between Recovery checkpoints
// by BootInfo records even when a hole spans most of physical memory.
fn pool_candidates(info: &cyxia_contracts::BootInfo) -> impl Iterator<Item = u64> + '_ {
    info.ram[..info.ram_count]
        .iter()
        .filter(|ram| ram.kind == cyxia_contracts::RegionKind::Ram)
        .map(|ram| ram.start.0.max(KERNEL_POOL_END))
        .chain(
            info.reserved[..info.reserved_count]
                .iter()
                .filter_map(|r| r.end().ok()),
        )
        .filter_map(|start| start.checked_next_multiple_of(4096))
        .filter(|&start| (KERNEL_POOL_END..USER_RAM_END).contains(&start))
}

#[test]
fn frame_registration_probes_are_bounded_by_boot_records() {
    use cyxia_contracts::{BootInfo, MemoryRegion, PhysAddr, RegionKind};
    const MIB: u64 = 1024 * 1024;
    let mut info = BootInfo::EMPTY;
    info.ram_count = 1;
    info.ram[0] = MemoryRegion {
        start: PhysAddr(RAM_BASE),
        len: USER_RAM_END - RAM_BASE,
        kind: RegionKind::Ram,
    };
    let mut expected = KERNEL_POOL_END;
    for len in [10 * MIB, 8 * MIB, 8 * MIB] {
        let probes = pool_candidates(&info).count();
        assert!(
            probes <= info.ram_count + info.reserved_count,
            "{probes} candidates"
        );
        let pool = reserve_user_pool(&mut info, len).unwrap();
        assert_eq!(pool.start.0, expected);
        expected += len;
    }
}

/// Reserve pinned backing beyond the entire kernel/DMA arena. Both user heap
/// and executable pools use this exact allocator, publishing successful ranges
/// to BootInfo before the next pool is considered. Extra firmware reservations
/// or smaller RAM must deny admission rather than overlap an existing owner.
pub fn reserve_user_pool(
    info: &mut cyxia_contracts::BootInfo,
    len: u64,
) -> Result<cyxia_contracts::MemoryRegion, cyxia_contracts::PlatformError> {
    use cyxia_contracts::{MemoryRegion, PhysAddr, PlatformError, RegionKind};
    if len == 0 || !len.is_multiple_of(4096) || info.ram_count > info.ram.len() {
        return Err(PlatformError::Invalid);
    }
    if info.reserved_count >= info.reserved.len() {
        return Err(PlatformError::Again);
    }
    // Firmware records need not be sorted. Validate each candidate against
    // a single bank and every reservation before publishing the lowest fit.
    let range = pool_candidates(info)
        .filter(|&base| base.checked_add(len).is_some_and(|end| end <= USER_RAM_END))
        .map(|base| MemoryRegion {
            start: PhysAddr(base),
            len,
            kind: RegionKind::Reserved,
        })
        .filter(|range| {
            info.ram[..info.ram_count].iter().any(|ram| {
                ram.kind == RegionKind::Ram
                    && ram.start.0 <= range.start.0
                    && ram.end().is_ok_and(|end| range.start.0 + len <= end)
            }) && !info.reserved[..info.reserved_count]
                .iter()
                .any(|reserved| reserved.overlaps(*range))
        })
        .min_by_key(|range| range.start.0)
        .ok_or(PlatformError::Again)?;
    info.reserved[info.reserved_count] = range;
    info.reserved_count += 1;
    Ok(range)
}

/// Logical slot map for the bounded native bootstrap. Slot zero is the boot CPU;
/// other slots retain complete affinity values instead of truncating MPIDR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTopology {
    pub affinity: [u64; cyxia_contracts::BOOT_CPUS],
    pub count: usize,
    pub conduit: cyxia_contracts::PsciConduit,
}

/// Discover enabled CPU identities independently of the secondary start
/// mechanism. A single boot CPU does not need a PSCI conduit.
pub fn discover_cpus(
    info: &cyxia_contracts::BootInfo,
    boot: u64,
) -> Result<
    cyxia_contracts::cpu::CpuIds<u64, { cyxia_contracts::BOOT_CPUS }>,
    cyxia_contracts::PlatformError,
> {
    use cyxia_contracts::{PlatformError, cpu::CpuIds};
    const AFFINITY_BITS: u64 = 0x0000_00ff_00ff_ffff;
    let nodes = info
        .cpus
        .get(..info.cpu_count)
        .ok_or(PlatformError::Unsupported)?;
    if boot & !AFFINITY_BITS != 0 || !nodes.iter().any(|cpu| cpu.affinity == boot) {
        return Err(PlatformError::Unsupported);
    }
    let mut ids = CpuIds::default();
    for cpu in nodes {
        if cpu.affinity & !AFFINITY_BITS != 0 {
            return Err(PlatformError::Invalid);
        }
        ids.insert(cpu.affinity)
            .map_err(|_| PlatformError::Invalid)?;
    }
    ids.put_boot_first(boot)
        .map_err(|_| PlatformError::Unsupported)?;
    Ok(ids)
}

pub fn cpu_topology(
    info: &cyxia_contracts::BootInfo,
    boot: u64,
) -> Result<CpuTopology, cyxia_contracts::PlatformError> {
    use cyxia_contracts::PlatformError;
    if !(2..=cyxia_contracts::BOOT_CPUS).contains(&info.cpu_count) {
        return Err(PlatformError::Unsupported);
    }
    let conduit = info.psci.ok_or(PlatformError::Unsupported)?;
    if info.cpus[..info.cpu_count].iter().any(|node| !node.psci) {
        return Err(PlatformError::Unsupported);
    }
    let (affinity, count) = discover_cpus(info, boot)?.into_parts();
    Ok(CpuTopology {
        affinity,
        count,
        conduit,
    })
}
