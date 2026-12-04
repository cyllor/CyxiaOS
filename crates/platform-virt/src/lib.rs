#![no_std]
#![forbid(unsafe_code)]
pub mod fdt;
pub const RAM_BASE: u64 = 0x40000000;
pub const ENTRY: u64 = 0x40200000;
/// End of the pinned boot image/DMA arena (DTB occupies the first 2 MiB).
pub const KERNEL_POOL_END: u64 = 0x44000000;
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
/// Explicit board profile: initial 256 MiB, desktop 512 MiB, prototype 1 GiB.
pub const RAM_MIB: u64 = if cfg!(feature = "prototype-memory") {
    1024
} else if cfg!(feature = "large-memory") {
    512
} else {
    256
};
pub const USER_RAM_END: u64 = RAM_BASE + RAM_MIB * 1024 * 1024;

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
    let mut base = KERNEL_POOL_END;
    while base.checked_add(len).is_some_and(|end| end <= USER_RAM_END) {
        let range = MemoryRegion {
            start: PhysAddr(base),
            len,
            kind: RegionKind::Reserved,
        };
        if info.ram[..info.ram_count].iter().any(|ram| {
            ram.kind == RegionKind::Ram
                && ram.start.0 <= base
                && ram.end().is_ok_and(|end| base + len <= end)
        }) && !info.reserved[..info.reserved_count]
            .iter()
            .any(|reserved| reserved.overlaps(range))
        {
            info.reserved[info.reserved_count] = range;
            info.reserved_count += 1;
            return Ok(range);
        }
        base += 4096;
    }
    Err(PlatformError::Again)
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
