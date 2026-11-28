//! CPU0 owns the entire handoff until it starts any PSCI secondary.
use core::{arch::asm, mem::size_of, ptr::addr_of};
use cyxia_arch_aarch64::timer;
use cyxia_contracts::BootInfo;
use cyxia_driver_virtio::{Error, Platform, Queue, QueueMemory, rng::Rng};
use cyxia_kernel_core::security::network::entropy::{
    HEALTH_STARTUP_SAMPLES, INIT_SEED_BYTES, RawHealth, el1_placement_sample,
};
use cyxia_platform_virt::{ENTRY, KERNEL_POOL_END, RAM_BASE, RANDOM_ALIGNMENT, kernel_image_base};
use zeroize::Zeroizing;

use super::HIGH;
use crate::virtio_platform::{Board, find_transport};

const PAGE: u64 = 4096;
const MAX_TABLES: u64 = (KERNEL_POOL_END - ENTRY).div_ceil(RANDOM_ALIGNMENT);
const MAX_RELOCATIONS: usize = 16_384;
const ENTROPY_TIMEOUT_MS: u64 = 250;
const NORMAL_RO_RX: u64 = 0x0040000000000783;
const NORMAL_RO_XN: u64 = 0x0060000000000783;
const NORMAL_RW_XN: u64 = 0x0060000000000703;

core::arch::global_asm!(
    include_str!("kaslr.S"),
    direct_map = const HIGH,
    kaslr_tables = const MAX_TABLES,
);

unsafe extern "C" {
    static low_l1: u8;
    static ram_l3: u8;
    static el1_kaslr_l2: u8;
    static el1_kaslr_l3: u8;
    static el1_kaslr_slide: u8;
    fn el1_kaslr_commit();
    fn el1_kaslr_resume();
    static __boot_phys_file_end: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __el1_text_file_end: u8;
    static __ro_start: u8;
    static __ro_end: u8;
    static __el1_ro_file_end: u8;
    static __el1_data_start: u8;
    static __el1_data_file_end: u8;
    static __el1_rela_start: u8;
    static __el1_rela_end: u8;
    static __stack_guard: u8;
    static __kernel_end: u8;
}

static mut ENTROPY_QUEUE: QueueMemory = QueueMemory::zeroed();

/// No general allocator or runtime device owner is active during acquisition.
struct BootRngBoard {
    started: u64,
}

// SAFETY: this adapter exposes exactly the statically pinned boot queue. The
// caller is CPU0, with IRQ masked, before registering any other device owner.
unsafe impl Platform for BootRngBoard {
    fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
        if address != addr_of!(ENTROPY_QUEUE) as usize || len != size_of::<QueueMemory>() {
            return Err(Error::Address);
        }
        Board.physical(address, len)
    }
    unsafe fn sync(&self, address: usize, len: usize) {
        // SAFETY: the queue owner vouches for the registered region's length.
        unsafe { Board.sync(address, len) };
    }
    fn barrier(&self) {
        Board.barrier();
    }
    fn now_ms(&self) -> u64 {
        Board.now_ms()
    }
    fn now_ns(&self) -> u64 {
        Board.now_ns()
    }
}

impl BootRngBoard {
    fn before_deadline(&self) -> Result<(), Error> {
        if self
            .now_ms()
            .checked_sub(self.started)
            .is_some_and(|ms| ms < ENTROPY_TIMEOUT_MS)
        {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    }
}

fn take_seed(source: &mut Rng, platform: &BootRngBoard) -> Result<u8, Error> {
    let mut collected = Zeroizing::new([0; HEALTH_STARTUP_SAMPLES]);
    let mut health = RawHealth::default();
    let mut used = 0;
    while used < collected.len() {
        platform.before_deadline()?;
        let end = (used + 256).min(collected.len());
        let count = source.try_fill(&mut collected[used..end], platform)?;
        platform.before_deadline()?;
        health
            .observe(&collected[used..used + count])
            .map_err(|_| Error::Response)?;
        used += count;
        core::hint::spin_loop();
    }
    let mut previous = None;
    for block in collected.chunks_exact(32) {
        if block.iter().all(|byte| *byte == 0) || previous == Some(block) {
            return Err(Error::Response);
        }
        previous = Some(block);
    }
    let seed: &[u8; INIT_SEED_BYTES] = collected[used - INIT_SEED_BYTES..]
        .try_into()
        .map_err(|_| Error::Response)?;
    Ok(el1_placement_sample(seed))
}

fn early_rng(info: &BootInfo) -> Result<u8, Error> {
    let platform = BootRngBoard {
        started: Board.now_ms(),
    };
    let mut transport = find_transport(info, 4)?;
    transport.negotiate(&platform)?;
    // SAFETY: there is one CPU0 call, before all secondary and device owners.
    // The backing never leaves this permanent kernel reservation.
    let storage = unsafe { &mut *core::ptr::addr_of_mut!(ENTROPY_QUEUE) };
    let queue = Queue::configure(&mut transport, storage, 0, &platform)?;
    // If DRIVER_OK fails, the permanent pages still contain any unknown DMA
    // and the caller stays in trusted recovery with no other RNG owner.
    transport.start(&platform)?;
    let mut source = Rng::new(transport, queue)?;
    let sample = take_seed(&mut source, &platform);
    source.close_boot_source(&platform)?;
    sample
}

#[repr(C)]
struct Rela {
    offset: u64,
    info: u64,
    addend: u64,
}

#[repr(C)]
struct Handoff {
    image: u64,
    image_end: u64,
    rela: u64,
    rela_end: u64,
    protected_prefix: u64,
    first_l2: u64,
    direct_leaves: u64,
    slide: u64,
    entry: u64,
    vbar: u64,
    first_l3: u64,
}

const _: () = assert!(size_of::<Handoff>() == 88);

fn word_fits(addr: u64, start: u64, end: u64) -> bool {
    start <= addr && addr.checked_add(8).is_some_and(|last| last <= end)
}

fn validate_relocations() -> Result<(), Error> {
    let table = addr_of!(__el1_rela_start) as u64;
    let table_end = addr_of!(__el1_rela_end) as u64;
    let bytes = table_end.checked_sub(table).ok_or(Error::Address)? as usize;
    if table % 8 != 0
        || bytes == 0
        || bytes % size_of::<Rela>() != 0
        || bytes / size_of::<Rela>() > MAX_RELOCATIONS
        || table < addr_of!(__ro_start) as u64
        || table_end > addr_of!(__ro_end) as u64
    {
        return Err(Error::Address);
    }
    let text = addr_of!(__text_start) as u64;
    let kernel_end = addr_of!(__kernel_end) as u64;
    let file_ranges = [
        (ENTRY, addr_of!(__boot_phys_file_end) as u64),
        (text, addr_of!(__el1_text_file_end) as u64),
        (
            addr_of!(__ro_start) as u64,
            addr_of!(__el1_ro_file_end) as u64,
        ),
        (
            addr_of!(__el1_data_start) as u64,
            addr_of!(__el1_data_file_end) as u64,
        ),
    ];
    // SAFETY: the trusted ELF's table is pinned in the linked readonly range.
    let relocations =
        unsafe { core::slice::from_raw_parts(table as *const Rela, bytes / size_of::<Rela>()) };
    let mut previous = 0;
    for Rela {
        offset,
        info,
        addend,
    } in relocations
    {
        if *info != 1027
            || *offset <= previous
            || offset % 8 != 0
            || !file_ranges
                .iter()
                .any(|&(start, end)| word_fits(*offset, start, end))
            || !((ENTRY..=kernel_end - HIGH).contains(addend)
                || (text..=kernel_end).contains(addend))
        {
            return Err(Error::Response);
        }
        let mapped = if *offset < text {
            HIGH + *offset
        } else {
            *offset
        };
        // SAFETY: the offset is aligned and inside a validated file-backed
        // range. Its loaded word must match the trusted linker addend.
        if unsafe { (mapped as *const u64).read_volatile() } != *addend {
            return Err(Error::Response);
        }
        previous = *offset;
    }
    Ok(())
}

fn build_handoff(sample: u8) -> Result<Handoff, Error> {
    let image = addr_of!(__text_start) as u64;
    let image_end = addr_of!(__stack_guard) as u64;
    let text_end = addr_of!(__text_end) as u64;
    let ro_end = addr_of!(__ro_end) as u64;
    if !image.is_multiple_of(PAGE) || !(image < text_end && text_end < ro_end && ro_end < image_end)
    {
        return Err(Error::Address);
    }
    let bytes = image_end - image;
    let base = kernel_image_base(sample.into(), bytes).ok_or(Error::Address)?;
    let slide = base.wrapping_sub(image);
    let old_pa = image.checked_sub(HIGH).ok_or(Error::Address)?;
    if old_pa < ENTRY
        || old_pa
            .checked_add(bytes)
            .is_none_or(|end| end > KERNEL_POOL_END)
    {
        return Err(Error::Address);
    }
    let old = (HIGH + addr_of!(ram_l3) as u64 + ((old_pa - RAM_BASE) / PAGE) * 8) as *const u64;
    let l3 = addr_of!(el1_kaslr_l3) as u64;
    let new = (HIGH + l3) as *mut u64;
    let entry = el1_kaslr_resume as *const () as u64;
    let vbar = addr_of!(super::exception_vectors) as u64;
    if !(image..text_end).contains(&entry)
        || !(image..text_end).contains(&vbar)
        || !vbar.is_multiple_of(2048)
        || !text_end.is_multiple_of(PAGE)
        || !ro_end.is_multiple_of(PAGE)
    {
        return Err(Error::Address);
    }
    let pages = bytes / PAGE;
    for index in 0..pages {
        let linked = image + index * PAGE;
        let perms = if linked < text_end {
            NORMAL_RO_RX
        } else if linked < ro_end {
            NORMAL_RO_XN
        } else {
            NORMAL_RW_XN
        };
        let leaf = (old_pa + index * PAGE) | perms;
        // SAFETY: the interval fits in the preallocated table and in the
        // verified RAM map. No reachable L2 entry references these leaves.
        unsafe {
            if old.add(index as usize).read_volatile() != leaf {
                return Err(Error::Address);
            }
            new.add(index as usize).write_volatile(leaf);
        }
    }
    Ok(Handoff {
        image,
        image_end,
        rela: addr_of!(__el1_rela_start) as u64,
        rela_end: addr_of!(__el1_rela_end) as u64,
        protected_prefix: ro_end - image,
        first_l2: HIGH + addr_of!(el1_kaslr_l2) as u64 + ((base >> 21) & 511) * 8,
        direct_leaves: old as u64,
        slide,
        entry: entry.wrapping_add(slide),
        vbar: vbar.wrapping_add(slide),
        first_l3: l3,
    })
}

pub(super) enum Failure {
    Relocations,
    Entropy,
    Mapping,
}

/// Freeze the placement word before any other CPU or role can obtain it.
pub(super) fn seal_placement() {
    let pa = addr_of!(el1_kaslr_slide) as u64;
    let leaf = crate::machine::kernel_address::direct_leaf(pa);
    // SAFETY: CPU0 is entering the relocated image with IRQs masked. The
    // dedicated PA lies outside both the image and the identity entry page.
    unsafe {
        assert_eq!(leaf.read_volatile(), pa | NORMAL_RW_XN);
        leaf.write_volatile(0);
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        );
        leaf.write_volatile(pa | NORMAL_RO_XN);
        asm!("dsb ishst", "isb", options(nostack));
    }
}

/// Returning leaves the fixed, read-only resident startup available.
pub(super) fn relocate(info: &BootInfo) -> Failure {
    if timer::frequency() == 0 {
        return Failure::Entropy;
    }
    if validate_relocations().is_err() {
        return Failure::Relocations;
    }
    let Ok(sample) = early_rng(info) else {
        return Failure::Entropy;
    };
    let Ok(handoff) = build_handoff(sample) else {
        return Failure::Mapping;
    };
    // SAFETY: one CPU, IRQ masked. The physical boot page is the only low
    // mapping. The validated plan is on the fixed stack and never returns.
    unsafe {
        asm!(
            "dsb ishst", "msr ttbr0_el1, {identity}", "isb", "br {commit}",
            identity = in(reg) addr_of!(low_l1),
            commit = in(reg) el1_kaslr_commit as *const (),
            in("x0") &handoff,
            options(noreturn)
        );
    }
}
