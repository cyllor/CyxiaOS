//! DMA/cache adapter for the pinned ARM virt board; device protocol is separate.
use core::ops::Range;
#[cfg(any(feature = "v020-production-diagnostic", cyxia_startup_catalog))]
use core::ptr::addr_of;
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_contracts::{
    BootInfo, VirtioMmioResource,
    virtio::{Deployment, NativeDevice, Registration},
};
use cyxia_driver_virtio::{Error, MappedRegion, MmioProbe, Platform, Transport};
#[cfg(any(feature = "v020-production-diagnostic", cyxia_startup_catalog))]
use cyxia_kernel_core::{frame_meta_v0199::Owner, security::Error as LedgerError};

const VIRTIO_MMIO: Range<u64> = 0x0a00_0000..0x0a20_0000;
const VIRTIO_MMIO_BYTES: usize = 0x200;

// One bit per hardware function in the board's mapped aperture, independent
// of discovery order and CPU. Only cold binding or a proven handoff writes it.
const FUNCTION_SLOTS: usize = (VIRTIO_MMIO.end - VIRTIO_MMIO.start) as usize / VIRTIO_MMIO_BYTES;
static CLAIMED: [AtomicU64; FUNCTION_SLOTS.div_ceil(64)] =
    [const { AtomicU64::new(0) }; FUNCTION_SLOTS.div_ceil(64)];

#[cfg(feature = "v020-production")]
#[path = "virtio_dma_stop.rs"]
mod dma_stop;
#[cfg(feature = "v0302-cdcf-device-irqs")]
#[path = "virtio_irq.rs"]
pub(crate) mod irq;
#[cfg(feature = "v020-production")]
pub(crate) use dma_stop::{DMA_STOP_DEVICES, registered_dma, reset_registered_dma};

// This optional observation is owned by the same CPU0 I/O caller. Its
// counters are local diagnostic ordinals, never request/receipt identities.
// No observation participates in admission, settlement or device custody.
// It covers drive_metered's transfer/flush work only. Attach and finish_io's
// recovery checkpoints retain their original path outside this active scope.
pub(crate) mod block_budget_observation {
    #[derive(Clone, Copy)]
    #[repr(u64)]
    pub(crate) enum Work {
        Begin = 1,
        Drain = 2,
        Poll = 3,
        Copy = 4,
        Acknowledge = 5,
    }

    #[cfg(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial"))]
    mod enabled {
        use super::Work;
        use cyxia_arch_aarch64::{cpu, timer};
        use cyxia_kernel_core::security::Error as SecurityError;
        use core::sync::atomic::{AtomicU64, Ordering};

        const MAGIC: u64 = 0x4359_5842_4247_3031;
        const ACTIVE: usize = 3;
        const FROZEN: usize = 4;
        const PHASE: usize = 8;
        const DRIVER_STAGE: usize = 9;
        const ORDINAL: usize = 10;
        const POLL_ORDINAL: usize = 11;
        const PREVIOUS: usize = 12;
        const ENTRY: usize = 15;
        const EXIT: usize = 18;
        const WORK_ENTRY: usize = 21;
        const WORK_EXIT: usize = 24;
        const FLAGS: usize = 30;
        const PREVIOUS_VALID: u64 = 1;
        const ENTRY_VALID: u64 = 2;
        const EXIT_VALID: u64 = 4;
        const WORK_ENTRY_VALID: u64 = 8;
        const WORK_EXIT_VALID: u64 = 16;
        const CLOCK_UNCERTAIN: u64 = 32;
        const OBSERVATION_UNCERTAIN: u64 = 64;

        // All permanent state, including guards and publication words, is
        // inside these 256 bytes and charged by kernel_metadata_charge().
        #[unsafe(export_name = "V0303_SCRATCH_BLOCK_BUDGET_OBSERVATION")]
        static RECORD: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
        pub(crate) const METADATA_BYTES: usize = core::mem::size_of_val(&RECORD);
        const _: () = assert!(METADATA_BYTES == 256);

        fn get(at: usize) -> u64 {
            RECORD[at].load(Ordering::Relaxed)
        }
        fn put(at: usize, value: u64) {
            RECORD[at].store(value, Ordering::Relaxed);
        }
        fn writable() -> bool {
            cpu::slot() == 0 && get(ACTIVE) != 0 && get(FROZEN) == 0
        }
        fn begin_update() -> u64 {
            let even = get(2).wrapping_add(2) & !1;
            RECORD[2].store(even | 1, Ordering::Release);
            RECORD[31].store(even | 1, Ordering::Release);
            even
        }
        fn end_update(even: u64) {
            RECORD[31].store(even, Ordering::Release);
            RECORD[2].store(even, Ordering::Release);
        }
        fn flag(value: u64) {
            put(FLAGS, get(FLAGS) | value);
        }
        // Raw architectural wall ticks bracket the separate per-vCPU CPU
        // sample. This is observation only: do not reject, clamp or retry a
        // clock. A zero frequency or regression remains explicit uncertainty.
        fn sample() -> [u64; 3] {
            let before = timer::ticks();
            let cpu = timer::cpu_ticks();
            [before, cpu, timer::ticks()]
        }
        fn stamp(at: usize, value: [u64; 3]) {
            for (cell, value) in RECORD[at..at + 3].iter().zip(value) {
                cell.store(value, Ordering::Relaxed);
            }
            if value[0] > value[2] || get(29) == 0 {
                flag(CLOCK_UNCERTAIN);
            }
        }
        fn follows(at: usize, value: [u64; 3]) {
            if value[0] < get(at + 2) || value[1] < get(at + 1) {
                flag(CLOCK_UNCERTAIN);
            }
        }

        pub(crate) fn enter() -> bool {
            if cpu::slot() != 0 || get(FROZEN) != 0 {
                return false;
            }
            if get(ACTIVE) != 0 {
                flag(OBSERVATION_UNCERTAIN);
                return false;
            }
            let sequence = begin_update();
            for cell in &RECORD[3..31] {
                cell.store(0, Ordering::Relaxed);
            }
            put(0, MAGIC);
            // v4 retains v3's CPU-only callback endpoints. The six former
            // inner wall words carry existing Recovery budget samples;
            // no extra clock reads or permanent storage are introduced.
            put(1, 4);
            put(ACTIVE, 1);
            put(7, u64::MAX);
            put(29, timer::frequency());
            end_update(sequence);
            true
        }
        pub(crate) fn leave(owned: bool) {
            if owned && writable() {
                let sequence = begin_update();
                put(ACTIVE, 0);
                end_update(sequence);
            }
        }
        pub(crate) fn request(kind: u64, sector: u64) {
            if writable() {
                let sequence = begin_update();
                put(5, kind);
                put(6, sector);
                end_update(sequence);
            }
        }
        pub(crate) fn before(work: Work, part: u64) {
            if !writable() {
                return;
            }
            let value = sample();
            let sequence = begin_update();
            put(PHASE, work as u64 * 2);
            put(7, part);
            put(DRIVER_STAGE, 0);
            put(POLL_ORDINAL, 0);
            put(FLAGS, get(FLAGS) & !WORK_EXIT_VALID);
            stamp(WORK_ENTRY, value);
            flag(WORK_ENTRY_VALID);
            end_update(sequence);
        }
        pub(crate) fn after(work: Work) {
            if !writable() {
                return;
            }
            let value = sample();
            let sequence = begin_update();
            if get(PHASE) != work as u64 * 2 {
                flag(OBSERVATION_UNCERTAIN);
            }
            follows(WORK_ENTRY, value);
            stamp(WORK_EXIT, value);
            flag(WORK_EXIT_VALID);
            put(PHASE, work as u64 * 2 + 1);
            if !matches!(work, Work::Drain) {
                put(DRIVER_STAGE, 0);
            }
            put(POLL_ORDINAL, 0);
            end_update(sequence);
        }
        pub(crate) fn checkpoint_enter(owned: bool) -> bool {
            if !owned || !writable() {
                return false;
            }
            // Leave the real checkpoint's deadline and debit samples to
            // the caller. Avoid four diagnostic wall reads per callback.
            let cpu = timer::cpu_ticks();
            let sequence = begin_update();
            // CPU0 is the sole writer while this sequence is odd. Compute
            // both ordinals and publish the flags once per endpoint.
            let phase = get(PHASE);
            let ordinal = get(ORDINAL).saturating_add(1);
            let poll = if phase == Work::Poll as u64 * 2 {
                get(POLL_ORDINAL).saturating_add(1)
            } else {
                if phase / 2 != Work::Drain as u64 && phase != Work::Begin as u64 * 2 {
                    put(DRIVER_STAGE, 0);
                }
                0
            };
            let mut flags = get(FLAGS) & !EXIT_VALID;
            if ordinal == u64::MAX || poll == u64::MAX {
                flags |= OBSERVATION_UNCERTAIN;
            }
            if flags & PREVIOUS_VALID != 0 && cpu < get(PREVIOUS + 1) {
                flags |= CLOCK_UNCERTAIN;
            }
            put(ORDINAL, ordinal);
            put(POLL_ORDINAL, poll);
            put(ENTRY + 1, cpu);
            for at in [12, 14, 15, 17, 18, 20] {
                put(at, 0);
            }
            put(FLAGS, flags | ENTRY_VALID);
            end_update(sequence);
            true
        }
        pub(crate) fn checkpoint_exit(observed: bool, error: Option<SecurityError>) {
            if !observed || !writable() {
                return;
            }
            let cpu = timer::cpu_ticks();
            let sequence = begin_update();
            let mut flags = get(FLAGS) | EXIT_VALID;
            if cpu < get(ENTRY + 1) {
                flags |= CLOCK_UNCERTAIN;
            }
            put(EXIT + 1, cpu);
            if let Some(error) = error {
                // Domain 1 is SecurityError, not a driver discriminant.
                // This sample follows the refusal and cannot enlarge its grant.
                put(27, 1);
                put(28, error as u64);
                put(ACTIVE, 0);
                put(FROZEN, 1);
            } else {
                put(PREVIOUS + 1, cpu);
                flags |= PREVIOUS_VALID;
            }
            put(FLAGS, flags);
            end_update(sequence);
        }
        pub(crate) fn queue_stage(stage: u64) {
            // Platform::diagnostic_stage permits scalar copying only. No
            // clock, scheduling, owner borrow or device access occurs here.
            if writable()
                && (get(PHASE) == Work::Poll as u64 * 2
                    || get(PHASE) == Work::Drain as u64 * 2
                    || (get(PHASE) == Work::Begin as u64 * 2 && (36..=40).contains(&stage)))
            {
                let sequence = begin_update();
                put(DRIVER_STAGE, stage);
                end_update(sequence);
            }
        }
        /// Copy an already obtained budget value while this exact callback
        /// is in progress. 1=decision (grant start, CPU), 2=wall check,
        /// 3=settlement end, 4=full refill attempt, 5=new grant start,
        /// 6=CPU continuation allowed, 7=separate batch, 8=partial refill.
        /// The stage mask and values are diagnostics, never debit authority.
        pub(crate) fn recovery_budget_step(stage: u8, first: u64, second: u64) {
            if !(1..=8).contains(&stage) || !writable()
                || get(FLAGS) & (ENTRY_VALID | EXIT_VALID) != ENTRY_VALID
            {
                return;
            }
            let sequence = begin_update();
            match stage {
                1 => { put(12, first); put(14, second); }
                2 => put(15, first),
                3 => put(17, first),
                5 => put(18, first),
                _ => (),
            }
            put(20, get(20) | 1u64 << (stage - 1));
            end_update(sequence);
        }
    }

    #[cfg(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial"))]
    pub(crate) use enabled::*;

    #[cfg(not(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial")))]
    mod disabled {
        use super::Work;
        use cyxia_kernel_core::security::Error as SecurityError;
        #[inline(always)] pub(crate) fn enter() -> bool { false }
        #[inline(always)] pub(crate) fn leave(_: bool) {}
        #[inline(always)] pub(crate) fn request(_: u64, _: u64) {}
        #[inline(always)] pub(crate) fn before(_: Work, _: u64) {}
        #[inline(always)] pub(crate) fn after(_: Work) {}
        #[inline(always)] pub(crate) fn checkpoint_enter(_: bool) -> bool { false }
        #[inline(always)] pub(crate) fn checkpoint_exit(_: bool, _: Option<SecurityError>) {}
        #[inline(always)] pub(crate) fn recovery_budget_step(_: u8, _: u64, _: u64) {}
    }
    #[cfg(not(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial")))]
    pub(crate) use disabled::*;
}

#[cfg(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial"))]
pub(crate) const BLOCK_BUDGET_OBSERVATION_BYTES: usize = block_budget_observation::METADATA_BYTES;

pub struct Board;

fn dma_line_bytes() -> usize {
    let ctr: u64;
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    4usize << ((ctr >> 16) & 15)
}

/// The caller supplies whole mapped lines with a single writer. Driver-owned
/// descriptors and device-owned used records occupy separate physical pages.
unsafe fn maintain_dma(first: usize, bytes: usize, line: usize, op: cyxia_driver_virtio::DmaSync) {
    use cyxia_driver_virtio::DmaSync;
    for at in (first..first + bytes).step_by(line) {
        unsafe {
            match op {
                DmaSync::Publish => core::arch::asm!("dc cvac, {}", in(reg) at, options(nostack)),
                DmaSync::PrepareWrite => {
                    core::arch::asm!("dc civac, {}", in(reg) at, options(nostack))
                }
                DmaSync::Acquire => core::arch::asm!("dc ivac, {}", in(reg) at, options(nostack)),
            }
        }
    }
    Board.barrier();
}

#[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
fn verified_binding(
    mapping: usize,
    device: u32,
) -> Result<crate::smp::cpu_inventory::BootDevice, Error> {
    let base = (mapping as u64)
        .checked_sub(crate::HIGH)
        .ok_or(Error::Address)?;
    crate::smp::CPU_FACTS
        .authorized_device(base, device, || {
            let region = MappedRegion {
                base: mapping,
                len: VIRTIO_MMIO_BYTES,
            };
            // SAFETY: authorized_device found the exact previously claimed
            // boot aperture before reaching this read-only identification probe.
            unsafe { Transport::probe_mmio(region) }
                .ok()
                .map(|probe| probe.function())
        })
        .ok_or(Error::Device)
}

#[cfg(feature = "v020-production")]
impl Board {
    // The fixed inventory is only published by the signed and device-IRQ
    // boots. The other profiles retain their transport and DMA checks.
    fn recheck_dma_binding(&self, mapping: usize, device: u32) -> Result<(), Error> {
        #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
        verified_binding(mapping, device)?;
        #[cfg(not(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs")))]
        let _ = (mapping, device);
        Ok(())
    }
}

#[cfg(feature = "v020-production")]
fn board_queue_dma(
    transport: usize,
    device: u32,
    index: u32,
    pa: u64,
    len: usize,
    retained: bool,
) -> Result<(), Error> {
    let transport_pa = (transport as u64)
        .checked_sub(crate::HIGH)
        .ok_or(Error::Address)?;
    if !VIRTIO_MMIO.contains(&transport_pa)
        || !transport_pa.is_multiple_of(4)
        || transport_pa + VIRTIO_MMIO_BYTES as u64 > VIRTIO_MMIO.end
    {
        return Err(Error::Address);
    }
    if !matches!((device, index), (1, 0 | 1) | (2 | 4, 0)) {
        return Err(Error::Unsupported);
    }
    Board.recheck_dma_binding(transport, device)?;
    if !retained {
        dma_stop::preflight(transport_pa, device, index)?;
    }
    #[cfg(any(feature = "v020-production-diagnostic", cyxia_startup_catalog))]
    {
        let offset = (transport_pa - VIRTIO_MMIO.start) as u32;
        let owner = Owner {
            // Device slots are separate from task slots. The low bits of
            // the register-aligned offset distinguish the two net queues.
            slot: 0x8000_0000 | offset | index,
            // The permanent aperture owner survives proven queue resets.
            generation: 1,
        };
        let arena = dma_arena()?;
        let end = pa.checked_add(len as u64).ok_or(Error::Address)?;
        if pa < arena.start || end > arena.end {
            return Err(Error::Address);
        }
        let claim = if retained {
            crate::smp::production::frames::confirms_static_dma(pa..end, owner)
        } else {
            crate::smp::production::frames::claim_static_dma(pa..end, owner)
        };
        claim.map_err(|error| match error {
            LedgerError::Busy => Error::Busy,
            _ => Error::Address,
        })?;
    }
    #[cfg(not(any(feature = "v020-production-diagnostic", cyxia_startup_catalog)))]
    let _ = (pa, len);
    if retained {
        let mask = 1u16 << index;
        if !dma_stop::registered_dma()
            .iter()
            .flatten()
            .any(|r| r.mmio_pa == transport_pa && r.device_id == device && r.queues & mask != 0)
        {
            return Err(Error::Device);
        }
    } else {
        dma_stop::register(transport_pa, device, index)?;
    }
    Ok(())
}

// SAFETY: CPU0 admits statically pinned DMA pools through bounded kernel RAM
// aliases. The FrameMeta admission below assigns a physical owner to each span.
unsafe impl Platform for Board {
    fn diagnostic_stage(&self, stage: u64) {
        #[cfg(all(target_arch = "aarch64", cyxia_startup_catalog, feature = "v0303-native-owner-trial"))]
        block_budget_observation::queue_stage(stage);
        let _ = stage;
    }
    fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
        let pa = crate::machine::kernel_address::ram_pa(address as u64, len as u64)
            .ok_or(Error::Address)?;
        let end = pa.checked_add(len as u64).ok_or(Error::Address)?;
        if pa < cyxia_platform_virt::ENTRY || end > cyxia_platform_virt::KERNEL_POOL_END {
            return Err(Error::Address);
        }
        Ok(pa)
    }
    #[cfg(feature = "v020-production")]
    fn admit_queue_dma(
        &self,
        transport: usize,
        device: u32,
        index: u32,
        pa: u64,
        len: usize,
    ) -> Result<(), Error> {
        board_queue_dma(transport, device, index, pa, len, false)
    }
    #[cfg(feature = "v020-production")]
    fn recheck_queue_dma(
        &self,
        transport: usize,
        device: u32,
        index: u32,
        pa: u64,
        len: usize,
    ) -> Result<(), Error> {
        board_queue_dma(transport, device, index, pa, len, true)
    }
    fn dma_cache(&self, _device: u32) -> cyxia_driver_virtio::DmaCache {
        cyxia_driver_virtio::DmaCache::NonCoherent {
            line_bytes: dma_line_bytes(),
            maintain: maintain_dma,
        }
    }
    unsafe fn sync(&self, address: usize, len: usize) {
        // Legacy users supply an exclusively owned mapped range.
        if len != 0 {
            let line = dma_line_bytes();
            let first = address & !(line - 1);
            let last = (address + len - 1) & !(line - 1);
            unsafe {
                maintain_dma(
                    first,
                    last - first + line,
                    line,
                    cyxia_driver_virtio::DmaSync::PrepareWrite,
                )
            };
        }
    }
    fn barrier(&self) {
        unsafe {
            core::arch::asm!("dsb sy", options(nostack));
        }
    }
    fn now_ms(&self) -> u64 {
        cyxia_arch_aarch64::timer::ticks() / (cyxia_arch_aarch64::timer::frequency() / 1000).max(1)
    }
    fn now_ns(&self) -> u64 {
        let ticks = cyxia_arch_aarch64::timer::ticks();
        let frequency = cyxia_arch_aarch64::timer::frequency().max(1);
        cyxia_arch_aarch64::timer::wall_ns_from_ticks(ticks, frequency).unwrap_or(u64::MAX)
    }
}

#[cfg(any(feature = "v020-production-diagnostic", cyxia_startup_catalog))]
fn dma_arena() -> Result<Range<u64>, Error> {
    unsafe extern "C" {
        static __sec_n_dma_start: u8;
        static __sec_n_dma_end: u8;
    }
    let start = addr_of!(__sec_n_dma_start) as u64;
    let end = addr_of!(__sec_n_dma_end) as u64;
    let len = end.checked_sub(start).ok_or(Error::Address)?;
    let pa = crate::machine::kernel_address::ram_pa(start, len).ok_or(Error::Address)?;
    Ok(pa..pa.checked_add(len).ok_or(Error::Address)?)
}

/// Read-only discovery never borrows a live driver's queues or changes device state.
pub(crate) struct MmioDevice {
    resource: VirtioMmioResource,
    probe: MmioProbe,
    driver: Registration,
}

impl MmioDevice {
    fn resolve(
        resource: VirtioMmioResource,
        probe: MmioProbe,
        deployment: Deployment,
    ) -> Result<Self, Error> {
        let driver =
            Registration::resolve(probe.function(), deployment).map_err(|_| Error::Unsupported)?;
        Ok(Self {
            resource,
            probe,
            driver,
        })
    }

    pub(crate) fn resource(&self) -> VirtioMmioResource {
        self.resource
    }

    pub(crate) fn bind(self) -> Result<Transport, Error> {
        self.bind_for(Deployment::NATIVE)
    }

    #[cfg(feature = "v0302-cdcf-device-irqs")]
    pub(crate) fn bind_with_irq(
        self,
        gic: &cyxia_driver_gicv2::Gic,
    ) -> Result<(Transport, irq::DeviceIrq), Error> {
        if self.driver.kind() != NativeDevice::Entropy {
            return Err(Error::Unsupported);
        }
        let resource = self.resource;
        let transport = self.bind()?;
        let irq =
            irq::DeviceIrq::claim(resource.irq, (crate::HIGH + resource.base.0) as usize, gic)?;
        Ok((transport, irq))
    }

    pub(crate) fn bind_for(self, deployment: Deployment) -> Result<Transport, Error> {
        // The transient pre-SMP KASLR source has its own reset-before-
        // release protocol in sample_boot_entropy and never reaches here.
        #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
        let (resource, function, driver) = {
            if !crate::smp::CPU_FACTS.matches_resource(self.resource) {
                return Err(Error::Address);
            }
            (self.resource, self.probe.function(), self.driver)
        };
        let (transport, _) = self.claim(deployment)?;
        #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
        if !crate::smp::CPU_FACTS.bind_device(resource, function, driver, deployment) {
            // Keep the physical claim quarantined on disagreement.
            return Err(Error::Device);
        }
        Ok(transport)
    }

    fn claim(self, deployment: Deployment) -> Result<(Transport, usize), Error> {
        self.driver
            .admit(deployment)
            .map_err(|_| Error::Unsupported)?;
        let slot = (self.resource.base.0 - VIRTIO_MMIO.start) as usize / VIRTIO_MMIO_BYTES;
        let bit = 1 << (slot % 64);
        if CLAIMED[slot / 64].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
            return Err(Error::Busy);
        }
        // Boot serializes native driver handoff. Recheck the header and the
        // selected function. A failed bind quarantines the reserved function.
        let transport = unsafe { self.probe.bind_registered(self.driver)? };
        Ok((transport, slot))
    }

    #[cfg(feature = "v020-el1-kaslr")]
    pub(crate) fn sample_boot_entropy<T>(
        self,
        memory: impl FnOnce() -> &'static mut cyxia_driver_virtio::QueueMemory,
        platform: &impl Platform,
        sample: impl FnOnce(&mut cyxia_driver_virtio::rng::Rng) -> Result<T, Error>,
    ) -> Result<T, Error> {
        use cyxia_driver_virtio::{Queue, rng::Rng};
        if self.driver.kind() != NativeDevice::Entropy {
            return Err(Error::Unsupported);
        }
        let (mut transport, slot) = self.claim(Deployment::NATIVE)?;
        transport.negotiate(platform)?;
        let queue = Queue::configure(&mut transport, memory(), 0, platform)?;
        transport.start(platform)?;
        let mut source = Rng::new(transport, queue)?;
        let result = sample(&mut source);
        // Only this one-shot source can transfer its claim. The same owner
        // must prove reset and queue disable; timeout retains the reservation.
        source.close_boot_source(platform)?;
        CLAIMED[slot / 64].fetch_and(!(1 << (slot % 64)), Ordering::Release);
        result
    }
}

fn mmio_probes(
    info: &BootInfo,
) -> Result<impl Iterator<Item = (NativeDevice, (VirtioMmioResource, MmioProbe))> + '_, Error> {
    let resources = info.virtio.get(..info.virtio_count).ok_or(Error::Address)?;
    Ok(resources.iter().copied().filter_map(|resource| {
        let pa = resource.base.0;
        if !VIRTIO_MMIO.contains(&pa)
            || !pa.is_multiple_of(VIRTIO_MMIO_BYTES as u64)
            || resource.len < VIRTIO_MMIO_BYTES as u64
            || pa.checked_add(resource.len)? > VIRTIO_MMIO.end
        {
            return None;
        }
        let registers = MappedRegion {
            base: usize::try_from(crate::HIGH.checked_add(pa)?).ok()?,
            len: VIRTIO_MMIO_BYTES,
        };
        // The validated DTB resource is inside the board's mapped Device window.
        let probe = unsafe { Transport::probe_mmio(registers) }.ok()?;
        Some((NativeDevice::from_id(probe.device_id())?, (resource, probe)))
    }))
}

pub(crate) fn mmio_devices(
    info: &BootInfo,
) -> Result<impl Iterator<Item = (NativeDevice, MmioDevice)> + '_, Error> {
    Ok(mmio_probes(info)?.filter_map(|(kind, (resource, probe))| {
        Some((
            kind,
            MmioDevice::resolve(resource, probe, Deployment::NATIVE).ok()?,
        ))
    }))
}

fn find_mmio_for(
    info: &BootInfo,
    kind: NativeDevice,
    deployment: Deployment,
) -> Result<Option<MmioDevice>, Error> {
    // Resolve the physical singleton before selecting a source. A second RNG
    // must not disappear from ambiguity checks because it has another vendor.
    kind.select(mmio_probes(info)?)
        .map_err(|_| Error::Device)?
        .map(|(resource, probe)| MmioDevice::resolve(resource, probe, deployment))
        .transpose()
}

pub(crate) fn find_mmio(info: &BootInfo, kind: NativeDevice) -> Result<Option<MmioDevice>, Error> {
    find_mmio_for(info, kind, Deployment::NATIVE)
}

pub(crate) fn find_transport(info: &BootInfo, kind: NativeDevice) -> Result<Transport, Error> {
    find_transport_for(info, kind, Deployment::NATIVE)
}

pub(crate) fn find_transport_for(
    info: &BootInfo,
    kind: NativeDevice,
    deployment: Deployment,
) -> Result<Transport, Error> {
    find_mmio_for(info, kind, deployment)?
        .ok_or(Error::Device)?
        .bind_for(deployment)
}
