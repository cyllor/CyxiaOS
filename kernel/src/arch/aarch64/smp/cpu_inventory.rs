//! One inventory per AArch64 boot. Each CPU captures its own EL1 facts before
//! ONLINE. The bootstrap CPU publishes the immutable result before admission.
//! CPU_ON is then closed for the boot, so readers never borrow reusable rows.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_contracts::{BootInfo, CPU_CAPACITY, RegionKind};
use cyxia_kernel_core::security::hal_capability_v040::{
    AdmissionState, Affinity, CpuId, CpuRecord, EligibilityQuery, FeatureReport, FeatureSet,
    HAL_CAPABILITY_MODEL_VERSION, HalError, HealthState, OnlineState, PlatformId, TopologyView,
};

const AFFINITY: u64 = 0x0000_00ff_00ff_ffff;
const VIRT: PlatformId = PlatformId::new(u64::from_be_bytes(*b"arm-virt"));
const CONTEXT: FeatureSet = FeatureSet::SCALAR
    .union(FeatureSet::FP)
    .union(FeatureSet::SIMD);
const SEALED: u64 = 1 << 63;
const _: () = assert!(CPU_CAPACITY <= 8);

// The physical slot indexes the table. Neither generation is a reusable
// external ID. Both are scoped to the current kernel boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootCpu {
    pub(crate) topology: u64,
    pub(crate) generation: u64,
}

// Only the DTB aperture and SPI are known at this stage. Driver identity,
// feature negotiation and stop proof remain with the actual function owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootDevice {
    pub(crate) topology: u64,
    pub(crate) irq: u32,
}

pub(crate) struct BootInventory {
    // Before seal, one bit per enrolled slot. Afterwards, exactly the same
    // membership with SEALED set. No second publisher can replace this view.
    enrolled: AtomicU64,
    frequency: AtomicU64,
    // One release-published word per slot. Low 40 bits hold MPIDR affinity,
    // followed by 8 feature bits and the nonzero order of enrollment.
    rows: [AtomicU64; CPU_CAPACITY],
    devices: [AtomicU64; 32],
    published: AtomicU64,
}

impl BootInventory {
    pub(crate) const fn new() -> Self {
        Self {
            enrolled: AtomicU64::new(0),
            frequency: AtomicU64::new(0),
            rows: [const { AtomicU64::new(0) }; CPU_CAPACITY],
            devices: [const { AtomicU64::new(0) }; 32],
            published: AtomicU64::new(0),
        }
    }

    pub(crate) fn register(
        &self,
        slot: usize,
        mpidr: u64,
        frequency: u64,
        pfr0: u64,
        mmfr0: u64,
    ) -> bool {
        // EL0/EL1 AArch64, 4 KiB translation and the shared generic counter
        // are mandatory. Reserved encodings confer no positive capability.
        if slot >= CPU_CAPACITY
            || mpidr & !AFFINITY != 0
            || !(1..=u64::from(u32::MAX)).contains(&frequency)
            || !matches!(pfr0 & 15, 1 | 2)
            || !matches!((pfr0 >> 4) & 15, 1 | 2)
            || (mmfr0 >> 28) & 15 > 1
        {
            return false;
        }
        if let Err(current) =
            self.frequency
                .compare_exchange(0, frequency, Ordering::AcqRel, Ordering::Acquire)
            && current != frequency
        {
            return false;
        }
        // user.S always spills q0..q31, FPCR and FPSR, even for a scalar
        // program. FP and AdvSIMD encodings must agree. No SVE/SME state
        // can be promised by this context format.
        let features = match (pfr0 >> 16) & 0xff {
            0x00 | 0x11 => CONTEXT,
            _ => FeatureSet::SCALAR,
        };
        let bit = 1 << slot;
        // Every failed strong CAS requires another successful registration
        // (at most CPU_CAPACITY) or terminal publication.
        let mut before = self.enrolled.load(Ordering::Acquire);
        loop {
            if before & (SEALED | bit) != 0 {
                return false;
            }
            match self.enrolled.compare_exchange(
                before,
                before | bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => before = actual,
            }
        }
        let generation = u64::from(before.count_ones()) + 1;
        self.rows[slot].store(
            mpidr | (features.bits() << 40) | (generation << 48),
            Ordering::Release,
        );
        true
    }

    pub(crate) fn seal(&self, info: &BootInfo, online: u64) -> bool {
        let count = info.cpu_count;
        if !(1..=CPU_CAPACITY).contains(&count)
            || online != (1 << count) - 1
            || self.enrolled.load(Ordering::Acquire) != online
            || !(1..=info.ram.len()).contains(&info.ram_count)
        {
            return false;
        }
        for (i, region) in info.ram[..info.ram_count].iter().enumerate() {
            if region.kind != RegionKind::Ram
                || region.len == 0
                || region.end().is_err()
                || info.ram[..i].iter().any(|other| region.overlaps(*other))
            {
                return false;
            }
        }
        let Some(devices) = info.virtio.get(..info.virtio_count) else {
            return false;
        };
        // These are the same fixed virt apertures used by FDT validation
        // and the board's MMIO adapter. An empty device list is valid.
        for (i, device) in devices.iter().enumerate() {
            let start = device.base.0;
            let Some(end) = start.checked_add(device.len) else {
                return false;
            };
            if start < 0x0a00_0000
                || end > 0x0a20_0000
                || !start.is_multiple_of(0x200)
                || device.len < 0x200
                || !(32..1020).contains(&device.irq)
                || devices[..i].iter().any(|prior| {
                    prior.irq == device.irq
                        || (prior.base.0 < end && start < prior.base.0 + prior.len)
                })
            {
                return false;
            }
        }
        let mut records = [CpuRecord {
            cpu: CpuId::new(0),
            generation: 0,
            online: OnlineState::Online,
            health: HealthState::Healthy,
            admission: AdmissionState::Admitted,
            features: FeatureReport::Unknown,
        }; CPU_CAPACITY];
        let mut observed = 0u64;
        for (slot, cpu) in records[..count].iter_mut().enumerate() {
            let row = self.rows[slot].load(Ordering::Acquire);
            let Some(index) = info.cpus[..count]
                .iter()
                .position(|r| r.affinity == row & AFFINITY)
            else {
                return false;
            };
            if observed & (1 << index) != 0 || row >> 48 == 0 {
                return false;
            }
            observed |= 1 << index;
            cpu.cpu = CpuId::new(slot as u32);
            cpu.generation = row >> 48;
            cpu.features = FeatureReport::Known(FeatureSet::from_bits((row >> 40) & 255));
        }
        // Sealing is the next event after the last enrollment. Hotplug and
        // replacing a live topology would require a separate reader drain.
        let generation = count as u64 + 1;
        let Ok(view) = TopologyView::new(
            HAL_CAPABILITY_MODEL_VERSION,
            VIRT,
            generation,
            &records[..count],
        ) else {
            return false;
        };
        let full = match view.eligibility(&EligibilityQuery {
            expected_generation: generation,
            required_features: CONTEXT,
            affinity: Affinity::Any,
        }) {
            Ok(set) => set
                .candidates()
                .iter()
                .fold(0, |mask, c| mask | 1u64 << c.cpu.raw()),
            Err(HalError::NoEligibleCandidate) => 0,
            Err(_) => return false,
        };
        if self
            .enrolled
            .compare_exchange(online, SEALED | online, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        for (row, device) in self.devices.iter().zip(devices) {
            row.store(
                device.base.0 | u64::from(device.irq) << 32,
                Ordering::Relaxed,
            );
        }
        // One publication covers the cohort, full-context subset and MMIO.
        self.published
            .store(online | full << 8 | generation << 16, Ordering::Release);
        true
    }

    fn lookup(&self, slot: usize, mpidr: u64, offset: usize) -> Option<BootCpu> {
        let row = self.rows.get(slot)?;
        let snapshot = self.published.load(Ordering::Acquire);
        if snapshot & (1 << (offset + slot)) == 0 {
            return None;
        }
        let row = row.load(Ordering::Relaxed);
        (row & AFFINITY == mpidr).then_some(BootCpu {
            topology: snapshot >> 16,
            generation: row >> 48,
        })
    }

    pub(crate) fn context(&self, slot: usize, mpidr: u64) -> Option<BootCpu> {
        self.lookup(slot, mpidr, 8)
    }

    pub(crate) fn irq(&self, slot: usize, mpidr: u64) -> Option<BootCpu> {
        self.lookup(slot, mpidr, 0)
    }

    // Cold queue binding only. No MMIO or queue operations are performed.
    pub(crate) fn device(&self, base: u64) -> Option<BootDevice> {
        let topology = self.published.load(Ordering::Acquire) >> 16;
        if topology == 0 || base == 0 {
            return None;
        }
        self.devices.iter().find_map(|entry| {
            let row = entry.load(Ordering::Relaxed);
            (row & u64::from(u32::MAX) == base).then_some(BootDevice {
                topology,
                irq: (row >> 32) as u32,
            })
        })
    }
}
