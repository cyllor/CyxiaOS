//! Exercise the board's actual route owner and hard-IRQ receipt. The host
//! provides register reads, GIC operations and a stopped queue observation.
#![cfg(any(feature = "v0303-realtime", feature = "v0302-candidate"))]
#![allow(dead_code)]

extern crate self as cyxia_arch_aarch64;
extern crate self as cyxia_driver_gicv2;
extern crate self as cyxia_driver_virtio;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use cyxia_contracts::{
    BootInfo, MemoryRegion, PhysAddr, PlatformError, RegionKind, VirtioMmioResource,
    virtio::{Deployment, Registration, VirtioFunction},
};

const HIGH: u64 = 0xffff_0000_0000_0000;
const BASE: u64 = 0x0a00_0000;
const IRQ: u32 = 48;
const MAPPING: usize = (HIGH + BASE) as usize;
static ONLINE: AtomicU64 = AtomicU64::new(15);
static VENDOR: AtomicU32 = AtomicU32::new(1234);

#[path = "../../../kernel/src/arch/aarch64/smp/cpu_inventory.rs"]
pub(crate) mod cpu_inventory;
mod smp {
    pub(crate) use crate::cpu_inventory;
    pub(crate) static CPU_FACTS: cpu_inventory::BootInventory = cpu_inventory::BootInventory::new();
    pub fn fatal(code: u64) -> ! {
        panic!("unexpected terminal stop {code}")
    }
}
#[path = "../../../kernel/src/platform/virt/virtio_irq.rs"]
mod irq;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Device,
    Busy,
    Address,
    Unsupported,
    Exhausted,
    Queue,
}
pub trait Platform {
    fn now_ms(&self) -> u64;
}
pub struct Board;
impl Platform for Board {
    fn now_ms(&self) -> u64 {
        100
    }
}
mod cpu {
    pub fn exception_admission_closed() -> bool {
        false
    }
}

pub mod rng {
    use super::*;
    pub struct BatchedRng(pub u32);
    impl BatchedRng {
        pub fn irq_progress(&self, mapping: usize) -> Result<(u32, u32, u64), Error> {
            if mapping != MAPPING {
                return Err(Error::Queue);
            }
            Ok((21, self.0, 8))
        }
    }
}

fn function() -> VirtioFunction {
    VirtioFunction::Mmio {
        version: 2,
        vendor: VENDOR.load(Ordering::Acquire),
        device: 4,
    }
}
fn verified_binding(mapping: usize, device: u32) -> Result<cpu_inventory::BootDevice, Error> {
    let base = (mapping as u64).checked_sub(HIGH).ok_or(Error::Address)?;
    smp::CPU_FACTS
        .authorized_device(base, device, || Some(function()))
        .ok_or(Error::Device)
}

#[derive(Clone, Copy)]
pub enum IrqAck {
    Active { token: u32, id: u32 },
    Spurious,
}
#[derive(Default)]
pub struct Gic {
    enabled: AtomicBool,
    mask_fails: AtomicBool,
    swap_on_route: AtomicBool,
    target: AtomicU32,
    writes: AtomicU32,
}
impl Gic {
    fn mask(&self, id: u32) -> Result<(), PlatformError> {
        assert_eq!(id, IRQ);
        if self.mask_fails.load(Ordering::Acquire) {
            return Err(PlatformError::Again);
        }
        self.enabled.store(false, Ordering::Release);
        Ok(())
    }
    fn unmask(&self, id: u32) -> Result<(), PlatformError> {
        assert_eq!(id, IRQ);
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }
    fn active(&self, _: u32) -> bool {
        false
    }
    fn enabled(&self, _: u32) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
    fn spi_target_mask(&self, _: u32) -> Result<u8, PlatformError> {
        Ok(self.target.load(Ordering::Acquire) as u8)
    }
    fn end_masked_spi(&self, ack: IrqAck) -> Result<(), PlatformError> {
        let IrqAck::Active { id, .. } = ack else {
            panic!("spurious")
        };
        self.mask(id)
    }
}
mod machine {
    pub mod panic_stop {
        use super::super::*;
        pub const CPU_CAPACITY: usize = cyxia_contracts::CPU_CAPACITY;
        pub fn irq_cpu(slot: usize) -> Option<u64> {
            (ONLINE.load(Ordering::Acquire) & (1 << slot) != 0).then_some((slot as u64) << 32)
        }
        pub fn route_device_spi(
            gic: &Gic,
            id: u32,
            slot: usize,
            healthy: u64,
            draining: u64,
        ) -> Result<u8, PlatformError> {
            assert_eq!(id, IRQ);
            assert_ne!(healthy & !draining & (1 << slot), 0);
            assert!(!gic.enabled(id));
            gic.writes.fetch_add(1, Ordering::AcqRel);
            let target = 1 << (3 - slot);
            gic.target.store(target, Ordering::Release);
            if gic.swap_on_route.swap(false, Ordering::AcqRel) {
                VENDOR.store(777, Ordering::Release);
            }
            Ok(target as u8)
        }
    }
}

#[test]
fn failed_mask_fences_all_arms_until_same_target_is_verified_and_old_receipts_survive() {
    let mut info = BootInfo::EMPTY;
    info.cpu_count = 4;
    info.ram_count = 1;
    info.ram[0] = MemoryRegion {
        start: PhysAddr(0x4000_0000),
        len: 4096,
        kind: RegionKind::Ram,
    };
    let resource = VirtioMmioResource {
        base: PhysAddr(BASE),
        len: 512,
        irq: IRQ,
    };
    info.virtio_count = 1;
    info.virtio[0] = resource;
    let facts = &smp::CPU_FACTS;
    for slot in [0, 2, 3, 1] {
        let id = machine::panic_stop::irq_cpu(slot).unwrap();
        info.cpus[slot].affinity = id;
        // CPU2 can service scalar IRQs but cannot spill the signed SIMD context.
        let features = if slot == 2 { 0xff_2222 } else { 0x2222 };
        assert!(facts.register(slot, id, 62_500_000, features, 0));
    }
    assert!(facts.seal(&info, 15));
    let gic = Gic::default();
    assert!(matches!(
        irq::DeviceIrq::claim(IRQ, MAPPING, &gic),
        Err(Error::Device)
    ));
    let reg = Registration::resolve(function(), Deployment::NATIVE).unwrap();
    assert!(facts.bind_device(resource, function(), reg, Deployment::NATIVE));
    assert!(matches!(
        irq::DeviceIrq::claim(IRQ + 1, MAPPING, &gic),
        Err(Error::Device)
    ));
    let mut route = irq::DeviceIrq::claim(IRQ, MAPPING, &gic).unwrap();
    assert!(matches!(
        irq::DeviceIrq::claim(IRQ, MAPPING, &gic),
        Err(Error::Busy)
    ));
    let mut topology = irq::SpiTopology::from_boot().unwrap();
    assert!(matches!(irq::SpiTopology::from_boot(), Err(Error::Busy)));
    let boot = topology.cpu(0).unwrap();
    let peer = topology.cpu(1).unwrap();
    let other = topology.cpu(2).unwrap();
    let rng = rng::BatchedRng(19);
    let initial = topology.epoch();
    let ack = IrqAck::Active {
        token: IRQ,
        id: IRQ,
    };
    assert_eq!(route.arm(&gic, &topology, boot, initial, &rng), Ok(8));
    assert!(irq::handle(&gic, 0, ack));

    gic.mask_fails.store(true, Ordering::Release);
    assert!(topology.begin_drain(&gic, boot).is_err());
    assert_eq!(topology.epoch(), initial);
    let arrival = route.take().unwrap();
    assert_eq!((arrival.cpu, arrival.generation), (0, 1));
    assert!(route.take().is_none());
    assert!(
        route.arm(&gic, &topology, peer, initial, &rng).is_err(),
        "failed route update must close new admissions until verified"
    );
    assert!(!gic.enabled(IRQ));
    assert_eq!(gic.writes.load(Ordering::Acquire), 1);
    gic.mask_fails.store(false, Ordering::Release);
    assert!(topology.mark_suspect(&gic, peer).is_err());
    ONLINE.store(11, Ordering::Release);
    assert!(topology.begin_drain(&gic, boot).is_err());
    assert_eq!(topology.epoch(), initial);
    ONLINE.store(15, Ordering::Release);
    topology.begin_drain(&gic, boot).unwrap();
    let current = topology.epoch();
    assert_eq!(current.get(), initial.get() + 3);
    let stale = cyxia_kernel_core::v0302::topology::CpuRef::new(
        peer.id(),
        peer.generation().checked_add(1).unwrap(),
    );
    assert!(route.arm(&gic, &topology, stale, current, &rng).is_err());
    assert!(route.arm(&gic, &topology, boot, current, &rng).is_err());
    assert!(route.arm(&gic, &topology, peer, initial, &rng).is_err());
    assert!(
        route
            .arm(&gic, &topology, peer, current, &rng::BatchedRng(20))
            .is_err()
    );
    VENDOR.store(777, Ordering::Release);
    assert!(route.arm(&gic, &topology, peer, current, &rng).is_err());
    assert_eq!(gic.writes.load(Ordering::Acquire), 1);
    VENDOR.store(1234, Ordering::Release);
    gic.swap_on_route.store(true, Ordering::Release);
    assert_eq!(
        route.arm(&gic, &topology, peer, current, &rng),
        Err(Error::Device)
    );
    assert!(!gic.enabled(IRQ));
    assert_eq!(gic.spi_target_mask(IRQ), Ok(4));
    assert_eq!(gic.writes.load(Ordering::Acquire), 2);
    VENDOR.store(1234, Ordering::Release);
    assert_eq!(route.arm(&gic, &topology, peer, current, &rng), Ok(4));
    assert_eq!(
        gic.writes.load(Ordering::Acquire),
        2,
        "retry observes the already committed masked route"
    );
    // Delivery of an already acknowledged interrupt can lag withdrawal.
    topology.mark_suspect(&gic, peer).unwrap();
    assert!(!gic.enabled(IRQ));
    assert!(irq::handle(&gic, 1, ack));
    let epoch = topology.epoch();
    assert_ne!(epoch, current);
    assert_eq!(
        route.arm(&gic, &topology, other, epoch, &rng),
        Err(Error::Busy)
    );
    let arrival = route.take().unwrap();
    assert_eq!((arrival.cpu, arrival.generation), (1, 2));
    assert!(route.take().is_none());
    assert!(route.arm(&gic, &topology, peer, epoch, &rng).is_err());
    assert_eq!(facts.context(2, other.id()), None);
    assert_eq!(route.arm(&gic, &topology, other, epoch, &rng), Ok(2));
    assert!(irq::handle(&gic, 1, ack));
    assert!(
        route.take().is_none(),
        "wrong CPU cannot settle a masked receipt"
    );
    assert_eq!(
        route.arm(&gic, &topology, other, epoch, &rng),
        Err(Error::Busy)
    );
    assert!(
        facts.context(0, 0).is_some(),
        "SPI withdrawal never rewrites the signed CPU roster"
    );
}
