//! Run the same topology publication and lookup as the signed AArch64 boot.
#[path = "../../../kernel/src/arch/aarch64/smp/cpu_inventory.rs"]
mod cpu_inventory;

use cpu_inventory::BootInventory;
use cyxia_contracts::{BootInfo, MemoryRegion, PhysAddr, RegionKind, VirtioMmioResource};

const FREQ: u64 = 62_500_000;
const FULL: u64 = 0x2222;
const SECOND: u64 = 0x40_0001_0000;

fn boot() -> BootInfo {
    let mut info = BootInfo::EMPTY;
    info.cpu_count = 2;
    // DT order does not have to match dense boot order.
    info.cpus[0].affinity = SECOND;
    info.cpus[1].affinity = 0;
    info.ram_count = 1;
    info.ram[0] = MemoryRegion {
        start: PhysAddr(0x4000_0000),
        len: 0x1000_0000,
        kind: RegionKind::Ram,
    };
    info
}

#[test]
fn publication_requires_every_live_cpu_and_is_immutable_until_shutdown() {
    let facts = BootInventory::new();
    let info = boot();
    assert!(facts.register(0, 0, FREQ, FULL, 0));
    assert!(!facts.seal(&info, 3));
    assert_eq!(facts.context(0, 0), None);
    assert!(!facts.register(1, SECOND, FREQ + 1, FULL, 0));
    assert!(!facts.register(1, u64::MAX, FREQ, FULL, 0));
    assert!(facts.register(1, SECOND, FREQ, FULL, 0));
    assert!(!facts.register(1, SECOND, FREQ, 0, 0));
    assert_eq!(facts.irq(1, SECOND), None);
    assert!(!facts.seal(&info, 1));
    assert!(!facts.seal(&info, 7));
    assert!(facts.seal(&info, 3));
    let cpu = facts.context(1, SECOND).unwrap();
    assert_eq!(cpu, facts.irq(1, SECOND).unwrap());
    assert_ne!(cpu.generation, facts.context(0, 0).unwrap().generation);
    assert!(!facts.seal(&info, 3));
    assert!(!facts.register(2, 1, FREQ, FULL, 0));
    assert_eq!(facts.context(1, 0), None);
    assert_eq!(facts.context(0, SECOND), None);
    assert_eq!(facts.context(8, 0), None);
    assert_eq!(facts.irq(1, SECOND), Some(cpu));
}

#[test]
fn absent_or_unknown_vector_state_keeps_only_verified_scalar_targets() {
    use cyxia_kernel_core::security::hal_capability_v040::{FeatureReport, FeatureSet};
    for (field, valid) in [
        (0x00, true),
        (0x11, true),
        (0xff, false),
        (0x22, false),
        (0x10, false),
    ] {
        let facts = BootInventory::new();
        assert!(facts.register(1, SECOND, FREQ, FULL | field << 16, 0));
        assert!(facts.register(0, 0, FREQ, FULL, 1 << 28));
        assert!(facts.seal(&boot(), 3));
        assert!(facts.context(0, 0).is_some());
        assert_eq!(facts.context(1, SECOND).is_some(), valid);
        let mut irq = facts.irq(1, SECOND).unwrap();
        let observation = facts.irq_record(1, SECOND, irq).unwrap();
        assert_eq!(observation.generation, irq.generation);
        let FeatureReport::Known(features) = observation.features else {
            panic!("registered scalar CPU must report its capabilities");
        };
        assert!(features.contains_all(FeatureSet::SCALAR));
        assert_eq!(features.contains_all(FeatureSet::SIMD), valid);
        assert_eq!(features.contains_all(FeatureSet::FP), valid);
        irq.generation += 1;
        assert_eq!(facts.irq_record(1, SECOND, irq), None);
        irq.generation -= 1;
        irq.topology += 1;
        assert_eq!(facts.irq_record(1, SECOND, irq), None);
    }
    let facts = BootInventory::new();
    for (freq, pfr0, mmfr0) in [(0, FULL, 0), (FREQ, 0, 0), (FREQ, FULL, 15 << 28)] {
        assert!(!facts.register(0, 0, freq, pfr0, mmfr0));
    }
}

#[test]
fn cannot_publish_invalid_ram_unobserved_or_duplicate_cpu() {
    let facts = BootInventory::new();
    assert!(facts.register(0, 0, FREQ, FULL, 0));
    assert!(facts.register(1, SECOND, FREQ, FULL, 0));
    let mut bad = boot();
    bad.ram_count = 0;
    assert!(!facts.seal(&bad, 3));
    bad = boot();
    bad.ram[0].len = u64::MAX;
    assert!(!facts.seal(&bad, 3));
    bad = boot();
    bad.ram_count = 2;
    bad.ram[1] = bad.ram[0];
    assert!(!facts.seal(&bad, 3));
    bad = boot();
    bad.cpus[0].affinity = 0;
    assert!(!facts.seal(&bad, 3));
    assert!(facts.seal(&boot(), 3));
    let duplicate = BootInventory::new();
    assert!(duplicate.register(0, 0, FREQ, FULL, 0));
    assert!(duplicate.register(1, 0, FREQ, FULL, 0));
    assert!(!duplicate.seal(&boot(), 3));
}

#[test]
fn physical_routes_share_the_boot_generation_but_never_alias_reset_or_spi() {
    let mut info = boot();
    let address = 0x0a00_0000;
    info.virtio_count = 2;
    for slot in 0..2 {
        info.virtio[slot] = VirtioMmioResource {
            base: PhysAddr(address + slot as u64 * 512),
            len: 512,
            irq: 48 + slot as u32,
        };
    }
    let facts = BootInventory::new();
    assert!(facts.register(0, 0, FREQ, FULL, 0));
    assert!(facts.register(1, SECOND, FREQ, FULL, 0));
    assert_eq!(facts.device(address), None);
    let mut bad = info;
    bad.virtio[1].irq = bad.virtio[0].irq;
    assert!(!facts.seal(&bad, 3));
    bad = info;
    bad.virtio[0].len += 1;
    assert!(!facts.seal(&bad, 3));
    bad = info;
    bad.virtio_count = 33;
    assert!(!facts.seal(&bad, 3));
    assert_eq!(facts.context(0, 0), None);
    assert_eq!(facts.device(address), None);
    assert!(facts.seal(&info, 3));
    let target = facts.irq(1, SECOND).unwrap();
    let device = facts.device(address).unwrap();
    assert_eq!(device.topology, target.topology);
    assert_eq!(device.irq, 48);
    assert_eq!(facts.device(address + 512).unwrap().irq, 49);
    assert_eq!(facts.device(address + 4), None);
    assert_eq!(facts.device(address + 1024), None);
    assert!(!facts.seal(&boot(), 3));
    assert_eq!(facts.device(address), Some(device));
}

#[test]
fn simultaneous_readers_cannot_see_an_unpublished_or_mixed_generation() {
    let facts = BootInventory::new();
    let barrier = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        for (slot, affinity) in [(0, 0), (1, SECOND)] {
            let (facts, barrier) = (&facts, &barrier);
            scope.spawn(move || {
                assert!(facts.register(slot, affinity, FREQ, FULL, 0));
                assert_eq!(facts.context(slot, affinity), None);
                barrier.wait();
                for _ in 0..1024 {
                    if let Some(cpu) = facts.context(slot, affinity) {
                        assert_eq!(facts.irq(slot, affinity), Some(cpu));
                        assert_eq!(facts.context(0, 0).unwrap().topology, cpu.topology);
                        assert_eq!(facts.context(1, SECOND).unwrap().topology, cpu.topology);
                    }
                }
            });
        }
        barrier.wait();
        assert!(facts.seal(&boot(), 3));
    });
    assert_ne!(facts.context(0, 0), facts.context(1, SECOND));
}

#[test]
fn cold_binding_requires_the_entire_boot_resource_and_the_registered_bus_identity() {
    use cyxia_contracts::virtio::{Deployment, Registration, VirtioFunction};
    let mut info = boot();
    let resource = VirtioMmioResource {
        base: PhysAddr(0x0a00_0000),
        len: 512,
        irq: 48,
    };
    info.virtio_count = 1;
    info.virtio[0] = resource;
    let facts = BootInventory::new();
    let function = VirtioFunction::Mmio {
        version: 2,
        vendor: 0x1234,
        device: 4,
    };
    let changed = VirtioFunction::Mmio {
        version: 2,
        vendor: 0x5678,
        device: 4,
    };
    let driver = Registration::resolve(function, Deployment::NATIVE).unwrap();
    let address = resource.base.0;
    assert_eq!(
        facts.authorized_device(address, 4, || panic!("unpublished")),
        None
    );
    assert!(facts.register(0, 0, FREQ, FULL, 0));
    assert!(facts.register(1, SECOND, FREQ, FULL, 0));
    assert!(facts.seal(&info, 3));
    assert_eq!(
        facts.authorized_device(address, 4, || panic!("unbound")),
        None
    );
    assert!(facts.matches_resource(resource));
    for other in [
        VirtioMmioResource {
            irq: 49,
            ..resource
        },
        VirtioMmioResource {
            base: PhysAddr(address + 512),
            ..resource
        },
        VirtioMmioResource {
            len: 1024,
            ..resource
        },
    ] {
        assert!(!facts.matches_resource(other));
        assert!(!facts.bind_device(other, function, driver, Deployment::NATIVE));
    }
    assert!(!facts.bind_device(resource, changed, driver, Deployment::NATIVE));
    assert!(!facts.bind_device(resource, function, driver, Deployment::LINUX_EVENT_INDEX));
    assert!(facts.bind_device(resource, function, driver, Deployment::NATIVE));
    assert!(!facts.bind_device(resource, function, driver, Deployment::NATIVE));
    assert_eq!(
        facts.authorized_device(address, 2, || panic!("wrong device")),
        None
    );
    assert_eq!(
        facts.authorized_device(address + 4, 4, || panic!("wrong mapping")),
        None
    );
    assert_eq!(facts.authorized_device(address, 4, || None), None);
    assert_eq!(facts.authorized_device(address, 4, || Some(changed)), None);
    assert_eq!(
        facts.authorized_device(address, 4, || Some(function)),
        facts.device(address)
    );
}

#[cfg(feature = "unified-cpu-pool")]
#[test]
fn role_placement_observes_the_sealed_context_subset_without_cpu_zero() {
    use cyxia_kernel_core::control_plane::role_manifest_v0199::ControlCpuMembership;
    let facts = BootInventory::new();
    assert_eq!(facts.context_mask(), 0);
    assert!(facts.register(0, 0, FREQ, FULL | (0xff << 16), 0));
    assert!(facts.register(1, SECOND, FREQ, FULL, 0));
    assert_eq!(facts.context_mask(), 0);
    assert!(facts.seal(&boot(), 3));
    let membership = ControlCpuMembership::from_mask(3, facts.context_mask()).unwrap();
    assert_eq!(membership.mask(), 2);
    assert!(membership.admits_cpu(2, 1));
    assert!(!membership.admits_cpu(3, 1));
    assert!(!membership.admits_cpu(2, 0));
    assert!(facts.context(0, 0).is_none());
    assert!(facts.context(1, SECOND).is_some());
    assert!(facts.context(1, 0).is_none());
}
