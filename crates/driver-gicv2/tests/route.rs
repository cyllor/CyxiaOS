use cyxia_contracts::{GicResource, PhysAddr};
use cyxia_driver_gicv2::{CpuTargets, Gic};

#[test]
fn spi_enable_uses_implicit_delivery_only_for_one_interface() {
    for (interfaces, mask, allowed) in [(1, 0, true), (4, 0, false), (1, 3, false), (4, 3, false)] {
        let mut dist = Box::new([0u32; 1024]);
        let mut interface = Box::new([0u32; 1024]);
        dist[1] = 3 | ((interfaces - 1) << 5);
        dist[0x800 / 4] = mask;
        let target = (0x800 + 40) / 4;
        dist[target] = 0x5a5a5a5a;
        // SAFETY: both fake register pages are exclusively owned by this test.
        let gic = unsafe {
            Gic::new(GicResource {
                distributor: PhysAddr(dist.as_mut_ptr() as u64),
                distributor_len: 4096,
                cpu: PhysAddr(interface.as_mut_ptr() as u64),
                cpu_len: 4096,
            })
        }
        .unwrap();
        assert_eq!(
            gic.enable(40).is_ok(),
            allowed,
            "interfaces={interfaces} mask={mask}"
        );
        assert_eq!(gic.enabled(40), allowed);
        assert_eq!(dist[target], 0x5a5a5a5a);
        assert!(gic.local_target_mask().is_err());
    }
}

#[test]
fn real_route_primitive_writes_only_a_masked_inactive_spi_target_register() {
    // Backed register pages verify the exact MMIO address and refusal paths;
    // actual interrupt delivery still requires the native GIC smoke test.
    let mut dist = Box::new([0u32; 1024]);
    let mut interface = Box::new([0u32; 1024]);
    dist[1] = 3; // 128 implemented lines.
    let resource = GicResource {
        distributor: PhysAddr(dist.as_mut_ptr() as u64),
        distributor_len: 4096,
        cpu: PhysAddr(interface.as_mut_ptr() as u64),
        cpu_len: 4096,
    };
    let gic = unsafe { Gic::new(resource) }.unwrap();
    assert_eq!(gic.cpu_interface_count(), 1);
    assert_eq!(gic.discover_local_target(), Ok(None));
    assert!(gic.local_target_mask().is_err());
    gic.route_masked_spi(40, 3).unwrap();
    assert_eq!(gic.spi_target_mask(40), Ok(8));
    assert_eq!(dist[(0x800 + 40) / 4] & 255, 8);
    for (irq, cpu) in [(27, 3), (15, 0), (128, 0), (40, 8)] {
        assert!(gic.route_masked_spi(irq, cpu).is_err());
    }
    dist[(0x100 + 4) / 4] = 1 << 8;
    assert!(gic.route_masked_spi(40, 0).is_err());
    dist[(0x100 + 4) / 4] = 0;
    dist[(0x300 + 4) / 4] = 1 << 8;
    assert!(gic.route_masked_spi(40, 0).is_err());
    assert_eq!(gic.spi_target_mask(40), Ok(8));
}

#[test]
fn sgi_uses_the_registered_banked_target_mask_without_editing_spi_routing() {
    let mut dist = Box::new([0u32; 1024]);
    let mut interface = Box::new([0u32; 1024]);
    dist[1] = 3;
    dist[0x800 / 4] = 0x04040404;
    let gic = unsafe {
        Gic::new(GicResource {
            distributor: PhysAddr(dist.as_mut_ptr() as u64),
            distributor_len: 4096,
            cpu: PhysAddr(interface.as_mut_ptr() as u64),
            cpu_len: 4096,
        })
    }
    .unwrap();
    assert_eq!(gic.local_target_mask(), Ok(4));
    gic.send_sgi(0, 4).unwrap();
    assert_eq!(dist[0xf00 / 4], 4 << 16);
    assert_eq!(dist[0x800 / 4], 0x04040404);
    assert!(gic.send_sgi(16, 4).is_err());
    assert!(gic.send_sgi(0, 0).is_err());
    assert_eq!(dist[0xf00 / 4], 4 << 16);
    dist[0x800 / 4] = 3;
    assert!(gic.local_target_mask().is_err());
}

#[test]
fn logical_cpu_registration_is_distinct_from_hardware_target_bit() {
    let targets = CpuTargets::new();
    targets.register(0, 4).unwrap();
    targets.register(1, 1).unwrap();
    targets.register(3, 128).unwrap();
    targets.register(3, 128).unwrap();
    assert_eq!(targets.target(0), Some(4));
    assert_eq!(targets.target(1), Some(1));
    assert_eq!(targets.target(2), None);
    assert_eq!(targets.target_mask(0b1001), Some(0b10000100));
    assert_eq!(targets.target_mask(0b1011), Some(0b10000101));
    assert_eq!(targets.target_mask(0b0101), None);
    assert_eq!(targets.target_mask(0), None);
    assert!(targets.register(2, 4).is_err());
    assert!(targets.register(1, 2).is_err());
    assert!(targets.register(2, 3).is_err());
    let mut dist = Box::new([0u32; 1024]);
    let mut interface = Box::new([0u32; 1024]);
    dist[1] = 3 | (3 << 5);
    dist[0x800 / 4] = 0x04040404;
    let gic = unsafe {
        Gic::new(GicResource {
            distributor: PhysAddr(dist.as_mut_ptr() as u64),
            distributor_len: 4096,
            cpu: PhysAddr(interface.as_mut_ptr() as u64),
            cpu_len: 4096,
        })
    }
    .unwrap();
    assert_eq!(gic.cpu_interface_count(), 4);
    dist[0x800 / 4] = 0;
    assert!(gic.discover_local_target().is_err());
    dist[0x800 / 4] = 0x04040404;
    gic.enable(40).unwrap();
    assert_eq!(gic.spi_target_mask(40), Ok(4));
    // The test's plain register pages do not emulate write-one-to-clear.
    dist[(0x100 + 4) / 4] = 0;
    gic.route_masked_spi_target(40, targets.target(3).unwrap())
        .unwrap();
    assert_eq!(gic.spi_target_mask(40), Ok(128));
    assert!(gic.route_masked_spi_target(40, 3).is_err());
    assert_eq!(gic.spi_target_mask(40), Ok(128));
}

#[test]
fn concurrent_duplicate_target_registration_has_one_owner() {
    let targets = CpuTargets::new();
    std::thread::scope(|scope| {
        let a = scope.spawn(|| targets.register(0, 2));
        let b = scope.spawn(|| targets.register(1, 2));
        let first = a.join().unwrap().is_ok();
        let second = b.join().unwrap().is_ok();
        assert_ne!(first, second);
    });
    assert_eq!(
        (0..8)
            .filter(|&slot| targets.target(slot) == Some(2))
            .count(),
        1
    );
}

#[test]
fn sparse_routes_include_cpu_zero_and_exclude_draining_offline_and_fixed_lines() {
    let mut dist = Box::new([0u32; 1024]);
    let mut interface = Box::new([0u32; 1024]);
    dist[1] = 3 | (3 << 5);
    let gic = unsafe {
        Gic::new(GicResource {
            distributor: PhysAddr(dist.as_mut_ptr() as u64),
            distributor_len: 4096,
            cpu: PhysAddr(interface.as_mut_ptr() as u64),
            cpu_len: 4096,
        })
    }
    .unwrap();
    let targets = CpuTargets::new();
    targets.register(0, 4).unwrap();
    targets.register(5, 1).unwrap();
    let route =
        |id, slot, healthy, draining| gic.route_eligible_spi(id, slot, &targets, healthy, draining);
    route(40, 0, 0x21, 0).unwrap();
    assert_eq!(gic.spi_target_mask(40), Ok(4));
    for (id, slot, healthy, draining) in [
        (40, 5, 0x21, 0x20),
        (40, 5, 1, 0),
        (40, 3, 0xff, 0),
        (27, 5, 0x21, 0),
        (15, 0, 1, 0),
    ] {
        assert!(route(id, slot, healthy, draining).is_err());
        assert_eq!(gic.spi_target_mask(40), Ok(4));
    }
    route(40, 5, 0x20, 1).unwrap();
    assert_eq!(gic.spi_target_mask(40), Ok(1));
}
