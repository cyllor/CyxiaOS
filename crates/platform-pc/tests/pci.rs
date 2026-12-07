use cyxia_platform_pc::pci::{self, Bar, BarKind, Bdf, Error};
fn config() -> [u8; 256] {
    let mut c = [0; 256];
    c[..2].copy_from_slice(&0x1af4u16.to_le_bytes());
    c[2..4].copy_from_slice(&0x1042u16.to_le_bytes());
    c[6] = 0x10;
    c[0x34] = 0x40;
    for (at, next, kind, offset, len) in [
        (0x40, 0x50, 1, 0u32, 0x1000u32),
        (0x50, 0x64, 2, 0x3000, 0x1000),
        (0x64, 0x74, 3, 0x1000, 0x1000),
        (0x74, 0, 4, 0x2000, 0x1000),
    ] {
        c[at..at + 5].copy_from_slice(&[9, next, if kind == 2 { 20 } else { 16 }, kind, 4]);
        c[at + 8..at + 12].copy_from_slice(&offset.to_le_bytes());
        c[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
    }
    c[0x60..0x64].copy_from_slice(&4u32.to_le_bytes());
    c
}
fn bars() -> [Option<Bar>; 6] {
    let mut b = [None; 6];
    b[4] = Some(Bar {
        base: 0xfe00_0000,
        len: 0x4000,
        kind: BarKind::Memory64,
    });
    b
}
#[test]
fn modern_capabilities_preserve_physical_resource_identity() {
    let device = pci::parse_virtio(Bdf::new(0, 5, 0).unwrap(), &config(), &bars()).unwrap();
    assert_eq!(device.device_id, 2);
    assert_eq!(device.common.base, 0xfe00_0000);
    assert_eq!(device.notify.base, 0xfe00_3000);
    assert_eq!(device.isr.base, 0xfe00_1000);
    assert_eq!(device.device.unwrap().base, 0xfe00_2000);
    assert_eq!(device.notify_multiplier, 4);
}

#[test]
fn binding_rechecks_the_live_virtio_capability_layout_before_writes() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    for (offset, replacement) in [
        (0x60, 8),      // Notify multiplier changes within the same BAR.
        (0x58, 0x3020), // Notify window moves.
        (0x5c, 0x200),  // The device now exposes a shorter window.
        (0x54, 0),      // Same function, different BAR selector.
        (0x34, 0x50),   // The common capability is no longer reachable.
    ] {
        let mut bus = FakeConfig::new();
        bus.words[offset / 4] = replacement;
        assert!(
            pci::enable_polling(&mut bus, &device).is_err(),
            "offset {offset:#x}"
        );
        assert!(bus.writes.is_empty(), "offset {offset:#x}");
    }
}
#[test]
fn malformed_capability_chains_and_bar_ranges_reject() {
    let mut cases = Vec::new();
    let mut c = config();
    c[0x41] = 0x40;
    cases.push(c);
    let mut c = config();
    c[0x41] = 0x41;
    cases.push(c);
    let mut c = config();
    c[0x42] = 15;
    cases.push(c);
    let mut c = config();
    c[0x44] = 6;
    cases.push(c);
    let mut c = config();
    c[0x5c..0x60].copy_from_slice(&0x2000u32.to_le_bytes());
    cases.push(c);
    let mut c = config();
    c[0x54] = 5;
    cases.push(c); // upper half of a 64-bit BAR
    let mut c = config();
    c[0x43] = 7;
    cases.push(c);
    let mut c = config();
    c[0x73] = 0x40;
    cases.push(c);
    for c in cases {
        assert!(pci::parse_virtio(Bdf::new(0, 5, 0).unwrap(), &c, &bars()).is_err());
    }
}
#[test]
fn legacy_only_and_invalid_bdf_are_not_admitted() {
    assert_eq!(Bdf::new(0, 32, 0), Err(Error::Address));
    assert_eq!(Bdf::new(0, 0, 8), Err(Error::Address));
    let mut c = config();
    c[2..4].copy_from_slice(&0x1001u16.to_le_bytes());
    assert_eq!(
        pci::parse_virtio(Bdf::new(0, 5, 0).unwrap(), &c, &bars()),
        Err(Error::Unsupported)
    );
}

#[test]
fn capability_headers_cannot_alias_each_others_bytes() {
    let mut c = config();
    c[0x51] = 0x60;
    c[0x60..0x64].copy_from_slice(&0x00006401u32.to_le_bytes());
    assert!(pci::parse_virtio(Bdf::new(0, 5, 0).unwrap(), &c, &bars()).is_err());
}

struct FakeConfig {
    words: [u32; 64],
    masks: [u32; 6],
    probing: [bool; 6],
    fail_probe_read: Option<u16>,
    fail_read_once: Option<u16>,
    writes: Vec<(u16, u32)>,
    ignore_write: Option<(u16, u32)>,
    fail_write: Option<(u16, u32)>,
    partial_enable: bool,
    fail_enable_readback: bool,
    command_read_fault: bool,
}
impl FakeConfig {
    fn new() -> Self {
        let c = config();
        let mut words = [0; 64];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes(c[i * 4..i * 4 + 4].try_into().unwrap());
        }
        words[1] = 0xffff0007;
        words[8] = 0xfe00000c;
        let mut masks = [0; 6];
        masks[4] = 0xffffc00c;
        masks[5] = u32::MAX;
        Self {
            words,
            masks,
            probing: [false; 6],
            fail_probe_read: None,
            fail_read_once: None,
            writes: Vec::new(),
            ignore_write: None,
            fail_write: None,
            partial_enable: false,
            fail_enable_readback: false,
            command_read_fault: false,
        }
    }
}
impl pci::ConfigAccess for FakeConfig {
    fn read_u32(&mut self, _: Bdf, at: u16) -> Result<u32, Error> {
        if self.fail_read_once == Some(at) {
            self.fail_read_once = None;
            return Err(Error::Access);
        }
        if at == 4 && self.command_read_fault {
            self.command_read_fault = false;
            return Err(Error::Access);
        }
        if (0x10..0x28).contains(&at) {
            let slot = usize::from((at - 0x10) / 4);
            if self.probing[slot] {
                if self.fail_probe_read == Some(at) {
                    self.fail_probe_read = None;
                    return Err(Error::Access);
                }
                return Ok(self.masks[slot]);
            }
        }
        Ok(self.words[at as usize / 4])
    }
    fn write_u32(&mut self, _: Bdf, at: u16, value: u32) -> Result<(), Error> {
        self.writes.push((at, value));
        if self.fail_write == Some((at, value)) {
            return Err(Error::Access);
        }
        if self.ignore_write == Some((at, value)) {
            return Ok(());
        }
        if at == 4 {
            assert_eq!(value >> 16, 0, "PCI status W1C bits must never be echoed");
            let applied = if self.partial_enable && value & 6 == 6 {
                value & !(1 << 10)
            } else {
                value
            };
            self.words[1] = (self.words[1] & 0xffff0000) | (applied & 0xffff);
            if self.fail_enable_readback && value & 6 == 6 {
                self.command_read_fault = true;
            }
        } else if (0x10..0x28).contains(&at) {
            let slot = usize::from((at - 0x10) / 4);
            self.probing[slot] = value == u32::MAX;
            if value != u32::MAX {
                self.words[at as usize / 4] = value;
            }
        } else {
            self.words[at as usize / 4] = value;
        }
        Ok(())
    }
}

#[test]
fn bar_probe_restores_decode_and_both_halves_after_success_and_read_failure() {
    use pci::ConfigAccess;
    let bdf = Bdf::new(0, 5, 0).unwrap();
    for fail in [None, Some(0x24)] {
        let mut fake = FakeConfig::new();
        fake.fail_probe_read = fail;
        let original = fake.words;
        let result = pci::probe_bars(&mut fake, bdf);
        if fail.is_some() {
            assert_eq!(result, Err(Error::Access));
        } else {
            assert_eq!(result.unwrap(), bars());
        }
        assert_eq!(fake.words, original);
        assert!(!fake.probing.iter().any(|p| *p));
        assert_eq!(fake.writes.first(), Some(&(4, 0)));
        assert_eq!(fake.writes.last(), Some(&(4, 7)));
        assert_eq!(fake.read_u32(bdf, 4).unwrap(), 0xffff0007);
    }
}

#[test]
fn polling_enables_actual_memory_and_dma_but_no_interrupt_delivery() {
    let mut fake = FakeConfig::new();
    let mut device = pci::parse_virtio(Bdf::new(0, 5, 0).unwrap(), &config(), &bars()).unwrap();
    device.msix_capability = Some(0x90);
    device.msi_capability = Some(0xa0);
    fake.words[0x90 / 4] = 0x80000011;
    fake.words[0xa0 / 4] = 0x00010005;
    pci::enable_polling(&mut fake, &device).unwrap();
    assert_eq!(fake.words[1], 0xffff0406);
    assert_eq!(fake.words[0x90 / 4] & 0xc0000000, 0x40000000);
    assert_eq!(fake.words[0xa0 / 4] & 0x10000, 0);
}

#[test]
fn discovery_refuses_a_replaced_function_before_probing_its_bars() {
    struct Replaced {
        bus: FakeConfig,
        identity_reads: usize,
        replace_on: usize,
    }
    impl pci::ConfigAccess for Replaced {
        fn read_u32(&mut self, bdf: Bdf, offset: u16) -> Result<u32, Error> {
            if offset == 0 {
                self.identity_reads += 1;
                if self.identity_reads >= self.replace_on {
                    return Ok(0x1042_8086);
                }
            }
            self.bus.read_u32(bdf, offset)
        }

        fn write_u32(&mut self, bdf: Bdf, offset: u16, value: u32) -> Result<(), Error> {
            self.bus.write_u32(bdf, offset, value)
        }
    }
    // Third read begins the snapshot. Fourth read revalidates it before sizing.
    for replace_on in [3, 4] {
        let mut config = Replaced {
            bus: FakeConfig::new(),
            identity_reads: 0,
            replace_on,
        };
        assert!(matches!(
            pci::discover_bus(&mut config, 0),
            Err(Error::Unsupported)
        ));
        assert!(config.bus.writes.is_empty());
    }
}

#[test]
fn changed_interrupt_capability_kind_never_receives_a_driver_write() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let mut device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    for msix in [false, true] {
        let mut config = FakeConfig::new();
        config.words[1] &= !7;
        config.words[0x90 / 4] = 0x8000_0009; // The old offset now holds a vendor capability.
        device.msi_capability = (!msix).then_some(0x90);
        device.msix_capability = msix.then_some(0x90);
        assert_eq!(
            pci::enable_polling(&mut config, &device),
            Err(Error::Unsupported)
        );
        assert!(config.writes.is_empty());
    }
}

#[test]
fn cdcf_deployment_rejects_before_the_first_pci_write() {
    use cyxia_contracts::virtio::{Deployment, DriverDomain, DriverSource};
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    assert_eq!(device.registration().driver_id(), "cyxia.virtio.block");
    let mut bus = FakeConfig::new();
    for (source, domain) in [
        (DriverSource::Native, DriverDomain::IsolatedEl0),
        (DriverSource::Native, DriverDomain::DirectIsolated),
        (DriverSource::LkcSource, DriverDomain::Kernel),
    ] {
        let before = bus.words;
        assert_eq!(
            pci::enable_polling_for(&mut bus, &device, Deployment { source, domain }),
            Err(Error::Unsupported)
        );
        assert_eq!(bus.words, before);
        assert!(bus.writes.is_empty());
    }
    pci::enable_polling(&mut bus, &device).unwrap();
    assert!(!bus.writes.is_empty());
}

#[test]
fn binding_rechecks_identity_revision_subsystem_and_bars_before_enabling_dma() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    for (offset, changed_bits) in [
        (0, 1),
        (0, 1 << 16),
        (8, 1),
        (0x2c, 1 << 16),
        (0x20, 0x4000),
        (0x20, 4),
        (0x24, 1),
    ] {
        let mut bus = FakeConfig::new();
        bus.words[offset / 4] ^= changed_bits;
        assert_eq!(
            pci::enable_polling(&mut bus, &device),
            Err(Error::Unsupported)
        );
        assert!(bus.writes.is_empty());
    }
}

#[test]
fn probe_never_sizes_until_decode_and_busmaster_are_observed_disabled() {
    let mut fake = FakeConfig::new();
    fake.ignore_write = Some((4, 0));
    let bdf = Bdf::new(0, 5, 0).unwrap();
    assert_eq!(pci::probe_bars(&mut fake, bdf), Err(Error::Access));
    assert!(fake.writes.iter().all(|(at, _)| *at == 4));
}

#[test]
fn failed_or_ignored_bar_restore_must_not_reenable_decode() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    for (at, value) in [(0x20, 0xfe00000c), (0x24, 0)] {
        for ignored in [false, true] {
            let mut fake = FakeConfig::new();
            if ignored {
                fake.ignore_write = Some((at, value));
            } else {
                fake.fail_write = Some((at, value));
            }
            assert_eq!(pci::probe_bars(&mut fake, bdf), Err(Error::Access));
            assert_eq!(fake.words[1] & 7, 0);
            assert!(!fake.writes.contains(&(4, 7)));
        }
    }
}

#[test]
fn polling_does_not_enable_dma_if_msi_disable_was_ignored() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    for (at, initial, disabled) in [(0x90, 0x80000011, 0x40000011), (0xa0, 0x10005, 5)] {
        let mut fake = FakeConfig::new();
        // Model a cold, disabled command register before driver enable.
        fake.words[1] &= !7;
        let mut device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
        if at == 0x90 {
            device.msix_capability = Some(at as u8);
        } else {
            device.msi_capability = Some(at as u8);
        }
        fake.words[at as usize / 4] = initial;
        fake.ignore_write = Some((at, disabled));
        assert_eq!(pci::enable_polling(&mut fake, &device), Err(Error::Access));
        assert_eq!(fake.words[1] & 7, 0);
        assert!(
            !fake
                .writes
                .iter()
                .any(|(offset, v)| *offset == 4 && v & 7 != 0)
        );
    }
}

#[test]
fn polling_late_enable_failure_attempts_to_close_decode_and_busmaster() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    for (partial, failed_read) in [(true, false), (false, true)] {
        let mut fake = FakeConfig::new();
        // Preserve unrelated command bits, never echo W1C status bits.
        fake.words[1] = 0xffff0040;
        fake.partial_enable = partial;
        fake.fail_enable_readback = failed_read;
        assert_eq!(pci::enable_polling(&mut fake, &device), Err(Error::Access));
        assert_eq!(fake.words[1] & 7, 0);
        assert_eq!(fake.words[1] & 0x440, 0x440);
        assert!(fake.writes.contains(&(4, 0x440)));
    }
}

#[test]
fn polling_failed_cleanup_never_reports_success_or_reenables() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    for ignore in [false, true] {
        let mut fake = FakeConfig::new();
        fake.words[1] = 0xffff0040;
        fake.fail_enable_readback = true;
        if ignore {
            fake.ignore_write = Some((4, 0x440));
        } else {
            fake.fail_write = Some((4, 0x440));
        }
        assert_eq!(pci::enable_polling(&mut fake, &device), Err(Error::Access));
        assert_eq!(fake.writes.last(), Some(&(4, 0x440)));
        // The fault backend deliberately preserves the enabled state. Error
        // must NOT imply a stopped device or permit reclaim of its DMA pages.
        assert_eq!(fake.words[1] & 7, 6);
    }
}

#[test]
fn msix_resources_must_not_alias_virtio_register_regions() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let mut resources = bars();
    resources[4].as_mut().unwrap().len = 0x8000;
    for first in [false, true] {
        let mut c = config();
        c[0x84] = 0x11;
        if first {
            c[0x34] = 0x84;
            c[0x85] = 0x40;
        } else {
            c[0x75] = 0x84;
        }
        c[0x88..0x8c].copy_from_slice(&0x4004u32.to_le_bytes());
        c[0x8c..0x90].copy_from_slice(&0x4104u32.to_le_bytes());
        assert!(pci::parse_virtio(bdf, &c, &resources).is_ok());
        for region in [0u32, 0x1000, 0x2000, 0x3000] {
            for (table, pba) in [(region, 0x4100), (0x4000, region)] {
                c[0x88..0x8c].copy_from_slice(&(table | 4).to_le_bytes());
                c[0x8c..0x90].copy_from_slice(&(pba | 4).to_le_bytes());
                assert_eq!(
                    pci::parse_virtio(bdf, &c, &resources),
                    Err(Error::Address),
                    "first={first} table={table:#x} pba={pba:#x}"
                );
            }
        }
    }
}

#[test]
fn polling_early_failure_retains_closed_command_gate() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let mut device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    device.msix_capability = Some(0x90);
    device.msi_capability = Some(0xa0);
    for (read_failure, write_failure) in [
        (Some(0x90), None),
        (None, Some((0x90, 0x40000011))),
        (Some(0xa0), None),
        (None, Some((0xa0, 5))),
        (Some(4), None),
    ] {
        let mut fake = FakeConfig::new();
        fake.words[1] = 0xffff0046;
        fake.words[0x90 / 4] = 0x80000011;
        fake.words[0xa0 / 4] = 0x00010005;
        fake.fail_read_once = read_failure;
        fake.fail_write = write_failure;
        assert_eq!(pci::enable_polling(&mut fake, &device), Err(Error::Access));
        assert_eq!(fake.words[1] & 7, 0, "{read_failure:?} {write_failure:?}");
        assert_eq!(fake.words[1] & 0x40, 0x40);
        assert!(
            !fake
                .writes
                .iter()
                .any(|(at, value)| *at == 4 && value & 7 != 0)
        );
    }
}

#[test]
fn polling_rejects_unconfirmed_initial_closure_before_msi_writes() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let mut device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    device.msix_capability = Some(0x90);
    let mut fake = FakeConfig::new();
    fake.words[1] = 0xffff0046;
    fake.ignore_write = Some((4, 0x440));
    assert_eq!(pci::enable_polling(&mut fake, &device), Err(Error::Access));
    assert_eq!(fake.writes, [(4, 0x440)]);
    // No reliable closure was observed, so no DMA-reclaim proof is implied.
    assert_eq!(fake.words[1] & 7, 6);
}

#[test]
fn assigned_bar_cannot_disappear_or_change_type_in_size_observation() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    for (low, high) in [
        (0, 0),                 // assigned 64-bit resource cannot become an unimplemented BAR
        (0xffffc004, u32::MAX), // prefetch identity changed
        (0xffffc000, u32::MAX), // memory type changed
        (0xffffc00d, u32::MAX), // I/O vs memory type changed
    ] {
        let mut fake = FakeConfig::new();
        fake.masks[4] = low;
        fake.masks[5] = high;
        let before = fake.words;
        assert!(pci::probe_bars(&mut fake, bdf).is_err());
        assert_eq!(fake.words, before);
        assert!(!fake.probing.iter().any(|p| *p));
    }
}

#[test]
fn recovery_requires_the_same_polling_function_without_any_config_write() {
    let bdf = Bdf::new(0, 5, 0).unwrap();
    let device = pci::parse_virtio(bdf, &config(), &bars()).unwrap();
    let mut good = FakeConfig::new();
    pci::enable_polling(&mut good, &device).unwrap();
    good.writes.clear();
    pci::recheck_polling_binding(&mut good, &device).unwrap();
    assert!(good.writes.is_empty());
    for changed in [4, 0x20, 0x60, 0x74] {
        let mut bus = FakeConfig::new();
        pci::enable_polling(&mut bus, &device).unwrap();
        bus.writes.clear();
        match changed {
            4 => bus.words[1] ^= 1 << 10,
            0x20 => bus.words[8] ^= 1 << 20,
            0x60 => bus.words[0x60 / 4] += 4,
            _ => {
                // The function gained a reachable enabled MSI after admission.
                bus.words[0x74 / 4] |= 0x90 << 8;
                bus.words[0x90 / 4] = 5 | (1 << 16);
            }
        }
        assert!(
            pci::recheck_polling_binding(&mut bus, &device).is_err(),
            "{changed:#x}"
        );
        assert!(bus.writes.is_empty());
    }
}
