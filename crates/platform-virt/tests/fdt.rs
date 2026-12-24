use cyxia_platform_virt::fdt::*;
const DTB: &[u8] = include_bytes!("../../../tests/fixtures/fdt/virt.dtb");
fn set(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
#[test]
fn valid_virt_resources() {
    let i = parse_fdt(DTB).unwrap();
    assert_eq!(i.ram[0].start.0, 0x40000000);
    assert_eq!(i.ram[0].len, 256 * 1024 * 1024);
    assert_eq!(i.uart.unwrap().base.0, 0x09000000);
    assert_eq!(i.gic.unwrap().distributor.0, 0x08000000);
    let expected_irq = if cfg!(feature = "virtual-timer") {
        27
    } else {
        30
    };
    assert_eq!(i.timer_irq, Some(expected_irq));
    assert_eq!(i.rtc.unwrap().base.0, 0x09010000);
}
#[cfg(feature = "virtual-timer")]
#[test]
fn virtual_timer_requires_its_own_level_triggered_ppi() {
    for (cell, invalid) in [(6, 0), (7, 14), (8, 0x101)] {
        let dtb = mutate_cell(&[b"", b"timer"], b"interrupts", cell, invalid);
        assert_eq!(parse_fdt(&dtb), Err(FdtError::Unsupported));
    }
}
#[test]
fn rtc_is_optional_but_cannot_alias_another_device() {
    let mut absent = DTB.to_vec();
    let compat = absent.windows(9).position(|b| b == b"arm,pl031").unwrap();
    absent[compat] = b'X';
    assert!(parse_fdt(&absent).unwrap().rtc.is_none());
    let mut overlap = DTB.to_vec();
    let address = 0x09010000u64.to_be_bytes();
    let at = overlap.windows(8).position(|b| b == address).unwrap();
    overlap[at..at + 8].copy_from_slice(&0x09000000u64.to_be_bytes());
    assert_eq!(parse_fdt(&overlap), Err(FdtError::Overlap));
}
#[test]
fn truncated_header() {
    assert!(parse_fdt(&DTB[..30]).is_err());
}
#[test]
fn overflowing_block() {
    let mut b = DTB.to_vec();
    set(&mut b, 8, u32::MAX - 3);
    assert!(parse_fdt(&b).is_err());
}
#[test]
fn unterminated_string() {
    let mut b = DTB.to_vec();
    let s = u32::from_be_bytes(b[12..16].try_into().unwrap()) as usize;
    for x in &mut b[s..] {
        if *x == 0 {
            *x = b'X'
        }
    }
    assert!(parse_fdt(&b).is_err());
}
#[test]
fn missing_timer() {
    let mut b = DTB.to_vec();
    let at = b
        .windows(b"arm,armv8-timer".len())
        .position(|x| x == b"arm,armv8-timer")
        .unwrap();
    b[at] = b'X';
    assert!(parse_fdt(&b).is_err());
}
#[test]
fn every_truncation_rejected_without_panic() {
    for n in 0..DTB.len() {
        assert!(parse_fdt(&DTB[..n]).is_err());
    }
}
fn mini(structure: &[u8], strings: &[u8], reservations: &[(u64, u64)]) -> Vec<u8> {
    let reserve_len = (reservations.len() + 1) * 16;
    let start = 40 + reserve_len;
    let so = start + structure.len();
    let total = so + strings.len();
    let mut b = vec![0; total];
    for (at, value) in [
        (0, 0xd00dfeed),
        (4, total as u32),
        (8, start as u32),
        (12, so as u32),
        (16, 40),
        (20, 17),
        (24, 16),
        (32, strings.len() as u32),
        (36, structure.len() as u32),
    ] {
        set(&mut b, at, value);
    }
    for (i, (a, n)) in reservations.iter().enumerate() {
        b[40 + i * 16..48 + i * 16].copy_from_slice(&a.to_be_bytes());
        b[48 + i * 16..56 + i * 16].copy_from_slice(&n.to_be_bytes());
    }
    b[start..so].copy_from_slice(structure);
    b[so..].copy_from_slice(strings);
    b
}
fn w(v: &mut Vec<u8>, x: u32) {
    v.extend(x.to_be_bytes());
}
#[test]
fn deep_tree() {
    let mut s = vec![];
    for _ in 0..33 {
        w(&mut s, 1);
        w(&mut s, 0);
    }
    assert_eq!(parse_fdt(&mini(&s, &[], &[])), Err(FdtError::Capacity));
}
#[test]
fn reserved_overlap() {
    assert_eq!(
        parse_fdt(&mini(
            &[0; 4],
            &[],
            &[(0x40000000, 8192), (0x40001000, 4096)]
        )),
        Err(FdtError::Overlap)
    );
}
#[test]
fn wrong_cell_width() {
    let mut s = vec![];
    w(&mut s, 1);
    w(&mut s, 0);
    w(&mut s, 3);
    w(&mut s, 4);
    w(&mut s, 0);
    w(&mut s, 3);
    w(&mut s, 1);
    s.extend(b"memory@40000000\0");
    w(&mut s, 3);
    w(&mut s, 7);
    w(&mut s, 20);
    s.extend(b"memory\0\0");
    w(&mut s, 3);
    w(&mut s, 12);
    w(&mut s, 16);
    for v in [0, 0x40000000, 4096] {
        w(&mut s, v)
    }
    w(&mut s, 2);
    assert_eq!(
        parse_fdt(&mini(&s, b"#address-cells\0\0reg\0device_type\0", &[])),
        Err(FdtError::Cells)
    );
}

#[test]
fn discovers_all_virtio_mmio_slots() {
    let info = parse_fdt(DTB).unwrap();
    assert_eq!(info.virtio_count, 32);
    for resource in &info.virtio[..info.virtio_count] {
        assert_eq!(resource.len, 0x200);
        assert!((0x0a000000..0x0a004000).contains(&resource.base.0));
        assert!((48..80).contains(&resource.irq));
    }
}

#[test]
fn rejects_virtio_overlap_with_ram() {
    let mut blob = DTB.to_vec();
    let address = 0x0a000000u64.to_be_bytes();
    let at = blob.windows(8).position(|bytes| bytes == address).unwrap();
    blob[at..at + 8].copy_from_slice(&0x40000000u64.to_be_bytes());
    assert_eq!(parse_fdt(&blob), Err(FdtError::Overlap));
}

fn devices(count: usize, disabled: bool, nested: bool, irq: u32) -> Vec<u8> {
    devices_variant(count, disabled, nested, irq, 0)
}
fn devices_variant(count: usize, disabled: bool, nested: bool, irq: u32, variant: u8) -> Vec<u8> {
    devices_with_reservation(count, disabled, nested, irq, variant, None)
}

#[derive(Clone, Copy)]
struct Reservation<'a> {
    name: &'a [u8],
    parent_status: Option<&'a [u8]>,
    child_status: Option<&'a [u8]>,
    dynamic: bool,
    nested: bool,
    duplicate: bool,
}

const STATIC_RESERVATION: Reservation<'static> = Reservation {
    name: b"reserved-memory",
    parent_status: None,
    child_status: None,
    dynamic: false,
    nested: false,
    duplicate: false,
};

fn devices_with_reservation(
    count: usize,
    disabled: bool,
    nested: bool,
    irq: u32,
    variant: u8,
    reservation: Option<Reservation<'_>>,
) -> Vec<u8> {
    fn begin(out: &mut Vec<u8>, name: &[u8]) {
        w(out, 1);
        out.extend(name);
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    fn property(out: &mut Vec<u8>, strings: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        let offset = strings.len();
        strings.extend(name);
        strings.push(0);
        w(out, 3);
        w(out, value.len() as u32);
        w(out, offset as u32);
        out.extend(value);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    fn resource(
        out: &mut Vec<u8>,
        strings: &mut Vec<u8>,
        name: &[u8],
        compat: &[u8],
        registers: &[u64],
        interrupts: &[u32],
    ) {
        begin(out, name);
        if !compat.is_empty() {
            property(out, strings, b"compatible", compat);
        }
        if !registers.is_empty() {
            let data: Vec<u8> = registers.iter().flat_map(|x| x.to_be_bytes()).collect();
            property(out, strings, b"reg", &data);
        }
        if !interrupts.is_empty() {
            let data: Vec<u8> = interrupts.iter().flat_map(|x| x.to_be_bytes()).collect();
            property(out, strings, b"interrupts", &data);
        }
    }
    let (mut s, mut strings) = (vec![], vec![]);
    begin(&mut s, b"");
    property(&mut s, &mut strings, b"#address-cells", &2u32.to_be_bytes());
    property(&mut s, &mut strings, b"#size-cells", &2u32.to_be_bytes());
    property(
        &mut s,
        &mut strings,
        b"interrupt-parent",
        &1u32.to_be_bytes(),
    );
    resource(
        &mut s,
        &mut strings,
        b"memory@40000000",
        b"",
        &[0x40000000, 0x10000000],
        &[],
    );
    property(&mut s, &mut strings, b"device_type", b"memory\0");
    w(&mut s, 2);
    resource(
        &mut s,
        &mut strings,
        b"uart",
        b"arm,pl011\0",
        &[0x09000000, 0x1000],
        &[0, 1, 4],
    );
    w(&mut s, 2);
    resource(
        &mut s,
        &mut strings,
        b"gic",
        b"arm,cortex-a15-gic\0",
        &[0x08000000, 0x1000, 0x08010000, 0x1000],
        &[],
    );
    // Variants 7/8 exercise the standard phandle alias, and 11 alias-only.
    if variant != 11 {
        property(&mut s, &mut strings, b"phandle", &1u32.to_be_bytes());
    }
    if matches!(variant, 7 | 8 | 11) {
        let alias = if variant == 8 { 2u32 } else { 1u32 };
        property(&mut s, &mut strings, b"linux,phandle", &alias.to_be_bytes());
    }
    property(
        &mut s,
        &mut strings,
        b"#interrupt-cells",
        &3u32.to_be_bytes(),
    );
    if variant != 9 {
        property(&mut s, &mut strings, b"interrupt-controller", &[]);
    }
    w(&mut s, 2);
    resource(
        &mut s,
        &mut strings,
        b"timer",
        b"arm,armv8-timer\0",
        &[],
        if cfg!(feature = "virtual-timer") {
            &[1, 13, 4, 1, 14, 4, 1, 11, 4]
        } else {
            &[1, 13, 4, 1, 14, 4]
        },
    );
    match variant {
        24 => property(
            &mut s,
            &mut strings,
            b"clock-frequency",
            &0u32.to_be_bytes(),
        ),
        25 => property(&mut s, &mut strings, b"clock-frequency", &[1, 2, 3]),
        26 => {
            for _ in 0..2 {
                property(
                    &mut s,
                    &mut strings,
                    b"clock-frequency",
                    &62_500_000u32.to_be_bytes(),
                );
            }
        }
        27 => property(
            &mut s,
            &mut strings,
            b"clock-frequency",
            &62_500_000u32.to_be_bytes(),
        ),
        _ => {}
    }
    w(&mut s, 2);
    if variant == 3 || variant == 4 {
        begin(&mut s, b"reserved-memory");
        property(&mut s, &mut strings, b"#address-cells", &2u32.to_be_bytes());
        property(&mut s, &mut strings, b"#size-cells", &2u32.to_be_bytes());
        let addr = if variant == 3 { 0x40001000 } else { 0x09000000 };
        resource(
            &mut s,
            &mut strings,
            b"memory@reserved",
            b"",
            &[addr, 0x1000],
            &[],
        );
        w(&mut s, 2);
        w(&mut s, 2);
    }
    if (12..=23).contains(&variant) {
        begin(&mut s, b"reserved-memory");
        property(&mut s, &mut strings, b"#address-cells", &2u32.to_be_bytes());
        property(&mut s, &mut strings, b"#size-cells", &2u32.to_be_bytes());
        if matches!(variant, 16 | 20) {
            property(&mut s, &mut strings, b"status", b"disabled\0");
        }
        let translation: Vec<u8> = [0x45000000u64, 0x44000000, 0x1000]
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect();
        let ranges: &[u8] = if matches!(variant, 14 | 19 | 20) {
            &translation
        } else {
            &[]
        };
        property(&mut s, &mut strings, b"ranges", ranges);
        if variant == 23 {
            property(&mut s, &mut strings, b"ranges", &[]);
        }
        begin(&mut s, b"region");
        if matches!(variant, 15 | 19) {
            property(&mut s, &mut strings, b"status", b"disabled\0");
        }
        if matches!(variant, 14 | 16 | 17 | 19 | 20 | 23) {
            let addr = if matches!(variant, 14 | 19 | 20) {
                0x45000000u64
            } else {
                0x44000000u64
            };
            let reg: Vec<u8> = [addr, 0x1000]
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect();
            property(&mut s, &mut strings, b"reg", &reg);
        } else if matches!(variant, 13 | 22) {
            property(&mut s, &mut strings, b"reg", &[]);
        }
        if matches!(variant, 12 | 13 | 15 | 17) {
            property(&mut s, &mut strings, b"size", &0x1000u64.to_be_bytes());
            property(&mut s, &mut strings, b"alignment", &0x1000u64.to_be_bytes());
            let allowed: Vec<u8> = [0x44000000u64, 0x1000]
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect();
            property(&mut s, &mut strings, b"alloc-ranges", &allowed);
        }
        if variant == 21 {
            property(&mut s, &mut strings, b"reg", &[0; 8]);
        }
        w(&mut s, 2);
        w(&mut s, 2);
    }
    if let Some(r) = reservation {
        if r.nested {
            begin(&mut s, b"bus");
        }
        for i in 0..if r.duplicate { 2 } else { 1 } {
            begin(&mut s, r.name);
            property(&mut s, &mut strings, b"#address-cells", &2u32.to_be_bytes());
            property(&mut s, &mut strings, b"#size-cells", &2u32.to_be_bytes());
            property(&mut s, &mut strings, b"ranges", &[]);
            if let Some(status) = r.parent_status {
                property(&mut s, &mut strings, b"status", status);
            }
            begin(&mut s, b"region");
            if let Some(status) = r.child_status {
                property(&mut s, &mut strings, b"status", status);
            }
            if r.dynamic {
                property(&mut s, &mut strings, b"size", &0x1000u64.to_be_bytes());
            } else {
                let reg: Vec<u8> = [0x44000000u64 + i * 4096, 4096]
                    .iter()
                    .flat_map(|x| x.to_be_bytes())
                    .collect();
                property(&mut s, &mut strings, b"reg", &reg);
            }
            w(&mut s, 2);
            w(&mut s, 2);
        }
        if r.nested {
            w(&mut s, 2);
        }
    }
    if nested {
        begin(&mut s, b"bus");
    }
    for i in 0..count {
        resource(
            &mut s,
            &mut strings,
            b"virtio",
            match variant {
                28 => b"virtio,mmio\0arm,armv8-timer\0",
                29 => b"arm,armv8-timer\0virtio,mmio\0",
                30 => b"virtio,mmio\0vendor,unknown-fallback\0",
                _ => b"virtio,mmio\0",
            },
            &[0x0a000000 + i as u64 * 0x200, 0x200],
            &[0, irq + i as u32, 1],
        );
        if matches!(variant, 28 | 29) {
            property(
                &mut s,
                &mut strings,
                b"clock-frequency",
                &1_000_000u32.to_be_bytes(),
            );
        }
        if variant == 1 {
            let data: Vec<u8> = [0u32, irq + 1, 1]
                .iter()
                .flat_map(|v| v.to_be_bytes())
                .collect();
            property(&mut s, &mut strings, b"interrupts", &data);
        }
        if variant == 2 {
            property(&mut s, &mut strings, b"interrupts-extended", &[0; 16]);
        }
        if matches!(variant, 5 | 6 | 10) {
            let parent = if variant == 5 { 2u32 } else { 1u32 };
            property(
                &mut s,
                &mut strings,
                b"interrupt-parent",
                &parent.to_be_bytes(),
            );
            if variant == 10 {
                property(
                    &mut s,
                    &mut strings,
                    b"interrupt-parent",
                    &parent.to_be_bytes(),
                );
            }
        }
        if disabled {
            property(&mut s, &mut strings, b"status", b"disabled\0");
        }
        w(&mut s, 2);
    }
    if nested {
        w(&mut s, 2);
    }
    w(&mut s, 2);
    w(&mut s, 9);
    mini(&s, &strings, &[])
}
#[test]
fn disabled_virtio_is_not_enumerated() {
    assert_eq!(
        parse_fdt(&devices(1, true, false, 16))
            .unwrap()
            .virtio_count,
        0
    );
}
#[test]
fn excessive_virtio_devices_fail_closed() {
    assert_eq!(
        parse_fdt(&devices(33, false, false, 16)),
        Err(FdtError::Capacity)
    );
}
#[test]
fn translated_bus_and_invalid_irq_fail_closed() {
    assert_eq!(
        parse_fdt(&devices(1, false, true, 16)),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt(&devices(1, false, false, 988)),
        Err(FdtError::Unsupported)
    );
}

fn smp_blob(cpus: &[(u64, bool)], method: &[u8], duplicate_reg: bool, width: u32) -> Vec<u8> {
    fn begin(s: &mut Vec<u8>, name: &[u8]) {
        w(s, 1);
        s.extend(name);
        s.push(0);
        while !s.len().is_multiple_of(4) {
            s.push(0);
        }
    }
    fn prop(s: &mut Vec<u8>, names: &mut Vec<u8>, key: &[u8], value: &[u8]) {
        let offset = names.len();
        names.extend(key);
        names.push(0);
        w(s, 3);
        w(s, value.len() as u32);
        w(s, offset as u32);
        s.extend(value);
        while !s.len().is_multiple_of(4) {
            s.push(0);
        }
    }
    let base = devices(0, false, false, 16);
    let so = u32::from_be_bytes(base[8..12].try_into().unwrap()) as usize;
    let sl = u32::from_be_bytes(base[36..40].try_into().unwrap()) as usize;
    let st = u32::from_be_bytes(base[12..16].try_into().unwrap()) as usize;
    let mut s = base[so..so + sl - 8].to_vec();
    let mut names = base[st..].to_vec();
    begin(&mut s, b"cpus");
    prop(&mut s, &mut names, b"#address-cells", &width.to_be_bytes());
    prop(&mut s, &mut names, b"#size-cells", &0u32.to_be_bytes());
    for (affinity, enabled) in cpus {
        begin(&mut s, format!("cpu@{affinity:x}").as_bytes());
        prop(&mut s, &mut names, b"device_type", b"cpu\0");
        prop(&mut s, &mut names, b"enable-method", b"psci\0");
        let value = affinity.to_be_bytes();
        let value = if width == 1 { &value[4..] } else { &value[..] };
        prop(&mut s, &mut names, b"reg", value);
        if duplicate_reg {
            prop(&mut s, &mut names, b"reg", value);
        }
        if !enabled {
            prop(&mut s, &mut names, b"status", b"disabled\0");
        }
        w(&mut s, 2);
    }
    w(&mut s, 2);
    if !method.is_empty() {
        begin(&mut s, b"psci");
        prop(
            &mut s,
            &mut names,
            b"compatible",
            b"arm,psci-1.0\0arm,psci-0.2\0",
        );
        prop(&mut s, &mut names, b"method", method);
        w(&mut s, 2);
    }
    w(&mut s, 2);
    w(&mut s, 9);
    mini(&s, &names, &[])
}
#[test]
fn native_smp_topology_preserves_full_affinities_and_moves_boot_slot_first() {
    let b = smp_blob(
        &[(0x100, true), (0, true), (0x1_00000000, true), (1, true)],
        b"hvc\0",
        false,
        2,
    );
    let info = parse_fdt(&b).unwrap();
    let topo = cyxia_platform_virt::cpu_topology(&info, 0).unwrap();
    assert_eq!(topo.count, 4);
    assert_eq!(&topo.affinity[..4], &[0, 0x100, 0x1_00000000, 1]);
    assert_eq!(info.psci, Some(cyxia_contracts::PsciConduit::Hvc));
}

#[test]
fn discovery_accepts_a_nonzero_single_cpu_without_psci_start() {
    let boot = 0x1_0000_0100;
    let info = parse_fdt(&smp_blob(&[(boot, true)], b"", false, 2)).unwrap();
    let cpus = cyxia_platform_virt::discover_cpus(&info, boot).unwrap();
    assert_eq!(cpus.as_slice(), &[boot]);
    assert_eq!(cpus.slot(boot), Some(0));
    assert_eq!(cpus.slot(0), None);
    assert!(cyxia_platform_virt::cpu_topology(&info, boot).is_err());
}
#[test]
fn disabled_cpu_not_started_and_smc_conduit_is_explicit() {
    let b = smp_blob(&[(0, true), (1, false), (2, true)], b"smc\0", false, 1);
    let info = parse_fdt(&b).unwrap();
    assert_eq!(info.cpu_count, 2);
    assert_eq!(
        &cyxia_platform_virt::cpu_topology(&info, 0)
            .unwrap()
            .affinity[..2],
        &[0, 2]
    );
    assert_eq!(info.psci, Some(cyxia_contracts::PsciConduit::Smc));
}
#[test]
fn duplicate_cpu_affinity_and_property_are_rejected() {
    assert_eq!(
        parse_fdt(&smp_blob(&[(0, true), (0, true)], b"hvc\0", false, 1)),
        Err(FdtError::Overlap)
    );
    assert_eq!(
        parse_fdt(&smp_blob(&[(0, true), (1, true)], b"hvc\0", true, 1)),
        Err(FdtError::Structure)
    );
}
#[test]
fn malformed_cpu_affinity_conduit_or_width_are_rejected() {
    assert!(
        parse_fdt(&smp_blob(
            &[(0, true), (0x1000000, true)],
            b"hvc\0",
            false,
            2
        ))
        .is_err()
    );
    assert!(parse_fdt(&smp_blob(&[(0, true), (1, true)], b"random\0", false, 1)).is_err());
    assert!(parse_fdt(&smp_blob(&[(0, true), (1, true)], b"hvc\0", false, 3)).is_err());
}
#[test]
fn missing_psci_or_boot_cpu_and_excessive_cpu_count_fail_shut() {
    let info = parse_fdt(&smp_blob(&[(0, true), (1, true)], b"", false, 1)).unwrap();
    assert!(cyxia_platform_virt::cpu_topology(&info, 0).is_err());
    let info = parse_fdt(&smp_blob(&[(1, true), (2, true)], b"hvc\0", false, 1)).unwrap();
    assert!(cyxia_platform_virt::cpu_topology(&info, 0).is_err());
    let cpus: Vec<_> = (0..9).map(|i| (i, true)).collect();
    assert_eq!(
        parse_fdt(&smp_blob(&cpus, b"hvc\0", false, 1)),
        Err(FdtError::Capacity)
    );
}
#[test]
fn smp_parser_every_truncation_fails_without_panic() {
    let b = smp_blob(
        &[(0, true), (1, true), (2, true), (3, true)],
        b"hvc\0",
        false,
        1,
    );
    for n in 0..b.len() {
        assert!(parse_fdt(&b[..n]).is_err());
    }
}

#[test]
fn duplicate_or_unsupported_extended_irq_property_cannot_override_route() {
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 1)),
        Err(FdtError::Structure)
    );
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 2)),
        Err(FdtError::Unsupported)
    );
}
#[test]
fn reserved_memory_name_cannot_reintroduce_reserved_pages_as_ram_or_mmio() {
    let info = parse_fdt(&devices_variant(0, false, false, 16, 3)).unwrap();
    assert_eq!(info.ram_count, 1);
    assert_eq!(info.reserved_count, 1);
    assert_eq!(info.reserved[0].start.0, 0x40001000);
    assert_eq!(
        parse_fdt(&devices_variant(0, false, false, 16, 4)),
        Err(FdtError::Overlap)
    );
}

// Locate the exact property in a named node, not an incidental byte pattern.
fn property_offset(blob: &[u8], path: &[&[u8]], key: &[u8]) -> (usize, usize) {
    let read = |p: usize| u32::from_be_bytes(blob[p..p + 4].try_into().unwrap()) as usize;
    let mut p = read(8);
    let strings = read(12);
    let mut stack = Vec::new();
    loop {
        let token = read(p);
        p += 4;
        match token {
            1 => {
                let end = p + blob[p..].iter().position(|b| *b == 0).unwrap();
                stack.push(&blob[p..end]);
                p = (end + 4) & !3;
            }
            2 => {
                stack.pop();
            }
            3 => {
                let len = read(p);
                let name = strings + read(p + 4);
                p += 8;
                let end = name + blob[name..].iter().position(|b| *b == 0).unwrap();
                if stack == path && &blob[name..end] == key {
                    return (p, len);
                }
                p = (p + len + 3) & !3;
            }
            4 => {}
            _ => panic!("missing fixture property"),
        }
    }
}
fn mutate_cell(path: &[&[u8]], property: &[u8], cell: usize, value: u32) -> Vec<u8> {
    let (offset, len) = property_offset(DTB, path, property);
    assert!((cell + 1) * 4 <= len);
    let mut b = DTB.to_vec();
    set(&mut b, offset + cell * 4, value);
    b
}
#[test]
fn dangling_root_interrupt_parent_rejected() {
    assert!(parse_fdt(&mutate_cell(&[b""], b"interrupt-parent", 0, 0x7fffffff)).is_err());
}
#[test]
fn gic_phandle_mismatch_rejected() {
    assert!(
        parse_fdt(&mutate_cell(
            &[b"", b"intc@8000000"],
            b"phandle",
            0,
            0x7ffffffe
        ))
        .is_err()
    );
}
#[test]
fn gic_interrupt_cells_mismatch_rejected() {
    assert!(
        parse_fdt(&mutate_cell(
            &[b"", b"intc@8000000"],
            b"#interrupt-cells",
            0,
            2
        ))
        .is_err()
    );
}
#[test]
fn duplicate_virtio_spi_rejected() {
    assert!(
        parse_fdt(&mutate_cell(
            &[b"", b"virtio_mmio@a000200"],
            b"interrupts",
            1,
            16
        ))
        .is_err()
    );
}
#[test]
fn non_gic_node_cannot_alias_controller_identity() {
    let (offset, _) = property_offset(DTB, &[b""], b"interrupt-parent");
    let parent = u32::from_be_bytes(DTB[offset..offset + 4].try_into().unwrap());
    assert!(
        parse_fdt(&mutate_cell(
            &[b"", b"pl061@9030000"],
            b"phandle",
            0,
            parent
        ))
        .is_err()
    );
}

#[test]
fn explicit_virtio_parent_must_resolve_to_same_gic() {
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 5)),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 6))
            .unwrap()
            .virtio_count,
        1
    );
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 10)),
        Err(FdtError::Structure)
    );
}
#[test]
fn controller_aliases_must_agree_and_marker_must_exist() {
    assert!(parse_fdt(&devices_variant(1, false, false, 16, 7)).is_ok());
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 8)),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt(&devices_variant(1, false, false, 16, 9)),
        Err(FdtError::Unsupported)
    );
    assert!(parse_fdt(&devices_variant(1, false, false, 16, 11)).is_ok());
}
#[test]
fn reserved_root_parent_id_is_rejected() {
    for value in [0, u32::MAX] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b""], b"interrupt-parent", 0, value)),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn physical_timer_identity_is_not_just_a_valid_ppi_number() {
    for irq in [13, 15] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b"", b"timer"], b"interrupts", 4, irq)),
            Err(FdtError::Unsupported)
        );
    }
}
#[test]
fn timer_descriptors_reject_reserved_flags_and_invalid_unused_type() {
    assert_eq!(
        parse_fdt(&mutate_cell(&[b"", b"timer"], b"interrupts", 5, 0x10104)),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt(&mutate_cell(&[b"", b"timer"], b"interrupts", 6, 2)),
        Err(FdtError::Unsupported)
    );
}
#[test]
fn uart_and_rtc_descriptors_reject_invalid_spi() {
    for node in [b"pl011@9000000".as_slice(), b"pl031@9010000".as_slice()] {
        for (cell, value) in [(0, 2), (1, 988), (2, 0)] {
            assert_eq!(
                parse_fdt(&mutate_cell(&[b"", node], b"interrupts", cell, value)),
                Err(FdtError::Unsupported)
            );
        }
    }
}
#[test]
fn virtio_spi_cannot_alias_uart_or_rtc() {
    for spi in [1, 2] {
        assert_eq!(
            parse_fdt(&mutate_cell(
                &[b"", b"virtio_mmio@a003e00"],
                b"interrupts",
                1,
                spi
            )),
            Err(FdtError::Overlap)
        );
    }
}
#[test]
fn virtio_region_must_fit_existing_platform_aperture() {
    for addr in [0x09ff_fe00, 0x0a20_0000, 0x0b00_0000] {
        assert_eq!(
            parse_fdt(&mutate_cell(
                &[b"", b"virtio_mmio@a003e00"],
                b"reg",
                1,
                addr
            )),
            Err(FdtError::Unsupported)
        );
    }
    let mut b = mutate_cell(&[b"", b"virtio_mmio@a003e00"], b"reg", 1, 0x0a1f_fe00);
    assert!(parse_fdt(&b).is_ok());
    let (at, _) = property_offset(&b, &[b"", b"virtio_mmio@a003e00"], b"reg");
    set(&mut b, at + 12, 0x400);
    assert_eq!(parse_fdt(&b), Err(FdtError::Unsupported));
}

#[test]
fn uart_base_must_match_immutable_boot_mapping() {
    for base in [0x0900_1000, 0x0b00_0000] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b"", b"pl011@9000000"], b"reg", 1, base)),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn rtc_must_fit_existing_platform_aperture() {
    for base in [0x0920_0000, 0x0b00_0000] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b"", b"pl031@9010000"], b"reg", 1, base)),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn rtc_end_boundary_checked_without_rejecting_exact_fit() {
    let mut blob = mutate_cell(&[b"", b"pl031@9010000"], b"reg", 3, 0x1f_0000);
    assert!(parse_fdt(&blob).is_ok());
    let (at, _) = property_offset(&blob, &[b"", b"pl031@9010000"], b"reg");
    set(&mut blob, at + 12, 0x1f_1000);
    assert_eq!(parse_fdt(&blob), Err(FdtError::Unsupported));
}

#[test]
fn gic_distributor_identity_matches_boot_mapping() {
    assert_eq!(
        parse_fdt(&mutate_cell(
            &[b"", b"intc@8000000"],
            b"reg",
            1,
            0x0810_0000
        )),
        Err(FdtError::Unsupported)
    );
}

#[test]
fn gic_cpu_interface_identity_matches_boot_mapping() {
    for base in [0x0802_0000, 0x0b00_0000] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b"", b"intc@8000000"], b"reg", 5, base)),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn gic_cpu_interface_end_boundary_checked_without_rejecting_exact_fit() {
    let mut blob = mutate_cell(&[b"", b"intc@8000000"], b"reg", 7, 0x1f_0000);
    assert!(parse_fdt(&blob).is_ok());
    let (at, _) = property_offset(&blob, &[b"", b"intc@8000000"], b"reg");
    set(&mut blob, at + 28, 0x1f_1000);
    assert_eq!(parse_fdt(&blob), Err(FdtError::Unsupported));
}

#[test]
fn rtc_identity_must_match_fixed_virt_device_not_just_the_aperture() {
    for base in [0x0900_1000, 0x0902_0000, 0x091f_f000] {
        assert_eq!(
            parse_fdt(&mutate_cell(&[b"", b"pl031@9010000"], b"reg", 1, base)),
            Err(FdtError::Unsupported)
        );
    }
    assert_eq!(parse_fdt(DTB).unwrap().rtc.unwrap().base.0, 0x0901_0000);
}

fn reserved_variant(variant: u8) -> Vec<u8> {
    devices_variant(0, false, false, 16, variant)
}

#[test]
fn enabled_dynamic_reservation_requires_static_reg() {
    assert_eq!(parse_fdt(&reserved_variant(12)), Err(FdtError::Unsupported));
}
#[test]
fn enabled_empty_reg_cannot_hide_dynamic_reservation() {
    assert_eq!(parse_fdt(&reserved_variant(13)), Err(FdtError::Unsupported));
}
#[test]
fn enabled_reserved_child_without_description_is_rejected() {
    assert_eq!(parse_fdt(&reserved_variant(18)), Err(FdtError::Unsupported));
    assert_eq!(parse_fdt(&reserved_variant(22)), Err(FdtError::Unsupported));
}
#[test]
fn nonempty_reserved_ranges_cannot_misregister_physical_addresses() {
    assert_eq!(parse_fdt(&reserved_variant(14)), Err(FdtError::Unsupported));
    assert_eq!(parse_fdt(&reserved_variant(19)), Err(FdtError::Unsupported));
}
#[test]
fn disabled_reserved_descriptions_do_not_allocate_or_reserve() {
    for variant in [15, 16, 20] {
        let mut info = parse_fdt(&reserved_variant(variant)).unwrap();
        assert_eq!(info.reserved_count, 0);
        assert_eq!(
            cyxia_platform_virt::reserve_user_pool(&mut info, 4096)
                .unwrap()
                .start
                .0,
            0x44000000
        );
    }
}
#[test]
fn static_reg_takes_precedence_and_reservation_is_excluded_from_pool() {
    let mut info = parse_fdt(&reserved_variant(17)).unwrap();
    assert_eq!(info.reserved_count, 1);
    assert_eq!(info.reserved[0].start.0, 0x44000000);
    assert_eq!(info.reserved[0].len, 4096);
    assert_eq!(
        cyxia_platform_virt::reserve_user_pool(&mut info, 4096)
            .unwrap()
            .start
            .0,
        0x44001000
    );
}
#[test]
fn malformed_reserved_reg_still_rejected() {
    assert_eq!(parse_fdt(&reserved_variant(21)), Err(FdtError::Cells));
}
#[test]
fn duplicate_reserved_ranges_is_rejected() {
    assert_eq!(parse_fdt(&reserved_variant(23)), Err(FdtError::Structure));
}

fn reservation_fixture(r: Reservation<'_>) -> Vec<u8> {
    devices_with_reservation(0, false, false, 16, 0, Some(r))
}

#[test]
fn malformed_parent_status_cannot_hide_static_or_dynamic_reservation() {
    for status in [
        b"okay\0disabled\0".as_slice(),
        b"\0",
        b"\xff\0",
        b"okay",
        b"",
        b"okay\0\0",
    ] {
        for dynamic in [false, true] {
            assert_eq!(
                parse_fdt(&reservation_fixture(Reservation {
                    parent_status: Some(status),
                    dynamic,
                    ..STATIC_RESERVATION
                })),
                Err(FdtError::String),
                "parent status {status:?}, dynamic {dynamic}"
            );
        }
    }
}

#[test]
fn malformed_child_status_cannot_hide_static_or_dynamic_reservation() {
    for status in [
        b"disabled\0okay\0".as_slice(),
        b"\0",
        b"\xff\0",
        b"okay",
        b"",
        b"okay\0\0",
    ] {
        for dynamic in [false, true] {
            assert_eq!(
                parse_fdt(&reservation_fixture(Reservation {
                    child_status: Some(status),
                    dynamic,
                    ..STATIC_RESERVATION
                })),
                Err(FdtError::String),
                "child status {status:?}, dynamic {dynamic}"
            );
        }
    }
}

#[test]
fn unknown_reservation_status_is_not_implicit_disable() {
    for status in [
        b"okay \0".as_slice(),
        b"unknown\0",
        b"reserved\0",
        b"fail\0",
        b"fail-sss\0",
    ] {
        for (parent_status, child_status) in [(Some(status), None), (None, Some(status))] {
            assert_eq!(
                parse_fdt(&reservation_fixture(Reservation {
                    parent_status,
                    child_status,
                    ..STATIC_RESERVATION
                })),
                Err(FdtError::Unsupported)
            );
        }
    }
}

#[test]
fn disabled_parent_does_not_excuse_malformed_child_status() {
    assert_eq!(
        parse_fdt(&reservation_fixture(Reservation {
            parent_status: Some(b"disabled\0"),
            child_status: Some(b"okay\0\0"),
            ..STATIC_RESERVATION
        })),
        Err(FdtError::String)
    );
}

#[test]
fn noncanonical_reservation_container_is_rejected() {
    for name in [b"reserved-memory@0".as_slice(), b"reserved-memory@"] {
        assert_eq!(
            parse_fdt(&reservation_fixture(Reservation {
                name,
                ..STATIC_RESERVATION
            })),
            Err(FdtError::Structure)
        );
    }
}

#[test]
fn duplicate_or_nested_reservation_container_is_rejected() {
    for r in [
        Reservation {
            duplicate: true,
            ..STATIC_RESERVATION
        },
        Reservation {
            nested: true,
            ..STATIC_RESERVATION
        },
    ] {
        assert_eq!(parse_fdt(&reservation_fixture(r)), Err(FdtError::Structure));
    }
}

#[test]
fn canonical_status_controls_preserve_actual_pool_exclusion() {
    for parent_status in [
        None,
        Some(b"okay\0".as_slice()),
        Some(b"ok\0"),
        Some(b"disabled\0"),
    ] {
        for child_status in [
            None,
            Some(b"okay\0".as_slice()),
            Some(b"ok\0"),
            Some(b"disabled\0"),
        ] {
            let mut info = parse_fdt(&reservation_fixture(Reservation {
                parent_status,
                child_status,
                ..STATIC_RESERVATION
            }))
            .unwrap();
            let enabled =
                parent_status != Some(b"disabled\0") && child_status != Some(b"disabled\0");
            assert_eq!(info.reserved_count, usize::from(enabled));
            if enabled {
                assert_eq!(info.reserved[0].start.0, 0x44000000);
                assert_eq!(info.reserved[0].len, 4096);
            }
            assert_eq!(
                cyxia_platform_virt::reserve_user_pool(&mut info, 4096)
                    .unwrap()
                    .start
                    .0,
                0x44000000 + if enabled { 4096 } else { 0 }
            );
        }
    }
}

#[test]
fn ram_requires_exact_device_type() {
    let (offset, len) = property_offset(DTB, &[b"", b"memory@40000000"], b"device_type");
    assert_eq!(&DTB[offset..offset + len], b"memory\0");
    let mut wrong = DTB.to_vec();
    wrong[offset..offset + len].copy_from_slice(b"device\0");
    assert_eq!(parse_fdt(&wrong), Err(FdtError::Unsupported));
}
#[test]
fn ram_missing_device_type_rejected() {
    let (offset, len) = property_offset(DTB, &[b"", b"memory@40000000"], b"device_type");
    let mut missing = DTB.to_vec();
    for at in (offset - 12..offset + ((len + 3) & !3)).step_by(4) {
        set(&mut missing, at, 4); // Replace the entire property with FDT_NOPs.
    }
    assert_eq!(parse_fdt(&missing), Err(FdtError::Unsupported));
}
#[test]
fn ram_unit_address_must_match_first_register() {
    let at = DTB
        .windows(16)
        .position(|x| x == b"memory@40000000\0")
        .unwrap();
    let mut wrong = DTB.to_vec();
    wrong[at + 7] = b'5';
    assert_eq!(parse_fdt(&wrong), Err(FdtError::Unsupported));
}
#[test]
fn ram_unit_address_must_be_hexadecimal() {
    let at = DTB
        .windows(16)
        .position(|x| x == b"memory@40000000\0")
        .unwrap();
    let mut wrong = DTB.to_vec();
    wrong[at + 7] = b'g';
    assert_eq!(parse_fdt(&wrong), Err(FdtError::Unsupported));
}
#[test]
fn structure_end_must_be_final_token() {
    let read = |p: usize| u32::from_be_bytes(DTB[p..p + 4].try_into().unwrap()) as usize;
    let mut structure = DTB[read(8)..read(8) + read(36)].to_vec();
    let strings = &DTB[read(12)..read(12) + read(32)];
    assert!(parse_fdt(&mini(&structure, strings, &[])).is_ok());
    assert_eq!(&structure[structure.len() - 4..], &9u32.to_be_bytes());
    for token in [0, 4, 9, 0xdeadbeef] {
        w(&mut structure, token);
        assert_eq!(
            parse_fdt(&mini(&structure, strings, &[])),
            Err(FdtError::Structure)
        );
        structure.truncate(structure.len() - 4);
    }
}

#[test]
fn timer_clock_description_rejects_zero_malformed_and_duplicate() {
    for variant in [24, 25, 26] {
        assert_eq!(
            parse_fdt(&devices_variant(0, false, false, 16, variant)),
            Err(FdtError::Unsupported)
        );
    }
    assert!(parse_fdt(&devices_variant(0, false, false, 16, 27)).is_ok());
}

#[test]
fn timer_clock_production_admission_uses_hardware_frequency() {
    let absent = devices_variant(0, false, false, 16, 0);
    let declared = devices_variant(0, false, false, 16, 27);
    assert!(parse_fdt_with_timer_frequency(&absent, 62_500_000).is_ok());
    assert!(parse_fdt_with_timer_frequency(&declared, 62_500_000).is_ok());
    assert_eq!(
        parse_fdt_with_timer_frequency(&declared, 62_500_001),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt_with_timer_frequency(&absent, 0),
        Err(FdtError::Unsupported)
    );
    assert_eq!(
        parse_fdt_with_timer_frequency(&declared, 0),
        Err(FdtError::Unsupported)
    );
    for variant in [24, 25, 26] {
        assert_eq!(
            parse_fdt_with_timer_frequency(
                &devices_variant(0, false, false, 16, variant),
                62_500_000
            ),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn conflicting_device_classes_rejected_in_both_orders() {
    for variant in [28, 29] {
        let blob = devices_variant(1, false, false, 16, variant);
        assert_eq!(
            parse_fdt_with_timer_frequency(&blob, 62_500_000),
            Err(FdtError::Unsupported)
        );
    }
}

#[test]
fn unknown_compatible_fallback_and_disabled_device_preserve_scope() {
    assert_eq!(
        parse_fdt_with_timer_frequency(&devices_variant(1, false, false, 16, 30), 62_500_000)
            .unwrap()
            .virtio_count,
        1
    );
    assert_eq!(
        parse_fdt_with_timer_frequency(&devices_variant(1, true, false, 16, 28), 62_500_000)
            .unwrap()
            .virtio_count,
        0
    );
}
