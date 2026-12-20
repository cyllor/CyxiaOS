extern crate std;
use super::*;
use cyxia_contracts::user_layout::ImageProfile;
use std::{vec, vec::Vec};

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
#[allow(clippy::too_many_arguments)] // Mirrors the independent ELF program-header fields.
fn header(
    bytes: &mut [u8],
    n: usize,
    kind: u32,
    flags: u32,
    off: u64,
    va: u64,
    file: u64,
    mem: u64,
) {
    let p = 64 + n * 56;
    put32(bytes, p, kind);
    put32(bytes, p + 4, flags);
    put64(bytes, p + 8, off);
    put64(bytes, p + 16, va);
    put64(bytes, p + 32, file);
    put64(bytes, p + 40, mem);
    put64(bytes, p + 48, PAGE_SIZE);
}
fn image() -> Vec<u8> {
    let mut bytes = vec![0; 8192];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 183);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 24, IMAGE_BASE + 1024);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 2);
    header(&mut bytes, 0, 1, 5, 0, IMAGE_BASE, 2048, 2048);
    header(&mut bytes, 1, 1, 6, 4096, IMAGE_BASE + 4096, 32, 8192);
    bytes
}
fn config() -> StackConfig {
    StackConfig {
        phdr: IMAGE_BASE + 64,
        phnum: 2,
        entry: IMAGE_BASE + 1024,
        uid: 12,
        euid: 13,
        gid: 14,
        egid: 15,
        secure: true,
        random: [0xa5; 16],
    }
}

#[cfg(feature = "linux-static")]
#[test]
fn linux_static_routes_exec_and_signed_pie_without_authorizing_dynamic_objects() {
    let mut bytes = image();
    assert_eq!(inspect_linux_elf(&bytes), Ok(LinuxElfKind::StaticExec));
    let plan = parse_linux_static(&bytes).unwrap();
    assert_eq!(plan.profile, ImageProfile::Legacy);
    assert_eq!(plan.phdr_address, IMAGE_BASE + 64);
    assert_eq!(plan.entry, IMAGE_BASE + 1024);
    for ty in [2, 3] {
        put16(&mut bytes, 16, ty);
        for rejected in [2, 3, 0xffff_ffff] {
            put32(&mut bytes, 64 + 56, rejected);
            assert_eq!(inspect_linux_elf(&bytes), Err(Error::Unsupported));
            assert!(parse_linux_static(&bytes).is_err());
        }
    }

    // Signed linux-process uses a single RX LOAD without file-backed headers.
    // The PIE verifier still owns its digest, placement and relocations.
    put16(&mut bytes, 56, 1);
    put64(&mut bytes, 24, 4096);
    header(&mut bytes, 0, 1, 5, 4096, 4096, 4, 4);
    assert_eq!(inspect_linux_elf(&bytes), Ok(LinuxElfKind::StaticPie));
    assert!(parse_linux_static(&bytes).is_err());
    put32(&mut bytes, 64 + 4, 7);
    assert_eq!(inspect_linux_elf(&bytes), Err(Error::Permissions));
    put32(&mut bytes, 64 + 4, 4);
    assert_eq!(inspect_linux_elf(&bytes), Err(Error::Entry));
}

#[cfg(feature = "linux-static")]
#[test]
fn linux_static_rejects_invalid_identity_entry_and_header_ranges() {
    let mut bytes = image();
    put16(&mut bytes, 18, 62);
    assert_eq!(inspect_linux_elf(&bytes), Err(Error::Invalid));
    put16(&mut bytes, 18, 183);
    put64(&mut bytes, 24, IMAGE_BASE + 2048);
    assert_eq!(inspect_linux_elf(&bytes), Err(Error::Entry));
    put64(&mut bytes, 24, IMAGE_BASE + 1024);
    put64(&mut bytes, 32, u64::MAX - 7);
    assert_eq!(inspect_linux_elf(&bytes), Err(Error::Bounds));
    assert!(parse_linux_static(&bytes).is_err());
    for n in 0..64 {
        assert!(inspect_linux_elf(&bytes[..n]).is_err());
        assert!(parse_linux_static(&bytes[..n]).is_err());
    }
}

#[test]
fn load_plan_maps_text_data_and_zero_fill_without_copying() {
    let bytes = image();
    let plan = parse(&bytes).unwrap();
    assert_eq!(plan.entry, IMAGE_BASE + 1024);
    assert_eq!(plan.phdr_address, IMAGE_BASE + 64);
    assert_eq!(plan.phnum, 2);
    let loads = plan.loads().collect::<Vec<_>>();
    assert_eq!(loads.len(), 2);
    assert_eq!(loads[1].data.len(), 32);
    assert_eq!(loads[1].memory_size, 8192);
    let pages = plan.pages().collect::<Vec<_>>();
    assert_eq!(pages.len(), 3);
    assert!(pages[0].permissions.execute && !pages[0].permissions.write);
    assert!(pages[2].permissions.write && !pages[2].permissions.execute);
}

#[test]
fn x86_plan_requires_explicit_isa_and_accepts_byte_aligned_entry() {
    use crate::ImageAbi;
    let mut bytes = image();
    put16(&mut bytes, 18, 62);
    put64(&mut bytes, 24, IMAGE_BASE + 2047);
    assert!(parse(&bytes).is_err());
    let plan = parse_for(&bytes, ImageAbi::X86_64).unwrap();
    assert_eq!(plan.abi, ImageAbi::X86_64);
    assert_eq!(plan.entry, IMAGE_BASE + 2047);
    assert!(parse_for(&bytes, ImageAbi::Aarch64).is_err());
    put32(&mut bytes, 64 + 4, 7);
    assert!(matches!(
        parse_for(&bytes, ImageAbi::X86_64),
        Err(Error::Permissions)
    ));
}

#[test]
fn x86_initial_stack_preserves_sysv_alignment_and_real_entry() {
    use crate::ImageAbi;
    let mut bytes = [0u8; 4096];
    let mut cfg = config();
    cfg.entry += 1;
    assert!(build_stack(&mut bytes, 0x0300_0000, &[b"app"], &[], &cfg).is_err());
    let stack = build_stack_for(
        &mut bytes,
        0x0300_0000,
        &[b"app"],
        &[],
        &cfg,
        b"/bin/app",
        ImageAbi::X86_64,
    )
    .unwrap();
    assert_eq!(stack.sp % 16, 0);
    let offset = (stack.sp - 0x0300_0000) as usize;
    assert_eq!(
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()),
        1
    );
}

fn extended_x86_image() -> Vec<u8> {
    let mut bytes = image();
    put16(&mut bytes, 18, 62);
    put64(&mut bytes, 24, 0x0300_1001);
    header(&mut bytes, 1, 1, 5, 4096, 0x0300_1000, 32, 8192);
    bytes
}

#[test]
fn full_os_x86_entry_and_sparse_pages_require_explicit_profile() {
    let bytes = extended_x86_image();
    assert!(matches!(
        parse_for(&bytes, crate::ImageAbi::X86_64),
        Err(Error::Bounds)
    ));
    assert!(matches!(
        parse_for_profile(&bytes, crate::ImageAbi::X86_64, ImageProfile::Legacy),
        Err(Error::Bounds)
    ));
    let plan = parse_for_profile(&bytes, crate::ImageAbi::X86_64, ImageProfile::FullOsV1).unwrap();
    assert_eq!(plan.profile, ImageProfile::FullOsV1);
    assert_eq!(plan.entry, 0x0300_1001);
    assert_eq!(plan.phdr_address, 0x0100_0040);
    assert_eq!(
        plan.pages().map(|page| page.address).collect::<Vec<_>>(),
        [0x0100_0000, 0x0300_1000, 0x0300_2000]
    );
    assert!(
        plan.pages()
            .all(|page| page.permissions.execute && !page.permissions.write)
    );
    assert_eq!(parse(&image()).unwrap().profile, ImageProfile::Legacy);
}

#[test]
fn profile_image_boundaries_include_last_page_and_reject_crossings() {
    for (profile, end) in [
        (ImageProfile::Legacy, 0x0200_0000),
        (ImageProfile::FullOsV1, 0x0500_0000),
    ] {
        let mut bytes = image();
        put16(&mut bytes, 18, 62);
        header(&mut bytes, 1, 1, 6, 4096, end - 4096, 32, 4096);
        let plan = parse_for_profile(&bytes, crate::ImageAbi::X86_64, profile).unwrap();
        assert_eq!(
            plan.pages().map(|page| page.address).collect::<Vec<_>>(),
            [0x0100_0000, end - 4096]
        );
        for (address, size) in [
            (0x00ff_f000, 4096),
            (end, 4096),
            (end - 4096, 4097),
            (u64::MAX - 4095, 8192),
        ] {
            header(&mut bytes, 1, 1, 6, 4096, address, 32, size);
            assert!(
                matches!(
                    parse_for_profile(&bytes, crate::ImageAbi::X86_64, profile),
                    Err(Error::Bounds)
                ),
                "profile={profile:?} address={address:#x} size={size}"
            );
        }
    }
    let mut arm = image();
    header(&mut arm, 1, 1, 6, 4096, 0x0200_0000, 32, 4096);
    assert!(matches!(parse(&arm), Err(Error::Bounds)));
}

#[test]
fn extended_image_retains_permissions_overlap_entry_and_phdr_checks() {
    fn parse_full(bytes: &[u8]) -> Result<(), Error> {
        parse_for_profile(bytes, crate::ImageAbi::X86_64, ImageProfile::FullOsV1).map(|_| ())
    }
    let mut bytes = extended_x86_image();
    assert_eq!(parse_full(&bytes), Ok(()));
    put32(&mut bytes, 64 + 56 + 4, 7);
    assert_eq!(parse_full(&bytes), Err(Error::Permissions));
    let mut bytes = extended_x86_image();
    put16(&mut bytes, 56, 3);
    header(&mut bytes, 2, 1, 4, 4128, 0x0300_1020, 16, 16);
    assert_eq!(parse_full(&bytes), Err(Error::Overlap));
    let mut bytes = extended_x86_image();
    put64(&mut bytes, 24, 0x0300_1020);
    assert_eq!(parse_full(&bytes), Err(Error::Entry));
    let mut bytes = extended_x86_image();
    put16(&mut bytes, 56, 3);
    header(&mut bytes, 2, 6, 4, 64, 0x0300_1040, 168, 168);
    put64(&mut bytes, 64 + 2 * 56 + 48, 8);
    assert_eq!(parse_full(&bytes), Err(Error::Headers));
}

#[test]
fn full_os_tls_respects_extended_image_boundary_and_real_template_bytes() {
    let mut bytes = image();
    put16(&mut bytes, 18, 62);
    put16(&mut bytes, 56, 3);
    header(&mut bytes, 1, 1, 6, 4096, 0x04ff_f000, 32, 4096);
    header(&mut bytes, 2, 7, 4, 4112, 0x04ff_f010, 16, 4080);
    put64(&mut bytes, 64 + 2 * 56 + 48, 16);
    let plan = parse_for_profile(&bytes, crate::ImageAbi::X86_64, ImageProfile::FullOsV1).unwrap();
    let tls = plan.tls().unwrap();
    assert_eq!(tls.address, 0x04ff_f010);
    assert_eq!(tls.memory_size, 4080);
    assert_eq!(tls.data, &bytes[4112..4128]);
    for (offset, address, files, memory) in [
        (4112, 0x04ff_f010, 16, 4081),
        (4128, 0x04ff_f010, 16, 16),
        (4096, 0x0500_0000, 0, 16),
        (4096, u64::MAX - 15, 0, 32),
    ] {
        header(&mut bytes, 2, 7, 4, offset, address, files, memory);
        put64(&mut bytes, 64 + 2 * 56 + 48, 16);
        assert!(matches!(
            parse_for_profile(&bytes, crate::ImageAbi::X86_64, ImageProfile::FullOsV1),
            Err(Error::Tls)
        ));
    }
    header(&mut bytes, 2, 7, 4, 4096, 0x04ff_fff0, 0, 16);
    put64(&mut bytes, 64 + 2 * 56 + 48, 16);
    let plan = parse_for_profile(&bytes, crate::ImageAbi::X86_64, ImageProfile::FullOsV1).unwrap();
    assert!(plan.tls().unwrap().data.is_empty());
}

#[test]
fn full_os_initial_stack_carries_extended_entry_without_changing_legacy_limits() {
    let mut cfg = config();
    cfg.entry = 0x0300_1001;
    let mut memory = vec![0x5a; 2 * 1024 * 1024];
    assert_eq!(
        build_stack_for(
            &mut memory,
            0x0a00_0000,
            &[b"app"],
            &[],
            &cfg,
            b"/bin/app",
            crate::ImageAbi::X86_64
        ),
        Err(Error::Stack)
    );
    assert!(memory.iter().all(|byte| *byte == 0x5a));
    let stack = build_stack_for_profile(
        &mut memory,
        0x0a00_0000,
        &[b"app"],
        &[],
        &cfg,
        b"/bin/app",
        crate::ImageAbi::X86_64,
        ImageProfile::FullOsV1,
    )
    .unwrap();
    assert_eq!(stack.sp % 16, 0);
    assert!((0x0a00_0000..0x0a20_0000).contains(&stack.sp));
    let aux = (stack.auxiliary - 0x0a00_0000) as usize;
    assert!(memory[aux..].chunks_exact(16).take(13).any(|pair| {
        u64::from_le_bytes(pair[..8].try_into().unwrap()) == 9
            && u64::from_le_bytes(pair[8..].try_into().unwrap()) == 0x0300_1001
    }));
    for entry in [0x00ff_ffff, 0x0500_0000, u64::MAX] {
        cfg.entry = entry;
        let mut untouched = [0x5a; 4096];
        assert_eq!(
            build_stack_for_profile(
                &mut untouched,
                0x0a00_0000,
                &[b"app"],
                &[],
                &cfg,
                b"/bin/app",
                crate::ImageAbi::X86_64,
                ImageProfile::FullOsV1
            ),
            Err(Error::Stack)
        );
        assert_eq!(untouched, [0x5a; 4096]);
    }
}

#[test]
fn unwind_header_is_metadata_but_must_describe_real_file_bytes() {
    let mut bytes = image();
    put16(&mut bytes, 56, 3);
    header(
        &mut bytes,
        2,
        0x6474_e550,
        4,
        1024,
        IMAGE_BASE + 1024,
        16,
        16,
    );
    put64(&mut bytes, 64 + 2 * 56 + 48, 4);
    assert!(parse(&bytes).is_ok());
    put64(&mut bytes, 64 + 2 * 56 + 8, 1028);
    assert!(parse(&bytes).is_err());
}

#[test]
fn zero_file_tls_may_use_unmapped_tbss_padding() {
    let mut bytes = image();
    put16(&mut bytes, 56, 3);
    header(&mut bytes, 2, 7, 4, 2048, IMAGE_BASE + 2048, 0, 384);
    put64(&mut bytes, 64 + 2 * 56 + 48, 8);
    let plan = parse(&bytes).unwrap();
    assert_eq!(plan.tls().unwrap().memory_size, 384);
    assert!(plan.tls().unwrap().data.is_empty());
    put64(&mut bytes, 64 + 2 * 56 + 16, IMAGE_END);
    assert!(parse(&bytes).is_err());
}

#[test]
fn truncated_and_overflowing_tables_are_rejected() {
    let bytes = image();
    for end in 0..176 {
        assert!(parse(&bytes[..end]).is_err());
    }
    for offset in [u64::MAX, u64::MAX - 55] {
        let mut bad = image();
        put64(&mut bad, 32, offset);
        assert!(parse(&bad).is_err());
    }
    let mut bad = image();
    put16(&mut bad, 56, 65);
    assert!(parse(&bad).is_err());
}

#[test]
fn load_overflow_file_truncation_and_alignment_are_rejected() {
    for (offset, va, file, mem) in [
        (4096, u64::MAX - 4095, 16, 8192),
        (u64::MAX - 4095, IMAGE_BASE + 4096, 32, 4096),
        (4096, IMAGE_END - 4096, 16, 8192),
        (4096, IMAGE_BASE + 4096, 5000, 8192),
        (4096, IMAGE_BASE + 4096, 32, 16),
        (4097, IMAGE_BASE + 4096, 16, 4096),
    ] {
        let mut bad = image();
        header(&mut bad, 1, 1, 6, offset, va, file, mem);
        assert!(parse(&bad).is_err());
    }
}

#[test]
fn wx_and_shared_pages_are_rejected_even_for_disjoint_byte_ranges() {
    let mut bad = image();
    put32(&mut bad, 64 + 4, 7);
    assert!(matches!(parse(&bad), Err(Error::Permissions)));
    header(&mut bad, 0, 1, 5, 0, IMAGE_BASE, 2048, 2048);
    header(&mut bad, 1, 1, 4, 3072, IMAGE_BASE + 3072, 16, 16);
    assert!(matches!(parse(&bad), Err(Error::Overlap)));
}

#[test]
fn entry_must_be_aligned_and_four_file_backed_executable_bytes() {
    for entry in [
        IMAGE_BASE + 1025,
        IMAGE_BASE + 2048,
        IMAGE_BASE + 4096,
        IMAGE_BASE - 4,
    ] {
        let mut bad = image();
        put64(&mut bad, 24, entry);
        assert!(matches!(parse(&bad), Err(Error::Entry)));
    }
    let mut bad = image();
    put64(&mut bad, 64 + 32, 1026);
    assert!(matches!(parse(&bad), Err(Error::Entry)));
}

#[test]
fn interpreter_dynamic_unknown_and_executable_stack_are_rejected() {
    for (kind, flags) in [
        (3, 4),
        (2, 6),
        (0x7000_0000, 4),
        (0x6474_e553, 4),
        (0x6474_e551, 7),
    ] {
        let mut bad = image();
        put16(&mut bad, 56, 3);
        header(&mut bad, 2, kind, flags, 0, 0, 0, 0);
        assert!(parse(&bad).is_err());
    }
}

#[test]
fn phdr_nx_stack_relro_and_tls_template_are_preserved() {
    let mut bytes = image();
    put16(&mut bytes, 56, 6);
    header(&mut bytes, 2, 6, 4, 64, IMAGE_BASE + 64, 6 * 56, 6 * 56);
    put64(&mut bytes, 64 + 2 * 56 + 48, 8);
    header(&mut bytes, 3, 0x6474_e551, 6, 0, 0, 0, 32768);
    header(
        &mut bytes,
        4,
        0x6474_e552,
        4,
        4096,
        IMAGE_BASE + 4096,
        16,
        16,
    );
    header(&mut bytes, 5, 7, 4, 4096, IMAGE_BASE + 4096, 16, 48);
    put64(&mut bytes, 64 + 5 * 56 + 48, 16);
    let plan = parse(&bytes).unwrap();
    assert_eq!(plan.stack_size_hint, 32768);
    assert_eq!(plan.relro.unwrap().address, IMAGE_BASE + 4096);
    let tls = plan.tls().unwrap();
    assert_eq!(tls.alignment, 16);
    assert_eq!(tls.memory_size, 48);
    assert_eq!(tls.data, &bytes[4096..4112]);
}

#[test]
fn forged_phdr_and_tls_outside_load_are_rejected() {
    let mut bad = image();
    put16(&mut bad, 56, 3);
    header(&mut bad, 2, 6, 4, 64, IMAGE_BASE + 128, 168, 168);
    put64(&mut bad, 64 + 2 * 56 + 48, 8);
    assert!(parse(&bad).is_err());
    header(&mut bad, 2, 7, 4, 4096, IMAGE_BASE + 16384, 16, 16);
    assert!(matches!(parse(&bad), Err(Error::Tls)));
}

#[test]
fn sixteen_loads_fit_but_seventeenth_exceeds_fixed_metadata() {
    for count in [16usize, 17] {
        let mut bytes = image();
        bytes.resize(count * 4096, 0);
        put16(&mut bytes, 56, count as u16);
        for i in 0..count {
            header(
                &mut bytes,
                i,
                1,
                if i == 0 { 5 } else { 6 },
                (i * 4096) as u64,
                IMAGE_BASE + (i * 4096) as u64,
                if i == 0 { 2048 } else { 16 },
                4096,
            );
        }
        if count == 16 {
            assert_eq!(parse(&bytes).unwrap().loads().count(), 16);
        } else {
            assert!(matches!(parse(&bytes), Err(Error::Limit)));
        }
    }
}

#[test]
fn truthful_phdr_requires_header_bytes_inside_a_load() {
    let mut bad = image();
    header(&mut bad, 0, 1, 5, 4096, IMAGE_BASE, 2048, 2048);
    assert!(matches!(parse(&bad), Err(Error::Headers)));
    let mut bad = image();
    put64(&mut bad, 64 + 32, 80);
    put64(&mut bad, 24, IMAGE_BASE + 72);
    assert!(matches!(parse(&bad), Err(Error::Headers)));
}

#[test]
fn note_bounds_are_checked_and_gnu_feature_requirements_are_not_ignored() {
    let mut bytes = image();
    put16(&mut bytes, 56, 3);
    header(&mut bytes, 2, 4, 4, 5000, 0, 20, 20);
    put32(&mut bytes, 5000, 4);
    put32(&mut bytes, 5004, 4);
    put32(&mut bytes, 5008, 3);
    bytes[5012..5016].copy_from_slice(b"GNU\0");
    assert!(parse(&bytes).is_ok());
    put32(&mut bytes, 5008, 5);
    assert!(matches!(parse(&bytes), Err(Error::Unsupported)));
    put32(&mut bytes, 5008, 3);
    put32(&mut bytes, 5004, u32::MAX);
    assert!(matches!(parse(&bytes), Err(Error::Bounds)));
}

#[test]
fn duplicate_or_forged_tls_templates_are_rejected() {
    let mut bad = image();
    put16(&mut bad, 56, 4);
    for i in 2..4 {
        header(&mut bad, i, 7, 4, 4096, IMAGE_BASE + 4096, 16, 48);
    }
    assert!(matches!(parse(&bad), Err(Error::Tls)));
    put16(&mut bad, 56, 3);
    put64(&mut bad, 64 + 2 * 56 + 8, 4112);
    put64(&mut bad, 64 + 2 * 56 + 48, 16);
    assert!(matches!(parse(&bad), Err(Error::Tls)));
}

#[test]
fn build_stack_has_real_pointers_auxv_entropy_and_alignment() {
    let mut memory = [0x55; 32768];
    let base = 0x0300_0000;
    let result = build_stack(
        &mut memory,
        base,
        &[b"/bin/app", b"two words"],
        &[b"A=B"],
        &config(),
    )
    .unwrap();
    let read = |address: u64| -> u64 {
        let i = (address - base) as usize;
        u64::from_le_bytes(memory[i..i + 8].try_into().unwrap())
    };
    assert_eq!(result.sp % 16, 0);
    assert_eq!(read(result.sp), 2);
    assert_eq!(read(result.argv), result.execfn);
    assert_eq!(read(result.argv + 16), 0);
    assert_eq!(read(result.envp + 8), 0);
    let exec = (result.execfn - base) as usize;
    assert_eq!(&memory[exec..exec + 9], b"/bin/app\0");
    let argument = (read(result.argv + 8) - base) as usize;
    assert_eq!(&memory[argument..argument + 10], b"two words\0");
    let environment = (read(result.envp) - base) as usize;
    assert_eq!(&memory[environment..environment + 4], b"A=B\0");
    assert!(
        memory[..(result.sp - base) as usize]
            .iter()
            .all(|byte| *byte == 0x55)
    );
    let random = (result.random - base) as usize;
    assert_eq!(&memory[random..random + 16], &[0xa5; 16]);
    let mut aux = Vec::new();
    let mut address = result.auxiliary;
    loop {
        let tag = read(address);
        let value = read(address + 8);
        aux.push((tag, value));
        address += 16;
        if tag == 0 {
            break;
        }
    }
    for expected in [
        (3, IMAGE_BASE + 64),
        (4, 56),
        (5, 2),
        (6, 4096),
        (9, IMAGE_BASE + 1024),
        (11, 12),
        (12, 13),
        (13, 14),
        (14, 15),
        (23, 1),
        (25, result.random),
        (31, result.execfn),
        (0, 0),
    ] {
        assert!(aux.contains(&expected));
    }
}

#[test]
fn stack_validation_is_failure_atomic_for_budget_nul_bounds_and_empty_argv() {
    let long = [b'a'; MAX_STRING_BYTES];
    for argv in [
        &[][..],
        &[b"".as_slice()][..],
        &[b"bad\0arg".as_slice()][..],
        &[long.as_slice()][..],
    ] {
        let mut memory = [0x5a; 1024];
        assert!(build_stack(&mut memory, 0x0300_0000, argv, &[], &config()).is_err());
        assert_eq!(memory, [0x5a; 1024]);
    }
    for (base, size) in [(u64::MAX - 15, 64), (0x0300_0001, 1024), (0x0300_0000, 32)] {
        let mut memory = vec![0x5a; size];
        assert!(build_stack(&mut memory, base, &[b"app"], &[], &config()).is_err());
        assert!(memory.iter().all(|b| *b == 0x5a));
    }
}

#[test]
fn stack_argument_environment_and_string_limits_are_exact() {
    let mut memory = [0x55; 32768];
    let base = 0x0300_0000;
    let many = [b"x".as_slice(); MAX_ARGUMENTS + 1];
    assert!(build_stack(&mut memory, base, &many, &[], &config()).is_err());
    assert_eq!(memory, [0x55; 32768]);
    let environment = [b"X=Y".as_slice(); MAX_ENVIRONMENT + 1];
    assert!(build_stack(&mut memory, base, &[b"app"], &environment, &config()).is_err());
    assert_eq!(memory, [0x55; 32768]);
    let exact = [b'x'; MAX_STRING_BYTES - 1];
    let result = build_stack(&mut memory, base, &[&exact], &[], &config()).unwrap();
    assert_eq!(result.argc, 1);
    assert_eq!(memory.last(), Some(&0));
    assert_eq!(result.sp % 16, 0);
}

#[test]
fn hostile_header_field_mutations_return_errors_without_panics() {
    let original = image();
    for at in (16..176).step_by(8) {
        for value in [0u64, 1, u64::MAX, u64::MAX - 4095, 0x8000_0000_0000_0000] {
            let mut bytes = original.clone();
            put64(&mut bytes, at, value);
            assert!(std::panic::catch_unwind(|| parse(&bytes)).is_ok());
        }
    }
}

#[cfg(feature = "linux-elf")]
mod dynamic {
    use super::*;
    use crate::executable::{
        MAX_INTERP_PATH, build_stack_with_auxv, parse_dynamic_executable, parse_dynamic_pair,
        parse_interpreter, plans_disjoint, region_disjoint_from_plan,
    };

    const AARCH64: crate::ImageAbi = crate::ImageAbi::Aarch64;
    const LEGACY: ImageProfile = ImageProfile::Legacy;
    const INTERP_BIAS: u64 = IMAGE_BASE + 0x10_0000;

    // Static-shaped fixture extended with PT_INTERP + PT_DYNAMIC. ET_DYN uses
    // relative vaddrs and requires the caller's page-aligned load bias.
    fn dynamic_exec(image_type: u16) -> Vec<u8> {
        let mut bytes = image();
        put16(&mut bytes, 16, image_type);
        if image_type == 3 {
            put64(&mut bytes, 24, 1024);
            header(&mut bytes, 0, 1, 5, 0, 0, 2048, 2048);
            header(&mut bytes, 1, 1, 6, 4096, 4096, 64, 8192);
        } else {
            header(&mut bytes, 1, 1, 6, 4096, IMAGE_BASE + 4096, 64, 8192);
        }
        put16(&mut bytes, 56, 4);
        header(&mut bytes, 2, 3, 0, 2048, 0, 27, 27);
        put64(&mut bytes, 64 + 2 * 56 + 48, 1);
        bytes[2048..2075].copy_from_slice(b"/lib/ld-linux-aarch64.so.1\0");
        let dyn_va = if image_type == 3 {
            4128
        } else {
            IMAGE_BASE + 4128
        };
        header(&mut bytes, 3, 2, 6, 4128, dyn_va, 32, 32);
        bytes
    }

    fn interpreter() -> Vec<u8> {
        let mut bytes = image();
        put16(&mut bytes, 16, 3);
        put64(&mut bytes, 24, 1024);
        header(&mut bytes, 0, 1, 5, 0, 0, 2048, 2048);
        header(&mut bytes, 1, 1, 6, 4096, 4096, 64, 8192);
        put16(&mut bytes, 56, 3);
        header(&mut bytes, 2, 2, 6, 4128, 4128, 32, 32);
        bytes
    }

    // The GNU ld.so puts the same 32 bytes in PT_NOTE and PT_GNU_PROPERTY.
    fn interpreter_with_property(features: u32) -> Vec<u8> {
        let mut bytes = interpreter();
        put16(&mut bytes, 56, 5);
        for (index, kind) in [(3, 4), (4, 0x6474_e553)] {
            header(&mut bytes, index, kind, 4, 512, 512, 32, 32);
            put64(&mut bytes, 64 + index * 56 + 48, 8);
        }
        put32(&mut bytes, 512, 4);
        put32(&mut bytes, 516, 16);
        put32(&mut bytes, 520, 5);
        bytes[524..528].copy_from_slice(b"GNU\0");
        put32(&mut bytes, 528, 0xc000_0000);
        put32(&mut bytes, 532, 4);
        put32(&mut bytes, 536, features);
        bytes
    }

    #[test]
    fn arm64_dynamic_loader_records_bti_and_pac_compatibility() {
        for features in 0..=3 {
            let bytes = interpreter_with_property(features);
            let plan = parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS).unwrap();
            assert_eq!(plan.aarch64_feature_1_and, Some(features));
            assert!(
                plan.pages()
                    .all(|page| !(page.permissions.write && page.permissions.execute))
            );
        }
        let mut bytes = interpreter_with_property(3);
        // A property header is sufficient when the optional NOTE alias is absent.
        put32(&mut bytes, 64 + 3 * 56, 0);
        assert!(parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS).is_ok());
    }

    #[test]
    fn arm64_dynamic_loader_rejects_unknown_and_unbound_properties() {
        let regular = interpreter_with_property(3);
        for (at, value) in [
            (536, 4), // GCS
            (536, u32::MAX),
            (528, 0xc000_0001),         // a different PAuth ABI property
            (532, 8),                   // wrong data width
            (540, 1),                   // noncanonical padding
            (64 + 4 * 56, 0),           // NOTE with no PT_GNU_PROPERTY
            (64 + 3 * 56, 0x6474_e553), // duplicate property header
            (64 + 4 * 56 + 4, 6),       // writable property header
        ] {
            let mut bytes = regular.clone();
            put32(&mut bytes, at, value);
            assert!(
                parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS).is_err(),
                "{at}"
            );
        }
        let mut bytes = regular.clone();
        bytes.copy_within(512..544, 704);
        put64(&mut bytes, 64 + 3 * 56 + 8, 704);
        assert!(parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS).is_err());
        let mut bytes = regular.clone();
        put64(&mut bytes, 64 + 4 * 56 + 16, 704);
        assert!(parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS).is_err());
        let mut bytes = regular.clone();
        bytes.copy_within(512..544, 4096);
        for index in [3, 4] {
            put64(&mut bytes, 64 + index * 56 + 8, 4096);
            put64(&mut bytes, 64 + index * 56 + 16, 4096);
        }
        assert!(matches!(
            parse_interpreter(&bytes, AARCH64, LEGACY, INTERP_BIAS),
            Err(Error::Headers)
        ));
        let mut bytes = regular;
        put16(&mut bytes, 18, 62);
        assert!(parse_interpreter(&bytes, crate::ImageAbi::X86_64, LEGACY, INTERP_BIAS).is_err());
    }

    fn with_interp(content: &[u8]) -> Vec<u8> {
        let mut bytes = dynamic_exec(2);
        bytes[2048..2112].fill(0);
        bytes[2048..2048 + content.len()].copy_from_slice(content);
        put64(&mut bytes, 64 + 2 * 56 + 32, content.len() as u64);
        put64(&mut bytes, 64 + 2 * 56 + 40, content.len() as u64);
        bytes
    }

    mod paged_reader {
        use super::*;
        use crate::executable::paged::{self, Identity, ReadError, Source};

        struct File<'a> {
            data: &'a [u8],
            identity: Identity,
            reads: Vec<(u64, usize)>,
            fail_at: Option<usize>,
            replace_at: Option<usize>,
            tail: Option<(u64, &'a [u8])>,
        }
        impl<'a> File<'a> {
            fn new(data: &'a [u8]) -> Self {
                Self {
                    data,
                    // This host fixture exercises freshness, not a verifier.
                    identity: Identity {
                        digest: [0x5a; 32],
                        generation: 7,
                        bytes: data.len() as u64,
                    },
                    reads: Vec::new(),
                    fail_at: None,
                    replace_at: None,
                    tail: None,
                }
            }
        }
        impl Source for File<'_> {
            fn identity(&self) -> Identity {
                self.identity
            }
            fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ReadError> {
                assert!(out.len() <= paged::READ_BYTES);
                assert!(offset + out.len() as u64 <= self.identity.bytes);
                self.reads.push((offset, out.len()));
                out.fill(0);
                for (i, byte) in out.iter_mut().enumerate() {
                    let at = offset + i as u64;
                    if at < self.data.len() as u64 {
                        *byte = self.data[at as usize];
                    }
                    if let Some((start, tail)) = self.tail {
                        if at >= start && at - start < tail.len() as u64 {
                            *byte = tail[(at - start) as usize];
                        }
                    }
                }
                if self.replace_at == Some(self.reads.len()) {
                    self.identity.generation += 1;
                }
                if self.fail_at == Some(self.reads.len()) {
                    return Err(ReadError::Io);
                }
                Ok(())
            }
        }

        struct DeferredFile<'a> {
            file: File<'a>,
            pending: Option<(u64, usize)>,
            polls: usize,
        }
        impl<'a> DeferredFile<'a> {
            fn new(data: &'a [u8]) -> Self {
                Self {
                    file: File::new(data),
                    pending: None,
                    polls: 0,
                }
            }
        }
        impl paged::AsyncSource for DeferredFile<'_> {
            fn identity(&self) -> Identity {
                self.file.identity
            }
            fn poll_read_exact_at(
                &mut self,
                offset: u64,
                out: &mut [u8],
            ) -> Result<paged::ReadStatus, ReadError> {
                self.polls += 1;
                let range = (offset, out.len());
                if let Some(pending) = self.pending {
                    assert_eq!(
                        pending, range,
                        "accepted FILE request changed while pending"
                    );
                    self.file.read_exact_at(offset, out)?;
                    self.pending = None;
                    Ok(paged::ReadStatus::Complete)
                } else {
                    self.pending = Some(range);
                    Ok(paged::ReadStatus::Pending)
                }
            }
        }

        impl paged::AsyncPageSource for DeferredFile<'_> {
            fn poll_file_page_at(
                &mut self,
                offset: u64,
                out: &mut [u8],
            ) -> Result<paged::ReadStatus, ReadError> {
                self.polls += 1;
                let range = (offset, out.len());
                if let Some(pending) = self.pending.take() {
                    assert_eq!(pending, range);
                    for (n, chunk) in out.chunks_mut(paged::READ_BYTES).enumerate() {
                        self.file
                            .read_exact_at(offset + (n * paged::READ_BYTES) as u64, chunk)?;
                    }
                    Ok(paged::ReadStatus::Complete)
                } else {
                    self.pending = Some(range);
                    Ok(paged::ReadStatus::Pending)
                }
            }
        }

        #[test]
        fn mapped_page_fails_closed_on_replacement_or_io_error_after_submission() {
            let data = [0x5a; PAGE_SIZE as usize];
            let permissions = crate::executable::Permissions {
                read: true,
                write: false,
                execute: true,
            };
            for replace_object in [false, true] {
                let mut source = DeferredFile::new(&data);
                let mut page = paged::OwnedPageRead::new_file(
                    source.file.identity,
                    IMAGE_BASE,
                    0,
                    permissions,
                )
                .unwrap();
                assert_eq!(page.poll_file_page(&mut source), Ok(None));
                assert!(page.prepared_bytes().is_none());
                let expected = if replace_object {
                    source.file.replace_at = Some(16);
                    paged::Error::Changed
                } else {
                    source.file.fail_at = Some(8);
                    paged::Error::Source(ReadError::Io)
                };
                assert_eq!(page.poll_file_page(&mut source), Err(expected));
                assert!(page.prepared_bytes().is_none());
                assert_eq!(page.poll_file_page(&mut source), Err(paged::Error::Changed));
                assert_eq!(source.polls, 2);
            }
        }

        #[test]
        fn paged_async_metadata_and_pages_preserve_pending_read_identity() {
            for bytes in [dynamic_exec(3), interpreter_with_property(3)] {
                let main = bytes[64 + 2 * 56] == 3;
                let mut source = DeferredFile::new(&bytes);
                let mut metadata = if main {
                    paged::MetadataRead::<_, 8192, 64>::executable(
                        source.file.identity,
                        AARCH64,
                        LEGACY,
                        IMAGE_BASE,
                    )
                } else {
                    paged::MetadataRead::<_, 8192, 64>::interpreter(
                        source.file.identity,
                        AARCH64,
                        LEGACY,
                        IMAGE_BASE,
                    )
                };
                let plan = loop {
                    let before = source.polls;
                    let result = metadata.poll(&mut source).unwrap();
                    assert!(source.polls - before <= 1);
                    if let Some(plan) = result {
                        break plan;
                    }
                    assert!(source.polls < 128);
                };
                assert!(source.pending.is_none());
                let borrowed = if main {
                    parse_dynamic_executable(&bytes, AARCH64, LEGACY, IMAGE_BASE)
                        .unwrap()
                        .image
                } else {
                    parse_interpreter(&bytes, AARCH64, LEGACY, IMAGE_BASE).unwrap()
                };
                assert_eq!(plan.entry(), borrowed.entry);
                assert_eq!(plan.phdr_address(), borrowed.phdr_address);
                for page in plan.pages() {
                    let mut staging = [0xa5; PAGE_SIZE as usize];
                    let mut read = plan.begin_page(page.address, &mut staging).unwrap();
                    let mut turns = 0;
                    loop {
                        let before = source.polls;
                        let result = read.poll_step(&mut source).unwrap();
                        assert!(source.polls - before <= 1);
                        turns += 1;
                        if let Some(actual) = result {
                            assert_eq!(actual, page);
                            break;
                        }
                        assert!(turns <= 2 * PAGE_SIZE as usize / paged::READ_BYTES);
                    }
                    let mut expected = [0; PAGE_SIZE as usize];
                    for load in borrowed.loads() {
                        let from = page.address.max(load.address);
                        let to =
                            (page.address + PAGE_SIZE).min(load.address + load.data.len() as u64);
                        if from < to {
                            expected[(from - page.address) as usize..(to - page.address) as usize]
                                .copy_from_slice(
                                    &load.data[(from - load.address) as usize
                                        ..(to - load.address) as usize],
                                );
                        }
                    }
                    assert_eq!(read.prepared_bytes(), Some(&expected));
                }
            }
        }

        #[test]
        fn paged_async_stale_pending_page_is_cleared_without_completing_old_read() {
            let bytes = interpreter_with_property(3);
            let mut source = DeferredFile::new(&bytes);
            let plan =
                paged::parse_interpreter(&mut source.file, AARCH64, LEGACY, IMAGE_BASE).unwrap();
            let address = plan.pages().next().unwrap().address;
            let mut staging = [0xa5; PAGE_SIZE as usize];
            {
                let mut read = plan.begin_page(address, &mut staging).unwrap();
                assert_eq!(read.poll_step(&mut source), Ok(None));
                assert!(source.pending.is_some());
                source.file.identity.generation += 1;
                let before = source.polls;
                assert_eq!(read.poll_step(&mut source), Err(paged::Error::Changed));
                assert_eq!(source.polls, before);
                assert!(read.prepared_bytes().is_none());
            }
            assert!(staging.iter().all(|byte| *byte == 0));
        }

        #[test]
        fn paged_async_metadata_cache_limit_is_a_terminal_bounded_refusal() {
            let bytes = interpreter_with_property(3);
            let mut source = DeferredFile::new(&bytes);
            let mut metadata = paged::MetadataRead::<_, 64, 1>::interpreter(
                source.file.identity,
                AARCH64,
                LEGACY,
                IMAGE_BASE,
            );
            let result = loop {
                match metadata.poll(&mut source) {
                    Ok(None) => (),
                    result => break result,
                }
            };
            assert!(matches!(result, Err(paged::Error::MetadataLimit)));
            assert_eq!(source.file.reads.len(), 1);
            let before = source.polls;
            assert!(matches!(
                metadata.poll(&mut source),
                Err(paged::Error::Changed)
            ));
            assert_eq!(source.polls, before);
        }

        #[test]
        fn paged_owned_page_moves_across_pending_and_zero_fills_file_eof() {
            let bytes = interpreter_with_property(3);
            let mut source = DeferredFile::new(&bytes);
            let plan =
                paged::parse_interpreter(&mut source.file, AARCH64, LEGACY, IMAGE_BASE).unwrap();
            let address = plan.pages().next().unwrap().address;
            let mut read = paged::OwnedPageRead::new(&plan, address).unwrap();
            loop {
                let before = source.polls;
                if let Some(page) = read.poll_step(&mut source).unwrap() {
                    assert_eq!(page.address, address);
                    break;
                }
                assert!(source.polls - before <= 1);
                read = std::hint::black_box(read);
            }
            assert_eq!(&read.prepared_bytes().unwrap()[..64], &bytes[..64]);
            let file: Vec<u8> = (0..PAGE_SIZE as usize + 117)
                .map(|index| (index % 251) as u8)
                .collect();
            let mut source = DeferredFile::new(&file);
            let permissions = crate::executable::Permissions {
                read: true,
                write: false,
                execute: true,
            };
            let mut read = paged::OwnedPageRead::new_file(
                source.file.identity,
                IMAGE_BASE,
                PAGE_SIZE,
                permissions,
            )
            .unwrap();
            assert_eq!(read.poll_step(&mut source), Ok(None));
            assert_eq!(
                read.poll_step(&mut source).unwrap().unwrap().permissions,
                permissions
            );
            let output = read.prepared_bytes().unwrap();
            assert_eq!(&output[..117], &file[PAGE_SIZE as usize..]);
            assert!(output[117..].iter().all(|byte| *byte == 0));
            assert!(
                paged::OwnedPageRead::new_file(
                    source.file.identity,
                    IMAGE_BASE,
                    2 * PAGE_SIZE,
                    permissions
                )
                .is_err()
            );
        }

        #[test]
        fn paged_no_entry_dso_has_no_runnable_pc() {
            let mut bytes = interpreter();
            put64(&mut bytes, 24, 0);
            header(&mut bytes, 0, 1, 4, 0, 0, 2048, 2048);
            let library =
                paged::parse_shared_library(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                    .unwrap();
            assert_eq!(library.entry(), 0);
            assert!(
                paged::parse_interpreter(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                    .is_err()
            );
            put64(&mut bytes, 24, 128);
            assert!(
                paged::parse_shared_library(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                    .is_err()
            );
        }

        #[test]
        fn paged_library_accepts_validated_optional_interp_without_widening_interpreter() {
            let bytes = dynamic_exec(3);
            let mut file = File::new(&bytes);
            let library =
                paged::parse_shared_library(&mut file, AARCH64, LEGACY, IMAGE_BASE).unwrap();
            assert!(library.interpreter_path().is_some());
            assert!(paged::parse_interpreter(&mut file, AARCH64, LEGACY, IMAGE_BASE).is_err());
            let mut source = DeferredFile::new(&bytes);
            let mut metadata = paged::MetadataRead::<_, 8192, 64>::library(
                source.file.identity,
                AARCH64,
                LEGACY,
                IMAGE_BASE,
            );
            let streamed = loop {
                if let Some(plan) = metadata.poll(&mut source).unwrap() {
                    break plan;
                }
            };
            assert_eq!(streamed.interpreter_path(), library.interpreter_path());
            assert_eq!(streamed.entry(), library.entry());
            let executable = dynamic_exec(2);
            assert!(
                paged::parse_shared_library(&mut File::new(&executable), AARCH64, LEGACY, 0)
                    .is_err()
            );
        }

        #[test]
        fn paged_metadata_matches_borrowed_dynamic_plans_and_real_page_bytes() {
            for bytes in [dynamic_exec(3), interpreter_with_property(3)] {
                let main = bytes[64 + 2 * 56] == 3;
                let mut file = File::new(&bytes);
                let (borrowed, paged) = if main {
                    (
                        parse_dynamic_executable(&bytes, AARCH64, LEGACY, IMAGE_BASE)
                            .unwrap()
                            .image,
                        paged::parse_dynamic_executable(&mut file, AARCH64, LEGACY, IMAGE_BASE)
                            .unwrap(),
                    )
                } else {
                    (
                        parse_interpreter(&bytes, AARCH64, LEGACY, IMAGE_BASE).unwrap(),
                        paged::parse_interpreter(&mut file, AARCH64, LEGACY, IMAGE_BASE).unwrap(),
                    )
                };
                assert_eq!(paged.entry(), borrowed.entry);
                assert_eq!(paged.phdr_address(), borrowed.phdr_address);
                assert_eq!(paged.phnum(), borrowed.phnum);
                assert_eq!(
                    paged.aarch64_feature_1_and(),
                    borrowed.aarch64_feature_1_and
                );
                assert_eq!(
                    paged.pages().collect::<Vec<_>>(),
                    borrowed.pages().collect::<Vec<_>>()
                );
                assert!(paged.metadata_bytes() < 1024);
                for (ours, expected) in paged.loads().zip(borrowed.loads()) {
                    assert_eq!(
                        (
                            ours.address,
                            ours.file_offset,
                            ours.file_bytes,
                            ours.memory_size,
                            ours.permissions
                        ),
                        (
                            expected.address,
                            expected.file_offset,
                            expected.data.len() as u64,
                            expected.memory_size,
                            expected.permissions
                        )
                    );
                }
                for page in paged.pages() {
                    let mut stage = [0xa5; PAGE_SIZE as usize];
                    let mut copy = paged.begin_page(page.address, &mut stage).unwrap();
                    let mut turns = 0;
                    loop {
                        let previous_reads = file.reads.len();
                        let done = copy.step(&mut file).unwrap();
                        assert!(file.reads.len() - previous_reads <= 1);
                        turns += 1;
                        if let Some(done) = done {
                            assert_eq!(done, page);
                            break;
                        }
                        assert!(turns <= PAGE_SIZE as usize / paged::READ_BYTES);
                    }
                    assert!(copy.prepared_bytes().is_some());
                    drop(copy);
                    let mut expected = [0; PAGE_SIZE as usize];
                    for load in borrowed.loads() {
                        let from = page.address.max(load.address);
                        let to =
                            (page.address + PAGE_SIZE).min(load.address + load.data.len() as u64);
                        if from < to {
                            expected[(from - page.address) as usize..(to - page.address) as usize]
                                .copy_from_slice(
                                    &load.data[(from - load.address) as usize
                                        ..(to - load.address) as usize],
                                );
                        }
                    }
                    assert_eq!(stage, expected);
                }
            }
        }

        #[test]
        fn paged_large_object_and_sparse_va_never_read_the_load_or_holes_during_parse() {
            let mut bytes = dynamic_exec(3);
            const FILE_AT: u64 = 200 * 1024 * 1024;
            const VA_AT: u64 = 2 << 30;
            const BASE: u64 = 4 << 30;
            let region = Region {
                address: BASE,
                size: 12 << 30,
            };
            // An object larger than the old 8-MiB file and embedded-ELF caps.
            // Only metadata and a 17-byte tail are actually held in this test.
            header(&mut bytes, 1, 1, 6, FILE_AT, VA_AT, 17, 3 * PAGE_SIZE);
            header(&mut bytes, 3, 2, 6, FILE_AT, VA_AT, 16, 16);
            let tail = [0x3c; 17];
            let mut source = File::new(&bytes);
            source.identity.bytes = FILE_AT + 17;
            source.tail = Some((FILE_AT, &tail));
            let plan = paged::parse_dynamic_executable(&mut source, AARCH64, region, BASE).unwrap();
            assert!(source.reads.iter().all(|&(at, _)| at < bytes.len() as u64));
            assert_eq!(plan.pages().count(), 4);
            assert_eq!(
                plan.interpreter_path(),
                Some(&b"/lib/ld-linux-aarch64.so.1"[..])
            );
            let mut stage = [0xff; PAGE_SIZE as usize];
            let mut copy = plan.begin_page(BASE + VA_AT, &mut stage).unwrap();
            assert_eq!(
                copy.step(&mut source).unwrap().unwrap().address,
                BASE + VA_AT
            );
            drop(copy);
            assert_eq!(&stage[..17], &tail);
            assert!(stage[17..].iter().all(|b| *b == 0));
            let before = source.reads.len();
            let mut bss = plan
                .begin_page(BASE + VA_AT + PAGE_SIZE, &mut stage)
                .unwrap();
            assert!(bss.step(&mut source).unwrap().is_some());
            drop(bss);
            assert_eq!(before, source.reads.len());
            assert!(stage.iter().all(|b| *b == 0));
            assert!(plan.begin_page(BASE + PAGE_SIZE, &mut stage).is_err());
        }

        #[test]
        fn paged_failure_or_generation_change_erases_partial_page_and_never_completes() {
            let bytes = interpreter();
            for replaced in [false, true] {
                let mut source = File::new(&bytes);
                let plan =
                    paged::parse_interpreter(&mut source, AARCH64, LEGACY, IMAGE_BASE).unwrap();
                let mut stage = [0xff; PAGE_SIZE as usize];
                let mut copy = plan.begin_page(IMAGE_BASE, &mut stage).unwrap();
                assert!(copy.step(&mut source).unwrap().is_none());
                assert!(copy.prepared_bytes().is_none());
                let next = source.reads.len() + 1;
                if replaced {
                    source.replace_at = Some(next);
                } else {
                    source.fail_at = Some(next);
                }
                assert!(copy.step(&mut source).is_err());
                assert!(copy.prepared_bytes().is_none());
                source.replace_at = None;
                source.fail_at = None;
                assert!(copy.step(&mut source).is_err());
                drop(copy);
                assert!(stage.iter().all(|b| *b == 0));
            }
            let mut source = File::new(&bytes);
            source.replace_at = Some(2);
            assert!(matches!(
                paged::parse_interpreter(&mut source, AARCH64, LEGACY, IMAGE_BASE),
                Err(paged::Error::Changed)
            ));
        }

        #[test]
        fn paged_abandoned_copy_scrubs_the_owned_staging_buffer() {
            let bytes = interpreter();
            let mut source = File::new(&bytes);
            let plan = paged::parse_interpreter(&mut source, AARCH64, LEGACY, IMAGE_BASE).unwrap();
            let mut stage = [0xa5; PAGE_SIZE as usize];
            let mut copy = plan.begin_page(IMAGE_BASE, &mut stage).unwrap();
            assert!(copy.step(&mut source).unwrap().is_none());
            drop(copy);
            assert!(stage.iter().all(|byte| *byte == 0));
        }

        #[test]
        fn paged_parser_preserves_existing_permission_bounds_and_property_rejections() {
            let original = interpreter_with_property(3);
            for (at, value) in [
                (64 + 4, 7),
                (64 + 56 + 4, 7),
                (64 + 4 * 56, 0),
                (64 + 3 * 56, 0x6474_e553),
                (536, 4),
                (528, 0xc000_0001),
                (532, 8),
                (540, 1),
                (64 + 4 * 56 + 4, 6),
                (18, 62),
                (54, 55),
                (64 + 2 * 56, 3),
            ] {
                let mut bytes = original.clone();
                put32(&mut bytes, at, value);
                assert!(
                    parse_interpreter(&bytes, AARCH64, LEGACY, IMAGE_BASE).is_err(),
                    "borrowed {at}"
                );
                assert!(
                    paged::parse_interpreter(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                        .is_err(),
                    "paged {at}"
                );
            }
            for byte in [0, 7, 8, 9, 20, 52] {
                let mut bytes = original.clone();
                bytes[byte] ^= 0x80;
                assert!(
                    paged::parse_interpreter(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                        .is_err()
                );
            }
            for size in [0, 63, 64, 128, 511, 543] {
                let mut source = File::new(&original);
                source.identity.bytes = size;
                assert!(
                    paged::parse_interpreter(&mut source, AARCH64, LEGACY, IMAGE_BASE).is_err()
                );
            }
        }

        #[test]
        fn paged_auxiliary_metadata_and_pair_disjointness_preserve_elf_contract() {
            let mut bytes = interpreter();
            put16(&mut bytes, 56, 6);
            header(&mut bytes, 3, 7, 4, 4096, 4096, 16, 32);
            header(&mut bytes, 4, 0x6474_e552, 4, 4096, 4096, 32, 32);
            header(&mut bytes, 5, 0x6474_e551, 6, 0, 0, 0, 2 * PAGE_SIZE);
            let plan =
                paged::parse_interpreter(&mut File::new(&bytes), AARCH64, LEGACY, IMAGE_BASE)
                    .unwrap();
            let tls = plan.tls().unwrap();
            assert_eq!(
                (
                    tls.address,
                    tls.file_offset,
                    tls.file_bytes,
                    tls.memory_size
                ),
                (IMAGE_BASE + 4096, 4096, 16, 32)
            );
            assert_eq!(
                plan.relro(),
                Some(Region {
                    address: IMAGE_BASE + 4096,
                    size: 32
                })
            );
            assert_eq!(plan.stack_size_hint(), 2 * PAGE_SIZE);
            let adjacent = paged::parse_interpreter(
                &mut File::new(&bytes),
                AARCH64,
                LEGACY,
                IMAGE_BASE + 3 * PAGE_SIZE,
            )
            .unwrap();
            assert!(paged::plans_disjoint(&plan, &adjacent));
            let overlapping = paged::parse_interpreter(
                &mut File::new(&bytes),
                AARCH64,
                LEGACY,
                IMAGE_BASE + PAGE_SIZE,
            )
            .unwrap();
            assert!(!paged::plans_disjoint(&plan, &overlapping));
        }

        #[test]
        fn paged_dynamic_stack_is_identical_and_rejects_false_auxv_before_writing() {
            use crate::auxv::{DynamicAuxv, build_dynamic_stack};
            let main_bytes = dynamic_exec(3);
            let loader_bytes = interpreter_with_property(3);
            let main = parse_dynamic_executable(&main_bytes, AARCH64, LEGACY, IMAGE_BASE).unwrap();
            let loader = parse_interpreter(&loader_bytes, AARCH64, LEGACY, INTERP_BIAS).unwrap();
            let paged_main = paged::parse_dynamic_executable(
                &mut File::new(&main_bytes),
                AARCH64,
                LEGACY,
                IMAGE_BASE,
            )
            .unwrap();
            let paged_loader = paged::parse_interpreter(
                &mut File::new(&loader_bytes),
                AARCH64,
                LEGACY,
                INTERP_BIAS,
            )
            .unwrap();
            let config = StackConfig {
                phdr: main.image.phdr_address,
                phnum: main.image.phnum,
                entry: main.image.entry,
                ..config()
            };
            let dynamic = DynamicAuxv {
                interp_bias: INTERP_BIAS,
                hwcap: 0,
                clktck: 100,
                sysinfo_ehdr: 0,
                platform: Some(b"aarch64"),
            };
            let mut a = [0x55; 4096];
            let mut b = a;
            let argv = [b"/app/content_shell".as_slice(), b"file:///app/local.html"];
            let first = build_dynamic_stack(
                &mut a,
                0x0300_0000,
                &argv,
                &[],
                &config,
                argv[0],
                AARCH64,
                LEGACY,
                &main.image,
                &loader,
                &dynamic,
            )
            .unwrap();
            let second = build_dynamic_stack(
                &mut b,
                0x0300_0000,
                &argv,
                &[],
                &config,
                argv[0],
                AARCH64,
                LEGACY,
                &paged_main,
                &paged_loader,
                &dynamic,
            )
            .unwrap();
            assert_eq!(first, second);
            assert_eq!(a, b);
            let invalid = DynamicAuxv {
                interp_bias: INTERP_BIAS + PAGE_SIZE,
                ..dynamic
            };
            assert!(
                build_dynamic_stack(
                    &mut b,
                    0x0300_0000,
                    &argv,
                    &[],
                    &config,
                    argv[0],
                    AARCH64,
                    LEGACY,
                    &paged_main,
                    &paged_loader,
                    &invalid
                )
                .is_err()
            );
            assert_eq!(a, b);
        }
    }

    #[test]
    fn static_closure_still_rejects_interpreter_and_dynamic_types() {
        // Even with the candidate feature enabled, the proven static path is
        // unchanged: PT_INTERP/PT_DYNAMIC stay unsupported and ET_DYN invalid.
        assert!(matches!(parse(&dynamic_exec(2)), Err(Error::Unsupported)));
        let mut dyn_only = image();
        put16(&mut dyn_only, 16, 3);
        assert!(matches!(parse(&dyn_only), Err(Error::Invalid)));
    }

    #[test]
    fn dynamic_executable_accepts_exec_and_biased_pie_and_extracts_path() {
        let exec = dynamic_exec(2);
        let plan = parse_dynamic_executable(&exec, AARCH64, LEGACY, 0).unwrap();
        assert_eq!(plan.interp_path, b"/lib/ld-linux-aarch64.so.1");
        assert_eq!(plan.image.entry, IMAGE_BASE + 1024);
        assert_eq!(plan.image.phdr_address, IMAGE_BASE + 64);
        assert_eq!(plan.image.phnum, 4);
        assert!(parse_dynamic_executable(&exec, AARCH64, LEGACY, IMAGE_BASE).is_err());
        let pie = dynamic_exec(3);
        let plan = parse_dynamic_executable(&pie, AARCH64, LEGACY, IMAGE_BASE).unwrap();
        assert_eq!(plan.image.entry, IMAGE_BASE + 1024);
        assert_eq!(plan.image.phdr_address, IMAGE_BASE + 64);
        for bias in [0, IMAGE_BASE + 1, 4095] {
            assert!(parse_dynamic_executable(&pie, AARCH64, LEGACY, bias).is_err());
        }
        let mut x86 = dynamic_exec(2);
        put16(&mut x86, 18, 62);
        assert!(parse_dynamic_executable(&x86, crate::ImageAbi::X86_64, LEGACY, 0).is_ok());
        assert!(parse_dynamic_executable(&x86, AARCH64, LEGACY, 0).is_err());
    }

    #[test]
    fn explicit_image_window_plans_sparse_main_and_interpreter_in_va_order() {
        const BASE: u64 = 4 << 30;
        const GAP: u64 = 2 << 30;
        let window = Region {
            address: BASE,
            size: 12 << 30,
        };
        let mut main = dynamic_exec(3);
        // Data comes first in the header table, two GiB above the text mapping.
        header(&mut main, 0, 1, 6, 4096, GAP, 64, 8192);
        header(&mut main, 1, 1, 5, 0, 0, 2048, 2048);
        header(&mut main, 3, 2, 6, 4128, GAP + 32, 32, 32);
        let ld = interpreter_with_property(3);
        let pair =
            parse_dynamic_pair_at(&main, &ld, AARCH64, (window, BASE), (window, BASE * 2)).unwrap();
        assert_eq!(pair.main.image.profile, window);
        assert_eq!(pair.main.image.loads().next().unwrap().address, BASE + GAP);
        let pages: Vec<_> = pair
            .main
            .image
            .pages()
            .map(|page| (page.address, page.permissions.execute))
            .collect();
        assert_eq!(
            pages,
            [
                (BASE, true),
                (BASE + GAP, false),
                (BASE + GAP + PAGE_SIZE, false)
            ]
        );
        assert_eq!(pair.main.image.phdr_address, BASE + 64);
        assert_eq!(pair.interp.entry, BASE * 2 + 1024);
        assert_eq!(pair.interp.aarch64_feature_1_and, Some(3));
        assert!(matches!(
            parse_dynamic_pair(&main, &ld, AARCH64, LEGACY, BASE, BASE * 2),
            Err(Error::Bounds)
        ));
        assert!(matches!(
            parse_dynamic_pair_at(&main, &ld, AARCH64, (window, BASE), (window, BASE + GAP)),
            Err(Error::Overlap)
        ));
        put32(&mut main, 64 + 4, 7);
        assert!(matches!(
            parse_dynamic_executable(&main, AARCH64, window, BASE),
            Err(Error::Permissions)
        ));
    }

    #[test]
    fn explicit_image_window_checks_alignment_and_exclusive_high_bound() {
        let elf = interpreter();
        let last_end = u64::MAX & !(PAGE_SIZE - 1);
        let start = last_end - 3 * PAGE_SIZE;
        let window = Region {
            address: start,
            size: 3 * PAGE_SIZE,
        };
        let plan = parse_interpreter(&elf, AARCH64, window, start).unwrap();
        assert_eq!(
            plan.pages().map(|p| p.address).collect::<Vec<_>>(),
            [start, start + PAGE_SIZE, last_end - PAGE_SIZE]
        );
        for (region, error) in [
            (
                Region {
                    address: start,
                    size: 0,
                },
                Error::Bounds,
            ),
            (
                Region {
                    address: 0,
                    size: PAGE_SIZE,
                },
                Error::Bounds,
            ),
            (
                Region {
                    address: start + 1,
                    size: PAGE_SIZE,
                },
                Error::Alignment,
            ),
            (
                Region {
                    address: start,
                    size: PAGE_SIZE + 1,
                },
                Error::Alignment,
            ),
            (
                Region {
                    address: start,
                    size: PAGE_SIZE * 2,
                },
                Error::Bounds,
            ),
            (
                Region {
                    address: start,
                    size: PAGE_SIZE * 4,
                },
                Error::Bounds,
            ),
        ] {
            assert!(
                matches!(parse_interpreter(&elf, AARCH64, region, start), Err(err) if err == error)
            );
        }
    }

    #[test]
    fn et_dyn_alone_is_not_a_dynamic_program() {
        // A shared object (ET_DYN, PT_DYNAMIC, no PT_INTERP) is not an
        // executable program; ET_REL and missing PT_DYNAMIC also fail closed.
        let so = interpreter();
        assert!(parse_dynamic_executable(&so, AARCH64, LEGACY, IMAGE_BASE).is_err());
        let mut rel = dynamic_exec(2);
        put16(&mut rel, 16, 1);
        assert!(parse_dynamic_executable(&rel, AARCH64, LEGACY, 0).is_err());
        let mut no_dyn = dynamic_exec(2);
        put16(&mut no_dyn, 56, 3);
        assert!(matches!(
            parse_dynamic_executable(&no_dyn, AARCH64, LEGACY, 0),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn interpreter_must_be_self_contained_et_dyn() {
        let interp = interpreter();
        let plan = parse_interpreter(&interp, AARCH64, LEGACY, INTERP_BIAS).unwrap();
        assert_eq!(plan.entry, INTERP_BIAS + 1024);
        assert_eq!(plan.phdr_address, INTERP_BIAS + 64);
        assert!(parse_interpreter(&interp, AARCH64, LEGACY, 0).is_err());
        let mut nested = interpreter();
        put16(&mut nested, 56, 4);
        header(&mut nested, 3, 3, 0, 2048, 0, 27, 27);
        put64(&mut nested, 64 + 3 * 56 + 48, 1);
        nested[2048..2075].copy_from_slice(b"/lib/ld-linux-aarch64.so.1\0");
        assert!(parse_interpreter(&nested, AARCH64, LEGACY, INTERP_BIAS).is_err());
        let mut exec_interp = interpreter();
        put16(&mut exec_interp, 16, 2);
        assert!(parse_interpreter(&exec_interp, AARCH64, LEGACY, 0).is_err());
        let mut no_dyn = interpreter();
        put16(&mut no_dyn, 56, 2);
        assert!(parse_interpreter(&no_dyn, AARCH64, LEGACY, INTERP_BIAS).is_err());
    }

    #[test]
    fn interp_path_controls_fail_closed() {
        let long = {
            let mut path = vec![b'a'; MAX_INTERP_PATH + 1];
            path[0] = b'/';
            path.push(0);
            path
        };
        for content in [
            &b"lib/ld.so\0"[..],
            b"/lib/../host/ld.so\0",
            b"/\0",
            b"\0",
            b"/lib/ld.so\0hidden",
            b"/lib/ld.so",
            b"/lib/ld\0so\0",
            &long,
        ] {
            assert!(
                parse_dynamic_executable(&with_interp(content), AARCH64, LEGACY, 0).is_err(),
                "accepted {content:?}"
            );
        }
        assert!(
            parse_dynamic_executable(&with_interp(b"/lib/ld.so\0"), AARCH64, LEGACY, 0).is_ok()
        );
    }

    #[test]
    fn malicious_dynamic_segments_fail_closed() {
        let mut bad = dynamic_exec(2);
        put32(&mut bad, 64 + 4, 7);
        assert!(matches!(
            parse_dynamic_executable(&bad, AARCH64, LEGACY, 0),
            Err(Error::Permissions)
        ));
        let mut bad = dynamic_exec(3);
        header(&mut bad, 1, 1, 6, 4096, u64::MAX - 4095, 16, 8192);
        assert!(parse_dynamic_executable(&bad, AARCH64, LEGACY, IMAGE_BASE).is_err());
        let mut bad = dynamic_exec(3);
        header(&mut bad, 1, 1, 6, 4096, 0x0200_0000 - 4096, 16, 8192);
        assert!(parse_dynamic_executable(&bad, AARCH64, LEGACY, IMAGE_BASE).is_err());
        let mut bad = dynamic_exec(2);
        header(&mut bad, 1, 1, 6, 4096, IMAGE_BASE + 4096, 9000, 8192);
        assert!(parse_dynamic_executable(&bad, AARCH64, LEGACY, 0).is_err());
        let mut bad = dynamic_exec(2);
        put16(&mut bad, 56, 5);
        header(&mut bad, 4, 1, 4, 3072, IMAGE_BASE + 3072, 16, 16);
        assert!(matches!(
            parse_dynamic_executable(&bad, AARCH64, LEGACY, 0),
            Err(Error::Overlap)
        ));
        let mut bad = dynamic_exec(2);
        put64(&mut bad, 24, IMAGE_BASE + 4096);
        assert!(matches!(
            parse_dynamic_executable(&bad, AARCH64, LEGACY, 0),
            Err(Error::Entry)
        ));
        // Forged PT_DYNAMIC outside any LOAD file bytes.
        let mut bad = dynamic_exec(2);
        header(&mut bad, 3, 2, 6, 5000, IMAGE_BASE + 5000, 32, 32);
        assert!(parse_dynamic_executable(&bad, AARCH64, LEGACY, 0).is_err());
    }

    #[test]
    fn large_alignment_congruence_is_rechecked_after_biasing() {
        let mut bytes = dynamic_exec(3);
        // Text LOAD with 2-MiB alignment at relative va 0 / offset 0.
        put64(&mut bytes, 64 + 48, 0x20_0000);
        assert!(parse_dynamic_executable(&bytes, AARCH64, LEGACY, IMAGE_BASE).is_ok());
        // A page-aligned bias that breaks the 2-MiB congruence must fail closed.
        assert!(matches!(
            parse_dynamic_executable(&bytes, AARCH64, LEGACY, IMAGE_BASE + 4096),
            Err(Error::Alignment)
        ));
    }

    #[test]
    fn pair_requires_disjoint_mappings() {
        let main = dynamic_exec(2);
        let interp = interpreter();
        let pair = parse_dynamic_pair(&main, &interp, AARCH64, LEGACY, 0, INTERP_BIAS).unwrap();
        assert_eq!(pair.interp_bias, INTERP_BIAS);
        assert!(plans_disjoint(&pair.main.image, &pair.interp));
        assert!(matches!(
            parse_dynamic_pair(&main, &interp, AARCH64, LEGACY, 0, IMAGE_BASE),
            Err(Error::Overlap)
        ));
        assert!(!region_disjoint_from_plan(
            Region {
                address: u64::MAX - 4095,
                size: 8192
            },
            &pair.main.image
        ));
        assert!(region_disjoint_from_plan(
            Region {
                address: IMAGE_BASE + 0x20_0000,
                size: 4096
            },
            &pair.main.image
        ));
    }

    #[test]
    fn empty_extension_reproduces_static_stack_bytes() {
        let mut a = [0u8; 4096];
        let mut b = [0u8; 4096];
        let cfg = config();
        let ra = build_stack(&mut a, 0x0300_0000, &[b"app", b"x"], &[b"A=B"], &cfg).unwrap();
        let rb = build_stack_with_auxv(
            &mut b,
            0x0300_0000,
            &[b"app", b"x"],
            &[b"A=B"],
            &cfg,
            b"app",
            AARCH64,
            LEGACY,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(ra, rb);
        assert_eq!(a, b);
    }

    #[test]
    fn auxv_extension_allowlist_duplicates_and_atomicity() {
        let mut memory = [0x5a; 8192];
        let base = 0x0300_0000;
        let cfg = config();
        let before = memory;
        for extra in [
            vec![(0u64, 0u64)],
            vec![(3, 5)],
            vec![(99, 1)],
            vec![(7, 1), (7, 2)],
        ] {
            assert!(
                build_stack_with_auxv(
                    &mut memory,
                    base,
                    &[b"app"],
                    &[],
                    &cfg,
                    b"/bin/app",
                    AARCH64,
                    LEGACY,
                    &extra,
                    None,
                )
                .is_err()
            );
            assert_eq!(memory, before);
        }
        let long_platform = [b'a'; 65];
        for platform in [Some(&b""[..]), Some(&b"a\0b"[..]), Some(&long_platform[..])] {
            assert!(
                build_stack_with_auxv(
                    &mut memory,
                    base,
                    &[b"app"],
                    &[],
                    &cfg,
                    b"/bin/app",
                    AARCH64,
                    LEGACY,
                    &[],
                    platform,
                )
                .is_err()
            );
            assert_eq!(memory, before);
        }
        let extra = [(7u64, INTERP_BIAS), (16, 0), (33, IMAGE_BASE + 0x20_0000)];
        let result = build_stack_with_auxv(
            &mut memory,
            base,
            &[b"app"],
            &[],
            &cfg,
            b"/bin/app",
            AARCH64,
            LEGACY,
            &extra,
            Some(b"aarch64"),
        )
        .unwrap();
        assert_eq!(result.sp % 16, 0);
        let read = |address: u64| -> u64 {
            let i = (address - base) as usize;
            u64::from_le_bytes(memory[i..i + 8].try_into().unwrap())
        };
        let mut pairs = Vec::new();
        let mut at = result.auxiliary;
        loop {
            let tag = read(at);
            let value = read(at + 8);
            pairs.push((tag, value));
            at += 16;
            if tag == 0 {
                break;
            }
        }
        assert_eq!(pairs.last(), Some(&(0, 0)));
        for expected in extra {
            assert!(pairs.contains(&expected));
        }
        let platform = pairs.iter().find(|&&(tag, _)| tag == 15).unwrap().1;
        let at = (platform - base) as usize;
        assert_eq!(&memory[at..at + 8], b"aarch64\0");
    }
}

#[test]
fn executable_identity_is_separate_from_caller_chosen_argv_zero() {
    let mut memory = [0x55; 4096];
    let base = 0x0300_0000;
    let stack = build_stack_with_execfn(
        &mut memory,
        base,
        &[b"\xffdisplay", b"arg"],
        &[b"A=B"],
        &config(),
        b"/bin/actual",
    )
    .unwrap();
    let at = (stack.argv - base) as usize;
    let argv0 = u64::from_le_bytes(memory[at..at + 8].try_into().unwrap()) - base;
    assert_eq!(
        &memory[argv0 as usize..argv0 as usize + 9],
        b"\xffdisplay\0"
    );
    let execfn = (stack.execfn - base) as usize;
    assert_eq!(&memory[execfn..execfn + 12], b"/bin/actual\0");
    assert_ne!(stack.execfn, base + argv0);
    let before = memory;
    assert!(
        build_stack_with_execfn(&mut memory, base, &[b"name"], &[], &config(), b"bad\0path")
            .is_err()
    );
    assert_eq!(memory, before);
}
