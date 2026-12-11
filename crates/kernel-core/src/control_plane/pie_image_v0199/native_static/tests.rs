extern crate std;
use super::*;
use std::vec;

fn fixture(rela: bool) -> std::vec::Vec<u8> {
    let mut b = vec![0u8; 0x3000];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 183), (52, 64), (54, 56), (56, 3)] {
        b[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    for (at, value) in [(24, 0x1000u64), (32, 64)] {
        b[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    for (i, kind, flags, off, file, mem, align) in [
        (0, 1u32, 5u32, 0x1000u64, 4096u64, 4096u64, 4096u64),
        (1, 1, 6, 0x2000, 4096, 4096, 4096),
        (2, 7, 4, 0x2000, 8, 24, 16),
    ] {
        let at = 64 + i * 56;
        b[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
        for (p, v) in [(8, off), (16, off), (32, file), (40, mem), (48, align)] {
            b[at + p..at + p + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    b[0x1000..0x1004].copy_from_slice(&0xd65f03c0u32.to_le_bytes());
    b[0x2000..0x2008].copy_from_slice(&0x1020304050607080u64.to_le_bytes());
    if rela {
        b[40..48].copy_from_slice(&0x200u64.to_le_bytes());
        b[58..60].copy_from_slice(&64u16.to_le_bytes());
        b[60..62].copy_from_slice(&2u16.to_le_bytes());
        b[0x244..0x248].copy_from_slice(&4u32.to_le_bytes());
        for (at, v) in [
            (0x248, 2u64),
            (0x258, 0x2f00),
            (0x260, 24),
            (0x270, 8),
            (0x278, 24),
            (0x2f00, 0x2080),
            (0x2f08, R_AARCH64_RELATIVE),
            (0x2f10, 0x1000),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    b
}
fn parse(b: &[u8]) -> Result<PieImage<'_>, Error> {
    PieImage::parse_verified_native_owner(b, Sha256::digest(b).into(), EXECUTION_MODEL)
}

fn dynamic_fixture() -> std::vec::Vec<u8> {
    let mut b = fixture(true);
    // Stripped executables have no section table. Runtime relocation input
    // must come from the mapped PT_DYNAMIC, never a synthetic section table.
    b[40..48].fill(0);
    b[58..64].fill(0);
    b[56..58].copy_from_slice(&4u16.to_le_bytes());
    let at = 64 + 3 * 56;
    b[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
    b[at + 4..at + 8].copy_from_slice(&6u32.to_le_bytes());
    for (offset, value) in [(8, 0x2100u64), (16, 0x2100), (32, 96), (40, 96), (48, 8)] {
        b[at + offset..at + offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    for (index, (tag, value)) in [
        (7u64, 0x2f00u64),
        (8, 24),
        (9, 24),
        (0x6fff_fff9, 1),
        (0x6fff_fffb, 0x0800_0000),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x2100 + index * 16;
        b[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        b[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    b
}

#[test]
fn dynamic_model_consumes_stripped_program_headers_and_restores_exec_pages() {
    let bytes = dynamic_fixture();
    let digest = Sha256::digest(&bytes).into();
    assert!(PieImage::parse_verified_native_owner(&bytes, digest, 1).is_err());
    assert!(PieImage::parse_verified_native_owner(&bytes, digest, 2).is_err());
    let pie = PieImage::parse_verified_native_owner(&bytes, digest, 3).unwrap();
    let mut image = vec![0xa5; 0x4000];
    pie.stage_native_owner_image(&mut image, 0x4000_0000, 0x4000_0000, 0x4000_4000)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(image[0x2080..0x2088].try_into().unwrap()),
        0x4000_1000
    );
    let mut page = [0xa5; 4096];
    pie.restore_native_owner_page(0x2000, 0x5000_0000, &mut page)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(page[0x80..0x88].try_into().unwrap()),
        0x5000_1000
    );
    assert_eq!(
        pie.initialize_native_tls(&mut page, 0x8000).unwrap(),
        0x8000
    );
    assert_eq!(&page[16..24], &bytes[0x2000..0x2008]);
}

#[test]
fn owner_load_alignment_applies_to_staging_and_page_restoration() {
    let base = 0x4000_0000u64;
    for (model, mut bytes, header) in [(2, fixture(true), 64), (3, dynamic_fixture(), 64 + 56)] {
        bytes[header + 48..header + 56].copy_from_slice(&65536u64.to_le_bytes());
        let pie =
            PieImage::parse_verified_native_owner(&bytes, Sha256::digest(&bytes).into(), model)
                .unwrap();
        let mut image = vec![0xa5; 0x3000];
        let mut page = [0xa5; 4096];
        let misaligned = base + PAGE_BYTES;
        assert!(
            pie.stage_native_owner_image(&mut image, misaligned, base, base + 0x10000)
                .is_err()
        );
        assert!(
            pie.restore_native_owner_page(0x2000, misaligned, &mut page)
                .is_err()
        );
        assert!(
            pie.stage_native_owner_image(&mut image, base, base, base + 0x2000)
                .is_err()
        );
        assert!(image.iter().chain(&page).all(|&byte| byte == 0xa5));
        pie.stage_native_owner_image(&mut image, base, base, base + 0x3000)
            .unwrap();
        pie.restore_native_owner_page(0x2000, base, &mut page)
            .unwrap();
        assert_eq!(page[..], image[0x2000..]);
        assert_eq!(
            u64::from_le_bytes(page[0x80..0x88].try_into().unwrap()),
            base + 0x1000
        );
    }
}

#[test]
fn owner_load_alignment_requires_full_congruence_and_keeps_page_permissions() {
    let mut bytes = fixture(false);
    // Remove TLS so alignment is the only difference from a model-1 image.
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    assert!(PieImage::parse_verified(&bytes, Sha256::digest(&bytes).into()).is_ok());
    bytes[112..120].copy_from_slice(&65536u64.to_le_bytes());
    assert!(parse(&bytes).is_ok());
    let mut shifted = bytes.clone();
    shifted[24..32].copy_from_slice(&0x11000u64.to_le_bytes());
    shifted[80..88].copy_from_slice(&0x11000u64.to_le_bytes());
    assert!(parse(&shifted).is_ok()); // p_offset remains 0x1000.
    assert!(
        PieImage::parse_verified_native_owner(&bytes, Sha256::digest(&bytes).into(), 1).is_err()
    );
    for (offset, value) in [(8, 0u64), (48, 0), (48, 8192), (48, 131072)] {
        let mut invalid = bytes.clone();
        invalid[64 + offset..64 + offset + 8].copy_from_slice(&value.to_le_bytes());
        assert!(parse(&invalid).is_err());
    }
    bytes[68..72].copy_from_slice(&7u32.to_le_bytes());
    assert!(parse(&bytes).is_err());
}

#[test]
fn dynamic_model_rejects_unmapped_tables_external_resolution_and_ambiguous_tags() {
    for (offset, value) in [
        (0x2100, 1u64),        // DT_NEEDED is not a closed in-image runtime.
        (0x2100, 23),          // DT_JMPREL / lazy binding is not implemented.
        (0x2100, 12),          // Startup constructors must not be silently skipped.
        (0x2100, 0x6fff_fef5), // A hash tag cannot replace the required RELA table.
        (0x2108, 0x4000),      // Unmapped relocation table.
        (0x2118, 25),          // Non-integral RELA count.
        (0x2120, 8),           // Conflicting duplicate tag.
        (0x2128, 16),          // Wrong stride.
        (0x2138, 2),           // RELACOUNT exceeds the actual table.
        (0x2148, 0x0800_0004), // Unsupported runtime behavior flag.
        (0x2150, 30),          // Missing DT_NULL terminator.
        (0x2158, 1),           // Non-canonical terminator.
        (0x2f08, (1 << 32) | R_AARCH64_RELATIVE),
        (0x2f00, 0x1000), // Executable relocation destination.
    ] {
        let mut bytes = dynamic_fixture();
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        assert!(
            PieImage::parse_verified_native_owner(&bytes, Sha256::digest(&bytes).into(), 3)
                .is_err(),
            "offset={offset:x} value={value:x}"
        );
    }
}

#[test]
fn dynamic_header_near_u64_end_is_refused_without_wrapping_file_translation() {
    let mut bytes = dynamic_fixture();
    let address = u64::MAX - 0x1fff;
    bytes[120 + 16..120 + 24].copy_from_slice(&address.to_le_bytes());
    // Remove TLS so the test reaches PT_DYNAMIC translation first.
    bytes[176..180].fill(0);
    bytes[232 + 16..232 + 24].copy_from_slice(&(address + 0x100).to_le_bytes());
    bytes[0x2108..0x2110].copy_from_slice(&(address + 0xf00).to_le_bytes());
    assert!(
        PieImage::parse_verified_native_owner(&bytes, Sha256::digest(&bytes).into(), 3).is_err()
    );
}

#[test]
fn requires_explicit_signed_model_and_preserves_legacy_tls_refusal() {
    let b = fixture(false);
    let hash = Sha256::digest(&b).into();
    assert!(PieImage::parse_verified(&b, hash).is_err());
    assert!(PieImage::parse_verified_native_owner(&b, hash, 1).is_err());
    assert!(PieImage::parse_verified_native_owner(&b, hash, 3).is_err());
    assert!(parse(&b).is_ok());
}
#[test]
fn tls_initialization_zero_fill_independence_and_exec_reset() {
    let b = fixture(false);
    let pie = parse(&b).unwrap();
    let (mut a, mut c) = ([0xa5; 4112], [0x55; 4096]);
    assert_eq!(pie.initialize_native_tls(&mut a, 0x8000).unwrap(), 0x8000);
    assert_eq!(pie.initialize_native_tls(&mut c, 0xa000).unwrap(), 0xa000);
    assert!(a[..16].iter().all(|b| *b == 0));
    assert_eq!(&a[16..24], &b[0x2000..0x2008]);
    assert!(a[24..4096].iter().all(|b| *b == 0));
    assert_eq!(&a[4096..], &[0xa5; 16]);
    a[16] ^= 0xff;
    assert_ne!(a[16], c[16]);
    a[..4096].fill(0x55);
    pie.initialize_native_tls(&mut a, 0x8000).unwrap();
    assert_eq!(&a[16..24], &b[0x2000..0x2008]);
    assert!(a[24..40].iter().all(|b| *b == 0));
    let mut short = [0x44; 64];
    assert!(pie.initialize_native_tls(&mut short, 0x8000).is_err());
    assert_eq!(short, [0x44; 64]);
    assert!(pie.native_tls_pointer(0x8001).is_err());
}
#[test]
fn tls_zero_fill_does_not_require_an_ordinary_load_memory_alias() {
    let mut b = fixture(false);
    b[152..160].copy_from_slice(&8u64.to_le_bytes());
    b[160..168].copy_from_slice(&8u64.to_le_bytes());
    let pie = parse(&b).unwrap();
    let mut page = [0xa5; 4096];
    pie.initialize_native_tls(&mut page, 0x8000).unwrap();
    assert_eq!(&page[16..24], &b[0x2000..0x2008]);
    assert!(page[24..].iter().all(|byte| *byte == 0));
}
#[test]
fn rejects_tls_extent_alignment_permissions_and_mismatched_file_mapping() {
    for (p, v) in [
        (48, 0u64),
        (48, 3),
        (48, 8192),
        (40, 4096),
        (32, 25),
        (8, 0x2010),
        (16, 0x1000),
    ] {
        let mut b = fixture(false);
        b[176 + p..184 + p].copy_from_slice(&v.to_le_bytes());
        assert!(parse(&b).is_err());
    }
    for kind in [2u32, 3] {
        let mut b = fixture(false);
        b[176..180].copy_from_slice(&kind.to_le_bytes());
        assert!(parse(&b).is_err());
    }
    let mut b = fixture(false);
    b[180..184].copy_from_slice(&5u32.to_le_bytes());
    assert!(parse(&b).is_err());
}
#[test]
fn signed_relative_values_are_applied_and_restored_for_actual_base() {
    let b = fixture(true);
    let pie = parse(&b).unwrap();
    let mut out = vec![0xa5; 0x4000];
    pie.stage_native_owner_image(&mut out, 0x40000000, 0x40000000, 0x40004000)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(out[0x2080..0x2088].try_into().unwrap()),
        0x40001000
    );
    let mut page = [0xa5; 4096];
    pie.restore_native_owner_page(0x2000, 0x50000000, &mut page)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(page[0x80..0x88].try_into().unwrap()),
        0x50001000
    );
    assert_eq!(&page[..8], &b[0x2000..0x2008]);
}
#[test]
fn rejects_external_symbols_rx_writes_unmapped_targets_and_duplicates() {
    for (p, v) in [
        (0, 0x1000u64),
        (0, 0x2000), // initialized TLS must not receive image-only relocation
        (0, 0x2010), // zero-fill TLS must remain a per-thread zero template
        (0, 0x2081),
        (8, R_AARCH64_RELATIVE | (1u64 << 32)),
        (8, 1026),
        (16, 0x4000),
        (16, u64::MAX),
    ] {
        let mut b = fixture(true);
        b[0x2f00 + p..0x2f08 + p].copy_from_slice(&v.to_le_bytes());
        assert!(parse(&b).is_err());
    }
    let mut b = fixture(true);
    b.copy_within(0x2f00..0x2f18, 0x2f18);
    b[0x260..0x268].copy_from_slice(&48u64.to_le_bytes());
    assert!(parse(&b).is_err());
}
#[test]
fn rejects_unbounded_sections_and_implicit_or_packed_relocations() {
    for (p, v) in [(24, 0x3000u64), (32, 25), (48, 1), (56, 16)] {
        let mut b = fixture(true);
        b[0x240 + p..0x248 + p].copy_from_slice(&v.to_le_bytes());
        assert!(parse(&b).is_err());
    }
    for kind in [9u32, 19, 14, 15, 16] {
        let mut b = fixture(true);
        b[0x244..0x248].copy_from_slice(&kind.to_le_bytes());
        assert!(parse(&b).is_err());
    }
    let mut b = fixture(true);
    b[60..62].copy_from_slice(&65u16.to_le_bytes());
    assert!(parse(&b).is_err());
}
