//! Host integration with the production staging module. ELF bytes come from
//! the signed ET_EXEC fixture and its existing PIE thread control.
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Error {
    Invalid,
    Denied,
}

const IMAGE_BYTES: usize = 65536;
const PAGE: usize = 4096;
const ROLE_STACK_BYTES: usize = 32768;

#[path = "../../kernel/src/arch/aarch64/production/signed_business/linux_static.rs"]
mod linux_static;

const EXEC: &[u8] = include_bytes!(env!("CYX_TEST_EXEC"));
const PIE: &[u8] = include_bytes!(env!("CYX_TEST_PIE"));
const SIGNED: &[u8] = include_bytes!(env!("CYX_TEST_SIGNED_MESSAGE"));
const TOP: u64 = 384 << 30;
const BASE: u64 = 0x0100_0000;
const ENTRY: u64 = BASE + 4096;

fn hash(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

fn reject(input: &[u8], digest: [u8; 32], top: u64, expected: Error) {
    let mut image = [0x55; IMAGE_BYTES];
    let mut stack = [0xaa; ROLE_STACK_BYTES];
    let failure = linux_static::stage(input, digest, &mut image, &mut stack, top).err();
    assert_eq!(failure, Some(expected));
    assert!(image.iter().all(|&b| b == 0x55));
    assert!(stack.iter().all(|&b| b == 0xaa));
}

fn put(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// The RX header LOAD has space before the real entry for additional PHDRs.
fn append_phdr(raw: &mut [u8], kind: u32, flags: u32, fields: [u64; 6]) {
    let count = u16::from_le_bytes(raw[56..58].try_into().unwrap());
    let at = 64 + usize::from(count) * 56;
    raw[56..58].copy_from_slice(&(count + 1).to_le_bytes());
    raw[at..at + 4].copy_from_slice(&kind.to_le_bytes());
    raw[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
    for (i, value) in fields.into_iter().enumerate() {
        put(raw, at + 8 * (i + 1), value);
    }
}

#[test]
fn signed_entry_exact_bytes_stack_and_permissions() {
    assert_eq!(linux_static::BASE, BASE);
    assert_eq!(linux_static::fixed(EXEC), Ok(true));
    assert_eq!(linux_static::fixed(PIE), Ok(false));
    let digest = SIGNED[SIGNED.len() - 32..].try_into().unwrap();
    assert_eq!(hash(EXEC), digest);
    let mut image = [0x55; IMAGE_BYTES];
    let mut stack = [0xaa; ROLE_STACK_BYTES];
    let result = linux_static::stage(EXEC, digest, &mut image, &mut stack, TOP).unwrap();
    assert_eq!((result.pc, result.sp), (ENTRY, TOP - 128));
    assert_eq!(result.sp % 16, 0);
    assert_eq!(&result.flags[..2], &[5, 5]);
    assert!(result.flags[2..].iter().all(|&f| f == 0));
    let file_size = u64::from_le_bytes(EXEC[96..104].try_into().unwrap()) as usize;
    assert_eq!(&image[..file_size], &EXEC[..file_size]);
    assert!(image[file_size..].iter().all(|&b| b == 0));
    let words = [
        0,
        0,
        0,
        3,
        BASE + 64,
        4,
        56,
        5,
        1,
        6,
        4096,
        9,
        ENTRY,
        0,
        0,
        0,
    ];
    let entry_stack: Vec<_> = words.into_iter().flat_map(u64::to_le_bytes).collect();
    let offset = ROLE_STACK_BYTES - entry_stack.len();
    assert!(stack[..offset].iter().all(|&b| b == 0));
    assert_eq!(&stack[offset..], entry_stack.as_slice());
}

#[test]
fn digest_and_structure_fail_before_any_write() {
    reject(EXEC, [0; 32], TOP, Error::Denied);
    let mut changed = EXEC.to_vec();
    changed[4096] ^= 1;
    reject(&changed, hash(EXEC), TOP, Error::Denied);
    reject(PIE, hash(PIE), TOP, Error::Invalid);
    for kind in [2, 3] {
        let mut raw = EXEC.to_vec();
        append_phdr(&mut raw, kind, 4, [0; 6]);
        assert_eq!(linux_static::fixed(&raw), Err(Error::Invalid));
        reject(&raw, hash(&raw), TOP, Error::Invalid);
    }
    for (pos, value) in [(18, 62), (24, 2), (68, 7), (68, 6)] {
        let mut raw = EXEC.to_vec();
        raw[pos] = value;
        reject(&raw, hash(&raw), TOP, Error::Invalid);
    }
    let mut no_phdr = EXEC.to_vec();
    put(&mut no_phdr, 72, 4096);
    put(&mut no_phdr, 80, ENTRY);
    put(&mut no_phdr, 96, 4);
    put(&mut no_phdr, 104, 4);
    assert_eq!(linux_static::fixed(&no_phdr), Ok(true));
    reject(&no_phdr, hash(&no_phdr), TOP, Error::Invalid);
}

#[test]
fn narrowed_backing_tls_stack_and_alignment_limits() {
    for top in [0, ROLE_STACK_BYTES as u64 - PAGE as u64, TOP - 16] {
        reject(EXEC, hash(EXEC), top, Error::Denied);
    }
    let mut raw = EXEC.to_vec();
    put(&mut raw, 104, IMAGE_BYTES as u64 + 1);
    reject(&raw, hash(&raw), TOP, Error::Denied);
    let mut tls = EXEC.to_vec();
    append_phdr(&mut tls, 7, 4, [0, BASE, BASE, 0, 16, 8]);
    reject(&tls, hash(&tls), TOP, Error::Denied);
    let mut oversized = EXEC.to_vec();
    append_phdr(
        &mut oversized,
        0x6474_e551,
        6,
        [0, 0, 0, 0, ROLE_STACK_BYTES as u64 + 1, 16],
    );
    reject(&oversized, hash(&oversized), TOP, Error::Denied);
}

fn with_relro(first: u64, size: u64) -> Vec<u8> {
    let mut raw = EXEC.to_vec();
    raw.resize(8192, 0);
    raw.extend_from_slice(b"data");
    let data = BASE + 3 * PAGE as u64;
    append_phdr(&mut raw, 1, 6, [8192, data, data, 4, 8192, 4096]);
    append_phdr(&mut raw, 0x6474_e552, 4, [0, data + first, 0, 0, size, 1]);
    raw
}

#[test]
fn relro_bss_holes_and_both_unaligned_boundaries() {
    let raw = with_relro(0, 4096);
    let mut image = [0x55; IMAGE_BYTES];
    let mut stack = [0xaa; ROLE_STACK_BYTES];
    let staged = linux_static::stage(&raw, hash(&raw), &mut image, &mut stack, TOP).unwrap();
    assert_eq!(&staged.flags[..5], &[5, 5, 0, 4, 6]);
    assert_eq!(&image[3 * PAGE..3 * PAGE + 4], b"data");
    assert!(image[2 * PAGE..3 * PAGE].iter().all(|&b| b == 0));
    assert!(image[3 * PAGE + 4..].iter().all(|&b| b == 0));
    for raw in [with_relro(8, 4088), with_relro(0, 4088)] {
        reject(&raw, hash(&raw), TOP, Error::Denied);
    }
}
