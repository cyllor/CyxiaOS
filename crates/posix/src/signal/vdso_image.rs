//! One-page, relocation-free AArch64 ET_DYN image for the native signal path.
//!
//! The page is copied and sealed by the existing root owner before publication.
//! `AT_SYSINFO_EHDR` names the ELF header; x30 names the versioned function at
//! CODE_OFFSET. This module does not grant a mapping or make writable code safe.
//! Linux v6.12 arm64 sigreturn.S/vdso.lds.S fix the instruction bytes and symbol
//! version. No time symbols are exported: libc uses its ordinary syscall path.
use super::vdso_trampoline::{SigreturnVdso, TRAMPOLINE_BYTES};
use crate::Errno;

pub const PAGE_BYTES: usize = 4096;
pub const CODE_OFFSET: u64 = 0x400;
const DYNAMIC: usize = 0x100;
const STRINGS: usize = 0x200;
const SYMBOLS: usize = 0x280;
const HASH: usize = 0x2b0;
const VERSYM: usize = 0x2d0;
const VERDEF: usize = 0x2e0;
const SHSTR: usize = 0x500;
const SHDR: usize = 0x600;
const DYNSTR: &[u8] = b"\0__kernel_rt_sigreturn\0LINUX_2.6.39\0linux-vdso.so.1\0";
const SHSTRTAB: &[u8] =
    b"\0.text\0.dynstr\0.dynsym\0.hash\0.gnu.version\0.gnu.version_d\0.dynamic\0.shstrtab\0";

const fn bytes(page: &mut [u8; PAGE_BYTES], at: usize, value: &[u8]) {
    let mut i = 0;
    while i < value.len() {
        page[at + i] = value[i];
        i += 1;
    }
}
const fn u16_at(page: &mut [u8; PAGE_BYTES], at: usize, value: u16) {
    bytes(page, at, &value.to_le_bytes());
}
const fn u32_at(page: &mut [u8; PAGE_BYTES], at: usize, value: u32) {
    bytes(page, at, &value.to_le_bytes());
}
const fn u64_at(page: &mut [u8; PAGE_BYTES], at: usize, value: u64) {
    bytes(page, at, &value.to_le_bytes());
}
const fn elf_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    let mut i = 0;
    while i < name.len() {
        hash = (hash << 4).wrapping_add(name[i] as u32);
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
        i += 1;
    }
    hash
}
const fn section(
    page: &mut [u8; PAGE_BYTES],
    index: usize,
    name: u32,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entry: u64,
) {
    let at = SHDR + index * 64;
    u32_at(page, at, name);
    u32_at(page, at + 4, kind);
    u64_at(page, at + 8, flags);
    u64_at(page, at + 16, if flags & 2 != 0 { offset } else { 0 });
    u64_at(page, at + 24, offset);
    u64_at(page, at + 32, size);
    u32_at(page, at + 40, link);
    u32_at(page, at + 44, info);
    u64_at(page, at + 48, align);
    u64_at(page, at + 56, entry);
}
const fn build() -> [u8; PAGE_BYTES] {
    let mut page = [0u8; PAGE_BYTES];
    bytes(&mut page, 0, b"\x7fELF\x02\x01\x01\0");
    u16_at(&mut page, 16, 3); // ET_DYN
    u16_at(&mut page, 18, 183); // EM_AARCH64
    u32_at(&mut page, 20, 1);
    u64_at(&mut page, 32, 64);
    u64_at(&mut page, 40, SHDR as u64);
    u16_at(&mut page, 52, 64);
    u16_at(&mut page, 54, 56);
    u16_at(&mut page, 56, 2);
    u16_at(&mut page, 58, 64);
    u16_at(&mut page, 60, 9);
    u16_at(&mut page, 62, 8);
    // PT_LOAD RX: the entire image is immutable, including the dynamic table.
    u32_at(&mut page, 64, 1);
    u32_at(&mut page, 68, 5);
    u64_at(&mut page, 96, PAGE_BYTES as u64);
    u64_at(&mut page, 104, PAGE_BYTES as u64);
    u64_at(&mut page, 112, PAGE_BYTES as u64);
    // PT_DYNAMIC R, pointers are ELF virtual offsets relative to load bias.
    u32_at(&mut page, 120, 2);
    u32_at(&mut page, 124, 4);
    u64_at(&mut page, 128, DYNAMIC as u64);
    u64_at(&mut page, 136, DYNAMIC as u64);
    u64_at(&mut page, 152, 160);
    u64_at(&mut page, 160, 160);
    u64_at(&mut page, 168, 8);
    let tags = [
        (5, STRINGS as u64),
        (6, SYMBOLS as u64),
        (10, DYNSTR.len() as u64),
        (11, 24),
        (4, HASH as u64),
        (0x6fff_fff0, VERSYM as u64),
        (0x6fff_fffc, VERDEF as u64),
        (0x6fff_fffd, 1),
        (14, 36),
        (0, 0),
    ];
    let mut i = 0;
    while i < tags.len() {
        u64_at(&mut page, DYNAMIC + i * 16, tags[i].0);
        u64_at(&mut page, DYNAMIC + i * 16 + 8, tags[i].1);
        i += 1;
    }
    bytes(&mut page, STRINGS, DYNSTR);
    u32_at(&mut page, SYMBOLS + 24, 1);
    page[SYMBOLS + 28] = 0x12; // GLOBAL FUNC
    u16_at(&mut page, SYMBOLS + 30, 1);
    u64_at(&mut page, SYMBOLS + 32, CODE_OFFSET);
    u64_at(&mut page, SYMBOLS + 40, 8);
    // One bucket, the null symbol and one public symbol, no chain collision.
    u32_at(&mut page, HASH, 1);
    u32_at(&mut page, HASH + 4, 2);
    u32_at(&mut page, HASH + 8, 1);
    u16_at(&mut page, VERSYM + 2, 2);
    u16_at(&mut page, VERDEF, 1);
    u16_at(&mut page, VERDEF + 4, 2);
    u16_at(&mut page, VERDEF + 6, 1);
    u32_at(&mut page, VERDEF + 8, elf_hash(b"LINUX_2.6.39"));
    u32_at(&mut page, VERDEF + 12, 20);
    u32_at(&mut page, VERDEF + 20, 23);
    bytes(&mut page, CODE_OFFSET as usize, &TRAMPOLINE_BYTES);
    bytes(&mut page, SHSTR, SHSTRTAB);
    section(&mut page, 1, 1, 1, 6, CODE_OFFSET, 8, 0, 0, 4, 0);
    section(
        &mut page,
        2,
        7,
        3,
        2,
        STRINGS as u64,
        DYNSTR.len() as u64,
        0,
        0,
        1,
        0,
    );
    section(&mut page, 3, 15, 11, 2, SYMBOLS as u64, 48, 2, 1, 8, 24);
    section(&mut page, 4, 23, 5, 2, HASH as u64, 20, 3, 0, 4, 4);
    section(
        &mut page,
        5,
        29,
        0x6fff_ffff,
        2,
        VERSYM as u64,
        4,
        3,
        0,
        2,
        2,
    );
    section(
        &mut page,
        6,
        42,
        0x6fff_fffd,
        2,
        VERDEF as u64,
        28,
        2,
        1,
        4,
        0,
    );
    section(&mut page, 7, 57, 6, 2, DYNAMIC as u64, 160, 2, 0, 8, 16);
    section(
        &mut page,
        8,
        66,
        3,
        0,
        SHSTR as u64,
        SHSTRTAB.len() as u64,
        0,
        0,
        1,
        0,
    );
    page
}

pub const IMAGE: [u8; PAGE_BYTES] = build();

/// Called only after the owner proves the actual leaf is RX, its physical page
/// is owned, and writable aliases have been removed. This checks ELF code bounds
/// and the frozen bytes; it does not replace those mapping/ledger proofs.
pub fn at(base: u64) -> Result<SigreturnVdso, Errno> {
    SigreturnVdso::new(base, PAGE_BYTES as u64, 1 | 4, CODE_OFFSET, &IMAGE)
}
