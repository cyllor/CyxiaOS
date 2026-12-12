//! CANDIDATE / NOT_RUN — Linux dynamic-entry auxiliary vector, HWCAP policy and
//! minimal real AArch64 vDSO image for the LAC trusted-loading path (LA-T02).
//!
//! Governance: opt-in behind feature `linux-elf`; the default build closure is
//! unchanged. No LA-R/LA-G gate is claimed and no Linux backend is declared
//! running. Pure bounded integer code (EL1 soft-float safe, no NEON, no unsafe,
//! no allocation, no I/O). This module never manufactures feature bits,
//! interpreter bases, entropy or vDSO addresses: every value is supplied by the
//! trusted caller and re-checked here, fail-closed.
//!
//! Loading contract (LAC §7.1/§7.2): the kernel verifies and maps the main ELF
//! plus the approved `PT_INTERP` object and builds the initial stack; the
//! original user-space dynamic linker performs relocations, symbol versioning,
//! TLS and `dlopen`. The vDSO built here is a real, parseable ELF image whose
//! `__kernel_rt_sigreturn` entry carries the frozen arm64 syscall sequence; it
//! is mapped by the caller and only then may `AT_SYSINFO_EHDR` name its base.
//! Time-query vDSO fast paths are intentionally absent: libc keeps its legal
//! syscall fallback. Signal-frame/restorer semantics and any extension of the
//! trampoline belong to the signal lane (L6); this module owns image bytes and
//! auxv wiring only. The embedded `rt_sigreturn` number (139) is payload data
//! of the frozen Linux ABI, not a new kernel syscall registration.

use crate::executable::{
    DynamicImage, Error, InitialStack, PAGE_SIZE, Region, StackConfig, plans_disjoint,
    region_disjoint_from_plan,
};

/// Auxiliary-vector tags used by this candidate (Linux UAPI values).
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;
pub const AT_SYSINFO_EHDR: u64 = 33;

/// Frozen HWCAP admission mask for the reference AArch64 slice: the base
/// integer/FP/SIMD/crypto feature bits (FP..SHA512, bits 0..=21). SVE/SME/MTE/
/// PAC/BTI and every HWCAP2 feature are NOT claimable here. A caller may only
/// pass a subset, and admission (L2) must bind each claimed bit to real
/// save/restore and security evidence before production; the candidate default
/// is 0 (no feature claimed). Unknown bits fail closed — unimplemented CPU or
/// kernel features must never be advertised through auxv.
pub const HWCAP_ADMITTED: u64 = (1 << 22) - 1;

/// Reject any HWCAP bit outside the frozen admission mask.
pub fn validate_hwcap(hwcap: u64) -> Result<(), Error> {
    if hwcap & !HWCAP_ADMITTED != 0 {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Trusted-caller inputs for the dynamic auxiliary vector. `interp_bias` must
/// be the exact page-aligned base used to validate/map the approved interpreter
/// (it becomes AT_BASE). `sysinfo_ehdr` is 0 when no vDSO is mapped (the tag is
/// then omitted, never faked) or the page-aligned base of the actually mapped,
/// validated vDSO image. `platform` is the truthful AT_PLATFORM string.
#[derive(Clone, Copy, Debug)]
pub struct DynamicAuxv<'a> {
    pub interp_bias: u64,
    pub hwcap: u64,
    pub clktck: u64,
    pub sysinfo_ehdr: u64,
    pub platform: Option<&'a [u8]>,
}

/// Build the dynamic-entry argc/argv/envp/auxv stack. AT_PHDR/AT_PHNUM/AT_ENTRY
/// are bound to the validated main plan (a forged `config` disagreeing with the
/// plan fails closed), AT_BASE to the interpreter bias, and AT_SYSINFO_EHDR only
/// to a page-aligned region disjoint from both objects and the stack itself.
/// Layout, 16-byte SP alignment, array termination and failure atomicity are
/// shared with the static builder in `executable`.
#[allow(clippy::too_many_arguments)] // Explicit plan-bound dynamic stack interface.
pub fn build_dynamic_stack<P: Copy + Into<Region>>(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
    abi: crate::ImageAbi,
    profile: P,
    main: &impl DynamicImage<Profile = P>,
    interp: &impl DynamicImage<Profile = P>,
    dynamic: &DynamicAuxv<'_>,
) -> Result<InitialStack, Error> {
    if abi != main.abi()
        || abi != interp.abi()
        || profile.into() != main.profile().into()
        || config.phdr != main.phdr_address()
        || config.phnum != main.phnum()
        || config.entry != main.entry()
    {
        return Err(Error::Stack);
    }
    if dynamic.interp_bias == 0
        || dynamic.interp_bias != interp.load_bias()
        || !dynamic.interp_bias.is_multiple_of(PAGE_SIZE)
        || interp
            .load_regions()
            .any(|load| load.address < dynamic.interp_bias)
    {
        return Err(Error::Alignment);
    }
    let stack_region = Region {
        address: base,
        size: stack.len() as u64,
    };
    if !plans_disjoint(main, interp)
        || !region_disjoint_from_plan(stack_region, main)
        || !region_disjoint_from_plan(stack_region, interp)
    {
        return Err(Error::Overlap);
    }
    validate_hwcap(dynamic.hwcap)?;
    if dynamic.clktck == 0 || dynamic.clktck > 1000 {
        return Err(Error::Stack);
    }
    if dynamic.sysinfo_ehdr != 0 {
        if dynamic.sysinfo_ehdr < PAGE_SIZE
            || !dynamic.sysinfo_ehdr.is_multiple_of(PAGE_SIZE)
            || dynamic.sysinfo_ehdr.checked_add(VDSO_SIZE as u64).is_none()
        {
            return Err(Error::Alignment);
        }
        let vdso = Region {
            address: dynamic.sysinfo_ehdr,
            size: VDSO_SIZE as u64,
        };
        if !region_disjoint_from_plan(vdso, main) || !region_disjoint_from_plan(vdso, interp) {
            return Err(Error::Overlap);
        }
        let stack_page_start = base & !(PAGE_SIZE - 1);
        let stack_page_end = base
            .checked_add(stack.len() as u64)
            .and_then(|end| end.checked_add(PAGE_SIZE - 1))
            .ok_or(Error::Stack)?
            & !(PAGE_SIZE - 1);
        if dynamic.sysinfo_ehdr < stack_page_end
            && stack_page_start < dynamic.sysinfo_ehdr + VDSO_SIZE as u64
        {
            return Err(Error::Overlap);
        }
    }
    let mut extra = [
        (AT_BASE, dynamic.interp_bias),
        (AT_FLAGS, 0),
        (AT_HWCAP, dynamic.hwcap),
        (AT_CLKTCK, dynamic.clktck),
        (AT_NULL, 0),
    ];
    let extra_len = if dynamic.sysinfo_ehdr != 0 {
        extra[4] = (AT_SYSINFO_EHDR, dynamic.sysinfo_ehdr);
        5
    } else {
        4
    };
    crate::executable::build_stack_with_auxv(
        stack,
        base,
        argv,
        envp,
        config,
        execfn,
        abi,
        profile,
        &extra[..extra_len],
        dynamic.platform,
    )
}

/// One-page minimal real AArch64 vDSO image, linked at 0 like the upstream
/// kernel vDSO: the caller maps it at a page-aligned base and glibc adds that
/// base through the vdso link_map. Contains a single RX PT_LOAD covering the
/// whole page, PT_DYNAMIC (DT_HASH/STRTAB/SYMTAB/STRSZ/SYMENT/SONAME), a real
/// symbol table exporting `__kernel_rt_sigreturn`, and PT_GNU_STACK (NX).
pub const VDSO_SIZE: usize = 4096;
/// Offset of `__kernel_rt_sigreturn` inside the image; the runtime trampoline
/// address is `mapped_base + VDSO_SIGRETURN_OFFSET`.
pub const VDSO_SIGRETURN_OFFSET: u64 = 0x230;

const DYNSTR_AT: u64 = 0x100;
const SHSTRTAB_AT: u64 = 0x130;
const HASH_AT: u64 = 0x160;
const DYNAMIC_AT: u64 = 0x180;
const DYNSYM_AT: u64 = 0x1f0;
const SHDR_AT: u64 = 0x240;
const DYNSTR: &[u8] = b"\0__kernel_rt_sigreturn\0linux-vdso.so.1\0";
const SHSTRTAB: &[u8] = b"\0.dynsym\0.dynstr\0.hash\0.dynamic\0.text\0.shstrtab\0";
/// arm64 `__kernel_rt_sigreturn`: `mov x8, #__NR_rt_sigreturn (139); svc #0`.
const SIGRETURN_CODE: [u8; 8] = [0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

/// Validated vDSO image metadata returned to the mapping caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VdsoImage {
    pub size: usize,
    pub sigreturn_offset: u64,
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// Write the minimal real vDSO into the caller's buffer (at least one page).
/// All validation happens before any write; on error the buffer is untouched.
/// The bytes are a genuine ELF64 little-endian AArch64 ET_DYN object accepted
/// by `executable::parse_interpreter` at the caller's mapping base — never a
/// placeholder or fake address.
pub fn write_vdso(buf: &mut [u8]) -> Result<VdsoImage, Error> {
    if buf.len() < VDSO_SIZE {
        return Err(Error::Bounds);
    }
    let image = &mut buf[..VDSO_SIZE];
    image.fill(0);
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(image, 16, 3); // ET_DYN
    put16(image, 18, 183); // EM_AARCH64
    put32(image, 20, 1);
    put64(image, 24, VDSO_SIGRETURN_OFFSET);
    put64(image, 32, 64);
    put64(image, 40, SHDR_AT);
    put16(image, 52, 64);
    put16(image, 54, 56);
    put16(image, 56, 3);
    put16(image, 58, 64);
    put16(image, 60, 7);
    put16(image, 62, 6);
    // PT_LOAD: the whole page, R+X, file-backed.
    let load = 64;
    put32(image, load, 1);
    put32(image, load + 4, 5);
    put64(image, load + 8, 0);
    put64(image, load + 16, 0);
    put64(image, load + 32, VDSO_SIZE as u64);
    put64(image, load + 40, VDSO_SIZE as u64);
    put64(image, load + 48, PAGE_SIZE);
    // PT_DYNAMIC: readable, inside the LOAD.
    let dyn_ph = 64 + 56;
    put32(image, dyn_ph, 2);
    put32(image, dyn_ph + 4, 4);
    put64(image, dyn_ph + 8, DYNAMIC_AT);
    put64(image, dyn_ph + 16, DYNAMIC_AT);
    put64(image, dyn_ph + 32, 7 * 16);
    put64(image, dyn_ph + 40, 7 * 16);
    put64(image, dyn_ph + 48, 8);
    // PT_GNU_STACK: NX stack, no load.
    let stack_ph = 64 + 2 * 56;
    put32(image, stack_ph, 0x6474_e551);
    put32(image, stack_ph + 4, 6);
    put64(image, stack_ph + 48, 16);
    image[DYNSTR_AT as usize..DYNSTR_AT as usize + DYNSTR.len()].copy_from_slice(DYNSTR);
    image[SHSTRTAB_AT as usize..SHSTRTAB_AT as usize + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);
    // SysV hash: one bucket, two chains; symbol 1 hashes into bucket 0.
    let hash = HASH_AT as usize;
    put32(image, hash, 1);
    put32(image, hash + 4, 2);
    put32(image, hash + 8, 1);
    put32(image, hash + 12, 0);
    put32(image, hash + 16, 0);
    // .dynamic with link-time (base-relative) pointers, as upstream builds it.
    let dynamic = DYNAMIC_AT as usize;
    for (i, (tag, value)) in [
        (4u64, HASH_AT),           // DT_HASH
        (5, DYNSTR_AT),            // DT_STRTAB
        (6, DYNSYM_AT),            // DT_SYMTAB
        (10, DYNSTR.len() as u64), // DT_STRSZ
        (11, 24),                  // DT_SYMENT
        (14, 23),                  // DT_SONAME -> "linux-vdso.so.1"
        (0, 0),                    // DT_NULL
    ]
    .into_iter()
    .enumerate()
    {
        put64(image, dynamic + i * 16, tag);
        put64(image, dynamic + i * 16 + 8, value);
    }
    // .dynsym: null symbol plus __kernel_rt_sigreturn (GLOBAL FUNC, .text).
    let sym = DYNSYM_AT as usize + 24;
    put32(image, sym, 1);
    image[sym + 4] = 0x12;
    put16(image, sym + 6, 5);
    put64(image, sym + 8, VDSO_SIGRETURN_OFFSET);
    put64(image, sym + 16, SIGRETURN_CODE.len() as u64);
    image[VDSO_SIGRETURN_OFFSET as usize..VDSO_SIGRETURN_OFFSET as usize + SIGRETURN_CODE.len()]
        .copy_from_slice(&SIGRETURN_CODE);
    // Section headers so the image is also truthful to readelf-style tooling.
    let sh = SHDR_AT as usize;
    let sections: [(u32, u32, u64, u64, u64, u64, u32, u32, u64, u64); 6] = [
        // name, type, flags, addr, offset, size, link, info, align, entsize
        (1, 11, 2, DYNSYM_AT, DYNSYM_AT, 48, 2, 1, 8, 24),
        (
            9,
            3,
            2,
            DYNSTR_AT,
            DYNSTR_AT,
            DYNSTR.len() as u64,
            0,
            0,
            1,
            0,
        ),
        (17, 5, 2, HASH_AT, HASH_AT, 20, 1, 0, 4, 4),
        (23, 6, 2, DYNAMIC_AT, DYNAMIC_AT, 7 * 16, 2, 0, 8, 16),
        (
            32,
            1,
            6,
            VDSO_SIGRETURN_OFFSET,
            VDSO_SIGRETURN_OFFSET,
            8,
            0,
            0,
            4,
            0,
        ),
        (38, 3, 0, 0, SHSTRTAB_AT, SHSTRTAB.len() as u64, 0, 0, 1, 0),
    ];
    for (i, (name, kind, flags, addr, off, size, link, info, align, entsize)) in
        sections.into_iter().enumerate()
    {
        let at = sh + (i + 1) * 64;
        put32(image, at, name);
        put32(image, at + 4, kind);
        put64(image, at + 8, flags);
        put64(image, at + 16, addr);
        put64(image, at + 24, off);
        put64(image, at + 32, size);
        put32(image, at + 40, link);
        put32(image, at + 44, info);
        put64(image, at + 48, align);
        put64(image, at + 56, entsize);
    }
    Ok(VdsoImage {
        size: VDSO_SIZE,
        sigreturn_offset: VDSO_SIGRETURN_OFFSET,
    })
}

#[cfg(test)]
mod tests {
    use cyxia_contracts::user_layout::ImageProfile;
    extern crate std;
    use super::*;
    use crate::executable::{Plan, parse_dynamic_executable, parse_interpreter};
    use std::vec;
    use std::vec::Vec;

    const VDSO_BASE: u64 = 0x0180_0000;

    fn vdso_bytes() -> Vec<u8> {
        let mut buf = vec![0u8; VDSO_SIZE];
        write_vdso(&mut buf).unwrap();
        buf
    }

    #[test]
    fn vdso_is_a_real_parseable_arm64_image_with_sigreturn_code() {
        let bytes = vdso_bytes();
        let plan = parse_interpreter(
            &bytes,
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            VDSO_BASE,
        )
        .unwrap();
        assert_eq!(plan.entry, VDSO_BASE + VDSO_SIGRETURN_OFFSET);
        assert_eq!(plan.phdr_address, VDSO_BASE + 64);
        assert_eq!(plan.phnum, 3);
        let loads = plan.loads().collect::<Vec<_>>();
        assert_eq!(loads.len(), 1);
        assert!(loads[0].permissions.read && loads[0].permissions.execute);
        assert!(!loads[0].permissions.write);
        let code = VDSO_SIGRETURN_OFFSET as usize;
        assert_eq!(
            u32::from_le_bytes(bytes[code..code + 4].try_into().unwrap()),
            0xd280_1168 // mov x8, #139
        );
        assert_eq!(
            u32::from_le_bytes(bytes[code + 4..code + 8].try_into().unwrap()),
            0xd400_0001 // svc #0
        );
        // Resolve __kernel_rt_sigreturn through the real dynamic tables.
        let read = |at: u64| -> u64 {
            u64::from_le_bytes(bytes[at as usize..at as usize + 8].try_into().unwrap())
        };
        let mut dynamic = DYNAMIC_AT;
        let (mut symtab, mut strtab, mut strsz) = (0u64, 0u64, 0u64);
        loop {
            let tag = read(dynamic);
            let value = read(dynamic + 8);
            match tag {
                0 => break,
                6 => symtab = value,
                5 => strtab = value,
                10 => strsz = value,
                _ => {}
            }
            dynamic += 16;
        }
        assert_eq!(strsz, DYNSTR.len() as u64);
        let name_at = strtab + 1;
        assert_eq!(
            &bytes[name_at as usize..name_at as usize + 21],
            b"__kernel_rt_sigreturn"
        );
        let sym = symtab + 24;
        assert_eq!(read(sym + 8), VDSO_SIGRETURN_OFFSET);
        assert_eq!(read(sym + 16), 8);
        assert_eq!(bytes[sym as usize + 4], 0x12);
    }

    #[test]
    fn vdso_write_is_failure_atomic_and_tampering_fails_closed() {
        let mut short = [0x5au8; 64];
        assert!(matches!(write_vdso(&mut short), Err(Error::Bounds)));
        assert_eq!(short, [0x5a; 64]);
        let mut bytes = vdso_bytes();
        // W+X load flags must be rejected by the shared dynamic validator.
        bytes[64 + 4] = 7;
        assert!(matches!(
            parse_interpreter(
                &bytes,
                crate::ImageAbi::Aarch64,
                ImageProfile::Legacy,
                VDSO_BASE
            ),
            Err(Error::Permissions)
        ));
        let mut bytes = vdso_bytes();
        // A vDSO claiming its own interpreter is not a vDSO.
        bytes[64] = 3;
        assert!(
            parse_interpreter(
                &bytes,
                crate::ImageAbi::Aarch64,
                ImageProfile::Legacy,
                VDSO_BASE
            )
            .is_err()
        );
    }

    #[test]
    fn hwcap_policy_rejects_unimplemented_features() {
        assert_eq!(validate_hwcap(0), Ok(()));
        assert_eq!(validate_hwcap(HWCAP_ADMITTED), Ok(()));
        for bit in [22u64, 23, 30, 31, 40, 63] {
            assert!(matches!(validate_hwcap(1 << bit), Err(Error::Invalid)));
        }
    }

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn ph(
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

    // Minimal ET_DYN main executable (relative vaddrs) with INTERP + DYNAMIC.
    fn main_elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 8192];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut bytes, 16, 3);
        put16(&mut bytes, 18, 183);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 24, 1024);
        put64(&mut bytes, 32, 64);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 4);
        ph(&mut bytes, 0, 1, 5, 0, 0, 2048, 2048);
        ph(&mut bytes, 1, 1, 6, 4096, 4096, 64, 4096);
        ph(&mut bytes, 2, 3, 0, 2048, 0, 27, 27);
        put64(&mut bytes, 64 + 2 * 56 + 48, 1);
        bytes[2048..2075].copy_from_slice(b"/lib/ld-linux-aarch64.so.1\0");
        ph(&mut bytes, 3, 2, 6, 4128, 4128, 32, 32);
        bytes
    }

    fn interp_elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 8192];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut bytes, 16, 3);
        put16(&mut bytes, 18, 183);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 24, 1024);
        put64(&mut bytes, 32, 64);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 3);
        ph(&mut bytes, 0, 1, 5, 0, 0, 2048, 2048);
        ph(&mut bytes, 1, 1, 6, 4096, 4096, 64, 4096);
        ph(&mut bytes, 2, 2, 6, 4128, 4128, 32, 32);
        bytes
    }

    const MAIN_BIAS: u64 = 0x0100_0000;
    const INTERP_BIAS: u64 = 0x0110_0000;

    fn plans() -> (Vec<u8>, Vec<u8>) {
        (main_elf(), interp_elf())
    }

    fn stack_config<P>(main: &Plan<'_, P>) -> StackConfig {
        StackConfig {
            phdr: main.phdr_address,
            phnum: main.phnum,
            entry: main.entry,
            uid: 12,
            euid: 13,
            gid: 14,
            egid: 15,
            secure: true,
            random: [0xa5; 16],
        }
    }

    fn auxv() -> DynamicAuxv<'static> {
        DynamicAuxv {
            interp_bias: INTERP_BIAS,
            hwcap: 0,
            clktck: 100,
            sysinfo_ehdr: VDSO_BASE,
            platform: Some(b"aarch64"),
        }
    }

    #[test]
    fn dynamic_stack_binds_plans_and_carries_real_vdso_pointer() {
        let (main_bytes, interp_bytes) = plans();
        let main = parse_dynamic_executable(
            &main_bytes,
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            MAIN_BIAS,
        )
        .unwrap();
        let interp = parse_interpreter(
            &interp_bytes,
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            INTERP_BIAS,
        )
        .unwrap();
        let mut memory = [0x55u8; 32768];
        let base = 0x0300_0000;
        let config = stack_config(&main.image);
        let result = build_dynamic_stack(
            &mut memory,
            base,
            &[b"/bin/app", b"arg"],
            &[b"A=B"],
            &config,
            b"/bin/app",
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            &main.image,
            &interp,
            &auxv(),
        )
        .unwrap();
        assert_eq!(result.sp % 16, 0);
        {
            let read = |address: u64| -> u64 {
                let i = (address - base) as usize;
                u64::from_le_bytes(memory[i..i + 8].try_into().unwrap())
            };
            assert_eq!(read(result.sp), 2);
            assert_eq!(read(result.argv + 16), 0);
            assert_eq!(read(result.envp + 8), 0);
            let mut pairs = Vec::new();
            let mut at = result.auxiliary;
            loop {
                let tag = read(at);
                let value = read(at + 8);
                pairs.push((tag, value));
                at += 16;
                if tag == AT_NULL {
                    break;
                }
            }
            assert_eq!(pairs.last(), Some(&(AT_NULL, 0)));
            for expected in [
                (AT_PHDR, MAIN_BIAS + 64),
                (AT_PHENT, 56),
                (AT_PHNUM, 4),
                (AT_PAGESZ, PAGE_SIZE),
                (AT_BASE, INTERP_BIAS),
                (AT_FLAGS, 0),
                (AT_ENTRY, MAIN_BIAS + 1024),
                (AT_UID, 12),
                (AT_EUID, 13),
                (AT_GID, 14),
                (AT_EGID, 15),
                (AT_HWCAP, 0),
                (AT_CLKTCK, 100),
                (AT_SECURE, 1),
                (AT_RANDOM, result.random),
                (AT_EXECFN, result.execfn),
                (AT_SYSINFO_EHDR, VDSO_BASE),
            ] {
                assert!(pairs.contains(&expected), "missing {expected:?}");
            }
            let platform = pairs
                .iter()
                .find(|&&(tag, _)| tag == AT_PLATFORM)
                .unwrap()
                .1;
            let at = (platform - base) as usize;
            assert_eq!(&memory[at..at + 8], b"aarch64\0");
            assert!(
                memory[..(result.sp - base) as usize]
                    .iter()
                    .all(|byte| *byte == 0x55)
            );
        }
        // Without a mapped vDSO the tag is omitted, never faked.
        let mut no_vdso = auxv();
        no_vdso.sysinfo_ehdr = 0;
        let result = build_dynamic_stack(
            &mut memory,
            base,
            &[b"/bin/app"],
            &[],
            &config,
            b"/bin/app",
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            &main.image,
            &interp,
            &no_vdso,
        )
        .unwrap();
        let read = |address: u64| -> u64 {
            let i = (address - base) as usize;
            u64::from_le_bytes(memory[i..i + 8].try_into().unwrap())
        };
        let mut at = result.auxiliary;
        loop {
            let tag = read(at);
            assert_ne!(tag, AT_SYSINFO_EHDR);
            if tag == AT_NULL {
                break;
            }
            at += 16;
        }
    }

    #[test]
    fn browser_pair_uses_exact_interpreter_base_and_disjoint_stack() {
        let (main, interp) = plans();
        let window = Region {
            address: 4 << 30,
            size: 12 << 30,
        };
        let pair = crate::executable::parse_dynamic_pair_at(
            &main,
            &interp,
            crate::ImageAbi::Aarch64,
            (window, 4 << 30),
            (window, 8 << 30),
        )
        .unwrap();
        let config = stack_config(&pair.main.image);
        let dynamic = DynamicAuxv {
            interp_bias: pair.interp_bias,
            sysinfo_ehdr: 0,
            ..auxv()
        };
        let mut memory = [0x5a; PAGE_SIZE as usize];
        let top = 448 << 30;
        let base = top - PAGE_SIZE;
        let build = |memory: &mut [u8], stack_base, abi| {
            build_dynamic_stack(
                memory,
                stack_base,
                &[b"/app/content_shell"],
                &[],
                &config,
                b"/app/content_shell",
                abi,
                window,
                &pair.main.image,
                &pair.interp,
                &dynamic,
            )
        };
        let original = memory;
        assert!(matches!(
            build(&mut memory, 4 << 30, crate::ImageAbi::Aarch64),
            Err(Error::Overlap)
        ));
        assert!(matches!(
            build(&mut memory, 8 << 30, crate::ImageAbi::Aarch64),
            Err(Error::Overlap)
        ));
        assert!(matches!(
            build(&mut memory, base, crate::ImageAbi::X86_64),
            Err(Error::Stack)
        ));
        assert_eq!(memory, original);
        let stack = build(&mut memory, base, crate::ImageAbi::Aarch64).unwrap();
        assert!(stack.sp >= base && stack.sp < top && stack.sp.is_multiple_of(16));
        let pairs: Vec<_> = memory[(stack.auxiliary - base) as usize..]
            .chunks_exact(16)
            .map(|p| {
                (
                    u64::from_le_bytes(p[..8].try_into().unwrap()),
                    u64::from_le_bytes(p[8..].try_into().unwrap()),
                )
            })
            .take_while(|p| p.0 != AT_NULL)
            .collect();
        assert!(pairs.contains(&(AT_BASE, 8 << 30)));
        assert!(pairs.contains(&(AT_ENTRY, (4 << 30) + 1024)));
        assert!(pairs.contains(&(AT_PHDR, (4 << 30) + 64)));
    }

    #[test]
    fn dynamic_stack_failures_are_atomic_and_fail_closed() {
        let (main_bytes, interp_bytes) = plans();
        let main = parse_dynamic_executable(
            &main_bytes,
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            MAIN_BIAS,
        )
        .unwrap();
        let interp = parse_interpreter(
            &interp_bytes,
            crate::ImageAbi::Aarch64,
            ImageProfile::Legacy,
            INTERP_BIAS,
        )
        .unwrap();
        let base = 0x0300_0000;
        let mut memory = [0x5au8; 8192];
        let before = memory;
        let mut forged = stack_config(&main.image);
        forged.phdr += 8;
        let mut bad = auxv();
        bad.hwcap = 1 << 22; // SVE is not claimable in this slice.
        let mut cases: Vec<(StackConfig, DynamicAuxv<'static>)> =
            vec![(forged, auxv()), (stack_config(&main.image), bad)];
        for bias in [0u64, INTERP_BIAS + 1, INTERP_BIAS - PAGE_SIZE] {
            let mut d = auxv();
            d.interp_bias = bias;
            cases.push((stack_config(&main.image), d));
        }
        for clktck in [0u64, 1001] {
            let mut d = auxv();
            d.clktck = clktck;
            cases.push((stack_config(&main.image), d));
        }
        for sysinfo in [VDSO_BASE + 1, MAIN_BIAS, INTERP_BIAS, base, u64::MAX - 4095] {
            let mut d = auxv();
            d.sysinfo_ehdr = sysinfo;
            cases.push((stack_config(&main.image), d));
        }
        for (cfg, d) in cases {
            assert!(
                build_dynamic_stack(
                    &mut memory,
                    base,
                    &[b"/bin/app"],
                    &[],
                    &cfg,
                    b"/bin/app",
                    crate::ImageAbi::Aarch64,
                    ImageProfile::Legacy,
                    &main.image,
                    &interp,
                    &d,
                )
                .is_err()
            );
            assert_eq!(memory, before);
        }
    }
}
