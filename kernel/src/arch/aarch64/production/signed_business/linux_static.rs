//! A fixed-address, static AArch64 root selected only by the signed Linux pair.
//! The existing table ledger remains the sole owner of mapping and sealing.
use super::{Error, IMAGE_BYTES, PAGE, ROLE_STACK_BYTES};
use cyxia_posix::executable::{self, LinuxElfKind};
use sha2::{Digest, Sha256};

pub(super) const BASE: u64 = executable::IMAGE_BASE;
const _: () = assert!(BASE.is_multiple_of(2 << 20) && PAGE as u64 == executable::PAGE_SIZE);

pub(super) fn fixed(input: &[u8]) -> Result<bool, Error> {
    executable::inspect_linux_elf(input)
        .map(|kind| kind == LinuxElfKind::StaticExec)
        .map_err(|_| Error::Invalid)
}

pub(super) struct Staged {
    pub(super) pc: u64,
    pub(super) sp: u64,
    pub(super) flags: [u32; IMAGE_BYTES / PAGE],
}

pub(super) fn stage(
    input: &[u8],
    digest: [u8; 32],
    image: &mut [u8; IMAGE_BYTES],
    stack: &mut [u8; ROLE_STACK_BYTES],
    stack_top: u64,
) -> Result<Staged, Error> {
    if <[u8; 32]>::from(Sha256::digest(input)) != digest {
        return Err(Error::Denied);
    }
    let plan = executable::parse_linux_static(input).map_err(|_| Error::Invalid)?;
    // A fixed root has no external interpreter, TLS owner or extra page tables.
    // Validate the tighter backing limit before touching either destination.
    if plan.tls().is_some()
        || plan.stack_size_hint > ROLE_STACK_BYTES as u64
        || stack_top < ROLE_STACK_BYTES as u64
        || !stack_top.is_multiple_of(PAGE as u64)
        || plan.loads().any(|load| {
            load.address < BASE
                || load
                    .address
                    .checked_add(load.memory_size)
                    .is_none_or(|end| end > BASE + IMAGE_BYTES as u64)
        })
    {
        return Err(Error::Denied);
    }
    let mut flags = [0; IMAGE_BYTES / PAGE];
    for page in plan.pages() {
        let p = page.permissions;
        if !p.read || (p.write && p.execute) {
            return Err(Error::Denied);
        }
        let index = (page.address - BASE) as usize / PAGE;
        flags[index] = 4 | (u32::from(p.write) << 1) | u32::from(p.execute);
    }
    if let Some(region) = plan.relro {
        // A sub-page RELRO boundary would also freeze unrelated writable bytes.
        let end = (region.address - BASE + region.size) as usize;
        if !region.address.is_multiple_of(PAGE as u64) || !end.is_multiple_of(PAGE) {
            return Err(Error::Denied);
        }
        flags[(region.address - BASE) as usize / PAGE..end / PAGE].fill(4);
    }
    image.fill(0);
    for load in plan.loads() {
        let offset = (load.address - BASE) as usize;
        image[offset..offset + load.data.len()].copy_from_slice(load.data);
    }
    // argc, argv and envp are empty. AT_PHDR names the mapped file headers.
    // End with AT_NULL and one alignment word for the AArch64 entry ABI.
    let words = [
        0,
        0,
        0,
        3,
        plan.phdr_address,
        4,
        56,
        5,
        plan.phnum as u64,
        6,
        PAGE as u64,
        9,
        plan.entry,
        0,
        0,
        0,
    ];
    let bytes = core::mem::size_of_val(&words);
    stack.fill(0);
    for (word, out) in words
        .iter()
        .zip(stack[ROLE_STACK_BYTES - bytes..].chunks_exact_mut(8))
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    Ok(Staged {
        pc: plan.entry,
        sp: stack_top - bytes as u64,
        flags,
    })
}
