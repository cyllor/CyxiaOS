//! Static ELF plans, bounded process stacks and separate dynamic ELF preflight.
//! No memory is published here. The caller owns AI admission, physical allocation,
//! zeroing, privileged copies, final PTE permissions, TLS setup and entropy.
//! This format does not select a syscall personality or imply Linux compatibility.
//! Format references: <https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst>
//! and <https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.pheader.html>.

use cyxia_contracts::user_layout::ImageProfile;

#[cfg(feature = "linux-elf")]
pub mod paged;

/// Compatibility constants for the legacy 16-MiB image window.
pub const IMAGE_BASE: u64 = ImageProfile::Legacy.layout().image_base;
pub const IMAGE_END: u64 = ImageProfile::Legacy.layout().image_end;
pub const PAGE_SIZE: u64 = 4096;
pub const MAX_LOADS: usize = 16;
pub const MAX_HEADERS: usize = 64;
pub const MAX_ARGUMENTS: usize = 32;
pub const MAX_ENVIRONMENT: usize = 32;
pub const MAX_STRING_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
    Bounds,
    Alignment,
    Permissions,
    Overlap,
    Entry,
    Headers,
    Tls,
    Limit,
    Stack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct LoadSegment<'a> {
    pub address: u64,
    pub file_offset: u64,
    pub data: &'a [u8],
    pub memory_size: u64,
    pub permissions: Permissions,
}

#[derive(Clone, Copy, Debug)]
pub struct TlsTemplate<'a> {
    pub address: u64,
    pub data: &'a [u8],
    pub memory_size: u64,
    pub alignment: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub address: u64,
    pub size: u64,
}

impl From<ImageProfile> for Region {
    fn from(profile: ImageProfile) -> Self {
        let layout = profile.layout();
        Self {
            address: layout.image_base,
            size: layout.image_end - layout.image_base,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub address: u64,
    pub permissions: Permissions,
}

#[derive(Debug)]
pub struct Plan<'a, P = ImageProfile> {
    pub abi: crate::ImageAbi,
    pub profile: P,
    pub entry: u64,
    pub phdr_address: u64,
    pub phnum: u16,
    pub relro: Option<Region>,
    pub stack_size_hint: u64,
    /// Compatibility bits declared by an AArch64 dynamic object. Hardware
    /// capabilities and enabling guarded mappings remain the loader's decision.
    #[cfg(feature = "linux-elf")]
    pub aarch64_feature_1_and: Option<u32>,
    #[cfg(feature = "linux-elf")]
    pub(crate) load_bias: u64,
    segments: [Option<LoadSegment<'a>>; MAX_LOADS],
    tls: Option<TlsTemplate<'a>>,
    headers: &'a [u8],
}

impl<'a, P> Plan<'a, P> {
    pub fn loads(&self) -> impl Iterator<Item = &LoadSegment<'a>> {
        self.segments.iter().flatten()
    }

    pub fn tls(&self) -> Option<TlsTemplate<'a>> {
        self.tls
    }

    pub fn program_headers(&self) -> &'a [u8] {
        self.headers
    }

    pub fn pages(&self) -> impl Iterator<Item = Page> + '_ {
        // LOADs have disjoint pages. Visit them in VA order without scanning
        // the holes or changing the program-header order returned by loads().
        let mut ordered = self.segments.each_ref().map(Option::as_ref);
        ordered.sort_unstable_by_key(|load| load.map_or(u64::MAX, |load| load.address));
        ordered.into_iter().flatten().flat_map(|load| {
            let first = load.address & !(PAGE_SIZE - 1);
            (first..load.address + load.memory_size)
                .step_by(PAGE_SIZE as usize)
                .map(move |address| Page {
                    address,
                    permissions: load.permissions,
                })
        })
    }
}

fn number<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Error> {
    bytes
        .get(at..at.checked_add(N).ok_or(Error::Bounds)?)
        .ok_or(Error::Bounds)?
        .try_into()
        .map_err(|_| Error::Bounds)
}
fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(number(bytes, at)?))
}
fn wide(bytes: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(number(bytes, at)?))
}
fn file_range(bytes: &[u8], offset: u64, size: u64) -> Result<&[u8], Error> {
    let end = offset.checked_add(size).ok_or(Error::Bounds)?;
    let start = usize::try_from(offset).map_err(|_| Error::Bounds)?;
    let end = usize::try_from(end).map_err(|_| Error::Bounds)?;
    bytes.get(start..end).ok_or(Error::Bounds)
}
#[derive(Clone, Copy)]
struct Header {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    files: u64,
    memory: u64,
    alignment: u64,
}
impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            kind: word(bytes, 0)?,
            flags: word(bytes, 4)?,
            offset: wide(bytes, 8)?,
            address: wide(bytes, 16)?,
            files: wide(bytes, 32)?,
            memory: wide(bytes, 40)?,
            alignment: wide(bytes, 48)?,
        })
    }
    fn checked_load_end(self) -> Result<u64, Error> {
        if !matches!(self.flags, 4..=6) {
            return Err(Error::Permissions);
        }
        if !self.aligned() || self.address % PAGE_SIZE != self.offset % PAGE_SIZE {
            return Err(Error::Alignment);
        }
        if self.memory == 0 || self.files > self.memory {
            return Err(Error::Bounds);
        }
        self.address.checked_add(self.memory).ok_or(Error::Bounds)
    }

    fn aligned(self) -> bool {
        self.alignment <= 1
            || (self.alignment.is_power_of_two()
                && self.address % self.alignment == self.offset % self.alignment)
    }
}

fn covered(load: &LoadSegment<'_>, address: u64, size: u64) -> bool {
    address >= load.address
        && address
            .checked_add(size)
            .is_some_and(|end| end <= load.address + load.memory_size)
}

fn file_matches(load: &LoadSegment<'_>, header: Header) -> bool {
    covered(load, header.address, header.memory)
        && header.address - load.address <= load.data.len() as u64
        && header.files <= load.data.len() as u64 - (header.address - load.address)
        && load.file_offset + (header.address - load.address) == header.offset
}

fn validate_notes(
    bytes: &[u8],
    file_offset: u64,
    property_offset: Option<u64>,
) -> Result<(), Error> {
    let mut at = 0usize;
    while at < bytes.len() {
        let names = word(bytes, at)? as usize;
        let descriptions = word(bytes, at + 4)? as usize;
        let kind = word(bytes, at + 8)?;
        let name_at = at.checked_add(12).ok_or(Error::Bounds)?;
        let name_end = name_at.checked_add(names).ok_or(Error::Bounds)?;
        let name = bytes.get(name_at..name_end).ok_or(Error::Bounds)?;
        // A property inside a NOTE must reference the exact record already
        // validated through PT_GNU_PROPERTY. Static images have no such record.
        if kind == 5
            && name == b"GNU\0"
            && Some(file_offset.checked_add(at as u64).ok_or(Error::Bounds)?) != property_offset
        {
            return Err(Error::Unsupported);
        }
        let padded_name = name_end.checked_add(3).ok_or(Error::Bounds)? & !3;
        at = padded_name
            .checked_add(descriptions)
            .and_then(|end| end.checked_add(3))
            .ok_or(Error::Bounds)?
            & !3;
        if at > bytes.len() {
            return Err(Error::Bounds);
        }
    }
    Ok(())
}

struct StaticHeaders<'a> {
    entry: u64,
    offset: u64,
    phnum: u16,
    headers: &'a [u8],
}

fn static_headers(
    elf: &[u8],
    abi: crate::ImageAbi,
    elf_type: u16,
) -> Result<StaticHeaders<'_>, Error> {
    if elf.get(..7) != Some(b"\x7fELF\x02\x01\x01")
        || !matches!(elf.get(7), Some(0 | 3))
        || elf.get(8) != Some(&0)
        || elf
            .get(9..16)
            .is_none_or(|padding| padding.iter().any(|&b| b != 0))
        || u16::from_le_bytes(number(elf, 16)?) != elf_type
        || u16::from_le_bytes(number(elf, 18)?) != abi.machine()
        || word(elf, 20)? != 1
        || word(elf, 48)? != 0
        || u16::from_le_bytes(number(elf, 52)?) != 64
        || u16::from_le_bytes(number(elf, 54)?) != 56
    {
        return Err(Error::Invalid);
    }
    let entry = wide(elf, 24)?;
    let offset = wide(elf, 32)?;
    let phnum = u16::from_le_bytes(number(elf, 56)?);
    if phnum == 0 || usize::from(phnum) > MAX_HEADERS || offset < 64 || offset % 8 != 0 {
        return Err(Error::Headers);
    }
    let headers = file_range(elf, offset, u64::from(phnum) * 56)?;
    Ok(StaticHeaders {
        entry,
        offset,
        phnum,
        headers,
    })
}

/// Select a static Linux loader. This classification grants no mapping or launch rights.
#[cfg(feature = "linux-static")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxElfKind {
    StaticExec,
    StaticPie,
}

/// Classify an AArch64 static candidate before choosing its complete verifier.
/// Both routes reject PT_INTERP and PT_DYNAMIC even with dynamic planning enabled.
/// Signed PIE images may omit a mapped PHDR. Their separate verifier still owns
/// digest validation, load layout, relocation policy and address randomization.
#[cfg(feature = "linux-static")]
pub fn inspect_linux_elf(elf: &[u8]) -> Result<LinuxElfKind, Error> {
    let ty = u16::from_le_bytes(number(elf, 16)?);
    let kind = match ty {
        2 => LinuxElfKind::StaticExec,
        3 => LinuxElfKind::StaticPie,
        _ => return Err(Error::Unsupported),
    };
    let abi = crate::ImageAbi::Aarch64;
    let StaticHeaders { entry, headers, .. } = static_headers(elf, abi, ty)?;
    let mut executable_entry = false;
    for raw in headers.chunks_exact(56) {
        let h = Header::parse(raw)?;
        match h.kind {
            0 | 4 | 6 | 0x6474_e552 => {}
            1 => {
                h.checked_load_end()?;
                file_range(elf, h.offset, h.files)?;
                executable_entry |= h.flags & 1 != 0
                    && entry >= h.address
                    && entry
                        .checked_add(abi.entry_alignment())
                        .is_some_and(|end| end <= h.address + h.files);
            }
            7 | 0x6474_e550 if kind == LinuxElfKind::StaticExec => {}
            0x6474_e551 if h.flags & 1 == 0 => {}
            _ => return Err(Error::Unsupported),
        }
    }
    if entry == 0 || !entry.is_multiple_of(abi.entry_alignment()) || !executable_entry {
        return Err(Error::Entry);
    }
    Ok(kind)
}

/// Validate a fixed-address Linux ET_EXEC against the original 16 MiB window.
/// The generic static validator requires a file-backed PHDR for AT_PHDR and
/// rejects dynamic tags, interpreters and ET_DYN independently of classification.
#[cfg(feature = "linux-static")]
pub fn parse_linux_static(elf: &[u8]) -> Result<Plan<'_>, Error> {
    parse_for_profile(elf, crate::ImageAbi::Aarch64, ImageProfile::Legacy)
}

/// Preflight the complete executable without touching caller-owned memory.
///
/// ELF headers must be file-backed by a readable LOAD for truthful AT_PHDR.
/// Different LOADs may not share a page, even with identical flags: this keeps
/// BSS zeroing and final permissions unambiguous. The caller must start each page
/// zeroed, copy `data`, then publish `pages()` permissions. RELRO is returned as
/// metadata for the caller's post-relocation protection step; parsing does not
/// claim it has already been enforced.
pub fn parse(elf: &[u8]) -> Result<Plan<'_>, Error> {
    parse_for(elf, crate::ImageAbi::Aarch64)
}

pub fn parse_for(elf: &[u8], abi: crate::ImageAbi) -> Result<Plan<'_>, Error> {
    parse_for_profile(elf, abi, ImageProfile::Legacy)
}

/// Validate an executable against an explicitly selected, versioned image window.
/// The caller must use this same profile for backing capacity and process layout;
/// validation does not grant or allocate any of the profile's memory.
pub fn parse_for_profile(
    elf: &[u8],
    abi: crate::ImageAbi,
    profile: ImageProfile,
) -> Result<Plan<'_>, Error> {
    let layout = profile.layout();
    let StaticHeaders {
        entry,
        offset,
        phnum,
        headers,
    } = static_headers(elf, abi, 2)?;
    let mut plan = Plan {
        abi,
        profile,
        entry,
        phdr_address: 0,
        phnum,
        relro: None,
        stack_size_hint: 0,
        #[cfg(feature = "linux-elf")]
        aarch64_feature_1_and: None,
        #[cfg(feature = "linux-elf")]
        load_bias: 0,
        segments: [None; MAX_LOADS],
        tls: None,
        headers,
    };
    let mut count = 0;
    let mut phdr = None;
    let mut tls = None;
    let mut relro = None;
    let mut stack_seen = false;
    let mut unwind = None;
    for raw in headers.chunks_exact(56) {
        let h = Header::parse(raw)?;
        match h.kind {
            0 => {}
            1 => {
                if count == MAX_LOADS {
                    return Err(Error::Limit);
                }
                let end = h.checked_load_end()?;
                if h.address < layout.image_base || end > layout.image_end {
                    return Err(Error::Bounds);
                }
                let page_start = h.address & !(PAGE_SIZE - 1);
                let page_end = end.next_multiple_of(PAGE_SIZE);
                for load in plan.loads() {
                    let old_start = load.address & !(PAGE_SIZE - 1);
                    let old_end = (load.address + load.memory_size).next_multiple_of(PAGE_SIZE);
                    if page_start < old_end && old_start < page_end {
                        return Err(Error::Overlap);
                    }
                }
                plan.segments[count] = Some(LoadSegment {
                    address: h.address,
                    file_offset: h.offset,
                    data: file_range(elf, h.offset, h.files)?,
                    memory_size: h.memory,
                    permissions: Permissions {
                        read: true,
                        write: h.flags & 2 != 0,
                        execute: h.flags & 1 != 0,
                    },
                });
                count += 1;
            }
            4 => validate_notes(file_range(elf, h.offset, h.files)?, h.offset, None)?,
            6 => {
                if phdr.replace(h).is_some() {
                    return Err(Error::Headers);
                }
            }
            7 => {
                if tls.replace(h).is_some() {
                    return Err(Error::Tls);
                }
            }
            0x6474_e550 => {
                if unwind.replace(h).is_some() {
                    return Err(Error::Headers);
                }
            }
            0x6474_e551 => {
                if stack_seen || h.flags & !6 != 0 || h.files != 0 || !h.aligned() {
                    return Err(Error::Permissions);
                }
                stack_seen = true;
                plan.stack_size_hint = h.memory;
            }
            0x6474_e552 => {
                if relro.replace(h).is_some() {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Unsupported),
        }
    }
    if !entry.is_multiple_of(abi.entry_alignment())
        || !plan.loads().any(|load| {
            load.permissions.execute
                && entry >= load.address
                && entry
                    .checked_add(abi.entry_alignment())
                    .is_some_and(|end| end <= load.address + load.data.len() as u64)
        })
    {
        return Err(Error::Entry);
    }
    let phdr_address = plan
        .loads()
        .find_map(|load| {
            let delta = offset.checked_sub(load.file_offset)?;
            (delta.checked_add(headers.len() as u64)? <= load.data.len() as u64)
                .then(|| load.address + delta)
        })
        .ok_or(Error::Headers)?;
    plan.phdr_address = phdr_address;
    if let Some(h) = phdr
        && (h.flags != 4
            || !h.aligned()
            || h.offset != offset
            || h.address != plan.phdr_address
            || h.files != headers.len() as u64
            || h.memory != h.files)
    {
        return Err(Error::Headers);
    }
    if let Some(h) = tls {
        if !matches!(h.flags, 4 | 6)
            || h.files > h.memory
            || h.memory > layout.image_end - layout.image_base
            || !h.aligned()
            || !(layout.image_base..layout.image_end).contains(&h.address)
            || h.address.checked_add(h.memory).is_none_or(|end| end > layout.image_end)
            // A zero-file-size TLS block is entirely .tbss; LLD may describe
            // it in alignment padding outside LOAD memory. libc zeroes each
            // thread's private block and must never read these template bytes.
            || (h.files != 0 && !plan.loads().any(|load| file_matches(load, Header { memory: h.files, ..h })))
        {
            return Err(Error::Tls);
        }
        plan.tls = Some(TlsTemplate {
            address: h.address,
            data: file_range(elf, h.offset, h.files)?,
            memory_size: h.memory,
            alignment: h.alignment.max(1),
        });
    }
    if let Some(h) = unwind {
        // The static runtime consumes .eh_frame_hdr itself; the loader only
        // verifies it denotes readable, file-backed bytes in a LOAD mapping.
        if h.flags != 4
            || !h.aligned()
            || h.files == 0
            || h.files != h.memory
            || !plan.loads().any(|load| file_matches(load, h))
        {
            return Err(Error::Headers);
        }
        file_range(elf, h.offset, h.files)?;
    }
    if let Some(h) = relro {
        if h.flags & !6 != 0
            || h.files > h.memory
            || h.memory == 0
            || !plan
                .loads()
                .any(|load| load.permissions.write && covered(load, h.address, h.memory))
        {
            return Err(Error::Permissions);
        }
        file_range(elf, h.offset, h.files)?;
        plan.relro = Some(Region {
            address: h.address,
            size: h.memory,
        });
    }
    Ok(plan)
}

/// Actual process credentials and entropy are supplied by the trusted caller.
/// `phdr` must name the table mapped by Plan, and `random` must contain 16 bytes
/// from a real entropy source. This module never manufactures AT_RANDOM contents.
pub struct StackConfig {
    pub phdr: u64,
    pub phnum: u16,
    pub entry: u64,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub secure: bool,
    pub random: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialStack {
    pub sp: u64,
    pub argc: usize,
    pub argv: u64,
    pub envp: u64,
    pub auxiliary: u64,
    pub random: u64,
    pub execfn: u64,
}

/// Build a bounded argc/argv/envp/auxv stack with SP aligned to 16 bytes.
///
/// The supplied virtual base must describe the caller's actual user stack. This
/// first-stage interface uses argv[0] for AT_EXECFN, so argv[0] must be the actual
/// executable path, not a separately chosen display name. Strings are byte strings
/// without embedded NUL; the function supplies terminators. It writes only after
/// all validation and capacity checks succeed, leaving the buffer intact on error.
pub fn build_stack(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
) -> Result<InitialStack, Error> {
    build_stack_with_execfn(
        stack,
        base,
        argv,
        envp,
        config,
        argv.first().copied().unwrap_or(b""),
    )
}

/// Build the stack with a distinct, truthful AT_EXECFN pathname. This preserves
/// caller-chosen argv[0] (including non-UTF8 bytes) without changing executable
/// identity. The compatibility wrapper above keeps its original compact layout.
pub fn build_stack_with_execfn(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
) -> Result<InitialStack, Error> {
    build_stack_for(
        stack,
        base,
        argv,
        envp,
        config,
        execfn,
        crate::ImageAbi::Aarch64,
    )
}

/// Build the SysV argc/argv/auxv stack for the explicitly validated target ISA.
/// Both supported process-entry ABIs require a 16-byte aligned initial SP.
pub fn build_stack_for(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
    abi: crate::ImageAbi,
) -> Result<InitialStack, Error> {
    build_stack_for_profile(
        stack,
        base,
        argv,
        envp,
        config,
        execfn,
        abi,
        ImageProfile::Legacy,
    )
}

/// Build the entry stack for the same ISA and profile used to validate the image.
/// The caller supplies its actual mapped stack buffer and virtual base; the
/// profile selects the valid executable entry range, not a memory allocation.
#[allow(clippy::too_many_arguments)] // Preserves the explicit ISA-aware stack interface.
pub fn build_stack_for_profile(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
    abi: crate::ImageAbi,
    profile: ImageProfile,
) -> Result<InitialStack, Error> {
    build_stack_core(
        stack,
        base,
        argv,
        envp,
        config,
        execfn,
        abi,
        profile.into(),
        &[],
        None,
    )
}

/// Build a `linux-elf` entry stack with additional auxiliary-vector
/// pairs and an optional AT_PLATFORM string. The fixed native pairs, string
/// budget, 16-byte SP alignment and failure atomicity are shared with
/// [`build_stack_for_profile`]; extra tags are restricted to a frozen allowlist
/// (AT_BASE/AT_FLAGS/AT_HWCAP/AT_CLKTCK/AT_HWCAP2/AT_SYSINFO_EHDR) and may not
/// repeat. Values remain the trusted caller's responsibility: this module never
/// manufactures HWCAP bits, interpreter bases or vDSO addresses.
#[cfg(feature = "linux-elf")]
#[allow(clippy::too_many_arguments)] // Mirrors build_stack_for_profile plus the auxv extension.
pub fn build_stack_with_auxv(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
    abi: crate::ImageAbi,
    profile: impl Into<Region>,
    extra: &[(u64, u64)],
    platform: Option<&[u8]>,
) -> Result<InitialStack, Error> {
    build_stack_core(
        stack,
        base,
        argv,
        envp,
        config,
        execfn,
        abi,
        profile.into(),
        extra,
        platform,
    )
}

const MAX_PLATFORM_BYTES: usize = 64;
const MAX_EXTRA_AUXV: usize = 8;

#[allow(clippy::too_many_arguments)] // Single bounded layout core for both stack interfaces.
fn build_stack_core(
    stack: &mut [u8],
    base: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    config: &StackConfig,
    execfn: &[u8],
    abi: crate::ImageAbi,
    image_window: Region,
    extra: &[(u64, u64)],
    platform: Option<&[u8]>,
) -> Result<InitialStack, Error> {
    let end = image_window
        .address
        .checked_add(image_window.size)
        .ok_or(Error::Stack)?;
    if !base.is_multiple_of(16)
        || base == 0
        || base.checked_add(stack.len() as u64).is_none()
        || argv.is_empty()
        || argv[0].is_empty()
        || execfn.is_empty()
        || execfn.contains(&0)
        || argv.len() > MAX_ARGUMENTS
        || envp.len() > MAX_ENVIRONMENT
        || config.phdr == 0
        || config.phnum == 0
        || usize::from(config.phnum) > MAX_HEADERS
        || image_window.address == 0
        || !image_window.address.is_multiple_of(PAGE_SIZE)
        || !end.is_multiple_of(PAGE_SIZE)
        || !(image_window.address..end).contains(&config.entry)
        || !config.entry.is_multiple_of(abi.entry_alignment())
        || extra.len() > MAX_EXTRA_AUXV
    {
        return Err(Error::Stack);
    }
    for (i, &(tag, _)) in extra.iter().enumerate() {
        if !matches!(tag, 7 | 8 | 16 | 17 | 26 | 33)
            || extra[..i].iter().any(|&(other, _)| other == tag)
        {
            return Err(Error::Stack);
        }
    }
    if let Some(name) = platform
        && (name.is_empty() || name.contains(&0) || name.len() > MAX_PLATFORM_BYTES)
    {
        return Err(Error::Stack);
    }
    let mut strings = 0usize;
    for value in argv.iter().chain(envp.iter()) {
        if value.contains(&0) {
            return Err(Error::Stack);
        }
        strings = strings
            .checked_add(value.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Limit)?;
        if strings > MAX_STRING_BYTES {
            return Err(Error::Limit);
        }
    }
    let separate_execfn = execfn != argv[0];
    let argument_bytes = strings;
    if separate_execfn {
        strings = strings
            .checked_add(execfn.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Limit)?;
        if strings > MAX_STRING_BYTES {
            return Err(Error::Limit);
        }
    }
    let execfn_bytes = if separate_execfn { execfn.len() + 1 } else { 0 };
    if let Some(name) = platform {
        strings = strings
            .checked_add(name.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Limit)?;
        if strings > MAX_STRING_BYTES {
            return Err(Error::Limit);
        }
    }
    // The 13 fixed pairs include the terminating AT_NULL; the platform string
    // and each extra pair add one more pair each.
    let aux_pairs = 13 + extra.len() + usize::from(platform.is_some());
    let words = 1 + argv.len() + 1 + envp.len() + 1 + 2 * aux_pairs;
    let string_start = stack.len().checked_sub(strings).ok_or(Error::Stack)?;
    let random_at = string_start.checked_sub(16).ok_or(Error::Stack)? & !15;
    let table_at = random_at.checked_sub(words * 8).ok_or(Error::Stack)? & !15;
    let platform_at = string_start + argument_bytes + execfn_bytes;
    let result = InitialStack {
        sp: base + table_at as u64,
        argc: argv.len(),
        argv: base + table_at as u64 + 8,
        envp: base + table_at as u64 + ((argv.len() + 2) * 8) as u64,
        auxiliary: base + table_at as u64 + ((argv.len() + envp.len() + 3) * 8) as u64,
        random: base + random_at as u64,
        execfn: base + (string_start + if separate_execfn { argument_bytes } else { 0 }) as u64,
    };
    // All possible failures are above this point. Only bounded, infallible writes
    // follow, so errors never leave a partially initialized caller stack behind.
    stack[table_at..].fill(0);
    let mut cursor = table_at;
    fn push(stack: &mut [u8], cursor: &mut usize, value: u64) {
        stack[*cursor..*cursor + 8].copy_from_slice(&value.to_le_bytes());
        *cursor += 8;
    }
    push(stack, &mut cursor, argv.len() as u64);
    let mut string_at = string_start;
    for group in [argv, envp] {
        for value in group {
            push(stack, &mut cursor, base + string_at as u64);
            stack[string_at..string_at + value.len()].copy_from_slice(value);
            string_at += value.len() + 1;
        }
        push(stack, &mut cursor, 0);
    }
    if separate_execfn {
        stack[string_at..string_at + execfn.len()].copy_from_slice(execfn);
        string_at += execfn.len() + 1;
    }
    if let Some(name) = platform {
        stack[string_at..string_at + name.len()].copy_from_slice(name);
    }
    for (tag, value) in [
        (3, config.phdr),
        (4, 56),
        (5, u64::from(config.phnum)),
        (6, PAGE_SIZE),
        (9, config.entry),
        (11, u64::from(config.uid)),
        (12, u64::from(config.euid)),
        (13, u64::from(config.gid)),
        (14, u64::from(config.egid)),
        (23, u64::from(config.secure)),
        (25, result.random),
        (31, result.execfn),
    ] {
        push(stack, &mut cursor, tag);
        push(stack, &mut cursor, value);
    }
    if platform.is_some() {
        push(stack, &mut cursor, 15);
        push(stack, &mut cursor, base + platform_at as u64);
    }
    for &(tag, value) in extra {
        push(stack, &mut cursor, tag);
        push(stack, &mut cursor, value);
    }
    push(stack, &mut cursor, 0);
    push(stack, &mut cursor, 0);
    stack[random_at..random_at + 16].copy_from_slice(&config.random);
    Ok(result)
}

/// Bounded dynamic-object validation for the Linux loading path (LA-T02).
/// Compiling `linux-elf` leaves the static `parse_for_profile` contract intact.
///
/// Contract: the kernel verifies and maps the main ELF plus the *approved*
/// `PT_INTERP` object, establishes the address space and initial stack, and the
/// original user-space dynamic linker performs relocations, symbol versioning,
/// TLS and `dlopen`. Nothing here reimplements the glibc linker in EL1, resolves
/// paths, allocates memory or publishes mappings. Path resolution inside the
/// application's runtime root view, the approved-object allowlist and the
/// immutable content-digest binding (TOCTOU defense) are the trusted caller's
/// admission obligations; this module re-validates structure and fails closed.
///
/// `ET_DYN` is an image type, not a license to run arbitrary dynamic programs:
/// a dynamic executable must carry a valid `PT_INTERP` and `PT_DYNAMIC`, and an
/// interpreter must be a self-contained `ET_DYN` with `PT_DYNAMIC` and no
/// interpreter of its own. Every LOAD obeys the same bounds, alignment,
/// permission and page-sharing rules as the static path, shifted by the
/// caller-chosen page-aligned load bias.
#[cfg(feature = "linux-elf")]
pub const MAX_INTERP_PATH: usize = 256;

/// Validated dynamic executable: the mapped-image plan plus the `PT_INTERP`
/// path bytes (without the terminating NUL) for the caller's root-view lookup.
#[cfg(feature = "linux-elf")]
#[derive(Debug)]
pub struct DynamicPlan<'a, P = ImageProfile> {
    pub image: Plan<'a, P>,
    pub interp_path: &'a [u8],
}

/// Validated main executable plus approved interpreter, checked page-disjoint.
#[cfg(feature = "linux-elf")]
#[derive(Debug)]
pub struct DynamicPair<'a, P = ImageProfile> {
    pub main: DynamicPlan<'a, P>,
    pub interp: Plan<'a, P>,
    pub interp_bias: u64,
}

#[cfg(feature = "linux-elf")]
mod dynamic_image_sealed {
    pub trait Sealed {}
    impl<P> Sealed for super::Plan<'_, P> {}
    impl<P> Sealed for super::paged::Plan<P> {}
}

/// Metadata shared by the borrowed and paged dynamic loaders. The sealed trait
/// limits implementations to these plan types; it is not an authentication
/// proof. Trusted callers must preserve the borrowed plan's validated public
/// fields. No resource, mapping or execution rights are conveyed.
#[cfg(feature = "linux-elf")]
pub trait DynamicImage: dynamic_image_sealed::Sealed {
    type Profile: Copy + Into<Region>;
    fn abi(&self) -> crate::ImageAbi;
    fn profile(&self) -> Self::Profile;
    fn entry(&self) -> u64;
    fn phdr_address(&self) -> u64;
    fn phnum(&self) -> u16;
    fn load_bias(&self) -> u64;
    fn load_regions(&self) -> impl Iterator<Item = Region>;
}

#[cfg(feature = "linux-elf")]
impl<P: Copy + Into<Region>> DynamicImage for Plan<'_, P> {
    type Profile = P;
    fn abi(&self) -> crate::ImageAbi {
        self.abi
    }
    fn profile(&self) -> P {
        self.profile
    }
    fn entry(&self) -> u64 {
        self.entry
    }
    fn phdr_address(&self) -> u64 {
        self.phdr_address
    }
    fn phnum(&self) -> u16 {
        self.phnum
    }
    fn load_bias(&self) -> u64 {
        self.load_bias
    }
    fn load_regions(&self) -> impl Iterator<Item = Region> {
        self.loads().map(|load| Region {
            address: load.address,
            size: load.memory_size,
        })
    }
}

#[cfg(feature = "linux-elf")]
impl<P: Copy + Into<Region>> DynamicImage for paged::Plan<P> {
    type Profile = P;
    fn abi(&self) -> crate::ImageAbi {
        self.abi()
    }
    fn profile(&self) -> P {
        self.profile()
    }
    fn entry(&self) -> u64 {
        self.entry()
    }
    fn phdr_address(&self) -> u64 {
        self.phdr_address()
    }
    fn phnum(&self) -> u16 {
        self.phnum()
    }
    fn load_bias(&self) -> u64 {
        self.load_bias()
    }
    fn load_regions(&self) -> impl Iterator<Item = Region> {
        self.loads().map(|load| Region {
            address: load.address,
            size: load.memory_size,
        })
    }
}

#[cfg(feature = "linux-elf")]
#[derive(Clone, Copy)]
enum DynamicRole {
    Executable,
    Interpreter,
}

/// Validate a dynamic main executable (ET_EXEC with bias 0, or biased ET_DYN
/// PIE) inside the supplied image window, at the caller's actual load bias.
/// The plan retains the caller's placement type and grants no backing.
#[cfg(feature = "linux-elf")]
pub fn parse_dynamic_executable<P: Copy + Into<Region>>(
    elf: &[u8],
    abi: crate::ImageAbi,
    profile: P,
    bias: u64,
) -> Result<DynamicPlan<'_, P>, Error> {
    let (image, interp_path) =
        parse_dynamic_object(elf, abi, profile, bias, DynamicRole::Executable)?;
    Ok(DynamicPlan {
        image,
        interp_path: interp_path.ok_or(Error::Invalid)?,
    })
}

/// Validate the approved dynamic linker object: a self-contained ET_DYN with
/// `PT_DYNAMIC`, no `PT_INTERP` of its own, and a file-backed executable entry.
#[cfg(feature = "linux-elf")]
pub fn parse_interpreter<P: Copy + Into<Region>>(
    elf: &[u8],
    abi: crate::ImageAbi,
    profile: P,
    bias: u64,
) -> Result<Plan<'_, P>, Error> {
    let (image, interp_path) =
        parse_dynamic_object(elf, abi, profile, bias, DynamicRole::Interpreter)?;
    if interp_path.is_some() {
        return Err(Error::Invalid);
    }
    Ok(image)
}

/// Validate both objects of a dynamic execution chain and require their page
/// mappings to be disjoint. The caller must map each object at the same bias
/// used here and bind interpreter approval to the verified file content.
#[cfg(feature = "linux-elf")]
pub fn parse_dynamic_pair<'a>(
    main_elf: &'a [u8],
    interp_elf: &'a [u8],
    abi: crate::ImageAbi,
    profile: ImageProfile,
    main_bias: u64,
    interp_bias: u64,
) -> Result<DynamicPair<'a>, Error> {
    parse_dynamic_pair_at(
        main_elf,
        interp_elf,
        abi,
        (profile, main_bias),
        (profile, interp_bias),
    )
}

/// Plan a main and an interpreter at their supplied (window, load bias).
/// Passing explicit regions yields a `DynamicPair<Region>`, distinct from
/// the `ImageProfile` plans accepted by the existing desktop backing pool.
#[cfg(feature = "linux-elf")]
pub fn parse_dynamic_pair_at<'a, P: Copy + Into<Region>>(
    main_elf: &'a [u8],
    interp_elf: &'a [u8],
    abi: crate::ImageAbi,
    (main_window, main_bias): (P, u64),
    (interp_window, interp_bias): (P, u64),
) -> Result<DynamicPair<'a, P>, Error> {
    let main = parse_dynamic_executable(main_elf, abi, main_window, main_bias)?;
    let interp = parse_interpreter(interp_elf, abi, interp_window, interp_bias)?;
    if !plans_disjoint(&main.image, &interp) {
        return Err(Error::Overlap);
    }
    Ok(DynamicPair {
        main,
        interp,
        interp_bias,
    })
}

/// Page-granular disjointness of two validated plans (loads only; headers and
/// TLS templates are file-backed inside LOADs or metadata).
#[cfg(feature = "linux-elf")]
pub fn plans_disjoint(a: &impl DynamicImage, b: &impl DynamicImage) -> bool {
    a.load_regions().all(|x| {
        b.load_regions().all(|y| {
            let xs = x.address & !(PAGE_SIZE - 1);
            let xe = (x.address + x.size).next_multiple_of(PAGE_SIZE);
            let ys = y.address & !(PAGE_SIZE - 1);
            let ye = (y.address + y.size).next_multiple_of(PAGE_SIZE);
            xe <= ys || ye <= xs
        })
    })
}

/// Page-granular disjointness of an auxiliary region (e.g. the mapped vDSO)
/// from a validated plan. Overflowing regions are never disjoint.
#[cfg(feature = "linux-elf")]
pub fn region_disjoint_from_plan(region: Region, plan: &impl DynamicImage) -> bool {
    let Some(re) = region
        .address
        .checked_add(region.size)
        .and_then(|end| end.checked_add(PAGE_SIZE - 1))
    else {
        return false;
    };
    let rs = region.address & !(PAGE_SIZE - 1);
    let re = re & !(PAGE_SIZE - 1);
    plan.load_regions().all(|load| {
        let ls = load.address & !(PAGE_SIZE - 1);
        let le = (load.address + load.size).next_multiple_of(PAGE_SIZE);
        re <= ls || le <= rs
    })
}

/// Congruence of the *mapped* (biased) address with the file offset. A
/// page-aligned bias preserves congruence only for alignments dividing the
/// page size; larger p_align values must be re-checked after biasing.
#[cfg(feature = "linux-elf")]
fn biased_aligned(h: Header, bias: u64) -> bool {
    h.alignment <= 1
        || (h.alignment.is_power_of_two()
            && h.address
                .checked_add(bias)
                .is_some_and(|address| address % h.alignment == h.offset % h.alignment))
}

#[cfg(feature = "linux-elf")]
fn validate_interp_path(bytes: &[u8]) -> Result<&[u8], Error> {
    let end = bytes.iter().position(|&b| b == 0).ok_or(Error::Invalid)?;
    let path = &bytes[..end];
    if path.len() < 2
        || path.len() > MAX_INTERP_PATH
        || !path.starts_with(b"/")
        || bytes[end + 1..].iter().any(|&b| b != 0)
        || path.split(|&b| b == b'/').any(|part| part == b"..")
    {
        return Err(Error::Invalid);
    }
    Ok(path)
}

/// Arm System V ABI §9.8 defines FEATURE_1_AND as compatibility metadata.
/// Recognize the single BTI/PAC record emitted by the AArch64 glibc loader.
/// Other properties can carry distinct loader obligations.
#[cfg(feature = "linux-elf")]
fn dynamic_property(
    elf: &[u8],
    headers: &[u8],
    abi: crate::ImageAbi,
) -> Result<Option<(Header, u32)>, Error> {
    let mut property = None;
    for raw in headers.chunks_exact(56) {
        if word(raw, 0)? != 0x6474_e553 {
            continue;
        }
        if abi != crate::ImageAbi::Aarch64 {
            return Err(Error::Unsupported);
        }
        let h = Header::parse(raw)?;
        if property.is_some()
            || h.flags != 4
            || h.alignment != 8
            || !h.offset.is_multiple_of(8)
            || !h.address.is_multiple_of(8)
            || h.files != h.memory
        {
            return Err(Error::Headers);
        }
        let note = file_range(elf, h.offset, h.files)?;
        if note.len() != 32
            || word(note, 0)? != 4
            || word(note, 4)? != 16
            || word(note, 8)? != 5
            || &note[12..16] != b"GNU\0"
            || word(note, 16)? != 0xc000_0000
            || word(note, 20)? != 4
            || word(note, 28)? != 0
        {
            return Err(Error::Unsupported);
        }
        let features = word(note, 24)?;
        if features & !3 != 0 {
            return Err(Error::Unsupported);
        }
        property = Some((h, features));
    }
    Ok(property)
}

#[cfg(feature = "linux-elf")]
fn parse_dynamic_object<P: Copy + Into<Region>>(
    elf: &[u8],
    abi: crate::ImageAbi,
    profile: P,
    bias: u64,
    role: DynamicRole,
) -> Result<(Plan<'_, P>, Option<&[u8]>), Error> {
    let window = profile.into();
    let end = window
        .address
        .checked_add(window.size)
        .ok_or(Error::Bounds)?;
    if window.size == 0 || window.address == 0 {
        return Err(Error::Bounds);
    }
    if !window.address.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE) {
        return Err(Error::Alignment);
    }
    let bounds = window.address..end;
    if elf.get(..7) != Some(b"\x7fELF\x02\x01\x01")
        || !matches!(elf.get(7), Some(0 | 3))
        || elf.get(8) != Some(&0)
        || elf
            .get(9..16)
            .is_none_or(|padding| padding.iter().any(|&b| b != 0))
        || !matches!(u16::from_le_bytes(number(elf, 16)?), 2 | 3)
        || u16::from_le_bytes(number(elf, 18)?) != abi.machine()
        || word(elf, 20)? != 1
        || word(elf, 48)? != 0
        || u16::from_le_bytes(number(elf, 52)?) != 64
        || u16::from_le_bytes(number(elf, 54)?) != 56
    {
        return Err(Error::Invalid);
    }
    let image_type = u16::from_le_bytes(number(elf, 16)?);
    match (role, image_type) {
        (DynamicRole::Executable, 2) if bias != 0 => return Err(Error::Invalid),
        (DynamicRole::Executable, 2 | 3) => {}
        (DynamicRole::Interpreter, 3) => {}
        _ => return Err(Error::Invalid),
    }
    if image_type == 3 && (bias == 0 || !bias.is_multiple_of(PAGE_SIZE)) {
        return Err(Error::Alignment);
    }
    let entry = wide(elf, 24)?.checked_add(bias).ok_or(Error::Bounds)?;
    let offset = wide(elf, 32)?;
    let phnum = u16::from_le_bytes(number(elf, 56)?);
    if phnum == 0 || usize::from(phnum) > MAX_HEADERS || offset < 64 || offset % 8 != 0 {
        return Err(Error::Headers);
    }
    let headers = file_range(elf, offset, u64::from(phnum) * 56)?;
    let property = dynamic_property(elf, headers, abi)?;
    let mut plan = Plan {
        abi,
        profile,
        entry,
        phdr_address: 0,
        phnum,
        relro: None,
        stack_size_hint: 0,
        aarch64_feature_1_and: property.map(|(_, features)| features),
        load_bias: bias,
        segments: [None; MAX_LOADS],
        tls: None,
        headers,
    };
    let mut count = 0;
    let mut phdr = None;
    let mut tls = None;
    let mut relro = None;
    let mut dynamic = None;
    let mut interp = None;
    let mut stack_seen = false;
    let mut unwind = None;
    for raw in headers.chunks_exact(56) {
        let h = Header::parse(raw)?;
        match h.kind {
            0 => {}
            1 => {
                if count == MAX_LOADS {
                    return Err(Error::Limit);
                }
                if !matches!(h.flags, 4..=6) {
                    return Err(Error::Permissions);
                }
                if !biased_aligned(h, bias) || h.address % PAGE_SIZE != h.offset % PAGE_SIZE {
                    return Err(Error::Alignment);
                }
                let address = h.address.checked_add(bias).ok_or(Error::Bounds)?;
                let end = address.checked_add(h.memory).ok_or(Error::Bounds)?;
                if h.memory == 0 || h.files > h.memory || address < bounds.start || end > bounds.end
                {
                    return Err(Error::Bounds);
                }
                let page_start = address & !(PAGE_SIZE - 1);
                let page_end = end.next_multiple_of(PAGE_SIZE);
                for load in plan.loads() {
                    let old_start = load.address & !(PAGE_SIZE - 1);
                    let old_end = (load.address + load.memory_size).next_multiple_of(PAGE_SIZE);
                    if page_start < old_end && old_start < page_end {
                        return Err(Error::Overlap);
                    }
                }
                plan.segments[count] = Some(LoadSegment {
                    address,
                    file_offset: h.offset,
                    data: file_range(elf, h.offset, h.files)?,
                    memory_size: h.memory,
                    permissions: Permissions {
                        read: true,
                        write: h.flags & 2 != 0,
                        execute: h.flags & 1 != 0,
                    },
                });
                count += 1;
            }
            2 => {
                if dynamic.replace(h).is_some() {
                    return Err(Error::Headers);
                }
            }
            3 => {
                if matches!(role, DynamicRole::Interpreter) || interp.is_some() {
                    return Err(Error::Invalid);
                }
                if !matches!(h.flags, 0 | 4) || h.files == 0 || h.files != h.memory || !h.aligned()
                {
                    return Err(Error::Invalid);
                }
                interp = Some(validate_interp_path(file_range(elf, h.offset, h.files)?)?);
            }
            4 => validate_notes(
                file_range(elf, h.offset, h.files)?,
                h.offset,
                property.map(|(record, _)| record.offset),
            )?,
            6 => {
                if phdr.replace(h).is_some() {
                    return Err(Error::Headers);
                }
            }
            7 => {
                if tls.replace(h).is_some() {
                    return Err(Error::Tls);
                }
            }
            0x6474_e550 => {
                if unwind.replace(h).is_some() {
                    return Err(Error::Headers);
                }
            }
            0x6474_e551 => {
                if stack_seen || h.flags & !6 != 0 || h.files != 0 || !h.aligned() {
                    return Err(Error::Permissions);
                }
                stack_seen = true;
                plan.stack_size_hint = h.memory;
            }
            0x6474_e552 => {
                if relro.replace(h).is_some() {
                    return Err(Error::Invalid);
                }
            }
            0x6474_e553 => {} // Validated once, including PT_NOTE aliases, above.
            _ => return Err(Error::Unsupported),
        }
    }
    if let Some((h, _)) = property {
        let mapped = Header {
            address: h.address.checked_add(bias).ok_or(Error::Bounds)?,
            ..h
        };
        if !plan
            .loads()
            .any(|load| !load.permissions.write && file_matches(load, mapped))
        {
            return Err(Error::Headers);
        }
    }
    if !entry.is_multiple_of(abi.entry_alignment())
        || !plan.loads().any(|load| {
            load.permissions.execute
                && entry >= load.address
                && entry
                    .checked_add(abi.entry_alignment())
                    .is_some_and(|end| end <= load.address + load.data.len() as u64)
        })
    {
        return Err(Error::Entry);
    }
    let phdr_address = plan
        .loads()
        .find_map(|load| {
            let delta = offset.checked_sub(load.file_offset)?;
            (delta.checked_add(headers.len() as u64)? <= load.data.len() as u64)
                .then(|| load.address + delta)
        })
        .ok_or(Error::Headers)?;
    plan.phdr_address = phdr_address;
    if let Some(h) = phdr
        && (h.flags != 4
            || !biased_aligned(h, bias)
            || h.offset != offset
            || h.address.checked_add(bias) != Some(plan.phdr_address)
            || h.files != headers.len() as u64
            || h.memory != h.files)
    {
        return Err(Error::Headers);
    }
    // A dynamic object without PT_DYNAMIC cannot be processed by the user-space
    // linker; refuse it instead of pretending to support a static-in-dynamic
    // execution chain. The section contents belong to the linker, but the
    // header must describe real readable bytes inside a LOAD.
    let h = dynamic.ok_or(Error::Invalid)?;
    let dynamic_biased = Header {
        address: h.address.checked_add(bias).ok_or(Error::Bounds)?,
        ..h
    };
    if !matches!(h.flags, 4 | 6)
        || h.files == 0
        || h.files > h.memory
        || !biased_aligned(h, bias)
        || !plan.loads().any(|load| file_matches(load, dynamic_biased))
    {
        return Err(Error::Headers);
    }
    file_range(elf, h.offset, h.files)?;
    if matches!(role, DynamicRole::Executable) && interp.is_none() {
        return Err(Error::Invalid);
    }
    if let Some(h) = tls {
        let address = h.address.checked_add(bias).ok_or(Error::Bounds)?;
        if !matches!(h.flags, 4 | 6)
            || h.files > h.memory
            || h.memory > window.size
            || !biased_aligned(h, bias)
            || !bounds.contains(&address)
            || address
                .checked_add(h.memory)
                .is_none_or(|end| end > bounds.end)
            || (h.files != 0
                && !plan.loads().any(|load| {
                    file_matches(
                        load,
                        Header {
                            address,
                            memory: h.files,
                            ..h
                        },
                    )
                }))
        {
            return Err(Error::Tls);
        }
        plan.tls = Some(TlsTemplate {
            address,
            data: file_range(elf, h.offset, h.files)?,
            memory_size: h.memory,
            alignment: h.alignment.max(1),
        });
    }
    if let Some(h) = unwind {
        let biased = Header {
            address: h.address.checked_add(bias).ok_or(Error::Bounds)?,
            ..h
        };
        if h.flags != 4
            || !biased_aligned(h, bias)
            || h.files == 0
            || h.files != h.memory
            || !plan.loads().any(|load| file_matches(load, biased))
        {
            return Err(Error::Headers);
        }
        file_range(elf, h.offset, h.files)?;
    }
    if let Some(h) = relro {
        let address = h.address.checked_add(bias).ok_or(Error::Bounds)?;
        if h.flags & !6 != 0
            || h.files > h.memory
            || h.memory == 0
            || !plan
                .loads()
                .any(|load| load.permissions.write && covered(load, address, h.memory))
        {
            return Err(Error::Permissions);
        }
        file_range(elf, h.offset, h.files)?;
        plan.relro = Some(Region {
            address,
            size: h.memory,
        });
    }
    Ok((plan, interp))
}

#[cfg(test)]
#[path = "executable_tests.rs"]
mod tests;
