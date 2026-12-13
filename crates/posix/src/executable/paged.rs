//! Dynamic ELF metadata and page preparation without a whole-file slice.
//!
//! The FILE/runtime owner supplies an immutable, content-verified `Source`.
//! Its identity is checked around every read and is retained by every plan.
//! Identity equality is a freshness check, not authentication: implementing
//! this trait, knowing a digest, or parsing an ELF grants no file, mapping or
//! execution rights. The owner must keep its original authorization and frozen
//! object alive, charge each read, and publish pages through the native VM.
//!
//! Reads are at most one existing FILE payload (256 bytes). `PageRead::step`
//! performs at most one such read, so a loader can yield between FILE requests.
//! A true file mmap may delegate one page's sequence to an AsyncPageSource.
//! Parsing reads only bounded ELF metadata; it never scans LOAD data or BSS.
//! The original EL0 interpreter still owns relocation and symbol resolution.

use super::{
    Header, MAX_HEADERS, MAX_INTERP_PATH, MAX_LOADS, PAGE_SIZE, Page, Permissions, Region,
    biased_aligned, number, validate_interp_path, wide, word,
};
use crate::ImageAbi;

pub mod segmented;

pub use super::{plans_disjoint, region_disjoint_from_plan};

pub const READ_BYTES: usize = 256;
pub const MAX_METADATA_BYTES: usize = 64 * 1024;
const MAX_NOTE_RECORDS: usize = 256;

#[derive(Clone, Copy)]
enum DynamicRole {
    Executable,
    Interpreter,
    Library,
}

/// Content identity supplied by an already authorized immutable source.
/// The generation prevents reusing a plan after a runtime view is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub digest: [u8; 32],
    pub generation: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    Unavailable,
    Io,
    Denied,
}

pub trait Source {
    fn identity(&self) -> Identity;
    /// Fill all bytes or return an error. Short reads must not report success.
    /// A native adapter must validate content/freshness against its frozen view;
    /// hashing metadata alone does not authenticate the executable's pages.
    fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ReadError>;
}

/// One bounded native read may remain in the FILE owner's custody across
/// dispatches. Pending is not an I/O error and must not discard that request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStatus {
    Pending,
    Complete,
}

pub trait AsyncSource {
    fn identity(&self) -> Identity;
    /// Pending leaves `out` unchanged. Repeated calls for the same range must
    /// resume the original accepted operation, including its acknowledgement.
    /// Complete fills every requested byte; short reads are errors.
    fn poll_read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<ReadStatus, ReadError>;
}

/// A source that can retain a single mmap page request across dispatches.
/// Each underlying FILE read still requires its own authorization and ACK.
/// Pending leaves `out` unchanged; Complete fills the exact range through EOF.
pub trait AsyncPageSource: AsyncSource {
    fn poll_file_page_at(&mut self, offset: u64, out: &mut [u8]) -> Result<ReadStatus, ReadError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Image(super::Error),
    Source(ReadError),
    Changed,
    MetadataLimit,
}

impl From<super::Error> for Error {
    fn from(error: super::Error) -> Self {
        Self::Image(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    pub address: u64,
    pub file_offset: u64,
    pub file_bytes: u64,
    pub memory_size: u64,
    pub permissions: Permissions,
}

impl Load {
    fn covered(self, address: u64, size: u64) -> bool {
        address >= self.address
            && address
                .checked_add(size)
                .is_some_and(|end| end <= self.address + self.memory_size)
    }
    fn file_matches(self, header: Header) -> bool {
        self.covered(header.address, header.memory)
            && header.address - self.address <= self.file_bytes
            && header.files <= self.file_bytes - (header.address - self.address)
            && self.file_offset + (header.address - self.address) == header.offset
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls {
    pub address: u64,
    pub file_offset: u64,
    pub file_bytes: u64,
    pub memory_size: u64,
    pub alignment: u64,
}

/// Owned descriptors, independent of executable size. No mapped-memory or
/// process authorization is represented by this value.
#[derive(Debug)]
pub struct Plan<P = Region> {
    abi: ImageAbi,
    profile: P,
    entry: u64,
    phdr_address: u64,
    phnum: u16,
    relro: Option<Region>,
    stack_size_hint: u64,
    aarch64_feature_1_and: Option<u32>,
    load_bias: u64,
    identity: Identity,
    loads: [Option<Load>; MAX_LOADS],
    tls: Option<Tls>,
    interp: [u8; MAX_INTERP_PATH],
    interp_len: usize,
    metadata_bytes: usize,
}

impl<P> Plan<P> {
    pub fn abi(&self) -> ImageAbi {
        self.abi
    }
    pub fn profile(&self) -> P
    where
        P: Copy,
    {
        self.profile
    }
    pub fn entry(&self) -> u64 {
        self.entry
    }
    pub fn phdr_address(&self) -> u64 {
        self.phdr_address
    }
    pub fn phnum(&self) -> u16 {
        self.phnum
    }
    pub fn relro(&self) -> Option<Region> {
        self.relro
    }
    pub fn stack_size_hint(&self) -> u64 {
        self.stack_size_hint
    }
    pub fn aarch64_feature_1_and(&self) -> Option<u32> {
        self.aarch64_feature_1_and
    }
    pub fn load_bias(&self) -> u64 {
        self.load_bias
    }
    pub fn identity(&self) -> Identity {
        self.identity
    }
    pub fn loads(&self) -> impl Iterator<Item = &Load> {
        self.loads.iter().flatten()
    }
    pub fn tls(&self) -> Option<Tls> {
        self.tls
    }
    pub fn interpreter_path(&self) -> Option<&[u8]> {
        (self.interp_len != 0).then(|| &self.interp[..self.interp_len])
    }
    pub fn metadata_bytes(&self) -> usize {
        self.metadata_bytes
    }
    pub fn pages(&self) -> impl Iterator<Item = Page> + '_ {
        let mut ordered = self.loads;
        ordered.sort_unstable_by_key(|load| load.map_or(u64::MAX, |load| load.address));
        ordered.into_iter().flatten().flat_map(|load| {
            (load.address & !(PAGE_SIZE - 1)..load.address + load.memory_size)
                .step_by(PAGE_SIZE as usize)
                .map(move |address| Page {
                    address,
                    permissions: load.permissions,
                })
        })
    }
    /// Initialize private staging only. The caller retains this buffer until
    /// completion and must never map it writable and executable at once.
    pub fn begin_page<'buf>(
        &self,
        address: u64,
        staging: &'buf mut [u8; PAGE_SIZE as usize],
    ) -> Result<PageRead<'buf>, Error> {
        staging.fill(0);
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(super::Error::Alignment.into());
        }
        let load = self
            .loads()
            .find(|load| {
                address >= load.address & !(PAGE_SIZE - 1)
                    && address < load.address + load.memory_size
            })
            .ok_or(super::Error::Bounds)?;
        let from = address.max(load.address);
        let to = (address + PAGE_SIZE).min(load.address + load.file_bytes);
        let bytes = to.saturating_sub(from) as usize;
        Ok(PageRead {
            staging,
            identity: self.identity,
            page: Page {
                address,
                permissions: load.permissions,
            },
            file_offset: if bytes == 0 {
                0 // A pure BSS page has no file range, including beyond EOF.
            } else {
                load.file_offset
                    .checked_add(from - load.address)
                    .ok_or(super::Error::Bounds)?
            },
            destination: (from - address) as usize,
            bytes,
            copied: 0,
            failed: false,
            complete: false,
        })
    }
}

/// One exact page continuation, exclusively borrowing its staging buffer.
/// A different buffer cannot be substituted during a read. Neither the cursor
/// nor a completed page descriptor is a mapping or a copy capability.
pub struct PageRead<'buf> {
    staging: &'buf mut [u8; PAGE_SIZE as usize],
    identity: Identity,
    page: Page,
    file_offset: u64,
    destination: usize,
    bytes: usize,
    copied: usize,
    failed: bool,
    complete: bool,
}

impl PageRead<'_> {
    pub fn prepared_bytes(&self) -> Option<&[u8; PAGE_SIZE as usize]> {
        self.complete.then_some(&*self.staging)
    }

    pub fn step(&mut self, source: &mut impl Source) -> Result<Option<Page>, Error> {
        let result = (|| {
            if self.failed || source.identity() != self.identity {
                return Err(Error::Changed);
            }
            if self.copied != self.bytes {
                let count = READ_BYTES.min(self.bytes - self.copied);
                let at = self.destination + self.copied;
                source
                    .read_exact_at(
                        self.file_offset + self.copied as u64,
                        &mut self.staging[at..at + count],
                    )
                    .map_err(Error::Source)?;
                if source.identity() != self.identity {
                    return Err(Error::Changed);
                }
                self.copied += count;
            }
            self.complete = self.copied == self.bytes;
            Ok(self.complete.then_some(self.page))
        })();
        if result.is_err() {
            self.staging.fill(0);
            self.failed = true;
            self.complete = false;
        }
        result
    }

    /// Perform at most one real read while retaining this exact page buffer
    /// and offset on Pending. Neither a pending source nor a successful
    /// metadata parse is an executable-page authorization.
    pub fn poll_step(&mut self, source: &mut impl AsyncSource) -> Result<Option<Page>, Error> {
        let result = (|| {
            if self.failed || source.identity() != self.identity {
                return Err(Error::Changed);
            }
            if self.copied != self.bytes {
                let count = READ_BYTES.min(self.bytes - self.copied);
                let at = self.destination + self.copied;
                let status = source
                    .poll_read_exact_at(
                        self.file_offset + self.copied as u64,
                        &mut self.staging[at..at + count],
                    )
                    .map_err(Error::Source)?;
                if source.identity() != self.identity {
                    return Err(Error::Changed);
                }
                if status == ReadStatus::Pending {
                    return Ok(None);
                }
                self.copied += count;
            }
            self.complete = self.copied == self.bytes;
            Ok(self.complete.then_some(self.page))
        })();
        if result.is_err() {
            self.staging.fill(0);
            self.failed = true;
            self.complete = false;
        }
        result
    }
}

impl Drop for PageRead<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.staging.fill(0);
        }
    }
}

/// A movable page continuation with its own staging buffer. This has the same
/// read/identity contract as PageRead but can live in a native operation record
/// without a self-reference. Moving it cannot substitute its staged contents.
pub struct OwnedPageRead {
    staging: [u8; PAGE_SIZE as usize],
    identity: Identity,
    page: Page,
    file_offset: u64,
    destination: usize,
    bytes: usize,
    copied: usize,
    failed: bool,
    complete: bool,
}

impl OwnedPageRead {
    pub fn new<P>(plan: &Plan<P>, address: u64) -> Result<Self, Error> {
        let mut staging = [0; PAGE_SIZE as usize];
        let (identity, page, file_offset, destination, bytes) = {
            let read = plan.begin_page(address, &mut staging)?;
            (
                read.identity,
                read.page,
                read.file_offset,
                read.destination,
                read.bytes,
            )
        };
        Ok(Self {
            staging,
            identity,
            page,
            file_offset,
            destination,
            bytes,
            copied: 0,
            failed: false,
            complete: false,
        })
    }

    /// Prepare the bytes of one true file mmap page, including a zero-filled
    /// partial EOF tail. The caller's FILE lease and native VM still decide
    /// whether this immutable file may be mapped at this VA/permissions. A
    /// wholly beyond-EOF page is not silently turned into anonymous memory.
    pub fn new_file(
        identity: Identity,
        address: u64,
        offset: u64,
        permissions: Permissions,
    ) -> Result<Self, Error> {
        if identity.digest == [0; 32]
            || identity.generation == 0
            || !address.is_multiple_of(PAGE_SIZE)
            || !offset.is_multiple_of(PAGE_SIZE)
            || offset >= identity.bytes
            || !permissions.read
            || permissions.write && permissions.execute
        {
            return Err(super::Error::Invalid.into());
        }
        Ok(Self {
            staging: [0; PAGE_SIZE as usize],
            identity,
            page: Page {
                address,
                permissions,
            },
            file_offset: offset,
            destination: 0,
            bytes: (identity.bytes - offset).min(PAGE_SIZE) as usize,
            copied: 0,
            failed: false,
            complete: false,
        })
    }

    pub fn prepared_bytes(&self) -> Option<&[u8; PAGE_SIZE as usize]> {
        self.complete.then_some(&self.staging)
    }

    /// Submit or resume a single aligned file page. The caller must use this
    /// path for the entire operation. A VM retry reuses the completed bytes.
    pub fn poll_file_page(
        &mut self,
        source: &mut impl AsyncPageSource,
    ) -> Result<Option<Page>, Error> {
        let result = (|| {
            if self.failed || source.identity() != self.identity {
                return Err(Error::Changed);
            }
            if self.complete {
                return Ok(Some(self.page));
            }
            if self.copied != 0
                || self.destination != 0
                || self.bytes == 0
                || !self.file_offset.is_multiple_of(PAGE_SIZE)
                || self.bytes
                    != self
                        .identity
                        .bytes
                        .saturating_sub(self.file_offset)
                        .min(PAGE_SIZE) as usize
            {
                return Err(super::Error::Invalid.into());
            }
            let status = source
                .poll_file_page_at(self.file_offset, &mut self.staging[..self.bytes])
                .map_err(Error::Source)?;
            if source.identity() != self.identity {
                return Err(Error::Changed);
            }
            if status == ReadStatus::Pending {
                return Ok(None);
            }
            self.copied = self.bytes;
            self.complete = true;
            Ok(Some(self.page))
        })();
        if result.is_err() {
            self.staging.fill(0);
            self.failed = true;
            self.complete = false;
        }
        result
    }

    pub fn poll_step(&mut self, source: &mut impl AsyncSource) -> Result<Option<Page>, Error> {
        // This temporary borrows the owned buffer only for this call. Its
        // ordinary Drop must not clear a still-pending owned continuation;
        // OwnedPageRead remains responsible for clearing on error or drop.
        let mut read = core::mem::ManuallyDrop::new(PageRead {
            staging: &mut self.staging,
            identity: self.identity,
            page: self.page,
            file_offset: self.file_offset,
            destination: self.destination,
            bytes: self.bytes,
            copied: self.copied,
            failed: self.failed,
            complete: self.complete,
        });
        let result = read.poll_step(source);
        self.copied = read.copied;
        self.failed = read.failed;
        self.complete = read.complete;
        result
    }
}

impl Drop for OwnedPageRead {
    fn drop(&mut self) {
        self.staging.fill(0);
    }
}

#[derive(Clone, Copy)]
struct MetadataRecord {
    offset: u64,
    start: usize,
    bytes: usize,
}

/// Bounded asynchronous metadata acquisition. The parser is replayed only
/// against already authenticated cached bytes; a missing range schedules one
/// real source read. The pending range is retained until the original native
/// request completes. This avoids carrying an EL1 stack across a FILE wait.
///
/// Cache limits are explicit admission limits, independent of the parser's
/// 64-KiB total metadata bound. One instance can be reused serially for a
/// runtime's objects. Its bytes remain content evidence, never FILE authority.
pub struct MetadataRead<P, const BYTES: usize = 8192, const READS: usize = 64> {
    identity: Identity,
    abi: ImageAbi,
    profile: P,
    bias: u64,
    role: DynamicRole,
    bytes: [u8; BYTES],
    records: [Option<MetadataRecord>; READS],
    used: usize,
    count: usize,
    pending: Option<MetadataRecord>,
    failed: bool,
    complete: bool,
}

impl<P: Copy + Into<Region>, const BYTES: usize, const READS: usize> MetadataRead<P, BYTES, READS> {
    pub fn executable(identity: Identity, abi: ImageAbi, profile: P, bias: u64) -> Self {
        Self::new(identity, abi, profile, bias, DynamicRole::Executable)
    }

    pub fn interpreter(identity: Identity, abi: ImageAbi, profile: P, bias: u64) -> Self {
        Self::new(identity, abi, profile, bias, DynamicRole::Interpreter)
    }

    /// A library may carry a PT_INTERP for its separate executable form (for
    /// example glibc). Its path is validated but grants no interpreter launch.
    pub fn library(identity: Identity, abi: ImageAbi, profile: P, bias: u64) -> Self {
        Self::new(identity, abi, profile, bias, DynamicRole::Library)
    }

    fn new(identity: Identity, abi: ImageAbi, profile: P, bias: u64, role: DynamicRole) -> Self {
        Self {
            identity,
            abi,
            profile,
            bias,
            role,
            bytes: [0; BYTES],
            records: [None; READS],
            used: 0,
            count: 0,
            pending: None,
            failed: false,
            complete: false,
        }
    }

    pub fn poll(&mut self, source: &mut impl AsyncSource) -> Result<Option<Plan<P>>, Error> {
        let result = self.poll_inner(source);
        if result.is_err() {
            self.bytes.fill(0);
            self.records.fill(None);
            self.pending = None;
            self.failed = true;
        }
        result
    }

    fn poll_inner(&mut self, source: &mut impl AsyncSource) -> Result<Option<Plan<P>>, Error> {
        if self.failed || self.complete || source.identity() != self.identity {
            return Err(Error::Changed);
        }
        if let Some(request) = self.pending {
            let status = source
                .poll_read_exact_at(
                    request.offset,
                    &mut self.bytes[request.start..request.start + request.bytes],
                )
                .map_err(Error::Source)?;
            if source.identity() != self.identity {
                return Err(Error::Changed);
            }
            if status == ReadStatus::Pending {
                return Ok(None);
            }
            self.records[self.count] = Some(request);
            self.count += 1;
            self.used += request.bytes;
            self.pending = None;
        }
        let mut replay = MetadataReplay {
            identity: self.identity,
            bytes: &self.bytes,
            records: &self.records[..self.count],
            missing: None,
        };
        let parsed = parse(&mut replay, self.abi, self.profile, self.bias, self.role);
        if source.identity() != self.identity {
            return Err(Error::Changed);
        }
        match (parsed, replay.missing) {
            (Ok(plan), None) => {
                self.complete = true;
                Ok(Some(plan))
            }
            (Err(Error::Source(ReadError::Unavailable)), Some((offset, bytes))) => {
                let end = self.used.checked_add(bytes).ok_or(Error::MetadataLimit)?;
                if bytes == 0
                    || bytes > READ_BYTES
                    || end > BYTES
                    || end > MAX_METADATA_BYTES
                    || self.count == READS
                {
                    return Err(Error::MetadataLimit);
                }
                self.pending = Some(MetadataRecord {
                    offset,
                    start: self.used,
                    bytes,
                });
                Ok(None)
            }
            (Err(error), _) => Err(error),
            _ => Err(super::Error::Invalid.into()),
        }
    }
}

impl<P, const BYTES: usize, const READS: usize> Drop for MetadataRead<P, BYTES, READS> {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

struct MetadataReplay<'a> {
    identity: Identity,
    bytes: &'a [u8],
    records: &'a [Option<MetadataRecord>],
    missing: Option<(u64, usize)>,
}

impl Source for MetadataReplay<'_> {
    fn identity(&self) -> Identity {
        self.identity
    }
    fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ReadError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(ReadError::Denied)?;
        for record in self.records.iter().flatten() {
            if offset >= record.offset && end <= record.offset + record.bytes as u64 {
                let start = record.start + (offset - record.offset) as usize;
                out.copy_from_slice(&self.bytes[start..start + out.len()]);
                return Ok(());
            }
        }
        self.missing = Some((offset, out.len()));
        Err(ReadError::Unavailable)
    }
}

struct Input<'a, S> {
    source: &'a mut S,
    identity: Identity,
    used: usize,
}

impl<S: Source> Input<'_, S> {
    fn range(&self, offset: u64, bytes: u64) -> Result<(), Error> {
        if offset
            .checked_add(bytes)
            .is_none_or(|end| end > self.identity.bytes)
        {
            return Err(super::Error::Bounds.into());
        }
        Ok(())
    }
    fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        self.range(offset, out.len() as u64)?;
        let end = self
            .used
            .checked_add(out.len())
            .ok_or(Error::MetadataLimit)?;
        if end > MAX_METADATA_BYTES {
            return Err(Error::MetadataLimit);
        }
        if self.source.identity() != self.identity {
            return Err(Error::Changed);
        }
        for (i, chunk) in out.chunks_mut(READ_BYTES).enumerate() {
            self.source
                .read_exact_at(offset + (i * READ_BYTES) as u64, chunk)
                .map_err(Error::Source)?;
            if self.source.identity() != self.identity {
                return Err(Error::Changed);
            }
        }
        self.used = end;
        Ok(())
    }
    fn notes(&mut self, h: Header, property: Option<u64>) -> Result<(), Error> {
        self.range(h.offset, h.files)?;
        let mut at = 0u64;
        let mut records = 0;
        while at < h.files {
            records += 1;
            if records > MAX_NOTE_RECORDS {
                return Err(Error::MetadataLimit);
            }
            if at.checked_add(12).is_none_or(|end| end > h.files) {
                return Err(super::Error::Bounds.into());
            }
            let mut raw = [0; 12];
            self.read(h.offset + at, &mut raw)?;
            let names = u64::from(word(&raw, 0)?);
            let descs = u64::from(word(&raw, 4)?);
            let name = at + 12;
            let name_end = name.checked_add(names).ok_or(super::Error::Bounds)?;
            let next = name_end
                .checked_add(3)
                .map(|n| n & !3)
                .and_then(|n| n.checked_add(descs))
                .and_then(|n| n.checked_add(3))
                .map(|n| n & !3)
                .ok_or(super::Error::Bounds)?;
            if next > h.files {
                return Err(super::Error::Bounds.into());
            }
            if word(&raw, 8)? == 5 && names == 4 {
                let mut label = [0; 4];
                self.read(h.offset + name, &mut label)?;
                if label == *b"GNU\0" && Some(h.offset + at) != property {
                    return Err(super::Error::Unsupported.into());
                }
            }
            at = next;
        }
        Ok(())
    }
}

pub fn parse_dynamic_executable<P: Copy + Into<Region>>(
    source: &mut impl Source,
    abi: ImageAbi,
    profile: P,
    bias: u64,
) -> Result<Plan<P>, Error> {
    parse(source, abi, profile, bias, DynamicRole::Executable)
}

pub fn parse_interpreter<P: Copy + Into<Region>>(
    source: &mut impl Source,
    abi: ImageAbi,
    profile: P,
    bias: u64,
) -> Result<Plan<P>, Error> {
    parse(source, abi, profile, bias, DynamicRole::Interpreter)
}

/// Parse an approved ET_DYN library. Unlike the actual interpreter, a library
/// may also contain a validated PT_INTERP for its independently executable
/// form. This does not cause that interpreter to run when the DSO is mapped.
pub fn parse_shared_library<P: Copy + Into<Region>>(
    source: &mut impl Source,
    abi: ImageAbi,
    profile: P,
    bias: u64,
) -> Result<Plan<P>, Error> {
    parse(source, abi, profile, bias, DynamicRole::Library)
}

fn parse<P: Copy + Into<Region>>(
    source: &mut impl Source,
    abi: ImageAbi,
    profile: P,
    bias: u64,
    role: DynamicRole,
) -> Result<Plan<P>, Error> {
    let identity = source.identity();
    if identity.digest == [0; 32] || identity.generation == 0 || identity.bytes < 64 {
        return Err(super::Error::Invalid.into());
    }
    let mut input = Input {
        source,
        identity,
        used: 0,
    };
    let window = profile.into();
    let end = window
        .address
        .checked_add(window.size)
        .ok_or(super::Error::Bounds)?;
    if window.address == 0 || window.size == 0 {
        return Err(super::Error::Bounds.into());
    }
    if !window.address.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE) {
        return Err(super::Error::Alignment.into());
    }
    let mut elf = [0; 64];
    input.read(0, &mut elf)?;
    let image_type = u16::from_le_bytes(number(&elf, 16)?);
    if &elf[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(elf[7], 0 | 3)
        || elf[8] != 0
        || elf[9..16].iter().any(|b| *b != 0)
        || !matches!(image_type, 2 | 3)
        || u16::from_le_bytes(number(&elf, 18)?) != abi.machine()
        || word(&elf, 20)? != 1
        || word(&elf, 48)? != 0
        || u16::from_le_bytes(number(&elf, 52)?) != 64
        || u16::from_le_bytes(number(&elf, 54)?) != 56
    {
        return Err(super::Error::Invalid.into());
    }
    match (role, image_type) {
        (DynamicRole::Executable, 2) if bias != 0 => return Err(super::Error::Invalid.into()),
        (DynamicRole::Executable, 2 | 3) | (DynamicRole::Interpreter | DynamicRole::Library, 3) => {
        }
        _ => return Err(super::Error::Invalid.into()),
    }
    if image_type == 3 && (bias == 0 || !bias.is_multiple_of(PAGE_SIZE)) {
        return Err(super::Error::Alignment.into());
    }
    let raw_entry = wide(&elf, 24)?;
    // Ordinary shared libraries have no process entry point. Preserve zero
    // rather than manufacturing a PC at the (often read-only) ELF header.
    let no_entry = matches!(role, DynamicRole::Library) && raw_entry == 0;
    let entry = if no_entry {
        0
    } else {
        raw_entry.checked_add(bias).ok_or(super::Error::Bounds)?
    };
    let offset = wide(&elf, 32)?;
    let phnum = u16::from_le_bytes(number(&elf, 56)?);
    if phnum == 0 || usize::from(phnum) > MAX_HEADERS || offset < 64 || offset % 8 != 0 {
        return Err(super::Error::Headers.into());
    }
    let mut header_bytes = [0; MAX_HEADERS * 56];
    let headers = &mut header_bytes[..usize::from(phnum) * 56];
    input.read(offset, headers)?;
    let mut property = None;
    for raw in headers.chunks_exact(56) {
        let h = Header::parse(raw)?;
        if h.kind != 0x6474_e553 {
            continue;
        }
        if abi != ImageAbi::Aarch64 {
            return Err(super::Error::Unsupported.into());
        }
        if property.is_some()
            || h.flags != 4
            || h.alignment != 8
            || !h.offset.is_multiple_of(8)
            || !h.address.is_multiple_of(8)
            || h.files != h.memory
        {
            return Err(super::Error::Headers.into());
        }
        if h.files != 32 {
            return Err(super::Error::Unsupported.into());
        }
        let mut note = [0; 32];
        input.read(h.offset, &mut note)?;
        if word(&note, 0)? != 4
            || word(&note, 4)? != 16
            || word(&note, 8)? != 5
            || &note[12..16] != b"GNU\0"
            || word(&note, 16)? != 0xc000_0000
            || word(&note, 20)? != 4
            || word(&note, 28)? != 0
            || word(&note, 24)? & !3 != 0
        {
            return Err(super::Error::Unsupported.into());
        }
        property = Some((h, word(&note, 24)?));
    }
    let mut plan = Plan {
        abi,
        profile,
        entry,
        phdr_address: 0,
        phnum,
        relro: None,
        stack_size_hint: 0,
        aarch64_feature_1_and: property.map(|(_, bits)| bits),
        load_bias: bias,
        identity,
        loads: [None; MAX_LOADS],
        tls: None,
        interp: [0; MAX_INTERP_PATH],
        interp_len: 0,
        metadata_bytes: 0,
    };
    let (mut count, mut phdr, mut tls, mut relro, mut dynamic, mut unwind) =
        (0, None, None, None, None, None);
    let (mut interp_seen, mut stack_seen) = (false, false);
    for raw in headers.chunks_exact(56) {
        let h = Header::parse(raw)?;
        match h.kind {
            0 => {}
            1 => {
                if count == MAX_LOADS {
                    return Err(super::Error::Limit.into());
                }
                if !matches!(h.flags, 4..=6) {
                    return Err(super::Error::Permissions.into());
                }
                if !biased_aligned(h, bias) || h.address % PAGE_SIZE != h.offset % PAGE_SIZE {
                    return Err(super::Error::Alignment.into());
                }
                let address = h.address.checked_add(bias).ok_or(super::Error::Bounds)?;
                let load_end = address.checked_add(h.memory).ok_or(super::Error::Bounds)?;
                if h.memory == 0 || h.files > h.memory || address < window.address || load_end > end
                {
                    return Err(super::Error::Bounds.into());
                }
                let first = address & !(PAGE_SIZE - 1);
                let last = load_end.next_multiple_of(PAGE_SIZE);
                if plan.loads().any(|old| {
                    first < (old.address + old.memory_size).next_multiple_of(PAGE_SIZE)
                        && old.address & !(PAGE_SIZE - 1) < last
                }) {
                    return Err(super::Error::Overlap.into());
                }
                input.range(h.offset, h.files)?;
                plan.loads[count] = Some(Load {
                    address,
                    file_offset: h.offset,
                    file_bytes: h.files,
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
                    return Err(super::Error::Headers.into());
                }
            }
            3 => {
                if matches!(role, DynamicRole::Interpreter) || interp_seen {
                    return Err(super::Error::Invalid.into());
                }
                interp_seen = true;
                if !matches!(h.flags, 0 | 4) || h.files == 0 || h.files != h.memory || !h.aligned()
                {
                    return Err(super::Error::Invalid.into());
                }
                // The path has a fixed owned buffer. Extra NUL padding is read
                // and checked in bounded chunks, rather than silently ignored.
                input.range(h.offset, h.files)?;
                if h.files > MAX_METADATA_BYTES as u64 {
                    return Err(Error::MetadataLimit);
                }
                let mut path = [0; MAX_INTERP_PATH + 1];
                let n = usize::try_from(h.files.min(path.len() as u64)).unwrap();
                input.read(h.offset, &mut path[..n])?;
                let bytes = validate_interp_path(&path[..n])?;
                plan.interp[..bytes.len()].copy_from_slice(bytes);
                plan.interp_len = bytes.len();
                let mut cursor = n as u64;
                let mut padding = [0; READ_BYTES];
                while cursor < h.files {
                    let count = (h.files - cursor).min(READ_BYTES as u64) as usize;
                    input.read(h.offset + cursor, &mut padding[..count])?;
                    if padding[..count].iter().any(|b| *b != 0) {
                        return Err(super::Error::Invalid.into());
                    }
                    cursor += count as u64;
                }
            }
            4 => input.notes(h, property.map(|(p, _)| p.offset))?,
            6 => {
                if phdr.replace(h).is_some() {
                    return Err(super::Error::Headers.into());
                }
            }
            7 => {
                if tls.replace(h).is_some() {
                    return Err(super::Error::Tls.into());
                }
            }
            0x6474_e550 => {
                if unwind.replace(h).is_some() {
                    return Err(super::Error::Headers.into());
                }
            }
            0x6474_e551 => {
                if stack_seen || h.flags & !6 != 0 || h.files != 0 || !h.aligned() {
                    return Err(super::Error::Permissions.into());
                }
                stack_seen = true;
                plan.stack_size_hint = h.memory;
            }
            0x6474_e552 => {
                if relro.replace(h).is_some() {
                    return Err(super::Error::Invalid.into());
                }
            }
            0x6474_e553 => {}
            _ => return Err(super::Error::Unsupported.into()),
        }
    }
    if let Some((h, _)) = property {
        let mapped = Header {
            address: h.address.checked_add(bias).ok_or(super::Error::Bounds)?,
            ..h
        };
        if !plan
            .loads()
            .any(|load| !load.permissions.write && load.file_matches(mapped))
        {
            return Err(super::Error::Headers.into());
        }
    }
    if !no_entry
        && (!entry.is_multiple_of(abi.entry_alignment())
            || !plan.loads().any(|load| {
                load.permissions.execute
                    && entry >= load.address
                    && entry
                        .checked_add(abi.entry_alignment())
                        .is_some_and(|end| end <= load.address + load.file_bytes)
            }))
    {
        return Err(super::Error::Entry.into());
    }
    let phdr_address = plan
        .loads()
        .find_map(|load| {
            let delta = offset.checked_sub(load.file_offset)?;
            (delta.checked_add(headers.len() as u64)? <= load.file_bytes)
                .then(|| load.address + delta)
        })
        .ok_or(super::Error::Headers)?;
    plan.phdr_address = phdr_address;
    if let Some(h) = phdr {
        if h.flags != 4
            || !biased_aligned(h, bias)
            || h.offset != offset
            || h.address.checked_add(bias) != Some(plan.phdr_address)
            || h.files != headers.len() as u64
            || h.memory != h.files
        {
            return Err(super::Error::Headers.into());
        }
    }
    let h = dynamic.ok_or(super::Error::Invalid)?;
    let mapped = Header {
        address: h.address.checked_add(bias).ok_or(super::Error::Bounds)?,
        ..h
    };
    if !matches!(h.flags, 4 | 6)
        || h.files == 0
        || h.files > h.memory
        || !biased_aligned(h, bias)
        || !plan.loads().any(|load| load.file_matches(mapped))
    {
        return Err(super::Error::Headers.into());
    }
    input.range(h.offset, h.files)?;
    if matches!(role, DynamicRole::Executable) && !interp_seen {
        return Err(super::Error::Invalid.into());
    }
    if let Some(h) = tls {
        let address = h.address.checked_add(bias).ok_or(super::Error::Bounds)?;
        if !matches!(h.flags, 4 | 6)
            || h.files > h.memory
            || h.memory > window.size
            || !biased_aligned(h, bias)
            || address < window.address
            || address >= end
            || address
                .checked_add(h.memory)
                .is_none_or(|finish| finish > end)
            || (h.files != 0
                && !plan.loads().any(|load| {
                    load.file_matches(Header {
                        address,
                        memory: h.files,
                        ..h
                    })
                }))
        {
            return Err(super::Error::Tls.into());
        }
        input.range(h.offset, h.files)?;
        plan.tls = Some(Tls {
            address,
            file_offset: h.offset,
            file_bytes: h.files,
            memory_size: h.memory,
            alignment: h.alignment.max(1),
        });
    }
    if let Some(h) = unwind {
        let mapped = Header {
            address: h.address.checked_add(bias).ok_or(super::Error::Bounds)?,
            ..h
        };
        if h.flags != 4
            || !biased_aligned(h, bias)
            || h.files == 0
            || h.files != h.memory
            || !plan.loads().any(|load| load.file_matches(mapped))
        {
            return Err(super::Error::Headers.into());
        }
        input.range(h.offset, h.files)?;
    }
    if let Some(h) = relro {
        let address = h.address.checked_add(bias).ok_or(super::Error::Bounds)?;
        if h.flags & !6 != 0
            || h.files > h.memory
            || h.memory == 0
            || !plan
                .loads()
                .any(|load| load.permissions.write && load.covered(address, h.memory))
        {
            return Err(super::Error::Permissions.into());
        }
        input.range(h.offset, h.files)?;
        plan.relro = Some(Region {
            address,
            size: h.memory,
        });
    }
    if input.source.identity() != identity {
        return Err(Error::Changed);
    }
    plan.metadata_bytes = input.used;
    Ok(plan)
}
