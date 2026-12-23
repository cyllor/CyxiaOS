//! Bounded AArch64 Linux VM candidate, not process or object authorization.
//!
//! The protected process binding must select Linux before calling this decoder.
//! Default builds provide this decoder. Only the registration owner of a
//! separately signed Linux package can install the required binding.
//! A validated call grants no native capability, physical page or executable
//! mapping: the native VM owner rechecks its space, admission and budgets.
//! Anonymous/private, anonymous/shared and descriptor-backed requests retain
//! distinct backing information. Descriptors are lookup keys, never native
//! capabilities. The native owner resolves only explicitly imported snapshots
//! and shared objects, and controls real PTE/TLB completion. Destructive
//! MAP_FIXED, unlisted flags and executable mappings remain unsupported.
//!
//! LAC flag classification, FileExtent and CowPromises are separate bounded
//! contracts retained for later runtime integration. They do not widen this
//! trial decoder, replace the native backing owner or install execution rights.

use core::ops::Range;

pub const PAGE_BYTES: u64 = 4096;
const SVC64: u64 = 0x5600_0000;
const FCNTL: u64 = 25;
const MMAP: u64 = 222;
const MPROTECT: u64 = 226;
const MUNMAP: u64 = 215;
#[cfg(feature = "v0303-browser-image-trial")]
pub const MADVISE: u64 = 233;
#[cfg(feature = "v0303-browser-image-trial")]
const MADV_DONTNEED: u64 = 4;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_SHARED_VALIDATE: u64 = 3;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_GROWSDOWN: u64 = 0x0100;
const MAP_DENYWRITE: u64 = 0x0800;
const MAP_EXECUTABLE: u64 = 0x1000;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_NONBLOCK: u64 = 0x10000;
const MAP_STACK: u64 = 0x20000;
const MAP_HUGETLB: u64 = 0x40000;
const MAP_SYNC: u64 = 0x80000;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

/// Linux arm64 `fcntl(2)` commands and memfd seal bits recognized by this
/// bounded shared-descriptor control slice. Other fcntl commands are not
/// decoded here and never become native operations.
pub const F_ADD_SEALS: u64 = 1033;
pub const F_GET_SEALS: u64 = 1034;
pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
/// Seals with reachable meaning in this VM. Shrink/grow have no size mutation
/// path here; they are recorded and reported, while a writable shared mapping
/// is the only current writer that F_SEAL_WRITE must exclude.
pub const F_SEAL_KNOWN: u32 = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

/// Every flag bit the frozen Linux mmap(2) surface recognizes. Bits outside
/// this set are "unknown": ignored for MAP_SHARED/MAP_PRIVATE, refused for
/// MAP_SHARED_VALIDATE.
const KNOWN_FLAGS: u64 = MAP_SHARED_VALIDATE
    | MAP_FIXED
    | MAP_ANONYMOUS
    | MAP_GROWSDOWN
    | MAP_DENYWRITE
    | MAP_EXECUTABLE
    | MAP_NORESERVE
    | MAP_POPULATE
    | MAP_NONBLOCK
    | MAP_STACK
    | MAP_HUGETLB
    | MAP_SYNC
    | MAP_FIXED_NOREPLACE;
/// Known bits whose semantics this candidate contract cannot honor. They fail
/// closed rather than being ignored, so classification never treats a
/// huge-page/growsdown/sync request as ordinary pages.
const UNSUPPORTED_SEMANTIC: u64 = MAP_GROWSDOWN | MAP_HUGETLB | MAP_SYNC;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Error {
    Permission = -1,
    Again = -11,
    NoMemory = -12,
    Access = -13,
    Fault = -14,
    Busy = -16,
    Exists = -17,
    Invalid = -22,
    NoSys = -38,
    NotSupported = -95,
    Stale = -116,
    Io = -5,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    None,
    Read,
    ReadWrite,
}

impl Protection {
    fn parse(value: u64) -> Result<Self, Error> {
        if value & !7 != 0 {
            return Err(Error::Invalid);
        }
        if value & 4 != 0 {
            // A Linux PROT_EXEC bit never installs native JIT authority.
            return Err(Error::Permission);
        }
        Ok(match value {
            0 => Self::None,
            1 => Self::Read,
            // AArch64 writable data pages are also readable.
            2 | 3 => Self::ReadWrite,
            _ => unreachable!(),
        })
    }

    pub const fn readable(self) -> bool {
        !matches!(self, Self::None)
    }

    pub const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// LAC candidate classification of Linux mmap type/flag bits. This is a
/// contract helper, not the process-trial decoder admission policy. The native
/// trial below retains its narrower explicitly listed flags; the helper alone
/// does not admit a mapping or enable a RuntimeBundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapClass {
    PrivateAnonymous { fixed_noreplace: bool },
    FilePrivate,
    Shared { validate: bool },
}

/// Classify mmap flags per the frozen Linux contract. Unknown bits are ignored
/// for MAP_SHARED/MAP_PRIVATE but refused (EOPNOTSUPP) for MAP_SHARED_VALIDATE.
/// Destructive MAP_FIXED (which takes precedence over MAP_FIXED_NOREPLACE) and
/// known semantic bits this slice cannot honor fail closed. A zero type is
/// EINVAL. This grants nothing; the owner still rechecks space and budgets.
pub fn classify_map_flags(flags: u64) -> Result<MapClass, Error> {
    let kind = flags & MAP_SHARED_VALIDATE;
    if kind == 0 {
        return Err(Error::Invalid);
    }
    if kind == MAP_SHARED_VALIDATE && flags & !KNOWN_FLAGS != 0 {
        // Linux refuses unknown MAP_SHARED_VALIDATE bits with EOPNOTSUPP.
        return Err(Error::NotSupported);
    }
    // MAP_SHARED/MAP_PRIVATE legally ignore unknown bits.
    let effective = flags & KNOWN_FLAGS;
    if effective & UNSUPPORTED_SEMANTIC != 0 {
        return Err(Error::NotSupported);
    }
    if effective & MAP_FIXED != 0 {
        // Destructive replacement is never served; MAP_FIXED wins over the
        // non-destructive NOREPLACE bit even when both are present.
        return Err(Error::NotSupported);
    }
    match kind {
        MAP_PRIVATE => {
            if effective & MAP_ANONYMOUS != 0 {
                Ok(MapClass::PrivateAnonymous {
                    fixed_noreplace: effective & MAP_FIXED_NOREPLACE != 0,
                })
            } else {
                Ok(MapClass::FilePrivate)
            }
        }
        MAP_SHARED => Ok(MapClass::Shared { validate: false }),
        MAP_SHARED_VALIDATE => Ok(MapClass::Shared { validate: true }),
        _ => unreachable!(),
    }
}

/// Backing selection from untrusted registers. It carries no native authority.
/// File identity, rights, current authorization and bytes are resolved only
/// from the protected process owner's imported descriptor table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backing {
    Anonymous,
    /// Internal native-owner allocation intent. Linux register decoding
    /// cannot produce this variant. JIT intent never grants execution.
    #[cfg(feature = "v0303-browser-runtime-trial")]
    ProcessPrivate {
        alignment: u64,
        jit: bool,
    },
    /// Non-executable dynamic loader alignment slack in the FILE window.
    #[cfg(feature = "v0303-browser-runtime-trial")]
    RuntimePadding,
    AnonymousShared,
    File {
        fd: u32,
        offset: u64,
        shared: bool,
    },
}

/// Normalized request data, not an admitted operation or replay key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Call {
    Mmap {
        hint: u64,
        length: u64,
        protection: Protection,
        fixed_noreplace: bool,
        backing: Backing,
    },
    Munmap {
        address: u64,
        length: u64,
    },
    Mprotect {
        address: u64,
        length: u64,
        protection: Protection,
    },
    /// Bounded `fcntl(2)` seal subcommand over an imported shared object.
    /// `None` is F_GET_SEALS; `Some(mask)` adds seals with F_ADD_SEALS. The
    /// descriptor is only a lookup key: holder, authority, object kind and
    /// outstanding writers are re-checked by the protected native owner.
    Seal {
        fd: u32,
        seals: Option<u32>,
    },
    /// Drop private backing but retain the reservation. Only the native
    /// Memory endpoint can request decommit and revoke access as well.
    #[cfg(feature = "v0303-browser-image-trial")]
    ReclaimPrivate {
        address: u64,
        length: u64,
        decommit: bool,
    },
}

fn rounded(length: u64) -> Result<u64, Error> {
    if length == 0 {
        return Err(Error::Invalid);
    }
    let length = length.checked_add(PAGE_BYTES - 1).ok_or(Error::NoMemory)? & !(PAGE_BYTES - 1);
    if length > i64::MAX as u64 {
        return Err(Error::NoMemory);
    }
    Ok(length)
}

fn range(address: u64, length: u64) -> Result<u64, Error> {
    if !address.is_multiple_of(PAGE_BYTES) {
        return Err(Error::Invalid);
    }
    let length = rounded(length)?;
    address.checked_add(length).ok_or(Error::Invalid)?;
    Ok(length)
}

/// Invoke only after the current protected process binding selected Linux.
/// Unsupported numbers are never interpreted as Native v3 or NativeOs.
pub fn decode_aarch64(esr: u64, regs: &[u64; 31]) -> Result<Call, Error> {
    if esr != SVC64 {
        return Err(Error::Invalid);
    }
    match regs[8] {
        MMAP => {
            let flags = regs[3];
            let kind = flags & 0xf;
            if !matches!(kind, MAP_PRIVATE | MAP_SHARED)
                || flags & !(MAP_SHARED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE) != 0
            {
                return Err(Error::NotSupported);
            }
            let fixed_noreplace = flags & MAP_FIXED_NOREPLACE != 0;
            if fixed_noreplace && (regs[0] == 0 || !regs[0].is_multiple_of(PAGE_BYTES)) {
                return Err(Error::Invalid);
            }
            let length = rounded(regs[1])?;
            let backing = if flags & MAP_ANONYMOUS != 0 {
                // Anonymous fd is ignored; no object is looked up. Keep the
                // bounded profile's explicit zero-offset contract.
                if regs[5] != 0 {
                    return Err(Error::Invalid);
                }
                if kind == MAP_SHARED {
                    Backing::AnonymousShared
                } else {
                    Backing::Anonymous
                }
            } else {
                let offset = regs[5];
                if regs[4] > i32::MAX as u64
                    || !offset.is_multiple_of(PAGE_BYTES)
                    || offset
                        .checked_add(length)
                        .is_none_or(|end| end > i64::MAX as u64)
                {
                    return Err(Error::Invalid);
                }
                Backing::File {
                    fd: regs[4] as u32,
                    offset,
                    shared: kind == MAP_SHARED,
                }
            };
            let hint = regs[0] & !(PAGE_BYTES - 1);
            if fixed_noreplace {
                hint.checked_add(length).ok_or(Error::Invalid)?;
            }
            Ok(Call::Mmap {
                hint,
                length,
                protection: Protection::parse(regs[2])?,
                fixed_noreplace,
                backing,
            })
        }
        MUNMAP => Ok(Call::Munmap {
            address: regs[0],
            length: range(regs[0], regs[1])?,
        }),
        FCNTL => {
            if regs[0] > i32::MAX as u64 {
                return Err(Error::Invalid);
            }
            let fd = regs[0] as u32;
            match regs[1] {
                F_GET_SEALS => Ok(Call::Seal { fd, seals: None }),
                F_ADD_SEALS => {
                    if regs[2] > u32::MAX as u64 {
                        return Err(Error::Invalid);
                    }
                    let seals = regs[2] as u32;
                    if seals & !F_SEAL_KNOWN != 0 {
                        // F_SEAL_FUTURE_WRITE/F_SEAL_EXEC and unknown bits are
                        // not silently treated as a classic seal request.
                        return Err(Error::NotSupported);
                    }
                    Ok(Call::Seal {
                        fd,
                        seals: Some(seals),
                    })
                }
                _ => Err(Error::NotSupported),
            }
        }
        #[cfg(feature = "v0303-browser-image-trial")]
        MADVISE => {
            if regs[2] != MADV_DONTNEED {
                return Err(Error::Invalid);
            }
            // A nonempty range must fit one live private data mapping.
            // The VM owner checks that and preserves the current permissions.
            Ok(Call::ReclaimPrivate {
                address: regs[0],
                length: range(regs[0], regs[1])?,
                decommit: false,
            })
        }
        MPROTECT => Ok(Call::Mprotect {
            address: regs[0],
            // Linux permits an aligned, empty mprotect range.
            length: if regs[1] == 0 && regs[0].is_multiple_of(PAGE_BYTES) {
                0
            } else {
                range(regs[0], regs[1])?
            },
            protection: Protection::parse(regs[2])?,
        }),
        _ => Err(Error::NoSys),
    }
}

/// Bounded file/truncation boundary for one mapping extent. Linux permits a
/// mapping to extend past EOF: the final partial file page is accessible and
/// zero-filled, while the first wholly-beyond-EOF page faults (SIGBUS). This
/// models that boundary for the file owner; it grants no mapping here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileExtent {
    offset: u64,
    mapped_bytes: u64,
    accessible_bytes: u64,
    bus_page: Option<u64>,
}

impl FileExtent {
    /// Validate a file mapping extent. `offset` must be page aligned and
    /// `length` is rounded up to a page. Mapping beyond EOF is legal; the
    /// returned boundary records where access would fault.
    pub fn new(file_len: u64, offset: u64, length: u64) -> Result<Self, Error> {
        if !offset.is_multiple_of(PAGE_BYTES) {
            return Err(Error::Invalid);
        }
        let mapped_bytes = rounded(length)?;
        offset.checked_add(mapped_bytes).ok_or(Error::Invalid)?;
        Ok(Self::within(file_len, offset, mapped_bytes))
    }

    fn within(file_len: u64, offset: u64, mapped_bytes: u64) -> Self {
        let available = file_len.saturating_sub(offset);
        let accessible_bytes = available.min(mapped_bytes);
        let accessible_pages = available.div_ceil(PAGE_BYTES);
        let mapped_pages = mapped_bytes / PAGE_BYTES;
        // The first page with no file byte at all faults; a partial final page
        // remains accessible and zero-filled.
        let bus_page = (accessible_pages < mapped_pages).then_some(accessible_pages);
        Self {
            offset,
            mapped_bytes,
            accessible_bytes,
            bus_page,
        }
    }

    /// Re-evaluate the same extent against a changed file length. Truncation
    /// shrinks the accessible boundary and can introduce a fault page; growth
    /// restores accessibility up to the original mapping length. The mapping
    /// extent itself never changes.
    pub fn revalidate(self, new_file_len: u64) -> Self {
        Self::within(new_file_len, self.offset, self.mapped_bytes)
    }

    pub const fn mapped_bytes(self) -> u64 {
        self.mapped_bytes
    }

    pub const fn accessible_bytes(self) -> u64 {
        self.accessible_bytes
    }

    /// First wholly-beyond-EOF page index within the mapping, if any. Access
    /// at or after this page must fault rather than return stale/zero data.
    pub const fn bus_page(self) -> Option<u64> {
        self.bus_page
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SharedObject {
    id: u64,
    generation: u64,
    pages: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WritePromise {
    subject: u64,
    object: u64,
    generation: u64,
    pages: u64,
}

/// Bounded COW write-commitment ledger. Shared physical pages are counted once
/// per backing object; each subject's potential private writes are a separate
/// promise. Admission is conservative: physical pages plus every outstanding
/// promise must fit the write quota, because no overcommit policy is proven.
/// Generation tags stop a reused object id from releasing a later commitment.
/// This is accounting only — it allocates no page and grants no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CowPromises<const N: usize> {
    limit: u64,
    objects: [Option<SharedObject>; N],
    promises: [Option<WritePromise>; N],
}

impl<const N: usize> CowPromises<N> {
    pub fn new(limit: u64) -> Result<Self, Error> {
        if N == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            limit,
            objects: [None; N],
            promises: [None; N],
        })
    }

    /// Shared physical occupancy, counted once per object regardless of how
    /// many subjects map it.
    pub fn physical_pages(&self) -> u64 {
        self.objects
            .iter()
            .flatten()
            .map(|object| object.pages)
            .sum()
    }

    /// Total outstanding private-write commitment, separate from physical.
    pub fn promise_pages(&self) -> u64 {
        self.promises
            .iter()
            .flatten()
            .map(|promise| promise.pages)
            .sum()
    }

    pub fn subject_promise_pages(&self, subject: u64) -> u64 {
        self.promises
            .iter()
            .flatten()
            .filter(|promise| promise.subject == subject)
            .map(|promise| promise.pages)
            .sum()
    }

    fn object(&self, id: u64) -> Option<&SharedObject> {
        self.objects.iter().flatten().find(|object| object.id == id)
    }

    /// Check the combined occupancy without overflowing even at u64::MAX.
    /// Successful admissions preserve the invariant that each public subtotal
    /// is representable, since all recorded page counts are nonnegative.
    fn check_admission(&self, added: u64) -> Result<(), Error> {
        let total = self
            .objects
            .iter()
            .flatten()
            .map(|object| object.pages)
            .chain(self.promises.iter().flatten().map(|promise| promise.pages))
            .try_fold(added, u64::checked_add)
            .ok_or(Error::NoMemory)?;
        if total > self.limit {
            return Err(Error::NoMemory);
        }
        Ok(())
    }

    /// Register shared physical backing once. Re-registering the same object
    /// generation with the same size is idempotent; a different size conflicts
    /// and a reused id under a new generation must release the old first.
    pub fn share(&mut self, id: u64, generation: u64, pages: u64) -> Result<(), Error> {
        if pages == 0 || generation == 0 {
            return Err(Error::Invalid);
        }
        if let Some(existing) = self.object(id) {
            return if existing.generation != generation {
                Err(Error::Exists)
            } else if existing.pages != pages {
                Err(Error::Invalid)
            } else {
                Ok(())
            };
        }
        self.check_admission(pages)?;
        let slot = self
            .objects
            .iter()
            .position(Option::is_none)
            .ok_or(Error::NoMemory)?;
        self.objects[slot] = Some(SharedObject {
            id,
            generation,
            pages,
        });
        Ok(())
    }

    /// Record a subject's potential private writes against a shared object.
    /// Conservative admission requires the whole write quota to cover physical
    /// pages plus every promise including this one; failure is atomic.
    pub fn promise(
        &mut self,
        subject: u64,
        id: u64,
        generation: u64,
        pages: u64,
    ) -> Result<(), Error> {
        if pages == 0 || subject == 0 {
            return Err(Error::Invalid);
        }
        let Some(object) = self.object(id) else {
            return Err(Error::Invalid);
        };
        if object.generation != generation {
            return Err(Error::Stale);
        }
        if let Some(existing) = self
            .promises
            .iter()
            .flatten()
            .find(|promise| promise.subject == subject && promise.object == id)
        {
            return if existing.generation != generation {
                Err(Error::Stale)
            } else if existing.pages != pages {
                Err(Error::Invalid)
            } else {
                Ok(())
            };
        }
        self.check_admission(pages)?;
        let slot = self
            .promises
            .iter()
            .position(Option::is_none)
            .ok_or(Error::NoMemory)?;
        self.promises[slot] = Some(WritePromise {
            subject,
            object: id,
            generation,
            pages,
        });
        Ok(())
    }

    /// A fork copies the parent's private-write commitments to the child
    /// without duplicating shared physical pages. Admission is conservative
    /// and the whole split is atomic: a denied fork leaves no child promise.
    pub fn fork(&mut self, parent: u64, child: u64) -> Result<(), Error> {
        if parent == 0 || child == 0 || parent == child {
            return Err(Error::Invalid);
        }
        // Stage only the bounded promise table. No live record is changed
        // while validating every parent commitment, child conflict, slot,
        // and checked aggregate. An identical child commitment is idempotent.
        let mut staged = self.promises;
        let mut added = 0u64;
        for inherited in self
            .promises
            .iter()
            .flatten()
            .filter(|p| p.subject == parent)
        {
            let object = self.object(inherited.object).ok_or(Error::Invalid)?;
            if object.generation != inherited.generation {
                return Err(Error::Stale);
            }
            if let Some(existing) = staged
                .iter()
                .flatten()
                .find(|p| p.subject == child && p.object == inherited.object)
            {
                if existing.generation != inherited.generation {
                    return Err(Error::Stale);
                }
                if existing.pages != inherited.pages {
                    return Err(Error::Invalid);
                }
                continue;
            }
            let slot = staged
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(Error::NoMemory)?;
            added = added.checked_add(inherited.pages).ok_or(Error::NoMemory)?;
            *slot = Some(WritePromise {
                subject: child,
                ..*inherited
            });
        }
        self.check_admission(added)?;
        // All fallible operations are complete. The exclusive &mut owner
        // publishes the entire promise table together.
        self.promises = staged;
        Ok(())
    }

    /// Release one subject's commitment. A generation mismatch is stale rather
    /// than silently removing a later promise on a reused object id.
    pub fn release_promise(
        &mut self,
        subject: u64,
        id: u64,
        generation: u64,
        pages: u64,
    ) -> Result<(), Error> {
        let Some(slot) = self
            .promises
            .iter()
            .position(|promise| promise.is_some_and(|p| p.subject == subject && p.object == id))
        else {
            return Err(Error::Invalid);
        };
        let promise = self.promises[slot].unwrap();
        if promise.generation != generation {
            return Err(Error::Stale);
        }
        if promise.pages != pages {
            return Err(Error::Invalid);
        }
        self.promises[slot] = None;
        Ok(())
    }

    /// Release shared physical backing only after every promise is gone, so a
    /// page still promised private writes is never freed underneath a subject.
    pub fn release_object(&mut self, id: u64, generation: u64) -> Result<(), Error> {
        if self
            .promises
            .iter()
            .flatten()
            .any(|promise| promise.object == id && promise.generation == generation)
        {
            return Err(Error::Again);
        }
        let Some(slot) = self
            .objects
            .iter()
            .position(|object| object.is_some_and(|o| o.id == id))
        else {
            return Err(Error::Invalid);
        };
        if self.objects[slot].unwrap().generation != generation {
            return Err(Error::Stale);
        }
        self.objects[slot] = None;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Span {
    start: u64,
    end: u64,
    protection: Protection,
}

/// Fixed-capacity protection intervals, independent of virtual page count.
/// The owner publishes a candidate only after checking current live extents and
/// every relevant hardware obligation. A successful edit is not a TLB receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions<const N: usize> {
    pages: u64,
    spans: [Option<Span>; N],
}

impl<const N: usize> Permissions<N> {
    pub fn new(pages: u64, protection: Protection) -> Result<Self, Error> {
        if pages == 0 || N == 0 {
            return Err(Error::Invalid);
        }
        let mut spans = [None; N];
        spans[0] = Some(Span {
            start: 0,
            end: pages,
            protection,
        });
        Ok(Self { pages, spans })
    }

    pub fn at(&self, page: u64) -> Option<Protection> {
        self.spans
            .iter()
            .flatten()
            .find_map(|span| (span.start <= page && page < span.end).then_some(span.protection))
    }

    /// Strongest permission of the remaining live extents. The owner answers
    /// whether each relative interval intersects any live reservation run.
    /// Work is bounded by N, even for a very large sparse virtual range.
    pub fn aggregate_in(&self, mut live: impl FnMut(Range<u64>) -> bool) -> Protection {
        let mut aggregate = Protection::None;
        for span in self.spans.iter().flatten() {
            if !live(span.start..span.end) {
                continue;
            }
            if span.protection.writable() {
                return Protection::ReadWrite;
            }
            if span.protection.readable() {
                aggregate = Protection::Read;
            }
        }
        aggregate
    }

    pub fn changed(&self, range: Range<u64>, protection: Protection) -> Result<Self, Error> {
        if range.start >= range.end || range.end > self.pages {
            return Err(Error::Invalid);
        }
        let mut next = Self {
            pages: self.pages,
            spans: [None; N],
        };
        let mut used = 0;
        let mut append = |span: Span| -> Result<(), Error> {
            if span.start == span.end {
                return Ok(());
            }
            if used != 0 {
                let previous = next.spans[used - 1].as_mut().unwrap();
                if previous.end == span.start && previous.protection == span.protection {
                    previous.end = span.end;
                    return Ok(());
                }
            }
            if used == N {
                return Err(Error::NoMemory);
            }
            next.spans[used] = Some(span);
            used += 1;
            Ok(())
        };
        for span in self.spans.iter().flatten().copied() {
            if span.end <= range.start || range.end <= span.start {
                append(span)?;
                continue;
            }
            append(Span {
                end: span.end.min(range.start).max(span.start),
                ..span
            })?;
            append(Span {
                start: span.start.max(range.start),
                end: span.end.min(range.end),
                protection,
            })?;
            append(Span {
                start: span.start.max(range.end).min(span.end),
                ..span
            })?;
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_permissions_scan_live_intervals_not_virtual_pages() {
        let huge = 1 << 36;
        let permissions = Permissions::<8>::new(huge, Protection::None)
            .unwrap()
            .changed(4..8, Protection::ReadWrite)
            .unwrap()
            .changed(huge - 1..huge, Protection::Read)
            .unwrap();
        let mut calls = 0;
        assert_eq!(
            permissions.aggregate_in(|range| {
                calls += 1;
                range.end > 8
            }),
            Protection::Read
        );
        assert!(calls <= 8);
        assert_eq!(permissions.aggregate_in(|_| true), Protection::ReadWrite);
        assert_eq!(permissions.aggregate_in(|_| false), Protection::None);
        // A live suffix intersects the writable span even if its first page
        // has already been unmapped. It must still prevent write sealing.
        assert_eq!(
            permissions.aggregate_in(|range| range.start < 8 && 7 < range.end),
            Protection::ReadWrite
        );
    }

    fn mmap() -> [u64; 31] {
        let mut regs = [0; 31];
        regs[1] = PAGE_BYTES;
        regs[2] = 3;
        regs[3] = MAP_PRIVATE | MAP_ANONYMOUS;
        regs[4] = u64::MAX;
        regs[8] = MMAP;
        regs
    }

    #[test]
    fn linux_numbers_do_not_fall_back_to_native() {
        for number in [0x40, 0x50, 9, 10, 11, u64::MAX] {
            let mut regs = mmap();
            regs[8] = number;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NoSys));
        }
    }

    #[test]
    fn exception_syndrome_and_native_immediates_are_rejected() {
        for esr in [0, SVC64 | 1, SVC64 ^ (1 << 25), 0x9600_004f] {
            assert_eq!(decode_aarch64(esr, &mmap()), Err(Error::Invalid));
        }
    }

    #[test]
    fn anonymous_map_rounds_length_and_advisory_hint() {
        let mut regs = mmap();
        regs[0] = 0x1234;
        regs[1] = PAGE_BYTES + 1;
        // fd is ignored for anonymous mappings, not resolved as a capability.
        regs[4] = 0x410;
        assert_eq!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mmap {
                hint: 0x1000,
                length: 2 * PAGE_BYTES,
                protection: Protection::ReadWrite,
                fixed_noreplace: false,
                backing: Backing::Anonymous,
            })
        );
    }

    #[test]
    fn file_private_and_shared_requests_reach_the_native_object_gate() {
        for flags in [1, MAP_PRIVATE] {
            let mut regs = mmap();
            regs[3] = flags;
            regs[4] = 7;
            regs[5] = 2 * PAGE_BYTES;
            assert!(matches!(decode_aarch64(SVC64, &regs), Ok(Call::Mmap {
                backing: Backing::File { fd: 7, offset, shared }, ..
            }) if offset == 2 * PAGE_BYTES && shared == (flags == MAP_SHARED)));
        }
    }

    #[test]
    fn anonymous_shared_is_a_distinct_native_object_request() {
        let mut regs = mmap();
        regs[3] = 1 | MAP_ANONYMOUS;
        assert!(matches!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mmap {
                backing: Backing::AnonymousShared,
                ..
            })
        ));
    }

    #[test]
    fn file_descriptor_and_offset_width_are_not_capability_casts() {
        let mut regs = mmap();
        regs[3] = MAP_PRIVATE;
        for fd in [u64::MAX, (i32::MAX as u64) + 1, (1u64 << 32) + 7] {
            regs[4] = fd;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        }
        regs[4] = 7;
        for offset in [1, PAGE_BYTES - 1, 1u64 << 63, u64::MAX - PAGE_BYTES + 1] {
            regs[5] = offset;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        }
    }

    #[test]
    fn exact_mapping_requires_a_nonzero_aligned_address() {
        let mut regs = mmap();
        regs[3] |= MAP_FIXED_NOREPLACE;
        for address in [0, 1, 0x1234, u64::MAX - PAGE_BYTES + 1] {
            regs[0] = address;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        }
        regs[0] = 0x2000;
        assert!(matches!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mmap {
                fixed_noreplace: true,
                ..
            })
        ));
    }

    #[test]
    fn no_execute_or_unlisted_semantics_from_linux_flags() {
        let mut regs = mmap();
        for protection in [4, 5, 6, 7] {
            regs[2] = protection;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Permission));
        }
        regs[2] = 8;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        regs[2] = 3;
        for flags in [0, 0x23, 0x32, 3, 0x22 | (1 << 14), u64::MAX] {
            regs[3] = flags;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        }
    }

    #[test]
    fn invalid_lengths_offsets_and_wrap_are_rejected() {
        let mut regs = mmap();
        regs[1] = 0;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        for length in [u64::MAX, i64::MAX as u64, 1 << 63] {
            regs[1] = length;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NoMemory));
        }
        regs = mmap();
        regs[5] = PAGE_BYTES;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        regs[5] = 0;
        regs[8] = MUNMAP;
        regs[0] = u64::MAX - PAGE_BYTES + 1;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
    }

    #[test]
    fn mprotect_and_munmap_keep_distinct_zero_length_rules() {
        let mut regs = mmap();
        regs[8] = MUNMAP;
        regs[1] = 0;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        regs[8] = MPROTECT;
        assert!(matches!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mprotect { length: 0, .. })
        ));
        regs[0] = 1;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
    }

    fn fcntl_seal() -> [u64; 31] {
        let mut regs = [0; 31];
        regs[0] = 4;
        regs[1] = F_GET_SEALS;
        regs[8] = FCNTL;
        regs
    }

    #[test]
    fn fcntl_seals_are_a_bounded_shared_descriptor_control() {
        let mut regs = fcntl_seal();
        // F_GET_SEALS ignores the unused third argument, like Linux.
        regs[2] = 0x1234;
        assert_eq!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Seal { fd: 4, seals: None })
        );
        regs[1] = F_ADD_SEALS;
        regs[2] = u64::from(F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE);
        assert_eq!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Seal {
                fd: 4,
                seals: Some(0x0f)
            })
        );
        regs[2] = 0;
        assert_eq!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Seal {
                fd: 4,
                seals: Some(0)
            })
        );
    }

    #[test]
    fn fcntl_seals_reject_unsupported_commands_seals_and_descriptor_widths() {
        let mut regs = fcntl_seal();
        regs[1] = 0; // F_DUPFD: not part of this bounded descriptor slice.
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        regs[1] = F_ADD_SEALS;
        regs[2] = 0x10; // Linux F_SEAL_FUTURE_WRITE is not honored here.
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        regs[2] = 0x20; // Linux F_SEAL_EXEC is not honored here.
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        regs[2] = 1 << 32;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        regs[2] = u64::from(F_SEAL_WRITE);
        regs[0] = i32::MAX as u64 + 1;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        regs[0] = u64::MAX;
        assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Invalid));
        // A recognized fcntl number with an unsupported command must not fall
        // through to a native or historical dispatcher.
        let mut foreign = fcntl_seal();
        foreign[1] = 1030; // F_DUPFD_CLOEXEC
        assert_eq!(decode_aarch64(SVC64, &foreign), Err(Error::NotSupported));
    }

    #[test]
    fn write_permissions_are_readable_on_this_arm64_profile() {
        let mut regs = mmap();
        regs[2] = 2;
        assert!(matches!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mmap {
                protection: Protection::ReadWrite,
                ..
            })
        ));
        assert!(!Protection::None.readable());
        assert!(!Protection::Read.writable());
    }

    #[test]
    fn sparse_permission_ranges_cover_large_reservations() {
        let pages = (256 << 30) / PAGE_BYTES;
        let original = Permissions::<8>::new(pages, Protection::None).unwrap();
        let next = original
            .changed(pages / 4..3 * pages / 4, Protection::ReadWrite)
            .unwrap();
        assert_eq!(original.at(pages / 2), Some(Protection::None));
        for page in [0, pages / 4 - 1, 3 * pages / 4, pages - 1] {
            assert_eq!(next.at(page), Some(Protection::None));
        }
        for page in [pages / 4, pages / 2, 3 * pages / 4 - 1] {
            assert_eq!(next.at(page), Some(Protection::ReadWrite));
        }
        assert_eq!(next.at(pages), None);
        assert!(core::mem::size_of_val(&next) < 512);
    }

    #[test]
    fn permission_split_capacity_failure_is_atomic() {
        let original = Permissions::<2>::new(8, Protection::None).unwrap();
        assert_eq!(
            original.changed(2..6, Protection::Read),
            Err(Error::NoMemory)
        );
        assert_eq!(original.at(3), Some(Protection::None));
        assert_eq!(
            original.changed(0..4, Protection::Read).unwrap().at(3),
            Some(Protection::Read)
        );
    }

    #[test]
    fn permission_updates_merge_equal_neighbors() {
        let original = Permissions::<3>::new(8, Protection::None).unwrap();
        let middle = original.changed(2..6, Protection::Read).unwrap();
        let left = middle.changed(0..2, Protection::Read).unwrap();
        let complete = left.changed(6..8, Protection::Read).unwrap();
        assert_eq!(complete.spans.iter().flatten().count(), 1);
        assert_eq!(complete, Permissions::new(8, Protection::Read).unwrap());
        assert_eq!(middle.changed(0..8, Protection::None).unwrap(), original);
    }

    #[test]
    fn permission_bounds_and_empty_capacity_reject() {
        assert_eq!(
            Permissions::<0>::new(8, Protection::None),
            Err(Error::Invalid)
        );
        assert_eq!(
            Permissions::<8>::new(0, Protection::None),
            Err(Error::Invalid)
        );
        let original = Permissions::<8>::new(8, Protection::None).unwrap();
        for range in [0..0, 4..3, 7..9, 0..u64::MAX] {
            assert_eq!(
                original.changed(range, Protection::Read),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn file_mapping_noreplace_preserves_backing_request() {
        let mut regs = mmap();
        regs[4] = 7;
        regs[0] = 0x2000;
        // File mappings now reach the native object gate. NOREPLACE must not
        // turn their descriptor/offset responsibility into anonymous backing.
        // Decoding still grants neither a capability nor a physical page.
        for fixed_noreplace in [false, true] {
            regs[3] = MAP_PRIVATE
                | if fixed_noreplace {
                    MAP_FIXED_NOREPLACE
                } else {
                    0
                };
            for offset in [0, PAGE_BYTES] {
                regs[5] = offset;
                assert!(matches!(
                    decode_aarch64(SVC64, &regs),
                    Ok(Call::Mmap {
                        backing: Backing::File {
                            fd: 7,
                            offset: actual,
                            shared: false,
                        },
                        fixed_noreplace: actual_fixed,
                        ..
                    }) if actual == offset && actual_fixed == fixed_noreplace
                ));
            }
        }
    }

    #[test]
    fn shared_validate_mappings_are_declined() {
        let mut regs = mmap();
        const MAP_SHARED_VALIDATE: u64 = 3;
        // MAP_SHARED has a bounded native object path; SHARED_VALIDATE is a
        // separate, unsupported flag contract and must still be refused.
        for anon in [0, MAP_ANONYMOUS] {
            regs[3] = MAP_SHARED_VALIDATE | anon;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        }
    }

    #[test]
    fn destructive_map_fixed_is_declined() {
        let mut regs = mmap();
        const MAP_FIXED: u64 = 0x10;
        regs[0] = 0x2000;
        // Destructive MAP_FIXED is refused even with private anonymous flags;
        // OR-ing MAP_FIXED_NOREPLACE does not make the pair non-destructive.
        for flags in [
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_FIXED_NOREPLACE,
        ] {
            regs[3] = flags;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        }
        // The non-destructive MAP_FIXED_NOREPLACE alone remains accepted.
        regs[3] = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
        assert!(matches!(
            decode_aarch64(SVC64, &regs),
            Ok(Call::Mmap {
                fixed_noreplace: true,
                ..
            })
        ));
    }

    #[test]
    fn executable_protection_is_declined_for_mmap_and_mprotect() {
        for protection in [4, 5, 6, 7] {
            let mut regs = mmap();
            regs[2] = protection;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Permission));
            regs[8] = MPROTECT;
            regs[0] = 0x2000;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Permission));
            // Even an aligned empty mprotect range must not carry PROT_EXEC.
            regs[1] = 0;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::Permission));
        }
    }
    #[test]
    fn shared_validate_unknown_bits_refuse_but_shared_ignores_them() {
        // The W06/W07 counterexample: the two shared types treat unknown bits
        // differently. classify must expose the distinct EOPNOTSUPP refusal.
        let unknown = 1 << 40;
        assert_eq!(
            classify_map_flags(MAP_SHARED_VALIDATE | MAP_ANONYMOUS | unknown),
            Err(Error::NotSupported)
        );
        assert_eq!(
            classify_map_flags(MAP_SHARED | MAP_ANONYMOUS | unknown),
            Ok(MapClass::Shared { validate: false })
        );
        assert_eq!(
            classify_map_flags(MAP_SHARED_VALIDATE | MAP_ANONYMOUS),
            Ok(MapClass::Shared { validate: true })
        );
        assert_eq!(
            classify_map_flags(MAP_PRIVATE | MAP_ANONYMOUS | unknown),
            Ok(MapClass::PrivateAnonymous {
                fixed_noreplace: false
            })
        );
        assert_eq!(classify_map_flags(MAP_PRIVATE), Ok(MapClass::FilePrivate));
        // A zero mapping type is EINVAL, not a silent default.
        assert_eq!(classify_map_flags(MAP_ANONYMOUS), Err(Error::Invalid));
    }

    #[test]
    fn known_semantic_bits_fail_closed_instead_of_being_ignored() {
        for bit in [MAP_GROWSDOWN, MAP_HUGETLB, MAP_SYNC] {
            assert_eq!(
                classify_map_flags(MAP_PRIVATE | MAP_ANONYMOUS | bit),
                Err(Error::NotSupported)
            );
            let mut regs = mmap();
            regs[3] = MAP_PRIVATE | MAP_ANONYMOUS | bit;
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        }
    }

    #[test]
    fn file_extent_zero_fills_partial_page_and_faults_wholly_beyond_eof() {
        // One partial final page is accessible and zero-filled.
        let extent = FileExtent::new(808, 0, PAGE_BYTES).unwrap();
        assert_eq!(extent.accessible_bytes(), 808);
        assert_eq!(extent.mapped_bytes(), PAGE_BYTES);
        assert_eq!(extent.bus_page(), None);
        // A second wholly-beyond-EOF page faults.
        let extent = FileExtent::new(808, 0, 2 * PAGE_BYTES).unwrap();
        assert_eq!(extent.accessible_bytes(), 808);
        assert_eq!(extent.bus_page(), Some(1));
        // A full first page plus a beyond page.
        let extent = FileExtent::new(PAGE_BYTES, 0, 2 * PAGE_BYTES).unwrap();
        assert_eq!(extent.accessible_bytes(), PAGE_BYTES);
        assert_eq!(extent.bus_page(), Some(1));
        // Offset at/after EOF: the very first mapped page faults.
        let extent = FileExtent::new(PAGE_BYTES, PAGE_BYTES, PAGE_BYTES).unwrap();
        assert_eq!(extent.accessible_bytes(), 0);
        assert_eq!(extent.bus_page(), Some(0));
        // Exact fit has no fault page.
        let extent = FileExtent::new(2 * PAGE_BYTES, 0, 2 * PAGE_BYTES).unwrap();
        assert_eq!(extent.accessible_bytes(), 2 * PAGE_BYTES);
        assert_eq!(extent.bus_page(), None);
    }

    #[test]
    fn file_extent_rejects_unaligned_offset_zero_length_and_wrap() {
        assert_eq!(FileExtent::new(4096, 1, 4096), Err(Error::Invalid));
        assert_eq!(FileExtent::new(4096, 0, 0), Err(Error::Invalid));
        assert_eq!(
            FileExtent::new(4096, u64::MAX - 4095, 4096),
            Err(Error::Invalid)
        );
        assert_eq!(FileExtent::new(4096, 0, u64::MAX), Err(Error::NoMemory));
    }

    #[test]
    fn file_truncation_shrinks_and_growth_restores_the_same_extent() {
        let extent = FileExtent::new(3 * PAGE_BYTES, 0, 3 * PAGE_BYTES).unwrap();
        assert_eq!(extent.bus_page(), None);
        // Truncate to one full page: pages 1 and 2 now fault.
        let truncated = extent.revalidate(PAGE_BYTES);
        assert_eq!(truncated.accessible_bytes(), PAGE_BYTES);
        assert_eq!(truncated.bus_page(), Some(1));
        assert_eq!(truncated.mapped_bytes(), 3 * PAGE_BYTES);
        // Truncate into the first page: a partial page remains, page 1 faults.
        let partial = extent.revalidate(808);
        assert_eq!(partial.accessible_bytes(), 808);
        assert_eq!(partial.bus_page(), Some(1));
        // Regrow restores accessibility up to the original mapping length.
        let regrown = partial.revalidate(3 * PAGE_BYTES);
        assert_eq!(regrown, extent);
        // Growth beyond the mapping never extends the mapped extent.
        let huge = partial.revalidate(u64::MAX);
        assert_eq!(huge.accessible_bytes(), 3 * PAGE_BYTES);
        assert_eq!(huge.bus_page(), None);
    }

    #[test]
    fn cow_fork_duplicate_at_full_quota_and_slots_is_idempotent() {
        let mut c = CowPromises::<2>::new(3).unwrap();
        c.share(10, 1, 1).unwrap();
        c.promise(1, 10, 1, 1).unwrap();
        c.promise(2, 10, 1, 1).unwrap();
        let before = c;
        assert_eq!(c.fork(1, 2), Ok(()));
        assert_eq!(c, before);
        assert_eq!(c.share(10, 1, 1), Ok(()));
        assert_eq!(c.promise(2, 10, 1, 1), Ok(()));
        assert_eq!(c, before);
    }

    #[test]
    fn cow_fork_existing_child_only_counts_missing_promises() {
        let mut c = CowPromises::<4>::new(15).unwrap();
        c.share(10, 1, 2).unwrap();
        c.share(20, 1, 3).unwrap();
        c.promise(1, 10, 1, 2).unwrap();
        c.promise(1, 20, 1, 3).unwrap();
        c.promise(2, 10, 1, 2).unwrap();
        c.fork(1, 2).unwrap();
        assert_eq!(c.physical_pages(), 5);
        assert_eq!(c.promise_pages(), 10);
        assert_eq!(c.subject_promise_pages(2), 5);
        let before = c;
        assert_eq!(c.fork(1, 2), Ok(()));
        assert_eq!(c, before);
        assert_eq!(c.fork(1, 3), Err(Error::NoMemory));
        assert_eq!(c, before);
    }

    #[test]
    fn cow_fork_late_conflict_preserves_every_record() {
        let mut c = CowPromises::<8>::new(100).unwrap();
        for id in [10, 20, 30] {
            c.share(id, 1, 4).unwrap();
            c.promise(1, id, 1, 2).unwrap();
        }
        c.promise(2, 30, 1, 1).unwrap();
        let before = c;
        assert_eq!(c.fork(1, 2), Err(Error::Invalid));
        assert_eq!(c, before);
    }

    #[test]
    fn cow_fork_late_slot_exhaustion_preserves_every_record() {
        let mut c = CowPromises::<3>::new(100).unwrap();
        c.share(10, 1, 4).unwrap();
        c.share(20, 1, 4).unwrap();
        c.promise(1, 10, 1, 2).unwrap();
        c.promise(1, 20, 1, 2).unwrap();
        let before = c;
        assert_eq!(c.fork(1, 2), Err(Error::NoMemory));
        assert_eq!(c, before);
    }

    #[test]
    fn cow_exact_maximum_and_overflow_denials_preserve_every_record() {
        let mut c = CowPromises::<8>::new(u64::MAX).unwrap();
        c.share(10, 1, u64::MAX - 3).unwrap();
        c.promise(1, 10, 1, 1).unwrap();
        c.promise(1, 20, 1, 1).unwrap_err();
        c.fork(1, 2).unwrap();
        c.promise(3, 10, 1, 1).unwrap();
        assert_eq!(c.physical_pages() + c.promise_pages(), u64::MAX);
        let before = c;
        assert_eq!(c.share(20, 1, 1), Err(Error::NoMemory));
        assert_eq!(c.promise(4, 10, 1, 1), Err(Error::NoMemory));
        assert_eq!(c.fork(1, 4), Err(Error::NoMemory));
        assert_eq!(c, before);
    }

    #[test]
    fn cow_physical_pages_count_once_and_promises_are_separate() {
        let mut cow = CowPromises::<4>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        // Re-sharing the same object generation/size is idempotent, not additive.
        cow.share(7, 1, 10).unwrap();
        assert_eq!(cow.physical_pages(), 10);
        cow.promise(100, 7, 1, 10).unwrap();
        cow.promise(200, 7, 1, 10).unwrap();
        // Two subjects map one 10-page object: physical stays 10, promises 20.
        assert_eq!(cow.physical_pages(), 10);
        assert_eq!(cow.promise_pages(), 20);
        assert_eq!(cow.subject_promise_pages(100), 10);
        assert_eq!(cow.subject_promise_pages(200), 10);
        // A conflicting size for the same generation is refused.
        assert_eq!(cow.share(7, 1, 11), Err(Error::Invalid));
        assert_eq!(cow.physical_pages(), 10);
    }

    #[test]
    fn cow_conservative_admission_rejects_overcommit_atomically() {
        let mut cow = CowPromises::<4>::new(20).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        // physical 10 + promise 10 = 20 already at quota; one more page denies.
        assert_eq!(cow.promise(200, 7, 1, 1), Err(Error::NoMemory));
        assert_eq!(cow.promise_pages(), 10);
        assert_eq!(cow.subject_promise_pages(200), 0);
        // Sharing more physical also respects the same write quota.
        assert_eq!(cow.share(8, 1, 1), Err(Error::NoMemory));
        assert_eq!(cow.physical_pages(), 10);
    }

    #[test]
    fn cow_fork_copies_promises_without_duplicating_physical() {
        let mut cow = CowPromises::<8>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        cow.fork(100, 200).unwrap();
        assert_eq!(cow.physical_pages(), 10, "fork must not duplicate physical");
        assert_eq!(cow.promise_pages(), 20);
        assert_eq!(cow.subject_promise_pages(200), 10);
        // A fork that would exceed the write quota is atomic.
        let mut tight = CowPromises::<8>::new(25).unwrap();
        tight.share(7, 1, 10).unwrap();
        tight.promise(100, 7, 1, 10).unwrap();
        assert_eq!(tight.fork(100, 200), Err(Error::NoMemory));
        assert_eq!(tight.subject_promise_pages(200), 0);
        assert_eq!(tight.promise_pages(), 10);
        assert_eq!(cow.fork(100, 100), Err(Error::Invalid));
    }

    #[test]
    fn cow_generation_reuse_and_release_ordering_are_guarded() {
        let mut cow = CowPromises::<4>::new(100).unwrap();
        cow.share(7, 1, 10).unwrap();
        cow.promise(100, 7, 1, 10).unwrap();
        // A reused object id under a new generation cannot silently replace.
        assert_eq!(cow.share(7, 2, 10), Err(Error::Exists));
        // A stale-generation promise/release is refused, not applied.
        assert_eq!(cow.promise(100, 7, 2, 10), Err(Error::Stale));
        assert_eq!(cow.release_promise(100, 7, 2, 10), Err(Error::Stale));
        assert_eq!(cow.release_object(7, 2), Err(Error::Stale));
        // The object cannot be freed while a promise still references it.
        assert_eq!(cow.release_object(7, 1), Err(Error::Again));
        cow.release_promise(100, 7, 1, 10).unwrap();
        assert_eq!(cow.promise_pages(), 0);
        cow.release_object(7, 1).unwrap();
        assert_eq!(cow.physical_pages(), 0);
        // Now the id can be reused under a fresh generation.
        cow.share(7, 2, 5).unwrap();
        assert_eq!(cow.physical_pages(), 5);
        assert_eq!(cow.release_promise(100, 7, 1, 10), Err(Error::Invalid));
        assert_eq!(cow.release_object(9, 1), Err(Error::Invalid));
    }

    #[test]
    fn cow_capacity_and_invalid_arguments_are_bounded() {
        assert_eq!(CowPromises::<0>::new(10), Err(Error::Invalid));
        let mut cow = CowPromises::<1>::new(100).unwrap();
        cow.share(7, 1, 1).unwrap();
        // Only one object slot: a second distinct object exhausts capacity.
        assert_eq!(cow.share(8, 1, 1), Err(Error::NoMemory));
        cow.promise(100, 7, 1, 1).unwrap();
        assert_eq!(cow.promise(200, 7, 1, 1), Err(Error::NoMemory));
        assert_eq!(cow.share(7, 0, 1), Err(Error::Invalid));
        assert_eq!(cow.share(7, 1, 0), Err(Error::Invalid));
        assert_eq!(cow.promise(0, 7, 1, 1), Err(Error::Invalid));
        assert_eq!(cow.promise(100, 9, 1, 1), Err(Error::Invalid));
    }

    #[test]
    fn candidate_classification_does_not_widen_process_trial_flags() {
        for hint in [
            MAP_STACK,
            MAP_NORESERVE,
            MAP_POPULATE,
            MAP_NONBLOCK,
            MAP_DENYWRITE,
            MAP_EXECUTABLE,
            1 << 40,
            1 << 63,
        ] {
            let flags = MAP_PRIVATE | MAP_ANONYMOUS | hint;
            assert_eq!(
                classify_map_flags(flags),
                Ok(MapClass::PrivateAnonymous {
                    fixed_noreplace: false
                })
            );
            let mut regs = mmap();
            regs[3] = flags;
            // Candidate classification is not runtime admission. Preserve the
            // separately bounded process trial's tested flag/Backing contract.
            assert_eq!(decode_aarch64(SVC64, &regs), Err(Error::NotSupported));
        }
    }

    #[test]
    fn candidate_classification_rejects_destructive_fixed() {
        for flags in [
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_FIXED_NOREPLACE,
        ] {
            assert_eq!(classify_map_flags(flags), Err(Error::NotSupported));
        }
    }
}
