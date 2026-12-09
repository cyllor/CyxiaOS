//! Bounded AArch64 Linux VM candidate, not process or object authorization.
//!
//! The protected process binding must select Linux before calling this decoder.
//! The separately signed Linux-process trial may install that binding only
//! through its native loader/registration owner; default builds do not enroll it.
//! A validated call grants no native capability, physical page or executable
//! mapping: the native VM owner rechecks its space, admission and budgets.
//! Anonymous/private, anonymous/shared and descriptor-backed requests retain
//! distinct backing information. Descriptors are lookup keys, never native
//! capabilities. The native owner resolves only explicitly imported snapshots
//! and shared objects, and controls real PTE/TLB completion. Destructive
//! MAP_FIXED, unlisted flags and executable mappings remain unsupported.

use core::ops::Range;

pub const PAGE_BYTES: u64 = 4096;
const SVC64: u64 = 0x5600_0000;
const MMAP: u64 = 222;
const MPROTECT: u64 = 226;
const MUNMAP: u64 = 215;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Error {
    Permission = -1,
    Again = -11,
    NoMemory = -12,
    Access = -13,
    Fault = -14,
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

/// Backing selection from untrusted registers. It carries no native authority.
/// File identity, rights, current authorization and bytes are resolved only
/// from the protected process owner's imported descriptor table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backing {
    Anonymous,
    AnonymousShared,
    File { fd: u32, offset: u64, shared: bool },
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
}
