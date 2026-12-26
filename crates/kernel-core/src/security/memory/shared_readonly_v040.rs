//! Candidate-only F03-D1 helper: an already-validated shared read-only page
//! set to the existing native `Mapping` shape.
//!
//! This is not a new ABI surface. The frozen v3 `MapOwned` entry accepts only
//! flags 1 (RO) / 2 (RW), its `page_set_cap` is hard-wired to the caller's
//! owned page set, and its `Mapping` has no version, map_generation or lease
//! field. No register identifies a shared object. This helper therefore only
//! translates facts a future owner-approved entry would already have
//! validated: one shared [`MappingLease`] plus its read-only page set. It
//! creates no page, PTE, TLB acknowledgement, ACL or charge.
//!
//! The kernel counterpart lives behind the default-off
//! `v040-f03-shared-ro-map-trial` feature in `task_vm.rs`. No caller uses it;
//! default `MapOwned` semantics are unchanged and the design stays Proposed /
//! NOT_RUN.

use super::super::linux_vm::Error;
use super::PAGE_SIZE;
use super::mapped_backing::MappingLease;

/// Same bound as the native `MAX_PAGES` owned page set. A shared page set
/// larger than this needs its own owner/budget decision first.
pub const SHARED_READ_ONLY_MAX_PAGES: usize = 8;

/// Frozen native v3 `MapOwned` flag values (`syscall_v3.rs:230-238`).
pub const MAP_OWNED_READ_ONLY: u64 = 1;
pub const MAP_OWNED_READ_WRITE: u64 = 2;

/// The five booleans of the native `Mapping` (task_vm.rs:150-162) and the
/// exact bit layout `mapping_storage.rs` uses for its stored mapping flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedReadOnlyShape {
    pub owned: bool,
    pub shared: bool,
    pub write: bool,
    pub execute: bool,
    pub present: bool,
}

impl SharedReadOnlyShape {
    /// A read-only alias of a shared immutable page: custody stays with the
    /// shared object (`owned == false`), the alias holds its own Mapping
    /// reference (`shared == true`), and it is never writable or executable.
    pub const ALIAS: Self = Self {
        owned: false,
        shared: true,
        write: false,
        execute: false,
        present: true,
    };

    /// Same layout as `StoredMapping`'s `flags`: bit0 owned, bit1 shared,
    /// bit2 write, bit3 execute, bit4 present.
    pub const fn stored_bits(self) -> u8 {
        self.owned as u8
            | ((self.shared as u8) << 1)
            | ((self.write as u8) << 2)
            | ((self.execute as u8) << 3)
            | ((self.present as u8) << 4)
    }
}

/// Validate the facts a native entry would already own and translate them to
/// the shared read-only `Mapping` shape.
///
/// `frames` are the page-set frame addresses (the `Frame.address` the existing
/// owned map validates). `flags` is the frozen `MapOwned` flag word. The
/// caller must still check the lease against its protected registry
/// (`Registry::check_protection`), authenticate the page set, version and ACL,
/// and hold the capability that made those facts trusted. This function
/// rechecks only shape, count, alignment, distinct frames and read-only /
/// shared consistency; it is not an authorization.
pub fn shared_read_only_alias(
    lease: MappingLease,
    flags: u64,
    frames: &[u64],
) -> Result<SharedReadOnlyShape, Error> {
    if flags != MAP_OWNED_READ_ONLY {
        return Err(if flags == MAP_OWNED_READ_WRITE {
            Error::Permission
        } else {
            Error::Invalid
        });
    }
    // The owned page set is exclusive by construction. Only a lease the
    // protected registry marked shared may become a shared alias.
    if !lease.shared() {
        return Err(Error::Permission);
    }
    if lease.lease_generation() == 0 {
        return Err(Error::Stale);
    }
    if !lease.offset().is_multiple_of(PAGE_SIZE) {
        return Err(Error::Invalid);
    }
    if frames.is_empty() || frames.len() > SHARED_READ_ONLY_MAX_PAGES {
        return Err(Error::Invalid);
    }
    if lease.length() != frames.len() as u64 * PAGE_SIZE {
        return Err(Error::Invalid);
    }
    for (index, address) in frames.iter().enumerate() {
        if *address == 0 || !address.is_multiple_of(PAGE_SIZE) {
            return Err(Error::Invalid);
        }
        if frames[..index].contains(address) {
            return Err(Error::Exists);
        }
    }
    Ok(SharedReadOnlyShape::ALIAS)
}
