//! Protected, finite file-snapshot/shared-object bindings for native VM.
//!
//! The native object owner imports these bindings only after authenticating
//! the holder and freezing the source identity/bytes or retaining the actual
//! shared FrameMeta handles. Nothing here creates a file capability, copies
//! bytes, owns physical frames, or certifies a TLB acknowledgement. The caller
//! serializes this registry with the same protected owner gate as its native
//! mapping operations. Metadata, leases and source custody consume its budget.
//!
//! A file snapshot supports private data mappings. A shared-memory binding
//! supports shared data mappings. Mutable files, writeback, private COW of a
//! mutable shared object and executable mappings are separate contracts.

use crate::control_plane::Identity;
use crate::security::linux_vm::{
    Error, F_SEAL_KNOWN, F_SEAL_SEAL, F_SEAL_WRITE, PAGE_BYTES, Protection,
};
use core::sync::atomic::{AtomicU64, Ordering};

static LAST_REGISTRY: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    FileSnapshot,
    SharedMemory,
}

/// Source facts supplied by a trusted native importer, never decoded from a
/// Linux fd, user-memory structure, role string or syscall register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectBinding {
    object: Identity,
    owner: Identity,
    holder: Identity,
    authority_generation: u64,
    byte_len: u64,
    kind: Kind,
    writable: bool,
}

impl ObjectBinding {
    fn new(
        object: Identity,
        owner: Identity,
        holder: Identity,
        authority_generation: u64,
        byte_len: u64,
        kind: Kind,
        writable: bool,
    ) -> Result<Self, Error> {
        if !object.valid()
            || !owner.valid()
            || !holder.valid()
            || authority_generation == 0
            || byte_len > i64::MAX as u64
            || (kind == Kind::SharedMemory
                && (byte_len == 0 || !byte_len.is_multiple_of(PAGE_BYTES)))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            object,
            owner,
            holder,
            authority_generation,
            byte_len,
            kind,
            writable,
        })
    }

    /// `private_write` permits writes to a separately charged native copy; it
    /// never grants write access to the source file or its frozen bytes.
    pub fn file_snapshot(
        object: Identity,
        owner: Identity,
        holder: Identity,
        authority_generation: u64,
        byte_len: u64,
        private_write: bool,
    ) -> Result<Self, Error> {
        Self::new(
            object,
            owner,
            holder,
            authority_generation,
            byte_len,
            Kind::FileSnapshot,
            private_write,
        )
    }

    /// All aliases must refer to the importer's same native shared page
    /// objects. This metadata must not be used to allocate a copy per mapping.
    pub fn shared_memory(
        object: Identity,
        owner: Identity,
        holder: Identity,
        authority_generation: u64,
        byte_len: u64,
        writable: bool,
    ) -> Result<Self, Error> {
        Self::new(
            object,
            owner,
            holder,
            authority_generation,
            byte_len,
            Kind::SharedMemory,
            writable,
        )
    }

    pub const fn object(self) -> Identity {
        self.object
    }

    pub const fn owner(self) -> Identity {
        self.owner
    }

    pub const fn holder(self) -> Identity {
        self.holder
    }

    pub const fn authority_generation(self) -> u64 {
        self.authority_generation
    }

    pub const fn byte_len(self) -> u64 {
        self.byte_len
    }

    pub const fn kind(self) -> Kind {
        self.kind
    }
}

/// A non-forgeable safe-Rust registry token. The native owner keeps this with
/// the region, including while its PTEs are inaccessible or awaiting TLB ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingLease {
    registry: u64,
    serial: u64,
    object: Identity,
    offset: u64,
    length: u64,
    shared: bool,
}

impl MappingLease {
    pub const fn object(self) -> Identity {
        self.object
    }

    pub const fn offset(self) -> u64 {
        self.offset
    }

    pub const fn length(self) -> u64 {
        self.length
    }

    pub const fn shared(self) -> bool {
        self.shared
    }

    /// Monotonic per-registry lease generation. A released or replaced
    /// mapping never inherits a prior generation, so an old token stays stale.
    pub const fn lease_generation(self) -> u64 {
        self.serial
    }
}

/// A page's native source identity and initialized byte count. For a snapshot
/// tail, the destination must be zeroed before copying `valid_bytes`; a page
/// wholly beyond EOF fails. Shared offsets identify the same physical page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageSource {
    pub object: Identity,
    pub kind: Kind,
    pub offset: u64,
    pub valid_bytes: u64,
}

#[derive(Clone, Copy)]
struct Object {
    binding: ObjectBinding,
    fd: Option<u32>,
    admission_open: bool,
    seals: u32,
}

#[derive(Clone, Copy)]
struct Mapping {
    lease: MappingLease,
    protection: Protection,
}

/// This registry holds local object custody and mapping obligations, not a
/// second physical allocator or capacity ledger. Operations scan at most the
/// fixed OBJECTS/MAPPINGS entries; no operation scales with virtual bytes.
pub struct Registry<const OBJECTS: usize, const MAPPINGS: usize> {
    instance: u64,
    objects: [Option<Object>; OBJECTS],
    mappings: [Option<Mapping>; MAPPINGS],
    last_serial: u64,
}

impl<const OBJECTS: usize, const MAPPINGS: usize> Default for Registry<OBJECTS, MAPPINGS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const OBJECTS: usize, const MAPPINGS: usize> Registry<OBJECTS, MAPPINGS> {
    pub fn new() -> Self {
        // A terminal exhausted identity never admits an import. It cannot
        // wrap and accept a token minted by a different registry instance.
        let instance = LAST_REGISTRY
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map(|old| old + 1)
            .unwrap_or(0);
        Self {
            instance,
            objects: [None; OBJECTS],
            mappings: [None; MAPPINGS],
            last_serial: 0,
        }
    }

    /// Called by the native importer while the process is stopped/unpublished.
    /// A closed descriptor may be reused, but its old object and leases remain.
    /// Duplicate object identities cannot create independent custody records.
    pub fn import(&mut self, fd: u32, binding: ObjectBinding) -> Result<(), Error> {
        if fd > i32::MAX as u32 {
            return Err(Error::Invalid);
        }
        self.import_at(Some(fd), binding)
    }

    /// Import a newly created anonymous shared object without inventing a
    /// Linux descriptor. Its kernel-generated identity remains in the lease.
    pub fn import_anonymous(&mut self, binding: ObjectBinding) -> Result<(), Error> {
        if binding.kind != Kind::SharedMemory {
            return Err(Error::Invalid);
        }
        self.import_at(None, binding)
    }

    fn import_at(&mut self, fd: Option<u32>, binding: ObjectBinding) -> Result<(), Error> {
        if self.instance == 0 {
            return Err(Error::NoMemory);
        }
        if fd.is_some() && self.objects.iter().flatten().any(|o| o.fd == fd) {
            return Err(Error::Exists);
        }
        if let Some(old) = self
            .objects
            .iter_mut()
            .flatten()
            .find(|o| o.binding.object == binding.object)
        {
            if old.binding != binding || !old.admission_open {
                return Err(Error::Stale);
            }
            // One imported descriptor per source object in this bounded slice.
            if old.fd.is_some() {
                return Err(Error::Exists);
            }
            if fd.is_none() {
                return Err(Error::Exists);
            }
            old.fd = fd;
            return Ok(());
        }
        let slot = self
            .objects
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::NoMemory)?;
        *slot = Some(Object {
            binding,
            fd,
            admission_open: true,
            seals: 0,
        });
        Ok(())
    }

    fn object_index(&self, identity: Identity) -> Result<usize, Error> {
        self.objects
            .iter()
            .position(|o| o.is_some_and(|o| o.binding.object == identity))
            .ok_or(Error::Stale)
    }

    fn mapping_index(&self, lease: MappingLease) -> Result<usize, Error> {
        self.mappings
            .iter()
            .position(|m| m.is_some_and(|m| m.lease == lease))
            .ok_or(Error::Stale)
    }

    fn authorize(object: Object, holder: Identity, authority: u64) -> Result<(), Error> {
        if object.binding.holder != holder || !object.admission_open {
            return Err(Error::Access);
        }
        if object.binding.authority_generation != authority {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn protection(object: Object, shared: bool, protection: Protection) -> Result<(), Error> {
        if shared != (object.binding.kind == Kind::SharedMemory) {
            return Err(Error::NotSupported);
        }
        if protection.writable()
            && (!object.binding.writable || (shared && object.seals & F_SEAL_WRITE != 0))
        {
            return Err(Error::Access);
        }
        Ok(())
    }

    fn writable_shared_mapping(&self, object: Identity) -> bool {
        self.mappings
            .iter()
            .flatten()
            .any(|m| m.lease.object == object && m.lease.shared && m.protection.writable())
    }

    fn descriptor_object(
        &self,
        holder: Identity,
        fd: u32,
        current_authority: u64,
    ) -> Result<usize, Error> {
        let index = self
            .objects
            .iter()
            .position(|o| o.is_some_and(|o| o.fd == Some(fd)))
            .ok_or(Error::Access)?;
        Self::authorize(self.objects[index].unwrap(), holder, current_authority)?;
        Ok(index)
    }

    pub fn resolve(
        &self,
        holder: Identity,
        fd: u32,
        current_authority: u64,
    ) -> Result<ObjectBinding, Error> {
        let object = self
            .objects
            .iter()
            .flatten()
            .find(|o| o.fd == Some(fd))
            .copied()
            .ok_or(Error::Access)?;
        Self::authorize(object, holder, current_authority)?;
        Ok(object.binding)
    }

    /// Retain one region obligation before native publication. A failure
    /// before any PTE/side effect may release it; otherwise the native owner
    /// retains it until all required invalidation and reference proofs exist.
    pub fn acquire(
        &mut self,
        holder: Identity,
        fd: u32,
        offset: u64,
        length: u64,
        protection: Protection,
        shared: bool,
        current_authority: u64,
    ) -> Result<MappingLease, Error> {
        let binding = self.resolve(holder, fd, current_authority)?;
        self.acquire_object(
            holder,
            binding.object,
            offset,
            length,
            protection,
            shared,
            current_authority,
        )
    }

    /// Trusted anonymous-object attachment. A syscall cannot supply this
    /// identity directly; descriptor-backed requests must first use acquire.
    pub fn acquire_object(
        &mut self,
        holder: Identity,
        identity: Identity,
        offset: u64,
        length: u64,
        protection: Protection,
        shared: bool,
        current_authority: u64,
    ) -> Result<MappingLease, Error> {
        if length == 0
            || !length.is_multiple_of(PAGE_BYTES)
            || !offset.is_multiple_of(PAGE_BYTES)
            || offset
                .checked_add(length)
                .is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(Error::Invalid);
        }
        let object = self.objects[self.object_index(identity)?].unwrap();
        Self::authorize(object, holder, current_authority)?;
        Self::protection(object, shared, protection)?;
        let slot = self
            .mappings
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::NoMemory)?;
        let serial = self.last_serial.checked_add(1).ok_or(Error::NoMemory)?;
        let lease = MappingLease {
            registry: self.instance,
            serial,
            object: identity,
            offset,
            length,
            shared,
        };
        *slot = Some(Mapping { lease, protection });
        self.last_serial = serial;
        Ok(lease)
    }

    pub fn check_protection(
        &self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        protection: Protection,
    ) -> Result<(), Error> {
        self.mapping_index(lease)?;
        let object = self.objects[self.object_index(lease.object)?].unwrap();
        Self::authorize(object, holder, current_authority)?;
        Self::protection(object, lease.shared, protection)
    }

    /// Called only after the corresponding native permission/BBM operation is
    /// complete. Updating this row alone is never a hardware permission proof.
    /// Existing custody may be monotonically lowered after admission has been
    /// revoked, but the exact holder and authorization generation must still
    /// match. This records the upper bound of remaining aliases; it does not
    /// authorize publishing a PTE. Such publication always requires a separate
    /// successful check_protection against current, open authority.
    pub fn publish_protection(
        &mut self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        protection: Protection,
    ) -> Result<(), Error> {
        let index = self.mapping_index(lease)?;
        let old = self.mappings[index].unwrap().protection;
        let object = self.objects[self.object_index(lease.object)?].unwrap();
        if object.binding.holder != holder {
            return Err(Error::Access);
        }
        if object.binding.authority_generation != current_authority {
            return Err(Error::Stale);
        }
        if object.admission_open {
            Self::protection(object, lease.shared, protection)?;
        } else {
            // The publication represents completed retirement only. A read
            // permission cannot reappear after None, nor write after Read.
            if (protection.readable() && !old.readable())
                || (protection.writable() && !old.writable())
            {
                return Err(Error::Access);
            }
        }
        self.mappings[index].as_mut().unwrap().protection = protection;
        Ok(())
    }

    pub fn page(
        &self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        relative_page: u64,
    ) -> Result<PageSource, Error> {
        let mapping = self.mappings[self.mapping_index(lease)?].unwrap();
        self.page_for(
            lease,
            holder,
            current_authority,
            relative_page,
            mapping.protection,
        )
    }

    /// Use the actual protected per-page permission when a region contains
    /// split permission intervals. The native caller supplies that permission
    /// only after its own VMA/PTE checks; this does not change any PTE.
    pub fn page_for(
        &self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        relative_page: u64,
        protection: Protection,
    ) -> Result<PageSource, Error> {
        self.check_protection(lease, holder, current_authority, protection)?;
        if !protection.readable() {
            return Err(Error::Access);
        }
        let relative = relative_page
            .checked_mul(PAGE_BYTES)
            .ok_or(Error::Invalid)?;
        if relative >= lease.length {
            return Err(Error::Invalid);
        }
        let object = self.objects[self.object_index(lease.object)?].unwrap();
        let offset = lease.offset.checked_add(relative).ok_or(Error::Invalid)?;
        let remaining = object
            .binding
            .byte_len
            .checked_sub(offset)
            .ok_or(Error::Fault)?;
        if remaining == 0 {
            return Err(Error::Fault);
        }
        Ok(PageSource {
            object: lease.object,
            kind: object.binding.kind,
            offset,
            valid_bytes: remaining.min(PAGE_BYTES),
        })
    }

    /// Closing an imported descriptor does not release any mapping obligation,
    /// invalidate PTEs, revoke authority, or drop the stable physical owner.
    pub fn close(&mut self, holder: Identity, fd: u32) -> Result<Identity, Error> {
        let object = self
            .objects
            .iter_mut()
            .flatten()
            .find(|o| o.fd == Some(fd))
            .ok_or(Error::Access)?;
        if object.binding.holder != holder {
            return Err(Error::Access);
        }
        object.fd = None;
        Ok(object.binding.object)
    }

    /// Close new access only. The native owner separately revokes installed
    /// aliases and retains every lease through hardware/reference retirement.
    pub fn revoke(&mut self, object: Identity) -> Result<(), Error> {
        let index = self.object_index(object)?;
        self.objects[index].as_mut().unwrap().admission_open = false;
        Ok(())
    }

    /// Write sealing cannot coexist with an outstanding writable shared lease.
    /// PROT_NONE/RO publication must first consume real native BBM completion.
    /// The protected owner supplies the complete object identity; no syscall
    /// register reaches this trusted form directly.
    pub fn seal_write(&mut self, object: Identity) -> Result<(), Error> {
        let index = self.object_index(object)?;
        if self.objects[index].as_ref().unwrap().seals & F_SEAL_SEAL != 0 {
            return Err(Error::Permission);
        }
        if self.writable_shared_mapping(object) {
            return Err(Error::Busy);
        }
        self.objects[index].as_mut().unwrap().seals |= F_SEAL_WRITE;
        Ok(())
    }

    /// Linux `fcntl(fd, F_ADD_SEALS, mask)` over an imported shared object.
    /// The descriptor resolves to the same protected object the mapping path
    /// uses, but holder, current authority and object kind are revalidated.
    /// Every check runs before any seal bit changes, so a refusal is atomic.
    pub fn add_seals(
        &mut self,
        holder: Identity,
        fd: u32,
        current_authority: u64,
        seals: u32,
    ) -> Result<u32, Error> {
        if seals & !F_SEAL_KNOWN != 0 {
            return Err(Error::Invalid);
        }
        let index = self.descriptor_object(holder, fd, current_authority)?;
        let object = self.objects[index].unwrap();
        if object.binding.kind != Kind::SharedMemory {
            // File snapshots are not memfd objects and cannot acquire seals.
            return Err(Error::Invalid);
        }
        if object.seals & F_SEAL_SEAL != 0 {
            return Err(Error::Permission);
        }
        if seals & F_SEAL_WRITE != 0 && self.writable_shared_mapping(object.binding.object) {
            return Err(Error::Busy);
        }
        let seals = object.seals | seals;
        self.objects[index].as_mut().unwrap().seals = seals;
        Ok(seals)
    }

    /// Linux `fcntl(fd, F_GET_SEALS)` over the same descriptor key. Seals are
    /// stored only on imported shared-memory objects; a file snapshot raises
    /// EINVAL rather than inventing memfd state.
    pub fn seals(&self, holder: Identity, fd: u32, current_authority: u64) -> Result<u32, Error> {
        let index = self.descriptor_object(holder, fd, current_authority)?;
        let object = self.objects[index].unwrap();
        if object.binding.kind != Kind::SharedMemory {
            return Err(Error::Invalid);
        }
        Ok(object.seals)
    }

    /// Native invalidation/reference retirement (or proven absence of any
    /// effect) is a caller precondition. This removes only local custody; it
    /// does not free frames or discharge UNKNOWN result/receipt obligations.
    pub fn release(&mut self, lease: MappingLease) -> Result<(), Error> {
        let index = self.mapping_index(lease)?;
        self.mappings[index] = None;
        Ok(())
    }

    pub fn binding(&self, object: Identity) -> Result<ObjectBinding, Error> {
        Ok(self.objects[self.object_index(object)?].unwrap().binding)
    }

    pub fn mapping_references(&self, object: Identity) -> Result<usize, Error> {
        self.object_index(object)?;
        Ok(self
            .mappings
            .iter()
            .flatten()
            .filter(|m| m.lease.object == object)
            .count())
    }

    /// Permission to forget this registry entry only. Actual source/frame
    /// retirement still requires the native file owner and FrameMeta evidence.
    pub fn retire(&mut self, object: Identity) -> Result<ObjectBinding, Error> {
        let index = self.object_index(object)?;
        let entry = self.objects[index].unwrap();
        if entry.fd.is_some() || self.mapping_references(object)? != 0 {
            return Err(Error::Again);
        }
        self.objects[index] = None;
        Ok(entry.binding)
    }
}
