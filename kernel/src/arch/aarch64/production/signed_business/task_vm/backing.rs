//! Finite native backing custody for the process VM trial.
//!
//! Trusted staging imports immutable snapshot bytes or a shared-object
//! definition. No Linux fd is translated into file-owner private state. File
//! snapshot readers share a verified, immutable copy per object generation and
//! page. Writable private mappings always get independent frames. Each cached
//! frame holds one Share independently of every alias's Mapping reference.

use super::*;
use cyxia_kernel_core::security::memory::mapped_backing::{
    Kind, MappingLease, ObjectBinding, PageSource, Registry,
};

pub(super) const MAX_BACKINGS: usize = 4;
pub(super) const MAX_BACKING_PAGES: usize = 8;
pub(super) const MAX_BACKING_MAPPINGS: usize = 32;
type BackingError = linux_vm::Error;

#[derive(Clone, Copy)]
struct SharedFrame {
    frame: Frame,
    share_held: bool,
    // Borrowed frames remain charged to and reclaimed by their original
    // native owner. A local Share never transfers that physical ownership.
    reclaim_on_release: bool,
}

#[derive(Clone, Copy)]
enum Content {
    // The trusted importer binds immutable runtime/package bytes or a stable
    // completed file-service snapshot with at least this lifetime. No caller
    // user pointer is ever converted into this slice.
    Snapshot(&'static [u8]),
    Shared,
}

#[derive(Clone, Copy)]
struct Source {
    binding: ObjectBinding,
    // The protected native owner binding supplies this FrameMeta index; it is
    // never derived from a logical subject/object id or a CPU number.
    physical_owner: Option<Owner>,
    fd: Option<u32>,
    content: Content,
    frames: [Option<SharedFrame>; MAX_BACKING_PAGES],
    retiring: bool,
}

pub(super) struct NativeBackings {
    registry: Registry<MAX_BACKINGS, MAX_BACKING_MAPPINGS>,
    sources: [Option<Source>; MAX_BACKINGS],
}

pub(super) fn native(error: BackingError) -> SvcError {
    match error {
        BackingError::Access | BackingError::Permission => SvcError::Unauthorized,
        BackingError::Stale => SvcError::Stale,
        BackingError::Again => SvcError::Busy,
        BackingError::Busy => SvcError::Busy,
        BackingError::NoMemory => SvcError::Capacity,
        BackingError::Exists => SvcError::Conflict,
        BackingError::Io => SvcError::Unknown,
        _ => SvcError::Invalid,
    }
}

impl NativeBackings {
    pub(super) fn new() -> Self {
        Self {
            registry: Registry::new(),
            sources: [None; MAX_BACKINGS],
        }
    }

    fn index(&self, object: Identity) -> Result<usize, BackingError> {
        self.sources
            .iter()
            .position(|s| s.is_some_and(|s| s.binding.object() == object))
            .ok_or(BackingError::Stale)
    }

    fn import_slot(&self, binding: ObjectBinding) -> Result<usize, BackingError> {
        if binding.byte_len() > MAX_BACKING_PAGES as u64 * PAGE as u64 {
            return Err(BackingError::NoMemory);
        }
        if self.index(binding.object()).is_ok() {
            return Err(BackingError::Exists);
        }
        self.sources
            .iter()
            .position(Option::is_none)
            .ok_or(BackingError::NoMemory)
    }

    /// Only a trusted stopped-process staging path may call this. The caller
    /// authenticates actual source bytes/object/ACL generation before import.
    pub(super) fn import_snapshot(
        &mut self,
        fd: u32,
        binding: ObjectBinding,
        bytes: &'static [u8],
    ) -> Result<(), BackingError> {
        if binding.kind() != Kind::FileSnapshot || binding.byte_len() != bytes.len() as u64 {
            return Err(BackingError::Invalid);
        }
        let slot = self.import_slot(binding)?;
        self.registry.import(fd, binding)?;
        self.sources[slot] = Some(Source {
            binding,
            physical_owner: None,
            fd: Some(fd),
            content: Content::Snapshot(bytes),
            frames: [None; MAX_BACKING_PAGES],
            retiring: false,
        });
        Ok(())
    }

    /// Register an authorized shared object. Physical frames are allocated on
    /// first fault through the VM's existing canonical FrameMeta/table path.
    pub(super) fn import_shared(
        &mut self,
        fd: u32,
        binding: ObjectBinding,
    ) -> Result<(), BackingError> {
        if binding.kind() != Kind::SharedMemory {
            return Err(BackingError::Invalid);
        }
        // This creation path allocates from this holder's native account. A
        // different existing physical owner requires a separately retained
        // shared-handle import, never a metadata-only ownership rewrite.
        if binding.owner() != binding.holder() {
            return Err(BackingError::Access);
        }
        let slot = self.import_slot(binding)?;
        self.registry.import(fd, binding)?;
        self.sources[slot] = Some(Source {
            binding,
            physical_owner: None,
            fd: Some(fd),
            content: Content::Shared,
            frames: [None; MAX_BACKING_PAGES],
            retiring: false,
        });
        Ok(())
    }

    /// Import an existing native shared object without changing its physical
    /// owner. Every handle is checked by its original canonical ledger and
    /// receives one local Share. The caller authenticates the source grant and
    /// holder before this trusted stopped-process import.
    pub(super) fn import_shared_frames(
        &mut self,
        ledger: &mut Ledger<'_>,
        fd: u32,
        binding: ObjectBinding,
        source_owner: Owner,
        frames: &[Frame],
    ) -> Result<(), SvcError> {
        if binding.kind() != Kind::SharedMemory
            || frames.is_empty()
            || frames.len() > MAX_BACKING_PAGES
            || binding.byte_len() != frames.len() as u64 * PAGE as u64
        {
            return Err(SvcError::Invalid);
        }
        for (index, frame) in frames.iter().enumerate() {
            if frame.handle.owner() != source_owner
                || frames[..index]
                    .iter()
                    .any(|prior| prior.handle == frame.handle)
            {
                return Err(SvcError::Unauthorized);
            }
        }
        let slot = self.import_slot(binding).map_err(native)?;
        self.registry.import(fd, binding).map_err(native)?;
        self.sources[slot] = Some(Source {
            binding,
            physical_owner: Some(source_owner),
            fd: Some(fd),
            content: Content::Shared,
            frames: [None; MAX_BACKING_PAGES],
            retiring: false,
        });
        for (index, frame) in frames.iter().copied().enumerate() {
            let retained = ledger.retain(frame.handle, Reference::Share, |pa| {
                if pa != frame.address {
                    return Err(SvcError::Stale);
                }
                Ok(())
            });
            if let Err(error) = retained {
                // The source record already owns every successful Share. A
                // failed cleanup retains that record for native retirement.
                self.close(binding.holder(), fd).map_err(native)?;
                self.retire_object(ledger, binding.object())?;
                return Err(error);
            }
            self.sources[slot].as_mut().unwrap().frames[index] = Some(SharedFrame {
                frame,
                share_held: true,
                reclaim_on_release: false,
            });
        }
        Ok(())
    }

    /// The process owner supplies a new non-reused object identity; it is
    /// unrelated to a CPU number, Linux fd or caller-provided capability.
    pub(super) fn anonymous_shared(
        &mut self,
        object: Identity,
        owner: Identity,
        holder: Identity,
        current_authority: u64,
        length: u64,
        protection: Protection,
    ) -> Result<MappingLease, BackingError> {
        let binding =
            ObjectBinding::shared_memory(object, owner, holder, current_authority, length, true)?;
        if owner != holder {
            return Err(BackingError::Access);
        }
        let slot = self.import_slot(binding)?;
        self.registry.import_anonymous(binding)?;
        let lease = match self.registry.acquire_object(
            holder,
            object,
            0,
            length,
            protection,
            true,
            current_authority,
        ) {
            Ok(lease) => lease,
            Err(error) => {
                // No native frame, page table or PTE exists for this object.
                self.registry.retire(object)?;
                return Err(error);
            }
        };
        self.sources[slot] = Some(Source {
            binding,
            physical_owner: None,
            fd: None,
            content: Content::Shared,
            frames: [None; MAX_BACKING_PAGES],
            retiring: false,
        });
        Ok(lease)
    }

    pub(super) fn acquire(
        &mut self,
        holder: Identity,
        fd: u32,
        offset: u64,
        length: u64,
        protection: Protection,
        shared: bool,
        current_authority: u64,
    ) -> Result<MappingLease, BackingError> {
        self.registry.acquire(
            holder,
            fd,
            offset,
            length,
            protection,
            shared,
            current_authority,
        )
    }

    pub(super) fn page(
        &self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        relative_page: u64,
        actual_protection: Protection,
    ) -> Result<PageSource, BackingError> {
        self.registry.page_for(
            lease,
            holder,
            current_authority,
            relative_page,
            actual_protection,
        )
    }

    pub(super) fn check_protection(
        &self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        protection: Protection,
    ) -> Result<(), BackingError> {
        self.registry
            .check_protection(lease, holder, current_authority, protection)
    }

    /// The argument describes the whole remaining region: any writable span
    /// keeps this aggregate writable. Only call after native BBM completion.
    pub(super) fn publish_protection(
        &mut self,
        lease: MappingLease,
        holder: Identity,
        current_authority: u64,
        aggregate: Protection,
    ) -> Result<(), BackingError> {
        self.registry
            .publish_protection(lease, holder, current_authority, aggregate)
    }

    fn source(&self, page: PageSource) -> Result<&Source, SvcError> {
        let source = self.sources[self.index(page.object).map_err(native)?]
            .as_ref()
            .unwrap();
        if source.retiring
            || source.binding.kind() != page.kind
            || !page.offset.is_multiple_of(PAGE as u64)
            || page.valid_bytes == 0
            || page.valid_bytes > PAGE as u64
            || page
                .offset
                .checked_add(page.valid_bytes)
                .is_none_or(|end| end > source.binding.byte_len())
            || source
                .binding
                .byte_len()
                .checked_sub(page.offset)
                .is_none_or(|remaining| page.valid_bytes != remaining.min(PAGE as u64))
        {
            return Err(SvcError::Stale);
        }
        Ok(source)
    }

    /// Returns the existing physical object, not a new allocation per alias.
    pub(super) fn shared_frame(&self, page: PageSource) -> Result<Option<Frame>, SvcError> {
        let source = self.source(page)?;
        // A snapshot's final page has a checked byte count and zero tail.
        if page.kind == Kind::SharedMemory && page.valid_bytes != PAGE as u64 {
            return Err(SvcError::Invalid);
        }
        let index = usize::try_from(page.offset / PAGE as u64).map_err(|_| SvcError::Invalid)?;
        let frame = source.frames.get(index).ok_or(SvcError::Invalid)?;
        if frame.is_some_and(|owned| !owned.share_held) {
            return Err(SvcError::Busy);
        }
        Ok(frame.map(|owned| owned.frame))
    }

    /// At most one clean page per pressure turn. A lease on a different
    /// offset of the same immutable object does not pin this cached copy.
    /// A later fault still authenticates the object and reloads its bytes.
    pub(super) fn reclaim_idle_snapshot(
        &mut self,
        ledger: &mut Ledger<'_>,
        subject: Identity,
        owner: Owner,
    ) -> Result<bool, SvcError> {
        for source in self.sources.iter_mut().flatten() {
            if source.retiring
                || !matches!(source.content, Content::Snapshot(_))
                || source.binding.holder() != subject
                || source.physical_owner != Some(owner)
            {
                continue;
            }
            for slot in &mut source.frames {
                let Some(owned) = slot.as_mut() else { continue };
                let frame = owned.frame;
                if !owned.share_held
                    || !owned.reclaim_on_release
                    || frame.handle.owner() != owner
                    || !ledger.snapshot_cache_only(frame.handle)?
                {
                    continue;
                }
                ledger.release_ref(frame.handle, Reference::Share, |pa| {
                    if pa != frame.address {
                        return Err(SvcError::Stale);
                    }
                    Ok(())
                })?;
                // Keep the charge and exact handle through failed scrub.
                // Existing source retirement resumes without a second release.
                owned.share_held = false;
                reclaim(ledger, frame)?;
                *slot = None;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Transfer an unused, verified snapshot copy to a private writer.
    /// Only the exclusive canonical ledger borrow can prove there is no
    /// surviving Mapping, Share, Pin or DMA access. The source bytes stay
    /// immutable, so a later reader must fault a fresh, checked copy.
    pub(super) fn take_private_snapshot(
        &mut self,
        ledger: &mut Ledger<'_>,
        page: PageSource,
        subject: Identity,
        expected_owner: Owner,
    ) -> Result<Frame, SvcError> {
        let source = self.source(page)?;
        if !matches!(source.content, Content::Snapshot(_))
            || source.binding.holder() != subject
            || source.physical_owner != Some(expected_owner)
        {
            return Err(SvcError::Unauthorized);
        }
        let index = self.index(page.object).map_err(native)?;
        let slot = self.sources[index]
            .as_mut()
            .unwrap()
            .frames
            .get_mut((page.offset / PAGE as u64) as usize)
            .ok_or(SvcError::Stale)?;
        let owned = slot.as_mut().ok_or(SvcError::Capacity)?;
        let frame = owned.frame;
        if !owned.share_held || !owned.reclaim_on_release || frame.handle.owner() != expected_owner
        {
            return Err(SvcError::Conflict);
        }
        let verify = |pa| {
            if pa == frame.address {
                Ok(())
            } else {
                Err(SvcError::Stale)
            }
        };
        ledger.release_ref(frame.handle, Reference::Share, verify)?;
        owned.share_held = false;
        if let Err(error) = ledger.check_unreferenced(frame.handle) {
            // A live reader or pin keeps the original copy and its charge.
            // There is no spare budget for a separate private destination.
            ledger.retain(frame.handle, Reference::Share, verify)?;
            owned.share_held = true;
            return Err(match error {
                SvcError::Busy => SvcError::Capacity,
                error => error,
            });
        }
        *slot = None;
        Ok(frame)
    }

    /// `frame` is newly committed/zeroed by the same canonical VM ledger and
    /// has not been published to EL0. Record custody before adding an alias.
    pub(super) fn install_shared_frame(
        &mut self,
        ledger: &mut Ledger<'_>,
        page: PageSource,
        frame: Frame,
        expected_owner: Owner,
    ) -> Result<(), SvcError> {
        if self.shared_frame(page)?.is_some() {
            return Err(SvcError::Conflict);
        }
        let index = self.index(page.object).map_err(native)?;
        if frame.handle.owner() != expected_owner
            || self.sources[index]
                .unwrap()
                .physical_owner
                .is_some_and(|owner| owner != expected_owner)
        {
            return Err(SvcError::Unauthorized);
        }
        let slot =
            &mut self.sources[index].as_mut().unwrap().frames[(page.offset / PAGE as u64) as usize];
        ledger.retain(frame.handle, Reference::Share, |pa| {
            if pa != frame.address {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        *slot = Some(SharedFrame {
            frame,
            share_held: true,
            reclaim_on_release: true,
        });
        self.sources[index].as_mut().unwrap().physical_owner = Some(expected_owner);
        Ok(())
    }

    /// The destination is a new, zeroed and unpublished private frame. Its
    /// protected Pin covers the temporary copy window and is removed only
    /// after that window has closed and completed its local invalidation.
    pub(super) fn fill_snapshot(
        &self,
        ledger: &mut Ledger<'_>,
        page: PageSource,
        frame: Frame,
        subject: Identity,
        expected_owner: Owner,
        asid: u8,
    ) -> Result<(), SvcError> {
        let source = self.source(page)?;
        if source.binding.holder() != subject || frame.handle.owner() != expected_owner {
            return Err(SvcError::Unauthorized);
        }
        let Content::Snapshot(bytes) = source.content else {
            return Err(SvcError::Invalid);
        };
        let start = usize::try_from(page.offset).map_err(|_| SvcError::Invalid)?;
        let end = start
            .checked_add(page.valid_bytes as usize)
            .ok_or(SvcError::Invalid)?;
        let input = bytes.get(start..end).ok_or(SvcError::Invalid)?;
        ledger.retain(frame.handle, Reference::Pin, |pa| {
            if pa != frame.address {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        // SAFETY: the canonical owner has freshly committed this exclusive
        // native frame, input is a trusted immutable snapshot, and the Pin
        // cannot be dropped until copy_out_and_check has closed its window.
        let result = unsafe {
            crate::machine::copy_window::copy_out_and_check(frame.address, subject, asid, input)
        };
        ledger.release_ref(frame.handle, Reference::Pin, |pa| {
            if pa != frame.address {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err(SvcError::Conflict),
            Err(error) => Err(error),
        }
    }

    /// Call only after every native mapping in this region has completed BBM
    /// and Mapping/Pin release, or after a proven pre-publication refusal.
    pub(super) fn release(&mut self, lease: MappingLease) -> Result<Identity, BackingError> {
        self.registry.release(lease)?;
        Ok(lease.object())
    }

    /// Undo an anonymous mmap admission that failed before native reserve
    /// publication. No descriptor, mapping lease or physical frame may remain.
    /// The caller has already released its unpublished region lease.
    pub(super) fn discard_unpublished(&mut self, object: Identity) -> Result<(), BackingError> {
        let index = self.index(object)?;
        let source = self.sources[index].unwrap();
        if source.fd.is_some()
            || source.retiring
            || !matches!(source.content, Content::Shared)
            || source.frames.iter().any(Option::is_some)
        {
            return Err(BackingError::Again);
        }
        self.registry.retire(object)?;
        self.sources[index] = None;
        Ok(())
    }

    pub(super) fn close(&mut self, holder: Identity, fd: u32) -> Result<Identity, BackingError> {
        let object = self.registry.close(holder, fd)?;
        let index = self.index(object)?;
        self.sources[index].as_mut().unwrap().fd = None;
        Ok(object)
    }

    pub(super) fn revoke(&mut self, object: Identity) -> Result<(), BackingError> {
        self.registry.revoke(object)
    }

    pub(super) fn seal_write(&mut self, object: Identity) -> Result<(), BackingError> {
        self.registry.seal_write(object)
    }

    /// fcntl F_ADD_SEALS on an imported shared descriptor. The registry keeps
    /// the fd lookup, holder/authority check and atomic seal change together;
    /// no caller-supplied object identity can bypass the descriptor binding.
    pub(super) fn add_seals(
        &mut self,
        holder: Identity,
        fd: u32,
        authority: u64,
        seals: u32,
    ) -> Result<u32, BackingError> {
        self.registry.add_seals(holder, fd, authority, seals)
    }

    /// fcntl F_GET_SEALS on the same protected descriptor key.
    pub(super) fn seals(
        &self,
        holder: Identity,
        fd: u32,
        authority: u64,
    ) -> Result<u32, BackingError> {
        self.registry.seals(holder, fd, authority)
    }

    /// Registry closure is not physical completion. If FrameMeta still finds
    /// another Mapping/Pin/DMA/Share reference, retain the allocated frame and
    /// remember whether Share was already released for a later retry.
    pub(super) fn retire_object(
        &mut self,
        ledger: &mut Ledger<'_>,
        object: Identity,
    ) -> Result<(), SvcError> {
        self.retire_object_inner(ledger, object, false)
    }

    fn retire_object_inner(
        &mut self,
        ledger: &mut Ledger<'_>,
        object: Identity,
        bounded: bool,
    ) -> Result<(), SvcError> {
        let index = self.index(object).map_err(native)?;
        if !self.sources[index].unwrap().retiring {
            self.registry.retire(object).map_err(native)?;
            self.sources[index].as_mut().unwrap().retiring = true;
        }
        self.drain_frames(ledger, index, bounded)?;
        self.sources[index] = None;
        Ok(())
    }

    fn drain_frames(
        &mut self,
        ledger: &mut Ledger<'_>,
        index: usize,
        bounded: bool,
    ) -> Result<(), SvcError> {
        for slot in &mut self.sources[index].as_mut().unwrap().frames {
            let Some(owned) = slot.as_mut() else {
                continue;
            };
            if owned.share_held {
                ledger.release_ref(owned.frame.handle, Reference::Share, |pa| {
                    if pa != owned.frame.address {
                        return Err(SvcError::Stale);
                    }
                    Ok(())
                })?;
                owned.share_held = false;
            }
            if owned.reclaim_on_release {
                // External Share/Mapping/Pin/DMA custody keeps the source
                // owner and its charge alive. Leave ALLOCATED until the
                // entire reference set drains, so another holder's valid
                // shared lease can still fault a new physical alias.
                ledger.check_unreferenced(owned.frame.handle)?;
                reclaim(ledger, owned.frame)?;
            }
            *slot = None;
            if bounded {
                // Preserve the source and continuation until a later
                // no-work pass confirms that all copies have retired.
                return Err(SvcError::Busy);
            }
        }
        Ok(())
    }

    /// Closing the last mapping may leave a valid descriptor or another
    /// lease. Those retain source custody without constituting a pending
    /// hardware operation. Once all local custody closes, actual FrameMeta
    /// Busy/errors must propagate and preserve the exact remaining records.
    pub(super) fn retire_if_unreferenced(
        &mut self,
        ledger: &mut Ledger<'_>,
        object: Identity,
    ) -> Result<(), SvcError> {
        self.retire_if_unreferenced_inner(ledger, object, false)
    }

    pub(super) fn retire_if_unreferenced_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        object: Identity,
    ) -> Result<(), SvcError> {
        self.retire_if_unreferenced_inner(ledger, object, true)
    }

    fn retire_if_unreferenced_inner(
        &mut self,
        ledger: &mut Ledger<'_>,
        object: Identity,
        bounded: bool,
    ) -> Result<(), SvcError> {
        let index = self.index(object).map_err(native)?;
        let source = self.sources[index].as_ref().unwrap();
        if !source.retiring {
            if self.registry.mapping_references(object).map_err(native)? != 0 {
                return Ok(());
            }
            if source.fd.is_some() {
                // With no surviving lease a clean snapshot can be reloaded
                // from the immutable source. A shared-memory object's bytes
                // are authoritative and must survive while its FD is open.
                return match source.content {
                    Content::Snapshot(_) => self.drain_frames(ledger, index, bounded),
                    Content::Shared => Ok(()),
                };
            }
        }
        self.retire_object_inner(ledger, object, bounded)
    }

    /// The process exit path must first release all region leases after real
    /// native invalidation. This method closes descriptors and drains only the
    /// resulting source custody; Busy keeps the exact remaining frame records.
    pub(super) fn retire_all(
        &mut self,
        ledger: &mut Ledger<'_>,
        holder: Identity,
    ) -> Result<(), SvcError> {
        self.retire_all_inner(ledger, holder, false)
    }

    pub(super) fn retire_all_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        holder: Identity,
    ) -> Result<(), SvcError> {
        self.retire_all_inner(ledger, holder, true)
    }

    fn retire_all_inner(
        &mut self,
        ledger: &mut Ledger<'_>,
        holder: Identity,
        bounded: bool,
    ) -> Result<(), SvcError> {
        for index in 0..MAX_BACKINGS {
            let Some(source) = self.sources[index] else {
                continue;
            };
            if source.binding.holder() != holder {
                return Err(SvcError::Unauthorized);
            }
            if let Some(fd) = source.fd {
                self.close(holder, fd).map_err(native)?;
            }
            self.retire_object_inner(ledger, source.binding.object(), bounded)?;
            if bounded {
                return Err(SvcError::Busy);
            }
        }
        Ok(())
    }

    /// Each shared source frame is charged once, regardless of alias count.
    /// Private copies remain charged by the VM sparse-page owner. Immutable
    /// imported package bytes remain in their already registered source pool.
    pub(super) fn committed_pages(&self) -> u64 {
        self.sources
            .iter()
            .flatten()
            .flat_map(|source| source.frames.iter().flatten())
            .filter(|owned| owned.reclaim_on_release)
            .count() as u64
    }

    /// Exit completion includes source metadata and every retained shared
    /// frame, including borrowed frames already charged to another owner.
    pub(super) fn custody_count(&self) -> usize {
        self.sources
            .iter()
            .flatten()
            .map(|source| 1 + source.frames.iter().flatten().count())
            .sum()
    }
}

impl Vm<'_> {
    fn backing_import_gate(&self) -> Result<(), BackingError> {
        if self.header.retiring
            || self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.seen_mask() != 0
            || self.header.execution.running_mask() != 0
            || self.header.execution.frozen_request().is_some()
            || self.receipts.has_local_receipts()
            || self.regions.iter().any(Option::is_some)
            || self.header.mapping_authority == 0
        {
            return Err(BackingError::Access);
        }
        Ok(())
    }

    /// Trusted native object import, independent of the Linux trial fixture.
    /// The caller has authenticated the source object's grant and supplied
    /// its full owner binding. No syscall register can supply these handles.
    /// Physical custody is a bounded Share under the source's original owner;
    /// this VM never adopts or later reclaims the imported frames.
    /// Ok(false) means the ledger was unavailable before any import.
    pub(in super::super) fn import_existing_shared(
        &mut self,
        fd: u32,
        binding: ObjectBinding,
        source_owner: OwnerBinding,
        handles: &[Handle],
    ) -> Result<bool, SvcError> {
        self.backing_import_gate().map_err(native)?;
        if binding.holder() != self.subject() || binding.owner() != source_owner.subject() {
            return Err(SvcError::Unauthorized);
        }
        if binding.authority_generation() != self.header.mapping_authority {
            return Err(SvcError::Stale);
        }
        if binding.kind() != Kind::SharedMemory
            || handles.is_empty()
            || handles.len() > MAX_BACKING_PAGES
            || binding.byte_len() != handles.len() as u64 * PAGE as u64
        {
            return Err(SvcError::Invalid);
        }
        if handles
            .iter()
            .any(|handle| handle.owner() != source_owner.frames())
        {
            return Err(SvcError::Unauthorized);
        }
        // The outer result is gate acquisition only. A Busy from retain
        // inside import_shared_frames can follow partial custody and must
        // reach the abort path, even when rollback succeeds.
        match with_business_ledger(|ledger| {
            let mut frames = [frame_for(ledger, handles[0]); MAX_BACKING_PAGES];
            for (index, handle) in handles.iter().copied().enumerate() {
                frames[index] = frame_for(ledger, handle);
            }
            // retain validates table/frame/owner generations under this same
            // canonical borrow before any source record can authorize a PTE.
            Ok(self.header.backings.import_shared_frames(
                ledger,
                fd,
                binding,
                source_owner.frames(),
                &frames[..handles.len()],
            ))
        }) {
            Err(SvcError::Busy) => Ok(false),
            Err(error) => Err(error),
            Ok(imported) => imported.map(|()| true),
        }
    }

    /// Trusted trial bootstrap only. The loader has authenticated these exact
    /// immutable package bytes before calling this on the unpublished owner.
    /// This imports no file-service private state and exposes no open syscall.
    pub(in super::super) fn import_trial_snapshot(
        &mut self,
        fd: u32,
        object: Identity,
        source_owner: Identity,
        bytes: &'static [u8],
        private_write: bool,
    ) -> Result<(), BackingError> {
        self.backing_import_gate()?;
        let binding = ObjectBinding::file_snapshot(
            object,
            source_owner,
            self.subject(),
            self.header.mapping_authority,
            bytes.len() as u64,
            private_write,
        )?;
        self.header.backings.import_snapshot(fd, binding, bytes)
    }

    /// The bootstrap object is bounded and initially empty. The normal native
    /// fault path allocates/zeros each shared frame exactly once on first use.
    pub(in super::super) fn import_trial_shared(
        &mut self,
        fd: u32,
        object: Identity,
        pages: u64,
        writable: bool,
    ) -> Result<(), BackingError> {
        self.backing_import_gate()?;
        let length = pages
            .checked_mul(PAGE as u64)
            .ok_or(BackingError::Invalid)?;
        let binding = ObjectBinding::shared_memory(
            object,
            self.subject(),
            self.subject(),
            self.header.mapping_authority,
            length,
            writable,
        )?;
        self.header.backings.import_shared(fd, binding)
    }
}

/// Only the group constructor can move this short-lived source observation
/// directly to a still-unpublished VM. It holds no mapping or Share by itself.
/// import_existing_shared checks the canonical owner and generation again.
#[cfg(feature = "v0303-native-ipc-trial")]
pub(in super::super) struct IpcPage {
    object: Identity,
    owner: OwnerBinding,
    frame: Handle,
}

#[cfg(feature = "v0303-native-ipc-trial")]
impl Vm<'_> {
    pub(in super::super) fn export_ipc_page(
        &mut self,
        fd: u32,
        object: Identity,
        issuer: Identity,
    ) -> Result<IpcPage, SvcError> {
        if self.subject() != issuer
            || object.generation != issuer.generation
            || self.header.retiring
            || self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.running_mask() != 0
            || self.header.execution.frozen_request().is_some()
        {
            return Err(SvcError::Unauthorized);
        }
        let owner = self.header.owner_binding;
        let authority = self.header.mapping_authority;
        let backings = &mut self.header.backings;
        let index = backings.index(object).map_err(native)?;
        let source = backings.sources[index].as_ref().ok_or(SvcError::Stale)?;
        let expected =
            ObjectBinding::shared_memory(object, issuer, issuer, authority, PAGE as u64, true)
                .map_err(native)?;
        if source.retiring
            || source.fd != Some(fd)
            || source.binding != expected
            || source.physical_owner != Some(owner.frames())
        {
            return Err(SvcError::Unauthorized);
        }
        let Content::Shared = &source.content else {
            return Err(SvcError::Unauthorized);
        };
        let held = source.frames[0].ok_or(SvcError::Stale)?;
        if !held.share_held
            || !held.reclaim_on_release
            || held.frame.handle.owner() != owner.frames()
        {
            return Err(SvcError::Stale);
        }
        // The immutable source record alone cannot establish that a formerly
        // writable object is still unsealed and its authority still live.
        let lease = backings
            .acquire(
                issuer,
                fd,
                0,
                PAGE as u64,
                Protection::ReadWrite,
                true,
                authority,
            )
            .map_err(native)?;
        if backings.release(lease).map_err(native)? != object {
            return Err(SvcError::Conflict);
        }
        Ok(IpcPage {
            object,
            owner,
            frame: held.frame.handle,
        })
    }

    pub(in super::super) fn import_ipc_page(
        &mut self,
        fd: u32,
        grant: IpcPage,
    ) -> Result<bool, SvcError> {
        if grant.owner.subject() == self.subject()
            || grant.object.generation != self.subject().generation
        {
            return Err(SvcError::Unauthorized);
        }
        let binding = ObjectBinding::shared_memory(
            grant.object,
            grant.owner.subject(),
            self.subject(),
            self.header.mapping_authority,
            PAGE as u64,
            true,
        )
        .map_err(native)?;
        self.import_existing_shared(fd, binding, grant.owner, &[grant.frame])
    }
}
