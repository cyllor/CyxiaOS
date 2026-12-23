//! Explicit internal Linux VM trial using the existing native VM owner.
//!
//! The signed Linux package owner uses this module in the default build.
//! The isolated Linux VM trial can also exercise it without a package.
//! That trusted process owner must keep the kernel-generated request_id and
//! stopped context when Pending is returned. It must not expose Pending as a
//! Linux errno, execute a later syscall, or replace the original request key.
use super::*;

type LinuxError = linux_vm::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) enum Outcome {
    Complete(u64),
    Pending,
    // An explicit pre-mutation refusal. The parallel wrapper delivers this
    // only after the original execution-stop responsibility has ended.
    Refused(LinuxError),
}

fn errno(error: Errno) -> LinuxError {
    match error {
        Errno::Auth => LinuxError::Access,
        Errno::Stale => LinuxError::Stale,
        Errno::Conflict => LinuxError::Exists,
        Errno::Capacity | Errno::NoMemory | Errno::Budget | Errno::NoSpace => LinuxError::NoMemory,
        Errno::Again => LinuxError::Again,
        Errno::Busy => LinuxError::Busy,
        Errno::Fault => LinuxError::Fault,
        Errno::Unsupported => LinuxError::NotSupported,
        Errno::Io => LinuxError::Io,
        _ => LinuxError::Invalid,
    }
}

fn backing_errno(error: LinuxError) -> Errno {
    match error {
        LinuxError::Access | LinuxError::Permission => Errno::Auth,
        LinuxError::Again => Errno::Again,
        LinuxError::Busy => Errno::Busy,
        LinuxError::NoMemory => Errno::NoMemory,
        LinuxError::Fault => Errno::Fault,
        LinuxError::Exists => Errno::Conflict,
        LinuxError::NoSys | LinuxError::NotSupported => Errno::Unsupported,
        LinuxError::Stale => Errno::Stale,
        LinuxError::Io => Errno::Io,
        LinuxError::Invalid => Errno::Format,
    }
}

#[allow(dead_code)]
impl Vm<'_> {
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(in super::super) fn linux_request_retained(&self, request_id: u64) -> bool {
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self
            .header
            .pending_vm_stop
            .is_some_and(|(id, _)| id == request_id)
        {
            return true;
        }
        self.header
            .pending_unmap
            .is_some_and(|p| p.receipt.id == request_id)
            || self
                .header
                .pending_protect
                .is_some_and(|p| p.receipt.id == request_id)
    }

    /// All arguments come from a stopped, authenticated Linux registration.
    /// Call decoding alone is insufficient; this checks the exact native space
    /// and current epoch before touching request IDs or allocating resources.
    pub(in super::super) fn linux_vm(
        &mut self,
        space: Space,
        deadline_ns: u64,
        request_id: u64,
        call: linux_vm::Call,
    ) -> Result<Outcome, LinuxError> {
        #[cfg(not(feature = "v0303-group-parallel-trial"))]
        {
            self.linux_vm_inner(space, deadline_ns, request_id, call)
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        {
            if let Some((id, original)) = self.header.pending_vm_stop {
                if id != request_id {
                    return Err(LinuxError::Again);
                }
                if original != call {
                    return Err(LinuxError::Invalid);
                }
            } else {
                if self.header.retiring
                    || !self.live()
                    || self.tables.leaf(space, self.header.base).is_err()
                {
                    return Err(LinuxError::Access);
                }
                // Replays and an already accepted architectural continuation
                // retain their existing authority. A new request cannot take a
                // JIT/fault stop, or replace another VM request's saved call.
                if self.header.pending_unmap.is_some()
                    || self.header.pending_protect.is_some()
                    || self
                        .retry(request_id, Operation::Linux(call))
                        .map_err(errno)?
                        .is_some()
                {
                    return self.linux_vm_inner(space, deadline_ns, request_id, call);
                }
                if self.header.execution_stop.is_some() || self.jit_requires_retirement() {
                    return Err(LinuxError::Again);
                }
                self.receipts
                    .prepare(request_id, Operation::Linux(call))
                    .map_err(errno)?;
                self.header.pending_vm_stop = Some((request_id, call));
            }
            if self.header.pending_unmap.is_none() && self.header.pending_protect.is_none() {
                match managed(self.begin_execution_stop()) {
                    Ok((_, true)) => (),
                    Ok((_, false)) => return Ok(Outcome::Pending),
                    Err(error) => {
                        if self.header.execution_stop.is_none() {
                            self.header.pending_vm_stop = None;
                            self.receipts
                                .cancel_unaccepted(request_id, Operation::Linux(call));
                            return Err(errno(error));
                        }
                        // Even a failed notification leaves the exact accepted
                        // stop in custody; it cannot become a new user errno.
                        return Ok(Outcome::Pending);
                    }
                }
            }
            let result = self.linux_vm_inner(space, deadline_ns, request_id, call);
            if matches!(result, Ok(Outcome::Pending) | Err(LinuxError::Again)) {
                return Ok(Outcome::Pending);
            }
            if self.header.pending_unmap.is_some() || self.header.pending_protect.is_some() {
                return if matches!(result, Ok(Outcome::Refused(_))) {
                    Ok(Outcome::Pending)
                } else {
                    result
                };
            }
            // Release the exact stop before delivering a no-effects refusal.
            // Other errors keep their original accepted/partial-failure meaning.
            // Deferred release still uses the same saved call and request key.
            self.mutation_resume().map_err(errno)?;
            if matches!(result, Ok(Outcome::Refused(_)))
                && (self.header.execution_stop.is_some()
                    || self.header.execution.stopping_request().is_some()
                    || self.header.execution.frozen_request().is_some())
            {
                return Ok(Outcome::Pending);
            }
            self.header.pending_vm_stop = None;
            if matches!(result, Ok(Outcome::Refused(_))) {
                self.receipts
                    .cancel_unaccepted(request_id, Operation::Linux(call));
            }
            result
        }
    }

    fn linux_vm_inner(
        &mut self,
        space: Space,
        deadline_ns: u64,
        request_id: u64,
        call: linux_vm::Call,
    ) -> Result<Outcome, LinuxError> {
        if self.header.retiring
            || !self.live()
            || self.tables.leaf(space, self.header.base).is_err()
        {
            return Err(LinuxError::Access);
        }
        let operation = Operation::Linux(call);
        // Accepted continuations retain Linux's exact-call contract. Their
        // prepaid receipt must not turn a changed pending call into EEXIST.
        if self.header.pending_unmap.is_some_and(|pending| {
            pending.receipt.id == request_id && pending.receipt.operation != operation
        }) || self.header.pending_protect.is_some_and(|pending| {
            pending.receipt.id == request_id && pending.receipt.operation != operation
        }) {
            return Err(LinuxError::Invalid);
        }
        if let Some(slot) = self.retry(request_id, operation).map_err(errno)? {
            return Ok(Outcome::Complete(match call {
                linux_vm::Call::Mmap { .. } => {
                    self.header.base + self.regions[slot].unwrap().start() * PAGE as u64
                }
                // A completed F_GET_SEALS receipt stores the reported mask.
                linux_vm::Call::Seal { seals: None, .. } => slot as u64,
                _ => 0,
            }));
        }
        if let Some(pending) = self.header.pending_unmap {
            if pending.receipt.id != request_id {
                return Err(LinuxError::Again);
            }
            if pending.receipt.operation != operation {
                return Err(LinuxError::Invalid);
            }
            return match self.advance_unmap(Some(deadline_ns)) {
                Ok(()) => Ok(Outcome::Complete(0)),
                Err(Errno::Again) => Ok(Outcome::Pending),
                Err(error) => Err(errno(error)),
            };
        }
        if let Some(pending) = self.header.pending_protect {
            if pending.receipt.id != request_id {
                return Err(LinuxError::Again);
            }
            if pending.receipt.operation != operation {
                return Err(LinuxError::Invalid);
            }
            return match self.advance_protect() {
                Ok(()) => Ok(Outcome::Complete(0)),
                Err(Errno::Again) => Ok(Outcome::Pending),
                Err(error) => Err(errno(error)),
            };
        }
        // Completed receipts and accepted continuations keep their original
        // meaning. The JIT exclusion gate applies only to a new VM mutation.
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if let linux_vm::Call::Munmap { address, length } = call {
            if self.jit_tombstone_covers(address, length) {
                self.linux_empty_completion(space.actor, deadline_ns, request_id, operation)?;
                return Ok(Outcome::Complete(0));
            }
        }
        if self.header.execution.running_mask() != 0 {
            return Err(LinuxError::Again);
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        match call {
            linux_vm::Call::Munmap { address, length }
            | linux_vm::Call::Mprotect {
                address, length, ..
            } if self.jit_overlaps(address, length) => {
                return Ok(Outcome::Refused(LinuxError::Access));
            }
            _ => {}
        }
        match call {
            linux_vm::Call::Mmap {
                hint,
                length,
                protection,
                fixed_noreplace,
                backing,
            } => {
                if length == 0 || !length.is_multiple_of(PAGE as u64) {
                    return Err(LinuxError::Invalid);
                }
                let pages = length / PAGE as u64;
                let address =
                    self.linux_choose(hint, pages, protection, fixed_noreplace, backing)?;
                let permissions = Permissions::new(pages, protection)?;
                let slot = try_metadata(space.actor, deadline_ns, || {
                    if !self.live() || self.header.retiring {
                        return Err(Errno::Auth);
                    }
                    let subject = self.subject();
                    let lease = match backing {
                        linux_vm::Backing::Anonymous => None,
                        #[cfg(feature = "v0303-browser-runtime-trial")]
                        linux_vm::Backing::ProcessPrivate { .. }
                        | linux_vm::Backing::RuntimePadding => None,
                        linux_vm::Backing::File { fd, offset, shared } => Some(
                            self.header
                                .backings
                                .acquire(
                                    subject,
                                    fd,
                                    offset,
                                    length,
                                    protection,
                                    shared,
                                    self.header.mapping_authority,
                                )
                                .map_err(backing_errno)?,
                        ),
                        linux_vm::Backing::AnonymousShared => {
                            // IDs are native monotonic objects, never Linux
                            // descriptors/capabilities. Skip bounded imported
                            // identities without wrapping the generation.
                            let mut acquired = None;
                            for _ in 0..=backing::MAX_BACKINGS {
                                let id = self.header.next_backing_object;
                                if id == 0 {
                                    return Err(Errno::NoMemory);
                                }
                                self.header.next_backing_object = id.checked_add(1).unwrap_or(0);
                                let object = Identity {
                                    id,
                                    generation: self.header.mapping_authority,
                                };
                                match self.header.backings.anonymous_shared(
                                    object,
                                    subject,
                                    subject,
                                    self.header.mapping_authority,
                                    length,
                                    protection,
                                ) {
                                    Ok(lease) => {
                                        acquired = Some(lease);
                                        break;
                                    }
                                    Err(LinuxError::Exists) => continue,
                                    Err(error) => return Err(backing_errno(error)),
                                }
                            }
                            Some(acquired.ok_or(Errno::NoMemory)?)
                        }
                    };
                    // flags=0 publishes no physical frame/PTE. Reserve's
                    // refusal is still a no-effects boundary, so any staged
                    // lease can be rolled back under this metadata admission.
                    let result = self.reserve_owned(
                        deadline_ns,
                        address,
                        length,
                        0,
                        request_id,
                        operation,
                        Some(permissions),
                    );
                    match result {
                        Ok(slot) => {
                            if (*self.regions.backing(slot)).is_some() {
                                fatal(BUSINESS_FAULT);
                            }
                            *self.regions.backing_mut(slot) = lease;
                            Ok(slot)
                        }
                        Err(error) => {
                            if let Some(lease) = lease {
                                let object = self
                                    .header
                                    .backings
                                    .release(lease)
                                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                                if backing == linux_vm::Backing::AnonymousShared {
                                    self.header
                                        .backings
                                        .discard_unpublished(object)
                                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                                }
                            }
                            Err(error)
                        }
                    }
                })
                .map_err(errno)?;
                Ok(Outcome::Complete(
                    self.header.base + self.regions[slot].unwrap().start() * PAGE as u64,
                ))
            }
            linux_vm::Call::Munmap { address, length } => {
                let Some((slot, offset)) = self.linux_live_range(address, length)? else {
                    self.linux_empty_completion(space.actor, deadline_ns, request_id, operation)?;
                    return Ok(Outcome::Complete(0));
                };
                let result = self.unmap_owned(
                    space.actor,
                    deadline_ns,
                    selector(self.subject().generation, REGION_CAP + slot as u32),
                    offset,
                    length,
                    request_id,
                    operation,
                );
                match result {
                    Ok(()) => Ok(Outcome::Complete(0)),
                    Err(Errno::Again)
                        if self.header.pending_unmap.is_some_and(|pending| {
                            pending.receipt.id == request_id
                                && pending.receipt.operation == operation
                        }) =>
                    {
                        Ok(Outcome::Pending)
                    }
                    Err(error) => Err(errno(error)),
                }
            }
            #[cfg(feature = "v0303-browser-image-trial")]
            linux_vm::Call::ReclaimPrivate {
                address,
                length,
                decommit,
            } => {
                let result = (|| {
                    let (slot, offset) = self
                        .linux_live_range(address, length)?
                        .ok_or(LinuxError::NoMemory)?;
                    let layout = self.process_layout().ok_or(LinuxError::Access)?;
                    // Reject non-private objects even before their first fault.
                    // A V8 reservation includes guards. Only the sandbox
                    // subrange or ordinary anonymous data may be discarded.
                    if self.regions.backing(slot).is_some()
                        || self.jit_overlaps(address, length)
                        || ![Purpose::V8Reservation, Purpose::Anonymous]
                            .iter()
                            .any(|&purpose| layout.check_mapping(purpose, address, length).is_ok())
                    {
                        return Err(LinuxError::Access);
                    }
                    let first = offset / PAGE as u64;
                    let range = first..first + length / PAGE as u64;
                    if self.states.iter().any(|(row, page, state)| {
                        row == slot
                            && range.contains(&page)
                            && state
                                .mapping()
                                .is_some_and(|m| m.owned || m.shared || m.execute)
                    }) {
                        return Err(LinuxError::Access);
                    }
                    if decommit {
                        // Prove the final split fits before breaking any leaf.
                        // PendingUnmap excludes edits to these intervals.
                        self.regions
                            .permissions(slot)
                            .as_ref()
                            .ok_or(LinuxError::Access)?
                            .changed(range, Protection::None)?;
                    }
                    self.unmap_owned(
                        space.actor,
                        deadline_ns,
                        selector(self.subject().generation, REGION_CAP + slot as u32),
                        offset,
                        length,
                        request_id,
                        operation,
                    )
                    .map_err(errno)
                })();
                match result {
                    Ok(()) => Ok(Outcome::Complete(0)),
                    Err(LinuxError::Again) if self.header.pending_unmap.is_some() => {
                        Ok(Outcome::Pending)
                    }
                    Err(error) if self.header.pending_unmap.is_some() => Err(error),
                    Err(LinuxError::Again) => Err(LinuxError::Again),
                    Err(error) => Ok(Outcome::Refused(error)),
                }
            }
            linux_vm::Call::Mprotect {
                address,
                length,
                protection,
            } => {
                if length == 0 {
                    if !address.is_multiple_of(PAGE as u64) {
                        return Err(LinuxError::Invalid);
                    }
                    self.linux_empty_completion(space.actor, deadline_ns, request_id, operation)?;
                    return Ok(Outcome::Complete(0));
                }
                let (slot, offset) = self
                    .linux_live_range(address, length)?
                    .ok_or(LinuxError::NoMemory)?;
                let first = offset / PAGE as u64;
                let end = first + length / PAGE as u64;
                if protection.readable() {
                    self.check_mapping_range(address, length).map_err(errno)?;
                    if let Some(lease) = (*self.regions.backing(slot)) {
                        self.header.backings.check_protection(
                            lease,
                            self.subject(),
                            self.header.mapping_authority,
                            protection,
                        )?;
                    }
                }
                let permissions = (*self.regions.permissions(slot))
                    .as_ref()
                    .ok_or(LinuxError::Access)?;
                let next = permissions.changed(first..end, protection)?;
                match self.protect_owned(
                    space.actor,
                    deadline_ns,
                    request_id,
                    operation,
                    slot,
                    first,
                    end,
                    protection,
                    next,
                ) {
                    Ok(()) => Ok(Outcome::Complete(0)),
                    Err(Errno::Again) if self.header.pending_protect.is_some() => {
                        Ok(Outcome::Pending)
                    }
                    Err(error) => Err(errno(error)),
                }
            }
            linux_vm::Call::Seal { fd, seals } => {
                let holder = self.subject();
                let authority = self.header.mapping_authority;
                // The receipt obligation is checked before any seal bit can
                // change. `record` below cannot fail after this preflight.
                self.reserve_completion(self.active_pages(), self.completion_runs())
                    .map_err(errno)?;
                // The native backing registry yields a typed error (EPERM for
                // F_SEAL_SEAL, EBUSY for a live writer, EINVAL for a non-memfd
                // descriptor, EACCES for an unknown/closed FD). Preserve that
                // exact class across the metadata gate instead of collapsing
                // it into the retryable EAGAIN used for pending BBM.
                let mut backing_error = None;
                let value = try_metadata(space.actor, deadline_ns, || {
                    let value = match seals {
                        None => match self.header.backings.seals(holder, fd, authority) {
                            Ok(value) => u64::from(value),
                            Err(error) => {
                                backing_error = Some(error);
                                return Err(Errno::Auth);
                            }
                        },
                        Some(mask) => {
                            match self.header.backings.add_seals(holder, fd, authority, mask) {
                                Ok(_) => 0,
                                Err(error) => {
                                    backing_error = Some(error);
                                    return Err(Errno::Auth);
                                }
                            }
                        }
                    };
                    // F_GET_SEALS replays its reported mask; F_ADD_SEALS is a
                    // zero-result mutation. Both keep the original request
                    // key so a duplicate call cannot add a second seal.
                    let region = if seals.is_none() {
                        usize::try_from(value).unwrap_or(usize::MAX)
                    } else {
                        usize::MAX
                    };
                    self.record(request_id, operation, region);
                    Ok(value)
                });
                match value {
                    Ok(value) => Ok(Outcome::Complete(value)),
                    Err(_) if backing_error.is_some() => Err(backing_error.unwrap()),
                    Err(error) => Err(errno(error)),
                }
            }
        }
    }

    fn linux_empty_completion(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        request_id: u64,
        operation: Operation,
    ) -> Result<(), LinuxError> {
        self.reserve_completion(self.active_pages(), self.completion_runs())
            .map_err(errno)?;
        // No-op completions also retain the original key. Replaying an old
        // munmap after VA reuse must not remove a later allocation.
        try_metadata(holder, deadline_ns, || {
            self.record(request_id, operation, usize::MAX);
            Ok(())
        })
        .map_err(errno)
    }

    fn linux_choose(
        &mut self,
        hint: u64,
        pages: u64,
        protection: Protection,
        fixed: bool,
        backing: linux_vm::Backing,
    ) -> Result<u64, LinuxError> {
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if self.process_layout().is_some() {
            return self.process_choose(hint, pages, protection, fixed, backing);
        }
        #[cfg(not(feature = "v0303-browser-runtime-trial"))]
        let _ = backing;
        let length = pages.checked_mul(PAGE as u64).ok_or(LinuxError::NoMemory)?;
        if fixed {
            if hint == 0 || !hint.is_multiple_of(PAGE as u64) {
                return Err(LinuxError::Invalid);
            }
            let start = self.choose(hint, pages).map_err(errno)?;
            let address = self.header.base + start * PAGE as u64;
            if protection.readable() {
                self.check_mapping_range(address, length).map_err(errno)?;
            }
            return Ok(address);
        }
        if hint != 0
            && let Ok(start) = self.choose(hint, pages)
        {
            let address = self.header.base + start * PAGE as u64;
            if !protection.readable() || self.check_mapping_range(address, length).is_ok() {
                return Ok(address);
            }
        }
        let mut occupied = [None; 2];
        if self.browser_trial() && protection.readable() {
            let sandbox = BrowserLayout::trial_v1().v8().sandbox;
            let first = (sandbox.start - self.header.base) / PAGE as u64;
            let end = (sandbox.end - self.header.base) / PAGE as u64;
            occupied[0] = Some(managed(Region::new(0, first)).map_err(errno)?);
            occupied[1] =
                Some(managed(Region::new(end, self.header.region.pages() - end)).map_err(errno)?);
        }
        let start = managed(first_fit_regions(
            self.header.region.pages(),
            pages,
            self.regions
                .iter()
                .flatten()
                .chain(occupied.iter().flatten()),
        ))
        .map_err(errno)?;
        Ok(self.header.base + start * PAGE as u64)
    }

    // Current slice: one fully live extent, or entirely unmapped space. Cross
    // reservation/hole ranges are explicitly unsupported before any effect.
    fn linux_live_range(
        &self,
        address: u64,
        length: u64,
    ) -> Result<Option<(usize, u64)>, LinuxError> {
        if length == 0
            || !length.is_multiple_of(PAGE as u64)
            || !address.is_multiple_of(PAGE as u64)
            || address < self.header.base
            || address
                .checked_add(length)
                .is_none_or(|end| end > self.header.region.end())
        {
            return Err(LinuxError::Invalid);
        }
        let start = (address - self.header.base) / PAGE as u64;
        let pages = length / PAGE as u64;
        let mut found = None;
        for (slot, region) in self
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, r)| r.as_ref().map(|r| (slot, r)))
        {
            if !region
                .overlaps(start, pages)
                .map_err(|_| LinuxError::Invalid)?
            {
                continue;
            }
            if (*self.regions.permissions(slot)).is_none() {
                return Err(LinuxError::Access);
            }
            if found.is_some() {
                return Err(LinuxError::NotSupported);
            }
            let offset = start
                .checked_sub(region.start())
                .ok_or(LinuxError::NotSupported)?
                * PAGE as u64;
            region
                .range(offset, pages, PAGE as u64)
                .map_err(|_| LinuxError::NotSupported)?;
            found = Some((slot, offset));
        }
        Ok(found)
    }
}

#[cfg(feature = "v0303-browser-runtime-trial")]
impl Vm<'_> {
    pub(super) fn process_layout(&self) -> Option<ProcessLayout> {
        (self.header.region.geometry() == placement::AnonymousGeometry::BrowserProcess352GiBV2)
            .then(|| ProcessLayout::candidate(self.header.browser_class))
    }

    pub(super) fn process_reserve_address(
        &mut self,
        hint: u64,
        pages: u64,
        flags: u64,
    ) -> Result<u64, Errno> {
        let protection = if flags == 0 {
            Protection::None
        } else {
            Protection::ReadWrite
        };
        self.process_choose(
            hint,
            pages,
            protection,
            hint != 0,
            linux_vm::Backing::Anonymous,
        )
        .map_err(backing_errno)
    }

    fn process_choose(
        &mut self,
        hint: u64,
        pages: u64,
        protection: Protection,
        fixed: bool,
        backing: linux_vm::Backing,
    ) -> Result<u64, LinuxError> {
        use cyxia_kernel_core::security::memory::virtual_ranges::first_fit_aligned_regions;
        use linux_vm::Backing;
        let layout = self.process_layout().ok_or(LinuxError::Access)?;
        let bytes = pages.checked_mul(PAGE as u64).ok_or(LinuxError::NoMemory)?;
        let (purpose, alignment) = match backing {
            Backing::File { .. } => (Purpose::File, PAGE as u64),
            Backing::AnonymousShared => (Purpose::SharedIpc, PAGE as u64),
            Backing::RuntimePadding => {
                if !fixed || bytes != 65536 || protection != Protection::None {
                    return Err(LinuxError::Access);
                }
                (Purpose::File, PAGE as u64)
            }
            Backing::ProcessPrivate {
                alignment,
                jit: true,
            } => (Purpose::JitCode, alignment),
            Backing::Anonymous | Backing::ProcessPrivate { jit: false, .. } => {
                let alignment = match backing {
                    Backing::ProcessPrivate { alignment, .. } => alignment,
                    _ => PAGE as u64,
                };
                let purpose = if bytes == V8_RESERVATION_BYTES {
                    if protection != Protection::None {
                        return Err(LinuxError::Access);
                    }
                    Purpose::V8Reservation
                } else if fixed
                    && layout
                        .check_mapping(Purpose::PointerTables, hint, bytes)
                        .is_ok()
                {
                    Purpose::PointerTables
                } else {
                    Purpose::Anonymous
                };
                (purpose, alignment)
            }
        };
        if alignment < PAGE as u64
            || !alignment.is_power_of_two()
            || !self.header.base.is_multiple_of(alignment)
            || fixed && (hint == 0 || !hint.is_multiple_of(alignment))
        {
            return Err(LinuxError::Invalid);
        }
        let mut window = managed(layout.reservation_window(purpose)).map_err(errno)?;
        if !fixed && purpose == Purpose::Anonymous {
            // brk grows at a fixed address. Neither first-fit allocation nor
            // an ordinary placement hint should steal its future headroom.
            window.start += cyxia_kernel_core::security::memory::browser_layout::PROCESS_BRK_BYTES;
        }
        if window.start < self.header.base || window.end > self.header.region.end() {
            return Err(LinuxError::Access);
        }
        // The V8 envelope and signed loader have fixed placement. Fresh
        // anonymous/file/IPC mappings never fall back to a predictable hint.
        #[cfg(feature = "v0303-browser-profile")]
        if !fixed && layout.aslr_window(purpose).is_some() {
            use cyxia_kernel_core::security::memory::virtual_ranges::randomized_fit_regions;
            let first = (window.start - self.header.base) / PAGE as u64;
            let end = (window.end - self.header.base) / PAGE as u64;
            let draws = browser_profile::draws(&mut self.header.placement_rng)?;
            let start = randomized_fit_regions(
                self.header.region.pages(),
                first..end,
                pages,
                alignment / PAGE as u64,
                &draws[..],
                self.regions.iter().flatten(),
            )
            .map_err(|_| LinuxError::NoMemory)?;
            let base = self.header.region.page_address(start).ok_or(LinuxError::NoMemory)?;
            layout.check_random_candidate(purpose, base, bytes).map_err(|_| LinuxError::Access)?;
            browser_profile::observe_placement(purpose);
            return Ok(base);
        }
        if hint >= window.start
            && hint.is_multiple_of(alignment)
            && hint.checked_add(bytes).is_some_and(|end| end <= window.end)
        {
            match self.choose(hint, pages) {
                Ok(_) => return Ok(hint),
                Err(error) if fixed => return Err(errno(error)),
                Err(_) => (),
            }
        } else if fixed {
            return Err(LinuxError::Access);
        }
        let first = (window.start - self.header.base) / PAGE as u64;
        let end = (window.end - self.header.base) / PAGE as u64;
        let start = managed(first_fit_aligned_regions(
            self.header.region.pages(),
            first..end,
            pages,
            alignment / PAGE as u64,
            self.regions.iter().flatten(),
        ))
        .map_err(errno)?;
        self.header
            .region
            .page_address(start)
            .ok_or(LinuxError::NoMemory)
    }
}
