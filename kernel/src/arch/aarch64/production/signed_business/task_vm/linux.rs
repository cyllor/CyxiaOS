//! Explicit internal Linux VM trial using the existing native VM owner.
//!
//! This module is reachable only with v0303-linux-vm-trial. It is not connected
//! to Linux package admission: production AbiBinding still rejects Linux calls.
//! A future trusted process owner must keep the kernel-generated request_id and
//! stopped context when Pending is returned. It must not expose Pending as a
//! Linux errno, execute a later syscall, or replace the original request key.
use super::*;

type LinuxError = linux_vm::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) enum Outcome {
    Complete(u64),
    Pending,
}

fn errno(error: Errno) -> LinuxError {
    match error {
        Errno::Auth => LinuxError::Access,
        Errno::Stale => LinuxError::Stale,
        Errno::Conflict => LinuxError::Exists,
        Errno::Capacity | Errno::NoMemory | Errno::Budget | Errno::NoSpace => LinuxError::NoMemory,
        Errno::Again | Errno::Busy => LinuxError::Again,
        Errno::Fault => LinuxError::Fault,
        Errno::Unsupported => LinuxError::NotSupported,
        Errno::Io => LinuxError::Io,
        _ => LinuxError::Invalid,
    }
}

#[allow(dead_code)]
impl Vm {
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
        if !is_live_epoch(space.actor.generation) || self.tables.leaf(space, self.base).is_err() {
            return Err(LinuxError::Access);
        }
        let operation = Operation::Linux(call);
        if let Some(slot) = self.retry(request_id, operation).map_err(errno)? {
            return Ok(Outcome::Complete(match call {
                linux_vm::Call::Mmap { .. } => {
                    self.base + self.regions[slot].unwrap().start() * PAGE as u64
                }
                _ => 0,
            }));
        }
        if let Some(pending) = self.pending_unmap {
            if pending.receipt.id != request_id {
                return Err(LinuxError::Again);
            }
            if pending.receipt.operation != operation {
                return Err(LinuxError::Invalid);
            }
            return match self.advance_unmap() {
                Ok(()) => Ok(Outcome::Complete(0)),
                Err(Errno::Again) => Ok(Outcome::Pending),
                Err(error) => Err(errno(error)),
            };
        }
        match call {
            linux_vm::Call::Mmap {
                hint,
                length,
                protection,
                fixed_noreplace,
            } => {
                if length == 0 || !length.is_multiple_of(PAGE as u64) {
                    return Err(LinuxError::Invalid);
                }
                let pages = length / PAGE as u64;
                let address = self.linux_choose(hint, pages, protection, fixed_noreplace)?;
                let permissions = Permissions::new(pages, protection)?;
                let slot = try_metadata(space.actor, deadline_ns, || {
                    self.reserve_owned(
                        deadline_ns,
                        address,
                        length,
                        0,
                        request_id,
                        operation,
                        Some(permissions),
                    )
                })
                .map_err(errno)?;
                Ok(Outcome::Complete(
                    self.base + self.regions[slot].unwrap().start() * PAGE as u64,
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
                    selector(self.owner.generation, REGION_CAP + slot as u32),
                    offset,
                    length,
                    request_id,
                    operation,
                );
                match result {
                    Ok(()) => Ok(Outcome::Complete(0)),
                    Err(Errno::Again)
                        if self.pending_unmap.is_some_and(|pending| {
                            pending.receipt.id == request_id
                                && pending.receipt.operation == operation
                        }) =>
                    {
                        Ok(Outcome::Pending)
                    }
                    Err(error) => Err(errno(error)),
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
                }
                let permissions = self.permissions[slot].as_ref().ok_or(LinuxError::Access)?;
                // Collect the mapped leaves whose write permission changes.
                // A write-permission change on a live leaf is a real
                // break-before-make transition, never metadata-only success.
                // mapped->PROT_NONE needs a NONE-capable leaf or a
                // committed-unpublished frame state this owner cannot yet
                // express without re-zeroing data, and a native owned
                // commitment is never rewritten by the Linux trial; both fail
                // closed before any effect.
                let mut requests = [None; MAX_PAGES];
                let mut offsets = [None; MAX_PAGES];
                let mut count = 0;
                let region = self.regions[slot].unwrap();
                for (_, page, state) in self
                    .states
                    .iter()
                    .filter(|(region, page, _)| *region == slot && (first..end).contains(page))
                {
                    let Some(mapping) = state.mapping else { continue };
                    if protection == Protection::None || mapping.owned {
                        return Err(LinuxError::NotSupported);
                    }
                    let new_write = protection.writable();
                    if mapping.write == new_write {
                        continue;
                    }
                    if count == MAX_PAGES {
                        return Err(LinuxError::NoMemory);
                    }
                    let old_pte =
                        mmu::encode_user_leaf(PhysAddr(mapping.frame.address), mapping.write, false)
                            .map_err(|_| LinuxError::Io)?;
                    let proposed_pte =
                        mmu::encode_user_leaf(PhysAddr(mapping.frame.address), new_write, false)
                            .map_err(|_| LinuxError::Io)?;
                    requests[count] = Some(TransitionRequest {
                        address_space_id: u64::from(self.owner.slot),
                        address_space_generation: self.owner.generation,
                        va: self.base + (region.start() + page) * PAGE as u64,
                        old_pte,
                        proposed_pte,
                    });
                    offsets[count] = Some(page);
                    count += 1;
                }
                let next = permissions.changed(first..end, protection)?;
                self.reserve_completion(self.active_pages(), self.completion_runs())
                    .map_err(errno)?;
                self.preflight_budget(VmUsage::ZERO).map_err(errno)?;
                self.validate_leaves().map_err(|_| LinuxError::Io)?;
                let new_write = protection.writable();
                try_metadata(space.actor, deadline_ns, || {
                    managed(with_business_ledger(|ledger| {
                        admit_vm(self.owner.generation, Some(deadline_ns))?;
                        if count != 0 {
                            with_transitions(|transitions| {
                                self.linux_reprotect_mapped(
                                    ledger,
                                    transitions,
                                    slot,
                                    &requests,
                                    &offsets,
                                    new_write,
                                )
                            })?;
                        }
                        self.permissions[slot] = Some(next);
                        self.record(request_id, operation, slot);
                        Ok(())
                    }))
                })
                .map_err(errno)?;
                Ok(Outcome::Complete(0))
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

    /// Break-before-make for live leaves whose write permission changes. The
    /// caller preflighted capacity, budget, leaves and admission and holds the
    /// metadata gate. Every affected leaf is invalidated, the break is
    /// broadcast-invalidated and acknowledged, then the changed permission is
    /// republished and each transition settled. The data frame and its mapping
    /// reference are retained throughout (no reclaim, no re-zero), so contents
    /// survive the protection change. An unexpected identity failure mid
    /// protocol is a fail-stop, exactly as in the native map/unmap owners.
    fn linux_reprotect_mapped(
        &mut self,
        ledger: &mut Ledger<'_>,
        transitions: &mut TransitionPage,
        slot: usize,
        requests: &[Option<TransitionRequest>; MAX_PAGES],
        offsets: &[Option<u64>; MAX_PAGES],
        new_write: bool,
    ) -> Result<(), SvcError> {
        let region = self.regions[slot].unwrap();
        let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
        let tickets =
            transitions.begin(GROUP_CPU, self.owner.generation, &mut sequence, requests)?;
        V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
        // Break: invalidate each affected leaf under a temporary custody pin.
        for (n, offset) in offsets
            .iter()
            .enumerate()
            .filter_map(|(n, offset)| offset.map(|o| (n, o)))
        {
            if tickets[n].is_none() {
                continue;
            }
            let frame = self.states.get(slot, offset).unwrap().mapping.unwrap().frame;
            self.tables
                .with_leaf(ledger, region.start() + offset, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Pin, |pa| {
                        if pa != frame.address {
                            return Err(SvcError::Stale);
                        }
                        Ok(())
                    })?;
                    entry.compare_replace(requests[n].unwrap().old_pte, 0)
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        }
        publish_breaks();
        for (n, offset) in offsets
            .iter()
            .enumerate()
            .filter_map(|(n, offset)| offset.map(|o| (n, o)))
        {
            if let Some(ticket) = tickets[n] {
                let observed = self
                    .tables
                    .read_leaf(region.start() + offset)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                transitions
                    .wait_ack(ticket, observed)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        // Only this CPU loads the owner ASID; its completed TLBI establishes
        // the break ACK before any leaf is made valid again.
        invalidate_user_asid(OWNER_ASID);
        for n in 0..MAX_PAGES {
            if let Some(ticket) = tickets[n] {
                transitions
                    .acknowledge(ticket, GROUP_CPU, self.owner.generation)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        // Make: republish the changed write permission, settle the transition
        // and release only the temporary break pin. The mapping reference and
        // the committed data frame are retained.
        for (n, offset) in offsets
            .iter()
            .enumerate()
            .filter_map(|(n, offset)| offset.map(|o| (n, o)))
        {
            let Some(ticket) = tickets[n] else { continue };
            let frame = self.states.get(slot, offset).unwrap().mapping.unwrap().frame;
            self.tables
                .with_leaf(ledger, region.start() + offset, |_, entry| {
                    publish_leaf(
                        entry,
                        Mapping {
                            frame,
                            owned: false,
                            write: new_write,
                        },
                    )
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            self.states
                .get_mut(slot, offset)
                .unwrap()
                .mapping
                .as_mut()
                .unwrap()
                .write = new_write;
            let observed = self
                .tables
                .read_leaf(region.start() + offset)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            transitions
                .finish(ticket, requests[n].unwrap(), observed)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            ledger.release_ref(frame.handle, Reference::Pin, |_| Ok(()))?;
        }
        Ok(())
    }

    fn linux_choose(
        &self,
        hint: u64,
        pages: u64,
        protection: Protection,
        fixed: bool,
    ) -> Result<u64, LinuxError> {
        let length = pages.checked_mul(PAGE as u64).ok_or(LinuxError::NoMemory)?;
        if fixed {
            if hint == 0 || !hint.is_multiple_of(PAGE as u64) {
                return Err(LinuxError::Invalid);
            }
            let start = self.choose(hint, pages).map_err(errno)?;
            let address = self.base + start * PAGE as u64;
            if protection.readable() {
                self.check_mapping_range(address, length).map_err(errno)?;
            }
            return Ok(address);
        }
        if hint != 0
            && let Ok(start) = self.choose(hint, pages)
        {
            let address = self.base + start * PAGE as u64;
            if !protection.readable() || self.check_mapping_range(address, length).is_ok() {
                return Ok(address);
            }
        }
        let mut occupied = [None; REGION_SLOTS + 2];
        occupied[..REGION_SLOTS].copy_from_slice(&self.regions);
        if self.browser_trial() && protection.readable() {
            let sandbox = BrowserLayout::trial_v1().v8().sandbox;
            let first = (sandbox.start - self.base) / PAGE as u64;
            let end = (sandbox.end - self.base) / PAGE as u64;
            occupied[REGION_SLOTS] = Some(managed(Region::new(0, first)).map_err(errno)?);
            occupied[REGION_SLOTS + 1] =
                Some(managed(Region::new(end, self.region.pages() - end)).map_err(errno)?);
        }
        let start = managed(first_fit(self.region.pages(), pages, &occupied)).map_err(errno)?;
        Ok(self.base + start * PAGE as u64)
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
            || address < self.base
            || address
                .checked_add(length)
                .is_none_or(|end| end > self.region.end())
        {
            return Err(LinuxError::Invalid);
        }
        let start = (address - self.base) / PAGE as u64;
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
            if self.permissions[slot].is_none() {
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
