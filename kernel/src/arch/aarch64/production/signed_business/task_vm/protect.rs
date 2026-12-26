//! Permission changes retain backing and original request identity across BBM.
use super::*;

impl Mapping {
    // A shared frame on a MAP_PRIVATE lease is a pristine snapshot. Leave
    // the leaf invalid on upgrade. Its next access faults in a private copy
    // under the same versioned lease, admission checks and page budget.
    fn protected(self, protection: Protection, lease: Option<MappingLease>) -> Option<Self> {
        if self.shared && protection.writable() && lease.is_some_and(|lease| !lease.shared()) {
            return None;
        }
        Some(Self {
            present: protection.readable(),
            write: protection.writable(),
            ..self
        })
    }
}

impl Vm<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn protect_owned(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        id: u64,
        operation: Operation,
        slot: usize,
        first: u64,
        end: u64,
        protection: Protection,
        permissions: Permissions<MAX_PAGES>,
    ) -> Result<(), Errno> {
        if self.header.pending_unmap.is_some() || self.header.pending_protect.is_some() {
            return Err(Errno::Again);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage::ZERO)?;
        managed(self.validate_leaves())?;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.jit_overlaps(
            self.header.base + (region.start() + first) * PAGE as u64,
            (end - first) * PAGE as u64,
        ) {
            return Err(Errno::Auth);
        }
        if let Some(lease) = (*self.regions.backing(slot)).filter(|_| protection.readable()) {
            managed(
                self.header
                    .backings
                    .check_protection(lease, holder, self.header.mapping_authority, protection)
                    .map_err(backing::native),
            )?;
        }
        self.receipts.prepare(id, operation)?;
        if let Err(error) = self.begin_protect_batch(
            holder,
            deadline_ns,
            id,
            operation,
            slot,
            first,
            end,
            protection,
            permissions,
            0,
        ) {
            self.cancel_memory_without_custody(id, operation);
            return Err(error);
        }
        if self.header.pending_protect.is_some() {
            // The accepted batch owns its original receipt, fence and pins.
            // Return with the leaves broken; ACK, revalidation and settlement
            // consume the next paid continuation instead of this preflight turn.
            Err(Errno::Again)
        } else {
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_protect_batch(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        id: u64,
        operation: Operation,
        slot: usize,
        first: u64,
        end: u64,
        protection: Protection,
        permissions: Permissions<MAX_PAGES>,
        previous_fence: u64,
    ) -> Result<(), Errno> {
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        let mut offsets = [None; MAX_PAGES];
        let mut requests = [None; MAX_PAGES];
        let mut count = 0usize;
        let mut changes = 0usize;
        // Select the first bounded prefix in VA order, independently of sparse
        // insertion order. The completed prefix's permissions are published as
        // truth while the original operation/fence still closes user entry.
        for (_, offset, state) in self
            .states
            .iter()
            .filter(|(r, p, _)| *r == slot && (first..end).contains(p))
        {
            let Some(mapping) = state.mapping() else {
                continue;
            };
            if mapping.present == protection.readable() && mapping.write == protection.writable() {
                continue;
            }
            changes += 1;
            let position = offsets[..count]
                .iter()
                .position(|p| p.unwrap() > offset)
                .unwrap_or(count);
            if position < MAX_PAGES {
                for i in (position + 1..(count + 1).min(MAX_PAGES)).rev() {
                    offsets[i] = offsets[i - 1];
                }
                offsets[position] = Some(offset);
                count = (count + 1).min(MAX_PAGES);
            }
        }
        let next_first = if changes > MAX_PAGES {
            offsets[count - 1].unwrap() + 1
        } else {
            end
        };
        let permissions = if next_first < end {
            (*self.regions.permissions(slot))
                .ok_or(Errno::Auth)?
                .changed(first..next_first, protection)
                .map_err(|_| Errno::NoMemory)?
        } else {
            permissions
        };
        for (n, offset) in offsets
            .iter()
            .enumerate()
            .filter_map(|(n, p)| p.map(|p| (n, p)))
        {
            let mapping = self.states.get(slot, offset).unwrap().mapping().unwrap();
            if mapping.present {
                let next = mapping.protected(protection, *self.regions.backing(slot));
                requests[n] = Some(TransitionRequest {
                    address_space_id: self.subject().id,
                    address_space_generation: self.header.owner_binding.asid_generation(),
                    va: self.header.base + (region.start() + offset) * PAGE as u64,
                    old_pte: managed(mapping.descriptor())?,
                    proposed_pte: managed(next.map_or(Ok(0), Mapping::descriptor))?,
                });
            }
        }
        if count == 0 {
            return try_metadata(holder, deadline_ns, || {
                managed(with_business_ledger(|_| {
                    admit_vm(self.subject(), Some(deadline_ns))?;
                    if let Some(lease) = (*self.regions.backing(slot)) {
                        let aggregate = permissions.aggregate_in(|range| {
                            region
                                .overlaps(region.start() + range.start, range.end - range.start)
                                .unwrap_or(false)
                        });
                        self.header
                            .backings
                            .publish_protection(
                                lease,
                                holder,
                                self.header.mapping_authority,
                                aggregate,
                            )
                            .map_err(backing::native)?;
                    }
                    *self.regions.permissions_mut(slot) = Some(permissions);
                    self.record(id, operation, slot);
                    Ok(())
                }))
            });
        }
        // Reserve the refusal representation before any side effect. Only
        // leaves actually broken by this operation become inaccessible on
        // failed revalidation; untouched RW aliases must keep their true
        // metadata and the source's writable-mapping responsibility.
        let mut refused_permissions = (*self.regions.permissions(slot)).ok_or(Errno::Auth)?;
        for offset in offsets.into_iter().flatten() {
            refused_permissions = refused_permissions
                .changed(offset..offset + 1, Protection::None)
                .map_err(|_| Errno::NoMemory)?;
        }
        try_metadata(holder, deadline_ns, || {
            managed(with_business_ledger(|ledger| {
                admit_vm(self.subject(), Some(deadline_ns))?;
                with_transitions(|transitions| {
                    let (_, cpu, _) = owner_context::authorize(self.subject())?;
                    let (fence, targets) = if previous_fence == 0 {
                        self.begin_execution_fence()?
                    } else {
                        (
                            self.header
                                .fence_sequence
                                .checked_add(1)
                                .ok_or(SvcError::Capacity)?,
                            self.header.execution.generations(),
                        )
                    };
                    let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
                    let tickets =
                        match transitions.begin_for_targets(cpu, &mut sequence, &requests, targets)
                        {
                            Ok(tickets) => tickets,
                            Err(error) => {
                                if previous_fence == 0 {
                                    self.cancel_unpublished_execution_fence(fence)
                                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                                }
                                return Err(error);
                            }
                        };
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    if previous_fence != 0 {
                        tlb_requests::finish(self.header.owner_binding, previous_fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header
                            .execution
                            .next_phase(previous_fence, fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.fence_sequence = fence;
                    }
                    // Publish custody before the first pin or descriptor write.
                    // Subsequent invariant failures fail stopped with this record.
                    self.header.pending_protect = Some(PendingProtect {
                        receipt: Receipt {
                            id,
                            operation,
                            region: slot,
                            error: None,
                        },
                        fence,
                        first,
                        end,
                        next_first,
                        batch_complete: false,
                        permissions,
                        refused_permissions,
                        protection,
                        tickets,
                        requests,
                        offsets,
                    });
                    for (n, offset) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, p)| p.map(|p| (n, p)))
                    {
                        let mapping = self.states.get(slot, offset).unwrap().mapping().unwrap();
                        self.tables
                            .with_leaf(ledger, region.start() + offset, |ledger, entry| {
                                ledger.retain(mapping.frame.handle, Reference::Pin, |pa| {
                                    if pa != mapping.frame.address {
                                        return Err(SvcError::Stale);
                                    }
                                    Ok(())
                                })?;
                                if let Some(request) = requests[n] {
                                    entry.compare_replace(request.old_pte, 0)?;
                                } else if entry.read() != 0 {
                                    return Err(SvcError::Conflict);
                                }
                                Ok(())
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    publish_breaks();
                    self.header
                        .execution
                        .mark_invalidated(fence)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    for ticket in tickets.into_iter().flatten() {
                        transitions
                            .wait_ack(ticket, 0)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    Ok(())
                })
            }))
        })?;
        Ok(())
    }

    pub(super) fn advance_protect(&mut self) -> Result<(), Errno> {
        let Some(pending) = self.header.pending_protect else {
            return Ok(());
        };
        if pending.batch_complete {
            let slot = pending.receipt.region;
            let next = (*self.regions.permissions(slot))
                .ok_or(Errno::Auth)
                .and_then(|current| {
                    current
                        .changed(pending.next_first..pending.end, pending.protection)
                        .map_err(|_| Errno::NoMemory)
                });
            let result = next.and_then(|next| {
                self.begin_protect_batch(
                    self.subject(),
                    u64::MAX,
                    pending.receipt.id,
                    pending.receipt.operation,
                    slot,
                    pending.next_first,
                    pending.end,
                    pending.protection,
                    next,
                    pending.fence,
                )
            });
            match result {
                Ok(()) | Err(Errno::Again) => return Err(Errno::Again),
                Err(error) => {
                    // Earlier batches are committed, and their true permissions
                    // remain installed. A failed later preflight creates no new
                    // effects and records this exact partial failure once.
                    managed(self.finish_execution_fence(pending.fence))?;
                    self.header.pending_protect = None;
                    self.record(pending.receipt.id, pending.receipt.operation, slot);
                    self.receipts
                        .set_error(pending.receipt.id, error)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    return Err(error);
                }
            }
        }
        self.acknowledge_targets(pending.fence, &pending.tickets)?;
        if self.header.execution.pending_mask() != 0 {
            return Err(Errno::Again);
        }
        let slot = pending.receipt.region;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        // Only the bounded private VM has a qualified RAM slot. Shared,
        // fork/JIT-capable and extended-owner profiles retain residency.
        #[cfg(feature = "v040-cold-anon")]
        let allow_cold = !cfg!(feature = "v0303-native-owner-trial")
            && pending.protection == Protection::None
            && self.regions.backing(slot).is_none()
            && self.header.cold.ram_available()
            && self
                .preflight_budget(VmUsage {
                    committed_pages: 1,
                    ..VmUsage::ZERO
                })
                .is_ok();
        let may_make = managed(with_business_ledger(|ledger| {
            with_transitions(|transitions| {
                // Check the whole batch before any make, pin release or finish.
                // A missing CPU ACK is an ordinary continuation, never fatal.
                for (n, offset) in pending
                    .offsets
                    .iter()
                    .enumerate()
                    .filter_map(|(n, p)| p.map(|p| (n, p)))
                {
                    let observed = self.tables.read_leaf(region.start() + offset)?;
                    if let Some(ticket) = pending.tickets[n] {
                        transitions.verify_invalid(
                            ticket,
                            pending.requests[n].ok_or(SvcError::Conflict)?,
                            observed,
                        )?;
                    } else if observed != 0 {
                        return Err(SvcError::Conflict);
                    }
                }
                // The admission fence may close while acknowledgements are
                // pending. Revalidate at this publication boundary, after
                // checking the whole batch and before the first make.
                let may_make = !self.header.retiring
                    && revalidate_vm_make(self.subject()).is_ok()
                    && (!pending.protection.readable()
                        || (*self.regions.backing(slot)).is_none_or(|lease| {
                            self.header
                                .backings
                                .check_protection(
                                    lease,
                                    self.subject(),
                                    self.header.mapping_authority,
                                    pending.protection,
                                )
                                .is_ok()
                        }));
                let protection = if may_make {
                    pending.protection
                } else {
                    Protection::None
                };
                let next_permissions = if may_make {
                    pending.permissions
                } else {
                    pending.refused_permissions
                };
                let aggregate = next_permissions.aggregate_in(|range| {
                    region
                        .overlaps(region.start() + range.start, range.end - range.start)
                        .unwrap_or(false)
                });
                for (n, offset) in pending
                    .offsets
                    .iter()
                    .enumerate()
                    .filter_map(|(n, p)| p.map(|p| (n, p)))
                {
                    let previous = self.states.get(slot, offset).unwrap().mapping().unwrap();
                    let next = previous.protected(protection, *self.regions.backing(slot));
                    #[cfg(feature = "v040-cold-anon")]
                    let cold_target = if may_make && allow_cold {
                        self.try_cold_write(ledger, &pending, offset, previous)
                    } else {
                        None
                    };
                    #[cfg(feature = "v040-cold-anon")]
                    let next = next.filter(|_| cold_target.is_none());
                    self.tables
                        .with_leaf(ledger, region.start() + offset, |ledger, entry| {
                            if let Some(mapping) = next.filter(|mapping| mapping.present) {
                                publish_leaf(entry, mapping, self.asid())?;
                            } else if entry.read() != 0 {
                                return Err(SvcError::Conflict);
                            }
                            if let Some(ticket) = pending.tickets[n] {
                                if may_make {
                                    transitions.finish(
                                        ticket,
                                        pending.requests[n].unwrap(),
                                        entry.read(),
                                    )?;
                                } else {
                                    transitions.finish_invalid(
                                        ticket,
                                        pending.requests[n].unwrap(),
                                        entry.read(),
                                    )?;
                                }
                            }
                            if next.is_none() {
                                ledger.release_ref(
                                    previous.frame.handle,
                                    Reference::Mapping,
                                    |pa| {
                                        if pa != previous.frame.address {
                                            return Err(SvcError::Stale);
                                        }
                                        Ok(())
                                    },
                                )?;
                            }
                            ledger.release_ref(
                                previous.frame.handle,
                                Reference::Pin,
                                |_| Ok(()),
                            )?;
                            Ok(())
                        })
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    let state = self.states.get_mut(slot, offset).unwrap();
                    state.set_mapping(next);
                    #[cfg(feature = "v040-cold-anon")]
                    if let Some(target) = cold_target {
                        state.hold_reserved(target, &mut self.header.pending_frames);
                        state.reserved_committed = false;
                        // The old leaf, mapping and pin are all gone. Keep
                        // the new target charged across later refaults.
                        reclaim(ledger, previous.frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.cold.publish();
                    }
                    if next.is_none() && !state.has_reserved() {
                        self.states.remove(slot, offset);
                    }
                }
                if let Some(lease) = (*self.regions.backing(slot)) {
                    self.header
                        .backings
                        .publish_protection(
                            lease,
                            self.subject(),
                            self.header.mapping_authority,
                            aggregate,
                        )
                        .map_err(backing::native)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
                Ok(may_make)
            })
        }))?;
        *self.regions.permissions_mut(slot) = Some(if may_make {
            pending.permissions
        } else {
            pending.refused_permissions
        });
        if may_make && pending.next_first < pending.end {
            self.header.pending_protect.as_mut().unwrap().batch_complete = true;
            return Err(Errno::Again);
        }
        managed(self.finish_execution_fence(pending.fence))?;
        self.header.pending_protect = None;
        self.record(pending.receipt.id, pending.receipt.operation, slot);
        if may_make {
            Ok(())
        } else {
            self.receipts
                .set_error(pending.receipt.id, Errno::Auth)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            Err(Errno::Auth)
        }
    }
}
