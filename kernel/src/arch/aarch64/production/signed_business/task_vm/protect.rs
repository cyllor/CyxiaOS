//! Permission changes retain backing and original request identity across BBM.
use super::*;

impl Vm {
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
        if self.pending_unmap.is_some() || self.pending_protect.is_some() {
            return Err(Errno::Again);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage::ZERO)?;
        managed(self.validate_leaves())?;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.jit_overlaps(self.base + (region.start() + first) * PAGE as u64,
            (end - first) * PAGE as u64)
        { return Err(Errno::Auth); }
        if let Some(lease) = self.backing_leases[slot].filter(|_| protection.readable()) {
            managed(
                self.backings
                    .check_protection(lease, holder, self.mapping_authority, protection)
                    .map_err(backing::native),
            )?;
        }
        let mut offsets = [None; MAX_PAGES];
        let mut requests = [None; MAX_PAGES];
        let mut count = 0;
        for (_, offset, state) in self
            .states
            .iter()
            .filter(|(r, p, _)| *r == slot && (first..end).contains(p))
        {
            let Some(mapping) = state.mapping else {
                continue;
            };
            if mapping.present == protection.readable() && mapping.write == protection.writable() {
                continue;
            }
            let next = Mapping {
                present: protection.readable(),
                write: protection.writable(),
                ..mapping
            };
            offsets[count] = Some(offset);
            if mapping.present {
                requests[count] = Some(TransitionRequest {
                    address_space_id: self.subject().id,
                    address_space_generation: self.owner_binding.asid_generation(),
                    va: self.base + (region.start() + offset) * PAGE as u64,
                    old_pte: managed(mapping.descriptor())?,
                    proposed_pte: managed(next.descriptor())?,
                });
            }
            count += 1;
        }
        if count == 0 {
            return try_metadata(holder, deadline_ns, || {
                managed(with_business_ledger(|_| {
                    admit_vm(self.subject(), Some(deadline_ns))?;
                    if let Some(lease) = self.backing_leases[slot] {
                        let aggregate = permissions.aggregate_in(|range| {
                            region
                                .overlaps(region.start() + range.start, range.end - range.start)
                                .unwrap_or(false)
                        });
                        self.backings
                            .publish_protection(lease, holder, self.mapping_authority, aggregate)
                            .map_err(backing::native)?;
                    }
                    self.permissions[slot] = Some(permissions);
                    self.record(id, operation, slot);
                    Ok(())
                }))
            });
        }
        // Reserve the refusal representation before any side effect. Only
        // leaves actually broken by this operation become inaccessible on
        // failed revalidation; untouched RW aliases must keep their true
        // metadata and the source's writable-mapping responsibility.
        let mut refused_permissions = self.permissions[slot].ok_or(Errno::Auth)?;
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
                    let (fence, targets) = self.begin_execution_fence()?;
                    let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
                    let tickets =
                        match transitions.begin_for_targets(cpu, &mut sequence, &requests, targets)
                        {
                            Ok(tickets) => tickets,
                            Err(error) => {
                                self.execution
                                    .cancel_unpublished(fence)
                                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                                return Err(error);
                            }
                        };
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    // Publish custody before the first pin or descriptor write.
                    // Subsequent invariant failures fail stopped with this record.
                    self.pending_protect = Some(PendingProtect {
                        receipt: Receipt {
                            id,
                            operation,
                            region: slot,
                            error: None,
                        },
                        fence,
                        first,
                        end,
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
                        let mapping = self.states.get(slot, offset).unwrap().mapping.unwrap();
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
                    self.execution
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
        // No ordinary metadata ticket or FrameMeta borrow crosses this barrier.
        let tickets = self.pending_protect.unwrap().tickets;
        self.acknowledge_targets(self.pending_protect.unwrap().fence, &tickets)?;
        self.advance_protect()
    }

    pub(super) fn advance_protect(&mut self) -> Result<(), Errno> {
        let Some(pending) = self.pending_protect else {
            return Ok(());
        };
        self.acknowledge_targets(pending.fence, &pending.tickets)?;
        if self.execution.pending_mask() != 0 {
            return Err(Errno::Again);
        }
        let slot = pending.receipt.region;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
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
                let may_make = !self.retiring
                    && revalidate_vm_make(self.subject()).is_ok()
                    && (!pending.protection.readable()
                        || self.backing_leases[slot].is_none_or(|lease| {
                            self.backings
                                .check_protection(
                                    lease,
                                    self.subject(),
                                    self.mapping_authority,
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
                    let previous = self.states.get(slot, offset).unwrap().mapping.unwrap();
                    let mapping = Mapping {
                        present: protection.readable(),
                        write: protection.writable(),
                        ..previous
                    };
                    self.tables
                        .with_leaf(ledger, region.start() + offset, |ledger, entry| {
                            if mapping.present {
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
                            ledger.release_ref(mapping.frame.handle, Reference::Pin, |_| Ok(()))?;
                            Ok(())
                        })
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    self.states.get_mut(slot, offset).unwrap().mapping = Some(mapping);
                }
                if let Some(lease) = self.backing_leases[slot] {
                    self.backings
                        .publish_protection(
                            lease,
                            self.subject(),
                            self.mapping_authority,
                            aggregate,
                        )
                        .map_err(backing::native)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
                Ok(may_make)
            })
        }))?;
        self.permissions[slot] = Some(if may_make {
            pending.permissions
        } else {
            pending.refused_permissions
        });
        managed(self.finish_execution_fence(pending.fence))?;
        self.pending_protect = None;
        self.record(pending.receipt.id, pending.receipt.operation, slot);
        if may_make {
            Ok(())
        } else {
            self.receipts[self.used - 1].as_mut().unwrap().error = Some(Errno::Auth);
            Err(Errno::Auth)
        }
    }
}
