//! Eager anonymous copying through the two ordinary address-space views of one
//! Group pool. The retained job is the only copy continuation; there is no
//! second sparse array, table owner, allocator or snapshot retirement path.
use super::*;

pub(super) const COPY_SLOTS: usize = 2;
pub(super) const COPY_PAGE_LIMIT: usize = if cfg!(feature = "v0303-group-arena-trial") {
    SPARSE_PAGE_SLOTS
} else if SPARSE_PAGE_SLOTS < 256 {
    SPARSE_PAGE_SLOTS
} else {
    256
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Phase {
    Stopping,
    Regions,
    Pages,
    Resume,
    Ready,
    Draining,
}

pub(super) struct ForkJob {
    pub(super) source: AddressSpaceKey,
    pub(super) destination: AddressSpaceKey,
    pub(super) request: u64,
    pub(super) digest: [u8; 32],
    pub(super) stop: Option<u64>,
    pub(super) phase: Phase,
    pub(super) region_cursor: usize,
    pub(super) page_cursor: usize,
    pub(super) planned_pages: u64,
    pub(super) copied_pages: u64,
    pub(super) virtual_pages: u64,
    pub(super) completion_runs: u64,
    pub(super) table_pages: u16,
}
impl ForkJob {
    pub(super) fn reservation(&self) -> Option<(AddressSpaceKey, u64, u64)> {
        (!matches!(self.phase, Phase::Ready | Phase::Draining)).then_some((
            self.destination,
            self.planned_pages,
            self.virtual_pages,
        ))
    }
    pub(super) fn matches(
        &self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
    ) -> bool {
        request != 0
            && self.source == source
            && self.destination == destination
            && self.request == request
            && self.digest == digest
    }
}
pub(super) const METADATA_BYTES: usize = 2 * core::mem::size_of::<Option<ForkJob>>();
const _: () = assert!(METADATA_BYTES <= 512);

pub(super) struct ForkPage {
    pub(super) region: usize,
    pub(super) offset: u64,
    pub(super) state: PageState,
}

impl Vm<'_> {
    pub(super) fn fork_preflight(&self) -> Result<(u64, u64, u64, u16), Errno> {
        if !self.live()
            || self.header.retiring
            || self.header.retired
            || self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || !self.jit_allows_exec()
        {
            return Err(Errno::Busy);
        }
        if self.regions.backings().any(Option::is_some)
            || self.states.iter().any(|(_, _, state)| {
                state.retirement_pin
                    || state.cleanup_stage != 0
                    || state.mapping().is_some_and(|m| m.shared || m.execute)
            })
        {
            return Err(Errno::Unsupported);
        }
        let pages = self.states.len() as u64;
        if pages > COPY_PAGE_LIMIT as u64 {
            return Err(Errno::Capacity);
        }
        let tables = managed(
            self.table_budget
                .snapshot(managed(self.table_budget.account(self.subject()))?),
        )?;
        Ok((
            pages,
            self.active_pages(),
            self.completion_runs(),
            tables.dynamic,
        ))
    }

    pub(super) fn fork_source_page(
        &self,
        cursor: usize,
        bytes: &mut [u8; PAGE],
    ) -> Result<Option<ForkPage>, Errno> {
        let page =
            managed(self.states.slot_window(cursor, 1))?
                .next()
                .map(|(region, offset, state)| ForkPage {
                    region,
                    offset,
                    state: *state,
                });
        let Some(page) = page else {
            return Ok(None);
        };
        bytes.fill(0);
        let mut frame = page.state.mapping().map(|m| m.frame);
        if frame.is_none()
            && page.state.reserved_committed
            && let Some(pending) = page.state.reserved
        {
            // Resolve the physical address from the issuing ledger. pinned()
            // then validates the handle under the canonical retain guard.
            frame = Some(managed(with_business_ledger(|ledger| {
                Ok(frame_for(ledger, pending.handle.into()))
            }))?);
        }
        if let Some(frame) = frame {
            pinned(
                Fragment {
                    physical: frame.address,
                    managed: Some(frame.handle),
                },
                |pa| unsafe { copy_window::copy_in(pa, self.subject(), self.asid(), bytes) },
            )?;
        }
        Ok(Some(page))
    }

    pub(super) fn install_fork_page(
        &mut self,
        slot: usize,
        offset: u64,
        source: PageState,
        bytes: &[u8; PAGE],
    ) -> Result<(), SvcError> {
        let space = self.header.space;
        let owner = self.header.owner_binding.frames();
        let page = self.regions[slot].ok_or(SvcError::Conflict)?.start() + offset;
        if self.states.get(slot, offset).is_none() {
            self.states.insert(slot, offset, PageState::default())?;
        }
        let tables = &mut self.tables;
        let budget = &mut self.table_budget;
        let state = self
            .states
            .get_mut(slot, offset)
            .ok_or(SvcError::Conflict)?;
        // A completed earlier turn is recognized without another Mapping ref,
        // data allocation, byte copy or cursor advancement side effect.
        if let Some(installed) = state.mapping() {
            return if source.mapping().is_some_and(|old| {
                installed.write == old.write
                    && installed.present == old.present
                    && !installed.execute
                    && !installed.shared
            }) && tables.read_leaf(page)? == installed.descriptor()?
            {
                Ok(())
            } else {
                Err(SvcError::Conflict)
            };
        }
        with_business_ledger(|ledger| {
            let frame = if let Some(frame) = state.reserved {
                frame_for(ledger, frame.handle.into())
            } else {
                let frames = tables
                    .prepare_range(ledger, budget, page, 1, 1, || admit_vm(space.actor, None))?;
                let frame = frames[0].ok_or(SvcError::Conflict)?;
                state.reserved = Some(frame.into());
                frame
            };
            if !state.reserved_committed {
                commit_frame(ledger, frame)?;
                state.reserved_committed = true;
            }
            ledger.retain(frame.handle, Reference::Pin, |pa| {
                if pa != frame.address || frame.handle.owner() != owner {
                    return Err(SvcError::Stale);
                }
                Ok(())
            })?;
            let copied = unsafe {
                copy_window::copy_out_and_check(frame.address, space.actor, space.asid, bytes)
            };
            ledger
                .release_ref(frame.handle, Reference::Pin, |_| Ok(()))
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            if !copied? {
                return Err(SvcError::Conflict);
            }
            if let Some(source) = source.mapping() {
                let mapping = Mapping {
                    frame,
                    owned: false,
                    shared: false,
                    write: source.write,
                    execute: false,
                    present: source.present,
                };
                tables.with_leaf(ledger, page, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        if mapping.present {
                            publish_leaf(entry, mapping, space.asid)
                        } else if entry.read() == 0 {
                            Ok(())
                        } else {
                            Err(SvcError::Conflict)
                        }
                    })
                })?;
                state.mapping = Some(mapping.into());
                state.reserved = None;
                state.reserved_committed = false;
            }
            Ok(())
        })
    }
}
