//! Two FrameMeta-owned tables for the existing bounded anonymous aperture.
//!
//! This is an internal two-page subtree budget, not the reference profile's
//! complete per-group page-table budget. The root/image/stack tables remain
//! separately pinned boot storage. Physical allocation and every reference
//! remain in the canonical ledger; these fields bind only purpose and custody.
use super::*;
use crate::machine::table_window::{self, Entry};

pub(super) const ANONYMOUS_TABLE_BUDGET: usize = 2;
const ENTRIES: usize = PAGE / core::mem::size_of::<u64>();
const TABLE_RO_FLAGS: u64 = DIRECT_FLAGS | (1 << 7);
const _: () = assert!(ENTRIES == 512 && VM_PAGES == ENTRIES);

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Published,
    Detached,
    Retired,
}

/// This value is retained until both parent links and FrameMeta obligations
/// have been retired. It cannot be copied into a second table owner.
#[must_use = "retain the table owner until checked native retirement"]
pub(super) struct Tables {
    space: Space,
    owner: Owner,
    root: u64,
    base: u64,
    middle: Frame,
    leaf: Frame,
    state: State,
}

fn readonly(address: u64) -> Result<*const u64, SvcError> {
    let alias = direct_leaf(address)?;
    if unsafe { alias.read_volatile() } != address | TABLE_RO_FLAGS {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: direct_leaf bounds this complete aligned ordinary-pool page.
    // The alias is kernel-only Normal/SH, read-only, PXN and UXN. The physical
    // pool starts at KERNEL_POOL_END, outside every relocated image alias.
    Ok(core::ptr::without_provenance(
        (crate::HIGH + address) as usize,
    ))
}

fn read_table(address: u64, index: usize) -> Result<u64, SvcError> {
    if index >= ENTRIES {
        return Err(SvcError::Invalid);
    }
    let page = readonly(address)?;
    // SAFETY: the owner holds this allocated table and its checked RO alias.
    Ok(unsafe { page.add(index).read_volatile() })
}

fn seal_readonly(address: u64) -> Result<(), SvcError> {
    let alias = direct_leaf(address)?;
    if unsafe { alias.read_volatile() } != address | DIRECT_FLAGS {
        return Err(SvcError::Conflict);
    }
    // SAFETY: this newly committed table is unpublished and exclusively held
    // by the native owner. Break the writable alias before publishing RO.
    unsafe { alias.write_volatile(0) };
    invalidate_direct_alias(address);
    unsafe { alias.write_volatile(address | TABLE_RO_FLAGS) };
    invalidate_direct_alias(address);
    Ok(())
}

fn reclaim_table(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    ledger.quarantine(frame.handle)?;
    ledger.reclaim(frame.handle, |address| {
        if address != frame.address {
            return Err(SvcError::Stale);
        }
        let alias = direct_leaf(address)?;
        let old = unsafe { alias.read_volatile() };
        if old != 0 && old != address | TABLE_RO_FLAGS && old != address | DIRECT_FLAGS {
            return Err(SvcError::Conflict);
        }
        if old != address | DIRECT_FLAGS {
            // SAFETY: all parent/walk and edit references were discharged
            // before canonical reclaim entered this callback. Even RO->RW
            // follows a break and completed broadcast invalidation.
            unsafe { alias.write_volatile(0) };
            invalidate_direct_alias(address);
            unsafe { alias.write_volatile(address | DIRECT_FLAGS) };
            invalidate_direct_alias(address);
        }
        zero(address)
    })
}

fn edit<R>(
    ledger: &mut Ledger<'_>,
    frame: Frame,
    index: usize,
    operation: impl FnOnce(&mut Ledger<'_>, &mut Entry<'_>) -> Result<R, SvcError>,
) -> Result<R, SvcError> {
    if index >= ENTRIES {
        return Err(SvcError::Invalid);
    }
    ledger.retain(frame.handle, Reference::Pin, |address| {
        if address != frame.address {
            return Err(SvcError::Stale);
        }
        readonly(address).map(|_| ())
    })?;
    // SAFETY: the canonical ledger validated this exact allocated frame and
    // retained its pin. Only this table owner invokes the editor; no data-page
    // capability authorizes it. The window cannot escape this bounded closure.
    let result =
        unsafe { table_window::with_entry(frame.address, index, |entry| operation(ledger, entry)) };
    // with_entry revokes its slot and completes local TLBI/DSB/ISB before
    // either returning result. An impossible pin release is fail-stop rather
    // than an ordinary retry after the operation may already have effects.
    ledger
        .release_ref(frame.handle, Reference::Pin, |address| {
            if address != frame.address {
                return Err(SvcError::Stale);
            }
            readonly(address).map(|_| ())
        })
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    result
}

impl Tables {
    pub(super) fn prepare(
        ledger: &mut Ledger<'_>,
        space: Space,
        owner: Owner,
        base: u64,
    ) -> Result<Self, SvcError> {
        if cpu::registered_slot() != Some(0)
            || EPOCH.load(Ordering::Acquire) != 0
            || PUBLISHED.load(Ordering::Acquire) != 0
            || u64::from(owner.slot) != space.actor.id
            || owner.generation == 0
            || owner.generation != space.actor.generation
            || space.asid != OWNER_ASID
            || space.layout.anonymous != Some(base)
            || !placement::valid_anonymous_aperture(base)
        {
            return Err(SvcError::Unauthorized);
        }
        let root = space.root();
        if root == 0 || root >= 1 << 48 || !root.is_multiple_of(PAGE as u64) {
            return Err(SvcError::Invalid);
        }
        let root_slot = (base >> 30) as usize;
        let middle_slot = ((base >> 21) & 511) as usize;
        if root_slot >= ENTRIES {
            return Err(SvcError::Invalid);
        }
        // SAFETY: the authenticated CPU0 constructor owns this unpublished
        // static root. Its storage remains pinned for this boot.
        let parent = unsafe {
            addr_of_mut!((*space.backing).root.0)
                .cast::<u64>()
                .add(root_slot)
        };
        if unsafe { parent.read_volatile() } != 0 {
            return Err(SvcError::Conflict);
        }
        // Exactly two real frames are prepared as one bounded batch. A failed
        // physical preflight consumes neither page nor generation/cursor.
        let frames = ledger
            .reserve_batch::<ANONYMOUS_TABLE_BUDGET>(ANONYMOUS_TABLE_BUDGET, owner)?
            .map(|handle| frame_for(ledger, handle.unwrap_or_else(|| fatal(BUSINESS_FAULT))));
        let [middle, leaf] = frames;
        let mut child_linked = false;
        let prepared = (|| {
            for frame in frames {
                ledger.commit(frame.handle, true, zero)?;
                seal_readonly(frame.address)?;
            }
            edit(ledger, middle, middle_slot, |ledger, entry| {
                ledger.retain(leaf.handle, Reference::Mapping, |address| {
                    if address != leaf.address {
                        return Err(SvcError::Stale);
                    }
                    readonly(address)?;
                    entry.compare_replace(0, address | 3)
                })
            })?;
            child_linked = true;
            ledger.retain(middle.handle, Reference::Mapping, |address| {
                if address != middle.address
                    || unsafe { parent.read_volatile() } != 0
                    || read_table(middle.address, middle_slot)? != leaf.address | 3
                {
                    return Err(SvcError::Conflict);
                }
                // SAFETY: publish the parent last, after both zeroed RO
                // tables and the child's counted descriptor are ready.
                unsafe { parent.write_volatile(address | 3) };
                invalidate_user_asid(OWNER_ASID);
                Ok(())
            })
        })();
        if let Err(error) = prepared {
            // Publication is the final infallible callback above. Every
            // ordinary failure therefore still has an absent root link.
            if unsafe { parent.read_volatile() } != 0 {
                fatal(BUSINESS_FAULT);
            }
            if child_linked {
                edit(ledger, middle, middle_slot, |_, entry| {
                    entry.compare_replace(leaf.address | 3, 0)
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                ledger
                    .release_ref(leaf.handle, Reference::Mapping, |address| {
                        if address != leaf.address || read_table(middle.address, middle_slot)? != 0
                        {
                            return Err(SvcError::Conflict);
                        }
                        Ok(())
                    })
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            for frame in frames {
                reclaim_table(ledger, frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            return Err(error);
        }
        Ok(Self {
            space,
            owner,
            root,
            base,
            middle,
            leaf,
            state: State::Published,
        })
    }

    fn context(&self) -> Result<(), SvcError> {
        let allowed = match cpu::registered_slot() {
            // close() revokes admission before abort_prepared() retires an
            // unpublished owner. CLOSED therefore still permits its existing
            // CPU0 obligations to drain; prepare() requires epoch zero and
            // cannot use this completion permission to publish new tables.
            Some(0) => {
                let epoch = EPOCH.load(Ordering::Acquire);
                (epoch == 0 || epoch == CLOSED) && PUBLISHED.load(Ordering::Acquire) == 0
            }
            Some(GROUP_CPU) => PUBLISHED.load(Ordering::Acquire) == self.owner.generation,
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(SvcError::Unauthorized)
        }
    }

    fn root_entry(&self) -> Result<*mut u64, SvcError> {
        if self.space.root() != self.root
            || self.space.actor.id != u64::from(self.owner.slot)
            || self.space.actor.generation != self.owner.generation
            || self.space.asid != OWNER_ASID
            || self.space.layout.anonymous != Some(self.base)
        {
            return Err(SvcError::Stale);
        }
        // SAFETY: the retained root identity names this owner's pinned boot
        // storage; base was bounded at construction and never changes.
        Ok(unsafe {
            addr_of_mut!((*self.space.backing).root.0)
                .cast::<u64>()
                .add((self.base >> 30) as usize)
        })
    }

    fn check(&self) -> Result<(), SvcError> {
        self.context()?;
        if self.state != State::Published {
            return Err(SvcError::Stale);
        }
        if unsafe { self.root_entry()?.read_volatile() } != self.middle.address | 3
            || read_table(self.middle.address, ((self.base >> 21) & 511) as usize)?
                != self.leaf.address | 3
        {
            return Err(SvcError::Conflict);
        }
        readonly(self.leaf.address)?;
        Ok(())
    }

    pub(super) fn read_leaf(&self, index: u64) -> Result<u64, SvcError> {
        if index >= VM_PAGES as u64 {
            return Err(SvcError::Invalid);
        }
        self.check()?;
        read_table(self.leaf.address, index as usize)
    }

    pub(super) fn leaf(&self, space: Space, address: u64) -> Result<u64, Errno> {
        if space.backing != self.space.backing
            || space.root() != self.root
            || space.actor.id != u64::from(self.owner.slot)
            || space.actor.generation != self.owner.generation
            || space.asid != OWNER_ASID
            || space.layout.anonymous != Some(self.base)
            || !(self.base..self.base + placement::EL0_LEAF_BYTES).contains(&address)
        {
            return Err(Errno::Fault);
        }
        self.read_leaf((address - self.base) / PAGE as u64)
            .map_err(|_| Errno::Fault)
    }

    pub(super) fn with_leaf<R>(
        &self,
        ledger: &mut Ledger<'_>,
        index: u64,
        operation: impl FnOnce(&mut Ledger<'_>, &mut Entry<'_>) -> Result<R, SvcError>,
    ) -> Result<R, SvcError> {
        if index >= VM_PAGES as u64 {
            return Err(SvcError::Invalid);
        }
        self.check()?;
        edit(ledger, self.leaf, index as usize, operation)
    }

    pub(super) fn retire(&mut self, ledger: &mut Ledger<'_>) -> Result<(), SvcError> {
        self.context()?;
        if self.state == State::Retired {
            return Ok(());
        }
        self.check()?;
        let child_slot = ((self.base >> 21) & 511) as usize;
        for index in 0..ENTRIES {
            if read_table(self.leaf.address, index)? != 0 {
                return Err(SvcError::Busy);
            }
            if index != child_slot && read_table(self.middle.address, index)? != 0 {
                return Err(SvcError::Conflict);
            }
        }
        let parent = self.root_entry()?;
        // SAFETY: the sole native owner is stopped in EL1 (or still staged on
        // CPU0). Disconnect this subtree before releasing any child table.
        // ASIDE1IS plus DSB/ISB completes its translation/walk invalidation;
        // this legacy address space is never active on another execution CPU.
        unsafe { parent.write_volatile(0) };
        self.state = State::Detached;
        invalidate_user_asid(OWNER_ASID);
        // From this point failures cannot be returned as a retry of a partly
        // released subtree. The owner and canonical ledger retain the exact
        // handles through fail-stop if any supposedly established fact fails.
        edit(ledger, self.middle, child_slot, |_, entry| {
            entry.compare_replace(self.leaf.address | 3, 0)
        })
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        ledger
            .release_ref(self.leaf.handle, Reference::Mapping, |address| {
                if address != self.leaf.address
                    || unsafe { parent.read_volatile() } != 0
                    || read_table(self.middle.address, child_slot)? != 0
                {
                    return Err(SvcError::Conflict);
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        ledger
            .release_ref(self.middle.handle, Reference::Mapping, |address| {
                if address != self.middle.address || unsafe { parent.read_volatile() } != 0 {
                    return Err(SvcError::Conflict);
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        reclaim_table(ledger, self.leaf).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        reclaim_table(ledger, self.middle).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.state = State::Retired;
        Ok(())
    }
}
