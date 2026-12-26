//! One Group owns all VM metadata. Checked short projections never outlive
//! their pool borrow or an owner-registration switch.
use super::*;
use core::ops::{Index, IndexMut};

pub(in super::super) const ADDRESS_SPACES: usize = if cfg!(feature = "v0303-group-arena-trial") {
    3
} else if cfg!(feature = "v0303-native-fork-vm-trial") {
    2
} else {
    1
};
pub(super) const TABLE_ACCOUNTS: usize = if cfg!(feature = "v0303-group-arena-trial") {
    3
} else {
    2
};

/// Only the protected pool mints keys. A slot or CPU is not authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct AddressSpaceKey {
    slot: u16,
    generation: u64,
}
impl AddressSpaceKey {
    pub(in super::super) const fn slot(self) -> usize {
        self.slot as usize
    }
    pub(in super::super) const fn generation(self) -> u64 {
        self.generation
    }
    fn scope(self) -> Result<SparsePageScope, Errno> {
        managed(SparsePageScope::for_slot(self.slot(), REGION_SLOTS))
    }
}

struct RegionRow {
    owner: Option<AddressSpaceKey>,
    region: Option<Region>,
    permissions: Option<Permissions<MAX_PAGES>>,
    backing: Option<MappingLease>,
    source: Option<(AddressSpaceKey, u16)>,
}
impl RegionRow {
    const fn empty() -> Self {
        Self {
            owner: None,
            region: None,
            permissions: None,
            backing: None,
            source: None,
        }
    }
}
pub(super) struct Regions {
    rows: [RegionRow; REGION_SLOTS],
}
pub(super) struct RegionView<'a> {
    rows: &'a mut [RegionRow; REGION_SLOTS],
    key: AddressSpaceKey,
    limit: usize,
    empty_region: Option<Region>,
    empty_permissions: Option<Permissions<MAX_PAGES>>,
    empty_backing: Option<MappingLease>,
}
impl Regions {
    fn view(&mut self, key: AddressSpaceKey, limit: usize) -> RegionView<'_> {
        RegionView {
            rows: &mut self.rows,
            key,
            limit,
            empty_region: None,
            empty_permissions: None,
            empty_backing: None,
        }
    }
}
impl RegionView<'_> {
    pub(super) const fn len(&self) -> usize {
        self.limit
    }
    pub(super) fn free_slot(&self) -> Option<usize> {
        self.rows[..self.limit]
            .iter()
            .position(|r| r.owner.is_none())
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = &Option<Region>> + Clone {
        let key = self.key;
        let empty = &self.empty_region;
        self.rows.iter().map(move |r| {
            if r.owner == Some(key) {
                &r.region
            } else {
                empty
            }
        })
    }
    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Option<Region>> {
        let key = self.key;
        self.rows
            .iter_mut()
            .filter(move |r| r.owner == Some(key))
            .map(|r| &mut r.region)
    }
    pub(super) fn permissions(&self, i: usize) -> &Option<Permissions<MAX_PAGES>> {
        let r = &self.rows[i];
        if r.owner == Some(self.key) {
            &r.permissions
        } else {
            &self.empty_permissions
        }
    }
    pub(super) fn permissions_mut(&mut self, i: usize) -> &mut Option<Permissions<MAX_PAGES>> {
        let r = &mut self.rows[i];
        assert_eq!(r.owner, Some(self.key));
        &mut r.permissions
    }
    pub(super) fn backing(&self, i: usize) -> &Option<MappingLease> {
        let r = &self.rows[i];
        if r.owner == Some(self.key) {
            &r.backing
        } else {
            &self.empty_backing
        }
    }
    pub(super) fn backing_mut(&mut self, i: usize) -> &mut Option<MappingLease> {
        let r = &mut self.rows[i];
        assert_eq!(r.owner, Some(self.key));
        &mut r.backing
    }
    pub(super) fn backings(&self) -> impl Iterator<Item = &Option<MappingLease>> + Clone {
        let key = self.key;
        let empty = &self.empty_backing;
        self.rows.iter().map(move |r| {
            if r.owner == Some(key) {
                &r.backing
            } else {
                empty
            }
        })
    }
}
impl Index<usize> for RegionView<'_> {
    type Output = Option<Region>;
    fn index(&self, i: usize) -> &Self::Output {
        let r = &self.rows[i];
        if r.owner == Some(self.key) {
            &r.region
        } else {
            &self.empty_region
        }
    }
}
impl IndexMut<usize> for RegionView<'_> {
    fn index_mut(&mut self, i: usize) -> &mut Self::Output {
        let r = &mut self.rows[i];
        assert!(r.owner.is_none() || r.owner == Some(self.key));
        r.owner = Some(self.key);
        &mut r.region
    }
}

#[derive(Clone, Copy)]
enum MemoryState {
    Prepared { id: u64, operation: Operation },
    Complete(Receipt),
}
impl MemoryState {
    fn id(self) -> u64 {
        match self {
            Self::Prepared { id, .. } => id,
            Self::Complete(r) => r.id,
        }
    }
    fn operation(self) -> Operation {
        match self {
            Self::Prepared { operation, .. } => operation,
            Self::Complete(r) => r.operation,
        }
    }
}
pub(super) struct MemoryReceipts {
    rows: [Option<(AddressSpaceKey, MemoryState)>; RECEIPTS],
}
pub(super) struct ReceiptView<'a> {
    rows: &'a mut [Option<(AddressSpaceKey, MemoryState)>; RECEIPTS],
    key: AddressSpaceKey,
    limit: usize,
}
impl ReceiptView<'_> {
    pub(super) fn prepared(&self, id: u64, operation: Operation) -> Result<bool, Errno> {
        for (owner, state) in self.rows.iter().flatten() {
            if *owner == self.key && state.id() == id {
                if state.operation() != operation {
                    return Err(Errno::Conflict);
                }
                return Ok(matches!(state, MemoryState::Prepared { .. }));
            }
        }
        Ok(false)
    }
    pub(super) fn completed(&self) -> impl Iterator<Item = &Receipt> {
        let key = self.key;
        self.rows
            .iter()
            .flatten()
            .filter_map(move |(owner, state)| match state {
                MemoryState::Complete(r) if *owner == key => Some(r),
                _ => None,
            })
    }
    // Capacity is shared by all spaces. Staging a backing before first
    // entry instead requires this exact space to have no accepted work.
    pub(super) fn allocated(&self) -> usize {
        self.rows.iter().flatten().count()
    }
    pub(super) fn has_local_receipts(&self) -> bool {
        self.rows.iter().flatten().any(|(key, _)| *key == self.key)
    }
    pub(super) fn prepare(&mut self, id: u64, operation: Operation) -> Result<(), Errno> {
        if let Some((_, state)) = self
            .rows
            .iter()
            .flatten()
            .find(|(owner, state)| *owner == self.key && state.id() == id)
        {
            return if state.operation() == operation {
                Ok(())
            } else {
                Err(Errno::Conflict)
            };
        }
        let row = self.rows[..self.limit]
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Errno::Capacity)?;
        *row = Some((self.key, MemoryState::Prepared { id, operation }));
        Ok(())
    }
    pub(super) fn complete(&mut self, receipt: Receipt) -> Result<(), Errno> {
        self.prepare(receipt.id, receipt.operation)?;
        let (_, state) = self
            .rows
            .iter_mut()
            .flatten()
            .find(|(owner, state)| *owner == self.key && state.id() == receipt.id)
            .unwrap();
        *state = MemoryState::Complete(receipt);
        Ok(())
    }
    pub(super) fn set_error(&mut self, id: u64, error: Errno) -> Result<(), Errno> {
        let (_, state) = self
            .rows
            .iter_mut()
            .flatten()
            .find(|(owner, state)| *owner == self.key && state.id() == id)
            .ok_or(Errno::Stale)?;
        match state {
            MemoryState::Complete(r) => {
                r.error = Some(error);
                Ok(())
            }
            _ => Err(Errno::Conflict),
        }
    }
    /// Used only after the real caller proves there is no accepted effect or
    /// stop/fence/pending debt. Completed and unknown rows never take this path.
    pub(super) fn cancel_unaccepted(&mut self, id: u64, operation: Operation) {
        for row in &mut *self.rows {
            if row.is_some_and(|(owner, state)| owner == self.key
                && matches!(state, MemoryState::Prepared { id: n, operation: op } if n == id && op == operation)) {
                *row = None; return;
            }
        }
    }
}

#[cfg(feature = "v0303-native-owner-trial")]
#[derive(Clone, Copy)]
enum JitState {
    Prepared(jit::Request),
    Complete(jit::Receipt),
}
#[cfg(feature = "v0303-native-owner-trial")]
pub(super) struct JitReceipts {
    rows: [Option<(AddressSpaceKey, JitState)>; jit::JIT_RECEIPTS],
}
#[cfg(feature = "v0303-native-owner-trial")]
pub(super) struct JitReceiptView<'a> {
    rows: &'a mut [Option<(AddressSpaceKey, JitState)>; jit::JIT_RECEIPTS],
    key: AddressSpaceKey,
    limit: usize,
}
#[cfg(feature = "v0303-native-owner-trial")]
impl JitReceiptView<'_> {
    pub(super) fn completed(&self) -> impl Iterator<Item = &jit::Receipt> {
        let key = self.key;
        self.rows
            .iter()
            .flatten()
            .filter_map(move |(owner, state)| match state {
                JitState::Complete(r) if *owner == key => Some(r),
                _ => None,
            })
    }
    pub(super) fn prepare(&mut self, request: jit::Request) -> Result<(), Errno> {
        for (_, state) in self
            .rows
            .iter()
            .flatten()
            .filter(|(owner, _)| *owner == self.key)
        {
            let old = match state {
                JitState::Prepared(r) => *r,
                JitState::Complete(r) => r.request,
            };
            if old.session_id == request.session_id && old.request_id == request.request_id {
                return if old == request {
                    Ok(())
                } else {
                    Err(Errno::Conflict)
                };
            }
        }
        let row = self.rows[..self.limit]
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Errno::Capacity)?;
        *row = Some((self.key, JitState::Prepared(request)));
        Ok(())
    }
    pub(super) fn complete(&mut self, receipt: jit::Receipt) -> Result<(), Errno> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| {
                row.is_some_and(|(owner, state)| {
                    owner == self.key
                        && matches!(state, JitState::Prepared(r) if r == receipt.request)
                })
            })
            .ok_or(Errno::Stale)?;
        *row = Some((self.key, JitState::Complete(receipt)));
        Ok(())
    }
    pub(super) fn cancel_unaccepted(&mut self, request: jit::Request) {
        if let Some(row) = self.rows.iter_mut().find(|row| {
            row.is_some_and(|(owner, state)| {
                owner == self.key && matches!(state, JitState::Prepared(r) if r == request)
            })
        }) {
            *row = None;
        }
    }
    pub(super) fn delivered(&mut self, session: u64, request: u64) -> Result<(), Errno> {
        let row = self.rows.iter_mut().find(|row| row.is_some_and(|(owner, state)| owner == self.key
            && matches!(state, JitState::Complete(r) if r.request.session_id == session && r.request.request_id == request)))
            .ok_or(Errno::Stale)?;
        *row = None;
        Ok(())
    }
}

pub(in super::super) struct VmPool {
    headers: [core::mem::MaybeUninit<VmHeader>; ADDRESS_SPACES],
    keys: [Option<AddressSpaceKey>; ADDRESS_SPACES],
    serials: [u64; ADDRESS_SPACES],
    initialized: [bool; ADDRESS_SPACES],
    root_data: [u64; ADDRESS_SPACES],
    root: AddressSpaceKey,
    pages: PageStates,
    regions: Regions,
    receipts: MemoryReceipts,
    #[cfg(feature = "v0303-native-owner-trial")]
    jit_receipts: JitReceipts,
    nodes: tables::Nodes,
    table_budget: TableBudget<TABLE_ACCOUNTS>,
    budget: VmBudget,
    budget_subject: Identity,
    capacity: BoundVmCapacity,
    boot_epoch: u64,
    #[cfg(feature = "v0303-native-owner-trial")]
    jit_limit: usize,
    #[cfg(feature = "v0303-group-arena-trial")]
    policy_bound: bool,
    #[cfg(feature = "v0303-native-fork-vm-trial")]
    jobs: [Option<fork::ForkJob>; 2],
}

/// Dropping this token never refunds retained image/stack frames. The root
/// owner calls release_root_data only after actual canonical reclamation.
#[must_use]
pub(in super::super) struct RootDataCharge {
    key: AddressSpaceKey,
    pages: u64,
    live: bool,
}
impl RootDataCharge {
    pub(in super::super) fn matches(&self, key: AddressSpaceKey, pages: u64) -> bool {
        self.live && self.key == key && self.pages == pages
    }
}

impl VmPool {
    pub(super) const fn implementation_profile() -> DeploymentProfile {
        if cfg!(all(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        )) {
            DeploymentProfile::browser_process_trial_v4(true)
        } else {
            CAPACITY_PROFILE
        }
    }

    fn initialize_header(
        &mut self,
        key: AddressSpaceKey,
        space: Space,
        registration: Option<owner_context::Registration>,
        owned_pages: u16,
        #[cfg(feature = "v0303-browser-runtime-trial")] browser_class: ProcessClass,
    ) -> Result<(), Errno> {
        if owned_pages as usize > MAX_PAGES {
            return Err(Errno::Capacity);
        }
        let region = space.layout.anonymous.ok_or(Errno::Auth)?;
        let binding = managed(owner_context::binding(space))?;
        let execution = managed(ExecutionSet::new(binding))?;
        #[cfg(feature = "v0303-browser-profile")]
        let placement_rng = browser_profile::take(self.boot_epoch)?;
        let account = managed(self.table_budget.account(space.actor))?;
        let (owned, tables) = managed(with_business_ledger(|ledger| {
            let tables = tables::Header::prepare(
                space,
                binding,
                region,
                &self.table_budget,
                account,
                ledger,
            )?;
            let owned = if owned_pages == 0 {
                [None; MAX_PAGES]
            } else {
                ledger
                    .reserve_batch::<MAX_PAGES>(owned_pages as usize, binding.frames())?
                    .map(|h| h.map(|h| frame_for(ledger, h)))
            };
            for frame in owned.iter().flatten().copied() {
                if let Err(error) = commit_frame(ledger, frame) {
                    for held in owned.iter().flatten().copied() {
                        reclaim(ledger, held).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    return Err(error);
                }
            }
            Ok((owned, tables))
        }))?;
        let out = self.headers[key.slot()].as_mut_ptr();
        // No fallible operation follows acquisition of the owned frames.
        unsafe {
            macro_rules! field {
                ($name:ident, $value:expr) => {
                    addr_of_mut!((*out).state.$name).write($value)
                };
            }
            field!(space, space);
            field!(boot_epoch, self.boot_epoch);
            field!(registration, registration);
            field!(last_memory_request, 0);
            field!(base, region.base());
            field!(region, region);
            #[cfg(feature = "v0303-browser-runtime-trial")]
            field!(browser_class, browser_class);
            #[cfg(feature = "v0303-browser-profile")]
            field!(placement_rng, placement_rng);
            field!(owner, binding.frames());
            field!(owner_binding, binding);
            field!(execution, execution);
            field!(fence_sequence, 0);
            #[cfg(feature = "v0303-native-owner-trial")]
            field!(execution_stop, None);
            field!(quota, self.capacity.vm_limits().committed_pages as usize);
            field!(page_count, owned_pages as usize);
            field!(owned, owned);
            field!(owned_mapped, false);
            field!(pending_frames, PendingFrames::empty());
            field!(backings, backing::NativeBackings::new());
            #[cfg(feature = "v040-cold-anon")]
            field!(cold, cold::Slot::EMPTY);
            field!(mapping_authority, binding.asid_generation());
            field!(next_backing_object, 1);
            field!(pending_unmap, None);
            field!(pending_protect, None);
            #[cfg(feature = "v0303-group-parallel-trial")]
            field!(pending_vm_stop, None);
            #[cfg(feature = "v0303-native-owner-trial")]
            field!(jit, jit::State::new());
            field!(retiring, false);
            field!(retirement_key, None);
            field!(retirement_invalidated, false);
            field!(retirement_batch, [None; MAX_PAGES]);
            field!(retired, false);
            #[cfg(feature = "v0303-group-arena-trial")]
            field!(root_retirement_key, None);
            addr_of_mut!((*out).tables).write(tables);
            #[cfg(feature = "v0303-group-arena-trial")]
            addr_of_mut!((*out).root_lease).write(None);
        }
        self.initialized[key.slot()] = true;
        Ok(())
    }

    fn index(&self, key: AddressSpaceKey, initialized: bool) -> Result<usize, Errno> {
        let i = key.slot();
        if i >= ADDRESS_SPACES || self.keys[i] != Some(key) || initialized && !self.initialized[i] {
            return Err(Errno::Stale);
        }
        Ok(i)
    }
    fn header(&self, key: AddressSpaceKey) -> Result<&VmHeader, Errno> {
        let i = self.index(key, true)?;
        // Only initialize_header publishes this bit after every field write.
        Ok(unsafe { self.headers[i].assume_init_ref() })
    }
    pub(in super::super) const fn root_key(&self) -> AddressSpaceKey {
        self.root
    }
    pub(in super::super) fn space(&self, key: AddressSpaceKey) -> Result<Space, Errno> {
        Ok(self.header(key)?.state.space)
    }
    pub(in super::super) fn binding(&self, key: AddressSpaceKey) -> Result<OwnerBinding, Errno> {
        Ok(self.header(key)?.state.owner_binding)
    }
    pub(in super::super) fn registration(
        &self,
        key: AddressSpaceKey,
    ) -> Result<owner_context::Registration, Errno> {
        self.header(key)?.state.registration.ok_or(Errno::Auth)
    }
    pub(in super::super) fn reserve_key(&mut self) -> Result<AddressSpaceKey, Errno> {
        #[cfg(feature = "v0303-group-arena-trial")]
        if !self.policy_bound {
            return Err(Errno::Auth);
        }
        let slot = self
            .keys
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Capacity)?;
        let generation = self.serials[slot].checked_add(1).ok_or(Errno::Capacity)?;
        let key = AddressSpaceKey {
            slot: slot as u16,
            generation,
        };
        if !self.namespace_empty(key)? {
            return Err(Errno::Conflict);
        }
        self.serials[slot] = generation;
        self.keys[slot] = Some(key);
        Ok(key)
    }

    pub(in super::super) fn install_space(
        &mut self,
        key: AddressSpaceKey,
        space: Space,
        registration: Option<owner_context::Registration>,
        #[cfg(feature = "v0303-group-arena-trial")] lease: &mut Option<managed_roots::RootLease>,
        owned_pages: u16,
        #[cfg(feature = "v0303-browser-runtime-trial")] browser_class: ProcessClass,
    ) -> Result<(), Errno> {
        let index = self.index(key, false)?;
        if self.initialized[index] {
            return Err(Errno::Conflict);
        }
        let binding = managed(owner_context::binding(space))?;
        #[cfg(feature = "v0303-group-arena-trial")]
        if let Some(root) = lease.as_ref() {
            if !root.matches(key, space, binding) {
                return Err(Errno::Auth);
            }
        } else if cfg!(feature = "v0303-group-arena-trial") {
            return Err(Errno::Auth);
        }
        managed(self.budget.preflight(
            self.budget_subject,
            self.usage()?,
            VmUsage {
                committed_pages: u64::from(owned_pages),
                ..VmUsage::ZERO
            },
        ))?;
        let account = managed(self.table_budget.bind(index, space.actor))?;
        if let Err(error) = self.initialize_header(
            key,
            space,
            registration,
            owned_pages,
            #[cfg(feature = "v0303-browser-runtime-trial")]
            browser_class,
        ) {
            managed(self.table_budget.unbind(account))?;
            return Err(error);
        }
        // Publication follows all fallible construction. Failure never drops
        // the caller's root lease or its canonical data-charge token.
        #[cfg(feature = "v0303-group-arena-trial")]
        unsafe {
            self.headers[index].assume_init_mut().root_lease = lease.take();
        }
        Ok(())
    }
    pub(in super::super) fn set_registration(
        &mut self,
        key: AddressSpaceKey,
        registration: owner_context::Registration,
    ) -> Result<(), Errno> {
        let i = self.index(key, true)?;
        let space = self.space(key)?;
        let expected = self.binding(key)?;
        let observed = if owner_context::staging() {
            managed(owner_context::staged_binding(registration, space))?
        } else {
            managed(managed(owner_context::with_registration(
                registration,
                || owner_context::binding(space),
            ))?)?
        };
        if observed != expected {
            return Err(Errno::Stale);
        }
        unsafe {
            self.headers[i].assume_init_mut().state.registration = Some(registration);
        }
        Ok(())
    }
    pub(in super::super) fn reserve_root_data(
        &mut self,
        key: AddressSpaceKey,
        pages: u64,
    ) -> Result<RootDataCharge, Errno> {
        let i = self.index(key, false)?;
        if pages == 0 || self.root_data[i] != 0 {
            return Err(Errno::Conflict);
        }
        managed(self.budget.preflight(
            self.budget_subject,
            self.usage()?,
            VmUsage {
                committed_pages: pages,
                ..VmUsage::ZERO
            },
        ))?;
        self.root_data[i] = pages;
        Ok(RootDataCharge {
            key,
            pages,
            live: true,
        })
    }
    pub(in super::super) fn release_root_data(
        &mut self,
        charge: &mut RootDataCharge,
    ) -> Result<(), Errno> {
        let i = self.index(charge.key, false)?;
        if !charge.live || self.root_data[i] != charge.pages {
            return Err(Errno::Stale);
        }
        self.root_data[i] = 0;
        charge.live = false;
        Ok(())
    }

    fn namespace_empty(&self, key: AddressSpaceKey) -> Result<bool, Errno> {
        let slot = key.slot();
        let regions = self.regions.rows.iter().all(|row| match row.owner {
            Some(owner) => owner.slot() != slot,
            None => {
                row.region.is_none()
                    && row.permissions.is_none()
                    && row.backing.is_none()
                    && row.source.is_none()
            }
        });
        let receipts = self
            .receipts
            .rows
            .iter()
            .flatten()
            .all(|(owner, _)| owner.slot() != slot);
        #[cfg(feature = "v0303-native-owner-trial")]
        let receipts = receipts
            && self
                .jit_receipts
                .rows
                .iter()
                .flatten()
                .all(|(owner, _)| owner.slot() != slot);
        Ok(self.pages.scope_is_empty(key.scope()?)
            && self.nodes.empty_for(key)
            && regions
            && receipts)
    }

    /// Cancel only an unpublished slot that never obtained physical or
    /// completion responsibility. An initialized or charged root cannot use it.
    pub(in super::super) fn cancel_key(&mut self, key: AddressSpaceKey) -> Result<(), Errno> {
        let index = self.index(key, false)?;
        if key == self.root
            || self.initialized[index]
            || self.root_data[index] != 0
            || !self.namespace_empty(key)?
        {
            return Err(Errno::Busy);
        }
        self.keys[index] = None;
        Ok(())
    }

    #[cfg(feature = "v0303-group-arena-trial")]
    pub(in super::super) fn bind_group_policy(
        &mut self,
        quota: cyxia_kernel_core::security::startup_catalog_v0199::native_owner::group_policy::VerifiedGroupVmQuota,
    ) -> Result<(), Errno> {
        if self.policy_bound
            || self.keys.iter().flatten().any(|key| *key != self.root)
            || self.regions.rows.iter().any(|r| r.owner.is_some())
            || self.receipts.rows.iter().any(Option::is_some)
            || self.jit_receipts.rows.iter().any(Option::is_some)
            || self.jobs.iter().any(Option::is_some)
            || quota.revision() != 3
        {
            return Err(Errno::Conflict);
        }
        let mut profile = self.capacity.profile();
        profile.vm.virtual_pages = profile.vm.virtual_pages.min(quota.virtual_pages());
        profile.vm.committed_pages = profile.vm.committed_pages.min(quota.committed_pages());
        profile.vm.page_table_pages = profile
            .vm
            .page_table_pages
            .min(u64::from(quota.table_pages()));
        profile.vm.metadata_bytes = profile.vm.metadata_bytes.min(quota.metadata_bytes());
        profile.region_slots = profile.region_slots.min(quota.regions());
        profile.sparse_pages = profile.sparse_pages.min(u32::from(quota.sparse_pages()));
        profile.receipt_slots = profile.receipt_slots.min(quota.receipts());
        profile.completion_receipts = quota.completion_receipts();
        let capacity = managed(BoundVmCapacity::bind_for_spaces(
            HardwareCapabilities {
                user_va_bits: 39,
                page_bytes: PAGE as u64,
                pool_pages: managed(super::super::super::super::frames::business_pool_capacity())?,
            },
            ImplementationLimits {
                vm: Self::implementation_profile().vm,
                region_slots: REGION_SLOTS as u16,
                sparse_pages: SPARSE_PAGE_SLOTS as u32,
                receipt_slots: RECEIPTS as u16,
                transition_pages: MAX_PAGES as u16,
                backing_objects: backing::MAX_BACKINGS as u16,
                mapping_references: backing::MAX_BACKING_MAPPINGS as u16,
            },
            profile,
            METADATA_BYTES as u64,
            ADDRESS_SPACES as u16,
        ))?;
        if quota.jit_receipts() == 0 || quota.jit_receipts() as usize > jit::JIT_RECEIPTS {
            return Err(Errno::Capacity);
        }
        let budget = managed(VmBudget::new(self.budget_subject, capacity.vm_limits()))?;
        managed(budget.check(self.budget_subject, self.usage()?))?;
        managed(self.table_budget.cap_group_limit(quota.table_pages()))?;
        self.capacity = capacity;
        self.budget = budget;
        self.jit_limit = usize::from(quota.jit_receipts());
        self.policy_bound = true;
        Ok(())
    }

    fn stored_usage(&self, except: Option<AddressSpaceKey>) -> Result<VmUsage, Errno> {
        let mut usage = VmUsage::ZERO;
        let add = |sum: &mut u64, n: u64| -> Result<(), Errno> {
            *sum = sum.checked_add(n).ok_or(Errno::Capacity)?;
            Ok(())
        };
        for (i, key) in self.keys.iter().enumerate() {
            add(&mut usage.committed_pages, self.root_data[i])?;
            if let Some(key) = key.filter(|key| Some(*key) != except) {
                if self.initialized[i] {
                    let h = self.header(key)?;
                    add(
                        &mut usage.committed_pages,
                        h.state.owned.iter().flatten().count() as u64,
                    )?;
                    add(
                        &mut usage.committed_pages,
                        h.state.backings.committed_pages(),
                    )?;
                }
            }
        }
        for row in self
            .regions
            .rows
            .iter()
            .filter(|r| r.owner.is_some() && r.owner != except)
        {
            if let Some(region) = row.region {
                add(&mut usage.virtual_pages, region.active_pages())?;
            }
        }
        let excluded = except.map(AddressSpaceKey::scope).transpose()?;
        for (region, _, state) in self.pages.iter() {
            if except.is_some_and(|key| region / REGION_SLOTS == key.slot()) {
                continue;
            }
            add(
                &mut usage.committed_pages,
                u64::from(state.has_reserved())
                    + u64::from(state.mapping().is_some_and(|m| !m.owned && !m.shared)),
            )?;
        }
        let _ = excluded;
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        for job in self.jobs.iter().flatten() {
            if let Some((target, pages, virtual_pages)) = job.reservation() {
                let resident = self
                    .pages
                    .iter()
                    .filter(|(r, _, s)| {
                        *r / REGION_SLOTS == target.slot()
                            && (s.has_reserved() || s.mapping().is_some())
                    })
                    .count() as u64;
                let active: u64 = self
                    .regions
                    .rows
                    .iter()
                    .filter(|r| r.owner == Some(target))
                    .filter_map(|r| r.region)
                    .map(|r| r.active_pages())
                    .sum();
                add(&mut usage.committed_pages, pages.saturating_sub(resident))?;
                add(
                    &mut usage.virtual_pages,
                    virtual_pages.saturating_sub(active),
                )?;
            }
        }
        Ok(usage)
    }
    /// Diagnostic sample while the single signed root is stopped at EL1.
    /// Count present private sparse mappings, excluding reservations and
    /// shared aliases. Only writable, non-executable pages in the fixture's
    /// V8 probe interval contribute to the second counter.
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    pub(in super::super) fn browser_resident_sample(&self) -> Option<(u64, u64)> {
        let base = self.header(self.root).ok()?.state.base;
        let mut present = 0;
        let mut probe = 0;
        const START: u64 = 128 << 30;
        for (region, page, state) in self.pages.iter() {
            let Some(mapping) = state.mapping().filter(|m| m.present && !m.shared) else {
                continue;
            };
            if region / REGION_SLOTS != self.root.slot() {
                continue;
            }
            let row = self.regions.rows.get(region % REGION_SLOTS)?;
            if row.owner != Some(self.root) {
                return None;
            }
            let address = base.checked_add(
                row.region?
                    .start()
                    .checked_add(page)?
                    .checked_mul(PAGE as u64)?,
            )?;
            present += 1;
            if mapping.write
                && !mapping.execute
                && (START..START + SPARSE_PAGE_SLOTS as u64 * PAGE as u64).contains(&address)
            {
                probe += 1;
            }
        }
        #[cfg(feature = "v0303-browser-profile")]
        if probe > 0 && browser_profile::needs_sample() {
            browser_profile::observe_usage(self.usage().ok()?);
        }
        Some((present, probe))
    }

    pub(in super::super) fn usage(&self) -> Result<VmUsage, Errno> {
        let mut usage = self.stored_usage(None)?;
        usage.page_table_pages = u64::from(self.table_budget.group_pages());
        usage.metadata_bytes = METADATA_BYTES as u64;
        Ok(usage)
    }

    fn with_bound<T>(
        space: Space,
        binding: OwnerBinding,
        registration: Option<owner_context::Registration>,
        access: impl FnOnce() -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let current_scope = owner_context::binding(space) == Ok(binding);
        let invoke = || {
            if managed(owner_context::binding(space))? != binding {
                return Err(Errno::Stale);
            }
            access()
        };
        // A Prepared/Closing caller already holds the exact protected scope.
        // Reusing it for metadata does not reopen a Closing root to EL0.
        if current_scope {
            invoke()
        } else {
            match registration {
                Some(registration) => {
                    managed(owner_context::with_registration(registration, invoke))?
                }
                None => invoke(),
            }
        }
    }

    /// Entry and return update only the exact execution set. No page/region
    /// scan or synthetic allowance is needed for this restricted projection.
    pub(in super::super) fn with_execution<T>(
        &mut self,
        key: AddressSpaceKey,
        access: impl FnOnce(&mut ExecutionView<'_>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let index = self.index(key, true)?;
        // SAFETY: index validated the key and fully initialized header. The
        // exclusive pool borrow prevents retirement until the callback ends.
        let header = unsafe { &mut self.headers[index].assume_init_mut().state };
        Self::with_bound(header.space, header.owner_binding, header.registration, || {
            access(&mut ExecutionView { header })
        })
    }

    pub(in super::super) fn with_space<T>(
        &mut self,
        key: AddressSpaceKey,
        access: impl FnOnce(&mut Vm<'_>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let index = self.index(key, true)?;
        let other_usage = self.stored_usage(Some(key))?;
        let header = self.header(key)?;
        let registration = header.state.registration;
        let space = header.state.space;
        let binding = header.state.owner_binding;
        let other_completion_debt = self.completion_debt(Some(key))?;
        let withheld = self.withheld_pages(key)?;
        let promised = self.table_promises()?;
        let limits = self.capacity.profile();
        Self::with_bound(space, binding, registration, || {
            // All fields below are disjoint; no static aliases or overlapping
            // mutable projections of any shared backing array are created.
            let header = unsafe { self.headers[index].assume_init_mut() };
            let mut vm = Vm {
                header: &mut header.state,
                #[cfg(feature = "v0303-group-arena-trial")]
                root_lease: &mut header.root_lease,
                tables: tables::Tables::view(&mut header.tables, &mut self.nodes, key, promised),
                table_budget: &mut self.table_budget,
                budget: &self.budget,
                budget_subject: self.budget_subject,
                capacity: self.capacity,
                other_usage,
                other_completion_debt,
                states: managed(self.pages.scoped_reserving(key.scope()?, withheld))?,
                regions: self.regions.view(key, usize::from(limits.region_slots)),
                receipts: ReceiptView {
                    rows: &mut self.receipts.rows,
                    key,
                    limit: usize::from(limits.receipt_slots),
                },
                #[cfg(feature = "v0303-native-owner-trial")]
                jit_receipts: JitReceiptView {
                    rows: &mut self.jit_receipts.rows,
                    key,
                    limit: self.jit_limit,
                },
            };
            access(&mut vm)
        })
    }
    pub(in super::super) fn prepare_in_place(
        storage: &mut core::mem::MaybeUninit<Self>,
        space: Space,
        grant: Grant,
        boot_epoch: u64,
    ) -> Result<&mut Self, Errno> {
        if boot_epoch == 0 {
            return Err(Errno::Stale);
        }
        let region = space.layout.anonymous.ok_or(Errno::Auth)?;
        let trial = region.geometry().sparse_browser();
        if (region.geometry() == placement::AnonymousGeometry::BrowserProcess352GiBV2)
            != cfg!(feature = "v0303-browser-runtime-trial")
            || (trial && !cfg!(feature = "v0303-browser-vm-trial"))
        {
            return Err(Errno::Auth);
        }
        #[cfg(feature = "v0303-browser-runtime-trial")]
        let browser_class = {
            let class = managed(ProcessClass::for_runtime_role(
                grant.native_owner_profile().role(),
            ))?;
            managed(ProcessLayout::candidate(class).check_vm_aperture(
                region.base(),
                region.end(),
                Self::implementation_profile().required_reservation_bytes,
            ))?;
            class
        };
        managed(owner_context::binding(space))?;
        let key = AddressSpaceKey {
            slot: 0,
            generation: 1,
        };
        let group = grant.group(space.actor.generation);
        let subject = Identity {
            id: group.id,
            generation: group.generation,
        };
        let mut table_budget = managed(TableBudget::with_slots(
            subject,
            PAGE_TABLE_PAGES_PER_GROUP,
            [SlotLimit {
                limit: FIXED_TABLE_PAGES_PER_SUBJECT,
                fixed: FIXED_TABLE_PAGES_PER_SUBJECT,
            }; TABLE_ACCOUNTS],
        ))?;
        let account = managed(table_budget.bind(0, space.actor))?;
        managed(table_budget.delegate_available(
            account,
            PAGE_TABLE_PAGES_PER_GROUP - FIXED_TABLE_PAGES_PER_SUBJECT * TABLE_ACCOUNTS as u16,
        ))?;
        let limits = VmLimits {
            virtual_pages: if trial {
                region
                    .pages()
                    .checked_mul(if cfg!(feature = "v0303-group-arena-trial") {
                        ADDRESS_SPACES as u64
                    } else {
                        1
                    })
                    .ok_or(Errno::Capacity)?
            } else {
                u64::from(grant.vm_pages)
            },
            committed_pages: u64::from(grant.vm_pages) + u64::from(grant.owned_pages),
            page_table_pages: if cfg!(feature = "v0303-group-arena-trial") {
                128
            } else {
                123
            },
            metadata_bytes: VM_METADATA_LIMIT_BYTES,
        };
        #[cfg(feature = "v0303-browser-profile")]
        browser_profile::check_root(space, grant, limits)?;
        let mut profile = Self::implementation_profile();
        profile.vm = limits;
        if !trial {
            profile.required_reservation_bytes = limits.virtual_pages * PAGE as u64;
        }
        let pool_pages = managed(super::super::super::super::frames::business_pool_capacity())?;
        let capacity = managed(BoundVmCapacity::bind_for_spaces(
            HardwareCapabilities {
                user_va_bits: 39,
                page_bytes: PAGE as u64,
                pool_pages,
            },
            ImplementationLimits {
                vm: Self::implementation_profile().vm,
                region_slots: REGION_SLOTS as u16,
                sparse_pages: SPARSE_PAGE_SLOTS as u32,
                receipt_slots: RECEIPTS as u16,
                transition_pages: MAX_PAGES as u16,
                backing_objects: backing::MAX_BACKINGS as u16,
                mapping_references: backing::MAX_BACKING_MAPPINGS as u16,
            },
            profile,
            METADATA_BYTES as u64,
            ADDRESS_SPACES as u16,
        ))?;
        let budget = managed(VmBudget::new(subject, capacity.vm_limits()))?;
        managed(budget.check(
            subject,
            VmUsage {
                committed_pages: u64::from(grant.owned_pages),
                page_table_pages: u64::from(table_budget.group_pages()),
                metadata_bytes: METADATA_BYTES as u64,
                ..VmUsage::ZERO
            },
        ))?;
        #[cfg(feature = "v0303-browser-profile")]
        browser_profile::observe_capacity(capacity, pool_pages);
        let out = storage.as_mut_ptr();
        // Initialize real representations at their final address, row by row.
        unsafe {
            for i in 0..ADDRESS_SPACES {
                addr_of_mut!((*out).headers)
                    .cast::<core::mem::MaybeUninit<VmHeader>>()
                    .add(i)
                    .write(core::mem::MaybeUninit::uninit());
            }
            addr_of_mut!((*out).keys).write([None; ADDRESS_SPACES]);
            addr_of_mut!((*out).serials).write([0; ADDRESS_SPACES]);
            addr_of_mut!((*out).initialized).write([false; ADDRESS_SPACES]);
            addr_of_mut!((*out).root_data).write([0; ADDRESS_SPACES]);
            addr_of_mut!((*out).root).write(key);
            initialize_sparse(
                &mut *addr_of_mut!((*out).pages).cast::<core::mem::MaybeUninit<PageStates>>(),
            );
            for i in 0..REGION_SLOTS {
                addr_of_mut!((*out).regions.rows)
                    .cast::<RegionRow>()
                    .add(i)
                    .write(RegionRow::empty());
            }
            for i in 0..RECEIPTS {
                addr_of_mut!((*out).receipts.rows)
                    .cast::<Option<(AddressSpaceKey, MemoryState)>>()
                    .add(i)
                    .write(None);
            }
            #[cfg(feature = "v0303-native-owner-trial")]
            for i in 0..jit::JIT_RECEIPTS {
                addr_of_mut!((*out).jit_receipts.rows)
                    .cast::<Option<(AddressSpaceKey, JitState)>>()
                    .add(i)
                    .write(None);
            }
            tables::Nodes::initialize(addr_of_mut!((*out).nodes));
            addr_of_mut!((*out).table_budget).write(table_budget);
            addr_of_mut!((*out).budget).write(budget);
            addr_of_mut!((*out).budget_subject).write(subject);
            addr_of_mut!((*out).capacity).write(capacity);
            addr_of_mut!((*out).boot_epoch).write(boot_epoch);
            #[cfg(feature = "v0303-native-owner-trial")]
            addr_of_mut!((*out).jit_limit).write(jit::JIT_RECEIPTS);
            #[cfg(feature = "v0303-group-arena-trial")]
            addr_of_mut!((*out).policy_bound).write(false);
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            addr_of_mut!((*out).jobs).write(core::array::from_fn(|_| None));
            let pool = storage.assume_init_mut();
            pool.keys[0] = Some(key);
            pool.serials[0] = 1;
            pool.initialize_header(
                key,
                space,
                None,
                grant.owned_pages,
                #[cfg(feature = "v0303-browser-runtime-trial")]
                browser_class,
            )?;
            Ok(pool)
        }
    }
}

impl VmPool {
    fn table_promises(&self) -> Result<[u16; TABLE_ACCOUNTS], Errno> {
        let mut promised = [0u16; TABLE_ACCOUNTS];
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        for job in self
            .jobs
            .iter()
            .flatten()
            .filter(|j| j.reservation().is_some())
        {
            let account = managed(
                self.table_budget
                    .account(self.space(job.destination)?.actor),
            )?;
            let actual = managed(self.table_budget.snapshot(account))?.dynamic;
            let remaining = job.table_pages.saturating_sub(actual);
            promised[job.destination.slot()] = promised[job.destination.slot()]
                .checked_add(remaining)
                .ok_or(Errno::Capacity)?;
        }
        Ok(promised)
    }
    fn withheld_pages(&self, except: AddressSpaceKey) -> Result<usize, Errno> {
        let mut withheld = SPARSE_PAGE_SLOTS - self.capacity.profile().sparse_pages as usize;
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        for job in self
            .jobs
            .iter()
            .flatten()
            .filter(|j| j.destination != except)
        {
            if let Some((destination, planned, _)) = job.reservation() {
                let actual = self
                    .pages
                    .iter()
                    .filter(|(region, _, _)| *region / REGION_SLOTS == destination.slot())
                    .count();
                withheld = withheld
                    .checked_add((planned as usize).saturating_sub(actual))
                    .ok_or(Errno::Capacity)?;
            }
        }
        Ok(withheld)
    }
    fn completion_debt(&self, except: Option<AddressSpaceKey>) -> Result<u64, Errno> {
        let mut total = 0u64;
        for row in &self.regions.rows {
            if row.owner.is_some() && row.owner != except {
                if let Some(region) = row.region {
                    let owner = row.owner.unwrap();
                    let by_runs = self.header(owner)?.state.region.geometry().sparse_browser();
                    total = total
                        .checked_add(if by_runs {
                            region.live_runs() as u64
                        } else {
                            region.active_pages()
                        })
                        .ok_or(Errno::Capacity)?;
                }
            }
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        for job in self
            .jobs
            .iter()
            .flatten()
            .filter(|j| j.reservation().is_some())
        {
            let by_runs = self
                .header(job.destination)?
                .state
                .region
                .geometry()
                .sparse_browser();
            let promised = if by_runs {
                job.completion_runs
            } else {
                job.virtual_pages
            };
            let actual: u64 = self
                .regions
                .rows
                .iter()
                .filter(|r| r.owner == Some(job.destination))
                .filter_map(|r| r.region)
                .map(|r| {
                    if by_runs {
                        r.live_runs() as u64
                    } else {
                        r.active_pages()
                    }
                })
                .sum();
            total = total
                .checked_add(promised.saturating_sub(actual))
                .ok_or(Errno::Capacity)?;
        }
        Ok(total)
    }
    /// Locate a canonical record under Group metadata custody. A key grants
    /// no memory access or entry; those paths validate the selected scope.
    pub(in super::super) fn key_for_space(&self, space: Space) -> Result<AddressSpaceKey, Errno> {
        for key in self.keys.iter().flatten().copied() {
            let index = self.index(key, false)?;
            if !self.initialized[index] {
                continue;
            }
            let header = self.header(key)?;
            let stored = header.state.space;
            if stored.actor != space.actor
                || stored.backing != space.backing
                || stored.root() != space.root()
                || stored.asid != space.asid
                || stored.layout.image != space.layout.image
                || stored.layout.stack_top != space.layout.stack_top
                || stored.layout.child != space.layout.child
                || stored.layout.anonymous != space.layout.anonymous
            {
                continue;
            }
            #[cfg(cyxia_file_owner_package)]
            if stored.layout.file_owner != space.layout.file_owner {
                continue;
            }
            let binding = header.state.owner_binding;
            let epoch = header.state.boot_epoch;
            let (Some(canonical), Some(observed)) = (stored.tables, space.tables) else {
                continue;
            };
            if !canonical.matches_metadata(stored, key, binding, epoch)
                || !observed.matches_metadata(space, key, binding, epoch)
            {
                continue;
            }
            return Ok(key);
        }
        Err(Errno::Stale)
    }
}

#[cfg(feature = "v0303-native-fork-vm-trial")]
impl VmPool {
    #[cfg(not(feature = "v0303-group-arena-trial"))]
    pub(in super::super) fn prepare_fork_child(
        &mut self,
        child: Space,
        parent: owner_context::Registration,
    ) -> Result<AddressSpaceKey, Errno> {
        if !owner_context::staging()
            || self.legacy_child_key().is_some()
            || child.layout.anonymous != Some(self.header(self.root)?.state.region)
            || child.actor == self.space(self.root)?.actor
        {
            return Err(Errno::Auth);
        }
        let key = self.reserve_key()?;
        let registration = managed(owner_context::register_child(parent, child))?;
        self.install_space(
            key,
            child,
            Some(registration),
            0,
            // A static child has no authenticated per-role memory policy.
            #[cfg(feature = "v0303-browser-runtime-trial")]
            ProcessClass::Service,
        )?;
        Ok(key)
    }
    pub(in super::super) fn legacy_child_key(&self) -> Option<AddressSpaceKey> {
        self.keys
            .get(1)
            .copied()
            .flatten()
            .filter(|key| self.initialized[key.slot()])
    }
    fn fork_index(
        &self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
    ) -> Result<usize, Errno> {
        self.index(source, true)?;
        self.index(destination, true)?;
        self.jobs
            .iter()
            .position(|job| {
                job.as_ref()
                    .is_some_and(|job| job.matches(source, destination, request, digest))
            })
            .ok_or(Errno::Stale)
    }
    pub(in super::super) fn fork_pending(
        &self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
    ) -> bool {
        self.fork_index(source, destination, request, digest)
            .is_ok()
    }
    pub(in super::super) fn fork_start(
        &mut self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
    ) -> Result<bool, Errno> {
        if source == destination || request == 0 {
            return Err(Errno::Conflict);
        }
        self.index(source, true)?;
        self.index(destination, true)?;
        let existing = self.jobs.iter().position(|job| {
            job.as_ref().is_some_and(|job| {
                (job.source == source && job.request == request)
                    || job.destination == destination
                    || (job.reservation().is_some()
                        && (job.source == source || job.destination == source))
            })
        });
        let index = if let Some(index) = existing {
            let job = self.jobs[index].as_ref().unwrap();
            if !job.matches(source, destination, request, digest) {
                return Err(Errno::Conflict);
            }
            if job.phase == fork::Phase::Draining {
                return Err(Errno::Busy);
            }
            if job.phase != fork::Phase::Stopping {
                return Ok(true);
            }
            index
        } else {
            let index = self
                .jobs
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::Capacity)?;
            if self.space(source)?.layout.anonymous != self.space(destination)?.layout.anonymous
                || self.header(destination)?.state.retiring
                || !self.pages.scope_is_empty(destination.scope()?)
                || self
                    .regions
                    .rows
                    .iter()
                    .any(|r| r.owner == Some(destination))
            {
                return Err(Errno::Busy);
            }
            let (pages, virtual_pages, completion_runs, table_pages) =
                self.with_space(source, |vm| vm.fork_preflight())?;
            managed(self.budget.preflight(
                self.budget_subject,
                self.usage()?,
                VmUsage {
                    committed_pages: pages,
                    virtual_pages,
                    ..VmUsage::ZERO
                },
            ))?;
            let existing_debt = self.completion_debt(None)?;
            let extra = if self
                .header(source)?
                .state
                .region
                .geometry()
                .sparse_browser()
            {
                completion_runs
            } else {
                virtual_pages
            };
            if existing_debt
                .checked_add(extra)
                .and_then(|n| n.checked_add(self.receipts.rows.iter().flatten().count() as u64 + 1))
                .is_none_or(|n| n > u64::from(self.capacity.profile().receipt_slots))
            {
                return Err(Errno::Capacity);
            }
            let withheld = self.withheld_pages(destination)?;
            if pages as usize > self.pages.free_capacity().saturating_sub(withheld) {
                return Err(Errno::Capacity);
            }
            let mut origins = [None; REGION_SLOTS];
            let mut regions = 0;
            for (slot, row) in self.regions.rows.iter().enumerate() {
                if row.owner == Some(source) && row.region.is_some() {
                    origins[regions] = Some(slot);
                    regions += 1;
                }
            }
            let limit = usize::from(self.capacity.profile().region_slots);
            if self.regions.rows[..limit]
                .iter()
                .filter(|r| r.owner.is_none())
                .count()
                < regions
            {
                return Err(Errno::Capacity);
            }
            let account = managed(self.table_budget.account(self.space(destination)?.actor))?;
            let promised = self.table_promises()?;
            managed(
                self.table_budget
                    .ensure_available(account, table_pages, promised),
            )?;
            // The bounded job and region rows precede the execution stop.
            self.jobs[index] = Some(fork::ForkJob {
                source,
                destination,
                request,
                digest,
                stop: None,
                phase: fork::Phase::Stopping,
                region_cursor: 0,
                page_cursor: 0,
                planned_pages: pages,
                copied_pages: 0,
                virtual_pages,
                completion_runs,
                table_pages,
            });
            for origin in origins.into_iter().flatten() {
                let row = self.regions.rows[..limit]
                    .iter_mut()
                    .find(|r| r.owner.is_none())
                    .unwrap();
                row.owner = Some(destination);
                row.source = Some((source, origin as u16));
            }
            index
        };
        // A notification error may follow acceptance of the stop. Preserve
        // that original key before propagating the error to the continuation.
        let (stop, result) = self.with_space(source, |vm| {
            let result = managed(vm.begin_execution_stop());
            Ok((vm.execution_stop_key(), result))
        })?;
        let job = self.jobs[index].as_mut().unwrap();
        if job.stop.is_some_and(|old| Some(old) != stop) {
            return Err(Errno::Stale);
        }
        job.stop = stop;
        let (key, ready) = result?;
        if stop != Some(key) {
            return Err(Errno::Conflict);
        }
        if !ready {
            return Ok(false);
        }
        self.with_space(source, |vm| managed(vm.validate_leaves()))?;
        self.jobs[index].as_mut().unwrap().phase = fork::Phase::Regions;
        Ok(false)
    }

    pub(in super::super) fn fork_copy_step(
        &mut self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
    ) -> Result<bool, Errno> {
        self.fork_copy_step_scoped(
            source,
            destination,
            request,
            digest,
            #[cfg(feature = "v0303-group-arena-trial")]
            None,
        )
    }

    #[cfg(feature = "v0303-group-arena-trial")]
    pub(in super::super) fn fork_copy_step_prepared(
        &mut self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
        prepared: &owner_context::PreparedRegistration,
    ) -> Result<bool, Errno> {
        self.fork_copy_step_scoped(source, destination, request, digest, Some(prepared))
    }

    fn fork_copy_step_scoped(
        &mut self,
        source: AddressSpaceKey,
        destination: AddressSpaceKey,
        request: u64,
        digest: [u8; 32],
        #[cfg(feature = "v0303-group-arena-trial")] prepared: Option<
            &owner_context::PreparedRegistration,
        >,
    ) -> Result<bool, Errno> {
        let index = self.fork_index(source, destination, request, digest)?;
        let job = self.jobs[index].as_ref().unwrap();
        if job.phase == fork::Phase::Ready {
            return Ok(true);
        }
        if matches!(job.phase, fork::Phase::Stopping | fork::Phase::Draining) {
            return Err(Errno::Busy);
        }
        let stop = job.stop.ok_or(Errno::Stale)?;
        if !self.with_space(source, |vm| {
            if vm.execution_stop_key() != Some(stop) {
                return Err(Errno::Stale);
            }
            managed(vm.poll_execution_stop(stop))
        })? {
            return Ok(false);
        }
        if self.jobs[index].as_ref().unwrap().phase == fork::Phase::Regions {
            let cursor = self.jobs[index].as_ref().unwrap().region_cursor;
            if cursor == REGION_SLOTS {
                self.jobs[index].as_mut().unwrap().phase = fork::Phase::Pages;
                return Ok(false);
            }
            let src = &self.regions.rows[cursor];
            if src.owner == Some(source) && src.region.is_some() {
                let region = src.region;
                let permissions = src.permissions;
                let row = self
                    .regions
                    .rows
                    .iter_mut()
                    .find(|r| {
                        r.owner == Some(destination) && r.source == Some((source, cursor as u16))
                    })
                    .ok_or(Errno::Conflict)?;
                if row.region.is_some() {
                    return Err(Errno::Conflict);
                }
                row.region = region;
                row.permissions = permissions;
            }
            self.jobs[index].as_mut().unwrap().region_cursor += 1;
            return Ok(false);
        }
        if self.jobs[index].as_ref().unwrap().phase == fork::Phase::Pages {
            let mut bytes = [0u8; PAGE];
            for _ in 0..fork::COPY_SLOTS {
                let job = self.jobs[index].as_ref().unwrap();
                if job.copied_pages == job.planned_pages {
                    self.jobs[index].as_mut().unwrap().phase = fork::Phase::Resume;
                    break;
                }
                let cursor = job.page_cursor;
                if cursor == SPARSE_PAGE_SLOTS {
                    return Err(Errno::Conflict);
                }
                let page = self.with_space(source, |vm| vm.fork_source_page(cursor, &mut bytes))?;
                if let Some(page) = page {
                    let target = self
                        .regions
                        .rows
                        .iter()
                        .position(|r| {
                            r.owner == Some(destination)
                                && r.source == Some((source, page.region as u16))
                        })
                        .ok_or(Errno::Conflict)?;
                    let copy = |pool: &mut Self| {
                        pool.with_space(destination, |vm| {
                            managed(vm.install_fork_page(target, page.offset, page.state, &bytes))
                        })
                    };
                    #[cfg(feature = "v0303-group-arena-trial")]
                    match prepared {
                        Some(prepared) => {
                            managed(owner_context::with_prepared(prepared, || copy(self)))??
                        }
                        None => copy(self)?,
                    }
                    #[cfg(not(feature = "v0303-group-arena-trial"))]
                    copy(self)?;
                    let job = self.jobs[index].as_mut().unwrap();
                    job.copied_pages += 1;
                    job.page_cursor += 1;
                    // Allocation, byte copy and publication for one page
                    // already share this charged continuation. Yield before
                    // another physical page; COPY_SLOTS only bounds scanning
                    // empty/foreign rows. Keep the stop and remaining credits
                    // on the same job until its separate Resume phase.
                    return Ok(false);
                }
                self.jobs[index].as_mut().unwrap().page_cursor += 1;
            }
            return Ok(false);
        }
        self.with_space(source, |vm| vm.mutation_resume())?;
        self.jobs[index].as_mut().unwrap().phase = fork::Phase::Ready;
        Ok(true)
    }
}

impl VmPool {
    pub(in super::super) fn contains(
        &self,
        key: AddressSpaceKey,
        address: u64,
    ) -> Result<bool, Errno> {
        Ok(self.header(key)?.state.region.contains(address))
    }
    pub(in super::super) fn possesses(&self, key: AddressSpaceKey, selector: u32) -> bool {
        let Ok(header) = self.header(key) else {
            return false;
        };
        if owner_context::binding(header.state.space) != Ok(header.state.owner_binding) {
            return false;
        }
        selector
            .checked_sub(REGION_CAP)
            .and_then(|slot| self.regions.rows.get(slot as usize))
            .is_some_and(|row| row.owner == Some(key) && row.region.is_some())
    }
    pub(in super::super) fn fragment(
        &self,
        key: AddressSpaceKey,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        let header = self.header(key)?;
        if space.actor != header.state.space.actor
            || space.root() != header.state.space.root()
            || space.asid != header.state.space.asid
        {
            return Err(Errno::Fault);
        }
        checked_user_span(address, count, header.state.base, header.state.region.end())
            .map_err(|_| Errno::Fault)?;
        let offset = address - header.state.base;
        let page = offset / PAGE as u64;
        let (slot, region) = self
            .regions
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.owner == Some(key))
            .filter_map(|(slot, r)| r.region.map(|r| (slot, r)))
            .find(|(_, r)| r.owns(page))
            .ok_or(Errno::Fault)?;
        let namespace = key
            .slot()
            .checked_mul(REGION_SLOTS)
            .and_then(|n| n.checked_add(slot))
            .ok_or(Errno::Fault)?;
        let mapping = self
            .pages
            .get(namespace, page - region.start())
            .and_then(|s| s.mapping())
            .ok_or(Errno::Fault)?;
        let entry = header
            .tables
            .read_shared(&self.nodes, key, space, address)
            .map_err(|_| Errno::Fault)?;
        let physical = mmu::checked_user_leaf_span(
            entry,
            PhysAddr(mapping.frame.address),
            offset % PAGE as u64,
            count,
            write,
        )
        .map_err(|_| Errno::Fault)?;
        Ok(Fragment {
            physical: physical.0,
            managed: Some(mapping.frame.handle),
        })
    }
    pub(in super::super) fn linux_retirement_usage(
        &self,
        key: AddressSpaceKey,
    ) -> Result<(u64, u64), Errno> {
        let header = self.header(key)?;
        let tables = managed(self.table_budget.snapshot(managed(
            self.table_budget.account(header.state.space.actor),
        )?))?;
        let pages = self
            .pages
            .iter()
            .filter(|(r, _, _)| *r / REGION_SLOTS == key.slot())
            .count() as u64;
        let virtual_pages = self
            .regions
            .rows
            .iter()
            .filter(|r| r.owner == Some(key))
            .filter_map(|r| r.region)
            .map(|r| r.active_pages())
            .sum();
        let physical = pages
            + u64::from(tables.dynamic)
            + u64::from(header.state.retirement_key.is_some())
            + u64::from(header.state.pending_unmap.is_some())
            + u64::from(header.state.pending_protect.is_some())
            + header.state.owned.iter().flatten().count() as u64
            + header.state.backings.custody_count() as u64
            + self
                .regions
                .rows
                .iter()
                .filter(|r| r.owner == Some(key) && r.backing.is_some())
                .count() as u64
            + self.root_data[key.slot()];
        #[cfg(feature = "v0303-group-parallel-trial")]
        let physical = physical + u64::from(header.state.pending_vm_stop.is_some());
        Ok((physical, virtual_pages))
    }
}

impl VmPool {
    /// Retained copy jobs lose their unused promises only after source stop
    /// custody has been settled or transferred to that source's retirement.
    /// The ordinary VM path owns every partially installed child frame.
    pub(in super::super) fn drain_fork_jobs(&mut self, key: AddressSpaceKey) -> Result<(), Errno> {
        self.index(key, true)?;
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        for index in 0..self.jobs.len() {
            let Some(job) = self.jobs[index].as_ref() else {
                continue;
            };
            if job.source != key && job.destination != key {
                continue;
            }
            if matches!(job.phase, fork::Phase::Ready | fork::Phase::Draining) {
                continue;
            }
            let source = job.source;
            let stop = job.stop;
            if source != key && !self.header(source)?.state.retiring {
                if let Some(stop) = stop {
                    self.with_space(source, |vm| {
                        if vm.execution_stop_key() != Some(stop) {
                            return Err(Errno::Stale);
                        }
                        vm.mutation_resume()
                    })?;
                }
            }
            self.jobs[index].as_mut().unwrap().phase = fork::Phase::Draining;
        }
        Ok(())
    }

    /// A Closing caller first invokes drain_fork_jobs outside its finalizer
    /// scope. Source-stop recovery must never nest another owner's selection.
    pub(in super::super) fn retire_space(&mut self, key: AddressSpaceKey) -> Result<(), Errno> {
        self.drain_fork_jobs(key)?;
        self.with_space(key, |vm| vm.try_retire())?;
        #[cfg(feature = "v0303-group-arena-trial")]
        {
            let index = self.index(key, true)?;
            // Only Reclaimed produces this token; dropping it never refunds
            // anything. A retry after refund observes None, not a new credit.
            let charge = unsafe { self.headers[index].assume_init_mut() }
                .root_lease
                .as_mut()
                .map(|root| managed(root.take_charge()))
                .transpose()?
                .flatten();
            if let Some(mut charge) = charge {
                if let Err(error) = self.release_root_data(&mut charge) {
                    // Refund refusal must leave the non-copyable token with
                    // its original root owner, so retry retains all custody.
                    let root = unsafe { self.headers[index].assume_init_mut() }
                        .root_lease
                        .as_mut()
                        .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                    root.return_charge(charge)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "v0303-group-arena-trial")]
    pub(in super::super) fn root_retired(
        &self,
        key: AddressSpaceKey,
    ) -> Result<managed_roots::RootRetired, Errno> {
        let header = self.header(key)?;
        if !header.state.retired || self.root_data[key.slot()] != 0 {
            return Err(Errno::Busy);
        }
        managed(header.root_lease.as_ref().ok_or(Errno::Auth)?.retired())
    }

    /// Registry reader/IRQ/activation drain is a separate, typed prerequisite
    /// for reclaiming completed metadata and making a new slot generation.
    #[cfg(feature = "v0303-group-arena-trial")]
    pub(in super::super) fn release_retired_space(
        &mut self,
        key: AddressSpaceKey,
        finalizer: &runtime_registry::FinalizerToken,
    ) -> Result<(), Errno> {
        let index = self.index(key, true)?;
        let header = self.header(key)?;
        if key == self.root
            || !header.state.retired
            || self.root_data[index] != 0
            || !finalizer.finished_for(header.state.owner_binding)
        {
            return Err(Errno::Busy);
        }
        managed(header.root_lease.as_ref().ok_or(Errno::Auth)?.retired())?;
        if !self.pages.scope_is_empty(key.scope()?)
            || !self.nodes.empty_for(key)
            || header.state.pending_unmap.is_some()
            || header.state.pending_protect.is_some()
            || header.state.retirement_key.is_some()
            || header.state.execution_stop.is_some()
            || header.state.pending_vm_stop.is_some()
            || header.state.owned.iter().any(Option::is_some)
            || header.state.backings.custody_count() != 0
        {
            return Err(Errno::Busy);
        }
        // Inspect raw slots, including stale generations, before unbinding.
        // Old receipt keys cannot be silently erased by a new generation.
        if self.regions.rows.iter().any(|r| {
            r.owner.is_some_and(|owner| {
                owner.slot() == index
                    && (owner != key
                        || r.backing.is_some()
                        || r.region.is_some_and(|region| region.active_pages() != 0))
            })
        }) || self
            .receipts
            .rows
            .iter()
            .flatten()
            .any(|(owner, _)| owner.slot() == index && *owner != key)
            || self
                .jit_receipts
                .rows
                .iter()
                .flatten()
                .any(|(owner, _)| owner.slot() == index && *owner != key)
            || self.jobs.iter().flatten().any(|job| {
                (job.source == key || job.destination == key)
                    && !matches!(job.phase, fork::Phase::Ready | fork::Phase::Draining)
            })
        {
            return Err(Errno::Busy);
        }
        let account = managed(self.table_budget.account(header.state.space.actor))?;
        if managed(self.table_budget.snapshot(account))?.dynamic != 0 {
            return Err(Errno::Busy);
        }
        managed(self.table_budget.unbind(account))?;
        // No fallible work follows unbind. Physical retirement plus exclusive
        // finalizer drain proves any remaining receipt has no live consumer.
        for row in &mut self.regions.rows {
            if row.owner == Some(key) {
                *row = RegionRow::empty();
            }
        }
        for row in &mut self.receipts.rows {
            if row.is_some_and(|(owner, _)| owner == key) {
                *row = None;
            }
        }
        for row in &mut self.jit_receipts.rows {
            if row.is_some_and(|(owner, _)| owner == key) {
                *row = None;
            }
        }
        for job in &mut self.jobs {
            if job
                .as_ref()
                .is_some_and(|job| job.source == key || job.destination == key)
            {
                *job = None;
            }
        }
        unsafe {
            self.headers[index].assume_init_drop();
        }
        self.initialized[index] = false;
        self.keys[index] = None;
        Ok(())
    }
}
