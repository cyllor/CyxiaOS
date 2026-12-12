//! Bounded, on-demand anonymous page tables owned by the canonical FrameMeta
//! ledger. Node records bind table purpose, parent generation and logical
//! task/group responsibility; they contain no second physical free pool.
//!
//! The sealed root/image/stack tables retain permanent canonical proofs and
//! their fixed logical charge. Root and ordinary-table writes both use the
//! dedicated window, with separate static and ordinary ownership contracts.
use super::*;
use crate::machine::table_window::{self, Entry};
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;
use cyxia_kernel_core::security::memory::table_budget::{Account, Charge, TableBudget};

pub(super) const ENTRIES: usize = PAGE / core::mem::size_of::<u64>();
const TABLE_RO_FLAGS: u64 = DIRECT_FLAGS | (1 << 7);
pub(super) const NODES: usize = TABLE_PATH_SLOTS;
// At most eight consecutive pages can cross one 2 MiB and one 1 GiB boundary.
const PATH_BATCH: usize = 4;
const FRAME_BATCH: usize = MAX_PAGES + PATH_BATCH;
const _: () = assert!(ENTRIES == 512 && MAX_PAGES <= ENTRIES && NODES <= 118);

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Published,
    Retired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Key {
    Middle { root: u16 },
    Leaf { root: u16, middle: u16 },
}

#[derive(Clone, Copy)]
enum Parent {
    Root { root: u64, index: u16 },
    // A managed parent is identified by its complete FrameMeta handle,
    // including table, owner and frame generations, not by PA alone.
    Managed { frame: Frame, index: u16 },
}

struct Node {
    key: Key,
    frame: Frame,
    parent: Parent,
    charge: Charge,
}

#[derive(Clone, Copy)]
enum Walk {
    Missing(u8),
    Leaf {
        frame: Frame,
        index: usize,
        value: u64,
    },
}

struct Plan {
    keys: [Option<Key>; PATH_BATCH],
    count: usize,
}

impl Plan {
    fn add(&mut self, key: Key) -> Result<(), SvcError> {
        if self.keys[..self.count].contains(&Some(key)) {
            return Ok(());
        }
        if self.count == PATH_BATCH {
            return Err(SvcError::Capacity);
        }
        self.keys[self.count] = Some(key);
        self.count += 1;
        Ok(())
    }
}

/// Retain this non-copyable owner until every parent and physical obligation
/// has been retired. A charge is refunded only after actual canonical reclaim.
#[must_use = "retain the table owner until checked native retirement"]
pub(super) struct Header {
    space: Space,
    binding: OwnerBinding,
    owner: Owner,
    root: u64,
    provenance: RootProvenance,
    region: placement::AnonymousRegion,
    group: Identity,
    account: Account,
    state: State,
}

struct NodeRow {
    owner: Option<pool::AddressSpaceKey>,
    node: Option<Node>,
}
pub(super) struct Nodes {
    rows: [NodeRow; NODES],
}
struct NodeView<'a> {
    rows: &'a mut [NodeRow; NODES],
    key: pool::AddressSpaceKey,
    empty: Option<Node>,
}
impl Nodes {
    /// Caller owns the final aligned, uninitialized pool field exclusively.
    pub(super) unsafe fn initialize(destination: *mut Self) {
        for i in 0..NODES {
            unsafe {
                addr_of_mut!((*destination).rows)
                    .cast::<NodeRow>()
                    .add(i)
                    .write(NodeRow {
                        owner: None,
                        node: None,
                    });
            }
        }
    }
    pub(super) fn empty_for(&self, key: pool::AddressSpaceKey) -> bool {
        // A leftover older generation is still an obligation of this raw
        // slot. Looking only for the prospective key would hide it on reuse.
        self.rows
            .iter()
            .all(|r| r.owner.is_none_or(|owner| owner.slot() != key.slot()))
    }
}
impl NodeView<'_> {
    fn iter(&self) -> impl Iterator<Item = &Option<Node>> {
        let key = self.key;
        let empty = &self.empty;
        self.rows
            .iter()
            .map(move |r| if r.owner == Some(key) { &r.node } else { empty })
    }
    fn free_capacity(&self) -> usize {
        self.rows.iter().filter(|r| r.owner.is_none()).count()
    }
    fn free_slot(&self) -> Option<usize> {
        self.rows.iter().position(|r| r.owner.is_none())
    }
    fn insert(&mut self, slot: usize, node: Node) -> Result<(), SvcError> {
        let row = self.rows.get_mut(slot).ok_or(SvcError::Invalid)?;
        if row.owner.is_some() || row.node.is_some() {
            return Err(SvcError::Conflict);
        }
        row.owner = Some(self.key);
        row.node = Some(node);
        Ok(())
    }
    fn remove(&mut self, slot: usize) {
        let row = &mut self.rows[slot];
        assert_eq!(row.owner, Some(self.key));
        row.node = None;
        row.owner = None;
    }
}
impl core::ops::Index<usize> for NodeView<'_> {
    type Output = Option<Node>;
    fn index(&self, slot: usize) -> &Self::Output {
        let row = &self.rows[slot];
        if row.owner == Some(self.key) {
            &row.node
        } else {
            &self.empty
        }
    }
}
impl core::ops::IndexMut<usize> for NodeView<'_> {
    fn index_mut(&mut self, slot: usize) -> &mut Self::Output {
        let row = &mut self.rows[slot];
        assert_eq!(row.owner, Some(self.key));
        &mut row.node
    }
}
pub(super) struct Tables<'a> {
    header: &'a mut Header,
    nodes: NodeView<'a>,
    promised: [u16; pool::TABLE_ACCOUNTS],
}
impl<'a> Tables<'a> {
    pub(super) fn view(
        header: &'a mut Header,
        nodes: &'a mut Nodes,
        key: pool::AddressSpaceKey,
        promised: [u16; pool::TABLE_ACCOUNTS],
    ) -> Self {
        Self {
            header,
            nodes: NodeView {
                rows: &mut nodes.rows,
                key,
                empty: None,
            },
            promised,
        }
    }
    pub(super) fn space(&self) -> Space {
        self.header.space
    }
    pub(super) fn anonymous_region(&self) -> Option<placement::AnonymousRegion> {
        self.header.space.layout.anonymous
    }
}

fn same_frame(left: Frame, right: Frame) -> bool {
    left.handle == right.handle && left.address == right.address
}

fn readonly(address: u64) -> Result<*const u64, SvcError> {
    let alias = direct_leaf(address)?;
    if unsafe { alias.read_volatile() } != address | TABLE_RO_FLAGS {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: direct_leaf bounds the complete aligned ordinary-pool page.
    // The exact alias is kernel-only Normal/SH, RO, PXN and UXN. This pool
    // starts at KERNEL_POOL_END, outside every relocated image alias.
    Ok(core::ptr::without_provenance(
        (crate::HIGH + address) as usize,
    ))
}

fn read_table(address: u64, index: usize) -> Result<u64, SvcError> {
    if index >= ENTRIES {
        return Err(SvcError::Invalid);
    }
    let page = readonly(address)?;
    // SAFETY: the owner retains this allocated table and its checked RO alias.
    Ok(unsafe { page.add(index).read_volatile() })
}

fn empty_table(address: u64) -> Result<bool, SvcError> {
    let page = readonly(address)?;
    for index in 0..ENTRIES {
        // SAFETY: bounded reads through the retained table's exact RO alias.
        if unsafe { page.add(index).read_volatile() } != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn seal_readonly(address: u64) -> Result<(), SvcError> {
    let alias = direct_leaf(address)?;
    if unsafe { alias.read_volatile() } != address | DIRECT_FLAGS {
        return Err(SvcError::Conflict);
    }
    // SAFETY: this newly committed table is unpublished and exclusively held.
    // Break the writable alias before publishing the read-only descriptor.
    unsafe { alias.write_volatile(0) };
    invalidate_direct_alias(address);
    unsafe { alias.write_volatile(address | TABLE_RO_FLAGS) };
    invalidate_direct_alias(address);
    Ok(())
}

fn reclaim_frame(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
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
            // SAFETY: parent/walk and edit references have ended before the
            // ledger enters reclaim. RO->RW also uses a break and completed
            // broadcast invalidation. Reserved data has no published EL0 link.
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
    // SAFETY: the canonical ledger retained a pin on this exact table. No
    // user data-page capability reaches this editor. The window borrow cannot
    // escape this bounded closure and only one table window is open at a time.
    let result =
        unsafe { table_window::with_entry(frame.address, index, |entry| operation(ledger, entry)) };
    // Every ordinary with_entry return first removes its writable slot and
    // completes local TLBI/DSB/ISB. Only then can the canonical pin be released.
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

fn link_managed(
    ledger: &mut Ledger<'_>,
    parent: Frame,
    index: usize,
    child: Frame,
    reachable: bool,
    asid: u8,
) -> Result<(), SvcError> {
    edit(ledger, parent, index, |ledger, entry| {
        ledger.retain(child.handle, Reference::Mapping, |address| {
            if address != child.address {
                return Err(SvcError::Stale);
            }
            readonly(address)?;
            entry.compare_replace(0, address | 3)?;
            if reachable {
                invalidate_user_asid(asid);
            }
            Ok(())
        })
    })
}

/// All linked children here have still-unreachable newly allocated parents.
/// No root/existing-parent publication is allowed before this rollback phase.
fn rollback(
    ledger: &mut Ledger<'_>,
    budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
    staged: &mut [Option<Node>; PATH_BATCH],
    linked: &[bool; PATH_BATCH],
    data: &[Option<Frame>; MAX_PAGES],
) {
    for (index, node) in staged.iter().enumerate() {
        if !linked[index] {
            continue;
        }
        let node = node.as_ref().unwrap_or_else(|| fatal(BUSINESS_FAULT));
        let Parent::Managed {
            frame: parent,
            index: slot,
        } = node.parent
        else {
            fatal(BUSINESS_FAULT);
        };
        edit(ledger, parent, slot as usize, |_, entry| {
            entry.compare_replace(node.frame.address | 3, 0)
        })
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        ledger
            .release_ref(node.frame.handle, Reference::Mapping, |address| {
                if address != node.frame.address || read_table(parent.address, slot as usize)? != 0
                {
                    return Err(SvcError::Conflict);
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
    for node in staged.iter_mut().flatten() {
        reclaim_frame(ledger, node.frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        budget
            .release(&mut node.charge)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
    for frame in data.iter().flatten() {
        reclaim_frame(ledger, *frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
}

impl Header {
    /// Read through immutable pool storage. This deliberately never creates
    /// an exclusive table view from a shared Group borrow.
    pub(super) fn read_shared(
        &self,
        nodes: &Nodes,
        key: pool::AddressSpaceKey,
        space: Space,
        address: u64,
    ) -> Result<u64, SvcError> {
        if self.state != State::Published
            || owner_context::binding(space)? != self.binding
            || !self
                .binding
                .matches(space.actor, space.root(), u16::from(space.asid))
            || space.layout.anonymous != Some(self.region)
            || !self.region.contains(address)
        {
            return Err(SvcError::Unauthorized);
        }
        self.provenance.validate_binding(space, self.binding)?;
        let root = (address >> 30) as u16;
        let middle = ((address >> 21) & 511) as u16;
        let find = |wanted: Key| -> Result<Option<&Node>, SvcError> {
            let mut matches = nodes
                .rows
                .iter()
                .filter(|row| row.owner == Some(key))
                .filter_map(|row| row.node.as_ref())
                .filter(|node| node.key == wanted);
            let result = matches.next();
            if matches.next().is_some() {
                return Err(SvcError::Conflict);
            }
            Ok(result)
        };
        let actual = self
            .provenance
            .read_entry(self.binding, usize::from(root))?;
        let Some(parent) = find(Key::Middle { root })? else {
            if actual != 0
                || nodes
                    .rows
                    .iter()
                    .filter(|row| row.owner == Some(key))
                    .filter_map(|row| row.node.as_ref())
                    .any(|node| matches!(node.key, Key::Leaf { root: child, .. } if child == root))
            {
                return Err(SvcError::Conflict);
            }
            return Ok(0);
        };
        if !matches!(parent.parent, Parent::Root { root: pa, index } if pa == self.root && index == root)
            || actual != parent.frame.address | 3
        {
            return Err(SvcError::Conflict);
        }
        readonly(parent.frame.address)?;
        let actual = read_table(parent.frame.address, usize::from(middle))?;
        let Some(leaf) = find(Key::Leaf { root, middle })? else {
            return if actual == 0 {
                Ok(0)
            } else {
                Err(SvcError::Conflict)
            };
        };
        if !matches!(leaf.parent, Parent::Managed { frame, index }
            if same_frame(frame, parent.frame) && index == middle)
            || leaf.frame.address == parent.frame.address
            || actual != leaf.frame.address | 3
        {
            return Err(SvcError::Conflict);
        }
        readonly(leaf.frame.address)?;
        read_table(leaf.frame.address, ((address >> 12) & 511) as usize)
    }

    pub(super) fn prepare(
        space: Space,
        binding: OwnerBinding,
        region: placement::AnonymousRegion,
        budget: &TableBudget<{ pool::TABLE_ACCOUNTS }>,
        account: Account,
        ledger: &Ledger<'_>,
    ) -> Result<Self, SvcError> {
        if !binding.matches(space.actor, space.root(), u16::from(space.asid))
            || space.layout.anonymous != Some(region)
            || budget.account(space.actor)? != account
            || budget.group().generation != space.actor.generation
        {
            return Err(SvcError::Unauthorized);
        }
        if owner_context::binding(space)? != binding {
            return Err(SvcError::Stale);
        }
        budget.preflight(account, 0)?;
        let root = space.root();
        if root == 0 || root >= 1 << 48 || !root.is_multiple_of(PAGE as u64) {
            return Err(SvcError::Invalid);
        }
        let provenance = space.tables.ok_or(SvcError::Unauthorized)?;
        if provenance.fixed().is_some()
            && (cpu::registered_slot() != Some(0)
                || EPOCH.load(Ordering::Acquire) != 0
                || PUBLISHED.load(Ordering::Acquire) != 0)
        {
            return Err(SvcError::Unauthorized);
        }
        provenance.validate_binding(space, binding)?;
        provenance.validate_ready(ledger, binding)?;
        let result = Self {
            space,
            binding,
            owner: binding.frames(),
            root,
            provenance,
            region,
            group: budget.group(),
            account,
            state: State::Published,
        };
        let first = (region.base() >> 30) as usize;
        let last = ((region.end() - 1) >> 30) as usize;
        if first > last || last >= ENTRIES {
            return Err(SvcError::Invalid);
        }
        for index in first..=last {
            if result.provenance.read_entry(binding, index)? != 0 {
                return Err(SvcError::Conflict);
            }
        }
        Ok(result)
    }
}

impl Tables<'_> {
    fn context(&self) -> Result<(), SvcError> {
        // Binding lookup authenticates both unpublished preparation/abort
        // and the actual runtime activation, including CPU0 and migration.
        // Public construction of an OwnerBinding is not owner registration.
        if owner_context::binding(self.header.space)? != self.header.binding {
            return Err(SvcError::Stale);
        }
        if self.header.space.root() != self.header.root
            || !self.header.binding.matches(
                self.header.space.actor,
                self.header.root,
                u16::from(self.header.space.asid),
            )
            || self.header.binding.frames() != self.header.owner
            || self
                .header
                .provenance
                .validate_binding(self.header.space, self.header.binding)
                .is_err()
            || self.header.space.layout.anonymous != Some(self.header.region)
        {
            return Err(SvcError::Stale);
        }
        Ok(())
    }

    fn active(&self) -> Result<(), SvcError> {
        self.context()?;
        if self.header.state != State::Published {
            return Err(SvcError::Stale);
        }
        Ok(())
    }

    fn check_budget(&self, budget: &TableBudget<{ pool::TABLE_ACCOUNTS }>) -> Result<(), SvcError> {
        if budget.group() != self.header.group
            || budget.account(self.header.space.actor)? != self.header.account
        {
            return Err(SvcError::Stale);
        }
        budget.preflight(self.header.account, 0)
    }

    fn root_slots(&self) -> core::ops::RangeInclusive<u16> {
        (self.header.region.base() >> 30) as u16..=((self.header.region.end() - 1) >> 30) as u16
    }

    fn root_read(&self, index: u16) -> Result<u64, SvcError> {
        if index as usize >= ENTRIES || !self.root_slots().contains(&index) {
            return Err(SvcError::Invalid);
        }
        self.header
            .provenance
            .read_entry(self.header.binding, index as usize)
    }

    fn key_valid(&self, key: Key) -> bool {
        match key {
            Key::Middle { root } => self.root_slots().contains(&root),
            Key::Leaf { root, middle } => {
                let base = (u64::from(root) << 30) | (u64::from(middle) << 21);
                root < 512
                    && middle < 512
                    && base < self.header.region.end()
                    && self.header.region.base() < base + (1 << 21)
            }
        }
    }

    fn find(&self, key: Key) -> Result<Option<&Node>, SvcError> {
        let mut found = None;
        for node in self.nodes.iter().flatten().filter(|node| node.key == key) {
            if found.is_some() {
                return Err(SvcError::Conflict);
            }
            found = Some(node);
        }
        Ok(found)
    }

    fn middle(&self, root: u16) -> Result<Option<Frame>, SvcError> {
        let actual = self.root_read(root)?;
        let Some(node) = self.find(Key::Middle { root })? else {
            if actual != 0
                || self
                    .nodes
                    .iter()
                    .flatten()
                    .any(|node| matches!(node.key, Key::Leaf { root: child, .. } if child == root))
            {
                return Err(SvcError::Conflict);
            }
            return Ok(None);
        };
        if !matches!(node.parent, Parent::Root { root: pa, index } if pa == self.header.root && index == root)
            || actual != node.frame.address | 3
        {
            return Err(SvcError::Conflict);
        }
        readonly(node.frame.address)?;
        Ok(Some(node.frame))
    }

    fn leaf_frame(&self, root: u16, middle: u16, parent: Frame) -> Result<Option<Frame>, SvcError> {
        let actual = read_table(parent.address, middle as usize)?;
        let Some(node) = self.find(Key::Leaf { root, middle })? else {
            return if actual == 0 {
                Ok(None)
            } else {
                Err(SvcError::Conflict)
            };
        };
        if !matches!(node.parent, Parent::Managed { frame, index } if same_frame(frame, parent) && index == middle)
            || node.frame.address == parent.address
            || actual != node.frame.address | 3
        {
            return Err(SvcError::Conflict);
        }
        readonly(node.frame.address)?;
        Ok(Some(node.frame))
    }

    fn walk(&self, page: u64) -> Result<Walk, SvcError> {
        self.active()?;
        let address = self
            .header
            .region
            .page_address(page)
            .ok_or(SvcError::Invalid)?;
        let root = (address >> 30) as u16;
        let middle = ((address >> 21) & 511) as u16;
        let Some(parent) = self.middle(root)? else {
            return Ok(Walk::Missing(5));
        };
        let Some(frame) = self.leaf_frame(root, middle, parent)? else {
            return Ok(Walk::Missing(6));
        };
        let index = ((address >> 12) & 511) as usize;
        Ok(Walk::Leaf {
            frame,
            index,
            value: read_table(frame.address, index)?,
        })
    }

    fn same_space(&self, space: Space, address: u64) -> bool {
        space.backing == self.header.space.backing
            && space.root() == self.header.root
            && self
                .header
                .binding
                .matches(space.actor, space.root(), u16::from(space.asid))
            && space
                .tables
                .is_some_and(|root| root.validate_binding(space, self.header.binding).is_ok())
            && space.layout.anonymous == Some(self.header.region)
            && self.header.region.contains(address)
    }

    pub(super) fn read_leaf(&self, index: u64) -> Result<u64, SvcError> {
        match self.walk(index)? {
            Walk::Missing(_) => Ok(0),
            Walk::Leaf { value, .. } => Ok(value),
        }
    }

    pub(super) fn leaf(&self, space: Space, address: u64) -> Result<u64, Errno> {
        if !self.same_space(space, address) {
            return Err(Errno::Fault);
        }
        self.read_leaf((address - self.header.region.base()) / PAGE as u64)
            .map_err(|_| Errno::Fault)
    }

    pub(super) fn fault_level(&self, space: Space, address: u64) -> Result<Option<u8>, SvcError> {
        if !self.same_space(space, address) {
            return Err(SvcError::Unauthorized);
        }
        match self.walk((address - self.header.region.base()) / PAGE as u64)? {
            Walk::Missing(level) => Ok(Some(level)),
            Walk::Leaf { value: 0, .. } => Ok(Some(7)),
            Walk::Leaf { .. } => Ok(None),
        }
    }

    pub(super) fn with_leaf<R>(
        &self,
        ledger: &mut Ledger<'_>,
        index: u64,
        operation: impl FnOnce(&mut Ledger<'_>, &mut Entry<'_>) -> Result<R, SvcError>,
    ) -> Result<R, SvcError> {
        let Walk::Leaf { frame, index, .. } = self.walk(index)? else {
            return Err(SvcError::Conflict);
        };
        edit(ledger, frame, index, operation)
    }

    fn plan(&self, first: u64, pages: u64) -> Result<Plan, SvcError> {
        let end = first.checked_add(pages).ok_or(SvcError::Invalid)?;
        if pages == 0 || pages > MAX_PAGES as u64 || end > self.header.region.pages() {
            return Err(SvcError::Invalid);
        }
        let mut result = Plan {
            keys: [None; PATH_BATCH],
            count: 0,
        };
        for page in first..end {
            let address = self
                .header
                .region
                .page_address(page)
                .ok_or(SvcError::Invalid)?;
            let root = (address >> 30) as u16;
            let middle = ((address >> 21) & 511) as u16;
            match self.walk(page)? {
                Walk::Missing(5) => {
                    result.add(Key::Middle { root })?;
                    result.add(Key::Leaf { root, middle })?;
                }
                Walk::Missing(6) => result.add(Key::Leaf { root, middle })?,
                Walk::Missing(_) => return Err(SvcError::Conflict),
                Walk::Leaf { value, .. } if value != 0 => return Err(SvcError::Conflict),
                Walk::Leaf { .. } => {}
            }
        }
        if self.nodes.free_capacity() < result.count {
            return Err(SvcError::Capacity);
        }
        Ok(result)
    }

    #[cfg(feature = "v0303-native-fork-vm-trial")]
    pub(super) fn required_tables(&self, first: u64, pages: u64) -> Result<usize, SvcError> {
        self.plan(first, pages).map(|plan| plan.count)
    }

    fn publish(&self, ledger: &mut Ledger<'_>, slot: usize) -> Result<(), SvcError> {
        let node = self.nodes[slot].as_ref().ok_or(SvcError::Conflict)?;
        match node.parent {
            Parent::Root { root, index } => {
                if root != self.header.root {
                    return Err(SvcError::Stale);
                }
                self.root_read(index)?;
                self.header
                    .provenance
                    .validate(ledger, self.header.binding)?;
                if self.root_read(index)? != 0 {
                    return Err(SvcError::Conflict);
                }
                // Retain the child's Mapping before publishing reachability.
                // During the actual static window the ledger is only shared,
                // so safe callbacks cannot invalidate its permanent proof.
                ledger.retain(node.frame.handle, Reference::Mapping, |address| {
                    if address != node.frame.address {
                        return Err(SvcError::Stale);
                    }
                    readonly(address).map(|_| ())
                })?;
                let result = self.header.provenance.with_entry(
                    ledger,
                    self.header.binding,
                    index as usize,
                    |entry| {
                        entry.compare_replace(0, node.frame.address | 3)?;
                        invalidate_user_asid(self.header.space.asid);
                        Ok(())
                    },
                );
                if result.is_err() {
                    // A returning failure has not published the root link.
                    // Release only this temporary reference, preserving the
                    // staged node/frame/charge in existing fail-stop custody.
                    ledger
                        .release_ref(node.frame.handle, Reference::Mapping, |address| {
                            if address != node.frame.address || self.root_read(index)? != 0 {
                                return Err(SvcError::Conflict);
                            }
                            Ok(())
                        })
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
                result
            }
            Parent::Managed { frame, index } => link_managed(
                ledger,
                frame,
                index as usize,
                node.frame,
                true,
                self.header.space.asid,
            ),
        }
    }

    /// Atomically reserve all missing table frames and the caller's data
    /// commitment in the one physical ledger. Data frames return RESERVED.
    pub(super) fn prepare_range(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        first: u64,
        pages: u64,
        reserve_data: usize,
        admit: impl FnOnce() -> Result<(), SvcError>,
    ) -> Result<[Option<Frame>; MAX_PAGES], SvcError> {
        self.active()?;
        self.check_budget(budget)?;
        if reserve_data > MAX_PAGES {
            return Err(SvcError::Invalid);
        }
        let plan = self.plan(first, pages)?;
        #[cfg(feature = "v0303-group-arena-trial")]
        budget.ensure_available(
            self.header.account,
            u16::try_from(plan.count).map_err(|_| SvcError::Capacity)?,
            self.promised,
        )?;
        budget.preflight(self.header.account, plan.count)?;
        let total = plan.count + reserve_data;
        let frames: [Option<Frame>; FRAME_BATCH] = if total == 0 {
            // Reusing complete paths must still pass the caller's live
            // admission gate; the ledger forbids a zero physical batch.
            admit()?;
            [None; FRAME_BATCH]
        } else {
            ledger
                .reserve_batch_after::<FRAME_BATCH>(total, self.header.owner, admit)?
                .map(|handle| handle.map(|handle| frame_for(ledger, handle)))
        };
        let mut charges = match budget.reserve::<PATH_BATCH>(self.header.account, plan.count) {
            Ok(charges) => charges,
            Err(error) => {
                for frame in frames.iter().flatten() {
                    reclaim_frame(ledger, *frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
                return Err(error);
            }
        };
        let data = core::array::from_fn(|index| {
            if index < reserve_data {
                frames[plan.count + index]
            } else {
                None
            }
        });
        let mut staged: [Option<Node>; PATH_BATCH] = core::array::from_fn(|_| None);
        for index in 0..plan.count {
            let key = plan.keys[index].unwrap_or_else(|| fatal(BUSINESS_FAULT));
            let parent = match key {
                Key::Middle { root } => Parent::Root {
                    root: self.header.root,
                    index: root,
                },
                Key::Leaf { root, middle } => {
                    let parent = if let Some(parent) = plan.keys[..plan.count]
                        .iter()
                        .position(|key| *key == Some(Key::Middle { root }))
                    {
                        frames[parent].unwrap_or_else(|| fatal(BUSINESS_FAULT))
                    } else {
                        self.middle(root)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT))
                            .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                    };
                    Parent::Managed {
                        frame: parent,
                        index: middle,
                    }
                }
            };
            staged[index] = Some(Node {
                key,
                frame: frames[index].unwrap_or_else(|| fatal(BUSINESS_FAULT)),
                parent,
                charge: charges[index]
                    .take()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT)),
            });
        }
        let mut linked = [false; PATH_BATCH];
        let initialized = (|| {
            for node in staged.iter().flatten() {
                ledger.commit(node.frame.handle, true, zero)?;
                seal_readonly(node.frame.address)?;
            }
            // Build child links below unpublished new middles first. The
            // root/existing-parent descriptors remain absent on every Err.
            for (index, node) in staged.iter().enumerate() {
                let Some(node) = node else {
                    continue;
                };
                let Parent::Managed { frame, index: slot } = node.parent else {
                    continue;
                };
                if staged.iter().flatten().any(|parent| {
                    matches!(parent.key, Key::Middle { .. }) && same_frame(parent.frame, frame)
                }) {
                    link_managed(
                        ledger,
                        frame,
                        slot as usize,
                        node.frame,
                        false,
                        self.header.space.asid,
                    )?;
                    linked[index] = true;
                }
            }
            Ok(())
        })();
        if let Err(error) = initialized {
            rollback(ledger, budget, &mut staged, &linked, &data);
            return Err(error);
        }
        // Move every handle and non-copyable charge into retained custody
        // before the first reachable descriptor is published. From this point
        // an unexpected failure stops the owner rather than returning a retry
        // with a partially published batch or losing any cleanup obligation.
        let mut slots = [None; PATH_BATCH];
        for index in 0..plan.count {
            let slot = self
                .nodes
                .free_slot()
                .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            // A scoped iterator masks foreign rows as None; only the raw
            // shared store can identify a free destination. Capacity was
            // preflighted under this exclusive view before any allocation.
            // A broken invariant after staging must not return a retry that
            // drops already committed frames or their logical charges.
            self.nodes
                .insert(slot, staged[index].take().unwrap())
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            slots[index] = Some(slot);
        }
        for index in 0..plan.count {
            if !linked[index] {
                self.publish(
                    ledger,
                    slots[index].unwrap_or_else(|| fatal(BUSINESS_FAULT)),
                )
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        Ok(data)
    }

    fn validate_tree(&self) -> Result<(), SvcError> {
        self.active()?;
        if self
            .nodes
            .iter()
            .flatten()
            .any(|node| !self.key_valid(node.key))
        {
            return Err(SvcError::Conflict);
        }
        // Authenticate registered nodes before counting links. The existing
        // lookups reject duplicate keys and check each exact parent, frame,
        // descriptor and RO alias. Empty architectural slots need no lookup
        // through the entire sparse node array.
        let mut middle_count = 0;
        for node in self.nodes.iter().flatten() {
            match node.key {
                Key::Middle { root } => {
                    let parent = self.middle(root)?.ok_or(SvcError::Conflict)?;
                    middle_count += 1;
                    let expected = self.nodes.iter().flatten().filter(|child| {
                        matches!(child.key, Key::Leaf { root: child_root, .. } if child_root == root)
                    }).count();
                    let table = readonly(parent.address)?;
                    let mut linked = 0;
                    for index in 0..ENTRIES {
                        // SAFETY: middle authenticated this retained table;
                        // readonly checked its full aligned RO/NX alias.
                        linked += usize::from(unsafe { table.add(index).read_volatile() } != 0);
                    }
                    if linked != expected {
                        return Err(SvcError::Conflict);
                    }
                }
                Key::Leaf { root, middle } => {
                    let parent = self.middle(root)?.ok_or(SvcError::Conflict)?;
                    self.leaf_frame(root, middle, parent)?
                        .ok_or(SvcError::Conflict)?;
                }
            }
        }
        let roots = self.root_slots();
        // The managed root keeps one read pin across this bounded scan;
        // every physical word and its RO alias are still checked. Repeating
        // owner/registry acquisition for each empty slot wastes a live turn.
        let linked = self.header.provenance.count_nonzero_entries(
            self.header.binding,
            usize::from(*roots.start())..usize::from(*roots.end()) + 1,
        )?;
        // Each unique registered key proved its exact nonzero slot above.
        // Equality at the root and separately at each middle therefore also
        // rejects every unregistered nonzero link, including out-of-range
        // middle slots. A total across different parents would not suffice.
        if linked != middle_count {
            return Err(SvcError::Conflict);
        }
        Ok(())
    }

    /// Compare every instantiated data PTE with the canonical sparse owner.
    /// First validate all actual parent links, including empty root slots, so
    /// an unregistered subtree cannot hide an untracked mapping. Work is
    /// bounded by the 512-entry architecture and NODES, never by reserved VA
    /// pages. The caller also checks each sparse mapping's path with read_leaf
    /// to detect a missing subtree that should have contained a recorded page.
    pub(super) fn validate_leaves(
        &self,
        mut expected: impl FnMut(u64) -> Result<u64, SvcError>,
    ) -> Result<(), SvcError> {
        self.validate_tree()?;
        for node in self.nodes.iter().flatten() {
            let Key::Leaf { root, middle } = node.key else {
                continue;
            };
            let base = (u64::from(root) << 30) | (u64::from(middle) << 21);
            let table = readonly(node.frame.address)?;
            for index in 0..ENTRIES {
                let address = base + index as u64 * PAGE as u64;
                // SAFETY: validate_tree authenticated the exact retained L3
                // and readonly verified the full aligned RO/NX alias.
                let actual = unsafe { table.add(index).read_volatile() };
                let wanted = if self.header.region.contains(address) {
                    expected((address - self.header.region.base()) / PAGE as u64)?
                } else {
                    0
                };
                if actual != wanted {
                    return Err(SvcError::Conflict);
                }
            }
        }
        Ok(())
    }

    /// Reverse half of the sparse/PTE correspondence check. The caller first
    /// checks every sparse responsibility with read_leaf; this walk then
    /// rejects physical mappings that have no matching sparse responsibility.
    /// Every physical word and parent link is still checked. Only zero PTEs
    /// omit the sparse lookup: the forward check detects missing mappings.
    pub(super) fn validate_present_leaves(
        &self,
        mut expected: impl FnMut(u64) -> Result<u64, SvcError>,
    ) -> Result<(), SvcError> {
        self.validate_tree()?;
        for node in self.nodes.iter().flatten() {
            let Key::Leaf { root, middle } = node.key else {
                continue;
            };
            let base = (u64::from(root) << 30) | (u64::from(middle) << 21);
            let table = readonly(node.frame.address)?;
            for index in 0..ENTRIES {
                // SAFETY: validate_tree authenticated the exact retained L3
                // and readonly verified the full aligned RO/NX alias.
                let actual = unsafe { table.add(index).read_volatile() };
                if actual == 0 {
                    continue;
                }
                let address = base + index as u64 * PAGE as u64;
                if !self.header.region.contains(address)
                    || actual
                        != expected((address - self.header.region.base()) / PAGE as u64)?
                {
                    return Err(SvcError::Conflict);
                }
            }
        }
        Ok(())
    }

    /// Check the complete descriptor image of each retained L3 table. The
    /// caller fills one bounded image from its sparse responsibilities, so
    /// a populated table needs one sparse walk instead of a search for every
    /// nonzero PTE. Keep the scratch page in this separate call frame; it is
    /// neither retained metadata nor an extension of every VM caller's frame.
    #[inline(never)]
    pub(super) fn validate_expected_leaves(
        &self,
        mut expected: impl FnMut(u64, &mut [u64; ENTRIES]) -> Result<(), SvcError>,
    ) -> Result<(), SvcError> {
        self.validate_tree()?;
        for node in self.nodes.iter().flatten() {
            let Key::Leaf { root, middle } = node.key else {
                continue;
            };
            let base = (u64::from(root) << 30) | (u64::from(middle) << 21);
            let mut wanted = [0u64; ENTRIES];
            expected(base, &mut wanted)?;
            let table = readonly(node.frame.address)?;
            for (index, &wanted) in wanted.iter().enumerate() {
                let address = base + index as u64 * PAGE as u64;
                // SAFETY: validate_tree authenticated this retained L3 and
                // readonly verified the full aligned RO/NX alias. Compare
                // every word, including zeros and words outside the aperture.
                let actual = unsafe { table.add(index).read_volatile() };
                if actual != wanted || (!self.header.region.contains(address) && wanted != 0) {
                    return Err(SvcError::Conflict);
                }
            }
        }
        Ok(())
    }

    fn parent_word(&self, parent: Parent) -> Result<u64, SvcError> {
        match parent {
            Parent::Root { root, index } => {
                if root != self.header.root {
                    return Err(SvcError::Stale);
                }
                Ok(self.root_read(index)?)
            }
            Parent::Managed { frame, index } => read_table(frame.address, index as usize),
        }
    }

    fn remove(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        slot: usize,
    ) {
        let node = self.nodes[slot]
            .as_ref()
            .unwrap_or_else(|| fatal(BUSINESS_FAULT));
        let (frame, parent) = (node.frame, node.parent);
        match parent {
            Parent::Root { root, index } => {
                if root != self.header.root {
                    fatal(BUSINESS_FAULT);
                }
                self.root_read(index)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                self.header
                    .provenance
                    .with_entry(ledger, self.header.binding, index as usize, |entry| {
                        // Disconnect the checked empty subtree before releasing
                        // the child's Mapping or reclaiming its physical frame.
                        entry.compare_replace(frame.address | 3, 0)?;
                        invalidate_user_asid(self.header.space.asid);
                        Ok(())
                    })
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            Parent::Managed {
                frame: parent,
                index,
            } => {
                edit(ledger, parent, index as usize, |_, entry| {
                    entry.compare_replace(frame.address | 3, 0)?;
                    invalidate_user_asid(self.header.space.asid);
                    Ok(())
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        // ASIDE1IS/DSB/ISB has completed before releasing the child's Mapping.
        ledger
            .release_ref(frame.handle, Reference::Mapping, |address| {
                if address != frame.address || self.parent_word(parent)? != 0 {
                    return Err(SvcError::Conflict);
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        reclaim_frame(ledger, frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        budget
            .release(
                &mut self.nodes[slot]
                    .as_mut()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                    .charge,
            )
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.nodes.remove(slot);
    }

    /// Finish at most one canonical table reclaim in a live Linux turn. After
    /// a reclaim, yield only once unlink, TLBI, references and charge settle;
    /// the caller retains the same unmap fence until a later no-work scan.
    pub(super) fn prune_empty_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        retained_pages: &[u64],
    ) -> Result<(), SvcError> {
        self.prune_empty_inner(ledger, budget, retained_pages, true)
    }

    /// Caller supplies region-relative indices with real eager data-frame
    /// reservations. It must first finish any data unmap transition and pins;
    /// a temporarily zero PTE during WAIT_ACK is not permission to prune.
    pub(super) fn prune_empty(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        retained_pages: &[u64],
    ) -> Result<(), SvcError> {
        self.prune_empty_inner(ledger, budget, retained_pages, false)
    }

    fn prune_empty_inner(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        retained_pages: &[u64],
        yield_after_reclaim: bool,
    ) -> Result<(), SvcError> {
        self.active()?;
        self.check_budget(budget)?;
        if retained_pages.len() > NODES {
            return Err(SvcError::Invalid);
        }
        self.validate_tree()?;
        for page in retained_pages {
            if !matches!(self.walk(*page)?, Walk::Leaf { .. }) {
                return Err(SvcError::Conflict);
            }
        }
        let mut removed = 0usize;
        for slot in 0..NODES {
            let Some(node) = &self.nodes[slot] else {
                continue;
            };
            let Key::Leaf { root, middle } = node.key else {
                continue;
            };
            let retained = retained_pages.iter().any(|page| {
                let address = self
                    .header
                    .region
                    .page_address(*page)
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                root == (address >> 30) as u16 && middle == ((address >> 21) & 511) as u16
            });
            if !retained
                && empty_table(node.frame.address).unwrap_or_else(|_| fatal(BUSINESS_FAULT))
            {
                if removed == MAX_PAGES {
                    return Err(SvcError::Busy);
                }
                self.remove(ledger, budget, slot);
                removed += 1;
                if yield_after_reclaim {
                    return Err(SvcError::Busy);
                }
            }
        }
        for slot in 0..NODES {
            let Some(node) = &self.nodes[slot] else {
                continue;
            };
            if matches!(node.key, Key::Middle { .. })
                && empty_table(node.frame.address).unwrap_or_else(|_| fatal(BUSINESS_FAULT))
            {
                if removed == MAX_PAGES {
                    return Err(SvcError::Busy);
                }
                self.remove(ledger, budget, slot);
                removed += 1;
                if yield_after_reclaim {
                    return Err(SvcError::Busy);
                }
            }
        }
        Ok(())
    }

    pub(super) fn retire(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
    ) -> Result<(), SvcError> {
        self.retire_inner(ledger, budget, false)
    }

    /// A paid process-exit turn keeps the root and table charge until one
    /// complete canonical reclaim has settled, then returns to its caller.
    pub(super) fn retire_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
    ) -> Result<(), SvcError> {
        self.retire_inner(ledger, budget, true)
    }

    fn retire_inner(
        &mut self,
        ledger: &mut Ledger<'_>,
        budget: &mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
        bounded: bool,
    ) -> Result<(), SvcError> {
        self.context()?;
        self.check_budget(budget)?;
        if self.header.state == State::Retired {
            return Ok(());
        }
        self.validate_tree()?;
        for node in self.nodes.iter().flatten() {
            if matches!(node.key, Key::Leaf { .. }) && !empty_table(node.frame.address)? {
                return Err(SvcError::Busy);
            }
        }
        if bounded {
            self.prune_empty_step(ledger, budget, &[])?;
        } else {
            self.prune_empty(ledger, budget, &[])?;
        }
        if self.nodes.iter().any(Option::is_some) {
            fatal(BUSINESS_FAULT);
        }
        self.header.state = State::Retired;
        Ok(())
    }
}
