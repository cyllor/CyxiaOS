//! Anonymous mappings and an explicitly registered owned page set. The same
//! native foreground owns the TTBR0, VA ranges, side-effect keys and exact
//! FrameMeta handles. The RAM alias is disconnected before any EL0 mapping.
use super::super::super::frames::with_business_ledger;
use super::*;
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LOCK_TICKET_PAGE_BYTES;
use cyxia_kernel_core::frame_meta_v0199::{Handle, Ledger, Owner, Reference};
use cyxia_kernel_core::security::linux_vm::{self, Permissions, Protection};
use cyxia_kernel_core::security::memory::browser_layout::{BrowserLayout, Purpose};
#[cfg(feature = "v0303-browser-runtime-trial")]
use cyxia_kernel_core::security::memory::browser_layout::{
    ProcessClass, ProcessLayout, V8_RESERVATION_BYTES,
};
use cyxia_kernel_core::security::memory::mapped_backing::{Kind as BackingKind, MappingLease};
use cyxia_kernel_core::security::memory::process_owner::{ExecutionSet, OwnerBinding};
use cyxia_kernel_core::security::memory::table_budget::{SlotLimit, TableBudget};
use cyxia_kernel_core::security::memory::transitions::{
    BBM_TRANSITION_PAGE_BYTES, METADATA_BATCH_MAX, TransitionKey, TransitionPage, TransitionRequest,
};
use cyxia_kernel_core::security::memory::virtual_ranges::{
    PageEntry, ScopedSparsePages, SparsePageScope, SparsePages, VirtualReservation,
    first_fit_regions,
};
use cyxia_kernel_core::security::memory::vm_budget::{
    Limits as VmLimits, Usage as VmUsage, VmBudget,
};
use cyxia_kernel_core::security::memory::vm_capacity::{
    BoundVmCapacity, DeploymentProfile, HardwareCapabilities, ImplementationLimits,
};
use cyxia_kernel_core::security::startup_catalog_v0199::PAGE_TABLE_PAGES_PER_GROUP;
use zeroize::Zeroize;

#[path = "task_vm/pool.rs"]
mod pool;
pub(super) use pool::{AddressSpaceKey, RootDataCharge, VmPool};

#[path = "task_vm/backing.rs"]
mod backing;
#[cfg(feature = "v040-cold-anon")]
#[path = "task_vm/cold.rs"]
mod cold;
#[path = "task_vm/mapping_storage.rs"]
mod mapping_storage;
use mapping_storage::StoredMapping;
#[cfg(feature = "v0303-native-fork-vm-trial")]
#[path = "task_vm/fork.rs"]
mod fork;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_vm/jit.rs"]
pub(in super::super) mod jit;
#[cfg(any(cyxia_linux_process, feature = "v0303-linux-vm-trial"))]
#[path = "task_vm/linux.rs"]
pub(super) mod linux;
#[path = "task_vm/protect.rs"]
mod protect;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "task_vm/runtime_image.rs"]
pub(super) mod runtime_image;
#[path = "task_vm/tables.rs"]
mod tables;
use crate::machine::table_window::Entry;

pub(super) const MAX_PAGES: usize = 8;
const CAPACITY_PROFILE: DeploymentProfile = if cfg!(feature = "v0303-group-arena-trial") {
    DeploymentProfile::browser_group_capacity_trial_v3()
} else if cfg!(all(
    feature = "v0303-browser-image-trial",
    not(feature = "v0303-native-fork-vm-trial")
)) {
    DeploymentProfile::browser_image_v6()
} else if cfg!(feature = "v0303-browser-runtime-trial") {
    DeploymentProfile::browser_resident_trial_v5()
} else if cfg!(feature = "v0303-browser-capacity-trial") {
    DeploymentProfile::browser_capacity_trial_v2()
} else {
    DeploymentProfile::bounded_trial_v1()
};
/// Aggregate resident responsibilities are independent of one BBM batch.
pub(super) const SPARSE_PAGE_SLOTS: usize = CAPACITY_PROFILE.sparse_pages as usize;
const TABLE_PATH_SLOTS: usize = if cfg!(feature = "v0303-group-arena-trial") {
    113
} else if cfg!(feature = "v0303-browser-capacity-trial") {
    118
} else {
    16
};
pub(super) const BBM_PROTECTED_BYTES: usize = BBM_TRANSITION_PAGE_BYTES;
// Check the real protected representation against the frozen resource owner,
// not merely a matching self-declared storage-size constant.
const _: () = assert!(
    core::mem::size_of::<TransitionPage>()
        <= cyxia_kernel_core::control_plane::control_pool_v0199::Contract::Bbm.limit_bytes()
);
pub(super) const LOCK_TICKET_PROTECTED_BYTES: usize = LOCK_TICKET_PAGE_BYTES;
const _: () = assert!(MAX_PAGES <= METADATA_BATCH_MAX);
const REGION_SLOTS: usize = CAPACITY_PROFILE.region_slots as usize;
const REGION_CAP: u32 = 0x410;
const RECEIPTS: usize = CAPACITY_PROFILE.receipt_slots as usize;
const REPLY_BYTES: usize = 32;
const VM_EXECUTION_CPUS: usize = cyxia_contracts::CPU_CAPACITY;
// Internal bounded owner-storage profile, including all preallocated slots.
const VM_METADATA_LIMIT_BYTES: u64 = CAPACITY_PROFILE.vm.metadata_bytes;
#[cfg(cyxia_linux_process)]
const CONTINUATION_BYTES: u64 = core::mem::size_of::<super::linux_process::Process>() as u64
    + unmap_diagnostic::BYTES as u64
    + unmap_preflight_diagnostic::BYTES as u64;
#[cfg(not(cyxia_linux_process))]
const CONTINUATION_BYTES: u64 = 0;
#[cfg(feature = "v0303-native-fork-vm-trial")]
const FORK_METADATA_BYTES: u64 = fork::METADATA_BYTES as u64;
#[cfg(not(feature = "v0303-native-fork-vm-trial"))]
const FORK_METADATA_BYTES: u64 = 0;
// Each admitted owner/child Backing contains root, two middles and two leaves.
// They remain permanently pinned Arena pages; the logical group budget must
// include them without allocating those same physical frames a second time.
const FIXED_TABLE_PAGES_PER_SUBJECT: u16 = 5;
const _: () = assert!(
    core::mem::size_of::<Backing>() - ROOT_IMAGE_BYTES - ROLE_STACK_BYTES
        == FIXED_TABLE_PAGES_PER_SUBJECT as usize * PAGE
);
const _: () = assert!(PAGE_TABLE_PAGES_PER_GROUP >= 2 * FIXED_TABLE_PAGES_PER_SUBJECT);
const DIRECT_FLAGS: u64 = 0x0060_0000_0000_0703;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V020_TASK_VM_BBM: TransitionPage = TransitionPage::new();
#[unsafe(no_mangle)]
static V020_TASK_VM_TRANSITION_GENERATION: AtomicU64 = AtomicU64::new(0);
pub(super) fn try_metadata<T>(
    holder: Identity,
    deadline_ns: u64,
    access: impl FnOnce() -> Result<T, Errno>,
) -> Result<T, Errno> {
    owner_context::with_metadata(holder, deadline_ns, access)
}

fn with_transitions<T>(
    access: impl FnOnce(&mut TransitionPage) -> Result<T, SvcError>,
) -> Result<T, SvcError> {
    owner_context::with_transitions(|| {
        // The protected owner gate serializes all accesses, independently of
        // its currently executing CPU. Interrupt handlers do not borrow it.
        access(unsafe { &mut *addr_of_mut!(V020_TASK_VM_BBM) })
    })
}

#[derive(Clone, Copy)]
struct Frame {
    handle: Handle,
    address: u64,
}

#[derive(Clone, Copy)]
struct Mapping {
    frame: Frame,
    owned: bool,
    // Shared physical custody belongs to NativeBackings, once per object
    // page. Each alias here holds only its own Mapping reference.
    shared: bool,
    write: bool,
    execute: bool,
    // A PROT_NONE mapping keeps its physical responsibility and contents.
    // Visibility of the leaf is independent of ownership of the backing.
    present: bool,
}

impl Mapping {
    fn descriptor(self) -> Result<u64, SvcError> {
        if !self.present {
            return Ok(0);
        }
        mmu::encode_user_leaf(PhysAddr(self.frame.address), self.write, self.execute)
            .map_err(|_| SvcError::Conflict)
    }
}

// Default-off candidate bridge for F03 shared read-only. It translates a
// validated shared lease plus page set to the existing five-bit Mapping
// shape; it has no caller, stores no map_generation/version and adds no ABI.
// The default MapOwned path below is unchanged.
#[cfg(feature = "v040-f03-shared-ro-map-trial")]
#[allow(dead_code)]
fn shared_read_only_mapping(
    frame: Frame,
    lease: MappingLease,
    flags: u64,
    frames: &[u64],
) -> Result<Mapping, linux_vm::Error> {
    let shape = cyxia_kernel_core::security::memory::shared_readonly_v040::shared_read_only_alias(
        lease, flags, frames,
    )?;
    Ok(Mapping {
        frame,
        owned: shape.owned,
        shared: shape.shared,
        write: shape.write,
        execute: shape.execute,
        present: shape.present,
    })
}

// Compact rows only store user frames from this board's ledger.
// Neither the VA width nor the physical backing of another board is assumed.
#[cfg(any(
    feature = "v0303-browser-image-trial",
    feature = "v0303-group-arena-trial"
))]
const _: () = assert!(cyxia_platform_virt::USER_RAM_END <= 1 << 32 && PAGE == 4096);

// Pending reservations remain independent from any MapOwned alias. In the
// single-root image path only the short-lived reservations need a second
// handle. Store those handles once per address space, rather than embedding
// a second frame identity in every resident page. Fork copies continue to
// carry a self-contained handle, never an index into another root.
#[cfg(all(
    feature = "v0303-browser-image-trial",
    not(feature = "v0303-native-fork-vm-trial")
))]
mod pending {
    use super::*;
    use core::num::NonZeroU16;
    use cyxia_kernel_core::frame_meta_v0199::StoredHandle;

    // One eager batch per region plus a batch of in-progress faults/copies.
    const SLOTS: usize = (REGION_SLOTS + 1) * MAX_PAGES;
    const _: () = assert!(SLOTS < u16::MAX as usize);
    pub(super) type PendingFrame = NonZeroU16;
    pub(super) struct PendingFrames {
        slots: [Option<StoredHandle>; SLOTS],
    }
    impl PendingFrames {
        pub(super) const fn empty() -> Self {
            Self {
                slots: [None; SLOTS],
            }
        }
        pub(super) fn check(&self, count: usize) -> Result<(), SvcError> {
            if self
                .slots
                .iter()
                .filter(|slot| slot.is_none())
                .take(count)
                .count()
                < count
            {
                return Err(SvcError::Capacity);
            }
            Ok(())
        }
        pub(super) fn check_owned(&self, _: usize) -> Result<(), SvcError> {
            Ok(())
        }
        pub(super) fn hold(&mut self, frame: Frame) -> PendingFrame {
            // check() runs under the same exclusive VM borrow, before taking
            // any FrameMeta ownership. A missing key here is an invariant fault.
            let index = self
                .slots
                .iter()
                .position(Option::is_none)
                .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            self.slots[index] = Some(frame.handle.into());
            NonZeroU16::new(index as u16 + 1).unwrap()
        }
        pub(super) fn handle(&self, key: PendingFrame) -> Result<Handle, SvcError> {
            self.slots
                .get(usize::from(key.get()) - 1)
                .copied()
                .flatten()
                .map(Handle::from)
                .ok_or(SvcError::Stale)
        }
        pub(super) fn clear(&mut self, key: &mut Option<PendingFrame>) {
            if let Some(key) = key.take() {
                self.slots[usize::from(key.get()) - 1]
                    .take()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            }
        }
    }
}
#[cfg(not(all(
    feature = "v0303-browser-image-trial",
    not(feature = "v0303-native-fork-vm-trial")
)))]
mod pending {
    use super::*;
    #[cfg(not(any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    )))]
    pub(super) type PendingFrame = Frame;
    #[cfg(any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    ))]
    #[derive(Clone, Copy)]
    pub(super) struct PendingFrame {
        // The V2 fork, JIT and dynamic profiles need the same compact
        // full identity as segmented images and the multi-process arena. The
        // representation keeps both generations and the exact ledger/owner;
        // it does not reduce sparse capacity or borrow another root's slot.
        pub(super) handle: cyxia_kernel_core::frame_meta_v0199::StoredHandle,
    }
    #[cfg(any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    ))]
    impl From<Frame> for PendingFrame {
        fn from(frame: Frame) -> Self {
            Self {
                handle: frame.handle.into(),
            }
        }
    }
    // The single-root SDK and browser runtimes retain each pending-only
    // identity in its row. Only MapOwned can keep a reservation alongside a
    // mapping: owned_mapped permits one set, whose page_count <= MAX_PAGES.
    // The table belongs to this VmState, never a CPU or execution context.
    #[cfg(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    ))]
    pub(super) struct PendingFrames {
        owned_pending: [Option<cyxia_kernel_core::frame_meta_v0199::StoredHandle>; MAX_PAGES],
    }
    #[cfg(not(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    )))]
    pub(super) struct PendingFrames;
    impl PendingFrames {
        pub(super) const fn empty() -> Self {
            #[cfg(all(
                any(
                    feature = "v0303-dynamic-runtime-trial",
                    feature = "v0303-browser-runtime-trial"
                ),
                not(any(
                    feature = "v0303-browser-image-trial",
                    feature = "v0303-native-fork-vm-trial"
                ))
            ))]
            {
                Self {
                    owned_pending: [None; MAX_PAGES],
                }
            }
            #[cfg(not(all(
                any(
                    feature = "v0303-dynamic-runtime-trial",
                    feature = "v0303-browser-runtime-trial"
                ),
                not(any(
                    feature = "v0303-browser-image-trial",
                    feature = "v0303-native-fork-vm-trial"
                ))
            )))]
            {
                Self
            }
        }
        pub(super) fn check(&self, _: usize) -> Result<(), SvcError> {
            Ok(())
        }
        pub(super) fn check_owned(&self, count: usize) -> Result<(), SvcError> {
            #[cfg(all(
                any(
                    feature = "v0303-dynamic-runtime-trial",
                    feature = "v0303-browser-runtime-trial"
                ),
                not(any(
                    feature = "v0303-browser-image-trial",
                    feature = "v0303-native-fork-vm-trial"
                ))
            ))]
            if self
                .owned_pending
                .iter()
                .filter(|slot| slot.is_none())
                .take(count)
                .count()
                < count
            {
                return Err(SvcError::Capacity);
            }
            let _ = count;
            Ok(())
        }
        pub(super) fn hold(&mut self, frame: Frame) -> PendingFrame {
            frame.into()
        }
        pub(super) fn handle(&self, frame: PendingFrame) -> Result<Handle, SvcError> {
            Ok(frame.handle.into())
        }
        pub(super) fn clear(&mut self, key: &mut Option<PendingFrame>) {
            *key = None;
        }
    }
    #[cfg(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    ))]
    impl PendingFrames {
        pub(super) fn hold_owned(&mut self, handle: Handle) -> core::num::NonZeroU16 {
            // MapOwned preflights the complete batch before publishing any
            // leaf. The same exclusive VM borrow protects this infallible move.
            let index = self
                .owned_pending
                .iter()
                .position(Option::is_none)
                .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            self.owned_pending[index] = Some(handle.into());
            core::num::NonZeroU16::new(index as u16 + 1).unwrap()
        }
        pub(super) fn owned_handle(&self, key: core::num::NonZeroU16) -> Result<Handle, SvcError> {
            self.owned_pending
                .get(usize::from(key.get()) - 1)
                .copied()
                .flatten()
                .map(Handle::from)
                .ok_or(SvcError::Stale)
        }
        pub(super) fn clear_owned(&mut self, key: &mut Option<core::num::NonZeroU16>) {
            if let Some(key) = key.take() {
                self.owned_pending
                    .get_mut(usize::from(key.get()) - 1)
                    .and_then(Option::take)
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            }
        }
    }
}
use pending::{PendingFrame, PendingFrames};

#[cfg(any(
    feature = "v0303-browser-image-trial",
    feature = "v0303-group-arena-trial"
))]
mod compact {
    use super::*;
    use cyxia_kernel_core::frame_meta_v0199::StoredHandle;

    // Only the in-memory sparse rows use this form. Keep both full generation
    // counters, the table, owner and frame index. The five independent bits
    // use otherwise zero PA alignment bits, never a hardware PTE or wire field.
    // The V4 row also carries a u16 pending slot. Keep two-byte alignment
    // throughout the value. Both fields are copied by value, never borrowed.
    #[cfg_attr(feature = "v0303-browser-image-trial", repr(C, packed(2)))]
    #[derive(Clone, Copy)]
    pub(super) struct StoredMapping {
        handle: StoredHandle,
        address_and_flags: u32,
    }

    impl From<Mapping> for StoredMapping {
        fn from(mapping: Mapping) -> Self {
            let address = u32::try_from(mapping.frame.address).expect("frame outside board RAM");
            assert!(address.is_multiple_of(PAGE as u32));
            Self {
                handle: mapping.frame.handle.into(),
                address_and_flags: address
                    | u32::from(mapping.owned)
                    | (u32::from(mapping.shared) << 1)
                    | (u32::from(mapping.write) << 2)
                    | (u32::from(mapping.execute) << 3)
                    | (u32::from(mapping.present) << 4),
            }
        }
    }

    impl From<StoredMapping> for Mapping {
        fn from(stored: StoredMapping) -> Self {
            let word = stored.address_and_flags;
            Self {
                frame: Frame {
                    handle: stored.handle.into(),
                    address: u64::from(word & !31),
                },
                owned: word & 1 != 0,
                shared: word & 2 != 0,
                write: word & 4 != 0,
                execute: word & 8 != 0,
                present: word & 16 != 0,
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PageState {
    // A pending reservation retains its complete ledger identity. Operations
    // resolve the physical address from that same ledger at use;
    // fork copies retain the self-contained handle, never another root's slot.
    #[cfg(not(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    )))]
    reserved: Option<PendingFrame>,
    #[cfg(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    ))]
    extra_pending: Option<core::num::NonZeroU16>,
    #[cfg(all(
        any(
            feature = "v0303-dynamic-runtime-trial",
            feature = "v0303-browser-runtime-trial"
        ),
        not(any(
            feature = "v0303-browser-image-trial",
            feature = "v0303-native-fork-vm-trial"
        ))
    ))]
    primary_is_reserved: bool,
    reserved_committed: bool,
    mapping_record: Option<StoredMapping>,
    retirement_pin: bool,
    // Completed cleanup phases survive Busy from external Share/Pin/DMA or
    // quarantine zeroing. A continuation never decrements a reference twice.
    cleanup_stage: u8,
}

#[cfg(all(
    feature = "v0303-browser-image-trial",
    not(feature = "v0303-native-fork-vm-trial")
))]
const _: () = {
    assert!(REGION_SLOTS <= u16::MAX as usize);
    assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= 44);
};

#[cfg(feature = "v0303-browser-runtime-trial")]
const _: () = assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= 80);
#[cfg(all(
    any(
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial"
    ),
    not(any(
        feature = "v0303-browser-image-trial",
        feature = "v0303-native-fork-vm-trial"
    ))
))]
const _: () = {
    assert!(pool::ADDRESS_SPACES == 1);
    assert!(MAX_PAGES < u16::MAX as usize);
    // SDK keeps usize/u64 keys. Browser runtime has compact u32/u32 keys.
    let row_limit = if cfg!(feature = "v0303-browser-runtime-trial") {
        56
    } else {
        64
    };
    assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= row_limit);
    assert!(core::mem::size_of::<PendingFrames>() <= 224);
};
#[cfg(all(
    any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial"
    ),
    not(feature = "v0303-browser-runtime-trial")
))]
const _: () = assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= 88);
#[cfg(all(
    feature = "v0303-group-arena-trial",
    not(feature = "v0303-segmented-runtime-trial")
))]
const _: () = assert!(core::mem::size_of::<Option<PageEntry<PageState>>>() <= 72);
#[cfg(feature = "v0303-group-arena-trial")]
const _: () = {
    // Every possible admitted Profile key fits the existing checked sparse
    // representation. Include the combined browser aperture and the narrowest
    // image region form; retain all roots, regions, pages and full values.
    assert!(pool::ADDRESS_SPACES * REGION_SLOTS <= u16::MAX as usize + 1);
    assert!(VmPool::implementation_profile().vm.virtual_pages <= u32::MAX as u64 + 1);
};
type PageStates = SparsePages<PageState, SPARSE_PAGE_SLOTS>;
const PAGE_STATE_BYTES: u64 = core::mem::size_of::<PageStates>() as u64;
/// Initialize storage at its final arena address, one actual Rust `None`
/// representation at a time. SparsePages is transparently an array of these
/// opaque rows; unsafe initialization stays in this native architecture layer.
fn initialize_sparse<const N: usize>(
    storage: &mut core::mem::MaybeUninit<SparsePages<PageState, N>>,
) -> &mut SparsePages<PageState, N> {
    // SAFETY: the exclusive MaybeUninit borrow supplies aligned storage for
    // the transparent array. Every element is initialized before the first
    // reference to SparsePages; no large temporary or assumed zero tag exists.
    unsafe {
        let rows = storage.as_mut_ptr().cast::<Option<PageEntry<PageState>>>();
        for index in 0..N {
            rows.add(index).write(None);
        }
        storage.assume_init_mut()
    }
}

// Stable reservation descriptors retain their identity after the final unmap.
// Only live VA extents live here; physical obligations are sparse and separate.
type Region = VirtualReservation<MAX_PAGES>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    Reserve {
        hint: u64,
        length: u64,
        flags: u64,
    },
    Map {
        region: u64,
        page_set: u64,
        offset: u64,
        flags: u64,
    },
    Unmap {
        region: u64,
        offset: u64,
        length: u64,
    },
    Linux(linux_vm::Call),
}

#[derive(Clone, Copy)]
struct Receipt {
    id: u64,
    operation: Operation,
    region: usize,
    error: Option<Errno>,
}

#[derive(Clone, Copy)]
struct PendingUnmap {
    receipt: Receipt,
    fence: u64,
    first: u64,
    end: u64,
    remaining: Region,
    tickets: [Option<TransitionKey>; MAX_PAGES],
    // Actual sparse responsibilities, never an array sized by virtual length.
    offsets: [Option<u64>; MAX_PAGES],
    // Immutable offsets and tickets stay with this fence. Only a completely
    // finished transition and removal may advance the retired prefix.
    #[cfg(feature = "v0303-browser-image-trial")]
    retired_prefix: u8,
    data_retired: bool,
    released_backing: Option<Identity>,
}

#[derive(Clone, Copy)]
struct PendingProtect {
    receipt: Receipt,
    fence: u64,
    first: u64,
    end: u64,
    next_first: u64,
    batch_complete: bool,
    permissions: Permissions<MAX_PAGES>,
    refused_permissions: Permissions<MAX_PAGES>,
    protection: Protection,
    tickets: [Option<TransitionKey>; MAX_PAGES],
    requests: [Option<TransitionRequest>; MAX_PAGES],
    offsets: [Option<u64>; MAX_PAGES],
}

pub(super) struct VmState {
    space: Space,
    boot_epoch: u64,
    registration: Option<owner_context::Registration>,
    last_memory_request: u64,
    base: u64,
    region: placement::AnonymousRegion,
    #[cfg(feature = "v0303-browser-runtime-trial")]
    browser_class: ProcessClass,
    #[cfg(feature = "v0303-browser-profile")]
    placement_rng: browser_profile::PlacementRng,
    owner: Owner,
    owner_binding: OwnerBinding,
    execution: ExecutionSet<VM_EXECUTION_CPUS>,
    fence_sequence: u64,
    #[cfg(feature = "v0303-native-owner-trial")]
    execution_stop: Option<u64>,
    quota: usize,
    page_count: usize,
    owned: [Option<Frame>; MAX_PAGES],
    owned_mapped: bool,
    pending_frames: PendingFrames,
    // None preserves native RW anonymous behavior. Only the explicit Linux
    // candidate installs a bounded permission interval map in an enrolled slot.
    backings: backing::NativeBackings,
    #[cfg(feature = "v040-cold-anon")]
    cold: cold::Slot,
    mapping_authority: u64,
    next_backing_object: u64,
    pending_unmap: Option<PendingUnmap>,
    pending_protect: Option<PendingProtect>,
    #[cfg(feature = "v0303-group-parallel-trial")]
    pending_vm_stop: Option<(u64, linux_vm::Call)>,
    #[cfg(feature = "v0303-native-owner-trial")]
    jit: jit::State,
    retiring: bool,
    retirement_key: Option<u64>,
    retirement_invalidated: bool,
    retirement_batch: [Option<(usize, u64)>; MAX_PAGES],
    #[cfg(feature = "v0303-group-arena-trial")]
    root_retirement_key: Option<u64>,
    retired: bool,
}

impl VmState {
    fn execution_live(&self) -> bool {
        owner_context::authorize(self.owner_binding.subject()).is_ok_and(|(binding, _, epoch)| {
            binding == self.owner_binding && is_live_epoch(epoch)
        })
    }
}

/// Execution bookkeeping cannot allocate, change mappings, or consume VM credit.
/// Keep the VM state private and expose only entry, stop, and the writer gate.
pub(super) struct ExecutionView<'a> {
    header: &'a mut VmState,
}

impl ExecutionView<'_> {
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn jit_allows_entry(&self, thread: Identity) -> bool {
        self.header.jit.allows_entry(thread)
    }

    pub(super) fn observe_enter(&mut self, cpu: usize, generation: u64) -> Result<(), SvcError> {
        if self.header.retiring || self.header.retired || !self.header.execution_live() {
            return Err(SvcError::Unauthorized);
        }
        if self.header.pending_unmap.is_some() || self.header.pending_protect.is_some() {
            return Err(SvcError::Busy);
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.header.pending_vm_stop.is_some() {
            return Err(SvcError::Busy);
        }
        let (binding, current, current_generation) = owner_context::authorize(self.header.owner_binding.subject())?;
        if binding != self.header.owner_binding
            || current != cpu
            || current_generation != generation
        {
            return Err(SvcError::Unauthorized);
        }
        self.header.execution.enter(binding, cpu, generation)?;
        #[cfg(feature = "v0303-native-owner-trial")]
        if let Err(error) = stop_requests::enter(binding, generation) {
            // No root was installed; reverse only this unpublished entry.
            self.header
                .execution
                .stopped(binding, cpu, generation)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn observe_stopped(&mut self, cpu: usize, generation: u64) -> Result<(), SvcError> {
        let (binding, current, current_generation) = owner_context::authorize(self.header.owner_binding.subject())?;
        if binding != self.header.owner_binding
            || current != cpu
            || current_generation != generation
        {
            return Err(SvcError::Unauthorized);
        }
        self.header.execution.stopped(binding, cpu, generation)
    }
}

pub(super) struct VmHeader {
    state: VmState,
    tables: tables::Header,
    #[cfg(feature = "v0303-group-arena-trial")]
    root_lease: Option<managed_roots::RootLease>,
}
/// Disjoint short borrows from the one Group-owned pool; never static aliases.
pub(super) struct Vm<'a> {
    header: &'a mut VmState,
    tables: tables::Tables<'a>,
    #[cfg(feature = "v0303-group-arena-trial")]
    root_lease: &'a mut Option<managed_roots::RootLease>,
    table_budget: &'a mut TableBudget<{ pool::TABLE_ACCOUNTS }>,
    budget: &'a VmBudget,
    budget_subject: Identity,
    capacity: BoundVmCapacity,
    other_usage: VmUsage,
    other_completion_debt: u64,
    regions: pool::RegionView<'a>,
    states: ScopedSparsePages<'a, PageState, SPARSE_PAGE_SLOTS>,
    receipts: pool::ReceiptView<'a>,
    #[cfg(feature = "v0303-native-owner-trial")]
    jit_receipts: pool::JitReceiptView<'a>,
}

const _: () =
    assert!(core::mem::size_of::<VmPool>() as u64 + CONTINUATION_BYTES <= VM_METADATA_LIMIT_BYTES);
/// All fixed VM storage, including unused sparse/fork slots and continuations.
/// The boot's KernelMetadata aggregate must include this exact charge.
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of::<VmPool>() + CONTINUATION_BYTES as usize;
// Build identity/size observation only; none of these fields allocate pages,
// grant capacity, establish timings or qualify a browser workflow.
#[used]
#[unsafe(export_name = "V0303_VM_CAPACITY_REPORT")]
static CAPACITY_REPORT: [u64; 13] = [
    0x4359_5856_4d43_4150,
    VmPool::implementation_profile().revision as u64,
    MAX_PAGES as u64,
    SPARSE_PAGE_SLOTS as u64,
    REGION_SLOTS as u64,
    RECEIPTS as u64,
    CAPACITY_PROFILE.completion_receipts as u64,
    core::mem::size_of::<VmPool>() as u64 - PAGE_STATE_BYTES - FORK_METADATA_BYTES,
    PAGE_STATE_BYTES,
    CONTINUATION_BYTES,
    VM_METADATA_LIMIT_BYTES,
    TABLE_PATH_SLOTS as u64,
    FORK_METADATA_BYTES,
];

// One fixed observation for the first Linux munmap in the signed process trial.
// Retain its most expensive returned turn, even if later syscalls pass. It is
// included in the existing metadata charge, never used for admission, ACKs,
// progress, settlement or a guest verdict. The ordinary build has no trace.
#[cfg(cyxia_linux_process)]
mod unmap_diagnostic {
    use super::*;
    use core::sync::atomic::compiler_fence;

    const WORDS: usize = 40;
    pub(super) const BYTES: usize = WORDS * core::mem::size_of::<AtomicU64>();
    const _: () = assert!(BYTES == 320);
    #[used]
    #[unsafe(export_name = "V0303_LINUX_UNMAP_DIAGNOSTIC")]
    static TRACE: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

    // Indices are the version-1 wire documented by the stopped fixture reader.
    // Phase clocks are cumulative from this turn's PMU start, not new credits.
    const ACK: usize = 29;
    const VERIFY: usize = 30;
    const DATA: usize = 31;
    const PRUNE: usize = 32;
    const BACKING: usize = 33;
    const FINALIZE: usize = 34;

    pub(super) struct Turn {
        words: [u64; WORDS],
        active: bool,
    }
    // Fixed local observation object; no heap or additional history slots.
    const _: () = assert!(core::mem::size_of::<Turn>() == 328);

    impl Turn {
        pub(super) fn begin(vm: &Vm, pending: PendingUnmap) -> Self {
            let mut turn = Self {
                words: [0; WORDS],
                active: false,
            };
            if vm.header.retiring
                || !matches!(
                    pending.receipt.operation,
                    Operation::Linux(linux_vm::Call::Munmap { .. })
                )
            {
                return turn;
            }
            compiler_fence(Ordering::SeqCst);
            turn.words[28] = timer::cpu_ticks();
            compiler_fence(Ordering::SeqCst);
            let binding = vm.header.owner_binding;
            let subject = binding.subject();
            let (executing_cpu, generation, context_matches) = owner_context::current()
                .map(|(current, cpu, generation)| {
                    (cpu as u64, generation, u64::from(current == binding))
                })
                .unwrap_or((u64::MAX, 0, 0));
            let header = [
                0x4359_5855_4e4d_5031,
                1,
                pending.receipt.id,
                pending.fence,
                subject.id,
                subject.generation,
                u64::from(binding.frames().slot),
                binding.frames().generation,
                binding.root_pa(),
                u64::from(binding.asid()),
                binding.asid_generation(),
                executing_cpu,
                generation,
                context_matches,
                vm.header.execution.seen_mask(),
                vm.header.execution.pending_mask(),
            ];
            turn.words[..16].copy_from_slice(&header);
            // Keep the frozen 40-word observation wire. The first four CPU
            // generations remain recorded; the shared capacity can hold more.
            turn.words[16..20].copy_from_slice(&vm.header.execution.generations()[..4]);
            let first = TRACE[2].load(Ordering::Relaxed) == 0;
            if !first
                && (!(2..11).all(|i| TRACE[i].load(Ordering::Relaxed) == turn.words[i])
                    || TRACE[14].load(Ordering::Relaxed) != turn.words[14]
                    || !(16..20).all(|i| TRACE[i].load(Ordering::Relaxed) == turn.words[i]))
            {
                // Never replace the initial request with a later munmap, a
                // different owner/root, or a changed original CPU target set.
                return turn;
            }
            let sequence = TRACE[23].load(Ordering::Relaxed).saturating_add(1);
            turn.words[20] = pending.first;
            turn.words[21] = pending.end;
            turn.words[22] = u64::from(pending.data_retired);
            turn.words[23] = sequence;
            turn.words[26] = vm.header.execution.pending_mask();
            turn.words[27] = u64::from(pending.data_retired);
            turn.words[38] = sequence;
            turn.words[39] = pending.remaining.active_pages();
            turn.active = true;
            if first {
                for (word, value) in TRACE.iter().zip(turn.words) {
                    word.store(value, Ordering::Relaxed);
                }
            }
            TRACE[23].store(sequence, Ordering::Release);
            turn
        }

        fn elapsed(&mut self) -> u64 {
            compiler_fence(Ordering::SeqCst);
            let elapsed = timer::cpu_ticks().checked_sub(self.words[28]);
            compiler_fence(Ordering::SeqCst);
            if elapsed.is_none() {
                // Observation cannot introduce an authority/fatal path. D01's
                // original accounting still rejects a regressed CPU clock.
                self.words[37] = 1;
            }
            elapsed.map(timer::cpu_ns).unwrap_or(u64::MAX)
        }

        fn phase(&mut self, cell: usize) {
            if self.active {
                self.words[cell] = self.elapsed();
                self.words[24] = (cell - ACK + 1) as u64;
            }
        }

        pub(super) fn acknowledged(&mut self, pending_mask: u64) {
            if self.active {
                self.words[26] = pending_mask;
                self.phase(ACK);
            }
        }
        pub(super) fn verified(&mut self) {
            self.phase(VERIFY);
        }
        pub(super) fn removed_page(&mut self) {
            if self.active {
                self.words[25] = self.words[25].saturating_add(1);
            }
        }
        pub(super) fn data(&mut self) {
            self.phase(DATA);
        }
        pub(super) fn pruned(&mut self) {
            if self.active {
                self.words[27] = 1;
                self.phase(PRUNE);
            }
        }
        pub(super) fn backing(&mut self) {
            self.phase(BACKING);
        }
        pub(super) fn finalized(&mut self) {
            self.phase(FINALIZE);
            self.words[36] = 2;
        }
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            if self.active {
                self.words[35] = self.elapsed();
                // 0 is an interrupted observation; 1 returned before final
                // receipt publication; 2 completed. This is not an errno.
                if self.words[36] == 0 {
                    self.words[36] = 1;
                }
                if TRACE[36].load(Ordering::Relaxed) == 0
                    || self.words[35] > TRACE[35].load(Ordering::Relaxed)
                {
                    TRACE[36].store(0, Ordering::Release);
                    for (i, (word, value)) in TRACE.iter().zip(self.words).enumerate() {
                        if i != 36 {
                            word.store(value, Ordering::Relaxed);
                        }
                    }
                    TRACE[36].store(self.words[36], Ordering::Release);
                }
            }
        }
    }
}

// Preaccept work precedes the architectural continuation traced above. This
// separate fixed record observes the first Linux munmap even when it returns
// before accepting custody. All reads/publication remain in the paid turn;
// neither this record nor its clocks participate in VM decisions.
#[cfg(cyxia_linux_process)]
mod unmap_preflight_diagnostic {
    use super::*;
    use core::sync::atomic::compiler_fence;

    const WORDS: usize = 40;
    pub(super) const BYTES: usize = WORDS * core::mem::size_of::<AtomicU64>();
    const _: () = assert!(BYTES == 320);
    #[used]
    #[unsafe(export_name = "V0303_LINUX_UNMAP_PREFLIGHT")]
    static TRACE: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

    // Version 1: publication, magic, version, request, owner/frame/root/ASID,
    // executing context, cap/native range, normalized Linux range, deadline,
    // entry wall/PMU, four cumulative phase clocks, exit PMU delta/wall,
    // native Errno, custody before/after, reached phase, returned, uncertain,
    // observed/selected turn, batch wall clocks, uncertain/published returns.
    // Publication 0 is empty, 1 is writing, 2 is a complete snapshot. A stable
    // snapshot may describe a turn that has not returned (word 32 is zero).
    const BEFORE_VALIDATE: usize = 22;
    const AFTER_VALIDATE: usize = 23;
    const BEFORE_BEGIN: usize = 24;
    const AFTER_BEGIN: usize = 25;

    pub(super) struct Turn {
        words: [u64; WORDS],
        active: bool,
    }
    const _: () = assert!(core::mem::size_of::<Turn>() == 328);

    fn custody(vm: &Vm, id: u64) -> u64 {
        let unmap = vm.header.pending_unmap.map(|pending| pending.receipt.id);
        let protect = vm.header.pending_protect.map(|pending| pending.receipt.id);
        // Execution keys belong to the internal fence namespace, not VM
        // receipt IDs. Observe presence only; custody bits 8/9 are reserved.
        let frozen = vm.header.execution.frozen_request();
        let stopping = vm.header.execution.stopping_request();
        #[cfg(feature = "v0303-group-parallel-trial")]
        let stop = vm.header.pending_vm_stop.map(|(request, _)| request);
        #[cfg(not(feature = "v0303-group-parallel-trial"))]
        let stop: Option<u64> = None;
        u64::from(unmap.is_some())
            | (u64::from(protect.is_some()) << 1)
            | (u64::from(frozen.is_some()) << 2)
            | (u64::from(stopping.is_some()) << 3)
            | (u64::from(vm.header.retiring) << 4)
            | (u64::from(stop.is_some()) << 5)
            | (u64::from(unmap == Some(id)) << 6)
            | (u64::from(protect == Some(id)) << 7)
            | (u64::from(stop == Some(id)) << 10)
    }

    impl Turn {
        #[allow(clippy::too_many_arguments)]
        pub(super) fn begin(
            vm: &Vm,
            deadline_ns: u64,
            cap: u64,
            offset: u64,
            len: u64,
            id: u64,
            operation: Operation,
        ) -> Self {
            let mut turn = Self {
                words: [0; WORDS],
                active: false,
            };
            let Operation::Linux(linux_vm::Call::Munmap { address, length }) = operation else {
                return turn;
            };
            if vm.header.retiring {
                return turn;
            }
            compiler_fence(Ordering::SeqCst);
            turn.words[21] = timer::cpu_ticks();
            compiler_fence(Ordering::SeqCst);
            turn.words[20] = now_ns();
            let binding = vm.header.owner_binding;
            let subject = binding.subject();
            let (executing_cpu, generation, context_matches) = owner_context::current()
                .map(|(current, cpu, generation)| {
                    (cpu as u64, generation, u64::from(current == binding))
                })
                .unwrap_or((u64::MAX, 0, 0));
            turn.words[1..20].copy_from_slice(&[
                0x4359_5855_4d50_5231,
                1,
                id,
                subject.id,
                subject.generation,
                u64::from(binding.frames().slot),
                binding.frames().generation,
                binding.root_pa(),
                u64::from(binding.asid()),
                binding.asid_generation(),
                executing_cpu,
                generation,
                context_matches,
                cap,
                offset,
                len,
                address,
                length,
                deadline_ns,
            ]);
            turn.words[29] = custody(vm, id);
            turn.words[31] = 1;
            turn.words[33] =
                u64::from(executing_cpu == u64::MAX || generation == 0 || context_matches == 0);
            // A single attempt never waits for an observer or alters the VM's
            // result. Matching continuations are already serialized by Vm.
            match TRACE[0].compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    turn.words[34] = 1;
                    turn.words[35] = 1;
                    turn.publish();
                }
                Err(2) => {
                    if TRACE[0]
                        .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        return turn;
                    }
                    if !(3..11)
                        .chain(14..19)
                        .all(|i| TRACE[i].load(Ordering::Relaxed) == turn.words[i])
                    {
                        TRACE[0].store(2, Ordering::Release);
                        return turn;
                    }
                    let sequence = TRACE[34].load(Ordering::Relaxed).saturating_add(1);
                    turn.words[34] = sequence;
                    turn.words[35] = sequence;
                    TRACE[34].store(sequence, Ordering::Relaxed);
                    TRACE[0].store(2, Ordering::Release);
                }
                Err(_) => return turn,
            }
            turn.active = true;
            turn
        }

        fn publish(&self) {
            for (i, value) in self.words.iter().copied().enumerate().skip(1) {
                TRACE[i].store(value, Ordering::Relaxed);
            }
            TRACE[0].store(2, Ordering::Release);
        }

        fn elapsed(&mut self) -> u64 {
            compiler_fence(Ordering::SeqCst);
            let ticks = timer::cpu_ticks().checked_sub(self.words[21]);
            compiler_fence(Ordering::SeqCst);
            let elapsed = ticks.map(timer::cpu_ns).unwrap_or(u64::MAX);
            if ticks.is_none()
                || cpu::registered_slot().map(|slot| slot as u64) != Some(self.words[11])
                || self.words[22..26].iter().any(|earlier| *earlier > elapsed)
            {
                self.words[33] = 1;
            }
            elapsed
        }

        fn phase(&mut self, cell: usize, wall_cell: Option<usize>) {
            if !self.active {
                return;
            }
            self.words[cell] = self.elapsed();
            self.words[31] = (cell - BEFORE_VALIDATE + 2) as u64;
            if let Some(wall) = wall_cell {
                self.words[wall] = now_ns();
            }
            // Preserve a bounded partial first turn if containment interrupts
            // it. A later turn never replaces an already returned sample here.
            if TRACE[32].load(Ordering::Relaxed) == 0
                && TRACE[35].load(Ordering::Relaxed) == self.words[35]
                && TRACE[0]
                    .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                if TRACE[32].load(Ordering::Relaxed) == 0
                    && TRACE[35].load(Ordering::Relaxed) == self.words[35]
                {
                    TRACE[cell].store(self.words[cell], Ordering::Relaxed);
                    TRACE[31].store(self.words[31], Ordering::Relaxed);
                    TRACE[33].store(self.words[33], Ordering::Relaxed);
                    if let Some(wall) = wall_cell {
                        TRACE[wall].store(self.words[wall], Ordering::Relaxed);
                    }
                }
                TRACE[0].store(2, Ordering::Release);
            }
        }

        pub(super) fn before_validate(&mut self) {
            self.phase(BEFORE_VALIDATE, None);
        }
        pub(super) fn after_validate(&mut self) {
            self.phase(AFTER_VALIDATE, None);
        }
        pub(super) fn before_begin(&mut self) {
            self.phase(BEFORE_BEGIN, Some(36));
        }
        pub(super) fn after_begin(&mut self) {
            self.phase(AFTER_BEGIN, Some(37));
        }

        pub(super) fn returned(&mut self, vm: &Vm, result: &Result<(), Errno>) {
            if !self.active {
                return;
            }
            self.words[28] = match result {
                Ok(()) => 0,
                Err(error) => *error as i64 as u64,
            };
            self.words[30] = custody(vm, self.words[3]);
            self.words[27] = now_ns();
            self.words[26] = self.elapsed();
            self.words[32] = 1;
            if TRACE[0]
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            self.words[34] = TRACE[34].load(Ordering::Relaxed);
            self.words[38] = TRACE[38]
                .load(Ordering::Relaxed)
                .saturating_add(self.words[33]);
            self.words[39] = TRACE[39].load(Ordering::Relaxed).saturating_add(1);
            let previous_uncertain = TRACE[33].load(Ordering::Relaxed) != 0;
            let select = TRACE[32].load(Ordering::Relaxed) == 0
                || (self.words[33] == 0
                    && (previous_uncertain || self.words[26] > TRACE[26].load(Ordering::Relaxed)));
            if select {
                self.publish();
            } else {
                // An uncertain PMU interval is not evidence of a slower turn.
                // Count it without discarding the slowest known valid sample.
                TRACE[38].store(self.words[38], Ordering::Relaxed);
                TRACE[39].store(self.words[39], Ordering::Relaxed);
                TRACE[0].store(2, Ordering::Release);
            }
            self.active = false;
        }
    }
}

fn managed<E>(result: Result<E, SvcError>) -> Result<E, Errno> {
    result.map_err(|error| match error {
        SvcError::Invalid => Errno::Format,
        SvcError::Unauthorized => Errno::Auth,
        SvcError::Stale => Errno::Stale,
        SvcError::Capacity | SvcError::Exhausted => Errno::NoMemory,
        SvcError::Busy => Errno::Again,
        SvcError::Conflict => Errno::Conflict,
        SvcError::Unknown => Errno::Io,
    })
}

fn frame_for(ledger: &Ledger<'_>, handle: Handle) -> Frame {
    Frame {
        address: ledger.address(handle),
        handle,
    }
}

fn direct_leaf(address: u64) -> Result<*mut u64, SvcError> {
    if !(cyxia_platform_virt::KERNEL_POOL_END..cyxia_platform_virt::USER_RAM_END).contains(&address)
        || !address.is_multiple_of(PAGE as u64)
    {
        return Err(SvcError::Unauthorized);
    }
    Ok(high_leaf(address))
}

fn zero(address: u64) -> Result<(), SvcError> {
    let leaf = direct_leaf(address)?;
    if unsafe { leaf.read_volatile() } != (address | DIRECT_FLAGS) {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: FrameMeta reserved/quarantined the frame exclusively. The
    // checked actual high leaf is kernel-only RW and no user/DMA pins remain.
    unsafe { core::slice::from_raw_parts_mut((crate::HIGH + address) as *mut u8, PAGE) }.zeroize();
    Ok(())
}

fn invalidate_direct_alias(address: u64) {
    let va = crate::HIGH + address;
    // VAAE1IS takes VA[55:12]. The shared high alias is global and may
    // have been cached by any registered CPU under any user ASID.
    let operand = (va >> 12) & ((1u64 << 44) - 1);
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

fn commit_frame(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    ledger.commit(frame.handle, true, zero)?;
    let alias = direct_leaf(frame.address)?;
    // SAFETY: the canonical ordinary pool ledger owns the cleared frame.
    // Complete broadcast invalidation of the EL1 alias before any EL0 use.
    unsafe { alias.write_volatile(0) };
    invalidate_direct_alias(frame.address);
    Ok(())
}

fn reclaim(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    // Existing foreign references must retain a usable shared backing. Keep
    // its allocation and this owner's charge until all refs drain, then make
    // quarantine and reclaim one canonical-ledger turn without a race.
    ledger.check_unreferenced(frame.handle)?;
    ledger.quarantine(frame.handle)?;
    ledger.reclaim(frame.handle, |pa| {
        let alias = direct_leaf(pa)?;
        // SAFETY: no mapping, pin, DMA or share is left and its unmap TLBI
        // has completed before the ledger lets us restore the direct map.
        if unsafe { alias.read_volatile() } == 0 {
            unsafe { alias.write_volatile(pa | DIRECT_FLAGS) };
            invalidate_direct_alias(pa);
        }
        zero(pa)
    })
}

fn publish_leaf(entry: &mut Entry<'_>, mapping: Mapping, asid: u8) -> Result<(), SvcError> {
    let address = mapping.frame.address;
    if entry.read() != 0 || unsafe { direct_leaf(address)?.read_volatile() } != 0 {
        return Err(SvcError::Conflict);
    }
    let leaf = mmu::encode_user_leaf(PhysAddr(address), mapping.write, mapping.execute)
        .map_err(|_| SvcError::Unauthorized)?;
    // The table's FrameMeta pin and temporary write window remain held.
    // The data frame has no high alias; this leaf is UXN/PXN/non-global.
    entry.compare_replace(0, leaf)?;
    invalidate_user_asid(asid);
    Ok(())
}

fn publish_breaks() {
    // SAFETY: the caller holds every affected table pin and has completed
    // invalid descriptor stores before exposing its WAIT_ACK transitions.
    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
}

pub(super) fn pinned<E>(
    fragment: Fragment,
    copy: impl FnOnce(u64) -> Result<E, SvcError>,
) -> Result<E, Errno> {
    let Some(handle) = fragment.managed else {
        return managed(copy(fragment.physical));
    };
    managed(with_business_ledger(|ledger| {
        let frame = fragment.physical & !(PAGE as u64 - 1);
        ledger.retain(handle, Reference::Pin, |pa| {
            if pa != frame {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        let result = copy(fragment.physical);
        // CopyWindow invalidation is complete on either returning path.
        ledger.release_ref(handle, Reference::Pin, |_| Ok(()))?;
        result
    }))
}

impl Vm<'_> {
    pub(super) fn possesses(&self, slot: u32) -> bool {
        self.slot(slot)
            .is_some_and(|index| self.regions[index].is_some())
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.header.region.contains(address)
    }

    fn slot(&self, selector: u32) -> Option<usize> {
        let slot = selector.checked_sub(REGION_CAP)? as usize;
        (slot < self.regions.len()).then_some(slot)
    }

    fn region(&self, cap: u64) -> Result<usize, Errno> {
        let index = self.slot(cap as u32).ok_or(Errno::Auth)?;
        if self.regions[index].is_none() {
            return Err(Errno::Auth);
        }
        if cap >> 32 != self.subject().generation {
            return Err(Errno::Stale);
        }
        Ok(index)
    }

    fn retry(&self, id: u64, operation: Operation) -> Result<Option<usize>, Errno> {
        if id == 0 {
            return Err(Errno::Format);
        }
        if let Some(receipt) = self.receipts.completed().find(|r| r.id == id) {
            return if receipt.operation == operation {
                receipt.error.map_or(Ok(Some(receipt.region)), Err)
            } else {
                Err(Errno::Conflict)
            };
        }
        if self.receipts.prepared(id, operation)? {
            return Ok(None);
        }
        let allocated = self.receipts.allocated();
        if allocated == RECEIPTS {
            return Err(Errno::Capacity);
        }
        match operation {
            Operation::Unmap { .. } | Operation::Linux(linux_vm::Call::Munmap { .. }) => {
                managed(self.capacity.check_completion_receipt(allocated))?
            }
            _ => managed(self.capacity.check_ordinary_receipt(allocated))?,
        }
        if self.header.last_memory_request != 0 && id < self.header.last_memory_request {
            return Err(Errno::Stale);
        }
        Ok(None)
    }

    fn record(&mut self, id: u64, operation: Operation, region: usize) {
        self.receipts
            .complete(Receipt {
                id,
                operation,
                region,
                error: None,
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.header.last_memory_request = id;
    }

    fn active_pages(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(Region::active_pages)
            .sum()
    }

    fn subject(&self) -> Identity {
        self.header.owner_binding.subject()
    }

    fn asid(&self) -> u8 {
        self.header.owner_binding.asid() as u8
    }

    fn live(&self) -> bool {
        self.header.execution_live()
    }

    fn acknowledge_targets(
        &mut self,
        request_id: u64,
        tickets: &[Option<TransitionKey>; MAX_PAGES],
    ) -> Result<(), Errno> {
        let generations = self.header.execution.generations();
        managed(tlb_requests::start(
            self.header.owner_binding,
            request_id,
            generations,
        ))?;
        tlb_requests::service_current();
        let completed = managed(tlb_requests::completed(
            self.header.owner_binding,
            request_id,
            generations,
        ))? & self.header.execution.pending_mask();
        // Only target-written receipts, published after that CPU's real
        // TLBI/DSB/ISB, can settle a transition or the execution-set debt.
        managed(with_transitions(|transitions| {
            for (cpu, generation) in generations.into_iter().enumerate() {
                if completed & (1u64 << cpu) == 0 {
                    continue;
                }
                for ticket in tickets.iter().flatten().copied() {
                    transitions.acknowledge(ticket, cpu, generation)?;
                }
                self.header.execution.ack(request_id, cpu, generation)?;
            }
            Ok(())
        }))
    }

    fn begin_execution_fence(&mut self) -> Result<(u64, [u64; VM_EXECUTION_CPUS]), SvcError> {
        #[cfg(feature = "v0303-native-owner-trial")]
        if let Some(key) = self.header.execution_stop {
            if self.header.execution.stopping_request() == Some(key) {
                return self.begin_stopped_execution_fence(key);
            }
        }
        // User receipt ids may be u64::MAX. They cannot exhaust or choose the
        // internal TLB/retirement generation, nor authorize an old CPU ACK.
        let key = self
            .header
            .fence_sequence
            .checked_add(1)
            .ok_or(SvcError::Capacity)?;
        let targets = self.header.execution.freeze(key)?;
        self.header.fence_sequence = key;
        Ok((key, targets))
    }

    fn finish_execution_fence(&mut self, key: u64) -> Result<(), SvcError> {
        // Release the acknowledged mailbox set while root entry is still
        // frozen. A later key cannot inherit a previous target's ACK.
        tlb_requests::finish(self.header.owner_binding, key)?;
        self.header
            .execution
            .finish(key)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.header.retirement_key == Some(key)
            || (!self.header.retiring && !self.jit_requires_retirement())
        {
            // Native entry remains closed until every BBM/publication phase
            // and descriptor settlement finished under the original stop.
            // Refused JIT completion transfers it to the final VM retirement
            // fence; ending an intermediate fence cannot reopen native entry.
            if let Some(stop) = self.header.execution_stop.take() {
                stop_requests::finish(self.header.owner_binding, stop)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        Ok(())
    }

    fn cancel_unpublished_execution_fence(&mut self, key: u64) -> Result<(), SvcError> {
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.header.execution_stop.is_some() {
            return self.cancel_stopped_execution_fence(key);
        }
        self.header.execution.cancel_unpublished(key)
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn execution_stop_key(&self) -> Option<u64> {
        self.header.execution_stop
    }

    /// Group dispatch retains its original syscall/fault while this collects
    /// target-written stop receipts. A notification or Busy is never a stop.
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn mutation_stop(&mut self) -> Result<bool, Errno> {
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.header.pending_vm_stop.is_some() {
            return Err(Errno::Again);
        }
        if self.jit_requires_retirement() {
            return Err(Errno::Again);
        }
        managed(self.begin_execution_stop()).map(|(_, complete)| complete)
    }

    /// Metadata-only mutations do not create an architectural fence. Release
    /// only their completed stop; BBM/JIT owns and settles its own transfer.
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn mutation_resume(&mut self) -> Result<(), Errno> {
        let Some(key) = self.header.execution_stop else {
            return Ok(());
        };
        if self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.frozen_request().is_some()
            || self.header.retiring
            || self.jit_requires_retirement()
        {
            return Err(Errno::Again);
        }
        managed(self.cancel_execution_stop(key))
    }

    /// An accepted stop owns its original key even when notification fails.
    /// Consumers inspect execution_stop_key on error and retain the request.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn begin_execution_stop(&mut self) -> Result<(u64, bool), SvcError> {
        let key = if let Some(key) = self.header.execution_stop {
            key
        } else {
            let key = self
                .header
                .fence_sequence
                .checked_add(1)
                .ok_or(SvcError::Capacity)?;
            self.header.execution.request_stop(key)?;
            self.header.fence_sequence = key;
            self.header.execution_stop = Some(key);
            key
        };
        Ok((key, self.poll_execution_stop(key)?))
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn poll_execution_stop(&mut self, key: u64) -> Result<bool, SvcError> {
        if self.header.execution_stop != Some(key)
            || self.header.execution.stopping_request() != Some(key)
        {
            return Err(SvcError::Stale);
        }
        let generations = self.header.execution.generations();
        match stop_requests::start(self.header.owner_binding, key, generations) {
            Ok(()) | Err(SvcError::Busy) => (), // failed SGI delivery retains the original request
            Err(error) => return Err(error),
        }
        stop_requests::service_current();
        let completed = stop_requests::completed(self.header.owner_binding, key, generations)?;
        let pending = self.header.execution.stop_pending_mask();
        for (cpu, generation) in generations.into_iter().enumerate() {
            if completed & pending & (1u64 << cpu) != 0 {
                self.header
                    .execution
                    .acknowledge_stop(key, cpu, generation)?;
            }
        }
        Ok(self.header.execution.stop_pending_mask() == 0
            && completed == self.header.execution.seen_mask())
    }

    /// Transfer stop custody to the architectural fence without opening the
    /// native entry gate. The mailbox is released only at final fence finish.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn begin_stopped_execution_fence(
        &mut self,
        stop: u64,
    ) -> Result<(u64, [u64; VM_EXECUTION_CPUS]), SvcError> {
        if !self.poll_execution_stop(stop)? {
            return Err(SvcError::Busy);
        }
        let fence = self
            .header
            .fence_sequence
            .checked_add(1)
            .ok_or(SvcError::Capacity)?;
        let generations = self.header.execution.freeze_after_stop(stop, fence)?;
        self.header.fence_sequence = fence;
        Ok((fence, generations))
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn cancel_execution_stop(&mut self, key: u64) -> Result<(), SvcError> {
        if !self.poll_execution_stop(key)? {
            return Err(SvcError::Busy);
        }
        self.header.execution.finish_stop(key)?;
        stop_requests::finish(self.header.owner_binding, key)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.header.execution_stop = None;
        Ok(())
    }

    /// Capacity/preflight failure after stop-to-fence transfer, before any
    /// invalid PTE became visible. Missing stop or architectural evidence never
    /// takes this path; published BBM must continue to its original completion.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn cancel_stopped_execution_fence(&mut self, fence: u64) -> Result<(), SvcError> {
        let stop = self.header.execution_stop.ok_or(SvcError::Stale)?;
        self.header.execution.cancel_unpublished(fence)?;
        stop_requests::finish(self.header.owner_binding, stop)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.header.execution_stop = None;
        Ok(())
    }

    fn browser_trial(&self) -> bool {
        self.header.region.geometry().sparse_browser()
    }

    fn usage(&self) -> Result<VmUsage, Errno> {
        self.usage_observing(|_, _, _| ())
    }

    fn usage_observing(
        &self,
        mut observe: impl FnMut(usize, u64, &PageState),
    ) -> Result<VmUsage, Errno> {
        let table = managed(
            self.table_budget
                .snapshot(managed(self.table_budget.account(self.subject()))?),
        )?;
        let anonymous = self
            .states
            .iter()
            .inspect(|(slot, page, state)| observe(*slot, *page, state))
            .map(|(_, _, state)| {
                u64::from(state.has_reserved())
                    + u64::from(
                        state
                            .mapping()
                            .is_some_and(|mapping| !mapping.owned && !mapping.shared),
                    )
            })
            .try_fold(0u64, |total, pages| {
                total.checked_add(pages).ok_or(Errno::Capacity)
            })?;
        // Account all live custody sources before combining this owner's
        // observation with its peer usage. A non-representable total is an
        // admission failure, never a wrapped low commitment.
        let committed_pages = (self.header.owned.iter().flatten().count() as u64)
            .checked_add(anonymous)
            .and_then(|total| total.checked_add(self.header.backings.committed_pages()))
            .ok_or(Errno::Capacity)?;
        #[allow(unused_mut)]
        let mut usage = VmUsage {
            virtual_pages: self.active_pages(),
            committed_pages,
            page_table_pages: u64::from(table.group_fixed) + u64::from(table.group_dynamic),
            metadata_bytes: METADATA_BYTES as u64,
        };
        usage.virtual_pages = usage
            .virtual_pages
            .checked_add(self.other_usage.virtual_pages)
            .ok_or(Errno::Capacity)?;
        usage.committed_pages = usage
            .committed_pages
            .checked_add(self.other_usage.committed_pages)
            .ok_or(Errno::Capacity)?;
        Ok(usage)
    }

    fn preflight_budget(&self, added: VmUsage) -> Result<(), Errno> {
        managed(
            self.budget
                .preflight(self.budget_subject, self.usage()?, added),
        )
        .map(|_| ())
    }

    fn completion_runs(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(|region| region.live_runs() as u64)
            .sum()
    }

    fn check_mapping_range(&self, address: u64, length: u64) -> Result<(), Errno> {
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(layout) = self.process_layout() {
            return managed(layout.check_process_mapping(address, length));
        }
        if self.browser_trial() {
            managed(BrowserLayout::trial_v1().check_mapping(
                Purpose::V8Reservation,
                address,
                length,
            ))?;
        }
        Ok(())
    }

    /// Keep a completion receipt for each page that may need its own unmap.
    fn reserve_receipt(&self, active_pages: u64) -> Result<(), Errno> {
        if active_pages
            .checked_add(self.other_completion_debt)
            .and_then(|n| n.checked_add(self.receipts.allocated() as u64 + 1))
            .is_none_or(|needed| needed > u64::from(self.capacity.profile().receipt_slots))
        {
            return Err(Errno::Capacity);
        }
        Ok(())
    }

    fn reserve_completion(&self, active_pages: u64, live_runs: u64) -> Result<(), Errno> {
        self.reserve_receipt(if self.browser_trial() {
            live_runs
        } else {
            active_pages
        })
    }

    fn cancel_memory_without_custody(&mut self, id: u64, operation: Operation) {
        if self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.frozen_request().is_some()
            || self.header.execution.stopping_request().is_some()
        {
            return;
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.header.pending_vm_stop.is_some() {
            return;
        }
        self.receipts.cancel_unaccepted(id, operation);
    }

    fn available(&self, start: u64, pages: u64) -> bool {
        pages != 0
            && start.checked_add(pages).is_some_and(|end| {
                end <= self.header.region.pages()
                    && self
                        .regions
                        .iter()
                        .flatten()
                        .all(|region| region.overlaps(start, pages) == Ok(false))
            })
    }

    fn choose(&self, hint: u64, pages: u64) -> Result<u64, Errno> {
        if hint != 0 {
            if !self.contains(hint) || !hint.is_multiple_of(PAGE as u64) {
                return Err(Errno::Format);
            }
            let start = (hint - self.header.base) / PAGE as u64;
            return if self.available(start, pages) {
                Ok(start)
            } else {
                Err(Errno::Conflict)
            };
        }
        managed(first_fit_regions(
            self.header.region.pages(),
            pages,
            self.regions.iter().flatten(),
        ))
    }

    pub(super) fn reserve(
        &mut self,
        space: Space,
        deadline_ns: u64,
        [hint, len, flags, id, reply, capacity]: [u64; 6],
    ) -> Result<(), Errno> {
        let pages = len / PAGE as u64;
        if pages == 0 || pages > self.budget.limits().virtual_pages {
            return Err(Errno::NoMemory);
        }
        let operation = Operation::Reserve {
            hint,
            length: len,
            flags,
        };
        self.retry(id, operation)?;
        visit_span(space, Some(self), reply, capacity, true, |_, _, _| Ok(()))?;
        let slot = self.reserve_owned(deadline_ns, hint, len, flags, id, operation, None)?;
        let region = self.regions[slot].unwrap();
        let mut result = [0; REPLY_BYTES];
        let epoch = self.subject().generation;
        result[..8].copy_from_slice(&selector(epoch, REGION_CAP + slot as u32).to_le_bytes());
        result[8..16]
            .copy_from_slice(&(self.header.base + region.start() * PAGE as u64).to_le_bytes());
        result[16..24].copy_from_slice(&len.to_le_bytes());
        result[24..].copy_from_slice(&epoch.to_le_bytes());
        copy_out(space, Some(self), reply, &result)
    }

    // The native ABI reply copy and Linux x0 return share this one owner path.
    // `operation` retains the original request, not a recomputed hint/VA key.
    #[allow(clippy::too_many_arguments)]
    fn reserve_owned(
        &mut self,
        deadline_ns: u64,
        hint: u64,
        len: u64,
        flags: u64,
        id: u64,
        operation: Operation,
        permissions: Option<Permissions<MAX_PAGES>>,
    ) -> Result<usize, Errno> {
        let subject = self.subject();
        let pages = len / PAGE as u64;
        if !len.is_multiple_of(PAGE as u64) || flags > 1 {
            return Err(Errno::Format);
        }
        if pages == 0
            || pages > self.budget.limits().virtual_pages
            || (flags == 1 && (pages > self.header.quota as u64 || pages > MAX_PAGES as u64))
        {
            return Err(Errno::NoMemory);
        }
        let slot = if let Some(slot) = self.retry(id, operation)? {
            slot
        } else {
            if self.header.pending_unmap.is_some()
                || self.header.pending_protect.is_some()
                || self.header.execution.running_mask() != 0
                || recovery::audit_degraded()
            {
                return Err(Errno::Again);
            }
            let reserved = self.active_pages();
            if reserved > self.budget.limits().virtual_pages - pages {
                return Err(Errno::NoMemory);
            }
            self.reserve_completion(reserved + pages, self.completion_runs() + 1)?;
            self.preflight_budget(VmUsage {
                virtual_pages: pages,
                committed_pages: if flags == 1 { pages } else { 0 },
                ..VmUsage::ZERO
            })?;
            let region = self.regions.free_slot().ok_or(Errno::Capacity)?;
            #[cfg(feature = "v0303-browser-runtime-trial")]
            let hint = if self.process_layout().is_some() && permissions.is_none() {
                // Native Reserve has no backing intent and cannot claim an
                // executable or FILE class by supplying an arbitrary VA.
                self.process_reserve_address(hint, pages, flags)?
            } else {
                hint
            };
            let start = self.choose(hint, pages)?;
            let descriptor = managed(Region::new(start, pages))?;
            if flags == 1 {
                self.check_mapping_range(self.header.base + start * PAGE as u64, len)?;
                managed(self.states.can_insert_range(region, 0..pages))?;
                managed(self.header.pending_frames.check(pages as usize))?;
            }
            managed(with_business_ledger(|ledger| {
                // CPU2 owns both the VM quota (region occupancy) and the
                // real receipt slot. No other caller can alter either while
                // this request preflights the exact FrameMeta rows.
                let admit = || admit_vm(subject, Some(deadline_ns));
                if flags == 1 {
                    // COMMIT_RESERVE promises both data and the table paths
                    // needed to reach it. One canonical batch preflights the
                    // complete physical demand before admission or effects.
                    let frames = self.tables.prepare_range(
                        ledger,
                        &mut self.table_budget,
                        start,
                        pages,
                        pages as usize,
                        admit,
                    )?;
                    for (offset, frame) in frames.into_iter().take(pages as usize).enumerate() {
                        let frame = frame.unwrap_or_else(|| fatal(BUSINESS_FAULT));
                        let mut state = PageState::default();
                        state.hold_reserved(frame, &mut self.header.pending_frames);
                        self.states
                            .insert(region, offset as u64, state)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                } else {
                    admit()?;
                }
                self.regions[region] = Some(descriptor);
                *self.regions.permissions_mut(region) = permissions;
                self.record(id, operation, region);
                Ok(())
            }))?;
            region
        };
        Ok(slot)
    }

    pub(super) fn map(
        &mut self,
        deadline_ns: u64,
        [cap, set, offset, flags, id, _]: [u64; 6],
    ) -> Result<(), Errno> {
        let subject = self.subject();
        let asid = self.asid();
        let index = self.region(cap)?;
        if (*self.regions.permissions(index)).is_some() {
            // Native MapOwned cannot overwrite a Linux protection contract.
            return Err(Errno::Auth);
        }
        check_selector(set, self.subject().generation, OWNED_PAGE_SLOT)?;
        let operation = Operation::Map {
            region: cap,
            page_set: set,
            offset,
            flags,
        };
        if self.retry(id, operation)?.is_some() {
            return Ok(());
        }
        if self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.running_mask() != 0
            || recovery::audit_degraded()
        {
            return Err(Errno::Again);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage::ZERO)?;
        let region = self.regions[index].unwrap();
        let range = managed(region.range(offset, self.header.page_count as u64, PAGE as u64))?;
        self.check_mapping_range(
            self.header.base + (region.start() + range.start) * PAGE as u64,
            self.header.page_count as u64 * PAGE as u64,
        )?;
        let mut independent_pending = 0;
        if self.header.owned_mapped
            || range.clone().any(|i| {
                self.states.get(index, i).is_some_and(|state| {
                    independent_pending += usize::from(state.has_reserved());
                    state.mapping().is_some()
                })
            })
        {
            return Err(Errno::Conflict);
        }
        managed(self.states.can_insert_range(index, range.clone()))?;
        // Reserve every second-custody slot before any leaf/reference effect.
        // The exclusive VM borrow and owned_mapped guard cover the full set.
        managed(self.header.pending_frames.check_owned(independent_pending))?;
        // All ordinary owned frames were registered for this exact holder and
        // epoch during boot. Validate the destination and aliases before any
        // effects. Only this root can map their single live copy.
        managed(with_business_ledger(|ledger| {
            for (n, i) in range.clone().enumerate() {
                let frame = self.header.owned[n].ok_or(SvcError::Conflict)?;
                if self.tables.read_leaf(region.start() + i)? != 0
                    || unsafe { direct_leaf(frame.address)?.read_volatile() } != 0
                {
                    return Err(SvcError::Conflict);
                }
            }
            // Prepare every destination path before publishing the first
            // data leaf. A later path cannot fail with ordinary pool OOM
            // after a prefix of this owned set has become visible.
            self.tables.prepare_range(
                ledger,
                &mut self.table_budget,
                region.start() + range.start,
                self.header.page_count as u64,
                0,
                || admit_vm(subject, Some(deadline_ns)),
            )?;
            for (n, i) in range.enumerate() {
                let frame = self.header.owned[n].unwrap();
                let mapping = Mapping {
                    frame,
                    owned: true,
                    shared: false,
                    write: flags == 2,
                    execute: false,
                    present: true,
                };
                self.tables
                    .with_leaf(ledger, region.start() + i, |ledger, entry| {
                        ledger.retain(frame.handle, Reference::Mapping, |_| {
                            publish_leaf(entry, mapping, asid)
                        })
                    })
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                let mut state = self.states.get(index, i).copied().unwrap_or_default();
                // An eager anonymous commitment is independent of this owned
                // mapping. Retain both obligations until native unmap completes.
                state.set_owned_mapping(mapping, &mut self.header.pending_frames);
                self.states
                    .upsert(index, i, state)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            self.header.owned_mapped = true;
            self.record(id, operation, index);
            Ok(())
        }))?;
        Ok(())
    }

    pub(super) fn unmap(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        [cap, offset, len, id, _, _]: [u64; 6],
    ) -> Result<(), Errno> {
        let operation = Operation::Unmap {
            region: cap,
            offset,
            length: len,
        };
        self.unmap_owned(holder, deadline_ns, cap, offset, len, id, operation)
    }

    #[allow(clippy::too_many_arguments)]
    fn unmap_owned(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        cap: u64,
        offset: u64,
        len: u64,
        id: u64,
        operation: Operation,
    ) -> Result<(), Errno> {
        #[cfg(cyxia_linux_process)]
        let mut diagnostic = unmap_preflight_diagnostic::Turn::begin(
            self,
            deadline_ns,
            cap,
            offset,
            len,
            id,
            operation,
        );
        let result = (|| {
            let index = self.region(cap)?;
            if self.retry(id, operation)?.is_some() {
                return Ok(());
            }
            if self.header.pending_protect.is_some() {
                return Err(Errno::Again);
            }
            if let Some(pending) = self.header.pending_unmap {
                return if pending.receipt.id != id {
                    Err(Errno::Again)
                } else if pending.receipt.operation != operation {
                    Err(Errno::Conflict)
                } else {
                    self.advance_unmap(Some(deadline_ns))
                };
            }
            let pages = len / PAGE as u64;
            if pages == 0 || !len.is_multiple_of(PAGE as u64) {
                return Err(Errno::Format);
            }
            let region = self.regions[index].unwrap();
            let range = managed(region.range(offset, pages, PAGE as u64))?;
            // Private discard and decommit retire backing, never VA. They
            // retain every live run and its prepaid completion capacity.
            #[cfg(feature = "v0303-browser-image-trial")]
            let keep_va = matches!(
                operation,
                Operation::Linux(linux_vm::Call::ReclaimPrivate { .. })
            );
            #[cfg(not(feature = "v0303-browser-image-trial"))]
            let keep_va = false;
            // The signed V8 address space is one reservation with two
            // non-mappable guards. A partial release must not punch a hole in
            // the cage or surrender part of its VA charge to a second owner.
            #[cfg(feature = "v0303-browser-image-trial")]
            if let Some(v8) = self.process_layout().and_then(|layout| layout.v8()) {
                let address = self.header.base + region.start() * PAGE as u64;
                if !keep_va
                    && address == v8.reservation.start
                    && (offset != 0 || len != v8.reservation.bytes())
                {
                    return Err(Errno::Auth);
                }
            }
            #[cfg(feature = "v0303-native-owner-trial")]
            if self.jit_overlaps(
                self.header.base + (region.start() + range.start) * PAGE as u64,
                len,
            ) {
                return Err(Errno::Auth);
            }
            // Reserve all extent-split metadata before any PTE is cleared. While
            // this unmap is pending, no other operation may change VA ownership.
            let (remaining, released_pages) = if keep_va {
                (region, 0)
            } else {
                (managed(region.removed(range.clone()))?, pages)
            };
            self.reserve_completion(
                self.active_pages() - released_pages,
                self.completion_runs() - region.live_runs() as u64 + remaining.live_runs() as u64,
            )?;
            #[cfg(cyxia_linux_process)]
            diagnostic.before_validate();
            self.validate_leaves()
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            #[cfg(cyxia_linux_process)]
            diagnostic.after_validate();
            self.receipts.prepare(id, operation)?;
            #[cfg(cyxia_linux_process)]
            diagnostic.before_begin();
            let begin = self.begin_unmap_batch(
                holder,
                deadline_ns,
                PendingUnmap {
                    receipt: Receipt {
                        id,
                        operation,
                        region: index,
                        error: None,
                    },
                    fence: 0,
                    first: range.start,
                    end: range.end,
                    remaining,
                    tickets: [None; MAX_PAGES],
                    offsets: [None; MAX_PAGES],
                    #[cfg(feature = "v0303-browser-image-trial")]
                    retired_prefix: 0,
                    data_retired: false,
                    released_backing: None,
                },
            );
            #[cfg(cyxia_linux_process)]
            diagnostic.after_begin();
            if let Err(error) = begin {
                self.cancel_memory_without_custody(id, operation);
                return Err(error);
            }
            // A full sparse image check plus the first BBM invalidations
            // can occupy a complete paid turn. Keep the installed request,
            // tickets and closed execution fence. A fresh dispatch must
            // acknowledge them before releasing the first resident frame.
            #[cfg(feature = "v0303-browser-image-trial")]
            if self.states.len() > tables::ENTRIES
                && matches!(operation, Operation::Linux(_))
                && self
                    .header
                    .pending_unmap
                    .is_some_and(|pending| pending.offsets[0].is_some())
            {
                return Err(Errno::Again);
            }
            self.advance_unmap(Some(deadline_ns))
        })();
        #[cfg(cyxia_linux_process)]
        diagnostic.returned(self, &result);
        result
    }

    /// Start one architectural batch of the original immutable unmap request.
    /// A preceding fence remains frozen until its successor owns every target.
    fn begin_unmap_batch(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        pending: PendingUnmap,
    ) -> Result<(), Errno> {
        let index = pending.receipt.region;
        let region = self.regions[index].ok_or(Errno::Stale)?;
        let range = pending.first..pending.end;
        let region_start = region.start();
        let mut offsets = [None; MAX_PAGES];
        let mut requests = [None; MAX_PAGES];
        for (n, (_, i, _)) in self
            .states
            .iter()
            .filter(|(slot, page, _)| *slot == index && range.contains(page))
            .take(MAX_PAGES)
            .enumerate()
        {
            offsets[n] = Some(i);
            requests[n] = managed(self.unmap_request(index, &region, i))?;
        }
        try_metadata(holder, deadline_ns, || {
            managed(with_business_ledger(|ledger| {
                with_transitions(|transitions| {
                    let (_, cpu, _) = owner_context::authorize(self.subject())?;
                    #[cfg(feature = "v0303-browser-image-trial")]
                    if pending.fence == 0
                        && matches!(
                            pending.receipt.operation,
                            Operation::Linux(linux_vm::Call::ReclaimPrivate { .. })
                        )
                    {
                        // Authorize a new discard once. Later BBM batches and
                        // retirement keep their original completion duty.
                        admit_vm(holder, Some(deadline_ns))?;
                    }
                    let (fence, targets) = if pending.fence == 0 {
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
                                if pending.fence == 0 {
                                    self.cancel_unpublished_execution_fence(fence)
                                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                                }
                                return Err(error);
                            }
                        };
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    if pending.fence != 0 {
                        // Previous batch data, pins and transition receipts are
                        // settled. Rotate the architectural key while execution
                        // remains closed; old CPU ACKs cannot settle this batch.
                        tlb_requests::finish(self.header.owner_binding, pending.fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header
                            .execution
                            .next_phase(pending.fence, fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.header.fence_sequence = fence;
                    }
                    let mut next = pending;
                    next.fence = fence;
                    next.tickets = tickets;
                    next.offsets = offsets;
                    #[cfg(feature = "v0303-browser-image-trial")]
                    {
                        next.retired_prefix = 0;
                    }
                    next.data_retired = false;
                    self.header.pending_unmap = Some(next);
                    for (n, i) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                        .filter(|&(n, _)| tickets[n].is_some())
                    {
                        let frame = self.states.get(index, i).unwrap().mapping().unwrap().frame;
                        self.tables
                            .with_leaf(ledger, region_start + i, |ledger, entry| {
                                ledger.retain(frame.handle, Reference::Pin, |pa| {
                                    if pa != frame.address {
                                        return Err(SvcError::Stale);
                                    }
                                    Ok(())
                                })?;
                                entry.compare_replace(requests[n].unwrap().old_pte, 0)
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.states.get_mut(index, i).unwrap().retirement_pin = true;
                    }
                    publish_breaks();
                    self.header
                        .execution
                        .mark_invalidated(fence)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    for (n, i) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                    {
                        if let Some(ticket) = tickets[n] {
                            // Breaks and Pins already exist, but pending_unmap
                            // has not been published. An unexpected table
                            // identity failure cannot return as an ordinary
                            // retry and leave those obligations untracked.
                            let observed = self
                                .tables
                                .read_leaf(region_start + i)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                            transitions
                                .wait_ack(ticket, observed)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        }
                    }
                    Ok(())
                })
            }))
        })
    }

    fn unmap_request(
        &self,
        region_index: usize,
        region: &Region,
        i: u64,
    ) -> Result<Option<TransitionRequest>, SvcError> {
        let Some(mapping) = self.states.get(region_index, i).and_then(|s| s.mapping()) else {
            return Ok(None);
        };
        if !mapping.present {
            return Ok(None);
        }
        let old_pte = mapping.descriptor()?;
        Ok(Some(TransitionRequest {
            address_space_id: self.subject().id,
            address_space_generation: self.header.owner_binding.asid_generation(),
            va: self.header.base + (region.start() + i) * PAGE as u64,
            old_pte,
            proposed_pte: 0,
        }))
    }

    pub(super) fn advance_unmap(&mut self, deadline_ns: Option<u64>) -> Result<(), Errno> {
        // A live Linux continuation consumes its caller's current dispatch;
        // its old request/fence remains in custody across bounded turns.
        // Native RPC and prepaid retirement retain their existing drain path.
        let bounded = !self.header.retiring
            && self
                .header
                .pending_unmap
                .is_some_and(|pending| matches!(pending.receipt.operation, Operation::Linux(_)));
        self.advance_unmap_inner(deadline_ns, bounded)
    }

    fn advance_unmap_inner(
        &mut self,
        deadline_ns: Option<u64>,
        bounded: bool,
    ) -> Result<(), Errno> {
        let Some(pending) = self.header.pending_unmap else {
            return Ok(());
        };
        let check_deadline = bounded && !self.header.retiring;
        let expired = || check_deadline && deadline_ns.is_none_or(|deadline| now_ns() >= deadline);
        if expired() {
            return Err(Errno::Again);
        }
        #[cfg(cyxia_linux_process)]
        let mut diagnostic = unmap_diagnostic::Turn::begin(self, pending);
        self.acknowledge_targets(pending.fence, &pending.tickets)?;
        #[cfg(cyxia_linux_process)]
        diagnostic.acknowledged(self.header.execution.pending_mask());
        if self.header.execution.pending_mask() != 0 || expired() {
            return Err(Errno::Again);
        }
        let index = pending.receipt.region;
        let region = self.regions[index].unwrap();
        // Every lookup of an already-removed sparse key scans the entire
        // image. Resume at the first unsettled offset while preserving the
        // original indices for all transition and acknowledgement checks.
        #[cfg(feature = "v0303-browser-image-trial")]
        let first_live = usize::from(pending.retired_prefix);
        #[cfg(not(feature = "v0303-browser-image-trial"))]
        let first_live = 0;
        if !pending.data_retired
            && pending.offsets[first_live..]
                .iter()
                .flatten()
                .all(|offset| self.states.get(index, *offset).is_none())
            && self.states.iter().any(|(slot, page, _)| {
                slot == index && (pending.first..pending.end).contains(&page)
            })
        {
            self.begin_unmap_batch(self.subject(), deadline_ns.unwrap_or(u64::MAX), pending)?;
            return Err(Errno::Again);
        }
        managed(with_business_ledger(|ledger| {
            if expired() {
                return Err(SvcError::Busy);
            }
            if !pending.data_retired {
                let removed_data = with_transitions(|transitions| {
                    // Check the whole batch before releasing any physical reference.
                    for (n, offset) in pending
                        .offsets
                        .iter()
                        .enumerate()
                        .skip(first_live)
                        .filter_map(|(n, p)| p.map(|p| (n, p)))
                    {
                        if let Some(ticket) =
                            pending.tickets[n].filter(|_| self.states.get(index, offset).is_some())
                        {
                            let request = self
                                .unmap_request(index, &region, offset)?
                                .ok_or(SvcError::Conflict)?;
                            transitions.verify_invalid(
                                ticket,
                                request,
                                self.tables.read_leaf(region.start() + offset)?,
                            )?;
                        }
                    }
                    #[cfg(cyxia_linux_process)]
                    diagnostic.verified();
                    if expired() {
                        return Err(SvcError::Busy);
                    }
                    let mut removed = false;
                    for (n, i) in pending
                        .offsets
                        .iter()
                        .enumerate()
                        .skip(first_live)
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                    {
                        let Some(state) = self.states.get(index, i).copied() else {
                            // This offset completed in a preceding bounded turn.
                            continue;
                        };
                        let page = region.start() + i;
                        let request = self.unmap_request(index, &region, i)?;
                        if self.tables.read_leaf(page)? != 0
                            || (state.mapping().is_some_and(|m| m.present)
                                != pending.tickets[n].is_some())
                        {
                            return Err(SvcError::Conflict);
                        }
                        Self::drop_page(
                            ledger,
                            &self.tables,
                            &region,
                            i,
                            self.states.get_mut(index, i).unwrap(),
                            &mut self.header.pending_frames,
                        )?;
                        #[cfg(feature = "v040-cold-anon")]
                        self.header.cold.finish(index, i, false);
                        if let Some(ticket) = pending.tickets[n] {
                            transitions.finish(
                                ticket,
                                request.ok_or(SvcError::Conflict)?,
                                self.tables.read_leaf(page)?,
                            )?;
                        }
                        self.states.remove(index, i).ok_or(SvcError::Conflict)?;
                        #[cfg(feature = "v0303-browser-image-trial")]
                        {
                            self.header.pending_unmap.as_mut().unwrap().retired_prefix =
                                (n + 1) as u8;
                        }
                        removed = true;
                        #[cfg(cyxia_linux_process)]
                        diagnostic.removed_page();
                        if bounded {
                            break;
                        }
                    }
                    #[cfg(cyxia_linux_process)]
                    diagnostic.data();
                    Ok(removed)
                })?;
                if bounded && removed_data {
                    // This page's references, transition and sparse row are
                    // all settled. Returning releases both owner gates before
                    // Pending reaches the process. The original region/fence
                    // stays closed; no completion receipt or free hole exists.
                    // A later turn sees the removed row and cannot drop it twice.
                    return Err(SvcError::Busy);
                }
                if self.states.iter().any(|(slot, page, _)| {
                    slot == index && (pending.first..pending.end).contains(&page)
                }) {
                    // A later turn stages the next eight-page batch outside
                    // these metadata/FrameMeta borrows, preserving this fence.
                    return Err(SvcError::Busy);
                }
                // Every affected data mapping, pin, ACK and transition is now
                // retired. Outstanding eager commitments elsewhere retain their
                // actual page paths even when no data PTE is present yet.
                let (retained, count) = self.retained_table_pages();
                if bounded {
                    self.tables.prune_empty_step(
                        ledger,
                        &mut self.table_budget,
                        &retained[..count],
                    )?;
                } else {
                    self.tables
                        .prune_empty(ledger, &mut self.table_budget, &retained[..count])?;
                }
                self.header.pending_unmap.as_mut().unwrap().data_retired = true;
                #[cfg(cyxia_linux_process)]
                diagnostic.pruned();
                if bounded && pending.offsets.iter().any(Option::is_some) {
                    // The checked no-work scan completes the data/table phase.
                    // Drop both metadata borrows before backing/finalization;
                    // the same request and closed fence remain in Pending.
                    // A no-data reservation still completes without an extra
                    // continuation because it has no physical cleanup offsets.
                    return Err(SvcError::Busy);
                }
            }
            if pending.remaining.active_pages() == 0 {
                if let Some(lease) = (*self.regions.backing(index)) {
                    let object = self
                        .header
                        .backings
                        .release(lease)
                        .map_err(backing::native)?;
                    *self.regions.backing_mut(index) = None;
                    self.header.pending_unmap.as_mut().unwrap().released_backing = Some(object);
                }
                if let Some(object) = self.header.pending_unmap.unwrap().released_backing {
                    // Open fds or another mapping keep their source normally.
                    // A source whose physical retirement is Busy retains this
                    // continuation without consuming finished tickets twice.
                    if bounded {
                        self.header
                            .backings
                            .retire_if_unreferenced_step(ledger, object)?;
                    } else {
                        self.header
                            .backings
                            .retire_if_unreferenced(ledger, object)?;
                    }
                    self.header.pending_unmap.as_mut().unwrap().released_backing = None;
                }
            } else if let (Some(lease), Some(permissions)) = (
                (*self.regions.backing(index)),
                (*self.regions.permissions(index)),
            ) {
                let aggregate = permissions.aggregate_in(|range| {
                    pending
                        .remaining
                        .overlaps(region.start() + range.start, range.end - range.start)
                        .unwrap_or(false)
                });
                self.header
                    .backings
                    .publish_protection(
                        lease,
                        self.subject(),
                        self.header.mapping_authority,
                        aggregate,
                    )
                    .map_err(backing::native)?;
            }
            #[cfg(cyxia_linux_process)]
            diagnostic.backing();
            Ok(())
        }))?;
        // Discard retains the original permissions and faults in fresh
        // anonymous pages. Decommit must first make the range inaccessible.
        // The edit was preflighted while the intervals were still immutable.
        #[cfg(feature = "v0303-browser-image-trial")]
        if let Operation::Linux(linux_vm::Call::ReclaimPrivate { decommit: true, .. }) =
            pending.receipt.operation
        {
            let permissions = self.regions.permissions_mut(index);
            *permissions = Some(
                permissions
                    .as_ref()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                    .changed(pending.first..pending.end, Protection::None)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT)),
            );
        }
        // The stable descriptor remains, even when it now owns no live pages.
        // Publish the free hole only after all corresponding native obligations
        // reached their checked completion above.
        self.regions[index] = Some(pending.remaining);
        managed(self.finish_execution_fence(pending.fence))?;
        self.header.pending_unmap = None;
        self.header.owned_mapped = self
            .states
            .iter()
            .any(|(_, _, state)| state.mapping().is_some_and(|m| m.owned));
        self.record(pending.receipt.id, pending.receipt.operation, index);
        #[cfg(cyxia_linux_process)]
        diagnostic.finalized();
        Ok(())
    }

    fn retained_table_pages(&self) -> ([u64; TABLE_PATH_SLOTS], usize) {
        // One representative per occupied leaf is sufficient for pruning.
        // Keep the legacy fixture's exact rows; expanded storage never creates
        // an aggregate-pages-sized temporary array on the EL1 stack.
        let mut pages = [0; TABLE_PATH_SLOTS];
        let mut count = 0;
        for (slot, offset, state) in self.states.iter() {
            if state.has_reserved() || state.mapping().is_some() {
                let region = self.regions[slot]
                    .as_ref()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let page = region.start() + offset;
                if SPARSE_PAGE_SLOTS > MAX_PAGES
                    && pages[..count].iter().any(|previous| {
                        (self.header.base + previous * PAGE as u64) >> 21
                            == (self.header.base + page * PAGE as u64) >> 21
                    })
                {
                    continue;
                }
                if !region.owns(page) || count == pages.len() {
                    fatal(BUSINESS_FAULT);
                }
                pages[count] = page;
                count += 1;
            }
        }
        (pages, count)
    }

    fn drop_page(
        ledger: &mut Ledger<'_>,
        tables: &tables::Tables,
        region: &Region,
        i: u64,
        state: &mut PageState,
        pending_frames: &mut PendingFrames,
    ) -> Result<(), SvcError> {
        let page = region.start() + i;
        if let Some(mapping) = state.mapping() {
            if state.cleanup_stage == 0 {
                tables.with_leaf(ledger, page, |ledger, entry| {
                    ledger.release_ref(mapping.frame.handle, Reference::Mapping, |pa| {
                        if pa != mapping.frame.address {
                            return Err(SvcError::Stale);
                        }
                        // Every actual CPU has acknowledged the invalid leaf
                        // before cleanup can reach here. Retaining that checked
                        // descriptor is sufficient; no make is performed here.
                        if entry.read() != 0 {
                            return Err(SvcError::Conflict);
                        }
                        Ok(())
                    })
                })?;
                state.cleanup_stage = 1;
            }
            if state.cleanup_stage == 1 && state.retirement_pin {
                ledger.release_ref(mapping.frame.handle, Reference::Pin, |_| Ok(()))?;
            }
            if state.cleanup_stage == 1 {
                state.cleanup_stage = 2;
            }
            if state.cleanup_stage == 2 && !mapping.owned && !mapping.shared {
                reclaim(ledger, mapping.frame)?;
            }
            if state.cleanup_stage == 2 {
                state.cleanup_stage = 3;
            }
        } else if tables.read_leaf(page)? != 0 {
            return Err(SvcError::Conflict);
        } else if state.cleanup_stage < 3 {
            state.cleanup_stage = 3;
        }
        if state.cleanup_stage == 3 {
            if let Some(handle) = state.reserved_handle(pending_frames)? {
                reclaim(ledger, frame_for(ledger, handle))?;
                // Keep both the key and its complete identity through Busy,
                // unknown external references or a failed reclaim attempt.
                state.clear_reserved(pending_frames);
            }
            state.cleanup_stage = 4;
        }
        Ok(())
    }

    fn mapping(&self, index: u64) -> Option<Mapping> {
        let (slot, region) = self
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, region)| region.as_ref().map(|region| (slot, region)))
            .find(|(_, region)| region.owns(index))?;
        self.states
            .get(slot, index - region.start())
            .and_then(|state| state.mapping())
    }

    fn expected_leaf_table(
        &self,
        base: u64,
        expected: &mut [u64; tables::ENTRIES],
    ) -> Result<(), SvcError> {
        // A zero-descriptor PROT_NONE responsibility still owns its slot.
        // Use a separate occupancy bit so two responsibilities cannot hide
        // behind an equal descriptor, including two zero descriptors.
        let mut seen = [0u64; tables::ENTRIES / u64::BITS as usize];
        // One immutable scan may encounter thousands of consecutive pages
        // from the same reservation. Reuse only a complete live run proved
        // inside this aperture. Fragmented regions keep per-offset checks.
        let mut contiguous = None;
        for (slot, offset, state) in self.states.iter() {
            let address = match contiguous {
                Some((owner, first, pages)) if owner == slot && offset < pages => {
                    first + offset * PAGE as u64
                }
                _ => {
                    let region = self.regions[slot].as_ref().ok_or(SvcError::Conflict)?;
                    let page = region
                        .start()
                        .checked_add(offset)
                        .filter(|page| region.owns(*page))
                        .ok_or(SvcError::Conflict)?;
                    let vm = self.header.region;
                    let address = vm.page_address(page).ok_or(SvcError::Conflict)?;
                    if region.active_pages() == region.pages()
                        && region
                            .start()
                            .checked_add(region.pages())
                            .is_some_and(|end| end <= vm.pages())
                        && region.range(0, region.pages(), PAGE as u64).is_ok()
                    {
                        let first = vm.page_address(region.start()).ok_or(SvcError::Conflict)?;
                        contiguous = Some((slot, first, region.pages()));
                    }
                    address
                }
            };
            let Some(offset) = address
                .checked_sub(base)
                .filter(|offset| *offset < (tables::ENTRIES * PAGE) as u64)
            else {
                continue;
            };
            let index = (offset / PAGE as u64) as usize;
            let word = index / u64::BITS as usize;
            let mask = 1u64 << (index % u64::BITS as usize);
            if seen[word] & mask != 0 {
                return Err(SvcError::Conflict);
            }
            seen[word] |= mask;
            expected[index] = state
                .mapping()
                .map_or(Ok(0), |mapping| mapping.descriptor())?;
        }
        Ok(())
    }

    fn validate_leaves(&self) -> Result<(), SvcError> {
        // Sparse image addresses and physical table walks must use the same
        // aperture. The table owner separately authenticates its own header.
        if self.tables.anonymous_region() != Some(self.header.region) {
            return Err(SvcError::Conflict);
        }
        let mut present = 0usize;
        for (slot, offset, state) in self.states.iter() {
            let region = self.regions[slot].as_ref().ok_or(SvcError::Conflict)?;
            let page = region
                .start()
                .checked_add(offset)
                .filter(|page| region.owns(*page))
                .ok_or(SvcError::Conflict)?;
            self.header
                .region
                .page_address(page)
                .ok_or(SvcError::Conflict)?;
            let expected = if let Some(mapping) = state.mapping() {
                mapping.descriptor()?
            } else {
                0
            };
            // Zero responsibilities may have no retained L3. Keep their exact
            // read_leaf bounds and missing-path semantics; they cannot supply
            // nonzero coverage to the complete-image check below.
            if expected == 0 && self.tables.read_leaf(page)? != 0 {
                return Err(SvcError::Conflict);
            }
            present = present
                .checked_add(usize::from(expected != 0))
                .ok_or(SvcError::Conflict)?;
        }
        // Each authenticated L3 has a unique VA range. Its complete image
        // checks every physical word, and the image builder rejects duplicate
        // sparse owners within each retained L3, including zero descriptors.
        // Counting covered nonzero descriptors also detects a missing whole
        // subtree without repeating an authenticated page-table walk for
        // every sparse page.
        // An absent subtree still reads as zero, matching read_leaf's existing
        // semantics for a zero-descriptor responsibility outside retained L3s.
        let mut covered = 0usize;
        self.tables.validate_expected_leaves(|base, expected| {
            self.expected_leaf_table(base, expected)?;
            covered = covered
                .checked_add(expected.iter().filter(|&&word| word != 0).count())
                .ok_or(SvcError::Conflict)?;
            Ok(())
        })?;
        if covered != present {
            return Err(SvcError::Conflict);
        }
        Ok(())
    }

    pub(super) fn fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        checked_user_span(address, count, self.header.base, self.header.region.end())
            .map_err(|_| Errno::Fault)?;
        let offset = address - self.header.base;
        let index = offset / PAGE as u64;
        let mapping = self.mapping(index).ok_or(Errno::Fault)?;
        let entry = self.tables.leaf(space, address)?;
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

    pub(super) fn fault(&mut self, space: Space, context: &user::Context) -> bool {
        // Require a classified lower-EL AArch64 translation abort matching
        // the first missing level in this exact root. Permission faults and fetches
        // still follow the ordinary task retirement path.
        let esr = context.esr;
        if !self.live()
            || esr >> 26 != 0x24
            || !(0x05..=0x07).contains(&(esr & 0x3f))
            || !self.contains(context.far)
            || self.tables.fault_level(space, context.far) != Ok(Some((esr & 0x3f) as u8))
        {
            return false;
        }
        self.populate_data_page(
            space,
            context.far,
            esr & (1 << 6) != 0,
            (esr & 0x3f) as u8,
            None,
        )
    }

    // Both callers validate the live root and the actual missing level.
    // Only the exception path may interpret an ESR. The stopped JIT owner
    // supplies a fresh table walk and the deadline of its current dispatch.
    fn populate_data_page(
        &mut self,
        space: Space,
        address: u64,
        write: bool,
        level: u8,
        deadline_ns: Option<u64>,
    ) -> bool {
        let subject = self.subject();
        let asid = self.asid();
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.jit_tombstone_overlaps(address, 1) {
            return false;
        }
        // A translation fault may recur after the current entry stops. The
        // parallel owner must collect the remaining actual CPUs before any
        // table allocation or leaf publication; no guessed stop is recorded.
        if self.header.execution.running_mask() != 0 {
            return true;
        }
        let index = (address - self.header.base) / PAGE as u64;
        if self.header.pending_protect.is_some() {
            // The stopped owner cannot execute while a permission operation
            // retains its key, invalid descriptors and backing references.
            return true;
        }
        if let Some(pending) = self.header.pending_unmap {
            let root = self.regions[pending.receipt.region]
                .as_ref()
                .unwrap()
                .start();
            if (root + pending.first..root + pending.end).contains(&index) {
                // The pending record retains the exact invalid leaf and
                // its frame pins until the foreground finishes reclamation.
                return true;
            }
        }
        let Some((slot, region)) = self
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, region)| region.as_ref().map(|region| (slot, region)))
            .find(|(_, region)| region.owns(index))
        else {
            return false;
        };
        let offset = index - region.start();
        let protection = if let Some(permissions) = (*self.regions.permissions(slot)).as_ref() {
            let Some(protection) = permissions.at(offset) else {
                return false;
            };
            protection
        } else {
            Protection::ReadWrite
        };
        let source = if let Some(lease) = (*self.regions.backing(slot)) {
            match self.header.backings.page(
                lease,
                subject,
                self.header.mapping_authority,
                offset,
                protection,
            ) {
                Ok(page) => Some(page),
                // EOF, revoked authority and an invalid source never become
                // an anonymous zero page by silently discarding the binding.
                Err(_) => return false,
            }
        } else {
            None
        };
        // SharedMemory has mutable shared semantics. A private file mapping
        // may borrow the immutable source only while it is read-only. The
        // protect path breaks that alias before allowing a private write.
        let shared = source.is_some_and(|page| match page.kind {
            BackingKind::SharedMemory => true,
            BackingKind::FileSnapshot => !protection.writable(),
        });
        let shared_frame = if shared {
            match self.header.backings.shared_frame(source.unwrap()) {
                Ok(frame) => frame,
                Err(_) => return false,
            }
        } else {
            None
        };
        if !protection.readable()
            || (write && !protection.writable())
            || self
                .check_mapping_range(address & !(PAGE as u64 - 1), PAGE as u64)
                .is_err()
        {
            return false;
        }
        // This exclusive view keeps the row stable through the read-only
        // preflight checks. Observe this key during the required usage pass;
        // a separate missing-key search would scan the same sparse pool again.
        let mut previous = None;
        let usage = match self.usage_observing(|row, page, state| {
            if previous.is_none() && row == slot && page == offset {
                previous = Some(*state);
            }
        }) {
            Ok(usage) => usage,
            Err(_) => return false,
        };
        let take_snapshot = if self
            .budget
            .preflight(
                self.budget_subject,
                usage,
                VmUsage {
                    committed_pages: u64::from(
                        shared_frame.is_none()
                            && previous.is_none_or(|state| !state.has_reserved()),
                    ),
                    ..VmUsage::ZERO
                },
            )
            .is_err()
        {
            // An ordinary anonymous first touch may need the last physical
            // grant held by a clean, now-unmapped snapshot offset. Do not
            // bypass other budget failures. Retry through the real fault
            // walker after a bounded release, with fresh usage and authority.
            if source.is_none()
                && previous.is_none()
                && usage.committed_pages == self.budget.limits().committed_pages
                && self
                    .budget
                    .preflight(self.budget_subject, usage, VmUsage::ZERO)
                    .is_ok()
                && self.tables.leaf(space, address) == Ok(0)
            {
                return matches!(
                    with_business_ledger(|ledger| {
                        admit_vm(subject, deadline_ns)?;
                        self.header.backings.reclaim_idle_snapshot(
                            ledger,
                            subject,
                            self.header.owner,
                        )
                    }),
                    Ok(true) | Err(SvcError::Busy)
                );
            }
            // A private upgrade may already own the last clean, immutable
            // copy. Transferring it needs no new data frame. A pruned
            // table path must still pass its ordinary table budget.
            let Some(page) = source
                .filter(|page| page.kind == BackingKind::FileSnapshot && protection.writable())
            else {
                return false;
            };
            if previous.is_some_and(|state| state.has_reserved())
                || self
                    .budget
                    .preflight(self.budget_subject, usage, VmUsage::ZERO)
                    .is_err()
                || !matches!(self.header.backings.shared_frame(page), Ok(Some(_)))
            {
                return false;
            }
            Some(page)
        } else {
            None
        };
        if previous.is_some_and(|state| state.mapping().is_some())
            || self.tables.leaf(space, address) != Ok(0)
        {
            return false;
        }
        // Reserve bounded metadata before requesting a physical frame. A Busy
        // ledger turn leaves no empty row behind; an acquired frame remains
        // recorded through commit failure and owner retirement.
        #[cfg(feature = "v040-cold-anon")]
        let cold = self.header.cold.matches(slot, offset);
        #[cfg(feature = "v040-cold-anon")]
        if cold && (source.is_some() || !previous.is_some_and(|s| s.has_reserved())) {
            return false;
        }
        let defer_anonymous = self.browser_trial() && source.is_none();
        if previous.is_none()
            && self
                .states
                .insert(slot, offset, PageState::default())
                .is_err()
        {
            return false;
        }
        let state = self.states.get_mut(slot, offset).unwrap();
        let result = with_business_ledger(|ledger| {
            let frame = if let Some(page) = take_snapshot {
                self.tables
                    .prepare_range(ledger, &mut self.table_budget, index, 1, 0, || {
                        admit_vm(subject, deadline_ns)
                    })?;
                revalidate_vm_make(subject)?;
                self.header.backings.take_private_snapshot(
                    ledger,
                    page,
                    subject,
                    self.header.owner,
                )?
            } else if let Some(frame) = shared_frame {
                // This alias consumes a sparse mapping and its actual table
                // path, while the object retains its single physical charge.
                self.tables
                    .prepare_range(ledger, &mut self.table_budget, index, 1, 0, || {
                        admit_vm(subject, deadline_ns)
                    })?;
                // Another alias can finish a copy while this row is waiting
                // on the copy window. Retire our unpublished reservation
                // before transferring the row to the canonical frame.
                if let Some(handle) = state.reserved_handle(&self.header.pending_frames)? {
                    let unused = frame_for(ledger, handle);
                    reclaim(ledger, unused)?;
                    state.clear_reserved(&mut self.header.pending_frames);
                    state.reserved_committed = false;
                }
                frame
            } else if let Some(handle) = state.reserved_handle(&self.header.pending_frames)? {
                // An eager or continued reservation already owns its path.
                // A missing table here is an invariant failure, not a new
                // allocation that could break its admitted commitment.
                if level != 0x07 {
                    return Err(SvcError::Conflict);
                }
                frame_for(ledger, handle)
            } else {
                self.header.pending_frames.check(1)?;
                let frames = self.tables.prepare_range(
                    ledger,
                    &mut self.table_budget,
                    index,
                    1,
                    1,
                    || admit_vm(subject, deadline_ns),
                )?;
                let frame = frames[0].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                state.hold_reserved(frame, &mut self.header.pending_frames);
                if defer_anonymous {
                    // The large browser view has already paid for pool/usage
                    // scans and table preparation. Retain its canonical data
                    // reservation without committing or publishing it here.
                    // A retry must observe a fresh L3 walk, either through
                    // the faulting instruction or the stopped JIT owner.
                    return Err(SvcError::Busy);
                }
                frame
            };
            if defer_anonymous {
                // This recorded reservation may outlive the admission gate.
                // Refusal keeps its exact frame for authoritative cleanup.
                admit_vm(subject, deadline_ns)?;
            }
            if shared_frame.is_none() && take_snapshot.is_none() {
                if !state.reserved_committed {
                    commit_frame(ledger, frame).map_err(|error| match error {
                        SvcError::Busy => SvcError::Conflict,
                        other => other,
                    })?;
                    state.reserved_committed = true;
                }
                #[cfg(feature = "v040-cold-anon")]
                if cold {
                    revalidate_vm_make(subject)?;
                    self.header.cold.read(
                        ledger,
                        frame,
                        subject,
                        address & !(PAGE as u64 - 1),
                        asid,
                    )?;
                }
                if let Some(page) = source {
                    if page.kind == BackingKind::FileSnapshot {
                        self.header.backings.fill_snapshot(
                            ledger,
                            page,
                            frame,
                            subject,
                            self.header.owner,
                            asid,
                        )?;
                    }
                    if shared {
                        self.header.backings.install_shared_frame(
                            ledger,
                            page,
                            frame,
                            self.header.owner,
                        )?;
                        // The source now owns this frame even if publication
                        // of an alias is interrupted. Never reclaim it twice.
                        state.clear_reserved(&mut self.header.pending_frames);
                    }
                }
            }
            let mapping = Mapping {
                frame,
                owned: false,
                shared,
                write: protection.writable(),
                execute: false,
                present: true,
            };
            if defer_anonymous {
                revalidate_vm_make(subject)?;
            }
            self.tables
                .with_leaf(ledger, index, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        publish_leaf(entry, mapping, asid)
                    })
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            state.publish_from_pending(mapping, &mut self.header.pending_frames);
            #[cfg(feature = "v040-cold-anon")]
            self.header.cold.finish(slot, offset, true);
            Ok(())
        });
        if !state.has_reserved() && state.mapping().is_none() {
            self.states.remove(slot, offset);
        }
        // Busy leaves the original instruction or owner request to retry.
        // The caller must check residency before claiming the data page.
        matches!(result, Ok(()) | Err(SvcError::Busy))
    }

    /// One bounded retirement turn. Missing CPU completion keeps the whole
    /// root frozen and preserves all frame/table responsibilities for retry.
    pub(super) fn try_retire(&mut self) -> Result<(), Errno> {
        self.try_retire_inner(false)
    }

    /// Linux exit runs under D01, so separate each completed data row, source
    /// frame, owned frame and canonical table reclaim into paid turns. The
    /// existing retirement fence and sparse records retain all retry custody.
    pub(super) fn try_retire_step(&mut self) -> Result<(), Errno> {
        self.try_retire_inner(true)
    }

    fn try_retire_inner(&mut self, bounded: bool) -> Result<(), Errno> {
        if self.header.retired {
            return Ok(());
        }
        self.header.retiring = true;
        #[cfg(feature = "v0303-group-arena-trial")]
        if let Some(key) = self.header.root_retirement_key {
            return self.retire_managed_root(key);
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        self.jit_drain_retirement()?;
        if let Err(error) = self.advance_protect() {
            // A completed permission refusal is recorded for exact replay.
            // It has already released its transition pins; exit may proceed.
            if self.header.pending_protect.is_some() || !matches!(error, Errno::Auth | Errno::Stale)
            {
                return Err(error);
            }
        }
        // Recovery drains existing obligations under its own prepaid budget;
        // an expired user-dispatch deadline must never starve retirement.
        if bounded {
            self.advance_unmap_inner(None, true)?;
        } else {
            self.advance_unmap(None)?;
        }
        let key = if let Some(key) = self.header.retirement_key {
            key
        } else {
            let (key, _) = managed(self.begin_execution_fence())?;
            self.header.retirement_key = Some(key);
            key
        };
        if !self.header.retirement_invalidated {
            managed(with_business_ledger(|ledger| {
                self.validate_leaves()
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                let mut live = [None; MAX_PAGES];
                let limit = if bounded { 1 } else { MAX_PAGES };
                for (n, (slot, page, _)) in self.states.iter().take(limit).enumerate() {
                    live[n] = Some((slot, page));
                }
                // Custody precedes every descriptor break and survives Busy
                // during a later reference release. Never select fresh rows
                // while this batch's old physical obligations remain.
                self.header.retirement_batch = live;
                for (slot, offset) in live.into_iter().flatten() {
                    let state = *self.states.get(slot, offset).unwrap();
                    if let Some(mapping) = state.mapping() {
                        let page = self.regions[slot].unwrap().start() + offset;
                        self.tables
                            .with_leaf(ledger, page, |ledger, entry| {
                                ledger.retain(mapping.frame.handle, Reference::Pin, |pa| {
                                    if pa != mapping.frame.address {
                                        return Err(SvcError::Stale);
                                    }
                                    Ok(())
                                })?;
                                entry.compare_replace(mapping.descriptor()?, 0)
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.states.get_mut(slot, offset).unwrap().retirement_pin = true;
                    }
                }
                publish_breaks();
                self.header
                    .execution
                    .mark_invalidated(key)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                self.header.retirement_invalidated = true;
                Ok(())
            }))?;
            // Validation walks every retained L3 before the descriptor
            // break. Keep this exact fence, batch and pins across the paid
            // yield. Resume at target ACKs before releasing any frame.
            #[cfg(all(feature = "v0303-dynamic-runtime-trial", not(cyxia_business_realtime)))]
            if bounded {
                return Err(Errno::Again);
            }
        }
        self.acknowledge_targets(key, &[None; MAX_PAGES])?;
        if self.header.execution.pending_mask() != 0 {
            return Err(Errno::Again);
        }
        managed(with_business_ledger(|ledger| {
            for (slot, page) in self.header.retirement_batch.into_iter().flatten() {
                if self.states.get(slot, page).is_none() {
                    continue;
                }
                if self
                    .tables
                    .read_leaf(self.regions[slot].unwrap().start() + page)?
                    != 0
                {
                    fatal(BUSINESS_FAULT);
                }
                let region = self.regions[slot].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                Self::drop_page(
                    ledger,
                    &self.tables,
                    &region,
                    page,
                    self.states.get_mut(slot, page).unwrap(),
                    &mut self.header.pending_frames,
                )?;
                #[cfg(feature = "v040-cold-anon")]
                self.header.cold.finish(slot, page, false);
                self.states.remove(slot, page);
                if bounded {
                    // The original batch/fence remains until its no-work
                    // pass. A retry skips this row and cannot release twice.
                    return Err(SvcError::Busy);
                }
            }
            if !self.states.is_empty() {
                let next = self
                    .header
                    .fence_sequence
                    .checked_add(1)
                    .ok_or(SvcError::Capacity)?;
                tlb_requests::finish(self.header.owner_binding, key)?;
                self.header.execution.next_phase(key, next)?;
                self.header.fence_sequence = next;
                self.header.retirement_key = Some(next);
                self.header.retirement_invalidated = false;
                self.header.retirement_batch = [None; MAX_PAGES];
                return Err(SvcError::Busy);
            }
            for slot in 0..REGION_SLOTS {
                if let Some(lease) = (*self.regions.backing(slot)) {
                    self.header
                        .backings
                        .release(lease)
                        .map_err(backing::native)?;
                    *self.regions.backing_mut(slot) = None;
                }
            }
            if bounded {
                self.header
                    .backings
                    .retire_all_step(ledger, self.subject())?;
            } else {
                self.header.backings.retire_all(ledger, self.subject())?;
            }
            for index in 0..MAX_PAGES {
                if let Some(frame) = self.header.owned[index] {
                    reclaim(ledger, frame)?;
                    self.header.owned[index] = None;
                    if bounded {
                        return Err(SvcError::Busy);
                    }
                }
            }
            if bounded {
                self.tables.retire_step(ledger, &mut self.table_budget)?;
            } else {
                self.tables.retire(ledger, &mut self.table_budget)?;
            }
            for region in self.regions.iter_mut().flatten() {
                *region = region.retired();
            }
            #[cfg(feature = "v0303-group-arena-trial")]
            if let Some(root) = self.root_lease.as_mut() {
                // Dynamic-page ACKs happened before the image/stack unlink.
                // Keep entry closed and require a separate, strictly newer
                // target-owned TLB phase for those later descriptor breaks.
                let next = self
                    .header
                    .fence_sequence
                    .checked_add(1)
                    .ok_or(SvcError::Capacity)?;
                root.unlink_root(
                    ledger,
                    self.header.owner_binding,
                    &self.header.execution,
                    key,
                )?;
                tlb_requests::finish(self.header.owner_binding, key)?;
                self.header.execution.next_phase(key, next)?;
                self.header.fence_sequence = next;
                self.header.retirement_key = Some(next);
                self.header.root_retirement_key = Some(next);
                publish_breaks();
                self.header.execution.mark_invalidated(next)?;
                return Err(SvcError::Busy);
            }
            self.finish_execution_fence(key)?;
            self.header.retirement_key = None;
            #[cfg(feature = "v0303-group-parallel-trial")]
            {
                self.header.pending_vm_stop = None;
            }
            #[cfg(feature = "v0303-browser-profile")]
            self.header.placement_rng.close();
            self.header.retired = true;
            #[cfg(feature = "v0303-native-owner-trial")]
            self.jit_observe_retired();
            Ok(())
        }))
    }

    #[cfg(feature = "v0303-group-arena-trial")]
    fn retire_managed_root(&mut self, key: u64) -> Result<(), Errno> {
        if self.header.retirement_key != Some(key) {
            return Err(Errno::Stale);
        }
        self.acknowledge_targets(key, &[None; MAX_PAGES])?;
        if self.header.execution.pending_mask() != 0 {
            return Err(Errno::Again);
        }
        let complete = managed(with_business_ledger(|ledger| {
            self.root_lease
                .as_mut()
                .ok_or(SvcError::Stale)?
                .reclaim_step(
                    ledger,
                    self.header.owner_binding,
                    key,
                    &self.header.execution,
                )
        }))?;
        if !complete {
            return Err(Errno::Again);
        }
        managed(self.finish_execution_fence(key))?;
        self.header.retirement_key = None;
        self.header.root_retirement_key = None;
        #[cfg(feature = "v0303-group-parallel-trial")]
        {
            self.header.pending_vm_stop = None;
        }
        self.header.retired = true;
        #[cfg(feature = "v0303-native-owner-trial")]
        self.jit_observe_retired();
        Ok(())
    }

    pub(super) fn retire(&mut self) {
        loop {
            match self.try_retire() {
                Ok(()) => return,
                Err(Errno::Again) => poll_later(),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
    }

    /// The boot grant commits owned frames before the first user instruction.
    /// They remain on the parent's ledger even if none has ever been mapped.
    /// Only that intact, unmapped supply may be present alongside a fixed
    /// image and stack. Dynamic pages, backing leases and pending VM work
    /// must still exclude a fixed-only fork.
    #[cfg(all(cyxia_linux_process, feature = "v0303-native-owner-trial"))]
    pub(super) fn fixed_fork_ready(&self) -> bool {
        self.live()
            && !self.header.retiring
            && !self.header.retired
            && self.header.execution_stop.is_none()
            && !self.header.owned_mapped
            && self.header.owned.iter().flatten().count() == self.header.page_count
            && self.linux_retirement_usage() == (self.header.page_count as u64, 0)
    }

    #[cfg(cyxia_linux_process)]
    pub(super) fn linux_retirement_usage(&self) -> (u64, u64) {
        let tables = self
            .table_budget
            .account(self.subject())
            .and_then(|account| self.table_budget.snapshot(account))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let physical = self.states.iter().count() as u64
            + self.header.owned.iter().flatten().count() as u64
            + u64::from(tables.dynamic)
            + u64::from(self.header.pending_unmap.is_some())
            + u64::from(self.header.pending_protect.is_some())
            + self.header.backings.custody_count() as u64
            + self.regions.backings().flatten().count() as u64
            + u64::from(self.header.retirement_key.is_some());
        #[cfg(feature = "v0303-group-parallel-trial")]
        let physical = physical + u64::from(self.header.pending_vm_stop.is_some());
        (physical, self.active_pages())
    }
}
