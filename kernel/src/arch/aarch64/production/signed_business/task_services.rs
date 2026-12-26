//! The authenticated signed group owns its task/VM registries. The boot
//! grant selects a worker. Explicit owner registration controls VM custody.
use super::*;
use crate::machine::copy_window;
use cyxia_kernel_core::{
    control_plane::{
        control_rpc_v1::Error as Errno, d02_owner_v0199 as d02, dispatch::AdmissionGate,
    },
    security::{
        memory::checked_user_span, startup_catalog_v0199::TASK_SERVICES_BYTES,
        syscall_v3::decode_aarch64_authorized_svc_v3,
    },
};

#[path = "task_services/child_admission.rs"]
mod child_admission;
#[cfg(cyxia_linux_process)]
#[path = "task_services/linux_process.rs"]
mod linux_process;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_services/native_runtime.rs"]
pub(super) mod native_runtime;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_services/application_observation.rs"]
mod application_observation;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_services/native_owner.rs"]
mod native_owner;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "task_services/dynamic_runtime.rs"]
mod dynamic_runtime;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "task_services/dynamic_image.rs"]
mod dynamic_image;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_services/stop_requests.rs"]
pub(super) mod stop_requests;
#[cfg(feature = "v0303-group-parallel-trial")]
#[path = "task_services/group_custody.rs"]
mod group_custody;
#[cfg(feature = "v0303-group-parallel-trial")]
#[path = "task_services/parallel.rs"]
pub(super) mod parallel;
#[path = "task_services/root_provenance.rs"]
mod root_provenance;
use root_provenance::RootProvenance;
#[cfg(feature = "v0303-group-arena-trial")]
#[path = "task_services/runtime_registry.rs"]
mod runtime_registry;
#[cfg(feature = "v0303-group-arena-trial")]
#[path = "task_services/managed_roots.rs"]
mod managed_roots;
#[path = "task_services/owner_context.rs"]
pub(super) mod owner_context;
#[path = "task_services/tlb_requests.rs"]
pub(super) mod tlb_requests;
#[cfg(feature = "v0303-browser-profile")]
#[path = "task_services/browser_profile.rs"]
pub(super) mod browser_profile;
#[path = "task_vm.rs"]
mod vm;

#[cfg(feature = "v0303-browser-profile")]
const BROWSER_PLACEMENT_BYTES: usize = browser_profile::METADATA_BYTES;
#[cfg(not(feature = "v0303-browser-profile"))]
const BROWSER_PLACEMENT_BYTES: usize = 0;
pub(in super::super) const BBM_PROTECTED_BYTES: usize = vm::BBM_PROTECTED_BYTES;
pub(in super::super) const LOCK_TICKET_PROTECTED_BYTES: usize = vm::LOCK_TICKET_PROTECTED_BYTES;
pub(in super::super) const OWNER_CONTEXT_METADATA_BYTES: usize = owner_context::METADATA_BYTES
    + tlb_requests::METADATA_BYTES
    + vm::METADATA_BYTES
    + BROWSER_PLACEMENT_BYTES
    + core::mem::size_of::<d02::Owner>()
    + 2 * TRACKED_CPUS * core::mem::size_of::<AtomicU64>()
    + NATIVE_OWNER_METADATA_BYTES;
#[cfg(feature = "v0303-native-owner-trial")]
const NATIVE_OWNER_METADATA_BYTES: usize = native_runtime::METADATA_BYTES + native_owner::METADATA_BYTES + vm::jit::METADATA_BYTES + stop_requests::METADATA_BYTES + core::mem::size_of::<AtomicU64>() + PARALLEL_METADATA_BYTES + DYNAMIC_METADATA_BYTES + application_observation::METADATA_BYTES;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
const DYNAMIC_METADATA_BYTES: usize = dynamic_runtime::METADATA_BYTES
    + file_owner::client_read::DYNAMIC_METADATA_BYTES;
#[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
const DYNAMIC_METADATA_BYTES: usize = 0;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) fn stage_dynamic_entropy(epoch: u64, bytes: &[u8; 272]) -> Result<(), Error> {
    dynamic_runtime::stage_entropy(epoch, bytes)
}
#[cfg(feature = "v0303-group-parallel-trial")]
const PARALLEL_METADATA_BYTES: usize = parallel::METADATA_BYTES;
#[cfg(not(feature = "v0303-group-parallel-trial"))]
const PARALLEL_METADATA_BYTES: usize = 0;
#[cfg(not(feature = "v0303-native-owner-trial"))]
const NATIVE_OWNER_METADATA_BYTES: usize = 0;
// A structural check only. qualify() authenticates the complete grant before
// using it; signed_business::prepare rechecks live worker eligibility. Keep
// malformed inputs buildable so the boot verifier can reject them normally.
const GROUP_SLOT: Option<usize> = super::super::service_placement::task_slot(
    GRANTS,
    unified_slots::RECORD_MASK,
    cfg!(feature = "v0303-group-parallel-trial"),
    #[cfg(cyxia_file_owner_package)]
    Some(file_owner::CPU),
    #[cfg(not(cyxia_file_owner_package))]
    None,
);
// Zero is an unpublishable sentinel for this worker-only profile.
pub(in super::super) const GROUP_CPU: usize = match GROUP_SLOT {
    Some(slot) => slot,
    None => 0,
};
pub(super) const CHILD_ASID: u8 = 0xB4;
const OWNER_ASID: u8 = match unified_slots::asid(GROUP_CPU) {
    Some(asid) => asid,
    None => 0,
};
pub(super) const CHILD_ID: u64 = BUSINESS_THREAD_ID_BASE + 0x20;
// Arena processes retain their own independently bounded namespace.
// A thread reuses physical storage only, never a retired boot-local TID.
#[cfg(feature = "v0303-native-owner-trial")]
pub(super) const THREAD_LIFETIMES: u64 =
    cyxia_kernel_core::security::startup_catalog_v0199::native_owner::SAME_ROOT_THREAD_LIFETIMES;
#[cfg(feature = "v0303-native-owner-trial")]
const _: () = assert!(
    CHILD_ID + THREAD_LIFETIMES == cyxia_kernel_core::control_plane::cpu0_v0199::NETWORK_WORKER_THREAD_ID
);
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) const CHILD_LIFETIMES: u64 =
    cyxia_kernel_core::security::startup_catalog_v0199::native_owner::NATIVE_LIFECYCLE_LIMITS
        .child_identities_per_group_boot;
#[cfg(feature = "v0303-native-owner-trial")]
static NATIVE_CHILD_ID: AtomicU64 = AtomicU64::new(0);
// These protected slots name the signed owner's SPAWN_GROUP/bit 0 grant,
// its child's TASK/QUERY+JOIN grant, and its own rights-zero page set.
const SPAWN_SLOT: u32 = 0x400;
const TASK_SLOT: u32 = 0x401;
const OWNED_PAGE_SLOT: u32 = 0x402;
const BOOTSTRAP_BYTES: usize = 40;
const TASK_INFO_BYTES: usize = 48;
const SPAWN_HEADER_BYTES: usize = 32;
const MAX_ARGS_BYTES: usize = 256;
const GRANTS: &[u8; TASK_SERVICES_BYTES] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-task-services.bin"
));
const GRANT_SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-task-services.sig"
));

#[derive(Clone, Copy)]
pub(super) struct Grant {
    group_id: u32,
    package_id: u64,
    pub(super) child_budget_ns: u64,
    owned_pages: u16,
    vm_pages: u16,
    #[cfg(feature = "v0303-native-owner-trial")]
    owner_runtime: cyxia_kernel_core::security::startup_catalog_v0199::VerifiedNativeOwnerRuntime,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    dynamic: Option<cyxia_kernel_core::security::dynamic_runtime::VerifiedRuntimeBundle>,
}

pub(super) fn qualify(
    config: &VerifiedOfflineConfig<'_>,
    digest: [u8; 32],
) -> Result<Grant, Error> {
    startup_catalog::qualify_business_task_services(config, digest, GRANTS, GRANT_SIGNATURE)
        .map_err(|_| Error::Denied)?;
    let group_id = u32::from_le_bytes(GRANTS[..4].try_into().unwrap());
    let package_id = word(GRANTS, 8);
    let child_budget_ns = word(GRANTS, 16);
    let owned_pages = u16::from_le_bytes(GRANTS[26..28].try_into().unwrap());
    let vm_pages = u32::from_le_bytes(GRANTS[28..32].try_into().unwrap());
    if u64::from(group_id) <= CHILD_ID
        || package_id == 0
        || GRANTS[4..8] != [0; 4]
        || GROUP_SLOT.is_none()
        || OWNER_ASID == 0
        || !(MAX_SLICE_NS..=CPU_BUDGET_NS - MAX_SLICE_NS).contains(&child_budget_ns)
        || !(1..=vm::SPARSE_PAGE_SLOTS as u32).contains(&vm_pages)
        || !(1..=vm_pages.min(vm::MAX_PAGES as u32)).contains(&u32::from(owned_pages))
    {
        return Err(Error::Invalid);
    }
    Ok(Grant {
        group_id,
        package_id,
        child_budget_ns,
        owned_pages,
        vm_pages: vm_pages as u16,
        #[cfg(feature = "v0303-native-owner-trial")]
        owner_runtime: startup_catalog::qualify_native_owner_runtime(
            config,
            startup_catalog::qualify_linux_package(config, digest, LINUX_SIGNATURE)
                .map_err(|_| Error::Denied)?,
            LINUX_PACKAGE,
        ).map_err(|_| Error::Denied)?,
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        dynamic: None,
    })
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn selector(epoch: u64, slot: u32) -> u64 {
    (epoch << 32) | u64::from(slot)
}

fn check_selector(cap: u64, epoch: u64, slot: u32) -> Result<(), Errno> {
    if cap as u32 != slot {
        return Err(Errno::Auth);
    }
    if cap >> 32 != epoch {
        return Err(Errno::Stale);
    }
    Ok(())
}

impl Grant {
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub(super) fn qualify_dynamic(&mut self, config: &VerifiedOfflineConfig<'_>) -> Result<(), Error> {
        let bundle = startup_catalog::qualify_dynamic_runtime(config, self.owner_runtime)
            .map_err(|_| Error::Denied)?;
        // Browser trials authorize immutable FILE descriptors. They never enlarge
        // the native owner's inherited pipe table or the signed VM grant.
        let envelope = if cfg!(feature = "v0303-browser-runtime-trial") {
            bundle.is_active_browser_trial() && bundle.vm_page_budget() == u32::from(self.vm_pages)
        } else {
            bundle.version() == 1 && bundle.vm_page_budget() == 1024
                && u32::from(self.vm_pages) == 1024 && bundle.fd_budget() == 16
        };
        if !envelope || bundle.max_read_bytes() != cyxia_kernel_core::security::dynamic_runtime::ACTIVE_READ_BYTES
            || bundle.max_output_bytes() != 256 || self.dynamic.is_some() {
            return Err(Error::Denied);
        }
        self.dynamic = Some(bundle);
        Ok(())
    }

    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    pub(super) fn dynamic_profile(self) -> Result<cyxia_kernel_core::security::dynamic_runtime::VerifiedRuntimeBundle, Error> {
        self.dynamic.ok_or(Error::Denied)
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn native_owner_profile(self) -> cyxia_kernel_core::security::startup_catalog_v0199::VerifiedNativeOwnerRuntime {
        self.owner_runtime
    }

    pub(super) fn group(self, epoch: u64) -> ObjectKey {
        ObjectKey {
            id: u64::from(self.group_id),
            generation: epoch,
        }
    }

    pub(super) fn bootstrap(self, epoch: u64) -> Result<[u8; BOOTSTRAP_BYTES], Error> {
        if !(1..=u64::from(u32::MAX)).contains(&epoch) {
            return Err(Error::Exhausted);
        }
        let mut out = [0; BOOTSTRAP_BYTES];
        out[..8].copy_from_slice(b"CYXTASK1");
        out[8..12].copy_from_slice(&self.group_id.to_le_bytes());
        out[12..14].copy_from_slice(&self.owned_pages.to_le_bytes());
        out[14..16].copy_from_slice(&self.vm_pages.to_le_bytes());
        out[16..24].copy_from_slice(&self.package_id.to_le_bytes());
        out[24..32].copy_from_slice(&selector(epoch, SPAWN_SLOT).to_le_bytes());
        out[32..40].copy_from_slice(&selector(epoch, OWNED_PAGE_SLOT).to_le_bytes());
        Ok(out)
    }
}

#[derive(Clone, Copy)]
struct Space {
    actor: Identity,
    backing: *mut Backing,
    layout: Layout,
    asid: u8,
    // A child has no token until its complete five-page set is sealed.
    tables: Option<RootProvenance>,
}

impl Space {
    fn root(self) -> u64 {
        if let Some(tables) = self.tables { return tables.address(); }
        pa(self
            .backing
            .wrapping_byte_add(core::mem::offset_of!(Backing, root))
            .cast())
        .0
    }

    fn fragment(
        self,
        vm: Option<&vm::Vm>,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        let virtual_page = address & !(PAGE as u64 - 1);
        let offset = address - virtual_page;
        let stack_base = self.layout.stack_top - ROLE_STACK_BYTES as u64;
        if let Some(vm) = vm.filter(|vm| vm.contains(virtual_page)) {
            return vm.fragment(self, address, count, write);
        }
        #[cfg(feature = "v0303-group-arena-trial")]
        if let Some(RootProvenance::Managed(root)) = self.tables {
            return root.fragment(self, address, count, write);
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        if virtual_page == self.layout.image + IMAGE_BYTES as u64 {
            checked_user_span(address, count, virtual_page, virtual_page + PAGE as u64).map_err(|_| Errno::Fault)?;
            let entry = self.leaf(virtual_page, unsafe { addr_of!((*self.backing).image_middle) },
                unsafe { addr_of!((*self.backing).image_leaf) })?;
            let owned = pa(unsafe { addr_of!((*self.backing).sigreturn).cast::<u8>() });
            let physical = mmu::checked_user_leaf_span(entry, owned, offset, count, write).map_err(|_| Errno::Fault)?;
            return Ok(Fragment { physical: physical.0, managed: None });
        }
        let (base, bytes, middle, leaf, backing) = if virtual_page < stack_base {
            (
                self.layout.image,
                IMAGE_BYTES,
                unsafe { addr_of!((*self.backing).image_middle) },
                unsafe { addr_of!((*self.backing).image_leaf) },
                unsafe { addr_of!((*self.backing).image).cast::<u8>() },
            )
        } else {
            (
                stack_base,
                ROLE_STACK_BYTES,
                unsafe { addr_of!((*self.backing).stack_middle) },
                unsafe { addr_of!((*self.backing).stack_leaf) },
                unsafe { addr_of!((*self.backing).stack).cast::<u8>() },
            )
        };
        checked_user_span(address, count, base, base + bytes as u64).map_err(|_| Errno::Fault)?;
        let entry = self.leaf(virtual_page, middle, leaf)?;
        let owned = pa(backing.wrapping_add((virtual_page - base) as usize));
        let physical = mmu::checked_user_leaf_span(entry, owned, offset, count, write)
            .map_err(|_| Errno::Fault)?;
        Ok(Fragment {
            physical: physical.0,
            managed: None,
        })
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn sigreturn_vdso(self) -> Result<cyxia_posix::signal::vdso_trampoline::SigreturnVdso, Errno> {
        #[cfg(feature = "v0303-group-arena-trial")]
        if let Some(RootProvenance::Managed(root)) = self.tables { return root.sigreturn_vdso(self); }
        let base = self.layout.image.checked_add(IMAGE_BYTES as u64).ok_or(Errno::Fault)?;
        let entry = self.leaf(base, unsafe { addr_of!((*self.backing).image_middle) },
            unsafe { addr_of!((*self.backing).image_leaf) })?;
        let physical = pa(unsafe { addr_of!((*self.backing).sigreturn).cast::<u8>() });
        if entry != mmu::encode_user_leaf(physical, false, true).map_err(|_| Errno::Fault)? {
            return Err(Errno::Fault);
        }
        // The existing immutable root seal authenticates Backing and this
        // physical page; install_page sealed all aliases before publication.
        cyxia_posix::signal::vdso_image::at(base).map_err(|_| Errno::Fault)
    }

    fn leaf(self, address: u64, middle: *const Page, leaf: *const Page) -> Result<u64, Errno> {
        // SAFETY: both tables and the root are pinned and exclusively curated
        // by this owner. Their direct aliases contain page-table descriptors.
        let (upper, lower, entry) = unsafe {
            (
                addr_of!((*self.backing).root.0)
                    .cast::<u64>()
                    .add((address >> 30 & 511) as usize)
                    .read_volatile(),
                addr_of!((*middle).0)
                    .cast::<u64>()
                    .add((address >> 21 & 511) as usize)
                    .read_volatile(),
                addr_of!((*leaf).0)
                    .cast::<u64>()
                    .add((address >> 12 & 511) as usize)
                    .read_volatile(),
            )
        };
        if upper != (pa(middle.cast()).0 | 3) || lower != (pa(leaf.cast()).0 | 3) {
            return Err(Errno::Fault);
        }
        Ok(entry)
    }
}

struct Fragment {
    physical: u64,
    managed: Option<cyxia_kernel_core::frame_meta_v0199::Handle>,
}

fn visit_span(
    space: Space,
    vm: Option<&vm::Vm>,
    address: u64,
    count: u64,
    write: bool,
    mut visit: impl FnMut(Fragment, usize, usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let n = usize::try_from(count).map_err(|_| Errno::Fault)?;
    if n == 0 || n > IMAGE_BYTES.max(ROLE_STACK_BYTES) || address.checked_add(count).is_none() {
        return Err(Errno::Fault);
    }
    let mut done = 0;
    while done < n {
        let at = address + done as u64;
        let count = (n - done).min(PAGE - (at as usize & (PAGE - 1)));
        visit(space.fragment(vm, at, count, write)?, done, count)?;
        done += count;
    }
    Ok(())
}

fn copy_in(space: Space, vm: &vm::Vm, address: u64, out: &mut [u8]) -> Result<(), Errno> {
    visit_span(
        space,
        Some(vm),
        address,
        out.len() as u64,
        false,
        |fragment, start, len| {
            vm::pinned(fragment, |pa| {
                // SAFETY: root, owner and the exact leaf were checked, and this
                // stopped root cannot change mappings until the window is closed.
                unsafe {
                    copy_window::copy_in(pa, space.actor, space.asid, &mut out[start..start + len])
                }
            })
        },
    )
}

fn copy_out(space: Space, vm: Option<&vm::Vm>, address: u64, bytes: &[u8]) -> Result<(), Errno> {
    copy_out_tracked(space, vm, address, bytes, || ())
}

// Resolving a managed mapping or acquiring the first pin can defer without
// touching the destination. Mark publication only at the actual copy boundary.
fn copy_out_tracked(
    space: Space, vm: Option<&vm::Vm>, address: u64, bytes: &[u8],
    mut publishing: impl FnMut(),
) -> Result<(), Errno> {
    visit_span(
        space,
        vm,
        address,
        bytes.len() as u64,
        true,
        |fragment, start, len| {
            let exact = vm::pinned(fragment, |pa| {
                publishing();
                // SAFETY: same exclusive custody as copy_in, with an actual RW leaf.
                unsafe {
                    copy_window::copy_out_and_check(
                        pa,
                        space.actor,
                        space.asid,
                        &bytes[start..start + len],
                    )
                }
            })?;
            if exact { Ok(()) } else { Err(Errno::Fault) }
        },
    )
}

// Immutable pool access validates the exact namespace without constructing a
// mutable projection from a shared reference.
fn visit_pool_span(
    space: Space, pool: &vm::VmPool, key: vm::AddressSpaceKey,
    address: u64, count: u64, write: bool,
    mut visit: impl FnMut(Fragment, usize, usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let n = usize::try_from(count).map_err(|_| Errno::Fault)?;
    if n == 0 || n > IMAGE_BYTES.max(ROLE_STACK_BYTES) || address.checked_add(count).is_none() {
        return Err(Errno::Fault);
    }
    let mut done = 0;
    while done < n {
        let at = address + done as u64;
        let count = (n - done).min(PAGE - (at as usize & (PAGE - 1)));
        visit(pool.fragment(key, space, at, count, write)?, done, count)?;
        done += count;
    }
    Ok(())
}

fn copy_in_pool(space: Space, pool: &vm::VmPool, key: vm::AddressSpaceKey,
    address: u64, out: &mut [u8]) -> Result<(), Errno> {
    visit_pool_span(space, pool, key, address, out.len() as u64, false, |fragment, start, len| {
        vm::pinned(fragment, |pa| {
            // SAFETY: exact root/leaf and the pinned storage were checked.
            unsafe { copy_window::copy_in(pa, space.actor, space.asid, &mut out[start..start+len]) }
        })
    })
}

fn copy_out_pool(space: Space, pool: &vm::VmPool, key: vm::AddressSpaceKey,
    address: u64, bytes: &[u8]) -> Result<(), Errno> {
    visit_pool_span(space, pool, key, address, bytes.len() as u64, true, |fragment, start, len| {
        let exact = vm::pinned(fragment, |pa| {
            // SAFETY: exact writable leaf and pinned storage remain checked.
            unsafe { copy_window::copy_out_and_check(pa, space.actor, space.asid, &bytes[start..start+len]) }
        })?;
        if exact { Ok(()) } else { Err(Errno::Fault) }
    })
}

#[derive(Clone, Copy)]
struct ChildReceipt {
    request_id: u64,
    digest: [u8; 32],
    terminal: Option<(i32, u64)>,
}

#[derive(Clone, Copy)]
struct Join {
    child: ObjectKey,
    request_id: u64,
    cap: u64,
    generation: u64,
    deadline_ns: u64,
    reply: u64,
    capacity: u64,
    ready: bool,
}

pub(super) struct Group {
    #[cfg(feature = "v0303-native-owner-trial")]
    native_owner: native_owner::State,
    grant: Grant,
    owner: Space,
    child: Space,
    child_context: user::Context,
    child_sleep: Option<u64>,
    child_entered: bool,
    receipt: Option<ChildReceipt>,
    pending: Option<d02::Request>,
    last_spawn_id: u64,
    join: Option<Join>,
    vm: vm::VmPool,
    registration: owner_context::Registration,
    owner_context: *mut user::Context,
    foreground: Option<owner_context::Activation>,
    #[cfg(feature = "v0303-group-parallel-trial")]
    parallel_faults: [Option<u64>; parallel::CONTEXT_SLOTS],
    #[cfg(cyxia_linux_process)]
    linux: linux_process::Process,
    #[cfg(feature = "v0303-native-owner-trial")]
    runtime: &'static mut native_runtime::State,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    dynamic: &'static mut dynamic_runtime::State,
}

#[unsafe(link_section = ".bss.sec_n")]
pub(super) static mut CHILD_BACKING: Backing = Backing::ZERO;
static mut GROUP: core::mem::MaybeUninit<Group> = core::mem::MaybeUninit::uninit();
static mut D02: d02::Owner = d02::Owner::with_profile(d02::D02Profile::for_capacity(
    cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
));
static GROUP_PREPARED: AtomicBool = AtomicBool::new(false);
static GROUP_READY: AtomicU64 = AtomicU64::new(0);
static GROUP_TAKEN: AtomicBool = AtomicBool::new(false);
static VM_ADMISSION: AdmissionGate = AdmissionGate::new();

pub(super) fn open_vm_admission(epoch: u64) -> Result<(), Error> {
    VM_ADMISSION.open(epoch)
}

pub(super) fn fence_vm_admission() {
    VM_ADMISSION.close();
}

/// The signed D02 task-group identity for `epoch`.
///
/// Derived only from the immutable signed task-services grant, and only after
/// that grant's group has been staged for this boot epoch. Reading this does
/// not borrow the D02 owner state; callers must still prove the live
/// registration (owner version and scheduler group generation) at the use
/// point.
pub(in super::super) fn d02_target(epoch: u64) -> Result<Identity, Error> {
    if epoch == 0 || !prepared(epoch) {
        return Err(Error::NotReady);
    }
    let id = u64::from(u32::from_le_bytes(GRANTS[..4].try_into().unwrap()));
    // Same bound `qualify` enforces on the signed grant.
    if id <= CHILD_ID {
        return Err(Error::Denied);
    }
    Ok(Identity {
        id,
        generation: epoch,
    })
}

/// The existing scheduler gate serializes every live D02 access, including
/// the shutdown steps after scheduler removal. This never borrows Group,
/// enters EL0, waits for a worker, or acquires a second scheduler gate.
/// A closing group still owns accepted work and must be able to report it.
pub(in super::super) fn with_d02<T>(
    epoch: u64,
    group: Identity,
    access: impl FnOnce(&mut d02::Owner, &Scheduler) -> Result<T, Error>,
) -> Result<T, Error> {
    if cpu::registered_slot() != Some(0) || group != d02_target(epoch)? {
        return Err(Error::Denied);
    }
    try_scheduler(|scheduler| {
        if !is_staged_epoch(epoch) && PUBLISHED.load(Ordering::Acquire) != epoch {
            return Err(Error::Stale);
        }
        // SAFETY: preparation finished before GROUP_READY. The scheduler
        // gate excludes construction, exit, cancellation and receipt ACKs.
        // The callback cannot retain either reference past gate release.
        access(unsafe { &mut *addr_of_mut!(D02) }, scheduler)
    })
    .ok_or(Error::Busy)?
}

fn admit_vm(holder: Identity, deadline_ns: Option<u64>) -> Result<(), SvcError> {
    if deadline_ns.is_some_and(|deadline| now_ns() >= deadline) {
        return Err(SvcError::Busy);
    }
    if recovery::audit_degraded() {
        return Err(SvcError::Unauthorized);
    }
    revalidate_vm_make(holder)
}

/// Revalidate the same protected owner at the make linearization point.
/// No new receipt or resource is admitted here: the caller already holds its
/// recorded operation, frame and transition gates. The RMW orders publication
/// against the VM admission fence, including before the global epoch closes.
fn revalidate_vm_make(holder: Identity) -> Result<(), SvcError> {
    let (_, _, epoch) = owner_context::authorize(holder)?;
    VM_ADMISSION.try_admit(epoch).map_err(|error| match error {
        Error::Stale => SvcError::Stale,
        _ => SvcError::Unauthorized,
    })
}

pub(super) fn prepare(
    policy: &ConfirmedBootPolicy<'_>,
    grant: Grant,
    root_layout: Layout,
    storage: *mut Backing,
    tables: fixed_tables::Root,
    owner_context: *mut user::Context,
    #[cfg(cyxia_linux_process)]
    linux_package: cyxia_kernel_core::security::startup_catalog_v0199::VerifiedLinuxPackage,
) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0 || GROUP_PREPARED.load(Ordering::Acquire) || owner_context.is_null() {
        return Err(Error::Denied);
    }
    let (image, stack_top) = root_layout.child.ok_or(Error::Denied)?;
    let owner_key = thread(GROUP_CPU, epoch);
    let owner = Space {
        actor: Identity {
            id: owner_key.id,
            generation: epoch,
        },
        backing: storage,
        layout: root_layout,
        asid: OWNER_ASID,
        tables: Some(tables.into()),
    };
    let child = Space {
        actor: Identity {
            id: CHILD_ID,
            generation: epoch,
        },
        backing: addr_of_mut!(CHILD_BACKING),
        layout: Layout {
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            image,
            #[cfg(feature = "v0303-native-owner-trial")]
            image: root_layout.image,
            #[cfg(not(feature = "v0303-native-owner-trial"))]
            stack_top,
            #[cfg(feature = "v0303-native-owner-trial")]
            stack_top: root_layout.stack_top,
            child: None,
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            anonymous: None,
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            anonymous: root_layout.anonymous,
            #[cfg(cyxia_file_owner_package)]
            file_owner: None,
        },
        asid: CHILD_ASID,
        tables: None,
    };
    // SAFETY: CPU0 is the only writer until the shared epoch opens. Setup
    // records carry no in-flight requests until then.
    unsafe {
        let d02 = &mut *addr_of_mut!(D02);
        d02.bind(epoch, epoch, || Ok(()))?;
        d02.register_group(
            Identity {
                id: u64::from(grant.group_id),
                generation: epoch,
            },
            || Ok(()),
        )?;
    }
    #[cfg(cyxia_linux_process)]
    let linux = linux_process::Process::new(linux_package, owner)?;
    let registration = owner_context::register(
        owner,
        cyxia_kernel_core::frame_meta_v0199::Owner {
            // The signed group registry ID is the frame owner; it is not the
            // process's truncated ID or the hardware execution CPU.
            slot: grant.group_id,
            generation: epoch,
        },
        epoch,
    )
    .map_err(|_| Error::Denied)?;
    let group_storage = addr_of_mut!(GROUP).cast::<Group>();
    // Initialize the single charged pool in its final unpublished storage.
    let vm = {
        let storage = unsafe {
            &mut *addr_of_mut!((*group_storage).vm).cast::<core::mem::MaybeUninit<vm::VmPool>>()
        };
        vm::VmPool::prepare_in_place(storage, owner, grant, epoch).map_err(|_| Error::Denied)?
    };
    let root_key = vm.root_key();
    vm.set_registration(root_key, registration).map_err(|_| Error::Denied)?;
    #[cfg(feature = "v0303-group-arena-trial")]
    vm.bind_group_policy(grant.owner_runtime.group_policy().ok_or(Error::Denied)?.vm_quota())
        .map_err(|_| Error::Denied)?;
    #[cfg(all(cyxia_linux_process, not(feature = "v0303-dynamic-runtime-trial")))]
    #[cfg(feature = "v0303-native-owner-trial")]
    let import_fixture_backings = !grant.owner_runtime.allows_linux_fork()
        && !grant.owner_runtime.allows_linux_vfork();
    #[cfg(all(cyxia_linux_process, not(feature = "v0303-native-owner-trial")))]
    let import_fixture_backings = true;
    #[cfg(all(cyxia_linux_process, not(feature = "v0303-dynamic-runtime-trial")))]
    if import_fixture_backings {
        // The static Linux derivation profile owns its real pipe FD table.
        // Never inject the VM fixture's synthetic FD3/FD4 into that profile.
        // Only this already-authenticated package is exposed as immutable
        // non-executable file bytes. Private writes allocate private copies.
        // These IDs and FD3/FD4 belong to this bounded fixture; they allocate
        // no new native ABI, wire/media encoding or file-service authority.
        let imported = vm.with_space(root_key, |vm| Ok(vm
            .import_trial_snapshot(
                3,
                Identity {
                    id: 0x564d_0003,
                    generation: owner.actor.generation,
                },
                owner.actor,
                LINUX_PACKAGE,
                true,
            )
            .and_then(|()| {
                vm.import_trial_shared(
                    4,
                    Identity {
                        id: 0x564d_0004,
                        generation: owner.actor.generation,
                    },
                    if cfg!(feature = "v0303-native-ipc-trial") { 1 } else { 2 },
                    true,
                )
            }))).and_then(|result| result.map_err(|_| Errno::Fault));
        if imported.is_err() {
            vm.with_space(root_key, |vm| { vm.retire(); Ok(()) })
                .map_err(|_| Error::Denied)?;
            return Err(Error::Denied);
        }
    }
    #[cfg(feature = "v0303-native-owner-trial")]
    let runtime = match native_runtime::prepare(grant.owner_runtime, owner,
        #[cfg(feature = "v0303-group-arena-trial")] root_key) {
        Ok(runtime) => runtime,
        Err(error) => {
            // The VM already owns real frames, even though the Group has
            // never been published. Discharge them before abandoning startup.
            vm.with_space(root_key, |vm| { vm.retire(); Ok(()) })
                .map_err(|_| Error::Denied)?;
            return Err(error);
        }
    };
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let dynamic = dynamic_runtime::prepare(grant.dynamic_profile()?, owner)?;
    // SAFETY: the Vm field is fully initialized above and no reference to the
    // enclosing Group exists. Initialize every remaining field in the same
    // charged static storage; publication follows the final write.
    unsafe {
        #[cfg(feature = "v0303-native-owner-trial")]
        addr_of_mut!((*group_storage).native_owner).write(native_owner::State::new());
        addr_of_mut!((*group_storage).grant).write(grant);
        addr_of_mut!((*group_storage).owner).write(owner);
        addr_of_mut!((*group_storage).child).write(child);
        addr_of_mut!((*group_storage).child_context).write(user::Context::empty());
        addr_of_mut!((*group_storage).child_sleep).write(None);
        addr_of_mut!((*group_storage).child_entered).write(false);
        addr_of_mut!((*group_storage).receipt).write(None);
        addr_of_mut!((*group_storage).pending).write(None);
        addr_of_mut!((*group_storage).last_spawn_id).write(0);
        addr_of_mut!((*group_storage).join).write(None);
        addr_of_mut!((*group_storage).registration).write(registration);
        addr_of_mut!((*group_storage).owner_context).write(owner_context);
        addr_of_mut!((*group_storage).foreground).write(None);
        #[cfg(feature = "v0303-group-parallel-trial")]
        addr_of_mut!((*group_storage).parallel_faults).write([None; parallel::CONTEXT_SLOTS]);
        #[cfg(cyxia_linux_process)]
        addr_of_mut!((*group_storage).linux).write(linux);
        #[cfg(feature = "v0303-native-owner-trial")]
        addr_of_mut!((*group_storage).runtime).write(runtime);
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        addr_of_mut!((*group_storage).dynamic).write(dynamic);
    }
    GROUP_PREPARED.store(true, Ordering::Release);
    Ok(())
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn install_prepared_root_context() -> Result<(), Error> {
    if !owner_context::staging() || !GROUP_PREPARED.load(Ordering::Acquire) {
        return Err(Error::Denied);
    }
    // SAFETY: CPU0 owns the unpublished Group. The caller has initialized
    // its stable context after successful D01 admission and before PREPARED.
    let group = unsafe { (&mut *addr_of_mut!(GROUP)).assume_init_mut() };
    let source = unsafe { &mut *group.owner_context };
    if source.pc == 0 || source.sp == 0 {
        return Err(Error::Invalid);
    }
    group.runtime_install_root_context(source).map_err(|_| Error::Denied)
}

pub(super) fn abort_prepared() {
    assert_eq!(cpu::slot(), 0);
    assert_eq!(PUBLISHED.load(Ordering::Acquire), 0);
    if GROUP_PREPARED.swap(false, Ordering::AcqRel) {
        GROUP_READY.store(0, Ordering::Release);
        // SAFETY: only CPU0 can reach a staged group before handoff; the
        // unpublished root has never run and carries no EL0 references.
        let group = unsafe { (&mut *addr_of_mut!(GROUP)).assume_init_mut() };
        #[cfg(cyxia_linux_process)]
        group.linux.close();
        // The child may not have reached staging. Only an existing sealed
        // token authorizes a root edit; an unstaged zero Backing needs none.
        group.disconnect_child();
        group.vm.with_space(group.vm.root_key(), |vm| { vm.retire(); Ok(()) })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let tables = group.owner.tables.and_then(RootProvenance::fixed).unwrap_or_else(|| fatal(BUSINESS_FAULT));
        clear_fixed_root(tables);
    }
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(super) fn prepare_child(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0
        || epoch == 0
        || !policy.matches_config_digest(package.config)
        || !GROUP_PREPARED.load(Ordering::Acquire)
        || GROUP_READY.load(Ordering::Acquire) != 0
        || PREPARED.load(Ordering::Acquire) & (1 << GROUP_CPU) == 0
    {
        return Err(Error::Denied);
    }
    // SAFETY: the parent root and grant were staged by this CPU, and the
    // EPOCH is closed to every secondary until this child image is sealed.
    let group = unsafe { (&mut *addr_of_mut!(GROUP)).assume_init_mut() };
    let binding = fixed_tables::Binding {
        actor: group.child.actor,
        epoch,
        slot: GROUP_CPU,
        asid: CHILD_ASID,
    };
    #[cfg(not(feature = "v0303-native-owner-trial"))]
    let (context, tables) = stage_package(
        group.child.backing, package, group.child.layout, &[], binding,
    )?;
    #[cfg(feature = "v0303-native-owner-trial")]
    let (context, tables) = stage_pie_with_stack(
        group.child.backing, LINUX_PACKAGE, package.linux.digest(),
        group.child.layout, &[], binding, true, Some(group.grant.native_owner_profile()),
    )?;
    group.child_context = context;
    group.child.tables = Some(tables.into());
    #[cfg(feature = "v0303-native-fork-vm-trial")]
    group.vm.prepare_fork_child(group.child, group.registration).map_err(|_| Error::Denied)?;
    #[cfg(feature = "v0303-native-owner-trial")]
    group.runtime_child_staged();
    GROUP_READY.store(epoch, Ordering::Release);
    Ok(())
}

pub(super) fn prepared(epoch: u64) -> bool {
    GROUP_READY.load(Ordering::Acquire) == epoch
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn prepare_child(policy: &ConfirmedBootPolicy<'_>, package: &ApprovedPackage) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0 || epoch == 0 || !policy.matches_config_digest(package.config)
        || !GROUP_PREPARED.load(Ordering::Acquire) || GROUP_READY.load(Ordering::Acquire) != 0
        || PREPARED.load(Ordering::Acquire) & (1 << GROUP_CPU) == 0 {
        return Err(Error::Denied);
    }
    // Descendants are constructed through the signed role policy at runtime.
    // No unadmitted fixed child image is published in this profile.
    GROUP_READY.store(epoch, Ordering::Release);
    Ok(())
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(super) fn is_child(actor: Identity) -> bool {
    #[cfg(feature = "v0303-native-owner-trial")]
    let child_id = NATIVE_CHILD_ID.load(Ordering::Acquire);
    #[cfg(not(feature = "v0303-native-owner-trial"))]
    let child_id = CHILD_ID;
    actor.id == child_id && actor.valid() && prepared(actor.generation)
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn is_child(actor: Identity) -> bool {
    actor.valid() && prepared(actor.generation)
        && actor.id != thread(GROUP_CPU, actor.generation).id
        && native_runtime::published_actor(actor)
}

#[cfg(feature = "v0303-group-parallel-trial")]
pub(super) fn take(_slot: usize, _epoch: u64) -> Option<&'static mut Group> {
    // Shared dispatch never obtains a permanent mutable Group reference.
    None
}

#[cfg(not(feature = "v0303-group-parallel-trial"))]
pub(super) fn take(slot: usize, epoch: u64) -> Option<&'static mut Group> {
    if slot != GROUP_CPU
        || cpu::registered_slot() != Some(slot)
        || !prepared(epoch)
        || GROUP_TAKEN.swap(true, Ordering::AcqRel)
    {
        return None;
    }
    // SAFETY: this runs once in the designated secondary's non-returning
    // worker, after the epoch handoff. No other CPU dereferences the group.
    let group = unsafe { (&mut *addr_of_mut!(GROUP)).assume_init_mut() };
    group.foreground =
        Some(owner_context::activate(group.registration).unwrap_or_else(|_| fatal(BUSINESS_FAULT)));
    Some(group)
}

fn control_errno(error: Error) -> Errno {
    match error {
        Error::Denied => Errno::Auth,
        Error::Stale => Errno::Stale,
        Error::Invalid => Errno::Format,
        Error::Exhausted => Errno::Capacity,
        Error::Clock | Error::Expired => Errno::Expired,
        Error::Busy | Error::NotReady => Errno::Again,
    }
}

fn vm_service_error(error: Errno) -> SvcError {
    match error {
        Errno::Again => SvcError::Busy,
        Errno::Auth => SvcError::Unauthorized,
        Errno::Stale => SvcError::Stale,
        _ => SvcError::Invalid,
    }
}

impl Group {
    pub(super) fn observe_owner_enter(
        &mut self,
        tables: fixed_tables::Root,
        context: &user::Context,
    ) -> Result<(), SvcError> {
        self.observe_owner_enter_diagnosed(tables, context).map_err(|(_, error)| error)
    }

    pub(super) fn observe_owner_enter_diagnosed(
        &mut self,
        tables: fixed_tables::Root,
        context: &user::Context,
    ) -> Result<(), (u8, SvcError)> {
        let (binding, cpu, generation) = owner_context::authorize(self.owner.actor)
            .map_err(|error| (1, error))?;
        let expected_context = self.owner_context == core::ptr::from_ref(context).cast_mut();
        #[cfg(feature = "v0303-native-owner-trial")]
        let expected_context = expected_context || self.runtime_thread_context(context);
        #[cfg(feature = "v0303-native-owner-trial")]
        {
            let actor = self.runtime_current_actor();
            if !self.runtime_is_installed() || !self.vm.with_execution(self.vm.root_key(),
                |vm| Ok(vm.jit_allows_entry(actor)))
                .map_err(|error| (2, vm_service_error(error)))? {
                return Err((2, SvcError::Busy));
            }
        }
        if !expected_context {
            return Err((3, SvcError::Stale));
        }
        if !binding.matches(self.owner.actor, tables.address(), u16::from(tables.asid())) {
            return Err((4, SvcError::Stale));
        }
        self.vm.with_execution(self.vm.root_key(), |vm| Ok(vm.observe_enter(cpu, generation)))
            .map_err(|error| (5, vm_service_error(error)))?
            .map_err(|error| (6, error))?;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        self.dynamic_on_enter(context);
        Ok(())
    }

    pub(super) fn observe_owner_stopped(
        &mut self,
        context: &user::Context,
    ) -> Result<(), SvcError> {
        let expected_context = self.owner_context == core::ptr::from_ref(context).cast_mut();
        #[cfg(feature = "v0303-native-owner-trial")]
        let expected_context = expected_context || self.runtime_thread_context(context);
        if !expected_context { return Err(SvcError::Stale); }
        let (_, cpu, generation) = owner_context::authorize(self.owner.actor)?;
        self.vm.with_execution(self.vm.root_key(), |vm| Ok(vm.observe_stopped(cpu, generation)))
            .map_err(vm_service_error)??;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        self.dynamic_on_stopped();
        Ok(())
    }

    pub(super) fn release_foreground(&mut self) {
        drop(self.foreground.take());
    }

    pub(super) fn child_key(&self) -> ObjectKey {
        ObjectKey {
            id: self.child.actor.id,
            generation: self.child.actor.generation,
        }
    }

    pub(super) fn has_child(&self) -> bool {
        self.receipt.is_some_and(|task| task.terminal.is_none())
    }

    fn allowed(&self, operation: Syscall, cap: u64) -> bool {
        if super::super::signed_control::publications_fenced() && operation == Syscall::Spawn {
            return false;
        }
        match operation {
            Syscall::Exit
            | Syscall::Yield
            | Syscall::Sleep
            | Syscall::Clock
            | Syscall::ReserveVm => true,
            Syscall::Spawn => cap as u32 == SPAWN_SLOT,
            Syscall::Join | Syscall::QueryTask => self.receipt.is_some() && cap as u32 == TASK_SLOT,
            Syscall::MapOwned | Syscall::Unmap => self.vm.possesses(self.vm.root_key(), cap as u32),
            _ => false,
        }
    }

    pub(super) fn syscall(
        &mut self,
        context: &mut user::Context,
        sleeping_until: &mut Option<u64>,
        deadline_ns: u64,
        captured_root: u64,
    ) -> RunState {
        #[cfg(feature = "v0303-native-owner-trial")]
        {
            self.runtime_parent_turn();
            #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
            if let Some(state) = self.native_owner_call(context, captured_root, deadline_ns) {
                return state;
            }
            if let Some(state) = self.runtime_syscall(context, captured_root, deadline_ns) {
                return state;
            }
        }
        #[cfg(cyxia_linux_process)]
        {
            let _ = sleeping_until;
            #[cfg(feature = "v0303-group-arena-trial")]
            { return self.runtime_linux_syscall(context, captured_root, deadline_ns); }
            #[cfg(not(feature = "v0303-group-arena-trial"))]
            return self.vm.with_space(self.vm.root_key(), |vm| Ok(self.linux.syscall(
                self.owner, captured_root, context, vm, deadline_ns,
            ))).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        }
        #[cfg(not(cyxia_linux_process))]
        {
            let _ = captured_root;
            self.native_syscall(context, sleeping_until, deadline_ns)
        }
    }

    #[cfg(not(cyxia_linux_process))]
    fn native_syscall(
        &mut self,
        context: &mut user::Context,
        sleeping_until: &mut Option<u64>,
        deadline_ns: u64,
    ) -> RunState {
        let epoch = self.owner.actor.generation;
        if !is_live_epoch(epoch) {
            context.regs[0] = Errno::Stale as i64 as u64;
            return RunState::Runnable;
        }
        let call = match decode_aarch64_authorized_svc_v3(
            ABI_VERSION,
            context.esr,
            &context.regs,
            |op, cap| self.allowed(op, cap),
        ) {
            Ok(call) => call,
            Err(error) => {
                context.regs[0] = preflight_errno(error) as u64;
                return RunState::Runnable;
            }
        };
        let result = match call.operation {
            Syscall::Exit | Syscall::Yield | Syscall::Sleep | Syscall::Clock => {
                return lifecycle_call(context, sleeping_until, call);
            }
            Syscall::Spawn => self.spawn(call.args),
            Syscall::QueryTask => self.query(call.args),
            Syscall::Join => match self.join(call.args) {
                Ok(Some(wait)) => {
                    self.join = Some(wait);
                    return RunState::Blocked;
                }
                Ok(None) => Ok(()),
                Err(error) => Err(error),
            },
            Syscall::ReserveVm => vm::try_metadata(self.owner.actor, deadline_ns, || {
                self.vm.with_space(self.vm.root_key(), |vm| vm.reserve(self.owner, deadline_ns, call.args))
            }),
            Syscall::MapOwned => vm::try_metadata(self.owner.actor, deadline_ns, || {
                self.vm.with_space(self.vm.root_key(), |vm| vm.map(deadline_ns, call.args))
            }),
            Syscall::Unmap => self.vm.with_space(self.vm.root_key(), |vm| vm.unmap(self.owner.actor, deadline_ns, call.args)),
            _ => Err(Errno::Auth),
        };
        context.regs[0] = result.map_or_else(|errno| errno as i64 as u64, |()| 0);
        RunState::Runnable
    }

    // The ABI3 grant selects a pre-sealed, private, non-mobile child.
    // Neither the argument writer nor the dispatcher can substitute a root.
    fn isolated_child(&self, epoch: u64) -> Option<fixed_tables::Root> {
        let parent = self.owner.tables.and_then(RootProvenance::fixed)?;
        let child = self.child.tables.and_then(RootProvenance::fixed)?;
        if !prepared(epoch) || !on_signed_cpu(GROUP_CPU)
            || self.owner.actor.id != thread(GROUP_CPU, epoch).id
            || self.owner.actor.generation != epoch
            || self.child.actor.id != CHILD_ID || self.child.actor.generation != epoch
            || self.owner.backing == self.child.backing || parent.address() == child.address()
            || self.owner.asid != OWNER_ASID || self.child.asid != CHILD_ASID
            || self.owner.asid == self.child.asid
            || parent.epoch() != epoch || child.epoch() != epoch
            || !parent.bound_to(self.owner.backing, self.owner.actor, GROUP_CPU, OWNER_ASID)
            || !child.bound_to(self.child.backing, self.child.actor, GROUP_CPU, CHILD_ASID)
        {
            return None;
        }
        Some(child)
    }

    fn child_grant(&self, request_id: u64, digest: [u8; 32]) -> (ThreadSpec, d02::Request) {
        let epoch = self.owner.actor.generation;
        let group = self.grant.group(epoch);
        let spec = ThreadSpec {
            key: self.child_key(),
            group,
            cpu: GROUP_CPU as u16,
            allowed_mask: 1 << GROUP_CPU,
            minimum_ns: 0,
            budget_ns: self.grant.child_budget_ns,
        };
        let req = d02::Request {
            caller: self.owner.actor,
            request_id,
            package: Identity { id: self.grant.package_id, generation: epoch },
            group: Identity { id: group.id, generation: group.generation },
            digest,
        };
        (spec, req)
    }

    fn spawn(&mut self, args: [u64; 6]) -> Result<(), Errno> {
        let epoch = self.owner.actor.generation;
        check_selector(args[0], epoch, SPAWN_SLOT)?;
        let mut bytes = Zeroizing::new([0; SPAWN_HEADER_BYTES + MAX_ARGS_BYTES]);
        let bytes = &mut bytes[..args[2] as usize];
        self.vm.with_space(self.vm.root_key(), |vm| {
            copy_in(self.owner, vm, args[1], bytes)
        })?;
        let package = word(bytes, 0);
        let group = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let request_id = word(bytes, 16);
        let arg_bytes = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        if bytes[12..16] != [0; 4]
            || bytes[28..32] != [0; 4]
            || request_id == 0
            || arg_bytes != bytes.len() - SPAWN_HEADER_BYTES
        {
            return Err(Errno::Format);
        }
        if package != self.grant.package_id || group != self.grant.group_id {
            return Err(Errno::Auth);
        }
        self.check_task_reply(args[3], args[4])?;
        let digest = Sha256::digest(&*bytes).into();
        if let Some(receipt) = self.receipt {
            if request_id != receipt.request_id {
                return Err(if request_id < receipt.request_id {
                    Errno::Stale
                } else {
                    Errno::Capacity
                });
            }
            if digest != receipt.digest {
                return Err(Errno::Conflict);
            }
            return self.task_info_out(args[3]);
        }
        let (spec, req) = self.child_grant(request_id, digest);
        let child = spec.key;
        if let Some(pending) = self.pending
            && pending != req
        {
            return Err(if pending.request_id == request_id {
                Errno::Conflict
            } else {
                Errno::Again
            });
        }
        if !is_live_epoch(epoch) || self.isolated_child(epoch).is_none() {
            return Err(Errno::Stale);
        }
        let registers = self.write_child_args(&bytes[SPAWN_HEADER_BYTES..])?;
        let outcome = try_scheduler(|scheduler| {
            let now = now_ns();
            let placement = layout(epoch);
            let authorize = |candidate: &d02::Request| {
                if candidate != &req
                    || !is_live_epoch(epoch)
                    || super::super::signed_control::publications_fenced()
                    || placement.business_mask & placement.healthy_mask & (1 << GROUP_CPU) == 0
                {
                    return Err(Error::Denied);
                }
                Ok(())
            };
            // SAFETY: the group owner is the only business constructor. No
            // interrupt can acquire this registry or re-enter the dispatch.
            let d02 = unsafe { &mut *addr_of_mut!(D02) };
            authorize(&req).map_err(control_errno)?;
            let retained = d02.query(req.caller, req.request_id).is_ok();
            if req.request_id < self.last_spawn_id && !retained {
                return Err(Errno::Stale);
            }
            if !retained && recovery::audit_degraded() {
                return Err(Errno::Again);
            }
            let admitted = d02.submit(req, now, authorize).map_err(|error| {
                if retained && is_live_epoch(epoch) && error == Error::Denied {
                    Errno::Conflict
                } else {
                    control_errno(error)
                }
            })?;
            match admitted {
                d02::State::Queued => self.pending = Some(req),
                d02::State::Rejected => return Err(Errno::Busy),
                _ => fatal(BUSINESS_FAULT),
            }
            self.last_spawn_id = self.last_spawn_id.max(req.request_id);
            let started = match d02.start_one_with_registry(
                now,
                scheduler.thread_count(),
                |actor| scheduler.thread_affinity(ObjectKey {
                    id: actor.id,
                    generation: actor.generation,
                }).is_ok(),
                authorize,
            ) {
                Ok(Some(ticket)) => ticket,
                Ok(None) => return Err(Errno::Again),
                Err(error) => {
                    if d02.query(req.caller, req.request_id) == Ok(d02::State::Rejected) {
                        self.pending = None;
                    }
                    return Err(control_errno(error));
                }
            };
            if started.request != req {
                fatal(BUSINESS_FAULT);
            }
            self.pending = None;
            let parent = ObjectKey { id: req.caller.id, generation: req.caller.generation };
            let result = child_admission::admit(
                scheduler,
                parent,
                spec,
                placement,
                now_ns(),
                || {
                    use cyxia_prototype::domains::Error as ScheduleError;
                    let live = layout(epoch);
                    if !is_live_epoch(epoch) {
                        return Err(ScheduleError::Stale);
                    }
                    if super::super::signed_control::publications_fenced()
                        || recovery::audit_degraded()
                    {
                        return Err(ScheduleError::Auth);
                    }
                    Ok(live)
                },
            )
            .map_err(|error| match error {
                cyxia_prototype::domains::Error::Stale => Errno::Stale,
                cyxia_prototype::domains::Error::Auth => Errno::Auth,
                _ => Errno::Busy,
            });
            let done = now_ns();
            let outcome = if result.is_ok() {
                d02::Outcome::Created(self.child.actor)
            } else {
                d02::Outcome::NoEffect
            };
            let state = d02.complete_started(
                started,
                d02::Completion {
                    outcome,
                    completed_ns: done,
                },
                done,
                |ticket, completion| {
                    let placement = scheduler.thread_affinity(child);
                    let exact = match completion.outcome {
                        d02::Outcome::Created(actor) => {
                            actor == self.child.actor && placement == Ok(1 << GROUP_CPU)
                        }
                        d02::Outcome::NoEffect => placement.is_err(),
                        d02::Outcome::Unknown => false,
                    };
                    if ticket.request != req || !exact {
                        return Err(Error::Stale);
                    }
                    Ok(())
                },
            )
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            // UNKNOWN retains the original credit. Never publish registers
            // or report NoEffect if the registry cannot confirm the result.
            if result.is_ok() {
                d02.verify_live_creation(epoch, &req, self.child.actor)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                self.child_entered = false;
                self.child_context.sp = registers.sp;
                self.child_context.regs[0] = registers.x0;
                self.child_context.regs[1] = registers.x1;
            } else if state != d02::State::Rejected {
                fatal(BUSINESS_FAULT);
            }
            result
        })
        .ok_or(Errno::Again)?;
        outcome?;
        self.receipt = Some(ChildReceipt {
            request_id,
            digest,
            terminal: None,
        });
        self.task_info_out(args[3])
    }

    fn write_child_args(
        &self,
        args: &[u8],
    ) -> Result<cyxia_kernel_core::security::syscall_v3::StartupRegisters, Errno> {
        // The rest of the sealed child's private stack was cleared at boot.
        // Refresh the entire argument area even after a deferred admission.
        let base = self.child.layout.stack_top - PAGE as u64;
        let mut page = Zeroizing::new([0; PAGE]);
        let registers = stage_spawn_args(&mut page[..], base, args).map_err(|_| Errno::Format)?;
        let start = PAGE - MAX_ARGS_BYTES;
        copy_out(self.child, None, base + start as u64, &page[start..])?;
        Ok(registers)
    }

    // Native ABI3 accepts task buffers on the fixed owner stack and in the
    // dynamic VM. Use the live owner binding and check every leaf, just as
    // for reserve replies. VmPool::fragment only covers dynamic mappings.
    fn check_task_reply(&mut self, address: u64, capacity: u64) -> Result<(), Errno> {
        self.vm.with_space(self.vm.root_key(), |vm| {
            visit_span(self.owner, Some(vm), address, capacity, true, |_, _, _| Ok(()))
        })
    }

    fn task_info_out(&mut self, addr: u64) -> Result<(), Errno> {
        let entry = self.receipt.ok_or(Errno::Stale)?;
        let epoch = self.owner.actor.generation;
        let state: u16 = if entry.terminal.is_some() {
            8
        } else if self.child_sleep.is_some() {
            5
        } else {
            3
        };
        let cpu = if entry.terminal.is_some() {
            u32::MAX
        } else {
            GROUP_CPU as u32
        };
        let mut row = [0; TASK_INFO_BYTES];
        row[..8].copy_from_slice(&selector(epoch, TASK_SLOT).to_le_bytes());
        row[8..16].copy_from_slice(&epoch.to_le_bytes());
        row[16..20].copy_from_slice(&self.grant.group_id.to_le_bytes());
        row[20..22].copy_from_slice(&state.to_le_bytes());
        row[24..28].copy_from_slice(&entry.terminal.map_or(0, |(code, _)| code).to_le_bytes());
        row[32..36].copy_from_slice(&cpu.to_le_bytes());
        row[40..48].copy_from_slice(&entry.request_id.to_le_bytes());
        self.vm.with_space(self.vm.root_key(), |vm| {
            copy_out(self.owner, Some(vm), addr, &row)
        })
    }

    fn check_child(&self, cap: u64, generation: u64) -> Result<(), Errno> {
        let epoch = self.owner.actor.generation;
        check_selector(cap, epoch, TASK_SLOT)?;
        if generation != epoch || !is_live_epoch(epoch) || self.receipt.is_none() {
            return Err(Errno::Stale);
        }
        Ok(())
    }

    fn query(&mut self, [cap, generation, address, capacity, _, _]: [u64; 6]) -> Result<(), Errno> {
        self.check_child(cap, generation)?;
        self.check_task_reply(address, capacity)?;
        self.task_info_out(address)
    }

    fn join(
        &mut self,
        [cap, generation, deadline_ns, reply, capacity, _]: [u64; 6],
    ) -> Result<Option<Join>, Errno> {
        self.check_child(cap, generation)?;
        self.check_task_reply(reply, capacity)?;
        if !self.has_child() {
            self.task_info_out(reply)?;
            return Ok(None);
        }
        if now_ns() >= deadline_ns {
            return Err(Errno::Timeout);
        }
        Ok(Some(Join {
            child: self.child_key(),
            request_id: self.receipt.ok_or(Errno::Stale)?.request_id,
            cap,
            generation,
            deadline_ns,
            reply,
            capacity,
            ready: false,
        }))
    }

    /// Call only while a stored wait or continuation retains this wake intent.
    /// A peer may still own an active dispatch that later settles Blocked. Busy
    /// cannot change that dispatch or consume the retained wake; retry after
    /// its real settlement. Missing/stale objects and other errors still fail.
    #[cfg(feature = "v0303-group-arena-trial")]
    fn wake_retained(&self, key: ObjectKey) -> bool {
        match try_scheduler(|scheduler| scheduler.set_runnable(key, true, now_ns())) {
            Some(Ok(())) => true,
            None | Some(Err(cyxia_prototype::domains::Error::Busy)) => false,
            Some(Err(_)) => fatal(BUSINESS_FAULT),
        }
    }

    fn publish_wakes(&self, batch: cyxia_prototype::domains::tasks::compute_result_v040::RetainedWakeBatch) -> u8 {
        if batch.is_empty() {
            return 0;
        }
        // Take the timestamp inside the scheduler gate. A busy peer retains
        // its own wait and original deadline while other peers progress.
        let group = self.grant.group(self.owner.actor.generation);
        match try_scheduler(|s| batch.publish(s, group, now_ns())) {
            Some(Ok(mask)) => mask,
            None => 0,
            Some(Err(_)) => fatal(BUSINESS_FAULT),
        }
    }

    pub(super) fn wake(&mut self) {
        use cyxia_prototype::domains::tasks::compute_result_v040::RetainedWakeBatch;
        // Keep all continuations with their owners. Under the group guard,
        // collect only the worker incarnations to notify on this pass. The
        // same context can own e.g. a completed futex and a pending signal.
        let mut batch = RetainedWakeBatch::default();
        let mut retain = |key| batch.retain(key).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let owner = thread(GROUP_CPU, self.owner.actor.generation);
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if let Some(key) = self.dynamic_wake_key() {
            retain(key);
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        {
            self.runtime_wake(|key| { retain(key); });
            for (actor, key) in [(self.owner.actor, owner), (self.child.actor, self.child_key())] {
                if self.native_owner_pending(actor) {
                    retain(key);
                }
            }
        }
        #[cfg(cyxia_linux_process)]
        let linux_pending = self.linux.pending();
        #[cfg(not(cyxia_linux_process))]
        let linux_pending = false;
        if linux_pending {
            retain(owner);
        }
        let now = now_ns();
        let sleep_due = !linux_pending && self.child_sleep.is_some_and(|deadline| now >= deadline);
        let join_due = !linux_pending && self.join.is_some_and(|wait| {
            !wait.ready && (wait.child != self.child_key()
                || self.receipt.is_none_or(|r| r.request_id != wait.request_id || r.terminal.is_some())
                || now >= wait.deadline_ns)
        });
        let sleep_bit = if sleep_due { retain(self.child_key()) } else { 0 };
        let join_bit = if join_due { retain(owner) } else { 0 };
        let ack = self.publish_wakes(batch);
        if ack & sleep_bit != 0 {
            self.child_sleep = None;
        }
        if ack & join_bit != 0 && let Some(wait) = self.join.as_mut() {
            wait.ready = true;
        }
    }

    /// Settle pending VM reclamation and authorize any deferred join reply
    /// on the owner's next D01 credit.
    pub(super) fn finish_owner_work(&mut self, owner: &mut user::Context) {
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if self.dynamic_pending() { return; }
        #[cfg(cyxia_linux_process)]
        if self.linux.pending() {
            // Only resume_linux may consume this request's completion and
            // restore its saved user context. The native path cannot bypass it.
            return;
        }
        match self.vm.with_space(self.vm.root_key(), |vm| vm.advance_unmap(None)) {
            Ok(()) | Err(Errno::Again) => (),
            Err(_) => fatal(BUSINESS_FAULT),
        }
        let Some(wait) = self.join.take_if(|wait| wait.ready) else {
            return;
        };
        let result = if wait.child != self.child_key()
            || self.receipt.is_none_or(|r| r.request_id != wait.request_id)
        {
            Err(Errno::Stale)
        } else if self
            .receipt
            .and_then(|r| r.terminal)
            .is_some_and(|(_, when)| when <= wait.deadline_ns)
        {
            self.query([wait.cap, wait.generation, wait.reply, wait.capacity, 0, 0])
        } else {
            Err(Errno::Timeout)
        };
        owner.regs[0] = result.map_or_else(|errno| errno as i64 as u64, |()| 0);
    }

    pub(super) fn drive_child(
        &mut self,
        exec: signed_exec_trap::Execution,
        deadline: u64,
    ) -> (RunState, i32, bool) {
        #[cfg(feature = "v0303-native-owner-trial")]
        { return self.runtime_drive_child(exec, deadline); }
        if !self.has_child() || self.child_sleep.is_some() {
            fatal(BUSINESS_FAULT);
        }
        let epoch = self.owner.actor.generation;
        let tables = self.isolated_child(epoch).unwrap_or_else(|| fatal(BUSINESS_FAULT));
        let task = self.receipt.unwrap_or_else(|| fatal(BUSINESS_FAULT));
        let (spec, req) = self.child_grant(task.request_id, task.digest);
        let Some(authorized) = try_scheduler(|scheduler| {
            // SAFETY: the scheduler gate excludes every D02 writer. A
            // retained, retired receipt must never revive this task.
            let d02 = unsafe { &*addr_of!(D02) };
            d02.verify_live_creation(epoch, &req, self.child.actor)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            child_admission::check_entry(scheduler, thread(GROUP_CPU, epoch), spec, layout(epoch)).is_ok()
        }) else {
            return (RunState::Runnable, 0, false);
        };
        if !authorized || !is_live_epoch(epoch)
            || (!self.child_entered && super::super::signed_control::publications_fenced())
        {
            return (RunState::Exited, Errno::Stale as i32, false);
        }
        let context = &mut self.child_context;
        let Some(returned) = enter(super::business_record(GROUP_CPU), context, tables, exec, deadline) else {
            return (RunState::Runnable, 0, false);
        };
        self.child_entered = true;
        let exit = context.regs[0] as i32;
        let state = match returned.event {
            signed_exec_trap::Return::Syscall => lifecycle_syscall(context, &mut self.child_sleep),
            signed_exec_trap::Return::TerminateTask => {
                recovery::record_business_failure(self.child.actor, context.esr, context.far)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                return (RunState::Exited, Errno::Fault as i32, true);
            }
            signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
            _ => RunState::Runnable,
        };
        (state, exit, true)
    }

    pub(super) fn fault(&mut self, context: &user::Context, captured_root: u64) -> bool {
        #[cfg(feature = "v0303-group-parallel-trial")]
        {
            self.parallel_fault(context, captured_root)
        }
        #[cfg(not(feature = "v0303-group-parallel-trial"))]
        {
        #[cfg(cyxia_linux_process)]
        if !self.linux.authenticate_stop(self.owner, captured_root) || self.linux.pending() {
            return false;
        }
        let _ = captured_root;
        let handled = self.vm.with_space(self.vm.root_key(), |vm| Ok(vm.fault(self.owner, context))).unwrap_or(false);
        #[cfg(cyxia_linux_process)]
        if handled {
            self.linux.fault();
        }
        handled
        }
    }

    #[cfg(cyxia_linux_process)]
    pub(super) fn authenticate_linux_stop(&self, captured_root: u64) {
        if !self.linux.authenticate_stop(self.owner, captured_root) {
            fatal(BUSINESS_FAULT);
        }
    }

    #[cfg(cyxia_linux_process)]
    pub(super) fn resume_linux(
        &mut self,
        context: &mut user::Context,
        deadline_ns: u64,
    ) -> Option<RunState> {
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if let Some(state) = self.dynamic_resume(context, deadline_ns) { return Some(state); }
        #[cfg(feature = "v0303-native-owner-trial")]
        {
            self.runtime_parent_turn();
            if let Some(state) = self.resume_native_owner(context, deadline_ns) {
                return Some(state);
            }
            if let Some(state) = self.runtime_resume_wait(context, deadline_ns) {
                return Some(state);
            }
            if let Some(state) = self.runtime_deliver_signal(context) {
                return Some(state);
            }
        }
        #[cfg(feature = "v0303-group-arena-trial")]
        { return self.runtime_linux_resume(context, deadline_ns); }
        #[cfg(not(feature = "v0303-group-arena-trial"))]
        self.vm.with_space(self.vm.root_key(), |vm| Ok(self.linux
            .resume(self.owner, context, vm, deadline_ns)))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT))
    }

    #[cfg(cyxia_linux_process)]
    pub(super) fn finish_linux_retirement(&self) {
        #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
        self.linux.finish_retirement(self.owner);
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        self.dynamic_finish_retirement();
    }

    #[cfg(cyxia_linux_process)]
    pub(super) fn observe_linux_dispatch(
        &self,
        reserved: u64,
        actual: u64,
        finished: u64,
        settled: bool,
        phases: [u64; 3],
    ) {
        self.linux
            .observe_dispatch(reserved, actual, finished, settled, phases);
    }

    fn disconnect_child(&mut self) {
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        loop {
            let Some(key) = self.vm.legacy_child_key() else { break; };
            match self.vm.retire_space(key) {
                Ok(()) => break,
                Err(Errno::Again) => poll_later(),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        if let Some(tables) = self.child.tables {
            let tables = tables.fixed().unwrap_or_else(|| fatal(BUSINESS_FAULT));
            if !tables.bound_to(self.child.backing, self.child.actor, GROUP_CPU, CHILD_ASID) {
                fatal(BUSINESS_FAULT);
            }
            // clear closes each edit window and completes this child's ASID
            // invalidation before any admission or receipt can be retired.
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            clear_fixed_root(tables);
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            if owner_context::staging() {
                clear_fixed_root(tables);
            } else {
                let registration = self.vm.legacy_child_key().and_then(|key| self.vm.registration(key).ok())
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                owner_context::with_registration(registration, || clear_fixed_root(tables))
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            self.child.tables = None;
        }
        self.child_context = user::Context::empty();
        self.child_sleep = None;
    }

    pub(super) fn retire_child(&mut self, code: i32) {
        use cyxia_prototype::domains::tasks::compute_result_v040::quiesce_worker;
        let receipt = self.receipt.unwrap_or_else(|| fatal(BUSINESS_FAULT));
        if let Some((prior, _)) = receipt.terminal {
            if prior != code {
                fatal(BUSINESS_FAULT);
            }
            return;
        }
        let key = self.child_key();
        let group = self.grant.group(self.owner.actor.generation);
        // The group guard closes new child wakes through final publication.
        // Verify caller, request, child, group and both scheduler intervals
        // before touching a single child resource, including on forced exit.
        loop {
            match try_scheduler(|scheduler| {
                // SAFETY: the scheduler gate serializes all D02 accesses.
                let admissions = unsafe { &*addr_of_mut!(D02) };
                if admissions.query(self.owner.actor, receipt.request_id)
                    != Ok(d02::State::Created(self.child.actor))
                {
                    fatal(BUSINESS_FAULT);
                }
                quiesce_worker(scheduler, group, key, now_ns())
            }) {
                Some(Ok(())) => break,
                None => poll_later(),
                #[cfg(feature = "v0303-group-parallel-trial")]
                Some(Err(cyxia_prototype::domains::Error::Busy)) => poll_later(),
                Some(Err(_)) => fatal(BUSINESS_FAULT),
            }
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        self.runtime_retire_child();
        self.disconnect_child();
        loop {
            if let Some(result) = try_scheduler(|scheduler| {
                // SAFETY: removal and D02 exit share this scheduler gate.
                let admissions = unsafe { &mut *addr_of_mut!(D02) };
                scheduler.remove(key)?;
                let at = now_ns();
                let task = self.receipt.as_mut()
                    .expect("retired child has an exact admission receipt");
                #[cfg(feature = "v0303-native-owner-trial")]
                native_runtime::observe_child_terminal(self.child.actor, code, at);
                // Never repeat removal after it succeeded.
                admissions.exited(self.child.actor, at, || {
                    if scheduler.thread_affinity(key).is_err() { Ok(()) } else { Err(Error::Stale) }
                }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                // Only a removed scheduler member with a confirmed D02
                // exit can become a result visible to query or join.
                task.terminal = Some((code, at));
                Ok::<_, cyxia_prototype::domains::Error>(())
            }) {
                #[cfg(feature = "v0303-group-parallel-trial")]
                if result == Err(cyxia_prototype::domains::Error::Busy) {
                    poll_later();
                    continue;
                }
                result.unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                break;
            }
            poll_later();
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        {
            self.runtime_child_retirement_complete();
            self.runtime_release_vfork_exit();
            self.runtime_linux_child_signal(code);
        }
    }

    pub(super) fn retire(&mut self) {
        // Serial workers have no paid parallel finalizer. A forced stop
        // cannot erase an outstanding dynamic continuation, descriptors or
        // mappings. Preserve them at the existing fail-stop boundary.
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        self.dynamic_retirement_snapshot();
        #[cfg(feature = "v0303-native-owner-trial")]
        self.runtime_drain_creation();
        #[cfg(cyxia_linux_process)]
        self.linux.close();
        if self.has_child() {
            self.retire_child(Errno::Stale as i32);
        } else if self.receipt.is_none() {
            self.disconnect_child();
        }
        if let Some(req) = self.pending {
            loop {
                if let Some(result) = try_scheduler(|_| {
                    // SAFETY: the same gate protects all D02 users. This
                    // request has no started constructor or installed task.
                    unsafe { &mut *addr_of_mut!(D02) }
                        .cancel_queued(req.caller, req.request_id, now_ns(), |_| Ok(()))
                }) {
                    result.unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    self.pending = None;
                    break;
                }
                poll_later();
            }
        }
        #[cfg(feature = "v0303-native-owner-trial")]
        self.runtime_retire();
        self.vm.with_space(self.vm.root_key(), |vm| {
            vm.retire();
            #[cfg(cyxia_linux_process)]
            self.linux.vm_retired(vm);
            Ok(())
        }).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        #[cfg(feature = "v0303-native-owner-trial")]
        self.publish_application_retirement(2);
    }
}
