//! Boot-admitted ABI3 business contexts on the fixed business CPUs.
//!
//! CPU0 stages and seals the operator's signed immutable package once per
//! core. Publication hands each private context to exactly one secondary.
//! Closing the shared epoch denies new turns without discarding live grants.
//! Only a separately signed task group may create a child or map owned pages.
use super::super::{GATES, ONLINE, Page, fatal, signed_exec_trap};
use super::frames::with_static_table_ledger;
#[cfg(any(cyxia_business_task_services, cyxia_file_owner_package))]
use super::role_loader::high_leaf;
use super::role_loader::{COPY_BUFFER, now_ns, read_clock_v3, sync_code, tlbi};
#[cfg(cyxia_resident_net)]
use super::{net_entropy::Entropy, network_worker};
use super::{recovery, signed_control, startup_catalog};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use cyxia_arch_aarch64::{cpu, mmu, timer, user};
use cyxia_contracts::{BootInfo, PagePermissions, PhysAddr};
#[cfg(cyxia_file_owner_package)]
use cyxia_kernel_core::control_plane::cpu0_v0199::CONTROL_WINDOW_NS as WINDOW_NS;
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity, Plane,
        cpu0_v0199::{BUSINESS_MASK, BUSINESS_THREAD_ID_BASE, ONLINE as REQUIRED_ONLINE},
        dispatch::Token,
        pie_image_v0199::{PieImage, ROLE_STACK_BYTES, placement},
    },
    security::{
        Error as SvcError,
        durable_role_epoch_v0199::ConfirmedBootPolicy,
        offline_config_v1::VerifiedOfflineConfig,
        process::authorize_business_core,
        syscall::Syscall,
        syscall_v3::{
            ABI_VERSION, decode_aarch64_lifecycle_svc_v3, preflight_errno, stage_spawn_args,
        },
    },
};
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CPU_BUDGET_NS, CpuLayout, RunState, Scheduler, ThreadSpec},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(feature = "v0303-realtime")]
#[path = "signed_business/native_turn.rs"]
mod native_turn;
#[cfg(cyxia_business_realtime)]
#[path = "signed_business/realtime.rs"]
mod realtime;
#[cfg(cyxia_business_realtime)]
pub(super) const REALTIME_TRACE_BYTES: usize = realtime::TRACE_BYTES;
#[cfg(cyxia_business_realtime)]
pub(super) fn realtime_trace_pending() -> bool {
    realtime::trace_pending()
}
#[cfg(cyxia_business_realtime)]
pub(super) fn queue_realtime_trace(
    pending: &mut cyxia_kernel_core::console::OutputQueue<128>,
) -> Result<(), Error> {
    realtime::queue_trace(pending)
}

#[path = "signed_business/fixed_tables.rs"]
mod fixed_tables;
#[cfg(cyxia_business_task_services)]
#[path = "signed_business/task_services.rs"]
mod task_services;
#[cfg(cyxia_business_task_services)]
pub(super) use task_services::{
    BBM_PROTECTED_BYTES, GROUP_CPU, LOCK_TICKET_PROTECTED_BYTES, OWNER_CONTEXT_METADATA_BYTES,
};
#[cfg(cyxia_business_task_services)]
pub(super) fn vm_ledger_context() -> bool {
    task_services::owner_context::ledger_context()
}
#[cfg(cyxia_business_task_services)]
pub(in super::super) const VM_TLB_IRQ: u32 = task_services::tlb_requests::IRQ;
#[cfg(all(cyxia_business_task_services, feature = "v0303-native-owner-trial"))]
pub(in super::super) const VM_STOP_IRQ: u32 = task_services::stop_requests::IRQ;
#[cfg(cyxia_business_task_services)]
pub(in super::super) fn register_vm_tlb_cpu(gic: &cyxia_driver_gicv2::Gic, slot: usize) {
    // The bounded VM profile supports four execution targets. Other platform
    // CPU slots may boot, but cannot activate this profile's VM owner.
    if slot >= cyxia_kernel_core::security::memory::transitions::CPU_COUNT {
        return;
    }
    task_services::tlb_requests::register_cpu(gic, slot).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(feature = "v0303-native-owner-trial")]
    task_services::stop_requests::register_cpu(gic, slot).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}
#[cfg(cyxia_business_task_services)]
pub(in super::super) fn handle_vm_tlb_irq(slot: usize) {
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    task_services::tlb_requests::service_current();
}
#[cfg(all(cyxia_business_task_services, feature = "v0303-native-owner-trial"))]
pub(in super::super) fn handle_vm_stop_irq(slot: usize) {
    if cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    task_services::stop_requests::service_current();
}
#[cfg(cyxia_business_task_services)]
fn vm_tlb_gic() -> &'static cyxia_driver_gicv2::Gic {
    super::super::gic()
}
#[cfg(cyxia_file_owner_package)]
#[path = "signed_business/file_owner.rs"]
mod file_owner;
#[cfg(cyxia_file_owner_package)]
#[path = "signed_business/file_owner_budget.rs"]
mod file_owner_budget;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "signed_business/worker_observation.rs"]
mod worker_observation;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) const DYNAMIC_WORKER_OBSERVATION_BYTES: usize = worker_observation::METADATA_BYTES;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "signed_business/file_worker_observation.rs"]
mod file_worker_observation;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) const FILE_WORKER_OBSERVATION_BYTES: usize = file_worker_observation::METADATA_BYTES;
#[cfg(cyxia_file_read_client)]
pub(super) use file_owner::client_read::{
    snapshot_fence as file_snapshot_fence, snapshot_maintenance as file_snapshot_maintenance,
    snapshot_rebind as file_snapshot_rebind, snapshot_writes as file_snapshot_writes,
    stage as stage_file_client,
};
#[cfg(cyxia_file_read_client)]
pub(super) use file_owner::durable::{pending as file_runtime_pending, turn as file_runtime_turn};

pub(super) const BUSINESS_CORES: usize = 3;
const PAGE: usize = 4096;
const IMAGE_BYTES: usize = 64 * 1024;
const CLOSED: u64 = u64::MAX;
const MAX_SLICE_NS: u64 = 2_000_000;
const EXIT_MARGIN_NS: u64 = 100_000;
// Signed task services reserve extra time within the same D01 charge for
// checked copies, synchronous page-table changes and dispatch settlement.
#[cfg(cyxia_business_task_services)]
const TASK_SERVICE_EXIT_MARGIN_NS: u64 = 500_000;
const HEADROOM_NS: u64 = 5_000_000;
const POLL_NS: u64 = 2_000_000;
const STARTUP_POLL_NS: u64 = 100_000_000;
const BUSINESS_FAULT: u64 = 0x5342_0001;
const PACKAGE: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-package.elf"
));
const SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/business-package.sig"
));

#[cfg(feature = "v0303-linux-process-trial")]
const LINUX_PACKAGE: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/linux-process.elf"
));
#[cfg(feature = "v0303-linux-process-trial")]
const LINUX_SIGNATURE: &[u8; 64] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/startup-catalog/linux-process.sig"
));

pub(super) struct ApprovedPackage {
    config: [u8; 32],
    digest: [u8; 32],
    #[cfg(cyxia_business_realtime)]
    realtime: cyxia_kernel_core::security::realtime::VerifiedRealtime,
    #[cfg(feature = "v0303-linux-process-trial")]
    linux: cyxia_kernel_core::security::startup_catalog_v0199::VerifiedLinuxPackage,
    #[cfg(cyxia_business_task_services)]
    grant: task_services::Grant,
    #[cfg(cyxia_file_owner_package)]
    file_owner: file_owner::ApprovedPackage,
    #[cfg(cyxia_file_read_client)]
    file_client: file_owner::client_read::ApprovedClient,
}

#[cfg(cyxia_file_read_client)]
impl ApprovedPackage {
    pub(super) fn install_file_client(&self) {
        self.file_client.install();
    }
}

#[derive(Clone, Copy)]
pub(super) struct Layout {
    image: u64,
    stack_top: u64,
    #[cfg(cyxia_business_task_services)]
    child: Option<(u64, u64)>,
    #[cfg(cyxia_business_task_services)]
    anonymous: Option<placement::AnonymousRegion>,
    #[cfg(cyxia_file_owner_package)]
    file_owner: Option<(u64, u64)>,
}

#[repr(C, align(4096))]
struct Backing {
    image: [u8; IMAGE_BYTES],
    stack: [u8; ROLE_STACK_BYTES],
    root: Page,
    image_middle: Page,
    stack_middle: Page,
    image_leaf: Page,
    stack_leaf: Page,
}

impl Backing {
    const ZERO: Self = Self {
        image: [0; IMAGE_BYTES],
        stack: [0; ROLE_STACK_BYTES],
        root: Page::ZERO,
        image_middle: Page::ZERO,
        stack_middle: Page::ZERO,
        image_leaf: Page::ZERO,
        stack_leaf: Page::ZERO,
    };
}

// All user backing is permanently registered by the linker arena inventory.
// CPU0 owns it through preparation. Only the appointed secondary acquires
// its context and retires its root after the release publication.
#[unsafe(link_section = ".bss.sec_n")]
#[cfg_attr(
    feature = "v020-el1-kaslr",
    unsafe(export_name = "V020_SIGNED_BUSINESS_BACKING")
)]
static mut BACKING: [Backing; BUSINESS_CORES] = [const { Backing::ZERO }; BUSINESS_CORES];
static mut CONTEXTS: [user::Context; BUSINESS_CORES] =
    [const { user::Context::empty() }; BUSINESS_CORES];
static mut ROOTS: [Option<fixed_tables::Root>; BUSINESS_CORES] = [None; BUSINESS_CORES];
static PREPARED: AtomicU64 = AtomicU64::new(0);
static STAGED_EPOCH: AtomicU64 = AtomicU64::new(0);
static PUBLISHED: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(export_name = "V020_SIGNED_BUSINESS_RETIRED")]
static RETIRED: AtomicU64 = AtomicU64::new(0);
static ACTIVE: [AtomicU64; BUSINESS_CORES] = [const { AtomicU64::new(0) }; BUSINESS_CORES];
// The vector captures this while its scratch root is still valid. The exact
// enter call consumes it after user.S has saved the complete user context.
static STOPPED_ROOTS: [AtomicU64; BUSINESS_CORES] = [const { AtomicU64::new(0) }; BUSINESS_CORES];
#[cfg(cyxia_business_task_services)]
const TRACKED_CPUS: usize = cyxia_kernel_core::security::memory::transitions::CPU_COUNT;
#[cfg(cyxia_business_task_services)]
static TRACKED_ACTIVE: [AtomicU64; TRACKED_CPUS] = [const { AtomicU64::new(0) }; TRACKED_CPUS];
#[cfg(cyxia_business_task_services)]
static TRACKED_STOPPED: [AtomicU64; TRACKED_CPUS] = [const { AtomicU64::new(0) }; TRACKED_CPUS];
static IDLE_ARMED: [AtomicBool; BUSINESS_CORES] =
    [const { AtomicBool::new(false) }; BUSINESS_CORES];
static TURNS: [AtomicU64; BUSINESS_CORES] = [const { AtomicU64::new(0) }; BUSINESS_CORES];
// The held bit and bounded settlement-waiter count share the original byte.
// Each business CPU can retain one active Dispatch. A registered settlement
// must finish before a fresh ordinary operation can take this gate.
const SCHEDULER_HELD: u8 = 1;
const SCHEDULER_WAITING: u8 = 2;
static SCHEDULER_GATE: AtomicU8 = AtomicU8::new(0);
static mut SCHEDULER: Scheduler = Scheduler::new();

pub(super) fn is_live_epoch(epoch: u64) -> bool {
    epoch != 0 && epoch != CLOSED && EPOCH.load(Ordering::Acquire) == epoch
}

pub(super) fn is_staged_epoch(epoch: u64) -> bool {
    epoch != 0
        && STAGED_EPOCH.load(Ordering::Acquire) == epoch
        && EPOCH.load(Ordering::Acquire) == 0
}

#[cfg(cyxia_business_task_services)]
pub(super) fn is_group_child_identity(slot: usize, actor: Identity) -> bool {
    (slot == GROUP_CPU || (cfg!(feature = "v0303-group-parallel-trial") && slot == GROUP_CPU + 1))
        && PUBLISHED.load(Ordering::Acquire) == actor.generation
        && task_services::is_child(actor)
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn is_file_owner_identity(slot: usize, actor: Identity) -> bool {
    file_owner::thread(slot, PUBLISHED.load(Ordering::Acquire))
        == Some(ObjectKey {
            id: actor.id,
            generation: actor.generation,
        })
}

pub(super) fn authorize(
    config: &VerifiedOfflineConfig<'_>,
    prepay: &mut impl FnMut() -> Result<(), Error>,
) -> Result<ApprovedPackage, Error> {
    prepay()?;
    let digest = Sha256::digest(PACKAGE).into();
    startup_catalog::qualify_business_package(config, digest, SIGNATURE)
        .map_err(|_| Error::Denied)?;
    #[cfg(cyxia_business_realtime)]
    let realtime = {
        // One independent bounded verification turn. A package approval or
        // a default Cargo feature never supplies this separate authority.
        prepay()?;
        realtime::authorize(config)?
    };
    #[cfg(feature = "v0303-linux-process-trial")]
    let linux = {
        prepay()?;
        startup_catalog::qualify_linux_package(
            config,
            Sha256::digest(LINUX_PACKAGE).into(),
            LINUX_SIGNATURE,
        )
        .map_err(|_| Error::Denied)?
    };
    #[cfg(all(
        cyxia_business_task_services,
        not(feature = "v0303-linux-process-trial")
    ))]
    let group_digest = digest;
    #[cfg(feature = "v0303-linux-process-trial")]
    let group_digest = linux.digest();
    #[cfg(cyxia_file_owner_package)]
    let file_owner = {
        prepay()?;
        file_owner::qualify(config)?
    };
    #[cfg(cyxia_file_read_client)]
    let file_client = {
        prepay()?;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        let client_digest = group_digest;
        #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
        let client_digest = digest;
        file_owner::client_read::qualify(
            config,
            client_digest,
            file_owner.image_digest(),
            #[cfg(feature = "v0303-segmented-runtime-trial")]
            prepay,
        )?
    };
    #[cfg(cyxia_business_task_services)]
    let grant = {
        prepay()?;
        task_services::qualify(config, group_digest)?
    };
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let grant = {
        let mut grant = grant;
        prepay()?;
        grant.qualify_dynamic(config)?;
        grant
    };
    Ok(ApprovedPackage {
        config: config.digest(),
        digest,
        #[cfg(cyxia_business_realtime)]
        realtime,
        #[cfg(feature = "v0303-linux-process-trial")]
        linux,
        #[cfg(cyxia_business_task_services)]
        grant,
        #[cfg(cyxia_file_owner_package)]
        file_owner,
        #[cfg(cyxia_file_read_client)]
        file_client,
    })
}

pub(super) fn addresses(
    info: &BootInfo,
    policy: &ConfirmedBootPolicy<'_>,
    #[cfg(cyxia_resident_net)] network_entropy: Option<&mut Entropy>,
    checkpoint: &mut impl FnMut() -> Result<(), SvcError>,
) -> Result<[Layout; BUSINESS_CORES], Error> {
    const FILE_OWNER_INDEX: usize = BUSINESS_CORES + cfg!(cyxia_business_task_services) as usize;
    const LAYOUTS: usize = FILE_OWNER_INDEX + cfg!(cyxia_file_owner_package) as usize;
    const PAIR_DRAW_BYTES: usize = placement::MAX_RANDOM_ATTEMPTS * 16;
    const ANON_DRAW_BYTES: usize = placement::MAX_RANDOM_ATTEMPTS * 8;
    const PAIR_BYTES: usize = LAYOUTS * PAIR_DRAW_BYTES;
    const LAYOUT_DRAW_BYTES: usize =
        PAIR_BYTES + cfg!(cyxia_business_task_services) as usize * ANON_DRAW_BYTES;
    const DYNAMIC_END: usize =
        LAYOUT_DRAW_BYTES + cfg!(feature = "v0303-dynamic-runtime-trial") as usize * 272;
    const DRAW_BYTES: usize = DYNAMIC_END
        + cfg!(feature = "v0303-browser-profile") as usize
            * cyxia_kernel_core::security::network::entropy::INIT_SEED_BYTES;
    let mut randomness = Zeroizing::new([0u8; DRAW_BYTES]);
    let mut standalone = || {
        super::net_entropy::startup_aslr(info, policy.boot_epoch(), &mut randomness[..], || {
            checkpoint().map_err(|_| cyxia_driver_virtio::Error::Busy)
        })
    };
    #[cfg(cyxia_resident_net)]
    if let Some(entropy) = network_entropy {
        checkpoint().map_err(|_| Error::NotReady)?;
        entropy
            .fill_aslr(&mut randomness[..])
            .map_err(|_| Error::NotReady)?;
    } else {
        standalone().map_err(|_| Error::NotReady)?;
    }
    #[cfg(not(cyxia_resident_net))]
    standalone().map_err(|_| Error::NotReady)?;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    task_services::stage_dynamic_entropy(
        policy.boot_epoch(),
        randomness[LAYOUT_DRAW_BYTES..DYNAMIC_END]
            .try_into()
            .map_err(|_| Error::Invalid)?,
    )?;
    #[cfg(feature = "v0303-browser-profile")]
    task_services::browser_profile::stage(
        policy.boot_epoch(),
        randomness[DYNAMIC_END..].try_into().map_err(|_| Error::Invalid)?,
    )?;
    let limits = |index| {
        let offset = index * PAIR_DRAW_BYTES;
        #[cfg(feature = "v0303-browser-profile")]
        if index + 1 == GROUP_CPU {
            return placement::select_browser_image_and_stack(
                randomness[offset..offset + PAIR_DRAW_BYTES].as_chunks().0,
                IMAGE_BYTES as u64,
            );
        }
        placement::select_image_and_stack(
            randomness[offset..offset + PAIR_DRAW_BYTES].as_chunks().0,
            IMAGE_BYTES as u64,
        )
    };
    let layout_at = |index| -> Result<Layout, Error> {
        let (image, stack_top) = limits(index)?;
        Ok(Layout {
            image,
            stack_top,
            #[cfg(cyxia_business_task_services)]
            child: (index + 1 == GROUP_CPU)
                .then(|| limits(BUSINESS_CORES))
                .transpose()?,
            #[cfg(cyxia_business_task_services)]
            anonymous: (index + 1 == GROUP_CPU)
                .then(|| {
                    let geometry = if cfg!(feature = "v0303-browser-runtime-trial") {
                        placement::AnonymousGeometry::BrowserProcess352GiBV2
                    } else if cfg!(feature = "v0303-browser-vm-trial") {
                        placement::AnonymousGeometry::BrowserTrial256GiBV1
                    } else if cfg!(feature = "v0303-vm-table-trial") {
                        placement::AnonymousGeometry::Trial2GiBV1
                    } else {
                        placement::AnonymousGeometry::Legacy2MiB
                    };
                    placement::select_anonymous_region(
                        randomness[PAIR_BYTES..LAYOUT_DRAW_BYTES].as_chunks().0,
                        geometry,
                    )
                })
                .transpose()?,
            #[cfg(cyxia_file_owner_package)]
            file_owner: (index + 1 == file_owner::CPU)
                .then(|| limits(FILE_OWNER_INDEX))
                .transpose()?,
        })
    };
    Ok([layout_at(0)?, layout_at(1)?, layout_at(2)?])
}

fn pa(ptr: *const u8) -> PhysAddr {
    PhysAddr(super::super::phys(ptr as u64))
}

// CPU0 is the single staging writer; each worker accesses only its appointed
// pinned record after publication. The pointer itself grants no ownership.
fn backing(index: usize) -> *mut Backing {
    // SAFETY: all callers prove `index < BUSINESS_CORES` before use.
    unsafe { addr_of_mut!(BACKING).cast::<Backing>().add(index) }
}

fn encode_tables(
    storage: *mut Backing,
    layout: Layout,
    image_flags: [u32; IMAGE_BYTES / PAGE],
) -> Result<u64, Error> {
    // SAFETY: this record is private to the CPU0 staging path. Descriptors
    // are not visible to an EL0 walker until the whole epoch is published.
    let (root, image_mid, stack_mid, image_l3, stack_l3, image, stack) = unsafe {
        (
            &mut (*storage).root.0,
            &mut (*storage).image_middle.0,
            &mut (*storage).stack_middle.0,
            &mut (*storage).image_leaf.0,
            &mut (*storage).stack_leaf.0,
            addr_of!((*storage).image).cast::<u8>(),
            addr_of!((*storage).stack).cast::<u8>(),
        )
    };
    let stack_va = layout.stack_top - ROLE_STACK_BYTES as u64;
    let top_index = |va: u64| (va >> 30 & 511) as usize;
    let middle_index = |va: u64| (va >> 21 & 511) as usize;
    let leaf_index = |va: u64| (va >> 12 & 511) as usize;
    let image_root_index = top_index(layout.image);
    let stack_root_index = top_index(stack_va);
    if image_root_index == stack_root_index || leaf_index(stack_va) == 0 {
        return Err(Error::Denied);
    }
    root[image_root_index] = pa(image_mid.as_ptr().cast()).0 | 3;
    root[stack_root_index] = pa(stack_mid.as_ptr().cast()).0 | 3;
    image_mid[middle_index(layout.image)] = pa(image_l3.as_ptr().cast()).0 | 3;
    stack_mid[middle_index(stack_va)] = pa(stack_l3.as_ptr().cast()).0 | 3;
    for (index, flags) in image_flags.into_iter().enumerate() {
        if flags == 0 {
            continue;
        }
        let address = image.wrapping_add(index * PAGE);
        if flags & 1 != 0 {
            sync_code(address as u64, PAGE);
        }
        install_page(
            &mut image_l3[index],
            pa(address),
            flags & 2 != 0,
            flags & 1 != 0,
        )?;
    }
    for i in 0..ROLE_STACK_BYTES / PAGE {
        install_page(
            &mut stack_l3[leaf_index(stack_va) + i],
            pa(stack.wrapping_add(i * PAGE)),
            true,
            false,
        )?;
    }
    tlbi();
    Ok(pa(root.as_ptr().cast()).0)
}

fn install_page(slot: &mut u64, frame: PhysAddr, write: bool, exec: bool) -> Result<(), Error> {
    use crate::machine::kernel_address::PageAliases;

    let permissions = PagePermissions::new(write, exec).map_err(|_| Error::Denied)?;
    let aliases = PageAliases::for_page(frame.0);
    let kernel_leaf = |writable| {
        let p = PagePermissions::new(writable, false).map_err(|_| Error::Denied)?;
        mmu::encode_leaf(frame, p, mmu::MemoryAttr::Normal).map_err(|_| Error::Denied)
    };
    let user_leaf = mmu::encode_user_leaf(frame, write, exec).map_err(|_| Error::Denied)?;
    let published = if write { 0 } else { kernel_leaf(false)? };
    // SAFETY: the loader exclusively owns the page until publication and
    // has already synchronized any instruction bytes to the point of unification.
    if unsafe { aliases.read() } != Some(kernel_leaf(true)?) || *slot != 0 {
        return Err(Error::Denied);
    }
    unsafe { aliases.write(0) };
    if !write {
        tlbi();
        unsafe { aliases.write(published) };
    }
    *slot = user_leaf;
    let observed = unsafe { aliases.read() }.ok_or(Error::Denied)?;
    mmu::checked_private_role_leaf(frame, permissions, *slot, observed).map_err(|_| Error::Denied)
}

fn stage_package(
    storage: *mut Backing,
    package: &ApprovedPackage,
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    stage_isolated_pie(storage, PACKAGE, package.digest, layout, args, binding)
}

fn stage_isolated_pie(
    storage: *mut Backing,
    package: &[u8],
    digest: [u8; 32],
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    stage_pie_with_stack(
        storage,
        package,
        digest,
        layout,
        args,
        binding,
        false,
        #[cfg(feature = "v0303-native-owner-trial")]
        None,
    )
}

fn stage_pie_with_stack(
    storage: *mut Backing,
    package: &[u8],
    digest: [u8; 32],
    layout: Layout,
    args: &[u8],
    binding: fixed_tables::Binding,
    linux_stack: bool,
    #[cfg(feature = "v0303-native-owner-trial")] owner_profile: Option<
        cyxia_kernel_core::security::startup_catalog_v0199::VerifiedNativeOwnerRuntime,
    >,
) -> Result<(user::Context, fixed_tables::Root), Error> {
    if linux_stack && !cfg!(feature = "v0303-linux-process-trial") {
        return Err(Error::Denied);
    }
    if !placement::validate_image_and_stack(layout.image, layout.stack_top, IMAGE_BYTES as u64) {
        return Err(Error::Denied);
    }
    // Prove all five exact-purpose pages are zero and still writable before
    // taking any mutable reference to this Backing. A sealed or partially
    // encoded retry fails here, before it can touch protected image/table data.
    let staging =
        with_fixed_table_ledger(|ledger| fixed_tables::Staging::prepare(storage, binding, ledger))
            .map_err(|_| Error::Denied)?;
    let _load = super::role_loader::PACKAGE_LOAD.acquire()?;
    // SAFETY: boot's serial CPU0 loader owns this registered scratch buffer.
    let scratch = unsafe { &mut *addr_of_mut!(COPY_BUFFER.0) };
    let input = scratch.get_mut(..package.len()).ok_or(Error::Invalid)?;
    input.copy_from_slice(package);
    let result = (|| {
        #[cfg(feature = "v0303-native-owner-trial")]
        let pie = if let Some(profile) = owner_profile {
            if !linux_stack || profile.package_digest() != digest {
                return Err(Error::Denied);
            }
            PieImage::parse_verified_native_owner(input, digest, profile.execution_model())?
        } else {
            PieImage::parse_verified(input, digest)?
        };
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        let pie = PieImage::parse_verified(input, digest)?;
        // This profile only accepts statically self-relative packages. No
        // unbound relocations, dynamic symbols or loaders are consumed.
        let mut flags = [0u32; IMAGE_BYTES / PAGE];
        // SAFETY: CPU0 has the only access to this unpublished record.
        let image = unsafe { &mut *addr_of_mut!((*storage).image) };
        #[cfg(feature = "v0303-native-owner-trial")]
        pie.stage_native_owner_image(
            image,
            layout.image,
            layout.image,
            layout.image + IMAGE_BYTES as u64,
        )?;
        #[cfg(not(feature = "v0303-native-owner-trial"))]
        pie.stage_private_image(
            image,
            layout.image,
            layout.image,
            layout.image + IMAGE_BYTES as u64,
            &[],
        )?;
        for segment in pie.loads[..pie.load_count].iter().flatten() {
            let start = (segment.virtual_address / PAGE as u64) as usize;
            let end =
                (segment.virtual_address + segment.memory_bytes).div_ceil(PAGE as u64) as usize;
            flags[start..end].fill(segment.flags);
        }
        if let Some((start, bytes)) = pie.relro {
            let end = (start + bytes).div_ceil(PAGE as u64) as usize;
            flags[(start / PAGE as u64) as usize..end].fill(4);
        }
        let stack = unsafe { &mut *addr_of_mut!((*storage).stack) };
        let mut context = user::Context::empty();
        context.pc = layout.image + pie.entry;
        if linux_stack {
            // This bounded static-PIE slice has no argv/env, interpreter, libc
            // or vDSO. Linux argc/argv/envp/auxv are on the aligned EL0 stack;
            // native capability bootstrap bytes are never exposed to it.
            stack.fill(0);
            #[cfg(feature = "v0303-native-owner-trial")]
            {
                context.tpidr_el0 =
                    pie.initialize_native_tls(stack, layout.stack_top - ROLE_STACK_BYTES as u64)?;
            }
            let words = [0u64, 0, 0, 6, PAGE as u64, 9, context.pc, 0, 0, 0];
            let start = stack
                .len()
                .checked_sub(words.len() * 8)
                .ok_or(Error::Invalid)?;
            for (word, out) in words.iter().zip(stack[start..].chunks_exact_mut(8)) {
                out.copy_from_slice(&word.to_le_bytes());
            }
            context.sp = layout.stack_top - (words.len() * 8) as u64;
        } else {
            let stack = stage_spawn_args(stack, layout.stack_top - ROLE_STACK_BYTES as u64, args)
                .map_err(|_| Error::Invalid)?;
            context.sp = stack.sp;
            context.regs[0] = stack.x0;
            context.regs[1] = stack.x1;
        }
        encode_tables(storage, layout, flags)?;
        let tables =
            with_fixed_table_ledger(|ledger| staging.seal(ledger)).map_err(|_| Error::Denied)?;
        Ok((context, tables))
    })();
    scratch.fill(0);
    result
}

fn layout(epoch: u64) -> CpuLayout {
    CpuLayout {
        business_mask: BUSINESS_MASK,
        healthy_mask: ONLINE.load(Ordering::Acquire),
        generation: epoch,
    }
}

fn thread(cpu: usize, epoch: u64) -> ObjectKey {
    // The ordinary business namespace is distinct from privileged role ids.
    ObjectKey {
        id: BUSINESS_THREAD_ID_BASE + cpu as u64,
        generation: epoch,
    }
}

fn try_claim_scheduler() -> bool {
    SCHEDULER_GATE
        .compare_exchange(0, SCHEDULER_HELD, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

pub(super) fn try_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> Option<T> {
    if !try_claim_scheduler() {
        return None;
    }
    Some(access_scheduler(access))
}

fn access_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> T {
    // SAFETY: the lock is acquired only in foreground code. An IRQ never
    // reenters it, both callers own HELD, and no closure retains an address.
    let result = access(unsafe { &mut *addr_of_mut!(SCHEDULER) });
    release_scheduler();
    result
}

fn release_scheduler() {
    // Preserve every registered settlement across release. Clearing the
    // waiter count here would let a new dispatch repeatedly steal the gate.
    if SCHEDULER_GATE.fetch_and(!SCHEDULER_HELD, Ordering::Release) & !SCHEDULER_HELD != 0 {
        signal_scheduler_event();
    }
}

fn signal_scheduler_event() {
    // Publish the unlocked gate before the wake hint. The event is neither
    // scheduler credit nor evidence that any remote CPU has stopped.
    unsafe { core::arch::asm!("dsb ishst", "sev", options(nostack)) };
}

fn wait_scheduler_event() {
    // Settlement owns an active Dispatch and stays IRQ-masked. Unlike the
    // ordinary idle poll, this wait neither arms a timer nor admits IRQ work
    // inside that grant. Real CPU time, including every retry, stays charged.
    unsafe { core::arch::asm!("wfe", options(nostack)) };
}

#[cfg(feature = "v0303-dynamic-runtime-trial")]
fn settlement_timer_available() -> bool {
    let Some(slot @ 1..=BUSINESS_CORES) = cpu::registered_slot() else {
        return false;
    };
    if IDLE_ARMED[slot - 1].load(Ordering::Relaxed) {
        return false;
    }
    let masks: u64;
    let control: u64;
    // SAFETY: EL1 reads only its own interrupt mask and physical timer.
    unsafe {
        core::arch::asm!(
            "mrs {masks}, daif",
            "mrs {control}, cntp_ctl_el0",
            masks = out(reg) masks,
            control = out(reg) control,
            options(nostack, preserves_flags),
        );
    }
    masks & (1 << 7) != 0 && control & 1 == 0
}

#[cfg(feature = "v0303-dynamic-runtime-trial")]
fn pause_contended_settlement() -> bool {
    // Parallel TCG can complete WFE immediately. After repeated retries,
    // request a 50 us local wake. SEV alone cannot wake WFI. A late or
    // early wake conveys no ownership and changes no dispatch timestamps.
    if !settlement_timer_available() {
        return false;
    }
    let frequency = timer::frequency();
    if frequency == 0 {
        return false;
    }
    // SAFETY: secondary bring-up enables the private PPI. This worker
    // returned from EL0, its timer is disabled and IRQs stay masked. It
    // holds a waiter registration, never the scheduler, throughout WFI.
    unsafe { timer::arm_after(frequency.div_ceil(20_000)) };
    if SCHEDULER_GATE.load(Ordering::Acquire) & SCHEDULER_HELD != 0
        && !cpu::exception_admission_closed()
    {
        timer::idle();
    }
    // Deassert before any terminal action or retry. Do not acknowledge
    // an interrupt or change the ordinary idle handler's rearm state.
    unsafe { cpu::disable_timer() };
    true
}

fn scheduler_terminal_check() {
    if cpu::exception_admission_closed() {
        fatal(BUSINESS_FAULT);
    }
}

fn settle_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> T {
    // Both paths return holding the gate. Keep the worker's captured state
    // outside the retry loop and invoke the settlement exactly once.
    claim_settlement();
    access_scheduler(access)
}

fn claim_settlement() {
    scheduler_terminal_check();
    if try_claim_scheduler() {
        return;
    }
    // Register exactly once after contention. The count is finite because
    // each worker settles its sole active Dispatch before selecting another.
    // Reject impossible nesting/overflow without dropping existing waiters.
    SCHEDULER_GATE
        .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |state| {
            if usize::from(state / SCHEDULER_WAITING) >= BUSINESS_CORES {
                None
            } else {
                state.checked_add(SCHEDULER_WAITING)
            }
        })
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let mut immediate_wakes = 0u8;
    loop {
        scheduler_terminal_check();
        let state = SCHEDULER_GATE.load(Ordering::Relaxed);
        if state & SCHEDULER_HELD == 0 {
            // Take the lock and consume only this caller's registration in
            // one atomic transition. Other settlers retain their priority.
            let acquired = state
                .checked_sub(SCHEDULER_WAITING)
                .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                | SCHEDULER_HELD;
            if SCHEDULER_GATE
                .compare_exchange(state, acquired, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        } else {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            {
                if immediate_wakes == 64 {
                    immediate_wakes = 0;
                    if pause_contended_settlement() {
                        // Recheck the terminal latch before retrying the
                        // same registration, including on spurious wakes.
                        continue;
                    }
                }
                immediate_wakes += 1;
            }
            // Registration precedes this observation. A release after it
            // retains the count and sends SEV, including before WFE starts.
            scheduler_terminal_check();
            wait_scheduler_event();
            scheduler_terminal_check();
        }
    }
}

pub(super) fn prepare(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
    slot: usize,
    addresses: Layout,
) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0
        || !(1..=BUSINESS_CORES).contains(&slot)
        || epoch == CLOSED
        || !policy.matches_config_digest(package.config)
        || EPOCH.load(Ordering::Acquire) != 0
    {
        return Err(Error::Denied);
    }
    let bit = 1 << slot;
    let placement = layout(epoch);
    authorize_business_core(
        slot as u16,
        epoch,
        placement.business_mask,
        placement.healthy_mask,
        0,
        0,
    )
    .map_err(|_| Error::Denied)?;
    if PREPARED.load(Ordering::Acquire) & bit != 0 {
        return Err(Error::Stale);
    }
    #[cfg(cyxia_business_realtime)]
    let realtime_contract = {
        let digest = package.digest;
        #[cfg(feature = "v0303-linux-process-trial")]
        let digest = if slot == GROUP_CPU {
            package.linux.digest()
        } else {
            digest
        };
        if package.realtime.config_digest() != package.config {
            return Err(Error::Denied);
        }
        // Resolve the signed relative phase now. The sole Scheduler binds
        // every staged phase to the same protected origin at open().
        let contract = package
            .realtime
            .contract_for(slot as u16, digest, 0)
            .map_err(|_| Error::Denied)?;
        // The native lifecycle ABI supplies the explicit periodic completion
        // boundary. Linux wait/sleep operations do not yet carry that contract.
        // Refuse an unsupported grant instead of silently treating it as GENERAL.
        #[cfg(feature = "v0303-linux-process-trial")]
        if slot == GROUP_CPU && contract.is_some() {
            return Err(Error::Denied);
        }
        // The native timer needs a full turn for delivery and settlement.
        if contract.is_some_and(|c| {
            c.budget_ns < native_turn::NATIVE_TURN_NS || c.deadline_ns < native_turn::NATIVE_TURN_NS
        }) {
            return Err(Error::Denied);
        }
        contract
    };
    let storage = backing(slot - 1);
    let args = &[][..];
    #[cfg(cyxia_file_read_client)]
    let file_args;
    #[cfg(cyxia_file_read_client)]
    let args = if slot == file_owner::CPU && !cfg!(feature = "v0303-dynamic-runtime-trial") {
        file_args = file_owner::client_read::bootstrap(epoch)?;
        &file_args[..]
    } else {
        args
    };
    #[cfg(cyxia_business_task_services)]
    let bootstrap;
    #[cfg(cyxia_business_task_services)]
    let args = if slot == GROUP_CPU {
        bootstrap = package.grant.bootstrap(epoch)?;
        &bootstrap[..]
    } else {
        args
    };
    let task = thread(slot, epoch);
    let binding = fixed_tables::Binding {
        actor: Identity {
            id: task.id,
            generation: task.generation,
        },
        epoch,
        slot,
        asid: 0xB0 + slot as u8,
    };
    #[cfg(feature = "v0303-linux-process-trial")]
    let (context, tables) = if slot == GROUP_CPU {
        stage_pie_with_stack(
            storage,
            LINUX_PACKAGE,
            package.linux.digest(),
            addresses,
            &[],
            binding,
            true,
            #[cfg(feature = "v0303-native-owner-trial")]
            Some(package.grant.native_owner_profile()),
        )?
    } else {
        stage_package(storage, package, addresses, args, binding)?
    };
    #[cfg(not(feature = "v0303-linux-process-trial"))]
    let (context, tables) = stage_package(storage, package, addresses, args, binding)?;
    #[cfg(cyxia_file_read_client)]
    if slot == file_owner::CPU && !cfg!(feature = "v0303-dynamic-runtime-trial") {
        let client = thread(slot, epoch);
        let root = pa(unsafe { addr_of!((*storage).root).cast() }).0;
        file_owner::client_read::bind_client(
            epoch,
            file_owner::StoppedStack::new(
                storage,
                addresses.stack_top,
                root,
                Identity {
                    id: client.id,
                    generation: client.generation,
                },
                0xB0 + slot as u8,
            ),
            &context,
        )?;
    }
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if slot == GROUP_CPU {
        let root = pa(unsafe { addr_of!((*storage).root).cast() }).0;
        file_owner::client_read::bind_runtime_client(
            epoch,
            file_owner::StoppedStack::new(
                storage,
                addresses.stack_top,
                root,
                binding.actor,
                binding.asid,
            ),
            &package.grant.dynamic_profile()?,
        )?;
    }
    let ordinary_group = ObjectKey {
        id: BUSINESS_THREAD_ID_BASE,
        generation: epoch,
    };
    let group = ordinary_group;
    #[cfg(cyxia_business_task_services)]
    let group = if slot == GROUP_CPU {
        task_services::prepare(
            policy,
            package.grant,
            addresses,
            storage,
            tables,
            // Stable process Context storage remains the same across CPUs.
            unsafe { addr_of_mut!(CONTEXTS).cast::<user::Context>().add(slot - 1) },
            #[cfg(feature = "v0303-linux-process-trial")]
            package.linux,
        )?;
        package.grant.group(epoch)
    } else {
        group
    };
    let budget_ns = CPU_BUDGET_NS;
    #[cfg(cyxia_resident_net)]
    let budget_ns = if slot == network_worker::CPU && network_worker::staged(epoch) {
        budget_ns - network_worker::BUDGET_NS
    } else {
        budget_ns
    };
    #[cfg(cyxia_business_task_services)]
    let budget_ns = if slot == GROUP_CPU
        || (cfg!(feature = "v0303-group-parallel-trial") && slot == GROUP_CPU + 1)
    {
        // Every non-root arena context is admitted on CPU3. Leave room for
        // the signed finite context inventory before promising this worker's
        // share; one child reserve would strand the next live descendant.
        // CPU2 retains its original reserve for the independent-child path.
        let child_slots = 1u64;
        #[cfg(feature = "v0303-group-arena-trial")]
        let child_slots = if slot == GROUP_CPU + 1 {
            u64::from(
                package
                    .grant
                    .native_owner_profile()
                    .max_contexts()
                    .checked_sub(1)
                    .ok_or(Error::Invalid)?,
            )
        } else {
            child_slots
        };
        let child_reserve = package
            .grant
            .child_budget_ns
            .checked_mul(child_slots)
            .ok_or(Error::Exhausted)?;
        budget_ns
            .checked_sub(child_reserve)
            .ok_or(Error::Exhausted)?
    } else {
        budget_ns
    };
    #[cfg(cyxia_file_owner_package)]
    let budget_ns = if slot == file_owner::CPU {
        budget_ns
            .checked_sub(package.file_owner.budget_ns())
            .ok_or(Error::Exhausted)?
    } else {
        budget_ns
    };
    try_scheduler(|scheduler| {
        if PREPARED.load(Ordering::Relaxed) == 0 {
            scheduler.register_group(ordinary_group)?;
        }
        if group != ordinary_group {
            scheduler.register_group(group)?;
        }
        let spec = ThreadSpec {
            key: thread(slot, epoch),
            group,
            cpu: slot as u16,
            allowed_mask: bit,
            minimum_ns: 0,
            budget_ns,
        };
        #[cfg(cyxia_business_realtime)]
        if let Some(contract) = realtime_contract {
            return scheduler.stage_realtime(spec, contract, placement, now_ns());
        }
        scheduler.admit(spec, placement, now_ns())
    })
    .ok_or(Error::Busy)?
    .map_err(|_| Error::Denied)?;
    publish_prepared_context(slot, bit, context, tables)
}

fn publish_prepared_context(
    slot: usize,
    bit: u64,
    context: user::Context,
    tables: fixed_tables::Root,
) -> Result<(), Error> {
    // SAFETY: CPU0 is the only writer before the epoch is opened. D01
    // admission succeeded before this initialized context is transferred.
    unsafe {
        addr_of_mut!(CONTEXTS)
            .cast::<user::Context>()
            .add(slot - 1)
            .write(context);
        addr_of_mut!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(slot - 1)
            .write(Some(tables));
    };
    #[cfg(feature = "v0303-group-arena-trial")]
    if slot == GROUP_CPU {
        task_services::install_prepared_root_context()?;
    }
    PREPARED.fetch_or(bit, Ordering::Release);
    Ok(())
}

#[cfg(cyxia_business_task_services)]
pub(super) fn prepare_group_child(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
) -> Result<(), Error> {
    task_services::prepare_child(policy, package)
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn prepare_file_owner(
    policy: &ConfirmedBootPolicy<'_>,
    package: &ApprovedPackage,
    layouts: [Layout; BUSINESS_CORES],
) -> Result<(), Error> {
    let base = layouts[file_owner::CPU - 1];
    let (image, stack_top) = base.file_owner.ok_or(Error::Invalid)?;
    file_owner::prepare(
        policy,
        &package.file_owner,
        Layout {
            image,
            stack_top,
            ..base
        },
    )?;
    file_owner_budget::configure(
        policy.boot_epoch(),
        policy
            .file_service_generation()
            .map_err(|_| Error::Denied)?,
        package.file_owner.budget_ns(),
    );
    Ok(())
}

pub(super) fn seal_prepared(policy: &ConfirmedBootPolicy<'_>) -> Result<(), Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0
        || epoch == 0
        || epoch == CLOSED
        || ONLINE.load(Ordering::Acquire) != REQUIRED_ONLINE
        || PREPARED.load(Ordering::Acquire) != BUSINESS_MASK
        || STAGED_EPOCH.load(Ordering::Acquire) != 0
        || EPOCH.load(Ordering::Acquire) != 0
    {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_business_task_services)]
    if !task_services::prepared(epoch) {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_file_owner_package)]
    if !file_owner::prepared(epoch) {
        return Err(Error::Denied);
    }
    #[cfg(cyxia_resident_net)]
    if network_worker::staged(epoch) {
        try_scheduler(|scheduler| network_worker::admit(scheduler, layout(epoch)))
            .ok_or(Error::Busy)??;
    }
    STAGED_EPOCH.store(epoch, Ordering::Release);
    Ok(())
}

pub(super) fn open(policy: &ConfirmedBootPolicy<'_>) -> Result<u64, Error> {
    let epoch = policy.boot_epoch();
    if cpu::slot() != 0
        || ONLINE.load(Ordering::Acquire) != REQUIRED_ONLINE
        || !is_staged_epoch(epoch)
    {
        return Err(Error::Denied);
    }
    if signed_control::native_active() && signed_control::startup_ready(epoch, now_ns())?.is_none()
    {
        return Err(Error::NotReady);
    }
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let gates = &GATES[1..=BUSINESS_CORES];
    let close_unpublished = |opened: usize| {
        for gate in &gates[..opened] {
            // The worker cannot acquire a turn before EPOCH is published.
            gate.close(token).expect("unpublished business gate");
        }
    };
    for (index, gate) in gates.iter().enumerate() {
        if let Err(error) = gate.open(token) {
            close_unpublished(index);
            return Err(error);
        }
    }
    #[cfg(cyxia_business_task_services)]
    if let Err(error) = task_services::open_vm_admission(epoch) {
        close_unpublished(gates.len());
        return Err(error);
    }
    #[cfg(cyxia_business_realtime)]
    {
        let activated = try_scheduler(|scheduler| realtime::activate(scheduler, epoch, now_ns()))
            .ok_or(Error::Busy)
            .and_then(|result| result.map_err(|_| Error::Denied));
        if let Err(error) = activated {
            #[cfg(cyxia_business_task_services)]
            task_services::fence_vm_admission();
            close_unpublished(gates.len());
            return Err(error);
        }
    }
    // The shared handoff is after all roots, scheduler admissions and target
    // gates have been published. No secondary can observe a partial roster.
    #[cfg(cyxia_resident_net)]
    network_worker::publish(epoch);
    PUBLISHED.store(epoch, Ordering::Relaxed);
    EPOCH.store(epoch, Ordering::Release);
    Ok(BUSINESS_MASK)
}

#[cfg(cyxia_business_task_services)]
pub(super) fn fence_vm_admission() {
    task_services::fence_vm_admission();
}

pub(super) fn close() {
    #[cfg(cyxia_business_task_services)]
    fence_vm_admission();
    #[cfg(cyxia_resident_net)]
    network_worker::close();
    // EPOCH is rechecked after acquiring each individual gate. A grant that
    // entered before this store still owns its exact completion and pages.
    let epoch = EPOCH.swap(CLOSED, Ordering::AcqRel);
    #[cfg(cyxia_business_task_services)]
    if epoch == 0 {
        task_services::abort_prepared();
    }
    if epoch == 0 || epoch == CLOSED {
        return;
    }
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    for gate in &GATES[1..=BUSINESS_CORES] {
        // At most one already-selected dispatch may race the close on this
        // core. Its entry and return are each a potential CAS collision.
        for _ in 0..3 {
            if gate.close(token) != Err(Error::Busy) {
                break;
            }
        }
    }
}

pub(super) fn progress() -> [u64; BUSINESS_CORES] {
    core::array::from_fn(|i| TURNS[i].load(Ordering::Acquire))
}

#[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
pub(super) fn arena_recovery_pending() -> bool {
    task_services::parallel::recovery_pending(PUBLISHED.load(Ordering::Acquire))
}

#[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
pub(super) fn arena_recovery_step(
    deadline: u64,
    checkpoint: &mut dyn FnMut() -> Result<(), SvcError>,
) -> Result<bool, SvcError> {
    if cpu::registered_slot() != Some(0) {
        return Err(SvcError::Unauthorized);
    }
    let epoch = PUBLISHED.load(Ordering::Acquire);
    if !task_services::parallel::recovery_pending(epoch) {
        return Ok(false);
    }
    checkpoint()?;
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    // CPU0 remains the unique configuration writer. Closing a gate retains
    // its active permit through the real architectural return and settlement.
    for gate in &GATES[GROUP_CPU..=GROUP_CPU + 1] {
        match gate.close(token) {
            Ok(()) => (),
            Err(Error::Busy) => return Ok(false),
            Err(_) => return Err(SvcError::Stale),
        }
    }
    task_services::parallel::recover_retirement(epoch, deadline, &mut || {
        checkpoint()?;
        if !GATES[GROUP_CPU..=GROUP_CPU + 1]
            .iter()
            .all(|gate| gate.quiescent())
        {
            return Ok(false);
        }
        Ok(try_scheduler(|scheduler| {
            scheduler.active(GROUP_CPU).is_none() && scheduler.active(GROUP_CPU + 1).is_none()
        }) == Some(true))
    })
}

#[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
pub(super) fn arena_recovery_complete() {
    task_services::parallel::complete_retirement(PUBLISHED.load(Ordering::Acquire));
}

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
pub(super) fn fork_recovery_settlement_failed() {
    task_services::parallel::retirement_settlement_failed(PUBLISHED.load(Ordering::Acquire));
}

pub(crate) fn verify_captured_root(slot: usize) {
    let (active, stopped) = entry_mailboxes(slot, false);
    consume_captured_root(active, stopped);
}

fn consume_captured_root(active: &AtomicU64, stopped: &AtomicU64) {
    let expected = active.swap(0, Ordering::AcqRel);
    let captured = user::captured_user_root();
    if expected == 0 || expected != captured {
        fatal(BUSINESS_FAULT);
    }
    if stopped.swap(captured, Ordering::AcqRel) != 0 {
        fatal(BUSINESS_FAULT);
    }
}

#[cfg(cyxia_business_task_services)]
pub(in super::super) fn tracked_entry_active(slot: usize) -> bool {
    TRACKED_ACTIVE
        .get(slot)
        .is_some_and(|active| active.load(Ordering::Acquire) != 0)
}

#[cfg(cyxia_business_task_services)]
pub(in super::super) fn verify_tracked_capture(slot: usize, kind: u64, status: u64) -> bool {
    if !tracked_entry_active(slot) {
        return false;
    }
    if cpu::registered_slot() != Some(slot) || !matches!(kind, 8 | 9) || status & 0x1f != 0 {
        fatal(BUSINESS_FAULT);
    }
    let (active, stopped) = entry_mailboxes(slot, true);
    consume_captured_root(active, stopped);
    true
}

fn entry_mailboxes(slot: usize, tracked: bool) -> (&'static AtomicU64, &'static AtomicU64) {
    if tracked {
        #[cfg(cyxia_business_task_services)]
        if let (Some(active), Some(stopped)) = (TRACKED_ACTIVE.get(slot), TRACKED_STOPPED.get(slot))
        {
            return (active, stopped);
        }
        fatal(BUSINESS_FAULT);
    }
    let index = slot
        .checked_sub(1)
        .filter(|&index| index < BUSINESS_CORES)
        .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    (&ACTIVE[index], &STOPPED_ROOTS[index])
}

fn park() -> ! {
    // SAFETY: per-CPU vector and GIC interface are already installed.
    unsafe { timer::enable_irqs() };
    loop {
        timer::idle()
    }
}

fn sleep_until(deadline_ns: u64) {
    let ticks = (u128::from(deadline_ns) * u128::from(timer::frequency())).div_ceil(1_000_000_000);
    if let Ok(deadline) = u64::try_from(ticks) {
        let armed = &IDLE_ARMED[cpu::slot() - 1];
        armed.store(true, Ordering::Relaxed);
        // SAFETY: the work loop owns the private timer and runs no task here.
        unsafe {
            timer::arm(deadline);
            timer::enable_irqs();
        }
        timer::idle();
        // A periodic EL1 rearm makes the WFI safe even if the first tick
        // is delivered just before the idle instruction. Mask it before
        // disabling the timer and before any following EL0 transition.
        unsafe {
            core::arch::asm!(
                "msr daifset, #2",
                "isb",
                options(nomem, nostack, preserves_flags)
            );
            cpu::disable_timer();
        }
        armed.store(false, Ordering::Relaxed);
    }
}

/// The SMP PPI handler re-arms a secondary's idle wait. The worker masks
/// and disables that timer before entering EL0.
pub(crate) fn idle_timer_period(slot: usize) -> Option<u64> {
    IDLE_ARMED[slot - 1]
        .load(Ordering::Relaxed)
        .then(|| timer::frequency().div_ceil(500).max(1))
}

fn poll_later() {
    match cpu::registered_slot() {
        // Bootstrap or a registered CPU0 owner has no secondary idle mailbox;
        // its resident timer belongs to another service. Retry the bounded
        // foreground turn without borrowing that timer or indexing slot - 1.
        Some(0) => core::hint::spin_loop(),
        Some(slot) if slot <= BUSINESS_CORES => {
            let now = now_ns();
            let wake = now.saturating_add(POLL_NS);
            #[cfg(cyxia_business_realtime)]
            let wake = realtime::idle_until(slot, now, wake);
            sleep_until(wake);
        }
        _ => fatal(BUSINESS_FAULT),
    }
}

// Staging and retirement retain already-owned obligations while another CPU
// holds the canonical ledger. Retry only failure to acquire that gate: once
// the closure has run, even its Busy/error is returned without replaying it.
// Each secondary wait returns through its existing bounded idle/timer path;
// unpublished CPU0 has no secondary idle slot and only retries the atomic gate.
fn with_fixed_table_ledger<T>(
    operation: impl FnOnce(&cyxia_kernel_core::frame_meta_v0199::Ledger<'static>) -> Result<T, SvcError>,
) -> Result<T, SvcError> {
    let mut operation = Some(operation);
    loop {
        let result = with_static_table_ledger(|ledger| {
            operation.take().unwrap_or_else(|| fatal(BUSINESS_FAULT))(ledger)
        });
        if operation.is_none() {
            return result;
        }
        match result {
            Err(SvcError::Busy) => match cpu::registered_slot() {
                Some(0) => core::hint::spin_loop(),
                Some(_) => poll_later(),
                None => return Err(SvcError::Unauthorized),
            },
            result => return result,
        }
    }
}

fn clear_fixed_root(tables: fixed_tables::Root) {
    with_fixed_table_ledger(|ledger| tables.clear(ledger))
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

fn invalidate_user_asid(asid: u8) {
    let operand = u64::from(asid) << 48;
    // SAFETY: these ASIDs were uniquely reserved for the pinned business
    // contexts. The completion barriers cover all PEs before backing reuse.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

#[cfg(cyxia_business_task_services)]
fn invalidate_local_user_asid(asid: u16) {
    let operand = u64::from(asid) << 48;
    // SAFETY: this actual CPU services a protected request for a boot-unique
    // ASID whose owner has frozen entry and published invalid descriptors.
    // ASIDE1 is deliberately local. Its DSB/ISB precedes this CPU's ACK; a
    // broadcast from another PE is never substituted for that completion.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi aside1, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
#[allow(clippy::too_many_arguments)]
fn observe_fork_retirement(
    slot: usize,
    origin: task_services::parallel::fork_observation::Origin,
    error: Option<cyxia_prototype::domains::Error>,
    expected_epoch: u64,
    observed_epoch: u64,
    at_ns: u64,
    dispatch: Option<cyxia_prototype::domains::tasks::Dispatch>,
    actual_ns: Option<u64>,
    context: Option<&user::Context>,
) {
    use task_services::parallel::fork_observation::{self, Turn};
    let task = dispatch.map_or_else(|| thread(slot, expected_epoch), |grant| grant.thread);
    let turn = dispatch.map(|grant| Turn {
        sequence: grant.sequence,
        reserved_ns: grant.reserved_ns,
        actual_ns,
        started_ns: grant.started_ns,
        finished_ns: actual_ns.map(|_| at_ns),
        window: grant.window,
    });
    // The outer worker Context belongs only to its own fixed task. A
    // parallel child has already returned its Context to the Group owner.
    let context = context.filter(|_| task == thread(slot, expected_epoch));
    fork_observation::record(slot, origin, error.map(|error| error as u64),
        expected_epoch, observed_epoch, at_ns, task, turn, context);
}

fn remove_retiring_worker(
    slot: usize,
    task: ObjectKey,
) -> Option<Result<(), cyxia_prototype::domains::Error>> {
    #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
    if slot == GROUP_CPU && task_services::parallel::root_retirement_complete(task) {
        // The arena already removed this exact actor after its real Dispatch
        // settled. Its terminal proof, not a scheduler Stale error, discharges
        // this worker's duplicate removal obligation.
        return Some(Ok(()));
    }
    let _ = slot;
    try_scheduler(|scheduler| scheduler.remove(task))
}

fn retire(
    slot: usize,
    task: ObjectKey,
    storage: *mut Backing,
    context: &mut user::Context,
    #[cfg(cyxia_business_task_services)] group: &mut Option<&mut task_services::Group>,
) -> ! {
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    observe_fork_retirement(slot,
        task_services::parallel::fork_observation::Origin::RetireFallback, None,
        task.generation, EPOCH.load(Ordering::Acquire), now_ns(), None, None, Some(context));
    // Capture entry before FILE/root/scheduler cleanup. Earlier classified
    // termination records win; this fallback cannot turn retirement into PASS.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if file_worker_observation::observes(slot) {
        file_worker_observation::record(
            slot,
            file_worker_observation::Origin::RetireFallback,
            None,
            task.generation,
            EPOCH.load(Ordering::Acquire),
            now_ns(),
            task,
            None,
            layout(task.generation),
            None,
            Some([context.esr, context.far, context.pc]),
            TURNS[slot - 1].load(Ordering::Acquire),
        );
    }
    #[cfg(feature = "v0303-native-ipc-trial")]
    if slot == GROUP_CPU || slot == GROUP_CPU + 1 {
        task_services::native_runtime::ipc::worker_retired(slot, task, context);
    }
    #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
    if slot == GROUP_CPU + 1 {
        // This executor also owns every admitted arena child. Publish the
        // independent drain before clearing only its unrelated fixed worker.
        task_services::parallel::request_retirement(task.generation);
    }
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU {
        task_services::parallel::retire(task.generation);
    }
    #[cfg(cyxia_file_owner_package)]
    file_owner::retire(slot, task.generation);
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = group {
        group.retire();
    }
    // The sole owner is stopped in EL1. The fixed table token remains bound
    // to its actor and ASID, and clear completes the real ASID invalidation
    // before scheduler retirement can discharge any later obligation.
    let tables = unsafe {
        addr_of!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(slot - 1)
            .read()
    }
    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    if !tables.bound_to(
        storage,
        Identity {
            id: task.id,
            generation: task.generation,
        },
        slot,
        0xB0 + slot as u8,
    ) {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(feature = "v0303-group-parallel-trial")]
    if slot == GROUP_CPU {
        task_services::parallel::clear_parent_root(
            Identity {
                id: task.id,
                generation: task.generation,
            },
            tables,
        );
    } else {
        clear_fixed_root(tables);
    }
    #[cfg(not(feature = "v0303-group-parallel-trial"))]
    clear_fixed_root(tables);
    *context = user::Context::empty();
    loop {
        if let Some(result) = remove_retiring_worker(slot, task) {
            if result.is_ok() {
                #[cfg(feature = "v0303-linux-process-trial")]
                if let Some(group) = group {
                    group.finish_linux_retirement();
                }
                #[cfg(feature = "v0303-group-parallel-trial")]
                if slot == GROUP_CPU {
                    task_services::parallel::retirement_complete(task.generation);
                }
                RETIRED.fetch_or(1 << slot, Ordering::Release);
            }
            break;
        }
        poll_later();
    }
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = group {
        group.release_foreground();
    }
    recovery::stop_business_writer();
    #[cfg(cyxia_resident_net)]
    if slot == network_worker::CPU {
        network_worker::after_business_exit();
    }
    park()
}

struct Stopped {
    event: signed_exec_trap::Return,
    root_asid: u64,
}

fn enter(
    index: usize,
    context: &mut user::Context,
    tables: fixed_tables::Root,
    exec: signed_exec_trap::Execution,
    deadline: u64,
) -> Option<Stopped> {
    enter_tracked(
        index
            .checked_add(1)
            .unwrap_or_else(|| fatal(BUSINESS_FAULT)),
        context,
        tables,
        exec,
        deadline,
        #[cfg(cyxia_business_task_services)]
        None,
    )
}

fn enter_tracked(
    slot: usize,
    context: &mut user::Context,
    tables: fixed_tables::Root,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    #[cfg(cyxia_business_task_services)] mut owner: Option<&mut task_services::Group>,
) -> Option<Stopped> {
    if cpu::registered_slot() != Some(slot) || !crate::machine::table_window::closed() {
        fatal(BUSINESS_FAULT);
    }
    // Mailboxes belong to the actual executing CPU. A root's seal slot names
    // its immutable construction identity, not its current execution CPU.
    #[cfg(cyxia_business_task_services)]
    let legacy = owner.is_none();
    #[cfg(not(cyxia_business_task_services))]
    let legacy = true;
    let (active, stopped) = entry_mailboxes(slot, !legacy);
    if legacy && slot != tables.slot() {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(cyxia_business_task_services)]
    if legacy {
        match task_services::owner_context::registered_root(
            tables.address(),
            u16::from(tables.asid()),
        ) {
            Ok(None) => {}
            // An unrelated runtime registration may hold its bounded writer
            // gate. Nothing has entered EL0 or changed the entry mailboxes:
            // settle this turn and repeat every check on a later dispatch.
            Err(SvcError::Busy) => return None,
            Ok(Some(_)) | Err(_) => fatal(BUSINESS_FAULT),
        }
    }
    if !is_live_epoch(tables.epoch()) {
        return None;
    }
    match with_static_table_ledger(|ledger| tables.validate_for_enter(ledger)) {
        Ok(()) => {}
        // This turn has not touched ACTIVE or entered EL0. Let the caller
        // settle its actual foreground cost and retry a later dispatch.
        Err(SvcError::Busy) => return None,
        Err(SvcError::Unauthorized) if !is_live_epoch(tables.epoch()) => return None,
        Err(_) => fatal(BUSINESS_FAULT),
    }
    if !is_live_epoch(tables.epoch()) {
        return None;
    }
    let root = tables.address();
    let asid = tables.asid();
    context.kind = 0;
    if stopped.load(Ordering::Acquire) != 0 {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = owner.as_mut() {
        match group.observe_owner_enter(tables, context) {
            Ok(()) => (),
            Err(SvcError::Busy) => return None,
            Err(_) => fatal(BUSINESS_FAULT),
        }
    }
    active.store(root | u64::from(asid) << 48, Ordering::Release);
    // SAFETY: its registered foreground alone runs this root and boot-unique
    // ASID. The tracked path records this actual CPU before enabling EL0.
    // Native VM edits occur only in its stopped EL1 turn. The table owner
    // holds parent references and completes descriptor/TLB changes before
    // returning; the actual local copy/edit slots above are empty. Retirement
    // disconnects each managed subtree before reclaim and then the root.
    // The timer still bounds the outstanding dispatch grant.
    unsafe {
        timer::arm(deadline);
        user::enter_owned_until_retired(context, root, asid);
        cpu::disable_timer();
    }
    let root_asid = stopped.swap(0, Ordering::AcqRel);
    if active.swap(0, Ordering::AcqRel) != 0
        || context.kind == 0
        || root_asid != root | u64::from(asid) << 48
    {
        fatal(BUSINESS_FAULT);
    }
    #[cfg(cyxia_business_task_services)]
    if let Some(group) = owner {
        group
            .observe_owner_stopped(context)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        #[cfg(feature = "v0303-native-owner-trial")]
        group
            .acknowledge_stop_capture(context, root_asid)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    }
    Some(Stopped {
        event: exec.handle_return(context),
        root_asid,
    })
}

pub(crate) fn worker(slot: usize) -> ! {
    assert!((1..=BUSINESS_CORES).contains(&slot) && cpu::slot() == slot);
    // SAFETY: this registered secondary alone initializes its PMU counter.
    unsafe { timer::init_cpu_accounting() };
    let epoch = loop {
        match EPOCH.load(Ordering::Acquire) {
            0 => sleep_until(now_ns().saturating_add(STARTUP_POLL_NS)),
            CLOSED => match PUBLISHED.load(Ordering::Acquire) {
                0 => {
                    #[cfg(cyxia_resident_net)]
                    if slot == network_worker::CPU {
                        network_worker::retire_owned();
                    }
                    park()
                }
                retired_epoch => break retired_epoch,
            },
            epoch => break epoch,
        }
    };
    let index = slot - 1;
    let storage = backing(index);
    // SAFETY: the epoch publication handed this secondary its private context.
    let context = unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<user::Context>().add(index) };
    let tables = unsafe {
        addr_of!(ROOTS)
            .cast::<Option<fixed_tables::Root>>()
            .add(index)
            .read()
    }
    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
    #[cfg(cyxia_file_read_client)]
    let root = tables.address();
    #[cfg(cyxia_file_read_client)]
    let asid = tables.asid();
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let thread = thread(slot, epoch);
    #[cfg(cyxia_business_task_services)]
    let mut group = task_services::take(slot, epoch);
    let exit_margin = EXIT_MARGIN_NS;
    #[cfg(cyxia_file_read_client)]
    let exit_margin = if slot == file_owner::CPU {
        file_owner::EXIT_MARGIN_NS
    } else {
        exit_margin
    };
    #[cfg(cyxia_business_task_services)]
    let exit_margin = if group.is_some() {
        TASK_SERVICE_EXIT_MARGIN_NS
    } else {
        exit_margin
    };
    let observed_epoch = EPOCH.load(Ordering::Acquire);
    if observed_epoch != epoch {
        #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
        observe_fork_retirement(slot,
            task_services::parallel::fork_observation::Origin::AfterTakeEpoch, None,
            epoch, observed_epoch, now_ns(), None, None, Some(context));
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        worker_observation::record(
            slot,
            worker_observation::Origin::AfterTakeEpoch,
            None,
            epoch,
            observed_epoch,
            now_ns(),
            thread,
            0,
            layout(epoch),
            None,
        );
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if file_worker_observation::observes(slot) {
            file_worker_observation::record(
                slot,
                file_worker_observation::Origin::AfterTakeEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                None,
                layout(epoch),
                None,
                Some([context.esr, context.far, context.pc]),
                TURNS[index].load(Ordering::Acquire),
            );
        }
        retire(
            slot,
            thread,
            storage,
            context,
            #[cfg(cyxia_business_task_services)]
            &mut group,
        );
    }
    let exec = signed_exec_trap::Execution::configure().unwrap_or_else(|| fatal(BUSINESS_FAULT));
    let mut sleeping_until = None;
    loop {
        #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
        if (slot == GROUP_CPU || slot == GROUP_CPU + 1)
            && task_services::parallel::retirement_requested(epoch)
        {
            retire(slot, thread, storage, context, &mut group);
        }
        let observed_epoch = EPOCH.load(Ordering::Acquire);
        if observed_epoch != epoch {
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            observe_fork_retirement(slot,
                task_services::parallel::fork_observation::Origin::LoopEpoch, None,
                epoch, observed_epoch, now_ns(), None, None, Some(context));
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            worker_observation::record(
                slot,
                worker_observation::Origin::LoopEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                0,
                layout(epoch),
                None,
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if file_worker_observation::observes(slot) {
                file_worker_observation::record(
                    slot,
                    file_worker_observation::Origin::LoopEpoch,
                    None,
                    epoch,
                    observed_epoch,
                    now_ns(),
                    thread,
                    None,
                    layout(epoch),
                    None,
                    Some([context.esr, context.far, context.pc]),
                    TURNS[index].load(Ordering::Acquire),
                );
            }
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
        #[cfg(cyxia_business_task_services)]
        if let Some(group) = group.as_mut() {
            group.wake();
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        task_services::parallel::wake(epoch);
        #[cfg(cyxia_file_owner_package)]
        file_owner::wake(slot, epoch);
        if let Some(wake_ns) = sleeping_until {
            let start_ns = now_ns();
            if start_ns < wake_ns {
                #[cfg(cyxia_resident_net)]
                let network_ready = network_worker::running_on(slot, epoch);
                #[cfg(not(cyxia_resident_net))]
                let network_ready = false;
                let other_ready = network_ready;
                #[cfg(cyxia_business_task_services)]
                let other_ready =
                    other_ready || group.as_ref().is_some_and(|group| group.has_child());
                #[cfg(cyxia_file_owner_package)]
                let other_ready = other_ready || file_owner::thread(slot, epoch).is_some();
                if !other_ready {
                    sleep_until(wake_ns.min(start_ns.saturating_add(POLL_NS)));
                    continue;
                }
            } else {
                match try_scheduler(|scheduler| scheduler.set_runnable(thread, true, now_ns())) {
                    Some(Ok(())) => sleeping_until = None,
                    Some(Err(_)) => fatal(BUSINESS_FAULT),
                    None => {
                        poll_later();
                        continue;
                    }
                }
            }
        }
        let Ok(permit) = GATES[slot].try_enter(token) else {
            poll_later();
            continue;
        };
        let observed_epoch = EPOCH.load(Ordering::Acquire);
        if observed_epoch != epoch {
            drop(permit);
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            observe_fork_retirement(slot,
                task_services::parallel::fork_observation::Origin::AfterPermitEpoch, None,
                epoch, observed_epoch, now_ns(), None, None, Some(context));
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            worker_observation::record(
                slot,
                worker_observation::Origin::AfterPermitEpoch,
                None,
                epoch,
                observed_epoch,
                now_ns(),
                thread,
                0,
                layout(epoch),
                None,
            );
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if file_worker_observation::observes(slot) {
                file_worker_observation::record(
                    slot,
                    file_worker_observation::Origin::AfterPermitEpoch,
                    None,
                    epoch,
                    observed_epoch,
                    now_ns(),
                    thread,
                    None,
                    layout(epoch),
                    None,
                    Some([context.esr, context.far, context.pc]),
                    TURNS[index].load(Ordering::Acquire),
                );
            }
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
        let placement = layout(epoch);
        let started = timer::cpu_ticks();
        let dispatched = try_scheduler(|scheduler| {
            let mut operation_now_ns = now_ns();
            let mut rejected_sequence = 0;
            #[cfg(any(feature = "v0303-dynamic-runtime-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"))))]
            let mut rejected_dispatch = None;
            let result = (|| {
                let dispatch = scheduler.dispatch_with_window_headroom(
                    slot,
                    placement,
                    operation_now_ns,
                    MAX_SLICE_NS,
                    HEADROOM_NS,
                )?;
                #[cfg(cyxia_business_realtime)]
                {
                    realtime::update_alarm(scheduler, slot);
                    if dispatch.is_none() && realtime::terminal(scheduler, thread) {
                        return Err(cyxia_prototype::domains::Error::Expired);
                    }
                }
                #[cfg(cyxia_resident_net)]
                let dispatch = dispatch.map(|grant| {
                    if grant.thread == network_worker::thread(epoch)
                        && grant.reserved_ns == MAX_SLICE_NS
                    {
                        scheduler
                            .resize_dispatch(grant, network_worker::MAX_SLICE_NS)
                            .unwrap_or(grant)
                    } else {
                        grant
                    }
                });
                #[cfg(feature = "v0303-realtime")]
                let guarded = native_turn::guarded(scheduler, thread);
                #[cfg(feature = "v0303-realtime")]
                let dispatch = if guarded {
                    dispatch.map(|grant| native_turn::reserve_stop(scheduler, grant, thread))
                } else {
                    dispatch
                };
                let too_short = |grant: cyxia_prototype::domains::tasks::Dispatch| {
                    #[cfg(feature = "v0303-realtime")]
                    if guarded && grant.thread == thread {
                        return grant.reserved_ns < native_turn::NATIVE_TURN_NS;
                    }
                    // For the browser image, defer a full leaf scan or BBM
                    // preparation rather than entering on a residual slice.
                    #[cfg(all(
                        cyxia_business_task_services,
                        feature = "v0303-browser-image-trial"
                    ))]
                    if slot == GROUP_CPU && grant.thread == thread {
                        return grant.reserved_ns < MAX_SLICE_NS;
                    }
                    grant.reserved_ns <= exit_margin
                };
                // Do not enter a non-cooperative native root on a short
                // window tail. Service and child receipts keep their own
                // limits. Unselected roots can retry after replenishment.
                if let Some(grant) = dispatch
                    && too_short(grant)
                {
                    rejected_sequence = grant.sequence;
                    #[cfg(any(feature = "v0303-dynamic-runtime-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"))))]
                    {
                        rejected_dispatch = Some(grant);
                    }
                    operation_now_ns = now_ns();
                    scheduler.cancel_unstarted(grant, operation_now_ns)?;
                    #[cfg(cyxia_business_realtime)]
                    if realtime::unusable(scheduler, grant, exit_margin, operation_now_ns)? {
                        return Err(cyxia_prototype::domains::Error::Budget);
                    }
                    return Ok::<_, cyxia_prototype::domains::Error>(None);
                }
                #[cfg(cyxia_business_realtime)]
                if let Some(grant) = dispatch {
                    realtime::dispatched(scheduler, grant);
                }
                Ok(dispatch)
            })();
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            if let Err(error) = result
                && error != cyxia_prototype::domains::Error::Busy
            {
                use task_services::parallel::fork_observation::Origin;
                let origin = if rejected_sequence == 0 {
                    Origin::DispatchRejected
                } else {
                    Origin::UnstartedCancelFailed
                };
                observe_fork_retirement(slot, origin, Some(error), epoch,
                    EPOCH.load(Ordering::Acquire), operation_now_ns, rejected_dispatch,
                    None, Some(context));
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if let Err(error) = result
                && error != cyxia_prototype::domains::Error::Busy
            {
                let origin = if rejected_sequence == 0 {
                    worker_observation::Origin::DispatchRejected
                } else {
                    worker_observation::Origin::UnstartedCancelFailed
                };
                worker_observation::record(
                    slot,
                    origin,
                    Some(error),
                    epoch,
                    EPOCH.load(Ordering::Acquire),
                    operation_now_ns,
                    thread,
                    rejected_sequence,
                    placement,
                    Some(scheduler),
                );
                if file_worker_observation::observes(slot) {
                    let origin = if rejected_dispatch.is_some() {
                        file_worker_observation::Origin::UnstartedCancelFailed
                    } else {
                        file_worker_observation::Origin::DispatchRejected
                    };
                    let turn = rejected_dispatch.map(|dispatch| file_worker_observation::Turn {
                        dispatch,
                        actual_ns: None,
                        finished_ns: None,
                        state: None,
                        entered: None,
                        failed: None,
                        timing: None,
                    });
                    let base_context = rejected_dispatch
                        .is_none_or(|dispatch| dispatch.thread == thread)
                        .then_some([context.esr, context.far, context.pc]);
                    file_worker_observation::record(
                        slot,
                        origin,
                        Some(error),
                        epoch,
                        EPOCH.load(Ordering::Acquire),
                        operation_now_ns,
                        thread,
                        turn,
                        placement,
                        Some(scheduler),
                        base_context,
                        TURNS[index].load(Ordering::Acquire),
                    );
                }
            }
            result
        });
        let Some(Ok(Some(dispatch))) = dispatched else {
            drop(permit);
            // Busy is a pre-admission refusal: no new Dispatch exists to
            // settle or refund. Retain the context and original obligations
            // for the existing bounded poll, just as when the gate is held.
            if matches!(dispatched, Some(Err(error)) if error != cyxia_prototype::domains::Error::Busy)
            {
                retire(
                    slot,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                );
            }
            poll_later();
            continue;
        };
        #[cfg(feature = "v0303-group-parallel-trial")]
        if task_services::parallel::owns(dispatch.thread) {
            let margin = TASK_SERVICE_EXIT_MARGIN_NS;
            let remaining = dispatch
                .reserved_ns
                .saturating_sub(margin)
                .saturating_sub(timer::cpu_elapsed_ns(started));
            let now = now_ns();
            let latest = dispatch.stop_at_ns.saturating_sub(margin);
            let wall = remaining.min(latest.saturating_sub(now));
            #[cfg(cyxia_business_realtime)]
            let wall = native_turn::timer_interval(wall);
            let deadline_ns = now.saturating_add(wall);
            let deadline = u64::try_from(
                u128::from(deadline_ns) * u128::from(timer::frequency()) / 1_000_000_000,
            )
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            let turn = if wall != 0 && is_live_epoch(epoch) {
                task_services::parallel::drive(
                    slot,
                    dispatch.thread,
                    context,
                    &mut sleeping_until,
                    exec,
                    deadline,
                    deadline_ns,
                )
            } else {
                task_services::parallel::Turn {
                    state: RunState::Runnable,
                    code: 0,
                    entered: false,
                    continued: false,
                }
            };
            let (settled, cost, finished) = settle_scheduler(|scheduler| {
                let cost = timer::cpu_elapsed_ns(started);
                let finished = now_ns();
                #[cfg(not(cyxia_business_realtime))]
                let settled =
                    scheduler.settle_dispatch(dispatch, cost, turn.state, finished, turn.entered);
                #[cfg(cyxia_business_realtime)]
                let settled = realtime::settle_dispatch(
                    scheduler,
                    dispatch,
                    cost,
                    finished,
                    realtime::Turn {
                        state: turn.state,
                        entered: turn.entered,
                        failed: false,
                        periodic_sleep: None,
                    },
                );
                #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
                if settled.is_err() {
                    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
                    observe_fork_retirement(slot,
                        task_services::parallel::fork_observation::Origin::ParallelSettlementFailed,
                        settled.err(), epoch, EPOCH.load(Ordering::Acquire), finished,
                        Some(dispatch), Some(cost), Some(context));
                    // A peer may remove this last Context as soon as the
                    // scheduler unlocks. Latch failure and close custody
                    // first; this handoff performs scalar atomics only.
                    #[cfg(feature = "v0303-native-ipc-trial")]
                    if let Err(error) = settled {
                        task_services::native_runtime::ipc::settlement_failed(
                            dispatch,
                            error,
                            cost,
                            finished,
                            deadline_ns,
                            &turn,
                        );
                    }
                    task_services::parallel::request_retirement(epoch);
                }
                (settled, cost, finished)
            });
            drop(permit);
            let parent = dispatch.thread == self::thread(GROUP_CPU, epoch);
            #[cfg(not(feature = "v0303-group-arena-trial"))]
            task_services::parallel::observe_child_dispatch(
                dispatch.thread,
                slot,
                dispatch.reserved_ns,
                cost,
                finished,
                settled,
                turn.continued,
                turn.entered,
                dispatch.started_ns,
                dispatch.window,
            );
            task_services::parallel::observe(
                dispatch.thread,
                dispatch.reserved_ns,
                cost,
                finished,
                settled.is_ok(),
                turn.continued,
            );
            if settled.is_err() {
                #[cfg(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
                {
                    // The failed settlement already published the independent
                    // recovery request before releasing Scheduler ownership.
                    continue;
                }
                #[cfg(not(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))))]
                if !parent {
                    task_services::parallel::retire_child(dispatch.thread, 125);
                    continue;
                }
                #[cfg(not(any(feature = "v0303-group-arena-trial", all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))))]
                retire(slot, thread, storage, context, &mut group);
            }
            if parent && turn.entered {
                let _ = TURNS[index].fetch_update(Ordering::Release, Ordering::Relaxed, |turns| {
                    turns.checked_add(1)
                });
            }
            if turn.state == RunState::Exited {
                #[cfg(not(feature = "v0303-group-arena-trial"))]
                if parent {
                    retire(slot, thread, storage, context, &mut group);
                }
                task_services::parallel::retire_child(dispatch.thread, turn.code);
            }
            continue;
        }
        #[cfg(cyxia_resident_net)]
        if dispatch.thread == network_worker::thread(epoch) {
            let state = network_worker::advance(dispatch, started);
            let settled = settle_scheduler(|scheduler| {
                scheduler.complete(dispatch, timer::cpu_elapsed_ns(started), state, now_ns())
            });
            drop(permit);
            if settled.is_err() {
                network_worker::close();
                retire(
                    slot,
                    thread,
                    storage,
                    context,
                    #[cfg(cyxia_business_task_services)]
                    &mut group,
                );
            }
            if state == RunState::Exited {
                network_worker::retire_owned();
            }
            continue;
        }
        #[cfg(cyxia_business_task_services)]
        if dispatch.thread == thread
            && EPOCH.load(Ordering::Acquire) == epoch
            && let Some(group) = group.as_mut()
        {
            group.finish_owner_work(context);
        }
        #[cfg(cyxia_file_owner_package)]
        let owner_turn = file_owner::thread(slot, epoch) == Some(dispatch.thread);
        #[cfg(cyxia_file_owner_package)]
        let exit_margin = if owner_turn {
            file_owner::EXIT_MARGIN_NS
        } else {
            exit_margin
        };
        let remaining = dispatch
            .reserved_ns
            .saturating_sub(exit_margin)
            .saturating_sub(timer::cpu_elapsed_ns(started));
        let now = now_ns();
        let latest = dispatch.stop_at_ns.saturating_sub(exit_margin);
        let wall = remaining.min(latest.saturating_sub(now));
        #[cfg(feature = "v0303-realtime")]
        let wall = native_turn::timer_interval(wall);
        let deadline =
            (u128::from(now.saturating_add(wall)) * u128::from(timer::frequency())) / 1_000_000_000;
        let mut entered = wall != 0 && EPOCH.load(Ordering::Acquire) == epoch;
        let mut failed = false;
        #[cfg(cyxia_business_realtime)]
        let mut periodic_sleep = None;
        #[cfg(cyxia_business_task_services)]
        let mut child_exit = 0;
        #[cfg(feature = "v0303-linux-process-trial")]
        let linux_setup_ns = timer::cpu_elapsed_ns(started);
        #[cfg(feature = "v0303-linux-process-trial")]
        let mut linux_continued = false;
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        let mut turn_path = file_worker_observation::TurnPath::NotEntered;
        let next = 'turn: {
            if !entered {
                break 'turn RunState::Runnable;
            }
            let deadline = u64::try_from(deadline).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            #[cfg(cyxia_file_owner_package)]
            if owner_turn {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::FileOwner;
                }
                let (state, ran) = file_owner::drive(
                    slot,
                    epoch,
                    exec,
                    deadline,
                    #[cfg(feature = "v0303-dynamic-runtime-trial")]
                    (started, &dispatch),
                );
                entered = ran;
                break 'turn state;
            }
            #[cfg(cyxia_business_task_services)]
            if dispatch.thread != thread {
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::GroupChild;
                }
                let group = group
                    .as_mut()
                    .filter(|group| group.child_key() == dispatch.thread)
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let (state, code, ran) = group.drive_child(exec, deadline);
                entered = ran;
                child_exit = code;
                break 'turn state;
            }
            #[cfg(feature = "v0303-linux-process-trial")]
            if let Some(group) = group.as_mut()
                && let Some(state) = group.resume_linux(context, now.saturating_add(wall))
            {
                // Continuation work consumes this dispatch, without a
                // second EL0 entry or a replacement Linux request key.
                linux_continued = true;
                entered = false;
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::LinuxContinuation;
                }
                break 'turn state;
            }
            let returned = enter_tracked(
                slot,
                context,
                tables,
                exec,
                deadline,
                #[cfg(cyxia_business_task_services)]
                group.as_deref_mut(),
            );
            let Some(returned) = returned else {
                entered = false;
                #[cfg(feature = "v0303-dynamic-runtime-trial")]
                {
                    turn_path = file_worker_observation::TurnPath::EntryRefused;
                }
                break 'turn RunState::Runnable;
            };
            #[cfg(feature = "v0303-linux-process-trial")]
            if let Some(group) = group.as_mut() {
                group.authenticate_linux_stop(returned.root_asid);
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            {
                turn_path = match &returned.event {
                    signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Timer,
                    signed_exec_trap::Return::Yield => file_worker_observation::TurnPath::Yield,
                    signed_exec_trap::Return::Emulated => {
                        file_worker_observation::TurnPath::Emulated
                    }
                    signed_exec_trap::Return::TerminateTask => {
                        file_worker_observation::TurnPath::TerminateTask
                    }
                    signed_exec_trap::Return::Syscall => file_worker_observation::TurnPath::Syscall,
                    signed_exec_trap::Return::FailStop => {
                        file_worker_observation::TurnPath::FailStop
                    }
                };
            }
            match returned.event {
                signed_exec_trap::Return::Timer
                | signed_exec_trap::Return::Yield
                | signed_exec_trap::Return::Emulated => RunState::Runnable,
                signed_exec_trap::Return::TerminateTask => {
                    #[cfg(cyxia_business_task_services)]
                    if group
                        .as_mut()
                        .is_some_and(|group| group.fault(context, returned.root_asid))
                    {
                        break 'turn RunState::Runnable;
                    }
                    let actor = Identity {
                        id: thread.id,
                        generation: thread.generation,
                    };
                    recovery::record_business_failure(actor, context.esr, context.far)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    #[cfg(feature = "v0303-dynamic-runtime-trial")]
                    if let Some(group) = group.as_mut() {
                        break 'turn group.dynamic_fault_exit(context, now.saturating_add(wall));
                    }
                    failed = true;
                    RunState::Exited
                }
                signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
                signed_exec_trap::Return::Syscall => {
                    #[cfg(cyxia_business_realtime)]
                    if dispatch.thread == thread {
                        let native_abi = true;
                        #[cfg(feature = "v0303-linux-process-trial")]
                        let native_abi = slot != GROUP_CPU;
                        periodic_sleep = realtime::sleep_request(context, native_abi);
                    }
                    #[cfg(cyxia_business_task_services)]
                    if let Some(group) = group.as_mut() {
                        #[cfg(feature = "v0303-linux-process-trial")]
                        let syscall_deadline = now.saturating_add(wall);
                        #[cfg(not(feature = "v0303-linux-process-trial"))]
                        let syscall_deadline = latest;
                        break 'turn group.syscall(
                            context,
                            &mut sleeping_until,
                            syscall_deadline,
                            returned.root_asid,
                        );
                    }
                    #[cfg(cyxia_file_read_client)]
                    if file_owner::client_read::client_syscall(
                        epoch,
                        Identity {
                            id: thread.id,
                            generation: thread.generation,
                        },
                        root,
                        asid,
                        context,
                    ) {
                        break 'turn RunState::Runnable;
                    }
                    lifecycle_syscall(context, &mut sleeping_until)
                }
            }
        };
        #[cfg(feature = "v0303-linux-process-trial")]
        let linux_before_settle_ns = timer::cpu_elapsed_ns(started);
        let (settled, _cost, _finished_ns) = settle_scheduler(|scheduler| {
            let cost = timer::cpu_elapsed_ns(started);
            let finished_ns = now_ns();
            #[cfg(not(cyxia_business_realtime))]
            let settled =
                scheduler.settle_dispatch(dispatch, cost, next, finished_ns, entered && !failed);
            #[cfg(cyxia_business_realtime)]
            let settled = realtime::settle_dispatch(
                scheduler,
                dispatch,
                cost,
                finished_ns,
                realtime::Turn {
                    state: next,
                    entered,
                    failed,
                    // Require the native lifecycle owner to have installed
                    // this exact wake time as well as decoding the Sleep.
                    periodic_sleep: periodic_sleep.filter(|wake| Some(*wake) == sleeping_until),
                },
            );
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            if let Err(error) = settled {
                observe_fork_retirement(slot,
                    task_services::parallel::fork_observation::Origin::SettlementFailed,
                    Some(error), epoch, EPOCH.load(Ordering::Acquire), finished_ns,
                    Some(dispatch), Some(cost), Some(context));
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if let Err(error) = settled {
                worker_observation::record(
                    slot,
                    worker_observation::Origin::SettlementFailed,
                    Some(error),
                    epoch,
                    EPOCH.load(Ordering::Acquire),
                    finished_ns,
                    thread,
                    dispatch.sequence,
                    placement,
                    Some(scheduler),
                );
                if file_worker_observation::observes(slot) {
                    file_worker_observation::record(
                        slot,
                        file_worker_observation::Origin::SettlementFailed,
                        Some(error),
                        epoch,
                        EPOCH.load(Ordering::Acquire),
                        finished_ns,
                        thread,
                        Some(file_worker_observation::Turn {
                            dispatch,
                            actual_ns: Some(cost),
                            finished_ns: Some(finished_ns),
                            state: Some(next),
                            entered: Some(entered),
                            failed: Some(failed),
                            timing: Some(file_worker_observation::Timing {
                                setup_cpu_ns: linux_setup_ns,
                                before_settlement_cpu_ns: linux_before_settle_ns,
                                turn_path,
                                wall_budget_ns: wall,
                                exit_margin_ns: exit_margin,
                            }),
                        }),
                        placement,
                        Some(scheduler),
                        (dispatch.thread == thread).then_some([
                            context.esr,
                            context.far,
                            context.pc,
                        ]),
                        TURNS[index].load(Ordering::Acquire),
                    );
                }
            }
            (settled, cost, finished_ns)
        });
        #[cfg(cyxia_file_owner_package)]
        file_owner_budget::observe(slot, dispatch, _cost, _finished_ns, settled.is_ok());
        #[cfg(feature = "v0303-linux-process-trial")]
        if dispatch.thread == thread
            && let Some(group) = group.as_ref()
        {
            group.observe_linux_dispatch(
                dispatch.reserved_ns,
                _cost,
                _finished_ns,
                settled.is_ok(),
                [
                    linux_setup_ns,
                    linux_before_settle_ns,
                    u64::from(linux_continued),
                ],
            );
        }
        drop(permit);
        if settled.is_err() {
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
        if entered && !failed && dispatch.thread == thread {
            let _ = TURNS[index].fetch_update(Ordering::Release, Ordering::Relaxed, |turns| {
                turns.checked_add(1)
            });
        }
        if next == RunState::Exited {
            #[cfg(cyxia_file_owner_package)]
            if owner_turn {
                file_owner::retire(slot, epoch);
                continue;
            }
            #[cfg(cyxia_business_task_services)]
            if dispatch.thread != thread {
                group
                    .as_mut()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                    .retire_child(child_exit);
                continue;
            }
            #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
            {
                use task_services::parallel::fork_observation::Origin;
                observe_fork_retirement(slot,
                    if failed { Origin::BaseFaulted } else { Origin::BaseExited }, None,
                    epoch, EPOCH.load(Ordering::Acquire), _finished_ns,
                    Some(dispatch), Some(_cost), Some(context));
            }
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if file_worker_observation::observes(slot) {
                let origin = if failed {
                    file_worker_observation::Origin::BaseFaulted
                } else {
                    file_worker_observation::Origin::BaseExited
                };
                file_worker_observation::record(
                    slot,
                    origin,
                    None,
                    epoch,
                    EPOCH.load(Ordering::Acquire),
                    _finished_ns,
                    thread,
                    Some(file_worker_observation::Turn {
                        dispatch,
                        actual_ns: Some(_cost),
                        finished_ns: Some(_finished_ns),
                        state: Some(next),
                        entered: Some(entered),
                        failed: Some(failed),
                        timing: Some(file_worker_observation::Timing {
                            setup_cpu_ns: linux_setup_ns,
                            before_settlement_cpu_ns: linux_before_settle_ns,
                            turn_path,
                            wall_budget_ns: wall,
                            exit_margin_ns: exit_margin,
                        }),
                    }),
                    placement,
                    None,
                    Some([context.esr, context.far, context.pc]),
                    TURNS[index].load(Ordering::Acquire),
                );
            }
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                &mut group,
            );
        }
    }
}

#[cfg(cyxia_file_owner_package)]
pub(super) fn file_owner_active(epoch: u64) -> bool {
    is_live_epoch(epoch) && file_owner::active(epoch)
}

fn lifecycle_syscall(context: &mut user::Context, sleeping_until: &mut Option<u64>) -> RunState {
    let call = match decode_aarch64_lifecycle_svc_v3(ABI_VERSION, context.esr, &context.regs) {
        Ok(call) => call,
        Err(error) => {
            context.regs[0] = preflight_errno(error) as u64;
            return RunState::Runnable;
        }
    };
    lifecycle_call(context, sleeping_until, call)
}

fn lifecycle_call(
    context: &mut user::Context,
    sleeping_until: &mut Option<u64>,
    call: cyxia_kernel_core::security::syscall_v3::ValidatedCall,
) -> RunState {
    context.regs[0] = 0;
    match call.operation {
        Syscall::Exit => return RunState::Exited,
        Syscall::Clock => {
            context.regs[0] = read_clock_v3().unwrap_or_else(|_| fatal(BUSINESS_FAULT)) as u64;
        }
        Syscall::Sleep => {
            let now = read_clock_v3().unwrap_or_else(|_| fatal(BUSINESS_FAULT)) as u64;
            if call.args[0] > now {
                *sleeping_until = Some(call.args[0]);
                return RunState::Blocked;
            }
        }
        _ => (),
    }
    RunState::Runnable
}
