//! The resident loads ABI3 PIE roles. An explicitly delegated stopped
//! root can be disconnected by a paid recovery worker. The published
//! RX mappings have their writable aliases removed before first entry.
use super::{Page, mmu, phys, timer, user};
use crate::machine::kernel_address::{PageAliases, direct_leaf};
#[cfg(cyxia_startup_catalog)]
use core::sync::atomic::AtomicU8;
#[cfg(cyxia_signed_resident)]
use core::sync::atomic::AtomicU16;
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(cyxia_startup_catalog)]
use cyxia_contracts::PagePermissions;
use cyxia_contracts::PhysAddr;
#[cfg(all(
    cyxia_signed_resident,
    any(
        feature = "unified-cpu-pool",
        all(
            feature = "v040-role-handoff",
            cyxia_startup_catalog,
            cyxia_business_package
        )
    )
))]
use cyxia_kernel_core::control_plane::role_manifest_v0199::ControlCpuMembership;
#[cfg(cyxia_signed_resident)]
use cyxia_kernel_core::control_plane::role_manifest_v0199::LifecycleBinding;
use cyxia_kernel_core::control_plane::{
    Error, Identity, cpu0_v0199 as profile,
    pie_image_v0199::{
        PackageLoadGate, ROLE_STACK_BYTES, RelativeRelocation, RolePackageInput, RolePackageSpec,
        VerifiedRolePackage,
    },
    role_manifest_v0199::{NativeRole, PrivateRegion, ROLE_COUNT, ROLES, Role},
};
#[cfg(cyxia_signed_resident)]
use cyxia_kernel_core::security::syscall_binding::AbiBinding;
#[cfg(all(cyxia_signed_resident, feature = "v0302-candidate"))]
use cyxia_kernel_core::security::syscall_binding::{
    LinuxPackageInput, RuntimeBundleCandidate, VerifiedLinuxRuntime,
};
#[cfg(feature = "v040-time-quality-candidate")]
use cyxia_kernel_core::v0302::time_quality_v040::TimeRead;

// PIE loader layout (mirrors v0199_control_bringup).
const PAGE: usize = 4096;
const IMAGE: usize = 64 * 1024;
pub(super) const COPY: usize = 128 * 1024;
const BASE: u64 = 0x10000;
const STACK_BASE: u64 = 0x30000;
const STACK_END: u64 = STACK_BASE + ROLE_STACK_BYTES as u64;
const DIRECT_RW: u64 = 0x0060_0000_0000_0703;

pub(super) static PIE_CAP: [AtomicU64; ROLE_COUNT] = [const { AtomicU64::new(0) }; ROLE_COUNT];
pub(super) static PACKAGE_LOAD: PackageLoadGate = PackageLoadGate::new();

// ---- PIE role backing / page tables (CPU0 sole loader) ----
struct BootPackage {
    role_id: u16,
    syscall_abi: u16,
    bytes: &'static [u8],
    image_sha256: [u8; 32],
    relative_sha256: [u8; 32],
    relative: &'static [RelativeRelocation],
}
static CATALOG: [BootPackage; ROLE_COUNT] =
    include!(concat!(env!("OUT_DIR"), "/v0199-role-catalog.rs"));

#[cfg(cyxia_lifecycle_package_signature)]
use cyxia_kernel_core::security::startup_catalog_v0199::LifecyclePackageDigest;

#[cfg(cyxia_lifecycle_package_signature)]
pub(super) fn lifecycle_package_digests() -> [LifecyclePackageDigest; ROLE_COUNT] {
    core::array::from_fn(|index| {
        let package = &CATALOG[index];
        LifecyclePackageDigest {
            role: package.role_id,
            image: package.image_sha256,
            relocations: package.relative_sha256,
        }
    })
}

#[cfg(feature = "v020-production-diagnostic")]
pub(super) fn image_digest(index: usize) -> [u8; 32] {
    CATALOG[index].image_sha256
}
#[repr(C, align(4096))]
pub(super) struct Backing {
    image: [u8; IMAGE],
    stack: [u8; ROLE_STACK_BYTES],
}
impl Backing {
    const ZERO: Self = Self {
        image: [0; IMAGE],
        stack: [0; ROLE_STACK_BYTES],
    };
}
#[repr(C, align(4096))]
pub(super) struct Tables {
    root: Page,
    mid: Page,
    leaf: Page,
}
impl Tables {
    const ZERO: Self = Self {
        root: Page::ZERO,
        mid: Page::ZERO,
        leaf: Page::ZERO,
    };
}
#[repr(align(4096))]
pub(super) struct CopyBuffer(pub(super) [u8; COPY]);
#[cfg_attr(
    cyxia_startup_catalog,
    unsafe(export_name = "V020_SIGNED_ROLE_BACKING")
)]
pub(super) static mut BACKING: [Backing; ROLE_COUNT] = [const { Backing::ZERO }; ROLE_COUNT];
#[cfg_attr(cyxia_startup_catalog, unsafe(export_name = "V020_SIGNED_ROLE_TABLES"))]
pub(super) static mut TABLES: [Tables; ROLE_COUNT] = [const { Tables::ZERO }; ROLE_COUNT];
pub(super) static mut COPY_BUFFER: CopyBuffer = CopyBuffer([0; COPY]);
const _: () = assert!(core::mem::size_of::<Backing>() == IMAGE + ROLE_STACK_BYTES);
const _: () = assert!(core::mem::size_of::<Tables>() == 3 * PAGE);

pub(super) fn now_ns() -> u64 {
    ns_from_ticks(timer::ticks())
}

pub(super) fn read_clock_v3() -> Result<i64, Error> {
    cyxia_kernel_core::security::syscall_v3::read_clock_result(timer::ticks(), timer::frequency())
        .map_err(|_| Error::Clock)
}

/// Candidate-only F09 `TimeRead` view of the same generic-timer sample as
/// `read_clock_v3`. The v3 syscall path is unchanged and does not call this:
/// its x0 result stays the u64 nanosecond value. Both the diagnostic
/// policy-lock meter and the signed scheduler observation consume this
/// sample without deriving a budget or deadline from it.
///
/// The timer exposes ticks and frequency but no calibrated error bound or
/// validity span, so the read carries `TimeQuality::Unknown` (never a made-up
/// `Bounded`). Domain/generation are candidate placeholders from the model.
#[cfg(feature = "v040-time-quality-candidate")]
pub(super) fn read_clock_quality_v3() -> Result<TimeRead, Error> {
    cyxia_kernel_core::v0302::time_quality_v040::read_clock_quality_v3(
        timer::ticks(),
        timer::frequency(),
    )
    .map_err(|_| Error::Clock)
}

pub(super) fn ns_from_ticks(ticks: u64) -> u64 {
    let f = timer::frequency();
    assert!(f != 0);
    timer::wall_ns_from_ticks(ticks, f).expect("monotonic ns")
}
/// The vector's saved root/ASID from the current lower-EL exception.
pub(super) fn trapped_ttbr0() -> u64 {
    cyxia_arch_aarch64::user::captured_user_root()
}

// ---- PIE loader (mirrors v0199_control_bringup::load, no PMU metering) ----
fn backing(index: usize) -> *mut Backing {
    assert!(index < ROLE_COUNT);
    unsafe {
        core::ptr::addr_of_mut!(BACKING)
            .cast::<Backing>()
            .add(index)
    }
}
fn tables(index: usize) -> *mut Tables {
    assert!(index < ROLE_COUNT);
    unsafe { core::ptr::addr_of_mut!(TABLES).cast::<Tables>().add(index) }
}
pub(super) fn root_pa(index: usize) -> u64 {
    phys(tables(index) as u64)
}
pub(super) fn role_asid(index: usize) -> u8 {
    #[cfg(cyxia_startup_catalog)]
    {
        let current = PIE_ASID[index].load(Ordering::Acquire);
        if current != 0 {
            return current;
        }
    }
    (0xA0 + index) as u8
}
pub(super) fn high_leaf(pa: u64) -> *mut u64 {
    direct_leaf(pa)
}
pub(super) fn sync_code(addr: u64, bytes: usize) {
    let ctr: u64;
    unsafe {
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
    }
    let line = 4usize << ((ctr >> 16) & 15);
    assert!(line.is_power_of_two() && line <= PAGE);
    for off in (0..bytes).step_by(line) {
        unsafe {
            core::arch::asm!("dc cvau, {}", in(reg) addr + off as u64, options(nostack));
        }
    }
    unsafe {
        core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
    }
}
pub(super) fn tlbi() {
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        );
    }
}
fn seal_page(pa: u64) {
    let aliases = PageAliases::for_page(pa);
    let old = pa | DIRECT_RW;
    unsafe {
        assert_eq!(aliases.read(), Some(old));
        aliases.write(0);
    }
    tlbi();
    unsafe {
        aliases.write(old | (1 << 7));
    }
    tlbi();
}

#[cfg(cyxia_startup_catalog)]
fn remove_writable_alias(pa: u64) {
    let aliases = PageAliases::for_page(pa);
    // SAFETY: CPU0 is preparing this never-entered role. No reader uses its
    // writable backing after staging. The final broadcast TLBI completes
    // every removal before its TTBR0 can be used.
    unsafe {
        assert_eq!(aliases.read(), Some(pa | DIRECT_RW));
        aliases.write(0);
    }
}

/// Read the staged translation tables before making a signed context runnable.
#[cfg(cyxia_startup_catalog)]
fn verify_signed_translations(
    tables: *const Tables,
    backing_base: u64,
    image_plan: &[u8; IMAGE / PAGE],
    entry: u64,
) -> Result<(), Error> {
    // SAFETY: these are the three registered, pinned pages of the role
    // being staged on CPU0. No hardware walker or other writer owns them.
    let (root, mid, leaf) = unsafe {
        (
            core::ptr::addr_of!((*tables).root),
            core::ptr::addr_of!((*tables).mid),
            core::ptr::addr_of!((*tables).leaf),
        )
    };
    let read = |page: *const Page, index: usize| {
        // SAFETY: callers use an index in the fixed 512-entry table.
        unsafe { page.cast::<u64>().add(index).read_volatile() }
    };
    for (parent, child) in [(root, mid), (mid, leaf)] {
        mmu::checked_single_child_table(PhysAddr(phys(child as u64)), |index| read(parent, index))
            .map_err(|_| Error::Denied)?;
    }

    let image_at = BASE as usize / PAGE;
    let stack_at = STACK_BASE as usize / PAGE;
    let stack_pages = ROLE_STACK_BYTES / PAGE;
    let entry_flags = entry
        .checked_sub(BASE)
        .and_then(|offset| image_plan.get((offset / PAGE as u64) as usize));
    let unmapped = [
        0..image_at,
        image_at + image_plan.len()..stack_at,
        stack_at + stack_pages..PAGE / core::mem::size_of::<u64>(),
    ];
    if entry_flags != Some(&5)
        || unmapped
            .into_iter()
            .flatten()
            .any(|index| read(leaf, index) != 0)
    {
        return Err(Error::Denied);
    }

    let pages = image_plan
        .iter()
        .copied()
        .enumerate()
        .map(|(page, flags)| (image_at + page, flags))
        .chain((stack_at..stack_at + stack_pages).map(|index| (index, 6)));
    for (page, (index, flags)) in pages.enumerate() {
        let pte = read(leaf, index);
        if flags == 0 {
            if pte != 0 {
                return Err(Error::Denied);
            }
            continue;
        }
        let pa = phys(backing_base + (page * PAGE) as u64);
        let permissions =
            PagePermissions::new(flags & 2 != 0, flags & 1 != 0).map_err(|_| Error::Denied)?;
        // SAFETY: CPU0 staged all kernel aliases before the broadcast TLBI.
        let alias = unsafe { PageAliases::for_page(pa).read() }.ok_or(Error::Denied)?;
        mmu::checked_private_role_leaf(PhysAddr(pa), permissions, pte, alias)
            .map_err(|_| Error::Denied)?;
    }
    Ok(())
}

pub(super) enum RoleLaunch {
    #[cfg(cyxia_signed_resident)]
    Lifecycle {
        cap_selector: u64,
        snapshot_endpoint: u64,
        object_epoch: Option<u64>,
    },
    #[cfg(feature = "v020-production-diagnostic")]
    Diagnostic {
        cap_selector: u64,
        target_selector: u64,
    },
}

fn stage_image(
    role: Role,
    pkg: &BootPackage,
    image: &mut [u8],
) -> Result<(u64, [u8; IMAGE / PAGE], u16), Error> {
    let spec = RolePackageSpec {
        role,
        package_id: u64::from(role.id()),
        abi: pkg.syscall_abi,
        image_bytes: pkg.bytes.len(),
        image_sha256: pkg.image_sha256,
        relative_count: pkg.relative.len(),
        relative_sha256: pkg.relative_sha256,
        stack_bytes: ROLE_STACK_BYTES,
    };
    let verified = VerifiedRolePackage::verify_checkpointed(
        spec,
        RolePackageInput {
            package_id: spec.package_id,
            // The build adapter already embedded the bounded package in
            // read-only storage. Verify and stage that very same snapshot.
            bytes: pkg.bytes,
            relative: pkg.relative,
        },
        || {},
    )?;
    let syscall_abi = verified.syscall_abi();
    let entry = verified.stage(image, BASE, BASE, BASE + IMAGE as u64)?;
    let mut map = [0u8; IMAGE / PAGE];
    for seg in verified.load_segments() {
        let start = seg.virtual_address as usize / PAGE;
        let end = (seg.virtual_address + seg.memory_bytes).div_ceil(PAGE as u64) as usize;
        assert!(start < end && end <= map.len());
        for page in &mut map[start..end] {
            assert_eq!(*page, 0);
            *page = seg.flags as u8;
        }
    }
    if let Some((start, len)) = verified.relro() {
        assert_eq!(start % PAGE as u64, 0);
        let end = start
            .checked_add(len)
            .ok_or(Error::Invalid)?
            .div_ceil(PAGE as u64);
        let range = map
            .get_mut(start as usize / PAGE..end as usize)
            .ok_or(Error::Invalid)?;
        for page in range {
            if *page != 6 {
                return Err(Error::Denied);
            }
            *page = 4;
        }
    }
    Ok((entry, map, syscall_abi))
}

#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
#[path = "role_loader/handoff.rs"]
mod handoff;
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
pub(super) use handoff::{HANDOFF_METADATA_BYTES, HandoffProof, authorize_handoff};

#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
#[path = "role_loader/retirement.rs"]
mod retirement;
#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
static RETIREMENTS: [retirement::Retirement; ROLE_COUNT] =
    [const { retirement::Retirement::new() }; ROLE_COUNT];
#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
pub(super) const RETIREMENT_BYTES: usize = core::mem::size_of_val(&RETIREMENTS);

#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
pub(super) fn retirement_pending() -> bool {
    RETIREMENTS.iter().any(retirement::Retirement::offered)
}

#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
pub(super) fn delegated(index: usize) -> bool {
    !RETIREMENTS[index].local()
}

// Without the paid retirement worker no other CPU can own the registry.
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog,
    not(feature = "v0303-domain-budget-trial")
))]
fn delegated(_index: usize) -> bool {
    false
}

/// Placement comes from the sealed SMP cohort. Checking the executing
/// MPIDR separately prevents a stale or substituted dense slot from
/// installing or using the registry. The exclusive writer check is separate.
#[cfg(all(
    cyxia_signed_resident,
    cyxia_business_package,
    any(
        feature = "unified-cpu-pool",
        all(feature = "v040-role-handoff", cyxia_startup_catalog)
    )
))]
fn lifecycle_placement(cpu: usize) -> Result<ControlCpuMembership, Error> {
    let inventory = &crate::smp::CPU_FACTS;
    if super::cpu::exception_admission_closed()
        || super::cpu::registered_slot() != Some(cpu)
        || inventory.context(cpu, super::cpu::affinity()).is_none()
    {
        return Err(Error::Denied);
    }
    ControlCpuMembership::from_mask(profile::ONLINE, inventory.context_mask() & profile::ONLINE)
}

pub(super) fn load_role_with_identity(
    index: usize,
    generation: u64,
    launch: RoleLaunch,
) -> Result<NativeRole, Error> {
    let role = *ROLES.get(index).ok_or(Error::Invalid)?;
    let pkg = &CATALOG[index];
    if pkg.role_id != role.id() || pkg.bytes.is_empty() || pkg.bytes.len() > COPY || generation == 0 {
        return Err(Error::Denied);
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return Err(Error::Denied);
    }
    let _load = PACKAGE_LOAD.acquire()?;
    #[cfg(cyxia_signed_resident)]
    let lifecycle = matches!(launch, RoleLaunch::Lifecycle { .. });
    #[cfg(all(
        cyxia_signed_resident,
        cyxia_business_package,
        any(
            feature = "unified-cpu-pool",
            all(feature = "v040-role-handoff", cyxia_startup_catalog)
        )
    ))]
    let placement = if lifecycle {
        let cpu = super::cpu::registered_slot().ok_or(Error::Denied)?;
        let membership = lifecycle_placement(cpu)?;
        if !membership.permits(cpu) {
            return Err(Error::Denied);
        }
        // Only the signed execution handoff can place EL0 on a peer. This
        // mask is an upper bound, never a transfer of registry or RPC rights.
        if cfg!(all(feature = "v040-role-handoff", cyxia_startup_catalog)) {
            membership.mask()
        } else {
            membership.mask() & profile::CONTROL_MASK
        }
    } else {
        profile::CONTROL_MASK
    };
    #[cfg(cyxia_signed_resident)]
    let asid = if lifecycle {
        if super::cpu::registered_slot() != Some(profile::CONTROL_CPU) {
            return Err(Error::Denied);
        }
        // SAFETY: CPU0 exclusively owns the mapping and its registration.
        match unsafe { registration(index).read() } {
            Registration::Vacant => role_asid(index),
            #[cfg(cyxia_startup_catalog)]
            Registration::Retired(old) if old.generation.checked_add(1) == Some(generation) => {
                let asid = NEXT_RESTART_ASID
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |asid| {
                        (asid < 0x80).then_some(asid + 1)
                    })
                    .map_err(|_| Error::Exhausted)?;
                recover_backing(index, old)?;
                asid
            }
            _ => return Err(Error::Denied),
        }
    } else {
        role_asid(index)
    };
    let actor = Identity {
        id: u64::from(role.id()),
        generation,
    };
    let (cap_selector, target_selector, caps, endpoint_id, object_epoch) = match launch {
        #[cfg(cyxia_signed_resident)]
        RoleLaunch::Lifecycle {
            cap_selector,
            snapshot_endpoint,
            object_epoch,
        } => (cap_selector, snapshot_endpoint, 0, 0, object_epoch),
        #[cfg(feature = "v020-production-diagnostic")]
        RoleLaunch::Diagnostic {
            cap_selector,
            target_selector,
        } => (
            cap_selector,
            target_selector,
            role.allowed_caps(),
            0xC000 + index as u64,
            None::<u64>,
        ),
    };
    let b = backing(index);
    let t = tables(index);
    // SAFETY: PACKAGE_LOAD and the checked vacant/retired registration
    // exclude access to this unpublished destination until installation.
    let image = unsafe { &mut *core::ptr::addr_of_mut!((*b).image) };
    let (entry, map, syscall_abi) = stage_image(role, pkg, image)?;
    #[cfg(not(cyxia_signed_resident))]
    let _ = syscall_abi;
    let stack = unsafe { &mut *core::ptr::addr_of_mut!((*b).stack) };
    let mut args = [0u8; 32];
    args[..8].copy_from_slice(&cap_selector.to_le_bytes());
    args[8..16].copy_from_slice(&target_selector.to_le_bytes());
    args[16..24].copy_from_slice(&actor.generation.to_le_bytes());
    let args = if let Some(epoch) = object_epoch {
        args[24..].copy_from_slice(&epoch.to_le_bytes());
        &args[..]
    } else {
        &args[..24]
    };
    let startup =
        cyxia_kernel_core::security::syscall_v3::stage_spawn_args(stack, STACK_BASE, args)
            .map_err(|_| Error::Denied)?;
    assert_eq!(startup.sp, STACK_END - 32);
    let image_base = b as u64;
    for (i, flags) in map.iter().copied().enumerate() {
        if flags & 1 != 0 {
            sync_code(image_base + i as u64 * PAGE as u64, PAGE);
        }
    }
    unsafe {
        (*t).root.0[0] = phys(core::ptr::addr_of!((*t).mid) as u64) | 3;
        (*t).mid.0[0] = phys(core::ptr::addr_of!((*t).leaf) as u64) | 3;
    }
    for (i, flags) in map.into_iter().enumerate() {
        if flags == 0 {
            continue;
        }
        let pa = phys(image_base + i as u64 * PAGE as u64);
        let write = flags & 2 != 0;
        let execute = flags & 1 != 0;
        if !write {
            seal_page(pa);
        }
        #[cfg(cyxia_startup_catalog)]
        if write {
            remove_writable_alias(pa);
        }
        let desc = mmu::encode_user_leaf(PhysAddr(pa), write, execute).unwrap();
        unsafe {
            (*t).leaf.0[BASE as usize / PAGE + i] = desc;
        }
    }
    let stack_base = unsafe { core::ptr::addr_of!((*b).stack) as u64 };
    for i in 0..ROLE_STACK_BYTES / PAGE {
        let pa = phys(stack_base + i as u64 * PAGE as u64);
        unsafe {
            (*t).leaf.0[STACK_BASE as usize / PAGE + i] =
                mmu::encode_user_leaf(PhysAddr(pa), true, false).unwrap();
        }
        #[cfg(cyxia_startup_catalog)]
        remove_writable_alias(pa);
    }
    #[cfg(not(cyxia_startup_catalog))]
    assert_eq!(unsafe { (*t).leaf.0[STACK_BASE as usize / PAGE - 1] }, 0);
    tlbi();
    #[cfg(cyxia_startup_catalog)]
    verify_signed_translations(t, image_base, &map, entry)?;
    PIE_CAP[index].store(cap_selector, Ordering::Release);
    // Stash the entry/SP for the turn loop in the member's private region base
    // is not possible; keep a separate context array instead (see pie_context).
    PIE_ENTRY[index].store(entry, Ordering::Release);
    PIE_SP[index].store(startup.sp, Ordering::Release);
    PIE_X0[index].store(startup.x0, Ordering::Release);
    PIE_X1[index].store(startup.x1, Ordering::Release);
    let member = NativeRole {
        role,
        actor,
        ttbr0_root: root_pa(index),
        private_rw: PrivateRegion {
            base: phys(b as u64),
            bytes: core::mem::size_of::<Backing>() as u64,
        },
        caps,
        control_ns_per_100ms: if cfg!(all(
            cyxia_startup_catalog,
            feature = "v020-production-sec-s-load"
        )) {
            use cyxia_kernel_core::control_plane::role_manifest_v0199::{
                OPERATIONS_MAX_NS, SECURITY_MAX_NS,
            };
            match role {
                Role::Operations => OPERATIONS_MAX_NS,
                Role::Security => SECURITY_MAX_NS,
                _ => 2_000_000,
            }
        } else {
            2_000_000
        },
        #[cfg(all(
            cyxia_signed_resident,
            cyxia_business_package,
            any(
                feature = "unified-cpu-pool",
                all(feature = "v040-role-handoff", cyxia_startup_catalog)
            )
        ))]
        cpu_mask: placement,
        #[cfg(not(all(
            cyxia_signed_resident,
            cyxia_business_package,
            any(
                feature = "unified-cpu-pool",
                all(feature = "v040-role-handoff", cyxia_startup_catalog)
            )
        )))]
        cpu_mask: profile::CONTROL_MASK,
        thread_count: 1,
        endpoint_id,
    };
    #[cfg(cyxia_signed_resident)]
    if lifecycle {
        let binding = LifecycleBinding::new(member, asid, syscall_abi)?;
        publish_lifecycle_registration(index, member, asid, binding)?;
        #[cfg(cyxia_startup_catalog)]
        PIE_ASID[index].store(asid, Ordering::Release);
        PIE_SYSCALL_ABI[index].store(syscall_abi, Ordering::Release);
    }
    Ok(member)
}
static PIE_ENTRY: [AtomicU64; ROLE_COUNT] = [const { AtomicU64::new(0) }; ROLE_COUNT];
static PIE_SP: [AtomicU64; ROLE_COUNT] = [const { AtomicU64::new(0) }; ROLE_COUNT];
static PIE_X0: [AtomicU64; ROLE_COUNT] = [const { AtomicU64::new(0) }; ROLE_COUNT];
static PIE_X1: [AtomicU64; ROLE_COUNT] = [const { AtomicU64::new(0) }; ROLE_COUNT];
#[cfg(cyxia_startup_catalog)]
static PIE_ASID: [AtomicU8; ROLE_COUNT] = [const { AtomicU8::new(0) }; ROLE_COUNT];
// Independent from the TLS, initial control, business and dynamic ASIDs.
#[cfg(cyxia_startup_catalog)]
static NEXT_RESTART_ASID: AtomicU8 = AtomicU8::new(0x50);
#[cfg(cyxia_signed_resident)]
#[unsafe(export_name = "V020_SIGNED_ROLE_SYSCALL_ABI")]
static PIE_SYSCALL_ABI: [AtomicU16; ROLE_COUNT] = [const { AtomicU16::new(0) }; ROLE_COUNT];

#[cfg(cyxia_signed_resident)]
#[derive(Clone, Copy)]
enum Registration {
    Vacant,
    #[cfg(not(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    )))]
    Live(LifecycleBinding),
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    Live(handoff::Live),
    #[cfg(cyxia_startup_catalog)]
    Retired(Identity),
    #[cfg(not(cyxia_startup_catalog))]
    Retired,
}

#[cfg(cyxia_signed_resident)]
static mut REGISTRATIONS: [Registration; ROLE_COUNT] = [Registration::Vacant; ROLE_COUNT];

#[cfg(cyxia_signed_resident)]
fn registration(index: usize) -> *mut Registration {
    assert!(index < ROLE_COUNT);
    // SAFETY: callers hold the local registration or its unique stopped writer.
    unsafe {
        core::ptr::addr_of_mut!(REGISTRATIONS)
            .cast::<Registration>()
            .add(index)
    }
}

/// Confirm a truly absent optional image and vacant registration before
/// accepting its signed identity as a cold OFF roster entry.
#[cfg(cyxia_startup_catalog)]
pub(super) fn detached_role(index: usize, actor: Identity) -> Result<NativeRole, Error> {
    let role = *ROLES.get(index).ok_or(Error::Invalid)?;
    let package = &CATALOG[index];
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return Err(Error::Denied);
    }
    if crate::CONTROL_PLANE_ENABLED
        || super::cpu::registered_slot() != Some(profile::CONTROL_CPU)
        || package.role_id != role.id()
        || !package.bytes.is_empty()
        || !package.relative.is_empty()
        || PIE_ASID[index].load(Ordering::Acquire) != 0
        || PIE_SYSCALL_ABI[index].load(Ordering::Acquire) != 0
        // SAFETY: the checked boot owner has sole access before publication.
        || !matches!(unsafe { registration(index).read() }, Registration::Vacant)
    {
        return Err(Error::Denied);
    }
    NativeRole::detached(role, actor)
}

/// Publish only a binding usable on this resident's actual owner. A valid
/// online placement may still exclude this CPU. The ABI comes from the
/// already verified binding, including for an opt-in Linux personality.
#[cfg(cyxia_signed_resident)]
fn publish_lifecycle_registration(
    index: usize,
    member: NativeRole,
    asid: u8,
    binding: LifecycleBinding,
) -> Result<(), Error> {
    let cpu = super::cpu::registered_slot().ok_or(Error::Denied)?;
    let ttbr0 = member.ttbr0_root | (u64::from(asid) << 48);
    if cpu != profile::CONTROL_CPU
        || ROLES.get(index) != Some(&member.role)
        || binding.authenticate_binding(member, ttbr0, cpu).is_none()
    {
        return Err(Error::Denied);
    }
    #[cfg(all(
        cyxia_business_package,
        any(
            feature = "unified-cpu-pool",
            all(feature = "v040-role-handoff", cyxia_startup_catalog)
        )
    ))]
    if !lifecycle_placement(cpu)?.admits_cpu(member.cpu_mask, cpu) {
        return Err(Error::Denied);
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return Err(Error::Denied);
    }
    // The published slot owns the only binding in a handoff build. The
    // private writer's roster needs only the live marker for restart checks.
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    let binding = handoff::publish(index, binding).ok_or(Error::Denied)?;
    // SAFETY: both loaders hold PACKAGE_LOAD and have checked the slot
    // lifecycle. No stopped writer owns this registration at publication.
    unsafe { registration(index).write(Registration::Live(binding)) };
    Ok(())
}

#[cfg(cyxia_signed_resident)]
pub(super) fn registered_role_abi(
    index: usize,
    member: NativeRole,
    captured_ttbr0: u64,
) -> Option<u16> {
    registered_role_binding(index, &member, captured_ttbr0).and_then(AbiBinding::native_version)
}

/// Return the installed personality only after the existing live registration,
/// complete role record, root/ASID and foreground owner have authenticated.
/// A user register/ELF label cannot construct this binding. Default Linux
/// package admission remains closed: LifecycleBinding::new accepts native ABI
/// v3 only. The opt-in candidate path (`admit_linux_runtime_candidate`,
/// v0302-candidate) is owner-installed and unwired; it enrolls no backend, so a
/// Linux binding still refuses every call with ENOSYS until a verified loader.
///
/// Keep one copy of the registry walk for entry, stopped SVC dispatch and
/// both copy directions. Each call still reads the current CPU and live
/// binding. Inlining here duplicates cold code inside the Publisher grant.
#[cfg(cyxia_signed_resident)]
#[inline(never)]
pub(super) fn registered_role_binding(
    index: usize,
    member: &NativeRole,
    captured_ttbr0: u64,
) -> Option<AbiBinding> {
    let cpu = super::cpu::registered_slot()?;
    // A member mask is not a transfer of ownership of the non-atomic
    // registry. Require the actual owner even in a unified-pool build.
    if cpu != profile::CONTROL_CPU || ROLES.get(index) != Some(&member.role) {
        return None;
    }
    #[cfg(feature = "unified-cpu-pool")]
    if !ControlCpuMembership::REQUIRED_ONLINE.admits_cpu(member.cpu_mask, cpu) {
        return None;
    }
    #[cfg(all(
        cyxia_business_package,
        any(
            feature = "unified-cpu-pool",
            all(feature = "v040-role-handoff", cyxia_startup_catalog)
        )
    ))]
    if !lifecycle_placement(cpu).ok()?.admits_cpu(member.cpu_mask, cpu) {
        return None;
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return None;
    }
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    {
        handoff::authenticate_published(index, member, captured_ttbr0, cpu)
    }
    // SAFETY: owner checked above. This borrow ends before the next
    // opportunity to publish or retire a binding on that CPU.
    #[cfg(not(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    )))]
    match unsafe { &*registration(index) } {
        Registration::Live(binding) => binding.authenticate_binding(*member, captured_ttbr0, cpu),
        _ => None,
    }
}

/// CANDIDATE/NOT_RUN opt-in Linux package admission (LA-T01 mechanism).
///
/// Consumes the frozen L1 RuntimeBundle candidate and the owner's exclusive
/// immutable package copy. It installs a Linux `AbiBinding` ONLY after
/// (1) authenticating the package against the frozen candidate and (2) building
/// the protected CPU0 lifecycle registration. It is never called by the default
/// production boot/turn loop: default admission stays `LifecycleBinding::new`
/// (native ABI v3 only) and the Linux dispatch branch still returns ENOSYS until
/// a verified Linux package loader + LA-T real evidence exist. The actual Linux
/// ELF/PT_INTERP staging is a separate loader responsibility (LA-T02); this entry
/// point admits an already owner-staged protected task record.
///
/// No syscall number, register, ELF tag, role string or CPU number selects the
/// personality: the protected constructor fixes it after authentication. Native
/// retirement/stop consumers intentionally do not recognize the Linux
/// personality (they fail closed); a Linux lifecycle path is a later lane.
#[cfg(all(cyxia_signed_resident, feature = "v0302-candidate"))]
#[allow(dead_code)] // Unwired candidate entry point for a future verified Linux loader.
pub(super) fn admit_linux_runtime_candidate(
    index: usize,
    generation: u64,
    member: NativeRole,
    asid: u8,
    frozen: &RuntimeBundleCandidate,
    input: &LinuxPackageInput<'_>,
) -> Result<(), Error> {
    if generation == 0
        || ROLES.get(index) != Some(&member.role)
        || member.actor.id != u64::from(member.role.id())
        || member.actor.generation != generation
        || member.caps != 0
        || member.endpoint_id != 0
        || super::cpu::registered_slot() != Some(profile::CONTROL_CPU)
    {
        return Err(Error::Denied);
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return Err(Error::Denied);
    }
    let _load = PACKAGE_LOAD.acquire()?;
    // No Linux retirement/restart protocol exists yet. Never replace a live
    // registration or reuse a stopped slot outside the native restart gate.
    // SAFETY: the resident owner and role index were checked above.
    if !matches!(unsafe { registration(index).read() }, Registration::Vacant) {
        return Err(Error::Denied);
    }
    // (1) Authenticate the immutable package against the frozen candidate.
    let verified = VerifiedLinuxRuntime::verify(frozen, input).map_err(|_| Error::Denied)?;
    // (2) Protected task registration: the owner-installed Linux constructor
    //     binds this exact holder generation to the staged root and ASID.
    let binding = LifecycleBinding::linux_candidate(member, asid, &verified)?;
    publish_lifecycle_registration(index, member, asid, binding)?;
    // Linux has no native ABI version; native-only consumers fail closed.
    PIE_SYSCALL_ABI[index].store(0, Ordering::Release);
    Ok(())
}

/// Offer only after the resident has stopped the exact generation, closed
/// its routes and verified the native registry. On the next paid visit the
/// resident reclaims an unclaimed offer without waiting for a worker.
#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
pub(super) fn retire_or_collect(index: usize, member: NativeRole) -> Result<bool, Error> {
    if super::cpu::registered_slot() != Some(profile::CONTROL_CPU)
        || ROLES.get(index) != Some(&member.role)
        || member.actor.id != u64::from(member.role.id())
    {
        return Err(Error::Denied);
    }
    let slot = &RETIREMENTS[index];
    if slot.local() {
        let ttbr0 = member.ttbr0_root | (u64::from(role_asid(index)) << 48);
        if registered_role_abi(index, member, ttbr0).is_none()
            || !slot.offer(member.actor.generation)
        {
            return Err(Error::Denied);
        }
        return Ok(false);
    }
    if let Some(writer) = slot.claim() {
        if writer.generation != member.actor.generation {
            return Err(Error::Denied);
        }
        // SAFETY: this paid fallback owns the only stopped writer.
        unsafe { disconnect(index, member.actor)? };
        writer.complete();
    }
    Ok(slot.acknowledge(member.actor.generation))
}

/// The caller has a paid, exclusive CPU turn and rechecks eligibility
/// before entry. Keep the registration fenced until the debit succeeds.
#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
pub(super) fn retire_one_paid(pay: impl FnOnce() -> bool) -> Result<(), Error> {
    let writer = RETIREMENTS.iter().enumerate()
        .find_map(|(index, slot)| slot.claim().map(|writer| (index, writer)));
    if let Some((index, writer)) = writer {
        let actor = Identity {
            id: u64::from(ROLES[index].id()),
            generation: writer.generation,
        };
        // SAFETY: the offer published a verified stop for this immutable
        // role index and actor generation. CLAIMED excludes all other users.
        unsafe { disconnect(index, actor)? };
        if !pay() {
            return Err(Error::Denied);
        }
        writer.complete();
    } else if !pay() {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Disconnect a stopped CPU0 role's root before permitting in-slot restaging.
/// The stopped ASID is never allocated again during this boot.
#[cfg(cyxia_signed_resident)]
pub(super) fn retire_stopped_role(index: usize, member: NativeRole) -> Result<(), Error> {
    let ttbr0 = member.ttbr0_root | (u64::from(role_asid(index)) << 48);
    if registered_role_abi(index, member, ttbr0).is_none() {
        return Err(Error::Denied);
    }
    // SAFETY: the authenticated resident still holds the local writer.
    unsafe { disconnect(index, member.actor) }
}

/// Only for the exclusive registration owner after a verified role stop.
#[cfg(cyxia_signed_resident)]
unsafe fn disconnect(index: usize, _actor: Identity) -> Result<(), Error> {
    let tables = tables(index);
    // SAFETY: this CPU is the sole writer of the pinned role tables. The
    // scheduler captured the role's exit and will never enter it again.
    unsafe {
        let root = core::ptr::addr_of_mut!((*tables).root.0[0]);
        let child = PhysAddr(phys(core::ptr::addr_of!((*tables).mid) as u64));
        mmu::checked_single_child_table(child, |slot| root.add(slot).read_volatile())
            .map_err(|_| Error::Denied)?;
        // Revoke before the root is removed. A concurrent reader, even a
        // late one, cannot race a replacement binding into this slot.
        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        handoff::revoke(index).ok_or(Error::Denied)?;
        #[cfg(cyxia_startup_catalog)]
        registration(index).write(Registration::Retired(_actor));
        #[cfg(not(cyxia_startup_catalog))]
        registration(index).write(Registration::Retired);
        root.write_volatile(0);
    }
    tlbi();
    PIE_SYSCALL_ABI[index].store(0, Ordering::Release);
    PIE_CAP[index].store(0, Ordering::Release);
    Ok(())
}

#[cfg(cyxia_startup_catalog)]
pub(super) fn role_stop_verified(index: usize, old: Identity) -> bool {
    if super::cpu::registered_slot() != Some(profile::CONTROL_CPU)
        || ROLES.get(index).map(|role| u64::from(role.id())) != Some(old.id)
        || PIE_SYSCALL_ABI[index].load(Ordering::Acquire) != 0
        || PIE_CAP[index].load(Ordering::Acquire) != 0
    {
        return false;
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]
    if delegated(index) {
        return false;
    }
    // SAFETY: CPU0 owns registration and no dispatch uses a retired root.
    unsafe {
        matches!(registration(index).read(), Registration::Retired(actor) if actor == old)
            && (*tables(index)).root.0.iter().all(|&entry| entry == 0)
    }
}

#[cfg(cyxia_startup_catalog)]
fn recover_backing(index: usize, old: Identity) -> Result<(), Error> {
    if !role_stop_verified(index, old) {
        return Err(Error::Denied);
    }
    let b = backing(index);
    let t = tables(index);
    let start = phys(b as u64);
    let pages = (start..start + core::mem::size_of::<Backing>() as u64).step_by(PAGE);
    // Validate all descriptors before changing any. Only the pinned pages
    // of this stopped CPU0 role can regain the kernel-only RW/NX alias.
    for pa in pages.clone() {
        let alias = unsafe { PageAliases::for_page(pa).read() }.ok_or(Error::Denied)?;
        let rw = pa | DIRECT_RW;
        if alias != 0 && alias != rw && alias != rw | (1 << 7) {
            return Err(Error::Denied);
        }
    }
    for pa in pages.clone() {
        unsafe { PageAliases::for_page(pa).write(0) };
    }
    tlbi();
    for pa in pages {
        unsafe { PageAliases::for_page(pa).write(pa | DIRECT_RW) };
    }
    tlbi();
    // SAFETY: the old root and its aliases have been invalidated. The
    // hardware sees no EL0 mappings during this wipe and restaging.
    unsafe {
        (*b).image.fill(0);
        (*b).stack.fill(0);
        core::ptr::addr_of_mut!((*t).mid).write(Page::ZERO);
        core::ptr::addr_of_mut!((*t).leaf).write(Page::ZERO);
    }
    Ok(())
}

pub(super) fn pie_context(index: usize) -> user::Context {
    let mut ctx = user::Context::empty();
    ctx.pc = PIE_ENTRY[index].load(Ordering::Acquire);
    ctx.sp = PIE_SP[index].load(Ordering::Acquire);
    ctx.regs[0] = PIE_X0[index].load(Ordering::Acquire);
    ctx.regs[1] = PIE_X1[index].load(Ordering::Acquire);
    ctx
}
#[cfg(any(cyxia_startup_catalog, feature = "v020-production-diagnostic"))]
/// The sole accepted pointer range for a PIE role is its private stack.
pub(super) fn stack_span(index: usize, va: u64, n: usize, write: bool) -> Option<u64> {
    if n == 0 {
        return None;
    }
    let end = va.checked_add(n as u64)?;
    if va < STACK_BASE || end > STACK_END {
        return None;
    }
    let t = tables(index);
    let b = backing(index);
    let stack = unsafe { core::ptr::addr_of!((*b).stack) as u64 };
    let root = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*t).root.0[0])) };
    let mid = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*t).mid.0[0])) };
    if root != (phys(unsafe { core::ptr::addr_of!((*t).mid) } as u64) | 3)
        || mid != (phys(unsafe { core::ptr::addr_of!((*t).leaf) } as u64) | 3)
    {
        return None;
    }
    let mut cur = va;
    while cur < end {
        let page = cur & !4095;
        let owned = PhysAddr(phys(stack + page - STACK_BASE));
        let pte = unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!(
                (*t).leaf.0[(page / PAGE as u64) as usize]
            ))
        };
        let length = (end - cur).min(PAGE as u64 - (cur & 4095)) as usize;
        mmu::checked_user_leaf_span(pte, owned, cur & 4095, length, write).ok()?;
        cur += length as u64;
    }
    Some(stack + va - STACK_BASE)
}
