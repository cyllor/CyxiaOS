//! Signed V4 root. Address placement never grants a mapping or a hardware page.
//! The FILE loader, existing task grant, VM and table ledgers retain ownership.
use super::*;
use cyxia_kernel_core::security::{
    linux_vm,
    memory::{
        browser_layout::{
            PROCESS_BRK_BYTES, ProcessClass, ProcessLayout, Purpose, USER_VA_BYTES,
            V8_ALIGNMENT_BYTES, V8_GUARD_BYTES, V8_RESERVATION_BYTES, V8_SANDBOX_BYTES,
        },
        virtual_ranges::{MAX_ASLR_ATTEMPTS, MIN_ASLR_DISTINCT_DRAWS, MIN_ASLR_SLOTS},
        vm_budget::Limits,
        vm_capacity::{BoundVmCapacity, DeploymentProfile},
    },
    network::entropy::{Domain, INIT_SEED_BYTES, NetworkRandom},
};

pub(super) type PlacementRng = NetworkRandom;
const GEOMETRY: placement::AnonymousGeometry = placement::AnonymousGeometry::BrowserProcess352GiBV2;
const CAP: DeploymentProfile = DeploymentProfile::browser_image_v6();
const V8: cyxia_kernel_core::security::memory::browser_layout::V8Layout =
    cyxia_kernel_core::security::memory::browser_layout::BrowserLayout::trial_v1().v8();
const _: () = assert!(CAP.vm.virtual_pages * PAGE as u64 == GEOMETRY.bytes());
const _: () = assert!(CAP.required_reservation_bytes == V8_RESERVATION_BYTES);

// Read-only build observations. No receipt, authorization or runtime result.
#[used]
#[unsafe(export_name = "V0303_BROWSER_SOURCE")]
static SOURCE: [u8; 32] = *include_bytes!(concat!(env!("OUT_DIR"), "/browser-profile.sha256"));

#[used]
#[unsafe(export_name = "V0303_BROWSER_PROFILE")]
static PROFILE: [u64; 22] = [
    0x4359_5842_5250_3031,
    1,
    USER_VA_BYTES,
    PAGE as u64,
    GEOMETRY.window().start,
    GEOMETRY.window().end,
    V8.reservation.start,
    V8.reservation.end,
    V8_GUARD_BYTES,
    V8_SANDBOX_BYTES,
    V8.cage.bytes(),
    V8_ALIGNMENT_BYTES,
    PROCESS_BRK_BYTES,
    CAP.vm.virtual_pages,
    CAP.vm.committed_pages,
    CAP.vm.page_table_pages,
    u32::from_le_bytes([GRANTS[28], GRANTS[29], GRANTS[30], GRANTS[31]]) as u64,
    u16::from_le_bytes([GRANTS[26], GRANTS[27]]) as u64,
    MAX_ASLR_ATTEMPTS as u64,
    MIN_ASLR_DISTINCT_DRAWS as u64,
    MIN_ASLR_SLOTS,
    vm::METADATA_BYTES as u64,
];

// Purpose discriminants here are private build observations, never a wire ABI.
// The checker requires the exact owner and extent of every region and gap.
#[used]
#[unsafe(export_name = "V0303_BROWSER_REGIONS")]
static REGIONS: [[u64; 3]; 13] = {
    let layout = ProcessLayout::candidate(ProcessClass::V8Host);
    let mut regions = [[0; 3]; 13];
    let mut i = 0;
    assert!(layout.regions().len() == regions.len());
    while i < regions.len() {
        let region = layout.regions()[i];
        regions[i] = [region.purpose as u64, region.range.start, region.range.end];
        i += 1;
    }
    regions
};

// A one-time transfer from CPU0's health-checked boot stream. The seed is
// separate from AT_RANDOM, getrandom and the image/stack and aperture draws.
static EPOCH: AtomicU64 = AtomicU64::new(0);
static SEED: [AtomicU64; INIT_SEED_BYTES / 8] = [const { AtomicU64::new(0) }; INIT_SEED_BYTES / 8];
#[used]
#[unsafe(export_name = "V0303_BROWSER_VM_OBSERVATION")]
static LIVE: [AtomicU64; 13] = [const { AtomicU64::new(0) }; 13];
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&SEED) + core::mem::size_of_val(&EPOCH) + core::mem::size_of_val(&LIVE);

pub(in super::super) fn stage(epoch: u64, bytes: &[u8; INIT_SEED_BYTES]) -> Result<(), Error> {
    if cpu::slot() != 0
        || epoch == 0
        || epoch == u64::MAX
        || bytes
            .as_chunks::<8>()
            .0
            .iter()
            .all(|word| word == &bytes[..8])
        || EPOCH
            .compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Err(Error::Denied);
    }
    for (cell, word) in SEED.iter().zip(bytes.as_chunks::<8>().0) {
        cell.store(u64::from_le_bytes(*word), Ordering::Relaxed);
    }
    EPOCH.store(epoch, Ordering::Release);
    Ok(())
}

pub(super) fn take(epoch: u64) -> Result<PlacementRng, Errno> {
    if cpu::slot() != 0
        || epoch == 0
        || epoch == u64::MAX
        || EPOCH
            .compare_exchange(epoch, u64::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Err(Errno::Auth);
    }
    let mut seed = Zeroizing::new([0u8; INIT_SEED_BYTES]);
    for (cell, word) in SEED.iter().zip(seed.chunks_exact_mut(8)) {
        word.copy_from_slice(&cell.swap(0, Ordering::Relaxed).to_le_bytes());
    }
    PlacementRng::new(&seed, epoch, now_ns() / 1_000_000).map_err(|_| Errno::Auth)
}

pub(super) fn draws(
    rng: &mut PlacementRng,
) -> Result<Zeroizing<[[u8; 8]; MAX_ASLR_ATTEMPTS]>, linux_vm::Error> {
    let mut bytes = Zeroizing::new([[0u8; 8]; MAX_ASLR_ATTEMPTS]);
    rng.fill(Domain::Aslr, bytes.as_flattened_mut(), now_ns() / 1_000_000)
        .map_err(|_| linux_vm::Error::NoMemory)?;
    Ok(bytes)
}

pub(super) fn check_root(space: Space, grant: Grant, limits: Limits) -> Result<(), Errno> {
    let profile = ProcessLayout::candidate(ProcessClass::V8Host);
    if grant.native_owner_profile().role() != 0
        || grant.dynamic_profile().map_err(|_| Errno::Auth)?.version() != 4
        || limits.virtual_pages != CAP.vm.virtual_pages
        || limits.committed_pages > CAP.vm.committed_pages
        || limits.page_table_pages != CAP.vm.page_table_pages
        || limits.metadata_bytes != CAP.vm.metadata_bytes
    {
        return Err(Errno::Auth);
    }
    profile
        .check_mapping(Purpose::ImageLoader, space.layout.image, IMAGE_BYTES as u64)
        .map_err(|_| Errno::Auth)?;
    let bottom = space
        .layout
        .stack_top
        .checked_sub(ROLE_STACK_BYTES as u64)
        .ok_or(Errno::Auth)?;
    profile
        .stack_with_guard(Purpose::MainStack, bottom, ROLE_STACK_BYTES as u64)
        .map_err(|_| Errno::Auth)?;
    Ok(())
}

// Report only limits and counts. Never expose addresses, keys or random bytes.
pub(super) fn observe_capacity(capacity: BoundVmCapacity, pool: u64) {
    let limits = capacity.vm_limits();
    for (cell, value) in LIVE.iter().zip([
        0x4359_5842_564d_3031,
        pool,
        limits.virtual_pages,
        limits.committed_pages,
        limits.page_table_pages,
        limits.metadata_bytes,
        vm::METADATA_BYTES as u64,
    ]) {
        cell.store(value, Ordering::Release);
    }
}

/// Sample the actual per-group ledgers together at a stopped EL0 turn.
/// These three numbers describe one instant, never a working-set peak.
pub(super) fn needs_sample() -> bool {
    LIVE[10].load(Ordering::Acquire) == 0
}

pub(super) fn observe_usage(usage: cyxia_kernel_core::security::memory::vm_budget::Usage) {
    LIVE[12].store(usage.page_table_pages, Ordering::Relaxed);
    LIVE[11].store(usage.committed_pages, Ordering::Relaxed);
    LIVE[10].store(usage.virtual_pages, Ordering::Release);
}

pub(super) fn observe_placement(purpose: Purpose) {
    let index = match purpose {
        Purpose::Anonymous => 7,
        Purpose::File => 8,
        Purpose::SharedIpc => 9,
        _ => return,
    };
    LIVE[index].fetch_add(1, Ordering::Relaxed);
}
