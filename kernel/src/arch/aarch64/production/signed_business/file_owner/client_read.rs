//! Boot-qualified volatile FILE_SERVICE operations for the enrolled CPU3 task.
//! CPU0 validates the signed grant against the current committed mount. CPU3
//! alone updates its task state, including replacement after a restore.
//!
//! The private IPC v3 work payload starts with the 44 B request prefix stamped
//! with its EL1 context ID. At byte 44 is the copied data length (LE32),
//! followed by inode, inode generation, ACL generation and service generation
//! (LE64 each), then the staged READ output or WRITE source. WRITE appends its
//! new volatile sequence (LE64) to the source bytes. Only enrolled role12
//! receives this work and can complete its admission.

use super::durable::{
    self, ACK_BYTES, ALLOC_BYTES, CACHE_PAGES, CachedPage, FSYNC_BYTES, Fetch, FileVersion,
    FrozenFile, NO_PAGE, QUERY_BYTES,
};
use super::{CPU, Error, Identity, StoppedStack, now_ns, startup_catalog};
use core::{
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering},
};
use cyxia_arch_aarch64::timer;
use cyxia_kernel_core::{
    control_plane::control_rpc_v1::Error as IpcError,
    security::{
        Error as SecurityError,
        boot_epoch_v1::BootEpochStoreV1,
        epoch_redo_v0199::EpochBlockIo,
        file_admission_flow_v1::FileAdmissionFlowV1,
        file_auth_context_v1::{
            AdmissionLedgerV1, AuthContextIssuerV1, AuthContextV1, AuthorityFacts, LedgerKey,
            RegisterOutcome,
        },
        file_auth_v3::{
            ADMIT_REQUEST_BYTES, AdmitReplyV3, AdmitRequestV3, COMPLETE_REQUEST_BYTES,
            CompleteRequestV1, FILE_SERVICE_ROLE, FILE_SERVICE_SLOT, StepThree, TerminalState,
            Verdict, operation_digest,
        },
        file_fsync_v1::{DirtyFile, FsyncAuthorization},
        file_index_v0199::SecurityStateStoreV2,
        file_media_unified_v1::{
            BUSINESS_INODES, CANONICAL_BUSINESS_START, SNAP_OP_RESTORE,
            protection_candidate::RestorePhase, request_store::RequestState,
        },
        file_media_v0199::{FileReceiptV4, INODE_START},
        file_mount_v1::{Acl, MountEvidence},
        file_receipt_query_v4::{ReceiptKey, ReceiptQueryCaller, encode_receipt_reply},
        file_service_v4::{
            REPLY_HEADER, REPLY_MAGIC, REPLY_VERSION, REQUEST_HEADER, Request, persistent_op,
            transactions::{NamespaceAuthorization, Object, RetainedAck},
        },
        file_structure_v1::{BLOCK, INODE_BYTES, Inode, MAX_FILE},
        ipc_receive_v3::{DirectionalEndpoint, Endpoint, FRAME_BYTES, PAYLOAD_BYTES},
        offline_config_v1::VerifiedOfflineConfig,
        recovery_v1::RedoWriter,
        startup_catalog_v0199::{
            FILE_ALLOC_GROUP_PER_SECOND, FILE_FSYNC_TASK_PER_SECOND, FILE_RETIRE_GROUP_PER_SECOND,
            file_owner::FileClientGrant,
        },
        syscall::Syscall,
        syscall_v3::{ABI_VERSION, decode_aarch64_authorized_svc_v3, preflight_errno},
    },
};
use sha2::{Digest, Sha256};

use super::super::super::{E_AUTH, EFAULT};

#[path = "client_namespace.rs"]
mod namespace;
use namespace::{Namespace, NamespaceJob};

#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[path = "execution_bridge.rs"]
mod execution_bridge;
#[path = "execution_lease.rs"]
mod execution_lease;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(in super::super) use execution_bridge::*;
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(in super::super) use execution_lease::{ExecutableToken, ExecutionMapping, ObjectIdentity};

const E_FORMAT: i64 = IpcError::Format as i64;
const EAGAIN: i64 = IpcError::Again as i64;
const E_STALE: i64 = -4;
const E_CONFLICT: i64 = -5;
const FILE_READ: u64 = 1 << 8;
const FILE_WRITE: u64 = 1 << 9;
const FILE_FSYNC: u64 = 1 << 13;
const READ: u16 = 3;
const WRITE: u16 = 4;
const FSYNC: u16 = 5;
const FILE_ALLOC: u16 = 10;
const FILE_QUERY_RESULT: u16 = 11;
const FILE_ACK_RESULT: u16 = 12;
const QUERY_VOLATILE: u16 = 14;
const ACK_VOLATILE: u16 = 15;
const WORK_TAG: u64 = 0xf201;
const ENDPOINT_TAG: u64 = 0xf210;
const CAP_TAG: u64 = 0xf211;
const BOOTSTRAP_BYTES: usize = 24;
const BOOTSTRAP_STACK_SPACE: u64 = 32;
// Only private CPU3 execution READs use the wider V4 receipt. In particular
// the client ABI, retained request, writes and ordinary replies stay bounded.
const CLIENT_IO_BYTES: usize = 256;
const READ_BYTES: usize = execution_lease::READ_BYTES;
const IO_PREFIX: usize = REQUEST_HEADER + 12;
const INPUT_BYTES: usize = IO_PREFIX + CLIENT_IO_BYTES;
const REPLY_BYTES: usize = REPLY_HEADER + READ_BYTES;
const WORK_HEADER: usize = 80;
const _: () = assert!(WORK_HEADER + READ_BYTES + 8 <= PAYLOAD_BYTES);
const DURABLE_COMPLETION: &[u8; 8] = b"CYXFSYNC";

struct ReadView {
    cap: u64,
    acl_generation: u64,
    rights: u32,
    cache: [CachedPage; CACHE_PAGES],
    len: usize,
    write_seq: u64,
    committed: FileVersion,
}

impl ReadView {
    fn object(&self) -> Object {
        Object {
            inode: self.committed.inode,
            generation: self.committed.generation,
            acl_generation: self.acl_generation,
        }
    }

    fn dirty(&self) -> bool {
        self.cache.iter().any(|page| page.dirty)
    }

    fn cached(&self, logical: u32) -> Option<usize> {
        self.cache.iter().position(|page| page.logical == logical)
    }

    fn frozen(&self) -> FrozenFile {
        let (dirty, _) = durable::dirty_pages(&self.cache);
        FrozenFile {
            before: self.committed,
            size: self.len as u64,
            dirty_pages: dirty.map(|page| page.logical),
        }
    }

    fn digest(&self) -> Result<[u8; 32], SecurityError> {
        let (pages, len) = durable::dirty_pages(&self.cache);
        DirtyFile {
            original_size: self.committed.size,
            size: self.len as u64,
            pages: &pages[..len],
        }
        .digest()
    }

    fn overlay(&self, offset: usize, data: &mut [u8]) {
        let end = offset + data.len();
        for page in self.cache.iter().filter(|page| page.logical != NO_PAGE) {
            let start = page.logical as usize * BLOCK;
            let (from, to) = (start.max(offset), (start + BLOCK).min(end));
            if from < to {
                data[from - offset..to - offset]
                    .copy_from_slice(&page.bytes[from - start..to - start]);
            }
        }
    }

    fn write(&mut self, offset: usize, data: &[u8], sequence: u64) {
        let end = offset + data.len();
        for page in self.cache.iter_mut().filter(|page| page.logical != NO_PAGE) {
            let start = page.logical as usize * BLOCK;
            let (from, to) = (start.max(offset), (start + BLOCK).min(end));
            if from < to {
                page.bytes[from - start..to - start]
                    .copy_from_slice(&data[from - offset..to - offset]);
                page.dirty = true;
            }
        }
        self.len = self.len.max(end);
        self.write_seq = sequence;
    }
}

struct Job {
    context: AuthContextV1,
    frame: [u8; INPUT_BYTES],
    frame_len: usize,
    operation: u16,
    cap: u64,
    namespace: Option<NamespaceJob>,
    client_copied: bool,
    frozen: [u8; 32],
    request_id: u64,
    dispatch: u64,
    response: [u8; REPLY_BYTES],
    response_len: usize,
    delivered: bool,
    admission: Option<(u64, [u8; 32])>,
    durable_evidence: Option<[u8; 32]>,
    durable_error: Option<SecurityError>,
    receipt: Option<FileReceiptV4>,
    fsynced: Option<FrozenFile>,
    terminal_evidence: Option<[u8; 32]>,
}

impl Job {
    fn request_seq(&self, ticket: Option<ReceiptKey>) -> Option<u64> {
        if persistent_op(self.operation) {
            Some(ticket?.request_seq)
        } else {
            Some(self.request_id)
        }
    }
}

// The third page is never a writable cache slot. CPU3 may promote it into a
// regular clean slot only for the same immutable FILE binding.
#[cfg(feature = "v0303-dynamic-runtime-trial")]
struct ExecutionLookahead {
    key: Option<(execution_lease::Binding, u32)>,
    bytes: [u8; BLOCK],
}

#[cfg(feature = "v0303-segmented-runtime-trial")]
use cyxia_kernel_core::security::dynamic_runtime::{MAX_CONTAINER_BYTES as PART, segments::Layout};

struct ReadState {
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    layout: Layout,
    epoch: u64,
    owner: Identity,
    client: Option<StoppedStack>,
    bootstrap: u64,
    cap: u64,
    grant: FileClientGrant,
    root_rights: u32,
    namespace: Namespace,
    view: ReadView,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    execution: &'static mut execution_lease::Leases,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    lookahead: &'static mut ExecutionLookahead,
    #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
    execution: execution_lease::Leases,
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    runtime_manifest: Option<[u8; 32]>,
    issuer: AuthContextIssuerV1,
    ledger: AdmissionLedgerV1,
    queue: Option<DirectionalEndpoint<1>>,
    work_credit: bool,
    fenced: bool,
    last_prepared: u64,
    dispatch_hi: u64,
    volatile_hi: u64,
    issue: Option<[u8; ALLOC_BYTES]>,
    ticket: Option<ReceiptKey>,
    query: Option<[u8; QUERY_BYTES]>,
    fetching: Option<Fetch>,
    acknowledging: Option<[u8; ACK_BYTES]>,
    acknowledged: Option<([u8; ACK_BYTES], [u8; REPLY_HEADER])>,
    next_issue_ns: u64,
    next_fsync_ns: u64,
    next_retire_ns: u64,
    retired: Option<(u64, [u8; 32])>,
    job: Option<Job>,
}

static mut GRANT: Option<FileClientGrant> = None;
#[unsafe(link_section = ".bss.sec_n")]
static mut STATE: MaybeUninit<ReadState> = MaybeUninit::uninit();
// This optional, separately capped 2 KiB metadata owner has no payload pages.
// Its sole mutable reference moves into ReadState before task publication.
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[unsafe(link_section = ".bss.sec_n")]
static mut EXECUTION_LEASES: MaybeUninit<execution_lease::Leases> = MaybeUninit::uninit();
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[unsafe(link_section = ".bss.sec_n")]
static mut EXECUTION_LOOKAHEAD: ExecutionLookahead = ExecutionLookahead {
    key: None,
    bytes: [0; BLOCK],
};
/// All additional static execution-owner/bridge storage. The pointers and
/// signed-manifest binding embedded in ReadState remain charged to its
/// existing 16 KiB grant; token values held by Group are in Group's own state.
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(in super::super) const DYNAMIC_METADATA_BYTES: usize = core::mem::size_of::<
    MaybeUninit<execution_lease::Leases>,
>() + execution_bridge::METADATA_BYTES
    + core::mem::size_of::<ExecutionLookahead>()
    + durable::EXECUTION_PREFETCH_BYTES;
static STAGED: AtomicBool = AtomicBool::new(false);
// Two resident data pages and bounded custody metadata for this CPU3
// owner. The CPU0 transaction and recovery workspace keeps its own cap.
const _: () = assert!(core::mem::size_of::<ReadState>() <= 4 * BLOCK);

const UNIFIED: u8 = 1;
const WRITES: u8 = 2;
const BORROWED: u8 = 4;
const FENCED: u8 = 8;
const REBIND: u8 = 16;
const MAINTENANCE: u8 = 32;
const MAINTENANCE_VIEW: u8 = UNIFIED | MAINTENANCE;
// Zero is the legacy baseline path. CPU0 alone updates the mode, and
// CPU3 borrows it for one stopped-role turn. Neither core spins on the other.
static LIVE_VIEW: AtomicU8 = AtomicU8::new(0);
static FILE_BOOT_EPOCH: AtomicU64 = AtomicU64::new(0);
static FILE_LIVE_EPOCH: AtomicU64 = AtomicU64::new(0);
static FILE_ACL_HOME: AtomicU32 = AtomicU32::new(0);
static FILE_SERVICE_GENERATION: AtomicU64 = AtomicU64::new(0);
static FILE_CAP_REVISION: AtomicU64 = AtomicU64::new(0);
static QUIESCENT: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
struct ReboundView {
    version: FileVersion,
    rights: u32,
    cap: u64,
}

// CPU0 writes only while the view is FENCED. The REBIND publication then
// transfers this initialized record to the stopped client turn on CPU3.
static mut REBOUND: MaybeUninit<ReboundView> = MaybeUninit::uninit();

struct ViewBorrow;

impl Drop for ViewBorrow {
    fn drop(&mut self) {
        LIVE_VIEW.fetch_and(!BORROWED, Ordering::Release);
    }
}

pub(super) fn live_epoch() -> u64 {
    FILE_LIVE_EPOCH.load(Ordering::Relaxed)
}

fn writes_open() -> bool {
    let view = LIVE_VIEW.load(Ordering::Relaxed);
    view == 0 || view & WRITES != 0
}

#[derive(Eq, PartialEq)]
struct MaintenanceBinding {
    boot: BootEpochStoreV1,
    file_generation: u64,
    live_view_epoch: u64,
    protection_generation: u64,
    durable_open_proof: [u8; 32],
    cleanup_frozen: bool,
    writes_open: bool,
}

impl MaintenanceBinding {
    fn from_mount(mounted: &MountEvidence) -> Result<Self, SecurityError> {
        let protection = mounted
            .snapshot
            .and_then(|snapshot| snapshot.protection)
            .ok_or(SecurityError::Unauthorized)?;
        if protection.restore_phase != RestorePhase::Idle {
            return Err(SecurityError::Busy);
        }
        if !mounted.boot.matches(&mounted.security)
            || protection.fs_uuid != mounted.boot.fs_uuid
            || mounted.security.isolated_service_bitmap & (1 << FILE_SERVICE_SLOT) != 0
        {
            return Err(SecurityError::Stale);
        }
        Ok(Self {
            boot: mounted.boot,
            file_generation: mounted.security.service_generations[FILE_SERVICE_SLOT],
            live_view_epoch: protection.live_view_epoch,
            protection_generation: protection.protection_generation,
            durable_open_proof: protection.reopen_proof_digest,
            cleanup_frozen: protection.cleanup_frozen,
            writes_open: mounted.writes_open(),
        })
    }
}

/// Temporary CPU0 custody of a drained ordinary-file lane. The caller also
/// owns the mounted journal and proves the on-media handoff before release.
pub(in super::super::super) struct FileSnapshotMaintenance {
    binding: MaintenanceBinding,
    former_view: u8,
    _cpu0: PhantomData<*mut ()>,
}

impl FileSnapshotMaintenance {
    /// Release to the exact view and write authorization present at admission.
    /// The supplied mount comes from the caller's verified publication (or
    /// an unchanged, independently established predecessor on cancellation).
    pub(in super::super::super) fn release(
        mut self,
        mounted: &MountEvidence,
    ) -> Result<(), SecurityError> {
        if super::cpu::registered_slot() != Some(0)
            || MaintenanceBinding::from_mount(mounted)? != self.binding
        {
            return Err(SecurityError::Stale);
        }
        if self.former_view != 0 {
            if !QUIESCENT.load(Ordering::Acquire) || !durable::available() {
                return Err(SecurityError::Stale);
            }
            LIVE_VIEW
                .compare_exchange(
                    MAINTENANCE_VIEW,
                    self.former_view,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map_err(|_| SecurityError::Stale)?;
            self.former_view = 0;
        }
        Ok(())
    }
}

impl Drop for FileSnapshotMaintenance {
    fn drop(&mut self) {
        if self.former_view != 0
            && LIVE_VIEW
                .compare_exchange(
                    MAINTENANCE_VIEW,
                    UNIFIED | FENCED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            durable::fence();
        }
    }
}

pub(in super::super::super) fn snapshot_maintenance(
    mounted: &MountEvidence,
) -> Result<FileSnapshotMaintenance, SecurityError> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(SecurityError::Unauthorized);
    }
    let binding = MaintenanceBinding::from_mount(mounted)?;
    let old = LIVE_VIEW.load(Ordering::Acquire);
    if old == 0 {
        if STAGED.load(Ordering::Acquire) {
            return Err(SecurityError::Stale);
        }
    } else {
        if old & (BORROWED | REBIND | MAINTENANCE) != 0 {
            return Err(SecurityError::Busy);
        }
        if old & FENCED != 0
            || FILE_BOOT_EPOCH.load(Ordering::Relaxed) != binding.boot.boot_epoch
            || FILE_SERVICE_GENERATION.load(Ordering::Relaxed) != binding.file_generation
            || live_epoch() != binding.live_view_epoch
        {
            return Err(SecurityError::Stale);
        }
        if (old & WRITES != 0) != binding.writes_open {
            return Err(SecurityError::Busy);
        }
        LIVE_VIEW
            .compare_exchange(old, MAINTENANCE_VIEW, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| SecurityError::Busy)?;
        if !QUIESCENT.load(Ordering::Relaxed) || !durable::available() {
            LIVE_VIEW.store(old, Ordering::Release);
            return Err(SecurityError::Busy);
        }
    }
    Ok(FileSnapshotMaintenance {
        binding,
        former_view: old,
        _cpu0: PhantomData,
    })
}

/// Close the old selector before the first RESTORE intent is durable.
/// Pending work keeps its existing owner and must settle before admission.
pub(in super::super::super) fn snapshot_fence() -> Result<(), SecurityError> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(SecurityError::Unauthorized);
    }
    let old = LIVE_VIEW.load(Ordering::Acquire);
    if old == 0 {
        return Ok(());
    }
    if old & (BORROWED | REBIND | MAINTENANCE) != 0 {
        return Err(SecurityError::Busy);
    }
    next_cap(FILE_BOOT_EPOCH.load(Ordering::Relaxed))?;
    LIVE_VIEW
        .compare_exchange(old, UNIFIED | FENCED, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SecurityError::Busy)?;
    let ready = if QUIESCENT.load(Ordering::Relaxed) {
        durable::retire_before_view_change()
    } else {
        Err(SecurityError::Busy)
    };
    if ready == Err(SecurityError::Busy) {
        LIVE_VIEW.store(old, Ordering::Release);
    }
    ready
}

pub(super) fn fence_inconsistent_view() -> Result<(), SecurityError> {
    update_snapshot_view(None, FENCED)?;
    durable::fence();
    Ok(())
}

pub(in super::super::super) fn snapshot_writes(
    boot_epoch: u64,
    live_view_epoch: u64,
    open: bool,
) -> Result<(), SecurityError> {
    update_snapshot_view(
        Some((boot_epoch, live_view_epoch)),
        if open { WRITES } else { 0 },
    )
}

fn update_snapshot_view(expected: Option<(u64, u64)>, mode: u8) -> Result<(), SecurityError> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(SecurityError::Unauthorized);
    }
    let current = LIVE_VIEW.load(Ordering::Acquire);
    if current == 0 {
        return Ok(());
    }
    if current & MAINTENANCE != 0 {
        return Err(SecurityError::Busy);
    }
    if expected.is_some_and(|epoch| {
        (FILE_BOOT_EPOCH.load(Ordering::Relaxed), live_epoch()) != epoch || current & FENCED != 0
    }) {
        return Err(SecurityError::Stale);
    }
    let pending = if mode == FENCED { 0 } else { current & REBIND };
    let next = UNIFIED | mode | pending;
    if current == next {
        return Ok(());
    }
    if current & BORROWED != 0 {
        return Err(SecurityError::Busy);
    }
    LIVE_VIEW
        .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SecurityError::Busy)?;
    Ok(())
}

/// Lifetime peak EL1 PMU nanoseconds for client, IPC receive, ADMIT, COMPLETE.
/// These samples are a subset of existing CPU3 scheduler-charged turns.
#[unsafe(export_name = "V020_SIGNED_FILE_READ_CPU_NS")]
static COST_NS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Fresh contexts, actual admissions, verified terminals and exact client ACKs.
#[unsafe(export_name = "V020_SIGNED_FILE_READ_CUSTODY")]
static CUSTODY: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Latest receipt ID copied successfully by ALLOC, FSYNC, QUERY and ACK.
#[unsafe(export_name = "V020_G1_FILE_RUNTIME_RECEIPTS")]
#[used]
static DURABLE_COPIES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

pub(in super::super) fn settled_custody() -> [u64; 4] {
    core::array::from_fn(|index| CUSTODY[index].load(Ordering::Relaxed))
}

fn measure(index: usize, started: u64) {
    COST_NS[index].fetch_max(timer::cpu_elapsed_ns(started), Ordering::Release);
}

pub(super) fn meter_auth(frame_bytes: u64, started: u64) {
    match frame_bytes as usize {
        ADMIT_REQUEST_BYTES => measure(2, started),
        COMPLETE_REQUEST_BYTES => measure(3, started),
        _ => {}
    }
}

pub(super) fn meter_work(started: u64) {
    measure(1, started);
}

pub(in super::super) struct ApprovedClient(FileClientGrant);

impl ApprovedClient {
    pub(in super::super) fn install(&self) {
        // SAFETY: CPU0 installs the verified grant after settling all startup
        // package checks and before any media or business task is published.
        unsafe { addr_of_mut!(GRANT).write(Some(self.0)) };
    }
}

pub(in super::super) fn qualify(
    config: &VerifiedOfflineConfig<'_>,
    business: [u8; 32],
    owner: [u8; 32],
    #[cfg(feature = "v0303-segmented-runtime-trial")] prepay: &mut impl FnMut() -> Result<(), Error>,
) -> Result<ApprovedClient, Error> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(Error::Denied);
    }
    let first = startup_catalog::qualify_file_client(
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        0,
        config,
        business,
        owner,
    )
    .map_err(|_| Error::Denied)?;
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    {
        if first.inode != 1
            || !(2..=cyxia_kernel_core::security::dynamic_runtime::MAX_PARTS)
                .contains(&startup_catalog::FILE_PARTS)
        {
            return Err(Error::Denied);
        }
        // Each additional inode needs its own signature and startup charge.
        for index in 1..startup_catalog::FILE_PARTS {
            prepay()?;
            let next = startup_catalog::qualify_file_client(index, config, business, owner)
                .map_err(|_| Error::Denied)?;
            if next
                != (FileClientGrant {
                    inode: index as u32 + 1,
                    ..first
                })
            {
                return Err(Error::Denied);
            }
        }
    }
    Ok(ApprovedClient(first))
}

pub(in super::super::super) fn stage(
    disk: &mut impl EpochBlockIo,
    mounted: &MountEvidence,
    committed: &SecurityStateStoreV2,
    acl_home: u32,
    recovery_inode: Option<u32>,
) -> Result<(), SecurityError> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(SecurityError::Unauthorized);
    }
    if STAGED.load(Ordering::Acquire) {
        return Err(SecurityError::Conflict);
    }
    // SAFETY: only CPU0 reads the already authenticated boot grant.
    let grant = unsafe { addr_of_mut!(GRANT).read() }.ok_or(SecurityError::Unauthorized)?;
    let epoch = committed.last_boot_epoch;
    let generation = committed.service_generations[FILE_SERVICE_SLOT];
    if mounted.boot.fs_uuid != grant.fs_uuid
        || committed.fs_uuid != grant.fs_uuid
        || mounted.boot.boot_epoch.checked_add(1) != Some(epoch)
        || generation == 0
    {
        return Err(SecurityError::Stale);
    }
    let (inode, acl) = verify_mounted_file(disk, mounted, grant, acl_home, recovery_inode)?;
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    let layout = {
        let count = startup_catalog::FILE_PARTS;
        if mounted.snapshot.is_none()
            || grant.writable
            || grant.directory
            || grant.inode != 1
            || inode.size != PART
            || inode.durable_write_seq != 0
            || recovery_inode == Some(1)
        {
            return Err(SecurityError::Unauthorized);
        }
        let mut tail = 0;
        for number in 2..=count {
            let part = FileClientGrant {
                inode: number as u32,
                ..grant
            };
            let (data, _) = verify_mounted_file(disk, mounted, part, acl_home, recovery_inode)?;
            if recovery_inode == Some(part.inode)
                || data.durable_write_seq != 0
                || (number < count && data.size != PART)
            {
                return Err(SecurityError::Unauthorized);
            }
            tail = data.size;
        }
        Layout::new(count, tail).ok_or(SecurityError::Unauthorized)?
    };
    let mut page = [0; BLOCK];
    let len = inode.size as usize;
    if !grant.directory && len != 0 {
        disk.read(inode.physical(0)?, &mut page)?;
        page[len.min(BLOCK)..].fill(0);
    }
    let mut cache = [CachedPage::EMPTY; CACHE_PAGES];
    if !grant.directory && len != 0 {
        cache[0] = CachedPage {
            logical: 0,
            dirty: false,
            bytes: page,
        };
    }
    let cap = selector(epoch, CAP_TAG).map_err(|_| SecurityError::Exhausted)?;
    let rights = staged_rights(grant, acl);
    let state = ReadState {
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        layout,
        epoch,
        owner: Identity {
            id: FILE_SERVICE_ROLE,
            generation,
        },
        client: None,
        bootstrap: 0,
        cap,
        grant,
        root_rights: rights,
        namespace: Namespace::new(),
        view: ReadView {
            cap: if grant.directory { 0 } else { cap },
            acl_generation: acl.acl_generation,
            rights,
            cache,
            len,
            write_seq: inode.durable_write_seq,
            committed: file_version(grant, inode),
        },
        execution: {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            // SAFETY: this once-only CPU0 boot handoff gives the CPU3 owner
            // the only mutable reference; CPU2 never accesses this storage.
            {
                unsafe { (*addr_of_mut!(EXECUTION_LEASES)).write(execution_lease::Leases::new()) }
            }
            #[cfg(not(feature = "v0303-dynamic-runtime-trial"))]
            {
                execution_lease::Leases::new()
            }
        },
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        runtime_manifest: None,
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        // SAFETY: CPU0 transfers this static once, alongside EXECUTION_LEASES.
        lookahead: unsafe { &mut *addr_of_mut!(EXECUTION_LOOKAHEAD) },
        issuer: AuthContextIssuerV1::new(epoch)?,
        ledger: AdmissionLedgerV1::new(epoch)?,
        queue: None,
        work_credit: false,
        fenced: false,
        last_prepared: 0,
        dispatch_hi: 0,
        volatile_hi: 0,
        issue: None,
        ticket: None,
        query: None,
        fetching: None,
        acknowledging: None,
        acknowledged: None,
        next_issue_ns: 0,
        next_fsync_ns: 0,
        next_retire_ns: 0,
        retired: None,
        job: None,
    };
    // SAFETY: no business task has been published. The only subsequent
    // writer is B3 after the acquire of its signed business epoch.
    if STAGED.load(Ordering::Relaxed) {
        return Err(SecurityError::Conflict);
    }
    unsafe { (*addr_of_mut!(STATE)).write(state) };
    if let Some(snapshot) = mounted.snapshot {
        let live_epoch = snapshot
            .protection
            .map_or(0, |record| record.live_view_epoch);
        FILE_BOOT_EPOCH.store(epoch, Ordering::Relaxed);
        FILE_LIVE_EPOCH.store(live_epoch, Ordering::Relaxed);
        FILE_ACL_HOME.store(acl_home, Ordering::Relaxed);
        FILE_SERVICE_GENERATION.store(generation, Ordering::Relaxed);
        let mode = UNIFIED | if mounted.writes_open() { WRITES } else { 0 };
        LIVE_VIEW.store(mode, Ordering::Release);
    }
    STAGED.store(true, Ordering::Release);
    Ok(())
}

fn verify_mounted_file(
    disk: &mut impl EpochBlockIo,
    mounted: &MountEvidence,
    grant: FileClientGrant,
    acl_home: u32,
    recovery_inode: Option<u32>,
) -> Result<(Inode, Acl), SecurityError> {
    if (mounted.snapshot.is_some() && grant.inode >= BUSINESS_INODES)
        || grant.directory && mounted.snapshot.is_none()
    {
        return Err(SecurityError::Unauthorized);
    }
    let mut page = [0; BLOCK];
    let acl_bytes = 64;
    let offset = grant.inode as usize * acl_bytes;
    disk.read(acl_home + (offset / BLOCK) as u32, &mut page)?;
    let offset = offset % BLOCK;
    let acl = Acl::decode(&page[offset..offset + acl_bytes])?;
    if acl.inode_id != grant.inode
        || acl.state != 1
        || acl.principal != grant.principal
        || acl.inode_generation != grant.inode_generation
        || acl.acl_generation != grant.acl_generation
        || acl.owner_rights
            & if grant.directory {
                namespace::TRAVERSE
            } else {
                FILE_READ as u32
            }
            == 0
    {
        return Err(SecurityError::Unauthorized);
    }
    if !grant.directory
        && grant.writable
        && (mounted.snapshot.is_none() && !mounted.may_overwrite_in_place()
            || recovery_inode == Some(grant.inode)
            || u64::from(acl.owner_rights) & (FILE_WRITE | FILE_FSYNC) != (FILE_WRITE | FILE_FSYNC))
    {
        return Err(SecurityError::Unauthorized);
    }
    let offset = grant.inode as usize * INODE_BYTES;
    disk.read(INODE_START + (offset / BLOCK) as u32, &mut page)?;
    let offset = offset % BLOCK;
    let inode = Inode::decode(&page[offset..offset + INODE_BYTES])?;
    if inode.kind != if grant.directory { 2 } else { 1 }
        || inode.generation != grant.inode_generation
        || inode.parent != acl.parent
        || inode.runs[..usize::from(inode.extents)]
            .iter()
            .any(|run| run.physical < CANONICAL_BUSINESS_START)
    {
        return Err(SecurityError::Unauthorized);
    }
    Ok((inode, acl))
}

fn staged_rights(grant: FileClientGrant, acl: Acl) -> u32 {
    if grant.directory {
        acl.owner_rights
    } else if grant.writable {
        (FILE_READ | FILE_WRITE | FILE_FSYNC) as u32
    } else {
        FILE_READ as u32
    }
}

fn file_version(grant: FileClientGrant, inode: Inode) -> FileVersion {
    FileVersion {
        inode: grant.inode as u16,
        generation: inode.generation,
        size: inode.size,
        write_seq: inode.durable_write_seq,
    }
}

fn selector(epoch: u64, tag: u64) -> Result<u64, Error> {
    Ok(epoch.checked_mul(1 << 16).ok_or(Error::Exhausted)? | tag)
}

fn next_cap(epoch: u64) -> Result<(u64, u64), SecurityError> {
    let revision = FILE_CAP_REVISION
        .load(Ordering::Relaxed)
        .checked_add(1)
        .ok_or(SecurityError::Exhausted)?;
    let tag = CAP_TAG
        .checked_add(revision)
        .filter(|tag| *tag <= u16::MAX as u64)
        .ok_or(SecurityError::Exhausted)?;
    let cap = selector(epoch, tag).map_err(|_| SecurityError::Exhausted)?;
    Ok((revision, cap))
}

/// The protected owner calls this only after the independent, current OPEN
/// is durable. Publish a closed replacement; CPU3 owns cache destruction and
/// the stopped signed client's bounded selector delivery.
pub(in super::super::super) fn snapshot_rebind<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    recovery_inode: Option<u32>,
) -> Result<(), SecurityError> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(SecurityError::Unauthorized);
    }
    let mode = LIVE_VIEW.load(Ordering::Acquire);
    if mode == 0 {
        return Ok(());
    }
    if mode & MAINTENANCE != 0 {
        return Err(SecurityError::Busy);
    }
    let epoch = FILE_BOOT_EPOCH.load(Ordering::Relaxed);
    let snapshot = mounted
        .snapshot
        .as_ref()
        .ok_or(SecurityError::Unauthorized)?;
    let protection = snapshot.protection.ok_or(SecurityError::Stale)?;
    let receipt = snapshot.completed_restore().ok_or(SecurityError::Stale)?;
    let evidence = writer.evidence().ok_or(SecurityError::Unknown)?;
    if !mounted.writes_open()
        || !mounted.boot.matches(&mounted.security)
        || mounted.boot.boot_epoch != epoch
        || evidence.superblock.generation < epoch
        || mounted.security.service_generations[FILE_SERVICE_SLOT]
            != FILE_SERVICE_GENERATION.load(Ordering::Relaxed)
        || mounted.security.isolated_service_bitmap & (1 << FILE_SERVICE_SLOT) != 0
        || receipt.operation != SNAP_OP_RESTORE
        || receipt.state != RequestState::Done
        || receipt.log_epoch != evidence.superblock.log_epoch
        || receipt.commit_lsn >= evidence.last_commit_lsn
        || receipt.new_live_view_epoch != protection.live_view_epoch
    {
        return Err(SecurityError::Stale);
    }
    if mode & FENCED == 0 && live_epoch() == protection.live_view_epoch {
        return Ok(());
    }
    // A changed volume must re-qualify every part at the next boot.
    if cfg!(feature = "v0303-segmented-runtime-trial")
        || mode != (UNIFIED | FENCED)
        || live_epoch().checked_add(1) != Some(protection.live_view_epoch)
        || !QUIESCENT.load(Ordering::Relaxed)
        || !durable::available()
    {
        return Err(SecurityError::Stale);
    }
    // SAFETY: GRANT is owned solely by CPU0 and was verified at startup.
    let grant = unsafe { addr_of_mut!(GRANT).read() }.ok_or(SecurityError::Unauthorized)?;
    if mounted.boot.fs_uuid != grant.fs_uuid || evidence.superblock.fs_uuid != grant.fs_uuid {
        return Err(SecurityError::Unauthorized);
    }
    snapshot.verify_current(&mut [0; BLOCK], |home, page| {
        writer.read_committed(home, page)
    })?;
    let (inode, acl) = verify_mounted_file(
        &mut writer.committed_view(),
        mounted,
        grant,
        FILE_ACL_HOME.load(Ordering::Relaxed),
        recovery_inode,
    )?;
    let (revision, cap) = next_cap(epoch)?;
    // SAFETY: FENCED excludes every CPU3 view borrower until REBIND.
    unsafe {
        (*addr_of_mut!(REBOUND)).write(ReboundView {
            version: file_version(grant, inode),
            rights: staged_rights(grant, acl),
            cap,
        })
    };
    FILE_CAP_REVISION.store(revision, Ordering::Relaxed);
    FILE_LIVE_EPOCH.store(protection.live_view_epoch, Ordering::Relaxed);
    LIVE_VIEW.store(UNIFIED | REBIND, Ordering::Release);
    Ok(())
}

pub(super) fn work_selector(epoch: u64) -> Result<u64, Error> {
    selector(epoch, WORK_TAG)
}

pub(in super::super) fn bootstrap(epoch: u64) -> Result<[u8; BOOTSTRAP_BYTES], Error> {
    let mut bytes = [0; BOOTSTRAP_BYTES];
    for (word, value) in bytes.chunks_exact_mut(8).zip([
        epoch,
        selector(epoch, ENDPOINT_TAG)?,
        selector(epoch, CAP_TAG)?,
    ]) {
        word.copy_from_slice(&value.to_le_bytes());
    }
    Ok(bytes)
}

pub(in super::super) fn bind_client(
    epoch: u64,
    stack: StoppedStack,
    context: &super::user::Context,
) -> Result<(), Error> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(Error::Denied);
    }
    // SAFETY: binding runs on the same boot owner before business publication.
    if !STAGED.load(Ordering::Acquire) {
        return Err(Error::NotReady);
    }
    let state = unsafe { (*addr_of_mut!(STATE)).assume_init_mut() };
    let bootstrap = context.regs[0];
    if state.epoch != epoch
        || state.client.is_some()
        || stack.actor.generation != epoch
        || context.regs[1] != BOOTSTRAP_BYTES as u64
        || context.sp != bootstrap
        || stack.top.checked_sub(BOOTSTRAP_STACK_SPACE) != Some(bootstrap)
    {
        return Err(Error::Denied);
    }
    state.queue = Some(
        DirectionalEndpoint::new(
            Endpoint {
                id: work_selector(epoch)?,
                generation: epoch,
                receiver: state.owner,
            },
            stack.actor,
        )
        .map_err(|_| Error::Denied)?,
    );
    state.client = Some(stack);
    state.bootstrap = bootstrap;
    QUIESCENT.store(true, Ordering::Release);
    Ok(())
}

pub(super) fn bind_owner(epoch: u64, owner: Identity) -> Result<(), Error> {
    if super::cpu::registered_slot() != Some(0) {
        return Err(Error::Denied);
    }
    // SAFETY: read after bind_client on CPU0, before publishing the roster.
    if !STAGED.load(Ordering::Acquire) {
        return Err(Error::NotReady);
    }
    let state = unsafe { (*addr_of_mut!(STATE)).assume_init_ref() };
    if state.epoch != epoch || state.owner != owner || state.queue.is_none() {
        return Err(Error::Denied);
    }
    Ok(())
}

enum ViewTurn {
    Client,
    Owner,
    Poll(Identity),
}

fn with_state<T>(
    epoch: u64,
    turn: ViewTurn,
    action: impl FnOnce(&mut ReadState) -> Result<T, i64>,
) -> Result<T, i64> {
    if super::cpu::registered_slot() != Some(CPU) || !super::super::is_live_epoch(epoch) {
        return Err(E_STALE);
    }
    // SAFETY: CPU3 alone reads or mutates after the business epoch publication.
    // No IRQ enters this path; both interacting EL0 actors share this core.
    if !STAGED.load(Ordering::Acquire) {
        return Err(E_STALE);
    }
    let view = LIVE_VIEW.load(Ordering::Acquire);
    let _borrow = if view == 0 {
        None
    } else {
        if view & FENCED != 0 {
            if matches!(turn, ViewTurn::Poll(actor) if actor.id == FILE_SERVICE_ROLE
                && actor.generation == FILE_SERVICE_GENERATION.load(Ordering::Relaxed))
                && !durable::is_fenced()
            {
                return Err(EAGAIN);
            }
            return Err(E_STALE);
        }
        if view & (BORROWED | MAINTENANCE) != 0
            || (view & REBIND != 0 && !matches!(turn, ViewTurn::Client))
        {
            return Err(EAGAIN);
        }
        LIVE_VIEW
            .compare_exchange(view, view | BORROWED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EAGAIN)?;
        Some(ViewBorrow)
    };
    // Construct the exclusive reference only after the shared view gate is
    // acquired. CPU0 maintenance never aliases this CPU3 owner reference.
    let state = unsafe { (*addr_of_mut!(STATE)).assume_init_mut() };
    if state.epoch != epoch || state.fenced {
        return Err(E_STALE);
    }
    let result = action(state);
    if _borrow.is_some() {
        QUIESCENT.store(state.ready_for_restore(), Ordering::Relaxed);
    }
    result
}

pub(super) fn fence(epoch: u64, generation: u64) {
    if super::cpu::registered_slot() == Some(CPU) && STAGED.load(Ordering::Acquire) {
        // SAFETY: the scheduler on CPU3 stopped this exact owner and keeps
        // admitted/UNKNOWN custody in place until the boot terminates.
        let state = unsafe { (*addr_of_mut!(STATE)).assume_init_mut() };
        if (state.epoch, state.owner.generation) == (epoch, generation) {
            state.fenced = true;
            QUIESCENT.store(false, Ordering::Release);
            if state.grant.writable {
                durable::fence();
            }
            state.ledger.close_gate();
            if let Some(queue) = &mut state.queue {
                queue.fence();
            }
        }
    }
}

pub(super) fn errno(error: SecurityError) -> i64 {
    match error {
        SecurityError::Unauthorized => E_AUTH,
        SecurityError::Stale => E_STALE,
        SecurityError::Conflict => E_CONFLICT,
        SecurityError::Invalid => E_FORMAT,
        _ => EAGAIN,
    }
}

pub(in super::super) fn client_syscall(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    context: &mut super::user::Context,
) -> bool {
    if super::cpu::registered_slot() != Some(CPU) || context.regs[8] != 0x50 {
        return false;
    }
    let started = timer::cpu_ticks();
    let result = with_state(epoch, ViewTurn::Client, |state| {
        let stack = state
            .client
            .filter(|stack| (stack.actor, stack.root, stack.asid) == (actor, root, asid))
            .ok_or(E_AUTH)?;
        let endpoint = selector(epoch, ENDPOINT_TAG).map_err(|_| E_STALE)?;
        let call = decode_aarch64_authorized_svc_v3(
            ABI_VERSION,
            context.esr,
            &context.regs,
            |operation, first| operation == Syscall::ServiceCall && first == endpoint,
        )
        .map_err(preflight_errno)?;
        let [_, input, length, _, output, reply] = call.args;
        if !(REQUEST_HEADER as u64..=INPUT_BYTES as u64).contains(&length) {
            return Err(E_FORMAT);
        }
        if !(REPLY_HEADER as u64..=(REPLY_HEADER + CLIENT_IO_BYTES) as u64).contains(&reply) {
            return Err(EFAULT);
        }
        state.check_client_span(input, length)?;
        state.check_client_span(output, reply)?;
        if LIVE_VIEW.load(Ordering::Relaxed) & REBIND != 0 {
            stack.visit_stack(input, length as usize, |_, _, _| Ok(()))?;
            stack.visit_stack(output, reply as usize, |_, _, _| Ok(()))?;
            state.accept_rebound_view(stack, context.sp)?;
            return Err(E_STALE);
        }
        state.serve_client(stack, call.args)
    });
    measure(0, started);
    context.regs[0] = result.err().unwrap_or(0) as u64;
    true
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn next_rate_slot(earliest: u64, limit: u8) -> Result<u64, i64> {
    let now = now_ns();
    if now < earliest {
        return Err(EAGAIN);
    }
    now.checked_add(1_000_000_000 / u64::from(limit))
        .ok_or(E_STALE)
}

fn write_work_target(work: &mut [u8], target: Object, service_generation: u64) {
    work[48..56].copy_from_slice(&u64::from(target.inode).to_le_bytes());
    work[56..64].copy_from_slice(&target.generation.to_le_bytes());
    work[64..72].copy_from_slice(&target.acl_generation.to_le_bytes());
    work[72..80].copy_from_slice(&service_generation.to_le_bytes());
}

fn reply_header(id: u64, generation: u64, result: i32) -> [u8; REPLY_HEADER] {
    let mut reply = [0; REPLY_HEADER];
    reply[..4].copy_from_slice(&REPLY_MAGIC.to_le_bytes());
    reply[4..6].copy_from_slice(&REPLY_VERSION.to_le_bytes());
    reply[6..8].copy_from_slice(&(REPLY_HEADER as u16).to_le_bytes());
    reply[8..16].copy_from_slice(&id.to_le_bytes());
    reply[16..24].copy_from_slice(&generation.to_le_bytes());
    reply[28..32].copy_from_slice(&result.to_le_bytes());
    reply
}

impl ReadState {
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    fn select_part(
        &mut self,
        binding: execution_lease::Binding,
        logical: u64,
        len: usize,
    ) -> Result<u64, i64> {
        let (inode, offset, count) = self.layout.locate(logical, len).ok_or(E_FORMAT)?;
        if count != len {
            return Err(E_FORMAT);
        }
        if inode != self.view.committed.inode {
            if self.job.is_some()
                || self.work_credit
                || self.fetching.is_some()
                || !self.immutable_execution_view()
                || self.execution_binding(self.cap)? != binding
            {
                return Err(E_CONFLICT);
            }
            // A physical cache tag is local to one inode. Discard every old
            // tag, including speculative pages, before selecting the next one.
            let size = self.layout.size(inode).ok_or(E_FORMAT)?;
            for page in &mut self.view.cache {
                *page = CachedPage::EMPTY;
            }
            self.lookahead.key = None;
            self.view.len = size as usize;
            self.view.committed = FileVersion {
                inode,
                size,
                ..self.view.committed
            };
        }
        Ok(offset)
    }

    fn execution_binding(&self, cap: u64) -> Result<execution_lease::Binding, i64> {
        let stack = self.client.ok_or(E_STALE)?;
        if self.view.cap != cap
            || self.view.rights & FILE_READ as u32 == 0
            || self.view.dirty()
            || self.view.len as u64 != self.view.committed.size
            || self.view.write_seq != self.view.committed.write_seq
        {
            return Err(E_STALE);
        }
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        let (inode, file_bytes) = {
            let file = self.view.committed;
            if self.layout.size(file.inode) != Some(file.size)
                || file.write_seq != 0
                || file.generation != self.grant.inode_generation
                || self.view.acl_generation != self.grant.acl_generation
            {
                return Err(E_STALE);
            }
            (self.grant.inode as u16, self.layout.bytes())
        };
        #[cfg(not(feature = "v0303-segmented-runtime-trial"))]
        let (inode, file_bytes) = (self.view.committed.inode, self.view.committed.size);
        Ok(execution_lease::Binding {
            boot_epoch: self.epoch,
            live_view_epoch: live_epoch(),
            actor: (stack.actor.id, stack.actor.generation),
            root: stack.root,
            asid: stack.asid,
            principal: (self.grant.principal.id, self.grant.principal.generation),
            service: (self.owner.id, self.owner.generation),
            fs_uuid: self.grant.fs_uuid,
            cap,
            inode,
            inode_generation: self.view.committed.generation,
            acl_generation: self.view.acl_generation,
            file_bytes,
            write_seq: self.view.committed.write_seq,
        })
    }

    fn ready_for_restore(&self) -> bool {
        !self.fenced
            && self.execution.is_empty()
            && !self.work_credit
            && self
                .queue
                .as_ref()
                .is_some_and(|queue| queue.pending() == 0)
            && self
                .job
                .as_ref()
                .is_none_or(|job| job.admission.is_none() || job.terminal_evidence.is_some())
    }

    fn accept_rebound_view(&mut self, stack: StoppedStack, sp: u64) -> Result<(), i64> {
        // The startup argument area is above the original aligned SP. It
        // remains reserved for this signed client, even across view changes.
        if !self.ready_for_restore()
            || !(stack.top - super::ROLE_STACK_BYTES as u64..=self.bootstrap).contains(&sp)
        {
            return Err(E_STALE);
        }
        let mut prefix = [0; 16];
        stack.copy_in(self.bootstrap, &mut prefix)?;
        if word(&prefix, 0) != self.epoch
            || word(&prefix, 8) != selector(self.epoch, ENDPOINT_TAG).map_err(|_| E_STALE)?
        {
            return Err(E_STALE);
        }
        // SAFETY: REBIND plus BORROWED keep the CPU0 handoff immutable.
        let replacement = unsafe { (*addr_of_mut!(REBOUND)).assume_init_read() };
        if replacement.cap <= self.cap
            || replacement.version.inode as u32 != self.grant.inode
            || replacement.version.generation != self.grant.inode_generation
            || !self.grant.directory
                && replacement.version.write_seq < self.view.committed.write_seq
        {
            return Err(E_STALE);
        }
        if self.job.as_ref().is_some_and(|job| job.admission.is_some()) {
            self.retire_local_job()?;
        }
        if !self.ledger.is_empty() {
            return Err(E_CONFLICT);
        }
        // Retirement clears the old job. A failed copy leaves the same
        // closed replacement available for retry without retiring twice.
        stack.copy_out(self.bootstrap + 16, &replacement.cap.to_le_bytes())?;
        self.job = None;
        self.retired = None;
        self.issue = None;
        self.ticket = None;
        self.query = None;
        self.fetching = None;
        self.acknowledging = None;
        self.acknowledged = None;
        self.namespace = Namespace::new();
        self.cap = replacement.cap;
        self.root_rights = replacement.rights;
        self.view.cap = if self.grant.directory { 0 } else { self.cap };
        self.view.acl_generation = self.grant.acl_generation;
        self.view.rights = replacement.rights;
        self.view.cache = [CachedPage::EMPTY; CACHE_PAGES];
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        {
            self.lookahead.key = None;
        }
        self.view.committed = replacement.version;
        self.view.len = replacement.version.size as usize;
        self.view.write_seq = replacement.version.write_seq;
        LIVE_VIEW.fetch_and(!REBIND, Ordering::Release);
        Ok(())
    }

    fn check_client_span(&self, address: u64, len: u64) -> Result<(), i64> {
        let end = address.checked_add(len).ok_or(EFAULT)?;
        if address < self.bootstrap + BOOTSTRAP_BYTES as u64 && self.bootstrap < end {
            return Err(EFAULT);
        }
        Ok(())
    }

    fn receipt_caller(&self) -> ReceiptQueryCaller {
        ReceiptQueryCaller {
            principal_id: self.grant.principal.id,
            boot_epoch: self.epoch,
            service_generation: self.owner.generation,
        }
    }

    fn serve_client(&mut self, stack: StoppedStack, args: [u64; 6]) -> Result<(), i64> {
        let [_, input, length, cap, output, reply] = args;
        stack.visit_stack(output, reply as usize, |_, _, _| Ok(()))?;
        let mut storage = [0; INPUT_BYTES];
        let frame = &mut storage[..length as usize];
        stack.copy_in(input, frame)?;
        let request = Request::decode(frame, cap).map_err(errno)?;
        if !matches!(request.op, FILE_QUERY_RESULT | FILE_ACK_RESULT)
            && self.job.as_ref().is_some_and(|job| {
                job.namespace.is_some() && job.client_copied && job.request_id != request.request_id
            })
        {
            if self.work_credit || self.query.is_some() || self.acknowledging.is_some() {
                return Err(EAGAIN);
            }
            self.retire_local_job()?;
        }
        self.namespace
            .discard_other_resolution(cap, request, frame)?;
        if !matches!(request.op, READ | WRITE) && self.fetching.is_some() {
            let _ = durable::receive().ok_or(EAGAIN)?;
            self.fetching = None;
        }
        match request.op {
            READ | WRITE | FSYNC => {
                if self.job.is_some() {
                    return self.replay(stack, output, reply as usize, cap, request, frame);
                }
                self.select_file(cap, request.op)?;
                if request.op != READ
                    && !self
                        .execution
                        .mutation_allowed(self.view.committed.inode, self.view.committed.generation)
                {
                    return Err(namespace::E_BUSY);
                }
                if request.op != READ && !writes_open() {
                    return Err(EAGAIN);
                }
                if request.op == FSYNC {
                    return self.fsync(stack, request, frame);
                }
                if u32::from_le_bytes(request.payload[8..12].try_into().unwrap()) as usize
                    > CLIENT_IO_BYTES
                {
                    return Err(E_FORMAT);
                }
                self.start_volatile(stack, reply as usize, request, frame)
            }
            namespace::CREATE | namespace::OPEN | namespace::MKDIR | namespace::UNLINK
                if self.grant.directory =>
            {
                if self.job.is_some() {
                    self.replay(stack, output, reply as usize, cap, request, frame)
                } else {
                    self.start_namespace(stack, cap, request, frame)
                }
            }
            namespace::CLOSE if self.grant.directory => {
                self.close_namespace(stack, output, cap, request.request_id)
            }
            FILE_ALLOC if self.grant.writable => {
                self.allocate(stack, output, reply as usize, request, frame)
            }
            FILE_QUERY_RESULT if self.grant.writable => self.query_result(stack, output, frame),
            FILE_ACK_RESULT if self.grant.writable => self.ack_result(stack, output, frame),
            QUERY_VOLATILE | ACK_VOLATILE => {
                if word(request.payload, 0) != self.epoch
                    || word(request.payload, 8) != self.owner.generation
                {
                    return Err(E_STALE);
                }
                self.custody(stack, output, request)
            }
            _ => Err(E_AUTH),
        }
    }

    fn retire_local_job(&mut self) -> Result<(), i64> {
        let job = self.job.as_ref().ok_or(E_STALE)?;
        let (admission, _) = job.admission.ok_or(E_STALE)?;
        self.ledger
            .retire_terminal(
                admission,
                LedgerKey {
                    auth_context_id: job.context.auth_context_id,
                    request_seq: job.request_seq(self.ticket).ok_or(E_STALE)?,
                },
                job.terminal_evidence.ok_or(EAGAIN)?,
            )
            .map_err(errno)?;
        if persistent_op(job.operation) {
            self.ticket = None;
        }
        self.job = None;
        Ok(())
    }

    fn allocate(
        &mut self,
        stack: StoppedStack,
        output: u64,
        reply_cap: usize,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        if request.payload[0] != 0 || reply_cap < REPLY_HEADER + 56 {
            return Err(E_FORMAT);
        }
        if self.job.is_some() {
            return Err(EAGAIN);
        }
        if let Some(pending) = self.issue {
            if pending != frame {
                return Err(E_CONFLICT);
            }
            let result = durable::receive().ok_or(EAGAIN)?;
            self.issue = None;
            let durable::ResultBody::Ticket(key) = result.map_err(errno)? else {
                return Err(E_CONFLICT);
            };
            self.ticket = Some(key);
        }
        if let Some(key) = self.ticket {
            if key.request_seq != word(request.payload, 8) {
                return Err(EAGAIN);
            }
            let request_id = key.request_id().ok_or(E_CONFLICT)?;
            let mut reply = [0; REPLY_HEADER + 56];
            reply[..REPLY_HEADER].copy_from_slice(&reply_header(
                request_id,
                self.owner.generation,
                0,
            ));
            reply[24..26].copy_from_slice(&1u16.to_le_bytes());
            reply[36..40].copy_from_slice(&56u32.to_le_bytes());
            reply[112..120].copy_from_slice(&request_id.to_le_bytes());
            reply[REPLY_HEADER..].copy_from_slice(&key.encode());
            stack.copy_out(output, &reply)?;
            DURABLE_COPIES[0].store(request_id, Ordering::Release);
            return Ok(());
        }
        if !writes_open() {
            return Err(EAGAIN);
        }
        let frame: [u8; ALLOC_BYTES] = frame.try_into().map_err(|_| E_FORMAT)?;
        let next = next_rate_slot(self.next_issue_ns, FILE_ALLOC_GROUP_PER_SECOND)?;
        durable::send(durable::Command::Allocate {
            caller: self.receipt_caller(),
            frame,
            stream_ready: false,
        })
        .map_err(errno)?;
        self.issue = Some(frame);
        self.next_issue_ns = next;
        Err(EAGAIN)
    }

    fn query_result(&mut self, stack: StoppedStack, output: u64, frame: &[u8]) -> Result<(), i64> {
        if self.issue.is_some() || self.acknowledging.is_some() {
            return Err(EAGAIN);
        }
        let frame: [u8; QUERY_BYTES] = frame.try_into().map_err(|_| E_FORMAT)?;
        if let Some(job) = &self.job {
            let settled_open = job.operation == namespace::OPEN && job.client_copied;
            let settled_persistent = persistent_op(job.operation)
                && (job.terminal_evidence.is_some() || job.durable_error.is_some());
            if !settled_open && !settled_persistent {
                return Err(EAGAIN);
            }
        }
        if let Some(pending) = self.query {
            if pending != frame {
                return Err(E_CONFLICT);
            }
            let result = durable::receive().ok_or(EAGAIN)?;
            self.query = None;
            let durable::ResultBody::Query(reply) = result.map_err(errno)? else {
                return Err(E_CONFLICT);
            };
            stack.copy_out(output, &reply)?;
            DURABLE_COPIES[2].store(word(&reply, 8), Ordering::Release);
            return Ok(());
        }
        // A local UNKNOWN retains the admission digest. A historical query
        // with the same projected request ID may have a different full key.
        let key = ReceiptKey::decode(&frame[REQUEST_HEADER..]).map_err(errno)?;
        let expected_operation = self
            .job
            .as_ref()
            .filter(|job| persistent_op(job.operation) && self.ticket == Some(key))
            .and_then(|job| job.admission)
            .map(|(_, operation)| operation);
        durable::send(durable::Command::Query {
            caller: self.receipt_caller(),
            frame,
            expected_operation,
        })
        .map_err(errno)?;
        self.query = Some(frame);
        Err(EAGAIN)
    }

    fn ack_result(&mut self, stack: StoppedStack, output: u64, frame: &[u8]) -> Result<(), i64> {
        let frame: [u8; ACK_BYTES] = frame.try_into().map_err(|_| E_FORMAT)?;
        let id = word(&frame, 16);
        if let Some((done, reply)) = &self.acknowledged {
            if word(done, 16) == id {
                if done != &frame {
                    return Err(E_CONFLICT);
                }
                return stack.copy_out(output, reply);
            }
        }
        if self.work_credit || self.query.is_some() || self.issue.is_some() {
            return Err(EAGAIN);
        }
        let local = self
            .job
            .as_ref()
            .filter(|job| job.request_id == id && persistent_op(job.operation));
        let file = local.is_some_and(|job| job.operation == FSYNC);
        let key = ReceiptKey::decode(&frame[REQUEST_HEADER..QUERY_BYTES]).map_err(errno)?;
        let prior = local.is_none() && key.issued_boot_epoch < self.epoch;
        if !file && !self.grant.directory && !prior {
            return Err(
                if self.job.as_ref().is_some_and(|job| job.operation == FSYNC) {
                    E_CONFLICT
                } else {
                    E_STALE
                },
            );
        }
        let exact = local
            .map(|job| {
                let receipt = job.receipt.ok_or(EAGAIN)?;
                let key = self.ticket.ok_or(E_STALE)?;
                if job.terminal_evidence.is_none() || !file && !job.client_copied {
                    return Err(EAGAIN);
                }
                if frame[REQUEST_HEADER..QUERY_BYTES] != key.encode()
                    || frame[QUERY_BYTES..] != receipt.output_digest
                {
                    return Err(E_CONFLICT);
                }
                Ok(receipt)
            })
            .transpose()?;
        if let Some(pending) = self.acknowledging {
            if pending != frame {
                return Err(E_CONFLICT);
            }
            let result = durable::receive().ok_or(EAGAIN)?;
            self.acknowledging = None;
            let reply = match (file, result.map_err(errno)?) {
                (true, durable::ResultBody::Ack) => local.ok_or(E_STALE)?.response[..REPLY_HEADER]
                    .try_into()
                    .unwrap(),
                (false, durable::ResultBody::RetainedAck(reply)) => reply,
                _ => return Err(E_CONFLICT),
            };
            if local.is_some() {
                self.retire_local_job()?;
                CUSTODY[3].fetch_add(1, Ordering::Release);
            }
            self.acknowledged = Some((frame, reply));
            stack.copy_out(output, &reply)?;
            DURABLE_COPIES[3].store(word(&reply, 8), Ordering::Release);
            return Ok(());
        }
        if !writes_open() {
            return Err(EAGAIN);
        }
        let next = next_rate_slot(self.next_retire_ns, FILE_RETIRE_GROUP_PER_SECOND)?;
        let caller = self.receipt_caller();
        let command = if file {
            durable::Command::Ack {
                caller,
                frame,
                receipt: exact.ok_or(E_STALE)?,
                target: local.and_then(|job| job.fsynced).ok_or(E_STALE)?,
            }
        } else {
            let scope = match (prior, self.grant.directory) {
                (true, true) => RetainedAck::PriorFileOrNamespace,
                (true, false) => RetainedAck::PriorFile,
                (false, true) => RetainedAck::Namespace,
                (false, false) => return Err(E_STALE),
            };
            durable::Command::AckRetained {
                caller,
                frame,
                scope,
            }
        };
        durable::send(command).map_err(errno)?;
        self.acknowledging = Some(frame);
        self.next_retire_ns = next;
        Err(EAGAIN)
    }

    fn replay(
        &mut self,
        stack: StoppedStack,
        output: u64,
        reply_cap: usize,
        cap: u64,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        let job = self.job.as_mut().ok_or(E_STALE)?;
        if cap != job.cap {
            return Err(E_AUTH);
        }
        if job.request_id != request.request_id {
            return Err(if request.request_id < job.request_id {
                E_STALE
            } else {
                EAGAIN
            });
        }
        if job.frame[..job.frame_len] != *frame {
            return Err(E_CONFLICT);
        }
        if job.response_len > reply_cap {
            return Err(EFAULT);
        }
        if let Some(error) = job.durable_error {
            return Err(errno(error));
        }
        if job.terminal_evidence.is_none() {
            return Err(EAGAIN);
        }
        if job.namespace.is_some() && !job.client_copied {
            self.namespace.publish(job, self.epoch, stack, output)?;
        } else {
            stack.copy_out(output, &job.response[..job.response_len])?;
        }
        if persistent_op(job.operation) {
            DURABLE_COPIES[1].store(job.request_id, Ordering::Release);
        }
        Ok(())
    }

    fn fsync(
        &mut self,
        stack: StoppedStack,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        let key = self.ticket.ok_or(E_STALE)?;
        let through = word(request.payload, 0);
        if key.request_id() != Some(request.request_id)
            || through != self.view.write_seq
            || through <= self.view.committed.write_seq
        {
            return Err(E_STALE);
        }
        if self.issue.is_some() || !durable::available() {
            return Err(EAGAIN);
        }
        let dispatch = self.dispatch_hi.checked_add(1).ok_or(E_STALE)?;
        let context = self
            .issuer
            .issue(self.grant.principal.id, self.owner.id)
            .map_err(errno)?;
        let frozen = self.view.digest().map_err(errno)?;
        let mut work = [0; WORK_HEADER + 32];
        work[..FSYNC_BYTES].copy_from_slice(frame);
        work[24..32].copy_from_slice(&context.auth_context_id.to_le_bytes());
        work[44..48].copy_from_slice(&32u32.to_le_bytes());
        self.work_target(&mut work);
        work[WORK_HEADER..].copy_from_slice(&frozen);
        self.queue
            .as_mut()
            .ok_or(E_STALE)?
            .send(stack.actor, self.epoch, dispatch, &work)
            .map_err(|error| error as i64)?;
        self.dispatch_hi = dispatch;
        let mut retained = [0; INPUT_BYTES];
        retained[..frame.len()].copy_from_slice(frame);
        self.job = Some(Job {
            context,
            frame: retained,
            frame_len: frame.len(),
            operation: FSYNC,
            cap: self.view.cap,
            namespace: None,
            client_copied: false,
            frozen,
            request_id: request.request_id,
            dispatch,
            response: [0; REPLY_BYTES],
            response_len: REPLY_HEADER,
            delivered: false,
            admission: None,
            durable_evidence: None,
            durable_error: None,
            receipt: None,
            fsynced: None,
            terminal_evidence: None,
        });
        CUSTODY[0].fetch_add(1, Ordering::Release);
        Err(EAGAIN)
    }

    fn work_target(&self, work: &mut [u8]) {
        write_work_target(work, self.view.object(), self.owner.generation);
    }

    fn fetch(&mut self, source: Fetch) -> Result<[u8; BLOCK], i64> {
        if let Some(queued) = self.fetching {
            if queued == source {
                let result = durable::receive_fetch().ok_or(EAGAIN)?;
                // A pure read has no effect to reconcile. Consume its
                // terminal even when it is UNKNOWN, clear the pending token
                // and let the caller retry the same source. Retaining the
                // token after receive_fetch consumed DONE left it pending
                // against an idle mailbox (EAGAIN forever).
                self.fetching = None;
                return result.map_err(errno);
            }
            // An abandoned prefetch has no admission or visible effect.
            let _ = durable::receive().ok_or(EAGAIN)?;
            self.fetching = None;
        }
        durable::send(durable::Command::Fetch {
            version: self.view.committed,
            source,
            bytes: [0; BLOCK],
        })
        .map_err(errno)?;
        self.fetching = Some(source);
        Err(EAGAIN)
    }

    fn prepare_write(&mut self, offset: usize, end: usize) -> Result<(), i64> {
        let needed = (offset / BLOCK) as u32..=((end - 1) / BLOCK) as u32;
        let retained = self
            .view
            .cache
            .iter()
            .filter(|page| page.dirty && !needed.contains(&page.logical))
            .count();
        if retained + needed.clone().count() > CACHE_PAGES {
            return Err(EAGAIN);
        }
        for logical in needed.clone() {
            if self.view.cached(logical).is_some() {
                continue;
            }
            let slot = self
                .view
                .cache
                .iter()
                .position(|page| !page.dirty && !needed.contains(&page.logical))
                .ok_or(E_CONFLICT)?;
            let bytes = if u64::from(logical) * BLOCK as u64 >= self.view.committed.size {
                [0; BLOCK]
            } else {
                self.fetch(Fetch::Page(logical))?
            };
            self.view.cache[slot] = CachedPage {
                logical,
                dirty: false,
                bytes,
            };
        }
        Ok(())
    }

    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    fn immutable_execution_view(&self) -> bool {
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        let anchor = self.grant.inode as u16;
        #[cfg(not(feature = "v0303-segmented-runtime-trial"))]
        let anchor = self.view.committed.inode;
        self.runtime_manifest.is_some()
            && !self.grant.writable
            && !self.grant.directory
            && self.view.cap == self.cap
            && self.execution_binding(self.cap).is_ok()
            && !self
                .execution
                .mutation_allowed(anchor, self.view.committed.generation)
    }

    /// While role12 verifies this resident page, CPU0 can fetch the next
    /// cold run into its existing staging slot. Only OPEN walks every byte
    /// in order. No response, page metadata or digest is published here.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    fn prefetch_open(&mut self, binding: execution_lease::Binding, offset: u64, object_end: u64) {
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        let (offset, object_end) = {
            if object_end > binding.file_bytes || object_end <= offset {
                return;
            }
            (
                offset % PART,
                (object_end - offset / PART * PART).min(self.view.committed.size),
            )
        };
        if self.fetching.is_some()
            || self.job.is_none()
            || !offset.is_multiple_of(BLOCK as u64)
            || object_end > binding.file_bytes
            || !self.immutable_execution_view()
            || self.execution_binding(self.cap) != Ok(binding)
        {
            return;
        }
        let Ok(logical) = u32::try_from(offset / BLOCK as u64) else {
            return;
        };
        if self.view.cached(logical).is_none() {
            return;
        }
        let mut first = logical;
        // At most two clean slots plus the one version-bound lookahead.
        for _ in 0..=CACHE_PAGES {
            if self.view.cached(first).is_none() && self.lookahead.key != Some((binding, first)) {
                break;
            }
            let Some(next) = first.checked_add(1) else {
                return;
            };
            first = next;
        }
        let start = u64::from(first) * BLOCK as u64;
        // A gap would make the demand-side slot choice differ. Let that
        // path issue the request itself. Never start a run for another ELF.
        if start >= object_end
            || self
                .view
                .cache
                .iter()
                .any(|p| p.logical != NO_PAGE && p.logical >= first)
            || self
                .lookahead
                .key
                .is_some_and(|(key, page)| key != binding || page >= first)
        {
            return;
        }
        let count = (self.view.committed.size - start)
            .div_ceil(BLOCK as u64)
            .min(3) as u8;
        let source = Fetch::ExecutionPages { first, count };
        if durable::send(durable::Command::Fetch {
            version: self.view.committed,
            source,
            bytes: [0; BLOCK],
        })
        .is_ok()
        {
            self.fetching = Some(source);
        }
    }

    /// Fill the existing clean slots for a private, frozen runtime READ.
    /// One queued command may fetch two adjacent pages while CPU0 holds
    /// the same metered writer. Each bounded request still uses the full
    /// FILE owner lifecycle, and only those acknowledged bytes advance SHA.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    fn prepare_execution_read(
        &mut self,
        binding: execution_lease::Binding,
        offset: u64,
        len: usize,
    ) -> Result<(), i64> {
        let end = offset.checked_add(len as u64).ok_or(E_FORMAT)?;
        if len == 0 || len > READ_BYTES || end > self.view.committed.size {
            return Err(E_FORMAT);
        }
        if !self.immutable_execution_view() || self.execution_binding(self.cap)? != binding {
            return Err(E_STALE);
        }
        let first = u32::try_from(offset / BLOCK as u64).map_err(|_| E_FORMAT)?;
        let last = u32::try_from((end - 1) / BLOCK as u64).map_err(|_| E_FORMAT)?;
        let needed = first..=last;
        let Some(logical) = needed
            .clone()
            .find(|&page| self.view.cached(page).is_none())
        else {
            return Ok(());
        };
        // Preserve every page needed by this same READ, including a cached
        // first page when only the second half of a cross-page READ misses.
        let replaceable = |slot: usize| {
            let page = &self.view.cache[slot];
            !page.dirty && !needed.contains(&page.logical)
        };
        let preferred = logical as usize % CACHE_PAGES;
        let slot = (0..CACHE_PAGES)
            .map(|step| (preferred + step) % CACHE_PAGES)
            .find(|&slot| replaceable(slot))
            .ok_or(E_CONFLICT)?;
        // A cross-page READ must have both pieces resident before starting
        // its job. If neither is present, fetch the pair together as usual.
        // A later OPEN run can already own CPU0's staging. The lookahead
        // below remains private to CPU3 and belongs to the preceding run.
        if (self.fetching.is_none()
            || matches!(self.fetching, Some(Fetch::ExecutionPages { first, .. }) if first > last))
            && self.lookahead.key == Some((binding, logical))
            && needed
                .clone()
                .all(|page| page == logical || self.view.cached(page).is_some())
        {
            let page = &mut self.view.cache[slot];
            page.bytes.copy_from_slice(&self.lookahead.bytes);
            page.logical = logical;
            page.dirty = false;
            self.lookahead.key = None;
            return Ok(());
        }
        let adjacent = logical.checked_add(1).filter(|&page| {
            u64::from(page) * (BLOCK as u64) < self.view.committed.size
                && self.view.cached(page).is_none()
        });
        let second = adjacent.and_then(|page| {
            (0..CACHE_PAGES)
                .map(|step| (page as usize + step) % CACHE_PAGES)
                .find(|&other| other != slot && replaceable(other))
        });
        // Only extend an existing two-slot fetch. Never displace a needed
        // cached page or read a nonexistent page beyond the container's EOF.
        let third = second.and_then(|_| logical.checked_add(2)).filter(|&page| {
            u64::from(page) * (BLOCK as u64) < self.view.committed.size
                && self.view.cached(page).is_none()
        });
        let source = Fetch::ExecutionPages {
            first: logical,
            count: 1 + u8::from(second.is_some()) + u8::from(third.is_some()),
        };
        if self.fetching != Some(source) {
            if let Some(pending) = self.fetching {
                // A prefetched read-only run can stop matching the source
                // this exact cursor needs (for example after a retry or a
                // changed slot choice). Pure reads have no effect to
                // reconcile: consume the terminal without publishing any
                // cache bytes, then issue the cursor's own source below.
                // Leaving `fetching` set here returned EAGAIN forever.
                let drained = match pending {
                    Fetch::ExecutionPages { .. } => {
                        durable::receive_execution_pages(
                            self.view.committed,
                            pending,
                            |_, _, _| {},
                        )
                        .map(|result| result.map(|()| ()))
                    }
                    _ => durable::receive_fetch().map(|result| result.map(|_| ())),
                };
                match drained {
                    None => return Err(EAGAIN),
                    Some(_) => self.fetching = None,
                }
            }
            durable::send(durable::Command::Fetch {
                version: self.view.committed,
                source,
                bytes: [0; BLOCK],
            })
            .map_err(errno)?;
            self.fetching = Some(source);
            return Err(EAGAIN);
        }
        let Some(result) =
            durable::receive_execution_pages(self.view.committed, source, |bytes, extra, spare| {
                self.view.cache[slot].bytes.copy_from_slice(bytes);
                if let (Some(other), Some(extra)) = (second, extra) {
                    self.view.cache[other].bytes.copy_from_slice(extra);
                }
                self.lookahead.key = None;
                if let (Some(logical), Some(spare)) = (third, spare) {
                    self.lookahead.bytes.copy_from_slice(spare);
                    self.lookahead.key = Some((binding, logical));
                }
                // CPU3 still exclusively owns ReadState. Publish metadata only
                // after the complete, version-checked command has copied out.
                self.view.cache[slot].logical = logical;
                self.view.cache[slot].dirty = false;
                if let Some(other) = second {
                    self.view.cache[other].logical = adjacent.unwrap();
                    self.view.cache[other].dirty = false;
                }
            })
        else {
            // No terminal was ready. If the owner is not even queued, this
            // token is orphaned: its terminal cannot be delivered again.
            // Reads are pure, so clear it and let the next turn reissue the
            // same source from the unchanged cursor.
            if durable::available() {
                self.fetching = None;
            }
            return Err(EAGAIN);
        };
        self.fetching = None;
        result.map_err(errno)?;
        Ok(())
    }

    fn read(&mut self, offset: usize, data: &mut [u8]) -> Result<(), i64> {
        let committed = (offset + data.len()).min(self.view.committed.size as usize);
        if offset < committed
            && (offset / BLOCK..=(committed - 1) / BLOCK)
                .any(|logical| self.view.cached(logical as u32).is_none())
        {
            let raw = self.fetch(Fetch::Range {
                offset: offset as u64,
                len: data.len(),
            })?;
            data.copy_from_slice(&raw[..data.len()]);
        }
        self.view.overlay(offset, data);
        Ok(())
    }

    fn start_volatile(
        &mut self,
        stack: StoppedStack,
        reply_cap: usize,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        let id = request.request_id;
        if id <= self.volatile_hi {
            return Err(E_STALE);
        }
        let dispatch = if self.grant.writable {
            self.dispatch_hi.checked_add(1).ok_or(E_STALE)?
        } else {
            id
        };
        let offset = word(request.payload, 0);
        let len = u32::from_le_bytes(request.payload[8..12].try_into().unwrap()) as usize;
        if len > READ_BYTES {
            return Err(E_FORMAT);
        }
        let mut data_buf = [0; READ_BYTES];
        let (data, sequence, frozen) = if request.op == WRITE {
            let end = offset.checked_add(len as u64).ok_or(E_FORMAT)?;
            if len == 0 || end > MAX_FILE {
                return Err(E_FORMAT);
            }
            self.prepare_write(offset as usize, end as usize)?;
            let source = &request.payload[12..];
            let sequence = self.view.write_seq.checked_add(1).ok_or(E_STALE)?;
            (source, Some(sequence), Sha256::digest(source).into())
        } else {
            let offset = offset.min(self.view.len as u64) as usize;
            let len = len.min(self.view.len - offset);
            if reply_cap < REPLY_HEADER + len {
                return Err(EFAULT);
            }
            self.read(offset, &mut data_buf[..len])?;
            (&data_buf[..len], None, [0; 32])
        };
        let context = self
            .issuer
            .issue(self.grant.principal.id, self.owner.id)
            .map_err(errno)?;
        let mut work = [0; WORK_HEADER + READ_BYTES + 8];
        work[..IO_PREFIX].copy_from_slice(&frame[..IO_PREFIX]);
        work[24..32].copy_from_slice(&context.auth_context_id.to_le_bytes());
        work[44..48].copy_from_slice(&(data.len() as u32).to_le_bytes());
        self.work_target(&mut work);
        work[WORK_HEADER..WORK_HEADER + data.len()].copy_from_slice(data);
        let mut work_len = WORK_HEADER + data.len();
        if let Some(sequence) = sequence {
            work[work_len..work_len + 8].copy_from_slice(&sequence.to_le_bytes());
            work_len += 8;
        }
        self.queue
            .as_mut()
            .ok_or(E_STALE)?
            .send(stack.actor, self.epoch, dispatch, &work[..work_len])
            .map_err(|error| error as i64)?;
        self.dispatch_hi = dispatch;
        self.volatile_hi = id;
        let mut response = [0; REPLY_BYTES];
        response[..REPLY_HEADER].copy_from_slice(&reply_header(id, self.owner.generation, 0));
        response[72..80].copy_from_slice(&self.view.committed.generation.to_le_bytes());
        let response_len = if let Some(sequence) = sequence {
            response[120..128].copy_from_slice(&sequence.to_le_bytes());
            REPLY_HEADER
        } else {
            response[36..40].copy_from_slice(&(data.len() as u32).to_le_bytes());
            let response_len = REPLY_HEADER + data.len();
            response[REPLY_HEADER..response_len].copy_from_slice(data);
            response_len
        };
        let digest = Sha256::digest(&response[..response_len]);
        response[80..112].copy_from_slice(&digest);
        let mut retained = [0; INPUT_BYTES];
        retained[..frame.len()].copy_from_slice(frame);
        self.job = Some(Job {
            context,
            frame: retained,
            frame_len: frame.len(),
            operation: request.op,
            cap: self.view.cap,
            namespace: None,
            client_copied: false,
            frozen,
            request_id: id,
            dispatch,
            response,
            response_len,
            delivered: false,
            admission: None,
            durable_evidence: None,
            durable_error: None,
            receipt: None,
            fsynced: None,
            terminal_evidence: None,
        });
        CUSTODY[0].fetch_add(1, Ordering::Release);
        Err(EAGAIN)
    }

    fn custody(
        &mut self,
        stack: StoppedStack,
        output: u64,
        request: Request<'_>,
    ) -> Result<(), i64> {
        let id = request.request_id;
        let supplied = &request.payload[24..];
        let mut reply = reply_header(id, self.owner.generation, 0);
        if request.op == ACK_VOLATILE && self.retired.is_some_and(|(old, _)| old == id) {
            let (_, digest) = self.retired.ok_or(E_STALE)?;
            if supplied != digest {
                return Err(E_CONFLICT);
            }
            reply[80..112].copy_from_slice(&digest);
            return stack.copy_out(output, &reply);
        }
        let job = self
            .job
            .as_ref()
            .filter(|job| job.request_id == id && !persistent_op(job.operation))
            .ok_or(E_STALE)?;
        if job.namespace.is_some() && !job.client_copied {
            return Err(EAGAIN);
        }
        let Some(_) = job.terminal_evidence else {
            if request.op == ACK_VOLATILE {
                return Err(EAGAIN);
            }
            reply[28..32].copy_from_slice(&(E_STALE as i32).to_le_bytes());
            return stack.copy_out(output, &reply);
        };
        let digest: [u8; 32] = job.response[80..112].try_into().unwrap();
        reply[80..112].copy_from_slice(&digest);
        if request.op == QUERY_VOLATILE {
            return stack.copy_out(output, &reply);
        }
        if supplied != digest {
            return Err(E_CONFLICT);
        }
        if self.work_credit {
            return Err(EAGAIN);
        }
        stack.copy_out(output, &reply)?;
        self.retire_volatile(id, digest)
    }

    /// Common ACK custody transition for the existing ABI and its trusted
    /// stopped-runtime bridge. Bytes become verifier input only here, after
    /// the real owner admission, COMPLETE and work ACK all succeeded.
    fn retire_volatile(&mut self, id: u64, digest: [u8; 32]) -> Result<(), i64> {
        let job = self
            .job
            .as_ref()
            .filter(|job| job.request_id == id && !persistent_op(job.operation))
            .ok_or(E_STALE)?;
        let evidence = job.terminal_evidence.ok_or(EAGAIN)?;
        if self.work_credit {
            return Err(EAGAIN);
        }
        if job.response[80..112] != digest {
            return Err(E_CONFLICT);
        }
        let binding = if job.operation == READ && !self.execution.is_empty() {
            Some(self.execution_binding(job.cap)?)
        } else {
            None
        };
        let offset = word(&job.frame, REQUEST_HEADER);
        #[cfg(feature = "v0303-segmented-runtime-trial")]
        let offset = if binding.is_some() {
            self.layout
                .logical(self.view.committed.inode, offset)
                .ok_or(E_STALE)?
        } else {
            offset
        };
        let (id_admission, _) = job.admission.ok_or(E_STALE)?;
        let key = LedgerKey {
            auth_context_id: job.context.auth_context_id,
            request_seq: id,
        };
        self.ledger
            .retire_terminal(id_admission, key, evidence)
            .map_err(errno)?;
        if let Some(binding) = binding {
            let bytes = &job.response[REPLY_HEADER..job.response_len];
            if !bytes.is_empty() {
                self.execution
                    .observe_ack(binding, id, offset, bytes)
                    .map_err(|_| E_CONFLICT)?;
            }
        }
        self.retired = Some((id, digest));
        self.job = None;
        CUSTODY[3].fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn offer_durable_terminal(&mut self) -> Result<(), i64> {
        if self.work_credit {
            return Ok(());
        }
        let caller = self.receipt_caller();
        let Some(job) = self.job.as_mut().filter(|job| {
            persistent_op(job.operation)
                && job.admission.is_some()
                && job.durable_evidence.is_none()
                && job.durable_error.is_none()
        }) else {
            return Ok(());
        };
        let Some(result) = durable::receive() else {
            return Ok(());
        };
        let (receipt, evidence, synced, object) = match result {
            Ok(durable::ResultBody::Synced {
                receipt,
                evidence,
                target,
            }) if job.operation == FSYNC => (receipt, evidence, Some(target), None),
            Ok(durable::ResultBody::NamespaceCommitted {
                receipt,
                evidence,
                object,
            }) if job.namespace.is_some() => (receipt, evidence, None, Some(object)),
            Ok(_) => {
                job.durable_error = Some(SecurityError::Unknown);
                return Err(E_CONFLICT);
            }
            Err(error) => {
                job.durable_error = Some(error);
                return Err(errno(error));
            }
        };
        let key = self.ticket.ok_or(E_STALE)?;
        let (admission, operation) = job.admission.ok_or(E_STALE)?;
        let exact_effect = if let Some(target) = synced {
            target == self.view.frozen() && receipt.write_seq == self.view.write_seq
        } else {
            job.namespace
                .as_ref()
                .zip(object)
                .is_some_and(|(namespace, object)| namespace.verify_committed_object(object))
                && receipt.write_seq == 0
                && receipt.completed_prefix == 0
        };
        if !exact_effect
            || receipt.status != 3
            || receipt.result != 0
            || receipt.request_id != job.request_id
            || operation != receipt.operation_digest
            || receipt.issued_boot_epoch != caller.boot_epoch
            || receipt.owner_principal_id != caller.principal_id
            || receipt.fs_uuid != key.fs_uuid
            || receipt.group_id != key.group_id
            || receipt.group_generation != key.group_generation
            || receipt.stream_slot != key.stream_slot
            || receipt.stream_generation != key.stream_generation
            || receipt.request_seq != key.request_seq
        {
            job.durable_error = Some(SecurityError::Unknown);
            return Err(E_CONFLICT);
        }
        let wire = encode_receipt_reply(caller, receipt);
        let mut work = [0; 48 + REPLY_HEADER];
        work[..8].copy_from_slice(DURABLE_COMPLETION);
        work[8..16].copy_from_slice(&admission.to_le_bytes());
        work[16..48].copy_from_slice(&evidence);
        work[48..].copy_from_slice(&wire);
        let dispatch = job
            .dispatch
            .checked_add(1)
            .filter(|&reserved| reserved == self.dispatch_hi)
            .ok_or(E_STALE)?;
        let sender = self.client.ok_or(E_AUTH)?.actor;
        // Its earlier receive was acknowledged before taking the result.
        // Egress capacity therefore remains reserved for this terminal.
        self.queue
            .as_mut()
            .ok_or(E_STALE)?
            .send(sender, self.epoch, dispatch, &work)
            .map_err(|error| {
                job.durable_error = Some(SecurityError::Unknown);
                error as i64
            })?;
        job.dispatch = dispatch;
        job.delivered = false;
        job.response[..REPLY_HEADER].copy_from_slice(&wire);
        job.durable_evidence = Some(evidence);
        job.receipt = Some(receipt);
        job.fsynced = synced;
        if let Some(namespace) = &mut job.namespace {
            namespace.committed = object;
        }
        Ok(())
    }
}

pub(super) fn receive(epoch: u64, stack: StoppedStack, args: [u64; 6]) -> Result<i64, i64> {
    let [_, dest, len, _, flags, seq] = args;
    let turn = if flags == 1 && len as usize == FRAME_BYTES {
        ViewTurn::Poll(stack.actor)
    } else {
        ViewTurn::Owner
    };
    with_state(epoch, turn, |state| {
        if stack.actor != state.owner {
            return Err(E_AUTH);
        }
        if flags == 1 && len as usize == FRAME_BYTES {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            execution_bridge::drive(state);
            state.offer_durable_terminal()?;
        }
        let queue = state.queue.as_mut().ok_or(E_STALE)?;
        let credit = &mut state.work_credit;
        if flags == 2 {
            queue
                .ack(stack.actor, epoch, seq, || {
                    if !*credit {
                        return Err(IpcError::Conflict);
                    }
                    *credit = false;
                    Ok(())
                })
                .map_err(|error| error as i64)?;
            return Ok(0);
        }
        if flags != 1 || len as usize != FRAME_BYTES {
            return Err(E_FORMAT);
        }
        stack.visit_stack(dest, FRAME_BYTES, |_, _, _| Ok(()))?;
        let ticket = queue
            .reserve_receive(
                stack.actor,
                epoch,
                seq,
                FRAME_BYTES,
                true,
                0,
                now_ns(),
                || {
                    if *credit {
                        return Err(IpcError::Capacity);
                    }
                    *credit = true;
                    Ok(())
                },
            )
            .map_err(|error| error as i64)?;
        let copied = stack.copy_out(dest, ticket.message().bytes()).is_ok();
        let len = queue
            .finish_copy(ticket, copied)
            .map_err(|error| error as i64)?;
        let job = state
            .job
            .as_mut()
            .filter(|job| job.dispatch == ticket.message().request_id())
            .ok_or(E_CONFLICT)?;
        job.delivered = true;
        Ok(len as i64)
    })
}

pub(super) fn admit(
    epoch: u64,
    actor: Identity,
    request: &AdmitRequestV3,
) -> Result<AdmitReplyV3, i64> {
    with_state(epoch, ViewTurn::Owner, |state| {
        if actor != state.owner {
            return Err(E_AUTH);
        }
        let caller = state.receipt_caller();
        let job = state
            .job
            .as_mut()
            .filter(|job| {
                job.delivered
                    && job.context.auth_context_id == request.auth_context_id
                    && job.request_seq(state.ticket) == Some(request.request_seq)
            })
            .ok_or(E_STALE)?;
        let persistent = persistent_op(job.operation);
        if (job.operation == WRITE || persistent) && job.admission.is_none() && !writes_open() {
            return Err(EAGAIN);
        }
        let digest =
            operation_digest(epoch, &job.frame[..job.frame_len], request).map_err(errno)?;
        if digest != request.operation_digest
            || job
                .admission
                .is_some_and(|(_, admitted)| admitted != digest)
        {
            return Err(E_CONFLICT);
        }
        let (target, required_rights) = if let Some(namespace) = &job.namespace {
            (
                namespace.target.target(),
                namespace.target.required_rights(),
            )
        } else {
            let rights = match job.operation {
                WRITE => FILE_WRITE,
                FSYNC => FILE_FSYNC,
                READ => FILE_READ,
                _ => return Err(E_AUTH),
            };
            if u64::from(state.view.rights) & rights != rights || state.view.cap != job.cap {
                return Err(E_AUTH);
            }
            (state.view.object(), rights)
        };
        let verdict = if request.target_id != u64::from(target.inode)
            || request.required_rights != required_rights
            || request.frozen_data_digest != job.frozen
        {
            Verdict::Deny
        } else if request.target_generation != target.generation
            || request.acl_generation != target.acl_generation
            || (job.admission.is_none() && request.prepared_version <= state.last_prepared)
        {
            Verdict::Stale
        } else {
            Verdict::Admitted
        };
        let facts = AuthorityFacts {
            current_generation: state
                .issuer
                .current_generation(state.grant.principal.id)
                .ok_or(E_STALE)?,
            verdict,
            deny_generation: target.acl_generation,
            accepted_local_ns: now_ns(),
        };
        let outcome = if (persistent || job.operation == namespace::OPEN)
            && job.admission.is_none()
            && verdict == Verdict::Admitted
        {
            let frame = &job.frame[..job.frame_len];
            let cap = job.cap;
            let mut flow = FileAdmissionFlowV1::freeze_verified_digest(
                job.context,
                frame,
                cap,
                *request,
                state.last_prepared,
                job.frozen,
            )
            .map_err(errno)?;
            if flow.request() != *request {
                return Err(E_CONFLICT);
            }
            let prepared = if persistent {
                let key = state.ticket.ok_or(E_STALE)?;
                if key.fs_uuid != state.grant.fs_uuid
                    || key.request_id() != Some(job.request_id)
                    || state.dispatch_hi != job.dispatch
                    || state.client.is_none()
                    || (job.namespace.is_some() && frame.len() > durable::NAMESPACE_BYTES)
                    || (job.namespace.is_none() && frame.len() != FSYNC_BYTES)
                {
                    return Err(E_CONFLICT);
                }
                let next = next_rate_slot(state.next_fsync_ns, FILE_FSYNC_TASK_PER_SECOND)?;
                let credit = durable::prepare_mutation(durable::Mutation {
                    caller,
                    key,
                    flow: &flow,
                    facts: &facts,
                    ledger: &state.ledger,
                    dispatch: job.dispatch,
                    queued: state.queue.as_ref().ok_or(E_STALE)?.pending(),
                })
                .map_err(errno)?;
                Some((key, next, credit))
            } else {
                None
            };
            let outcome = flow.admit(&mut state.ledger, &facts).map_err(errno)?;
            if let RegisterOutcome::Admitted { admission_id, .. } = outcome {
                if let Some((_, next, credit)) = &prepared {
                    // Commit the task debit and terminal cell together with
                    // the ledger entry while the owner is exclusive. Hold
                    // custody even if exporting its execution proof fails.
                    state.next_fsync_ns = *next;
                    state.dispatch_hi = credit.terminal_dispatch;
                    state.last_prepared = request.prepared_version;
                    job.admission = Some((admission_id, digest));
                    job.durable_error = Some(SecurityError::Unknown);
                    CUSTODY[1].fetch_add(1, Ordering::Release);
                }
                if flow
                    .execute(&mut state.ledger, request.prepared_version, true)
                    .map_err(errno)?
                    != StepThree::Execute
                {
                    return Err(E_CONFLICT);
                }
                if let Some((key, _, credit)) = prepared {
                    let command = if let Some(namespace) = &job.namespace {
                        let authorization =
                            NamespaceAuthorization::from_execution(&flow, &state.ledger)
                                .map_err(errno)?;
                        let mut copied = [0; durable::NAMESPACE_BYTES];
                        copied[..frame.len()].copy_from_slice(frame);
                        durable::Command::Namespace(durable::NamespaceMutation {
                            caller,
                            key,
                            frame: copied,
                            len: frame.len(),
                            cap,
                            live_view_epoch: live_epoch(),
                            target: namespace.target,
                            authorization,
                            bound: false,
                        })
                    } else {
                        let authorization =
                            FsyncAuthorization::from_execution(&flow, &state.ledger)
                                .map_err(errno)?;
                        durable::Command::Fsync(durable::Fsync {
                            caller,
                            key,
                            frame: frame.try_into().map_err(|_| E_FORMAT)?,
                            cap,
                            live_view_epoch: live_epoch(),
                            target: state.view.frozen(),
                            authorization,
                            pages: state.view.cache,
                            cursor: Default::default(),
                        })
                    };
                    durable::publish_mutation(credit, command);
                    job.durable_error = None;
                }
            }
            outcome
        } else {
            state
                .ledger
                .register(&job.context, request, &facts)
                .map_err(errno)?
        };
        let mut reply = AdmitReplyV3 {
            auth_context_id: request.auth_context_id,
            verdict,
            deny_generation: target.acl_generation,
            admission_id: 0,
            accepted_local_ns: 0,
        };
        match outcome {
            RegisterOutcome::NotAdmitted {
                verdict,
                deny_generation,
            } => {
                reply.verdict = verdict;
                reply.deny_generation = deny_generation;
            }
            RegisterOutcome::Admitted {
                admission_id,
                accepted_local_ns,
            }
            | RegisterOutcome::Replay {
                admission_id,
                accepted_local_ns,
            } => {
                if job.admission.is_none() {
                    state.last_prepared = request.prepared_version;
                    job.admission = Some((admission_id, digest));
                    CUSTODY[1].fetch_add(1, Ordering::Release);
                }
                reply.admission_id = admission_id;
                reply.accepted_local_ns = accepted_local_ns;
                reply.deny_generation = 0;
            }
        }
        Ok(reply)
    })
}

pub(super) fn complete(
    epoch: u64,
    actor: Identity,
    request: &CompleteRequestV1,
) -> Result<(), i64> {
    with_state(epoch, ViewTurn::Owner, |state| {
        if actor != state.owner {
            return Err(E_AUTH);
        }
        let job = state.job.as_mut().ok_or(E_STALE)?;
        let (id, operation) = job
            .admission
            .filter(|(id, _)| *id == request.admission_id)
            .ok_or(E_STALE)?;
        if job.operation == WRITE
            && request.terminal_state == TerminalState::Done
            && job.terminal_evidence.is_none()
            && !writes_open()
        {
            return Err(EAGAIN);
        }
        if persistent_op(job.operation) {
            if !job.delivered || job.durable_evidence.is_none() {
                return Err(EAGAIN);
            }
            if request.terminal_state != TerminalState::Done
                || job.durable_evidence != Some(request.evidence_digest)
            {
                return Err(E_CONFLICT);
            }
        } else if request.terminal_state != TerminalState::Unknown {
            let mut expected = Sha256::new();
            match job.operation {
                READ => expected.update(b"CYX/FILE-READ-EFFECT/v1"),
                WRITE => expected.update(b"CYX/FILE-WRITE-EFFECT/v1"),
                namespace::OPEN if job.delivered => expected.update(b"CYX/FILE-OPEN-EFFECT/v1"),
                _ => return Err(E_CONFLICT),
            }
            for value in [epoch, actor.generation, id] {
                expected.update(value.to_le_bytes());
            }
            expected.update(operation);
            if job.operation != namespace::OPEN {
                expected.update(&job.response[80..112]);
            }
            let expected: [u8; 32] = expected.finalize().into();
            if request.terminal_state != TerminalState::Done || request.evidence_digest != expected
            {
                return Err(E_CONFLICT);
            }
        }
        state
            .ledger
            .complete(actor.id, false, request)
            .map_err(errno)?;
        if request.terminal_state == TerminalState::Done && job.terminal_evidence.is_none() {
            if job.operation == WRITE {
                let offset = word(&job.frame, REQUEST_HEADER) as usize;
                let bytes = &job.frame[IO_PREFIX..job.frame_len];
                state.view.write(offset, bytes, word(&job.response, 120));
            } else if job.operation == FSYNC {
                let target = job.fsynced.ok_or(E_STALE)?;
                state.view.committed.size = target.size;
                state.view.committed.write_seq = word(&job.response, 120);
                for cached in &mut state.view.cache {
                    cached.dirty = false;
                }
                state
                    .namespace
                    .update_file(state.view.object(), state.view.committed);
            }
            job.terminal_evidence = Some(request.evidence_digest);
            CUSTODY[2].fetch_add(1, Ordering::Release);
        }
        Ok(())
    })
}
