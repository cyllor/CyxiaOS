//! Single request handoff from the stopped-role CPU3 FILE owner to the
//! metered CPU0 journal owner. Both roles retain all completion credits until
//! the exact result has crossed back to CPU3.

use core::{
    mem::MaybeUninit,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};
use cyxia_kernel_core::security::{
    Error,
    epoch_redo_v0199::EpochBlockIo,
    file_fsync_v1::{
        AuthorizedFsyncJob, DirtyFile, DirtyPage, FsyncAuthorization, FsyncProgress,
        FsyncWorkspace, commit_authorized_dirty,
    },
    file_media_unified_v1::CANONICAL_BUSINESS_START,
    file_media_v0199::{FileReceiptV4, INODE_START},
    file_mount_v1::MountEvidence,
    file_receipt_query_v4::{
        MountedReceiptQuery, RECEIPT_KEY_BYTES, ReceiptKey, ReceiptQueryCaller,
        encode_receipt_reply,
    },
    file_receipt_store_v0199::RECEIPT_STORE_BYTES,
    file_service_v4::{
        MAX_NAME_BYTES, REPLY_HEADER, REQUEST_HEADER, Request,
        transactions::{
            self, AuthorizedNamespaceJob, NamespaceAuthorization, NamespaceProgress,
            NamespaceStaging, NamespaceTarget, Object, Owner, Workspace,
            commit_authorized_namespace, prepare_namespace,
        },
    },
    file_structure_v1::{BLOCK, INODE_BYTES, Inode},
    offline_config_v1::VerifiedOfflineConfig,
    recovery_v1::{RedoTransaction, RedoWriter},
    startup_catalog_v0199::file_owner::creation_policy,
};

use super::super::super::media_staging::{SignedResidentBoot, runtime_history_owns};

pub(super) const ALLOC_BYTES: usize = REQUEST_HEADER + 16;
pub(super) const FSYNC_BYTES: usize = REQUEST_HEADER + 8;
pub(super) const QUERY_BYTES: usize = REQUEST_HEADER + RECEIPT_KEY_BYTES;
pub(super) const ACK_BYTES: usize = QUERY_BYTES + 32;
pub(super) const NAMESPACE_BYTES: usize = REQUEST_HEADER + MAX_NAME_BYTES + 10;
pub(super) const CACHE_PAGES: usize = 2;
pub(super) const NO_PAGE: u32 = u32::MAX;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FileVersion {
    pub inode: u16,
    pub generation: u64,
    pub size: u64,
    pub write_seq: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Fetch {
    Page(u32),
    Range {
        offset: u64,
        len: usize,
    },
    // Only the private immutable execution view may enqueue this form.
    // It never supplies a FILE receipt or advances an execution verifier.
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    ExecutionPages {
        first: u32,
        count: u8,
    },
}

#[derive(Clone, Copy)]
pub(super) struct CachedPage {
    pub logical: u32,
    pub dirty: bool,
    pub bytes: [u8; BLOCK],
}

impl CachedPage {
    pub(super) const EMPTY: Self = Self {
        logical: NO_PAGE,
        dirty: false,
        bytes: [0; BLOCK],
    };
}

pub(super) fn dirty_pages(
    pages: &[CachedPage; CACHE_PAGES],
) -> ([DirtyPage<'_>; CACHE_PAGES], usize) {
    let mut used = 0;
    let mut result = [DirtyPage {
        logical: NO_PAGE,
        contents: &[0; BLOCK],
    }; CACHE_PAGES];
    for page in pages.iter().filter(|page| page.dirty) {
        result[used] = DirtyPage {
            logical: page.logical,
            contents: &page.bytes,
        };
        used += 1;
    }
    result[..used].sort_unstable_by_key(|page| page.logical);
    (result, used)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FrozenFile {
    pub before: FileVersion,
    pub size: u64,
    pub dirty_pages: [u32; CACHE_PAGES],
}

pub(super) struct Fsync {
    pub caller: ReceiptQueryCaller,
    pub key: ReceiptKey,
    pub frame: [u8; FSYNC_BYTES],
    pub cap: u64,
    pub live_view_epoch: u64,
    pub target: FrozenFile,
    pub authorization: FsyncAuthorization,
    pub pages: [CachedPage; CACHE_PAGES],
    pub bound: bool,
}

pub(super) struct NamespaceResolve {
    pub caller: ReceiptQueryCaller,
    pub live_view_epoch: u64,
    pub parent: Object,
    pub cap: u64,
    pub frame: [u8; NAMESPACE_BYTES],
    pub len: usize,
}

pub(super) struct NamespaceMutation {
    pub caller: ReceiptQueryCaller,
    pub key: ReceiptKey,
    pub live_view_epoch: u64,
    pub cap: u64,
    pub target: NamespaceTarget,
    pub frame: [u8; NAMESPACE_BYTES],
    pub len: usize,
    pub authorization: NamespaceAuthorization,
    pub bound: bool,
}

pub(super) enum Command {
    Fetch {
        version: FileVersion,
        source: Fetch,
        bytes: [u8; BLOCK],
    },
    Allocate {
        caller: ReceiptQueryCaller,
        frame: [u8; ALLOC_BYTES],
        stream_ready: bool,
    },
    Fsync(Fsync),
    ResolveNamespace(NamespaceResolve),
    Namespace(NamespaceMutation),
    Query {
        caller: ReceiptQueryCaller,
        frame: [u8; QUERY_BYTES],
        expected_operation: Option<[u8; 32]>,
    },
    Ack {
        caller: ReceiptQueryCaller,
        frame: [u8; ACK_BYTES],
        receipt: FileReceiptV4,
        target: FrozenFile,
    },
    AckRetained {
        scope: transactions::RetainedAck,
        caller: ReceiptQueryCaller,
        frame: [u8; ACK_BYTES],
    },
}

pub(super) enum ResultBody {
    Fetched,
    Ticket(ReceiptKey),
    Synced {
        receipt: FileReceiptV4,
        evidence: [u8; 32],
        target: FrozenFile,
    },
    ResolvedNamespace(NamespaceTarget),
    NamespaceCommitted {
        receipt: FileReceiptV4,
        evidence: [u8; 32],
        object: Object,
    },
    Query([u8; REPLY_HEADER]),
    Ack,
    RetainedAck([u8; REPLY_HEADER]),
}

#[path = "mutation_credit.rs"]
mod mutation_credit;
pub(super) use mutation_credit::Mutation;
use mutation_credit::{DONE, IDLE, PREPARED, Prepared, QUEUED};
static PHASE: AtomicU8 = AtomicU8::new(IDLE);
static FENCED: AtomicBool = AtomicBool::new(false);
#[unsafe(link_section = ".bss.sec_n")]
static mut COMMAND: MaybeUninit<Command> = MaybeUninit::uninit();
#[unsafe(link_section = ".bss.sec_n")]
static mut RESULT: MaybeUninit<Result<ResultBody, Error>> = MaybeUninit::uninit();
// The same single-slot phase owns both optional pages along with COMMAND.
// CPU3 copies them only after the entire batch succeeds. Neither owner's
// stack carries a multi-page value.
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[unsafe(link_section = ".bss.sec_n")]
static mut EXECUTION_ADJACENT_PAGE: [u8; BLOCK] = [0; BLOCK];
#[cfg(feature = "v0303-dynamic-runtime-trial")]
#[unsafe(link_section = ".bss.sec_n")]
static mut EXECUTION_THIRD_PAGE: [u8; BLOCK] = [0; BLOCK];
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) const EXECUTION_PREFETCH_BYTES: usize = 2 * core::mem::size_of::<[u8; BLOCK]>();

pub(super) fn available() -> bool {
    !is_fenced() && PHASE.load(Ordering::Acquire) == IDLE
}

pub(super) fn is_fenced() -> bool {
    FENCED.load(Ordering::Acquire)
}

pub(super) fn fence() {
    FENCED.store(true, Ordering::Release);
}

/// CPU0 has closed the client view and excluded CPU3 from this mailbox.
/// Preserve queued mutations, uncertain results and ownership transfers.
/// A ticket or ACK still in this mailbox has no substitute at the new
/// view. Read-only results have no transfer to settle and can be dropped.
pub(super) fn retire_before_view_change() -> Result<(), Error> {
    if cyxia_arch_aarch64::cpu::registered_slot() != Some(0) || FENCED.load(Ordering::Acquire) {
        return Err(Error::Stale);
    }
    match PHASE.load(Ordering::Acquire) {
        IDLE => Ok(()),
        PREPARED | QUEUED => Err(Error::Busy),
        DONE => {
            // SAFETY: under the closed view there is no CPU3 consumer. The
            // CPU0 writer is serialized and DONE initialized the result.
            let result = unsafe { (*addr_of_mut!(RESULT)).assume_init_ref() };
            match result {
                Err(Error::Unknown) => return Err(Error::Unknown),
                Err(_)
                | Ok(
                    ResultBody::Fetched | ResultBody::ResolvedNamespace(_) | ResultBody::Query(_),
                ) => {}
                Ok(_) => return Err(Error::Busy),
            }
            // SAFETY: CPU3 will only read a result after a new DONE.
            unsafe { (*addr_of_mut!(RESULT)).assume_init_drop() };
            PHASE.store(IDLE, Ordering::Release);
            Ok(())
        }
        _ => Err(Error::Conflict),
    }
}

pub(super) fn prepare_mutation(work: Mutation<'_>) -> Result<Prepared<'static>, Error> {
    if cyxia_arch_aarch64::cpu::registered_slot() != Some(super::CPU) || is_fenced() {
        return Err(Error::Busy);
    }
    Prepared::claim(&PHASE, work)
}

pub(super) fn publish_mutation(credit: Prepared<'static>, command: Command) {
    // SAFETY: only CPU3 can acquire this mailbox. PREPARED excludes CPU0
    // until the initialized command is published with release ordering.
    unsafe { (*addr_of_mut!(COMMAND)).write(command) };
    credit.publish();
}

pub(super) fn send(command: Command) -> Result<(), Error> {
    // The ordinary mailbox entry cannot bypass mutation precharge.
    if matches!(command, Command::Fsync(_) | Command::Namespace(_)) {
        return Err(Error::Unauthorized);
    }
    if cyxia_arch_aarch64::cpu::registered_slot() != Some(super::CPU) || !available() {
        return Err(Error::Busy);
    }
    // SAFETY: CPU3 is the sole sender. IDLE transfers both slots from the
    // last consumer before QUEUED publishes the initialized command to CPU0.
    unsafe { (*addr_of_mut!(COMMAND)).write(command) };
    PHASE.store(QUEUED, Ordering::Release);
    Ok(())
}

pub(super) fn receive() -> Option<Result<ResultBody, Error>> {
    with_result(|result| result)
}

pub(super) fn receive_fetch() -> Option<Result<[u8; BLOCK], Error>> {
    with_result(|result| {
        if !matches!(result?, ResultBody::Fetched) {
            return Err(Error::Conflict);
        }
        // SAFETY: CPU0 finished and released its exclusive borrow when it
        // published DONE. The result is consumed before IDLE releases it.
        let command = unsafe { (*addr_of_mut!(COMMAND)).assume_init_ref() };
        let Command::Fetch { bytes, .. } = command else {
            return Err(Error::Conflict);
        };
        Ok(*bytes)
    })
}

#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(super) fn receive_execution_pages(
    expected: FileVersion,
    source: Fetch,
    consume: impl FnOnce(&[u8; BLOCK], Option<&[u8; BLOCK]>, Option<&[u8; BLOCK]>),
) -> Option<Result<(), Error>> {
    with_result(|result| {
        if !matches!(result?, ResultBody::Fetched) {
            return Err(Error::Conflict);
        }
        // SAFETY: DONE transfers COMMAND and its adjacent staging pages from
        // CPU0 to CPU3. with_result releases IDLE only after this copy finishes.
        let command = unsafe { (*addr_of_mut!(COMMAND)).assume_init_ref() };
        let Command::Fetch {
            version,
            source: completed,
            bytes,
        } = command
        else {
            return Err(Error::Conflict);
        };
        let Fetch::ExecutionPages { first, count } = source else {
            return Err(Error::Invalid);
        };
        if *version != expected || *completed != source {
            return Err(Error::Stale);
        }
        execution_page_span(expected, first, count)?;
        let adjacent = if count >= 2 {
            // SAFETY: DONE covers every fetch in the validated span.
            Some(unsafe { &*addr_of_mut!(EXECUTION_ADJACENT_PAGE) })
        } else {
            None
        };
        let third = if count == 3 {
            // SAFETY: the third page has the same DONE ownership as COMMAND.
            Some(unsafe { &*addr_of_mut!(EXECUTION_THIRD_PAGE) })
        } else {
            None
        };
        consume(bytes, adjacent, third);
        Ok(())
    })
}

fn with_result<T>(consume: impl FnOnce(Result<ResultBody, Error>) -> T) -> Option<T> {
    if cyxia_arch_aarch64::cpu::registered_slot() != Some(super::CPU)
        || PHASE.load(Ordering::Acquire) != DONE
    {
        return None;
    }
    // A terminal result is always handed to its consumer, including a
    // read-only fetch that ended in UNKNOWN. A read has no effect to
    // reconcile: the consumer clears its pending fetch and retries the same
    // cursor. Hiding DONE here left `fetching` set forever because CPU0
    // treats DONE as no pending work and never services it again, while
    // every receive reported None. Side-effecting commands have their own
    // durable custody and are unchanged.
    // SAFETY: DONE hands CPU0's initialized result to the single CPU3
    // consumer. CPU0 never reads either slot again before a new send.
    let result = consume(unsafe { (*addr_of_mut!(RESULT)).assume_init_read() });
    PHASE.store(IDLE, Ordering::Release);
    Some(result)
}

pub(in super::super::super) fn pending() -> bool {
    PHASE.load(Ordering::Acquire) == QUEUED
}

pub(in super::super::super) fn turn(
    boot: &mut SignedResidentBoot,
    checkpoint: &mut dyn FnMut() -> Result<(), Error>,
) {
    if cyxia_arch_aarch64::cpu::registered_slot() != Some(0) || !pending() {
        return;
    }
    // SAFETY: QUEUED gives the single CPU0 foreground owner exclusive
    // access until it publishes DONE. CPU3 can neither replace nor read it.
    let command = unsafe { (*addr_of_mut!(COMMAND)).assume_init_mut() };
    #[cfg(feature = "v020-production-g1-shared-io-load")]
    let _io_scope = {
        use super::super::super::super::scratch_blk::g1_shared_io::{self, Owner};
        let owner = match command {
            Command::Fsync(_) => Owner::FileFsync,
            _ => Owner::File,
        };
        g1_shared_io::scope(owner)
    };
    let audit_inode = boot.audit_inode().map(u16::try_from).transpose();
    let result = boot.with_runtime_writer(checkpoint, |writer, mounted, config| {
        let audit_inode = audit_inode.map_err(|_| Error::Invalid)?;
        if FENCED.load(Ordering::Acquire) {
            return Err(Error::Unknown);
        }
        let live_epoch = mounted
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.protection)
            .map_or(0, |protection| protection.live_view_epoch);
        if live_epoch != super::client_read::live_epoch() {
            super::client_read::fence_inconsistent_view()?;
            return Err(Error::Stale);
        }
        Ok(match command {
            Command::Fetch {
                version,
                source,
                bytes,
            } => {
                fetch_command(writer, *version, *source, bytes).map(|()| Some(ResultBody::Fetched))
            }
            Command::Allocate {
                caller,
                frame,
                stream_ready,
            } => verify_metadata_writes(writer, mounted)
                .and_then(|()| allocate(writer, mounted, config, *caller, frame, stream_ready))
                .map(|key| key.map(ResultBody::Ticket)),
            Command::Fsync(job) => sync_file(writer, mounted, config, job),
            Command::ResolveNamespace(job) => {
                resolve_namespace(writer, mounted, config, job, live_epoch, audit_inode).map(Some)
            }
            Command::Namespace(job) => {
                mutate_namespace(writer, mounted, config, job, live_epoch, audit_inode)
            }
            Command::Query {
                caller,
                frame,
                expected_operation,
            } => query(writer, mounted, config, *caller, frame, *expected_operation)
                .map(|reply| Some(ResultBody::Query(reply))),
            Command::Ack {
                caller,
                frame,
                receipt,
                target,
            } => verify_metadata_writes(writer, mounted)
                .and_then(|()| {
                    acknowledge(writer, mounted, config, *caller, frame, *receipt, *target)
                })
                .map(|()| Some(ResultBody::Ack)),
            Command::AckRetained {
                caller,
                frame,
                scope,
            } => verify_metadata_writes(writer, mounted)
                .and_then(|()| {
                    let owner = Owner {
                        mounted,
                        config,
                        service_generation: caller.service_generation,
                        protected_inode: audit_inode,
                    };
                    transactions::ack_retained_ticket(
                        writer,
                        &owner,
                        &mut Workspace::new(),
                        *caller,
                        frame,
                        *scope,
                        reserve,
                    )
                })
                .map(|receipt| {
                    Some(ResultBody::RetainedAck(encode_receipt_reply(
                        *caller, receipt,
                    )))
                }),
        })
    });
    let result = match result {
        Ok(Ok(None)) | Err(Error::Busy) => return,
        Ok(Ok(Some(body))) => Ok(body),
        Ok(Err(error)) | Err(error) => Err(error),
    };
    // SAFETY: CPU0 is the only producer of the terminal result slot.
    unsafe { (*addr_of_mut!(RESULT)).write(result) };
    PHASE.store(DONE, Ordering::Release);
}

fn verify_metadata_writes<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
) -> Result<(), Error> {
    if !mounted.writes_open() {
        return Err(Error::Busy);
    }
    if let Some(snapshot) = &mounted.snapshot {
        snapshot.verify_current(&mut [0; BLOCK], |home, page| {
            writer.read_committed(home, page)
        })?;
    }
    Ok(())
}

#[inline(never)]
fn resolve_namespace<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    job: &NamespaceResolve,
    live_epoch: u64,
    audit_inode: Option<u16>,
) -> Result<ResultBody, Error> {
    if job.caller.boot_epoch != mounted.boot.boot_epoch || job.live_view_epoch != live_epoch {
        return Err(Error::Stale);
    }
    let frame = job.frame.get(..job.len).ok_or(Error::Invalid)?;
    let request = Request::decode(frame, job.cap)?;
    if request.op != 2 {
        verify_metadata_writes(writer, mounted)?;
    }
    let principal = config
        .principals()
        .iter()
        .find(|p| p.id == job.caller.principal_id)
        .copied()
        .ok_or(Error::Unauthorized)?;
    let owner = Owner {
        mounted,
        config,
        service_generation: job.caller.service_generation,
        protected_inode: audit_inode,
    };
    let prepared = prepare_namespace(
        writer,
        &owner,
        job.parent,
        principal,
        job.cap,
        frame,
        &mut NamespaceStaging::new(),
    )?;
    if matches!(request.op, 1 | 7) {
        creation_policy(config, principal)?.initial_acl(
            request.op,
            prepared.requested_rights().ok_or(Error::Invalid)?,
        )?;
    }
    Ok(ResultBody::ResolvedNamespace(prepared))
}

#[inline(never)]
fn mutate_namespace<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    job: &mut NamespaceMutation,
    live_epoch: u64,
    audit_inode: Option<u16>,
) -> Result<Option<ResultBody>, Error> {
    if job.caller.boot_epoch != mounted.boot.boot_epoch || job.live_view_epoch != live_epoch {
        return Err(Error::Stale);
    }
    verify_metadata_writes(writer, mounted)?;
    let principal = config
        .principals()
        .get(job.key.group_id as usize)
        .copied()
        .filter(|p| p.id == job.caller.principal_id)
        .ok_or(Error::Unauthorized)?;
    let frame = job.frame.get(..job.len).ok_or(Error::Invalid)?;
    if !job.target.matches_request(job.cap, frame) {
        return Err(Error::Conflict);
    }
    let approved = job
        .target
        .requested_rights()
        .map(|rights| creation_policy(config, principal)?.initial_acl(job.target.op(), rights))
        .transpose()?;
    let owner = Owner {
        mounted,
        config,
        service_generation: job.caller.service_generation,
        protected_inode: audit_inode,
    };
    let execution = AuthorizedNamespaceJob {
        authorization: job.authorization,
        prepared: job.target,
        cap_selector: job.cap,
        frame,
        key: job.key,
        approved_creation_rights: approved,
    };
    let progress = commit_authorized_namespace(
        writer,
        &owner,
        &execution,
        &mut Workspace::new(),
        &mut NamespaceStaging::new(),
        |block| runtime_history_owns(mounted, block),
        |object| {
            // The stopped CPU3 holder covered this exact child with its
            // unopened-object check and holds the single FILE job until DONE.
            if job.target.removed() != Some(object) {
                return Err(Error::Stale);
            }
            require_live_owner()
        },
        |_| require_live_owner(),
    )?;
    match progress {
        NamespaceProgress::Bound(_) if !job.bound => {
            job.bound = true;
            Ok(None)
        }
        NamespaceProgress::Committed {
            receipt,
            redo,
            object,
        } if job.bound => Ok(Some(ResultBody::NamespaceCommitted {
            receipt,
            evidence: redo.ordered_digest(),
            object,
        })),
        _ => Err(Error::Unknown),
    }
}

fn require_live_owner() -> Result<(), Error> {
    if FENCED.load(Ordering::Acquire) {
        Err(Error::Unknown)
    } else {
        Ok(())
    }
}

fn query<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    caller: ReceiptQueryCaller,
    frame: &[u8; QUERY_BYTES],
    expected_operation: Option<[u8; 32]>,
) -> Result<[u8; REPLY_HEADER], Error> {
    use cyxia_kernel_core::security::file_media_v0199::DATA_START;
    // Both signed production layouts validate this fixed receipt home.
    let base = DATA_START + 1;
    let mut receipts = [0; RECEIPT_STORE_BYTES];
    for (index, page) in receipts.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate() {
        writer.read_committed(base + index as u32, page)?;
    }
    let mut index = [0; BLOCK];
    writer.read_committed(base + (RECEIPT_STORE_BYTES / BLOCK) as u32, &mut index)?;
    let view = MountedReceiptQuery::new(&receipts, &index, config, &mounted.security)?;
    let mut reply = [0; REPLY_HEADER];
    view.serve_expected(caller, 0, frame, &mut reply, expected_operation)?;
    Ok(reply)
}

fn acknowledge<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    caller: ReceiptQueryCaller,
    frame: &[u8; ACK_BYTES],
    expected: FileReceiptV4,
    target: FrozenFile,
) -> Result<(), Error> {
    let owner = Owner {
        mounted,
        config,
        service_generation: caller.service_generation,
        protected_inode: None,
    };
    transactions::ack_ticket(
        writer,
        &owner,
        &mut Workspace::new(),
        caller,
        frame,
        |writer, record| {
            if record != &expected || record.status != 3 {
                return Err(Error::Conflict);
            }
            verify_frozen_result(writer, target, record)
        },
        reserve,
    )?;
    Ok(())
}

fn reserve(plan: &RedoTransaction) -> Result<(), Error> {
    if FENCED.load(Ordering::Acquire) {
        return Err(Error::Unknown);
    }
    // Ticket/index updates are smaller than a regular FSYNC data segment.
    if plan.log_blocks > 14 {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn fetch_command<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    version: FileVersion,
    source: Fetch,
    result: &mut [u8; BLOCK],
) -> Result<(), Error> {
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if let Fetch::ExecutionPages { first, count } = source {
        // SAFETY: the CPU0 QUEUED owner exclusively holds all staging pages
        // until it publishes one terminal result for the whole command.
        let adjacent = unsafe { &mut *addr_of_mut!(EXECUTION_ADJACENT_PAGE) };
        let third = unsafe { &mut *addr_of_mut!(EXECUTION_THIRD_PAGE) };
        return fetch_execution_pages(writer, version, first, count, result, adjacent, third);
    }
    fetch(writer, version, source, result)
}

#[cfg(feature = "v0303-dynamic-runtime-trial")]
fn execution_page_span(version: FileVersion, first: u32, count: u8) -> Result<u32, Error> {
    if !(1..=3).contains(&count) {
        return Err(Error::Invalid);
    }
    let last = first
        .checked_add(u32::from(count) - 1)
        .ok_or(Error::Invalid)?;
    // Ordinary Page fetch permits zero-filled pages beyond EOF for WRITE.
    // A private prefetch must never publish such a nonexistent page.
    if u64::from(last) * BLOCK as u64 >= version.size {
        return Err(Error::Invalid);
    }
    Ok(last)
}

#[cfg(feature = "v0303-dynamic-runtime-trial")]
fn fetch_execution_pages<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    version: FileVersion,
    first: u32,
    count: u8,
    result: &mut [u8; BLOCK],
    adjacent: &mut [u8; BLOCK],
    third: &mut [u8; BLOCK],
) -> Result<(), Error> {
    let last = execution_page_span(version, first, count)?;
    // All reads use the same writer and RecoveryBatches callback. Each
    // original fetch rechecks FileVersion and retains all I/O checkpoints.
    fetch(writer, version, Fetch::Page(first), result)?;
    if count >= 2 {
        fetch(writer, version, Fetch::Page(first + 1), adjacent)?;
    }
    if count == 3 {
        fetch(writer, version, Fetch::Page(last), third)?;
    }
    Ok(())
}

fn fetch<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    version: FileVersion,
    source: Fetch,
    result: &mut [u8; BLOCK],
) -> Result<(), Error> {
    let mut scratch = [0; BLOCK];
    let inode = read_inode(writer, version, None, &mut scratch)?;
    result.fill(0);
    match source {
        Fetch::Page(logical) => {
            let offset = u64::from(logical) * BLOCK as u64;
            if offset < inode.size {
                read_data(writer, &inode, logical, result)?;
                let used = (inode.size - offset).min(BLOCK as u64) as usize;
                result[used..].fill(0);
            }
        }
        Fetch::Range { offset, len } => {
            if len > BLOCK {
                return Err(Error::Invalid);
            }
            let available = inode.size.saturating_sub(offset).min(len as u64) as usize;
            let mut copied = 0;
            while copied < available {
                let position = offset + copied as u64;
                let start = (position % BLOCK as u64) as usize;
                let bytes = (BLOCK - start).min(available - copied);
                read_data(
                    writer,
                    &inode,
                    (position / BLOCK as u64) as u32,
                    &mut scratch,
                )?;
                result[copied..copied + bytes].copy_from_slice(&scratch[start..start + bytes]);
                copied += bytes;
            }
        }
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        Fetch::ExecutionPages { .. } => return Err(Error::Invalid),
    }
    Ok(())
}

fn read_inode<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    expected: FileVersion,
    commit: Option<(u64, u64)>,
    scratch: &mut [u8; BLOCK],
) -> Result<Inode, Error> {
    let offset = usize::from(expected.inode) * INODE_BYTES;
    let home = INODE_START + (offset / BLOCK) as u32;
    if let Some((lsn, txid)) = commit {
        writer.read_committed_at_transaction(home, lsn, txid, scratch)?;
    } else {
        writer.read_committed(home, scratch)?;
    }
    let offset = offset % BLOCK;
    let inode = Inode::decode(&scratch[offset..offset + INODE_BYTES])?;
    if inode.kind != 1
        || inode.generation != expected.generation
        || inode.size != expected.size
        || inode.durable_write_seq != expected.write_seq
    {
        return Err(Error::Stale);
    }
    Ok(inode)
}

fn read_data<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    inode: &Inode,
    logical: u32,
    page: &mut [u8; BLOCK],
) -> Result<(), Error> {
    let home = inode.physical(logical)?;
    if home < CANONICAL_BUSINESS_START {
        return Err(Error::Unauthorized);
    }
    writer.read_committed(home, page)
}

fn verify_frozen_result<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    target: FrozenFile,
    receipt: &FileReceiptV4,
) -> Result<(), Error> {
    let version = FileVersion {
        size: target.size,
        write_seq: receipt.write_seq,
        ..target.before
    };
    let inode = read_inode(
        writer,
        version,
        Some((receipt.commit_lsn, receipt.txid)),
        &mut [0; BLOCK],
    )?;
    let mut pages = [const { CachedPage::EMPTY }; CACHE_PAGES];
    for (page, logical) in pages
        .iter_mut()
        .zip(target.dirty_pages)
        .filter(|(_, n)| *n != NO_PAGE)
    {
        read_data(writer, &inode, logical, &mut page.bytes)?;
        page.logical = logical;
        page.dirty = true;
    }
    let (dirty, used) = dirty_pages(&pages);
    let observed = DirtyFile {
        original_size: target.before.size,
        size: target.size,
        pages: &dirty[..used],
    }
    .digest()?;
    if observed != receipt.output_digest {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn allocate<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    caller: ReceiptQueryCaller,
    frame: &[u8; ALLOC_BYTES],
    stream_ready: &mut bool,
) -> Result<Option<ReceiptKey>, Error> {
    let owner = Owner {
        mounted,
        config,
        service_generation: caller.service_generation,
        protected_inode: None,
    };
    let mut work = Workspace::new();
    if !*stream_ready {
        let bound = transactions::bind_stream(writer, &owner, &mut work, caller, 0, reserve)?;
        *stream_ready = true;
        if bound.is_some() {
            return Ok(None);
        }
    }
    let ticket = transactions::allocate_ticket(writer, &owner, &mut work, caller, frame, reserve)?;
    Ok(Some(ticket.key))
}

fn sync_file<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    mounted: &MountEvidence,
    config: &VerifiedOfflineConfig<'_>,
    job: &mut Fsync,
) -> Result<Option<ResultBody>, Error> {
    use cyxia_kernel_core::security::file_auth_v3::FILE_SERVICE_SLOT;
    if job.caller.boot_epoch != mounted.boot.boot_epoch
        || mounted.security.service_generations[FILE_SERVICE_SLOT] != job.caller.service_generation
        || mounted.security.isolated_service_bitmap & (1 << FILE_SERVICE_SLOT) != 0
    {
        return Err(Error::Stale);
    }
    let (pages, used) = dirty_pages(&job.pages);
    let data = AuthorizedFsyncJob {
        config,
        mounted,
        authorization: job.authorization,
        inode_id: job.target.before.inode,
        cap_selector: job.cap,
        frame: &job.frame,
        key: job.key,
        grown_size: None,
        pages: &[],
    };
    let progress = commit_authorized_dirty(
        writer,
        &data,
        &mut FsyncWorkspace::new(),
        job.live_view_epoch,
        DirtyFile {
            original_size: job.target.before.size,
            size: job.target.size,
            pages: &pages[..used],
        },
        |home| runtime_history_owns(mounted, home),
        |_| {
            if FENCED.load(Ordering::Acquire) {
                Err(Error::Unknown)
            } else {
                Ok(())
            }
        },
    )?;
    let FsyncProgress::Committed { receipt, redo } = progress else {
        return Err(Error::Conflict);
    };
    if receipt.status == 2 {
        job.bound = true;
        return Ok(None);
    }
    if !job.bound || receipt.status != 3 || receipt.result != 0 {
        return Err(Error::Unknown);
    }
    verify_frozen_result(writer, job.target, &receipt).map_err(|_| Error::Unknown)?;
    Ok(Some(ResultBody::Synced {
        receipt,
        evidence: redo.ordered_digest(),
        target: job.target,
    }))
}
