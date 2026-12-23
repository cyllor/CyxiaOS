//! Single-producer runtime / single-consumer FILE execution bridge.
//!
//! The mailbox moves bounded request/response custody with release/acquire.
//! The runtime never borrows ReadState. CPU3 alone performs capability lookup, READ
//! admission and receipt retirement. No syscall dispatches to these functions.

use super::execution_lease::{Binding, LeaseError, Reference, TrustedObject, VerificationToken};
use super::*;
use cyxia_kernel_core::security::dynamic_runtime::{VerifiedRuntimeBundle, VerifiedRuntimeObject};
use cyxia_kernel_core::security::file_service_v4::{REQUEST_MAGIC, REQUEST_VERSION};

const EMPTY: u8 = 0;
const QUEUED: u8 = 1;
const READY: u8 = 2;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Caller {
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
}

#[derive(Clone, Copy)]
struct Registration {
    runtime_slot: usize,
    caller: Caller,
    cap: u64,
    manifest: [u8; 32],
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Command {
    Open(VerifiedRuntimeObject),
    Read(Reference, u64, usize),
    Page(Reference, u64, usize),
    Retain(Reference),
    Release(Reference),
    Close(Reference),
    AbandonOpen(Reference),
    AbandonRetain(Reference),
}

enum Reply {
    Open(ExecutableToken),
    Read([u8; READ_BYTES], usize),
    Page(usize),
    Retain(ExecutionMapping),
    Done,
}

struct Mail {
    caller: Caller,
    command: Command,
    verifier: Option<VerificationToken>,
    read_id: Option<u64>,
    copied: usize,
    failure: Option<i64>,
    reply: Option<Result<Reply, i64>>,
}

static REGISTERED: AtomicBool = AtomicBool::new(false);
static PHASE: AtomicU8 = AtomicU8::new(EMPTY);
static CANCEL: AtomicBool = AtomicBool::new(false);
static ACTIVE: [AtomicU64; execution_lease::SLOTS] =
    [const { AtomicU64::new(0) }; execution_lease::SLOTS];
const _: () =
    assert!(execution_lease::SLOTS == cyxia_kernel_core::security::dynamic_runtime::ACTIVE_OBJECTS);
const _: () =
    assert!(READ_BYTES == cyxia_kernel_core::security::dynamic_runtime::ACTIVE_READ_BYTES as usize);
static mut REGISTRATION: MaybeUninit<Registration> = MaybeUninit::uninit();
#[unsafe(link_section = ".bss.sec_n")]
static mut MAILBOX: MaybeUninit<Mail> = MaybeUninit::uninit();
// Same SPSC custody as MAILBOX. The page is never carried by value in Mail,
// Reply, or on either CPU's stack. Only the completed prefix may be copied.
#[unsafe(link_section = ".bss.sec_n")]
static mut PAGE_STAGING: [u8; BLOCK] = [0; BLOCK];
/// Non-authoritative native diagnostics. CPU3 is the sole writer. Layout:
/// magic, phase, command, pins, mappings, verified bytes, read ID, fetching,
/// job ID, terminal present, work credit, last error, issued, admitted,
/// completed, client ACKs. A concurrent snapshot may straddle two turns.
#[unsafe(export_name = "V0303_DYNAMIC_FILE_CUSTODY")]
#[used]
static REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Sum every new bridge static allocation, including alignment inside its
/// concrete type. The FILE ReadState itself keeps its separate 16 KiB grant.
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<MaybeUninit<Mail>>()
    + core::mem::size_of::<[u8; BLOCK]>()
    + core::mem::size_of::<MaybeUninit<Registration>>()
    + core::mem::size_of::<AtomicBool>() * 2
    + core::mem::size_of::<AtomicU8>()
    + core::mem::size_of::<[AtomicU64; execution_lease::SLOTS]>()
    + core::mem::size_of::<[AtomicU64; 16]>();
const _: () = assert!(core::mem::size_of::<Mail>() <= BLOCK);

fn lease_errno(error: LeaseError) -> i64 {
    match error {
        LeaseError::Invalid => E_FORMAT,
        LeaseError::Stale => E_STALE,
        LeaseError::Denied => E_AUTH,
        LeaseError::Conflict => E_CONFLICT,
        LeaseError::Pending => EAGAIN,
        LeaseError::Capacity => IpcError::Capacity as i64,
    }
}

fn registration() -> Result<Registration, i64> {
    if !REGISTERED.load(Ordering::Acquire) {
        return Err(E_STALE);
    }
    // SAFETY: CPU0 publishes once before either consumer is runnable. The
    // registration is immutable until the whole boot ends.
    Ok(unsafe { (*addr_of_mut!(REGISTRATION)).assume_init_read() })
}

/// CPU0 binds the exact signed Linux runtime context to the already qualified
/// read-only FILE grant. The old ABI3 bootstrap binding remains separate.
pub(in super::super::super) fn bind_runtime_client(
    epoch: u64,
    stack: StoppedStack,
    bundle: &VerifiedRuntimeBundle,
) -> Result<(), Error> {
    // The startup catalog has matched this task grant to the independently
    // signed FILE client slot. Bind its exact stopped identity before publish.
    let runtime_slot = super::super::super::GROUP_CPU;
    if super::super::cpu::registered_slot() != Some(0)
        || runtime_slot == 0
        || runtime_slot == super::super::CPU
        || stack.actor.id != super::super::super::thread(runtime_slot, epoch).id
        || stack.asid != super::super::super::business_asid(runtime_slot)
        || !STAGED.load(Ordering::Acquire)
        || REGISTERED.load(Ordering::Relaxed)
    {
        return Err(Error::Denied);
    }
    // SAFETY: CPU0 still owns boot preparation; neither task has run yet.
    let state = unsafe { (*addr_of_mut!(STATE)).assume_init_mut() };
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    let container_bytes = state.layout.bytes();
    #[cfg(not(feature = "v0303-segmented-runtime-trial"))]
    let container_bytes = state.view.committed.size;
    if state.epoch != epoch
        || state.client.is_some()
        || state.grant.directory
        || state.grant.writable
        || stack.actor.generation != epoch
        || container_bytes != bundle.container_bytes()
        || state.view.dirty()
        || !state.execution.is_empty()
        || LIVE_VIEW.load(Ordering::Relaxed) & UNIFIED == 0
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
    state.runtime_manifest = Some(bundle.manifest_digest());
    let caller = Caller {
        epoch,
        actor: stack.actor,
        root: stack.root,
        asid: stack.asid,
    };
    let registered = Registration {
        runtime_slot,
        caller,
        cap: state.cap,
        manifest: bundle.manifest_digest(),
    };
    // SAFETY: once-only publication, protected by REGISTERED release/acquire.
    unsafe { (*addr_of_mut!(REGISTRATION)).write(registered) };
    REGISTERED.store(true, Ordering::Release);
    QUIESCENT.store(true, Ordering::Release);
    Ok(())
}

fn caller(epoch: u64, actor: Identity, root: u64, asid: u8) -> Result<Caller, i64> {
    let caller = Caller {
        epoch,
        actor,
        root,
        asid,
    };
    let registered = registration()?;
    if super::super::cpu::registered_slot() != Some(registered.runtime_slot)
        || registered.caller != caller
        || !super::super::super::is_live_epoch(epoch)
    {
        return Err(E_AUTH);
    }
    Ok(caller)
}

/// Scheduling hint for the exact registered runtime, not a FILE completion or
/// authority check. QUEUED transfers all command progress to CPU3; waking the runtime
/// cannot advance it. EMPTY permits submission and READY permits the caller's
/// ordinary poll to revalidate and consume its reply. No Mail bytes are read.
/// A READY publication racing this snapshot is observed on the next bounded
/// owner wake poll; the stored continuation and mailbox are never consumed.
pub(in super::super::super) fn execution_continuation_ready(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
) -> Result<bool, i64> {
    caller(epoch, actor, root, asid)?;
    match PHASE.load(Ordering::Acquire) {
        EMPTY | READY => Ok(true),
        QUEUED => Ok(false),
        _ => Err(E_CONFLICT),
    }
}

fn poll(caller: Caller, command: Command) -> Result<Option<Reply>, i64> {
    match PHASE.load(Ordering::Acquire) {
        EMPTY => {
            let mail = Mail {
                caller,
                command,
                verifier: None,
                read_id: None,
                copied: 0,
                failure: None,
                reply: None,
            };
            // SAFETY: the runtime is the sole producer; EMPTY transfers it exclusive
            // mailbox custody. CPU3 accesses only after QUEUED publication.
            unsafe { (*addr_of_mut!(MAILBOX)).write(mail) };
            CANCEL.store(false, Ordering::Relaxed);
            PHASE.store(QUEUED, Ordering::Release);
            Ok(None)
        }
        QUEUED => Ok(None),
        READY => {
            // SAFETY: CPU3 stopped accessing Mail before its READY release.
            let mail = unsafe { (*addr_of_mut!(MAILBOX)).assume_init_mut() };
            if mail.caller != caller || mail.command != command {
                return Err(E_CONFLICT);
            }
            let reply = mail.reply.take().ok_or(E_CONFLICT)?;
            PHASE.store(EMPTY, Ordering::Release);
            reply.map(Some)
        }
        _ => Err(E_CONFLICT),
    }
}

enum DrainAction {
    Retry(Command),
    Done,
}

/// Consume only ingress completions whose caller abandoned its continuation.
/// A successful, uncollected token moves into a CPU3 cleanup command; it is
/// never silently dropped. Existing Release/Close results still belong to
/// their exact caller, which must update its already-held token once.
fn drain_completed(mail: &mut Mail) -> Result<DrainAction, i64> {
    if mail.verifier.is_some()
        || mail.read_id.is_some()
        || matches!(mail.command, Command::Release(_) | Command::Close(_))
    {
        return Err(E_CONFLICT);
    }
    let reply = mail.reply.take().ok_or(E_CONFLICT)?;
    match (mail.command, reply) {
        (Command::Open(_), Ok(Reply::Open(token))) => {
            Ok(DrainAction::Retry(Command::AbandonOpen(token.reference())))
        }
        (Command::Retain(_), Ok(Reply::Retain(mapping))) => {
            let reference = mapping.reference().map_err(lease_errno)?;
            Ok(DrainAction::Retry(Command::AbandonRetain(reference)))
        }
        (Command::Open(_), Ok(Reply::Done) | Err(_))
        | (Command::Read(_, _, _), Ok(Reply::Read(_, _)) | Err(_))
        | (Command::Page(_, _, _), Ok(Reply::Page(_)) | Err(_))
        | (Command::Retain(_), Err(_))
        | (Command::AbandonOpen(_) | Command::AbandonRetain(_), Ok(Reply::Done)) => {
            Ok(DrainAction::Done)
        }
        (Command::AbandonOpen(_) | Command::AbandonRetain(_), Err(error)) => {
            mail.reply = Some(Err(error));
            Err(error)
        }
        (_, reply) => {
            mail.reply = Some(reply);
            Err(E_CONFLICT)
        }
    }
}

/// After successful VM retirement, drain a boot/read continuation abandoned
/// by a runtime exception before releasing tokens already held by that runtime.
/// A pending READ still receives its real owner COMPLETE and both ACKs.
/// This does not close tokens already collected by the caller; their normal
/// release/close sequence follows only after this function returns true.
pub(in super::super::super) fn poll_drain_execution_after_vm_retirement(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
) -> Result<bool, i64> {
    let requested = caller(epoch, actor, root, asid)?;
    match PHASE.load(Ordering::Acquire) {
        EMPTY => Ok(true),
        QUEUED => {
            CANCEL.store(true, Ordering::Release);
            Ok(false)
        }
        READY => {
            // SAFETY: READY gives the runtime exclusive mailbox custody. No CPU3
            // action resumes until a cleanup command is republished QUEUED.
            let mail = unsafe { (*addr_of_mut!(MAILBOX)).assume_init_mut() };
            if mail.caller != requested {
                return Err(E_AUTH);
            }
            match drain_completed(mail)? {
                DrainAction::Done => {
                    PHASE.store(EMPTY, Ordering::Release);
                    Ok(true)
                }
                DrainAction::Retry(command) => {
                    mail.command = command;
                    mail.failure = None;
                    CANCEL.store(false, Ordering::Relaxed);
                    PHASE.store(QUEUED, Ordering::Release);
                    Ok(false)
                }
            }
        }
        _ => Err(E_CONFLICT),
    }
}

pub(in super::super::super) fn dynamic_custody_report() -> [u64; 16] {
    let mut report = core::array::from_fn(|index| REPORT[index].load(Ordering::Acquire));
    report[1] = u64::from(PHASE.load(Ordering::Acquire));
    report
}

fn report(state: &ReadState, mail: &Mail, error: Option<i64>) {
    let counts = state.execution.diagnostic_counts();
    let command = match mail.command {
        Command::Open(_) => 1,
        Command::Read(_, _, _) | Command::Page(_, _, _) => 2,
        Command::Retain(_) => 3,
        Command::Release(_) => 4,
        Command::Close(_) => 5,
        Command::AbandonOpen(_) => 6,
        Command::AbandonRetain(_) => 7,
    };
    let custody = settled_custody();
    let values = [
        0x4359_5846_494c_4531,
        u64::from(PHASE.load(Ordering::Relaxed)),
        command,
        counts[0],
        counts[1],
        counts[2],
        mail.read_id.unwrap_or(0),
        u64::from(state.fetching.is_some()),
        state.job.as_ref().map_or(0, |job| job.request_id),
        u64::from(
            state
                .job
                .as_ref()
                .is_some_and(|job| job.terminal_evidence.is_some()),
        ),
        u64::from(state.work_credit),
        error.map_or_else(|| REPORT[11].load(Ordering::Relaxed), |e| e as u64),
        custody[0],
        custody[1],
        custody[2],
        custody[3],
    ];
    for (field, value) in REPORT.iter().zip(values) {
        field.store(value, Ordering::Release);
    }
}

pub(in super::super::super) fn poll_open_execution(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    object: &VerifiedRuntimeObject,
) -> Result<Option<ExecutableToken>, i64> {
    let caller = caller(epoch, actor, root, asid)?;
    if object.manifest_digest() != registration()?.manifest {
        return Err(E_AUTH);
    }
    match poll(caller, Command::Open(*object))? {
        None => Ok(None),
        Some(Reply::Open(token)) => Ok(Some(token)),
        _ => Err(E_CONFLICT),
    }
}

/// Cancellation keeps the pending READ in its existing custody until the real
/// owner completes and ACKs it; only then is the verifier's immutable pin freed.
pub(in super::super::super) fn poll_cancel_open_execution(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    object: &VerifiedRuntimeObject,
) -> Result<bool, i64> {
    let caller = caller(epoch, actor, root, asid)?;
    match PHASE.load(Ordering::Acquire) {
        EMPTY => return Err(E_STALE),
        QUEUED => {
            CANCEL.store(true, Ordering::Release);
            return Ok(false);
        }
        _ => {}
    }
    // SAFETY: READY transfers custody to this runtime producer. Leave a raced
    // successful Open intact so its real token can be collected and closed.
    let mail = unsafe { (*addr_of_mut!(MAILBOX)).assume_init_ref() };
    if mail.caller != caller || mail.command != Command::Open(*object) {
        return Err(E_CONFLICT);
    }
    if matches!(mail.reply, Some(Ok(Reply::Open(_)))) {
        return Err(E_CONFLICT);
    }
    match poll(caller, Command::Open(*object))? {
        Some(Reply::Done) => Ok(true),
        None => Ok(false),
        _ => Err(E_CONFLICT),
    }
}

pub(in super::super::super) fn check_execution_object(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    token: &ExecutableToken,
    object: &VerifiedRuntimeObject,
) -> Result<ObjectIdentity, i64> {
    caller(epoch, actor, root, asid)?;
    let (binding, identity) = token.snapshot();
    let reference = token.reference();
    let registered = registration()?;
    let view = LIVE_VIEW.load(Ordering::Acquire);
    if ACTIVE[reference.slot()].load(Ordering::Acquire) != reference.incarnation()
        || binding.boot_epoch != epoch
        || binding.actor != (actor.id, actor.generation)
        || (binding.root, binding.asid, binding.cap) != (root, asid, registered.cap)
        || identity.manifest_digest() != registered.manifest
        || identity.manifest_digest() != object.manifest_digest()
        || identity.generation() != object.runtime_generation()
        || identity.digest() != object.object_digest()
        || identity.offset() != object.file_offset()
        || identity.bytes() != object.object_bytes()
        || binding.file_bytes != object.container_bytes()
        || view & (FENCED | REBIND | MAINTENANCE) != 0
        || FILE_BOOT_EPOCH.load(Ordering::Relaxed) != binding.boot_epoch
        || FILE_SERVICE_GENERATION.load(Ordering::Relaxed) != binding.service.1
        || live_epoch() != binding.live_view_epoch
    {
        return Err(E_STALE);
    }
    Ok(identity)
}

pub(in super::super::super) fn poll_read_execution(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    token: &ExecutableToken,
    offset: u64,
    bytes: &mut [u8],
) -> Result<bool, i64> {
    let caller = caller(epoch, actor, root, asid)?;
    let (_, identity) = token.snapshot();
    if bytes.is_empty()
        || bytes.len() > READ_BYTES
        || offset
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > identity.bytes())
    {
        return Err(E_FORMAT);
    }
    match poll(
        caller,
        Command::Read(token.reference(), offset, bytes.len()),
    )? {
        None => Ok(false),
        Some(Reply::Read(data, len)) if len == bytes.len() => {
            bytes.copy_from_slice(&data[..len]);
            Ok(true)
        }
        _ => Err(E_CONFLICT),
    }
}

fn valid_page(object_bytes: u64, offset: u64, len: usize) -> bool {
    offset.is_multiple_of(BLOCK as u64)
        && len != 0
        && len == object_bytes.saturating_sub(offset).min(BLOCK as u64) as usize
}

/// Submit one page to CPU3. The READ wire protocol and payload remain unchanged.
pub(in super::super::super) fn poll_read_execution_page(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    token: &ExecutableToken,
    offset: u64,
    bytes: &mut [u8],
) -> Result<bool, i64> {
    let caller = caller(epoch, actor, root, asid)?;
    let (_, identity) = token.snapshot();
    if !valid_page(identity.bytes(), offset, bytes.len()) {
        return Err(E_FORMAT);
    }
    match poll(
        caller,
        Command::Page(token.reference(), offset, bytes.len()),
    )? {
        None => Ok(false),
        Some(Reply::Page(len)) if len == bytes.len() => {
            // SAFETY: poll acquired the matching READY publication. CPU3 may
            // touch the staging page again only after the sole runtime producer
            // submits another request, which cannot happen during this copy.
            let page = unsafe { &*addr_of_mut!(PAGE_STAGING) };
            bytes.copy_from_slice(&page[..len]);
            Ok(true)
        }
        _ => Err(E_CONFLICT),
    }
}

pub(in super::super::super) fn poll_retain_execution_mapping(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    token: &ExecutableToken,
) -> Result<Option<ExecutionMapping>, i64> {
    match poll(
        caller(epoch, actor, root, asid)?,
        Command::Retain(token.reference()),
    )? {
        None => Ok(None),
        Some(Reply::Retain(mapping)) => Ok(Some(mapping)),
        _ => Err(E_CONFLICT),
    }
}

/// Call only after the VM owner has successfully retired this whole space.
/// Neither a caller-supplied boolean nor a claimed unmap count is accepted.
pub(in super::super::super) fn poll_release_execution_mapping(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    mapping: &mut ExecutionMapping,
) -> Result<bool, i64> {
    let reference = mapping.reference().map_err(lease_errno)?;
    match poll(
        caller(epoch, actor, root, asid)?,
        Command::Release(reference),
    )? {
        None => Ok(false),
        Some(Reply::Done) => {
            mapping.mark_released();
            Ok(true)
        }
        _ => Err(E_CONFLICT),
    }
}

pub(in super::super::super) fn poll_close_execution(
    epoch: u64,
    actor: Identity,
    root: u64,
    asid: u8,
    token: &ExecutableToken,
) -> Result<bool, i64> {
    match poll(
        caller(epoch, actor, root, asid)?,
        Command::Close(token.reference()),
    )? {
        None => Ok(false),
        Some(Reply::Done) => Ok(true),
        _ => Err(E_CONFLICT),
    }
}

fn live_binding(state: &mut ReadState, requested: Caller) -> Result<Binding, i64> {
    let registered = registration()?;
    if requested != registered.caller
        || state.epoch != requested.epoch
        || state.runtime_manifest != Some(registered.manifest)
        || !state.client.is_some_and(|stack| {
            (stack.actor, stack.root, stack.asid)
                == (requested.actor, requested.root, requested.asid)
        })
    {
        return Err(E_AUTH);
    }
    state.select_file(registered.cap, READ)?;
    state.execution_binding(registered.cap)
}

/// Runs only inside with_state on CPU3, before the FILE owner polls its queue.
/// A turn processes at most one READ receipt and enqueues at most one next READ.
pub(super) fn drive(state: &mut ReadState) {
    if PHASE.load(Ordering::Acquire) != QUEUED {
        return;
    }
    // SAFETY: QUEUED gives CPU3 sole mutable custody. The runtime reads no Mail bytes
    // while this phase is live, including during a pending durable fetch.
    let mail = unsafe { (*addr_of_mut!(MAILBOX)).assume_init_mut() };
    let result = if let Some(error) = mail.failure {
        // A failed continuation never makes its pending I/O disappear. Any
        // terminal can be retired only after retained state is cancelled;
        // cleanup consumes the terminal before that decision.
        let cleanup = live_binding(state, mail.caller).and_then(|binding| {
            if let Some(id) = mail.read_id {
                let job = state
                    .job
                    .as_ref()
                    .filter(|job| job.request_id == id)
                    .ok_or(E_STALE)?;
                let offset = word(&job.frame, REQUEST_HEADER);
                #[cfg(feature = "v0303-segmented-runtime-trial")]
                let offset = state
                    .layout
                    .logical(state.view.committed.inode, offset)
                    .ok_or(E_STALE)?;
                let len = u32::from_le_bytes(
                    job.frame[REQUEST_HEADER + 8..IO_PREFIX].try_into().unwrap(),
                ) as usize;
                if drive_read(state, binding, offset, len, &mut mail.read_id)?.is_none() {
                    return Err(EAGAIN);
                }
            }
            if state.fetching.is_some() {
                let _terminal = durable::receive_fetch().ok_or(EAGAIN)?;
                state.fetching = None;
            }
            if let Some(verifier) = mail.verifier.as_ref() {
                let pending = state.job.is_some() || state.work_credit;
                state
                    .execution
                    .cancel(verifier, binding, pending)
                    .map_err(lease_errno)?;
                mail.verifier = None;
            }
            Ok(())
        });
        match cleanup {
            Ok(()) => Err(error),
            Err(_) => Ok(None),
        }
    } else {
        drive_one(state, mail)
    };
    if let Err(error) = result
        && error != EAGAIN
        && (mail.verifier.is_some() || mail.read_id.is_some() || state.fetching.is_some())
    {
        mail.failure = Some(error);
        report(state, mail, Some(error));
        return;
    }
    let error = result
        .as_ref()
        .err()
        .copied()
        .filter(|error| *error != EAGAIN);
    match result {
        Ok(None) | Err(EAGAIN) => report(state, mail, error.or(mail.failure)),
        result => {
            mail.reply = Some(result.and_then(|reply| reply.ok_or(E_CONFLICT)));
            report(state, mail, error.or(mail.failure));
            REPORT[1].store(u64::from(READY), Ordering::Relaxed);
            // No Mail access is permitted after this ownership transfer.
            PHASE.store(READY, Ordering::Release);
        }
    }
}

fn drive_one(state: &mut ReadState, mail: &mut Mail) -> Result<Option<Reply>, i64> {
    let binding = live_binding(state, mail.caller)?;
    match mail.command {
        Command::Open(object) => {
            if state.runtime_manifest != Some(object.manifest_digest()) {
                return Err(E_AUTH);
            }
            if mail.verifier.is_none() {
                if state.job.is_some()
                    || state.fetching.is_some()
                    || state.work_credit
                    || state
                        .queue
                        .as_ref()
                        .is_none_or(|queue| queue.pending() != 0)
                {
                    return Ok(None);
                }
                let trusted = TrustedObject {
                    manifest: object.manifest_digest(),
                    generation: object.runtime_generation(),
                    digest: object.object_digest(),
                    offset: object.file_offset(),
                    bytes: object.object_bytes(),
                    container_bytes: object.container_bytes(),
                };
                mail.verifier = Some(
                    state
                        .execution
                        .acquire(binding, trusted)
                        .map_err(lease_errno)?,
                );
            }
            let verifier = mail.verifier.as_ref().ok_or(E_CONFLICT)?;
            if CANCEL.load(Ordering::Acquire) && mail.read_id.is_none() {
                if state.fetching.is_some() {
                    // A terminal fetch (including UNKNOWN) is consumed and
                    // discarded without publishing bytes.
                    let _terminal = durable::receive_fetch().ok_or(EAGAIN)?;
                    state.fetching = None;
                }
                state
                    .execution
                    .cancel(verifier, binding, false)
                    .map_err(lease_errno)?;
                mail.verifier = None;
                return Ok(Some(Reply::Done));
            }
            let cursor = match state.execution.cursor(verifier, binding) {
                Ok(cursor) => cursor,
                Err(LeaseError::Denied) => {
                    state
                        .execution
                        .cancel(verifier, binding, false)
                        .map_err(lease_errno)?;
                    mail.verifier = None;
                    return Err(E_AUTH);
                }
                Err(error) => return Err(lease_errno(error)),
            };
            if cursor.len == 0 {
                if state.fetching.is_some() {
                    return Err(E_CONFLICT);
                }
                let token = state
                    .execution
                    .finish(verifier, binding)
                    .map_err(lease_errno)?;
                let reference = token.reference();
                ACTIVE[reference.slot()].store(reference.incarnation(), Ordering::Release);
                mail.verifier = None;
                return Ok(Some(Reply::Open(token)));
            }
            let read = |state: &mut ReadState, offset: u64, len: usize, id: &mut Option<u64>| {
                let starting = id.is_none();
                let data = drive_read(state, binding, offset, len, id)?;
                if starting
                    && id.is_some()
                    && offset.is_multiple_of(BLOCK as u64)
                    && !CANCEL.load(Ordering::Acquire)
                {
                    let end = object
                        .file_offset()
                        .checked_add(object.object_bytes())
                        .ok_or(E_FORMAT)?;
                    state.prefetch_open(binding, offset, end);
                }
                Ok::<_, i64>(data)
            };
            if read(state, cursor.offset, cursor.len, &mut mail.read_id)?.is_none() {
                return Ok(None);
            }
            // The actual client ACK has retired this READ and advanced SHA.
            // Enqueue at most one successor before the owner polls its queue,
            // avoiding an artificial empty-queue sleep between receipts.
            // No second receipt can exist: CPU3 has not re-entered its owner.
            if mail.read_id.is_some() {
                return Err(E_CONFLICT);
            }
            if CANCEL.load(Ordering::Acquire) {
                if state.fetching.is_some() {
                    // The next poll drains the pending prefetch before
                    // releasing the pin. Do not admit a successor READ.
                    return Ok(None);
                }
                state
                    .execution
                    .cancel(verifier, binding, false)
                    .map_err(lease_errno)?;
                mail.verifier = None;
                return Ok(Some(Reply::Done));
            }
            let next = match state.execution.cursor(verifier, binding) {
                Ok(cursor) => cursor,
                Err(LeaseError::Denied) => {
                    state
                        .execution
                        .cancel(verifier, binding, false)
                        .map_err(lease_errno)?;
                    mail.verifier = None;
                    return Err(E_AUTH);
                }
                Err(error) => return Err(lease_errno(error)),
            };
            if next.len == 0 {
                if state.fetching.is_some() {
                    return Err(E_CONFLICT);
                }
                let token = state
                    .execution
                    .finish(verifier, binding)
                    .map_err(lease_errno)?;
                let reference = token.reference();
                ACTIVE[reference.slot()].store(reference.incarnation(), Ordering::Release);
                mail.verifier = None;
                return Ok(Some(Reply::Open(token)));
            }
            let _ = read(state, next.offset, next.len, &mut mail.read_id)?;
            Ok(None)
        }
        Command::Read(reference, offset, len) => {
            let identity = state
                .execution
                .identity_reference(reference, binding)
                .map_err(lease_errno)?;
            if offset
                .checked_add(len as u64)
                .is_none_or(|end| end > identity.bytes())
            {
                return Err(E_FORMAT);
            }
            let start = identity.offset().checked_add(offset).ok_or(E_FORMAT)?;
            #[cfg(feature = "v0303-segmented-runtime-trial")]
            {
                // Unlike aligned page/verification cursors a pread can straddle
                // two inodes. ACK each piece before exposing the single reply.
                if mail.copied >= len || len > READ_BYTES {
                    return Err(E_FORMAT);
                }
                let at = start.checked_add(mail.copied as u64).ok_or(E_FORMAT)?;
                let (_, _, count) = state.layout.locate(at, len - mail.copied).ok_or(E_FORMAT)?;
                if count != len {
                    if CANCEL.load(Ordering::Acquire) && mail.read_id.is_none() {
                        return Err(E_CONFLICT);
                    }
                    let Some(data) = drive_read(state, binding, at, count, &mut mail.read_id)?
                    else {
                        return Ok(None);
                    };
                    if CANCEL.load(Ordering::Acquire) {
                        return Err(E_CONFLICT);
                    }
                    // SAFETY: CPU3 exclusively owns the staging array until
                    // QUEUED ends. The runtime receives only completed Reply::Read.
                    let staging = unsafe { &mut *addr_of_mut!(PAGE_STAGING) };
                    staging[mail.copied..mail.copied + count].copy_from_slice(&data[..count]);
                    mail.copied += count;
                    if mail.copied < len {
                        return Ok(None);
                    }
                    let mut bytes = [0; READ_BYTES];
                    bytes[..len].copy_from_slice(&staging[..len]);
                    return Ok(Some(Reply::Read(bytes, len)));
                }
            }
            drive_read(state, binding, start, len, &mut mail.read_id)
                .map(|read| read.map(|data| Reply::Read(data, len)))
        }
        Command::Page(reference, offset, len) => {
            let identity = state
                .execution
                .identity_reference(reference, binding)
                .map_err(lease_errno)?;
            if !valid_page(identity.bytes(), offset, len)
                || mail.copied >= len
                || !mail.copied.is_multiple_of(READ_BYTES)
            {
                return Err(E_FORMAT);
            }
            // Leave a pending job in ordinary receipt custody. drive() drains
            // an outstanding durable fetch before publishing a failed reply.
            if CANCEL.load(Ordering::Acquire) && mail.read_id.is_none() {
                return Err(E_CONFLICT);
            }
            let base = identity.offset().checked_add(offset).ok_or(E_FORMAT)?;
            let count = (len - mail.copied).min(READ_BYTES);
            let Some(data) = drive_read(
                state,
                binding,
                base.checked_add(mail.copied as u64).ok_or(E_FORMAT)?,
                count,
                &mut mail.read_id,
            )?
            else {
                return Ok(None);
            };
            if mail.read_id.is_some() || state.fetching.is_some() || CANCEL.load(Ordering::Acquire)
            {
                return Err(E_CONFLICT);
            }
            // SAFETY: only CPU3 accesses the page during QUEUED. The current
            // chunk has both ACKs. No partial page is published on failure.
            let page = unsafe { &mut *addr_of_mut!(PAGE_STAGING) };
            page[mail.copied..mail.copied + count].copy_from_slice(&data[..count]);
            mail.copied += count;
            if mail.copied == len {
                return Ok(Some(Reply::Page(len)));
            }
            // Revalidate before admitting at most one successor, as in Open.
            // The mailbox command stays immutable for the runtime receipt check.
            let next = live_binding(state, mail.caller)?;
            state
                .execution
                .identity_reference(reference, next)
                .map_err(lease_errno)?;
            let _ = drive_read(
                state,
                next,
                base.checked_add(mail.copied as u64).ok_or(E_FORMAT)?,
                (len - mail.copied).min(READ_BYTES),
                &mut mail.read_id,
            )?;
            Ok(None)
        }
        Command::Retain(reference) => state
            .execution
            .retain_reference(reference, binding)
            .map(|mapping| Some(Reply::Retain(mapping)))
            .map_err(lease_errno),
        Command::Release(reference) | Command::AbandonRetain(reference) => {
            state
                .execution
                .release_reference_after_vm_retirement(reference, binding)
                .map_err(lease_errno)?;
            Ok(Some(Reply::Done))
        }
        Command::Close(reference) | Command::AbandonOpen(reference) => {
            let pending = state.fetching.is_some() || state.job.is_some() || state.work_credit;
            match state.execution.close_reference(reference, binding, pending) {
                Ok(()) => {
                    ACTIVE[reference.slot()].store(0, Ordering::Release);
                    Ok(Some(Reply::Done))
                }
                Err(LeaseError::Pending) => {
                    ACTIVE[reference.slot()].store(0, Ordering::Release);
                    Err(namespace::E_BUSY)
                }
                Err(error) => Err(lease_errno(error)),
            }
        }
    }
}

fn drive_read(
    state: &mut ReadState,
    binding: Binding,
    offset: u64,
    len: usize,
    read_id: &mut Option<u64>,
) -> Result<Option<[u8; READ_BYTES]>, i64> {
    if len == 0
        || len > READ_BYTES
        || offset
            .checked_add(len as u64)
            .is_none_or(|end| end > binding.file_bytes)
    {
        return Err(E_FORMAT);
    }
    #[cfg(feature = "v0303-segmented-runtime-trial")]
    let offset = state.select_part(binding, offset, len)?;
    if let Some(id) = *read_id {
        let job = state
            .job
            .as_ref()
            .filter(|job| job.request_id == id && job.operation == READ && job.cap == binding.cap)
            .ok_or(E_STALE)?;
        if word(&job.frame, REQUEST_HEADER) != offset
            || u32::from_le_bytes(job.frame[REQUEST_HEADER + 8..IO_PREFIX].try_into().unwrap())
                as usize
                != len
        {
            return Err(E_CONFLICT);
        }
        if job.terminal_evidence.is_none() || state.work_credit {
            return Ok(None);
        }
        if job.response_len != REPLY_HEADER + len {
            return Err(E_CONFLICT);
        }
        let mut data = [0; READ_BYTES];
        data[..len].copy_from_slice(&job.response[REPLY_HEADER..job.response_len]);
        let digest: [u8; 32] = job.response[80..112].try_into().unwrap();
        // This is the same ACK core used by the native ABI, not a forged owner
        // completion. It checks actual terminal/admission/work-credit custody.
        state.retire_volatile(id, digest)?;
        *read_id = None;
        return Ok(Some(data));
    }
    if state.job.is_some() {
        return Ok(None);
    }
    state.prepare_execution_read(binding, offset, len)?;
    let id = state.volatile_hi.checked_add(1).ok_or(E_STALE)?;
    let mut frame = [0; IO_PREFIX];
    frame[..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
    frame[4..6].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
    frame[6..8].copy_from_slice(&(REQUEST_HEADER as u16).to_le_bytes());
    frame[8..10].copy_from_slice(&READ.to_le_bytes());
    frame[12..16].copy_from_slice(&12_u32.to_le_bytes());
    frame[16..24].copy_from_slice(&id.to_le_bytes());
    frame[32..40].copy_from_slice(&offset.to_le_bytes());
    frame[40..44].copy_from_slice(&(len as u32).to_le_bytes());
    let request = Request::decode(&frame, binding.cap).map_err(errno)?;
    let stack = state.client.ok_or(E_STALE)?;
    match state.start_volatile(stack, REPLY_HEADER + len, request, &frame) {
        Err(EAGAIN) => {
            if state.job.as_ref().is_some_and(|job| job.request_id == id) {
                *read_id = Some(id);
            }
            Ok(None)
        }
        Err(error) => Err(error),
        Ok(()) => Err(E_CONFLICT),
    }
}
