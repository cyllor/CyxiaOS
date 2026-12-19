//! Retained finalizers for non-arena native threads and dynamic runtimes.
//! The stopped worker publishes before releasing its context loan. Recovery
//! still requires that exact loan and Dispatch to be returned and settled;
//! actual teardown runs only under the resident's prepaid Recovery turn.
use super::*;
use core::marker::PhantomData;

const OPEN: u64 = 0;
const WRITING: u64 = 1;
const REQUESTED: u64 = 2;
const DRAINED: u64 = 3;
const SETTLED: u64 = 4;
const PUBLISHED: u64 = 6;
const WORKER_RETURNED: u64 = 7;
const PUBLISHING: u64 = 8;
// Keep the exact unsettled phase when a debit fails. In particular, a failed
// publication debit must retain the earlier successful physical-drain receipt
// and must never make its non-idempotent finish eligible for another grant.
const FENCED: u64 = 1 << 63;
static GROUP_STATE: AtomicU64 = AtomicU64::new(OPEN);
static CHILD_STATE: AtomicU64 = AtomicU64::new(OPEN);
static CHILD_ID: AtomicU64 = AtomicU64::new(0);
static CHILD_EPOCH: AtomicU64 = AtomicU64::new(0);
static CHILD_CODE: AtomicU64 = AtomicU64::new(0);
static FIXED_FINALIZER: AtomicU64 = AtomicU64::new(0);
static FIXED_EPOCH: AtomicU64 = AtomicU64::new(0);
pub(super) const METADATA_BYTES: usize = 7 * core::mem::size_of::<AtomicU64>();

fn authentic(epoch: u64) -> bool { epoch != 0 && prepared(epoch) }

pub(super) fn request_owner_retirement(epoch: u64) {
    if !authentic(epoch) { fatal(BUSINESS_FAULT); }
    CUSTODY.close();
    match GROUP_STATE.compare_exchange(OPEN, REQUESTED, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => (),
        Err(state) if state & FENCED != 0
            || matches!(state, REQUESTED | DRAINED | SETTLED | WORKER_RETURNED | PUBLISHING | PUBLISHED) => (),
        _ => fatal(BUSINESS_FAULT),
    }
}

pub(in super::super::super) fn request_retirement(epoch: u64) {
    if !authentic(epoch) { fatal(BUSINESS_FAULT); }
    // Natural retirement uses this entry too (the CPU3 worker tail after the
    // root already accepted exit(0)); only request_failed_dispatch() latches
    // the conservative 125 over that accepted exit code.
    request_owner_retirement(epoch);
}

/// Publish a failed original Dispatch while its Scheduler guard is still
/// held. An already accepted Exited(code) remains the child's terminal fact;
/// the independent group error latch records the failed CPU settlement.
/// No drain or ordinary metadata borrow occurs at this handoff.
pub(in super::super::super) fn request_failed_dispatch(key: ObjectKey) {
    if !authentic(key.generation) { fatal(BUSINESS_FAULT); }
    if key != thread(GROUP_CPU, key.generation) {
        let state = CHILD_STATE.load(Ordering::Acquire);
        let same = CHILD_ID.load(Ordering::Acquire) == key.id
            && CHILD_EPOCH.load(Ordering::Acquire) == key.generation;
        if state == OPEN || state == PUBLISHED && !same {
            retire_child(key, 125);
        } else if state != WRITING && (!same || !matches!(state, REQUESTED | DRAINED | SETTLED | PUBLISHED)) {
            fatal(BUSINESS_FAULT);
        }
        // WRITING is retained, never replaced by an inferred failed result.
        // Recovery will wait until its original publisher completes the tuple.
    }
    // Only a rejected original Dispatch becomes the executor-level 125
    // conservative close; a natural CPU3 retirement tail must preserve the
    // root's accepted exit code.
    super::super::linux_process::retain_arena_exit_error(125);
    request_retirement(key.generation);
}

pub(in super::super::super) fn retirement_requested(epoch: u64) -> bool {
    authentic(epoch) && GROUP_STATE.load(Ordering::Acquire) != OPEN
}
pub(in super::super::super) fn retirement_settled(epoch: u64) -> bool {
    authentic(epoch) && matches!(GROUP_STATE.load(Ordering::Acquire) & !FENCED,
        SETTLED | WORKER_RETURNED | PUBLISHING | PUBLISHED)
}

pub(super) fn retirement_published(epoch: u64) -> bool {
    authentic(epoch) && GROUP_STATE.load(Ordering::Acquire) == PUBLISHED
}

/// The sole original worker calls this after its fixed root has been proved
/// retired, its local Context cleared and its D01 removal confirmed. This is
/// only that worker-tail acknowledgement; the paid backend still checks all
/// retained VM/root/FD/continuation obligations before publishing anything.
pub(super) fn acknowledge_worker_tail(epoch: u64) {
    if cpu::registered_slot() != Some(GROUP_CPU) || !authentic(epoch) { fatal(BUSINESS_FAULT); }
    match GROUP_STATE.compare_exchange(SETTLED, WORKER_RETURNED, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) | Err(WORKER_RETURNED | PUBLISHING | PUBLISHED) => (),
        Err(state) if state & FENCED != 0 && retirement_settled(epoch) => (),
        _ => fatal(BUSINESS_FAULT),
    }
}
pub(in super::super::super) fn recovery_pending(epoch: u64) -> bool {
    authentic(epoch) && GROUP_STATE.load(Ordering::Acquire) & FENCED == 0
        && (matches!(GROUP_STATE.load(Ordering::Acquire), REQUESTED | DRAINED | WORKER_RETURNED)
            || matches!(CHILD_STATE.load(Ordering::Acquire), REQUESTED | DRAINED | SETTLED))
}

/// Single producer is the exact child's stopped worker. The separate writing
/// state prevents Recovery or a closing parent from observing half a request.
pub(in super::super::super) fn retire_child(key: ObjectKey, code: i32) {
    if !authentic(key.generation) { fatal(BUSINESS_FAULT); }
    let state = CHILD_STATE.load(Ordering::Acquire);
    if state == PUBLISHED && CHILD_ID.load(Ordering::Acquire) == key.id
        && CHILD_EPOCH.load(Ordering::Acquire) == key.generation {
        if CHILD_CODE.load(Ordering::Acquire) as i32 != code { fatal(BUSINESS_FAULT); }
        return; // late worker acknowledgement of this exact completed request
    }
    if !owns(key) || key == thread(GROUP_CPU, key.generation) { fatal(BUSINESS_FAULT); }
    let available = if state == PUBLISHED { PUBLISHED } else { OPEN };
    match CHILD_STATE.compare_exchange(available, WRITING, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            CHILD_ID.store(key.id, Ordering::Relaxed);
            CHILD_EPOCH.store(key.generation, Ordering::Relaxed);
            CHILD_CODE.store(code as u64, Ordering::Relaxed);
            CHILD_STATE.store(REQUESTED, Ordering::Release);
        }
        Err(WRITING) => (),
        Err(REQUESTED | DRAINED | SETTLED) => {
            if CHILD_ID.load(Ordering::Acquire) != key.id
                || CHILD_EPOCH.load(Ordering::Acquire) != key.generation
                || CHILD_CODE.load(Ordering::Acquire) as i32 != code
            { fatal(BUSINESS_FAULT); }
        }
        _ => fatal(BUSINESS_FAULT),
    }
}

pub(super) fn child_closing(key: ObjectKey) -> bool {
    let state = CHILD_STATE.load(Ordering::Acquire);
    state == WRITING || state != OPEN && CHILD_ID.load(Ordering::Acquire) == key.id
        && CHILD_EPOCH.load(Ordering::Acquire) == key.generation
}

// This scope is deliberately narrower than VM or execution authority. It
// names the one old fixed child root, while the registered parent is active,
// and exists only after loan/dispatch proof under Group metadata. No caller
// can use it to enter EL0. Registered VM roots never consume this exception.
struct FixedFinalizer { _local: PhantomData<*mut ()> }
impl FixedFinalizer {
    fn enter(child: Space) -> Result<Self, SvcError> {
        let epoch = child.actor.generation;
        if cpu::registered_slot() != Some(0) || !authentic(epoch)
            || CUSTODY.outstanding() & 2 != 0
            || owner_context::authorize(actor(epoch)).is_err()
        { return Err(SvcError::Unauthorized); }
        if let Some(root) = child.tables {
            if root.fixed().is_none_or(|root| !root.bound_to(
                child.backing, child.actor, GROUP_CPU, CHILD_ASID))
                || child.backing != addr_of_mut!(CHILD_BACKING)
            { return Err(SvcError::Stale); }
        }
        if FIXED_FINALIZER.load(Ordering::Acquire) != 0 { return Err(SvcError::Busy); }
        FIXED_EPOCH.store(epoch, Ordering::Relaxed);
        FIXED_FINALIZER.store(child.actor.id, Ordering::Release);
        Ok(Self { _local: PhantomData })
    }
}
impl Drop for FixedFinalizer {
    fn drop(&mut self) { FIXED_FINALIZER.store(0, Ordering::Release); }
}

pub(in super::super::super) fn fixed_child_finalizer(
    identity: Identity, storage: *mut Backing, slot: usize, asid: u8,
) -> bool {
    cpu::registered_slot() == Some(0) && identity.id != 0 && authentic(identity.generation)
        && FIXED_FINALIZER.load(Ordering::Acquire) == identity.id
        && FIXED_EPOCH.load(Ordering::Acquire) == identity.generation
        && storage == addr_of_mut!(CHILD_BACKING) && slot == GROUP_CPU && asid == CHILD_ASID
        && owner_context::authorize(actor(identity.generation)).is_ok()
}

/// At most one guarded backend step. The caller's ready proof closes all
/// group gates for shutdown; child-only cleanup checks its exact dispatch
/// and loan without stopping the unrelated parent or the fixed CPU3 worker.
pub(in super::super::super) fn recover_retirement(
    epoch: u64, deadline: u64, ready: &mut dyn FnMut() -> Result<bool, SvcError>,
) -> Result<bool, SvcError> {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) { return Err(SvcError::Unauthorized); }
    if !recovery_pending(epoch) { return Ok(false); }
    let token = owner_context::registration(actor(epoch))?;
    let _active = owner_context::activate(token)?;
    access(|group| {
        if now_ns() >= deadline { return Err(SvcError::Busy); }
        let child_state = CHILD_STATE.load(Ordering::Acquire);
        if child_state == WRITING { return Ok(false); }
        if child_state == SETTLED {
            // The physical finalizer already has its successful debit. This
            // bounded publication may wait for metadata without repeating it.
            group.runtime_legacy_publish_retirement();
            CHILD_STATE.store(PUBLISHED, Ordering::Release);
            return Ok(false);
        }
        if GROUP_STATE.load(Ordering::Acquire) == WORKER_RETURNED {
            // Physical completion and the local Context return are separate
            // obligations. Recheck the real stopped gates/loans and retained
            // backend effects under this new, prepaid publication turn.
            if !CUSTODY.closed() || CUSTODY.outstanding() != 0 || !ready()? {
                return Ok(false);
            }
            if !group.runtime_legacy_effects_retired() { return Err(SvcError::Stale); }
            GROUP_STATE.compare_exchange(WORKER_RETURNED, PUBLISHING, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| SvcError::Stale)?;
            // PUBLISHING cannot be retried. A failed/faulted finish or debit
            // retains this phase without issuing a completed tombstone.
            // Verify the stopped dynamic owner and the Linux registration/VM
            // obligations before any terminal store. The retained finalizer
            // must not publish the child terminal, native state 4 or the
            // application retirement observation while a dynamic
            // responsibility is still unfulfilled; fail-stop keeps the
            // original request keys and the independent Recovery supply.
            group.finish_linux_retirement();
            group.runtime_legacy_publish_retirement();
            return Ok(true);
        }
        let child = child_state == REQUESTED;
        let shutting_down = GROUP_STATE.load(Ordering::Acquire) == REQUESTED;
        if !child && !shutting_down { return Ok(false); }
        if shutting_down && (!CUSTODY.closed() || CUSTODY.outstanding() != 0 || !ready()?) {
            return Ok(false);
        }
        if CUSTODY.outstanding() & 2 != 0 { return Ok(false); }
        let child_key = group.child_key();
        if try_scheduler(|scheduler| (0..TRACKED_CPUS).all(|slot|
            scheduler.active(slot).is_none_or(|dispatch| dispatch.thread != child_key))) != Some(true)
        { return Ok(false); }
        let (identity, code) = if child {
            let identity = Identity { id: CHILD_ID.load(Ordering::Acquire),
                generation: CHILD_EPOCH.load(Ordering::Acquire) };
            if identity != group.child.actor { return Err(SvcError::Stale); }
            (identity, CHILD_CODE.load(Ordering::Acquire) as i32)
        } else { (group.owner.actor, Errno::Stale as i32) };
        group.runtime_legacy_begin_retirement(!child, identity, code)?;
        let _fixed = FixedFinalizer::enter(group.child)?;
        group.runtime_select(0, 0);
        if group.runtime_legacy_retirement_step(deadline)? {
            let state = if child { &CHILD_STATE } else { &GROUP_STATE };
            state.compare_exchange(REQUESTED, DRAINED, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| SvcError::Stale)?;
            Ok(true)
        } else { Ok(false) }
    }).unwrap_or(Err(SvcError::Busy))
}

pub(in super::super::super) fn complete_retirement(epoch: u64) {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) { fatal(BUSINESS_FAULT); }
    if CHILD_STATE.compare_exchange(DRAINED, SETTLED, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        return;
    }
    let (before, after) = match GROUP_STATE.load(Ordering::Acquire) {
        DRAINED => (DRAINED, SETTLED),
        PUBLISHING => (PUBLISHING, PUBLISHED),
        _ => fatal(BUSINESS_FAULT),
    };
    GROUP_STATE.compare_exchange(before, after, Ordering::AcqRel, Ordering::Acquire)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

pub(in super::super::super) fn retirement_settlement_failed(epoch: u64) {
    if cpu::registered_slot() != Some(0) || !authentic(epoch) { fatal(BUSINESS_FAULT); }
    GROUP_STATE.fetch_or(FENCED, Ordering::AcqRel);
    CUSTODY.close();
}

pub(in super::super::super) fn root_retirement_complete(task: ObjectKey) -> bool {
    if task != thread(GROUP_CPU, task.generation) || !retirement_settled(task.generation)
        || !CUSTODY.closed() || CUSTODY.outstanding() != 0 { return false; }
    let Ok(token) = owner_context::registration(actor(task.generation)) else { return false; };
    let Ok(_active) = owner_context::activate(token) else { return false; };
    finish(|group| group.runtime_legacy_effects_retired())
}
