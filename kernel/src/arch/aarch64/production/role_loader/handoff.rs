// A native role has one published binding per generation. The private loader
// roster holds only a Live marker. Neither the offer nor the worker borrows
// that roster, and the job carries no copy of the registration.
use super::super::{cpu, signed_business, signed_resident};
use super::{
    AbiBinding, Identity, LifecycleBinding, NativeRole, Ordering, PIE_ASID, PIE_SYSCALL_ABI,
    ROLE_COUNT, ROLES, delegated, lifecycle_placement, profile,
};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::AtomicU8;
use cyxia_kernel_core::security::syscall_v3::ABI_VERSION;

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const LIVE: u8 = 2;
const LAST_READER: u8 = LIVE + 4;

struct Published {
    state: AtomicU8,
    binding: UnsafeCell<MaybeUninit<LifecycleBinding>>,
}

// SAFETY: only WRITING accesses the cell mutably. A reader must acquire
// LIVE and exclude revocation for its entire borrow. No reference escapes.
unsafe impl Sync for Published {}

impl Published {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(EMPTY),
            binding: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn transition(&self, from: u8, to: u8) -> Option<()> {
        self.state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed)
            .ok()?;
        Some(())
    }

    fn publish(&self, binding: LifecycleBinding) -> Option<Live> {
        self.transition(EMPTY, WRITING)?;
        // SAFETY: the exclusive transition acquired any previous revocation.
        unsafe { (*self.binding.get()).write(binding) };
        self.state.store(LIVE, Ordering::Release);
        Some(Live(()))
    }

    // A peer may validate this registration during an authenticated trap.
    // Readers share immutable data. Retirement requires zero readers. Reuse of the
    // LIVE tag is harmless because the actual generation is checked *after*
    // acquisition, with the reader still holding the cell.
    fn with_live<T>(&self, inspect: impl FnOnce(&LifecycleBinding) -> T) -> Option<T> {
        self.state
            .fetch_update(Ordering::Acquire, Ordering::Relaxed, |state| {
                (LIVE..LAST_READER).contains(&state).then_some(state + 1)
            })
            .ok()?;
        // SAFETY: LIVE publishes initialized data. Neither revoke nor
        // publish can succeed until the read borrow ends.
        let value = inspect(unsafe { (*self.binding.get()).assume_init_ref() });
        self.state.fetch_sub(1, Ordering::Release);
        Some(value)
    }
}

static PUBLISHED: [Published; ROLE_COUNT] = [const { Published::new() }; ROLE_COUNT];
pub(in super::super) const HANDOFF_METADATA_BYTES: usize = core::mem::size_of_val(&PUBLISHED);

#[derive(Clone, Copy)]
pub(super) struct Live(());

// Only publish_lifecycle_registration calls this after validating the sealed
// image, the complete binding and the loader's exclusive slot ownership.
pub(super) fn publish(index: usize, binding: LifecycleBinding) -> Option<Live> {
    PUBLISHED.get(index)?.publish(binding)
}

// Only the original loader or the exclusive stopped writer may disconnect.
// Revocation excludes reads before changing any translation or reloading.
pub(super) fn revoke(index: usize) -> Option<()> {
    PUBLISHED.get(index)?.transition(LIVE, EMPTY)
}

pub(super) fn authenticate_published(
    index: usize,
    member: &NativeRole,
    root_asid: u64,
    slot: usize,
) -> Option<AbiBinding> {
    if ROLES.get(index)? != &member.role || delegated(index) {
        return None;
    }
    PUBLISHED
        .get(index)?
        .with_live(|binding| binding.authenticate_binding(*member, root_asid, slot))?
}

/// The resident owns the execution ticket separately. It must keep the role
/// stopped locally and exclude retirement until the worker returns that
/// ticket with a verified stop. A timeout cannot release ownership.
pub(in super::super) struct HandoffProof {
    member: NativeRole,
    root_asid: u64,
    epoch: u64,
    target: usize,
    index: usize,
}

/// Only the scheduler's stopped source may issue a transfer. Its placement
/// check grants no authority on the target. The worker independently checks
/// the published registration against its real CPU and assigned actor.
pub(in super::super) fn authorize_handoff(
    index: usize,
    member: &NativeRole,
    root_asid: u64,
    epoch: u64,
    target: usize,
) -> Option<HandoffProof> {
    let source = cpu::registered_slot()?;
    if source != profile::CONTROL_CPU || target == source {
        return None;
    }
    let membership = lifecycle_placement(source).ok()?;
    if !membership.admits_cpu(member.cpu_mask, source)
        || !membership.admits_cpu(member.cpu_mask, target)
        || signed_resident::role_entry_pending()
        || !signed_business::cpu0_entry_quiescent()
        || signed_business::role_route_busy(source, target)
        || authenticate_published(index, member, root_asid, source)?.native_version()
            != Some(ABI_VERSION)
    {
        return None;
    }
    let proof = HandoffProof {
        member: *member,
        root_asid,
        epoch,
        target,
        index,
    };
    proof.eligible().then_some(proof)
}

impl HandoffProof {
    pub(in super::super) fn actor(&self) -> Identity {
        self.member.actor
    }

    pub(in super::super) fn root_asid(&self) -> u64 {
        self.root_asid
    }

    pub(in super::super) fn target(&self) -> usize {
        self.target
    }

    fn eligible(&self) -> bool {
        if !signed_business::is_live_epoch(self.epoch)
            || PIE_SYSCALL_ABI[self.index].load(Ordering::Acquire) != ABI_VERSION
            || u64::from(PIE_ASID[self.index].load(Ordering::Acquire)) != self.root_asid >> 48
        {
            return false;
        }
        let layout = signed_business::layout(self.epoch);
        layout.generation == self.epoch
            && layout.business_mask & layout.healthy_mask & (1u64 << self.target) != 0
    }

    /// Match a physical grant's accounting scope before using its CPU time.
    pub(in super::super) fn authenticate_assignment(
        &self,
        epoch: u64,
        index: usize,
        actor: Identity,
    ) -> Option<AbiBinding> {
        let slot = cpu::registered_slot()?;
        if index != self.index
            || actor != self.actor()
            || epoch != self.epoch
            || slot != self.target
            || !lifecycle_placement(slot)
                .ok()?
                .admits_cpu(self.member.cpu_mask, slot)
            || !self.eligible()
        {
            return None;
        }
        authenticate_published(index, &self.member, self.root_asid, slot)
            .filter(|abi| abi.native_version() == Some(ABI_VERSION))
    }

    /// Recheck the real MPIDR, boot epoch, actor, ASID, ABI and registration
    /// on each worker entry and trap, independently of the issuing CPU.
    pub(in super::super) fn authenticate(&self, epoch: u64) -> Option<AbiBinding> {
        self.authenticate_assignment(epoch, self.index, self.actor())
    }
}
