//! Anonymous mappings and an explicitly registered owned page set. The same
//! native foreground owns the TTBR0, VA ranges, side-effect keys and exact
//! FrameMeta handles. The RAM alias is disconnected before any EL0 mapping.
use super::super::super::frames::with_business_ledger;
use super::*;
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LOCK_TICKET_PAGE_BYTES;
use cyxia_kernel_core::frame_meta_v0199::{Handle, Ledger, Owner, Reference};
use cyxia_kernel_core::security::linux_vm::{self, Permissions, Protection};
use cyxia_kernel_core::security::memory::browser_layout::{BrowserLayout, Purpose};
use cyxia_kernel_core::security::memory::mapped_backing::{Kind as BackingKind, MappingLease};
use cyxia_kernel_core::security::memory::process_owner::{ExecutionSet, OwnerBinding};
use cyxia_kernel_core::security::memory::table_budget::{SubjectLimit, TableBudget};
use cyxia_kernel_core::security::memory::transitions::{
    BBM_TRANSITION_PAGE_BYTES, METADATA_BATCH_MAX, TransitionKey, TransitionPage, TransitionRequest,
};
use cyxia_kernel_core::security::memory::virtual_ranges::{
    PageEntry, SparsePages, VirtualReservation, first_fit,
};
use cyxia_kernel_core::security::memory::vm_budget::{
    Limits as VmLimits, Usage as VmUsage, VmBudget,
};
use cyxia_kernel_core::security::memory::vm_capacity::{
    BoundVmCapacity, DeploymentProfile, HardwareCapabilities, ImplementationLimits,
};
use cyxia_kernel_core::security::startup_catalog_v0199::PAGE_TABLE_PAGES_PER_GROUP;
use zeroize::Zeroize;

#[path = "task_vm/backing.rs"]
mod backing;
#[cfg(feature = "v0303-native-fork-vm-trial")]
#[path = "task_vm/fork.rs"]
mod fork;
#[cfg(feature = "v0303-native-owner-trial")]
#[path = "task_vm/jit.rs"]
pub(in super::super) mod jit;
#[cfg(feature = "v0303-linux-vm-trial")]
#[path = "task_vm/linux.rs"]
pub(super) mod linux;
#[path = "task_vm/protect.rs"]
mod protect;
#[path = "task_vm/tables.rs"]
mod tables;
use crate::machine::table_window::Entry;

pub(super) const MAX_PAGES: usize = 8;
const CAPACITY_PROFILE: DeploymentProfile = if cfg!(feature = "v0303-browser-capacity-trial") {
    DeploymentProfile::browser_capacity_trial_v2()
} else {
    DeploymentProfile::bounded_trial_v1()
};
/// Aggregate resident responsibilities are independent of one BBM batch.
pub(super) const SPARSE_PAGE_SLOTS: usize = CAPACITY_PROFILE.sparse_pages as usize;
const TABLE_PATH_SLOTS: usize = if cfg!(feature = "v0303-browser-capacity-trial") { 118 } else { 16 };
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
const VM_EXECUTION_CPUS: usize = 4;
// Internal bounded owner-storage profile, including all preallocated slots.
const VM_METADATA_LIMIT_BYTES: u64 = CAPACITY_PROFILE.vm.metadata_bytes;
#[cfg(feature = "v0303-linux-process-trial")]
const CONTINUATION_BYTES: u64 =
    core::mem::size_of::<super::linux_process::Process>() as u64 + unmap_diagnostic::BYTES as u64;
#[cfg(not(feature = "v0303-linux-process-trial"))]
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
    core::mem::size_of::<Backing>() - IMAGE_BYTES - ROLE_STACK_BYTES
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

#[derive(Clone, Copy, Default)]
struct PageState {
    reserved: Option<Frame>,
    reserved_committed: bool,
    mapping: Option<Mapping>,
    retirement_pin: bool,
    // Completed cleanup phases survive Busy from external Share/Pin/DMA or
    // quarantine zeroing. A continuation never decrements a reference twice.
    cleanup_stage: u8,
}

type PageStates = SparsePages<PageState, SPARSE_PAGE_SLOTS>;
const PAGE_STATE_BYTES: u64 = core::mem::size_of::<PageStates>() as u64;
// Preinitialized in the registered kernel arena. Never construct or move the
// expanded page array on an EL1 stack. The one existing VM owner claims the
// storage once before publication; no second allocator or frame ledger exists.
#[unsafe(link_section = ".bss.sec_n")]
static mut PAGE_STATES: core::mem::MaybeUninit<PageStates> = core::mem::MaybeUninit::uninit();
static PAGE_STATES_CLAIMED: AtomicBool = AtomicBool::new(false);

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
        for index in 0..N { rows.add(index).write(None); }
        storage.assume_init_mut()
    }
}

fn claim_page_states() -> Result<&'static mut PageStates, Errno> {
    if PAGE_STATES_CLAIMED.swap(true, Ordering::AcqRel) {
        return Err(Errno::Conflict);
    }
    // SAFETY: the claim is never reset, including on failed boot preparation.
    // Only this owner receives a mutable reference to the static metadata.
    Ok(initialize_sparse(unsafe { &mut *addr_of_mut!(PAGE_STATES) }))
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

pub(super) struct Vm {
    #[cfg(feature = "v0303-native-fork-vm-trial")]
    fork: Option<&'static mut fork::Snapshot>,
    base: u64,
    region: placement::AnonymousRegion,
    owner: Owner,
    owner_binding: OwnerBinding,
    execution: ExecutionSet<VM_EXECUTION_CPUS>,
    fence_sequence: u64,
    #[cfg(feature = "v0303-native-owner-trial")]
    execution_stop: Option<u64>,
    tables: tables::Tables,
    table_budget: TableBudget<2>,
    budget: VmBudget,
    capacity: BoundVmCapacity,
    quota: usize,
    page_count: usize,
    owned: [Option<Frame>; MAX_PAGES],
    owned_mapped: bool,
    regions: [Option<Region>; REGION_SLOTS],
    // None preserves native RW anonymous behavior. Only the explicit Linux
    // candidate installs a bounded permission interval map in an enrolled slot.
    permissions: [Option<Permissions<MAX_PAGES>>; REGION_SLOTS],
    backings: backing::NativeBackings,
    backing_leases: [Option<MappingLease>; REGION_SLOTS],
    mapping_authority: u64,
    next_backing_object: u64,
    states: &'static mut PageStates,
    receipts: [Option<Receipt>; RECEIPTS],
    used: usize,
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
    retired: bool,
}
const _: () =
    assert!(core::mem::size_of::<Vm>() as u64 + PAGE_STATE_BYTES + CONTINUATION_BYTES + FORK_METADATA_BYTES <= VM_METADATA_LIMIT_BYTES);
/// All fixed VM storage, including unused sparse/fork slots and continuations.
/// The boot's KernelMetadata aggregate must include this exact charge.
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<Vm>()
    + PAGE_STATE_BYTES as usize + CONTINUATION_BYTES as usize + FORK_METADATA_BYTES as usize;
// Build identity/size observation only; none of these fields allocate pages,
// grant capacity, establish timings or qualify a browser workflow.
#[used]
#[unsafe(export_name = "V0303_VM_CAPACITY_REPORT")]
static CAPACITY_REPORT: [u64; 13] = [
    0x4359_5856_4d43_4150, CAPACITY_PROFILE.revision as u64,
    MAX_PAGES as u64, SPARSE_PAGE_SLOTS as u64, REGION_SLOTS as u64,
    RECEIPTS as u64, CAPACITY_PROFILE.completion_receipts as u64,
    core::mem::size_of::<Vm>() as u64, PAGE_STATE_BYTES,
    CONTINUATION_BYTES, VM_METADATA_LIMIT_BYTES, TABLE_PATH_SLOTS as u64, FORK_METADATA_BYTES,
];

// One fixed observation for the first Linux munmap in the signed process trial.
// Retain its most expensive returned turn, even if later syscalls pass. It is
// included in the existing metadata charge, never used for admission, ACKs,
// progress, settlement or a guest verdict. The ordinary build has no trace.
#[cfg(feature = "v0303-linux-process-trial")]
mod unmap_diagnostic {
    use super::*;
    use core::sync::atomic::compiler_fence;

    const WORDS: usize = 40;
    pub(super) const BYTES: usize = WORDS * core::mem::size_of::<AtomicU64>();
    const _: () = assert!(BYTES == 320 && VM_EXECUTION_CPUS == 4);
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
            if vm.retiring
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
            let binding = vm.owner_binding;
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
                vm.execution.seen_mask(),
                vm.execution.pending_mask(),
            ];
            turn.words[..16].copy_from_slice(&header);
            turn.words[16..20].copy_from_slice(&vm.execution.generations());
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
            turn.words[26] = vm.execution.pending_mask();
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

impl Vm {
    #[cfg(not(feature = "v0303-browser-capacity-trial"))]
    pub(super) fn prepare(
        space: Space,
        grant: Grant,
        authority_generation: u64,
    ) -> Result<Self, Errno> {
        let mut storage = core::mem::MaybeUninit::uninit();
        Self::prepare_in_place(&mut storage, space, grant, authority_generation)?;
        // SAFETY: prepare_in_place initialized every field before returning Ok.
        Ok(unsafe { storage.assume_init() })
    }

    /// Prepare directly in the already charged owner storage. The expanded
    /// representation cannot travel through value-returning stack temporaries.
    pub(super) fn prepare_in_place(
        storage: &mut core::mem::MaybeUninit<Self>,
        space: Space,
        grant: Grant,
        authority_generation: u64,
    ) -> Result<&mut Self, Errno> {
        if authority_generation == 0 {
            return Err(Errno::Stale);
        }
        let states = claim_page_states()?;
        let region = space.layout.anonymous.ok_or(Errno::Auth)?;
        let trial = region.geometry() == placement::AnonymousGeometry::BrowserTrial256GiBV1;
        if trial && !cfg!(feature = "v0303-browser-vm-trial") {
            return Err(Errno::Auth);
        }
        let base = region.base();
        let page_count = usize::from(grant.owned_pages);
        let owner_binding = managed(owner_context::binding(space))?;
        let owner = owner_binding.frames();
        let execution = managed(ExecutionSet::new(owner_binding))?;
        let group = grant.group(space.actor.generation);
        let table_budget = managed(TableBudget::new(
            Identity {
                id: group.id,
                generation: group.generation,
            },
            PAGE_TABLE_PAGES_PER_GROUP,
            [
                SubjectLimit {
                    subject: space.actor,
                    limit: PAGE_TABLE_PAGES_PER_GROUP - FIXED_TABLE_PAGES_PER_SUBJECT,
                    fixed: FIXED_TABLE_PAGES_PER_SUBJECT,
                },
                SubjectLimit {
                    subject: Identity {
                        id: CHILD_ID,
                        generation: space.actor.generation,
                    },
                    limit: FIXED_TABLE_PAGES_PER_SUBJECT,
                    fixed: FIXED_TABLE_PAGES_PER_SUBJECT,
                },
            ],
        ))?;
        let account = managed(table_budget.account(space.actor))?;
        let limits = VmLimits {
            virtual_pages: if trial {
                region.pages()
            } else {
                u64::from(grant.vm_pages)
            },
            // The old anonymous and owned grants remain the only data supply.
            committed_pages: u64::from(grant.vm_pages) + u64::from(grant.owned_pages),
            page_table_pages: u64::from(PAGE_TABLE_PAGES_PER_GROUP - FIXED_TABLE_PAGES_PER_SUBJECT),
            metadata_bytes: VM_METADATA_LIMIT_BYTES,
        };
        let mut profile = CAPACITY_PROFILE;
        profile.vm = limits;
        profile.required_reservation_bytes = limits.virtual_pages * PAGE as u64;
        let capacity = managed(BoundVmCapacity::bind(
            HardwareCapabilities {
                // This native root uses the REF-A53 39-bit VA geometry.
                user_va_bits: 39,
                page_bytes: PAGE as u64,
                pool_pages: managed(super::super::super::frames::business_pool_capacity())?,
            },
            ImplementationLimits {
                vm: CAPACITY_PROFILE.vm,
                region_slots: REGION_SLOTS as u16,
                sparse_pages: SPARSE_PAGE_SLOTS as u16,
                receipt_slots: RECEIPTS as u16,
                transition_pages: MAX_PAGES as u16,
                backing_objects: backing::MAX_BACKINGS as u16,
                mapping_references: backing::MAX_BACKING_MAPPINGS as u16,
            },
            profile,
            METADATA_BYTES as u64,
        ))?;
        let budget = managed(VmBudget::new(space.actor, capacity.vm_limits()))?;
        managed(budget.check(
            space.actor,
            VmUsage {
                committed_pages: page_count as u64,
                page_table_pages: u64::from(FIXED_TABLE_PAGES_PER_SUBJECT),
                metadata_bytes: METADATA_BYTES as u64,
                ..VmUsage::ZERO
            },
        ))?;
        let (owned, tables) = managed(with_business_ledger(|ledger| {
            // Reuse this canonical borrow for the permanent root proofs and
            // ordinary allocations; a nested static-ledger gate is forbidden.
            let tables = tables::Tables::prepare(
                space,
                owner_binding,
                region,
                &table_budget,
                account,
                ledger,
            )?;
            let frames = ledger
                .reserve_batch::<MAX_PAGES>(page_count, owner)?
                .map(|handle| handle.map(|h| frame_for(ledger, h)));
            for frame in frames.iter().flatten().copied() {
                if let Err(error) = commit_frame(ledger, frame) {
                    // None of these frames was published to a runnable root.
                    // Retain every handle through quarantine and clean proof.
                    for reserved in frames.iter().flatten().copied() {
                        reclaim(ledger, reserved).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    return Err(error);
                }
            }
            Ok((frames, tables))
        }))?;
        // No fallible operation follows allocation of the owned frames. Each
        // field is written at its final address before a Vm reference exists.
        // Write array elements separately: a whole-array temporary would put
        // the expanded regions/permissions/receipts back on the EL1 stack.
        unsafe fn empty_slots<T, const N: usize>(slots: *mut [Option<T>; N]) {
            for index in 0..N {
                // SAFETY: the caller supplies the exclusive, aligned field
                // storage of N slots; no old value is read or dropped.
                unsafe { slots.cast::<Option<T>>().add(index).write(None) };
            }
        }
        let destination = storage.as_mut_ptr();
        // SAFETY: storage is exclusively borrowed MaybeUninit<Vm>. Raw field
        // projections do not form references to an uninitialized Vm. All
        // fields, including feature-selected fields, are initialized below.
        unsafe {
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            addr_of_mut!((*destination).fork).write(None);
            addr_of_mut!((*destination).base).write(base);
            addr_of_mut!((*destination).region).write(region);
            addr_of_mut!((*destination).owner).write(owner);
            addr_of_mut!((*destination).owner_binding).write(owner_binding);
            addr_of_mut!((*destination).execution).write(execution);
            addr_of_mut!((*destination).fence_sequence).write(0);
            #[cfg(feature = "v0303-native-owner-trial")]
            addr_of_mut!((*destination).execution_stop).write(None);
            addr_of_mut!((*destination).tables).write(tables);
            addr_of_mut!((*destination).table_budget).write(table_budget);
            addr_of_mut!((*destination).budget).write(budget);
            addr_of_mut!((*destination).capacity).write(capacity);
            addr_of_mut!((*destination).quota).write(usize::from(grant.vm_pages));
            addr_of_mut!((*destination).page_count).write(page_count);
            addr_of_mut!((*destination).owned).write(owned);
            addr_of_mut!((*destination).owned_mapped).write(false);
            empty_slots(addr_of_mut!((*destination).regions));
            empty_slots(addr_of_mut!((*destination).permissions));
            addr_of_mut!((*destination).backings).write(backing::NativeBackings::new());
            empty_slots(addr_of_mut!((*destination).backing_leases));
            addr_of_mut!((*destination).mapping_authority).write(authority_generation);
            addr_of_mut!((*destination).next_backing_object).write(1);
            addr_of_mut!((*destination).states).write(states);
            empty_slots(addr_of_mut!((*destination).receipts));
            addr_of_mut!((*destination).used).write(0);
            addr_of_mut!((*destination).pending_unmap).write(None);
            addr_of_mut!((*destination).pending_protect).write(None);
            #[cfg(feature = "v0303-group-parallel-trial")]
            addr_of_mut!((*destination).pending_vm_stop).write(None);
            #[cfg(feature = "v0303-native-owner-trial")]
            addr_of_mut!((*destination).jit).write(jit::State::new());
            addr_of_mut!((*destination).retiring).write(false);
            addr_of_mut!((*destination).retirement_key).write(None);
            addr_of_mut!((*destination).retirement_invalidated).write(false);
            empty_slots(addr_of_mut!((*destination).retirement_batch));
            addr_of_mut!((*destination).retired).write(false);
            Ok(storage.assume_init_mut())
        }
    }

    pub(super) fn possesses(&self, slot: u32) -> bool {
        self.slot(slot)
            .is_some_and(|index| self.regions[index].is_some())
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.region.contains(address)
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
        if let Some(receipt) = self.receipts[..self.used]
            .iter()
            .flatten()
            .find(|r| r.id == id)
        {
            return if receipt.operation == operation {
                receipt.error.map_or(Ok(Some(receipt.region)), Err)
            } else {
                Err(Errno::Conflict)
            };
        }
        if self.used == RECEIPTS {
            return Err(Errno::Capacity);
        }
        match operation {
            Operation::Unmap { .. } | Operation::Linux(linux_vm::Call::Munmap { .. }) => {
                managed(self.capacity.check_completion_receipt(self.used))?
            }
            _ => managed(self.capacity.check_ordinary_receipt(self.used))?,
        }
        if self.used != 0 && id < self.receipts[self.used - 1].unwrap().id {
            return Err(Errno::Stale);
        }
        Ok(None)
    }

    fn record(&mut self, id: u64, operation: Operation, region: usize) {
        self.receipts[self.used] = Some(Receipt {
            id,
            operation,
            region,
            error: None,
        });
        self.used += 1;
    }

    fn active_pages(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(Region::active_pages)
            .sum()
    }

    fn subject(&self) -> Identity {
        self.owner_binding.subject()
    }

    fn asid(&self) -> u8 {
        self.owner_binding.asid() as u8
    }

    fn live(&self) -> bool {
        owner_context::authorize(self.subject())
            .is_ok_and(|(binding, _, epoch)| binding == self.owner_binding && is_live_epoch(epoch))
    }

    pub(super) fn observe_enter(&mut self, cpu: usize, generation: u64) -> Result<(), SvcError> {
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if owner_context::current()?.0.subject() != self.subject() {
            return self.fork_observe_enter(cpu, generation);
        }
        if self.retiring || self.retired || !self.live() {
            return Err(SvcError::Unauthorized);
        }
        if self.pending_unmap.is_some() || self.pending_protect.is_some() {
            return Err(SvcError::Busy);
        }
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.pending_vm_stop.is_some() {
            return Err(SvcError::Busy);
        }
        let (binding, current, current_generation) = owner_context::authorize(self.subject())?;
        if binding != self.owner_binding || current != cpu || current_generation != generation {
            return Err(SvcError::Unauthorized);
        }
        self.execution.enter(binding, cpu, generation)?;
        #[cfg(feature = "v0303-native-owner-trial")]
        if let Err(error) = stop_requests::enter(binding, generation) {
            // No root was installed; reverse only this unpublished entry.
            self.execution.stopped(binding, cpu, generation)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn observe_stopped(&mut self, cpu: usize, generation: u64) -> Result<(), SvcError> {
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if owner_context::current()?.0.subject() != self.subject() {
            return self.fork_observe_stopped(cpu, generation);
        }
        let (binding, current, current_generation) = owner_context::authorize(self.subject())?;
        if binding != self.owner_binding || current != cpu || current_generation != generation {
            return Err(SvcError::Unauthorized);
        }
        self.execution.stopped(binding, cpu, generation)
    }

    fn acknowledge_targets(
        &mut self,
        request_id: u64,
        tickets: &[Option<TransitionKey>; MAX_PAGES],
    ) -> Result<(), Errno> {
        let generations = self.execution.generations();
        managed(tlb_requests::start(
            self.owner_binding,
            request_id,
            generations,
        ))?;
        tlb_requests::service_current();
        let completed = managed(tlb_requests::completed(
            self.owner_binding,
            request_id,
            generations,
        ))? & self.execution.pending_mask();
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
                self.execution.ack(request_id, cpu, generation)?;
            }
            Ok(())
        }))
    }

    fn begin_execution_fence(&mut self) -> Result<(u64, [u64; VM_EXECUTION_CPUS]), SvcError> {
        #[cfg(feature = "v0303-native-owner-trial")]
        if let Some(key) = self.execution_stop {
            if self.execution.stopping_request() == Some(key) {
                return self.begin_stopped_execution_fence(key);
            }
        }
        // User receipt ids may be u64::MAX. They cannot exhaust or choose the
        // internal TLB/retirement generation, nor authorize an old CPU ACK.
        let key = self
            .fence_sequence
            .checked_add(1)
            .ok_or(SvcError::Capacity)?;
        let targets = self.execution.freeze(key)?;
        self.fence_sequence = key;
        Ok((key, targets))
    }

    fn finish_execution_fence(&mut self, key: u64) -> Result<(), SvcError> {
        // Release the acknowledged mailbox set while root entry is still
        // frozen. A later key cannot inherit a previous target's ACK.
        tlb_requests::finish(self.owner_binding, key)?;
        self.execution
            .finish(key)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.retirement_key == Some(key)
            || (!self.retiring && !self.jit_requires_retirement())
        {
            // Native entry remains closed until every BBM/publication phase
            // and descriptor settlement finished under the original stop.
            // Refused JIT completion transfers it to the final VM retirement
            // fence; ending an intermediate fence cannot reopen native entry.
            if let Some(stop) = self.execution_stop.take() {
                stop_requests::finish(self.owner_binding, stop)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
        }
        Ok(())
    }

    fn cancel_unpublished_execution_fence(&mut self, key: u64) -> Result<(), SvcError> {
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.execution_stop.is_some() {
            return self.cancel_stopped_execution_fence(key);
        }
        self.execution.cancel_unpublished(key)
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn execution_stop_key(&self) -> Option<u64> { self.execution_stop }

    /// Group dispatch retains its original syscall/fault while this collects
    /// target-written stop receipts. A notification or Busy is never a stop.
    #[cfg(feature = "v0303-native-owner-trial")]
    pub(super) fn mutation_stop(&mut self) -> Result<bool, Errno> {
        #[cfg(feature = "v0303-group-parallel-trial")]
        if self.pending_vm_stop.is_some() {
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
        let Some(key) = self.execution_stop else { return Ok(()); };
        if self.pending_unmap.is_some() || self.pending_protect.is_some()
            || self.execution.frozen_request().is_some() || self.retiring
            || self.jit_requires_retirement() {
            return Err(Errno::Again);
        }
        managed(self.cancel_execution_stop(key))
    }

    /// An accepted stop owns its original key even when notification fails.
    /// Consumers inspect execution_stop_key on error and retain the request.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn begin_execution_stop(&mut self) -> Result<(u64, bool), SvcError> {
        let key = if let Some(key) = self.execution_stop { key } else {
            let key = self.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?;
            self.execution.request_stop(key)?;
            self.fence_sequence = key;
            self.execution_stop = Some(key);
            key
        };
        Ok((key, self.poll_execution_stop(key)?))
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn poll_execution_stop(&mut self, key: u64) -> Result<bool, SvcError> {
        if self.execution_stop != Some(key) || self.execution.stopping_request() != Some(key) {
            return Err(SvcError::Stale);
        }
        let generations = self.execution.generations();
        match stop_requests::start(self.owner_binding, key, generations) {
            Ok(()) | Err(SvcError::Busy) => (), // failed SGI delivery retains the original request
            Err(error) => return Err(error),
        }
        stop_requests::service_current();
        let completed = stop_requests::completed(self.owner_binding, key, generations)?;
        let pending = self.execution.stop_pending_mask();
        for (cpu, generation) in generations.into_iter().enumerate() {
            if completed & pending & (1u64 << cpu) != 0 {
                self.execution.acknowledge_stop(key, cpu, generation)?;
            }
        }
        Ok(self.execution.stop_pending_mask() == 0
            && completed == self.execution.seen_mask())
    }

    /// Transfer stop custody to the architectural fence without opening the
    /// native entry gate. The mailbox is released only at final fence finish.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn begin_stopped_execution_fence(&mut self, stop: u64) -> Result<(u64, [u64; VM_EXECUTION_CPUS]), SvcError> {
        if !self.poll_execution_stop(stop)? { return Err(SvcError::Busy); }
        let fence = self.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?;
        let generations = self.execution.freeze_after_stop(stop, fence)?;
        self.fence_sequence = fence;
        Ok((fence, generations))
    }

    #[cfg(feature = "v0303-native-owner-trial")]
    fn cancel_execution_stop(&mut self, key: u64) -> Result<(), SvcError> {
        if !self.poll_execution_stop(key)? { return Err(SvcError::Busy); }
        self.execution.finish_stop(key)?;
        stop_requests::finish(self.owner_binding, key)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.execution_stop = None;
        Ok(())
    }

    /// Capacity/preflight failure after stop-to-fence transfer, before any
    /// invalid PTE became visible. Missing stop or architectural evidence never
    /// takes this path; published BBM must continue to its original completion.
    #[cfg(feature = "v0303-native-owner-trial")]
    fn cancel_stopped_execution_fence(&mut self, fence: u64) -> Result<(), SvcError> {
        let stop = self.execution_stop.ok_or(SvcError::Stale)?;
        self.execution.cancel_unpublished(fence)?;
        stop_requests::finish(self.owner_binding, stop)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.execution_stop = None;
        Ok(())
    }

    fn browser_trial(&self) -> bool {
        self.region.geometry() == placement::AnonymousGeometry::BrowserTrial256GiBV1
    }

    fn usage(&self) -> Result<VmUsage, Errno> {
        let table = managed(
            self.table_budget
                .snapshot(managed(self.table_budget.account(self.subject()))?),
        )?;
        let anonymous = self
            .states
            .iter()
            .map(|(_, _, state)| {
                u64::from(state.reserved.is_some())
                    + u64::from(
                        state
                            .mapping
                            .is_some_and(|mapping| !mapping.owned && !mapping.shared),
                    )
            })
            .sum::<u64>();
        #[allow(unused_mut)]
        let mut usage = VmUsage {
            virtual_pages: self.active_pages(),
            committed_pages: self.owned.iter().flatten().count() as u64
                + anonymous
                + self.backings.committed_pages(),
            page_table_pages: u64::from(table.fixed) + u64::from(table.dynamic),
            metadata_bytes: METADATA_BYTES as u64,
        };
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        {
            let child = self.fork_usage()?;
            usage.virtual_pages = usage.virtual_pages.checked_add(child.virtual_pages).ok_or(Errno::Capacity)?;
            usage.committed_pages = usage.committed_pages.checked_add(child.committed_pages).ok_or(Errno::Capacity)?;
            usage.page_table_pages = usage.page_table_pages.checked_add(child.page_table_pages).ok_or(Errno::Capacity)?;
        }
        Ok(usage)
    }

    fn preflight_budget(&self, added: VmUsage) -> Result<(), Errno> {
        managed(self.budget.preflight(self.subject(), self.usage()?, added)).map(|_| ())
    }

    fn completion_runs(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(|region| region.live_runs() as u64)
            .sum()
    }

    fn check_mapping_range(&self, address: u64, length: u64) -> Result<(), Errno> {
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
            .checked_add(self.used as u64 + 1)
            .is_none_or(|needed| needed > RECEIPTS as u64)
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

    fn available(&self, start: u64, pages: u64) -> bool {
        pages != 0
            && start.checked_add(pages).is_some_and(|end| {
                end <= self.region.pages()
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
            let start = (hint - self.base) / PAGE as u64;
            return if self.available(start, pages) {
                Ok(start)
            } else {
                Err(Errno::Conflict)
            };
        }
        managed(first_fit(self.region.pages(), pages, &self.regions))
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
        result[8..16].copy_from_slice(&(self.base + region.start() * PAGE as u64).to_le_bytes());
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
            || (flags == 1 && (pages > self.quota as u64 || pages > MAX_PAGES as u64))
        {
            return Err(Errno::NoMemory);
        }
        let slot = if let Some(slot) = self.retry(id, operation)? {
            slot
        } else {
            if self.pending_unmap.is_some()
                || self.pending_protect.is_some()
                || self.execution.running_mask() != 0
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
            let region = self
                .regions
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::Capacity)?;
            let start = self.choose(hint, pages)?;
            let descriptor = managed(Region::new(start, pages))?;
            if flags == 1 {
                self.check_mapping_range(self.base + start * PAGE as u64, len)?;
                managed(self.states.can_insert_range(region, 0..pages))?;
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
                        self.states
                            .insert(
                                region,
                                offset as u64,
                                PageState {
                                    reserved: Some(frame),
                                    reserved_committed: false,
                                    mapping: None,
                                    retirement_pin: false,
                                    cleanup_stage: 0,
                                },
                            )
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                } else {
                    admit()?;
                }
                self.regions[region] = Some(descriptor);
                self.permissions[region] = permissions;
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
        if self.permissions[index].is_some() {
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
        if self.pending_unmap.is_some()
            || self.pending_protect.is_some()
            || self.execution.running_mask() != 0
            || recovery::audit_degraded()
        {
            return Err(Errno::Again);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage::ZERO)?;
        let region = self.regions[index].unwrap();
        let range = managed(region.range(offset, self.page_count as u64, PAGE as u64))?;
        self.check_mapping_range(
            self.base + (region.start() + range.start) * PAGE as u64,
            self.page_count as u64 * PAGE as u64,
        )?;
        if self.owned_mapped
            || range.clone().any(|i| {
                self.states
                    .get(index, i)
                    .is_some_and(|s| s.mapping.is_some())
            })
        {
            return Err(Errno::Conflict);
        }
        managed(self.states.can_insert_range(index, range.clone()))?;
        // All ordinary owned frames were registered for this exact holder and
        // epoch during boot. Validate the destination and aliases before any
        // effects. Only this root can map their single live copy.
        managed(with_business_ledger(|ledger| {
            for (n, i) in range.clone().enumerate() {
                let frame = self.owned[n].ok_or(SvcError::Conflict)?;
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
                self.page_count as u64,
                0,
                || admit_vm(subject, Some(deadline_ns)),
            )?;
            for (n, i) in range.enumerate() {
                let frame = self.owned[n].unwrap();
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
                state.mapping = Some(mapping);
                self.states
                    .upsert(index, i, state)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            self.owned_mapped = true;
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
        let index = self.region(cap)?;
        if self.retry(id, operation)?.is_some() {
            return Ok(());
        }
        if self.pending_protect.is_some() {
            return Err(Errno::Again);
        }
        if let Some(pending) = self.pending_unmap {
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
        #[cfg(feature = "v0303-native-owner-trial")]
        if self.jit_overlaps(self.base + (region.start() + range.start) * PAGE as u64, len) {
            return Err(Errno::Auth);
        }
        // Reserve all extent-split metadata before any PTE is cleared. While
        // this unmap is pending, no other operation may change VA ownership.
        let remaining = managed(region.removed(range.clone()))?;
        self.reserve_completion(
            self.active_pages() - pages,
            self.completion_runs() - region.live_runs() as u64 + remaining.live_runs() as u64,
        )?;
        self.validate_leaves()
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        self.begin_unmap_batch(holder, deadline_ns, PendingUnmap {
            receipt: Receipt { id, operation, region: index, error: None },
            fence: 0, first: range.start, end: range.end, remaining,
            tickets: [None; MAX_PAGES], offsets: [None; MAX_PAGES],
            data_retired: false, released_backing: None,
        })?;
        self.advance_unmap(Some(deadline_ns))
    }

    /// Start one architectural batch of the original immutable unmap request.
    /// A preceding fence remains frozen until its successor owns every target.
    fn begin_unmap_batch(&mut self, holder: Identity, deadline_ns: u64,
                        pending: PendingUnmap) -> Result<(), Errno> {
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
                    let (fence, targets) = if pending.fence == 0 {
                        self.begin_execution_fence()?
                    } else {
                        (self.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?,
                         self.execution.generations())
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
                        tlb_requests::finish(self.owner_binding, pending.fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.execution.next_phase(pending.fence, fence)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.fence_sequence = fence;
                    }
                    let mut next = pending;
                    next.fence = fence;
                    next.tickets = tickets;
                    next.offsets = offsets;
                    next.data_retired = false;
                    self.pending_unmap = Some(next);
                    for (n, i) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                        .filter(|&(n, _)| tickets[n].is_some())
                    {
                        let frame = self.states.get(index, i).unwrap().mapping.unwrap().frame;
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
                    self.execution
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
        let Some(mapping) = self.states.get(region_index, i).and_then(|s| s.mapping) else {
            return Ok(None);
        };
        if !mapping.present {
            return Ok(None);
        }
        let old_pte = mapping.descriptor()?;
        Ok(Some(TransitionRequest {
            address_space_id: self.subject().id,
            address_space_generation: self.owner_binding.asid_generation(),
            va: self.base + (region.start() + i) * PAGE as u64,
            old_pte,
            proposed_pte: 0,
        }))
    }

    pub(super) fn advance_unmap(&mut self, deadline_ns: Option<u64>) -> Result<(), Errno> {
        let Some(pending) = self.pending_unmap else {
            return Ok(());
        };
        // A live Linux continuation consumes its caller's current dispatch;
        // its old request/fence remains in custody across bounded turns.
        // Native RPC and prepaid retirement retain their existing drain path.
        let bounded = !self.retiring
            && matches!(
                pending.receipt.operation,
                Operation::Linux(linux_vm::Call::Munmap { .. })
            );
        let expired = || bounded && deadline_ns.is_none_or(|deadline| now_ns() >= deadline);
        if expired() {
            return Err(Errno::Again);
        }
        #[cfg(feature = "v0303-linux-process-trial")]
        let mut diagnostic = unmap_diagnostic::Turn::begin(self, pending);
        self.acknowledge_targets(pending.fence, &pending.tickets)?;
        #[cfg(feature = "v0303-linux-process-trial")]
        diagnostic.acknowledged(self.execution.pending_mask());
        if self.execution.pending_mask() != 0 || expired() {
            return Err(Errno::Again);
        }
        let index = pending.receipt.region;
        let region = self.regions[index].unwrap();
        if !pending.data_retired
            && pending.offsets.iter().flatten().all(|offset| self.states.get(index, *offset).is_none())
            && self.states.iter().any(|(slot, page, _)| slot == index && (pending.first..pending.end).contains(&page))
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
                    #[cfg(feature = "v0303-linux-process-trial")]
                    diagnostic.verified();
                    if expired() {
                        return Err(SvcError::Busy);
                    }
                    let mut removed = false;
                    for (n, i) in pending
                        .offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                    {
                        let Some(state) = self.states.get(index, i).copied() else {
                            // This offset completed in a preceding bounded turn.
                            continue;
                        };
                        let page = region.start() + i;
                        let request = self.unmap_request(index, &region, i)?;
                        if self.tables.read_leaf(page)? != 0
                            || (state.mapping.is_some_and(|m| m.present)
                                != pending.tickets[n].is_some())
                        {
                            return Err(SvcError::Conflict);
                        }
                        let asid = self.asid();
                        Self::drop_page(
                            ledger,
                            &self.tables,
                            &region,
                            i,
                            self.states.get_mut(index, i).unwrap(),
                            asid,
                        )?;
                        if let Some(ticket) = pending.tickets[n] {
                            transitions.finish(
                                ticket,
                                request.ok_or(SvcError::Conflict)?,
                                self.tables.read_leaf(page)?,
                            )?;
                        }
                        self.states.remove(index, i);
                        removed = true;
                        #[cfg(feature = "v0303-linux-process-trial")]
                        diagnostic.removed_page();
                        if bounded {
                            break;
                        }
                    }
                    #[cfg(feature = "v0303-linux-process-trial")]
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
                if self.states.iter().any(|(slot, page, _)| slot == index
                    && (pending.first..pending.end).contains(&page)) {
                    // A later turn stages the next eight-page batch outside
                    // these metadata/FrameMeta borrows, preserving this fence.
                    return Err(SvcError::Busy);
                }
                // Every affected data mapping, pin, ACK and transition is now
                // retired. Outstanding eager commitments elsewhere retain their
                // actual page paths even when no data PTE is present yet.
                let (retained, count) = self.retained_table_pages();
                self.tables
                    .prune_empty(ledger, &mut self.table_budget, &retained[..count])?;
                self.pending_unmap.as_mut().unwrap().data_retired = true;
                #[cfg(feature = "v0303-linux-process-trial")]
                diagnostic.pruned();
            }
            if pending.remaining.active_pages() == 0 {
                if let Some(lease) = self.backing_leases[index] {
                    let object = self.backings.release(lease).map_err(backing::native)?;
                    self.backing_leases[index] = None;
                    self.pending_unmap.as_mut().unwrap().released_backing = Some(object);
                }
                if let Some(object) = self.pending_unmap.unwrap().released_backing {
                    // Open fds or another mapping keep their source normally.
                    // A source whose physical retirement is Busy retains this
                    // continuation without consuming finished tickets twice.
                    self.backings.retire_if_unreferenced(ledger, object)?;
                    self.pending_unmap.as_mut().unwrap().released_backing = None;
                }
            } else if let (Some(lease), Some(permissions)) =
                (self.backing_leases[index], self.permissions[index])
            {
                let aggregate = permissions.aggregate_in(|range| {
                    pending
                        .remaining
                        .overlaps(region.start() + range.start, range.end - range.start)
                        .unwrap_or(false)
                });
                self.backings
                    .publish_protection(lease, self.subject(), self.mapping_authority, aggregate)
                    .map_err(backing::native)?;
            }
            #[cfg(feature = "v0303-linux-process-trial")]
            diagnostic.backing();
            Ok(())
        }))?;
        // The stable descriptor remains, even when it now owns no live pages.
        // Publish the free hole only after all corresponding native obligations
        // reached their checked completion above.
        self.regions[index] = Some(pending.remaining);
        managed(self.finish_execution_fence(pending.fence))?;
        self.pending_unmap = None;
        self.owned_mapped = self
            .states
            .iter()
            .any(|(_, _, state)| state.mapping.is_some_and(|m| m.owned));
        self.record(pending.receipt.id, pending.receipt.operation, index);
        #[cfg(feature = "v0303-linux-process-trial")]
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
            if state.reserved.is_some() || state.mapping.is_some() {
                let region = self.regions[slot]
                    .as_ref()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let page = region.start() + offset;
                if SPARSE_PAGE_SLOTS > MAX_PAGES && pages[..count].iter().any(|previous| {
                    (self.base + previous * PAGE as u64) >> 21
                        == (self.base + page * PAGE as u64) >> 21
                }) {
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
        _asid: u8,
    ) -> Result<(), SvcError> {
        let page = region.start() + i;
        if let Some(mapping) = state.mapping {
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
            if let Some(frame) = state.reserved {
                reclaim(ledger, frame)?;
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
            .and_then(|state| state.mapping)
    }

    fn validate_leaves(&self) -> Result<(), SvcError> {
        for (slot, offset, state) in self.states.iter() {
            let region = self.regions[slot].as_ref().ok_or(SvcError::Conflict)?;
            if !region.owns(region.start() + offset) {
                return Err(SvcError::Conflict);
            }
            let expected = if let Some(mapping) = state.mapping {
                mapping.descriptor()?
            } else {
                0
            };
            if self.tables.read_leaf(region.start() + offset)? != expected {
                return Err(SvcError::Conflict);
            }
        }
        // Enumerate allocated table pages, including unexpected nonzero PTEs.
        // A huge virtual hole does not turn this into a per-virtual-page walk.
        self.tables.validate_leaves(|page| {
            self.mapping(page)
                .map_or(Ok(0), |mapping| mapping.descriptor())
        })
    }

    pub(super) fn fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if space.actor != self.subject() {
            return self.fork_fragment(space, address, count, write);
        }
        checked_user_span(address, count, self.base, self.region.end())
            .map_err(|_| Errno::Fault)?;
        let offset = address - self.base;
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
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if space.actor != self.subject() {
            return self.fork_fault(space, context);
        }
        // Require a classified lower-EL AArch64 translation abort matching
        // the first missing level in this exact root. Permission faults and fetches
        // still follow the ordinary task retirement path.
        let subject = self.subject();
        let asid = self.asid();
        let esr = context.esr;
        if !self.live()
            || esr >> 26 != 0x24
            || !(0x05..=0x07).contains(&(esr & 0x3f))
            || !self.contains(context.far)
            || self.tables.fault_level(space, context.far) != Ok(Some((esr & 0x3f) as u8))
        {
            return false;
        }
        #[cfg(feature = "v0303-jit-tombstone-trial")]
        if self.jit_tombstone_overlaps(context.far, 1) {
            return false;
        }
        // A translation fault may recur after the current entry stops. The
        // parallel owner must collect the remaining actual CPUs before any
        // table allocation or leaf publication; no guessed stop is recorded.
        if self.execution.running_mask() != 0 {
            return true;
        }
        let index = (context.far - self.base) / PAGE as u64;
        if self.pending_protect.is_some() {
            // The stopped owner cannot execute while a permission operation
            // retains its key, invalid descriptors and backing references.
            return true;
        }
        if let Some(pending) = self.pending_unmap {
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
        let protection = if let Some(permissions) = self.permissions[slot].as_ref() {
            let Some(protection) = permissions.at(offset) else {
                return false;
            };
            protection
        } else {
            Protection::ReadWrite
        };
        let source = if let Some(lease) = self.backing_leases[slot] {
            match self
                .backings
                .page(lease, subject, self.mapping_authority, offset, protection)
            {
                Ok(page) => Some(page),
                // EOF, revoked authority and an invalid source never become
                // an anonymous zero page by silently discarding the binding.
                Err(_) => return false,
            }
        } else {
            None
        };
        let shared = source.is_some_and(|page| page.kind == BackingKind::SharedMemory);
        let shared_frame = if shared {
            match self.backings.shared_frame(source.unwrap()) {
                Ok(frame) => frame,
                Err(_) => return false,
            }
        } else {
            None
        };
        if !protection.readable()
            || (esr & (1 << 6) != 0 && !protection.writable())
            || self
                .check_mapping_range(context.far & !(PAGE as u64 - 1), PAGE as u64)
                .is_err()
            || self
                .preflight_budget(VmUsage {
                    committed_pages: u64::from(
                        shared_frame.is_none()
                            && self
                                .states
                                .get(slot, offset)
                                .is_none_or(|state| state.reserved.is_none()),
                    ),
                    ..VmUsage::ZERO
                })
                .is_err()
        {
            return false;
        }
        if self
            .states
            .get(slot, offset)
            .is_some_and(|state| state.mapping.is_some())
            || self.tables.leaf(space, context.far) != Ok(0)
        {
            return false;
        }
        // Reserve bounded metadata before requesting a physical frame. A Busy
        // ledger turn leaves no empty row behind; an acquired frame remains
        // recorded through commit failure and owner retirement.
        if self.states.get(slot, offset).is_none()
            && self
                .states
                .insert(slot, offset, PageState::default())
                .is_err()
        {
            return false;
        }
        let state = self.states.get_mut(slot, offset).unwrap();
        let result = with_business_ledger(|ledger| {
            let frame = if let Some(frame) = shared_frame {
                // This alias consumes a sparse mapping and its actual table
                // path, while the object retains its single physical charge.
                self.tables
                    .prepare_range(ledger, &mut self.table_budget, index, 1, 0, || {
                        admit_vm(subject, None)
                    })?;
                frame
            } else if let Some(frame) = state.reserved {
                // An eager commitment already owns its path. A missing
                // table here is an invariant failure, not a new allocation
                // that could break the previously admitted commitment.
                if esr & 0x3f != 0x07 {
                    return Err(SvcError::Conflict);
                }
                frame
            } else {
                let frames = self.tables.prepare_range(
                    ledger,
                    &mut self.table_budget,
                    index,
                    1,
                    1,
                    || admit_vm(subject, None),
                )?;
                let frame = frames[0].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                state.reserved = Some(frame);
                frame
            };
            if shared_frame.is_none() {
                if !state.reserved_committed {
                    commit_frame(ledger, frame).map_err(|error| match error {
                        SvcError::Busy => SvcError::Conflict,
                        other => other,
                    })?;
                    state.reserved_committed = true;
                }
                if let Some(page) = source {
                    if shared {
                        self.backings
                            .install_shared_frame(ledger, page, frame, self.owner)?;
                        // The source now owns this frame even if publication
                        // of an alias is interrupted. Never reclaim it twice.
                        state.reserved = None;
                    } else {
                        self.backings
                            .fill_snapshot(ledger, page, frame, subject, self.owner, asid)?;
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
            self.tables
                .with_leaf(ledger, index, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        publish_leaf(entry, mapping, asid)
                    })
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            state.mapping = Some(mapping);
            state.reserved = None;
            state.reserved_committed = false;
            Ok(())
        });
        if state.reserved.is_none() && state.mapping.is_none() {
            self.states.remove(slot, offset);
        }
        // A transient ledger turn on CPU0 is retried by reentering the same
        // faulting instruction. No EL0 progress or unpublished PTE escapes.
        matches!(result, Ok(()) | Err(SvcError::Busy))
    }

    /// One bounded retirement turn. Missing CPU completion keeps the whole
    /// root frozen and preserves all frame/table responsibilities for retry.
    pub(super) fn try_retire(&mut self) -> Result<(), Errno> {
        if self.retired {
            return Ok(());
        }
        self.retiring = true;
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        self.fork_retire()?;
        #[cfg(feature = "v0303-native-owner-trial")]
        self.jit_drain_retirement()?;
        if let Err(error) = self.advance_protect() {
            // A completed permission refusal is recorded for exact replay.
            // It has already released its transition pins; exit may proceed.
            if self.pending_protect.is_some() || !matches!(error, Errno::Auth | Errno::Stale) {
                return Err(error);
            }
        }
        // Recovery drains existing obligations under its own prepaid budget;
        // an expired user-dispatch deadline must never starve retirement.
        self.advance_unmap(None)?;
        let key = if let Some(key) = self.retirement_key {
            key
        } else {
            let (key, _) = managed(self.begin_execution_fence())?;
            self.retirement_key = Some(key);
            key
        };
        if !self.retirement_invalidated {
            managed(with_business_ledger(|ledger| {
                self.validate_leaves()
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                let mut live = [None; MAX_PAGES];
                for (n, (slot, page, _)) in self.states.iter().take(MAX_PAGES).enumerate() {
                    live[n] = Some((slot, page));
                }
                // Custody precedes every descriptor break and survives Busy
                // during a later reference release. Never select fresh rows
                // while this batch's old physical obligations remain.
                self.retirement_batch = live;
                for (slot, offset) in live.into_iter().flatten() {
                    let state = *self.states.get(slot, offset).unwrap();
                    if let Some(mapping) = state.mapping {
                        let page = self.regions[slot].unwrap().start() + offset;
                        self.tables
                            .with_leaf(ledger, page, |ledger, entry| {
                                ledger.retain(mapping.frame.handle, Reference::Pin, |pa| {
                                    if pa != mapping.frame.address { return Err(SvcError::Stale); }
                                    Ok(())
                                })?;
                                entry.compare_replace(mapping.descriptor()?, 0)
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        self.states.get_mut(slot, offset).unwrap().retirement_pin = true;
                    }
                }
                publish_breaks();
                self.execution
                    .mark_invalidated(key)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                self.retirement_invalidated = true;
                Ok(())
            }))?;
        }
        self.acknowledge_targets(key, &[None; MAX_PAGES])?;
        if self.execution.pending_mask() != 0 {
            return Err(Errno::Again);
        }
        managed(with_business_ledger(|ledger| {
            for (slot, page) in self.retirement_batch.into_iter().flatten() {
                if self.states.get(slot, page).is_none() { continue; }
                if self.tables.read_leaf(self.regions[slot].unwrap().start() + page)? != 0 {
                    fatal(BUSINESS_FAULT);
                }
                let region = self.regions[slot].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let asid = self.asid();
                Self::drop_page(ledger, &self.tables, &region, page,
                    self.states.get_mut(slot, page).unwrap(), asid)?;
                self.states.remove(slot, page);
            }
            if !self.states.is_empty() {
                let next = self.fence_sequence.checked_add(1).ok_or(SvcError::Capacity)?;
                tlb_requests::finish(self.owner_binding, key)?;
                self.execution.next_phase(key, next)?;
                self.fence_sequence = next;
                self.retirement_key = Some(next);
                self.retirement_invalidated = false;
                self.retirement_batch = [None; MAX_PAGES];
                return Err(SvcError::Busy);
            }
            for slot in 0..REGION_SLOTS {
                if let Some(lease) = self.backing_leases[slot] {
                    self.backings.release(lease).map_err(backing::native)?;
                    self.backing_leases[slot] = None;
                }
            }
            self.backings.retire_all(ledger, self.subject())?;
            for index in 0..MAX_PAGES {
                if let Some(frame) = self.owned[index] {
                    reclaim(ledger, frame)?;
                    self.owned[index] = None;
                }
            }
            self.tables
                .retire(ledger, &mut self.table_budget)?;
            for region in self.regions.iter_mut().flatten() {
                *region = region.retired();
            }
            self.finish_execution_fence(key)?;
            self.retirement_key = None;
            #[cfg(feature = "v0303-group-parallel-trial")]
            { self.pending_vm_stop = None; }
            self.retired = true;
            #[cfg(feature = "v0303-native-owner-trial")]
            self.jit_observe_retired();
            Ok(())
        }))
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

    #[cfg(feature = "v0303-linux-process-trial")]
    pub(super) fn linux_retirement_usage(&self) -> (u64, u64) {
        let tables = self
            .table_budget
            .account(self.subject())
            .and_then(|account| self.table_budget.snapshot(account))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let physical = self.states.iter().count() as u64
            + self.owned.iter().flatten().count() as u64
            + u64::from(tables.dynamic)
            + u64::from(self.pending_unmap.is_some())
            + u64::from(self.pending_protect.is_some())
            + self.backings.custody_count() as u64
            + self.backing_leases.iter().flatten().count() as u64
            + u64::from(self.retirement_key.is_some());
        #[cfg(feature = "v0303-group-parallel-trial")]
        let physical = physical + u64::from(self.pending_vm_stop.is_some());
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        let child = self.fork_retirement_usage();
        #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
        let child = (0, 0);
        (physical + child.0, self.active_pages() + child.1)
    }
}
