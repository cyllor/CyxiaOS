//! Internal application views from the original Group/VM/OFD owners.
//!
//! These are diagnostic snapshots, not admission, release or authority proofs.
//! The native owner serializes reads with its existing metadata custody. CPU
//! sampling happens separately, after that custody has been released. Unknown
//! fields have an explicit sentinel; a zero means an owner actually read zero.
use super::*;
use cyxia_kernel_core::security::memory::vm_budget::Usage;
use cyxia_posix::open_description::Snapshot as OfdSnapshot;
use cyxia_prototype::domains::tasks::GroupResourceObservation;

pub(super) const PROCESS_ROWS: usize = 3;
const UNKNOWN: u64 = u64::MAX;
const WORDS: usize = 80;
const MAGIC: u64 = 0x4359584150504f31;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProcessSnapshot {
    pub slot: u64,
    pub generation: u64,
    pub actor: Identity,
    pub parent: Option<(u64, u64)>,
    pub space: Option<(u64, u64)>,
    /// Original ProcessRecord phase: Reserved=1, Prepared=2, Live=3,
    /// Closing=4, Zombie=5. A vacant row is absent.
    pub phase: u64,
    pub fd_entries: Option<u64>,
    pub contexts: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RuntimeSnapshot {
    pub processes: [Option<ProcessSnapshot>; PROCESS_ROWS],
    /// Only the arena currently has explicit process/parent incarnations.
    pub process_tree_known: bool,
    pub context_slots: u64,
    pub pending_waits: u64,
    pub poll_continuations: u64,
    pub ipc_input_preparations: u64,
    pub undelivered_wakes: u64,
    pub pipe_operations: u64,
    pub retained_contexts: u64,
    pub exiting_contexts: u64,
    /// admission=1, launch=2, constructor=4, exec=8; these are flags, not a
    /// count of distinct requests (several flags can refer to one request).
    pub preparation_flags: u64,
    pub fd_entries: Option<u64>,
    pub prepared_fd_entries: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ApplicationSnapshot {
    pub group: ObjectKey,
    pub started_ns: u64,
    pub finished_ns: u64,
    pub runtime: RuntimeSnapshot,
    pub objects: OfdSnapshot,
    /// The same group-level Usage used by VmBudget admission. In particular,
    /// committed_pages includes commitments; it is not resident-page count.
    /// Shared aliases are not summed once for each process.
    pub vm: Option<Usage>,
}

#[used]
#[unsafe(export_name = "V0303_NATIVE_APPLICATION_OBSERVATION")]
static REPORT: [AtomicU64; 2 * WORDS] = [const { AtomicU64::new(0) }; 2 * WORDS];
#[used]
#[unsafe(export_name = "V0303_NATIVE_APPLICATION_CPU_OBSERVATION")]
static CPU_REPORT: [AtomicU64; 24] = [const { AtomicU64::new(0) }; 24];
static CPU_REPORT_TAKEN: AtomicU64 = AtomicU64::new(0);
pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&REPORT)
    + core::mem::size_of_val(&CPU_REPORT)
    + core::mem::size_of_val(&CPU_REPORT_TAKEN);

impl Group {
    /// Called only with the existing Group borrow/custody. No second lock,
    /// table, allocation, new reference or budget reservation is acquired.
    pub(super) fn application_observation(&self) -> ApplicationSnapshot {
        let started_ns = now_ns();
        let runtime = self.runtime.observation();
        // OBJECTS belongs to this native Group. Its existing RefCell is
        // protected by the very same metadata custody as the descriptor rows.
        let objects = self.runtime.object_observation();
        let vm = self.vm.usage().ok();
        ApplicationSnapshot {
            group: self.grant.group(self.owner.actor.generation),
            started_ns,
            finished_ns: now_ns(),
            runtime,
            objects,
            vm,
        }
    }

    /// Bounded retirement diagnostics: first and latest snapshots are kept.
    /// Failure to observe never authorizes retirement or erases an obligation.
    pub(super) fn publish_application_retirement(&self, stage: u64) {
        let snapshot = self.application_observation();
        let words = snapshot.words(stage);
        if REPORT[0].load(Ordering::Relaxed) == 0 {
            publish(0, &words);
        }
        publish(WORDS, &words);
    }
}

impl ApplicationSnapshot {
    fn words(self, stage: u64) -> [u64; WORDS] {
        let mut words = [UNKNOWN; WORDS];
        words[1] = MAGIC;
        words[2] = 1;
        words[3] = self.group.generation;
        words[4] = self.group.id;
        words[5] = self.group.generation;
        words[6] = self.started_ns;
        words[7] = self.finished_ns;
        words[8] = stage;
        // bit0: original process tree available; bit1: original VM Usage;
        // bit2: ordered sample clock; bit63: PARTIAL (unavailable dimensions).
        words[9] = (1u64 << 63)
            | u64::from(self.runtime.process_tree_known)
            | (u64::from(self.vm.is_some()) << 1)
            | (u64::from(self.finished_ns >= self.started_ns) << 2);
        if self.runtime.process_tree_known {
            words[10] = self.runtime.processes.iter().flatten().count() as u64;
            words[11] = self
                .runtime
                .processes
                .iter()
                .flatten()
                .filter(|p| p.phase == 4)
                .count() as u64;
        }
        words[12] = self.runtime.context_slots;
        words[13] = self.runtime.pending_waits;
        words[14] = self.runtime.pipe_operations;
        words[15] = self.runtime.retained_contexts;
        words[16] = self.runtime.exiting_contexts;
        words[17] = self.runtime.preparation_flags;
        words[18] = self.runtime.fd_entries.unwrap_or(UNKNOWN);
        words[19] = self.runtime.prepared_fd_entries.unwrap_or(UNKNOWN);
        words[20] = self.objects.live as u64;
        words[21] = self.objects.references as u64;
        // This is the existing OFD owner's non-message-reference field. It
        // includes retained operation leases; it is not FD table occupancy.
        words[22] = self.objects.fd_references as u64;
        words[23] = self.objects.staged_references as u64;
        words[24] = self.objects.inflight_references as u64;
        words[25] = self.objects.staged_messages as u64;
        words[26] = self.objects.inflight_messages as u64;
        words[27] = self.objects.epolls as u64;
        words[28] = self.objects.watches as u64;
        if let Some(vm) = self.vm {
            words[29] = vm.virtual_pages;
            words[30] = vm.committed_pages;
            words[31] = vm.page_table_pages;
            words[32] = vm.metadata_bytes;
        }
        // 33..36: UNKNOWN request count, physical residency, separate COW,
        // and cross-domain backing sponsorship are not
        // available from these owners and intentionally remain UNKNOWN.
        words[37] = self.runtime.poll_continuations;
        words[38] = self.runtime.ipc_input_preparations;
        words[39] = self.runtime.undelivered_wakes;
        for (index, row) in self.runtime.processes.iter().enumerate() {
            let Some(row) = row else {
                continue;
            };
            let start = 40 + index * 12;
            words[start..start + 12].copy_from_slice(&[
                row.slot,
                row.generation,
                row.actor.id,
                row.actor.generation,
                row.parent.map_or(UNKNOWN, |p| p.0),
                row.parent.map_or(UNKNOWN, |p| p.1),
                row.space.map_or(UNKNOWN, |p| p.0),
                row.space.map_or(UNKNOWN, |p| p.1),
                row.phase,
                row.fd_entries.unwrap_or(UNKNOWN),
                row.contexts,
                1,
            ]);
        }
        words
    }
}

// Group custody serializes writers. A reader must check equal nonzero even
// sequence words before and after copying; a torn sample is never complete.
fn publish(offset: usize, words: &[u64; WORDS]) {
    let old = REPORT[offset].load(Ordering::Relaxed);
    let Some(sequence) = old.checked_add(2).filter(|s| s & 1 == 0) else {
        return;
    };
    // Acquire on this RMW also fences following payload stores behind the
    // odd marker; release publishes it before any complete even version.
    REPORT[offset].swap(sequence - 1, Ordering::AcqRel);
    for (index, word) in words.iter().enumerate().take(WORDS - 1).skip(1) {
        REPORT[offset + index].store(*word, Ordering::Relaxed);
    }
    REPORT[offset + WORDS - 1].store(sequence, Ordering::Release);
    REPORT[offset].store(sequence, Ordering::Release);
}

/// Called after Group custody has been released, at an existing retirement
/// observation point. Scheduler contention simply leaves the older sample;
/// its original time remains visible. No waiting and no extra lock nesting.
pub(super) fn sample_retirement_cpu(epoch: u64) {
    let sequence = REPORT[WORDS].load(Ordering::Acquire);
    if sequence == 0 || sequence & 1 != 0 {
        return;
    }
    if REPORT[WORDS + 3].load(Ordering::Acquire) != epoch {
        return;
    }
    let key = ObjectKey {
        id: REPORT[WORDS + 4].load(Ordering::Acquire),
        generation: epoch,
    };
    if REPORT[2 * WORDS - 1].load(Ordering::Acquire) != sequence
        || REPORT[WORDS].load(Ordering::Acquire) != sequence
    {
        return;
    }
    let Some(Ok(view)) = try_scheduler(|s| s.group_resource_observation(key, now_ns())) else {
        return;
    };
    publish_cpu(view);
}

fn publish_cpu(v: GroupResourceObservation) {
    if CPU_REPORT_TAKEN
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let old = CPU_REPORT[0].load(Ordering::Relaxed);
    if let Some(sequence) = old.checked_add(2).filter(|s| s & 1 == 0) {
        CPU_REPORT[0].swap(sequence - 1, Ordering::AcqRel);
        let words = [
            MAGIC,
            1,
            v.group.group.id,
            v.group.group.generation,
            v.group.sampled_ns,
            v.owner_time_ns,
            v.group.threads as u64,
            v.group.runnable as u64,
            v.blocked as u64,
            v.exited_retained as u64,
            v.realtime_members as u64,
            v.retained_actual_ns.unwrap_or(UNKNOWN),
            v.active_reserved_ns,
            v.active_cpus,
            v.queued_runnable as u64,
            v.queued_wait_union_ns.unwrap_or(UNKNOWN),
            v.queued_wait_task_ns.unwrap_or(UNKNOWN),
            v.group.current_weight as u64,
            v.group.weight_version,
            UNKNOWN,
            UNKNOWN,
            UNKNOWN,
        ];
        for (index, word) in words.iter().enumerate() {
            CPU_REPORT[index + 1].store(*word, Ordering::Relaxed);
        }
        CPU_REPORT[23].store(sequence, Ordering::Release);
        CPU_REPORT[0].store(sequence, Ordering::Release);
    }
    CPU_REPORT_TAKEN.store(0, Ordering::Release);
}
