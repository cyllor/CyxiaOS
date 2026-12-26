//! One bounded PMU trace prefix for the signed scratch lifecycle verifier.
//! CPU0 owns all writes. EL0 has no mapping to this kernel-owned memory.

#[cfg(cyxia_startup_catalog)]
use super::ROLE_COUNT;
use super::{Sample, WINDOW_NS};
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_kernel_core::control_plane::role_budget_v0199::{Class, Cpu0BudgetLedger, Turn};

const CAPACITY: usize = if cfg!(cyxia_startup_catalog) {
    4096
} else {
    1024
};
const DENSE_FRAMES: bool = cfg!(all(cyxia_startup_catalog, feature = "prototype-memory"));
// v4/v5 used a fixed GENERAL thread. The four-root catalog always emits
// v6/v7, even if the prefix seals before CPU0's first dispatch. As in v2/v3,
// only the dense layout includes the two frame-accounting words.
const VERSION: u64 = if !cfg!(cyxia_startup_catalog) {
    1
} else if cfg!(cyxia_business_package) {
    6 + DENSE_FRAMES as u64
} else {
    2 + DENSE_FRAMES as u64
};
const MAGIC: u64 = 0x4359_5832_5342_5544;
const HEADER_WORDS: usize = if DENSE_FRAMES { 22 } else { 20 };
#[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
const FRAME_START: usize = 20;
#[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
const FRAME_END: usize = 21;
const ROW_WORDS: usize = 8;
const CLASSES: [Class; 6] = [
    Class::Operations,
    Class::Security,
    Class::Decision,
    Class::Coordination,
    Class::Recovery,
    Class::Optional,
];

#[repr(C, align(4096))]
struct Evidence {
    header: [AtomicU64; HEADER_WORDS],
    rows: [[AtomicU64; ROW_WORDS]; CAPACITY],
}

#[unsafe(no_mangle)]
static V020_SIGNED_CPU_BUDGET_TRACE: Evidence = Evidence {
    header: [const { AtomicU64::new(0) }; HEADER_WORDS],
    rows: [const { [const { AtomicU64::new(0) }; ROW_WORDS] }; CAPACITY],
};

// Temporary bounded startup observation: no entry below participates in
// accounting or admission. CPU0 writes after the original gap settlement;
// the reader captures it only after stopping a failed guest.
#[cfg(cyxia_startup_catalog)]
// V2 keeps the original 18 words and appends the two quiescent-wait
// samples (WFI returned, timer deasserted). They do not authorize or debit.
const WAIT_WORDS: usize = 24;
#[cfg(cyxia_startup_catalog)]
#[unsafe(no_mangle)]
static V020_SIGNED_STARTUP_WAIT_TRACE: [AtomicU64; 5 + 2 * WAIT_WORDS] =
    [const { AtomicU64::new(0) }; 5 + 2 * WAIT_WORDS];
#[cfg(cyxia_startup_catalog)]
pub(super) const WAIT_TRACE_BYTES: usize =
    core::mem::size_of_val(&V020_SIGNED_STARTUP_WAIT_TRACE);

#[cfg(cyxia_startup_catalog)]
pub(super) struct WaitProbe([u64; WAIT_WORDS]);

#[cfg(cyxia_startup_catalog)]
impl WaitProbe {
    pub(super) fn new(deadline: u64, start: Sample, irqs: u64) -> Self {
        let mut words = [0; WAIT_WORDS];
        words[..4].copy_from_slice(&[deadline, start.wall, start.cpu_tick, irqs]);
        Self(words)
    }

    pub(super) fn phase(&mut self, phase: usize, wall: u64, cpu: u64, irqs: u64) {
        let at = match phase {
            0..=2 => 4 + phase * 3,
            3..=4 => 18 + (phase - 3) * 3,
            _ => return,
        };
        self.0[at..at + 3].copy_from_slice(&[wall, cpu, irqs]);
    }

    pub(super) fn finish(mut self, end: Sample, irqs: u64, fault: bool) {
        self.0[13..17].copy_from_slice(&[
            end.wall, end.cpu_tick, irqs, u64::from(fault),
        ]);
        self.0[17] = end.cpu_tick.checked_sub(self.0[2]).unwrap_or(u64::MAX);
        let trace = &V020_SIGNED_STARTUP_WAIT_TRACE;
        let sequence = trace[2].load(Ordering::Relaxed);
        trace[2].store(sequence + 1, Ordering::Release);
        let count = trace[3].load(Ordering::Relaxed) + 1;
        for (cell, value) in trace[5..5 + WAIT_WORDS].iter().zip(self.0) {
            cell.store(value, Ordering::Relaxed);
        }
        if count == 1 || self.0[17] > trace[5 + WAIT_WORDS + 17].load(Ordering::Relaxed) {
            for (cell, value) in trace[5 + WAIT_WORDS..].iter().zip(self.0) {
                cell.store(value, Ordering::Relaxed);
            }
            trace[4].store(count, Ordering::Relaxed);
        }
        trace[0].store(0x4359_5857_4149_5431, Ordering::Relaxed);
        trace[1].store(2, Ordering::Relaxed);
        trace[3].store(count, Ordering::Relaxed);
        trace[2].store(sequence + 2, Ordering::Release);
    }
}

// D08 uses the older signed scratch lifecycle profile, whose Decision grant
// allows one captured return. The existing budget rows count returns but do
// not distinguish a timer from a syscall. Keep a small read-only diagnostic
// prefix separate from the accounting wire format. CPU0 is the sole writer;
// EL0 cannot map it. The count publishes only complete records.
#[cfg(not(cyxia_startup_catalog))]
const DECISION_RETURN_CAPACITY: usize = 32;

#[cfg(not(cyxia_startup_catalog))]
#[repr(C)]
struct DecisionReturns {
    count: AtomicU64,
    rows: [[AtomicU64; 6]; DECISION_RETURN_CAPACITY],
}

#[cfg(not(cyxia_startup_catalog))]
#[unsafe(no_mangle)]
static V020_SIGNED_DECISION_RETURNS: DecisionReturns = DecisionReturns {
    count: AtomicU64::new(0),
    rows: [const { [const { AtomicU64::new(0) }; 6] }; DECISION_RETURN_CAPACITY],
};

#[cfg(not(cyxia_startup_catalog))]
pub(super) fn record_decision_return(
    start_wall: u64,
    index: usize,
    context: &cyxia_arch_aarch64::user::Context,
) {
    let evidence = &V020_SIGNED_DECISION_RETURNS;
    let count = evidence.count.load(Ordering::Relaxed) as usize;
    let Some(row) = evidence.rows.get(count) else {
        return;
    };
    for (cell, word) in row.iter().zip([
        start_wall,
        index as u64,
        context.kind,
        context.esr,
        context.pc,
        context.regs[8],
    ]) {
        cell.store(word, Ordering::Relaxed);
    }
    evidence.count.store((count + 1) as u64, Ordering::Release);
}

pub(super) struct Trace {
    next: usize,
    first_role_window: Option<u64>,
    opening_recovery: u64,
    sealed: bool,
    #[cfg(cyxia_startup_catalog)]
    role_window: u64,
    #[cfg(cyxia_startup_catalog)]
    role_returns: u8,
    #[cfg(cyxia_startup_catalog)]
    complete_role_windows: u8,
}

impl Trace {
    pub(super) fn new(
        origin: Sample,
        boot_epoch: u64,
        opening_window: u64,
        opening_recovery: u64,
    ) -> Self {
        let header = &V020_SIGNED_CPU_BUDGET_TRACE.header;
        // A stopped diagnostic prefix may contain scheduling rows before
        // seal(). The published count remains zero until the whole seal.
        #[cfg(cyxia_business_package)]
        header[1].store(VERSION, Ordering::Relaxed);
        for (cell, word) in header[3..9].iter().zip([
            origin.wall,
            origin.cpu_tick,
            origin.before,
            boot_epoch,
            opening_window,
            opening_recovery,
        ]) {
            cell.store(word, Ordering::Relaxed);
        }
        Self {
            next: 0,
            first_role_window: None,
            opening_recovery,
            sealed: false,
            #[cfg(cyxia_startup_catalog)]
            role_window: origin.wall / WINDOW_NS,
            #[cfg(cyxia_startup_catalog)]
            role_returns: 0,
            #[cfg(cyxia_startup_catalog)]
            complete_role_windows: 0,
        }
    }

    #[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
    pub(super) fn begin_frames(&self) {
        V020_SIGNED_CPU_BUDGET_TRACE.header[FRAME_START].store(self.next as u64, Ordering::Relaxed);
    }

    #[cfg(all(cyxia_startup_catalog, feature = "prototype-memory"))]
    pub(super) fn finish_frames(&self) {
        V020_SIGNED_CPU_BUDGET_TRACE.header[FRAME_END].store(self.next as u64, Ordering::Relaxed);
    }

    #[cfg(cyxia_startup_catalog)]
    pub(super) fn begin_media(&self) {
        // The default trace begins at early startup. These two fields instead index
        // the contiguous span that owns exclusive use of the boot disk.
        V020_SIGNED_CPU_BUDGET_TRACE.header[7].store(self.next as u64, Ordering::Relaxed);
    }

    #[cfg(cyxia_startup_catalog)]
    pub(super) fn finish_media(&self, boot_epoch: u64) {
        let header = &V020_SIGNED_CPU_BUDGET_TRACE.header;
        header[6].store(boot_epoch, Ordering::Relaxed);
        header[8].store(self.next as u64, Ordering::Relaxed);
    }

    pub(super) fn record(&mut self, end: Sample, grant: Option<Turn>, returned: u64) {
        self.record_interval(end, grant, returned, None);
    }

    #[cfg(cyxia_business_package)]
    pub(super) fn record_general(&mut self, end: Sample, scheduler_ns: u64) {
        if self.sealed {
            return;
        }
        // The resident still owns this dispatch's binding. Only its next
        // turn can exchange the assignment with another physical CPU.
        let (tid, realtime) = super::signed_business::cpu0_trace_owner();
        self.record_interval(end, None, 0, Some((scheduler_ns, tid, realtime)));
    }

    fn record_interval(
        &mut self,
        end: Sample,
        grant: Option<Turn>,
        returned: u64,
        scheduler: Option<(u64, u64, bool)>,
    ) {
        if self.sealed {
            return;
        }
        let Some(row) = V020_SIGNED_CPU_BUDGET_TRACE.rows.get(self.next) else {
            return;
        };
        #[cfg(cyxia_startup_catalog)]
        {
            let window = end.wall / WINDOW_NS;
            if window != self.role_window && self.complete_role_windows < 8 {
                let all_roles = ((1u16 << ROLE_COUNT) - 1) as u8;
                if window == self.role_window + 1
                    && Some(self.role_window) != self.first_role_window
                    && self.role_returns == all_roles
                {
                    self.complete_role_windows += 1;
                } else {
                    self.complete_role_windows = 0;
                }
                self.role_window = window;
                self.role_returns = 0;
            }
        }
        let (quota, deadline, scope, id, generation) = grant.map_or((0, 0, 0, 0, 0), |grant| {
            let (class, role, domain) = grant.accounting_scope();
            let (slot, id, generation) = role.map_or((0, 0, 0), |(index, actor)| {
                self.first_role_window.get_or_insert(end.wall / WINDOW_NS);
                #[cfg(cyxia_startup_catalog)]
                if returned != 0 {
                    self.role_returns |= 1 << index;
                }
                (index as u64 + 1, actor.id, actor.generation)
            });
            let scope =
                (class as u64 + 1) | (slot << 8) | (u64::from(domain) << 16) | (returned << 32);
            (
                grant.reserved_ns(),
                grant.deadline_ns(),
                scope,
                id,
                generation,
            )
        });
        // Keep the raw PMU endpoint. The nested F02 debit has no role
        // grant. Its scope identifies GENERAL (0x80) or RT_SOFT (0x81).
        let (quota, scope, id, generation) = if let Some((cost, tid, realtime)) = scheduler {
            let epoch = V020_SIGNED_CPU_BUDGET_TRACE.header[6].load(Ordering::Relaxed);
            (cost, 0x80 | u64::from(realtime), tid, epoch)
        } else {
            (quota, scope, id, generation)
        };
        for (cell, word) in row.iter().zip([
            end.wall,
            end.cpu_tick,
            quota,
            deadline,
            scope,
            end.before,
            id,
            generation,
        ]) {
            cell.store(word, Ordering::Relaxed);
        }
        self.next += 1;
    }

    /// Wait for a complete role witness before sealing the prefix. A paid
    /// media turn may cross an aligned window without dispatching every role.
    pub(super) fn maybe_seal(
        &mut self,
        end: Sample,
        ledger: &Cpu0BudgetLedger,
        charged: u64,
        idle: u64,
    ) {
        #[cfg(cyxia_startup_catalog)]
        if self.complete_role_windows < 8 {
            return;
        }
        let _ = self.seal(end, ledger, charged, idle);
    }

    pub(super) fn seal(
        &mut self,
        end: Sample,
        ledger: &Cpu0BudgetLedger,
        charged: u64,
        idle: u64,
    ) -> Option<usize> {
        if self.sealed
            || self.next == CAPACITY
            || self
                .first_role_window
                .is_none_or(|window| end.wall / WINDOW_NS <= window + 8)
        {
            return None;
        }
        let header = &V020_SIGNED_CPU_BUDGET_TRACE.header;
        for (cell, word) in header[9..14].iter().zip([
            end.wall,
            end.cpu_tick,
            charged,
            ledger.max_window_upper_ns(),
            idle,
        ]) {
            cell.store(word, Ordering::Relaxed);
        }
        for (cell, class) in header[14..20].iter().zip(CLASSES) {
            let mut debit = ledger.lifetime_spent(class);
            // The prefix is a CPU0 PMU witness. A stopped worker's class
            // charge is included only in the shared budget, never this PMU.
            #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
            {
                debit = debit.checked_sub(ledger.remote_lifetime_spent(class))?;
            }
            if class == Class::Recovery {
                debit -= self.opening_recovery;
            }
            cell.store(debit, Ordering::Relaxed);
        }
        header[0].store(MAGIC, Ordering::Relaxed);
        header[1].store(VERSION, Ordering::Relaxed);
        header[2].store(self.next as u64, Ordering::Release);
        self.sealed = true;
        Some(self.next)
    }
}
