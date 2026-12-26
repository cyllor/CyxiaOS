//! CPU0-owned shared control accounting for the V0.19.9 reference machine.
//! Every dispatch is prepaid in one category, under a serialized EL1 owner.
//! No model-supplied time/role or scheduler migration is trusted. Actual timer
//! programming, CPU counter observation and task stop proof remain native
//! adapter duties; this ledger is not that adapter.
use super::{
    Error, Identity,
    role_manifest_v0199::{
        CONTROL_CPU, NativeRoleManifest, ROLE_COUNT, Role, ValidatedRoleManifest,
    },
};
pub use cyxia_contracts::CPU_ACCOUNTING_WINDOW_NS as WINDOW_NS;
pub const LIMIT_NS: u64 = 70_000_000;
pub const DECISION_DOMAIN_LIMIT_NS: u64 = 500_000;
/// Owner-approved startup-only Decision headroom. It applies only while the
/// staged cold-start control await is in progress; steady state keeps
/// `DECISION_DOMAIN_LIMIT_NS`, and no other class, role or window changes.
pub const STARTUP_DECISION_DOMAIN_LIMIT_NS: u64 = 1_500_000;
// 6ms of the 8ms coordination class belongs to model manager/supervisor.
// EL1 coordination and dispatch overhead must not borrow those role slots.
pub const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;
pub const CLASS_LIMITS: [u64; 6] = [
    30_000_000, 8_000_000, 7_500_000, 8_000_000, 8_000_000, 8_500_000,
];
#[cfg(feature = "unified-cpu-pool")]
pub mod domain_candidate;
#[cfg(feature = "v040-role-handoff")]
mod handoff;
#[cfg(feature = "v040-role-handoff")]
pub use handoff::WorkerReceipt;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Operations,
    Security,
    Decision,
    Coordination,
    Recovery,
    Optional,
}
impl Class {
    fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryWork {
    Audit,
    Role,
    File,
    Snapshot,
}

/// Alternate the durable storage owners with lifecycle work, then rotate
/// within each pair. CPU0 selects a ready owner in each eligible window.
#[derive(Default)]
pub struct RecoveryOrder {
    media_next: bool,
    role_next: bool,
    snapshot_next: bool,
}

impl RecoveryOrder {
    pub fn select(
        &mut self,
        audit: bool,
        role: bool,
        file: bool,
        snapshot: bool,
    ) -> Option<RecoveryWork> {
        let media = file || snapshot;
        if media && (self.media_next || !audit && !role) {
            self.media_next = false;
            if snapshot && (!file || self.snapshot_next) {
                self.snapshot_next = false;
                return Some(RecoveryWork::Snapshot);
            }
            self.snapshot_next = true;
            return Some(RecoveryWork::File);
        }
        if audit || role {
            self.media_next = media;
            if audit && (!role || !self.role_next) {
                self.role_next = true;
                return Some(RecoveryWork::Audit);
            }
            self.role_next = false;
            return Some(RecoveryWork::Role);
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Turn {
    serial: u64,
    window: u64,
    #[cfg(feature = "v040-role-handoff")]
    issued_ns: u64,
    #[cfg(feature = "v040-role-handoff")]
    worker_mask: u64,
    class: Class,
    actor: Option<Identity>,
    role_index: Option<usize>,
    domain: u16,
    deadline_ns: u64,
    reserved_ns: u64,
}
impl Turn {
    pub fn deadline_ns(self) -> u64 {
        self.deadline_ns
    }
    pub fn reserved_ns(self) -> u64 {
        self.reserved_ns
    }
    pub fn accounting_scope(self) -> (Class, Option<(usize, Identity)>, u16) {
        (self.class, self.role_index.zip(self.actor), self.domain)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settlement {
    pub actual_ns: u64,
    pub overrun: bool,
    pub crossed_window: bool,
}
/// Half-open CPU interval with a separately observed native counter debit.
/// Exact mode requires a real counter observation at EVERY aligned boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasuredSegment {
    pub start_ns: u64,
    pub end_ns: u64,
    pub cpu_ns: u64,
}
impl MeasuredSegment {
    pub(crate) fn measured_from(self, cursor: u64) -> bool {
        self.start_ns == cursor && self.end_ns >= cursor && self.cpu_ns <= self.end_ns - cursor
    }

    fn follows(self, cursor: u64) -> bool {
        self.measured_from(cursor)
            && self.end_ns > cursor
            && cursor / WINDOW_NS == (self.end_ns - 1) / WINDOW_NS
    }
}
/// One linear accounting ledger. It is deliberately not `Clone`: a second
/// consumable copy would shadow the same budget. Transactional staging inside
/// this module uses a private copy; handing custody to the default-off A09
/// domain candidate requires consuming this value and is refused with the
/// ledger returned when any state is live.
///
/// ```compile_fail,E0599
/// use cyxia_kernel_core::control_plane::role_budget_v0199::Cpu0BudgetLedger;
/// let ledger = Cpu0BudgetLedger::new();
/// let _shadow = ledger.clone();
/// ```
pub struct Cpu0BudgetLedger {
    window: Option<u64>,
    last_ns: u64,
    serial: u64,
    active: Option<Turn>,
    active_start_ns: u64,
    #[cfg(feature = "v040-role-handoff")]
    remote: handoff::RemoteRoles,
    spent: [u64; 6],
    role_spent: [u64; ROLE_COUNT],
    kernel_coordination_spent: u64,
    lifetime_spent: [u64; 6],
    max_window_upper_ns: u64,
    operations_seen: u16,
    security_count: u8,
    decision_spent: [u64; 15],
    startup_decision_headroom: bool,
    ordinary_closed: bool,
    continuous: bool,
}
impl Default for Cpu0BudgetLedger {
    fn default() -> Self {
        Self::new()
    }
}
impl Cpu0BudgetLedger {
    pub const fn new() -> Self {
        Self {
            window: None,
            last_ns: 0,
            serial: 0,
            active: None,
            active_start_ns: 0,
            #[cfg(feature = "v040-role-handoff")]
            remote: handoff::RemoteRoles::new(),
            spent: [0; 6],
            role_spent: [0; ROLE_COUNT],
            kernel_coordination_spent: 0,
            lifetime_spent: [0; 6],
            max_window_upper_ns: 0,
            operations_seen: 0,
            security_count: 0,
            decision_spent: [0; 15],
            startup_decision_headroom: false,
            ordinary_closed: false,
            continuous: false,
        }
    }

    /// Private staging copy for the transactional settlement paths. This is
    /// not a public `Clone`: the staged value is only ever installed back over
    /// the same ledger after the whole trace validates.
    fn staged_copy(&self) -> Self {
        Self {
            window: self.window,
            last_ns: self.last_ns,
            serial: self.serial,
            active: self.active,
            active_start_ns: self.active_start_ns,
            #[cfg(feature = "v040-role-handoff")]
            remote: self.remote,
            spent: self.spent,
            role_spent: self.role_spent,
            kernel_coordination_spent: self.kernel_coordination_spent,
            lifetime_spent: self.lifetime_spent,
            max_window_upper_ns: self.max_window_upper_ns,
            operations_seen: self.operations_seen,
            security_count: self.security_count,
            decision_spent: self.decision_spent,
            startup_decision_headroom: self.startup_decision_headroom,
            ordinary_closed: self.ordinary_closed,
            continuous: self.continuous,
        }
    }
    /// Native interval accounting starts at an authenticated observation
    /// before any admitted turn. Subsequent debit and reservation boundaries
    /// must be contiguous. A missing interval cannot be silently skipped by
    /// waiting for a new window. No exact split is inferred from wall time.
    pub fn start_continuous(
        &mut self,
        cpu: usize,
        initial_ns: u64,
        verify_origin: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.continuous
            || self.window.is_some()
            || self.active.is_some()
            || self.serial != 0
            || self.last_ns != 0
        {
            return Err(Error::Busy);
        }
        self.bind_continuous_origin(initial_ns, verify_origin)
    }

    /// Begin continuous accounting when the native, pre-admission bootstrap
    /// has settled its single initial EL1 Recovery grant and finished the
    /// media handoff. Keep that grant's lifetime and current-window charges.
    /// No running, prior ordinary, or already continuous ledger can rebase.
    pub fn start_continuous_after_bootstrap_recovery(
        &mut self,
        cpu: usize,
        initial_ns: u64,
        verify_origin: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.continuous || self.active.is_some() || self.serial != 1 {
            return Err(Error::Busy);
        }
        let recovery_spent = self.lifetime_spent(Class::Recovery);
        if recovery_spent == 0 || self.lifetime_total()? != recovery_spent {
            return Err(Error::Denied);
        }
        self.bind_continuous_origin(initial_ns, verify_origin)
    }

    fn bind_continuous_origin(
        &mut self,
        initial_ns: u64,
        verify_origin: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if initial_ns < self.last_ns {
            return Err(Error::Clock);
        }
        verify_origin()?;
        self.last_ns = initial_ns;
        self.continuous = true;
        Ok(())
    }
    /// Unavailable credit in this window. A detached role holds its full
    /// grant until settlement. Lifetime counters include only actual usage.
    pub fn spent(&self, class: Class) -> u64 {
        self.spent[class.index()]
    }
    pub fn aligned_window(&self) -> Option<u64> {
        self.window
    }
    /// Current Decision-domain cap for the active phase. Only the scoped
    /// cold-start await enables the startup headroom; steady state always
    /// returns `DECISION_DOMAIN_LIMIT_NS`.
    pub fn decision_limit_ns(&self) -> u64 {
        if self.startup_decision_headroom {
            STARTUP_DECISION_DOMAIN_LIMIT_NS
        } else {
            DECISION_DOMAIN_LIMIT_NS
        }
    }
    pub fn startup_decision_headroom(&self) -> bool {
        self.startup_decision_headroom
    }
    /// Enter or leave the owner-approved startup-only Decision headroom.
    /// The sole caller is the cold-start await scope, which restores the
    /// prior state on every return path. Steady-state admission never sets
    /// this flag; no other class, role or window limit changes.
    pub fn set_startup_decision_headroom(&mut self, active: bool) {
        self.startup_decision_headroom = active;
    }
    pub fn decision_credit(&self, domain: u16, now: u64) -> Result<u64, Error> {
        if !(1..=15).contains(&domain) {
            return Err(Error::Invalid);
        }
        if now < self.last_ns {
            return Err(Error::Clock);
        }
        let spent = if self.window == Some(now / WINDOW_NS) {
            self.decision_spent[usize::from(domain - 1)]
        } else {
            0
        };
        Ok(self.decision_limit_ns().saturating_sub(spent))
    }
    pub fn ordinary_closed(&self) -> bool {
        self.ordinary_closed
    }

    /// Permanently close ordinary admission while preserving existing charges,
    /// recovery quotas and the read-only diagnostic budget.
    pub fn close_ordinary(&mut self) {
        self.ordinary_closed = true;
    }
    pub fn kernel_coordination_spent(&self) -> u64 {
        self.kernel_coordination_spent
    }
    pub fn total_spent(&self) -> Result<u64, Error> {
        self.spent
            .iter()
            .try_fold(0u64, |sum, &v| sum.checked_add(v))
            .ok_or(Error::Exhausted)
    }
    /// Cumulative actual CPU time; never reset by a window or role reload.
    pub fn lifetime_spent(&self, class: Class) -> u64 {
        self.lifetime_spent[class.index()]
    }
    pub fn lifetime_total(&self) -> Result<u64, Error> {
        self.lifetime_spent
            .iter()
            .try_fold(0u64, |sum, &v| sum.checked_add(v))
            .ok_or(Error::Exhausted)
    }
    pub fn max_window_upper_ns(&self) -> u64 {
        self.max_window_upper_ns
    }

    /// Account a trusted continuous CPU0 interval outside all active turns.
    /// These intervals use the preallocated 2ms EL1 coordination envelope.
    /// They include scheduler bookkeeping and idle entry/return, not an
    /// invented elapsed-wall-time cost. Call at each dispatch boundary.
    ///
    /// When the interval straddles aligned windows, its actual CPU debit
    /// is made exactly once, to the later window. Check the conservative
    /// upper bound in BOTH endpoint windows (and implicitly all empty
    /// intervening windows). This can deny otherwise legal work, never
    /// manufacture unused credit. It is not a measured per-window split.
    pub fn account_coordination_gap(
        &mut self,
        cpu: usize,
        start_ns: u64,
        now_ns: u64,
        actual: u64,
    ) -> Result<Settlement, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if start_ns < self.last_ns || now_ns < start_ns {
            return Err(Error::Clock);
        }
        if self.continuous && start_ns != self.last_ns {
            self.ordinary_closed = true;
            return Err(Error::Clock);
        }
        self.time(start_ns)?;
        self.enter_window(start_ns)?;
        let idx = Class::Coordination.index();
        let checked_upper = |q: &Self| -> Result<(u64, bool), Error> {
            let total = q
                .total_spent()?
                .checked_add(actual)
                .ok_or(Error::Exhausted)?;
            let class = q.spent[idx].checked_add(actual).ok_or(Error::Exhausted)?;
            let kernel = q
                .kernel_coordination_spent
                .checked_add(actual)
                .ok_or(Error::Exhausted)?;
            Ok((
                total,
                total > LIMIT_NS
                    || class > CLASS_LIMITS[idx]
                    || kernel > KERNEL_COORDINATION_LIMIT_NS,
            ))
        };
        let (before, early_overrun) = checked_upper(self)?;
        // Debit only windows touched by the half-open interval. A zero-wall
        // interval can still have a CPU delta at the sampling resolution.
        let ending_ns = now_ns.saturating_sub(1).max(start_ns);
        let crossed = start_ns / WINDOW_NS != ending_ns / WINDOW_NS;
        self.time(now_ns)?;
        // The half-open interval normally stays in the same window.
        // No debit has been installed yet, so reuse the checked projection.
        let (after, late_overrun) = if crossed {
            self.enter_window(ending_ns)?;
            checked_upper(self)?
        } else {
            (before, early_overrun)
        };
        self.max_window_upper_ns = self.max_window_upper_ns.max(before).max(after);
        self.spent[idx] = self.spent[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        self.kernel_coordination_spent = self
            .kernel_coordination_spent
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        self.lifetime_spent[idx] = self.lifetime_spent[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let overrun = early_overrun || late_overrun;
        if overrun {
            self.ordinary_closed = true;
        }
        Ok(Settlement {
            actual_ns: actual,
            overrun,
            crossed_window: crossed,
        })
    }
    /// Exact coordination split when the trusted platform supplies actual
    /// aligned boundary samples. Unlike account_coordination_gap, this
    /// charges a segment ending at a boundary to its OLD window.
    /// Missing/late boundary evidence must use the conservative path;
    /// never interpolate PMU counts from wall time. The native verifier
    /// authenticates the whole trace and its independent endpoint delta.
    pub fn account_exact_coordination(
        &mut self,
        cpu: usize,
        segments: &[MeasuredSegment],
        observed_total: u64,
        verify_native: impl FnOnce(&[MeasuredSegment], u64) -> Result<(), Error>,
    ) -> Result<Settlement, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if segments.is_empty() || segments.len() > 64 {
            return Err(Error::Invalid);
        }
        let start = segments[0].start_ns;
        if self.continuous && start != self.last_ns {
            self.ordinary_closed = true;
            return Err(Error::Clock);
        }
        if start < self.last_ns || self.window.is_some() && start != self.last_ns {
            return Err(Error::Clock);
        }
        let mut cursor = start;
        let mut total = 0u64;
        for segment in segments {
            if !segment.follows(cursor) {
                return Err(Error::Clock);
            }
            total = total.checked_add(segment.cpu_ns).ok_or(Error::Exhausted)?;
            cursor = segment.end_ns;
        }
        if total != observed_total {
            return Err(Error::Denied);
        }
        verify_native(segments, total)?;
        // Stage accounting to prevent invalid later rows from consuming
        // a partial trace. The ledger is small and lives in protected EL1.
        let mut next = self.staged_copy();
        let idx = Class::Coordination.index();
        let mut overrun = false;
        for segment in segments {
            next.time(segment.start_ns)?;
            next.enter_window(segment.start_ns)?;
            next.spent[idx] = next.spent[idx]
                .checked_add(segment.cpu_ns)
                .ok_or(Error::Exhausted)?;
            next.kernel_coordination_spent = next
                .kernel_coordination_spent
                .checked_add(segment.cpu_ns)
                .ok_or(Error::Exhausted)?;
            next.lifetime_spent[idx] = next.lifetime_spent[idx]
                .checked_add(segment.cpu_ns)
                .ok_or(Error::Exhausted)?;
            let sum = next.total_spent()?;
            next.max_window_upper_ns = next.max_window_upper_ns.max(sum);
            overrun |= sum > LIMIT_NS
                || next.spent[idx] > CLASS_LIMITS[idx]
                || next.kernel_coordination_spent > KERNEL_COORDINATION_LIMIT_NS;
            next.time(segment.end_ns)?;
        }
        if overrun {
            next.ordinary_closed = true;
        }
        *self = next;
        Ok(Settlement {
            actual_ns: total,
            overrun,
            crossed_window: start / WINDOW_NS != (cursor - 1) / WINDOW_NS,
        })
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_ns {
            return Err(Error::Clock);
        }
        self.last_ns = now;
        Ok(())
    }
    fn enter_window(&mut self, now: u64) -> Result<u64, Error> {
        let w = now / WINDOW_NS;
        let end = w
            .checked_add(1)
            .and_then(|x| x.checked_mul(WINDOW_NS))
            .ok_or(Error::Clock)?;
        if self.window != Some(w) {
            if self.active.is_some() {
                return Err(Error::Busy);
            }
            self.window = Some(w);
            self.spent = [0; 6];
            self.role_spent = [0; ROLE_COUNT];
            self.kernel_coordination_spent = 0;
            self.operations_seen = 0;
            self.security_count = 0;
            self.decision_spent = [0; 15];
            // A new time window does not clear an observed execution fault.
        }
        Ok(end)
    }
    /// Authenticated live actor and actual CPU come from EL1 task metadata.
    /// The same ledger survives a role/model restart; changing identity
    /// cannot refill a category or a per-domain evaluation slot.
    // Stable wide budget API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_role(
        &mut self,
        manifest: &NativeRoleManifest,
        actor: Identity,
        cpu: usize,
        class: Class,
        domain: u16,
        requested: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        self.reserve_role_with_wall(
            manifest, actor, cpu, class, domain, requested, requested, now,
        )
    }
    /// CPU execution quota and wall-clock deadline are separate clocks.
    /// The native adapter must arm a conservative preemption timer and
    /// debit actual per-CPU execution time before closing this turn.
    // Stable wide budget API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_role_with_wall(
        &mut self,
        manifest: &NativeRoleManifest,
        actor: Identity,
        cpu: usize,
        class: Class,
        domain: u16,
        requested: u64,
        wall_ns: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        if wall_ns == 0 || wall_ns > 50_000_000 {
            return Err(Error::Invalid);
        }
        self.reserve_validated_role_with_wall(
            &manifest.validated()?,
            actor,
            cpu,
            class,
            domain,
            requested,
            wall_ns,
            now,
        )
    }
    /// Same admission rules with an immutable inventory validated before
    /// the turn. The caller must account for validation in coordination or
    /// recovery; the full-inventory check is not removed from CPU accounting.
    // Stable wide budget API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_validated_role_with_wall(
        &mut self,
        manifest: &ValidatedRoleManifest<'_>,
        actor: Identity,
        cpu: usize,
        class: Class,
        domain: u16,
        requested: u64,
        wall_ns: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        if wall_ns == 0 || wall_ns > 50_000_000 {
            return Err(Error::Invalid);
        }
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        let index = manifest
            .manifest()
            .members
            .iter()
            .position(|m| m.actor == actor)
            .ok_or(Error::Denied)?;
        self.reserve_indexed_role_with_wall(
            manifest, index, actor, cpu, class, domain, requested, wall_ns, now,
        )
    }
    /// A trusted scheduler already has the selected live manifest index.
    /// Recheck the exact actor (including generation) and CPU at that index,
    /// then use the identical admission/settlement ledger. No second
    /// eight-entry scan and no authority derived from the index alone.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_indexed_role_with_wall<const SERVICES: bool>(
        &mut self,
        manifest: &ValidatedRoleManifest<'_, SERVICES>,
        index: usize,
        actor: Identity,
        cpu: usize,
        class: Class,
        domain: u16,
        requested: u64,
        wall_ns: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        if wall_ns == 0 || wall_ns > 50_000_000 {
            return Err(Error::Invalid);
        }
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        let member = manifest
            .manifest()
            .members
            .get(index)
            .ok_or(Error::Denied)?;
        if member.actor != actor {
            return Err(Error::Denied);
        }
        let allowed = matches!(
            (member.role, class),
            (Role::Operations, Class::Operations | Class::Optional)
                | (Role::Security, Class::Security)
                | (
                    Role::DeterministicController | Role::Publisher,
                    Class::Decision
                )
                | (Role::Supervisor | Role::ModelManager, Class::Coordination)
                | (Role::Validator | Role::Learner, Class::Optional)
        );
        if !allowed {
            return Err(Error::Denied);
        }
        let turn = self.reserve(
            Some(actor),
            Some((index, member.control_ns_per_100ms)),
            class,
            domain,
            requested,
            wall_ns,
            now,
            false,
        )?;
        #[cfg(feature = "v040-role-handoff")]
        let turn = {
            let authorized = Turn {
                worker_mask: member.cpu_mask,
                ..turn
            };
            self.active = Some(authorized);
            authorized
        };
        Ok(turn)
    }
    /// Separate trusted EL1 recovery/coordination entry. There is no user
    /// request field that can select this authority.
    pub fn reserve_kernel(
        &mut self,
        cpu: usize,
        class: Class,
        requested: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        self.reserve_kernel_with_wall(cpu, class, requested, requested, now)
    }
    pub fn reserve_kernel_with_wall(
        &mut self,
        cpu: usize,
        class: Class,
        requested: u64,
        wall_ns: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        if cpu != CONTROL_CPU || !matches!(class, Class::Coordination | Class::Recovery) {
            return Err(Error::Denied);
        }
        if wall_ns == 0 || wall_ns > 50_000_000 {
            return Err(Error::Invalid);
        }
        self.reserve(None, None, class, 0, requested, wall_ns, now, false)
    }

    /// Prepay a trusted, read-only EL1 health diagnostic during containment.
    /// This uses the existing coordination limit and leaves the ordinary
    /// admission latch set. The caller must expose no ordinary control work.
    pub fn reserve_readonly_diagnostic(
        &mut self,
        cpu: usize,
        requested: u64,
        now: u64,
    ) -> Result<Turn, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        self.reserve(
            None,
            None,
            Class::Coordination,
            0,
            requested,
            requested,
            now,
            true,
        )
    }
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn reserve(
        &mut self,
        actor: Option<Identity>,
        role: Option<(usize, u64)>,
        class: Class,
        domain: u16,
        requested: u64,
        wall_ns: u64,
        now: u64,
        readonly_diagnostic: bool,
    ) -> Result<Turn, Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if self.continuous && now != self.last_ns {
            self.ordinary_closed = true;
            return Err(Error::Clock);
        }
        self.time(now)?;
        if self.ordinary_closed && class != Class::Recovery && !readonly_diagnostic {
            return Err(Error::Denied);
        }
        #[cfg(feature = "v040-role-handoff")]
        if let Some((index, _)) = role
            && self.remote.blocks(index, now)
        {
            return Err(Error::Exhausted);
        }
        let end = self.enter_window(now)?;
        let total = self
            .spent
            .iter()
            .try_fold(0u64, |sum, &v| sum.checked_add(v))
            .ok_or(Error::Exhausted)?;
        if requested == 0
            || requested > end - now
            || requested > LIMIT_NS.saturating_sub(total)
            || requested > CLASS_LIMITS[class.index()].saturating_sub(self.spent[class.index()])
        {
            return Err(Error::Exhausted);
        }
        if let Some((index, quota)) = role
            && requested > quota.saturating_sub(self.role_spent[index])
        {
            return Err(Error::Exhausted);
        }
        if actor.is_none()
            && class == Class::Coordination
            && requested
                > KERNEL_COORDINATION_LIMIT_NS.saturating_sub(self.kernel_coordination_spent)
        {
            return Err(Error::Exhausted);
        }
        let mut bit = 0u16;
        match class {
            Class::Operations => {
                if !(1..=15).contains(&domain) {
                    return Err(Error::Invalid);
                }
                bit = 1u16 << (domain - 1);
                if requested > 2_000_000 || self.operations_seen & bit != 0 {
                    return Err(Error::Exhausted);
                }
            }
            Class::Security => {
                if !(1..=15).contains(&domain) {
                    return Err(Error::Invalid);
                }
                if requested > 2_000_000 || self.security_count >= 4 {
                    return Err(Error::Exhausted);
                }
            }
            Class::Decision => {
                if requested > self.decision_credit(domain, now)? {
                    return Err(Error::Exhausted);
                }
            }
            _ => {
                if domain != 0 {
                    return Err(Error::Invalid);
                }
            }
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let turn = Turn {
            serial,
            window: now / WINDOW_NS,
            #[cfg(feature = "v040-role-handoff")]
            issued_ns: now,
            #[cfg(feature = "v040-role-handoff")]
            worker_mask: 0,
            class,
            actor,
            role_index: role.map(|(index, _)| index),
            domain,
            deadline_ns: end.min(now.checked_add(wall_ns).ok_or(Error::Clock)?),
            reserved_ns: requested,
        };
        self.serial = serial;
        self.active = Some(turn);
        self.active_start_ns = now;
        self.operations_seen |= bit;
        if class == Class::Security {
            self.security_count += 1;
        }
        Ok(turn)
    }
    /// Settle a stopped role or kernel turn using independently measured
    /// CPU-counter intervals at every aligned boundary. Unlike the
    /// conservative scalar settlement, an interval ending exactly at a
    /// boundary belongs to the old window. Crossing beyond the prepaid
    /// wall deadline still closes ordinary admission; exact measurement
    /// cannot excuse an overrun or create more reservation credit.
    /// All segment metadata is staged before committing the ledger.
    pub fn settle_measured(
        &mut self,
        cpu: usize,
        turn: Turn,
        segments: &[MeasuredSegment],
        observed_total: u64,
        verify_native: impl FnOnce(&[MeasuredSegment], u64) -> Result<(), Error>,
    ) -> Result<Settlement, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.active != Some(turn) {
            return Err(Error::Stale);
        }
        if segments.is_empty() || segments.len() > 64 {
            return Err(Error::Invalid);
        }
        let start = self.active_start_ns;
        if start / WINDOW_NS != turn.window || segments[0].start_ns != start {
            return Err(Error::Clock);
        }
        let mut cursor = start;
        let mut total = 0u64;
        for s in segments {
            if !s.follows(cursor) {
                return Err(Error::Clock);
            }
            total = total.checked_add(s.cpu_ns).ok_or(Error::Exhausted)?;
            cursor = s.end_ns;
        }
        if cursor < self.last_ns {
            return Err(Error::Clock);
        }
        if total != observed_total {
            return Err(Error::Denied);
        }
        verify_native(segments, total)?;
        let mut next = self.staged_copy();
        next.active = None;
        next.active_start_ns = 0;
        let idx = turn.class.index();
        let kernel_coord = turn.actor.is_none() && turn.class == Class::Coordination;
        let crossed = (cursor - 1) / WINDOW_NS != turn.window;
        let mut overrun = total > turn.reserved_ns || cursor > turn.deadline_ns;
        for s in segments {
            let old = next.window;
            next.time(s.start_ns)?;
            next.enter_window(s.start_ns)?;
            if old != next.window {
                // An overrun tail is real activity in the subsequent
                // window, not a fresh discretionary evaluation.
                if turn.class == Class::Operations {
                    next.operations_seen |= 1u16 << (turn.domain - 1);
                }
                if turn.class == Class::Security {
                    next.security_count = 1;
                }
            }
            next.spent[idx] = next.spent[idx]
                .checked_add(s.cpu_ns)
                .ok_or(Error::Exhausted)?;
            next.lifetime_spent[idx] = next.lifetime_spent[idx]
                .checked_add(s.cpu_ns)
                .ok_or(Error::Exhausted)?;
            if let Some(i) = turn.role_index {
                next.role_spent[i] = next.role_spent[i]
                    .checked_add(s.cpu_ns)
                    .ok_or(Error::Exhausted)?;
            }
            if turn.class == Class::Decision {
                let d = &mut next.decision_spent[usize::from(turn.domain - 1)];
                *d = d.checked_add(s.cpu_ns).ok_or(Error::Exhausted)?;
                overrun |= *d > next.decision_limit_ns();
            }
            if kernel_coord {
                next.kernel_coordination_spent = next
                    .kernel_coordination_spent
                    .checked_add(s.cpu_ns)
                    .ok_or(Error::Exhausted)?;
                overrun |= next.kernel_coordination_spent > KERNEL_COORDINATION_LIMIT_NS;
            }
            let sum = next.total_spent()?;
            next.max_window_upper_ns = next.max_window_upper_ns.max(sum);
            overrun |= sum > LIMIT_NS || next.spent[idx] > CLASS_LIMITS[idx];
            next.time(s.end_ns)?;
        }
        if overrun || crossed {
            next.ordinary_closed = true;
        }
        *self = next;
        Ok(Settlement {
            actual_ns: total,
            overrun,
            crossed_window: crossed,
        })
    }

    /// Only after the exact native context has returned/stopped and its
    /// actual CPU counter interval is known. A bad clock retains ownership.
    /// Actual overrun is charged, never clamped to the prepaid reservation.
    /// Cross-window completion conservatively carries the entire observed
    /// charge into the last touched window and closes ordinary admission.
    /// Stopping at the aligned boundary still belongs to the prepaid window.
    pub fn settle(
        &mut self,
        cpu: usize,
        turn: Turn,
        actual: u64,
        now: u64,
    ) -> Result<Settlement, Error> {
        if cpu != CONTROL_CPU {
            return Err(Error::Denied);
        }
        if self.active != Some(turn) {
            return Err(Error::Stale);
        }
        self.time(now)?;
        let ending_ns = now.saturating_sub(1).max(self.active_start_ns);
        let ending_window = ending_ns / WINDOW_NS;
        let crossed = ending_window != turn.window;
        let mut overrun = actual > turn.reserved_ns || now > turn.deadline_ns;
        let idx = turn.class.index();
        let total = self.spent[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let lifetime = self.lifetime_spent[idx]
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let upper = self
            .total_spent()?
            .checked_add(actual)
            .ok_or(Error::Exhausted)?;
        let decision = if turn.class == Class::Decision {
            Some(
                self.decision_spent[usize::from(turn.domain - 1)]
                    .checked_add(actual)
                    .ok_or(Error::Exhausted)?,
            )
        } else {
            None
        };
        if let Some(spent) = decision {
            // Mirror the actual per-window charge: a crossing turn leaves
            // only its tail in the ending window. Startup headroom, when
            // active, is the limit checked here and by `decision_credit`.
            let charged = if crossed { actual } else { spent };
            overrun |= charged > self.decision_limit_ns();
        }
        let role_total = match turn.role_index {
            Some(index) => Some((
                index,
                self.role_spent[index]
                    .checked_add(actual)
                    .ok_or(Error::Exhausted)?,
            )),
            None => None,
        };
        let kernel_coordination = turn.class == Class::Coordination && turn.role_index.is_none();
        let kernel_total = if kernel_coordination {
            self.kernel_coordination_spent
                .checked_add(actual)
                .ok_or(Error::Exhausted)?
        } else {
            self.kernel_coordination_spent
        };
        if crossed {
            self.window = Some(ending_window);
            self.spent = [0; 6];
            self.role_spent = [0; ROLE_COUNT];
            self.kernel_coordination_spent = if kernel_coordination { actual } else { 0 };
            self.operations_seen = 0;
            self.security_count = 0;
            self.decision_spent = [0; 15];
            self.spent[idx] = actual;
            if let Some((index, _)) = role_total {
                self.role_spent[index] = actual;
            }
            if turn.class == Class::Decision {
                self.decision_spent[usize::from(turn.domain - 1)] = actual;
            }
        } else {
            self.kernel_coordination_spent = kernel_total;
            self.spent[idx] = total;
            if let Some((index, v)) = role_total {
                self.role_spent[index] = v;
            }
            if let Some(v) = decision {
                self.decision_spent[usize::from(turn.domain - 1)] = v;
            }
        }
        self.lifetime_spent[idx] = lifetime;
        // Same window: the committed sum equals upper. Across a boundary
        // the new window holds only actual, already included in upper.
        self.max_window_upper_ns = self.max_window_upper_ns.max(upper);
        self.active = None;
        self.active_start_ns = 0;
        if crossed || overrun {
            self.ordinary_closed = true;
        }
        Ok(Settlement {
            actual_ns: actual,
            overrun,
            crossed_window: crossed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sustained_recovery_work_services_each_owner() {
        use RecoveryWork::{Audit, File, Role, Snapshot};

        let mut order = RecoveryOrder::default();
        let turns: [_; 8] = core::array::from_fn(|_| order.select(true, true, true, true));
        assert_eq!(
            turns,
            [Audit, File, Role, Snapshot, Audit, File, Role, Snapshot].map(Some)
        );

        let mut order = RecoveryOrder::default();
        assert_eq!(order.select(false, false, true, false), Some(File));
        assert_eq!(order.select(false, false, true, true), Some(Snapshot));
        assert_eq!(order.select(false, false, false, false), None);
        assert_eq!(order.select(false, true, false, false), Some(Role));
    }
    use crate::control_plane::role_manifest_v0199::{
        NativeRole, PAGE_SIZE, PrivateRegion, REQUIRED_ONLINE_MASK, ROLES,
    };
    pub(super) fn manifest() -> NativeRoleManifest {
        NativeRoleManifest {
            online_mask: REQUIRED_ONLINE_MASK,
            members: core::array::from_fn(|i| NativeRole {
                role: ROLES[i],
                actor: Identity {
                    id: i as u64 + 1,
                    generation: 1,
                },
                ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
                private_rw: PrivateRegion {
                    base: 0x200000 + i as u64 * 0x10000,
                    bytes: PAGE_SIZE,
                },
                caps: ROLES[i].allowed_caps(),
                control_ns_per_100ms: [
                    30_000_000, 8_000_000, 4_000_000, 3_500_000, 4_000_000, 3_000_000, 4_500_000,
                    3_000_000,
                ][i],
                cpu_mask: 1,
                thread_count: 1,
                endpoint_id: i as u64 + 1,
            }),
            other_protected_pool_bytes: 5 * 1024 * 1024,
            other_control_ns_per_100ms: 10_000_000,
        }
    }
    #[test]
    fn lifecycle_dispatch_requires_an_unprivileged_manifest_and_prepaid_turn() {
        let mut m = manifest();
        assert!(m.validated_lifecycle().is_err());
        for member in &mut m.members {
            member.actor.id = u64::from(member.role.id());
            member.caps = 0;
            member.endpoint_id = 0;
        }
        assert!(m.validated().is_err());
        let lifecycle = m.validated_lifecycle().unwrap();
        let controller = m.members[2];
        let mut ledger = Cpu0BudgetLedger::new();
        assert_eq!(
            ledger.reserve_indexed_role_with_wall(
                &lifecycle,
                2,
                controller.actor,
                1,
                Class::Decision,
                1,
                250_000,
                1_000_000,
                100,
            ),
            Err(Error::Denied)
        );
        let reserved = ledger
            .reserve_indexed_role_with_wall(
                &lifecycle,
                2,
                controller.actor,
                0,
                Class::Decision,
                1,
                250_000,
                1_000_000,
                100,
            )
            .unwrap();
        assert_eq!(
            reserved.accounting_scope(),
            (Class::Decision, Some((2, controller.actor)), 1),
        );
        ledger.settle(0, reserved, 100, 200).unwrap();
        assert_eq!(ledger.spent(Class::Decision), 100);

        m.members[2].caps = controller.role.allowed_caps();
        assert!(m.validated_lifecycle().is_err());
        m.members[2].caps = 0;
        m.members[2].endpoint_id = 11;
        assert!(m.validated_lifecycle().is_err());
        m.members[2].endpoint_id = 0;
        m.members[2].actor.id = 20;
        assert!(m.validated_lifecycle().is_err());
    }

    #[test]
    fn continuous_accounting_cannot_skip_unsampled_interval_for_a_new_grant() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        q.start_continuous(0, 100, || Ok(())).unwrap();
        q.account_coordination_gap(0, 100, 110, 5).unwrap();
        assert_eq!(
            q.reserve_role_with_wall(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                120
            ),
            Err(Error::Clock)
        );
        assert!(q.ordinary_closed());
        assert_eq!(q.lifetime_total(), Ok(5));
        assert_eq!(
            q.account_coordination_gap(0, 120, 130, 5),
            Err(Error::Clock)
        );
        q.account_coordination_gap(0, 110, 130, 10).unwrap();
        assert_eq!(
            q.reserve_role_with_wall(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                130
            ),
            Err(Error::Denied)
        );
        let t = q
            .reserve_kernel_with_wall(0, Class::Recovery, 100, 1000, 130)
            .unwrap();
        q.settle(0, t, 10, 140).unwrap();
        assert_eq!(q.lifetime_total(), Ok(25));
    }
    #[test]
    fn bootstrap_recovery_handoff_preserves_the_existing_window_and_continuity() {
        let mut q = Cpu0BudgetLedger::new();
        let recovery = q
            .reserve_kernel(0, Class::Recovery, 8_000_000, 10_000_000)
            .unwrap();
        q.settle(0, recovery, 700_000, 11_000_000).unwrap();
        let origin = 12_000_000;
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(0, origin, || Err(Error::Denied)),
            Err(Error::Denied)
        );
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(1, origin, || Ok(())),
            Err(Error::Denied)
        );
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(0, 10_000_000, || Ok(())),
            Err(Error::Clock)
        );
        q.start_continuous_after_bootstrap_recovery(0, origin, || Ok(()))
            .unwrap();
        assert_eq!(q.spent(Class::Recovery), 700_000);
        assert_eq!(
            q.reserve_kernel(0, Class::Recovery, 8_000_000, origin),
            Err(Error::Exhausted)
        );
        let gap = q
            .account_coordination_gap(0, origin, WINDOW_NS + 10, 300_000)
            .unwrap();
        assert!(gap.crossed_window && !gap.overrun);
        assert_eq!(q.lifetime_total(), Ok(1_000_000));
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(0, WINDOW_NS + 20, || Ok(())),
            Err(Error::Busy)
        );
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 100, WINDOW_NS + 20),
            Err(Error::Clock)
        );
        assert!(q.ordinary_closed());
    }

    #[test]
    fn only_a_settled_bootstrap_recovery_can_handoff_continuous_accounting() {
        let mut q = Cpu0BudgetLedger::new();
        let recovery = q.reserve_kernel(0, Class::Recovery, 100, 10).unwrap();
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(0, 20, || Ok(())),
            Err(Error::Busy)
        );
        q.settle(0, recovery, 10, 110).unwrap();
        q.reserve_kernel(0, Class::Coordination, 100, 110)
            .and_then(|grant| q.settle(0, grant, 0, 120))
            .unwrap();
        assert_eq!(
            q.start_continuous_after_bootstrap_recovery(0, 120, || Ok(())),
            Err(Error::Busy)
        );
    }

    #[test]
    fn measured_role_turn_retains_exact_boundary_charge_and_closes_real_overrun() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        let start = WINDOW_NS - 250_000;
        let t = q
            .reserve_role_with_wall(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                250_000,
                250_000,
                start,
            )
            .unwrap();
        let a = [MeasuredSegment {
            start_ns: start,
            end_ns: WINDOW_NS,
            cpu_ns: 250_000,
        }];
        assert_eq!(
            q.reserve_kernel(0, Class::Recovery, 1, WINDOW_NS),
            Err(Error::Busy)
        );
        assert_eq!(
            q.settle_measured(0, t, &a, 249_999, |_, _| panic!()),
            Err(Error::Denied)
        );
        assert_eq!(
            q.settle_measured(0, t, &a, 250_000, |_, _| Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert_eq!(q.lifetime_total(), Ok(0));
        let r = q.settle_measured(0, t, &a, 250_000, |_, _| Ok(())).unwrap();
        assert!(!r.crossed_window && !r.overrun && !q.ordinary_closed());
        assert_eq!(q.spent(Class::Decision), 250_000);
        assert_eq!(q.lifetime_total(), Ok(250_000));
        let next = q
            .reserve_role_with_wall(
                &m,
                m.members[3].actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                WINDOW_NS,
            )
            .unwrap();
        q.settle(0, next, 100_000, WINDOW_NS + 100_000).unwrap();
        let start = 2 * WINDOW_NS - 250_000;
        let t = q
            .reserve_role_with_wall(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                250_000,
                250_000,
                start,
            )
            .unwrap();
        let b = [
            MeasuredSegment {
                start_ns: start,
                end_ns: 2 * WINDOW_NS,
                cpu_ns: 240_000,
            },
            MeasuredSegment {
                start_ns: 2 * WINDOW_NS,
                end_ns: 2 * WINDOW_NS + 20_000,
                cpu_ns: 20_000,
            },
        ];
        let r = q.settle_measured(0, t, &b, 260_000, |_, _| Ok(())).unwrap();
        assert!(r.overrun && r.crossed_window && q.ordinary_closed());
        assert_eq!(q.spent(Class::Decision), 20_000);
        assert_eq!(q.lifetime_total(), Ok(610_000));
        assert_eq!(q.max_window_upper_ns(), 340_000);
        assert_eq!(
            q.reserve_role(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                1,
                3 * WINDOW_NS
            ),
            Err(Error::Denied)
        );
    }
    #[test]
    fn measured_boundary_split_conserves_debit_and_never_invents_credit() {
        let mut q = Cpu0BudgetLedger::new();
        let start = WINDOW_NS - 2_000_000;
        let segments = [
            MeasuredSegment {
                start_ns: start,
                end_ns: WINDOW_NS,
                cpu_ns: 1_500_000,
            },
            MeasuredSegment {
                start_ns: WINDOW_NS,
                end_ns: WINDOW_NS + 2_000_000,
                cpu_ns: 1_500_000,
            },
        ];
        assert_eq!(
            q.account_exact_coordination(0, &segments, 2_999_999, |_, _| panic!()),
            Err(Error::Denied)
        );
        assert_eq!(
            q.account_exact_coordination(0, &segments, 3_000_000, |_, _| Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert_eq!(q.lifetime_total(), Ok(0));
        let receipt = q
            .account_exact_coordination(0, &segments, 3_000_000, |_, _| Ok(()))
            .unwrap();
        assert!(receipt.crossed_window && !receipt.overrun);
        assert_eq!(q.lifetime_total(), Ok(3_000_000));
        assert_eq!(q.kernel_coordination_spent(), 1_500_000);
        assert_eq!(q.max_window_upper_ns(), 1_500_000);
        let extra = [MeasuredSegment {
            start_ns: WINDOW_NS + 2_000_000,
            end_ns: WINDOW_NS + 3_000_000,
            cpu_ns: 500_001,
        }];
        assert!(
            q.account_exact_coordination(0, &extra, 500_001, |_, _| Ok(()))
                .unwrap()
                .overrun
        );
        assert!(q.ordinary_closed());
        assert_eq!(q.lifetime_total(), Ok(3_500_001));
    }

    #[test]
    fn an_impossible_exact_segment_cannot_consume_coordination_or_settle_a_turn() {
        let mut q = Cpu0BudgetLedger::new();
        q.start_continuous(0, 100, || Ok(())).unwrap();
        let impossible = [MeasuredSegment {
            start_ns: 100,
            end_ns: 101,
            cpu_ns: 2,
        }];
        assert_eq!(
            q.account_exact_coordination(0, &impossible, 2, |_, _| Ok(())),
            Err(Error::Clock)
        );
        let turn = q.reserve_kernel(0, Class::Coordination, 10, 100).unwrap();
        assert_eq!(
            q.settle_measured(0, turn, &impossible, 2, |_, _| Ok(())),
            Err(Error::Clock)
        );
        assert_eq!(q.lifetime_total(), Ok(0));
        assert_eq!(
            q.reserve_kernel(0, Class::Recovery, 1, 100),
            Err(Error::Busy)
        );
        let possible = [MeasuredSegment {
            cpu_ns: 1,
            ..impossible[0]
        }];
        assert_eq!(
            q.settle_measured(0, turn, &possible, 1, |_, _| Ok(()))
                .unwrap()
                .actual_ns,
            1
        );
    }

    #[test]
    fn g1_control_window_retains_full_recovery_debit() {
        let manifest = manifest();
        let mut ledger = Cpu0BudgetLedger::new();
        let mut now = 0;
        ledger.start_continuous(0, now, || Ok(())).unwrap();
        let settle = |ledger: &mut Cpu0BudgetLedger, turn: Turn, now: &mut u64| {
            let duration = turn.reserved_ns();
            let sample = [MeasuredSegment {
                start_ns: *now,
                end_ns: *now + duration,
                cpu_ns: duration,
            }];
            let result = ledger
                .settle_measured(0, turn, &sample, duration, |_, _| Ok(()))
                .unwrap();
            assert_eq!(result.actual_ns, duration);
            assert!(!result.overrun && !result.crossed_window);
            *now += duration;
        };
        let run_role =
            |ledger: &mut Cpu0BudgetLedger, now: &mut u64, role: usize, class, domain, ns| {
                let turn = ledger
                    .reserve_role(
                        &manifest,
                        manifest.members[role].actor,
                        0,
                        class,
                        domain,
                        ns,
                        *now,
                    )
                    .unwrap();
                settle(ledger, turn, now);
            };
        for domain in 1..=15 {
            run_role(
                &mut ledger,
                &mut now,
                0,
                Class::Operations,
                domain,
                2_000_000,
            );
            let role = if domain <= 8 { 2 } else { 3 };
            run_role(
                &mut ledger,
                &mut now,
                role,
                Class::Decision,
                domain,
                DECISION_DOMAIN_LIMIT_NS,
            );
        }
        for domain in 1..=4 {
            run_role(&mut ledger, &mut now, 1, Class::Security, domain, 2_000_000);
        }
        run_role(&mut ledger, &mut now, 5, Class::Coordination, 0, 3_000_000);
        run_role(&mut ledger, &mut now, 7, Class::Coordination, 0, 3_000_000);
        let coordination = ledger
            .reserve_kernel(0, Class::Coordination, 2_000_000, now)
            .unwrap();
        settle(&mut ledger, coordination, &mut now);
        run_role(&mut ledger, &mut now, 4, Class::Optional, 0, 4_000_000);
        run_role(&mut ledger, &mut now, 6, Class::Optional, 0, 4_500_000);
        assert_eq!(ledger.total_spent(), Ok(62_000_000));
        assert_eq!(ledger.spent(Class::Recovery), 0);
        assert_eq!(
            ledger.reserve_kernel(0, Class::Coordination, 1, now),
            Err(Error::Exhausted)
        );

        let recovery = ledger
            .reserve_kernel(0, Class::Recovery, 8_000_000, now)
            .unwrap();
        assert_eq!(
            ledger.reserve_kernel(0, Class::Coordination, 1, now),
            Err(Error::Busy)
        );
        settle(&mut ledger, recovery, &mut now);
        assert_eq!(ledger.spent(Class::Recovery), 8_000_000);
        assert_eq!(ledger.total_spent(), Ok(70_000_000));
        assert_eq!(
            ledger.reserve_kernel(0, Class::Recovery, 1, now),
            Err(Error::Exhausted)
        );
        assert!(!ledger.ordinary_closed());
    }

    #[test]
    fn fixed_categories_share_single_cpu_and_recovery_cannot_be_borrowed() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        let ops = m.members[0].actor;
        let sec = m.members[1].actor;
        let ctl = m.members[2].actor;
        let pubr = m.members[3].actor;
        let learner = m.members[6].actor;
        assert_eq!(CLASS_LIMITS.iter().sum::<u64>(), LIMIT_NS);
        assert_eq!(
            q.reserve_role(&m, ops, 1, Class::Operations, 1, 1, 0),
            Err(Error::Denied)
        );
        assert_eq!(
            q.reserve_role(&m, ops, 0, Class::Recovery, 0, 1, 0),
            Err(Error::Denied)
        );
        assert_eq!(
            q.reserve_role(&m, learner, 0, Class::Optional, 0, 8_500_001, 0),
            Err(Error::Exhausted)
        );
        let a = q
            .reserve_role(&m, learner, 0, Class::Optional, 0, 4_500_000, 0)
            .unwrap();
        assert_eq!(q.reserve_kernel(0, Class::Recovery, 1, 0), Err(Error::Busy));
        q.settle(0, a, 4_500_000, 4_500_000).unwrap();
        assert_eq!(
            q.reserve_role(&m, learner, 0, Class::Optional, 0, 1, 4_500_000),
            Err(Error::Exhausted)
        );
        let a = q
            .reserve_role(
                &m,
                m.members[4].actor,
                0,
                Class::Optional,
                0,
                4_000_000,
                4_500_000,
            )
            .unwrap();
        q.settle(0, a, 4_000_000, 8_500_000).unwrap();
        let r = q
            .reserve_kernel(0, Class::Recovery, 8_000_000, 8_500_000)
            .unwrap();
        q.settle(0, r, 8_000_000, 16_500_000).unwrap();
        let a = q
            .reserve_role(&m, ctl, 0, Class::Decision, 1, 300_000, 17_000_000)
            .unwrap();
        q.settle(0, a, 300_000, 17_300_000).unwrap();
        assert_eq!(q.decision_credit(1, 17_300_000), Ok(200_000));
        assert_eq!(
            q.decision_credit(2, 17_300_000),
            Ok(DECISION_DOMAIN_LIMIT_NS)
        );
        assert_eq!(
            q.decision_credit(1, WINDOW_NS),
            Ok(DECISION_DOMAIN_LIMIT_NS)
        );
        assert_eq!(q.decision_credit(1, 17_299_999), Err(Error::Clock));
        assert_eq!(q.decision_credit(0, 17_300_000), Err(Error::Invalid));
        assert_eq!(
            q.reserve_role(&m, pubr, 0, Class::Decision, 1, 200_001, 17_300_000),
            Err(Error::Exhausted)
        );
        let a = q
            .reserve_role(&m, pubr, 0, Class::Decision, 1, 200_000, 17_300_000)
            .unwrap();
        q.settle(0, a, 200_000, 17_500_000).unwrap();
        assert_eq!(q.decision_credit(1, 17_500_000), Ok(0));
        let a = q
            .reserve_role(&m, ops, 0, Class::Operations, 1, 2_000_000, 18_000_000)
            .unwrap();
        q.settle(0, a, 1_000_000, 19_000_000).unwrap();
        assert_eq!(
            q.reserve_role(&m, ops, 0, Class::Operations, 1, 1, 19_000_000),
            Err(Error::Exhausted)
        );
        let mut restarted = m;
        restarted.members[0].actor.generation += 1;
        assert_eq!(
            q.reserve_role(
                &restarted,
                restarted.members[0].actor,
                0,
                Class::Operations,
                1,
                1,
                19_000_000
            ),
            Err(Error::Exhausted)
        );
        for i in 0..4 {
            let t = q
                .reserve_role(
                    &m,
                    sec,
                    0,
                    Class::Security,
                    12,
                    2_000_000,
                    20_000_000 + i * 2_000_000,
                )
                .unwrap();
            q.settle(0, t, 2_000_000, 22_000_000 + i * 2_000_000)
                .unwrap();
        }
        assert_eq!(
            q.reserve_role(&m, sec, 0, Class::Security, 12, 1, 28_000_000),
            Err(Error::Exhausted)
        );
    }
    #[test]
    fn kernel_coordination_is_prepaid_and_cannot_borrow_role_or_recovery_credit() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 2_000_001, 0),
            Err(Error::Exhausted)
        );
        let a = q
            .reserve_kernel(0, Class::Coordination, 2_000_000, 0)
            .unwrap();
        q.settle(0, a, 2_000_000, 2_000_000).unwrap();
        assert_eq!(q.kernel_coordination_spent(), 2_000_000);
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 1, 2_000_000),
            Err(Error::Exhausted)
        );
        for i in [5, 7] {
            let t = q
                .reserve_role(
                    &m,
                    m.members[i].actor,
                    0,
                    Class::Coordination,
                    0,
                    3_000_000,
                    3_000_000 * i as u64,
                )
                .unwrap();
            q.settle(0, t, 3_000_000, 3_000_000 * (i as u64 + 1))
                .unwrap();
        }
        assert_eq!(q.spent(Class::Coordination), 8_000_000);
        let r = q
            .reserve_kernel(0, Class::Recovery, 8_000_000, 30_000_000)
            .unwrap();
        q.settle(0, r, 8_000_000, 38_000_000).unwrap();
        assert_eq!(q.total_spent(), Ok(16_000_000));
        let a = q
            .reserve_kernel(0, Class::Coordination, 2_000_000, WINDOW_NS)
            .unwrap();
        q.settle(0, a, 1_000_000, WINDOW_NS + 1_000_000).unwrap();
        assert_eq!(q.kernel_coordination_spent(), 1_000_000);
    }
    #[test]
    fn scalar_turn_stopped_at_boundary_uses_prepaid_window() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        let began = WINDOW_NS - 100;
        q.start_continuous(0, began, || Ok(())).unwrap();
        let turn = q
            .reserve_role(&m, m.members[0].actor, 0, Class::Operations, 1, 100, began)
            .unwrap();
        let receipt = q.settle(0, turn, 100, WINDOW_NS).unwrap();
        assert!(!receipt.crossed_window && !receipt.overrun);
        assert_eq!(q.spent(Class::Operations), 100);
        let next = q
            .reserve_kernel(0, Class::Coordination, 100, WINDOW_NS)
            .unwrap();
        q.settle(0, next, 100, WINDOW_NS + 100).unwrap();
        assert_eq!(q.spent(Class::Operations), 0);
        assert_eq!(q.lifetime_total(), Ok(200));
    }
    #[test]
    fn scalar_coordination_ending_at_boundary_does_not_debit_empty_window() {
        let mut q = Cpu0BudgetLedger::new();
        let began = WINDOW_NS - KERNEL_COORDINATION_LIMIT_NS;
        q.start_continuous(0, began, || Ok(())).unwrap();
        let receipt = q
            .account_coordination_gap(0, began, WINDOW_NS, KERNEL_COORDINATION_LIMIT_NS)
            .unwrap();
        assert!(!receipt.crossed_window && !receipt.overrun);
        assert_eq!(q.kernel_coordination_spent(), KERNEL_COORDINATION_LIMIT_NS);
        let next = q
            .reserve_kernel(
                0,
                Class::Coordination,
                KERNEL_COORDINATION_LIMIT_NS,
                WINDOW_NS,
            )
            .unwrap();
        q.settle(0, next, 100, WINDOW_NS + 100).unwrap();
        assert_eq!(q.kernel_coordination_spent(), 100);
        assert_eq!(q.lifetime_total(), Ok(KERNEL_COORDINATION_LIMIT_NS + 100));
    }
    #[test]
    fn continuous_gap_accounting_charges_once_and_bounds_both_windows() {
        let mut q = Cpu0BudgetLedger::new();
        let a = q.account_coordination_gap(0, 0, 10, 1_000_000).unwrap();
        assert!(!a.overrun && !a.crossed_window);
        let b = q
            .account_coordination_gap(0, 10, WINDOW_NS + 10, 900_000)
            .unwrap();
        assert!(!b.overrun && b.crossed_window);
        assert_eq!(q.lifetime_total(), Ok(1_900_000));
        assert_eq!(q.kernel_coordination_spent(), 900_000);
        assert_eq!(q.max_window_upper_ns(), 1_900_000);
        let t = q
            .reserve_kernel(0, Class::Recovery, 1000, WINDOW_NS + 10)
            .unwrap();
        assert_eq!(
            q.account_coordination_gap(0, WINDOW_NS + 10, WINDOW_NS + 11, 1),
            Err(Error::Busy)
        );
        q.settle(0, t, 1000, WINDOW_NS + 20).unwrap();
        let c = q
            .account_coordination_gap(0, WINDOW_NS + 20, 2 * WINDOW_NS + 10, 1_100_001)
            .unwrap();
        assert!(c.overrun && c.crossed_window);
        assert_eq!(q.lifetime_total(), Ok(3_001_001));
        assert!(q.ordinary_closed());
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 1, 2 * WINDOW_NS + 10),
            Err(Error::Denied)
        );
    }
    #[test]
    fn indexed_dispatch_preserves_identity_generation_and_all_shared_limits() {
        let m = manifest();
        let checked = m.validated().unwrap();
        let actor = m.members[2].actor;
        let mut indexed = Cpu0BudgetLedger::new();
        let mut generic = Cpu0BudgetLedger::new();
        for (i, a, cpu, class) in [
            (3, actor, 0, Class::Decision),
            (8, actor, 0, Class::Decision),
            (
                2,
                Identity {
                    generation: 2,
                    ..actor
                },
                0,
                Class::Decision,
            ),
            (2, actor, 1, Class::Decision),
            (2, actor, 0, Class::Recovery),
        ] {
            assert_eq!(
                indexed.reserve_indexed_role_with_wall(
                    &checked, i, a, cpu, class, 1, 250_000, 50_000_000, 0
                ),
                Err(Error::Denied)
            );
        }
        assert_eq!(indexed.lifetime_total(), Ok(0));
        let a = indexed
            .reserve_indexed_role_with_wall(
                &checked,
                2,
                actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                0,
            )
            .unwrap();
        let b = generic
            .reserve_validated_role_with_wall(
                &checked,
                actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                0,
            )
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            indexed.settle(0, a, 240_000, 300_000),
            generic.settle(0, b, 240_000, 300_000)
        );
        assert_eq!(
            indexed.reserve_indexed_role_with_wall(
                &checked,
                3,
                m.members[3].actor,
                0,
                Class::Decision,
                1,
                260_001,
                50_000_000,
                300_000
            ),
            Err(Error::Exhausted)
        );
        assert_eq!(indexed.lifetime_total(), Ok(240_000));
    }

    #[test]
    fn deferred_decision_reacquires_credit_without_replaying_settlement() {
        let mut roles = manifest();
        for member in &mut roles.members {
            member.actor.id = u64::from(member.role.id());
            member.caps = 0;
            member.endpoint_id = 0;
        }
        let live = roles.validated_lifecycle().unwrap();
        let actor = roles.members[2].actor;
        let reserve = |ledger: &mut Cpu0BudgetLedger, quota, now| {
            ledger.reserve_indexed_role_with_wall(
                &live,
                2,
                actor,
                0,
                Class::Decision,
                1,
                quota,
                50_000_000,
                now,
            )
        };
        let mut ledger = Cpu0BudgetLedger::new();
        let start = WINDOW_NS - 600_000;
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        let capture = reserve(&mut ledger, 400_000, start).unwrap();
        let stopped = start + 160_000;
        assert!(!ledger.settle(0, capture, 160_000, stopped).unwrap().overrun);
        assert_eq!(ledger.decision_credit(1, stopped), Ok(340_000));
        assert_eq!(
            reserve(&mut ledger, 350_000, stopped),
            Err(Error::Exhausted)
        );

        // Waiting for the next window is coordination. The old Decision
        // receipt cannot debit the ledger again while a fresh grant is live.
        ledger
            .account_coordination_gap(0, stopped, WINDOW_NS, 15_000)
            .unwrap();
        let service = reserve(&mut ledger, 400_000, WINDOW_NS).unwrap();
        assert_eq!(
            ledger.settle(0, capture, 160_000, stopped),
            Err(Error::Stale)
        );
        let returned = WINDOW_NS + 280_000;
        assert!(
            !ledger
                .settle(0, service, 260_000, returned)
                .unwrap()
                .overrun
        );
        assert_eq!(
            reserve(&mut ledger, 240_001, returned),
            Err(Error::Exhausted)
        );
        let resumed = reserve(&mut ledger, 240_000, returned).unwrap();
        let end = returned + 240_000;
        assert!(!ledger.settle(0, resumed, 240_000, end).unwrap().overrun);
        assert_eq!(ledger.decision_credit(1, end), Ok(0));
        assert_eq!(ledger.spent(Class::Decision), DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(ledger.lifetime_spent(Class::Decision), 660_000);
        assert_eq!(ledger.lifetime_spent(Class::Coordination), 15_000);
        assert!(!ledger.ordinary_closed());
    }

    #[test]
    fn cpu_quota_and_wall_deadline_are_independently_enforced() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        let a = q
            .reserve_role_with_wall(
                &m,
                m.members[2].actor,
                0,
                Class::Decision,
                1,
                250_000,
                50_000_000,
                0,
            )
            .unwrap();
        assert_eq!(a.deadline_ns(), 50_000_000);
        assert!(!q.settle(0, a, 200_000, 10_000_000).unwrap().overrun);
        assert_eq!(
            q.reserve_role_with_wall(
                &m,
                m.members[3].actor,
                0,
                Class::Decision,
                1,
                300_001,
                50_000_000,
                10_000_000
            ),
            Err(Error::Exhausted)
        );
    }
    #[test]
    fn overrun_keeps_diagnostics_in_coordination_and_ordinary_admission_closed() {
        let mut q = Cpu0BudgetLedger::new();
        let turn = q
            .reserve_kernel(0, Class::Coordination, 1_000_000, 0)
            .unwrap();
        let late = KERNEL_COORDINATION_LIMIT_NS + 1;
        assert!(q.settle(0, turn, late, late).unwrap().overrun);
        assert_eq!(
            q.reserve_readonly_diagnostic(0, 100, late),
            Err(Error::Exhausted)
        );
        assert_eq!(
            q.reserve_readonly_diagnostic(1, 100, WINDOW_NS),
            Err(Error::Denied)
        );
        let diagnostic = q.reserve_readonly_diagnostic(0, 100, WINDOW_NS).unwrap();
        q.settle(0, diagnostic, 100, WINDOW_NS + 100).unwrap();
        assert_eq!(q.kernel_coordination_spent(), 100);
        assert!(q.ordinary_closed());
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 1, WINDOW_NS + 100),
            Err(Error::Denied)
        );
        assert_eq!(q.spent(Class::Recovery), 0);
    }
    #[test]
    fn explicit_admission_closure_keeps_settlement_and_recovery_available() {
        let m = manifest();
        let actor = m.members[0].actor;
        let mut q = Cpu0BudgetLedger::new();
        let role = q
            .reserve_role(&m, actor, 0, Class::Operations, 1, 100, 0)
            .unwrap();
        q.close_ordinary();
        assert!(!q.settle(0, role, 60, 60).unwrap().overrun);
        assert_eq!(q.lifetime_spent(Class::Operations), 60);
        assert_eq!(
            q.reserve_role(&m, actor, 0, Class::Operations, 1, 100, WINDOW_NS),
            Err(Error::Denied)
        );

        let recovery = q
            .reserve_kernel(0, Class::Recovery, 100, WINDOW_NS)
            .unwrap();
        assert!(!q.settle(0, recovery, 30, WINDOW_NS + 30).unwrap().overrun);
        let diagnostic = q
            .reserve_readonly_diagnostic(0, 100, WINDOW_NS + 30)
            .unwrap();
        assert!(!q.settle(0, diagnostic, 40, WINDOW_NS + 70).unwrap().overrun);
        assert_eq!(q.lifetime_spent(Class::Recovery), 30);
        assert_eq!(q.lifetime_total(), Ok(130));
        assert!(q.ordinary_closed());
        assert_eq!(
            q.reserve_kernel(0, Class::Coordination, 1, 2 * WINDOW_NS),
            Err(Error::Denied)
        );
    }

    #[test]
    fn actual_overrun_and_late_copy_never_refill_ordinary_budget() {
        let m = manifest();
        let mut q = Cpu0BudgetLedger::new();
        let ops = m.members[0].actor;
        let a = q
            .reserve_role(&m, ops, 0, Class::Operations, 1, 100, WINDOW_NS - 100)
            .unwrap();
        assert_eq!(q.settle(0, a, 100, WINDOW_NS - 101), Err(Error::Clock));
        assert_eq!(
            q.reserve_kernel(0, Class::Recovery, 1, WINDOW_NS),
            Err(Error::Busy)
        );
        let r = q.settle(0, a, 120, WINDOW_NS + 20).unwrap();
        assert!(r.overrun && r.crossed_window);
        assert_eq!(q.spent(Class::Operations), 120);
        assert_eq!(q.settle(0, a, 120, WINDOW_NS + 20), Err(Error::Stale));
        assert!(q.ordinary_closed());
        assert_eq!(
            q.reserve_role(&m, ops, 0, Class::Operations, 2, 1, 2 * WINDOW_NS),
            Err(Error::Denied)
        );
        let recovery = q
            .reserve_kernel(0, Class::Recovery, 100, 2 * WINDOW_NS)
            .unwrap();
        q.settle(0, recovery, 100, 2 * WINDOW_NS + 100).unwrap();
    }

    #[test]
    fn recovery_reservation_rejects_every_non_cpu0_and_keeps_the_cpu0_control() {
        let mut q = Cpu0BudgetLedger::new();
        for cpu in [1usize, 2, 3, usize::MAX] {
            assert_eq!(
                q.reserve_kernel_with_wall(cpu, Class::Recovery, 100, 1_000, 130),
                Err(Error::Denied)
            );
        }
        assert_eq!(q.spent(Class::Recovery), 0);
        assert_eq!(q.lifetime_total(), Ok(0));
        let grant = q
            .reserve_kernel_with_wall(0, Class::Recovery, 100, 1_000, 130)
            .unwrap();
        assert_eq!(grant.reserved_ns(), 100);
    }

    #[test]
    fn startup_decision_headroom_allows_600us_and_1500us_then_restores_500us() {
        let start = WINDOW_NS;
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        assert!(!ledger.startup_decision_headroom());
        assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(
            ledger.decision_credit(1, start),
            Ok(DECISION_DOMAIN_LIMIT_NS)
        );
        // Steady state refuses one nanosecond above the 500us domain cap.
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                DECISION_DOMAIN_LIMIT_NS + 1,
                50_000_000,
                start,
                false,
            ),
            Err(Error::Exhausted)
        );

        // The staged cold-start await enables the approved 1.5ms headroom.
        ledger.set_startup_decision_headroom(true);
        assert!(ledger.startup_decision_headroom());
        assert_eq!(ledger.decision_limit_ns(), STARTUP_DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(
            ledger.decision_credit(1, start),
            Ok(STARTUP_DECISION_DOMAIN_LIMIT_NS)
        );
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
                50_000_000,
                start,
                false,
            ),
            Err(Error::Exhausted)
        );

        // A 600us startup turn is admitted and does not close ordinary work.
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                600_000,
                1_000_000,
                start,
                false,
            )
            .unwrap();
        assert_eq!(grant.reserved_ns(), 600_000);
        let receipt = ledger.settle(0, grant, 600_000, start + 600_000).unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(ledger.decision_credit(1, start + 600_000), Ok(900_000));
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                900_001,
                50_000_000,
                start + 600_000,
                false,
            ),
            Err(Error::Exhausted)
        );

        // The remaining 900us reaches the exact 1.5ms startup domain cap.
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                900_000,
                900_000,
                start + 600_000,
                false,
            )
            .unwrap();
        let receipt = ledger.settle(0, grant, 900_000, start + 1_500_000).unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(
            ledger.spent(Class::Decision),
            STARTUP_DECISION_DOMAIN_LIMIT_NS
        );
        assert_eq!(ledger.decision_credit(1, start + 1_500_000), Ok(0));

        // Leaving the startup scope restores the steady 500us cap.
        ledger.set_startup_decision_headroom(false);
        assert!(!ledger.startup_decision_headroom());
        assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(ledger.decision_credit(1, start + 1_500_000), Ok(0));
        ledger
            .account_coordination_gap(0, start + 1_500_000, 2 * WINDOW_NS, 0)
            .unwrap();
        assert_eq!(
            ledger.decision_credit(1, 2 * WINDOW_NS),
            Ok(DECISION_DOMAIN_LIMIT_NS)
        );
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                DECISION_DOMAIN_LIMIT_NS + 1,
                50_000_000,
                2 * WINDOW_NS,
                false,
            ),
            Err(Error::Exhausted)
        );

        // Re-entering startup in a fresh window admits the full 1.5ms grant.
        ledger.set_startup_decision_headroom(true);
        assert_eq!(
            ledger.decision_credit(1, 2 * WINDOW_NS),
            Ok(STARTUP_DECISION_DOMAIN_LIMIT_NS)
        );
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                2 * WINDOW_NS,
                false,
            )
            .unwrap();
        let receipt = ledger
            .settle(
                0,
                grant,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                2 * WINDOW_NS + STARTUP_DECISION_DOMAIN_LIMIT_NS,
            )
            .unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(
            ledger.spent(Class::Decision),
            STARTUP_DECISION_DOMAIN_LIMIT_NS
        );
    }

    #[test]
    fn startup_decision_headroom_settlement_keeps_captured_overruns_and_uses_active_limit() {
        // The three observed a4 cold-start failures stay real overruns under
        // the unchanged steady-state limit.
        for used in [685_344u64, 510_963, 546_721] {
            let start = WINDOW_NS;
            let mut ledger = Cpu0BudgetLedger::new();
            ledger.start_continuous(0, start, || Ok(())).unwrap();
            assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
            let grant = ledger
                .reserve(
                    None,
                    None,
                    Class::Decision,
                    1,
                    DECISION_DOMAIN_LIMIT_NS,
                    50_000_000,
                    start,
                    false,
                )
                .unwrap();
            let receipt = ledger.settle(0, grant, used, start + used).unwrap();
            assert!(receipt.overrun);
            assert!(!receipt.crossed_window);
            assert_eq!(ledger.spent(Class::Decision), used);
            assert!(ledger.ordinary_closed());
            assert_eq!(
                ledger.reserve(
                    None,
                    None,
                    Class::Decision,
                    1,
                    1,
                    50_000_000,
                    start + used,
                    false,
                ),
                Err(Error::Denied)
            );
        }

        // The same 685,344ns turn fits inside the 1.5ms startup headroom and
        // the exact startup cap remains non-overrun.
        let start = WINDOW_NS;
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        ledger.set_startup_decision_headroom(true);
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                50_000_000,
                start,
                false,
            )
            .unwrap();
        let receipt = ledger.settle(0, grant, 685_344, start + 685_344).unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(
            ledger.decision_credit(1, start + 685_344),
            Ok(STARTUP_DECISION_DOMAIN_LIMIT_NS - 685_344)
        );
        let remaining = STARTUP_DECISION_DOMAIN_LIMIT_NS - 685_344;
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                remaining,
                remaining,
                start + 685_344,
                false,
            )
            .unwrap();
        let receipt = ledger
            .settle(
                0,
                grant,
                remaining,
                start + STARTUP_DECISION_DOMAIN_LIMIT_NS,
            )
            .unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(
            ledger.spent(Class::Decision),
            STARTUP_DECISION_DOMAIN_LIMIT_NS
        );
        assert_eq!(
            ledger.decision_credit(1, start + STARTUP_DECISION_DOMAIN_LIMIT_NS),
            Ok(0)
        );

        // One nanosecond above the active startup limit is still refused;
        // an actual overrun is charged in full and closes ordinary work.
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        ledger.set_startup_decision_headroom(true);
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
                50_000_000,
                start,
                false,
            ),
            Err(Error::Exhausted)
        );
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                start,
                false,
            )
            .unwrap();
        let receipt = ledger
            .settle(
                0,
                grant,
                STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
                start + STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
            )
            .unwrap();
        assert!(receipt.overrun);
        assert_eq!(
            ledger.spent(Class::Decision),
            STARTUP_DECISION_DOMAIN_LIMIT_NS + 1
        );
        assert!(ledger.ordinary_closed());
        ledger.set_startup_decision_headroom(false);
        assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(
            ledger.reserve(
                None,
                None,
                Class::Decision,
                1,
                1,
                50_000_000,
                start + STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
                false,
            ),
            Err(Error::Denied)
        );
    }

    #[test]
    fn startup_decision_headroom_settle_measured_uses_active_limit() {
        let start = WINDOW_NS;
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        ledger.set_startup_decision_headroom(true);
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                start,
                false,
            )
            .unwrap();
        let segments = [
            MeasuredSegment {
                start_ns: start,
                end_ns: start + 750_000,
                cpu_ns: 750_000,
            },
            MeasuredSegment {
                start_ns: start + 750_000,
                end_ns: start + 1_500_000,
                cpu_ns: 750_000,
            },
        ];
        let receipt = ledger
            .settle_measured(
                0,
                grant,
                &segments,
                STARTUP_DECISION_DOMAIN_LIMIT_NS,
                |_, _| Ok(()),
            )
            .unwrap();
        assert!(!receipt.overrun && !receipt.crossed_window);
        assert!(!ledger.ordinary_closed());
        assert_eq!(receipt.actual_ns, STARTUP_DECISION_DOMAIN_LIMIT_NS);
        assert_eq!(
            ledger.spent(Class::Decision),
            STARTUP_DECISION_DOMAIN_LIMIT_NS
        );
        assert_eq!(ledger.decision_credit(1, start + 1_500_000), Ok(0));

        // Once the startup scope has ended, the steady 500us limit applies to
        // measured settlement again too: 500,001ns is a real overrun.
        let start = 2 * WINDOW_NS;
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                DECISION_DOMAIN_LIMIT_NS,
                DECISION_DOMAIN_LIMIT_NS,
                start,
                false,
            )
            .unwrap();
        let segments = [
            MeasuredSegment {
                start_ns: start,
                end_ns: start + 250_000,
                cpu_ns: 250_000,
            },
            MeasuredSegment {
                start_ns: start + 250_000,
                end_ns: start + 500_001,
                cpu_ns: 250_001,
            },
        ];
        let receipt = ledger
            .settle_measured(0, grant, &segments, 500_001, |_, _| Ok(()))
            .unwrap();
        assert!(receipt.overrun);
        assert_eq!(receipt.actual_ns, 500_001);
        assert!(ledger.ordinary_closed());
        assert_eq!(ledger.decision_credit(1, start + 500_001), Ok(0));
    }
}
