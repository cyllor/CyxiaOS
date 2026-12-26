//! RT_SOFT constraints inside the normal thread/CPU ledger. There is no
//! independent grant registry, execution owner, or spendable reservation.
use super::*;
pub use cyxia_contracts::realtime::PeriodicContract;
use cyxia_contracts::realtime::Release;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealtimeFailure {
    Revoked,
    Generation,
    Deadline,
    Budget,
    StopReserve,
    Clock,
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealtimeStatus {
    pub contract: PeriodicContract,
    /// Until activation, contract.anchor_ns is a relative phase and the
    /// task has no release event, job or spendable execution receipt.
    pub pending_activation: bool,
    pub nominal_ns: Option<u64>,
    pub deadline_ns: Option<u64>,
    pub next_release_ns: u64,
    pub consumed_ns: u64,
    pub completed: bool,
    pub revoked: bool,
    pub missed_releases: u64,
    pub failure: Option<RealtimeFailure>,
}

#[derive(Clone, Copy)]
pub(super) struct RealtimeState {
    contract: PeriodicContract,
    generation: u64,
    job: Option<Release>,
    next_release_ns: u64,
    consumed_ns: u64,
    blocked_receipt_ns: Option<u64>,
    completed: bool,
    pending_activation: bool,
    missed_releases: u64,
    failure: Option<RealtimeFailure>,
}

impl RealtimeState {
    fn new(contract: PeriodicContract, generation: u64, pending_activation: bool) -> Self {
        Self {
            contract,
            generation,
            job: None,
            next_release_ns: contract.anchor_ns,
            consumed_ns: 0,
            completed: false,
            pending_activation,
            blocked_receipt_ns: None,
            missed_releases: 0,
            failure: None,
        }
    }

    pub(super) fn staged_for(&self, generation: u64) -> bool {
        self.pending_activation && self.generation == generation && self.failure.is_none()
    }

    pub(super) fn close(&mut self, reason: RealtimeFailure) {
        self.failure.get_or_insert(reason);
    }

    pub(super) fn wake(&mut self) {
        // Only the original block may be completed by its entry receipt.
        // A subsequent park without an intervening turn has no such proof.
        self.blocked_receipt_ns = None;
    }

    fn refresh(&mut self, now: u64, generation: u64, in_flight: bool, runnable: bool) {
        if self.failure.is_some() {
            return;
        }
        if generation != self.generation {
            self.close(RealtimeFailure::Generation);
            return;
        }
        if self.pending_activation {
            return;
        }
        if let Some(job) = self.job
            && !self.completed
        {
            // A receipt at the inclusive deadline can still be in transit.
            // Only exact settlement decides its measured end. No fresh
            // dispatch can pass the normal active-receipt gate meanwhile.
            if !in_flight {
                if self.consumed_ns >= self.contract.budget_ns {
                    self.close(RealtimeFailure::Budget);
                } else if now >= job.deadline_ns {
                    self.close(RealtimeFailure::Deadline);
                }
            }
            return;
        }
        // A completed periodic sleep is dormant until its normal owner
        // wakes the thread. Peer CPU activity must not create a new job for
        // a task that explicitly requested a later wake. An unfinished I/O
        // block was handled above and retains its old deadline and debt.
        if !runnable {
            return;
        }
        if now < self.next_release_ns {
            return;
        }
        let Ok(release) = self.contract.release_at(now) else {
            self.close(RealtimeFailure::Overflow);
            return;
        };
        let skipped = (release.nominal_ns - self.next_release_ns) / self.contract.period_ns;
        self.missed_releases = self.missed_releases.saturating_add(skipped);
        self.next_release_ns = release.next_release_ns;
        // An entirely missed idle release grants nothing. Preserve the next
        // original phase; do not replay or reset an unfinished prior job.
        if now >= release.deadline_ns {
            self.missed_releases = self.missed_releases.saturating_add(1);
            return;
        }
        self.job = Some(release);
        self.consumed_ns = 0;
        self.blocked_receipt_ns = None;
        self.completed = false;
    }

    pub(super) fn ready(&self) -> bool {
        !self.pending_activation
            && self.failure.is_none()
            && self.job.is_some()
            && !self.completed
            && self.consumed_ns < self.contract.budget_ns
    }

    pub(super) fn priority(&self) -> u8 {
        self.contract.priority
    }

    pub(super) fn remaining(&self) -> u64 {
        if self.ready() {
            self.contract.budget_ns - self.consumed_ns
        } else {
            0
        }
    }

    /// Observation only: a dormant phase is not time spent waiting in the
    /// runnable queue. The original job remains authoritative for release.
    pub(super) fn observation_release_ns(&self) -> Option<u64> {
        self.job.map(|job| job.nominal_ns)
    }

    fn event(&self, runnable: bool) -> Option<u64> {
        if self.pending_activation || self.failure.is_some() {
            return None;
        }
        if let Some(job) = self.job
            && !self.completed
        {
            return Some(job.deadline_ns);
        }
        runnable.then_some(self.next_release_ns)
    }

    pub(super) fn charge(&mut self, actual_ns: u64) {
        // Even a revoked/late interval is charged. The service interval has
        // its own prepaid CPU debit and never replenishes or consumes Q_job.
        self.consumed_ns = self.consumed_ns.saturating_add(actual_ns);
        self.blocked_receipt_ns = None;
        if self.consumed_ns > self.contract.budget_ns {
            self.close(RealtimeFailure::Budget);
        }
    }

    pub(super) fn publish(&mut self, state: RunState, finished_ns: u64, entered: bool) {
        // A service receipt must not backdate a result to the business stop.
        self.blocked_receipt_ns = (entered && state == RunState::Blocked).then_some(finished_ns);
        if let Some(job) = self.job {
            if finished_ns > job.deadline_ns {
                self.close(RealtimeFailure::Deadline);
            }
            if entered && state == RunState::Exited && self.failure.is_none() {
                self.completed = true;
            }
        } else {
            self.close(RealtimeFailure::Clock);
        }
    }

    fn status(&self) -> RealtimeStatus {
        RealtimeStatus {
            contract: self.contract,
            pending_activation: self.pending_activation,
            nominal_ns: self.job.map(|j| j.nominal_ns),
            deadline_ns: self.job.map(|j| j.deadline_ns),
            next_release_ns: self.next_release_ns,
            consumed_ns: self.consumed_ns,
            completed: self.completed,
            revoked: self.failure.is_some(),
            missed_releases: self.missed_releases,
            failure: self.failure,
        }
    }
}

impl Scheduler {
    /// The protected task owner must supply a contract already bound to its
    /// signed authority and executable. This API cannot qualify RT_STRICT.
    /// All preparation precedes the existing unique thread/CPU reservation.
    pub fn prepare_admission_realtime(
        &mut self,
        spec: ThreadSpec,
        contract: PeriodicContract,
        layout: CpuLayout,
        now: u64,
    ) -> Result<Option<ThreadReservation>, Error> {
        match self.admit_realtime_inner(spec, contract, layout, now, false)? {
            Admission::Reserved(reservation) => Ok(Some(reservation)),
            Admission::Deferred(_) => Ok(None),
        }
    }

    pub fn admit_realtime(
        &mut self,
        spec: ThreadSpec,
        contract: PeriodicContract,
        layout: CpuLayout,
        now: u64,
    ) -> Result<(), Error> {
        match self.admit_realtime_inner(spec, contract, layout, now, false)? {
            Admission::Reserved(_) => Ok(()),
            Admission::Deferred(error) => Err(error),
        }
    }

    /// Reserve the existing thread/CPU promise before startup completes.
    /// `contract.anchor_ns` is the signed phase, strictly below its period.
    /// No job or release timer exists until one common activation commits.
    pub fn stage_realtime(
        &mut self,
        spec: ThreadSpec,
        contract: PeriodicContract,
        layout: CpuLayout,
        now: u64,
    ) -> Result<(), Error> {
        if self.realtime_activation_committed {
            return Err(Error::Stale);
        }
        if contract.anchor_ns >= contract.period_ns {
            return Err(Error::Range);
        }
        match self.admit_realtime_inner(spec, contract, layout, now, true)? {
            Admission::Reserved(_) => Ok(()),
            Admission::Deferred(error) => Err(error),
        }
    }

    /// Bind every staged phase to the protected owner's one common origin.
    /// Full validation precedes all mutation. No CPU/thread budget is added,
    /// refunded or reset; already absolute contracts are never rewritten.
    /// A successful commit closes startup staging permanently for this boot.
    pub fn activate_staged_realtime(
        &mut self,
        generation: u64,
        activation_ns: u64,
    ) -> Result<usize, Error> {
        if self.realtime_activation_committed || activation_ns < self.last_now {
            return Err(Error::Stale);
        }
        if generation == 0 {
            return Err(Error::Auth);
        }
        // Include CPUs that have only control receipts and therefore need
        // not occur in the business dispatch index.
        if self
            .cpus
            .iter()
            .any(|cpu| cpu.credit.is_some() || cpu.completion.is_some())
        {
            return Err(Error::Busy);
        }
        // Index only the live roster, including slots past removal holes.
        // Keep a local mask of exactly the phases validated in this pass.
        let mut staged = 0u64;
        for i in indices(self.occupied) {
            let t = self.threads[i].as_ref().ok_or(Error::Stale)?;
            let Some(rt) = &t.realtime else {
                continue;
            };
            if !rt.pending_activation {
                continue;
            }
            if rt.generation != generation {
                return Err(Error::Stale);
            }
            let cpu = usize::from(t.spec.cpu);
            self.check_activation_supply(i, cpu, generation, activation_ns)?;
            if rt.failure.is_some() {
                return Err(Error::NotReady);
            }
            if rt.job.is_some()
                || rt.consumed_ns != 0
                || rt.blocked_receipt_ns.is_some()
                || rt.completed
                || t.last_dispatch != 0
                || t.actual != 0
                || t.spent != 0
                || t.carry_spent != 0
                || t.state == RunState::Exited
            {
                return Err(Error::Conflict);
            }
            let anchor = activation_ns
                .checked_add(rt.contract.anchor_ns)
                .ok_or(Error::Overflow)?;
            rt.contract
                .with_anchor(anchor)
                .map_err(|error| match error {
                    cyxia_contracts::realtime::ContractError::Overflow => Error::Overflow,
                    _ => Error::Range,
                })?;
            staged |= 1 << i;
        }
        if staged == 0 {
            return Err(Error::Stale);
        }
        // The owner holds &mut Scheduler throughout both bounded passes;
        // every addition was checked above and this commit cannot fail.
        for i in indices(staged) {
            let rt = self.threads[i]
                .as_mut()
                .and_then(|t| t.realtime.as_mut())
                .expect("validated staged slot");
            rt.contract.anchor_ns += activation_ns;
            rt.next_release_ns = rt.contract.anchor_ns;
            rt.pending_activation = false;
        }
        self.last_now = activation_ns;
        self.realtime_activation_committed = true;
        Ok(staged.count_ones() as usize)
    }

    fn admit_realtime_inner(
        &mut self,
        spec: ThreadSpec,
        contract: PeriodicContract,
        layout: CpuLayout,
        now: u64,
        pending_activation: bool,
    ) -> Result<Admission, Error> {
        self.time(now)?;
        contract.validate().map_err(|_| Error::Range)?;
        valid_key(spec.key)?;
        self.group(spec.group)?;
        if contract.budget_ns > spec.budget_ns {
            return Err(Error::Budget);
        }
        // Immutable placement in this first normal-path profile. Admission
        // cannot insert an earlier alarm underneath an already armed turn.
        let cpu = usize::from(spec.cpu);
        if !layout.permits(cpu) || spec.allowed_mask & (1u64 << cpu) == 0 {
            return Err(Error::Auth);
        }
        self.check_recovery_floor(cpu, layout.generation)?;
        if spec.budget_ns == 0
            || spec.budget_ns > self.profile.business_budget_ns()
            || spec.minimum_ns > spec.budget_ns
        {
            return Err(Error::Budget);
        }
        if self
            .realtime_bindings
            .iter()
            .flatten()
            .any(|k| k.id == spec.key.id)
        {
            return Err(Error::Stale);
        }
        if self
            .threads
            .iter()
            .flatten()
            .any(|t| t.spec.key.id == spec.key.id)
        {
            return Err(Error::Exists);
        }
        let binding = self
            .realtime_bindings
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        if self.cpus[cpu].quarantine_generation != 0 {
            return Err(Error::NotReady);
        }
        // Cannot insert a new alarm underneath a retained business or
        // service receipt. Already admitted contracts share this ledger.
        if self.cpus[cpu].credit.is_some()
            || self.cpus[cpu].completion.is_some()
            || self
                .active_dispatches()
                .any(|a| usize::from(a.home_cpu) == cpu)
        {
            return Ok(Admission::Deferred(Error::Busy));
        }
        // Keep the RT contract and stage the full parent budget against a
        // shared F12 window when present. Dedicated ordinary supply is separate.
        let result = self.admit_inner(spec, layout, now, false)?;
        if matches!(result, Admission::Reserved(_)) {
            let i = self.thread(spec.key).expect("admit inserted exact thread");
            self.threads[i].as_mut().expect("admitted thread").realtime = Some(RealtimeState::new(
                contract,
                layout.generation,
                pending_activation,
            ));
            self.realtime_bindings[binding] = Some(spec.key);
            self.realtime_live += 1;
        }
        Ok(result)
    }

    /// Classify only the exact live dispatch. This is a read under the
    /// scheduler gate. Settlement checks the full grant again before debit.
    pub fn active_is_realtime(&self, dispatch: &Dispatch) -> Result<bool, Error> {
        let slot = self.active_slot(dispatch)?;
        let thread = self.threads[slot].as_ref().ok_or(Error::Stale)?;
        Ok(thread.realtime.is_some())
    }

    pub fn realtime_status(&self, key: ObjectKey) -> Result<Option<RealtimeStatus>, Error> {
        Ok(self.threads[self.thread(key)?]
            .as_ref()
            .ok_or(Error::Stale)?
            .realtime
            .as_ref()
            .map(RealtimeState::status))
    }

    /// Read-only timer observation for the idle adapter. It grants no CPU
    /// or wakeup authority. A past event requests an immediate owner pass;
    /// the caller must never substitute a coarse poll that skips releases.
    pub fn next_realtime_event(&self, cpu: usize) -> Option<u64> {
        if cpu >= 64 {
            return None;
        }
        let event = self.realtime_event(cpu);
        (event != u64::MAX).then_some(event)
    }

    /// Only the native owner calls this after settling a successful explicit
    /// periodic sleep. An arbitrary I/O block/yield does not complete a job.
    /// `next_release_ns` must be the current job's exact next phase, even when
    /// the actual sleep requested a later wakeup. This never wakes a thread;
    /// completed sleeping jobs stay dormant until the normal owner wakes them.
    pub fn finish_realtime_job(
        &mut self,
        key: ObjectKey,
        next_release_ns: u64,
        now: u64,
    ) -> Result<(), Error> {
        let i = self.thread(key)?;
        if self.completion_slots & (1 << i) != 0
            || self.active_dispatches().any(|a| a.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        let thread = self.threads[i].as_mut().ok_or(Error::Stale)?;
        let rt = thread.realtime.as_mut().ok_or(Error::Unsupported)?;
        if thread.state != RunState::Blocked || rt.completed {
            return Err(Error::NotReady);
        }
        // Like settle_dispatch, completion evidence may be older than another
        // CPU's already observed completion. Compare this job's own receipt;
        // this operation cannot create new dispatch or CPU credit.
        let settled = rt.blocked_receipt_ns.ok_or(Error::NotReady)?;
        if now < settled {
            return Err(Error::Range);
        }
        let job = rt.job.ok_or(Error::NotReady)?;
        if rt.failure.is_some() {
            return Err(Error::NotReady);
        }
        if next_release_ns != job.next_release_ns {
            return Err(Error::Range);
        }
        if now < job.nominal_ns {
            return Err(Error::Range);
        }
        self.last_now = self.last_now.max(now);
        if now > job.deadline_ns {
            rt.close(RealtimeFailure::Deadline);
            return Err(Error::Expired);
        }
        rt.blocked_receipt_ns = None;
        rt.completed = true;
        Ok(())
    }

    /// Closing affects future selection only. An in-flight exact Dispatch
    /// remains in the normal CPU ledger until its owner settles or cancels it.
    pub fn revoke_realtime(&mut self, key: ObjectKey) -> Result<(), Error> {
        let i = self.thread(key)?;
        self.threads[i]
            .as_mut()
            .ok_or(Error::Stale)?
            .realtime
            .as_mut()
            .ok_or(Error::Unsupported)?
            .close(RealtimeFailure::Revoked);
        Ok(())
    }

    /// The signed publisher checks its live epoch while holding the same
    /// gate as the final debit. Exit has already staged success at this
    /// point. Withhold that result on revocation, keeping all CPU charges,
    /// earlier failures and the original activation/release anchors.
    pub fn revoke_realtime_publication(&mut self, dispatch: &Dispatch) -> Result<(), Error> {
        let slot = self.thread(dispatch.thread)?;
        let t = self.threads[slot].as_mut().ok_or(Error::Stale)?;
        let rt = t.realtime.as_mut().ok_or(Error::Unsupported)?;
        if dispatch.reason != DispatchReason::Realtime
            || t.last_dispatch != dispatch.sequence
            || t.spec.cpu != dispatch.cpu
            || rt.generation != dispatch.core_generation
        {
            return Err(Error::Stale);
        }
        rt.close(RealtimeFailure::Revoked);
        rt.blocked_receipt_ns = None;
        if t.state == RunState::Exited {
            rt.completed = false;
        }
        Ok(())
    }

    /// After proving a selected turn never entered and cancelling its exact
    /// receipt, the adapter may fence a job whose remaining CPU cannot cover
    /// its mandatory stop/settlement margin. It cannot release spent credit.
    /// A short wall/event tail with adequate job CPU must not trigger this.
    pub fn exhaust_realtime_if_unusable(
        &mut self,
        key: ObjectKey,
        exit_margin_ns: u64,
        minimum_turn_ns: u64,
    ) -> Result<bool, Error> {
        let i = self.thread(key)?;
        if self.completion_slots & (1 << i) != 0
            || self.active_dispatches().any(|a| a.grant.thread == key)
        {
            return Err(Error::Busy);
        }
        let Some(rt) = self.threads[i]
            .as_mut()
            .ok_or(Error::Stale)?
            .realtime
            .as_mut()
        else {
            return Ok(false);
        };
        let Some(job) = rt.job else {
            return Ok(false);
        };
        if rt.failure.is_some() || rt.completed {
            return Ok(false);
        }
        let remaining = rt.remaining();
        if self.last_now >= job.deadline_ns {
            rt.close(RealtimeFailure::Deadline);
        } else if remaining <= exit_margin_ns {
            rt.close(RealtimeFailure::Budget);
        } else if remaining < minimum_turn_ns {
            rt.close(RealtimeFailure::StopReserve);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn refresh_realtime(&mut self, cpu: usize, generation: u64, now: u64) {
        if self.realtime_live == 0 {
            return;
        }
        for i in indices(self.cpus[cpu].home_slots) {
            let Some(t) = &self.threads[i] else {
                continue;
            };
            if usize::from(t.spec.cpu) != cpu || t.state == RunState::Exited || t.realtime.is_none()
            {
                continue;
            }
            let key = t.spec.key;
            let runnable = t.state == RunState::Runnable;
            let in_flight = self.completion_slots & (1 << i) != 0
                || self.active_dispatches().any(|a| a.grant.thread == key);
            self.threads[i]
                .as_mut()
                .unwrap()
                .realtime
                .as_mut()
                .unwrap()
                .refresh(now, generation, in_flight, runnable);
        }
    }

    pub(super) fn realtime_event(&self, cpu: usize) -> u64 {
        if self.realtime_live == 0 {
            return u64::MAX;
        }
        self.home_threads(cpu)
            .filter(|t| usize::from(t.spec.cpu) == cpu && t.state != RunState::Exited)
            .filter_map(|t| {
                t.realtime
                    .as_ref()
                    .and_then(|rt| rt.event(t.state == RunState::Runnable))
            })
            .min()
            .unwrap_or(u64::MAX)
    }
}
