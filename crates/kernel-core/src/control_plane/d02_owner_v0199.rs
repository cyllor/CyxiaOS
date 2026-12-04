//! Current D02 task-group creation admission and exact native effect custody.
//! Serialized protected task owner. No model or wire request confers a
//! package, task, resource or recovery capability. The native loader must
//! authenticate and reserve actual task/VM/scheduler resources before create.
//! Not a replacement for the independent recovery creation pool.
use super::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_report_v1::{ActionStatus, ApplyReportV1, MAX_APPLY_REPORT_BYTES, PlanKey},
    apply_work_v1::ApplyWorkV1,
};
pub const MAX_THREADS: usize = 64;
pub const MAX_PENDING: usize = 64;
const WINDOW: u64 = 100_000_000;
// This owner admits ordinary business creation, not independent recovery.
// Local bounds are necessary, not a proof of the global registry or of
// threads created outside this owner. Those remain native loader obligations.
const GROUPS: usize = 16;
const MAX_GROUP_THREADS: usize = 8;
const RECEIPTS: usize = 128; // bounded boot-local custody; no silent eviction
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub caller: Identity,
    pub request_id: u64,
    pub package: Identity,
    pub group: Identity,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Queued,
    Unknown,
    Created(Identity),
    Rejected,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Created(Identity),
    NoEffect,
    Unknown,
}
/// Actual constructor completion, independently sampled by the native
/// owner after its effect; the service invocation time is not completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    pub outcome: Outcome,
    pub completed_ns: u64,
}
/// Boot-scoped, immutable constructor obligation; never a second grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Started {
    pub boot: u64,
    pub executor: u64,
    pub request: Request,
    pub sequence: u64,
    pub started_ns: u64,
    pub policy_version: u64,
}
#[derive(Clone, Copy)]
struct Row {
    req: Request,
    state: State,
    sequence: u64,
    occupied: bool,
    started: u64,
    policy_version: u64,
}
#[derive(Clone, Copy)]
struct Group {
    id: Identity,
    version: u64,
    limit: u16,
    until: u64,
    window: u64,
    used: u16,
    last_change: u64,
    changes: [u64; 4],
    change_count: usize,
    work: Option<Work>,
}
#[derive(Clone, Copy)]
struct Work {
    key: PlanKey,
    index: u16,
    version: u64,
    limit: u16,
    accepted: u64,
    until: u64,
    effect: Option<(ActionStatus, u64)>,
}
// Ephemeral projection only; never retained as another admission authority.
struct Inventory {
    occupied: usize,
    group_occupied: [usize; GROUPS],
    live: Option<u64>,
}
pub struct Owner {
    boot: u64,
    executor: u64,
    last: u64,
    seq: u64,
    groups: [Option<Group>; GROUPS],
    rows: [Option<Row>; RECEIPTS],
}
impl Owner {
    pub const fn empty() -> Self {
        Self {
            boot: 0,
            executor: 0,
            last: 0,
            seq: 0,
            groups: [None; GROUPS],
            rows: [None; RECEIPTS],
        }
    }
    pub fn bind(
        &mut self,
        boot: u64,
        executor: u64,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot != 0 {
            return Err(Error::Busy);
        }
        if boot == 0 || executor == 0 {
            return Err(Error::Invalid);
        }
        verify()?;
        self.boot = boot;
        self.executor = executor;
        Ok(())
    }
    fn ready(&self, now: u64) -> Result<(), Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if now == 0 || now < self.last {
            return Err(Error::Clock);
        }
        Ok(())
    }
    fn group(&self, id: Identity) -> Result<usize, Error> {
        self.groups
            .iter()
            .position(|g| g.is_some_and(|g| g.id == id))
            .ok_or(Error::Stale)
    }
    fn row(&self, caller: Identity, id: u64) -> Result<usize, Error> {
        self.rows
            .iter()
            .position(|r| r.is_some_and(|r| r.req.caller == caller && r.req.request_id == id))
            .ok_or(Error::Stale)
    }
    pub fn register_group(
        &mut self,
        id: Identity,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot == 0 || !id.valid() {
            return Err(Error::Denied);
        }
        if self.groups.iter().flatten().any(|g| g.id.id == id.id) {
            return Err(Error::Busy);
        }
        let slot = self
            .groups
            .iter_mut()
            .find(|g| g.is_none())
            .ok_or(Error::Exhausted)?;
        verify()?;
        *slot = Some(Group {
            id,
            version: 0,
            limit: 2,
            until: 0,
            window: u64::MAX,
            used: 0,
            last_change: 0,
            changes: [0; 4],
            change_count: 0,
            work: None,
        });
        Ok(())
    }
    pub fn submit(
        &mut self,
        req: Request,
        now: u64,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<State, Error> {
        self.ready(now)?;
        if !req.caller.valid()
            || !req.package.valid()
            || req.request_id == 0
            || req.digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        authorize(&req)?;
        if let Ok(i) = self.row(req.caller, req.request_id) {
            let r = self.rows[i].unwrap();
            return if r.req == req {
                Ok(r.state)
            } else {
                Err(Error::Denied)
            };
        }
        self.group(req.group)?;
        if self
            .rows
            .iter()
            .flatten()
            .filter(|r| r.state == State::Queued)
            .count()
            >= MAX_PENDING
        {
            return Err(Error::Busy);
        }
        let i = self
            .rows
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Exhausted)?;
        let seq = self.seq.checked_add(1).ok_or(Error::Exhausted)?;
        self.rows[i] = Some(Row {
            req,
            state: State::Queued,
            sequence: seq,
            occupied: false,
            started: 0,
            policy_version: 0,
        });
        self.seq = seq;
        self.last = now;
        Ok(State::Queued)
    }
    /// Independent native observation: known created and UNKNOWN occupied
    /// slots are distinct. No guessed request-rate or blocked ratio.
    pub fn counts(&self) -> (usize, usize, usize) {
        let (mut pending, mut live, mut unknown) = (0, 0, 0);
        for row in self.rows.iter().flatten() {
            match row.state {
                State::Queued => pending += 1,
                State::Created(_) if row.occupied => live += 1,
                State::Unknown => unknown += 1,
                _ => {}
            }
        }
        (pending, live, unknown)
    }
    pub fn query(&self, caller: Identity, id: u64) -> Result<State, Error> {
        Ok(self.rows[self.row(caller, id)?].unwrap().state)
    }
    /// Cancel only work that has never reached the native constructor.
    /// Neither elapsed time nor the requester may release UNKNOWN credit.
    pub fn cancel_queued(
        &mut self,
        caller: Identity,
        id: u64,
        now: u64,
        verify_no_effect: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready(now)?;
        let i = self.row(caller, id)?;
        let r = self.rows[i].as_mut().unwrap();
        if r.state != State::Queued || r.occupied || r.started != 0 {
            return Err(Error::Busy);
        }
        verify_no_effect(&r.req)?;
        r.state = State::Rejected;
        self.last = now;
        Ok(())
    }
    fn limit(g: Group, now: u64) -> u16 {
        if now < g.until { g.limit } else { 2 }
    }
    pub fn version(&self, group: Identity) -> Result<u64, Error> {
        Ok(self.groups[self.group(group)?].unwrap().version)
    }
    /// Diagnostic compatibility for callers which independently establish
    /// disjoint, known-live external inventory. Native mixed inventory must
    /// use the exact protected projection below.
    pub fn observation(
        &self,
        group: Identity,
        other_live: usize,
        now: u64,
    ) -> Result<[Option<u64>; 4], Error> {
        self.ready(now)?;
        self.group(group)?;
        let (pending, live, unknown) = self.counts();
        let live = if unknown == 0 {
            Some(other_live.checked_add(live).ok_or(Error::Exhausted)? as u64)
        } else {
            None
        };
        Ok([None, live, None, Some(pending as u64)])
    }
    /// Read-only union of existing scheduler slots and retained D02 receipt
    /// obligations. The trusted native caller must hold the existing scheduler
    /// and D02 owner protection for enumeration AND the subsequent admission.
    /// The boot identity is checked separately from the task/group generations.
    /// Slots include reservations and exiting tasks until actual removal;
    /// the boolean is independent known-live proof, not runnable state.
    fn reconciled_inventory(
        &self,
        boot: u64,
        groups: impl Iterator<Item = Identity>,
        slots: impl Iterator<Item = (Identity, Identity, bool)>,
    ) -> Result<Inventory, Error> {
        if boot == 0 || boot != self.boot {
            return Err(Error::Stale);
        }
        const EMPTY: Identity = Identity {
            id: 0,
            generation: 0,
        };
        let mut registered = [EMPTY; GROUPS];
        let mut group_count = 0;
        for group in groups {
            if !group.valid() || registered[..group_count].iter().any(|g| g.id == group.id) {
                return Err(Error::Stale);
            }
            let entry = registered.get_mut(group_count).ok_or(Error::Exhausted)?;
            *entry = group;
            group_count += 1;
        }
        let registered = &registered[..group_count];
        // D02 groups must belong to the same existing group namespace, not
        // an extra independently counted registry.
        for g in self.groups.iter().flatten() {
            if !registered.contains(&g.id) {
                return Err(Error::Stale);
            }
        }
        let mut group_occupied = [0usize; GROUPS];
        let mut slot_count = 0;
        let mut known_live = true;
        // Bounded stack scratch, not a stored registry. Sort numeric IDs to
        // avoid a repeated scan of the larger scheduler table for every row.
        let mut snapshot = [(EMPTY, EMPTY); MAX_THREADS];
        for (task, group, live_proven) in slots {
            if !task.valid() || !registered.contains(&group) {
                return Err(Error::Stale);
            }
            let entry = snapshot.get_mut(slot_count).ok_or(Error::Exhausted)?;
            *entry = (task, group);
            slot_count += 1;
            known_live &= live_proven;
            if let Ok(gi) = self.group(group) {
                group_occupied[gi] += 1;
            }
        }
        let snapshot = &mut snapshot[..slot_count];
        snapshot.sort_unstable_by_key(|(task, _)| task.id);
        if snapshot.windows(2).any(|w| w[0].0.id == w[1].0.id) {
            return Err(Error::Stale);
        }
        let mut occupied = slot_count;
        for row in self.rows.iter().flatten() {
            let retained = match row.state {
                State::Created(task) => {
                    match snapshot.binary_search_by_key(&task.id, |(id, _)| id.id) {
                        Ok(i) if row.occupied => {
                            if snapshot[i] != (task, row.req.group) {
                                return Err(Error::Stale);
                            }
                            // Both records identify the same completed object.
                            // Its one scheduler slot already charges the group.
                            false
                        }
                        Ok(i) => {
                            // A terminal receipt cannot authenticate reuse of
                            // its old task generation (or an earlier one).
                            if snapshot[i].0.generation <= task.generation {
                                return Err(Error::Stale);
                            }
                            false
                        }
                        Err(_) => row.occupied,
                    }
                }
                State::Unknown if row.occupied => true,
                State::Queued | State::Rejected if !row.occupied => false,
                _ => return Err(Error::Stale),
            };
            if retained {
                // Missing slot is not exit proof. UNKNOWN is a separate
                // outstanding request until a matching completion is proven;
                // there is no task identity to deduct from the scheduler.
                occupied += 1;
                group_occupied[self.group(row.req.group)?] += 1;
                known_live = false;
            }
        }
        Ok(Inventory {
            occupied,
            group_occupied,
            live: known_live.then_some(slot_count as u64),
        })
    }
    /// Exact observation only when all existing live/completion evidence is
    /// established. Missing proof cannot turn occupancy into a live metric.
    pub fn observation_reconciled(
        &self,
        boot: u64,
        group: Identity,
        now: u64,
        groups: impl Iterator<Item = Identity>,
        slots: impl Iterator<Item = (Identity, Identity, bool)>,
    ) -> Result<[Option<u64>; 4], Error> {
        self.ready(now)?;
        self.group(group)?;
        let inventory = self.reconciled_inventory(boot, groups, slots)?;
        Ok([None, inventory.live, None, Some(self.counts().0 as u64)])
    }
    /// Native admission over the same protected inventory; no new registry,
    /// budget or authority. The existing token and request state machine is
    /// still the only constructor admission mechanism.
    pub fn start_one_reconciled(
        &mut self,
        boot: u64,
        now: u64,
        groups: impl Iterator<Item = Identity>,
        slots: impl Iterator<Item = (Identity, Identity, bool)>,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<Option<Started>, Error> {
        self.ready(now)?;
        let inventory = self.reconciled_inventory(boot, groups, slots)?;
        self.start_one_counted(now, inventory.occupied, inventory.group_occupied, authorize)
    }
    pub fn legal(&self, group: Identity, limit: u16, now: u64) -> bool {
        if self.ready(now).is_err() || !ActionV2::SpawnTokens(limit).valid() {
            return false;
        }
        let Ok(i) = self.group(group) else {
            return false;
        };
        let g = self.groups[i].unwrap();
        if g.work.is_some() {
            return false;
        }
        let changed = Self::limit(g, now) != limit;
        !changed
            || !(g.last_change != 0 && now - g.last_change < WINDOW
                || g.changes[..g.change_count]
                    .iter()
                    .filter(|&&t| now - t < 1_000_000_000)
                    .count()
                    >= 4)
    }
    pub fn accept(
        &mut self,
        w: &ApplyWorkV1<'_>,
        base: u64,
        until: u64,
        now: u64,
        verify_live: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready(now)?;
        if w.domain != 2
            || !w.key.valid()
            || w.key.boot_epoch != self.boot
            || w.executor_generation != self.executor
            || w.action_index >= 16
        {
            return Err(Error::Denied);
        }
        let i = self.group(w.target)?;
        if self.groups[i].unwrap().version != base || w.plan_version <= base {
            return Err(Error::Stale);
        }
        if until <= now || until - now > 10_000_000_000 {
            return Err(Error::Expired);
        }
        let ActionV2::SpawnTokens(limit) = ActionV2::decode(2, 1, w.payload)? else {
            return Err(Error::Invalid);
        };
        if !self.legal(w.target, limit, now) {
            return Err(Error::Busy);
        }
        let g = self.groups[i].as_mut().unwrap();
        let changed = Self::limit(*g, now) != limit;
        verify_live()?;
        if changed {
            if g.change_count < 4 {
                g.changes[g.change_count] = now;
                g.change_count += 1;
            } else {
                g.changes.rotate_left(1);
                g.changes[3] = now;
            }
            g.last_change = now;
        }
        g.version = w.plan_version;
        g.limit = limit;
        g.until = until;
        g.work = Some(Work {
            key: w.key,
            index: w.action_index,
            version: w.plan_version,
            limit,
            accepted: now,
            until,
            effect: None,
        });
        self.last = now;
        Ok(())
    }
    /// The loader must reauthorize the exact request and reserve every
    /// required physical resource under its own ledger. A real constructor
    /// returns Created only after authoritative admission; Unknown owns a
    /// thread credit until independent reconciliation. The caller separately
    /// proves disjoint external inventory. This scalar form is retained for
    /// diagnostic compatibility; mixed native inventory uses the reconciled
    /// entry point, which also derives per-group occupancy.
    pub fn start_one(
        &mut self,
        now: u64,
        other_live: usize,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<Option<Started>, Error> {
        self.ready(now)?;
        // Derive occupancy from the existing receipts (including UNKNOWN),
        // not a second counter that can be released ahead of completion proof.
        let mut occupied = 0;
        let mut group_occupied = [0usize; GROUPS];
        for row in self.rows.iter().flatten().filter(|r| r.occupied) {
            occupied += 1;
            group_occupied[self.group(row.req.group)?] += 1;
        }
        self.start_one_counted(
            now,
            other_live.checked_add(occupied).ok_or(Error::Exhausted)?,
            group_occupied,
            authorize,
        )
    }
    fn start_one_counted(
        &mut self,
        now: u64,
        occupied: usize,
        group_occupied: [usize; GROUPS],
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<Option<Started>, Error> {
        if occupied >= MAX_THREADS {
            return Ok(None);
        }
        let mut best = None;
        for (i, r) in self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.as_ref().map(|r| (i, r)))
        {
            if r.state != State::Queued {
                continue;
            }
            let gi = self.group(r.req.group)?;
            if group_occupied[gi] >= MAX_GROUP_THREADS {
                continue;
            }
            let g = self.groups[gi].unwrap();
            let used = if g.window == now / WINDOW { g.used } else { 0 };
            if used >= Self::limit(g, now) {
                continue;
            }
            if best.is_none_or(|old: usize| self.rows[old].unwrap().sequence > r.sequence) {
                best = Some(i);
            }
        }
        let Some(i) = best else {
            return Ok(None);
        };
        let req = self.rows[i].unwrap().req;
        let gi = self.group(req.group)?;
        self.last = now;
        if let Err(e) = authorize(&req) {
            self.rows[i].as_mut().unwrap().state = State::Rejected;
            return Err(e);
        }
        let g = self.groups[gi].as_mut().unwrap();
        if g.window != now / WINDOW {
            g.window = now / WINDOW;
            g.used = 0;
        }
        g.used += 1; // a real construction attempt, never refund on uncertainty
        let policy_version = if now < g.until { g.version } else { 0 };
        let r = self.rows[i].as_mut().unwrap();
        r.state = State::Unknown;
        r.occupied = true;
        r.started = now;
        r.policy_version = policy_version;
        Ok(Some(Started {
            boot: self.boot,
            executor: self.executor,
            request: req,
            sequence: r.sequence,
            started_ns: now,
            policy_version,
        }))
    }
    /// Called by the asynchronous native constructor after exact ownership
    /// and completion proof. The ticket is bound to the original request,
    /// executor generation and policy version even after later admissions.
    pub fn complete_started(
        &mut self,
        t: Started,
        c: Completion,
        now: u64,
        verify: impl FnOnce(Started, Completion) -> Result<(), Error>,
    ) -> Result<State, Error> {
        self.ready(now)?;
        if t.boot != self.boot || t.executor != self.executor {
            return Err(Error::Stale);
        }
        let i = self.row(t.request.caller, t.request.request_id)?;
        let r = self.rows[i].unwrap();
        if r.req != t.request
            || r.sequence != t.sequence
            || r.started != t.started_ns
            || r.policy_version != t.policy_version
            || r.state != State::Unknown
        {
            return Err(Error::Stale);
        }
        if c.completed_ns < r.started || c.completed_ns > now {
            return Err(Error::Clock);
        }
        verify(t, c)?;
        self.last = now;
        let state = self.finish(i, c.outcome)?;
        self.record_created(i, state, c.completed_ns)?;
        Ok(state)
    }
    /// Synchronous diagnostic compatibility wrapper. Production users
    /// use start_one_reconciled and complete_started under the existing gate.
    pub fn service_one(
        &mut self,
        now: u64,
        other_live: usize,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
        create: impl FnOnce(&Request) -> Completion,
    ) -> Result<Option<State>, Error> {
        let mut rejected = false;
        let start = self.start_one(now, other_live, |req| {
            let decision = authorize(req);
            rejected = decision.is_err();
            decision
        });
        let t = match start {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(None),
            // Preserve the existing synchronous diagnostic semantics:
            // reauthorization rejection is a retained terminal request,
            // not a constructor or a consumed thread credit.
            Err(_) if rejected => return Ok(Some(State::Rejected)),
            Err(e) => return Err(e),
        };
        let completion = create(&t.request);
        Ok(Some(self.complete_started(
            t,
            completion,
            completion.completed_ns,
            |_, _| Ok(()),
        )?))
    }
    fn finish(&mut self, i: usize, outcome: Outcome) -> Result<State, Error> {
        let state=match outcome{
            Outcome::Created(task) if task.valid()&&!self.rows.iter().enumerate().any(|(j,r)|j!=i&&r.is_some_and(|r|
                matches!(r.state,State::Created(old) if old.id==task.id&&(r.occupied||old.generation>=task.generation))))=>State::Created(task),
            Outcome::NoEffect=>State::Rejected,
            _=>State::Unknown,
        };
        let r = self.rows[i].as_mut().unwrap();
        r.state = state;
        if state == State::Rejected {
            r.occupied = false;
        }
        Ok(state)
    }
    fn record_created(&mut self, i: usize, result: State, completed: u64) -> Result<(), Error> {
        if matches!(result, State::Created(_)) {
            let row = self.rows[i].unwrap();
            let gi = self.group(row.req.group)?;
            if let Some(w) = self.groups[gi].as_mut().unwrap().work.as_mut()
                && w.effect.is_none()
                && row.policy_version == w.version
                && row.started >= w.accepted
                && row.started < w.until
            {
                w.effect = Some((ActionStatus::Applied, completed));
            }
        }
        Ok(())
    }
    pub fn reconcile(
        &mut self,
        caller: Identity,
        id: u64,
        completion: Completion,
        now: u64,
        verify: impl FnOnce(Request, u64, u64, Completion) -> Result<(), Error>,
    ) -> Result<State, Error> {
        self.ready(now)?;
        let i = self.row(caller, id)?;
        let r = self.rows[i].unwrap();
        if r.state != State::Unknown {
            return Err(Error::Stale);
        }
        if completion.outcome == Outcome::Unknown {
            return Err(Error::NotReady);
        }
        if completion.completed_ns < r.started || completion.completed_ns > now {
            return Err(Error::Clock);
        }
        verify(r.req, r.started, r.policy_version, completion)?;
        self.last = now;
        let state = self.finish(i, completion.outcome)?;
        self.record_created(i, state, completion.completed_ns)?;
        Ok(state)
    }
    pub fn exited(
        &mut self,
        task: Identity,
        now: u64,
        verify_stopped: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready(now)?;
        let r = self
            .rows
            .iter_mut()
            .flatten()
            .find(|r| r.occupied && r.state == State::Created(task))
            .ok_or(Error::Stale)?;
        verify_stopped()?;
        r.occupied = false;
        self.last = now;
        Ok(())
    }
    /// Expiry cannot cancel a task or an uncertain create. The owner may
    /// attest a policy no-effect terminal only after checking that no
    /// unresolved create could have consumed that version.
    pub fn expire(
        &mut self,
        group: Identity,
        now: u64,
        verify_no_effect: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready(now)?;
        let i = self.group(group)?;
        if self
            .rows
            .iter()
            .flatten()
            .any(|r| r.req.group == group && r.state == State::Unknown)
        {
            return Err(Error::NotReady);
        }
        let w = self.groups[i]
            .as_mut()
            .unwrap()
            .work
            .as_mut()
            .ok_or(Error::Stale)?;
        if now < w.until || w.effect.is_some() {
            return Err(Error::Busy);
        }
        verify_no_effect()?;
        w.effect = Some((ActionStatus::Cancelled, now));
        self.last = now;
        Ok(())
    }
    pub fn report(
        &self,
        group: Identity,
        out: &mut [u8; MAX_APPLY_REPORT_BYTES],
    ) -> Result<usize, Error> {
        let w = self.groups[self.group(group)?]
            .unwrap()
            .work
            .ok_or(Error::Stale)?;
        let (state, completed_ns) = w.effect.ok_or(Error::NotReady)?;
        ApplyReportV1 {
            key: w.key,
            action_index: w.index,
            domain_id: 2,
            state,
            target: group,
            executor_generation: self.executor,
            plan_version: w.version,
            result: if state == ActionStatus::Applied {
                0
            } else {
                -7
            },
            completed_ns,
            action: &w.limit.to_le_bytes(),
        }
        .encode(out)
    }
    pub fn verify_report(&self, r: &ApplyReportV1<'_>) -> Result<(), Error> {
        let mut out = [0; MAX_APPLY_REPORT_BYTES];
        let n = self.report(r.target, &mut out)?;
        if ApplyReportV1::decode(&out[..n])? != *r {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn retire(
        &mut self,
        group: Identity,
        wire: &[u8],
        verify_custody: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let r = ApplyReportV1::decode(wire)?;
        if r.target != group {
            return Err(Error::Denied);
        }
        self.verify_report(&r)?;
        verify_custody()?;
        let i = self.group(group)?;
        self.groups[i].as_mut().unwrap().work = None;
        Ok(())
    }
}
const _: () = assert!(core::mem::size_of::<Owner>() <= 64 * 1024);
#[cfg(test)]
mod tests {
    use super::*;
    const GROUP: Identity = Identity {
        id: 20,
        generation: 1,
    };
    const CALLER: Identity = Identity {
        id: 21,
        generation: 1,
    };
    fn req(id: u64) -> Request {
        Request {
            caller: CALLER,
            request_id: id,
            package: Identity {
                id: 1,
                generation: 1,
            },
            group: GROUP,
            digest: [1; 32],
        }
    }
    fn inventory_owner() -> Owner {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        o
    }
    fn inventory_task(id: u64) -> Identity {
        Identity { id, generation: 1 }
    }
    fn inventory_other_groups() -> [Identity; 9] {
        core::array::from_fn(|i| {
            if i == 0 {
                GROUP
            } else {
                inventory_task(300 + i as u64)
            }
        })
    }
    fn inventory_external(n: usize) -> [(Identity, Identity, bool); 64] {
        let groups = inventory_other_groups();
        core::array::from_fn(|i| {
            (
                inventory_task(1000 + i as u64),
                groups[1 + i.min(n.saturating_sub(1)) / 8],
                true,
            )
        })
    }
    fn inventory_create(o: &mut Owner, id: u64, task: Identity, now: u64) {
        o.submit(req(id), now, |_| Ok(())).unwrap();
        assert_eq!(
            o.service_one(
                now,
                0,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Created(task),
                    completed_ns: now,
                }
            ),
            Ok(Some(State::Created(task)))
        );
    }
    #[test]
    fn inventory_group_full_and_unknown_not_omitted() {
        for (external, unknown) in [(8, false), (7, true)] {
            let mut o = inventory_owner();
            if unknown {
                o.submit(req(1), 100, |_| Ok(())).unwrap();
                o.start_one(101, 0, |_| Ok(())).unwrap().unwrap();
            }
            o.submit(req(2), 200_000_000, |_| Ok(())).unwrap();
            let slots = (0..external).map(|i| (inventory_task(1000 + i), GROUP, true));
            assert_eq!(
                o.start_one_reconciled(1, 200_000_001, [GROUP].into_iter(), slots, |_| Ok(())),
                Ok(None)
            );
            assert_eq!(o.query(CALLER, 2), Ok(State::Queued));
        }
    }
    #[test]
    fn inventory_overlap_allows_last_slot() {
        let mut o = inventory_owner();
        let task = inventory_task(100);
        inventory_create(&mut o, 1, task, 100);
        o.submit(req(2), 101, |_| Ok(())).unwrap();
        let external = inventory_external(62);
        let slots = external[..62].iter().copied().chain([(task, GROUP, true)]);
        assert!(
            o.start_one_reconciled(1, 102, inventory_other_groups().into_iter(), slots, |_| Ok(
                ()
            ))
            .unwrap()
            .is_some()
        );
        assert_eq!(o.counts(), (0, 1, 1));
    }
    #[test]
    fn inventory_overlap_with_independent_unknown_allows_last_slot() {
        let mut o = inventory_owner();
        let task = inventory_task(100);
        inventory_create(&mut o, 1, task, 100);
        o.submit(req(2), 101, |_| Ok(())).unwrap();
        o.start_one(102, 0, |_| Ok(())).unwrap().unwrap();
        o.submit(req(3), 200_000_000, |_| Ok(())).unwrap();
        let external = inventory_external(61);
        let slots = external[..61].iter().copied().chain([(task, GROUP, true)]);
        assert!(
            o.start_one_reconciled(
                1,
                200_000_001,
                inventory_other_groups().into_iter(),
                slots,
                |_| Ok(())
            )
            .unwrap()
            .is_some()
        );
        assert_eq!(o.counts(), (0, 1, 2));
    }
    #[test]
    fn inventory_observation_unique_and_unknown_if_unproven() {
        let mut o = inventory_owner();
        let task = inventory_task(100);
        inventory_create(&mut o, 1, task, 100);
        let external = inventory_external(63);
        let slots = external[..63].iter().copied().chain([(task, GROUP, true)]);
        assert_eq!(
            o.observation_reconciled(1, GROUP, 101, inventory_other_groups().into_iter(), slots),
            Ok([None, Some(64), None, Some(0)])
        );
        assert_eq!(
            o.observation_reconciled(
                1,
                GROUP,
                101,
                [GROUP].into_iter(),
                [(task, GROUP, false)].into_iter()
            ),
            Ok([None, None, None, Some(0)])
        );
        assert_eq!(
            o.observation_reconciled(1, GROUP, 101, [GROUP].into_iter(), core::iter::empty()),
            Ok([None, None, None, Some(0)])
        );
        assert_eq!(o.counts(), (0, 1, 0));
    }
    #[test]
    fn inventory_stale_identity_conflicts_are_atomic() {
        let mut o = inventory_owner();
        let task = inventory_task(100);
        let other = inventory_task(300);
        inventory_create(&mut o, 1, task, 100);
        o.submit(req(2), 101, |_| Ok(())).unwrap();
        for (boot, slot) in [
            (2, (task, GROUP, true)),
            (
                1,
                (
                    Identity {
                        generation: 2,
                        ..task
                    },
                    GROUP,
                    true,
                ),
            ),
            (1, (task, other, true)),
            (
                1,
                (
                    task,
                    Identity {
                        generation: 2,
                        ..GROUP
                    },
                    true,
                ),
            ),
        ] {
            assert_eq!(
                o.start_one_reconciled(
                    boot,
                    102,
                    [GROUP, other].into_iter(),
                    [slot].into_iter(),
                    |_| Ok(())
                ),
                Err(Error::Stale)
            );
            assert_eq!(o.query(CALLER, 2), Ok(State::Queued));
            assert_eq!(o.counts(), (1, 1, 0));
        }
        assert_eq!(
            o.start_one_reconciled(
                1,
                102,
                [GROUP].into_iter(),
                [(task, GROUP, true); 2].into_iter(),
                |_| Ok(())
            ),
            Err(Error::Stale)
        );
        assert_eq!(o.query(CALLER, 2), Ok(State::Queued));
    }
    #[test]
    fn inventory_missing_slot_preserves_exit_and_unknown_custody() {
        let mut o = inventory_owner();
        let task = inventory_task(100);
        inventory_create(&mut o, 1, task, 100);
        o.submit(req(2), 101, |_| Ok(())).unwrap();
        o.start_one(102, 0, |_| Ok(())).unwrap().unwrap();
        o.submit(req(3), 200_000_000, |_| Ok(())).unwrap();
        let external = inventory_external(62);
        assert_eq!(
            o.start_one_reconciled(
                1,
                200_000_001,
                inventory_other_groups().into_iter(),
                external[..62].iter().copied(),
                |_| panic!()
            ),
            Ok(None)
        );
        assert_eq!(
            o.exited(task, 200_000_002, || Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert_eq!(o.counts(), (1, 1, 1));
        o.exited(task, 200_000_003, || Ok(())).unwrap();
        assert!(
            o.start_one_reconciled(
                1,
                200_000_004,
                inventory_other_groups().into_iter(),
                external[..62].iter().copied(),
                |_| Ok(())
            )
            .unwrap()
            .is_some()
        );
    }
    #[test]
    fn inventory_real_scheduler_projection_reservation_and_group_bound() {
        use cyxia_prototype::domains::{
            ObjectKey,
            tasks::{CpuLayout, MAX_GROUPS, Scheduler, ThreadSpec},
        };
        let mut o = inventory_owner();
        let mut s = Scheduler::new();
        let key = |id: Identity| ObjectKey {
            id: id.id,
            generation: id.generation,
        };
        let identity = |k: ObjectKey| Identity {
            id: k.id,
            generation: k.generation,
        };
        let layout = CpuLayout {
            business_mask: 14,
            healthy_mask: 15,
            generation: 1,
        };
        s.register_group(key(GROUP)).unwrap();
        for i in 0..8 {
            let spec = ThreadSpec {
                key: key(inventory_task(1000 + i)),
                group: key(GROUP),
                cpu: 1,
                allowed_mask: 2,
                minimum_ns: 0,
                budget_ns: 1_000_000,
            };
            // One of these is only a reservation, not construction evidence.
            if i == 7 {
                s.prepare_admission(spec, layout, 100).unwrap().unwrap();
            } else {
                s.admit(spec, layout, 100).unwrap();
            }
        }
        inventory_create(&mut o, 1, inventory_task(1000), 100);
        o.submit(req(2), 101, |_| Ok(())).unwrap();
        let start = |o: &mut Owner, scheduler: &mut Scheduler, now| {
            let groups = (0..MAX_GROUPS).filter_map(|i| scheduler.group_at(i));
            assert!(!groups.clone().any(|key| key.generation != 1));
            o.start_one_reconciled(
                1,
                now,
                groups.map(identity),
                scheduler
                    .thread_inventory()
                    .map(|(t, g)| (identity(t), identity(g), false)),
                |_| Ok(()),
            )
        };
        assert_eq!(start(&mut o, &mut s, 102), Ok(None));
        assert_eq!(o.query(CALLER, 2), Ok(State::Queued));
        assert_eq!(
            o.observation_reconciled(
                1,
                GROUP,
                102,
                (0..MAX_GROUPS).filter_map(|i| s.group_at(i)).map(identity),
                s.thread_inventory()
                    .map(|(t, g)| (identity(t), identity(g), false))
            ),
            Ok([None, None, None, Some(1)])
        );
        // Cancelling the real scheduler reservation frees exactly one slot.
        s.remove(key(inventory_task(1007))).unwrap();
        assert!(start(&mut o, &mut s, 103).unwrap().is_some());
        assert_eq!(o.counts(), (0, 1, 1));
        assert_eq!(s.committed_ns(0), 0);
        assert_eq!(s.committed_ns(1), 7_000_000);
    }
    #[test]
    fn counts_distinguish_retained_unknown_and_exited_tasks() {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        for id in 1..=3 {
            o.submit(req(id), 100, |_| Ok(())).unwrap();
        }
        let task = Identity {
            id: 100,
            generation: 1,
        };
        o.service_one(
            101,
            0,
            |_| Ok(()),
            |_| Completion {
                outcome: Outcome::Created(task),
                completed_ns: 101,
            },
        )
        .unwrap();
        o.start_one(102, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(o.counts(), (1, 1, 1));
        o.exited(task, 103, || Ok(())).unwrap();
        assert_eq!(o.counts(), (1, 0, 1));
        o.cancel_queued(CALLER, 3, 104, |_| Ok(())).unwrap();
        assert_eq!(o.counts(), (0, 0, 1));
    }

    #[test]
    fn reauthorization_rejection_does_not_start_constructor() {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        o.submit(req(1), 100, |_| Ok(())).unwrap();
        assert_eq!(
            o.service_one(101, 0, |_| Err(Error::Denied), |_| panic!()),
            Ok(Some(State::Rejected))
        );
        assert_eq!(o.query(CALLER, 1), Ok(State::Rejected));
        assert_eq!(o.counts(), (0, 0, 0));
    }
    #[test]
    fn asynchronous_constructor_ticket_keeps_credit_and_exact_completion() {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        o.submit(req(1), 100, |_| Ok(())).unwrap();
        o.submit(req(2), 100, |_| Ok(())).unwrap();
        let t = o.start_one(101, 63, |_| Ok(())).unwrap().unwrap();
        assert_eq!(o.counts(), (1, 0, 1));
        assert_eq!(o.start_one(102, 63, |_| panic!()), Ok(None));
        let done = Completion {
            outcome: Outcome::Created(Identity {
                id: 100,
                generation: 1,
            }),
            completed_ns: 103,
        };
        assert_eq!(
            o.complete_started(
                Started {
                    sequence: t.sequence + 1,
                    ..t
                },
                done,
                104,
                |_, _| panic!()
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            o.complete_started(t, done, 104, |_, _| Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert_eq!(o.counts(), (1, 0, 1));
        o.complete_started(t, done, 104, |actual, c| {
            assert_eq!(actual, t);
            assert_eq!(c, done);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            o.complete_started(t, done, 105, |_, _| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(o.counts(), (1, 1, 0));
    }
    #[test]
    fn recovered_creation_is_bound_to_original_policy_and_completion() {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        let w = ApplyWorkV1 {
            key: PlanKey {
                boot_epoch: 1,
                controller_epoch: 1,
                plan_seq: 1,
            },
            action_index: 0,
            domain: 2,
            target: GROUP,
            executor_generation: 1,
            plan_version: 1,
            payload: &[4, 0],
        };
        o.accept(&w, 0, 500, 100, || Ok(())).unwrap();
        o.submit(req(1), 101, |_| Ok(())).unwrap();
        o.service_one(
            102,
            0,
            |_| Ok(()),
            |_| Completion {
                outcome: Outcome::Unknown,
                completed_ns: 103,
            },
        )
        .unwrap();
        assert_eq!(o.expire(GROUP, 500, || panic!()), Err(Error::NotReady));
        let task = Identity {
            id: 100,
            generation: 1,
        };
        let completion = Completion {
            outcome: Outcome::Created(task),
            completed_ns: 110,
        };
        o.reconcile(CALLER, 1, completion, 501, |r, start, version, c| {
            assert_eq!(r, req(1));
            assert_eq!(start, 102);
            assert_eq!(version, 1);
            assert_eq!(c, completion);
            Ok(())
        })
        .unwrap();
        let mut out = [0; MAX_APPLY_REPORT_BYTES];
        let n = o.report(GROUP, &mut out).unwrap();
        let report = ApplyReportV1::decode(&out[..n]).unwrap();
        assert_eq!(report.state, ActionStatus::Applied);
        assert_eq!(report.completed_ns, 110);
        assert_eq!(o.expire(GROUP, 502, || panic!()), Err(Error::Busy));
    }
    #[test]
    fn creation_tokens_no_refill_on_policy_change_and_unknown_retains_credit() {
        let mut o = Owner::empty();
        o.bind(1, 1, || Ok(())).unwrap();
        o.register_group(GROUP, || Ok(())).unwrap();
        for id in 1..=4 {
            o.submit(req(id), 100, |_| Ok(())).unwrap();
        }
        let task = Identity {
            id: 100,
            generation: 1,
        };
        assert_eq!(
            o.service_one(
                101,
                62,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Created(task),
                    completed_ns: 101
                }
            ),
            Ok(Some(State::Created(task)))
        );
        assert_eq!(
            o.service_one(
                102,
                62,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Unknown,
                    completed_ns: 102
                }
            ),
            Ok(Some(State::Unknown))
        );
        assert_eq!(o.service_one(103, 62, |_| panic!(), |_| panic!()), Ok(None));
        assert_eq!(o.submit(req(2), 104, |_| Ok(())), Ok(State::Unknown));
        assert_eq!(
            o.cancel_queued(CALLER, 2, 104, |_| panic!()),
            Err(Error::Busy)
        );
        assert_eq!(
            o.submit(
                Request {
                    digest: [2; 32],
                    ..req(2)
                },
                104,
                |_| Ok(())
            ),
            Err(Error::Denied)
        );
        let w = ApplyWorkV1 {
            key: PlanKey {
                boot_epoch: 1,
                controller_epoch: 1,
                plan_seq: 1,
            },
            action_index: 0,
            domain: 2,
            target: GROUP,
            executor_generation: 1,
            plan_version: 1,
            payload: &[4, 0],
        };
        o.accept(&w, 0, 1_000_000_000, 105, || Ok(())).unwrap();
        let mut out = [0; MAX_APPLY_REPORT_BYTES];
        assert_eq!(o.report(GROUP, &mut out), Err(Error::NotReady));
        assert_eq!(o.service_one(106, 62, |_| panic!(), |_| panic!()), Ok(None));
        o.reconcile(
            CALLER,
            2,
            Completion {
                outcome: Outcome::NoEffect,
                completed_ns: 107,
            },
            107,
            |_, _, _, _| Ok(()),
        )
        .unwrap();
        let other = Identity {
            id: 101,
            generation: 1,
        };
        assert_eq!(
            o.service_one(
                108,
                62,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Created(other),
                    completed_ns: 108
                }
            ),
            Ok(Some(State::Created(other)))
        );
        let n = o.report(GROUP, &mut out).unwrap();
        let r = ApplyReportV1::decode(&out[..n]).unwrap();
        assert_eq!(r.state, ActionStatus::Applied);
        assert_eq!(r.plan_version, 1);
        o.retire(GROUP, &out[..n], || Ok(())).unwrap();
        o.exited(task, 109, || Ok(())).unwrap();
        assert_eq!(
            o.service_one(
                110,
                62,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::NoEffect,
                    completed_ns: 110
                }
            ),
            Ok(Some(State::Rejected))
        );
        assert_eq!(o.query(CALLER, 1), Ok(State::Created(task)));
    }
}
