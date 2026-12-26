//! Current D02 task-group creation admission and exact native effect custody.
//! Serialized protected task owner. No model or wire request confers a
//! package, task, resource or recovery capability. The native loader must
//! authenticate and reserve actual task/VM/scheduler resources before create.
//! Not a replacement for the independent recovery creation pool.
pub use super::d02_profile::{D02Limits, D02Profile};
use super::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_report_v1::{ActionStatus, ApplyReportV1, MAX_APPLY_REPORT_BYTES, PlanKey},
    apply_work_v1::ApplyWorkV1,
};
use cyxia_contracts::task_capacity::TaskCapacity;

const DEFAULTS: D02Limits = D02Limits::LEGACY;
/// Legacy reference cap installed by `Owner::empty()`. A validated profile
/// may raise the owner-wide thread cap to the full receipt-row storage.
pub const MAX_THREADS: usize = DEFAULTS.max_threads;
/// Legacy reference cap installed by `Owner::empty()`. Pending requests share
/// the receipt-row storage and may be configured above the legacy reference.
pub const MAX_PENDING: usize = DEFAULTS.max_pending;
/// Legacy creation-token refill window and policy-change cooldown.
pub const WINDOW_NS: u64 = DEFAULTS.window_ns;
/// Rolling policy-change accounting window. Independent of the token window.
const CHANGE_WINDOW_NS: u64 = 1_000_000_000;
const MAX_POLICY_CHANGES: usize = 4;
// This owner admits ordinary business creation, not independent recovery.
// Local bounds are necessary, not a proof of the global registry or of
// threads created outside this owner. Those remain native loader obligations.
/// Fixed group-storage ceiling and legacy default.
pub const MAX_GROUPS: usize = TaskCapacity::STORAGE.groups();
/// Legacy reference per-group cap; a profile may raise it up to its owner-wide
/// thread cap, bounded by receipt-row storage.
pub const MAX_GROUP_THREADS: usize = DEFAULTS.max_group_threads;
/// Full constructor receipts retained by this owner. Without the explicit
/// recipient-confirmation protocol this remains a cumulative service limit.
/// Exiting a task never authorizes automatic eviction of its receipt.
pub const MAX_RETAINED_RECEIPTS: usize = TaskCapacity::STORAGE.retained_receipts();
const RECEIPTS: usize = MAX_RETAINED_RECEIPTS;
/// Fixed metadata for explicitly confirmed history. These are storage bounds,
/// not new constructor/actor credits. A full summary preserves the old row.
pub const MAX_HISTORY_CALLERS: usize = MAX_GROUPS;
/// Number of physical summary slots. An acknowledged serial stream can
/// encode adjacent actor IDs with exactly the same floor in one slot.
pub const MAX_RETIRED_TASK_IDENTITIES: usize = TaskCapacity::STORAGE.threads();

/// Exact read-only capacity of this owner incarnation. Unknown effects stay
/// occupied; unconfirmed retired identities and rejected requests continue
/// to consume rows. These fields are observations, never creation credits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceiptCapacity {
    pub retained: usize,
    pub available: usize,
    pub queued: usize,
    pub unknown: usize,
    pub live: usize,
    pub retired: usize,
    pub rejected: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceiptHistoryCapacity {
    pub caller_fences: usize,
    pub available_caller_fences: usize,
    pub retired_task_fences: usize,
    pub available_retired_task_fences: usize,
}
/// Generation binding for one read-only D02 group observation. `boot` and
/// `executor` must name the live owner incarnation, and `group` must be the
/// exact registered `(id, generation)` task-group identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupKey {
    pub boot: u64,
    pub executor: u64,
    pub group: Identity,
}
/// Typed, read-only current-window candidate inputs for one registered D02
/// task group. Every field is derived from the live owner state at the
/// sampled instant; none is a granted credit. Reading never advances time,
/// clears receipts or spends tokens, and token observations alone never
/// authorize a creation: `accept`/`start_one` remain the sole admission
/// authorities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupObservation {
    /// Exact owner/group generation this observation was read under.
    pub key: GroupKey,
    /// Effective creation-token limit for the current window: the accepted
    /// policy limit while `now < policy_until_ns`, otherwise the profile
    /// default. It is never a fixed literal.
    pub limit: u16,
    /// `D02Limits::default_group_tokens`, restored after policy expiry.
    pub default_limit: u16,
    /// Creation tokens actually consumed in the current window.
    pub used: u16,
    /// `limit.saturating_sub(used)`: observable remaining token capacity.
    pub available: u16,
    /// Current token-window index (`now / window_ns`).
    pub window_index: u64,
    /// Configured token-window length from the active profile.
    pub window_ns: u64,
    /// Nanoseconds until the current token window rolls over.
    pub window_remaining_ns: u64,
    /// Effective policy version for the current window; `0` when no accepted
    /// policy is live and the profile default is in effect.
    pub policy_version: u64,
    /// Raw accepted-policy expiry (`0` when never accepted; a past value means
    /// the accepted policy expired and the profile default is back in effect).
    pub policy_until_ns: u64,
    /// True iff the owner/group generations match and no `State::Unknown`
    /// receipt in this group leaves occupancy or token use unresolved.
    pub healthy: bool,
    /// Occupied threads in this group: live `Created` plus `Unknown`.
    pub occupied: usize,
    /// `Created` receipts still occupied (live business threads) in this group.
    pub live: usize,
    /// Queued receipts in this group that have not started.
    pub queued: usize,
    /// `State::Unknown` receipts in this group.
    pub unknown: usize,
    /// Whether an accepted policy effect is still held for terminal custody;
    /// every admission change is refused while this is true.
    pub policy_pending: bool,
    /// Whether a *changed* token limit is currently refused by the change
    /// cooldown or rolling change limit. Preserving the current limit remains
    /// admissible because a same-value renewal is not a change.
    pub change_blocked: bool,
}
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
/// The recipient closes new admission below a monotonic frontier. Original
/// unconfirmed rows are exceptions and retain their exact replay semantics.
/// Keep the last acknowledgement so its immediate retry is idempotent.
#[derive(Clone, Copy)]
struct CallerHistory {
    request: Request,
    state: State,
    closed_through: u64,
}
/// Exact closed interval, never a high-water guess across unused IDs.
/// Nonzero actor IDs leave the existing Option tag available for the upper
/// endpoint. A singleton has identical semantics to the original Identity.
#[derive(Clone, Copy)]
struct RetiredTaskFence {
    first: core::num::NonZeroU64,
    last: u64,
    generation: u64,
}
impl RetiredTaskFence {
    fn blocks(self, task: Identity) -> bool {
        self.first.get() <= task.id && task.id <= self.last && task.generation <= self.generation
    }
}
/// New fixed storage charged to the existing kernel metadata owner. Neither
/// array allocates, evicts entries, nor creates an independent resource pool.
pub const CALLER_HISTORY_ROW_BYTES: usize = core::mem::size_of::<Option<CallerHistory>>();
pub const RETIRED_TASK_FENCE_ROW_BYTES: usize = core::mem::size_of::<Option<RetiredTaskFence>>();
pub const HISTORY_METADATA_BYTES: usize =
    core::mem::size_of::<[Option<CallerHistory>; MAX_HISTORY_CALLERS]>()
        + core::mem::size_of::<[Option<RetiredTaskFence>; MAX_RETIRED_TASK_IDENTITIES]>();
const _: () = assert!(
    HISTORY_METADATA_BYTES
        == MAX_HISTORY_CALLERS * CALLER_HISTORY_ROW_BYTES
            + MAX_RETIRED_TASK_IDENTITIES * RETIRED_TASK_FENCE_ROW_BYTES
);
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
pub struct Owner {
    boot: u64,
    executor: u64,
    last: u64,
    seq: u64,
    profile: D02Profile,
    groups: [Option<Group>; MAX_GROUPS],
    rows: [Option<Row>; RECEIPTS],
    history: [Option<CallerHistory>; MAX_HISTORY_CALLERS],
    retired_tasks: [Option<RetiredTaskFence>; MAX_RETIRED_TASK_IDENTITIES],
}
impl Owner {
    pub const fn empty() -> Self {
        Self::with_profile(D02Profile::LEGACY)
    }
    /// Install an already validated creation-admission profile. The legacy
    /// fixed storage arrays are sized to the compile-time ceilings, so a
    /// smaller profile only activates a prefix of those arrays.
    pub const fn with_profile(profile: D02Profile) -> Self {
        Self {
            boot: 0,
            executor: 0,
            last: 0,
            seq: 0,
            profile,
            groups: [None; MAX_GROUPS],
            rows: [None; RECEIPTS],
            history: [None; MAX_HISTORY_CALLERS],
            retired_tasks: [None; MAX_RETIRED_TASK_IDENTITIES],
        }
    }
    /// Validate and install a custom profile. `Owner::empty()` remains the
    /// legacy configuration.
    pub fn with_limits(limits: D02Limits) -> Result<Self, Error> {
        Ok(Self::with_profile(D02Profile::new(limits)?))
    }
    pub const fn profile(&self) -> D02Profile {
        self.profile
    }
    pub const fn limits(&self) -> D02Limits {
        self.profile.limits()
    }
    /// Summary metadata bytes of the configured history capacity.
    pub const fn history_metadata_bytes(&self) -> usize {
        self.profile.history_metadata_bytes()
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
    /// An accepted request advances the monotone sequence even if it is
    /// later cancelled or acknowledged. Policy acceptance advances last.
    pub(super) const fn unused_since_bind(&self) -> bool {
        self.boot != 0 && self.executor != 0 && self.seq == 0 && self.last == 0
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
            .take(self.limits().max_groups)
            .position(|g| g.is_some_and(|g| g.id == id))
            .ok_or(Error::Stale)
    }
    fn row(&self, caller: Identity, id: u64) -> Result<usize, Error> {
        self.rows
            .iter()
            .take(self.limits().max_retained_receipts)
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
        let max_groups = self.limits().max_groups;
        if self.groups[..max_groups]
            .iter()
            .flatten()
            .any(|g| g.id.id == id.id)
        {
            return Err(Error::Busy);
        }
        let default_group_tokens = self.limits().default_group_tokens;
        let slot = self
            .groups
            .get_mut(..max_groups)
            .ok_or(Error::Invalid)?
            .iter_mut()
            .find(|g| g.is_none())
            .ok_or(Error::Exhausted)?;
        verify()?;
        *slot = Some(Group {
            id,
            version: 0,
            limit: default_group_tokens,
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
        let limits = self.limits();
        if self.history[..limits.max_history_callers]
            .iter()
            .flatten()
            .any(|h| {
                h.request.caller.id == req.caller.id
                    && (h.request.caller != req.caller || req.request_id <= h.closed_through)
            })
        {
            return Err(Error::Stale);
        }
        self.group(req.group)?;
        if self.rows[..limits.max_retained_receipts]
            .iter()
            .flatten()
            .filter(|r| r.state == State::Queued)
            .count()
            >= limits.max_pending
        {
            return Err(Error::Busy);
        }
        let i = self.rows[..limits.max_retained_receipts]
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
        for row in self.rows[..self.limits().max_retained_receipts]
            .iter()
            .flatten()
        {
            match row.state {
                State::Queued => pending += 1,
                State::Created(_) if row.occupied => live += 1,
                State::Unknown => unknown += 1,
                _ => {}
            }
        }
        (pending, live, unknown)
    }
    /// A caller must hold the same protected owner gate as for submit/exit.
    /// The fixed scan does not advance time, clear receipts, or spend tokens.
    pub fn receipt_capacity(&self) -> ReceiptCapacity {
        let limits = self.limits();
        let mut capacity = ReceiptCapacity::default();
        for row in self.rows[..limits.max_retained_receipts].iter().flatten() {
            capacity.retained += 1;
            match row.state {
                State::Queued => capacity.queued += 1,
                State::Unknown => capacity.unknown += 1,
                State::Created(_) if row.occupied => capacity.live += 1,
                State::Created(_) => capacity.retired += 1,
                State::Rejected => capacity.rejected += 1,
            }
        }
        capacity.available = limits.max_retained_receipts - capacity.retained;
        capacity
    }
    /// Fixed-size summary occupancy, read under the same protected owner gate.
    /// Summary capacity is independent of full rows and of live resources.
    pub fn history_capacity(&self) -> ReceiptHistoryCapacity {
        let limits = self.limits();
        let caller_fences = self.history[..limits.max_history_callers]
            .iter()
            .flatten()
            .count();
        let retired_task_fences = self.retired_tasks[..limits.max_retired_task_identities]
            .iter()
            .flatten()
            .count();
        ReceiptHistoryCapacity {
            caller_fences,
            available_caller_fences: limits.max_history_callers - caller_fences,
            retired_task_fences,
            available_retired_task_fences: limits.max_retired_task_identities - retired_task_fences,
        }
    }
    /// Retire one exact, acknowledged terminal receipt.
    ///
    /// The protected recipient must prove that it consumed the result, will
    /// never offer a new lower/equal request ID, and discharged all physical
    /// resources and in-flight obligations of that request. `exited` alone is
    /// only a thread-credit observation and is insufficient proof. UNKNOWN,
    /// queued, occupied and other unconfirmed rows remain in original custody.
    ///
    /// The row is replaced atomically by a caller frontier plus a monotonic
    /// retired actor-generation floor. A removed late request is Stale; known
    /// older rows are still replayed exactly and can finish in any order. The
    /// frontier never asserts those older obligations have completed. A late
    /// old actor effect remains Unknown. No token or sequence is refunded.
    /// Caller-incarnation rebinding is deliberately unsupported. At most one
    /// row is removed; all searches are bounded by the active profile.
    pub fn retire_acknowledged(
        &mut self,
        request: Request,
        expected: State,
        now: u64,
        verify_recipient_and_resources: impl FnOnce(Request, State) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.retire_receipt(
            request,
            expected,
            now,
            false,
            verify_recipient_and_resources,
        )
    }

    /// Same boot, same-root serial thread recycler. This permits only a
    /// storage optimization *after* the usual exact receipt and proof checks.
    /// No caller may assert a range or skip an unacknowledged identity.
    pub fn retire_acknowledged_thread(
        &mut self,
        request: Request,
        task: Identity,
        now: u64,
        verify_recipient_and_resources: impl FnOnce(Request, State) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if request.caller.generation != self.boot || task.generation != self.boot {
            return Err(Error::Stale);
        }
        self.retire_receipt(
            request,
            State::Created(task),
            now,
            true,
            verify_recipient_and_resources,
        )
    }

    /// Plan at most one replacement without modifying any fence. A newer
    /// generation inside a multi-ID fence gets its own singleton so it never
    /// raises the floor for a neighbor. All overlapping floors remain active.
    fn plan_task_fence(
        &self,
        task: Identity,
        serial: bool,
    ) -> Result<Option<(usize, RetiredTaskFence)>, Error> {
        let first = core::num::NonZeroU64::new(task.id).ok_or(Error::Invalid)?;
        let single = RetiredTaskFence {
            first,
            last: task.id,
            generation: task.generation,
        };
        let mut free = None;
        let mut advance = None;
        for (i, slot) in self.retired_tasks[..self.limits().max_retired_task_identities]
            .iter()
            .enumerate()
        {
            let Some(old) = *slot else {
                free = Some((i, single));
                continue;
            };
            if old.blocks(task) {
                return Ok(None);
            }
            if old.first == first && old.last == task.id {
                advance = Some((i, single));
            } else if serial
                && old.generation == task.generation
                && old.last.checked_add(1) == Some(task.id)
            {
                advance = Some((
                    i,
                    RetiredTaskFence {
                        last: task.id,
                        ..old
                    },
                ));
            }
        }
        advance.or(free).map(Some).ok_or(Error::Exhausted)
    }

    fn retire_receipt(
        &mut self,
        request: Request,
        expected: State,
        now: u64,
        serial: bool,
        verify_recipient_and_resources: impl FnOnce(Request, State) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready(now)?;
        let limits = self.limits();
        let history = self.history[..limits.max_history_callers]
            .iter()
            .position(|h| h.is_some_and(|h| h.request.caller.id == request.caller.id));
        if let Some(index) = history {
            let old = self.history[index].unwrap();
            if old.request.caller != request.caller {
                return Err(Error::Stale);
            }
            if request.request_id == old.request.request_id {
                return if old.request == request && old.state == expected {
                    Ok(())
                } else {
                    Err(Error::Denied)
                };
            }
        }
        let index = self.row(request.caller, request.request_id)?;
        let row = self.rows[index].unwrap();
        if row.req != request {
            return Err(Error::Denied);
        }
        if row.occupied || matches!(row.state, State::Queued | State::Unknown) {
            return Err(Error::Busy);
        }
        if row.state != expected {
            return Err(Error::Stale);
        }
        let history = history
            .or_else(|| {
                self.history[..limits.max_history_callers]
                    .iter()
                    .position(Option::is_none)
            })
            .ok_or(Error::Exhausted)?;
        let fence = if let State::Created(task) = row.state {
            self.plan_task_fence(task, serial)?
        } else {
            None
        };
        // Reserve summary capacity and validate all state before the caller
        // attests custody. Failure above or in this callback changes nothing.
        verify_recipient_and_resources(row.req, row.state)?;
        if let Some((index, next)) = fence {
            self.retired_tasks[index] = Some(next);
        }
        let closed_through = self.history[history].map_or(request.request_id, |old| {
            old.closed_through.max(request.request_id)
        });
        self.history[history] = Some(CallerHistory {
            request,
            state: row.state,
            closed_through,
        });
        self.rows[index] = None;
        self.last = now;
        Ok(())
    }
    pub fn query(&self, caller: Identity, id: u64) -> Result<State, Error> {
        Ok(self.rows[self.row(caller, id)?].unwrap().state)
    }
    /// Revalidate a creation while the registry and scheduler are both held.
    /// A retained Created receipt remains queryable after exit, but confers no
    /// right to run. UNKNOWN keeps its credit without permitting entry.
    pub fn verify_live_creation(
        &self,
        boot: u64,
        request: &Request,
        child: Identity,
    ) -> Result<(), Error> {
        if boot == 0 || self.boot != boot || !child.valid() {
            return Err(Error::Stale);
        }
        let row = self.rows[self.row(request.caller, request.request_id)?]
            .as_ref()
            .ok_or(Error::Stale)?;
        if !row.occupied || row.req != *request || row.state != State::Created(child) {
            return Err(Error::Stale);
        }
        self.group(request.group)?;
        Ok(())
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
    fn limit(g: Group, now: u64, default_group_tokens: u16) -> u16 {
        if now < g.until {
            g.limit
        } else {
            default_group_tokens
        }
    }
    pub fn version(&self, group: Identity) -> Result<u64, Error> {
        Ok(self.groups[self.group(group)?].unwrap().version)
    }
    /// Match the protected claim before expiry or receipt handoff. A group
    /// can outlive many plans, including plans with the same token limit.
    pub fn verify_policy_work(
        &self,
        request: &ApplyWorkV1<'_>,
        accepted: u64,
        until: u64,
    ) -> Result<(), Error> {
        let pending = self.groups[self.group(request.target)?]
            .unwrap()
            .work
            .ok_or(Error::Stale)?;
        if request.domain != 2
            || request.executor_generation != self.executor
            || request.key != pending.key
            || request.action_index != pending.index
            || request.plan_version != pending.version
            || request.payload != pending.limit.to_le_bytes()
            || accepted != pending.accepted
            || until != pending.until
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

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
    /// Read-only, generation-bound current-window candidate inputs for one
    /// registered group. `boot`/`executor` and `group` must match the live
    /// owner incarnation and exact registered group generation; an old
    /// generation or unknown group is `Stale`. The fixed scan does not
    /// advance time, clear receipts or spend tokens.
    pub fn observe_group(&self, key: GroupKey, now: u64) -> Result<GroupObservation, Error> {
        if self.boot == 0 || self.executor == 0 {
            return Err(Error::NotReady);
        }
        if key.boot == 0 || key.executor == 0 || !key.group.valid() {
            return Err(Error::Denied);
        }
        if key.boot != self.boot || key.executor != self.executor {
            return Err(Error::Stale);
        }
        self.ready(now)?;
        let i = self.group(key.group)?;
        let limits = self.limits();
        let window_ns = limits.window_ns;
        let window_index = now / window_ns;
        let g = self.groups[i].unwrap();
        let default_limit = limits.default_group_tokens;
        let limit = Self::limit(g, now, default_limit);
        let used = if g.window == window_index { g.used } else { 0 };
        let policy_version = if now < g.until { g.version } else { 0 };
        let change_blocked = g.last_change != 0 && now - g.last_change < window_ns
            || g.changes[..g.change_count]
                .iter()
                .filter(|&&t| now - t < CHANGE_WINDOW_NS)
                .count()
                >= MAX_POLICY_CHANGES;
        let (mut occupied, mut live, mut queued, mut unknown) = (0, 0, 0, 0);
        for row in self.rows[..limits.max_retained_receipts]
            .iter()
            .flatten()
            .filter(|r| r.req.group == key.group)
        {
            occupied += usize::from(row.occupied);
            match row.state {
                State::Queued => queued += 1,
                State::Unknown => unknown += 1,
                State::Created(_) if row.occupied => live += 1,
                _ => {}
            }
        }
        Ok(GroupObservation {
            key,
            limit,
            default_limit,
            used,
            available: limit.saturating_sub(used),
            window_index,
            window_ns,
            window_remaining_ns: window_ns - now % window_ns,
            policy_version,
            policy_until_ns: g.until,
            healthy: unknown == 0,
            occupied,
            live,
            queued,
            unknown,
            policy_pending: g.work.is_some(),
            change_blocked,
        })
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
        let limits = self.limits();
        let changed = Self::limit(g, now, limits.default_group_tokens) != limit;
        !changed
            || !(g.last_change != 0 && now - g.last_change < limits.window_ns
                || g.changes[..g.change_count]
                    .iter()
                    .filter(|&&t| now - t < CHANGE_WINDOW_NS)
                    .count()
                    >= MAX_POLICY_CHANGES)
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
        let default_group_tokens = self.limits().default_group_tokens;
        let g = self.groups[i].as_mut().unwrap();
        let changed = Self::limit(*g, now, default_group_tokens) != limit;
        verify_live()?;
        if changed {
            if g.change_count < MAX_POLICY_CHANGES {
                g.changes[g.change_count] = now;
                g.change_count += 1;
            } else {
                g.changes.rotate_left(1);
                g.changes[MAX_POLICY_CHANGES - 1] = now;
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
    /// proves the global live inventory (including tasks created elsewhere).
    pub fn start_one(
        &mut self,
        now: u64,
        other_live: usize,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<Option<Started>, Error> {
        // Legacy callers already supply a disjoint inventory.
        self.start_one_with_registry(now, other_live, |_| false, authorize)
    }

    /// For a shared scheduler registry, count the union of its live entries
    /// and this owner's occupied rows. The protected caller must supply the
    /// count and exact (id, generation) lookup under the same scheduler gate.
    /// A missing registration, including a removed task awaiting D02 exit,
    /// or an Unknown effect still consumes its original D02 credit.
    pub fn start_one_with_registry(
        &mut self,
        now: u64,
        registered: usize,
        contains: impl Fn(Identity) -> bool,
        authorize: impl FnOnce(&Request) -> Result<(), Error>,
    ) -> Result<Option<Started>, Error> {
        self.ready(now)?;
        // Derive occupancy from the existing receipts (including UNKNOWN),
        // not a second counter that can be released ahead of completion proof.
        let limits = self.limits();
        let max_threads = limits.max_threads;
        let max_group_threads = limits.max_group_threads;
        let window_ns = limits.window_ns;
        let default_group_tokens = limits.default_group_tokens;
        let mut occupied = 0;
        let mut group_occupied = [0usize; MAX_GROUPS];
        for row in self.rows[..limits.max_retained_receipts]
            .iter()
            .flatten()
            .filter(|r| r.occupied)
        {
            occupied += 1;
            group_occupied[self.group(row.req.group)?] += 1;
        }
        let mut upper = registered.checked_add(occupied).ok_or(Error::Exhausted)?;
        if registered >= max_threads || occupied >= max_threads {
            return Ok(None);
        }
        if upper >= max_threads {
            // Only a potential capacity refusal needs identity lookups.
            // finish() excludes two occupied Created rows for one task.
            // Stop as soon as the upper bound proves a free slot.
            for row in self.rows[..limits.max_retained_receipts]
                .iter()
                .flatten()
                .filter(|r| r.occupied)
            {
                if let State::Created(actor) = row.state
                    && contains(actor)
                {
                    upper -= 1;
                    if upper < max_threads {
                        break;
                    }
                }
            }
            if upper >= max_threads {
                return Ok(None);
            }
        }
        let mut best = None;
        for (i, r) in self
            .rows
            .get(..limits.max_retained_receipts)
            .ok_or(Error::Invalid)?
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.as_ref().map(|r| (i, r)))
        {
            if r.state != State::Queued {
                continue;
            }
            let gi = self.group(r.req.group)?;
            if group_occupied[gi] >= max_group_threads {
                continue;
            }
            let g = self.groups[gi].unwrap();
            let used = if g.window == now / window_ns {
                g.used
            } else {
                0
            };
            if used >= Self::limit(g, now, default_group_tokens) {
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
        let window = now / window_ns;
        if g.window != window {
            g.window = window;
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
    /// use start_one and complete_started across a bounded native queue.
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
        let limits = self.limits();
        let state=match outcome{
            Outcome::Created(task) if task.valid()
                &&!self.retired_tasks[..limits.max_retired_task_identities].iter().flatten().any(|old|old.blocks(task))
                &&!self.rows[..limits.max_retained_receipts].iter().enumerate().any(|(j,r)|j!=i&&r.is_some_and(|r|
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
        let max_receipts = self.limits().max_retained_receipts;
        let r = self
            .rows
            .get_mut(..max_receipts)
            .ok_or(Error::Invalid)?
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
        let max_receipts = self.limits().max_retained_receipts;
        if self
            .rows
            .get(..max_receipts)
            .ok_or(Error::Invalid)?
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
        let t = o
            .start_one(101, MAX_THREADS - 1, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert_eq!(o.counts(), (1, 0, 1));
        assert_eq!(o.start_one(102, MAX_THREADS - 1, |_| panic!()), Ok(None));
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
                MAX_THREADS - 2,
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
                MAX_THREADS - 2,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Unknown,
                    completed_ns: 102
                }
            ),
            Ok(Some(State::Unknown))
        );
        assert_eq!(
            o.service_one(103, MAX_THREADS - 2, |_| panic!(), |_| panic!()),
            Ok(None)
        );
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
        assert_eq!(
            o.service_one(106, MAX_THREADS - 2, |_| panic!(), |_| panic!()),
            Ok(None)
        );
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
                MAX_THREADS - 2,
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
                MAX_THREADS - 2,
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
