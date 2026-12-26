//! F02 park/wake, placement and unique result commit. SchedulerWaits
//! serializes wait intents with real worker eligibility. The explicit
//! agent_graph_v040 CPU path consumes the result CAS after CPU settlement.
//! Placement remains a standalone candidate calculation.
//!
//! # Modelled invariants
//!
//! ## Park / wake (`ParkModel`)
//!
//! * A task is registered with one `TaskRef { id, generation }`. Every call
//!   rechecks the caller's authority, the task generation and, where
//!   applicable, `expected_task_gen`.
//! * `request_wait` mints a strictly newer per-task `wait_generation` and a
//!   new `park_epoch`, returning one [`ParkToken`]. A token that does not
//!   name the current live wait generation is rejected as
//!   [`ParkError::Stale`].
//! * `park_commit` is the one ordered gate for `PARK_INTENT -> PARKED` and
//!   for checking a notification latched before the gate. With no pending
//!   terminal the task becomes `Parked`; with a pending terminal the gate
//!   consumes and acknowledges it and leaves run eligibility in place.
//!   Repeating an already-committed park commit while parked only reports
//!   the same parked state (`first_commit == false`); it does not enqueue.
//! * `make_runnable` accepts a caller-supplied F04 terminal witness only when
//!   it names the current wait generation. From `Parked`, the *first*
//!   accepted notification performs the single `PARKED -> RUNNABLE` queue
//!   entry (`enqueue_count` increments once). Repeating the same terminal is
//!   a duplicate and never enqueues again. A notification that arrives while
//!   only a park intent exists is latched and consumed by `park_commit`,
//!   with no queue entry.
//! * `begin_quiesce` closes normal admission. While `Quiescing`, no token can
//!   reopen run eligibility, park, or start another wait.
//!
//! ## ComputePlacement (`compute_placement`)
//!
//! * `compute_placement` is a stateless read of borrowed candidate snapshots:
//!   it changes no eligibility, capacity, grant or queue, and returns only a
//!   candidate path id plus a reason and score. It never issues a grant.
//! * Candidates are hard-filtered on `eligible` and
//!   `capacity >= required`; among the rest it compares
//!   `ready_ns + locality_ns` and uses the lowest path id as the stable
//!   tie-break. An optional hint only breaks an equal-cost tie for ordinary
//!   tasks, and an optional threshold can only reject a minimum-cost ordinary
//!   candidate.
//! * If no feasible candidate has a trusted latency estimate, the result is
//!   the lowest path id among feasible candidates
//!   ([`PlacementReason::UnknownCostFallback`]); unknown is never treated as
//!   zero cost. If at least one trusted estimate exists, unknown-cost
//!   candidates do not compete with it.
//! * `RtStrict` requests are not placed by this ordinary candidate routine at
//!   all: threshold and hint are not consulted and the existing RT contract
//!   is left untouched ([`PlacementReason::RtStrictFixed`]).
//!
//! ## ComputeResultCommit (`ComputeResultModel`)
//!
//! * A node ticket carries `(graph, node, node_generation)`. A newer
//!   admission generation may only replace an unused node record; a record
//!   that already has a terminal, result/notification count, physical-stop
//!   or delivery fact is never overwritten (`Conflict`), so a new generation
//!   cannot erase the one winner or release its dependency a second time.
//!   After such an unused replacement the old ticket is `Stale`.
//! * `commit_result` is a single compare-and-swap on the expected node
//!   generation and expected `result_version`: the first `Success` or
//!   `Error` terminal wins once, increments the result version and publishes
//!   one dependency notification. Every later caller gets
//!   [`CommitOutcome::AlreadyTerminal`] naming the winner and cannot change
//!   the terminal, result version or notification count.
//! * `cancel_result` competes for the same terminal slot. Cancel first closes
//!   the gate and rejects result commits; a result first is returned to the
//!   late cancel and is not overwritten.
//! * `CommitValue::Unknown` is a knowledge-axis value, not a terminal: it is
//!   rejected without consuming the CAS slot and is never mapped to success.
//! * A successful terminal commit is not a physical stop or a delivery.
//!   `record_physical_stop`, `record_delivery` and the `NodeView` flags are
//!   separate facts; delivery requires a committed terminal and none of them
//!   changes the terminal or dependency-notification count.
//!
//! # Not modelled (remaining gaps)
//!
//! Callers serialize operations and authenticate terminal witnesses.
//! SchedulerWaits consumes an external wait generation while standalone
//! ParkModel tests can mint a local generation. Placement candidates are
//! synthetic: no F01 qualification, F13 right, F12 budget or F08 capability is
//! checked and no capacity is reserved; thresholds/hints are model inputs,
//! not frozen deployment parameters. Result commit does not check graph
//! publication, an F03 sealed output proof, immutable input versions,
//! attempt generation, STREAM selection/close/final_seq, F04 delivery ACK,
//! F08 device completion, or a real physical-stop proof. `admit_node` is a
//! local node ticket, not `GraphAdmit`; F12/F13/F04/F09/F08 integration is
//! absent. All bounds are host-model storage limits only.

mod retained_batch;
mod scheduler_waits;
pub use retained_batch::{RetainedWakeBatch, quiesce_worker};
pub use scheduler_waits::SchedulerWaits;

/// Version of this source-level candidate model.
pub const COMPUTE_RESULT_MODEL_VERSION: u16 = 1;

/// Host-model fixed storage bounds. These are not deployment parameters.
pub const MAX_PARK_TASKS: usize = 8;
pub const MAX_PLACEMENT_CANDIDATES: usize = 8;
pub const MAX_RESULT_NODES: usize = 8;

/// Caller-supplied protected authority. The real F13 gate would derive and
/// authenticate this; this host model only compares the fields with the
/// registered record. `auth_generation` is part of the comparison: an old
/// authority cannot use a later record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Caller {
    pub principal: u64,
    pub auth_generation: u64,
}

impl Caller {
    pub const fn is_valid(self) -> bool {
        self.principal != 0 && self.auth_generation != 0
    }
}

// ---------------------------------------------------------------------------
// Wait / park / wake
// ---------------------------------------------------------------------------

/// Task handle. Its generation is checked before every task operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskRef {
    pub id: u64,
    pub generation: u64,
}

/// The F04 wait identity plus the wait generation F02 checks. In this host
/// model the generation is minted by [`ParkModel::request_wait`]; a later
/// F04 integration must instead consume the protected WaitRecord field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitRef {
    pub wait_ref: u64,
    pub wait_generation: u64,
}

/// The F02 WaitParkToken shape: one task, one wait generation and the park
/// gate epoch. It is a value witness checked against the record, not a
/// capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkToken {
    pub task: TaskRef,
    pub wait: WaitRef,
    pub park_epoch: u64,
}

/// Caller-supplied F04 terminal identity: the wait it terminates and the
/// terminal generation. This model checks only its shape and wait tuple; it
/// cannot authenticate that F04 really chose the terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalRef {
    pub wait: WaitRef,
    pub terminal_generation: u64,
}

/// The run-eligibility value exposed by the two interfaces. `Runnable` means
/// the task holds normal run eligibility (including a still-running task
/// with a park intent not yet ordered through its gate).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Eligibility {
    Runnable,
    Parked,
    Quiescing,
}

/// The minimal F02 run-state slice from the A02 wait handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkState {
    Running,
    ParkIntent,
    Parked,
    Runnable,
    Quiescing,
}

impl ParkState {
    pub const fn eligibility(self) -> Eligibility {
        match self {
            Self::Parked => Eligibility::Parked,
            Self::Quiescing => Eligibility::Quiescing,
            Self::Running | Self::ParkIntent | Self::Runnable => Eligibility::Runnable,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeOutcome {
    /// The first accepted notification, from `Parked`, performed one queue
    /// entry and restored run eligibility.
    Enqueued,
    /// A terminal arrived before the park gate; the gate still has to consume
    /// it. No queue entry exists.
    Latched,
    /// The same terminal was seen again; eligibility is unchanged and no
    /// queue entry exists.
    Duplicate,
    /// Normal re-entry was refused because the task is `Quiescing`.
    Quiescing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MakeRunnableResult {
    pub eligibility: Eligibility,
    pub outcome: WakeOutcome,
    pub notification_ack: Option<TerminalRef>,
    pub enqueued: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkCommitResult {
    pub eligibility: Eligibility,
    pub notification_ack: Option<TerminalRef>,
    /// True only for the gate that actually moved `ParkIntent` to `Parked`
    /// or consumed a latched terminal. A repeated commit while `Parked`
    /// reports the same eligibility with `false`.
    pub first_commit: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkError {
    /// A zero id/generation/epoch or malformed input.
    Invalid,
    /// The caller's principal/auth generation does not own the task.
    Denied,
    NotFound,
    Capacity,
    /// The task generation, wait generation, park epoch or ticket is no
    /// longer the current one.
    Stale,
    /// The task is not in a state where this operation is meaningful.
    InvalidState,
    /// `Quiescing` closes normal admission; a new wait is refused.
    Quiescing,
    /// Two different terminal witnesses were offered for one wait.
    TerminalConflict,
    GenerationExhausted,
}

#[derive(Clone, Copy, Debug)]
struct ParkTaskRecord {
    task: TaskRef,
    owner: Caller,
    state: ParkState,
    wait_generation: u64,
    current_wait: Option<WaitRef>,
    current_park_epoch: u64,
    pending_terminal: Option<TerminalRef>,
    wake_terminal: Option<TerminalRef>,
    enqueue_count: u32,
    park_commit_count: u32,
}

/// Host-model view of a park/wake task. All fields are model facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkTaskView {
    pub task: TaskRef,
    pub state: ParkState,
    pub eligibility: Eligibility,
    pub wait_generation: u64,
    pub current_wait: Option<WaitRef>,
    pub pending_terminal: Option<TerminalRef>,
    pub wake_terminal: Option<TerminalRef>,
    pub enqueue_count: u32,
    pub park_commit_count: u32,
}

/// Fixed-storage pure candidate model for the F02 wait / park / wake slice.
pub struct ParkModel {
    tasks: [Option<ParkTaskRecord>; MAX_PARK_TASKS],
    next_park_epoch: u64,
}

impl Default for ParkModel {
    fn default() -> Self {
        Self::new()
    }
}

impl ParkModel {
    pub const fn new() -> Self {
        Self {
            tasks: [None; MAX_PARK_TASKS],
            next_park_epoch: 0,
        }
    }

    fn task_index(&self, actor: Caller, task: TaskRef) -> Result<usize, ParkError> {
        if !actor.is_valid() || task.id == 0 || task.generation == 0 {
            return Err(ParkError::Invalid);
        }
        let index = self
            .tasks
            .iter()
            .position(|slot| slot.is_some_and(|r| r.task.id == task.id))
            .ok_or(ParkError::NotFound)?;
        let Some(record) = self.tasks[index] else {
            return Err(ParkError::NotFound);
        };
        if record.owner != actor {
            return Err(ParkError::Denied);
        }
        if record.task.generation != task.generation {
            return Err(ParkError::Stale);
        }
        Ok(index)
    }

    /// Register one task generation in the bounded host table. Exact retry
    /// is idempotent; another owner or another generation is refused.
    pub fn register_task(&mut self, actor: Caller, task: TaskRef) -> Result<(), ParkError> {
        if !actor.is_valid() || task.id == 0 || task.generation == 0 {
            return Err(ParkError::Invalid);
        }
        // Native task ids are opaque and need not fit in the slot count.
        if let Some(existing) = self.tasks.iter().flatten().find(|r| r.task.id == task.id) {
            if existing.owner != actor {
                return Err(ParkError::Denied);
            }
            if existing.task == task {
                return Ok(());
            }
            return Err(ParkError::Stale);
        }
        let index = self
            .tasks
            .iter()
            .position(Option::is_none)
            .ok_or(ParkError::Capacity)?;
        self.tasks[index] = Some(ParkTaskRecord {
            task,
            owner: actor,
            state: ParkState::Running,
            wait_generation: 0,
            current_wait: None,
            current_park_epoch: 0,
            pending_terminal: None,
            wake_terminal: None,
            enqueue_count: 0,
            park_commit_count: 0,
        });
        Ok(())
    }

    /// Enrol a wait (the F04.WaitEnroll side) and establish the F02 park
    /// intent. Mints the next per-task wait generation and park epoch for a
    /// fresh [`ParkToken`]. A task that is already waiting cannot enrol a
    /// second wait; `Quiescing` never reopens.
    pub fn request_wait(
        &mut self,
        actor: Caller,
        task: TaskRef,
        wait_ref: u64,
    ) -> Result<ParkToken, ParkError> {
        self.begin_wait(actor, task, wait_ref, None)
    }

    fn begin_wait(
        &mut self,
        actor: Caller,
        task: TaskRef,
        wait_ref: u64,
        external_generation: Option<u64>,
    ) -> Result<ParkToken, ParkError> {
        if wait_ref == 0 {
            return Err(ParkError::Invalid);
        }
        let index = self.task_index(actor, task)?;
        let Some(record) = self.tasks[index].as_mut() else {
            return Err(ParkError::NotFound);
        };
        match record.state {
            ParkState::Quiescing => return Err(ParkError::Quiescing),
            ParkState::ParkIntent | ParkState::Parked => return Err(ParkError::InvalidState),
            ParkState::Running | ParkState::Runnable => {}
        }
        let wait_generation = match external_generation {
            Some(generation) if generation > record.wait_generation => generation,
            Some(_) => return Err(ParkError::Stale),
            None => record
                .wait_generation
                .checked_add(1)
                .ok_or(ParkError::GenerationExhausted)?,
        };
        let park_epoch = self
            .next_park_epoch
            .checked_add(1)
            .ok_or(ParkError::GenerationExhausted)?;
        let wait = WaitRef {
            wait_ref,
            wait_generation,
        };
        record.wait_generation = wait_generation;
        record.current_wait = Some(wait);
        record.current_park_epoch = park_epoch;
        record.pending_terminal = None;
        record.wake_terminal = None;
        record.state = ParkState::ParkIntent;
        self.next_park_epoch = park_epoch;
        Ok(ParkToken {
            task,
            wait,
            park_epoch,
        })
    }

    /// The one ordered park gate. With no latched notification this moves
    /// `ParkIntent -> Parked`; with one it consumes and acknowledges it and
    /// leaves the task runnable. It never enqueues and never makes a quiescing
    /// task runnable.
    pub fn park_commit(
        &mut self,
        actor: Caller,
        token: ParkToken,
        expected_task_gen: u64,
    ) -> Result<ParkCommitResult, ParkError> {
        if !actor.is_valid()
            || token.task.generation == 0
            || expected_task_gen == 0
            || token.wait.wait_ref == 0
            || token.wait.wait_generation == 0
            || token.park_epoch == 0
        {
            return Err(ParkError::Invalid);
        }
        if expected_task_gen != token.task.generation {
            return Err(ParkError::Stale);
        }
        let index = self.task_index(actor, token.task)?;
        let Some(record) = self.tasks[index].as_mut() else {
            return Err(ParkError::NotFound);
        };
        if record.current_wait != Some(token.wait) || record.current_park_epoch != token.park_epoch
        {
            return Err(ParkError::Stale);
        }
        match record.state {
            ParkState::Quiescing => Ok(ParkCommitResult {
                eligibility: Eligibility::Quiescing,
                notification_ack: None,
                first_commit: false,
            }),
            ParkState::ParkIntent => {
                record.park_commit_count = record
                    .park_commit_count
                    .checked_add(1)
                    .ok_or(ParkError::GenerationExhausted)?;
                if let Some(terminal) = record.pending_terminal.take() {
                    record.state = ParkState::Runnable;
                    record.wake_terminal = Some(terminal);
                    Ok(ParkCommitResult {
                        eligibility: Eligibility::Runnable,
                        notification_ack: Some(terminal),
                        first_commit: true,
                    })
                } else {
                    record.state = ParkState::Parked;
                    Ok(ParkCommitResult {
                        eligibility: Eligibility::Parked,
                        notification_ack: None,
                        first_commit: true,
                    })
                }
            }
            ParkState::Parked => Ok(ParkCommitResult {
                eligibility: Eligibility::Parked,
                notification_ack: None,
                first_commit: false,
            }),
            ParkState::Running | ParkState::Runnable => Err(ParkError::Stale),
        }
    }

    /// Apply an F04 terminal notification through the F02 qualification gate.
    /// Only the current wait generation is accepted. There is at most one
    /// `PARKED -> RUNNABLE` queue entry per wait generation; every repeated
    /// notification is deduplicated. `Quiescing` refuses normal re-entry.
    pub fn make_runnable(
        &mut self,
        actor: Caller,
        token: ParkToken,
        terminal: TerminalRef,
    ) -> Result<MakeRunnableResult, ParkError> {
        if !actor.is_valid()
            || token.task.generation == 0
            || token.wait.wait_ref == 0
            || token.wait.wait_generation == 0
            || token.park_epoch == 0
            || terminal.terminal_generation == 0
            || terminal.wait != token.wait
        {
            return Err(ParkError::Invalid);
        }
        let index = self.task_index(actor, token.task)?;
        let Some(record) = self.tasks[index].as_mut() else {
            return Err(ParkError::NotFound);
        };
        if record.current_wait != Some(token.wait) || record.current_park_epoch != token.park_epoch
        {
            return Err(ParkError::Stale);
        }
        match record.state {
            ParkState::Quiescing => Ok(MakeRunnableResult {
                eligibility: Eligibility::Quiescing,
                outcome: WakeOutcome::Quiescing,
                notification_ack: None,
                enqueued: false,
            }),
            ParkState::ParkIntent => match record.pending_terminal {
                None => {
                    record.pending_terminal = Some(terminal);
                    Ok(MakeRunnableResult {
                        eligibility: Eligibility::Runnable,
                        outcome: WakeOutcome::Latched,
                        notification_ack: Some(terminal),
                        enqueued: false,
                    })
                }
                Some(existing) if existing == terminal => Ok(MakeRunnableResult {
                    eligibility: Eligibility::Runnable,
                    outcome: WakeOutcome::Duplicate,
                    notification_ack: Some(terminal),
                    enqueued: false,
                }),
                Some(_) => Err(ParkError::TerminalConflict),
            },
            ParkState::Parked => {
                record.enqueue_count = record
                    .enqueue_count
                    .checked_add(1)
                    .ok_or(ParkError::GenerationExhausted)?;
                record.state = ParkState::Runnable;
                record.wake_terminal = Some(terminal);
                Ok(MakeRunnableResult {
                    eligibility: Eligibility::Runnable,
                    outcome: WakeOutcome::Enqueued,
                    notification_ack: Some(terminal),
                    enqueued: true,
                })
            }
            ParkState::Runnable => match record.wake_terminal {
                Some(existing) if existing == terminal => Ok(MakeRunnableResult {
                    eligibility: Eligibility::Runnable,
                    outcome: WakeOutcome::Duplicate,
                    notification_ack: Some(terminal),
                    enqueued: false,
                }),
                Some(_) => Err(ParkError::TerminalConflict),
                None => Err(ParkError::Stale),
            },
            ParkState::Running => Err(ParkError::Stale),
        }
    }

    /// Close normal admission for this task generation. This is not a proof
    /// that the task has stopped: it only refuses normal re-entry and new
    /// waits. A pending terminal is left for supervision, not enqueued.
    pub fn begin_quiesce(&mut self, actor: Caller, task: TaskRef) -> Result<(), ParkError> {
        let index = self.task_index(actor, task)?;
        let Some(record) = self.tasks[index].as_mut() else {
            return Err(ParkError::NotFound);
        };
        record.state = ParkState::Quiescing;
        Ok(())
    }

    pub fn task_view(&self, actor: Caller, task: TaskRef) -> Result<ParkTaskView, ParkError> {
        let index = self.task_index(actor, task)?;
        let Some(record) = self.tasks[index] else {
            return Err(ParkError::NotFound);
        };
        Ok(ParkTaskView {
            task: record.task,
            state: record.state,
            eligibility: record.state.eligibility(),
            wait_generation: record.wait_generation,
            current_wait: record.current_wait,
            pending_terminal: record.pending_terminal,
            wake_terminal: record.wake_terminal,
            enqueue_count: record.enqueue_count,
            park_commit_count: record.park_commit_count,
        })
    }
}

// ---------------------------------------------------------------------------
// ComputePlacement
// ---------------------------------------------------------------------------

/// Task class as far as this ordinary candidate routine is concerned.
/// `RtStrict` is preserved untouched by this routine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementClass {
    General,
    RtStrict,
}

/// Read-only candidate snapshot. `eligible` is the current hard eligibility
/// fact; `capacity`/`required` are an approximate capacity check, not a
/// reservation; `locality_ns` is a cost, not a placement; `ready_ns == None`
/// means no trusted latency estimate (it is never zero).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlacementCandidate {
    pub path: u64,
    pub eligible: bool,
    pub capacity: u64,
    pub required: u64,
    pub locality_ns: u64,
    pub ready_ns: Option<u64>,
}

/// Read-only placement query. The threshold and hint are ordinary-policy
/// inputs only: this function never grants anything and does not touch the
/// caller's eligibility or capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlacementRequest<'a> {
    pub job: u64,
    pub class: PlacementClass,
    pub threshold_ns: Option<u64>,
    pub hint_path: Option<u64>,
    pub candidates: &'a [PlacementCandidate],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementReason {
    /// The lowest-cost eligible candidate with a trusted estimate.
    Selected,
    /// No feasible candidate had a trusted estimate: the static lowest path
    /// id in this model's legal order was returned.
    UnknownCostFallback,
    /// The lowest trusted cost is above the normal-task threshold.
    ThresholdExceeded,
    /// No candidate passed eligibility and capacity filtering.
    NoEligibleCandidate,
    /// `RtStrict` keeps its frozen RT placement rule. This ordinary candidate
    /// routine abstains and did not consult threshold or hint.
    RtStrictFixed,
    /// Zero job, too many candidates, zero path or duplicate path id.
    InvalidRequest,
}

/// A candidate path (or none) plus why. There is deliberately no grant,
/// reservation or eligibility-mutation field here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlacementResult {
    pub candidate: Option<u64>,
    pub reason: PlacementReason,
    pub examined: usize,
    pub total_ns: Option<u64>,
}

/// Stateless, read-only ComputePlacement candidate routine. Returns only a
/// candidate path / reason / score. It does not issue a grant, reserve
/// capacity, change real eligibility, or mutate any input.
pub fn compute_placement(request: &PlacementRequest<'_>) -> PlacementResult {
    let invalid = PlacementResult {
        candidate: None,
        reason: PlacementReason::InvalidRequest,
        examined: 0,
        total_ns: None,
    };
    if request.job == 0 || request.candidates.len() > MAX_PLACEMENT_CANDIDATES {
        return invalid;
    }
    let mut i = 0;
    while i < request.candidates.len() {
        if request.candidates[i].path == 0 {
            return invalid;
        }
        let mut j = 0;
        while j < i {
            if request.candidates[j].path == request.candidates[i].path {
                return invalid;
            }
            j += 1;
        }
        i += 1;
    }

    let examined = request.candidates.len();
    if request.class == PlacementClass::RtStrict {
        // Do not consult threshold or hint for RT. The frozen RT contract is
        // not rewritten by this ordinary placement routine.
        return PlacementResult {
            candidate: None,
            reason: PlacementReason::RtStrictFixed,
            examined,
            total_ns: None,
        };
    }

    let mut feasible = [false; MAX_PLACEMENT_CANDIDATES];
    let mut any = false;
    i = 0;
    while i < examined {
        let candidate = &request.candidates[i];
        feasible[i] = candidate.eligible && candidate.capacity >= candidate.required;
        any = any || feasible[i];
        i += 1;
    }
    if !any {
        return PlacementResult {
            candidate: None,
            reason: PlacementReason::NoEligibleCandidate,
            examined,
            total_ns: None,
        };
    }

    let mut best: Option<usize> = None;
    let mut best_total = 0u64;
    i = 0;
    while i < examined {
        if feasible[i] {
            if let Some(ready_ns) = request.candidates[i].ready_ns {
                let total = ready_ns.saturating_add(request.candidates[i].locality_ns);
                let better = match best {
                    None => true,
                    Some(current) => {
                        total < best_total
                            || (total == best_total
                                && request.candidates[i].path < request.candidates[current].path)
                    }
                };
                if better {
                    best = Some(i);
                    best_total = total;
                }
            }
        }
        i += 1;
    }

    if let Some(mut chosen) = best {
        // A hint is only a tie-break among equal-cost feasible candidates.
        if let Some(hint) = request.hint_path {
            let mut k = 0;
            while k < examined {
                if feasible[k] && request.candidates[k].path == hint {
                    if let Some(ready_ns) = request.candidates[k].ready_ns {
                        if ready_ns.saturating_add(request.candidates[k].locality_ns) == best_total
                        {
                            chosen = k;
                        }
                    }
                }
                k += 1;
            }
        }
        if let Some(threshold) = request.threshold_ns {
            if best_total > threshold {
                return PlacementResult {
                    candidate: None,
                    reason: PlacementReason::ThresholdExceeded,
                    examined,
                    total_ns: Some(best_total),
                };
            }
        }
        return PlacementResult {
            candidate: Some(request.candidates[chosen].path),
            reason: PlacementReason::Selected,
            examined,
            total_ns: Some(best_total),
        };
    }

    // No feasible candidate has a trusted cost. Do not treat unknown as zero:
    // use the fixed stable path order instead and do not let threshold/hint
    // invent a cost.
    let mut fallback: Option<usize> = None;
    i = 0;
    while i < examined {
        if feasible[i] {
            let better = match fallback {
                None => true,
                Some(current) => request.candidates[i].path < request.candidates[current].path,
            };
            if better {
                fallback = Some(i);
            }
        }
        i += 1;
    }
    if let Some(chosen) = fallback {
        PlacementResult {
            candidate: Some(request.candidates[chosen].path),
            reason: PlacementReason::UnknownCostFallback,
            examined,
            total_ns: None,
        }
    } else {
        PlacementResult {
            candidate: None,
            reason: PlacementReason::NoEligibleCandidate,
            examined,
            total_ns: None,
        }
    }
}

// ---------------------------------------------------------------------------
// ComputeResultCommit
// ---------------------------------------------------------------------------

/// Logical node identity. The graph id and node id are both required.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeRef {
    pub graph: u64,
    pub node: u64,
}

/// Node admission ticket from this host model. The node generation is the
/// caller's expected node generation for the result CAS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeTicket {
    pub node: NodeRef,
    pub node_generation: u64,
}

/// The one logical terminal chosen in the F02 gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalKind {
    Success,
    Error,
    Cancelled,
}

/// A result-commit value. `Unknown` is a knowledge value, not a terminal and
/// is not success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitValue {
    Success,
    Error,
    Unknown,
}

/// A single CAS decision. `AlreadyTerminal` is the winner that was already
/// installed; it does not change any field of that winner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    Committed {
        terminal: TerminalKind,
        result_version: u64,
    },
    AlreadyTerminal {
        terminal: TerminalKind,
        result_version: u64,
    },
}

impl CommitOutcome {
    pub const fn committed(self) -> bool {
        matches!(self, Self::Committed { .. })
    }

    pub const fn terminal(self) -> TerminalKind {
        match self {
            Self::Committed { terminal, .. } | Self::AlreadyTerminal { terminal, .. } => terminal,
        }
    }

    pub const fn result_version(self) -> u64 {
        match self {
            Self::Committed { result_version, .. }
            | Self::AlreadyTerminal { result_version, .. } => result_version,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComputeResultError {
    Invalid,
    Denied,
    NotFound,
    Capacity,
    /// The node ticket names an older node generation.
    Stale,
    /// `CommitValue::Unknown` cannot be committed as a terminal.
    UnknownNotTerminal,
    /// The expected result version is not the current empty-slot version.
    ResultVersionStale,
    /// Delivery requires a committed terminal.
    DeliveryBeforeTerminal,
    GenerationExhausted,
    /// A newer node generation may not overwrite a node that already has a
    /// committed terminal or any result/stop/delivery fact.
    Conflict,
}

#[derive(Clone, Copy, Debug)]
struct ComputeNodeRecord {
    node: NodeRef,
    owner: Caller,
    node_generation: u64,
    terminal: Option<TerminalKind>,
    result_version: u64,
    dependency_notifications: u32,
    physical_stop: bool,
    delivered: bool,
}

/// Host-model view of one result node. The terminal, physical-stop and
/// delivery facts are separate fields, not a single linear state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeView {
    pub node: NodeRef,
    pub node_generation: u64,
    pub terminal: Option<TerminalKind>,
    pub result_version: u64,
    pub dependency_notifications: u32,
    pub physical_stop: bool,
    pub delivered: bool,
}

/// Fixed-storage pure candidate model for one F02 ComputeResultCommit slot
/// per node. This is not a graph scheduler or a device completion owner.
pub struct ComputeResultModel {
    nodes: [Option<ComputeNodeRecord>; MAX_RESULT_NODES],
}

impl Default for ComputeResultModel {
    fn default() -> Self {
        Self::new()
    }
}

impl ComputeResultModel {
    pub const fn new() -> Self {
        Self {
            nodes: [None; MAX_RESULT_NODES],
        }
    }

    /// Admit (or re-admit at a newer generation) a local node ticket. This is
    /// a host-model admission, not `GraphAdmit`: it checks the ticket tuple
    /// and owner only. A newer generation may replace an *unused* record and
    /// makes the previous generation's ticket stale. Once a terminal or any
    /// result/stop/delivery fact exists, a newer generation is `Conflict`:
    /// the one winner and its single dependency notification are immutable.
    pub fn admit_node(
        &mut self,
        actor: Caller,
        node: NodeRef,
        node_generation: u64,
    ) -> Result<NodeTicket, ComputeResultError> {
        if !actor.is_valid() || node.graph == 0 || node.node == 0 || node_generation == 0 {
            return Err(ComputeResultError::Invalid);
        }
        let mut index = 0;
        let mut free: Option<usize> = None;
        while index < MAX_RESULT_NODES {
            if let Some(record) = self.nodes[index] {
                if record.node == node {
                    if record.owner != actor {
                        return Err(ComputeResultError::Denied);
                    }
                    if node_generation < record.node_generation {
                        return Err(ComputeResultError::Stale);
                    }
                    if node_generation == record.node_generation {
                        return Ok(NodeTicket {
                            node,
                            node_generation,
                        });
                    }
                    if record.terminal.is_some()
                        || record.result_version != 0
                        || record.dependency_notifications != 0
                        || record.physical_stop
                        || record.delivered
                    {
                        return Err(ComputeResultError::Conflict);
                    }
                    self.nodes[index] = Some(ComputeNodeRecord {
                        node,
                        owner: actor,
                        node_generation,
                        terminal: None,
                        result_version: 0,
                        dependency_notifications: 0,
                        physical_stop: false,
                        delivered: false,
                    });
                    return Ok(NodeTicket {
                        node,
                        node_generation,
                    });
                }
            } else if free.is_none() {
                free = Some(index);
            }
            index += 1;
        }
        let Some(slot) = free else {
            return Err(ComputeResultError::Capacity);
        };
        self.nodes[slot] = Some(ComputeNodeRecord {
            node,
            owner: actor,
            node_generation,
            terminal: None,
            result_version: 0,
            dependency_notifications: 0,
            physical_stop: false,
            delivered: false,
        });
        Ok(NodeTicket {
            node,
            node_generation,
        })
    }

    fn checked_index(
        &self,
        actor: Caller,
        ticket: NodeTicket,
    ) -> Result<usize, ComputeResultError> {
        if !actor.is_valid()
            || ticket.node.graph == 0
            || ticket.node.node == 0
            || ticket.node_generation == 0
        {
            return Err(ComputeResultError::Invalid);
        }
        let mut index = 0;
        while index < MAX_RESULT_NODES {
            if let Some(record) = self.nodes[index] {
                if record.node == ticket.node {
                    if record.owner != actor {
                        return Err(ComputeResultError::Denied);
                    }
                    if record.node_generation != ticket.node_generation {
                        return Err(ComputeResultError::Stale);
                    }
                    return Ok(index);
                }
            }
            index += 1;
        }
        Err(ComputeResultError::NotFound)
    }

    /// One compare-and-swap result commit for a node. The CAS tuple is the
    /// node ticket's node generation plus `expected_result_version`.
    ///
    /// The first `Success` or `Error` terminal wins exactly once and
    /// increments the result version and dependency-notification count.
    /// Later commits (including a duplicate at an old version) return
    /// `AlreadyTerminal` and leave the winner untouched. `Unknown` is not a
    /// terminal and consumes no slot. A `Cancelled` terminal installed by
    /// [`Self::cancel_result`] rejects this commit the same way.
    pub fn commit_result(
        &mut self,
        actor: Caller,
        ticket: NodeTicket,
        expected_result_version: u64,
        value: CommitValue,
    ) -> Result<CommitOutcome, ComputeResultError> {
        let index = self.checked_index(actor, ticket)?;
        let Some(record) = self.nodes[index].as_mut() else {
            return Err(ComputeResultError::NotFound);
        };
        let terminal = match value {
            CommitValue::Success => TerminalKind::Success,
            CommitValue::Error => TerminalKind::Error,
            CommitValue::Unknown => return Err(ComputeResultError::UnknownNotTerminal),
        };
        if let Some(terminal) = record.terminal {
            return Ok(CommitOutcome::AlreadyTerminal {
                terminal,
                result_version: record.result_version,
            });
        }
        if expected_result_version != record.result_version {
            return Err(ComputeResultError::ResultVersionStale);
        }
        let result_version = record
            .result_version
            .checked_add(1)
            .ok_or(ComputeResultError::GenerationExhausted)?;
        let dependency_notifications = record
            .dependency_notifications
            .checked_add(1)
            .ok_or(ComputeResultError::GenerationExhausted)?;
        record.terminal = Some(terminal);
        record.result_version = result_version;
        record.dependency_notifications = dependency_notifications;
        Ok(CommitOutcome::Committed {
            terminal,
            result_version,
        })
    }

    /// Compete for the same single terminal slot with a cancellation. Cancel
    /// first closes the result gate; a result committed first is returned to
    /// the late cancel and is not overwritten.
    pub fn cancel_result(
        &mut self,
        actor: Caller,
        ticket: NodeTicket,
        expected_result_version: u64,
    ) -> Result<CommitOutcome, ComputeResultError> {
        let index = self.checked_index(actor, ticket)?;
        let Some(record) = self.nodes[index].as_mut() else {
            return Err(ComputeResultError::NotFound);
        };
        if let Some(terminal) = record.terminal {
            return Ok(CommitOutcome::AlreadyTerminal {
                terminal,
                result_version: record.result_version,
            });
        }
        if expected_result_version != record.result_version {
            return Err(ComputeResultError::ResultVersionStale);
        }
        let result_version = record
            .result_version
            .checked_add(1)
            .ok_or(ComputeResultError::GenerationExhausted)?;
        let dependency_notifications = record
            .dependency_notifications
            .checked_add(1)
            .ok_or(ComputeResultError::GenerationExhausted)?;
        record.terminal = Some(TerminalKind::Cancelled);
        record.result_version = result_version;
        record.dependency_notifications = dependency_notifications;
        Ok(CommitOutcome::Committed {
            terminal: TerminalKind::Cancelled,
            result_version,
        })
    }

    /// Record a physical-stop fact independently from the logical terminal.
    /// It may arrive before or after a commit and never chooses or changes a
    /// terminal; this model has no proof of an actual stop.
    pub fn record_physical_stop(
        &mut self,
        actor: Caller,
        ticket: NodeTicket,
    ) -> Result<(), ComputeResultError> {
        let index = self.checked_index(actor, ticket)?;
        let Some(record) = self.nodes[index].as_mut() else {
            return Err(ComputeResultError::NotFound);
        };
        record.physical_stop = true;
        Ok(())
    }

    /// Record a result-delivery fact separately from the logical terminal.
    /// F04 delivers a committed version, so an open node cannot be marked
    /// delivered here. Delivery does not install or change the terminal.
    pub fn record_delivery(
        &mut self,
        actor: Caller,
        ticket: NodeTicket,
    ) -> Result<(), ComputeResultError> {
        let index = self.checked_index(actor, ticket)?;
        let Some(record) = self.nodes[index].as_mut() else {
            return Err(ComputeResultError::NotFound);
        };
        if record.terminal.is_none() {
            return Err(ComputeResultError::DeliveryBeforeTerminal);
        }
        record.delivered = true;
        Ok(())
    }

    pub fn node_view(
        &self,
        actor: Caller,
        ticket: NodeTicket,
    ) -> Result<NodeView, ComputeResultError> {
        let index = self.checked_index(actor, ticket)?;
        let Some(record) = self.nodes[index] else {
            return Err(ComputeResultError::NotFound);
        };
        Ok(NodeView {
            node: record.node,
            node_generation: record.node_generation,
            terminal: record.terminal,
            result_version: record.result_version,
            dependency_notifications: record.dependency_notifications,
            physical_stop: record.physical_stop,
            delivered: record.delivered,
        })
    }
}
