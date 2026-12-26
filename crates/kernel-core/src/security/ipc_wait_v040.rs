//! Candidate-only F04 single-wait / completion pure model (R7.10).
//!
//! This is an unlinked, sequential state-machine model of the four logical
//! interfaces in `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md` (26-29) and
//! the A02 wait contract in `17_Common_Contracts.md` (24-39):
//!
//! * [`WaitModel::enroll`] - F04.WaitEnroll: `(wait_ref, endpoint_generation,
//!   expected_completion_seq, absolute_deadline)` returns an enrolled wait or
//!   an already selected terminal. A prior sticky completion fact is returned
//!   directly, so a completion published before registration is not lost.
//! * [`WaitModel::poll`] - F04.CompletionPoll: bounded page of already
//!   published completion facts plus the caller cursor. Empty is not success.
//! * [`WaitModel::cancel`] - F04.CancelWait: the unique wait terminal already
//!   chosen by a committed completion is never overwritten. A cancel that
//!   loses the race returns that terminal; otherwise it selects Cancelled.
//! * [`WaitModel::acknowledge`] - F04.ResultAck: idempotent transport-level
//!   acknowledgement flag, separate from the immutable completion fact.
//! * [`WaitModel::retire_acked_completion`] - per-completion retirement after
//!   that acknowledgement: removes the ACKed fact and its terminal waits,
//!   frees their bounded slots, and advances the retired watermark so the
//!   old sequence and wait key/generation replay are Stale.
//!
//! A terminal reason ends exactly one wait generation. In particular
//! `TimedOut` (and `Cancelled`) never deletes or claims the endpoint's
//! completion sequence/fact: a later `complete` still records its sticky fact,
//! `poll` still returns it, and a new wait for the same sequence can claim it.
//! A new wait is either a new `wait_ref` or the same `wait_ref` with a new
//! absolute deadline; it gets a fresh `wait_generation` and the old
//! generation is Stale. Until its completion is retired, an exact replay of
//! the terminal request keeps returning that terminal generation.
//!
//! There is no production caller: no syscall/ABI registration, no
//! `ipc_receive_v3` recv_seq/credit integration, no task/scheduler park, no
//! timer, no protected object or lock, no notification latch, no atomic or
//! memory-order protocol, and no admitted Profile capacity. The caller must
//! serialize every transition in the real F04 gate; these sequential race
//! orders do not prove a concurrent protocol. The design stays Proposed and
//! runtime NOT_RUN. All state is bounded by `WAITS` and `COMPLETIONS` and no
//! allocation is used.
use crate::control_plane::control_rpc_v1::Error;

/// Schema version of this source-level pure model (not a wire schema).
pub const WAIT_MODEL_VERSION: u16 = 1;

/// Maximum facts returned by one [`WaitModel::poll`] page.
pub const COMPLETION_POLL_MAX: usize = 8;

/// The single terminal selected for one wait generation. Business outcome,
/// physical stop and delivery acknowledgement are separate facts. `TimedOut`
/// and `Cancelled` close only that generation: neither consumes nor claims
/// the completion sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalReason {
    Completed,
    TimedOut,
    Cancelled,
}

/// A wait record is either enrolled, or has one immutable terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitState {
    Enrolled,
    Terminal(TerminalReason),
}

impl WaitState {
    pub const fn terminal_reason(self) -> Option<TerminalReason> {
        match self {
            Self::Enrolled => None,
            Self::Terminal(reason) => Some(reason),
        }
    }

    pub const fn is_terminal(self) -> bool {
        self.terminal_reason().is_some()
    }
}

/// Original delivery identity: the completed endpoint generation and the
/// completion sequence. It is not a physical-stop or business-receipt token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryRef {
    pub endpoint_generation: u64,
    pub completion_seq: u64,
}

/// One bounded wait record. `wait_generation` is minted strictly increasing
/// when a record is installed, so a stale CancelWait cannot reach a newer
/// record that reuses the same `wait_ref` after [`WaitModel::retire_wait`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitRecord {
    pub wait_ref: u64,
    pub endpoint_generation: u64,
    pub expected_completion_seq: u64,
    pub absolute_deadline: u64,
    pub wait_generation: u64,
    pub state: WaitState,
    pub delivery: Option<DeliveryRef>,
}

/// One sticky completion fact. `outcome` is an opaque professional-owner
/// token: this model assigns it no semantics. `order` is the global
/// publication order used by the poll cursor. `released_wait` names the one
/// wait generation this fact has already made terminal; a fact can never
/// release a second wait. `acked` is only the transport acknowledgement flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    pub endpoint_generation: u64,
    pub completion_seq: u64,
    pub outcome: u64,
    pub order: u64,
    pub acked: bool,
    pub released_wait: Option<u64>,
}

/// Input to [`WaitModel::enroll`]. The requester cannot self-report a
/// completion sequence: this is its protected expectation, checked against
/// the owner-published fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitEnrollRequest {
    pub wait_ref: u64,
    pub endpoint_generation: u64,
    pub expected_completion_seq: u64,
    pub absolute_deadline: u64,
}

/// Immediate result of WaitEnroll: enrolled, or a terminal already selected
/// from a sticky completion/expired original deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitEnrollResult {
    Enrolled {
        wait_generation: u64,
    },
    Terminal {
        wait_generation: u64,
        reason: TerminalReason,
    },
}

impl WaitEnrollResult {
    pub const fn wait_generation(self) -> u64 {
        match self {
            Self::Enrolled { wait_generation }
            | Self::Terminal {
                wait_generation, ..
            } => wait_generation,
        }
    }

    pub const fn terminal_reason(self) -> Option<TerminalReason> {
        match self {
            Self::Enrolled { .. } => None,
            Self::Terminal { reason, .. } => Some(reason),
        }
    }

    pub const fn state(self) -> WaitState {
        match self.terminal_reason() {
            Some(reason) => WaitState::Terminal(reason),
            None => WaitState::Enrolled,
        }
    }
}

/// Result of a winning or losing CancelWait. `reason` is the one terminal
/// the wait generation already has; `Completed` here means completion won.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancelWaitResult {
    pub wait_generation: u64,
    pub reason: TerminalReason,
}

/// ResultAck outcome. Both variants mean the delivery identity was already
/// known; repeated acknowledgements do not change any completion truth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    Acked,
    AlreadyAcked,
}

/// Bounded CompletionPoll page. `cursor` is the last returned publication
/// order (or the input cursor when the page is empty). An empty page means
/// there is no new fact, not that any wait succeeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionPoll {
    completions: [Option<Completion>; COMPLETION_POLL_MAX],
    count: usize,
    cursor: u64,
}

impl CompletionPoll {
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    pub fn get(&self, index: usize) -> Option<&Completion> {
        if index < self.count {
            self.completions[index].as_ref()
        } else {
            None
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Completion> {
        self.completions[..self.count]
            .iter()
            .filter_map(|completion| completion.as_ref())
    }
}

/// One endpoint generation's bounded wait/completion table (pure model).
///
/// `WAITS` and `COMPLETIONS` are independent capacities. A full wait table
/// refuses a new wait with [`Error::Capacity`] and does not consume a
/// completion slot; completion facts are still recorded and remain pollable.
/// A full completion table refuses a new fact without changing any wait.
/// Neither failure overwrites an existing fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitModel<const WAITS: usize, const COMPLETIONS: usize> {
    endpoint_generation: u64,
    retired_completion_seq: u64,
    next_wait_generation: u64,
    next_completion_order: u64,
    waits: [Option<WaitRecord>; WAITS],
    completions: [Option<Completion>; COMPLETIONS],
}

impl<const COMPLETIONS: usize> WaitModel<1, COMPLETIONS> {
    /// Roll back a preflight observer only. No user-visible terminal was
    /// selected. Sequence and generation watermarks remain monotonic.
    pub(super) fn withdraw_preflight(&mut self, expected: WaitRecord) -> Result<(), Error> {
        if self.waits[0] != Some(expected)
            || expected.endpoint_generation != self.endpoint_generation
        {
            return Err(Error::Stale);
        }
        if expected.state != WaitState::Enrolled
            || expected.delivery.is_some()
            || self.completion_count() != 0
        {
            return Err(Error::Busy);
        }
        self.waits[0] = None;
        Ok(())
    }

    /// The route owner has permanently fenced this endpoint and proved
    /// there is no reserved receive. End its sole observer without opening
    /// another generation or resetting any delivery or retirement watermark.
    pub(super) fn retire_fenced_observer(&mut self) -> Result<(), Error> {
        if self.completion_count() != 0 {
            return Err(Error::Busy);
        }
        if let Some(wait) = self.waits[0].as_mut() {
            if wait.delivery.is_some()
                || wait.state == WaitState::Terminal(TerminalReason::Completed)
            {
                return Err(Error::Busy);
            }
            if wait.state == WaitState::Enrolled {
                wait.state = WaitState::Terminal(TerminalReason::Cancelled);
            }
            let (id, generation) = (wait.wait_ref, wait.wait_generation);
            self.retire_wait(id, generation)?;
        }
        Ok(())
    }
}

impl<const WAITS: usize, const COMPLETIONS: usize> WaitModel<WAITS, COMPLETIONS> {
    pub const fn new(endpoint_generation: u64) -> Self {
        Self {
            endpoint_generation,
            retired_completion_seq: 0,
            next_wait_generation: 1,
            next_completion_order: 1,
            waits: [None; WAITS],
            completions: [None; COMPLETIONS],
        }
    }

    pub const fn endpoint_generation(&self) -> u64 {
        self.endpoint_generation
    }

    pub const fn retired_completion_seq(&self) -> u64 {
        self.retired_completion_seq
    }

    pub fn wait(&self, wait_ref: u64) -> Option<&WaitRecord> {
        self.waits
            .iter()
            .flatten()
            .find(|wait| wait.wait_ref == wait_ref)
    }

    pub fn completion(&self, endpoint_generation: u64, completion_seq: u64) -> Option<&Completion> {
        self.completions.iter().flatten().find(|completion| {
            completion.endpoint_generation == endpoint_generation
                && completion.completion_seq == completion_seq
        })
    }

    pub fn wait_count(&self) -> usize {
        self.waits.iter().flatten().count()
    }

    pub fn completion_count(&self) -> usize {
        self.completions.iter().flatten().count()
    }

    fn wait_index(&self, wait_ref: u64) -> Option<usize> {
        self.waits
            .iter()
            .position(|wait| matches!(wait, Some(wait) if wait.wait_ref == wait_ref))
    }

    fn completion_index(&self, endpoint_generation: u64, completion_seq: u64) -> Option<usize> {
        self.completions.iter().position(|completion| {
            matches!(completion, Some(completion)
                if completion.endpoint_generation == endpoint_generation
                    && completion.completion_seq == completion_seq)
        })
    }

    /// Move the single endpoint owner to a newer generation. Active waits of
    /// any older generation become Cancelled (already terminal waits keep
    /// their terminal); old facts remain stored but are no longer returned
    /// by poll. Returns how many enrolled waits were cancelled.
    pub fn advance_generation(&mut self, endpoint_generation: u64) -> Result<usize, Error> {
        if endpoint_generation == 0 {
            return Err(Error::Format);
        }
        if endpoint_generation <= self.endpoint_generation {
            return Err(Error::Stale);
        }
        let mut cancelled = 0;
        for wait in self.waits.iter_mut().flatten() {
            if wait.state == WaitState::Enrolled && wait.endpoint_generation != endpoint_generation
            {
                wait.state = WaitState::Terminal(TerminalReason::Cancelled);
                cancelled += 1;
            }
        }
        self.endpoint_generation = endpoint_generation;
        self.retired_completion_seq = 0;
        Ok(cancelled)
    }

    /// Close the observation window for all sequences up to
    /// `completion_seq` (the owner's retired watermark). This never deletes a
    /// stored completion fact, and idempotent retries of an existing wait or
    /// an existing completion fact still return their original result. It
    /// only makes *new* enrollments/completions at or below the watermark
    /// return Stale. The watermark is per current endpoint generation. It is
    /// refused with Busy while an Enrolled wait still expects a sequence at
    /// or below it, so retirement cannot strand a live wait.
    pub fn retire_completion_through(
        &mut self,
        endpoint_generation: u64,
        completion_seq: u64,
    ) -> Result<(), Error> {
        if endpoint_generation == 0 {
            return Err(Error::Format);
        }
        if endpoint_generation != self.endpoint_generation {
            return Err(Error::Stale);
        }
        if self.waits.iter().flatten().any(|wait| {
            wait.state == WaitState::Enrolled
                && wait.endpoint_generation == endpoint_generation
                && wait.expected_completion_seq <= completion_seq
        }) {
            return Err(Error::Busy);
        }
        if completion_seq > self.retired_completion_seq {
            self.retired_completion_seq = completion_seq;
        }
        Ok(())
    }

    /// F04.WaitEnroll. Returns the record's unique terminal immediately when
    /// a committed completion fact already exists (complete-before-register)
    /// or the original absolute deadline has already been reached. Otherwise
    /// installs an Enrolled record. Retrying the same wait key/fields while
    /// Enrolled returns the same generation and state and never refreshes the
    /// stored deadline. A TimedOut/Cancelled record is not revived by a replay:
    /// the exact request still returns its terminal generation, while a new
    /// absolute deadline (a new wait for the same sequence) installs a fresh
    /// wait_generation and makes the old generation Stale.
    pub fn enroll(
        &mut self,
        request: WaitEnrollRequest,
        now: u64,
    ) -> Result<WaitEnrollResult, Error> {
        if request.wait_ref == 0
            || request.endpoint_generation == 0
            || request.expected_completion_seq == 0
        {
            return Err(Error::Format);
        }
        if request.endpoint_generation != self.endpoint_generation {
            return Err(Error::Stale);
        }
        if let Some(index) = self.wait_index(request.wait_ref) {
            let wait = self.waits[index].unwrap();
            if wait.endpoint_generation != request.endpoint_generation {
                return Err(Error::Stale);
            }
            if wait.expected_completion_seq != request.expected_completion_seq {
                return Err(
                    if request.expected_completion_seq < wait.expected_completion_seq {
                        Error::Stale
                    } else {
                        Error::Conflict
                    },
                );
            }
            match wait.state {
                WaitState::Enrolled => {
                    // A retry never extends the deadline. If the original
                    // deadline has passed, the retried wait observes its
                    // timeout terminal.
                    let wait = self.waits[index].as_mut().unwrap();
                    if now >= wait.absolute_deadline {
                        wait.state = WaitState::Terminal(TerminalReason::TimedOut);
                    }
                    let wait_generation = wait.wait_generation;
                    return Ok(match wait.state {
                        WaitState::Enrolled => WaitEnrollResult::Enrolled { wait_generation },
                        WaitState::Terminal(reason) => WaitEnrollResult::Terminal {
                            wait_generation,
                            reason,
                        },
                    });
                }
                WaitState::Terminal(TerminalReason::Completed) => {
                    return Ok(WaitEnrollResult::Terminal {
                        wait_generation: wait.wait_generation,
                        reason: TerminalReason::Completed,
                    });
                }
                WaitState::Terminal(reason) => {
                    // A timeout/cancel terminal never consumes the completion
                    // sequence. An exact replay (same deadline) still returns
                    // that terminal generation; a new absolute deadline is a
                    // new wait and replaces the record with a fresh
                    // wait_generation. The old generation is Stale thereafter.
                    if request.absolute_deadline == wait.absolute_deadline {
                        return Ok(WaitEnrollResult::Terminal {
                            wait_generation: wait.wait_generation,
                            reason,
                        });
                    }
                    return self.install_wait(Some(index), request, now);
                }
            }
        }

        self.install_wait(None, request, now)
    }

    /// Install one fresh wait generation for `request`, either recycling the
    /// terminal slot `slot` of the same wait key or taking a free slot. All
    /// checks that can fail run before any mutation, so a refused enrollment
    /// leaves the previous terminal record intact.
    fn install_wait(
        &mut self,
        slot: Option<usize>,
        request: WaitEnrollRequest,
        now: u64,
    ) -> Result<WaitEnrollResult, Error> {
        if request.expected_completion_seq <= self.retired_completion_seq {
            return Err(Error::Stale);
        }
        let completion_index =
            self.completion_index(request.endpoint_generation, request.expected_completion_seq);
        if let Some(index) = completion_index {
            if self.completions[index].unwrap().released_wait.is_some() {
                // This completion already released its one wait generation.
                return Err(Error::Stale);
            }
        }
        if self.waits.iter().enumerate().any(|(index, wait)| {
            slot != Some(index)
                && matches!(wait, Some(wait)
                    if wait.state == WaitState::Enrolled
                        && wait.endpoint_generation == request.endpoint_generation
                        && wait.expected_completion_seq == request.expected_completion_seq)
        }) {
            // One completion may release at most one wait, so a second
            // enrolled waiter for the same sequence is refused.
            return Err(Error::Conflict);
        }
        let slot = match slot {
            Some(index) => index,
            None => self
                .waits
                .iter()
                .position(Option::is_none)
                .ok_or(Error::Capacity)?,
        };
        let wait_generation = self.next_wait_generation;
        let next_wait_generation = wait_generation.checked_add(1).ok_or(Error::Capacity)?;
        let state = if completion_index.is_some() {
            WaitState::Terminal(TerminalReason::Completed)
        } else if now >= request.absolute_deadline {
            WaitState::Terminal(TerminalReason::TimedOut)
        } else {
            WaitState::Enrolled
        };
        let delivery = completion_index.map(|_| DeliveryRef {
            endpoint_generation: request.endpoint_generation,
            completion_seq: request.expected_completion_seq,
        });
        self.waits[slot] = Some(WaitRecord {
            wait_ref: request.wait_ref,
            endpoint_generation: request.endpoint_generation,
            expected_completion_seq: request.expected_completion_seq,
            absolute_deadline: request.absolute_deadline,
            wait_generation,
            state,
            delivery,
        });
        self.next_wait_generation = next_wait_generation;
        if let Some(index) = completion_index {
            // The sticky completion is now claimed by exactly this wait
            // generation and can never release another wait.
            self.completions[index].as_mut().unwrap().released_wait = Some(wait_generation);
        }
        Ok(match state {
            WaitState::Enrolled => WaitEnrollResult::Enrolled { wait_generation },
            WaitState::Terminal(reason) => WaitEnrollResult::Terminal {
                wait_generation,
                reason,
            },
        })
    }

    /// F04.CancelWait: only an Enrolled wait becomes Cancelled. If completion
    /// already committed, its Completed terminal and delivery stay unchanged
    /// and are returned. A stale/wrong wait generation is refused and does
    /// not touch the current record.
    pub fn cancel(
        &mut self,
        wait_ref: u64,
        wait_generation: u64,
    ) -> Result<CancelWaitResult, Error> {
        if wait_ref == 0 || wait_generation == 0 {
            return Err(Error::Format);
        }
        let index = self.wait_index(wait_ref).ok_or(Error::Stale)?;
        let wait = self.waits[index].as_mut().unwrap();
        if wait.wait_generation != wait_generation {
            return Err(Error::Stale);
        }
        if wait.state == WaitState::Enrolled {
            wait.state = WaitState::Terminal(TerminalReason::Cancelled);
        }
        let WaitState::Terminal(reason) = wait.state else {
            return Err(Error::Busy);
        };
        Ok(CancelWaitResult {
            wait_generation,
            reason,
        })
    }

    /// F04.CancelWait's timer-side sibling from F09: expire exactly the still
    /// Enrolled waits whose *original* absolute deadline is at or before
    /// `now`. Returns how many terminals were selected.
    pub fn expire(&mut self, now: u64) -> usize {
        let mut expired = 0;
        for wait in self.waits.iter_mut().flatten() {
            if wait.state == WaitState::Enrolled && wait.absolute_deadline <= now {
                wait.state = WaitState::Terminal(TerminalReason::TimedOut);
                expired += 1;
            }
        }
        expired
    }

    /// Targeted timer-side terminal for one wait generation: mark exactly
    /// this Enrolled wait TimedOut when its original absolute deadline is at
    /// or before `now`. It touches no other wait and no completion fact, and
    /// it never claims the completion sequence. A wait that is already
    /// terminal returns its existing terminal (whatever the reason); an
    /// Enrolled wait whose deadline is still in the future is Busy.
    pub fn expire_wait(
        &mut self,
        wait_ref: u64,
        wait_generation: u64,
        now: u64,
    ) -> Result<CancelWaitResult, Error> {
        if wait_ref == 0 || wait_generation == 0 {
            return Err(Error::Format);
        }
        let index = self.wait_index(wait_ref).ok_or(Error::Stale)?;
        let wait = self.waits[index].as_mut().unwrap();
        if wait.wait_generation != wait_generation {
            return Err(Error::Stale);
        }
        if wait.state == WaitState::Enrolled {
            if now < wait.absolute_deadline {
                return Err(Error::Busy);
            }
            wait.state = WaitState::Terminal(TerminalReason::TimedOut);
        }
        let WaitState::Terminal(reason) = wait.state else {
            return Err(Error::Busy);
        };
        Ok(CancelWaitResult {
            wait_generation,
            reason,
        })
    }

    /// Publish a sticky owner completion fact (completion is identified by
    /// `endpoint_generation` + `completion_seq`). An exact retry is
    /// idempotent; a different outcome for the same sequence is Conflict.
    /// At most one currently Enrolled wait with that exact expectation
    /// becomes Completed. Out-of-order sequences only create their own fact
    /// and never advance or overwrite another slot.
    pub fn complete(
        &mut self,
        endpoint_generation: u64,
        completion_seq: u64,
        outcome: u64,
    ) -> Result<(), Error> {
        if endpoint_generation == 0 || completion_seq == 0 {
            return Err(Error::Format);
        }
        if endpoint_generation != self.endpoint_generation {
            return Err(Error::Stale);
        }
        if let Some(index) = self.completion_index(endpoint_generation, completion_seq) {
            return if self.completions[index].unwrap().outcome == outcome {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if completion_seq <= self.retired_completion_seq {
            return Err(Error::Stale);
        }
        let slot = self
            .completions
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let order = self.next_completion_order;
        let next_completion_order = order.checked_add(1).ok_or(Error::Capacity)?;
        let waiter = self.waits.iter().position(|wait| {
            matches!(wait, Some(wait)
                if wait.state == WaitState::Enrolled
                    && wait.endpoint_generation == endpoint_generation
                    && wait.expected_completion_seq == completion_seq)
        });
        let released_wait = waiter.map(|index| {
            let wait = self.waits[index].as_mut().unwrap();
            wait.state = WaitState::Terminal(TerminalReason::Completed);
            wait.delivery = Some(DeliveryRef {
                endpoint_generation,
                completion_seq,
            });
            wait.wait_generation
        });
        self.completions[slot] = Some(Completion {
            endpoint_generation,
            completion_seq,
            outcome,
            order,
            acked: false,
            released_wait,
        });
        self.next_completion_order = next_completion_order;
        Ok(())
    }

    /// F04.CompletionPoll. Returns completion facts of the current generation
    /// strictly after `cursor` in publication order (at most `max_count`).
    /// The returned cursor is the last fact's order, or the input cursor for
    /// an empty page. An empty page says nothing about success; the wait
    /// state is not mutated by a poll.
    pub fn poll(
        &self,
        endpoint_generation: u64,
        cursor: u64,
        max_count: usize,
    ) -> Result<CompletionPoll, Error> {
        if endpoint_generation == 0 || max_count == 0 || max_count > COMPLETION_POLL_MAX {
            return Err(Error::Format);
        }
        if endpoint_generation != self.endpoint_generation {
            return Err(Error::Stale);
        }
        let mut completions = [None; COMPLETION_POLL_MAX];
        let mut count = 0;
        let mut last_order = cursor;
        while count < max_count {
            let next = self
                .completions
                .iter()
                .flatten()
                .filter(|completion| {
                    completion.endpoint_generation == endpoint_generation
                        && completion.order > last_order
                })
                .min_by_key(|completion| completion.order);
            let Some(completion) = next else {
                break;
            };
            last_order = completion.order;
            completions[count] = Some(*completion);
            count += 1;
        }
        Ok(CompletionPoll {
            completions,
            count,
            cursor: last_order,
        })
    }

    /// F04.ResultAck. The exact original delivery identity is required; unknown
    /// deliveries are Stale. This sets only the acknowledgement flag and is
    /// idempotent. It never changes the wait terminal/delivery, the completion
    /// outcome, publication order, or the fact that released this wait. It
    /// does not erase the fact from poll and is not a physical-stop proof.
    pub fn acknowledge(&mut self, delivery: DeliveryRef) -> Result<AckOutcome, Error> {
        if delivery.endpoint_generation == 0 || delivery.completion_seq == 0 {
            return Err(Error::Format);
        }
        let index = self
            .completion_index(delivery.endpoint_generation, delivery.completion_seq)
            .ok_or(Error::Stale)?;
        let completion = self.completions[index].as_mut().unwrap();
        if completion.acked {
            return Ok(AckOutcome::AlreadyAcked);
        }
        completion.acked = true;
        Ok(AckOutcome::Acked)
    }

    /// Retire one exact completion that was acknowledged by
    /// [`WaitModel::acknowledge`], returning its completion slot and every
    /// terminal wait slot that expected the same sequence to the bounded
    /// tables.
    ///
    /// This is the per-completion counterpart of
    /// [`WaitModel::retire_completion_through`], which only advances the
    /// watermark and never deletes a stored fact. Here the acknowledged fact
    /// is removed and `retired_completion_seq` advances to at least its
    /// sequence, so replaying the old sequence (`enroll`/`complete`) is
    /// Stale and the removed wait record's `wait_ref`/`wait_generation` is
    /// Stale. An unacknowledged completion is Busy and stays stored and
    /// pollable: it is never dropped. Retirement is also Busy while a
    /// smaller completion fact is still stored or an Enrolled wait expects
    /// a sequence at or below the candidate watermark, because the watermark
    /// is a contiguous prefix and could otherwise strand retained work. All
    /// other completion facts and waits are untouched.
    pub fn retire_acked_completion(&mut self, delivery: DeliveryRef) -> Result<(), Error> {
        if delivery.endpoint_generation == 0 || delivery.completion_seq == 0 {
            return Err(Error::Format);
        }
        if delivery.endpoint_generation != self.endpoint_generation {
            return Err(Error::Stale);
        }
        let index = self
            .completion_index(delivery.endpoint_generation, delivery.completion_seq)
            .ok_or(Error::Stale)?;
        if !self.completions[index].unwrap().acked {
            return Err(Error::Busy);
        }
        if self.completions.iter().flatten().any(|completion| {
            completion.endpoint_generation == delivery.endpoint_generation
                && completion.completion_seq < delivery.completion_seq
        }) {
            return Err(Error::Busy);
        }
        // The existing watermark guard refuses while an Enrolled wait
        // expects a sequence at or below `completion_seq`.
        self.retire_completion_through(delivery.endpoint_generation, delivery.completion_seq)?;
        self.completions[index] = None;
        for slot in self.waits.iter_mut() {
            if matches!(slot, Some(wait)
                if wait.endpoint_generation == delivery.endpoint_generation
                    && wait.expected_completion_seq == delivery.completion_seq)
            {
                *slot = None;
            }
        }
        Ok(())
    }

    /// Retire one *terminal* wait record so its key may start a new wait
    /// generation (a still Enrolled wait is Busy and is not dropped). The
    /// completion facts stay untouched: a completion claimed by the retired
    /// generation remains claimed and cannot release a new wait.
    pub fn retire_wait(&mut self, wait_ref: u64, wait_generation: u64) -> Result<(), Error> {
        if wait_ref == 0 || wait_generation == 0 {
            return Err(Error::Format);
        }
        let index = self.wait_index(wait_ref).ok_or(Error::Stale)?;
        let wait = self.waits[index].unwrap();
        if wait.wait_generation != wait_generation {
            return Err(Error::Stale);
        }
        if !wait.state.is_terminal() {
            return Err(Error::Busy);
        }
        self.waits[index] = None;
        Ok(())
    }
}
