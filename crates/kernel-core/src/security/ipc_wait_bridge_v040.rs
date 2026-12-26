//! Candidate-only, default-enabled F04 bridge: native blocking IPC `recv_seq` and
//! [`WaitModel`](crate::security::ipc_wait_v040::WaitModel).
//!
//! This module is enabled by the default kernel feature
//! `v040-ipc-wait-bridge-trial`, used only by the catalog signed path;
//! no syscall number and no wire field were added. The design remains
//! Proposed and runtime NOT_RUN. It is a host-testable translation seam for
//! this slice only.
//!
//! # Mapping
//!
//! * The bridge owns a bounded table keyed by `(endpoint_generation,
//!   recv_seq)`. It mints a `WaitRef` on the first blocking attempt for that
//!   pair. A retry with the same pair and the same deadline finds the same
//!   `WaitRef`, so `WaitModel::enroll` returns the same `wait_generation` and
//!   state and never installs a second wait.
//! * A native empty-queue blocking timeout (`Error::Timeout`) is reported
//!   with [`RecvWaitBridge::timeout_blocking_recv`]. It ends only the current
//!   wait generation (`TimedOut`), then retires that record and its mapping.
//!   Native `hi`/`recv_seq` is unchanged and no completion fact is created or
//!   claimed. The next blocking attempt for the same pair mints a fresh
//!   `WaitRef`/`wait_generation`; a message that arrives later is still
//!   delivered and its completion can be recorded and claimed by that wait.
//! * `recv_seq` is the WaitModel `expected_completion_seq` (and later
//!   `completion_seq`). The delivery identity is that generation plus seq.
//! * A real [`ReceiveTicket`] is the completion evidence. Call
//!   [`RecvWaitBridge::complete_recv`] only after the native owner has checked
//!   the receive, copied out and `finish_copy` returned `Ok(len)`. The
//!   `outcome` is caller-owned and opaque to this bridge and WaitModel.
//! * `cancel`, `advance_generation`, `retire_completion_through` and
//!   `retire_terminal_wait` forward to `WaitModel`. On generation advance the
//!   bridge also retires the now-terminal old-generation records from both
//!   tables; `WaitRef` values are never reused.
//! * After a successful native ACK, [`RecvWaitBridge::acknowledge_and_retire`]
//!   acknowledges the one completion fact, then asks
//!   `WaitModel::retire_acked_completion` to free its completion and wait
//!   slots and advance the retired watermark. The bridge is not replaced:
//!   the next sequence uses the same bridge and strictly greater WaitRef and
//!   wait_generation values; old sequence/wait replay is Stale.
//!
//! # Default blocking path and the default-enabled trial wiring
//!
//! Without the kernel feature `v040-ipc-wait-bridge-trial`, the
//! native receive path has no `WaitRef`, no wait generation and no wait
//! record: `signed_syscalls.rs` `Objects::receive` calls
//! `reserve_receive_wait`; `Ok(None)` becomes the internal `BLOCKED` marker.
//! `signed_resident.rs` then restores the SVC PC and ends the turn: retry is
//! scheduler-driven re-execution, not WaitEnroll/park/notify.
//!
//! The trial feature adds one `RecvWaitBridge<1, 1>` per signed route and
//! calls `enroll_blocking_recv` on `Ok(None)`, `complete_recv` only after
//! successful copyout + `finish_copy`, and `timeout_blocking_recv` on the
//! native timeout. On successful native ACK it calls
//! `acknowledge_and_retire` for exactly that sequence: the acknowledged
//! completion fact, its terminal waits and the bridge mapping are retired,
//! so the 1+1 bounded slots serve the next sequence without replacing the
//! bridge or restarting wait ids. The serialized signed role scheduler uses
//! the one-slot wait and queue head for eligibility. This does not provide
//! general multi-CPU park tokens or add an F04 syscall surface.
//!
//! Remaining differences that keep this bridge candidate-only:
//!
//! * each native call supplies its absolute deadline; `WaitModel::enroll`
//!   freezes the first deadline on retry. This adapter refuses a changed
//!   deadline while that wait generation is Enrolled/Completed with `Conflict`
//!   instead of silently dropping it. A TimedOut/Cancelled generation is
//!   retired first, so its next blocking attempt may carry a new deadline.
//! * native completion credit (`Route.completion_held`), the single receive
//!   slot and ACK retirement live in the endpoint. `WaitModel` has a sticky
//!   completion table, no credit and no receive-slot ownership; this bridge
//!   never touches the native credit or queue.
//! * the native path accepts only the next `recv_seq` and has one receive
//!   slot; `WaitModel` can enroll several arbitrary sequences. This adapter's
//!   `(generation, recv_seq)` table is a candidate mapping, not a second
//!   queue or an ABI field.
use crate::control_plane::control_rpc_v1::Error;
use crate::security::ipc_receive_v3::{DirectionalEndpoint, ReceiveTicket};
use crate::security::ipc_wait_v040::{
    AckOutcome, CancelWaitResult, DeliveryRef, TerminalReason, WaitEnrollRequest, WaitEnrollResult,
    WaitModel, WaitRecord, WaitState,
};

/// The bridge's own bounded `(endpoint_generation, recv_seq)` binding.
/// It is candidate adapter state only, never a native ABI field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecvWaitMapping {
    wait_ref: u64,
    endpoint_generation: u64,
    recv_seq: u64,
    absolute_deadline: u64,
}

/// The WaitRef and sticky WaitModel state for one native blocking receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecvWait {
    pub wait_ref: u64,
    pub wait_generation: u64,
    pub state: WaitState,
}

impl RecvWait {
    fn from_result(wait_ref: u64, result: WaitEnrollResult) -> Self {
        Self {
            wait_ref,
            wait_generation: result.wait_generation(),
            state: result.state(),
        }
    }
}

/// Candidate adapter around a [`WaitModel`].
///
/// `WAITS` bounds both the model's wait table and this bridge's mapping
/// table, so no extra capacity is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecvWaitBridge<const WAITS: usize, const COMPLETIONS: usize> {
    model: WaitModel<WAITS, COMPLETIONS>,
    mappings: [Option<RecvWaitMapping>; WAITS],
    next_wait_ref: u64,
}

impl<const COMPLETIONS: usize> RecvWaitBridge<1, COMPLETIONS> {
    /// The signed owner encountered a failed output preflight on the
    /// original receive. Recheck both tables; no ticket, message or other
    /// generation is retired. This operation has no guest selector.
    pub fn withdraw_failed_preflight(
        &mut self,
        queue: &DirectionalEndpoint<1>,
        receiver: crate::control_plane::Identity,
        expected: WaitRecord,
    ) -> Result<(), Error> {
        queue.verify_unreserved_observer(
            receiver,
            expected.endpoint_generation,
            expected.expected_completion_seq,
        )?;
        if self.mapped_wait_ref(
            expected.endpoint_generation,
            expected.expected_completion_seq,
        ) != Some(expected.wait_ref)
        {
            return Err(Error::Stale);
        }
        self.model.withdraw_preflight(expected)?;
        self.mappings[0] = None;
        Ok(())
    }

    /// Permanent owner teardown only. A caller cannot use this to withdraw
    /// a wait on a live queue, or to relinquish a receive held by recovery.
    pub fn retire_fenced_receive(&mut self, queue: &DirectionalEndpoint<1>) -> Result<(), Error> {
        if queue.endpoint().generation != self.model.endpoint_generation() {
            return Err(Error::Stale);
        }
        if !queue.fenced_without_reservation() {
            return Err(Error::Busy);
        }
        self.model.retire_fenced_observer()?;
        self.mappings[0] = None;
        Ok(())
    }

    /// This single-receiver route has at most one wait. The scheduler reads
    /// the actual record instead of maintaining another timer or wait table.
    pub fn current_receive(&self) -> Option<&WaitRecord> {
        self.model.wait(self.mappings[0]?.wait_ref)
    }

    /// The route owner has established that the exact sequence is still
    /// waiting for a message. Latch expiry until the stopped receiver can
    /// consume the timeout under its own admitted turn. A stale timer wake
    /// can only inspect the *current* record and its own absolute deadline.
    pub fn expire_empty_receive(&mut self, now: u64) {
        self.model.expire(now);
    }
}

impl<const WAITS: usize, const COMPLETIONS: usize> RecvWaitBridge<WAITS, COMPLETIONS> {
    pub const fn new(endpoint_generation: u64) -> Self {
        Self {
            model: WaitModel::new(endpoint_generation),
            mappings: [None; WAITS],
            next_wait_ref: 1,
        }
    }

    pub const fn endpoint_generation(&self) -> u64 {
        self.model.endpoint_generation()
    }

    /// Read-only access to the pure model for candidate inspection.
    pub fn model(&self) -> &WaitModel<WAITS, COMPLETIONS> {
        &self.model
    }

    /// Hand the WaitModel back for standalone pure-model checks.
    pub fn into_model(self) -> WaitModel<WAITS, COMPLETIONS> {
        self.model
    }

    fn mapping_index(&self, endpoint_generation: u64, recv_seq: u64) -> Option<usize> {
        self.mappings.iter().position(|mapping| {
            matches!(mapping, Some(mapping)
                if mapping.endpoint_generation == endpoint_generation
                    && mapping.recv_seq == recv_seq)
        })
    }

    /// The bridge-minted WaitRef for this native pair, if it was enrolled.
    pub fn mapped_wait_ref(&self, endpoint_generation: u64, recv_seq: u64) -> Option<u64> {
        self.mapping_index(endpoint_generation, recv_seq)
            .and_then(|index| self.mappings[index].map(|mapping| mapping.wait_ref))
    }

    /// Translate one native blocking receive attempt (`Ok(None)` from
    /// `reserve_receive_wait`) into a WaitModel wait.
    ///
    /// The first attempt for `(endpoint_generation, recv_seq)` mints the
    /// WaitRef. A retry with the same pair and the same deadline returns the
    /// same WaitRef/wait generation/state. A changed deadline is refused with
    /// `Conflict`: the native call would accept a new deadline while
    /// `WaitModel::enroll` freezes the original, so the adapter fails closed.
    /// After a TimedOut/Cancelled wait generation, the old record is retired
    /// and this attempt mints a fresh WaitRef; the old wait_generation is
    /// Stale and never reused.
    pub fn enroll_blocking_recv(
        &mut self,
        endpoint_generation: u64,
        recv_seq: u64,
        absolute_deadline: u64,
        now: u64,
    ) -> Result<RecvWait, Error> {
        if let Some(index) = self.mapping_index(endpoint_generation, recv_seq) {
            let mapping = self.mappings[index].unwrap();
            let wait = self.model.wait(mapping.wait_ref).ok_or(Error::Stale)?;
            let wait_generation = wait.wait_generation;
            match wait.state {
                WaitState::Terminal(TerminalReason::TimedOut)
                | WaitState::Terminal(TerminalReason::Cancelled) => {
                    // The generation ended without claiming the completion
                    // sequence. Retire it and drop the mapping so the new
                    // blocking attempt mints a fresh WaitRef/generation.
                    self.model.retire_wait(mapping.wait_ref, wait_generation)?;
                    self.mappings[index] = None;
                }
                _ => {
                    if mapping.absolute_deadline != absolute_deadline {
                        return Err(Error::Conflict);
                    }
                    let result = self.model.enroll(
                        WaitEnrollRequest {
                            wait_ref: mapping.wait_ref,
                            endpoint_generation,
                            expected_completion_seq: recv_seq,
                            absolute_deadline,
                        },
                        now,
                    )?;
                    return Ok(RecvWait::from_result(mapping.wait_ref, result));
                }
            }
        }
        if endpoint_generation == 0 || recv_seq == 0 {
            return Err(Error::Format);
        }
        if endpoint_generation != self.model.endpoint_generation() {
            return Err(Error::Stale);
        }
        let wait_ref = self.next_wait_ref;
        let next_wait_ref = wait_ref.checked_add(1).ok_or(Error::Capacity)?;
        let slot = self
            .mappings
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let result = self.model.enroll(
            WaitEnrollRequest {
                wait_ref,
                endpoint_generation,
                expected_completion_seq: recv_seq,
                absolute_deadline,
            },
            now,
        )?;
        self.mappings[slot] = Some(RecvWaitMapping {
            wait_ref,
            endpoint_generation,
            recv_seq,
            absolute_deadline,
        });
        self.next_wait_ref = next_wait_ref;
        Ok(RecvWait::from_result(wait_ref, result))
    }

    /// Consume one native empty-queue blocking timeout (`Error::Timeout` from
    /// `reserve_receive_wait`) for exactly this pair.
    ///
    /// The timeout selects `TimedOut` for the current wait generation only.
    /// It does not create or claim a completion fact and native `hi`/`recv_seq`
    /// is unchanged. The terminal record and its mapping are then retired so
    /// the next `enroll_blocking_recv` for the same pair mints a fresh
    /// `WaitRef`; the old `wait_generation` is Stale and never reused.
    pub fn timeout_blocking_recv(
        &mut self,
        endpoint_generation: u64,
        recv_seq: u64,
        now: u64,
    ) -> Result<RecvWait, Error> {
        let index = self
            .mapping_index(endpoint_generation, recv_seq)
            .ok_or(Error::Stale)?;
        let mapping = self.mappings[index].unwrap();
        let wait = self.model.wait(mapping.wait_ref).ok_or(Error::Stale)?;
        let wait_generation = wait.wait_generation;
        let result = self
            .model
            .expire_wait(mapping.wait_ref, wait_generation, now)?;
        if result.reason != TerminalReason::TimedOut {
            return Err(Error::Conflict);
        }
        self.model.retire_wait(mapping.wait_ref, wait_generation)?;
        self.mappings[index] = None;
        Ok(RecvWait {
            wait_ref: mapping.wait_ref,
            wait_generation,
            state: WaitState::Terminal(TerminalReason::TimedOut),
        })
    }

    /// Record the native completion identity from an actual receive ticket.
    /// The caller must have checked copyout and `finish_copy(...) == Ok(len)`;
    /// the opaque `outcome` token is supplied by the professional owner.
    pub fn complete_recv(&mut self, ticket: &ReceiveTicket, outcome: u64) -> Result<(), Error> {
        self.model.complete(
            ticket.message().endpoint_generation(),
            ticket.seq(),
            outcome,
        )
    }

    /// Retire the acknowledged completion for one mapped blocking receive.
    ///
    /// Call after native ACK, or on a private staged bridge copy during the
    /// validated native ACK credit callback for this exact pair. Publish the
    /// staged copy only after native ACK succeeds. The model sets (or re-observes) the
    /// completion's ACK flag, then retires exactly that acknowledged fact
    /// and every terminal wait that expected its sequence, and finally drops
    /// this bridge mapping. The bridge itself stays alive: its `next_wait_ref`
    /// and the model's `wait_generation` counter are not reset. The freed
    /// completion and wait slots serve the next sequence while old
    /// sequence/wait replay is Stale via the retired watermark.
    ///
    /// An unknown pair, or one already retired, is Stale; the native
    /// endpoint's retired-ACK path remains the idempotent duplicate-ACK
    /// handler, and the caller must not invoke this again for it. A mapped
    /// wait without a completion fact is Stale and changes nothing.
    pub fn acknowledge_and_retire(
        &mut self,
        endpoint_generation: u64,
        recv_seq: u64,
    ) -> Result<AckOutcome, Error> {
        let index = self
            .mapping_index(endpoint_generation, recv_seq)
            .ok_or(Error::Stale)?;
        let delivery = DeliveryRef {
            endpoint_generation,
            completion_seq: recv_seq,
        };
        let outcome = self.model.acknowledge(delivery)?;
        self.model.retire_acked_completion(delivery)?;
        self.mappings[index] = None;
        Ok(outcome)
    }

    /// F04.CancelWait for a bridge-minted WaitRef.
    pub fn cancel(
        &mut self,
        wait_ref: u64,
        wait_generation: u64,
    ) -> Result<CancelWaitResult, Error> {
        self.model.cancel(wait_ref, wait_generation)
    }

    /// Advance the endpoint generation. Old-generation waits were cancelled
    /// by the model; the bridge then retires those now-terminal records from
    /// both bounded tables. WaitRef values are never reused.
    pub fn advance_generation(&mut self, endpoint_generation: u64) -> Result<usize, Error> {
        let cancelled = self.model.advance_generation(endpoint_generation)?;
        for index in 0..WAITS {
            let Some(mapping) = self.mappings[index] else {
                continue;
            };
            if mapping.endpoint_generation == endpoint_generation {
                continue;
            }
            let Some(wait) = self.model.wait(mapping.wait_ref) else {
                self.mappings[index] = None;
                continue;
            };
            let wait_generation = wait.wait_generation;
            let terminal = wait.state.is_terminal();
            if terminal
                && self
                    .model
                    .retire_wait(mapping.wait_ref, wait_generation)
                    .is_ok()
            {
                self.mappings[index] = None;
            }
        }
        Ok(cancelled)
    }

    /// Retire one terminal wait (and its bridge mapping) so its WaitRef is no
    /// longer live. A still Enrolled wait is `Busy`; a completion that
    /// already claimed this wait is not forgotten.
    pub fn retire_terminal_wait(
        &mut self,
        wait_ref: u64,
        wait_generation: u64,
    ) -> Result<(), Error> {
        self.model.retire_wait(wait_ref, wait_generation)?;
        if let Some(index) = self
            .mappings
            .iter()
            .position(|mapping| matches!(mapping, Some(mapping) if mapping.wait_ref == wait_ref))
        {
            self.mappings[index] = None;
        }
        Ok(())
    }

    /// Native ACK retirement watermark in WaitModel terms. New enrollments at
    /// or below this seq are Stale; an existing terminal wait retry remains
    /// idempotent, as WaitModel specifies. This never touches native credit.
    pub fn retire_completion_through(
        &mut self,
        endpoint_generation: u64,
        completion_seq: u64,
    ) -> Result<(), Error> {
        self.model
            .retire_completion_through(endpoint_generation, completion_seq)
    }
}
