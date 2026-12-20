//! Pre-publication custody for the one signed FILE owner. The physical
//! command and result share one phase. The owner has one job, one terminal
//! IPC queue cell and one active principal. Its existing ledger owns the
//! subject charge until retirement, including while an outcome is unknown.

use core::sync::atomic::{AtomicU8, Ordering};
use cyxia_kernel_core::security::{
    Error,
    file_admission_flow_v1::FileAdmissionFlowV1,
    file_auth_context_v1::{AdmissionLedgerV1, AuthorityFacts},
    file_auth_v3::Verdict,
    file_receipt_query_v4::{ReceiptKey, ReceiptQueryCaller},
};

pub(super) const IDLE: u8 = 0;
pub(super) const QUEUED: u8 = 1;
pub(super) const DONE: u8 = 2;
pub(super) const PREPARED: u8 = 3;

pub(crate) struct Mutation<'a> {
    pub caller: ReceiptQueryCaller,
    pub key: ReceiptKey,
    pub flow: &'a FileAdmissionFlowV1,
    pub facts: &'a AuthorityFacts,
    pub ledger: &'a AdmissionLedgerV1,
    pub dispatch: u64,
    pub queued: usize,
}

#[must_use]
pub(crate) struct Prepared<'a> {
    phase: &'a AtomicU8,
    pub terminal_dispatch: u64,
    published: bool,
}

impl<'a> Prepared<'a> {
    pub(super) fn claim(phase: &'a AtomicU8, work: Mutation<'_>) -> Result<Self, Error> {
        let context = work.flow.ctx();
        context.validate()?;
        context.file_auth_gate()?;
        if work.facts.verdict != Verdict::Admitted || work.caller.service_generation == 0 {
            return Err(Error::Unauthorized);
        }
        if !context.binds(
            work.caller.boot_epoch,
            work.caller.principal_id,
            work.facts.current_generation,
        ) || work.key.issued_boot_epoch != context.boot_epoch
            || work.ledger.boot_epoch() != context.boot_epoch
            || work.key.request_seq != work.flow.request().request_seq
        {
            return Err(Error::Stale);
        }
        // The completed IPC receive has already dequeued the original
        // message. Its ACK frees the receive credit, not this terminal cell.
        if work.queued != 0 || !work.ledger.gate_open() || !work.ledger.is_empty() {
            return Err(Error::Busy);
        }
        let terminal_dispatch = work.dispatch.checked_add(1).ok_or(Error::Exhausted)?;
        phase
            .compare_exchange(IDLE, PREPARED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        Ok(Self {
            phase,
            terminal_dispatch,
            published: false,
        })
    }

    /// The sole sender has initialized COMMAND and retained the exact
    /// terminal dispatch. No fallible slot acquisition remains after ADMIT.
    pub(super) fn publish(mut self) {
        self.published = true;
        self.phase.store(QUEUED, Ordering::Release);
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if !self.published {
            // CPU0 cannot consume PREPARED. The command has not escaped.
            self.phase.store(IDLE, Ordering::Release);
        }
    }
}
