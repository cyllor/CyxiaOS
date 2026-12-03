//! Typed recovery at the protected configuration owner handoff.
//! The deployment journal supplies authenticated current observations and
//! exclusive custody. The checkpoint's Rust layout has no wire meaning.

use core::num::NonZeroU64;

use super::{
    ApplyReceipt, CommitEvidence, Configuration, Error, Identity, Impact, Phase, ProfileVersion,
    Proposal, ReadSet, Request, Transaction,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointId {
    pub owner: NonZeroU64,
    /// Monotonic checkpoint generation within this protected owner.
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryTransaction {
    pub proposal: Proposal,
    /// Actual retained custody, including an unresolved release of this hold.
    pub reservation: Option<Identity>,
    /// None means the durable outcome is unresolved.
    pub commit: Option<CommitEvidence>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryHead {
    pub checkpoint: CheckpointId,
    pub configured: ProfileVersion,
    pub effective: ProfileVersion,
    pub last_request: u64,
    pub last_terminal: Option<(Request, Phase)>,
    pub pending: Option<RecoveryTransaction>,
}

/// A suspended configuration owner. Successful resume consumes the retained
/// state. Rejected evidence leaves the same checkpoint available to retry.
pub struct ConfigurationCheckpoint<const N: usize> {
    id: CheckpointId,
    retained: Option<Configuration<N>>,
}

impl<const N: usize> Configuration<N> {
    pub fn into_checkpoint(mut self, id: CheckpointId) -> ConfigurationCheckpoint<N> {
        if self
            .pending
            .as_ref()
            .is_some_and(|tx| tx.phase == Phase::Proposed)
        {
            self.pending = None;
        }
        ConfigurationCheckpoint {
            id,
            retained: Some(self),
        }
    }
}

impl<const N: usize> ConfigurationCheckpoint<N> {
    /// The checkpoint's recorded claims. A protected inspection supplies its
    /// own current observations before any of these claims can be resumed.
    pub fn recorded_head(&self) -> Option<RecoveryHead> {
        let state = self.retained.as_ref()?;
        Some(RecoveryHead {
            checkpoint: self.id,
            configured: state.configured,
            effective: state.effective,
            last_request: state.last_request,
            last_terminal: state.last_terminal,
            pending: state.pending.as_ref().map(|tx| RecoveryTransaction {
                proposal: tx.proposal,
                reservation: tx.reservation,
                commit: if tx.commit_unknown {
                    None
                } else if matches!(tx.phase, Phase::Committed | Phase::Draining) {
                    Some(CommitEvidence::Committed)
                } else {
                    Some(CommitEvidence::NoEffect)
                },
            }),
        })
    }

    pub fn transaction(&self) -> Option<RetainedTransaction<'_, N>> {
        self.retained
            .as_ref()?
            .pending
            .as_ref()
            .map(RetainedTransaction)
    }

    /// Read current durable facts while holding the protected recovery gate.
    /// The owner authenticates the latest checkpoint, verifies predecessor
    /// fencing and exclusive custody, and checks the original authorization
    /// with the pre-commit policy, the protected dependency read set and each
    /// retained APPLY receipt. An incomplete inspection returns an error.
    pub fn resume(
        &mut self,
        inspect_current: impl FnOnce(&Self) -> Result<RecoveryHead, Error>,
    ) -> Result<Configuration<N>, Error> {
        let recorded = self.recorded_head().ok_or(Error::Stale)?;
        let durable = inspect_current(self)?;
        if durable.checkpoint != recorded.checkpoint
            || durable.effective != recorded.effective
            || durable.last_request != recorded.last_request
            || durable.last_terminal != recorded.last_terminal
        {
            return Err(Error::Stale);
        }
        match (self.transaction(), durable.pending) {
            (None, None) if durable.configured == recorded.configured => {}
            (None, None) => return Err(Error::Stale),
            (Some(saved), Some(current)) => saved.check_durable(current, durable.configured)?,
            (Some(_), None) => return Err(Error::Unknown),
            (None, Some(_)) => return Err(Error::Conflict),
        }

        let mut state = self.retained.take().ok_or(Error::Stale)?;
        if let (Some(tx), Some(current)) = (&mut state.pending, durable.pending)
            && tx.phase == Phase::Prepared
        {
            match current.commit {
                Some(CommitEvidence::Committed) => state.configured = tx.confirm_commit(),
                Some(CommitEvidence::NoEffect) => tx.commit_unknown = false,
                None => tx.commit_unknown = true,
            }
        }
        Ok(state)
    }
}

/// Exact read-only transaction custody for the independent recovery owner.
pub struct RetainedTransaction<'a, const N: usize>(&'a Transaction<N>);

impl<const N: usize> RetainedTransaction<'_, N> {
    pub fn proposal(&self) -> Proposal {
        self.0.proposal
    }

    pub fn phase(&self) -> Phase {
        self.0.phase
    }

    pub fn dependency_reads(&self) -> &ReadSet<N> {
        &self.0.reads
    }

    pub fn reservation(&self) -> Option<Identity> {
        self.0.reservation
    }

    pub fn release_started(&self) -> bool {
        self.0.abort_started
    }

    pub fn impacts(&self) -> impl Iterator<Item = (Impact, Option<ApplyReceipt>)> + '_ {
        let proposal = self.proposal();
        self.0.impacts.iter().flatten().map(move |state| {
            let receipt = state.evidence.map(|evidence_digest| ApplyReceipt {
                request: proposal.request,
                profile: proposal.target,
                object: state.impact.object,
                evidence_digest,
            });
            (state.impact, receipt)
        })
    }

    fn check_durable(
        &self,
        current: RecoveryTransaction,
        configured: ProfileVersion,
    ) -> Result<(), Error> {
        let proposal = self.proposal();
        if current.proposal != proposal {
            return Err(Error::Conflict);
        }
        if current.reservation != self.reservation() {
            return Err(if current.reservation.is_none() {
                Error::Unknown
            } else {
                Error::Conflict
            });
        }
        let expected = match (self.phase(), current.commit) {
            (Phase::Validated | Phase::Prepared, Some(CommitEvidence::NoEffect)) => {
                proposal.approved_by.configured
            }
            (Phase::Prepared, None) if !self.release_started() => proposal.approved_by.configured,
            (Phase::Prepared, Some(CommitEvidence::Committed)) if !self.release_started() => {
                proposal.target
            }
            (Phase::Committed | Phase::Draining, Some(CommitEvidence::Committed)) => {
                proposal.target
            }
            (_, None) => return Err(Error::Unknown),
            _ => return Err(Error::Conflict),
        };
        if configured != expected {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
