//! Candidate configuration transaction from SAD-00 §14.4 and F13 §0.13.
//!
//! The serialized, protected owner supplies current authorization and
//! resource facts under the gates that cover the affected objects. This is
//! an in-memory state machine. Signature verification, persisting/replaying
//! the request ledger and native APPLY proof belong to their real owners.

use crate::{control_plane::Identity, security::Error};

use super::authority::ReadSet;

mod recovery;
pub use recovery::{
    CheckpointId, ConfigurationCheckpoint, RecoveryHead, RecoveryTransaction, RetainedTransaction,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileVersion {
    epoch: u64,
    digest: [u8; 32],
}

impl ProfileVersion {
    pub fn new(epoch: u64, digest: [u8; 32]) -> Result<Self, Error> {
        if epoch == 0 || digest == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(Self { epoch, digest })
    }

    pub fn epoch(self) -> u64 {
        self.epoch
    }

    pub fn digest(self) -> [u8; 32] {
        self.digest
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Proposed,
    Validated,
    Prepared,
    Committed,
    Draining,
    Active,
    Aborted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigurationView {
    configured: ProfileVersion,
    effective: ProfileVersion,
    phase: Phase,
    commit_unknown: bool,
}

impl ConfigurationView {
    pub fn configured(self) -> ProfileVersion {
        self.configured
    }

    pub fn effective(self) -> ProfileVersion {
        self.effective
    }

    pub fn phase(self) -> Phase {
        self.phase
    }

    pub fn commit_unknown(self) -> bool {
        self.commit_unknown
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub sequence: u64,
    pub digest: [u8; 32],
}

/// Pre-commit authorization facts from the running rules, keys, configured
/// profile and protected principal. The proposal's target supplies none of
/// the current facts used for its own approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChangeAuthority {
    pub subject: Identity,
    pub epoch: u64,
    pub configured: ProfileVersion,
    pub rules: ProfileVersion,
    pub keys: ProfileVersion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub request: Request,
    pub approved_by: ChangeAuthority,
    pub target: ProfileVersion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Impact {
    pub object: Identity,
    pub executor: Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplyReceipt {
    pub request: Request,
    pub profile: ProfileVersion,
    pub object: Identity,
    pub evidence_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitEvidence {
    Committed,
    NoEffect,
}

struct ApplyState {
    impact: Impact,
    evidence: Option<[u8; 32]>,
}

struct Transaction<const N: usize> {
    proposal: Proposal,
    reads: ReadSet<N>,
    impacts: [Option<ApplyState>; N],
    phase: Phase,
    reservation: Option<Identity>,
    commit_unknown: bool,
    abort_started: bool,
}

/// One deployment owner and one unresolved change at a time. A new proposal
/// cannot evict or implicitly abort an older transaction or its reservation.
pub struct Configuration<const N: usize> {
    configured: ProfileVersion,
    effective: ProfileVersion,
    last_request: u64,
    last_terminal: Option<(Request, Phase)>,
    pending: Option<Transaction<N>>,
}

impl<const N: usize> Configuration<N> {
    /// Bootstrap from verified effective state and its durable authenticated
    /// request high-water mark. Recovery with in-flight work uses the
    /// retained checkpoint.
    pub const fn new(active: ProfileVersion, last_request: u64) -> Self {
        Self {
            configured: active,
            effective: active,
            last_request,
            last_terminal: None,
            pending: None,
        }
    }

    pub fn view(&self) -> ConfigurationView {
        ConfigurationView {
            configured: self.configured,
            effective: self.effective,
            phase: self.pending.as_ref().map_or(Phase::Active, |tx| tx.phase),
            commit_unknown: self.pending.as_ref().is_some_and(|tx| tx.commit_unknown),
        }
    }

    /// Admission evaluates both the known applied limits and newly
    /// committed limits. It never widens from a config-only change.
    pub fn check_admission(
        &self,
        mut allowed: impl FnMut(ProfileVersion) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.view().commit_unknown() {
            return Err(Error::Unknown);
        }
        allowed(self.effective)?;
        if self.configured != self.effective {
            allowed(self.configured)?;
        }
        Ok(())
    }

    /// Participants are the complete, ordered impact set from the protected
    /// owner (one APPLY receipt per object). A self-supplied untrusted list
    /// cannot define which objects need proof.
    pub fn propose(
        &mut self,
        proposal: Proposal,
        reads: ReadSet<N>,
        impacts: &[Impact],
    ) -> Result<Phase, Error> {
        let request = proposal.request;
        if let Some(tx) = &self.pending {
            if tx.proposal.request.sequence != request.sequence {
                return Err(Error::Busy);
            }
            if tx.proposal != proposal
                || tx.reads != reads
                || !tx
                    .impacts
                    .iter()
                    .flatten()
                    .map(|state| state.impact)
                    .eq(impacts.iter().copied())
            {
                return Err(Error::Conflict);
            }
            return Ok(tx.phase);
        }
        if let Some((last, phase)) = self.last_terminal {
            if last.sequence == request.sequence {
                return if last == request {
                    Ok(phase)
                } else {
                    Err(Error::Conflict)
                };
            }
        }
        if request.sequence <= self.last_request {
            return Err(Error::Stale);
        }
        let next_epoch = self
            .configured
            .epoch()
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        if proposal.target.epoch() != next_epoch
            || proposal.approved_by.configured != self.configured
        {
            return Err(Error::Stale);
        }
        if request.digest == [0; 32]
            || proposal.approved_by.epoch == 0
            || !proposal.approved_by.subject.valid()
        {
            return Err(Error::Invalid);
        }
        if impacts.len() > N {
            return Err(Error::Capacity);
        }
        let mut entries = [const { None }; N];
        let mut previous = 0;
        for (slot, impact) in entries.iter_mut().zip(impacts) {
            if !impact.object.valid() || !impact.executor.valid() || impact.object.id <= previous {
                return Err(Error::Invalid);
            }
            *slot = Some(ApplyState {
                impact: *impact,
                evidence: None,
            });
            previous = impact.object.id;
        }
        self.pending = Some(Transaction {
            proposal,
            reads,
            impacts: entries,
            phase: Phase::Proposed,
            reservation: None,
            commit_unknown: false,
            abort_started: false,
        });
        Ok(Phase::Proposed)
    }

    pub fn validate(
        &mut self,
        request: Request,
        current: ChangeAuthority,
        read: impl FnMut(u16, Identity) -> Option<u64>,
        authorize_current: impl FnOnce(Proposal) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self.require(request, Phase::Proposed)?;
        tx.revalidate(current, read)?;
        authorize_current(tx.proposal)?;
        tx.phase = Phase::Validated;
        self.last_request = request.sequence;
        Ok(())
    }

    /// Reserve exact protected custody under the current dependency gates.
    /// An error from the reservation owner leaves no new obligations.
    pub fn prepare(
        &mut self,
        request: Request,
        current: ChangeAuthority,
        read: impl FnMut(u16, Identity) -> Option<u64>,
        reservation: Identity,
        reserve: impl FnOnce(Proposal, Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !reservation.valid() {
            return Err(Error::Invalid);
        }
        let tx = self.require(request, Phase::Validated)?;
        tx.revalidate(current, read)?;
        reserve(tx.proposal, reservation)?;
        tx.reservation = Some(reservation);
        tx.phase = Phase::Prepared;
        Ok(())
    }

    /// Re-check live authority and dependency reads through the durable
    /// linearization point. An ambiguous write blocks admission and cannot
    /// be replayed until independent durable reconciliation.
    pub fn commit(
        &mut self,
        request: Request,
        current: ChangeAuthority,
        read: impl FnMut(u16, Identity) -> Option<u64>,
        authorize_current: impl FnOnce(Proposal) -> Result<(), Error>,
        persist: impl FnOnce(Proposal, Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self.require(request, Phase::Prepared)?;
        if tx.commit_unknown {
            return Err(Error::Unknown);
        }
        if tx.abort_started {
            return Err(Error::Busy);
        }
        tx.revalidate(current, read)?;
        authorize_current(tx.proposal)?;
        let reservation = tx.reservation.ok_or(Error::Stale)?;
        tx.commit_unknown = true;
        persist(tx.proposal, reservation)?;
        self.configured = tx.confirm_commit();
        Ok(())
    }

    pub fn reconcile_commit(
        &mut self,
        request: Request,
        verify_durable: impl FnOnce(Proposal) -> Result<CommitEvidence, Error>,
    ) -> Result<(), Error> {
        let tx = self.require(request, Phase::Prepared)?;
        if !tx.commit_unknown {
            return Err(Error::Invalid);
        }
        match verify_durable(tx.proposal)? {
            CommitEvidence::Committed => self.configured = tx.confirm_commit(),
            CommitEvidence::NoEffect => tx.commit_unknown = false,
        }
        Ok(())
    }

    pub fn begin_draining(&mut self, request: Request) -> Result<(), Error> {
        self.require(request, Phase::Committed)?.phase = Phase::Draining;
        Ok(())
    }

    /// Record only hardware, storage or service work verified by the real
    /// executor's gate. Stale or conflicting receipts cannot release a slot.
    pub fn record_applied(
        &mut self,
        executor: Identity,
        receipt: ApplyReceipt,
        verify_apply: impl FnOnce(ApplyReceipt) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self.require(receipt.request, Phase::Draining)?;
        if receipt.profile != tx.proposal.target || receipt.evidence_digest == [0; 32] {
            return Err(Error::Stale);
        }
        let target = tx
            .impacts
            .iter_mut()
            .flatten()
            .find(|state| state.impact.object == receipt.object)
            .ok_or(Error::Stale)?;
        if executor != target.impact.executor {
            return Err(Error::Unauthorized);
        }
        if let Some(evidence) = target.evidence {
            return if evidence == receipt.evidence_digest {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        verify_apply(receipt)?;
        target.evidence = Some(receipt.evidence_digest);
        Ok(())
    }

    /// All participants have confirmed APPLY. The owner also verifies that
    /// real old obligations and references are safe to release.
    pub fn activate(
        &mut self,
        request: Request,
        complete_handoff: impl FnOnce(Proposal, Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self.require(request, Phase::Draining)?;
        if tx
            .impacts
            .iter()
            .flatten()
            .any(|state| state.evidence.is_none())
        {
            return Err(Error::Busy);
        }
        complete_handoff(tx.proposal, tx.reservation.ok_or(Error::Stale)?)?;
        self.effective = self.configured;
        self.pending = None;
        self.last_terminal = Some((request, Phase::Active));
        Ok(())
    }

    /// Only uncommitted work may abort. The protected reservation owner
    /// releases exactly the resources belonging to this transaction. A
    /// failed release may be retried against the same idempotent owner.
    pub fn abort(
        &mut self,
        request: Request,
        release: impl FnOnce(Proposal, Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self.pending_request(request)?;
        if !matches!(
            tx.phase,
            Phase::Proposed | Phase::Validated | Phase::Prepared
        ) || tx.commit_unknown
        {
            return Err(Error::Busy);
        }
        if let Some(reservation) = tx.reservation {
            tx.abort_started = true;
            release(tx.proposal, reservation)?;
        }
        if tx.phase != Phase::Proposed {
            self.last_terminal = Some((request, Phase::Aborted));
        }
        self.pending = None;
        Ok(())
    }

    fn pending_request(&mut self, request: Request) -> Result<&mut Transaction<N>, Error> {
        let tx = self
            .pending
            .as_mut()
            .filter(|tx| tx.proposal.request.sequence == request.sequence)
            .ok_or(Error::Stale)?;
        if tx.proposal.request != request {
            return Err(Error::Conflict);
        }
        Ok(tx)
    }

    fn require(&mut self, request: Request, phase: Phase) -> Result<&mut Transaction<N>, Error> {
        let tx = self.pending_request(request)?;
        if tx.phase != phase {
            return Err(Error::Busy);
        }
        Ok(tx)
    }
}

impl<const N: usize> Transaction<N> {
    fn confirm_commit(&mut self) -> ProfileVersion {
        self.commit_unknown = false;
        self.phase = Phase::Committed;
        self.proposal.target
    }

    fn revalidate(
        &self,
        current: ChangeAuthority,
        read: impl FnMut(u16, Identity) -> Option<u64>,
    ) -> Result<(), Error> {
        if current != self.proposal.approved_by {
            return Err(Error::Unauthorized);
        }
        self.reads.revalidate(read)
    }
}
