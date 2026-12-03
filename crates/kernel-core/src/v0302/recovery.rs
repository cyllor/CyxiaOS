//! F14 §§10.4–10.5 custody of a registered local incident and its impact set.
//!
//! The privileged fault handler supplies a consistent inventory of affected
//! scopes and all outstanding work, including shared dependencies. This ledger
//! tracks recovery evidence separately from the authorization to reopen any
//! ordinary admission gate. Hardware facts come from the appropriate backend.
use super::topology::CpuRef;
use crate::{
    control_plane::Identity,
    security::{
        Error,
        recovery_proof_v2::{CompletionAuthority, CompletionDomain},
    },
};
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Incident {
    pub boot_epoch: NonZeroU64,
    pub sequence: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Cpu(CpuRef),
    Authority(Identity),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requirement {
    OwnerStopped,
    AuthorityFenced,
    LocksQuiescent,
    Tlb(CpuRef),
    Dma,
    Journal,
}

/// Keys include the original owner and object generations, and the operation
/// sequence within that object. Adapter-specific receipts must be checked
/// against this exact obligation before entering the recovery path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Obligation {
    pub scope: Identity,
    pub owner: Identity,
    pub owner_epoch: NonZeroU64,
    pub object: Identity,
    pub operation: NonZeroU64,
    pub requirement: Requirement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    OwnerStopped,
    AuthorityFenced,
    LocksQuiescent,
    TlbAck {
        cpu: CpuRef,
        source: CompletionAuthority,
    },
    Dma(CompletionAuthority),
    Journal(CompletionAuthority),
}

impl Evidence {
    fn proves(self, requirement: Requirement) -> bool {
        match (self, requirement) {
            (Self::OwnerStopped, Requirement::OwnerStopped)
            | (Self::AuthorityFenced, Requirement::AuthorityFenced)
            | (Self::LocksQuiescent, Requirement::LocksQuiescent) => true,
            (Self::TlbAck { cpu, source }, Requirement::Tlb(expected)) => {
                cpu == expected && source.completion_domain() == Some(CompletionDomain::Tlb)
            }
            (Self::Dma(source), Requirement::Dma) => {
                source.completion_domain() == Some(CompletionDomain::Dma)
            }
            (Self::Journal(source), Requirement::Journal) => {
                source.completion_domain() == Some(CompletionDomain::Journal)
            }
            _ => false,
        }
    }
}

/// A receipt supplied by the owner of the real fence or completion mechanism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub incident: Incident,
    pub obligation: Obligation,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeStatus {
    Unaffected,
    Pending,
    Reconciled,
}

/// The held CPU incarnation passed the physical stop and full custody gates.
pub struct CpuRetirement(CpuRef);

impl CpuRetirement {
    pub const fn cpu(&self) -> CpuRef {
        self.0
    }
}

#[derive(Clone, Copy)]
struct Record {
    obligation: Obligation,
    satisfied: bool,
}

pub struct Impact<const N: usize> {
    incident: Incident,
    fault: Fault,
    physical_stop_confirmed: bool,
    cpu_census_sealed: bool,
    records: [Option<Record>; N],
}

impl<const N: usize> Impact<N> {
    /// Build an impact set under the protected inventory owner. If any
    /// dependency is unaccounted for, the caller must keep the affected gate
    /// closed. A truncated inventory cannot establish local scope safety.
    pub fn capture(
        incident: Incident,
        fault: Fault,
        affected: &[Obligation],
    ) -> Result<Self, Error> {
        if affected.len() > N {
            return Err(Error::Capacity);
        }
        if let Fault::Authority(scope) = fault {
            if !scope.valid()
                || !affected.iter().any(|row| {
                    row.scope == scope && row.requirement == Requirement::AuthorityFenced
                })
            {
                return Err(Error::Invalid);
            }
        }
        let mut records = [None; N];
        for (index, &row) in affected.iter().enumerate() {
            if !row.scope.valid() || !row.owner.valid() || !row.object.valid() {
                return Err(Error::Invalid);
            }
            if affected[..index].contains(&row) {
                return Err(Error::Conflict);
            }
            records[index] = Some(Record {
                obligation: row,
                satisfied: false,
            });
        }
        Ok(Self {
            incident,
            fault,
            physical_stop_confirmed: false,
            cpu_census_sealed: false,
            records,
        })
    }

    /// Called only after the platform confirmed physical isolation of the
    /// exact CPU incarnation. The operation settles no associated execution,
    /// lock, endpoint, TLB, DMA, or durable journal obligation.
    pub fn confirm_physical_stop(&mut self, incident: Incident, cpu: CpuRef) -> Result<(), Error> {
        if incident != self.incident || self.fault != Fault::Cpu(cpu) {
            return Err(Error::Stale);
        }
        self.physical_stop_confirmed = true;
        Ok(())
    }

    /// Recheck the complete custody inventory after the CPU stopped. The
    /// protected adapter supplies all tracked dependencies, including those
    /// already settled with receipts. An explicitly verified empty census
    /// is valid. Omission of the census check leaves retirement blocked.
    pub fn seal_cpu_census(
        &mut self,
        incident: Incident,
        cpu: CpuRef,
        verified: &[Obligation],
    ) -> Result<(), Error> {
        if incident != self.incident || self.fault != Fault::Cpu(cpu) {
            return Err(Error::Stale);
        }
        if !self.physical_stop_confirmed {
            return Err(Error::Busy);
        }
        let mut records = self.records.iter().flatten();
        if records.clone().count() != verified.len()
            || !records.all(|row| verified.contains(&row.obligation))
        {
            return Err(Error::Conflict);
        }
        self.cpu_census_sealed = true;
        Ok(())
    }

    /// Returns whether this receipt newly settled an obligation. Exact retries
    /// are harmless and another incident cannot settle a retained obligation.
    pub fn confirm(&mut self, receipt: Receipt) -> Result<bool, Error> {
        if receipt.incident != self.incident {
            return Err(Error::Stale);
        }
        let record = self
            .records
            .iter_mut()
            .flatten()
            .find(|row| row.obligation == receipt.obligation)
            .ok_or(Error::Stale)?;
        if !receipt.evidence.proves(record.obligation.requirement) {
            return Err(Error::Unauthorized);
        }
        let first = !record.satisfied;
        record.satisfied = true;
        Ok(first)
    }

    pub fn outstanding(&self) -> impl Iterator<Item = Obligation> + '_ {
        self.records
            .iter()
            .flatten()
            .filter(|row| !row.satisfied)
            .map(|row| row.obligation)
    }

    fn cpu_safe(&self) -> bool {
        !matches!(self.fault, Fault::Cpu(_))
            || (self.physical_stop_confirmed && self.cpu_census_sealed)
    }

    /// Indicates reconciliation against the captured snapshot only. An
    /// affected scope still needs current authority and confirmed APPLY for
    /// admission to reopen. A replacement generation of an affected scope
    /// must be reassessed rather than becoming implicitly unaffected.
    pub fn scope_status(&self, scope: Identity) -> ScopeStatus {
        let mut affected = false;
        for row in self
            .records
            .iter()
            .flatten()
            .filter(|row| row.obligation.scope.id == scope.id)
        {
            affected = true;
            if row.obligation.scope != scope || !row.satisfied || !self.cpu_safe() {
                return ScopeStatus::Pending;
            }
        }
        if affected {
            ScopeStatus::Reconciled
        } else {
            ScopeStatus::Unaffected
        }
    }

    pub fn reconciled(&self) -> bool {
        self.cpu_safe() && self.outstanding().next().is_none()
    }

    pub fn cpu_retirement(&self) -> Result<CpuRetirement, Error> {
        match self.fault {
            Fault::Cpu(cpu) if self.reconciled() => Ok(CpuRetirement(cpu)),
            Fault::Cpu(_) => Err(Error::Unknown),
            Fault::Authority(_) => Err(Error::Unauthorized),
        }
    }
}
