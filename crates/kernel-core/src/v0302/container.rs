//! CPU eligibility and time delegation for a native container scope (SAD §15.1).
//!
//! A protected parent owns the topology, scope authorization and budget. A
//! container uses an existing delegation under that budget's cadence. The
//! configuration retains the CPU references for the life of the delegation.

use super::{
    authority::Endpoint,
    budget::{BudgetLedger, Error as BudgetError, GrantKey, Limit, Pool, Shard, Turn},
    time::Instant,
    topology::{CpuRef, CpuTopology, Requirements},
};
use crate::control_plane::Identity;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Ineligible,
    Budget(BudgetError),
}

#[derive(Clone, Copy)]
pub struct Admission<'a> {
    pub parent_scope: Identity,
    pub scope: Shard,
    pub holder: Endpoint,
    pub cpus: &'a [CpuRef],
    pub limit: Limit,
}

#[derive(Clone, Copy)]
pub struct TurnRequest {
    pub holder: Endpoint,
    pub cpu: CpuRef,
    pub now: Instant,
    pub requested_ns: u64,
}

/// The delegation lives in the parent's ledger and survives a service
/// interruption when the parent resumes that ledger.
#[must_use = "retain the scope registration while its delegated budget is active"]
pub struct ContainerBudget<'a> {
    admission: Admission<'a>,
    grant: GrantKey,
}

impl<'a> ContainerBudget<'a> {
    /// The protected scope gate verifies the parent/child relationship and
    /// the namespace, capability, file and network bindings for this request.
    pub fn admit<const S: usize, const T: usize, const N: usize>(
        parent: &mut BudgetLedger<S, T>,
        topology: &CpuTopology<N>,
        parent_requirements: Requirements<'_>,
        admission: Admission<'a>,
        authorize_scope: impl FnOnce(GrantKey, Admission<'a>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if parent.pool() != Pool::Ordinary {
            return Err(Error::Unauthorized);
        }
        if !admission.parent_scope.valid()
            || !admission.scope.id.valid()
            || admission.parent_scope.id == admission.scope.id.id
            || !admission.holder.subject.valid()
            || !admission.holder.capability.valid()
            || admission.cpus.is_empty()
            || admission.cpus.len() > N
            || admission.limit.parallel > admission.cpus.len()
        {
            return Err(Error::Invalid);
        }
        let grant = parent.key();
        authorize_scope(grant, admission)?;
        for (index, &cpu) in admission.cpus.iter().enumerate() {
            if !topology.permits(cpu, parent_requirements)
                || admission.cpus[..index]
                    .iter()
                    .any(|prior| prior.id() == cpu.id())
            {
                return Err(Error::Ineligible);
            }
        }
        parent
            .delegate(admission.scope, admission.limit)
            .map_err(Error::Budget)?;
        Ok(Self { admission, grant })
    }

    /// The protected scope gate rechecks the container and grant against the
    /// active configuration on each admission. The scheduler supplies the
    /// current parent placement restrictions.
    pub fn reserve<const S: usize, const T: usize, const N: usize>(
        &self,
        parent: &mut BudgetLedger<S, T>,
        topology: &CpuTopology<N>,
        parent_requirements: Requirements<'_>,
        request: TurnRequest,
        authorize_scope: impl FnOnce(GrantKey, Admission<'a>) -> Result<(), Error>,
    ) -> Result<Turn, Error> {
        if request.holder != self.admission.holder
            || parent.key() != self.grant
            || parent.pool() != Pool::Ordinary
        {
            return Err(Error::Unauthorized);
        }
        authorize_scope(self.grant, self.admission)?;
        if !self.admission.cpus.contains(&request.cpu)
            || !topology.permits(request.cpu, parent_requirements)
        {
            return Err(Error::Ineligible);
        }
        parent
            .reserve(
                Some(self.admission.scope),
                request.cpu,
                request.now,
                request.requested_ns,
            )
            .map_err(Error::Budget)
    }
}
