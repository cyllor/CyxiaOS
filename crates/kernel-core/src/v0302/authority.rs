//! Candidate F11 §6.4 scope authority and publication custody.
//!
//! One protected EL1 owner supplies live endpoint, object, budget and
//! dependency facts and holds the relevant gates through each operation.
//! These values have no wire representation. Legacy callers cannot create
//! bindings by filling reserved fields or referring to their execution CPU.

use crate::{
    control_plane::{Identity, distinct_control_roles},
    security::Error,
};

use super::{configuration::ProfileVersion, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub subject: Identity,
    pub capability: Identity,
}

impl Endpoint {
    fn valid(self) -> bool {
        self.subject.valid() && self.capability.valid()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Roles {
    pub controller: Endpoint,
    pub publisher: Endpoint,
}

impl Roles {
    fn valid(self, supervisor: Endpoint) -> bool {
        self.controller.valid()
            && self.publisher.valid()
            && supervisor.valid()
            && distinct_control_roles(
                self.controller.subject,
                self.publisher.subject,
                Some(supervisor.subject),
            )
            && self.controller.capability.id != self.publisher.capability.id
            && self.controller.capability.id != supervisor.capability.id
            && self.publisher.capability.id != supervisor.capability.id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dependency {
    pub kind: u16,
    pub object: Identity,
    pub version: u64,
}

/// Canonically ordered protected reads. The declared bound is per build, not
/// derived from CPU count or a legacy wire width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadSet<const N: usize> {
    entries: [Option<Dependency>; N],
}

impl<const N: usize> ReadSet<N> {
    pub fn new(dependencies: &[Dependency]) -> Result<Self, Error> {
        if dependencies.len() > N {
            return Err(Error::Capacity);
        }
        let mut entries = [None; N];
        let mut previous = None;
        for (slot, dependency) in entries.iter_mut().zip(dependencies) {
            let key = (dependency.kind, dependency.object.id);
            if dependency.kind == 0
                || !dependency.object.valid()
                || dependency.version == 0
                || previous.is_some_and(|prior| prior >= key)
            {
                return Err(Error::Invalid);
            }
            *slot = Some(*dependency);
            previous = Some(key);
        }
        Ok(Self { entries })
    }

    pub fn revalidate(
        &self,
        mut current: impl FnMut(u16, Identity) -> Option<u64>,
    ) -> Result<(), Error> {
        for dependency in self.entries.iter().flatten() {
            if current(dependency.kind, dependency.object) != Some(dependency.version) {
                return Err(Error::Stale);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestKey {
    pub boot_epoch: u64,
    pub scope: Identity,
    pub authority_epoch: u64,
    pub sequence: u64,
    pub request_digest: [u8; 32],
}

/// Resolved under the object's real owner gate. Controller is the endpoint
/// that owns this immutable decision, as confirmed by the capability table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingFacts {
    pub scope: Identity,
    pub object: Identity,
    pub controller: Endpoint,
    pub config: ProfileVersion,
    pub rules: ProfileVersion,
    pub owner_epoch: u64,
    pub topology_epoch: Option<u64>,
    pub budget_grant: Identity,
    pub expires_at: Instant,
    pub model: Option<ProfileVersion>,
    pub candidates_digest: [u8; 32],
    pub plan_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    Registered,
    Published,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    Guard(Error),
    CrossScopeUnsupported,
}

impl From<Error> for RegisterError {
    fn from(error: Error) -> Self {
        Self::Guard(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlBinding<const N: usize> {
    key: RequestKey,
    facts: BindingFacts,
    dependencies: ReadSet<N>,
}

impl<const N: usize> ControlBinding<N> {
    pub fn key(&self) -> RequestKey {
        self.key
    }

    pub fn facts(&self) -> BindingFacts {
        self.facts
    }
}

struct Pending<const N: usize> {
    binding: ControlBinding<N>,
    state: Publication,
}

/// One scope row in the protected registry. Its single publication slot
/// stays charged until exact terminal proof or verified no-effect discard.
pub struct ScopeAuthority<const N: usize> {
    scope: Identity,
    boot: u64,
    epoch: u64,
    roles: Roles,
    supervisor: Endpoint,
    fenced: bool,
    last_sequence: u64,
    last_time: Option<Instant>,
    pending: Option<Pending<N>>,
}

/// Own one registry per protection domain. Scope IDs cannot be registered
/// twice, including under a different generation. Retirement and slot reuse
/// require a separate directory/custody protocol.
pub struct ScopeAuthorities<const SCOPES: usize, const DEPS: usize> {
    rows: [Option<ScopeAuthority<DEPS>>; SCOPES],
}

impl<const SCOPES: usize, const DEPS: usize> ScopeAuthorities<SCOPES, DEPS> {
    pub const fn new() -> Self {
        Self {
            rows: [const { None }; SCOPES],
        }
    }

    pub fn bind(
        &mut self,
        scope: Identity,
        boot: u64,
        epoch: u64,
        roles: Roles,
        supervisor: Endpoint,
    ) -> Result<&mut ScopeAuthority<DEPS>, Error> {
        if !scope.valid() || boot == 0 || epoch == 0 || !roles.valid(supervisor) {
            return Err(Error::Invalid);
        }
        if self
            .rows
            .iter()
            .flatten()
            .any(|row| row.scope.id == scope.id)
        {
            return Err(Error::Conflict);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.is_none())
            .ok_or(Error::Capacity)?;
        Ok(row.insert(ScopeAuthority {
            scope,
            boot,
            epoch,
            roles,
            supervisor,
            fenced: false,
            last_sequence: 0,
            last_time: None,
            pending: None,
        }))
    }

    pub fn get_mut(&mut self, scope: Identity) -> Result<&mut ScopeAuthority<DEPS>, Error> {
        let row = self
            .rows
            .iter_mut()
            .flatten()
            .find(|row| row.scope.id == scope.id)
            .ok_or(Error::Unauthorized)?;
        if row.scope != scope {
            return Err(Error::Stale);
        }
        Ok(row)
    }

    /// During deployment, distinct rows can be lent to distinct owner gates
    /// without holding a global mutable registry lock on their hot paths.
    pub fn scopes_mut(&mut self) -> impl Iterator<Item = &mut ScopeAuthority<DEPS>> {
        self.rows.iter_mut().flatten()
    }
}

impl<const SCOPES: usize, const DEPS: usize> Default for ScopeAuthorities<SCOPES, DEPS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ScopeAuthority<N> {
    pub fn scope(&self) -> Identity {
        self.scope
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn status(&self, caller: Endpoint, key: RequestKey) -> Result<Publication, Error> {
        self.require_supervisor(caller)?;
        Ok(self.pending(key)?.state)
    }

    /// Freeze one complete protected request inside a single scope. The
    /// caller provides the canonical set of all participating scopes.
    pub fn register(
        &mut self,
        caller: Endpoint,
        request: RequestKey,
        facts: BindingFacts,
        plan_scopes: &[Identity],
        dependencies: ReadSet<N>,
        now: Instant,
    ) -> Result<ControlBinding<N>, RegisterError> {
        self.check_current(caller, self.roles.controller, request, facts, now)?;
        if plan_scopes.len() > 1 {
            return Err(RegisterError::CrossScopeUnsupported);
        }
        if plan_scopes != [self.scope] {
            return Err(Error::Unauthorized.into());
        }
        let binding = ControlBinding {
            key: request,
            facts,
            dependencies,
        };
        if let Some(pending) = &self.pending {
            if pending.binding == binding {
                if pending.state == Publication::Unknown {
                    return Err(Error::Unknown.into());
                }
                return Ok(binding);
            }
            let error = if pending.binding.key.authority_epoch == request.authority_epoch
                && pending.binding.key.sequence == request.sequence
            {
                Error::Conflict
            } else {
                Error::Busy
            };
            return Err(error.into());
        }
        if request.sequence <= self.last_sequence {
            return Err(Error::Stale.into());
        }
        self.last_sequence = request.sequence;
        self.pending = Some(Pending {
            binding,
            state: Publication::Registered,
        });
        Ok(binding)
    }

    /// Recheck scoped authority under the same protected gates as the native
    /// desired publication. Callback failure retains UNKNOWN and its evidence.
    pub fn publish(
        &mut self,
        caller: Endpoint,
        binding: ControlBinding<N>,
        mut current: BindingFacts,
        now: Instant,
        read_dependency: impl FnMut(u16, Identity) -> Option<u64>,
        publish_desired: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Publication, Error> {
        self.check_current(caller, self.roles.publisher, binding.key, current, now)?;
        if binding.facts.model.is_none() {
            current.model = None;
        }
        if binding.facts.topology_epoch.is_none() {
            current.topology_epoch = None;
        }
        if current != binding.facts || self.pending(binding.key)?.binding != binding {
            return Err(Error::Stale);
        }
        binding.dependencies.revalidate(read_dependency)?;
        let pending = self.pending.as_mut().ok_or(Error::Stale)?;
        match pending.state {
            Publication::Published => return Ok(Publication::Published),
            Publication::Unknown => return Err(Error::Unknown),
            Publication::Registered => {}
        }
        pending.state = Publication::Unknown;
        publish_desired()?;
        pending.state = Publication::Published;
        Ok(Publication::Published)
    }

    pub fn fence(&mut self, caller: Endpoint) -> Result<(), Error> {
        self.require_supervisor(caller)?;
        self.fenced = true;
        Ok(())
    }

    /// The trusted verifier closes every old gate, confirms reserved supply
    /// and accounts for any retained request. A lease timeout is no proof.
    /// Old publication or UNKNOWN custody remains under the original key.
    pub fn transfer(
        &mut self,
        caller: Endpoint,
        next_epoch: u64,
        next: Roles,
        verify: impl FnOnce(Identity, u64, Roles, Roles) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.require_supervisor(caller)?;
        if !self.fenced {
            return Err(Error::Busy);
        }
        let expected = self.epoch.checked_add(1).ok_or(Error::Exhausted)?;
        if next_epoch != expected || next == self.roles || !next.valid(self.supervisor) {
            return Err(Error::Stale);
        }
        verify(self.scope, self.epoch, self.roles, next)?;
        self.roles = next;
        self.epoch = next_epoch;
        self.last_sequence = 0;
        self.last_time = None;
        self.fenced = false;
        Ok(())
    }

    /// Release only after the native owner verifies actual terminal evidence
    /// or authenticated no-effect discard, and records it in the owning
    /// completion ledger before releasing the original budget.
    pub fn settle(
        &mut self,
        caller: Endpoint,
        key: RequestKey,
        verify: impl FnOnce(ControlBinding<N>, Publication) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.require_supervisor(caller)?;
        let pending = self.pending(key)?;
        verify(pending.binding, pending.state)?;
        self.pending = None;
        Ok(())
    }

    fn pending(&self, key: RequestKey) -> Result<&Pending<N>, Error> {
        self.pending
            .as_ref()
            .filter(|pending| pending.binding.key == key)
            .ok_or(Error::Stale)
    }

    fn require_supervisor(&self, caller: Endpoint) -> Result<(), Error> {
        if caller != self.supervisor {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn check_current(
        &mut self,
        caller: Endpoint,
        required: Endpoint,
        key: RequestKey,
        facts: BindingFacts,
        now: Instant,
    ) -> Result<(), Error> {
        if caller != required
            || facts.controller != self.roles.controller
            || facts.scope != self.scope
        {
            return Err(Error::Unauthorized);
        }
        if key.scope != self.scope
            || key.boot_epoch != self.boot
            || key.authority_epoch != self.epoch
        {
            return Err(Error::Stale);
        }
        if self.fenced {
            return Err(Error::Busy);
        }
        if key.sequence == 0
            || key.request_digest == [0; 32]
            || !facts.object.valid()
            || facts.owner_epoch == 0
            || facts.topology_epoch == Some(0)
            || !facts.budget_grant.valid()
            || facts.candidates_digest == [0; 32]
            || facts.plan_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        if now.timebase != facts.expires_at.timebase
            || self
                .last_time
                .is_some_and(|prior| prior.timebase != now.timebase || prior.time > now.time)
        {
            return Err(Error::Stale);
        }
        self.last_time = Some(now);
        if now.time >= facts.expires_at.time {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
