//! Default-off A09/W07 candidate: hand a pristine real `Cpu0BudgetLedger`
//! over to one parent-domain `DomainBudget` at the next-round admission
//! boundary.
//!
//! Compiled only with the explicitly chosen `unified-cpu-pool` Cargo feature.
//! The default `Cpu0BudgetLedger` implementation, its fixed CPU0 checks,
//! `BUSINESS_MASK` and its 100 ms classes are unchanged and this boundary has
//! no production caller. These are host-model candidate methods; they do not
//! capture a native stop proof or establish G1-IF-01.
//!
//! The handoff consumes the legacy ledger only on success and requires it to
//! be pristine: a ledger which already has window, reservation, active-turn
//! or lifetime state cannot start this candidate without silently losing that
//! history. Every failure returns the unchanged legacy ledger with the error,
//! so a used turn can still settle/cancel on its original authority and no
//! consumption is discarded. The target ledger is issued by the shared
//! boot-scoped `GrantRegistry`, which refuses a repeated grant key; the legacy
//! ledger is not `Clone`.
//! After the handoff the one `DomainBudget` is the only accounting ledger for
//! the candidate round. Admission keeps the real manifest holder/role/class
//! checks, but all numeric limits (cadence, parent limit, per-CPU supply and
//! system reserve, subject quota) come from the caller's deployment profile.
//! No legacy fixed per-CPU promise constant is copied here.
//!
//! Not yet covered by this slice: the legacy per-class/per-role 100 ms
//! window quotas, per-domain decision credit and continuous coordination gap
//! accounting. A call-site cutover must port or replace those in the same
//! reviewed batch before the native `Budget` can stop using `Cpu0BudgetLedger`.

use super::{Class, Cpu0BudgetLedger, Identity, Role, ValidatedRoleManifest};
use crate::v0302::{
    budget::{
        Cadence, Error as ModelError, GrantKey, GrantRegistry, Interval, Limit,
        domain_budget::{DomainBudget, Settlement, Turn as DomainTurn},
    },
    time::{ExecutionSample, Instant},
    topology::CpuRef,
};
use core::num::NonZeroU64;

/// Caller-supplied values for the single candidate ledger. This is derived
/// from a deployment profile; no value is a built-in per-CPU promise.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainProfile {
    pub key: GrantKey,
    pub cadence: Cadence,
    pub total: Limit,
    pub owner_epoch: NonZeroU64,
}

/// A candidate role admission bound to one exact `DomainBudget` turn and to
/// the manifest context used for the admission. The subject is `actor`, so
/// all CPUs executing this subject accumulate in the same subject and parent
/// account. `admitted_ns` is the actual reservation after the strict checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoleTurn {
    turn: DomainTurn,
    class: Class,
    role_index: usize,
    domain: u16,
    requested_ns: u64,
    admitted_ns: u64,
}

impl RoleTurn {
    pub const fn turn(self) -> DomainTurn {
        self.turn
    }

    pub const fn class(self) -> Class {
        self.class
    }

    pub const fn role_index(self) -> usize {
        self.role_index
    }

    pub const fn domain(self) -> u16 {
        self.domain
    }

    pub const fn requested_ns(self) -> u64 {
        self.requested_ns
    }

    pub const fn admitted_ns(self) -> u64 {
        self.admitted_ns
    }

    pub const fn subject(self) -> Identity {
        self.turn.subject()
    }

    pub const fn cpu(self) -> CpuRef {
        self.turn.cpu()
    }

    pub const fn deadline(self) -> Instant {
        self.turn.deadline()
    }
}

/// A default-off candidate ledger whose only accounting authority is one
/// `DomainBudget`. It is returned only by consuming a pristine
/// `Cpu0BudgetLedger`; the legacy ledger is then gone, not kept as a second
/// consumable copy of the same credit.
pub struct DomainBudgetLedger<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize> {
    domain: DomainBudget<CPUS, SUBJECTS, TURNS>,
}

impl Cpu0BudgetLedger {
    /// W07 candidate handoff at the actual ledger boundary. A used default
    /// ledger is refused because `DomainBudget` has no class/window baseline
    /// to migrate; silently dropping that consumption would release credit.
    /// The legacy ledger is returned on every error (including a duplicate or
    /// invalid grant profile refused by the registry) and is unchanged; its
    /// window, active turn, spent counters and lifetime totals remain
    /// available for settlement or a later valid handoff.
    pub fn into_domain_ledger<
        const CPUS: usize,
        const SUBJECTS: usize,
        const TURNS: usize,
        const GRANTS: usize,
    >(
        self,
        profile: DomainProfile,
        now: Instant,
        grants: &mut GrantRegistry<GRANTS>,
    ) -> Result<DomainBudgetLedger<CPUS, SUBJECTS, TURNS>, (ModelError, Self)> {
        if !self.is_pristine() {
            return Err((ModelError::Busy, self));
        }
        match grants.register_domain::<CPUS, SUBJECTS, TURNS>(
            profile.key,
            profile.cadence,
            profile.total,
            profile.owner_epoch,
            now,
        ) {
            Ok(domain) => Ok(DomainBudgetLedger { domain }),
            Err(error) => Err((error, self)),
        }
    }

    fn is_pristine(&self) -> bool {
        self.window.is_none()
            && self.last_ns == 0
            && self.serial == 0
            && self.active.is_none()
            && self.active_start_ns == 0
            && self.spent.iter().all(|value| *value == 0)
            && self.role_spent.iter().all(|value| *value == 0)
            && self.kernel_coordination_spent == 0
            && self.lifetime_spent.iter().all(|value| *value == 0)
            && self.max_window_upper_ns == 0
            && self.operations_seen == 0
            && self.security_count == 0
            && self.decision_spent.iter().all(|value| *value == 0)
            && !self.ordinary_closed
            && !self.continuous
    }
}

impl<const CPUS: usize, const SUBJECTS: usize, const TURNS: usize>
    DomainBudgetLedger<CPUS, SUBJECTS, TURNS>
{
    /// Register one exact CPU generation with caller-supplied finite supply.
    /// `supply_ns + system_reserve_ns` must fit the same profile cadence.
    pub fn register_cpu(
        &mut self,
        cpu: CpuRef,
        supply_ns: u64,
        system_reserve_ns: u64,
    ) -> Result<(), ModelError> {
        self.domain.register_cpu(cpu, supply_ns, system_reserve_ns)
    }

    /// Delegate one subject (the role actor identity) from the single parent
    /// limit. This is a set-up call, not a second consumable parent copy.
    pub fn delegate_subject(&mut self, subject: Identity, limit: Limit) -> Result<(), ModelError> {
        self.domain.delegate_subject(subject, limit)
    }

    /// Candidate admission at the real role-admission boundary. It keeps the
    /// validated manifest holder/role/class checks, then reserves against the
    /// one parent-domain ledger with the actor as its subject and the exact
    /// `CpuRef` as its execution CPU. The CPU0-only rejection of the legacy
    /// `reserve_indexed_role_with_wall` is deliberately not consulted here;
    /// the caller still has to pass a policy-qualified `CpuRef`.
    ///
    /// The single `DomainBudget` lease deadline doubles as the wall bound:
    /// the admission uses `min(requested_ns, wall_ns)` and refuses if the
    /// domain cannot reserve that entire amount. A partial reservation is
    /// cancelled immediately, so a capacity error releases no credit.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_indexed_role<const SERVICES: bool>(
        &mut self,
        manifest: &ValidatedRoleManifest<'_, SERVICES>,
        index: usize,
        actor: Identity,
        cpu: CpuRef,
        class: Class,
        domain_id: u16,
        requested_ns: u64,
        wall_ns: u64,
        now: Instant,
    ) -> Result<RoleTurn, ModelError> {
        if requested_ns == 0 || wall_ns == 0 {
            return Err(ModelError::Invalid);
        }
        let member = manifest
            .manifest()
            .members
            .get(index)
            .ok_or(ModelError::Unauthorized)?;
        if member.actor != actor {
            return Err(ModelError::Unauthorized);
        }
        let allowed = matches!(
            (member.role, class),
            (Role::Operations, Class::Operations | Class::Optional)
                | (Role::Security, Class::Security)
                | (
                    Role::DeterministicController | Role::Publisher,
                    Class::Decision
                )
                | (Role::Supervisor | Role::ModelManager, Class::Coordination)
                | (Role::Validator | Role::Learner, Class::Optional)
        );
        if !allowed {
            return Err(ModelError::Unauthorized);
        }
        match class {
            Class::Operations | Class::Security | Class::Decision => {
                if !(1..=15).contains(&domain_id) {
                    return Err(ModelError::Invalid);
                }
            }
            Class::Coordination | Class::Recovery | Class::Optional => {
                if domain_id != 0 {
                    return Err(ModelError::Invalid);
                }
            }
        }
        let bound = requested_ns.min(wall_ns);
        let turn = self.domain.reserve(actor, cpu, now, bound)?;
        if turn.reserved_ns() != bound {
            self.domain.cancel(turn, cpu)?;
            return Err(ModelError::Capacity);
        }
        Ok(RoleTurn {
            turn,
            class,
            role_index: index,
            domain: domain_id,
            requested_ns,
            admitted_ns: bound,
        })
    }

    /// Arm the exact in-flight domain turn and its deadline on the actual CPU.
    pub fn dispatch_role(
        &mut self,
        turn: RoleTurn,
        now: Instant,
        counter: ExecutionSample,
        arm_stop: impl FnOnce(CpuRef, Instant) -> Result<(), ModelError>,
    ) -> Result<(), ModelError> {
        self.domain.dispatch(turn.turn, now, counter, arm_stop)
    }

    /// Return a never-started reservation. No time is charged.
    pub fn cancel_role(&mut self, turn: RoleTurn, cpu: CpuRef) -> Result<(), ModelError> {
        self.domain.cancel(turn.turn, cpu)
    }

    /// Move a reservation before dispatch, retaining the one subject quota,
    /// permit and deadline. A running turn is refused by `DomainBudget`.
    pub fn migrate_role(
        &mut self,
        turn: RoleTurn,
        to: CpuRef,
        now: Instant,
    ) -> Result<RoleTurn, ModelError> {
        let moved = self.domain.migrate_reserved(turn.turn, to, now)?;
        Ok(RoleTurn {
            turn: moved,
            ..turn
        })
    }

    /// Settle the complete measured interval on its actual CPU. `before` and
    /// the optional boundary tail are attributed to `turn.turn.cpu()` (the
    /// actual CPU); a wrong CPU, malformed interval or refused stop proof
    /// leaves the reservation held for a later trustworthy retry.
    pub fn settle_role(
        &mut self,
        turn: RoleTurn,
        cpu: CpuRef,
        before: Interval,
        after: Option<Interval>,
        verify_stopped: impl FnOnce(DomainTurn) -> Result<(), ModelError>,
    ) -> Result<Settlement, ModelError> {
        self.domain
            .settle(turn.turn, cpu, before, after, verify_stopped)
    }

    /// Advance the candidate window only after all turns/debt are clear.
    pub fn roll_window(&mut self, now: Instant) -> Result<(), ModelError> {
        self.domain.roll_window(now)
    }

    /// Check the in-memory conservation equations of the single ledger.
    pub fn audit(&self) -> Result<(), ModelError> {
        self.domain.audit()
    }

    /// Read-only parent/subject/CPU accounting for observations and tests.
    pub fn parent(&self) -> &DomainBudget<CPUS, SUBJECTS, TURNS> {
        &self.domain
    }
}
