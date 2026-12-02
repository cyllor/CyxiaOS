//! Signed upper bound for the CPU0 D01 publication reference.
//!
//! The native owner embeds the lease in its existing registered plan row
//! under the owner serializer. The signed limit permits using that slot;
//! the actual slot and the registered gate still decide availability.

use super::publish::Reservation;
use crate::control_plane::{Error, Identity, apply_report_v1::PlanKey};

pub const PUBLICATION_REFERENCE: u16 = 1;

/// The registered EL1 owner derives these identities and digests from the
/// exact plan and its native registration. Admission and apply share them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanBinding {
    pub key: PlanKey,
    pub controller: Identity,
    pub holder: Identity,
    pub owner: Identity,
    pub target: Identity,
    pub plan_digest: [u8; 32],
    pub decisions_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Prepared,
    Unknown,
    Committed { plan_version: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prepared {
    Fresh(Reservation),
    ExactRetry(Reservation),
}

impl Prepared {
    pub fn reservation(self) -> Reservation {
        match self {
            Self::Fresh(reservation) | Self::ExactRetry(reservation) => reservation,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Return {
    Unused,
    /// The independent owner has terminal proof. `None` denotes a proven
    /// unaccepted UNKNOWN operation with no published version.
    Terminal {
        plan_version: Option<u64>,
    },
}

/// Pre-debit of the exact registered plan's publication reference. The
/// native owner keeps it in the same protected row until authoritative return.
#[derive(Debug)]
#[must_use = "retain the publication reference in its actual plan slot"]
pub struct PlanLease {
    binding: PlanBinding,
    reservation: Reservation,
    state: State,
}

impl PlanLease {
    pub fn binding(&self) -> PlanBinding {
        self.binding
    }

    pub fn reservation(&self) -> Reservation {
        self.reservation
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The preallocated reference belongs to the CPU0 root ledger.
    pub const fn shard(&self) -> u16 {
        0
    }
}

/// One boot-registered CPU0 owner. Occupancy lives exclusively in the native
/// plan row supplied to `prepare`; this book retains only scope and ID history.
pub struct PlanSlot {
    scope: Option<(u64, u64)>,
    last_id: u64,
}

impl Default for PlanSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl PlanSlot {
    pub const fn new() -> Self {
        Self {
            scope: None,
            last_id: 0,
        }
    }

    /// CPU0 boot calls this after verifying the signed grant for its one
    /// existing target and controller epoch. An unsigned profile stays closed.
    pub fn install_limit(
        &mut self,
        boot_epoch: u64,
        controller_epoch: u64,
        max_units: u16,
    ) -> Result<(), Error> {
        if boot_epoch == 0 || controller_epoch == 0 || max_units != 1 {
            return Err(Error::Invalid);
        }
        match self.scope {
            None => self.scope = Some((boot_epoch, controller_epoch)),
            Some(scope) if scope == (boot_epoch, controller_epoch) => (),
            Some(_) => return Err(Error::Busy),
        }
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        self.scope.is_some()
    }

    /// The adapter passes the real plan slot and calls its native REGISTER in
    /// `install`. A failing call may leave neither a live registration nor a
    /// plan publication. A successful callback returns the row containing
    /// the given lease; the slot and ID advance together under the owner gate.
    pub fn prepare<T>(
        &mut self,
        slot: &mut Option<T>,
        binding: PlanBinding,
        lease_of: impl for<'a> FnOnce(&'a T) -> Option<&'a PlanLease>,
        install: impl FnOnce(PlanLease) -> Result<T, Error>,
    ) -> Result<Prepared, Error> {
        self.check_binding(binding)?;
        if let Some(plan) = slot {
            let lease = lease_of(plan).ok_or(Error::Busy)?;
            if lease.binding.key != binding.key {
                return Err(Error::Busy);
            }
            self.check_lease(lease, binding, lease.reservation)?;
            if lease.state == State::Unknown {
                return Err(Error::NotReady);
            }
            return Ok(Prepared::ExactRetry(lease.reservation));
        }

        let id = self.last_id.checked_add(1).ok_or(Error::Exhausted)?;
        let reservation = Reservation {
            id,
            kind: PUBLICATION_REFERENCE,
            amount: 1,
        };
        let plan = install(PlanLease {
            binding,
            reservation,
            state: State::Prepared,
        })?;
        *slot = Some(plan);
        self.last_id = id;
        Ok(Prepared::Fresh(reservation))
    }

    fn check_binding(&self, binding: PlanBinding) -> Result<(), Error> {
        let scope = self.scope.ok_or(Error::NotReady)?;
        if !binding.key.valid()
            || !binding.controller.valid()
            || !binding.holder.valid()
            || !binding.owner.valid()
            || !binding.target.valid()
            || binding.plan_digest == [0; 32]
            || binding.decisions_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        if scope != (binding.key.boot_epoch, binding.key.controller_epoch)
            || binding.owner.generation != binding.key.boot_epoch
            || binding.target.generation != binding.key.boot_epoch
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn check_lease(
        &self,
        lease: &PlanLease,
        binding: PlanBinding,
        reservation: Reservation,
    ) -> Result<(), Error> {
        self.check_binding(binding)?;
        if lease.binding != binding
            || lease.reservation != reservation
            || reservation.id != self.last_id
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn validate_prepared(
        &self,
        lease: &PlanLease,
        binding: PlanBinding,
        reservation: Reservation,
    ) -> Result<(), Error> {
        self.check_lease(lease, binding, reservation)?;
        match lease.state {
            State::Prepared => Ok(()),
            State::Unknown => Err(Error::NotReady),
            State::Committed { .. } => Err(Error::Busy),
        }
    }

    /// Keep the reference charged after the adapter may have accepted work.
    pub fn mark_unknown(
        &self,
        lease: &mut PlanLease,
        binding: PlanBinding,
        reservation: Reservation,
    ) -> Result<(), Error> {
        self.check_lease(lease, binding, reservation)?;
        if matches!(lease.state, State::Committed { .. }) {
            return Err(Error::Busy);
        }
        lease.state = State::Unknown;
        Ok(())
    }

    /// A real publication or reconciled acceptance supplies the proof. A
    /// committed exact retry returns without a second accepted effect.
    pub fn commit_after_proof(
        &self,
        lease: &mut PlanLease,
        binding: PlanBinding,
        reservation: Reservation,
        plan_version: u64,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.check_lease(lease, binding, reservation)?;
        if plan_version == 0 {
            return Err(Error::Invalid);
        }
        if let State::Committed {
            plan_version: previous,
        } = lease.state
        {
            return if previous == plan_version {
                Ok(())
            } else {
                Err(Error::Stale)
            };
        }
        verify()?;
        lease.state = State::Committed { plan_version };
        Ok(())
    }

    /// Return only this exact lease after the owner proves the claimed end
    /// of custody. The first-class plan slot remains occupied until its own
    /// gate also retires the plan. This permits a safe fallback to native D01.
    pub fn return_after_proof(
        &self,
        lease: &mut Option<PlanLease>,
        binding: PlanBinding,
        reservation: Reservation,
        how: Return,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let held = lease.as_ref().ok_or(Error::Stale)?;
        self.check_lease(held, binding, reservation)?;
        match (how, held.state) {
            (Return::Unused, State::Prepared) => (),
            (Return::Terminal { plan_version }, State::Unknown) if plan_version != Some(0) => (),
            (
                Return::Terminal { plan_version },
                State::Committed {
                    plan_version: current,
                },
            ) => {
                if plan_version != Some(current) {
                    return Err(Error::Stale);
                }
            }
            _ => return Err(Error::Busy),
        }
        verify()?;
        *lease = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RegisteredPlan {
        lease: Option<PlanLease>,
    }

    fn binding(sequence: u64) -> PlanBinding {
        PlanBinding {
            key: PlanKey {
                boot_epoch: 7,
                controller_epoch: 3,
                plan_seq: sequence,
            },
            controller: Identity {
                id: 2,
                generation: 5,
            },
            holder: Identity {
                id: 8,
                generation: 9,
            },
            owner: Identity {
                id: 1,
                generation: 7,
            },
            target: Identity {
                id: 0x1000,
                generation: 7,
            },
            plan_digest: [4; 32],
            decisions_digest: [5; 32],
        }
    }

    fn lease_of(plan: &RegisteredPlan) -> Option<&PlanLease> {
        plan.lease.as_ref()
    }

    fn install(lease: PlanLease) -> Result<RegisteredPlan, Error> {
        Ok(RegisteredPlan { lease: Some(lease) })
    }

    #[test]
    fn signed_ceiling_and_real_slot_preflight_are_failure_atomic() {
        let mut authority = PlanSlot::new();
        let mut slot = None;
        assert_eq!(
            authority.prepare(&mut slot, binding(1), lease_of, |_| panic!(
                "unsigned REGISTER"
            )),
            Err(Error::NotReady),
        );
        assert_eq!(authority.install_limit(7, 3, 2), Err(Error::Invalid));
        assert!(!authority.enabled());
        authority.install_limit(7, 3, 1).unwrap();
        assert_eq!(
            authority.prepare(&mut slot, binding(1), lease_of, |_| Err(Error::Denied)),
            Err(Error::Denied),
        );
        assert!(slot.is_none());
        assert_eq!(authority.last_id, 0);

        let expected = Reservation {
            id: 1,
            kind: PUBLICATION_REFERENCE,
            amount: 1,
        };
        let prepared = authority
            .prepare(&mut slot, binding(1), lease_of, install)
            .unwrap();
        assert_eq!(prepared, Prepared::Fresh(expected));
        let lease = lease_of(slot.as_ref().unwrap()).unwrap();
        assert_eq!(lease.shard(), 0);
        assert_eq!(lease.binding(), binding(1));
        let no_install = |_| panic!("retry or failed preflight reentered REGISTER");
        assert_eq!(
            authority.prepare(&mut slot, binding(1), lease_of, no_install),
            Ok(Prepared::ExactRetry(expected)),
        );
        let changed = PlanBinding {
            decisions_digest: [9; 32],
            ..binding(1)
        };
        assert_eq!(
            authority.prepare(&mut slot, changed, lease_of, no_install),
            Err(Error::Stale)
        );
        assert_eq!(
            authority.prepare(&mut slot, binding(2), lease_of, no_install),
            Err(Error::Busy)
        );
        assert_eq!(authority.last_id, 1);
        assert_eq!(authority.install_limit(7, 4, 1), Err(Error::Busy));
    }

    #[test]
    fn unknown_and_committed_references_require_proved_exact_return() {
        let mut authority = PlanSlot::new();
        let mut slot = None;
        authority.install_limit(7, 3, 1).unwrap();
        let bound = binding(1);
        let receipt = authority
            .prepare(&mut slot, bound, lease_of, install)
            .unwrap()
            .reservation();
        let lease = &mut slot.as_mut().unwrap().lease;
        let wrong = Reservation {
            amount: 2,
            ..receipt
        };
        assert_eq!(
            authority.mark_unknown(lease.as_mut().unwrap(), bound, wrong),
            Err(Error::Stale)
        );
        authority
            .mark_unknown(lease.as_mut().unwrap(), bound, receipt)
            .unwrap();
        assert_eq!(
            authority.return_after_proof(lease, bound, receipt, Return::Unused, || panic!(
                "unproved UNKNOWN released"
            )),
            Err(Error::Busy),
        );
        assert_eq!(
            authority.commit_after_proof(lease.as_mut().unwrap(), bound, receipt, 12, || Err(
                Error::NotReady
            )),
            Err(Error::NotReady),
        );
        assert_eq!(lease.as_ref().unwrap().state(), State::Unknown);
        assert_eq!(
            authority.prepare(&mut slot, bound, lease_of, |_| panic!(
                "UNKNOWN re-REGISTERed"
            )),
            Err(Error::NotReady)
        );

        let lease = &mut slot.as_mut().unwrap().lease;
        authority
            .commit_after_proof(lease.as_mut().unwrap(), bound, receipt, 12, || Ok(()))
            .unwrap();
        authority
            .commit_after_proof(lease.as_mut().unwrap(), bound, receipt, 12, || {
                panic!("replay reapplied")
            })
            .unwrap();
        let wrong_version = Return::Terminal {
            plan_version: Some(13),
        };
        assert_eq!(
            authority.return_after_proof(lease, bound, receipt, wrong_version, || panic!(
                "different version released"
            )),
            Err(Error::Stale)
        );
        let terminal = Return::Terminal {
            plan_version: Some(12),
        };
        assert_eq!(
            authority.return_after_proof(lease, bound, receipt, terminal, || Err(Error::Denied)),
            Err(Error::Denied)
        );
        assert!(lease.is_some());
        authority
            .return_after_proof(lease, bound, receipt, terminal, || Ok(()))
            .unwrap();
        assert_eq!(
            authority.return_after_proof(lease, bound, receipt, terminal, || panic!(
                "duplicate return"
            )),
            Err(Error::Stale)
        );
        assert_eq!(
            authority.prepare(&mut slot, binding(2), lease_of, install),
            Err(Error::Busy)
        );

        // The actual owner clears its terminal plan row; returning the
        // group reference alone leaves the row occupied until that point.
        slot = None;
        let next = authority
            .prepare(&mut slot, binding(2), lease_of, install)
            .unwrap()
            .reservation();
        assert_eq!(next.id, receipt.id + 1);
        let live = &mut slot.as_mut().unwrap().lease;
        assert_eq!(
            authority.return_after_proof(live, bound, receipt, terminal, || panic!(
                "old receipt rebounded"
            )),
            Err(Error::Stale)
        );
        assert_eq!(live.as_ref().unwrap().reservation(), next);
    }

    #[test]
    fn unused_refund_waits_for_proof_and_preserves_the_native_plan_slot() {
        let mut authority = PlanSlot::new();
        let mut slot = None;
        authority.install_limit(7, 3, 1).unwrap();
        let bound = binding(1);
        let wrong_epoch = PlanBinding {
            key: PlanKey {
                controller_epoch: 4,
                ..bound.key
            },
            ..bound
        };
        assert_eq!(
            authority.prepare(&mut slot, wrong_epoch, lease_of, install),
            Err(Error::Stale)
        );
        let item = authority
            .prepare(&mut slot, bound, lease_of, install)
            .unwrap()
            .reservation();
        let lease = &mut slot.as_mut().unwrap().lease;
        authority
            .validate_prepared(lease.as_ref().unwrap(), bound, item)
            .unwrap();
        assert_eq!(
            authority.return_after_proof(lease, bound, item, Return::Unused, || Err(Error::Busy)),
            Err(Error::Busy)
        );
        authority
            .validate_prepared(lease.as_ref().unwrap(), bound, item)
            .unwrap();
        authority
            .return_after_proof(lease, bound, item, Return::Unused, || Ok(()))
            .unwrap();
        assert!(slot.is_some());
        assert_eq!(
            authority.prepare(&mut slot, bound, lease_of, |_| panic!("native slot reused")),
            Err(Error::Busy)
        );
    }
}
