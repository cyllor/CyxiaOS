//! Local ingress fencing for optional signed control roles. The protected
//! selector allocator supplies boot-scoped, strictly increasing endpoints.
//! Nothing here owns a device, settles a request, or modifies an advisor epoch.

use super::{
    Error, Identity,
    role_manifest_v0199::{
        AUDIT_READ, DECISION_REGISTER, PUBLISH_PLAN, READ_DECISIONS, ROLES, Role, SNAPSHOT,
    },
};
use core::num::NonZeroU64;

/// Capability requirements for the signed D01 owners. A local role never
/// supplies an optional advisor session, even when both paths are enabled.
pub const fn local_rights(role: Role) -> Option<u64> {
    match role {
        Role::DeterministicController => Some(SNAPSHOT | DECISION_REGISTER),
        Role::Publisher => Some(READ_DECISIONS | PUBLISH_PLAN),
        Role::Supervisor => Some(AUDIT_READ),
        Role::Operations
        | Role::Security
        | Role::Validator
        | Role::ModelManager
        | Role::Learner => None,
    }
}

pub const fn optional_source(role: Role) -> bool {
    local_rights(role).is_none()
}

/// The caller reads only verified, roster-indexed deployment grants. Partial
/// control grants cannot start a controller without a publisher or auditor.
pub fn local_owners_granted(caps: impl Fn(usize) -> u64) -> bool {
    ROLES.iter().enumerate().all(|(index, &role)| {
        local_rights(role).is_none_or(|required| caps(index) & required == required)
    })
}

/// Preserve the legacy lifecycle roster for enabled boots. OFF keeps the
/// supervisor and only the separately authorized deterministic pair.
pub const fn dispatch_enabled(role: Role, enabled: bool, local: bool) -> bool {
    enabled || matches!(role, Role::Supervisor) || (local && !optional_source(role))
}

/// Captured from the live local endpoint at ingress. Kept in kernel memory
/// across service turns, never reconstructed from an EL0 request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    holder: Identity,
    selector: NonZeroU64,
}

impl Session {
    fn verified(boot: u64, holder: Identity, selector: u64) -> Result<Self, Error> {
        if !holder.valid() || boot == 0 || selector >> 16 != boot || selector as u16 == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            holder,
            selector: NonZeroU64::new(selector).ok_or(Error::Invalid)?,
        })
    }
}

/// One serialized signed role slot. Retaining the closed identity prevents a
/// delayed lifecycle callback from detaching a replacement or reopening a
/// previously issued selector.
pub struct Attachment {
    binding: Session,
    state: State,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Initial,
    Detaching,
    Detached,
    Restored,
}

impl Attachment {
    pub fn bind(boot: u64, holder: Identity, selector: u64) -> Result<Self, Error> {
        Ok(Self {
            binding: Session::verified(boot, holder, selector)?,
            state: State::Initial,
        })
    }

    pub fn capture(&self, holder: Identity, selector: u64) -> Result<Session, Error> {
        if self.current().is_none()
            || holder != self.binding.holder
            || selector != self.binding.selector.get()
        {
            return Err(Error::Stale);
        }
        Ok(self.binding)
    }

    pub fn validate(&self, captured: Session) -> Result<(), Error> {
        if self.current() == Some(captured) {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }

    /// Check the original authenticated sender and boot as well as liveness.
    /// In particular, another role's live session cannot speak for this one.
    pub(super) fn validate_source(
        &self,
        captured: Session,
        holder: Identity,
        boot: u64,
    ) -> Result<(), Error> {
        self.validate(captured)?;
        if captured.holder != holder || captured.selector.get() >> 16 != boot {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Kernel view of the authenticated capability used to fence work carried
    /// by a different role (the native deterministic controller).
    pub fn current(&self) -> Option<Session> {
        matches!(self.state, State::Initial | State::Restored).then_some(self.binding)
    }

    fn check_holder(&self, holder: Identity, selector: u64) -> Result<(), Error> {
        if holder != self.binding.holder || selector != self.binding.selector.get() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Close ingress before withdrawing grants. The old source has no right
    /// to deliver, but a retiring slot is not yet available for replacement.
    pub fn begin_detach(&mut self, holder: Identity, selector: u64) -> Result<(), Error> {
        self.check_holder(holder, selector)?;
        if self.state != State::Detached {
            self.state = State::Detaching;
        }
        Ok(())
    }

    /// The roster owner verifies root retirement and original receipt custody.
    /// A failed proof keeps this slot closed and unavailable for reattachment.
    pub fn finish_detach(
        &mut self,
        holder: Identity,
        selector: u64,
        verify_stop: impl FnOnce(Identity) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.check_holder(holder, selector)?;
        match self.state {
            State::Detached => return Ok(()),
            State::Detaching => verify_stop(holder)?,
            _ => return Err(Error::Stale),
        }
        self.state = State::Detached;
        Ok(())
    }

    /// Single-turn withdrawal by a synchronous owner. Cannot bypass an
    /// outstanding split-phase retirement.
    pub fn detach(&mut self, holder: Identity, selector: u64) -> Result<(), Error> {
        self.check_holder(holder, selector)?;
        if self.state == State::Detaching {
            return Err(Error::Stale);
        }
        self.state = State::Detached;
        Ok(())
    }

    /// Called after durable role generation, the replacement capability and
    /// its views have been verified. The exact lifecycle callback can retry.
    pub fn restore(
        &mut self,
        boot: u64,
        old: Identity,
        next: Identity,
        selector: u64,
    ) -> Result<(), Error> {
        *self = self.prepare_restore(boot, old, next, selector)?;
        Ok(())
    }

    /// Stage the next binding while its predecessor stays closed. The CPU0
    /// owner publishes it only after all other grant owners have succeeded.
    pub fn prepare_restore(
        &self,
        boot: u64,
        old: Identity,
        next: Identity,
        selector: u64,
    ) -> Result<Self, Error> {
        let new = Session::verified(boot, next, selector)?;
        if !old.valid()
            || old.id != next.id
            || old.generation.checked_add(1) != Some(next.generation)
        {
            return Err(Error::Stale);
        }
        if self.state == State::Restored && self.binding == new {
            return Ok(Self {
                binding: new,
                state: State::Restored,
            });
        }
        if self.state != State::Detached
            || self.binding.holder != old
            || self.binding.selector.get() >> 16 != boot
            || new.selector <= self.binding.selector
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            binding: new,
            state: State::Restored,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_requires_complete_local_owners_and_never_dispatches_advisors() {
        assert!(!local_owners_granted(|_| 0));
        let grants = ROLES.map(Role::allowed_caps);
        assert!(local_owners_granted(|i| grants[i]));
        for (index, role) in ROLES.into_iter().enumerate() {
            let required = local_rights(role).unwrap_or_default();
            for bit in 0..64 {
                if required & (1 << bit) != 0 {
                    assert!(!local_owners_granted(|i| if i == index {
                        grants[i] & !(1 << bit)
                    } else {
                        grants[i]
                    }));
                }
            }
            assert_eq!(dispatch_enabled(role, false, false), role.id() == 11);
            assert_eq!(
                dispatch_enabled(role, false, true),
                matches!(role.id(), 2 | 8 | 11)
            );
            assert!(dispatch_enabled(role, true, false));
            assert_eq!(
                optional_source(role),
                matches!(role.id(), 3 | 6 | 7 | 9 | 10)
            );
        }
    }

    #[test]
    fn withdrawal_fences_immediately_but_rebind_waits_for_the_original_stop() {
        let old = Identity {
            id: 6,
            generation: 4,
        };
        let new = Identity {
            generation: 5,
            ..old
        };
        let mut gate = Attachment::bind(3, old, 0x3c000).unwrap();
        let captured = gate.current().unwrap();
        assert_eq!(
            gate.finish_detach(old, 0x3c000, |_| panic!()),
            Err(Error::Stale)
        );
        gate.begin_detach(old, 0x3c000).unwrap();
        assert!(gate.current().is_none());
        assert_eq!(gate.validate(captured), Err(Error::Stale));
        assert_eq!(gate.capture(old, 0x3c000), Err(Error::Stale));
        assert_eq!(gate.detach(old, 0x3c000), Err(Error::Stale));
        assert_eq!(
            gate.finish_detach(new, 0x3c000, |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            gate.finish_detach(old, 0x3c000, |_| Err(Error::Busy)),
            Err(Error::Busy)
        );
        assert_eq!(gate.restore(3, old, new, 0x3c001), Err(Error::Stale));
        gate.finish_detach(old, 0x3c000, |actor| {
            assert_eq!(actor, old);
            Ok(())
        })
        .unwrap();
        gate.finish_detach(old, 0x3c000, |_| panic!()).unwrap();
        let staged = gate.prepare_restore(3, old, new, 0x3c001).unwrap();
        assert!(gate.current().is_none());
        gate = staged;
        assert!(gate.capture(new, 0x3c001).is_ok());
        assert_eq!(gate.validate(captured), Err(Error::Stale));
    }

    #[test]
    fn recovery_requires_retirement_current_boot_fresh_selector_and_exact_successor() {
        let old = Identity {
            id: 6,
            generation: 1,
        };
        let next = Identity {
            generation: 2,
            ..old
        };
        let endpoint = 0x1c000;
        let mut gate = Attachment::bind(1, old, endpoint).unwrap();
        let first = gate.capture(old, endpoint).unwrap();
        let mut initial = Attachment::bind(1, next, endpoint).unwrap();
        assert_eq!(initial.restore(1, old, next, endpoint), Err(Error::Stale));
        assert_eq!(gate.restore(1, old, next, endpoint + 1), Err(Error::Stale));
        gate.detach(old, endpoint).unwrap();
        gate.detach(old, endpoint).unwrap();
        for (boot, holder, selector) in [
            (1, next, endpoint),
            (2, next, 0x2c001),
            (
                1,
                Identity {
                    generation: 3,
                    ..next
                },
                endpoint + 1,
            ),
            (1, Identity { id: 7, ..next }, endpoint + 1),
        ] {
            assert!(gate.restore(boot, old, holder, selector).is_err());
            assert_eq!(gate.validate(first), Err(Error::Stale));
        }
        gate.restore(1, old, next, endpoint + 1).unwrap();
        gate.restore(1, old, next, endpoint + 1).unwrap();
        let live = gate.capture(next, endpoint + 1).unwrap();
        assert_eq!(gate.detach(old, endpoint), Err(Error::Stale));
        assert_eq!(gate.validate(live), Ok(()));
        let reboot = Attachment::bind(2, next, 0x2c001).unwrap();
        assert_eq!(reboot.validate(live), Err(Error::Stale));
        let other = Attachment::bind(1, Identity { id: 7, ..next }, endpoint + 1).unwrap();
        assert_eq!(other.validate(live), Err(Error::Stale));
    }
}
