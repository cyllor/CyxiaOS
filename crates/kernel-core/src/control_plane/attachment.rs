//! Local ingress fencing for optional signed control roles. The protected
//! selector allocator supplies boot-scoped, strictly increasing endpoints.
//! Nothing here owns a device, settles a request, or modifies an advisor epoch.

use super::{Error, Identity};
use core::num::NonZeroU64;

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
        if self.state == State::Detached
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

    /// Kernel view of the authenticated capability used to fence work carried
    /// by a different role (the native deterministic controller).
    pub fn current(&self) -> Option<Session> {
        (self.state != State::Detached).then_some(self.binding)
    }

    pub fn detach(&mut self, holder: Identity, selector: u64) -> Result<(), Error> {
        if holder != self.binding.holder || selector != self.binding.selector.get() {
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
        let new = Session::verified(boot, next, selector)?;
        if !old.valid()
            || old.id != next.id
            || old.generation.checked_add(1) != Some(next.generation)
        {
            return Err(Error::Stale);
        }
        if self.state == State::Restored && self.binding == new {
            return Ok(());
        }
        if self.state != State::Detached
            || self.binding.holder != old
            || self.binding.selector.get() >> 16 != boot
            || new.selector <= self.binding.selector
        {
            return Err(Error::Stale);
        }
        self.binding = new;
        self.state = State::Restored;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
