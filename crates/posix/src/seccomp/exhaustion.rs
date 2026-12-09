//! CANDIDATE (LA-T11, gap3 L10): bounded per-resource admission ledger with a
//! reserved completion/recovery supply. Implements proposal §13.1/§13.2 and the
//! §6.2 quota row: insufficient resources at creation are rejected *before*
//! publication with the resource-specific errno, while an already-accepted
//! obligation may draw on the reserved supply so its completion is never dropped
//! because the application exhausted its ordinary quota.
//!
//! Bounded and fail-closed: a fixed array of slots, `u32` counters, checked
//! arithmetic, no allocation, no native resource owner, no time source. Each
//! owner/domain holds its own ledger value; there is no shared mutable global, so
//! one owner's exhaustion cannot consume another owner's quota (no cross-domain
//! preemption). This is a prototype candidate, not a production admission; it is
//! mounted `#[cfg(test)]` so the default build closure is unchanged.
//!
//! errno note: the shared `crate::Errno` enum has no `ENFILE` variant. To avoid
//! changing the shared wire/errno surface (a serial point), this candidate uses a
//! local `Reject` enum carrying the exact Linux numbers. The syscall adapter /
//! integrator must map these; `ENFILE` mapping is declared in the lane report.

/// Resources with a bounded admission slot. `FdProcess` is the per-process
/// descriptor quota (EMFILE); `FdDomain` is the domain-wide pool (ENFILE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Process,
    FdProcess,
    FdDomain,
    Vma,
    Wait,
    Signal,
    Storage,
}

pub const RESOURCE_COUNT: usize = 7;

impl Resource {
    const fn index(self) -> usize {
        match self {
            Self::Process => 0,
            Self::FdProcess => 1,
            Self::FdDomain => 2,
            Self::Vma => 3,
            Self::Wait => 4,
            Self::Signal => 5,
            Self::Storage => 6,
        }
    }
    /// The resource-specific rejection errno (§6.2 quota row).
    pub const fn reject(self) -> Reject {
        match self {
            Self::Process | Self::Wait | Self::Signal => Reject::Again,
            Self::FdProcess => Reject::EmFile,
            Self::FdDomain => Reject::EnFile,
            Self::Vma => Reject::NoMem,
            Self::Storage => Reject::NoSpc,
        }
    }
}

/// Candidate-local rejection codes with exact Linux errno numbers. Kept local so
/// the shared `Errno`/wire surface is untouched (see module note on ENFILE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Again,
    NoMem,
    EmFile,
    EnFile,
    NoSpc,
}

impl Reject {
    pub const fn linux_number(self) -> u16 {
        match self {
            Self::Again => 11,
            Self::NoMem => 12,
            Self::EmFile => 24,
            Self::EnFile => 23,
            Self::NoSpc => 28,
        }
    }
}

/// Configuration failure: the reserved supply may not exceed capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    ReservedExceedsCapacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    capacity: u32,
    used: u32,
    reserved: u32,
}

impl Slot {
    const EMPTY: Self = Self {
        capacity: 0,
        used: 0,
        reserved: 0,
    };
    /// Ordinary new business may only consume `capacity - reserved`.
    const fn ordinary_limit(self) -> u32 {
        self.capacity - self.reserved
    }
}

/// A bounded ledger over the fixed resource set. Value type: clone it per owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLedger {
    slots: [Slot; RESOURCE_COUNT],
}

impl ResourceLedger {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; RESOURCE_COUNT],
        }
    }

    /// Configure a resource's capacity and reserved completion/recovery supply.
    /// Fails closed (no mutation) if the reservation would exceed capacity.
    pub fn configure(
        &mut self,
        resource: Resource,
        capacity: u32,
        reserved: u32,
    ) -> Result<(), ConfigError> {
        if reserved > capacity {
            return Err(ConfigError::ReservedExceedsCapacity);
        }
        self.slots[resource.index()] = Slot {
            capacity,
            used: 0,
            reserved,
        };
        Ok(())
    }

    /// Admit *new* business before publication. Only the ordinary headroom
    /// (`capacity - reserved - used`) is available; the reserved supply is never
    /// consumed here. Rejection returns the resource-specific errno.
    pub fn admit_new(&mut self, resource: Resource, count: u32) -> Result<(), Reject> {
        let slot = &mut self.slots[resource.index()];
        match slot.used.checked_add(count) {
            Some(next) if next <= slot.ordinary_limit() => {
                slot.used = next;
                Ok(())
            }
            _ => Err(resource.reject()),
        }
    }

    /// Admit completion/recovery of an *already-accepted* obligation. This may
    /// draw on the reserved supply (up to full capacity) so exhaustion of the
    /// ordinary quota never drops a committed obligation.
    pub fn admit_completion(&mut self, resource: Resource, count: u32) -> Result<(), Reject> {
        let slot = &mut self.slots[resource.index()];
        match slot.used.checked_add(count) {
            Some(next) if next <= slot.capacity => {
                slot.used = next;
                Ok(())
            }
            _ => Err(resource.reject()),
        }
    }

    /// Release previously admitted units (bounded, saturating).
    pub fn release(&mut self, resource: Resource, count: u32) {
        let slot = &mut self.slots[resource.index()];
        slot.used = slot.used.saturating_sub(count);
    }

    pub const fn used(&self, resource: Resource) -> u32 {
        self.slots[resource.index()].used
    }
    pub const fn capacity(&self, resource: Resource) -> u32 {
        self.slots[resource.index()].capacity
    }
    pub const fn reserved(&self, resource: Resource) -> u32 {
        self.slots[resource.index()].reserved
    }
    /// Remaining ordinary headroom for new business (saturating at zero).
    pub const fn ordinary_headroom(&self, resource: Resource) -> u32 {
        let slot = self.slots[resource.index()];
        slot.ordinary_limit().saturating_sub(slot.used)
    }
}

impl Default for ResourceLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(capacity: u32, reserved: u32) -> ResourceLedger {
        let mut l = ResourceLedger::new();
        l.configure(Resource::Process, capacity, reserved).unwrap();
        l
    }

    #[test]
    fn each_resource_maps_to_its_specific_errno() {
        assert_eq!(Resource::Process.reject().linux_number(), 11); // EAGAIN
        assert_eq!(Resource::Wait.reject().linux_number(), 11);
        assert_eq!(Resource::Signal.reject().linux_number(), 11);
        assert_eq!(Resource::FdProcess.reject().linux_number(), 24); // EMFILE
        assert_eq!(Resource::FdDomain.reject().linux_number(), 23); // ENFILE
        assert_eq!(Resource::Vma.reject().linux_number(), 12); // ENOMEM
        assert_eq!(Resource::Storage.reject().linux_number(), 28); // ENOSPC
    }

    #[test]
    fn new_business_is_rejected_before_publication_at_the_ordinary_limit() {
        let mut l = ledger(4, 1); // ordinary headroom = 3
        for _ in 0..3 {
            l.admit_new(Resource::Process, 1).unwrap();
        }
        assert_eq!(l.used(Resource::Process), 3);
        assert_eq!(l.ordinary_headroom(Resource::Process), 0);
        // The next ordinary creation fails with EAGAIN and publishes nothing.
        assert_eq!(l.admit_new(Resource::Process, 1), Err(Reject::Again));
        assert_eq!(l.used(Resource::Process), 3);
    }

    #[test]
    fn reserved_supply_is_not_drained_by_new_business_but_completes_obligations() {
        let mut l = ledger(4, 1);
        for _ in 0..3 {
            l.admit_new(Resource::Process, 1).unwrap();
        }
        // Ordinary quota exhausted; new business is rejected...
        assert_eq!(l.admit_new(Resource::Process, 1), Err(Reject::Again));
        // ...but an accepted obligation can still draw the reserved unit.
        l.admit_completion(Resource::Process, 1).unwrap();
        assert_eq!(l.used(Resource::Process), 4);
        // Now even completion is bounded by full capacity.
        assert_eq!(l.admit_completion(Resource::Process, 1), Err(Reject::Again));
    }

    #[test]
    fn per_resource_errnos_on_exhaustion() {
        let mut l = ResourceLedger::new();
        for (res, cap) in [
            (Resource::FdProcess, 2),
            (Resource::FdDomain, 2),
            (Resource::Vma, 2),
            (Resource::Wait, 2),
            (Resource::Signal, 2),
            (Resource::Storage, 2),
        ] {
            l.configure(res, cap, 0).unwrap();
            l.admit_new(res, 2).unwrap();
            assert_eq!(l.admit_new(res, 1), Err(res.reject()), "{res:?}");
        }
    }

    #[test]
    fn checked_arithmetic_fails_closed_on_overflow() {
        let mut l = ledger(u32::MAX, 0);
        l.admit_new(Resource::Process, u32::MAX).unwrap();
        // used + 1 would overflow; must reject, not wrap.
        assert_eq!(l.admit_new(Resource::Process, 1), Err(Reject::Again));
        assert_eq!(l.used(Resource::Process), u32::MAX);
    }

    #[test]
    fn reservation_cannot_exceed_capacity_and_release_is_bounded() {
        let mut l = ResourceLedger::new();
        assert_eq!(
            l.configure(Resource::Vma, 2, 3),
            Err(ConfigError::ReservedExceedsCapacity)
        );
        assert_eq!(l.capacity(Resource::Vma), 0); // unchanged
        l.configure(Resource::Vma, 2, 1).unwrap();
        assert_eq!(l.reserved(Resource::Vma), 1);
        l.release(Resource::Vma, 5); // saturating, no underflow
        assert_eq!(l.used(Resource::Vma), 0);
    }

    #[test]
    fn one_owners_exhaustion_does_not_preempt_anothers_quota() {
        let mut owner_a = ledger(2, 0);
        let mut owner_b = ledger(2, 0);
        owner_a.admit_new(Resource::Process, 2).unwrap();
        assert_eq!(owner_a.admit_new(Resource::Process, 1), Err(Reject::Again));
        // Owner B is a separate ledger value; its quota is untouched.
        owner_b.admit_new(Resource::Process, 2).unwrap();
        assert_eq!(owner_b.used(Resource::Process), 2);
        assert_eq!(owner_a.used(Resource::Process), 2);
    }
}
