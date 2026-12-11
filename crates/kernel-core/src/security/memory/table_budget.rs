//! Logical table-page responsibility for one group and its delegated subjects.
//!
//! This tracks the current task-to-group hierarchy only. It owns neither
//! physical frames nor a second free pool; the canonical FrameMeta ledger is
//! still the sole authority for allocation, references and physical reclaim.
//! The native owner must authenticate the group, subjects and limits, retain
//! this non-copyable budget while obligations exist, and hold its real gate.
//! Fixed boot tables remain charged for this budget's lifetime. A dynamic
//! charge is released only after its actual reserved/allocated table frame has
//! been reclaimed, or when preparation never obtained a physical frame.
use crate::control_plane::Identity;
use crate::security::Error;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_REGISTRATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectLimit {
    pub subject: Identity,
    /// Includes both permanent boot tables and dynamic table obligations.
    pub limit: u16,
    pub fixed: u16,
}

/// A permanently provisioned root slot. Its fixed charge exists even while
/// no process is bound. The native owner retains the actual root frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotLimit {
    pub limit: u16,
    pub fixed: u16,
}

/// A checked subject in one particular budget instance, not an EL0 grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Account {
    registration: u64,
    subject: Identity,
    serial: u64,
}

/// One outstanding logical table page. Dropping this value cannot refund a
/// still-live physical obligation; only the native completion path releases it.
#[derive(Debug)]
#[must_use = "retain the charge until actual table reclamation or unpublished cancellation"]
pub struct Charge {
    account: Account,
    live: bool,
}

/// An observation of logical responsibility, with no allocation authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub limit: u16,
    pub fixed: u16,
    pub dynamic: u16,
    pub group_limit: u16,
    pub group_fixed: u16,
    pub group_dynamic: u16,
    /// Sum of subject limits already delegated from the group limit.
    pub delegated: u16,
}

struct Subject {
    limit: SubjectLimit,
    dynamic: u16,
    serial: u64,
    bound: bool,
}

/// A single owner holds this value; delegated allowances cannot be copied
/// into another account or counted again as the parent's free allowance.
pub struct TableBudget<const N: usize> {
    registration: u64,
    group: Identity,
    limit: u16,
    fixed: u16,
    dynamic: u16,
    delegated: u16,
    subjects: [Subject; N],
}

impl<const N: usize> TableBudget<N> {
    pub fn new(group: Identity, limit: u16, subjects: [SubjectLimit; N]) -> Result<Self, Error> {
        if !group.valid() {
            return Err(Error::Invalid);
        }
        let mut delegated = 0u16;
        let mut fixed = 0u16;
        for (index, subject) in subjects.iter().enumerate() {
            if !subject.subject.valid()
                || subject.subject.generation != group.generation
                || subject.subject.id == group.id
                || subjects[..index]
                    .iter()
                    .any(|previous| previous.subject.id == subject.subject.id)
                || subject.fixed > subject.limit
            {
                return Err(Error::Invalid);
            }
            delegated = delegated
                .checked_add(subject.limit)
                .ok_or(Error::Capacity)?;
            fixed = fixed.checked_add(subject.fixed).ok_or(Error::Capacity)?;
            if delegated > limit {
                return Err(Error::Capacity);
            }
        }
        // Identity uniqueness needs no publication ordering. Registration is
        // assigned only after full validation and never wraps or gets reused.
        let registration = NEXT_REGISTRATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| Error::Capacity)?
            + 1;
        Ok(Self {
            registration,
            group,
            limit,
            fixed,
            dynamic: 0,
            delegated,
            subjects: subjects.map(|limit| Subject {
                limit,
                dynamic: 0,
                serial: 1,
                bound: true,
            }),
        })
    }

    pub const fn group(&self) -> Identity {
        self.group
    }

    fn subject_index(&self, subject: Identity) -> Result<usize, Error> {
        let index = self
            .subjects
            .iter()
            .position(|entry| entry.bound && entry.limit.subject.id == subject.id)
            .ok_or(Error::Unauthorized)?;
        if self.subjects[index].limit.subject != subject {
            return Err(Error::Stale);
        }
        Ok(index)
    }

    fn account_index(&self, account: Account) -> Result<usize, Error> {
        if account.registration != self.registration {
            return Err(Error::Stale);
        }
        let index = self.subject_index(account.subject)?;
        if self.subjects[index].serial != account.serial {
            return Err(Error::Stale);
        }
        Ok(index)
    }

    pub fn account(&self, subject: Identity) -> Result<Account, Error> {
        self.subject_index(subject)?;
        Ok(Account {
            registration: self.registration,
            subject,
            serial: self.subjects[self.subject_index(subject)?].serial,
        })
    }

    /// Provision fixed root responsibility without inventing future subjects.
    /// Binding a slot grants no root/frame authority; that remains a native
    /// registration and RootLease operation under the Group's metadata gate.
    pub fn with_slots(group: Identity, limit: u16, slots: [SlotLimit; N]) -> Result<Self, Error> {
        if !group.valid() || N == 0 {
            return Err(Error::Invalid);
        }
        let mut fixed = 0u16;
        let mut delegated = 0u16;
        for slot in &slots {
            if slot.fixed > slot.limit {
                return Err(Error::Invalid);
            }
            fixed = fixed.checked_add(slot.fixed).ok_or(Error::Capacity)?;
            delegated = delegated.checked_add(slot.limit).ok_or(Error::Capacity)?;
            if delegated > limit {
                return Err(Error::Capacity);
            }
        }
        let registration = NEXT_REGISTRATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| Error::Capacity)?
            + 1;
        Ok(Self {
            registration,
            group,
            limit,
            fixed,
            dynamic: 0,
            delegated,
            subjects: slots.map(|slot| Subject {
                limit: SubjectLimit {
                    subject: Identity {
                        id: 0,
                        generation: 0,
                    },
                    limit: slot.limit,
                    fixed: slot.fixed,
                },
                dynamic: 0,
                serial: 0,
                bound: false,
            }),
        })
    }

    /// Bind only an unoccupied slot. A fresh account serial also distinguishes
    /// a same-PID exec from the old address-space incarnation. Serial overflow
    /// refuses admission without altering this slot or any group counter.
    pub fn bind(&mut self, slot: usize, subject: Identity) -> Result<Account, Error> {
        if !subject.valid()
            || subject.generation != self.group.generation
            || subject.id == self.group.id
            || slot >= N
        {
            return Err(Error::Invalid);
        }
        if self
            .subjects
            .iter()
            .any(|entry| entry.bound && entry.limit.subject.id == subject.id)
        {
            return Err(Error::Conflict);
        }
        let entry = &mut self.subjects[slot];
        if entry.bound || entry.dynamic != 0 {
            return Err(Error::Busy);
        }
        let serial = entry.serial.checked_add(1).ok_or(Error::Capacity)?;
        entry.serial = serial;
        entry.limit.subject = subject;
        entry.bound = true;
        Ok(Account {
            registration: self.registration,
            subject,
            serial,
        })
    }

    /// Native retirement must already prove root/TLB/IRQ/loan drain. This
    /// function additionally refuses outstanding dynamic charges. Fixed pages
    /// remain charged, and free delegated allowance returns to the Group.
    pub fn unbind(&mut self, account: Account) -> Result<(), Error> {
        let index = self.account_index(account)?;
        let entry = &mut self.subjects[index];
        if entry.dynamic != 0 {
            return Err(Error::Busy);
        }
        let available = entry
            .limit
            .limit
            .checked_sub(entry.limit.fixed)
            .ok_or(Error::Conflict)?;
        self.delegated = self
            .delegated
            .checked_sub(available)
            .ok_or(Error::Conflict)?;
        entry.limit.limit = entry.limit.fixed;
        entry.bound = false;
        Ok(())
    }

    pub fn delegate_available(&mut self, to: Account, count: u16) -> Result<(), Error> {
        let index = self.account_index(to)?;
        let delegated = self.delegated.checked_add(count).ok_or(Error::Capacity)?;
        if delegated > self.limit {
            return Err(Error::Capacity);
        }
        let limit = self.subjects[index]
            .limit
            .limit
            .checked_add(count)
            .ok_or(Error::Capacity)?;
        self.subjects[index].limit.limit = limit;
        self.delegated = delegated;
        Ok(())
    }

    pub const fn group_pages(&self) -> u16 {
        self.fixed + self.dynamic
    }

    /// Obtain only presently unused Group allowance. `promised` is supplied
    /// by the sole native owner from its retained fork jobs; these per-slot
    /// floors are unavailable to another subject until consumed or cancelled.
    /// Every validation precedes mutation, so a capacity refusal changes no
    /// account limit and never moves a fixed or live dynamic charge.
    pub fn ensure_available(
        &mut self,
        to: Account,
        count: u16,
        promised: [u16; N],
    ) -> Result<(), Error> {
        let target = self.account_index(to)?;
        let own = self.subjects[target].limit.limit
            - self.subjects[target].limit.fixed
            - self.subjects[target].dynamic;
        let needed = count.saturating_sub(own);
        let free = self
            .limit
            .checked_sub(self.delegated)
            .ok_or(Error::Conflict)?;
        let mut transferable = free;
        for (index, subject) in self.subjects.iter().enumerate() {
            if index == target {
                continue;
            }
            let available = subject.limit.limit - subject.limit.fixed - subject.dynamic;
            let movable = available
                .checked_sub(promised[index])
                .ok_or(Error::Conflict)?;
            transferable = transferable.checked_add(movable).ok_or(Error::Capacity)?;
        }
        if needed > transferable {
            return Err(Error::Capacity);
        }
        let mut remaining = needed;
        let from_group = remaining.min(free);
        self.subjects[target].limit.limit += from_group;
        self.delegated += from_group;
        remaining -= from_group;
        for index in 0..N {
            if index == target {
                continue;
            }
            let subject = &mut self.subjects[index];
            let available =
                subject.limit.limit - subject.limit.fixed - subject.dynamic - promised[index];
            let moved = available.min(remaining);
            subject.limit.limit -= moved;
            self.subjects[target].limit.limit += moved;
            remaining -= moved;
        }
        debug_assert_eq!(remaining, 0);
        Ok(())
    }

    /// Tighten a Group limit without revoking fixed or dynamic responsibility.
    /// The native owner changes only unused allowance, never physical charges.
    pub fn cap_group_limit(&mut self, limit: u16) -> Result<(), Error> {
        if limit > self.limit || limit < self.group_pages() {
            return Err(Error::Capacity);
        }
        let mut excess = self.delegated.saturating_sub(limit);
        for subject in &mut self.subjects {
            let available = subject.limit.limit - subject.limit.fixed - subject.dynamic;
            let take = available.min(excess);
            subject.limit.limit -= take;
            self.delegated -= take;
            excess -= take;
        }
        assert_eq!(excess, 0);
        self.limit = limit;
        Ok(())
    }

    fn next_totals(&self, index: usize, count: usize) -> Result<(u16, u16), Error> {
        let count = u16::try_from(count).map_err(|_| Error::Capacity)?;
        let subject = &self.subjects[index];
        let subject_dynamic = subject.dynamic.checked_add(count).ok_or(Error::Capacity)?;
        let group_dynamic = self.dynamic.checked_add(count).ok_or(Error::Capacity)?;
        if subject
            .limit
            .fixed
            .checked_add(subject_dynamic)
            .is_none_or(|total| total > subject.limit.limit)
            || self
                .fixed
                .checked_add(group_dynamic)
                .is_none_or(|total| total > self.limit)
        {
            return Err(Error::Capacity);
        }
        Ok((subject_dynamic, group_dynamic))
    }

    pub fn preflight(&self, account: Account, count: usize) -> Result<(), Error> {
        let index = self.account_index(account)?;
        self.next_totals(index, count).map(|_| ())
    }

    /// Move only unconsumed allowance between two subjects of this exact
    /// group budget. Existing fixed and dynamic charges cannot be revoked.
    /// This permits a real child root to obtain its table paths without
    /// copying the group's free allowance into a second budget instance.
    pub fn transfer_available(
        &mut self,
        from: Account,
        to: Account,
        count: u16,
    ) -> Result<(), Error> {
        let from = self.account_index(from)?;
        let to = self.account_index(to)?;
        if from == to {
            return Err(Error::Invalid);
        }
        let source = &self.subjects[from];
        let remaining = source
            .limit
            .limit
            .checked_sub(count)
            .ok_or(Error::Capacity)?;
        let charged = source
            .limit
            .fixed
            .checked_add(source.dynamic)
            .ok_or(Error::Capacity)?;
        if remaining < charged {
            return Err(Error::Capacity);
        }
        let target = self.subjects[to]
            .limit
            .limit
            .checked_add(count)
            .ok_or(Error::Capacity)?;
        self.subjects[from].limit.limit = remaining;
        self.subjects[to].limit.limit = target;
        Ok(())
    }

    /// Preflight the complete logical batch before changing either counter.
    /// A zero batch still authenticates the account but consumes no allowance.
    pub fn reserve<const M: usize>(
        &mut self,
        account: Account,
        count: usize,
    ) -> Result<[Option<Charge>; M], Error> {
        let index = self.account_index(account)?;
        if count > M {
            return Err(Error::Invalid);
        }
        let (subject_dynamic, group_dynamic) = self.next_totals(index, count)?;
        let charges = core::array::from_fn(|index| {
            (index < count).then_some(Charge {
                account,
                live: true,
            })
        });
        self.subjects[index].dynamic = subject_dynamic;
        self.dynamic = group_dynamic;
        Ok(charges)
    }

    /// The native caller first proves the associated physical obligation has
    /// ended. This accounting operation does not inspect a PTE, issue TLBI or
    /// prove FrameMeta reclaim; it cannot make a physical frame reusable.
    pub fn release(&mut self, charge: &mut Charge) -> Result<(), Error> {
        if !charge.live {
            return Err(Error::Stale);
        }
        let index = self.account_index(charge.account)?;
        let subject_dynamic = self.subjects[index]
            .dynamic
            .checked_sub(1)
            .ok_or(Error::Conflict)?;
        let group_dynamic = self.dynamic.checked_sub(1).ok_or(Error::Conflict)?;
        self.subjects[index].dynamic = subject_dynamic;
        self.dynamic = group_dynamic;
        charge.live = false;
        Ok(())
    }

    pub fn snapshot(&self, account: Account) -> Result<Usage, Error> {
        let index = self.account_index(account)?;
        let subject = &self.subjects[index];
        Ok(Usage {
            limit: subject.limit.limit,
            fixed: subject.limit.fixed,
            dynamic: subject.dynamic,
            group_limit: self.limit,
            group_fixed: self.fixed,
            group_dynamic: self.dynamic,
            delegated: self.delegated,
        })
    }
}

#[cfg(test)]
mod tests;
