//! F12 §7.5.1.1: local dual-dimensional accounting for one resource class.
//! Candidate only. A trusted root owner must pre-debit unique physical IDs and
//! subject allowance before initialization. Each (boot, CPU, resource) has one
//! registered instance. The real family, shard, object and completion-slot
//! gates must enclose use; this component does not establish any of them.
//! A token identifies a reserved existing request/credit slot, not an EL0 grant.
use crate::control_plane::Error;

const GROUPS: usize = 16;
const SLOTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    Page,
    Credit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LedgerId {
    boot: u64,
    cpu: u8,
    resource: Resource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Token {
    owner: LedgerId,
    slot: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Free,
    Reserved,
    Active,
    Unknown,
}

#[derive(Clone, Copy)]
struct Slot {
    generation: u64,
    group: usize,
    group_generation: u64,
    physical: u32,
    quota: u32,
    state: State,
}

impl Slot {
    const EMPTY: Self = Self {
        generation: 0,
        group: 0,
        group_generation: 0,
        physical: 0,
        quota: 0,
        state: State::Free,
    };
}

#[derive(Clone, Copy)]
struct Group {
    generation: u64,
    limit: u32,
    free: u32,
}

impl Group {
    const EMPTY: Self = Self {
        generation: 0,
        limit: 0,
        free: 0,
    };
}

/// Per-shard, per-class local accounting. No root reads during local prepare.
/// Slots retain generations after release; UNKNOWN is charged until proof.
/// Real allocation, request deduplication and actual completion-slot ownership
/// remain caller obligations. This does not implement cross-shard export/import.
pub struct LocalQuota {
    owner: LedgerId,
    physical_limit: u32,
    physical_free: u32,
    groups: [Group; GROUPS],
    slots: [Slot; SLOTS],
}

// Three business shards × the two candidate resource classes. Other indexes
// and the actual linked layout still need a complete G1 budget proof.
const _: () = assert!(core::mem::size_of::<LocalQuota>() * 6 <= 32 * 1024);

impl LocalQuota {
    pub fn new(boot: u64, cpu: u8, resource: Resource, physical: u32) -> Result<Self, Error> {
        let max = match resource {
            Resource::Page => 262_144,
            Resource::Credit => 64,
        };
        if boot == 0 || !(1..=3).contains(&cpu) || physical > max {
            return Err(Error::Invalid);
        }
        Ok(Self {
            owner: LedgerId {
                boot,
                cpu,
                resource,
            },
            physical_limit: physical,
            physical_free: physical,
            groups: [Group::EMPTY; GROUPS],
            slots: [Slot::EMPTY; SLOTS],
        })
    }

    /// Root-delegated subject quota. Slot rebinding or quota changes require a
    /// separate root reconciliation; never reset live obligations here.
    pub fn bind_group(&mut self, group: usize, generation: u64, amount: u32) -> Result<(), Error> {
        let g = self.groups.get_mut(group).ok_or(Error::Invalid)?;
        if generation == 0 {
            return Err(Error::Invalid);
        }
        if g.generation != 0 {
            return if g.generation == generation && g.limit == amount {
                Ok(())
            } else {
                Err(Error::Busy)
            };
        }
        *g = Group {
            generation,
            limit: amount,
            free: amount,
        };
        Ok(())
    }

    pub fn physical_free(&self) -> u32 {
        self.physical_free
    }

    fn group(&self, index: usize, generation: u64) -> Result<Group, Error> {
        let group = *self.groups.get(index).ok_or(Error::Invalid)?;
        if generation == 0 || group.generation != generation {
            return Err(Error::Stale);
        }
        Ok(group)
    }

    pub fn group_free(&self, group: usize, generation: u64) -> Result<u32, Error> {
        Ok(self.group(group, generation)?.free)
    }

    /// Atomically F→P and Ui→Pi after checking both. A shared-page reference
    /// can consume only subject allowance; this is not a second physical page.
    /// `slot` must name the real already-reserved ordinary completion slot.
    pub fn prepare(
        &mut self,
        slot: usize,
        group: usize,
        group_generation: u64,
        physical: u32,
        quota: u32,
    ) -> Result<Token, Error> {
        if quota == 0 || (self.owner.resource == Resource::Credit && physical == 0) {
            return Err(Error::Invalid);
        }
        let g = self.group(group, group_generation)?;
        let s = *self.slots.get(slot).ok_or(Error::Invalid)?;
        if s.state != State::Free {
            return Err(Error::Busy);
        }
        let next = s.generation.checked_add(1).ok_or(Error::Exhausted)?;
        let f = self
            .physical_free
            .checked_sub(physical)
            .ok_or(Error::Exhausted)?;
        let u = g.free.checked_sub(quota).ok_or(Error::Exhausted)?;
        self.physical_free = f;
        self.groups[group].free = u;
        self.slots[slot] = Slot {
            generation: next,
            group,
            group_generation,
            physical,
            quota,
            state: State::Reserved,
        };
        Ok(Token {
            owner: self.owner,
            slot,
            generation: next,
        })
    }

    fn lookup(&self, token: Token) -> Result<Slot, Error> {
        if token.owner != self.owner {
            return Err(Error::Stale);
        }
        let s = *self.slots.get(token.slot).ok_or(Error::Stale)?;
        if s.state == State::Free || s.generation != token.generation {
            return Err(Error::Stale);
        }
        Ok(s)
    }

    /// P→A and Pi→Ai, in the real admission linearization gate.
    pub fn activate(&mut self, token: Token) -> Result<(), Error> {
        if self.lookup(token)?.state != State::Reserved {
            return Err(Error::Busy);
        }
        self.slots[token.slot].state = State::Active;
        Ok(())
    }

    /// A→Q and Ai→Qi; no credit or quota returns on uncertainty.
    pub fn mark_unknown(&mut self, token: Token) -> Result<(), Error> {
        match self.lookup(token)?.state {
            State::Active => self.slots[token.slot].state = State::Unknown,
            State::Unknown => (),
            _ => return Err(Error::Busy),
        }
        Ok(())
    }

    fn returned(&self, s: Slot) -> Result<(u32, u32), Error> {
        let g = self.group(s.group, s.group_generation)?;
        let f = self
            .physical_free
            .checked_add(s.physical)
            .ok_or(Error::Exhausted)?;
        let u = g.free.checked_add(s.quota).ok_or(Error::Exhausted)?;
        if f > self.physical_limit || u > g.limit {
            return Err(Error::Invalid);
        }
        Ok((f, u))
    }

    fn release(&mut self, slot: usize, s: Slot, f: u32, u: u32) {
        self.physical_free = f;
        self.groups[s.group].free = u;
        self.slots[slot] = Slot {
            generation: s.generation,
            ..Slot::EMPTY
        };
    }

    /// Only an unused reservation may be returned by this path.
    pub fn rollback(&mut self, token: Token) -> Result<(), Error> {
        let s = self.lookup(token)?;
        if s.state != State::Reserved {
            return Err(Error::Busy);
        }
        let (f, u) = self.returned(s)?;
        self.release(token.slot, s, f, u);
        Ok(())
    }

    /// Actual device/VM/endpoint owner must verify its typed real completion,
    /// cancellation or stop evidence under the same authoritative gate.
    /// `verify` is a trusted nonmutating adapter, not an externally supplied
    /// Boolean or an implementation of that proof protocol. Failure retains
    /// all charges. A stale token cannot invoke the proof adapter.
    pub fn complete_after_proof(
        &mut self,
        token: Token,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let s = self.lookup(token)?;
        if !matches!(s.state, State::Active | State::Unknown) {
            return Err(Error::Busy);
        }
        let (f, u) = self.returned(s)?;
        verify()?;
        self.release(token.slot, s, f, u);
        Ok(())
    }
}
