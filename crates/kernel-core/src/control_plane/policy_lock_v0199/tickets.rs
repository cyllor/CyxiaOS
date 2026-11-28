//! Ordinary metadata admission. Kept separately from all recovery credits.

use super::super::{Error, Identity};

pub mod sharded;

pub const LOCK_TICKET_SLOTS: usize = 80;
pub const LOCK_TICKET_SLOT_BYTES: usize = 32;
pub const LOCK_TICKET_PAGE_BYTES: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
struct TicketSlot {
    holder_id: u64,
    holder_generation: u64,
    sequence: u64,
    deadline_ns: u64,
}

impl TicketSlot {
    const EMPTY: Self = Self {
        holder_id: 0,
        holder_generation: 0,
        sequence: 0,
        deadline_ns: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockTicket {
    slot: usize,
    holder: Identity,
    sequence: u64,
}

/// The trusted metadata owner serializes admission while no actual lock is
/// held. An expired waiter can be retired, never an outstanding operation.
#[repr(C, align(4096))]
pub struct LockTicketPage {
    slots: [TicketSlot; LOCK_TICKET_SLOTS],
    sequence: u64,
}

const _: () = assert!(core::mem::size_of::<TicketSlot>() == LOCK_TICKET_SLOT_BYTES);
const _: () = assert!(core::mem::size_of::<LockTicketPage>() == LOCK_TICKET_PAGE_BYTES);

impl LockTicketPage {
    pub const EMPTY: Self = Self {
        slots: [TicketSlot::EMPTY; LOCK_TICKET_SLOTS],
        sequence: 0,
    };

    pub fn reserve(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        now_ns: u64,
    ) -> Result<LockTicket, Error> {
        if !holder.valid() {
            return Err(Error::Denied);
        }
        if now_ns >= deadline_ns {
            return Err(Error::Expired);
        }
        self.expire(now_ns);
        if self.slots.iter().any(|slot| {
            slot.sequence != 0
                && (slot.holder_id, slot.holder_generation) == (holder.id, holder.generation)
        }) {
            return Err(Error::Busy);
        }
        let slot = self
            .slots
            .iter()
            .position(|slot| slot.sequence == 0)
            .ok_or(Error::Busy)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        self.slots[slot] = TicketSlot {
            holder_id: holder.id,
            holder_generation: holder.generation,
            sequence,
            deadline_ns,
        };
        self.sequence = sequence;
        Ok(LockTicket {
            slot,
            holder,
            sequence,
        })
    }

    pub fn is_head(&mut self, ticket: LockTicket, now_ns: u64) -> Result<bool, Error> {
        self.expire(now_ns);
        self.slot(ticket)?;
        Ok(!self
            .slots
            .iter()
            .any(|slot| slot.sequence != 0 && slot.sequence < ticket.sequence))
    }

    /// A successful turn and explicit cancellation both release the exact
    /// waiter. No physical lock, pin or completion follows this ticket.
    pub fn retire(&mut self, ticket: LockTicket) -> Result<(), Error> {
        *self.slot(ticket)? = TicketSlot::EMPTY;
        Ok(())
    }

    fn slot(&mut self, ticket: LockTicket) -> Result<&mut TicketSlot, Error> {
        let slot = &mut self.slots[ticket.slot];
        if (slot.holder_id, slot.holder_generation, slot.sequence)
            != (ticket.holder.id, ticket.holder.generation, ticket.sequence)
        {
            return Err(Error::Stale);
        }
        Ok(slot)
    }

    fn expire(&mut self, now_ns: u64) {
        for slot in &mut self.slots {
            if slot.sequence != 0 && now_ns >= slot.deadline_ns {
                *slot = TicketSlot::EMPTY;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(id: u64) -> Identity {
        Identity { id, generation: 1 }
    }

    #[test]
    fn physical_ticket_page_holds_eighty_waiters_and_reuses_only_retired_slots() {
        assert_eq!(core::mem::size_of::<TicketSlot>(), 32);
        assert_eq!(core::mem::size_of::<LockTicketPage>(), 4096);
        assert_eq!(core::mem::align_of::<LockTicketPage>(), 4096);
        let mut page = LockTicketPage::EMPTY;
        let tickets: [LockTicket; 80] =
            core::array::from_fn(|i| page.reserve(holder(i as u64 + 1), 100, 0).unwrap());
        assert_eq!(page.reserve(holder(81), 100, 0), Err(Error::Busy));
        assert_eq!(page.reserve(holder(1), 100, 0), Err(Error::Busy));
        assert!(page.is_head(tickets[0], 0).unwrap());
        assert!(!page.is_head(tickets[1], 0).unwrap());
        page.retire(tickets[0]).unwrap();
        let replacement = page.reserve(holder(81), 100, 1).unwrap();
        assert_eq!(replacement.slot, tickets[0].slot);
        assert_eq!(page.retire(tickets[0]), Err(Error::Stale));
        assert!(!page.is_head(replacement, 1).unwrap());
        assert!(page.is_head(tickets[1], 1).unwrap());
    }

    #[test]
    fn cancellation_and_exact_deadline_preserve_fifo_without_stale_release() {
        let mut page = LockTicketPage::EMPTY;
        let first = page.reserve(holder(1), 10, 0).unwrap();
        let second = page.reserve(holder(2), 30, 0).unwrap();
        let third = page.reserve(holder(3), 30, 1).unwrap();
        page.retire(second).unwrap();
        assert!(!page.is_head(third, 9).unwrap());
        assert!(page.is_head(third, 10).unwrap());
        assert_eq!(page.retire(first), Err(Error::Stale));
        assert_eq!(page.reserve(holder(4), 10, 10), Err(Error::Expired));
    }
}
