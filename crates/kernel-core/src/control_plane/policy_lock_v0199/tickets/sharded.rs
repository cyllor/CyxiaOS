//! V0.30.1 candidate F12: registered-context metadata tickets.
//! Four logical queues share the existing 80 x 32-byte slots and one 4 KiB page.
//! The caller must authenticate the unique context-to-holder registration and
//! serialize metadata access. This is NOT a cross-CPU lock implementation.
//! Never retire an active physical lock, pin, or accepted completion.
use super::{Error, Identity, LOCK_TICKET_PAGE_BYTES, LOCK_TICKET_SLOTS, TicketSlot};

/// Root slow path is distinct from the three fixed business shards.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueKey {
    Root,
    Cpu1,
    Cpu2,
    Cpu3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShardTicket {
    context: usize,
    holder: Identity,
    sequence: u64,
    queue: QueueKey,
}

// Zero encodes no link; 1..=80 encode registered context slots. All-zero
// initialization is compatible with the existing protected BSS page.
#[repr(C)]
#[derive(Clone, Copy)]
struct Link {
    prev: u8,
    next: u8,
    queue: u8,
}
impl Link {
    const EMPTY: Self = Self {
        prev: 0,
        next: 0,
        queue: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Queue {
    head: u8,
    tail: u8,
}
impl Queue {
    const EMPTY: Self = Self { head: 0, tail: 0 };
}

#[repr(C, align(4096))]
pub struct ShardedTicketPage {
    slots: [TicketSlot; LOCK_TICKET_SLOTS],
    links: [Link; LOCK_TICKET_SLOTS],
    queues: [Queue; 4],
}

const _: () = assert!(core::mem::size_of::<ShardedTicketPage>() == LOCK_TICKET_PAGE_BYTES);
const _: () = assert!(core::mem::align_of::<ShardedTicketPage>() == 4096);

fn index(link: u8) -> Option<usize> {
    link.checked_sub(1).map(usize::from)
}

impl ShardedTicketPage {
    pub const EMPTY: Self = Self {
        slots: [TicketSlot::EMPTY; LOCK_TICKET_SLOTS],
        links: [Link::EMPTY; LOCK_TICKET_SLOTS],
        queues: [Queue::EMPTY; 4],
    };

    /// Context is a trusted unique pre-registered slot, never an EL0 index.
    /// Retiring a ticket before changing queues is mandatory. No waiting here.
    pub fn reserve(
        &mut self,
        context: usize,
        holder: Identity,
        queue: QueueKey,
        deadline_ns: u64,
        now_ns: u64,
    ) -> Result<ShardTicket, Error> {
        let s = self.slots.get(context).ok_or(Error::Invalid)?;
        if !holder.valid() {
            return Err(Error::Denied);
        }
        if now_ns >= deadline_ns {
            return Err(Error::Expired);
        }
        if s.holder_id != 0 {
            return Err(Error::Busy);
        }
        let sequence = s.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let q = &mut self.queues[queue as usize];
        let link = (context + 1) as u8;
        let prev = q.tail;
        if let Some(i) = index(prev) {
            self.links[i].next = link;
        } else {
            q.head = link;
        }
        q.tail = link;
        self.links[context] = Link {
            prev,
            next: 0,
            queue: queue as u8,
        };
        self.slots[context] = TicketSlot {
            holder_id: holder.id,
            holder_generation: holder.generation,
            sequence,
            deadline_ns,
        };
        Ok(ShardTicket {
            context,
            holder,
            sequence,
            queue,
        })
    }

    fn checked(&self, t: ShardTicket) -> Result<TicketSlot, Error> {
        let s = *self.slots.get(t.context).ok_or(Error::Invalid)?;
        if s.holder_id == 0
            || s.holder_id != t.holder.id
            || s.holder_generation != t.holder.generation
            || s.sequence != t.sequence
            || self.links[t.context].queue != t.queue as u8
        {
            return Err(Error::Stale);
        }
        Ok(s)
    }

    pub fn is_head(&self, t: ShardTicket, now_ns: u64) -> Result<bool, Error> {
        if now_ns >= self.checked(t)?.deadline_ns {
            return Err(Error::Expired);
        }
        Ok(index(self.queues[t.queue as usize].head) == Some(t.context))
    }

    /// Return the successor to wake only when removing the current head.
    /// The caller must have released all actual locks and retained any
    /// accepted completion independently before invoking this function.
    pub fn retire(&mut self, t: ShardTicket) -> Result<Option<usize>, Error> {
        let s = self.checked(t)?;
        let l = self.links[t.context];
        let q = &mut self.queues[t.queue as usize];
        if let Some(i) = index(l.prev) {
            self.links[i].next = l.next;
        } else {
            q.head = l.next;
        }
        if let Some(i) = index(l.next) {
            self.links[i].prev = l.prev;
        } else {
            q.tail = l.prev;
        }
        self.links[t.context] = Link::EMPTY;
        // Keep the sequence across retirement; no ABA on context reuse.
        self.slots[t.context] = TicketSlot {
            sequence: s.sequence,
            ..TicketSlot::EMPTY
        };
        Ok(if l.prev == 0 { index(l.next) } else { None })
    }

    /// Reap at most one expired *waiter*. The owner must establish that
    /// the head has no actual lock and is not an in-flight admission.
    pub fn reap_expired_head(
        &mut self,
        queue: QueueKey,
        now_ns: u64,
    ) -> Result<Option<usize>, Error> {
        let Some(context) = index(self.queues[queue as usize].head) else {
            return Ok(None);
        };
        let s = self.slots[context];
        if now_ns < s.deadline_ns {
            return Ok(None);
        }
        self.retire(ShardTicket {
            context,
            holder: Identity {
                id: s.holder_id,
                generation: s.holder_generation,
            },
            sequence: s.sequence,
            queue,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(id: u64) -> Identity {
        Identity { id, generation: 1 }
    }

    #[test]
    fn independent_heads_and_same_queue_order() {
        let mut p = ShardedTicketPage::EMPTY;
        let a = p.reserve(0, holder(1), QueueKey::Cpu1, 100, 0).unwrap();
        let b = p.reserve(1, holder(2), QueueKey::Cpu1, 100, 0).unwrap();
        let c = p.reserve(2, holder(3), QueueKey::Cpu2, 100, 0).unwrap();
        let root = p.reserve(3, holder(4), QueueKey::Root, 100, 0).unwrap();
        assert_eq!(p.is_head(a, 0), Ok(true));
        assert_eq!(p.is_head(b, 0), Ok(false));
        assert_eq!(p.is_head(c, 0), Ok(true));
        assert_eq!(p.is_head(root, 0), Ok(true));
        assert_eq!(
            p.reserve(0, holder(1), QueueKey::Root, 100, 0),
            Err(Error::Busy)
        );
        assert_eq!(p.retire(a), Ok(Some(1)));
        assert_eq!(p.is_head(b, 0), Ok(true));
        assert_eq!(p.is_head(c, 0), Ok(true));
    }

    #[test]
    fn cancel_middle_expire_head_and_reuse_reject_stale_ticket() {
        let mut p = ShardedTicketPage::EMPTY;
        let a = p.reserve(0, holder(1), QueueKey::Cpu3, 10, 0).unwrap();
        let b = p.reserve(1, holder(2), QueueKey::Cpu3, 20, 0).unwrap();
        let c = p.reserve(2, holder(3), QueueKey::Cpu3, 20, 0).unwrap();
        assert_eq!(p.retire(b), Ok(None));
        assert_eq!(p.reap_expired_head(QueueKey::Cpu3, 9), Ok(None));
        assert_eq!(p.is_head(a, 10), Err(Error::Expired));
        assert_eq!(p.is_head(c, 10), Ok(false));
        assert_eq!(p.reap_expired_head(QueueKey::Cpu3, 10), Ok(Some(2)));
        assert_eq!(p.is_head(c, 10), Ok(true));
        let d = p.reserve(0, holder(1), QueueKey::Root, 30, 10).unwrap();
        assert_eq!(p.retire(a), Err(Error::Stale));
        assert_eq!(p.is_head(d, 10), Ok(true));
        assert_eq!(p.retire(d), Ok(None));
    }

    #[test]
    fn all_eighty_registered_contexts_fit_without_extra_page() {
        let mut p = ShardedTicketPage::EMPTY;
        assert_eq!(core::mem::size_of::<ShardedTicketPage>(), 4096);
        assert_eq!(core::mem::align_of::<ShardedTicketPage>(), 4096);
        let tickets: [ShardTicket; LOCK_TICKET_SLOTS] = core::array::from_fn(|i| {
            p.reserve(i, holder(i as u64 + 1), QueueKey::Cpu1, 100, 0)
                .unwrap()
        });
        assert_eq!(
            p.reserve(80, holder(81), QueueKey::Cpu2, 100, 0),
            Err(Error::Invalid)
        );
        for (i, ticket) in tickets.into_iter().enumerate() {
            assert_eq!(p.is_head(ticket, 1), Ok(true));
            assert_eq!(p.retire(ticket), Ok((i < 79).then_some(i + 1)));
        }
    }

    #[test]
    fn sequence_exhaustion_has_no_partial_enqueue() {
        let mut p = ShardedTicketPage::EMPTY;
        p.slots[0].sequence = u64::MAX;
        assert_eq!(
            p.reserve(0, holder(1), QueueKey::Root, 100, 0),
            Err(Error::Exhausted)
        );
        let b = p.reserve(1, holder(2), QueueKey::Root, 100, 0).unwrap();
        assert_eq!(p.is_head(b, 1), Ok(true));
    }

    #[test]
    fn one_queue_matches_reference_for_live_waiters() {
        let mut old = super::super::LockTicketPage::EMPTY;
        let mut new = ShardedTicketPage::EMPTY;
        let a: [_; 8] =
            core::array::from_fn(|i| old.reserve(holder(i as u64 + 1), 100, 0).unwrap());
        let b: [_; 8] = core::array::from_fn(|i| {
            new.reserve(i, holder(i as u64 + 1), QueueKey::Cpu2, 100, 0)
                .unwrap()
        });
        for i in 0..8 {
            assert_eq!(old.is_head(a[i], 1), new.is_head(b[i], 1));
            old.retire(a[i]).unwrap();
            new.retire(b[i]).unwrap();
        }
    }
}
