//! Candidate F07-D1 ConnectionAcquire bounded connection-pool model.
//!
//! This is a pure, no-heap state machine for the ConnectionSlot part of F07-D1:
//! exact-key reuse, per-slot generation, bounded capacity and revocation that
//! stops new reuse while leaving in-flight tickets releasable for drain.
//!
//! The opt-in tool adapter claims one real TCP socket per generation.
//! Desktop network admission remains with the owner and OFD checks in
//! `kernel/src/desktop/network::Service`. `crates/net-transport/src/admission.rs` remains the single
//! production connection-credit ledger for the Echo service. This candidate
//! does not create a capability, validate an F13 grant or dial anything: the
//! caller must derive `ConnectionKey` from the current F13/F12 owner state and
//! revalidate the endpoint before every real connect. Capacity is the const
//! parameter `N` (a future profile input, not a frozen P-F07-01 value). No F07
//! gate result or runtime evidence is claimed by this module.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Stale,
    Exhausted,
}

/// The complete pool key. Every component participates in reuse equality, so
/// two connections can only share a slot when all of the design's identity,
/// endpoint, trust, authorization-generation and isolated-network fields match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionKey {
    pub security_domain: u32,
    /// Subject or proxy identity that owns the authorization.
    pub subject: u32,
    /// Target protocol identifier (not inferred from a hostname).
    pub protocol: u16,
    pub address: [u8; 4],
    pub port: u16,
    /// Certificate/trust-store generation used to authenticate the peer.
    pub trust_generation: u32,
    /// F13 authorization generation the connection was admitted under.
    pub authorization_generation: u64,
    /// Actual isolated network the socket is bound to.
    pub network: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    /// May be reused by another exact-key acquire.
    Open,
    /// Revoked; no new reuse or stream may enter, existing refs must release.
    Draining,
}

/// Opaque lease identity. The slot index alone is not unique over time: the
/// generation prevents a released/revoked ticket from naming a later slot at
/// the same index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionTicket {
    slot: usize,
    generation: u64,
}

impl ConnectionTicket {
    pub const fn slot(&self) -> usize {
        self.slot
    }
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acquired {
    pub ticket: ConnectionTicket,
    /// `false` means this acquire allocated a fresh slot/generation, so the
    /// caller still has to perform the real authorization and dial.
    pub reused: bool,
}

#[derive(Clone, Copy)]
struct Slot {
    key: ConnectionKey,
    generation: u64,
    state: ConnectionState,
    refs: u32,
    #[cfg(feature = "tool-effects")]
    socket_attached: bool,
}

/// Fixed-capacity pool. All operations are bounded by `N` and never allocate.
pub struct ConnectionPool<const N: usize> {
    slots: [Option<Slot>; N],
    sequence: u64,
}

impl<const N: usize> Default for ConnectionPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ConnectionPool<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            sequence: 0,
        }
    }

    /// Number of occupied slots, including draining ones.
    pub fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Occupied slots still accepting reuse.
    pub fn open(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.state == ConnectionState::Open)
            .count()
    }

    /// Occupied slots revoked but not yet drained to zero references.
    pub fn draining(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.state == ConnectionState::Draining)
            .count()
    }

    fn find(&self, ticket: ConnectionTicket) -> Result<&Slot, Error> {
        let slot = self
            .slots
            .get(ticket.slot)
            .and_then(Option::as_ref)
            .ok_or(Error::Stale)?;
        if slot.generation != ticket.generation {
            return Err(Error::Stale);
        }
        Ok(slot)
    }

    /// Validate the ticket's current generation and return its state.
    pub fn state(&self, ticket: ConnectionTicket) -> Result<ConnectionState, Error> {
        Ok(self.find(ticket)?.state)
    }

    /// Check a freshly authorized endpoint against the admitted generation.
    /// The trusted owner must derive the entire key again at the send gate.
    pub fn validate_current(
        &self,
        ticket: ConnectionTicket,
        current: ConnectionKey,
    ) -> Result<(), Error> {
        let slot = self.find(ticket)?;
        if slot.state != ConnectionState::Open || slot.key != current {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// One dial per pool generation. Reuse shares the established socket;
    /// a failed dial needs a fresh ticket even for an identical endpoint.
    #[cfg(feature = "tool-effects")]
    pub(crate) fn attach_socket(
        &mut self,
        ticket: ConnectionTicket,
        current: ConnectionKey,
    ) -> Result<(), Error> {
        self.validate_current(ticket, current)?;
        let slot = self.slots[ticket.slot].as_mut().ok_or(Error::Stale)?;
        if slot.socket_attached {
            return Err(Error::Stale);
        }
        slot.socket_attached = true;
        Ok(())
    }

    /// Consume the socket owner's final lease on verified close. Other
    /// borrowers must have released their references before this transition.
    #[cfg(feature = "tool-effects")]
    pub(crate) fn retire_socket(
        &mut self,
        ticket: ConnectionTicket,
        admitted: ConnectionKey,
    ) -> Result<(), Error> {
        let slot = self.find(ticket)?;
        if !slot.socket_attached
            || slot.key != admitted
            || slot.state != ConnectionState::Draining
            || slot.refs != 1
        {
            return Err(Error::Stale);
        }
        self.slots[ticket.slot] = None;
        Ok(())
    }

    /// Suppress new leases on this exact generation before draining its
    /// streams. Repeated closes must not revoke a successor at the same index.
    pub(crate) fn begin_drain(&mut self, ticket: ConnectionTicket) -> Result<(), Error> {
        self.find(ticket)?;
        self.slots[ticket.slot].as_mut().ok_or(Error::Stale)?.state = ConnectionState::Draining;
        Ok(())
    }

    /// Number of outstanding leases for this exact slot generation.
    pub fn references(&self, ticket: ConnectionTicket) -> Result<u32, Error> {
        Ok(self.find(ticket)?.refs)
    }

    /// Reuse the one Open slot whose **complete** key matches, otherwise allocate
    /// a new slot with a never-reused generation. A Draining slot is never
    /// reused: `reused == false` tells the caller that a real re-authorization
    /// and dial are still required.
    pub fn acquire(&mut self, key: ConnectionKey) -> Result<Acquired, Error> {
        let mut reusable: Option<(usize, u64)> = None;
        for (index, candidate) in self.slots.iter_mut().enumerate() {
            if let Some(slot) = candidate
                && slot.state == ConnectionState::Open
                && slot.key == key
            {
                slot.refs = slot.refs.checked_add(1).ok_or(Error::Exhausted)?;
                reusable = Some((index, slot.generation));
                break;
            }
        }
        if let Some((slot, generation)) = reusable {
            return Ok(Acquired {
                ticket: ConnectionTicket { slot, generation },
                reused: true,
            });
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let generation = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        self.sequence = generation;
        self.slots[index] = Some(Slot {
            key,
            generation,
            state: ConnectionState::Open,
            refs: 1,
            #[cfg(feature = "tool-effects")]
            socket_attached: false,
        });
        Ok(Acquired {
            ticket: ConnectionTicket {
                slot: index,
                generation,
            },
            reused: false,
        })
    }

    /// Release one lease acquired for this exact generation. A stale/duplicate
    /// ticket is rejected and can never decrement a newer slot's refcount.
    pub fn release(&mut self, ticket: ConnectionTicket) -> Result<(), Error> {
        let slot = self
            .slots
            .get_mut(ticket.slot)
            .and_then(Option::as_mut)
            .ok_or(Error::Stale)?;
        if slot.generation != ticket.generation {
            return Err(Error::Stale);
        }
        // A logical borrower cannot surrender the attached TCP owner's
        // reference. Only its terminal link witness can do that.
        #[cfg(feature = "tool-effects")]
        if slot.socket_attached && slot.refs == 1 {
            return Err(Error::Stale);
        }
        slot.refs = slot.refs.checked_sub(1).ok_or(Error::Stale)?;
        if slot.refs == 0 {
            self.slots[ticket.slot] = None;
        }
        Ok(())
    }

    /// Stop reuse of every matching Open slot. Existing tickets remain valid
    /// so the transport can drain real in-flight work; no slot is freed early.
    /// Returns the number of slots moved to Draining.
    pub fn invalidate(&mut self, key: ConnectionKey) -> usize {
        self.slots
            .iter_mut()
            .flatten()
            .filter(|slot| slot.key == key && slot.state == ConnectionState::Open)
            .map(|slot| {
                slot.state = ConnectionState::Draining;
            })
            .count()
    }

    /// Invalidate all Open slots (for a whole-scope revocation).
    pub fn invalidate_all(&mut self) -> usize {
        self.slots
            .iter_mut()
            .flatten()
            .filter(|slot| slot.state == ConnectionState::Open)
            .map(|slot| {
                slot.state = ConnectionState::Draining;
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ConnectionKey {
        ConnectionKey {
            security_domain: 3,
            subject: 7,
            protocol: 6,
            address: [127, 0, 0, 1],
            port: 2222,
            trust_generation: 1,
            authorization_generation: 9,
            network: 4,
        }
    }

    fn variant(change: fn(&mut ConnectionKey)) -> ConnectionKey {
        let mut value = key();
        change(&mut value);
        value
    }

    #[test]
    fn complete_key_reuses_one_generation_and_releases_per_lease() {
        let mut pool: ConnectionPool<4> = ConnectionPool::new();
        let first = pool.acquire(key()).unwrap();
        assert!(!first.reused);
        let second = pool.acquire(key()).unwrap();
        assert!(second.reused);
        assert_eq!(first.ticket, second.ticket);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.references(first.ticket), Ok(2));
        pool.release(first.ticket).unwrap();
        assert_eq!(pool.references(second.ticket), Ok(1));
        pool.release(second.ticket).unwrap();
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.references(second.ticket), Err(Error::Stale));
        assert_eq!(pool.release(second.ticket), Err(Error::Stale));
    }

    #[test]
    fn every_key_component_changes_pool_identity() {
        let changes: [fn(&mut ConnectionKey); 8] = [
            |k| k.security_domain += 1,
            |k| k.subject += 1,
            |k| k.protocol += 1,
            |k| k.address = [127, 0, 0, 2],
            |k| k.port += 1,
            |k| k.trust_generation += 1,
            |k| k.authorization_generation += 1,
            |k| k.network += 1,
        ];
        let mut pool: ConnectionPool<16> = ConnectionPool::new();
        let base = pool.acquire(key()).unwrap();
        for (index, change) in changes.into_iter().enumerate() {
            let changed = variant(change);
            assert_ne!(changed, key(), "component {index}");
            let acquired = pool.acquire(changed).unwrap();
            assert!(!acquired.reused, "component {index} must not reuse");
            assert_ne!(acquired.ticket, base.ticket, "component {index}");
        }
        // The original key still resolves only to its own original slot.
        let original = pool.acquire(key()).unwrap();
        assert!(original.reused);
        assert_eq!(original.ticket, base.ticket);
        assert_eq!(pool.len(), 9);
    }

    #[test]
    fn capacity_is_bounded_and_release_reclaims_exactly_one_slot() {
        let mut pool: ConnectionPool<2> = ConnectionPool::new();
        let first = pool.acquire(key()).unwrap();
        let second = pool.acquire(variant(|k| k.port += 1)).unwrap();
        let third_key = variant(|k| k.port += 2);
        assert_eq!(pool.acquire(third_key), Err(Error::Capacity));
        assert_eq!(pool.len(), 2);
        pool.release(first.ticket).unwrap();
        let third = pool.acquire(third_key).unwrap();
        assert!(!third.reused);
        assert_eq!(pool.len(), 2);
        pool.release(second.ticket).unwrap();
        pool.release(third.ticket).unwrap();
        assert!(pool.is_empty());
    }

    #[test]
    fn released_generations_are_never_issued_again() {
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        let first = pool.acquire(key()).unwrap();
        pool.release(first.ticket).unwrap();
        let second = pool.acquire(key()).unwrap();
        assert!(!second.reused);
        assert_ne!(second.ticket, first.ticket);
        assert_eq!(pool.release(first.ticket), Err(Error::Stale));
        assert_eq!(pool.references(second.ticket), Ok(1));
        assert_eq!(pool.release(second.ticket), Ok(()));
    }

    #[test]
    fn revocation_blocks_reuse_but_inflight_tickets_still_drain() {
        let mut pool: ConnectionPool<2> = ConnectionPool::new();
        let old = pool.acquire(key()).unwrap();
        assert_eq!(pool.invalidate(key()), 1);
        assert_eq!(pool.invalidate(key()), 0);
        assert_eq!(pool.state(old.ticket), Ok(ConnectionState::Draining));
        assert_eq!(pool.open(), 0);
        assert_eq!(pool.draining(), 1);
        let fresh = pool.acquire(key()).unwrap();
        assert!(!fresh.reused);
        assert_ne!(fresh.ticket, old.ticket);
        assert_eq!(pool.state(fresh.ticket), Ok(ConnectionState::Open));
        assert_eq!(pool.state(old.ticket), Ok(ConnectionState::Draining));
        // Draining still owns its slot/credits until the real work drains.
        assert_eq!(pool.release(old.ticket), Ok(()));
        assert_eq!(pool.state(old.ticket), Err(Error::Stale));
        assert_eq!(pool.release(fresh.ticket), Ok(()));
        assert!(pool.is_empty());
    }

    #[test]
    fn invalidation_matches_the_whole_key_and_open_state_only() {
        let mut pool: ConnectionPool<4> = ConnectionPool::new();
        let target = pool.acquire(key()).unwrap();
        let sibling_key = variant(|k| k.authorization_generation += 1);
        let sibling = pool.acquire(sibling_key).unwrap();
        assert_eq!(pool.invalidate(key()), 1);
        assert_eq!(pool.state(target.ticket), Ok(ConnectionState::Draining));
        assert_eq!(pool.state(sibling.ticket), Ok(ConnectionState::Open));
        assert_eq!(pool.open(), 1);
        assert_eq!(pool.invalidate_all(), 1);
        assert_eq!(pool.state(sibling.ticket), Ok(ConnectionState::Draining));
        assert_eq!(pool.invalidate_all(), 0);
        pool.release(target.ticket).unwrap();
        pool.release(sibling.ticket).unwrap();
        assert!(pool.is_empty());
    }

    #[test]
    fn zero_capacity_rejects_without_mutation() {
        let mut pool: ConnectionPool<0> = ConnectionPool::new();
        assert_eq!(pool.acquire(key()), Err(Error::Capacity));
        assert!(pool.is_empty());
    }
}
