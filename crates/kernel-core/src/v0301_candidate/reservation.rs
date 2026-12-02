//! F12 §7.5.3.1 PREPARE: bounded per-item reservation ledger (candidate).
//!
//! PREPARE pre-debits resources/credits/references item by item at each
//! authoritative gate and saves a frozen prepared version. These entries are
//! unavailable-but-not-granted reservations, not published parameters. This
//! module is pure bounded bookkeeping only: no I/O, no allocation, no lock
//! acquisition. The real F→P / Ui→Pi pre-debit, the P→A / Pi→Ai admission and
//! the authoritative refund are performed by the production gates (the
//! `publish_group` revalidate/commit/release callbacks); this ledger is not a
//! second production resource authority and does not claim the G1 freeze.
//!
//! Semantics (§7.5.3.1 / §7.5.1.1):
//! - [`Reservations::prepare`] registers a whole group atomically: unique
//!   request ids, per-kind checked conservation sums, ≤16 live entries. Any
//!   failing item means NOTHING from the batch is registered (all-or-nothing);
//!   both quota dimensions are registered together, never one before the
//!   other.
//! - On failure [`Reservations::release_unused`] hands back ONLY the unused
//!   (prepared, not committed) reservations for refund per the authoritative
//!   record; committed entries and UNKNOWN in-flight entries stay occupied
//!   and are never refunded here (§7.5.2: unknown is not released).
//! - On success [`Reservations::commit_all`] marks prepared entries committed;
//!   turning a reservation into real occupation is the authoritative ledger's
//!   job, this is only the state marker.
#![forbid(unsafe_code)]

use super::publish::{MAX_ACTIONS, Reservation};
use crate::control_plane::Error;

/// One frozen prepare batch holds at most one reservation per action of a
/// ≤16-action combined plan (§7.5.3.1).
pub const MAX_RESERVATIONS: usize = MAX_ACTIONS;

const EMPTY: Reservation = Reservation {
    id: 0,
    kind: 0,
    amount: 0,
};

/// Lifecycle of one pre-debited reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Pre-debited at the authoritative gate, not granted. Refundable while
    /// unused.
    Prepared,
    /// The group published successfully; the authoritative ledger converts
    /// the reservation into real occupation. Never refunded here.
    Committed,
    /// Outcome UNKNOWN / in flight: continues to occupy until reliable
    /// completion, cancellation or stop evidence closes it at the
    /// authoritative gate. Never refunded here.
    Inflight,
}

/// Bounded reservation ledger: fixed array + len, no allocation.
#[derive(Clone, Copy)]
pub struct Reservations {
    items: [Reservation; MAX_RESERVATIONS],
    states: [State; MAX_RESERVATIONS],
    len: usize,
}

impl Default for Reservations {
    fn default() -> Self {
        Self::new()
    }
}

impl Reservations {
    pub const fn new() -> Self {
        Self {
            items: [EMPTY; MAX_RESERVATIONS],
            states: [State::Prepared; MAX_RESERVATIONS],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Entry at `index` in registration order, if present.
    pub fn get(&self, index: usize) -> Option<(Reservation, State)> {
        if index < self.len {
            Some((self.items[index], self.states[index]))
        } else {
            None
        }
    }

    /// Look up a live entry by its unique request key.
    pub fn find(&self, id: u64) -> Option<(Reservation, State)> {
        (0..self.len).find_map(|i| {
            if self.items[i].id == id {
                Some((self.items[i], self.states[i]))
            } else {
                None
            }
        })
    }

    /// Iterate live entries in registration order (bounded, no allocation).
    pub fn iter(&self) -> impl Iterator<Item = (Reservation, State)> + '_ {
        self.items[..self.len]
            .iter()
            .copied()
            .zip(self.states[..self.len].iter().copied())
    }

    /// PREPARE: register a whole group of pre-debits atomically.
    ///
    /// Every item needs a nonzero unique request id (no collision with any
    /// live entry or earlier batch item) and a nonzero amount. Same-kind
    /// amounts are accumulated with checked arithmetic across all live
    /// entries plus the batch prefix; different kinds are NEVER summed
    /// (§7.5.1: homogeneous resources are accounted separately). This is a
    /// conservation/overflow guard only — real F/Ui availability, holder,
    /// generation and credit checks belong to the authoritative gates.
    ///
    /// All-or-nothing: if any item fails (Invalid input/duplicate key,
    /// Exhausted capacity >16 or checked overflow), no item of the batch is
    /// registered and existing entries are untouched. Both quota dimensions
    /// of an item are registered together; one dimension is never published
    /// before the other (§7.5.1.1).
    pub fn prepare(&mut self, items: &[Reservation]) -> Result<(), Error> {
        if items.is_empty() {
            return Ok(());
        }
        if items.len() > MAX_RESERVATIONS - self.len {
            return Err(Error::Exhausted);
        }
        // Validation pass: reads only, so any failure leaves the ledger
        // exactly as it was.
        for (i, item) in items.iter().enumerate() {
            if item.id == 0 || item.amount == 0 {
                return Err(Error::Invalid);
            }
            if self.find(item.id).is_some() || items[..i].iter().any(|prev| prev.id == item.id) {
                return Err(Error::Invalid);
            }
            let mut sum = item.amount;
            for j in 0..self.len {
                if self.items[j].kind == item.kind {
                    sum = sum
                        .checked_add(self.items[j].amount)
                        .ok_or(Error::Exhausted)?;
                }
            }
            for prev in &items[..i] {
                if prev.kind == item.kind {
                    sum = sum.checked_add(prev.amount).ok_or(Error::Exhausted)?;
                }
            }
        }
        // Registration pass: reached only after the whole batch validated.
        for (i, item) in items.iter().enumerate() {
            self.items[self.len + i] = *item;
            self.states[self.len + i] = State::Prepared;
        }
        self.len += items.len();
        Ok(())
    }

    /// Success path: mark every prepared reservation committed. The actual
    /// P→A / Pi→Ai admission and admission publication are the authoritative
    /// ledger's job; this only records the state. In-flight (UNKNOWN) entries
    /// are left untouched — they keep occupying until proven closed.
    pub fn commit_all(&mut self) {
        for state in &mut self.states[..self.len] {
            if *state == State::Prepared {
                *state = State::Committed;
            }
        }
    }

    /// Retire the exact committed bookkeeping row after its authoritative
    /// owner has settled the terminal evidence and released the obligation.
    /// Prepared and UNKNOWN rows retain their own distinct return paths.
    pub fn retire_committed(&mut self, item: Reservation) -> Result<(), Error> {
        let at = self.items[..self.len]
            .iter()
            .position(|current| current.id == item.id)
            .ok_or(Error::Stale)?;
        if self.items[at] != item {
            return Err(Error::Stale);
        }
        if self.states[at] != State::Committed {
            return Err(Error::Busy);
        }
        self.items.copy_within(at + 1..self.len, at);
        self.states.copy_within(at + 1..self.len, at);
        self.len -= 1;
        self.items[self.len] = EMPTY;
        self.states[self.len] = State::Prepared;
        Ok(())
    }

    /// Record that a prepared reservation's outcome is UNKNOWN / in flight
    /// (e.g. the commit gate could not prove completion). The entry keeps
    /// occupying and is never refunded by [`Self::release_unused`].
    /// Idempotent for an already in-flight id. A committed entry cannot be
    /// demoted here (Stale); an unknown id is Invalid. Closing an in-flight
    /// entry requires reliable evidence at the authoritative gate.
    pub fn mark_inflight(&mut self, id: u64) -> Result<(), Error> {
        for i in 0..self.len {
            if self.items[i].id == id {
                return match self.states[i] {
                    State::Prepared => {
                        self.states[i] = State::Inflight;
                        Ok(())
                    }
                    State::Inflight => Ok(()),
                    State::Committed => Err(Error::Stale),
                };
            }
        }
        Err(Error::Invalid)
    }

    /// Failure path: remove ONLY the unused (prepared, not committed)
    /// reservations and hand them back in registration order so the caller
    /// can refund them per the authoritative record under the real gate.
    /// Committed and UNKNOWN in-flight entries stay occupied and are never
    /// included. Removed slots become available for future prepare batches;
    /// the refunded request ids are gone from this ledger (a later reuse is
    /// a new request, while committed ids keep blocking old-generation
    /// reuse).
    pub fn release_unused(&mut self) -> Released {
        let mut released = Released {
            items: [EMPTY; MAX_RESERVATIONS],
            len: 0,
        };
        let mut keep = 0;
        for i in 0..self.len {
            if self.states[i] == State::Prepared {
                released.items[released.len] = self.items[i];
                released.len += 1;
            } else {
                self.items[keep] = self.items[i];
                self.states[keep] = self.states[i];
                keep += 1;
            }
        }
        self.len = keep;
        released
    }
}

/// Bounded batch of unused reservations returned by
/// [`Reservations::release_unused`] for authoritative refund. No allocation.
#[derive(Clone, Copy)]
pub struct Released {
    items: [Reservation; MAX_RESERVATIONS],
    len: usize,
}

impl Released {
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The unused reservations to refund, in registration order.
    pub fn as_slice(&self) -> &[Reservation] {
        &self.items[..self.len]
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    fn r(id: u64, kind: u16, amount: u64) -> Reservation {
        Reservation { id, kind, amount }
    }

    #[test]
    fn terminal_retirement_only_returns_the_exact_committed_slot() {
        let mut ledger = Reservations::new();
        let items: [Reservation; MAX_RESERVATIONS] =
            core::array::from_fn(|i| r(i as u64 + 1, 1, 2));
        let last = items.len() - 1;
        ledger.prepare(&items[..last]).unwrap();
        ledger.mark_inflight(items[0].id).unwrap();
        ledger.commit_all();
        ledger.prepare(&items[last..]).unwrap();
        let retired = items[2];
        let before = ledger;

        assert_eq!(ledger.retire_committed(items[0]), Err(Error::Busy));
        assert_eq!(ledger.retire_committed(items[last]), Err(Error::Busy));
        assert_eq!(
            ledger.retire_committed(Reservation {
                amount: 3,
                ..retired
            }),
            Err(Error::Stale)
        );
        assert_eq!(
            ledger.retire_committed(Reservation { kind: 2, ..retired }),
            Err(Error::Stale)
        );
        assert!(ledger.iter().eq(before.iter()));
        assert_eq!(ledger.prepare(&[r(99, 1, 2)]), Err(Error::Exhausted));

        ledger.retire_committed(retired).unwrap();
        assert!(
            ledger
                .iter()
                .eq(before.iter().filter(|(item, _)| *item != retired))
        );
        assert_eq!(ledger.retire_committed(retired), Err(Error::Stale));
        ledger.prepare(&[r(99, 1, 2)]).unwrap();
        assert_eq!(ledger.len(), MAX_RESERVATIONS);
        assert_eq!(ledger.get(last), Some((r(99, 1, 2), State::Prepared)));
    }

    #[test]
    fn prepare_registers_each_item_as_prepared() {
        let mut ledger = Reservations::new();
        assert!(ledger.is_empty());
        ledger
            .prepare(&[r(1, 1, 10), r(2, 2, 20), r(3, 1, 30)])
            .unwrap();
        assert_eq!(ledger.len(), 3);
        assert_eq!(ledger.get(0), Some((r(1, 1, 10), State::Prepared)));
        assert_eq!(ledger.get(1), Some((r(2, 2, 20), State::Prepared)));
        assert_eq!(ledger.get(2), Some((r(3, 1, 30), State::Prepared)));
        assert_eq!(ledger.get(3), None);
        assert_eq!(ledger.find(2), Some((r(2, 2, 20), State::Prepared)));
        assert_eq!(ledger.find(9), None);
        let collected: [(Reservation, State); 3] =
            core::array::from_fn(|i| ledger.iter().nth(i).unwrap());
        assert_eq!(collected[0].0, r(1, 1, 10));
        assert_eq!(collected[2].1, State::Prepared);
    }

    #[test]
    fn empty_prepare_is_a_noop() {
        let mut ledger = Reservations::new();
        assert_eq!(ledger.prepare(&[]), Ok(()));
        assert!(ledger.is_empty());
    }

    #[test]
    fn duplicate_id_rejects_the_whole_batch() {
        // Collision with an existing live entry: the valid prefix of the
        // batch must NOT be registered.
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 1, 10)]).unwrap();
        assert_eq!(
            ledger.prepare(&[r(2, 1, 10), r(1, 1, 10)]),
            Err(Error::Invalid)
        );
        assert_eq!(ledger.len(), 1);
        assert!(ledger.find(2).is_none());
        // Collision inside the batch itself.
        let mut fresh = Reservations::new();
        assert_eq!(
            fresh.prepare(&[r(3, 1, 5), r(3, 2, 5)]),
            Err(Error::Invalid)
        );
        assert!(fresh.is_empty());
    }

    #[test]
    fn invalid_fields_reject_the_whole_batch() {
        let mut ledger = Reservations::new();
        assert_eq!(
            ledger.prepare(&[r(1, 1, 10), r(0, 1, 10)]),
            Err(Error::Invalid)
        );
        assert!(ledger.is_empty());
        assert_eq!(
            ledger.prepare(&[r(1, 1, 10), r(2, 1, 0)]),
            Err(Error::Invalid)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn capacity_is_bounded_at_sixteen() {
        let sixteen: [Reservation; MAX_RESERVATIONS] =
            core::array::from_fn(|i| r(i as u64 + 1, 1, 1));
        let mut ledger = Reservations::new();
        ledger.prepare(&sixteen).unwrap();
        assert_eq!(ledger.len(), 16);
        assert_eq!(ledger.prepare(&[r(17, 1, 1)]), Err(Error::Exhausted));
        assert_eq!(ledger.len(), 16);
        assert!(ledger.find(17).is_none());
        // An oversized batch registers nothing at all.
        let seventeen: [Reservation; MAX_RESERVATIONS + 1] =
            core::array::from_fn(|i| r(i as u64 + 1, 1, 1));
        let mut fresh = Reservations::new();
        assert_eq!(fresh.prepare(&seventeen), Err(Error::Exhausted));
        assert!(fresh.is_empty());
    }

    #[test]
    fn same_kind_overflow_is_refused_atomically() {
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 7, u64::MAX)]).unwrap();
        assert_eq!(ledger.prepare(&[r(2, 7, 1)]), Err(Error::Exhausted));
        assert_eq!(ledger.len(), 1);
        // Different kinds are never summed together (§7.5.1).
        ledger.prepare(&[r(3, 8, u64::MAX)]).unwrap();
        assert_eq!(ledger.len(), 2);
        // Overflow inside one batch leaves nothing registered.
        let mut fresh = Reservations::new();
        assert_eq!(
            fresh.prepare(&[r(1, 7, u64::MAX), r(2, 7, 1)]),
            Err(Error::Exhausted)
        );
        assert!(fresh.is_empty());
    }

    #[test]
    fn commit_all_marks_prepared_committed_and_blocks_refund() {
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 1, 10), r(2, 2, 20)]).unwrap();
        ledger.commit_all();
        assert_eq!(ledger.find(1).unwrap().1, State::Committed);
        assert_eq!(ledger.find(2).unwrap().1, State::Committed);
        let released = ledger.release_unused();
        assert!(released.is_empty());
        assert_eq!(ledger.len(), 2);
        // Committed ids keep blocking old-generation reuse.
        assert_eq!(ledger.prepare(&[r(1, 1, 10)]), Err(Error::Invalid));
    }

    #[test]
    fn release_refunds_only_unused_prepared_in_order() {
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 1, 10), r(2, 1, 20)]).unwrap();
        ledger.commit_all();
        ledger
            .prepare(&[r(3, 2, 30), r(4, 2, 40), r(5, 3, 50)])
            .unwrap();
        ledger.mark_inflight(4).unwrap();
        let released = ledger.release_unused();
        assert_eq!(released.len(), 2);
        assert_eq!(released.as_slice(), &[r(3, 2, 30), r(5, 3, 50)]);
        // Committed and in-flight entries stay occupied, in stable order.
        assert_eq!(ledger.len(), 3);
        assert_eq!(ledger.get(0), Some((r(1, 1, 10), State::Committed)));
        assert_eq!(ledger.get(1), Some((r(2, 1, 20), State::Committed)));
        assert_eq!(ledger.get(2), Some((r(4, 2, 40), State::Inflight)));
        assert!(ledger.find(3).is_none());
        assert!(ledger.find(5).is_none());
        // A second release has nothing left to refund.
        assert!(ledger.release_unused().is_empty());
        assert_eq!(ledger.len(), 3);
    }

    #[test]
    fn inflight_stays_occupied_and_is_never_refunded() {
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 1, 10)]).unwrap();
        ledger.mark_inflight(1).unwrap();
        assert_eq!(ledger.find(1).unwrap().1, State::Inflight);
        let released = ledger.release_unused();
        assert!(released.is_empty());
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger.find(1).unwrap().1, State::Inflight);
        // Idempotent re-marking of the same in-flight key.
        assert_eq!(ledger.mark_inflight(1), Ok(()));
        // commit_all never touches in-flight entries.
        ledger.commit_all();
        assert_eq!(ledger.find(1).unwrap().1, State::Inflight);
    }

    #[test]
    fn mark_inflight_rejects_unknown_and_committed_ids() {
        let mut ledger = Reservations::new();
        assert_eq!(ledger.mark_inflight(1), Err(Error::Invalid));
        ledger.prepare(&[r(1, 1, 10)]).unwrap();
        ledger.commit_all();
        assert_eq!(ledger.mark_inflight(1), Err(Error::Stale));
        assert_eq!(ledger.find(1).unwrap().1, State::Committed);
    }

    #[test]
    fn release_frees_slots_for_reuse() {
        let mut ledger = Reservations::new();
        let sixteen: [Reservation; MAX_RESERVATIONS] =
            core::array::from_fn(|i| r(i as u64 + 1, 1, 1));
        ledger.prepare(&sixteen).unwrap();
        let released = ledger.release_unused();
        assert_eq!(released.len(), 16);
        assert!(ledger.is_empty());
        // Released ids are new requests now; the full capacity is reusable.
        ledger.prepare(&sixteen).unwrap();
        assert_eq!(ledger.len(), 16);
    }

    #[test]
    fn failed_prepare_after_success_keeps_existing_entries() {
        let mut ledger = Reservations::new();
        ledger.prepare(&[r(1, 1, 10)]).unwrap();
        assert_eq!(
            ledger.prepare(&[r(2, 1, u64::MAX), r(3, 1, u64::MAX)]),
            Err(Error::Exhausted)
        );
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger.get(0), Some((r(1, 1, 10), State::Prepared)));
        assert!(ledger.find(2).is_none());
        assert!(ledger.find(3).is_none());
    }
}
