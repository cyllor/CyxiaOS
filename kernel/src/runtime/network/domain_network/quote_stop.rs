//! Protected custody of an asynchronous real quote-owner stop. The request's
//! first snapshot/deadline never move while EL0 is busy, and no elapsed-time
//! inference is accepted as a stop receipt.
use super::abi::{self, QuoteStopReceiptWire, QuoteStopWire};
use cyxia_prototype::{
    domains::{Error, ObjectKey},
    policy::Snapshot,
};

const HISTORY: usize = 64;
pub(super) const TARGET: ObjectKey = ObjectKey {
    id: abi::OFFER_SERVICE_ID,
    generation: 1,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub boot: u64,
    pub replay: u64,
    pub owner: ObjectKey,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub command: QuoteStopWire,
    pub snapshot: Snapshot,
    pub accepted_ns: u64,
    pub receipt: Option<QuoteStopReceiptWire>,
}
pub(crate) struct Journal<const N: usize = HISTORY> {
    records: [Option<Record>; N],
    used: usize,
    delivered: Option<usize>,
}
impl<const N: usize> Journal<N> {
    pub(crate) const fn new() -> Self {
        Self {
            records: [None; N],
            used: 0,
            delivered: None,
        }
    }
    fn validate_identity(id: Identity, snapshot: Snapshot, now: u64) -> Result<(), Error> {
        if id.boot == 0
            || id.replay == 0
            || id.owner.id == 0
            || id.owner.generation == 0
            || snapshot.sequence == 0
            || snapshot.core_generation == 0
            || snapshot.ledger_generation == 0
            || snapshot.taken_ns > now
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Absence is conclusive only while no different command still owns the
    /// outbox. Retained requests count as custody before EL0 has acknowledged
    /// them; neither elapsed time nor a failed receipt erases that fact.
    pub(crate) fn custody(
        &self,
        id: Identity,
        snapshot: Snapshot,
        now: u64,
    ) -> Result<bool, Error> {
        Self::validate_identity(id, snapshot, now)?;
        if let Some(old) = self.records[..self.used].iter().flatten().find(|r| {
            r.command.boot_epoch == id.boot
                && r.command.replay_id == id.replay
                && r.command.owner_id == id.owner.id
                && r.command.owner_generation == id.owner.generation
                && r.snapshot.sequence == snapshot.sequence
        }) {
            return if old.snapshot == snapshot {
                Ok(true)
            } else {
                Err(Error::Conflict)
            };
        }
        if self
            .delivered
            .and_then(|i| self.records[i])
            .is_some_and(|r| r.receipt.is_none())
        {
            return Err(Error::Busy);
        }
        Ok(false)
    }
    pub(crate) fn request(
        &mut self,
        id: Identity,
        snapshot: Snapshot,
        now: u64,
    ) -> Result<Record, Error> {
        Self::validate_identity(id, snapshot, now)?;
        if let Some(old) = self.records[..self.used].iter().flatten().find(|r| {
            r.command.boot_epoch == id.boot
                && r.command.replay_id == id.replay
                && r.command.owner_id == id.owner.id
                && r.command.owner_generation == id.owner.generation
                && r.snapshot.sequence == snapshot.sequence
        }) {
            return if old.snapshot == snapshot {
                Ok(*old)
            } else {
                Err(Error::Conflict)
            };
        }
        if self
            .delivered
            .and_then(|i| self.records[i])
            .is_some_and(|r| r.receipt.is_none())
        {
            return Err(Error::Busy);
        }
        if self.used == N {
            return Err(Error::Capacity);
        }
        let command = QuoteStopWire {
            boot_epoch: id.boot,
            replay_id: id.replay,
            owner_id: id.owner.id,
            owner_generation: id.owner.generation,
            sequence: (1u64 << 63) | self.used as u64 + 1,
            issued_ns: snapshot.taken_ns,
        };
        let record = Record {
            command,
            snapshot,
            accepted_ns: now,
            receipt: None,
        };
        self.records[self.used] = Some(record);
        self.delivered = Some(self.used);
        self.used += 1;
        Ok(record)
    }
    pub(crate) fn pending(&self, boot: u64) -> QuoteStopWire {
        self.delivered
            .and_then(|i| self.records[i])
            .filter(|r| r.command.boot_epoch == boot)
            .map_or(QuoteStopWire::EMPTY, |r| r.command)
    }
    pub(crate) fn observe(&mut self, receipt: QuoteStopReceiptWire, now: u64) -> Result<(), Error> {
        let row = self.records[..self.used]
            .iter_mut()
            .flatten()
            .find(|r| r.command == receipt.command)
            .ok_or(Error::Stale)?;
        if let Some(old) = row.receipt {
            return if old == receipt {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if !matches!(receipt.outcome, abi::DOMAIN_APPLIED | abi::DOMAIN_REJECTED)
            || receipt.started_ns < row.accepted_ns
            || receipt.finished_ns < receipt.started_ns
            || receipt.finished_ns > now
        {
            return Err(Error::Again);
        }
        row.receipt = Some(receipt);
        Ok(())
    }
}
