//! F13 §13.12.1 single-control-core audit congestion/consumption ledger.
//!
//! SecurityAudit v2 keeps a fixed 64-slot × 128 B pool (8 KiB): 16 system
//! reserved slots plus 16 groups × 3 slots (F13 安0.9 resource table). This
//! ledger is the bounded congestion/consumption metadata for that pool. The
//! 128 B record bodies stay in the existing single-record AUDIT_READ/ACK
//! transport; per F13 §13.12.1 there is no new batch wire, no expansion of
//! the 64 slots, and no cross-group quota borrowing.
//!
//! WHY these rules:
//! - New authorizations reserve FIRST. A full partition rejects the new
//!   authorization (`Rejected`) instead of overwriting evidence. Ordinary
//!   telemetry may be dropped (`DroppedTelemetry`), but critical evidence
//!   and unacknowledged records are never overwritten: a slot is only ever
//!   filled while free and only released by a matching ACK.
//! - Emergency revocation, isolation and real completion use the reserved
//!   partition, which group pressure can never exhaust.
//! - DENY events aggregate into a protected saturating counter and never
//!   occupy a slot (F13 安0.9), so a denial flood cannot evict evidence.
//!   Per-reason rows remain in `security::audit_denials_v2`; this ledger
//!   keeps the single protected total used by the congestion metrics.
//! - role11 consumes continuously on the existing ABI: at most 8 candidates
//!   per round (no need to fill), yielding on the remaining coordination
//!   quota, fair partition rotation, per-record seq/digest verification,
//!   never crossing the confirmed watermark and never clearing slots early.
//! - Takeover (supervisor/EL1) verifies the old consumer_generation and the
//!   confirmed read watermark, closes old read/ACK rights by switching the
//!   generation, and retains every unacknowledged slot.
//!
//! Bounded choices: one fixed `[Option<Slot>; 64]` array, no heap, checked
//! or saturating arithmetic everywhere, sticky counters that never wrap.
//! Clock regression fails closed (`Error::Clock`), matching the custody
//! style in `security_finding`.

use super::{Error, Identity};

pub const AUDIT_SLOTS: usize = 64;
pub const RESERVED_SLOTS: usize = 16;
pub const GROUPS: usize = 16;
pub const SLOTS_PER_GROUP: usize = 3;
pub const MAX_PER_ROUND: usize = 8;

/// 17 rotation partitions: index 0 is the reserved path, 1..=16 are groups
/// 0..15. Round-robin visits whole partitions, never borrowing another
/// partition's slots or quota (F13 §13.12.1).
const PARTITIONS: usize = GROUPS + 1;

const _: () = assert!(RESERVED_SLOTS + GROUPS * SLOTS_PER_GROUP == AUDIT_SLOTS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotKind {
    Reserved,
    Group { group: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReserveOutcome {
    /// Index into the fixed 64-slot pool (0..16 reserved, 16+g*3.. group g).
    Slot(usize),
    /// Ordinary telemetry dropped because the partition is full; counted in
    /// aggregate, never stored per event.
    DroppedTelemetry,
    /// New authorization rejected because the partition is full. Existing
    /// unacknowledged/critical evidence is never overwritten to make room.
    Rejected,
}

/// Frozen metric projection (F13 §13.12.1: occupancy, longest unacknowledged
/// age, rejection rate, consumption CPU, takeover latency). The rejection
/// rate is derivable from `rejected_new` against the caller's own admission
/// attempts: every `Rejected` outcome corresponds to exactly one attempt.
/// The fixed field list deliberately carries no attempts counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditMetrics {
    pub occupied: usize,
    pub longest_unacked_ns: u64,
    pub deny_count: u64,
    pub dropped_telemetry: u64,
    pub rejected_new: u64,
    pub consumed_cpu_ns: u64,
    pub takeover_latency_ns: u64,
    pub ack_watermark: u64,
}

/// Admission metadata for one 128 B audit record. Criticality is an
/// admission-time decision only (full partition: reject vs drop); once
/// admitted, every record is protected equally until ACK, so no per-slot
/// critical flag is stored.
#[derive(Clone, Copy)]
struct Slot {
    seq: u64,
    digest: [u8; 32],
    /// Reserve timestamp; the unacked-age and takeover-latency metrics are
    /// measured from it.
    reserved_ns: u64,
    /// Read by a verified consume round but not yet acknowledged. Read slots
    /// are still unacknowledged evidence and are never reused or cleared.
    read: bool,
}

pub struct AuditCongestionLedger {
    consumer_generation: u64,
    ack_watermark: u64,
    last_reserved_seq: u64,
    last_ns: u64,
    slots: [Option<Slot>; AUDIT_SLOTS],
    deny_count: u64,
    dropped_telemetry: u64,
    rejected_new: u64,
    consumed_cpu_ns: u64,
    takeover_latency_ns: u64,
    /// Fair-rotation cursor over the 17 partitions; persists across rounds
    /// and takeovers so no partition is permanently preferred.
    rotation: usize,
}

// The ledger stores only the supervisor's authenticated generation word, not
// a full Identity, so the pool stays bounded metadata. Identity is two Copy
// u64 words; the mounting supervisor binds the real identity (F13 安0.9).
const _: () = assert!(core::mem::size_of::<Identity>() == 2 * core::mem::size_of::<u64>());
// Bounded within the 8 KiB audit pool budget even without niche optimization.
const _: () = assert!(core::mem::size_of::<AuditCongestionLedger>() <= AUDIT_SLOTS * 128);

/// Slot indices of rotation partition `p`: 0 = reserved, 1..=16 = groups.
const fn partition_bounds(p: usize) -> (usize, usize) {
    if p == 0 {
        (0, RESERVED_SLOTS)
    } else {
        let g = p - 1;
        (
            RESERVED_SLOTS + g * SLOTS_PER_GROUP,
            RESERVED_SLOTS + (g + 1) * SLOTS_PER_GROUP,
        )
    }
}

impl AuditCongestionLedger {
    /// Bind the ledger to one nonzero authenticated consumer generation.
    /// Generation 0 is never a valid reader (fail-closed).
    pub fn new(consumer_generation: u64) -> Result<Self, Error> {
        if consumer_generation == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            consumer_generation,
            ack_watermark: 0,
            last_reserved_seq: 0,
            last_ns: 0,
            slots: [None; AUDIT_SLOTS],
            deny_count: 0,
            dropped_telemetry: 0,
            rejected_new: 0,
            consumed_cpu_ns: 0,
            takeover_latency_ns: 0,
            rotation: 0,
        })
    }

    /// Monotonic observation clock shared by reserve/consume/takeover.
    /// Regression fails closed; equal timestamps are accepted.
    fn time(&mut self, now_ns: u64) -> Result<(), Error> {
        if now_ns < self.last_ns {
            return Err(Error::Clock);
        }
        self.last_ns = now_ns;
        Ok(())
    }

    /// Reserve BEFORE granting a new authorization (F13 §13.12.1).
    ///
    /// Sequence rules: `seq` must exceed both the confirmed watermark and
    /// the last reserved seq (EL1 assigns strictly increasing sequences).
    /// Replaying the most recent seq with the same digest is idempotent and
    /// returns the original slot; a different digest for the same seq is
    /// `Denied` (同键异摘要拒绝, F13 安0.9). Idempotent replay is recognized
    /// only for the most recent seq — the only seq a legitimate producer can
    /// retry. A seq already released by ACK above the frontier is `Stale`:
    /// the ledger keeps no tombstones, and confirmed history is never
    /// re-reserved.
    ///
    /// Capacity rules: only the kind's own partition is searched (reserved
    /// 0..16, group g 16+g*3..+3); free slots are filled, occupied slots are
    /// NEVER overwritten. Full partition: critical => `Rejected` (reject the
    /// new authorization), ordinary telemetry => `DroppedTelemetry`
    /// (aggregate counter). Rejected/dropped seqs are not burned: the
    /// producer may retry the same seq once capacity frees, as long as no
    /// higher seq has been reserved since.
    pub fn reserve(
        &mut self,
        kind: SlotKind,
        critical: bool,
        seq: u64,
        digest: [u8; 32],
        now_ns: u64,
    ) -> Result<ReserveOutcome, Error> {
        let (lo, hi) = match kind {
            SlotKind::Reserved => (0, RESERVED_SLOTS),
            SlotKind::Group { group } => {
                let g = usize::from(group);
                if g >= GROUPS {
                    return Err(Error::Invalid);
                }
                (
                    RESERVED_SLOTS + g * SLOTS_PER_GROUP,
                    RESERVED_SLOTS + (g + 1) * SLOTS_PER_GROUP,
                )
            }
        };
        if seq <= self.ack_watermark || seq < self.last_reserved_seq {
            return Err(Error::Stale);
        }
        let mut replay = None;
        if seq == self.last_reserved_seq {
            match self
                .slots
                .iter()
                .position(|s| s.is_some_and(|s| s.seq == seq))
            {
                Some(idx) => {
                    let slot = self.slots[idx].ok_or(Error::Denied)?;
                    if slot.digest != digest {
                        return Err(Error::Denied);
                    }
                    replay = Some(idx);
                }
                // Already acked and released while the frontier is blocked
                // by a smaller unacked seq: no tombstone, fail closed.
                None => return Err(Error::Stale),
            }
        }
        self.time(now_ns)?;
        if let Some(idx) = replay {
            return Ok(ReserveOutcome::Slot(idx));
        }
        match self.slots[lo..hi].iter().position(Option::is_none) {
            Some(offset) => {
                let idx = lo + offset;
                self.slots[idx] = Some(Slot {
                    seq,
                    digest,
                    reserved_ns: now_ns,
                    read: false,
                });
                self.last_reserved_seq = seq;
                Ok(ReserveOutcome::Slot(idx))
            }
            None => {
                if critical {
                    self.rejected_new = self.rejected_new.saturating_add(1);
                    Ok(ReserveOutcome::Rejected)
                } else {
                    self.dropped_telemetry = self.dropped_telemetry.saturating_add(1);
                    Ok(ReserveOutcome::DroppedTelemetry)
                }
            }
        }
    }

    /// DENY aggregation (F13 安0.9): a protected saturating sticky counter.
    /// Never occupies a slot, never wraps, never resets.
    pub fn deny(&mut self) {
        self.deny_count = self.deny_count.saturating_add(1);
    }

    /// role11 continuous consumption on the existing single-record ABI
    /// (F13 §13.12.1): at most `MAX_PER_ROUND` candidates, no need to fill.
    ///
    /// Fair rotation: partitions are visited round-robin starting at the
    /// persistent cursor (reserved first, then groups 0..15 in fixed cyclic
    /// order); within a partition, slots are offered in index order. After a
    /// round the cursor advances past the last served partition, so a
    /// backlog in one partition cannot starve the others across rounds.
    ///
    /// Quota: before each record, if the remaining coordination quota is
    /// below `per_record_ns` the round yields (returns the count so far).
    /// Each successfully consumed record charges `per_record_ns` into
    /// `consumed_cpu_ns` (saturating).
    ///
    /// Verification: `verify(seq, &digest)` runs per record with the real
    /// stored digest. A failure leaves that slot unread, stops the round
    /// fail-closed and returns the count so far; the failed record is not
    /// charged and stays pending for a later round.
    ///
    /// Never touches slots at or below the confirmed watermark, never
    /// clears slots (only ACK releases), never crosses partitions.
    pub fn consume_round(
        &mut self,
        consumer_gen: u64,
        remaining_coordination_ns: u64,
        per_record_ns: u64,
        now_ns: u64,
        mut verify: impl FnMut(u64, &[u8; 32]) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if consumer_gen != self.consumer_generation {
            return Err(Error::Denied);
        }
        if per_record_ns == 0 {
            return Err(Error::Invalid);
        }
        self.time(now_ns)?;
        let mut remaining = remaining_coordination_ns;
        let mut consumed = 0usize;
        let start = self.rotation;
        let mut last_served = None;
        'round: for step in 0..PARTITIONS {
            let partition = (start + step) % PARTITIONS;
            let (lo, hi) = partition_bounds(partition);
            for idx in lo..hi {
                let Some(slot) = self.slots[idx] else {
                    continue;
                };
                if slot.read || slot.seq <= self.ack_watermark {
                    continue;
                }
                if remaining < per_record_ns {
                    break 'round;
                }
                if verify(slot.seq, &slot.digest).is_err() {
                    break 'round;
                }
                if let Some(slot) = self.slots[idx].as_mut() {
                    slot.read = true;
                }
                remaining = remaining.saturating_sub(per_record_ns);
                self.consumed_cpu_ns = self.consumed_cpu_ns.saturating_add(per_record_ns);
                consumed += 1;
                last_served = Some(partition);
                if consumed >= MAX_PER_ROUND {
                    break 'round;
                }
            }
        }
        if let Some(partition) = last_served {
            self.rotation = (partition + 1) % PARTITIONS;
        }
        Ok(consumed)
    }

    /// Acknowledge one actually-read record with a matching digest; only
    /// then is the slot released for reuse (F13 §13.12.1: ACK 才释放).
    ///
    /// Watermark frontier: the watermark advances monotonically to the
    /// largest W such that no unacked slot has seq <= W — equivalently
    /// `min(held seqs) - 1`, or `last_reserved_seq` when no slot is held.
    /// Dropped/rejected seqs never occupied a slot and do not block the
    /// frontier. Out-of-order ACKs are allowed; the frontier simply waits
    /// for the smallest unacked seq.
    ///
    /// Idempotency: `seq <= ack_watermark` returns Ok — the durable frontier
    /// is the confirmation proof, and released records keep no digest
    /// tombstone to re-check. Above the frontier a live read slot with a
    /// matching digest is required; unread, mismatched, absent or
    /// wrong-generation requests are `Denied`.
    pub fn ack(&mut self, consumer_gen: u64, seq: u64, digest: [u8; 32]) -> Result<(), Error> {
        if consumer_gen != self.consumer_generation {
            return Err(Error::Denied);
        }
        if seq <= self.ack_watermark {
            return Ok(());
        }
        let idx = self
            .slots
            .iter()
            .position(|s| s.is_some_and(|s| s.seq == seq))
            .ok_or(Error::Denied)?;
        let slot = self.slots[idx].ok_or(Error::Denied)?;
        if !slot.read || slot.digest != digest {
            return Err(Error::Denied);
        }
        self.slots[idx] = None;
        let frontier = match self.slots.iter().flatten().map(|s| s.seq).min() {
            Some(min_seq) => min_seq.saturating_sub(1),
            None => self.last_reserved_seq,
        };
        self.ack_watermark = self.ack_watermark.max(frontier);
        Ok(())
    }

    /// Supervisor/EL1 takeover (F13 安0.9): verify the old
    /// consumer_generation, confirm the read watermark, then issue a new
    /// generation. Old read/ACK rights close by generation mismatch — no
    /// separate capability table is needed. ALL unacked slots (read or
    /// unread) are retained with their state; the rotation cursor persists.
    ///
    /// `takeover_latency_ns` is defined as `now_ns` minus the oldest pending
    /// reserve timestamp (the worst-case evidence wait the successor
    /// inherits), or 0 when nothing is pending. It is sticky until the next
    /// takeover.
    ///
    /// Errors: wrong old generation => `Denied`; watermark mismatch =>
    /// `Stale` (the supervisor's confirmed view is out of date);
    /// `new_gen <= old_gen` => `Invalid`; clock regression => `Clock`.
    pub fn takeover(
        &mut self,
        old_gen: u64,
        confirmed_watermark: u64,
        new_gen: u64,
        now_ns: u64,
    ) -> Result<(), Error> {
        if old_gen != self.consumer_generation {
            return Err(Error::Denied);
        }
        if confirmed_watermark != self.ack_watermark {
            return Err(Error::Stale);
        }
        if new_gen <= old_gen {
            return Err(Error::Invalid);
        }
        self.time(now_ns)?;
        let oldest = self.slots.iter().flatten().map(|s| s.reserved_ns).min();
        self.takeover_latency_ns = match oldest {
            Some(reserved_ns) => now_ns.saturating_sub(reserved_ns),
            None => 0,
        };
        self.consumer_generation = new_gen;
        Ok(())
    }

    /// Frozen metric projection. `occupied` counts every held slot (read or
    /// unread). `longest_unacked_ns` is the maximum age among unacked slots
    /// measured against the last observed `now_ns` (reserve/consume/takeover
    /// all observe time); 0 when nothing is unacked. Counters are sticky
    /// saturating totals, never reset. `takeover_latency_ns` holds the last
    /// recorded takeover latency (0 before any takeover).
    pub fn metrics(&self) -> AuditMetrics {
        let mut occupied = 0usize;
        let mut longest_unacked_ns = 0u64;
        for slot in self.slots.iter().flatten() {
            occupied += 1;
            let age = self.last_ns.saturating_sub(slot.reserved_ns);
            if age > longest_unacked_ns {
                longest_unacked_ns = age;
            }
        }
        AuditMetrics {
            occupied,
            longest_unacked_ns,
            deny_count: self.deny_count,
            dropped_telemetry: self.dropped_telemetry,
            rejected_new: self.rejected_new,
            consumed_cpu_ns: self.consumed_cpu_ns,
            takeover_latency_ns: self.takeover_latency_ns,
            ack_watermark: self.ack_watermark,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger() -> AuditCongestionLedger {
        AuditCongestionLedger::new(1).unwrap()
    }

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn ok_verify(_: u64, _: &[u8; 32]) -> Result<(), Error> {
        Ok(())
    }

    #[test]
    fn new_requires_nonzero_generation_and_initial_metrics() {
        assert!(matches!(AuditCongestionLedger::new(0), Err(Error::Invalid)));
        let l = AuditCongestionLedger::new(7).unwrap();
        let m = l.metrics();
        assert_eq!(m.occupied, 0);
        assert_eq!(m.longest_unacked_ns, 0);
        assert_eq!(m.deny_count, 0);
        assert_eq!(m.dropped_telemetry, 0);
        assert_eq!(m.rejected_new, 0);
        assert_eq!(m.consumed_cpu_ns, 0);
        assert_eq!(m.takeover_latency_ns, 0);
        assert_eq!(m.ack_watermark, 0);
    }

    #[test]
    fn slot_layout_partitions_and_invalid_group() {
        let mut l = ledger();
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
                .unwrap(),
            ReserveOutcome::Slot(0)
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 2, digest(2), 100)
                .unwrap(),
            ReserveOutcome::Slot(16)
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 15 }, true, 3, digest(3), 100)
                .unwrap(),
            ReserveOutcome::Slot(61)
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 16 }, true, 4, digest(4), 100),
            Err(Error::Invalid)
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: u16::MAX }, true, 4, digest(4), 100),
            Err(Error::Invalid)
        );
        for seq in 4..=18u64 {
            assert!(matches!(
                l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                    .unwrap(),
                ReserveOutcome::Slot(_)
            ));
        }
        // Reserved partition now holds exactly 16 slots (indices 0..15).
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 19, digest(19), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(l.metrics().occupied, 18);
    }

    #[test]
    fn group_exhaustion_rejects_critical_and_drops_telemetry() {
        let mut l = ledger();
        for k in 0..3u64 {
            assert_eq!(
                l.reserve(SlotKind::Group { group: 3 }, true, k + 1, digest(1), 100)
                    .unwrap(),
                ReserveOutcome::Slot(25 + k as usize)
            );
        }
        assert_eq!(
            l.reserve(SlotKind::Group { group: 3 }, true, 4, digest(4), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 3 }, false, 5, digest(5), 100)
                .unwrap(),
            ReserveOutcome::DroppedTelemetry
        );
        let m = l.metrics();
        assert_eq!(m.occupied, 3);
        assert_eq!(m.rejected_new, 1);
        assert_eq!(m.dropped_telemetry, 1);
        // Free one slot via read+ACK; the rejected seq is then retryable.
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap(),
            3
        );
        l.ack(1, 1, digest(1)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 1);
        assert_eq!(
            l.reserve(SlotKind::Group { group: 3 }, true, 4, digest(4), 300)
                .unwrap(),
            ReserveOutcome::Slot(25)
        );
        // Other partitions are unaffected by group 3 pressure.
        assert!(matches!(
            l.reserve(SlotKind::Group { group: 4 }, true, 6, digest(6), 300)
                .unwrap(),
            ReserveOutcome::Slot(_)
        ));
        assert!(matches!(
            l.reserve(SlotKind::Reserved, true, 7, digest(7), 300)
                .unwrap(),
            ReserveOutcome::Slot(_)
        ));
    }

    #[test]
    fn rejected_and_dropped_seqs_are_not_burned() {
        let mut l = ledger();
        for k in 0..3u64 {
            l.reserve(SlotKind::Group { group: 0 }, true, k + 1, digest(1), 100)
                .unwrap();
        }
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, false, 5, digest(5), 100)
                .unwrap(),
            ReserveOutcome::DroppedTelemetry
        );
        l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        l.ack(1, 1, digest(1)).unwrap();
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 300)
                .unwrap(),
            ReserveOutcome::Slot(16)
        );
        // Only one slot was freed, so seq 5 needs a second ACK before it fits.
        l.ack(1, 2, digest(1)).unwrap();
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, false, 5, digest(5), 300)
                .unwrap(),
            ReserveOutcome::Slot(17)
        );
    }

    #[test]
    fn reserved_path_independent_of_group_pressure() {
        let mut l = ledger();
        let mut seq = 1u64;
        for g in 0..16u16 {
            for _ in 0..3 {
                assert!(matches!(
                    l.reserve(
                        SlotKind::Group { group: g },
                        true,
                        seq,
                        digest(seq as u8),
                        100
                    )
                    .unwrap(),
                    ReserveOutcome::Slot(_)
                ));
                seq += 1;
            }
        }
        assert_eq!(l.metrics().occupied, 48);
        // Emergency revocation/isolation/real completion keep the reserved
        // path even with every group slot occupied.
        for i in 0..16 {
            assert_eq!(
                l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                    .unwrap(),
                ReserveOutcome::Slot(i)
            );
            seq += 1;
        }
        assert_eq!(l.metrics().occupied, 64);
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, seq, digest(1), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, false, seq + 1, digest(2), 100)
                .unwrap(),
            ReserveOutcome::DroppedTelemetry
        );
    }

    #[test]
    fn no_cross_group_quota_borrowing() {
        let mut l = ledger();
        for k in 0..3u64 {
            l.reserve(SlotKind::Group { group: 0 }, true, k + 1, digest(1), 100)
                .unwrap();
        }
        // 61 slots are free globally, yet group 0 may not borrow them.
        assert_eq!(l.metrics().occupied, 3);
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 1 }, true, 4, digest(4), 100)
                .unwrap(),
            ReserveOutcome::Slot(19)
        );
    }

    #[test]
    fn deny_aggregation_occupies_no_slots_and_saturates_sticky() {
        let mut l = ledger();
        for _ in 0..5 {
            l.deny();
        }
        let m = l.metrics();
        assert_eq!(m.deny_count, 5);
        assert_eq!(m.occupied, 0);
        l.deny_count = u64::MAX - 1;
        l.deny();
        l.deny();
        assert_eq!(l.metrics().deny_count, u64::MAX);
        for k in 0..3u64 {
            l.reserve(SlotKind::Group { group: 0 }, true, k + 1, digest(1), 100)
                .unwrap();
        }
        l.dropped_telemetry = u64::MAX;
        l.rejected_new = u64::MAX;
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, false, 4, digest(4), 100)
                .unwrap(),
            ReserveOutcome::DroppedTelemetry
        );
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 5, digest(5), 100)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        let m = l.metrics();
        assert_eq!(m.dropped_telemetry, u64::MAX);
        assert_eq!(m.rejected_new, u64::MAX);
        l.consumed_cpu_ns = u64::MAX - 5;
        l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        assert_eq!(l.metrics().consumed_cpu_ns, u64::MAX);
    }

    #[test]
    fn seq_monotonic_idempotent_replay_and_digest_conflict() {
        let mut l = ledger();
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 5, digest(5), 100)
                .unwrap(),
            ReserveOutcome::Slot(0)
        );
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 4, digest(4), 100),
            Err(Error::Stale)
        );
        // Same seq + same digest: idempotent return of the original slot.
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 5, digest(5), 100)
                .unwrap(),
            ReserveOutcome::Slot(0)
        );
        // Same seq + different digest: Denied.
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 5, digest(9), 100),
            Err(Error::Denied)
        );
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 0, digest(0), 100),
            Err(Error::Stale)
        );
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 6, digest(6), 100)
                .unwrap(),
            ReserveOutcome::Slot(1)
        );
        l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        l.ack(1, 6, digest(6)).unwrap();
        // seq 6 released above the blocked frontier: no tombstone, Stale.
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 6, digest(6), 300),
            Err(Error::Stale)
        );
        l.ack(1, 5, digest(5)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 6);
        // Confirmed history is never re-reserved.
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 6, digest(6), 300),
            Err(Error::Stale)
        );
    }

    #[test]
    fn clock_regression_fails_closed() {
        let mut l = ledger();
        l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 2, digest(2), 99),
            Err(Error::Clock)
        );
        // Idempotent replay is clock-gated too.
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 1, digest(1), 99),
            Err(Error::Clock)
        );
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 99, ok_verify),
            Err(Error::Clock)
        );
        assert_eq!(l.takeover(1, 0, 2, 99), Err(Error::Clock));
        // Equal timestamps are accepted.
        l.reserve(SlotKind::Reserved, true, 2, digest(2), 100)
            .unwrap();
    }

    #[test]
    fn consume_caps_at_eight_and_yields_on_quota() {
        let mut l = ledger();
        for seq in 1..=10u64 {
            l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        assert_eq!(l.consume_round(1, u64::MAX, 10, 200, ok_verify).unwrap(), 8);
        assert_eq!(l.metrics().consumed_cpu_ns, 80);
        assert_eq!(l.consume_round(1, u64::MAX, 10, 300, ok_verify).unwrap(), 2);
        assert_eq!(l.metrics().consumed_cpu_ns, 100);
        // Consumption never clears slots.
        assert_eq!(l.metrics().occupied, 10);

        let mut l2 = ledger();
        for seq in 1..=3u64 {
            l2.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        // Quota 25 covers two 10 ns records, then yields.
        assert_eq!(l2.consume_round(1, 25, 10, 200, ok_verify).unwrap(), 2);
        assert_eq!(l2.metrics().consumed_cpu_ns, 20);
        assert_eq!(l2.consume_round(1, 9, 10, 300, ok_verify).unwrap(), 0);
        assert_eq!(
            l2.consume_round(1, 100, 0, 300, ok_verify),
            Err(Error::Invalid)
        );
        assert_eq!(
            l2.consume_round(9, 100, 10, 300, ok_verify),
            Err(Error::Denied)
        );
    }

    #[test]
    fn verify_failure_stops_round_and_keeps_slot_unread() {
        let mut l = ledger();
        for seq in 1..=3u64 {
            l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        let n = l
            .consume_round(1, 1_000_000, 10, 200, |seq, d| {
                // The real stored digest is handed to the verifier.
                assert_eq!(d, &digest(seq as u8));
                if seq == 2 { Err(Error::Denied) } else { Ok(()) }
            })
            .unwrap();
        assert_eq!(n, 1);
        // The failed record is not charged and stays pending.
        assert_eq!(l.metrics().consumed_cpu_ns, 10);
        assert_eq!(l.metrics().occupied, 3);
        let n = l.consume_round(1, 1_000_000, 10, 300, ok_verify).unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn fair_rotation_across_partitions() {
        let mut l = ledger();
        l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        l.reserve(SlotKind::Group { group: 0 }, true, 2, digest(2), 100)
            .unwrap();
        l.reserve(SlotKind::Group { group: 1 }, true, 3, digest(3), 100)
            .unwrap();
        let mut seen = [0u64; 8];
        let mut n = 0usize;
        let count = l
            .consume_round(1, 1_000_000, 10, 200, |seq, _| {
                seen[n] = seq;
                n += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 3);
        // Round 1 starts at the reserved partition, then groups in order.
        assert_eq!(seen[..3], [1, 2, 3]);
        // Cursor now sits at group 2; new pending records rotate accordingly.
        // Seqs stay globally strictly increasing (4,5,6); the rotation order
        // is independent of seq order.
        l.reserve(SlotKind::Group { group: 2 }, true, 4, digest(4), 300)
            .unwrap();
        l.reserve(SlotKind::Reserved, true, 5, digest(5), 300)
            .unwrap();
        l.reserve(SlotKind::Group { group: 0 }, true, 6, digest(6), 300)
            .unwrap();
        n = 0;
        let count = l
            .consume_round(1, 1_000_000, 10, 400, |seq, _| {
                seen[n] = seq;
                n += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(seen[..3], [4, 5, 6]);
    }

    #[test]
    fn watermark_frontier_and_ack_gates() {
        let mut l = ledger();
        for seq in 1..=3u64 {
            l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        // Unread records cannot be acked.
        assert_eq!(l.ack(1, 1, digest(1)), Err(Error::Denied));
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap(),
            3
        );
        assert_eq!(l.ack(1, 2, digest(9)), Err(Error::Denied));
        assert_eq!(l.ack(2, 2, digest(2)), Err(Error::Denied));
        // Out-of-order ACK releases the slot but the frontier waits for seq 1.
        l.ack(1, 2, digest(2)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 0);
        assert_eq!(l.metrics().occupied, 2);
        // Nothing unread remains; consumption never crosses the watermark.
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 300, ok_verify).unwrap(),
            0
        );
        l.ack(1, 1, digest(1)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 2);
        l.ack(1, 3, digest(3)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 3);
        assert_eq!(l.metrics().occupied, 0);
        assert_eq!(
            l.reserve(SlotKind::Reserved, true, 2, digest(2), 400),
            Err(Error::Stale)
        );
        assert!(matches!(
            l.reserve(SlotKind::Reserved, true, 4, digest(4), 400)
                .unwrap(),
            ReserveOutcome::Slot(_)
        ));
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 500, ok_verify).unwrap(),
            1
        );
    }

    #[test]
    fn ack_idempotency_at_frontier() {
        let mut l = ledger();
        for seq in 1..=3u64 {
            l.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        l.ack(1, 1, digest(1)).unwrap();
        l.ack(1, 2, digest(2)).unwrap();
        l.ack(1, 3, digest(3)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 3);
        // At or below the durable frontier: idempotent Ok, no tombstone to
        // re-check the digest against.
        l.ack(1, 2, digest(99)).unwrap();
        l.ack(1, 3, [0; 32]).unwrap();
        assert_eq!(l.metrics().ack_watermark, 3);
        // Above the frontier a released slot has no tombstone: Denied.
        let mut l2 = ledger();
        for seq in 1..=3u64 {
            l2.reserve(SlotKind::Reserved, true, seq, digest(seq as u8), 100)
                .unwrap();
        }
        l2.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        l2.ack(1, 3, digest(3)).unwrap();
        assert_eq!(l2.metrics().ack_watermark, 0);
        assert_eq!(l2.ack(1, 3, digest(3)), Err(Error::Denied));
    }

    #[test]
    fn read_but_unacked_slots_never_reused() {
        let mut l = ledger();
        for k in 0..3u64 {
            l.reserve(SlotKind::Group { group: 0 }, true, k + 1, digest(1), 100)
                .unwrap();
        }
        l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        // Read is not released: critical evidence stays protected.
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 300)
                .unwrap(),
            ReserveOutcome::Rejected
        );
        assert_eq!(l.metrics().occupied, 3);
        l.ack(1, 1, digest(1)).unwrap();
        l.ack(1, 2, digest(1)).unwrap();
        l.ack(1, 3, digest(1)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 3);
        assert_eq!(
            l.reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 400)
                .unwrap(),
            ReserveOutcome::Slot(16)
        );
    }

    #[test]
    fn takeover_retains_unacked_and_closes_old_generation() {
        let mut l = ledger();
        l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        l.reserve(SlotKind::Group { group: 0 }, true, 2, digest(2), 100)
            .unwrap();
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap(),
            2
        );
        assert_eq!(l.takeover(2, 0, 3, 300), Err(Error::Denied));
        assert_eq!(l.takeover(1, 5, 2, 300), Err(Error::Stale));
        assert_eq!(l.takeover(1, 0, 1, 300), Err(Error::Invalid));
        assert_eq!(l.takeover(1, 0, 0, 300), Err(Error::Invalid));
        l.takeover(1, 0, 2, 300).unwrap();
        // Unacked slots (read or unread) are retained with their state.
        assert_eq!(l.metrics().occupied, 2);
        assert_eq!(
            l.consume_round(1, 1_000_000, 10, 400, ok_verify),
            Err(Error::Denied)
        );
        assert_eq!(l.ack(1, 1, digest(1)), Err(Error::Denied));
        // Both records were already read; the successor may ack them.
        assert_eq!(
            l.consume_round(2, 1_000_000, 10, 400, ok_verify).unwrap(),
            0
        );
        l.ack(2, 1, digest(1)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 1);
        l.ack(2, 2, digest(2)).unwrap();
        assert_eq!(l.metrics().ack_watermark, 2);
        l.takeover(2, 2, 3, 500).unwrap();
        assert_eq!(l.metrics().takeover_latency_ns, 0);
    }

    #[test]
    fn takeover_latency_definitions() {
        let mut l = ledger();
        l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        l.reserve(SlotKind::Group { group: 0 }, true, 2, digest(2), 300)
            .unwrap();
        l.takeover(1, 0, 2, 500).unwrap();
        // Oldest pending reserve timestamp: 500 - 100.
        assert_eq!(l.metrics().takeover_latency_ns, 400);
        // Read-but-unacked records still count as pending.
        let mut l2 = ledger();
        l2.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        l2.consume_round(1, 1_000_000, 10, 200, ok_verify).unwrap();
        l2.takeover(1, 0, 2, 500).unwrap();
        assert_eq!(l2.metrics().takeover_latency_ns, 400);
        // Nothing pending: latency 0.
        let mut l3 = ledger();
        l3.takeover(1, 0, 2, 500).unwrap();
        assert_eq!(l3.metrics().takeover_latency_ns, 0);
    }

    #[test]
    fn metrics_longest_unacked_age_and_occupancy() {
        let mut l = ledger();
        l.reserve(SlotKind::Reserved, true, 1, digest(1), 100)
            .unwrap();
        l.reserve(SlotKind::Reserved, true, 2, digest(2), 200)
            .unwrap();
        let m = l.metrics();
        assert_eq!(m.occupied, 2);
        // Age measured against the last observed now (200).
        assert_eq!(m.longest_unacked_ns, 100);
        l.consume_round(1, 1_000_000, 10, 500, ok_verify).unwrap();
        assert_eq!(l.metrics().longest_unacked_ns, 400);
        l.ack(1, 1, digest(1)).unwrap();
        assert_eq!(l.metrics().longest_unacked_ns, 300);
        assert_eq!(l.metrics().occupied, 1);
        l.ack(1, 2, digest(2)).unwrap();
        let m = l.metrics();
        assert_eq!(m.longest_unacked_ns, 0);
        assert_eq!(m.occupied, 0);
        assert_eq!(m.ack_watermark, 2);
    }
}
