//! Protected break-before-make storage with exact executing CPU generations.

use super::{Error, PAGE_SIZE};

pub const METADATA_BATCH_MAX: usize = 16;
pub const BBM_TRANSITION_SLOTS: usize = 64;
// This internal representation uses sixty-four 56-byte records and sixteen
// shared four-CPU snapshots, fitting the existing 4 KiB protected contract
// without dropping record or batch capacity.
pub const BBM_TRANSITION_PAGE_BYTES: usize = 4096;
pub const BBM_TARGET_SET_SLOTS: usize = 16;
const PER_CPU_SLOTS: usize = 16;
pub const CPU_COUNT: usize = BBM_TRANSITION_SLOTS / PER_CPU_SLOTS;

const INVALIDATING: u16 = 1;
const WAIT_ACK: u16 = 2;
const READY_MAKE: u16 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransitionRequest {
    pub address_space_id: u64,
    pub address_space_generation: u64,
    pub va: u64,
    pub old_pte: u64,
    pub proposed_pte: u64,
}

impl TransitionRequest {
    fn address(self) -> (u64, u64, u64) {
        (
            self.address_space_id,
            self.address_space_generation,
            self.va,
        )
    }

    fn valid(self) -> bool {
        self.address_space_id != 0
            && self.address_space_generation != 0
            && self.va.is_multiple_of(PAGE_SIZE)
            && self.old_pte & 1 != 0
            && (self.proposed_pte == 0 || self.proposed_pte & 1 != 0)
            && self.old_pte != self.proposed_pte
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransitionKey {
    slot: usize,
    generation: u64,
    // Callers may supply independent sequences. A recycled partition slot
    // cannot confuse equal numbers from different address-space identities.
    address_space_id: u64,
    address_space_generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TransitionRecord {
    address_space_id: u64,
    address_space_generation: u64,
    va: u64,
    generation: u64,
    old_pte: u64,
    proposed_pte: u64,
    pending_cpu_mask: u32,
    state: u16,
    target_set: u16,
}

impl TransitionRecord {
    const EMPTY: Self = Self {
        address_space_id: 0,
        address_space_generation: 0,
        va: 0,
        generation: 0,
        old_pte: 0,
        proposed_pte: 0,
        pending_cpu_mask: 0,
        state: 0,
        target_set: 0,
    };

    fn request(self) -> TransitionRequest {
        TransitionRequest {
            address_space_id: self.address_space_id,
            address_space_generation: self.address_space_generation,
            va: self.va,
            old_pte: self.old_pte,
            proposed_pte: self.proposed_pte,
        }
    }
}

/// The adapter serializes this page, retains frame pins and freezes the actual
/// execution history against new entry. An incomplete record has no
/// timeout reclamation path. A reliable stop alone supplies no descriptor ACK.
#[repr(C, align(4096))]
pub struct TransitionPage {
    records: [TransitionRecord; BBM_TRANSITION_SLOTS],
    target_sets: [[u64; CPU_COUNT]; BBM_TARGET_SET_SLOTS],
}

const _: () = assert!(core::mem::size_of::<TransitionRecord>() == 56);
const _: () = assert!(core::mem::size_of::<TransitionPage>() == BBM_TRANSITION_PAGE_BYTES);

impl TransitionPage {
    pub const fn new() -> Self {
        Self {
            records: [TransitionRecord::EMPTY; BBM_TRANSITION_SLOTS],
            target_sets: [[0; CPU_COUNT]; BBM_TARGET_SET_SLOTS],
        }
    }

    /// Reserve the entire batch before any PTE or frame reference changes.
    pub fn begin<const N: usize>(
        &mut self,
        cpu: usize,
        owner_cpu_generation: u64,
        sequence: &mut u64,
        requests: &[Option<TransitionRequest>; N],
    ) -> Result<[Option<TransitionKey>; N], Error> {
        if cpu >= CPU_COUNT || owner_cpu_generation == 0 {
            return Err(Error::Invalid);
        }
        let mut target_generations = [0; CPU_COUNT];
        target_generations[cpu] = owner_cpu_generation;
        self.begin_for_targets(cpu, sequence, requests, target_generations)
    }

    /// The partition is storage ownership only; it does not define TLB targets.
    /// Consume the protected ExecutionSet's frozen CPU-generation snapshot.
    /// Zero targets are valid for a root that has never actually executed.
    pub fn begin_for_targets<const N: usize>(
        &mut self,
        cpu: usize,
        sequence: &mut u64,
        requests: &[Option<TransitionRequest>; N],
        target_generations: [u64; CPU_COUNT],
    ) -> Result<[Option<TransitionKey>; N], Error> {
        if cpu >= CPU_COUNT || N > METADATA_BATCH_MAX {
            return Err(Error::Invalid);
        }
        let pending_cpu_mask = target_generations
            .iter()
            .enumerate()
            .fold(0, |mask, (cpu, generation)| {
                mask | if *generation == 0 { 0 } else { 1u32 << cpu }
            });
        for (i, request) in requests.iter().enumerate() {
            let Some(request) = request else { continue };
            if !request.valid() {
                return Err(Error::Invalid);
            }
            if requests[..i]
                .iter()
                .flatten()
                .any(|prior| prior.address() == request.address())
            {
                return Err(Error::Conflict);
            }
            if self
                .records
                .iter()
                .any(|record| record.state != 0 && record.request().address() == request.address())
            {
                return Err(Error::Busy);
            }
        }
        let start = cpu * PER_CPU_SLOTS;
        let partition = &self.records[start..start + PER_CPU_SLOTS];
        let count = requests.iter().flatten().count();
        if partition.iter().filter(|record| record.state == 0).count() < count {
            return Err(Error::Busy);
        }
        sequence.checked_add(count as u64).ok_or(Error::Exhausted)?;
        if count == 0 {
            return Ok([None; N]);
        }
        // A target vector remains immutable while any record references it.
        // Select/preflight the complete batch before changing records, the
        // sequence or the protected snapshot table. No PTE has changed yet.
        let target_set =
            self.target_sets
                .iter()
                .position(|prior| *prior == target_generations)
                .or_else(|| {
                    (0..BBM_TARGET_SET_SLOTS).find(|&index| {
                        !self.records.iter().any(|record| {
                            record.state != 0 && usize::from(record.target_set) == index
                        })
                    })
                })
                .ok_or(Error::Busy)?;
        self.target_sets[target_set] = target_generations;
        let partition = &mut self.records[start..start + PER_CPU_SLOTS];
        let mut free = partition
            .iter_mut()
            .enumerate()
            .filter(|(_, record)| record.state == 0);
        Ok(core::array::from_fn(|i| {
            let request = requests[i]?;
            let (offset, record) = free.next().expect("preflighted partition capacity");
            *sequence += 1;
            *record = TransitionRecord {
                address_space_id: request.address_space_id,
                address_space_generation: request.address_space_generation,
                va: request.va,
                generation: *sequence,
                old_pte: request.old_pte,
                proposed_pte: request.proposed_pte,
                pending_cpu_mask,
                state: INVALIDATING,
                target_set: target_set as u16,
            };
            Some(TransitionKey {
                slot: start + offset,
                generation: *sequence,
                address_space_id: request.address_space_id,
                address_space_generation: request.address_space_generation,
            })
        }))
    }

    fn record(&mut self, key: TransitionKey) -> Result<&mut TransitionRecord, Error> {
        let record = self.records.get_mut(key.slot).ok_or(Error::Invalid)?;
        if record.state == 0
            || record.generation != key.generation
            || record.address_space_id != key.address_space_id
            || record.address_space_generation != key.address_space_generation
        {
            return Err(Error::Stale);
        }
        let targets = self
            .target_sets
            .get(usize::from(record.target_set))
            .ok_or(Error::Conflict)?;
        let mask = targets
            .iter()
            .enumerate()
            .fold(0, |mask, (cpu, generation)| {
                mask | if *generation == 0 { 0 } else { 1u32 << cpu }
            });
        if record.pending_cpu_mask & !mask != 0 {
            return Err(Error::Conflict);
        }
        Ok(record)
    }

    /// The native owner has written invalid and completed DSB ISHST.
    pub fn wait_ack(&mut self, key: TransitionKey, observed_pte: u64) -> Result<(), Error> {
        let record = self.record(key)?;
        if record.state != INVALIDATING || observed_pte != 0 {
            return Err(Error::Conflict);
        }
        record.state = if record.pending_cpu_mask == 0 {
            READY_MAKE
        } else {
            WAIT_ACK
        };
        Ok(())
    }

    /// Call only after this exact target CPU completed TLBI, DSB and ISB.
    /// A sender may not fabricate remote completion after a broadcast TLBI.
    pub fn acknowledge(
        &mut self,
        key: TransitionKey,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        let target_set = usize::from(self.record(key)?.target_set);
        let expected = *self.target_sets[target_set]
            .get(cpu)
            .ok_or(Error::Invalid)?;
        if expected == 0 {
            return Err(Error::Unauthorized);
        }
        if expected != cpu_generation {
            return Err(Error::Stale);
        }
        let record = self.record(key)?;
        if record.state != WAIT_ACK && record.state != READY_MAKE {
            return Err(Error::Busy);
        }
        record.pending_cpu_mask &= !(1u32 << cpu);
        if record.pending_cpu_mask == 0 {
            record.state = READY_MAKE;
        }
        Ok(())
    }

    fn ready_record(
        &mut self,
        key: TransitionKey,
        request: TransitionRequest,
    ) -> Result<&mut TransitionRecord, Error> {
        let record = self.record(key)?;
        if record.request() != request {
            return Err(Error::Stale);
        }
        if record.state != READY_MAKE || record.pending_cpu_mask != 0 {
            return Err(Error::Busy);
        }
        Ok(record)
    }

    /// Revalidate under the address-space owner before making or reclaiming.
    pub fn verify_invalid(
        &mut self,
        key: TransitionKey,
        request: TransitionRequest,
        observed_pte: u64,
    ) -> Result<(), Error> {
        self.ready_record(key, request)?;
        if observed_pte != 0 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Clear only after the adapter settles and verifies the proposed PTE.
    pub fn finish(
        &mut self,
        key: TransitionKey,
        request: TransitionRequest,
        observed_pte: u64,
    ) -> Result<(), Error> {
        let record = self.ready_record(key, request)?;
        if observed_pte != record.proposed_pte {
            return Err(Error::Conflict);
        }
        *record = TransitionRecord::EMPTY;
        Ok(())
    }

    /// The authority was closed after break. Retire the original transaction
    /// with an invalid PTE instead of publishing the now-forbidden proposal.
    /// This is not pre-ACK cancellation and releases no frame responsibility.
    pub fn finish_invalid(
        &mut self,
        key: TransitionKey,
        request: TransitionRequest,
        observed_pte: u64,
    ) -> Result<(), Error> {
        let record = self.ready_record(key, request)?;
        if observed_pte != 0 {
            return Err(Error::Conflict);
        }
        *record = TransitionRecord::EMPTY;
        Ok(())
    }

    #[cfg(test)]
    fn occupied(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.state != 0)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(space: u64, address: u64) -> TransitionRequest {
        TransitionRequest {
            address_space_id: space,
            address_space_generation: 2,
            va: address,
            old_pte: 0x4000_0703,
            proposed_pte: 0,
        }
    }

    #[test]
    fn bbm_page_has_sixty_four_records_with_independent_cpu_capacity() {
        let mut page = TransitionPage::new();
        assert_eq!(core::mem::size_of_val(&page), BBM_TRANSITION_PAGE_BYTES);
        assert_eq!(core::mem::align_of_val(&page), 4096);
        assert_eq!(core::mem::offset_of!(TransitionRecord, generation), 24);
        assert_eq!(core::mem::offset_of!(TransitionRecord, old_pte), 32);
        assert_eq!(core::mem::offset_of!(TransitionRecord, proposed_pte), 40);
        assert_eq!(
            core::mem::offset_of!(TransitionRecord, pending_cpu_mask),
            48
        );
        assert_eq!(core::mem::offset_of!(TransitionRecord, state), 52);
        assert_eq!(core::mem::offset_of!(TransitionRecord, target_set), 54);
        assert_eq!(core::mem::offset_of!(TransitionPage, target_sets), 3584);
        assert_eq!(core::mem::size_of::<TransitionRecord>(), 56);
        assert_eq!(BBM_TARGET_SET_SLOTS, 16);
        let mut sequence = 0;
        let mut first = None;
        for cpu in 0..4 {
            let requests: [Option<TransitionRequest>; 16] =
                core::array::from_fn(|i| Some(request(cpu as u64 + 1, 0x1000 + i as u64 * 4096)));
            let tickets = page.begin(cpu, 7, &mut sequence, &requests).unwrap();
            assert!(tickets.iter().all(Option::is_some));
            assert_eq!(
                page.begin(cpu, 7, &mut sequence, &[Some(request(19, 0x1000))]),
                Err(Error::Busy)
            );
            if cpu == 0 {
                first = tickets[0];
            }
        }
        assert_eq!(sequence, 64);
        assert_eq!(page.occupied(), 64);
        let ticket = first.unwrap();
        page.wait_ack(ticket, 0).unwrap();
        page.acknowledge(ticket, 0, 7).unwrap();
        page.finish(ticket, request(1, 0x1000), 0).unwrap();
        assert_eq!(page.occupied(), 63);
        assert_eq!(
            page.begin(
                0,
                7,
                &mut sequence,
                &[Some(request(19, 0x1000)), Some(request(20, 0x1000))]
            ),
            Err(Error::Busy)
        );
        assert_eq!(page.occupied(), 63);
        assert_eq!(sequence, 64);
        assert_eq!(
            page.begin(0, 7, &mut sequence, &[Some(request(19, 0x1000))])
                .unwrap()[0]
                .unwrap()
                .generation,
            65
        );
    }

    #[test]
    fn bbm_metadata_batch_rejects_seventeen_without_reserving_any_record() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let requests: [Option<TransitionRequest>; 17] =
            core::array::from_fn(|i| Some(request(1, 0x1000 + i as u64 * 4096)));
        assert_eq!(
            page.begin(0, 7, &mut sequence, &requests),
            Err(Error::Invalid)
        );
        assert_eq!(page.occupied(), 0);
        assert_eq!(sequence, 0);
    }

    #[test]
    fn bbm_rejects_conflicting_batch_and_requires_exact_cpu_and_descriptor() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let first = request(1, 0x1000);
        assert_eq!(
            page.begin(0, 7, &mut sequence, &[Some(first), Some(first)]),
            Err(Error::Conflict)
        );
        assert_eq!(page.occupied(), 0);
        let key = page.begin(0, 7, &mut sequence, &[Some(first)]).unwrap()[0].unwrap();
        assert_eq!(
            page.begin(2, 12, &mut sequence, &[Some(first)]),
            Err(Error::Busy)
        );
        assert_eq!(page.finish(key, first, 0), Err(Error::Busy));
        assert_eq!(page.acknowledge(key, 1, 7), Err(Error::Unauthorized));
        assert_eq!(page.acknowledge(key, 0, 8), Err(Error::Stale));
        assert_eq!(page.acknowledge(key, 0, 7), Err(Error::Busy));
        assert_eq!(page.wait_ack(key, first.old_pte), Err(Error::Conflict));
        page.wait_ack(key, 0).unwrap();
        page.acknowledge(key, 0, 7).unwrap();
        assert_eq!(
            page.verify_invalid(key, first, first.old_pte),
            Err(Error::Conflict)
        );
        assert_eq!(page.finish(key, first, first.old_pte), Err(Error::Conflict));
        assert_eq!(page.finish(key, request(2, 0x1000), 0), Err(Error::Stale));
        assert_eq!(page.occupied(), 1);
        page.finish(key, first, 0).unwrap();
        let next = page.begin(0, 8, &mut sequence, &[Some(first)]).unwrap()[0].unwrap();
        assert_ne!(next, key);
        assert_eq!(page.acknowledge(key, 0, 7), Err(Error::Stale));
    }

    #[test]
    fn bbm_multiple_cpu_generations_require_every_target() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let transition = request(19, 0x4000);
        // Storage partition CPU2 does not imply CPU2 has executed this root.
        let key = page
            .begin_for_targets(2, &mut sequence, &[Some(transition)], [3, 0, 0, 11])
            .unwrap()[0]
            .unwrap();
        assert_eq!(page.acknowledge(key, 0, 3), Err(Error::Busy));
        page.wait_ack(key, 0).unwrap();
        assert_eq!(page.acknowledge(key, 2, 3), Err(Error::Unauthorized));
        assert_eq!(page.acknowledge(key, 3, 12), Err(Error::Stale));
        page.acknowledge(key, 0, 3).unwrap();
        page.acknowledge(key, 0, 3).unwrap();
        assert_eq!(page.verify_invalid(key, transition, 0), Err(Error::Busy));
        assert_eq!(page.finish_invalid(key, transition, 0), Err(Error::Busy));
        page.acknowledge(key, 3, 11).unwrap();
        page.acknowledge(key, 3, 11).unwrap();
        page.verify_invalid(key, transition, 0).unwrap();
        page.finish(key, transition, 0).unwrap();
        assert_eq!(page.acknowledge(key, 3, 11), Err(Error::Stale));
    }

    #[test]
    fn bbm_reused_partition_slot_rejects_another_owners_old_key() {
        let mut page = TransitionPage::new();
        let mut first_sequence = 0;
        let mut next_sequence = 0;
        let first = request(19, 0x4000);
        let next = request(20, 0x4000);
        let old_key = page
            .begin_for_targets(2, &mut first_sequence, &[Some(first)], [3, 0, 0, 11])
            .unwrap()[0]
            .unwrap();
        page.wait_ack(old_key, 0).unwrap();
        page.acknowledge(old_key, 0, 3).unwrap();
        page.acknowledge(old_key, 3, 11).unwrap();
        page.finish(old_key, first, 0).unwrap();
        let new_key = page
            .begin_for_targets(2, &mut next_sequence, &[Some(next)], [3, 0, 0, 11])
            .unwrap()[0]
            .unwrap();
        assert_eq!(old_key.slot, new_key.slot);
        assert_eq!(old_key.generation, new_key.generation);
        assert_eq!(page.wait_ack(old_key, 0), Err(Error::Stale));
        page.wait_ack(new_key, 0).unwrap();
        assert_eq!(page.acknowledge(old_key, 0, 3), Err(Error::Stale));
        assert_eq!(page.finish_invalid(old_key, next, 0), Err(Error::Stale));
        page.acknowledge(new_key, 0, 3).unwrap();
        assert_eq!(page.verify_invalid(new_key, next, 0), Err(Error::Busy));
        page.acknowledge(new_key, 3, 11).unwrap();
        assert_eq!(page.finish_invalid(old_key, next, 0), Err(Error::Stale));
        page.finish(new_key, next, 0).unwrap();
    }

    #[test]
    fn bbm_shared_snapshots_preserve_all_sixty_four_records_for_sixteen_owners() {
        let mut page = TransitionPage::new();
        let mut sequences = [0; BBM_TARGET_SET_SLOTS];
        let mut keys = [[None; 4]; BBM_TARGET_SET_SLOTS];
        for owner in 0..BBM_TARGET_SET_SLOTS {
            let requests = core::array::from_fn(|i| {
                Some(request(owner as u64 + 1, 0x1000 + i as u64 * PAGE_SIZE))
            });
            let targets = core::array::from_fn(|cpu| 1 + owner as u64 * 10 + cpu as u64);
            keys[owner] = page
                .begin_for_targets(owner / 4, &mut sequences[owner], &requests, targets)
                .unwrap();
        }
        assert_eq!(page.occupied(), BBM_TRANSITION_SLOTS);
        assert!(sequences.iter().all(|sequence| *sequence == 4));
        for (owner, tickets) in keys.into_iter().enumerate() {
            for (i, key) in tickets.into_iter().enumerate() {
                let key = key.unwrap();
                let change = request(owner as u64 + 1, 0x1000 + i as u64 * PAGE_SIZE);
                page.wait_ack(key, 0).unwrap();
                for cpu in 0..CPU_COUNT {
                    assert_eq!(page.verify_invalid(key, change, 0), Err(Error::Busy));
                    page.acknowledge(key, cpu, 1 + owner as u64 * 10 + cpu as u64)
                        .unwrap();
                }
                page.finish(key, change, 0).unwrap();
            }
        }
        assert_eq!(page.occupied(), 0);
    }

    #[test]
    fn bbm_full_snapshot_pool_is_atomic_and_empty_batches_have_no_effect() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let first = request(1, 0x1000);
        let second = request(1, 0x2000);
        let targets = [u64::MAX, 5, 9, 42];
        let shared = page
            .begin_for_targets(0, &mut sequence, &[Some(first), Some(second)], targets)
            .unwrap();
        for owner in 1..BBM_TARGET_SET_SLOTS {
            page.begin_for_targets(
                owner % CPU_COUNT,
                &mut sequence,
                &[Some(request(owner as u64 + 1, 0x1000))],
                [owner as u64; CPU_COUNT],
            )
            .unwrap();
        }
        let saved_targets = page.target_sets;
        let original_sequence = sequence;
        let count = page.occupied();
        let next = request(99, 0x4000);
        let next_targets = [101, 102, 103, 104];
        assert_eq!(
            page.begin_for_targets(0, &mut sequence, &[Some(next)], next_targets),
            Err(Error::Busy)
        );
        assert_eq!(
            page.begin_for_targets(0, &mut sequence, &[None; METADATA_BATCH_MAX], next_targets),
            Ok([None; METADATA_BATCH_MAX])
        );
        assert_eq!(sequence, original_sequence);
        assert_eq!(page.target_sets, saved_targets);
        assert_eq!(page.occupied(), count);
        for (index, change) in [first, second].into_iter().enumerate() {
            let key = shared[index].unwrap();
            page.wait_ack(key, 0).unwrap();
            for (cpu, generation) in targets.into_iter().enumerate() {
                page.acknowledge(key, cpu, generation).unwrap();
            }
            page.finish(key, change, 0).unwrap();
            if index == 0 {
                assert_eq!(
                    page.begin_for_targets(0, &mut sequence, &[Some(next)], next_targets),
                    Err(Error::Busy),
                    "one finished page cannot replace a still-referenced vector"
                );
                assert_eq!(page.target_sets, saved_targets);
                assert_eq!(sequence, original_sequence);
            }
        }
        let replacement = page
            .begin_for_targets(0, &mut sequence, &[Some(next)], next_targets)
            .unwrap()[0]
            .unwrap();
        assert_eq!(page.target_sets[0], next_targets);
        assert_eq!(
            page.acknowledge(shared[0].unwrap(), 0, u64::MAX),
            Err(Error::Stale)
        );
        page.wait_ack(replacement, 0).unwrap();
        assert_eq!(
            page.acknowledge(replacement, 0, u64::MAX),
            Err(Error::Stale)
        );
        for (cpu, generation) in next_targets.into_iter().enumerate() {
            page.acknowledge(replacement, cpu, generation).unwrap();
        }
        page.finish(replacement, next, 0).unwrap();
    }

    #[test]
    fn bbm_snapshot_preflight_and_invalid_reference_fail_closed() {
        let mut page = TransitionPage::new();
        let mut sequence = u64::MAX;
        let change = request(1, 0x1000);
        assert_eq!(
            page.begin_for_targets(0, &mut sequence, &[Some(change)], [7, 0, 0, 0]),
            Err(Error::Exhausted)
        );
        assert_eq!(page.occupied(), 0);
        assert_eq!(page.target_sets, [[0; CPU_COUNT]; BBM_TARGET_SET_SLOTS]);
        sequence = 0;
        let key = page
            .begin_for_targets(0, &mut sequence, &[Some(change)], [7, 0, 0, 0])
            .unwrap()[0]
            .unwrap();
        page.records[key.slot].target_set = BBM_TARGET_SET_SLOTS as u16;
        assert_eq!(page.wait_ack(key, 0), Err(Error::Conflict));
        page.records[key.slot].target_set = 0;
        page.records[key.slot].pending_cpu_mask |= 1 << 3;
        assert_eq!(page.wait_ack(key, 0), Err(Error::Conflict));
    }

    #[test]
    fn bbm_same_subject_new_generation_cannot_accept_its_old_key() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let old = request(19, 0x1000);
        let old_key = page.begin(0, 7, &mut sequence, &[Some(old)]).unwrap()[0].unwrap();
        page.wait_ack(old_key, 0).unwrap();
        page.acknowledge(old_key, 0, 7).unwrap();
        page.finish(old_key, old, 0).unwrap();
        sequence = 0;
        let new = TransitionRequest {
            address_space_generation: 3,
            ..old
        };
        let new_key = page.begin(0, 7, &mut sequence, &[Some(new)]).unwrap()[0].unwrap();
        assert_eq!(page.wait_ack(old_key, 0), Err(Error::Stale));
        page.wait_ack(new_key, 0).unwrap();
        assert_eq!(page.acknowledge(old_key, 0, 7), Err(Error::Stale));
        page.acknowledge(new_key, 0, 7).unwrap();
        assert_eq!(page.finish(old_key, new, 0), Err(Error::Stale));
        page.finish(new_key, new, 0).unwrap();
    }

    #[test]
    fn bbm_cancelled_make_keeps_invalid_after_all_acks() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let change = TransitionRequest {
            proposed_pte: 0x4000_07c3,
            ..request(8, 0x3000)
        };
        let key = page
            .begin_for_targets(1, &mut sequence, &[Some(change)], [2, 5, 0, 0])
            .unwrap()[0]
            .unwrap();
        page.wait_ack(key, 0).unwrap();
        page.acknowledge(key, 1, 5).unwrap();
        assert_eq!(page.finish_invalid(key, change, 0), Err(Error::Busy));
        page.acknowledge(key, 0, 2).unwrap();
        assert_eq!(
            page.finish_invalid(key, request(8, 0x3000), 0),
            Err(Error::Stale)
        );
        assert_eq!(
            page.finish_invalid(key, change, change.proposed_pte),
            Err(Error::Conflict)
        );
        page.finish_invalid(key, change, 0).unwrap();
        assert_eq!(page.occupied(), 0);
    }

    #[test]
    fn bbm_never_executed_root_still_requires_published_invalid_descriptor() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let change = request(3, 0x5000);
        let key = page
            .begin_for_targets(0, &mut sequence, &[Some(change)], [0; CPU_COUNT])
            .unwrap()[0]
            .unwrap();
        assert_eq!(page.verify_invalid(key, change, 0), Err(Error::Busy));
        assert_eq!(page.wait_ack(key, change.old_pte), Err(Error::Conflict));
        page.wait_ack(key, 0).unwrap();
        assert_eq!(page.acknowledge(key, 0, 1), Err(Error::Unauthorized));
        page.verify_invalid(key, change, 0).unwrap();
        page.finish(key, change, 0).unwrap();
    }
}
