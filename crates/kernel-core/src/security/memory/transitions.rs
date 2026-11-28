//! Protected break-before-make storage for an exclusively pinned address space.

use super::{Error, PAGE_SIZE};

pub const METADATA_BATCH_MAX: usize = 16;
pub const BBM_TRANSITION_SLOTS: usize = 64;
pub const BBM_TRANSITION_PAGE_BYTES: usize = 4096;
const PER_CPU_SLOTS: usize = 16;
const CPU_COUNT: usize = BBM_TRANSITION_SLOTS / PER_CPU_SLOTS;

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
    reserved: u16,
    owner_cpu_generation: u64,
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
        reserved: 0,
        owner_cpu_generation: 0,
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

/// The adapter serializes this page, retains frame pins and proves that the
/// address space is exclusive to the named CPU. An incomplete record has no
/// timeout reclamation path. A reliable stop alone supplies no descriptor ACK.
#[repr(C, align(4096))]
pub struct TransitionPage {
    records: [TransitionRecord; BBM_TRANSITION_SLOTS],
}

const _: () = assert!(core::mem::size_of::<TransitionRecord>() == 64);
const _: () = assert!(core::mem::size_of::<TransitionPage>() == BBM_TRANSITION_PAGE_BYTES);

impl TransitionPage {
    pub const fn new() -> Self {
        Self {
            records: [TransitionRecord::EMPTY; BBM_TRANSITION_SLOTS],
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
        if cpu >= CPU_COUNT || owner_cpu_generation == 0 || N > METADATA_BATCH_MAX {
            return Err(Error::Invalid);
        }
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
        let partition = &mut self.records[start..start + PER_CPU_SLOTS];
        let count = requests.iter().flatten().count();
        if partition.iter().filter(|record| record.state == 0).count() < count {
            return Err(Error::Busy);
        }
        sequence.checked_add(count as u64).ok_or(Error::Exhausted)?;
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
                pending_cpu_mask: 1 << cpu,
                state: INVALIDATING,
                reserved: 0,
                owner_cpu_generation,
            };
            Some(TransitionKey {
                slot: start + offset,
                generation: *sequence,
            })
        }))
    }

    fn record(&mut self, key: TransitionKey) -> Result<&mut TransitionRecord, Error> {
        let record = &mut self.records[key.slot];
        if record.state == 0 || record.generation != key.generation {
            return Err(Error::Stale);
        }
        Ok(record)
    }

    /// The native owner has written invalid and completed DSB ISHST.
    pub fn wait_ack(&mut self, key: TransitionKey, observed_pte: u64) -> Result<(), Error> {
        let record = self.record(key)?;
        if record.state != INVALIDATING || observed_pte != 0 {
            return Err(Error::Conflict);
        }
        record.state = WAIT_ACK;
        Ok(())
    }

    /// Call only after the named exclusive CPU completed TLBI, DSB and ISB.
    pub fn acknowledge(
        &mut self,
        key: TransitionKey,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        if key.slot / PER_CPU_SLOTS != cpu {
            return Err(Error::Unauthorized);
        }
        let record = self.record(key)?;
        if record.owner_cpu_generation != cpu_generation {
            return Err(Error::Stale);
        }
        if record.state != WAIT_ACK {
            return Err(Error::Busy);
        }
        record.pending_cpu_mask = 0;
        record.state = READY_MAKE;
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
        assert_eq!(core::mem::size_of_val(&page), 4096);
        assert_eq!(core::mem::offset_of!(TransitionRecord, generation), 24);
        assert_eq!(core::mem::offset_of!(TransitionRecord, old_pte), 32);
        assert_eq!(core::mem::offset_of!(TransitionRecord, proposed_pte), 40);
        assert_eq!(
            core::mem::offset_of!(TransitionRecord, pending_cpu_mask),
            48
        );
        assert_eq!(core::mem::offset_of!(TransitionRecord, state), 52);
        assert_eq!(
            core::mem::offset_of!(TransitionRecord, owner_cpu_generation),
            56
        );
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
}
