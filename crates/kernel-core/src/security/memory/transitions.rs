//! Protected break-before-make storage with exact executing CPU generations.

use super::{Error, PAGE_SIZE};

pub const METADATA_BATCH_MAX: usize = 16;
pub const BBM_TRANSITION_SLOTS: usize = CPU_COUNT * PER_CPU_SLOTS;
// This internal representation uses 128 56-byte records and sixteen shared
// eight-CPU snapshots, exactly filling the 8 KiB protected contract.
pub const BBM_TRANSITION_PAGE_BYTES: usize = 8192;
pub const BBM_TARGET_SET_SLOTS: usize = 16;
const PER_CPU_SLOTS: usize = 16;
pub const CPU_COUNT: usize = cyxia_contracts::CPU_CAPACITY;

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

// ---------------------------------------------------------------------------
// WP-08 CANDIDATE publication protocol (BR-17 / BA-02 native side, BR-26).
//
// Maps the Browser-Port-Plan §5.3.2 logical state machine onto the EXISTING
// `TransitionPage` descriptor owner above. It is a bounded, checked, fail-closed
// contract in the same style as `Retirement`/`Shootdown`: it records evidence a
// trusted native adapter supplies and never edits a PTE, performs cache/TLB
// maintenance, grants execution authority, or allocates frames. The physical
// frame authority stays the canonical FrameMeta ledger; the descriptor storage
// stays `TransitionPage`. This is NOT a second physical ledger.
//
// CANDIDATE / NOT_RUN boundary: no target JIT run, no physical cache evidence,
// no real core migration is claimed here. Host tests prove the bookkeeping rules
// only. The frozen design package is read-only; state names are a candidate
// protocol, not an approved machine encoding.
// ---------------------------------------------------------------------------

/// Logical code-object states from Browser-Port-Plan §5.3.2. Candidate names,
/// not a wire encoding. The write/execute sets must cover every shared physical
/// page and related address space, not just the current thread or a single VA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodeState {
    WritableNx,
    WriteSealed,
    Publishing,
    Executable,
    Retiring,
    Retired,
}

/// Candidate publication-phase contract for one code object generation:
/// WRITABLE_NX → WRITE_SEALED → PUBLISHING → EXECUTABLE, the controlled
/// in-place rewrite re-entry, and the BR-26 migration re-ACK.
///
/// The descriptor/permission transition itself is owned by `TransitionPage`;
/// `begin_publish` reserves it there and binds the returned key. Publication
/// ACK bookkeeping tracks code-cache publication separately from the descriptor
/// TLBI acknowledgements. Storage is O(N); N is checked to be in 1..=64.
#[must_use = "retain the bound descriptor transition and publication obligations until checked completion"]
pub struct Publication<const N: usize> {
    state: CodeState,
    owner: u64,
    object_generation: u64,
    authorization_generation: u64,
    content_generation: u64,
    publication_generation: u64,
    request_id: u64,
    cpu_generations: [u64; N],
    target_mask: u64,
    acked_mask: u64,
    aliases_revoked: bool,
    descriptor: Option<TransitionRequest>,
    descriptor_key: Option<TransitionKey>,
}

impl<const N: usize> Publication<N> {
    /// Admit a new code object as WRITABLE_NX. `no_executable_alias` must be the
    /// adapter's real audit that no executable alias of the physical page exists;
    /// controlled JIT authority and reserved object/page/completion/cleanup budget
    /// remain adapter obligations. This constructor grants no execution authority.
    pub fn admit(
        owner: u64,
        object_generation: u64,
        authorization_generation: u64,
        no_executable_alias: bool,
    ) -> Result<Self, Error> {
        if N == 0
            || N > u64::BITS as usize
            || owner == 0
            || object_generation == 0
            || authorization_generation == 0
            || !no_executable_alias
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            state: CodeState::WritableNx,
            owner,
            object_generation,
            authorization_generation,
            content_generation: 0,
            publication_generation: 0,
            request_id: 0,
            cpu_generations: [0; N],
            target_mask: 0,
            acked_mask: 0,
            aliases_revoked: false,
            descriptor: None,
            descriptor_key: None,
        })
    }

    /// WRITABLE_NX → WRITE_SEALED: generation/relocation finished and every write
    /// source stopped and frozen, forming protected content at `content_generation`.
    /// After sealing there is no path to mutate content except the controlled
    /// in-place rewrite from EXECUTABLE; concurrent modification cannot continue.
    pub fn seal(&mut self, content_generation: u64) -> Result<(), Error> {
        if self.state != CodeState::WritableNx {
            return Err(Error::Busy);
        }
        if content_generation == 0 {
            return Err(Error::Invalid);
        }
        self.content_generation = content_generation;
        self.state = CodeState::WriteSealed;
        Ok(())
    }

    /// WRITE_SEALED → PUBLISHING through the authorized native publication entry.
    /// Reserves the descriptor/permission transition in the existing `TransitionPage`
    /// (the sole descriptor owner) and binds its key, then records the executing CPU
    /// set and publication generation. Failure leaves all state unchanged, including
    /// any earlier descriptor record the page retains.
    pub fn begin_publish(
        &mut self,
        page: &mut TransitionPage,
        cpu: usize,
        owner_cpu_generation: u64,
        sequence: &mut u64,
        request: TransitionRequest,
        request_id: u64,
        target_generations: [u64; N],
    ) -> Result<(), Error> {
        if self.state != CodeState::WriteSealed {
            return Err(Error::Busy);
        }
        if request_id == 0 {
            return Err(Error::Invalid);
        }
        let mut target_mask = 0;
        for (slot, generation) in target_generations.iter().enumerate() {
            if *generation != 0 {
                target_mask |= 1u64 << slot;
            }
        }
        if target_mask == 0 {
            return Err(Error::Invalid);
        }
        let keys = page.begin(cpu, owner_cpu_generation, sequence, &[Some(request)])?;
        let key = keys[0].ok_or(Error::Invalid)?;
        self.descriptor = Some(request);
        self.descriptor_key = Some(key);
        self.request_id = request_id;
        self.cpu_generations = target_generations;
        self.target_mask = target_mask;
        self.acked_mask = 0;
        self.aliases_revoked = false;
        self.publication_generation = self
            .publication_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.state = CodeState::Publishing;
        Ok(())
    }

    /// Record the adapter's proof that every required write alias has been revoked.
    /// A stop or a descriptor ACK alone never supplies this.
    pub fn revoke_write_aliases(&mut self) -> Result<(), Error> {
        if self.state != CodeState::Publishing {
            return Err(Error::Busy);
        }
        self.aliases_revoked = true;
        Ok(())
    }

    fn check_target(&self, request_id: u64, cpu: usize, cpu_generation: u64) -> Result<u64, Error> {
        if self.request_id == 0 || request_id != self.request_id {
            return Err(Error::Stale);
        }
        let expected = *self.cpu_generations.get(cpu).ok_or(Error::Invalid)?;
        if expected == 0 {
            return Err(Error::Unauthorized);
        }
        if cpu_generation != expected {
            return Err(Error::Stale);
        }
        Ok(1u64 << cpu)
    }

    /// Record one executing CPU's real publication confirmation (cache maintenance,
    /// permission/alias conversion and the required ISB/generation ACK) for this
    /// request. Duplicate for the same incarnation is idempotent and cannot stand in
    /// for a peer. Only valid while PUBLISHING; a late ACK after EXECUTABLE fails.
    pub fn ack_published(
        &mut self,
        request_id: u64,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        if self.state != CodeState::Publishing {
            return Err(Error::Busy);
        }
        let bit = self.check_target(request_id, cpu, cpu_generation)?;
        self.acked_mask |= bit;
        Ok(())
    }

    /// Lifecycle eligibility only; true does not grant dispatch/execution authority.
    pub fn may_execute(&self) -> bool {
        self.state == CodeState::Publishing
            && self.target_mask != 0
            && self.aliases_revoked
            && self.acked_mask == self.target_mask
            && self.descriptor_key.is_some()
    }

    /// PUBLISHING → EXECUTABLE. Requires write aliases revoked, every target CPU's
    /// publication ACK, a bound descriptor transition, and the SAME still-valid
    /// authorization. A changed authorization or any missing ACK fails closed and
    /// never opens the new generation for execution.
    pub fn complete_publication(
        &mut self,
        request_id: u64,
        authorization_generation: u64,
    ) -> Result<(), Error> {
        if self.state != CodeState::Publishing {
            return Err(Error::Busy);
        }
        if request_id != self.request_id {
            return Err(Error::Stale);
        }
        if authorization_generation != self.authorization_generation {
            return Err(Error::Unauthorized);
        }
        if !self.may_execute() {
            return Err(Error::Busy);
        }
        self.state = CodeState::Executable;
        Ok(())
    }

    /// Controlled in-place modification path: EXECUTABLE → WRITABLE_NX. Only after
    /// affected new entries are closed and the necessary execution/reference
    /// conditions are proven (`entries_closed` evidence). Revokes execute, advances
    /// the object generation and clears publication state so the next content must
    /// be re-sealed and re-published. The replacement-object path is a separate new
    /// `Publication` plus a frozen entry switch owned by the adapter.
    pub fn begin_rewrite(&mut self, entries_closed: bool) -> Result<(), Error> {
        if self.state != CodeState::Executable {
            return Err(Error::Busy);
        }
        if !entries_closed {
            return Err(Error::Unauthorized);
        }
        self.object_generation = self
            .object_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.content_generation = 0;
        self.publication_generation = 0;
        self.request_id = 0;
        self.cpu_generations = [0; N];
        self.target_mask = 0;
        self.acked_mask = 0;
        self.aliases_revoked = false;
        self.descriptor = None;
        self.descriptor_key = None;
        self.state = CodeState::WritableNx;
        Ok(())
    }

    /// BR-26 migration re-ACK candidate: EXECUTABLE → PUBLISHING for a new executing
    /// CPU set. Resets only the publication ACK requirement, bound to the new
    /// protected CPU generations, and advances the publication generation. It keeps
    /// the SAME request_id (no new key may mask unknown side effects) and the SAME
    /// authorization; a changed authorization fails closed. Cumulative retirement
    /// and budget obligations live outside this object and are never reset here.
    pub fn migrate(
        &mut self,
        request_id: u64,
        authorization_generation: u64,
        new_target_generations: [u64; N],
    ) -> Result<(), Error> {
        if self.state != CodeState::Executable {
            return Err(Error::Busy);
        }
        if request_id != self.request_id {
            return Err(Error::Stale);
        }
        if authorization_generation != self.authorization_generation {
            return Err(Error::Unauthorized);
        }
        let mut target_mask = 0;
        for (slot, generation) in new_target_generations.iter().enumerate() {
            if *generation != 0 {
                target_mask |= 1u64 << slot;
            }
        }
        if target_mask == 0 {
            return Err(Error::Invalid);
        }
        self.cpu_generations = new_target_generations;
        self.target_mask = target_mask;
        self.acked_mask = 0;
        self.publication_generation = self
            .publication_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.state = CodeState::Publishing;
        Ok(())
    }

    pub fn state(&self) -> CodeState {
        self.state
    }

    pub fn owner(&self) -> u64 {
        self.owner
    }

    pub fn object_generation(&self) -> u64 {
        self.object_generation
    }

    pub fn publication_generation(&self) -> u64 {
        self.publication_generation
    }

    pub fn target_mask(&self) -> u64 {
        self.target_mask
    }

    pub fn acked_mask(&self) -> u64 {
        self.acked_mask
    }

    pub fn descriptor_key(&self) -> Option<TransitionKey> {
        self.descriptor_key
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
    fn bbm_page_has_capacity_records_with_independent_cpu_capacity() {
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
        assert_eq!(core::mem::offset_of!(TransitionPage, target_sets), 7168);
        assert_eq!(core::mem::size_of::<TransitionRecord>(), 56);
        assert_eq!(BBM_TARGET_SET_SLOTS, 16);
        let mut sequence = 0;
        let mut first = None;
        for cpu in 0..CPU_COUNT {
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
        assert_eq!(sequence, BBM_TRANSITION_SLOTS as u64);
        assert_eq!(page.occupied(), BBM_TRANSITION_SLOTS);
        let ticket = first.unwrap();
        page.wait_ack(ticket, 0).unwrap();
        page.acknowledge(ticket, 0, 7).unwrap();
        page.finish(ticket, request(1, 0x1000), 0).unwrap();
        assert_eq!(page.occupied(), BBM_TRANSITION_SLOTS - 1);
        assert_eq!(
            page.begin(
                0,
                7,
                &mut sequence,
                &[Some(request(19, 0x1000)), Some(request(20, 0x1000))]
            ),
            Err(Error::Busy)
        );
        assert_eq!(page.occupied(), BBM_TRANSITION_SLOTS - 1);
        assert_eq!(sequence, BBM_TRANSITION_SLOTS as u64);
        assert_eq!(
            page.begin(0, 7, &mut sequence, &[Some(request(19, 0x1000))])
                .unwrap()[0]
                .unwrap()
                .generation,
            BBM_TRANSITION_SLOTS as u64 + 1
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
            .begin_for_targets(
                2,
                &mut sequence,
                &[Some(transition)],
                [3, 0, 0, 11, 0, 0, 0, 0],
            )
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
            .begin_for_targets(
                2,
                &mut first_sequence,
                &[Some(first)],
                [3, 0, 0, 11, 0, 0, 0, 0],
            )
            .unwrap()[0]
            .unwrap();
        page.wait_ack(old_key, 0).unwrap();
        page.acknowledge(old_key, 0, 3).unwrap();
        page.acknowledge(old_key, 3, 11).unwrap();
        page.finish(old_key, first, 0).unwrap();
        let new_key = page
            .begin_for_targets(
                2,
                &mut next_sequence,
                &[Some(next)],
                [3, 0, 0, 11, 0, 0, 0, 0],
            )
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
    fn bbm_shared_snapshots_preserve_all_capacity_records_for_sixteen_owners() {
        let mut page = TransitionPage::new();
        let mut sequences = [0; BBM_TARGET_SET_SLOTS];
        let mut keys = [[None; BBM_TRANSITION_SLOTS / BBM_TARGET_SET_SLOTS]; BBM_TARGET_SET_SLOTS];
        for owner in 0..BBM_TARGET_SET_SLOTS {
            let requests = core::array::from_fn(|i| {
                Some(request(owner as u64 + 1, 0x1000 + i as u64 * PAGE_SIZE))
            });
            let targets = core::array::from_fn(|cpu| 1 + owner as u64 * 10 + cpu as u64);
            keys[owner] = page
                .begin_for_targets(owner % CPU_COUNT, &mut sequences[owner], &requests, targets)
                .unwrap();
        }
        assert_eq!(page.occupied(), BBM_TRANSITION_SLOTS);
        assert!(
            sequences
                .iter()
                .all(|sequence| *sequence == (BBM_TRANSITION_SLOTS / BBM_TARGET_SET_SLOTS) as u64)
        );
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
        let targets = [u64::MAX, 5, 9, 42, 43, 44, 45, 46];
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
        let next_targets = [101, 102, 103, 104, 105, 106, 107, 108];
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
            page.begin_for_targets(0, &mut sequence, &[Some(change)], [7, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::Exhausted)
        );
        assert_eq!(page.occupied(), 0);
        assert_eq!(page.target_sets, [[0; CPU_COUNT]; BBM_TARGET_SET_SLOTS]);
        sequence = 0;
        let key = page
            .begin_for_targets(0, &mut sequence, &[Some(change)], [7, 0, 0, 0, 0, 0, 0, 0])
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
            .begin_for_targets(1, &mut sequence, &[Some(change)], [2, 5, 0, 0, 0, 0, 0, 0])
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

    // --- WP-08 candidate publication protocol (host bookkeeping only) ---

    const PUB_REQUEST: u64 = 77;
    const PUB_TARGETS: [u64; 4] = [0, 7, 9, 0];

    fn publish_request(space: u64, va: u64) -> TransitionRequest {
        TransitionRequest {
            address_space_id: space,
            address_space_generation: 2,
            va,
            old_pte: 0x4000_0703,
            proposed_pte: 0x4000_0743,
        }
    }

    fn sealed() -> Publication<4> {
        let mut publication = Publication::admit(101, 3, 5, true).unwrap();
        publication.seal(11).unwrap();
        publication
    }

    fn publishing(page: &mut TransitionPage, sequence: &mut u64) -> Publication<4> {
        let mut publication = sealed();
        publication
            .begin_publish(
                page,
                0,
                7,
                sequence,
                publish_request(101, 0x1000),
                PUB_REQUEST,
                PUB_TARGETS,
            )
            .unwrap();
        publication
    }

    fn executable(page: &mut TransitionPage, sequence: &mut u64) -> Publication<4> {
        let mut publication = publishing(page, sequence);
        publication.revoke_write_aliases().unwrap();
        publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
        publication.ack_published(PUB_REQUEST, 2, 9).unwrap();
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
        publication
    }

    #[test]
    fn publication_admission_requires_identity_and_no_executable_alias() {
        assert!(matches!(
            Publication::<0>::admit(101, 3, 5, true),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            Publication::<65>::admit(101, 3, 5, true),
            Err(Error::Invalid)
        ));
        for bad in [
            Publication::<4>::admit(0, 3, 5, true),
            Publication::<4>::admit(101, 0, 5, true),
            Publication::<4>::admit(101, 3, 0, true),
            Publication::<4>::admit(101, 3, 5, false),
        ] {
            assert!(matches!(bad, Err(Error::Invalid)));
        }
        let publication = Publication::<4>::admit(101, 3, 5, true).unwrap();
        assert_eq!(publication.state(), CodeState::WritableNx);
        assert!(!publication.may_execute());
    }

    #[test]
    fn publication_full_path_maps_onto_transition_page_descriptor_owner() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = publishing(&mut page, &mut sequence);
        assert_eq!(publication.state(), CodeState::Publishing);
        let key = publication.descriptor_key().unwrap();
        // The bound descriptor transition is the existing owner's record; drive it
        // through the real BBM sequence and confirm the candidate key agrees.
        assert_eq!(page.occupied(), 1);
        page.wait_ack(key, 0).unwrap();
        page.acknowledge(key, 0, 7).unwrap();
        page.finish(key, publish_request(101, 0x1000), 0x4000_0743)
            .unwrap();
        assert_eq!(page.occupied(), 0);
        publication.revoke_write_aliases().unwrap();
        publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
        publication.ack_published(PUB_REQUEST, 2, 9).unwrap();
        assert!(publication.may_execute());
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
        assert_eq!(publication.state(), CodeState::Executable);
        assert_eq!(publication.publication_generation(), 1);
    }

    #[test]
    fn begin_publish_failure_leaves_candidate_and_descriptor_unchanged() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = sealed();
        // An invalid descriptor request is rejected by the owner before any state
        // change; the candidate stays WRITE_SEALED and reserves nothing.
        let mut bad = publish_request(101, 0x1000);
        bad.proposed_pte = bad.old_pte;
        assert_eq!(
            publication.begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                bad,
                PUB_REQUEST,
                PUB_TARGETS
            ),
            Err(Error::Invalid)
        );
        assert_eq!(publication.state(), CodeState::WriteSealed);
        assert_eq!(page.occupied(), 0);
        assert_eq!(sequence, 0);
        assert_eq!(
            publication.begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                publish_request(101, 0x1000),
                0,
                PUB_TARGETS
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            publication.begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                publish_request(101, 0x1000),
                PUB_REQUEST,
                [0; 4]
            ),
            Err(Error::Invalid)
        );
        assert_eq!(publication.state(), CodeState::WriteSealed);
    }

    #[test]
    fn missing_publication_ack_never_opens_execution() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = publishing(&mut page, &mut sequence);
        publication.revoke_write_aliases().unwrap();
        publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
        for _ in 0..50 {
            publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
            assert!(!publication.may_execute());
            assert_eq!(
                publication.complete_publication(PUB_REQUEST, 5),
                Err(Error::Busy)
            );
        }
        assert_eq!(publication.acked_mask(), 0b0010);
        publication.ack_published(PUB_REQUEST, 2, 9).unwrap();
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
        // A late ACK after EXECUTABLE cannot re-enter or stand in for anything.
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 2, 9),
            Err(Error::Busy)
        );
    }

    #[test]
    fn missing_alias_revocation_never_opens_execution() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = publishing(&mut page, &mut sequence);
        publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
        publication.ack_published(PUB_REQUEST, 2, 9).unwrap();
        assert!(!publication.may_execute());
        assert_eq!(
            publication.complete_publication(PUB_REQUEST, 5),
            Err(Error::Busy)
        );
        publication.revoke_write_aliases().unwrap();
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
    }

    #[test]
    fn concurrent_rewrite_after_seal_is_rejected() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = sealed();
        assert_eq!(publication.seal(12), Err(Error::Busy));
        assert_eq!(publication.begin_rewrite(true), Err(Error::Busy));
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 1, 7),
            Err(Error::Busy)
        );
        publication
            .begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                publish_request(101, 0x1000),
                PUB_REQUEST,
                PUB_TARGETS,
            )
            .unwrap();
        // A second concurrent publication for the same sealed object is rejected.
        assert_eq!(
            publication.begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                publish_request(101, 0x2000),
                PUB_REQUEST + 1,
                PUB_TARGETS
            ),
            Err(Error::Busy)
        );
        assert_eq!(publication.seal(13), Err(Error::Busy));
        assert_eq!(publication.begin_rewrite(true), Err(Error::Busy));
        assert_eq!(page.occupied(), 1);
    }

    #[test]
    fn authorization_change_fails_closed_at_publication_and_migration() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = publishing(&mut page, &mut sequence);
        publication.revoke_write_aliases().unwrap();
        publication.ack_published(PUB_REQUEST, 1, 7).unwrap();
        publication.ack_published(PUB_REQUEST, 2, 9).unwrap();
        assert_eq!(
            publication.complete_publication(PUB_REQUEST, 6),
            Err(Error::Unauthorized)
        );
        assert_eq!(publication.state(), CodeState::Publishing);
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
        assert_eq!(
            publication.migrate(PUB_REQUEST, 6, [5, 0, 0, 0]),
            Err(Error::Unauthorized)
        );
        assert_eq!(publication.state(), CodeState::Executable);
    }

    #[test]
    fn in_place_rewrite_requires_executable_and_closed_entries() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = executable(&mut page, &mut sequence);
        assert_eq!(publication.begin_rewrite(false), Err(Error::Unauthorized));
        assert_eq!(publication.state(), CodeState::Executable);
        publication.begin_rewrite(true).unwrap();
        assert_eq!(publication.state(), CodeState::WritableNx);
        assert_eq!(publication.object_generation(), 4);
        assert_eq!(publication.publication_generation(), 0);
        assert_eq!(publication.target_mask(), 0);
        assert!(publication.descriptor_key().is_none());
        // The rewritten object must be re-sealed and re-published from scratch.
        assert_eq!(
            publication.complete_publication(PUB_REQUEST, 5),
            Err(Error::Busy)
        );
        publication.seal(21).unwrap();
    }

    #[test]
    fn migration_reack_resets_only_publication_and_keeps_request() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = executable(&mut page, &mut sequence);
        let generation_before = publication.publication_generation();
        publication.migrate(PUB_REQUEST, 5, [5, 0, 0, 7]).unwrap();
        assert_eq!(publication.state(), CodeState::Publishing);
        assert_eq!(publication.acked_mask(), 0);
        assert_eq!(publication.target_mask(), 0b1001);
        assert_eq!(publication.publication_generation(), generation_before + 1);
        assert!(!publication.may_execute());
        assert_eq!(
            publication.complete_publication(PUB_REQUEST, 5),
            Err(Error::Busy)
        );
        // Old-incarnation ACKs cannot satisfy the new executing set.
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 1, 7),
            Err(Error::Unauthorized)
        );
        publication.ack_published(PUB_REQUEST, 0, 5).unwrap();
        publication.ack_published(PUB_REQUEST, 3, 7).unwrap();
        publication.complete_publication(PUB_REQUEST, 5).unwrap();
        assert_eq!(publication.state(), CodeState::Executable);
    }

    #[test]
    fn migration_rejects_stale_request_and_empty_target() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = executable(&mut page, &mut sequence);
        assert_eq!(
            publication.migrate(PUB_REQUEST + 1, 5, [5, 0, 0, 0]),
            Err(Error::Stale)
        );
        assert_eq!(
            publication.migrate(PUB_REQUEST, 5, [0; 4]),
            Err(Error::Invalid)
        );
        assert_eq!(publication.state(), CodeState::Executable);
    }

    #[test]
    fn stale_request_or_cpu_epoch_cannot_supply_publication_ack() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut publication = publishing(&mut page, &mut sequence);
        assert_eq!(
            publication.ack_published(PUB_REQUEST + 1, 1, 7),
            Err(Error::Stale)
        );
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 1, 8),
            Err(Error::Stale)
        );
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 0, 7),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            publication.ack_published(PUB_REQUEST, 4, 7),
            Err(Error::Invalid)
        );
        assert_eq!(
            publication.complete_publication(PUB_REQUEST + 1, 5),
            Err(Error::Stale)
        );
        assert_eq!(publication.acked_mask(), 0);
    }
}
