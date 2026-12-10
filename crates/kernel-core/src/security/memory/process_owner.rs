//! Protected process VM identity and actual execution CPU incarnations.
//!
//! These records do not authorize a process, stop a CPU or execute TLBI. The
//! native owner serializes them with dispatch and supplies the exact CPU's
//! stop and architectural completion evidence. Affinity, online masks and
//! role numbers are deliberately absent from this interface.
use super::{Error, PAGE_SIZE};
use crate::control_plane::Identity;
use crate::frame_meta_v0199::Owner as FrameOwner;

/// An admitted VM's identity. The frame registry slot is independent of the
/// subject ID; neither is obtained by truncating or interpreting a CPU number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerBinding {
    subject: Identity,
    frames: FrameOwner,
    root_pa: u64,
    asid: u16,
    asid_generation: u64,
}

impl OwnerBinding {
    pub fn new(
        subject: Identity,
        frames: FrameOwner,
        root_pa: u64,
        asid: u16,
        asid_generation: u64,
    ) -> Result<Self, Error> {
        if !subject.valid()
            || frames.slot == u32::MAX
            || frames.generation == 0
            || root_pa == 0
            || !root_pa.is_multiple_of(PAGE_SIZE)
            || asid == 0
            || asid_generation == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            subject,
            frames,
            root_pa,
            asid,
            asid_generation,
        })
    }

    pub const fn subject(self) -> Identity {
        self.subject
    }
    pub const fn frames(self) -> FrameOwner {
        self.frames
    }
    pub const fn root_pa(self) -> u64 {
        self.root_pa
    }
    pub const fn asid(self) -> u16 {
        self.asid
    }
    pub const fn asid_generation(self) -> u64 {
        self.asid_generation
    }

    pub fn matches(self, subject: Identity, root_pa: u64, asid: u16) -> bool {
        self.subject == subject && self.root_pa == root_pa && self.asid == asid
    }
}

/// O(N) bounded storage. Entry/stop/ACK are O(1); freezing is O(N).
/// Retain this record across migration and policy/affinity changes.
#[derive(Debug)]
pub struct ExecutionSet<const N: usize> {
    binding: OwnerBinding,
    cpu_generations: [u64; N],
    seen_mask: u64,
    running_mask: u64,
    stop_request: u64,
    last_stop: u64,
    stop_targets: u64,
    stop_pending: u64,
    request_id: u64,
    last_completed: u64,
    pending_mask: u64,
    invalidated: bool,
}

impl<const N: usize> ExecutionSet<N> {
    pub fn new(binding: OwnerBinding) -> Result<Self, Error> {
        if N == 0 || N > u64::BITS as usize {
            return Err(Error::Invalid);
        }
        Ok(Self {
            binding,
            cpu_generations: [0; N],
            seen_mask: 0,
            running_mask: 0,
            stop_request: 0,
            last_stop: 0,
            stop_targets: 0,
            stop_pending: 0,
            request_id: 0,
            last_completed: 0,
            pending_mask: 0,
            invalidated: false,
        })
    }

    pub const fn binding(&self) -> OwnerBinding {
        self.binding
    }
    pub const fn seen_mask(&self) -> u64 {
        self.seen_mask
    }
    pub const fn running_mask(&self) -> u64 {
        self.running_mask
    }
    pub const fn pending_mask(&self) -> u64 {
        self.pending_mask
    }
    pub const fn stopping_request(&self) -> Option<u64> {
        if self.stop_request == 0 {
            None
        } else {
            Some(self.stop_request)
        }
    }
    pub const fn stop_pending_mask(&self) -> u64 {
        self.stop_pending
    }
    pub const fn stop_targets_mask(&self) -> u64 {
        self.stop_targets
    }
    pub const fn frozen_request(&self) -> Option<u64> {
        if self.request_id == 0 {
            None
        } else {
            Some(self.request_id)
        }
    }
    pub const fn generations(&self) -> [u64; N] {
        self.cpu_generations
    }
    pub fn cpu_generation(&self, cpu: usize) -> Option<u64> {
        self.cpu_generations
            .get(cpu)
            .copied()
            .filter(|generation| *generation != 0)
    }

    /// Immediately before the native TTBR0/ASID entry, after all fallible
    /// authorization and table checks. This grants no execution authority.
    pub fn enter(
        &mut self,
        binding: OwnerBinding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::Stale);
        }
        if cpu >= N || cpu_generation == 0 {
            return Err(Error::Invalid);
        }
        if self.request_id != 0 || self.stop_request != 0 || self.running_mask & (1u64 << cpu) != 0
        {
            return Err(Error::Busy);
        }
        let previous = self.cpu_generations[cpu];
        // CPU slot reuse cannot replace evidence from an old incarnation.
        if previous != 0 && previous != cpu_generation {
            return Err(Error::Stale);
        }
        self.cpu_generations[cpu] = cpu_generation;
        self.seen_mask |= 1u64 << cpu;
        self.running_mask |= 1u64 << cpu;
        Ok(())
    }

    /// Only after the actual return path captured this root and detached it
    /// from the CPU. Stopping preserves cached-translation obligations.
    pub fn stopped(
        &mut self,
        binding: OwnerBinding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::Stale);
        }
        self.target(cpu, cpu_generation)?;
        let bit = 1u64 << cpu;
        if self.running_mask & bit == 0 {
            return Err(Error::Conflict);
        }
        self.running_mask &= !bit;
        Ok(())
    }

    /// Close new entry before requesting preemption. Existing CPU execution
    /// is retained verbatim until a target-written, full-context stop receipt
    /// is consumed. A notification, timeout or online-mask change is no receipt.
    /// The native adapter keeps its entry gate closed through the subsequent
    /// architectural fence. Retrying this key cannot replace the target set.
    pub fn request_stop(&mut self, request_id: u64) -> Result<[u64; N], Error> {
        if request_id == 0 {
            return Err(Error::Invalid);
        }
        if self.stop_request != 0 {
            return if self.stop_request == request_id {
                Ok(self.cpu_generations)
            } else {
                Err(Error::Busy)
            };
        }
        if self.request_id != 0 {
            return Err(Error::Busy);
        }
        if request_id <= self.last_stop || request_id <= self.last_completed {
            return Err(Error::Stale);
        }
        self.stop_request = request_id;
        self.stop_targets = self.running_mask;
        self.stop_pending = self.running_mask;
        Ok(self.cpu_generations)
    }

    /// Consume only the exact target CPU's native full-context stop receipt.
    /// The sender must not call this merely because an SGI was delivered or
    /// because it saved its own context. Repeated receipts are idempotent.
    pub fn acknowledge_stop(
        &mut self,
        request_id: u64,
        cpu: usize,
        generation: u64,
    ) -> Result<(), Error> {
        if self.stop_request == 0 || self.stop_request != request_id {
            return Err(Error::Stale);
        }
        self.target(cpu, generation)?;
        let bit = 1u64 << cpu;
        if self.stop_targets & bit == 0 {
            return Err(Error::Unauthorized);
        }
        self.running_mask &= !bit;
        self.stop_pending &= !bit;
        Ok(())
    }

    /// Transfer the closed entry gate directly from preemption to BBM. Stop
    /// receipts never settle a TLB or instruction-publication obligation.
    pub fn freeze_after_stop(&mut self, stopped: u64, fence: u64) -> Result<[u64; N], Error> {
        self.check_stopped(stopped)?;
        if fence == 0 {
            return Err(Error::Invalid);
        }
        if fence <= self.last_completed || fence <= stopped {
            return Err(Error::Stale);
        }
        if self.request_id != 0 {
            return Err(Error::Busy);
        }
        self.request_id = fence;
        self.pending_mask = self.seen_mask;
        self.invalidated = false;
        self.complete_stop();
        Ok(self.cpu_generations)
    }

    /// The adapter may abandon a pre-break operation only after all original
    /// targets have actually stopped. A missing receipt keeps entry closed.
    pub fn finish_stop(&mut self, request_id: u64) -> Result<(), Error> {
        self.check_stopped(request_id)?;
        self.complete_stop();
        Ok(())
    }

    fn check_stopped(&self, request_id: u64) -> Result<(), Error> {
        if request_id == 0 || self.stop_request != request_id {
            return Err(Error::Stale);
        }
        if self.stop_pending != 0 || self.running_mask != 0 {
            return Err(Error::Busy);
        }
        Ok(())
    }

    fn complete_stop(&mut self) {
        self.last_stop = self.stop_request;
        self.stop_request = 0;
        self.stop_targets = 0;
        self.stop_pending = 0;
    }

    /// Freeze the actual history and close every new entry. Current native
    /// callers already hold stopped-context custody; no wait under a VM lock.
    /// Retrying this exact request retains its original targets and ACKs.
    pub fn freeze(&mut self, request_id: u64) -> Result<[u64; N], Error> {
        if request_id == 0 {
            return Err(Error::Invalid);
        }
        if self.stop_request != 0 {
            return Err(Error::Busy);
        }
        if self.request_id != 0 {
            return if self.request_id == request_id {
                Ok(self.cpu_generations)
            } else {
                Err(Error::Busy)
            };
        }
        if request_id <= self.last_completed || request_id <= self.last_stop {
            return Err(Error::Stale);
        }
        if self.running_mask != 0 {
            return Err(Error::Busy);
        }
        self.request_id = request_id;
        self.pending_mask = self.seen_mask;
        self.invalidated = false;
        Ok(self.cpu_generations)
    }

    fn request(&self, request_id: u64) -> Result<(), Error> {
        if self.request_id == 0 || self.request_id != request_id {
            Err(Error::Stale)
        } else {
            Ok(())
        }
    }

    /// The adapter has completed all invalid-PTE stores and their publication
    /// barrier. From here there is no cancellation or timeout release path.
    pub fn mark_invalidated(&mut self, request_id: u64) -> Result<(), Error> {
        self.request(request_id)?;
        if self.running_mask != 0 || self.stop_request != 0 {
            return Err(Error::Busy);
        }
        self.invalidated = true;
        Ok(())
    }

    /// Safe only on the pre-break path. A failed capacity/admission preflight
    /// can restore entry; a visible invalidation cannot be discarded.
    pub fn cancel_unpublished(&mut self, request_id: u64) -> Result<(), Error> {
        self.request(request_id)?;
        if self.invalidated {
            return Err(Error::Busy);
        }
        self.request_id = 0;
        self.pending_mask = 0;
        Ok(())
    }

    fn target(&self, cpu: usize, cpu_generation: u64) -> Result<(), Error> {
        let Some(expected) = self.cpu_generations.get(cpu) else {
            return Err(Error::Invalid);
        };
        if *expected == 0 {
            return Err(Error::Unauthorized);
        }
        if *expected != cpu_generation {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Call from the native acknowledgement path only after that exact CPU
    /// performed its TLBI/DSB/ISB for this request. A local broadcast does not
    /// entitle its sender to call this for another CPU. Duplicate ACKs are
    /// idempotent; a stop, offline event or newer CPU incarnation is no ACK.
    pub fn ack(&mut self, request_id: u64, cpu: usize, cpu_generation: u64) -> Result<(), Error> {
        self.request(request_id)?;
        self.target(cpu, cpu_generation)?;
        if !self.invalidated || self.running_mask != 0 {
            return Err(Error::Busy);
        }
        self.pending_mask &= !(1u64 << cpu);
        Ok(())
    }

    /// Start another architectural phase without reopening a single root.
    /// The first round proved invalidation; code publication needs a distinct
    /// key and every actual CPU's instruction synchronization afterward.
    pub fn next_phase(&mut self, previous: u64, next: u64) -> Result<[u64; N], Error> {
        self.request(previous)?;
        if !self.invalidated || self.pending_mask != 0 || self.running_mask != 0 {
            return Err(Error::Busy);
        }
        if next <= previous || next <= self.last_completed {
            return Err(Error::Stale);
        }
        self.last_completed = previous;
        self.request_id = next;
        self.pending_mask = self.seen_mask;
        self.invalidated = true;
        Ok(self.cpu_generations)
    }

    /// Reopen entry only after all target ACKs and the adapter's completed
    /// descriptor/reference settlement. Seen CPU history is never cleared.
    pub fn finish(&mut self, request_id: u64) -> Result<(), Error> {
        self.request(request_id)?;
        if !self.invalidated || self.pending_mask != 0 || self.running_mask != 0 {
            return Err(Error::Busy);
        }
        self.last_completed = request_id;
        self.request_id = 0;
        self.invalidated = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> OwnerBinding {
        OwnerBinding::new(
            Identity {
                id: 0x1_0000_0011,
                generation: 9,
            },
            FrameOwner {
                slot: 77,
                generation: 11,
            },
            0x4800_0000,
            0x42,
            13,
        )
        .unwrap()
    }

    #[test]
    fn owner_identity_is_not_a_cpu_or_frame_slot() {
        let binding = owner();
        assert_eq!(binding.subject().id, 0x1_0000_0011);
        assert_eq!(binding.frames().slot, 77);
        assert_eq!(binding.asid_generation(), 13);
        assert!(!binding.matches(
            Identity {
                id: 17,
                generation: 9
            },
            binding.root_pa(),
            binding.asid()
        ));
        assert!(
            OwnerBinding::new(
                binding.subject(),
                FrameOwner {
                    slot: u32::MAX,
                    generation: 1
                },
                binding.root_pa(),
                binding.asid(),
                1
            )
            .is_err()
        );
    }

    #[test]
    fn cpu0_and_migration_preserve_exact_incarnations() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        assert_eq!(set.seen_mask(), 0);
        set.enter(owner(), 0, 5).unwrap();
        assert_eq!(set.freeze(1), Err(Error::Busy));
        set.stopped(owner(), 0, 5).unwrap();
        set.enter(owner(), 3, 19).unwrap();
        set.stopped(owner(), 3, 19).unwrap();
        assert_eq!(set.freeze(1), Ok([5, 0, 0, 19]));
        assert_eq!(set.seen_mask(), 0b1001);
        assert_eq!(set.binding(), owner());
    }

    #[test]
    fn frozen_targets_block_new_entry_until_each_native_ack() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        for (cpu, generation) in [(0, 5), (2, 8)] {
            set.enter(owner(), cpu, generation).unwrap();
            set.stopped(owner(), cpu, generation).unwrap();
        }
        set.freeze(7).unwrap();
        assert_eq!(set.enter(owner(), 1, 3), Err(Error::Busy));
        assert_eq!(set.ack(7, 0, 5), Err(Error::Busy));
        set.mark_invalidated(7).unwrap();
        set.ack(7, 0, 5).unwrap();
        set.ack(7, 0, 5).unwrap();
        assert_eq!(set.freeze(7), Ok([5, 0, 8, 0]));
        assert_eq!(set.pending_mask(), 4);
        assert_eq!(set.finish(7), Err(Error::Busy));
        assert_eq!(set.freeze(8), Err(Error::Busy));
        set.ack(7, 2, 8).unwrap();
        assert_eq!(set.finish(8), Err(Error::Stale));
        set.finish(7).unwrap();
        assert_eq!(set.seen_mask(), 5);
        assert_eq!(set.freeze(7), Err(Error::Stale));
        set.enter(owner(), 1, 3).unwrap();
    }

    #[test]
    fn missing_ack_and_cpu_reuse_cannot_forget_old_obligations() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        set.enter(owner(), 1, 31).unwrap();
        assert_eq!(set.stopped(owner(), 1, 32), Err(Error::Stale));
        set.stopped(owner(), 1, 31).unwrap();
        assert_eq!(set.enter(owner(), 1, 32), Err(Error::Stale));
        set.freeze(9).unwrap();
        set.mark_invalidated(9).unwrap();
        assert_eq!(set.ack(9, 1, 32), Err(Error::Stale));
        assert_eq!(set.ack(9, 0, 31), Err(Error::Unauthorized));
        assert_eq!(set.ack(8, 1, 31), Err(Error::Stale));
        assert_eq!(set.cancel_unpublished(9), Err(Error::Busy));
        assert_eq!(set.pending_mask(), 2);
        assert_eq!(set.finish(9), Err(Error::Busy));
    }

    #[test]
    fn publication_round_never_reuses_tlb_ack_or_reopens_entry() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        set.enter(owner(), 0, 5).unwrap();
        set.stopped(owner(), 0, 5).unwrap();
        set.freeze(7).unwrap();
        set.mark_invalidated(7).unwrap();
        assert_eq!(set.next_phase(7, 8), Err(Error::Busy));
        set.ack(7, 0, 5).unwrap();
        assert_eq!(set.next_phase(7, 8), Ok([5, 0, 0, 0]));
        assert_eq!(set.pending_mask(), 1);
        assert_eq!(set.enter(owner(), 1, 9), Err(Error::Busy));
        assert_eq!(set.ack(7, 0, 5), Err(Error::Stale));
        assert_eq!(set.finish(8), Err(Error::Busy));
        set.ack(8, 0, 5).unwrap();
        set.finish(8).unwrap();
    }

    #[test]
    fn never_entered_root_has_no_invented_cpu_targets() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        assert_eq!(set.freeze(1), Ok([0; 4]));
        assert_eq!(set.ack(1, 2, 9), Err(Error::Unauthorized));
        set.cancel_unpublished(1).unwrap();
        set.freeze(1).unwrap();
        assert_eq!(set.finish(1), Err(Error::Busy));
        set.mark_invalidated(1).unwrap();
        set.finish(1).unwrap();
        assert_eq!(set.seen_mask(), 0);
    }

    #[test]
    fn mismatched_owner_and_out_of_bound_cpu_are_atomic() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        let wrong = OwnerBinding { asid: 9, ..owner() };
        assert_eq!(set.enter(wrong, 0, 1), Err(Error::Stale));
        assert_eq!(set.enter(owner(), 4, 1), Err(Error::Invalid));
        assert_eq!(set.enter(owner(), 0, 0), Err(Error::Invalid));
        assert_eq!(set.generations(), [0; 4]);
        assert!(ExecutionSet::<0>::new(owner()).is_err());
        assert!(ExecutionSet::<65>::new(owner()).is_err());
    }

    #[test]
    fn asynchronous_stop_keeps_every_running_cpu_until_its_own_receipt() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        set.enter(owner(), 0, 5).unwrap();
        set.enter(owner(), 2, 8).unwrap();
        assert_eq!(set.request_stop(9), Ok([5, 0, 8, 0]));
        assert_eq!(set.running_mask(), 5);
        assert_eq!(set.stop_pending_mask(), 5);
        assert_eq!(set.enter(owner(), 3, 6), Err(Error::Busy));
        assert_eq!(set.freeze(10), Err(Error::Busy));
        assert_eq!(set.mark_invalidated(9), Err(Error::Stale));
        assert_eq!(set.acknowledge_stop(8, 0, 5), Err(Error::Stale));
        assert_eq!(set.acknowledge_stop(9, 2, 9), Err(Error::Stale));
        assert_eq!(set.acknowledge_stop(9, 1, 5), Err(Error::Unauthorized));
        set.stopped(owner(), 0, 5).unwrap();
        assert_eq!(
            set.stop_pending_mask(),
            5,
            "ordinary return is not a keyed receipt"
        );
        set.acknowledge_stop(9, 0, 5).unwrap();
        set.acknowledge_stop(9, 0, 5).unwrap();
        assert_eq!(set.stop_pending_mask(), 4);
        assert_eq!(set.running_mask(), 4);
        assert_eq!(set.finish_stop(9), Err(Error::Busy));
        assert_eq!(set.freeze_after_stop(9, 10), Err(Error::Busy));
        assert_eq!(set.request_stop(9), Ok([5, 0, 8, 0]));
        assert_eq!(set.request_stop(11), Err(Error::Busy));
        set.acknowledge_stop(9, 2, 8).unwrap();
        assert_eq!(set.freeze_after_stop(9, 10), Ok([5, 0, 8, 0]));
        assert_eq!(
            set.enter(owner(), 3, 6),
            Err(Error::Busy),
            "no gate gap at stop-to-BBM handoff"
        );
        assert_eq!(
            set.pending_mask(),
            5,
            "stop ACKs cannot settle TLB obligations"
        );
        assert_eq!(set.ack(10, 0, 5), Err(Error::Busy));
        set.mark_invalidated(10).unwrap();
        set.ack(10, 0, 5).unwrap();
        assert_eq!(set.finish(10), Err(Error::Busy));
        set.ack(10, 2, 8).unwrap();
        set.next_phase(10, 11).unwrap();
        assert_eq!(
            set.pending_mask(),
            5,
            "code publication needs new target receipts"
        );
        set.ack(11, 0, 5).unwrap();
        set.ack(11, 2, 8).unwrap();
        set.finish(11).unwrap();
        assert_eq!(set.request_stop(9), Err(Error::Stale));
        set.enter(owner(), 3, 6).unwrap();
    }

    #[test]
    fn aborted_stop_must_end_all_targets_and_consumes_its_key() {
        let mut set = ExecutionSet::<4>::new(owner()).unwrap();
        set.enter(owner(), 1, 31).unwrap();
        set.request_stop(2).unwrap();
        assert_eq!(set.finish_stop(2), Err(Error::Busy));
        assert_eq!(set.cancel_unpublished(2), Err(Error::Stale));
        set.acknowledge_stop(2, 1, 31).unwrap();
        set.finish_stop(2).unwrap();
        assert_eq!(set.acknowledge_stop(2, 1, 31), Err(Error::Stale));
        assert_eq!(set.request_stop(2), Err(Error::Stale));
        set.enter(owner(), 1, 31).unwrap();
        set.request_stop(3).unwrap();
        assert_eq!(set.acknowledge_stop(2, 1, 31), Err(Error::Stale));
        assert_eq!(
            set.stop_pending_mask(),
            2,
            "late old receipt cannot stop the new entry"
        );
    }
}
