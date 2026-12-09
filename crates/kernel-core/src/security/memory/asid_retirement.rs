//! Bounded, non-forgetting retirement of one admitted user root and ASID.
//!
//! This object records evidence supplied by a trusted native adapter. It does
//! not stop CPUs, edit a page table, perform TLBI, authenticate messages, grant
//! execution authority, or allocate ASIDs/physical frames. The adapter must:
//!
//! * bind the complete identity to the already authorized address-space owner;
//! * serialize `begin` with every dispatch/reentry of that root, and stop new
//!   entries as soon as `permits_entry` becomes false;
//! * include every CPU that can still execute or cache the old translation,
//!   using its protected, non-reused CPU generation;
//! * record a stop only after that exact CPU has left the user context and can
//!   no longer reenter it, then disconnect all hardware reachability;
//! * acknowledge invalidation only after that CPU has completed the required
//!   architecture-specific TLBI and barriers for this exact request/binding;
//! * retain this owner plus canonical FrameMeta mapping/pin obligations until
//!   checked retirement, and independently discharge DMA/sharing/zeroing.
//!
//! An observed zero argument or a matching identity is not hardware evidence
//! by itself. Host tests prove these bookkeeping rules, not native enforcement.
//! There is intentionally no timeout, cancel, reset, or binding-replacement
//! operation. Missing evidence retains the obligation for this object's whole
//! lifetime. A new request may not overwrite an incomplete or completed one.

use super::transitions::{CodeState, Publication, TransitionPage, TransitionRequest};
use super::{Error, PAGE_SIZE};

/// Protected identity of one admitted address-space/ASID incarnation.
/// ISA-specific PA/ASID widths and package authority remain adapter checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub space_id: u64,
    pub space_generation: u64,
    pub root_pa: u64,
    pub asid: u16,
    pub asid_generation: u64,
}

impl Binding {
    fn valid(self) -> bool {
        self.space_id != 0
            && self.space_generation != 0
            && self.root_pa != 0
            && self.root_pa.is_multiple_of(PAGE_SIZE)
            && self.asid != 0
            && self.asid_generation != 0
    }
}

/// One-shot retirement bookkeeping, serialized by the native owner.
/// Storage is O(N), `begin` is O(N), and each evidence operation is O(1).
/// N is checked to be in 1..=64; no allocation or retry loop is used.
#[must_use = "retain this owner and its canonical frame references until checked retirement"]
pub struct Retirement<const N: usize> {
    binding: Binding,
    request_id: u64,
    cpu_generations: [u64; N],
    target_mask: u64,
    stopped_mask: u64,
    invalidated_mask: u64,
    disconnected: bool,
}

impl<const N: usize> Retirement<N> {
    /// Track an existing admitted root. This constructor grants no authority.
    pub fn new(binding: Binding) -> Result<Self, Error> {
        if N == 0 || N > u64::BITS as usize || !binding.valid() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            binding,
            request_id: 0,
            cpu_generations: [0; N],
            target_mask: 0,
            stopped_mask: 0,
            invalidated_mask: 0,
            disconnected: false,
        })
    }

    /// Close future entry and freeze the exact CPU-incarnation set atomically.
    /// Zero entries exclude a CPU; at least one nonzero target is required.
    /// The trusted dispatch owner must serialize this call with root entry.
    /// Failure leaves all state unchanged, including an earlier obligation.
    pub fn begin(&mut self, request_id: u64, target_generations: [u64; N]) -> Result<(), Error> {
        if self.request_id != 0 {
            return Err(Error::Busy);
        }
        if request_id == 0 {
            return Err(Error::Invalid);
        }
        let mut target_mask = 0;
        for (cpu, generation) in target_generations.iter().enumerate() {
            if *generation != 0 {
                target_mask |= 1u64 << cpu;
            }
        }
        if target_mask == 0 {
            return Err(Error::Invalid);
        }
        self.cpu_generations = target_generations;
        self.target_mask = target_mask;
        self.request_id = request_id;
        Ok(())
    }

    /// Lifecycle eligibility only; true does not grant dispatch authority.
    pub fn permits_entry(&self, binding: Binding) -> bool {
        self.request_id == 0 && self.binding == binding
    }

    fn check_request(&self, request_id: u64, binding: Binding) -> Result<(), Error> {
        if self.request_id == 0 {
            return Err(Error::Busy);
        }
        if request_id != self.request_id || binding != self.binding {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn check_target(
        &self,
        request_id: u64,
        binding: Binding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<u64, Error> {
        self.check_request(request_id, binding)?;
        let expected = *self.cpu_generations.get(cpu).ok_or(Error::Invalid)?;
        if expected == 0 {
            return Err(Error::Unauthorized);
        }
        if cpu_generation != expected {
            return Err(Error::Stale);
        }
        Ok(1u64 << cpu)
    }

    /// Record the adapter's actual, identity-bound stop evidence. A duplicate
    /// for the same incarnation is idempotent and cannot stand in for a peer.
    pub fn record_stopped(
        &mut self,
        request_id: u64,
        binding: Binding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        let bit = self.check_target(request_id, binding, cpu, cpu_generation)?;
        self.stopped_mask |= bit;
        Ok(())
    }

    /// Record disconnection only after all targeted CPUs have stopped. The
    /// adapter supplies a readback of the now-invalid root link, after the
    /// required descriptor publication barrier; this method does not read it.
    pub fn mark_disconnected(
        &mut self,
        request_id: u64,
        binding: Binding,
        observed_root_link: u64,
    ) -> Result<(), Error> {
        self.check_request(request_id, binding)?;
        if self.stopped_mask != self.target_mask {
            return Err(Error::Busy);
        }
        if observed_root_link != 0 {
            return Err(Error::Conflict);
        }
        self.disconnected = true;
        Ok(())
    }

    /// Record a target CPU's real TLBI/DSB/ISB completion for this request.
    /// A stop alone never supplies this ACK, and pre-disconnection ACKs fail.
    pub fn ack_invalidated(
        &mut self,
        request_id: u64,
        binding: Binding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        let bit = self.check_target(request_id, binding, cpu, cpu_generation)?;
        if !self.disconnected || self.stopped_mask != self.target_mask {
            return Err(Error::Busy);
        }
        self.invalidated_mask |= bit;
        Ok(())
    }

    /// This root's CPU retirement is complete. FrameMeta references, DMA,
    /// sharing, ownership and zeroing still require independent confirmation.
    pub fn may_reclaim(&self) -> bool {
        self.request_id != 0
            && self.disconnected
            && self.target_mask != 0
            && self.stopped_mask == self.target_mask
            && self.invalidated_mask == self.target_mask
    }

    /// Bind the reclaim/ref-release gate to the exact expected incarnation.
    pub fn ensure_reclaim(&self, request_id: u64, binding: Binding) -> Result<(), Error> {
        self.check_request(request_id, binding)?;
        if !self.may_reclaim() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Raw evidence counters; none constitutes execution or release authority.
    pub fn target_mask(&self) -> u64 {
        self.target_mask
    }

    pub fn stopped_mask(&self) -> u64 {
        self.stopped_mask
    }

    pub fn invalidated_mask(&self) -> u64 {
        self.invalidated_mask
    }
}

// ---------------------------------------------------------------------------
// WP-08 CANDIDATE full code-object lifecycle (BR-17 / BA-02 native side).
//
// Composes the §5.3.2 chain WRITABLE_NX → WRITE_SEALED → PUBLISHING →
// EXECUTABLE → RETIRING → RETIRED by delegating to the TWO existing owners:
//   * publication/descriptor direction -> `transitions::Publication` (which
//     binds the `TransitionPage` descriptor record), and
//   * retirement direction -> the `Retirement` owner above.
// It creates no second physical ledger: the canonical FrameMeta ledger remains
// the single physical authority, and actual frame release still goes through
// `Retirement::ensure_reclaim` exactly as the native dense fixture does.
//
// The reference/result counters below are bounded LOGICAL obligations in the
// same style as `memory::Shootdown` (references/pins/dma_inflight). They model
// "页/对象退休与结果/收据义务分别证明" — page/object retirement and the
// result/receipt obligations are discharged separately. They are not physical
// accounting and never replace FrameMeta.
//
// CANDIDATE / NOT_RUN boundary: host bookkeeping only. No target JIT run, no
// physical cache evidence, no real core migration. Frozen design read-only.
// ---------------------------------------------------------------------------

/// Independent logical obligations that must be discharged separately from the
/// CPU/ASID retirement proof before a code object's frames may be reclaimed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetirementObligations {
    pub mapping_refs: u16,
    pub pin_refs: u16,
    pub dma_inflight: u16,
    pub result_receipts: u16,
}

impl RetirementObligations {
    fn discharged(self) -> bool {
        self.mapping_refs == 0
            && self.pin_refs == 0
            && self.dma_inflight == 0
            && self.result_receipts == 0
    }
}

/// Candidate full-lifecycle tracker for one code object generation. See the
/// section note: it delegates to the existing publication and retirement owners
/// and adds only bounded logical obligation bookkeeping.
#[must_use = "retain this lifecycle and its canonical frame references until checked retirement"]
pub struct CodeLifecycle<const N: usize> {
    publication: Publication<N>,
    retirement: Retirement<N>,
    obligations: RetirementObligations,
    retirement_started: bool,
    retired: bool,
}

impl<const N: usize> CodeLifecycle<N> {
    /// Admit a code object bound to an already-authorized address-space owner.
    /// Grants no authority; the adapter supplies the real admission evidence.
    pub fn new(
        binding: Binding,
        object_generation: u64,
        authorization_generation: u64,
        no_executable_alias: bool,
        obligations: RetirementObligations,
    ) -> Result<Self, Error> {
        Ok(Self {
            publication: Publication::admit(
                binding.space_id,
                object_generation,
                authorization_generation,
                no_executable_alias,
            )?,
            retirement: Retirement::new(binding)?,
            obligations,
            retirement_started: false,
            retired: false,
        })
    }

    pub fn state(&self) -> CodeState {
        if self.retired {
            CodeState::Retired
        } else if self.retirement_started {
            CodeState::Retiring
        } else {
            self.publication.state()
        }
    }

    pub fn publication(&self) -> &Publication<N> {
        &self.publication
    }

    pub fn retirement(&self) -> &Retirement<N> {
        &self.retirement
    }

    pub fn obligations(&self) -> RetirementObligations {
        self.obligations
    }

    fn pre_retirement(&self) -> Result<(), Error> {
        if self.retirement_started || self.retired {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub fn seal(&mut self, content_generation: u64) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication.seal(content_generation)
    }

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
        self.pre_retirement()?;
        self.publication.begin_publish(
            page,
            cpu,
            owner_cpu_generation,
            sequence,
            request,
            request_id,
            target_generations,
        )
    }

    pub fn revoke_write_aliases(&mut self) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication.revoke_write_aliases()
    }

    pub fn ack_published(
        &mut self,
        request_id: u64,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication
            .ack_published(request_id, cpu, cpu_generation)
    }

    pub fn complete_publication(
        &mut self,
        request_id: u64,
        authorization_generation: u64,
    ) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication
            .complete_publication(request_id, authorization_generation)
    }

    pub fn begin_rewrite(&mut self, entries_closed: bool) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication.begin_rewrite(entries_closed)
    }

    /// BR-26 migration re-ACK. Delegates to the publication owner only; the
    /// retirement owner and the cumulative logical obligations are untouched, so
    /// migration never resets accumulated budget/obligation state (BP-T26-03).
    pub fn migrate(
        &mut self,
        request_id: u64,
        authorization_generation: u64,
        new_target_generations: [u64; N],
    ) -> Result<(), Error> {
        self.pre_retirement()?;
        self.publication
            .migrate(request_id, authorization_generation, new_target_generations)
    }

    /// EXECUTABLE → RETIRING through the existing retirement owner. Closes future
    /// entry (`permits_entry` becomes false) and freezes the exact CPU set.
    pub fn begin_retire(
        &mut self,
        request_id: u64,
        target_generations: [u64; N],
    ) -> Result<(), Error> {
        if self.retirement_started || self.retired {
            return Err(Error::Busy);
        }
        if self.publication.state() != CodeState::Executable {
            return Err(Error::Busy);
        }
        self.retirement.begin(request_id, target_generations)?;
        self.retirement_started = true;
        Ok(())
    }

    fn retiring(&self) -> Result<(), Error> {
        if !self.retirement_started || self.retired {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub fn record_stopped(
        &mut self,
        request_id: u64,
        binding: Binding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        self.retiring()?;
        self.retirement
            .record_stopped(request_id, binding, cpu, cpu_generation)
    }

    pub fn mark_disconnected(
        &mut self,
        request_id: u64,
        binding: Binding,
        observed_root_link: u64,
    ) -> Result<(), Error> {
        self.retiring()?;
        self.retirement
            .mark_disconnected(request_id, binding, observed_root_link)
    }

    pub fn ack_invalidated(
        &mut self,
        request_id: u64,
        binding: Binding,
        cpu: usize,
        cpu_generation: u64,
    ) -> Result<(), Error> {
        self.retiring()?;
        self.retirement
            .ack_invalidated(request_id, binding, cpu, cpu_generation)
    }

    /// Discharge one logical obligation. Each is checked and cannot underflow; a
    /// missing discharge keeps the reclaim gate closed. These mirror Shootdown's
    /// reference/pin/DMA discipline and are separate from the CPU retirement proof.
    pub fn discharge_mapping_ref(&mut self) -> Result<(), Error> {
        self.retiring()?;
        self.obligations.mapping_refs = self
            .obligations
            .mapping_refs
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok(())
    }

    pub fn discharge_pin(&mut self) -> Result<(), Error> {
        self.retiring()?;
        if self.obligations.dma_inflight != 0 {
            return Err(Error::Busy);
        }
        self.obligations.pin_refs = self
            .obligations
            .pin_refs
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok(())
    }

    pub fn complete_dma(&mut self) -> Result<(), Error> {
        self.retiring()?;
        self.obligations.dma_inflight = self
            .obligations
            .dma_inflight
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok(())
    }

    pub fn discharge_result_receipt(&mut self) -> Result<(), Error> {
        self.retiring()?;
        self.obligations.result_receipts = self
            .obligations
            .result_receipts
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok(())
    }

    /// Reclaim eligibility requires BOTH the existing retirement owner's full
    /// CPU/ASID proof AND every independent logical obligation discharged.
    pub fn may_reclaim(&self) -> bool {
        self.retirement_started && self.retirement.may_reclaim() && self.obligations.discharged()
    }

    /// RETIRING → RETIRED. Binds the reclaim gate to the exact expected incarnation
    /// via the existing owner, then requires the separate obligation discharge.
    /// Premature reclaim (missing ACK or any retained obligation) fails closed.
    /// Once retired the gate is idempotent: it keeps re-validating the exact
    /// incarnation so every canonical release/reclaim closure can call it.
    pub fn ensure_retired(&mut self, request_id: u64, binding: Binding) -> Result<(), Error> {
        if self.retired {
            return self.retirement.ensure_reclaim(request_id, binding);
        }
        if !self.retirement_started {
            return Err(Error::Busy);
        }
        self.retirement.ensure_reclaim(request_id, binding)?;
        if !self.obligations.discharged() {
            return Err(Error::Busy);
        }
        self.retired = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::security::Error;

    const REQUEST: u64 = 41;
    const TARGETS: [u64; 4] = [0, 7, 9, 0];

    fn binding() -> Binding {
        Binding {
            space_id: 101,
            space_generation: 3,
            root_pa: 0x4800_0000,
            asid: 0xd0,
            asid_generation: 5,
        }
    }

    fn started() -> Retirement<4> {
        let mut retirement = Retirement::new(binding()).unwrap();
        retirement.begin(REQUEST, TARGETS).unwrap();
        retirement
    }

    fn stop_all(retirement: &mut Retirement<4>) {
        retirement.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        retirement.record_stopped(REQUEST, binding(), 2, 9).unwrap();
    }

    fn disconnected() -> Retirement<4> {
        let mut retirement = started();
        stop_all(&mut retirement);
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        retirement
    }

    #[test]
    fn admission_closes_monotonically_at_begin_and_never_reopens() {
        let mut retirement = Retirement::<4>::new(binding()).unwrap();
        assert!(retirement.permits_entry(binding()));
        assert!(!retirement.may_reclaim());
        assert_eq!(
            retirement.ensure_reclaim(REQUEST, binding()),
            Err(Error::Busy)
        );
        retirement.begin(REQUEST, TARGETS).unwrap();
        assert!(!retirement.permits_entry(binding()));
        stop_all(&mut retirement);
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 1, 7)
            .unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        assert!(retirement.may_reclaim());
        assert!(!retirement.permits_entry(binding()));
        assert_eq!(retirement.begin(REQUEST + 1, TARGETS), Err(Error::Busy));
        assert_eq!(retirement.ensure_reclaim(REQUEST, binding()), Ok(()));
    }

    #[test]
    fn no_root_disconnection_or_invalidation_credit_before_every_cpu_stops() {
        let mut retirement = started();
        assert_eq!(
            retirement.mark_disconnected(REQUEST, binding(), 0),
            Err(Error::Busy)
        );
        assert_eq!(
            retirement.ack_invalidated(REQUEST, binding(), 1, 7),
            Err(Error::Busy)
        );
        retirement.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        assert_eq!(
            retirement.mark_disconnected(REQUEST, binding(), 0),
            Err(Error::Busy)
        );
        retirement.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        assert_eq!(
            retirement.ack_invalidated(REQUEST, binding(), 1, 7),
            Err(Error::Busy)
        );
        assert_eq!(
            retirement.mark_disconnected(REQUEST, binding(), 3),
            Err(Error::Conflict)
        );
        assert!(!retirement.may_reclaim());
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 1, 7)
            .unwrap();
        assert!(!retirement.may_reclaim());
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        assert_eq!(retirement.ensure_reclaim(REQUEST, binding()), Ok(()));
    }

    #[test]
    fn delayed_and_duplicate_ack_never_replace_a_missing_cpu() {
        let mut retirement = disconnected();
        for _ in 0..100 {
            retirement.record_stopped(REQUEST, binding(), 1, 7).unwrap();
            retirement
                .ack_invalidated(REQUEST, binding(), 1, 7)
                .unwrap();
            assert_eq!(
                retirement.ensure_reclaim(REQUEST, binding()),
                Err(Error::Busy)
            );
            assert_eq!(
                retirement.begin(REQUEST + 1, [0, 0, 9, 0]),
                Err(Error::Busy)
            );
        }
        assert_eq!(
            retirement.ack_invalidated(REQUEST - 1, binding(), 2, 9),
            Err(Error::Stale)
        );
        assert!(!retirement.may_reclaim());
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        assert_eq!(retirement.ensure_reclaim(REQUEST, binding()), Ok(()));
    }

    #[test]
    fn every_binding_component_is_checked_on_every_evidence_path() {
        let original = binding();
        let mut variants = [original; 6];
        variants[0].space_id += 1;
        variants[1].space_generation += 1;
        variants[2].root_pa += 4096;
        variants[3].asid += 1;
        variants[4].asid_generation += 1;
        variants[5].root_pa = 0;
        for wrong in variants {
            let unopened = Retirement::<4>::new(original).unwrap();
            assert!(!unopened.permits_entry(wrong));
            let mut retirement = started();
            assert_eq!(
                retirement.record_stopped(REQUEST, wrong, 1, 7),
                Err(Error::Stale)
            );
            stop_all(&mut retirement);
            assert_eq!(
                retirement.mark_disconnected(REQUEST, wrong, 0),
                Err(Error::Stale)
            );
            retirement.mark_disconnected(REQUEST, original, 0).unwrap();
            assert_eq!(
                retirement.ack_invalidated(REQUEST, wrong, 1, 7),
                Err(Error::Stale)
            );
            retirement.ack_invalidated(REQUEST, original, 2, 9).unwrap();
            assert!(!retirement.may_reclaim());
            retirement.ack_invalidated(REQUEST, original, 1, 7).unwrap();
            assert_eq!(retirement.ensure_reclaim(REQUEST, wrong), Err(Error::Stale));
            assert_eq!(retirement.ensure_reclaim(REQUEST, original), Ok(()));
        }
    }

    #[test]
    fn wrong_request_or_cpu_epoch_cannot_supply_stop_or_invalidation() {
        let mut retirement = started();
        assert_eq!(
            retirement.record_stopped(REQUEST + 1, binding(), 1, 7),
            Err(Error::Stale)
        );
        assert_eq!(
            retirement.record_stopped(REQUEST, binding(), 1, 8),
            Err(Error::Stale)
        );
        retirement.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        assert_eq!(
            retirement.mark_disconnected(REQUEST, binding(), 0),
            Err(Error::Busy)
        );
        retirement.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        assert_eq!(
            retirement.mark_disconnected(REQUEST + 1, binding(), 0),
            Err(Error::Stale)
        );
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        assert_eq!(
            retirement.ack_invalidated(REQUEST + 1, binding(), 1, 7),
            Err(Error::Stale)
        );
        assert_eq!(
            retirement.ack_invalidated(REQUEST, binding(), 1, 8),
            Err(Error::Stale)
        );
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        assert!(!retirement.may_reclaim());
        retirement
            .ack_invalidated(REQUEST, binding(), 1, 7)
            .unwrap();
        assert_eq!(
            retirement.ensure_reclaim(REQUEST + 1, binding()),
            Err(Error::Stale)
        );
        assert_eq!(retirement.ensure_reclaim(REQUEST, binding()), Ok(()));
    }

    #[test]
    fn untargeted_and_out_of_range_cpus_cannot_complete_an_obligation() {
        let mut retirement = started();
        assert_eq!(
            retirement.record_stopped(REQUEST, binding(), 0, 7),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            retirement.record_stopped(REQUEST, binding(), 4, 7),
            Err(Error::Invalid)
        );
        stop_all(&mut retirement);
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        assert_eq!(
            retirement.ack_invalidated(REQUEST, binding(), 0, 7),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            retirement.ack_invalidated(REQUEST, binding(), 4, 7),
            Err(Error::Invalid)
        );
        assert!(!retirement.may_reclaim());
    }

    #[test]
    fn invalid_start_is_atomic_and_cpu_capacity_is_explicitly_bounded() {
        assert!(matches!(
            Retirement::<0>::new(binding()),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            Retirement::<65>::new(binding()),
            Err(Error::Invalid)
        ));
        let mut retirement = Retirement::<4>::new(binding()).unwrap();
        assert_eq!(retirement.begin(0, TARGETS), Err(Error::Invalid));
        assert_eq!(retirement.begin(REQUEST, [0; 4]), Err(Error::Invalid));
        assert!(retirement.permits_entry(binding()));
        retirement.begin(REQUEST, TARGETS).unwrap();
        assert_eq!(retirement.begin(REQUEST, TARGETS), Err(Error::Busy));
        assert_eq!(retirement.begin(REQUEST + 1, [1; 4]), Err(Error::Busy));
        stop_all(&mut retirement);
        retirement.mark_disconnected(REQUEST, binding(), 0).unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 1, 7)
            .unwrap();
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        assert!(retirement.may_reclaim());
    }

    #[test]
    fn rejects_zero_identities_and_unaligned_root_without_platform_assumptions() {
        let original = binding();
        let mut bad = [original; 6];
        bad[0].space_id = 0;
        bad[1].space_generation = 0;
        bad[2].root_pa = 0;
        bad[3].root_pa += 1;
        bad[4].asid = 0;
        bad[5].asid_generation = 0;
        for candidate in bad {
            assert!(matches!(
                Retirement::<4>::new(candidate),
                Err(Error::Invalid)
            ));
        }
        let mut retirement = Retirement::<64>::new(original).unwrap();
        let mut targets = [0; 64];
        targets[63] = u64::MAX;
        retirement.begin(u64::MAX, targets).unwrap();
        retirement
            .record_stopped(u64::MAX, original, 63, u64::MAX)
            .unwrap();
        retirement.mark_disconnected(u64::MAX, original, 0).unwrap();
        retirement
            .ack_invalidated(u64::MAX, original, 63, u64::MAX)
            .unwrap();
        assert!(retirement.may_reclaim());
    }

    #[test]
    fn canonical_frame_mapping_and_pin_survive_missing_ack_and_failed_clear() {
        use crate::frame_meta_v0199::{
            COUNT, FrameMeta, Ledger, Owner, PAGE, POOL_BYTES, RAM_BYTES, Reference, TABLE_BYTES,
        };
        use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};

        // This is the existing full-RAM canonical ledger API, with a host
        // buffer representing one page. It is not native or hardware evidence.
        let region = |start, len, kind| MemoryRegion {
            start: PhysAddr(start),
            len,
            kind,
        };
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = Ledger::initialize(
            &mut rows,
            region(0, RAM_BYTES, RegionKind::Ram),
            [
                region(0, 64 * 1024 * 1024, RegionKind::Reserved),
                region(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
                region(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
                region(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            ],
            &[],
        )
        .unwrap();
        let before = ledger.inventory().unwrap();
        let owner = Owner {
            slot: 101,
            generation: 3,
        };
        let handle = ledger.reserve(owner).unwrap();
        let address = ledger.address(handle);
        let mut page = [0xa5u8; PAGE as usize];
        ledger
            .commit(handle, true, |pa| {
                assert_eq!(pa, address);
                page.fill(0);
                Ok(())
            })
            .unwrap();
        ledger
            .retain(handle, Reference::Mapping, |_| Ok(()))
            .unwrap();
        ledger.retain(handle, Reference::Pin, |_| Ok(())).unwrap();
        page.fill(0x5a);
        ledger.quarantine(handle).unwrap();
        let mut retirement = disconnected();
        retirement
            .ack_invalidated(REQUEST, binding(), 1, 7)
            .unwrap();
        for kind in [Reference::Mapping, Reference::Pin] {
            assert_eq!(
                ledger.release_ref(handle, kind, |_| retirement
                    .ensure_reclaim(REQUEST, binding())),
                Err(Error::Busy)
            );
        }
        let mut cleared = false;
        assert_eq!(
            ledger.reclaim(handle, |_| {
                cleared = true;
                Ok(())
            }),
            Err(Error::Busy)
        );
        assert!(!cleared);
        assert_eq!(page, [0x5a; PAGE as usize]);
        assert_eq!(
            ledger.inventory().unwrap().quarantined,
            before.quarantined + 1
        );
        retirement
            .ack_invalidated(REQUEST, binding(), 2, 9)
            .unwrap();
        for kind in [Reference::Mapping, Reference::Pin] {
            ledger
                .release_ref(handle, kind, |_| {
                    retirement.ensure_reclaim(REQUEST, binding())
                })
                .unwrap();
        }
        assert_eq!(
            ledger.reclaim(handle, |_| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(ledger.inventory().unwrap().free, before.free - 1);
        ledger
            .reclaim(handle, |pa| {
                retirement.ensure_reclaim(REQUEST, binding())?;
                assert_eq!(pa, address);
                page.fill(0);
                Ok(())
            })
            .unwrap();
        assert_eq!(page, [0; PAGE as usize]);
        assert_eq!(ledger.inventory().unwrap(), before);
        let successor = ledger.reserve(owner).unwrap();
        assert_eq!(ledger.address(successor), address);
        assert_eq!(successor.generation(), handle.generation() + 1);
        assert_eq!(
            ledger.retain(handle, Reference::Pin, |_| Ok(())),
            Err(Error::Stale)
        );
        assert_eq!(ledger.quarantine(handle), Err(Error::Stale));
        ledger.quarantine(successor).unwrap();
        ledger
            .reclaim(successor, |_| {
                page.fill(0);
                Ok(())
            })
            .unwrap();
        assert_eq!(ledger.inventory().unwrap(), before);
    }

    // --- WP-08 candidate full lifecycle (host bookkeeping only) ---

    use super::{CodeLifecycle, RetirementObligations};
    use crate::security::memory::transitions::{TransitionPage, TransitionRequest};

    fn obligations(
        mapping_refs: u16,
        pin_refs: u16,
        dma_inflight: u16,
        result_receipts: u16,
    ) -> RetirementObligations {
        RetirementObligations {
            mapping_refs,
            pin_refs,
            dma_inflight,
            result_receipts,
        }
    }

    fn lifecycle(obligations: RetirementObligations) -> CodeLifecycle<4> {
        CodeLifecycle::new(binding(), 3, 5, true, obligations).unwrap()
    }

    fn pub_request() -> TransitionRequest {
        TransitionRequest {
            address_space_id: 101,
            address_space_generation: 3,
            va: 0x1000,
            old_pte: 0x4000_0703,
            proposed_pte: 0x4000_0743,
        }
    }

    fn to_executable(
        lifecycle: &mut CodeLifecycle<4>,
        page: &mut TransitionPage,
        sequence: &mut u64,
    ) {
        lifecycle.seal(11).unwrap();
        lifecycle
            .begin_publish(page, 0, 7, sequence, pub_request(), REQUEST, TARGETS)
            .unwrap();
        lifecycle.revoke_write_aliases().unwrap();
        lifecycle.ack_published(REQUEST, 1, 7).unwrap();
        lifecycle.ack_published(REQUEST, 2, 9).unwrap();
        lifecycle.complete_publication(REQUEST, 5).unwrap();
    }

    fn retire_complete(lifecycle: &mut CodeLifecycle<4>) {
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        lifecycle.mark_disconnected(REQUEST, binding(), 0).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 2, 9).unwrap();
    }

    #[test]
    fn lifecycle_full_chain_writable_nx_to_retired() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(1, 1, 1, 1));
        assert_eq!(lifecycle.state(), CodeState::WritableNx);
        lifecycle.seal(11).unwrap();
        assert_eq!(lifecycle.state(), CodeState::WriteSealed);
        lifecycle
            .begin_publish(
                &mut page,
                0,
                7,
                &mut sequence,
                pub_request(),
                REQUEST,
                TARGETS,
            )
            .unwrap();
        assert_eq!(lifecycle.state(), CodeState::Publishing);
        lifecycle.revoke_write_aliases().unwrap();
        lifecycle.ack_published(REQUEST, 1, 7).unwrap();
        lifecycle.ack_published(REQUEST, 2, 9).unwrap();
        lifecycle.complete_publication(REQUEST, 5).unwrap();
        assert_eq!(lifecycle.state(), CodeState::Executable);
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        assert_eq!(lifecycle.state(), CodeState::Retiring);
        assert!(!lifecycle.retirement().permits_entry(binding()));
        lifecycle.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        lifecycle.mark_disconnected(REQUEST, binding(), 0).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 2, 9).unwrap();
        assert!(lifecycle.retirement().may_reclaim());
        assert!(!lifecycle.may_reclaim());
        lifecycle.complete_dma().unwrap();
        lifecycle.discharge_pin().unwrap();
        lifecycle.discharge_mapping_ref().unwrap();
        lifecycle.discharge_result_receipt().unwrap();
        assert!(lifecycle.may_reclaim());
        lifecycle.ensure_retired(REQUEST, binding()).unwrap();
        assert_eq!(lifecycle.state(), CodeState::Retired);
    }

    #[test]
    fn premature_reclaim_fails_before_retirement_proof() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(0, 0, 0, 0));
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        assert!(!lifecycle.may_reclaim());
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
    }

    #[test]
    fn premature_reclaim_fails_with_retained_obligation() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(1, 1, 1, 1));
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        retire_complete(&mut lifecycle);
        assert!(lifecycle.retirement().may_reclaim());
        assert!(!lifecycle.may_reclaim());
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        // A pin cannot be discharged while DMA is still in flight.
        assert_eq!(lifecycle.discharge_pin(), Err(Error::Busy));
        lifecycle.complete_dma().unwrap();
        lifecycle.discharge_pin().unwrap();
        lifecycle.discharge_mapping_ref().unwrap();
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        lifecycle.discharge_result_receipt().unwrap();
        lifecycle.ensure_retired(REQUEST, binding()).unwrap();
        assert_eq!(lifecycle.state(), CodeState::Retired);
    }

    #[test]
    fn missing_retirement_ack_blocks_reclaim_even_with_obligations_discharged() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(0, 0, 0, 0));
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        lifecycle.mark_disconnected(REQUEST, binding(), 0).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 1, 7).unwrap();
        assert!(!lifecycle.may_reclaim());
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        lifecycle.ack_invalidated(REQUEST, binding(), 2, 9).unwrap();
        lifecycle.ensure_retired(REQUEST, binding()).unwrap();
    }

    #[test]
    fn migration_and_rewrite_never_reset_cumulative_obligations() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(2, 3, 1, 4));
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        let before = lifecycle.obligations();
        // BR-26 migration re-ACK: only publication state resets.
        lifecycle.migrate(REQUEST, 5, [5, 0, 0, 7]).unwrap();
        assert_eq!(lifecycle.state(), CodeState::Publishing);
        assert_eq!(lifecycle.obligations(), before);
        assert_eq!(lifecycle.publication().acked_mask(), 0);
        lifecycle.ack_published(REQUEST, 0, 5).unwrap();
        lifecycle.ack_published(REQUEST, 3, 7).unwrap();
        lifecycle.complete_publication(REQUEST, 5).unwrap();
        // Controlled in-place rewrite also preserves cumulative obligations.
        lifecycle.begin_rewrite(true).unwrap();
        assert_eq!(lifecycle.state(), CodeState::WritableNx);
        assert_eq!(lifecycle.obligations(), before);
        assert!(!lifecycle.may_reclaim());
    }

    #[test]
    fn lifecycle_rejects_retire_before_executable_and_double_retire() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(0, 0, 0, 0));
        assert_eq!(lifecycle.begin_retire(REQUEST, TARGETS), Err(Error::Busy));
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        assert_eq!(lifecycle.begin_retire(REQUEST, TARGETS), Err(Error::Busy));
        // Publication-direction operations are closed once retirement begins.
        assert_eq!(lifecycle.seal(12), Err(Error::Busy));
        assert_eq!(lifecycle.begin_rewrite(true), Err(Error::Busy));
        assert_eq!(
            lifecycle.migrate(REQUEST, 5, [5, 0, 0, 0]),
            Err(Error::Busy)
        );
    }

    #[test]
    fn lifecycle_stale_binding_and_request_fail_closed() {
        let mut page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(0, 0, 0, 0));
        to_executable(&mut lifecycle, &mut page, &mut sequence);
        retire_complete(&mut lifecycle);
        let mut wrong = binding();
        wrong.asid_generation += 1;
        assert_eq!(
            lifecycle.record_stopped(REQUEST, wrong, 1, 7),
            Err(Error::Stale)
        );
        assert_eq!(
            lifecycle.ensure_retired(REQUEST + 1, binding()),
            Err(Error::Stale)
        );
        assert_eq!(lifecycle.ensure_retired(REQUEST, wrong), Err(Error::Stale));
        lifecycle.ensure_retired(REQUEST, binding()).unwrap();
    }

    #[test]
    fn lifecycle_reclaim_gate_bounds_canonical_frame_release() {
        use crate::frame_meta_v0199::{
            COUNT, FrameMeta, Ledger, Owner, PAGE, POOL_BYTES, RAM_BYTES, Reference, TABLE_BYTES,
        };
        use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};

        // The candidate gates the SAME canonical FrameMeta ledger; it introduces no
        // second physical accounting. Host buffer represents one page, not hardware.
        let region = |start, len, kind| MemoryRegion {
            start: PhysAddr(start),
            len,
            kind,
        };
        let mut rows = std::vec![FrameMeta::ZERO; COUNT];
        let mut ledger = Ledger::initialize(
            &mut rows,
            region(0, RAM_BYTES, RegionKind::Ram),
            [
                region(0, 64 * 1024 * 1024, RegionKind::Reserved),
                region(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
                region(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
                region(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            ],
            &[],
        )
        .unwrap();
        let before = ledger.inventory().unwrap();
        let owner = Owner {
            slot: 101,
            generation: 3,
        };
        let handle = ledger.reserve(owner).unwrap();
        let address = ledger.address(handle);
        let mut page = [0xa5u8; PAGE as usize];
        ledger
            .commit(handle, true, |pa| {
                assert_eq!(pa, address);
                page.fill(0);
                Ok(())
            })
            .unwrap();
        ledger
            .retain(handle, Reference::Mapping, |_| Ok(()))
            .unwrap();
        ledger.retain(handle, Reference::Pin, |_| Ok(())).unwrap();
        ledger.quarantine(handle).unwrap();

        let mut transition_page = TransitionPage::new();
        let mut sequence = 0;
        let mut lifecycle = lifecycle(obligations(1, 1, 0, 0));
        to_executable(&mut lifecycle, &mut transition_page, &mut sequence);
        lifecycle.begin_retire(REQUEST, TARGETS).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 1, 7).unwrap();
        lifecycle.record_stopped(REQUEST, binding(), 2, 9).unwrap();
        lifecycle.mark_disconnected(REQUEST, binding(), 0).unwrap();
        lifecycle.ack_invalidated(REQUEST, binding(), 1, 7).unwrap();
        // Missing final ACK: canonical release/reclaim stay closed.
        for kind in [Reference::Mapping, Reference::Pin] {
            assert_eq!(
                ledger.release_ref(handle, kind, |_| lifecycle
                    .ensure_retired(REQUEST, binding())),
                Err(Error::Busy)
            );
        }
        assert_eq!(ledger.reclaim(handle, |_| Ok(())), Err(Error::Busy));
        lifecycle.ack_invalidated(REQUEST, binding(), 2, 9).unwrap();
        // Retirement proof complete, but mapping/pin obligations still retained.
        assert_eq!(
            lifecycle.ensure_retired(REQUEST, binding()),
            Err(Error::Busy)
        );
        lifecycle.discharge_mapping_ref().unwrap();
        lifecycle.discharge_pin().unwrap();
        for kind in [Reference::Mapping, Reference::Pin] {
            ledger
                .release_ref(handle, kind, |_| {
                    lifecycle.ensure_retired(REQUEST, binding())
                })
                .unwrap();
        }
        ledger
            .reclaim(handle, |pa| {
                lifecycle.ensure_retired(REQUEST, binding())?;
                assert_eq!(pa, address);
                page.fill(0);
                Ok(())
            })
            .unwrap();
        assert_eq!(page, [0; PAGE as usize]);
        assert_eq!(ledger.inventory().unwrap(), before);
        assert_eq!(lifecycle.state(), CodeState::Retired);
    }
}
