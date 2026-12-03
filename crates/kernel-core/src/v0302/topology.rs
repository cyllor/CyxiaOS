//! In-memory CPU eligibility and lifecycle for the V0.30.2 candidate.
//! The platform supplies qualification and retirement evidence from its
//! protected mechanisms. This module does not discover or stop hardware.

use super::recovery::CpuRetirement;
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuRef {
    id: u64,
    generation: NonZeroU64,
}

impl CpuRef {
    pub const fn new(id: u64, generation: NonZeroU64) -> Self {
        Self { id, generation }
    }

    pub const fn id(self) -> u64 {
        self.id
    }

    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuState {
    Verifying,
    Online,
    Draining,
    Suspect,
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub reference: CpuRef,
    pub state: CpuState,
    pub features: u64,
    /// Generation of executable code whose synchronization this CPU confirmed.
    pub code_ack: Option<NonZeroU64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qualification {
    pub cpu: CpuRef,
    pub protection_verified: bool,
    pub clock_verified: bool,
    pub resources_reserved: bool,
    pub code_ack: NonZeroU64,
}

#[derive(Clone, Copy, Debug)]
pub struct Requirements<'a> {
    pub features: u64,
    pub code_generation: NonZeroU64,
    pub affinity: Option<&'a [CpuRef]>,
    pub partition: Option<&'a [CpuRef]>,
}

impl Requirements<'_> {
    fn within_bound(self, capacity: usize) -> bool {
        self.affinity.is_none_or(|set| set.len() <= capacity)
            && self.partition.is_none_or(|set| set.len() <= capacity)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Stale,
    Capacity,
    Duplicate,
    Transition,
    Evidence,
    Exhausted,
}

/// The scheduler's protected owner serializes changes and dispatch decisions.
/// Slot storage scales with the declared implementation bound, not the ID.
pub struct CpuTopology<const N: usize> {
    cpus: [Option<Cpu>; N],
    generation_cursor: u64,
    epoch: NonZeroU64,
}

impl<const N: usize> CpuTopology<N> {
    /// The caller supplies the previous generation high-water mark for the
    /// lifetime in which references can coexist, including across a restart.
    pub const fn new(generation_cursor: u64, topology_epoch: NonZeroU64) -> Self {
        Self {
            cpus: [None; N],
            generation_cursor,
            epoch: topology_epoch,
        }
    }

    pub const fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    pub const fn generation_cursor(&self) -> u64 {
        self.generation_cursor
    }

    fn slot(&self, reference: CpuRef) -> Result<usize, Error> {
        self.cpus
            .iter()
            .position(|entry| entry.is_some_and(|cpu| cpu.reference == reference))
            .ok_or(Error::Stale)
    }

    pub fn cpu(&self, reference: CpuRef) -> Option<Cpu> {
        self.cpus[self.slot(reference).ok()?]
    }

    fn next_epoch(&self) -> Result<NonZeroU64, Error> {
        self.epoch.checked_add(1).ok_or(Error::Exhausted)
    }

    pub fn discover(&mut self, id: u64, features: u64) -> Result<CpuRef, Error> {
        if self.cpus.iter().flatten().any(|cpu| cpu.reference.id == id) {
            return Err(Error::Duplicate);
        }
        let slot = self
            .cpus
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let epoch = self.next_epoch()?;
        let generation = self
            .generation_cursor
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let reference = CpuRef::new(id, generation);
        self.cpus[slot] = Some(Cpu {
            reference,
            state: CpuState::Verifying,
            features,
            code_ack: None,
        });
        self.generation_cursor = generation.get();
        self.epoch = epoch;
        Ok(reference)
    }

    pub fn qualify(&mut self, evidence: Qualification) -> Result<(), Error> {
        let slot = self.slot(evidence.cpu)?;
        if self.cpus[slot].unwrap().state != CpuState::Verifying {
            return Err(Error::Transition);
        }
        if !evidence.protection_verified || !evidence.clock_verified || !evidence.resources_reserved
        {
            return Err(Error::Evidence);
        }
        let epoch = self.next_epoch()?;
        let cpu = self.cpus[slot].as_mut().unwrap();
        cpu.state = CpuState::Online;
        cpu.code_ack = Some(evidence.code_ack);
        self.epoch = epoch;
        Ok(())
    }

    pub fn acknowledge_code(
        &mut self,
        reference: CpuRef,
        generation: NonZeroU64,
    ) -> Result<(), Error> {
        let slot = self.slot(reference)?;
        let cpu = self.cpus[slot].unwrap();
        if cpu.state != CpuState::Online {
            return Err(Error::Transition);
        }
        if let Some(previous) = cpu.code_ack {
            if generation == previous {
                return Ok(());
            }
            if generation < previous {
                return Err(Error::Stale);
            }
        }
        let epoch = self.next_epoch()?;
        self.cpus[slot].as_mut().unwrap().code_ack = Some(generation);
        self.epoch = epoch;
        Ok(())
    }

    pub fn begin_drain(&mut self, reference: CpuRef) -> Result<(), Error> {
        self.transition(reference, &[CpuState::Online], CpuState::Draining)
    }

    pub fn mark_suspect(&mut self, reference: CpuRef) -> Result<(), Error> {
        self.transition(
            reference,
            &[CpuState::Verifying, CpuState::Online, CpuState::Draining],
            CpuState::Suspect,
        )
    }

    pub fn quarantine(&mut self, reference: CpuRef) -> Result<(), Error> {
        self.transition(reference, &[CpuState::Suspect], CpuState::Quarantined)
    }

    fn transition(
        &mut self,
        reference: CpuRef,
        from: &[CpuState],
        to: CpuState,
    ) -> Result<(), Error> {
        let slot = self.slot(reference)?;
        if !from.contains(&self.cpus[slot].unwrap().state) {
            return Err(Error::Transition);
        }
        let epoch = self.next_epoch()?;
        self.cpus[slot].as_mut().unwrap().state = to;
        self.epoch = epoch;
        Ok(())
    }

    pub fn retire(
        &mut self,
        evidence: &CpuRetirement,
        timers_and_irqs_drained: bool,
    ) -> Result<(), Error> {
        let slot = self.slot(evidence.cpu())?;
        if !matches!(
            self.cpus[slot].unwrap().state,
            CpuState::Draining | CpuState::Quarantined
        ) {
            return Err(Error::Transition);
        }
        if !timers_and_irqs_drained {
            return Err(Error::Evidence);
        }
        let epoch = self.next_epoch()?;
        self.cpus[slot] = None;
        self.epoch = epoch;
        Ok(())
    }

    pub fn permits(&self, reference: CpuRef, requirements: Requirements<'_>) -> bool {
        self.epoch != NonZeroU64::MAX
            && requirements.within_bound(N)
            && self
                .cpu(reference)
                .is_some_and(|cpu| cpu.permits(requirements))
    }

    pub fn eligible<'a>(
        &'a self,
        requirements: Requirements<'a>,
    ) -> impl Iterator<Item = CpuRef> + 'a {
        let can_dispatch = self.epoch != NonZeroU64::MAX && requirements.within_bound(N);
        self.cpus
            .iter()
            .flatten()
            // The final epoch closes placement because a future revocation
            // could no longer publish a distinct topology version.
            .filter(move |cpu| can_dispatch && cpu.permits(requirements))
            .map(|cpu| cpu.reference)
    }
}

impl Cpu {
    fn permits(self, requirements: Requirements<'_>) -> bool {
        self.state == CpuState::Online
            && self.features & requirements.features == requirements.features
            && self.code_ack == Some(requirements.code_generation)
            && requirements
                .affinity
                .is_none_or(|set| set.contains(&self.reference))
            && requirements
                .partition
                .is_none_or(|set| set.contains(&self.reference))
    }
}
