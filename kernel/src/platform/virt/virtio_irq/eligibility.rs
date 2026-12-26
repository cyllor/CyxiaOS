//! SPI admission narrows the permanent boot inventory for this GIC owner.
//! No routing transition changes signed execution eligibility or proves DMA stop.
#![forbid(unsafe_code)]

use super::{
    AtomicBool, BootCpu, BootDevice, CPU_CAPACITY, CPU_FACTS, CpuRef, Error, Gic, LINES,
    NonZeroU64, Ordering, irq_cpu,
};
use crate::smp::cpu_inventory::VIRT;
use cyxia_kernel_core::{
    security::hal_capability_v040::{
        AdmissionState, Affinity, CpuId, CpuRecord, EligibilityQuery, FeatureSet,
        HAL_CAPABILITY_MODEL_VERSION, HalError, HealthState, TopologyPublisher, TopologyView,
    },
    v0302::topology::{CpuState, CpuTopology, Qualification, Requirements},
};

fn readback<'a>(
    cpus: &CpuTopology<CPU_CAPACITY>,
    refs: &[Option<CpuRef>; CPU_CAPACITY],
    incarnations: &[Option<BootCpu>; CPU_CAPACITY],
    epoch: u64,
    records: &'a mut [CpuRecord; CPU_CAPACITY],
) -> Result<TopologyView<'a>, HalError> {
    let mut count = 0;
    for (slot, reference) in refs.iter().enumerate() {
        let Some(reference) = *reference else {
            continue;
        };
        if irq_cpu(slot) != Some(reference.id()) {
            return Err(HalError::StaleGeneration);
        }
        let expected = incarnations[slot].ok_or(HalError::StaleGeneration)?;
        let mut row = CPU_FACTS
            .irq_record(slot, reference.id(), expected)
            .ok_or(HalError::StaleGeneration)?;
        let current = cpus.cpu(reference).ok_or(HalError::StaleGeneration)?;
        row.health = match current.state {
            CpuState::Online => HealthState::Healthy,
            CpuState::Draining => HealthState::Draining,
            CpuState::Suspect => HealthState::Suspect,
            _ => return Err(HalError::StaleGeneration),
        };
        if current.state != CpuState::Online {
            row.admission = AdmissionState::NotAdmitted;
        }
        records[count] = row;
        count += 1;
    }
    TopologyView::new(HAL_CAPABILITY_MODEL_VERSION, VIRT, epoch, &records[..count])
}

/// Unique boot-local admission owner. Each ID is the discovered MPIDR
/// affinity and the dense slot only addresses this boot's GIC target table.
pub(crate) struct SpiTopology {
    cpus: CpuTopology<CPU_CAPACITY>,
    refs: [Option<CpuRef>; CPU_CAPACITY],
    incarnations: [Option<BootCpu>; CPU_CAPACITY],
    publisher: TopologyPublisher,
    // A failed hardware operation may have closed only some lines. Only
    // that same withdrawal can retry until all lines have been read back.
    pending: Option<(CpuRef, CpuState)>,
}
impl SpiTopology {
    pub(crate) fn from_boot() -> Result<Self, Error> {
        static CLAIMED: AtomicBool = AtomicBool::new(false);
        let mut cpus = CpuTopology::new(0, NonZeroU64::MIN);
        let mut refs = [None; CPU_CAPACITY];
        let mut incarnations = [None; CPU_CAPACITY];
        for (slot, reference) in refs.iter_mut().enumerate() {
            let Some(id) = irq_cpu(slot) else { continue };
            incarnations[slot] = Some(CPU_FACTS.irq(slot, id).ok_or(Error::Device)?);
            let cpu = cpus.discover(id, 0).map_err(|_| Error::Device)?;
            // irq_cpu requires this CPU's verified kernel entry, exception
            // slot and banked GIC registration, published by SMP bring-up.
            cpus.qualify(Qualification {
                cpu,
                protection_verified: true,
                clock_verified: true,
                resources_reserved: true,
                code_ack: NonZeroU64::MIN,
            })
            .map_err(|_| Error::Device)?;
            *reference = Some(cpu);
        }
        if refs.iter().all(Option::is_none) {
            return Err(Error::Unsupported);
        }
        let mut records = [CpuRecord::UNOBSERVED; CPU_CAPACITY];
        let initial = readback(
            &cpus,
            &refs,
            &incarnations,
            cpus.epoch().get(),
            &mut records,
        )
        .map_err(|_| Error::Device)?;
        let publisher = TopologyPublisher::bootstrap(&initial);
        CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        Ok(Self {
            cpus,
            refs,
            incarnations,
            publisher,
            pending: None,
        })
    }

    pub(crate) fn cpu(&self, slot: usize) -> Result<CpuRef, Error> {
        self.refs
            .get(slot)
            .copied()
            .flatten()
            .ok_or(Error::Unsupported)
    }

    pub(crate) fn epoch(&self) -> NonZeroU64 {
        NonZeroU64::new(self.publisher.current_generation()).expect("verified SPI topology")
    }

    fn slot(&self, target: CpuRef) -> Result<usize, Error> {
        self.refs
            .iter()
            .position(|r| *r == Some(target))
            .ok_or(Error::Unsupported)
    }

    // First close every armed source on the retiring CPU. Outstanding
    // queue obligations and the old generation's retained receipt survive.
    fn mask_target(gic: &Gic, slot: usize) -> Result<(), Error> {
        let slot = slot as u32;
        for line in &LINES {
            if line.target.load(Ordering::Acquire) == slot {
                let id = line.irq.load(Ordering::Acquire);
                gic.mask(id).map_err(|_| Error::Device)?;
                if gic.enabled(id) {
                    return Err(Error::Busy);
                }
            }
        }
        Ok(())
    }

    pub(super) fn admit(
        &self,
        binding: BootDevice,
        target: CpuRef,
        epoch: NonZeroU64,
    ) -> Result<usize, Error> {
        if epoch != self.epoch()
            || cyxia_arch_aarch64::cpu::exception_admission_closed()
            || !self.cpus.permits(
                target,
                Requirements {
                    features: 0,
                    code_generation: NonZeroU64::MIN,
                    affinity: None,
                    partition: None,
                },
            )
        {
            return Err(Error::Unsupported);
        }
        let slot = self.slot(target)?;
        let boot = self.incarnations[slot].ok_or(Error::Unsupported)?;
        if binding.topology != boot.topology
            || irq_cpu(slot) != Some(target.id())
            || CPU_FACTS.irq(slot, target.id()) != Some(boot)
        {
            return Err(Error::Unsupported);
        }
        let dense = CpuId::new(slot as u32);
        let candidates = self
            .publisher
            .eligibility(
                &self.publisher.observed_view(),
                &EligibilityQuery {
                    expected_generation: epoch.get(),
                    required_features: FeatureSet::SCALAR,
                    affinity: Affinity::Only(&[dense]),
                },
            )
            .map_err(|_| Error::Unsupported)?;
        match candidates.candidates() {
            [cpu] if cpu.cpu == dense && cpu.generation == boot.generation => Ok(slot),
            _ => Err(Error::Unsupported),
        }
    }

    fn withdraw(&mut self, gic: &Gic, target: CpuRef, next: CpuState) -> Result<(), Error> {
        let slot = self.slot(target)?;
        let boot = self.incarnations[slot].ok_or(Error::Unsupported)?;
        if self.pending.is_some_and(|held| held != (target, next)) {
            return Err(Error::Busy);
        }
        let prior = self.cpus.cpu(target).ok_or(Error::Unsupported)?.state;
        let health = match (prior, next) {
            (CpuState::Online, CpuState::Draining) => HealthState::Draining,
            (CpuState::Online | CpuState::Draining, CpuState::Suspect) => HealthState::Suspect,
            (CpuState::Draining, CpuState::Draining) if self.pending.is_some() => {
                HealthState::Draining
            }
            (CpuState::Suspect, CpuState::Suspect) if self.pending.is_some() => {
                HealthState::Suspect
            }
            _ => return Err(Error::Unsupported),
        };
        let generation = self
            .publisher
            .attempted_generation()
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let accepted = self.publisher.observed_view();
        let mut old_records = [CpuRecord::UNOBSERVED; CPU_CAPACITY];
        let n = accepted.cpus().len();
        old_records[..n].copy_from_slice(accepted.cpus());
        let old = TopologyView::new(
            accepted.version(),
            VIRT,
            accepted.generation(),
            &old_records[..n],
        )
        .map_err(|_| Error::Device)?;
        let mut proposed = old_records;
        let dense = CpuId::new(slot as u32);
        let row = proposed[..n]
            .iter_mut()
            .find(|row| row.cpu == dense && row.generation == boot.generation)
            .ok_or(Error::Device)?;
        row.health = health;
        row.admission = AdmissionState::NotAdmitted;
        let proposal = TopologyView::new(old.version(), VIRT, generation, &proposed[..n])
            .map_err(|_| Error::Device)?;
        let mut observed = [CpuRecord::UNOBSERVED; CPU_CAPACITY];
        let mut error = Error::Device;
        let result = self.publisher.with_readers::<1, _>(|session| {
            // First attempt retains the old target through the hardware
            // update. Recovery can only mask the held target, never use a
            // stale observation as authority for another route.
            let reader = if self.pending.is_none() {
                Some(session.pin(&old)?)
            } else {
                None
            };
            session.replace(old.generation(), &proposal, || {
                if let Some(reader) = &reader {
                    let original = reader.view().cpu(dense).ok_or(HalError::StaleGeneration)?;
                    if original.generation != boot.generation {
                        return Err(HalError::StaleGeneration);
                    }
                }
                Self::mask_target(gic, slot).map_err(|fault| {
                    error = fault;
                    HalError::StaleGeneration
                })?;
                // The lifecycle owner may already have withdrawn this CPU
                // before a failed peer readback. Recheck without repeating it.
                if prior != next {
                    match next {
                        CpuState::Draining => self.cpus.begin_drain(target),
                        CpuState::Suspect => self.cpus.mark_suspect(target),
                        _ => unreachable!(),
                    }
                    .map_err(|_| HalError::StaleGeneration)?;
                }
                readback(
                    &self.cpus,
                    &self.refs,
                    &self.incarnations,
                    generation,
                    &mut observed,
                )
            })
        });
        if result.is_err() {
            if self.publisher.attempted_generation() != self.publisher.current_generation() {
                self.pending = Some((target, next));
            }
            return Err(error);
        }
        self.pending = None;
        Ok(())
    }

    pub(crate) fn begin_drain(&mut self, gic: &Gic, target: CpuRef) -> Result<(), Error> {
        self.withdraw(gic, target, CpuState::Draining)
    }

    pub(crate) fn mark_suspect(&mut self, gic: &Gic, target: CpuRef) -> Result<(), Error> {
        self.withdraw(gic, target, CpuState::Suspect)
    }
}
