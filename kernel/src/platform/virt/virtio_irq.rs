//! One retained hard-IRQ receipt per bound, level-triggered VirtIO-MMIO SPI.
//! Queue owners consume completions and clear the device level in thread context.
use super::Board;
use crate::machine::panic_stop::{CPU_CAPACITY, irq_cpu};
use crate::smp::{
    CPU_FACTS,
    cpu_inventory::{BootCpu, BootDevice},
};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use cyxia_driver_gicv2::{Gic, IrqAck};
use cyxia_driver_virtio::{Error, Platform, rng::BatchedRng};
use cyxia_kernel_core::security::device::{SPI_QUIET_RECOVERY_MS, SpiStormGate};
use cyxia_kernel_core::v0302::topology::{CpuRef, CpuTopology, Qualification, Requirements};

struct Line {
    irq: AtomicU32,
    armed: AtomicU32,
    handling: AtomicBool,
    delivered: AtomicU32,
    arrival: AtomicU64,
    arrived_ms: AtomicU64,
    target: AtomicU32,
}

static LINES: [Line; 32] = [const {
    Line {
        irq: AtomicU32::new(0),
        armed: AtomicU32::new(0),
        handling: AtomicBool::new(false),
        delivered: AtomicU32::new(0),
        arrival: AtomicU64::new(0),
        arrived_ms: AtomicU64::new(0),
        target: AtomicU32::new(u32::MAX),
    }
}; 32];

/// Unique boot-local admission owner. Each ID is the discovered MPIDR
/// affinity and the dense slot only addresses this boot's GIC target table.
pub(crate) struct SpiTopology {
    cpus: CpuTopology<CPU_CAPACITY>,
    refs: [Option<CpuRef>; CPU_CAPACITY],
    incarnations: [Option<BootCpu>; CPU_CAPACITY],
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
        CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        Ok(Self {
            cpus,
            refs,
            incarnations,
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
        self.cpus.epoch()
    }

    fn slot(&self, target: CpuRef) -> Result<usize, Error> {
        self.refs
            .iter()
            .position(|r| *r == Some(target))
            .ok_or(Error::Unsupported)
    }

    // First close every armed source on the retiring CPU. Outstanding
    // queue obligations and the old generation's retained receipt survive.
    fn mask_target(&self, gic: &Gic, cpu: CpuRef) -> Result<(), Error> {
        let slot = self.slot(cpu)? as u32;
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

    pub(crate) fn begin_drain(&mut self, gic: &Gic, target: CpuRef) -> Result<(), Error> {
        self.mask_target(gic, target)?;
        self.cpus
            .begin_drain(target)
            .map_err(|_| Error::Unsupported)
    }

    pub(crate) fn mark_suspect(&mut self, gic: &Gic, target: CpuRef) -> Result<(), Error> {
        self.mask_target(gic, target)?;
        self.cpus
            .mark_suspect(target)
            .map_err(|_| Error::Unsupported)
    }
}

pub(crate) struct DeviceIrq {
    line: &'static Line,
    binding: BootDevice,
    irq: u32,
    generation: u32,
    waiting: bool,
    mapping: usize,
    source: Option<(u32, u32)>,
    completed: u64,
    observed_ms: Option<u64>,
    quiet: Option<(u64, u64)>,
    target_mask: u8,
    storm: SpiStormGate<1>,
}

pub(crate) struct Arrival {
    pub generation: u32,
    pub cpu: usize,
    pub token: u32,
    pub monotonic_ms: u64,
}

impl DeviceIrq {
    // Only the owner of the claimed function constructs a route. Lines remain
    // reserved across driver exit/reset until a separate handoff proves stop.
    pub(super) fn claim(irq: u32, mapping: usize, gic: &Gic) -> Result<Self, Error> {
        let base = (mapping as u64)
            .checked_sub(crate::HIGH)
            .ok_or(Error::Address)?;
        let binding = CPU_FACTS
            .device(base)
            .filter(|d| d.irq == irq)
            .ok_or(Error::Device)?;
        gic.spi_target_mask(irq).map_err(|_| Error::Unsupported)?;
        if gic.enabled(irq) || gic.active(irq) {
            return Err(Error::Busy);
        }
        for line in &LINES {
            match line
                .irq
                .compare_exchange(0, irq, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Ok(Self {
                        line,
                        binding,
                        irq,
                        generation: 0,
                        waiting: false,
                        mapping,
                        source: None,
                        completed: 0,
                        observed_ms: None,
                        quiet: None,
                        target_mask: 0,
                        storm: SpiStormGate::new(),
                    });
                }
                Err(old) if old == irq => return Err(Error::Busy),
                Err(_) => continue,
            }
        }
        Err(Error::Exhausted)
    }

    pub(crate) fn storm_masked(&self) -> bool {
        self.storm.is_masked(self.irq as u16) == Ok(true)
    }

    fn observe(&mut self, owner: &BatchedRng) -> Result<(u32, u32), Error> {
        let (device, queue, completed) = owner.irq_progress(self.mapping)?;
        if self.source.is_some_and(|old| old != (device, queue)) || completed < self.completed {
            return Err(Error::Queue);
        }
        if let Some(at) = self.observed_ms.take() {
            let progress = completed > self.completed;
            self.completed = completed;
            self.storm
                .observe_registered_spi(self.irq as u16, at, progress)
                .map_err(|_| Error::Busy)?;
        }
        self.completed = completed;
        Ok((device, queue))
    }

    /// Recover only this sealed route and this live queue after the source
    /// level is clear. Any new work or asserted level restarts the quiet wait.
    /// Hardware stays masked until a separate fully revalidated arm.
    pub(crate) fn recover(
        &mut self,
        gic: &Gic,
        owner: &BatchedRng,
        generation: u32,
    ) -> Result<(), Error> {
        let (device, queue, completed) = owner.irq_progress(self.mapping)?;
        if Some((device, queue)) != self.source || self.generation != generation {
            return Err(Error::Queue);
        }
        if !self.storm_masked()
            || gic.enabled(self.irq)
            || gic.active(self.irq)
            || gic.spi_target_mask(self.irq) != Ok(self.target_mask)
        {
            return Err(Error::Busy);
        }
        let now = Board.now_ms();
        // IRQStatus on a live modern VirtIO-MMIO binding is read-only.
        if unsafe { core::ptr::read_volatile((self.mapping + 0x60) as *const u32) } != 0 {
            self.quiet = None;
            return Err(Error::Busy);
        }
        let (start, previous) = *self.quiet.get_or_insert((now, completed));
        if previous != completed {
            self.quiet = Some((now, completed));
            return Err(Error::Busy);
        }
        if now
            .checked_sub(start)
            .is_none_or(|ms| ms < SPI_QUIET_RECOVERY_MS)
        {
            return Err(Error::Busy);
        }
        self.storm
            .try_recover(
                self.irq as u16,
                now,
                u64::from(device),
                u64::from(queue),
                u64::from(generation),
            )
            .map_err(|_| Error::Busy)?;
        self.quiet = None;
        self.completed = completed;
        Ok(())
    }

    /// The sole mutable route owner supplies its current topology snapshot.
    /// The board additionally intersects it with actual online registrations.
    /// A previous arm's receipt must be consumed before committing the next.
    pub(crate) fn arm(
        &mut self,
        gic: &Gic,
        topology: &SpiTopology,
        target_cpu: CpuRef,
        epoch: NonZeroU64,
        owner: &BatchedRng,
    ) -> Result<u8, Error> {
        if self.waiting
            || self.line.handling.load(Ordering::Acquire)
            || self.line.armed.load(Ordering::Acquire) != 0
            || self.line.delivered.load(Ordering::Acquire) != 0
        {
            return Err(Error::Busy);
        }
        if epoch != topology.epoch()
            || !topology.cpus.permits(
                target_cpu,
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
        let slot = topology.slot(target_cpu)?;
        let incarnation = topology.incarnations[slot].ok_or(Error::Unsupported)?;
        if self.binding.topology != incarnation.topology
            || irq_cpu(slot) != Some(target_cpu.id())
            || CPU_FACTS.irq(slot, target_cpu.id()) != Some(incarnation)
        {
            return Err(Error::Unsupported);
        }
        let (device, queue) = self.observe(owner)?;
        if self.storm_masked() {
            return Err(Error::Busy);
        }
        let previous = self.generation;
        let target = if self.line.target.load(Ordering::Acquire) == slot as u32 {
            if cyxia_arch_aarch64::cpu::exception_admission_closed()
                || gic.enabled(self.irq)
                || gic.active(self.irq)
                || gic.spi_target_mask(self.irq) != Ok(self.target_mask)
            {
                return Err(Error::Busy);
            }
            self.target_mask
        } else {
            let next = previous.checked_add(1).ok_or(Error::Exhausted)?;
            let hardware =
                crate::machine::panic_stop::route_device_spi(gic, self.irq, slot, 1 << slot, 0)
                    .map_err(|e| match e {
                        cyxia_contracts::PlatformError::Again => Error::Busy,
                        _ => Error::Unsupported,
                    })?;
            if previous == 0 {
                self.storm
                    .register(
                        self.irq as u16,
                        u64::from(device),
                        u64::from(queue),
                        u64::from(next),
                    )
                    .map_err(|_| Error::Queue)?;
                self.source = Some((device, queue));
            } else {
                self.storm
                    .advance_route(
                        self.irq as u16,
                        u64::from(device),
                        u64::from(queue),
                        u64::from(previous),
                        u64::from(next),
                    )
                    .map_err(|_| Error::Queue)?;
            }
            self.generation = next;
            self.target_mask = hardware;
            hardware
        };
        self.waiting = true;
        self.line.target.store(slot as u32, Ordering::Release);
        self.line.armed.store(self.generation, Ordering::Release);
        // The route write and readback already validated this SPI.
        gic.unmask(self.irq).map_err(|_| Error::Device)?;
        Ok(target)
    }

    pub(crate) fn take(&mut self) -> Option<Arrival> {
        let generation = self.line.delivered.swap(0, Ordering::AcqRel);
        if generation == 0 {
            return None;
        }
        self.waiting = false;
        let monotonic_ms = self.line.arrived_ms.load(Ordering::Relaxed);
        self.observed_ms = Some(monotonic_ms);
        let arrival = self.line.arrival.load(Ordering::Relaxed);
        Some(Arrival {
            generation,
            cpu: (arrival >> 32) as usize,
            token: arrival as u32,
            monotonic_ms,
        })
    }
}

/// A bounded scan over the board's DTB function capacity. No allocation,
/// queue polling or device-register access on the interrupted CPU.
pub(crate) fn handle(gic: &Gic, cpu: usize, ack: IrqAck) -> bool {
    let IrqAck::Active { token, id } = ack else {
        return false;
    };
    if id < 32 {
        return false;
    }
    let Some(line) = LINES
        .iter()
        .find(|line| line.irq.load(Ordering::Acquire) == id)
    else {
        return false;
    };
    line.handling.store(true, Ordering::Release);
    let generation = line.armed.swap(0, Ordering::AcqRel);
    if gic.end_masked_spi(ack).is_err() {
        crate::smp::fatal(0x5111);
    }
    if generation != 0 {
        line.arrived_ms.store(Board.now_ms(), Ordering::Relaxed);
        line.arrival
            .store(((cpu as u64) << 32) | u64::from(token), Ordering::Relaxed);
        line.delivered.store(generation, Ordering::Release);
    }
    line.handling.store(false, Ordering::Release);
    true
}
