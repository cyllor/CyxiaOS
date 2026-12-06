//! Two real entropy completion waves, first on the boot CPU and then on a
//! registered remote CPU. The hard handler masks the SPI and retains its IAR.
use crate::virtio_platform::{
    Board,
    irq::{DeviceIrq, SpiTopology},
};
use core::num::NonZeroU64;
use cyxia_arch_aarch64::timer;
use cyxia_contracts::VirtioMmioResource;
#[cfg(feature = "v0302-cdcf-irq-storm-selftest")]
use cyxia_driver_virtio::Platform;
use cyxia_driver_virtio::{Error, rng::BatchedRng};
use cyxia_kernel_core::v0302::topology::CpuRef;

fn completed(
    route: &mut DeviceIrq,
    resource: VirtioMmioResource,
    cpu: usize,
    generation: u32,
) -> Result<u64, Error> {
    let deadline = timer::ticks().saturating_add(timer::frequency());
    for _ in 0..(1 << 24) {
        if let Some(arrival) = route.take() {
            let gic = crate::smp::gic();
            // This register belongs to the same claimed, range-checked RNG.
            // The queue owner clears it later, after acquiring used DMA.
            let isr = unsafe {
                core::ptr::read_volatile((crate::HIGH + resource.base.0 + 0x60) as *const u32)
            };
            if arrival.cpu != cpu
                || arrival.generation != generation
                || arrival.token & 1023 != resource.irq
                || isr & 1 == 0
                || gic.enabled(resource.irq)
                || gic.active(resource.irq)
            {
                return Err(Error::Response);
            }
            crate::smp::report(
                "CDCF_SPI_ACK",
                u64::from(resource.irq),
                cpu as u64,
                u64::from(generation),
            );
            return Ok(arrival.monotonic_ms);
        }
        if timer::ticks() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}

pub(super) fn exercise(
    rng: &mut BatchedRng,
    mut route: DeviceIrq,
    resource: VirtioMmioResource,
) -> Result<(), Error> {
    let gic = crate::smp::gic();
    let mut topology = SpiTopology::from_boot()?;
    let boot = topology.cpu(0)?;
    let peer = topology.cpu(1)?;
    let unhealthy = topology.cpu(2)?;
    let initial_epoch = topology.epoch();
    let first = route.arm(gic, &topology, boot, initial_epoch, rng)?;
    crate::smp::report(
        "CDCF_SPI_ROUTE",
        resource.base.0,
        u64::from(resource.irq),
        u64::from(first),
    );
    // The resident boot CPU has a registered exception stack and GICC_IAR.
    unsafe { timer::enable_irqs() };
    rng.set_completion_interrupts(true, &Board);
    rng.prefetch(&Board)?;
    let _first_ms = completed(&mut route, resource, 0, 1)?;
    #[cfg(feature = "v0302-cdcf-irq-storm-selftest")]
    storm(&mut route, &topology, boot, rng, resource, _first_ms)?;
    // The last consumer publishes a successor wave. Retain the last half
    // buffer while verifying the hardware route with neither wave in flight.
    rng.set_completion_interrupts(false, &Board);
    let mut sample = [0; 256];
    for _ in 1..rng.capacity() {
        rng.fill(&mut sample, &Board)?;
    }
    rng.fill(&mut sample[..128], &Board)?;
    if rng.notify_stats().completed != rng.capacity() as u64 {
        return Err(Error::Response);
    }
    #[cfg(feature = "v0302-cdcf-irq-storm-selftest")]
    recover(&mut route, rng)?;
    topology.begin_drain(gic, boot)?;
    topology.mark_suspect(gic, unhealthy)?;
    let current = topology.epoch();
    let absent = CpuRef::new(u64::MAX, NonZeroU64::MIN);
    let stale = CpuRef::new(
        peer.id(),
        peer.generation().checked_add(1).ok_or(Error::Device)?,
    );
    for (target, epoch) in [
        (boot, current),
        (unhealthy, current),
        (absent, current),
        (stale, current),
        (peer, initial_epoch),
    ] {
        if !matches!(
            route.arm(gic, &topology, target, epoch, rng),
            Err(Error::Unsupported)
        ) || gic.spi_target_mask(resource.irq) != Ok(first)
            || gic.enabled(resource.irq)
        {
            return Err(Error::Response);
        }
    }
    if gic.route_masked_spi_target(27, first).is_ok()
        || gic.route_masked_spi_target(15, first).is_ok()
    {
        return Err(Error::Response);
    }
    let second = route.arm(gic, &topology, peer, current, rng)?;
    if second == first {
        return Err(Error::Response);
    }
    crate::smp::report(
        "CDCF_SPI_ROUTE",
        resource.base.0,
        u64::from(resource.irq),
        u64::from(second),
    );
    rng.set_completion_interrupts(true, &Board);
    rng.fill(&mut sample[..128], &Board)?;
    completed(&mut route, resource, 1, 2)?;
    rng.set_completion_interrupts(false, &Board);
    for _ in 0..rng.capacity() {
        rng.fill(&mut sample, &Board)?;
    }
    if rng.notify_stats().completed <= rng.capacity() as u64 {
        return Err(Error::Response);
    }
    crate::machine::log(
        b"CDCF_SPI draining=denied unhealthy=denied unregistered=denied stale=denied fixed=denied\n",
    );
    Ok(())
}

/// Leave the real entropy device's first completion asserted. Re-enabling
/// that same GIC level gives real IARs without any software pend or extra
/// device command. Only the bounded diagnostic defers queue reconciliation.
#[cfg(feature = "v0302-cdcf-irq-storm-selftest")]
fn storm(
    route: &mut DeviceIrq,
    topology: &SpiTopology,
    boot: CpuRef,
    rng: &BatchedRng,
    resource: VirtioMmioResource,
    first_ms: u64,
) -> Result<(), Error> {
    let gic = crate::smp::gic();
    let deadline = Board.now_ms().saturating_add(1000);
    let (mut first, mut last, mut in_window) = (first_ms, first_ms, 1u64);
    for n in 1..=16384 {
        match route.arm(gic, topology, boot, topology.epoch(), rng) {
            Err(Error::Busy) if route.storm_masked() => {
                if in_window != 1000
                    || gic.enabled(resource.irq)
                    || route.recover(gic, rng, 1) != Err(Error::Busy)
                {
                    return Err(Error::Response);
                }
                crate::smp::report("CDCF_SPI_STORM", u64::from(resource.irq), n, 1);
                crate::smp::report("CDCF_SPI_WINDOW", first, last, in_window);
                return Ok(());
            }
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        loop {
            if let Some(a) = route.take() {
                if a.cpu != 0 || a.generation != 1 || a.token & 1023 != resource.irq {
                    return Err(Error::Response);
                }
                last = a.monotonic_ms;
                if last / 100 != first / 100 {
                    first = last;
                    in_window = 0;
                }
                in_window += 1;
                break;
            }
            if Board.now_ms() >= deadline {
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
        if Board.now_ms() >= deadline {
            return Err(Error::Timeout);
        }
    }
    Err(Error::Timeout)
}

#[cfg(feature = "v0302-cdcf-irq-storm-selftest")]
fn recover(route: &mut DeviceIrq, rng: &BatchedRng) -> Result<(), Error> {
    let gic = crate::smp::gic();
    let start = Board.now_ms();
    if route.recover(gic, rng, 2) != Err(Error::Queue)
        || route.recover(gic, rng, 1) != Err(Error::Busy)
    {
        return Err(Error::Response);
    }
    loop {
        let elapsed = Board.now_ms().saturating_sub(start);
        if elapsed > 1500 {
            return Err(Error::Timeout);
        }
        if elapsed >= 1000 {
            if route.recover(gic, rng, 1).is_ok() {
                crate::smp::report("CDCF_SPI_QUIET", elapsed, 1, 1);
                return Ok(());
            }
        }
        core::hint::spin_loop();
    }
}
