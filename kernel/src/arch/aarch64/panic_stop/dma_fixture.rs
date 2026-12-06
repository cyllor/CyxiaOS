//! Native terminal-stop fixture for the three supported VirtIO-MMIO devices.
//! The scratch disk receives only a read, and all backing remains pinned.
use crate::virtio_platform::{Board, find_transport};
#[cfg(feature = "v0302-cdcf-bench-selftest")]
#[path = "rng_benchmark.rs"]
mod benchmark;
use core::ptr::addr_of_mut;
use cyxia_contracts::BootInfo;
use cyxia_contracts::virtio::NativeDevice;
use cyxia_driver_virtio::{
    Error,
    block::{BatchedBlock, Operation, SECTOR_BYTES},
    net::BatchedNet,
    queue::BatchMemory,
    rng::BatchedRng,
};
#[cfg(all(
    feature = "v0302-cdcf-ring-selftest",
    feature = "v0302-cdcf-port-rng-selftest"
))]
compile_error!("select one CDCF entropy diagnostic driver per physical function");

#[unsafe(link_section = ".bss.sec_n.dma")]
static mut BLOCK: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut RX: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut TX: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut RNG: BatchMemory = BatchMemory::zeroed();

#[cfg(feature = "v0302-cdcf-irq-selftest")]
#[path = "irq_fixture.rs"]
mod irq_fixture;
#[cfg(all(
    feature = "v0302-cdcf-irq-selftest",
    any(
        feature = "v0302-cdcf-ring-selftest",
        feature = "v0302-cdcf-port-rng-selftest"
    )
))]
compile_error!("the CDCF device IRQ fixture uses a dedicated native entropy function");

pub(super) fn stage(info: &BootInfo) -> Result<(), Error> {
    #[cfg(feature = "v0302-cdcf-native-selftest")]
    {
        use cyxia_contracts::virtio::{Deployment, DriverDomain, DriverSource};
        // The same real function must still be available to the registered
        // native owner after both unapproved protection domains are rejected.
        for domain in [DriverDomain::IsolatedEl0, DriverDomain::DirectIsolated] {
            let candidate = crate::virtio_platform::find_mmio(info, NativeDevice::Entropy)?
                .ok_or(Error::Device)?;
            let deployment = Deployment {
                source: DriverSource::Native,
                domain,
            };
            if !matches!(candidate.bind_for(deployment), Err(Error::Unsupported)) {
                return Err(Error::Response);
            }
        }
    }
    let block = find_transport(info, NativeDevice::Block)?;
    let net = find_transport(info, NativeDevice::Network)?;
    #[cfg(not(any(
        feature = "v0302-cdcf-irq-selftest",
        feature = "v0302-cdcf-ring-selftest",
        feature = "v0302-cdcf-port-rng-selftest"
    )))]
    let rng = find_transport(info, NativeDevice::Entropy)?;
    #[cfg(feature = "v0302-cdcf-irq-selftest")]
    let (rng, irq_route, irq_resource) = {
        let device =
            crate::virtio_platform::find_mmio(info, NativeDevice::Entropy)?.ok_or(Error::Device)?;
        let resource = device.resource();
        let (transport, route) = device.bind_with_irq(crate::smp::gic())?;
        (transport, route, resource)
    };
    #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
    let rng = crate::virtio_platform::find_transport_for(
        info,
        NativeDevice::Entropy,
        cyxia_contracts::virtio::Deployment::PORT_RUST_RNG,
    )?;
    #[cfg(feature = "v0302-cdcf-ring-selftest")]
    let rng = crate::virtio_platform::find_transport_for(
        info,
        NativeDevice::Entropy,
        cyxia_contracts::virtio::Deployment::LINUX_EVENT_INDEX,
    )?;
    #[cfg(feature = "v0302-cdcf-native-selftest")]
    {
        let id = rng.registered_driver_id().ok_or(Error::Unsupported)?;
        crate::machine::log(b"CDCF_DRIVER id=");
        crate::machine::log(id.as_bytes());
        crate::machine::log(b"\n");
    }
    for kind in [
        NativeDevice::Block,
        NativeDevice::Network,
        NativeDevice::Entropy,
    ] {
        if !matches!(find_transport(info, kind), Err(Error::Busy)) {
            return Err(Error::Response);
        }
    }
    // SAFETY: the post-SMP native fixture calls this once from CPU0 before
    // terminal entry. Each address names unique, permanently pinned backing.
    let (block_memory, rx, tx, rng_memory) = unsafe {
        (
            &mut *addr_of_mut!(BLOCK),
            &mut *addr_of_mut!(RX),
            &mut *addr_of_mut!(TX),
            &mut *addr_of_mut!(RNG),
        )
    };
    let mut block = BatchedBlock::attach_writable_exact(block, block_memory, 1_048_576, &Board)?;
    let mut net =
        BatchedNet::initialize_native(net, rx, tx, [0x52, 0x54, 0, 0x12, 0x34, 0x56], &Board)?;
    #[cfg(not(any(
        feature = "v0302-cdcf-ring-selftest",
        feature = "v0302-cdcf-port-rng-selftest"
    )))]
    let mut rng = BatchedRng::attach_native(rng, rng_memory, &Board)?;
    #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
    let mut rng = cyxia_driver_virtio::rng::PortRng::probe(rng, rng_memory, &Board)?;
    #[cfg(feature = "v0302-cdcf-ring-selftest")]
    let mut rng = match BatchedRng::attach_linux_event_index(rng, rng_memory, &Board) {
        Err(Error::Features) => {
            crate::machine::log(b"CDCF_RING feature=EVENT_IDX result=unsupported\n");
            return Err(Error::Features);
        }
        result => result?,
    };
    #[cfg(feature = "v0302-cdcf-irq-selftest")]
    irq_fixture::exercise(&mut rng, irq_route, irq_resource)?;
    block.set_completion_interrupts(false, &Board);
    net.set_completion_interrupts(false, &Board);
    #[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
    rng.set_completion_interrupts(false, &Board);
    #[cfg(feature = "v0302-cdcf-native-selftest")]
    {
        // Consume one wave from this dedicated entropy function. Releasing the
        // last real completion starts the next wave for the terminal DMA test.
        let mut sample = [0; 256];
        #[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
        let completed = {
            for _ in 0..rng.capacity() {
                rng.fill(&mut sample, &Board)?;
            }
            rng.notify_stats().completed
        };
        #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
        let completed = {
            use cyxia_driver_virtio::Platform;
            let deadline = Board.now_ns().saturating_add(500_000_000);
            for chunk in sample.chunks_mut(17) {
                if rng.read(chunk, Some(deadline), &Board)? != chunk.len() {
                    return Err(Error::Response);
                }
            }
            if rng.stats().completed != 4 || rng.stats().inflight != 1 {
                return Err(Error::Response);
            }
            rng.remove(&Board)?;
            if rng.read(&mut sample[..1], None, &Board) != Err(Error::Device) {
                return Err(Error::Response);
            }
            rng = rng.reprobe(&Board)?;
            let deadline = Board.now_ns().saturating_add(500_000_000);
            if rng.read(&mut sample[..64], Some(deadline), &Board)? != 64
                || rng.stats().published != 2
                || rng.stats().completed != 1
            {
                return Err(Error::Response);
            }
            crate::machine::log(b"CDCF_PORT stopped=observed old_read=denied reprobe=completed\n");
            rng.stats().completed
        };
        if completed == 0 {
            return Err(Error::Response);
        }
        #[cfg(feature = "v0302-cdcf-bench-selftest")]
        benchmark::measure(&mut rng)?;
        #[cfg(feature = "v0302-cdcf-ring-selftest")]
        crate::machine::log(b"CDCF_RING mode=linux-event-idx entropy=completed\n");
        #[cfg(not(any(
            feature = "v0302-cdcf-ring-selftest",
            feature = "v0302-cdcf-port-rng-selftest"
        )))]
        crate::machine::log(b"CDCF_RING mode=native entropy=completed\n");
        #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
        crate::machine::log(b"CDCF_RING mode=port-rust-rng entropy=completed\n");
        crate::machine::log(b"CDCF_BIND el0=denied direct=denied native=active\n");
    }
    block.begin(Operation::Read(0), &[0; SECTOR_BYTES], true, true, &Board)?;
    #[cfg(not(feature = "v0302-cdcf-port-rng-selftest"))]
    let rng_inflight = {
        rng.prefetch(&Board)?;
        rng.notify_stats().inflight
    };
    #[cfg(feature = "v0302-cdcf-port-rng-selftest")]
    let rng_inflight = rng.stats().inflight;
    if block.retained_requests() != (1, 0) || net.notify_stats().inflight == 0 || rng_inflight == 0
    {
        return Err(Error::Response);
    }
    // No owner polls these chains before the elected stop owner takes over.
    crate::machine::log(b"V020_SEC_D_STOP_FIXTURE a=1 b=1 c=1\n");
    Ok(())
}
