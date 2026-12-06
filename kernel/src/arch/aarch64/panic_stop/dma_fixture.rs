//! Native terminal-stop fixture for the three supported VirtIO-MMIO devices.
//! The scratch disk receives only a read, and all backing remains pinned.
use crate::virtio_platform::{Board, find_transport};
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

#[unsafe(link_section = ".bss.sec_n.dma")]
static mut BLOCK: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut RX: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut TX: BatchMemory = BatchMemory::zeroed();
#[unsafe(link_section = ".bss.sec_n.dma")]
static mut RNG: BatchMemory = BatchMemory::zeroed();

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
    #[cfg(not(feature = "v0302-cdcf-ring-selftest"))]
    let rng = find_transport(info, NativeDevice::Entropy)?;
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
    #[cfg(not(feature = "v0302-cdcf-ring-selftest"))]
    let mut rng = BatchedRng::attach_native(rng, rng_memory, &Board)?;
    #[cfg(feature = "v0302-cdcf-ring-selftest")]
    let mut rng = match BatchedRng::attach_linux_event_index(rng, rng_memory, &Board) {
        Err(Error::Features) => {
            crate::machine::log(b"CDCF_RING feature=EVENT_IDX result=unsupported\n");
            return Err(Error::Features);
        }
        result => result?,
    };
    block.set_completion_interrupts(false, &Board);
    net.set_completion_interrupts(false, &Board);
    rng.set_completion_interrupts(false, &Board);
    #[cfg(feature = "v0302-cdcf-native-selftest")]
    {
        // Consume one wave from this dedicated entropy function. Releasing the
        // last real completion starts the next wave for the terminal DMA test.
        let mut sample = [0; 256];
        for _ in 0..rng.capacity() {
            rng.fill(&mut sample, &Board)?;
        }
        if rng.notify_stats().completed == 0 {
            return Err(Error::Response);
        }
        #[cfg(feature = "v0302-cdcf-ring-selftest")]
        crate::machine::log(b"CDCF_RING mode=linux-event-idx entropy=completed\n");
        #[cfg(not(feature = "v0302-cdcf-ring-selftest"))]
        crate::machine::log(b"CDCF_RING mode=native entropy=completed\n");
        crate::machine::log(b"CDCF_BIND el0=denied direct=denied native=active\n");
    }
    block.begin(Operation::Read(0), &[0; SECTOR_BYTES], true, true, &Board)?;
    rng.prefetch(&Board)?;
    if block.retained_requests() != (1, 0)
        || net.notify_stats().inflight == 0
        || rng.notify_stats().inflight == 0
    {
        return Err(Error::Response);
    }
    // No owner polls these chains before the elected stop owner takes over.
    crate::machine::log(b"V020_SEC_D_STOP_FIXTURE a=1 b=1 c=1\n");
    Ok(())
}
