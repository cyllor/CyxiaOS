//! Actual virt board registration and terminal reset selection. Only CPU
//! identity and the final MMIO operation are replaced on the host.
extern crate self as cyxia_arch_aarch64;
extern crate self as cyxia_driver_virtio;
use core::sync::atomic::{AtomicUsize, Ordering};

#[path = "../../../kernel/src/platform/virt/virtio_dma_stop.rs"]
mod dma_stop;

const HIGH: u64 = 0xffff_0000_0000_0000;
const VIRTIO_MMIO_BYTES: usize = 512;
const NET: u64 = 0x0a00_0000;
const BLOCK: u64 = NET + 512;
static RESETS: AtomicUsize = AtomicUsize::new(0);
static HEADER: AtomicUsize = AtomicUsize::new(0);

mod cpu {
    use super::*;
    pub static SLOT: AtomicUsize = AtomicUsize::new(0);
    pub fn registered_slot() -> Option<usize> {
        Some(SLOT.load(Ordering::Relaxed))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Unsupported,
    Device,
    Queue,
}

struct Board;
impl Board {
    fn recheck_dma_binding(&self, mapping: usize, device: u32) -> Result<(), Error> {
        assert_eq!(mapping as u64, HIGH + NET);
        assert_eq!(device, 1);
        (HEADER.load(Ordering::Relaxed) == 1)
            .then_some(())
            .ok_or(Error::Device)
    }
}
struct MappedRegion {
    base: usize,
    len: usize,
}
struct Transport;
impl Transport {
    unsafe fn terminal_mmio_reset(
        mapping: MappedRegion,
        id: u32,
        queues: &[u16],
        _: &Board,
    ) -> Result<u64, Error> {
        assert_eq!(mapping.base as u64, HIGH + NET);
        assert_eq!(mapping.len, VIRTIO_MMIO_BYTES);
        assert_eq!(id, 1);
        assert_eq!(queues, [0, 1]);
        RESETS.fetch_add(1, Ordering::Relaxed);
        Ok(1)
    }
}

#[test]
fn queues_share_one_reset_obligation_and_reject_aliases_before_dma_claim() {
    use dma_stop::{preflight, register, registered_dma, reset_registered_dma};
    cpu::SLOT.store(1, Ordering::Relaxed);
    assert_eq!(preflight(NET, 1, 0), Err(Error::Busy));
    cpu::SLOT.store(0, Ordering::Relaxed);
    assert_eq!(preflight(NET + 4, 1, 0), Err(Error::Unsupported));
    assert_eq!(preflight(BLOCK, 2, 1), Err(Error::Unsupported));
    assert_eq!(preflight(NET, 1, 64), Err(Error::Unsupported));
    assert_eq!(registered_dma(), [None; 3]);
    register(NET, 1, 0).unwrap();
    let one_queue = registered_dma()[0].unwrap();
    assert_eq!(preflight(NET, 1, 0), Err(Error::Busy));
    assert_eq!(register(NET, 2, 0), Err(Error::Busy));
    assert_eq!(register(BLOCK, 1, 1), Err(Error::Busy));
    assert_eq!(registered_dma(), [Some(one_queue), None, None]);
    register(NET, 1, 1).unwrap();
    register(BLOCK, 2, 0).unwrap();
    let both = registered_dma()[0].unwrap();
    assert_eq!(both.queues, 3);
    // SAFETY: this test has a single stopped owner and no live DMA. The
    // platform seam checks the full set and never dereferences the address.
    unsafe {
        assert_eq!(reset_registered_dma(one_queue), Err(Error::Device));
        assert_eq!(reset_registered_dma(both), Err(Error::Device));
        assert_eq!(RESETS.load(Ordering::Relaxed), 0);
        assert_eq!(registered_dma()[0], Some(both));
        HEADER.store(1, Ordering::Relaxed);
        assert_eq!(reset_registered_dma(both), Ok(1));
    }
    assert_eq!(RESETS.load(Ordering::Relaxed), 1);
    assert_eq!(registered_dma()[0], Some(both));
}
