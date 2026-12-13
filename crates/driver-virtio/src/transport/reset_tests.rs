//! Exercise real cold attach paths against synchronous register/clock seams.
//! These tests do not provide a device-stop or DMA-retirement witness.
use super::*;
use crate::{
    Page, QueueMemory,
    block::{BatchedBlock, Block},
    net::{BatchedNet, Net},
    queue::BatchMemory,
};
use core::cell::Cell;
use std::boxed::Box;

struct Host {
    registers: Box<Page>,
    pci: bool,
    stalled: bool,
    clock: &'static [u64],
    clock_reads: Cell<usize>,
    complete_at: Option<usize>,
    dma_admissions: Cell<usize>,
}

impl Host {
    fn status(&self) -> u32 {
        if self.pci {
            u32::from(self.registers.get8(20))
        } else {
            self.registers.get32(0x70)
        }
    }
    fn set_status(&self, status: u8) {
        if self.pci {
            self.registers.put8(20, status);
        } else {
            self.registers.put32(0x70, u32::from(status));
        }
    }
    fn assert_unpublished(&self) {
        assert_eq!(self.dma_admissions.get(), 0);
        assert_eq!(self.status() & 4, 0, "DRIVER_OK must remain clear");
        for offset in [0x38, 0x44, 0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4] {
            assert_eq!(self.registers.get32(offset), 0, "queue field {offset:#x}");
        }
    }
}

// SAFETY: boxed registers stay stable and only these synchronous callbacks
// emulate device writes. DMA admission is observed without external hardware.
unsafe impl Platform for Host {
    fn physical(&self, address: usize, _: usize) -> Result<u64, Error> {
        Ok(address as u64)
    }
    fn admit_queue_dma(&self, _: usize, _: u32, _: u32, _: u64, _: usize) -> Result<(), Error> {
        self.dma_admissions.set(self.dma_admissions.get() + 1);
        Ok(())
    }
    unsafe fn sync(&self, _: usize, _: usize) {}
    fn barrier(&self) {
        if self.stalled && self.clock_reads.get() == 0 && self.status() == 0 {
            // Model a device whose status-zero reset has not completed.
            self.set_status(1);
        }
    }
    fn now_ms(&self) -> u64 {
        let index = self.clock_reads.get();
        // Bound the negative control too: restoring the former clock-only
        // loop must fail this fixture instead of hanging the host test.
        assert!(
            index <= RESET_POLL_LIMIT,
            "cold reset exceeded the poll bound"
        );
        self.clock_reads.set(index + 1);
        if self.complete_at == Some(index) {
            self.set_status(0);
        }
        self.clock[index.min(self.clock.len() - 1)]
    }
}

fn fixture(device: u32, clock: &'static [u64], complete_at: Option<usize>) -> (Transport, Host) {
    let registers = Box::new(Page::zeroed());
    registers.put32(0, 0x74726976);
    registers.put32(4, 2);
    registers.put32(8, device);
    registers.put32(0x10, 1);
    registers.put32(0x34, 16);
    registers.put32(0x70, 15);
    // SAFETY: the returned Host retains these registers until after the call.
    let transport = unsafe { Transport::attach(registers.address(), 4096).unwrap() };
    (
        transport,
        Host {
            registers,
            pci: false,
            stalled: true,
            clock,
            clock_reads: Cell::new(0),
            complete_at,
            dma_admissions: Cell::new(0),
        },
    )
}

#[test]
fn cold_reset_stalled_clock_still_has_a_poll_bound() {
    let (mut transport, host) = fixture(4, &[7], None);
    assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
    assert!(host.clock_reads.get() <= RESET_POLL_LIMIT + 1);
    assert!(host.clock_reads.get() > 1);
    host.assert_unpublished();
}

#[test]
fn cold_reset_clock_rollback_and_deadline_refuse_negotiation() {
    for clock in [&[11, 10][..], &[0, 99, 100][..]] {
        let (mut transport, host) = fixture(4, clock, None);
        assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
        assert!(host.clock_reads.get() <= 3);
        host.assert_unpublished();
    }
}

#[test]
fn cold_reset_completion_before_deadline_preserves_normal_negotiation() {
    let (mut transport, host) = fixture(4, &[0, 99], Some(1));
    assert_eq!(transport.negotiate(&host), Ok(()));
    assert_eq!(transport.status(), 11);
    assert_eq!(host.clock_reads.get(), 3);
    host.assert_unpublished();

    let (mut transport, mut host) = fixture(4, &[0], None);
    host.stalled = false;
    assert_eq!(transport.negotiate(&host), Ok(()));
    assert_eq!(host.clock_reads.get(), 2);
    host.assert_unpublished();
}

#[test]
fn cold_reset_completion_observed_at_deadline_is_too_late() {
    let (mut transport, host) = fixture(4, &[0, 100], Some(1));
    assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
    assert_eq!(transport.status(), 0);
    host.assert_unpublished();
}

#[test]
fn cold_reset_ready_status_still_requires_a_current_predeadline_sample() {
    // The device clears status after the busy poll's 99 ms observation.
    // The next status read sees zero, but its clock sample is already 100 ms.
    let (mut transport, host) = fixture(4, &[0, 99, 100], Some(1));
    assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
    assert_eq!(host.clock_reads.get(), 3);
    assert_eq!(transport.status(), 0);
    host.assert_unpublished();

    let (mut transport, mut host) = fixture(4, &[0, 100], None);
    host.stalled = false;
    assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
    host.assert_unpublished();
}

#[test]
fn cold_reset_rejects_clock_rollback_after_progress_even_when_ready() {
    for complete_at in [None, Some(1)] {
        let (mut transport, host) = fixture(4, &[0, 90, 80], complete_at);
        assert_eq!(transport.negotiate(&host), Err(Error::Timeout));
        assert_eq!(host.clock_reads.get(), 3);
        host.assert_unpublished();
    }
}

#[derive(Clone, Copy, Debug)]
enum Entry {
    SingleBlock,
    BatchedBlock,
    SingleNet,
    BatchedNet,
}

#[test]
fn cold_attach_failures_never_admit_dma_or_publish_a_queue() {
    for entry in [
        Entry::SingleBlock,
        Entry::BatchedBlock,
        Entry::SingleNet,
        Entry::BatchedNet,
    ] {
        for clock in [&[11, 10][..], &[0, 100][..]] {
            let device = match entry {
                Entry::SingleBlock | Entry::BatchedBlock => 2,
                _ => 1,
            };
            let (transport, host) = fixture(device, clock, None);
            let result = match entry {
                Entry::SingleBlock => {
                    Block::attach(transport, Box::leak(Box::new(QueueMemory::zeroed())), &host)
                        .map(|_| ())
                }
                Entry::BatchedBlock => BatchedBlock::attach(
                    transport,
                    Box::leak(Box::new(BatchMemory::zeroed())),
                    &host,
                )
                .map(|_| ()),
                Entry::SingleNet => Net::initialize(
                    transport,
                    Box::leak(Box::new(QueueMemory::zeroed())),
                    Box::leak(Box::new(QueueMemory::zeroed())),
                    &host,
                )
                .map(|_| ()),
                Entry::BatchedNet => BatchedNet::initialize(
                    transport,
                    Box::leak(Box::new(BatchMemory::zeroed())),
                    Box::leak(Box::new(BatchMemory::zeroed())),
                    &host,
                )
                .map(|_| ()),
            };
            assert_eq!(result, Err(Error::Timeout), "{entry:?}");
            host.assert_unpublished();
        }
    }
}

#[test]
fn cold_reset_keeps_pci_status_access_byte_sized() {
    let (_, mut host) = fixture(4, &[0, 99], Some(1));
    host.pci = true;
    host.registers.put32(20, 0x8765_430f);
    let notify = Box::new(Page::zeroed());
    let isr = Box::new(Page::zeroed());
    // SAFETY: distinct stable register boxes remain owned for this whole test.
    let mut transport = unsafe {
        Transport::attach_pci(PciRegions {
            device_id: 4,
            common: MappedRegion {
                base: host.registers.address(),
                len: 56,
            },
            notify: MappedRegion {
                base: notify.address(),
                len: 64,
            },
            isr: MappedRegion {
                base: isr.address(),
                len: 1,
            },
            device: None,
            notify_multiplier: 4,
        })
        .unwrap()
    };
    assert_eq!(transport.reset_for_negotiation(&host), Ok(()));
    assert_eq!(host.registers.get32(20), 0x8765_4300);
    assert_eq!(host.dma_admissions.get(), 0);
}
