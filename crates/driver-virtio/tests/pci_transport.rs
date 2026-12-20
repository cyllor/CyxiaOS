use cyxia_driver_virtio::{Error, MappedRegion, PciRegions, Transport};

#[repr(C, align(8))]
struct Registers([u8; 256]);
fn region(registers: &mut Registers, len: usize) -> MappedRegion {
    MappedRegion {
        base: registers.0.as_mut_ptr() as usize,
        len,
    }
}
fn registers() -> (
    Box<Registers>,
    Box<Registers>,
    Box<Registers>,
    Box<Registers>,
) {
    (
        Box::new(Registers([0; 256])),
        Box::new(Registers([0; 256])),
        Box::new(Registers([0; 256])),
        Box::new(Registers([0; 256])),
    )
}

#[test]
fn modern_pci_uses_exact_status_and_feature_register_widths() {
    let (mut common, mut notify, mut isr, mut config) = registers();
    common.0[4..8].copy_from_slice(&1u32.to_le_bytes());
    common.0[20..24].copy_from_slice(&[0, 0x87, 0x65, 0x43]);
    let mut t = unsafe {
        Transport::attach_pci(PciRegions {
            device_id: 4,
            common: region(&mut common, 56),
            notify: region(&mut notify, 64),
            isr: region(&mut isr, 1),
            device: Some(region(&mut config, 256)),
            notify_multiplier: 4,
        })
    }
    .unwrap();
    assert_eq!(t.device_id(), 4);
    t.fail();
    assert_eq!(&common.0[20..24], &[128, 0x87, 0x65, 0x43]);
    // PCI ISR read acknowledges in hardware; there is no write-to-ack register.
    isr.0[0..4].copy_from_slice(&[3, 0x12, 0x34, 0x56]);
    assert_eq!(t.acknowledge_interrupt(), 3);
    assert_eq!(&isr.0[..4], &[3, 0x12, 0x34, 0x56]);
}

#[test]
fn pci_attach_rejects_truncated_unaligned_overlapping_and_missing_resources() {
    let (mut common, mut notify, mut isr, mut config) = registers();
    let resources = PciRegions {
        device_id: 2,
        common: region(&mut common, 56),
        notify: region(&mut notify, 64),
        isr: region(&mut isr, 1),
        device: Some(region(&mut config, 8)),
        notify_multiplier: 4,
    };
    let mut cases = Vec::new();
    let mut r = resources;
    r.common.len = 55;
    cases.push(r);
    let mut r = resources;
    r.common.base += 1;
    cases.push(r);
    let mut r = resources;
    r.notify.len = 1;
    cases.push(r);
    let mut r = resources;
    r.isr.base = r.common.base;
    cases.push(r);
    let mut r = resources;
    r.device = None;
    cases.push(r);
    let mut r = resources;
    r.device.as_mut().unwrap().len = 7;
    cases.push(r);
    for r in cases {
        assert!(matches!(
            unsafe { Transport::attach_pci(r) },
            Err(Error::Address)
        ));
    }
}

struct Host;
unsafe impl cyxia_driver_virtio::Platform for Host {
    fn physical(&self, address: usize, _: usize) -> Result<u64, Error> {
        Ok(address as u64)
    }
    unsafe fn sync(&self, _: usize, _: usize) {}
    fn barrier(&self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    fn now_ms(&self) -> u64 {
        0
    }
}

#[test]
fn queue_configuration_and_notify_obey_pci_field_widths_and_multiplier() {
    use cyxia_driver_virtio::{Queue, QueueMemory};
    let (mut common, mut notify, mut isr, mut config) = registers();
    common.0[4..8].copy_from_slice(&1u32.to_le_bytes());
    common.0[16..20].copy_from_slice(&[0x34, 0x12, 2, 0]);
    common.0[21] = 0x87;
    common.0[24..32].copy_from_slice(&[16, 0, 0x55, 0xaa, 0, 0, 3, 0]);
    notify.0.fill(0xa5);
    let mut t = unsafe {
        Transport::attach_pci(PciRegions {
            device_id: 4,
            common: region(&mut common, 56),
            notify: region(&mut notify, 64),
            isr: region(&mut isr, 1),
            device: Some(region(&mut config, 256)),
            notify_multiplier: 4,
        })
    }
    .unwrap();
    t.negotiate(&Host).unwrap();
    assert_eq!(&common.0[..4], &1u32.to_le_bytes());
    assert_eq!(&common.0[8..16], &[1, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&common.0[16..20], &[0x34, 0x12, 2, 0]);
    assert_eq!(common.0[21], 0x87);
    let memory = Box::leak(Box::new(QueueMemory::zeroed()));
    let physical = memory as *mut _ as u64;
    let mut queue = Queue::configure(&mut t, memory, 0, &Host).unwrap();
    assert_eq!(&common.0[24..30], &[8, 0, 0x55, 0xaa, 1, 0]);
    for (offset, value) in [(32, physical), (40, physical + 4096), (48, physical + 8192)] {
        assert_eq!(&common.0[offset..offset + 8], &value.to_le_bytes());
    }
    t.start(&Host).unwrap();
    queue.submit(&mut t, b"request", 8, &Host).unwrap();
    assert_eq!(&notify.0[10..16], &[0xa5, 0xa5, 0, 0, 0xa5, 0xa5]);
}

#[test]
fn bad_notify_offset_is_rejected_before_queue_enable_or_dma_publication() {
    use cyxia_driver_virtio::{Queue, QueueMemory};
    let (mut common, mut notify, mut isr, mut config) = registers();
    common.0[24..26].copy_from_slice(&8u16.to_le_bytes());
    common.0[30..32].copy_from_slice(&u16::MAX.to_le_bytes());
    let mut t = unsafe {
        Transport::attach_pci(PciRegions {
            device_id: 4,
            common: region(&mut common, 56),
            notify: region(&mut notify, 64),
            isr: region(&mut isr, 1),
            device: Some(region(&mut config, 256)),
            notify_multiplier: u32::MAX,
        })
    }
    .unwrap();
    assert!(matches!(
        Queue::configure(&mut t, Box::leak(Box::new(QueueMemory::zeroed())), 0, &Host),
        Err(Error::Address)
    ));
    assert_eq!(&common.0[28..30], &[0, 0]);
}

#[test]
fn every_os_device_kind_has_a_real_pci_attach_path() {
    for id in [1, 2, 4, 16, 18] {
        let (mut common, mut notify, mut isr, mut config) = registers();
        let t = unsafe {
            Transport::attach_pci(PciRegions {
                device_id: id,
                common: region(&mut common, 56),
                notify: region(&mut notify, 64),
                isr: region(&mut isr, 1),
                device: Some(region(&mut config, 256)),
                notify_multiplier: 4,
            })
        }
        .unwrap();
        assert_eq!(t.device_id(), id);
    }
}

use cyxia_contracts::{Generation, RedemptionId, TaskId};
use cyxia_driver_virtio::{
    block::Operation,
    cdi::{
        BlockRequestKeyV1, BlockResetBackend, BlockSessionV1, BlockShutdownStatus, RequestStatus,
    },
    queue::BatchMemory,
};
use std::cell::Cell;
use std::ptr::{read_volatile, write_volatile};

struct BlockBoard {
    common: usize,
    clock: Cell<u64>,
    allow_reset: Cell<bool>,
    current_binding: Cell<bool>,
    wrong_selector: Cell<bool>,
}
impl BlockBoard {
    fn read16(&self, at: usize) -> u16 {
        unsafe { u16::from_le(read_volatile((self.common + at) as *const u16)) }
    }
    fn status(&self) -> u8 {
        unsafe { read_volatile((self.common + 20) as *const u8) }
    }
}
unsafe impl cyxia_driver_virtio::Platform for BlockBoard {
    fn physical(&self, address: usize, _: usize) -> Result<u64, Error> {
        Ok(address as u64)
    }
    fn recheck_pci_block_binding(&self, common: usize) -> Result<(), Error> {
        (self.current_binding.get() && self.common == common)
            .then_some(())
            .ok_or(Error::Device)
    }
    unsafe fn sync(&self, _: usize, _: usize) {}
    fn barrier(&self) {
        if self.status() == 0 && self.allow_reset.get() {
            // Conforming device clears queue_enable after full reset.
            unsafe { write_volatile((self.common + 28) as *mut u16, 0) }
            if self.wrong_selector.get() {
                unsafe { write_volatile((self.common + 22) as *mut u16, 1u16.to_le()) }
            }
        }
    }
    fn now_ms(&self) -> u64 {
        let clock = self.clock.get();
        self.clock.set(clock + 1);
        clock
    }
}
fn pci_pending_flush() -> (BlockSessionV1, BlockRequestKeyV1, BlockBoard, usize) {
    let (common, notify, isr, config) = registers();
    let common = Box::leak(common);
    common.0[4..8].copy_from_slice(&(1u32 | (1 << 9)).to_le_bytes());
    common.0[18..20].copy_from_slice(&1u16.to_le_bytes()); // num_queues
    common.0[24..26].copy_from_slice(&16u16.to_le_bytes());
    common.0[21] = 0xa5; // adjacent to device_status
    let config = Box::leak(config);
    config.0[0..8].copy_from_slice(&4096u64.to_le_bytes());
    let resources = PciRegions {
        device_id: 2,
        common: region(common, 56),
        notify: region(Box::leak(notify), 64),
        isr: region(Box::leak(isr), 1),
        device: Some(region(config, 8)),
        notify_multiplier: 4,
    };
    let board = BlockBoard {
        common: resources.common.base,
        clock: Cell::new(0),
        allow_reset: Cell::new(true),
        current_binding: Cell::new(true),
        wrong_selector: Cell::new(false),
    };
    let transport = unsafe { Transport::attach_pci(resources) }.unwrap();
    let memory = Box::leak(Box::new(BatchMemory::zeroed()));
    let base = memory as *mut BatchMemory as usize;
    let mut session = BlockSessionV1::attach(
        transport,
        memory,
        TaskId::new(5).unwrap(),
        Generation::new(1).unwrap(),
        &board,
    )
    .unwrap();
    let key = session.next_key(RedemptionId::new(7).unwrap()).unwrap();
    assert_eq!(
        session.submit(key, Operation::Flush, &[0; 512], u64::MAX, &board),
        Ok(RequestStatus::Pending)
    );
    session.abandon(Error::Timeout);
    (session, key, board, base)
}

#[test]
fn cdi_pci_reset_stops_the_original_queue_and_preserves_unknown_flush() {
    let (mut session, key, board, base) = pci_pending_flush();
    assert_eq!(board.status(), 15);
    assert_eq!(board.read16(28), 1);
    assert_eq!(
        session.recover_mmio(key, &board).unwrap().reset,
        Err(Error::Unsupported)
    );
    assert_eq!(board.status(), 15);
    let receipt = session.recover(key, &board).unwrap();
    assert!(receipt.reset.is_ok(), "{receipt:?}");
    assert_eq!(receipt.backend, BlockResetBackend::ModernPci);
    assert_eq!(board.status(), 0);
    assert_eq!(board.read16(28), 0);
    assert_eq!(
        session.query(key),
        Ok(RequestStatus::Unknown(Error::Timeout))
    );
    assert_eq!(session.recover(key, &board), Ok(receipt));
    assert_eq!(
        unsafe { read_volatile((board.common + 21) as *const u8) },
        0xa5
    );
    assert_eq!(unsafe { read_volatile((base + 4098) as *const u16) }, 1);
    session.rebind_for_reads(key, &board).unwrap();
    assert_eq!(board.status(), 15);
    assert_eq!(board.read16(28), 1);
    assert!(session.read_only());
    assert_eq!(session.recover(key, &board).unwrap(), receipt);
    assert_eq!(
        session.submit(key, Operation::Flush, &[0; 512], u64::MAX, &board),
        Ok(RequestStatus::Unknown(Error::Timeout))
    );
    assert_eq!(
        session.submit(key, Operation::Flush, &[0; 512], 42, &board),
        Err(Error::Response)
    );
    assert_eq!(session.acknowledge(key), Err(Error::Busy));
    assert_eq!(session.cancel(key), Err(Error::Busy));
    let grant = RedemptionId::new(8).unwrap();
    for op in [Operation::Write(0), Operation::Flush] {
        let prohibited = session.next_key(grant).unwrap();
        assert_eq!(
            session.submit(prohibited, op, &[0; 512], u64::MAX, &board),
            Ok(RequestStatus::Rejected(Error::Unsupported))
        );
        session.cancel(prohibited).unwrap();
    }
    assert_eq!(unsafe { read_volatile((base + 4098) as *const u16) }, 0);
    let read = session.next_key(grant).unwrap();
    assert_ne!(key, read);
    assert_eq!(
        session.submit(read, Operation::Read(0), &[0; 512], u64::MAX, &board),
        Ok(RequestStatus::Pending)
    );
    // Device writes a new used-ring entry only for the new read in slot zero.
    unsafe {
        let response = u64::from_le(read_volatile((base + 16) as *const u64)) as usize;
        core::ptr::write_bytes(response as *mut u8, 0x5c, 512);
        write_volatile((response + 512) as *mut u8, 0);
        write_volatile((base + 8196) as *mut u32, 0);
        write_volatile((base + 8200) as *mut u32, 513u32.to_le());
        write_volatile((base + 8194) as *mut u16, 1u16.to_le());
    }
    let mut data = [0; 512];
    assert_eq!(
        session.poll(read, &mut data, &board),
        Ok(Some(Operation::Read(0)))
    );
    assert_eq!(data, [0x5c; 512]);
    let completed = session.receipt(read).unwrap();
    assert_eq!(completed.key, read);
    assert_eq!(completed.transferred_bytes, 512);
    assert_ne!(completed.submit_id, receipt.original_token);
    assert_eq!(session.receipt(key), Err(Error::Busy));
    session.acknowledge(read).unwrap();
    assert_eq!(session.receipt(read), Err(Error::Response));
    assert_eq!(
        session.query(key),
        Ok(RequestStatus::Unknown(Error::Timeout))
    );
    let second = session.next_key(grant).unwrap();
    session
        .submit(second, Operation::Read(2), &[0; 512], u64::MAX, &board)
        .unwrap();
    session.abandon(Error::Device);
    assert_eq!(session.rebind_for_reads(second, &board), Err(Error::Busy));
    assert_eq!(
        session.query(key),
        Ok(RequestStatus::Unknown(Error::Timeout))
    );
    assert_eq!(
        session.query(second),
        Ok(RequestStatus::Unknown(Error::Device))
    );
}

#[test]
fn shutdown_of_the_read_only_pci_successor_keeps_the_original_unknown_flush() {
    let (mut session, key, board, _) = pci_pending_flush();
    let original = session.recover(key, &board).unwrap();
    session.rebind_for_reads(key, &board).unwrap();
    let close = session.begin_shutdown().unwrap();
    assert_eq!(
        session.poll_shutdown(close, &board),
        Ok(BlockShutdownStatus::Unknown(key))
    );
    assert_eq!(board.status(), 0);
    assert_eq!(board.read16(28), 0);
    assert_eq!(session.recover(key, &board), Ok(original));
    assert_eq!(session.acknowledge(key), Err(Error::Busy));
    assert_eq!(session.rebind_for_reads(key, &board), Err(Error::Device));
    assert_eq!(
        session.next_key(RedemptionId::new(8).unwrap()),
        Err(Error::Device)
    );
}

#[test]
fn pci_stop_refuses_stale_binding_and_requires_a_real_disabled_selected_queue() {
    let (mut s, key, board, _) = pci_pending_flush();
    board.current_binding.set(false);
    assert_eq!(s.recover(key, &board).unwrap().reset, Err(Error::Device));
    assert_eq!(board.status(), 15);
    assert_eq!(board.read16(28), 1);
    let (mut s, key, board, _) = pci_pending_flush();
    board.allow_reset.set(false);
    assert_eq!(s.recover(key, &board).unwrap().reset, Err(Error::Timeout));
    assert_eq!(board.read16(28), 1);
    assert_eq!(s.rebind_for_reads(key, &board), Err(Error::Timeout));
    assert_eq!(s.query(key), Ok(RequestStatus::Unknown(Error::Timeout)));
    for absent in [false, true] {
        let (mut s, key, board, _) = pci_pending_flush();
        if absent {
            unsafe { write_volatile((board.common + 18) as *mut u16, 0) };
        } else {
            board.wrong_selector.set(true);
        }
        assert_eq!(s.recover(key, &board).unwrap().reset, Err(Error::Queue));
        assert_eq!(s.rebind_for_reads(key, &board), Err(Error::Queue));
    }
}

#[test]
fn changed_binding_between_stop_and_rebind_publishes_no_new_queue() {
    let (mut s, key, board, base) = pci_pending_flush();
    let receipt = s.recover(key, &board).unwrap();
    assert!(receipt.reset.is_ok());
    board.current_binding.set(false);
    assert_eq!(s.rebind_for_reads(key, &board), Err(Error::Device));
    assert_eq!(board.status(), 0);
    assert_eq!(board.read16(28), 0);
    assert_eq!(unsafe { read_volatile((base + 4098) as *const u16) }, 1);
    assert_eq!(s.query(key), Ok(RequestStatus::Unknown(Error::Timeout)));
    assert_eq!(s.recover(key, &board), Ok(receipt));
    assert_eq!(
        s.next_key(RedemptionId::new(2).unwrap()),
        Err(Error::Device)
    );
}
