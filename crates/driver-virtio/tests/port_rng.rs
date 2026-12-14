#![cfg(feature = "port-rust-rng")]

use core::cell::{Cell, UnsafeCell};
use cyxia_contracts::virtio::{Deployment, Registration};
use cyxia_driver_virtio::{
    Error, MappedRegion, Platform, Transport, queue::BatchMemory, rng::PortRng,
};

#[repr(C, align(4096))]
struct Registers(UnsafeCell<[u32; 128]>);
type QueueDmaRequest = (usize, u32, u32, u64, usize);
struct Device {
    regs: Registers,
    returned: Cell<u16>,
    pin: Cell<Option<QueueDmaRequest>>,
    rechecked: Cell<u32>,
}
impl Device {
    fn new() -> Self {
        let board = Self {
            regs: Registers(UnsafeCell::new([0; 128])),
            returned: Cell::new(0),
            pin: Cell::new(None),
            rechecked: Cell::new(0),
        };
        for (offset, value) in [
            (0, 0x74726976),
            (4, 2),
            (8, 4),
            (12, 0x554d4551),
            (0x34, 16),
        ] {
            board.write(offset, value);
        }
        board
    }
    fn ptr(&self, offset: usize) -> *mut u32 {
        self.regs.0.get().cast::<u32>().wrapping_add(offset / 4)
    }
    fn read(&self, offset: usize) -> u32 {
        unsafe { self.ptr(offset).read_volatile() }
    }
    fn write(&self, offset: usize, value: u32) {
        unsafe { self.ptr(offset).write_volatile(value) }
    }
    fn ring(&self, offset: usize) -> usize {
        (u64::from(self.read(offset)) | u64::from(self.read(offset + 4)) << 32) as usize
    }
    fn transport(&self, deployment: Deployment) -> Transport {
        let region = MappedRegion {
            base: self.ptr(0) as usize,
            len: 0x200,
        };
        let probe = unsafe { Transport::probe_mmio(region).unwrap() };
        let r = Registration::resolve(probe.function(), deployment).unwrap();
        unsafe { probe.bind_registered(r).unwrap() }
    }
    /// Emulate a device writing just the published descriptor and its used element.
    fn complete(&self, data: &[u8]) {
        let seq = self.returned.get();
        let desc = self.ring(0x80);
        let avail = self.ring(0x90);
        let used = self.ring(0xa0);
        let index = usize::from(seq) % self.read(0x38) as usize;
        unsafe {
            assert_eq!(((avail + 2) as *const u16).read_volatile(), seq + 1);
            let head = ((avail + 4 + index * 2) as *const u16).read_volatile();
            let slot = desc + usize::from(head) * 16;
            assert_eq!(((slot + 12) as *const u16).read_volatile(), 2);
            assert!(data.len() <= ((slot + 8) as *const u32).read_volatile() as usize);
            let dst = (slot as *const u64).read_volatile() as *mut u8;
            core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            ((used + 4 + 8 * index) as *mut u32).write_volatile(u32::from(head));
            ((used + 8 + 8 * index) as *mut u32).write_volatile(data.len() as u32);
            ((used + 2) as *mut u16).write_volatile(seq + 1);
        }
        self.returned.set(seq + 1);
    }
}
unsafe impl Platform for Device {
    fn admit_queue_dma(&self, t: usize, d: u32, i: u32, p: u64, len: usize) -> Result<(), Error> {
        if self.pin.get().is_some() {
            return Err(Error::Busy);
        }
        self.pin.set(Some((t, d, i, p, len)));
        Ok(())
    }
    fn recheck_queue_dma(&self, t: usize, d: u32, i: u32, p: u64, len: usize) -> Result<(), Error> {
        if self.pin.get() != Some((t, d, i, p, len)) {
            return Err(Error::Device);
        }
        self.rechecked.set(self.rechecked.get() + 1);
        Ok(())
    }
    fn physical(&self, va: usize, _: usize) -> Result<u64, Error> {
        Ok(va as u64)
    }
    unsafe fn sync(&self, _: usize, _: usize) {}
    fn barrier(&self) {
        self.write(0x10, u32::from(self.read(0x14) == 1));
        if self.read(0x70) == 0 {
            self.write(0x44, 0);
            self.returned.set(0);
        }
    }
    fn now_ms(&self) -> u64 {
        1
    }
}

#[test]
fn reads_match_the_pinned_upstream_and_stop_fences_late_readers() {
    let board = Device::new();
    let mem = Box::leak(Box::new(BatchMemory::zeroed()));
    let mut rng = PortRng::probe(board.transport(Deployment::PORT_RUST_RNG), mem, &board).unwrap();
    let mut output = Vec::new();
    for (input, want) in [
        (None, 4),
        (Some((11, 7)), 3),
        (None, 9),
        (None, 0),
        (Some((30, 64)), 64),
    ] {
        if let Some((first, n)) = input {
            board.complete(&(first..first + n).collect::<Vec<u8>>());
        }
        let mut out = vec![0xef; want];
        let n = rng.read(&mut out, None, &board).unwrap();
        assert!(out[n..].iter().all(|&byte| byte == 0xef));
        output.push(out[..n].to_vec());
    }
    assert_eq!(
        output,
        vec![
            vec![],
            vec![11, 12, 13],
            vec![14, 15, 16, 17],
            vec![],
            (30..94).collect()
        ]
    );
    for bytes in output {
        println!(
            "PORT_VECTOR {} {}",
            bytes.len(),
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    assert_eq!(rng.payload_copy_bytes(), 2 * (7 + 64));
    assert_eq!(rng.stats().published, 3);
    assert_eq!(rng.stats().completed, 2);
    assert_eq!(rng.read(&mut [0; 1], Some(1), &board), Err(Error::Timeout));
    assert_eq!(rng.stats().inflight, 1);
    assert!(rng.remove(&board).is_ok());
    assert_eq!((board.read(0x70), board.read(0x44)), (0, 0));
    assert_eq!(rng.read(&mut [0; 1], None, &board), Err(Error::Device));
    let raw = board.transport(Deployment::NATIVE);
    assert!(matches!(
        PortRng::probe(raw, Box::leak(Box::new(BatchMemory::zeroed())), &board),
        Err(Error::Unsupported)
    ));
}

#[test]
fn replacement_function_cannot_receive_a_reset_from_the_old_driver() {
    let board = Device::new();
    let mut driver = PortRng::probe(
        board.transport(Deployment::PORT_RUST_RNG),
        Box::leak(Box::new(BatchMemory::zeroed())),
        &board,
    )
    .unwrap();
    board.write(12, 0x1234);
    assert!(driver.remove(&board).is_err());
    assert_eq!(board.read(0x70), 15);
    assert!(driver.reprobe(&board).is_err());
    assert_eq!(board.read(0x44), 1);
}

#[test]
fn reprobe_discards_pre_reset_entropy_and_starts_one_fresh_request() {
    let board = Device::new();
    let mut driver = PortRng::probe(
        board.transport(Deployment::PORT_RUST_RNG),
        Box::leak(Box::new(BatchMemory::zeroed())),
        &board,
    )
    .unwrap();
    board.complete(&[1, 2, 3, 4]);
    assert_eq!(driver.read(&mut [0; 1], None, &board), Ok(1));
    let stopped = driver.remove(&board).unwrap();
    assert_eq!(driver.remove(&board), Ok(stopped));
    assert_eq!(driver.read(&mut [0; 1], None, &board), Err(Error::Device));
    let mut next = driver.reprobe(&board).unwrap();
    assert_eq!(board.rechecked.get(), 1);
    let mut bytes = [0xa5; 3];
    assert_eq!(next.read(&mut bytes, None, &board), Ok(0));
    assert_eq!(bytes, [0xa5; 3]);
    assert_eq!((next.stats().published, next.stats().completed), (1, 0));
    board.complete(&[9, 10]);
    assert_eq!(next.read(&mut bytes, None, &board), Ok(2));
    assert_eq!(bytes, [9, 10, 0xa5]);
    assert_eq!((next.stats().published, next.stats().completed), (2, 1));
}
