//! Fusion 82574L. One CPU0 owner, polling only, coherent DMA. Each descriptor
//! has a fixed, private 4 KiB buffer that is never returned to the allocator.
use super::io::*;
use core::sync::atomic::{AtomicBool, Ordering};
use cyxia_net_transport::device::{Error, MTU, Port};

const N: usize = 32;
const RX: usize = 0x2800;
const TX: usize = 0x3800;
const STATUS: usize = 8;
const IMC: usize = 0xd8;
const RCTL: usize = 0x100;
const TCTL: usize = 0x400;
const RAL: usize = 0x5400;
static TAKEN: AtomicBool = AtomicBool::new(false);
static mut DMA: Pages<{ 2 + 2 * N }> = Pages([[0; 4096]; 2 + 2 * N]);

fn page(i: usize) -> usize {
    debug_assert!(i < 2 + 2 * N);
    core::ptr::addr_of_mut!(DMA) as usize + 4096 * i
}

pub(crate) struct Ethernet {
    pub(crate) mac: [u8; 6],
    base: usize,
    rx: usize,
    tx: usize,
    fragmented: bool,
}

impl Ethernet {
    pub(crate) fn attach() -> Option<Self> {
        if TAKEN.swap(true, Ordering::AcqRel) {
            return None;
        }
        let base = pci(4, 0x10d38086, 0x020000, 0x3fb00000).ok()?;
        let result = Self::start(base);
        if result.is_none() {
            disable_master(4);
        }
        result
    }

    fn start(base: usize) -> Option<Self> {
        let mac_at_reset = (read(base + RAL), read(base + RAL + 4));
        write(base + IMC, u32::MAX);
        write(base + RCTL, 0);
        write(base + TCTL, 8);
        let _ = read(base + STATUS);
        write(base, read(base) | (1 << 26));
        wait(base, 1 << 26, 0).ok()?;
        let until = timeout(20);
        while cyxia_arch_aarch64::timer::ticks() < until {
            core::hint::spin_loop();
        }
        write(base + IMC, u32::MAX);
        let _ = read(base + 0xc0);
        let (lo, hi) = [(read(base + RAL), read(base + RAL + 4)), mac_at_reset]
            .into_iter()
            .find(|&(lo, hi)| lo & 1 == 0 && (lo != 0 || hi & 0xffff != 0))?;
        let [a, b, c, d] = lo.to_le_bytes();
        let mac = [a, b, c, d, hi as u8, (hi >> 8) as u8];
        write(base + RAL, lo);
        write(base + RAL + 4, (hi & 0xffff) | (1 << 31));
        write(base, read(base) | 0x40); // Set link up.
        write(base + 0x5000, 0); // No receive checksum offload.
        write(base + 0x5008, 0); // Legacy descriptors.
        for i in 0..N {
            put64(page(0) + 16 * i, pa(page(2 + i)));
            put64(page(1) + 16 * i, pa(page(2 + N + i)));
            write(page(1) + 16 * i + 12, 1); // initially free
        }
        barrier();
        for (ring, index) in [(RX, 0), (TX, 1)] {
            put64(base + ring, pa(page(index)));
            write(base + ring + 8, (N * 16) as u32);
            write(base + ring + 0x10, 0);
            write(base + ring + 0x18, 0);
        }
        write(base + 0x410, 0x0060200a); // inter-packet gap
        write(base + TCTL, 0x000400fa); // enable, pad short packets
        write(base + RCTL, 0x04008002); // strip FCS, accept broadcast, 2048 bytes
        barrier();
        write(base + RX + 0x18, (N - 1) as u32);
        let _ = read(base + STATUS);
        Some(Self {
            mac,
            base,
            rx: 0,
            tx: 0,
            fragmented: false,
        })
    }
}

impl Port for Ethernet {
    fn tx_quiescent(&self) -> bool {
        let previous = (self.tx + N - 1) % N;
        read(page(1) + 16 * previous + 12) & 1 != 0
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        if !(14..=MTU).contains(&frame.len()) {
            return Err(Error::Frame);
        }
        // One outstanding frame. Wait for hardware DD before handing over another.
        if !self.tx_quiescent() || read(self.base + STATUS) & 2 == 0 {
            return Err(Error::WouldBlock);
        }
        barrier();
        let dst = page(2 + N + self.tx) as *mut u8;
        let len = frame.len().max(60);
        // SAFETY: bounded, private TX page. No live DMA after DD.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
            dst.add(frame.len()).write_bytes(0, len - frame.len());
        }
        let desc = page(1) + 16 * self.tx;
        write(desc + 8, len as u32 | 0x0b000000); // RS, IFCS, EOP
        write(desc + 12, 0);
        self.tx = (self.tx + 1) % N;
        barrier();
        write(self.base + TX + 0x18, self.tx as u32);
        Ok(())
    }
    fn receive(&mut self, frame: &mut [u8; MTU]) -> Result<Option<usize>, Error> {
        for _ in 0..N {
            let desc = page(0) + 16 * self.rx;
            let status = read(desc + 12);
            if status & 1 == 0 {
                break;
            }
            barrier();
            let len = (read(desc + 8) & 0xffff) as usize;
            let end = status & 2 != 0;
            let accept =
                end && !self.fragmented && status & 0x9700 == 0 && (14..=MTU).contains(&len);
            self.fragmented = !end;
            if accept {
                // SAFETY: DD transfers ownership. Never trust a DMA-provided address.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        page(2 + self.rx) as *const u8,
                        frame.as_mut_ptr(),
                        len,
                    )
                }
            }
            put64(desc + 8, 0);
            barrier();
            write(self.base + RX + 0x18, self.rx as u32);
            self.rx = (self.rx + 1) % N;
            if accept {
                return Ok(Some(len));
            }
        }
        Ok(None)
    }
}

// Exercise the real descriptor consumer against pinned host test memory.
#[cfg(test)]
#[test]
fn descriptor_custody() {
    let mut regs = [0u32; 0x4000 / 4];
    let base = regs.as_mut_ptr() as usize;
    let mut port = Ethernet {
        base,
        mac: [2; 6],
        rx: N - 1,
        tx: N - 1,
        fragmented: false,
    };
    write(base + STATUS, 2);
    let mut frame = [0; MTU];
    assert_eq!(port.send(&frame[..13]), Err(Error::Frame));
    assert_eq!(port.send(&frame), Err(Error::WouldBlock));
    write(page(1) + 16 * (N - 2) + 12, 1);
    port.send(&frame[..14]).unwrap();
    assert_eq!(read(base + TX + 0x18), 0);
    assert_eq!(read(page(1) + 16 * (N - 1) + 8), 0x0b00003c);
    assert!(!port.tx_quiescent());
    write(page(1) + 16 * (N - 1) + 12, 1);
    assert!(port.tx_quiescent());

    // Drop a split packet across the wrap, a bad CRC, and an oversized
    // descriptor. Only the valid single-descriptor packet may be copied.
    for (i, status, n) in [
        (N - 1, 1, 60),
        (0, 3, 60),
        (1, 0x103, 60),
        (2, 3, 1515),
        (3, 3, 60),
    ] {
        put64(page(0) + 16 * i, u64::MAX);
        write(page(0) + 16 * i + 8, n);
        write(page(0) + 16 * i + 12, status);
    }
    write(page(2 + 3), 0x12345678);
    assert_eq!(port.receive(&mut frame), Ok(Some(60)));
    assert_eq!(frame[..4], 0x12345678u32.to_le_bytes());
    assert_eq!(read(base + RX + 0x18), 3);
    assert_eq!(port.receive(&mut frame), Ok(None));
}
