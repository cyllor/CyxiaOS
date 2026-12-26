//! The native split ring owns three ring pages followed by disjoint, pinned
//! device-readable and device-writable bounce pages. No caller supplies an IOVA.
use crate::{Error, Page, Platform, Transport};

const PAGE: usize = size_of::<Page>();

/// Maximum size of a hardware segment, its power-of-two address boundary,
/// and the number of data segments the device accepts per chain.
#[derive(Clone, Copy)]
pub struct DmaSegmentLimits {
    pub max_bytes: usize,
    pub boundary_bytes: usize,
    pub max_segments: u16,
}

impl DmaSegmentLimits {
    pub const NATIVE: Self = Self {
        max_bytes: PAGE,
        boundary_bytes: PAGE,
        max_segments: u16::MAX,
    };

    fn checked(self) -> Result<Self, Error> {
        if self.max_bytes == 0 || !self.boundary_bytes.is_power_of_two() || self.max_segments == 0 {
            return Err(Error::Address);
        }
        Ok(Self {
            max_bytes: self.max_bytes.min(PAGE),
            boundary_bytes: self.boundary_bytes.min(PAGE),
            max_segments: self.max_segments,
        })
    }

    // Each bounce page begins on every (normalized) boundary. Separate the
    // complete windows and last partial window without walking every byte.
    fn count(&self, len: usize) -> usize {
        (len / self.boundary_bytes) * self.boundary_bytes.div_ceil(self.max_bytes)
            + (len % self.boundary_bytes).div_ceil(self.max_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmaSync {
    /// CPU-written bytes must be readable by the device.
    Publish,
    /// Preserve initial bytes (e.g. block status) and hand writable lines over.
    PrepareWrite,
    /// The device may have changed these lines; never write stale CPU data back.
    Acquire,
}

/// Per-device DMA visibility supplied by the trusted platform. Non-coherent
/// mode requires actual cache maintenance for all three ownership transitions.
#[derive(Clone, Copy)]
pub enum DmaCache {
    Coherent,
    NonCoherent {
        line_bytes: usize,
        /// Called on whole, mapped, pinned cache lines. The board must finish
        /// the operation at the DMA point of coherency before returning.
        maintain: unsafe fn(usize, usize, usize, DmaSync),
    },
    Unavailable,
}

impl DmaCache {
    fn checked(self) -> Result<Self, Error> {
        match self {
            Self::Coherent => Ok(self),
            Self::NonCoherent { line_bytes, .. }
                if line_bytes.is_power_of_two() && line_bytes <= PAGE =>
            {
                Ok(self)
            }
            _ => Err(Error::Unsupported),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Direction {
    DeviceReads,
    DeviceWrites,
}

pub(crate) fn translated_base(
    platform: &impl Platform,
    device: u32,
    address: usize,
    bytes: usize,
) -> Result<u64, Error> {
    if bytes == 0 || !address.is_multiple_of(PAGE) || address.checked_add(bytes).is_none() {
        return Err(Error::Address);
    }
    let base = platform.physical(address, bytes)?;
    let end = base.checked_add(bytes as u64).ok_or(Error::Address)?;
    let mask = platform.dma_address_mask(device);
    if !base.is_multiple_of(PAGE as u64)
        || mask == 0
        || mask & mask.wrapping_add(1) != 0
        || end - 1 > mask
    {
        return Err(Error::Address);
    }
    Ok(base)
}

pub(crate) struct QueueDma<const SLOTS: usize> {
    base: u64,
    limits: DmaSegmentLimits,
    cache: DmaCache,
}

impl<const SLOTS: usize> QueueDma<SLOTS> {
    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    /// A short used length limits delivery, but the device held the complete
    /// writable descriptor until completion. CPU reuse (including clearing
    /// the tail) must first reacquire those lines on non-coherent platforms.
    pub(crate) fn response_acquire_len(&self, written: usize, writable: usize) -> usize {
        debug_assert!(written <= writable && writable <= PAGE);
        match self.cache {
            DmaCache::Coherent => written,
            DmaCache::NonCoherent { .. } => writable,
            DmaCache::Unavailable => unreachable!("unavailable DMA rejected at admission"),
        }
    }

    pub(crate) fn admit(
        transport: &Transport,
        index: u32,
        address: usize,
        bytes: usize,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        Self::map(transport, index, address, bytes, platform, None)
    }

    pub(crate) fn map(
        transport: &Transport,
        index: u32,
        address: usize,
        bytes: usize,
        platform: &impl Platform,
        retained_base: Option<u64>,
    ) -> Result<Self, Error> {
        if bytes != (3 + 2 * SLOTS) * PAGE {
            return Err(Error::Address);
        }
        let device = transport.device_id();
        let limits = platform.dma_segment_limits(device).checked()?;
        let cache = platform.dma_cache(device).checked()?;
        let base = translated_base(platform, device, address, bytes)?;
        if let Some(previous) = retained_base {
            if previous != base {
                return Err(Error::Address);
            }
            platform.recheck_queue_dma(transport.owner(), device, index, base, bytes)?;
        } else {
            platform.admit_queue_dma(transport.owner(), device, index, base, bytes)?;
        }
        Ok(Self {
            base,
            limits,
            cache,
        })
    }

    pub(crate) fn install_rings(&self, transport: &mut Transport) {
        transport.set_queue_addresses(
            self.base,
            self.base + PAGE as u64,
            self.base + 2 * PAGE as u64,
        );
    }

    pub(crate) fn segment(
        &self,
        direction: Direction,
        slot: usize,
        offset: usize,
        len: usize,
    ) -> Result<Segment, Error> {
        if slot >= SLOTS
            || len == 0
            || offset.checked_add(len).is_none_or(|end| end > PAGE)
            || len > self.limits.max_bytes
            || len > self.limits.boundary_bytes - offset % self.limits.boundary_bytes
        {
            return Err(Error::Address);
        }
        Ok(self.page_segment(direction, slot, offset, len))
    }

    fn page_segment(
        &self,
        direction: Direction,
        slot: usize,
        offset: usize,
        len: usize,
    ) -> Segment {
        let first = match direction {
            Direction::DeviceReads => 3,
            Direction::DeviceWrites => 3 + SLOTS,
        };
        Segment {
            address: self.base + ((first + slot) * PAGE + offset) as u64,
            len: len as u32,
            direction,
        }
    }

    /// Budget an entire read/write pair and a retained completion per slot.
    /// On a short hardware ring a caller can still submit smaller requests.
    pub(crate) fn batch_stride(&self, size: u16) -> u16 {
        let needed = 2 * self.limits.count(PAGE);
        needed
            .min(usize::from(self.limits.max_segments))
            .clamp(2, usize::from(size))
            .next_power_of_two() as u16
    }

    /// Validate the whole request before copying buffers or acquiring credits.
    pub(crate) fn chain(
        &self,
        slot: usize,
        read: usize,
        write: usize,
        budget: u16,
    ) -> Result<Chain<'_, SLOTS>, Error> {
        if slot >= SLOTS || read > PAGE || write > PAGE || (read == 0 && write == 0) {
            return Err(Error::Address);
        }
        let n = self.limits.count(read) + self.limits.count(write);
        if n > usize::from(budget.min(self.limits.max_segments)) {
            return Err(Error::Exhausted);
        }
        Ok(Chain {
            dma: self,
            slot,
            read,
            write,
            count: n as u16,
        })
    }

    /// Caller owns the cache-line-aligned allocation backing this range. Pages
    /// with device-written data never share lines with CPU-written ring state.
    pub(crate) unsafe fn sync(
        &self,
        address: usize,
        len: usize,
        op: DmaSync,
        platform: &impl Platform,
    ) {
        if len == 0 {
            return;
        }
        match self.cache {
            DmaCache::Coherent => unsafe { platform.sync(address, len) },
            DmaCache::NonCoherent {
                line_bytes,
                maintain,
            } => {
                let first = address & !(line_bytes - 1);
                let last = (address + len - 1) & !(line_bytes - 1);
                unsafe { maintain(first, last - first + line_bytes, line_bytes, op) };
            }
            DmaCache::Unavailable => unreachable!("unavailable DMA rejected at admission"),
        }
    }

    /// The device may poll the index even if it never observes a doorbell.
    pub(crate) fn publish_index(
        &self,
        avail: &Page,
        offset: usize,
        bytes: usize,
        next: u16,
        platform: &impl Platform,
    ) {
        unsafe { self.sync(avail.address() + offset, bytes, DmaSync::Publish, platform) };
        platform.barrier();
        avail.put16(2, next);
        unsafe { self.sync(avail.address() + 2, 2, DmaSync::Publish, platform) };
        platform.barrier();
    }
}

pub(crate) struct Chain<'a, const SLOTS: usize> {
    dma: &'a QueueDma<SLOTS>,
    slot: usize,
    read: usize,
    write: usize,
    pub(crate) count: u16,
}

impl<const SLOTS: usize> Chain<'_, SLOTS> {
    /// Driver-readable and writable buffers each occupy a distinct pinned
    /// page. There is no caller-provided address or descriptor link.
    pub(crate) fn write(&self, table: &Page, head: u16, ring_size: u16) {
        let mut index = head;
        let mut remaining = self.count;
        for (direction, len) in [
            (Direction::DeviceReads, self.read),
            (Direction::DeviceWrites, self.write),
        ] {
            let mut off = 0;
            while off < len {
                let boundary = self.dma.limits.boundary_bytes;
                let bytes = (len - off)
                    .min(self.dma.limits.max_bytes)
                    .min(boundary - off % boundary);
                let next = (index + 1) % ring_size;
                remaining -= 1;
                // All ranges and the full descriptor budget were checked together.
                let segment = self.dma.page_segment(direction, self.slot, off, bytes);
                segment.write(
                    table,
                    usize::from(index) * 16,
                    (remaining != 0).then_some(next),
                );
                index = next;
                off += bytes;
            }
        }
    }
}

pub(crate) struct Segment {
    address: u64,
    len: u32,
    direction: Direction,
}

impl Segment {
    pub(crate) fn write(self, descriptors: &Page, at: usize, next: Option<u16>) {
        let write = if self.direction == Direction::DeviceWrites {
            2
        } else {
            0
        };
        descriptors.put64(at, self.address);
        descriptors.put32(at + 8, self.len);
        descriptors.put16(at + 12, write | u16::from(next.is_some()));
        descriptors.put16(at + 14, next.unwrap_or(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Queue, QueueMemory};
    use core::cell::Cell;
    use std::boxed::Box;

    #[test]
    fn single_queue_publishes_the_ring_entry_before_its_index() {
        struct Observer {
            avail: usize,
            entry_visible: Cell<bool>,
        }
        // SAFETY: the queue is statically pinned; no physical device accesses it.
        unsafe impl Platform for Observer {
            fn physical(&self, addr: usize, _: usize) -> Result<u64, Error> {
                Ok(addr as u64)
            }
            unsafe fn sync(&self, addr: usize, len: usize) {
                if addr <= self.avail + 4
                    && self.avail + 6 <= addr + len
                    && unsafe { core::ptr::read_volatile((self.avail + 2) as *const u16) } == 0
                {
                    self.entry_visible.set(true);
                }
            }
            fn barrier(&self) {}
            fn now_ms(&self) -> u64 {
                0
            }
        }
        let regs = Box::leak(Box::new(Page::zeroed()));
        regs.put32(0, 0x74726976);
        regs.put32(4, 2);
        regs.put32(8, 2);
        regs.put32(0x34, 8);
        regs.put32(0x70, 15);
        let mut t = unsafe { Transport::attach(regs.address(), 4096).unwrap() };
        let memory = Box::leak(Box::new(QueueMemory::zeroed()));
        let host = Observer {
            avail: memory.avail.address(),
            entry_visible: Cell::new(false),
        };
        let mut q = Queue::configure(&mut t, memory, 0, &host).unwrap();
        host.entry_visible.set(false);
        q.submit(&mut t, &[1], 1, &host).unwrap();
        assert!(
            host.entry_visible.get(),
            "ring element must be visible before the index advances"
        );
    }

    #[test]
    fn descriptors_stay_inside_the_slot_and_its_granted_direction() {
        let dma = QueueDma::<2> {
            base: 0x1000,
            limits: DmaSegmentLimits::NATIVE,
            cache: DmaCache::Coherent,
        };
        let desc = Page::zeroed();
        dma.segment(Direction::DeviceReads, 1, 4093, 3)
            .unwrap()
            .write(&desc, 0, Some(1));
        dma.segment(Direction::DeviceWrites, 0, 0, 5)
            .unwrap()
            .write(&desc, 16, None);
        assert_eq!(
            (desc.get32(0), desc.get32(8), desc.get16(12), desc.get16(14)),
            (0x5ffd, 3, 1, 1)
        );
        assert_eq!(
            (desc.get32(16), desc.get32(24), desc.get16(28)),
            (0x6000, 5, 2)
        );
        for (slot, offset, len) in [(2, 0, 1), (1, 4095, 2), (0, usize::MAX, 2), (0, 0, 0)] {
            assert!(matches!(
                dma.segment(Direction::DeviceWrites, slot, offset, len),
                Err(Error::Address)
            ));
        }
    }
}
