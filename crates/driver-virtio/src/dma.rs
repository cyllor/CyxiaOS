//! The native split ring owns three ring pages followed by disjoint, pinned
//! device-readable and device-writable bounce pages. No caller supplies an IOVA.
use crate::{Error, Page, Platform, Transport};

const PAGE: usize = size_of::<Page>();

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
}

impl<const SLOTS: usize> QueueDma<SLOTS> {
    pub(crate) fn admit(
        transport: &Transport,
        index: u32,
        address: usize,
        bytes: usize,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        if bytes != (3 + 2 * SLOTS) * PAGE {
            return Err(Error::Address);
        }
        let device = transport.device_id();
        let base = translated_base(platform, device, address, bytes)?;
        platform.admit_queue_dma(transport.owner(), device, index, base, bytes)?;
        Ok(Self { base })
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
        if slot >= SLOTS || len == 0 || offset.checked_add(len).is_none_or(|end| end > PAGE) {
            return Err(Error::Address);
        }
        let first = match direction {
            Direction::DeviceReads => 3,
            Direction::DeviceWrites => 3 + SLOTS,
        };
        Ok(Segment {
            address: self.base + ((first + slot) * PAGE + offset) as u64,
            len: len as u32,
            direction,
        })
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

    #[test]
    fn descriptors_stay_inside_the_slot_and_its_granted_direction() {
        let dma = QueueDma::<2> { base: 0x1000 };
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
