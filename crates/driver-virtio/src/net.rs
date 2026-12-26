//! Bounded modern VirtIO Ethernet driver (one RX and one TX credit).
use crate::dma::{Direction, DmaSync, QueueDma};
use crate::{Error, Platform, QueueMemory, Transport};
mod batched;
pub use batched::{BatchedNet, TxReceipt};

pub const MAX_FRAME: usize = 1514;
const HEADER: usize = 12;
const BUFFER: usize = HEADER + MAX_FRAME;
const MAC_FEATURE: u32 = 1 << 5;
const MERGEABLE_RX_FEATURE: u32 = 1 << 15;

struct Ring {
    memory: &'static mut QueueMemory,
    available: u16,
    used: u16,
    id: u16,
    pending: bool,
    dma: QueueDma<1>,
    direction: Direction,
    notification: crate::transport::Notification,
}

impl Ring {
    fn configure(
        t: &mut Transport,
        memory: &'static mut QueueMemory,
        index: u32,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        t.select_queue(index)?;
        platform.barrier();
        if t.queue_enabled() || t.queue_max_size() < 8 {
            return Err(Error::Queue);
        }
        let notification = t.queue_notification(index)?;
        let size = core::mem::size_of::<QueueMemory>();
        let direction = match index {
            0 => Direction::DeviceWrites,
            1 => Direction::DeviceReads,
            _ => return Err(Error::Queue),
        };
        let dma = QueueDma::admit(t, index, memory as *mut _ as usize, size, platform)?;
        memory.desc.clear();
        memory.avail.clear();
        memory.used.clear();
        memory.request.clear();
        memory.response.clear();
        memory.avail.put16(0, 1); // Polling, NO_INTERRUPT.
        unsafe {
            dma.sync(
                memory as *mut _ as usize,
                size,
                DmaSync::PrepareWrite,
                platform,
            )
        };
        t.set_queue_size(8)?;
        dma.install_rings(t);
        platform.barrier();
        t.enable_queue();
        platform.barrier();
        if !t.queue_enabled() {
            return Err(Error::Queue);
        }
        Ok(Self {
            memory,
            available: 0,
            used: 0,
            id: 0,
            pending: false,
            dma,
            direction,
            notification,
        })
    }

    /// Caller holds exclusive CPU ownership of the packet page until publication.
    /// A single readable TX or writable RX descriptor; no artificial response.
    fn post(&mut self, length: usize, p: &impl Platform) -> Result<(), Error> {
        debug_assert!(!self.pending);
        let (readable, writable, buffer, op) = match self.direction {
            Direction::DeviceWrites => (0, length, &self.memory.response, DmaSync::PrepareWrite),
            Direction::DeviceReads => (length, 0, &self.memory.request, DmaSync::Publish),
        };
        let chain = self.dma.chain(0, readable, writable, 8)?;
        self.id = self.available % 8;
        chain.write(&self.memory.desc, self.id, 8);
        // SAFETY: packet/descriptor storage is pinned and CPU-owned. After the
        // avail publication it is not touched again until a validated used entry.
        unsafe {
            self.dma.sync(buffer.address(), length, op, p);
            // The at-most-eight-entry chain may wrap the table.
            self.dma
                .sync(self.memory.desc.address(), 8 * 16, DmaSync::Publish, p);
        }
        let entry = 4 + usize::from(self.available % 8) * 2;
        self.memory.avail.put16(entry, self.id);
        self.available = self.available.wrapping_add(1);
        self.dma
            .publish_index(&self.memory.avail, entry, 2, self.available, p);
        self.pending = true;
        Ok(())
    }

    fn poll(&mut self, rx: bool, p: &impl Platform) -> Result<Option<usize>, Error> {
        // SAFETY: used is device-owned, pinned storage. Synchronize before reads.
        unsafe {
            self.dma
                .sync(self.memory.used.address(), 4, DmaSync::Acquire, p)
        };
        p.barrier();
        let end = self.memory.used.get16(2);
        if end == self.used {
            return Ok(None);
        }
        let at = 4 + usize::from(self.used % 8) * 8;
        // used.idx is the device's publication field. Acquire after observing
        // it, before reading ID/length. A pre-index invalidate alone is not
        // enough on non-coherent machines: speculative entry reads may have
        // repopulated an old cache line (slot 7 even straddles two 64B lines).
        p.barrier();
        // SAFETY: this bounded entry belongs to the pinned device-owned used
        // page; invalidate its complete ID+length after the publication acquire.
        unsafe {
            self.dma
                .sync(self.memory.used.address() + at, 8, DmaSync::Acquire, p)
        };
        p.barrier();
        let length = self.memory.used.get32(at + 4) as usize;
        if !self.pending
            || end.wrapping_sub(self.used) != 1
            || self.memory.used.get32(at) != u32::from(self.id)
            || (rx && !(HEADER + 14..=BUFFER).contains(&length))
            || (!rx && length != 0)
        {
            return Err(Error::Queue);
        }
        self.used = end;
        self.pending = false;
        Ok(Some(length))
    }
}

struct NicBinding {
    mac: [u8; 6],
    generation: u32,
}

impl NicBinding {
    fn recheck(&mut self, t: &Transport, p: &impl Platform) -> Result<(), Error> {
        t.recheck_net_binding()?;
        if t.config_generation() != self.generation {
            self.verify_mac(t, p)?;
        }
        Ok(())
    }

    fn verify_mac(&mut self, t: &Transport, p: &impl Platform) -> Result<(), Error> {
        let current = Net::read_mac(t, p)?;
        t.recheck_net_binding()?;
        if current.mac != self.mac {
            return Err(Error::Device);
        }
        // An unrelated configuration update does not revoke this MAC.
        self.generation = current.generation;
        Ok(())
    }
}

/// One serialized owner, permanently pinned DMA pages, polling only. Drop and
/// any error do not release the supplied static pages or reset the device:
/// FAILED is not proof that DMA has stopped. Recovery needs an external reset
/// and verified quiescence before those pages can ever be reclaimed.
pub struct Net {
    transport: Transport,
    rx: Ring,
    tx: Ring,
    binding: NicBinding,
    received: Option<usize>,
    failed: bool,
}

impl Net {
    pub fn initialize(
        mut transport: Transport,
        rx: &'static mut QueueMemory,
        tx: &'static mut QueueMemory,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        transport.recheck_net_binding()?;
        let configuration = Self::configure(&mut transport, rx, tx, platform);
        let (binding, rx, tx) = match configuration {
            Ok(config) => config,
            Err(e) => {
                if transport.recheck_net_binding().is_ok() {
                    transport.fail();
                    platform.barrier();
                }
                return Err(e);
            }
        };
        let mut net = Self {
            transport,
            rx,
            tx,
            binding,
            received: None,
            failed: false,
        };
        // Populate before DRIVER_OK, but do not notify until DRIVER_OK. Both
        // queues retain their own packet page on success and every error path.
        net.rx.post(BUFFER, platform)?;
        if let Err(e) = net.transport.start(platform) {
            net.fail(platform);
            return Err(e);
        }
        if let Err(error) = net.transport.notify(net.rx.notification) {
            net.fail(platform);
            return Err(error);
        }
        Ok(net)
    }

    fn configure(
        t: &mut Transport,
        rx: &'static mut QueueMemory,
        tx: &'static mut QueueMemory,
        p: &impl Platform,
    ) -> Result<(NicBinding, Ring, Ring), Error> {
        Self::negotiate(t, p, true, &mut || Ok(()))?;
        let mut binding = Self::read_mac(t, p)?;
        binding.recheck(t, p)?;
        let rx = Ring::configure(t, rx, 0, p)?;
        binding.recheck(t, p)?;
        let tx = Ring::configure(t, tx, 1, p)?;
        binding.recheck(t, p)?;
        Ok((binding, rx, tx))
    }

    fn negotiate(
        t: &mut Transport,
        p: &impl Platform,
        allow_mergeable_rx: bool,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !allow_mergeable_rx {
            t.observe_mmio_reset_since(1, &[0, 1], p, p.now_ns(), |t| {
                checkpoint()?;
                t.recheck_mmio_binding(1)
            })?;
            checkpoint()?;
            t.recheck_mmio_binding(1)?;
        }
        let result = (|| {
            if allow_mergeable_rx {
                t.reset_for_negotiation(p)?;
            }
            t.set_status(3);
            t.select_device_features(0);
            p.barrier();
            let low_features = t.device_features();
            if low_features & MAC_FEATURE == 0 {
                return Err(Error::Features);
            }
            t.select_device_features(1);
            p.barrier();
            if t.device_features() & 1 == 0 {
                return Err(Error::Features);
            }
            let mut allowed = MAC_FEATURE;
            if allow_mergeable_rx {
                allowed |= MERGEABLE_RX_FEATURE;
            }
            t.select_driver_features(0);
            t.set_driver_features(low_features & allowed);
            p.barrier();
            t.select_driver_features(1);
            t.set_driver_features(1);
            p.barrier();
            t.set_status(3 | 8);
            p.barrier();
            if t.status() & (8 | 64 | 128) != 8 {
                return Err(Error::Features);
            }
            Ok(())
        })();
        if result.is_err() && t.recheck_net_binding().is_ok() {
            t.fail();
            p.barrier();
        }
        result
    }

    fn read_mac(t: &Transport, p: &impl Platform) -> Result<NicBinding, Error> {
        for _ in 0..8 {
            let generation = t.config_generation();
            p.barrier();
            let mut mac = [0; 6];
            for (i, byte) in mac.iter_mut().enumerate() {
                *byte = t.read_config_u8(i)?;
            }
            p.barrier();
            if generation == t.config_generation() {
                return if mac[0] & 1 == 0 && mac != [0; 6] {
                    Ok(NicBinding { mac, generation })
                } else {
                    Err(Error::Response)
                };
            }
        }
        Err(Error::Device)
    }

    fn fail(&mut self, p: &impl Platform) {
        self.failed = true;
        if self.binding.recheck(&self.transport, p).is_ok() {
            self.transport.fail();
            p.barrier();
        }
    }

    fn healthy(&mut self, p: &impl Platform) -> Result<(), Error> {
        if self.failed || self.binding.recheck(&self.transport, p).is_err() {
            // An old completion cannot retire the descriptor after the
            // original function or interface address has been lost.
            self.failed = true;
            return Err(Error::Device);
        }
        if self.transport.status() != 15 {
            self.fail(p);
            return Err(Error::Device);
        }
        Ok(())
    }

    fn completion(&mut self, rx: bool, p: &impl Platform) -> Result<Option<usize>, Error> {
        self.healthy(p)?;
        let result = if rx {
            self.rx.poll(true, p)
        } else {
            self.tx.poll(false, p)
        };
        if result.is_err() {
            self.fail(p);
        }
        if matches!(result, Ok(Some(_))) {
            self.transport.acknowledge_interrupt();
        }
        result
    }
    /// The single native TX DMA buffer is no longer in flight only after a
    /// verified device used-ring completion. A poisoned driver cannot certify
    /// quiescence by timeout or software reset.
    pub fn tx_quiescent(&self) -> bool {
        !self.failed && !self.tx.pending
    }
    pub fn mac(&self) -> [u8; 6] {
        self.binding.mac
    }
    /// Publish one complete Ethernet frame (14..=1514 bytes, without FCS).
    /// Ok means queued, not delivered; Busy never changes the in-flight packet.
    pub fn send(&mut self, frame: &[u8], platform: &impl Platform) -> Result<(), Error> {
        self.healthy(platform)?;
        if self.tx.pending {
            return Err(Error::Busy);
        }
        if !(14..=MAX_FRAME).contains(&frame.len()) {
            return Err(Error::Address);
        }
        // Even an idle ring must reject unsolicited/replayed used records before
        // a new descriptor is exposed, rather than treating them as its result.
        self.completion(false, platform)?;
        self.tx.memory.request.clear_prefix(HEADER);
        self.tx.memory.request.copy_prefix_from(HEADER, frame);
        self.tx.post(HEADER + frame.len(), platform)?;
        if let Err(error) = self.transport.notify(self.tx.notification) {
            self.fail(platform);
            return Err(error);
        }
        Ok(())
    }
    /// Poll once: true consumes one TX completion and returns its single credit.
    /// A silent device retains ownership indefinitely; this method never waits.
    pub fn poll_tx(&mut self, platform: &impl Platform) -> Result<bool, Error> {
        Ok(self.completion(false, platform)?.is_some())
    }
    /// Poll once and validate a received packet, retaining it until receive.
    /// A quiet network is normal and has no RX timeout. No buffer is rearmed here.
    pub fn poll_rx(&mut self, platform: &impl Platform) -> Result<bool, Error> {
        if let Some(length) = self.completion(true, platform)? {
            // SAFETY: a validated used record has returned the single RX buffer.
            unsafe {
                self.rx.dma.sync(
                    self.rx.memory.response.address(),
                    self.rx.dma.response_acquire_len(length, BUFFER),
                    DmaSync::Acquire,
                    platform,
                )
            };
            platform.barrier();
            let m = &self.rx.memory.response;
            // Modern virtio_net_hdr always includes num_buffers, even without
            // MRG_RXBUF. This single-buffer MTU profile accepts exactly one;
            // without MRG_RXBUF the device must also report exactly one.
            let header = m.get16(0);
            let flags = header as u8;
            let gso_type = (header >> 8) as u8;
            // §5.1.6.4.2 requires ignoring unknown flag bits. The recognized
            // NEEDS_CSUM, DATA_VALID and RSC_INFO features are not negotiated.
            if flags & (1 | 2 | 4) != 0 || gso_type != 0 || m.get16(10) != 1 {
                self.fail(platform);
                return Err(Error::Response);
            }
            self.received = Some(length - HEADER);
        }
        Ok(self.received.is_some())
    }
    /// Copy a validated frame, consume its RX credit, and post the next buffer.
    /// A short output returns Address and retains the complete packet for retry.
    pub fn receive(
        &mut self,
        output: &mut [u8],
        platform: &impl Platform,
    ) -> Result<Option<usize>, Error> {
        self.poll_rx(platform)?;
        let Some(length) = self.received else {
            return Ok(None);
        };
        if output.len() < length {
            return Err(Error::Address);
        }
        for (i, byte) in output[..length].iter_mut().enumerate() {
            // SAFETY: CPU owns the completed RX page, and length was bounded by
            // the advertised descriptor capacity before any packet was exposed.
            *byte = unsafe {
                core::ptr::read_volatile(
                    (self.rx.memory.response.address() + HEADER + i) as *const u8,
                )
            };
        }
        self.healthy(platform)?;
        self.received = None;
        self.rx.post(BUFFER, platform)?;
        if let Err(error) = self.transport.notify(self.rx.notification) {
            self.fail(platform);
            return Err(error);
        }
        Ok(Some(length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use core::{
        cell::Cell,
        ptr::{read_volatile, write_volatile},
    };
    use std::{boxed::Box, cell::RefCell, vec::Vec};

    struct Host {
        mmio: &'static Page,
        features: u64,
        selected: Cell<u32>,
        ready: RefCell<[u32; 2]>,
        negotiated: RefCell<Vec<(u32, u32)>>,
        queue_desc: RefCell<[u64; 2]>,
        reject_features: bool,
        tx_max: u32,
        bad_dma: bool,
        unstable_mac: bool,
        cache: crate::DmaCache,
        saw_driver_ok: Cell<bool>,
        early_notify: Cell<bool>,
        clock: Cell<u64>,
        keep_rx_ready_on_reset: bool,
    }
    // SAFETY: tests serialize a fake device with driver accesses to pinned pages.
    // DMA is emulated only through volatile accesses at valid descriptor addresses.
    unsafe impl Platform for Host {
        fn physical(&self, address: usize, _: usize) -> Result<u64, Error> {
            Ok(address as u64 + u64::from(self.bad_dma))
        }
        unsafe fn sync(&self, _: usize, _: usize) {}
        fn dma_cache(&self, _: u32) -> crate::DmaCache {
            self.cache
        }
        fn now_ms(&self) -> u64 {
            self.clock.get()
        }
        fn barrier(&self) {
            let m = self.mmio;
            if !self.saw_driver_ok.get() && m.get32(0x50) != u32::MAX {
                self.early_notify.set(true);
            }
            if m.get32(0x70) == 15 {
                self.saw_driver_ok.set(true);
            }
            if self.unstable_mac {
                m.put32(0xfc, m.get32(0xfc).wrapping_add(1));
            }
            let selector = m.get32(0x14);
            m.put32(
                0x10,
                if selector == 0 {
                    self.features as u32
                } else {
                    (self.features >> 32) as u32
                },
            );
            if m.get32(0x70) == 3 {
                self.negotiated
                    .borrow_mut()
                    .push((m.get32(0x24), m.get32(0x20)));
            }
            if self.reject_features && m.get32(0x70) & 8 != 0 {
                m.put32(0x70, m.get32(0x70) & !8);
            }
            let selected = m.get32(0x30);
            if selected < 2 {
                if selected != self.selected.get() {
                    self.ready.borrow_mut()[self.selected.get() as usize] = m.get32(0x44);
                    self.selected.set(selected);
                    m.put32(0x44, self.ready.borrow()[selected as usize]);
                }
                if self.saw_driver_ok.get() && m.get32(0x70) == 0 {
                    let ready = [u32::from(self.keep_rx_ready_on_reset), 0];
                    *self.ready.borrow_mut() = ready;
                    m.put32(0x44, ready[selected as usize]);
                    self.clock.set(self.clock.get() + 1);
                }
                m.put32(0x34, if selected == 1 { self.tx_max } else { 8 });
                if m.get32(0x44) == 1 {
                    self.queue_desc.borrow_mut()[selected as usize] =
                        u64::from(m.get32(0x80)) | (u64::from(m.get32(0x84)) << 32);
                }
            }
        }
    }
    fn host(features: u64) -> Host {
        let mmio = Box::leak(Box::new(Page::zeroed()));
        mmio.put32(0, 0x74726976);
        mmio.put32(4, 2);
        mmio.put32(8, 1);
        mmio.put32(0x34, 8);
        mmio.put32(0x50, u32::MAX);
        for (i, b) in [2, 0x11, 0x22, 0x33, 0x44, 0x55].iter().enumerate() {
            mmio.put8(0x100 + i, *b);
        }
        Host {
            mmio,
            features,
            selected: Cell::new(0),
            ready: RefCell::new([0; 2]),
            negotiated: RefCell::new(Vec::new()),
            queue_desc: RefCell::new([0; 2]),
            reject_features: false,
            tx_max: 8,
            bad_dma: false,
            unstable_mac: false,
            cache: crate::DmaCache::Coherent,
            saw_driver_ok: Cell::new(false),
            early_notify: Cell::new(false),
            clock: Cell::new(0),
            keep_rx_ready_on_reset: false,
        }
    }
    fn initialize(h: &Host) -> Result<Net, Error> {
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        Net::initialize(
            t,
            Box::leak(Box::new(QueueMemory::zeroed())),
            Box::leak(Box::new(QueueMemory::zeroed())),
            h,
        )
    }
    fn fixture() -> (Net, Host) {
        let h = host((1 << 32) | (1 << 5) | (1 << 15) | (1 << 0));
        let n = initialize(&h).unwrap();
        (n, h)
    }

    #[test]
    fn native_net_negotiates_only_mac_and_version_one() {
        let mut h = host(u64::MAX);
        h.tx_max = 16;
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            mac,
            &h,
        )
        .unwrap();
        assert_eq!(net.mac(), mac);
        assert!(h.negotiated.borrow().contains(&(0, 1 << 5)));
        assert!(!h.negotiated.borrow().contains(&(0, (1 << 15) | (1 << 5))));
        assert_eq!(h.mmio.get32(0x70), 15);
    }

    #[test]
    fn native_net_rejects_a_mac_other_than_the_configured_value_before_queues() {
        let h = host(u64::MAX);
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        assert!(matches!(
            BatchedNet::initialize_native(
                t,
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                [2, 0, 0, 0, 0, 1],
                &h,
            ),
            Err(Error::Device)
        ));
        assert_eq!(*h.queue_desc.borrow(), [0; 2]);
        assert_ne!(h.mmio.get32(0x70) & 128, 0);
    }

    #[test]
    fn native_net_refuses_fresh_dma_while_an_old_queue_stays_ready() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut h = host(u64::MAX);
        h.keep_rx_ready_on_reset = true;
        h.saw_driver_ok.set(true);
        h.mmio.put32(0x70, 15);
        h.mmio.put32(0x44, 1);
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        assert!(matches!(
            BatchedNet::initialize_native(
                t,
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                mac,
                &h,
            ),
            Err(Error::Timeout)
        ));
        assert_eq!(*h.queue_desc.borrow(), [0; 2]);
        assert_eq!(h.mmio.get32(0x70), 0);
        assert_eq!(*h.ready.borrow(), [1, 0]);
    }

    #[test]
    fn native_binding_loss_rejects_tx_and_holds_both_queues_without_a_reset() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let h = host(u64::MAX);
        // SAFETY: the test exclusively owns the mapped fake device and queues.
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            mac,
            &h,
        )
        .unwrap();
        net.send(&[0; 14], &h).unwrap();
        assert!(net.fenced_chains().is_none());
        let before = net.notify_stats();
        // Status still says DRIVER_OK, but the function no longer matches.
        h.mmio.put32(8, 2);
        assert_eq!(net.send(&[0; 14], &h), Err(Error::Device));
        assert_eq!(net.notify_stats().published, before.published);
        let held = net.fenced_chains().unwrap();
        assert_eq!(
            held.iter().flatten().flatten().count(),
            usize::from(before.inflight)
        );
        assert!(held[0][0].is_some() && held[1][0].is_some());
        assert!(net.stopped_chains().is_none());
        assert_eq!(h.mmio.get32(0x70), 15, "never write to the replacement");
        h.mmio.put32(8, 1);
        assert_eq!(net.poll_tx(&h), Err(Error::Device));
        assert_eq!(net.stop_native(19, &h), Err(Error::Device));
        assert_eq!(net.fenced_chains(), Some(held));
        assert!(!net.tx_quiescent());
    }

    #[test]
    fn native_stop_stops_polling_at_the_paid_checkpoint_and_keeps_custody() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut h = host(u64::MAX);
        h.keep_rx_ready_on_reset = true;
        // SAFETY: the test exclusively owns the mapped fake device and queues.
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            mac,
            &h,
        )
        .unwrap();
        net.send(&[0; 14], &h).unwrap();
        net.fence_native(&h);
        let before = net.fenced_chains();
        let mut checks = 0;
        let stopped = net.stop_native_with_checkpoint(19, &h, || {
            checks += 1;
            if checks < 3 {
                Ok(())
            } else {
                Err(Error::Exhausted)
            }
        });
        assert_eq!(stopped, Err(Error::Exhausted));
        assert_eq!(checks, 3);
        assert_eq!(net.stopped_chains(), before);
        assert_eq!(net.stop_native(19, &h), Err(Error::Busy));
        assert!(!net.tx_quiescent());
    }

    #[test]
    fn native_stop_proves_both_queues_and_keeps_inflight_dma_accounted() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let h = host(u64::MAX);
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            mac,
            &h,
        )
        .unwrap();
        net.send(&[0; 14], &h).unwrap();
        let owned = net.notify_stats().inflight;
        assert!(net.stopped_chains().is_none());
        net.fence_native(&h);
        let before_reset = net.fenced_chains().unwrap();
        assert!(net.stopped_chains().is_none());
        let proofs = net.stop_native(19, &h).unwrap();
        let custody = net.stopped_chains().unwrap();
        assert_eq!(custody, before_reset);
        assert_eq!(
            custody.iter().flatten().flatten().count(),
            usize::from(owned)
        );
        for (slot, chain) in custody[0].iter().flatten().enumerate() {
            assert_eq!((chain.token.slot, chain.token.generation), (slot as u8, 1));
            assert_eq!(chain.state, crate::queue::RetainedState::Published);
        }
        assert_eq!(custody[1][0].unwrap().token.generation, 1);
        assert_eq!(*h.ready.borrow(), [0, 0]);
        assert_eq!(h.mmio.get32(0x70), 0);
        for (index, proof) in proofs.iter().enumerate() {
            let wire = proof.encode();
            assert_eq!(&wire[..8], &[0x50, 0x52, 0x59, 0x43, 1, 0, 64, 0]);
            assert_eq!(&wire[8..16], &19u64.to_le_bytes());
            assert_eq!(&wire[16..20], &1u32.to_le_bytes());
            assert_eq!(&wire[20..22], &(index as u16).to_le_bytes());
            assert_eq!(&wire[48..56], &[0; 8]);
        }
        h.clock.set(200);
        assert_eq!(net.stop_native(19, &h), Err(Error::Busy));
        assert_eq!(h.clock.get(), 200);
        assert_eq!(net.stop_native(20, &h), Err(Error::Busy));
        assert_eq!(net.send(&[0; 14], &h), Err(Error::Device));
        assert_eq!(net.notify_stats().inflight, owned);
        assert_eq!(net.stopped_chains(), Some(custody));
        assert!(!net.tx_quiescent());
    }

    #[test]
    fn native_stop_requires_queueready_from_every_queue_before_deadline() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut h = host(u64::MAX);
        h.keep_rx_ready_on_reset = true;
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            mac,
            &h,
        )
        .unwrap();
        let inflight = net.notify_stats().inflight;
        assert_eq!(net.stop_native(19, &h), Err(Error::Timeout));
        assert_eq!(h.mmio.get32(0x70), 0);
        assert_eq!(*h.ready.borrow(), [1, 0]);
        h.keep_rx_ready_on_reset = false;
        assert_eq!(net.stop_native(19, &h), Err(Error::Busy));
        assert_eq!(net.notify_stats().inflight, inflight);
        assert_eq!(net.poll_rx(&h), Err(Error::Device));
    }

    #[test]
    fn terminal_mmio_reset_observes_each_net_queue_after_abandoned_owner() {
        let mac = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        for keep_rx in [false, true] {
            let mut h = host(u64::MAX);
            let transport = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
            let _abandoned = BatchedNet::initialize_native(
                transport,
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
                mac,
                &h,
            )
            .unwrap();
            assert_eq!(h.ready.borrow()[0], 1);
            assert_eq!(h.selected.get(), 1);
            assert_eq!(h.mmio.get32(0x44), 1);
            h.keep_rx_ready_on_reset = keep_rx;
            let region = crate::MappedRegion {
                base: h.mmio.address(),
                len: 4096,
            };
            // SAFETY: the original owner will never touch this transport again.
            let observation = unsafe { Transport::terminal_mmio_reset(region, 1, &[0, 1], &h) };
            assert_eq!(h.mmio.get32(0x70), 0);
            assert_eq!(*h.ready.borrow(), [u32::from(keep_rx), 0]);
            if keep_rx {
                assert_eq!(observation, Err(Error::Timeout));
            } else {
                assert!(observation.is_ok());
            }
        }
    }

    fn complete(r: &Ring, id: u32, length: u32, advance: u16) {
        let at = 4 + usize::from(r.used % 8) * 8;
        r.memory.used.put32(at, id);
        r.memory.used.put32(at + 4, length);
        r.memory.used.put16(2, r.used.wrapping_add(advance));
    }
    fn packet(n: &Net, flags: u8, gso: u8, buffers: u16, frame: &[u8]) {
        // Device follows the address in the actual posted RX descriptor.
        let d = n.rx.memory.desc.address() + usize::from(n.rx.id) * 16;
        let address = u64::from_le(unsafe { read_volatile(d as *const u64) }) as usize;
        for i in 0..12 {
            unsafe {
                write_volatile((address + i) as *mut u8, 0);
            }
        }
        unsafe {
            write_volatile(address as *mut u8, flags);
            write_volatile((address + 1) as *mut u8, gso);
            write_volatile((address + 10) as *mut u16, buffers.to_le());
            for (i, b) in frame.iter().enumerate() {
                write_volatile((address + 12 + i) as *mut u8, *b);
            }
        }
        complete(&n.rx, u32::from(n.rx.id), (12 + frame.len()) as u32, 1);
    }

    #[test]
    fn desktop_nic_lost_identity_holds_pending_tx_without_touching_replacement() {
        for changed_mac in [false, true] {
            let (mut n, h) = fixture();
            h.mmio.put32(0xfc, 1);
            n.send(&[0; 64], &h).unwrap();
            complete(&n.tx, u32::from(n.tx.id), 0, 1);
            if changed_mac {
                h.mmio.put8(0x105, 0x77);
                h.mmio.put32(0xfc, 2);
            } else {
                h.mmio.put32(8, 2);
            }
            assert_eq!(n.poll_tx(&h), Err(Error::Device));
            assert!(n.tx.pending);
            assert!(!n.tx_quiescent());
            assert_eq!(h.mmio.get32(0x70), 15);
            h.mmio.put32(8, 1);
            h.mmio.put8(0x105, 0x55);
            assert_eq!(n.poll_tx(&h), Err(Error::Device));
            assert_eq!(n.send(&[0; 64], &h), Err(Error::Device));
        }
    }

    #[test]
    fn desktop_nic_short_rx_acquires_full_writable_descriptor() {
        std::thread_local! {
            static LAST: Cell<(usize,usize)> = const { Cell::new((0,0)) };
        }
        unsafe fn record(address: usize, bytes: usize, _: usize, op: DmaSync) {
            if op == DmaSync::Acquire {
                LAST.set((address, bytes));
            }
        }
        let mut h = host(u64::MAX);
        h.cache = crate::DmaCache::NonCoherent {
            line_bytes: 64,
            maintain: record,
        };
        let mut n = initialize(&h).unwrap();
        packet(&n, 0, 0, 1, &[0x5a; 14]);
        let mut out = [0xff; 64];
        assert_eq!(n.receive(&mut out, &h), Ok(Some(14)));
        assert_eq!(
            LAST.get(),
            (n.rx.memory.response.address(), BUFFER.next_multiple_of(64))
        );
        assert_eq!(out[..14], [0x5a; 14]);
        assert_eq!(out[14..], [0xff; 50]);
    }

    #[test]
    fn native_nic_reset_rechecks_even_wrapped_mac_generation_after_checkpoint() {
        let h = host(u64::MAX);
        // SAFETY: the host exclusively owns both the mapping and queues.
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            &h,
        )
        .unwrap();
        net.send(&[1; 64], &h).unwrap();
        let result = net.stop_native_with_checkpoint(1, &h, || {
            h.mmio.put8(0x105, 0x56);
            Ok(())
        });
        assert_eq!(result, Err(Error::Device));
        assert_eq!(h.mmio.get32(0x70), 15);
        let held = net.fenced_chains().unwrap();
        assert!(held[1][0].is_some());
        assert_eq!(net.stop_native(1, &h), Err(Error::Busy));
        assert_eq!(net.fenced_chains(), Some(held));
    }

    #[test]
    fn native_nic_mac_change_fences_inflight_without_writing_reset() {
        let h = host(u64::MAX);
        // SAFETY: the host owns the mapping and the permanent queues.
        let t = unsafe { Transport::attach(h.mmio.address(), 4096).unwrap() };
        let mut net = BatchedNet::initialize_native(
            t,
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            Box::leak(Box::new(crate::queue::BatchMemory::zeroed())),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            &h,
        )
        .unwrap();
        h.mmio.put32(0xfc, 1);
        net.send(&[1; 64], &h).unwrap();
        h.mmio.put8(0x105, 0x56);
        h.mmio.put32(0xfc, 2);
        assert_eq!(net.stop_native(1, &h), Err(Error::Device));
        assert!(net.fenced_chains().is_some());
        assert_eq!(h.mmio.get32(0x70), 15);
        h.mmio.put8(0x105, 0x55);
        assert_eq!(net.stop_native(1, &h), Err(Error::Device));
    }

    #[test]
    fn initializes_two_real_rings_with_mac_version_one_and_optional_mergeable() {
        let (n, h) = fixture();
        assert_eq!(n.mac(), [2, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(h.negotiated.borrow().contains(&(0, 32 | (1 << 15))));
        assert!(h.negotiated.borrow().contains(&(1, 1)));
        assert_eq!(
            *h.queue_desc.borrow(),
            [
                n.rx.memory.desc.address() as u64,
                n.tx.memory.desc.address() as u64
            ]
        );
        assert_eq!(h.mmio.get32(0x70), 15);
        assert_eq!(n.rx.memory.desc.get32(8), 1526);
        assert_eq!(n.rx.memory.desc.get16(12), 2);
        assert_eq!(n.rx.memory.avail.get16(2), 1);
        assert_eq!(n.tx.memory.avail.get16(2), 0);
        assert!(
            !h.early_notify.get(),
            "buffer notification before DRIVER_OK"
        );
    }
    #[test]
    fn initialization_failure_sets_failed_even_after_one_queue_was_configured() {
        for fault in 0..4 {
            let mut h = host((1 << 32) | 32);
            let expected = match fault {
                0 => {
                    h.tx_max = 0;
                    Error::Queue
                }
                1 => {
                    h.bad_dma = true;
                    Error::Address
                }
                2 => {
                    h.mmio.put8(0x100, 1);
                    Error::Response
                }
                _ => {
                    h.unstable_mac = true;
                    Error::Device
                }
            };
            assert!(matches!(initialize(&h), Err(e) if e == expected));
            assert_ne!(h.mmio.get32(0x70) & 128, 0);
            assert!(!h.saw_driver_ok.get());
        }
    }
    #[test]
    fn unexpected_status_reset_poisoned_without_republishing_owned_dma() {
        for status in [0, 3, 11, 15 | 64] {
            let (mut n, h) = fixture();
            n.send(&[0x55; 14], &h).unwrap();
            h.mmio.put32(0x70, status);
            assert_eq!(n.poll_tx(&h), Err(Error::Device));
            assert_eq!(n.poll_rx(&h), Err(Error::Device));
            assert_eq!(n.send(&[0x99; 14], &h), Err(Error::Device));
            assert_eq!(n.tx.memory.avail.get16(2), 1);
            assert_eq!(n.tx.memory.request.get16(12), 0x5555);
        }
    }
    #[test]
    fn split_ring_indices_wrap_without_replaying_or_losing_rx_tx_credits() {
        let (mut n, h) = fixture();
        n.tx.available = u16::MAX;
        n.tx.used = u16::MAX;
        n.tx.memory.used.put16(2, u16::MAX);
        n.send(&[0x55; 14], &h).unwrap();
        assert_eq!(n.tx.memory.avail.get16(2), 0);
        assert_eq!(n.tx.memory.avail.get16(18), 7);
        complete(&n.tx, 7, 0, 1);
        assert_eq!(n.poll_tx(&h), Ok(true));
        n.send(&[0x99; 14], &h).unwrap();
        assert_eq!(n.tx.memory.avail.get16(2), 1);
        complete(&n.tx, 0, 0, 1);
        assert_eq!(n.poll_tx(&h), Ok(true));
        n.rx.used = u16::MAX;
        packet(&n, 0, 0, 1, &[0xaa; 14]);
        assert_eq!(n.receive(&mut [0; 14], &h), Ok(Some(14)));
        assert_eq!(n.rx.used, 0);
    }
    #[test]
    fn rejects_wrong_device_missing_features_and_rejected_negotiation() {
        for features in [0, 1 << 32, 1 << 5] {
            let h = host(features);
            assert!(matches!(initialize(&h), Err(Error::Features)));
            assert_eq!(*h.queue_desc.borrow(), [0; 2]);
        }
        let h = host((1 << 32) | 32);
        h.mmio.put32(8, 2);
        assert!(matches!(initialize(&h), Err(Error::Device)));
        let mut h = host((1 << 32) | 32);
        h.reject_features = true;
        assert!(matches!(initialize(&h), Err(Error::Features)));
    }
    #[test]
    fn mergeable_feature_is_optional_but_only_one_buffer_frame_is_supported() {
        for offered in [0, 1 << 15] {
            let h = host((1 << 32) | 32 | offered | 1 | (1 << 7));
            let mut n = initialize(&h).unwrap();
            assert!(h.negotiated.borrow().contains(&(0, 32 | offered as u32)));
            assert_eq!(n.rx.memory.desc.get32(8), 1526);
            assert_eq!(n.rx.memory.avail.get16(2), 1);
            packet(&n, 0, 0, 1, &[0xa5; 1514]);
            let mut output = [0; 1514];
            assert_eq!(n.receive(&mut output, &h), Ok(Some(1514)));
            assert_eq!(output, [0xa5; 1514]);
            packet(&n, 0, 0, 2, &[0x55; 14]);
            assert_eq!(n.receive(&mut output, &h), Err(Error::Response));
            assert_eq!(output, [0xa5; 1514]);
            assert_eq!(n.rx.memory.avail.get16(2), 2);
            assert_eq!(n.send(&[0; 14], &h), Err(Error::Device));
        }
    }
    #[test]
    fn transmit_is_read_only_twelve_byte_header_and_busy_preserves_dma() {
        let (mut n, h) = fixture();
        let frame = [0xab; 14];
        n.send(&frame, &h).unwrap();
        assert_eq!(n.tx.memory.desc.get32(8), 26);
        assert_eq!(n.tx.memory.desc.get16(12), 0);
        // Follow the readable descriptor as a device would, catching a wrong
        // packet DMA address rather than only checking the CPU staging page.
        let address =
            u64::from_le(unsafe { read_volatile(n.tx.memory.desc.address() as *const u64) })
                as usize;
        for i in 0..26 {
            assert_eq!(
                unsafe { read_volatile((address + i) as *const u8) },
                if i < 12 { 0 } else { 0xab }
            );
        }
        assert_eq!(n.send(&[0xcd; 14], &h), Err(Error::Busy));
        assert_eq!(n.tx.memory.avail.get16(2), 1);
        assert_eq!(n.tx.memory.request.get16(12), 0xabab);
        assert_eq!(n.poll_tx(&h), Ok(false));
        complete(&n.tx, 0, 0, 1);
        assert_eq!(n.poll_tx(&h), Ok(true));
        assert_eq!(n.poll_tx(&h), Ok(false));
        n.send(&frame, &h).unwrap();
        assert_eq!(n.tx.memory.avail.get16(6), 1);
        complete(&n.tx, 1, 0, 1);
        assert_eq!(n.poll_tx(&h), Ok(true));
    }
    #[test]
    fn receives_frame_without_header_then_rearms_and_retains_on_short_output() {
        let (mut n, h) = fixture();
        assert_eq!(n.receive(&mut [0; 1514], &h), Ok(None));
        packet(&n, 0, 0, 1, &[0xa5; 14]);
        assert_eq!(n.poll_rx(&h), Ok(true));
        assert_eq!(n.rx.memory.avail.get16(2), 1);
        assert_eq!(n.receive(&mut [0xaa; 13], &h), Err(Error::Address));
        assert_eq!(n.rx.memory.avail.get16(2), 1);
        let mut output = [0xcc; 20];
        assert_eq!(n.receive(&mut output, &h), Ok(Some(14)));
        assert_eq!(&output[..14], &[0xa5; 14]);
        assert_eq!(&output[14..], &[0xcc; 6]);
        assert_eq!(n.rx.memory.avail.get16(2), 2);
        assert_eq!(n.rx.memory.avail.get16(6), 1);
        packet(&n, 0, 0, 1, &[0x5a; 1514]);
        assert_eq!(n.receive(&mut [0; 1514], &h), Ok(Some(1514)));
        assert_eq!(n.receive(&mut [0; 1514], &h), Ok(None));
    }
    #[test]
    fn silent_receive_never_times_out_or_reposts_owned_buffer() {
        let (mut n, h) = fixture();
        h.clock.set(u64::MAX);
        for _ in 0..16 {
            assert_eq!(n.poll_rx(&h), Ok(false));
        }
        assert_eq!(n.rx.memory.avail.get16(2), 1);
        n.send(&[0; 1514], &h).unwrap();
    }
    struct CachedUsed<'a> {
        host: &'a Host,
        used: &'a Page,
        phase: Cell<u8>,
    }
    // SAFETY: same pinned test DMA storage as Host. This adapter maintains a
    // CPU-visible shadow of a device completion on two 64-byte cache lines.
    unsafe impl Platform for CachedUsed<'_> {
        fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
            self.host.physical(address, len)
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            let index = self.used.address() + 2;
            let entry = self.used.address() + 60;
            let end = address.saturating_add(len);
            if self.phase.get() == 0 && address <= index && end >= index + 2 {
                self.phase.set(1);
            } else if self.phase.get() == 3 && address <= entry && end >= entry + 8 {
                self.phase.set(4);
            }
        }
        fn now_ms(&self) -> u64 {
            self.host.now_ms()
        }
        fn barrier(&self) {
            self.host.barrier();
            match self.phase.get() {
                1 => {
                    // Device publishes idx after the initial invalidate. The
                    // entry's second cache line still contains speculative old
                    // length=0 until a post-publication acquire+invalidate.
                    self.used.put16(2, 8);
                    self.phase.set(2);
                }
                2 => self.phase.set(3),
                4 => {
                    self.used.put32(60, 7);
                    self.used.put32(64, 26);
                    self.phase.set(5);
                }
                _ => {}
            }
        }
    }
    #[test]
    fn acquires_used_index_then_invalidates_split_cache_line_entry() {
        let (mut n, h) = fixture();
        for _ in 0..7 {
            packet(&n, 0, 0, 1, &[0x55; 14]);
            assert_eq!(n.receive(&mut [0; 14], &h), Ok(Some(14)));
        }
        packet(&n, 0, 0, 1, &[0xa5; 14]);
        n.rx.memory.used.put16(2, 7);
        n.rx.memory.used.put32(60, 7);
        n.rx.memory.used.put32(64, 0); // Stale cache line, valid ID on first line.
        // Borrow the page through its stable raw pointer, just as device DMA
        // stays independent of the driver's exclusive queue owner.
        let used = &n.rx.memory.used as *const Page;
        let cached = CachedUsed {
            host: &h,
            used: unsafe { &*used },
            phase: Cell::new(0),
        };
        let mut output = [0; 14];
        assert_eq!(n.receive(&mut output, &cached), Ok(Some(14)));
        assert_eq!(output, [0xa5; 14]);
        assert_eq!(cached.phase.get(), 5);
        assert_eq!(n.rx.memory.avail.get16(2), 9);
    }
    #[test]
    fn unknown_receive_flags_do_not_prevent_frame_delivery_or_next_transmit() {
        for flags in [8, 16, 32, 64, 128, 248] {
            let (mut n, h) = fixture();
            packet(&n, flags, 0, 1, &[0xa5; 14]);
            let mut output = [0; 14];
            assert_eq!(n.receive(&mut output, &h), Ok(Some(14)));
            assert_eq!(output, [0xa5; 14]);
            assert_eq!(n.rx.memory.avail.get16(2), 2);
            assert_eq!(n.send(&[0; 14], &h), Ok(()));
        }
    }
    #[test]
    fn rejects_malformed_used_records_without_reusing_dma() {
        for (rx, id, len, advance) in [
            (true, 8, 26, 1),
            (true, 0, 25, 1),
            (true, 0, 1527, 1),
            (true, 0, 26, 2),
            (false, 8, 0, 1),
            (false, 0, 1, 1),
            (false, 0, 0, 2),
        ] {
            let (mut n, h) = fixture();
            n.send(&[0x55; 14], &h).unwrap();
            complete(if rx { &n.rx } else { &n.tx }, id, len, advance);
            let mut output = [0xaa; 1514];
            let result = if rx {
                n.receive(&mut output, &h).map(|_| false)
            } else {
                n.poll_tx(&h)
            };
            assert_eq!(result, Err(Error::Queue));
            assert_eq!(output, [0xaa; 1514]);
            assert_eq!(n.send(&[0x99; 14], &h), Err(Error::Device));
            assert_eq!(n.rx.memory.avail.get16(2), 1);
            assert_eq!(n.tx.memory.avail.get16(2), 1);
            assert_eq!(n.tx.memory.request.get16(12), 0x5555);
            assert_ne!(h.mmio.get32(0x70) & 128, 0);
        }
    }
    #[test]
    fn rejects_offloads_and_merged_receive_before_exposing_frame() {
        for (flags, gso, buffers) in [
            (1, 0, 1),
            (2, 0, 1),
            (4, 0, 1),
            (0x81, 0, 1),
            (0x82, 0, 1),
            (0x84, 0, 1),
            (0, 1, 1),
            (0, 0, 0),
            (0, 0, 2),
        ] {
            let (mut n, h) = fixture();
            packet(&n, flags, gso, buffers, &[0x5a; 14]);
            let mut output = [0xaa; 1514];
            assert_eq!(n.receive(&mut output, &h), Err(Error::Response));
            assert_eq!(output, [0xaa; 1514]);
            assert_eq!(n.rx.memory.avail.get16(2), 1);
            assert_eq!(n.poll_rx(&h), Err(Error::Device));
        }
    }
    #[test]
    fn replayed_completion_is_rejected_while_idle_or_after_rearm() {
        let (mut n, h) = fixture();
        n.send(&[0; 14], &h).unwrap();
        complete(&n.tx, 0, 0, 1);
        assert_eq!(n.poll_tx(&h), Ok(true));
        complete(&n.tx, 0, 0, 1);
        assert_eq!(n.send(&[1; 14], &h), Err(Error::Queue));
        assert_eq!(n.tx.memory.avail.get16(2), 1);
        let (mut n, h) = fixture();
        packet(&n, 0, 0, 1, &[0; 14]);
        n.receive(&mut [0; 14], &h).unwrap();
        complete(&n.rx, 0, 26, 1);
        assert_eq!(n.poll_rx(&h), Err(Error::Queue));
        assert_eq!(n.rx.memory.avail.get16(2), 2);
    }
    #[test]
    fn frame_bounds_and_device_fault_do_not_overwrite_transmit() {
        let (mut n, h) = fixture();
        assert_eq!(n.send(&[0; 13], &h), Err(Error::Address));
        assert_eq!(n.send(&[0; 1515], &h), Err(Error::Address));
        assert_eq!(n.tx.memory.avail.get16(2), 0);
        n.send(&[0x55; 14], &h).unwrap();
        h.mmio.put32(0x70, 15 | 64);
        assert_eq!(n.poll_tx(&h), Err(Error::Device));
        assert_eq!(n.receive(&mut [0; 1514], &h), Err(Error::Device));
        assert_eq!(n.send(&[0xaa; 14], &h), Err(Error::Device));
        assert_eq!(n.tx.memory.request.get16(12), 0x5555);
    }
}
