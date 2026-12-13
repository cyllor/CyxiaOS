//! Typed VirtIO register operations shared by modern MMIO and PCI transports.
//! PCI register widths and read-to-clear ISR semantics are preserved here.
use crate::{
    Error, Platform,
    reset::{RESET_DEADLINE_NS, RESET_POLL_LIMIT},
};
use core::{
    num::NonZeroU32,
    ptr::{read_volatile, write_volatile},
    sync::atomic::{AtomicU32, Ordering},
};

/// Boot-local identity allocated only during binding. Exhaustion closes new
/// bindings; polling, acknowledgement and terminal reset need no allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InstanceId(NonZeroU32);

impl InstanceId {
    pub(crate) fn allocate() -> Result<Self, Error> {
        static LAST: AtomicU32 = AtomicU32::new(0);
        let last = LAST
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?;
        Ok(Self(NonZeroU32::new(last + 1).unwrap()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedRegion {
    pub base: usize,
    pub len: usize,
}
impl MappedRegion {
    fn validate(self, minimum: usize, alignment: usize) -> Result<(), Error> {
        if self.base == 0
            || !self.base.is_multiple_of(alignment)
            || self.len < minimum
            || self.base.checked_add(self.len).is_none()
        {
            return Err(Error::Address);
        }
        Ok(())
    }
    fn at(self, offset: usize, size: usize) -> Result<usize, Error> {
        if offset.checked_add(size).is_none_or(|end| end > self.len) {
            return Err(Error::Address);
        }
        self.base.checked_add(offset).ok_or(Error::Address)
    }
}

/// A read-only snapshot of a modern MMIO function's identification registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioProbe {
    registers: MappedRegion,
    device_id: u32,
    vendor_id: u32,
}

impl MmioProbe {
    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    pub fn function(&self) -> cyxia_contracts::virtio::VirtioFunction {
        // Construction required the actual MMIO magic and version 2 header.
        cyxia_contracts::virtio::VirtioFunction::Mmio {
            version: 2,
            vendor: self.vendor_id,
            device: self.device_id,
        }
    }

    /// # Safety
    /// The board must own the function and its register mapping exclusively.
    pub unsafe fn bind(self) -> Result<Transport, Error> {
        use cyxia_contracts::virtio::{Deployment, Registration};
        let registration = Registration::resolve(self.function(), Deployment::NATIVE)
            .map_err(|_| Error::Unsupported)?;
        unsafe { self.bind_registered(registration) }
    }

    /// # Safety
    /// The board owns the function and its mapping exclusively through handoff.
    pub unsafe fn bind_registered(
        self,
        registration: cyxia_contracts::virtio::Registration,
    ) -> Result<Transport, Error> {
        registration
            .recheck(self.function())
            .map_err(|_| Error::Device)?;
        let current = unsafe { Transport::probe_mmio(self.registers)? };
        registration
            .recheck(current.function())
            .map_err(|_| Error::Device)?;
        Ok(Transport::mmio(self.registers, Some(registration)))
    }
}

/// Mapped, exclusively owned regions discovered from PCI vendor capabilities.
/// These are separate hardware resources, never an emulated MMIO register page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciRegions {
    pub device_id: u32,
    pub common: MappedRegion,
    pub notify: MappedRegion,
    pub isr: MappedRegion,
    pub device: Option<MappedRegion>,
    pub notify_multiplier: u32,
}

struct PciTransport {
    regions: PciRegions,
}
enum Backend {
    Mmio(MappedRegion, Option<cyxia_contracts::virtio::Registration>),
    Pci(PciTransport),
}
pub struct Transport {
    backend: Backend,
    binding: Option<InstanceId>,
    #[cfg(feature = "linux-ring-compat")]
    pub(crate) event_idx: bool,
    #[cfg(feature = "port-rust-rng")]
    port_ready: bool,
}

/// Created before a queue is enabled; publication never discovers a bad offset.
#[derive(Clone, Copy)]
pub(crate) struct Notification {
    owner: InstanceId,
    address: usize,
    value: u32,
    pci: bool,
}
impl Notification {
    pub(crate) fn index(self) -> u32 {
        self.value
    }
}

unsafe fn read8(address: usize) -> u8 {
    unsafe { read_volatile(address as *const u8) }
}
unsafe fn read16(address: usize) -> u16 {
    u16::from_le(unsafe { read_volatile(address as *const u16) })
}
unsafe fn read32(address: usize) -> u32 {
    u32::from_le(unsafe { read_volatile(address as *const u32) })
}
unsafe fn write8(address: usize, value: u8) {
    unsafe { write_volatile(address as *mut u8, value) }
}
unsafe fn write16(address: usize, value: u16) {
    unsafe { write_volatile(address as *mut u16, value.to_le()) }
}
unsafe fn write32(address: usize, value: u32) {
    unsafe { write_volatile(address as *mut u32, value.to_le()) }
}

impl Transport {
    /// The stable cold registration selected for this MMIO function.
    pub fn registered_driver_id(&self) -> Option<&'static str> {
        match self.backend {
            Backend::Mmio(_, Some(driver)) => Some(driver.driver_id()),
            _ => None,
        }
    }

    /// Attach the original modern MMIO transport.
    /// # Safety
    /// Caller owns the mapped device resource for the driver's entire lifetime,
    /// including failures, and serializes all queue/configuration accesses.
    pub unsafe fn attach(base: usize, len: usize) -> Result<Self, Error> {
        let region = MappedRegion { base, len };
        unsafe { Self::probe_mmio(region)? };
        Ok(Self::mmio(region, None))
    }

    fn mmio(
        region: MappedRegion,
        registration: Option<cyxia_contracts::virtio::Registration>,
    ) -> Self {
        Self {
            backend: Backend::Mmio(region, registration),
            binding: None,
            #[cfg(feature = "linux-ring-compat")]
            event_idx: false,
            #[cfg(feature = "port-rust-rng")]
            port_ready: false,
        }
    }

    /// Read the immutable transport header without taking queue ownership.
    /// # Safety
    /// The caller supplies a live mapped VirtIO MMIO resource. Reads of its
    /// identification registers must be permitted throughout this call.
    pub unsafe fn probe_mmio(region: MappedRegion) -> Result<MmioProbe, Error> {
        region.validate(0x200, 4)?;
        let base = region.base;
        if unsafe { read32(base) } != 0x74726976 || unsafe { read32(base + 4) } != 2 {
            return Err(Error::Unsupported);
        }
        Ok(MmioProbe {
            registers: region,
            device_id: unsafe { read32(base + 8) },
            vendor_id: unsafe { read32(base + 12) },
        })
    }

    /// # Safety
    /// The caller verified PCI identity and BAR ownership, mapped each region
    /// as ordered device memory, disabled unsupported interrupts, and enabled
    /// memory/bus-master access. These mappings and DMA pools must remain pinned
    /// through every error. No other CPU, IRQ handler or driver may access them.
    pub unsafe fn attach_pci(regions: PciRegions) -> Result<Self, Error> {
        regions.common.validate(56, 4)?;
        regions.notify.validate(2, 2)?;
        regions.isr.validate(1, 1)?;
        let config_minimum = cyxia_contracts::virtio::NativeDevice::from_id(regions.device_id)
            .ok_or(Error::Unsupported)?
            .minimum_config_bytes();
        if let Some(device) = regions.device {
            device.validate(config_minimum.max(1), 4)?;
        } else if config_minimum != 0 {
            return Err(Error::Address);
        }
        let ranges = [
            Some(regions.common),
            Some(regions.notify),
            Some(regions.isr),
            regions.device,
        ];
        for (i, first) in ranges.iter().enumerate() {
            if let Some(a) = first {
                for b in ranges[i + 1..].iter().flatten() {
                    if a.base < b.base + b.len && b.base < a.base + a.len {
                        return Err(Error::Address);
                    }
                }
            }
        }
        Ok(Self {
            backend: Backend::Pci(PciTransport { regions }),
            binding: None,
            #[cfg(feature = "linux-ring-compat")]
            event_idx: false,
            #[cfg(feature = "port-rust-rng")]
            port_ready: false,
        })
    }
    pub(crate) fn owner(&self) -> usize {
        match &self.backend {
            Backend::Mmio(r, _) => r.base,
            Backend::Pci(p) => p.regions.common.base,
        }
    }
    pub fn device_id(&self) -> u32 {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 8) },
            Backend::Pci(p) => p.regions.device_id,
        }
    }
    pub(crate) fn status(&self) -> u32 {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 0x70) },
            Backend::Pci(p) => u32::from(unsafe { read8(p.regions.common.base + 20) }),
        }
    }
    pub(crate) fn set_status(&mut self, value: u32) {
        if value == 0 {
            // A reset attempt fences every old queue even if readback fails.
            self.binding = None;
            #[cfg(feature = "linux-ring-compat")]
            {
                self.event_idx = false;
            }
            #[cfg(feature = "port-rust-rng")]
            {
                self.port_ready = false;
            }
        }
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x70, value) },
            Backend::Pci(p) => unsafe { write8(p.regions.common.base + 20, value as u8) },
        }
    }
    pub(crate) fn select_device_features(&mut self, bank: u32) {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x14, bank) },
            Backend::Pci(p) => unsafe { write32(p.regions.common.base, bank) },
        }
    }
    pub(crate) fn device_features(&self) -> u32 {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 0x10) },
            Backend::Pci(p) => unsafe { read32(p.regions.common.base + 4) },
        }
    }
    pub(crate) fn select_driver_features(&mut self, bank: u32) {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x24, bank) },
            Backend::Pci(p) => unsafe { write32(p.regions.common.base + 8, bank) },
        }
    }
    pub(crate) fn set_driver_features(&mut self, value: u32) {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x20, value) },
            Backend::Pci(p) => unsafe { write32(p.regions.common.base + 12, value) },
        }
    }
    pub(crate) fn config_generation(&self) -> u32 {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 0xfc) },
            Backend::Pci(p) => u32::from(unsafe { read8(p.regions.common.base + 21) }),
        }
    }
    fn config(&self) -> Result<MappedRegion, Error> {
        match &self.backend {
            Backend::Mmio(r, _) => Ok(MappedRegion {
                base: r.base + 0x100,
                len: r.len - 0x100,
            }),
            Backend::Pci(p) => p.regions.device.ok_or(Error::Address),
        }
    }
    pub(crate) fn read_config_u8(&self, offset: usize) -> Result<u8, Error> {
        Ok(unsafe { read8(self.config()?.at(offset, 1)?) })
    }
    pub(crate) fn read_config_u32(&self, offset: usize) -> Result<u32, Error> {
        if !offset.is_multiple_of(4) {
            return Err(Error::Address);
        }
        Ok(unsafe { read32(self.config()?.at(offset, 4)?) })
    }
    pub(crate) fn select_queue(&mut self, index: u32) -> Result<(), Error> {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x30, index) },
            Backend::Pci(p) => unsafe {
                write16(
                    p.regions.common.base + 22,
                    u16::try_from(index).map_err(|_| Error::Queue)?,
                )
            },
        }
        Ok(())
    }
    pub(crate) fn queue_max_size(&self) -> u32 {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 0x34) },
            Backend::Pci(p) => u32::from(unsafe { read16(p.regions.common.base + 24) }),
        }
    }
    pub(crate) fn queue_enabled(&self) -> bool {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { read32(r.base + 0x44) != 0 },
            Backend::Pci(p) => unsafe { read16(p.regions.common.base + 28) != 0 },
        }
    }
    pub(crate) fn set_queue_size(&mut self, size: u32) -> Result<(), Error> {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x38, size) },
            Backend::Pci(p) => unsafe {
                write16(
                    p.regions.common.base + 24,
                    u16::try_from(size).map_err(|_| Error::Queue)?,
                )
            },
        }
        Ok(())
    }
    pub(crate) fn set_queue_addresses(&mut self, desc: u64, avail: u64, used: u64) {
        for (mmio_offset, pci_offset, value) in
            [(0x80, 32, desc), (0x90, 40, avail), (0xa0, 48, used)]
        {
            let address = match &self.backend {
                Backend::Mmio(r, _) => r.base + mmio_offset,
                Backend::Pci(p) => p.regions.common.base + pci_offset,
            };
            unsafe {
                write32(address, value as u32);
                write32(address + 4, (value >> 32) as u32);
            }
        }
    }
    pub(crate) fn queue_notification(&mut self, index: u32) -> Result<Notification, Error> {
        let (address, pci) = match &self.backend {
            Backend::Mmio(r, _) => (r.base + 0x50, false),
            Backend::Pci(p) => {
                let selected = unsafe { read16(p.regions.common.base + 22) };
                if u32::from(selected) != index {
                    return Err(Error::Queue);
                }
                let offset = usize::from(unsafe { read16(p.regions.common.base + 30) })
                    .checked_mul(p.regions.notify_multiplier as usize)
                    .ok_or(Error::Address)?;
                let address = p.regions.notify.at(offset, 2)?;
                if !address.is_multiple_of(2) {
                    return Err(Error::Address);
                }
                (address, true)
            }
        };
        let owner = match self.binding {
            Some(id) => id,
            None => *self.binding.insert(InstanceId::allocate()?),
        };
        Ok(Notification {
            owner,
            address,
            value: index,
            pci,
        })
    }
    pub(crate) fn enable_queue(&mut self) {
        match &self.backend {
            Backend::Mmio(r, _) => unsafe { write32(r.base + 0x44, 1) },
            Backend::Pci(p) => unsafe { write16(p.regions.common.base + 28, 1) },
        }
    }
    pub(crate) fn check_queue(&self, notification: Notification) -> Result<(), Error> {
        (self.binding == Some(notification.owner))
            .then_some(())
            .ok_or(Error::Queue)
    }
    pub(crate) fn live_queue_generations(
        &self,
        notification: Notification,
        queue: InstanceId,
    ) -> Result<(u32, u32), Error> {
        self.check_queue(notification)?;
        if self.status() != 15 {
            return Err(Error::Device);
        }
        Ok((notification.owner.0.get(), queue.0.get()))
    }
    pub(crate) fn notify(&mut self, notification: Notification) -> Result<(), Error> {
        self.check_queue(notification)?;
        if notification.pci {
            unsafe {
                write16(notification.address, notification.value as u16);
            }
        } else {
            unsafe {
                write32(notification.address, notification.value);
            }
        }
        Ok(())
    }
    /// Serialized foreground owner only. PCI ISR reads clear the device status;
    /// callers must consume these returned facts rather than peek a PCI ISR.
    pub fn acknowledge_interrupt(&mut self) -> u8 {
        match &self.backend {
            Backend::Mmio(r, _) => {
                let flags = unsafe { read32(r.base + 0x60) } & 3;
                unsafe {
                    write32(r.base + 0x64, flags);
                }
                flags as u8
            }
            Backend::Pci(p) => unsafe { read8(p.regions.isr.base) & 3 },
        }
    }
    pub fn negotiate(&mut self, platform: &impl Platform) -> Result<(), Error> {
        self.require_native_profile()?;
        self.reset_for_negotiation(platform)?;
        self.negotiate_version_one(platform)
    }
    /// Wait for cold-reset status before feature negotiation. This does not
    /// certify queue/DMA cessation or authorize release of an old obligation.
    /// Keep the existing millisecond clock and bound a stalled clock by polls.
    pub(crate) fn reset_for_negotiation(&mut self, platform: &impl Platform) -> Result<(), Error> {
        self.set_status(0);
        platform.barrier();
        let start = platform.now_ms();
        let mut last = start;
        for _ in 0..RESET_POLL_LIMIT {
            let status = self.status();
            let now = platform.now_ms();
            if now < last
                || now
                    .checked_sub(start)
                    .is_none_or(|elapsed| elapsed >= RESET_DEADLINE_NS / 1_000_000)
            {
                return Err(Error::Timeout);
            }
            last = now;
            if status == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(Error::Timeout)
    }
    /// Negotiate VERSION_1 after a serialized reset proved the old queues off.
    pub(crate) fn negotiate_version_one(&mut self, platform: &impl Platform) -> Result<(), Error> {
        self.negotiate_split_ring(platform, 0)
    }

    /// Raw MMIO, PCI and registered native functions retain their native
    /// protocol. A selected Linux implementation must use its own negotiation.
    pub(crate) fn require_native_profile(&self) -> Result<(), Error> {
        #[cfg(any(feature = "linux-ring-compat", feature = "port-rust-rng"))]
        if let Backend::Mmio(_, Some(driver)) = self.backend
            && driver.linux_profile().is_some()
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    pub(crate) fn require_batch_profile(&self, index: u32) -> Result<(), Error> {
        if index == 0 {
            #[cfg(feature = "linux-ring-compat")]
            if self.event_idx {
                return Ok(());
            }
            #[cfg(feature = "port-rust-rng")]
            if self.port_ready {
                return Ok(());
            }
        }
        self.require_native_profile()
    }

    /// Only the opt-in dedicated entropy test function selects EVENT_IDX. Other
    /// native drivers retain their registered feature set in the same image.
    #[cfg(feature = "linux-ring-compat")]
    pub(crate) fn negotiate_linux_event_index(
        &mut self,
        platform: &impl Platform,
    ) -> Result<(), Error> {
        self.negotiate_registered_rng(
            cyxia_contracts::virtio::Deployment::LINUX_EVENT_INDEX,
            platform,
        )?;
        self.event_idx = true;
        Ok(())
    }

    #[cfg(feature = "port-rust-rng")]
    pub(crate) fn negotiate_port_rng(&mut self, platform: &impl Platform) -> Result<(), Error> {
        self.negotiate_registered_rng(
            cyxia_contracts::virtio::Deployment::PORT_RUST_RNG,
            platform,
        )?;
        self.port_ready = true;
        Ok(())
    }

    #[cfg(any(feature = "linux-ring-compat", feature = "port-rust-rng"))]
    fn negotiate_registered_rng(
        &mut self,
        deployment: cyxia_contracts::virtio::Deployment,
        platform: &impl Platform,
    ) -> Result<(), Error> {
        let registration = self.check_registered_rng(deployment)?;
        let profile = registration.linux_profile().ok_or(Error::Unsupported)?;
        if profile.required_features >> 33 != 0 {
            return Err(Error::Features);
        }
        let required = profile.required_features as u32;
        self.observe_mmio_reset(registration.kind().device_id(), &[0], platform, || Ok(()))?;
        self.negotiate_split_ring(platform, required)
    }

    #[cfg(any(feature = "linux-ring-compat", feature = "port-rust-rng"))]
    pub(crate) fn check_registered_rng(
        &self,
        deployment: cyxia_contracts::virtio::Deployment,
    ) -> Result<cyxia_contracts::virtio::Registration, Error> {
        let Backend::Mmio(region, Some(registration)) = self.backend else {
            return Err(Error::Unsupported);
        };
        registration
            .admit(deployment)
            .map_err(|_| Error::Unsupported)?;
        // SAFETY: this transport still owns the mapping returned by the board.
        let probe = unsafe { Self::probe_mmio(region)? };
        registration
            .recheck(probe.function())
            .map_err(|_| Error::Device)?;
        Ok(registration)
    }

    fn negotiate_split_ring(
        &mut self,
        platform: &impl Platform,
        required_low: u32,
    ) -> Result<(), Error> {
        self.set_status(3);
        self.select_device_features(1);
        platform.barrier();
        if self.device_features() & 1 == 0 {
            self.fail();
            return Err(Error::Features);
        }
        if required_low != 0 {
            self.select_device_features(0);
            platform.barrier();
            if self.device_features() & required_low != required_low {
                self.fail();
                return Err(Error::Features);
            }
        }
        self.select_driver_features(0);
        self.set_driver_features(required_low);
        self.select_driver_features(1);
        self.set_driver_features(1);
        platform.barrier();
        self.set_status(11);
        platform.barrier();
        if self.status() & (8 | 64 | 128) != 8 {
            self.fail();
            return Err(Error::Features);
        }
        Ok(())
    }
    pub fn start(&mut self, platform: &impl Platform) -> Result<(), Error> {
        self.require_batch_profile(0)?;
        match self.status() {
            15 => return Ok(()),
            11 => (),
            status if status & (64 | 128) != 0 => return Err(Error::Device),
            _ => return Err(Error::Features),
        }
        self.set_status(15);
        platform.barrier();
        if self.status() != 15 {
            self.fail();
            return Err(Error::Device);
        }
        Ok(())
    }
    pub fn fail(&mut self) {
        self.set_status(self.status() | 128);
    }

    /// Confirm hardware DMA cessation without inspecting a paused driver's
    /// software state. Success says nothing about an old request's result.
    ///
    /// # Safety
    /// `region` is the pinned, registered modern MMIO mapping. The caller
    /// permanently stopped every CPU and IRQ path that can access the device
    /// and is its sole terminal MMIO owner. `queues` names every queue that
    /// could own DMA in this boot. Abandoned queues and pages stay pinned.
    pub unsafe fn terminal_mmio_reset(
        region: MappedRegion,
        device_id: u32,
        queues: &[u16],
        platform: &impl Platform,
    ) -> Result<u64, Error> {
        if queues.is_empty() {
            return Err(Error::Queue);
        }
        let started = platform.now_ns();
        // SAFETY: the terminal owner has exclusive access to these registers.
        let mut transport = unsafe { Self::attach(region.base, region.len)? };
        transport.observe_mmio_reset_since(device_id, queues, platform, started, || Ok(()))
    }

    /// Confirm a reset with all named queues disabled. The serialized owner
    /// must hold every old queue fenced or have published none in this boot.
    /// One deadline covers status, readiness, and grant renewal.
    pub(crate) fn observe_mmio_reset(
        &mut self,
        device_id: u32,
        queues: &[u16],
        platform: &impl Platform,
        checkpoint: impl FnMut() -> Result<(), Error>,
    ) -> Result<u64, Error> {
        self.observe_mmio_reset_since(device_id, queues, platform, platform.now_ns(), checkpoint)
    }

    pub(crate) fn block_reset_backend(&self) -> crate::reset::BlockResetBackend {
        match self.backend {
            Backend::Mmio(..) => crate::reset::BlockResetBackend::ModernMmio,
            Backend::Pci(_) => crate::reset::BlockResetBackend::ModernPci,
        }
    }

    pub(crate) fn recheck_block_binding(&self, p: &impl Platform) -> Result<(), Error> {
        match self.backend {
            Backend::Pci(ref pci) if pci.regions.device_id == 2 => {
                p.recheck_pci_block_binding(pci.regions.common.base)
            }
            Backend::Mmio(region, registration) => {
                // SAFETY: the block session retains exclusive custody of this mapping.
                let current = unsafe { Self::probe_mmio(region)? };
                if current.device_id() != 2 {
                    return Err(Error::Device);
                }
                if let Some(driver) = registration {
                    driver
                        .recheck(current.function())
                        .map_err(|_| Error::Device)?;
                }
                Ok(())
            }
            _ => Err(Error::Device),
        }
    }

    /// The exclusive block driver negotiates a single request queue, index 0.
    /// Re-read its identity and selection; a missing PCI queue reads as disabled.
    pub(crate) fn block_queue_stopped(&mut self, p: &impl Platform) -> Result<bool, Error> {
        self.recheck_block_binding(p)?;
        if self.status() != 0 {
            return Ok(false);
        }
        self.select_queue(0)?;
        p.barrier();
        if let Backend::Pci(ref pci) = self.backend {
            let base = pci.regions.common.base;
            let count = unsafe { read16(base + 18) };
            if count == 0 || count == u16::MAX || unsafe { read16(base + 22) } != 0 {
                return Err(Error::Queue);
            }
        }
        let size = self.queue_max_size();
        if size < 2 || !size.is_power_of_two() {
            return Err(Error::Queue);
        }
        let disabled = !self.queue_enabled();
        p.barrier();
        self.recheck_block_binding(p)?;
        Ok(disabled && self.status() == 0)
    }

    /// VirtIO 1.2 §4.1.4.3.1–2, whole-function reset of the polled PCI
    /// block profile. Only the device may clear queue_enable. A fixed poll
    /// bound also handles clocks that stop advancing.
    pub(crate) fn observe_pci_block_reset(&mut self, p: &impl Platform) -> Result<u64, Error> {
        if !matches!(self.backend, Backend::Pci(_)) {
            return Err(Error::Unsupported);
        }
        let started = p.now_ns();
        self.recheck_block_binding(p)?;
        if p.now_ns()
            .checked_sub(started)
            .is_none_or(|dt| dt >= RESET_DEADLINE_NS)
        {
            return Err(Error::Timeout);
        }
        self.set_status(0);
        p.barrier();
        for _ in 0..RESET_POLL_LIMIT {
            let stopped = self.block_queue_stopped(p)?;
            let now = p.now_ns();
            if now
                .checked_sub(started)
                .is_none_or(|elapsed| elapsed >= RESET_DEADLINE_NS)
            {
                return Err(Error::Timeout);
            }
            if stopped {
                return Ok(now);
            }
            core::hint::spin_loop();
        }
        Err(Error::Timeout)
    }

    fn observe_mmio_reset_since(
        &mut self,
        device_id: u32,
        queues: &[u16],
        platform: &impl Platform,
        started: u64,
        mut checkpoint: impl FnMut() -> Result<(), Error>,
    ) -> Result<u64, Error> {
        if !matches!(self.backend, Backend::Mmio(..)) {
            return Err(Error::Unsupported);
        }
        let now_within_deadline = || {
            let now = platform.now_ns();
            now.checked_sub(started)
                .filter(|elapsed| *elapsed < RESET_DEADLINE_NS)
                .map(|_| now)
                .ok_or(Error::Timeout)
        };
        checkpoint()?;
        now_within_deadline()?;
        if device_id == 0 || self.device_id() != device_id {
            return Err(Error::Device);
        }
        self.set_status(0);
        platform.barrier();
        for _ in 0..RESET_POLL_LIMIT {
            checkpoint()?;
            now_within_deadline()?;
            if self.device_id() != device_id {
                return Err(Error::Device);
            }
            if self.status() == 0 {
                let mut disabled = true;
                for &queue in queues {
                    self.select_queue(u32::from(queue))?;
                    platform.barrier();
                    disabled &= !self.queue_enabled();
                }
                platform.barrier();
                if disabled && self.status() == 0 && self.device_id() == device_id {
                    return now_within_deadline();
                }
            }
            core::hint::spin_loop();
        }
        Err(Error::Timeout)
    }

    pub(crate) fn check_active(&self) -> Result<(), Error> {
        (self.status() == 15).then_some(()).ok_or(Error::Device)
    }
}

#[cfg(test)]
mod reset_tests;
