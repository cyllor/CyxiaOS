//! Exclusive PC device discovery and transfer to the shared service drivers.
//! The registry contains actual PCI resources. It never creates ARM MMIO nodes.
use cyxia_contracts::virtio::{Deployment, NativeDevice};
use cyxia_driver_virtio::{Error, MappedRegion, PciRegions, Transport};
use cyxia_platform_pc::pci::{self, Mechanism1, PciDevices, Region};
use core::sync::atomic::{AtomicBool, Ordering};

// One immutable cold assignment for the only supported system-disk owner.
// Recovery shares the same nonblocking guard for the PCI address/data ports.
static BLOCK_CONFIG_BUSY: AtomicBool = AtomicBool::new(false);
static mut BLOCK_BINDING: Option<(usize, pci::VirtioPciDevice)> = None;

fn with_block_binding<T>(
    f: impl FnOnce(&mut Option<(usize, pci::VirtioPciDevice)>) -> Result<T, Error>,
) -> Result<T, Error> {
    BLOCK_CONFIG_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| Error::Busy)?;
    // SAFETY: discovery is serialized at boot. After transfer this guard
    // serializes every access to BLOCK_BINDING and every recovery config cycle.
    let result = f(unsafe { &mut *core::ptr::addr_of_mut!(BLOCK_BINDING) });
    BLOCK_CONFIG_BUSY.store(false, Ordering::Release);
    result
}

pub(super) fn recheck_block(common: usize) -> Result<(), Error> {
    with_block_binding(|binding| {
        let (expected, device) = binding.as_ref().ok_or(Error::Unsupported)?;
        if common != *expected {
            return Err(Error::Device);
        }
        // SAFETY: the foreground polling owner excludes concurrent config
        // access using this guard; other functions have no runtime config users.
        let mut config = unsafe { Mechanism1::new() };
        pci::recheck_polling_binding(&mut config, device).map_err(|_| Error::Device)
    })
}

pub enum BindError {
    Ambiguous,
    Hardware(Error),
}

impl From<Error> for BindError {
    fn from(error: Error) -> Self {
        Self::Hardware(error)
    }
}

pub struct Devices {
    config: Mechanism1,
    discovered: PciDevices,
    claimed: u32,
}
impl Devices {
    /// # Safety
    /// CPU0 boot owns PCI configuration and every discovered VirtIO function;
    /// no driver or other CPU may access them before this registry transfers it.
    pub unsafe fn discover() -> Result<Self, pci::Error> {
        let mut config = unsafe { Mechanism1::new() };
        let discovered = pci::discover_bus(&mut config, 0)?;
        Ok(Self { config, discovered, claimed: 0 })
    }

    fn region(region: Region) -> Result<MappedRegion, Error> {
        let len = usize::try_from(region.len).map_err(|_| Error::Address)?;
        let base = crate::machine::runtime::map_device(region.base, region.len)
            .map_err(|_| Error::Address)?;
        Ok(MappedRegion { base, len })
    }

    /// Move one hardware function to its unique service owner. A failed attach
    /// quarantines that function; its DMA memory cannot be reused by a retry.
    pub fn take(&mut self, kind: NativeDevice) -> Result<Option<Transport>, BindError> {
        self.take_for(kind, Deployment::NATIVE)
    }

    pub fn take_for(
        &mut self,
        kind: NativeDevice,
        deployment: Deployment,
    ) -> Result<Option<Transport>, BindError> {
        let unclaimed = self
            .discovered
            .iter()
            .enumerate()
            .filter(|(slot, _)| self.claimed & (1u32 << slot) == 0)
            .map(|(slot, device)| (device.registration().kind(), (slot, *device)));
        let found = kind.select(unclaimed).map_err(|_| BindError::Ambiguous)?;
        let Some((slot, device)) = found else { return Ok(None) };
        device.registration().admit(deployment).map_err(|_| Error::Unsupported)?;
        self.claimed |= 1u32 << slot;
        let regions = PciRegions {
            device_id: device.device_id,
            common: Self::region(device.common)?,
            notify: Self::region(device.notify)?,
            isr: Self::region(device.isr)?,
            device: device.device.map(Self::region).transpose()?,
            notify_multiplier: device.notify_multiplier,
        };
        // This first PC integration deliberately uses bounded foreground polling.
        // Disable real PCI interrupt modes; do not fabricate IRQ completion.
        pci::enable_polling_for(&mut self.config, &device, deployment).map_err(|_| Error::Device)?;
        let transport = unsafe { Transport::attach_pci(regions)? };
        if kind == NativeDevice::Block {
            with_block_binding(|binding| {
                if binding.is_some() {
                    return Err(Error::Busy);
                }
                *binding = Some((regions.common.base, device));
                Ok(())
            })?;
        }
        Ok(Some(transport))
    }

    pub fn count(&self) -> usize { self.discovered.len() }
}
