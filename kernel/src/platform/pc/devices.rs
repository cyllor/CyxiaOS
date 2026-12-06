//! Exclusive PC device discovery and transfer to the shared service drivers.
//! The registry contains actual PCI resources. It never creates ARM MMIO nodes.
use cyxia_contracts::virtio::{Deployment, NativeDevice};
use cyxia_driver_virtio::{Error, MappedRegion, PciRegions, Transport};
use cyxia_platform_pc::pci::{self, Mechanism1, PciDevices, Region};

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
        Ok(Some(unsafe { Transport::attach_pci(regions)? }))
    }

    pub fn count(&self) -> usize { self.discovered.len() }
}
