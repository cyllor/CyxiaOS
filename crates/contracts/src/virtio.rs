//! Read-only registration and cold matching of compiled modern VirtIO drivers.
//! A registration grants neither ownership of a function nor permission to map it.

use core::cmp::{Ordering, Reverse};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Instances {
    Singleton,
    Multiple,
}

// The offline package checker reads this same catalog. The discriminant of
// NativeDevice is an internal array index, never a machine or bus identifier.
macro_rules! native_catalog {
    ($(($name:ident, $id:literal, $driver:literal, $bytes:literal, $count:ident)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum NativeDevice { $($name),+ }

        static DRIVERS: &[DriverProfile] = &[
            $(DriverProfile {
                kind: NativeDevice::$name,
                id: $driver,
                device_id: $id,
                config_bytes: $bytes,
                instances: Instances::$count,
                source: DriverSource::Native,
                linux_profile: None,
                exact: None,
                priority: 0,
            }),+
        ];

        impl NativeDevice {
            pub const fn from_id(id: u32) -> Option<Self> {
                match id { $($id => Some(Self::$name),)+ _ => None }
            }
        }
    };
}
include!("virtio/native_catalog.rs");

#[cfg(any(feature = "linux-ring-compat", feature = "port-rust-rng"))]
macro_rules! source_catalog {
    ($table:ident; $(($kind:ident, $device:literal, $id:literal, $source:ident, $domain:ident,
        $version:literal, $vendor:literal, $bit:literal, $digest:literal)),+ $(,)?) => {
        $(const _: () = assert!(NativeDevice::$kind.device_id() == $device);)+
        static $table: &[DriverProfile] = &[
            $(DriverProfile {
                id: $id,
                source: DriverSource::$source,
                exact: Some(VirtioFunction::Mmio {
                    version: $version, vendor: $vendor, device: $device,
                }),
                linux_profile: Some(&LinuxCompatProfile {
                    domain: DriverDomain::$domain,
                    required_features: 1u64 << $bit,
                    profile_sha256: $digest,
                }),
                ..DRIVERS[NativeDevice::$kind as usize]
            }),+
        ];
    };
}
#[cfg(feature = "linux-ring-compat")]
macro_rules! compat_catalog {
    ($($entries:tt)*) => { source_catalog!(COMPAT_DRIVERS; $($entries)*); };
}
#[cfg(feature = "linux-ring-compat")]
include!("virtio/compat_catalog.rs");
#[cfg(not(feature = "linux-ring-compat"))]
const COMPAT_DRIVERS: &[DriverProfile] = &[];

#[cfg(feature = "port-rust-rng")]
macro_rules! port_catalog {
    ($($entries:tt)*) => { source_catalog!(PORT_DRIVERS; $($entries)*); };
}
#[cfg(feature = "port-rust-rng")]
include!("virtio/port_catalog.rs");
#[cfg(not(feature = "port-rust-rng"))]
const PORT_DRIVERS: &[DriverProfile] = &[];

/// Immutable bus header values from discovery. PCI identity packs the vendor
/// and device words exactly as returned by configuration read zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtioFunction {
    Mmio {
        version: u32,
        vendor: u32,
        device: u32,
    },
    Pci {
        identity: u32,
        class_revision: u32,
        subsystem: u32,
    },
}

impl VirtioFunction {
    fn kind(self) -> Option<NativeDevice> {
        let id = match self {
            Self::Mmio {
                version: 2, device, ..
            } => device,
            Self::Pci { identity, .. } if identity as u16 == 0x1af4 => {
                (identity >> 16).checked_sub(0x1040)?
            }
            _ => return None,
        };
        NativeDevice::from_id(id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverSource {
    Native,
    PortRust,
    LkcSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverDomain {
    Kernel,
    IsolatedEl0,
    DirectIsolated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deployment {
    pub source: DriverSource,
    pub domain: DriverDomain,
}

impl Deployment {
    pub const NATIVE: Self = Self {
        source: DriverSource::Native,
        domain: DriverDomain::Kernel,
    };
    pub const LINUX_EVENT_INDEX: Self = Self {
        source: DriverSource::LkcSource,
        domain: DriverDomain::Kernel,
    };
    pub const PORT_RUST_RNG: Self = Self {
        source: DriverSource::PortRust,
        domain: DriverDomain::Kernel,
    };

    fn check_domain(self) -> Result<(), RegistryError> {
        match self.domain {
            DriverDomain::IsolatedEl0 => Err(RegistryError::ProxyClosed),
            DriverDomain::DirectIsolated => Err(RegistryError::DirectIsolationUnavailable),
            DriverDomain::Kernel => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    Unregistered,
    Ambiguous,
    IdentityChanged,
    SourceUnregistered,
    ProxyClosed,
    DirectIsolationUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxCompatProfile {
    pub domain: DriverDomain,
    /// Required in addition to the modern transport's VERSION_1 feature.
    pub required_features: u64,
    /// SHA-256 of the canonical JSON package profile verified by DPT.
    pub profile_sha256: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DriverProfile {
    kind: NativeDevice,
    id: &'static str,
    device_id: u32,
    config_bytes: usize,
    instances: Instances,
    source: DriverSource,
    linux_profile: Option<&'static LinuxCompatProfile>,
    exact: Option<VirtioFunction>,
    priority: u16,
}

impl DriverProfile {
    fn rank(&self) -> (bool, Reverse<u16>, Reverse<&'static str>) {
        (
            self.exact.is_some(),
            Reverse(self.priority),
            Reverse(self.id),
        )
    }
}

/// A verified match in the immutable built-in registry. Mutable device/queue
/// ownership and reset obligations stay with the bus and transport owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Registration {
    driver: &'static DriverProfile,
    observed: VirtioFunction,
}

impl Registration {
    pub fn resolve(
        observed: VirtioFunction,
        deployment: Deployment,
    ) -> Result<Self, RegistryError> {
        Self::select(
            observed,
            deployment,
            DRIVERS.iter().chain(COMPAT_DRIVERS).chain(PORT_DRIVERS),
        )
    }

    fn select(
        observed: VirtioFunction,
        deployment: Deployment,
        drivers: impl IntoIterator<Item = &'static DriverProfile>,
    ) -> Result<Self, RegistryError> {
        deployment.check_domain()?;
        let kind = observed.kind().ok_or(RegistryError::Unregistered)?;
        let mut best: Option<&DriverProfile> = None;
        let mut ambiguous = false;
        let mut missing = RegistryError::Unregistered;
        for driver in drivers {
            if driver.kind != kind || driver.exact.is_some_and(|exact| exact != observed) {
                continue;
            }
            if driver.source != deployment.source
                || driver
                    .linux_profile
                    .is_some_and(|p| p.domain != deployment.domain)
            {
                missing = RegistryError::SourceUnregistered;
                continue;
            }
            match best.map(|prior| driver.rank().cmp(&prior.rank())) {
                None | Some(Ordering::Greater) => {
                    best = Some(driver);
                    ambiguous = false;
                }
                Some(Ordering::Equal) => ambiguous = true,
                Some(Ordering::Less) => (),
            }
        }
        if ambiguous {
            return Err(RegistryError::Ambiguous);
        }
        Ok(Self {
            driver: best.ok_or(missing)?,
            observed,
        })
    }

    pub fn kind(self) -> NativeDevice {
        self.driver.kind
    }
    pub fn driver_id(self) -> &'static str {
        self.driver.id
    }
    pub fn linux_profile(self) -> Option<&'static LinuxCompatProfile> {
        self.driver.linux_profile
    }

    pub fn admit(self, deployment: Deployment) -> Result<(), RegistryError> {
        deployment.check_domain()?;
        (deployment.source == self.driver.source)
            .then_some(())
            .ok_or(RegistryError::SourceUnregistered)
    }

    pub fn recheck(self, observed: VirtioFunction) -> Result<(), RegistryError> {
        if self.observed != observed {
            return Err(RegistryError::IdentityChanged);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AmbiguousDevice;

impl NativeDevice {
    pub const fn device_id(self) -> u32 {
        DRIVERS[self as usize].device_id
    }

    pub const fn minimum_config_bytes(self) -> usize {
        DRIVERS[self as usize].config_bytes
    }

    /// Singleton services require an unambiguous function. Input consumers
    /// claim separate enumerated functions, one per available source slot.
    pub fn select<T>(
        self,
        candidates: impl IntoIterator<Item = (Self, T)>,
    ) -> Result<Option<T>, AmbiguousDevice> {
        let mut matches = candidates.into_iter().filter(|(kind, _)| *kind == self);
        let first = matches.next().map(|(_, candidate)| candidate);
        if DRIVERS[self as usize].instances == Instances::Singleton
            && first.is_some()
            && matches.next().is_some()
        {
            return Err(AmbiguousDevice);
        }
        Ok(first)
    }
}

#[cfg(test)]
mod tests {
    use super::{AmbiguousDevice, NativeDevice::*};

    #[test]
    fn catalog_entries_have_unique_ids_and_device_classes() {
        for (n, driver) in super::DRIVERS.iter().enumerate() {
            assert!(super::DRIVERS[..n].iter().all(|other| {
                other.id != driver.id
                    && other.kind != driver.kind
                    && other.device_id != driver.device_id
            }));
            assert_eq!(
                super::NativeDevice::from_id(driver.device_id),
                Some(driver.kind)
            );
        }
    }

    #[test]
    fn frozen_exact_rules_precede_class_fallbacks_and_consistently_break_ties() {
        use super::{
            Deployment, DriverDomain, DriverProfile, DriverSource, Instances, Registration,
            RegistryError, VirtioFunction,
        };
        const HW: VirtioFunction = VirtioFunction::Pci {
            identity: 0x1042_1af4,
            class_revision: 1,
            subsystem: 3,
        };
        const GENERIC: DriverProfile = DriverProfile {
            kind: Block,
            id: "ordinary",
            device_id: 2,
            config_bytes: 8,
            instances: Instances::Singleton,
            source: DriverSource::Native,
            linux_profile: None,
            exact: None,
            priority: 0,
        };
        const EXACT: DriverProfile = DriverProfile {
            id: "specific",
            exact: Some(HW),
            priority: 3,
            ..GENERIC
        };
        const FIRST: DriverProfile = DriverProfile {
            id: "specific-a",
            priority: 2,
            ..EXACT
        };
        const TIE: DriverProfile = DriverProfile {
            id: "specific-z",
            ..FIRST
        };
        const PORT: DriverProfile = DriverProfile {
            id: "port",
            source: DriverSource::PortRust,
            ..EXACT
        };
        let resolve = |entries| Registration::select(HW, Deployment::NATIVE, entries);
        for candidates in [
            &[PORT, GENERIC, TIE, EXACT, FIRST][..],
            &[FIRST, EXACT, GENERIC, PORT, TIE],
        ] {
            assert_eq!(resolve(candidates).unwrap().driver_id(), "specific-a");
        }
        assert_eq!(
            resolve(&[GENERIC, FIRST, FIRST]),
            Err(RegistryError::Ambiguous)
        );
        assert_eq!(
            resolve(&[GENERIC, GENERIC, FIRST]).unwrap().driver_id(),
            "specific-a"
        );
        let different = VirtioFunction::Pci {
            identity: 0x1042_1af4,
            class_revision: 2,
            subsystem: 3,
        };
        assert_eq!(
            Registration::select(different, Deployment::NATIVE, &[EXACT, GENERIC])
                .unwrap()
                .driver_id(),
            "ordinary"
        );
        let port = Deployment {
            source: DriverSource::PortRust,
            domain: DriverDomain::Kernel,
        };
        assert_eq!(
            Registration::select(HW, port, &[EXACT, PORT])
                .unwrap()
                .driver_id(),
            "port"
        );
    }

    #[test]
    fn native_profiles_refuse_ambiguous_singletons_in_either_order() {
        for kind in [Network, Block, Entropy, Display] {
            for order in [[1, 2], [2, 1]] {
                assert_eq!(
                    kind.select([(kind, order[0]), (Input, 0), (kind, order[1])]),
                    Err(AmbiguousDevice)
                );
            }
            assert_eq!(kind.select([(Input, 0), (kind, 7)]), Ok(Some(7)));
            assert_eq!(kind.select([(Input, 7)]), Ok(None));
        }
        assert_eq!(
            Input.select([(Entropy, 0), (Input, 9), (Input, 11)]),
            Ok(Some(9))
        );
    }
}
