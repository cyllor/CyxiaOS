use cyxia_contracts::virtio::{
    Deployment, DriverDomain, DriverSource, NativeDevice, Registration, RegistryError,
    VirtioFunction,
};

fn mmio(device: u32) -> VirtioFunction {
    VirtioFunction::Mmio {
        version: 2,
        vendor: 0x554d4551,
        device,
    }
}

fn pci(revision: u32, subsystem: u32) -> VirtioFunction {
    VirtioFunction::Pci {
        identity: 0x1042_1af4,
        class_revision: revision,
        subsystem,
    }
}

#[test]
fn both_modern_buses_resolve_to_the_registered_driver() {
    let mmio = Registration::resolve(mmio(2), Deployment::NATIVE).unwrap();
    let pci = Registration::resolve(pci(0x01_00_00_ff, 7), Deployment::NATIVE).unwrap();
    assert_eq!(mmio.kind(), NativeDevice::Block);
    assert_eq!(mmio.driver_id(), "cyxia.virtio.block");
    assert_eq!(pci.driver_id(), mmio.driver_id());
    assert!(Registration::resolve(mmio_for_unknown_version(), Deployment::NATIVE).is_err());
    for raw in [0x1001_1af4, 0x1042_8086, 0x107f_1af4] {
        let f = VirtioFunction::Pci {
            identity: raw,
            class_revision: 0,
            subsystem: 0,
        };
        assert_eq!(
            Registration::resolve(f, Deployment::NATIVE),
            Err(RegistryError::Unregistered)
        );
    }
}

fn mmio_for_unknown_version() -> VirtioFunction {
    VirtioFunction::Mmio {
        version: 1,
        vendor: 0x554d4551,
        device: 2,
    }
}

#[test]
fn revalidation_keeps_the_observed_function_and_revision() {
    let binding = Registration::resolve(pci(2, 5), Deployment::NATIVE).unwrap();
    assert_eq!(binding.recheck(pci(2, 5)), Ok(()));
    for other in [pci(1, 5), pci(2, 7), mmio(2)] {
        assert_eq!(binding.recheck(other), Err(RegistryError::IdentityChanged));
    }
}

#[test]
fn source_and_domain_are_independent_cold_admission_checks() {
    for (source, domain, error) in [
        (
            DriverSource::Native,
            DriverDomain::IsolatedEl0,
            RegistryError::ProxyClosed,
        ),
        (
            DriverSource::Native,
            DriverDomain::DirectIsolated,
            RegistryError::DirectIsolationUnavailable,
        ),
        (
            DriverSource::PortRust,
            DriverDomain::Kernel,
            RegistryError::SourceUnregistered,
        ),
        (
            DriverSource::LkcSource,
            DriverDomain::Kernel,
            RegistryError::SourceUnregistered,
        ),
    ] {
        assert_eq!(
            Registration::resolve(mmio(2), Deployment { source, domain }),
            Err(error)
        );
    }
}

#[test]
fn rust_port_selects_only_its_own_modern_qemu_rng() {
    let port = Deployment {
        source: DriverSource::PortRust,
        domain: DriverDomain::Kernel,
    };
    let result = Registration::resolve(mmio(4), port);
    if cfg!(feature = "port-rust-rng") {
        let r = result.unwrap();
        assert_eq!(r.driver_id(), "cyxia.virtio.rng.port-rust");
        assert_eq!(
            r.admit(Deployment::NATIVE),
            Err(RegistryError::SourceUnregistered)
        );
        assert_eq!(
            r.admit(Deployment::LINUX_EVENT_INDEX),
            Err(RegistryError::SourceUnregistered)
        );
    } else {
        assert_eq!(result, Err(RegistryError::SourceUnregistered));
    }
    assert!(Registration::resolve(pci(4, 0), port).is_err());
    assert!(Registration::resolve(mmio(2), port).is_err());
}

#[test]
fn only_an_explicit_compiled_profile_admits_the_linux_rng() {
    let linux = Deployment::LINUX_EVENT_INDEX;
    let native = Registration::resolve(mmio(4), Deployment::NATIVE).unwrap();
    assert_eq!(native.driver_id(), "cyxia.virtio.rng");
    assert_eq!(native.linux_profile(), None);
    assert_eq!(native.admit(linux), Err(RegistryError::SourceUnregistered));
    let selected = Registration::resolve(mmio(4), linux);
    if cfg!(feature = "linux-ring-compat") {
        let registered = selected.expect("compiled Linux MMIO RNG profile");
        assert_eq!(registered.driver_id(), "cyxia.virtio.rng.linux-event-idx");
        assert_eq!(
            registered.admit(Deployment::NATIVE),
            Err(RegistryError::SourceUnregistered)
        );
        let profile = registered.linux_profile().unwrap();
        assert_eq!(profile.domain, DriverDomain::Kernel);
        assert_eq!(profile.required_features, 1 << 29);
        assert_eq!(
            profile.profile_sha256,
            "3436028c4fd44e0cb85f228bb67fa365b89b2ffd797242e2e4425150ed0020b5"
        );
    } else {
        assert_eq!(selected, Err(RegistryError::SourceUnregistered));
    }
    for unsupported in [
        mmio(2),
        VirtioFunction::Mmio {
            version: 2,
            vendor: 0x1234,
            device: 4,
        },
        VirtioFunction::Mmio {
            version: 1,
            vendor: 0x554d4551,
            device: 4,
        },
        VirtioFunction::Pci {
            identity: 0x1044_1af4,
            class_revision: 0,
            subsystem: 0,
        },
    ] {
        assert!(Registration::resolve(unsupported, linux).is_err());
    }
    for (domain, error) in [
        (DriverDomain::IsolatedEl0, RegistryError::ProxyClosed),
        (
            DriverDomain::DirectIsolated,
            RegistryError::DirectIsolationUnavailable,
        ),
    ] {
        assert_eq!(
            Registration::resolve(mmio(4), Deployment { domain, ..linux }),
            Err(error)
        );
    }
}
