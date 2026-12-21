use super::*;
use crate::control_plane::Identity;
use crate::security::{
    linux_process::Registration,
    linux_vm::{Call, Protection},
    offline_config_v1::SIGNATURE_LABEL,
    syscall_binding::Dispatch,
};
use ed25519_dalek::{Signer, SigningKey};

const HOLDER: Identity = Identity {
    id: 22,
    generation: 19,
};
const ROOT_ASID: u64 = (0xa0u64 << 48) | 0x0010_0000;
const PACKAGE: [u8; 32] = [21; 32];
const SVC: u64 = 0x5600_0000;

// Actual offline-policy and package signatures, using only public admission
// APIs. The test fixture does not fabricate a verification token or binding.
pub(super) fn with_catalog(
    run: impl FnOnce(&PinnedStartupCatalog<'_>, &VerifiedOfflineConfig<'_>, &SigningKey),
) {
    let mut rules = [0; 80];
    rules[..32].copy_from_slice(&[
        0x55, 0x52, 0x59, 0x43, 2, 0, 32, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 80, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ]);
    rules[32..].copy_from_slice(&[
        1, 0, 0, 0, 1, 0, 1, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 48, 0, 0, 0, 0, 0,
        0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0, 0, 0,
    ]);
    let rule_hash: [u8; 32] = Sha256::digest(rules).into();
    let security = profile::fixture(9, rule_hash);
    let keys = b"test-only key manifest bytes";
    let mut wire = [0; 577];
    wire[..8].copy_from_slice(&[0x46, 0x4f, 0x59, 0x43, 1, 0, 0, 1]);
    wire[8..12].copy_from_slice(&577u32.to_le_bytes());
    wire[12..16].copy_from_slice(&257u32.to_le_bytes());
    wire[16..32].fill(1);
    wire[32] = 1;
    wire[40] = 7;
    wire[48] = 9;
    wire[56] = 2;
    wire[64..96].copy_from_slice(&rule_hash);
    wire[96..128].copy_from_slice(&Sha256::digest(security));
    wire[128..160].copy_from_slice(&Sha256::digest(keys));
    for (i, principal) in wire[256..512].chunks_exact_mut(16).enumerate() {
        principal[0] = i as u8 + 1;
        principal[8] = 1;
    }
    wire[512] = 255;
    let payload_hash = Sha256::digest(&wire[256..513]);
    wire[160..192].copy_from_slice(&payload_hash);
    let signer = SigningKey::from_bytes(&[0x37; 32]);
    let public_key = signer.verifying_key().to_bytes();
    let signed = [SIGNATURE_LABEL, &wire[..513]].concat();
    wire[513..].copy_from_slice(&signer.sign(&signed).to_bytes());
    let catalog = PinnedStartupCatalog {
        boot_public_key: &public_key,
        offline_config: &wire,
        rules: &rules,
        security_profile: &security,
        key_manifest: keys,
        key_generation: 2,
    };
    let mut scratch = [0; 1024];
    let policy = catalog
        .verify_policy(&mut scratch, |_, _, _| Ok(()))
        .unwrap();
    run(&catalog, &policy, &signer);
}

fn signature(
    signer: &SigningKey,
    policy: &VerifiedOfflineConfig<'_>,
    digest: [u8; 32],
) -> [u8; 64] {
    let message = [LINUX_PROCESS_SIGNATURE_LABEL, &policy.digest(), &digest].concat();
    signer.sign(&message).to_bytes()
}

fn registers(number: u64, args: [u64; 6]) -> [u64; 31] {
    let mut result = [0; 31];
    result[..6].copy_from_slice(&args);
    result[8] = number;
    result
}

#[test]
fn linux_package_requires_its_own_signature_domain_and_exact_digest() {
    with_catalog(|catalog, policy, signer| {
        let sig = signature(signer, policy, PACKAGE);
        let package = catalog
            .qualify_linux_business_package(policy, PACKAGE, &sig)
            .unwrap();
        assert_eq!(package.digest(), PACKAGE);
        assert_eq!(package.config_digest(), policy.digest());
        assert_eq!(
            catalog.qualify_business_package(policy, PACKAGE, &sig),
            Err(Error::Unauthorized)
        );
        let native_message = [
            &b"CYX/STARTUP-BUSINESS-PACKAGE/v1"[..],
            &policy.digest(),
            &PACKAGE,
        ]
        .concat();
        let native_sig = signer.sign(&native_message).to_bytes();
        assert!(matches!(
            catalog.qualify_linux_business_package(policy, PACKAGE, &native_sig),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            catalog.qualify_linux_business_package(policy, [22; 32], &sig),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            catalog.qualify_linux_business_package(policy, [0; 32], &sig),
            Err(Error::Invalid)
        ));
        let wrong_config_sig = signer
            .sign(&[LINUX_PROCESS_SIGNATURE_LABEL, &[3; 32], &PACKAGE].concat())
            .to_bytes();
        assert!(matches!(
            catalog.qualify_linux_business_package(policy, PACKAGE, &wrong_config_sig),
            Err(Error::Unauthorized)
        ));
    });
}

#[test]
fn linux_package_rejects_catalog_policy_and_key_mismatch() {
    with_catalog(|catalog, policy, signer| {
        let sig = signature(signer, policy, PACKAGE);
        let wrong_wire = [0u8; 577];
        let other = PinnedStartupCatalog {
            offline_config: &wrong_wire,
            ..*catalog
        };
        assert!(matches!(
            other.qualify_linux_business_package(policy, PACKAGE, &sig),
            Err(Error::Conflict)
        ));
        let wrong_key = SigningKey::from_bytes(&[0x42; 32])
            .verifying_key()
            .to_bytes();
        let other = PinnedStartupCatalog {
            boot_public_key: &wrong_key,
            ..*catalog
        };
        assert!(matches!(
            other.qualify_linux_business_package(policy, PACKAGE, &sig),
            Err(Error::Unauthorized)
        ));
    });
}

#[test]
fn linux_registration_checks_identity_root_and_retirement() {
    with_catalog(|catalog, policy, signer| {
        let package = catalog
            .qualify_linux_business_package(policy, PACKAGE, &signature(signer, policy, PACKAGE))
            .unwrap();
        for holder in [
            Identity { id: 0, ..HOLDER },
            Identity {
                generation: 0,
                ..HOLDER
            },
        ] {
            assert!(matches!(
                Registration::new(package, holder, ROOT_ASID),
                Err(Error::Invalid)
            ));
        }
        for root in [0, 0x0010_0000, ROOT_ASID | 1, 0xa0u64 << 48] {
            assert!(matches!(
                Registration::new(package, HOLDER, root),
                Err(Error::Invalid)
            ));
        }
        let mut registration = Registration::new(package, HOLDER, ROOT_ASID).unwrap();
        let binding = registration.authenticate(HOLDER, ROOT_ASID).unwrap();
        assert_eq!(binding.native_version(), None);
        assert_eq!(
            registration.authenticate(
                Identity {
                    generation: HOLDER.generation + 1,
                    ..HOLDER
                },
                ROOT_ASID
            ),
            None
        );
        assert_eq!(
            registration.authenticate(
                Identity {
                    id: HOLDER.id + 1,
                    ..HOLDER
                },
                ROOT_ASID
            ),
            None
        );
        assert_eq!(
            registration.authenticate(HOLDER, ROOT_ASID ^ (1 << 48)),
            None
        );
        assert_eq!(registration.authenticate(HOLDER, ROOT_ASID + 4096), None);
        registration.retire();
        assert_eq!(registration.authenticate(HOLDER, ROOT_ASID), None);
        registration.retire();
        assert_eq!(registration.authenticate(HOLDER, ROOT_ASID), None);
    });
}

#[test]
fn authenticated_linux_dispatch_reaches_vm_and_single_thread_exit() {
    with_catalog(|catalog, policy, signer| {
        let package = catalog
            .qualify_linux_business_package(policy, PACKAGE, &signature(signer, policy, PACKAGE))
            .unwrap();
        let registration = Registration::new(package, HOLDER, ROOT_ASID).unwrap();
        let binding = registration.authenticate(HOLDER, ROOT_ASID).unwrap();
        let vm_cases = [
            #[cfg(feature = "v0303-browser-image-trial")]
            (
                233,
                [0x2000, 4097, 4, 0, 0, 0],
                Call::ReclaimPrivate {
                    address: 0x2000,
                    length: 8192,
                    decommit: false,
                },
            ),
            (
                222,
                [0, 1, 3, 0x22, u64::MAX, 0],
                Call::Mmap {
                    hint: 0,
                    length: 4096,
                    protection: Protection::ReadWrite,
                    fixed_noreplace: false,
                    backing: crate::security::linux_vm::Backing::Anonymous,
                },
            ),
            (
                226,
                [0x2000, 1, 1, 0, 0, 0],
                Call::Mprotect {
                    address: 0x2000,
                    length: 4096,
                    protection: Protection::Read,
                },
            ),
            (
                215,
                [0x2000, 1, 0, 0, 0, 0],
                Call::Munmap {
                    address: 0x2000,
                    length: 4096,
                },
            ),
            (25, [4, 1034, 0, 0, 0, 0], Call::Seal { fd: 4, seals: None }),
            (
                25,
                [4, 1033, 0x0f, 0, 0, 0],
                Call::Seal {
                    fd: 4,
                    seals: Some(0x0f),
                },
            ),
        ];
        for (number, args, expected) in vm_cases {
            assert_eq!(
                binding.dispatch_aarch64(binding, SVC, &registers(number, args), |_, _| panic!(
                    "Linux reached native authority"
                )),
                Ok(Dispatch::LinuxVm(expected))
            );
        }
        #[cfg(not(feature = "v0303-browser-image-trial"))]
        assert_eq!(
            binding.dispatch_aarch64(
                binding,
                SVC,
                &registers(233, [0x2000, 4096, 4, 0, 0, 0]),
                |_, _| panic!("Linux reached native authority")
            ),
            Ok(Dispatch::Return(-38))
        );
        // A recognized fcntl number with an unsupported command is an
        // explicit refusal, never a fallback to native or historical ABIs.
        assert_eq!(
            binding.dispatch_aarch64(
                binding,
                SVC,
                &registers(25, [4, 0, 0, 0, 0, 0]),
                |_, _| panic!("Linux fcntl reached native authority"),
            ),
            Ok(Dispatch::Return(-95))
        );
        use crate::security::syscall_binding::LinuxThreadCall;
        for (number, call) in [
            (96, LinuxThreadCall::SetTidAddress(0x1_0000_3000)),
            (172, LinuxThreadCall::GetPid),
            (178, LinuxThreadCall::GetTid),
        ] {
            assert_eq!(
                binding.dispatch_aarch64(
                    binding,
                    SVC,
                    &registers(number, [0x1_0000_3000; 6]),
                    |_, _| panic!("thread call reached native authority"),
                ),
                Ok(Dispatch::LinuxThread(call))
            );
        }
        for number in [93, 94] {
            assert_eq!(
                binding.dispatch_aarch64(
                    binding,
                    SVC,
                    &registers(number, [0x105, 0, 0, 0, 0, 0]),
                    |_, _| panic!("Linux reached native authority")
                ),
                Ok(Dispatch::LinuxExit(5))
            );
        }
    });
}

#[test]
fn linux_calls_fail_closed_without_native_fallback() {
    with_catalog(|catalog, policy, signer| {
        let package = catalog
            .qualify_linux_business_package(policy, PACKAGE, &signature(signer, policy, PACKAGE))
            .unwrap();
        let registration = Registration::new(package, HOLDER, ROOT_ASID).unwrap();
        let binding = registration.authenticate(HOLDER, ROOT_ASID).unwrap();
        for number in [0x40, 0x50, 0x4359_5810, 0, 1, u64::MAX] {
            assert_eq!(
                binding.dispatch_aarch64(
                    binding,
                    SVC,
                    &registers(number, [u64::MAX; 6]),
                    |_, _| panic!("wrong ABI")
                ),
                Ok(Dispatch::Return(-38))
            );
        }
        // Once the signed package is registered, mmap is recognized. Its
        // unsupported flags and invalid length keep their distinct Linux
        // errors; neither rejection is an absent browser bridge or a fallback.
        for (args, errno) in [([0; 6], -95), ([0, 0, 3, 0x22, u64::MAX, 0], -22)] {
            assert_eq!(
                binding.dispatch_aarch64(binding, SVC, &registers(222, args), |_, _| panic!(
                    "rejected Linux mmap reached native authority"
                )),
                Ok(Dispatch::Return(errno))
            );
        }
        for esr in [SVC | 1, 0, SVC ^ (1 << 25)] {
            for number in [93, 94, 96, 172, 178, 222, 233] {
                assert_eq!(
                    binding.dispatch_aarch64(
                        binding,
                        esr,
                        &registers(number, [0; 6]),
                        |_, _| panic!("wrong trap")
                    ),
                    Ok(Dispatch::Return(-22))
                );
            }
        }
        assert_eq!(
            binding.dispatch_aarch64(
                binding,
                SVC,
                &registers(222, [0, 4096, 7, 0x22, u64::MAX, 0]),
                |_, _| panic!("native authority")
            ),
            Ok(Dispatch::Return(-1))
        );
        let other = Registration::new(
            package,
            Identity {
                generation: HOLDER.generation + 1,
                ..HOLDER
            },
            ROOT_ASID,
        )
        .unwrap();
        let fresh = other
            .authenticate(
                Identity {
                    generation: HOLDER.generation + 1,
                    ..HOLDER
                },
                ROOT_ASID,
            )
            .unwrap();
        assert_eq!(
            binding.dispatch_aarch64(fresh, SVC, &registers(222, [0; 6]), |_, _| panic!(
                "stale reached authority"
            )),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            binding.dispatch_aarch64(
                fresh,
                SVC,
                &registers(233, [0x2000, 4096, 4, 0, 0, 0]),
                |_, _| panic!("stale reached authority")
            ),
            Err(Error::Unauthorized)
        );
    });
}
