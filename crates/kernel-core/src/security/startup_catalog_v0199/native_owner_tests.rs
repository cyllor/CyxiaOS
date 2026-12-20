extern crate std;
use super::linux_process_tests::with_catalog;
use super::native_owner::{NATIVE_OWNER_RUNTIME_BYTES, NATIVE_OWNER_SIGNATURE_LABEL};
use super::*;
use ed25519_dalek::{Signer, SigningKey};

#[cfg(feature = "v0303-group-arena-trial")]
#[path = "native_owner_group_tests.rs"]
mod group;

fn image() -> [u8; 128] {
    let mut raw = [0; 128];
    raw[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    raw[16..18].copy_from_slice(&3u16.to_le_bytes());
    raw[18..20].copy_from_slice(&183u16.to_le_bytes());
    raw[20..24].copy_from_slice(&1u32.to_le_bytes());
    raw[24..32].copy_from_slice(&120u64.to_le_bytes());
    raw[32..40].copy_from_slice(&64u64.to_le_bytes());
    raw[52..54].copy_from_slice(&64u16.to_le_bytes());
    raw[54..56].copy_from_slice(&56u16.to_le_bytes());
    raw[56..58].copy_from_slice(&1u16.to_le_bytes());
    raw[64..68].copy_from_slice(&1u32.to_le_bytes());
    raw[68..72].copy_from_slice(&5u32.to_le_bytes());
    raw[96..104].copy_from_slice(&128u64.to_le_bytes());
    raw[104..112].copy_from_slice(&4096u64.to_le_bytes());
    raw[112..120].copy_from_slice(&4096u64.to_le_bytes());
    raw[120..124].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    raw
}

fn manifest(elf: &[u8]) -> [u8; NATIVE_OWNER_RUNTIME_BYTES] {
    let mut raw = [0; NATIVE_OWNER_RUNTIME_BYTES];
    raw[..8].copy_from_slice(b"CYXOWNR1");
    raw[8..10].copy_from_slice(&1u16.to_le_bytes());
    raw[10..12].copy_from_slice(&128u16.to_le_bytes());
    raw[12..16].copy_from_slice(&1u32.to_le_bytes());
    raw[16..24].copy_from_slice(&41u64.to_le_bytes());
    raw[24..28].copy_from_slice(&1u32.to_le_bytes());
    raw[28..32].copy_from_slice(&4u32.to_le_bytes());
    raw[32..34].copy_from_slice(&2u16.to_le_bytes());
    raw[34..36].copy_from_slice(&2u16.to_le_bytes());
    raw[36..38].copy_from_slice(&16u16.to_le_bytes());
    raw[38..40].copy_from_slice(&8u16.to_le_bytes());
    raw[40..48].copy_from_slice(&7u64.to_le_bytes());
    raw[48..80].copy_from_slice(&Sha256::digest(elf));
    raw[80..82].copy_from_slice(&2u16.to_le_bytes());
    raw
}

fn package(
    catalog: &PinnedStartupCatalog<'_>,
    policy: &VerifiedOfflineConfig<'_>,
    signer: &SigningKey,
    elf: &[u8],
) -> VerifiedLinuxPackage {
    let digest: [u8; 32] = Sha256::digest(elf).into();
    let signed = signer
        .sign(&[LINUX_PROCESS_SIGNATURE_LABEL, &policy.digest(), &digest].concat())
        .to_bytes();
    catalog
        .qualify_linux_business_package(policy, digest, &signed)
        .unwrap()
}

fn signature(
    policy: &VerifiedOfflineConfig<'_>,
    signer: &SigningKey,
    package: VerifiedLinuxPackage,
    manifest: &[u8],
) -> [u8; 64] {
    signer
        .sign(
            &[
                NATIVE_OWNER_SIGNATURE_LABEL,
                &policy.digest(),
                &package.digest(),
                &Sha256::digest(manifest),
            ]
            .concat(),
        )
        .to_bytes()
}

#[test]
fn native_owner_qualifies_the_actual_static_manifest_and_finite_limits() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let signed = signature(policy, signer, package, &wire);
        let admitted = catalog
            .qualify_native_owner_runtime(policy, package, &elf, &wire, &signed)
            .unwrap();
        let expected: [u8; 32] = Sha256::digest(wire).into();
        assert_eq!(admitted.manifest_digest(), expected);
        assert_ne!(admitted.manifest_digest(), package.digest());
        assert_ne!(admitted.manifest_digest(), policy.digest());
        assert_eq!(admitted.package_digest(), package.digest());
        assert_eq!(admitted.config_digest(), policy.digest());
        assert_eq!(admitted.generation(), 41);
        assert_eq!(admitted.template_generation(), 7);
        assert_eq!(admitted.initial_role(), 1);
        assert_eq!(admitted.role(), 1);
        assert_eq!(admitted.allowed_child_roles(), 4);
        assert_eq!(admitted.max_processes(), 2);
        assert_eq!(admitted.max_threads_per_process(), 2);
        assert_eq!(admitted.max_contexts(), 2);
        assert_eq!(admitted.max_fds(), 16);
        assert_eq!(admitted.max_ipc(), 8);
        assert_eq!(admitted.max_ipc_endpoints(), 8);
        let limits = admitted.lifecycle_limits();
        assert_eq!(limits.child_identities_per_group_boot, 224);
        assert_eq!(limits.profile_revision, 4);
        assert!(limits.retire_acknowledged_thread_receipt);
        assert!(!limits.reuse_retired_identity);
    });
}

#[test]
fn native_owner_manifest_and_signature_substitutions_are_rejected() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let signed = signature(policy, signer, package, &wire);
        for (offset, replacement) in [(16, 42), (28, 0), (36, 15), (40, 8)] {
            let mut changed = wire;
            changed[offset] = replacement;
            assert_eq!(
                catalog.qualify_native_owner_runtime(policy, package, &elf, &changed, &signed),
                Err(Error::Unauthorized)
            );
        }
        let mut changed_signature = signed;
        changed_signature[0] ^= 1;
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, package, &elf, &wire, &changed_signature),
            Err(Error::Unauthorized)
        );
        let linux_signature = signer
            .sign(
                &[
                    LINUX_PROCESS_SIGNATURE_LABEL,
                    &policy.digest(),
                    &package.digest(),
                ]
                .concat(),
            )
            .to_bytes();
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, package, &elf, &wire, &linux_signature),
            Err(Error::Unauthorized)
        );
    });
}

#[test]
fn native_owner_requires_the_current_policy_key_and_qualified_elf() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = manifest(&elf);
        let qualified = package(catalog, policy, signer, &elf);
        let signed = signature(policy, signer, qualified, &wire);
        let wrong_policy = [0; 577];
        let other = PinnedStartupCatalog {
            offline_config: &wrong_policy,
            ..*catalog
        };
        assert_eq!(
            other.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed),
            Err(Error::Conflict)
        );
        let wrong_key = SigningKey::from_bytes(&[0x51; 32])
            .verifying_key()
            .to_bytes();
        let other = PinnedStartupCatalog {
            boot_public_key: &wrong_key,
            ..*catalog
        };
        assert_eq!(
            other.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed),
            Err(Error::Unauthorized)
        );
        let mut changed_elf = elf;
        changed_elf[127] = 1;
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &changed_elf, &wire, &signed),
            Err(Error::Invalid)
        );
        let other_package = package(catalog, policy, signer, &changed_elf);
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, other_package, &elf, &wire, &signed),
            Err(Error::Conflict)
        );
        let wrong_policy_message = [
            NATIVE_OWNER_SIGNATURE_LABEL,
            &[9; 32],
            &qualified.digest(),
            &Sha256::digest(wire),
        ]
        .concat();
        let wrong_policy_signature = signer.sign(&wrong_policy_message).to_bytes();
        assert_eq!(
            catalog.qualify_native_owner_runtime(
                policy,
                qualified,
                &elf,
                &wire,
                &wrong_policy_signature
            ),
            Err(Error::Unauthorized)
        );
    });
}

#[test]
fn native_owner_rejects_dynamic_closures_even_with_valid_catalog_signatures() {
    with_catalog(|catalog, policy, signer| {
        for segment in [2u32, 3, 7] {
            let mut elf = image();
            elf[64..68].copy_from_slice(&segment.to_le_bytes());
            let wire = manifest(&elf);
            let qualified = package(catalog, policy, signer, &elf);
            let signed = signature(policy, signer, qualified, &wire);
            assert_eq!(
                catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed),
                Err(Error::Invalid)
            );
        }
        let mut elf = image();
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        let wire = manifest(&elf);
        let qualified = package(catalog, policy, signer, &elf);
        let signed = signature(policy, signer, qualified, &wire);
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed),
            Err(Error::Invalid)
        );
    });
}

#[test]
fn native_owner_rejects_unbounded_or_ambiguous_signed_profiles() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = manifest(&elf);
        let qualified = package(catalog, policy, signer, &elf);
        for (offset, replacement) in [
            (0, 0),
            (8, 2),
            (10, 0),
            (12, 3),
            (16, 0),
            (24, 5),
            (24, 0),
            (28, 1),
            (32, 0),
            (32, 1),
            (32, 3),
            (34, 0),
            (34, 3),
            (36, 0),
            (36, 1),
            (36, 2),
            (36, 17),
            (38, 0),
            (38, 9),
            (40, 0),
            (80, 0),
            (80, 1),
            (80, 3),
            (82, 1),
            (127, 1),
        ] {
            let mut changed = wire;
            changed[offset] = replacement;
            let signed = signature(policy, signer, qualified, &changed);
            assert_eq!(
                catalog.qualify_native_owner_runtime(policy, qualified, &elf, &changed, &signed),
                Err(Error::Invalid),
                "offset {offset} replacement {replacement}"
            );
        }
        let signed = signature(policy, signer, qualified, &wire);
        for extent in 0..NATIVE_OWNER_RUNTIME_BYTES {
            assert_eq!(
                catalog.qualify_native_owner_runtime(
                    policy,
                    qualified,
                    &elf,
                    &wire[..extent],
                    &signed
                ),
                Err(Error::Invalid)
            );
        }
        let trailing = [&wire[..], &[0]].concat();
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &trailing, &signed),
            Err(Error::Invalid)
        );
    });
}

#[test]
fn native_owner_tls_requires_the_separately_signed_execution_model() {
    with_catalog(|catalog, policy, signer| {
        let mut elf = std::vec![0u8; 0x3000];
        elf[..64].copy_from_slice(&image()[..64]);
        elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());
        for (index, kind, flags, offset, file, memory, alignment) in [
            (0, 1u32, 5u32, 0x1000u64, 4096u64, 4096u64, 4096u64),
            (1, 1, 6, 0x2000, 4096, 4096, 4096),
            (2, 7, 4, 0x2000, 8, 24, 16),
        ] {
            let at = 64 + index * 56;
            elf[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            elf[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            for (position, value) in [
                (8, offset),
                (16, offset),
                (32, file),
                (40, memory),
                (48, alignment),
            ] {
                elf[at + position..at + position + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        let qualified = package(catalog, policy, signer, &elf);
        let mut wire = manifest(&elf);
        let legacy_signature = signature(policy, signer, qualified, &wire);
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &legacy_signature),
            Err(Error::Invalid)
        );
        wire[12..16].copy_from_slice(&native_owner::STATIC_TLS_RELATIVE.to_le_bytes());
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &legacy_signature),
            Err(Error::Unauthorized)
        );
        let signed = signature(policy, signer, qualified, &wire);
        let admitted = catalog
            .qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed)
            .unwrap();
        assert_eq!(
            admitted.execution_model(),
            native_owner::STATIC_TLS_RELATIVE
        );
        assert_eq!(admitted.package_digest(), qualified.digest());
    });
}

#[test]
fn native_owner_dynamic_model_requires_its_own_signature_and_closed_program_headers() {
    with_catalog(|catalog, policy, signer| {
        let mut elf = std::vec![0u8; 0x3000];
        elf[..64].copy_from_slice(&image()[..64]);
        elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());
        for (index, kind, flags, offset, size, alignment) in [
            (0, 1u32, 5u32, 0x1000u64, 4096u64, 4096u64),
            (1, 1, 6, 0x2000, 4096, 4096),
            (2, 2, 6, 0x2100, 16, 8),
        ] {
            let at = 64 + index * 56;
            elf[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            elf[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            for (position, value) in [
                (8, offset),
                (16, offset),
                (32, size),
                (40, size),
                (48, alignment),
            ] {
                elf[at + position..at + position + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        let qualified = package(catalog, policy, signer, &elf);
        let mut wire = manifest(&elf);
        wire[12..16].copy_from_slice(&native_owner::STATIC_TLS_RELATIVE.to_le_bytes());
        let old_signature = signature(policy, signer, qualified, &wire);
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &old_signature),
            Err(Error::Invalid)
        );
        wire[12..16].copy_from_slice(&native_owner::DYNAMIC_RELATIVE.to_le_bytes());
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, qualified, &elf, &wire, &old_signature),
            Err(Error::Unauthorized)
        );
        let signed = signature(policy, signer, qualified, &wire);
        let admitted = catalog
            .qualify_native_owner_runtime(policy, qualified, &elf, &wire, &signed)
            .unwrap();
        assert_eq!(admitted.execution_model(), native_owner::DYNAMIC_RELATIVE);
        assert_eq!(admitted.package_digest(), qualified.digest());
    });
}

#[test]
fn linux_derivation_needs_its_own_signed_static_profile_and_exact_right() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let package = package(catalog, policy, signer, &elf);
        let qualify = |raw: &[u8], label: &[u8]| {
            let sig = signer
                .sign(
                    &[
                        label,
                        &policy.digest(),
                        &package.digest(),
                        &Sha256::digest(raw),
                    ]
                    .concat(),
                )
                .to_bytes();
            catalog.qualify_native_owner_runtime(policy, package, &elf, raw, &sig)
        };
        let mut raw = manifest(&elf);
        let legacy = qualify(&raw, NATIVE_OWNER_SIGNATURE_LABEL).unwrap();
        assert!(!legacy.allows_linux_fork() && !legacy.allows_linux_vfork());
        let domain = b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v2";
        raw[..8].copy_from_slice(b"CYXOWNR2");
        raw[8] = 2;
        raw[34] = 1;
        for flags in 1..=3 {
            raw[28] = flags;
            let profile = qualify(&raw, domain).unwrap();
            assert_eq!(profile.allowed_child_roles(), 0);
            assert_eq!(profile.allows_linux_fork(), flags & 1 != 0);
            assert_eq!(profile.allows_linux_vfork(), flags & 2 != 0);
            #[cfg(feature = "v0302-candidate")]
            {
                use crate::control_plane::Identity;
                use crate::security::inheritance_matrix::{
                    DerivationRelation::*, authorize_static_derivation,
                };
                let parent = Identity {
                    id: 1,
                    generation: 7,
                };
                let child = Identity {
                    id: 2,
                    generation: 7,
                };
                for (relation, bit) in [(Fork, 1), (Vfork, 2), (ThreadClone, 0), (Exec, 0)] {
                    let check = |profile, actor, role| {
                        authorize_static_derivation(profile, parent, actor, role, relation)
                    };
                    assert_eq!(
                        check(&profile, child, profile.role()).is_ok(),
                        flags & bit != 0
                    );
                    assert_eq!(
                        check(&legacy, child, legacy.role()),
                        Err(Error::Unauthorized)
                    );
                    for denied in [
                        parent,
                        Identity { id: 0, ..child },
                        Identity {
                            generation: 8,
                            ..child
                        },
                    ] {
                        assert_eq!(
                            check(&profile, denied, profile.role()),
                            Err(Error::Unauthorized)
                        );
                    }
                    assert_eq!(
                        check(&profile, child, profile.role() + 1),
                        Err(Error::Unauthorized)
                    );
                }
            }
            assert_eq!(
                qualify(&raw, NATIVE_OWNER_SIGNATURE_LABEL),
                Err(Error::Unauthorized)
            );
        }
        for (offset, changed) in [
            (7, b'1'),
            (8, 1),
            (12, 2),
            (28, 0),
            (28, 4),
            (31, 1),
            (32, 1),
            (34, 2),
            (80, 1),
            (82, 1),
            (127, 1),
        ] {
            let mut bad = raw;
            bad[offset] = changed;
            assert_eq!(
                qualify(&bad, domain),
                Err(Error::Invalid),
                "offset {offset}"
            );
        }
    });
}
