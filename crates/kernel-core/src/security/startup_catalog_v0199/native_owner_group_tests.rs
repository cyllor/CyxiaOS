use super::super::native_owner::group_policy::{GROUP_RUNTIME_BYTES, GROUP_SIGNATURE_LABEL};
use super::*;

fn group_manifest(elf: &[u8]) -> [u8; GROUP_RUNTIME_BYTES] {
    let mut raw = [0; GROUP_RUNTIME_BYTES];
    raw[..8].copy_from_slice(b"CYXGRP01");
    raw[8..10].copy_from_slice(&1u16.to_le_bytes());
    raw[10..12].copy_from_slice(&(GROUP_RUNTIME_BYTES as u16).to_le_bytes());
    raw[12..16].copy_from_slice(&1u32.to_le_bytes());
    raw[16..24].copy_from_slice(&42u64.to_le_bytes());
    raw[28..30].copy_from_slice(&5u16.to_le_bytes());
    for (offset, value) in [
        (32, 3u16),
        (34, 1),
        (36, 16),
        (38, 8),
        (80, 3),
        (82, 64),
        (84, 2048),
        (86, 128),
        (88, 64),
        (90, 128),
        (92, 32),
    ] {
        raw[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    raw[40..48].copy_from_slice(&9u64.to_le_bytes());
    raw[48..80].copy_from_slice(&Sha256::digest(elf));
    raw[96..104].copy_from_slice(&(3u64 * (256 << 30) / 4096).to_le_bytes());
    raw[104..112].copy_from_slice(&2056u64.to_le_bytes());
    raw[112..120].copy_from_slice(&(448u64 * 1024).to_le_bytes());
    raw[120..124].copy_from_slice(&3u32.to_le_bytes());
    for role in 0..5 {
        let start = 128 + role * 24;
        raw[start] = role as u8;
        if role > 2 {
            continue;
        }
        raw[start + 1] = 1;
        raw[start + 2] = 1;
        raw[start + 3] = match role {
            0 => 2,
            1 => 1,
            _ => 0,
        };
        let children = match role {
            0 => 1u32 << 1,
            1 => 1 << 2,
            _ => 0,
        };
        raw[start + 4..start + 8].copy_from_slice(&children.to_le_bytes());
        raw[start + 8..start + 16].copy_from_slice(&(11u64 + role as u64).to_le_bytes());
        for (offset, value) in [(16, 1u16), (18, 1), (20, 16)] {
            raw[start + offset..start + offset + 2].copy_from_slice(&value.to_le_bytes());
        }
    }
    raw
}

fn group_signature(
    policy: &VerifiedOfflineConfig<'_>,
    signer: &SigningKey,
    package: VerifiedLinuxPackage,
    wire: &[u8],
) -> [u8; 64] {
    signer
        .sign(
            &[
                GROUP_SIGNATURE_LABEL,
                &policy.digest(),
                &package.digest(),
                &Sha256::digest(wire),
            ]
            .concat(),
        )
        .to_bytes()
}

#[test]
fn group_policy_binds_three_roles_and_one_aggregate_vm_envelope() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = group_manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let verified = catalog
            .qualify_native_group_runtime(
                policy,
                package,
                &elf,
                &wire,
                &group_signature(policy, signer, package, &wire),
            )
            .unwrap();
        assert_eq!(
            (
                verified.max_processes(),
                verified.max_contexts(),
                verified.max_threads_per_process()
            ),
            (3, 3, 1)
        );
        let lifecycle = verified.lifecycle_limits();
        assert_eq!(lifecycle.profile_revision, 4);
        assert!(lifecycle.retire_acknowledged_arena_receipt);
        assert!(!lifecycle.retire_acknowledged_thread_receipt);
        assert!(!lifecycle.reuse_retired_identity);
        assert!(!lifecycle.evict_terminal_receipt);
        // The active group is limited by real retirement storage and the
        // disjoint actor namespace. Authenticating a group adds no slots.
        let capacity = lifecycle.retired_task_summaries_per_owner as u64;
        assert_eq!(lifecycle.child_identities_per_group_boot, capacity);
        assert!(capacity > 32);
        let first = 0x120;
        assert_eq!(
            verified.next_arena_cursor(first, first + 32, 900),
            Some(first + 33)
        );
        assert_eq!(
            verified.next_arena_cursor(first, first + capacity, 900),
            None
        );
        assert_eq!(verified.next_arena_cursor(first, first - 1, 900), None);
        assert_eq!(
            verified.next_arena_cursor(first, first, first + 1),
            Some(first + 1)
        );
        assert_eq!(
            verified.next_arena_cursor(first, first + 1, first + 1),
            None
        );
        assert_eq!(verified.next_arena_cursor(first, u64::MAX, u64::MAX), None);
        let group = verified.group_policy().unwrap();
        let browser = group.role(0).unwrap();
        let zygote = group.role(1).unwrap();
        let renderer = group.role(2).unwrap();
        assert!(browser.allows_child(1, false));
        assert!(!browser.allows_child(1, true));
        assert!(zygote.allows_child(2, true));
        assert!(!zygote.allows_child(0, true));
        assert!(!renderer.may_derive());
        assert!(renderer.memory_owner());
        assert_eq!(renderer.template_generation(), 13);
        assert!(group.role(3).is_none());
        let quota = group.vm_quota();
        assert_eq!(
            (
                quota.regions(),
                quota.sparse_pages(),
                quota.receipts(),
                quota.jit_receipts()
            ),
            (64, 2048, 128, 64)
        );
        assert_eq!(quota.table_pages(), 128);
        assert_eq!(quota.completion_receipts(), 32);
        assert_eq!(quota.committed_pages(), 2056);
        assert_eq!(quota.metadata_bytes(), 448 * 1024);
        assert_eq!(quota.virtual_pages(), 3 * (256 << 30) / 4096);
        assert_eq!(quota.revision(), 3);
    });
}

#[test]
fn group_policy_signatures_do_not_cross_the_legacy_domain() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = group_manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let old = signature(policy, signer, package, &wire);
        assert_eq!(
            catalog.qualify_native_group_runtime(policy, package, &elf, &wire, &old),
            Err(Error::Unauthorized)
        );
        let signed = group_signature(policy, signer, package, &wire);
        assert_eq!(
            catalog.qualify_native_owner_runtime(policy, package, &elf, &wire, &signed),
            Err(Error::Invalid)
        );
        let legacy = manifest(&elf);
        let signed = signature(policy, signer, package, &legacy);
        let old = catalog
            .qualify_native_owner_runtime(policy, package, &elf, &legacy, &signed)
            .unwrap();
        assert!(old.group_policy().is_none());
        assert_eq!(old.max_processes(), 2);
        assert!(!old.lifecycle_limits().retire_acknowledged_arena_receipt);
        assert!(old.lifecycle_limits().retire_acknowledged_thread_receipt);
        assert_eq!(
            catalog.qualify_native_group_runtime(policy, package, &elf, &legacy, &signed),
            Err(Error::Invalid)
        );
    });
}

#[test]
fn signed_illegal_edges_templates_limits_and_reserved_bytes_still_fail() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = group_manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        for (offset, value) in [
            (8, 2),
            (28, 4),
            (30, 1),
            (32, 4),
            (34, 2),
            (36, 2),
            (80, 4),
            (83, 1),
            (85, 255),
            (87, 1),
            (89, 1),
            (90, 14),
            (91, 1),
            (92, 7),
            (94, 1),
            (120, 2),
            (124, 1),
            (128, 1),
            (129, 2),
            (130, 2),
            (131, 4),
            (132, 1),
            (136, 0),
            (144, 4),
            (146, 4),
            (148, 2),
            (150, 1),
            (152 + 4, 1),
            (176 + 4, 1),
            (200 + 2, 1),
            (248, 1),
        ] {
            let mut changed = wire;
            changed[offset] = value;
            let signed = group_signature(policy, signer, package, &changed);
            assert_eq!(
                catalog.qualify_native_group_runtime(policy, package, &elf, &changed, &signed),
                Err(Error::Invalid),
                "offset {offset}"
            );
        }
        for offset in [96, 104, 112] {
            let mut changed = wire;
            changed[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            let signed = group_signature(policy, signer, package, &changed);
            assert_eq!(
                catalog.qualify_native_group_runtime(policy, package, &elf, &changed, &signed),
                Err(Error::Invalid)
            );
        }
    });
}

#[test]
fn group_policy_cannot_name_an_absent_role_or_changed_signed_permission() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = group_manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let mut absent = wire;
        absent[132] = 1 << 3;
        let signed = group_signature(policy, signer, package, &absent);
        assert_eq!(
            catalog.qualify_native_group_runtime(policy, package, &elf, &absent, &signed),
            Err(Error::Invalid)
        );
        let signed = group_signature(policy, signer, package, &wire);
        for offset in [130, 154, 178, 136, 160, 184, 92] {
            let mut changed = wire;
            changed[offset] ^= 1;
            assert_eq!(
                catalog.qualify_native_group_runtime(policy, package, &elf, &changed, &signed),
                Err(Error::Unauthorized)
            );
        }
    });
}

#[test]
fn group_policy_requires_current_catalog_key_config_and_exact_image() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let wire = group_manifest(&elf);
        let package = package(catalog, policy, signer, &elf);
        let signed = group_signature(policy, signer, package, &wire);
        let key = SigningKey::from_bytes(&[0x51; 32])
            .verifying_key()
            .to_bytes();
        let other = PinnedStartupCatalog {
            boot_public_key: &key,
            ..*catalog
        };
        assert_eq!(
            other.qualify_native_group_runtime(policy, package, &elf, &wire, &signed),
            Err(Error::Unauthorized)
        );
        let config = [0; 577];
        let other = PinnedStartupCatalog {
            offline_config: &config,
            ..*catalog
        };
        assert_eq!(
            other.qualify_native_group_runtime(policy, package, &elf, &wire, &signed),
            Err(Error::Conflict)
        );
        let mut wrong = elf;
        wrong[120] ^= 1;
        assert_eq!(
            catalog.qualify_native_group_runtime(policy, package, &wrong, &wire, &signed),
            Err(Error::Invalid)
        );
        let mut legacy = manifest(&elf);
        legacy[32] = 3;
        assert_eq!(
            catalog.qualify_native_owner_runtime(
                policy,
                package,
                &elf,
                &legacy,
                &signature(policy, signer, package, &legacy)
            ),
            Err(Error::Invalid)
        );
    });
}

#[cfg(feature = "v0303-segmented-runtime-trial")]
#[test]
fn signed_segments_cannot_transfer_a_single_owners_loader_to_a_group() {
    with_catalog(|catalog, policy, signer| {
        let elf = image();
        let package = package(catalog, policy, signer, &elf);
        let mut single = manifest(&elf);
        single[24..32].fill(0);
        for offset in [32, 34, 80] {
            single[offset..offset + 2].copy_from_slice(&1u16.to_le_bytes());
        }
        let one = catalog
            .qualify_native_owner_runtime(
                policy,
                package,
                &elf,
                &single,
                &signature(policy, signer, package, &single),
            )
            .unwrap();
        let wire = group_manifest(&elf);
        let three = catalog
            .qualify_native_group_runtime(
                policy,
                package,
                &elf,
                &wire,
                &group_signature(policy, signer, package, &wire),
            )
            .unwrap();
        assert_eq!(one.package_digest(), three.package_digest());
        assert_eq!(one.config_digest(), three.config_digest());
        // Both signatures and all resource requests are valid independently.
        // Only the set of authorized roots and roles changes at qualification.
        let mut raw = [0u8; 608];
        raw[..8].copy_from_slice(b"CYXDSDK3");
        for (at, value) in [
            (8, 3u32),
            (12, 608),
            (16, 1),
            (24, (8 << 20) + 4096),
            (64, 3),
            (68, 4096),
            (72, 16),
            (76, 16),
            (80, 256),
            (84, 256),
        ] {
            raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[32..64].fill(7);
        raw[88..120].copy_from_slice(&package.digest());
        let paths: [&[u8]; 3] = [
            b"/app/probe",
            b"/lib/ld-linux-aarch64.so.1",
            b"/lib/aarch64-linux-gnu/libc.so.6",
        ];
        for (i, path) in paths.iter().enumerate() {
            let record = &mut raw[128 + i * 160..][..160];
            record[0] = (i + 1) as u8;
            record[1] = path.len() as u8;
            let base = (336u64 << 30) + i as u64 * 4096;
            let offset = [0u64, 4096, 8 << 20][i];
            for (at, value) in [(8, offset), (16, 256), (24, base), (32, base), (40, 4096)] {
                record[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            record[48..80].fill(i as u8 + 1);
            record[80..80 + path.len()].copy_from_slice(path);
        }
        let sig = signer
            .sign(
                &[
                    b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0" as &[u8],
                    &policy.digest(),
                    &raw,
                ]
                .concat(),
            )
            .to_bytes();
        let proof = catalog
            .qualify_dynamic_runtime(policy, one, &raw, &sig)
            .unwrap();
        assert_eq!(proof.objects()[2].file_offset(), 8 << 20);
        #[cfg(feature = "v0303-dynamic-thread-trial")]
        {
            let mut threaded = single;
            threaded[34] = 2;
            threaded[80] = 2;
            let admit = |record: &[u8]| {
                catalog
                    .qualify_native_owner_runtime(
                        policy,
                        package,
                        &elf,
                        record,
                        &signature(policy, signer, package, record),
                    )
                    .unwrap()
            };
            let two = admit(&threaded);
            let binding = Sha256::digest(
                [
                    b"CYXIA-DYNAMIC-THREADS/v1\0" as &[u8],
                    &policy.digest(),
                    &two.manifest_digest(),
                ]
                .concat(),
            );
            let signed = signer
                .sign(&[b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0" as &[u8], &binding, &raw].concat())
                .to_bytes();
            assert!(
                catalog
                    .qualify_dynamic_runtime(policy, two, &raw, &signed)
                    .is_ok()
            );
            assert!(
                catalog
                    .qualify_dynamic_runtime(policy, two, &raw, &sig)
                    .is_err()
            );
            assert!(
                catalog
                    .qualify_dynamic_runtime(policy, one, &raw, &signed)
                    .is_err()
            );
            assert!(
                catalog
                    .qualify_dynamic_runtime(policy, three, &raw, &signed)
                    .is_err()
            );
            #[cfg(feature = "v0303-dynamic-channel-trial")]
            {
                let mut channels = threaded;
                channels[40..48].copy_from_slice(b"CYXCHAN1");
                let local = admit(&channels);
                let binding = Sha256::digest(
                    [
                        b"CYXIA-DYNAMIC-CHANNELS/v1\0" as &[u8],
                        &policy.digest(),
                        &local.manifest_digest(),
                    ]
                    .concat(),
                );
                let signature = signer
                    .sign(&[b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0" as &[u8], &binding, &raw].concat())
                    .to_bytes();
                assert!(
                    catalog
                        .qualify_dynamic_runtime(policy, local, &raw, &signature)
                        .is_ok()
                );
                assert!(
                    catalog
                        .qualify_dynamic_runtime(policy, two, &raw, &signature)
                        .is_err()
                );
                assert!(
                    catalog
                        .qualify_dynamic_runtime(policy, local, &raw, &signed)
                        .is_err()
                );
            }
            threaded[40] += 1;
            assert!(
                catalog
                    .qualify_dynamic_runtime(policy, admit(&threaded), &raw, &signed)
                    .is_err()
            );
        }
        assert!(matches!(
            catalog.qualify_dynamic_runtime(policy, three, &raw, &sig),
            Err(Error::Invalid)
        ));
    });
}
