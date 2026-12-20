use super::*;
use crate::security::offline_config_v1::SIGNATURE_LABEL;
use crate::security::realtime::{REALTIME_BYTES, REALTIME_SIGNATURE_LABEL};
use ed25519_dalek::{Signer, SigningKey};

// Real offline-policy and independent RT signatures. No verification token is
// manufactured by this fixture, and its key has no deployment authority.
fn with_catalog(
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
    let rule_hash = Sha256::digest(rules).into();
    let security = profile::fixture(9, rule_hash);
    let keys = b"realtime test-only key manifest";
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

fn manifest(selectors: &[u16]) -> [u8; REALTIME_BYTES] {
    let mut raw = [0; REALTIME_BYTES];
    raw[..8].copy_from_slice(b"CYXRTS01");
    raw[8..10].copy_from_slice(&1u16.to_le_bytes());
    raw[10..12].copy_from_slice(&32u16.to_le_bytes());
    raw[12..14].copy_from_slice(&(selectors.len() as u16).to_le_bytes());
    raw[14..16].copy_from_slice(&96u16.to_le_bytes());
    raw[16..24].copy_from_slice(&7u64.to_le_bytes());
    raw[24] = 1; // RT_SOFT; strict authority is not represented by this format.
    for (i, selector) in selectors.iter().enumerate() {
        let record = &mut raw[32 + i * 96..32 + (i + 1) * 96];
        record[..2].copy_from_slice(&selector.to_le_bytes());
        record[2] = 10 + i as u8;
        record[8..40].fill(*selector as u8);
        record[40..48].copy_from_slice(&5u64.to_le_bytes());
        record[48..56].copy_from_slice(&100u64.to_le_bytes());
        record[56..64].copy_from_slice(&80u64.to_le_bytes());
        record[64..72].copy_from_slice(&20u64.to_le_bytes());
    }
    raw
}

fn sign(signer: &SigningKey, config: [u8; 32], raw: &[u8]) -> [u8; 64] {
    let digest: [u8; 32] = Sha256::digest(raw).into();
    signer
        .sign(&[REALTIME_SIGNATURE_LABEL, &config, &digest].concat())
        .to_bytes()
}

#[test]
fn realtime_profile_binds_config_images_selectors_and_shared_activation() {
    with_catalog(|catalog, policy, signer| {
        let raw = manifest(&[1, 2, 3]);
        let grant = catalog
            .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
            .unwrap();
        assert_eq!(grant.config_digest(), policy.digest());
        assert_eq!(grant.generation(), 7);
        assert_eq!(grant.len(), 3);
        assert!(!grant.is_empty());
        for selector in 1..=3 {
            assert!(grant.contains_selector(selector));
            let contract = grant
                .contract_for(selector, [selector as u8; 32], 1_000)
                .unwrap()
                .unwrap();
            assert_eq!(contract.anchor_ns, 1_005);
            assert_eq!(contract.period_ns, 100);
            assert_eq!(contract.deadline_ns, 80);
            assert_eq!(contract.budget_ns, 20);
            assert_eq!(
                grant.contract_for(selector, [9; 32], 1_000),
                Err(Error::Unauthorized)
            );
        }
    });
}

#[test]
fn realtime_profile_leaves_omitted_roots_general_without_broadening_a_package() {
    with_catalog(|catalog, policy, signer| {
        let raw = manifest(&[2]);
        let grant = catalog
            .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
            .unwrap();
        assert!(!grant.contains_selector(1));
        assert_eq!(grant.contract_for(1, [2; 32], 0), Ok(None));
        assert_eq!(grant.contract_for(3, [2; 32], 0), Ok(None));
        assert_eq!(grant.contract_for(2, [1; 32], 0), Err(Error::Unauthorized));
        assert_eq!(grant.contract_for(0, [2; 32], 0), Err(Error::Invalid));
    });
}

#[test]
fn realtime_signature_rejects_config_replay_byte_tamper_and_domain_substitution() {
    with_catalog(|catalog, policy, signer| {
        let mut raw = manifest(&[2]);
        let signature = sign(signer, policy.digest(), &raw);
        assert!(
            catalog
                .qualify_realtime(policy, &raw, &sign(signer, [8; 32], &raw))
                .is_err()
        );
        raw[32 + 2] += 1;
        assert!(catalog.qualify_realtime(policy, &raw, &signature).is_err());
        let raw_digest: [u8; 32] = Sha256::digest(raw).into();
        let wrong = signer
            .sign(&business_package_message(policy.digest(), raw_digest))
            .to_bytes();
        assert!(catalog.qualify_realtime(policy, &raw, &wrong).is_err());
    });
}

#[test]
fn realtime_catalog_rejects_another_offline_policy_before_authorizing() {
    with_catalog(|catalog, policy, signer| {
        let other_wire = [0u8; 577];
        let other = PinnedStartupCatalog {
            offline_config: &other_wire,
            ..*catalog
        };
        let raw = manifest(&[1]);
        assert_eq!(
            other.qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw)),
            Err(Error::Conflict)
        );
    });
}

#[test]
fn realtime_signed_but_noncanonical_or_strict_profiles_are_rejected() {
    with_catalog(|catalog, policy, signer| {
        for selectors in [&[][..], &[0][..], &[4][..], &[1, 1][..], &[2, 1][..]] {
            let raw = manifest(selectors);
            assert!(
                catalog
                    .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
                    .is_err()
            );
        }
        for offset in [0, 8, 10, 14, 24, 25, 31, 35, 36, 104, 127, 128] {
            let mut raw = manifest(&[2]);
            raw[offset] = raw[offset].wrapping_add(1);
            assert!(
                catalog
                    .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
                    .is_err(),
                "accepted malformed byte {offset}"
            );
        }
    });
}

#[test]
fn realtime_parameter_bounds_and_activation_overflow_never_create_authority() {
    with_catalog(|catalog, policy, signer| {
        for (offset, value) in [
            (16, 0),
            (72, 100),
            (80, 0),
            (88, 101),
            (88, 0),
            (96, 0),
            (96, 81),
        ] {
            let mut raw = manifest(&[2]);
            raw[offset..offset + 8].copy_from_slice(&u64::to_le_bytes(value));
            assert!(
                catalog
                    .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
                    .is_err(),
                "accepted field {offset}={value}"
            );
        }
        let mut raw = manifest(&[2]);
        raw[34] = 0;
        assert!(
            catalog
                .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
                .is_err()
        );
        let raw = manifest(&[2]);
        let grant = catalog
            .qualify_realtime(policy, &raw, &sign(signer, policy.digest(), &raw))
            .unwrap();
        assert_eq!(
            grant.contract_for(2, [2; 32], u64::MAX - 4),
            Err(Error::Invalid)
        );
        assert_eq!(
            grant.contract_for(2, [2; 32], u64::MAX - 84),
            Err(Error::Invalid)
        );
    });
}

#[test]
fn realtime_truncated_or_extended_objects_do_not_parse() {
    with_catalog(|catalog, policy, signer| {
        let raw = manifest(&[1]);
        for len in [0, 31, 32, 127, REALTIME_BYTES - 1] {
            let short = &raw[..len];
            assert!(
                catalog
                    .qualify_realtime(policy, short, &sign(signer, policy.digest(), short))
                    .is_err()
            );
        }
        let mut long = raw.to_vec();
        long.push(0);
        assert!(
            catalog
                .qualify_realtime(policy, &long, &sign(signer, policy.digest(), &long))
                .is_err()
        );
    });
}

fn manifest_v2(selectors: &[u16]) -> [u8; 416] {
    let mut raw = [0; 416];
    raw[..32].copy_from_slice(&manifest(&[])[..32]);
    raw[..10].copy_from_slice(b"CYXRTS02\x02\0");
    raw[12..14].copy_from_slice(&(selectors.len() as u16).to_le_bytes());
    for (record, &selector) in raw[32..].chunks_exact_mut(96).zip(selectors) {
        // Use one image across all four roots. The signed selector, not
        // image equality, determines which roots may run in RT_SOFT.
        record.copy_from_slice(&manifest(&[1])[32..128]);
        record[..2].copy_from_slice(&selector.to_le_bytes());
    }
    raw
}

fn sign_v2(signer: &SigningKey, config: [u8; 32], raw: &[u8]) -> [u8; 64] {
    let digest: [u8; 32] = Sha256::digest(raw).into();
    signer
        .sign(&[b"CYX/STARTUP-REALTIME-SOFT/v2".as_slice(), &config, &digest].concat())
        .to_bytes()
}

#[test]
fn realtime_v2_binds_cpu0_and_keeps_omitted_roots_general() {
    with_catalog(|catalog, policy, signer| {
        for selectors in [&[0][..], &[2][..], &[0, 1, 2, 3][..]] {
            let raw = manifest_v2(selectors);
            let grant = catalog
                .qualify_realtime(policy, &raw, &sign_v2(signer, policy.digest(), &raw))
                .unwrap();
            assert_eq!(grant.len(), selectors.len());
            for selector in 0..=3 {
                let expected = selectors.contains(&selector);
                assert_eq!(grant.contains_selector(selector), expected);
                assert_eq!(
                    grant
                        .contract_for(selector, [1; 32], 1_000)
                        .unwrap()
                        .map(|c| c.anchor_ns),
                    expected.then_some(1_005)
                );
            }
            assert_eq!(grant.contract_for(4, [1; 32], 0), Err(Error::Invalid));
            if selectors.contains(&0) {
                assert_eq!(grant.contract_for(0, [2; 32], 0), Err(Error::Unauthorized));
                assert_eq!(
                    grant.contract_for(0, [1; 32], u64::MAX),
                    Err(Error::Invalid)
                );
            }
        }
    });
}

#[test]
fn realtime_v2_rejects_wrong_domain_tampering_and_noncanonical_profiles() {
    with_catalog(|catalog, policy, signer| {
        let raw = manifest_v2(&[0]);
        for signature in [
            sign(signer, policy.digest(), &raw),
            sign_v2(signer, [0; 32], &raw),
            sign_v2(signer, policy.digest(), &manifest_v2(&[1])),
        ] {
            assert_eq!(
                catalog.qualify_realtime(policy, &raw, &signature),
                Err(Error::Unauthorized)
            );
        }
        let reject = |wire: &[u8]| {
            let sig = sign_v2(signer, policy.digest(), wire);
            assert_eq!(
                catalog.qualify_realtime(policy, wire, &sig),
                Err(Error::Invalid)
            );
        };
        for selectors in [
            &[][..],
            &[0, 0][..],
            &[2, 0][..],
            &[4][..],
            &[0, 1, 2, 3, 4][..],
        ] {
            reject(&manifest_v2(selectors));
        }
        for (index, value) in [
            (7, b'1'),
            (8, 1),
            (24, 2),
            (25, 1),
            (34, 0),
            (35, 1),
            (104, 1),
            (415, 1),
        ] {
            let mut malformed = raw;
            malformed[index] = value;
            reject(&malformed);
        }
        reject(&raw[..320]);
        reject(&raw[..415]);
        let mut extended = raw.to_vec();
        extended.push(0);
        reject(&extended);
        // A v1 body with an actual nonzero package digest cannot select CPU0.
        let mut legacy = manifest(&[1]);
        legacy[32] = 0;
        assert_eq!(
            catalog.qualify_realtime(policy, &legacy, &sign(signer, policy.digest(), &legacy)),
            Err(Error::Invalid)
        );
    });
}
