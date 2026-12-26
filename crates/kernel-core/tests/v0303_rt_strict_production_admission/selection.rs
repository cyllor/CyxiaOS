//! The production selector must not downgrade an unsatisfied strict request.
use super::*;
use policy::{Admitted, Request, select};

// Authenticate a real v2 soft roster for the local root and one worker. Use
// the test issuer only, and keep the signed CPU cap independent of the host's
// chosen service reservation.
fn roster(q: u64, d: u64) -> cyxia_kernel_core::security::realtime::VerifiedRealtime {
    use cyxia_kernel_core::security::{
        offline_config_v1::{CatalogBindings, SIGNATURE_LABEL, VerifiedOfflineConfig},
        realtime::{REALTIME_BYTES_V2, REALTIME_SIGNATURE_LABEL_V2},
        startup_catalog_v0199::PinnedStartupCatalog,
    };
    use sha2::{Digest, Sha256};
    let issuer = SigningKey::from_bytes(&SEED);
    let key = issuer.verifying_key().to_bytes();
    let mut wire = [0u8; 576];
    wire[..8].copy_from_slice(b"FOYC\x01\x00\x00\x01");
    wire[8..12].copy_from_slice(&576u32.to_le_bytes());
    wire[12..16].copy_from_slice(&256u32.to_le_bytes());
    wire[16..32].fill(1);
    for i in [32, 40, 48, 56] {
        wire[i] = 1;
    }
    wire[64..160].fill(1);
    for (i, principal) in wire[256..512].chunks_exact_mut(16).enumerate() {
        principal[0] = (i + 1) as u8;
        principal[8] = 1;
    }
    let digest = Sha256::digest(&wire[256..512]);
    wire[160..192].copy_from_slice(&digest);
    let signed = [SIGNATURE_LABEL, &wire[..512]].concat();
    wire[512..].copy_from_slice(&issuer.sign(&signed).to_bytes());
    let config = VerifiedOfflineConfig::verify(
        &wire,
        &key,
        CatalogBindings {
            rule_generation: 1,
            security_generation: 1,
            key_generation: 1,
            rule_hash: [1; 32],
            security_hash: [1; 32],
            key_manifest_hash: [1; 32],
        },
        &mut [0; 1024],
        |_, _, lists| {
            assert!(lists.is_empty());
            Ok(())
        },
    )
    .unwrap();
    let catalog = PinnedStartupCatalog {
        boot_public_key: &key,
        offline_config: &wire,
        rules: &[],
        security_profile: &[0; 256],
        key_manifest: &[],
        key_generation: 1,
    };
    let mut raw = [0; REALTIME_BYTES_V2];
    raw[..10].copy_from_slice(b"CYXRTS02\x02\x00");
    raw[10] = 32;
    raw[12] = 2;
    raw[14] = 96;
    raw[16] = 1;
    raw[24] = 1;
    for (entry, selector) in raw[32..].chunks_exact_mut(96).zip([0, 2]) {
        entry[0] = selector;
        entry[2] = 10;
        entry[8..40].fill(2);
        entry[48..56].copy_from_slice(&100_000_000u64.to_le_bytes());
        entry[56..64].copy_from_slice(&d.to_le_bytes());
        entry[64..72].copy_from_slice(&q.to_le_bytes());
    }
    let msg = [
        REALTIME_SIGNATURE_LABEL_V2,
        &config.digest(),
        &Sha256::digest(raw),
    ]
    .concat();
    catalog
        .qualify_realtime(&config, &raw, &issuer.sign(&msg).to_bytes())
        .unwrap()
}

#[test]
fn signed_roots_must_fit_the_executable_turn_and_its_completion_before_d() {
    const TURN: u64 = 4_000_000;
    const SERVICE: u64 = 250_000;
    for (q, d, service, accept) in [
        (TURN, TURN, SERVICE, false),
        (TURN, TURN + SERVICE - 1, SERVICE, false),
        (TURN, TURN + SERVICE, SERVICE, true),
        (TURN, TURN + SERVICE + 1, SERVICE, true),
        (TURN, TURN, 0, true),
        (TURN - 1, TURN + SERVICE, SERVICE, false),
        (TURN, TURN + SERVICE, u64::MAX, false),
    ] {
        let roster = roster(q, d);
        for selector in [0, 1, 2] {
            let root = policy::Root {
                roster: &roster,
                config: roster.config_digest(),
                image: [2; 32],
                selector,
                linux: false,
                minimum_turn_ns: TURN,
                completion_ns: service,
            };
            let result = select::<1, 1, 4>(Request::Catalog(root));
            if selector == 1 {
                assert!(matches!(result, Ok(Admitted::General)));
            } else if accept {
                assert!(
                    matches!(result, Ok(Admitted::Soft(c)) if c.budget_ns == q && c.deadline_ns == d)
                );
            } else {
                assert_eq!(
                    result.err(),
                    Some(Fault::Unsupported),
                    "cpu={selector}, D={d}"
                );
            }
        }
    }
}

#[test]
fn selected_roots_cannot_fall_back_on_changed_identity_or_linux_endpoint() {
    let roster = roster(4_000_000, 5_000_000);
    for selector in [0, 2] {
        let root = || policy::Root {
            roster: &roster,
            config: roster.config_digest(),
            image: [2; 32],
            selector,
            linux: false,
            minimum_turn_ns: 4_000_000,
            completion_ns: 250_000,
        };
        for (candidate, fault) in [
            (
                policy::Root {
                    config: [0; 32],
                    ..root()
                },
                Fault::Changed,
            ),
            (
                policy::Root {
                    image: [1; 32],
                    ..root()
                },
                Fault::Unqualified,
            ),
            (
                policy::Root {
                    linux: true,
                    ..root()
                },
                Fault::Unsupported,
            ),
            (
                policy::Root {
                    minimum_turn_ns: 0,
                    ..root()
                },
                Fault::Unsupported,
            ),
        ] {
            assert_eq!(
                select::<1, 1, 4>(Request::Catalog(candidate)).err(),
                Some(fault)
            );
        }
    }
}

#[test]
fn strict_selection_never_reuses_serial_approval_for_dag_or_unproven_supply() {
    let v = Valid::<2>::new();
    let mut registry = GrantRegistry::new(ONE);
    for case in 0..4 {
        let mut profile = v.profile.clone();
        let mut current = live(&v);
        match case {
            0 => profile.tasks[0].contract.model = Model::Parallel { width: 2 },
            1 => current.supply = Supply::Throttled,
            2 => current.supply = Supply::Unknown,
            _ => {}
        }
        let request = native::StrictBoot {
            profile,
            topology: &v.top,
            registry: &mut registry,
            now: at(0),
            live: Some(&current),
            qualification: Some((&v.evidence, &v.certificate)),
        };
        let result = select::<2, 4, 3>(Request::Serial(Some(request)));
        if case < 3 {
            assert!(result.is_err(), "downgraded strict request {case}");
        } else {
            // No failed preparation registered a grant.
            assert!(matches!(result, Ok(Admitted::Serial(_))));
        }
    }
}

#[test]
fn missing_board_or_qualification_never_selects_general_or_soft() {
    assert_eq!(
        select::<2, 4, 3>(Request::Serial(None)).err(),
        Some(Fault::Unqualified)
    );
    let v = Valid::<2>::new();
    let current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    for missing in 0..3 {
        let request = native::StrictBoot {
            profile: v.profile.clone(),
            topology: &v.top,
            registry: &mut registry,
            now: at(0),
            live: (missing != 0).then_some(&current),
            qualification: (missing != 1).then_some((&v.evidence, &v.certificate)),
        };
        let result = select::<2, 4, 3>(Request::Serial(Some(request)));
        if missing < 2 {
            assert_eq!(result.err(), Some(Fault::Unqualified));
            continue;
        }
        let Admitted::Serial(mut domain) = result.unwrap() else {
            panic!("strict request silently downgraded");
        };
        let Action::Enter(dispatch) = domain.dispatch(&v.top, &current, at(100)).unwrap() else {
            panic!("no execution from qualified domain");
        };
        assert_eq!(domain.pending(), Some(dispatch));
        domain
            .settle(
                &v.top,
                dispatch,
                measured(dispatch, 100, 102),
                Exit::Published(42),
                |_| Ok(()),
                || (at(102), current),
            )
            .unwrap();
        assert!(domain.pending().is_none());
        assert_eq!(domain.receipts().count(), 1);
    }
}
