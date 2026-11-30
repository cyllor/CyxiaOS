//! Host-only checks of observation custody and bounded advice evidence.
//! Trusted callbacks here simulate the already authenticated EL1 owner;
//! no test claims native role isolation, authorization or model execution.
use cyxia_control_model::native_v0199::{MAX_AGE_NS, SnapshotReplyV3};
use cyxia_kernel_core::control_plane::{
    Epochs, Error, Identity,
    advice_disposition_v1::{DISPOSITION_BYTES, DISPOSITION_MAGIC},
    advice_envelope_v1::{ADVICE_BYTES, ADVICE_MAGIC, TrustedAdviceScope},
    advice_ledger_v0199::{ADVICE_SLOTS, AdviceKey, AdviceResult, EvidenceLedger},
    role_manifest_v0199::{NativeRole, NativeRoleManifest, PrivateRegion, ROLES, SnapshotView},
    snapshot_store_v3::{DomainObservation, SnapshotStore, TARGETS, Target, VIEWS, ViewGrant},
};
use sha2::{Digest, Sha256};

const OPS: Identity = Identity {
    id: 6,
    generation: 1,
};
const SEC: Identity = Identity {
    id: 7,
    generation: 1,
};
const CTL: Identity = Identity {
    id: 2,
    generation: 1,
};
const SUP: Identity = Identity {
    id: 11,
    generation: 1,
};
fn manifest() -> NativeRoleManifest {
    NativeRoleManifest {
        online_mask: 15,
        other_protected_pool_bytes: 1024,
        other_control_ns_per_100ms: 10,
        members: core::array::from_fn(|i| NativeRole {
            role: ROLES[i],
            actor: Identity {
                id: u64::from(ROLES[i].id()),
                generation: 1,
            },
            ttbr0_root: 0x100000 + i as u64 * 4096,
            private_rw: PrivateRegion {
                base: 0x200000 + i as u64 * 4096,
                bytes: 4096,
            },
            caps: ROLES[i].allowed_caps(),
            control_ns_per_100ms: 1,
            cpu_mask: 1,
            thread_count: 1,
            endpoint_id: 10 + i as u64,
        }),
    }
}
fn target(domain: u16, id: u64, generation: u64) -> Target {
    Target {
        domain,
        object: Identity { id, generation },
        owner: Identity {
            id: 100 + u64::from(domain),
            generation: 1,
        },
    }
}
fn grant(
    m: &NativeRoleManifest,
    t: Target,
    actor: Identity,
    cap: u64,
    view: SnapshotView,
    mask: u16,
) -> ViewGrant {
    ViewGrant {
        cap,
        holder: actor,
        endpoint: m
            .members
            .iter()
            .find(|r| r.actor == actor)
            .unwrap()
            .endpoint_id,
        view,
        selector: t.object.id,
        domain: t.domain,
        target: t.object,
        allowed_fields: mask,
    }
}

#[test]
fn all_fifteen_domains_bind_same_local_id_to_distinct_observation_and_role_views() {
    let m = manifest();
    let mut store = SnapshotStore::new(9).unwrap();
    let observations: [DomainObservation; 15] = core::array::from_fn(|i| DomainObservation {
        target: target(i as u16 + 1, 17, 1),
        fields: [Some(i as u64 + 1), Some(2), Some(3), Some(1)],
    });
    for o in observations {
        let t = o.target;
        store
            .register_target(t, |actual| {
                assert_eq!(actual, t);
                Ok(())
            })
            .unwrap();
        let d = u64::from(t.domain);
        store
            .register_view(
                &m,
                grant(&m, t, OPS, d, SnapshotView::Operations, 0x0f7f),
                |_| Ok(()),
            )
            .unwrap();
        // F11 security evaluation kinds map to these five domains; no
        // security grant is invented for the remaining ten domains.
        if matches!(t.domain, 3 | 4 | 10 | 11 | 12) {
            store
                .register_view(
                    &m,
                    grant(&m, t, SEC, 100 + d, SnapshotView::RedactedSecurity, 0x0140),
                    |_| Ok(()),
                )
                .unwrap();
        }
    }
    let common = [Some(42), Some(8), None, None, None, None, None, None];
    assert_eq!(
        store.capture(4, 5, 1000, common, &observations, |_| Ok(())),
        Ok(1)
    );
    for o in observations {
        let d = o.target.domain;
        let cap = u64::from(d);
        let wire = store
            .read(&m, OPS, 0, cap, d, 17, 4, 5, 3000, |_| Ok(()))
            .unwrap();
        let snap = SnapshotReplyV3::decode(&wire).unwrap();
        assert_eq!(
            (
                snap.domain,
                snap.target_id,
                snap.target_generation,
                snap.boot_epoch,
                snap.snapshot_seq
            ),
            (d, 17, 1, 9, 1)
        );
        assert_eq!(snap.fields[8], Some(cap));
        assert_eq!(snap.fields[6], Some(2));
        assert_eq!(snap.fields[7], None);
        for cpu in 1..=3 {
            assert_eq!(
                store.read(&m, OPS, cpu, cap, d, 17, 4, 5, 3000, |_| panic!(
                    "wrong CPU reached verifier"
                )),
                Err(Error::Denied)
            );
        }
        for actor in [
            SEC,
            CTL,
            Identity {
                generation: 2,
                ..OPS
            },
        ] {
            assert_eq!(
                store.read(&m, actor, 0, cap, d, 17, 4, 5, 3000, |_| panic!(
                    "wrong actor reached verifier"
                )),
                Err(Error::Denied)
            );
        }
        let other = if d == 15 { 1 } else { d + 1 };
        assert_eq!(
            store.read(&m, OPS, 0, cap, other, 17, 4, 5, 3000, |_| panic!(
                "wrong domain reached verifier"
            )),
            Err(Error::Denied)
        );
        assert_eq!(
            store.read(&m, OPS, 0, cap, d, 18, 4, 5, 3000, |_| panic!(
                "wrong selector reached verifier"
            )),
            Err(Error::Denied)
        );
        assert_eq!(
            store.read(&m, OPS, 0, cap, d, 17, 4, 5, 3000, |_| Err(Error::Denied)),
            Err(Error::Denied)
        );
        assert_eq!(
            store.read(&m, OPS, 0, cap, d, 17, 4, 5, 1000 + MAX_AGE_NS, |_| Ok(())),
            Err(Error::Stale)
        );
        if matches!(d, 3 | 4 | 10 | 11 | 12) {
            let redacted = SnapshotReplyV3::decode(
                &store
                    .read(&m, SEC, 0, 100 + cap, d, 17, 4, 5, 3000, |_| Ok(()))
                    .unwrap(),
            )
            .unwrap();
            for (i, field) in redacted.fields.iter().enumerate() {
                assert_eq!(
                    *field,
                    if i == 6 {
                        Some(2)
                    } else if i == 8 {
                        Some(cap)
                    } else {
                        None
                    }
                );
            }
            assert_eq!(
                store.read(&m, OPS, 0, 100 + cap, d, 17, 4, 5, 3000, |_| panic!()),
                Err(Error::Denied)
            );
        } else {
            assert_eq!(
                store.read(&m, SEC, 0, 100 + cap, d, 17, 4, 5, 3000, |_| panic!()),
                Err(Error::Denied)
            );
        }
    }
}

#[test]
fn saturated_target_and_view_tables_keep_existing_evidence_and_revocation() {
    let m = manifest();
    let mut store = SnapshotStore::new(9).unwrap();
    assert_eq!(TARGETS, VIEWS);
    for i in 1..=TARGETS as u64 {
        let t = target(4, i, 1);
        store.register_target(t, |_| Ok(())).unwrap();
        store
            .register_view(
                &m,
                grant(&m, t, OPS, i, SnapshotView::Operations, 1 << 8),
                |_| Ok(()),
            )
            .unwrap();
    }
    let t = target(4, 1, 1);
    store
        .capture(
            4,
            5,
            1000,
            [None; 8],
            &[DomainObservation {
                target: t,
                fields: [Some(7), None, None, None],
            }],
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        store.register_target(target(4, TARGETS as u64 + 1, 1), |_| panic!()),
        Err(Error::Exhausted)
    );
    assert_eq!(
        store.register_view(
            &m,
            grant(&m, t, SEC, 1000, SnapshotView::RedactedSecurity, 1 << 8),
            |_| Ok(())
        ),
        Err(Error::Exhausted)
    );
    let read = store
        .read(&m, OPS, 0, 1, 4, 1, 4, 5, 1001, |_| Ok(()))
        .unwrap();
    assert_eq!(SnapshotReplyV3::decode(&read).unwrap().fields[8], Some(7));
    store.retire_target(t, |_| Ok(())).unwrap();
    let next = target(4, 1, 2);
    store.register_target(next, |_| Ok(())).unwrap();
    assert_eq!(
        store.read(&m, OPS, 0, 1, 4, 1, 4, 5, 1001, |_| panic!()),
        Err(Error::Denied)
    );
    store
        .register_view(
            &m,
            grant(&m, next, OPS, 1001, SnapshotView::Operations, 1 << 8),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        store.read(&m, OPS, 0, 1001, 4, 1, 4, 5, 1001, |_| Ok(())),
        Err(Error::NotReady)
    );
    store
        .capture(
            4,
            5,
            1002,
            [None; 8],
            &[DomainObservation {
                target: next,
                fields: [Some(8), None, None, None],
            }],
            |_| Ok(()),
        )
        .unwrap();
    store.advance_resources(5, 5, |_, _| Ok(())).unwrap();
    assert_eq!(
        store.read(&m, OPS, 0, 1001, 4, 1, 5, 5, 1003, |_| Ok(())),
        Err(Error::NotReady)
    );
}

fn put64(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn put16(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn advice(seq: u64) -> [u8; ADVICE_BYTES] {
    let mut b = [0; ADVICE_BYTES];
    b[..4].copy_from_slice(&ADVICE_MAGIC.to_le_bytes());
    put16(&mut b, 4, 1);
    put16(&mut b, 6, ADVICE_BYTES as u16);
    for (at, n) in [
        (8, 1),
        (16, seq),
        (24, 4),
        (32, 17),
        (40, 5),
        (48, 2),
        (56, 3),
        (64, 200),
        (72, 6),
    ] {
        put64(&mut b, at, n);
    }
    put16(&mut b, 80, 1);
    put16(&mut b, 82, 1);
    put16(&mut b, 86, 2);
    b[88..120].fill(3);
    b[120..152].fill(4);
    b
}
fn scope(now_ns: u64) -> TrustedAdviceScope<'static> {
    TrustedAdviceScope {
        epochs: Epochs {
            boot: 1,
            controller: 2,
            model: 6,
            resources: 2,
            cores: 3,
        },
        advisor_epoch: 1,
        snapshot_seq: 4,
        domain: 1,
        target: Identity {
            id: 17,
            generation: 5,
        },
        sampled_ns: 100,
        now_ns,
        action_kind: 1,
        candidates: &[2, 4],
        model_hash: [3; 32],
        candidate_set_hash: [4; 32],
    }
}
fn shadow(a: &[u8], seq: u64, now: u64) -> [u8; DISPOSITION_BYTES] {
    let mut b = [0; DISPOSITION_BYTES];
    b[..4].copy_from_slice(&DISPOSITION_MAGIC.to_le_bytes());
    put16(&mut b, 4, 1);
    put16(&mut b, 6, DISPOSITION_BYTES as u16);
    for (at, n) in [
        (8, 1),
        (16, 1),
        (24, seq),
        (32, 4),
        (56, 17),
        (64, 5),
        (72, 6),
        (80, now),
    ] {
        put64(&mut b, at, n);
    }
    for (at, n) in [
        (88, 1),
        (90, 1),
        (92, 5),
        (94, 6),
        (100, u16::MAX),
        (104, u16::MAX),
        (106, u16::MAX),
    ] {
        put16(&mut b, at, n);
    }
    b[112..144].fill(4);
    b[144..176].copy_from_slice(&Sha256::digest(a));
    b
}
#[test]
fn terminal_disposition_retry_preserves_monotonic_clock_watermark() {
    let mut l = EvidenceLedger::new(OPS, CTL, SUP, 1, 1).unwrap();
    let a = advice(1);
    let d = shadow(&a, 1, 150);
    assert_eq!(l.record(OPS, &a, &scope(150)), Ok(AdviceResult::Recorded));
    assert_eq!(l.finalize(CTL, &d, None, 150), Ok(AdviceResult::Finalized));
    assert_eq!(l.finalize(CTL, &d, None, 170), Ok(AdviceResult::Finalized));
    // Exact retry must not mutate immutable disposition bytes, but its
    // trusted time cannot be forgotten by the next admission.
    assert_eq!(l.record(OPS, &advice(2), &scope(169)), Err(Error::Clock));
    assert_eq!(l.pending(), 1);
    assert_eq!(
        l.record(OPS, &advice(2), &scope(170)),
        Ok(AdviceResult::Recorded)
    );
    l.consume_verified(
        SUP,
        AdviceKey {
            boot_epoch: 1,
            advisor_epoch: 1,
            advice_seq: 1,
        },
        |_, a0, d0| {
            assert_eq!(a0, &a);
            assert_eq!(d0, &d);
            Ok(())
        },
    )
    .unwrap();
}
#[test]
fn advice_overload_never_overwrites_evidence_or_grants_security_brain_advice_role() {
    let mut l = EvidenceLedger::new(OPS, CTL, SUP, 1, 1).unwrap();
    for seq in 1..=ADVICE_SLOTS as u64 {
        assert_eq!(
            l.record(OPS, &advice(seq), &scope(150)),
            Ok(AdviceResult::Recorded)
        );
    }
    let next = advice(ADVICE_SLOTS as u64 + 1);
    assert_eq!(l.record(OPS, &next, &scope(150)), Err(Error::Exhausted));
    assert_eq!(l.record(SEC, &next, &scope(150)), Err(Error::Denied));
    assert_eq!(l.pending(), ADVICE_SLOTS);
    let a = advice(1);
    let d = shadow(&a, 1, 150);
    assert_eq!(l.record(OPS, &a, &scope(150)), Ok(AdviceResult::ExactRetry));
    assert_eq!(l.finalize(SEC, &d, None, 150), Err(Error::Denied));
    assert_eq!(l.finalize(OPS, &d, None, 150), Err(Error::Denied));
    assert_eq!(l.finalize(CTL, &d, None, 150), Ok(AdviceResult::Finalized));
    let key = AdviceKey {
        boot_epoch: 1,
        advisor_epoch: 1,
        advice_seq: 1,
    };
    assert_eq!(
        l.consume_verified(SUP, key, |_, _, _| Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(l.record(OPS, &next, &scope(150)), Err(Error::Exhausted));
    l.consume_verified(SUP, key, |_, a0, d0| {
        assert_eq!(a0, &a);
        assert_eq!(d0, &d);
        Ok(())
    })
    .unwrap();
    assert_eq!(l.record(OPS, &a, &scope(150)), Err(Error::Stale));
    assert_eq!(
        l.record(OPS, &next, &scope(150)),
        Ok(AdviceResult::Recorded)
    );
    assert_eq!(l.pending(), ADVICE_SLOTS);
}

fn expired(a: &[u8], now: u64) -> [u8; DISPOSITION_BYTES] {
    let mut d = shadow(a, 1, now);
    put16(&mut d, 92, 4);
    put16(&mut d, 94, 4);
    d
}

#[test]
fn premature_expiry_cannot_freeze_or_release_advice() {
    let key = AdviceKey {
        boot_epoch: 1,
        advisor_epoch: 1,
        advice_seq: 1,
    };
    for actor in [CTL, SUP] {
        for (now, shadow_ns) in [(150, 151), (199, 199)] {
            let mut l = EvidenceLedger::new(OPS, CTL, SUP, 1, 1).unwrap();
            let a = advice(1);
            l.record(OPS, &a, &scope(150)).unwrap();
            assert_eq!(
                l.finalize(actor, &expired(&a, now), None, now),
                Err(Error::Denied)
            );
            assert_eq!(l.pending(), 1);
            assert_eq!(
                l.consume_verified(SUP, key, |_, _, _| panic!("premature custody")),
                Err(Error::NotReady)
            );
            let d = shadow(&a, 1, shadow_ns);
            assert_eq!(
                l.finalize(CTL, &d, None, shadow_ns),
                Ok(AdviceResult::Finalized)
            );
            // Existing terminal bytes remain queryable even after expiry.
            assert_eq!(l.finalize(CTL, &d, None, 201), Ok(AdviceResult::Finalized));
            assert_eq!(
                l.finalize(actor, &expired(&a, 201), None, 201),
                Err(Error::Denied)
            );
            l.consume_verified(SUP, key, |e, a0, d0| {
                assert_eq!(e.state, 5);
                assert_eq!(a0, &a);
                assert_eq!(d0, &d);
                Ok(())
            })
            .unwrap();
            assert_eq!(l.pending(), 0);
        }
    }
}

#[test]
fn due_expiry_preserves_role_binding_replay_and_custody() {
    let key = AdviceKey {
        boot_epoch: 1,
        advisor_epoch: 1,
        advice_seq: 1,
    };
    for actor in [CTL, SUP] {
        for now in [200, 201] {
            let mut l = EvidenceLedger::new(OPS, CTL, SUP, 1, 1).unwrap();
            let a = advice(1);
            l.record(OPS, &a, &scope(150)).unwrap();
            let d = expired(&a, now);
            for unauthorized in [
                OPS,
                SEC,
                Identity {
                    generation: 2,
                    ..actor
                },
            ] {
                assert_eq!(l.finalize(unauthorized, &d, None, now), Err(Error::Denied));
            }
            assert_eq!(
                l.finalize(CTL, &shadow(&a, 1, now), None, now),
                Err(Error::Expired)
            );
            assert_eq!(
                l.finalize(actor, &d, None, now),
                Ok(AdviceResult::Finalized)
            );
            assert_eq!(
                l.finalize(actor, &d, None, now + 2),
                Ok(AdviceResult::Finalized)
            );
            assert_eq!(l.finalize(actor, &d, None, now + 1), Err(Error::Clock));
            assert_eq!(
                l.finalize(actor, &expired(&a, now + 2), None, now + 2),
                Err(Error::Denied)
            );
            assert_eq!(
                l.consume_verified(SUP, key, |_, _, _| Err(Error::NotReady)),
                Err(Error::NotReady)
            );
            assert_eq!(l.pending(), 1);
            l.consume_verified(SUP, key, |e, a0, d0| {
                assert_eq!(e.state, 4);
                assert_eq!(a0, &a);
                assert_eq!(d0, &d);
                Ok(())
            })
            .unwrap();
            assert_eq!(l.pending(), 0);
            assert_eq!(l.record(OPS, &a, &scope(now + 2)), Err(Error::Stale));
        }
    }
}
