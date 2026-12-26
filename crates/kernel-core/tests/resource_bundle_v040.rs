//! Host-only candidate-model tests for the F12 R7.10 small slices.
//!
//! These tests use arithmetic vectors only. They do not establish real
//! capacity, real service supply, F13 authorization, proof verification or any
//! runtime gate: the design remains Proposed and its evidence is NOT_RUN.

use cyxia_kernel_core::v0302::budget::resource_bundle_v040::{
    BundleError, BundleFinalizeOutcome, BundleFinalizeRequest, BundleLedger, BundlePrepareOutcome,
    BundlePrepareRequest, BundleState, DelegateLedger, DelegateRequest, DelegateRoot,
    FinalizeDecision, Quantity, RESOURCE_DIMENSIONS, ResourceKind, ResourceScope, ResourceUnit,
    ResourceVector, SupplyQuality, SupplyWindow,
};

fn scope(domain: u64, ancestor: u64) -> ResourceScope {
    ResourceScope::new(domain, ancestor)
}

fn v(cpu_ns: u64, pages: u64, queues: u64) -> ResourceVector {
    ResourceVector::new(cpu_ns, pages, queues)
}

fn prepare_request(bundle: u64, digest: u64, resources: ResourceVector) -> BundlePrepareRequest {
    BundlePrepareRequest {
        bundle,
        digest,
        scope: scope(7, 3),
        generation: 1,
        expires_at: 100,
        resources,
    }
}

fn finalize_request(
    bundle: u64,
    finalize_key: u64,
    digest: u64,
    admission: Option<u64>,
    decision: FinalizeDecision,
    expected_revision: u64,
    usage: ResourceVector,
) -> BundleFinalizeRequest {
    BundleFinalizeRequest {
        bundle,
        finalize_key,
        digest,
        admission,
        decision,
        proof: finalize_key,
        expected_revision,
        usage,
    }
}

#[test]
fn quantities_must_carry_the_unit_of_their_dimension() {
    let good = ResourceVector::from_quantities(&[
        Quantity::new(ResourceKind::CpuNs, ResourceUnit::Nanoseconds, 9),
        Quantity::new(ResourceKind::Pages, ResourceUnit::Pages, 2),
        Quantity::new(ResourceKind::Queues, ResourceUnit::QueueSlots, 1),
    ])
    .unwrap();
    assert_eq!(good, v(9, 2, 1));

    assert_eq!(
        ResourceVector::from_quantities(&[Quantity::new(
            ResourceKind::CpuNs,
            ResourceUnit::QueueSlots,
            9,
        )]),
        Err(BundleError::UnitMismatch)
    );
    assert_eq!(
        ResourceVector::from_quantities(&[Quantity::new(
            ResourceKind::Pages,
            ResourceUnit::Nanoseconds,
            1,
        )]),
        Err(BundleError::UnitMismatch)
    );
    assert_eq!(
        ResourceVector::from_quantities(&[
            Quantity::new(ResourceKind::Pages, ResourceUnit::Pages, 1),
            Quantity::new(ResourceKind::Pages, ResourceUnit::Pages, 2),
        ]),
        Err(BundleError::Invalid)
    );
}

#[test]
fn delegate_shrinks_quota_scope_and_deadline() {
    let mut ledger = DelegateLedger::<8>::new(scope(7, 3));
    ledger
        .register_root(
            1,
            DelegateRoot {
                id: 1,
                generation: 1,
                expires_at: 100,
                quota: v(100, 10, 4),
            },
        )
        .unwrap();

    let request = DelegateRequest {
        key: 100,
        digest: 1,
        scope: scope(7, 3),
        parent: 1,
        child: 2,
        expected_parent_generation: 1,
        generation: 2,
        expires_at: 50,
        quota: v(40, 5, 2),
    };
    let outcome = ledger.delegate(5, request).unwrap();
    assert_eq!(outcome.child, 2);
    assert_eq!(outcome.quota, v(40, 5, 2));

    let root = ledger.account(1).unwrap();
    assert_eq!(root.allocated, v(40, 5, 2));
    assert_eq!(root.available().unwrap(), v(60, 5, 2));
    let child = ledger.account(2).unwrap();
    assert_eq!(child.parent, Some(1));
    assert_eq!(child.parent_generation, Some(1));
    assert_eq!(child.generation, 2);
    assert_eq!(child.limit, v(40, 5, 2));
    assert_eq!(child.allocated, v(0, 0, 0));

    // A different ancestor is not inside this delegate's scope.
    let wrong_ancestor = DelegateRequest {
        key: 101,
        digest: 2,
        child: 3,
        scope: scope(7, 4),
        ..request
    };
    assert_eq!(
        ledger.delegate(5, wrong_ancestor),
        Err(BundleError::ScopeMismatch)
    );
    assert!(ledger.account(3).is_none());
    assert_eq!(ledger.account(1).unwrap(), root);

    // A child deadline can shrink but cannot outlive its parent.
    let wrong_deadline = DelegateRequest {
        key: 102,
        digest: 3,
        child: 4,
        expires_at: 101,
        ..request
    };
    assert_eq!(
        ledger.delegate(5, wrong_deadline),
        Err(BundleError::Invalid)
    );
    assert!(ledger.account(4).is_none());
    assert_eq!(ledger.account(1).unwrap(), root);

    // The remaining parent quota can be consumed exactly, but never exceeded.
    let over_quota = DelegateRequest {
        key: 103,
        digest: 4,
        child: 4,
        quota: v(60, 5, 3),
        expires_at: 100,
        ..request
    };
    assert_eq!(ledger.delegate(5, over_quota), Err(BundleError::Capacity));
    assert!(ledger.account(4).is_none());
    assert_eq!(ledger.account(1).unwrap(), root);

    let equal_boundary = DelegateRequest {
        key: 104,
        digest: 5,
        child: 4,
        quota: v(60, 5, 2),
        expires_at: 100,
        ..request
    };
    ledger.delegate(5, equal_boundary).unwrap();
    let full = ledger.account(1).unwrap();
    assert_eq!(full.allocated, full.limit);

    let no_room = DelegateRequest {
        key: 105,
        digest: 6,
        child: 5,
        quota: v(1, 0, 0),
        ..request
    };
    assert_eq!(ledger.delegate(5, no_room), Err(BundleError::Capacity));
    assert!(ledger.account(5).is_none());
    assert_eq!(ledger.account(1).unwrap(), full);
}

#[test]
fn delegate_child_sums_never_exceed_parent_and_reparenting_conflicts() {
    let mut ledger = DelegateLedger::<16>::new(scope(7, 3));
    ledger
        .register_root(
            1,
            DelegateRoot {
                id: 1,
                generation: 1,
                expires_at: 100,
                quota: v(10, 2, 1),
            },
        )
        .unwrap();
    ledger
        .register_root(
            1,
            DelegateRoot {
                id: 20,
                generation: 1,
                expires_at: 100,
                quota: v(10, 2, 1),
            },
        )
        .unwrap();

    let base = DelegateRequest {
        key: 10,
        digest: 1,
        scope: scope(7, 3),
        parent: 1,
        child: 2,
        expected_parent_generation: 1,
        generation: 2,
        expires_at: 90,
        quota: v(6, 1, 1),
    };
    ledger.delegate(2, base).unwrap();
    let root_after_first = ledger.account(1).unwrap();

    // This sibling would push the parent's direct children sum past its quota.
    let over_sum = DelegateRequest {
        key: 11,
        digest: 2,
        child: 3,
        quota: v(5, 0, 0),
        ..base
    };
    assert_eq!(ledger.delegate(2, over_sum), Err(BundleError::Capacity));
    assert!(ledger.account(3).is_none());
    assert_eq!(ledger.account(1).unwrap(), root_after_first);

    let sibling = DelegateRequest {
        key: 12,
        digest: 3,
        child: 3,
        quota: v(4, 1, 0),
        ..base
    };
    ledger.delegate(2, sibling).unwrap();
    let root_full = ledger.account(1).unwrap();
    assert_eq!(root_full.allocated, root_full.limit);

    // A child can only delegate within its own shrunken quota.
    let over_grandchild = DelegateRequest {
        key: 13,
        digest: 4,
        parent: 2,
        child: 4,
        expected_parent_generation: 2,
        generation: 3,
        quota: v(7, 0, 0),
        ..base
    };
    assert_eq!(
        ledger.delegate(2, over_grandchild),
        Err(BundleError::Capacity)
    );
    assert!(ledger.account(4).is_none());
    assert_eq!(ledger.account(2).unwrap().allocated, v(0, 0, 0));

    let grandchild = DelegateRequest {
        key: 14,
        digest: 5,
        parent: 2,
        child: 4,
        expected_parent_generation: 2,
        generation: 3,
        quota: v(6, 0, 0),
        ..base
    };
    ledger.delegate(2, grandchild).unwrap();
    assert_eq!(ledger.account(2).unwrap().allocated, v(6, 0, 0));
    assert_eq!(ledger.account(4).unwrap().parent, Some(2));

    // An existing child cannot be adopted by a different parent (or root).
    let reparent = DelegateRequest {
        key: 15,
        digest: 6,
        parent: 20,
        child: 2,
        quota: v(1, 0, 0),
        ..base
    };
    assert_eq!(ledger.delegate(2, reparent), Err(BundleError::Conflict));
    assert_eq!(ledger.account(2).unwrap().parent, Some(1));
    assert_eq!(ledger.account(20).unwrap().allocated, v(0, 0, 0));
    assert_eq!(ledger.account(1).unwrap(), root_full);
}

#[test]
fn duplicate_delegate_key_is_idempotent_and_other_digest_conflicts() {
    let mut ledger = DelegateLedger::<8>::new(scope(7, 3));
    ledger
        .register_root(
            1,
            DelegateRoot {
                id: 1,
                generation: 1,
                expires_at: 100,
                quota: v(100, 10, 4),
            },
        )
        .unwrap();
    let request = DelegateRequest {
        key: 100,
        digest: 77,
        scope: scope(7, 3),
        parent: 1,
        child: 2,
        expected_parent_generation: 1,
        generation: 2,
        expires_at: 50,
        quota: v(40, 2, 1),
    };

    let first = ledger.delegate(5, request).unwrap();
    let after_first = ledger.account(1).unwrap();
    let replay = ledger.delegate(6, request).unwrap();
    assert_eq!(replay, first);
    assert_eq!(ledger.account(1).unwrap(), after_first);

    let changed_digest = DelegateRequest {
        digest: 78,
        ..request
    };
    assert_eq!(
        ledger.delegate(6, changed_digest),
        Err(BundleError::Conflict)
    );
    let changed_quota = DelegateRequest {
        quota: v(41, 2, 1),
        ..request
    };
    assert_eq!(
        ledger.delegate(6, changed_quota),
        Err(BundleError::Conflict)
    );
    assert_eq!(ledger.account(1).unwrap(), after_first);
    assert_eq!(ledger.account(2).unwrap().limit, v(40, 2, 1));

    // The same child id under a fresh key is still a conflict and has no
    // effect on the first parent's reserved quota.
    let another_key = DelegateRequest {
        key: 101,
        ..request
    };
    assert_eq!(ledger.delegate(6, another_key), Err(BundleError::Conflict));
    assert_eq!(ledger.account(1).unwrap(), after_first);
}

#[test]
fn delegate_expiry_and_old_generation_are_stale_without_releasing_quota() {
    let mut ledger = DelegateLedger::<16>::new(scope(7, 3));
    ledger
        .register_root(
            1,
            DelegateRoot {
                id: 1,
                generation: 1,
                expires_at: 100,
                quota: v(100, 10, 10),
            },
        )
        .unwrap();
    let base = DelegateRequest {
        key: 1,
        digest: 1,
        scope: scope(7, 3),
        parent: 1,
        child: 2,
        expected_parent_generation: 1,
        generation: 2,
        expires_at: 50,
        quota: v(40, 4, 4),
    };
    ledger.delegate(5, base).unwrap();
    let root = ledger.account(1).unwrap();

    let stale_generation = DelegateRequest {
        key: 2,
        digest: 2,
        child: 3,
        expected_parent_generation: 9,
        ..base
    };
    assert_eq!(
        ledger.delegate(10, stale_generation),
        Err(BundleError::Stale)
    );
    assert!(ledger.account(3).is_none());
    assert_eq!(ledger.account(1).unwrap(), root);

    let expired_parent = DelegateRequest {
        key: 3,
        digest: 3,
        child: 3,
        expires_at: 100,
        ..base
    };
    assert_eq!(
        ledger.delegate(100, expired_parent),
        Err(BundleError::Expired)
    );
    assert!(ledger.account(3).is_none());

    let expired_child = DelegateRequest {
        key: 4,
        digest: 4,
        parent: 2,
        child: 3,
        expected_parent_generation: 2,
        generation: 3,
        expires_at: 40,
        quota: v(1, 0, 0),
        ..base
    };
    assert_eq!(
        ledger.delegate(50, expired_child),
        Err(BundleError::Expired)
    );
    assert!(ledger.account(3).is_none());

    let live_child_delegation = DelegateRequest {
        key: 5,
        digest: 5,
        parent: 2,
        child: 3,
        expected_parent_generation: 2,
        generation: 3,
        expires_at: 40,
        quota: v(1, 0, 0),
        ..base
    };
    ledger.delegate(20, live_child_delegation).unwrap();
    assert_eq!(ledger.account(3).unwrap().parent, Some(2));

    // Advance the root generation: old descendants remain allocated but the
    // stale parent chain can no longer delegate.
    ledger.advance_generation(1, 2).unwrap();
    assert_eq!(ledger.account(1).unwrap().allocated, root.allocated);
    let from_stale_chain = DelegateRequest {
        key: 6,
        digest: 6,
        parent: 2,
        child: 4,
        expected_parent_generation: 2,
        generation: 4,
        expires_at: 40,
        quota: v(1, 0, 0),
        ..base
    };
    assert_eq!(
        ledger.delegate(21, from_stale_chain),
        Err(BundleError::Stale)
    );
    assert!(ledger.account(4).is_none());

    // The root itself can still delegate with its current generation.
    let refreshed_root = DelegateRequest {
        key: 7,
        digest: 7,
        child: 4,
        expected_parent_generation: 2,
        generation: 3,
        expires_at: 100,
        quota: v(1, 0, 0),
        ..base
    };
    ledger.delegate(21, refreshed_root).unwrap();
    assert_eq!(ledger.account(4).unwrap().parent, Some(1));
    assert_eq!(ledger.account(1).unwrap().allocated, v(41, 4, 4));
}

#[test]
fn bundle_prepare_is_all_or_nothing_across_dimensions() {
    let mut ledger = BundleLedger::<8>::new(
        scope(7, 3),
        1,
        v(10, 2, 1),
        SupplyWindow::guaranteed(v(10, 2, 1), v(100, 100, 100)),
    )
    .unwrap();

    let first = ledger
        .prepare(1, prepare_request(1, 1, v(5, 2, 1)))
        .unwrap();
    assert_eq!(
        first,
        BundlePrepareOutcome {
            bundle: 1,
            state: BundleState::Prepared,
            revision: 1,
        }
    );
    let after_first = ledger.accounting();
    assert_eq!(after_first.promised, v(5, 2, 1));
    assert_eq!(after_first.active, v(0, 0, 0));
    assert_eq!(after_first.free().unwrap(), v(5, 0, 0));

    // CPU has room, but pages and queues do not: no dimension may be retained.
    assert_eq!(
        ledger.prepare(2, prepare_request(2, 2, v(5, 1, 1))),
        Err(BundleError::Capacity)
    );
    assert_eq!(ledger.accounting(), after_first);
    assert!(ledger.snapshot(2).is_none());

    let wrong_scope = BundlePrepareRequest {
        scope: scope(7, 4),
        ..prepare_request(3, 3, v(1, 0, 0))
    };
    assert_eq!(
        ledger.prepare(2, wrong_scope),
        Err(BundleError::ScopeMismatch)
    );
    assert_eq!(ledger.accounting(), after_first);
}

#[test]
fn bundle_prepare_checks_guaranteed_lower_and_fails_unknown_quality_closed() {
    // The diagnostic upper is 100 and capacity is 100, but only 6 is
    // guaranteed. Eight must be refused even though both upper values fit.
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(100, 100, 100),
        SupplyWindow::guaranteed(v(6, 6, 6), v(100, 100, 100)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(6, 0, 0)))
        .unwrap();
    let before = ledger.accounting();
    assert_eq!(
        ledger.prepare(2, prepare_request(2, 2, v(1, 1, 1))),
        Err(BundleError::LowerBound)
    );
    assert_eq!(ledger.accounting(), before);
    assert!(ledger.snapshot(2).is_none());

    let view = ledger.pressure_view(scope(7, 3), v(1, 0, 0)).unwrap();
    let cpu = view.row(ResourceKind::CpuNs).unwrap();
    assert_eq!(cpu.guaranteed_lower, 6);
    assert_eq!(cpu.demand, Some(7));
    assert_eq!(cpu.lower_bound_ok, Some(false));
    assert_eq!(cpu.capacity_ok, Some(true));

    let mut unknown = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 10, 10),
        SupplyWindow::unknown(v(10, 10, 10), v(10, 10, 10)),
    )
    .unwrap();
    assert_eq!(
        unknown.prepare(1, prepare_request(1, 1, v(1, 1, 1))),
        Err(BundleError::UnknownQuality)
    );
    assert!(unknown.accounting().promised.is_zero());
    let view = unknown.pressure_view(scope(7, 3), v(0, 0, 0)).unwrap();
    assert_eq!(view.quality(), SupplyQuality::Unknown);
    // Missing quality is "unknown", never a zero-valued proof.
    assert_eq!(view.row(ResourceKind::CpuNs).unwrap().lower_bound_ok, None);
    assert_eq!(view.row(ResourceKind::CpuNs).unwrap().demand, Some(0));

    // A lower bound above its diagnostic upper is not a usable supply window.
    assert_eq!(
        BundleLedger::<4>::new(
            scope(7, 3),
            1,
            v(100, 100, 100),
            SupplyWindow::guaranteed(v(11, 0, 0), v(10, 0, 0)),
        )
        .err(),
        Some(BundleError::InvalidSupply)
    );
}

#[test]
fn bundle_prepare_replay_is_idempotent_and_changed_request_conflicts() {
    let mut ledger = BundleLedger::<8>::new(
        scope(7, 3),
        1,
        v(10, 10, 10),
        SupplyWindow::guaranteed(v(10, 10, 10), v(10, 10, 10)),
    )
    .unwrap();
    let request = prepare_request(5, 77, v(2, 1, 1));
    let first = ledger.prepare(1, request).unwrap();
    let after_first = ledger.accounting();

    assert_eq!(ledger.prepare(2, request).unwrap(), first);
    assert_eq!(ledger.accounting(), after_first);

    assert_eq!(
        ledger.prepare(
            3,
            BundlePrepareRequest {
                digest: 78,
                ..request
            }
        ),
        Err(BundleError::Conflict)
    );
    assert_eq!(
        ledger.prepare(
            3,
            BundlePrepareRequest {
                resources: v(3, 1, 1),
                ..request
            }
        ),
        Err(BundleError::Conflict)
    );
    assert_eq!(ledger.accounting(), after_first);

    let stale = BundlePrepareRequest {
        bundle: 6,
        digest: 6,
        generation: 2,
        ..prepare_request(6, 6, v(1, 1, 1))
    };
    assert_eq!(ledger.prepare(3, stale), Err(BundleError::Stale));
    assert!(ledger.snapshot(6).is_none());

    // Replaying the prepare after admission reports the current state and
    // does not reserve a second time.
    ledger.bind_admission(5, 9, 2).unwrap();
    let after_bind = ledger.accounting();
    let replay = ledger.prepare(3, request).unwrap();
    assert_eq!(replay.state, BundleState::Active);
    assert_eq!(replay.revision, 2);
    assert_eq!(ledger.accounting(), after_bind);
}

#[test]
fn bundle_bind_moves_the_whole_p_into_a_and_is_idempotent() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(4, 2, 1)))
        .unwrap();
    assert_eq!(ledger.accounting().promised, v(4, 2, 1));
    assert!(ledger.accounting().active.is_zero());

    let active = ledger.bind_admission(1, 9, 2).unwrap();
    assert_eq!(active.state, BundleState::Active);
    assert_eq!(active.revision, 2);
    assert_eq!(active.admission, Some(9));
    let after_bind = ledger.accounting();
    assert!(after_bind.promised.is_zero());
    assert_eq!(after_bind.active, v(4, 2, 1));
    assert_eq!(after_bind.consumed, v(0, 0, 0));
    assert_eq!(after_bind.custody, v(0, 0, 0));

    assert_eq!(ledger.bind_admission(1, 9, 3).unwrap(), active);
    assert_eq!(ledger.accounting(), after_bind);
    assert_eq!(ledger.bind_admission(1, 10, 3), Err(BundleError::Conflict));
    assert_eq!(ledger.accounting(), after_bind);

    // One admission marker cannot bind a second bundle.
    ledger
        .prepare(2, prepare_request(2, 2, v(1, 1, 0)))
        .unwrap();
    let with_second_prepared = ledger.accounting();
    assert_eq!(ledger.bind_admission(2, 9, 3), Err(BundleError::Conflict));
    assert_eq!(ledger.accounting(), with_second_prepared);

    // An unbound bundle is expired at its deadline, but its P is not erased.
    let mut expiring = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    let expiring_request = BundlePrepareRequest {
        expires_at: 5,
        ..prepare_request(1, 1, v(1, 0, 0))
    };
    expiring.prepare(4, expiring_request).unwrap();
    assert_eq!(expiring.bind_admission(1, 99, 5), Err(BundleError::Expired));
    assert_eq!(expiring.accounting().promised, v(1, 0, 0));
}

#[test]
fn bundle_finalize_complete_settles_usage_and_releases_only_unused() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(8, 2, 1)))
        .unwrap();
    ledger.bind_admission(1, 9, 2).unwrap();
    let rev = ledger.snapshot(1).unwrap().revision;

    let request = finalize_request(
        1,
        55,
        55,
        Some(9),
        FinalizeDecision::Complete,
        rev,
        v(5, 1, 0),
    );
    let outcome = ledger.finalize(request).unwrap();
    assert_eq!(
        outcome,
        BundleFinalizeOutcome {
            state: BundleState::Settled,
            revision: rev + 1,
            pending_ref: None,
        }
    );

    let settled = ledger.accounting();
    assert_eq!(settled.consumed, v(5, 1, 0));
    assert_eq!(settled.promised, v(0, 0, 0));
    assert_eq!(settled.active, v(0, 0, 0));
    assert_eq!(settled.custody, v(0, 0, 0));
    assert_eq!(settled.free().unwrap(), v(5, 3, 2));
    assert_eq!(ledger.snapshot(1).unwrap().state, BundleState::Settled);

    // An identical retry is idempotent: consumed never becomes refundable and
    // the unused part is not released a second time.
    assert_eq!(ledger.finalize(request).unwrap(), outcome);
    assert_eq!(ledger.accounting(), settled);
    assert_eq!(
        ledger.finalize(BundleFinalizeRequest {
            digest: 56,
            ..request
        }),
        Err(BundleError::Conflict)
    );
    assert_eq!(ledger.accounting(), settled);

    // Exactly the proven free part can be prepared again.
    ledger
        .prepare(4, prepare_request(2, 2, v(5, 3, 2)))
        .unwrap();
    assert_eq!(
        ledger.prepare(5, prepare_request(3, 3, v(1, 0, 0))),
        Err(BundleError::Capacity)
    );
}

#[test]
fn bundle_finalize_partial_overuse_leaves_no_partial_settlement() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(4, 2, 1),
        SupplyWindow::guaranteed(v(4, 2, 1), v(4, 2, 1)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(4, 2, 1)))
        .unwrap();
    ledger.bind_admission(1, 7, 2).unwrap();
    let before = ledger.accounting();
    let rev = ledger.snapshot(1).unwrap().revision;

    // CPU and queues fit their usage; pages overrun. Nothing may be settled.
    assert_eq!(
        ledger.finalize(finalize_request(
            1,
            70,
            70,
            Some(7),
            FinalizeDecision::Complete,
            rev,
            v(2, 3, 1),
        )),
        Err(BundleError::InsufficientReserved)
    );
    assert_eq!(ledger.accounting(), before);
    assert_eq!(ledger.snapshot(1).unwrap().revision, rev);
    assert_eq!(ledger.snapshot(1).unwrap().state, BundleState::Active);

    ledger
        .finalize(finalize_request(
            1,
            71,
            71,
            Some(7),
            FinalizeDecision::Complete,
            rev,
            v(2, 1, 0),
        ))
        .unwrap();
    let settled = ledger.accounting();
    assert_eq!(settled.consumed, v(2, 1, 0));
    assert_eq!(settled.free().unwrap(), v(2, 1, 1));
}

#[test]
fn bundle_finalize_unknown_keeps_everything_in_q() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(4, 2, 1),
        SupplyWindow::guaranteed(v(4, 2, 1), v(4, 2, 1)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(4, 2, 1)))
        .unwrap();
    ledger.bind_admission(1, 3, 2).unwrap();
    let rev = ledger.snapshot(1).unwrap().revision;

    let request = finalize_request(
        1,
        80,
        80,
        Some(3),
        FinalizeDecision::Unknown,
        rev,
        v(0, 0, 0),
    );
    let outcome = ledger.finalize(request).unwrap();
    assert_eq!(outcome.state, BundleState::Quarantined);
    assert_eq!(outcome.pending_ref, Some(80));

    let after = ledger.accounting();
    assert_eq!(after.custody, v(4, 2, 1));
    assert_eq!(after.promised, v(0, 0, 0));
    assert_eq!(after.active, v(0, 0, 0));
    assert_eq!(after.consumed, v(0, 0, 0));
    assert_eq!(after.free().unwrap(), v(0, 0, 0));

    // UNKNOWN releases nothing: even a one-page new bundle still cannot pass.
    assert_eq!(
        ledger.prepare(3, prepare_request(2, 2, v(1, 0, 0))),
        Err(BundleError::Capacity)
    );
    assert_eq!(ledger.accounting(), after);

    assert_eq!(ledger.finalize(request).unwrap(), outcome);
    assert_eq!(ledger.accounting(), after);
    assert_eq!(
        ledger.finalize(BundleFinalizeRequest {
            usage: v(0, 0, 1),
            ..request
        }),
        Err(BundleError::Conflict)
    );
    assert_eq!(ledger.accounting(), after);

    // UNKNOWN cannot claim a known usage amount in the same finalize.
    let mut second = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(4, 2, 1),
        SupplyWindow::guaranteed(v(4, 2, 1), v(4, 2, 1)),
    )
    .unwrap();
    second
        .prepare(1, prepare_request(1, 1, v(4, 2, 1)))
        .unwrap();
    second.bind_admission(1, 3, 2).unwrap();
    let second_before = second.accounting();
    assert_eq!(
        second.finalize(finalize_request(
            1,
            81,
            81,
            Some(3),
            FinalizeDecision::Unknown,
            2,
            v(1, 0, 0),
        )),
        Err(BundleError::Invalid)
    );
    assert_eq!(second.accounting(), second_before);
}

#[test]
fn bundle_finalize_cancel_of_prepared_releases_p_but_complete_is_invalid() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(2, 1, 1)))
        .unwrap();
    let before = ledger.accounting();
    let rev = ledger.snapshot(1).unwrap().revision;

    assert_eq!(
        ledger.finalize(finalize_request(
            1,
            90,
            90,
            None,
            FinalizeDecision::Complete,
            rev,
            v(0, 0, 0),
        )),
        Err(BundleError::InvalidState)
    );
    assert_eq!(ledger.accounting(), before);

    let outcome = ledger
        .finalize(finalize_request(
            1,
            91,
            91,
            None,
            FinalizeDecision::Cancel,
            rev,
            v(0, 0, 0),
        ))
        .unwrap();
    assert_eq!(outcome.state, BundleState::Cancelled);
    assert_eq!(ledger.accounting().promised, v(0, 0, 0));
    assert_eq!(ledger.accounting().free().unwrap(), v(10, 4, 2));
}

#[test]
fn bundle_finalize_single_cas_complete_first_wins() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 11, v(6, 2, 1)))
        .unwrap();
    ledger.bind_admission(1, 22, 2).unwrap();
    let rev = ledger.snapshot(1).unwrap().revision;
    let before = ledger.accounting();

    // A stale revision cannot win, even with an otherwise valid decision.
    let stale_revision = finalize_request(
        1,
        30,
        30,
        Some(22),
        FinalizeDecision::Complete,
        rev + 1,
        v(3, 1, 0),
    );
    assert_eq!(ledger.finalize(stale_revision), Err(BundleError::Stale));
    assert_eq!(ledger.accounting(), before);

    let complete = finalize_request(
        1,
        31,
        31,
        Some(22),
        FinalizeDecision::Complete,
        rev,
        v(3, 1, 0),
    );
    let won = ledger.finalize(complete).unwrap();
    assert_eq!(won.state, BundleState::Settled);
    let after_win = ledger.accounting();
    assert_eq!(after_win.consumed, v(3, 1, 0));
    assert_eq!(after_win.free().unwrap(), v(7, 3, 2));

    // The concurrent cancel that read the same revision is now a loser.
    let cancel = finalize_request(
        1,
        32,
        32,
        Some(22),
        FinalizeDecision::Cancel,
        rev,
        v(0, 0, 0),
    );
    assert_eq!(ledger.finalize(cancel), Err(BundleError::Conflict));
    assert_eq!(ledger.accounting(), after_win);
}

#[test]
fn bundle_finalize_single_cas_cancel_first_wins() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 4, 2),
        SupplyWindow::guaranteed(v(10, 4, 2), v(10, 4, 2)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(6, 2, 1)))
        .unwrap();
    ledger.bind_admission(1, 22, 2).unwrap();
    let rev = ledger.snapshot(1).unwrap().revision;

    let cancel = finalize_request(
        1,
        40,
        40,
        Some(22),
        FinalizeDecision::Cancel,
        rev,
        v(2, 0, 0),
    );
    let won = ledger.finalize(cancel).unwrap();
    assert_eq!(won.state, BundleState::Cancelled);
    let after_win = ledger.accounting();
    assert_eq!(after_win.consumed, v(2, 0, 0));
    assert_eq!(after_win.active, v(0, 0, 0));
    assert_eq!(after_win.free().unwrap(), v(8, 4, 2));

    let complete = finalize_request(
        1,
        41,
        41,
        Some(22),
        FinalizeDecision::Complete,
        rev,
        v(2, 0, 0),
    );
    assert_eq!(ledger.finalize(complete), Err(BundleError::Conflict));
    assert_eq!(ledger.accounting(), after_win);
}

#[test]
fn pressure_view_is_bounded_scoped_and_never_a_write_path() {
    let mut ledger = BundleLedger::<4>::new(
        scope(7, 3),
        1,
        v(10, 10, 10),
        SupplyWindow::guaranteed(v(8, 8, 8), v(9, 9, 9)),
    )
    .unwrap();
    ledger
        .prepare(1, prepare_request(1, 1, v(3, 2, 1)))
        .unwrap();
    let before = ledger.accounting();

    let view = ledger.pressure_view(scope(7, 3), v(2, 1, 1)).unwrap();
    assert_eq!(view.scope(), scope(7, 3));
    assert_eq!(view.generation(), 1);
    assert_eq!(view.quality(), SupplyQuality::Guaranteed);
    assert_eq!(view.rows().len(), RESOURCE_DIMENSIONS);

    let cpu = view.row(ResourceKind::CpuNs).unwrap();
    assert_eq!(cpu.unit, ResourceUnit::Nanoseconds);
    assert_eq!(cpu.consumed, 0);
    assert_eq!(cpu.unconsumed, 3);
    assert_eq!(cpu.new_commit, 2);
    assert_eq!(cpu.guaranteed_lower, 8);
    assert_eq!(cpu.capacity, 10);
    assert_eq!(cpu.demand, Some(5));
    assert_eq!(cpu.deficit, Some(0));
    assert_eq!(cpu.lower_bound_ok, Some(true));
    assert_eq!(cpu.capacity_ok, Some(true));

    let pages = view.row(ResourceKind::Pages).unwrap();
    assert_eq!(pages.unconsumed, 2);
    assert_eq!(pages.demand, Some(3));
    let queues = view.row(ResourceKind::Queues).unwrap();
    assert_eq!(queues.unconsumed, 1);
    assert_eq!(queues.demand, Some(2));

    // Projecting a probe is read-only: nothing is reserved by the view.
    assert_eq!(ledger.accounting(), before);

    // Out-of-scope domains and ancestors do not get a projection at all.
    assert_eq!(
        ledger.pressure_view(scope(8, 3), v(0, 0, 0)),
        Err(BundleError::UnauthorizedScope)
    );
    assert_eq!(
        ledger.pressure_view(scope(7, 4), v(0, 0, 0)),
        Err(BundleError::UnauthorizedScope)
    );
    assert_eq!(
        ledger.pressure_view(scope(8, 4), v(0, 0, 0)),
        Err(BundleError::UnauthorizedScope)
    );

    // The snapshot owns its rows: later ledger mutations do not change it.
    let frozen = view;
    ledger.bind_admission(1, 9, 2).unwrap();
    assert_eq!(ledger.accounting().active, v(3, 2, 1));
    assert_eq!(frozen.row(ResourceKind::CpuNs).unwrap().unconsumed, 3);
    assert_eq!(
        ledger.pressure_view(scope(7, 3), v(2, 1, 1)).unwrap(),
        frozen
    );

    let overflowing_view = ledger
        .pressure_view(scope(7, 3), v(u64::MAX, 0, 0))
        .unwrap();
    let overflow = overflowing_view.row(ResourceKind::CpuNs).unwrap();
    assert_eq!(overflow.demand, None);
    assert_eq!(overflow.lower_bound_ok, None);
    assert_eq!(overflow.capacity_ok, None);
    assert_eq!(ledger.accounting(), {
        let mut expected = before;
        expected.active = v(3, 2, 1);
        expected.promised = v(0, 0, 0);
        expected
    });
}
