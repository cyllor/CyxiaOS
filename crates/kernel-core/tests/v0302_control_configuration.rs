#![cfg(feature = "v0302-candidate")]

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    security::Error,
    v0302::{
        authority::{
            BindingFacts, Dependency, Endpoint, Publication, ReadSet, RegisterError, RequestKey,
            Roles, ScopeAuthorities,
        },
        configuration::{
            ApplyReceipt, ChangeAuthority, CheckpointId, CommitEvidence, Configuration, Impact,
            Phase, ProfileVersion, Proposal, RecoveryHead, Request,
        },
        discovery::{Catalog, Snapshot, SnapshotBinding},
        time::Instant,
    },
};

fn stamp(ns: u64) -> Instant {
    Instant {
        timebase: NonZeroU64::MIN,
        time: TimeNs(ns),
    }
}

const fn id(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

const fn endpoint(subject: u64, capability: u64) -> Endpoint {
    Endpoint {
        subject: id(subject),
        capability: id(capability),
    }
}

const SCOPE: Identity = id(271);
const OTHER_SCOPE: Identity = id(951);
const SUPERVISOR: Endpoint = endpoint(11, 77);
const ROLES: Roles = Roles {
    controller: endpoint(2, 78),
    publisher: endpoint(8, 79),
};
const DEP: Dependency = Dependency {
    kind: 3,
    object: id(55),
    version: 101,
};

fn read_dependency(kind: u16, object: Identity) -> Option<u64> {
    (kind == DEP.kind && object == DEP.object).then_some(DEP.version)
}

fn profile(epoch: u64, content: u8) -> ProfileVersion {
    ProfileVersion::new(epoch, [content; 32]).unwrap()
}

fn request(scope: Identity, epoch: u64) -> RequestKey {
    RequestKey {
        boot_epoch: 1,
        scope,
        authority_epoch: epoch,
        sequence: 1,
        request_digest: [11; 32],
    }
}

fn facts(scope: Identity, controller: Endpoint) -> BindingFacts {
    BindingFacts {
        scope,
        object: id(12),
        controller,
        config: profile(8, 1),
        rules: profile(17, 2),
        owner_epoch: 23,
        topology_epoch: Some(24),
        budget_grant: id(47),
        expires_at: stamp(200),
        model: None,
        candidates_digest: [3; 32],
        plan_digest: [4; 32],
    }
}

#[test]
fn distinct_scope_and_roles_gate_registration_and_publication() {
    let mut table = ScopeAuthorities::<2, 1>::new();
    let invalid_roles = Roles {
        publisher: Endpoint {
            subject: Identity {
                generation: 2,
                ..ROLES.controller.subject
            },
            capability: ROLES.publisher.capability,
        },
        ..ROLES
    };
    assert!(matches!(
        table.bind(SCOPE, 1, 1, invalid_roles, SUPERVISOR),
        Err(Error::Invalid)
    ));
    table.bind(SCOPE, 1, 1, ROLES, SUPERVISOR).unwrap();
    assert!(matches!(
        table.bind(
            Identity {
                generation: 2,
                ..SCOPE
            },
            1,
            1,
            ROLES,
            SUPERVISOR
        ),
        Err(Error::Conflict)
    ));
    table.bind(OTHER_SCOPE, 1, 1, ROLES, SUPERVISOR).unwrap();
    let first = table.get_mut(SCOPE).unwrap();
    let reads = ReadSet::new(&[DEP]).unwrap();
    let binding_facts = facts(SCOPE, ROLES.controller);
    assert_eq!(
        first.register(
            ROLES.publisher,
            request(SCOPE, 1),
            binding_facts,
            &[SCOPE],
            reads,
            stamp(100)
        ),
        Err(RegisterError::Guard(Error::Unauthorized))
    );
    assert_eq!(
        first.register(
            ROLES.controller,
            request(SCOPE, 1),
            binding_facts,
            &[SCOPE, OTHER_SCOPE],
            reads,
            stamp(100),
        ),
        Err(RegisterError::CrossScopeUnsupported)
    );
    let binding = first
        .register(
            ROLES.controller,
            request(SCOPE, 1),
            binding_facts,
            &[SCOPE],
            reads,
            stamp(100),
        )
        .unwrap();
    assert_eq!(
        first.publish(
            ROLES.controller,
            binding,
            binding_facts,
            stamp(100),
            read_dependency,
            || panic!()
        ),
        Err(Error::Unauthorized)
    );

    let second = table.get_mut(OTHER_SCOPE).unwrap();
    let other_facts = facts(OTHER_SCOPE, ROLES.controller);
    assert_eq!(
        second.publish(
            ROLES.publisher,
            binding,
            other_facts,
            stamp(100),
            read_dependency,
            || panic!()
        ),
        Err(Error::Stale)
    );
    // Give the second scope its own directory object. Reusing the numeric
    // request sequence cannot refer to the first scope's binding.
    let other_facts = BindingFacts {
        object: id(13),
        ..other_facts
    };
    let other = second
        .register(
            ROLES.controller,
            request(OTHER_SCOPE, 1),
            other_facts,
            &[OTHER_SCOPE],
            reads,
            stamp(100),
        )
        .unwrap();
    assert_ne!(binding.key(), other.key());
    let mut scopes = table.scopes_mut();
    let first = scopes.next().unwrap();
    let second = scopes.next().unwrap();
    assert_eq!((first.scope(), second.scope()), (SCOPE, OTHER_SCOPE));
    std::thread::scope(|threads| {
        let one = threads.spawn(move || {
            first.publish(
                ROLES.publisher,
                binding,
                binding_facts,
                stamp(100),
                read_dependency,
                || Ok(()),
            )
        });
        let two = threads.spawn(move || {
            second.publish(
                ROLES.publisher,
                other,
                other_facts,
                stamp(100),
                read_dependency,
                || Ok(()),
            )
        });
        assert_eq!(one.join().unwrap(), Ok(Publication::Published));
        assert_eq!(two.join().unwrap(), Ok(Publication::Published));
    });
}

#[test]
fn publication_rechecks_protected_fields_and_dependencies() {
    let mut table = ScopeAuthorities::<1, 1>::new();
    let scope = table.bind(SCOPE, 1, 1, ROLES, SUPERVISOR).unwrap();
    let current = facts(SCOPE, ROLES.controller);
    let reads = ReadSet::new(&[DEP]).unwrap();
    let binding = scope
        .register(
            ROLES.controller,
            request(SCOPE, 1),
            current,
            &[SCOPE],
            reads,
            stamp(100),
        )
        .unwrap();
    let changed = [
        BindingFacts {
            object: Identity {
                generation: 2,
                ..current.object
            },
            ..current
        },
        BindingFacts {
            config: profile(9, 1),
            ..current
        },
        BindingFacts {
            rules: profile(18, 2),
            ..current
        },
        BindingFacts {
            owner_epoch: 25,
            ..current
        },
        BindingFacts {
            topology_epoch: Some(25),
            ..current
        },
        BindingFacts {
            budget_grant: Identity {
                generation: 2,
                ..current.budget_grant
            },
            ..current
        },
        BindingFacts {
            expires_at: stamp(201),
            ..current
        },
        BindingFacts {
            candidates_digest: [29; 32],
            ..current
        },
        BindingFacts {
            plan_digest: [31; 32],
            ..current
        },
    ];
    for altered in changed {
        assert_eq!(
            scope.publish(
                ROLES.publisher,
                binding,
                altered,
                stamp(100),
                read_dependency,
                || panic!()
            ),
            Err(Error::Stale)
        );
    }
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            current,
            Instant {
                timebase: NonZeroU64::new(2).unwrap(),
                ..stamp(100)
            },
            read_dependency,
            || panic!()
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            current,
            stamp(100),
            |_, _| None,
            || panic!()
        ),
        Err(Error::Stale)
    );
    let new_model = BindingFacts {
        model: Some(profile(4, 88)),
        ..current
    };
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            new_model,
            stamp(100),
            read_dependency,
            || Ok(())
        ),
        Ok(Publication::Published)
    );
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            new_model,
            stamp(100),
            read_dependency,
            || panic!()
        ),
        Ok(Publication::Published)
    );
    for now in [stamp(200), stamp(199)] {
        assert_eq!(
            scope.publish(
                ROLES.publisher,
                binding,
                current,
                now,
                read_dependency,
                || panic!()
            ),
            Err(Error::Stale)
        );
    }
}

#[test]
fn fencing_never_replays_publication_or_discards_unknown_custody() {
    let mut table = ScopeAuthorities::<1, 1>::new();
    let scope = table.bind(SCOPE, 1, 9, ROLES, SUPERVISOR).unwrap();
    let key = request(SCOPE, 9);
    let assisted = BindingFacts {
        model: Some(profile(7, 44)),
        ..facts(SCOPE, ROLES.controller)
    };
    let reads = ReadSet::new(&[DEP]).unwrap();
    let binding = scope
        .register(ROLES.controller, key, assisted, &[SCOPE], reads, stamp(100))
        .unwrap();
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            BindingFacts {
                model: Some(profile(8, 45)),
                ..assisted
            },
            stamp(100),
            read_dependency,
            || panic!(),
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        scope.publish(
            ROLES.publisher,
            binding,
            assisted,
            stamp(100),
            read_dependency,
            || Err(Error::Unknown)
        ),
        Err(Error::Unknown)
    );
    assert_eq!(
        scope.register(ROLES.controller, key, assisted, &[SCOPE], reads, stamp(100)),
        Err(RegisterError::Guard(Error::Unknown))
    );
    let next = Roles {
        publisher: endpoint(91, 92),
        ..ROLES
    };
    assert_eq!(
        scope.transfer(SUPERVISOR, 10, next, |_, _, _, _| panic!()),
        Err(Error::Busy)
    );
    scope.fence(SUPERVISOR).unwrap();
    assert_eq!(
        scope.transfer(SUPERVISOR, 10, next, |_, _, _, _| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(scope.epoch(), 9);
    assert_eq!(scope.status(SUPERVISOR, key), Ok(Publication::Unknown));
    scope
        .transfer(SUPERVISOR, 10, next, |scope, old, from, to| {
            assert_eq!((scope, old, from, to), (SCOPE, 9, ROLES, next));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        scope.publish(
            next.publisher,
            binding,
            assisted,
            stamp(100),
            read_dependency,
            || panic!()
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        scope.register(
            ROLES.controller,
            request(SCOPE, 10),
            assisted,
            &[SCOPE],
            reads,
            stamp(100)
        ),
        Err(RegisterError::Guard(Error::Busy))
    );
    assert_eq!(
        scope.settle(SUPERVISOR, key, |_, _| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    scope
        .settle(SUPERVISOR, key, |stored, state| {
            assert_eq!(stored, binding);
            assert_eq!(state, Publication::Unknown);
            Ok(())
        })
        .unwrap();
    scope
        .register(
            ROLES.controller,
            request(SCOPE, 10),
            assisted,
            &[SCOPE],
            reads,
            stamp(100),
        )
        .unwrap();
}

const HOLD: Identity = id(181);
const IMPACTS: [Impact; 2] = [
    Impact {
        object: id(10),
        executor: id(11),
    },
    Impact {
        object: id(13),
        executor: id(14),
    },
];

fn targeted_proposal(target: ProfileVersion) -> Proposal {
    Proposal {
        request: Request {
            sequence: 51,
            digest: [61; 32],
        },
        approved_by: ChangeAuthority {
            subject: id(71),
            epoch: 8,
            configured: profile(10, 1),
            rules: profile(11, 2),
            keys: profile(12, 3),
        },
        target,
    }
}

fn prepared(proposal: Proposal) -> Configuration<2> {
    let mut owner = Configuration::new(
        proposal.approved_by.configured,
        proposal.request.sequence - 1,
    );
    let reads = ReadSet::new(&[DEP]).unwrap();
    owner.propose(proposal, reads, &IMPACTS).unwrap();
    owner
        .validate(
            proposal.request,
            proposal.approved_by,
            read_dependency,
            |_| Ok(()),
        )
        .unwrap();
    owner
        .prepare(
            proposal.request,
            proposal.approved_by,
            read_dependency,
            HOLD,
            |_, _| Ok(()),
        )
        .unwrap();
    owner
}

#[test]
fn discovery_keeps_the_applied_profile_while_a_commit_drains() {
    let proposal = targeted_proposal(profile(11, 81));
    let mut owner = prepared(proposal);
    owner
        .commit(
            proposal.request,
            proposal.approved_by,
            read_dependency,
            |_| Ok(()),
            |_, _| Ok(()),
        )
        .unwrap();
    owner.begin_draining(proposal.request).unwrap();
    let binding = SnapshotBinding {
        snapshot: id(96),
        holder: proposal.approved_by.subject,
        scope: SCOPE,
        query_digest: [17; 32],
        expires: stamp(300),
    };
    let catalog = Catalog {
        configured: proposal.target,
        effective: proposal.approved_by.configured,
        topology_epoch: 4,
        authority_epoch: proposal.approved_by.epoch,
        entries: &[],
        max_page_entries: 1,
    };
    let forged = Catalog {
        effective: proposal.target,
        ..catalog
    };
    assert!(matches!(
        Snapshot::begin(binding, owner.view(), forged, stamp(101), |_, _| Ok(())),
        Err(Error::Stale)
    ));
    let mut snapshot =
        Snapshot::begin(binding, owner.view(), catalog, stamp(101), |_, _| Ok(())).unwrap();
    let page = snapshot
        .read_page(binding.holder, None, 1, stamp(102), |_, _| Ok(()))
        .unwrap();
    assert_eq!(page.configured, proposal.target);
    assert_eq!(page.effective, proposal.approved_by.configured);
    assert_eq!(page.phase, Phase::Draining);
}

#[test]
fn target_rules_and_stale_authority_cannot_commit_their_own_change() {
    let proposal = targeted_proposal(profile(11, 81));
    let mut owner = prepared(proposal);
    let new = ChangeAuthority {
        configured: proposal.target,
        rules: profile(12, 82),
        keys: profile(13, 83),
        ..proposal.approved_by
    };
    let revoked = ChangeAuthority {
        epoch: 9,
        ..proposal.approved_by
    };
    for invalid in [new, revoked] {
        assert_eq!(
            owner.commit(
                proposal.request,
                invalid,
                read_dependency,
                |_| panic!(),
                |_, _| panic!()
            ),
            Err(Error::Unauthorized)
        );
    }
    assert_eq!(
        owner.commit(
            proposal.request,
            proposal.approved_by,
            |_, _| Some(99),
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.commit(
            proposal.request,
            proposal.approved_by,
            read_dependency,
            |_| Err(Error::Unauthorized),
            |_, _| panic!(),
        ),
        Err(Error::Unauthorized)
    );
    assert_eq!(owner.view().phase(), Phase::Prepared);
    assert_eq!(owner.view().configured(), proposal.approved_by.configured);
}

#[test]
fn unverified_draft_cannot_advance_the_authenticated_request_watermark() {
    let proposal = targeted_proposal(profile(11, 81));
    let authority = proposal.approved_by;
    let reads = ReadSet::new(&[DEP]).unwrap();
    let mut owner = Configuration::<2>::new(authority.configured, proposal.request.sequence - 1);
    owner.propose(proposal, reads, &IMPACTS).unwrap();
    owner
        .validate(proposal.request, authority, read_dependency, |_| Ok(()))
        .unwrap();
    owner.abort(proposal.request, |_, _| panic!()).unwrap();

    let draft = Proposal {
        request: Request {
            sequence: u64::MAX,
            digest: [71; 32],
        },
        ..proposal
    };
    owner.propose(draft, reads, &IMPACTS).unwrap();
    assert_eq!(
        owner.validate(draft.request, authority, read_dependency, |_| Err(
            Error::Unauthorized
        )),
        Err(Error::Unauthorized)
    );
    owner.abort(draft.request, |_, _| panic!()).unwrap();
    assert_eq!(owner.propose(proposal, reads, &IMPACTS), Ok(Phase::Aborted));

    let next = Proposal {
        request: Request {
            sequence: proposal.request.sequence + 1,
            digest: [72; 32],
        },
        ..proposal
    };
    assert_eq!(owner.propose(next, reads, &IMPACTS), Ok(Phase::Proposed));
    owner
        .validate(next.request, authority, read_dependency, |_| Ok(()))
        .unwrap();
}

#[test]
fn durable_commit_is_distinct_from_effective_and_retains_unknown() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut owner = prepared(proposal);
    assert_eq!(
        owner.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| Ok(()),
            |_, _| Err(Error::Unknown)
        ),
        Err(Error::Unknown)
    );
    assert!(owner.view().commit_unknown());
    assert_eq!(owner.check_admission(|_| panic!()), Err(Error::Unknown));
    assert_eq!(
        owner.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Unknown)
    );
    assert_eq!(owner.abort(request, |_, _| panic!()), Err(Error::Busy));
    owner
        .reconcile_commit(request, |_| Ok(CommitEvidence::Committed))
        .unwrap();
    assert_eq!(owner.view().phase(), Phase::Committed);
    assert_eq!(owner.view().configured(), proposal.target);
    assert_eq!(owner.view().effective(), proposal.approved_by.configured);
    // A pending expansion is still subject to the old limit; a contraction
    // combines the old effective limit and the new configured limit.
    let mut checked = Vec::new();
    owner
        .check_admission(|version| {
            checked.push(version);
            Ok(())
        })
        .unwrap();
    assert_eq!(checked, [proposal.approved_by.configured, proposal.target]);
    owner.begin_draining(request).unwrap();
    let applied_first = ApplyReceipt {
        request,
        profile: proposal.target,
        object: IMPACTS[0].object,
        evidence_digest: [91; 32],
    };
    assert_eq!(
        owner.record_applied(IMPACTS[1].executor, applied_first, |_| panic!()),
        Err(Error::Unauthorized)
    );
    owner
        .record_applied(IMPACTS[0].executor, applied_first, |_| Ok(()))
        .unwrap();
    owner
        .record_applied(IMPACTS[0].executor, applied_first, |_| panic!())
        .unwrap();
    let conflict = ApplyReceipt {
        evidence_digest: [92; 32],
        ..applied_first
    };
    assert_eq!(
        owner.record_applied(IMPACTS[0].executor, conflict, |_| panic!()),
        Err(Error::Conflict)
    );
    assert_eq!(owner.activate(request, |_, _| panic!()), Err(Error::Busy));
    owner
        .record_applied(
            IMPACTS[1].executor,
            ApplyReceipt {
                object: IMPACTS[1].object,
                ..conflict
            },
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        owner.activate(request, |_, _| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(owner.view().effective(), proposal.approved_by.configured);
    owner
        .activate(request, |seen, held| {
            assert_eq!((seen, held), (proposal, HOLD));
            Ok(())
        })
        .unwrap();
    assert_eq!(owner.view().effective(), proposal.target);
    assert_eq!(owner.view().phase(), Phase::Active);
    assert_eq!(
        owner.propose(proposal, ReadSet::new(&[DEP]).unwrap(), &IMPACTS),
        Ok(Phase::Active)
    );
    let changed = Proposal {
        request: Request {
            digest: [42; 32],
            ..request
        },
        ..proposal
    };
    assert_eq!(
        owner.propose(changed, ReadSet::new(&[DEP]).unwrap(), &IMPACTS),
        Err(Error::Conflict)
    );
}

#[test]
fn precommit_abort_cannot_race_an_uncertain_reservation_release() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut owner = prepared(proposal);
    assert_eq!(
        owner.abort(request, |_, _| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(
        owner.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Busy)
    );
    owner
        .abort(request, |_, held| {
            assert_eq!(held, HOLD);
            Ok(())
        })
        .unwrap();
    assert_eq!(owner.view().effective(), proposal.approved_by.configured);
    assert_eq!(
        owner.propose(proposal, ReadSet::new(&[DEP]).unwrap(), &IMPACTS),
        Ok(Phase::Aborted)
    );
}

#[test]
fn proved_no_effect_allows_a_commit_retry_under_current_authority() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut owner = prepared(proposal);
    let authority = proposal.approved_by;
    assert_eq!(
        owner.commit(
            request,
            authority,
            read_dependency,
            |_| Ok(()),
            |_, _| Err(Error::Unknown)
        ),
        Err(Error::Unknown)
    );
    assert_eq!(
        owner.reconcile_commit(request, |_| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert!(owner.view().commit_unknown());
    owner
        .reconcile_commit(request, |_| Ok(CommitEvidence::NoEffect))
        .unwrap();
    assert_eq!(owner.view().phase(), Phase::Prepared);
    assert!(!owner.view().commit_unknown());
    let revoked = ChangeAuthority {
        epoch: authority.epoch + 1,
        ..authority
    };
    assert_eq!(
        owner.commit(
            request,
            revoked,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Unauthorized)
    );
    owner
        .commit(
            request,
            authority,
            read_dependency,
            |_| Ok(()),
            |_, hold| {
                assert_eq!(hold, HOLD);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(owner.view().configured(), proposal.target);
    assert_eq!(owner.view().effective(), authority.configured);
}

fn checkpoint_id(generation: u64) -> CheckpointId {
    CheckpointId {
        owner: NonZeroU64::new(17).unwrap(),
        generation: NonZeroU64::new(generation).unwrap(),
    }
}

#[test]
fn recovery_keeps_unknown_commit_custody_before_allowing_a_retry() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut owner = prepared(proposal);
    assert_eq!(
        owner.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| Ok(()),
            |_, _| Err(Error::Unknown)
        ),
        Err(Error::Unknown)
    );
    let mut checkpoint = owner.into_checkpoint(checkpoint_id(3));
    let recorded = checkpoint.recorded_head().unwrap();
    assert_eq!(recorded.pending.unwrap().commit, None);

    let stale = checkpoint.resume(|_| {
        Ok(RecoveryHead {
            checkpoint: checkpoint_id(2),
            ..recorded
        })
    });
    assert!(matches!(stale, Err(Error::Stale)));
    let mut missing = recorded;
    missing.pending.as_mut().unwrap().reservation = None;
    assert!(matches!(
        checkpoint.resume(|_| Ok(missing)),
        Err(Error::Unknown)
    ));
    let mut foreign = recorded;
    foreign.pending.as_mut().unwrap().proposal.request.digest = [91; 32];
    assert!(matches!(
        checkpoint.resume(|_| Ok(foreign)),
        Err(Error::Conflict)
    ));
    let mut wrong_policy = recorded;
    wrong_policy
        .pending
        .as_mut()
        .unwrap()
        .proposal
        .approved_by
        .configured = proposal.target;
    assert!(matches!(
        checkpoint.resume(|_| Ok(wrong_policy)),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        checkpoint.resume(|_| Err(Error::Unauthorized)),
        Err(Error::Unauthorized)
    ));

    let mut recovered = checkpoint
        .resume(|saved| {
            let pending = saved.transaction().unwrap();
            assert_eq!(pending.proposal(), proposal);
            assert_eq!(pending.dependency_reads(), &ReadSet::new(&[DEP]).unwrap());
            assert_eq!(pending.reservation(), Some(HOLD));
            Ok(recorded)
        })
        .unwrap();
    assert!(matches!(checkpoint.resume(|_| panic!()), Err(Error::Stale)));
    assert!(recovered.view().commit_unknown());
    assert_eq!(recovered.check_admission(|_| panic!()), Err(Error::Unknown));
    assert_eq!(
        recovered.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Unknown)
    );
    recovered
        .reconcile_commit(request, |_| Ok(CommitEvidence::NoEffect))
        .unwrap();
    let target_rules = ChangeAuthority {
        configured: proposal.target,
        ..proposal.approved_by
    };
    assert_eq!(
        recovered.commit(
            request,
            target_rules,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Unauthorized)
    );
}

#[test]
fn recovery_discovers_a_confirmed_commit_without_widening_effective() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut checkpoint = prepared(proposal).into_checkpoint(checkpoint_id(1));
    let mut durable = checkpoint.recorded_head().unwrap();
    durable.configured = proposal.target;
    durable.pending.as_mut().unwrap().commit = Some(CommitEvidence::Committed);
    let mut invalid = durable;
    invalid.effective = proposal.target;
    assert!(matches!(
        checkpoint.resume(|_| Ok(invalid)),
        Err(Error::Stale)
    ));
    let mut recovered = checkpoint
        .resume(|saved| {
            assert_eq!(
                saved.transaction().unwrap().proposal().approved_by,
                proposal.approved_by
            );
            Ok(durable)
        })
        .unwrap();
    assert_eq!(recovered.view().phase(), Phase::Committed);
    assert_eq!(recovered.view().configured(), proposal.target);
    assert_eq!(
        recovered.view().effective(),
        proposal.approved_by.configured
    );
    assert_eq!(
        recovered.commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| panic!(),
            |_, _| panic!()
        ),
        Err(Error::Busy)
    );
    recovered.begin_draining(request).unwrap();
}

#[test]
fn recovery_preserves_partly_applied_receipts_and_original_reservation() {
    let proposal = targeted_proposal(profile(11, 81));
    let request = proposal.request;
    let mut owner = prepared(proposal);
    owner
        .commit(
            request,
            proposal.approved_by,
            read_dependency,
            |_| Ok(()),
            |_, _| Ok(()),
        )
        .unwrap();
    owner.begin_draining(request).unwrap();
    let first = ApplyReceipt {
        request,
        profile: proposal.target,
        object: IMPACTS[0].object,
        evidence_digest: [33; 32],
    };
    owner
        .record_applied(IMPACTS[0].executor, first, |_| Ok(()))
        .unwrap();

    let mut checkpoint = owner.into_checkpoint(checkpoint_id(4));
    let durable = checkpoint.recorded_head().unwrap();
    assert!(matches!(
        checkpoint.resume(|_| Err(Error::Unknown)),
        Err(Error::Unknown)
    ));
    let mut recovered = checkpoint
        .resume(|saved| {
            let pending = saved.transaction().unwrap();
            assert_eq!(pending.phase(), Phase::Draining);
            assert_eq!(pending.reservation(), Some(HOLD));
            assert!(
                pending
                    .impacts()
                    .eq([(IMPACTS[0], Some(first)), (IMPACTS[1], None)])
            );
            Ok(durable)
        })
        .unwrap();
    assert_eq!(
        recovered.view().effective(),
        proposal.approved_by.configured
    );
    assert_eq!(
        recovered.activate(request, |_, _| panic!()),
        Err(Error::Busy)
    );
    recovered
        .record_applied(IMPACTS[0].executor, first, |_| panic!())
        .unwrap();
    recovered
        .record_applied(
            IMPACTS[1].executor,
            ApplyReceipt {
                object: IMPACTS[1].object,
                evidence_digest: [34; 32],
                ..first
            },
            |_| Ok(()),
        )
        .unwrap();
    recovered
        .activate(request, |seen, hold| {
            assert_eq!((seen, hold), (proposal, HOLD));
            Ok(())
        })
        .unwrap();
    assert_eq!(recovered.view().effective(), proposal.target);
}

#[test]
fn recovery_retains_authenticated_terminal_retry_but_discards_a_draft() {
    let proposal = targeted_proposal(profile(11, 81));
    let mut owner = prepared(proposal);
    owner.abort(proposal.request, |_, _| Ok(())).unwrap();
    let reads = ReadSet::new(&[DEP]).unwrap();
    let draft = Proposal {
        request: Request {
            sequence: u64::MAX,
            digest: [99; 32],
        },
        ..proposal
    };
    owner.propose(draft, reads, &IMPACTS).unwrap();
    let mut checkpoint = owner.into_checkpoint(checkpoint_id(5));
    let recorded = checkpoint.recorded_head().unwrap();
    assert_eq!(recorded.last_request, proposal.request.sequence);
    assert_eq!(
        recorded.last_terminal,
        Some((proposal.request, Phase::Aborted))
    );
    assert!(recorded.pending.is_none());
    let missing_terminal = RecoveryHead {
        last_terminal: None,
        ..recorded
    };
    assert!(matches!(
        checkpoint.resume(|_| Ok(missing_terminal)),
        Err(Error::Stale)
    ));
    let mut recovered = checkpoint.resume(|_| Ok(recorded)).unwrap();
    assert_eq!(
        recovered.propose(proposal, reads, &IMPACTS),
        Ok(Phase::Aborted)
    );
    let next = Proposal {
        request: Request {
            sequence: proposal.request.sequence + 1,
            digest: [100; 32],
        },
        ..proposal
    };
    assert_eq!(
        recovered.propose(next, reads, &IMPACTS),
        Ok(Phase::Proposed)
    );
}
