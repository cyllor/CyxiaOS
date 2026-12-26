//! Host-only model checks for the R7.10 R2-ICD-013 `F03.ReclaimRequest`
//! candidate pure model. UNBOUND: no real allocator, page table, TLB/cache
//! invalidation, DMA stop, F10/F12/F13 gate or syscall is connected. This
//! suite is not a runtime or formal gate result.
use cyxia_prototype::domains::tasks::reclaim_v040::{
    MAX_RECLAIM_DOMAINS, MAX_RECLAIM_PAGES, MAX_RECLAIM_REQUESTS, MAX_RETAINED_REFS, PageRef,
    PageState, PressureDomainRef, ReclaimCategory, ReclaimCategorySet, ReclaimError, ReclaimModel,
    ReclaimPage, ReclaimRequest, StopProof,
};

const DOMAIN: u64 = 7;
const OTHER_DOMAIN: u64 = 8;

fn page_ref(id: u64) -> PageRef {
    PageRef { id, generation: 1 }
}

fn page(id: u64) -> ReclaimPage {
    ReclaimPage {
        page: page_ref(id),
        domain: DOMAIN,
        bytes: 32,
        category: ReclaimCategory::Rebuildable,
        pinned: false,
        active_leases: 0,
        must_keep: false,
        stop_proof: StopProof::Stopped {
            evidence: 1_000 + id,
        },
        trusted_backup: false,
    }
}

fn categories(items: &[ReclaimCategory]) -> ReclaimCategorySet {
    let mut set = ReclaimCategorySet::new();
    for &category in items {
        set.insert(category);
    }
    set
}

fn request(
    request_id: u64,
    pressure_domain: PressureDomainRef,
    allowed: &[ReclaimCategory],
    byte_limit: u64,
) -> ReclaimRequest {
    ReclaimRequest {
        request_id,
        pressure_domain,
        categories: categories(allowed),
        byte_limit,
    }
}

fn setup_model(pages: &[ReclaimPage]) -> (ReclaimModel, PressureDomainRef) {
    let mut model = ReclaimModel::new();
    let domain = model.register_domain(DOMAIN).unwrap();
    for &page in pages {
        model.register_page(page).unwrap();
    }
    (model, domain)
}

#[test]
fn request_selects_by_domain_category_and_bytes_limit() {
    let mut first = page(10);
    first.bytes = 64;
    let mut checkpointed = page(20);
    checkpointed.category = ReclaimCategory::Checkpointed;
    checkpointed.trusted_backup = true;
    let (mut model, domain) = setup_model(&[first, checkpointed, page(30)]);

    let other = model.register_domain(OTHER_DOMAIN).unwrap();
    let mut other_page = page(40);
    other_page.domain = OTHER_DOMAIN;
    model.register_page(other_page).unwrap();

    let req = request(
        1,
        domain,
        &[ReclaimCategory::Rebuildable, ReclaimCategory::Checkpointed],
        96,
    );
    let outcome = model.reclaim(req).unwrap();

    assert_eq!(
        outcome.released_bytes, 96,
        "limit is inclusive and fully used"
    );
    assert_eq!(outcome.retained_refs.len(), 1);
    assert_eq!(outcome.retained_refs.get(0), Some(page_ref(20)));
    assert_eq!(
        outcome.retained_refs.iter().collect::<Vec<_>>(),
        vec![page_ref(20)]
    );
    assert_eq!(model.page_state(page_ref(10)), Some(PageState::Released));
    assert_eq!(model.page_state(page_ref(30)), Some(PageState::Released));
    assert_eq!(model.page_state(page_ref(20)), Some(PageState::Resident));
    assert_eq!(model.page_state(page_ref(40)), Some(PageState::Resident));
    assert_eq!(model.total_released_bytes(), 96);
    assert_eq!(model.released_by(page_ref(10)), Some(1));
    assert_eq!(model.domain_ref(DOMAIN).unwrap().generation, 2);
    assert_eq!(
        model.domain_ref(OTHER_DOMAIN),
        Some(other),
        "other domain generation and pages are untouched"
    );

    assert_ne!(outcome.proof.id, 0);
    assert_eq!(outcome.proof.request, req);
    assert_eq!(outcome.proof.released_bytes, outcome.released_bytes);

    // The old domain reference is stale, but the old outcome remains
    // queryable and a fresh reference can reclaim the remaining page.
    assert_eq!(
        model.reclaim(request(2, domain, &[ReclaimCategory::Checkpointed], 32)),
        Err(ReclaimError::Stale)
    );
    assert_eq!(model.outcome(1), Some(outcome));
    let current = model.domain_ref(DOMAIN).unwrap();
    let next = model
        .reclaim(request(3, current, &[ReclaimCategory::Checkpointed], 32))
        .unwrap();
    assert_eq!(next.released_bytes, 32);
    assert_eq!(model.page_state(page_ref(20)), Some(PageState::Released));
    assert!(next.retained_refs.is_empty());
}

#[test]
fn requested_categories_filter_candidates_but_never_force_blocked_classes() {
    let mut checkpointed = page(2);
    checkpointed.category = ReclaimCategory::Checkpointed;
    checkpointed.trusted_backup = true;
    checkpointed.bytes = 40;
    let mut required = page(3);
    required.category = ReclaimCategory::Required;
    let mut unknown = page(4);
    unknown.category = ReclaimCategory::Unknown;
    let (mut model, domain) = setup_model(&[page(1), checkpointed, required, unknown]);

    let out = model
        .reclaim(request(1, domain, &[ReclaimCategory::Checkpointed], 1_000))
        .unwrap();
    assert_eq!(out.released_bytes, 40);
    assert!(out.retained_refs.is_empty());
    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Resident));
    assert_eq!(model.page_state(page_ref(3)), Some(PageState::Resident));
    assert_eq!(model.page_state(page_ref(4)), Some(PageState::Resident));

    let current = model.domain_ref(DOMAIN).unwrap();
    let out = model
        .reclaim(request(
            2,
            current,
            &[
                ReclaimCategory::Rebuildable,
                ReclaimCategory::Required,
                ReclaimCategory::Unknown,
            ],
            1_000,
        ))
        .unwrap();
    assert_eq!(out.released_bytes, 32, "only the rebuildable page runs");
    assert_eq!(out.retained_refs.len(), 2);
    assert!(out.retained_refs.contains(page_ref(3)));
    assert!(out.retained_refs.contains(page_ref(4)));
    assert_eq!(model.page_state(page_ref(3)), Some(PageState::Resident));
    assert_eq!(model.page_state(page_ref(4)), Some(PageState::Resident));
}

#[test]
fn byte_limit_is_a_hard_upper_bound_and_smaller_fitting_pages_still_run() {
    let mut first = page(1);
    first.bytes = 60;
    let mut second = page(2);
    second.bytes = 50;
    let mut third = page(3);
    third.bytes = 40;

    let (mut model, domain) = setup_model(&[first, second, third]);
    let out = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 100))
        .unwrap();
    assert_eq!(out.released_bytes, 100);
    assert!(out.released_bytes <= 100);
    assert_eq!(out.retained_refs.len(), 1);
    assert_eq!(out.retained_refs.get(0), Some(page_ref(2)));
    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Released));
    assert_eq!(model.page_state(page_ref(2)), Some(PageState::Resident));
    assert_eq!(model.page_state(page_ref(3)), Some(PageState::Released));

    let (mut model, domain) = setup_model(&[first, second, third]);
    let out = model
        .reclaim(request(2, domain, &[ReclaimCategory::Rebuildable], 30))
        .unwrap();
    assert_eq!(out.released_bytes, 0);
    assert_eq!(out.retained_refs.len(), 3);
    assert_eq!(
        out.retained_refs.iter().collect::<Vec<_>>(),
        vec![page_ref(1), page_ref(2), page_ref(3)]
    );
    assert_eq!(out.proof.released_bytes, 0);
    assert_ne!(out.proof.id, 0);
    assert_eq!(
        model.domain_ref(DOMAIN).unwrap(),
        domain,
        "a zero-release request does not advance the domain generation"
    );

    let (mut model, domain) = setup_model(&[first, second, third]);
    let out = model
        .reclaim(request(3, domain, &[ReclaimCategory::Rebuildable], 60))
        .unwrap();
    assert_eq!(out.released_bytes, 60);
    assert_eq!(out.retained_refs.len(), 2);
}

#[test]
fn pinned_leased_and_must_keep_pages_stay_retained() {
    let mut pinned = page(1);
    pinned.pinned = true;
    let mut leased = page(2);
    leased.active_leases = 1;
    let mut must = page(3);
    must.must_keep = true;
    let mut good = page(4);
    good.bytes = 16;

    let (mut model, domain) = setup_model(&[pinned, leased, must, good]);
    let out = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 4_096))
        .unwrap();
    assert_eq!(out.released_bytes, 16);
    assert_eq!(out.retained_refs.len(), 3);
    for id in [1, 2, 3] {
        assert_eq!(model.page_state(page_ref(id)), Some(PageState::Resident));
        assert!(out.retained_refs.contains(page_ref(id)));
    }
    assert_eq!(model.page_state(page_ref(4)), Some(PageState::Released));
}

#[test]
fn missing_or_unknown_stop_proof_is_not_reclaimable() {
    assert!(StopProof::Stopped { evidence: 7 }.proven());
    assert!(!StopProof::Stopped { evidence: 0 }.proven());
    assert!(!StopProof::NotStopped.proven());
    assert!(!StopProof::Unknown.proven());

    let mut not_stopped = page(1);
    not_stopped.stop_proof = StopProof::NotStopped;
    let mut unknown = page(2);
    unknown.stop_proof = StopProof::Unknown;
    let mut zero_evidence = page(3);
    zero_evidence.stop_proof = StopProof::Stopped { evidence: 0 };
    let mut proven = page(4);
    proven.stop_proof = StopProof::Stopped { evidence: 77 };

    let (mut model, domain) = setup_model(&[not_stopped, unknown, zero_evidence, proven]);
    let out = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 4_096))
        .unwrap();
    assert_eq!(out.released_bytes, 32);
    assert_eq!(out.retained_refs.len(), 3);
    for id in [1, 2, 3] {
        assert_eq!(model.page_state(page_ref(id)), Some(PageState::Resident));
        assert!(out.retained_refs.contains(page_ref(id)));
    }
    assert_eq!(model.page_state(page_ref(4)), Some(PageState::Released));
}

#[test]
fn unknown_required_and_untrusted_checkpoint_classes_are_never_reclaimed() {
    let mut unknown = page(1);
    unknown.category = ReclaimCategory::Unknown;
    let mut required = page(2);
    required.category = ReclaimCategory::Required;
    let mut untrusted = page(3);
    untrusted.category = ReclaimCategory::Checkpointed;
    untrusted.trusted_backup = false;
    let mut trusted = page(4);
    trusted.category = ReclaimCategory::Checkpointed;
    trusted.trusted_backup = true;

    let (mut model, domain) = setup_model(&[unknown, required, untrusted, trusted]);
    let out = model
        .reclaim(request(
            1,
            domain,
            &[
                ReclaimCategory::Rebuildable,
                ReclaimCategory::Checkpointed,
                ReclaimCategory::Required,
                ReclaimCategory::Unknown,
            ],
            4_096,
        ))
        .unwrap();
    assert_eq!(out.released_bytes, 32, "only the trusted checkpoint runs");
    assert_eq!(out.retained_refs.len(), 3);
    for id in [1, 2, 3] {
        assert_eq!(model.page_state(page_ref(id)), Some(PageState::Resident));
        assert!(out.retained_refs.contains(page_ref(id)));
    }
    assert_eq!(model.page_state(page_ref(4)), Some(PageState::Released));

    let before = model.domain_ref(DOMAIN).unwrap();
    let out = model
        .reclaim(request(2, before, &[ReclaimCategory::Unknown], 4_096))
        .unwrap();
    assert_eq!(out.released_bytes, 0);
    assert_eq!(out.retained_refs.len(), 1);
    assert_eq!(out.retained_refs.get(0), Some(page_ref(1)));
    assert_eq!(
        model.domain_ref(DOMAIN).unwrap(),
        before,
        "UNKNOWN only produces retained facts, never a release"
    );
}

#[test]
fn retained_refs_are_bounded_and_overflow_changes_nothing() {
    let mut pages = [page(1), page(2), page(3), page(4), page(5)];
    for page in &mut pages {
        page.pinned = true;
    }
    let (mut model, domain) = setup_model(&pages);

    assert_eq!(
        model.reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 4_096)),
        Err(ReclaimError::Capacity)
    );
    for id in 1..=5 {
        assert_eq!(model.page_state(page_ref(id)), Some(PageState::Resident));
    }
    assert_eq!(model.total_released_bytes(), 0);
    assert_eq!(model.domain_ref(DOMAIN), Some(domain));
    assert_eq!(model.outcome(1), None);
}

#[test]
fn retained_refs_accept_exactly_the_bound() {
    let mut good = page(1);
    good.bytes = 8;
    let mut pages = [good, page(2), page(3), page(4), page(5)];
    for page in &mut pages[1..] {
        page.pinned = true;
    }
    let (mut model, domain) = setup_model(&pages);
    let out = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 8))
        .unwrap();
    assert_eq!(out.released_bytes, 8);
    assert_eq!(out.retained_refs.len(), MAX_RETAINED_REFS);
    assert_eq!(out.retained_refs.len(), 4);
    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Released));
}

#[test]
fn exact_request_replay_is_idempotent_and_old_generation_is_stale() {
    let (mut model, domain) = setup_model(&[page(1), page(2)]);
    let req = request(1, domain, &[ReclaimCategory::Rebuildable], 32);
    let first = model.reclaim(req).unwrap();
    assert_eq!(first.released_bytes, 32);

    let replay = model.reclaim(req).unwrap();
    assert_eq!(replay, first);
    assert_eq!(replay.proof, first.proof);
    assert_eq!(
        model.total_released_bytes(),
        32,
        "a replay is not a second release"
    );
    assert_eq!(model.released_by(page_ref(1)), Some(1));
    assert_eq!(model.domain_ref(DOMAIN).unwrap().generation, 2);

    let changed_limit = ReclaimRequest {
        byte_limit: 64,
        ..req
    };
    assert_eq!(
        model.reclaim(changed_limit),
        Err(ReclaimError::Conflict),
        "same request id with a different payload is refused"
    );
    let changed_categories = ReclaimRequest {
        categories: categories(&[ReclaimCategory::Checkpointed]),
        ..req
    };
    assert_eq!(
        model.reclaim(changed_categories),
        Err(ReclaimError::Conflict)
    );
    assert_eq!(model.total_released_bytes(), 32);
    assert_eq!(model.page_state(page_ref(2)), Some(PageState::Resident));

    assert_eq!(
        model.reclaim(request(2, domain, &[ReclaimCategory::Rebuildable], 32)),
        Err(ReclaimError::Stale)
    );
    assert_eq!(model.page_state(page_ref(2)), Some(PageState::Resident));

    let current = model.domain_ref(DOMAIN).unwrap();
    let second_req = request(3, current, &[ReclaimCategory::Rebuildable], 32);
    let second = model.reclaim(second_req).unwrap();
    assert_eq!(second.released_bytes, 32);
    assert!(second.retained_refs.is_empty());
    assert_eq!(model.total_released_bytes(), 64);
    assert_eq!(model.outcome(1), Some(first));
    assert_eq!(model.outcome(3), Some(second));
    assert_ne!(first.proof.id, second.proof.id);
    assert_eq!(second.proof.request, second_req);
    assert_eq!(second.proof.released_bytes, 32);
}

#[test]
fn a_released_page_cannot_be_released_twice() {
    let (mut model, domain) = setup_model(&[page(1)]);
    let first = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 32))
        .unwrap();
    assert_eq!(first.released_bytes, 32);

    let current = model.domain_ref(DOMAIN).unwrap();
    let second = model
        .reclaim(request(2, current, &[ReclaimCategory::Rebuildable], 32))
        .unwrap();
    assert_eq!(second.released_bytes, 0);
    assert!(second.retained_refs.is_empty());
    assert_eq!(model.total_released_bytes(), 32);
    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Released));
    assert_eq!(model.released_by(page_ref(1)), Some(1));

    let replay = model
        .reclaim(request(1, domain, &[ReclaimCategory::Rebuildable], 32))
        .unwrap();
    assert_eq!(replay, first);
    assert_eq!(model.total_released_bytes(), 32);
    assert_eq!(model.released_by(page_ref(1)), Some(1));
}

#[test]
fn proofs_are_nonzero_unique_and_bound_to_their_request() {
    let (mut model, domain) = setup_model(&[page(1), page(2)]);
    let first_req = request(1, domain, &[ReclaimCategory::Rebuildable], 32);
    let first = model.reclaim(first_req).unwrap();
    let current = model.domain_ref(DOMAIN).unwrap();
    let second_req = request(2, current, &[ReclaimCategory::Rebuildable], 32);
    let second = model.reclaim(second_req).unwrap();

    assert_ne!(first.proof.id, 0);
    assert_ne!(second.proof.id, 0);
    assert_ne!(first.proof.id, second.proof.id);
    assert!(second.proof.id > first.proof.id);
    assert_eq!(first.proof.request, first_req);
    assert_eq!(second.proof.request, second_req);
    assert_eq!(first.proof.released_bytes, first.released_bytes);
    assert_eq!(second.proof.released_bytes, second.released_bytes);
    assert_eq!(model.reclaim(first_req).unwrap().proof, first.proof);
}

#[test]
fn table_capacity_is_bounded_and_refuses_without_mutation() {
    let (mut model, domain) = setup_model(&[page(1)]);
    let first = model
        .reclaim(request(1, domain, &[ReclaimCategory::Checkpointed], 1))
        .unwrap();
    assert_eq!(first.released_bytes, 0);
    for id in 2..=MAX_RECLAIM_REQUESTS as u64 {
        let out = model
            .reclaim(request(id, domain, &[ReclaimCategory::Checkpointed], 1))
            .unwrap();
        assert_eq!(out.released_bytes, 0);
    }
    assert_eq!(
        model.reclaim(request(
            MAX_RECLAIM_REQUESTS as u64 + 1,
            domain,
            &[ReclaimCategory::Rebuildable],
            32
        )),
        Err(ReclaimError::Capacity)
    );
    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Resident));
    assert_eq!(model.total_released_bytes(), 0);
    assert_eq!(model.domain_ref(DOMAIN), Some(domain));
    assert_eq!(model.outcome(MAX_RECLAIM_REQUESTS as u64 + 1), None);

    // The exact replay still succeeds even while the request table is full.
    assert_eq!(
        model.reclaim(request(1, domain, &[ReclaimCategory::Checkpointed], 1)),
        Ok(first)
    );

    let mut domains = ReclaimModel::new();
    for id in 1..=MAX_RECLAIM_DOMAINS as u64 {
        domains.register_domain(id).unwrap();
    }
    assert_eq!(domains.register_domain(99), Err(ReclaimError::Capacity));

    let mut pages = ReclaimModel::new();
    let domain = pages.register_domain(1).unwrap();
    for id in 1..=MAX_RECLAIM_PAGES as u64 {
        let mut candidate = page(id);
        candidate.domain = domain.id;
        pages.register_page(candidate).unwrap();
    }
    let mut extra = page(MAX_RECLAIM_PAGES as u64 + 1);
    extra.domain = domain.id;
    assert_eq!(pages.register_page(extra), Err(ReclaimError::Capacity));
}

#[test]
fn invalid_inputs_and_unknown_domains_are_refused_without_changes() {
    let (mut model, domain) = setup_model(&[page(1)]);
    let good = request(1, domain, &[ReclaimCategory::Rebuildable], 32);

    assert_eq!(
        model.reclaim(ReclaimRequest {
            request_id: 0,
            ..good
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.reclaim(ReclaimRequest {
            pressure_domain: PressureDomainRef {
                id: 0,
                generation: 1
            },
            ..good
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.reclaim(ReclaimRequest {
            pressure_domain: PressureDomainRef {
                id: DOMAIN,
                generation: 0,
            },
            ..good
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.reclaim(ReclaimRequest {
            byte_limit: 0,
            ..good
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.reclaim(ReclaimRequest {
            categories: ReclaimCategorySet::new(),
            ..good
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.reclaim(ReclaimRequest {
            pressure_domain: PressureDomainRef {
                id: 404,
                generation: 1,
            },
            ..good
        }),
        Err(ReclaimError::NotFound)
    );

    assert_eq!(model.register_domain(0), Err(ReclaimError::InvalidInput));
    assert_eq!(model.register_domain(DOMAIN), Err(ReclaimError::Conflict));
    assert_eq!(
        model.register_page(ReclaimPage {
            page: PageRef {
                id: 0,
                generation: 1,
            },
            ..page(2)
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.register_page(ReclaimPage {
            page: PageRef {
                id: 2,
                generation: 0,
            },
            ..page(2)
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.register_page(ReclaimPage {
            bytes: 0,
            ..page(2)
        }),
        Err(ReclaimError::InvalidInput)
    );
    assert_eq!(
        model.register_page(ReclaimPage {
            domain: 404,
            ..page(2)
        }),
        Err(ReclaimError::NotFound)
    );
    assert_eq!(model.register_page(page(1)), Err(ReclaimError::Conflict));

    assert_eq!(model.page_state(page_ref(1)), Some(PageState::Resident));
    assert_eq!(model.total_released_bytes(), 0);
    assert_eq!(model.domain_ref(DOMAIN), Some(domain));
    assert_eq!(model.outcome(1), None);
}

#[test]
fn category_set_is_a_bounded_set_of_enum_values() {
    let empty = ReclaimCategorySet::new();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    let mut set = ReclaimCategorySet::from_category(ReclaimCategory::Rebuildable);
    set.insert(ReclaimCategory::Checkpointed);
    set.insert(ReclaimCategory::Checkpointed);
    assert_eq!(set.len(), 2);
    assert!(set.contains(ReclaimCategory::Rebuildable));
    assert!(set.contains(ReclaimCategory::Checkpointed));
    assert!(!set.contains(ReclaimCategory::Required));
    assert!(!set.contains(ReclaimCategory::Unknown));
    assert_eq!(set.union(empty), set);
    assert!(empty.union(empty).is_empty());
}
