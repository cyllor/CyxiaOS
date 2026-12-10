use super::*;

#[test]
fn root_slots_stay_charged_and_stale_accounts_cannot_cross_rebind() {
    let group = Identity {
        id: 900,
        generation: 7,
    };
    let process = Identity {
        id: 901,
        generation: 7,
    };
    let child = Identity {
        id: 902,
        generation: 7,
    };
    let mut budget = TableBudget::with_slots(
        group,
        128,
        [
            SlotLimit {
                limit: 118,
                fixed: 5,
            },
            SlotLimit { limit: 5, fixed: 5 },
            SlotLimit { limit: 5, fixed: 5 },
        ],
    )
    .unwrap();
    assert_eq!(budget.group_pages(), 15);
    let parent = budget.bind(0, process).unwrap();
    let child_account = budget.bind(1, child).unwrap();
    assert_eq!(budget.bind(2, process), Err(Error::Conflict));
    budget.transfer_available(parent, child_account, 2).unwrap();
    let mut charges = budget.reserve::<2>(child_account, 2).unwrap();
    assert_eq!(budget.unbind(child_account), Err(Error::Busy));
    for charge in charges.iter_mut().flatten() {
        budget.release(charge).unwrap();
    }
    budget.unbind(child_account).unwrap();
    assert_eq!(budget.group_pages(), 15);
    let replacement = budget.bind(1, child).unwrap();
    assert_ne!(replacement, child_account);
    assert_eq!(budget.preflight(child_account, 0), Err(Error::Stale));
    assert_eq!(budget.snapshot(replacement).unwrap().limit, 5);
    budget.delegate_available(replacement, 2).unwrap();
    assert_eq!(budget.snapshot(replacement).unwrap().limit, 7);
    assert_eq!(
        budget.delegate_available(replacement, 1),
        Err(Error::Capacity)
    );
}

#[test]
fn three_roots_leave_exactly_one_shared_113_page_dynamic_allowance() {
    let group = Identity {
        id: 900,
        generation: 7,
    };
    let mut budget =
        TableBudget::with_slots(group, 128, [SlotLimit { limit: 5, fixed: 5 }; 3]).unwrap();
    let a = budget
        .bind(
            0,
            Identity {
                id: 901,
                generation: 7,
            },
        )
        .unwrap();
    let b = budget
        .bind(
            1,
            Identity {
                id: 902,
                generation: 7,
            },
        )
        .unwrap();
    budget.delegate_available(a, 112).unwrap();
    budget.delegate_available(b, 1).unwrap();
    let _a = budget.reserve::<112>(a, 112).unwrap();
    let _b = budget.reserve::<1>(b, 1).unwrap();
    assert_eq!(budget.group_pages(), 128);
    assert_eq!(budget.preflight(a, 1), Err(Error::Capacity));
    assert_eq!(budget.preflight(b, 1), Err(Error::Capacity));
    assert_eq!(
        budget.bind(
            2,
            Identity {
                id: 903,
                generation: 8
            }
        ),
        Err(Error::Invalid)
    );
}
use crate::control_plane::Identity;
use crate::security::Error;
use crate::security::startup_catalog_v0199::PAGE_TABLE_PAGES_PER_GROUP;

const GROUP: Identity = Identity {
    id: 0x100,
    generation: 7,
};
const OWNER: Identity = Identity {
    id: 0x101,
    generation: 7,
};
const CHILD: Identity = Identity {
    id: 0x102,
    generation: 7,
};

fn limits(owner: u16, child: u16, fixed: u16) -> [SubjectLimit; 2] {
    [
        SubjectLimit {
            subject: OWNER,
            limit: owner,
            fixed,
        },
        SubjectLimit {
            subject: CHILD,
            limit: child,
            fixed,
        },
    ]
}

#[test]
fn table_budget_native_fixed_tables_are_inside_authenticated_group_limit() {
    assert_eq!(PAGE_TABLE_PAGES_PER_GROUP, 128);
    let mut budget =
        TableBudget::new(GROUP, PAGE_TABLE_PAGES_PER_GROUP, limits(123, 5, 5)).unwrap();
    let owner = budget.account(OWNER).unwrap();
    let child = budget.account(CHILD).unwrap();
    assert_eq!(budget.group(), GROUP);
    assert_eq!(
        budget.snapshot(owner),
        Ok(Usage {
            limit: 123,
            fixed: 5,
            dynamic: 0,
            group_limit: 128,
            group_fixed: 10,
            group_dynamic: 0,
            delegated: 128
        })
    );
    assert_eq!(budget.preflight(child, 1), Err(Error::Capacity));
    let mut charges = budget.reserve::<118>(owner, 118).unwrap();
    assert_eq!(budget.snapshot(owner).unwrap().dynamic, 118);
    assert_eq!(budget.snapshot(child).unwrap().group_dynamic, 118);
    assert_eq!(budget.preflight(owner, 1), Err(Error::Capacity));
    for charge in charges.iter_mut().flatten() {
        budget.release(charge).unwrap();
    }
    let usage = budget.snapshot(owner).unwrap();
    assert_eq!(
        (
            usage.fixed,
            usage.dynamic,
            usage.group_fixed,
            usage.group_dynamic
        ),
        (5, 0, 10, 0)
    );
}

#[test]
fn table_budget_delegation_is_not_duplicated_as_parent_free_capacity() {
    assert!(matches!(
        TableBudget::new(GROUP, 10, limits(8, 8, 1)),
        Err(Error::Capacity)
    ));
    let mut budget = TableBudget::new(GROUP, 10, limits(5, 5, 1)).unwrap();
    let owner = budget.account(OWNER).unwrap();
    assert_eq!(budget.account(GROUP), Err(Error::Unauthorized));
    let _held = budget.reserve::<4>(owner, 4).unwrap();
    assert_eq!(budget.preflight(owner, 1), Err(Error::Capacity));
    assert_eq!(budget.preflight(budget.account(CHILD).unwrap(), 4), Ok(()));
    assert_eq!(budget.snapshot(owner).unwrap().delegated, 10);
}

#[test]
fn table_allowance_transfer_keeps_one_aggregate_and_never_revokes_charged_tables() {
    let mut budget = TableBudget::new(GROUP, 128, limits(123, 5, 5)).unwrap();
    let parent = budget.account(OWNER).unwrap();
    let child = budget.account(CHILD).unwrap();
    let mut parent_pages = budget.reserve::<2>(parent, 2).unwrap();
    budget.transfer_available(parent, child, 3).unwrap();
    let mut child_pages = budget.reserve::<3>(child, 3).unwrap();
    let before = budget.snapshot(parent).unwrap();
    assert_eq!(
        (before.limit, before.group_dynamic, before.delegated),
        (120, 5, 128)
    );
    assert_eq!(budget.snapshot(child).unwrap().limit, 8);
    assert_eq!(
        budget.transfer_available(child, parent, 1),
        Err(Error::Capacity)
    );
    assert_eq!(
        budget.transfer_available(parent, child, 114),
        Err(Error::Capacity)
    );
    assert_eq!(budget.snapshot(parent).unwrap(), before);
    assert_eq!(
        budget.transfer_available(parent, parent, 1),
        Err(Error::Invalid)
    );
    let other = TableBudget::new(GROUP, 128, limits(123, 5, 5)).unwrap();
    assert_eq!(
        budget.transfer_available(other.account(OWNER).unwrap(), child, 0),
        Err(Error::Stale)
    );
    for charge in child_pages.iter_mut().flatten() {
        budget.release(charge).unwrap();
    }
    budget.transfer_available(child, parent, 3).unwrap();
    assert_eq!(budget.snapshot(parent).unwrap().limit, 123);
    assert_eq!(budget.snapshot(child).unwrap().limit, 5);
    for charge in parent_pages.iter_mut().flatten() {
        budget.release(charge).unwrap();
    }
    assert_eq!(budget.snapshot(parent).unwrap().group_dynamic, 0);
}

#[test]
fn table_budget_rejects_invalid_duplicate_and_mixed_epoch_identities() {
    for bad_group in [
        Identity { id: 0, ..GROUP },
        Identity {
            generation: 0,
            ..GROUP
        },
    ] {
        assert!(matches!(
            TableBudget::new(bad_group, 10, limits(5, 5, 1)),
            Err(Error::Invalid)
        ));
    }
    for subject in [
        Identity { id: 0, ..OWNER },
        Identity {
            generation: 0,
            ..OWNER
        },
        Identity {
            generation: 8,
            ..OWNER
        },
        GROUP,
        CHILD,
    ] {
        let mut subjects = limits(5, 5, 1);
        subjects[0].subject = subject;
        assert!(matches!(
            TableBudget::new(GROUP, 10, subjects),
            Err(Error::Invalid)
        ));
    }
}

#[test]
fn table_budget_rejects_fixed_over_limit_and_checked_delegation_overflow() {
    assert!(matches!(
        TableBudget::new(GROUP, 10, limits(4, 5, 5)),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        TableBudget::new(GROUP, u16::MAX, limits(u16::MAX, 1, 0)),
        Err(Error::Capacity)
    ));
    let budget = TableBudget::new(GROUP, 12, limits(5, 5, 1)).unwrap();
    assert_eq!(
        budget
            .snapshot(budget.account(OWNER).unwrap())
            .unwrap()
            .delegated,
        10
    );
    assert_eq!(budget.account(GROUP), Err(Error::Unauthorized));
}

#[test]
fn table_budget_whole_batch_denial_has_no_counter_effects() {
    let mut budget = TableBudget::new(GROUP, 6, limits(3, 3, 1)).unwrap();
    let account = budget.account(OWNER).unwrap();
    let before = budget.snapshot(account).unwrap();
    assert!(matches!(
        budget.reserve::<3>(account, 3),
        Err(Error::Capacity)
    ));
    assert!(matches!(
        budget.reserve::<1>(account, 2),
        Err(Error::Invalid)
    ));
    assert_eq!(budget.preflight(account, usize::MAX), Err(Error::Capacity));
    assert_eq!(budget.snapshot(account).unwrap(), before);
    let _held = budget.reserve::<2>(account, 2).unwrap();
    assert_eq!(budget.snapshot(account).unwrap().dynamic, 2);
}

#[test]
fn table_budget_account_is_bound_to_registration_and_subject_generation() {
    let first = TableBudget::new(GROUP, 6, limits(3, 3, 1)).unwrap();
    let mut second = TableBudget::new(GROUP, 6, limits(3, 3, 1)).unwrap();
    let foreign = first.account(OWNER).unwrap();
    let own = second.account(OWNER).unwrap();
    assert_ne!(foreign, own);
    assert_eq!(second.preflight(foreign, 0), Err(Error::Stale));
    assert!(matches!(second.reserve::<1>(foreign, 1), Err(Error::Stale)));
    assert_eq!(second.snapshot(foreign), Err(Error::Stale));
    assert_eq!(
        second.account(Identity {
            generation: 8,
            ..OWNER
        }),
        Err(Error::Stale)
    );
    assert_eq!(
        second.account(Identity { id: 0x999, ..OWNER }),
        Err(Error::Unauthorized)
    );
    assert_eq!(second.snapshot(own).unwrap().dynamic, 0);
}

#[test]
fn table_budget_cross_budget_refund_rejects_without_consuming_charge() {
    let mut first = TableBudget::new(GROUP, 6, limits(3, 3, 1)).unwrap();
    let mut second = TableBudget::new(GROUP, 6, limits(3, 3, 1)).unwrap();
    let a = first.account(OWNER).unwrap();
    let b = second.account(OWNER).unwrap();
    let [Some(mut charge)] = first.reserve::<1>(a, 1).unwrap() else {
        panic!("one charge");
    };
    assert_eq!(second.release(&mut charge), Err(Error::Stale));
    assert_eq!(first.snapshot(a).unwrap().dynamic, 1);
    assert_eq!(second.snapshot(b).unwrap().dynamic, 0);
    first.release(&mut charge).unwrap();
    assert_eq!(first.snapshot(a).unwrap().dynamic, 0);
}

#[test]
fn table_budget_double_refund_cannot_spend_a_replacement_charge() {
    let mut budget = TableBudget::new(GROUP, 4, limits(2, 2, 1)).unwrap();
    let a = budget.account(OWNER).unwrap();
    let [Some(mut old)] = budget.reserve::<1>(a, 1).unwrap() else {
        panic!("one charge");
    };
    budget.release(&mut old).unwrap();
    let [Some(mut next)] = budget.reserve::<1>(a, 1).unwrap() else {
        panic!("one charge");
    };
    assert_eq!(budget.release(&mut old), Err(Error::Stale));
    assert_eq!(budget.snapshot(a).unwrap().dynamic, 1);
    budget.release(&mut next).unwrap();
    assert_eq!(budget.snapshot(a).unwrap().group_dynamic, 0);
}

#[test]
fn table_budget_each_real_reclaim_refunds_only_its_single_page() {
    let mut budget = TableBudget::new(GROUP, 8, limits(4, 4, 1)).unwrap();
    let a = budget.account(OWNER).unwrap();
    let b = budget.account(CHILD).unwrap();
    let mut first = budget.reserve::<4>(a, 3).unwrap();
    assert!(first[3].is_none());
    let mut second = budget.reserve::<2>(b, 2).unwrap();
    budget.release(first[1].as_mut().unwrap()).unwrap();
    assert_eq!(
        (
            budget.snapshot(a).unwrap().dynamic,
            budget.snapshot(b).unwrap().dynamic
        ),
        (2, 2)
    );
    assert_eq!(budget.snapshot(a).unwrap().group_dynamic, 4);
    budget.release(second[0].as_mut().unwrap()).unwrap();
    assert_eq!(budget.snapshot(a).unwrap().group_dynamic, 3);
}

#[test]
fn table_budget_zero_batch_is_checked_and_does_not_refund_fixed_pages() {
    let mut budget = TableBudget::new(GROUP, 0, limits(0, 0, 0)).unwrap();
    let a = budget.account(OWNER).unwrap();
    assert_eq!(budget.preflight(a, 0), Ok(()));
    assert!(budget.reserve::<0>(a, 0).unwrap().is_empty());
    assert!(
        budget
            .reserve::<4>(a, 0)
            .unwrap()
            .iter()
            .all(Option::is_none)
    );
    assert_eq!(budget.preflight(a, 1), Err(Error::Capacity));
    assert_eq!(budget.snapshot(a).unwrap().group_dynamic, 0);
}

#[test]
fn table_budget_maximum_counter_values_do_not_wrap() {
    let budget = TableBudget::new(
        GROUP,
        u16::MAX,
        [SubjectLimit {
            subject: OWNER,
            limit: u16::MAX,
            fixed: u16::MAX,
        }],
    )
    .unwrap();
    let a = budget.account(OWNER).unwrap();
    assert_eq!(budget.preflight(a, 0), Ok(()));
    assert_eq!(budget.preflight(a, 1), Err(Error::Capacity));
    assert_eq!(budget.preflight(a, usize::MAX), Err(Error::Capacity));
    assert_eq!(budget.snapshot(a).unwrap().group_fixed, u16::MAX);
}

#[test]
fn shared_allowance_cannot_steal_a_fork_job_promise_or_live_charge() {
    let mut budget = TableBudget::new(GROUP, 16, limits(12, 4, 2)).unwrap();
    let a = budget.account(OWNER).unwrap();
    let b = budget.account(CHILD).unwrap();
    let _live = budget.reserve::<2>(a, 2).unwrap();
    // Owner has eight free, but six belong to an accepted copy job.
    let before = (budget.snapshot(a).unwrap(), budget.snapshot(b).unwrap());
    assert_eq!(budget.ensure_available(b, 5, [6, 0]), Err(Error::Capacity));
    assert_eq!(
        (budget.snapshot(a).unwrap(), budget.snapshot(b).unwrap()),
        before
    );
    budget.ensure_available(b, 4, [6, 0]).unwrap();
    assert_eq!(budget.snapshot(a).unwrap().limit, 10);
    assert_eq!(budget.snapshot(a).unwrap().dynamic, 2);
    assert_eq!(budget.snapshot(b).unwrap().limit, 6);
    assert_eq!(budget.snapshot(b).unwrap().delegated, 16);
    let before = budget.snapshot(a).unwrap();
    assert_eq!(budget.ensure_available(b, 5, [7, 0]), Err(Error::Conflict));
    assert_eq!(budget.snapshot(a).unwrap(), before);
}

#[test]
fn shared_allowance_uses_undelegated_supply_once_and_rejects_stale_account() {
    let mut budget =
        TableBudget::with_slots(GROUP, 128, [SlotLimit { limit: 5, fixed: 5 }; 3]).unwrap();
    let a = budget.bind(0, OWNER).unwrap();
    let b = budget.bind(1, CHILD).unwrap();
    budget.ensure_available(b, 113, [0; 3]).unwrap();
    assert_eq!(budget.snapshot(b).unwrap().delegated, 128);
    assert_eq!(budget.snapshot(b).unwrap().limit, 118);
    assert_eq!(
        budget.ensure_available(a, 1, [0, 113, 0]),
        Err(Error::Capacity)
    );
    budget.unbind(b).unwrap();
    let newer = budget.bind(1, CHILD).unwrap();
    assert_eq!(budget.ensure_available(b, 1, [0; 3]), Err(Error::Stale));
    budget.ensure_available(newer, 113, [0; 3]).unwrap();
    assert_eq!(budget.snapshot(newer).unwrap().group_fixed, 15);
}
