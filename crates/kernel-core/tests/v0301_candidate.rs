#![cfg(feature = "v0301-candidate")]

use cyxia_kernel_core::v0301_candidate::{budget, locks, pages};

#[test]
fn equal_registrations_cannot_settle_each_others_tokens() {
    use cyxia_kernel_core::{
        control_plane::Error,
        v0301_candidate::quota::{LocalQuota, Resource},
    };

    let mut first = LocalQuota::new(1, 2, Resource::Credit, 1).unwrap();
    let mut second = LocalQuota::new(1, 2, Resource::Credit, 1).unwrap();
    first.bind_group(0, 1, 1).unwrap();
    second.bind_group(0, 1, 1).unwrap();
    let foreign = first.prepare(0, 0, 1, 1, 1).unwrap();
    let local = second.prepare(0, 0, 1, 1, 1).unwrap();

    assert_eq!(second.rollback(foreign), Err(Error::Stale));
    assert_eq!(second.physical_free(), 0);
    second.rollback(local).unwrap();
    assert_eq!(second.physical_free(), 1);
}

#[test]
fn packed_owner_index_rejects_out_of_range() {
    let map = pages::DelegationIndex::new();
    assert_eq!(core::mem::size_of_val(&map), 65536);
    assert_eq!(map.owner(0).unwrap(), pages::Owner::Root);
    assert_eq!(map.owner(262143).unwrap(), pages::Owner::Root);
    assert!(map.owner(262144).is_err());
}

#[test]
fn replenishment_never_exceeds_root_or_subject_allowance() {
    assert_eq!(pages::refill_amount(pages::Kind::Page, 7, 4, 3), 3);
    assert_eq!(pages::refill_amount(pages::Kind::Page, 9, 100, 100), 0);
    assert_eq!(pages::refill_amount(pages::Kind::Credit, 1, 64, 64), 3);
    assert_eq!(pages::refill_amount(pages::Kind::Credit, 0, 2, 64), 2);
}

#[test]
fn plan_lock_fanout_is_deduplicated_and_sorted() {
    use locks::{Class, Key, LockSet};
    let family = Key {
        class: Class::Family,
        id: 42,
    };
    let root = Key {
        class: Class::Root,
        id: 0,
    };
    let policy = Key {
        class: Class::Policy,
        id: 0,
    };
    let set = LockSet::preflight(&[policy, family, root, family], 5000, 45000).unwrap();
    assert_eq!(set.keys(), &[family, root, policy]);
    assert_eq!(
        LockSet::preflight(&[family; 16], 0, 0).unwrap().keys(),
        &[family]
    );
    let nine = core::array::from_fn::<_, 9, _>(|i| Key {
        class: Class::Family,
        id: i as u64 + 1,
    });
    assert!(LockSet::preflight(&nine, 1, 1).is_err());
    assert!(LockSet::preflight(&[root], 5001, 1).is_err());
    assert!(LockSet::preflight(&[root], 1, 45001).is_err());
}

#[test]
fn budget_no_borrow_and_exact_carve_out() {
    use budget::{Kind, check_charges};
    assert_eq!(budget::CANDIDATE_BYTES, 256 * 1024);
    assert_eq!(budget::REMAINING_BYTES, 1027 * 1024);
    assert_eq!(check_charges(&[(Kind::PageIndex, 64 * 1024)]), Ok(()));
    assert!(check_charges(&[(Kind::PageIndex, 64 * 1024), (Kind::PageIndex, 1)]).is_err());
    assert!(check_charges(&[(Kind::Audit, usize::MAX), (Kind::Audit, 1)]).is_err());
}

#[test]
fn delegation_batch_validates_all_before_changing_any_index() {
    use pages::{DelegationIndex, Owner};
    let mut index = DelegationIndex::new();
    assert!(
        index
            .reassign_free(&[1, 2], Owner::Root, Owner::Cpu1, |id| id == 1)
            .is_err()
    );
    assert_eq!(index.owner(1).unwrap(), Owner::Root);
    assert!(
        index
            .reassign_free(&[1, 1], Owner::Root, Owner::Cpu1, |_| true)
            .is_err()
    );
    index
        .reassign_free(&[1, 2, 3, 4, 262143], Owner::Root, Owner::Cpu1, |_| true)
        .unwrap();
    assert_eq!(index.owner(0).unwrap(), Owner::Root);
    assert_eq!(index.owner(4).unwrap(), Owner::Cpu1);
    assert_eq!(index.owner(262143).unwrap(), Owner::Cpu1);
    assert!(
        index
            .reassign_free(&[4], Owner::Root, Owner::Cpu2, |_| true)
            .is_err()
    );
    index
        .reassign_free(&[4], Owner::Cpu1, Owner::Cpu2, |_| true)
        .unwrap();
    assert_eq!(index.owner(4).unwrap(), Owner::Cpu2);
}
