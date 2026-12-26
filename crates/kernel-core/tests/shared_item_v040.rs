//! Host-only candidate-model tests for the F12 shared-item accounting identity.
//!
//! These tests use arithmetic vectors only. They do not establish real
//! capacity, real supply, F13 authorization, proof verification, a production
//! caller or any runtime gate: the design remains Proposed and its evidence is
//! NOT_RUN. Deduplication here is ledger-local (one scope and generation);
//! cross-shard/global deduplication stays an open canonical-ledger slice.

use cyxia_kernel_core::v0302::budget::resource_bundle_v040::{
    ResourceKind, ResourceScope, ResourceUnit,
};
use cyxia_kernel_core::v0302::budget::shared_item_v040::{
    ResourceItemKey, SharedBackingKey, SharedItemError, SharedItemLedger, SharedItemRequest,
};

const OWNER_A: u64 = 11;
const OWNER_B: u64 = 12;
const ITEM_A: u64 = 100;
const ITEM_B: u64 = 101;
const BACKING: u64 = 0x1_0000;
const DIGEST: u64 = 0x00d1_6e57;

fn scope() -> ResourceScope {
    ResourceScope::new(7, 3)
}

fn key(kind: ResourceKind, instance: u64, item_key: u64) -> ResourceItemKey {
    ResourceItemKey::new(kind, instance, kind.unit(), item_key)
}

fn page_request(item_key: u64, owner: u64, digest: u64, amount: u64) -> SharedItemRequest {
    SharedItemRequest {
        key: key(ResourceKind::Pages, BACKING, item_key),
        scope: scope(),
        generation: 1,
        owner,
        digest,
        amount,
    }
}

fn ledger<const ITEMS: usize>() -> SharedItemLedger<ITEMS> {
    SharedItemLedger::<ITEMS>::new(scope(), 1).unwrap()
}

#[test]
fn two_owner_item_keys_on_one_backing_charge_once_and_replay_is_idempotent() {
    let mut ledger = ledger::<8>();

    let first = ledger
        .reference(page_request(ITEM_A, OWNER_A, DIGEST, 3))
        .unwrap();
    assert!(first.newly_charged);
    assert_eq!(first.charged_amount, 3);
    assert_eq!(first.total_charged, 3);
    assert_eq!(first.backing_references, 1);

    let second = ledger
        .reference(page_request(ITEM_B, OWNER_B, DIGEST, 3))
        .unwrap();
    assert!(!second.newly_charged);
    assert_eq!(second.charged_amount, 0);
    assert_eq!(second.total_charged, 3);
    assert_eq!(second.backing_references, 2);

    let replay = ledger
        .reference(page_request(ITEM_A, OWNER_A, DIGEST, 3))
        .unwrap();
    assert!(!replay.newly_charged);
    assert_eq!(replay.charged_amount, 0);
    assert_eq!(replay.backing_references, 2);

    let accounting = ledger.accounting();
    assert_eq!(accounting.charged.get(ResourceKind::Pages), 3);
    assert_eq!(accounting.charged.get(ResourceKind::CpuNs), 0);
    assert_eq!(accounting.charged.get(ResourceKind::Queues), 0);
    assert_eq!(accounting.item_count, 2);
    assert_eq!(accounting.backing_count, 1);

    let backing = ledger
        .backing(SharedBackingKey::new(ResourceKind::Pages, BACKING))
        .unwrap();
    assert_eq!(backing.digest, DIGEST);
    assert_eq!(backing.amount, 3);
    assert_eq!(backing.references, 2);

    let a = ledger.item(ITEM_A).unwrap();
    let b = ledger.item(ITEM_B).unwrap();
    assert_eq!((a.owner, b.owner), (OWNER_A, OWNER_B));
    assert_eq!(a.key.backing(), b.key.backing());
    assert_eq!(a.key.item_key, ITEM_A);
    assert_eq!(b.key.item_key, ITEM_B);
}

#[test]
fn conflicting_item_or_backing_identity_is_rejected_without_partial_write() {
    let mut ledger = ledger::<8>();
    ledger
        .reference(page_request(ITEM_A, OWNER_A, DIGEST, 3))
        .unwrap();

    // One item_key cannot be rebound to another digest, owner, amount,
    // instance or resource kind: item_key is the ledger-wide item identity.
    assert_eq!(
        ledger.reference(page_request(ITEM_A, OWNER_A, DIGEST + 1, 3)),
        Err(SharedItemError::Conflict)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_A, OWNER_B, DIGEST, 3)),
        Err(SharedItemError::Conflict)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_A, OWNER_A, DIGEST, 4)),
        Err(SharedItemError::Conflict)
    );
    let mut rebound = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    rebound.key.instance = BACKING + 1;
    assert_eq!(ledger.reference(rebound), Err(SharedItemError::Conflict));
    let mut another_kind = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    another_kind.key.resource_kind = ResourceKind::Queues;
    another_kind.key.unit = ResourceUnit::QueueSlots;
    assert_eq!(
        ledger.reference(another_kind),
        Err(SharedItemError::Conflict)
    );

    // A second item on the same charged backing must carry the same digest and
    // amount; a near-miss is not silently accepted as the same physical page.
    assert_eq!(
        ledger.reference(page_request(ITEM_B, OWNER_B, DIGEST + 1, 3)),
        Err(SharedItemError::Conflict)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_B, OWNER_B, DIGEST, 4)),
        Err(SharedItemError::Conflict)
    );

    let accounting = ledger.accounting();
    assert_eq!(accounting.charged.get(ResourceKind::Pages), 3);
    assert_eq!(accounting.item_count, 1);
    assert_eq!(accounting.backing_count, 1);
    assert!(ledger.item(ITEM_B).is_none());
    assert_eq!(
        ledger
            .backing(SharedBackingKey::new(ResourceKind::Pages, BACKING))
            .unwrap()
            .references,
        1
    );

    // The same backing with a new item key remains a legal second reference.
    let alias = ledger
        .reference(page_request(ITEM_B, OWNER_B, DIGEST, 3))
        .unwrap();
    assert!(!alias.newly_charged);
    assert_eq!(alias.backing_references, 2);
    assert_eq!(ledger.accounting().charged.get(ResourceKind::Pages), 3);
}

#[test]
fn scope_and_generation_are_exact_match_boundaries_and_do_not_share_dedupe_state() {
    let mut first = ledger::<4>();
    assert!(
        first
            .reference(page_request(ITEM_A, OWNER_A, DIGEST, 3))
            .unwrap()
            .newly_charged
    );

    let mut wrong_scope = page_request(ITEM_B, OWNER_B, DIGEST, 3);
    wrong_scope.scope = ResourceScope::new(8, 3);
    assert_eq!(
        first.reference(wrong_scope),
        Err(SharedItemError::ScopeMismatch)
    );
    let mut wrong_generation = page_request(ITEM_B, OWNER_B, DIGEST, 3);
    wrong_generation.generation = 2;
    assert_eq!(
        first.reference(wrong_generation),
        Err(SharedItemError::Stale)
    );

    let after = first.accounting();
    assert_eq!(after.charged.get(ResourceKind::Pages), 3);
    assert_eq!(after.item_count, 1);
    assert_eq!(after.backing_count, 1);
    assert!(first.item(ITEM_B).is_none());

    // A different scope starts with its own charge: the first ledger's state
    // cannot be reused to pre-pay it.
    let mut other_scope = SharedItemLedger::<4>::new(ResourceScope::new(8, 3), 1).unwrap();
    let mut other_request = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    other_request.scope = ResourceScope::new(8, 3);
    let other = other_scope.reference(other_request).unwrap();
    assert!(other.newly_charged);
    assert_eq!(other_scope.accounting().charged.get(ResourceKind::Pages), 3);
    assert_eq!(first.accounting().charged.get(ResourceKind::Pages), 3);

    // Another generation also starts with its own charge and cannot reuse the
    // old generation's identity.
    let mut next_generation = SharedItemLedger::<4>::new(scope(), 2).unwrap();
    let mut next_request = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    next_request.generation = 2;
    let next = next_generation.reference(next_request).unwrap();
    assert!(next.newly_charged);
    assert_eq!(
        next_generation
            .accounting()
            .charged
            .get(ResourceKind::Pages),
        3
    );
    assert_eq!(first.accounting().charged.get(ResourceKind::Pages), 3);
}

#[test]
fn malformed_identity_unit_and_zero_fields_are_rejected_before_any_write() {
    let mut ledger = ledger::<4>();

    let mut wrong_unit = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    wrong_unit.key.unit = ResourceUnit::Nanoseconds;
    assert_eq!(
        ledger.reference(wrong_unit),
        Err(SharedItemError::UnitMismatch)
    );

    let mut zero_instance = page_request(ITEM_A, OWNER_A, DIGEST, 3);
    zero_instance.key.instance = 0;
    assert_eq!(
        ledger.reference(zero_instance),
        Err(SharedItemError::Invalid)
    );

    assert_eq!(
        ledger.reference(page_request(0, OWNER_A, DIGEST, 3)),
        Err(SharedItemError::Invalid)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_A, 0, DIGEST, 3)),
        Err(SharedItemError::Invalid)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_A, OWNER_A, 0, 3)),
        Err(SharedItemError::Invalid)
    );
    assert_eq!(
        ledger.reference(page_request(ITEM_A, OWNER_A, DIGEST, 0)),
        Err(SharedItemError::Invalid)
    );
    assert!(SharedItemLedger::<4>::new(ResourceScope::new(0, 3), 1).is_err());
    assert!(SharedItemLedger::<4>::new(scope(), 0).is_err());

    let accounting = ledger.accounting();
    assert!(accounting.charged.is_zero());
    assert_eq!(accounting.item_count, 0);
    assert_eq!(accounting.backing_count, 0);
}

#[test]
fn bounded_storage_and_checked_charges_fail_without_partial_writes() {
    let mut small = SharedItemLedger::<1>::new(scope(), 1).unwrap();
    small
        .reference(page_request(ITEM_A, OWNER_A, DIGEST, 3))
        .unwrap();
    assert_eq!(
        small.reference(page_request(ITEM_B, OWNER_B, DIGEST, 3)),
        Err(SharedItemError::Exhausted)
    );
    let accounting = small.accounting();
    assert_eq!(accounting.charged.get(ResourceKind::Pages), 3);
    assert_eq!(accounting.item_count, 1);
    assert_eq!(accounting.backing_count, 1);
    assert!(small.item(ITEM_B).is_none());

    let mut cpu_ledger = SharedItemLedger::<2>::new(scope(), 1).unwrap();
    let mut first_cpu = page_request(ITEM_A, OWNER_A, DIGEST, u64::MAX);
    first_cpu.key = key(ResourceKind::CpuNs, BACKING, ITEM_A);
    assert!(cpu_ledger.reference(first_cpu).unwrap().newly_charged);
    let mut second_cpu = page_request(ITEM_B, OWNER_B, DIGEST, 1);
    second_cpu.key = key(ResourceKind::CpuNs, BACKING + 1, ITEM_B);
    assert_eq!(
        cpu_ledger.reference(second_cpu),
        Err(SharedItemError::Overflow)
    );
    assert_eq!(cpu_ledger.accounting().charged.cpu_ns, u64::MAX);
    assert_eq!(cpu_ledger.accounting().item_count, 1);
    assert_eq!(cpu_ledger.accounting().backing_count, 1);
    assert!(cpu_ledger.item(ITEM_B).is_none());

    // Overflow in one dimension did not poison an untouched dimension.
    let pages = cpu_ledger
        .reference(page_request(ITEM_B, OWNER_B, DIGEST, 1))
        .unwrap();
    assert!(pages.newly_charged);
    assert_eq!(cpu_ledger.accounting().charged.pages, 1);
    assert_eq!(cpu_ledger.accounting().charged.cpu_ns, u64::MAX);
}

#[test]
fn resource_kind_and_unit_are_part_of_the_backing_identity() {
    let mut ledger = ledger::<4>();
    ledger
        .reference(page_request(ITEM_A, OWNER_A, DIGEST, 2))
        .unwrap();

    let mut queue = page_request(ITEM_B, OWNER_B, DIGEST, 1);
    queue.key.resource_kind = ResourceKind::Queues;
    queue.key.unit = ResourceUnit::QueueSlots;
    let charged = ledger.reference(queue).unwrap();
    assert!(charged.newly_charged);
    assert_eq!(charged.total_charged, 1);

    let accounting = ledger.accounting();
    assert_eq!(accounting.charged.pages, 2);
    assert_eq!(accounting.charged.queues, 1);
    assert_eq!(accounting.charged.cpu_ns, 0);
    assert_eq!(accounting.item_count, 2);
    assert_eq!(accounting.backing_count, 2);

    assert_eq!(
        ledger
            .backing(SharedBackingKey::new(ResourceKind::Pages, BACKING))
            .unwrap()
            .amount,
        2
    );
    assert_eq!(
        ledger
            .backing(SharedBackingKey::new(ResourceKind::Queues, BACKING))
            .unwrap()
            .amount,
        1
    );
}
