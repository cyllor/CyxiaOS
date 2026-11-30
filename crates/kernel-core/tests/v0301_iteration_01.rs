#![cfg(feature = "v0301-candidate")]

use cyxia_kernel_core::control_plane::Error;
use cyxia_kernel_core::v0301_candidate::{batch, quota, versions};

#[test]
fn quota_checks_both_dimensions_before_mutation() {
    let mut ledger = quota::LocalQuota::new(1, 1, quota::Resource::Page, 8).unwrap();
    ledger.bind_group(0, 7, 4).unwrap();
    assert_eq!(ledger.prepare(0, 0, 7, 5, 5), Err(Error::Exhausted));
    assert_eq!(ledger.physical_free(), 8);
    assert_eq!(ledger.group_free(0, 7), Ok(4));
    let r = ledger.prepare(0, 0, 7, 3, 4).unwrap();
    assert_eq!(ledger.physical_free(), 5);
    assert_eq!(ledger.group_free(0, 7), Ok(0));
    assert_eq!(ledger.prepare(1, 0, 7, 1, 1), Err(Error::Exhausted));
    ledger.rollback(r).unwrap();
    assert_eq!(ledger.physical_free(), 8);
    assert_eq!(ledger.group_free(0, 7), Ok(4));
}

#[test]
fn quota_unknown_cannot_be_rolled_back_or_reused() {
    let mut ledger = quota::LocalQuota::new(1, 1, quota::Resource::Page, 8).unwrap();
    ledger.bind_group(1, 2, 8).unwrap();
    let a = ledger.prepare(4, 1, 2, 3, 3).unwrap();
    ledger.activate(a).unwrap();
    ledger.mark_unknown(a).unwrap();
    assert!(ledger.rollback(a).is_err());
    assert_eq!(ledger.prepare(4, 1, 2, 1, 1), Err(Error::Busy));
    assert_eq!(
        ledger.complete_after_proof(a, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(ledger.physical_free(), 5);
    ledger.complete_after_proof(a, || Ok(())).unwrap();
    let b = ledger.prepare(4, 1, 2, 1, 2).unwrap();
    assert_ne!(a, b);
    assert!(ledger.activate(a).is_err());
    assert!(
        ledger
            .complete_after_proof(a, || panic!("stale proof invoked"))
            .is_err()
    );
    assert_eq!(ledger.group_free(1, 2), Ok(6));
}

#[test]
fn shared_page_reference_only_consumes_subject_allowance() {
    let mut ledger = quota::LocalQuota::new(1, 1, quota::Resource::Page, 0).unwrap();
    ledger.bind_group(0, 1, 2).unwrap();
    let r = ledger.prepare(0, 0, 1, 0, 1).unwrap();
    assert_eq!(ledger.physical_free(), 0);
    assert_eq!(ledger.group_free(0, 1), Ok(1));
    assert_eq!(ledger.prepare(1, 0, 2, 0, 1), Err(Error::Stale));
    ledger.rollback(r).unwrap();
    assert_eq!(ledger.group_free(0, 1), Ok(2));
}

#[test]
fn version_capture_retries_once_and_ignores_unrelated_shards() {
    use core::cell::Cell;
    let root = Cell::new(3u64);
    let local = Cell::new(1u64);
    let reads = Cell::new(0u32);
    let snapshot = versions::capture(
        0b001,
        || Ok(root.get()),
        |i| {
            assert_eq!(i, 0);
            reads.set(reads.get() + 1);
            Ok((local.get(), 123u32))
        },
        |_| {
            if reads.get() == 1 {
                local.set(2);
            }
            Ok(local.get())
        },
    )
    .unwrap();
    assert_eq!(reads.get(), 2);
    assert_eq!(snapshot.root(), 3);
    assert_eq!(snapshot.shard(0), Some((2, 123)));
    assert_eq!(snapshot.shard(1), None);
    assert!(snapshot.revalidate(3, [2, 900, 900]).is_ok());
    assert!(snapshot.revalidate(3, [3, 900, 900]).is_err());
    assert!(snapshot.revalidate(4, [2, 900, 900]).is_err());
}

#[test]
fn version_capture_rejects_unstable_or_invalid_inputs() {
    use core::cell::Cell;
    let reads = Cell::new(0u32);
    let result = versions::capture(
        0b001,
        || Ok(1),
        |_| {
            reads.set(reads.get() + 1);
            Ok((1, 0u8))
        },
        |_| Ok(2),
    );
    assert_eq!(result.err(), Some(Error::Stale));
    assert_eq!(reads.get(), 2);
    assert_eq!(
        versions::capture(0b1000, || panic!(), |_| Ok((1, 0u8)), |_| Ok(1)).err(),
        Some(Error::Invalid)
    );
    assert_eq!(versions::next(u64::MAX), Err(Error::Exhausted));
    assert_eq!(versions::next(0), Err(Error::Invalid));
}

fn ready<'a>(seq: u64, homes: &'a [u32]) -> batch::Ready<'a> {
    batch::Ready {
        sequence: seq,
        stage: batch::Stage::Bound,
        view: 1,
        protection: 1,
        isolation: false,
        homes,
    }
}

#[test]
fn batch_respects_stage_views_limits_and_does_not_skip_conflicts() {
    let a = ready(1, &[4118, 4119]);
    let b = ready(2, &[4120]);
    let c = ready(3, &[4119]);
    let d = ready(4, &[4121]);
    let chosen = batch::select(&[a, b, c, d], 4096).unwrap();
    assert_eq!(chosen.count(), 2);
    assert_eq!(chosen.homes(), &[4118, 4119, 4120]);
    assert_eq!(chosen.log_blocks(), 8);
    let different = batch::Ready { protection: 2, ..b };
    assert_eq!(batch::select(&[a, different], 4096).unwrap().count(), 1);
    let urgent = batch::Ready {
        isolation: true,
        ..a
    };
    assert_eq!(batch::select(&[urgent, b], 4096).unwrap().count(), 1);
}

#[test]
fn batch_checkpoint_and_maximum_transaction_limits() {
    let homes: [u32; 128] = core::array::from_fn(|i| 4118 + i as u32);
    assert_eq!(
        batch::select(&[ready(1, &homes)], 257).err(),
        Some(Error::NotReady)
    );
    let plan = batch::select(&[ready(1, &homes), ready(2, &[5000])], 258).unwrap();
    assert_eq!(plan.count(), 1);
    assert_eq!(plan.log_blocks(), 258);
    assert!(batch::select(&[ready(1, &[4097])], 4096).is_err());
    assert!(batch::select(&[ready(1, &[4118, 4118])], 4096).is_err());
    assert!(batch::select(&[ready(2, &[4118]), ready(1, &[4119])], 4096).is_err());
}

#[test]
fn quota_token_cannot_be_used_by_another_shard_or_boot() {
    let mut a = quota::LocalQuota::new(1, 1, quota::Resource::Page, 8).unwrap();
    let mut b = quota::LocalQuota::new(1, 2, quota::Resource::Page, 8).unwrap();
    a.bind_group(0, 1, 8).unwrap();
    b.bind_group(0, 1, 8).unwrap();
    let x = a.prepare(0, 0, 1, 1, 1).unwrap();
    let y = b.prepare(0, 0, 1, 1, 1).unwrap();
    assert_ne!(x, y);
    assert_eq!(b.rollback(x), Err(Error::Stale));
    assert_eq!(b.physical_free(), 7);
    b.rollback(y).unwrap();
    a.rollback(x).unwrap();
    assert!(quota::LocalQuota::new(1, 0, quota::Resource::Page, 1).is_err());
    assert!(quota::LocalQuota::new(1, 2, quota::Resource::Credit, 65).is_err());
}

#[test]
fn checked_prepare_rejects_busy_slot_before_calling_resource_owner() {
    use quota::{LocalQuota, PrepareError, Resource};
    let mut q = LocalQuota::new(1, 1, Resource::Credit, 4).unwrap();
    q.bind_group(0, 1, 4).unwrap();
    let token = q.prepare(0, 0, 1, 1, 1).unwrap();
    let r = q.prepare_with(0, 0, 1, 1, 1, || -> Result<(), ()> {
        panic!("busy slot reached resource owner")
    });
    assert_eq!(r.err(), Some(PrepareError::Quota(Error::Busy)));
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (3, Ok(3)));
    q.rollback(token).unwrap();
}

#[test]
fn checked_prepare_rejects_stale_group_and_physical_capacity_before_owner_call() {
    use quota::{LocalQuota, PrepareError, Resource};
    let mut q = LocalQuota::new(1, 1, Resource::Credit, 1).unwrap();
    q.bind_group(0, 1, 4).unwrap();
    for (generation, physical, expected) in [
        (2, 1, Error::Stale),
        (1, 2, Error::Invalid),
        (1, 0, Error::Invalid),
    ] {
        let r = q.prepare_with(0, 0, generation, physical, 1, || -> Result<(), ()> {
            panic!("invalid input reached resource owner")
        });
        assert_eq!(r.err(), Some(PrepareError::Quota(expected)));
        assert_eq!((q.physical_free(), q.group_free(0, 1)), (1, Ok(4)));
    }
    // Keep the original capacity-before-callback assertion, using a valid
    // one-credit request when the only physical credit is already charged.
    let token = q.prepare(0, 0, 1, 1, 1).unwrap();
    let r = q.prepare_with(1, 0, 1, 1, 1, || -> Result<(), ()> {
        panic!("exhausted physical capacity reached resource owner")
    });
    assert_eq!(r.err(), Some(PrepareError::Quota(Error::Exhausted)));
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (0, Ok(3)));
    q.rollback(token).unwrap();
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (1, Ok(4)));
}

#[test]
fn checked_prepare_preserves_resource_error_and_accepts_once() {
    use core::cell::Cell;
    use quota::{LocalQuota, PrepareError, Resource};
    let mut q = LocalQuota::new(1, 1, Resource::Credit, 2).unwrap();
    q.bind_group(0, 1, 2).unwrap();
    assert_eq!(
        q.prepare_with(0, 0, 1, 1, 1, || Err::<(), _>(17u32)),
        Err(PrepareError::Resource(17))
    );
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (2, Ok(2)));
    let calls = Cell::new(0);
    let (token, value) = q
        .prepare_with(0, 0, 1, 1, 1, || {
            calls.set(calls.get() + 1);
            Ok::<_, u32>(42u32)
        })
        .unwrap();
    assert_eq!((calls.get(), value), (1, 42));
    q.activate(token).unwrap();
    q.mark_unknown(token).unwrap();
    assert_eq!(
        q.complete_after_proof(token, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (1, Ok(1)));
    q.complete_after_proof(token, || Ok(())).unwrap();
    assert_eq!((q.physical_free(), q.group_free(0, 1)), (2, Ok(2)));
}
