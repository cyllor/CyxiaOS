#![cfg(feature = "v0301-candidate")]

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    control_plane::{Error, Identity, dispatch::AdmissionGate},
    frame_meta_v0199::{
        COUNT, FrameMeta, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES, Reference,
        TABLE_BYTES,
    },
    security::{Error as FrameError, cap_record_v3::CapRecordV3},
    v0301_candidate::{
        capability::{AdmissionScope, FamilyRecord, ObjectAuthority, check_admission},
        page_transfer::{Custody, FreePool},
        pages::Owner,
        quota::{
            AuthorizedPageRequest, GroupDelegation, LocalQuota, PageAdmissionRequest,
            PageRequestLedger, PrepareError,
        },
    },
};

const ID: u32 = (90 * 1024 * 1024 / PAGE) as u32;
const HOLDER: Identity = Identity {
    id: 1,
    generation: 2,
};
const TARGET: Identity = Identity {
    id: 3,
    generation: 4,
};
const SCOPE: AdmissionScope = AdmissionScope {
    holder: HOLDER,
    family_id: 1,
    cap_id: 2,
    record_generation: 3,
    target: TARGET,
    object_kind: 9,
    owner_group: 0,
    acl_generation: 1,
    rights: 0,
};
const OBJECT: ObjectAuthority = ObjectAuthority {
    target: TARGET,
    object_kind: 9,
    acl_generation: 1,
    rights: 0,
    open: true,
    owner: Some(HOLDER),
};
const FAMILY: FamilyRecord = FamilyRecord {
    family_id: SCOPE.family_id,
    record: CapRecordV3 {
        cap_id: SCOPE.cap_id,
        holder: HOLDER,
        target: TARGET,
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 1,
        rights: 0,
        object_kind: 9,
        state: 1,
        depth: 0,
        source_role: 5,
        owner_group: 0,
        record_generation: SCOPE.record_generation,
    },
};
const REQUEST: PageAdmissionRequest = PageAdmissionRequest {
    target: TARGET,
    request_id: 1,
    group_generation: 1,
    page_slot: 0,
    completion_slot: 0,
};

fn memory(start: u64, len: u64, kind: RegionKind) -> MemoryRegion {
    MemoryRegion {
        start: PhysAddr(start),
        len,
        kind,
    }
}

fn memory_ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
    Ledger::initialize(
        rows,
        memory(0, RAM_BYTES, RegionKind::Ram),
        [
            memory(0, 64 * 1024 * 1024, RegionKind::Reserved),
            memory(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
            memory(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            memory(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
        ],
        &[],
    )
    .unwrap()
}

fn delegated_page(
    rows: &mut [FrameMeta],
) -> (
    Ledger<'_>,
    FreePool<2>,
    LocalQuota,
    LocalQuota,
    PageRequestLedger<4>,
) {
    let ledger = memory_ledger(rows);
    let mut custody = Custody::<4>::new(1).unwrap();
    let mut root = custody
        .register::<2>(&ledger, Owner::Root, 1, &[ID, ID + 1])
        .unwrap();
    let mut cpu = custody.register::<2>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    custody
        .export(&ledger, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    custody.import(&ledger, 1, &mut cpu).unwrap();
    custody.bind_group_quota(0, 1, 2, 2).unwrap();
    let (pages, credits) = custody
        .register_shard_quotas(
            &cpu,
            0b11,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 2,
                credits: 2,
            }],
        )
        .unwrap();
    let requests = custody.take_page_request_ledger::<4>().unwrap();
    (ledger, cpu, pages, credits, requests)
}

fn authorize<'a, const N: usize>(
    requests: &PageRequestLedger<N>,
    family: &'a [FamilyRecord],
    request: PageAdmissionRequest,
) -> AuthorizedPageRequest<'a> {
    requests
        .authorize(check_admission(family, SCOPE, &OBJECT).unwrap(), request)
        .unwrap()
}

#[test]
fn denied_or_busy_admission_does_not_consume_the_page_or_group_allowance() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let (mut ledger, mut pool, mut pages, mut credits, mut requests) = delegated_page(&mut rows);
    let occupied = credits.prepare(0, 0, 1, 1, 1).unwrap();
    let record = [FAMILY];
    assert_eq!(
        pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &record, REQUEST),
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Busy))
    );
    credits.rollback(occupied).unwrap();
    let wrong_target = PageAdmissionRequest {
        target: HOLDER,
        ..REQUEST
    };
    assert_eq!(
        requests
            .authorize(
                check_admission(&record, SCOPE, &OBJECT).unwrap(),
                wrong_target
            )
            .err(),
        Some(Error::Denied)
    );
    assert_eq!(
        (
            pool.free(),
            pages.group_free(0, 1),
            credits.group_free(0, 1)
        ),
        (2, Ok(2), Ok(2))
    );
    assert_eq!(ledger.exact_free(ID + 1), Ok(true));
    let mut accepted = pages
        .admit_page_with_credit(
            &mut credits,
            &mut pool,
            &mut ledger,
            authorize(&requests, &record, REQUEST),
            &mut requests,
        )
        .unwrap();
    ledger.quarantine(accepted.handle().unwrap()).unwrap();
    pages
        .reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
}

#[test]
fn active_and_unknown_requests_keep_both_charges_until_proved_completion() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let (mut ledger, mut pool, mut pages, mut credits, mut requests) = delegated_page(&mut rows);
    let mut family = [FAMILY];
    let mut accepted = pages
        .admit_page_with_credit(
            &mut credits,
            &mut pool,
            &mut ledger,
            authorize(&requests, &family, REQUEST),
            &mut requests,
        )
        .unwrap();
    let frame = accepted.handle().unwrap();
    assert_eq!(frame.index(), ID + 1);
    let physical = u64::from(frame.index()) * PAGE;
    let mut data = [0xa5; PAGE as usize];
    ledger
        .commit(frame, true, |address| {
            assert_eq!(address, physical);
            data.fill(0);
            Ok(())
        })
        .unwrap();
    data.fill(0x5a);
    ledger.retain(frame, Reference::Dma, |_| Ok(())).unwrap();
    assert_eq!(
        (
            pool.free(),
            pages.group_free(0, 1),
            credits.group_free(0, 1)
        ),
        (1, Ok(1), Ok(1))
    );
    let duplicate = PageAdmissionRequest {
        page_slot: 1,
        completion_slot: 1,
        ..REQUEST
    };
    assert_eq!(
        pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &family, duplicate),
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Busy))
    );
    family[0].begin_revoke(HOLDER).unwrap();
    assert!(check_admission(&family, SCOPE, &OBJECT).is_err());
    pages
        .mark_admission_unknown(&mut credits, &accepted)
        .unwrap();
    ledger.quarantine(frame).unwrap();
    assert_eq!(
        pages.reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |receipt| {
                assert_eq!(receipt.boot_epoch, 1);
                assert_eq!(receipt.holder, HOLDER);
                assert_eq!(receipt.target, TARGET);
                assert_eq!(receipt.request_id, REQUEST.request_id);
                assert_ne!(receipt.registration, 0);
                assert_eq!(receipt.shard, 2);
                assert_eq!(receipt.slot, REQUEST.completion_slot);
                assert_eq!(receipt.generation, 1);
                Err(Error::NotReady)
            },
            |_| panic!("uncertain request completion must not scrub the page"),
        ),
        Err(PrepareError::Quota(Error::NotReady))
    );
    assert_eq!(
        pages.reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |_| panic!("the in-flight DMA reference must block the page proof"),
        ),
        Err(PrepareError::Resource(FrameError::Busy))
    );
    assert_eq!(ledger.exact_free(frame.index()), Ok(false));
    assert_eq!(
        ledger.release_ref(frame, Reference::Dma, |_| Err(FrameError::Unknown)),
        Err(FrameError::Unknown)
    );
    ledger
        .release_ref(frame, Reference::Dma, |address| {
            assert_eq!(address, physical);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        pages.reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |address| {
                assert_eq!(address, physical);
                assert!(data.iter().all(|byte| *byte == 0x5a));
                data[..2048].fill(0);
                Err(FrameError::Unknown)
            },
        ),
        Err(PrepareError::Resource(FrameError::Unknown))
    );
    assert_eq!(accepted.handle(), Some(frame));
    assert_eq!(ledger.exact_free(frame.index()), Ok(false));
    assert_eq!(
        (
            pool.free(),
            pages.group_free(0, 1),
            credits.group_free(0, 1)
        ),
        (1, Ok(1), Ok(1))
    );
    pages
        .reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |address| {
                assert_eq!(address, physical);
                assert!(data[2048..].iter().all(|byte| *byte == 0x5a));
                data.fill(0);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        (
            pool.free(),
            pages.group_free(0, 1),
            credits.group_free(0, 1)
        ),
        (2, Ok(2), Ok(2))
    );
    assert_eq!(accepted.handle(), None);
    assert_eq!(ledger.exact_free(frame.index()), Ok(true));
    assert!(data.iter().all(|byte| *byte == 0));
}

#[test]
fn settled_page_authorization_cannot_be_consumed_again() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let (mut ledger, mut pool, mut pages, mut credits, mut requests) = delegated_page(&mut rows);
    let family = [FAMILY];
    let mut accepted = pages
        .admit_page_with_credit(
            &mut credits,
            &mut pool,
            &mut ledger,
            authorize(&requests, &family, REQUEST),
            &mut requests,
        )
        .unwrap();
    ledger.quarantine(accepted.handle().unwrap()).unwrap();
    pages
        .reclaim_admission(
            &mut credits,
            &mut pool,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(pool.free(), 2);
    assert_eq!(
        pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                authorize(&requests, &family, REQUEST),
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Stale))
    );
    assert_eq!(
        (
            pool.free(),
            pages.group_free(0, 1),
            credits.group_free(0, 1)
        ),
        (2, Ok(2), Ok(2)),
    );
}

#[test]
fn request_consumption_is_shared_across_shards_and_retained_at_capacity() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = memory_ledger(&mut rows);
    let mut custody = Custody::<4>::new(1).unwrap();
    assert_eq!(
        custody.take_page_request_ledger::<2>().err(),
        Some(Error::NotReady)
    );
    let mut root = custody
        .register::<2>(&ledger, Owner::Root, 1, &[ID, ID + 1])
        .unwrap();
    let mut first = custody.register::<1>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let mut second = custody.register::<1>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    for (id, pool) in [(1, &mut first), (2, &mut second)] {
        let batch = root.tail(1).unwrap();
        custody
            .export(&ledger, id, &mut root, pool.identity(), batch)
            .unwrap();
        custody.import(&ledger, id, pool).unwrap();
    }
    custody.bind_group_quota(0, 1, 2, 2).unwrap();
    let grant = GroupDelegation {
        group: 0,
        generation: 1,
        pages: 1,
        credits: 1,
    };
    let (mut first_pages, mut first_credits) =
        custody.register_shard_quotas(&first, 1, &[grant]).unwrap();
    let (mut second_pages, mut second_credits) =
        custody.register_shard_quotas(&second, 2, &[grant]).unwrap();
    assert_eq!(
        custody.take_page_request_ledger::<0>().err(),
        Some(Error::Exhausted)
    );
    let mut requests = custody.take_page_request_ledger::<2>().unwrap();
    assert_eq!(
        custody.take_page_request_ledger::<3>().err(),
        Some(Error::Busy)
    );

    let family = [FAMILY];
    let high = PageAdmissionRequest {
        request_id: 9,
        ..REQUEST
    };
    let copied = authorize(
        &requests,
        &family,
        PageAdmissionRequest {
            completion_slot: 1,
            ..high
        },
    );
    let mut accepted = first_pages
        .admit_page_with_credit(
            &mut first_credits,
            &mut first,
            &mut ledger,
            authorize(&requests, &family, high),
            &mut requests,
        )
        .unwrap();
    first_pages
        .mark_admission_unknown(&mut first_credits, &accepted)
        .unwrap();
    assert_eq!(
        second_pages
            .admit_page_with_credit(
                &mut second_credits,
                &mut second,
                &mut ledger,
                copied,
                &mut requests
            )
            .err(),
        Some(PrepareError::Quota(Error::Stale))
    );
    assert_eq!((second.free(), second_credits.physical_free()), (1, 1));
    assert_eq!((first.free(), first_credits.physical_free()), (0, 0));
    ledger.quarantine(accepted.handle().unwrap()).unwrap();
    first_pages
        .reclaim_admission(
            &mut first_credits,
            &mut first,
            &mut ledger,
            &mut accepted,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();

    let different_target = Identity {
        id: 8,
        generation: 2,
    };
    let replacement_family = [FamilyRecord {
        record: CapRecordV3 {
            target: different_target,
            record_generation: 4,
            ..FAMILY.record
        },
        ..FAMILY
    }];
    let replacement_scope = AdmissionScope {
        target: different_target,
        record_generation: 4,
        ..SCOPE
    };
    let replacement_object = ObjectAuthority {
        target: different_target,
        ..OBJECT
    };
    let altered = requests
        .authorize(
            check_admission(&replacement_family, replacement_scope, &replacement_object).unwrap(),
            PageAdmissionRequest {
                target: different_target,
                completion_slot: 1,
                ..high
            },
        )
        .unwrap();
    assert_eq!(
        second_pages
            .admit_page_with_credit(
                &mut second_credits,
                &mut second,
                &mut ledger,
                altered,
                &mut requests
            )
            .err(),
        Some(PrepareError::Quota(Error::Stale))
    );

    // The issuer's distinct original ID is allowed even when it arrives late.
    let low = PageAdmissionRequest {
        completion_slot: 1,
        ..REQUEST
    };
    let mut low_receipt = second_pages
        .admit_page_with_credit(
            &mut second_credits,
            &mut second,
            &mut ledger,
            authorize(&requests, &family, low),
            &mut requests,
        )
        .unwrap();
    let new_request = PageAdmissionRequest {
        request_id: 10,
        ..REQUEST
    };
    assert_eq!(
        first_pages
            .admit_page_with_credit(
                &mut first_credits,
                &mut first,
                &mut ledger,
                authorize(&requests, &family, new_request),
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Exhausted))
    );
    assert_eq!((first.free(), first_credits.physical_free()), (1, 1));
    ledger.quarantine(low_receipt.handle().unwrap()).unwrap();
    second_pages
        .reclaim_admission(
            &mut second_credits,
            &mut second,
            &mut ledger,
            &mut low_receipt,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!((second.free(), second_credits.physical_free()), (1, 1));
    assert_eq!(
        second_pages
            .admit_page_with_credit(
                &mut second_credits,
                &mut second,
                &mut ledger,
                authorize(&requests, &family, low),
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Stale))
    );
}

#[test]
fn authorization_from_another_physical_root_cannot_be_submitted() {
    let mut unrelated_rows = vec![FrameMeta::ZERO; COUNT];
    let (_, _, _, _, unrelated_requests) = delegated_page(&mut unrelated_rows);
    let family = [FAMILY];
    let wrong_issuer = authorize(&unrelated_requests, &family, REQUEST);
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let (mut ledger, mut pool, mut pages, mut credits, mut requests) = delegated_page(&mut rows);
    assert_eq!(
        pages
            .admit_page_with_credit(
                &mut credits,
                &mut pool,
                &mut ledger,
                wrong_issuer,
                &mut requests,
            )
            .err(),
        Some(PrepareError::Quota(Error::Stale))
    );
    assert_eq!(
        (pool.free(), pages.group_free(0, 1), credits.physical_free()),
        (2, Ok(2), 2)
    );
}

#[test]
fn boot_root_partitions_real_credit_slots_and_group_limits_across_shards() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = memory_ledger(&mut rows);
    let mut root = Custody::<4>::new(1).unwrap();
    root.register::<2>(&ledger, Owner::Root, 1, &[]).unwrap();
    let cpu1 = root.register::<2>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = root.register::<2>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    root.bind_group_quota(0, 1, 3, 2).unwrap();
    let grant = GroupDelegation {
        group: 0,
        generation: 1,
        pages: 2,
        credits: 1,
    };
    assert_eq!(
        root.register_shard_quotas(&cpu1, 1, &[grant, grant]).err(),
        Some(Error::Invalid)
    );
    let (_, mut first) = root.register_shard_quotas(&cpu1, 1, &[grant]).unwrap();
    assert_eq!(
        root.register_shard_quotas(&cpu1, 2, &[]).err(),
        Some(Error::Busy)
    );
    assert_eq!(
        root.register_shard_quotas(&cpu2, 1, &[]).err(),
        Some(Error::Busy)
    );
    assert_eq!(
        root.register_shard_quotas(&cpu2, 2, &[grant]).err(),
        Some(Error::Exhausted)
    );
    let (_, mut second) = root
        .register_shard_quotas(&cpu2, 2, &[GroupDelegation { pages: 1, ..grant }])
        .unwrap();
    assert_eq!(second.bind_group(1, 1, 1), Err(Error::Denied));
    assert_eq!(first.prepare(1, 0, 1, 1, 1), Err(Error::Denied));
    assert_eq!(second.prepare(0, 0, 1, 1, 1), Err(Error::Denied));
    first.prepare(0, 0, 1, 1, 1).unwrap();
    second.prepare(1, 0, 1, 1, 1).unwrap();
    assert_eq!((first.physical_free(), second.physical_free()), (0, 0));
}

#[test]
fn registered_ordinary_credit_slots_reject_nonunit_physical_charges_before_callback() {
    use core::cell::Cell;

    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let (_ledger, pool, mut pages, mut credits, _requests) = delegated_page(&mut rows);
    let calls = Cell::new(0);
    for physical in [0, 2, u32::MAX] {
        let result = credits.prepare_with(0, 0, 1, physical, 1, || {
            calls.set(calls.get() + 1);
            Ok::<(), ()>(())
        });
        assert_eq!(result, Err(PrepareError::Quota(Error::Invalid)));
        assert_eq!(calls.get(), 0);
        assert_eq!(
            (credits.physical_free(), credits.group_free(0, 1)),
            (2, Ok(2))
        );
    }
    assert_eq!(credits.prepare(0, 0, 1, 2, 1), Err(Error::Invalid));
    // Two actual registered slots can still be charged one at a time.
    let (first, ()) = credits
        .prepare_with(0, 0, 1, 1, 1, || {
            calls.set(calls.get() + 1);
            Ok::<(), ()>(())
        })
        .unwrap();
    // A rejected prepare must not have advanced the slot generation.
    assert_eq!(first.generation(), 1);
    let second = credits.prepare(1, 0, 1, 1, 1).unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(
        (credits.physical_free(), credits.group_free(0, 1)),
        (0, Ok(0))
    );
    assert_eq!(credits.prepare(0, 0, 1, 1, 1), Err(Error::Busy));
    assert_eq!(credits.prepare(2, 0, 1, 1, 1), Err(Error::Denied));
    credits.rollback(first).unwrap();
    credits.rollback(second).unwrap();
    assert_eq!(
        (credits.physical_free(), credits.group_free(0, 1)),
        (2, Ok(2))
    );
    // The generic accounting preflight must not apply the credit-only rule
    // to aggregate page reservations. This is an accounting-only probe;
    // no physical frame reservation is published by it.
    let page = pages.prepare(0, 0, 1, 2, 2).unwrap();
    assert_eq!((pages.physical_free(), pages.group_free(0, 1)), (0, Ok(0)));
    pages.rollback(page).unwrap();
    assert_eq!(
        (pages.physical_free(), pages.group_free(0, 1), pool.free()),
        (2, Ok(2), 2)
    );
}

#[test]
fn close_racing_the_root_batch_keeps_every_frame_available() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = memory_ledger(&mut rows);
    let before = ledger.inventory().unwrap();
    let owner = FrameOwner {
        slot: 1,
        generation: 2,
    };
    let gate = AdmissionGate::new();
    gate.open(2).unwrap();
    let (preflighted, start_close) = std::sync::mpsc::channel();
    let (closed, wait_for_close) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let gate = &gate;
        threads.spawn(move || {
            start_close.recv().unwrap();
            gate.close();
            closed.send(()).unwrap();
        });
        assert_eq!(
            ledger.reserve_batch_after::<2>(2, owner, || {
                preflighted.send(()).unwrap();
                wait_for_close.recv().unwrap();
                gate.try_admit(2).map_err(|_| FrameError::Unauthorized)
            }),
            Err(FrameError::Unauthorized)
        );
    });
    assert_eq!(ledger.inventory().unwrap(), before);
    let [first, second] = ledger.reserve_batch::<2>(2, owner).unwrap();
    assert_eq!(
        (first.unwrap().generation(), second.unwrap().generation()),
        (1, 1)
    );
}
