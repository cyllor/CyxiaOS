#![cfg(feature = "v0301-candidate")]

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    frame_meta_v0199::{
        COUNT, FrameMeta, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES, TABLE_BYTES,
    },
    security::Error,
    v0301_candidate::{
        page_transfer::{Batch, Custody, State},
        pages::Owner,
    },
};

const START: u32 = (90 * 1024 * 1024 / PAGE) as u32;
const IDS: [u32; 4] = [START, START + 1, START + 2, START + 3];
const ACTOR: FrameOwner = FrameOwner {
    slot: 1,
    generation: 1,
};

fn region(start: u64, len: u64, kind: RegionKind) -> MemoryRegion {
    MemoryRegion {
        start: PhysAddr(start),
        len,
        kind,
    }
}
fn ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
    Ledger::initialize(
        rows,
        region(0, RAM_BYTES, RegionKind::Ram),
        [
            region(0, 64 * 1024 * 1024, RegionKind::Reserved),
            region(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
            region(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            region(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
        ],
        &[],
    )
    .unwrap()
}

#[test]
fn export_removes_exact_ids_then_replayed_import_has_no_second_effect() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    let first = book
        .export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    assert_eq!(first.state(), State::Pending);
    assert_eq!((root.free(), cpu1.free()), (2, 0));
    assert_eq!(book.owner(IDS[3]), Ok(Owner::Root));
    assert_eq!(
        book.export(&ledger, 1, &mut root, cpu1.identity(), batch),
        Ok(first)
    );
    assert_eq!(root.free(), 2);
    let second = book.import(&ledger, 1, &mut cpu1).unwrap();
    assert_eq!(second.state(), State::Imported);
    assert_eq!(book.import(&ledger, 1, &mut cpu1), Ok(second));
    assert_eq!(book.cancel(&ledger, 1, &mut root), Err(Error::Conflict));
    assert_eq!((root.free(), cpu1.free()), (2, 2));
    assert_eq!(book.owner(IDS[3]), Ok(Owner::Cpu1));
    let allocated = cpu1.reserve(&mut ledger, ACTOR).unwrap();
    assert_eq!(allocated.handle().index(), IDS[3]);
    assert_eq!(ledger.exact_free(IDS[3]), Ok(false));
    assert_eq!(
        book.export(&ledger, 1, &mut root, cpu1.identity(), batch),
        Ok(second)
    );
    assert_eq!(cpu1.free(), 1);
}

#[test]
fn unknown_transfer_is_not_released_without_proof() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(4).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    assert_eq!(root.free(), 0);
    book.mark_unknown(1).unwrap();
    assert_eq!(book.cancel(&ledger, 1, &mut root), Err(Error::Unknown));
    assert_eq!(book.import(&ledger, 1, &mut cpu1), Err(Error::Unknown));
    assert_eq!(book.ack(1), Err(Error::Busy));
    assert_eq!(
        book.reconcile_cancel(&ledger, 1, &mut root, || Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(root.free(), 0);
    assert_eq!(book.query(1).unwrap().state(), State::Unknown);
    assert_eq!(
        book.reconcile_cancel(&ledger, 1, &mut root, || Ok(()))
            .unwrap()
            .state(),
        State::Cancelled
    );
    assert_eq!((root.free(), cpu1.free()), (4, 0));
    assert_eq!(book.import(&ledger, 1, &mut cpu1), Err(Error::Conflict));
    book.ack(1).unwrap();
    assert_eq!(book.query(1), Err(Error::Stale));
    assert_eq!(
        book.export(&ledger, 1, &mut root, cpu1.identity(), batch),
        Err(Error::Stale)
    );
}

#[test]
fn bad_registration_and_conflicting_retry_do_not_change_ownership() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    assert_eq!(
        book.register::<8>(&ledger, Owner::Root, 1, &[0]).err(),
        Some(Error::Busy)
    );
    assert_eq!(
        book.register::<8>(&ledger, Owner::Root, 1, &[START, START])
            .err(),
        Some(Error::Invalid)
    );
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    assert_eq!(
        book.register::<8>(&ledger, Owner::Root, 2, &[]).err(),
        Some(Error::Conflict)
    );
    let cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let mut cpu2 = book.register::<8>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    assert_eq!(
        book.export(
            &ledger,
            1,
            &mut root,
            cpu1.identity(),
            Batch::new(&[START]).unwrap()
        ),
        Err(Error::Conflict)
    );
    assert_eq!(root.free(), 4);
    let batch = root.tail(2).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    assert_eq!(
        book.export(&ledger, 1, &mut root, cpu2.identity(), batch),
        Err(Error::Conflict)
    );
    assert_eq!(book.import(&ledger, 1, &mut cpu2), Err(Error::Unauthorized));
    assert_eq!(root.free(), 2);
    assert_eq!(book.owner(IDS[3]), Ok(Owner::Root));
}

#[test]
fn target_capacity_failure_and_full_record_store_are_atomic() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = ledger(&mut rows);
    let mut book = Custody::<1>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<1>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    assert_eq!(book.import(&ledger, 1, &mut cpu1), Err(Error::Capacity));
    assert_eq!(book.query(1).unwrap().state(), State::Pending);
    assert_eq!(book.owner(IDS[3]), Ok(Owner::Root));
    let other = root.tail(1).unwrap();
    assert_eq!(
        book.export(&ledger, 2, &mut root, cpu1.identity(), other),
        Err(Error::Capacity)
    );
    assert_eq!(root.free(), 2);
    book.cancel(&ledger, 1, &mut root).unwrap();
    assert_eq!(root.free(), 4);
    book.ack(1).unwrap();
    let next = root.tail(1).unwrap();
    book.export(&ledger, 2, &mut root, cpu1.identity(), next)
        .unwrap();
    book.import(&ledger, 2, &mut cpu1).unwrap();
    assert_eq!(cpu1.free(), 1);
}

#[test]
fn real_quarantine_and_zero_proof_gate_local_return() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<1>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(1).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let mut page = Some(cpu1.reserve(&mut ledger, ACTOR).unwrap());
    let handle = page.as_ref().unwrap().handle();
    assert_eq!(cpu1.free(), 0);
    assert_eq!(
        root.reclaim(&mut ledger, &mut page, |_| panic!()),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        cpu1.reclaim(&mut ledger, &mut page, |_| panic!()),
        Err(Error::Busy)
    );
    ledger.quarantine(handle).unwrap();
    assert_eq!(
        cpu1.reclaim(&mut ledger, &mut page, |_| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert!(page.is_some());
    assert_eq!(cpu1.free(), 0);
    cpu1.reclaim(&mut ledger, &mut page, |_| Ok(())).unwrap();
    assert!(page.is_none());
    assert_eq!(cpu1.free(), 1);
    let next = cpu1.reserve(&mut ledger, ACTOR).unwrap();
    assert_eq!(next.handle().index(), handle.index());
    assert_eq!(next.handle().generation(), handle.generation() + 1);
}

#[test]
fn cross_boot_pool_is_not_accepted_by_the_root_book() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut other_rows = vec![FrameMeta::ZERO; COUNT];
    let other_ledger = ledger(&mut other_rows);
    let ledger = ledger(&mut rows);
    let mut a = Custody::<4>::new(1).unwrap();
    let mut b = Custody::<4>::new(2).unwrap();
    let mut root = a.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let _other_root = b.register::<8>(&other_ledger, Owner::Root, 1, &[]).unwrap();
    let other = b.register::<8>(&other_ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    assert_eq!(
        a.export(&ledger, 1, &mut root, other.identity(), batch),
        Err(Error::Stale)
    );
    assert_eq!(root.free(), 4);
}

#[test]
fn boot_root_selection_fences_the_reference_allocator_and_second_book() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut other_book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    assert_eq!(
        other_book
            .register::<8>(&ledger, Owner::Root, 1, &IDS)
            .err(),
        Some(Error::Conflict)
    );
    assert_eq!(
        other_book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).err(),
        Some(Error::Stale)
    );
    let mut cpu = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(IDS.len()).unwrap();
    book.export(&ledger, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    for marker in [State::Pending, State::Unknown] {
        assert_eq!(book.query(1).unwrap().state(), marker);
        assert_eq!(ledger.reserve(ACTOR), Err(Error::Busy));
        assert_eq!(ledger.reserve_batch::<2>(2, ACTOR), Err(Error::Busy));
        assert_eq!(ledger.reserve_exact(IDS[0], ACTOR), Err(Error::Busy));
        assert_eq!(
            ledger.reserve_exact_batch::<4>(&IDS, ACTOR),
            Err(Error::Busy)
        );
        assert_eq!(
            root.reserve(&mut ledger, ACTOR).err(),
            Some(Error::Capacity)
        );
        assert_eq!(cpu.reserve(&mut ledger, ACTOR).err(), Some(Error::Capacity));
        book.mark_unknown(1).unwrap();
    }
    book.reconcile_cancel(&ledger, 1, &mut root, || Ok(()))
        .unwrap();
    let p = root.reserve(&mut ledger, ACTOR).unwrap();
    assert_eq!(p.handle().index(), IDS[3]);
    assert_eq!(p.handle().generation(), 1);
}

#[test]
fn first_fit_cannot_be_replaced_by_delegation_after_allocating() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let before = ledger.reserve(ACTOR).unwrap();
    let mut book = Custody::<4>::new(1).unwrap();
    assert_eq!(
        book.register::<8>(&ledger, Owner::Root, 1, &IDS[1..]).err(),
        Some(Error::Conflict)
    );
    assert_eq!(ledger.reserve(ACTOR).unwrap().index(), before.index() + 1);
}

#[test]
fn live_pool_and_transfer_book_reject_another_table_with_equal_boot_and_ids() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut other_rows = vec![FrameMeta::ZERO; COUNT];
    let mut other_ledger = ledger(&mut other_rows);
    let ledger = ledger(&mut rows);
    let mut a = Custody::<4>::new(1).unwrap();
    let mut b = Custody::<4>::new(1).unwrap();
    let mut root = a.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let cpu = a.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let _other_root = b
        .register::<8>(&other_ledger, Owner::Root, 1, &IDS)
        .unwrap();
    let other_cpu = b.register::<8>(&other_ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(IDS.len()).unwrap();
    assert_eq!(
        root.reserve(&mut other_ledger, ACTOR).err(),
        Some(Error::Stale)
    );
    assert_eq!(
        a.export(&other_ledger, 1, &mut root, cpu.identity(), batch),
        Err(Error::Stale)
    );
    assert_eq!(
        a.export(&ledger, 1, &mut root, other_cpu.identity(), batch),
        Err(Error::Stale)
    );
    assert_eq!(root.free(), IDS.len());
    assert_eq!(a.query(1), Err(Error::Stale));
}

#[test]
fn root_and_local_versions_are_monotonic_and_replays_are_inert() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let before = book.generation();
    let src = root.sequence();
    let dest = cpu1.sequence();
    let batch = root.tail(2).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    assert_eq!(book.generation(), before + 1);
    assert_eq!(root.sequence(), src + 1);
    book.import(&ledger, 1, &mut cpu1).unwrap();
    assert_eq!(book.generation(), before + 2);
    assert_eq!(cpu1.sequence(), dest + 1);
    book.import(&ledger, 1, &mut cpu1).unwrap();
    assert_eq!(book.generation(), before + 2);
    assert_eq!(cpu1.sequence(), dest + 1);
    let mut page = Some(cpu1.reserve(&mut ledger, ACTOR).unwrap());
    assert_eq!(cpu1.sequence(), dest + 2);
    assert_eq!(book.generation(), before + 2);
    ledger.quarantine(page.as_ref().unwrap().handle()).unwrap();
    assert_eq!(
        cpu1.reclaim(&mut ledger, &mut page, |_| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(cpu1.sequence(), dest + 2);
    cpu1.reclaim(&mut ledger, &mut page, |_| Ok(())).unwrap();
    assert_eq!(cpu1.sequence(), dest + 3);
    assert_eq!(book.generation(), before + 2);
}

#[test]
fn metadata_capacity_is_bounded_and_failed_registration_does_not_bind_a_pool() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = ledger(&mut rows);
    let mut book = Custody::<64>::new(1).unwrap();
    let generation = book.generation();
    assert_eq!(
        book.register::<8192>(&ledger, Owner::Root, 1, &IDS).err(),
        Some(Error::Capacity)
    );
    assert_eq!(book.generation(), generation);
    assert!(book.register::<8>(&ledger, Owner::Root, 1, &IDS).is_ok());
    assert!(book.metadata_bytes() <= 32 * 1024);
}

#[test]
fn shard_to_shard_cancellation_can_return_to_root_without_double_allocation() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let mut cpu2 = book.register::<8>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    let all = root.tail(4).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), all)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let pair = cpu1.tail(2).unwrap();
    book.export(&ledger, 2, &mut cpu1, cpu2.identity(), pair)
        .unwrap();
    assert_eq!((root.free(), cpu1.free(), cpu2.free()), (0, 2, 0));
    let cancelled = book.cancel(&ledger, 2, &mut root).unwrap();
    assert_eq!(book.cancel(&ledger, 2, &mut root), Ok(cancelled));
    assert_eq!(book.import(&ledger, 2, &mut cpu2), Err(Error::Conflict));
    assert_eq!((root.owned(), cpu1.owned(), cpu2.owned()), (2, 2, 0));
    for &id in pair.ids() {
        assert_eq!(book.owner(id), Ok(Owner::Root));
    }
}

#[test]
fn dual_quota_preflight_does_not_touch_real_pool_when_subject_exhausted() {
    use cyxia_kernel_core::control_plane::Error as QError;
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let mut quota = LocalQuota::new(1, 1, Resource::Page, 2).unwrap();
    quota.bind_group(0, 1, 0).unwrap();
    let seq = cpu1.sequence();
    let r = quota.prepare_with(0, 0, 1, 1, 1, || cpu1.reserve(&mut ledger, ACTOR));
    assert_eq!(r.err(), Some(PrepareError::Quota(QError::Exhausted)));
    assert_eq!(
        (cpu1.free(), cpu1.sequence(), quota.physical_free()),
        (2, seq, 2)
    );
    assert_eq!(ledger.exact_free(IDS[3]), Ok(true));
}

#[test]
fn dual_quota_and_exact_frame_prepare_succeed_under_one_serialized_owner() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let mut quota = LocalQuota::new(1, 1, Resource::Page, 2).unwrap();
    quota.bind_group(0, 1, 2).unwrap();
    let (token, page) = quota
        .prepare_with(0, 0, 1, 1, 1, || cpu1.reserve(&mut ledger, ACTOR))
        .unwrap();
    assert_eq!(
        (cpu1.free(), quota.physical_free(), quota.group_free(0, 1)),
        (1, 1, Ok(1))
    );
    assert_eq!(page.handle().index(), IDS[3]);
    assert_eq!(ledger.exact_free(IDS[3]), Ok(false));
    quota.activate(token).unwrap();
    quota.mark_unknown(token).unwrap();
    assert_eq!(
        (cpu1.free(), quota.physical_free(), quota.group_free(0, 1)),
        (1, 1, Ok(1))
    );
}

#[test]
fn real_pool_rejection_retains_quota_and_does_not_consume_slot() {
    use cyxia_kernel_core::control_plane::Error as QError;
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    // Deliberately discordant inventories: the physical authority must reject.
    let mut quota = LocalQuota::new(1, 1, Resource::Page, 1).unwrap();
    quota.bind_group(0, 1, 1).unwrap();
    let r = quota.prepare_with(0, 0, 1, 1, 1, || cpu1.reserve(&mut ledger, ACTOR));
    assert_eq!(r.err(), Some(PrepareError::Resource(Error::Capacity)));
    assert_eq!((quota.physical_free(), quota.group_free(0, 1)), (1, Ok(1)));
    let batch = root.tail(1).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let (token, page) = quota
        .prepare_with(0, 0, 1, 1, 1, || cpu1.reserve(&mut ledger, ACTOR))
        .unwrap();
    let mut clean = LocalQuota::new(1, 1, Resource::Page, 1).unwrap();
    clean.bind_group(0, 1, 1).unwrap();
    // The failed attempt did not advance this slot. Even with an equal slot
    // generation, the two ledgers issue distinct, nontransferable tokens.
    let reference = clean.prepare(0, 0, 1, 1, 1).unwrap();
    assert_eq!(token.generation(), reference.generation());
    assert_ne!(token, reference);
    assert_eq!(quota.rollback(reference), Err(QError::Stale));
    assert_eq!(page.handle().index(), IDS[3]);
    assert_eq!((quota.physical_free(), quota.group_free(0, 1)), (0, Ok(0)));
}

mod bound_quota {
    use super::*;
    use cyxia_kernel_core::{
        control_plane::Error as QError,
        frame_meta_v0199::Reference,
        v0301_candidate::{
            page_transfer::FreePool,
            quota::{LocalQuota, PrepareError, Resource},
        },
    };

    fn shard(ledger: &Ledger<'_>) -> FreePool<4> {
        let mut book = Custody::<2>::new(1).unwrap();
        let mut root = book.register::<4>(ledger, Owner::Root, 1, &IDS).unwrap();
        let mut cpu1 = book.register::<4>(ledger, Owner::Cpu1, 1, &[]).unwrap();
        let batch = root.tail(2).unwrap();
        book.export(ledger, 1, &mut root, cpu1.identity(), batch)
            .unwrap();
        book.import(ledger, 1, &mut cpu1).unwrap();
        cpu1
    }

    fn quota() -> LocalQuota {
        let mut q = LocalQuota::new(1, 1, Resource::Page, 2).unwrap();
        q.bind_group(0, 1, 2).unwrap();
        q
    }

    #[test]
    fn bound_prepare_rejects_wrong_shard_boot_and_resource() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        for (boot, cpu, resource) in [
            (1, 2, Resource::Page),
            (2, 1, Resource::Page),
            (1, 1, Resource::Credit),
        ] {
            let mut q = LocalQuota::new(boot, cpu, resource, 2).unwrap();
            q.bind_group(0, 1, 2).unwrap();
            assert_eq!(
                q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).err(),
                Some(PrepareError::Quota(QError::Denied))
            );
            assert_eq!(q.physical_free(), 2);
        }
        assert_eq!(pool.free(), 2);
        assert_eq!(l.exact_free(IDS[3]), Ok(true));
    }

    #[test]
    fn discordant_inventory_rejects_before_physical_reservation() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = LocalQuota::new(1, 1, Resource::Page, 1).unwrap();
        q.bind_group(0, 1, 1).unwrap();
        assert_eq!(
            q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).err(),
            Some(PrepareError::Quota(QError::NotReady))
        );
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (2, 1, Ok(1))
        );
    }

    #[test]
    fn bound_active_return_releases_both_dimensions_only_after_real_reclaim() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut page = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let h = page.handle().unwrap();
        q.activate_page(&page).unwrap();
        assert_eq!(
            q.reclaim_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Resource(Error::Busy))
        );
        l.quarantine(h).unwrap();
        assert_eq!(
            q.reclaim_page(&mut page, &mut pool, &mut l, |_| Err(Error::Unknown)),
            Err(PrepareError::Resource(Error::Unknown))
        );
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (1, 1, Ok(1))
        );
        q.reclaim_page(&mut page, &mut pool, &mut l, |pa| {
            assert_eq!(pa, u64::from(h.index()) * PAGE);
            Ok(())
        })
        .unwrap();
        assert_eq!(page.handle(), None);
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (2, 2, Ok(2))
        );
        assert_eq!(l.exact_free(h.index()), Ok(true));
        assert_eq!(
            q.reclaim_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Quota(QError::Stale))
        );
    }

    #[test]
    fn unknown_with_dma_cannot_return_quota_or_reuse_slot() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut page = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let h = page.handle().unwrap();
        l.commit(h, false, |_| Ok(())).unwrap();
        l.retain(h, Reference::Dma, |_| Ok(())).unwrap();
        q.activate_page(&page).unwrap();
        q.mark_page_unknown(&page).unwrap();
        l.quarantine(h).unwrap();
        assert_eq!(
            q.reclaim_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Resource(Error::Busy))
        );
        assert_eq!(
            q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).err(),
            Some(PrepareError::Quota(QError::Busy))
        );
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (1, 1, Ok(1))
        );
        l.release_ref(h, Reference::Dma, |_| Ok(())).unwrap();
        q.reclaim_page(&mut page, &mut pool, &mut l, |_| Ok(()))
            .unwrap();
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (2, 2, Ok(2))
        );
    }

    #[test]
    fn reserved_cancel_requires_real_release_and_cannot_cancel_active() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut page = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let h = page.handle().unwrap();
        assert_eq!(
            q.reclaim_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Quota(QError::Busy))
        );
        assert_eq!(
            q.cancel_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Resource(Error::Busy))
        );
        l.quarantine(h).unwrap();
        q.cancel_page(&mut page, &mut pool, &mut l, |_| Ok(()))
            .unwrap();
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (2, 2, Ok(2))
        );
        let mut active = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        q.activate_page(&active).unwrap();
        assert_eq!(
            q.cancel_page(&mut active, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Quota(QError::Busy))
        );
    }

    #[test]
    fn stale_bound_handle_cannot_release_a_reused_slot() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut old = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let old_handle = old.handle().unwrap();
        l.quarantine(old_handle).unwrap();
        q.cancel_page(&mut old, &mut pool, &mut l, |_| Ok(()))
            .unwrap();
        let mut new = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let new_handle = new.handle().unwrap();
        assert_eq!(old_handle.index(), new_handle.index());
        assert_ne!(old_handle.generation(), new_handle.generation());
        assert_eq!(q.activate_page(&old), Err(QError::Stale));
        assert_eq!(
            q.cancel_page(&mut old, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Quota(QError::Stale))
        );
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (1, 1, Ok(1))
        );
        l.quarantine(new_handle).unwrap();
        q.cancel_page(&mut new, &mut pool, &mut l, |_| Ok(()))
            .unwrap();
    }

    #[test]
    fn equal_inventory_wrong_pool_generation_cannot_reclaim_bound_handle() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut other = ledger(&mut other_rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut page = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        l.quarantine(page.handle().unwrap()).unwrap();
        // Give the foreign registration equal counts and a different pool
        // generation in its independently selected physical ledger.
        let mut other_book = Custody::<2>::new(1).unwrap();
        let mut other_root = other_book
            .register::<4>(&other, Owner::Root, 1, &IDS[..2])
            .unwrap();
        let mut other_pool = other_book
            .register::<4>(&other, Owner::Cpu1, 2, &[])
            .unwrap();
        let batch = other_root.tail(2).unwrap();
        other_book
            .export(&other, 1, &mut other_root, other_pool.identity(), batch)
            .unwrap();
        other_book.import(&other, 1, &mut other_pool).unwrap();
        let other_page = other_pool.reserve(&mut other, ACTOR).unwrap();
        assert_eq!(
            (other_pool.free(), other_pool.owned()),
            (pool.free(), pool.owned())
        );
        assert_eq!(
            q.cancel_page(&mut page, &mut other_pool, &mut other, |_| panic!()),
            Err(PrepareError::Resource(Error::Unauthorized))
        );
        assert!(page.handle().is_some());
        assert_eq!(
            (pool.free(), q.physical_free(), q.group_free(0, 1)),
            (1, 1, Ok(1))
        );
        q.cancel_page(&mut page, &mut pool, &mut l, |_| Ok(()))
            .unwrap();
        other.quarantine(other_page.handle()).unwrap();
        other_pool
            .reclaim(&mut other, &mut Some(other_page), |_| Ok(()))
            .unwrap();
    }

    #[test]
    fn wrong_quota_owner_cannot_consume_bound_page() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut pool = shard(&l);
        let mut q = quota();
        let mut page = q.reserve_page(0, 0, 1, &mut pool, &mut l, ACTOR).unwrap();
        let mut other = LocalQuota::new(2, 1, Resource::Page, 2).unwrap();
        other.bind_group(0, 1, 2).unwrap();
        assert_eq!(other.activate_page(&page), Err(QError::Stale));
        assert_eq!(
            other.cancel_page(&mut page, &mut pool, &mut l, |_| panic!()),
            Err(PrepareError::Quota(QError::Stale))
        );
        assert_eq!(pool.free(), 1);
        assert!(page.handle().is_some());
    }
}

#[test]
fn paired_root_transfer_updates_only_physical_capacity_and_is_replay_safe() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
    q.bind_group(0, 1, 4).unwrap();
    let batch = root.tail(3).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    let imported = q.import_pages(&mut book, &l, 1, &mut cpu).unwrap();
    assert_eq!(q.import_pages(&mut book, &l, 1, &mut cpu), Ok(imported));
    assert_eq!(
        (cpu.free(), q.physical_free(), q.group_free(0, 1)),
        (3, 3, Ok(4))
    );
    let mut page = q.reserve_page(0, 0, 1, &mut cpu, &mut l, ACTOR).unwrap();
    let batch = cpu.tail(2).unwrap();
    let exported = q
        .export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch)
        .unwrap();
    assert_eq!(
        q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch),
        Ok(exported)
    );
    assert_eq!(
        (
            cpu.free(),
            cpu.owned(),
            q.physical_free(),
            q.group_free(0, 1)
        ),
        (0, 1, 0, Ok(3))
    );
    book.import(&l, 2, &mut root).unwrap();
    assert_eq!(
        q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch)
            .unwrap()
            .state(),
        State::Imported
    );
    l.quarantine(page.handle().unwrap()).unwrap();
    q.cancel_page(&mut page, &mut cpu, &mut l, |_| Ok(()))
        .unwrap();
    assert_eq!(
        (cpu.free(), q.physical_free(), q.group_free(0, 1)),
        (1, 1, Ok(4))
    );
}

#[test]
fn paired_unknown_transfer_requires_proof_before_restoring_capacity() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
    q.bind_group(0, 1, 4).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    q.import_pages(&mut book, &l, 1, &mut cpu).unwrap();
    q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch)
        .unwrap();
    book.mark_unknown(2).unwrap();
    assert!(q.cancel_pages(&mut book, &l, 2, &mut cpu).is_err());
    assert!(
        q.reconcile_cancel_pages(&mut book, &l, 2, &mut cpu, || Err(Error::Unknown))
            .is_err()
    );
    assert_eq!(
        (cpu.free(), q.physical_free(), q.group_free(0, 1)),
        (0, 0, Ok(4))
    );
    let cancelled = q
        .reconcile_cancel_pages(&mut book, &l, 2, &mut cpu, || Ok(()))
        .unwrap();
    assert_eq!(cancelled.state(), State::Cancelled);
    assert_eq!(
        q.reconcile_cancel_pages(&mut book, &l, 2, &mut cpu, || panic!()),
        Ok(cancelled)
    );
    assert_eq!(
        (cpu.free(), q.physical_free(), q.group_free(0, 1)),
        (2, 2, Ok(4))
    );
}

#[test]
fn paired_import_rejects_wrong_inventory_without_root_mutation() {
    use cyxia_kernel_core::control_plane::Error as QError;
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    let before = book.generation();
    for (boot, core, resource, physical, error) in [
        (2, 1, Resource::Page, 0, QError::Denied),
        (1, 2, Resource::Page, 0, QError::Denied),
        (1, 1, Resource::Credit, 0, QError::Denied),
        (1, 1, Resource::Page, 1, QError::NotReady),
    ] {
        let mut q = LocalQuota::new(boot, core, resource, physical).unwrap();
        assert_eq!(
            q.import_pages(&mut book, &l, 1, &mut cpu),
            Err(PrepareError::Quota(error))
        );
        assert_eq!(q.physical_free(), physical);
        assert_eq!(book.generation(), before);
        assert_eq!(cpu.free(), 0);
        assert_eq!(book.query(1).unwrap().state(), State::Pending);
    }
}

#[test]
fn paired_cross_shard_transfer_failure_and_retry_preserve_both_inventories() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut cpu2 = book.register::<1>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let mut q1 = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
    let mut q2 = LocalQuota::new(1, 2, Resource::Page, 0).unwrap();
    q1.bind_group(0, 1, 4).unwrap();
    q2.bind_group(0, 1, 1).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    q1.import_pages(&mut book, &l, 1, &mut cpu1).unwrap();
    q1.export_pages(&mut book, &l, 2, &mut cpu1, cpu2.identity(), batch)
        .unwrap();
    let version = book.generation();
    assert_eq!(
        q2.import_pages(&mut book, &l, 2, &mut cpu2),
        Err(PrepareError::Resource(Error::Capacity))
    );
    assert_eq!(
        q1.import_pages(&mut book, &l, 2, &mut cpu1),
        Err(PrepareError::Resource(Error::Unauthorized))
    );
    assert_eq!(book.generation(), version);
    assert_eq!((q1.physical_free(), q2.physical_free()), (0, 0));
    let cancelled = q1.cancel_pages(&mut book, &l, 2, &mut cpu1).unwrap();
    assert_eq!(q1.cancel_pages(&mut book, &l, 2, &mut cpu1), Ok(cancelled));
    assert_eq!((q1.physical_free(), q2.physical_free()), (2, 0));
    let one = cpu1.tail(1).unwrap();
    q1.export_pages(&mut book, &l, 3, &mut cpu1, cpu2.identity(), one)
        .unwrap();
    q2.import_pages(&mut book, &l, 3, &mut cpu2).unwrap();
    assert_eq!((q1.physical_free(), q2.physical_free()), (1, 1));
    assert_eq!((q1.group_free(0, 1), q2.group_free(0, 1)), (Ok(4), Ok(1)));
    assert_eq!(book.owner(one.ids()[0]), Ok(Owner::Cpu2));
}

#[test]
fn paired_transfer_ack_replay_cannot_restore_or_debit_capacity() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<2>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    q.import_pages(&mut book, &l, 1, &mut cpu).unwrap();
    book.ack(1).unwrap();
    assert_eq!(
        q.import_pages(&mut book, &l, 1, &mut cpu),
        Err(PrepareError::Resource(Error::Stale))
    );
    q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch)
        .unwrap();
    q.cancel_pages(&mut book, &l, 2, &mut cpu).unwrap();
    book.ack(2).unwrap();
    assert_eq!(
        q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), batch),
        Err(PrepareError::Resource(Error::Stale))
    );
    assert_eq!(
        q.cancel_pages(&mut book, &l, 2, &mut cpu),
        Err(PrepareError::Resource(Error::Stale))
    );
    assert_eq!((cpu.free(), q.physical_free()), (2, 2));
}

#[test]
fn paired_export_rejects_non_tail_and_conflicting_receipt_without_debit() {
    use cyxia_kernel_core::v0301_candidate::quota::{LocalQuota, PrepareError, Resource};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let other = book.register::<8>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
    let batch = root.tail(4).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    q.import_pages(&mut book, &l, 1, &mut cpu).unwrap();
    assert_eq!(
        q.export_pages(
            &mut book,
            &l,
            2,
            &mut cpu,
            root.identity(),
            Batch::new(&[START]).unwrap()
        ),
        Err(PrepareError::Resource(Error::Conflict))
    );
    assert_eq!((cpu.free(), q.physical_free()), (4, 4));
    let two = cpu.tail(2).unwrap();
    q.export_pages(&mut book, &l, 2, &mut cpu, root.identity(), two)
        .unwrap();
    assert_eq!(
        q.export_pages(&mut book, &l, 2, &mut cpu, other.identity(), two),
        Err(PrepareError::Resource(Error::Conflict))
    );
    assert_eq!((cpu.free(), q.physical_free()), (2, 2));
}

mod registration_binding {
    use super::*;
    use cyxia_kernel_core::{
        control_plane::Error as QError,
        v0301_candidate::{
            page_transfer::FreePool,
            quota::{LocalQuota, PrepareError, Resource},
        },
    };

    fn registered(
        l: &Ledger<'_>,
        generation: u64,
        ids: &[u32],
    ) -> (Custody<4>, FreePool<8>, FreePool<8>) {
        let mut book = Custody::<4>::new(1).unwrap();
        let root = book.register::<8>(l, Owner::Root, 1, ids).unwrap();
        let cpu = book.register::<8>(l, Owner::Cpu1, generation, &[]).unwrap();
        (book, root, cpu)
    }

    #[test]
    fn equal_empty_other_registration_cannot_import_after_export() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let other_ledger = ledger(&mut other_rows);
        let (mut a, mut ar, mut ap) = registered(&l, 1, &IDS[..2]);
        let (mut b, mut br, mut bp) = registered(&other_ledger, 2, &IDS[2..]);
        let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
        let batch = ar.tail(2).unwrap();
        a.export(&l, 1, &mut ar, ap.identity(), batch).unwrap();
        q.import_pages(&mut a, &l, 1, &mut ap).unwrap();
        q.export_pages(&mut a, &l, 2, &mut ap, ar.identity(), batch)
            .unwrap();
        let other = br.tail(2).unwrap();
        b.export(&other_ledger, 1, &mut br, bp.identity(), other)
            .unwrap();
        let version = b.generation();
        assert_eq!(
            q.import_pages(&mut b, &other_ledger, 1, &mut bp),
            Err(PrepareError::Quota(QError::Denied))
        );
        assert_eq!(
            (bp.free(), q.physical_free(), b.generation()),
            (0, 0, version)
        );
        assert_eq!(b.query(1).unwrap().state(), State::Pending);
        q.cancel_pages(&mut a, &l, 2, &mut ap).unwrap();
        assert_eq!(q.physical_free(), 2);
    }

    #[test]
    fn equal_nonempty_other_registration_cannot_reserve_or_export() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut other_ledger = ledger(&mut other_rows);
        let (mut a, mut ar, mut ap) = registered(&l, 1, &IDS[..2]);
        let (mut b, mut br, mut bp) = registered(&other_ledger, 2, &IDS[2..]);
        let batch = ar.tail(2).unwrap();
        a.export(&l, 1, &mut ar, ap.identity(), batch).unwrap();
        let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
        q.bind_group(0, 1, 2).unwrap();
        q.import_pages(&mut a, &l, 1, &mut ap).unwrap();
        let other = br.tail(2).unwrap();
        b.export(&other_ledger, 1, &mut br, bp.identity(), other)
            .unwrap();
        b.import(&other_ledger, 1, &mut bp).unwrap();
        assert_eq!(
            q.reserve_page(0, 0, 1, &mut bp, &mut other_ledger, ACTOR)
                .err(),
            Some(PrepareError::Quota(QError::Denied))
        );
        let version = b.generation();
        assert_eq!(
            q.export_pages(&mut b, &other_ledger, 2, &mut bp, br.identity(), other),
            Err(PrepareError::Quota(QError::Denied))
        );
        assert_eq!(
            (
                bp.free(),
                q.physical_free(),
                q.group_free(0, 1),
                b.generation()
            ),
            (2, 2, Ok(2), version)
        );
        assert_eq!(other_ledger.exact_free(IDS[3]), Ok(true));
        let page = q.reserve_page(0, 0, 1, &mut ap, &mut l, ACTOR).unwrap();
        assert_eq!(page.handle().unwrap().index(), IDS[1]);
    }

    #[test]
    fn failed_initial_import_does_not_pin_registration() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let other_ledger = ledger(&mut other_rows);
        let (mut a, _ar, mut ap) = registered(&l, 1, &IDS[..2]);
        let (mut b, mut br, mut bp) = registered(&other_ledger, 2, &IDS[2..]);
        let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
        assert_eq!(
            q.import_pages(&mut a, &l, 1, &mut ap),
            Err(PrepareError::Resource(Error::Stale))
        );
        let batch = br.tail(2).unwrap();
        b.export(&other_ledger, 1, &mut br, bp.identity(), batch)
            .unwrap();
        q.import_pages(&mut b, &other_ledger, 1, &mut bp).unwrap();
        assert_eq!(q.physical_free(), 2);
    }

    #[test]
    fn wrong_registration_cannot_cancel_unknown_or_invoke_proof() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let l = ledger(&mut rows);
        let other_ledger = ledger(&mut other_rows);
        let (mut a, mut ar, mut ap) = registered(&l, 1, &IDS[..2]);
        let (mut b, mut br, mut bp) = registered(&other_ledger, 2, &IDS[2..]);
        let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
        let batch = ar.tail(2).unwrap();
        a.export(&l, 1, &mut ar, ap.identity(), batch).unwrap();
        q.import_pages(&mut a, &l, 1, &mut ap).unwrap();
        q.export_pages(&mut a, &l, 2, &mut ap, ar.identity(), batch)
            .unwrap();
        let other = br.tail(2).unwrap();
        b.export(&other_ledger, 1, &mut br, bp.identity(), other)
            .unwrap();
        b.import(&other_ledger, 1, &mut bp).unwrap();
        b.export(&other_ledger, 2, &mut bp, br.identity(), other)
            .unwrap();
        assert_eq!(
            q.cancel_pages(&mut b, &other_ledger, 2, &mut bp),
            Err(PrepareError::Quota(QError::Denied))
        );
        b.mark_unknown(2).unwrap();
        assert_eq!(
            q.reconcile_cancel_pages(&mut b, &other_ledger, 2, &mut bp, || panic!(
                "wrong registration reached proof"
            )),
            Err(PrepareError::Quota(QError::Denied))
        );
        assert_eq!(
            (bp.free(), q.physical_free(), b.query(2).unwrap().state()),
            (0, 0, State::Unknown)
        );
    }

    fn paired(l: &Ledger<'_>, generation: u64, ids: &[u32]) -> (LocalQuota, FreePool<8>) {
        let (mut book, mut root, mut pool) = registered(l, generation, ids);
        let batch = root.tail(ids.len()).unwrap();
        book.export(l, 1, &mut root, pool.identity(), batch)
            .unwrap();
        let mut q = LocalQuota::new(1, 1, Resource::Page, 0).unwrap();
        q.bind_group(0, 1, 2).unwrap();
        q.import_pages(&mut book, l, 1, &mut pool).unwrap();
        (q, pool)
    }

    #[test]
    fn foreign_reservation_cannot_activate_equal_slot_in_other_registration() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut other_ledger = ledger(&mut other_rows);
        let (mut a, mut ap) = paired(&l, 1, &IDS[..2]);
        let (mut b, mut bp) = paired(&other_ledger, 2, &IDS[2..]);
        let pa = a.reserve_page(0, 0, 1, &mut ap, &mut l, ACTOR).unwrap();
        let mut pb = b
            .reserve_page(0, 0, 1, &mut bp, &mut other_ledger, ACTOR)
            .unwrap();
        assert_eq!(b.activate_page(&pa), Err(QError::Stale));
        other_ledger.quarantine(pb.handle().unwrap()).unwrap();
        b.cancel_page(&mut pb, &mut bp, &mut other_ledger, |_| Ok(()))
            .unwrap();
        assert_eq!((b.physical_free(), b.group_free(0, 1)), (2, Ok(2)));
        a.activate_page(&pa).unwrap();
    }

    #[test]
    fn foreign_reservation_cannot_mark_other_registration_unknown() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut other_rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let mut other_ledger = ledger(&mut other_rows);
        let (mut a, mut ap) = paired(&l, 1, &IDS[..2]);
        let (mut b, mut bp) = paired(&other_ledger, 2, &IDS[2..]);
        let pa = a.reserve_page(0, 0, 1, &mut ap, &mut l, ACTOR).unwrap();
        let mut pb = b
            .reserve_page(0, 0, 1, &mut bp, &mut other_ledger, ACTOR)
            .unwrap();
        a.activate_page(&pa).unwrap();
        b.activate_page(&pb).unwrap();
        assert_eq!(b.mark_page_unknown(&pa), Err(QError::Stale));
        b.mark_page_unknown(&pb).unwrap();
        other_ledger.quarantine(pb.handle().unwrap()).unwrap();
        b.reclaim_page(&mut pb, &mut bp, &mut other_ledger, |_| Ok(()))
            .unwrap();
        assert_eq!((b.physical_free(), b.group_free(0, 1)), (2, Ok(2)));
    }

    #[test]
    fn unbound_accounting_slot_cannot_consume_foreign_paired_reservation() {
        let mut rows = vec![FrameMeta::ZERO; COUNT];
        let mut l = ledger(&mut rows);
        let (mut a, mut ap) = paired(&l, 1, &IDS[..2]);
        let mut pa = a.reserve_page(0, 0, 1, &mut ap, &mut l, ACTOR).unwrap();
        let h = pa.handle().unwrap();
        l.quarantine(h).unwrap();
        let mut other = LocalQuota::new(1, 1, Resource::Page, 2).unwrap();
        other.bind_group(0, 1, 2).unwrap();
        let raw = other.prepare(0, 0, 1, 1, 1).unwrap();
        assert_eq!(
            other.cancel_page(&mut pa, &mut ap, &mut l, |_| panic!(
                "foreign obligation reached proof"
            )),
            Err(PrepareError::Quota(QError::Stale))
        );
        assert_eq!(other.activate_page(&pa), Err(QError::Stale));
        assert_eq!(
            (a.physical_free(), other.physical_free(), ap.free()),
            (1, 1, 1)
        );
        assert_eq!(pa.handle(), Some(h));
        other.rollback(raw).unwrap();
        a.cancel_page(&mut pa, &mut ap, &mut l, |_| Ok(())).unwrap();
        assert_eq!(
            (a.physical_free(), other.physical_free(), ap.free()),
            (2, 2, 2)
        );
    }
}

// F12 §7.5.3: root versions cover hard quota and delegation facts, not just
// page transfers. A reader of an older root must not validate after either.
#[test]
fn root_version_group_binding_invalidates_snapshot() {
    use cyxia_kernel_core::{control_plane::Error as QError, v0301_candidate::versions};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let _root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let before = book.generation();
    let snapshot = versions::capture(
        1,
        || Ok(book.generation()),
        |_| Ok((cpu.sequence(), cpu.free())),
        |_| Ok(cpu.sequence()),
    )
    .unwrap();
    assert_eq!(book.bind_group_quota(0, 0, 4, 4), Err(QError::Invalid));
    assert_eq!(book.generation(), before);
    book.bind_group_quota(0, 1, 4, 4).unwrap();
    println!("hard quota: root {before} -> {}", book.generation());
    assert_eq!(
        snapshot.revalidate(book.generation(), [cpu.sequence(), 0, 0]),
        Err(QError::Stale)
    );
    assert_eq!(book.generation(), before + 1);
    assert_eq!(book.bind_group_quota(0, 1, 4, 4), Err(QError::Busy));
    assert_eq!(book.generation(), before + 1);
}

#[test]
fn root_version_shard_grant_invalidates_snapshot_once() {
    use cyxia_kernel_core::{
        control_plane::Error as QError,
        v0301_candidate::{quota::GroupDelegation, versions},
    };
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<8>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    book.import(&l, 1, &mut cpu).unwrap();
    book.bind_group_quota(0, 1, 4, 4).unwrap();
    let before = book.generation();
    let sequence = cpu.sequence();
    let snapshot = versions::capture(
        1,
        || Ok(book.generation()),
        |_| Ok((cpu.sequence(), cpu.free())),
        |_| Ok(cpu.sequence()),
    )
    .unwrap();
    let mut grant = GroupDelegation {
        group: 0,
        generation: 1,
        pages: 5,
        credits: 2,
    };
    assert_eq!(
        book.register_shard_quotas(&cpu, 3, &[grant]).err(),
        Some(QError::Exhausted)
    );
    assert_eq!(book.generation(), before);
    grant.pages = 2;
    let (pages, credits) = book.register_shard_quotas(&cpu, 3, &[grant]).unwrap();
    assert_eq!((pages.physical_free(), credits.physical_free()), (2, 2));
    println!("delegation: root {before} -> {}", book.generation());
    assert_eq!(
        snapshot.revalidate(book.generation(), [sequence, 0, 0]),
        Err(QError::Stale)
    );
    assert_eq!(book.generation(), before + 1);
    assert_eq!(cpu.sequence(), sequence);
    assert_eq!(
        book.register_shard_quotas(&cpu, 3, &[grant]).err(),
        Some(QError::Busy)
    );
    assert_eq!(
        book.register_shard_quotas(&cpu2, 3, &[grant]).err(),
        Some(QError::Busy)
    );
    assert_eq!(book.generation(), before + 1);
    assert!(book.register_shard_quotas(&cpu2, 12, &[grant]).is_ok());
    assert_eq!(book.generation(), before + 2);
}

#[test]
fn root_version_unknown_reconcile_ack_and_local_progress() {
    use cyxia_kernel_core::{control_plane::Error as QError, v0301_candidate::versions};
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu = book.register::<8>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let before = book.generation();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    assert_eq!(book.generation(), before + 1);
    book.mark_unknown(1).unwrap();
    book.mark_unknown(1).unwrap();
    assert_eq!(book.generation(), before + 2);
    let src = root.sequence();
    assert_eq!(book.ack(1), Err(Error::Busy));
    assert_eq!(
        book.reconcile_cancel(&l, 1, &mut root, || Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(
        (book.generation(), root.sequence(), root.free()),
        (before + 2, src, 2)
    );
    let cancelled = book.reconcile_cancel(&l, 1, &mut root, || Ok(())).unwrap();
    assert_eq!(
        book.reconcile_cancel(&l, 1, &mut root, || panic!()),
        Ok(cancelled)
    );
    assert_eq!(
        (book.generation(), root.sequence(), root.free()),
        (before + 3, src + 1, 4)
    );
    book.ack(1).unwrap();
    assert_eq!(book.ack(1), Err(Error::Stale));
    assert_eq!(book.generation(), before + 4);
    book.export(&l, 2, &mut root, cpu.identity(), batch)
        .unwrap();
    book.import(&l, 2, &mut cpu).unwrap();
    let current = book.generation();
    let snapshot = versions::capture(
        1,
        || Ok(book.generation()),
        |_| Ok((cpu.sequence(), cpu.free())),
        |_| Ok(cpu.sequence()),
    )
    .unwrap();
    let mut page = Some(cpu.reserve(&mut l, ACTOR).unwrap());
    assert_eq!(book.generation(), current);
    assert_eq!(
        snapshot.revalidate(current, [cpu.sequence(), 0, 0]),
        Err(QError::Stale)
    );
    l.quarantine(page.as_ref().unwrap().handle()).unwrap();
    let seq = cpu.sequence();
    assert_eq!(
        cpu.reclaim(&mut l, &mut page, |_| Err(Error::Unknown)),
        Err(Error::Unknown)
    );
    assert_eq!(
        (book.generation(), cpu.sequence(), cpu.free()),
        (current, seq, 1)
    );
    cpu.reclaim(&mut l, &mut page, |_| Ok(())).unwrap();
    assert_eq!(
        (book.generation(), cpu.sequence(), cpu.free()),
        (current, seq + 1, 2)
    );
}
