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
    let ledger = ledger(&mut rows);
    let mut a = Custody::<4>::new(1).unwrap();
    let mut b = Custody::<4>::new(2).unwrap();
    let mut root = a.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
    let other = b.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    assert_eq!(
        a.export(&ledger, 1, &mut root, other.identity(), batch),
        Err(Error::Stale)
    );
    assert_eq!(root.free(), 4);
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
    // Token generations must match the first successful reservation in the reference ledger.
    assert_eq!(token, clean.prepare(0, 0, 1, 1, 1).unwrap());
    assert_eq!(page.handle().index(), IDS[3]);
    assert_eq!((quota.physical_free(), quota.group_free(0, 1)), (0, Ok(0)));
}
