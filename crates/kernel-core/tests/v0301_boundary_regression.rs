#![cfg(feature = "v0301-candidate")]

//! Adversarial host regressions for existing candidate contracts. These are
//! not native lock, physical device, publication, or formal acceptance proofs.
use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    control_plane::Error,
    frame_meta_v0199::{
        COUNT, FrameMeta, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES, Reference,
        TABLE_BYTES,
    },
    security::Error as SecurityError,
    v0301_candidate::{
        batch, budget, locks,
        page_transfer::{Custody, State},
        pages, quota, versions,
    },
};

#[test]
fn credit_slot_replay_cannot_reset_live_group_or_release_other_resource() {
    use quota::{LocalQuota, Resource};
    let mut credit = LocalQuota::new(9, 2, Resource::Credit, 4).unwrap();
    let mut page = LocalQuota::new(9, 2, Resource::Page, 4).unwrap();
    credit.bind_group(3, 5, 4).unwrap();
    page.bind_group(3, 5, 4).unwrap();
    // Ordinary credit slots are individual physical obligations; retain the
    // original two-credit charge using two distinct slots.
    let c = credit.prepare(1, 3, 5, 1, 1).unwrap();
    let c2 = credit.prepare(2, 3, 5, 1, 1).unwrap();
    let p = page.prepare(1, 3, 5, 2, 2).unwrap();
    credit.activate(c).unwrap();
    credit.activate(c2).unwrap();
    credit.bind_group(3, 5, 4).unwrap();
    assert_eq!(credit.bind_group(3, 6, 4), Err(Error::Busy));
    assert_eq!(credit.bind_group(3, 5, 8), Err(Error::Busy));
    assert_eq!(credit.group_free(3, 5), Ok(2));
    assert_eq!(credit.rollback(p), Err(Error::Stale));
    assert_eq!(credit.prepare(2, 3, 5, 0, 1), Err(Error::Invalid));
    credit.mark_unknown(c).unwrap();
    credit.mark_unknown(c2).unwrap();
    assert_eq!(credit.physical_free(), 2);
    credit.complete_after_proof(c, || Ok(())).unwrap();
    assert_eq!(
        (credit.physical_free(), credit.group_free(3, 5)),
        (3, Ok(3))
    );
    credit.complete_after_proof(c2, || Ok(())).unwrap();
    assert_eq!(
        (credit.physical_free(), credit.group_free(3, 5)),
        (4, Ok(4))
    );
    assert_eq!(page.physical_free(), 2);
    page.rollback(p).unwrap();
}

#[test]
fn physical_exhaustion_does_not_debit_another_groups_allowance() {
    use quota::{LocalQuota, Resource};
    let mut q = LocalQuota::new(1, 1, Resource::Page, 4).unwrap();
    q.bind_group(0, 1, 4).unwrap();
    q.bind_group(1, 2, 4).unwrap();
    let a = q.prepare(0, 0, 1, 4, 4).unwrap();
    assert_eq!(q.prepare(1, 1, 2, 1, 1), Err(Error::Exhausted));
    assert_eq!(q.group_free(1, 2), Ok(4));
    let b = q.prepare(1, 1, 2, 0, 1).unwrap();
    q.rollback(a).unwrap();
    assert_eq!(q.physical_free(), 4);
    assert_eq!(q.group_free(1, 2), Ok(3));
    q.rollback(b).unwrap();
    assert_eq!(q.group_free(1, 2), Ok(4));
}

#[test]
fn publication_capture_aborts_on_owner_error_without_second_attempt() {
    use core::cell::Cell;
    let reads = Cell::new(0);
    let r = versions::capture(
        0b011,
        || {
            reads.set(reads.get() + 1);
            Ok(7)
        },
        |i| {
            if i == 0 {
                Ok((2, 11u8))
            } else {
                Err(Error::NotReady)
            }
        },
        |_| panic!("partial capture reached revalidation"),
    );
    assert_eq!(r.err(), Some(Error::NotReady));
    assert_eq!(reads.get(), 1);
}

#[test]
fn publication_root_change_invalidates_even_an_empty_shard_dependency_set() {
    use core::cell::Cell;
    let version = Cell::new(1u64);
    let r = versions::capture(
        0,
        || {
            let n = version.get();
            version.set(n + 1);
            Ok(n)
        },
        |_| -> Result<(u64, u8), Error> { panic!("unrelated shard copied") },
        |_| panic!("unrelated shard checked"),
    );
    assert_eq!(r.err(), Some(Error::Stale));
    assert_eq!(version.get(), 5);
}

#[test]
fn lock_set_rejects_aliases_for_singleton_authorities() {
    use locks::{Class, Key, LockSet};
    for class in [Class::Root, Class::Policy] {
        assert_eq!(
            LockSet::preflight(&[Key { class, id: 1 }], 0, 0).err(),
            Some(Error::Invalid)
        );
    }
    let family = Key {
        class: Class::Family,
        id: 1,
    };
    let shard = Key {
        class: Class::Shard(2),
        id: 1,
    };
    let root = Key {
        class: Class::Root,
        id: 0,
    };
    let set = LockSet::preflight(&[shard, family, root, shard], 0, 0).unwrap();
    assert_eq!(set.keys(), &[family, root, shard]);
}

#[test]
fn budget_checks_cumulative_charges_without_borrowing_other_rows() {
    use budget::{Kind, check_charges};
    assert_eq!(check_charges(&[(Kind::SubjectQuota, 16 * 1024); 2]), Ok(()));
    assert_eq!(
        check_charges(&[(Kind::SubjectQuota, 16 * 1024); 3]),
        Err(Error::Exhausted)
    );
    assert_eq!(
        check_charges(&[(Kind::Audit, 32 * 1024), (Kind::VersionMeter, 32 * 1024)]),
        Ok(())
    );
}

#[test]
fn file_batch_cannot_skip_stage_boundary_or_exceed_four_requests() {
    let homes = [4118, 4119, 4120, 4121, 4122];
    let mut ready: [batch::Ready<'_>; 5] = core::array::from_fn(|i| batch::Ready {
        sequence: i as u64 + 1,
        stage: batch::Stage::Bound,
        view: 1,
        protection: 1,
        isolation: false,
        homes: &homes[i..i + 1],
    });
    assert_eq!(batch::select(&ready, 4096).unwrap().count(), 4);
    ready[1].stage = batch::Stage::Terminal;
    let plan = batch::select(&ready, 4096).unwrap();
    assert_eq!(plan.count(), 1);
    assert_eq!(plan.homes(), &homes[..1]);
}

#[test]
fn pending_transfer_and_live_dma_reference_remain_charged_until_proof() {
    let region = |start, len, kind| MemoryRegion {
        start: PhysAddr(start),
        len,
        kind,
    };
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ledger = Ledger::initialize(
        &mut rows,
        region(0, RAM_BYTES, RegionKind::Ram),
        [
            region(0, 64 * 1024 * 1024, RegionKind::Reserved),
            region(64 * 1024 * 1024, TABLE_BYTES as u64, RegionKind::Reserved),
            region(74 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
            region(82 * 1024 * 1024, POOL_BYTES, RegionKind::Reserved),
        ],
        &[],
    )
    .unwrap();
    let id = (90 * 1024 * 1024 / PAGE) as u32;
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book
        .register::<2>(&ledger, pages::Owner::Root, 1, &[id])
        .unwrap();
    let mut cpu = book
        .register::<2>(&ledger, pages::Owner::Cpu1, 1, &[])
        .unwrap();
    let batch = root.tail(1).unwrap();
    book.export(&ledger, 1, &mut root, cpu.identity(), batch)
        .unwrap();
    assert_eq!(root.owned() + cpu.owned(), 0);
    assert_eq!(book.query(1).unwrap().state(), State::Pending);
    book.import(&ledger, 1, &mut cpu).unwrap();
    let mut p = Some(
        cpu.reserve(
            &mut ledger,
            FrameOwner {
                slot: 1,
                generation: 1,
            },
        )
        .unwrap(),
    );
    let h = p.as_ref().unwrap().handle();
    ledger.commit(h, false, |_| Ok(())).unwrap();
    ledger.retain(h, Reference::Dma, |_| Ok(())).unwrap();
    ledger.quarantine(h).unwrap();
    assert_eq!(
        cpu.reclaim(&mut ledger, &mut p, |_| panic!("proof before DMA drain")),
        Err(SecurityError::Busy)
    );
    assert_eq!((cpu.free(), cpu.owned()), (0, 1));
    ledger.release_ref(h, Reference::Dma, |_| Ok(())).unwrap();
    assert_eq!(
        cpu.reclaim(&mut ledger, &mut p, |_| Err(SecurityError::Unknown)),
        Err(SecurityError::Unknown)
    );
    assert_eq!((cpu.free(), cpu.owned()), (0, 1));
    cpu.reclaim(&mut ledger, &mut p, |_| Ok(())).unwrap();
    assert_eq!((cpu.free(), cpu.owned()), (1, 1));
    assert!(p.is_none());
    assert_eq!(ledger.exact_free(id), Ok(true));
    assert_eq!(book.owner(id), Ok(pages::Owner::Cpu1));
}
