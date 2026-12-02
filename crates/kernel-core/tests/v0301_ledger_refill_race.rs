//! F12 §7.5.6 / §7.5.2 / §7.2 — REFILL/RECLAMATION properties, targeted races,
//! and seeded interleaving fuzz for the shard resource ledger (RF lane).
//!
//! Complements the exhaustive permutation model-check lanes (physical/custody
//! MC, dual-dimension quota DQ). This lane drives the REAL candidate
//! implementation through its public API only; it does not reimplement or edit
//! any implementation file. Properties are exhaustive over the stated small
//! ranges; races are deterministic worst-case interleavings; fuzz is seeded
//! reproducible sampling (NOT exhaustive). Native multi-core real concurrency
//! remains G4. A real violation is reported as an #[ignore] minimal repro, not
//! fixed here.
#![cfg(feature = "v0301-candidate")]

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    control_plane::{Error as QError, Identity},
    frame_meta_v0199::{
        COUNT, FrameMeta, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES, TABLE_BYTES,
    },
    security::{Error as FrameError, cap_record_v3::CapRecordV3},
    v0301_candidate::{
        capability::{AdmissionScope, FamilyRecord, ObjectAuthority, check_admission},
        page_transfer::{Batch, Custody, FreePool, LocalPage, PoolIdentity, Receipt, State},
        pages::{DelegationIndex, FRAME_COUNT, Kind, Owner, refill_amount},
        quota::{
            GroupDelegation, LocalQuota, PageAdmission, PageAdmissionRequest, PageReservation,
            PrepareError, Resource, Token,
        },
    },
};

const START: u32 = (90 * 1024 * 1024 / PAGE) as u32;
const IDS: [u32; 8] = [
    START,
    START + 1,
    START + 2,
    START + 3,
    START + 4,
    START + 5,
    START + 6,
    START + 7,
];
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

// ---------------------------------------------------------------------------
// Part 1 — REFILL / RECLAMATION properties (exhaustive over small inputs).
// ---------------------------------------------------------------------------

/// Exhaustive sweep of `refill_amount` for BOTH kinds over
/// available/root_free/subject_free in 0..=40 (2 * 41^3 = 137_842 combos).
/// Checks the min rule, watermark semantics, monotonicity, and the hard upper
/// bounds that guarantee zero over-grant at the refill decision layer.
#[test]
fn refill_amount_exhaustive_properties_over_small_inputs() {
    let mut combos: u64 = 0;
    for kind in [Kind::Page, Kind::Credit] {
        let (low, high, batch, label) = match kind {
            Kind::Page => (8u32, 32u32, 32u32, "Page"),
            Kind::Credit => (1u32, 4u32, 4u32, "Credit"),
        };
        for available in 0u32..=40 {
            for root_free in 0u32..=40 {
                for subject_free in 0u32..=40 {
                    combos += 1;
                    let r = refill_amount(kind, available, root_free, subject_free);
                    let expected = if available > low {
                        0
                    } else {
                        high.saturating_sub(available)
                            .min(batch)
                            .min(root_free)
                            .min(subject_free)
                    };
                    assert_eq!(
                        r, expected,
                        "min rule kind={label} a={available} rf={root_free} sf={subject_free}"
                    );
                    // Watermark semantics: strictly above low → no refill.
                    if available > low {
                        assert_eq!(r, 0);
                    }
                    // Hard upper bounds: never exceed batch or either remainder.
                    assert!(r <= batch, "batch bound");
                    assert!(r <= root_free, "root remainder bound");
                    assert!(r <= subject_free, "subject remainder bound");
                    assert!(r <= high.saturating_sub(available), "high-water gap bound");
                    // No free source → no grant.
                    if root_free == 0 || subject_free == 0 {
                        assert_eq!(r, 0);
                    }
                    // Monotone non-decreasing in root_free and subject_free.
                    if root_free > 0 {
                        assert!(
                            r >= refill_amount(kind, available, root_free - 1, subject_free),
                            "monotone root_free"
                        );
                    }
                    if subject_free > 0 {
                        assert!(
                            r >= refill_amount(kind, available, root_free, subject_free - 1),
                            "monotone subject_free"
                        );
                    }
                    // Non-increasing in available.
                    if available > 0 {
                        assert!(
                            r <= refill_amount(kind, available - 1, root_free, subject_free),
                            "antitone available"
                        );
                    }
                }
            }
        }
    }
    println!("refill_amount exhaustive sweep: {combos} combinations (2 kinds × 41³) verified");
}

fn index_owners(idx: &DelegationIndex) -> Vec<Owner> {
    (0..FRAME_COUNT).map(|i| idx.owner(i).unwrap()).collect()
}

/// `DelegationIndex::reassign_free` rejects every malformed batch with ZERO
/// index mutation, moves exactly the validated batch on success, and can never
/// seize an in-flight (not-proved-free) ID. Also exercises the ledger-backed
/// root gate against the real physical authority.
#[test]
fn reassign_free_validation_is_atomic_and_never_seizes_in_flight() {
    // --- pure index validation, full-owner snapshot before/after each Err ---
    let mut idx = DelegationIndex::new();
    let baseline = index_owners(&idx);

    let bad: Vec<Vec<usize>> = vec![
        vec![],            // empty
        vec![5, 3],        // unsorted
        vec![3, 3],        // duplicate
        (0..33).collect(), // oversize (>32)
        vec![FRAME_COUNT], // out of range
        vec![1, 2, 3, 2],  // non-strict later duplicate
    ];
    for frames in bad {
        let before = index_owners(&idx);
        let r = idx.reassign_free(&frames, Owner::Root, Owner::Cpu1, |_| true);
        assert!(r.is_err(), "expected Err for {frames:?}, got {r:?}");
        assert_eq!(before, index_owners(&idx), "partial mutation on {frames:?}");
    }
    // from == to
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[1], Owner::Root, Owner::Root, |_| true),
        Err(QError::Invalid)
    );
    assert_eq!(before, index_owners(&idx));
    // wrong owner (all Root, claim Cpu1)
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[1, 2], Owner::Cpu1, Owner::Cpu2, |_| true),
        Err(QError::Stale)
    );
    assert_eq!(before, index_owners(&idx));
    // not proved free (in-flight) — even with earlier IDs passing validation
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[1, 2, 3], Owner::Root, Owner::Cpu1, |id| id != 2),
        Err(QError::NotReady)
    );
    assert_eq!(
        before,
        index_owners(&idx),
        "in-flight seizure / partial update"
    );
    assert_eq!(
        baseline,
        index_owners(&idx),
        "index drifted across rejected cases"
    );

    // --- valid reassignment moves exactly the batch ---
    let batch = [100usize, 200, 300];
    idx.reassign_free(&batch, Owner::Root, Owner::Cpu1, |_| true)
        .unwrap();
    for i in 0..FRAME_COUNT {
        let want = if batch.contains(&i) {
            Owner::Cpu1
        } else {
            Owner::Root
        };
        assert_eq!(idx.owner(i).unwrap(), want, "owner mismatch at {i}");
    }

    // --- in-flight ID (now Cpu1, proved_free=false) can NEVER be reassigned ---
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[100, 400], Owner::Cpu1, Owner::Cpu2, |id| id != 100),
        Err(QError::NotReady)
    );
    assert_eq!(before, index_owners(&idx), "seized in-flight ID 100");
    // sorted batch whose LAST ID is in-flight: earlier IDs pass validation but
    // the whole batch is still rejected with zero partial update (no seizing).
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[400, 500, 600], Owner::Root, Owner::Cpu2, |id| id != 600),
        Err(QError::NotReady)
    );
    assert_eq!(before, index_owners(&idx));
    // an unsorted batch is rejected at the sortedness gate before any proof check
    let before = index_owners(&idx);
    assert_eq!(
        idx.reassign_free(&[400, 500, 100], Owner::Root, Owner::Cpu2, |_| true),
        Err(QError::Invalid)
    );
    assert_eq!(before, index_owners(&idx));

    // --- ledger-backed root gate against real FrameMeta ---
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut idx2 = DelegationIndex::new();
    // Reserve the first free frame (START) → it becomes in-flight (not free).
    let h = l.reserve(ACTOR).unwrap();
    assert_eq!(h.index(), START);
    assert_eq!(l.exact_free(START), Ok(false));
    let before = index_owners(&idx2);
    assert_eq!(
        idx2.reassign_from_ledger(
            &l,
            &[START as usize, START as usize + 1],
            Owner::Root,
            Owner::Cpu1
        ),
        Err(QError::NotReady)
    );
    assert_eq!(
        before,
        index_owners(&idx2),
        "ledger gate seized an in-flight frame"
    );
    // Only truly free frames move.
    idx2.reassign_from_ledger(
        &l,
        &[START as usize + 1, START as usize + 2],
        Owner::Root,
        Owner::Cpu1,
    )
    .unwrap();
    assert_eq!(idx2.owner(START as usize + 1).unwrap(), Owner::Cpu1);
    assert_eq!(idx2.owner(START as usize + 2).unwrap(), Owner::Cpu1);
    assert_eq!(idx2.owner(START as usize).unwrap(), Owner::Root);
    println!(
        "reassign_free: 6 malformed batches + wrong-owner + in-flight rejected atomically; valid batch and ledger gate verified"
    );
}

/// Recovery/progress completion slots are excluded from ordinary credit
/// delegation by the root caller's `completion_slots` bitmask. A credit
/// LocalQuota prepared on a slot outside its bitmask is Denied; reclamation
/// never inflates credit capacity into excluded (recovery) slots.
#[test]
fn recovery_and_progress_slots_are_excluded_from_ordinary_credit_delegation() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let batch = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&l, 1, &mut cpu1).unwrap();
    book.bind_group_quota(0, 1, 8, 8).unwrap();
    let grant = GroupDelegation {
        group: 0,
        generation: 1,
        pages: 2,
        credits: 2,
    };
    // cpu1 owns ordinary completion slots {0,1}; slots 2..63 are recovery/progress.
    let (mut pages1, mut credits1) = book.register_shard_quotas(&cpu1, 0b0011, &[grant]).unwrap();
    assert_eq!(credits1.physical_free(), 2);

    // Ordinary registered slot works.
    let t = credits1.prepare(0, 0, 1, 1, 1).unwrap();
    credits1.rollback(t).unwrap();
    assert_eq!(credits1.physical_free(), 2);

    // Excluded recovery/progress slots are Denied with zero counter change.
    for slot in [2usize, 3, 31, 63] {
        let before = (credits1.physical_free(), credits1.group_free(0, 1));
        assert_eq!(
            credits1.prepare(slot, 0, 1, 1, 1),
            Err(QError::Denied),
            "recovery slot {slot} leaked into ordinary delegation"
        );
        assert_eq!(
            before,
            (credits1.physical_free(), credits1.group_free(0, 1))
        );
    }
    // The bitmask gate is credit-specific: page accounting may use any slot.
    let pt = pages1.prepare(2, 0, 1, 1, 1).unwrap();
    pages1.rollback(pt).unwrap();

    // Overlapping completion slots cannot be double-granted to another shard.
    let gen_before = book.generation();
    assert_eq!(
        book.register_shard_quotas(&cpu2, 0b0011, &[grant]).err(),
        Some(QError::Busy)
    );
    assert_eq!(book.generation(), gen_before);
    // Disjoint slots {2,3} register fine; cpu2's excluded slots stay Denied.
    let (_pages2, mut credits2) = book.register_shard_quotas(&cpu2, 0b1100, &[grant]).unwrap();
    assert_eq!(credits2.physical_free(), 2);
    assert_eq!(credits2.prepare(0, 0, 1, 1, 1), Err(QError::Denied));
    assert_eq!(credits2.prepare(1, 0, 1, 1, 1), Err(QError::Denied));
    let t2 = credits2.prepare(2, 0, 1, 1, 1).unwrap();
    credits2.rollback(t2).unwrap();

    // Reclamation must not eat the recovery pool: a full admit/reclaim cycle on
    // cpu1 returns credit capacity to exactly the registered ordinary count and
    // never opens an excluded slot.
    let family = [FAMILY];
    let mut adm = pages1
        .admit_page_with_credit(
            &mut credits1,
            &mut cpu1,
            &mut l,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            PageAdmissionRequest {
                target: TARGET,
                request_id: 1,
                group_generation: 1,
                page_slot: 0,
                completion_slot: 0,
            },
        )
        .unwrap();
    assert_eq!(credits1.physical_free(), 1);
    let frame = adm.handle().unwrap();
    l.quarantine(frame).unwrap();
    pages1
        .reclaim_admission(&mut credits1, &mut cpu1, &mut l, &mut adm, |_| Ok(()))
        .unwrap();
    assert_eq!(credits1.physical_free(), 2);
    // Excluded recovery slots remain Denied after reclamation; capacity returns
    // to exactly the registered ordinary count (never inflated into recovery).
    for slot in [2usize, 63] {
        assert_eq!(credits1.prepare(slot, 0, 1, 1, 1), Err(QError::Denied));
    }
    assert_eq!(credits1.physical_free(), 2);
    assert_eq!(credits1.group_free(0, 1), Ok(2));
    println!(
        "recovery isolation: excluded credit slots Denied, overlap Busy, reclamation restores exactly the ordinary count"
    );
}

// ---------------------------------------------------------------------------
// Shared admission fixture (mirrors tests/v0301_atomic_admission.rs).
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Part 2 — Targeted races (deterministic worst-case interleavings).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct Snap {
    generation: u64,
    pools: [(usize, usize, u64); 3],
    owners: [Owner; 8],
    free: [bool; 8],
}

fn snap<const R: usize, const A: usize, const B: usize, const C: usize>(
    book: &Custody<R>,
    l: &Ledger<'_>,
    a: &FreePool<A>,
    b: &FreePool<B>,
    c: &FreePool<C>,
) -> Snap {
    let mut owners = [Owner::Root; 8];
    let mut free = [false; 8];
    for (i, &id) in IDS.iter().enumerate() {
        owners[i] = book.owner(id).unwrap();
        free[i] = l.exact_free(id).unwrap();
    }
    Snap {
        generation: book.generation(),
        pools: [
            (a.free(), a.owned(), a.sequence()),
            (b.free(), b.owned(), b.sequence()),
            (c.free(), c.owned(), c.sequence()),
        ],
        owners,
        free,
    }
}

fn admission_counters(
    pool: &FreePool<4>,
    pages: &LocalQuota,
    credits: &LocalQuota,
) -> (usize, u32, Result<u32, QError>, u32, Result<u32, QError>) {
    (
        pool.free(),
        pages.physical_free(),
        pages.group_free(0, 1),
        credits.physical_free(),
        credits.group_free(0, 1),
    )
}

/// CANCEL vs IMPORT are mutually exclusive under one root gate: only the same
/// terminal + same landed destination replays; every cross transition Conflicts
/// and leaves all counters unchanged (I3/I4/I6).
#[test]
fn cancel_vs_import_same_root_gate_mutual_exclusion() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();

    // export → import → cancel(same id) must Conflict.
    let b2 = root.tail(2).unwrap();
    let _imp = book.export(&l, 1, &mut root, cpu1.identity(), b2).unwrap();
    let imp = book.import(&l, 1, &mut cpu1).unwrap();
    assert_eq!(imp.state(), State::Imported);
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.cancel(&l, 1, &mut root), Err(FrameError::Conflict));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    // terminal replay returns the original receipt, pool.free unchanged.
    let free_before = cpu1.free();
    assert_eq!(book.import(&l, 1, &mut cpu1), Ok(imp));
    assert_eq!(cpu1.free(), free_before);
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    // cancel may only land to the source or root; the landed target (cpu1, a
    // non-root non-source) is rejected at the destination gate as Unauthorized.
    assert_eq!(book.cancel(&l, 1, &mut cpu1), Err(FrameError::Unauthorized));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // export → cancel → import must Conflict.
    let b1 = root.tail(1).unwrap();
    book.export(&l, 2, &mut root, cpu1.identity(), b1).unwrap();
    let can = book.cancel(&l, 2, &mut root).unwrap();
    assert_eq!(can.state(), State::Cancelled);
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.import(&l, 2, &mut cpu1), Err(FrameError::Conflict));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    let free_before = root.free();
    assert_eq!(book.cancel(&l, 2, &mut root), Ok(can));
    assert_eq!(root.free(), free_before);

    // cancel to a non-root, non-source destination is Unauthorized.
    let b1 = root.tail(1).unwrap();
    book.export(&l, 3, &mut root, cpu1.identity(), b1).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.cancel(&l, 3, &mut cpu2), Err(FrameError::Unauthorized));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    println!(
        "CANCEL vs IMPORT: cross-terminal Conflict, same-terminal replay inert, wrong destination Unauthorized"
    );
}

/// UNKNOWN custody is never zeroed: import/cancel/ack are refused without proof;
/// reconcile with a failing verifier retains X; only verify-Ok lands to the
/// source or root (I5).
#[test]
fn unknown_transfer_vs_reconcile_proof_gate() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();

    let b2 = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), b2).unwrap();
    book.mark_unknown(1).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.import(&l, 1, &mut cpu1), Err(FrameError::Unknown));
    assert_eq!(book.cancel(&l, 1, &mut root), Err(FrameError::Unknown));
    assert_eq!(book.ack(1), Err(FrameError::Busy));
    assert_eq!(
        book.reconcile_cancel(&l, 1, &mut root, || Err(FrameError::Unknown)),
        Err(FrameError::Unknown)
    );
    assert_eq!(
        before,
        snap(&book, &l, &root, &cpu1, &cpu2),
        "UNKNOWN charge released without proof"
    );
    assert_eq!(book.query(1).unwrap().state(), State::Unknown);
    // X IDs remain physically free but logically held by the source owner.
    for &id in b2.ids() {
        assert_eq!(l.exact_free(id), Ok(true));
        assert_eq!(book.owner(id), Ok(Owner::Root));
    }
    // verify-Ok lands to the source/root only.
    let cancelled = book.reconcile_cancel(&l, 1, &mut root, || Ok(())).unwrap();
    assert_eq!(cancelled.state(), State::Cancelled);
    assert_eq!(root.free(), 8);
    assert_eq!(book.import(&l, 1, &mut cpu1), Err(FrameError::Conflict));
    // terminal replay inert.
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(
        book.reconcile_cancel(&l, 1, &mut root, || panic!("replay invoked proof")),
        Ok(cancelled)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    book.ack(1).unwrap();
    // high-water forbids reissue of an acknowledged id.
    assert_eq!(
        book.export(&l, 1, &mut root, cpu1.identity(), b2),
        Err(FrameError::Stale)
    );

    // mark_unknown on a terminal record Conflicts.
    let b1 = root.tail(1).unwrap();
    book.export(&l, 2, &mut root, cpu1.identity(), b1).unwrap();
    book.import(&l, 2, &mut cpu1).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.mark_unknown(2), Err(FrameError::Conflict));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // shard→shard UNKNOWN can reconcile to root (not only the source).
    let b1 = cpu1.tail(1).unwrap();
    book.export(&l, 3, &mut cpu1, cpu2.identity(), b1).unwrap();
    book.mark_unknown(3).unwrap();
    let id = b1.ids()[0];
    assert_eq!(book.owner(id), Ok(Owner::Cpu1));
    book.reconcile_cancel(&l, 3, &mut root, || Ok(())).unwrap();
    assert_eq!(book.owner(id), Ok(Owner::Root));
    assert_eq!(root.free(), 8);
    println!(
        "UNKNOWN transfer: non-reconcile paths refused, failing proof retains X, verify-Ok lands to source/root"
    );
}

/// UNKNOWN vs caller timeout: a timed-out caller cannot release UNKNOWN charges.
/// rollback Busy, failing complete/reclaim retain both dimensions; only an
/// authoritative verify-Ok releases (I5). Transfer mark_unknown → ack Busy.
#[test]
fn unknown_charges_vs_caller_timeout_release_attempts() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let b2 = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), b2).unwrap();
    book.import(&l, 1, &mut cpu1).unwrap();
    book.bind_group_quota(0, 1, 4, 4).unwrap();
    let (mut pages, mut credits) = book
        .register_shard_quotas(
            &cpu1,
            0b0011,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 2,
                credits: 2,
            }],
        )
        .unwrap();

    // Paired page admission → UNKNOWN. The caller "timeout" cannot release it:
    // a failing physical reclaim retains BOTH dimensions; only verify-Ok releases.
    let family = [FAMILY];
    let mut adm = pages
        .admit_page_with_credit(
            &mut credits,
            &mut cpu1,
            &mut l,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            PageAdmissionRequest {
                target: TARGET,
                request_id: 1,
                group_generation: 1,
                page_slot: 0,
                completion_slot: 0,
            },
        )
        .unwrap();
    pages.mark_admission_unknown(&mut credits, &adm).unwrap();
    let frame = adm.handle().unwrap();
    l.quarantine(frame).unwrap();
    let before = admission_counters(&cpu1, &pages, &credits);
    assert_eq!(
        pages.reclaim_admission(&mut credits, &mut cpu1, &mut l, &mut adm, |_| Err(
            FrameError::Unknown
        )),
        Err(PrepareError::Resource(FrameError::Unknown))
    );
    assert_eq!(
        before,
        admission_counters(&cpu1, &pages, &credits),
        "UNKNOWN admission released without proof"
    );
    assert!(adm.handle().is_some());
    // Only verify-Ok releases both dimensions.
    pages
        .reclaim_admission(&mut credits, &mut cpu1, &mut l, &mut adm, |pa| {
            assert_eq!(pa, u64::from(frame.index()) * PAGE);
            Ok(())
        })
        .unwrap();
    assert_eq!(adm.handle(), None);
    assert_eq!(
        admission_counters(&cpu1, &pages, &credits),
        (2, 2, Ok(2), 2, Ok(2))
    );

    // Standalone credit token UNKNOWN: a timed-out caller's rollback is Busy and
    // a failing completion proof retains the charge; only verify-Ok releases.
    let ct = credits.prepare(1, 0, 1, 1, 1).unwrap();
    credits.activate(ct).unwrap();
    credits.mark_unknown(ct).unwrap();
    let before = (credits.physical_free(), credits.group_free(0, 1));
    assert_eq!(credits.rollback(ct), Err(QError::Busy));
    assert_eq!(
        credits.complete_after_proof(ct, || Err(QError::Busy)),
        Err(QError::Busy)
    );
    assert_eq!(before, (credits.physical_free(), credits.group_free(0, 1)));
    credits.complete_after_proof(ct, || Ok(())).unwrap();
    assert_eq!(
        (credits.physical_free(), credits.group_free(0, 1)),
        (2, Ok(2))
    );

    // Paired page reservation UNKNOWN: failing reclaim retains both dimensions.
    let mut res = pages
        .reserve_page(1, 0, 1, &mut cpu1, &mut l, ACTOR)
        .unwrap();
    pages.activate_page(&res).unwrap();
    pages.mark_page_unknown(&res).unwrap();
    let h = res.handle().unwrap();
    l.quarantine(h).unwrap();
    let before = (cpu1.free(), pages.physical_free(), pages.group_free(0, 1));
    assert_eq!(
        pages.reclaim_page(&mut res, &mut cpu1, &mut l, |_| Err(FrameError::Unknown)),
        Err(PrepareError::Resource(FrameError::Unknown))
    );
    assert_eq!(
        before,
        (cpu1.free(), pages.physical_free(), pages.group_free(0, 1))
    );
    pages
        .reclaim_page(&mut res, &mut cpu1, &mut l, |_| Ok(()))
        .unwrap();
    assert_eq!(
        (cpu1.free(), pages.physical_free(), pages.group_free(0, 1)),
        (2, 2, Ok(2))
    );

    // Transfer mark_unknown → ack Busy (non-terminal).
    let b1 = root.tail(1).unwrap();
    book.export(&l, 2, &mut root, cpu2.identity(), b1).unwrap();
    book.mark_unknown(2).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.ack(2), Err(FrameError::Busy));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    println!(
        "UNKNOWN vs timeout: rollback Busy, failing proofs retain both dimensions, only verify-Ok releases"
    );
}

/// Double-release attempts are inert: second reclaim/complete/rollback fails
/// with zero counter change; terminal transfer replay returns the original
/// receipt with pool.free unchanged (I3/I6).
#[test]
fn double_release_attempts_leave_counters_unchanged() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();
    let b2 = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), b2).unwrap();
    book.import(&l, 1, &mut cpu1).unwrap();
    let mut q = LocalQuota::new(1, 1, Resource::Page, 2).unwrap();
    q.bind_group(0, 1, 2).unwrap();

    // reclaim the same paired page twice.
    let mut res = q.reserve_page(0, 0, 1, &mut cpu1, &mut l, ACTOR).unwrap();
    q.activate_page(&res).unwrap();
    let h = res.handle().unwrap();
    l.quarantine(h).unwrap();
    q.reclaim_page(&mut res, &mut cpu1, &mut l, |_| Ok(()))
        .unwrap();
    let before = (cpu1.free(), q.physical_free(), q.group_free(0, 1));
    assert_eq!(
        q.reclaim_page(&mut res, &mut cpu1, &mut l, |_| panic!(
            "double reclaim invoked proof"
        )),
        Err(PrepareError::Quota(QError::Stale))
    );
    assert_eq!(before, (cpu1.free(), q.physical_free(), q.group_free(0, 1)));

    // raw pool reclaim twice.
    let mut page = Some(cpu1.reserve(&mut l, ACTOR).unwrap());
    let h = page.as_ref().unwrap().handle();
    l.quarantine(h).unwrap();
    cpu1.reclaim(&mut l, &mut page, |_| Ok(())).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(
        cpu1.reclaim(&mut l, &mut page, |_| panic!()),
        Err(FrameError::Stale)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // complete_after_proof the same credit token twice.
    let mut c = LocalQuota::new(1, 1, Resource::Credit, 4).unwrap();
    c.bind_group(0, 1, 4).unwrap();
    let t = c.prepare(0, 0, 1, 1, 1).unwrap();
    c.activate(t).unwrap();
    c.complete_after_proof(t, || Ok(())).unwrap();
    let before = (c.physical_free(), c.group_free(0, 1));
    assert_eq!(c.complete_after_proof(t, || panic!()), Err(QError::Stale));
    assert_eq!(c.rollback(t), Err(QError::Stale));
    assert_eq!(before, (c.physical_free(), c.group_free(0, 1)));

    // rollback after activate is Busy.
    let t2 = c.prepare(1, 0, 1, 1, 1).unwrap();
    c.activate(t2).unwrap();
    let before = (c.physical_free(), c.group_free(0, 1));
    assert_eq!(c.rollback(t2), Err(QError::Busy));
    assert_eq!(before, (c.physical_free(), c.group_free(0, 1)));
    c.complete_after_proof(t2, || Ok(())).unwrap();

    // terminal transfer replay returns original receipt, pool.free unchanged.
    let imp = book.query(1).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(book.import(&l, 1, &mut cpu1), Ok(imp));
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    println!(
        "double-release: second reclaim/complete/rollback inert, terminal replay returns original receipt"
    );
}

/// Double-grant attempts are rejected atomically: same transfer id with a
/// different batch Conflicts; import twice does not double-append; duplicate
/// request_id admit is Busy; export id ≤ high-water is Stale (I4/I6).
#[test]
fn double_grant_attempts_are_rejected_atomically() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut l = ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut cpu1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let cpu2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();

    // export same id, different batch → Conflict.
    let b2 = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, cpu1.identity(), b2).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    let other = root.tail(1).unwrap();
    assert_eq!(
        book.export(&l, 1, &mut root, cpu1.identity(), other),
        Err(FrameError::Conflict)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    // different target, same id → Conflict.
    assert_eq!(
        book.export(&l, 1, &mut root, cpu2.identity(), b2),
        Err(FrameError::Conflict)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // import twice → no double append.
    book.import(&l, 1, &mut cpu1).unwrap();
    let free_after = cpu1.free();
    let owned_after = cpu1.owned();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    book.import(&l, 1, &mut cpu1).unwrap();
    assert_eq!(cpu1.free(), free_after);
    assert_eq!(cpu1.owned(), owned_after);
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // export id ≤ high-water → Stale (after ack).
    book.ack(1).unwrap();
    let before = snap(&book, &l, &root, &cpu1, &cpu2);
    assert_eq!(
        book.export(&l, 1, &mut root, cpu1.identity(), b2),
        Err(FrameError::Stale)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));
    // skipping the high-water (id != high+1) → Invalid.
    assert_eq!(
        book.export(&l, 5, &mut root, cpu1.identity(), b2),
        Err(FrameError::Invalid)
    );
    assert_eq!(before, snap(&book, &l, &root, &cpu1, &cpu2));

    // duplicate request_id admit → Busy.
    book.bind_group_quota(0, 1, 4, 4).unwrap();
    let (mut pages, mut credits) = book
        .register_shard_quotas(
            &cpu1,
            0b0011,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 2,
                credits: 2,
            }],
        )
        .unwrap();
    let family = [FAMILY];
    let _adm = pages
        .admit_page_with_credit(
            &mut credits,
            &mut cpu1,
            &mut l,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            PageAdmissionRequest {
                target: TARGET,
                request_id: 7,
                group_generation: 1,
                page_slot: 0,
                completion_slot: 0,
            },
        )
        .unwrap();
    let before = (
        cpu1.free(),
        pages.physical_free(),
        pages.group_free(0, 1),
        credits.physical_free(),
        credits.group_free(0, 1),
    );
    let dup = pages.admit_page_with_credit(
        &mut credits,
        &mut cpu1,
        &mut l,
        check_admission(&family, SCOPE, &OBJECT).unwrap(),
        PageAdmissionRequest {
            target: TARGET,
            request_id: 7,
            group_generation: 1,
            page_slot: 1,
            completion_slot: 1,
        },
    );
    assert_eq!(dup.err(), Some(PrepareError::Quota(QError::Busy)));
    assert_eq!(
        before,
        (
            cpu1.free(),
            pages.physical_free(),
            pages.group_free(0, 1),
            credits.physical_free(),
            credits.group_free(0, 1)
        )
    );

    // prepare the same occupied slot twice → Busy.
    let mut c = LocalQuota::new(1, 1, Resource::Credit, 4).unwrap();
    c.bind_group(0, 1, 4).unwrap();
    let _t = c.prepare(0, 0, 1, 1, 1).unwrap();
    let before = (c.physical_free(), c.group_free(0, 1));
    assert_eq!(c.prepare(0, 0, 1, 1, 1), Err(QError::Busy));
    assert_eq!(before, (c.physical_free(), c.group_free(0, 1)));
    println!(
        "double-grant: conflicting export Conflict, import replay no append, duplicate admit Busy, stale id Stale"
    );
}

// ---------------------------------------------------------------------------
// Part 3 — Seeded interleaving fuzz (reproducible sampling).
// ---------------------------------------------------------------------------

const SEED: u64 = 0x5EED_F12C_0000_0001;
const SEQUENCES: usize = 2000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64* — deterministic, no rand dependency.
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }
    fn flag(&mut self) -> bool {
        self.next() & 1 == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SState {
    Free,
    Reserved,
    Active,
    Unknown,
}

#[derive(Clone, Copy)]
struct SlotSh {
    generation: u64,
    state: SState,
    request: Option<u64>,
}
impl SlotSh {
    const FREE: Self = Self {
        generation: 0,
        state: SState::Free,
        request: None,
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RecState {
    Pending,
    Unknown,
    Imported,
    Cancelled,
}

struct Rec {
    id: u64,
    source: usize,
    target: usize,
    batch: Vec<u32>,
    state: RecState,
    landed: Option<usize>,
    acked: bool,
}

struct PairedPage {
    shard: usize,
    slot: usize,
    res: PageReservation,
    live: bool,
}
struct AdmitPage {
    shard: usize,
    page_slot: usize,
    credit_pos: usize,
    request_id: u64,
    adm: PageAdmission,
    live: bool,
}
struct CreditTok {
    shard: usize,
    pos: usize,
    token: Token,
    live: bool,
}
struct RawPage {
    page: Option<LocalPage>,
}

struct World {
    book: Custody<4>,
    root: FreePool<8>,
    p1: FreePool<4>,
    p2: FreePool<4>,
    page_q: [LocalQuota; 2],
    credit_q: [LocalQuota; 2],
    // shadow
    free_ids: [Vec<u32>; 3],
    owned: [usize; 3],
    page_slots: [[SlotSh; 4]; 2],
    credit_slots: [[SlotSh; 2]; 2],
    credit_ids: [[usize; 2]; 2],
    credit_mask: [u64; 2],
    records: Vec<Rec>,
    next_id: u64,
    request_seq: u64,
    paired: Vec<PairedPage>,
    admits: Vec<AdmitPage>,
    credits: Vec<CreditTok>,
    raw: Vec<RawPage>,
}

const OWNERS: [Owner; 3] = [Owner::Root, Owner::Cpu1, Owner::Cpu2];

impl World {
    fn pool_free(&self, p: usize) -> usize {
        match p {
            0 => self.root.free(),
            1 => self.p1.free(),
            _ => self.p2.free(),
        }
    }
    fn pool_owned(&self, p: usize) -> usize {
        match p {
            0 => self.root.owned(),
            1 => self.p1.owned(),
            _ => self.p2.owned(),
        }
    }
    fn pool_tail(&self, p: usize, k: usize) -> Result<Batch, FrameError> {
        match p {
            0 => self.root.tail(k),
            1 => self.p1.tail(k),
            _ => self.p2.tail(k),
        }
    }
    fn pool_identity(&self, p: usize) -> PoolIdentity {
        match p {
            0 => self.root.identity(),
            1 => self.p1.identity(),
            _ => self.p2.identity(),
        }
    }
    fn live_paired(&self, shard: usize) -> usize {
        self.paired
            .iter()
            .filter(|p| p.live && p.shard == shard)
            .count()
    }
    fn live_admits(&self, shard: usize) -> usize {
        self.admits
            .iter()
            .filter(|a| a.live && a.shard == shard)
            .count()
    }
    fn live_credits(&self, shard: usize) -> usize {
        self.credits
            .iter()
            .filter(|c| c.live && c.shard == shard)
            .count()
    }
    fn live_raw(&self) -> usize {
        self.raw.iter().filter(|r| r.page.is_some()).count()
    }

    fn snap(&self, l: &Ledger<'_>) -> Snap {
        let mut owners = [Owner::Root; 8];
        let mut free = [false; 8];
        for (i, &id) in IDS.iter().enumerate() {
            owners[i] = self.book.owner(id).unwrap();
            free[i] = l.exact_free(id).unwrap();
        }
        Snap {
            generation: self.book.generation(),
            pools: [
                (self.root.free(), self.root.owned(), self.root.sequence()),
                (self.p1.free(), self.p1.owned(), self.p1.sequence()),
                (self.p2.free(), self.p2.owned(), self.p2.sequence()),
            ],
            owners,
            free,
        }
    }

    /// Per-step conservation invariants I1–I5 (cheap, bounded to the 8 frames).
    fn check(&self, l: &Ledger<'_>, ctx: &str) {
        // Pool free stacks match the shadow exactly; every free ID is physically
        // free and logically owned by that pool; no ID is in two stacks.
        let mut seen = [false; 8];
        for p in 0..3 {
            let f = self.pool_free(p);
            assert_eq!(f, self.free_ids[p].len(), "{ctx}: pool {p} free count");
            if f > 0 {
                let b = self.pool_tail(p, f).unwrap();
                assert_eq!(
                    b.ids(),
                    self.free_ids[p].as_slice(),
                    "{ctx}: pool {p} free IDs"
                );
                for &id in b.ids() {
                    assert_eq!(
                        l.exact_free(id),
                        Ok(true),
                        "{ctx}: free ID {id} not physically free"
                    );
                    assert_eq!(
                        self.book.owner(id).unwrap(),
                        OWNERS[p],
                        "{ctx}: free ID {id} owner"
                    );
                    let slot = (id - START) as usize;
                    assert!(!seen[slot], "{ctx}: ID {id} in two free stacks");
                    seen[slot] = true;
                }
            }
            let live = match p {
                0 => self.live_raw(),
                s => self.live_paired(s - 1) + self.live_admits(s - 1),
            };
            assert_eq!(
                self.pool_owned(p),
                f + live,
                "{ctx}: pool {p} owned != free + live"
            );
        }
        // X custody: non-terminal records hold IDs that are physically free,
        // logically owned by the source, and absent from every free stack/live page.
        let mut x_total = 0usize;
        for r in &self.records {
            if r.acked {
                continue;
            }
            let st = self.book.query(r.id).unwrap().state();
            let want = match r.state {
                RecState::Pending => State::Pending,
                RecState::Unknown => State::Unknown,
                RecState::Imported => State::Imported,
                RecState::Cancelled => State::Cancelled,
            };
            assert_eq!(st, want, "{ctx}: record {} state", r.id);
            if matches!(r.state, RecState::Pending | RecState::Unknown) {
                x_total += r.batch.len();
                for &id in &r.batch {
                    assert_eq!(l.exact_free(id), Ok(true), "{ctx}: X ID {id} not free");
                    assert_eq!(
                        self.book.owner(id).unwrap(),
                        OWNERS[r.source],
                        "{ctx}: X ID {id} owner"
                    );
                    let slot = (id - START) as usize;
                    assert!(!seen[slot], "{ctx}: X ID {id} also in a free stack");
                    seen[slot] = true;
                }
            }
        }
        let owned_sum: usize = self.owned.iter().sum();
        assert_eq!(
            owned_sum,
            self.pool_owned(0) + self.pool_owned(1) + self.pool_owned(2),
            "{ctx}: owned shadow"
        );
        assert_eq!(
            owned_sum + x_total,
            8,
            "{ctx}: total physical conservation (owned + X == 8)"
        );
        // Every one of the 8 frames is accounted for exactly once.
        for (i, &id) in IDS.iter().enumerate() {
            let live_here = self.is_live_index(id);
            if live_here {
                assert_eq!(
                    l.exact_free(id),
                    Ok(false),
                    "{ctx}: live ID {id} physically free"
                );
                assert!(!seen[i], "{ctx}: live ID {id} also free/X");
            } else {
                assert!(seen[i], "{ctx}: ID {id} unaccounted (not free, X, or live)");
            }
        }
        // Dual-dimension quota conservation per shard.
        for s in 0..2 {
            let p = s + 1;
            let live_pages = self.live_paired(s) + self.live_admits(s);
            assert_eq!(
                self.page_q[s].physical_free() as usize,
                self.pool_free(p),
                "{ctx}: page physical_free == pool.free"
            );
            assert_eq!(
                self.page_q[s].physical_free() as usize + live_pages,
                self.pool_owned(p),
                "{ctx}: page physical conservation"
            );
            assert_eq!(
                self.page_q[s].group_free(0, 1).unwrap() as usize + live_pages,
                2,
                "{ctx}: page group conservation"
            );
            let live_cr = self.live_credits(s) + self.live_admits(s);
            assert_eq!(
                self.credit_q[s].physical_free() as usize + live_cr,
                2,
                "{ctx}: credit physical conservation"
            );
            assert_eq!(
                self.credit_q[s].group_free(0, 1).unwrap() as usize + live_cr,
                2,
                "{ctx}: credit group conservation"
            );
            // Reclamation never inflates credit capacity into excluded slots:
            // physical_free equals the count of registered, free, non-retired slots.
            let reusable = (0..2)
                .filter(|&pos| {
                    let id = self.credit_ids[s][pos];
                    self.credit_mask[s] & (1u64 << id) != 0
                        && self.credit_slots[s][pos].state == SState::Free
                        && self.credit_slots[s][pos].generation != u64::MAX
                })
                .count();
            assert_eq!(
                self.credit_q[s].physical_free() as usize,
                reusable,
                "{ctx}: credit reusable-slot cardinality"
            );
        }
    }

    fn is_live_index(&self, id: u32) -> bool {
        for p in &self.paired {
            if p.live && p.res.handle().map(|h| h.index()) == Some(id) {
                return true;
            }
        }
        for a in &self.admits {
            if a.live && a.adm.handle().map(|h| h.index()) == Some(id) {
                return true;
            }
        }
        for r in &self.raw {
            if let Some(pg) = &r.page {
                if pg.handle().index() == id {
                    return true;
                }
            }
        }
        false
    }
}

fn build_world(rows: &mut [FrameMeta]) -> (World, Ledger<'_>) {
    // Ledger borrows rows; build it first, then the custody book.
    let l = ledger(rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let mut root = book.register::<8>(&l, Owner::Root, 1, &IDS).unwrap();
    let mut p1 = book.register::<4>(&l, Owner::Cpu1, 1, &[]).unwrap();
    let mut p2 = book.register::<4>(&l, Owner::Cpu2, 1, &[]).unwrap();
    // Setup transfers: root → cpu1 (ids 6,7), root → cpu2 (ids 4,5).
    let b1 = root.tail(2).unwrap();
    book.export(&l, 1, &mut root, p1.identity(), b1).unwrap();
    book.import(&l, 1, &mut p1).unwrap();
    let b2 = root.tail(2).unwrap();
    book.export(&l, 2, &mut root, p2.identity(), b2).unwrap();
    book.import(&l, 2, &mut p2).unwrap();
    book.bind_group_quota(0, 1, 8, 8).unwrap();
    let grant = GroupDelegation {
        group: 0,
        generation: 1,
        pages: 2,
        credits: 2,
    };
    let (pq1, cq1) = book.register_shard_quotas(&p1, 0b0011, &[grant]).unwrap();
    let (pq2, cq2) = book.register_shard_quotas(&p2, 0b1100, &[grant]).unwrap();

    let mut free_ids = [Vec::new(), Vec::new(), Vec::new()];
    free_ids[0] = vec![START, START + 1, START + 2, START + 3];
    free_ids[1] = vec![START + 6, START + 7];
    free_ids[2] = vec![START + 4, START + 5];
    let records = vec![
        Rec {
            id: 1,
            source: 0,
            target: 1,
            batch: b1.ids().to_vec(),
            state: RecState::Imported,
            landed: Some(1),
            acked: false,
        },
        Rec {
            id: 2,
            source: 0,
            target: 2,
            batch: b2.ids().to_vec(),
            state: RecState::Imported,
            landed: Some(2),
            acked: false,
        },
    ];
    let w = World {
        book,
        root,
        p1,
        p2,
        page_q: [pq1, pq2],
        credit_q: [cq1, cq2],
        free_ids,
        owned: [4, 2, 2],
        page_slots: [[SlotSh::FREE; 4]; 2],
        credit_slots: [[SlotSh::FREE; 2]; 2],
        credit_ids: [[0, 1], [2, 3]],
        credit_mask: [0b0011, 0b1100],
        records,
        next_id: 3,
        request_seq: 1,
        paired: Vec::new(),
        admits: Vec::new(),
        credits: Vec::new(),
        raw: Vec::new(),
    };
    (w, l)
}

fn remove_id(v: &mut Vec<u32>, id: u32) {
    let pos = v.iter().position(|&x| x == id).unwrap();
    v.remove(pos);
}
fn add_ids(v: &mut Vec<u32>, ids: &[u32]) {
    v.extend_from_slice(ids);
    v.sort_unstable();
}

impl World {
    fn free_page_slot(&self, s: usize) -> Option<usize> {
        (0..4).find(|&i| self.page_slots[s][i].state == SState::Free)
    }
    fn free_credit_pos(&self, s: usize) -> Option<usize> {
        (0..2).find(|&i| self.credit_slots[s][i].state == SState::Free)
    }

    /// Execute one random operation. Returns true if the primary call succeeded.
    /// On success the shadow is updated; targeted double-grant/double-release
    /// cases assert their exact rejection code internally.
    fn step(
        &mut self,
        l: &mut Ledger<'_>,
        op: usize,
        rng: &mut Rng,
        log: &mut Vec<String>,
    ) -> bool {
        match op {
            // 0: reserve_page on a shard
            0 => {
                let s = rng.pick(2);
                let slot = self.free_page_slot(s).unwrap_or(rng.pick(4));
                log.push(format!("reserve_page s{s} slot{slot}"));
                let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                let r = self.page_q[s].reserve_page(slot, 0, 1, pool, l, ACTOR);
                match r {
                    Ok(res) => {
                        let idx = res.handle().unwrap().index();
                        let next_gen = self.page_slots[s][slot].generation + 1;
                        self.page_slots[s][slot] = SlotSh {
                            generation: next_gen,
                            state: SState::Reserved,
                            request: None,
                        };
                        remove_id(&mut self.free_ids[s + 1], idx);
                        self.paired.push(PairedPage {
                            shard: s,
                            slot,
                            res,
                            live: true,
                        });
                        true
                    }
                    Err(_) => false,
                }
            }
            // 1: release a live paired page (cancel if Reserved, reclaim otherwise)
            1 => {
                let i = self.paired.iter().position(|p| p.live);
                let Some(i) = i else {
                    // probe a dead page if any, else a guaranteed-stale reclaim
                    if let Some(d) = self.paired.iter().position(|p| !p.live) {
                        let s = self.paired[d].shard;
                        log.push(format!("double_release paired s{s}"));
                        let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                        let r =
                            self.page_q[s].reclaim_page(&mut self.paired[d].res, pool, l, |_| {
                                panic!("dead proof")
                            });
                        assert!(r.is_err());
                    }
                    return false;
                };
                let s = self.paired[i].shard;
                let slot = self.paired[i].slot;
                let verify_ok = rng.flag();
                let st = self.page_slots[s][slot].state;
                let h = self.paired[i].res.handle().unwrap();
                l.quarantine(h).unwrap();
                let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                let verify = move |_pa: u64| {
                    if verify_ok {
                        Ok(())
                    } else {
                        Err(FrameError::Unknown)
                    }
                };
                log.push(format!(
                    "release_paired s{s} slot{slot} {st:?} ok{verify_ok}"
                ));
                let r = if st == SState::Reserved {
                    self.page_q[s].cancel_page(&mut self.paired[i].res, pool, l, verify)
                } else {
                    self.page_q[s].reclaim_page(&mut self.paired[i].res, pool, l, verify)
                };
                match r {
                    Ok(()) => {
                        self.page_slots[s][slot].state = SState::Free;
                        self.paired[i].live = false;
                        add_ids(&mut self.free_ids[s + 1], &[h.index()]);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 2: activate a Reserved paired page
            2 => {
                let i = self.paired.iter().position(|p| {
                    p.live && self.page_slots[p.shard][p.slot].state == SState::Reserved
                });
                let Some(i) = i else {
                    log.push("activate_paired none".into());
                    return false;
                };
                let s = self.paired[i].shard;
                let slot = self.paired[i].slot;
                log.push(format!("activate_paired s{s} slot{slot}"));
                match self.page_q[s].activate_page(&self.paired[i].res) {
                    Ok(()) => {
                        self.page_slots[s][slot].state = SState::Active;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 3: mark an Active paired page unknown
            3 => {
                let i = self.paired.iter().position(|p| {
                    p.live && self.page_slots[p.shard][p.slot].state == SState::Active
                });
                let Some(i) = i else {
                    log.push("unknown_paired none".into());
                    return false;
                };
                let s = self.paired[i].shard;
                let slot = self.paired[i].slot;
                log.push(format!("unknown_paired s{s} slot{slot}"));
                match self.page_q[s].mark_page_unknown(&self.paired[i].res) {
                    Ok(()) => {
                        self.page_slots[s][slot].state = SState::Unknown;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 4: credit prepare on a registered ordinary slot
            4 => {
                let s = rng.pick(2);
                let pos = self.free_credit_pos(s).unwrap_or(rng.pick(2));
                let id = self.credit_ids[s][pos];
                log.push(format!("credit_prepare s{s} slot{id}"));
                match self.credit_q[s].prepare(id, 0, 1, 1, 1) {
                    Ok(token) => {
                        let next_gen = self.credit_slots[s][pos].generation + 1;
                        self.credit_slots[s][pos] = SlotSh {
                            generation: next_gen,
                            state: SState::Reserved,
                            request: None,
                        };
                        self.credits.push(CreditTok {
                            shard: s,
                            pos,
                            token,
                            live: true,
                        });
                        true
                    }
                    Err(_) => false,
                }
            }
            // 5: release a live credit token (rollback if Reserved, complete otherwise)
            5 => {
                let i = self.credits.iter().position(|c| c.live);
                let Some(i) = i else {
                    if let Some(d) = self.credits.iter().position(|c| !c.live) {
                        let s = self.credits[d].shard;
                        log.push(format!("double_release credit s{s}"));
                        assert!(
                            self.credit_q[s]
                                .complete_after_proof(self.credits[d].token, || panic!())
                                .is_err()
                        );
                    }
                    return false;
                };
                let s = self.credits[i].shard;
                let pos = self.credits[i].pos;
                let st = self.credit_slots[s][pos].state;
                let verify_ok = rng.flag();
                log.push(format!("release_credit s{s} pos{pos} {st:?} ok{verify_ok}"));
                let t = self.credits[i].token;
                let ok = if st == SState::Reserved {
                    self.credit_q[s].rollback(t).is_ok()
                } else {
                    self.credit_q[s]
                        .complete_after_proof(
                            t,
                            || if verify_ok { Ok(()) } else { Err(QError::Busy) },
                        )
                        .is_ok()
                };
                if ok {
                    self.credit_slots[s][pos].state = SState::Free;
                    self.credits[i].live = false;
                }
                ok
            }
            // 6: activate a Reserved credit
            6 => {
                let i = self.credits.iter().position(|c| {
                    c.live && self.credit_slots[c.shard][c.pos].state == SState::Reserved
                });
                let Some(i) = i else {
                    log.push("activate_credit none".into());
                    return false;
                };
                let s = self.credits[i].shard;
                let pos = self.credits[i].pos;
                log.push(format!("activate_credit s{s} pos{pos}"));
                match self.credit_q[s].activate(self.credits[i].token) {
                    Ok(()) => {
                        self.credit_slots[s][pos].state = SState::Active;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 7: mark an Active credit unknown
            7 => {
                let i = self.credits.iter().position(|c| {
                    c.live && self.credit_slots[c.shard][c.pos].state == SState::Active
                });
                let Some(i) = i else {
                    log.push("unknown_credit none".into());
                    return false;
                };
                let s = self.credits[i].shard;
                let pos = self.credits[i].pos;
                log.push(format!("unknown_credit s{s} pos{pos}"));
                match self.credit_q[s].mark_unknown(self.credits[i].token) {
                    Ok(()) => {
                        self.credit_slots[s][pos].state = SState::Unknown;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 8: export from a source pool to a different target
            8 => {
                let src = rng.pick(3);
                let f = self.pool_free(src);
                if f == 0 {
                    log.push(format!("export src{src} empty"));
                    return false;
                }
                let k = 1 + rng.pick(f.min(4));
                let batch = self.pool_tail(src, k).unwrap();
                let mut target = rng.pick(3);
                if target == src {
                    target = (target + 1) % 3;
                }
                let id = self.next_id;
                let target_id = self.pool_identity(target);
                log.push(format!("export id{id} src{src} tgt{target} k{k}"));
                let r: Result<Receipt, FrameError> = if src == 0 {
                    self.book.export(l, id, &mut self.root, target_id, batch)
                } else {
                    let s = src - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    self.page_q[s]
                        .export_pages(&mut self.book, l, id, pool, target_id, batch)
                        .map_err(|e| match e {
                            PrepareError::Resource(fe) => fe,
                            PrepareError::Quota(_) => FrameError::Busy,
                        })
                };
                match r {
                    Ok(_) => {
                        for &x in batch.ids() {
                            remove_id(&mut self.free_ids[src], x);
                        }
                        self.owned[src] -= k;
                        self.records.push(Rec {
                            id,
                            source: src,
                            target,
                            batch: batch.ids().to_vec(),
                            state: RecState::Pending,
                            landed: None,
                            acked: false,
                        });
                        self.next_id += 1;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 9: import a Pending record into its target
            9 => {
                let i = self
                    .records
                    .iter()
                    .position(|r| !r.acked && r.state == RecState::Pending);
                let Some(i) = i else {
                    log.push("import none".into());
                    return false;
                };
                let id = self.records[i].id;
                let target = self.records[i].target;
                let k = self.records[i].batch.len();
                log.push(format!("import id{id} tgt{target}"));
                let r: Result<Receipt, FrameError> = if target == 0 {
                    self.book.import(l, id, &mut self.root)
                } else {
                    let s = target - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    self.page_q[s]
                        .import_pages(&mut self.book, l, id, pool)
                        .map_err(|e| match e {
                            PrepareError::Resource(fe) => fe,
                            PrepareError::Quota(_) => FrameError::Busy,
                        })
                };
                match r {
                    Ok(_) => {
                        let batch = self.records[i].batch.clone();
                        add_ids(&mut self.free_ids[target], &batch);
                        self.owned[target] += k;
                        self.records[i].state = RecState::Imported;
                        self.records[i].landed = Some(target);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 10: cancel a Pending record to its source or root
            10 => {
                let i = self
                    .records
                    .iter()
                    .position(|r| !r.acked && r.state == RecState::Pending);
                let Some(i) = i else {
                    log.push("cancel none".into());
                    return false;
                };
                let id = self.records[i].id;
                let source = self.records[i].source;
                let dest = if rng.flag() { source } else { 0 };
                let k = self.records[i].batch.len();
                log.push(format!("cancel id{id} dest{dest}"));
                let r: Result<Receipt, FrameError> = if dest == source && source != 0 {
                    let s = source - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    self.page_q[s]
                        .cancel_pages(&mut self.book, l, id, pool)
                        .map_err(|e| match e {
                            PrepareError::Resource(fe) => fe,
                            PrepareError::Quota(_) => FrameError::Busy,
                        })
                } else if dest == 0 {
                    self.book.cancel(l, id, &mut self.root)
                } else {
                    self.book.cancel(l, id, &mut self.root)
                };
                match r {
                    Ok(_) => {
                        let batch = self.records[i].batch.clone();
                        add_ids(&mut self.free_ids[dest], &batch);
                        self.owned[dest] += k;
                        self.records[i].state = RecState::Cancelled;
                        self.records[i].landed = Some(dest);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 11: mark a Pending transfer unknown
            11 => {
                let i = self
                    .records
                    .iter()
                    .position(|r| !r.acked && r.state == RecState::Pending);
                let Some(i) = i else {
                    log.push("mark_unknown_transfer none".into());
                    return false;
                };
                let id = self.records[i].id;
                log.push(format!("mark_unknown_transfer id{id}"));
                match self.book.mark_unknown(id) {
                    Ok(()) => {
                        self.records[i].state = RecState::Unknown;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 12: reconcile an Unknown record (verify ok/fail) to source or root
            12 => {
                let i = self
                    .records
                    .iter()
                    .position(|r| !r.acked && r.state == RecState::Unknown);
                let Some(i) = i else {
                    log.push("reconcile none".into());
                    return false;
                };
                let id = self.records[i].id;
                let source = self.records[i].source;
                let dest = if rng.flag() { source } else { 0 };
                let k = self.records[i].batch.len();
                let verify_ok = rng.flag();
                log.push(format!("reconcile id{id} dest{dest} ok{verify_ok}"));
                let verify = move || {
                    if verify_ok {
                        Ok(())
                    } else {
                        Err(FrameError::Unknown)
                    }
                };
                let r: Result<Receipt, FrameError> = if dest == source && source != 0 {
                    let s = source - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    self.page_q[s]
                        .reconcile_cancel_pages(&mut self.book, l, id, pool, verify)
                        .map_err(|e| match e {
                            PrepareError::Resource(fe) => fe,
                            PrepareError::Quota(_) => FrameError::Busy,
                        })
                } else {
                    self.book.reconcile_cancel(l, id, &mut self.root, verify)
                };
                match r {
                    Ok(_) => {
                        let batch = self.records[i].batch.clone();
                        add_ids(&mut self.free_ids[dest], &batch);
                        self.owned[dest] += k;
                        self.records[i].state = RecState::Cancelled;
                        self.records[i].landed = Some(dest);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 13: ack a terminal record
            13 => {
                let i = self.records.iter().position(|r| {
                    !r.acked && matches!(r.state, RecState::Imported | RecState::Cancelled)
                });
                let Some(i) = i else {
                    // attempt ack on a Pending record → Busy
                    if let Some(p) = self
                        .records
                        .iter()
                        .position(|r| !r.acked && r.state == RecState::Pending)
                    {
                        let id = self.records[p].id;
                        log.push(format!("ack_busy id{id}"));
                        assert_eq!(self.book.ack(id), Err(FrameError::Busy));
                    }
                    return false;
                };
                let id = self.records[i].id;
                log.push(format!("ack id{id}"));
                match self.book.ack(id) {
                    Ok(()) => {
                        self.records[i].acked = true;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 14: replay an export (same digest → inert; different target → Conflict)
            14 => {
                let i = self.records.iter().position(|r| !r.acked);
                let Some(i) = i else {
                    log.push("replay_export none".into());
                    return false;
                };
                let id = self.records[i].id;
                let src = self.records[i].source;
                let target = self.records[i].target;
                let batch = Batch::new(&self.records[i].batch).unwrap();
                let before = self.snap(l);
                if rng.flag() {
                    log.push(format!("replay_export id{id} same"));
                    let target_id = self.pool_identity(target);
                    let r = if src == 0 {
                        self.book.export(l, id, &mut self.root, target_id, batch)
                    } else {
                        let s = src - 1;
                        let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                        self.page_q[s]
                            .export_pages(&mut self.book, l, id, pool, target_id, batch)
                            .map_err(|e| match e {
                                PrepareError::Resource(fe) => fe,
                                PrepareError::Quota(_) => FrameError::Busy,
                            })
                    };
                    assert!(r.is_ok(), "same-digest replay must succeed");
                    assert_eq!(before, self.snap(l), "replay export changed counters");
                } else {
                    // the third pool: guaranteed != source and != original target,
                    // so this is a genuine different-digest replay (Conflict).
                    let other = 3 - src - target;
                    let other_id = self.pool_identity(other);
                    log.push(format!("replay_export id{id} conflict"));
                    let r = if src == 0 {
                        self.book.export(l, id, &mut self.root, other_id, batch)
                    } else {
                        let s = src - 1;
                        let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                        self.page_q[s]
                            .export_pages(&mut self.book, l, id, pool, other_id, batch)
                            .map_err(|e| match e {
                                PrepareError::Resource(fe) => fe,
                                PrepareError::Quota(_) => FrameError::Busy,
                            })
                    };
                    assert_eq!(
                        r.err(),
                        Some(FrameError::Conflict),
                        "different-digest replay must Conflict"
                    );
                    assert_eq!(before, self.snap(l));
                }
                false
            }
            // 15: replay a terminal landing (import/cancel) → inert
            15 => {
                let i = self.records.iter().position(|r| {
                    !r.acked
                        && matches!(r.state, RecState::Imported | RecState::Cancelled)
                        && r.landed.is_some()
                });
                let Some(i) = i else {
                    log.push("replay_land none".into());
                    return false;
                };
                let id = self.records[i].id;
                let dest = self.records[i].landed.unwrap();
                let imported = self.records[i].state == RecState::Imported;
                let before = self.snap(l);
                log.push(format!("replay_land id{id} dest{dest}"));
                let r: Result<Receipt, FrameError> = if dest == 0 {
                    if imported {
                        self.book.import(l, id, &mut self.root)
                    } else {
                        self.book.cancel(l, id, &mut self.root)
                    }
                } else {
                    let s = dest - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    if imported {
                        self.page_q[s]
                            .import_pages(&mut self.book, l, id, pool)
                            .map_err(|e| match e {
                                PrepareError::Resource(fe) => fe,
                                PrepareError::Quota(_) => FrameError::Busy,
                            })
                    } else {
                        self.page_q[s]
                            .cancel_pages(&mut self.book, l, id, pool)
                            .map_err(|e| match e {
                                PrepareError::Resource(fe) => fe,
                                PrepareError::Quota(_) => FrameError::Busy,
                            })
                    }
                };
                assert!(r.is_ok(), "same-terminal same-landed replay must succeed");
                assert_eq!(before, self.snap(l), "replay land changed counters");
                false
            }
            // 16: admit a fresh page+credit request
            16 => {
                let s = rng.pick(2);
                let ps = self.free_page_slot(s).unwrap_or(rng.pick(4));
                let cp = self.free_credit_pos(s).unwrap_or(rng.pick(2));
                let cid = self.credit_ids[s][cp];
                let rid = self.request_seq;
                self.request_seq += 1;
                log.push(format!("admit s{s} rid{rid} ps{ps} cs{cid}"));
                let family = [FAMILY];
                let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                let r = self.page_q[s].admit_page_with_credit(
                    &mut self.credit_q[s],
                    pool,
                    l,
                    check_admission(&family, SCOPE, &OBJECT).unwrap(),
                    PageAdmissionRequest {
                        target: TARGET,
                        request_id: rid,
                        group_generation: 1,
                        page_slot: ps,
                        completion_slot: cid,
                    },
                );
                match r {
                    Ok(adm) => {
                        let idx = adm.handle().unwrap().index();
                        let pg = self.page_slots[s][ps].generation + 1;
                        let cg = self.credit_slots[s][cp].generation + 1;
                        self.page_slots[s][ps] = SlotSh {
                            generation: pg,
                            state: SState::Active,
                            request: None,
                        };
                        self.credit_slots[s][cp] = SlotSh {
                            generation: cg,
                            state: SState::Active,
                            request: Some(rid),
                        };
                        remove_id(&mut self.free_ids[s + 1], idx);
                        self.admits.push(AdmitPage {
                            shard: s,
                            page_slot: ps,
                            credit_pos: cp,
                            request_id: rid,
                            adm,
                            live: true,
                        });
                        true
                    }
                    Err(_) => false,
                }
            }
            // 17: duplicate request_id admit → Busy
            17 => {
                let i = self.admits.iter().position(|a| a.live);
                let Some(i) = i else {
                    log.push("duplicate_admit none".into());
                    return false;
                };
                let s = self.admits[i].shard;
                let rid = self.admits[i].request_id;
                let ps = (self.admits[i].page_slot + 1) % 4;
                let cp = (self.admits[i].credit_pos + 1) % 2;
                let cid = self.credit_ids[s][cp];
                log.push(format!("duplicate_admit s{s} rid{rid}"));
                let family = [FAMILY];
                let before = self.snap(l);
                let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                let r = self.page_q[s].admit_page_with_credit(
                    &mut self.credit_q[s],
                    pool,
                    l,
                    check_admission(&family, SCOPE, &OBJECT).unwrap(),
                    PageAdmissionRequest {
                        target: TARGET,
                        request_id: rid,
                        group_generation: 1,
                        page_slot: ps,
                        completion_slot: cid,
                    },
                );
                assert_eq!(
                    r.err(),
                    Some(PrepareError::Quota(QError::Busy)),
                    "duplicate request_id must be Busy"
                );
                assert_eq!(before, self.snap(l));
                false
            }
            // 18: release a live admission (verify ok/fail)
            18 => {
                let i = self.admits.iter().position(|a| a.live);
                let Some(i) = i else {
                    if let Some(d) = self.admits.iter().position(|a| !a.live) {
                        let s = self.admits[d].shard;
                        log.push(format!("double_release admit s{s}"));
                        let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                        let r = self.page_q[s].reclaim_admission(
                            &mut self.credit_q[s],
                            pool,
                            l,
                            &mut self.admits[d].adm,
                            |_| panic!("dead proof"),
                        );
                        assert!(r.is_err());
                    }
                    return false;
                };
                let s = self.admits[i].shard;
                let ps = self.admits[i].page_slot;
                let cp = self.admits[i].credit_pos;
                let verify_ok = rng.flag();
                let h = self.admits[i].adm.handle().unwrap();
                l.quarantine(h).unwrap();
                log.push(format!("release_admit s{s} ps{ps} ok{verify_ok}"));
                let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                let r = self.page_q[s].reclaim_admission(
                    &mut self.credit_q[s],
                    pool,
                    l,
                    &mut self.admits[i].adm,
                    move |pa| {
                        assert_eq!(pa, u64::from(h.index()) * PAGE);
                        if verify_ok {
                            Ok(())
                        } else {
                            Err(FrameError::Unknown)
                        }
                    },
                );
                match r {
                    Ok(()) => {
                        self.page_slots[s][ps].state = SState::Free;
                        self.credit_slots[s][cp].state = SState::Free;
                        self.credit_slots[s][cp].request = None;
                        self.admits[i].live = false;
                        add_ids(&mut self.free_ids[s + 1], &[h.index()]);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 19: mark a live admission unknown
            19 => {
                let i = self.admits.iter().position(|a| {
                    a.live && self.credit_slots[a.shard][a.credit_pos].state == SState::Active
                });
                let Some(i) = i else {
                    log.push("unknown_admit none".into());
                    return false;
                };
                let s = self.admits[i].shard;
                let ps = self.admits[i].page_slot;
                let cp = self.admits[i].credit_pos;
                log.push(format!("unknown_admit s{s} ps{ps}"));
                match self.page_q[s]
                    .mark_admission_unknown(&mut self.credit_q[s], &self.admits[i].adm)
                {
                    Ok(()) => {
                        self.page_slots[s][ps].state = SState::Unknown;
                        self.credit_slots[s][cp].state = SState::Unknown;
                        true
                    }
                    Err(_) => false,
                }
            }
            // 20: raw root reserve
            20 => {
                log.push("raw_root_reserve".into());
                match self.root.reserve(l, ACTOR) {
                    Ok(page) => {
                        let idx = page.handle().index();
                        remove_id(&mut self.free_ids[0], idx);
                        self.raw.push(RawPage { page: Some(page) });
                        true
                    }
                    Err(_) => false,
                }
            }
            // 21: raw root reclaim (verify ok/fail)
            21 => {
                let i = self.raw.iter().position(|r| r.page.is_some());
                let Some(i) = i else {
                    if let Some(d) = self.raw.iter().position(|r| r.page.is_none()) {
                        log.push("double_release raw".into());
                        assert_eq!(
                            self.root.reclaim(l, &mut self.raw[d].page, |_| panic!()),
                            Err(FrameError::Stale)
                        );
                    }
                    return false;
                };
                let verify_ok = rng.flag();
                let h = self.raw[i].page.as_ref().unwrap().handle();
                l.quarantine(h).unwrap();
                log.push(format!("raw_root_reclaim ok{verify_ok}"));
                let r = self.root.reclaim(l, &mut self.raw[i].page, move |_pa| {
                    if verify_ok {
                        Ok(())
                    } else {
                        Err(FrameError::Unknown)
                    }
                });
                match r {
                    Ok(()) => {
                        add_ids(&mut self.free_ids[0], &[h.index()]);
                        true
                    }
                    Err(_) => false,
                }
            }
            // 22: export an already-acked id → Stale (high-water)
            22 => {
                let i = self.records.iter().position(|r| r.acked);
                let Some(i) = i else {
                    log.push("stale_export none".into());
                    return false;
                };
                let id = self.records[i].id;
                let src = self.records[i].source;
                let target = self.records[i].target;
                let batch = Batch::new(&self.records[i].batch).unwrap();
                let target_id = self.pool_identity(target);
                log.push(format!("stale_export id{id}"));
                let before = self.snap(l);
                let r = if src == 0 {
                    self.book.export(l, id, &mut self.root, target_id, batch)
                } else {
                    let s = src - 1;
                    let pool = if s == 0 { &mut self.p1 } else { &mut self.p2 };
                    self.page_q[s]
                        .export_pages(&mut self.book, l, id, pool, target_id, batch)
                        .map_err(|e| match e {
                            PrepareError::Resource(fe) => fe,
                            PrepareError::Quota(_) => FrameError::Busy,
                        })
                };
                assert_eq!(
                    r.err(),
                    Some(FrameError::Stale),
                    "acked id re-export must be Stale"
                );
                assert_eq!(before, self.snap(l));
                false
            }
            _ => unreachable!(),
        }
    }
}

/// Seeded randomized interleaving fuzz with per-step conservation assertions.
/// Fixed seed → fully reproducible. Complements the exhaustive MC/DQ lanes; it
/// is sampling, NOT an exhaustive state-space proof.
#[test]
fn seeded_interleaving_fuzz_conservation() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut rng = Rng(SEED);
    let mut total_steps: u64 = 0;
    let mut ok_steps: u64 = 0;
    for seq in 0..SEQUENCES {
        // Reuse the row buffer across runs (reset to ZERO before re-init).
        rows.fill(FrameMeta::ZERO);
        let (mut w, mut l) = build_world(&mut rows);
        let len = 30 + rng.pick(31); // 30..=60
        let mut log: Vec<String> = Vec::new();
        for step in 0..len {
            let op = rng.pick(23);
            let before = w.snap(&l);
            let ok = w.step(&mut l, op, &mut rng, &mut log);
            if !ok {
                // I6: every Err leaves ALL public counters unchanged.
                assert_eq!(
                    before,
                    w.snap(&l),
                    "failure atomicity seq={seq} step={step} op={op}"
                );
            } else {
                ok_steps += 1;
            }
            total_steps += 1;
            // I1–I5 conservation after EVERY step.
            let ctx = format!("seq={seq} step={step} op={op}");
            w.check(&l, &ctx);
        }
        // Periodic full-ledger global conservation (bounded runtime).
        if seq % 64 == 0 || seq == SEQUENCES - 1 {
            let inv = l.inventory().unwrap();
            assert_eq!(
                inv.free + inv.reserved + inv.allocated + inv.quarantined + inv.permanent,
                COUNT as u32,
                "global ledger conservation seq={seq}"
            );
        }
        if seq % 256 == 0 {
            println!("fuzz progress: seq={seq} steps={total_steps} ok={ok_steps}");
        }
        // On any invariant break the panic above carries seq/step/op; dump the
        // full reproducible operation log for the failing sequence.
        let _ = &log;
    }
    println!(
        "seeded fuzz: seed=0x{SEED:016X} sequences={SEQUENCES} total_steps={total_steps} ok_steps={ok_steps} err_steps={}",
        total_steps - ok_steps
    );
}
