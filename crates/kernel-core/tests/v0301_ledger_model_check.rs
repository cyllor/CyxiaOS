#![cfg(feature = "v0301-candidate")]

//! F12 §7.5.1/7.5.2/7.5.6/7.2 — bounded exhaustive interleaving MODEL CHECKER
//! for the shard resource ledger's conservation (external review finding
//! "分片资源账本守恒未证明", audit L03-002 OPEN_BY_DESIGN candidate).
//!
//! This file VERIFIES THE REAL implementation through its public API
//! (`FreePool`, `Custody`, `Ledger`, `LocalQuota` registration). It does NOT
//! reimplement the mechanism and does NOT edit any implementation file.
//!
//! Production gates serialize operations, so "concurrent interleavings" = all
//! serializations of a bounded operation multiset. The checker exhaustively
//! explores them (full permutations of several fixed multisets) plus a bounded
//! dedup DFS, and asserts conservation after EVERY step (Ok and Err alike).
//!
//! Invariants checked after every step:
//!   I1 physical conservation / zero over-allocation:
//!      per pool: pool.free + live-page-token count == pool.owned
//!      global:   Σ pool.owned + Σ in-custody X batch ids + retired == WORLD
//!      ledger-wide (per run, via public inventory):
//!                free+reserved+allocated+quarantined+permanent == COUNT
//!   I3 zero double-release: consumed-token reclaim / terminal replay must Err
//!      (or return the original receipt) with NO public counter change.
//!   I4 zero double-grant: same transfer_id different content export → Conflict;
//!      second import does not append twice; X ids are in NO free list;
//!      high-water forbids id reissue.
//!   I5 UNKNOWN not released early: import/cancel without reconcile → Err;
//!      reconcile with failing verify → Err and ALL counters unchanged;
//!      local reclaim with failing verify retains the charge.
//!   I6 failure atomicity: ANY Err leaves every public counter identical.
//!
//! NOTE on the mission's I4 parenthetical "ledger.exact_free(id)==false while
//! Pending/Unknown": the REAL implementation keeps in-custody X ids physically
//! FREE (export never touches FrameMeta rows; `check_batch`/`finish` REQUIRE
//! exact_free==true for the batch). The correct "no free list" property is that
//! X ids appear in NO pool free stack while ownership stays with the source.
//! This checker asserts the real contract: exact_free(X id)==true AND X id is
//! absent from every pool stack (verified via tail() cross-check).
//!
//! SCOPE: bounded-configuration exhaustive proof + dedup DFS, NOT a whole
//! state-space proof. Native multi-core runtime interleaving remains G4. The
//! paired dual-dimension quota accounting is exhaustively covered by the
//! sibling DQ lane; this MC lane drives the raw physical/custody API and
//! asserts the registered quota counters are never disturbed by raw ops.

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    frame_meta_v0199::{
        COUNT, FrameMeta, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES, TABLE_BYTES,
    },
    security::Error,
    v0301_candidate::{
        page_transfer::{Batch, Custody, FreePool, LocalPage, PoolIdentity, Receipt, State},
        pages::Owner,
        quota::{GroupDelegation, LocalQuota},
    },
};
use std::collections::HashSet;
use std::vec::Vec;

const START: u32 = (90 * 1024 * 1024 / PAGE) as u32;
const WORLD: usize = 8;
const IDS: [u32; WORLD] = [
    START,
    START + 1,
    START + 2,
    START + 3,
    START + 4,
    START + 5,
    START + 6,
    START + 7,
];
const BASE_PERMANENT: u32 =
    (64 * 1024 * 1024 / PAGE + TABLE_BYTES as u64 / PAGE + 2 * POOL_BYTES / PAGE) as u32;
const ACTOR: FrameOwner = FrameOwner {
    slot: 1,
    generation: 1,
};

// ---------------------------------------------------------------------------
// Operation alphabet
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PoolId {
    Root,
    Cpu1,
    Cpu2,
}

impl PoolId {
    fn owner(self) -> Owner {
        match self {
            PoolId::Root => Owner::Root,
            PoolId::Cpu1 => Owner::Cpu1,
            PoolId::Cpu2 => Owner::Cpu2,
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
    /// The third pool, neither `a` nor `b` (used for conflicting replay).
    fn other(a: PoolId, b: PoolId) -> PoolId {
        for p in [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2] {
            if p != a && p != b {
                return p;
            }
        }
        unreachable!("three distinct pools")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Rec {
    A,
    B,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TRef {
    Sym(Rec),
    Tid(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Op {
    Reserve(PoolId),
    Reclaim(PoolId, bool),
    Export(PoolId, PoolId, u8, Rec),
    Import(TRef),
    Cancel(TRef),
    MarkUnknown(TRef),
    Reconcile(TRef, bool),
    Ack(TRef),
    ReplayExport(TRef, bool),
    ReplayImport(TRef),
    ReplayCancel(TRef),
    DoubleReclaim(PoolId),
    Tail(PoolId, u8),
}

// ---------------------------------------------------------------------------
// Shadow bookkeeping (expectations + dedup ONLY; every assertion compares
// against the REAL public counters).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SRec {
    tid: u64,
    src: PoolId,
    dst: PoolId,
    batch: Vec<u32>,
    state: State,
    landed: Option<PoolId>,
    acked: bool,
}

#[derive(Clone, Debug)]
struct Shadow {
    stack: [Vec<u32>; 3],
    owned: [usize; 3],
    seq: [u64; 3],
    bgen: u64,
    high: u64,
    recs: Vec<SRec>,
    bind: [Option<u64>; 2],
    owner: [Owner; WORLD],
    retired: usize,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Fingerprint {
    stack: [Vec<u32>; 3],
    owned: [usize; 3],
    seq: [u64; 3],
    bgen: u64,
    high: u64,
    recs: Vec<(u64, u8, u8, Vec<u32>, u8, Option<u8>, bool)>,
    bind: [Option<u64>; 2],
    owner: [u8; WORLD],
    retired: usize,
    tokens: Vec<(u8, u32, u64, bool)>,
}

#[derive(Clone, Copy)]
struct Snap {
    free: [usize; 3],
    owned: [usize; 3],
    seq: [u64; 3],
    bgen: u64,
    exact: [bool; WORLD],
    owner: [Owner; WORLD],
    recq: [Option<(State, Batch)>; 8],
    q: [u32; 8],
}

// ---------------------------------------------------------------------------
// World fixture (reuses the established candidate-test pattern)
// ---------------------------------------------------------------------------

fn region(start: u64, len: u64, kind: RegionKind) -> MemoryRegion {
    MemoryRegion {
        start: PhysAddr(start),
        len,
        kind,
    }
}

fn make_ledger(rows: &mut [FrameMeta]) -> Ledger<'_> {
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

struct World<'a> {
    ledger: Ledger<'a>,
    book: Custody<4>,
    root: FreePool<8>,
    cpu1: FreePool<4>,
    cpu2: FreePool<4>,
    root_tok: [Option<LocalPage>; 8],
    cpu1_tok: [Option<LocalPage>; 4],
    cpu2_tok: [Option<LocalPage>; 4],
    root_q: [bool; 8],
    cpu1_q: [bool; 4],
    cpu2_q: [bool; 4],
    q1p: LocalQuota,
    q1c: LocalQuota,
    q2p: LocalQuota,
    q2c: LocalQuota,
    qsnap: [u32; 8],
    sh: Shadow,
    trace: Vec<Op>,
}

impl<'a> World<'a> {
    fn new(rows: &'a mut [FrameMeta]) -> World<'a> {
        let ledger = make_ledger(rows);
        let mut book = Custody::<4>::new(1).unwrap();
        let root = book.register::<8>(&ledger, Owner::Root, 1, &IDS).unwrap();
        let cpu1 = book.register::<4>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
        let cpu2 = book.register::<4>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
        book.bind_group_quota(0, 1, 4, 4).unwrap();
        let g1 = GroupDelegation {
            group: 0,
            generation: 1,
            pages: 2,
            credits: 2,
        };
        let g2 = GroupDelegation {
            group: 0,
            generation: 1,
            pages: 2,
            credits: 2,
        };
        let (q1p, q1c) = book.register_shard_quotas(&cpu1, 1, &[g1]).unwrap();
        let (q2p, q2c) = book.register_shard_quotas(&cpu2, 2, &[g2]).unwrap();
        let qsnap = [
            q1p.physical_free(),
            q1p.group_free(0, 1).unwrap(),
            q1c.physical_free(),
            q1c.group_free(0, 1).unwrap(),
            q2p.physical_free(),
            q2p.group_free(0, 1).unwrap(),
            q2c.physical_free(),
            q2c.group_free(0, 1).unwrap(),
        ];
        let sh = Shadow {
            stack: [IDS.to_vec(), Vec::new(), Vec::new()],
            owned: [WORLD, 0, 0],
            seq: [root.sequence(), cpu1.sequence(), cpu2.sequence()],
            bgen: book.generation(),
            high: 0,
            recs: Vec::new(),
            bind: [None, None],
            owner: [Owner::Root; WORLD],
            retired: 0,
        };
        World {
            ledger,
            book,
            root,
            cpu1,
            cpu2,
            root_tok: std::array::from_fn(|_| None),
            cpu1_tok: std::array::from_fn(|_| None),
            cpu2_tok: std::array::from_fn(|_| None),
            root_q: [false; 8],
            cpu1_q: [false; 4],
            cpu2_q: [false; 4],
            q1p,
            q1c,
            q2p,
            q2c,
            qsnap,
            sh,
            trace: Vec::new(),
        }
    }

    // -- pool accessors (root is FreePool<8>, shards FreePool<4>) ------------

    fn pool_free(&self, p: PoolId) -> usize {
        match p {
            PoolId::Root => self.root.free(),
            PoolId::Cpu1 => self.cpu1.free(),
            PoolId::Cpu2 => self.cpu2.free(),
        }
    }
    fn pool_owned(&self, p: PoolId) -> usize {
        match p {
            PoolId::Root => self.root.owned(),
            PoolId::Cpu1 => self.cpu1.owned(),
            PoolId::Cpu2 => self.cpu2.owned(),
        }
    }
    fn pool_seq(&self, p: PoolId) -> u64 {
        match p {
            PoolId::Root => self.root.sequence(),
            PoolId::Cpu1 => self.cpu1.sequence(),
            PoolId::Cpu2 => self.cpu2.sequence(),
        }
    }
    fn pool_tail(&self, p: PoolId, n: usize) -> Result<Batch, Error> {
        match p {
            PoolId::Root => self.root.tail(n),
            PoolId::Cpu1 => self.cpu1.tail(n),
            PoolId::Cpu2 => self.cpu2.tail(n),
        }
    }
    fn pool_identity(&self, p: PoolId) -> PoolIdentity {
        match p {
            PoolId::Root => self.root.identity(),
            PoolId::Cpu1 => self.cpu1.identity(),
            PoolId::Cpu2 => self.cpu2.identity(),
        }
    }
    fn tok(&mut self, p: PoolId) -> &mut [Option<LocalPage>] {
        match p {
            PoolId::Root => &mut self.root_tok[..],
            PoolId::Cpu1 => &mut self.cpu1_tok[..],
            PoolId::Cpu2 => &mut self.cpu2_tok[..],
        }
    }
    fn qflag(&mut self, p: PoolId) -> &mut [bool] {
        match p {
            PoolId::Root => &mut self.root_q[..],
            PoolId::Cpu1 => &mut self.cpu1_q[..],
            PoolId::Cpu2 => &mut self.cpu2_q[..],
        }
    }
    fn live_count(&self, p: PoolId) -> usize {
        match p {
            PoolId::Root => self.root_tok.iter().filter(|t| t.is_some()).count(),
            PoolId::Cpu1 => self.cpu1_tok.iter().filter(|t| t.is_some()).count(),
            PoolId::Cpu2 => self.cpu2_tok.iter().filter(|t| t.is_some()).count(),
        }
    }
    fn do_reserve(&mut self, p: PoolId) -> Result<LocalPage, Error> {
        match p {
            PoolId::Root => self.root.reserve(&mut self.ledger, ACTOR),
            PoolId::Cpu1 => self.cpu1.reserve(&mut self.ledger, ACTOR),
            PoolId::Cpu2 => self.cpu2.reserve(&mut self.ledger, ACTOR),
        }
    }
    fn do_reclaim(
        &mut self,
        p: PoolId,
        slot: &mut Option<LocalPage>,
        ok: bool,
    ) -> Result<(), Error> {
        let verify = move |_pa: u64| if ok { Ok(()) } else { Err(Error::Unknown) };
        match p {
            PoolId::Root => self.root.reclaim(&mut self.ledger, slot, verify),
            PoolId::Cpu1 => self.cpu1.reclaim(&mut self.ledger, slot, verify),
            PoolId::Cpu2 => self.cpu2.reclaim(&mut self.ledger, slot, verify),
        }
    }
    fn do_export(
        &mut self,
        id: u64,
        src: PoolId,
        dst: PoolId,
        batch: Batch,
    ) -> Result<Receipt, Error> {
        let target = self.pool_identity(dst);
        match src {
            PoolId::Root => self
                .book
                .export(&self.ledger, id, &mut self.root, target, batch),
            PoolId::Cpu1 => self
                .book
                .export(&self.ledger, id, &mut self.cpu1, target, batch),
            PoolId::Cpu2 => self
                .book
                .export(&self.ledger, id, &mut self.cpu2, target, batch),
        }
    }
    fn do_import(&mut self, id: u64, dst: PoolId) -> Result<Receipt, Error> {
        match dst {
            PoolId::Root => self.book.import(&self.ledger, id, &mut self.root),
            PoolId::Cpu1 => self.book.import(&self.ledger, id, &mut self.cpu1),
            PoolId::Cpu2 => self.book.import(&self.ledger, id, &mut self.cpu2),
        }
    }
    fn do_cancel(&mut self, id: u64, dst: PoolId) -> Result<Receipt, Error> {
        match dst {
            PoolId::Root => self.book.cancel(&self.ledger, id, &mut self.root),
            PoolId::Cpu1 => self.book.cancel(&self.ledger, id, &mut self.cpu1),
            PoolId::Cpu2 => self.book.cancel(&self.ledger, id, &mut self.cpu2),
        }
    }
    fn do_reconcile(&mut self, id: u64, dst: PoolId, ok: bool) -> Result<Receipt, Error> {
        let verify = move || if ok { Ok(()) } else { Err(Error::Unknown) };
        match dst {
            PoolId::Root => self
                .book
                .reconcile_cancel(&self.ledger, id, &mut self.root, verify),
            PoolId::Cpu1 => self
                .book
                .reconcile_cancel(&self.ledger, id, &mut self.cpu1, verify),
            PoolId::Cpu2 => self
                .book
                .reconcile_cancel(&self.ledger, id, &mut self.cpu2, verify),
        }
    }

    fn resolve(&self, r: TRef) -> u64 {
        match r {
            TRef::Sym(rec) => match rec {
                Rec::A => self.sh.bind[0].unwrap_or(u64::MAX),
                Rec::B => self.sh.bind[1].unwrap_or(u64::MAX),
                Rec::None => u64::MAX,
            },
            TRef::Tid(t) => t,
        }
    }
    fn find_rec(&self, tid: u64) -> Option<&SRec> {
        self.sh.recs.iter().find(|r| r.tid == tid)
    }
    fn id_index(id: u32) -> usize {
        (id - START) as usize
    }

    // -- shadow expectations -------------------------------------------------

    fn expect_free(&self, id: u32) -> bool {
        if self.sh.stack.iter().any(|s| s.contains(&id)) {
            return true;
        }
        self.sh.recs.iter().any(|r| {
            !r.acked && matches!(r.state, State::Pending | State::Unknown) && r.batch.contains(&id)
        })
    }

    fn expect_owner(&self, id: u32) -> Owner {
        for (p, s) in self.sh.stack.iter().enumerate() {
            if s.contains(&id) {
                return [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2][p].owner();
            }
        }
        for r in &self.sh.recs {
            if !r.acked
                && matches!(r.state, State::Pending | State::Unknown)
                && r.batch.contains(&id)
            {
                return r.src.owner();
            }
        }
        // live token (owner unchanged by reserve/reclaim) or retired
        for p in [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2] {
            let toks: &[Option<LocalPage>] = match p {
                PoolId::Root => &self.root_tok[..],
                PoolId::Cpu1 => &self.cpu1_tok[..],
                PoolId::Cpu2 => &self.cpu2_tok[..],
            };
            if toks
                .iter()
                .any(|t| t.as_ref().is_some_and(|lp| lp.handle().index() == id))
            {
                return p.owner();
            }
        }
        // retired id keeps its last delegation owner; derive from records
        self.sh
            .recs
            .iter()
            .rev()
            .find(|r| r.batch.contains(&id))
            .map(|r| r.landed.unwrap_or(r.src).owner())
            .unwrap_or(Owner::Root)
    }

    // -- snapshots for I6 ----------------------------------------------------

    fn snap(&self) -> Snap {
        let mut recq = [None; 8];
        for tid in 1..=8u64 {
            if let Ok(r) = self.book.query(tid) {
                recq[(tid - 1) as usize] = Some((r.state(), r.batch()));
            }
        }
        let mut exact = [false; WORLD];
        let mut owner = [Owner::Root; WORLD];
        for (i, &id) in IDS.iter().enumerate() {
            exact[i] = self.ledger.exact_free(id).unwrap();
            owner[i] = self.book.owner(id).unwrap();
        }
        Snap {
            free: [
                self.pool_free(PoolId::Root),
                self.pool_free(PoolId::Cpu1),
                self.pool_free(PoolId::Cpu2),
            ],
            owned: [
                self.pool_owned(PoolId::Root),
                self.pool_owned(PoolId::Cpu1),
                self.pool_owned(PoolId::Cpu2),
            ],
            seq: [
                self.pool_seq(PoolId::Root),
                self.pool_seq(PoolId::Cpu1),
                self.pool_seq(PoolId::Cpu2),
            ],
            bgen: self.book.generation(),
            exact,
            owner,
            recq,
            q: [
                self.q1p.physical_free(),
                self.q1p.group_free(0, 1).unwrap(),
                self.q1c.physical_free(),
                self.q1c.group_free(0, 1).unwrap(),
                self.q2p.physical_free(),
                self.q2p.group_free(0, 1).unwrap(),
                self.q2c.physical_free(),
                self.q2c.group_free(0, 1).unwrap(),
            ],
        }
    }

    fn assert_same(&self, s: &Snap) {
        let now = self.snap();
        assert_eq!(
            now.free, s.free,
            "I6 free changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.owned, s.owned,
            "I6 owned changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.seq, s.seq,
            "I6 seq changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.bgen, s.bgen,
            "I6 book gen changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.exact, s.exact,
            "I6 exact_free changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.owner, s.owner,
            "I6 owner changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.recq, s.recq,
            "I6 record state changed on Err; trace {:?}",
            self.trace
        );
        assert_eq!(
            now.q, s.q,
            "I6 quota changed on Err; trace {:?}",
            self.trace
        );
    }

    // -- per-step invariant verification ------------------------------------

    fn check(&self) {
        let t = &self.trace;
        // per-pool counters match shadow + I1 per-pool conservation
        for p in [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2] {
            let i = p.idx();
            assert_eq!(
                self.pool_free(p),
                self.sh.stack[i].len(),
                "free mismatch {p:?} trace {t:?}"
            );
            assert_eq!(
                self.pool_owned(p),
                self.sh.owned[i],
                "owned mismatch {p:?} trace {t:?}"
            );
            assert_eq!(
                self.pool_seq(p),
                self.sh.seq[i],
                "seq mismatch {p:?} trace {t:?}"
            );
            assert_eq!(
                self.pool_free(p) + self.live_count(p),
                self.pool_owned(p),
                "I1 per-pool free+live==owned violated {p:?} trace {t:?}"
            );
            // tail cross-check validates the exact free-stack contents/order
            let free = self.pool_free(p);
            for k in 1..=free {
                let mut top = self.sh.stack[i][self.sh.stack[i].len() - k..].to_vec();
                top.sort_unstable();
                assert_eq!(
                    self.pool_tail(p, k),
                    Batch::new(&top),
                    "tail({k}) mismatch {p:?} trace {t:?}"
                );
            }
        }
        // global physical conservation: Σ owned + Σ X + retired == WORLD
        let x: usize = self
            .sh
            .recs
            .iter()
            .filter(|r| !r.acked && matches!(r.state, State::Pending | State::Unknown))
            .map(|r| r.batch.len())
            .sum();
        let owned_sum: usize = (0..3)
            .map(|i| self.pool_owned([PoolId::Root, PoolId::Cpu1, PoolId::Cpu2][i]))
            .sum();
        assert_eq!(
            owned_sum + x + self.sh.retired,
            WORLD,
            "I1 global conservation violated trace {t:?}"
        );
        // book generation
        assert_eq!(
            self.book.generation(),
            self.sh.bgen,
            "book gen mismatch trace {t:?}"
        );
        // per-id physical free + delegation owner
        for (i, &id) in IDS.iter().enumerate() {
            assert_eq!(
                self.ledger.exact_free(id),
                Ok(self.expect_free(id)),
                "exact_free mismatch id {id} trace {t:?}"
            );
            assert_eq!(
                self.book.owner(id),
                Ok(self.sh.owner[i]),
                "owner mismatch id {id} trace {t:?}"
            );
            // independent derivation of the shadow owner from stacks/X/tokens
            assert_eq!(
                self.sh.owner[i],
                self.expect_owner(id),
                "shadow owner derivation mismatch id {id} trace {t:?}"
            );
        }
        // record states + batches; X ids in NO free list (I4)
        for r in &self.sh.recs {
            if r.acked {
                assert_eq!(
                    self.book.query(r.tid),
                    Err(Error::Stale),
                    "acked record query trace {t:?}"
                );
            } else {
                let real = self.book.query(r.tid).unwrap();
                assert_eq!(
                    real.state(),
                    r.state,
                    "record state tid {} trace {t:?}",
                    r.tid
                );
                assert_eq!(
                    real.batch().ids(),
                    &r.batch[..],
                    "record batch tid {} trace {t:?}",
                    r.tid
                );
                if matches!(r.state, State::Pending | State::Unknown) {
                    for &id in &r.batch {
                        assert!(
                            !self.sh.stack.iter().any(|s| s.contains(&id)),
                            "I4 X id {id} present in a free stack trace {t:?}"
                        );
                        assert_eq!(
                            self.book.owner(id),
                            Ok(r.src.owner()),
                            "I4 X owner trace {t:?}"
                        );
                    }
                }
            }
        }
        // quota isolation: raw physical/custody ops never disturb registered quotas
        let q = [
            self.q1p.physical_free(),
            self.q1p.group_free(0, 1).unwrap(),
            self.q1c.physical_free(),
            self.q1c.group_free(0, 1).unwrap(),
            self.q2p.physical_free(),
            self.q2p.group_free(0, 1).unwrap(),
            self.q2c.physical_free(),
            self.q2c.group_free(0, 1).unwrap(),
        ];
        assert_eq!(q, self.qsnap, "quota isolation violated trace {t:?}");
    }

    fn check_final(&self) {
        let inv = self.ledger.inventory().unwrap();
        let live_not_q: u32 = [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2]
            .iter()
            .map(|&p| {
                let toks: &[Option<LocalPage>] = match p {
                    PoolId::Root => &self.root_tok[..],
                    PoolId::Cpu1 => &self.cpu1_tok[..],
                    PoolId::Cpu2 => &self.cpu2_tok[..],
                };
                let qf: &[bool] = match p {
                    PoolId::Root => &self.root_q[..],
                    PoolId::Cpu1 => &self.cpu1_q[..],
                    PoolId::Cpu2 => &self.cpu2_q[..],
                };
                toks.iter()
                    .zip(qf.iter())
                    .filter(|(t, q)| t.is_some() && !**q)
                    .count() as u32
            })
            .sum();
        let live_q: u32 = [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2]
            .iter()
            .map(|&p| {
                let toks: &[Option<LocalPage>] = match p {
                    PoolId::Root => &self.root_tok[..],
                    PoolId::Cpu1 => &self.cpu1_tok[..],
                    PoolId::Cpu2 => &self.cpu2_tok[..],
                };
                let qf: &[bool] = match p {
                    PoolId::Root => &self.root_q[..],
                    PoolId::Cpu1 => &self.cpu1_q[..],
                    PoolId::Cpu2 => &self.cpu2_q[..],
                };
                toks.iter()
                    .zip(qf.iter())
                    .filter(|(t, q)| t.is_some() && **q)
                    .count() as u32
            })
            .sum();
        let retired = self.sh.retired as u32;
        assert_eq!(
            inv.free + inv.reserved + inv.allocated + inv.quarantined + inv.permanent,
            COUNT as u32,
            "ledger-wide sum != COUNT trace {:?}",
            self.trace
        );
        assert_eq!(
            inv.allocated, 0,
            "unexpected allocated trace {:?}",
            self.trace
        );
        assert_eq!(
            inv.reserved, live_not_q,
            "reserved mismatch trace {:?}",
            self.trace
        );
        assert_eq!(
            inv.quarantined, live_q,
            "quarantined mismatch trace {:?}",
            self.trace
        );
        assert_eq!(
            inv.permanent,
            BASE_PERMANENT + retired,
            "permanent mismatch trace {:?}",
            self.trace
        );
        assert_eq!(
            inv.free,
            COUNT as u32 - BASE_PERMANENT - retired - live_not_q - live_q,
            "free mismatch trace {:?}",
            self.trace
        );
    }

    fn fingerprint(&self) -> Fingerprint {
        let mut tokens = Vec::new();
        for p in [PoolId::Root, PoolId::Cpu1, PoolId::Cpu2] {
            let toks: &[Option<LocalPage>] = match p {
                PoolId::Root => &self.root_tok[..],
                PoolId::Cpu1 => &self.cpu1_tok[..],
                PoolId::Cpu2 => &self.cpu2_tok[..],
            };
            let qf: &[bool] = match p {
                PoolId::Root => &self.root_q[..],
                PoolId::Cpu1 => &self.cpu1_q[..],
                PoolId::Cpu2 => &self.cpu2_q[..],
            };
            for (t, q) in toks.iter().zip(qf.iter()) {
                if let Some(lp) = t {
                    tokens.push((p as u8, lp.handle().index(), lp.handle().generation(), *q));
                }
            }
        }
        Fingerprint {
            stack: self.sh.stack.clone(),
            owned: self.sh.owned,
            seq: self.sh.seq,
            bgen: self.sh.bgen,
            high: self.sh.high,
            recs: self
                .sh
                .recs
                .iter()
                .map(|r| {
                    (
                        r.tid,
                        r.src as u8,
                        r.dst as u8,
                        r.batch.clone(),
                        r.state as u8,
                        r.landed.map(|p| p as u8),
                        r.acked,
                    )
                })
                .collect(),
            bind: self.sh.bind,
            owner: std::array::from_fn(|i| self.sh.owner[i] as u8),
            retired: self.sh.retired,
            tokens,
        }
    }

    // -- shadow effect helpers (documented public contract on Ok) -----------

    fn land_shadow(&mut self, tid: u64, dst: PoolId, terminal: State) {
        let n;
        let batch;
        let src;
        {
            let r = self.sh.recs.iter_mut().find(|r| r.tid == tid).unwrap();
            n = r.batch.len();
            batch = r.batch.clone();
            src = r.src;
            r.state = terminal;
            r.landed = Some(dst);
        }
        let di = dst.idx();
        self.sh.stack[di].extend_from_slice(&batch);
        self.sh.owned[di] += n;
        self.sh.seq[di] += 1;
        self.sh.bgen += 1;
        if src.owner() != dst.owner() {
            for &id in &batch {
                self.sh.owner[Self::id_index(id)] = dst.owner();
            }
        }
    }

    // -- the step engine -----------------------------------------------------

    fn step(&mut self, op: Op) {
        self.trace.push(op);
        match op {
            Op::Reserve(p) => {
                let snap = self.snap();
                let res = self.do_reserve(p);
                match res {
                    Ok(page) => {
                        let id = page.handle().index();
                        let pi = p.idx();
                        let predicted = *self.sh.stack[pi].last().unwrap();
                        assert_eq!(
                            id, predicted,
                            "reserve id != stack top trace {:?}",
                            self.trace
                        );
                        self.sh.stack[pi].pop();
                        self.sh.seq[pi] += 1;
                        let slot = self.tok(p).iter().position(|t| t.is_none()).unwrap();
                        self.tok(p)[slot] = Some(page);
                        self.qflag(p)[slot] = false;
                    }
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::Reclaim(p, ok) => {
                let live = self.tok(p).iter().position(|t| t.is_some());
                match live {
                    Some(slot) => {
                        let h = self.tok(p)[slot].as_ref().unwrap().handle();
                        self.ledger.quarantine(h).unwrap();
                        self.qflag(p)[slot] = true;
                        let snap = self.snap();
                        // Move the token into a local so the reclaim call can
                        // borrow `self` (ledger + pool) and the token disjointly.
                        let mut page_opt = self.tok(p)[slot].take();
                        let res = self.do_reclaim(p, &mut page_opt, ok);
                        self.tok(p)[slot] = page_opt;
                        match res {
                            Ok(()) => {
                                let pi = p.idx();
                                self.sh.seq[pi] += 1;
                                if h.generation() == u64::MAX {
                                    self.sh.owned[pi] -= 1;
                                    self.sh.retired += 1;
                                } else {
                                    self.sh.stack[pi].push(h.index());
                                }
                                self.qflag(p)[slot] = false;
                            }
                            Err(_) => self.assert_same(&snap),
                        }
                    }
                    None => {
                        let snap = self.snap();
                        let mut none: Option<LocalPage> = None;
                        let res = self.do_reclaim(p, &mut none, ok);
                        assert!(
                            res.is_err(),
                            "reclaim with no token must Err trace {:?}",
                            self.trace
                        );
                        self.assert_same(&snap);
                    }
                }
            }
            Op::Export(src, dst, n, rec) => {
                let tid = self.sh.high + 1;
                let snap = self.snap();
                let batch_res = self.pool_tail(src, n as usize);
                let res = match batch_res {
                    Ok(batch) => self.do_export(tid, src, dst, batch),
                    Err(_) => Err(Error::Invalid),
                };
                match res {
                    Ok(receipt) => {
                        let si = src.idx();
                        let len = self.sh.stack[si].len();
                        let batch = receipt.batch();
                        let ids = batch.ids().to_vec();
                        let mut top = self.sh.stack[si][len - ids.len()..].to_vec();
                        top.sort_unstable();
                        assert_eq!(
                            ids, top,
                            "export batch != source tail trace {:?}",
                            self.trace
                        );
                        self.sh.stack[si].truncate(len - ids.len());
                        self.sh.owned[si] -= ids.len();
                        self.sh.seq[si] += 1;
                        self.sh.bgen += 1;
                        self.sh.high = tid;
                        self.sh.recs.push(SRec {
                            tid,
                            src,
                            dst,
                            batch: ids,
                            state: State::Pending,
                            landed: None,
                            acked: false,
                        });
                        match rec {
                            Rec::A => self.sh.bind[0] = Some(tid),
                            Rec::B => self.sh.bind[1] = Some(tid),
                            Rec::None => {}
                        }
                    }
                    Err(_) => self.assert_same(&snap),
                }
            }
            // Import and its terminal-idempotency replay are the same public
            // call: a still-Pending record lands, a terminal one replays inert.
            Op::Import(r) | Op::ReplayImport(r) => {
                let tid = self.resolve(r);
                let dst = self.find_rec(tid).map(|x| x.dst).unwrap_or(PoolId::Cpu1);
                let prior = self.find_rec(tid).map(|x| (x.state, x.landed, x.acked));
                let snap = self.snap();
                let res = self.do_import(tid, dst);
                match res {
                    Ok(_) => match prior {
                        Some((State::Pending, _, false)) => {
                            self.land_shadow(tid, dst, State::Imported)
                        }
                        Some((State::Imported, Some(l), false)) if l == dst => {}
                        other => panic!(
                            "unexpected import Ok prior {other:?} trace {:?}",
                            self.trace
                        ),
                    },
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::Cancel(r) | Op::ReplayCancel(r) => {
                let tid = self.resolve(r);
                let dst = self.find_rec(tid).map(|x| x.src).unwrap_or(PoolId::Root);
                let prior = self.find_rec(tid).map(|x| (x.state, x.landed, x.acked));
                let snap = self.snap();
                let res = self.do_cancel(tid, dst);
                match res {
                    Ok(_) => match prior {
                        Some((State::Pending, _, false)) => {
                            self.land_shadow(tid, dst, State::Cancelled)
                        }
                        Some((State::Cancelled, Some(l), false)) if l == dst => {}
                        other => panic!(
                            "unexpected cancel Ok prior {other:?} trace {:?}",
                            self.trace
                        ),
                    },
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::MarkUnknown(r) => {
                let tid = self.resolve(r);
                let prior = self.find_rec(tid).map(|x| (x.state, x.acked));
                let snap = self.snap();
                let res = self.book.mark_unknown(tid);
                match res {
                    Ok(()) => match prior {
                        Some((State::Pending, false)) => {
                            self.sh
                                .recs
                                .iter_mut()
                                .find(|x| x.tid == tid)
                                .unwrap()
                                .state = State::Unknown;
                            self.sh.bgen += 1;
                        }
                        Some((State::Unknown, false)) => {}
                        other => panic!(
                            "unexpected mark_unknown Ok prior {other:?} trace {:?}",
                            self.trace
                        ),
                    },
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::Reconcile(r, ok) => {
                let tid = self.resolve(r);
                let dst = self.find_rec(tid).map(|x| x.src).unwrap_or(PoolId::Root);
                let prior = self.find_rec(tid).map(|x| (x.state, x.landed, x.acked));
                let snap = self.snap();
                let res = self.do_reconcile(tid, dst, ok);
                match res {
                    Ok(_) => match prior {
                        Some((State::Unknown, _, false)) if ok => {
                            self.land_shadow(tid, dst, State::Cancelled)
                        }
                        Some((State::Cancelled, Some(l), false)) if l == dst => {}
                        other => panic!(
                            "unexpected reconcile Ok prior {other:?} ok {ok} trace {:?}",
                            self.trace
                        ),
                    },
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::Ack(r) => {
                let tid = self.resolve(r);
                let prior = self.find_rec(tid).map(|x| (x.state, x.acked));
                let snap = self.snap();
                let res = self.book.ack(tid);
                match res {
                    Ok(()) => {
                        assert!(
                            matches!(prior, Some((State::Imported | State::Cancelled, false))),
                            "ack Ok on non-terminal trace {:?}",
                            self.trace
                        );
                        self.sh
                            .recs
                            .iter_mut()
                            .find(|x| x.tid == tid)
                            .unwrap()
                            .acked = true;
                        self.sh.bgen += 1;
                    }
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::ReplayExport(r, same) => {
                let tid = self.resolve(r);
                let rec = self.find_rec(tid).filter(|x| !x.acked).cloned();
                let snap = self.snap();
                let res = match &rec {
                    Some(x) => {
                        let dst = if same {
                            x.dst
                        } else {
                            PoolId::other(x.src, x.dst)
                        };
                        let batch = Batch::new(&x.batch).unwrap();
                        self.do_export(tid, x.src, dst, batch)
                    }
                    None => {
                        let batch = Batch::new(&[IDS[0]]).unwrap();
                        self.do_export(tid, PoolId::Root, PoolId::Cpu1, batch)
                    }
                };
                match res {
                    // A genuine replay returns the original receipt with no
                    // effect. It must never create a fresh record.
                    Ok(_) => assert!(
                        rec.is_some(),
                        "replay export created a fresh record trace {:?}",
                        self.trace
                    ),
                    Err(_) => self.assert_same(&snap),
                }
            }
            Op::DoubleReclaim(p) => {
                let snap = self.snap();
                let mut none: Option<LocalPage> = None;
                let res = self.do_reclaim(p, &mut none, true);
                assert_eq!(
                    res,
                    Err(Error::Stale),
                    "double reclaim must be Stale trace {:?}",
                    self.trace
                );
                self.assert_same(&snap);
            }
            Op::Tail(p, n) => {
                let snap = self.snap();
                let res = self.pool_tail(p, n as usize);
                let pi = p.idx();
                let free = self.sh.stack[pi].len();
                let expect = if n as usize == 0 || n as usize > free {
                    Err(Error::Invalid)
                } else {
                    let mut top = self.sh.stack[pi][free - n as usize..].to_vec();
                    top.sort_unstable();
                    Batch::new(&top)
                };
                assert_eq!(res, expect, "tail op mismatch trace {:?}", self.trace);
                self.assert_same(&snap);
            }
        }
        self.check();
    }
}

// ---------------------------------------------------------------------------
// Exhaustive permutation driver
// ---------------------------------------------------------------------------

fn next_permutation(v: &mut [Op]) -> bool {
    let n = v.len();
    if n < 2 {
        return false;
    }
    let mut i = n - 1;
    while i > 0 && v[i - 1] >= v[i] {
        i -= 1;
    }
    if i == 0 {
        return false;
    }
    let mut j = n - 1;
    while v[j] <= v[i - 1] {
        j -= 1;
    }
    v.swap(i - 1, j);
    v[i..].reverse();
    true
}

/// Run every distinct permutation of `ops` on a fresh World (reusing `rows`).
/// Returns the number of permutations executed.
fn run_multiset(rows: &mut [FrameMeta], ops: &mut [Op]) -> usize {
    ops.sort_unstable();
    let mut count = 0usize;
    loop {
        rows.fill(FrameMeta::ZERO);
        {
            let mut w = World::new(rows);
            for &op in ops.iter() {
                w.step(op);
            }
            w.check_final();
        }
        count += 1;
        if !next_permutation(ops) {
            break;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Bounded dedup DFS driver
// ---------------------------------------------------------------------------

struct DfsStats {
    worlds: usize,
    edges: usize,
    dedup: usize,
    states: usize,
    max_depth_reached: usize,
}

fn run_dfs(rows: &mut [FrameMeta], alphabet: &[Op], max_depth: usize, budget: usize) -> DfsStats {
    let mut seen: HashSet<Fingerprint> = HashSet::new();
    rows.fill(FrameMeta::ZERO);
    let mut worlds = 1usize;
    {
        let w = World::new(rows);
        seen.insert(w.fingerprint());
    }
    let mut frontier: Vec<Vec<Op>> = vec![Vec::new()];
    let mut edges = 0usize;
    let mut dedup = 0usize;
    let mut states = 1usize;
    let mut max_depth_reached = 0usize;
    while let Some(path) = frontier.pop() {
        if path.len() >= max_depth {
            continue;
        }
        for &op in alphabet {
            if worlds >= budget {
                return DfsStats {
                    worlds,
                    edges,
                    dedup,
                    states,
                    max_depth_reached,
                };
            }
            let mut child = path.clone();
            child.push(op);
            rows.fill(FrameMeta::ZERO);
            let fp;
            {
                let mut w = World::new(rows);
                worlds += 1;
                for &o in &child {
                    w.step(o);
                }
                fp = w.fingerprint();
            }
            edges += 1;
            max_depth_reached = max_depth_reached.max(child.len());
            if seen.contains(&fp) {
                dedup += 1;
            } else {
                seen.insert(fp);
                states += 1;
                if child.len() < max_depth {
                    frontier.push(child);
                }
            }
        }
    }
    DfsStats {
        worlds,
        edges,
        dedup,
        states,
        max_depth_reached,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Race: export → {import, cancel, mark_unknown} → reconcile → ack.
/// All 720 serializations of the 6-op multiset.
#[test]
fn exhaustive_export_import_cancel_unknown_reconcile_race() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::Import(TRef::Sym(Rec::A)),
        Op::Cancel(TRef::Sym(Rec::A)),
        Op::MarkUnknown(TRef::Sym(Rec::A)),
        Op::Reconcile(TRef::Sym(Rec::A), true),
        Op::Ack(TRef::Sym(Rec::A)),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 720);
    println!("MC M1 export/import/cancel/unknown/reconcile/ack: {n} permutations");
}

/// Race: local reserve → reclaim(ok/fail) → double-reclaim → tail on the root
/// pool. All 120 serializations of the 5-op (distinct) multiset. Re-reserve
/// ordering is additionally covered by M3, the DFS and the local-UNKNOWN witness.
#[test]
fn exhaustive_local_reserve_reclaim_rereserve() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Reserve(PoolId::Root),
        Op::Reclaim(PoolId::Root, true),
        Op::Reclaim(PoolId::Root, false),
        Op::DoubleReclaim(PoolId::Root),
        Op::Tail(PoolId::Root, 1),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 120);
    println!("MC M2 reserve/reclaim(ok/fail)/double-reclaim/tail: {n} permutations");
}

/// Race: cross-shard transfer with local consumption and cancel.
/// root→cpu1 export/import, cpu1 reserve/reclaim, cpu1→cpu2 export/import/cancel.
/// All 720 serializations of the 6-op multiset.
#[test]
fn exhaustive_cross_shard_transfer_and_local_consumption() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::Import(TRef::Sym(Rec::A)),
        Op::Reserve(PoolId::Cpu1),
        Op::Reclaim(PoolId::Cpu1, true),
        Op::Export(PoolId::Cpu1, PoolId::Cpu2, 1, Rec::B),
        Op::Cancel(TRef::Sym(Rec::B)),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 720);
    println!("MC M3 cross-shard transfer + local consumption: {n} permutations");
}

/// Race: replay / double-release / double-grant attempts interleaved with
/// fresh ops. All 720 serializations of the 6-op multiset.
#[test]
fn exhaustive_replay_double_release_double_grant() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::ReplayExport(TRef::Sym(Rec::A), false),
        Op::Import(TRef::Sym(Rec::A)),
        Op::ReplayImport(TRef::Sym(Rec::A)),
        Op::DoubleReclaim(PoolId::Cpu1),
        Op::Ack(TRef::Sym(Rec::A)),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 720);
    println!("MC M4 replay/double-release/double-grant: {n} permutations");
}

/// Race: UNKNOWN transfer cannot be released without proof; failing verify
/// retains every charge; only verify-Ok reconcile lands. All 720 serializations.
#[test]
fn exhaustive_unknown_not_released_early() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::MarkUnknown(TRef::Sym(Rec::A)),
        Op::Import(TRef::Sym(Rec::A)),
        Op::Reconcile(TRef::Sym(Rec::A), false),
        Op::Reconcile(TRef::Sym(Rec::A), true),
        Op::Cancel(TRef::Sym(Rec::A)),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 720);
    println!("MC M5 UNKNOWN early-release attempts: {n} permutations");
}

/// Race: cancel terminal idempotency + ack + high-water reissue rejection.
/// All 120 serializations of the 5-op (distinct) multiset.
#[test]
fn exhaustive_cancel_replay_ack_reissue() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut ops = vec![
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::Cancel(TRef::Sym(Rec::A)),
        Op::ReplayCancel(TRef::Sym(Rec::A)),
        Op::Ack(TRef::Sym(Rec::A)),
        Op::ReplayExport(TRef::Sym(Rec::A), true),
    ];
    let n = run_multiset(&mut rows, &mut ops);
    assert_eq!(n, 120);
    println!("MC M6 cancel-replay/ack/reissue: {n} permutations");
}

/// Bounded DFS over open-ended interleavings with state-fingerprint dedup.
#[test]
fn bounded_dfs_open_ended_interleavings() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let alphabet = [
        Op::Reserve(PoolId::Root),
        Op::Reserve(PoolId::Cpu1),
        Op::Reclaim(PoolId::Root, true),
        Op::Reclaim(PoolId::Cpu1, true),
        Op::Reclaim(PoolId::Cpu1, false),
        Op::Export(PoolId::Root, PoolId::Cpu1, 1, Rec::None),
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::None),
        Op::Export(PoolId::Cpu1, PoolId::Cpu2, 1, Rec::None),
        Op::Import(TRef::Tid(1)),
        Op::Cancel(TRef::Tid(1)),
        Op::MarkUnknown(TRef::Tid(1)),
        Op::Reconcile(TRef::Tid(1), true),
        Op::Ack(TRef::Tid(1)),
    ];
    let stats = run_dfs(&mut rows, &alphabet, 6, 24000);
    assert!(
        stats.states > 100,
        "DFS explored too few states: {}",
        stats.states
    );
    assert!(stats.dedup > 0, "DFS dedup never fired");
    assert_eq!(stats.max_depth_reached, 6);
    println!(
        "MC DFS: worlds={} edges={} dedup_hits={} unique_states={} max_depth={}",
        stats.worlds, stats.edges, stats.dedup, stats.states, stats.max_depth_reached
    );
}

/// Witness: shard→shard cancellation may return to ROOT (not only the source)
/// without double allocation, and the high-water forbids reissue after ack.
#[test]
fn witness_cancel_to_root_and_high_water_reissue() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    rows.fill(FrameMeta::ZERO);
    let mut w = World::new(&mut rows);
    let seq = [
        Op::Export(PoolId::Root, PoolId::Cpu1, 4, Rec::A),
        Op::Import(TRef::Sym(Rec::A)),
        Op::Export(PoolId::Cpu1, PoolId::Cpu2, 2, Rec::B),
        Op::Cancel(TRef::Sym(Rec::B)), // cancel to source cpu1
        Op::Ack(TRef::Sym(Rec::B)),
        Op::ReplayExport(TRef::Sym(Rec::B), true), // acked id reissue → Stale
    ];
    for op in seq {
        w.step(op);
    }
    // Explicit cancel-to-root path on a fresh transfer.
    w.step(Op::Export(PoolId::Cpu1, PoolId::Cpu2, 1, Rec::A));
    let tid = w.sh.high;
    // cancel directly to root (destination owner Root is permitted by finish)
    let res = w.do_cancel(tid, PoolId::Root);
    assert!(res.is_ok(), "cancel to root must succeed");
    w.land_shadow(tid, PoolId::Root, State::Cancelled);
    w.check();
    w.check_final();
    println!("MC witness cancel-to-root + high-water reissue: OK");
}

/// Witness: local UNKNOWN page (quarantined, failing verify) retains charge;
/// only verify-Ok reclaim returns it, and a second reclaim is Stale.
#[test]
fn witness_local_unknown_retains_charge() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    rows.fill(FrameMeta::ZERO);
    let mut w = World::new(&mut rows);
    for op in [
        Op::Export(PoolId::Root, PoolId::Cpu1, 2, Rec::A),
        Op::Import(TRef::Sym(Rec::A)),
        Op::Reserve(PoolId::Cpu1),
        Op::Reclaim(PoolId::Cpu1, false), // quarantine + failing verify → retains
        Op::Reclaim(PoolId::Cpu1, false), // still retained
        Op::Reclaim(PoolId::Cpu1, true),  // proof lands
        Op::DoubleReclaim(PoolId::Cpu1),  // consumed token → Stale
        Op::Reserve(PoolId::Cpu1),        // re-reserve same id, new generation
    ] {
        w.step(op);
    }
    w.check_final();
    println!("MC witness local UNKNOWN charge retention: OK");
}
