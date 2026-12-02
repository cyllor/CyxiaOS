#![cfg(feature = "v0301-candidate")]

//! F12 §7.5.1.1 / §7.2 双维资源账本守恒：有界穷举交错模型检查（DQ 路）。
//!
//! 被检系统 = 真实 `v0301_candidate::quota::LocalQuota`（物理容量维 + 主体配额维）
//! 及其与 `page_transfer::{FreePool, Custody}` / `frame_meta_v0199::Ledger` 的配对
//! 公开 API。本文件不重建、不修改任何实现；影子模型仅用于推导期望公开计数器，
//! 并在每一步（Ok 与 Err）后与真实公开计数器逐项比对。
//!
//! 覆盖声明（有界构型穷举 + 去重 DFS，非全状态空间证明）：
//!  * 会计世界：Page/Credit 两个 LocalQuota（new+bind_group，无物理池），
//!    固定操作多重集（size 5–6）的全排列 + 深度≤6 的状态指纹去重 DFS。
//!  * 配对世界：Custody<4> + FreePool<8>（Cpu1，6 真实 frame）+ 真实 Ledger，
//!    Page/Credit 经 register_shard_quotas 注册；固定多重集（size 5–6）全排列。
//!  * 定向场景：export/import/cancel/reconcile_cancel_pages 守恒、双片跨组之和、
//!    UNKNOWN 不提前释放、重复 request_id、陈旧 token、prepare 双维原子。
//!  原生多核真实并发运行证明仍属 G4；生产接入仍 OPEN_BY_DESIGN（L03-002）。
//!  终代际（u64::MAX）永久退役路径在公开 API 有界步数内不可达，由 crate 内
//!  final_gen_retirement_* 单元测试覆盖；本检查器影子模型保留该推导但不会触发。

use cyxia_contracts::{MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::{
    control_plane::{Error as QError, Identity},
    frame_meta_v0199::{
        COUNT, FrameMeta, Handle, Ledger, Owner as FrameOwner, PAGE, POOL_BYTES, RAM_BYTES,
        TABLE_BYTES,
    },
    security::{Error as FrameError, cap_record_v3::CapRecordV3},
    v0301_candidate::{
        capability::{AdmissionScope, FamilyRecord, ObjectAuthority, check_admission},
        page_transfer::{Custody, FreePool, State as TransferState},
        pages::Owner,
        quota::{
            GroupDelegation, LocalQuota, PageAdmission, PageAdmissionRequest, PageReservation,
            PrepareError, Resource, Token,
        },
    },
};
use std::collections::HashSet;

// ---------------------------------------------------------------------------
// 共享影子模型（仅推导期望公开计数器；真值始终来自真实公开 API）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum S {
    Free,
    Reserved,
    Active,
    Unknown,
}

#[derive(Clone, Copy)]
struct SlotSh {
    state: S,
    generation: u64,
    group: usize,
    #[allow(dead_code)] // 镜像真实 Slot.group_generation；组代际在本构型内恒定
    ggen: u64,
    phys: u32,
    quota: u32,
    req: Option<u64>,
}

impl SlotSh {
    const EMPTY: Self = Self {
        state: S::Free,
        generation: 0,
        group: 0,
        ggen: 0,
        phys: 0,
        quota: 0,
        req: None,
    };
}

#[derive(Clone, Copy)]
struct GroupSh {
    generation: u64,
    limit: u32,
}

#[derive(Clone)]
struct AcctSh {
    limit: u32,
    is_credit: bool,
    completion: u64,
    groups: [GroupSh; 16],
    slots: [SlotSh; 64],
}

impl AcctSh {
    fn new(limit: u32, is_credit: bool, completion: u64) -> Self {
        Self {
            limit,
            is_credit,
            completion,
            groups: [GroupSh {
                generation: 0,
                limit: 0,
            }; 16],
            slots: [SlotSh::EMPTY; 64],
        }
    }

    fn bind(&mut self, group: usize, generation: u64, limit: u32) {
        self.groups[group] = GroupSh { generation, limit };
    }

    fn phys_free(&self) -> u32 {
        self.limit
            - self
                .slots
                .iter()
                .filter(|s| s.state != S::Free)
                .map(|s| s.phys)
                .sum::<u32>()
    }

    fn group_free(&self, group: usize) -> u32 {
        self.groups[group].limit
            - self
                .slots
                .iter()
                .filter(|s| s.state != S::Free && s.group == group)
                .map(|s| s.quota)
                .sum::<u32>()
    }

    /// 镜像 prepare_with 的前置检查（步骤 1–8），返回首个 Quota 错误。
    fn prep_check(
        &self,
        slot: usize,
        group: usize,
        ggen: u64,
        phys: u32,
        quota: u32,
    ) -> Result<(), QError> {
        if quota == 0 || (self.is_credit && phys != 1) {
            return Err(QError::Invalid);
        }
        if group >= 16 {
            return Err(QError::Invalid);
        }
        if ggen == 0 || self.groups[group].generation != ggen {
            return Err(QError::Stale);
        }
        if slot >= 64 {
            return Err(QError::Invalid);
        }
        if self.is_credit && self.completion & (1u64 << slot) == 0 {
            return Err(QError::Denied);
        }
        if self.slots[slot].state != S::Free {
            return Err(QError::Busy);
        }
        if self.slots[slot].generation.checked_add(1).is_none() {
            return Err(QError::Exhausted);
        }
        if self.phys_free() < phys {
            return Err(QError::Exhausted);
        }
        if self.group_free(group) < quota {
            return Err(QError::Exhausted);
        }
        Ok(())
    }

    fn apply_prep(&mut self, slot: usize, group: usize, ggen: u64, phys: u32, quota: u32) {
        let generation = self.slots[slot].generation + 1;
        self.slots[slot] = SlotSh {
            state: S::Reserved,
            generation,
            group,
            ggen,
            phys,
            quota,
            req: None,
        };
    }

    /// 镜像 lookup：owner 匹配 + 槽非 Free + 代际匹配。
    fn lookup(&self, owner_match: bool, slot: usize, generation: u64) -> Result<SlotSh, QError> {
        if !owner_match || slot >= 64 {
            return Err(QError::Stale);
        }
        let s = self.slots[slot];
        if s.state == S::Free || s.generation != generation {
            return Err(QError::Stale);
        }
        Ok(s)
    }

    fn release(&mut self, slot: usize) {
        let generation = self.slots[slot].generation;
        // 终代际信用退役（有界公开 API 不可达；保留推导）。
        if self.is_credit && generation == u64::MAX {
            self.limit -= 1;
        }
        self.slots[slot] = SlotSh {
            generation,
            ..SlotSh::EMPTY
        };
    }
}

// ---------------------------------------------------------------------------
// 排列生成（多重集的所有不同排列；相同值相邻 + 同层跳过）
// ---------------------------------------------------------------------------

fn distinct_permutations<T: Clone + PartialEq>(items: &[T]) -> Vec<Vec<T>> {
    // 先按等价类分组，使相同 op 相邻，便于同层去重。
    let mut classes: Vec<T> = Vec::new();
    for it in items {
        if !classes.contains(it) {
            classes.push(it.clone());
        }
    }
    let mut ordered: Vec<T> = Vec::new();
    for c in &classes {
        for it in items {
            if it == c {
                ordered.push(it.clone());
            }
        }
    }
    let mut out = Vec::new();
    let mut used = vec![false; ordered.len()];
    let mut cur = Vec::with_capacity(ordered.len());
    fn rec<T: Clone + PartialEq>(
        items: &[T],
        used: &mut [bool],
        cur: &mut Vec<T>,
        out: &mut Vec<Vec<T>>,
    ) {
        if cur.len() == items.len() {
            out.push(cur.clone());
            return;
        }
        for i in 0..items.len() {
            if used[i] {
                continue;
            }
            if i > 0 && items[i] == items[i - 1] && !used[i - 1] {
                continue;
            }
            used[i] = true;
            cur.push(items[i].clone());
            rec(items, used, cur, out);
            cur.pop();
            used[i] = false;
        }
    }
    rec(&ordered, &mut used, &mut cur, &mut out);
    out
}

// ---------------------------------------------------------------------------
// 会计世界（无物理池）：LocalQuota Page + Credit，new + bind_group
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum AOp {
    Prep {
        credit: bool,
        slot: usize,
        group: usize,
        phys: u32,
        quota: u32,
    },
    PrepFail {
        credit: bool,
        slot: usize,
        group: usize,
        phys: u32,
        quota: u32,
    },
    Activate {
        credit: bool,
        slot: usize,
    },
    Unknown {
        credit: bool,
        slot: usize,
    },
    Rollback {
        credit: bool,
        slot: usize,
    },
    Complete {
        credit: bool,
        slot: usize,
        ok: bool,
    },
    ActivateStale {
        credit: bool,
        slot: usize,
    },
    RollbackStale {
        credit: bool,
        slot: usize,
    },
    CrossActivate {
        slot: usize,
    },
    CrossRollback {
        slot: usize,
    },
}

#[derive(Clone, Copy, Debug)]
enum TokenOp {
    Activate,
    Unknown,
    Rollback,
    Complete(bool),
}

struct AcctWorld {
    pages: LocalQuota,
    credits: LocalQuota,
    shp: AcctSh,
    shc: AcctSh,
    page_cur: [Option<Token>; 64],
    page_old: [Option<Token>; 64],
    credit_cur: [Option<Token>; 64],
    credit_old: [Option<Token>; 64],
    page_ph: Token,
    credit_ph: Token,
    steps: u64,
}

fn make_acct() -> AcctWorld {
    let mut pages = LocalQuota::new(1, 1, Resource::Page, 4).unwrap();
    pages.bind_group(0, 1, 4).unwrap();
    pages.bind_group(1, 1, 2).unwrap();
    let mut credits = LocalQuota::new(1, 1, Resource::Credit, 2).unwrap();
    credits.bind_group(0, 1, 2).unwrap();
    credits.bind_group(1, 1, 1).unwrap();

    let mut shp = AcctSh::new(4, false, u64::MAX);
    shp.bind(0, 1, 4);
    shp.bind(1, 1, 2);
    let mut shc = AcctSh::new(2, true, u64::MAX);
    shc.bind(0, 1, 2);
    shc.bind(1, 1, 1);

    // 牺牲 token：prepare(slot63) 后立即 rollback，得到永久陈旧占位 token。
    let page_ph = pages.prepare(63, 0, 1, 1, 1).unwrap();
    pages.rollback(page_ph).unwrap();
    let credit_ph = credits.prepare(63, 0, 1, 1, 1).unwrap();
    credits.rollback(credit_ph).unwrap();

    AcctWorld {
        pages,
        credits,
        shp,
        shc,
        page_cur: [None; 64],
        page_old: [None; 64],
        credit_cur: [None; 64],
        credit_old: [None; 64],
        page_ph,
        credit_ph,
        steps: 0,
    }
}

impl AcctWorld {
    fn sh(&self, credit: bool) -> &AcctSh {
        if credit { &self.shc } else { &self.shp }
    }
    fn sh_mut(&mut self, credit: bool) -> &mut AcctSh {
        if credit { &mut self.shc } else { &mut self.shp }
    }
    fn cur(&self, credit: bool, slot: usize) -> Option<Token> {
        if credit {
            self.credit_cur[slot]
        } else {
            self.page_cur[slot]
        }
    }
    fn old(&self, credit: bool, slot: usize) -> Option<Token> {
        if credit {
            self.credit_old[slot]
        } else {
            self.page_old[slot]
        }
    }
    fn placeholder(&self, credit: bool) -> Token {
        if credit { self.credit_ph } else { self.page_ph }
    }
    fn store_cur(&mut self, credit: bool, slot: usize, t: Token) {
        let prev = self.cur(credit, slot);
        if credit {
            self.credit_old[slot] = prev;
            self.credit_cur[slot] = Some(t);
        } else {
            self.page_old[slot] = prev;
            self.page_cur[slot] = Some(t);
        }
    }

    fn snapshot(&self) -> Vec<u64> {
        let mut v = vec![
            self.pages.physical_free() as u64,
            self.credits.physical_free() as u64,
        ];
        for g in [0usize, 1] {
            v.push(self.pages.group_free(g, 1).unwrap() as u64);
            v.push(self.credits.group_free(g, 1).unwrap() as u64);
        }
        v
    }

    fn fingerprint(&self) -> Vec<u64> {
        let mut v = self.snapshot();
        for sh in [&self.shp, &self.shc] {
            v.push(sh.limit as u64);
            for s in sh.slots.iter() {
                v.push(s.state as u64);
                v.push(s.generation);
                v.push(s.group as u64);
                v.push(s.phys as u64);
                v.push(s.quota as u64);
            }
        }
        v
    }

    fn assert_invariants(&self) {
        // I1 物理维：physical_free + Σ活token物理 == 期望 limit。
        assert_eq!(
            self.pages.physical_free(),
            self.shp.phys_free(),
            "I1 page phys"
        );
        assert_eq!(
            self.credits.physical_free(),
            self.shc.phys_free(),
            "I1 credit phys"
        );
        // I2 主体配额维：group_free + Σ该组活token配额 == 组上限。
        for g in [0usize, 1] {
            assert_eq!(
                self.pages.group_free(g, 1),
                Ok(self.shp.group_free(g)),
                "I2 page group {g}"
            );
            assert_eq!(
                self.credits.group_free(g, 1),
                Ok(self.shc.group_free(g)),
                "I2 credit group {g}"
            );
        }
    }

    fn step(&mut self, op: AOp) {
        let before = self.snapshot();
        self.steps += 1;
        match op {
            AOp::Prep {
                credit,
                slot,
                group,
                phys,
                quota,
            } => {
                let pred = self.sh(credit).prep_check(slot, group, 1, phys, quota);
                let real = if credit {
                    self.credits.prepare(slot, group, 1, phys, quota)
                } else {
                    self.pages.prepare(slot, group, 1, phys, quota)
                };
                match pred {
                    Err(e) => {
                        assert_eq!(real, Err(e), "prep reject {op:?}");
                        assert_eq!(self.snapshot(), before, "I6 prep err {op:?}");
                    }
                    Ok(()) => {
                        let t = real.unwrap_or_else(|e| panic!("prep pred ok got {e:?} {op:?}"));
                        self.sh_mut(credit).apply_prep(slot, group, 1, phys, quota);
                        self.store_cur(credit, slot, t);
                    }
                }
            }
            AOp::PrepFail {
                credit,
                slot,
                group,
                phys,
                quota,
            } => {
                let pred = self.sh(credit).prep_check(slot, group, 1, phys, quota);
                let real = if credit {
                    self.credits
                        .prepare_with(slot, group, 1, phys, quota, || Err::<(), ()>(()))
                } else {
                    self.pages
                        .prepare_with(slot, group, 1, phys, quota, || Err::<(), ()>(()))
                };
                match pred {
                    Err(e) => assert_eq!(real, Err(PrepareError::Quota(e)), "prepfail pre {op:?}"),
                    Ok(()) => assert!(
                        matches!(real, Err(PrepareError::Resource(()))),
                        "prepfail resource expected {op:?}, got {real:?}"
                    ),
                }
                assert_eq!(self.snapshot(), before, "I6 prepfail {op:?}");
            }
            AOp::Activate { credit, slot } => self.token_op(credit, slot, false, TokenOp::Activate),
            AOp::Unknown { credit, slot } => self.token_op(credit, slot, false, TokenOp::Unknown),
            AOp::Rollback { credit, slot } => self.token_op(credit, slot, false, TokenOp::Rollback),
            AOp::Complete { credit, slot, ok } => {
                self.token_op(credit, slot, false, TokenOp::Complete(ok))
            }
            AOp::ActivateStale { credit, slot } => {
                self.token_op(credit, slot, true, TokenOp::Activate)
            }
            AOp::RollbackStale { credit, slot } => {
                self.token_op(credit, slot, true, TokenOp::Rollback)
            }
            AOp::CrossActivate { slot } => {
                let t = self.cur(false, slot).unwrap_or(self.page_ph);
                let real = self.credits.activate(t);
                assert_eq!(real, Err(QError::Stale), "cross activate {op:?}");
                assert_eq!(self.snapshot(), before, "I6 cross {op:?}");
            }
            AOp::CrossRollback { slot } => {
                let t = self.cur(false, slot).unwrap_or(self.page_ph);
                let real = self.credits.rollback(t);
                assert_eq!(real, Err(QError::Stale), "cross rollback {op:?}");
                assert_eq!(self.snapshot(), before, "I6 cross {op:?}");
            }
        }
        self.assert_invariants();
    }

    fn token_op(&mut self, credit: bool, slot: usize, use_old: bool, kind: TokenOp) {
        let before = self.snapshot();
        let tok = if use_old {
            self.old(credit, slot)
        } else {
            self.cur(credit, slot)
        };
        let (eff_slot, eff_gen) = match tok {
            Some(t) => (slot, t.generation()),
            None => {
                let ph = self.placeholder(credit);
                (63, ph.generation())
            }
        };
        let t = tok.unwrap_or_else(|| self.placeholder(credit));
        let looked = self.sh(credit).lookup(true, eff_slot, eff_gen);

        let pred: Result<(), QError> = match looked {
            Err(e) => Err(e),
            Ok(s) => match kind {
                TokenOp::Activate => {
                    if s.state != S::Reserved {
                        Err(QError::Busy)
                    } else {
                        Ok(())
                    }
                }
                TokenOp::Unknown => match s.state {
                    S::Active | S::Unknown => Ok(()),
                    _ => Err(QError::Busy),
                },
                TokenOp::Rollback => {
                    if s.state != S::Reserved {
                        Err(QError::Busy)
                    } else {
                        Ok(())
                    }
                }
                TokenOp::Complete(ok) => {
                    if !matches!(s.state, S::Active | S::Unknown) {
                        Err(QError::Busy)
                    } else if ok {
                        Ok(())
                    } else {
                        Err(QError::Busy)
                    }
                }
            },
        };

        let real = match kind {
            TokenOp::Activate => {
                if credit {
                    self.credits.activate(t)
                } else {
                    self.pages.activate(t)
                }
            }
            TokenOp::Unknown => {
                if credit {
                    self.credits.mark_unknown(t)
                } else {
                    self.pages.mark_unknown(t)
                }
            }
            TokenOp::Rollback => {
                if credit {
                    self.credits.rollback(t)
                } else {
                    self.pages.rollback(t)
                }
            }
            TokenOp::Complete(ok) => {
                let verify = move || if ok { Ok(()) } else { Err(QError::Busy) };
                if credit {
                    self.credits.complete_after_proof(t, verify)
                } else {
                    self.pages.complete_after_proof(t, verify)
                }
            }
        };
        assert_eq!(
            real, pred,
            "token op {kind:?} credit={credit} slot={slot} old={use_old}"
        );

        match pred {
            Ok(()) => {
                let sh = self.sh_mut(credit);
                match kind {
                    TokenOp::Activate => sh.slots[eff_slot].state = S::Active,
                    TokenOp::Unknown => sh.slots[eff_slot].state = S::Unknown,
                    TokenOp::Rollback | TokenOp::Complete(_) => sh.release(eff_slot),
                }
            }
            Err(_) => {
                assert_eq!(self.snapshot(), before, "I6 token err {kind:?} slot={slot}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 配对世界（真实 FreePool + Ledger + Custody 注册）
// ---------------------------------------------------------------------------

const START: u32 = (90 * 1024 * 1024 / PAGE) as u32;
const FRAME_N: usize = 6;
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
const ACTOR: FrameOwner = FrameOwner {
    slot: 1,
    generation: 1,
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum POp {
    Reserve {
        h: usize,
        slot: usize,
        group: usize,
    },
    ActivatePage {
        h: usize,
    },
    UnknownPage {
        h: usize,
    },
    QuarantineRes {
        h: usize,
    },
    CancelPage {
        h: usize,
        ok: bool,
    },
    ReclaimPage {
        h: usize,
        ok: bool,
    },
    Admit {
        h: usize,
        req: u64,
        pslot: usize,
        cslot: usize,
    },
    UnknownAdmission {
        h: usize,
    },
    QuarantineAdm {
        h: usize,
    },
    ReclaimAdmission {
        h: usize,
        ok: bool,
    },
    CreditPrep {
        h: usize,
        slot: usize,
        group: usize,
    },
    CreditActivate {
        h: usize,
    },
    CreditRollback {
        h: usize,
    },
    CreditComplete {
        h: usize,
        ok: bool,
    },
}

struct HeldPage {
    id: u32,
    quarantined: bool,
}

struct PairWorld<'a> {
    ledger: Ledger<'a>,
    pool: FreePool<8>,
    pages: LocalQuota,
    credits: LocalQuota,
    shp: AcctSh,
    shc: AcctSh,
    res: Vec<Option<PageReservation>>,
    res_slot: Vec<usize>,
    held: Vec<Option<HeldPage>>,
    adm: Vec<Option<PageAdmission>>,
    adm_pslot: Vec<usize>,
    adm_cslot: Vec<usize>,
    adm_held: Vec<Option<HeldPage>>,
    credit_tok: Vec<Option<Token>>,
    credit_slot: Vec<usize>,
    steps: u64,
}

fn make_pair(rows: &mut [FrameMeta]) -> PairWorld<'_> {
    rows.fill(FrameMeta::ZERO);
    let ledger = memory_ledger(rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let ids: Vec<u32> = (0..8).map(|i| START + i).collect();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &ids).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(FRAME_N).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    book.bind_group_quota(0, 1, 8, 4).unwrap();
    book.bind_group_quota(1, 1, 4, 2).unwrap();
    let (pages, credits) = book
        .register_shard_quotas(
            &cpu1,
            0b1111,
            &[
                GroupDelegation {
                    group: 0,
                    generation: 1,
                    pages: 4,
                    credits: 2,
                },
                GroupDelegation {
                    group: 1,
                    generation: 1,
                    pages: 2,
                    credits: 1,
                },
            ],
        )
        .unwrap();

    let mut shp = AcctSh::new(FRAME_N as u32, false, u64::MAX);
    shp.bind(0, 1, 4);
    shp.bind(1, 1, 2);
    let mut shc = AcctSh::new(4, true, 0b1111);
    shc.bind(0, 1, 2);
    shc.bind(1, 1, 1);

    PairWorld {
        ledger,
        pool: cpu1,
        pages,
        credits,
        shp,
        shc,
        res: (0..8).map(|_| None).collect(),
        res_slot: vec![0; 8],
        held: (0..8).map(|_| None).collect(),
        adm: (0..8).map(|_| None).collect(),
        adm_pslot: vec![0; 8],
        adm_cslot: vec![0; 8],
        adm_held: (0..8).map(|_| None).collect(),
        credit_tok: vec![None; 8],
        credit_slot: vec![0; 8],
        steps: 0,
    }
}

impl<'a> PairWorld<'a> {
    fn live_page_count(&self) -> usize {
        self.res
            .iter()
            .filter(|r| r.as_ref().is_some_and(|r| r.handle().is_some()))
            .count()
            + self
                .adm
                .iter()
                .filter(|a| a.as_ref().is_some_and(|a| a.handle().is_some()))
                .count()
    }

    fn snapshot(&self) -> Vec<u64> {
        let mut v = vec![
            self.pages.physical_free() as u64,
            self.credits.physical_free() as u64,
            self.pool.free() as u64,
            self.pool.owned() as u64,
        ];
        for g in [0usize, 1] {
            v.push(self.pages.group_free(g, 1).unwrap() as u64);
            v.push(self.credits.group_free(g, 1).unwrap() as u64);
        }
        v
    }

    fn assert_invariants(&self) {
        // I1 物理维（账本侧）。
        assert_eq!(
            self.pages.physical_free(),
            self.shp.phys_free(),
            "I1 page phys"
        );
        assert_eq!(
            self.credits.physical_free(),
            self.shc.phys_free(),
            "I1 credit phys"
        );
        // I1 池守恒：pool.free + 活页 handle == pool.owned（托管 X 不在两者）。
        assert_eq!(
            self.pool.free() + self.live_page_count(),
            self.pool.owned(),
            "I1 pool conservation"
        );
        assert_eq!(
            self.shp.limit as usize,
            self.pool.owned(),
            "I1 limit==owned"
        );
        // 配对页账本与池同步（check_page_pool 前提）。
        assert_eq!(
            self.pages.physical_free() as usize,
            self.pool.free(),
            "I1 page/pool sync"
        );
        // I2 主体配额维。
        for g in [0usize, 1] {
            assert_eq!(
                self.pages.group_free(g, 1),
                Ok(self.shp.group_free(g)),
                "I2 page group {g}"
            );
            assert_eq!(
                self.credits.group_free(g, 1),
                Ok(self.shc.group_free(g)),
                "I2 credit group {g}"
            );
        }
        // 逐工作 ID 核对 FrameMeta exact_free（物理唯一权威）。
        for i in 0..FRAME_N {
            let id = START + i as u32;
            let held = self
                .held
                .iter()
                .chain(self.adm_held.iter())
                .any(|h| h.as_ref().is_some_and(|h| h.id == id));
            assert_eq!(
                self.ledger.exact_free(id),
                Ok(!held),
                "I1 exact_free id={id}"
            );
        }
    }

    fn assert_full_ledger(&self) {
        let inv = self.ledger.inventory().unwrap();
        assert_eq!(
            inv.free + inv.reserved + inv.allocated + inv.quarantined + inv.permanent,
            COUNT as u32,
            "I1 ledger total conservation"
        );
    }

    fn res_handle(&self, h: usize) -> Option<Handle> {
        self.res[h].as_ref().and_then(|r| r.handle())
    }
    fn adm_handle(&self, h: usize) -> Option<Handle> {
        self.adm[h].as_ref().and_then(|a| a.handle())
    }

    fn step(&mut self, op: POp) {
        let before = self.snapshot();
        self.steps += 1;
        match op {
            POp::Reserve { h, slot, group } => {
                let pred = self.shp.prep_check(slot, group, 1, 1, 1);
                let real = self.pages.reserve_page(
                    slot,
                    group,
                    1,
                    &mut self.pool,
                    &mut self.ledger,
                    ACTOR,
                );
                match pred {
                    Err(e) => {
                        assert_eq!(real.err(), Some(PrepareError::Quota(e)), "reserve {op:?}");
                        assert_eq!(self.snapshot(), before, "I6 reserve {op:?}");
                    }
                    Ok(()) => {
                        let r = real.unwrap_or_else(|e| panic!("reserve pred ok got {e:?} {op:?}"));
                        let id = r.handle().unwrap().index();
                        self.shp.apply_prep(slot, group, 1, 1, 1);
                        self.res_slot[h] = slot;
                        self.held[h] = Some(HeldPage {
                            id,
                            quarantined: false,
                        });
                        self.res[h] = Some(r);
                    }
                }
            }
            POp::ActivatePage { h } => {
                let pred = self.page_token_pred(h, TokenOp::Activate);
                let real = match self.res[h].as_ref() {
                    Some(r) => self.pages.activate_page(r),
                    None => Err(QError::Stale),
                };
                assert_eq!(real, pred, "activate_page {op:?}");
                if pred.is_ok() {
                    self.shp.slots[self.res_slot[h]].state = S::Active;
                } else {
                    assert_eq!(self.snapshot(), before, "I6 activate_page {op:?}");
                }
            }
            POp::UnknownPage { h } => {
                let pred = self.page_token_pred(h, TokenOp::Unknown);
                let real = match self.res[h].as_ref() {
                    Some(r) => self.pages.mark_page_unknown(r),
                    None => Err(QError::Stale),
                };
                assert_eq!(real, pred, "unknown_page {op:?}");
                if pred.is_ok() {
                    self.shp.slots[self.res_slot[h]].state = S::Unknown;
                } else {
                    assert_eq!(self.snapshot(), before, "I6 unknown_page {op:?}");
                }
            }
            POp::QuarantineRes { h } => {
                if let Some(handle) = self.res_handle(h) {
                    self.ledger.quarantine(handle).unwrap();
                    if let Some(hp) = self.held[h].as_mut() {
                        hp.quarantined = true;
                    }
                }
                assert_eq!(self.snapshot(), before, "quarantine res {op:?}");
            }
            POp::QuarantineAdm { h } => {
                if let Some(handle) = self.adm_handle(h) {
                    self.ledger.quarantine(handle).unwrap();
                    if let Some(hp) = self.adm_held[h].as_mut() {
                        hp.quarantined = true;
                    }
                }
                assert_eq!(self.snapshot(), before, "quarantine adm {op:?}");
            }
            POp::CancelPage { h, ok } => self.finish_page_op(h, true, ok, &before, op),
            POp::ReclaimPage { h, ok } => self.finish_page_op(h, false, ok, &before, op),
            POp::Admit {
                h,
                req,
                pslot,
                cslot,
            } => {
                self.admit_op(h, req, pslot, cslot, &before, op);
            }
            POp::UnknownAdmission { h } => self.unknown_admission(h, &before, op),
            POp::ReclaimAdmission { h, ok } => self.reclaim_admission(h, ok, &before, op),
            POp::CreditPrep { h, slot, group } => {
                let pred = self.shc.prep_check(slot, group, 1, 1, 1);
                let real = self.credits.prepare(slot, group, 1, 1, 1);
                match pred {
                    Err(e) => {
                        assert_eq!(real, Err(e), "credit prep {op:?}");
                        assert_eq!(self.snapshot(), before, "I6 credit prep {op:?}");
                    }
                    Ok(()) => {
                        let t = real.unwrap();
                        self.shc.apply_prep(slot, group, 1, 1, 1);
                        self.credit_slot[h] = slot;
                        self.credit_tok[h] = Some(t);
                    }
                }
            }
            POp::CreditActivate { h } => {
                let t = self.credit_tok[h];
                let slot = self.credit_slot[h];
                let pred = match t {
                    None => Err(QError::Stale),
                    Some(t) => match self.shc.lookup(true, slot, t.generation()) {
                        Err(e) => Err(e),
                        Ok(s) => {
                            if s.state != S::Reserved {
                                Err(QError::Busy)
                            } else {
                                Ok(())
                            }
                        }
                    },
                };
                let real = match t {
                    Some(t) => self.credits.activate(t),
                    None => Err(QError::Stale),
                };
                assert_eq!(real, pred, "credit activate {op:?}");
                if pred.is_ok() {
                    self.shc.slots[slot].state = S::Active;
                } else {
                    assert_eq!(self.snapshot(), before, "I6 credit activate {op:?}");
                }
            }
            POp::CreditRollback { h } => {
                let t = self.credit_tok[h];
                let slot = self.credit_slot[h];
                let pred = match t {
                    None => Err(QError::Stale),
                    Some(t) => match self.shc.lookup(true, slot, t.generation()) {
                        Err(e) => Err(e),
                        Ok(s) => {
                            if s.state != S::Reserved {
                                Err(QError::Busy)
                            } else {
                                Ok(())
                            }
                        }
                    },
                };
                let real = match t {
                    Some(t) => self.credits.rollback(t),
                    None => Err(QError::Stale),
                };
                assert_eq!(real, pred, "credit rollback {op:?}");
                if pred.is_ok() {
                    self.shc.release(slot);
                } else {
                    assert_eq!(self.snapshot(), before, "I6 credit rollback {op:?}");
                }
            }
            POp::CreditComplete { h, ok } => {
                let t = self.credit_tok[h];
                let slot = self.credit_slot[h];
                let pred = match t {
                    None => Err(QError::Stale),
                    Some(t) => match self.shc.lookup(true, slot, t.generation()) {
                        Err(e) => Err(e),
                        Ok(s) => {
                            if !matches!(s.state, S::Active | S::Unknown) {
                                Err(QError::Busy)
                            } else if ok {
                                Ok(())
                            } else {
                                Err(QError::Busy)
                            }
                        }
                    },
                };
                let real = match t {
                    Some(t) => self.credits.complete_after_proof(t, move || {
                        if ok { Ok(()) } else { Err(QError::Busy) }
                    }),
                    None => Err(QError::Stale),
                };
                assert_eq!(real, pred, "credit complete {op:?}");
                if pred.is_ok() {
                    self.shc.release(slot);
                } else {
                    assert_eq!(self.snapshot(), before, "I6 credit complete {op:?}");
                }
            }
        }
        self.assert_invariants();
    }

    fn page_token_pred(&self, h: usize, kind: TokenOp) -> Result<(), QError> {
        if self.res[h].is_none() || self.res_handle(h).is_none() {
            return Err(QError::Stale);
        }
        let s = self.shp.slots[self.res_slot[h]];
        if s.state == S::Free {
            return Err(QError::Stale);
        }
        match kind {
            TokenOp::Activate => {
                if s.state != S::Reserved {
                    Err(QError::Busy)
                } else {
                    Ok(())
                }
            }
            TokenOp::Unknown => match s.state {
                S::Active | S::Unknown => Ok(()),
                _ => Err(QError::Busy),
            },
            _ => Err(QError::Busy),
        }
    }

    fn finish_page_op(&mut self, h: usize, cancel: bool, ok: bool, before: &[u64], op: POp) {
        let pred = self.finish_page_pred(h, cancel, ok);
        let verify = move |_pa: u64| if ok { Ok(()) } else { Err(FrameError::Unknown) };
        let real = match self.res[h].as_mut() {
            Some(r) => {
                if cancel {
                    self.pages
                        .cancel_page(r, &mut self.pool, &mut self.ledger, verify)
                } else {
                    self.pages
                        .reclaim_page(r, &mut self.pool, &mut self.ledger, verify)
                }
            }
            None => Err(PrepareError::Quota(QError::Stale)),
        };
        assert_eq!(real, pred, "finish_page {op:?}");
        if pred.is_ok() {
            self.shp.release(self.res_slot[h]);
            self.held[h] = None;
        } else {
            assert_eq!(self.snapshot(), before, "I6 finish_page {op:?}");
        }
    }

    fn finish_page_pred(
        &self,
        h: usize,
        cancel: bool,
        ok: bool,
    ) -> Result<(), PrepareError<FrameError>> {
        if self.res[h].is_none() || self.res_handle(h).is_none() {
            return Err(PrepareError::Quota(QError::Stale));
        }
        let s = self.shp.slots[self.res_slot[h]];
        if s.state == S::Free {
            return Err(PrepareError::Quota(QError::Stale));
        }
        if cancel && s.state != S::Reserved {
            return Err(PrepareError::Quota(QError::Busy));
        }
        if !cancel && !matches!(s.state, S::Active | S::Unknown) {
            return Err(PrepareError::Quota(QError::Busy));
        }
        let quarantined = self.held[h].as_ref().is_some_and(|p| p.quarantined);
        if !quarantined {
            return Err(PrepareError::Resource(FrameError::Busy));
        }
        if !ok {
            return Err(PrepareError::Resource(FrameError::Unknown));
        }
        Ok(())
    }

    fn admission_pair_pred(&self, h: usize) -> Result<(), QError> {
        if self.adm[h].is_none() || self.adm_handle(h).is_none() {
            return Err(QError::Stale);
        }
        let ps = self.shp.slots[self.adm_pslot[h]];
        let cs = self.shc.slots[self.adm_cslot[h]];
        if ps.state == S::Free || cs.state == S::Free {
            return Err(QError::Stale);
        }
        if cs.req.is_none() || cs.state != ps.state {
            return Err(QError::Stale);
        }
        if !matches!(cs.state, S::Active | S::Unknown) {
            return Err(QError::Busy);
        }
        Ok(())
    }

    fn unknown_admission(&mut self, h: usize, before: &[u64], op: POp) {
        let pred = self.admission_pair_pred(h);
        let real = if self.adm[h].is_some() {
            let adm = self.adm[h].as_ref().unwrap();
            self.pages.mark_admission_unknown(&mut self.credits, adm)
        } else {
            Err(QError::Stale)
        };
        assert_eq!(real, pred, "unknown_admission {op:?}");
        if pred.is_ok() {
            self.shp.slots[self.adm_pslot[h]].state = S::Unknown;
            self.shc.slots[self.adm_cslot[h]].state = S::Unknown;
        } else {
            assert_eq!(self.snapshot(), before, "I6 unknown_admission {op:?}");
        }
    }

    fn reclaim_admission(&mut self, h: usize, ok: bool, before: &[u64], op: POp) {
        let pair = self.admission_pair_pred(h);
        let pred: Result<(), PrepareError<FrameError>> = match pair {
            Err(e) => Err(PrepareError::Quota(e)),
            Ok(()) => {
                let quarantined = self.adm_held[h].as_ref().is_some_and(|p| p.quarantined);
                if !quarantined {
                    Err(PrepareError::Resource(FrameError::Busy))
                } else if !ok {
                    Err(PrepareError::Resource(FrameError::Unknown))
                } else {
                    Ok(())
                }
            }
        };
        let verify = move |_pa: u64| if ok { Ok(()) } else { Err(FrameError::Unknown) };
        let real = if self.adm[h].is_some() {
            let adm = self.adm[h].as_mut().unwrap();
            self.pages.reclaim_admission(
                &mut self.credits,
                &mut self.pool,
                &mut self.ledger,
                adm,
                verify,
            )
        } else {
            Err(PrepareError::Quota(QError::Stale))
        };
        assert_eq!(real, pred, "reclaim_admission {op:?}");
        if pred.is_ok() {
            self.shp.release(self.adm_pslot[h]);
            self.shc.release(self.adm_cslot[h]);
            self.adm_held[h] = None;
        } else {
            assert_eq!(self.snapshot(), before, "I6 reclaim_admission {op:?}");
        }
    }

    fn admit_op(
        &mut self,
        h: usize,
        req: u64,
        pslot: usize,
        cslot: usize,
        before: &[u64],
        op: POp,
    ) {
        let pred = self.admit_pred(req, pslot, cslot);
        let request = PageAdmissionRequest {
            target: TARGET,
            request_id: req,
            group_generation: 1,
            page_slot: pslot,
            completion_slot: cslot,
        };
        let family = [FAMILY];
        let authority = check_admission(&family, SCOPE, &OBJECT).unwrap();
        let real = self.pages.admit_page_with_credit(
            &mut self.credits,
            &mut self.pool,
            &mut self.ledger,
            authority,
            request,
        );
        match (&pred, real) {
            (Err(e), Err(re)) => {
                assert_eq!(re, *e, "admit reject {op:?}");
                assert_eq!(self.snapshot(), before, "I6 admit {op:?}");
            }
            (Ok(()), Ok(a)) => {
                let id = a.handle().unwrap().index();
                self.shp.apply_prep(pslot, 0, 1, 1, 1);
                self.shp.slots[pslot].state = S::Active;
                self.shc.apply_prep(cslot, 0, 1, 1, 1);
                self.shc.slots[cslot].state = S::Active;
                self.shc.slots[cslot].req = Some(req);
                self.adm_pslot[h] = pslot;
                self.adm_cslot[h] = cslot;
                self.adm_held[h] = Some(HeldPage {
                    id,
                    quarantined: false,
                });
                self.adm[h] = Some(a);
            }
            (p, r) => panic!("admit mismatch pred={p:?} real_ok={} op={op:?}", r.is_ok()),
        }
    }

    fn admit_pred(
        &self,
        req: u64,
        pslot: usize,
        cslot: usize,
    ) -> Result<(), PrepareError<FrameError>> {
        if req == 0 {
            return Err(PrepareError::Quota(QError::Invalid));
        }
        if self.shc.slots.iter().any(|s| s.req == Some(req)) {
            return Err(PrepareError::Quota(QError::Busy));
        }
        if let Err(e) = self.shc.prep_check(cslot, 0, 1, 1, 1) {
            return Err(PrepareError::Quota(e));
        }
        if self.shp.phys_free() as usize != self.pool.free() {
            return Err(PrepareError::Quota(QError::NotReady));
        }
        if let Err(e) = self.shp.prep_check(pslot, 0, 1, 1, 1) {
            return Err(PrepareError::Quota(e));
        }
        if self.pool.free() == 0 {
            return Err(PrepareError::Resource(FrameError::Capacity));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 测试：会计世界穷举排列
// ---------------------------------------------------------------------------

fn run_acct_seq(ops: &[AOp]) -> u64 {
    let mut w = make_acct();
    for &op in ops {
        w.step(op);
    }
    w.steps
}

#[test]
fn acct_exhaustive_permutations() {
    let p = |slot, group, phys, quota| AOp::Prep {
        credit: false,
        slot,
        group,
        phys,
        quota,
    };
    let c = |slot, group, phys, quota| AOp::Prep {
        credit: true,
        slot,
        group,
        phys,
        quota,
    };
    let multisets: Vec<Vec<AOp>> = vec![
        vec![
            p(0, 0, 1, 1),
            AOp::Activate {
                credit: false,
                slot: 0,
            },
            AOp::Unknown {
                credit: false,
                slot: 0,
            },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: false,
            },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: true,
            },
        ],
        vec![
            p(0, 0, 1, 1),
            AOp::Rollback {
                credit: false,
                slot: 0,
            },
            p(0, 0, 1, 1),
            AOp::Activate {
                credit: false,
                slot: 0,
            },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: true,
            },
        ],
        vec![
            c(0, 0, 1, 1),
            c(1, 0, 1, 1),
            c(2, 0, 1, 1),
            AOp::Rollback {
                credit: true,
                slot: 0,
            },
            c(2, 0, 1, 1),
        ],
        vec![
            p(0, 0, 2, 2),
            p(1, 0, 2, 2),
            p(2, 0, 1, 1),
            AOp::Rollback {
                credit: false,
                slot: 0,
            },
            p(2, 0, 1, 1),
        ],
        vec![
            p(0, 0, 1, 1),
            AOp::PrepFail {
                credit: false,
                slot: 1,
                group: 0,
                phys: 1,
                quota: 1,
            },
            AOp::Activate {
                credit: false,
                slot: 0,
            },
            AOp::Rollback {
                credit: false,
                slot: 1,
            },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: true,
            },
        ],
        vec![
            p(0, 0, 1, 1),
            AOp::CrossActivate { slot: 0 },
            AOp::Activate {
                credit: false,
                slot: 0,
            },
            AOp::CrossRollback { slot: 0 },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: true,
            },
        ],
        vec![
            p(0, 0, 1, 1),
            AOp::Rollback {
                credit: false,
                slot: 0,
            },
            p(0, 0, 1, 1),
            AOp::ActivateStale {
                credit: false,
                slot: 0,
            },
            AOp::RollbackStale {
                credit: false,
                slot: 0,
            },
        ],
        vec![
            p(0, 0, 1, 1),
            p(1, 1, 1, 1),
            AOp::Activate {
                credit: false,
                slot: 0,
            },
            AOp::Unknown {
                credit: false,
                slot: 0,
            },
            AOp::Complete {
                credit: false,
                slot: 1,
                ok: true,
            },
            AOp::Complete {
                credit: false,
                slot: 0,
                ok: true,
            },
        ],
    ];

    let mut total_runs = 0usize;
    let mut total_steps = 0u64;
    for ms in &multisets {
        let perms = distinct_permutations(ms);
        for perm in &perms {
            total_steps += run_acct_seq(perm);
            total_runs += 1;
        }
    }
    assert!(total_runs > 0);
    std::println!(
        "acct_exhaustive: multisets={}, runs={total_runs}, steps={total_steps}",
        multisets.len()
    );
}

// ---------------------------------------------------------------------------
// 测试：会计世界有界 DFS（深度≤6，状态指纹去重）
// ---------------------------------------------------------------------------

#[test]
fn acct_bounded_dfs() {
    let alphabet: Vec<AOp> = vec![
        AOp::Prep {
            credit: false,
            slot: 0,
            group: 0,
            phys: 1,
            quota: 1,
        },
        AOp::Prep {
            credit: false,
            slot: 1,
            group: 0,
            phys: 2,
            quota: 2,
        },
        AOp::Activate {
            credit: false,
            slot: 0,
        },
        AOp::Unknown {
            credit: false,
            slot: 0,
        },
        AOp::Rollback {
            credit: false,
            slot: 0,
        },
        AOp::Complete {
            credit: false,
            slot: 0,
            ok: true,
        },
        AOp::Complete {
            credit: false,
            slot: 0,
            ok: false,
        },
        AOp::Prep {
            credit: true,
            slot: 0,
            group: 0,
            phys: 1,
            quota: 1,
        },
        AOp::Activate {
            credit: true,
            slot: 0,
        },
        AOp::Unknown {
            credit: true,
            slot: 0,
        },
        AOp::Rollback {
            credit: true,
            slot: 0,
        },
        AOp::Complete {
            credit: true,
            slot: 0,
            ok: true,
        },
        AOp::Activate {
            credit: false,
            slot: 1,
        },
        AOp::Rollback {
            credit: false,
            slot: 1,
        },
        AOp::Prep {
            credit: true,
            slot: 1,
            group: 0,
            phys: 1,
            quota: 1,
        },
        AOp::Rollback {
            credit: true,
            slot: 1,
        },
    ];
    let max_depth = 6usize;
    let node_cap = 200_000usize;
    let mut seen: HashSet<Vec<u64>> = HashSet::new();
    let mut nodes = 0usize;
    let mut steps = 0u64;
    let mut prefix: Vec<AOp> = Vec::new();

    fn dfs(
        alphabet: &[AOp],
        prefix: &mut Vec<AOp>,
        seen: &mut HashSet<Vec<u64>>,
        nodes: &mut usize,
        steps: &mut u64,
        max_depth: usize,
        node_cap: usize,
    ) {
        if *nodes >= node_cap {
            return;
        }
        let mut w = make_acct();
        for &op in prefix.iter() {
            w.step(op);
            *steps += 1;
        }
        let fp = w.fingerprint();
        if !seen.insert(fp) {
            return;
        }
        *nodes += 1;
        if prefix.len() >= max_depth {
            return;
        }
        for &op in alphabet {
            prefix.push(op);
            dfs(alphabet, prefix, seen, nodes, steps, max_depth, node_cap);
            prefix.pop();
            if *nodes >= node_cap {
                return;
            }
        }
    }

    dfs(
        &alphabet,
        &mut prefix,
        &mut seen,
        &mut nodes,
        &mut steps,
        max_depth,
        node_cap,
    );
    std::println!(
        "acct_dfs: depth<={max_depth}, unique_states={nodes}, replayed_steps={steps}, alphabet={}",
        alphabet.len()
    );
    assert!(nodes > 100, "DFS should explore a meaningful state space");
}

// ---------------------------------------------------------------------------
// 测试：配对世界穷举排列
// ---------------------------------------------------------------------------

fn run_pair_seq(rows: &mut [FrameMeta], ops: &[POp]) -> u64 {
    let mut w = make_pair(rows);
    for &op in ops {
        w.step(op);
    }
    w.assert_full_ledger();
    w.steps
}

#[test]
fn pair_exhaustive_permutations() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let multisets: Vec<Vec<POp>> = vec![
        vec![
            POp::Reserve {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::ActivatePage { h: 0 },
            POp::QuarantineRes { h: 0 },
            POp::ReclaimPage { h: 0, ok: false },
            POp::ReclaimPage { h: 0, ok: true },
        ],
        vec![
            POp::Reserve {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::QuarantineRes { h: 0 },
            POp::CancelPage { h: 0, ok: true },
            POp::Reserve {
                h: 1,
                slot: 0,
                group: 0,
            },
            POp::CancelPage { h: 1, ok: true },
        ],
        vec![
            POp::Admit {
                h: 0,
                req: 1,
                pslot: 0,
                cslot: 0,
            },
            POp::UnknownAdmission { h: 0 },
            POp::QuarantineAdm { h: 0 },
            POp::ReclaimAdmission { h: 0, ok: false },
            POp::ReclaimAdmission { h: 0, ok: true },
        ],
        vec![
            POp::Admit {
                h: 0,
                req: 1,
                pslot: 0,
                cslot: 0,
            },
            POp::Admit {
                h: 1,
                req: 1,
                pslot: 1,
                cslot: 1,
            },
            POp::UnknownAdmission { h: 0 },
            POp::QuarantineAdm { h: 0 },
            POp::ReclaimAdmission { h: 0, ok: true },
        ],
        vec![
            POp::Reserve {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::ReclaimPage { h: 0, ok: true },
            POp::ActivatePage { h: 0 },
            POp::CancelPage { h: 0, ok: true },
            POp::QuarantineRes { h: 0 },
        ],
        vec![
            POp::CreditPrep {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::Admit {
                h: 1,
                req: 1,
                pslot: 0,
                cslot: 0,
            },
            POp::CreditRollback { h: 0 },
            POp::Admit {
                h: 1,
                req: 1,
                pslot: 0,
                cslot: 0,
            },
            POp::QuarantineAdm { h: 1 },
            POp::ReclaimAdmission { h: 1, ok: true },
        ],
        // reserve→activate→unknown→quarantine→reclaim(ok)（页 UNKNOWN 路径）
        vec![
            POp::Reserve {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::ActivatePage { h: 0 },
            POp::UnknownPage { h: 0 },
            POp::QuarantineRes { h: 0 },
            POp::ReclaimPage { h: 0, ok: true },
        ],
        // 信用 prepare→activate→complete(ok) 释放槽后 admit 复用同槽
        vec![
            POp::CreditPrep {
                h: 0,
                slot: 0,
                group: 0,
            },
            POp::CreditActivate { h: 0 },
            POp::CreditComplete { h: 0, ok: true },
            POp::Admit {
                h: 1,
                req: 1,
                pslot: 0,
                cslot: 0,
            },
            POp::QuarantineAdm { h: 1 },
            POp::ReclaimAdmission { h: 1, ok: true },
        ],
    ];

    let mut total_runs = 0usize;
    let mut total_steps = 0u64;
    for ms in &multisets {
        let perms = distinct_permutations(ms);
        for perm in &perms {
            total_steps += run_pair_seq(&mut rows, perm);
            total_runs += 1;
        }
    }
    std::println!(
        "pair_exhaustive: multisets={}, runs={total_runs}, steps={total_steps}",
        multisets.len()
    );
    assert!(total_runs > 0);
}

// ---------------------------------------------------------------------------
// 定向场景：export/import/cancel/reconcile_cancel_pages 双维守恒
// ---------------------------------------------------------------------------

#[test]
fn transfer_pages_conservation() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = memory_ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let ids: Vec<u32> = (0..8).map(|i| START + i).collect();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &ids).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let batch = root.tail(6).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), batch)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    book.bind_group_quota(0, 1, 8, 4).unwrap();
    let (mut pages, _credits) = book
        .register_shard_quotas(
            &cpu1,
            0b1111,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 4,
                credits: 2,
            }],
        )
        .unwrap();

    assert_eq!(
        (pages.physical_free(), cpu1.free(), cpu1.owned()),
        (6, 6, 6)
    );
    let limit0 = 6u32;

    // 场景 A：export_pages Cpu1→root（id=2）双维物理 -2，主体配额不变；
    // cancel_pages 归还源 Cpu1（+2）；终态 replay 幂等零变化。
    let b2 = cpu1.tail(2).unwrap();
    let r2 = pages
        .export_pages(&mut book, &ledger, 2, &mut cpu1, root.identity(), b2)
        .unwrap();
    assert_eq!(r2.state(), TransferState::Pending);
    assert_eq!(pages.physical_free(), limit0 - 2);
    assert_eq!((cpu1.free(), cpu1.owned()), (4, 4));
    assert_eq!(pages.group_free(0, 1), Ok(4)); // 主体配额不受物理转移影响
    let r2c = pages
        .cancel_pages(&mut book, &ledger, 2, &mut cpu1)
        .unwrap();
    assert_eq!(r2c.state(), TransferState::Cancelled);
    assert_eq!(pages.physical_free(), limit0);
    assert_eq!((cpu1.free(), cpu1.owned()), (6, 6));
    let before = (pages.physical_free(), cpu1.free());
    let replay = pages
        .cancel_pages(&mut book, &ledger, 2, &mut cpu1)
        .unwrap();
    assert_eq!(replay.state(), TransferState::Cancelled);
    assert_eq!((pages.physical_free(), cpu1.free()), before);

    // 场景 B：root→Cpu1 转移（id=3，根门 export）后 import_pages 落地 Cpu1，
    // 物理 +2；replay 幂等。
    let b3 = root.tail(2).unwrap();
    book.export(&ledger, 3, &mut root, cpu1.identity(), b3)
        .unwrap();
    let r3i = pages
        .import_pages(&mut book, &ledger, 3, &mut cpu1)
        .unwrap();
    assert_eq!(r3i.state(), TransferState::Imported);
    assert_eq!(pages.physical_free(), limit0 + 2);
    assert_eq!((cpu1.free(), cpu1.owned()), (8, 8));
    let before = (pages.physical_free(), cpu1.free());
    let replay = pages
        .import_pages(&mut book, &ledger, 3, &mut cpu1)
        .unwrap();
    assert_eq!(replay.state(), TransferState::Imported);
    assert_eq!((pages.physical_free(), cpu1.free()), before);

    // 场景 C：export（id=4）后 mark_unknown → cancel 拒绝 → reconcile(fail)
    // 保留 → reconcile(ok) 归还；UNKNOWN 不提前释放。
    let b4 = cpu1.tail(2).unwrap();
    pages
        .export_pages(&mut book, &ledger, 4, &mut cpu1, root.identity(), b4)
        .unwrap();
    assert_eq!(pages.physical_free(), limit0);
    book.mark_unknown(4).unwrap();
    assert!(
        pages
            .cancel_pages(&mut book, &ledger, 4, &mut cpu1)
            .is_err()
    );
    assert_eq!(pages.physical_free(), limit0);
    assert!(
        pages
            .reconcile_cancel_pages(&mut book, &ledger, 4, &mut cpu1, || Err(
                FrameError::Unknown
            ))
            .is_err()
    );
    assert_eq!(pages.physical_free(), limit0);
    assert_eq!(cpu1.free(), 6);
    pages
        .reconcile_cancel_pages(&mut book, &ledger, 4, &mut cpu1, || Ok(()))
        .unwrap();
    assert_eq!(pages.physical_free(), limit0 + 2);
    assert_eq!(cpu1.free(), 8);
    assert_eq!(pages.group_free(0, 1), Ok(4));
    let before = (pages.physical_free(), cpu1.free());
    let replay = pages
        .reconcile_cancel_pages(&mut book, &ledger, 4, &mut cpu1, || panic!("replay proof"))
        .unwrap();
    assert_eq!(replay.state(), TransferState::Cancelled);
    assert_eq!((pages.physical_free(), cpu1.free()), before);

    let inv = ledger.inventory().unwrap();
    assert_eq!(
        inv.free + inv.reserved + inv.allocated + inv.quarantined + inv.permanent,
        COUNT as u32
    );
}

// ---------------------------------------------------------------------------
// 定向场景：双片跨组之和 ≤ 组上限 + 根剩余守恒
// ---------------------------------------------------------------------------

#[test]
fn cross_shard_group_sum_bounded() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let ledger = memory_ledger(&mut rows);
    let mut book = Custody::<4>::new(1).unwrap();
    let ids: Vec<u32> = (0..8).map(|i| START + i).collect();
    let mut root = book.register::<8>(&ledger, Owner::Root, 1, &ids).unwrap();
    let mut cpu1 = book.register::<8>(&ledger, Owner::Cpu1, 1, &[]).unwrap();
    let mut cpu2 = book.register::<8>(&ledger, Owner::Cpu2, 1, &[]).unwrap();
    let b1 = root.tail(3).unwrap();
    book.export(&ledger, 1, &mut root, cpu1.identity(), b1)
        .unwrap();
    book.import(&ledger, 1, &mut cpu1).unwrap();
    let b2 = root.tail(3).unwrap();
    book.export(&ledger, 2, &mut root, cpu2.identity(), b2)
        .unwrap();
    book.import(&ledger, 2, &mut cpu2).unwrap();

    book.bind_group_quota(0, 1, 5, 4).unwrap();
    let (mut p1, _c1) = book
        .register_shard_quotas(
            &cpu1,
            0b11,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 3,
                credits: 2,
            }],
        )
        .unwrap();
    let (mut p2, _c2) = book
        .register_shard_quotas(
            &cpu2,
            0b1100,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 2,
                credits: 2,
            }],
        )
        .unwrap();
    // 跨片组之和 == 组上限（3+2=5 pages, 2+2=4 credits），根剩余 0。
    assert_eq!(
        p1.group_free(0, 1).unwrap() + p2.group_free(0, 1).unwrap(),
        5
    );
    // 重复注册同片 → Busy（片门互斥），不产生第二份额度。
    assert_eq!(
        book.register_shard_quotas(
            &cpu2,
            0b1100,
            &[GroupDelegation {
                group: 0,
                generation: 1,
                pages: 1,
                credits: 0,
            }]
        )
        .err(),
        Some(QError::Busy)
    );

    // 两片消费至组上限，各自守恒，跨片之和随消费下降。
    let t1 = p1.prepare(0, 0, 1, 1, 1).unwrap();
    let t2 = p2.prepare(0, 0, 1, 1, 1).unwrap();
    assert_eq!(p1.group_free(0, 1), Ok(2));
    assert_eq!(p2.group_free(0, 1), Ok(1));
    assert_eq!(
        p1.group_free(0, 1).unwrap() + p2.group_free(0, 1).unwrap(),
        3
    );
    p1.rollback(t1).unwrap();
    p2.rollback(t2).unwrap();
    assert_eq!(
        p1.group_free(0, 1).unwrap() + p2.group_free(0, 1).unwrap(),
        5
    );
}

// ---------------------------------------------------------------------------
// 定向场景：UNKNOWN 不提前释放（配对，双维保留）
// ---------------------------------------------------------------------------

#[test]
fn unknown_admission_retains_both_dimensions() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut w = make_pair(&mut rows);
    let family = [FAMILY];
    let request = PageAdmissionRequest {
        target: TARGET,
        request_id: 7,
        group_generation: 1,
        page_slot: 0,
        completion_slot: 0,
    };
    let mut adm = w
        .pages
        .admit_page_with_credit(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            request,
        )
        .unwrap();
    let frame = adm.handle().unwrap();
    let snap = (
        w.pool.free(),
        w.pages.physical_free(),
        w.pages.group_free(0, 1),
        w.credits.physical_free(),
        w.credits.group_free(0, 1),
    );
    w.pages
        .mark_admission_unknown(&mut w.credits, &adm)
        .unwrap();
    assert_eq!(
        (
            w.pool.free(),
            w.pages.physical_free(),
            w.pages.group_free(0, 1),
            w.credits.physical_free(),
            w.credits.group_free(0, 1)
        ),
        snap
    );
    w.ledger.quarantine(frame).unwrap();
    assert_eq!(
        w.pages
            .reclaim_admission(&mut w.credits, &mut w.pool, &mut w.ledger, &mut adm, |_| {
                Err(FrameError::Unknown)
            }),
        Err(PrepareError::Resource(FrameError::Unknown))
    );
    assert_eq!(
        (
            w.pool.free(),
            w.pages.physical_free(),
            w.pages.group_free(0, 1),
            w.credits.physical_free(),
            w.credits.group_free(0, 1)
        ),
        snap
    );
    w.pages
        .reclaim_admission(&mut w.credits, &mut w.pool, &mut w.ledger, &mut adm, |_| {
            Ok(())
        })
        .unwrap();
    assert_eq!(adm.handle(), None);
    assert_eq!(w.pool.free(), 6);
    assert_eq!(w.pages.physical_free(), 6);
    assert_eq!(w.pages.group_free(0, 1), Ok(4));
    assert_eq!(w.credits.physical_free(), 4);
    assert_eq!(w.credits.group_free(0, 1), Ok(2));
    let after = (
        w.pool.free(),
        w.pages.physical_free(),
        w.credits.physical_free(),
    );
    assert_eq!(
        w.pages.reclaim_admission(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            &mut adm,
            |_| panic!("stale proof")
        ),
        Err(PrepareError::Quota(QError::Stale))
    );
    assert_eq!(
        (
            w.pool.free(),
            w.pages.physical_free(),
            w.credits.physical_free()
        ),
        after
    );
}

// ---------------------------------------------------------------------------
// 定向场景：prepare 双维原子（超任一维失败，无单维先发布）
// ---------------------------------------------------------------------------

#[test]
fn prepare_debits_both_dimensions_atomically() {
    let mut w = make_acct();
    let before = w.snapshot();
    // 配额超（phys=3 quota=5，g0 limit4）→ 失败，物理不扣。
    assert_eq!(w.pages.prepare(0, 0, 1, 3, 5), Err(QError::Exhausted));
    assert_eq!(w.snapshot(), before);
    // 物理超（phys=5 quota=1，limit4）→ 失败，配额不扣。
    assert_eq!(w.pages.prepare(0, 0, 1, 5, 1), Err(QError::Exhausted));
    assert_eq!(w.snapshot(), before);
    // 成功：双维同扣。
    let t = w.pages.prepare(0, 0, 1, 3, 3).unwrap();
    assert_eq!(w.pages.physical_free(), 1);
    assert_eq!(w.pages.group_free(0, 1), Ok(1));
    w.pages.rollback(t).unwrap();
    assert_eq!(w.pages.physical_free(), 4);
    assert_eq!(w.pages.group_free(0, 1), Ok(4));
}

// ---------------------------------------------------------------------------
// 定向场景：重复 request_id 零计数变化 + 陈旧 token 拒绝
// ---------------------------------------------------------------------------

#[test]
fn duplicate_request_id_and_stale_token() {
    let mut rows = vec![FrameMeta::ZERO; COUNT];
    let mut w = make_pair(&mut rows);
    let family = [FAMILY];
    let req = PageAdmissionRequest {
        target: TARGET,
        request_id: 1,
        group_generation: 1,
        page_slot: 0,
        completion_slot: 0,
    };
    let mut first = w
        .pages
        .admit_page_with_credit(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            req,
        )
        .unwrap();
    let snap = w.snapshot();
    let dup = PageAdmissionRequest {
        page_slot: 1,
        completion_slot: 1,
        ..req
    };
    assert_eq!(
        w.pages
            .admit_page_with_credit(
                &mut w.credits,
                &mut w.pool,
                &mut w.ledger,
                check_admission(&family, SCOPE, &OBJECT).unwrap(),
                dup,
            )
            .err(),
        Some(PrepareError::Quota(QError::Busy))
    );
    assert_eq!(w.snapshot(), snap);
    w.ledger.quarantine(first.handle().unwrap()).unwrap();
    w.pages
        .reclaim_admission(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            &mut first,
            |_| Ok(()),
        )
        .unwrap();
    let _second = w
        .pages
        .admit_page_with_credit(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            check_admission(&family, SCOPE, &OBJECT).unwrap(),
            req,
        )
        .unwrap();
    // 信用槽代际推进（私有字段不可观测）：再授予成功且双维计数正确即证明
    // 旧义务已释放、新义务独立登记；陈旧 first token 仍被拒绝（见下）。
    assert_eq!(w.pages.physical_free(), 5);
    assert_eq!(w.credits.physical_free(), 3);
    assert_eq!(
        w.pages.reclaim_admission(
            &mut w.credits,
            &mut w.pool,
            &mut w.ledger,
            &mut first,
            |_| panic!("stale")
        ),
        Err(PrepareError::Quota(QError::Stale))
    );
}
