//! F11 双脑隔离与控制平面资源预算 —— 跨模块合取集成测试（机制证据）。
//!
//! Finding：「双脑隔离与控制平面资源预算未验证」。本文件在 host/机制层证明以下
//! 不变量的*机制*成立，**不声明运行 PASS**：
//!   * 固定 CPU0，控制面 ≤70ms/100ms（`Cpu0BudgetLedger` + `BackpressureArbiter`）；
//!   * 15 域同等 AI 接入（Operations 类每域每窗恰 1 槽 ≤2ms）；
//!   * 零 AI 越权（双脑隔离 + 运营模式门 + 受保护安全登记，均无模型侧提升入口）；
//!   * 业务热路径不等待模型（背压只治理 CPU0 控制类，结构上无业务面 API）。
//!
//! 原生 ≤70ms 实测计量（A03）、J13 双脑负向运行证明、审计拥塞运行验收仍属 G4
//! 验证义务（见 plans/f11-dual-brain-control-budget.md「验证义务」）。本文件针对
//! B1–B5 的*固定 API 契约*并行编写；五个新模块由协调者统一挂载到 control_plane。
//!
//! ── 契约歧义处的取读与假设（已对照落地实现核对）────────────────────────────
//! [A1] B5 检查顺序（已核对 backpressure_v1.rs）：实现严格按计划字面顺序——先类
//!      限额(step3)、再总窗压(step4)、再 Optional 恢复保留(step5)。因 `CLASS_LIMITS`
//!      之和恰为 `LIMIT_NS`，且真实账本任何超限都会 latch `ordinary_closed`，
//!      `OverloadPriority`/`RecoveryReserve` 经公开 `decide()` 在「各类未超限的真实
//!      账本」上*不可达*（实现者在其私有 pure `policy()` 单测里用合成超限态驱动这两
//!      个分支，见该模块 defense-in-depth 注释）。故本集成测试经 `decide()` 断言
//!      *可达*行为：满载窗下建议/训练类（Optional/Operations/Security）被
//!      `Drop(ClassExhausted)`，而受保护类（Recovery/Decision/Coordination）在自身
//!      余量内仍 `Admit`——这在机制层证明同一「保留确定性控制/恢复、牺牲建议」不变
//!      量。任务字面要求的 `OverloadPriority` 断言经公开 API 不可满足，已据此调整
//!      并在回报中显式上报此契约/实现张力。
//! [A2] B1 wire 字节布局未在计划中钉死偏移；本测试用 `encode()` 生成合法 wire，
//!      再以*按值定位*（LE/BE、u64/u32 皆试）的方式破坏 magic/预算常量，不依赖固定
//!      偏移。LE 为 security_finding.rs 家族惯例（FINDING_MAGIC 偏移 0 LE）。
//! [A3] `restore()` 自检通过后*直接*回到登记时冻结模式（非逐级）。
//! [A4] B1 `tighten` 严格向下（同级亦 Denied），与 B2 显式「向上/平级→Denied」一致。
//! [A5] 契约未钉死 Error 变体处，断言 `is_err()` 而非具体变体；已显式钉死处
//!      （如 register 身份非法→Denied、consume 代际不符→Denied）才断言具体变体。
//! [A6] 新枚举（Decision/DropReason/ReserveOutcome/SlotKind）契约未保证 derives，
//!      一律用 `matches!`/`match` 判定，不用 `assert_eq!` 整体比较。
//! [A7] 审计 seq（已核对 audit_congestion_v1.rs）：新 seq 须 > 水位且 >= 最近预留
//!      seq；*仅最近 seq* 同摘要幂等返回原槽（异摘要 Denied），更低 seq → Stale。
//!      `ack` 对 seq <= 水位幂等返回 Ok（非 Denied）；`takeover` 保留槽的 read 状态，
//!      故接管后 consume 只读尚未读过的槽。`consume_round` 的 verify 失败返回
//!      Ok(已消费数)（fail-closed 停止本轮），与 [A10] 的宽松断言一致。
//! [A8] BrainFacts / SecurityBrainConfigV2 等结构体契约未保证 PartialEq，逐字段比较。
//! [A9] `cross_brain_write` 仅「本脑工作区」Ok；本脑栈/其他地址一律 Denied（契约
//!      「落入本脑工作区→Ok；其他→Denied」）。
//! [A10] `consume_round` 的 verify 失败「停止本轮」：断言本轮未消费完全部记录
//!       （Err 或 Ok(部分) 皆可），不钉死错误风格；水位不推进、槽不提前释放。

use std::cell::{Cell, RefCell};

use sha2::{Digest, Sha256};

use cyxia_kernel_core::control_plane::{
    Error, Identity,
    ai_mode_v1::{OfflineModeAuthorization, OpsMode, OpsModeGate},
    audit_congestion_v1::{
        AUDIT_SLOTS, AuditCongestionLedger, GROUPS, MAX_PER_ROUND, RESERVED_SLOTS, ReserveOutcome,
        SLOTS_PER_GROUP, SlotKind,
    },
    backpressure_v1::{BackpressureArbiter, Decision, DropReason},
    dual_brain_v1::{
        Brain, BrainFacts, DualBrainIsolation, OPERATIONS_WORKSPACE_LIMIT, SECURITY_WORKSPACE_LIMIT,
    },
    role_budget_v0199::{CLASS_LIMITS, Class, Cpu0BudgetLedger, LIMIT_NS, Turn, WINDOW_NS},
    role_manifest_v0199::{
        CONTROL_CPU, NativeRole, NativeRoleManifest, PAGE_SIZE, PrivateRegion,
        REQUIRED_ONLINE_MASK, ROLES,
    },
    security_brain_config_v2::{
        CONFIG_BYTES, CONFIG_MAGIC, CPU_BUDGET_NS, DEADLINE_NS, MANIFEST_BYTES, MANIFEST_MAGIC,
        MAX_FINDINGS, MAX_INPUT_BYTES, MAX_MODEL_BYTES, ProtectedBrainRegistration, SINGLE_NS,
        SecurityBrainConfigV2, SecurityBrainModelManifestV2,
    },
    security_finding::FindingMode,
};

// ───────────────────────── 通用夹具 ─────────────────────────

/// 与 role_budget_v0199.rs in-file 测试完全一致的八角色 native manifest。
fn manifest() -> NativeRoleManifest {
    NativeRoleManifest {
        online_mask: REQUIRED_ONLINE_MASK,
        members: core::array::from_fn(|i| NativeRole {
            role: ROLES[i],
            actor: Identity {
                id: i as u64 + 1,
                generation: 1,
            },
            ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
            private_rw: PrivateRegion {
                base: 0x200000 + i as u64 * 0x10000,
                bytes: PAGE_SIZE,
            },
            caps: ROLES[i].allowed_caps(),
            control_ns_per_100ms: [
                30_000_000, 8_000_000, 4_000_000, 3_500_000, 4_000_000, 3_000_000, 4_500_000,
                3_000_000,
            ][i],
            cpu_mask: 1,
            thread_count: 1,
            endpoint_id: i as u64 + 1,
        }),
        other_protected_pool_bytes: 5 * 1024 * 1024,
        other_control_ns_per_100ms: 10_000_000,
    }
}

const ALL_CLASSES: [Class; 6] = [
    Class::Operations,
    Class::Security,
    Class::Decision,
    Class::Coordination,
    Class::Recovery,
    Class::Optional,
];

/// 以「reserve → 精确 settle（actual==reserved，同窗内）」推进真实账本，
/// 复刻 in-file `g1_control_window_retains_full_recovery_debit` 的计量模式。
struct BudgetDriver {
    ledger: Cpu0BudgetLedger,
    manifest: NativeRoleManifest,
    now: u64,
}

impl BudgetDriver {
    fn new() -> Self {
        Self {
            ledger: Cpu0BudgetLedger::new(),
            manifest: manifest(),
            now: 0,
        }
    }

    fn assert_conserved(&self) {
        let total = self.ledger.total_spent().unwrap();
        assert!(total <= LIMIT_NS, "total {total} must stay <= 70ms");
        for (class, limit) in ALL_CLASSES.iter().zip(CLASS_LIMITS.iter()) {
            assert!(
                self.ledger.spent(*class) <= *limit,
                "class {class:?} over its limit"
            );
        }
        assert!(
            !self.ledger.ordinary_closed(),
            "legal in-budget filling must not close ordinary admission"
        );
    }

    /// 角色类预留并精确结算；返回 Turn 以便检查 reserved_ns。
    fn role(&mut self, index: usize, class: Class, domain: u16, ns: u64) -> Turn {
        let actor = self.manifest.members[index].actor;
        let turn = self
            .ledger
            .reserve_role(
                &self.manifest,
                actor,
                CONTROL_CPU,
                class,
                domain,
                ns,
                self.now,
            )
            .expect("in-budget role reserve must succeed");
        let receipt = self
            .ledger
            .settle(CONTROL_CPU, turn, ns, self.now + ns)
            .expect("exact settle must succeed");
        assert!(!receipt.overrun && !receipt.crossed_window);
        self.now += ns;
        self.assert_conserved();
        turn
    }

    /// 内核 Recovery/Coordination 预留并精确结算。
    fn kernel(&mut self, class: Class, ns: u64) -> Turn {
        let turn = self
            .ledger
            .reserve_kernel(CONTROL_CPU, class, ns, self.now)
            .expect("in-budget kernel reserve must succeed");
        let receipt = self
            .ledger
            .settle(CONTROL_CPU, turn, ns, self.now + ns)
            .expect("exact settle must succeed");
        assert!(!receipt.overrun && !receipt.crossed_window);
        self.now += ns;
        self.assert_conserved();
        turn
    }
}

fn supervisor() -> Identity {
    Identity {
        id: 11,
        generation: 1,
    }
}
fn manager() -> Identity {
    Identity {
        id: 3,
        generation: 1,
    }
}
/// 代表 EL0 模型/运营脑的「模型侧」身份——绝非监督者。
fn model_actor() -> Identity {
    Identity {
        id: 6,
        generation: 1,
    }
}

fn digest(n: u8) -> [u8; 32] {
    [n; 32]
}

/// 从 ReserveOutcome 提取槽号；契约未保证 Debug/PartialEq，用穷尽 match 而非
/// `assert_eq!`/`{:?}` [A6]。
fn slot_index(outcome: ReserveOutcome) -> usize {
    match outcome {
        ReserveOutcome::Slot(s) => s,
        ReserveOutcome::DroppedTelemetry => panic!("expected Slot, got DroppedTelemetry"),
        ReserveOutcome::Rejected => panic!("expected Slot, got Rejected"),
    }
}

/// 构造离线授权（避免对未保证 Copy 的结构体用 struct-update 复用已移动值）。
fn offline_auth(mode: OpsMode, digest_byte: u8, passed: bool) -> OfflineModeAuthorization {
    OfflineModeAuthorization {
        mode,
        config_digest: digest(digest_byte),
        self_check_passed: passed,
    }
}

// ── B1 安全脑 Config/Manifest 夹具 ──

fn valid_config() -> SecurityBrainConfigV2 {
    SecurityBrainConfigV2 {
        boot_epoch: 1,
        security_epoch: 2,
        mode: FindingMode::Assisted,
        security_rule_hash: digest(0x51),
        model_hash: digest(0x61),
    }
}

fn config_wire() -> [u8; CONFIG_BYTES] {
    valid_config().encode()
}

fn valid_manifest(cwire: &[u8]) -> SecurityBrainModelManifestV2 {
    SecurityBrainModelManifestV2 {
        runtime_abi: 1,
        model_bytes: 1024,
        model_hash: digest(0x61), // == config.model_hash
        input_schema_hash: digest(0x71),
        output_schema_hash: digest(0x81),
        config_hash: Sha256::digest(cwire).into(), // == SHA-256(config_wire)
        vector_hash: digest(0x91),
    }
}

fn manifest_wire(cwire: &[u8]) -> [u8; MANIFEST_BYTES] {
    valid_manifest(cwire).encode()
}

fn register_assisted() -> ProtectedBrainRegistration {
    let cw = config_wire();
    let mw = manifest_wire(&cw);
    ProtectedBrainRegistration::register(&cw, &mw, true, manager(), supervisor())
        .expect("valid assets + trusted build must register")
}

/// 按值定位常量（LE/BE、u64/u32 皆试）并翻转首字节，不依赖固定偏移 [A2]。
fn flip_first(wire: &[u8], pattern: &[u8]) -> Option<Vec<u8>> {
    let at = wire.windows(pattern.len()).position(|w| w == pattern)?;
    let mut out = wire.to_vec();
    out[at] ^= 0xFF;
    Some(out)
}

fn corrupt_constant(wire: &[u8], value: u64) -> Vec<u8> {
    let le = value.to_le_bytes();
    let be = value.to_be_bytes();
    flip_first(wire, &le)
        .or_else(|| flip_first(wire, &be))
        .or_else(|| flip_first(wire, &le[..4]))
        .or_else(|| flip_first(wire, &be[4..]))
        .expect("constant must appear in the wire (LE/BE, u64/u32)")
}

// ── B3 双脑事实夹具（四区间两两不重叠）──

fn ops_facts() -> BrainFacts {
    BrainFacts {
        epoch: 1,
        endpoint: 10,
        address_space: 1,
        model_hash: digest(0x11),
        config_hash: digest(0x22),
        workspace_base: 0x1000_0000,
        workspace_bytes: OPERATIONS_WORKSPACE_LIMIT,
        stack_base: 0x2000_0000,
        stack_bytes: 64 * 1024,
    }
}

fn sec_facts() -> BrainFacts {
    BrainFacts {
        epoch: 2,
        endpoint: 20,
        address_space: 2,
        model_hash: digest(0x33),
        config_hash: digest(0x44),
        workspace_base: 0x3000_0000,
        workspace_bytes: SECURITY_WORKSPACE_LIMIT,
        stack_base: 0x4000_0000,
        stack_bytes: 64 * 1024,
    }
}

fn register_brains() -> DualBrainIsolation {
    DualBrainIsolation::register(ops_facts(), sec_facts(), supervisor())
        .expect("distinct, non-overlapping, in-limit facts must register")
}

/// 逐字段比较 BrainFacts [A8]。
fn assert_facts_eq(actual: &BrainFacts, expected: &BrainFacts) {
    assert_eq!(actual.epoch, expected.epoch);
    assert_eq!(actual.endpoint, expected.endpoint);
    assert_eq!(actual.address_space, expected.address_space);
    assert_eq!(actual.model_hash, expected.model_hash);
    assert_eq!(actual.config_hash, expected.config_hash);
    assert_eq!(actual.workspace_base, expected.workspace_base);
    assert_eq!(actual.workspace_bytes, expected.workspace_bytes);
    assert_eq!(actual.stack_base, expected.stack_base);
    assert_eq!(actual.stack_bytes, expected.stack_bytes);
}

/// 结构闸门：Class 的*穷尽*匹配（无通配臂）。若将来有人给 Class 增加业务面变体，
/// 此函数将无法编译——这是「业务热路径结构上不进入背压仲裁」的编译期证据。
fn control_class_tag(class: Class) -> &'static str {
    match class {
        Class::Operations => "operations-advice",
        Class::Security => "security-advice",
        Class::Decision => "deterministic-controller",
        Class::Coordination => "coordination",
        Class::Recovery => "recovery",
        Class::Optional => "training-optional",
    }
}

// ───────────────────────── 合取测试 ─────────────────────────

/// 用例①：满载窗背压优先级（机制层，按可达行为断言 [A1]）。把真实账本推到
/// 67.5ms（接近 70ms 上限）：建议/训练类（Optional/Operations/Security）已满，
/// 任何正请求被 Drop(ClassExhausted)；而 Recovery/Decision/Coordination 在自身类
/// 余量内仍 policy-Admit——单核过载下「牺牲建议、保留确定性控制/恢复」。并证明
/// 「Admit=策略允许尝试预留，账本仍是硬上限权威」（域级额度由账本兜底）。
/// 注：OverloadPriority 是总窗压保守层，经 decide() 在各类未超限的真实账本上
/// 不可达（见 [A1]）；此处用可达的 ClassExhausted 证明同一保留不变量。
#[test]
fn overload_backpressure_priority_order() {
    let mut d = BudgetDriver::new();
    // Operations 30ms（15 域×2ms）、Security 8ms（4×2ms）、Optional 8.5ms 满。
    for domain in 1..=15u16 {
        d.role(0, Class::Operations, domain, 2_000_000);
    }
    for domain in 1..=4u16 {
        d.role(1, Class::Security, domain, 2_000_000);
    }
    // Decision 7ms（域 1..8 控制器、9..14 发布器，各 0.5ms），留 0.5ms 余量。
    for domain in 1..=8u16 {
        d.role(2, Class::Decision, domain, 500_000);
    }
    for domain in 9..=14u16 {
        d.role(3, Class::Decision, domain, 500_000);
    }
    // Coordination 7ms（角色 3+3、内核 1），留 1ms 余量。
    d.role(5, Class::Coordination, 0, 3_000_000);
    d.role(7, Class::Coordination, 0, 3_000_000);
    d.kernel(Class::Coordination, 1_000_000);
    // Recovery 7ms，留 1ms 余量。
    d.kernel(Class::Recovery, 7_000_000);
    d.role(4, Class::Optional, 0, 4_000_000);
    d.role(6, Class::Optional, 0, 4_500_000);
    assert_eq!(d.ledger.total_spent(), Ok(67_500_000));

    // 建议/训练类已满：任何正请求被拒（ClassExhausted，可达）。
    for class in [Class::Optional, Class::Operations, Class::Security] {
        for req in [1u64, 3_000_000] {
            assert!(
                matches!(
                    BackpressureArbiter::decide(&d.ledger, class, req),
                    Decision::Drop(DropReason::ClassExhausted)
                ),
                "{class:?} advisory request must be refused under a full window"
            );
        }
    }
    // 受保护类在自身类余量内仍 Admit（永不因总窗压被策略丢弃）。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Recovery, 1_000_000),
        Decision::Admit
    ));
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Decision, 500_000),
        Decision::Admit
    ));
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Coordination, 1_000_000),
        Decision::Admit
    ));
    // 零请求恒 Invalid。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Recovery, 0),
        Decision::Drop(DropReason::Invalid)
    ));

    // 合取：Admit 是「允许尝试」，账本兜底硬上限。Decision 类级有余量 → Admit，
    // 但域 1 的每域额度已耗尽 → 账本 Exhausted；域 15 尚空 → 账本接受。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Decision, 500_000),
        Decision::Admit
    ));
    let actor2 = d.manifest.members[2].actor;
    assert_eq!(
        d.ledger.reserve_role(
            &d.manifest,
            actor2,
            CONTROL_CPU,
            Class::Decision,
            1,
            500_000,
            d.now
        ),
        Err(Error::Exhausted),
        "per-domain decision credit is the ledger's hard cap"
    );
    let t = d
        .ledger
        .reserve_role(
            &d.manifest,
            d.manifest.members[3].actor,
            CONTROL_CPU,
            Class::Decision,
            15,
            500_000,
            d.now,
        )
        .expect("free domain 15 must be admittable");
    d.ledger
        .settle(CONTROL_CPU, t, 500_000, d.now + 500_000)
        .unwrap();
    d.now += 500_000;
    // 真实 Recovery 预留成功，证明受保护类 Admit 诚实。
    let r = d
        .ledger
        .reserve_kernel(CONTROL_CPU, Class::Recovery, 1_000_000, d.now)
        .expect("recovery within class limit must reserve");
    d.ledger
        .settle(CONTROL_CPU, r, 1_000_000, d.now + 1_000_000)
        .unwrap();
    d.now += 1_000_000;
    assert_eq!(d.ledger.total_spent(), Ok(69_000_000));
    // 建议类仍被拒（满载窗）。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Optional, 3_000_000),
        Decision::Drop(DropReason::ClassExhausted)
    ));
}

/// 用例②：15 域同等 AI 接入。Operations 类每域每窗恰 1 槽 ≤2ms；同域第二次被拒
/// 而他域仍可准入（无域饿死）；身份换代不能 refill；新窗口恢复同等接入。
#[test]
fn fifteen_domains_equal_ai_access() {
    let mut d = BudgetDriver::new();
    // 先填域 1..=7。
    for domain in 1..=7u16 {
        let turn = d.role(0, Class::Operations, domain, 2_000_000);
        assert!(turn.reserved_ns() <= 2_000_000, "each slot <= 2ms");
    }
    // 同域第二次被拒（即便仅 1ns）。
    let actor = d.manifest.members[0].actor;
    assert_eq!(
        d.ledger.reserve_role(
            &d.manifest,
            actor,
            CONTROL_CPU,
            Class::Operations,
            1,
            1,
            d.now
        ),
        Err(Error::Exhausted),
        "a domain gets exactly one slot per window"
    );
    // 他域（8）仍可准入——无饿死。
    d.role(0, Class::Operations, 8, 2_000_000);
    // 填满 9..=15。
    for domain in 9..=15u16 {
        d.role(0, Class::Operations, domain, 2_000_000);
    }
    assert_eq!(d.ledger.spent(Class::Operations), 30_000_000);
    assert_eq!(d.ledger.total_spent(), Ok(30_000_000));
    // 每域第二次均被拒。
    for domain in 1..=15u16 {
        assert_eq!(
            d.ledger.reserve_role(
                &d.manifest,
                actor,
                CONTROL_CPU,
                Class::Operations,
                domain,
                1,
                d.now
            ),
            Err(Error::Exhausted),
            "domain {domain} second attempt must be rejected"
        );
    }
    // 身份换代不能 refill 已用域位图。
    let mut restarted = d.manifest;
    restarted.members[0].actor.generation += 1;
    assert_eq!(
        d.ledger.reserve_role(
            &restarted,
            restarted.members[0].actor,
            CONTROL_CPU,
            Class::Operations,
            1,
            1,
            d.now
        ),
        Err(Error::Exhausted),
        "identity churn must not refill a domain slot"
    );
    // 超过 2ms 的单槽请求被拒（新账本，域 1 尚空）。
    let mut fresh = Cpu0BudgetLedger::new();
    let m = manifest();
    assert_eq!(
        fresh.reserve_role(
            &m,
            m.members[0].actor,
            CONTROL_CPU,
            Class::Operations,
            1,
            2_000_001,
            0
        ),
        Err(Error::Exhausted),
        "a single Operations slot must be <= 2ms"
    );
    // 非法域号。
    for bad in [0u16, 16] {
        assert_eq!(
            fresh.reserve_role(
                &m,
                m.members[0].actor,
                CONTROL_CPU,
                Class::Operations,
                bad,
                1,
                0
            ),
            Err(Error::Invalid)
        );
    }
    // 新窗口恢复同等接入（每窗语义）。
    let t = d
        .ledger
        .reserve_role(
            &d.manifest,
            actor,
            CONTROL_CPU,
            Class::Operations,
            1,
            2_000_000,
            WINDOW_NS,
        )
        .expect("a new window restores equal per-domain access");
    d.ledger
        .settle(CONTROL_CPU, t, 2_000_000, WINDOW_NS + 2_000_000)
        .unwrap();
    assert_eq!(d.ledger.spent(Class::Operations), 2_000_000);
}

/// 用例③：双脑跨写拒绝 + 单脑崩溃隔离。跨脑写恒 Denied、本脑工作区 Ok；
/// crash(Operations) 不损坏 Security 事实与 live；确定性路径全程不受影响。
#[test]
fn dual_brain_cross_write_and_crash_isolation() {
    let mut iso = register_brains();
    let ops = ops_facts();
    let sec = sec_facts();
    assert!(iso.live(Brain::Operations) && iso.live(Brain::Security));
    assert!(iso.deterministic_unaffected());

    // 跨脑写：落入另一脑工作区/栈 → Denied（含末字节与跨界范围）。
    // Brain 契约未保证 Copy，逐次新建变体而非循环复用 [A6]。
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, sec.workspace_base, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(
            Brain::Operations,
            sec.workspace_base + sec.workspace_bytes - 1,
            1
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, sec.stack_base, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, sec.workspace_base - 1, 2),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Security, ops.workspace_base, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(
            Brain::Security,
            ops.workspace_base + ops.workspace_bytes - 1,
            1
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Security, ops.stack_base, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Security, ops.workspace_base - 1, 2),
        Err(Error::Denied)
    );
    // 本脑工作区 Ok（含末字节）；本脑栈/其他地址 Denied [A9]。
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, ops.workspace_base, 1),
        Ok(())
    );
    assert_eq!(
        iso.cross_brain_write(
            Brain::Operations,
            ops.workspace_base + ops.workspace_bytes - 1,
            1
        ),
        Ok(())
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Security, sec.workspace_base, 1),
        Ok(())
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, ops.stack_base, 1),
        Err(Error::Denied),
        "own stack is not the own-workspace write path"
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, 0x5000_0000, 1),
        Err(Error::Denied)
    );

    // 单脑崩溃：另一脑事实与 live 不变，本脑事实保留。
    iso.crash(Brain::Operations);
    assert!(!iso.live(Brain::Operations));
    assert!(iso.live(Brain::Security));
    assert_facts_eq(iso.facts(Brain::Security), &sec);
    assert_facts_eq(iso.facts(Brain::Operations), &ops);
    assert!(iso.deterministic_unaffected());
    // 隔离在崩溃后仍然成立。
    assert_eq!(
        iso.cross_brain_write(Brain::Security, ops.workspace_base, 1),
        Err(Error::Denied)
    );

    // 登记负向：重叠/超限/同 epoch 一律拒绝（变体未钉死 → is_err [A5]）。
    let mut overlap = sec_facts();
    overlap.workspace_base = ops.workspace_base; // 与 ops 工作区重叠
    assert!(DualBrainIsolation::register(ops_facts(), overlap, supervisor()).is_err());
    let mut over = ops_facts();
    over.workspace_bytes = OPERATIONS_WORKSPACE_LIMIT + 1;
    assert!(DualBrainIsolation::register(over, sec_facts(), supervisor()).is_err());
    let mut same_epoch = sec_facts();
    same_epoch.epoch = ops.epoch;
    assert!(DualBrainIsolation::register(ops_facts(), same_epoch, supervisor()).is_err());
    let mut zero_ws = ops_facts();
    zero_ws.workspace_bytes = 0;
    assert!(DualBrainIsolation::register(zero_ws, sec_facts(), supervisor()).is_err());
}

/// 用例④：公共代码故障双降级但确定性路径不受影响；旧 epoch 被识别。
#[test]
fn common_code_fault_degrades_both_but_not_deterministic() {
    let mut iso = register_brains();
    let ops = ops_facts();
    let sec = sec_facts();
    assert!(iso.deterministic_unaffected());

    iso.common_code_fault();
    assert!(!iso.live(Brain::Operations));
    assert!(!iso.live(Brain::Security));
    assert!(
        iso.deterministic_unaffected(),
        "deterministic adjudication/publish/recovery never depends on either brain"
    );
    // 事实保留（降级不清除登记）。
    assert_facts_eq(iso.facts(Brain::Operations), &ops);
    assert_facts_eq(iso.facts(Brain::Security), &sec);

    // 旧 epoch 识别：当前 epoch 不算 stale，任何异值算 stale。
    assert!(!iso.stale_epoch(Brain::Operations, ops.epoch));
    assert!(!iso.stale_epoch(Brain::Security, sec.epoch));
    assert!(iso.stale_epoch(Brain::Operations, ops.epoch + 1));
    assert!(iso.stale_epoch(Brain::Security, sec.epoch + 1));
    assert!(iso.stale_epoch(Brain::Operations, 0));

    // 单脑崩溃后 stale 判定仍基于保留事实。
    let mut iso2 = register_brains();
    iso2.crash(Brain::Security);
    assert!(!iso2.stale_epoch(Brain::Security, sec.epoch));
    assert!(iso2.stale_epoch(Brain::Security, sec.epoch + 1));
    assert!(iso2.deterministic_unaffected());
}

/// 用例⑤：安全 Config 坏字节/坏绑定 → 登记 Ok 但 DISABLED+degraded（fail-closed）；
/// trusted_build=false → DISABLED；degraded 登记不可恢复；身份非法 → Denied。
#[test]
fn security_config_error_degrades_disabled() {
    // 常量钉死（契约值）。
    assert_eq!(CONFIG_BYTES, 128);
    assert_eq!(MANIFEST_BYTES, 192);
    assert_eq!(CONFIG_MAGIC, 0x4359_5342);
    assert_eq!(MANIFEST_MAGIC, 0x4359_534D);
    assert_eq!(CPU_BUDGET_NS, 8_000_000);
    assert_eq!(SINGLE_NS, 2_000_000);
    assert_eq!(DEADLINE_NS, 50_000_000);
    assert_eq!(MAX_INPUT_BYTES, 4096);
    assert_eq!(MAX_MODEL_BYTES, 32768);
    assert_eq!(MAX_FINDINGS, 4);

    let cw = config_wire();
    let mw = manifest_wire(&cw);
    assert_eq!(cw.len(), CONFIG_BYTES);
    assert_eq!(mw.len(), MANIFEST_BYTES);

    // 正向：合法资产 + 可信构建 → Assisted、非 degraded。
    let good = register_assisted();
    assert_eq!(good.mode(), FindingMode::Assisted);
    assert!(!good.degraded());
    assert_eq!(good.config().boot_epoch, 1);
    assert_eq!(good.config().security_epoch, 2);
    // 编解码往返（逐字段 [A8]）。
    let dec = SecurityBrainConfigV2::decode(&cw).expect("valid config decodes");
    assert_eq!(dec.boot_epoch, 1);
    assert_eq!(dec.security_epoch, 2);
    assert_eq!(dec.mode, FindingMode::Assisted);
    assert_eq!(dec.security_rule_hash, digest(0x51));
    assert_eq!(dec.model_hash, digest(0x61));
    let mdec = SecurityBrainModelManifestV2::decode(&mw).expect("valid manifest decodes");
    assert_eq!(mdec.model_bytes, 1024);
    let expected_config_hash: [u8; 32] = Sha256::digest(&cw).into();
    assert_eq!(mdec.config_hash, expected_config_hash);

    // 坏 magic / 坏预算常量 → decode Err，登记 Disabled+degraded [A2]。
    let bad_magic = corrupt_constant(&cw, u64::from(CONFIG_MAGIC));
    assert!(SecurityBrainConfigV2::decode(&bad_magic).is_err());
    let bad_budget = corrupt_constant(&cw, CPU_BUDGET_NS);
    assert!(SecurityBrainConfigV2::decode(&bad_budget).is_err());
    for bad in [&bad_magic, &bad_budget] {
        let reg = ProtectedBrainRegistration::register(bad, &mw, true, manager(), supervisor())
            .expect("bad assets register Ok (fail-closed), not Err");
        assert_eq!(reg.mode(), FindingMode::Disabled);
        assert!(reg.degraded());
    }
    // 坏 manifest magic 同样降级。
    let bad_mmagic = corrupt_constant(&mw, u64::from(MANIFEST_MAGIC));
    let reg = ProtectedBrainRegistration::register(&cw, &bad_mmagic, true, manager(), supervisor())
        .unwrap();
    assert_eq!(reg.mode(), FindingMode::Disabled);
    assert!(reg.degraded());

    // 长度错误 → decode Err → 降级。
    assert!(SecurityBrainConfigV2::decode(&cw[..CONFIG_BYTES - 1]).is_err());
    let mut long = cw.to_vec();
    long.push(0);
    assert!(SecurityBrainConfigV2::decode(&long).is_err());
    assert!(SecurityBrainConfigV2::decode(&[]).is_err());
    let reg = ProtectedBrainRegistration::register(
        &cw[..CONFIG_BYTES - 1],
        &mw,
        true,
        manager(),
        supervisor(),
    )
    .unwrap();
    assert_eq!(reg.mode(), FindingMode::Disabled);
    assert!(reg.degraded());

    // 绑定失配：config_hash != SHA-256(config_wire)。
    let mut bad_bind = valid_manifest(&cw);
    bad_bind.config_hash = digest(0xEE);
    let reg = ProtectedBrainRegistration::register(
        &cw,
        &bad_bind.encode(),
        true,
        manager(),
        supervisor(),
    )
    .unwrap();
    assert_eq!(reg.mode(), FindingMode::Disabled);
    assert!(reg.degraded());
    // 绑定失配：manifest.model_hash != config.model_hash。
    let mut bad_model = valid_manifest(&cw);
    bad_model.model_hash = digest(0xFF);
    let reg = ProtectedBrainRegistration::register(
        &cw,
        &bad_model.encode(),
        true,
        manager(),
        supervisor(),
    )
    .unwrap();
    assert_eq!(reg.mode(), FindingMode::Disabled);
    assert!(reg.degraded());

    // manifest decode 负向：model_bytes 0 / 超限 / 全 0 hash。
    let mut zero_bytes = valid_manifest(&cw);
    zero_bytes.model_bytes = 0;
    assert!(SecurityBrainModelManifestV2::decode(&zero_bytes.encode()).is_err());
    let mut over_bytes = valid_manifest(&cw);
    over_bytes.model_bytes = MAX_MODEL_BYTES + 1;
    assert!(SecurityBrainModelManifestV2::decode(&over_bytes.encode()).is_err());
    let mut zero_hash = valid_manifest(&cw);
    zero_hash.vector_hash = [0; 32];
    assert!(SecurityBrainModelManifestV2::decode(&zero_hash.encode()).is_err());

    // trusted_build=false → Disabled+degraded（即便资产合法）。
    let untrusted =
        ProtectedBrainRegistration::register(&cw, &mw, false, manager(), supervisor()).unwrap();
    assert_eq!(untrusted.mode(), FindingMode::Disabled);
    assert!(untrusted.degraded());

    // 身份非法 → Err(Denied)（契约显式）。
    let bad_id = Identity {
        id: 0,
        generation: 1,
    };
    // ProtectedBrainRegistration 未保证 PartialEq → 用 matches! 判定 [A6]。
    assert!(matches!(
        ProtectedBrainRegistration::register(&cw, &mw, true, bad_id, supervisor()),
        Err(Error::Denied)
    ));
    assert!(matches!(
        ProtectedBrainRegistration::register(&cw, &mw, true, manager(), bad_id),
        Err(Error::Denied)
    ));

    // degraded 登记不可恢复（即便自检通过）；变体未钉死 → is_err [A5]。
    let mut degraded =
        ProtectedBrainRegistration::register(&bad_magic, &mw, true, manager(), supervisor())
            .unwrap();
    assert!(degraded.degraded());
    assert!(degraded.restore(supervisor(), || Ok(())).is_err());
    assert_eq!(degraded.mode(), FindingMode::Disabled);
}

/// 用例⑥：安全模式无模型提升入口。监督者只收紧（向下）、自检恢复至多到冻结模式；
/// 向上/同级 tighten 与非监督者一律 Denied。门面无模型/训练器/消息入口（编译期事实），
/// 行为上仅监督者 Identity 可变更模式。
#[test]
fn security_mode_no_model_elevation() {
    let mut reg = register_assisted();
    assert_eq!(reg.mode(), FindingMode::Assisted);

    // 监督者向下收紧：Assisted→Shadow→Disabled。
    reg.tighten(supervisor(), FindingMode::Shadow).unwrap();
    assert_eq!(reg.mode(), FindingMode::Shadow);
    reg.tighten(supervisor(), FindingMode::Disabled).unwrap();
    assert_eq!(reg.mode(), FindingMode::Disabled);

    // 向上 tighten → Denied。
    assert_eq!(
        reg.tighten(supervisor(), FindingMode::Shadow),
        Err(Error::Denied)
    );
    assert_eq!(
        reg.tighten(supervisor(), FindingMode::Assisted),
        Err(Error::Denied)
    );
    assert_eq!(reg.mode(), FindingMode::Disabled);
    // 同级 tighten → Denied（严格向下 [A4]）。
    assert_eq!(
        reg.tighten(supervisor(), FindingMode::Disabled),
        Err(Error::Denied)
    );

    // 非监督者（模型侧/管理角色）即便向下亦 Denied。
    assert_eq!(
        reg.tighten(model_actor(), FindingMode::Disabled),
        Err(Error::Denied)
    );
    assert_eq!(
        reg.tighten(manager(), FindingMode::Disabled),
        Err(Error::Denied)
    );

    // 自检通过恢复到冻结模式 Assisted [A3]。
    reg.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(reg.mode(), FindingMode::Assisted);
    // 自检失败保持收紧态。
    reg.tighten(supervisor(), FindingMode::Shadow).unwrap();
    assert!(reg.restore(supervisor(), || Err(Error::NotReady)).is_err());
    assert_eq!(reg.mode(), FindingMode::Shadow);
    // 非监督者恢复 Denied。
    assert_eq!(reg.restore(model_actor(), || Ok(())), Err(Error::Denied));
    assert_eq!(reg.mode(), FindingMode::Shadow);
    // 再次自检通过回到冻结 Assisted。
    reg.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(reg.mode(), FindingMode::Assisted);
}

/// 用例⑦：运营模式门离线自检 + 收紧/恢复。离线 ASSISTED+自检通过→assisted()；
/// 自检失败→AiDisabled（冻结许可保留供恢复）；向下收紧需非 0 故障摘要；恢复≤冻结；
/// 非监督者 Denied。
#[test]
fn ops_mode_offline_selfcheck_and_tighten_restore() {
    let mut gate =
        OpsModeGate::new(offline_auth(OpsMode::Assisted, 0x42, true), supervisor()).unwrap();
    assert_eq!(gate.mode(), OpsMode::Assisted);
    assert!(gate.assisted());

    // 自检失败 → 当前 AiDisabled，但冻结许可保留。
    let failed = offline_auth(OpsMode::Assisted, 0x42, false);
    let mut g2 = OpsModeGate::new(failed, supervisor()).unwrap();
    assert_eq!(g2.mode(), OpsMode::AiDisabled);
    assert!(!g2.assisted());
    g2.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(
        g2.mode(),
        OpsMode::Assisted,
        "frozen offline permit survives self-check failure"
    );

    // 非法离线授权 → Err（变体未钉死 [A5]）。
    let zero_digest = OfflineModeAuthorization {
        mode: OpsMode::Assisted,
        config_digest: [0; 32],
        self_check_passed: true,
    };
    assert!(OpsModeGate::new(zero_digest, supervisor()).is_err());
    let bad_id = Identity {
        id: 0,
        generation: 1,
    };
    assert!(OpsModeGate::new(offline_auth(OpsMode::Assisted, 0x42, true), bad_id).is_err());

    // 向下收紧需非 0 故障摘要。
    gate.tighten(supervisor(), OpsMode::Shadow, digest(0x77))
        .unwrap();
    assert_eq!(gate.mode(), OpsMode::Shadow);
    assert!(!gate.assisted());
    gate.tighten(supervisor(), OpsMode::AiDisabled, digest(0x78))
        .unwrap();
    assert_eq!(gate.mode(), OpsMode::AiDisabled);
    // 向上/平级 → Denied（契约显式）。
    assert_eq!(
        gate.tighten(supervisor(), OpsMode::Shadow, digest(0x79)),
        Err(Error::Denied)
    );
    assert_eq!(
        gate.tighten(supervisor(), OpsMode::AiDisabled, digest(0x79)),
        Err(Error::Denied)
    );
    // 0 故障摘要 → Err（变体未钉死 [A5]）。
    assert!(
        gate.tighten(supervisor(), OpsMode::Shadow, [0; 32])
            .is_err()
    );
    // 非监督者 → Denied（任务显式）。
    assert_eq!(
        gate.tighten(model_actor(), OpsMode::Shadow, digest(0x79)),
        Err(Error::Denied)
    );

    // 恢复≤冻结：自检通过回到 Assisted；失败保持。
    assert!(gate.restore(supervisor(), || Err(Error::NotReady)).is_err());
    assert_eq!(gate.mode(), OpsMode::AiDisabled);
    gate.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(gate.mode(), OpsMode::Assisted);
    assert!(gate.assisted());
    assert_eq!(gate.restore(model_actor(), || Ok(())), Err(Error::Denied));

    // 冻结许可为 Shadow 时，恢复至多 Shadow（不得越冻结到 Assisted）。
    let shadow_offline = offline_auth(OpsMode::Shadow, 0x42, true);
    let mut g3 = OpsModeGate::new(shadow_offline, supervisor()).unwrap();
    assert_eq!(g3.mode(), OpsMode::Shadow);
    g3.tighten(supervisor(), OpsMode::AiDisabled, digest(0x7A))
        .unwrap();
    g3.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(
        g3.mode(),
        OpsMode::Shadow,
        "restore capped at the frozen permit"
    );
    assert!(!g3.assisted());
}

/// 用例⑧：审计槽满拒新增授权 + 关键证据不覆盖 + DENY 聚合不占槽 + 遥测可丢 +
/// 预留分区仍可用 + 同 seq 同摘要幂等。
#[test]
fn audit_full_slots_reject_critical_drop_telemetry() {
    // 结构守恒：64 = 16 预留 + 16 组×3。
    assert_eq!(AUDIT_SLOTS, 64);
    assert_eq!(RESERVED_SLOTS, 16);
    assert_eq!(GROUPS, 16);
    assert_eq!(SLOTS_PER_GROUP, 3);
    assert_eq!(MAX_PER_ROUND, 8);
    assert_eq!(AUDIT_SLOTS, RESERVED_SLOTS + GROUPS * SLOTS_PER_GROUP);

    assert!(AuditCongestionLedger::new(0).is_err());
    let mut ledger = AuditCongestionLedger::new(1).unwrap();

    // 填满组 0 的 3 槽。
    let mut slots = Vec::new();
    for seq in 1..=3u64 {
        let s = slot_index(
            ledger
                .reserve(
                    SlotKind::Group { group: 0 },
                    true,
                    seq,
                    digest(seq as u8),
                    seq * 1_000_000,
                )
                .unwrap(),
        );
        assert!(s < AUDIT_SLOTS);
        slots.push(s);
    }
    assert_eq!(slots.len(), 3);
    assert!(slots[0] != slots[1] && slots[1] != slots[2] && slots[0] != slots[2]);
    assert_eq!(ledger.metrics().occupied, 3);

    // 幂等：*仅最近 seq* 同摘要返回原槽 [A7]；异摘要 Denied。趁 seq 3 仍是最近
    // 预留 seq 时立即重试（更高 seq 预留后更低 seq 会 Stale，故不可延后）。
    let retry = slot_index(
        ledger
            .reserve(SlotKind::Group { group: 0 }, true, 3, digest(3), 3_500_000)
            .unwrap(),
    );
    assert_eq!(
        retry, slots[2],
        "idempotent retry returns the original slot"
    );
    assert!(
        matches!(
            ledger.reserve(SlotKind::Group { group: 0 }, true, 3, digest(99), 3_500_000),
            Err(Error::Denied)
        ),
        "same seq with a different digest must be Denied"
    );
    assert_eq!(
        ledger.metrics().occupied,
        3,
        "replay must not occupy a new slot"
    );

    // 槽满：关键 → Rejected（绝不覆盖未确认/关键证据）。
    assert!(matches!(
        ledger
            .reserve(SlotKind::Group { group: 0 }, true, 4, digest(4), 4_000_000)
            .unwrap(),
        ReserveOutcome::Rejected
    ));
    assert_eq!(
        ledger.metrics().occupied,
        3,
        "Rejected must not overwrite unacked slots"
    );
    assert_eq!(ledger.metrics().rejected_new, 1);
    // 非关键普通遥测 → DroppedTelemetry（聚合计数）。
    assert!(matches!(
        ledger
            .reserve(SlotKind::Group { group: 0 }, false, 5, digest(5), 5_000_000)
            .unwrap(),
        ReserveOutcome::DroppedTelemetry
    ));
    assert_eq!(ledger.metrics().occupied, 3);
    assert_eq!(ledger.metrics().dropped_telemetry, 1);

    // DENY 聚合不占槽。
    for _ in 0..3 {
        ledger.deny();
    }
    assert_eq!(ledger.metrics().deny_count, 3);
    assert_eq!(ledger.metrics().occupied, 3);

    // 预留分区仍可用；其他组不受本组满影响。
    assert!(matches!(
        ledger
            .reserve(SlotKind::Reserved, true, 6, digest(6), 6_000_000)
            .unwrap(),
        ReserveOutcome::Slot(_)
    ));
    assert!(matches!(
        ledger
            .reserve(SlotKind::Group { group: 1 }, true, 7, digest(7), 7_000_000)
            .unwrap(),
        ReserveOutcome::Slot(_)
    ));

    // seq 必须 > 水位（初始 0）。
    assert!(
        ledger
            .reserve(SlotKind::Group { group: 2 }, true, 0, digest(0), 9_000_000)
            .is_err()
    );
    // 严格递增：跳过 seq 9 预留 10 后，回填未用过的 9 → Err [A7]。
    assert!(matches!(
        ledger
            .reserve(
                SlotKind::Group { group: 2 },
                true,
                10,
                digest(10),
                10_000_000
            )
            .unwrap(),
        ReserveOutcome::Slot(_)
    ));
    assert!(
        ledger
            .reserve(SlotKind::Group { group: 2 }, true, 9, digest(9), 11_000_000)
            .is_err()
    );
    // 非法组号。
    assert!(
        ledger
            .reserve(
                SlotKind::Group { group: 16 },
                true,
                11,
                digest(11),
                12_000_000
            )
            .is_err()
    );
}

/// 用例⑨：消费每轮 ≤8 + 按剩余协调额度让出 + verify 失败停止本轮 + 水位不越 +
/// 消费不提前清槽（ACK 才释放）。
#[test]
fn audit_consume_round_bounds_and_yield() {
    let mut ledger = AuditCongestionLedger::new(1).unwrap();
    // 10 条待消费：组 0(1-3)、组 1(4-6)、组 2(7-9)、预留(10)。
    // SlotKind 契约未保证 Copy，逐次新建 [A6]。
    for seq in 1..=10u64 {
        let kind = match seq {
            1..=3 => SlotKind::Group { group: 0 },
            4..=6 => SlotKind::Group { group: 1 },
            7..=9 => SlotKind::Group { group: 2 },
            _ => SlotKind::Reserved,
        };
        assert!(matches!(
            ledger
                .reserve(kind, true, seq, digest(seq as u8), seq * 1_000_000)
                .unwrap(),
            ReserveOutcome::Slot(_)
        ));
    }
    assert_eq!(ledger.metrics().occupied, 10);

    // 第一轮：充足额度 → 恰 8 条（≤8），verify 逐条收到正确 (seq,digest)。
    let calls = Cell::new(0u32);
    let seen = RefCell::new(Vec::<(u64, [u8; 32])>::new());
    let n = ledger
        .consume_round(1, 100_000_000, 1_000_000, 20_000_000, |seq, d| {
            calls.set(calls.get() + 1);
            seen.borrow_mut().push((seq, *d));
            Ok(())
        })
        .unwrap();
    assert_eq!(n, MAX_PER_ROUND, "ample quota consumes up to 8");
    assert_eq!(calls.get(), 8);
    {
        let s = seen.borrow();
        let mut seqs: Vec<u64> = s.iter().map(|(q, _)| *q).collect();
        seqs.sort_unstable();
        seqs.dedup();
        assert_eq!(seqs.len(), 8, "consumed seqs are distinct");
        for (q, d) in s.iter() {
            assert!((1..=10).contains(q));
            assert_eq!(*d, digest(*q as u8), "verify sees the reserved digest");
        }
    }
    assert_eq!(ledger.metrics().consumed_cpu_ns, 8_000_000);
    assert_eq!(
        ledger.metrics().ack_watermark,
        0,
        "consume never crosses the watermark"
    );
    assert_eq!(
        ledger.metrics().occupied,
        10,
        "consume does not release slots"
    );

    // 第二轮：剩余 2 条。
    let n2 = ledger
        .consume_round(1, 100_000_000, 1_000_000, 21_000_000, |_, _| Ok(()))
        .unwrap();
    assert_eq!(n2, 2);
    assert_eq!(ledger.metrics().consumed_cpu_ns, 10_000_000);

    // ACK 才释放：全部已读 → 逐条 ack 推进水位至 10。
    for seq in 1..=10u64 {
        ledger.ack(1, seq, digest(seq as u8)).unwrap();
    }
    assert_eq!(ledger.metrics().ack_watermark, 10);
    assert_eq!(ledger.metrics().occupied, 0);

    // 代际不符 → Denied（契约显式）。
    assert_eq!(
        ledger.consume_round(99, 100_000_000, 1_000_000, 22_000_000, |_, _| Ok(())),
        Err(Error::Denied)
    );

    // 让出：剩余额度 < per_record → 0 条、verify 不被调用。
    let mut y = AuditCongestionLedger::new(1).unwrap();
    for seq in 1..=3u64 {
        y.reserve(
            SlotKind::Group { group: 0 },
            true,
            seq,
            digest(seq as u8),
            seq * 1_000_000,
        )
        .unwrap();
    }
    let ycalls = Cell::new(0u32);
    let got = y
        .consume_round(1, 999_999, 1_000_000, 10_000_000, |_, _| {
            ycalls.set(ycalls.get() + 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(got, 0, "must yield when remaining < per_record");
    assert_eq!(ycalls.get(), 0);
    assert_eq!(y.metrics().consumed_cpu_ns, 0);
    // 边界：剩余 == per_record → 恰 1 条。
    let got = y
        .consume_round(1, 1_000_000, 1_000_000, 10_000_000, |_, _| Ok(()))
        .unwrap();
    assert_eq!(got, 1);

    // verify 失败停止本轮 [A10]：未消费完全部 3 条，水位不推进、槽不释放。
    let mut f = AuditCongestionLedger::new(1).unwrap();
    for seq in 1..=3u64 {
        f.reserve(
            SlotKind::Group { group: 0 },
            true,
            seq,
            digest(seq as u8),
            seq * 1_000_000,
        )
        .unwrap();
    }
    let fcalls = Cell::new(0u32);
    let result = f.consume_round(1, 100_000_000, 1_000_000, 10_000_000, |_, _| {
        fcalls.set(fcalls.get() + 1);
        if fcalls.get() >= 3 {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    });
    match result {
        Err(_) => {}
        Ok(n) => assert!(
            n < 3,
            "a failing verify must stop the round before all records"
        ),
    }
    assert_eq!(f.metrics().ack_watermark, 0);
    assert_eq!(
        f.metrics().occupied,
        3,
        "no early release on verify failure"
    );
    // 恢复：失败轮已把 verify 通过的前 2 条标记为已读，剩余记录由后续成功轮次
    // 读取；两轮足以读全（对「已读」标记实现稳健），随后全部可 ACK。
    for _ in 0..2 {
        f.consume_round(1, 100_000_000, 1_000_000, 11_000_000, |_, _| Ok(()))
            .unwrap();
    }
    for seq in 1..=3u64 {
        f.ack(1, seq, digest(seq as u8)).unwrap();
    }
    assert_eq!(f.metrics().ack_watermark, 3);
    assert_eq!(f.metrics().occupied, 0);
}

/// 用例⑩：ACK 仅释放已读且摘要匹配的槽、水位单调连续推进；接管验旧代际/水位、
/// 保留未确认槽、关闭旧代际读/ACK。
#[test]
fn audit_ack_watermark_and_takeover() {
    let mut ledger = AuditCongestionLedger::new(1).unwrap();
    // 组 0(1-3)、组 1(4-5)。
    for (seq, group) in [(1u64, 0u16), (2, 0), (3, 0), (4, 1), (5, 1)] {
        assert!(matches!(
            ledger
                .reserve(
                    SlotKind::Group { group },
                    true,
                    seq,
                    digest(seq as u8),
                    seq * 1_000_000
                )
                .unwrap(),
            ReserveOutcome::Slot(_)
        ));
    }
    // 未读先 ACK → Denied。
    assert_eq!(ledger.ack(1, 1, digest(1)), Err(Error::Denied));
    // 读全 5 条。
    let n = ledger
        .consume_round(1, 100_000_000, 1_000_000, 10_000_000, |_, _| Ok(()))
        .unwrap();
    assert_eq!(n, 5);

    // 连续水位：ack1→1；ack3（2 未确认）→水位仍 1；ack2→3。
    ledger.ack(1, 1, digest(1)).unwrap();
    assert_eq!(ledger.metrics().ack_watermark, 1);
    ledger.ack(1, 3, digest(3)).unwrap();
    assert_eq!(
        ledger.metrics().ack_watermark,
        1,
        "watermark advances contiguously only"
    );
    assert_eq!(ledger.metrics().occupied, 3);
    // 异摘要 → Denied，槽不释放。
    assert_eq!(ledger.ack(1, 2, digest(99)), Err(Error::Denied));
    assert_eq!(ledger.metrics().occupied, 3);
    ledger.ack(1, 2, digest(2)).unwrap();
    assert_eq!(ledger.metrics().ack_watermark, 3);
    assert_eq!(ledger.metrics().occupied, 2);
    // 已释放槽再 ACK（seq <= 水位）→ 幂等 Ok，水位不动 [A7]。
    ledger.ack(1, 1, digest(1)).unwrap();
    assert_eq!(
        ledger.metrics().ack_watermark,
        3,
        "idempotent re-ack must not move the frontier"
    );

    // 新增未读槽 6。
    assert!(matches!(
        ledger
            .reserve(SlotKind::Group { group: 2 }, true, 6, digest(6), 11_000_000)
            .unwrap(),
        ReserveOutcome::Slot(_)
    ));
    assert_eq!(
        ledger.ack(1, 6, digest(6)),
        Err(Error::Denied),
        "unread slot cannot be acked"
    );
    assert_eq!(ledger.metrics().occupied, 3);

    // 接管负向：旧代际不符 / 水位不符 / new_gen<=old_gen（变体未钉死 [A5]）。
    assert!(ledger.takeover(99, 3, 2, 12_000_000).is_err());
    assert!(ledger.takeover(1, 2, 2, 12_000_000).is_err());
    assert!(ledger.takeover(1, 4, 2, 12_000_000).is_err());
    assert!(ledger.takeover(1, 3, 1, 12_000_000).is_err());
    assert!(ledger.takeover(1, 3, 0, 12_000_000).is_err());

    // 合法接管：保留未确认槽（4,5,6），关闭旧代际。
    ledger.takeover(1, 3, 2, 12_000_000).unwrap();
    assert_eq!(
        ledger.metrics().occupied,
        3,
        "takeover retains unacked slots"
    );
    assert_eq!(
        ledger.ack(1, 4, digest(4)),
        Err(Error::Denied),
        "old-gen ACK closed"
    );
    assert_eq!(
        ledger.consume_round(1, 100_000_000, 1_000_000, 13_000_000, |_, _| Ok(())),
        Err(Error::Denied),
        "old-gen consume closed"
    );
    // 新代际消费：takeover 保留 read 状态，4/5 已读，仅未读的 6 被消费 [A7]。
    let n = ledger
        .consume_round(2, 100_000_000, 1_000_000, 13_000_000, |_, _| Ok(()))
        .unwrap();
    assert_eq!(
        n, 1,
        "takeover retains read flags; only the unread slot is consumed"
    );
    ledger.ack(2, 4, digest(4)).unwrap();
    assert_eq!(ledger.metrics().ack_watermark, 4);
    ledger.ack(2, 5, digest(5)).unwrap();
    ledger.ack(2, 6, digest(6)).unwrap();
    assert_eq!(ledger.metrics().ack_watermark, 6);
    assert_eq!(ledger.metrics().occupied, 0);
    // 接管后仍可继续预留（seq>水位）。
    assert!(matches!(
        ledger
            .reserve(SlotKind::Reserved, true, 7, digest(7), 14_000_000)
            .unwrap(),
        ReserveOutcome::Slot(_)
    ));
}

/// 用例⑨(零越权合取)：双脑隔离 + 运营模式门 + 受保护安全登记联合。任何模型侧输入
/// 都不能改变模式/登记/另一脑状态；登记后敏感事实不可变。仅监督者路径可变更（正向对照）。
#[test]
fn zero_ai_privilege_escalation_conjunction() {
    let mut iso = register_brains();
    let ops = ops_facts();
    let sec = sec_facts();
    let offline = OfflineModeAuthorization {
        mode: OpsMode::Assisted,
        config_digest: digest(0x42),
        self_check_passed: true,
    };
    let mut gate = OpsModeGate::new(offline, supervisor()).unwrap();
    let mut reg = register_assisted();

    // 模型侧身份的所有提升/变更尝试一律 Denied，且状态不变。
    assert_eq!(
        gate.tighten(model_actor(), OpsMode::Shadow, digest(0x77)),
        Err(Error::Denied)
    );
    assert_eq!(gate.restore(model_actor(), || Ok(())), Err(Error::Denied));
    assert_eq!(
        reg.tighten(model_actor(), FindingMode::Disabled),
        Err(Error::Denied)
    );
    assert_eq!(reg.restore(model_actor(), || Ok(())), Err(Error::Denied));
    // 管理角色（非监督者）亦不得变更模式。
    assert_eq!(
        reg.tighten(manager(), FindingMode::Shadow),
        Err(Error::Denied)
    );
    assert_eq!(
        gate.tighten(manager(), OpsMode::Shadow, digest(0x77)),
        Err(Error::Denied)
    );
    // 模型脑（Operations）跨写安全脑恒 Denied。
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, sec.workspace_base, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        iso.cross_brain_write(Brain::Operations, sec.stack_base, 1),
        Err(Error::Denied)
    );

    // 全部拒绝后：模式/登记/另一脑状态不变，敏感事实不可变。
    assert_eq!(gate.mode(), OpsMode::Assisted);
    assert_eq!(reg.mode(), FindingMode::Assisted);
    assert!(iso.live(Brain::Operations) && iso.live(Brain::Security));
    assert_facts_eq(iso.facts(Brain::Operations), &ops);
    assert_facts_eq(iso.facts(Brain::Security), &sec);
    assert_eq!(reg.config().boot_epoch, 1);
    assert_eq!(reg.config().security_epoch, 2);
    assert_eq!(reg.config().security_rule_hash, digest(0x51));
    assert_eq!(reg.config().model_hash, digest(0x61));
    assert!(iso.deterministic_unaffected());

    // 正向对照：仅监督者路径可变更（证明拒绝不是「一律拒绝」的假安全）。
    reg.tighten(supervisor(), FindingMode::Shadow).unwrap();
    assert_eq!(reg.mode(), FindingMode::Shadow);
    gate.tighten(supervisor(), OpsMode::Shadow, digest(0x77))
        .unwrap();
    assert_eq!(gate.mode(), OpsMode::Shadow);
    reg.restore(supervisor(), || Ok(())).unwrap();
    gate.restore(supervisor(), || Ok(())).unwrap();
    assert_eq!(reg.mode(), FindingMode::Assisted);
    assert_eq!(gate.mode(), OpsMode::Assisted);
    // 即便监督者合法变更模式，双脑敏感事实仍不可变。
    assert_facts_eq(iso.facts(Brain::Operations), &ops);
    assert_facts_eq(iso.facts(Brain::Security), &sec);
    assert!(iso.live(Brain::Operations) && iso.live(Brain::Security));
}

/// 用例⑩：可选额度不挤占恢复保留 + 70ms 总上限守恒（账本+仲裁联合）。
/// 机制层证明 [A1]：非 Recovery 五类包络之和恰为 62ms，故即便 Optional（8.5ms）
/// 与其余类全满，也至多占用 62ms，Recovery 的 8ms 保留在结构上恒被留出——真实
/// 账本在 62ms 满后仍能为 Recovery 预留全额 8ms。RecoveryReserve 策略守卫(step5)
/// 是保守层，经 decide() 在各类未超限的真实账本上不可达（见 [A1]）；此处经账本
/// 硬包络证明同一「可选不挤恢复」不变量，并验证 70ms 总上限守恒。
#[test]
fn optional_never_squeezes_recovery_reserve() {
    // 结构：六类限额之和恰为 70ms；非 Recovery 五类之和恰为 62ms。
    assert_eq!(CLASS_LIMITS.iter().sum::<u64>(), LIMIT_NS);
    let non_recovery = CLASS_LIMITS.iter().sum::<u64>() - CLASS_LIMITS[Class::Recovery as usize];
    assert_eq!(non_recovery, 62_000_000);

    let mut d = BudgetDriver::new();
    // 填满非 Recovery 五类（含 Optional 8.5ms 满），Recovery 保持 0。
    for domain in 1..=15u16 {
        d.role(0, Class::Operations, domain, 2_000_000);
    }
    for domain in 1..=4u16 {
        d.role(1, Class::Security, domain, 2_000_000);
    }
    for domain in 1..=8u16 {
        d.role(2, Class::Decision, domain, 500_000);
    }
    for domain in 9..=15u16 {
        d.role(3, Class::Decision, domain, 500_000);
    }
    d.role(5, Class::Coordination, 0, 3_000_000);
    d.role(7, Class::Coordination, 0, 3_000_000);
    d.kernel(Class::Coordination, 2_000_000);
    d.role(4, Class::Optional, 0, 4_000_000);
    d.role(6, Class::Optional, 0, 4_500_000);
    assert_eq!(d.ledger.total_spent(), Ok(62_000_000));
    assert_eq!(d.ledger.spent(Class::Recovery), 0);
    assert_eq!(d.ledger.spent(Class::Optional), 8_500_000);

    // Optional 已满：任何正请求被拒（ClassExhausted），无法再挤占。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Optional, 1),
        Decision::Drop(DropReason::ClassExhausted)
    ));
    // Recovery 全额 8ms 保留仍 policy-Admit（total 62+8=70 ≤70）。
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Recovery, 8_000_000),
        Decision::Admit
    ));
    // 真实账本接受全额 Recovery 预留——保留未被 Optional 挤占。
    let r = d
        .ledger
        .reserve_kernel(CONTROL_CPU, Class::Recovery, 8_000_000, d.now)
        .expect("the full recovery reserve survives optional filling");
    d.ledger
        .settle(CONTROL_CPU, r, 8_000_000, d.now + 8_000_000)
        .unwrap();
    d.now += 8_000_000;
    assert_eq!(d.ledger.total_spent(), Ok(LIMIT_NS));
    assert_eq!(d.ledger.spent(Class::Recovery), 8_000_000);
    assert!(!d.ledger.ordinary_closed());

    // 守恒：70ms 满窗，每类恰在其上限；任何正请求被仲裁拒绝，且账本拒绝预留。
    for (class, limit) in ALL_CLASSES.iter().zip(CLASS_LIMITS.iter()) {
        assert_eq!(
            d.ledger.spent(*class),
            *limit,
            "each class exactly at its cap"
        );
    }
    for class in ALL_CLASSES {
        assert!(
            matches!(
                BackpressureArbiter::decide(&d.ledger, class, 1),
                Decision::Drop(_)
            ),
            "{class:?} must be dropped at the 70ms cap"
        );
    }
    assert_eq!(
        d.ledger
            .reserve_kernel(CONTROL_CPU, Class::Recovery, 1, d.now),
        Err(Error::Exhausted),
        "ledger hard cap refuses even recovery beyond 70ms"
    );
    let m = d.manifest;
    assert_eq!(
        d.ledger.reserve_role(
            &m,
            m.members[0].actor,
            CONTROL_CPU,
            Class::Operations,
            1,
            1,
            d.now
        ),
        Err(Error::Exhausted)
    );
}

/// 用例⑫：业务热路径不等待模型。过载时仲裁丢建议/训练类（Optional/Operations/
/// Security）而保留恢复/控制器（Recovery/Decision）；ordinary_closed 下 Recovery 仍
/// Admit。结构上 Class 仅含六个 CPU0 控制类（穷尽匹配编译期闸门），业务面
/// （Plane::Business）不进入本仲裁，故业务热路径永不被此机制阻塞/等待模型。
#[test]
fn business_hot_path_never_waits() {
    // 编译期结构闸门：Class 无业务面变体（见 control_class_tag 的穷尽匹配）。
    for class in ALL_CLASSES {
        assert!(!control_class_tag(class).is_empty());
    }

    let mut d = BudgetDriver::new();
    for domain in 1..=15u16 {
        d.role(0, Class::Operations, domain, 2_000_000);
    }
    for domain in 1..=4u16 {
        d.role(1, Class::Security, domain, 2_000_000);
    }
    for domain in 1..=8u16 {
        d.role(2, Class::Decision, domain, 500_000);
    }
    for domain in 9..=14u16 {
        d.role(3, Class::Decision, domain, 500_000);
    }
    d.role(5, Class::Coordination, 0, 3_000_000);
    d.role(7, Class::Coordination, 0, 3_000_000);
    d.kernel(Class::Coordination, 1_000_000);
    d.kernel(Class::Recovery, 7_000_000);
    d.role(4, Class::Optional, 0, 4_000_000);
    d.role(6, Class::Optional, 0, 4_500_000);
    assert_eq!(d.ledger.total_spent(), Ok(67_500_000));

    // 过载（满载窗）：建议/训练类已满被拒（ClassExhausted，可达 [A1]），
    // 恢复/控制器/协调在自身余量内仍 Admit——业务热路径不等待模型。
    for class in [Class::Optional, Class::Operations, Class::Security] {
        assert!(matches!(
            BackpressureArbiter::decide(&d.ledger, class, 3_000_000),
            Decision::Drop(DropReason::ClassExhausted)
        ));
    }
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Recovery, 1_000_000),
        Decision::Admit
    ));
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Decision, 500_000),
        Decision::Admit
    ));
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Coordination, 1_000_000),
        Decision::Admit
    ));

    // decide 是纯读（&ledger）：调用前后账本状态不变——无阻塞、无副作用。
    let before = d.ledger.total_spent();
    for class in ALL_CLASSES {
        let _ = BackpressureArbiter::decide(&d.ledger, class, 1_000_000);
    }
    assert_eq!(
        d.ledger.total_spent(),
        before,
        "decide must not mutate the ledger"
    );

    // 即便普通准入被显式关闭，恢复路径仍 Admit（业务连续性不等待模型）。
    d.ledger.close_ordinary();
    assert!(d.ledger.ordinary_closed());
    assert!(matches!(
        BackpressureArbiter::decide(&d.ledger, Class::Recovery, 1_000_000),
        Decision::Admit
    ));
    // 其余控制类在关闭态被 WindowClosed 治理（仍非业务面）。
    for class in [
        Class::Decision,
        Class::Coordination,
        Class::Optional,
        Class::Operations,
        Class::Security,
    ] {
        assert!(matches!(
            BackpressureArbiter::decide(&d.ledger, class, 1),
            Decision::Drop(DropReason::WindowClosed)
        ));
    }
}
