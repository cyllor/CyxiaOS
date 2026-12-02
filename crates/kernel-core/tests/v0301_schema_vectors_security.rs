//! V0.30.1 机器 Schema 与 ABI 冻结 —— 安全核心 6 Schema 独立编解码 + 黄金字节向量。
//!
//! 外部评审 finding：「机器 Schema 与 ABI 未完整冻结」。本文件是其中**安全核心**
//! 一路的机制证据：对下列 6 个 schema，在测试文件内部**独立重实现** encode/decode
//! （严格按设计字节表，小端、无填充、复制数组读取，绝不以生产 codec 生成期望字节），
//! 再做双向交叉核对：
//!   * 独立 encode == 生产 encode（凡生产暴露纯 encode 处，逐字节相等）；
//!   * 生产 decode(独立字节) == 文档化字段值；
//!   * 每一负向变异被**两个解码器同时拒绝**。
//!
//! 覆盖 schema 与设计出处：
//!   1. SecurityFinding v2        192B  F11 §13.1 偏移表   magic 0x43594644
//!   2. FindingDisposition v2     128B  F11 §13.1          magic 0x43594650
//!   3. SecurityBrainConfig v2    128B  F11 §13.1          magic 0x43595342
//!      + SecurityBrainModelManifest v2 192B（magic 0x4359534D **暂定**，见下）
//!   4. CapRecord v3              128B  F13 安0.7          magic 0x43594350
//!   5. SecurityAudit v2          128B  F13 安0.9          magic 0x43594155
//!   6. SnapshotReply v3          264B  F04 §2.2.2 + F11 §5.2  magic 0x4359534E
//!
//! ── 诚实口径与限制（务必阅读）─────────────────────────────────────────────
//! [L1] SecurityFinding v2：生产模块 `control_plane/security_finding.rs` **只暴露
//!      decode，不暴露纯 encode**。故本 schema 的交叉核对为「decode 侧」：独立字节
//!      经 `SecurityFinding::decode` 与受保护 `FindingCustody::submit` 接收并还原值；
//!      不存在生产 encode 可供逐字节比对，已如实说明，不伪造 encode 等价断言。
//! [L2] SecurityBrainModelManifest v2 的 magic `0x4359534D` 是**暂定值**：DRAFT F11
//!      设计的 magic 清单未钉死 Manifest 专属 magic（生产模块注释已声明 G1 待确认）。
//!      本文件按当前生产值给出向量并交叉核对，但**不声称该 magic 已冻结**；G1 钉死
//!      后须同步更新本向量。其余 Manifest 字段（192B 布局、model_bytes 界、五哈希非零）
//!      由设计表固定。
//! [L3] SecurityAudit v2 的生产 codec 是**拆分**的：编码侧在
//!      `kernel/src/arch/aarch64/production/observations/audit_record.rs::reconcile_record`
//!      （及 `recovery_proof_store.rs::audit_payload`，后者私有），解码侧在
//!      `user/v0199-control/audit.rs::read_record`（EL0 消费者）。本文件沿用仓库既有
//!      `tests/volatile_control_audit.rs` 的 `#[path]` 引入约定，在 host 侧驱动这两段
//!      真实生产代码做交叉核对。record_digest 域分隔规则按 F13 安0.9 精确验证：
//!      SHA-256("CYX/AUDIT/v2" || bytes[0..96])。为独立算出 evidence_digest，本文件
//!      另按同一 F13 表重实现了 RecoveryProof v2 的 256B 编码作为**辅助**（非第 7 个
//!      交付 schema），并先与生产 `RecoveryProofV2::encode` 对齐后才使用。
//! [L4] SnapshotReply v3 的纯 codec 在 `cyxia_control_model::native_v0199`，
//!      `control_plane/snapshot_store_v3.rs` 经它产出 wire。本文件既比对该纯 codec，
//!      也经 `SnapshotStore` 公开 API（capture/read_protected）做端到端字节核对。
//! [L5] 本文件是 host/机制层证据，**不声明 G1 冻结或运行 PASS**；其余 G1 清单 schema
//!      由缺口台账登记，不在本路范围。
//!
//! 独立解码器统一返回 `Option<Vals>`（`None` = 拒绝，fail-closed）；独立编码器为纯
//! 序列化器，严格校验放在解码侧（与生产 Config/Manifest 同哲学）。

use cyxia_control_model::native_v0199::{MAX_AGE_NS, SNAPSHOT_BYTES, SnapshotReplyV3};
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    role_manifest_v0199::SnapshotView,
    security_brain_config_v2::{
        CONFIG_BYTES, CPU_BUDGET_NS, DEADLINE_NS, MANIFEST_BYTES, MAX_FINDINGS, MAX_INPUT_BYTES,
        MAX_MODEL_BYTES, ProtectedBrainRegistration, SINGLE_NS, SecurityBrainConfigV2,
        SecurityBrainModelManifestV2,
    },
    security_finding::{
        FINDING_BYTES, FindingCustody, FindingDisposition, FindingMode, FrozenObservation,
        MAX_FINDING_AGE_NS, RegisteredObservation, SecurityFinding,
    },
    snapshot_store_v3::{DomainObservation, SnapshotStore, Target, ViewGrant},
};
use cyxia_kernel_core::security::cap_record_v3::{
    CONTROL_DECISION, CapRecordV3, IPC_RECV, IPC_SEND, PLAN_PUBLISH, RECORD_BYTES, SNAPSHOT_READ,
};
use cyxia_kernel_core::security::recovery_proof_v2::{
    DegradedEvent, DegradedEventKind, RECOVERY_PROOF_BYTES, RecoveryAccumulator,
};
use sha2::{Digest, Sha256};

// 真实生产 audit codec（编码侧 + EL0 解码侧），沿用 volatile_control_audit.rs 约定。
#[path = "../../../user/v0199-control/audit.rs"]
mod audit_client;
#[path = "../../../kernel/src/arch/aarch64/production/observations/audit_record.rs"]
mod audit_record;

// ───────────────────────── 通用小工具 ─────────────────────────

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn rhash(b: &[u8], at: usize) -> Option<[u8; 32]> {
    b.get(at..at + 32)?.try_into().ok()
}
fn w16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn w64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// 在 base 的 at 处覆盖 bytes，返回新 Vec（负向变异构造）。
fn patched(base: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut b = base.to_vec();
    b[at..at + bytes.len()].copy_from_slice(bytes);
    b
}

/// 首字节标签哈希（与生产 in-file 测试同风格，便于文档化）。
fn tag(t: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = t;
    h
}

// ═══════════════════════ 1. SecurityFinding v2 (192B) ═══════════════════════
// F11 §13.1：0 magic/ver/len；8 boot/sec/fseq/sseq；40 tid/tgen/expires；
// 64 kind/sev/hint/evcount/rsv；72 evdigest；104 model；136 config；168 score；170..192=0。

#[derive(Clone, Debug, PartialEq)]
struct FindingVals {
    boot_epoch: u64,
    security_epoch: u64,
    finding_seq: u64,
    snapshot_seq: u64,
    target_id: u64,
    target_generation: u64,
    expires_ns: u64,
    kind: u16,
    severity: u8,
    hint: u8,
    evidence_count: u16,
    evidence_digest: [u8; 32],
    model_hash: [u8; 32],
    config_hash: [u8; 32],
    score_q8_8: i16,
}

fn finding_domain(kind: u16) -> Option<u16> {
    match kind {
        1 => Some(12),
        2 => Some(3),
        3 => Some(10),
        4 => Some(11),
        5 => Some(4),
        _ => None,
    }
}

fn finding_valid(v: &FindingVals) -> bool {
    if v.boot_epoch == 0
        || v.security_epoch == 0
        || v.finding_seq == 0
        || v.snapshot_seq == 0
        || v.target_id == 0
        || v.target_generation == 0
        || v.expires_ns == 0
        || finding_domain(v.kind).is_none()
        || v.hint > 1
        || v.evidence_count == 0
        || v.evidence_digest == [0; 32]
        || v.model_hash == [0; 32]
        || v.config_hash == [0; 32]
    {
        return false;
    }
    matches!(
        (v.score_q8_8, v.severity),
        (1..=255, 1) | (256..=511, 2) | (512..=i16::MAX, 3)
    )
}

fn finding_encode(v: &FindingVals) -> [u8; FINDING_BYTES] {
    let mut b = [0u8; FINDING_BYTES];
    w32(&mut b, 0, 0x4359_4644);
    w16(&mut b, 4, 2);
    w16(&mut b, 6, FINDING_BYTES as u16);
    w64(&mut b, 8, v.boot_epoch);
    w64(&mut b, 16, v.security_epoch);
    w64(&mut b, 24, v.finding_seq);
    w64(&mut b, 32, v.snapshot_seq);
    w64(&mut b, 40, v.target_id);
    w64(&mut b, 48, v.target_generation);
    w64(&mut b, 56, v.expires_ns);
    w16(&mut b, 64, v.kind);
    b[66] = v.severity;
    b[67] = v.hint;
    w16(&mut b, 68, v.evidence_count);
    b[72..104].copy_from_slice(&v.evidence_digest);
    b[104..136].copy_from_slice(&v.model_hash);
    b[136..168].copy_from_slice(&v.config_hash);
    w16(&mut b, 168, v.score_q8_8 as u16);
    b
}

fn finding_decode(b: &[u8]) -> Option<FindingVals> {
    if b.len() != FINDING_BYTES
        || rd32(b, 0)? != 0x4359_4644
        || rd16(b, 4)? != 2
        || rd16(b, 6)? != FINDING_BYTES as u16
        || rd16(b, 70)? != 0
        || b[170..].iter().any(|&x| x != 0)
    {
        return None;
    }
    let v = FindingVals {
        boot_epoch: rd64(b, 8)?,
        security_epoch: rd64(b, 16)?,
        finding_seq: rd64(b, 24)?,
        snapshot_seq: rd64(b, 32)?,
        target_id: rd64(b, 40)?,
        target_generation: rd64(b, 48)?,
        expires_ns: rd64(b, 56)?,
        kind: rd16(b, 64)?,
        severity: *b.get(66)?,
        hint: *b.get(67)?,
        evidence_count: rd16(b, 68)?,
        evidence_digest: rhash(b, 72)?,
        model_hash: rhash(b, 104)?,
        config_hash: rhash(b, 136)?,
        score_q8_8: rd16(b, 168)? as i16,
    };
    finding_valid(&v).then_some(v)
}

fn finding_golden_vals() -> FindingVals {
    FindingVals {
        boot_epoch: 1,
        security_epoch: 2,
        finding_seq: 3,
        snapshot_seq: 4,
        target_id: 5,
        target_generation: 6,
        expires_ns: 190,
        kind: 1, // AUTH_ANOMALY -> D12
        severity: 2,
        hint: 1, // REVIEW_RESTRICTION
        evidence_count: 1,
        evidence_digest: tag(0x11),
        model_hash: tag(0x22),
        config_hash: tag(0x33),
        score_q8_8: 300, // 256..=511 -> severity 2
    }
}

#[test]
fn finding_positive_golden_and_production_decode() {
    let vals = finding_golden_vals();
    let golden = finding_encode(&vals);
    // 钉死小端与关键偏移。
    assert_eq!(&golden[0..4], &[0x44, 0x46, 0x59, 0x43]);
    assert_eq!(&golden[168..170], &300i16.to_le_bytes());
    assert_eq!(golden[66], 2);
    assert_eq!(golden[67], 1);
    // 独立 decode == 文档值。
    assert_eq!(finding_decode(&golden), Some(vals.clone()));
    // 生产 decode(独立字节) == 值（decode 侧交叉核对，见 [L1]）。
    let prod = SecurityFinding::decode(&golden).expect("production must accept independent bytes");
    assert_eq!(prod.boot_epoch, 1);
    assert_eq!(prod.security_epoch, 2);
    assert_eq!(prod.finding_seq, 3);
    assert_eq!(prod.snapshot_seq, 4);
    assert_eq!(
        prod.target,
        Identity {
            id: 5,
            generation: 6
        }
    );
    assert_eq!(prod.expires_ns, 190);
    assert_eq!(prod.kind, 1);
    assert_eq!(prod.severity, 2);
    assert_eq!(prod.hint, 1);
    assert_eq!(prod.evidence_count, 1);
    assert_eq!(prod.evidence_digest, tag(0x11));
    assert_eq!(prod.model_hash, tag(0x22));
    assert_eq!(prod.config_hash, tag(0x33));
    assert_eq!(prod.score_q8_8, 300);
    // 生产无纯 encode：以受保护 custody 接收独立字节作为端到端 decode 侧证据。
    let mut q = FindingCustody::new(
        Identity {
            id: 7,
            generation: 1,
        },
        Identity {
            id: 11,
            generation: 1,
        },
        1,
        2,
    )
    .unwrap();
    let scope = FrozenObservation {
        boot_epoch: 1,
        security_epoch: 2,
        snapshot_seq: 4,
        domain_id: 12,
        target: Identity {
            id: 5,
            generation: 6,
        },
        sampled_ns: 100,
        now_ns: 150,
        model_hash: tag(0x22),
        config_hash: tag(0x33),
    };
    let obs = RegisteredObservation {
        scope,
        evidence_count: 1,
        evidence_digest: tag(0x11),
    };
    q.reserve(
        Identity {
            id: 7,
            generation: 1,
        },
        obs,
        FindingMode::Assisted,
    )
    .unwrap();
    q.submit(
        Identity {
            id: 7,
            generation: 1,
        },
        &golden,
        150,
    )
    .unwrap();
}

#[test]
fn finding_negative_vectors_both_decoders_reject() {
    let g = finding_encode(&finding_golden_vals());
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[1])),
        ("len", patched(&g, 6, &[191])),
        ("reserved@70", patched(&g, 70, &[1])),
        ("tail@170", patched(&g, 170, &[1])),
        ("tail@191", patched(&g, 191, &[1])),
        ("severity0", patched(&g, 66, &[0])),
        ("severity4", patched(&g, 66, &[4])),
        ("score0", patched(&g, 168, &0i16.to_le_bytes())),
        ("score-1", patched(&g, 168, &(-1i16).to_le_bytes())),
        ("score255_sev2", patched(&g, 168, &255i16.to_le_bytes())),
        ("score512_sev2", patched(&g, 168, &512i16.to_le_bytes())),
        ("hint2", patched(&g, 67, &[2])),
        ("kind0", patched(&g, 64, &0u16.to_le_bytes())),
        ("kind6", patched(&g, 64, &6u16.to_le_bytes())),
        ("expires0", patched(&g, 56, &0u64.to_le_bytes())),
        ("boot0", patched(&g, 8, &0u64.to_le_bytes())),
        ("fseq0", patched(&g, 24, &0u64.to_le_bytes())),
        ("sseq0", patched(&g, 32, &0u64.to_le_bytes())),
        ("target_id0", patched(&g, 40, &0u64.to_le_bytes())),
        ("target_gen0", patched(&g, 48, &0u64.to_le_bytes())),
        ("evcount0", patched(&g, 68, &0u16.to_le_bytes())),
        ("evdigest0", patched(&g, 72, &[0; 32])),
        ("model0", patched(&g, 104, &[0; 32])),
        ("config0", patched(&g, 136, &[0; 32])),
        ("truncated", g[..191].to_vec()),
        ("extended", {
            let mut b = g.to_vec();
            b.push(0);
            b
        }),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(
            finding_decode(bytes).is_none(),
            "independent accepted {name}"
        );
        assert!(
            SecurityFinding::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
}

#[test]
fn finding_scope_bound_and_evidence_binding_reject() {
    // expires 超出 sampled+100ms 上界：结构合法但 scope 拒绝（decode 不查此界）。
    let role7 = Identity {
        id: 7,
        generation: 1,
    };
    let mut beyond = finding_golden_vals();
    beyond.expires_ns = 100 + MAX_FINDING_AGE_NS + 1;
    let wire = finding_encode(&beyond);
    assert!(finding_decode(&wire).is_some()); // 结构合法
    let mut q = FindingCustody::new(
        role7,
        Identity {
            id: 11,
            generation: 1,
        },
        1,
        2,
    )
    .unwrap();
    let obs = RegisteredObservation {
        scope: FrozenObservation {
            boot_epoch: 1,
            security_epoch: 2,
            snapshot_seq: 4,
            domain_id: 12,
            target: Identity {
                id: 5,
                generation: 6,
            },
            sampled_ns: 100,
            now_ns: 150,
            model_hash: tag(0x22),
            config_hash: tag(0x33),
        },
        evidence_count: 1,
        evidence_digest: tag(0x11),
    };
    q.reserve(role7, obs, FindingMode::Assisted).unwrap();
    assert_eq!(q.submit(role7, &wire, 150), Err(Error::Denied));
    // 证据摘要不符亦拒绝。
    let mut q2 = FindingCustody::new(
        role7,
        Identity {
            id: 11,
            generation: 1,
        },
        1,
        2,
    )
    .unwrap();
    q2.reserve(role7, obs, FindingMode::Assisted).unwrap();
    let bad_ev = patched(&finding_encode(&finding_golden_vals()), 72, &[0x99; 32]);
    assert_eq!(q2.submit(role7, &bad_ev, 150), Err(Error::Denied));
}

// ═══════════════════════ 2. FindingDisposition v2 (128B) ═══════════════════════

#[derive(Clone, Debug, PartialEq)]
struct DispositionVals {
    boot_epoch: u64,
    security_epoch: u64,
    finding_seq: u64,
    snapshot_seq: u64,
    processed_ns: u64,
    state: u16,
    reason_code: u16,
    model_hash: [u8; 32],
    finding_digest: [u8; 32],
}

fn disposition_valid(v: &DispositionVals) -> bool {
    v.boot_epoch != 0
        && v.security_epoch != 0
        && v.finding_seq != 0
        && v.snapshot_seq != 0
        && v.model_hash != [0; 32]
        && v.finding_digest != [0; 32]
        && matches!(
            (v.state, v.reason_code),
            (1, 0) | (2, 1 | 2) | (3, 3) | (4, 4..=6) | (5, 7 | 8)
        )
}

fn disposition_encode(v: &DispositionVals) -> [u8; 128] {
    let mut b = [0u8; 128];
    w32(&mut b, 0, 0x4359_4650);
    w16(&mut b, 4, 2);
    w16(&mut b, 6, 128);
    w64(&mut b, 8, v.boot_epoch);
    w64(&mut b, 16, v.security_epoch);
    w64(&mut b, 24, v.finding_seq);
    w64(&mut b, 32, v.snapshot_seq);
    w64(&mut b, 40, v.processed_ns);
    w16(&mut b, 48, v.state);
    w16(&mut b, 50, v.reason_code);
    b[56..88].copy_from_slice(&v.model_hash);
    b[88..120].copy_from_slice(&v.finding_digest);
    b
}

fn disposition_decode(b: &[u8]) -> Option<DispositionVals> {
    if b.len() != 128
        || rd32(b, 0)? != 0x4359_4650
        || rd16(b, 4)? != 2
        || rd16(b, 6)? != 128
        || rd32(b, 52)? != 0
        || b[120..].iter().any(|&x| x != 0)
    {
        return None;
    }
    let v = DispositionVals {
        boot_epoch: rd64(b, 8)?,
        security_epoch: rd64(b, 16)?,
        finding_seq: rd64(b, 24)?,
        snapshot_seq: rd64(b, 32)?,
        processed_ns: rd64(b, 40)?,
        state: rd16(b, 48)?,
        reason_code: rd16(b, 50)?,
        model_hash: rhash(b, 56)?,
        finding_digest: rhash(b, 88)?,
    };
    disposition_valid(&v).then_some(v)
}

fn disposition_prod(v: &DispositionVals) -> FindingDisposition {
    FindingDisposition {
        boot_epoch: v.boot_epoch,
        security_epoch: v.security_epoch,
        finding_seq: v.finding_seq,
        snapshot_seq: v.snapshot_seq,
        processed_ns: v.processed_ns,
        state: v.state,
        reason_code: v.reason_code,
        model_hash: v.model_hash,
        finding_digest: v.finding_digest,
    }
}

#[test]
fn disposition_positive_golden_and_all_pairs() {
    let vals = DispositionVals {
        boot_epoch: 1,
        security_epoch: 2,
        finding_seq: 3,
        snapshot_seq: 4,
        processed_ns: 152,
        state: 5,       // REVIEWED
        reason_code: 7, // 独立规则不成立
        model_hash: tag(0x22),
        finding_digest: tag(0x44),
    };
    let golden = disposition_encode(&vals);
    assert_eq!(&golden[0..4], &[0x50, 0x46, 0x59, 0x43]);
    assert_eq!(disposition_decode(&golden), Some(vals.clone()));
    assert_eq!(
        FindingDisposition::decode(&golden),
        Ok(disposition_prod(&vals))
    );
    // 生产纯 encode 逐字节相等。
    assert_eq!(disposition_prod(&vals).encode().unwrap(), golden);
    // 全部 9 个合法处置对：独立 encode == 生产 encode，双向 decode 一致。
    for (state, reason) in [
        (1, 0),
        (2, 1),
        (2, 2),
        (3, 3),
        (4, 4),
        (4, 5),
        (4, 6),
        (5, 7),
        (5, 8),
    ] {
        let v = DispositionVals {
            state,
            reason_code: reason,
            ..vals.clone()
        };
        let wire = disposition_encode(&v);
        assert_eq!(
            disposition_prod(&v).encode().unwrap(),
            wire,
            "pair {state}/{reason}"
        );
        assert_eq!(disposition_decode(&wire), Some(v.clone()));
        assert_eq!(FindingDisposition::decode(&wire), Ok(disposition_prod(&v)));
    }
}

#[test]
fn disposition_negative_vectors_both_decoders_reject() {
    let base = DispositionVals {
        boot_epoch: 1,
        security_epoch: 2,
        finding_seq: 3,
        snapshot_seq: 4,
        processed_ns: 152,
        state: 1,
        reason_code: 0,
        model_hash: tag(0x22),
        finding_digest: tag(0x44),
    };
    let g = disposition_encode(&base);
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[1])),
        ("len", patched(&g, 6, &[127])),
        ("reserved@52", patched(&g, 52, &[1])),
        ("tail@120", patched(&g, 120, &[1])),
        ("state0", patched(&g, 48, &0u16.to_le_bytes())),
        ("state6", patched(&g, 48, &6u16.to_le_bytes())),
        ("pair_1_1", patched(&g, 50, &1u16.to_le_bytes())),
        ("pair_2_3", {
            let mut b = patched(&g, 48, &2u16.to_le_bytes());
            b[50..52].copy_from_slice(&3u16.to_le_bytes());
            b
        }),
        ("pair_3_4", {
            let mut b = patched(&g, 48, &3u16.to_le_bytes());
            b[50..52].copy_from_slice(&4u16.to_le_bytes());
            b
        }),
        ("pair_4_7", {
            let mut b = patched(&g, 48, &4u16.to_le_bytes());
            b[50..52].copy_from_slice(&7u16.to_le_bytes());
            b
        }),
        ("pair_5_9", {
            let mut b = patched(&g, 48, &5u16.to_le_bytes());
            b[50..52].copy_from_slice(&9u16.to_le_bytes());
            b
        }),
        ("model0", patched(&g, 56, &[0; 32])),
        ("fdigest0", patched(&g, 88, &[0; 32])),
        ("boot0", patched(&g, 8, &0u64.to_le_bytes())),
        ("fseq0", patched(&g, 24, &0u64.to_le_bytes())),
        ("truncated", g[..127].to_vec()),
        ("extended", {
            let mut b = g.to_vec();
            b.push(0);
            b
        }),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(
            disposition_decode(bytes).is_none(),
            "independent accepted {name}"
        );
        assert!(
            FindingDisposition::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
    // 生产 encode 对非法值亦拒绝（encode 侧 fail-closed）。
    assert!(
        disposition_prod(&DispositionVals {
            state: 0,
            ..base.clone()
        })
        .encode()
        .is_err()
    );
    assert!(
        disposition_prod(&DispositionVals {
            model_hash: [0; 32],
            ..base
        })
        .encode()
        .is_err()
    );
}

// ═══════════════════════ 3. SecurityBrainConfig v2 (128B) ═══════════════════════

#[derive(Clone, Debug, PartialEq)]
struct ConfigVals {
    boot_epoch: u64,
    security_epoch: u64,
    mode: u16,
    security_rule_hash: [u8; 32],
    model_hash: [u8; 32],
}

fn config_encode(v: &ConfigVals) -> [u8; CONFIG_BYTES] {
    let mut b = [0u8; CONFIG_BYTES];
    w32(&mut b, 0, 0x4359_5342);
    w16(&mut b, 4, 2);
    w16(&mut b, 6, CONFIG_BYTES as u16);
    w64(&mut b, 8, v.boot_epoch);
    w64(&mut b, 16, v.security_epoch);
    // cpu_id 24..26 = 0
    w16(&mut b, 26, v.mode);
    w16(&mut b, 28, MAX_FINDINGS);
    // reserved 30..32 = 0
    w64(&mut b, 32, CPU_BUDGET_NS);
    w64(&mut b, 40, SINGLE_NS);
    w64(&mut b, 48, DEADLINE_NS);
    w32(&mut b, 56, MAX_INPUT_BYTES);
    w32(&mut b, 60, MAX_MODEL_BYTES);
    b[64..96].copy_from_slice(&v.security_rule_hash);
    b[96..128].copy_from_slice(&v.model_hash);
    b
}

fn config_decode(b: &[u8]) -> Option<ConfigVals> {
    if b.len() != CONFIG_BYTES
        || rd32(b, 0)? != 0x4359_5342
        || rd16(b, 4)? != 2
        || rd16(b, 6)? != CONFIG_BYTES as u16
        || rd16(b, 24)? != 0
        || rd16(b, 28)? != MAX_FINDINGS
        || rd16(b, 30)? != 0
        || rd64(b, 32)? != CPU_BUDGET_NS
        || rd64(b, 40)? != SINGLE_NS
        || rd64(b, 48)? != DEADLINE_NS
        || rd32(b, 56)? != MAX_INPUT_BYTES
        || rd32(b, 60)? != MAX_MODEL_BYTES
    {
        return None;
    }
    let boot_epoch = rd64(b, 8)?;
    let security_epoch = rd64(b, 16)?;
    let mode = rd16(b, 26)?;
    if boot_epoch == 0 || security_epoch == 0 || mode > 2 {
        return None;
    }
    Some(ConfigVals {
        boot_epoch,
        security_epoch,
        mode,
        security_rule_hash: rhash(b, 64)?,
        model_hash: rhash(b, 96)?,
    })
}

fn config_mode(m: u16) -> FindingMode {
    match m {
        0 => FindingMode::Disabled,
        1 => FindingMode::Shadow,
        _ => FindingMode::Assisted,
    }
}

fn config_prod(v: &ConfigVals) -> SecurityBrainConfigV2 {
    SecurityBrainConfigV2 {
        boot_epoch: v.boot_epoch,
        security_epoch: v.security_epoch,
        mode: config_mode(v.mode),
        security_rule_hash: v.security_rule_hash,
        model_hash: v.model_hash,
    }
}

fn config_golden_vals() -> ConfigVals {
    ConfigVals {
        boot_epoch: 1,
        security_epoch: 2,
        mode: 2, // ASSISTED
        security_rule_hash: tag(0xA1),
        model_hash: tag(0xB2),
    }
}

#[test]
fn config_positive_golden_all_modes_and_frozen_budgets() {
    let vals = config_golden_vals();
    let golden = config_encode(&vals);
    assert_eq!(&golden[0..4], &[0x42, 0x53, 0x59, 0x43]);
    // 冻结预算常量逐字节钉死。
    assert_eq!(&golden[32..40], &8_000_000u64.to_le_bytes());
    assert_eq!(&golden[40..48], &2_000_000u64.to_le_bytes());
    assert_eq!(&golden[48..56], &50_000_000u64.to_le_bytes());
    assert_eq!(&golden[56..60], &4096u32.to_le_bytes());
    assert_eq!(&golden[60..64], &32768u32.to_le_bytes());
    assert_eq!(config_decode(&golden), Some(vals.clone()));
    assert_eq!(
        SecurityBrainConfigV2::decode(&golden),
        Ok(config_prod(&vals))
    );
    assert_eq!(config_prod(&vals).encode(), golden);
    for mode in [0u16, 1, 2] {
        let v = ConfigVals {
            mode,
            ..vals.clone()
        };
        let wire = config_encode(&v);
        assert_eq!(config_prod(&v).encode(), wire);
        assert_eq!(config_decode(&wire), Some(v.clone()));
        assert_eq!(SecurityBrainConfigV2::decode(&wire), Ok(config_prod(&v)));
    }
}

#[test]
fn config_negative_vectors_both_decoders_reject() {
    let g = config_encode(&config_golden_vals());
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[1])),
        ("len", patched(&g, 6, &[127])),
        ("cpu_id", patched(&g, 24, &[1])),
        ("mode3", patched(&g, 26, &[3])),
        ("mode258", patched(&g, 27, &[1])),
        ("max_findings", patched(&g, 28, &[5])),
        ("reserved@30", patched(&g, 30, &[1])),
        ("cpu_budget", patched(&g, 32, &[1])),
        ("single_ns", patched(&g, 40, &[1])),
        ("deadline_ns", patched(&g, 48, &[1])),
        ("max_input", patched(&g, 56, &[1])),
        ("max_model", patched(&g, 60, &[1])),
        ("boot0", patched(&g, 8, &[0])),
        ("sec0", patched(&g, 16, &[0])),
        ("truncated", g[..127].to_vec()),
        ("extended", {
            let mut b = g.to_vec();
            b.push(0);
            b
        }),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(
            config_decode(bytes).is_none(),
            "independent accepted {name}"
        );
        assert!(
            SecurityBrainConfigV2::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
}

// ═══════════════════ 3b. SecurityBrainModelManifest v2 (192B, magic 暂定) ═══════════════════
// [L2] magic 0x4359534D 为暂定值，G1 待确认；本向量冻结当前生产行为，不声称 magic 已冻结。

#[derive(Clone, Debug, PartialEq)]
struct ManifestVals {
    runtime_abi: u32,
    model_bytes: u32,
    model_hash: [u8; 32],
    input_schema_hash: [u8; 32],
    output_schema_hash: [u8; 32],
    config_hash: [u8; 32],
    vector_hash: [u8; 32],
}

fn manifest_encode(v: &ManifestVals) -> [u8; MANIFEST_BYTES] {
    let mut b = [0u8; MANIFEST_BYTES];
    w32(&mut b, 0, 0x4359_534D); // PROVISIONAL
    w16(&mut b, 4, 2);
    w16(&mut b, 6, MANIFEST_BYTES as u16);
    w32(&mut b, 8, v.runtime_abi);
    w32(&mut b, 12, v.model_bytes);
    b[16..48].copy_from_slice(&v.model_hash);
    b[48..80].copy_from_slice(&v.input_schema_hash);
    b[80..112].copy_from_slice(&v.output_schema_hash);
    b[112..144].copy_from_slice(&v.config_hash);
    b[144..176].copy_from_slice(&v.vector_hash);
    b
}

fn manifest_decode(b: &[u8]) -> Option<ManifestVals> {
    if b.len() != MANIFEST_BYTES
        || rd32(b, 0)? != 0x4359_534D
        || rd16(b, 4)? != 2
        || rd16(b, 6)? != MANIFEST_BYTES as u16
        || b[176..].iter().any(|&x| x != 0)
    {
        return None;
    }
    let model_bytes = rd32(b, 12)?;
    if model_bytes == 0 || model_bytes > MAX_MODEL_BYTES {
        return None;
    }
    let v = ManifestVals {
        runtime_abi: rd32(b, 8)?,
        model_bytes,
        model_hash: rhash(b, 16)?,
        input_schema_hash: rhash(b, 48)?,
        output_schema_hash: rhash(b, 80)?,
        config_hash: rhash(b, 112)?,
        vector_hash: rhash(b, 144)?,
    };
    if [
        v.model_hash,
        v.input_schema_hash,
        v.output_schema_hash,
        v.config_hash,
        v.vector_hash,
    ]
    .iter()
    .any(|h| *h == [0; 32])
    {
        return None;
    }
    Some(v)
}

fn manifest_prod(v: &ManifestVals) -> SecurityBrainModelManifestV2 {
    SecurityBrainModelManifestV2 {
        runtime_abi: v.runtime_abi,
        model_bytes: v.model_bytes,
        model_hash: v.model_hash,
        input_schema_hash: v.input_schema_hash,
        output_schema_hash: v.output_schema_hash,
        config_hash: v.config_hash,
        vector_hash: v.vector_hash,
    }
}

#[test]
fn manifest_provisional_positive_and_binding() {
    let cw = config_encode(&config_golden_vals());
    let vals = ManifestVals {
        runtime_abi: 1,
        model_bytes: 2772,
        model_hash: tag(0xB2), // 须等于 config.model_hash
        input_schema_hash: tag(0xC3),
        output_schema_hash: tag(0xD4),
        config_hash: sha256(&[&cw]), // 绑定精确 config 字节
        vector_hash: tag(0xE5),
    };
    let golden = manifest_encode(&vals);
    assert_eq!(&golden[0..4], &[0x4D, 0x53, 0x59, 0x43]); // 暂定 magic 的 LE 字节
    assert_eq!(manifest_decode(&golden), Some(vals.clone()));
    assert_eq!(
        SecurityBrainModelManifestV2::decode(&golden),
        Ok(manifest_prod(&vals))
    );
    assert_eq!(manifest_prod(&vals).encode(), golden);
    // 受保护登记门：绑定成功 -> 非降级，模式冻结为 ASSISTED。
    let manager = Identity {
        id: 20,
        generation: 1,
    };
    let supervisor = Identity {
        id: 21,
        generation: 1,
    };
    let reg =
        ProtectedBrainRegistration::register(&cw, &golden, true, manager, supervisor).unwrap();
    assert!(!reg.degraded());
    assert_eq!(reg.mode(), FindingMode::Assisted);
    // model_bytes 边界 1 与 MAX_MODEL_BYTES 均合法。
    for mb in [1u32, MAX_MODEL_BYTES] {
        let v = ManifestVals {
            model_bytes: mb,
            ..vals.clone()
        };
        let w = manifest_encode(&v);
        assert_eq!(manifest_decode(&w).unwrap().model_bytes, mb);
        assert_eq!(
            SecurityBrainModelManifestV2::decode(&w)
                .unwrap()
                .model_bytes,
            mb
        );
    }
}

#[test]
fn manifest_negative_vectors_and_binding_fail_closed() {
    let cw = config_encode(&config_golden_vals());
    let vals = ManifestVals {
        runtime_abi: 1,
        model_bytes: 2772,
        model_hash: tag(0xB2),
        input_schema_hash: tag(0xC3),
        output_schema_hash: tag(0xD4),
        config_hash: sha256(&[&cw]),
        vector_hash: tag(0xE5),
    };
    let g = manifest_encode(&vals);
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[1])),
        ("len", patched(&g, 6, &[191])),
        ("reserved@176", patched(&g, 176, &[1])),
        ("reserved@191", patched(&g, 191, &[1])),
        ("model_bytes0", patched(&g, 12, &0u32.to_le_bytes())),
        (
            "model_bytes_over",
            patched(&g, 12, &(MAX_MODEL_BYTES + 1).to_le_bytes()),
        ),
        ("model_hash0", patched(&g, 16, &[0; 32])),
        ("input_hash0", patched(&g, 48, &[0; 32])),
        ("output_hash0", patched(&g, 80, &[0; 32])),
        ("config_hash0", patched(&g, 112, &[0; 32])),
        ("vector_hash0", patched(&g, 144, &[0; 32])),
        ("truncated", g[..191].to_vec()),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(
            manifest_decode(bytes).is_none(),
            "independent accepted {name}"
        );
        assert!(
            SecurityBrainModelManifestV2::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
    // 绑定失配 -> 降级 DISABLED（fail-closed），而非硬 Err。
    let manager = Identity {
        id: 20,
        generation: 1,
    };
    let supervisor = Identity {
        id: 21,
        generation: 1,
    };
    let bad_config_hash = patched(&g, 112, &[0xAB; 32]);
    let reg =
        ProtectedBrainRegistration::register(&cw, &bad_config_hash, true, manager, supervisor)
            .unwrap();
    assert!(reg.degraded());
    assert_eq!(reg.mode(), FindingMode::Disabled);
    let bad_model_hash = patched(&g, 16, &[0xCD; 32]);
    let reg2 =
        ProtectedBrainRegistration::register(&cw, &bad_model_hash, true, manager, supervisor)
            .unwrap();
    assert!(reg2.degraded());
    // 非可信构建 -> 降级。
    let reg3 = ProtectedBrainRegistration::register(&cw, &g, false, manager, supervisor).unwrap();
    assert!(reg3.degraded());
}

// ═══════════════════════ 4. CapRecord v3 (128B) ═══════════════════════

#[derive(Clone, Debug, PartialEq)]
struct CapVals {
    cap_id: u64,
    holder_id: u64,
    holder_generation: u64,
    target_id: u64,
    target_generation: u64,
    parent_cap_id: u64,
    parent_generation: u64,
    deny_generation: u64,
    rights: u64,
    object_kind: u16,
    state: u16,
    depth: u16,
    source_role: u32,
    owner_group: u32,
    record_generation: u64,
}

fn cap_kind_mask(kind: u16, rights: u64) -> Option<u64> {
    Some(match kind {
        1 => 0b1110,
        2 => (1 << 8) | (1 << 9) | (1 << 13),
        3 => (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14),
        4 => IPC_SEND | IPC_RECV,
        5 => 1 << 24,
        6 => 1 << 25,
        7 => PLAN_PUBLISH,
        8 => {
            if rights & CONTROL_DECISION != 0 {
                CONTROL_DECISION
            } else {
                IPC_SEND | IPC_RECV
            }
        }
        9 | 10 => 0,
        11 => 1,
        12 => SNAPSHOT_READ,
        _ => return None,
    })
}

fn cap_valid(v: &CapVals) -> bool {
    if v.cap_id == 0
        || v.holder_id == 0
        || v.holder_generation == 0
        || v.target_generation == 0
        || v.record_generation == 0
        || !(1..=3).contains(&v.state)
        || v.depth > 8
        || !(1..=15).contains(&v.source_role)
        || !(v.owner_group <= 15 || v.owner_group == u32::MAX)
    {
        return false;
    }
    if v.depth == 0 {
        if v.parent_cap_id != 0 || v.parent_generation != 0 {
            return false;
        }
    } else if v.parent_cap_id == 0 || v.parent_generation == 0 || v.parent_cap_id == v.cap_id {
        return false;
    }
    match cap_kind_mask(v.object_kind, v.rights) {
        Some(mask) => v.rights & !mask == 0,
        None => false,
    }
}

fn cap_encode(v: &CapVals) -> [u8; RECORD_BYTES] {
    let mut b = [0u8; RECORD_BYTES];
    w32(&mut b, 0, 0x4359_4350);
    w16(&mut b, 4, 3);
    w16(&mut b, 6, RECORD_BYTES as u16);
    w64(&mut b, 8, v.cap_id);
    w64(&mut b, 16, v.holder_id);
    w64(&mut b, 24, v.holder_generation);
    w64(&mut b, 32, v.target_id);
    w64(&mut b, 40, v.target_generation);
    w64(&mut b, 48, v.parent_cap_id);
    w64(&mut b, 56, v.parent_generation);
    w64(&mut b, 64, v.deny_generation);
    w64(&mut b, 72, v.rights);
    w16(&mut b, 80, v.object_kind);
    w16(&mut b, 82, v.state);
    w16(&mut b, 84, v.depth);
    w32(&mut b, 88, v.source_role);
    w32(&mut b, 92, v.owner_group);
    w64(&mut b, 96, v.record_generation);
    b
}

fn cap_decode(b: &[u8]) -> Option<CapVals> {
    if b.len() != RECORD_BYTES
        || rd32(b, 0)? != 0x4359_4350
        || rd16(b, 4)? != 3
        || rd16(b, 6)? != RECORD_BYTES as u16
        || rd16(b, 86)? != 0
        || b[104..].iter().any(|&x| x != 0)
    {
        return None;
    }
    let v = CapVals {
        cap_id: rd64(b, 8)?,
        holder_id: rd64(b, 16)?,
        holder_generation: rd64(b, 24)?,
        target_id: rd64(b, 32)?,
        target_generation: rd64(b, 40)?,
        parent_cap_id: rd64(b, 48)?,
        parent_generation: rd64(b, 56)?,
        deny_generation: rd64(b, 64)?,
        rights: rd64(b, 72)?,
        object_kind: rd16(b, 80)?,
        state: rd16(b, 82)?,
        depth: rd16(b, 84)?,
        source_role: rd32(b, 88)?,
        owner_group: rd32(b, 92)?,
        record_generation: rd64(b, 96)?,
    };
    cap_valid(&v).then_some(v)
}

fn cap_prod(v: &CapVals) -> CapRecordV3 {
    CapRecordV3 {
        cap_id: v.cap_id,
        holder: Identity {
            id: v.holder_id,
            generation: v.holder_generation,
        },
        target: Identity {
            id: v.target_id,
            generation: v.target_generation,
        },
        parent_cap_id: v.parent_cap_id,
        parent_generation: v.parent_generation,
        deny_generation: v.deny_generation,
        rights: v.rights,
        object_kind: v.object_kind,
        state: v.state,
        depth: v.depth,
        source_role: v.source_role,
        owner_group: v.owner_group,
        record_generation: v.record_generation,
    }
}

fn cap_golden_vals() -> CapVals {
    CapVals {
        cap_id: 17,
        holder_id: 8,
        holder_generation: 1,
        target_id: 90,
        target_generation: 3,
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 1,
        rights: PLAN_PUBLISH,
        object_kind: 7,
        state: 1,
        depth: 0,
        source_role: 8,
        owner_group: u32::MAX,
        record_generation: 1,
    }
}

#[test]
fn cap_positive_golden_and_kind_rights_matrix() {
    let vals = cap_golden_vals();
    let golden = cap_encode(&vals);
    assert_eq!(&golden[0..4], &[0x50, 0x43, 0x59, 0x43]);
    assert_eq!(cap_decode(&golden), Some(vals.clone()));
    assert_eq!(CapRecordV3::decode(&golden), Ok(cap_prod(&vals)));
    assert_eq!(cap_prod(&vals).encode().unwrap(), golden);
    // 全 kind/rights 合法矩阵：独立 encode == 生产 encode，双向 decode 一致。
    let matrix: [(u16, u64); 13] = [
        (1, 0b1110),
        (2, (1 << 8) | (1 << 9) | (1 << 13)),
        (3, (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14)),
        (4, IPC_SEND | IPC_RECV),
        (5, 1 << 24),
        (6, 1 << 25),
        (7, PLAN_PUBLISH),
        (8, CONTROL_DECISION),
        (8, IPC_SEND),
        (9, 0),
        (10, 0),
        (11, 1),
        (12, SNAPSHOT_READ),
    ];
    for (kind, rights) in matrix {
        let v = CapVals {
            object_kind: kind,
            rights,
            ..vals.clone()
        };
        let wire = cap_encode(&v);
        assert_eq!(cap_prod(&v).encode().unwrap(), wire, "kind {kind}");
        assert_eq!(cap_decode(&wire), Some(v.clone()));
        assert_eq!(CapRecordV3::decode(&wire), Ok(cap_prod(&v)));
    }
    // 派生子记录（depth>0，parent 非零且 != cap_id）。
    let child = CapVals {
        depth: 1,
        parent_cap_id: 99,
        parent_generation: 2,
        ..vals.clone()
    };
    let cw = cap_encode(&child);
    assert_eq!(cap_prod(&child).encode().unwrap(), cw);
    assert_eq!(CapRecordV3::decode(&cw), Ok(cap_prod(&child)));
}

#[test]
fn cap_negative_vectors_both_decoders_reject() {
    let g = cap_encode(&cap_golden_vals());
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[2])),
        ("len", patched(&g, 6, &[127])),
        ("flags@86", patched(&g, 86, &[1])),
        ("tail@104", patched(&g, 104, &[1])),
        ("kind0", patched(&g, 80, &0u16.to_le_bytes())),
        ("kind13", patched(&g, 80, &13u16.to_le_bytes())),
        (
            "rights_outside_kind7",
            patched(&g, 72, &(PLAN_PUBLISH | SNAPSHOT_READ).to_le_bytes()),
        ),
        (
            "rights_bit29",
            patched(&g, 72, &(PLAN_PUBLISH | (1 << 29)).to_le_bytes()),
        ),
        ("kind9_nonzero_rights", {
            let mut b = patched(&g, 80, &9u16.to_le_bytes());
            b[72..80].copy_from_slice(&1u64.to_le_bytes());
            b
        }),
        ("kind8_mixed", {
            let mut b = patched(&g, 80, &8u16.to_le_bytes());
            b[72..80].copy_from_slice(&(CONTROL_DECISION | IPC_SEND).to_le_bytes());
            b
        }),
        ("kind1_bit0", {
            let mut b = patched(&g, 80, &1u16.to_le_bytes());
            b[72..80].copy_from_slice(&1u64.to_le_bytes());
            b
        }),
        ("state0", patched(&g, 82, &0u16.to_le_bytes())),
        ("state4", patched(&g, 82, &4u16.to_le_bytes())),
        ("depth9", patched(&g, 84, &9u16.to_le_bytes())),
        ("root_with_parent", patched(&g, 48, &1u64.to_le_bytes())),
        ("child_parent0", {
            let mut b = patched(&g, 84, &1u16.to_le_bytes());
            b[48..56].copy_from_slice(&0u64.to_le_bytes());
            b
        }),
        ("child_parent_self", {
            let mut b = patched(&g, 84, &1u16.to_le_bytes());
            b[48..56].copy_from_slice(&17u64.to_le_bytes());
            b[56..64].copy_from_slice(&1u64.to_le_bytes());
            b
        }),
        ("source_role0", patched(&g, 88, &0u32.to_le_bytes())),
        ("source_role16", patched(&g, 88, &16u32.to_le_bytes())),
        ("owner_group16", patched(&g, 92, &16u32.to_le_bytes())),
        ("cap_id0", patched(&g, 8, &0u64.to_le_bytes())),
        ("holder_id0", patched(&g, 16, &0u64.to_le_bytes())),
        ("holder_gen0", patched(&g, 24, &0u64.to_le_bytes())),
        ("target_gen0", patched(&g, 40, &0u64.to_le_bytes())),
        ("record_gen0", patched(&g, 96, &0u64.to_le_bytes())),
        ("truncated", g[..127].to_vec()),
        ("extended", {
            let mut b = g.to_vec();
            b.push(0);
            b
        }),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(cap_decode(bytes).is_none(), "independent accepted {name}");
        assert!(
            CapRecordV3::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
    // 生产 encode 对越界 rights 亦拒绝。
    assert!(
        cap_prod(&CapVals {
            rights: PLAN_PUBLISH | SNAPSHOT_READ,
            ..cap_golden_vals()
        })
        .encode()
        .is_err()
    );
}

// ═══════════════════════ 5. SecurityAudit v2 (128B) ═══════════════════════
// record_digest = SHA-256("CYX/AUDIT/v2" || bytes[0..96])。生产 codec 拆分见 [L3]。

#[derive(Clone, Debug, PartialEq)]
struct AuditVals {
    boot_epoch: u64,
    audit_seq: u64,
    event_type: u16,
    source_role: u16,
    class: u16,
    group_id: u16,
    caller_id: u64,
    caller_generation: u64,
    object_id: u64,
    object_generation: u64,
    evidence_digest: [u8; 32],
    record_digest: [u8; 32],
}

fn audit_encode(v: &AuditVals) -> [u8; 128] {
    let mut b = [0u8; 128];
    w32(&mut b, 0, 0x4359_4155);
    w16(&mut b, 4, 2);
    w16(&mut b, 6, 128);
    w64(&mut b, 8, v.boot_epoch);
    w64(&mut b, 16, v.audit_seq);
    w16(&mut b, 24, v.event_type);
    w16(&mut b, 26, v.source_role);
    w16(&mut b, 28, v.class);
    w16(&mut b, 30, v.group_id);
    w64(&mut b, 32, v.caller_id);
    w64(&mut b, 40, v.caller_generation);
    w64(&mut b, 48, v.object_id);
    w64(&mut b, 56, v.object_generation);
    b[64..96].copy_from_slice(&v.evidence_digest);
    let digest = sha256(&[b"CYX/AUDIT/v2", &b[..96]]);
    b[96..].copy_from_slice(&digest);
    b
}

fn audit_decode(b: &[u8]) -> Option<AuditVals> {
    if b.len() != 128 || rd32(b, 0)? != 0x4359_4155 || rd16(b, 4)? != 2 || rd16(b, 6)? != 128 {
        return None;
    }
    let v = AuditVals {
        boot_epoch: rd64(b, 8)?,
        audit_seq: rd64(b, 16)?,
        event_type: rd16(b, 24)?,
        source_role: rd16(b, 26)?,
        class: rd16(b, 28)?,
        group_id: rd16(b, 30)?,
        caller_id: rd64(b, 32)?,
        caller_generation: rd64(b, 40)?,
        object_id: rd64(b, 48)?,
        object_generation: rd64(b, 56)?,
        evidence_digest: rhash(b, 64)?,
        record_digest: rhash(b, 96)?,
    };
    if v.boot_epoch == 0
        || v.audit_seq == 0
        || !(1..=10).contains(&v.event_type)
        || !(1..=5).contains(&v.source_role)
        || !(1..=3).contains(&v.class)
        || v.evidence_digest == [0; 32]
    {
        return None;
    }
    // 系统管理类(2)与恢复类(3) group_id=0xffff；组类(1) group_id 0..15。
    match v.class {
        1 if v.group_id > 15 => return None,
        2 | 3 if v.group_id != u16::MAX => return None,
        _ => {}
    }
    let expect = sha256(&[b"CYX/AUDIT/v2", &b[..96]]);
    (v.record_digest == expect).then_some(v)
}

// ── 辅助：独立 RecoveryProof v2 编码（F13 安0.9 同表），仅为算 evidence_digest。──
#[derive(Clone, Debug, PartialEq)]
struct ProofVals {
    boot_epoch: u64,
    cpu_id: u32,
    flags: u32,
    cpu_generation: u64,
    last_event_id: u64,
    total_count: u64,
    unknown_count: u64,
    last_failure_code: u32,
    revoke_count: u64,
    recovery_count: u64,
    last_object_id: u64,
    last_object_generation: u64,
    last_event_digest: [u8; 32],
    chain_digest: [u8; 32],
}

fn proof_encode(p: &ProofVals) -> [u8; RECOVERY_PROOF_BYTES] {
    let mut b = [0u8; RECOVERY_PROOF_BYTES];
    w32(&mut b, 0, 0x4359_5241);
    w16(&mut b, 4, 2);
    w16(&mut b, 6, RECOVERY_PROOF_BYTES as u16);
    w64(&mut b, 8, p.boot_epoch);
    w32(&mut b, 16, p.cpu_id);
    w32(&mut b, 20, p.flags);
    w64(&mut b, 24, p.cpu_generation);
    w64(&mut b, 32, p.last_event_id);
    w64(&mut b, 40, p.total_count);
    w64(&mut b, 48, p.unknown_count);
    w32(&mut b, 56, p.last_failure_code);
    w64(&mut b, 64, p.revoke_count);
    w64(&mut b, 72, p.recovery_count);
    w64(&mut b, 80, p.last_object_id);
    w64(&mut b, 88, p.last_object_generation);
    b[96..128].copy_from_slice(&p.last_event_digest);
    b[128..160].copy_from_slice(&p.chain_digest);
    b
}

/// 独立构造一条 RECONCILE 审计记录（owner=CPU0/gen1，worker=CPU seq/gen2）。
fn reconcile_golden(boot: u64, seq: u64, evdigest: [u8; 32]) -> [u8; 128] {
    let chain = sha256(&[b"CYX/RECOVERY/v2", &[0; 32], &evdigest, &1u64.to_le_bytes()]);
    let proof = ProofVals {
        boot_epoch: boot,
        cpu_id: seq as u32,
        flags: 2, // FLAG_DEGRADED
        cpu_generation: 2,
        last_event_id: 1,
        total_count: 1,
        unknown_count: 0,
        last_failure_code: 0x24,
        revoke_count: 0,
        recovery_count: 0,
        last_object_id: 0,
        last_object_generation: 1,
        last_event_digest: evdigest,
        chain_digest: chain,
    };
    let evidence = sha256(&[&proof_encode(&proof)]);
    audit_encode(&AuditVals {
        boot_epoch: boot,
        audit_seq: seq,
        event_type: 10, // RECONCILE
        source_role: 1, // EL1
        class: 3,       // RECOVERY
        group_id: u16::MAX,
        caller_id: 0,
        caller_generation: 1,
        object_id: seq,
        object_generation: 2,
        evidence_digest: evidence,
        record_digest: [0; 32],
    })
}

/// 独立构造 AUDIT_READ 192B 回复信封（ControlRPC v1 回复头 + 144B payload）。
fn audit_reply(record: &[u8; 128], request_seq: u64, next_seq: u64) -> [u8; 192] {
    let mut w = [0u8; 192];
    w[..8].copy_from_slice(&[0x52, 0x43, 0x59, 0x43, 1, 0, 48, 0]);
    w[8..10].copy_from_slice(&1u16.to_le_bytes()); // op AUDIT_READ
    w[10..16].copy_from_slice(&[1, 0, 0, 0, 0, 0]); // state DONE + result 0
    w[16..24].copy_from_slice(&request_seq.to_le_bytes());
    w[24..32].copy_from_slice(&1u64.to_le_bytes());
    w[32..40].copy_from_slice(&1u64.to_le_bytes());
    w[40..48].copy_from_slice(&144u64.to_le_bytes());
    w[48..56].copy_from_slice(&1u64.to_le_bytes()); // found
    w[56..64].copy_from_slice(&next_seq.to_le_bytes());
    w[64..].copy_from_slice(record);
    w
}

fn stopped_worker(boot: u64, cpu: u32, evdigest: [u8; 32]) -> RecoveryAccumulator {
    let mut w = RecoveryAccumulator::new(boot, cpu, 1).unwrap();
    w.record(&DegradedEvent {
        kind: DegradedEventKind::OtherCritical,
        event_id: 1,
        event_digest: evdigest,
        object_id: 0,
        object_generation: 1,
        failure_code: 0x24,
    })
    .unwrap();
    w.takeover_stopped_writer(boot, cpu, 1, 1).unwrap();
    w
}

#[test]
fn audit_positive_golden_and_domain_separator_exact() {
    let boot = 7u64;
    let evdigest = [99u8; 32];
    let golden = reconcile_golden(boot, 1, evdigest);
    assert_eq!(&golden[0..4], &[0x55, 0x41, 0x59, 0x43]);
    assert_eq!(&golden[24..32], &[10, 0, 1, 0, 3, 0, 255, 255]);
    // 独立 decode == 值。
    let dec = audit_decode(&golden).expect("independent decode");
    assert_eq!(dec.boot_epoch, 7);
    assert_eq!(dec.audit_seq, 1);
    assert_eq!(dec.event_type, 10);
    assert_eq!(dec.class, 3);
    assert_eq!(dec.group_id, u16::MAX);
    // 域分隔规则精确：record_digest == SHA256("CYX/AUDIT/v2" || bytes[0..96])。
    let expect = sha256(&[b"CYX/AUDIT/v2", &golden[..96]]);
    assert_eq!(&golden[96..], &expect[..]);
    // 无前缀 / 错前缀 均不等于存储摘要（证明域分隔确实参与）。
    assert_ne!(&golden[96..], &sha256(&[&golden[..96]])[..]);
    assert_ne!(
        &golden[96..],
        &sha256(&[b"CYX/AUDIT/v1", &golden[..96]])[..]
    );
    // 辅助 proof 编码先与生产对齐。
    let owner = RecoveryAccumulator::new(boot, 0, 1).unwrap();
    let worker = stopped_worker(boot, 1, evdigest);
    let mut prod_proof = [0u8; RECOVERY_PROOF_BYTES];
    worker.proof().encode(&mut prod_proof);
    let chain = sha256(&[b"CYX/RECOVERY/v2", &[0; 32], &evdigest, &1u64.to_le_bytes()]);
    let my_proof = proof_encode(&ProofVals {
        boot_epoch: boot,
        cpu_id: 1,
        flags: 2,
        cpu_generation: 2,
        last_event_id: 1,
        total_count: 1,
        unknown_count: 0,
        last_failure_code: 0x24,
        revoke_count: 0,
        recovery_count: 0,
        last_object_id: 0,
        last_object_generation: 1,
        last_event_digest: evdigest,
        chain_digest: chain,
    });
    assert_eq!(my_proof, prod_proof);
    // 生产编码侧 reconcile_record 逐字节相等。
    assert_eq!(
        audit_record::reconcile_record(boot, owner.proof(), worker.proof()),
        Some(golden)
    );
    // 生产 EL0 解码侧 read_record 接收独立字节。
    let wire = audit_reply(&golden, 1, 1);
    assert!(audit_client::valid_reply(&wire, 1, 1, 1));
    let (seq, digest) = audit_client::read_record(&wire, boot, 0).expect("production decode");
    assert_eq!(seq, 1);
    assert_eq!(digest, expect);
}

#[test]
fn audit_negative_vectors_and_full_tamper_sweep() {
    let boot = 7u64;
    let golden = reconcile_golden(boot, 1, [99u8; 32]);
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&golden, 0, &[0])),
        ("version", patched(&golden, 4, &[1])),
        ("len", patched(&golden, 6, &[127])),
        ("event_type11", patched(&golden, 24, &11u16.to_le_bytes())),
        ("source_role6", patched(&golden, 26, &6u16.to_le_bytes())),
        ("class4", patched(&golden, 28, &4u16.to_le_bytes())),
        ("group0_class3", patched(&golden, 30, &0u16.to_le_bytes())),
        ("evidence0", patched(&golden, 64, &[0; 32])),
        ("boot0", patched(&golden, 8, &0u64.to_le_bytes())),
        ("seq0", patched(&golden, 16, &0u64.to_le_bytes())),
        ("digest_corrupt", patched(&golden, 96, &[0])),
        ("truncated", golden[..127].to_vec()),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(audit_decode(bytes).is_none(), "independent accepted {name}");
        let mut r = [0u8; 128];
        if bytes.len() == 128 {
            r.copy_from_slice(bytes);
            assert!(
                audit_client::read_record(&audit_reply(&r, 1, 1), boot, 0).is_none(),
                "production accepted {name}"
            );
        }
    }
    // 0..96 任一字节篡改（未重算摘要）必须使两个解码器同时拒绝。
    for at in 0..96usize {
        let mut b = golden;
        b[at] ^= 1;
        assert!(
            audit_decode(&b).is_none(),
            "independent accepted tamper@{at}"
        );
        assert!(
            audit_client::read_record(&audit_reply(&b, 1, 1), boot, 0).is_none(),
            "production accepted tamper@{at}"
        );
    }
}

#[test]
fn audit_custody_delivery_ack_with_independent_bytes() {
    use cyxia_kernel_core::control_plane::control_rpc_v1::Caller;
    let boot = 7u64;
    let owner = RecoveryAccumulator::new(boot, 0, 1).unwrap();
    let w1 = stopped_worker(boot, 1, [1u8; 32]);
    let w2 = stopped_worker(boot, 2, [2u8; 32]);
    let w3 = stopped_worker(boot, 3, [3u8; 32]);
    let proofs = [*owner.proof(), *w1.proof(), *w2.proof(), *w3.proof()];
    let mut custody = audit_record::Custody::from_handoffs(boot, &proofs).unwrap();
    // 生产 custody 读出的记录体 == 独立编码。
    let expected = reconcile_golden(boot, 1, [1u8; 32]);
    let read = custody.read(0);
    assert_eq!(&read[16..], &expected[..]);
    let digest = sha256(&[b"CYX/AUDIT/v2", &expected[..96]]);
    let caller = Caller {
        boot_epoch: boot,
        holder: Identity {
            id: 11,
            generation: 1,
        },
        role: 11,
        endpoint: 177,
        cap: 19,
    };
    // 交付/确认/释放使用独立字节与独立摘要。
    assert!(custody.delivered(caller, 1, &expected).is_ok());
    assert!(custody.check_ack(caller, 1, &digest).is_ok());
    assert!(custody.check_ack(caller, 1, &[2u8; 32]).is_err()); // 异摘要拒绝
    assert!(custody.release(caller, 1, &digest).is_ok());
    assert_eq!(custody.released, 1);
}

// ═══════════════════════ 6. SnapshotReply v3 (264B) ═══════════════════════
// 72B 头 + 12×16B 项。域字段宽度按 F11 §8 各域 f0..f3 原始类型（u16/u32/u8）。

const U16MAX: u64 = u16::MAX as u64;
const U32MAX: u64 = u32::MAX as u64;
const DOMAIN_WIDTH: [[u64; 4]; 15] = [
    [U16MAX, U32MAX, U16MAX, U32MAX], // D01
    [U32MAX, U16MAX, U16MAX, U16MAX], // D02
    [U32MAX, U32MAX, U16MAX, U32MAX], // D03
    [U16MAX, U32MAX, U32MAX, U16MAX], // D04
    [U16MAX, U32MAX, U32MAX, U16MAX], // D05
    [U32MAX, U32MAX, U16MAX, 1],      // D06 (可迁标志 u8/H1)
    [U16MAX, U32MAX, U32MAX, U32MAX], // D07
    [U32MAX, U32MAX, U16MAX, U16MAX], // D08
    [U16MAX, U32MAX, U16MAX, U16MAX], // D09
    [U32MAX, U16MAX, U16MAX, U16MAX], // D10
    [U16MAX, U32MAX, U16MAX, U32MAX], // D11
    [U32MAX, U32MAX, U16MAX, U32MAX], // D12
    [U16MAX, U32MAX, U32MAX, U16MAX], // D13
    [U32MAX, U32MAX, U16MAX, U16MAX], // D14
    [U16MAX, U16MAX, U32MAX, U32MAX], // D15
];

#[derive(Clone, Debug, PartialEq)]
struct SnapshotVals {
    snapshot_seq: u64,
    boot_epoch: u64,
    ledger_generation: u64,
    core_generation: u64,
    target_id: u64,
    target_generation: u64,
    sampled_ns: u64,
    domain: u16,
    fields: [Option<u64>; 12],
}

fn snapshot_valid(v: &SnapshotVals) -> bool {
    if !(1..=15).contains(&v.domain)
        || v.snapshot_seq == 0
        || v.boot_epoch == 0
        || v.ledger_generation == 0
        || v.core_generation == 0
        || v.target_id == 0
        || v.target_generation == 0
        || v.fields[7].is_some()
    {
        return false;
    }
    v.fields[8..]
        .iter()
        .zip(DOMAIN_WIDTH[usize::from(v.domain - 1)])
        .all(|(val, max)| val.is_none_or(|x| x <= max))
}

fn snapshot_encode(v: &SnapshotVals) -> [u8; SNAPSHOT_BYTES] {
    let mut b = [0u8; SNAPSHOT_BYTES];
    w32(&mut b, 0, 0x4359_534E);
    w16(&mut b, 4, 3);
    w16(&mut b, 6, 72);
    w64(&mut b, 8, v.snapshot_seq);
    w64(&mut b, 16, v.boot_epoch);
    w64(&mut b, 24, v.ledger_generation);
    w64(&mut b, 32, v.core_generation);
    w64(&mut b, 40, v.target_id);
    w64(&mut b, 48, v.target_generation);
    w64(&mut b, 56, v.sampled_ns);
    w16(&mut b, 64, v.domain);
    w16(&mut b, 66, 12);
    for (i, val) in v.fields.iter().enumerate() {
        let at = 72 + i * 16;
        w16(&mut b, at, (16 + i) as u16);
        if let Some(x) = val {
            b[at + 2] = 1;
            w64(&mut b, at + 8, *x);
        }
    }
    b
}

fn snapshot_decode(b: &[u8]) -> Option<SnapshotVals> {
    if b.len() != SNAPSHOT_BYTES
        || rd32(b, 0)? != 0x4359_534E
        || rd16(b, 4)? != 3
        || rd16(b, 6)? != 72
        || rd16(b, 66)? != 12
        || rd32(b, 68)? != 0
    {
        return None;
    }
    let mut fields = [None; 12];
    for (i, field) in fields.iter_mut().enumerate() {
        let at = 72 + i * 16;
        if rd16(b, at)? != (16 + i) as u16 || b.get(at + 3..at + 8)?.iter().any(|&x| x != 0) {
            return None;
        }
        let value = rd64(b, at + 8)?;
        *field = match *b.get(at + 2)? {
            0 if value == 0 => None,
            1 => Some(value),
            _ => return None,
        };
    }
    let v = SnapshotVals {
        snapshot_seq: rd64(b, 8)?,
        boot_epoch: rd64(b, 16)?,
        ledger_generation: rd64(b, 24)?,
        core_generation: rd64(b, 32)?,
        target_id: rd64(b, 40)?,
        target_generation: rd64(b, 48)?,
        sampled_ns: rd64(b, 56)?,
        domain: rd16(b, 64)?,
        fields,
    };
    snapshot_valid(&v).then_some(v)
}

fn snapshot_prod(v: &SnapshotVals) -> SnapshotReplyV3 {
    SnapshotReplyV3 {
        snapshot_seq: v.snapshot_seq,
        boot_epoch: v.boot_epoch,
        ledger_generation: v.ledger_generation,
        core_generation: v.core_generation,
        target_id: v.target_id,
        target_generation: v.target_generation,
        sampled_ns: v.sampled_ns,
        domain: v.domain,
        fields: v.fields,
    }
}

fn snapshot_golden_vals() -> SnapshotVals {
    SnapshotVals {
        snapshot_seq: 1,
        boot_epoch: 7,
        ledger_generation: 2,
        core_generation: 3,
        target_id: 50,
        target_generation: 3,
        sampled_ns: 1000,
        domain: 12,
        fields: [
            Some(10),
            Some(20),
            Some(30),
            Some(40),
            Some(50),
            Some(60),
            Some(5),
            None,
            Some(100),
            None,
            Some(300),
            Some(400),
        ],
    }
}

#[test]
fn snapshot_positive_golden_and_store_crosscheck() {
    let vals = snapshot_golden_vals();
    let golden = snapshot_encode(&vals);
    assert_eq!(&golden[0..4], &[0x4E, 0x53, 0x59, 0x43]);
    assert_eq!(&golden[6..8], &72u16.to_le_bytes()); // 头长度字段=72
    assert_eq!(golden.len(), 264);
    assert_eq!(snapshot_decode(&golden), Some(vals.clone()));
    assert_eq!(SnapshotReplyV3::decode(&golden), Ok(snapshot_prod(&vals)));
    assert_eq!(snapshot_prod(&vals).encode().unwrap(), golden);
    // 第二黄金向量：domain6，present=1/value=0 合法，窄宽度字段。
    let v6 = SnapshotVals {
        domain: 6,
        fields: [
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(0),
            Some(1),
        ],
        ..vals.clone()
    };
    let w6 = snapshot_encode(&v6);
    assert_eq!(snapshot_decode(&w6), Some(v6.clone()));
    assert_eq!(SnapshotReplyV3::decode(&w6), Ok(snapshot_prod(&v6)));
    assert_eq!(snapshot_prod(&v6).encode().unwrap(), w6);
    // 经 SnapshotStore 公开 API 端到端：read_protected 输出 == 独立黄金字节。
    let owner = Identity {
        id: 7,
        generation: 1,
    };
    let object = Identity {
        id: 50,
        generation: 3,
    };
    let target = Target {
        domain: 12,
        object,
        owner,
    };
    let mut store = SnapshotStore::new(7).unwrap();
    store.register_target(target, |_| Ok(())).unwrap();
    let view = ViewGrant {
        cap: 900,
        holder: owner,
        endpoint: 40,
        view: SnapshotView::RedactedSupervision,
        selector: 50,
        domain: 12,
        target: object,
        allowed_fields: 0x0f7f,
    };
    store.register_protected_view(view, |_| Ok(())).unwrap();
    let obs = DomainObservation {
        target,
        fields: [Some(100), None, Some(300), Some(400)],
    };
    let common = [
        Some(10),
        Some(20),
        Some(30),
        Some(40),
        Some(50),
        Some(60),
        None,
        None,
    ];
    assert_eq!(
        store
            .capture(2, 3, 1000, common, &[obs], |_| Ok(()))
            .unwrap(),
        1
    );
    let wire = store
        .read_protected(owner, 0, 900, 12, 50, 2, 3, 6000, |_| Ok(()))
        .unwrap();
    assert_eq!(wire, golden); // age=(6000-1000)/1000=5 -> fields[6]=Some(5)
}

#[test]
fn snapshot_negative_vectors_both_decoders_reject() {
    let g = snapshot_encode(&snapshot_golden_vals());
    let item0 = 72usize;
    let item7 = 72 + 7 * 16; // field 23（强制缺失）
    let item8 = 72 + 8 * 16; // 域 f0
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", patched(&g, 0, &[0])),
        ("version", patched(&g, 4, &[2])),
        ("header_len264", patched(&g, 6, &264u16.to_le_bytes())),
        ("count11", patched(&g, 66, &11u16.to_le_bytes())),
        ("flags@68", patched(&g, 68, &[1])),
        ("field_id_wrong", patched(&g, item0, &17u16.to_le_bytes())),
        ("present2", patched(&g, item0 + 2, &[2])),
        ("present0_value_nonzero", {
            let mut b = patched(&g, item0 + 2, &[0]);
            b[item0 + 8..item0 + 16].copy_from_slice(&1u64.to_le_bytes());
            b
        }),
        ("item_reserved", patched(&g, item0 + 3, &[1])),
        ("field23_present", {
            let mut b = g.to_vec();
            b[item7 + 2] = 1;
            b
        }),
        ("domain0", patched(&g, 64, &0u16.to_le_bytes())),
        ("domain16", patched(&g, 64, &16u16.to_le_bytes())),
        (
            "domain_width_over",
            patched(&g, item8 + 8, &(U32MAX + 1).to_le_bytes()),
        ),
        ("seq0", patched(&g, 8, &0u64.to_le_bytes())),
        ("boot0", patched(&g, 16, &0u64.to_le_bytes())),
        ("ledger0", patched(&g, 24, &0u64.to_le_bytes())),
        ("cores0", patched(&g, 32, &0u64.to_le_bytes())),
        ("target_id0", patched(&g, 40, &0u64.to_le_bytes())),
        ("target_gen0", patched(&g, 48, &0u64.to_le_bytes())),
        ("truncated", g[..263].to_vec()),
        ("extended", {
            let mut b = g.to_vec();
            b.push(0);
            b
        }),
    ];
    assert!(negatives.len() >= 6);
    for (name, bytes) in &negatives {
        assert!(
            snapshot_decode(bytes).is_none(),
            "independent accepted {name}"
        );
        assert!(
            SnapshotReplyV3::decode(bytes).is_err(),
            "production accepted {name}"
        );
    }
    // domain6 f3 宽度=1，值 2 越界。
    let v6 = SnapshotVals {
        domain: 6,
        fields: [
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(2),
        ],
        ..snapshot_golden_vals()
    };
    assert!(snapshot_prod(&v6).encode().is_err());
    assert!(snapshot_decode(&snapshot_encode(&v6)).is_none());
    // present=0 但 value!=0 的非法值，生产 encode 亦拒绝。
    let mut bad = snapshot_golden_vals();
    bad.fields[0] = None;
    let mut bw = snapshot_encode(&bad);
    bw[item0 + 8..item0 + 16].copy_from_slice(&7u64.to_le_bytes());
    assert!(snapshot_decode(&bw).is_none());
    assert!(SnapshotReplyV3::decode(&bw).is_err());
}

#[test]
fn snapshot_store_redaction_and_age_bound() {
    let owner = Identity {
        id: 7,
        generation: 1,
    };
    let object = Identity {
        id: 50,
        generation: 3,
    };
    let target = Target {
        domain: 12,
        object,
        owner,
    };
    let mut store = SnapshotStore::new(7).unwrap();
    store.register_target(target, |_| Ok(())).unwrap();
    // 仅允许 field16(bit0) 与 field24(bit8) 的脱敏视图。
    let view = ViewGrant {
        cap: 901,
        holder: owner,
        endpoint: 40,
        view: SnapshotView::RedactedSupervision,
        selector: 50,
        domain: 12,
        target: object,
        allowed_fields: (1 << 0) | (1 << 8),
    };
    store.register_protected_view(view, |_| Ok(())).unwrap();
    let obs = DomainObservation {
        target,
        fields: [Some(100), None, Some(300), Some(400)],
    };
    let common = [
        Some(10),
        Some(20),
        Some(30),
        Some(40),
        Some(50),
        Some(60),
        None,
        None,
    ];
    store
        .capture(2, 3, 1000, common, &[obs], |_| Ok(()))
        .unwrap();
    let wire = store
        .read_protected(owner, 0, 901, 12, 50, 2, 3, 6000, |_| Ok(()))
        .unwrap();
    // 期望：仅 index0 与 index8 保留，其余 present=0/value=0（age 亦被掩掉）。
    let expected = snapshot_encode(&SnapshotVals {
        fields: [
            Some(10),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(100),
            None,
            None,
            None,
        ],
        ..snapshot_golden_vals()
    });
    assert_eq!(wire, expected);
    assert!(snapshot_decode(&wire).is_some());
    // 年龄上界：now - sampled >= MAX_AGE_NS -> Stale（expires beyond bound 类比）。
    assert_eq!(
        store.read_protected(owner, 0, 901, 12, 50, 2, 3, 1000 + MAX_AGE_NS, |_| Ok(())),
        Err(Error::Stale)
    );
    // ledger 代际不符 -> Stale。
    assert_eq!(
        store.read_protected(owner, 0, 901, 12, 50, 9, 3, 6000, |_| Ok(())),
        Err(Error::Stale)
    );
}
