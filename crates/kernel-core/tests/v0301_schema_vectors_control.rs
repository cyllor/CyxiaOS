//! S4 — 控制面 8 Schema 独立编解码器 + 正负向黄金字节向量。
//!
//! Finding「机器 Schema 与 ABI 未完整冻结」(SAD-00 G1；F11 §6.1「构建交付黄金
//! 字节向量」)。本文件按设计字节表 **独立重新实现** 每个 schema 的 encode/decode，
//! 不调用生产 codec 来产生期望字节；随后交叉核验：
//!   * 独立 encode == 生产 encode（凡生产暴露纯编码器处）逐字节；
//!   * 生产 decode(独立/黄金字节) == 字段值；
//!   * 独立 decode 与生产 decode **都** 拒绝每一条负向变异。
//!
//! 设计来源：.qwen/tmp/v0301-design-text/F11_AI控制平面与策略闭环.txt
//!   §2.2.3（ControlRPC/TrialPermit/ApplyWork）、§6.1（Advice/Disposition/
//!   DecisionRecord/PlanHeader/PolicyEnvelope/RuleProfile）。
//! 生产模块：crates/kernel-core/src/control_plane/*.rs（仅用于交叉核验，
//!   其字节布局已与设计表逐项核对）。
//!
//! 交叉核验方式与局限（诚实记录）：
//!   * AdviceEnvelope v1 / AdviceDisposition v1 / DecisionRecord v3 /
//!     RuleProfile v2：生产 **无纯编码器**，仅 decode。故采用 decode 侧核验
//!     （生产 decode(黄金)==字段；独立 encode 的字节再喂生产 decode）。
//!   * PlanHeader/PolicyEnvelope v2：生产 `encode_single_action` 为纯编码器
//!     （单动作），做 encode 侧逐字节核验；多动作计划仅 decode 侧。
//!   * TrialPermit v1：生产 `Permit::encode` 纯编码器 → encode 侧核验。
//!   * ApplyWork v1：生产 `WorkFrame::from_plan` 由冻结计划构造 → encode 侧核验。
//!   * ControlRPC v1 请求：生产 `Request::decode` 纯解码器，无纯请求编码器 →
//!     decode 侧核验。回复：生产 **无公开回复解析器**，回复字节由 RpcTable
//!     状态机（admit/complete）产生；以独立 encode==状态机输出做 encode 侧核验，
//!     负向回复经 `complete` 的构造门（Frame::reply 校验）证明生产拒绝。
//!
//! ActionSchema v2 动作值合法表（主§8，镜像于 action_schema_v2.rs）在此转录为
//! `action_payload_ok`，供 Plan/ApplyWork 独立解码器校验 payload 语义；动作族
//! 全量黄金向量属兄弟 lane，本文件仅覆盖控制面帧结构所用域。
//!
//! 所有整数小端、无填充、显式偏移；非自然对齐字段一律复制数组，不建立 Rust 引用。

use cyxia_kernel_core::control_plane::{
    Epochs, Error, Identity,
    advice_disposition_v1::AdviceDispositionV1,
    advice_envelope_v1::{AdviceEnvelopeV1, TrustedAdviceScope},
    apply_report_v1::{ExecutorBindingV1, ReportOrigin},
    apply_work_v1::{ApplyWorkV1, WorkFrame},
    control_rpc_v1::{Caller, Op, Request, RpcTable, State},
    decision_record_v3::{DecisionRecordV3, DecisionSource},
    plan_wire_v2::{PlanHeaderV2, PlanV2, PolicyActionV2, encode_single_action},
    rule_profile_v2::{Candidates, Profile, RuleMatch},
    trial_permit_v1::Permit,
};
use sha2::{Digest, Sha256};

// =====================================================================
// 独立编解码公共助手（小端、显式偏移、复制数组、checked 加法）
// =====================================================================

type IRes<T> = Result<T, &'static str>;

fn rd16(b: &[u8], at: usize) -> IRes<u16> {
    let s = b
        .get(at..at.checked_add(2).ok_or("overflow")?)
        .ok_or("short")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn rd32(b: &[u8], at: usize) -> IRes<u32> {
    let s = b
        .get(at..at.checked_add(4).ok_or("overflow")?)
        .ok_or("short")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd64(b: &[u8], at: usize) -> IRes<u64> {
    let s = b
        .get(at..at.checked_add(8).ok_or("overflow")?)
        .ok_or("short")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
fn rdhash(b: &[u8], at: usize) -> IRes<[u8; 32]> {
    let s = b
        .get(at..at.checked_add(32).ok_or("overflow")?)
        .ok_or("short")?;
    let mut h = [0u8; 32];
    h.copy_from_slice(s);
    Ok(h)
}
fn wr16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn wrhash(b: &mut [u8], at: usize, h: &[u8; 32]) {
    b[at..at + 32].copy_from_slice(h);
}
fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn nz(h: &[u8; 32]) -> bool {
    h.iter().any(|&x| x != 0)
}
/// 在 base 的 at 处覆盖 bytes，返回新向量（负向变异助手）。
fn mut_at(base: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    v[at..at + bytes.len()].copy_from_slice(bytes);
    v
}

/// ActionSchema v2 静态值合法表（主§8）。独立转录，供 Plan/ApplyWork payload 校验。
fn action_payload_ok(domain: u16, p: &[u8]) -> bool {
    let g16 =
        |i: usize| -> Option<u16> { p.get(i..i + 2).map(|s| u16::from_le_bytes([s[0], s[1]])) };
    let g32 = |i: usize| -> Option<u32> {
        p.get(i..i + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    match (domain, p.len()) {
        (1, 2) | (2, 2) => matches!(g16(0), Some(1 | 2 | 4 | 8)),
        (3, 6) => matches!(
            (g32(0), g16(4)),
            (Some(64), Some(4))
                | (Some(256), Some(16))
                | (Some(1024), Some(32))
                | (Some(4096), Some(64))
        ),
        (4, 4) => matches!(
            (g16(0), g16(2)),
            (Some(0), Some(4)) | (Some(2), Some(8)) | (Some(8), Some(16)) | (Some(16), Some(32))
        ),
        (5, 3) => matches!(
            (g16(0), p.get(2).copied()),
            (Some(8), Some(1)) | (Some(32), Some(4)) | (Some(64), Some(8)) | (Some(128), Some(16))
        ),
        (6, 2) => matches!(g16(0), Some(1..=3)),
        (7, 2) => matches!(g16(0), Some(0 | 50 | 200 | 1000)),
        (8, 1) | (11, 1) => matches!(p[0], 1 | 2 | 4 | 8),
        (9, 2) => matches!(g16(0), Some(100 | 250 | 500 | 750)),
        (10, 1) => matches!(p[0], 1 | 4 | 8 | 16),
        (12, 2) => matches!(g16(0), Some(4 | 8 | 16 | 32)),
        (13, 2) => matches!(g16(0), Some(50 | 100 | 200 | 400)),
        (14, 2) => matches!(g16(0), Some(0..=2)),
        (15, 2) => matches!(g16(0), Some(1 | 8 | 32 | 64)),
        _ => false,
    }
}

// =====================================================================
// 1. AdviceEnvelope v1 — 152B（§6.1，magic 0x43594131）
// =====================================================================

const ADVICE_LEN: usize = 152;
const ADVICE_MAGIC: u32 = 0x4359_4131;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdviceFields {
    advisor_epoch: u64,
    advice_seq: u64,
    snapshot_seq: u64,
    target_id: u64,
    target_generation: u64,
    ledger_generation: u64,
    core_generation: u64,
    expires_ns: u64,
    active_model_generation: u64,
    domain: u16,
    action_kind: u16,
    recommended_index: u16,
    candidate_count: u16,
    model_hash: [u8; 32],
    candidate_set_hash: [u8; 32],
}

fn advice_decode(b: &[u8]) -> IRes<AdviceFields> {
    if b.len() != ADVICE_LEN
        || rd32(b, 0)? != ADVICE_MAGIC
        || rd16(b, 4)? != 1
        || rd16(b, 6)? as usize != ADVICE_LEN
    {
        return Err("header");
    }
    let f = AdviceFields {
        advisor_epoch: rd64(b, 8)?,
        advice_seq: rd64(b, 16)?,
        snapshot_seq: rd64(b, 24)?,
        target_id: rd64(b, 32)?,
        target_generation: rd64(b, 40)?,
        ledger_generation: rd64(b, 48)?,
        core_generation: rd64(b, 56)?,
        expires_ns: rd64(b, 64)?,
        active_model_generation: rd64(b, 72)?,
        domain: rd16(b, 80)?,
        action_kind: rd16(b, 82)?,
        recommended_index: rd16(b, 84)?,
        candidate_count: rd16(b, 86)?,
        model_hash: rdhash(b, 88)?,
        candidate_set_hash: rdhash(b, 120)?,
    };
    if f.advisor_epoch == 0
        || f.advice_seq == 0
        || f.snapshot_seq == 0
        || f.target_id == 0
        || f.target_generation == 0
        || f.ledger_generation == 0
        || f.core_generation == 0
        || f.expires_ns == 0
        || f.active_model_generation == 0
        || !(1..=15).contains(&f.domain)
        || f.action_kind != 1
        || !(1..=32).contains(&f.candidate_count)
        || f.recommended_index >= f.candidate_count
        || !nz(&f.model_hash)
        || !nz(&f.candidate_set_hash)
    {
        return Err("constraint");
    }
    Ok(f)
}

fn advice_encode(f: &AdviceFields) -> [u8; ADVICE_LEN] {
    let mut b = [0u8; ADVICE_LEN];
    wr32(&mut b, 0, ADVICE_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, ADVICE_LEN as u16);
    wr64(&mut b, 8, f.advisor_epoch);
    wr64(&mut b, 16, f.advice_seq);
    wr64(&mut b, 24, f.snapshot_seq);
    wr64(&mut b, 32, f.target_id);
    wr64(&mut b, 40, f.target_generation);
    wr64(&mut b, 48, f.ledger_generation);
    wr64(&mut b, 56, f.core_generation);
    wr64(&mut b, 64, f.expires_ns);
    wr64(&mut b, 72, f.active_model_generation);
    wr16(&mut b, 80, f.domain);
    wr16(&mut b, 82, f.action_kind);
    wr16(&mut b, 84, f.recommended_index);
    wr16(&mut b, 86, f.candidate_count);
    wrhash(&mut b, 88, &f.model_hash);
    wrhash(&mut b, 120, &f.candidate_set_hash);
    b
}

/// 黄金向量 A1：domain3，推荐索引2/共3候选。model_hash=[0x11;32]，set_hash=[0x22;32]。
fn advice_golden_fields() -> AdviceFields {
    AdviceFields {
        advisor_epoch: 7,
        advice_seq: 1,
        snapshot_seq: 42,
        target_id: 17,
        target_generation: 5,
        ledger_generation: 9,
        core_generation: 11,
        expires_ns: 200,
        active_model_generation: 6,
        domain: 3,
        action_kind: 1,
        recommended_index: 2,
        candidate_count: 3,
        model_hash: [0x11; 32],
        candidate_set_hash: [0x22; 32],
    }
}
fn advice_golden() -> [u8; ADVICE_LEN] {
    advice_encode(&advice_golden_fields())
}

fn assert_advice_prod_eq(got: AdviceEnvelopeV1, f: &AdviceFields) {
    assert_eq!(got.advisor_epoch, f.advisor_epoch);
    assert_eq!(got.advice_seq, f.advice_seq);
    assert_eq!(got.snapshot_seq, f.snapshot_seq);
    assert_eq!(
        got.target,
        Identity {
            id: f.target_id,
            generation: f.target_generation
        }
    );
    assert_eq!(got.ledger_generation, f.ledger_generation);
    assert_eq!(got.core_generation, f.core_generation);
    assert_eq!(got.expires_ns, f.expires_ns);
    assert_eq!(got.active_model_generation, f.active_model_generation);
    assert_eq!(got.domain, f.domain);
    assert_eq!(got.action_kind, f.action_kind);
    assert_eq!(got.recommended_index, f.recommended_index);
    assert_eq!(got.candidate_count, f.candidate_count);
    assert_eq!(got.model_hash, f.model_hash);
    assert_eq!(got.candidate_set_hash, f.candidate_set_hash);
}

#[test]
fn advice_envelope_v1_positive_golden() {
    let f = advice_golden_fields();
    let golden = advice_golden();
    // 独立 decode == 字段；独立 encode == 黄金字节。
    assert_eq!(advice_decode(&golden), Ok(f));
    assert_eq!(advice_encode(&f), golden);
    // 生产 decode(黄金) == 字段（生产无纯编码器 → decode 侧核验）。
    let prod = AdviceEnvelopeV1::decode(&golden).expect("production decode golden");
    assert_advice_prod_eq(prod, &f);
    // 独立 encode 的字节再喂生产 decode 仍一致。
    assert_advice_prod_eq(AdviceEnvelopeV1::decode(&advice_encode(&f)).unwrap(), &f);
    // 受信任 scope 路径：仅受信候选 *值* 进入 advisory（复用生产构造模式）。
    let scope = TrustedAdviceScope {
        epochs: Epochs {
            boot: 1,
            controller: 3,
            model: 6,
            resources: 9,
            cores: 11,
        },
        advisor_epoch: 7,
        snapshot_seq: 42,
        domain: 3,
        target: Identity {
            id: 17,
            generation: 5,
        },
        sampled_ns: 100,
        now_ns: 150,
        action_kind: 1,
        candidates: &[1, 2, 4],
        model_hash: [0x11; 32],
        candidate_set_hash: [0x22; 32],
    };
    let advice = prod.into_advice(&scope).expect("trusted scope");
    assert_eq!(advice.candidate, 4); // recommended_index 2 → 受信值 4
}

#[test]
fn advice_envelope_v1_negative_vectors() {
    let g = advice_golden();
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_4132u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("len_field", mut_at(&g, 6, &151u16.to_le_bytes())),
        ("truncated", g[..151].to_vec()),
        ("candidate_count_0", mut_at(&g, 86, &0u16.to_le_bytes())),
        ("candidate_count_33", mut_at(&g, 86, &33u16.to_le_bytes())),
        ("recommended_ge_count", mut_at(&g, 84, &3u16.to_le_bytes())),
        ("domain_0", mut_at(&g, 80, &0u16.to_le_bytes())),
        ("domain_16", mut_at(&g, 80, &16u16.to_le_bytes())),
        ("action_kind_2", mut_at(&g, 82, &2u16.to_le_bytes())),
        ("advisor_epoch_0", mut_at(&g, 8, &0u64.to_le_bytes())),
        ("expires_0", mut_at(&g, 64, &0u64.to_le_bytes())),
        ("target_id_0", mut_at(&g, 32, &0u64.to_le_bytes())),
        ("model_hash_zero", mut_at(&g, 88, &[0u8; 32])),
        ("set_hash_zero", mut_at(&g, 120, &[0u8; 32])),
    ];
    for (label, bytes) in negatives {
        assert!(
            advice_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
        assert!(
            AdviceEnvelopeV1::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}

// =====================================================================
// 2. AdviceDisposition v1 — 240B（§6.1，magic 0x43594144）
// =====================================================================

const DISP_LEN: usize = 240;
const DISP_MAGIC: u32 = 0x4359_4144;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DispFields {
    boot_epoch: u64,
    advisor_epoch: u64,
    advice_seq: u64,
    snapshot_seq: u64,
    controller_epoch: u64,
    decision_seq: u64,
    target_id: u64,
    target_generation: u64,
    model_generation: u64,
    processed_ns: u64,
    domain_id: u16,
    action_kind: u16,
    state: u16,
    reason_code: u16,
    allowed_mask: u32,
    fallback_index: u16,
    recommended_index: u16,
    selected_index: u16,
    choice_policy: u16,
    candidate_set_hash: [u8; 32],
    advice_digest: [u8; 32],
    decision_digest: [u8; 32],
    rules_hash: [u8; 32],
}

fn sensitive(d: u16) -> bool {
    matches!(d, 6 | 11 | 12 | 14)
}

fn disp_decode(b: &[u8]) -> IRes<DispFields> {
    if b.len() != DISP_LEN
        || rd32(b, 0)? != DISP_MAGIC
        || rd16(b, 4)? != 1
        || rd16(b, 6)? as usize != DISP_LEN
        || rd32(b, 108)? != 0
    {
        return Err("header");
    }
    let f = DispFields {
        boot_epoch: rd64(b, 8)?,
        advisor_epoch: rd64(b, 16)?,
        advice_seq: rd64(b, 24)?,
        snapshot_seq: rd64(b, 32)?,
        controller_epoch: rd64(b, 40)?,
        decision_seq: rd64(b, 48)?,
        target_id: rd64(b, 56)?,
        target_generation: rd64(b, 64)?,
        model_generation: rd64(b, 72)?,
        processed_ns: rd64(b, 80)?,
        domain_id: rd16(b, 88)?,
        action_kind: rd16(b, 90)?,
        state: rd16(b, 92)?,
        reason_code: rd16(b, 94)?,
        allowed_mask: rd32(b, 96)?,
        fallback_index: rd16(b, 100)?,
        recommended_index: rd16(b, 102)?,
        selected_index: rd16(b, 104)?,
        choice_policy: rd16(b, 106)?,
        candidate_set_hash: rdhash(b, 112)?,
        advice_digest: rdhash(b, 144)?,
        decision_digest: rdhash(b, 176)?,
        rules_hash: rdhash(b, 208)?,
    };
    if f.boot_epoch == 0
        || f.advisor_epoch == 0
        || f.advice_seq == 0
        || f.snapshot_seq == 0
        || f.target_id == 0
        || f.target_generation == 0
        || f.model_generation == 0
        || f.processed_ns == 0
        || !(1..=15).contains(&f.domain_id)
        || f.action_kind != 1
        || f.recommended_index >= 32
        || !nz(&f.candidate_set_hash)
        || !nz(&f.advice_digest)
    {
        return Err("common");
    }
    match f.state {
        1 | 2 => {
            let reason_ok = if f.state == 1 {
                f.reason_code == 0
            } else {
                (1..=4).contains(&f.reason_code)
            };
            if !reason_ok
                || sensitive(f.domain_id)
                || f.controller_epoch == 0
                || f.decision_seq == 0
                || !nz(&f.decision_digest)
                || !nz(&f.rules_hash)
                || f.allowed_mask == 0
                || f.selected_index >= 32
                || f.fallback_index >= 32
                || f.choice_policy > 1
                || f.allowed_mask & (1u32 << f.selected_index) == 0
                || f.allowed_mask & (1u32 << f.fallback_index) == 0
                || (f.state == 1
                    && (f.choice_policy != 1 || f.recommended_index != f.selected_index))
                || (f.state == 2 && f.selected_index != f.fallback_index)
            {
                return Err("state12");
            }
        }
        3..=6 => {
            let reason_ok = match f.state {
                3 => f.reason_code == 5,
                4 => f.reason_code == 4,
                5 => f.reason_code == 6,
                6 => f.reason_code == 2 && sensitive(f.domain_id),
                _ => false,
            };
            if !reason_ok
                || f.controller_epoch != 0
                || f.decision_seq != 0
                || nz(&f.decision_digest)
                || f.allowed_mask != 0
                || f.fallback_index != u16::MAX
                || f.selected_index != u16::MAX
                || f.choice_policy != u16::MAX
            {
                return Err("state36");
            }
        }
        _ => return Err("state"),
    }
    Ok(f)
}

fn disp_encode(f: &DispFields) -> [u8; DISP_LEN] {
    let mut b = [0u8; DISP_LEN];
    wr32(&mut b, 0, DISP_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, DISP_LEN as u16);
    wr64(&mut b, 8, f.boot_epoch);
    wr64(&mut b, 16, f.advisor_epoch);
    wr64(&mut b, 24, f.advice_seq);
    wr64(&mut b, 32, f.snapshot_seq);
    wr64(&mut b, 40, f.controller_epoch);
    wr64(&mut b, 48, f.decision_seq);
    wr64(&mut b, 56, f.target_id);
    wr64(&mut b, 64, f.target_generation);
    wr64(&mut b, 72, f.model_generation);
    wr64(&mut b, 80, f.processed_ns);
    wr16(&mut b, 88, f.domain_id);
    wr16(&mut b, 90, f.action_kind);
    wr16(&mut b, 92, f.state);
    wr16(&mut b, 94, f.reason_code);
    wr32(&mut b, 96, f.allowed_mask);
    wr16(&mut b, 100, f.fallback_index);
    wr16(&mut b, 102, f.recommended_index);
    wr16(&mut b, 104, f.selected_index);
    wr16(&mut b, 106, f.choice_policy);
    wrhash(&mut b, 112, &f.candidate_set_hash);
    wrhash(&mut b, 144, &f.advice_digest);
    wrhash(&mut b, 176, &f.decision_digest);
    wrhash(&mut b, 208, &f.rules_hash);
    b
}

/// 处置因果三元组所用的 Advice（domain1，推荐0/共2，set_hash=[4;32]，model_hash=[3;32]）。
fn disp_advice_fields() -> AdviceFields {
    AdviceFields {
        advisor_epoch: 7,
        advice_seq: 9,
        snapshot_seq: 4,
        target_id: 17,
        target_generation: 5,
        ledger_generation: 2,
        core_generation: 3,
        expires_ns: 200,
        active_model_generation: 6,
        domain: 1,
        action_kind: 1,
        recommended_index: 0,
        candidate_count: 2,
        model_hash: [3; 32],
        candidate_set_hash: [4; 32],
    }
}

fn assert_disp_prod_eq(got: AdviceDispositionV1, f: &DispFields) {
    assert_eq!(got.boot_epoch, f.boot_epoch);
    assert_eq!(got.advisor_epoch, f.advisor_epoch);
    assert_eq!(got.advice_seq, f.advice_seq);
    assert_eq!(got.snapshot_seq, f.snapshot_seq);
    assert_eq!(got.controller_epoch, f.controller_epoch);
    assert_eq!(got.decision_seq, f.decision_seq);
    assert_eq!(
        got.target,
        Identity {
            id: f.target_id,
            generation: f.target_generation
        }
    );
    assert_eq!(got.model_generation, f.model_generation);
    assert_eq!(got.processed_ns, f.processed_ns);
    assert_eq!(got.domain_id, f.domain_id);
    assert_eq!(got.action_kind, f.action_kind);
    assert_eq!(got.state, f.state);
    assert_eq!(got.reason_code, f.reason_code);
    assert_eq!(got.allowed_mask, f.allowed_mask);
    assert_eq!(got.fallback_index, f.fallback_index);
    assert_eq!(got.recommended_index, f.recommended_index);
    assert_eq!(got.selected_index, f.selected_index);
    assert_eq!(got.choice_policy, f.choice_policy);
    assert_eq!(got.candidate_set_hash, f.candidate_set_hash);
    assert_eq!(got.advice_digest, f.advice_digest);
    assert_eq!(got.decision_digest, f.decision_digest);
    assert_eq!(got.rules_hash, f.rules_hash);
}

#[test]
fn advice_disposition_v1_positive_golden_state2_rejected_fallback() {
    let advice_wire = advice_encode(&disp_advice_fields());
    // 配对的 RULE_ONLY reason7 决定（见 DecisionRecord 节 decision_rule_only_reason7）。
    let decision_wire = decision_rule_only_reason7();
    let f = DispFields {
        boot_epoch: 1,
        advisor_epoch: 7,
        advice_seq: 9,
        snapshot_seq: 4,
        controller_epoch: 2,
        decision_seq: 3,
        target_id: 17,
        target_generation: 5,
        model_generation: 6,
        processed_ns: 150,
        domain_id: 1,
        action_kind: 1,
        state: 2,
        reason_code: 3,
        allowed_mask: 0b11,
        fallback_index: 1,
        recommended_index: 0,
        selected_index: 1,
        choice_policy: 0,
        candidate_set_hash: [4; 32],
        advice_digest: sha256(&advice_wire),
        decision_digest: sha256(&decision_wire),
        rules_hash: [5; 32],
    };
    let golden = disp_encode(&f);
    assert_eq!(disp_decode(&golden), Ok(f));
    assert_eq!(disp_encode(&f), golden);
    let prod = AdviceDispositionV1::decode(&golden).expect("prod decode");
    assert_disp_prod_eq(prod, &f);
    // 因果联接：真实 Advice + RULE_ONLY reason7 决定。
    assert_eq!(
        prod.matches_decision_pair(1, &advice_wire, &decision_wire),
        Ok(())
    );
}

#[test]
fn advice_disposition_v1_positive_golden_state1_adopted() {
    let advice_wire = advice_encode(&disp_advice_fields());
    let decision_wire = decision_ai_assisted();
    let f = DispFields {
        boot_epoch: 1,
        advisor_epoch: 7,
        advice_seq: 9,
        snapshot_seq: 4,
        controller_epoch: 2,
        decision_seq: 3,
        target_id: 17,
        target_generation: 5,
        model_generation: 6,
        processed_ns: 150,
        domain_id: 1,
        action_kind: 1,
        state: 1,
        reason_code: 0,
        allowed_mask: 0b11,
        fallback_index: 1,
        recommended_index: 0,
        selected_index: 0,
        choice_policy: 1,
        candidate_set_hash: [4; 32],
        advice_digest: sha256(&advice_wire),
        decision_digest: sha256(&decision_wire),
        rules_hash: [5; 32],
    };
    let golden = disp_encode(&f);
    assert_eq!(disp_decode(&golden), Ok(f));
    let prod = AdviceDispositionV1::decode(&golden).expect("prod decode");
    assert_disp_prod_eq(prod, &f);
    assert_eq!(
        prod.matches_decision_pair(1, &advice_wire, &decision_wire),
        Ok(())
    );
}

#[test]
fn advice_disposition_v1_positive_golden_state5_shadow_only() {
    let advice_wire = advice_encode(&disp_advice_fields());
    let f = DispFields {
        boot_epoch: 1,
        advisor_epoch: 7,
        advice_seq: 9,
        snapshot_seq: 4,
        controller_epoch: 0,
        decision_seq: 0,
        target_id: 17,
        target_generation: 5,
        model_generation: 6,
        processed_ns: 150,
        domain_id: 1,
        action_kind: 1,
        state: 5,
        reason_code: 6,
        allowed_mask: 0,
        fallback_index: u16::MAX,
        recommended_index: 0,
        selected_index: u16::MAX,
        choice_policy: u16::MAX,
        candidate_set_hash: [4; 32],
        advice_digest: sha256(&advice_wire),
        decision_digest: [0; 32],
        rules_hash: [0; 32],
    };
    let golden = disp_encode(&f);
    assert_eq!(disp_decode(&golden), Ok(f));
    let prod = AdviceDispositionV1::decode(&golden).expect("prod decode");
    assert_disp_prod_eq(prod, &f);
    // 无决定状态不得形成因果对。
    assert!(
        prod.matches_decision_pair(1, &advice_wire, &decision_rule_only_reason7())
            .is_err()
    );
}

#[test]
fn advice_disposition_v1_negative_vectors() {
    let advice_wire = advice_encode(&disp_advice_fields());
    let decision_wire = decision_rule_only_reason7();
    let base = DispFields {
        boot_epoch: 1,
        advisor_epoch: 7,
        advice_seq: 9,
        snapshot_seq: 4,
        controller_epoch: 2,
        decision_seq: 3,
        target_id: 17,
        target_generation: 5,
        model_generation: 6,
        processed_ns: 150,
        domain_id: 1,
        action_kind: 1,
        state: 2,
        reason_code: 3,
        allowed_mask: 0b11,
        fallback_index: 1,
        recommended_index: 0,
        selected_index: 1,
        choice_policy: 0,
        candidate_set_hash: [4; 32],
        advice_digest: sha256(&advice_wire),
        decision_digest: sha256(&decision_wire),
        rules_hash: [5; 32],
    };
    let g = disp_encode(&base);
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_4145u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("len_field", mut_at(&g, 6, &239u16.to_le_bytes())),
        ("reserved_108", mut_at(&g, 108, &1u32.to_le_bytes())),
        ("truncated", g[..239].to_vec()),
        ("state_0", mut_at(&g, 92, &0u16.to_le_bytes())),
        ("state_7", mut_at(&g, 92, &7u16.to_le_bytes())),
        ("state2_reason5", mut_at(&g, 94, &5u16.to_le_bytes())),
        ("boot_epoch_0", mut_at(&g, 8, &0u64.to_le_bytes())),
        ("advice_digest_zero", mut_at(&g, 144, &[0u8; 32])),
        ("recommended_32", mut_at(&g, 102, &32u16.to_le_bytes())),
        (
            "state2_selected_ne_fallback",
            mut_at(&g, 104, &0u16.to_le_bytes()),
        ),
        (
            "state2_sensitive_domain",
            mut_at(&g, 88, &6u16.to_le_bytes()),
        ),
    ];
    // state1 变异：reason≠0 / choice_policy≠1 / recommended≠selected。
    let mut s1 = base;
    s1.state = 1;
    s1.reason_code = 0;
    s1.choice_policy = 1;
    s1.selected_index = 0;
    s1.recommended_index = 0;
    let s1g = disp_encode(&s1);
    negatives.push((
        "state1_reason_nonzero",
        mut_at(&s1g, 94, &1u16.to_le_bytes()),
    ));
    negatives.push(("state1_policy0", mut_at(&s1g, 106, &0u16.to_le_bytes())));
    negatives.push((
        "state1_recommended_ne_selected",
        mut_at(&s1g, 102, &1u16.to_le_bytes()),
    ));
    // 无决定状态变异：controller_epoch≠0 / selected≠MAX / state6 非敏感域。
    let mut s5 = base;
    s5.state = 5;
    s5.reason_code = 6;
    s5.controller_epoch = 0;
    s5.decision_seq = 0;
    s5.decision_digest = [0; 32];
    s5.allowed_mask = 0;
    s5.fallback_index = u16::MAX;
    s5.selected_index = u16::MAX;
    s5.choice_policy = u16::MAX;
    s5.rules_hash = [0; 32];
    let s5g = disp_encode(&s5);
    negatives.push((
        "state5_controller_nonzero",
        mut_at(&s5g, 40, &2u64.to_le_bytes()),
    ));
    negatives.push((
        "state5_selected_not_max",
        mut_at(&s5g, 104, &1u16.to_le_bytes()),
    ));
    negatives.push(("state6_nonsensitive", mut_at(&s5g, 92, &6u16.to_le_bytes())));
    for (label, bytes) in negatives {
        assert!(disp_decode(&bytes).is_err(), "independent accepted {label}");
        assert!(
            AdviceDispositionV1::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}

// =====================================================================
// 3. DecisionRecord v3 — 256B（§6.1，magic 0x43594431）
// =====================================================================

const DEC_LEN: usize = 256;
const DEC_MAGIC: u32 = 0x4359_4431;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DecFields {
    boot_epoch: u64,
    controller_epoch: u64,
    decision_seq: u64,
    plan_seq: u64,
    snapshot_seq: u64,
    target_id: u64,
    target_generation: u64,
    ledger_generation: u64,
    core_generation: u64,
    rules_generation: u64,
    rule_id: u32,
    action_index: u16,
    domain_id: u16,
    action_kind: u16,
    mode: u8,
    source: u8,
    disposition: u8,
    advice_present: u8,
    selected_index: u16,
    recommended_index: u16,
    reason_code: u32,
    advisor_epoch: u64,
    advice_seq: u64,
    advice_model_generation: u64,
    trial_permit_id: u64,
    decision_expires_ns: u64,
    allowed_mask: u32,
    fallback_index: u16,
    choice_policy: u16,
    rules_hash: [u8; 32],
    plan_digest: [u8; 32],
    candidate_set_hash: [u8; 32],
}

fn dec_decode(b: &[u8]) -> IRes<DecFields> {
    if b.len() != DEC_LEN
        || rd32(b, 0)? != DEC_MAGIC
        || rd16(b, 4)? != 3
        || rd16(b, 6)? as usize != DEC_LEN
        || rd16(b, 106)? != 0
    {
        return Err("header");
    }
    let domain_id = rd16(b, 94)?;
    let raw_source = b[99];
    // 敏感域 source1：外层长度/域识别后先拒（设计 E_AUTH）。
    if sensitive(domain_id) && raw_source == 1 {
        return Err("denied-sensitive");
    }
    if !matches!(raw_source, 0 | 1 | 2) {
        return Err("source");
    }
    let advice_present = b[101];
    if !matches!(advice_present, 0 | 1) {
        return Err("advice_present");
    }
    let f = DecFields {
        boot_epoch: rd64(b, 8)?,
        controller_epoch: rd64(b, 16)?,
        decision_seq: rd64(b, 24)?,
        plan_seq: rd64(b, 32)?,
        snapshot_seq: rd64(b, 40)?,
        target_id: rd64(b, 48)?,
        target_generation: rd64(b, 56)?,
        ledger_generation: rd64(b, 64)?,
        core_generation: rd64(b, 72)?,
        rules_generation: rd64(b, 80)?,
        rule_id: rd32(b, 88)?,
        action_index: rd16(b, 92)?,
        domain_id,
        action_kind: rd16(b, 96)?,
        mode: b[98],
        source: raw_source,
        disposition: b[100],
        advice_present,
        selected_index: rd16(b, 102)?,
        recommended_index: rd16(b, 104)?,
        reason_code: rd32(b, 108)?,
        advisor_epoch: rd64(b, 112)?,
        advice_seq: rd64(b, 120)?,
        advice_model_generation: rd64(b, 128)?,
        trial_permit_id: rd64(b, 136)?,
        decision_expires_ns: rd64(b, 144)?,
        allowed_mask: rd32(b, 152)?,
        fallback_index: rd16(b, 156)?,
        choice_policy: rd16(b, 158)?,
        rules_hash: rdhash(b, 160)?,
        plan_digest: rdhash(b, 192)?,
        candidate_set_hash: rdhash(b, 224)?,
    };
    if f.boot_epoch == 0
        || f.controller_epoch == 0
        || f.decision_seq == 0
        || f.plan_seq == 0
        || f.snapshot_seq == 0
        || f.target_generation == 0
        || f.ledger_generation == 0
        || f.core_generation == 0
        || f.rules_generation == 0
        || f.rule_id == 0
        || f.action_index >= 16
        || !(1..=15).contains(&f.domain_id)
        || f.action_kind != 1
        || f.mode > 2
        || f.decision_expires_ns == 0
        || f.choice_policy > 2
        || f.allowed_mask == 0
        || f.selected_index >= 32
        || f.fallback_index >= 32
        || f.allowed_mask & (1u32 << f.selected_index) == 0
        || f.allowed_mask & (1u32 << f.fallback_index) == 0
        || !nz(&f.rules_hash)
        || !nz(&f.plan_digest)
        || !nz(&f.candidate_set_hash)
    {
        return Err("common");
    }
    match f.source {
        0 => {
            if f.disposition != 0
                || f.advice_present != 0
                || f.trial_permit_id != 0
                || f.choice_policy > 1
                || f.selected_index != f.fallback_index
                || f.recommended_index != u16::MAX
                || f.advisor_epoch != 0
                || f.advice_seq != 0
                || f.advice_model_generation != 0
                || !matches!(f.reason_code, 1 | 2 | 3 | 4 | 6 | 7)
            {
                return Err("source0");
            }
        }
        1 => {
            if f.mode != 2
                || f.disposition != 1
                || f.advice_present != 1
                || sensitive(f.domain_id)
                || f.choice_policy != 1
                || f.trial_permit_id != 0
                || f.advisor_epoch == 0
                || f.advice_seq == 0
                || f.advice_model_generation == 0
                || f.recommended_index >= 32
                || f.selected_index != f.recommended_index
                || f.reason_code != 8
            {
                return Err("source1");
            }
        }
        2 => {
            if f.disposition != 3
                || f.advice_present != 0
                || f.choice_policy != 2
                || f.trial_permit_id == 0
                || f.selected_index != f.fallback_index
                || f.allowed_mask.count_ones() != 1
                || f.recommended_index != u16::MAX
                || f.advisor_epoch != 0
                || f.advice_seq != 0
                || f.advice_model_generation != 0
                || f.reason_code != 5
            {
                return Err("source2");
            }
        }
        _ => return Err("source"),
    }
    Ok(f)
}

fn dec_encode(f: &DecFields) -> [u8; DEC_LEN] {
    let mut b = [0u8; DEC_LEN];
    wr32(&mut b, 0, DEC_MAGIC);
    wr16(&mut b, 4, 3);
    wr16(&mut b, 6, DEC_LEN as u16);
    wr64(&mut b, 8, f.boot_epoch);
    wr64(&mut b, 16, f.controller_epoch);
    wr64(&mut b, 24, f.decision_seq);
    wr64(&mut b, 32, f.plan_seq);
    wr64(&mut b, 40, f.snapshot_seq);
    wr64(&mut b, 48, f.target_id);
    wr64(&mut b, 56, f.target_generation);
    wr64(&mut b, 64, f.ledger_generation);
    wr64(&mut b, 72, f.core_generation);
    wr64(&mut b, 80, f.rules_generation);
    wr32(&mut b, 88, f.rule_id);
    wr16(&mut b, 92, f.action_index);
    wr16(&mut b, 94, f.domain_id);
    wr16(&mut b, 96, f.action_kind);
    b[98] = f.mode;
    b[99] = f.source;
    b[100] = f.disposition;
    b[101] = f.advice_present;
    wr16(&mut b, 102, f.selected_index);
    wr16(&mut b, 104, f.recommended_index);
    wr32(&mut b, 108, f.reason_code);
    wr64(&mut b, 112, f.advisor_epoch);
    wr64(&mut b, 120, f.advice_seq);
    wr64(&mut b, 128, f.advice_model_generation);
    wr64(&mut b, 136, f.trial_permit_id);
    wr64(&mut b, 144, f.decision_expires_ns);
    wr32(&mut b, 152, f.allowed_mask);
    wr16(&mut b, 156, f.fallback_index);
    wr16(&mut b, 158, f.choice_policy);
    wrhash(&mut b, 160, &f.rules_hash);
    wrhash(&mut b, 192, &f.plan_digest);
    wrhash(&mut b, 224, &f.candidate_set_hash);
    b
}

fn dec_base() -> DecFields {
    DecFields {
        boot_epoch: 1,
        controller_epoch: 2,
        decision_seq: 3,
        plan_seq: 8,
        snapshot_seq: 4,
        target_id: 17,
        target_generation: 5,
        ledger_generation: 2,
        core_generation: 3,
        rules_generation: 5,
        rule_id: 1,
        action_index: 0,
        domain_id: 1,
        action_kind: 1,
        mode: 0,
        source: 0,
        disposition: 0,
        advice_present: 0,
        selected_index: 1,
        recommended_index: u16::MAX,
        reason_code: 2,
        advisor_epoch: 0,
        advice_seq: 0,
        advice_model_generation: 0,
        trial_permit_id: 0,
        decision_expires_ns: 200,
        allowed_mask: 0b11,
        fallback_index: 1,
        choice_policy: 0,
        rules_hash: [5; 32],
        plan_digest: [6; 32],
        candidate_set_hash: [4; 32],
    }
}

/// RULE_ONLY reason7（拒绝建议后回退）——处置因果对所用。
fn decision_rule_only_reason7() -> [u8; DEC_LEN] {
    let mut f = dec_base();
    f.reason_code = 7;
    dec_encode(&f)
}
/// AI_ASSISTED reason8（采纳推荐0）。
fn decision_ai_assisted() -> [u8; DEC_LEN] {
    let mut f = dec_base();
    f.mode = 2;
    f.source = 1;
    f.disposition = 1;
    f.advice_present = 1;
    f.choice_policy = 1;
    f.selected_index = 0;
    f.recommended_index = 0;
    f.reason_code = 8;
    f.advisor_epoch = 7;
    f.advice_seq = 9;
    f.advice_model_generation = 6;
    dec_encode(&f)
}
/// AUTHORIZED_TRIAL reason5（许可14，单比特集合 bit1）。
fn decision_authorized_trial() -> [u8; DEC_LEN] {
    let mut f = dec_base();
    f.source = 2;
    f.disposition = 3;
    f.choice_policy = 2;
    f.trial_permit_id = 14;
    f.allowed_mask = 0b10;
    f.selected_index = 1;
    f.fallback_index = 1;
    f.recommended_index = u16::MAX;
    f.reason_code = 5;
    dec_encode(&f)
}

fn assert_dec_prod_eq(got: DecisionRecordV3, f: &DecFields) {
    assert_eq!(got.boot_epoch, f.boot_epoch);
    assert_eq!(got.controller_epoch, f.controller_epoch);
    assert_eq!(got.decision_seq, f.decision_seq);
    assert_eq!(got.plan_seq, f.plan_seq);
    assert_eq!(got.snapshot_seq, f.snapshot_seq);
    assert_eq!(got.target_id, f.target_id);
    assert_eq!(got.target_generation, f.target_generation);
    assert_eq!(got.ledger_generation, f.ledger_generation);
    assert_eq!(got.core_generation, f.core_generation);
    assert_eq!(got.rules_generation, f.rules_generation);
    assert_eq!(got.rule_id, f.rule_id);
    assert_eq!(got.action_index, f.action_index);
    assert_eq!(got.domain_id, f.domain_id);
    assert_eq!(got.action_kind, f.action_kind);
    assert_eq!(got.mode, f.mode);
    let src = match f.source {
        0 => DecisionSource::RuleOnly,
        1 => DecisionSource::AiAssisted,
        _ => DecisionSource::AuthorizedTrial,
    };
    assert_eq!(got.source, src);
    assert_eq!(got.disposition, f.disposition);
    assert_eq!(got.advice_present, f.advice_present == 1);
    assert_eq!(got.selected_index, f.selected_index);
    assert_eq!(got.recommended_index, f.recommended_index);
    assert_eq!(got.reason_code, f.reason_code);
    assert_eq!(got.advisor_epoch, f.advisor_epoch);
    assert_eq!(got.advice_seq, f.advice_seq);
    assert_eq!(got.advice_model_generation, f.advice_model_generation);
    assert_eq!(got.trial_permit_id, f.trial_permit_id);
    assert_eq!(got.decision_expires_ns, f.decision_expires_ns);
    assert_eq!(got.allowed_mask, f.allowed_mask);
    assert_eq!(got.fallback_index, f.fallback_index);
    assert_eq!(got.choice_policy, f.choice_policy);
    assert_eq!(got.rules_hash, f.rules_hash);
    assert_eq!(got.plan_digest, f.plan_digest);
    assert_eq!(got.candidate_set_hash, f.candidate_set_hash);
}

#[test]
fn decision_record_v3_positive_one_per_source_class() {
    // 生产无纯编码器 → decode 侧核验；独立 encode 字节再喂生产 decode。
    for (label, f) in [
        ("source0_rule_only", dec_base()),
        ("source0_reason7", {
            let mut f = dec_base();
            f.reason_code = 7;
            f
        }),
        ("source1_ai_assisted", {
            let mut f = dec_base();
            f.mode = 2;
            f.source = 1;
            f.disposition = 1;
            f.advice_present = 1;
            f.choice_policy = 1;
            f.selected_index = 0;
            f.recommended_index = 0;
            f.reason_code = 8;
            f.advisor_epoch = 7;
            f.advice_seq = 9;
            f.advice_model_generation = 6;
            f
        }),
        ("source2_authorized_trial", {
            let mut f = dec_base();
            f.source = 2;
            f.disposition = 3;
            f.choice_policy = 2;
            f.trial_permit_id = 14;
            f.allowed_mask = 0b10;
            f.selected_index = 1;
            f.fallback_index = 1;
            f.recommended_index = u16::MAX;
            f.reason_code = 5;
            f
        }),
    ] {
        let golden = dec_encode(&f);
        assert_eq!(dec_decode(&golden), Ok(f), "independent {label}");
        assert_eq!(dec_encode(&f), golden);
        let prod =
            DecisionRecordV3::decode(&golden).unwrap_or_else(|e| panic!("prod {label}: {e:?}"));
        assert_dec_prod_eq(prod, &f);
    }
}

#[test]
fn decision_record_v3_sensitive_domain_source1_denied() {
    // 设计：D06/D11/D12/D14 的 source1 先 E_AUTH（生产 Error::Denied）。
    for d in [6u16, 11, 12, 14] {
        let mut f = dec_base();
        f.mode = 2;
        f.source = 1;
        f.disposition = 1;
        f.advice_present = 1;
        f.choice_policy = 1;
        f.selected_index = 0;
        f.recommended_index = 0;
        f.reason_code = 8;
        f.advisor_epoch = 7;
        f.advice_seq = 9;
        f.advice_model_generation = 6;
        f.domain_id = d;
        let bytes = dec_encode(&f);
        assert_eq!(dec_decode(&bytes), Err("denied-sensitive"));
        assert_eq!(
            DecisionRecordV3::decode(&bytes),
            Err(Error::Denied),
            "domain {d}"
        );
    }
}

#[test]
fn decision_record_v3_negative_vectors() {
    let g = dec_base();
    let gb = dec_encode(&g);
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&gb, 0, &0x4359_4432u32.to_le_bytes())),
        ("version", mut_at(&gb, 4, &2u16.to_le_bytes())),
        ("len_field", mut_at(&gb, 6, &255u16.to_le_bytes())),
        ("reserved_106", mut_at(&gb, 106, &1u16.to_le_bytes())),
        ("truncated", gb[..255].to_vec()),
        ("source_3", mut_at(&gb, 99, &3u8.to_le_bytes())),
        (
            "disposition_2_retired",
            mut_at(&gb, 100, &2u8.to_le_bytes()),
        ),
        ("advice_present_2", mut_at(&gb, 101, &2u8.to_le_bytes())),
        ("mode_3", mut_at(&gb, 98, &3u8.to_le_bytes())),
        ("action_index_16", mut_at(&gb, 92, &16u16.to_le_bytes())),
        ("domain_0", mut_at(&gb, 94, &0u16.to_le_bytes())),
        ("choice_policy_3", mut_at(&gb, 158, &3u16.to_le_bytes())),
        ("allowed_mask_0", mut_at(&gb, 152, &0u32.to_le_bytes())),
        (
            "selected_bit_not_in_mask",
            mut_at(&gb, 102, &2u16.to_le_bytes()),
        ),
        ("boot_epoch_0", mut_at(&gb, 8, &0u64.to_le_bytes())),
        ("expires_0", mut_at(&gb, 144, &0u64.to_le_bytes())),
        ("rules_hash_zero", mut_at(&gb, 160, &[0u8; 32])),
        ("plan_digest_zero", mut_at(&gb, 192, &[0u8; 32])),
        ("set_hash_zero", mut_at(&gb, 224, &[0u8; 32])),
        (
            "source0_advice_present1",
            mut_at(&gb, 101, &1u8.to_le_bytes()),
        ),
        (
            "source0_recommended_not_max",
            mut_at(&gb, 104, &0u16.to_le_bytes()),
        ),
        (
            "source0_advisor_nonzero",
            mut_at(&gb, 112, &7u64.to_le_bytes()),
        ),
        (
            "source0_reason5_illegal",
            mut_at(&gb, 108, &5u32.to_le_bytes()),
        ),
    ];
    // source1 变异。
    let s1 = decision_ai_assisted();
    negatives.push(("source1_mode0", mut_at(&s1, 98, &0u8.to_le_bytes())));
    negatives.push(("source1_reason7", mut_at(&s1, 108, &7u32.to_le_bytes())));
    negatives.push((
        "source1_selected_ne_recommended",
        mut_at(&s1, 102, &1u16.to_le_bytes()),
    ));
    negatives.push((
        "source1_trial_nonzero",
        mut_at(&s1, 136, &14u64.to_le_bytes()),
    ));
    // source2 变异。
    let s2 = decision_authorized_trial();
    negatives.push((
        "source2_mask_two_bits",
        mut_at(&s2, 152, &0b11u32.to_le_bytes()),
    ));
    negatives.push(("source2_trial_zero", mut_at(&s2, 136, &0u64.to_le_bytes())));
    negatives.push(("source2_reason8", mut_at(&s2, 108, &8u32.to_le_bytes())));
    negatives.push(("source2_policy1", mut_at(&s2, 158, &1u16.to_le_bytes())));
    for (label, bytes) in negatives {
        assert!(dec_decode(&bytes).is_err(), "independent accepted {label}");
        assert!(
            DecisionRecordV3::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}

// =====================================================================
// 4. PlanHeader v2 (64B) + PolicyEnvelope v2 (144B)（§6.1）
// =====================================================================

const PLAN_HDR: usize = 64;
const ENV_LEN: usize = 144;
const PLAN_MAGIC: u32 = 0x4359_4c31;
const POLICY_MAGIC: u32 = 0x4359_5031;
const MAX_ACTIONS: usize = 16;
const MAX_PAYLOAD: usize = 256;
const MAX_PLAN: usize = PLAN_HDR + MAX_ACTIONS * (ENV_LEN + MAX_PAYLOAD);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlanHdrFields {
    plan_seq: u64,
    base_plan_version: u64,
    active_model_generation: u64,
    controller_epoch: u64,
    snapshot_seq: u64,
    active_until_local_ns: u64,
    action_count: u16,
    flags: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ActionFields {
    domain_id: u16,
    action_kind: u16,
    controller_epoch: u64,
    decision_seq: u64,
    snapshot_seq: u64,
    target_id: u64,
    target_generation: u64,
    ledger_generation: u64,
    core_generation: u64,
    expires_local_ns: u64,
    model_hash: [u8; 32],
    candidate_set_hash: [u8; 32],
    candidate_index: u16,
    action_payload: Vec<u8>, // 不含 2B 索引
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct PlanFields {
    header: PlanHdrFields,
    actions: Vec<ActionFields>,
    ledger_generation: u64,
    core_generation: u64,
}

fn plan_decode(b: &[u8]) -> IRes<PlanFields> {
    if b.len() < PLAN_HDR
        || b.len() > MAX_PLAN
        || rd32(b, 0)? != PLAN_MAGIC
        || rd16(b, 4)? != 2
        || rd16(b, 6)? as usize != PLAN_HDR
        || rd32(b, 8)? as usize != b.len()
    {
        return Err("plan-header");
    }
    let count = rd16(b, 12)? as usize;
    let flags = rd16(b, 14)?;
    let header = PlanHdrFields {
        plan_seq: rd64(b, 16)?,
        base_plan_version: rd64(b, 24)?,
        active_model_generation: rd64(b, 32)?,
        controller_epoch: rd64(b, 40)?,
        snapshot_seq: rd64(b, 48)?,
        active_until_local_ns: rd64(b, 56)?,
        action_count: count as u16,
        flags,
    };
    if count == 0
        || count > MAX_ACTIONS
        || flags > 1
        || header.plan_seq == 0
        || header.controller_epoch == 0
        || header.snapshot_seq == 0
        || (flags == 0 && header.active_model_generation != 0)
        || (flags == 1 && header.active_model_generation == 0)
    {
        return Err("plan-constraint");
    }
    let mut actions = Vec::new();
    let mut at = PLAN_HDR;
    let mut first_ledger: Option<u64> = None;
    let mut first_core: Option<u64> = None;
    let mut first_model: Option<[u8; 32]> = None;
    let mut last_seq = 0u64;
    let mut keys: Vec<(u16, u64, u16)> = Vec::new();
    let mut found_d14 = false;
    for _ in 0..count {
        let h = b
            .get(at..at.checked_add(ENV_LEN).ok_or("overflow")?)
            .ok_or("short-env")?;
        if rd32(h, 0)? != POLICY_MAGIC || rd16(h, 4)? != 2 || rd16(h, 6)? as usize != ENV_LEN {
            return Err("env-header");
        }
        let n = rd32(h, 12)? as usize;
        if !(2..=MAX_PAYLOAD).contains(&n) {
            return Err("payload-len");
        }
        let end = at
            .checked_add(ENV_LEN)
            .and_then(|v| v.checked_add(n))
            .ok_or("overflow")?;
        let payload = b.get(at + ENV_LEN..end).ok_or("short-payload")?;
        let a = ActionFields {
            domain_id: rd16(h, 8)?,
            action_kind: rd16(h, 10)?,
            controller_epoch: rd64(h, 16)?,
            decision_seq: rd64(h, 24)?,
            snapshot_seq: rd64(h, 32)?,
            target_id: rd64(h, 40)?,
            target_generation: rd64(h, 48)?,
            ledger_generation: rd64(h, 56)?,
            core_generation: rd64(h, 64)?,
            expires_local_ns: rd64(h, 72)?,
            model_hash: rdhash(h, 80)?,
            candidate_set_hash: rdhash(h, 112)?,
            candidate_index: rd16(payload, 0)?,
            action_payload: payload[2..].to_vec(),
        };
        if !(1..=15).contains(&a.domain_id)
            || a.action_kind != 1
            || a.decision_seq == 0
            || a.controller_epoch == 0
            || a.snapshot_seq == 0
            || a.target_generation == 0
            || a.ledger_generation == 0
            || a.core_generation == 0
            || a.expires_local_ns == 0
            || a.candidate_index >= 32
            || !nz(&a.candidate_set_hash)
        {
            return Err("action-constraint");
        }
        if !action_payload_ok(a.domain_id, &a.action_payload) {
            return Err("action-value");
        }
        if a.controller_epoch != header.controller_epoch
            || a.snapshot_seq != header.snapshot_seq
            || (flags == 0 && nz(&a.model_hash))
            || (flags == 1 && !nz(&a.model_hash))
            || keys.contains(&(a.domain_id, a.target_id, a.action_kind))
            || a.decision_seq <= last_seq
        {
            return Err("plan-cross");
        }
        if let Some(m) = first_model {
            if a.model_hash != m {
                return Err("model-mismatch");
            }
        } else {
            first_model = Some(a.model_hash);
        }
        if let Some(l) = first_ledger {
            if a.ledger_generation != l {
                return Err("ledger-mismatch");
            }
        } else {
            first_ledger = Some(a.ledger_generation);
        }
        if let Some(c) = first_core {
            if a.core_generation != c {
                return Err("core-mismatch");
            }
        } else {
            first_core = Some(a.core_generation);
        }
        last_seq = a.decision_seq;
        if a.domain_id == 14 {
            found_d14 = true;
        }
        keys.push((a.domain_id, a.target_id, a.action_kind));
        actions.push(a);
        at = end;
    }
    if at != b.len() || (found_d14 && (count != 1 || header.active_until_local_ns != 0)) {
        return Err("plan-tail-d14");
    }
    Ok(PlanFields {
        header,
        actions,
        ledger_generation: first_ledger.ok_or("no-ledger")?,
        core_generation: first_core.ok_or("no-core")?,
    })
}

fn plan_encode_single(h: &PlanHdrFields, a: &ActionFields) -> Vec<u8> {
    let payload_len = 2 + a.action_payload.len();
    let n = PLAN_HDR + ENV_LEN + payload_len;
    let mut b = vec![0u8; n];
    wr32(&mut b, 0, PLAN_MAGIC);
    wr16(&mut b, 4, 2);
    wr16(&mut b, 6, PLAN_HDR as u16);
    wr32(&mut b, 8, n as u32);
    wr16(&mut b, 12, h.action_count);
    wr16(&mut b, 14, h.flags);
    wr64(&mut b, 16, h.plan_seq);
    wr64(&mut b, 24, h.base_plan_version);
    wr64(&mut b, 32, h.active_model_generation);
    wr64(&mut b, 40, h.controller_epoch);
    wr64(&mut b, 48, h.snapshot_seq);
    wr64(&mut b, 56, h.active_until_local_ns);
    let e = &mut b[PLAN_HDR..];
    wr32(e, 0, POLICY_MAGIC);
    wr16(e, 4, 2);
    wr16(e, 6, ENV_LEN as u16);
    wr16(e, 8, a.domain_id);
    wr16(e, 10, a.action_kind);
    wr32(e, 12, payload_len as u32);
    wr64(e, 16, a.controller_epoch);
    wr64(e, 24, a.decision_seq);
    wr64(e, 32, a.snapshot_seq);
    wr64(e, 40, a.target_id);
    wr64(e, 48, a.target_generation);
    wr64(e, 56, a.ledger_generation);
    wr64(e, 64, a.core_generation);
    wr64(e, 72, a.expires_local_ns);
    wrhash(e, 80, &a.model_hash);
    wrhash(e, 112, &a.candidate_set_hash);
    wr16(e, 144, a.candidate_index);
    e[146..146 + a.action_payload.len()].copy_from_slice(&a.action_payload);
    b
}

fn plan_hdr_base() -> PlanHdrFields {
    PlanHdrFields {
        plan_seq: 1,
        base_plan_version: 0,
        active_model_generation: 0,
        controller_epoch: 2,
        snapshot_seq: 3,
        active_until_local_ns: 10000,
        action_count: 1,
        flags: 0,
    }
}
fn action_d01() -> ActionFields {
    ActionFields {
        domain_id: 1,
        action_kind: 1,
        controller_epoch: 2,
        decision_seq: 4,
        snapshot_seq: 3,
        target_id: 17,
        target_generation: 1,
        ledger_generation: 5,
        core_generation: 6,
        expires_local_ns: 200,
        model_hash: [0; 32],
        candidate_set_hash: [1; 32],
        candidate_index: 1,
        action_payload: vec![2, 0], // GroupWeight(2)
    }
}

fn assert_action_prod_eq(got: PolicyActionV2<'_>, a: &ActionFields) {
    assert_eq!(got.domain_id, a.domain_id);
    assert_eq!(got.action_kind, a.action_kind);
    assert_eq!(got.controller_epoch, a.controller_epoch);
    assert_eq!(got.decision_seq, a.decision_seq);
    assert_eq!(got.snapshot_seq, a.snapshot_seq);
    assert_eq!(got.target_id, a.target_id);
    assert_eq!(got.target_generation, a.target_generation);
    assert_eq!(got.ledger_generation, a.ledger_generation);
    assert_eq!(got.core_generation, a.core_generation);
    assert_eq!(got.expires_local_ns, a.expires_local_ns);
    assert_eq!(got.model_hash, a.model_hash);
    assert_eq!(got.candidate_set_hash, a.candidate_set_hash);
    assert_eq!(got.candidate_index, a.candidate_index);
    assert_eq!(got.action_payload, a.action_payload.as_slice());
}

#[test]
fn plan_v2_positive_single_action_encode_side() {
    let h = plan_hdr_base();
    let a = action_d01();
    let golden = plan_encode_single(&h, &a);
    assert_eq!(golden.len(), 212);
    let pf = plan_decode(&golden).expect("independent decode");
    assert_eq!(pf.header, h);
    assert_eq!(pf.actions.len(), 1);
    assert_eq!(pf.actions[0], a);
    assert_eq!(pf.ledger_generation, 5);
    assert_eq!(pf.core_generation, 6);
    // 生产 decode == 字段。
    let prod = PlanV2::decode(&golden).expect("prod decode");
    assert_eq!(prod.header.plan_seq, h.plan_seq);
    assert_eq!(prod.header.action_count, 1);
    assert_eq!(prod.header.flags, 0);
    assert_eq!(prod.ledger_generation, 5);
    assert_eq!(prod.core_generation, 6);
    assert_action_prod_eq(prod.action(0).unwrap(), &a);
    // 生产纯编码器 encode_single_action == 独立 encode == 黄金（encode 侧）。
    let ph = PlanHeaderV2 {
        plan_seq: h.plan_seq,
        base_plan_version: h.base_plan_version,
        active_model_generation: h.active_model_generation,
        controller_epoch: h.controller_epoch,
        snapshot_seq: h.snapshot_seq,
        active_until_local_ns: h.active_until_local_ns,
        action_count: h.action_count,
        flags: h.flags,
    };
    let pa = PolicyActionV2 {
        domain_id: a.domain_id,
        action_kind: a.action_kind,
        controller_epoch: a.controller_epoch,
        decision_seq: a.decision_seq,
        snapshot_seq: a.snapshot_seq,
        target_id: a.target_id,
        target_generation: a.target_generation,
        ledger_generation: a.ledger_generation,
        core_generation: a.core_generation,
        expires_local_ns: a.expires_local_ns,
        model_hash: a.model_hash,
        candidate_set_hash: a.candidate_set_hash,
        candidate_index: a.candidate_index,
        action_payload: &a.action_payload,
    };
    let mut out = [0u8; 512];
    let n = encode_single_action(ph, pa, &mut out).expect("prod encode");
    assert_eq!(&out[..n], golden.as_slice());
}

#[test]
fn plan_v2_positive_ai_assisted_flags1() {
    let mut h = plan_hdr_base();
    h.flags = 1;
    h.active_model_generation = 7;
    let mut a = action_d01();
    a.domain_id = 3;
    a.action_payload = vec![0x00, 0x01, 0x00, 0x00, 0x10, 0x00]; // Cache{256,16}
    a.model_hash = [3; 32];
    let golden = plan_encode_single(&h, &a);
    assert_eq!(golden.len(), 216);
    let pf = plan_decode(&golden).expect("independent");
    assert_eq!(pf.header.flags, 1);
    assert_eq!(pf.actions[0].model_hash, [3; 32]);
    let prod = PlanV2::decode(&golden).expect("prod");
    assert_eq!(prod.header.flags, 1);
    assert_action_prod_eq(prod.action(0).unwrap(), &a);
    let ph = PlanHeaderV2 {
        plan_seq: h.plan_seq,
        base_plan_version: h.base_plan_version,
        active_model_generation: h.active_model_generation,
        controller_epoch: h.controller_epoch,
        snapshot_seq: h.snapshot_seq,
        active_until_local_ns: h.active_until_local_ns,
        action_count: h.action_count,
        flags: h.flags,
    };
    let pa = PolicyActionV2 {
        domain_id: a.domain_id,
        action_kind: a.action_kind,
        controller_epoch: a.controller_epoch,
        decision_seq: a.decision_seq,
        snapshot_seq: a.snapshot_seq,
        target_id: a.target_id,
        target_generation: a.target_generation,
        ledger_generation: a.ledger_generation,
        core_generation: a.core_generation,
        expires_local_ns: a.expires_local_ns,
        model_hash: a.model_hash,
        candidate_set_hash: a.candidate_set_hash,
        candidate_index: a.candidate_index,
        action_payload: &a.action_payload,
    };
    let mut out = [0u8; 512];
    let n = encode_single_action(ph, pa, &mut out).unwrap();
    assert_eq!(&out[..n], golden.as_slice());
}

#[test]
fn plan_v2_positive_two_actions_decode_side() {
    // 多动作：生产无纯多动作编码器 → decode 侧核验。
    let mut h = plan_hdr_base();
    h.action_count = 2;
    let a1 = action_d01();
    let mut a2 = action_d01();
    a2.target_id = 18;
    a2.decision_seq = 5;
    let mut golden = plan_encode_single(&h, &a1);
    let second = plan_encode_single(&h, &a2);
    golden.extend_from_slice(&second[PLAN_HDR..]);
    let total = golden.len() as u32;
    wr32(&mut golden, 8, total);
    assert_eq!(golden.len(), 360);
    let pf = plan_decode(&golden).expect("independent");
    assert_eq!(pf.actions.len(), 2);
    assert_eq!(pf.actions[1].target_id, 18);
    let prod = PlanV2::decode(&golden).expect("prod");
    assert_eq!(prod.header.action_count, 2);
    assert_action_prod_eq(prod.action(0).unwrap(), &a1);
    assert_action_prod_eq(prod.action(1).unwrap(), &a2);
}

#[test]
fn plan_v2_positive_d14_single_action_zero_active_until() {
    let mut h = plan_hdr_base();
    h.active_until_local_ns = 0;
    let mut a = action_d01();
    a.domain_id = 14;
    a.action_payload = vec![1, 0]; // RecoveryRecipe(1)
    let golden = plan_encode_single(&h, &a);
    assert!(plan_decode(&golden).is_ok());
    let prod = PlanV2::decode(&golden).expect("prod d14");
    assert_eq!(prod.action(0).unwrap().domain_id, 14);
}

#[test]
fn plan_v2_negative_vectors() {
    let h = plan_hdr_base();
    let a = action_d01();
    let g = plan_encode_single(&h, &a);
    let e = PLAN_HDR; // envelope 起点
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("plan_magic", mut_at(&g, 0, &0x4359_4c32u32.to_le_bytes())),
        ("plan_version", mut_at(&g, 4, &1u16.to_le_bytes())),
        ("plan_header_len", mut_at(&g, 6, &63u16.to_le_bytes())),
        ("total_len_mismatch", mut_at(&g, 8, &211u32.to_le_bytes())),
        ("action_count_0", mut_at(&g, 12, &0u16.to_le_bytes())),
        ("action_count_17", mut_at(&g, 12, &17u16.to_le_bytes())),
        ("flags_2", mut_at(&g, 14, &2u16.to_le_bytes())),
        (
            "flags0_model_gen_nonzero",
            mut_at(&g, 32, &1u64.to_le_bytes()),
        ),
        ("plan_seq_0", mut_at(&g, 16, &0u64.to_le_bytes())),
        ("truncated", g[..211].to_vec()),
        ("env_magic", mut_at(&g, e, &0x4359_5032u32.to_le_bytes())),
        ("env_version", mut_at(&g, e + 4, &1u16.to_le_bytes())),
        ("env_header_len", mut_at(&g, e + 6, &143u16.to_le_bytes())),
        ("payload_len_1", mut_at(&g, e + 12, &1u32.to_le_bytes())),
        ("payload_len_257", mut_at(&g, e + 12, &257u32.to_le_bytes())),
        (
            "candidate_index_32",
            mut_at(&g, e + 144, &32u16.to_le_bytes()),
        ),
        ("action_kind_2", mut_at(&g, e + 10, &2u16.to_le_bytes())),
        ("domain_0", mut_at(&g, e + 8, &0u16.to_le_bytes())),
        ("decision_seq_0", mut_at(&g, e + 24, &0u64.to_le_bytes())),
        ("set_hash_zero", mut_at(&g, e + 112, &[0u8; 32])),
        (
            "illegal_action_value",
            mut_at(&g, e + 146, &3u16.to_le_bytes()),
        ), // GroupWeight(3) 非法
        (
            "controller_mismatch",
            mut_at(&g, e + 16, &3u64.to_le_bytes()),
        ),
    ];
    // flags1 缺模型代际。
    let mut h1 = h;
    h1.flags = 1;
    let g1 = plan_encode_single(&h1, &a);
    negatives.push((
        "flags1_model_gen_zero",
        mut_at(&g1, 32, &0u64.to_le_bytes()),
    ));
    // D14 active_until≠0。
    let mut hd = h;
    hd.active_until_local_ns = 10000;
    let mut ad = action_d01();
    ad.domain_id = 14;
    ad.action_payload = vec![1, 0];
    let gd = plan_encode_single(&hd, &ad);
    negatives.push(("d14_active_until_nonzero", gd));
    // 双动作 decision_seq 回放（相等）。
    let mut h2 = h;
    h2.action_count = 2;
    let mut a2 = action_d01();
    a2.target_id = 18;
    a2.decision_seq = 4; // 与 a1 相同
    let mut g2 = plan_encode_single(&h2, &action_d01());
    let s2 = plan_encode_single(&h2, &a2);
    g2.extend_from_slice(&s2[PLAN_HDR..]);
    let t2 = g2.len() as u32;
    wr32(&mut g2, 8, t2);
    negatives.push(("decision_seq_replay", g2));
    for (label, bytes) in negatives {
        assert!(plan_decode(&bytes).is_err(), "independent accepted {label}");
        assert!(
            PlanV2::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}

// =====================================================================
// 5. TrialPermit v1 — 256B（§2.2.3，magic 0x43595450；模板 0x43595454）
// =====================================================================

const PERMIT_LEN: usize = 256;
const PERMIT_MAGIC: u32 = 0x4359_5450;
const TEMPLATE_MAGIC: u32 = 0x4359_5454;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PermitFields {
    permit_id: u64,
    boot_epoch: u64,
    rules_generation: u64,
    target_id: u64,
    target_generation: u64,
    start_ns: u64,
    expires_ns: u64,
    rule_id: u32,
    domain: u16,
    order_count: u16,
    flags: u16,
    max_submissions: u32,
    cpu_budget_ns: u64,
    memory_budget_bytes: u64,
    rule_hash: [u8; 32],
    model_hash: [u8; 32],
    template_id: u64,
    model_generation: u64,
    order: [u16; 32],
}

fn permit_decode_kind(b: &[u8], template: bool) -> IRes<PermitFields> {
    let magic = if template {
        TEMPLATE_MAGIC
    } else {
        PERMIT_MAGIC
    };
    if b.len() != PERMIT_LEN
        || rd32(b, 0)? != magic
        || rd16(b, 4)? != 1
        || rd16(b, 6)? != 256
        || rd16(b, 70)? != 1
        || b[240..].iter().any(|&v| v != 0)
    {
        return Err("header");
    }
    let mut order = [0u16; 32];
    for (i, slot) in order.iter_mut().enumerate() {
        *slot = rd16(b, 176 + 2 * i)?;
    }
    let f = PermitFields {
        permit_id: rd64(b, 8)?,
        boot_epoch: rd64(b, 16)?,
        rules_generation: rd64(b, 24)?,
        target_id: rd64(b, 32)?,
        target_generation: rd64(b, 40)?,
        start_ns: rd64(b, 48)?,
        expires_ns: rd64(b, 56)?,
        rule_id: rd32(b, 64)?,
        domain: rd16(b, 68)?,
        order_count: rd16(b, 72)?,
        flags: rd16(b, 74)?,
        max_submissions: rd32(b, 76)?,
        cpu_budget_ns: rd64(b, 80)?,
        memory_budget_bytes: rd64(b, 88)?,
        rule_hash: rdhash(b, 96)?,
        model_hash: rdhash(b, 128)?,
        template_id: rd64(b, 160)?,
        model_generation: rd64(b, 168)?,
        order,
    };
    let oc = f.order_count as usize;
    if f.rules_generation == 0
        || f.target_id == 0
        || f.rule_id == 0
        || !(1..=15).contains(&f.domain)
        || !(1..=32).contains(&f.order_count)
        || f.flags > 1
        || f.max_submissions == 0
        || f.cpu_budget_ns == 0
        || f.template_id == 0
        || !nz(&f.rule_hash)
        || f.order[..oc].contains(&u16::MAX)
        || f.order[oc..].iter().any(|&v| v != u16::MAX)
        || (f.flags == 1 && (f.domain != 15 || f.max_submissions > 300))
    {
        return Err("common");
    }
    if template {
        if f.permit_id != 0
            || f.boot_epoch != 0
            || f.target_generation != 0
            || f.start_ns != 0
            || f.model_generation != 0
            || f.expires_ns == 0
            || nz(&f.model_hash)
        {
            return Err("template");
        }
    } else if f.permit_id == 0
        || f.boot_epoch == 0
        || f.target_generation == 0
        || f.expires_ns <= f.start_ns
        || (f.flags == 0 && (f.model_generation != 0 || nz(&f.model_hash)))
        || (f.flags == 1
            && (f.model_generation == 0
                || !nz(&f.model_hash)
                || f.expires_ns - f.start_ns > 30_000_000_000))
    {
        return Err("permit");
    }
    Ok(f)
}
fn permit_decode(b: &[u8]) -> IRes<PermitFields> {
    permit_decode_kind(b, false)
}
fn permit_decode_template(b: &[u8]) -> IRes<PermitFields> {
    permit_decode_kind(b, true)
}
fn permit_encode(f: &PermitFields) -> [u8; PERMIT_LEN] {
    let mut b = [0u8; PERMIT_LEN];
    wr32(&mut b, 0, PERMIT_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, 256);
    wr64(&mut b, 8, f.permit_id);
    wr64(&mut b, 16, f.boot_epoch);
    wr64(&mut b, 24, f.rules_generation);
    wr64(&mut b, 32, f.target_id);
    wr64(&mut b, 40, f.target_generation);
    wr64(&mut b, 48, f.start_ns);
    wr64(&mut b, 56, f.expires_ns);
    wr32(&mut b, 64, f.rule_id);
    wr16(&mut b, 68, f.domain);
    wr16(&mut b, 70, 1);
    wr16(&mut b, 72, f.order_count);
    wr16(&mut b, 74, f.flags);
    wr32(&mut b, 76, f.max_submissions);
    wr64(&mut b, 80, f.cpu_budget_ns);
    wr64(&mut b, 88, f.memory_budget_bytes);
    wrhash(&mut b, 96, &f.rule_hash);
    wrhash(&mut b, 128, &f.model_hash);
    wr64(&mut b, 160, f.template_id);
    wr64(&mut b, 168, f.model_generation);
    for (i, v) in f.order.iter().enumerate() {
        wr16(&mut b, 176 + 2 * i, *v);
    }
    b
}

fn permit_order(head: &[u16]) -> [u16; 32] {
    let mut o = [u16::MAX; 32];
    o[..head.len()].copy_from_slice(head);
    o
}
fn permit_base() -> PermitFields {
    PermitFields {
        permit_id: 1,
        boot_epoch: 1,
        rules_generation: 1,
        target_id: 7,
        target_generation: 2,
        start_ns: 10,
        expires_ns: 100,
        rule_id: 5,
        domain: 1,
        order_count: 3,
        flags: 0,
        max_submissions: 3,
        cpu_budget_ns: 100,
        memory_budget_bytes: 20,
        rule_hash: [9; 32],
        model_hash: [0; 32],
        template_id: 1,
        model_generation: 0,
        order: permit_order(&[1, 3, 1]),
    }
}
fn assert_permit_prod_eq(got: Permit, f: &PermitFields) {
    assert_eq!(got.permit_id, f.permit_id);
    assert_eq!(got.boot_epoch, f.boot_epoch);
    assert_eq!(got.rules_generation, f.rules_generation);
    assert_eq!(got.target_id, f.target_id);
    assert_eq!(got.target_generation, f.target_generation);
    assert_eq!(got.start_ns, f.start_ns);
    assert_eq!(got.expires_ns, f.expires_ns);
    assert_eq!(got.rule_id, f.rule_id);
    assert_eq!(got.domain, f.domain);
    assert_eq!(got.order_count, f.order_count);
    assert_eq!(got.flags, f.flags);
    assert_eq!(got.max_submissions, f.max_submissions);
    assert_eq!(got.cpu_budget_ns, f.cpu_budget_ns);
    assert_eq!(got.memory_budget_bytes, f.memory_budget_bytes);
    assert_eq!(got.rule_hash, f.rule_hash);
    assert_eq!(got.model_hash, f.model_hash);
    assert_eq!(got.template_id, f.template_id);
    assert_eq!(got.model_generation, f.model_generation);
    assert_eq!(got.order, f.order);
}
fn permit_to_prod(f: &PermitFields) -> Permit {
    Permit {
        permit_id: f.permit_id,
        boot_epoch: f.boot_epoch,
        rules_generation: f.rules_generation,
        target_id: f.target_id,
        target_generation: f.target_generation,
        start_ns: f.start_ns,
        expires_ns: f.expires_ns,
        rule_id: f.rule_id,
        domain: f.domain,
        order_count: f.order_count,
        flags: f.flags,
        max_submissions: f.max_submissions,
        cpu_budget_ns: f.cpu_budget_ns,
        memory_budget_bytes: f.memory_budget_bytes,
        rule_hash: f.rule_hash,
        model_hash: f.model_hash,
        template_id: f.template_id,
        model_generation: f.model_generation,
        order: f.order,
    }
}

#[test]
fn trial_permit_v1_positive_ordinary_encode_side() {
    let f = permit_base();
    let golden = permit_encode(&f);
    assert_eq!(permit_decode(&golden), Ok(f));
    assert_eq!(permit_encode(&f), golden);
    let prod = Permit::decode(&golden).expect("prod decode");
    assert_permit_prod_eq(prod, &f);
    // 生产纯编码器 Permit::encode == 独立 encode == 黄金。
    assert_eq!(permit_to_prod(&f).encode().expect("prod encode"), golden);
}

#[test]
fn trial_permit_v1_positive_canary_flags1() {
    let mut f = permit_base();
    f.permit_id = 2;
    f.flags = 1;
    f.domain = 15;
    f.max_submissions = 100;
    f.model_hash = [7; 32];
    f.model_generation = 4;
    f.rule_id = 9;
    f.template_id = 3;
    f.rules_generation = 2;
    f.cpu_budget_ns = 500;
    f.memory_budget_bytes = 64;
    f.start_ns = 1_000;
    f.expires_ns = 30_000_001_000; // delta 恰 30e9 边界
    f.order_count = 1;
    f.order = permit_order(&[2]);
    let golden = permit_encode(&f);
    assert_eq!(permit_decode(&golden), Ok(f));
    let prod = Permit::decode(&golden).expect("prod canary");
    assert_permit_prod_eq(prod, &f);
    assert_eq!(permit_to_prod(&f).encode().unwrap(), golden);
}

#[test]
fn trial_permit_v1_positive_template() {
    let mut f = permit_base();
    f.permit_id = 0;
    f.boot_epoch = 0;
    f.target_generation = 0;
    f.start_ns = 0;
    f.model_generation = 0;
    f.model_hash = [0; 32];
    f.expires_ns = 5_000_000_000;
    let mut golden = permit_encode(&f);
    wr32(&mut golden, 0, TEMPLATE_MAGIC); // 模板同表异 magic
    assert_eq!(permit_decode_template(&golden), Ok(f));
    let prod = Permit::decode_template(&golden).expect("prod template");
    assert_permit_prod_eq(prod, &f);
    // 模板 magic 不得被普通 permit 解码接受。
    assert!(permit_decode(&golden).is_err());
    assert!(Permit::decode(&golden).is_err());
}

#[test]
fn trial_permit_v1_negative_vectors() {
    let f = permit_base();
    let g = permit_encode(&f);
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &TEMPLATE_MAGIC.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("len_field", mut_at(&g, 6, &255u16.to_le_bytes())),
        ("action_kind_70", mut_at(&g, 70, &2u16.to_le_bytes())),
        ("reserved_240", mut_at(&g, 240, &[1u8])),
        ("truncated", g[..255].to_vec()),
        ("permit_id_0", mut_at(&g, 8, &0u64.to_le_bytes())),
        ("boot_epoch_0", mut_at(&g, 16, &0u64.to_le_bytes())),
        ("target_gen_0", mut_at(&g, 40, &0u64.to_le_bytes())),
        ("expires_le_start", mut_at(&g, 56, &10u64.to_le_bytes())),
        ("rules_gen_0", mut_at(&g, 24, &0u64.to_le_bytes())),
        ("rule_id_0", mut_at(&g, 64, &0u32.to_le_bytes())),
        ("domain_0", mut_at(&g, 68, &0u16.to_le_bytes())),
        ("order_count_0", mut_at(&g, 72, &0u16.to_le_bytes())),
        ("order_count_33", mut_at(&g, 72, &33u16.to_le_bytes())),
        ("flags_2", mut_at(&g, 74, &2u16.to_le_bytes())),
        ("max_submissions_0", mut_at(&g, 76, &0u32.to_le_bytes())),
        ("cpu_budget_0", mut_at(&g, 80, &0u64.to_le_bytes())),
        ("template_id_0", mut_at(&g, 160, &0u64.to_le_bytes())),
        ("rule_hash_zero", mut_at(&g, 96, &[0u8; 32])),
        ("order_active_max", mut_at(&g, 176, &u16::MAX.to_le_bytes())),
        (
            "order_unused_not_max",
            mut_at(&g, 176 + 2 * 3, &0u16.to_le_bytes()),
        ),
        (
            "flags0_model_gen_nonzero",
            mut_at(&g, 168, &4u64.to_le_bytes()),
        ),
        ("flags0_model_hash_nonzero", mut_at(&g, 128, &[7u8; 32])),
    ];
    // Canary 变异。
    let mut c = permit_base();
    c.flags = 1;
    c.domain = 15;
    c.max_submissions = 100;
    c.model_hash = [7; 32];
    c.model_generation = 4;
    let cg = permit_encode(&c);
    negatives.push(("canary_domain_not15", mut_at(&cg, 68, &1u16.to_le_bytes())));
    negatives.push((
        "canary_submissions_301",
        mut_at(&cg, 76, &301u32.to_le_bytes()),
    ));
    negatives.push(("canary_model_gen_0", mut_at(&cg, 168, &0u64.to_le_bytes())));
    negatives.push((
        "canary_duration_over_30s",
        mut_at(&cg, 56, &(10u64 + 30_000_000_001).to_le_bytes()),
    ));
    for (label, bytes) in negatives {
        assert!(
            permit_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
        assert!(
            Permit::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
    // 模板负向。
    let mut t = permit_base();
    t.permit_id = 0;
    t.boot_epoch = 0;
    t.target_generation = 0;
    t.start_ns = 0;
    t.expires_ns = 5_000_000_000;
    let mut tg = permit_encode(&t);
    wr32(&mut tg, 0, TEMPLATE_MAGIC);
    let tneg: Vec<(&str, Vec<u8>)> = vec![
        (
            "template_permit_id_nonzero",
            mut_at(&tg, 8, &1u64.to_le_bytes()),
        ),
        ("template_model_hash_nonzero", mut_at(&tg, 128, &[7u8; 32])),
        ("template_expires_0", mut_at(&tg, 56, &0u64.to_le_bytes())),
    ];
    for (label, bytes) in tneg {
        assert!(
            permit_decode_template(&bytes).is_err(),
            "independent template accepted {label}"
        );
        assert!(
            Permit::decode_template(&bytes).is_err(),
            "production template accepted {label}"
        );
    }
}

// =====================================================================
// 6. ControlRPC v1 — 请求/回复 48B 头（§2.2.3，magic 0x43594351/0x43594352）
// =====================================================================

const RPC_HDR: usize = 48;
const RPC_FRAME: usize = 512;
const REQ_MAGIC: u32 = 0x4359_4351;
const REPLY_MAGIC: u32 = 0x4359_4352;

/// 独立 op 长度表（设计 §2.2.3）。索引 = op-1。
const REQ_LEN: [usize; 12] = [16, 48, 96, 96, 48, 64, 120, 88, 24, 240, 24, 0];
const REPLY_PAYLOAD_LEN: [usize; 12] = [144, 0, 40, 40, 16, 256, 40, 48, 256, 0, 336, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReqFields {
    op: u16,
    seq: u64,
    ack: u64,
    expected_generation: u64,
    deadline_ns: u64,
}

fn rpc_payload_ok(op: u16, p: &[u8], expected_generation: u64) -> bool {
    let z = |a: usize, b: usize| p[a..b].iter().all(|&v| v == 0);
    let nzr = |a: usize, b: usize| !z(a, b);
    match op {
        1 => rd64(p, 0) == Ok(expected_generation),
        2 => {
            rd64(p, 0) == Ok(expected_generation) && rd64(p, 8).is_ok_and(|v| v != 0) && nzr(16, 48)
        }
        3 | 4 => {
            rd64(p, 0).is_ok_and(|v| v != 0)
                && rd64(p, 8).is_ok_and(|v| v != 0)
                && rd64(p, 16) == Ok(expected_generation)
                && (if op == 3 {
                    rd64(p, 24).is_ok_and(|v| v != 0)
                } else {
                    rd64(p, 24) == Ok(0)
                })
                && nzr(32, 64)
                && nzr(64, 96)
        }
        5 => {
            matches!(rd16(p, 0), Ok(1..=10 | 12..=16))
                && z(2, 8)
                && rd64(p, 8) == Ok(expected_generation)
                && nzr(16, 48)
        }
        6 => {
            rd64(p, 0).is_ok_and(|v| v != 0)
                && rd64(p, 8).is_ok_and(|v| v != 0)
                && rd64(p, 16).is_ok_and(|v| v != 0)
        }
        7 => {
            rd64(p, 0).is_ok_and(|v| v != 0)
                && rd64(p, 8) == Ok(expected_generation)
                && nzr(16, 48)
                && nzr(48, 80)
                && nzr(80, 112)
                && matches!(rd16(p, 112), Ok(1 | 2))
                && z(114, 120)
        }
        8 => {
            rd64(p, 0).is_ok_and(|v| v != 0)
                && rd32(p, 8).is_ok_and(|v| (2772..=32768).contains(&v))
                && rd32(p, 12) == Ok(0)
                && rd64(p, 16) == Ok(expected_generation)
                && nzr(24, 56)
                && nzr(56, 88)
        }
        9 => {
            rd64(p, 0).is_ok_and(|v| v != 0)
                && rd64(p, 8) == Ok(expected_generation)
                && rd64(p, 16).is_ok_and(|v| v != 0)
        }
        10 => disp_decode(p).is_ok_and(|d| (3..=6).contains(&d.state)),
        11 => {
            rd16(p, 0) == Ok(4)
                && z(2, 8)
                && rd64(p, 8).is_ok_and(|v| v != 0)
                && rd64(p, 16).is_ok_and(|v| v != 0)
        }
        12 => true,
        _ => false,
    }
}

fn rpc_request_decode(b: &[u8]) -> IRes<ReqFields> {
    if !(RPC_HDR..=RPC_FRAME).contains(&b.len())
        || rd32(b, 0)? != REQ_MAGIC
        || rd16(b, 6)? != 48
        || rd16(b, 10)? != 0
    {
        return Err("header");
    }
    if rd16(b, 4)? != 1 {
        return Err("version");
    }
    let op = rd16(b, 8)?;
    if !(1..=12).contains(&op) {
        return Err("op");
    }
    let n = REQ_LEN[(op - 1) as usize];
    if rd32(b, 12)? as usize != n || b.len() != RPC_HDR + n {
        return Err("len");
    }
    let f = ReqFields {
        op,
        seq: rd64(b, 16)?,
        ack: rd64(b, 24)?,
        expected_generation: rd64(b, 32)?,
        deadline_ns: rd64(b, 40)?,
    };
    if f.seq == 0 || f.expected_generation == 0 || f.deadline_ns == 0 {
        return Err("zero");
    }
    if (op == 12 && f.ack != f.seq) || (op != 12 && f.ack >= f.seq) {
        return Err("ack");
    }
    if !rpc_payload_ok(op, &b[48..], f.expected_generation) {
        return Err("payload");
    }
    Ok(f)
}

fn rpc_request_encode(f: &ReqFields, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; RPC_HDR + payload.len()];
    wr32(&mut b, 0, REQ_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, 48);
    wr16(&mut b, 8, f.op);
    wr16(&mut b, 10, 0);
    wr32(&mut b, 12, payload.len() as u32);
    wr64(&mut b, 16, f.seq);
    wr64(&mut b, 24, f.ack);
    wr64(&mut b, 32, f.expected_generation);
    wr64(&mut b, 40, f.deadline_ns);
    b[48..].copy_from_slice(payload);
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplyFields {
    op: u16,
    state: u16,
    result: i32,
    seq: u64,
    caller_role_generation: u64,
    observed_generation: u64,
}

fn rpc_reply_decode(b: &[u8]) -> IRes<(ReplyFields, Vec<u8>)> {
    if !(RPC_HDR..=RPC_FRAME).contains(&b.len())
        || rd32(b, 0)? != REPLY_MAGIC
        || rd16(b, 4)? != 1
        || rd16(b, 6)? != 48
        || rd32(b, 44)? != 0
    {
        return Err("header");
    }
    let op = rd16(b, 8)?;
    if !(1..=12).contains(&op) {
        return Err("op");
    }
    let state = rd16(b, 10)?;
    if !(1..=3).contains(&state) {
        return Err("state");
    }
    let result = rd32(b, 12)? as i32;
    if !(-16..=0).contains(&result) {
        return Err("result");
    }
    let payload_len = rd32(b, 40)? as usize;
    if payload_len != b.len() - RPC_HDR {
        return Err("payload-len");
    }
    let f = ReplyFields {
        op,
        state,
        result,
        seq: rd64(b, 16)?,
        caller_role_generation: rd64(b, 24)?,
        observed_generation: rd64(b, 32)?,
    };
    if f.observed_generation == 0 {
        return Err("observed");
    }
    let payload = &b[48..];
    let success = state == 1 && result == 0;
    if success {
        if op == 11 {
            if apply_work_decode(payload).is_err() {
                return Err("executor-shape");
            }
        } else if payload.len() != REPLY_PAYLOAD_LEN[(op - 1) as usize] {
            return Err("success-shape");
        }
    } else if !payload.is_empty() {
        return Err("failure-shape");
    }
    Ok((f, payload.to_vec()))
}

fn rpc_reply_encode(f: &ReplyFields, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; RPC_HDR + payload.len()];
    wr32(&mut b, 0, REPLY_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, 48);
    wr16(&mut b, 8, f.op);
    wr16(&mut b, 10, f.state);
    wr32(&mut b, 12, f.result as u32);
    wr64(&mut b, 16, f.seq);
    wr64(&mut b, 24, f.caller_role_generation);
    wr64(&mut b, 32, f.observed_generation);
    wr32(&mut b, 40, payload.len() as u32);
    b[48..].copy_from_slice(payload);
    b
}

fn rpc_caller(role: u16) -> Caller {
    Caller {
        boot_epoch: 1,
        holder: Identity {
            id: 100 + role as u64,
            generation: 7,
        },
        role,
        endpoint: 2,
        cap: 9,
    }
}

#[test]
fn control_rpc_v1_op_length_table_matches_production() {
    // 版本一致性：独立长度表 == 生产 Op::request_len/max_reply_len（全 12 op）。
    for op in 1u16..=12 {
        let o = match op {
            1 => Op::AuditRead,
            2 => Op::AuditAck,
            3 => Op::Promote,
            4 => Op::Rollback,
            5 => Op::EpochAllocate,
            6 => Op::TrialInstantiate,
            7 => Op::ValidationRegister,
            8 => Op::CandidateSubmit,
            9 => Op::DecisionRead,
            10 => Op::AdviceDisposition,
            11 => Op::ExecutorFetch,
            _ => Op::Ack,
        };
        assert_eq!(
            REQ_LEN[(op - 1) as usize],
            o.request_len(),
            "op {op} request_len"
        );
        assert_eq!(
            REPLY_PAYLOAD_LEN[(op - 1) as usize] + 48,
            o.max_reply_len(),
            "op {op} max_reply_len"
        );
    }
}

#[test]
fn control_rpc_v1_request_positive_vectors() {
    // 各 op 合法 payload（expected_generation=7）。
    let mut audit_read = vec![0u8; 16];
    wr64(&mut audit_read, 0, 7);
    let mut decision_read = vec![0u8; 24];
    wr64(&mut decision_read, 0, 1);
    wr64(&mut decision_read, 8, 7);
    wr64(&mut decision_read, 16, 3);
    let mut trial = vec![0u8; 64];
    wr64(&mut trial, 0, 1);
    wr64(&mut trial, 8, 7);
    wr64(&mut trial, 16, 2);
    let mut fetch = vec![0u8; 24];
    wr16(&mut fetch, 0, 4);
    wr64(&mut fetch, 8, 17);
    wr64(&mut fetch, 16, 5);
    let disp_shadow = {
        let advice_wire = advice_encode(&disp_advice_fields());
        let f = DispFields {
            boot_epoch: 1,
            advisor_epoch: 7,
            advice_seq: 9,
            snapshot_seq: 4,
            controller_epoch: 0,
            decision_seq: 0,
            target_id: 17,
            target_generation: 5,
            model_generation: 6,
            processed_ns: 150,
            domain_id: 1,
            action_kind: 1,
            state: 5,
            reason_code: 6,
            allowed_mask: 0,
            fallback_index: u16::MAX,
            recommended_index: 0,
            selected_index: u16::MAX,
            choice_policy: u16::MAX,
            candidate_set_hash: [4; 32],
            advice_digest: sha256(&advice_wire),
            decision_digest: [0; 32],
            rules_hash: [0; 32],
        };
        disp_encode(&f).to_vec()
    };
    let cases: Vec<(u16, u64, Vec<u8>)> = vec![
        (1, 0, audit_read),
        (9, 0, decision_read),
        (6, 0, trial),
        (11, 0, fetch),
        (10, 0, disp_shadow),
        (12, 1, vec![]), // ACK: ack==seq
    ];
    for (op, ack, payload) in cases {
        let f = ReqFields {
            op,
            seq: 1,
            ack,
            expected_generation: 7,
            deadline_ns: 1000,
        };
        let golden = rpc_request_encode(&f, &payload);
        assert_eq!(rpc_request_decode(&golden), Ok(f), "independent op {op}");
        assert_eq!(rpc_request_encode(&f, &payload), golden);
        // 生产纯解码器 Request::decode == 字段（无纯请求编码器 → decode 侧）。
        let prod = Request::decode(&golden).unwrap_or_else(|e| panic!("prod op {op}: {e:?}"));
        assert_eq!(prod.op as u16, op);
        assert_eq!(prod.seq, 1);
        assert_eq!(prod.ack, ack);
        assert_eq!(prod.expected_generation, 7);
        assert_eq!(prod.deadline_ns, 1000);
        assert_eq!(prod.payload, payload.as_slice());
    }
}

#[test]
fn control_rpc_v1_request_negative_vectors() {
    let mut payload = vec![0u8; 16];
    wr64(&mut payload, 0, 7);
    let f = ReqFields {
        op: 1,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    let g = rpc_request_encode(&f, &payload);
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_4352u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("header_len", mut_at(&g, 6, &47u16.to_le_bytes())),
        ("flags_10", mut_at(&g, 10, &1u16.to_le_bytes())),
        ("op_0", mut_at(&g, 8, &0u16.to_le_bytes())),
        ("op_13", mut_at(&g, 8, &13u16.to_le_bytes())),
        ("payload_len_mismatch", mut_at(&g, 12, &15u32.to_le_bytes())),
        ("extra_tail", {
            let mut v = g.clone();
            v.push(0);
            v
        }),
        ("seq_0", mut_at(&g, 16, &0u64.to_le_bytes())),
        ("expected_gen_0", mut_at(&g, 32, &0u64.to_le_bytes())),
        ("deadline_0", mut_at(&g, 40, &0u64.to_le_bytes())),
        ("ack_ge_seq", mut_at(&g, 24, &1u64.to_le_bytes())),
        (
            "auditread_gen_mismatch",
            mut_at(&g, 48, &8u64.to_le_bytes()),
        ),
    ];
    // ACK ack≠seq。
    let ackf = ReqFields {
        op: 12,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    negatives.push(("ack_ne_seq", rpc_request_encode(&ackf, &[])));
    // ExecutorFetch domain≠4。
    let mut fetch = vec![0u8; 24];
    wr16(&mut fetch, 0, 5);
    wr64(&mut fetch, 8, 17);
    wr64(&mut fetch, 16, 5);
    let fetchf = ReqFields {
        op: 11,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    negatives.push(("fetch_domain_not4", rpc_request_encode(&fetchf, &fetch)));
    // DecisionRead 零键。
    let dr = vec![0u8; 24];
    let drf = ReqFields {
        op: 9,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    negatives.push(("decisionread_zero_key", rpc_request_encode(&drf, &dr)));
    for (label, bytes) in negatives {
        assert!(
            rpc_request_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
        assert!(
            Request::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}

#[test]
fn control_rpc_v1_reply_positive_encode_side_via_state_machine() {
    // 生产无公开回复解析器；回复字节由 RpcTable 状态机产生。
    // 独立 encode == 状态机输出（encode 侧）；独立 decode(状态机字节)==字段（decode 侧）。
    let mut table = RpcTable::new();
    let caller = rpc_caller(11);
    table.bind(caller, false).unwrap();
    let mut payload = vec![0u8; 16];
    wr64(&mut payload, 0, 7);
    let req = ReqFields {
        op: 1,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    let wire = rpc_request_encode(&req, &payload);
    let ticket = match table
        .admit(caller, &wire, RPC_FRAME, 1, 1000, 7, |_| Ok(()))
        .unwrap()
    {
        cyxia_kernel_core::control_plane::control_rpc_v1::Admission::Execute(t) => t,
        _ => panic!("expected execute"),
    };
    // 成功终态：AuditRead 回复 payload 144B。
    let reply_payload = [0x19u8; 144];
    let frame = table
        .complete(ticket, State::Done, 0, 7, &reply_payload, || Ok(()))
        .unwrap();
    let expected = ReplyFields {
        op: 1,
        state: 1,
        result: 0,
        seq: 1,
        caller_role_generation: 7,
        observed_generation: 7,
    };
    let golden = rpc_reply_encode(&expected, &reply_payload);
    assert_eq!(frame.bytes(), golden.as_slice(), "encode-side reply");
    let (decoded, pl) = rpc_reply_decode(frame.bytes()).expect("independent reply decode");
    assert_eq!(decoded, expected);
    assert_eq!(pl, reply_payload);
    assert_eq!(frame.state(), State::Done);
}

#[test]
fn control_rpc_v1_reply_failure_and_executor_fetch() {
    let mut table = RpcTable::new();
    let caller = rpc_caller(11);
    table.bind(caller, false).unwrap();
    let mut payload = vec![0u8; 16];
    wr64(&mut payload, 0, 7);
    let req = ReqFields {
        op: 1,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    let wire = rpc_request_encode(&req, &payload);
    let ticket = match table
        .admit(caller, &wire, RPC_FRAME, 1, 1000, 7, |_| Ok(()))
        .unwrap()
    {
        cyxia_kernel_core::control_plane::control_rpc_v1::Admission::Execute(t) => t,
        _ => panic!(),
    };
    // 失败终态：result=-4（Stale），payload 空。
    let frame = table
        .complete(ticket, State::Done, -4, 7, &[], || Ok(()))
        .unwrap();
    let expected = ReplyFields {
        op: 1,
        state: 1,
        result: -4,
        seq: 1,
        caller_role_generation: 7,
        observed_generation: 7,
    };
    assert_eq!(frame.bytes(), rpc_reply_encode(&expected, &[]).as_slice());
    let (decoded, pl) = rpc_reply_decode(frame.bytes()).unwrap();
    assert_eq!(decoded, expected);
    assert!(pl.is_empty());

    // ExecutorFetch（role12）成功回复携带 ApplyWork。
    let mut t2 = RpcTable::new();
    let c2 = rpc_caller(12);
    t2.bind(c2, false).unwrap();
    let mut fetch = vec![0u8; 24];
    wr16(&mut fetch, 0, 4);
    wr64(&mut fetch, 8, 17);
    wr64(&mut fetch, 16, 5);
    let req2 = ReqFields {
        op: 11,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    let wire2 = rpc_request_encode(&req2, &fetch);
    let ticket2 = match t2
        .admit(c2, &wire2, RPC_FRAME, 1, 1000, 7, |_| Ok(()))
        .unwrap()
    {
        cyxia_kernel_core::control_plane::control_rpc_v1::Admission::Execute(t) => t,
        _ => panic!(),
    };
    let work = apply_work_golden();
    let frame2 = t2
        .complete(ticket2, State::Done, 0, 7, &work, || Ok(()))
        .unwrap();
    let exp2 = ReplyFields {
        op: 11,
        state: 1,
        result: 0,
        seq: 1,
        caller_role_generation: 7,
        observed_generation: 7,
    };
    assert_eq!(frame2.bytes(), rpc_reply_encode(&exp2, &work).as_slice());
    let (dec2, pl2) = rpc_reply_decode(frame2.bytes()).unwrap();
    assert_eq!(dec2, exp2);
    assert_eq!(pl2, work);
}

#[test]
fn control_rpc_v1_reply_negative_vectors() {
    // 独立回复解码器拒绝变异字节。
    let f = ReplyFields {
        op: 1,
        state: 1,
        result: 0,
        seq: 1,
        caller_role_generation: 7,
        observed_generation: 7,
    };
    let g = rpc_reply_encode(&f, &[0x19u8; 144]);
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_4351u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("header_len", mut_at(&g, 6, &47u16.to_le_bytes())),
        ("state_0", mut_at(&g, 10, &0u16.to_le_bytes())),
        ("state_4", mut_at(&g, 10, &4u16.to_le_bytes())),
        ("result_1", mut_at(&g, 12, &1u32.to_le_bytes())),
        (
            "result_minus17",
            mut_at(&g, 12, &(-17i32 as u32).to_le_bytes()),
        ),
        ("reserved_44", mut_at(&g, 44, &1u32.to_le_bytes())),
        (
            "payload_len_mismatch",
            mut_at(&g, 40, &143u32.to_le_bytes()),
        ),
        ("observed_0", mut_at(&g, 32, &0u64.to_le_bytes())),
        (
            "success_wrong_payload_len",
            rpc_reply_encode(&f, &[0x19u8; 143]),
        ),
        (
            "failure_with_payload",
            rpc_reply_encode(&ReplyFields { result: -4, ..f }, &[0x19u8; 144]),
        ),
        ("truncated", g[..47].to_vec()),
    ];
    for (label, bytes) in negatives {
        assert!(
            rpc_reply_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
    }
    // 生产拒绝面：回复构造门（Frame::reply 经 RpcTable::complete）。
    let mut table = RpcTable::new();
    let caller = rpc_caller(11);
    table.bind(caller, false).unwrap();
    let mut payload = vec![0u8; 16];
    wr64(&mut payload, 0, 7);
    let req = ReqFields {
        op: 1,
        seq: 1,
        ack: 0,
        expected_generation: 7,
        deadline_ns: 1000,
    };
    let wire = rpc_request_encode(&req, &payload);
    let ticket = match table
        .admit(caller, &wire, RPC_FRAME, 1, 1000, 7, |_| Ok(()))
        .unwrap()
    {
        cyxia_kernel_core::control_plane::control_rpc_v1::Admission::Execute(t) => t,
        _ => panic!(),
    };
    assert!(
        table
            .complete(ticket, State::Done, 0, 0, &[0x19; 144], || Ok(()))
            .is_err(),
        "observed 0"
    );
    assert!(
        table
            .complete(ticket, State::Done, 1, 7, &[0x19; 144], || Ok(()))
            .is_err(),
        "result 1"
    );
    assert!(
        table
            .complete(ticket, State::Done, -17, 7, &[], || Ok(()))
            .is_err(),
        "result -17"
    );
    assert!(
        table
            .complete(ticket, State::Done, 0, 7, &[0x19; 143], || Ok(()))
            .is_err(),
        "wrong success len"
    );
    assert!(
        table
            .complete(ticket, State::Done, -4, 7, &[0x19; 144], || Ok(()))
            .is_err(),
        "failure payload"
    );
}

// =====================================================================
// 7. ApplyWork v1 — 80B 头 + payload（§2.2.3，magic 0x43594157）
// =====================================================================

const WORK_HDR: usize = 80;
const WORK_MAX: usize = 336;
const WORK_MAGIC: u32 = 0x4359_4157;

#[derive(Clone, Debug, PartialEq, Eq)]
struct WorkFields {
    boot_epoch: u64,
    controller_epoch: u64,
    plan_seq: u64,
    action_index: u16,
    domain: u16,
    action_kind: u16,
    target_id: u64,
    target_generation: u64,
    executor_generation: u64,
    plan_version: u64,
    payload: Vec<u8>,
}

fn apply_work_decode(b: &[u8]) -> IRes<WorkFields> {
    if !(WORK_HDR..=WORK_MAX).contains(&b.len())
        || rd32(b, 0)? != WORK_MAGIC
        || rd16(b, 4)? != 1
        || rd16(b, 6)? != 80
        || rd16(b, 36)? != 1
        || rd16(b, 38)? != 0
        || rd32(b, 76)? != 0
        || rd32(b, 72)? as usize != b.len() - WORK_HDR
    {
        return Err("header");
    }
    let f = WorkFields {
        boot_epoch: rd64(b, 8)?,
        controller_epoch: rd64(b, 16)?,
        plan_seq: rd64(b, 24)?,
        action_index: rd16(b, 32)?,
        domain: rd16(b, 34)?,
        action_kind: rd16(b, 36)?,
        target_id: rd64(b, 40)?,
        target_generation: rd64(b, 48)?,
        executor_generation: rd64(b, 56)?,
        plan_version: rd64(b, 64)?,
        payload: b[80..].to_vec(),
    };
    if f.boot_epoch == 0
        || f.controller_epoch == 0
        || f.plan_seq == 0
        || f.action_index >= 16
        || f.target_id == 0
        || f.target_generation == 0
        || f.executor_generation == 0
        || f.plan_version == 0
    {
        return Err("constraint");
    }
    if !action_payload_ok(f.domain, &f.payload) {
        return Err("action-value");
    }
    Ok(f)
}

fn apply_work_encode(f: &WorkFields) -> Vec<u8> {
    let mut b = vec![0u8; WORK_HDR + f.payload.len()];
    wr32(&mut b, 0, WORK_MAGIC);
    wr16(&mut b, 4, 1);
    wr16(&mut b, 6, 80);
    wr64(&mut b, 8, f.boot_epoch);
    wr64(&mut b, 16, f.controller_epoch);
    wr64(&mut b, 24, f.plan_seq);
    wr16(&mut b, 32, f.action_index);
    wr16(&mut b, 34, f.domain);
    wr16(&mut b, 36, f.action_kind);
    wr16(&mut b, 38, 0);
    wr64(&mut b, 40, f.target_id);
    wr64(&mut b, 48, f.target_generation);
    wr64(&mut b, 56, f.executor_generation);
    wr64(&mut b, 64, f.plan_version);
    wr32(&mut b, 72, f.payload.len() as u32);
    wr32(&mut b, 76, 0);
    b[80..].copy_from_slice(&f.payload);
    b
}

fn apply_work_fields() -> WorkFields {
    WorkFields {
        boot_epoch: 1,
        controller_epoch: 2,
        plan_seq: 3,
        action_index: 0,
        domain: 1,
        action_kind: 1,
        target_id: 17,
        target_generation: 5,
        executor_generation: 6,
        plan_version: 7,
        payload: vec![2, 0],
    }
}
fn apply_work_golden() -> Vec<u8> {
    apply_work_encode(&apply_work_fields())
}

#[test]
fn apply_work_v1_positive_decode_and_encode_side() {
    let f = apply_work_fields();
    let golden = apply_work_golden();
    assert_eq!(golden.len(), 82);
    assert_eq!(apply_work_decode(&golden), Ok(f.clone()));
    assert_eq!(apply_work_encode(&f), golden);
    // 生产 decode == 字段。
    let prod = ApplyWorkV1::decode(&golden).expect("prod decode");
    assert_eq!(prod.key.boot_epoch, 1);
    assert_eq!(prod.key.controller_epoch, 2);
    assert_eq!(prod.key.plan_seq, 3);
    assert_eq!(prod.action_index, 0);
    assert_eq!(prod.domain, 1);
    assert_eq!(
        prod.target,
        Identity {
            id: 17,
            generation: 5
        }
    );
    assert_eq!(prod.executor_generation, 6);
    assert_eq!(prod.plan_version, 7);
    assert_eq!(prod.payload, &[2u8, 0]);
    // encode 侧：WorkFrame::from_plan 由冻结计划构造 == 独立 encode == 黄金。
    let mut h = plan_hdr_base();
    h.plan_seq = 3;
    let mut a = action_d01();
    a.target_generation = 5;
    let plan_bytes = plan_encode_single(&h, &a);
    let plan = PlanV2::decode(&plan_bytes).expect("plan for work");
    let binding = ExecutorBindingV1 {
        domain: 1,
        role: 1,
        active: true,
        target: Identity {
            id: 17,
            generation: 5,
        },
        executor_generation: 6,
        holder: Identity {
            id: 0,
            generation: 0,
        },
        endpoint_cap_id: 0,
    };
    let wf =
        WorkFrame::from_plan(&plan, 0, 1, 7, binding, ReportOrigin::Kernel).expect("from_plan");
    assert_eq!(wf.bytes(), golden.as_slice());
}

#[test]
fn apply_work_v1_positive_d04_file_action() {
    let mut f = apply_work_fields();
    f.domain = 4;
    f.payload = vec![2, 0, 8, 0]; // File{readahead:2, flush:8}
    let golden = apply_work_encode(&f);
    assert_eq!(golden.len(), 84);
    assert_eq!(apply_work_decode(&golden), Ok(f));
    let prod = ApplyWorkV1::decode(&golden).expect("prod d04");
    assert_eq!(prod.domain, 4);
    assert_eq!(prod.payload, &[2u8, 0, 8, 0]);
}

#[test]
fn apply_work_v1_negative_vectors() {
    let g = apply_work_golden();
    let negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_4158u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &2u16.to_le_bytes())),
        ("len_field", mut_at(&g, 6, &79u16.to_le_bytes())),
        ("flags_38", mut_at(&g, 38, &1u16.to_le_bytes())),
        ("reserved_76", mut_at(&g, 76, &1u32.to_le_bytes())),
        ("action_len_mismatch", mut_at(&g, 72, &3u32.to_le_bytes())),
        ("action_kind_36", mut_at(&g, 36, &2u16.to_le_bytes())),
        ("boot_0", mut_at(&g, 8, &0u64.to_le_bytes())),
        ("controller_0", mut_at(&g, 16, &0u64.to_le_bytes())),
        ("plan_seq_0", mut_at(&g, 24, &0u64.to_le_bytes())),
        ("action_index_16", mut_at(&g, 32, &16u16.to_le_bytes())),
        ("target_id_0", mut_at(&g, 40, &0u64.to_le_bytes())),
        ("target_gen_0", mut_at(&g, 48, &0u64.to_le_bytes())),
        ("executor_gen_0", mut_at(&g, 56, &0u64.to_le_bytes())),
        ("plan_version_0", mut_at(&g, 64, &0u64.to_le_bytes())),
        ("truncated", g[..79].to_vec()),
        ("illegal_action_value", mut_at(&g, 80, &3u16.to_le_bytes())),
        ("domain_0", mut_at(&g, 34, &0u16.to_le_bytes())),
    ];
    for (label, bytes) in negatives {
        assert!(
            apply_work_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
        assert!(
            ApplyWorkV1::decode(&bytes).is_err(),
            "production accepted {label}"
        );
    }
    // 超尺寸（>336）。
    let big = vec![0u8; 337];
    assert!(apply_work_decode(&big).is_err());
    assert!(ApplyWorkV1::decode(&big).is_err());
}

// =====================================================================
// 8. RuleProfile v2 — 32B 集头 + 32B 规则项 + 谓词/值（§6.1，magic 0x43595255）
// =====================================================================

const RULE_MAGIC: u32 = 0x4359_5255;
const RULE_HDR: usize = 32;
const RULE_ENTRY: usize = 32;
const RULE_PRED: usize = 16;
const RULE_VAL: usize = 8;
const RULE_MAX: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PredicateFields {
    field_id: u16,
    cmp: u8,
    value: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValueFields {
    ordinal: u16,
    rank: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleFields {
    rule_id: u32,
    domain: u16,
    action_kind: u16,
    target_id: u64,
    choice_policy: u16,
    predicates: Vec<PredicateFields>,
    values: Vec<ValueFields>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProfileFields {
    generation: u64,
    rules: Vec<RuleFields>,
}

fn rule_profile_decode(b: &[u8]) -> IRes<ProfileFields> {
    if b.len() < RULE_HDR
        || b.len() > RULE_MAX
        || rd32(b, 0)? != RULE_MAGIC
        || rd16(b, 4)? != 2
        || rd16(b, 6)? as usize != RULE_HDR
        || rd64(b, 8)? == 0
        || rd32(b, 20)? as usize != b.len()
        || rd64(b, 24)? != 0
    {
        return Err("set-header");
    }
    let count = rd32(b, 16)?;
    if count == 0 {
        return Err("count");
    }
    let mut at = RULE_HDR;
    let mut prev_id = 0u32;
    let mut rules = Vec::new();
    for _ in 0..count {
        let hdr = b
            .get(at..at.checked_add(RULE_ENTRY).ok_or("overflow")?)
            .ok_or("short-entry")?;
        let id = rd32(hdr, 0)?;
        let domain = rd16(hdr, 4)?;
        let kind = rd16(hdr, 6)?;
        let target_id = rd64(hdr, 8)?;
        let policy = rd16(hdr, 16)?;
        let preds = rd16(hdr, 18)? as usize;
        let vals = rd16(hdr, 20)? as usize;
        let len = rd32(hdr, 24)? as usize;
        let expected = RULE_ENTRY + RULE_PRED * preds + RULE_VAL * vals;
        if id <= prev_id
            || domain == 0
            || domain > 15
            || kind != 1
            || policy > 2
            || (policy == 1 && sensitive(domain))
            || preds > 8
            || vals == 0
            || vals > 32
            || rd16(hdr, 22)? != 0
            || rd32(hdr, 28)? != 0
            || len != expected
        {
            return Err("entry-header");
        }
        let frame = b
            .get(at..at.checked_add(len).ok_or("overflow")?)
            .ok_or("short-frame")?;
        let mut predicates = Vec::new();
        for p in 0..preds {
            let s = RULE_ENTRY + p * RULE_PRED;
            let field = rd16(frame, s)?;
            let cmp = frame[s + 2];
            if !(1..=7).contains(&field)
                || !(1..=3).contains(&cmp)
                || frame[s + 3..s + 8].iter().any(|&x| x != 0)
            {
                return Err("predicate");
            }
            predicates.push(PredicateFields {
                field_id: field,
                cmp,
                value: rd64(frame, s + 8)?,
            });
        }
        let mut values = Vec::new();
        let mut ranks = 0u32;
        let mut seen = [u16::MAX; 32];
        for i in 0..vals {
            let s = RULE_ENTRY + preds * RULE_PRED + i * RULE_VAL;
            let ordinal = rd16(frame, s)?;
            let rank = rd16(frame, s + 2)? as u32;
            if ordinal == u16::MAX
                || rank >= vals as u32
                || rd32(frame, s + 4)? != 0
                || ranks & (1 << rank) != 0
                || seen[..i].contains(&ordinal)
            {
                return Err("value");
            }
            ranks |= 1 << rank;
            seen[i] = ordinal;
            values.push(ValueFields {
                ordinal,
                rank: rank as u16,
            });
        }
        rules.push(RuleFields {
            rule_id: id,
            domain,
            action_kind: kind,
            target_id,
            choice_policy: policy,
            predicates,
            values,
        });
        prev_id = id;
        at += len;
    }
    if at != b.len() {
        return Err("tail");
    }
    Ok(ProfileFields {
        generation: rd64(b, 8)?,
        rules,
    })
}

fn rule_profile_encode(p: &ProfileFields) -> Vec<u8> {
    let mut body = Vec::new();
    for r in &p.rules {
        let len = RULE_ENTRY + RULE_PRED * r.predicates.len() + RULE_VAL * r.values.len();
        let mut e = vec![0u8; len];
        wr32(&mut e, 0, r.rule_id);
        wr16(&mut e, 4, r.domain);
        wr16(&mut e, 6, r.action_kind);
        wr64(&mut e, 8, r.target_id);
        wr16(&mut e, 16, r.choice_policy);
        wr16(&mut e, 18, r.predicates.len() as u16);
        wr16(&mut e, 20, r.values.len() as u16);
        wr16(&mut e, 22, 0);
        wr32(&mut e, 24, len as u32);
        wr32(&mut e, 28, 0);
        for (i, pr) in r.predicates.iter().enumerate() {
            let s = RULE_ENTRY + i * RULE_PRED;
            wr16(&mut e, s, pr.field_id);
            e[s + 2] = pr.cmp;
            wr64(&mut e, s + 8, pr.value);
        }
        for (i, v) in r.values.iter().enumerate() {
            let s = RULE_ENTRY + r.predicates.len() * RULE_PRED + i * RULE_VAL;
            wr16(&mut e, s, v.ordinal);
            wr16(&mut e, s + 2, v.rank);
        }
        body.extend_from_slice(&e);
    }
    let total = RULE_HDR + body.len();
    let mut b = vec![0u8; total];
    wr32(&mut b, 0, RULE_MAGIC);
    wr16(&mut b, 4, 2);
    wr16(&mut b, 6, RULE_HDR as u16);
    wr64(&mut b, 8, p.generation);
    wr32(&mut b, 16, p.rules.len() as u32);
    wr32(&mut b, 20, total as u32);
    wr64(&mut b, 24, 0);
    b[RULE_HDR..].copy_from_slice(&body);
    b
}

fn rule_profile_single() -> ProfileFields {
    ProfileFields {
        generation: 1,
        rules: vec![RuleFields {
            rule_id: 5,
            domain: 1,
            action_kind: 1,
            target_id: u64::MAX,
            choice_policy: 1,
            predicates: vec![PredicateFields {
                field_id: 1,
                cmp: 3,
                value: 7,
            }],
            values: vec![
                ValueFields {
                    ordinal: 1,
                    rank: 1,
                },
                ValueFields {
                    ordinal: 3,
                    rank: 0,
                },
            ],
        }],
    }
}

#[test]
fn rule_profile_v2_positive_golden_and_digest() {
    let p = rule_profile_single();
    let golden = rule_profile_encode(&p);
    assert_eq!(golden.len(), 96);
    assert_eq!(rule_profile_decode(&golden), Ok(p.clone()));
    assert_eq!(rule_profile_encode(&p), golden);
    // 生产 decode 侧核验 + 规范散列交叉核验。
    let prod = Profile::parse(&golden).expect("prod parse");
    assert_eq!(prod.generation, 1);
    assert_eq!(prod.rule_count, 1);
    assert_eq!(prod.canonical_bytes(), golden.as_slice());
    assert_eq!(prod.digest(), sha256(&golden), "SHA-256 cross-check");
    // 语义：候选交集（复用生产构造模式）。
    let m = prod
        .match_candidates(
            1,
            44,
            [Some(7), None, None, None, None, None, None],
            Candidates {
                static_ordinals: &[1, 3],
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        m,
        RuleMatch {
            rule_id: 5,
            choice_policy: 1,
            allowed_mask: 0b11,
            fallback_index: 1
        }
    );
}

#[test]
fn rule_profile_v2_positive_two_rules_ascending_and_trial() {
    let p = ProfileFields {
        generation: 2,
        rules: vec![
            RuleFields {
                rule_id: 5,
                domain: 1,
                action_kind: 1,
                target_id: u64::MAX,
                choice_policy: 1,
                predicates: vec![PredicateFields {
                    field_id: 1,
                    cmp: 3,
                    value: 7,
                }],
                values: vec![
                    ValueFields {
                        ordinal: 1,
                        rank: 1,
                    },
                    ValueFields {
                        ordinal: 3,
                        rank: 0,
                    },
                ],
            },
            RuleFields {
                rule_id: 9,
                domain: 1,
                action_kind: 1,
                target_id: 7,
                choice_policy: 2,
                predicates: vec![PredicateFields {
                    field_id: 1,
                    cmp: 3,
                    value: 7,
                }],
                values: vec![
                    ValueFields {
                        ordinal: 1,
                        rank: 0,
                    },
                    ValueFields {
                        ordinal: 3,
                        rank: 1,
                    },
                ],
            },
        ],
    };
    let golden = rule_profile_encode(&p);
    assert_eq!(rule_profile_decode(&golden), Ok(p.clone()));
    let prod = Profile::parse(&golden).expect("prod two rules");
    assert_eq!(prod.rule_count, 2);
    assert_eq!(prod.digest(), sha256(&golden));
    // trial 规则模板校验。
    assert_eq!(prod.validate_trial_template(9, 1, 7, &[1, 3, 1]), Ok(()));
    // 普通匹配跳过 trial 规则（choice_policy2）。
    let m = prod
        .match_candidates(
            1,
            7,
            [Some(7); 7],
            Candidates {
                static_ordinals: &[1, 3],
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(m.rule_id, 5);
}

#[test]
fn rule_profile_v2_negative_vectors() {
    let p = rule_profile_single();
    let g = rule_profile_encode(&p);
    let e = RULE_HDR; // 规则项起点
    let pred = e + RULE_ENTRY; // 谓词起点
    let val0 = pred + RULE_PRED; // 值0起点
    let mut negatives: Vec<(&str, Vec<u8>)> = vec![
        ("magic", mut_at(&g, 0, &0x4359_5256u32.to_le_bytes())),
        ("version", mut_at(&g, 4, &1u16.to_le_bytes())),
        ("header_len", mut_at(&g, 6, &31u16.to_le_bytes())),
        ("generation_0", mut_at(&g, 8, &0u64.to_le_bytes())),
        ("count_0", mut_at(&g, 16, &0u32.to_le_bytes())),
        ("total_len_mismatch", mut_at(&g, 20, &95u32.to_le_bytes())),
        ("reserved_24", mut_at(&g, 24, &1u64.to_le_bytes())),
        ("truncated", g[..95].to_vec()),
        ("domain_0", mut_at(&g, e + 4, &0u16.to_le_bytes())),
        ("domain_16", mut_at(&g, e + 4, &16u16.to_le_bytes())),
        ("kind_2", mut_at(&g, e + 6, &2u16.to_le_bytes())),
        ("policy_3", mut_at(&g, e + 16, &3u16.to_le_bytes())),
        ("preds_9", mut_at(&g, e + 18, &9u16.to_le_bytes())),
        ("values_0", mut_at(&g, e + 20, &0u16.to_le_bytes())),
        ("values_33", mut_at(&g, e + 20, &33u16.to_le_bytes())),
        ("flags_22", mut_at(&g, e + 22, &1u16.to_le_bytes())),
        (
            "entry_len_mismatch",
            mut_at(&g, e + 24, &63u32.to_le_bytes()),
        ),
        ("reserved_28", mut_at(&g, e + 28, &1u32.to_le_bytes())),
        ("pred_field_0", mut_at(&g, pred, &0u16.to_le_bytes())),
        ("pred_field_8", mut_at(&g, pred, &8u16.to_le_bytes())),
        ("pred_cmp_0", mut_at(&g, pred + 2, &0u8.to_le_bytes())),
        ("pred_cmp_4", mut_at(&g, pred + 2, &4u8.to_le_bytes())),
        ("pred_reserved", mut_at(&g, pred + 3, &[1u8])),
        ("ordinal_max", mut_at(&g, val0, &u16::MAX.to_le_bytes())),
        ("rank_ge_values", mut_at(&g, val0 + 2, &2u16.to_le_bytes())),
        (
            "rank_duplicate",
            mut_at(&g, val0 + RULE_VAL + 2, &1u16.to_le_bytes()),
        ), // 两值 rank 均1
        (
            "ordinal_duplicate",
            mut_at(&g, val0 + RULE_VAL, &1u16.to_le_bytes()),
        ), // 两值 ordinal 均1
        ("value_reserved", mut_at(&g, val0 + 4, &1u32.to_le_bytes())),
        ("trailing_byte", {
            let mut v = g.clone();
            v.push(0);
            v
        }),
    ];
    // policy1 敏感域。
    negatives.push((
        "policy1_sensitive_domain",
        mut_at(&g, e + 4, &6u16.to_le_bytes()),
    ));
    // 双规则 id 非升序。
    let p2 = ProfileFields {
        generation: 1,
        rules: vec![
            RuleFields {
                rule_id: 9,
                domain: 1,
                action_kind: 1,
                target_id: u64::MAX,
                choice_policy: 0,
                predicates: vec![],
                values: vec![ValueFields {
                    ordinal: 1,
                    rank: 0,
                }],
            },
            RuleFields {
                rule_id: 5,
                domain: 1,
                action_kind: 1,
                target_id: u64::MAX,
                choice_policy: 0,
                predicates: vec![],
                values: vec![ValueFields {
                    ordinal: 1,
                    rank: 0,
                }],
            },
        ],
    };
    negatives.push(("rule_id_not_ascending", rule_profile_encode(&p2)));
    for (label, bytes) in negatives {
        assert!(
            rule_profile_decode(&bytes).is_err(),
            "independent accepted {label}"
        );
        assert!(
            Profile::parse(&bytes).is_err(),
            "production accepted {label}"
        );
    }
}
