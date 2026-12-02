# F11 双脑隔离与控制平面资源预算：机制实施计划

Finding（用户外部审核项）：双脑隔离与控制平面资源预算未验证——共享推理基础设施、安全分析接口、审计拥塞及独立裁决证据不足。不变量：固定 CPU0，控制面≤70ms/100ms；15 域同等 AI 接入；零 AI 越权；业务热路径不等待模型。

设计依据：F11 §2.3（控制面生存资源/背压顺序）、§5.3（预算表/过载顺序）、§5.4（统一 AI 基础设施与双分析域隔离）、§6.1（模式治理：离线配置+独立自检、监督者只收紧）、§13.1（SecurityBrainConfig v2 128B / SecurityBrainModelManifest v2 192B / FindingCustody）、§13.8（双脑独立验证负向边界）；F13 §13.12.1（单控制核拥塞与审计消费：64 槽=系统 16+16 组×3、每轮≤8 条、按剩余协调额度让出、公平轮转、不越确认水位、槽满拒新增授权、DENY 聚合不占槽、接管协议）；SAD-00 §4.1（61.5ms 必需+8.5ms 可选=70ms）；F15 A03/E14/V301-10。

审计落点：docs/architecture-review/v0301-code-conformance/gaps/L08-f11.md（L08-003 Config/Manifest 缺失、L08-004 运营模式登记缺失、验证义务 1–3）。

## 现状（已核对代码）
- `role_budget_v0199.rs Cpu0BudgetLedger`：6 类子账（CLASS_LIMITS=[30,8,7.5,8,8,8.5]ms）、LIMIT_NS=70ms、CPU0 专属、Operations 15 域位图各 1 槽≤2ms、Security≤4 条/窗≤2ms、Decision≤0.5ms/域、超限 ordinary_closed 封闭普通准入、Recovery 保留、连续计量。**已存在，不重建。**
- `security_finding.rs`：FindingMode{Disabled,Shadow,Assisted}、FindingCustody 16×512B、SecurityFinding v2 192B/FindingDisposition v2 128B 编解码。**已存在**；Config/Manifest v2 缺失，mode 由适配器临时传参（无受保护登记）。
- `fixed.rs review_with_rule_profile(..., assisted: bool)`：模式为调用者 bool，无状态机/登记/自检。
- kernel-core 无审计槽消费账本（consumer_generation/audit_seq 零命中）；生产侧 observations/audit_rpc.rs 仅 read/ack 传输。
- 无确定性过载背压仲裁对象（ledger 只做限额，不做跨类优先级丢弃顺序）。
- Manifest v2 magic：原始 F11 docx 确认 DRAFT 未钉死值（全部 magic 清单无 Manifest 专属值）→ 暂定 0x4359534D（CYSM 家族惯例），**显式标注 G1 待定，不声称冻结**。

## 治理边界
- 全部新增模块落 `crates/kernel-core/src/control_plane/`（纯有界、#![forbid(unsafe_code)] 继承、无分配），**只增不改**：不编辑任何现有模块，默认 D01 生产路径行为不变。
- mod.rs 声明由协调者统一收口（五模块落地后）。
- host 测试=机制证据；原生≤70ms 实测计量、J13 双脑负向运行证明、审计拥塞运行验收仍属 G4 验证义务，**不声明 G1 冻结或运行 PASS**。
- 内核侧生产接线（L08-001 496B/op10、L08-002 op3–8 native 后端、custody/mode 集成）待 ② CI-004 G4 agent 回报后另行推进，避免污染其在途构建证据。

## 六路并行分解（写域不相交）

| 路 | 新文件（仅此一文件） | 内容 |
|---|---|---|
| B1 | control_plane/security_brain_config_v2.rs | Config v2 128B + Manifest v2 192B 严格编解码 + 受保护登记（可信构建+独立管理角色、config_hash=SHA-256(config)、model_hash 一致、错误→DISABLED、模式只收紧/自检恢复、模型不可提升） |
| B2 | control_plane/ai_mode_v1.rs | 运营脑 OpsMode{AiDisabled=0,Shadow=1,Assisted=2} 受保护模式门：离线授权+独立自检确定、监督者故障只收紧、按冻结许可自检恢复、assisted() 派生（不在线扩权） |
| B3 | control_plane/dual_brain_v1.rs | §5.4/§13.8 双脑隔离事实登记：独立 epoch/端点/地址空间/模型散列/配置散列/工作区/栈（互不重叠、安全≤512KiB 运营≤384KiB）、跨脑写恒 Denied、单脑崩溃不损坏另一脑、公共代码故障双降级、确定性路径永不依赖任一脑、旧 epoch 拒绝 |
| B4 | control_plane/audit_congestion_v1.rs | F13 §13.12.1 审计拥塞账本：64 槽（预留 16+16 组×3）、新增授权先预留/槽满拒新增、关键证据不可覆盖、普通遥测可丢+DENY 聚合计数、每轮≤8 条公平轮转+按剩余协调额度让出、不越确认水位、ACK 才释放、监督者接管（验旧代际/关旧读 ACK/确认水位/保留未确认槽/记录接管时延）、占用/最长未确认年龄/拒绝率/消费 CPU 指标 |
| B5 | control_plane/backpressure_v1.rs | 确定性过载背压仲裁：读 Cpu0BudgetLedger 公开状态，按"恢复/控制器/关键审计→安全建议→运营建议→训练/可选"优先级丢弃；ordinary_closed 只留 Recovery；可选额度不得挤占未用恢复保留；业务热路径结构上不进入此仲裁（不等待模型） |
| T | crates/kernel-core/tests/f11_dual_brain_budget.rs | 跨模块合取集成测试（针对下方固定 API 并行编写）：满载背压顺序、15 域同等接入、双脑隔离负向、Config 错误→DISABLED+模式不可提升、审计槽满/水位/接管、模式门收紧/恢复、零 AI 越权合取 |

每路自带 ≥8 个 in-file 单测（项目惯例）。协调者收口：mod.rs 五声明 → `cargo test -p cyxia-kernel-core`（全量）→ `cargo check -p cyxia-kernel-core`（默认）→ rustfmt → 亲自复核关键语义。

## 固定 API 契约（并行依据）

通用：`use super::{Error, Identity};` Error 仅用现有变体 {Invalid,Busy,Stale,Expired,Denied,Exhausted,NotReady,Clock}。全部 checked 算术、有界数组、Copy 事实、无堆分配。sha2 crate 已在依赖（security_finding.rs 用 Sha256）。

### B1 security_brain_config_v2
```rust
pub const CONFIG_BYTES: usize = 128;
pub const MANIFEST_BYTES: usize = 192;
pub const CONFIG_MAGIC: u32 = 0x43595342;
pub const MANIFEST_MAGIC: u32 = 0x4359534D; // 暂定，G1 待定（doc 注释必须写明）
pub const CPU_BUDGET_NS: u64 = 8_000_000;
pub const SINGLE_NS: u64 = 2_000_000;
pub const DEADLINE_NS: u64 = 50_000_000;
pub const MAX_INPUT_BYTES: u32 = 4096;
pub const MAX_MODEL_BYTES: u32 = 32768;
pub const MAX_FINDINGS: u16 = 4;

pub struct SecurityBrainConfigV2 { pub boot_epoch: u64, pub security_epoch: u64,
    pub mode: FindingMode, pub security_rule_hash: [u8;32], pub model_hash: [u8;32] }
// decode(&[u8])->Result<Self,Error>：恰 128B；magic/version=2/len=128/cpu_id=0/
// max_findings=4/reserved=0；cpu_budget_ns/single_ns/deadline_ns/max_input_bytes/
// max_model_bytes 必须精确等于上述常量；mode∈0..2；epoch 非 0。
// encode(&self)->[u8;128]。
pub struct SecurityBrainModelManifestV2 { pub runtime_abi: u32, pub model_bytes: u32,
    pub model_hash: [u8;32], pub input_schema_hash: [u8;32], pub output_schema_hash: [u8;32],
    pub config_hash: [u8;32], pub vector_hash: [u8;32] }
// decode：恰 192B、magic/version=2/len=192、reserved16=0、0<model_bytes≤32768、
// 五个 hash 非全 0；encode。
pub struct ProtectedBrainRegistration { /* 私有字段 */ }
impl ProtectedBrainRegistration {
    pub fn register(config_wire: &[u8], manifest_wire: &[u8], trusted_build: bool,
        manager: Identity, supervisor: Identity) -> Result<Self, Error>;
    // 调用者身份非法→Err(Denied)。trusted_build=false 或任何字节/绑定校验失败→
    // Ok(登记体 mode=Disabled, degraded=true)（错误→DISABLED，fail-closed）。
    // 成功要求 manifest.config_hash==Sha256(config_wire) 且 manifest.model_hash==config.model_hash。
    pub fn mode(&self) -> FindingMode;
    pub fn degraded(&self) -> bool;
    pub fn config(&self) -> &SecurityBrainConfigV2;
    pub fn tighten(&mut self, supervisor: Identity, to: FindingMode) -> Result<(), Error>;
    // 仅监督者本人、仅向下（Assisted→Shadow→Disabled）；向上→Denied。
    pub fn restore(&mut self, supervisor: Identity,
        self_check: impl FnOnce() -> Result<(), Error>) -> Result<(), Error>;
    // 仅监督者、自检通过、至多恢复到登记时的冻结模式；degraded 登记不可恢复（G1 重新登记）。
}
```

### B2 ai_mode_v1
```rust
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum OpsMode { AiDisabled = 0, Shadow = 1, Assisted = 2 } // 判别值=DecisionRecord v3 mode
pub struct OfflineModeAuthorization { pub mode: OpsMode, pub config_digest: [u8;32],
    pub self_check_passed: bool }
pub struct OpsModeGate { /* frozen/current/config_digest/supervisor 私有 */ }
impl OpsModeGate {
    pub fn new(offline: OfflineModeAuthorization, supervisor: Identity) -> Result<Self, Error>;
    // supervisor 非法或 config_digest 全 0→Err；self_check_passed=false→current=AiDisabled
    //（frozen 保留离线许可值，供自检恢复）。
    pub fn mode(&self) -> OpsMode;
    pub fn assisted(&self) -> bool; // current==Assisted
    pub fn tighten(&mut self, supervisor: Identity, to: OpsMode,
        fault_digest: [u8;32]) -> Result<(), Error>;
    // 仅监督者、fault_digest 非 0、仅向下；向上/平级→Denied。
    pub fn restore(&mut self, supervisor: Identity,
        self_check: impl FnOnce() -> Result<(), Error>) -> Result<(), Error>;
    // 仅监督者、自检通过、至多 frozen；超过 frozen→Denied。无模型/训练器/消息入口。
}
```

### B3 dual_brain_v1
```rust
pub enum Brain { Operations, Security }
pub struct BrainFacts { pub epoch: u64, pub endpoint: u16, pub address_space: u16,
    pub model_hash: [u8;32], pub config_hash: [u8;32],
    pub workspace_base: u64, pub workspace_bytes: u64, pub stack_base: u64, pub stack_bytes: u64 }
pub const OPERATIONS_WORKSPACE_LIMIT: u64 = 384 * 1024;
pub const SECURITY_WORKSPACE_LIMIT: u64 = 512 * 1024;
pub struct DualBrainIsolation { /* 私有 */ }
impl DualBrainIsolation {
    pub fn register(ops: BrainFacts, sec: BrainFacts, supervisor: Identity) -> Result<Self, Error>;
    // 两脑 epoch 非 0 且互异；endpoint/address_space 互异；model_hash/config_hash 互异且非 0；
    // 四个区间（两工作区+两栈）两两不重叠（checked_add 溢出→Invalid）；
    // workspace_bytes>0 且分别≤限额；stack_bytes>0；supervisor 合法。
    pub fn facts(&self, brain: Brain) -> &BrainFacts;
    pub fn live(&self, brain: Brain) -> bool;
    pub fn cross_brain_write(&self, writer: Brain, addr: u64, len: u64) -> Result<(), Error>;
    // 写入范围落入另一脑工作区/栈→Denied；落入本脑工作区→Ok；其他→Denied。
    pub fn crash(&mut self, brain: Brain); // 该脑 live=false；另一脑事实与 live 不变
    pub fn common_code_fault(&mut self); // 双脑 live=false（共同故障降级）
    pub fn deterministic_unaffected(&self) -> bool; // 恒 true：裁决/发布/恢复不依赖任一脑
    pub fn stale_epoch(&self, brain: Brain, epoch: u64) -> bool; // !=当前事实 epoch→true
}
```

### B4 audit_congestion_v1
```rust
pub const AUDIT_SLOTS: usize = 64;
pub const RESERVED_SLOTS: usize = 16; // 系统/恢复/紧急撤销/隔离/真实完成保留路径
pub const GROUPS: usize = 16;
pub const SLOTS_PER_GROUP: usize = 3;
pub const MAX_PER_ROUND: usize = 8;
pub enum SlotKind { Reserved, Group { group: u16 } } // group∈0..15
pub enum ReserveOutcome { Slot(usize), DroppedTelemetry, Rejected }
pub struct AuditMetrics { pub occupied: usize, pub longest_unacked_ns: u64,
    pub deny_count: u64, pub dropped_telemetry: u64, pub rejected_new: u64,
    pub consumed_cpu_ns: u64, pub takeover_latency_ns: u64, pub ack_watermark: u64 }
pub struct AuditCongestionLedger { /* 私有有界字段 */ }
impl AuditCongestionLedger {
    pub fn new(consumer_generation: u64) -> Result<Self, Error>; // 非 0
    pub fn reserve(&mut self, kind: SlotKind, critical: bool, seq: u64,
        digest: [u8;32], now_ns: u64) -> Result<ReserveOutcome, Error>;
    // seq 必须>ack_watermark 且严格递增（同 seq 同摘要幂等返回原槽，异摘要 Denied）；
    // 组槽仅本组 3 槽、预留路径仅 16 预留槽；满：critical→Rejected（拒新增授权，绝不覆盖
    // 未确认/关键证据）；非 critical 普通遥测→DroppedTelemetry（聚合计数）。
    pub fn deny(&mut self); // DENY 聚合，不占槽，饱和 sticky 不回绕
    pub fn consume_round(&mut self, consumer_gen: u64, remaining_coordination_ns: u64,
        per_record_ns: u64, now_ns: u64,
        verify: impl FnMut(u64, &[u8;32]) -> Result<(), Error>) -> Result<usize, Error>;
    // 代际不符→Denied；至多 8 条、无需凑满；公平轮转（预留/各组按真实授权顺序）；
    // 剩余额度<per_record_ns 即让出；逐条 verify(seq,digest)；只读未确认槽，
    // 不越 ack_watermark、不提前清槽；消费 CPU 计入 consumed_cpu_ns。
    pub fn ack(&mut self, consumer_gen: u64, seq: u64, digest: [u8;32]) -> Result<(), Error>;
    // 仅同代实际已读完整槽、摘要匹配才释放；水位单调推进；未读/异摘要→Denied。
    pub fn takeover(&mut self, old_gen: u64, confirmed_watermark: u64, new_gen: u64,
        now_ns: u64) -> Result<(), Error>;
    // old_gen 必须=当前代际；confirmed_watermark 必须=当前水位；new_gen>old_gen；
    // 关闭旧读/ACK（代际切换），未确认槽保留，记录接管时延。
    pub fn metrics(&self) -> AuditMetrics;
}
```

### B5 backpressure_v1
```rust
use super::role_budget_v0199::{Class, Cpu0BudgetLedger, CLASS_LIMITS, LIMIT_NS};
pub enum DropReason { WindowClosed, OverloadPriority, ClassExhausted, RecoveryReserve, Invalid }
pub enum Decision { Admit, Drop(DropReason) }
pub struct BackpressureArbiter;
impl BackpressureArbiter {
    pub fn decide(ledger: &Cpu0BudgetLedger, class: Class, requested_ns: u64) -> Decision;
    // requested_ns==0→Drop(Invalid)。
    // ordinary_closed：仅 Recovery 可 Admit（其余 Drop(WindowClosed)）。
    // 类限额：spent[class]+requested>CLASS_LIMITS[class]→Drop(ClassExhausted)。
    // 总窗压：total_spent+requested>LIMIT_NS 时按优先级丢弃——Optional 先丢、
    // Operations 次之、Security 再次（Drop(OverloadPriority)）；Recovery/Decision/
    // Coordination 在自身类限额内永不因总窗压被丢（保留确定性控制/关键审计/恢复）。
    // Optional 额外：total_spent+requested 不得侵入未用恢复保留
    //（LIMIT_NS - (CLASS_LIMITS[Recovery]-spent[Recovery]) 上界）→Drop(RecoveryReserve)。
    // 业务热路径不进入本仲裁（仅治理 CPU0 控制类）；结构上无阻塞业务的 API。
}
```

### T tests/f11_dual_brain_budget.rs（无 feature 门控，control_plane 公开 API）
合取用例（≥12）：①满载窗背压顺序（Recovery/Decision 保留、Security 先于 Operations、Optional 先丢）；②15 域同等接入（每域恰 1 槽≤2ms，第 16 次同域拒、他域仍准入）；③双脑隔离负向（跨脑写 Denied、单脑崩溃另一脑事实不变、公共故障双降级但 deterministic_unaffected、旧 epoch 拒）；④Config 坏字节/坏绑定→DISABLED、模型无提升入口、监督者收紧/自检恢复；⑤审计槽满拒新增+关键不覆盖+DENY 聚合+遥测可丢；⑥消费≤8/轮+额度让出+水位不越+ACK 释放；⑦接管保留未确认槽+旧代际关闭；⑧模式门离线自检失败→DISABLED、收紧只向下、恢复≤冻结许可；⑨零 AI 越权合取（隔离+模式+Config 联合：任何模型侧输入都不能改变模式/授权/另一脑状态）；⑩可选额度不挤恢复保留；⑪70ms 总上限守恒（ledger+arbiter 联合）；⑫业务热路径不等待（仲裁只治理控制类，过载丢建议/训练不丢恢复/控制器）。

## 验证义务（运行依赖，不判 PASS）
- 原生≤70ms/100ms 实测计量（A03）、真实整数 MLP EL0 时延（§5.3）、J13 双脑满载/隔离负向运行证明、审计拥塞 V301-10/PERF-05 运行验收：G4-QEMU 待真实签名夹具。
- Manifest v2 magic 值 G1 钉死；Config/Manifest 受保护登记的生产供给（可信构建+独立管理角色真实端点）属生产接线。
- L08-001/002 生产 native 后端（496B/op10/op3–8）与 custody/mode 集成：② G4 agent 回报后另行推进。

## 不变量（每步后核验）
- 只增不改：现有模块零编辑；默认 kernel-core/kernel 构建行为不变。
- 候选/新模块 forbid(unsafe_code)、无分配、checked 算术。
- 零 AI 越权：模式/登记/隔离门均无模型侧提升入口；错误一律 fail-closed（DISABLED/Denied/Rejected）。
- 业务热路径不等待模型：背压只丢建议/训练/可选，恢复/控制器/关键审计保留。

## 实施结果（2026-12-02，六路完成 + 协调者收口 + 全量验证）

**落地并验证（全绿）：**
- B1 `security_brain_config_v2.rs`（779 行）：Config 128B/Manifest 192B 严格编解码+受保护登记（可信构建+独立管理/监督角色、config_hash=SHA-256 绑定、坏资产→DISABLED 降级且不可恢复、模式只收紧/自检恢复≤冻结）。12 单测。闭合 L08-003 库层缺口。Manifest magic 0x4359534D 暂定、G1 待定（doc 显式标注非冻结字节）。
- B2 `ai_mode_v1.rs`（492 行）：OpsMode 判别值=DecisionRecord v3 mode（编译期断言防漂移）、离线授权+自检失败→AiDisabled（冻结许可保留为恢复上限）、监督者只收紧（需非零故障证据）/自检恢复≤冻结、无模型/训练器/消息入口、assisted() 派生。13 单测。闭合 L08-004 库层缺口。
- B3 `dual_brain_v1.rs`（733 行）：独立 epoch/端点/地址空间/模型与配置散列、四区间两两不重叠（checked 溢出拒）、384/512KiB 限额、跨脑写恒拒（本脑工作区外一律 Denied）、单脑崩溃另一脑事实不变、公共代码故障双降级、deterministic_unaffected 结构性不变量、旧 epoch 识别。11 单测。
- B4 `audit_congestion_v1.rs`（1054 行）：64 槽分区（预留 16+16 组×3）、新增授权先预留/槽满拒新增（关键）与遥测聚合丢弃、DENY 粘性不占槽、≤8 条/轮公平轮转+协调额度让出、verify 失败停轮不计费、连续确认水位（乱序 ACK 允许）、ACK 才释放、接管验旧代际/水位+保留未确认槽+关旧代际、尺寸≤8KiB 编译期断言。18 单测。
- B5 `backpressure_v1.rs`（739 行）：纯谓词仲裁（不预留/不阻塞）、固定判定顺序、Recovery/Decision/Coordination 永不被策略丢弃、Optional 不挤未用恢复保留、无业务平面入口（热路径不等待的结构保证）、Admit=允许尝试（ledger 仍硬上限权威）。11 单测（含 3 真实 ledger 集成）。
- T `tests/f11_dual_brain_budget.rs`（1671 行）：13 项跨模块合取门——过载背压顺序、15 域同等接入（身份换代不 refill）、双脑隔离负向、公共故障降级、Config 错误→DISABLED、模式不可提升、运营门收紧/恢复、审计槽满/消费界限/水位/接管、零越权合取、恢复保留不被挤占、70ms 守恒、热路径不等待。

**协调者修复（均测试层/派生，公开方法零改动）：**
- B3：BrainFacts/DualBrainIsolation 补 Debug/PartialEq/Eq 派生（测试 assert_eq 需要）。
- B4：修正 3 处测试自身缺陷（释放槽数与期望不符、第二批 seq 乱序违反全局递增、ACK 摘要笔误）——实现语义均正确。
- B5：修正测试导入路径 super→super::super（mod tests 内 super 指向本模块）。

**全量验证：**
- 默认 kernel-core 全量套件：lib **816 passed**（含 65 项新单测），全部集成二进制 ok，无 FAILED。
- 候选 v0301-candidate 全量套件：**43 个 "test result: ok"**，无 FAILED（CI-004 套件无回归）。
- T 集成：**13/13 passed**。
- 默认 aarch64 kernel check **exit 0**（9 既有警告，无回归；新模块无条件编译进内核亦干净）。
- rustfmt 六文件全部干净。

**[A1] 契约/实现张力（T 发现、协调者确认、已文档化）：**
Σ CLASS_LIMITS = 30+8+7.5+8+8+8.5 = 70ms 恰等于 LIMIT_NS，且真实账本任何超限即 latch ordinary_closed ⇒ B5 步骤 4/5（OverloadPriority/RecoveryReserve）经公开 decide() 在「各类未超限的真实账本」上**不可达**；这两层为纵深防御（超限/合成态或未来类包络重平衡时生效），由 B5 私有纯策略单测以合成态驱动验证。T 集成测试据此断言*可达*行为（建议类 ClassExhausted、受保护类 Admit、恢复保留经账本硬包络证明），在机制层证明同一不变量。若需优先级顺序运行时可观测，须调整类包络或检查顺序（会破坏 Σ=70ms 恒等式）——登记为 G1 设计决策项，本轮不擅自改。

**剩余（生产接线 + 运行验收，非本轮）：**
- L08-001/002 生产 native 后端（496B/op10/op3–8）、FindingCustody/OpsModeGate/fixed.rs assisted() 接线、审计账本与生产 read/ack 传输集成：opt-in 内核侧工作，另行推进。
- Manifest magic G1 钉死；Config/Manifest 的可信构建+独立管理角色真实端点供给。
- 原生≤70ms 实测（A03）、J13 双脑负向运行证明、审计拥塞 V301-10/PERF-05 运行验收：G4 义务（stock QEMU PMU 阻塞见 CI-004 计划 G4 节）。
- **不声明 G1 冻结或运行 PASS。**