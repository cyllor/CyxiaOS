# 机器 Schema 与 ABI 冻结基础设施：六路并行实施计划

Finding（用户外部审核项）：机器 Schema 与 ABI 未完整冻结——接口字段、权限矩阵、参数注册表、规范散列不完整。**验收：完成全部 Schema、独立编解码器、正负向黄金向量及版本一致性检查。** 用户指定六任务并行。

设计依据：
- SAD-00 §1.3：版本名称以 SchemaManifest 为准（FeatureSchema v3/ActionSchema v2/RewardSchema v2/LearningConfig v2/RuleProfile v2/AdviceEnvelope v1/DecisionSchema v3/PlanHeader/PolicyEnvelope v2）；**清单绑定每项规范字节 SHA-256，语义或字节不兼容时独立升版**，不使用全局别名。
- SAD-00 G1 机器判定产物清单：逐项独立编码器/解码器、字节/CRC/hash、正负向向量、状态机模型及证据清单；缺任一项 G1=NOT_READY；必交 ParameterRegistry/ActionSchema/枚举表、CapabilityRightsSchema v3 类型/权限矩阵、ControlRPC v1 全 12 op 码表等。
- F13 安0.10：参数唯一所有权（SecurityProfile v3 只拥有其安全限额子集；其他常量唯一 owner+key；同值异义拆键；派生值登记公式+依赖）；**规范注册表 JSON：UTF-8 无 BOM、ASCII 键、对象键字典序、无空白、十进制整数，值=整数/有序整数数组/定长 ASCII 字符串或数组，禁浮点/重复键；单位/引用/测试 ID/派生关系必须登记**；G1 要求常量使用点 100% 映射，缺项/冲突/重复拥有即停构建；未穷尽参数留缺口台账，不假称 100%。
- F13 安0.12：V0.30.1 候选参数拥有者（ResourceSchema 后续版本 delegate_bits=2/refill 8/32/32/credit 1/4/4/idle_windows=2/shard_sample_attempts=2、AuditSchedule audit_turn_max=8 等）——候选投影，不得塞入 SecurityProfile v3 保留区或形成第二事实源。
- F11 §6.1：DecisionSchema v3 固定布局/枚举/零值规则，构建交付黄金字节向量；最低保持/冷却/成本门槛由唯一参数注册表与冻结预算持有。

## 现状（已核对）
- **25+ wire schema 生产编解码器已存在**（control_plane：advice_envelope_v1/advice_disposition_v1/decision_record_v3/plan_wire_v2/rule_profile_v2/trial_permit_v1/control_rpc_v1/apply_work_v1/apply_report_v1/security_finding/security_brain_config_v2；security：cap_record_v3/file_service_v4/file_auth_v3/file_media_*/file_index/recovery_proof_v2/boot_epoch_v1/audit_record 等），magic/version/len 常量齐全。
- **权限面已存在**：cap_record_v3.rs 类型×权限位掩码（L09 确认与冻结位表一致）、control_rpc_v1.rs Op::permits_role（12 op）、role_manifest allowed_caps。
- **SchemaManifest/ParameterRegistry/机器权限矩阵：全仓零实现**（crates+tools  grep 零命中）；基线 JSON 不在仓（baselines 仅 txt）。
- 黄金向量零散存在（verdict_v4_vectors.rs、recovery_proof_v2 独立向量、learning softfloat），无系统化逐 schema 独立编解码器+正负向向量。

## 治理边界
- S1–S3 落 `v0301_candidate/`（feature v0301-candidate，G1 待定选型层）；S4/S5 测试无门控（被检 codec 无条件存在）；S6 测试 feature 门控。**只增不改**：不编辑任何现有模块。
- **建成冻结基础设施 ≠ 宣布 G1 冻结**：设计仍 DRAFT/G1 NOT_READY；条目状态 Locked（设计字节已钉死）/Provisional（G1 待定，如 SecurityBrainModelManifest magic）/Candidate（安0.12 候选）必须诚实区分。
- **缺口台账诚实**：本轮独立向量覆盖控制面 8 + 安全核心 6 schema；其余 G1 清单（介质黄金镜像、OfflineConfig payload 子 Schema、状态机模型、127 ID 判定器等）登记为缺口，不假称全覆盖。
- 协调者收口 v0301_candidate/mod.rs 三声明；全量验证；不声明 G1 冻结或运行 PASS。

## 六路分解（写域不相交）

| 路 | 新文件（仅此一文件） | 内容 |
|---|---|---|
| S1 | v0301_candidate/schema_manifest.rs | SchemaManifest 注册表：条目{name,version,wire_len,magic,spec_digest,status}；同名同版异 digest 拒绝（必须独立升版）；规范字节 SHA-256（确定性字段布局描述子编码）；v0301_inventory() 绑定全部既有 schema 的生产常量（use 实际 MAGIC/LEN，漂移即编译失败）；Provisional 诚实标注 |
| S2 | v0301_candidate/parameter_registry.rs | 安0.10 机器参数注册表：owner/key/value(整数/数组/ASCII 串)/unit/references/test_ids/derivation/status；owner+key 唯一、重复拒绝；规范 JSON 编码器（UTF-8 无 BOM/ASCII 键/字典序/无空白/十进制/禁浮点重复键，有界缓冲）；registry_digest；v0301_key_params() 登记安0.10 重点项+安0.12 候选+代码常量绑定（const 断言相等）；缺口台账 |
| S3 | v0301_candidate/permission_matrix.rs | 机器权限矩阵：CapabilityRightsSchema v3 object_kind×rights 位表（安0.7）+ ControlRPC 12 op×role 授权表；check_against_*() 与 cap_record_v3 掩码/Op::permits_role 全组合交叉核验（漂移即 Err） |
| S4 | tests/v0301_schema_vectors_control.rs | 控制面 8 schema 独立编解码器（测试文件内按设计表独立实现，不复用生产代码）+ 正负向黄金字节向量：AdviceEnvelope v1 152B、AdviceDisposition v1 240B、DecisionRecord v3 256B、PlanHeader v2 64B+PolicyEnvelope v2 144B、TrialPermit v1 256B、ControlRPC v1 48B 头、ApplyWork v1 80B、RuleProfile v2 头+单规则项；独立 encode==生产 encode 逐字节、独立 decode(生产 bytes)==字段值、生产 decode 拒全部负向变异 |
| S5 | tests/v0301_schema_vectors_security.rs | 安全核心 6 schema 独立编解码器+正负向黄金向量：SecurityFinding v2 192B、FindingDisposition v2 128B、SecurityBrainConfig v2 128B（Manifest 192B Provisional 标注）、CapRecord v3 128B、SecurityAudit v2 128B、SnapshotReply v3 264B；同 S4 交叉核验模式 |
| S6 | tests/v0301_schema_consistency.rs（feature 门控） | 版本一致性集成：manifest 覆盖全部生产 magic 常量、同名同版异 digest 拒绝/升版放行；参数注册表 JSON 确定性+唯一性+代码常量相等（CLASS_LIMITS/预算/水位 8/32/32/1/4/4/audit_turn_max=8）；权限矩阵==生产全组合；跨 schema 绑定（DecisionRecord mode/source/disposition ↔ AdviceDisposition state/reason、Plan flags ↔ source）；缺口台账诚实断言（Provisional/Candidate 不被声称为 Frozen/Locked） |

## 固定 API 契约（S6 并行依据）

### S1 schema_manifest
```rust
pub enum SchemaStatus { Locked, Provisional } // Provisional=G1 待定字节（doc 注明原因）
pub struct SchemaEntry { pub name: &'static str, pub version: u16, pub wire_len: u16, /*0=变长*/ pub magic: u32, /*0=无*/ pub spec_digest: [u8;32], pub status: SchemaStatus }
pub struct SchemaManifest { /* 有界 */ }
impl SchemaManifest {
    pub fn new() -> Self;
    pub fn register(&mut self, e: SchemaEntry) -> Result<(), Error>; // name+version 唯一；同键异 digest→Conflict（须升版）；同键同 digest 幂等 Ok
    pub fn lookup(&self, name: &str, version: u16) -> Option<&SchemaEntry>;
    pub fn len(&self) -> usize;
    pub fn canonical_bytes(&self, out: &mut [u8]) -> Result<usize, Error>; // 按 name 字典序确定性编码
    pub fn manifest_digest(&self) -> [u8;32];
}
pub fn spec_digest(fields: &[FieldSpec]) -> [u8;32]; // FieldSpec{offset:u16,size:u16,kind:FieldKind,name:&str} 确定性编码 SHA-256
pub fn v0301_inventory() -> SchemaManifest; // 绑定生产常量
```
### S2 parameter_registry
```rust
pub enum ParamValue<'a> { Int(u64), IntArray(&'a [u64]), Str(&'a str), StrArray(&'a [&'a str]) }
pub enum ParamStatus { Locked, Candidate }
pub struct ParamEntry<'a> { pub owner: &'a str, pub key: &'a str, pub value: ParamValue<'a>, pub unit: &'a str, pub references: &'a str, pub test_ids: &'a str, pub derivation: Option<&'a str>, pub status: ParamStatus }
pub struct ParameterRegistry { /* 有界 */ }
impl ParameterRegistry {
    pub fn new() -> Self;
    pub fn register(&mut self, e: ParamEntry<'_>) -> Result<(), Error>; // owner+key 唯一，重复→Conflict；键 ASCII 校验
    pub fn lookup(&self, owner: &str, key: &str) -> Option<...>;
    pub fn canonical_json(&self, out: &mut [u8]) -> Result<usize, Error>; // 安0.10 规范
    pub fn registry_digest(&self) -> [u8;32];
    pub fn len(&self) -> usize;
}
pub fn v0301_key_params() -> ParameterRegistry; // 安0.10 重点+安0.12 候选+代码常量
```
### S3 permission_matrix
```rust
pub struct KindRights { pub kind: u16, pub allowed_mask: u64 }
pub fn capability_matrix() -> &'static [KindRights]; // 安0.7 位表
pub struct OpRole { pub op: u16, pub roles_mask: u32 } // bit(role-1), role1..15
pub fn control_rpc_matrix() -> &'static [OpRole]; // 12 op
pub fn check_capability_consistency() -> Result<(), Error>; // 对照 cap_record_v3 公开掩码
pub fn check_rpc_consistency() -> Result<(), Error>; // 全 op×role 对照 Op::permits_role
```
S4/S5/S6 按各自测试契约；S6 针对 S1–S3 上述 API 并行编写。

## 收口与验证
协调者：v0301_candidate/mod.rs 挂 parameter_registry/permission_matrix/schema_manifest → `cargo test -p cyxia-kernel-core --features v0301-candidate`（全量）→ 默认全量 → 默认 aarch64 kernel check → rustfmt → 亲自复核关键语义（尤其规范 JSON 规则与矩阵交叉核验）→ 更新计划 → 提交。

## 验证义务（不判 PASS）
- G1 冻结本身是治理决定：本轮交付机器基础设施+向量证据，**不宣布 G1 冻结**。
- 缺口台账所列未覆盖 G1 产物（介质黄金镜像、payload 子 Schema、状态机模型、127 ID 判定器、全参数 100% 使用点映射）仍开放。
- 运行验收（G4）与生产接入不变。

## 实施结果（2026-12-02，六路完成 + 协调者收口 + 全量验证）

**交付（六路全部落地，新增测试 103 项全绿）：**
- S1 `schema_manifest.rs`（1581 行，13 单测）：35 条目清单绑定生产常量（const 断言漂移即编译失败）；15 条字段级规范散列（F11 §6.1/§2.2.3/§13.1 字节表，14 张字段表无间隙无重叠精确平铺）+20 条结构描述子（字段级 G1 待定诚实登记）；同名同版异 digest 拒绝/升版放行/同 digest 幂等；canonical 流 (name,version) 字典序+域分隔；Provisional 仅 Manifest magic 一条。
- S2 `parameter_registry.rs`（2728 行，17 单测）：160 条目（141 Locked=安0.10 重点 135+代码绑定 6；19 Candidate=安0.12）；owner+key 唯一、同值异义拆键（4 个 8388608 独立键）；规范 JSON（owner→key→entry 全字典序、无结构空白/BOM/浮点/重复键、流式 Sink digest 无需大缓冲）；编译期设计==代码断言（CLASS_LIMITS/预算/控制池 18 行）；缺口台账诚实不假称 100%。
- S3 `permission_matrix.rs`（617 行，13 单测）：12 kind×rights 设计位表（独立拼写不复用生产常量）+12 op×role 矩阵；对生产交叉核验全 Ok（768 kind×bit 探针+180 op×role 全组合+kind8 组互斥+未知 kind 封闭）——**设计↔生产权限面零漂移**；负向控制证明漂移可检出。
- S4 `tests/v0301_schema_vectors_control.rs`（3420 行，30 测试）：控制面 8 schema 独立 encode/decode+正负向黄金向量（正向 20/负向 189），有纯编码器处逐字节交叉、其余 decode 侧（局限文件头诚实记录）；**无生产违例**。
- S5 `tests/v0301_schema_vectors_security.rs`（2043 行，18 测试）：安全核心 6 schema 同上（SecurityAudit 域分隔 SHA-256("CYX/AUDIT/v2"||bytes[0..96]) 精确验证+0..96 全字节篡改扫描、CapRecord 13 kind 矩阵、Manifest Provisional 向量显式标注）；audit 拆分 codec 经既有 #[path] 约定驱动真实生产代码；**无生产违例**。
- S6 `tests/v0301_schema_consistency.rs`（1421 行，12 测试）：清单↔生产常量绑定、版本一致性门、canonical 确定性、Provisional 诚实、注册表唯一性/ASCII/规范规则逐字节审计、代码常量绑定、权限矩阵独立重算、跨 schema 枚举绑定（DecisionRecord↔AdviceDisposition 因果对、Plan flags↔source/sidecar）、refill 水位行为、缺口台账诚实。

**协调者修复：**
- S2 实现真 bug：encode 在 owner 对象内漏发 key 名（违反安0.10 规范结构）→ 修复。
- S2 测试长数字串笔误（断言字面量≠注册值，hexdump 定位）→ 改程序化构造期望串。
- S6 扫描器「无空白」过严（连字符串值内空格也禁）→ 修正为仅禁结构空白（安0.10 规范紧凑 JSON 语义；派生公式内空格是合法数据，设计明确要求登记公式）。
- F11 遗留警告：OpsModeGate 补 config_digest()/last_fault() 只读访问器（审计可观测性，B2 报告留待协调者）→ kernel-core 警告 0。
- 两次向 S6 发 API 对齐注记（Error 变体分模块约定、S2 最终 lookup/entry 形状），S6 已适配。

**全量验证：** 候选套件 **49 ok/0 FAILED**；默认套件 **49 ok/0 FAILED**；默认 aarch64 kernel check **exit 0**（9 既有警告）；kernel-core check **警告 0**；rustfmt 七文件干净。

**诚实缺口（登记不假称覆盖）：**
- 20/35 清单条目仅结构描述子（字段级散列 G1 待定）；9 个私有/内联 magic 以带引用字面量转录（漂移由 S4/S5 向量兜底，非编译期绑定）。
- 模型侧 FeatureSchema v3/ActionSchema v2/RewardSchema v2/LearningConfig v2 属模型包路，未注册。
- 安0.12 候选为 Candidate 状态；G1 100% 使用点映射未完成（缺口台账首条声明）。
- 其余 G1 清单（介质黄金镜像、OfflineConfig payload 子 Schema、状态机模型、127 ID 判定器等）本轮未做。
- **建成冻结基础设施 ≠ 宣布 G1 冻结；不声明 G1 冻结或运行 PASS。**