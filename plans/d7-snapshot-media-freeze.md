# D7 快照介质字节级契约：六路并行实施计划

Finding（用户外部审核项）：D7 快照介质字节级契约未冻结——新增系统对象、快照请求、保护状态及恢复游标编码仍待完成。**验收：冻结八对象统一介质、独立镜像校验器、黄金镜像及迁移协议。** 用户指定六任务并行。

设计依据：F06 §9.8.1（策略A 8对象地图：4基线 BootEpoch/Receipts/Acl/Security + 4新增 Catalog/Slot/Request/Protection）、§9.9（端点 op 0x20..0x2B、FileReqKey 36B/SnapshotKey 40B/512B 请求记录×64、16主体水位——字段级待D7）、§9.10.2（恢复7阶段 IDLE→CLOSING→PREPARED→RESTORING→VERIFYING→PUBLISHED_CLOSED→OPEN；候选 224×8B=1792B 目标代际向量+分段游标入 SnapshotProtectionStore 载荷；4KiB 逐字段容量证明）、§9.8.4（GC 分段≤16 extent、持久游标、掉电重建）、§9.10（v2 迁移唯一路径：离线导出→512MiB 全零重建→导入连续性单调）、D7 强制阻断清单；F15:56（独立只读校验器检查黄金镜像+撕裂注入）、F15:109（八对象统一卷，旧四对象夹具不能替代）；SAD-00 G1（介质v1格式化黄金镜像与全部系统对象、快照恢复清单与游标）。

## 现状（已核对，避免重复建设）
- **8对象地图/几何/信封已冻结在案**：file_media_unified_v1.rs（inode 224–231、Catalog@4131(1)/Slot@4132(120)/Request@4252(16)/Protection@4268(1)、13+138=151、编译期断言、40B 信封四魔数、validate_unified_system_map）。
- **catalog/slot/request/protection 载荷候选编解码已存在**：catalog_candidate（24B头+8×96B条目）、request_store_v1（64×512B+16×128B水位+CRC+inspect/verify）、protection_candidate（D6 168B载荷/208B used，**仅3阶段、无恢复代际向量/游标**）、slot_candidate；snapshot_d7_wire.rs+TSV 向量已存在。
- **端点 payload 已存在**：snapshot_service_v4.rs（FileReqKey/SnapshotKey encode/decode、per-op decode_payload、live_view_epoch 前缀）。
- **迁移连续性门已存在**：D4 MigrationWitness+check_migration_continuity（9 反例测试）——**无 wire 编解码**。
- **GC**：snapshot_gc_gate（内存批游标）+recovery_v1/snapshot_gc（redo 冷维护/重放）——**持久分段游标 wire 编码缺口待核**。
- **独立镜像校验器/八对象黄金镜像：未见**（生产 validate_unified 存在；独立校验器与 populated 统一黄金镜像是 G1 产物缺口）。

## 治理边界
- 设计明示字段级字节**待 D7**：本轮交付**候选编码（显式 D7-pending 标注）+ 冻结产物（校验器/黄金镜像/迁移 wire）+ 证据**；**不宣布 D7/G1 冻结，不开放生产快照/统一可写挂载**（decode_object_envelope 全零强制与 mount 封闭保持不变）。
- 新模块落 security/（契约层，与既有 file/snapshot 契约模块同列），**只增不改**现有模块；mod.rs 由协调者收口。
- 掉电/撕裂/真实 FLUSH 运行证据仍属 G4（VO-L05-1..7）；不声明运行 PASS。

## 六路分解（写域不相交）

| 路 | 新文件 | 内容 |
|---|---|---|
| T1 | security/snapshot_recovery_manifest_v1.rs | 恢复清单+分段游标候选编码：7阶段状态机、224×8B 目标代际向量、SegmentCursor、绑定摘要（请求键/快照键/live_view_epoch/protection_generation/授权清单hash/计划摘要）、4KiB 逐字段容量证明（与既有208B载荷共存≤4096）、非根 gen=max+1 checked/根gen1 规则、阶段只前进+掉电按游标重建门 |
| T2 | security/snapshot_gc_cursor_v1.rs | GC 持久分段游标候选编码：DELETING 标记/批≤16 extent/释放前缀单调/并集摘要/掉电重建/同键幂等/提交前不释放/FREE 前槽不可复用；先读 snapshot_gc_gate/recovery_v1::snapshot_gc 复用公开类型，若已覆盖则报告并转向向量补全 |
| T3 | security/media_independent_validator_v1.rs | 独立只读整镜像校验器（F15:56）：独立重实现超级块对/位图=live\|history闭包/256 inode extent/目录UTF-8父链唯一引用/8对象地图+信封CRC/保留232–255空/零尾/redo区状态；**不调用生产校验器**；与生产 validate_unified 交叉核验测试 |
| T4 | tests/snapshot_golden_image.rs + tools/fixtures/v0301-unified-golden.sha256 | 确定性八对象统一黄金镜像（稀疏块表生成，populated catalog/slot/request/protection+基线4对象）、SHA-256 钉死 fixture、T3 独立校验器+生产校验器双 Ok、负向变异（CRC/地图/信封/位图）双拒 |
| T5 | security/snapshot_migration_wire_v1.rs | MigrationWitness 规范 wire 编解码（LE 固定布局+CRC）+ 完整反例矩阵（UUID/boot/security各代际/protection/live_view/online_age/16水位/snapshot_id_hi/槽代际/保留缩短/在用槽变空/live_tree 变更→Conflict；缺证据拒绝；roundtrip 恒等；与 check_migration_continuity 交叉） |
| T6 | tests/snapshot_d7_consistency.rs | D7 一致性集成：4新对象+端点payload+恢复清单+GC游标+迁移wire 注册入 SchemaManifest（公开API）+版本一致性门；8对象地图↔信封魔数↔codec常量绑定；黄金fixture hash↔T4再生确定性；D7诚实断言（生产mount封闭不变、无冻结声明） |

## 固定 API 契约（T4/T6 并行依据）

### T1 snapshot_recovery_manifest_v1
```rust
pub enum RecoveryPhase { Idle=0, Closing=1, Prepared=2, Restoring=3, Verifying=4, PublishedClosed=5, Open=6 }
pub const TARGET_GENERATIONS: usize = 224;
pub struct SegmentCursor { pub segment: u32, pub home_index: u32, pub committed_homes: u32, pub phase_digest: [u8;32] }
pub struct RecoveryManifest { pub fs_uuid: [u8;16], pub phase: RecoveryPhase, pub request_key_digest: [u8;32], pub snapshot_key_digest: [u8;32], pub live_view_epoch: u64, pub protection_generation: u64, pub authority_manifest_hash: [u8;32], pub target_generations: [u64;224], pub cursor: SegmentCursor, pub plan_digest: [u8;32] }
impl RecoveryManifest { pub fn encode(&self) -> Result<[u8; MANIFEST_BYTES], Error>; pub fn decode(bytes:&[u8]) -> Result<Self, Error>; pub fn validate(&self) -> Result<(), Error>; }
pub fn check_phase_advance(old: RecoveryPhase, new: RecoveryPhase) -> Result<(), Error>; // 只沿冻结顺序前进
pub fn check_target_generation(index: usize, current: u64, history: u64, target: u64) -> Result<(), Error>; // 非根 max+1 checked；根(index0)恒1
pub const MANIFEST_BYTES: usize = ...; // const assert ≤ 4096-208（与既有保护载荷共存）
```
### T2 snapshot_gc_cursor_v1
```rust
pub enum GcPhase { Marking=0, Deleting=1, Releasing=2, Free=3 }
pub struct GcCursor { pub slot: u16, pub slot_generation: u64, pub root_drop_commit_lsn: u64, pub batch_index: u32, pub released_prefix: u32, pub candidate_extents: u32, pub union_digest: [u8;32], pub phase: GcPhase }
encode/decode + validate（candidate_extents≤16、前缀单调、Free 前槽不可复用）+ check_advance(old,new)（掉电重建：同键同游标幂等、提交前不释放）
```
### T3 media_independent_validator_v1
```rust
pub struct ImageReport { pub blocks: u32, pub system_objects: u8, pub live_blocks: u32, pub history_blocks: u32 }
pub enum ValidationError { /* 有界枚举，逐类 */ }
pub fn validate_image(image: &[u8]) -> Result<ImageReport, ValidationError>; // 恰 512MiB；独立实现
```
### T5 snapshot_migration_wire_v1
```rust
pub const WITNESS_BYTES: usize = ...;
pub fn encode_witness(w: &MigrationWitness) -> Result<[u8; WITNESS_BYTES], Error>;
pub fn decode_witness(bytes: &[u8]) -> Result<MigrationWitness, Error>;
```
T4 黄金镜像 fixture 路径 `tools/fixtures/v0301-unified-golden.sha256`（ASCII hex+换行）；T6 针对上述 API 并行编写。

## 收口与验证
协调者：security/mod.rs 挂 4 新模块 → `cargo test -p cyxia-kernel-core`（全量，含 T4/T6）→ 候选套件 → 默认 aarch64 kernel check → rustfmt → 亲自复核容量证明/独立校验器独立性/迁移反例 → 更新计划 → 提交。

## 验证义务（不判 PASS）
- 掉电/撕裂注入（F15:56 每写入/FLUSH 边界）、真实设备 FLUSH 次序、真实 QEMU 创建→改写→历史读→恢复→开门：G4（VO-L05-1..7）。
- D7 字段级冻结本身是治理决定；本轮候选编码显式 D7-pending，生产封闭不变。
- 恢复投影选型（L05-002 同身份变体 vs §9.10.2 非根重建）属设计对齐项，T1 按设计字面候选实现并登记差异。

## 实施结果（2026-12-02，六路完成 + 协调者收口 + 全量验证）

**交付（89 项新测试全绿）：**
- T1 `snapshot_recovery_manifest_v1.rs`（903 行，20 单测）：2048B 候选布局逐偏移编译期断言、容量证明 208(D6)+2048+1840=4096、7 阶段冻结序（49 对全矩阵：6 前进+7 幂等，余拒）、224×8B 目标代际向量（根恒 1、非根 checked max+1）、游标 committed 前缀单调+变更须重绑摘要、CRC/保留区篡改拒绝。magic 0x4359524D Provisional。L05-002 投影差异登记不改生产。
- T2 `snapshot_gc_cursor_v1.rs`（767 行，16 单测）：先核后写确认全 crate 无既有持久游标编码；96B 候选布局、批≤16 extent、批内前缀单调+批进须前批全释放、(LSN,union_digest) 提交绑定全义务期不可变、Free 终态、同键幂等重建、提交前释放拒绝。
- T3 `media_independent_validator_v1.rs`（1582 行，16 单测）：13 类规则从设计字节表独立重实现（生产校验器非测试代码零调用）、自实现逐位 CRC32C（黄金向量 0xE3069283）、有效镜像与生产 validate_unified 双 Ok、12 类变异双拒、独立加严差异（零尾/redo/超级块对逐字节相同）诚实记录、历史根 CoW 闭包 history_blocks 计数。
- T4 `tests/snapshot_golden_image.rs`（1106 行，9 测试）+ `tools/fixtures/v0301-unified-golden.sha256`：确定性八对象 populated 黄金镜像（全走生产 codec：catalog 1 Active+1 Deleting+6 Free、slot 描述页+14 页镜像、request 五态 8 记录+16 水位、protection D6；稀疏块表 64 非零块）、T3+生产 validate_unified_resident 双 Ok、11 变异双拒、镜像==业务 inode 表字节、**SHA-256 钉死 7bc7ad24d9a53b9a9b6b04501919b2a3fa57ed5c96f1938b8f233b09539c577e**（Rust 权威构造）。
- T5 `snapshot_migration_wire_v1.rs`（840 行，17 单测）：2944B 规范布局（boot 40B/security 248B/16×128B 水位行逐字节复用生产编码器）、roundtrip 恒等、完整反例矩阵（32 水位回退+各代际/保留/UUID/live_tree 全 Conflict）、wire 前后连续性判决一致。外帧/槽单元 D7-pending。
- T6 `tests/snapshot_d7_consistency.rs`（1429 行，11 测试）：11 条目注册入 SchemaManifest（信封 Locked/载荷 Provisional 诚实区分）、版本门、8 对象地图/魔数/常量绑定（含私有常量行为绑定）、恢复/GC/迁移门集成、**D7 诚实断言（非零载荷重算 CRC 仍拒、open_writes 8 组合仅全证明合取、生产封闭不变）**。

**协调者修复：**
- T2 魔数归一仓库家族惯例（0x4347_5943→0x4359_4743 BE="CYGC"）；**布局真 bug**：CRC@88+4≠96 且尾 4 字节未校验 → CRC 移 92、保留区扩 72..92，断言自洽+消除未校验尾洞。
- T6 绑定的 GC 魔数同步对齐（4 处）。
- T4 hash fixture：Python 参考候选与 Rust 权威构造不符（agent 诚实预告）→ 以 Rust 运行值重钉、解除 #[ignore]；write_file  stripped 尾换行 → shell 补齐（T6 换行断言捕获）。

**全量验证：** 默认套件 **51 ok/0 FAILED**；候选套件 **51 ok/0 FAILED**；默认 aarch64 kernel check **exit 0**（9 既有警告）；kernel-core check **警告 0**；rustfmt 六文件干净。

**诚实缺口（登记不假称覆盖）：**
- 全部新字段级字节为 **D7-pending 候选**（设计只给几何）；magic 均 Provisional；D7 冻结本身是治理决定，**本轮不宣布 D7/G1 冻结**。
- 恢复清单落位保护对象保留区（raw[208..2256]）与 D6 全零尾检查的整合、GC 游标持久 home 指派、剩余 1840B 逐字段分配：D7 决定。
- L05-002 恢复投影选型（同身份变体 vs 非根 max+1）：设计对齐项。
- 生产快照/统一可写挂载保持封闭（decode_object_envelope 全零强制未变，T6 断言）。
- 掉电/撕裂注入、真实 FLUSH 次序、真实 QEMU 快照端到端：G4（VO-L05-1..7），不声明运行 PASS。

## 2026-12-02 整盘只读复核

驻留挂载器与独立校验器都能读取八对象已填充的固定黄金镜像。通用待定信封仍要求全零载荷。此次补齐独立校验器对请求与结果摘要、分区水位、保护标志、未初始化快照区及尾部填充的校验。回归重新封装篡改后的 CRC，并验证两条读取路径都拒绝该镜像。黄金镜像测试 12/12 通过，固定介质向量 61 项一致。主机读取不授予写权限，实体设备 FLUSH 与掉电验收仍待执行。[独立请求校验](../crates/kernel-core/src/security/media_independent_validator_v1/request_store.rs) · [黄金镜像回归](../crates/kernel-core/tests/snapshot_golden_image.rs) · [本机证据](../artifacts/v0301-runtime-rounds-20261202/d7-independent/summary.json)
