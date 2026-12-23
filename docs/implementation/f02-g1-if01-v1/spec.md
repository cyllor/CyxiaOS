# G1-IF-01 版本化实施候选规范 — `f02-g1-if01-v1`

> **状态：`CANDIDATE_IMPLEMENTATION_SPEC`（候选实施规范）**
>
> - **非独立复核**：`INDEPENDENT_REVIEW = NOT_RUN`。本文不是独立复核结果。
> - **非正式冻结**：`FORMAL_FREEZE = NOT_RUN`。本文不是冻结批准，也不修改
>   `docs/design/v0.30.3` 的所有者文本、manifest、`SHA256SUMS.txt` 或任何门状态。
> - 正式门效果：`gate_effect = none`。设计基线 `Proposed`；G0 `REVIEW_PENDING`；
>   **G1 `NOT_READY`**；G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`；正式 `MODEL_CHECK` `NOT_RUN`。
> - `G1-IF-01` 的八个 gap **全部保持 `OPEN`**。本文件、向量、oracle 与宿主测试
>   都不改变 `freeze_register.json` 的 `status`、`evidence` 或 `freeze_exit`。
> - 本文中的 `ALLOW` 只是**纯模型的资格交集判定**，不是派发许可、capability、
>   容量预留、owner 转移或正式门 `PASS`。

| 项目 | 值 |
| --- | --- |
| `spec_version` | `f02-g1-if01-v1` |
| `vectors_version` | `1`（[vectors.json](vectors.json)） |
| 独立 oracle | `cyxia-f02-g1-if01-vectors-oracle` version `1`（[tools/verify_f02_g1_if01_vectors.py](../../../tools/verify_f02_g1_if01_vectors.py)） |
| 宿主测试 | `tests/host/test_f02_g1_if01_vectors.py` |
| 向量原始基线 | `05691612`。复核时以工具读取的当前输入摘要为准。 |
| 适用范围 | F02 资格判定的补充向量。现行 L1 资格判定器及其编码契约保持独立。 |
| 设计对象 | `CyxiaOS-V0.30.3` / `consolidated-r1` / `Proposed` / G1-IF-01 `NOT_READY` |

读取顺序：本文件 §0–§1；实现语义 §2–§5；编码与容量 §6–§7；向量与 oracle
§8–§9；已有候选 API §10；未完成项 §11。`vectors.json` 的每一个期望值都由
`tools/verify_f02_g1_if01_vectors.py` 用 Python 标准库独立重算，不调用、
解析或编译 Rust。oracle 的退出码 0 只证明**这组候选材料内部一致**，不是
独立复核通过，不是正式 `PASS`，不关闭任何 gap。

---

## 0. 规范依据、范围与不变量

### 0.1 直接设计依据（读取的设计原文，不是本候选的批准）

| 来源 | 约束 |
| --- | --- |
| [01_总体架构设计.md L31](../../design/v0.30.3/01_总体架构设计.md#L31) | 统一 CPU 池，不设控制核/业务核；`A = online ∩ healthy ∩ admitted`，任务 `Eligible = A ∩ 亲和 ∩ ISA 能力 ∩ 分区`；CPU0 引导后与其他合格 CPU 同等。 |
| [01 L335](../../design/v0.30.3/01_总体架构设计.md#L335) | 配置生效绑定 `config_epoch` 与规范内容摘要；在线调整不能绕过冻结硬约束。 |
| [01 L339](../../design/v0.30.3/01_总体架构设计.md#L339) | `cpu_generation`、`topology_epoch`、`config_epoch` 等语义互不替代，不得因重启回绕；冻结前不假定旧封包已有空间。 |
| [02_架构决策与接口契约.md L56](../../design/v0.30.3/02_架构决策与接口契约.md#L56) | 平台能力与 CPU 资格接口交付版本化资格快照；派发前重验相应依赖；未知能力不承诺，空资格拒绝或明确挂起。 |
| [02 L91–L93](../../design/v0.30.3/02_架构决策与接口契约.md#L91-L93) | 接口对象须交付长度、对齐、字节序、规范散列、正反例、最大资源与溢出行为；无产物的候选能力保持未启用。 |
| [02 L264](../../design/v0.30.3/02_架构决策与接口契约.md#L264) | `topology_epoch` 属于拓扑与执行资格快照，不是配置提交或物理停止证明。 |
| [02 L440](../../design/v0.30.3/02_架构决策与接口契约.md#L440) | 不新增第二个最终派发者；RT Profile 的适用边界不是系统核数或永久角色。 |
| [F01 L229](../../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L229)、[F01 L233](../../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L233) | 探测不授予权限；变化分别由 `topology_epoch`、`config_epoch`、对象 generation 标识；`cpu_id` 不是授权。 |
| [F02 L70](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L70) | `A = online ∩ healthy ∩ admitted`；CPU ID 不透明、可稀疏；`Eligible(t) = A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t)`；CPU0 引导后按普通合格 CPU 调度。 |
| [F02 L675](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L675)、[F02 L752](../../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L752) | 未通过资格检查或处于 `suspect`/`offline`/`quarantined`/`draining` 的 CPU 不接新运行；合格 CPU0 可运行普通业务；迁移期间同线程不双核运行。 |
| [freeze_register.json L515 起](../../design/v0.30.3/contracts/g1/freeze_register.json#L515) | G1-IF-01 八 gap 的原文、`g1_status: NOT_READY`、`freeze_exit` 四项。 |
| [profile_candidate.json](../../design/v0.30.3/contracts/g1/profile_candidate.json) | 所有 14 项参数 `value: null` / `status: UNBOUND`；`deployment_profile_id: null`；`parameters_are_runtime_schema: false`。 |

### 0.2 本候选读取的模型代码（只描述现状，不是门状态）

- `crates/kernel-core/src/security/unified_cpu.rs`：纯模型
  `UnifiedCpuProfile::{new, authorize}`、`UnifiedCpuRecord`、`CpuEligibilityDenial`、
  `EligibleCpu`、`ObservationIdentity`。文件头明确标明这是 model-layer candidate，
  不认证 observation，`EligibleCpu` 不是派发 token；默认构建虽编译纯模型，
  行为调用方仍只在非默认 `unified-cpu-pool` feature 下，未切换默认路径。
- `crates/kernel-core/src/security/unified_cpu_observation.rs`：
  `ObservationEpochs`、`EligibilityObservation`、`ProtectedEligibilitySnapshot`、
  `ObservationGap`/`OBSERVATION_GAPS` 与保守的 `v0302` 投影。文件头列出当前
  树仍无法提供的权威 inventory、资格 observation、冻结 ISA 目录、epoch 与
  放置策略等 gap；本候选不声称它们已解决。
- 上述两个文件的 SHA-256 由 oracle 在运行时报告（只读取字节，不解析/执行），
  用于批准记录绑定；本候选不产生批准记录。

### 0.3 本版本确定的边界（候选）

1. **不新增** syscall、cap 位、权限位、已登记 wire 版本、ABI、后端或默认行为。
2. **不启用** 能力：纯模型 `ALLOW` 不喂给 `authorize_business_core`、本地
   scheduler、resident loop 或 `signed_business`；它们仍走原来的固定四 CPU 路径。
3. **不复用**旧 `CpuLayout`（dense 64-bit mask）或旧补丁生成资格：旧 mask
   没有逐 CPU 实例 generation、健康/准入/unknown 轴，不能制造 observation。
4. **不关闭** G1-IF-01 任一 gap；`vectors.json` 的绿色/退出码 0 不是门证据。
5. 代码宽度绑定：本版本采用当前候选实现的 `CpuId(u32)` / `PartitionId(u32)` /
   `generation: u64`。此前其他准备文档中的 8 字节 CPU ID 提法是另一个候选
   对象，不是本版本；正式冻结必须由 F01/F02 所有者统一宽度并升版，不能把
   两种宽度静默互转。

---

## 1. 八类 gap 的逐项对应（freeze_register 原文缩述）

以下八行的 `required_artifact` 来自 `docs/design/v0.30.3/contracts/g1/freeze_register.json`
的 `families[id=G1-IF-01].gaps`，`status` 全部仍为 `OPEN`。本表只说明本候选
为每项提供了什么材料和仍缺少什么，**不宣称 exit_condition 已满足**。

| # | gap kind（原键） | 原文要求（缩述） | 本文对应 | 候选材料 | gap 状态 |
| --- | --- | --- | --- | --- | --- |
| 1 | `semantic_fields` | CPU 实例 identity/generation 与 topology/config 分别定义；资格位未知态与派发前重验依赖明确 | §2、§3.4 | 字段/枚举/宽度/门序/重验点；`allow_cpu0_business`、`reject_stale_cpu_generation`、`reject_online_unknown` 等 | **OPEN** |
| 2 | `authority` | 只有本地平台管理入口与获准执行器可改变实际资格；CPU ID 不授予角色权限 | §3 | 唯一受保护 authority、禁止路径、重验矩阵；`allow_cpu0_business` 的 authority 注记、`reject_billing_generation_mix` | **OPEN** |
| 3 | `lifecycle_and_linearization` | online/suspect/draining/offline、计划下线与硬故障分别建模；无可靠停止不转移旧 owner | §4、§5 | 状态语义、合法转换、epoch 推进、线性化点；lifecycle 11 例、observation stale 例 | **OPEN** |
| 4 | `encoding_and_compatibility` | 资格快照、CPU ID 集合、版本与能力记录的宽度、端序、对齐、最大元素数待逐后端冻结 | §6 | `SnapshotV1` 头/记录/`CpuIdSetV1`/`CpuCapabilityV1`/`CpuRefV1` 布局、摘要与拒绝序；encoding 20 例 | **OPEN** |
| 5 | `finite_capacity` | 合格 CPU 集合、每核可用供给、IRQ/恢复保留、主体配额由实际 profile 给出有限值并校验派生式 | §7 | 模型上界、UNBOUND 规则、候选派生式；billing 容量界/保留界例；profile 仍全部 `null` | **OPEN** |
| 6 | `positive_negative_vectors` | 单核、CPU0 业务、稀疏 ID、空资格、代际耗尽、guest pause 的正负向量 | §8、vectors.json | 111 例（22 ALLOW / 89 REJECT），覆盖所列全部类别 | **OPEN** |
| 7 | `independent_oracle` | 调度轨迹独立判定 owner 唯一、资格有效、CPU 计费守恒；实体停止另证 | §9 | 独立重算、owner/migration 轨迹、billing 守恒、编码边界；**不证明**实体停止 | **OPEN** |
| 8 | `migration_and_retirement` | 迁核不改变服务/权威代际；能力降级保持旧义务，effective 与 desired 分开报告 | §5 | 迁移成功/中途失败 11 例、退休 3 例、effective/desired 分离规则 | **OPEN** |

共同 `exit_condition`（八项逐字相同）尚未满足：所有者给出精确、版本化且有散列
的规范和正反例；**独立复核与适用判定通过**；批准记录绑定该对象版本及依赖。
这些都由所有者/独立复核完成，本候选不代办、不伪签。

---

## 2. `semantic_fields` — 字段、宽度、unknown 与门序

本节术语与当前候选实现一致；类型为值语义，不规定内存中的 Rust 布局
（Rust 是源级模型，§6 的 wire 布局是另一个独立的候选对象）。

### 2.1 CPU 标识与实例代际

| 字段 | 候选宽度/值域 | 语义与禁止事项 |
| --- | --- | --- |
| `cpu` / `CpuId` | `u32`，`0..=4294967295` | 不透明定位标识。可稀疏、可不连续、可不从 0 开始。**CPU 0 是普通 locator**：合格时走同一交集，不具有控制核/业务核类别、角色权限或授权。`u32::MAX` 合法。不是数组下标、bitmap 位号，不能按最大 ID 分配隐式连续数组。 |
| `partition` / `PartitionId` | `u32` | 放置策略的分区定位符；可表示任意 u32，不授予权限、不构成控制核/业务核类别。 |
| `generation`（`UnifiedCpuRecord.generation`） | `u64`，**非零** | **CPU 实例代际**。同一 `cpu` locator 的每个新实例必须取严格更高的代际；不复用、不因重启清零、不回绕。`0` 非法（`ZeroCpuGeneration`）。`u64::MAX` 仍是合法最后实例，但不能发布后继（`GENERATION_EXHAUSTED`）。 |
| `UnifiedCpuProfile.generation`（`profile_generation`） | `u64`，**非零** | 这一份**已发布资格快照**的代际标识。请求必须携带观测到的值并精确相等，否则 `StaleProfileGeneration`。 |
| `topology_epoch` | `u64`，**非零** | **已发布的拓扑与资格视图**版本：CPU 实例加入/退休、qualified 状态变化、暴露 ISA/能力/分区可见性变化等发布后推进。不是 `config_epoch`、不是 `cpu_generation`、不是 `owner_epoch`/`authority_epoch`。 |
| `config_epoch` | `u64`，**非零** | **已发布配置**版本，搭配规范配置内容摘要 `config_digest`（§6）；不等于 APPLY 生效证明，不证明 admitted。 |
| `snapshot_seq` | `u64`，**非零** | 同一次发布流中资格快照的新鲜度序号；每个新快照严格递增。重验时必须与当前已发布值精确相等；不是授权 epoch，不授予任何权限。 |

规则（候选）：

1. `cpu_generation` 是**实例**生命周期；`topology_epoch` 是拓扑/资格视图；
   `config_epoch` 是配置发布版本；`profile_generation` 与 `snapshot_seq` 是
   快照身份/新鲜度。五者**不得互相替代**，也不得与 `boot_epoch`、
   `owner_epoch`、`authority_epoch` 混用。
2. 所有上述计数在用 checked 运算递增/派生；到 `u64::MAX` 后再需新值即拒绝
   发布/派发/准入，**不回绕**。重启不得把它们重置到旧值。
3. 只比较数值相等还不够：`topology_epoch`/`config_epoch` 还要匹配发布时的
   保护来源；`config_digest` 绑定配置规范内容（算法须由配置所有者在正式
   冻结时指定；占位不当作已绑定）。旧快照在这些值任意变化后都是 stale。
4. `generation`、epoch 的持久高水位与恢复属于 F01/F02 权威设计；本候选只
   规定表示和保守拒绝，不假定高水位来源已存在（`ObservationGap` 仍 OPEN）。

### 2.2 资格三轴：online / health / admission

| 轴 | 枚举（大小写严格） | 通过条件 | 失败拒绝原因 |
| --- | --- | --- | --- |
| `online` | `Online` / `Offline` / `Unknown` | 只有 `Online` | `Offline` / `OnlineUnknown` |
| `health` | `Healthy` / `Unhealthy` / `Draining` / `Suspect` / `Unknown` | 只有 `Healthy` | `Unhealthy` / `Draining` / `Suspect` / `HealthUnknown` |
| `admission` | `Admitted` / `NotAdmitted` / `Unknown` | 只有 `Admitted` | `NotAdmitted` / `AdmissionUnknown` |

语义：

- `A(r) = (online == Online) ∧ (health == Healthy) ∧ (admission == Admitted)`。
  `Unknown` 是独立的第三态，**不表示 false、零、允许或无限**；缺证据一律拒绝。
- `Draining`：不再接**新派发**；已有 owner/义务可完成和退休，不能借“drain 中”
  丢弃旧义务。`Suspect`：错失 liveness 等保护证据，可能仍在执行；**不是**
  物理停止证明，不能转移旧 owner。`Offline`：已知不在线。`Unhealthy`/`Unknown`
  同理不接新派发。
- `admission` 表示当前**生效**的部署/调度准入 observation；仅 `config_epoch`
  存在、配置 COMMITTED/发布，都不等于 admitted 为 TRUE。
- 这些字段是 **CPU 实例范围**的观测；不能由 `cpu_id`、bitmap 位、角色名或
  运行期 AI 建议推断。

### 2.3 任务相对谓词：affinity / ISA / partition

```text
Eligible(t) = A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t)
```

| 谓词 | 候选表示 | 通过 | 拒绝 |
| --- | --- | --- | --- |
| `affinity(t)` | `CpuAffinity::Any` 或 `Only(&[CpuId])` | `Any` 或无额外约束；或 `Only` 列表含目标 `cpu` | `Only` 空列表或列表不含目标 → `AffinityDenied` |
| `feature_compatible(t)` | `CpuIsaCapability::Known(IsaFeatures)` / `Unknown`；请求 `required_features: IsaFeatures` | capability 与 required 都是**完全已分类** bits，且 `required & ~provided == 0` | capability 未知 → `CapabilityUnknown`；capability 有未分类位 → `CapabilityUnclassified`；required 有未分类位 → `UnknownIsaRequirement`；缺 required 位 → `IsaIncompatible` |
| `partition_allowed(t)` | `PartitionAccess::Any` 或 `Only(&[PartitionId])` | `Any`；或 `Only` 含记录 `partition` | `Only` 空/不含 → `PartitionDenied` |

`IsaFeatures` 在本候选版本只分类低 5 位：
`BASE=1<<0`、`FP=1<<1`、`SIMD=1<<2`、`ATOMICS=1<<3`、`CRYPTO=1<<4`；
`KNOWN=(1<<5)-1=31`，高位为未分类。位分配是**模型候选**，不是冻结硬件目录
或 ABI；未知能力绝不解释为“支持全部”。`affinity` 与 `partition` 只能收窄
交集，不能把失败 A/ISA 的 CPU 变合格。`Only([])` 是显式空集，不是 `Any`。

### 2.4 门序（第一个失败原因，按此顺序；oracle 逐条重算）

**构造（模型）`UnifiedCpuProfile::new(version, generation, records)`：**

1. `version != 1` → `UnsupportedVersion`
2. `profile.generation == 0` → `ZeroProfileGeneration`
3. 逐记录按声明顺序：`record.generation == 0` → `ZeroCpuGeneration`；
   与任一更早记录 `cpu` 重复 → `DuplicateCpu`
4. 空 records 合法（不是错误）；模型模式下查询得到 `UnknownCpu`。

**构造（observation 适配器）`EligibilityObservation::new(profile_generation, epochs, records)`：**

1. `epochs.topology_epoch == 0` → `ZeroTopologyEpoch`
2. `epochs.config_epoch == 0` → `ZeroConfigEpoch`
3. `epochs.snapshot_seq == 0` → `ZeroSnapshotSeq`
4. 然后按上面的模型构造顺序（`version` → `profile_generation == 0` → 逐记录）。

**授权（observation 包装层先查当前 epoch）：**

1. current `topology_epoch` != captured → `StaleTopologyEpoch`
2. current `config_epoch` != captured → `StaleConfigEpoch`
3. current `snapshot_seq` != captured → `StaleSnapshotSeq`
4. 下面模型门；`UnknownCpu` 在空 records 时映射 `NoCandidate`，非空时映射
   `NotDeclared`；其余模型拒绝包装为 `Model(<reason>)`（本规范/oracle 用
   未包装的 reason token 作规范名）。

**授权（模型 `UnifiedCpuProfile::authorize`，按此顺序，先到先报）：**

1. request `profile_generation == 0` → `ZeroProfileGeneration`
2. request `profile_generation != profile.generation` → `StaleProfileGeneration`
3. request `cpu_generation == 0` → `ZeroCpuGeneration`
4. 无该 `cpu` 记录 → `UnknownCpu`
5. request `cpu_generation != record.generation` → `StaleCpuGeneration`
6. `online`：`Offline` → `Offline`；`Unknown` → `OnlineUnknown`
7. `health`：`Unhealthy` → `Unhealthy`；`Draining` → `Draining`；
   `Suspect` → `Suspect`；`Unknown` → `HealthUnknown`
8. `admission`：`NotAdmitted` → `NotAdmitted`；`Unknown` → `AdmissionUnknown`
9. ISA：`Known` 但有未分类位 → `CapabilityUnclassified`；`Unknown` →
   `CapabilityUnknown`；请求有未分类位 → `UnknownIsaRequirement`；
   required 不是 provided 子集 → `IsaIncompatible`
10. `affinity` 不许 → `AffinityDenied`
11. `partitions` 不许 → `PartitionDenied`
12. 否则模型 `ALLOW`

注意：构造期的 `ZeroCpuGeneration`/`DuplicateCpu`/`UnsupportedVersion` 等先于
任何请求门。`ZeroTopologyEpoch` 等 observation 构造错误又先于模型版本检查。
`ZeroCpuGeneration` 既可能是构造错误也可能是请求错误，调用方必须区分来源。

### 2.5 派发前重验点（语义依赖，非新 ABI）

任何使用资格的业务路径必须在以下点重新检查**当前**观察，而不缓存旧 ALLOW：

1. **受理/准入点**：新作业或新派发请求进入队列前；
2. **最终派发点**：即将把 CPU 交给该任务执行的权威点（不是受理点或排队点）；
3. **迁移目标提交点**：迁移 commit 前对目标 CPU 再查一次（§5）；
4. **暂停/恢复点**：guest pause 或等价挂起恢复后必须重取 observation 并重验；
5. **任何快照消费点**：每次消费都必须核 `profile_generation`、`cpu_generation`、
   `topology_epoch`、`config_epoch`、`snapshot_seq` 与当前值；任一变旧即拒绝，
   不得“修补”后沿用旧 `EligibleCpu`。

`profile generation` 与 `topology/config/snapshot` 是不同轴：仅相等的一个
不足以证明 observation 仍然一致。`EligibleCpu::observation_identity()` 为
`None` 的模型结果不能进入 observation-scoped 路由；带 identity 的结果也仅
说明当时那组值一致，不是 dispatch token。

---

## 3. `authority` — 唯一受保护 authority 与重验

### 3.1 唯一 authority

- **实际资格**（`online`、`health`、`admission`、`isa`/capability、`partition`、
  `generation`、`topology_epoch`、`config_epoch`、`snapshot_seq`）只能由
  **本地平台管理入口**（F01/F02 的受保护平台管理路径）在所有者的受保护
  序列化点改变；**获准执行器**只能执行该权威已决定并绑定的变更，不是第二个
  资格判定者。除这两个角色外，任务、guest、AI/控制面建议、wire 记录或
  驱动/媒体平面都**不得**改变实际资格。
- **CPU ID 不授予角色权限**。`cpu == 0` 不是控制核、root、管理者或被豁免；
  任意 `cpu` 都不是 capability。选 CPU、写 affinity 或重复 `cpu` 不会获得
  权限位、cap 或授权对象。
- `UnifiedCpuProfile` / `EligibilityObservation` 是不认证的**纯值**：
  构造它们不改变实际资格；`EligibleCpu` 不是 capability、不是预留、不是
  dispatch token。只有受保护适配器能从受保护状态组装 observation
  （`ProtectedEligibilitySnapshot::from_protected_adapter` 是 crate-internal，
  字段私有）；任务/wire/AI 不能凭空制造该快照。
- `A09-07` 的缺口仍开放：当前默认树没有受保护 live CPU inventory、没有
  权威逐 CPU 资格 observation 源、没有冻结 ISA 目录、没有 `topology_epoch`/
  `config_epoch`/`snapshot_seq` 的既有来源、没有受保护 partition/admission
  policy 源（见 `OBSERVATION_GAPS`）。在它们补齐前，本候选**不启用任何默认
  路径**；缺失权威证据 → `Unknown` → 拒绝，而不是制造资格。
- 本候选**不新增** syscall 号、调用号、cap 位、权限位或已登记 wire；不改变
  `authorize_business_core` 的旧检查，也不把旧 4-CPU `business_mask` 当新源。

### 3.2 谁可以写什么（候选授权表）

| 改变对象 | 本地平台管理入口 | 获准执行器 | 任务/guest/AI/wire |
| --- | --- | --- | --- |
| `online` / `health` / `admission` 的**实际** observation | 唯一发起者（受保护原子发布） | 只能按其决定执行，不得自行扩大 | 禁止 |
| `generation`（新实例） | 发布新实例时分配，严格递增 | 按决定执行 | 禁止 |
| `topology_epoch` / `config_epoch` / `snapshot_seq` | 受保护发布事务推进，一次变更一个线性化点 | 不得自行推进 | 禁止 |
| `isa` capability / `partition` | 受保护探测/配置发布绑定 | 不得根据 ID/mask 推断 | 禁止 |
| `affinity` / `partitions`（任务约束） | 调用方可提供更窄限制，不能扩大 authority 的合格集合 | 只能收窄 | 可提交但不得放宽已授权范围 |

没有受保护的发布/观测源时，不得把缺失字段默认成 `Online`、`Healthy`、
`Admitted`、`Known(ALL)` 或 `Any` 之外的含义；空集与未知一律拒绝/挂起。

### 3.3 重验依赖矩阵（派发前必须重验）

| 点 | 必须重验 | 任一不符时 |
| --- | --- | --- |
| 受理/准入 | `profile_generation`、`cpu_generation`、`topology/config/snapshot`、all gates | 不接新作业；返回具体拒绝，不缓存 |
| 最终派发 | 同受理点，且用**最终派发权威**的当前 observation；不是排队时的旧值 | 中止该次派发，重新判定；不得使用旧 `EligibleCpu` |
| 迁移 commit（§5） | 目标 CPU 的完整交集 + 当前 epochs；owner_epoch 严格递增；service/authority 代际不变 | 放弃迁移，旧 owner 与旧义务保留 |
| pause/恢复 | 重新取 observation；guest pause 不是停止证明；resource/资格重验 | 不恢复旧运行义务为“新运行”；保持原义务计账 |
| 退役 | 可靠停止证明 + 零未决义务 + 保留容量 | `NO_RELIABLE_STOP_PROOF` 或 `OLD_OBLIGATIONS_REMAIN` |

`EligibleCpu` 是“当时交集非空”的证据，**不是**跨点可复用的许可。任何缓存
的 ALLOW 在 epoch/generation 变化后都失效。

---

## 4. `lifecycle_and_linearization` — 状态机与线性化

### 4.1 生命周期状态与转换（候选，oracle 同步实现）

CPU 实例由 `(cpu, generation)` 标识；资格由 §2.2 三轴给出。**任何**会改变
online/health/admission/ISA/partition/generation/topology 可见视图的已发布
转换都必须推进 `topology_epoch`（以及新的 `snapshot_seq`）；否则
`EPOCH_NOT_ADVANCED`。以下为本候选的最小合法事件：

| 事件 | 前置（before） | 合法 after | 额外条件 |
| --- | --- | --- | --- |
| `BEGIN_DRAIN`（计划下线开始） | `online=Online, health=Healthy` | `online=Online, health=Draining`（其余同） | 必须 bump topology epoch；不得同时转移 owner；既有 owner 继续可完成 |
| `COMPLETE_DRAIN`（计划下线完成） | `health=Draining` | `online=Offline`（health 等保留） | 需要**可靠停止证明**（`reliable_stop`）；`guest_pause`/缺失 → `NO_RELIABLE_STOP_PROOF` |
| `HARD_FAULT`（硬故障） | `online=Online, health=Healthy` | `online=Online, health=Suspect` | 必须 bump；hard fault 不等于停止证明；带 owner transfer → `NO_RELIABLE_STOP_PROOF` |
| `RECOVER_SUSPECT`（保护恢复） | `health=Suspect` | `online=Online, health=Healthy` | 先校验目标状态；需 `reliable_stop`（否则 `NO_RELIABLE_STOP_PROOF`）；需 `revalidation_done`（否则 `REVALIDATION_REQUIRED`） |
| `RESUME_FROM_PAUSE`（guest 暂停恢复） | 任意合法状态 | `after == before`（实例未换） | `guest_pause` 本身不是停止证明；声称 transfer 而无 reliable stop → `NO_RELIABLE_STOP_PROOF`；未重验 → `REVALIDATION_REQUIRED` |

oracle 的确定性规则次序（规范定义；与实现一致）：
`to != from ∧ !bump → EPOCH_NOT_ADVANCED` →（事件对应的 from/to 合法性）
→ 需要的停止证明 → 需要的重验。非法 from/to 或不是该事件的目标三元组 →
`ILLEGAL_TRANSITION`。未列出的转换在本版本是非法/未定义，不得当作 ALLOW。
注意：Rust 纯模型只提供三轴枚举；`lifecycle` 模式是对 spec 候选状态机的
独立检查，**不是已实现的 Rust 状态机**，不得据此宣称 native lifecycle 完成。

### 4.2 计划下线与硬故障分开

- **计划下线（drain）**：先 `BEGIN_DRAIN`，不再给该 CPU 新派发，既有 owner
  义务保留并在原处完成/迁移；只有可靠停止后才 `COMPLETE_DRAIN → Offline`。
- **硬故障**：`HARD_FAULT → Suspect`；CPU 可能仍在执行，所以既不接新派发，
  也**不从它转移旧 owner**、不释放其既有义务。它可能永久停留在 Suspect/
  无资格；需要保护恢复路径（可靠停止证明 + 重验）才能回 Online/Healthy。
- `Unknown` 健康/在线、`guest_pause`、liveness 失联都不是停止证明。实体
  停止必须在系统外另行证明（§9）；本候选的状态只做保守推理。

### 4.3 线性化

1. 同一 authority 的受保护发布序列给出**唯一线性化顺序**：先原子发布新的
   qualification observation（三项 epoch 同时推进并绑定 config digest），
   再允许消费新快照；旧 tuple 的快照在发布点之后立即 stale。
2. 快照捕获必须原子地绑定 `profile_generation`、`topology_epoch`、
   `config_epoch`、`snapshot_seq` 与全部 records；不允许跨两个 epoch 拼字段。
3. **派发提交与资格变化竞争**：最终派发必须在线性化点按当前 tuple 重验；
   若检查后、提交前有资格变化/epoch 推进，则提交失败并按新 tuple 重判，
   不得提交一个基于旧 observation 的运行。没有“先 ALLOW 后补 epoch”的窗口。
4. **owner 转移**必须与同一 authority 的线性化点关联（§5）：转移前要有对
   旧 owner 的可靠停止证明；没有证明时旧 owner 仍是唯一 owner。
5. epoch/generation 耗尽（checked 递增到 `u64::MAX` 后仍需新值）时停止
   发布/派发/新实例，不复用旧值、不回绕；restart 不清零。
6. guest pause/resume：暂停不创造新实例，但恢复必须按当前 tuple 重验
   （`REVALIDATION_REQUIRED`），并把暂停视作无可靠停止证明；不得用暂停
   来绕过旧义务或迁移条件。

线性化的实体停止/发布证明来源、锁/原子指令、跨核可见性等（F01/F02 的
后端契约）在本候选未实现；`ownership`/`owner_epoch` 是模型字段，不是已
存在的 native 锁。缺少这些证据只允许 fail closed。

---

## 5. `migration_and_retirement` — 迁移顺序、失败与退休

### 5.1 合法迁移顺序（候选）

**不变量**：每个 service 在给定 `service_generation` 内任一线性化点至多一个
owner；`service_generation` 和 `authority_generation` 在迁核前后不变；
`owner_epoch` 严格递增；旧义务保留且继续计账。

候选顺序（每一步必须在上一步的线性化点后）：

1. **捕获**：从受保护当前 observation 捕获 source 的 `(cpu, cpu_generation)`、
   `owner_epoch`、`service_generation`、`authority_generation` 与
   `outstanding_obligations`；
2. **计划 drain**：对 source 发布 `BEGIN_DRAIN`，同点 bump `topology_epoch`
   （新 `snapshot_seq`）；source 不再接新派发，旧义务继续；
3. **停止证明**：取得针对**同一** `(cpu, cpu_generation)` 的可靠停止证明。
   证明 CPU/代际不同 → `STOP_PROOF_IDENTITY_MISMATCH`；`guest_pause` 或缺失
   → `NO_RELIABLE_STOP_PROOF`。此证明不是 oracle 能验证的物理事实（§9）；
4. **目标重验**：用当前 epochs 重新评估目标完整交集。目标任一拒因 →
   `TARGET_NOT_ELIGIBLE:<具体原因>`，**不提交**；不能拿早先缓存结果；
5. **提交**：只有一个受保护线性化点内：`owner_epoch` 严格 > 旧值；
   `service_generation`/`authority_generation` 与捕获一致；目标
   `(cpu, cpu_generation)` 即重验通过的那个。任一不符：
   `OWNER_EPOCH_NOT_MONOTONIC` / `SERVICE_GENERATION_CHANGED` /
   `AUTHORITY_GENERATION_CHANGED` / `COMMIT_NOT_ATTEMPTED`。成功后 owner 变
   为目标，义务随 service 保留（数量不因迁移归零）；
6. **退休**（可选，§5.3）：旧 CPU 的代际只能于可靠停止证明 + 零未决义务 +
   审计保留满足后退休；旧记录在高水位保留，不能被重用。

### 5.2 迁移中途失败（必须保留旧 owner 与义务）

任何一步被拒都不产生“半个 owner”：

- 返回 `REJECT`，`post.owner_cpu`、`post.owner_cpu_generation`、
  `post.owner_epoch` 与迁移前完全相同；
- `post.service_generation`、`post.authority_generation`、
  `post.outstanding_obligations` 也与迁移前相同（义务保留计账）；
- 不提交目标，旧 owner 仍是唯一 owner；不得把目标的部分状态/容量当已拥有；
- 重试必须从新 observation 重新开始并按当前 epoch 重验；失败本身不推进
  `owner_epoch`；在 source 未获可靠停止证明前不得转移所有者。

oracle 的 `migration` 模式按此顺序重算，失败返回具体 reason 与未变 post：
`NO_RELIABLE_STOP_PROOF` → `STOP_PROOF_IDENTITY_MISMATCH` →
`TARGET_NOT_ELIGIBLE:<reason>` → `COMMIT_NOT_ATTEMPTED` →
`SERVICE_GENERATION_CHANGED` → `AUTHORITY_GENERATION_CHANGED` →
`OWNER_EPOCH_NOT_MONOTONIC` → ALLOW。11 个 migration 向量中有 10 个是中途
失败，均断言旧 owner/代际/义务不变；`allow_migration_owner_transfer_to_eligible_target`
只证明候选轨迹重算。

### 5.3 能力降级、effective 与 desired、退休

- **effective ≠ desired**。`desired` 是调用方/控制面想要的配置或能力集合；
  `effective` 是当前受保护 observation 真正通过的资格交集/实际生效值。二者
  必须分开报告，禁止用 desired 覆盖 effective、禁止仅因 desired 改了就
  报告已升级/已迁移/已可用。可声明的最小报告字段（候选）：
  `service_generation`、`authority_generation`、`owner`、`owner_epoch`、
  `desired`、`effective`、`outstanding_obligations`、`status`
  （`ALLOW|REJECT:reason`）。本候选不定义新 wire。
- **能力降级保持旧义务**：目标在重验时因 ISA/partition/health 等不再合格 →
  拒绝迁移；source 的旧义务、旧计费与旧 owner 保留，不能以“降级了”为由
  丢弃、转嫁给 guest 或提前退休。降级只可收缩新派发资格，不解除既有义务。
- **退休**门槛顺序（oracle `retirement` 模式）：
  1. 无可靠停止证明（`guest_pause`/缺失）→ `NO_RELIABLE_STOP_PROOF`；
  2. 仍有 `outstanding_obligations > 0` → `OLD_OBLIGATIONS_REMAIN`；
  3. 两者满足 → ALLOW（`retired=true, outstanding_obligations=0`）。
- 旧 CPU 代际不得重用；退休不是删除审计/义务记录，保留受 profile 的
  `audit_segment_capacity` 约束（未绑定前保持 UNBOUND，见 §7）。
- 暂停/guest pause 不算迁移中的可靠停止证明（§4），也不得绕过上述退休
  条件。

---

## 6. `encoding_and_compatibility` — 候选快照 v1 布局（新对象，不是旧 ABI）

**重要**：下表是 `f02-g1-if01-v1` 的**候选 wire 对象**，不是现有封包、
不是已登记 syscall/ABI，也不改变任何默认调度行为。它独立于旧
`LEGACY-V0301-WIRE` 与 `CpuLayout`；旧对象没有新字段的假定空间，不能
隐式重解释或截断转换。

### 6.1 标量、端序、对齐、最大元素数

- 字节序：全部多字节整数为**小端**；无大端变体。符号数一律无符号。
  `bool` 不进入 wire，用显式 `u8` tag。
- 对齐：头为 8 字节对齐，记录 40 字节（8 的倍数）。每个字段位于其自然
  对齐偏移；解码不得依赖未对齐读取。整个对象长度 = `128 + 40 * record_count`。
- 宽度：`u8`/`u16`/`u32`/`u64` 如上表；摘要为 32 字节 SHA-256。
- **最大元素数：`MAX_CPU_RECORDS = 1024`**（模型常量/传输上界，**不是**
  DeploymentProfile 的 `eligible_cpu_count` 值）。`record_count > 1024` →
  `TooManyRecords`。最大对象 `SNAPSHOT_MAX_BYTES = 128 + 40*1024 = 41088`。
- 最大 locator：`u32::MAX = 4294967295`；最大 generation/epoch：
  `u64::MAX`。稀疏 locator 合法，但同一快照内 CPU 必须唯一。
- 不允许隐式补齐/尾随字节；长度必须与 `record_count` 精确一致。

### 6.2 快照 `F02G1If01SnapshotV1` 头（128 字节）

| 偏移 | 大小 | 字段 | 规则 |
| --- | --- | --- | --- |
| 0 | 8 | magic | ASCII `CXG1IF01`；不符 → `BadMagic` |
| 8 | 2 | wire_version | `u16 LE = 1`；不符 → `UnsupportedVersion` |
| 10 | 2 | flags | 必须 `0`；非零 → `NonZeroFlags` |
| 12 | 4 | reserved0 | 必须 `0`；非零 → `NonZeroReserved` |
| 16 | 8 | profile_generation | `u64 LE`，非零；否则 `ZeroProfileGeneration` |
| 24 | 8 | topology_epoch | `u64 LE`，非零；否则 `ZeroTopologyEpoch` |
| 32 | 8 | config_epoch | `u64 LE`，非零；否则 `ZeroConfigEpoch` |
| 40 | 8 | snapshot_seq | `u64 LE`，非零；否则 `ZeroSnapshotSeq` |
| 48 | 4 | record_count | `u32 LE`，`<= 1024`；超 → `TooManyRecords` |
| 52 | 4 | record_stride | 必须 `40`；否则 `BadRecordStride` |
| 56 | 8 | reserved1 | 必须 `0`；非零 → `NonZeroReserved` |
| 64 | 32 | config_digest | 非零 32 字节；规范配置内容摘要；全零 → `MissingConfigDigest` |
| 96 | 32 | snapshot_digest | `SHA-256(bytes[0..96] || 全部 record bytes)`；不符 → `BadDigest` |

`snapshot_digest` 的计算**不包含** digest 字段自身（即 96..128 置零/排除）；
它覆盖 magic、version、flags、reserved、四个代际、count、stride、
reserved1 与 config_digest 以及全部 record 原始字节。摘要验证先于任何
record 语义字段被信任。`config_digest` 的确切内容规范算法仍由配置事务
所有者冻结；本表只固定 32 字节载体并在 `config_epoch` 之外绑定内容身份，
不能把 `config_epoch` 数字当作内容一致性的全部证据。

### 6.3 记录 `F02G1If01CpuRecordV1`（40 字节 × count）

| 偏移 | 大小 | 字段 | 规则 |
| --- | --- | --- | --- |
| 0 | 4 | cpu_id | `u32 LE` 不透明 locator；0 合法且不特殊 |
| 4 | 4 | partition_id | `u32 LE`；不是角色/权限 |
| 8 | 8 | cpu_generation | `u64 LE`，非零；否则 `ZeroCpuGeneration` |
| 16 | 1 | online | `0=Unknown, 1=Online, 2=Offline`；其他 → `BadStateTag` |
| 17 | 1 | health | `0=Unknown, 1=Healthy, 2=Unhealthy, 3=Draining, 4=Suspect`；其他 → `BadStateTag` |
| 18 | 1 | admission | `0=Unknown, 1=Admitted, 2=NotAdmitted`；其他 → `BadStateTag` |
| 19 | 1 | isa_tag | `0=Unknown, 1=Known`；其他 → `BadIsaTag` |
| 20 | 4 | reserved0 | 必须 `0`；非零 → `NonZeroReserved` |
| 24 | 8 | isa_bits | `u64 LE`；`isa_tag=0` 时必须为 0，否则 `BadIsaTag`；`isa_tag=1` 时可为任意 bits（未分类位在编码层合法，资格层按 §2.3 拒绝） |
| 32 | 8 | reserved1 | 必须 `0`；非零 → `NonZeroReserved` |

规范顺序：record 必须按 `cpu_id` **严格递增、无重复**；否则分别
`NonCanonicalOrder`（下降）或 `DuplicateCpu`（相等）。解码器按当前
`wire_version=1` 的固定宽度解析，不做隐式对齐/扩展。

### 6.4 CPU ID 集合与相关记录（候选，未用于旧 ABI）

- **`CpuIdSetV1`**：`u32 LE count`（`<=1024`）+ `count` 个 `u32 LE cpu_id`；
  严格递增、无重复；4 字节对齐；最大 `4 + 4*1024 = 4100` 字节。`count=0`
  是合法**空集**（表示空 affinity/partition，拒绝），与“无约束 Any”不是
  同一语义，调用方必须用存在位/枚举区分二者。若需要精确实例亲和而非
  locator 级，正式冻结须引入 `CpuRefV1` 集合并升版；本候选 Rust affinity
  按 locator 比较，不能悄悄换成 generation。
- **`CpuRefV1`**：16 字节、8 字节对齐：`u32 cpu_id`、`u32 reserved=0`、
  `u64 cpu_generation != 0`。用于需要实例精确匹配的请求/证明身份。
- **`CpuCapabilityV1`**：16 字节、8 字节对齐：`u64 isa_bits`、`u8 known`
  （0/1）、7 字节 reserved=0。每个 CPU 最多一条（模型 `record_count ≤ 1024`）。
  `known=0` 时 `isa_bits` 必为 0；未分类位在能力记录中可表示，由资格层拒绝。
- 所有集合/记录都是候选新对象；没有旧 wire 字段空间假设，不增加 syscall、
  cap 位或权限含义；不在 legacy 高位图/bitmap 中取位。

### 6.5 解码校验顺序（oracle 逐条执行）

1. 总长 < 128 → `TruncatedHeader`；
2. magic → `BadMagic`；version → `UnsupportedVersion`；flags →
   `NonZeroFlags`；header reserved → `NonZeroReserved`；
3. `record_count > 1024` → `TooManyRecords`；`record_stride != 40` →
   `BadRecordStride`；
4. 总长 != `128 + 40*count` → `BadLength`；
5. `config_digest` 全零 → `MissingConfigDigest`；
6. `snapshot_digest` 与 `SHA-256(prefix[0..96] || records)` 不符 → `BadDigest`；
7. 头代际非零：`ZeroProfileGeneration` → `ZeroTopologyEpoch` →
   `ZeroConfigEpoch` → `ZeroSnapshotSeq`；
8. 逐记录：reserved 非零 → `NonZeroReserved`；online/health/admission tag
   非法 → `BadStateTag`；isa tag 非法/`Unknown` 但 bits 非零 → `BadIsaTag`；
   generation 0 → `ZeroCpuGeneration`；cpu 顺序下降 → `NonCanonicalOrder`；
   cpu 重复 → `DuplicateCpu`。

通过编码层**不等于资格 ALLOW**：未知 health/online/admission、未分类 ISA
bits 等在原语义层仍会被拒。编码只保证字节/结构合法、摘要一致、能无损
round-trip；`vectors.json` 的 encoding 20 例覆盖合法 round-trip 及上述
拒绝类别。

### 6.6 兼容性

- 仅接受 `wire_version == 1`；未知/更高版本直接拒绝，不尝试降级解析，
  不把 1 当作“默认”或隐式接受。`UNIFIED_CPU_PROFILE_VERSION = 1` 与
  wire_version 1 同版；由显式参数传递，调用方必须给出，不能省略猜默认。
- 旧 `CpuLayout`（dense 64-bit `business_mask`/`healthy_mask`/`generation`）、
  旧 `LEGACY-V0301-WIRE`、旧 `authorize_business_core` 的固定四 CPU 语义
  **未修改**；旧 `authorize_business_core` 对普通业务拒绝 CPU0 的现状不是
  根 01/F02 的长期规则，但本候选也不擅自改它。新模型编译不启用默认行为。
- 不允许把旧 bitmap 位扩展为 record，也不从 CPU ID 生成 health/admission/
  capability 事实；必须先有受保护 inventory/observation 源与冻结 ISA 目录
  （`OBSERVATION_GAPS` 仍 OPEN）。
- 任何宽度/版本/布局变化都须新版本号与新的独立复核，不修改本版本语义。

---

## 7. `finite_capacity` — 有限上界、Profile 派生式与 UNBOUND

### 7.1 模型/传输上界（不是部署值）

| 常量 | 值 | 性质 |
| --- | --- | --- |
| `MODEL_VERSION` / `SNAPSHOT_VERSION` | 1 | 候选版本 |
| `MAX_CPU_RECORDS` | 1024 | 编码最大元素数；也是 `eligible_cpu_count` 的模型上界 |
| `SNAPSHOT_MAX_BYTES` | 41088 | 128 + 40×1024 |
| `MAX_CPU_ID` | 4294967295 | `u32::MAX` locator 边界 |
| `MAX_GENERATION` | 18446744073709551615 | `u64::MAX`；不能后继 |
| `KNOWN_ISA_MASK` | 31 | 5 个候选分类位；不是通用硬件能力目录 |
| `CpuIdSetV1` 最大元素 | 1024 | 4100 字节 |

这些都是模型/传输常量，不能当部署预算、不能填 profile 参数、不能证明可
部署或一定可调度。当前 `profile_candidate.json` 的 14 项参数仍是
`value: null` + `status: UNBOUND`，`deployment_profile_id/sha256: null`；
`parameters_are_runtime_schema: false`、`finite_model_constants_are_deployment_values: false`。
`null` 不代表 0 或无限；启用任何能力前必须有有限、类型正确、带单位和来源
的部署值（profile 的 `necessary_constraints_not_sufficiency_proof` 原文）。

### 7.2 候选派生式（全部是“必要”校验，不是充分调度/可部署证明）

设 `R` 为一份已发布观察的 records，`A(r)` 为 §2.2 的合格三轴：

```text
E_A       = |{ r ∈ R : A(r) }|                       # 非任务相对合格池大小
E_t       = |{ r ∈ R : A(r) ∧ affinity_t(r.cpu)
                      ∧ isa_compatible_t(r.isa)
                      ∧ partition_allowed_t(r.partition) }|
E_t       ≤ E_A ≤ eligible_cpu_count ≤ MAX_CPU_RECORDS = 1024
```

- `eligible_cpu_count` 必须由**实际 profile** 给出有限值，并且 ≥ 当前快照的
  `E_A`、≤ 模型上界；`null` 时不得计算/宣称任何容量。`E_t` 是任务相对
  更小集合，空集/拒绝或明确挂起（§2）；不能把它与 pool 大小混淆。
- 预算属于**授权/资源域**（不是每核一份），跨实际执行 CPU 聚合：

```text
recovery_cpu_reserve_ns ≤ cpu_budget_total_ns
cpu_budget_total_ns ≤ eligible_cpu_count × accounting_period_ns   # 必要容量界
authorized_task_ns + recovery_cpu_reserve_ns ≤ cpu_budget_total_ns
charged_live_ns + charged_unknown_ns ≤ authorized_task_ns
```

- **不得**把 `cpu_budget_total_ns` 按核复制成“每核 900 milli/100 ms”之类的
  基础承诺。总预算是一个授权域一个窗口内跨合格 CPU 的聚合上限；IRQ/维护/
  恢复预算单独记账，不能从任务预算重复扣除或重复授予。周期/窗口/并行度
  由 `DeploymentProfile`/`Budget` 声明，本候选不设默认数。
- 各类**互斥计账户**独立检查（profile 原文）：
  `reserved + in_flight + queued ≤ capacity`，其中 capacity 分别是
  `admission_capacity`、`completion_capacity`、`recovery_record_capacity`、
  `advice_active_capacity`、`advice_stream_capacity`、
  `audit_segment_capacity`、`dma_descriptor_capacity` 等；单位是 records/
  streams/segments/descriptors，不混用。`recovery_cpu_reserve_ns` 单独保留，
  不能被普通任务借光。
- `irq_disabled_budget_ns`、`result_retention_ns`、`counter_bit_width` 也须
  逐对象绑定有限值；`counter_bit_width` 需逐计数器声明 checked 溢出策略，
  不能以一个宽度覆盖全部旧封包。实际内存另按冻结布局计量；§6 的
  `41088` 字节只是一份 snapshot 的静态上限，不是总内存预算。
- oracle 的 `billing` 模式以**合成**有限模型符号检查这些必要约束：
  `eligible_cpu_count`、`accounting_period_ns`、`cpu_budget_total_ns`、
  `recovery_cpu_reserve_ns`；它检查 `budget ≤ eligible×period`、
  `reserve ≤ budget`、`Σ charge + unknown ≤ budget`、charge 不重复、
  generation 不混合、unknown 计量必须保留。
- 向量里的 `4 CPUs / 10000 ns / 30000 ns / 5000 ns / 7000+8000+9000` 等是
  **合成模型数**，不是部署 profile 值、不是实际能力或时间承诺；不得据此
  填任何 `UNBOUND` 参数。`finite_capacity` gap 仍 OPEN。

---

## 8. `positive_negative_vectors` — `vectors.json` v1 清单与覆盖

`vectors.json`（`vectors_version=1`）当前包含 **111 例**：**22 positive
（期望 ALLOW）/ 89 negative（期望 REJECT + 具体 reason）**；远高于“至少
20”要求。按 mode：`model 42`、`observation 12`、`encoding 20`、
`lifecycle 11`、`migration 11`、`billing 9`、`generation 3`、`retirement 3`。
每例有唯一 `id`、`gap`、`kind`、`covers`、`note`、`expected`（含
`outcome`/具体 `reason`；迁移/退休/生命周期/计费/世代还断言 `post`）。
所有 8 个 gap kind 至少有一个 case。

覆盖清单（`covers` 是必须齐全的标签集合；host test 断言）：

| `covers` 标签 | 代表 case | 说明 |
| --- | --- | --- |
| `cpu0` | `allow_cpu0_business`, `allow_cpu0_business_in_four_cpu_pool` | CPU0 在所有门合格时是普通合格 CPU（同时标注不是权限）；`reject_cpu*` 不需要特判 |
| `one_cpu` / `two_cpu` / `four_cpu` | `allow_cpu0_business`, `allow_two_cpu_sparse_nonzero`, `allow_four_cpu_partitioned_pool` | 1/2/4 CPU 正例 |
| `sparse_cpu_id` / `max_cpu_id` | `allow_max_u32_sparse_cpu_id`, `allow_two_cpu_sparse_nonzero`, `reject_unknown_cpu` | 稀疏、最大 u32 locator；不按最大 ID 密排 |
| `empty_eligibility` | `reject_observation_empty_snapshot_no_candidate`, `reject_model_empty_profile_unknown_cpu`, `reject_affinity_empty_set`, `reject_partition_empty_set`, `reject_billing_empty_eligible_set` | 空快照 `NoCandidate`、空 profile `UnknownCpu`、空显式集合 `AffinityDenied`/`PartitionDenied`、空合格集拒计费 |
| `unknown_state` | `reject_online_unknown`, `reject_health_unknown`, `reject_admission_unknown`, `reject_offline`, `reject_unhealthy`, `reject_draining`, `reject_suspect`, `reject_capability_unknown` | 所有 unknown/offline/unhealthy/draining/suspect 轴 |
| `stale_epoch` | `reject_observation_stale_topology_epoch`, `...config_epoch`, `...snapshot_seq`, `...zero_topology_epoch_at_construction` 等 | observation 层三项 epoch stale 与零构造 |
| `stale_generation` | `reject_request_stale_profile_generation`, `reject_stale_cpu_generation`, `reject_gate_order_stale_cpu_generation_before_offline`, `reject_migration_target_stale_cpu_generation` 等 | profile/CPU generation stale；先于其他门 |
| `affinity` / `isa` / `partition` | `allow_affinity_only_target`, `reject_affinity_denied`, `allow_required_features_subset`, `reject_isa_incompatible`, `reject_unknown_isa_requirement`, `reject_capability_unclassified`, `allow_partition_only_target`, `reject_partition_denied` | 三者各自正反例与门序 |
| `duplicate_cpu` | `reject_duplicate_cpu`, `reject_duplicate_cpu_non_adjacent`, `reject_encoding_duplicate_cpu` | 构造重复拒绝 |
| `zero_generation` | `reject_zero_cpu_generation_record`, `reject_zero_profile_generation`, `reject_request_zero_cpu_generation`, `reject_generation_zero` | 0 generation 永远非法 |
| `generation_exhaustion` | `allow_generation_boundary_u64_max`, `allow_generation_advance_to_u64_max`, `reject_generation_exhausted_at_u64_max` | `u64::MAX` 合法最后值但不能后继 |
| `guest_pause` | `reject_lifecycle_drain_complete_guest_pause_rejected`, `reject_lifecycle_pause_resume_without_revalidation`, `reject_migration_mid_failure_no_reliable_stop_proof`, `reject_retirement_without_reliable_stop_proof` | pause 不是停止证明、恢复要重验 |
| `lifecycle` | 11 个 lifecycle case + observation stale/drain/suspect 例 | 计划下线/硬故障/恢复/暂停恢复 |
| `migration_mid_failure` | 10 个 migration 负例 + `reject_retirement_old_obligations_remain` | 目标降级/stale/未声明、无可靠停止、代际变化、owner_epoch 不单调等；post 断言旧 owner/义务不变 |
| `retirement` | 3 个 retirement case | 零义务+可靠停止才可退休，旧义务保留 |
| `billing_conservation` | 9 个 billing case | 跨 CPU 聚合守恒、容量界、恢复保留、重复 charge、generation 混合、unknown 保留 |
| `encoding` | 20 个 encoding case | round-trip、magic/version/flags/reserved/count/stride/length/config digest/snapshot digest/state tag/zero gen/duplicate/noncanonical |
| `authority` | `allow_cpu0_business`（note 明确“不是角色权限/无 capability”）、`reject_billing_generation_mix`（代际混账拒绝） | 权限由 §3 规范，oracle 不认证实际 authority |
| `finite_capacity` | `allow_billing_conservation_exact_bound`, `reject_billing_over_capacity_bound`, `reject_billing_recovery_reserve_exceeds_budget` | 必要条件界，不替代 profile 绑定 |

向量语义是 §2–§7 的独立重算；期望是“候选黄金向量”，不是正式批准记录。
`ALLOW` 全部是纯模型/候选值层面的允许；runtime authority、native dispatch、
真实容量和物理停止仍未验证（§11）。

---

## 9. `independent_oracle` — 判据、独立性、退出码与边界

### 9.1 独立性声明

- `tools/verify_f02_g1_if01_vectors.py` 是**独立重算**：只用 Python 3.10+
  标准库（`argparse/hashlib/json/struct/pathlib/sys`），从 `vectors.json`
  的值级规则重算期望；**不导入/解析/编译/执行任何 Rust**，不调用
  compiler、QEMU、Chromium、设备或 TestRegistry。源码中没有任何
  `subprocess`/`cargo` 调用。
- 它只读取字节做 SHA-256 报告（spec、vectors、oracle、两个设计输入与两个
  候选 Rust 源）；digest 是绑定证据，不是它重算语义的输入。它不读取 Rust
  的期望结果来“对答案”。
- 它**不认证** advice/authority，**不证明**物理停止、真实 CPU 拓扑、
  时序/锁/跨核可见性、native 调度器或部署容量；`reliable_stop` 在向量里
  只是符号前置条件，实体停止另证（§4、§5）。

### 9.2 oracle 的确定性判据

1. **结构**：读取并校验 `artifact_status == CANDIDATE_IMPLEMENTATION_SPEC`、
   `spec_version`、`vectors_version`、oracle id/version、8 个 `gap_kinds`、
   必需 `required_coverage`、`constants`（版本/最大元素等）。
2. **数量/覆盖**：cases ≥ 20，id 唯一；union(gap) 覆盖全部 8 类；union(covers)
   覆盖全部必需标签；positive ≥ 8 且 negative ≥ 8；kind 与 expected outcome
   一致；REJECT 的 reason 必须在固定词表（含 `TARGET_NOT_ELIGIBLE:<base>`）。
3. **逐例重算**：调用独立 `evaluate_case`，按 §2.4 门序、§4–§5 状态机、
   编码逐字节布局得到 `(outcome, reason, post)`；与 `expected` 全等才算
   match。任何不符退出码 3，并列出 `id / expected / actual`。
4. **资格**：每个 `model/observation` case 精确算第一失败 gate；
   `observation` 先算三项 epoch stale、NoCandidate/NotDeclared 映射；构造
   错误优先。`generation` 检查 u64::MAX 耗尽与 checked 递增。
5. **owner 唯一与迁移**：`migration` 重算：可靠停止证明（kind 与
   `(cpu, cpu_generation)` 身份）→ 目标 observation 当前 epoch 重验 →
   commit 的 attempted/代际不变/owner_epoch 严格递增。失败时 post 保持
   `owner_before`、generation 与 obligations；成功时唯一 owner 变为目标、
   owner_epoch 增加、service/authority 代际与义务数不变。`retirement`
   重算停止证明/旧义务顺序。实体停止不在 oracle 内。
6. **CPU 计费守恒**：`billing` 重算上述必要式（总 charge+unknown ≤ budget；
   budget ≤ eligible_count×period；reserve ≤ budget）、重复 charge、代际混合与
   unknown 保留；结果是全等比较。它**不是**测量，不证明真实供给/可调度性。
7. **编码**：独立 `encode_snapshot_v1`/`decode_snapshot_v1`（Python struct）
   验证 128+40n 布局、小端、对齐、count≤1024、长度精确、摘要 SHA-256、
   状态 tag、规范顺序；20 个 encoding 向量重算 ALLOW 或具体 decode 拒因。
8. **输出**：JSON 含 `ok`、`artifact_status`、`independent_review: NOT_RUN`、
   `formal_freeze: NOT_RUN`、`formal_verdict: NOT_RUN`、`gate_effect: none`、
   `g1_gate: NOT_READY`、计数、mode 计数、`mismatches` 与 7 个 live SHA-256
   digest 字段。**exit 0 不等于正式 PASS、独立复核通过或 gap 关闭。**
9. **穷尽性边界**：无法读取的 vector 文件 / JSON 错 / schema、覆盖或边界
   不满足 → `EXIT_INVALID=2`（stdout 说明 invalid_vectors）；任何重算不符 →
   `EXIT_MISMATCH=3`；全部一致 → `EXIT_OK=0`。异常只作为内部错误安全网，
   不伪装 PASS。CLI 支持 `--vectors PATH` 与 `--quiet`。

### 9.3 版本绑定与散列

oracle 正常输出 `digests`：
`spec_sha256`、`vectors_sha256`、`oracle_sha256`、`freeze_register_sha256`、
`profile_candidate_sha256`、`unified_cpu_rs_sha256`、
`unified_cpu_observation_rs_sha256`。任何正式批准记录必须绑定这些对象的
SHA-256、版本、范围和 backend/限制；本候选只报告、不批准、不声称这些
digest 已被所有者签核。digest 是当前字节值，重排版/后续编辑都会变；
不能复制旧报告的 digest 冒充当前对象。

---

## 10. 当前候选已公开的 Rust API（供集成/评审，不代表启用）

以下符号位于 `crates/kernel-core/src/security/unified_cpu.rs` 与
`unified_cpu_observation.rs`，是本轮已存在/已引用的候选 API；本任务不改
它们。语义以 §2–§5 为准，源码 line 号可随工作树其他并行改动变化。

- `pub const UNIFIED_CPU_PROFILE_VERSION: u16 = 1;`
- `CpuId::new(u32) / raw()->u32`，`PartitionId::new(u32) / raw()->u32`；
  `IsaFeatures::{NONE, BASE, FP, SIMD, ATOMICS, CRYPTO, KNOWN, from_bits, bits,
  union, contains, is_classified}`；`CpuIsaCapability::{Known, Unknown}`；
  `CpuOnlineState::{Online, Offline, Unknown}`；
  `CpuHealthState::{Healthy, Unhealthy, Draining, Suspect, Unknown}`；
  `CpuAdmissionState::{Admitted, NotAdmitted, Unknown}`。
- `UnifiedCpuRecord { cpu, generation, online, health, admission, isa, partition }`；
  `CpuProfileError::{UnsupportedVersion, ZeroProfileGeneration, ZeroCpuGeneration,
  DuplicateCpu}`。
- `UnifiedCpuProfile<'a>::new(version: u16, generation: u64, records: &[UnifiedCpuRecord])
  -> Result<Self, CpuProfileError>`；`.version()`、`.generation()`、`.records()`、
  `.record(CpuId)->Option<&UnifiedCpuRecord>`；
  `.authorize(CpuEligibilityRequest) -> Result<EligibleCpu, CpuEligibilityDenial>`。
  `CpuEligibilityRequest { cpu, profile_generation, cpu_generation,
  required_features, affinity, partitions }`；
  `CpuAffinity::{Any, Only(&[CpuId])}`；`PartitionAccess::{Any, Only(&[PartitionId])}`；
  `CpuEligibilityDenial` 的 19 个原因见 §2.4/§2.2（含 `UnknownCpu`,
  `StaleProfileGeneration`, `StaleCpuGeneration`, `AffinityDenied`,
  `PartitionDenied`, `CapabilityUnknown`, `UnknownIsaRequirement` 等）。
- `ObservationEpochs { topology_epoch: u64, config_epoch: u64, snapshot_seq: u64 }`；
  `EligibilityObservation<'a>::new(profile_generation, epochs, records)
  -> Result<Self, ObservationError>`，`.epochs()`、`.profile_generation()`、
  `.profile()`、`.records()`、`.is_empty()`、
  `.authorize(current: ObservationEpochs, request) -> Result<EligibleCpu, ObservationDenial>`；
  `ObservationError::{ZeroEpoch(field), Profile(CpuProfileError),
  LocatorOutOfRange(u64)}`；
  `ObservationDenial::{NoCandidate, NotDeclared, Stale(field), Model(denial)}`；
  `ObservationEpochField::{Topology, Config, SnapshotSequence}`。
- `EligibleCpu`: `.version()`、`.cpu()`、`.profile_generation()`、
  `.cpu_generation()`、`.observation_identity() -> Option<ObservationIdentity>`；
  `ObservationIdentity` getter：`profile_generation/topology_epoch/
  config_epoch/snapshot_seq`（私有字段，只有 crate 内 observation 适配器能绑）。
  `EligibleCpu` 不是 capability/dispatch token。
- `ProtectedEligibilitySnapshot<'a>`（字段私有）的
  `from_protected_adapter(...)` 为 crate-internal；公共只读
  `.epochs()/.profile_generation()/.is_empty()/.authorize(current, request)`。
  当前默认树没有它的受保护 producer（`OBSERVATION_GAPS` 6 项仍开放）。
- `OBSERVATION_GAPS`：`NoProtectedCpuInventory`、
  `NoAuthoritativeQualificationObservation`、`NoFrozenCapabilityCatalogue`、
  `NoCoherentObservationEpochs`、`NoPlacementPolicySource`、
  `ModelLacksA0901Predicates`。本候选不声称这 6 项已闭合。

API 是**源级模型候选**；没有新 syscall/cap/wire 号，没有 native 调度器
接线，没有 `authorize_business_core` 行为改动，没有默认启用。

---

## 11. 未完成 / 阻断 / 未运行（诚实清单）

1. **独立复核未运行**（`INDEPENDENT_REVIEW=NOT_RUN`）：没有第三方复核者
   的独立判定/适用判定，也没有批准记录。oracle 与 host test 都是本任务
   作者产出的候选工具，**不能自证独立**。
2. **正式冻结未发生**（`FORMAL_FREEZE=NOT_RUN`）：所有者 F01/F02 必须
   签发精确版、散列绑定、范围/后端/限制的批准记录；本文件不修改
   `freeze_register.json`，其 8 个 gap 仍 OPEN，G1 仍 `NOT_READY`。
3. **受保护 observation 来源缺失**（`OBSERVATION_GAPS` 6 项）：live CPU
   inventory、权威 qualification、冻结 ISA 目录、epoch 来源、placement
   policy、A09-01 保护谓词仍未实现；纯模型不能消费（也不能制造）它们。
4. **native 执行/派发/迁移状态机未实现**：§4 的 lifecycle 与 §5 的 migration
   是候选规范/oracle 重算，不是 Rust 生产状态机；默认 scheduler/loop/legacy
   `authorize_business_core` 未接入、未改行为。
5. **`finite_capacity` 的实际 profile 全 UNBOUND**：14 项参数仍 null，无
   deployment_profile_id/sha256；向量里的时间/CPU 数是合成模型数，不能当
   部署值。必要条件不证明可调度性、真实供给或内存可部署。
6. **实体停止另证缺失**：oracle 的 `reliable_stop` 只是符号；真实 CPU 停止/
   发布原子性/中断/锁/可见性证据未提供，缺失时保持默认安全（拒绝）。
7. **未运行项**：没有运行 cargo/build、QEMU、Chromium 或任何 native 测试
   （按任务约束）；只运行 `python3 -B` 的 oracle 与宿主 unittest。host test
   的退出码记录在最终报告中；没有声称 native/正式门通过。
8. **既有文件未改**：本任务只新增 `docs/implementation/f02-g1-if01-v1/`、
   `tools/verify_f02_g1_if01_vectors.py`、`tests/host/test_f02_g1_if01_vectors.py`；
   未改 `freeze_register.json`、`profile_candidate.json`、manifest、
   `SHA256SUMS.txt` 或任何 Rust 实现；未 commit。

---

## 12. `freeze_exit` 四项逐项核对（均**未**由本候选满足）

| freeze_exit 原文（缩述） | 本候选状态 |
| --- | --- |
| 八类缺口逐项有可复核证据及**独立复核结果** | 八类均有候选 spec/vector 对应，但独立复核不存在 → 未满足 |
| 相关协议与来源设计散列、profile、独立判定器版本和黄金向量绑定一致 | oracle 输出 live SHA-256 与版本，但正式批准/独立绑定未签发 → 未满足 |
| 所有适用原证明要求保留；缺失/失败明确阻断对应能力 | 本文保留旧义务/原证明、失败拒绝且不启用；仍缺受保护来源/native 证明 → 未满足 |
| 正式批准记录明确对象、范围、版本、后端和限制；不由本准备校验工具作出批准 | 本候选不产生批准；没有批准记录 → 未满足 |

因此：**G1-IF-01 `NOT_READY`、八个 gap `OPEN`、G1 `NOT_READY`、正式
`MODEL_CHECK` `NOT_RUN`** 保持。任何读者都必须把本文件、`vectors.json`、
oracle 与 host test 的通过仅视为候选实施/准备材料，而不是合同冻结或
运行门 PASS。
