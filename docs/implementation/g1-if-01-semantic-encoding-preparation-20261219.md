# G1-IF-01 准备文档：semantic_fields 与 encoding_and_compatibility

> 2026-12-20 增订。伴随 JSON 当前版本为 0.1.1，基线 ddfc7a40，SHA-256 为 8e0a4b6884271f2a5e84b0ab21f4ae4bfc554401d298c0e7b87851f2f735ed92。仅更新设计来源和实现上界。C1 的 8 个存储槽限制本实现，64 仍为格式上限，部署数未绑定。下文的 0.1.0、散列和行号保留为 12 月 19 日的历史记录。

> 日期：2026-12-19。子任务：A09-01。工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-01-g1-schema-20261219`；分支：`work/a09-01-g1-schema-20261219`；起点：`fb6e0482db6916b4b799490afd7df9b0ede4b096`。
>
> **状态：PROPOSED / PREPARATION ONLY / NOT FROZEN。** 候选对象：`cyxia.v0303.g1-if-01.semantic-encoding` / `0.1.0`，见[伴随候选 JSON](g1-if-01-semantic-encoding-candidate-20261219.json)。该文件原始字节的 SHA-256 为 `47d35456e3122a1f195ef0d3468789e0bb9b69442415b55c14460c8032ec8660`（字节级散列；重排版也会改变该值）。
>
> 设计基线：V0.30.3 / `consolidated-r1` / `Proposed`；G0 `REVIEW_PENDING`，**G1 `NOT_READY`**，G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`，正式 `MODEL_CHECK` `NOT_RUN`。**G1-IF-01 八个 gap 全部 `OPEN`，本文件不改变该状态。**

本文件只准备 G1-IF-01 的 `semantic_fields` 与 `encoding_and_compatibility` 两类缺口：给出可审查的语义字段候选、三值/保守判定、派发前重验依赖、逐记录字节布局与有限上界，并逐项对应 `freeze_register.json` 的 exit_condition。

**非声明：** 本文件不是所有者签发的规范，不是冻结批准，不是独立复核结果；不修改 `docs/design/` 或 `contracts/g1/` 的正式文本、状态或 `evidence`，不改变默认调度语义，不引入 syscall、权限位、cap 位或已登记 wire。未运行 QEMU、实体板、全 workspace 或 Chromium。

<a id="scope"></a>
## 0. 范围与结论

| 项目 | 本文件 | 截至本文件的状态 |
| --- | --- | --- |
| `semantic_fields` | 提出 identity/generation、topology/config、资格字段、未知态、重验依赖的候选规范 | 仍 `OPEN`：仅准备候选，F01/F02 未签核 |
| `encoding_and_compatibility` | 提出资格快照、CPU ID 集合、能力记录的宽度、端序、对齐和有限上界 | 仍 `OPEN`：仅准备候选，未逐后端冻结 |
| 其余 6 个 G1-IF-01 gap | 不处理 | 仍各自的 `OPEN` |
| G1 门、manifest、freeze_register、01–04 正式文本 | 未改 | G1 `NOT_READY`；8/8 `OPEN` |
| 默认调度路径、候选分支代码 | 未改 | 未运行新实现 |

本文件不满足以下任何一句： “G1-IF-01 已冻结”“本接口已批准”“该格式属于当前 ABI”“测试通过”“G1 通过”。其中“正例/负例”仅是供所有者与独立复核者检查的**候选编码夹具**，不是正式黄金向量；正式的 `positive_negative_vectors` 与 `independent_oracle` 仍是其他 OPEN gap。

<a id="sources"></a>
## 1. 规范依据

以下行号均指向本基线（`fb6e0482`）的 `docs/design/v0.30.3`。引用是设计线索，不把其中任何一句话当成已完成的实现证据。

| 来源（条款） | 约束 |
| --- | --- |
| [01 §2 L31](../design/v0.30.3/01_总体架构设计.md#L31) | 可调度集合 `A = online ∩ healthy ∩ admitted`；任务 `Eligible = A ∩ affinity ∩ ISA能力 ∩ 分区`；CPU0 不是特殊角色。 |
| [01 §14.3 L339](../design/v0.30.3/01_总体架构设计.md#L339) | `cpu_generation`、`topology_epoch`、`config_epoch` 语义互不等价，不得因重启回绕；冻结前不假定旧封包有空间。 |
| [01 L335](../design/v0.30.3/01_总体架构设计.md#L335) | 所有配置生效均绑定 `config_epoch` 和规范内容摘要；在线调优不能绕过冻结硬约束。 |
| [01 §14.1 L333](../design/v0.30.3/01_总体架构设计.md#L333) | `HardwareCapabilities` / `ImplementationLimits` / `DeploymentProfile` 分别约束实际能力、可实现上界和部署值；缺值不解释为无上限。 |
| [01 §4 L836–L838](../design/v0.30.3/01_总体架构设计.md#L836-L838) | CPU 资格与 CPU 时间预算分开验证；CPU0 按普通合格 CPU 处理；缺失必填配置拒绝相应能力。 |
| [02 L56](../design/v0.30.3/02_架构决策与接口契约.md#L56) | 接口输出为版本化资格快照，派发前重验相应依赖；未知能力不承诺，空资格拒绝或明确挂起。 |
| [02 L68–L79](../design/v0.30.3/02_架构决策与接口契约.md#L68-L79) | 各 epoch 的不可替代关系；语义名不等于现有封包字段；checked 计数耗尽不得回绕。 |
| [02 L91–L93](../design/v0.30.3/02_架构决策与接口契约.md#L91-L93) | G1 对象必须交付长度、对齐、字节序、合法/非法向量、最大资源、溢出与失败语义。 |
| [02 L237–L239](../design/v0.30.3/02_架构决策与接口契约.md#L237-L239)、[L263–L271](../design/v0.30.3/02_架构决策与接口契约.md#L263-L271)、[L275](../design/v0.30.3/02_架构决策与接口契约.md#L275) | `HardwareCapabilities`/`ImplementationLimits`；`CpuRef`/`CpuSetRef` 支持稀疏 ID、热插拔代际与能力交集；新编码必须独立冻结。 |
| [F01 L53](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L53)、[L168](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L168)、[L178](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L178)、[L182](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L182)、[L229](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L229)、[L231](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L231)、[L233](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L233) | `boot_epoch` 持久启动代际；`CpuRef` 代际、稀疏 ID、能力/拓扑/配置版本分离；CPU0 仅引导编号；可选亲和不授权、不免除计账；探测不授予权限。 |
| [F01 L239](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L239)、[L243](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L243)、[L302](../design/v0.30.3/分册/F01_原生启动与平台HAL.md#L302) | Guest vCPU 与裸机 pCPU 的拓扑/容量解释不同；单核、稀疏 ID、热增减、旧代际、guest 暂停等验证要求；恢复上线重验时基与执行资格。 |
| [F02 L70](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L70)、[L694](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L694)、[L719](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L719)、[L752](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L752)、[L771](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L771)、[L777](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L777)、[L879](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L879)、[L914](../design/v0.30.3/分册/F02_CPU调度与进程管理.md#L914) | 资格公式；受理与最终派发点、迁移目标重验；suspect/draining/offline/quarantined 不接新派发；同一最终派发权威；共同受理门重验。 |
| [F12 L104](../design/v0.30.3/分册/F12_并发机制与分片资源账本.md#L104)、[L191](../design/v0.30.3/分册/F12_并发机制与分片资源账本.md#L191)、[L386](../design/v0.30.3/分册/F12_并发机制与分片资源账本.md#L386) | CPU 资格来源与 `topology_epoch`；新内部语义使用 `config_epoch`/`topology_epoch`/`owner_epoch`；执行区间须绑定 CPU 身份与代际。 |
| [F15 L315](../design/v0.30.3/分册/F15_验证验收与工程交付.md#L315)、[L325](../design/v0.30.3/分册/F15_验证验收与工程交付.md#L325)、[L329](../design/v0.30.3/分册/F15_验证验收与工程交付.md#L329) | G1-IF-01 的范围；每族八维核对与“精确版本规范、散列、正反例、独立判定、批准记录”的冻结要求。 |
| [03 L552](../design/v0.30.3/03_需求与验收追溯矩阵.md#L552)、[L558](../design/v0.30.3/03_需求与验收追溯矩阵.md#L558)、[L563](../design/v0.30.3/03_需求与验收追溯矩阵.md#L563)、[L762](../design/v0.30.3/03_需求与验收追溯矩阵.md#L762)、[L772](../design/v0.30.3/03_需求与验收追溯矩阵.md#L772)、[L822–L823](../design/v0.30.3/03_需求与验收追溯矩阵.md#L822-L823) | REQ-303-01/07/12；V302-UT01/UT03；A01/A02 的断言：实际资格、CPU0 普通业务、不合格 CPU 不受理新派发。全部为 `NOT_RUN`。 |
| [freeze_register.json L515–L617](../design/v0.30.3/contracts/g1/freeze_register.json#L515-L617) | G1-IF-01 元数据、8 个 OPEN gap、`contract_dependencies: []` 与 `freeze_exit`。两项目标 gap 分别位于 [L548–L554](../design/v0.30.3/contracts/g1/freeze_register.json#L548-L554) 和 [L569–L575](../design/v0.30.3/contracts/g1/freeze_register.json#L569-L575)。 |
| [manifest.json](../design/v0.30.3/manifest.json) | `V0.30.3` / `consolidated-r1` / `Proposed` 与正式门状态；源文件散列见附录 B。 |

设计之外，[`crates/kernel-core/src/v0302/topology.rs`](../../crates/kernel-core/src/v0302/topology.rs) 的宿主模型（`CpuRef {id: u64, generation: NonZeroU64}`、`Qualification`、`code_ack`、亲和/分区 `Requirements`）只作**既有非规范参照**：本候选沿用其“opaque CPU ID + 非零代际、按 CpuRef 精确匹配”的方向，但它缺少本候选要求的显式三值与 `healthy`/`admitted` 字段，不能据此称 G1 已满足，也不是本文件的批准依据。

<a id="semantics"></a>
## 2. semantic_fields 候选

本节逐项对应 `semantic_fields.required_artifact`：**CPU 实例 identity/generation 与 topology/config 分别定义；资格位的未知态和派发前重验依赖明确**。所有字段均为 Proposed；需要 F01/F02 签核的具体项目见 §7。

<a id="identity"></a>
### 2.1 CPU 标识、实例与代际

| 语义名 | 候选定义 | 明确禁止 |
| --- | --- | --- |
| `cpu_id` | 8 字节 `u64` 小端不透明平台标识。所有 `u64` 值可表示，包括 0 与稀疏值。 | 不是数组下标、位图位号、控制/业务核类别、角色、能力或授权；不能按“最大 ID”分配隐式连续数组。`cpu_id=0` 无特殊地位。 |
| CPU 实例 | 使平台完成一次实例发布并取得新 `cpu_generation` 的那个 CPU 位置实例；与 ABI 可用哪些能力共同由 `HardwareCapabilities` 表示。 | 不把“同一个 `cpu_id`”当成同一个可执行实例；CPU 编号不授予角色或权限。 |
| `cpu_generation` | 8 字节 `u64` 小端、**非零**。对同一 `cpu_id` 的每个新实例严格递增；不复用；不因重启清零；溢出（已到 `u64::MAX` 仍需下一值）时拒绝发布新实例。 | 不用于替代 `boot_epoch`/`topology_epoch`/`config_epoch`/`owner_epoch`/`authority_epoch`；不单独证明物理停止；不给任何角色或授权。 |
| `CpuRefV1` | `{cpu_id: u64, cpu_generation: u64}`，16 字节、8 字节对齐。两字段都必须精确相等才匹配。 | 同一 `cpu_id` 但 generation 不同不算同一 CPU；旧引用不得被重新解释为新实例或“同核”的资格。 |

候选规则：

1. `cpu_generation == 0` 是非法实例引用；解码时拒绝该 `CpuRefV1`/集合元素。`u64::MAX` 本身可表示最后一个实例，但不能回绕到 0 或 1 再发布新实例。
2. 新实例（重新上线、替换、恢复为新实例等）必须取得更高代际；旧代际不得重新使用。**哪些生命周期事件构成“新实例”**属于 `lifecycle_and_linearization` gap，本文件不借“重验”名义替 F01/F02 决定状态机；本文件只规定表示与“永不复用”的语义。
3. `topology_epoch` 或 `config_epoch` 推进不会让旧 `CpuRef` 变成新实例；`CpuRef` 匹配仍须两字段精确相等。
4. 代际高水位的保护存储、恢复和锁/线性化归 F01/F02 的权威与生命周期设计；若高水位未知或已耗尽，按保守拒绝，不重置、不回绕。
5. CPU 位置不参与授权。F02 L70、F01 L233 的“CPU0 完成后按普通合格 CPU 处理”适用于本候选的所有 `cpu_id` 值。

<a id="epochs"></a>
### 2.2 topology_epoch 与 config_epoch 分别定义

| 字段（候选语义） | 表示什么 | 候选推进/比较规则 | 不能替代什么 |
| --- | --- | --- | --- |
| `boot_epoch`（F01 既有语义，快照绑定用） | 本次启动的持久启动代际 | 快照头保存非零值；重验时与当前 boot 精确相等，否则旧快照不得跨启动复用。 | 不是授权、owner 代际或 CPU 停止证明。 |
| `topology_epoch` | **已发布的拓扑与平台资格视图**的版本（包括本候选的资格快照） | 在 CPU 实例加入/退休、online/healthy/admitted 或平台资格证据变化、暴露的 ISA/能力集变化、代码发布 ACK 状态变化、分区可见性变化等**已发布**变化后推进；具体事件集合与线性化点须 F01/F02 冻结。重验时与当前权威值精确相等。 | 不是 `config_epoch`，不是配置提交版本；不是 owner/authority 代际；不是 CPU 已物理停止的证据。 |
| `config_epoch` | **已发布配置内容**的版本；快照的 `admitted` 字段使用该配置，但“已提交/已发布”不等于生效 | 只有受保护配置事务按其规则发布后推进；快照头保存非零值；重验时与当前值精确相等。`admitted` 另按当前生效证据计算。 | 不是 `topology_epoch`；不能单独证明 APPLY 完成、实际 effective 能力、排空完成、授权来源或 CPU 停止。 |
| `snapshot_seq`（本候选新增、非 epoch） | 同一 boot 内一次已发布资格快照的标识/新鲜度序号 | 非零 `u64`；每次发布新快照严格递增；重验时若与当前快照不同，须刷新并重算。只供身份/追踪，不授予任何权力。 | 不替代 `topology_epoch` 或 `config_epoch`，也不是新的授权 epoch；是否保留该字段须 F01/F02 确认。 |

这三类版本**互不替代**。`cpu_generation` 是 CPU 实例生命周期；`topology_epoch` 是拓扑与资格视图；`config_epoch` 是配置提交/发布版本；`boot_epoch` 是启动实例；`snapshot_seq` 只标识本候选快照。任何计数（`cpu_generation`、`topology_epoch`、`config_epoch`、`snapshot_seq`）在派生或递增时都用 checked 运算；**耗尽即停止发布/准入，不回绕**。重启不把它们归零到旧值。

> 注意：快照保存 `topology_epoch` 与 `config_epoch` 的值只说明它是在该版本下捕获的视图，不证明 `APPLY` 完成，也不证明某个 CPU 已停止。两者都必须与最终派发前的当前权威值重验（§3）。
>
> 另按 01 L335，配置生效还须绑定**规范内容摘要**。本候选的快照头没有为这个摘要分配字段；正式冻结前须由配置事务的所有者与 F01/F02 明确摘要宽度、算法和绑定字段。未绑定前，`config_epoch` 不能被单独当作配置生效或内容一致性的全部证据。

<a id="fields"></a>
### 2.3 online / healthy / admitted / affinity / ISA / partition 的可表示字段

`online`、`healthy`、`admitted` 是 **CPU 实例范围**的事实/准入字段；`affinity`、`isa_compatible`、`partition_allowed` 是**任务相对**的谓词，不是 CPU 的固有属性，也不能授予权限。业务与系统服务走同一规则，不产生控制核/业务核分类。

| 可表示谓词 | 作用域与候选字段 | TRUE | FALSE | UNKNOWN（保守） |
| --- | --- | --- | --- | --- |
| `online` | 实例；`entry.online`，1 字节三值 | 权威本地平台视图确认该实例 online | 有证据确认不在 online | 缺少当前权威证据 |
| `healthy` | 实例；`entry.healthy` | 当前实例健康 | 证明不健康/隔离/应拒绝 | 健康证据缺失、过期或矛盾 |
| `admitted` | 实例；`entry.admitted` | 当前生效本地配置与准入证据接纳该实例；不创造物理资源 | 生效配置/证据排除该实例 | 缺少生效或 APPLY 证据；**仅 COMMITTED / `config_epoch` 存在不能作为 TRUE** |
| `code_ack_current` | 计算谓词；`entry.code_ack_observed` + `entry.acked_code_generation` | observed 为 TRUE 且已确认代际 **精确等于**任务要求的代码代际 | observed 为 FALSE，或 observed 为 TRUE 但代际不匹配 | observed 为 UNKNOWN，或要求未绑定 |
| `protection_verified` | 实例；`entry.protection_verified` | 该后端要求的保护/特权检查已有证据 | 已证明缺失或失败 | 证据不是当前值 |
| `clock_verified` | 实例；`entry.clock_verified` | 所需时钟/时基检查对该实例已有证据 | 已证明缺失或失败 | 证据不是当前值 |
| `resources_reserved` | 实例；`entry.resources_reserved` | 该实例所需元数据/栈/完成/恢复预留证据存在 | 已证明不存在 | 预留证据不是当前值 |
| `affinity` | 任务相对；候选以可选 `CpuSetRefV1` 表示 | 未给 affinity 约束（视为无额外限制），或给出的非空集合含精确 `CpuRefV1` | 给出了非空集合但不含该精确 `CpuRef`（同 `cpu_id`、不同 generation 也不匹配） | 成员/要求无法确定；**显式空集为 `NO_CANDIDATE`，不是 TRUE** |
| `isa_compatible` | 任务相对；比较 `CpuCapabilityRecordV1` 与任务 ISA/ABI 要求 | `isa_family`、`endianness`、要求的 `page_shift`、`abi_id` 与全部 required feature bits 完整已知且匹配 | 已知 family/ABI/page_shift 不匹配，或已知缺少必需 feature | 任一被比较字段/要求为 UNKNOWN 或不完整；缺 requirement 不是 TRUE |
| `partition_allowed` | 任务相对；候选以可选 `CpuSetRefV1` 表示允许分区 | 未给分区约束（无额外限制），或给出的非空集合含精确 `CpuRefV1` | 给出了非空允许集合但不含该精确 `CpuRef` | 分组成员/证据不能确定；**显式空集为 `NO_CANDIDATE`** |

字段语义补充：

- `affinity` 与 `partition_allowed` 在本候选里都是**可选的精确 CPU 实例集合**（`{present:false}` 表示没有这一条额外的任务约束；`{present:true, set:[]}` 表示没有候选）。“absence”与“存在但为空”必须在语义/要求记录里可区分，不能把空集用“没配置”覆盖；二者也都不授予权限、不绕过平台安全约束。更丰富的 partition/domain 模型不属于本候选，须 F01/F02 指定；这里不暗含固定控制核/业务核或 NUMA 角色。
- `isa_family`、`endianness`、`page_shift`、`abi_id` 与 4 个 feature words 的具体数值目录、ABI ID 目录和 feature bit 定义由 F01 拥有，本候选只固定**字段与载体宽度**。`abi_id=0`/`isa_family=0` 等 UNKNOWN 值可表示未知，但不得据此 TRUE。`page_shift` 的候选范围是 0（UNKNOWN）或 12..=16，具体值需 F01/F03 确认。
- `protection_verified`、`clock_verified`、`resources_reserved` 来自 F01/F02 已有资格/恢复条款与既有宿主模型（`Qualification`）的可表示核对项；是否把三者全部纳入冻结谓词、以及如何映射到 `online/healthy/admitted`，须 F02/F01 确认。**若未纳入，不得当作 TRUE 默认跳过。**
- “空资格拒绝或明确挂起”（02 L56）：本候选把“空集合”和“存在但非空的候选都被证明为 FALSE”区分成 `NO_CANDIDATE` 与 `DENY_PROVEN`；两者都不派发。

<a id="tristate"></a>
### 2.4 未知态与三值保守规则

候选三值编码为 1 字节 `TriStateU8`：

| 字节值 | 语义 | 解码/判定 |
| ---: | --- | --- |
| 0 | FALSE（已证否） | 可作为已证否谓词 |
| 1 | TRUE（已证真） | 仅此值可满足“必须 TRUE”的谓词 |
| 2 | UNKNOWN（证据缺失、过期或不足） | 保守不派发；不得折叠成 0 或 1 |
| 3 | 保留/非法 | 解码整个对象时拒绝；不得当成 UNKNOWN 容忍 |

候选布尔规则：`AND`: FALSE 支配，其次 UNKNOWN，只有全 TRUE 才是 TRUE；`OR`: TRUE 支配，其次 UNKNOWN，只有全 FALSE 才是 FALSE；`NOT`: TRUE ↔ FALSE，UNKNOWN 保持 UNKNOWN。

结果规则：

- 只有当所有必需谓词均为 TRUE 才是 `ALLOW`。
- 已有任一谓词为 FALSE 是 `DENY_PROVEN`（不派发）。
- 没有已证 FALSE，但至少一个谓词/证据是 UNKNOWN 或过期不完整是 `UNKNOWN`（不派发；可在既有有界路径内重新读取/重算；不得声称为永久拒绝或成功）。
- 精确 `CpuRef` 不在快照里，或没有满足集合成员关系的候选，是 `NO_CANDIDATE`（不派发）。**缺失条目不能默认为合格**；已存在的条目里显式 `online=0` 等才是已证 FALSE。
- 空集不得作“空真”而放行；未知不得按 0/默认值隐式变成 FALSE 或 TRUE；`ALLOW` 只是既有权衡后的一个谓词结果，不授予超过 F02 调度权限的任何权利。
- 解码失败（错版本、错长度、非零保留位、非法三值等）是**格式拒绝**，与“合法编码的 UNKNOWN”不同；两者都不派发，但错误类别不可混写。
- 由于 `UNKNOWN` 可能来自暂时缺证，F02 可依现行有界规则重查/挂起；本文件不改变调度策略，也不把 UNKNOWN 变成超时后可自动 TRUE。

<a id="snapshot-coherence"></a>
### 2.5 资格快照的一致性与边界

候选 `CpuQualificationSnapshotV1` 是一份**捕获视图**：头保存 `boot_epoch`、`topology_epoch`、`config_epoch`、`snapshot_seq` 和条目计数/长度；所有条目共享这个一致切点，不得把不同 epoch 的条目拼成一个快照。

- 条目按 `cpu_id` 严格升序、唯一；不允许同一 `cpu_id` 同时有两个 generation 的条目；重复/无序均拒绝。
- 快照不能作为派发令牌、能力凭证或物理停止证明。它只供选择和审查；最终派发前必须按 §3 重验当前权威值。
- 快照的 `admitted` 是每个实例的生效准入三值，不是“配置中出现过该 CPU”或“`config_epoch` 非零”的别名。`COMMITTED`/配置发布但尚无实际生效证据时必须是 UNKNOWN。
- 本文件**不**定义 online→suspect→draining→offline 等状态转换、受保护写者、共享线性化点、失败/硬故障的可靠性或旧 owner 退休；这些属于 `lifecycle_and_linearization`、`authority`、`migration_and_retirement` gap。这里只让其中涉及的资格事实**可表示**，并在缺证时保守不派发。
- 结构编码、宽/界值和逐后端范围是 §4；§2 的语义先于字节布局。

<a id="revalidation"></a>
## 3. 派发前重验（候选依赖清单）

这是 `semantic_fields.required_artifact` 中的“派发前重验依赖明确”。它**不改变现有默认调度语义**；这里是将来 F02 在既有唯一最终派发点消费本候选时可以审查的依赖集合，须 F02 所有者接受并实现后才有实际效果。

候选要求：F02 的最终派发点在**发布新的运行所有者**前必须从当前权威源重验以下依赖；资格快照只供选择，不缓存为放行令牌。迁移目标发布同一任务的新运行权时也要通过同一精确检查（源侧停止、交接线性化与旧 owner 退休仍归 F02/生命周期 gap，本文件不宣称闭合）。

| 重验依赖 | 必须满足（候选） | 不满足/未知时 |
| --- | --- | --- |
| boot 实例 | 当前 `boot_epoch` 与快照 `boot_epoch` 相等 | 旧启动快照失效；不派发 |
| 拓扑/资格视图 | 当前 `topology_epoch` 与快照 `topology_epoch` 相等 | 视为 stale：丢弃快照结果，在既有有界路径内重取/重算；不得用旧快照派发 |
| 配置 | 当前 `config_epoch` 与快照 `config_epoch` 相等；按配置事务的规范内容摘要核对内容；且 `admitted` 按当前生效证据重算 | stale、摘要不符或 `admitted` 非 TRUE：不派发（CONFIG 提交/版本号本身不等于生效） |
| 快照新鲜度 | `snapshot_seq` 等于当前已发布快照的序号；不同则刷新并重算 | 不可沿用旧判定；不派发 |
| CPU 实例 | 当前权威实例的 `(cpu_id, cpu_generation)` 与所判 `CpuRefV1` 精确相等 | generation 不同即不可把旧资格移交给新实例；不派发 |
| 内在资格 | 当前 `online`、`healthy`、`admitted`、`code_ack_current`、`protection_verified`、`clock_verified`、`resources_reserved` 全部重新核实，并为 TRUE | 任一 FALSE：`DENY_PROVEN`；任一 UNKNOWN：保守不派发 |
| 任务 ISA/ABI | 用当前 `CpuCapabilityRecordV1` 对当前要求的 `isa_family`/`endianness`/`page_shift`/`abi_id`/required feature words 重算 `isa_compatible` | 未知/缺要求 → UNKNOWN；不派发；缺 requirement 不是 TRUE |
| 任务亲和 | 若存在 affinity 要求，则当前 `CpuRefV1` 在给定非空 `CpuSetRefV1` 中精确匹配 | 不匹配/集合为空：无候选；不派发 |
| 任务分区 | 若存在 partition 要求，则当前 `CpuRefV1` 在允许的非空 `CpuSetRefV1` 中精确匹配 | 不匹配/集合为空：无候选；不派发 |
| 代码代际 | 任务要求的 `required_code_generation` 与已确认的 `acked_code_generation` 精确一致；不能用“更新过”代替“该 CPU 确已 ACK 所要求代际” | 不匹配/未观察：不派发 |

流程要点（候选、须 F02 确认实现）：

1. 先解码并校验快照版本、长度、保留位、顺序/唯一性与全部三值，格式错误直接拒绝（不是 UNKNOWN）。
2. 在 F02 最终派发点取得当前权威状态，对照上表逐项检查。`cpu_id`、角色、配置名称、`topology_epoch` 或 `config_epoch` 自身都不是授权；不得以 `cpu_id` 或 epoch 代替权限/状态检查。
3. 任一当前谓词不是 TRUE：不发布运行所有者；按现有有界路径重查/挂起/报告无候选。不得把旧快照的 ALLOW 当作一次性通行证。若 epoch 或 `snapshot_seq` 变了，必须重新取/重算，而不是只比较所选 CPU 一行。
4. 任何 `UNKNOWN`、过期、缺证、解码失败或集合空，都不得派发；不得回退成“默认合格”。没有 FALSE 的 UNKNOWN 也不得声称“已证否/永久拒绝”。
5. 重验的锁序、门、共享内存序、并发变化的唯一线性化点、失败后保留旧义务、迁移/退休和审计归属由 F02 与相关 gap 所有者冻结；本文件只明确**必须重验哪些语义依赖**。

<a id="encoding"></a>
## 4. encoding_and_compatibility 候选

本节逐项对应 `encoding_and_compatibility.required_artifact`：**资格快照、CPU ID 集合、版本与能力记录的宽度、端序、对齐、最大元素数待逐后端冻结**。字段、偏移的机器可读版本在[候选 JSON 的 `records`](g1-if-01-semantic-encoding-candidate-20261219.json)；正文有同等内容的审阅用表。若两者不一致，按评审发现处理，不自动宣称任一版本已冻结。

<a id="encoding-conventions"></a>
### 4.1 通用编码约定

- **端序：** 本候选 `format_version = 1` 的多字节整数字段一律 **little-endian**；与宿主端序无关，按偏移解码。v1 不定义 big-endian/混合端序格式；任何 big-endian 后端必须先有所有者冻结的新版本，不能直接复用这些字节。`endianness` 字段报告目标 CPU 自身的数据端序（`2=BIG` 可表示，但不等同于 v1 编码端序/也不自动获得 v1 兼容）。
- **对齐：** 每个记录的规范字节映像从 **8 字节边界**开始；所有字段按表偏移、无隐式填充；嵌套的能力记录从条目偏移 32（8 字节对齐）开始。无法保证基址对齐的嵌入方须先复制到对齐缓冲再解码。
- **无填充、无尾随：** `header_bytes`、`record_bytes`、`entry_bytes`、`total_bytes` 必须与公式完全匹配；不允许“尾部扩展”“未知标志位仍继续”；新字段/新含义必须新 `format_version`。保留位/保留字节非零拒绝。
- **规范化集合：** CPU ID 集合与快照条目按 `cpu_id` 严格升序；重复 `cpu_id` 拒绝（即使 generation 不同）。重新编码已接受的对象必须逐字节相同（canonical）。
- **溢出：** 长度、计数和派生值用 checked 运算；超出格式上界或溢出即拒绝对象；计数器到最大值不得回绕。`format_version` 未知、`record_bytes`/`header_bytes`/`entry_bytes` 错误、枚举保留值非法均**拒绝**。声明为 UNKNOWN 的 0 值是合法可表示状态，但结果仍为保守 `UNKNOWN`。
- **版本层次：** 文件/候选版本是 `0.1.0`（不是已冻结接口版本）；每个记录内 `format_version=1`。二者都不表示实现已支持或 G1 已批准。

<a id="encoding-cpuref"></a>
### 4.2 `CpuRefV1`（16 字节，8 字节对齐）

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 8 | `cpu_id` | `u64` LE；opaque；0 与稀疏值合法 |
| 8 | 8 | `cpu_generation` | `u64` LE；必须非零 |

<a id="encoding-cpuidset"></a>
### 4.3 `CpuIdSetV1`（头部 16 字节；条目 8 字节 × count；最大 64 项 / 528 字节）

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 2 | `format_version` | `u16` LE = 1 |
| 2 | 2 | `header_bytes` | `u16` LE = 16 |
| 4 | 4 | `count` | `u32` LE，0..=64 |
| 8 | 4 | `total_bytes` | `u32` LE = `16 + 8 * count` |
| 12 | 4 | `flags` | `u32` LE = 0（保留） |

偏移 16 起是 `count` 个 `u64` LE `cpu_id`，按数值严格升序、无重复、无填充。它表示**仅 ID** 的非授权枚举（例如观测/覆盖统计）；凡影响移核/派发资格或 ACK 的集合必须用能绑定代际的 `CpuSetRefV1`，不能把裸 CPU ID 集合当成旧资格的通行证。

<a id="encoding-cpusetref"></a>
### 4.4 `CpuSetRefV1`（头部 16 字节；条目 16 字节 × count；最大 64 项 / 1040 字节）

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 2 | `format_version` | `u16` LE = 1 |
| 2 | 2 | `header_bytes` | `u16` LE = 16 |
| 4 | 4 | `count` | `u32` LE，0..=64 |
| 8 | 4 | `total_bytes` | `u32` LE = `16 + 16 * count` |
| 12 | 4 | `flags` | `u32` LE = 0（保留） |

偏移 16 起是 `count` 个 `CpuRefV1`，按 `cpu_id` 严格升序、`cpu_id` 唯一（重复 ID 即使 generation 不同也拒绝）；每个 generation 非零。本候选用它表示 task-scoped 的 affinity 与 partition-allowed 精确成员集合。存在但为空 → 该任务无候选；不存在的约束另行表示（§2.3）；两者不得混同。

<a id="encoding-capability"></a>
### 4.5 `CpuCapabilityRecordV1`（64 字节，8 字节对齐；4×64=256 位候选能力载体）

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 2 | `format_version` | `u16` LE = 1 |
| 2 | 2 | `record_bytes` | `u16` LE = 64 |
| 4 | 2 | `isa_family` | `u16` LE；0=UNKNOWN，候选 1=AARCH64、2=X86_64；其他保留/拒绝；数值分配待 F01 签核 |
| 6 | 1 | `endianness` | `u8`；0=UNKNOWN、1=LITTLE、2=BIG；其他拒绝；v1 编码本身仍为 LE |
| 7 | 1 | `page_shift` | `u8`；0=UNKNOWN，候选 12..=16；其他拒绝；范围待 F01/F03 确认 |
| 8 | 2 | `abi_id` | `u16` LE；0=UNKNOWN；非零只可由 F01 所有的版本化 ABI 目录定义（本候选未冻结该目录） |
| 10 | 2 | `feature_word_count` | `u16` LE = 4（v1 固定） |
| 12 | 4 | `flags` | `u32` LE = 0（保留） |
| 16 | 32 | `feature_words` | `[u64;4]` LE 共 256 位；每 ISA 的位定义目录归 F01，本候选不冻结 |
| 48 | 16 | `reserved` | 16 字节全 0（保留） |

这是 CPU 资格用的能力记录，不是完整 `HardwareCapabilities` 聚合（后者还包括时钟、IRQ 路由、内存、设备等 F01 责任，未在本候选内定义）。`isa_family`、`abi_id`、feature bit 目录、page_shift 具体值本候选只给字段和占位值；在其所有者冻结前，未知/不完整字段只能得到 UNKNOWN，不能推定 TRUE。

<a id="encoding-entry"></a>
### 4.6 `CpuQualificationEntryV1`（96 字节，8 字节对齐）

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 16 | `cpu_ref` | `CpuRefV1`（`cpu_id`、非零 generation） |
| 16 | 1 | `online` | `TriStateU8` |
| 17 | 1 | `healthy` | `TriStateU8` |
| 18 | 1 | `admitted` | `TriStateU8` |
| 19 | 1 | `code_ack_observed` | `TriStateU8` |
| 20 | 1 | `protection_verified` | `TriStateU8` |
| 21 | 1 | `clock_verified` | `TriStateU8` |
| 22 | 1 | `resources_reserved` | `TriStateU8` |
| 23 | 1 | `flags` | `u8` = 0（保留） |
| 24 | 8 | `acked_code_generation` | `u64` LE；`code_ack_observed==TRUE` 时必须非零；否则允许 0 |
| 32 | 64 | `capability` | `CpuCapabilityRecordV1` |

三值字节按 §2.4；`code_ack_current` 由 `code_ack_observed` 与 `acked_code_generation` 对照任务要求后计算，不在条目里另存一个可被伪造的布尔字段。

<a id="encoding-snapshot"></a>
### 4.7 `CpuQualificationSnapshotV1`（固定头 48 字节 + 96 字节 × count；最大 64 项 / 6192 字节）

头部：

| 偏移 | 字节 | 字段 | 类型 / 约束 |
| ---: | ---: | --- | --- |
| 0 | 2 | `format_version` | `u16` LE = 1 |
| 2 | 2 | `header_bytes` | `u16` LE = 48 |
| 4 | 4 | `total_bytes` | `u32` LE = `48 + 96 * count` |
| 8 | 2 | `entry_bytes` | `u16` LE = 96 |
| 10 | 2 | `count` | `u16` LE，0..=64 |
| 12 | 4 | `flags` | `u32` LE = 0（保留） |
| 16 | 8 | `boot_epoch` | `u64` LE，非零（可派发快照） |
| 24 | 8 | `topology_epoch` | `u64` LE，非零 |
| 32 | 8 | `config_epoch` | `u64` LE，非零 |
| 40 | 8 | `snapshot_seq` | `u64` LE，非零；同 boot 发布序号 |

偏移 48 起是 `count` 个 `CpuQualificationEntryV1`，按 `cpu_id` 严格升序且唯一（同 ID 不同 generation 也拒绝）；无填充。允许 `count=0` 的合法空快照（结果 `NO_CANDIDATE`，不是空真放行）。最大字节数：`48 + 96*64 = 6192`。

<a id="limits"></a>
### 4.8 最大元素数与有限容量

| 候选格式上界 | 值 | 说明 |
| --- | ---: | --- |
| 每快照 CPU 条目 | 64 | `count` 的上限；不是部署核数 |
| `CpuIdSetV1` 条目 | 64 | 最大 528 字节 |
| `CpuSetRefV1` 条目 | 64 | 最大 1040 字节 |
| 能力 feature words | 4（256 位） | 数组载体上界；位义由 F01 冻结 |
| 快照大小 | 6192 字节 | 48 + 96×64 |
| `cpu_id` / `cpu_generation` / epochs | 各 8 字节 | `cpu_generation`/快照中的 epoch/`snapshot_seq` 非零；checked 不回绕 |

这些是**候选格式/实现上界**，不是容量授予：实际有限容量必须由 `ImplementationLimits` 与本次 `DeploymentProfile` 另行绑定 `N`，且满足 `DeploymentProfile.N <= ImplementationLimits.max_cpu_instances <= 64`。缺值、null、零或未声明上限不得解释成无限；不得按最大 CPU ID 分配隐含连续数组（F01 L231、02 L239）。`DeploymentProfile` 的 14 个部署参数目前仍是 null/UNBOUND，本文件不填任何部署值。

<a id="per-backend"></a>
### 4.9 逐后端适用性（须所有者冻结；本文件未冻结任何后端）

- 本候选只固定 **LE 编码**的字段、偏移、宽度和上界；至少 AArch64 与 x86-64 必须分别由 F01/F02 冻结适用性（枚举值、ABI/feature 目录、page_shift 范围及后端能力记录语义），不得用 AArch64 的结果继承 x86-64，反之亦然。
- 任意其他后端（尤其 big-endian 或不同 ABI/特性目录）须独立版本/独立冻结；不能借“CPU ID 是 u64”或本候选的 LE 字节直接宣称兼容。
- 本文件没有运行 QEMU、实体、宿主 smoke 或任何新实现测试；没有 `ARCH_A53`/`RUNTIME_QEMU` 证据，也不把本候选称为某后端的“已支持”。

<a id="examples"></a>
## 5. 候选编码夹具与判定例（非正式黄金向量）

以下只是帮助审查字段偏移与三值规则的**候选构造夹具**；不是 F15 的正式黄金向量、不是独立判定器输出，也不关闭 `positive_negative_vectors` / `independent_oracle` gap。正式向量的所有者、格式、独立判定与运行证据另行冻结。示例中的 `isa_family=1`、`abi_id=1`、feature bit 0 只是布局占位值，不是 ISA/ABI 目录已经冻结的含义。

以下十六进制均为原始字节（无空格；`u16/u32/u64` 均 LE）。相同串保存在候选 JSON 的 `examples`。

`CpuRefV1`：`cpu_id=42`，`cpu_generation=1`（16 字节）：

```text
2a000000000000000100000000000000
```

`CpuIdSetV1`：`{7, 42}`（32 字节；头部 count=2, total=32）：

```text
0100100002000000200000000000000007000000000000002a00000000000000
```

`CpuSetRefV1`：`{(42, 1)}`（32 字节；头部 count=1, total=32）：

```text
010010000100000020000000000000002a000000000000000100000000000000
```

`CpuQualificationSnapshotV1`：1 个条目；`boot_epoch=1, topology_epoch=2, config_epoch=3, snapshot_seq=1`；条目 `(42,1)`，七个三值门均为 TRUE(1)，`acked_code_generation=9`，能力记录 `isa_family=1, endianness=1(LITTLE), page_shift=12, abi_id=1, feature_words=[1,0,0,0]`；144 字节：

```text
0100300090000000600001000000000001000000000000000200000000000000030000000000000001000000000000002a00000000000000010000000000000001010101010101000900000000000000010040000100010c0100040000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
```

对该快照，任务要求候选元组为：`affinity=absent`、`partition_allowed=absent`、`isa_family=1`、`endianness=LITTLE`、`page_shift=12`、`abi_id=1`、`required_feature_words=[1,0,0,0]`、`required_code_generation=9`，且当前权威值/epoch 均与快照一致时，候选结果是 `ALLOW`。这里没有把 `abi_id=1` 或 bit0 声称为真实目录值。

空资格快照（48 字节，`count=0, total_bytes=48`）可解码但结果为 `NO_CANDIDATE`，不得空真放行：

```text
010030003000000060000000000000000100000000000000020000000000000003000000000000000100000000000000
```

<a id="negative"></a>
### 5.1 负例检查表（审查期望，不是已执行正式测试）

| 例 ID | 输入/变化 | 候选期望 |
| --- | --- | --- |
| N-ENC-01 | `format_version != 1`（如 2） | 拒绝整个对象（版本不支持）；不得按 v1 猜测 |
| N-ENC-02 | `header_bytes`/`record_bytes`/`entry_bytes`/`total_bytes` 与公式不符，或尾部多字节 | 拒绝；不得隐式截断/扩展 |
| N-ENC-03 | 任一 reserved 字节/`flags` 非零 | 拒绝 |
| N-ENC-04 | 任何 count > 64，或 total 计算溢出 | 拒绝；不得截断 |
| N-ENC-05 | CpuIdSet 顺序不是严格升序或有重复 | 拒绝（非 canonical） |
| N-ENC-06 | CpuSetRef 元素 generation=0，或同 cpu_id 两个 generation | 拒绝 |
| N-ENC-07 | 快照条目同 cpu_id 重复（即使 generation 不同）/未按 cpu_id 升序 | 拒绝 |
| N-ENC-08 | TriStateU8 值=3 | 解码拒绝；不得当作 UNKNOWN |
| N-ENC-09 | `code_ack_observed=TRUE` 但 `acked_code_generation=0` | 拒绝该记录 |
| N-ENC-10 | 快照 `boot_epoch`/`topology_epoch`/`config_epoch`/`snapshot_seq` 任一为 0 | 不可作为可派发快照；拒绝/不得放行 |
| N-ENC-11 | `feature_word_count != 4` 或嵌套能力记录长度不是 64 | 拒绝 |
| N-ENC-12 | 将 `endianness=2(BIG)` 或 `isa_family`/`abi_id` 的保留值当成已支持 | v1 不据此 TRUE；保留值拒绝；未知值给 UNKNOWN |
| N-SEM-01 | `healthy=FALSE` | `DENY_PROVEN`；不派发 |
| N-SEM-02 | `healthy=UNKNOWN`（或缺当前证据） | `UNKNOWN`；不派发；不得当 TRUE 或永久 FALSE |
| N-SEM-03 | `config_epoch` 已提交但无生效/APPLY 证据 | `admitted` 不因 epoch 变成 TRUE；UNKNOWN 不派发 |
| N-SEM-04 | affinity 集合里只有同一 `cpu_id` 的另一 generation | 不匹配（不是同 CPU）；不派发 |
| N-SEM-05 | affinity 显式存在但为空集 | `NO_CANDIDATE`；空集不是空真 |
| N-SEM-06 | 所查 `CpuRef` 不在快照/当前实例记录 | `UNKNOWN`/无候选；不得默认合格 |
| N-SEM-07 | 当前 `topology_epoch` 或 `config_epoch` 与快照不同 | stale：丢弃快照结果，重取重算；不得用旧快照派发 |
| N-SEM-08 | 当前同一 `cpu_id` 已出现新 generation，仍用旧 CpuRef | 不匹配/stale；不得移交旧资格 |
| N-SEM-09 | CPU ID 0 的所有必需谓词为 TRUE | 按普通 CPU 的同一规则 `ALLOW`（候选语义；不是 A02 的执行证据） |
| N-SEM-10 | 合法空快照 `count=0` | 解码成功，`NO_CANDIDATE`；不是 ALLOW |
| N-SEM-11 | 未知/缺 requirement、缺 capability 字段 | `isa_compatible=UNKNOWN`；不派发；缺项不作 TRUE |

<a id="exit-mapping"></a>
## 6. 与 freeze_register.json 两类 gap 逐项对应

基线字段（[freeze_register.json L515–L617](../design/v0.30.3/contracts/g1/freeze_register.json#L515-L617)）：`id=G1-IF-01`，`design_status=Proposed`，`g1_status=NOT_READY`，`owners=[F01,F02]`，`consumers=[F02,F08,F09,F12]`，`contract_dependencies=[]`，`gaps` 8 项均 `OPEN`、`evidence=null`。本节只映射指向的两项，不编辑 JSON。

<a id="exit-semantic"></a>
### 6.1 `semantic_fields`

原文位置：[L548–L554](../design/v0.30.3/contracts/g1/freeze_register.json#L548-L554)。`required_artifact`（L551）：

> CPU 实例 identity/generation 与 topology/config 分别定义；资格位的未知态和派发前重验依赖明确

逐子句对应：

| required_artifact 子句 | 本文件候选材料 | 状态 |
| --- | --- | --- |
| CPU 实例 identity/generation | §2.1：`cpu_id`、CPU 实例、非零单调 `cpu_generation`、`CpuRefV1` 精确匹配、溢出/不复用规则 | 候选已写；F01/F02 未签核，gap 仍 OPEN |
| topology/config 分别定义 | §2.2：`topology_epoch`、`config_epoch`、`boot_epoch`、`snapshot_seq` 的语义与不可替代表；§2.5 快照绑定 | 候选已写；推进事件、线性化与正式采用仍需 F01/F02 签核 |
| 资格位未知态 | §2.3 七类字段与三个任务谓词；§2.4 三值编码与保守规则 | 候选已写；不是独立复核/批准 |
| 派发前重验依赖 | §3：boot/topology/config/seq、CpuRef、全部实例/任务谓词、effective admission 的候选清单 | 候选已写；未改默认路径、未实现验收 |

`exit_condition` 原文（L553，与 L574 相同）：

> 所有者给出精确、版本化且有散列的规范和正反例；独立复核与适用判定通过，批准记录绑定该对象版本及依赖；本轮未声称已满足。

逐项对应：

| exit_condition 子句 | 本文件能提供的 | 截至本文件的判定 |
| --- | --- | --- |
| 所有者给出精确、版本化且有散列的规范和正反例 | 精确字段/偏移/语义表；候选 ID/版本；候选 JSON 原始字节 SHA-256；§5 候选编码夹具与本表负例 | **未满足**：是准备候选，不是 F01/F02 以所有者身份给出、采纳或签核的规范；候选夹具不是所有者正式正反例 |
| 独立复核与适用判定通过 | §4.9 与 §7 列出须审查的逐后端适用性、owner 清单及建议独立复核输入 | **未发生**：没有 reviewer、没有 applicability decision，不能声称通过 |
| 批准记录绑定该对象版本及依赖 | §7.3 仅提出审批记录需绑定的字段（候选版本/散列、源设计散列、owner、独立复核、profile/limits、依赖） | **未发生**：没有批准记录，未写 freeze_register evidence，未改门 |
| 本轮未声称已满足 | 文件头、§0、本节、§8 始终保留 `OPEN`/`NOT_READY` | **遵守**；这不构成缺口闭合 |

<a id="exit-encoding"></a>
### 6.2 `encoding_and_compatibility`

原文位置：[L569–L575](../design/v0.30.3/contracts/g1/freeze_register.json#L569-L575)。`required_artifact`（L572）：

> 资格快照、CPU ID 集合、版本与能力记录的宽度、端序、对齐、最大元素数待逐后端冻结

逐子句对应：

| required_artifact 子句 | 本文件候选材料 | 状态 |
| --- | --- | --- |
| 资格快照 | §4.7 `CpuQualificationSnapshotV1`：48 字节头 + 96×count，最大 64 条 / 6192 字节；§4.6 条目 | 候选已写；未冻结 |
| CPU ID 集合 | §4.3 `CpuIdSetV1`（16+8×count，最大 64 项/528 字节，仅 ID）；§4.4 `CpuSetRefV1`（16+16×count，最大 64 项/1040 字节，绑定 generation，用于资格成员集合） | 候选已写；未冻结 |
| 版本与能力记录 | §4.5 `CpuCapabilityRecordV1`（64 字节，`format_version=1`，v1 内 `feature_word_count=4`）；§2.2 版本定义 | 候选已写；ABI/feature 目录与逐后端数值待 F01 |
| 宽度 | §4.2–4.7 表：`cpu_id`/generation/epoch 各 u64，count/flag/entry 等固定宽度；小端 u16/u32/u64 | 候选已定义；需 F01/F02 签核 |
| 端序 | §4.1：v1 多字节整数统一 LE；big-endian 需独立版本；`endianness` 能力字段不改变编码端序 | 候选已定义；未逐后端冻结 |
| 对齐 | §4.1：记录基址 8 字节对齐，字段偏移自然对齐、无隐式 padding；嵌套能力记录偏移 32 | 候选已定义；未逐后端验证 |
| 最大元素数 | §4.8：每集合/快照 64 项、4 个 feature words（256 位）、最大 528/1040/6192 字节；实际 `N` 仍须 `DeploymentProfile <= ImplementationLimits <= 64` | 候选已定义；仅格式上界，不是部署容量 |
| 逐后端冻结 | §4.9：AArch64/x86-64 及任何其他后端须各自由 F01/F02 冻结；本文件只给 LE 候选，未冻结/支持任何后端 | **未满足**：没有逐后端冻结，没有运行证据 |

`exit_condition` 原文（L574，与 L553 相同）：“所有者给出精确、版本化且有散列的规范和正反例；独立复核与适用判定通过，批准记录绑定该对象版本及依赖；本轮未声称已满足。”逐项对应：

| exit_condition 子句 | 本文件能提供的 | 截至本文件的判定 |
| --- | --- | --- |
| 所有者给出精确、版本化且有散列的规范和正反例 | §4 的精确布局、`0.1.0` 候选版本、JSON SHA-256、§5 候选编解码夹具/负例 | **未满足**：仅准备候选；F01/F02 未出具采纳/签核或正式正反例 |
| 独立复核与适用判定通过 | 已列出每后端适用性审查点与独立复核清单；未产生 reviewer 结果 | **未发生**：不能声称通过 |
| 批准记录绑定该对象版本及依赖 | §7.3 给出记录字段建议；尚无记录、无对象散列绑定、无依赖批准 | **未发生**：未改 `contracts/g1` 证据/状态 |
| 本轮未声称已满足 | 全文与 G1 门状态保持 `OPEN`/`NOT_READY` | **遵守**；不构成闭合 |

<a id="signoff"></a>
## 7. 哪些是 proposed、哪些还需 F01/F02 所有者签核

**全部本文件内容都是 Proposed 准备材料。** 没有任何字段、常量、目录、规则在本轮被签核、冻结或提升为当前有效接口。下表把“谁还要签核”列清：

| 候选项 | 当前状态 | 需要谁签核/决定 |
| --- | --- | --- |
| `cpu_id` 的 opaque 来源与宽度、稀疏/0 值处理 | Proposed | **F01**（平台身份/发现来源） |
| `cpu_generation` 分配、重启后高水位、生命周期触发、耗尽 | Proposed | **F01**（生命周期事实）并需 **F02** 消费确认；转换线性化还依赖 `lifecycle_and_linearization` gap |
| `topology_epoch` / `config_epoch` 的推进事件、发布点、比较语义 | Proposed | **F01 + F02**；`config_epoch` 生效语义还须相关配置事务所有者确认，不能由本文件代替 |
| `boot_epoch`、`snapshot_seq` 是否需要/是否保留在冻结对象 | Proposed | **F01 + F02** |
| `CpuCapabilityRecordV1` 字段、ISA 枚举、`abi_id` 目录、feature bit 目录、page_shift 范围 | Proposed（仅字段/载体） | **F01**；必要时 F02 消费确认 |
| 七类实例/任务资格谓词及分派到 online/healthy/admitted | Proposed | **F02**（与 F01 共同确认平台事实字段） |
| `TriStateU8`、AND/OR/NOT、`ALLOW`/`DENY_PROVEN`/`UNKNOWN`/`NO_CANDIDATE` 规则 | Proposed | **F02**（F01 确认未知来源语义） |
| affinity / partition 用可选的 `CpuSetRefV1`、ISA/ABI 要求字段 | Proposed | **F02**；ISA/ABI/feature 目录由 **F01** |
| §3 派发前重验依赖清单、最终派发点与实现接线 | Proposed | **F02**；任何调度语义改动需分开验收，不能由本文授权 |
| 记录宽度、LE 编码、8 字节对齐、64 项/256 位/6192 字节等格式上界 | Proposed（候选数值） | **F01 + F02** 联合签核，并对照 `ImplementationLimits`/`DeploymentProfile` 绑定 |
| 逐后端（AArch64/x86-64/其他）适用性与枚举/目录值 | Proposed，未冻结 | **F01 + F02** 分别签核；各自独立，不继承 |
| 独立 reviewer、适用性判定、最终批准记录 | **未发生** | G1 正式流程的所有者/复核者；本文件无权批准 |

### 7.1 Owner 签核清单（尚未发生）

- **F01 必须签核：** CPU ID 身份来源与宽度；`cpu_generation` 分配/持久/耗尽规则；`topology_epoch`、`config_epoch` 的推进与发布语义；`CpuCapabilityRecordV1` 的能力字段、ISA/ABI/feature 目录及逐后端值；未知平台证据的映射；LE 布局的适用性。
- **F02 必须签核：** online/healthy/admitted/affinity/ISA/partition 与其它实例门（保护/时钟/预留）的谓词集合；三值判定与保守不派发；最终派发前重验依赖与门/线性化；任务要求记录形态和 `CpuSetRefV1` 消费；`snapshot_seq` 与全部上界是否被调度器消费。
- **F01 + F02 联合：** 接受本候选为“精确、版本化、有散列的规范对象”；在 `ImplementationLimits`/`DeploymentProfile` 绑定后冻结有限值；提名独立 reviewer、记录适用性决定并创建绑定对象版本与依赖的批准记录。
- **消费者接收：** `G1-IF-01.consumers = [F02,F08,F09,F12]` 的使用方如消费这些字段，需要各自确认其消费语义/适用性；这不代替所有者签核，也不由本文件代签。

### 7.2 本文件没有做、也不能算作 approval 的事

- 没有在 `contracts/g1/freeze_register.json` 写入 `evidence`、没有改 `status`，没有创建 `G1-IF-01` 批准记录，没有写入 `records.json`/`fixtures.json` 的正式集合。
- 没有所有者签名、没有版本冻结、没有独立 reviewer 的适用性判定、没有 formally bound 的批准记录。
- 没有修改 01–04 或任一分册，没有更改默认调度行为或任何实现开关。
- 没有 QEMU、实体、全 workspace、Chromium 或 profiling 结果，不能据此称“已支持/已验证”。

### 7.3 建议的批准记录绑定字段（仅提议，未创建）

若将来 F01/F02 决定推进正式流程，建议批准记录至少绑定：`family=G1-IF-01`；`candidate_id=cyxia.v0303.g1-if-01.semantic-encoding`；`candidate_version=0.1.0`；**候选 JSON 原始字节 SHA-256 `47d35456e3122a1f195ef0d3468789e0bb9b69442415b55c14460c8032ec8660`**；源设计/规范散列（附录 B）；base commit `fb6e0482...`；`owners=[F01,F02]` 签核；独立 reviewer/方法/适用性结论；实际 `ImplementationLimits`、`DeploymentProfile` 与后端；§3 重验依赖、`freeze_register.json` 的 `contract_dependencies=[]` 与所有尚依赖的 gap 决定；限制/排除范围；正式门状态变动须由正式流程另行产生，本文不预设其结果。

<a id="open"></a>
## 8. 仍 OPEN 的 G1-IF-01 缺口（不因本文件改变）

| gap kind | 本文件后的状态 | 说明 |
| --- | --- | --- |
| `semantic_fields` | **OPEN** | 本文件给出 §2/§3 候选；缺 F01/F02 签核、独立复核、批准记录 |
| `authority` | **OPEN** | 未处理“只有本地平台管理入口与获准执行器可改变实际资格”；`cpu_id` 不授权只是候选引用 |
| `lifecycle_and_linearization` | **OPEN** | 未定义 online/suspect/draining/offline 转换、计划下线/硬故障、无可靠停止不转移旧 owner |
| `encoding_and_compatibility` | **OPEN** | 本文件给出 §4 候选；未逐后端冻结、无独立复核/批准 |
| `finite_capacity` | **OPEN** | 本文件只有候选格式上界（64 项等），不是各 profile 的资格/供给/保留/配额有限值与派生校验 |
| `positive_negative_vectors` | **OPEN** | §5 只是候选编码夹具/审查期望；没有单核、CPU0 业务、稀疏 ID、空资格、代际耗尽、guest pause 的正式所有者向量/验收 |
| `independent_oracle` | **OPEN** | 未产生独立调度轨迹判定器；无 owner 唯一/资格/CPU 计费守恒的独立判定 |
| `migration_and_retirement` | **OPEN** | 未处理迁核不改服务/权威代际、能力降级保留旧义务、effective/desired 分开报告 |

下一步（建议，不是本轮已做）：F01/F02 审阅 §2–§4 并回答 §7 签核项 → 采纳/修改后以新 candidate version + 新 SHA-256 冻结对象 → 按 F15 进行独立复核与适用性判定 → 才可按正式流程创建批准记录和改门；任何阶段失败都保持相应能力关闭/拒绝。不得用本准备文件直接写 `contracts/g1` 现状。

<a id="appendix-a"></a>
## 附录 A：候选对象散列与复算

- 候选对象：[g1-if-01-semantic-encoding-candidate-20261219.json](g1-if-01-semantic-encoding-candidate-20261219.json)
- 版本：`cyxia.v0303.g1-if-01.semantic-encoding` / `0.1.0`；`status=PROPOSED_NOT_FROZEN`；`preparation_only=true`；`not_an_approval=true`。
- 原始字节 SHA-256：`47d35456e3122a1f195ef0d3468789e0bb9b69442415b55c14460c8032ec8660`（27494 字节；散列对文件原始 UTF-8 字节计算，**不要**重排 JSON 或改换行后再比对）。
- 复算（工作树根）：`shasum -a 256 docs/implementation/g1-if-01-semantic-encoding-candidate-20261219.json`（或 `git cyx-run python3 -c "import hashlib,pathlib;print(hashlib.sha256(pathlib.Path('docs/implementation/g1-if-01-semantic-encoding-candidate-20261219.json').read_bytes()).hexdigest())"`）。

<a id="appendix-b"></a>
## 附录 B：源设计散列（基线 `fb6e0482`）

以下与候选 JSON 的 `design_binding.source_sha256` 及 `docs/design/v0.30.3/manifest.json` 的文件登记核对一致；它们是输入身份，不是批准签名。

```text
d750435f2a558572036cc415bee6bcaa4a7c5c4f7089a195c051131a8d9abaa6  01_总体架构设计.md
77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489  02_架构决策与接口契约.md
8dd4db1726a0c1f6b3fc4e90483c6c9ec0d31527bca2eec2b9d84f7ed7566f00  03_需求与验收追溯矩阵.md
02cefa6b81479486ba842fb2ab503f59532d4ae1098c8a883e1ee2223d82b39f  04_实施阶段与开放事项.md
ce87de178b509d045ce9f1066456e54d15ae47d2f41a950caa52750d46dc5a19  分册/F01_原生启动与平台HAL.md
8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b  分册/F02_CPU调度与进程管理.md
df47ebb4e31f9d5793e14e5400016b49589e2631efc8140457a629c6355c9725  分册/F12_并发机制与分片资源账本.md
b0d77d314ab9e2ff37840314bd7a5ead396f7e7e2bf4a042d0af0847b3eaef8f  分册/F15_验证验收与工程交付.md
525a4407f6425a4450241a6ca0c373edc96997b4e980550e01932fd8400a66cd  contracts/g1/freeze_register.json
612c8bef07d3b5bb7f99aaea1697bf048959d220d6933c9f102ccd10dd1137bc  manifest.json
```
