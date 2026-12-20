# V0.30.3 G1-IF-01 正反向量与独立判定器准备候选

日期：2026-12-19。工作树 `work/a09-06-vectors-oracle-20261219`，起点 `fb6e0482`。本文件是 **准备候选说明**，不是所有者批准记录，也不是正式 TestRegistry/Verdict 条目。

## 1. 状态与非声明

| 项 | 状态 |
| --- | --- |
| 设计版本 / 修订 | V0.30.3 / consolidated-r1，设计状态仍为 Proposed |
| 正式门 | G0 REVIEW_PENDING、G1 **NOT_READY**、G2/G3/G4-QEMU/G5-ARCH NOT_RUN（未改动） |
| G1-IF-01 | 8 个 gap 全部 OPEN（未改动）；本候选只针对 `positive_negative_vectors` 与 `independent_oracle` 两个 OPEN 项 |
| 设计文本 / 合同 JSON / manifest / SHA256SUMS | 未改动 |
| 默认调度语义 / 内核候选代码 | 未改动；没有新增或修改 Rust 代码，没有改 `BUSINESS_MASK`、资格断言或默认开关 |
| 正式 TestRegistry / Verdict | 未创建、未写入、未修改；没有分配新 test id，没有任何正式 PASS |
| 运行门 | 未运行 QEMU、实体、Chromium 或全 workspace 构建；本次只有纯 Python 宿主脚本与 `git cyx-run` |
| 本候选产物 | 仅作为可审查的闭合材料：`tools/g1_if01_cpu_qualification_oracle.py`、`tools/g1_if01_cpu_qualification_vectors.json`、`tests/host/test_g1_if01_cpu_qualification_oracle.py` |

**两个 gap 仍然是 OPEN。** 按 freeze register 的 `exit_condition`，正式闭合还需要所有者给出精确、版本化且有散列绑定的规范与正反例、独立复核结果及绑定对象版本/依赖的批准记录；这些都不由本候选产生，也不能由本脚本的退出码 0 推导。

## 2. 来源绑定（从当前设计文本/JSON 取得字段）

脚本启动时强制重算下列文件的 SHA256 并核对向量里逐字引用的设计锚点；散列或锚点任何漂移都会以退出码 2 拒绝（`DESIGN_SOURCE_HASH_MISMATCH` / `DESIGN_ANCHOR_MISSING`），需要重新绑定和复核。

| 来源 | 当前 SHA256 | 用到的设计位置 |
| --- | --- | --- |
| [F01 原生启动与平台 HAL](../design/v0.30.3/分册/F01_原生启动与平台HAL.md) | `49f7db1353681c4f1b860e957b6b6056702e538662bf31d264e14d980191efd7` | 第 233 行 CPU0 普通业务/ISA-ABI/代码 ACK/健康；239 行 guest pause/steal 缺失标 UNKNOWN 不填零；302 行恢复上线重验时基与资格；243 行待验收场景 |
| [F02 CPU 调度与进程管理](../design/v0.30.3/分册/F02_CPU调度与进程管理.md) | `0bfba09fa29521d01eb706319b42163edab16b96a197e0b1348b127c9277e195` | 第 70 行 `Eligible(t)=A∩affinity(t)∩feature_compatible(t)∩partition_allowed(t)`、`A=online∩healthy∩admitted`、CPU ID 不透明；83 行唯一所有权提交与 owner_epoch；675 行 suspect/offline/quarantined/draining 拒新运行；719/777 行迁移顺序与累计消费保持；775 行唯一归账、跨核相加、steal 不算 Guest CPU、墙钟等待分开 |
| [F12 并发机制与分片资源账本](../design/v0.30.3/分册/F12_并发机制与分片资源账本.md) | `67f9d6b71f01b1377015ba6467e83d065093e97071868635cd3f798a2d2fa48b` | 第 35 行代际空间耗尽停用且不回绕/不复活；384 行派发前预扣、跨核消耗在同一授权下相加、墙钟与执行分列、未知计量保留义务不得按零释放；386 行执行区间核对 CPU 身份/代际/任务/授权/周期/结算、避免重复或漏计 |
| [02 架构决策与接口契约](../design/v0.30.3/02_架构决策与接口契约.md) | `77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489` | 第 56 行版本化资格快照、派发前重验、未知能力不承诺、空资格拒绝或明确挂起 |
| [freeze_register.json](../design/v0.30.3/contracts/g1/freeze_register.json) | `525a4407f6425a4450241a6ca0c373edc96997b4e980550e01932fd8400a66cd` | `G1-IF-01`、两个 gap 的 `required_artifact` 原文与当前 `g1_status=NOT_READY`、8 个 `OPEN` 状态；脚本核对状态未漂移 |
| [profile_candidate.json](../design/v0.30.3/contracts/g1/profile_candidate.json) | `1cc46bb464b02ee75f66d0f8d72ccff222bf065c3def0dbc06b4cb4162b7d57b` | 仅读取并确认 `eligible_cpu_count`、`accounting_period_ns`、`cpu_budget_total_ns`、`recovery_cpu_reserve_ns` 等参数为 `UNBOUND`/`null`；**不使用任何参数值** |
| [manifest.json](../design/v0.30.3/manifest.json) | `59fbfea03b49b5e29b12cbf8711e048388b111911d173019340179fae5ac34c4` | 核对 version=V0.30.3、revision=consolidated-r1、status=Proposed，且上述来源文件的清单散列与绑定一致 |

向量 JSON 的 `field_sources` 把每个模型字段对应到上述原文；没有引入未由当前设计锚定的字段值。

### 2.1 候选字段名（宿主模型词汇，不是冻结 wire 布局）

| 宿主模型字段 | 设计锚点 | 判定 |
| --- | --- | --- |
| `online` | F02 70、675 | 仅 `ONLINE` 合格；`DRAINING/OFFLINE` 失败；`UNKNOWN` 单列 `ONLINE_UNKNOWN` |
| `health` | F02 70、675；F01 233 | 仅 `HEALTHY` 合格；`SUSPECT/UNHEALTHY/QUARANTINED` 失败；`UNKNOWN` 单列 |
| `admission` | F02 70 | 仅 `ADMITTED` 合格；`UNKNOWN` 单列 `ADMISSION_UNKNOWN` |
| `pause` / `revalidation_pending` | F01 239、302 | `PAUSED` 或 `UNKNOWN` 不合格；恢复后仍需 `REVALIDATION_REQUIRED=false` |
| `generation` / `generation_slot_exhausted` | F01 233；F12 35 | generation 必须为正且未耗尽；耗尽停用，不回绕、不复活旧键 |
| `code_acks` | F01 233；F02 771 | 任务所需代码代际 ACK 不在集合内即 `CODE_GENERATION_ACK_MISSING` |
| `features` | F02 70、771 | 任务所需 feature 必须是 CPU 的子集，否则 `FEATURE_INCOMPATIBLE` |
| `affinity` | F02 70；F01 233 | `null` 表示无可选约束；显式集合不含该 CPU 则 `AFFINITY_EXCLUDED`；空集合不是“无约束” |
| `partitions` / `partition` | F02 70 | 任务 partition 必须被 CPU 接受，否则 `PARTITION_REJECTED` |
| `owner` / `owner_epoch` / 迁移步骤 | F02 83、719、777 | 同一任务任一时刻至多一个 owner；迁移先预留目标、关源派发、取得停止证明令牌，再原子提交并把 owner_epoch 加一 |
| CPU 计费区间 / grant / 周期 | F02 775；F12 384、386 | 每段执行只计一次；跨核在同一 grant 下相加；墙钟等待/steal 不计 Guest CPU；未知计量保留义务且不得安全重发 |

这些名称只是未冻结的宿主模型字段；`encoding_and_compatibility`、`finite_capacity` 等其它 gap 仍独立 OPEN，本候选不声称任何字节布局、位宽、上限或 profile 数值已冻结。

## 3. 独立判定器设计

`tools/g1_if01_cpu_qualification_oracle.py` 是独立于 Rust 候选实现的纯 Python 标准库脚本（导入集合仅 `argparse/collections/hashlib/json/pathlib/sys`）：

* 不编译、不导入、不读取内核/Rust 候选代码，也不依赖内核构建、QEMU 或设备；
* 输入只有本向量 JSON 与当前设计文本/合同 JSON；文件散列与字面锚点必须通过；
* 包含三个互相独立的小模型：CPU 资格（Eligible 集合）、owner 轨迹（唯一 owner/迁移顺序/代际重验）、CPU 计费守恒；
* 对未知状态一律 fail-closed（`UNKNOWN` 不等于 true，也不按零处理）；稀疏 ID 只用不透明整数集合比较，不把 CPU 编号当位位置；
* 支持 `--judge-owner-trace FILE` / `--judge-billing-trace FILE` 对以后产出的单条轨迹做同语义判定，输出仍标 `PREPARATION_ONLY` / `NOT_RUN` / `formal_gate_effect: none`。

### 3.1 退出码（沿用 F15 文档中的准备校验约定）

| 退出码 | 含义 |
| --- | --- |
| 0 | 准备材料、来源绑定和全部向量期望一致；**不代表正式 PASS，G1 仍为 NOT_READY** |
| 2 | 输入无效、声明冒用正式结果、来源散列/锚点漂移、profile 参数不再 UNBOUND、或任一向量期望失败 |
| 3 | 判定器自身内部异常（预期不应出现） |

### 3.2 不得硬编码 profile 数值

向量里的 CPU ID、generation、grant/period 号和 `*_units` 全部是明确声明的有限抽象模型符号，**不是** DeploymentProfile 或 Budget 值，不填任何 UNBOUND 参数，也不关闭 finite_capacity。脚本只读取 profile 候选文件来确认相关参数为 `UNBOUND`/`null`，输出 `values_used_by_vectors: false`；向量声明 `parameters_from_profile_used: []`。即使把 profile 重新绑定散列后写入一个 `BOUND` 值，判定器也会以 `PROFILE_PARAMETER_NO_LONGER_UNBOUND` 退出 2，必须先重新评审重新绑定，不会静默消费。

### 3.3 独立判定器覆盖的三类不变量

1. **资格有效**：每个 CPU 必须同时满足 online、healthy、admitted、非 guest pause、恢复已重验、generation 有效未耗尽、代码代际 ACK、feature、可选 affinity/partition 约束；任一 UNKNOWN 都不合格；空 eligible 集合明确拒绝，不回退到 CPU0。
2. **唯一 owner**：一个任务同一时刻只能有一个 owner；`dispatch` 在已有 owner 时是 `DUPLICATE_OWNER`；迁移只接受到“目标预留 → 关闭源派发 → 源停止证明令牌 → 原子提交 owner + owner_epoch 单调加一”的顺序；提交时重验目标资格与 CPU 代际；未证停止不得在目标执行。**这里的 `stop_proof` 只是合成轨迹里的逻辑令牌；实体停止仍按 gap 原文“实体停止另证”，本判定器不做物理停止证明。**
3. **CPU 计费守恒**：按 (CPU,generation) 的 tick 区间不得重叠（`CPU_TICK_DOUBLE_CHARGE`）；同一任务同一周期的 wall 区间不得重叠（`WALL_OVERLAP_DOUBLE_EXECUTION`）；EXEC 的 units 必须等于 tick 长度；WAIT/STEAL 的 units 必须为 0（`NON_EXECUTION_BILLED_AS_CPU`）；同一 grant 的已知消费必须与结算一致、不得超授权、不得在迁移后新建同任务同周期 grant 来重置预算；跨 CPU 消费在同一授权下相加；未知计量必须保留且 `safe_to_reissue=false`（按零释放或重新发许可被拒 `UNKNOWN_METERING_RELEASED`）。

## 4. 可执行向量清单

`tools/g1_if01_cpu_qualification_vectors.json` 共 **61** 条向量（31 资格、16 owner 轨迹、14 CPU 计费），`coverage` 把每个必测标签绑定到正/负向量并给出正负数量断言：

| 必测标签 | 正/负向量数 | 代表向量 |
| --- | --- | --- |
| 单核 `single_core` | 1 / 1 | `PN-SINGLE-01` 唯一 CPU 合格；`PN-SINGLE-02` 单核 draining 空资格拒绝 |
| CPU0 业务 `cpu0_business` | 2 / 1 | `PN-CPU0-01/02` CPU0 以普通主体资格承载业务；`PN-CPU0-03` CPU0 不能绕过 UNKNOWN 准入 |
| 稀疏 ID `sparse_cpu_id` | 2 / 1 | `PN-SPARSE-01/02` 17/4093/3 原样保留；`PN-SPARSE-03` 不存在的 1024 不回落 CPU0 |
| 空资格 `empty_eligibility` | 0 / 3 | 无 CPU、全 offline/unhealthy、显式空 affinity 都 `REJECT_EMPTY_ELIGIBILITY` |
| 代际耗尽 `generation_exhaustion` | 2 / 5 | `PN-GEN-01/02/03`、`OT-GEN-*`、`BT-GEN-12` 耗尽不回绕、旧 token 拒绝、已耗代际不可计费 |
| guest pause `guest_pause` | 3 / 3 | `PN-PAUSE-01..05`、`OT-PAUSE-01` 暂停/UNKNOWN 排除、恢复后重验、暂停不阻塞其它 CPU |
| unknown `unknown_health_online_admission` | 1 / 3 | health/online/admission 各自 UNKNOWN 被单列拒绝，其余合格 CPU 仍可用 |
| unaffinity `unaffinity` | 1 / 2 | `PN-AFF-01` 亲和集合越界拒绝；`PN-AFF-02` null 表示无约束 |
| partition 拒绝 `partition_rejection` | 1 / 1 | `PN-PART-01` 分区不允许即排除；`PN-PART-02` 分区只选中允许它的 CPU |
| 唯一 owner `unique_owner` | 2 / 14 | `OT-MIGRATE-01` 完整合法迁移；`OT-DUP-01`、`OT-STOP-01`、`OT-CLOSE-01`、`OT-PROOF-01`、`OT-PAUSE-01`、`OT-REVAL-01`、`OT-EPOCH-01`、`OT-GEN-01/02/03`、`OT-OLD-DISPATCH-01` 等 |
| CPU 计费守恒 `cpu_billing_conservation` | 2 / 12 | `BT-CONSERVE-01` 跨 3 核 4+3+3=10；`BT-MIGRATE-ACCUM-02` 迁移+WAIT/STEAL 只计 EXEC 共 10；`BT-*` 覆盖 tick 重复、wall 重叠、grant 重置、超授权、未知计量释放、steal/wait 计费、计量不一致、耗尽代际、漏计与超释放 |

另外覆盖了生命周期健康态（suspect/quarantined）、admission rejected、代码代际 ACK 缺失与 feature 不兼容的正反向量；所有向量都带 `id`、`kind`、`expect` 与（负向时）期望错误码。

## 5. 实际运行与退出码（仅工作树内 `git cyx-run`）

在 worktree 根目录执行：

```sh
git cyx-run python3 tools/g1_if01_cpu_qualification_oracle.py
git cyx-run python3 -B -m unittest tests.host.test_g1_if01_cpu_qualification_oracle -v
git diff --check
```

观察结果：

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 tools/g1_if01_cpu_qualification_oracle.py` | **0** | `status=PREPARATION_ONLY`、`formal_verdict=NOT_RUN`、`formal_gate_effect=none`、`g1_gate=NOT_READY`；7 个源文件/20 个锚点绑定通过；61/61 向量期望通过；profile 参数 UNBOUND 且未使用 |
| `git cyx-run python3 -B -m unittest tests.host.test_g1_if01_cpu_qualification_oracle -v` | **0** | 14 tests OK（约 0.5 s） |
| `git diff --check` | **0** | clean |

宿主测试内含的负对照（均为独立子进程实测退出码 2）：篡改正向期望、篡改负向期望、篡改计费负向期望、移除设计锚点、设计文档漂移、重新绑定散列后的 profile `BOUND` 值、声明 `formal_verdict=PASS`、以及传入选定负向 owner/billing 轨迹给 `--judge-*`。测试还解析判定器 AST 断言只导入标准库，并断言注册表中两个 gap 仍为 OPEN、`g1_status=NOT_READY`。

## 6. 仍 OPEN 的 gap / blocked 清单

`positive_negative_vectors` 与 `independent_oracle` 按 freeze register 仍是 **OPEN**，因为以下退出条件尚未由所有者完成，本候选不能替代：

1. F01/F02 所有者需把资格字段、状态机、编码/位宽/容量和 profile 实际数值冻结为"精确、版本化且有散列"的规范；当前 `semantic_fields`、`encoding_and_compatibility`、`finite_capacity`、`lifecycle_and_linearization`、`authority` 等仍 OPEN，profile 的 14 个参数仍 UNBOUND。
2. 本候选是 **宿主抽象模型**，不是从真实调度器产生的轨迹，也不是正式 `TestRegistry`/Verdict 条目；没有分配新测试 ID，没有 PASS 记录结构，也没有把结果写入 `records.json` 或任何 contract/gate 文件。
3. 资格快照/发运路径尚未接线；没有原生 trace、QEMU/实体运行、没有实体停止证明，也没有 `实体停止另证` 要求的独立证据；`stop_proof` 仅是合成逻辑令牌。
4. 缺少所有者对这份向量/判定器对象版本（含源散列）的批准记录及独立复核结果；`exit_condition` 明确需要“批准记录绑定该对象版本及依赖”。
5. `SPEC` 的全部适用原件仍须保留；本候选的有限合成值不得写回 DeploymentProfile，也不得据局部模型结果提升任何 G0/G1/G2/G3/G4-QEMU/G5-ARCH 门。

因此本子任务结论为 **prepared（可审查候选，非 blocked 的空改动）**：产出可执行的独立 oracle 与 61 条向量、负对照宿主测试和实现说明，但两个 G1-IF-01 缺口仍保持 OPEN，不能宣称正式 G1 通过。
