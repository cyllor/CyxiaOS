# G1-IF-01 `lifecycle_and_linearization` 缺口闭合准备（候选 r1，未冻结）

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-04-lifecycle-20261219`
- 分支：`work/a09-04-lifecycle-20261219`
- 起点：`fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 设计快照：V0.30.3 / consolidated-r1 / Proposed；manifest 记录 G0 `REVIEW_PENDING`、G1 `NOT_READY`、G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`
- 产物性质：**准备材料，不是规范冻结，不是正式 G1 通过声明，不改变默认调度语义。**
- 本文不修改 `docs/design/`、`contracts/g1/`、manifest、门状态或任何默认调度路径。

## 0. 结论摘要（供审阅）

1. 本材料把 **CPU 观测态/有效生命周期类**、**资格快照** 和 **所有权代际 `owner_epoch`** 分开定义。
   资格快照只回答"这一刻，哪些 CPU 可以接收新派发"；`owner_epoch` 只回答"这个逻辑对象当前有效执行所有者是哪一任期"；
   二者都不是"旧 CPU 已经停止"的证明。
2. "**无可靠停止证明不得转移旧 owner**" 的表达是：
   - 观测到 `SUSPECT`/`DRAINING`/`OFFLINE`/`HARD_FAIL`/`UNKNOWN` 时，发布的资格快照让该 CPU 代际拒绝新派发；
   - 但在成功提交转移之前，`owner_epoch` **不增加**、旧所有者与旧位置不变、旧义务与相关页/TLB/DMA/在途引用的保留不变；
   - 只有受保护的 `StopProof` 绑定到 `boot_epoch + cpu_id + cpu_generation`（以及对象范围与旧 `owner_epoch`）、
     全部 CPU 依赖引用已排空或被隔离、目标 CPU 通过新快照资格门，才在唯一线性化点 `LP-T` 原子上调 `owner_epoch` 并更换位置；
   - 超时、离线观测、`SUSPECT`、`DRAINING`、`UNKNOWN` 或目标 CPU 有资格，均不能代替停止证明。
3. `ONLINE / DRAINING / SUSPECT / OFFLINE / HARD_FAIL / UNKNOWN` 的区别、`OFFLINE` 与 `RETIRED` 的区别以及
   "计划下线"与"硬故障"的区别见 §3；线性化点与竞态结果见 §4；`owner_epoch` 谓词见 §5；
   CPU0 失联、热插拔、Guest pause 的边界见 §6。
4. 给出 8 个正向、13 个反向候选验收向量（§7），以及必须由 F01/F02/F12 签核的未决项（§9）。
   本文只是缺口闭合材料之一：`G1-IF-01` 的 `lifecycle_and_linearization` **仍为 OPEN**，
   另七类缺口也未因本文关闭；正式冻结还要求规范散列、独立复核、适用判定和批准记录绑定对象版本及依赖。

### 0.1 读取的设计与合同基线

| 来源 | 关键位置 | 本文使用的事实 |
| --- | --- | --- |
| 01 总体架构设计 | `01_总体架构设计.md:209-221`（§11 CPU 生命周期与服务恢复） | DRAINING 先禁新派发再等待迁出；SUSPECT/QUARANTINED 不等于资源已释放；重新上线须新 generation、自检与配置准入；无 ACK 视为 UNKNOWN。 |
| 01 总体架构设计 | `:339`（14.3 版本字段）、`:345`（14.5）、`:347`（14.6） | `cpu_generation`、`topology_epoch`、`config_epoch`、`authority_epoch`、`owner_epoch`、`object_generation` 各自独立；ATTACH/DETACH 不改变 owner/authority 代际；分片不得以 CPU 号等同。 |
| 02 架构决策与接口契约 | `:56`、`:74`、`:264-267`、`:281`、`:317` | G1-IF-01 资格接口与所有者；版本字段语义；迁移按源停止、唯一执行所有权交接和 `owner_epoch` 推进。 |
| F01 原生启动与平台HAL | `:229`、`:231`、`:233`、`:239`、`:243` | CPU 身份/拓扑/配置代际分开；CPU 自检、原子发布；热移除先 drain、停新派发、取得可信停止与引用证明再退休；CPU0 只是参考命名；Guest 暂停/steal 缺失标 UNKNOWN。 |
| F02 CPU调度与进程管理 | `:70`、`:72`、`:83-84`、`:86`、`:88`、`:685`、`:694-696` | `A = online ∩ healthy ∩ admitted`；缺 ACK 的 CPU 为 SUSPECT；迁移先预留、关闭源派发、确认唯一执行所有者已停止再切换 `owner_epoch`；预算/债务/周期锚点随任务保留；LifecycleFence 与任务状态机。 |
| F12 并发机制与分片资源账本 | `:35-37`、`:73`、`:171`、`:185`、`:191-193`、`:209`、`:213`、`:217` | 任务至多一个运行所有者；超时不等于停止；`owner_epoch` 与引用栅栏；转移记录绑定世代；一致观测、失联保留 UNKNOWN、不按旧额度扩容。 |
| F13 统一安全底座与审计 | `:777-793`（§13.12.3） | RecoveryProof 段按 `(boot_epoch,cpu_id,cpu_generation)` 保留；正常下线先 writer fence 和一致快照；无法取稳定段标缺失/UNKNOWN。 |
| `contracts/g1/freeze_register.json` | `:515` 起，G1-IF-01 `gaps[lifecycle_and_linearization]`（`:563-569`） | 该缺口 `status=OPEN`；退出要求是"所有者给出精确、版本化且有散列的规范和正反例；独立复核与适用判定通过，批准记录绑定该对象版本及依赖"。 |
| 03 需求与验收追溯矩阵 | `:552`（REQ-303-01）、`:762`（V302-UT01）、`:772`（V302-IT03）、`:822-823`（A01/A02）、`:928`（SEC-P06） | 统一 CPU、预算守恒、热插拔、CPU0 业务、suspect/draining/offline/quarantined 不接新任务的验收来源。 |
| 04 实施阶段与开放事项 | `:19` 正式门、`:148-159` WP 切片、`:307-309` G1 准备包/工作流 | WP-03/WP-04 及 G1 准备边界；本文不替代正式门或 WP 实现。 |

本文引用的候选模型是 F02 候选 `crates/kernel-core/src/security/unified_cpu.rs`
（sha256 `76c4d3490fe8f933cddd128705e3ad25cfa74a192c25d21e155e8800c28c0595`，535 行；
候选测试 `v0303_unified_cpu_eligibility.rs` sha256 `7208ad91738875d48299c22a2f9da62c81ce2158be533f6cf937a38615efcfc5`）。
它**不在**本工作树起点 `fb6e0482` 的树中，本工作树也没有改动或复制该模型；本文只把它当作语义参照。
该候选自述是 "model-layer candidate, not a production cutover"，`EligibleCpu` 明确不是派发凭据
（`unified_cpu.rs:15-32`、`:365-376`）。本工作树的文档哈希记录见 §10。

## 1. 范围、非目标与不可越过的边界

### 1.1 范围

本文只准备 `G1-IF-01` 的 `lifecycle_and_linearization` 一类缺口所需的语义候选：

- `online/suspect/draining/offline/hard-fail/unknown` 的准确定义及有效分类；
- 计划下线与硬故障分别建模的状态机，禁止新派发、保留旧义务、不自动转移 owner；
- 每个关键状态转换和所有权转移的线性化点及并发生效顺序；
- "无可靠停止证明不得转移旧 owner"在资格快照/`owner_epoch` 上的谓词表达；
- CPU0 失联、热插拔、Guest pause/steal 的边界；
- 正反向验收向量及待 F01/F02/F12 签核的未决项；
- 一个不接生产路径的 host 候选模型/测试（§8），文件与命令见该节。

### 1.2 非目标与不变量

- **不改**默认调度语义、CPU 资格判定、`signed_business`、原生 worker 或任何生产路径。
  不改 `BUSINESS_MASK`、不删除 CPU0 断言、不默认启用统一 CPU 调度；不实现 WP-03/WP-04。
- **不改** `docs/design/`、`contracts/g1/`、manifest、正式门、批准记录。
  G1 仍 `NOT_READY`，八项 gap 仍 `OPEN`，运行验收仍 `NOT_RUN`。
- **不冻结**字段宽度、端序、对齐、最大元素数或 wire encoding；这些属于 `encoding_and_compatibility`，
  本材料只用语义字段。文中出现的 `u64`/`u32` 仅为说明，不是编码结论。
- **不声称**经过原生/实体/QEMU 验证。host 模型只验证本文写出的抽象转移与条件，不证明弱内存序、
  缓存/TLB 可见性、真实 CPU 停止、真实 DMA 隔离或 LL/SC 原子性。
- 不覆盖 `G1-IF-01` 的 `semantic_fields`、`authority`、`encoding_and_compatibility`、
  `finite_capacity`、`positive_negative_vectors`、`independent_oracle`、`migration_and_retirement`
  七类缺口的正式闭合。这里有重叠内容只是准备材料，不能据此改状态。

## 2. 术语、口径与"三个不同的问题"

| 术语 | 本文候选含义 | 易混淆点（禁止互为替代） |
| --- | --- | --- |
| `boot_epoch` | 一次启动实例的单调、非回绕标识。 | 不是 `cpu_generation`、`owner_epoch` 或 `profile_generation`。 |
| `CpuId` | 不透明、非负的 CPU 定位标识；可稀疏、可非零起始，`0` 无特权。 | 不授予角色、权限、优先级、分区或所有权；不能反推任务/分片/服务 owner。 |
| `cpu_generation` | 单个 CPU 实例生命周期的代际；上线/重建时分配且非零；旧代际不能复用，耗尽不回绕、不复活旧键。 | 不是拓扑或配置代际；不是 `owner_epoch`；暂停通常不自动更换它（见 §6.3）。 |
| `profile_generation` | 一份不可变资格快照的单调代际；每次发布新的观测快照就推进。 | 不是 `topology_epoch` 或 `config_epoch`；健康/准入观察变化也可推进它。 |
| `topology_epoch` | 已提交且生效的拓扑（CPU ID 集合、CPU 数、放置相关结构等）的代际。 | 配置 commit 不等于 APPLY；热插拔 intent/prepare 不推进它（F01:229、03:772）。 |
| `config_epoch` | 已发布配置的代际；由配置提交门推进。 | 不可与 `profile_generation` 或 `owner_epoch` 混用；ATTACH/DETACH 本身不推进它（01:345）。 |
| `owner_epoch` | 每个逻辑所有权对象（任务、服务、委托/资源所有权项）当前有效执行/所有权任期的单调、非零代际。 | 不是能力代际、`object_generation`、`authority_epoch`、CPU 号或拓扑代际；仅由成功的 owner 转移/重建提交推进（F02:83、F12:185/191）。 |
| `object_generation` | 防对象槽复用/旧句柄误指新对象的代际。 | 与 `owner_epoch` 独立；对象槽复用不能替代所有权任期。 |
| 资格快照 `S` | 一份受保护、不可变、有限观测集，带 `profile_generation`；逐 CPU 记录 `(cpu, cpu_generation, online, health, admission, isa, partition)`，并在受保护适配器中绑定 `topology_epoch`/`config_epoch`（字段形状待签核）。 | 快照只说明"在这一观测下哪些 CPU 过哪些门"；**不是授权、不是预算预留、不是停止证明、不是 owner 表**。 |
| `EligibleCpu` | 候选 `UnifiedCpuProfile::authorize` 的交集结果，携带 `version/profile_generation/cpu_generation`。 | 候选代码自述不是 authority object，"reserves nothing, grants no capability"；不得把它当 dispatch token（`unified_cpu.rs:365-376`）。 |
| 旧义务（old obligation） | 已在 LP-D 之前/之时受理的派发票据与在途执行、已消费预算与债务、周期锚点、已提交的持久副作用/完成/审计记录，以及尚未收尾的页、TLB、DMA、IRQ/计时器引用。 | 不因迁移、服务重启、CPU 下线或 `owner_epoch` 改变而消失、重置或改键；只能由真实完成或原协议的可靠取消结清；UNKNOWN 仍保留。 |
| `StopProof` | 由获准本地平台管理/恢复权威签发的受保护停止/复位/隔离证据，绑定 `boot_epoch`、`cpu_id`、`cpu_generation` 及适用时的对象/旧 `owner_epoch`。具体证明种类逐后端待冻结。 | 超时、离线观测、`SUSPECT`、无心跳、WFI、Guest 自述、任务请求、ATTACH/DETACH 均不是证明；证明也不是一次一般授权的替代品。 |

### 2.1 三个问题必须分开

1. **"这一台 CPU 现在能不能接收新派发？"** → 资格快照 + 请求类型/亲和/特性/分区交集；候选模型
   `A = online ∩ healthy ∩ admitted`、`Eligible = A ∩ affinity ∩ feature_compatible ∩ partition_allowed`（F02:70）。
   结果只授予"此刻可以尝试在 LP-D 受理一张票据"，而非已经执行。
2. **"某个逻辑对象的执行所有者和任期是谁？"** → `OwnerRecord` 的 `(owner_epoch, location, state, no_new_dispatch)`。
   只有 LP-T 才能改变 `owner_epoch`/位置；LP-D 必须重验它。
3. **"旧执行者是否已经不可能再执行/访问这些资源？"** → 受保护的 `StopProof` + 引用/TLB/DMA/IRQ 证据 + LP-R。
   它和问题 1 的答案没有蕴含关系：CPU 不接收新派发，不等于旧所有者已停；也不等于可以回收资源。

`EligibleCpu` 只能支持问题 1 的一个观测结果；问题 2/3 必须由独立的受保护门回答。

### 2.2 候选模型的已知缺口（不修改它）

`unified_cpu.rs` 已表达：`CpuId` 不透明、CPU0 普通、非零/不重复与代际检查、
`CpuOnlineState::{Online,Offline,Unknown}`、`CpuHealthState::{Healthy,Unhealthy,Draining,Suspect,Unknown}`、
`CpuAdmissionState::{Admitted,NotAdmitted,Unknown}`、已知/未知 ISA 能力、亲和与分区交集，以及全部 fail-closed denial。
它**没有**表达：状态转换事件与权限、`topology_epoch`/`config_epoch` 绑定、owner 表与 `owner_epoch`、
`no_new_dispatch` 栅栏、`StopProof`、引用/TLB/DMA 收尾、旧义务账本、退休提交、暂停/steal 语义。
本文为这些补语义候选；是否需要把其中字段加入该候选类型或另一个受保护适配器，由 F01/F02/F12 签核后决定。
不能因为候选枚举中有 `Draining`/`Suspect` 就认为完整生命周期已冻结。

## 3. CPU 生命周期：定义、分类和转移

### 3.1 原始观测轴与有效生命周期类

候选 `UnifiedCpuRecord` 的原始轴必须保持独立：

- `online ∈ {Online, Offline, Unknown}`；
- `health ∈ {Healthy, Unhealthy, Draining, Suspect, Unknown}`；
- `admission ∈ {Admitted, NotAdmitted, Unknown}`；
- `isa ∈ {Known(classified), Unknown}`，以及请求的 `required_features`、亲和、分区；
- 非零且匹配的 `profile_generation`/`cpu_generation`。

候选 `authorize` 的拒绝顺序是：profile 代际 0/过期 → cpu 代际 0 → CPU 查找 → cpu 代际匹配 →
online → health → admission → ISA → affinity → partition；返回第一个失败原因（`unified_cpu.rs:461-534`）。
本文的"有效生命周期类"是用于状态/所有权判断的派生标签，**不改变**这个 gate 顺序。

有效生命周期类的候选定义（均为 fail-closed 观察分类，不是 permission 对象）：

| 有效类 | 观测定义 | 新派发 | 旧义务 / owner 影响 | 允许的下一步 |
| --- | --- | --- | --- | --- |
| **ONLINE** | 同代际快照中 `Online ∧ Healthy ∧ Admitted` 且无关闭栅栏；请求相关的 ISA/亲和/分区门另行判定，不改变有效类。 | 可进入 LP-D（仍需 `owner_epoch`/owner 表门）。 | 正常执行与记账。 | `ONLINE → DRAINING`（平台管理提交）；突发失联→SUSPECT；故障→HARD_FAIL；观测缺失→UNKNOWN。 |
| **DRAINING** | `health = Draining`（由受保护平台管理入口以计划下线/放置迁出提交）；CPU 仍有可信 online 观测。 | **禁止**。 | 旧义务、消费、债务、周期锚点保留；`owner_epoch` 不因 DRAINING 自动推进；已受理票据是旧义务。 | 只有 `StopProof` + 引用排空后经 LP-R 才可 OFFLINE；无证明不得退休、不得释放。 |
| **SUSPECT** | 未收到当前 `cpu_generation` 的静默/停止 ACK（或等价 liveness 证据缺失）；旧执行可能仍在运行或稍后恢复。 | **禁止**。 | 旧所有者与旧位置不变；旧 `owner_epoch` 不变；相关页、DMA、在途引用和所有旧义务**保留**；**不得**因超时推定停止。 | 仅在受保护证据后走 proof→OFFLINE/RETIRED；重新上线要新 generation/自检/准入；不得直接回 ONLINE。 |
| **OFFLINE** | 正面的离线观测（`online = Offline`）或计划 drain 到达平台离线；**不等于**已获停止证明，也不等于可回收。 | **禁止**。 | 旧 owner、旧义务与资源仍可能保留；仍需 `StopProof`/引用证据才可转移或 LP-R。 | 经 LP-R 的 `StopProof` + 全部引用证据可 → RETIRED；重新上线必须新 `cpu_generation`。 |
| **HARD_FAIL** | `health = Unhealthy` 或受保护硬故障/总线/执行故障通知；可能是"online 但带病"，CPU 可能仍在执行/发起 DMA。 | **禁止**；按失败 CPU 隔离，不能再信任其自报 ACK。 | 立即 quarantine（不派发，但非释放）；旧 owner/`owner_epoch`/旧义务/资源保留；不得自动转移或回收。 | 仅外部复位/停止/隔离证明 + 引用证据 → OFFLINE/RETIRED；重新上线新 generation、自检、配置准入。 |
| **UNKNOWN** | 任一所需观测缺失、不可信、过期，代际为 0/不匹配，或快照不存在；没有可信结论。 | **禁止**。 | 不推断在线/离线、不推断已停、不推进 `owner_epoch`、不释放。 | 仅由新的受保护观测/快照清晰化；纯观测空白可在没有 close/fault 事件时由新快照恢复；**超时/失联必须落 SUSPECT，不能以"未知"为名恢复**。 |
| **RETIRED** | 已通过受保护退休提交、全部停止与引用证据齐备的终态记录（不是原始枚举值）。 | **禁止**；`cpu_generation` 不再可用。 | 旧代际的旧义务教育/审计仍按其键保管；不能回到 ONLINE。 | 仅登记新 `cpu_generation` 的新 ONLINE 记录；容量只有到 RETIRED 才可重新计为可用。 |

补充约定：

- **优先级**：若一个记录同时含多个失败轴，有效类按 fail-closed 语义判定：
  不可信/缺失 → `UNKNOWN`；否则 `HARD_FAIL` → `SUSPECT` → `OFFLINE` → `DRAINING` → 已准入的 `ONLINE`。
  对单个派发请求的拒绝原因仍按候选 gate 顺序给出（例如 `online=Offline` 会先返回 `Offline`），
  这不改变其有效隔离类 `HARD_FAIL` 可能仍需先取证的事实。
- **`admission = NotAdmitted`** 是部署/配置准入拒绝，不是 CPU 硬件生命周期故障。它禁止新派发，
  但不自动改变 `owner_epoch`、不释放旧义务；重入需受保护配置提交和重新资格检查。
- **ISA 未知/不兼容、亲和/分区不许** 是请求相关或能力门，不是 "CPU 坏了"；同样只拒绝相应派发，
  不构成转移或回收依据。`CpuIsaCapability::Unknown` 仍必须 fail-closed 拒绝所有请求（候选已有测试）。
- **`QUARANTINED`**（01:217、F02:675）在本文中是一个"不派发"的受保护隔离叠加标志/状态，不是可释放资源的同义词；
  `HARD_FAIL`/`SUSPECT`/`UNKNOWN` 均可被隔离。不得将 quarantine 当作 `RETIRED` 或提前归还页/DMA。
- **没有 `online=Online` 的 `SUSPECT`/`HARD_FAIL` 与 `OFFLINE` 的优先级** 由 F01/F02 签核；
  这里明确：任一非 `ONLINE` 类都禁止新派发、不得自动转移或释放，所以优先级只影响标签与审计，不改变安全结果。

### 3.2 计划下线与硬故障分别建模

| 维度 | 计划下线（planned offline） | 硬故障（hard fail） |
| --- | --- | --- |
| 触发者 | 获准本地平台管理入口的受保护提交（不是任务/CPU 号/模型/可选控制面）。 | 硬件/平台故障通知、超时后的 liveness 缺失（落 SUSPECT）或受保护健康观测。 |
| 起点 | 明确选择 `DRAINING`；先关闭新派发再迁出。 | `SUSPECT` 或 `HARD_FAIL`；不假设 CPU 能配合。 |
| 旧所有者 | 只在每对象协议中关闭源派发、等待其完成/迁出；仅在有 `StopProof` 后 LP-T 推进。 | 旧所有者仍可能执行/写/发 DMA；一律保留；不得信任其自报停止。 |
| 资源 | 引用/TLB/DMA/IRQ/计时器收尾之后才 LP-R 退休；未完成则保持 DRAINING/SUSPECT 和保留。 | 同左，且必须先有外部复位/停止/隔离证明；超时绝不释放。 |
| 重新上线 | 新 `cpu_generation` + 自检 + 预留（元数据/栈/完成/恢复额度）+ 配置准入；不得同代际平面复活。 | 同左，另需故障诊断/复位证据；旧 `cpu_generation` 永不复活。 |
| 关键禁止 | 用 "drain 完成" 代替 `StopProof`；把 topology/config commit 当 APPLY。 | 把 `Offline`、心跳缺失、超时、quarantine 当停止或容量释放。 |

### 3.3 状态转移候选表

记 `LP-S` 为资格快照发布、`LP-O` 为在线登记/发布、`LP-D` 为新派发受理、`LP-T` 为 owner 转移提交、
`LP-R` 为退休/释放提交。它们的完整定义见 §4。

| ID | 转移（有效类） | 触发与前提 | 权限与线性化点 | 不得发生 / 失败保留 |
| --- | --- | --- | --- | --- |
| T1 | 未登记/BOOT_VERIFY → ONLINE | 分配新非零 `cpu_generation`；硬件能力/自检通过；预留元数据、栈、完成与恢复额度；配置准入；受保护发布。 | 受保护启动/本地平台管理入口；`LP-O` 发布新快照（若拓扑变化同次提交 `topology_epoch`）。 | 发布前不得普通派发；CPU 号不授予角色；`topology_epoch`/`config_epoch` intent 不算生效。 |
| T2 | ONLINE → DRAINING | 计划下线/迁出；平台管理提交在当前代际上设置 `Draining`。 | 只有本地平台管理入口；`LP-S` 发布新 `profile_generation` 快照；与 `LP-D` 串行。 | 任务/模型/CPU ID 不能触发；`owner_epoch` 不因该状态本身推进；不释放资源。 |
| T3 | DRAINING → OFFLINE | 平台管理宣布离线；新派发已关；需要后续停止证明与引用证据。 | 受保护离线观测/管理提交 → `LP-S`；`owner_epoch` 不变。 | 不因"drain 时间到"或队列空而提交；旧义务与资源保留。 |
| T4 | OFFLINE → RETIRED | 对每个对象：已通过 LP-T 转移出新 owner，或已按原协议销毁/结清；页面/TLB ACK/DMA/IRQ/计时器/完成与读侧引用证据齐备；`StopProof` 绑定旧 `cpu_generation`。 | `LP-R` 单次原子提交；若有拓扑变化同次推进 `topology_epoch`；将 `cpu_generation` 标记终态。 | 无证明不退休、不释放；不能回 ONLINE（同代际）；旧键不复活。 |
| T5 | 任意活动类 → SUSPECT | 未收到当前 `cpu_generation` 的静默 ACK（可信时钟/有界等待），或等价 liveness/停止证据缺失（F02:72）。 | 受保护健康/平台入口在 `LP-S` 发布 `health = Suspect` 的新快照；与 `LP-D` 串行。 | 超时只产生 SUSPECT；不推进 `owner_epoch`、不释放、不自动切换 owner。 |
| T6 | 任意活动类 → HARD_FAIL | 受保护健康观测 `health = Unhealthy` 或平台故障通知。 | 受保护平台管理/健康入口在 `LP-S` 发布；可选设置 quarantine 叠加标志。 | 不信任故障 CPU 的自 ACK；无外部证明不能转 OFFLINE/RETIRED；不自动迁移。 |
| T7 | 任意类 → UNKNOWN | 观测缺失、过期、代际 0/不匹配、快照不可读或内部不一致。 | 无成功提交；只在 `LP-S` 记录不可信/未知；或调用方检测到 stale。 | 不推断状态、不推进 `owner_epoch`、不释放、不转移；不能把未知当在线或离线。 |
| T8 | OFFLINE/RETIRED → ONLINE（新代际） | 仅新非零 `cpu_generation`；自检、元数据/栈/完成/恢复预留、配置准入通过。 | `LP-O` 发布新记录/新快照；必要时 `topology_epoch` 提交。 | 不得复用旧代际或把旧 owner/旧快照"平面"搬到新 CPU；不得借上线自动改旧 `owner_epoch`。 |
| T9 | SUSPECT/HARD_FAIL → OFFLINE/RETIRED | 收到受保护外部停止/复位/隔离证明并确认引用收尾；可按 F01/F02 要求分配新代际用于重启。 | `LP-R`（及需要时的 `LP-S` 离线观测）。 | 无证明保持隔离；不得直接 SUSPECT/HARD_FAIL → ONLINE 或把超时当证明。 |
| T10 | DRAINING → ONLINE（取消计划下线） | **本文未定义**；若以后允许，只能在未消费停止证明、未发生不可逆副作用且经新的受保护提交下；需要新快照并重验全部代际。 | 待 F01/F02 签核。 | 不得在已取得 StopProof/已 LP-R 后撤销；不得作为绕过重新上线的平面转换。 |

## 4. 线性化点与竞态语义

### 4.1 线性化点

| 点 | 原子提交内容 | 对"新派发"的含义 | 对"转移/释放"的含义 |
| --- | --- | --- | --- |
| **LP-S** 资格快照发布 | 受保护的唯一发布者把完整不可变快照（新 `profile_generation`）原子发布；逐 CPU 记录整体替换，禁止半更新。 | 与 LP-D 串行化：发布后到达的 LP-D 必须用新快照重验；已经提交的票据是旧义务。 | 本身不授予 owner 转移，也不是停止证明；`Draining/Suspect/Unhealthy/Offline/Unknown` 只关闭新派发。 |
| **LP-O** 在线登记/发布 | 在 LP-S 中原子发布一个新 `cpu_generation` 的 ONLINE 记录；自检、资源预留、配置准入在此之前完成。 | 发布前该代际不可派发；发布后才可。 | 旧代际的旧义务不因新代际出现而消失；新代际不是旧 owner 的授权证明。 |
| **LP-D** 新派发受理 | 受保护调度/账本门同锁串行区中重验：当前快照代际与 `cpu_generation`、`EligibleCpu`、任务/能力/撤销门、owner 项的 `state == STABLE` 与 `owner_epoch`/位置、`no_new_dispatch == false`、预算/完成 credit/引用已预留，然后写入一张绑定这些代际的派发票据。 | 票据在 LP-D 前不存在；LP-D 后成为已受理旧义务。 | 若 LP-C 先于 LP-D 则拒绝；若 LP-D 先于 LP-C 则票据保留且只计一次；不得把 `EligibleCpu` 在门外算完就当成已派发。 |
| **LP-T** owner 转移提交 | 单个受保护的所有权项原子提交：验证旧 `owner_epoch`、源已 fence、`StopProof` 有效且覆盖旧代际/epoch、源相关引用已收尾、目标在新鲜快照下合格且已预留，然后 `owner_epoch := old+1` 并同时把位置切到目标 `(cpu_id,cpu_generation)`；新状态稳定。 | 与 LP-D 串行化；LP-T 后旧 epoch 的任何派发请求被当前 owner 门拒绝（`StaleOwnerEpoch`/`NotOwner`）。 | 只允许一次有效提交；旧票据作为旧义务保留，不得被新 epoch 认领或重复收费；无 `StopProof` 不提交、不增 epoch。 |
| **LP-R** 退休/释放提交 | 在一个受保护提交中记录 `OFFLINE/RETIRED`（必要时推进 `topology_epoch`），确认该 `cpu_generation` 所有 owner 已转移/注销、引用/TLB/DMA/IRQ/完成证据齐备；只有到此后才把 CPU/元数据容量重新计为可用。 | 该代际永久不可派发；以后只能通过新的 LP-O 新代际。 | 无 `StopProof`/引用证明就不提交；OFFLINE 观测本身不是 LP-R；资源保留在第 3 节的非 ONLINE 类中。 |
| **LP-P** 停止证明签发（预备） | 获准本地平台权威记录 `StopProof`（绑定 boot/cpu/generation/适用对象/旧 epoch），可被 LP-T/LP-R 校验并至多消费一次。 | 不直接授予派发资格。 | 证明不等于权限；陈旧/重放/任务自述/无签发来源的证明必须拒绝；具体种类依赖后端。 |

**串行化要求（候选）**：`LP-S` 与 `LP-D`、`LP-S` 与 `LP-T`、`LP-T` 与 `LP-D`、`LP-T` 与 `LP-R` 必须在同一受保护权威门/等效版本比较协议下取得一致顺序；
不能在门外"先 authorize 再发布"或先发派发票据后重验失败仍执行。F12 §7.5.1/§7.5.3 要求
"所有维度预扣后才登记不可见准备状态，受理提交是共同线性化点"（F12:171），
一致观测须绑定稳定引用与代际（F12:193）；这里给出的 LP 命名是语义要求，锁的具体实现待签核。

### 4.2 必须固定的竞态结果

1. **先 LP-D 后 LP-S（CPU 随后被判 SUSPECT/DRAINING）**：已受理派发是旧义务。不得撤销其已完成的事实；
   不得假设它现在仍在执行，也不得把它的页/DMA/预算重复分给新 owner；只能按服务/任务协议收尾、证明完成后才能迁移或释放。
2. **先 LP-S 后 LP-D**：即使用调用方在旧快照算出的 `EligibleCpu` 是 `Ok`，LP-D 必须按当前 `profile_generation` 与
   owner 门重验失败（`StaleProfileGeneration`，或新快照对应 `Draining`/`Suspect` 等）并拒绝，不写票据。
3. **LP-T 与 LP-D 交叉**：LP-T 前在旧 epoch 已提交的票据是旧义务；LP-T 后任何旧 `owner_epoch` 的派发请求必须失败。
   两个并发的 LP-T 对同一 `(object, old owner_epoch)` 至多一个提交成功；第二个拿到
   `StaleOwnerEpoch`/`AlreadyTransferred`，不能二次推进 epoch 或产出第二个有效 owner。
4. **LP-T 与 LP-R 交叉**：没有 `StopProof` 的有效证明不能进入任一提交；LP-R 之前必须完成 owner 项处理的原子检查，
   防止"刚转移 target 的票据还在，源 CPU 却已被释放"。
5. **证明重放/陈旧**：`StopProof` 绑定旧 `cpu_generation` 和旧 `owner_epoch`（以及适用 scope），由 LP-T/LP-R 消费一次；
   换目标、换 epoch、换 `cpu_generation` 后原证明无效；重放不得再增 epoch 或再释放容量。
6. **UNKNOWN 不能作为竞态捷径**：如果读取快照失败、调用方使用过期的 `profile_generation`，返回拒绝并保留现状；
   不得因此假定 CPU 已经停止、进入可转移状态，或用"稍后重试"绕过 `StopProof`。

**候选类型限制**：上述 LP 是语义候选，不指定锁实现、内存序或自旋锁预算；这些属于 F12 §3.2/§7.5 与 G2/实体证明，
不得从 host 模型推出。`EligibleCpu` 只是一次交集观测，LP-D 必须在受保护门内重新执行等价的当前快照校验与 owner 校验。

## 5. "无可靠停止证明不得转移旧 owner"：快照与 `owner_epoch` 的表达

### 5.1 两个正交量

- **资格快照**表达"**不允许再向这个 CPU 代际派新工作**"：
  `SUSPECT`/`DRAINING`/`OFFLINE`/`HARD_FAIL`/`UNKNOWN` 状态及其对应 `CpuEligibilityDenial`（`Suspect`/`Draining`/`Offline`/`Unhealthy`/`OnlineUnknown`/`HealthUnknown`/`AdmissionUnknown` 等）让 LP-D 不能发出新票据。
  它**不**回答"旧执行票是否还活着"，也不改变 owner。
- **`owner_epoch`** 表达"**谁是这个对象当前唯一有效的所有者任期**"：
  观测到故障/超时/离线时它**保持原值**；只有经过 LP-T 的成功提交才递增。
  因此，一个候选目标即使自身 `EligibleCpu` 为 `Ok`，在 owner 表的 `stop_proof` 条件不满足时也无法成为新 owner。

一句话：**资格快照让源核不再收新活；`owner_epoch` 让旧任期继续是唯一任期，直到有停止证明的那一次 LP-T 才改变它。**

### 5.2 候选所有者记录（语义形状，非 wire 冻结）

```text
OwnerRecord {                         // 每个逻辑所有权对象一条受保护记录
    object_kind / object_id / object_generation,
    owner_epoch,                      // 非零、单调；只在 LP-T 推进；溢出则 RETIRED，不回绕
    location = { cpu_id, cpu_generation },  // 当前唯一位置；CPU ID 不是权限
    state ∈ { STABLE, FENCED, TRANSFER_PENDING, RETIRED },
    no_new_dispatch,                  // LP-S/LP-T 之外也必须能封住对象的新派发
    pending_refs, pending_tlb_ack, pending_dma, pending_irq_timer,
    charge = { consumed, debt, cycle_anchor, ... },  // 迁移/重启不清零
    // 旧义务的 request_key/派发历史由原账本保留，不迁入新 epoch 的新派发
}
```

- `OwnerRecord.state` 与 CPU 生命周期类**分开**：CPU 的 `DRAINING` 不会自动等于某对象的 `FENCED`；
  对象级关闭必须自己在受保护门中设置并被 LP-D 重验（防止快照变化/对象准备阶段竞态）。
- 候选用 `FENCED/TRANSFER_PENDING` 表达"已关闭新派发但尚未有足够证明"，此时 owner 仍是旧 epoch/旧位置。
- 旧义务（已受理票据、已完成/在途 I/O、已消费预算/债务/周期锚点、审计/完成保管）按原键由原账本保管；
  LP-T 只改变有效 owner/位置与 epoch，不把它们清零或重键。只有 LP-R 在相应证据齐备后才释放 CPU 相关容量。

### 5.3 转移提交谓词（候选）

记对象 `O` 当前为 `(e, c, g) = (owner_epoch, owner_cpu, cpu_generation)`，目标 CPU 为 `c'`，当前资格快照为 `S`：

```text
TransferCommitAllowed(O, c', S) :=
    O.state ∈ { FENCED, TRANSFER_PENDING }
 ∧ O.owner_epoch == e != 0
 ∧ O.no_new_dispatch == true
 ∧ StopProofValid(S, O, e, c, g)             // 受保护、未消费、绑定 boot/cpu/generation/范围
 ∧ PendingCpuDependentRefs(O, c, g) == 0     // 页/TLB ACK/DMA/IRQ/计时器/读侧引用已排空或隔离
 ∧ S.generation == observed_generation        // 新鲜快照，非陈旧观测
 ∧ S.authorize(c', required_features, affinity, partitions)
       == Ok(EligibleCpu{ profile_generation=S.generation,
                          cpu=c', cpu_generation=g' })
 ∧ TargetResourcesReserved(O, c', g')        // 状态/执行/完成资源在 LP-T 前已预留

LP-T: 原子地
    O.owner_epoch := e + 1                    // 无回绕；失败/无证明时绝不执行
    O.location := (c', g')
    O.state := STABLE
    O.no_new_dispatch := false
    // charge / old obligations / 旧 request key 保持不变
```

- 谓词任一不成立：**不提交**。`owner_epoch` 保持 `e`，位置保持 `(c,g)`，旧义务/资源保留，
  目标 `EligibleCpu` 不会变成 owner；返回可审计原因（候选 `StopProofMissing`、`TargetIneligible`、
  `DrainIncomplete`、`StaleProfileGeneration`、`StaleOwnerEpoch` 等，名称待冻结）。
- `StopProofValid` 的判定必须在受保护门内进行。`SUSPECT` + 没有证明时，`TransferCommitAllowed=false`；
  这正是"超时不证明停止"的机械表达。
- 只有一个对象/旧 epoch 取得一次成功的 LP-T；第二次以同一旧 epoch/旧证明提交会因 epoch 已变或证明已消费而失败。
- LP-T 成功后，旧 epoch 的已受理票据仍是旧义务并由旧账本完成/对账；新派发只可按新 epoch/新位置在 LP-D 重验。
- 释放资源不因 LP-T 发生。`LP-R` 还需 `StopProof` 与引用/TLB/DMA/IRQ/计时器证据；`OFFLINE` 观测本身不够。

### 5.4 为什么 `owner_epoch` 不能用来"自动救活"对象

`owner_epoch` 是任期身份，不是健康位、容量位或权限位。看到怀疑、超时、离线就提前 `+1`
会让旧/新两个执行者同时持有不同"合法"身份，直接违反 F02:83 的"只允许一次有效所有权提交，
不可在两个 CPU 同时恢复同一任务"和 F12:36 的"任务至多一个运行所有者"。
因此本材料把 `owner_epoch` 的推进条件绑定为：`old epoch + valid StopProof + quiescent refs + eligible target`
在同一 LP-T 原子发生。`profile_generation` 的前进、`topology_epoch`/`config_epoch` 的配置提交，
以及任何 ATTACH/DETACH 都不能代换此谓词。

## 6. 边界：CPU0 失联、热插拔、Guest pause/steal

### 6.1 CPU0 失联

- F01:233、F02:70 与 02:235：CPU0 只是参考命名；实际引导 CPU 的 opaque ID 可非零，CPU0 在通过全部门后只是普通合格 CPU。
  因此 **CPU0 失联按普通 CPU 失联处理**，验证向量仍使用 §3-§5 的状态机与 owner 协议。
- 若某个服务、共享状态或旧单写者恰好位于 CPU0：它必须按该对象的真实逻辑 owner 协议处理。
  观测到 CPU0 `SUSPECT`/`OFFLINE` 只关闭新派发，不能把该服务的 `owner_epoch` 自动 +1 或把它们搬到 CPU1/CPU2。
  必须取得覆盖 CPU0 旧 `cpu_generation` 的 `StopProof` 与引用证据，才能 LP-T 到新合格目标；
  无法取得则只对受影响 scope 降级/停止/只读（F02:72），单核/no remaining eligible CPU 时不得宣称继续运行。
- 历史依赖 CPU0 单写者的共享状态（F01:261、01:217：页/TLB/设备/owner_epoch 对账）必须先由 WP-03/WP-04
  建立真实逻辑所有者/引用/故障接管；本材料不授权删除默认路径的 CPU0 角色/断言，也不把本文当默认调度迁移的完成证据。
- 若引导 CPU 承载本地平台管理入口/恢复协调：其失联后的本地管理入口/恢复路径不得以"CPU0 总会回来"或重试作为证明；
  管理入口的位置与独立恢复能力由 F01/F13/F14 另行判定（本文只要求 CPU ID 本身不授予该角色）。

### 6.2 热插拔

- **上线（hot-add）**：新物理/虚拟 CPU 只有在分配新非零 `cpu_generation`、自检、预留元数据/栈/完成/恢复额度、
  通过配置准入后，经 LP-O 在资格快照中原子出现。发布之前的"硬件已存在/online"不等于可派发。
  新代际不得复用旧代际的 owner/票据/快照；同 `CpuId` 的旧代际请求仍被 `StaleCpuGeneration`/终止代际门拒绝。
- **计划下线（hot-remove）**：只能由获准本地平台管理入口提交 DRAINING（LP-S）→ 关闭新派发 →
  逐对象 LP-T 或按协议停止/注销 → 等页/TLB ACK/DMA/IRQ/计时器/读侧引用收尾 → `StopProof` 后 LP-R 退休并释放容量。
  不能把 `topology_epoch`/`config_epoch` 的提交当 APPLY（03:772、01:229）；未证明停止不得用超时回收（F01:231）。
- **硬拔/突发失联**：不是计划下线；按 HARD_FAIL/SUSPECT/UNKNOWN 处理（无 `StopProof` 不 LP-T、不 LP-R）。
- **能力声明**：仅支持启动时选择的平台必须明确声明不支持在线热切换；不得用准备/意图状态伪装支持（F01:229）。
- **容量/代际耗尽**：`cpu_generation` 耗尽不回绕、不复活旧键；无法分配新代际则拒绝上线并保留旧代际义务。
  不得把 CPU 热拔等同于逻辑分片可删除或重新分配旧额度（F12:209、:217）。
- **配置/拓扑**：CPU 资格变更与拓扑/配置变更分别由 `profile_generation`、`topology_epoch`、`config_epoch` 记录；
  commit 只是期望发布，不证明 APPLY；无已验证 profile 上界时不得硬编码小数组或扩大旧容量。

### 6.3 Guest pause / steal

- F01:239 明确：Guest vCPU 与裸机 pCPU 的拓扑/容量解释不同；Hypervisor 可报告 steal、暂停与路由能力，
  **缺失时标 UNKNOWN，不填零伪造保证**；不能把 Guest 吞吐/CPU 时间当宿主实时保证。
- **Guest 看见 host pause/steal ≠ 停止证明**。宿主可以在任意指令间隙暂停 vCPU，稍后继续执行旧指令；
  所以暂停期间没有任何"旧 owner 不再执行"的保证。缺失 liveness ACK 必须落 `SUSPECT`/`UNKNOWN`；
  不得因此 LP-T、LP-R，释放页面/DMA 或重复授予预算。
- 若 Hypervisor/后端提供**受保护的暂停/停止/栅栏证据**，且绑定旧 vCPU 的 `cpu_generation` 并保证
  在明确新代际/恢复协议前不会继续执行，则可按 `StopProof` 检查和排空引用后走 LP-T/LP-R；
  这种证明的种类、可验证性及后端适用范围必须由 F01 明确并逐平台取证（不能由 Guest 自己声明）。
- vCPU 暂停通常不自动推进 `cpu_generation`（仍是同一实例），但暂停导致 liveness 丢失后的恢复不能自动复用
  旧资格：需要重新观测/重验，按 F01 的重新上线规则（新 generation、自检、配置准入）或 F02 的 SUSPECT
  解决条件执行。具体"普通暂停可恢复 vs 需新 generation"由 F01/F02 签核。
- 计账：墙钟等待、阻塞、Guest 被宿主抢占/steal 的时间分别观测（F02:88）；暂停的墙钟时间不算 CPU 实际消费，
  但不重置已消费/债务/周期锚点，也不使 CPU 预算凭空增加。`R` 等硬承诺在暂停期间的实际供给由 profile 明示，
  缺失即拒绝或报告退化，不当作可用容量。
- 若 Hypervisor 能力缺失/未知：按 UNKNOWN 保守处理（无新派发/无转移/无释放）；不能把缺失的停顿报告填成 0。

### 6.4 单核、空资格、ATTACH/DETACH

- **单核**：通过全部正门的唯一 CPU 就是普通 ONLINE CPU；没有专门控制核/业务核。
  若它进入 DRAINING/SUSPECT/HARD_FAIL/OFFLINE/UNKNOWN，则有效可派发集合为空；
  不得虚构容量、不得宣称继续服务、不得用另一 CPU 不存在来推进 owner 转移。仅当 F02:72 允许的受影响 scope 降级/只读时才可报告该降级。
- **空资格/只有 NotAdmitted 的目标**：LP-D 拒绝（候选的 `UnknownCpu`/`Offline`/门拒绝等），转移保持旧 owner、
  返回不可迁移；LP-R 不释放带未决引用的资源。不得把"目前无可派发目标"写成已停止或容量空余。
- **ATTACH/DETACH**：不改变 CPU 的 `cpu_generation`/资格输入（除非独立的受保护配置提交改变 `config_epoch` 并重新发布）；
  不推进/不重置 `owner_epoch`、`authority_epoch`、`controller_epoch`；不变成 `StopProof` 或取消已受理旧义务
  （F01:229、01:345、F11/F12）。控制面关闭/失联只关闭相关可选建议，本地旧义务仍按原键保管。

## 7. 正反向候选验收向量

以下向量是**候选验收条件**，不是新正式测试 ID，也不改变 `G1-IF-01` 的测试状态。
它们可映射到 03 的 A01/A02/V302-UT01/V302-IT03/SEC-P06，并供 A09-06 独立 oracle / F15 冻结时细化。

### 7.1 基线 `S0`

- `boot_epoch = B`；`profile_generation = 17`；`topology_epoch = 3`；`config_epoch = 5`。
- CPU `0`、`7`、`40` 的 `cpu_generation` 分别为 `100`、`107`、`140`；三者 `Online`、`Healthy`、`Admitted`，
  `isa = Known(BASE | FP | ATOMICS)`，`partition = A`。CPU ID 可稀疏；CPU0 无特殊门。
- 任务 `T`：`object_generation = 11`，`owner_epoch = 4`，位置 `(CPU7, 107)`，`FENCED=false`，
  `pending_refs = pending_tlb_ack = pending_dma = 0`，`consumed = 1000`，`debt = 7`，`cycle_anchor = 55`。
- 服务 `S`：`object_generation = 21`，`owner_epoch = 2`，位置 `(CPU0, 100)`，其余同上但 `consumed = 2000`、`debt = 3`、`anchor = 77`。
- 请求 `Req(cpu,p,g)` 的 `profile_generation=p`、`cpu_generation=g`、`required_features=FP`、`affinity=Any`、`partitions=Only([A])`。
- "拒绝"均表示不产生新派发票据、不改变 `owner_epoch`/位置、不释放旧义务/资源；
  候选 `CpuEligibilityDenial` 名称来自 `unified_cpu.rs`，转移拒绝名（`StopProofMissing` 等）是本文候选名。

### 7.2 正向向量（8）

| ID | 前置与动作 | 期望结果 / 断言 |
| --- | --- | --- |
| **LC-P01** CPU0 普通资格 | `S0`，`Req(0,17,100)`；LP-D 为 `S` 受理 `S`（owner_epoch 2）。 | 候选返回 `Ok(EligibleCpu{version=1,cpu=0,profile_generation=17,cpu_generation=100})`；LP-D 受理 `S` 的一张票据（绑定 epoch 2, CPU0/100, profile 17）；CPU0 无特殊角色/权限分支，owner_epoch 不变。 |
| **LC-P02** 计划下线在证明后退休 | 无 owner 的 CPU40/140：受保护管理提交 `Draining`（新快照）→ 无 pending refs/TLB/DMA → 受保护 `StopProof(B,40,140,...)`；提交 LP-R。 | 只有 LP-R 后 CPU40/140 变为 `OFFLINE/RETIRED`，容量才可重新计；新 `Req(40,p,140)` 被 `Offline`/`StaleCpuGeneration` 类拒绝；未到 LP-R 前仍是 DRAINING 且资源保留；`owner_epoch` 不因 DRAINING/LP-R 自动变化。 |
| **LC-P03** 有证明的 owner 转移 | `T`（epoch 4, CPU7/107）：受保护对象 fence；`StopProof` 绑定 `(B,7,107,owner_epoch=4,object=T)`，pending refs/TLB/DMA=0；目标 CPU40/140 在新快照下 `Ok`；提交 LP-T。 | 恰一次 LP-T 后 `T.owner_epoch == 5`、位置 `(CPU40,140)`、状态 STABLE；旧 epoch 4 的派发请求在 LP-D 失败；`consumed=1000,debt=7,anchor=55` 保持不变；旧已验证票据作为旧义务仍归 epoch 4。 |
| **LC-P04** 热上线新代际 | CPU40 旧代际 140 已 OFFLINE/RETIRED；分配新代际 141，自检/元数据栈完成恢复预留/配置准入通过，LP-O 发布 `S0'`；`Req(40,new,141)`。 | 新快照发布后 CPU40/141 可为合格；旧 `Req(40,new,140)` 得 `StaleCpuGeneration`（或终止代际拒绝）；旧 owner `T` 的 epoch 不因 CPU40 上线自动改变/迁移；LP-O 前无新代际派发。 |
| **LC-P05** CPU0 失联后的合法恢复 | `S` 在 CPU0/100：未收到 ACK → 快照 `Suspect`；对象 fence；取得针对 CPU0/100 的受保护 `StopProof`（并按 scope 覆盖 `S` 的 epoch 2），目标 CPU40/140 合格且预留；提交 LP-T。 | CPU0 的 `Suspect` 先关闭新派发；无证明时不能转移；有证明后恰一次 LP-T：`S.owner_epoch 2→3`、位置 `(CPU40,140)`，旧义务仍按 epoch 2 保管；不因 CPU0 是引导 CPU 而获得任何角色或特权。 |
| **LC-P06** Guest 暂停有受保护停止证明 | 把 baseline 的 CPU7/107 视为 vCPU 实例：hypervisor 暂停但提供绑 107 且保证新代际/显式恢复前不执行的受保护 fence/停止证明；先 DRAINING/fence，引用/TLB/DMA 排空；目标 CPU40 合格；提交 LP-T。 | 等价于合法 `StopProof` + 排空后的 LP-T；epoch 恰增一次；被暂停的墙钟时间不计入 consumed，但 consumed/debt/anchor 本身不重置；恢复必须是新 generation（或 F01 签核的受保护恢复协议）并自检/准入，旧 107 不得被自动派发。 |
| **LC-P07** 迁移后旧义务只结一次 | 完成 LC-P03 后，旧 epoch 4 的一张已受理票据/完成返回：按原 `(object_generation=11, owner_epoch=4, request_key)` 对账；同时新 epoch 5 可派发新票据。 | 旧义务归 epoch4/旧位置并可完成/对账，费用只记一次；新 epoch5 的派发不能认领旧完成/重复收费；旧结果 UNKNOWN 时保留 UNKNOWN、不丢弃；`owner_epoch` 不再因对账推进。 |
| **LC-P08** 无关快照代际推进 | 仅另一 CPU40 发生状态变化使快照 17→18；CPU7/107 仍 `Online/Healthy/Admitted`，owner 未变。用旧请求 `Req(7,17,107)` 和新 `Req(7,18,107)`。 | 旧 profile_generation 请求得 `StaleProfileGeneration`；新 profile_generation 且同 `cpu_generation=107` 的请求 LP-D 受理；CPU7 资格不因无关快照被错误作废，`owner_epoch=4` 与 charge 不变。 |

### 7.3 反向向量（13）

| ID | 前置与动作 | 期望结果 / 断言 |
| --- | --- | --- |
| **LC-N01** SUSPECT 不得自动转移 | T 在 CPU7/107；未收到静默 ACK，发布 `health=Suspect` 快照。发起 `Req(7,...)`、无 `StopProof` 的 LP-T 尝试。 | `Req` 得 `Suspect`，LP-D 无票据；LP-T 因 `StopProofMissing` 拒绝；`owner_epoch` 仍 4、位置仍 CPU7/107、旧页/TLB/DMA/义务保留；没有释放或容量回收。 |
| **LC-N02** DRAINING 只关新派发 | 先让 T 在 LP-D 得到一张已受理旧票；发布 `health=Draining` 快照；再请求新票。 | 已有旧票不被撤销/丢失，仍按旧 epoch 记账；新 LP-D 得 `Draining` 无票据；`owner_epoch` 不变、资源不释放；不得执行"队列空即迁移/退休"。 |
| **LC-N03** 计划下线缺证明 | CPU0/100 进入 DRAINING，但无 `StopProof` 且 `pending_refs>0`（或 TLB/DMA ACK 未齐）；尝试 LP-R。 | LP-R 因 `StopProofMissing`/`DrainIncomplete` 不提交；保持 DRAINING/SUSPECT 而非 RETIRED；资源不归还；新派发继续拒绝；`owner_epoch` 不变。 |
| **LC-N04** HARD_FAIL 处理与保留 | CPU0/100 上的 `S`：发布 `health=Unhealthy`（故障）快照；随后平台仅报告 `online=Offline` 却无 reset/stop 证明；尝试转移/回收。 | 快照/授权得 `Unhealthy`（之后观测可能先报 `Offline`），该 CPU 隔离不派发；无 `StopProof` 不 LP-T/LP-R，旧 owner/`owner_epoch`/页/DMA/旧义务保留；不得把 offline/超时当停止；恢复须外部证明 + 新 generation/自检/准入。 |
| **LC-N05** UNKNOWN/陈旧/空资格 | 对 CPU7 分支分别：`online=Unknown`→`OnlineUnknown`；`health=Unknown`→`HealthUnknown`；`admission=Unknown`→`AdmissionUnknown`；`isa=Unknown`→`CapabilityUnknown`；未分类位→`CapabilityUnclassified` 或请求 `UnknownIsaRequirement`；缺特性→`IsaIncompatible`；`profile_generation=0`→`ZeroProfileGeneration`，过期→`StaleProfileGeneration`；`cpu_generation=0`→`ZeroCpuGeneration`，不匹配→`StaleCpuGeneration`；未登记 CPU/空快照→`UnknownCpu`；亲和/分区不允许→`AffinityDenied`/`PartitionDenied`。 | 全部 fail-closed 拒绝且不产生票据；不推进/回滚 `owner_epoch`，不释放任何页/DMA/旧义务，不将 UNKNOWN 当在线或离线；纯观测未知只能由新受保护快照清晰化（无 close/fault 事件时），超时/失联仍须走 SUSPECT。 |
| **LC-N06** 目标合格不等于可转移 | CPU7/107 被 SUSPECT；CPU40/140 在快照中合格。先在 fence 前以 epoch4 尝试在 CPU40 派发 T；再 fence T（无 `StopProof`）尝试用目标合格发起 LP-T。 | 以 epoch4 在 CPU40 派发得 `NotOwner`（非 owner 位置）；LP-T 得 `StopProofMissing`，`owner_epoch` 仍 4、位置仍 CPU7/107；旧义务/资源保留；CPU40 的普通合格不等于可以接管 T。 |
| **LC-N07** 重复/并发转移与旧键 | 对 T 的旧 epoch4 依次提交两个 LP-T（同一证明/两个目标），模拟竞争；观察第二个结果与旧完成回报。 | 至多一个 LP-T 成功使 epoch 4→5；第二个以旧 epoch/已消费证明得 `StaleOwnerEpoch`/`StopProofConsumed`；不出现两个有效 owner、不二次递增；旧 epoch4 完成只对账到旧键、新 epoch5 不得认领或重复收费。 |
| **LC-N08** 过期快照 TOCTOU | 在快照17上 `authorize(CPU7,17,107)` 得 `Ok`；在 LP-D 前发布快照18（CPU7 变 `Suspect`）；用旧 `EligibleCpu` 尝试 LP-D；另测 LP-D-first 顺序。 | 旧观测到达 LP-D 得 `StaleProfileGeneration`（或当前 `Suspect`），无新票；若 LP-D 已先于快照发布提交，则旧票作为旧义务保留、不撤销、不重复授予；任何次序都不能双派发。 |
| **LC-N09** 热插拔/代际复用/容量失败 | (a) 旧 CPU40/140 已 OFFLINE 后，尝试仍用 140 把 online 置回 Online；(b) 新 CPU 上线但元数据/完成/恢复预留或配置准入不足；(c) `cpu_generation` 达到上限后尝试分配/回绕。 | (a) 得 `StaleCpuGeneration`/拒绝（同代际平面复活不允许）；(b) 不发布可派发记录（相应 `NotAdmitted`/准入拒绝），无新票、旧义务保留；(c) 耗尽即终止/拒绝上线，不回绕、不复活旧键；旧代际 owner 不被自动迁移。 |
| **LC-N10** CPU0 无证明失联 | CPU0/100 进入 SUSPECT/离线观测，`S` 仍在 epoch2，无 `StopProof`；尝试把 `S` 自动移到 CPU1/7/40；另测只有 CPU0 合格时。 | 自动迁移因 `StopProofMissing` 拒绝；`S.owner_epoch=2`、位置 CPU0/100、旧义务/资源保留；若没有其他合格 CPU，可派发集合为空，只能按 F02 降级/停止/只读，不得虚构容量或宣称继续运行；CPU0 引导身份不授予任何 owner 权限。 |
| **LC-N11** Guest pause 无停止证明 | 以 CPU7/107 为 vCPU：host 暂停（报告 pause/steal 或缺失该能力→UNKNOWN）但没有绑旧 generation 的停止/fence 证明；guest 尝试派发/转移；墙钟超时后尝试恢复。 | 以 `Suspect`/`OnlineUnknown`/UNKNOWN 类拒绝新派发；LP-T 得 `StopProofMissing`；不释放页/DMA、不增 epoch、不重复计预算；暂停墙钟不计 consumed；恢复同 generation 不自动恢复资格（需重新观测/F01 的重新上线或新 generation 规则）；超时不是证明。 |
| **LC-N12** ATTACH/DETACH 不是停止证明 | 控制面 DETACH 或 ATTACH 期间，CPU/对象状态不变，旧义务在途；尝试借该事件推进 epoch 或释放/转移。 | `profile_generation`/`cpu_generation`/`owner_epoch` 不因 ATTACH/DETACH 推进（无独立有效配置提交时资格也不变）；旧义务仍按原键保管/完成；DETACH 不授权 LP-T/LP-R，ATTACH 也不是 owner/authority 代际提升；不得用其代替 `StopProof`。 |
| **LC-N13** 伪造权限/证明 | 任务尝试自行发布 CPU 资格快照、把 health 改为 Healthy、直接 `owner_epoch+1`、伪造 `StopProof` 或冒用其他 CPU ID/代际；调用无本地平台管理权限。 | 全部因无权威/无效证明拒绝（候选 `NotAuthority`/`InvalidProof`/`StaleCpuGeneration` 等），快照、owner 表、epoch 和资源不变；CPU ID/亲和/配置值不授予角色权限；只有本地平台管理入口与获准执行器能改实际资格（对应 `authority` 缺口）。 |

## 8. 可执行 host 候选模型与测试

为让上述向量不是只靠文字，本文在工作树加入一个**纯主机、无生产路径**的候选模型与测试：

- `tests/host/test_g1_if01_lifecycle_candidate.py`：独立的 Python 状态/谓词候选模型 + 上述向量的 unittest。
  模型只镜像 §3-§5 的语义（资格交集、snapshot generation、owner_epoch、LP-D/LP-T 门、StopProof 绑定、旧义务保持），
  不引用/接线 `crates/` 的调度器，不证明真实 CPU 停止、弱内存序、TLB/DMA/IRQ 可见性或实际预算。
- 运行方式（仅工作树内 `git cyx-run`）：

```sh
git cyx-run python3 -B -m unittest tests.host.test_g1_if01_lifecycle_candidate -v
```

测试文件顶部的 docstring 与测试名会标明 "candidate preparation, not frozen"；
没有修改 `Cargo.toml`、默认 feature、调度器或任何正式门/合同。
若后续审查要求纯文档、不要候选测试，可独立删除该测试文件而不影响本文的语义说明。

## 9. 需要 F01/F02/F12 签核的未决项

以下每一项都应在规范冻结/独立复核前得到明确答复；本文的候选选择只有经签核后才能成为合同。
`§9` 的编号是本准备材料的讨论编号，不是正式验收/合同 ID。

| ID | 主签核 | 待决问题（必须给出决定/证据） |
| --- | --- | --- |
| **S01** | F01/F02 | 有效生命周期类如何与候选 `online/health/admission` 字段对应：是否新增显式 state/transition 字段，还是由快照记录和优先级派生？`HARD_FAIL` 是否仅由 `health=Unhealthy` 表达？`QUARANTINED` 是独立 flag、叠加类还是独立记录？ |
| **S02** | F01 | 哪些受保护入口能发布 `ONLINE→DRAINING`/`SUSPECT`/`HARD_FAIL`/`OFFLINE`/`RETIRED`？本地平台管理入口、健康监视与恢复权威的确切身份/授权、写入范围与审计链；任务/CPU ID/控制面不得写入。 |
| **S03** | F01 | 每种后端的 `StopProof` 精确定义：stop/reset/fence/隔离证明的类型、字段、签发者、绑定 `boot_epoch/cpu_id/cpu_generation/owner_epoch/scope` 的规则、证据散列/序号、有效期和一次性消费；哪些不是证明（超时/离线/WFI/Guest 自述）。 |
| **S04** | F01/F02 | 热上线/热下线的完整顺序及提交点：generation 分配、自检项目、元数据/栈/完成/恢复预留、配置准入、`topology_epoch`/`config_epoch`/`profile_generation` 的先后与原子性；"只支持启动时"的后端拒绝形式。 |
| **S05** | F01/F02 | `DRAINING` 取消（T10）是否允许？若允许的条件、是否推进 `profile_generation`、何时禁止（已消费 StopProof/不可逆副作用后）；若不允许，统一返回何种拒绝。 |
| **S06** | F01/F02 | `SUSPECT/HARD_FAIL/OFFLINE/UNKNOWN` 之后重新上线的规则：是否一律要求新 `cpu_generation`+自检+配置准入；纯观测 UNKNOWN 是否可用新鲜快照恢复同代际；Guest 恢复的同代际边界。 |
| **S07** | F01/F02 | `cpu_generation`/`profile_generation`/`owner_epoch` 的宽度、溢出/耗尽行为与终态（宽度部分还与 A09-01/encoding 缺口联合签核）；是否允许 `cpu_generation` 回绕（本文坚持不回绕/不复活）。 |
| **S08** | F02 | LP-D 的具体受保护锁/序列/内存序实现，如何与 LP-S 发布串行化；"先 authorize 后 dispatch"在实现中如何禁止；旧票/旧快照/旧 owner 的可观测拒绝码与可审计记录。 |
| **S09** | F02/F12 | `owner_epoch` 的权威所有者、作用域和递增规则：按 task/service/delegation 哪一级分别存储？哪些操作可推进（迁移、服务重建、委托）？是否还区分 `authority_epoch`/`object_generation`？多对象/多委托如何原子提交？`owner_epoch` 的宽度/溢出。 |
| **S10** | F02/F12 | `OwnerRecord` 的字段与状态（`STABLE/FENCED/TRANSFER_PENDING/RETIRED`、`no_new_dispatch`、`pending_refs/tlb_ack/dma/irq_timer`、`charge`）是否就是权威表结构？对象级 fence 与 CPU 快照关闭如何共同保证不双派发；谁来写/读到一致快照。 |
| **S11** | F12 | 哪些资源/引用会阻止 LP-T，哪些只是保留的旧 `completion`/持久义务（可继续按旧键保管）；TLB ACK 集合、DMA 未完成、不可迁 IRQ/定时器、读侧引用的收尾条件与零值判据；旧完成在旧/新 epoch 之间的对账规则。 |
| **S12** | F12 | LP-R/退休与 `topology_epoch`、容量账、空闲回收、`shard_id` 的关系；何时容量可重新计为可用；CPU 热拔是否/何时推动配置/拓扑版本；如何防止旧额度失踪后扩容。 |
| **S13** | F02/F12 | 迁移/重启不清零消费、债务、周期锚点的精确字段和守恒式；暂停/steal 的墙钟与实际执行计费分离；旧义务按原键的唯一计费与审计；UNKNOWN 的保留容量。 |
| **S14** | F01/F02 | Guest pause/steal 的精确定义与证据：哪些 hypervisor 报告可被信任、pause 与 stop/fence 的区别、vCPU generation 是否在暂停/恢复时推进、缺失能力如何标 UNKNOWN；暂停期间供给/R 承诺如何披露。 |
| **S15** | F02/F12 | 单核/空资格/仅 NotAdmitted 目标时的语义：哪些 scope 可降级/只读/停止，何时只能 fail-stop；不得虚构容量/继续运行的判据；LP-T 无目标的报告与重试。 |
| **S16** | F01/F02 | CPU0/引导 CPU 失联和本地平台管理入口/恢复协调的位置：管理入口是否可能在 CPU0、失联后如何保持独立本地恢复；CPU ID 不授予角色时，历史 CPU0 单写者共享状态（WP-04）的接管顺序与禁止平面转换。 |
| **S17** | F02/F12 | ATTACH/DETACH 对资格/owner/authority 代际的边界：何时仅观察态变化、何时独立配置提交才推进 `config_epoch`/`profile_generation`；禁止其充当 `StopProof` 或旧义务取消的规则。 |
| **S18** | F01/F02/F12 | 资格快照的完整语义字段/布局与版本标识：是否包含 `topology_epoch`/`config_epoch`/lifecycle 派生字段；CPU ID 集合、最大元素、稀疏 ID、未知/缺失记录、快照 generation 发布协议；与 A09-01 的 `encoding_and_compatibility`、A09-02 的候选模型、A09-06 的独立 oracle 的接口边界。 |
| **S19** | F01/F02/F12（联合 F15） | 独立判定器与证据：如何从调度轨迹独立判 owner 唯一、资格有效、预算/计费守恒、stop proof 真实；host 模型向 native 证据的升级路径；失败/UNKNOWN 的审计与人工批准记录格式。 |
| **S20** | F01/F02/F12（联合 F03/F08/F09/F13/F14） | 跨册收尾：页/TLB ACK（F03）、设备/DMA/IRQ（F08）、计时器（F09）、RecoveryProof 段保留（F13:777）、诊断恢复（F14）与本文状态的接口；只在本材料覆盖 lifecycle 语义，跨册不变量需它们签核。 |

### 9.1 缺口真正关闭还缺少什么

即使本文的语义和向量被所有者接受，该 gap 的 `exit_condition` 仍要求：

1. F01/F02/F12 把上述待决项收敛为精确、版本化、有散列的规范（对象版本+依赖绑定）；
2. 独立复核和适用判定通过（不能由本准备工具自批）；
3. 批准记录绑定该对象版本与依赖；正式状态变更走原始 `docs/design`/`contracts/g1` 所有者与流程；
4. 全部适用原证明要求保留；缺失/失败明确阻断对应能力；不得由辅助模型/文档包改变 G1。
本文和 host 模型都不作出该批准，也不修改 `g1_status=NOT_READY`、八项 `OPEN` 或任何正式门。

## 10. 证据与自检记录（本文范围）

- 设计/合同基线哈希（`shasum -a 256`，起点 `fb6e0482` 树内）：
  - 01 `d750435f2a558572036cc415bee6bcaa4a7c5c4f7089a195c051131a8d9abaa6`
  - 02 `77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489`
  - 03 `8dd4db1726a0c1f6b3fc4e90483c6c9ec0d31527bca2eec2b9d84f7ed7566f00`
  - 04 `02cefa6b81479486ba842fb2ab503f59532d4ae1098c8a883e1ee2223d82b39f`
  - F01 `ce87de178b509d045ce9f1066456e54d15ae47d2f41a950caa52750d46dc5a19`
  - F02 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`
  - F12 `df47ebb4e31f9d5793e14e5400016b49589e2631efc8140457a629c6355c9725`
  - `/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-04-lifecycle-20261219/docs/design/v0.30.3/contracts/g1/freeze_register.json`
    sha256 `525a4407f6425a4450241a6ca0c373edc96997b4e980550e01932fd8400a66cd`
- 候选 F02 `unified_cpu.rs` 及测试哈希见 §0 末段；它不在本工作树起点树中，本文未修改它。
- 本次改动仅限 `docs/implementation/` 与主机候选测试；未 commit；未改主检出/其他 worktree；
  未运行 QEMU、实体、完整 workspace 或 Chromium。
- 2026-12-19 本工作树运行 `git cyx-run python3 -B -m unittest tests.host.test_g1_if01_lifecycle_candidate -v`：
  退出码 `0`，`Ran 21 tests ... OK`（8 正向、13 反向，均为 §7 的候选 host 模型）。
  这只证明 host 抽象谓词/向量自洽，不构成原生/实体/QEMU 证据，也不改变任何正式门或验收状态；
  上述命令、输出与退出码原样保留在本次交付回报中。
