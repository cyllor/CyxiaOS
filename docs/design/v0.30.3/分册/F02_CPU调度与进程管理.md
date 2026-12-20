# CyxiaOS V0.30.3 CPU调度与进程管理

> [总体架构](../01_总体架构设计.md) · [接口与责任](../02_架构决策与接口契约.md) · [需求与验收](../03_需求与验收追溯矩阵.md) · [实施边界](../04_实施阶段与开放事项.md)
>
> 本册承接 F02 设计责任。原专项节号保留作检索键，历史运行只适用于所列提交、配置及平台。

| 项 | 内容 |
| --- | --- |
| 职责范围 | 统一核池、时间预算、进程与线程、实时 |
| 相关不变量 | N1、N2、N6、N7、N8（定义见[总体设计 §5](../01_总体架构设计.md)） |


V0.30.3　F02　功能设计规范

V0.30.3 DRAFT。文档日期：2026-12-06。G0 REVIEW_PENDING；G1 NOT_READY；G2/G3/G4-QEMU/G5-ARCH NOT_RUN。

本册为V0.30.3完整整合正文：继承R2/R3有效条款，应用本轮CyxArch审核修订，并补入本册V0.30.3细化章节。统一CPU调度和控制面可选接入由用户本轮明确确认；其他新增细化为Proposed，精确机器契约与运行证据仍待对应门禁。原章节键、测试ID和协议/介质版本保留，历史修订记录不构成本版运行通过。

职责与范围：D01/D02 调度、任务创建、生命周期及 SEC-P。

原条款定位：8.1–8.2；安1（SEC-P01–13）。统一CPU资源池、逻辑保护域与预算准入见SAD-00 §4。

引用约定：主§、安§、既有测试ID和协议版本保留为稳定定位；本册当前设计身份为V0.30.3。章节中的旧版号若用于历史来源、兼容格式或引入版本，保持原义。新增审核条款以所列问题编号追溯；源文与修订映射见[追溯矩阵](../03_需求与验收追溯矩阵.md#sources)。

共同基线：SAD-00 总体架构设计。关联阅读（非新增运行依赖）：F01 原生启动与平台HAL；F03 内存管理与地址空间；F04 系统调用与IPC；F12 并发机制与分片资源账本；F13 统一安全底座与审计；F14 诊断故障恢复与安全执行；F15 验证验收与工程交付。

下文保留有效的原编号与安全语义，逐处修订固定核归属及实例容量。REF-A53-QEMU-4仅为可复现实验参考部署；LEGACY-V0301-WIRE仅标识旧冻结封包的解析约束，不保留旧控制核/业务核语义。其他部署必须经过能力、配置与准入核验。

### 8.1 CPU 与调度 D01

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 运行队列深度、等待p99、按逻辑资源域累计CPU时间和唤醒次数；原始计数宽度、统计窗及归一化由新观测Schema与DeploymentProfile绑定。REF-A53-QEMU-4的旧模型量纲为u16/H64、μs/u32/H100000、u16/H1000及u32/H10000，仅用于匹配的旧特征适配器。 |
| AI 建议 / 编码 | action_kind=1调整已登记资源域/任务组的调度权重，候选来自版本化ActionSchema与RuleProfile；REF-A53-QEMU-4示例为{1,2,4,8}。旧CoreSet action_kind=2保持E_UNSUPPORTED；统一CPU池不通过恢复C/B核心集合动作实现。新增动作族须按目录、Schema、授权、预算和验收登记，未知动作默认拒绝。 |
| 执行 / 生效点 | 调度器在任一合格CPU的合法调度点应用本地底座独立裁决的任务组权重；所有CPU均可运行业务、本地系统角色及已准入的可选控制面工作。先兑现已准入保护/硬承诺，再在剩余容量内按权重分配；权重不授予能力或额外容量。各角色可跨CPU并行，本地裁决/发布身份和实际资源写者始终唯一，不随接入状态移交；控制面只提供经本地接入门核验的提案，不设全控制面运行令牌。 |
| 硬约束 / 归属 | 权重不授予新容量；任务与核心代际重验；runnable 超过保护等待上限触发计量明确的公平恢复，不归为模型决策。 |
| 反馈 / 验收 | 在本地角色、已接入控制面、业务和系统工作并行压力下，验证CPU0及其他合格CPU均可运行业务、合法角色可迁移，身份/预算与CPU编号无关。检查权重效果、跨核计费、无AI及控制面DETACHED的确定性进度、旧CoreSet拒绝；另以无控制面包的冷启动持续创建和调度新任务证明本地独立性。单CPU同样执行逻辑隔离与可实现性准入。 |
| 基线 / 失败行为 | SAFE_EXEC保持合法承诺并使用确定性公平策略；基线权重和保护等待上限来自已授权DeploymentProfile，REF-A53-QEMU-4取1及100ms。超过等待目标须报告并触发已登记公平恢复，不把调度目标或QEMU结果宣称为硬实时。 |


#### 实时（RT）：保障模式、执行模型与阻塞依赖

**增量 A：实时（RT）**
- 普通任务保持 GENERAL。签名与配置明确选择后才受理 RT_SOFT 或 RT_STRICT。保障模式与 SERIAL_V1、PARALLEL_DAG_V1 执行模型分别绑定。实际入口链：`signed_business::prepare/open` → 受保护实时资格 → `Scheduler`（`scheduler/realtime.rs`）→ 原生 worker → `realtime::settle_dispatch` / `finish_realtime_job`。
- 合同：`0 < Q ≤ D ≤ T`，相位小于周期；原生路径要求 Q、D ≥ 4 ms，Q 不超原线程预算；原生任务预付 2 ms 执行片与 2 ms 停止余量；睡眠到下一名义释放点才确认周期完成。
- 并行 DAG：串行单节点与静态图（≤64 节点）分别建模；"每份合同至多一个未完成作业"与"作业内并行宽度"分开处理；固定放置，运行中禁止改图或迁核。
- 严格模式：1–64 个同核串行任务、唯一优先级、逐任务不动点分析（≤256 轮）、整组一次准入、禁止运行中替换。
- 阻塞依赖：先用同 CPU、非嵌套、无睡眠短门；PI、跨 IPC 预算继承、EDF/CBS 只在需求成立时另行设计。

#### WP07：承接默认实时接线并限定阻塞依赖（原 R1 WP07）


**主责：F02；F12 保持唯一预算权，F01/F03/F09/F13 提供直接证明。**

PR #341 已合入，按当前实现提交 核对接口、默认构建、普通授权入口、合同、JobKey、CPU grant、真实派发、计量、停止和结果发布；实际消费其成果或阶段出口时再绑定最终合入身份，开始核对和验证无需等待合入。RT R1.2 已有的固定 DAG、父预算、逐核计量、入核/关闭握手和可信汇合继续复用。

SERIAL_V1 的单作业并行度 1 只约束该模型。PARALLEL_DAG_V1 使用独立的有限图、节点状态、宽度、放置与结果发布规则；“最多一个未完成作业”和“作业内并行宽度”分别处理。专项原型的图规模和实验参数不能自动变成全平台保证。

同一个 JobKey 的预算、截止和已消费时间不因抢占、重试、迁核、控制面重接或周期变化刷新。Q_job 与 E_stop 的语义、真实储备及原主体费用归属继续沿用。普通额度耗尽时，必要完成与恢复仍有独立供给。

阻塞链先采用已经分析的同 CPU、非嵌套、无睡眠短门和有限服务预算。通用 PI、跨 IPC 预算/优先级继承、跨核锁及 EDF/CBS 只在实际需求成立时作为扩展，另行明确嵌套、循环、取消、权限边界和阻塞上界。Linux PREEMPT_RT 的优先级继承经验不自动证明 CyxiaOS 跨服务请求可实时完成。

配置变更消费 affected_contract_set、稳态和过渡期供给。现行 Profile 禁止在线改图或作业内迁核时，正确拒绝就是相应行为；不得为通过测试临时开放尚未证明的能力。

**出口：**默认镜像经正常入口可达，冷 OFF 可建立新合法任务，预算耗尽与停止/未知责任可追溯；SERIAL 与 DAG 分别报告。QEMU 用于当前功能和集成验收，物理最坏响应时间或严格实时声明另需匹配的平台分析和证据。


#### 统一 CPU 调度与逻辑保护域（原 SAD-00 §4）

定义 A=online∩healthy∩admitted 的可调度 CPU 集合，CPU ID 是不透明定位标识，不要求连续或从 0 开始。每个任务的 Eligible(t)=A∩affinity(t)∩feature_compatible(t)∩partition_allowed(t)。业务和系统服务使用同一规则，不存在控制核集合 C 或业务核集合 B。CPU0 只可作平台引导编号，不具有授权身份；引导结束后按普通合格 CPU 调度。

未收到静默 ACK 的 CPU 标记 SUSPECT，关闭新派发并保留相关页、DMA 和在途引用；超时不证明其已停止。服务与 CPU 生命周期分离：在证明旧服务所有者失权及状态可恢复后，服务可在其他合格 CPU 重建；不能证明隔离或容量不足时只对受影响作用域降级、停止或只读。单核平台无剩余执行资源时不得宣称继续运行。

#### 时间预算、准入与迁移（原 SAD-00 §4.1）

调度器依据能力、亲和、局部性、实时约束和当前负载选择 CPU。D01 的权重建议仍须独立裁决；权重不覆盖硬预留或隔离边界。系统服务与业务均可迁移，禁止把“服务优先级”实现成永久专用核心。应用亲和与部署分区是工作负载策略，不能形成控制核/业务核类型。

每个关键服务和业务实体声明 CPU 保留 R、消费上限 Q、补充周期 P 及相位、截止期 D、突发上界、最大并行度和可抢占边界；0≤R≤Q 只在同一区间同一口径比较，维护、IRQ、调度和恢复成本分别有账。ΣR/P 与实际容量比较仅是准入必要条件，仍须验证亲和、并行度、阻塞及最坏响应时间；Q 是消费上限，不将各主体上限之和当作承诺供给。恢复/最后进度保留不进入普通可借池；其他明确登记为可借的未使用 CPU 余量，只有在可验证回收时限内仍满足全部已准入供给时，才可供尽力工作使用，实际执行计入借用主体且不得重复硬承诺或重复记账。预算耗尽先背压可选推理与训练，关键安全/恢复保持已准入进度。

| 约束 | 可执行判断 |
| --- | --- |
| 业务硬预算 | 业务与关键服务的保留共同受每个调度域实际容量约束，单位为可核验 CPU 时间；窗口和比例来自 DeploymentProfile。不能用可见核数替代实际可供时间，也不能把 SMT 同胞视为独立满额核心。硬承诺不足时拒绝新准入或报告履约退化。 |
| 业务任务迁移 | 迁移先预留目标执行和状态资源，关闭源派发并确认唯一执行所有者已停止，再切换 owner_epoch 和当前 CPU 位置；已消费预算、债务和周期锚点随任务保留。只允许一次有效所有权提交，不可在两个 CPU 同时恢复同一任务。 |
| 不可迁资源 | 未完成 DMA、不可迁 IRQ、TLB 引用或无法中断的工作必须先排空或取得可靠复位/停止证明；否则取消迁移或保持隔离。CPU 编号不构成不可迁移理由，真实设备与执行上下文约束才是依据。 |
| 控制可运行性 | 确定性授权、发布、监督和恢复按各自预算准入到合格 CPU。其高优先级有有界工作量、抢占点和反优先级反转机制，不能无限饿死业务；单核时以受验证的时间复用满足可调度性。AI 失败不消耗关键恢复预算。 |
| 稳定性 | 核数、服务实例数、分片数分别声明且相互独立。调度变更具有滞回和最小驻留策略，但策略数值由配置与实测确定。缺少合法目的地时保持原所有权并报告不可迁移，禁止虚构容量或静默修改安全约束。 |

CPU 计账以实际执行时间为准，墙钟等待、阻塞、Guest 被宿主抢占时间分别观测。可归属系统调用和代理工作记发起主体，公共 IRQ/维护记系统账户；物理时间只计一次，父子租户保留和责任归因另列。预算更改、迁移、服务重启均不清除既有消费与未完成义务。


#### V0.30.3 正常签名任务的默认实时支持（原 实时·默认）

默认 AArch64 生产构建和 `cyxia-kernel-core` 启用 `v0303-realtime`。已有业务目录无需迁移。未提供实时授权的任务保持 GENERAL，签名清单选中的原生根任务可以取得 RT_SOFT 授权。开启或关闭控制面都使用同一个任务调度器。

本次在 `3ec0b468` 上复用 `a4b18eff` 的正常任务接入代码，保留当前分支的启动、控制面和回归检查。独立试验仍通过 `v0303-realtime-trial` 与 `v0303-realtime-selftest` 运行。默认功能没有引入 V0.30.2 的其他候选授权接口，也没有为任务授予 RT_STRICT 资格。

##### 代码入口

| 环节 | 实现与检查点 |
| --- | --- |
| 默认构建 | [内核功能](../../../../kernel/Cargo.toml#L19) 和 [内核核心库](../../../../crates/kernel-core/Cargo.toml#L7) 默认启用基础能力。[discover](../../../../kernel/build/business_realtime.rs#L13) 检查目录输入是否成对、是否允许使用 |
| 授权 | [qualify](../../../../crates/kernel-core/src/security/realtime.rs#L120) 验证签名和清单。[prepare](../../../../kernel/src/arch/aarch64/production/signed_business.rs#L883) 核对实际包，按原线程额度暂存 |
| 激活与派发 | [open](../../../../kernel/src/arch/aarch64/production/signed_business.rs#L1213) 调用 [activate_staged_realtime](../../../../crates/prototype/src/domains/tasks/scheduler/realtime.rs#L261) 统一起点。[dispatch](../../../../crates/prototype/src/domains/tasks/scheduler.rs#L764) 限制每次派发 |
| 执行与结算 | [worker](../../../../kernel/src/arch/aarch64/production/signed_business.rs#L1816) 持原派发凭据进入用户态。[settle_dispatch](../../../../kernel/src/arch/aarch64/production/signed_business/realtime.rs#L226) 校验回执和睡眠条件，调用[原调度器结算](../../../../crates/prototype/src/domains/tasks/scheduler.rs#L1199) |

##### 配置一个周期任务

在原有 `CYXIA_STARTUP_CATALOG_DIR` 中添加一对文件。目录仍需包含已签名的普通业务映像、部署配置及原有启动授权。清单按根任务选择器升序排列，未列出的任务不继承其他任务的实时权利。

| 文件 | 大小 | 含义 |
| --- | ---: | --- |
| `business-realtime.bin` | 320 字节 | 32 字节头及三个 96 字节的固定条目槽 |
| `business-realtime.sig` | 64 字节 | 由启动目录固定公钥验证的独立 Ed25519 签名 |

[清单编码器](../../../../tools/v0303_realtime_catalog.py) 能生成待签名字节。下面的例子只给第 2 个原生根任务配置 500 毫秒周期、400 毫秒相对截止时间和 30 毫秒 CPU 上限。

```python
# 在仓库根目录用 PYTHONPATH=tools 运行
from hashlib import sha256
from os import environ
from pathlib import Path
from v0303_realtime_catalog import encode_manifest, signature_message

catalog = Path(environ["CYXIA_STARTUP_CATALOG_DIR"])
image = (catalog / "business-package.elf").read_bytes()
policy = (catalog / "offline-config.bin").read_bytes()
manifest = encode_manifest([{
    "selector": 2,
    "package_digest": sha256(image).digest(),
    "phase_ns": 0,
    "period_ns": 500_000_000,
    "deadline_ns": 400_000_000,
    "budget_ns": 30_000_000,
    "priority": 10,
}], generation=1)
message = signature_message(sha256(policy).digest(), manifest)
```

用部署签名流程签署 `message`，将 `manifest` 和签名配对放入目录后重新构建。签名输入为 `CYX/STARTUP-REALTIME-SOFT/v1` 的 ASCII 字节、配置摘要与整份清单的 SHA-256 摘要顺序拼接。工具中的 `write_fixture` 只支持已固定公开测试公钥的临时目录。测试密钥不能用于部署。

清单代际必须非零并包含在签名内。它标识当前配置，没有单独的持久化防回滚计数器。实际派发受已确认的启动代际约束。

原生目录只支持选择器 1 至 3，优先级为 1 至 255，值越大优先级越高。要求相位小于周期，且 `0 < Q ≤ D ≤ T`。当前原生执行路径还要求 Q 和 D 至少为 4 毫秒，Q 不得超过原线程预算。签名、配置、映像、代际、条目或预算不合法时拒绝准入。缺失配对文件或关闭能力却提供清单会导致构建失败。选中 Linux 根任务会拒绝启动该配置，Linux 等待调用和派生任务目前没有周期完成接口。

##### 调度和执行约束

- 原有启动目录先验证操作系统配置和业务包，再独立验证实时合同。业务任务在原调度器暂存，全部根任务就绪并满足控制面启动条件后，以同一受保护时刻绑定相对相位。准备和启动等待不占用首个作业周期。
- [共享时间计算](../../../../crates/contracts/src/realtime.rs) 从绝对起点计算名义释放点。错过的空闲周期直接跳过。未完成作业的阻塞或唤醒保留已用 CPU 和截止时间。已有最低份额、线程上限和每核每 100 毫秒最多 90 毫秒的承诺上限仅适用于明确绑定旧目录的兼容/复现配置，不构成当前默认值或每核额度；当前路径的周期、上限、并行度和时间单位由已冻结的 DeploymentProfile/Budget 声明，同一父域/预算授权的实际 CPU 消耗跨核相加并由 F12 唯一账本消费。
- [任务调度器](../../../../crates/prototype/src/domains/tasks/scheduler/realtime.rs) 在同一张派发凭据上限制线程、物理 CPU 和作业额度。代办服务与调整派发也受这些限制。临近释放点或截止时间会缩短可用区间。调度器固定存储上限为 52,432 字节，启用实时目录时额外计入每 CPU 192 条的有界观测队列。观测丢失仍必须显式报告且不得删除；owner 于 2026-12-19 批准有界 trace-loss 语义，并按 OW07 follow-up 收敛为最终**交错有界 trace-loss** 口径：`RT_TRACE_LOST` 只记录证据，不重置已完成作业或当前链，完整 `RT_RELEASE→RT_SETTLE*→RT_COMPLETE→expected_release` 链跨 loss 逐条严格校验并累计 completed（此前完成的作业保留）。仅当 loss 后链实际出现 gap/mismatch 时才重同步：放弃当前在飞损坏作业，跳过残留 `RT_SETTLE`/`RT_COMPLETE` 直到下一 `RT_RELEASE`；重同步 release 须落周期网格、晚于此前最后 release 且 `c == b + DEADLINE_NS`，此前 completed 前缀保留；无 loss 时原 mismatch 仍抛原严格错误。`TRACE_LOSS_BOUND=4096` 是累计被抑制 push 数上限（`b` 为累计丢失计数，不是环容量 `RECORDS=192`；真实 artifact 达 540）；仅 periodic 用例（RT owner slot2）的 loss 在 `a==2`、`1 <= b <= 4096`、`c==0`（不饱和）、计数非递减时可容忍，越界/饱和/回退/budget loss 仍为 `TraceLossFailure`（分类 `TRACE_LOSS`）。PASS 要求 `completed_jobs >= 3` 且末尾 `current is None`，不要求全部 completed 都在最后一次 loss 之后；`RT_ANCHOR` 后 progress 仍须 ≥3。budget 用例、丢失超界/饱和、缺失/未闭合、STOP/TAIL、任何 fault 或报告 loss（`V020_SIGNED_REPORT_LOSS`）仍 FAIL；关键义务不得由丢失补足。第一版口径（最后一次 loss 后 ≥3、此前 completed 不计入、bound=192）及旧 native run `50485240118` 的 `TIMEOUT_INCONCLUSIVE` 作为历史保留，不篡改、不改判；详见[owner 决策记录](../../../implementation/f02-owner-decisions-20261219.md) §7.4。
- [原生任务的停止余量](../../../../kernel/src/arch/aarch64/production/signed_business/native_turn.rs#L27) 在没有实时清单的普通原生目录中也默认生效。普通原生根任务和获准的周期任务在同一张派发凭据内预付 2 毫秒执行片和 2 毫秒停止余量，在可用执行时间过半时请求定时中断。实际收费包括入口、执行和退出开销。定时器触发不证明任务已经停下。任何测得的超支都完整保留，无法证明执行费用时保留原派发。
- 短窗口和其他任务的临近事件只会退回未进入执行的派发。作业本身剩余不足 4 毫秒时，原生执行器停止该作业。超过退出余量的剩余值由 `RT_TAIL` 和 `RT_STOP` 原因 7 记录，回放要求未用额度加实际扣账恰好等于 Q。原因 1 的预算耗尽检查仍要求余额不超过退出余量。普通任务继续按窗口补充。已切分服务额度的目录中，未选中的根任务保留原有服务额度。
- 真正进入原生任务并成功执行睡眠至下一名义释放点或更晚，才可在结算后确认本周期完成。普通 I/O 阻塞、未进入执行、失败退出和旧回执均不能确认完成。撤销、代际变化、时钟异常和截止失败会关闭后续派发，未结算凭据保持有效。

冷启动时，Publisher 陷入后的请求复制必须一次完成。[minimum_decision_grant](../../../../kernel/src/arch/aarch64/production/signed_resident.rs#L1644) 让这个阶段等到当前生效的 Decision 额度完整可用再开始。仅在 staged cold-start 的 `await_deterministic_control` 启动范围内，owner 于 2026-12-19 批准将 Decision 域上限设为 1.5 ms/100 ms；稳态仍为 500 µs，退出该范围即恢复，其他 class、role、窗口与结算规则不变，任何测得超支仍完整保留。a4 旧观测最大 685,344 ns 在稳态 500 µs 下仍是超支，不因该 headroom 改判；1.5 ms 约为该最大观测的 2.19×，是 owner 批准的运行余量，不构成硬件 WCET 或正式门证据。详见[owner 决策记录](../../../implementation/f02-owner-decisions-20261219.md)。为减少控制器读取快照时的开销，[页表检查](../../../../kernel/src/arch/aarch64/window_path.rs#L228) 对四个特殊索引单独验证，其余索引每四个一组读取，按位累积差异。变更保留原控制面配额和页表验证规则。主机回归逐一覆盖七页共 3,584 个位置，确认两个可变槽可正常使用，其他位置的单项异常均被拒绝。相关源码摘要同步到 Chromium 的来源绑定，浏览器配置值和准入条件不变。

##### 复现

```sh
cargo test --locked --offline
cargo build --locked --offline --release --target aarch64-unknown-none-softfloat -p cyxia-kernel
RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_realtime_catalog_inputs tests.host.test_realtime_worker_settlement \
  tests.host.test_v0303_realtime_default tests.host.test_chromium_window_maintenance
python3 -B tools/verify_v0303_realtime_default.py run \
  --qemu "$QEMU_SOURCE/build/qemu-system-aarch64" --qemu-source "$QEMU_SOURCE" \
  --output "$OUT"
```

`QEMU_SOURCE` 指向仓库正常生产验证要求的 QEMU 10.2.2 源码树及其构建产物，包含每 vCPU 的 PMU 计量补丁和 MTTCG 的 CNTPCT 补丁。`OUT` 是仓库以外尚不存在的目录。验证器按预先登记的顺序构建三个独立签名镜像并冷启动，对照原始 UART、三个 EL0 栈读回值和普通任务进度。每个场景只启动一次，保留失败记录。可单独回放一个已采集场景。

```sh
python3 -B tools/verify_v0303_realtime_default.py replay \
  --input "$OUT/periodic-off/capture" --case periodic --control-plane off
```

QEMU 的 CPU 费用与响应时间只描述本次模拟运行，无法证明硬件最坏执行时间或硬实时资格。

##### 2026-12-13 本地验证

验证使用 `8c79a07a` 加本工作区改动。宿主为 Darwin arm64，工具版本为 rustc 1.95.0、Python 3.15.2 和 QEMU 10.2.2。固定运行 `final-5` 在启动前登记三个场景，各冷启动一次。运行期间宿主同时执行了部分构建与测试。两个周期场景均使用固定的 500 毫秒周期、400 毫秒截止时间和 30 毫秒 CPU 上限。

| 检查 | 结果 |
| --- | --- |
| 默认 Rust 测试 | 3,275 项通过，0 项失败，1 项按仓库设置忽略。忽略项为需要显式输出目录的 `export_native_power_cases` |
| 兼容性 | `cyxia-kernel-core --features v0302-candidate` 通过 1,291 项，忽略同一导出项。单独启用 `v0303-realtime-trial` 的 realtime 测试通过 17 项 |
| 主机与构建 | 15 组 Python 主机测试共 143 项通过。AArch64 默认构建、关闭实时入口的构建、独立实时自测以及 x86_64 独立自测均完成 release 构建。格式检查、源码绑定检查通过。原生 Clippy 完成，仍有 17 条警告 |
| `periodic-on` | 完成 3 个周期作业，最长响应 108.904 毫秒，单作业最高 CPU 用时 1.995498 毫秒。两个普通任务的进度均从 3 增长至 9 |
| `periodic-off` | 完成 4 个周期作业，最长响应 62.097008 毫秒，单作业最高 CPU 用时 6.002964 毫秒。两个普通任务的进度分别从 9、10 增长至 18、19 |
| `budget-off` | 不主动让出的任务被停止，实际扣账 26,669,424 纳秒，退回未执行尾额 3,330,576 纳秒，合计恰为 30 毫秒。停止后该任务进度保持 21，普通任务分别从 296、294 增长至 568、556 |

[本轮判定与摘要](../../../implementation/evidence/v0303-realtime-default-20261213/validation.json) 及[原始串口、EL0 栈读回和历史尝试](../../../implementation/evidence/v0303-realtime-default-20261213/raw-evidence.zip) 可单独核查。将压缩包解到新目录，使用上方回放命令，其中 `OUT` 指向解压位置。每个场景均从原始帧重新计算结果。前几轮的配置不符、进度采样不足、控制器超额和串口损坏记录均保留。最新两轮的三个实时镜像分别逐字节相同，第二轮还验证了普通目录路径变更后的构建。

###### 无清单兼容性

另用同一份业务包，关闭控制面，成对移除实时文件，保留其余已签名目录内容。首次基线对照因内核生命周期签名不同而拒绝启动。使用基线内核自己的生命周期签名复测后，在原版本和改动中间版本都观测到 3 次超额和隔离掩码 14。默认停止余量接入后，使用相同的最终镜像做两次独立冷启动。

| 宿主条件 | 三个普通任务的进度 | 派发次数 | 超额次数 | 隔离掩码 |
| --- | --- | ---: | ---: | ---: |
| 并行运行其他回归 | `3,2,3` → `6,5,6` → `9,8,9` | 26 | 0 | 0 |
| 单独运行模拟器 | `7,8,8` → `7,8,8` → `11,12,12` | 36 | 0 | 0 |

两次都没有实时授权事件，三个普通任务均完成计算并进入睡眠。[普通目录对照记录](../../../implementation/evidence/v0303-realtime-default-20261213/ordinary.json) 和[原始观测](../../../implementation/evidence/v0303-realtime-default-20261213/ordinary-catalog.zip) 与前述固定三场景分别保存。

##### 回退

恢复原有签名目录，成对移除新增清单和签名并重新构建、签署镜像，所有任务按原普通策略运行。要在构建时同时关闭内核的实时目录入口，可对 `cyxia-kernel` 使用 `--no-default-features --features v0199-local-native,v020-production`。这两种方式都不要求改写已有业务映像或磁盘格式。

#### V0.30.3 实时专项 R1.2 并行作业原型（原 实时·R1.2）

2026-12-12 · `RT_SOFT` · 默认关闭 · 代码基线 `90981489e99b849447cd7c916066ccfb93aa9350`

本次把 R1.2 主设计第 15 节的 **WP-10 并行预算与执行** 拆成下表 10 项。范围包含 WP-09 的静态图检查和原生执行所需的基础机制。当前仅提供 RT-PAR0 与 RT-PAR1 的部分证据，WP-01 至 WP-10 的整体交付、生产启用和严格实时资格均未验收。

设计来源为提交 `9277fc98139ba4196b86e775a112e63625ab9830` 的 `docs/design/v0.30.3-realtime/r1.2/`。已通过该目录的 `SHA256SUMS.txt` 校验，主设计与并行合同摘要随下方原始记录中的 `plan.json` 保存。设计仍为 Proposed，候选 Profile 保持 NOT_ACTIVE。

##### 项实现与验证范围

| 项 | 实现 | 已验证行为 | 设计用例 |
|---|---|---|---|
| [1](../../../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L9) | 串行及静态 DAG 合同 | 串行单节点，图最多 64 节点，拒绝重复主体、环、越界边、非法宽度及溢出 | RT-T01–02、51–53 |
| [2](../../../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L60) | 固定放置和供给预检 | 分别计算总工作量和关键路径，拒绝单核超载以及前驱完成后已无供给的反例 | RT-T54–55 |
| [3](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L216) | 周期释放和截止期 | 以原相位计算绝对期限，跳过过期时隙，每份合同最多一个未完成作业 | RT-T04、06、53 |
| [4](../../../../crates/kernel-core/src/v0302/budget/realtime.rs#L111) | F12 唯一父预算 | 普通授权和实时授权共享登记表。预留先于派发，核数不扩大正常预算 | RT-T56 |
| [5](../../../../kernel/src/arch/aarch64/smp/realtime.rs#L110) | 逐核计量和抢占恢复 | 定时器打断 EL0 计算，从保存的寄存器恢复。用各核计数器结算，等待不扣任务 CPU | RT-T09–10、56–57 |
| [6](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L273) | F02 就绪和前驱结果 | 高优先级优先，同级按索引。只允许后继读取已发布的直接前驱结果 | RT-T08、59 |
| [7](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L318) | 入核与关闭握手 | 入核重新检查 CPU 资格、代际和供给。关闭后拒绝新入核，封存未用票据和全部在途执行 | RT-T58 |
| [8](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L411) | 全体停止和未知执行 | 没有停止证明、计量丢失或计数器停滞均保留原预留。部分确认无法释放远端额度 | RT-T12–13、57–58、60 |
| [9](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L421) | 可信汇合和发布 | 只有所有必需节点完成才可读取整图输出。等于期限算按时，时间误差跨界返回 UNKNOWN，超租约禁止发布 | RT-T59–60 |
| [10](../../../../tools/verify_v0303_realtime.py#L75) | 冷 OFF 原生运行和独立回放 | 同一镜像运行新 DAG、受控停止及等价串行计算，记录原始帧、输入和统计量。回放不授予正式结论 | RT-T63、65–66 |

表中编号用于追溯已覆盖的行为。每个设计用例还有独立的平台、分析或组合负载义务。

##### 实现边界

- [F02 调度](../../../../crates/kernel-core/src/v0302/scheduling/realtime.rs) 使用受保护的独占 `Task` 和现有 `TaskPlacement`。图与权限由启动时的可信调用方提供。配置代际绑定未变，运行中禁止改图或迁核。每个节点一个独立的 `u64` 输出，禁止隐式读写其他节点内存。
- [静态图检查](../../../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs) 使用固定数组和 64 位依赖集合。图检查为 O(N²)，派发、结算与停止在图上的扫描为 O(N)，另有现成的拓扑和登记表检查。热路径无动态分配。这里的供给检查只能排除部分不可行配置，无法证明最坏响应时间。
- [F12 记账](../../../../crates/kernel-core/src/v0302/budget/realtime.rs) 维持正常结算量 + 未决租约完整上限 + 可用余额 = Q。另以 `u128` 累计尾差。只有可靠的未入核证明允许零扣费。停止预留为试验配置的上限，尚无独立平台停止供给证明。
- [AArch64 自测](../../../../kernel/src/arch/aarch64/smp/realtime.rs) 复用预建的独立地址空间、栈和 EL0 上下文。CPU0 管理派发并执行左分支与汇合，CPU1 经单槽邮箱执行右分支，另两核空闲。请求与已退出上下文的应答按 Release/Acquire 发布和获取。CPU1 的等待、CPU0 的协调与 UART 成本不计入节点预算。仅此试验使用固定核号。
- 两个 Cargo 清单和 SMP 入口文件受 Chromium 源码摘要约束。同步更新了 `ports/chromium/` 的三个绑定文件，保留原有配置值、容量、历史和验收状态。浏览器未参与本次运行。

##### 五轮冷启动

测试基于 Rust 1.95.0、AArch64 裸机发布构建、QEMU 10.2.2、每 vCPU 计量补丁、Cortex-A53 × 4、GICv2、MTTCG、256 MiB 内存及关闭的可选控制面。每轮以相同 ELF 独立启动。正式取样前固定了 5 轮、每轮 12 秒宿主超时和正 CPU 重叠要求，无加速比阈值。开发期的调试镜像不合并到这组结果中。

每轮第一次释放让两个分支各自累加 1 到 8,000,000，汇合求和再加 1。第二次释放同一张图，在一个本地票据已发出且远端入核握手已提交时关闭派发，取消本地票据后仍须保留 100 ms，收到远端匹配应答才允许进入失败终态。随后独立串行授权在同一镜像中连续执行两次累加，初值为 1。两种成功路径都须得到 `64000008000001`。

T = D = 500 ms，释放抖动上限 100 ms，Q = 300 ms。图宽度为 2，每节点最多 100 ms。串行任务独占自己的 300 ms。单次定时片最长 4 ms，每作业最多 64 份租约，每份尾差上限 1 ms，合计停止预留 64 ms。试验中背景计算依靠定时中断返回。

| 轮次 | 并行响应 ms | 串行响应 ms | 并行任务 CPU ms | 串行任务 CPU ms | 停止确认 ms | 同时执行下界 ms |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 21.605 | 26.374 | 19.362 | 18.622 | 5.242 | 4.714 |
| 2 | 19.716 | 22.432 | 20.513 | 18.609 | 5.250 | 4.667 |
| 3 | 43.684 | 26.289 | 40.959 | 18.762 | 5.149 | 4.733 |
| 4 | 23.150 | 26.174 | 21.180 | 18.646 | 5.098 | 4.827 |
| 5 | 19.571 | 34.684 | 20.701 | 25.019 | 5.191 | 4.655 |

15 次释放中，10 次按时完成，5 次按计划中止并确认停止。未观测到意外失败、过期、未决或丢帧。并行响应中位数为 21.605 ms，串行为 26.289 ms。第 3 轮并行更慢。样本和执行顺序固定，未消除模拟器、宿主调度与观测开销，不能据此承诺稳定加速。

响应从名义释放算到内核结算并读回输出后的 `RT_SEAL`。停止确认从关闭开始算到原预留全部解除。实际任务 CPU 取各段 PMU 差值之和，计入 EL0 入口封装及向量前导，定时 IRQ 在 Rust 服务前采样。CPU0 在释放到确认区间内的其他开销单列为 `cpu0_aux_ns`，包括观测开销。每批双分支各自的 CPU 消费之和减去两者共用的墙钟跨度，取本轮最大正值，得到至少一批确实同时执行的下界。该值不能外推到实机。

[逐轮结果](../../../implementation/evidence/v0303-realtime-r12-20261212/validation.json) 和 [原始试验记录](../../../implementation/evidence/v0303-realtime-r12-20261212/raw-evidence.zip) 包含配置、构建及计量身份、原始 UART 和每轮结论。公开包将启动命令中的 QEMU 与内核路径替换为 `${QEMU_SOURCE}/build/qemu-system-aarch64` 和 `${RT_ELF}`，并重算对应的输入及归档摘要。结果索引保留原始输入摘要。UART 字节和所有计量值保持不变。离线回放仅读取数据。

##### 验证与复现

在仓库根目录执行。下列命令使用已经安装的锁定工具链和已打补丁的本地 QEMU 源码树。原始试验使用 `rustc 1.95.0`、`CARGO_INCREMENTAL=0` 和 `CARGO_PROFILE_TEST_DEBUG=0`。

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial
python3 -B -m unittest tests.host.test_v0303_realtime \
  tests.host.test_chromium_binding_freshness tests.host.test_chromium_profile_bindings \
  tests.host.test_chromium_va_layout tests.host.test_chromium_b1_judges \
  tests.host.test_signed_startup_wait

export CARGO_TARGET_DIR="$(mktemp -d)"
CYXIA_CONTROL_PLANE=off cargo build --locked --offline --release \
  --target aarch64-unknown-none-softfloat -p cyxia-kernel \
  --no-default-features --features v0303-realtime-selftest
cp "$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/release/cyxia-kernel" "$CARGO_TARGET_DIR/rt.elf"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime.py --elf "$CARGO_TARGET_DIR/rt.elf" \
    --qemu-source "$HOME/cyxia-native/qemu-exact-20261106" --output "$CARGO_TARGET_DIR/run-$i"
done
cargo build --locked --offline --release --target aarch64-unknown-none-softfloat -p cyxia-kernel
```

离线核对归档无需启动虚拟机。目录回放比较输入、校验器、相关源码摘要和独立重算值。仅传入 `uart.bin` 可以检查事件语义，无法核验构建身份。SHA-256 用于识别数据变化，不能替代签名或证明镜像来源。

```sh
records="$(mktemp -d)"
unzip -q docs/implementation/evidence/v0303-realtime-r12-20261212/raw-evidence.zip -d "$records"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime.py --replay "$records/run-$i"
done
```

| 验证层 | 本地结果 | 限制 |
|---|---|---|
| [内核核心测试](../../../../crates/kernel-core/tests/realtime.rs) | 1,284 通过，0 失败，包含新增 17 项 | 仓库默认忽略一次性冷启动数据导出 `export_native_power_cases` |
| [轨迹负例](../../../../tests/host/test_v0303_realtime.py)、启动等待、Chromium 绑定和判定器 | 共 100 项通过 | 合成帧只用于验证校验器 |
| AArch64 构建 | 自测与默认发布构建均成功。仅自测 ELF 包含 `smp_rt_sum`、`RT_JOIN` 和 `RT_SERIAL` | 未执行默认镜像的全系统验收 |
| 原始记录回放 | 5 轮一致。另行替换运行轨迹、并行度、完成数、消费顺序和正式结论均被拒绝 | 本地 QEMU 诊断证据 |

额外回归单独计数。macOS arm64 上运行 `python3 -B -m unittest tests.host.test_process_vm_owner` 时，原版的 10 个子场景编译失败。基线提交也能复现。原因是 [owner_context.rs 第 94 行](../../../../kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs#L94) 使用 ELF 段名 `.bss.sec_n`，Mach-O 要求同时指定段和节。仅在临时副本把该属性的值改成 `__DATA,__sec_n` 后，5 个测试方法全部通过。仓库里的该文件未改，临时副本结果只用于区分平台兼容问题。

新增 Rust 文件通过 rustfmt 检查。Clippy 未报告新增实时文件的警告，核心库原有警告仍在。保留了新增测试在实现前识别出的边界条件，包括跨节点旧计数器重放、撤权后已封存结果丢失、超租约发布及零增量计费。

##### 回退与后续验证

保持默认构建即可停用试验。仅使用内核核心库时不启用 `v0303-realtime-trial`，镜像不启用 `v0303-realtime-selftest`。无需迁移 ABI、磁盘或用户配置。回退源文件时应一并还原对应 Chromium 源码摘要和历史记录。

试验只覆盖可信内核建立的固定 CPU 计算。尚未接入生产任务授权、跨任务抢占、在线重配置、持续工作集与恢复资源证明、设备工作流或 Linux 实时接口。共享负载、实机时间上界、最坏停止延迟及严格准入充分性仍待验证。所有记录保持 `formal_verdict=false`。

#### V0.30.3 十任务固定优先级调度与严格实时准入（原 实时·严格）

2026-12-13 · 实现提交 `3cab84f85f66eacd6038f97039327e465838606f` · 默认关闭

本次实现 R1.2 的 `RT_STRICT` 准入和运行时约束，范围为一颗指定 CPU 上的独立周期任务集（`SERIAL_V1`）。AArch64 自检以 `Mode::Trial` 执行十个任务，先验证缺少硬件证据的严格请求被拒绝。**实体硬件的 RT-P3 资格仍未验收**。已有 [RT_SOFT 并行原型](../../../implementation/v0303-realtime-r12.md) 继续独立运行。

[设计原文](https://github.com/cyllor/CyxiaOS/tree/9277fc98139ba4196b86e775a112e63625ab9830/docs/design/v0.30.3-realtime/r1.2) 第 7.1、7.2、7.4 和 16 节分别规定准入、响应时间分析、在线切换和验收条件。复核过该版本的 `SHA256SUMS.txt`。此处只记录覆盖到的行为，不给整个验证矩阵判定通过。

##### 十项实现

| 项 | 入口 | 约束与验证 |
|---|---|---|
| 1 | [任务合同](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs) | 1 至 64 个串行任务，同核、固定相位、唯一优先级和身份，要求直接供给及已绑定的 WCET 和阻塞界。拒绝多节点、未知供给和额外节流。 |
| 2 | [响应时间分析](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs#L139) | 按纳秒计算逐任务不动点。拒绝溢出、超期、租约不足或 256 轮内未收敛的配置。 |
| 3 | [证据校验](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict/certificate.rs) | 受保护的平台调用方提供受信公钥及实测的构建、平台、工作负载身份。Ed25519 签名覆盖带域标识的 SHA-256 摘要，绑定时间和分析证据、任务参数、响应界以及各项代际。试验授权无法开启严格模式。 |
| 4 | [整组准入](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L139) | F02 复用原有任务和放置机制。F12 仅从空登记表暂存整组授权，预检全部结果槽和活跃代际，全部成功后一次提交。禁止运行中替换。 |
| 5 | [释放和选取](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L277) | 绝对相位加周期确定每次释放和期限。位图选择最高优先级，跨期、漏放、时钟回退或抖动超界时关闭整组。 |
| 6 | [抢占和预算](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L293) | 在下次释放、所有在途期限、本次剩余额度减提前量三者中取最早时刻。恢复沿用原作业、期限和剩余额度，按 PMU 实耗结算。 |
| 7 | [停止和发布](../../../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L377) | 验证对应执行的停止证明、跨授权计数器单调性和结算后时间。确知等于期限可通过，跨界未知、超限或资格变化时禁止发布。缺失计量或停止证明时保留原预留，迟到的有效证明只允许结清。 |
| 8 | [十任务 AArch64 自检](../../../../kernel/src/arch/aarch64/smp/realtime/strict.rs) | CPU0 上十个独立的 EL0 上下文、页表根和栈。空闲时另跑忙循环，定时器 IRQ 抢占，结束后才输出串口记录。 |
| 9 | [独立回放](../../../../tools/verify_v0303_realtime_strict.py) | 从 UART 帧重建释放、就绪、选择、计量、停止和结果。对本组同周期任务枚举干扰区间，独立复算响应界。 |
| 10 | [回归与 CI](../../../../.github/workflows/v0303-realtime-trial.yml) | [内核测试](../../../../crates/kernel-core/tests/realtime_strict.rs) 覆盖边界和撤销，[宿主测试](../../../../tests/host/test_v0303_realtime_strict.py) 注入错误记录。软实时和严格实时试验各固定冷启动五轮，分别保存产物。 |

##### 分析的前提与数值

每个作业最多取得 `L` 次执行租约。将每次派发和结算费用合并计入该作业的干扰量，维护项仅含未归属到作业的费用。高优先级任务按全部可用预算计算。对任务 i 的每个高优先级任务 h，使用以下递推。

```text
A_i = Q_i + E_stop_i + L_i × dispatch
W_i(0) = A_i + B_i
W_i(n+1) = W_i(0) + Σ_h ceil((W_i(n) + J_h) / T_h) × A_h
           + IRQ(W_i(n)) + maintenance(W_i(n))
R_i = J_i + W_i(收敛) ≤ D_i ≤ T_i
```

准入分析最坏工作量为 `O(256 × N²)`。存储按任务数 N 和全周期内的结果槽数 S 静态分配。每轮扫描 N 个任务，位图选取为常数时间，另行校验 CPU 拓扑。调用方须保证独占、受保护的准入与结算过程。模型不覆盖自挂起、锁依赖、在线迁移、任意父级供给间隙或外设完成期限。

| 任务 | 优先级 | 首次释放偏移 | 求和项数 | 假定 WCET | CPU 预算 Q | 停止提前量 |
|---|---|---|---|---|---|---|
| 1 至 9 | 10 至 2 | 14 ms | 120,000 至 200,000，步长 10,000 | 30 ms | 35 ms | 4 ms |
| 10 | 1 | 0 ms | 22,000,000 | 225 ms | 250 ms | 20 ms |

- 周期 1,600 ms，期限 1,300 ms，释放抖动界 80 ms，阻塞界 5 ms。每作业最多 12 次租约，每次派发费用和停止超额上限各 1 ms，停止墙钟延迟上限 30 ms。中断和维护各按每 100 ms 最多 1 ms、无额外抖动建模。
- 在这些假设下，任务 1 至 10 的条件响应上界依次为 **146、207、266、327、388、447、508、567、628、908 ms**。以上参数用于试验，尚无实体平台证明。
- 前两周期各产生十个正常作业。每次输出为任务编号减一、周期序号从零起乘十、以及从 1 到指定项数之和三者相加。第三周期只释放任务 10，注入极大循环上限。必须触发预算停止、结清实耗、关闭整组，并保留且仅保留前 20 份结果。

开发时，未提前设置预算闹钟的两次探测分别消耗 251.618873 和 254.959914 ms，超过原定的 250 ms 预算和 1 ms 单次停止余量。修正后从原额度内预留提前量，准入要求 `WCET + 提前量 + 派发费用 ≤ Q`。未放宽预算和单次停止余量，仍记录完整实耗。下表只列修正后按固定计划运行的全部五轮。

##### 本地验证

Rust 1.95.0，QEMU 10.2.2 加项目逐核 PMU 补丁，virt-10.2、GICv2、Cortex-A53 × 4、256 MiB、MTTCG，控制面关闭。严格试验将所有实时任务固定在 CPU0。最大响应从名义释放算至结算后封存。表内时间单位为 ms。

| 冷启动 | 正常按时完成 | 抢占后恢复 | 最大响应 | 故障作业 CPU 实耗 | 故障作业发布 |
|---|---|---|---|---|---|
| 1 | 20 | 2 | 36.648000 | 234.427583 | 0 |
| 2 | 20 | 2 | 37.482000 | 234.822711 | 0 |
| 3 | 20 | 2 | 35.165008 | 234.962539 | 0 |
| 4 | 20 | 2 | 36.528000 | 233.104541 | 0 |
| 5 | 20 | 2 | 35.273008 | 234.996461 | 0 |

原软实时自检另跑五轮，全部通过。内核核心测试 1,303 项通过，1 项导出工具按原设置忽略，其中新增严格实时测试 19 项。选定的 Python 宿主测试 104 项通过。默认内核、软实时和严格实时自检镜像均构建成功。默认镜像未检出两种自检的标识。新增内核 feature 改变了 `kernel/Cargo.toml` 的摘要，随附更新了 Chromium 绑定记录，未改变运行阈值。

[验证索引](../../../implementation/evidence/v0303-realtime-strict-20261213/validation.json) 与 [原始记录](../../../implementation/evidence/v0303-realtime-strict-20261213/raw-evidence.zip) 保存计划、构建摘要、逐轮退出状态、输入和 UART。归档仅将命令参数中的 QEMU 和内核路径换为占位符，并重算输入摘要。索引保留原始摘要。全部十轮已解压回放并与原始 UART 逐字节比对。

##### 复现与退出

在仓库根目录使用与实现提交相同的代码回放。下面的命令不启动 QEMU，也不执行记录中的命令。

```sh
set -eu
records=$(mktemp -d)
unzip -q docs/implementation/evidence/v0303-realtime-strict-20261213/raw-evidence.zip -d "$records"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime_strict.py --replay "$records/strict-$i"
  python3 -B tools/verify_v0303_realtime.py --replay "$records/soft-$i"
done
```

重新采集时先按工作流构建绑定版本并应用唯一的 PMU 补丁。将 `QEMU_SOURCE` 指向其源码目录，安装 Rust 1.95.0 及 `aarch64-unknown-none-softfloat` 目标。

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo fetch --locked
cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial
python3 -B -m unittest tests.host.test_v0303_realtime tests.host.test_v0303_realtime_strict \
  tests.host.test_chromium_binding_freshness tests.host.test_chromium_profile_bindings \
  tests.host.test_chromium_va_layout tests.host.test_chromium_b1_judges \
  tests.host.test_signed_startup_wait
CYXIA_CONTROL_PLANE=off cargo build --locked --offline --release \
  --target aarch64-unknown-none-softfloat -p cyxia-kernel \
  --no-default-features --features v0303-realtime-strict-selftest
elf="$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/release/cyxia-kernel"
failed=0
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime_strict.py --elf "$elf" \
    --qemu-source "$QEMU_SOURCE" --output "$CARGO_TARGET_DIR/strict-$i" || failed=1
done
test "$failed" = 0
```

移除自检 feature 并恢复默认构建即可退出。未新增用户 ABI、生产签发密钥或默认启动路径。单元测试仅用合成密钥检验验签逻辑。实体启用仍需平台权威绑定确切的构建、设备和任务集，提供可复核的 WCET、阻塞、供给、调度与计量开销、IRQ、停止和共享资源干扰上界，完成匹配硬件与混合负载测试并签发证据。五轮 QEMU 观测不能替代这些义务。

### 8.2 进程与线程管理 D02

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 创建速率、活跃线程数、阻塞比例和待准入数按资源域、时间窗及真实容量采集。REF-A53-QEMU-4旧特征H分别1000、64、1000、64；其他部署使用匹配的特征Schema，不让H64成为线程总量上限。 |
| AI 建议 / 编码 | 新创建额度按资源域及DeploymentProfile的创建周期W_spawn管理；动作候选由已登记策略提供，REF-A53-QEMU-4为每100ms的{1,2,4,8}。线程、组和待创建队列数量由能力、内存、完成与恢复预算联合准入；64线程为参考实例，不是架构上限。 |
| 执行 / 生效点 | 本地任务管理器按已冻结W_spawn覆盖式补充令牌，不累积；control_plane.enabled=false或接入未就绪时也按本地规则受理新创建，不调用可选控制面RPC取得额度。请求先核验真实调用者、登记包、资源域与代际、quota及request_id。队列和线程槽按本次配置已预留容量准入；已创建任务运行预算归统一调度账本，必要恢复创建具有独立计账且预先保留的进度。 |
| 硬约束 / 归属 | 不得因令牌收缩终止已存在任务；等待创建不等于成功授予。失败请求保留 request_id，重复请求不重复建立进程。 |
| 反馈 / 验收 | 按配置容量执行低于、达到和超过线程/待创建上限的突发请求，并跨创建周期、并行重试和AI停用；验证创建数、幂等及未授权包拒绝。REF-A53-QEMU-4保留64请求参考用例，新增不同规模用例另建证据。 |
| 基线 / 失败行为 | 额度不足EAGAIN/受保护排队；AI失效或控制面DETACHED不停止合法创建；本地规则与账本独立决定新准入，仍合法的已批准参数可保持或由本地规则续期，到期按当前约束选择合法配置，开关本身不自动清空参数。REF-A53-QEMU-4基线令牌2；若配置已改变不能强行恢复旧值。必要恢复创建不等待模型。 |


#### 进程对象图、派生语义与边界

**增量 B：进程对象图与 RuntimeOwner（R1 WP02、LAC §8）**
- 明确 Task、ThreadGroup、AddressSpace、FDTable、RuntimeBinding、ResourceDomain 的共享矩阵，映射到现有类型，不要求每个概念新增模块。
- 派生顺序：准备资源 → 沙箱与继承净化 → 最终核验 → 发布 RUNNABLE；exec 提交前保留旧映像权威，exec 为调用进程解除 CLONE_FILES 共享后再落实 CLOEXEC；zygote 无 exec 派生须独立净化继承。
- 创建、退出、迁核保持同一主体、原账本与周期；迁核以执行上下文为单位。

**增量 C：Linux 与浏览器进程语义**
- LAC L2：clone/fork/vfork、exec/wait、信号返回、TLS、futex。当前原生约束"F02 不引入 fork/exec、仅受控静态 PIE"被 LAC 有意扩展，须按配置启用，不得描述为原规范已含。
- BR：renderer/network/graphics 各进程由受保护启动，派生与继承矩阵（FD/OFD/端点/映射/能力/预算白名单）在缩权提交后才运行不可信代码。

**边界**：Linux 根任务选实时当前被拒绝，Linux 等待与派生任务无周期完成接口；ABI 前端不得另建调度器。
**来源**：[默认实时](../../../implementation/v0303-realtime-default.md)、[R1.2](../../../implementation/v0303-realtime-r12.md)、[严格实时](../../../implementation/v0303-realtime-strict.md)；R1 WP02/WP07；LAC §8.1；Browser §5.1。

#### 必须冻结的逻辑对象（原 LAC §5.2）


| 对象 | 最少字段 | 禁止的解释 |
| --- | --- | --- |
| `LinuxAppProfile` | ID/修订、ISA/端序/页大小、ABI/UAPI 源版本、特性/失败表、配置摘要、资源上限、允许对象与设备 | 不得与 F08 驱动 `LinuxCompatProfile` 混同 |
| `RuntimeBundle` | 不可变摘要、loader/libc/库/数据清单、依赖与许可证、签名验证记录、布局、回退关系 | 只有一个 libc 名称或发行版名称不构成冻结 |
| `ApplicationManifest` | 来源类型、原包/ELF/依赖摘要、入口、工作流、兼容配置、原生授权上界 | 包自称 root/可信不能授予权限 |
| `AbiBinding` | 真实主体、ISA、ABI 类型/版本、Profile 摘要、运行时摘要、映像代际 | 不允许通过 syscall 参数直接改写 |
| `CompatOperation` | 主体/线程/映像代际、内部操作键、对象引用、阶段、已完成量、取消/期限、完成资源 | Linux 用户参数不作为可信内部请求键 |
| `CompatibilityEvidence` | 源码/构建/应用/库/平台/负载/判定器摘要、原始证据、状态及原因 | 截图、旧 PASS、静态检查不得代替运行证据 |

首轮可用 REF-A53-QEMU-4 作为候选测试环境，但 4 vCPU、1 GiB RAM 不是本兼容层的最低需求或已证明容量。页大小建议先固定为 4 KiB 小端 AArch64；其他页大小、HWCAP、SVE/SME/MTE/PAC/BTI 等以实际保存恢复与安全支持为准。未实现的 CPU/内核特性不能通过 auxv 或版本字符串冒充支持。

配置关键字段未绑定时标 `UNBOUND`，准入失败；不能把空值当无限、零成本或已经批准。参考 Linux 内核/UAPI 版本按当前切片在 L0 准备时固定，不宣称支持该版本的全部特性。`uname` 的 ABI 呈现须与 Profile 一致，诊断同时保留真实 CyxiaOS 构建身份；不能仅提高版本字符串使应用绕过探测。


#### ELF、动态链接与可信装载（原 LAC §7）


##### 推荐职责划分

内核验证并装载主 ELF 与被批准的 `PT_INTERP`，建立地址空间和初始栈；原版用户态动态链接器完成共享库重定位、符号版本、TLS 和 `dlopen`。不把 glibc 动态链接器重新实现到 EL1 中。ET_DYN 是映像类型，不能简单等同于“任意动态程序”，仍须检查其实际 headers 和执行链。[W08](../03_需求与验收追溯矩阵.md#la-w08)[W09](../03_需求与验收追溯矩阵.md#la-w09)

##### 装载契约

- 校验 `e_machine`、ELF64、端序、文件边界、加法溢出、段重叠、页对齐、映射权限及入口落点。
- `PT_INTERP` 路径只能在该应用运行时根视图中解析，禁止回退到其他运行时或宿主路径；解析和执行授权绑定已验证的文件对象与不可变内容摘要，防止 TOCTOU。
- 创建 `argc/argv/envp/auxv`，保持初始 SP 16 字节对齐、数组终止和指针有效性，准确填充 PHDR/PHENT/PHNUM/ENTRY/BASE/PAGESZ、UID/GID、随机数据、HWCAP 和安全状态，以 `AT_NULL` 结束辅助向量。AArch64 动态 CLI 提供含必要信号返回入口的最小真实 vDSO，并让 `AT_SYSINFO_EHDR` 指向实际映像。时间查询的 vDSO 快路径可以后置，保留合法 syscall 回退；任何开发配置都不能填入伪造 vDSO 地址。[W09](../03_需求与验收追溯矩阵.md#la-w09)[W10](../03_需求与验收追溯矩阵.md#la-w10)[W21](../03_需求与验收追溯矩阵.md#la-w21)
- AArch64 TLS 按目标 ABI 使用线程指针，保存/恢复 TPIDR_EL0、FP/SIMD 与必要控制状态；未支持扩展状态不对应用宣称。[W09](../03_需求与验收追溯矩阵.md#la-w09)
- 文本 RX、数据 RW、栈 NX；动态链接器完成重定位后通过真实 `mprotect` 收紧 RELRO。首期不支持需要 W+X/text relocation 的应用；JIT 另设受控能力和写/执行转换，不全局关闭 W^X。
- 动态库与可执行映射必须属于获准闭包；解释器执行脚本仍受脚本来源、数据访问和子程序执行权限约束。Python 等解释器可在获准工作目录运行脚本；这不授予脚本额外系统权限。
- `LD_LIBRARY_PATH/LD_PRELOAD` 等不能逃逸已批准执行闭包；对要求被禁止路径/注入功能的工作流明确标不支持，不修改 ELF 后仍标原始二进制。

##### exec 事务

逻辑阶段为：验证请求与目标 → 暂存新映像和资源 → 准备其他线程的停止/提交协议 → 原子切换 → 回收旧映像。

提交前失败释放暂存资源，保留能继续执行的旧映像；到达不可回退点后的故障按进程失败处理，不假称回到旧程序。成功提交按 Linux 规则处理其他线程、信号处置、CLOEXEC 和执行属性；保留应继承的身份与资源域，累计消费不归零。跨 personality 的 exec 首期不开放；访问原生服务通过既有受保护机制或受控启动器完成。[W08](../03_需求与验收追溯矩阵.md#la-w08)

##### 原始 glibc 冷启动关卡

进入应用 main 之前就有运行库初始化依赖，不能只验证用户主动调用的 pthread 探针。对冻结的原始 loader/libc 记录并验证完整启动调用链，至少包含初始栈/auxv、TLS、`set_tid_address` 的真实 TID 返回及退出清零义务、robust-list 注册、以及 `rseq` 的真实注册或一致缺失路径；然后继续验证首个线程创建、join、取消和进程退出。

已核对的 Debian glibc `2.41-11` 同系列源码会把 `set_tid_address` 的返回写入主线程 TCB，并执行 robust-list 与 rseq 初始化；它不能证明本方案候选 `2.41-12+deb13u5` 已经通过。本关卡必须复核最终包的实际实现与运行行为。[W22](../03_需求与验收追溯矩阵.md#la-w22)

缺失接口只有在该原始构建确实执行合法回退且目标工作流不依赖缺失语义时，才可以从其必需集排除。`rseq` 不能对主线程假成功、对其他线程再失败；上游曾明确加入这种不一致导致致命错误的处理。初期可以选择一致且真实的未支持路径，但要针对冻结构建实测。不得通过替换 libc、重编译或私有 syscall 补丁后仍标原始运行时通过。[W23](../03_需求与验收追溯矩阵.md#la-w23)

##### 静态 musl 装载基线、RuntimeBundle 冻结候选与 LA-R 前置序列

**首个准入切片是静态 musl 闭包，不是动态 glibc。** §6.3 的生产准入路径先在 `LA64-STATIC-v1`（L1）落地：AArch64 静态 musl 1.2.6 ELF 以 `ET_EXEC` 装载，libc 以静态归档链入映像，**无 PT_INTERP、无独立动态装载器**，因此不消费 §7.1–§7.4 的动态链接/冷启动关卡。其装载基础是 `crates/posix/src/executable.rs::parse_for_profile`（受控 ELF64 小端、`e_machine=183`、段权限/对齐/重叠/边界），编号基础是 `crates/posix/src/linux_abi.rs::decode`（pinned musl 1.2.6）。动态 glibc 的 Debian 13 arm64 固定快照（LA-ADR-003）是 L3 的独立后续切片，其 loader/libc 冻结与 §7.4 冷启动关卡不适用于本静态候选，二者不混用摘要或证据。

[RuntimeBundle 冻结候选](../contracts/lac/runtime_bundle_candidate.json) 登记该静态 musl 1.2.6 arm64 闭包的冻结候选身份。按 §5.1/§5.2，正式冻结必须记录快照日期、包版本、来源签名验证结果和实际字节哈希；本候选**未下载目标包、未验证签名、未计算字节哈希**，相应字段一律标 `UNBOUND`/`NOT_RUN`，不虚构任何无法验证的摘要。候选字段与状态如下：

| 冻结字段 | 候选当前值 | 状态 |
| --- | --- | --- |
| 不可变摘要（immutable digest） | 未计算 | `NOT_RUN` |
| 快照日期（snapshot date） | 未下载，无快照 | `UNBOUND` |
| 包版本（package version） | musl `1.2.6`（编号源已在代码 pinned）；发行版包版本未取 | 版本 `PINNED_IN_CODE`；包版本 `UNBOUND` |
| 来源签名验证（source signature verification） | 未执行 | `NOT_RUN` |
| 字节哈希（loader/libc/库/数据） | 未计算 | `NOT_RUN` |
| 依赖与许可证、布局、回退关系 | 未冻结 | `UNBOUND` |

候选只用于让 L2 门控构造器有一个可消费的冻结候选身份与字段骨架；它不构成冻结、不授予执行资格、不提升任何门。取得真实包字节、签名验证与哈希后，须生成新运行时代际并按 §14 激活/回退规则登记，不自动混入旧配置。

**LA-R 前置序列（门控生产准入）。** 生产准入按 §6.3 消费下列 LA-R 需求的前置 LA-T 真实证据；映射与 [verification_plan.json](../verification/lac/verification_plan.json) 的 `requirements`/`test_groups` 互反映射一致（本次不改计划），全部 LA-T 当前 `NOT_RUN`、`command=null`、`command_status=NOT_IMPLEMENTED`：

| LA-R 需求 | 前置 LA-T 组 |
| --- | --- |
| LA-R01 同 ISA 原始 Linux 二进制运行 | LA-T01、LA-T02、LA-T17、LA-T19 |
| LA-R02 原生 ABI 与 Linux ABI 并存 | LA-T01 |
| LA-R03 进程/线程/VM/文件/事件语义闭环 | LA-T03、LA-T04、LA-T05、LA-T06、LA-T07、LA-T08、LA-T09、LA-T19 |
| LA-R04 权限隔离 | LA-T02、LA-T04、LA-T10 |
| LA-R05 有界资源与完成保障 | LA-T03、LA-T05、LA-T06、LA-T08、LA-T09、LA-T10、LA-T11、LA-T13 |
| LA-R06 控制面完全可选 | LA-T12、LA-T13 |
| LA-R07 可追溯支持声明 | LA-T16、LA-T17、LA-T19 |
| LA-R08 演进不破坏旧 ABI/介质 | LA-T07、LA-T16、LA-T18 |
| LA-R09 图形和网络按真实能力扩展 | LA-T14、LA-T15 |
| LA-R10 可重现性能评估 | LA-T18 |

前置证据按阶段生产，准入只消费在该阶段或之前已生产的组（计划 `stages`/`conditions` 的无环依赖）：

| 阶段 / Profile | 生产准入前置 LA-T（该阶段或之前生产） | 门控的生产准入 | 当前状态 |
| --- | --- | --- | --- |
| L1 / `LA64-STATIC-v1` | LA-T01、T08、T09、T11、T12、T13、T18（静态子集） | 静态 musl 装载准入（§6.3 首个切片） | NOT_RUN |
| L2 | LA-T01、T03–T13、T18 | 进程/VM/文件闭环准入 | NOT_RUN |
| L3 / `LA64-CLI-v1` | LA-T01–T13、T17、T18、T19（启用升级另需 T16） | 原始动态 CLI 准入 | NOT_RUN |
| L4 / `LA64-NET-v1` | 对应 CLI 组 + LA-T14（升级另需 T16） | 应用网络准入 | NOT_RUN |
| L5 / `LA64-DESKTOP-v1` | 对应 CLI 组 + LA-T15（用网络才加 T14，升级才加 T16） | 桌面/会话准入 | NOT_RUN |
| L6 / `LX64-CLI-v1` | 对应 CLI 组在 x86-64 重验（条件 T14/T15/T16） | x86-64 独立准入 | NOT_RUN |

静态 musl 候选的生产准入因此门控于 L1 静态子集证据，其中 LA-T01（ABI/0x40/0x50/历史 NativeOs 交叉）是 §6.3 撞号负控的直接前置。LA-T14/T15 不阻断不使用网络/桌面的 L1/L3 切片。任何 LA-T 未取得真实运行证据前，对应 Profile 的生产准入保持关闭，Linux 分支保持 ENOSYS；不得以文档纳入、静态检查或候选身份代替运行证据，也不得宣称 LA-R/G 门通过。


#### 进程、线程、信号与等待（原 LAC §8）


##### fork/clone/posix_spawn 的闭环

Linux 的库函数名与各 ISA 的原始 syscall 集合不同。AArch64 的 fork 类行为可由 `clone` 组合承载，不能给它随意补一个 x86-64 fork 调用号。首个动态 CLI 配置应覆盖实际冻结 glibc 的 pthread、fork 和 posix_spawn 路径。

| 机制 | 推荐契约 | 首期边界 |
| --- | --- | --- |
| 线程 clone | 准确处理共享 VM、FD/信号表、TLS、parent/child TID、clear_child_tid | 支持冻结运行库所需组合，不能把所有组合视为同一种线程 |
| fork 类 clone | 只复制调用线程；私有地址空间，继承 FD 引用与必要进程状态 | 先实现有界、正确的复制/快照；COW 优化独立证明 |
| vfork 类 clone | 支持运行库需要的 `CLONE_VM + CLONE_VFORK` 等组合，真实共享与调用方暂停，直到子进程 exec/exit | 是动态 CLI 的依赖项；未具备时阻断使用该路径的工作流，不能用普通 fork 冒充 |
| clone3 | 可先如实缺失，只有冻结运行库成功回退时才不阻断该应用 | 不把“允许 ENOSYS 回退”推广到所有 glibc 构建/调用者 |
| wait/退出 | PID/TID、线程组、退出状态、僵尸回收、父进程退出后的收养规则 | 原生监督者保管孤儿/待回收状态，不依赖 AI 服务 |
| 会话/进程组/信号 | shell 作业控制、终端前台组、跨进程信号按授权实现 | Linux 可见 PID 不构成对其他原生安全域的信号权限 |

fork 的 FD 复制保持同一个 OFD（open file description）的引用，因此共享偏移和相应文件状态；不能复制一份独立偏移而声称等价。多线程 fork 子进程只保留调用线程。[W11](../03_需求与验收追溯矩阵.md#la-w11) vfork 类共享与等待需要真实实现，`CLONE_VFORK` 的结束点由子进程释放共享 VM 的行为决定。[W12](../03_需求与验收追溯矩阵.md#la-w12)

创建前预留 task/thread 槽、页表、映射描述、FD 引用、等待/信号对象和退出完成额度。父子归同一层次资源域，不能通过 fork 复制一份额外 CPU/内存总额度。COW 物理页只记一次，潜在私有写入承诺另计；过度承诺策略若未证明，采用保守的写入额度预留。创建失败发生在子进程可见之前，并撤销未提交预留。

##### 信号

进程级处置、线程级 mask、pending 集合、实时信号队列、altstack、定向投递和退出行为分别建模。信号在合法用户态返回边界注入；`rt_sigreturn` 验证寄存器、用户地址、状态位、扩展记录长度及恢复目标，禁止用户伪造异常级或内核地址。真实恢复上下文必须涵盖该 Profile 声明的 CPU 状态。

AArch64 还必须在应用未提供 `SA_RESTORER` 时正确设置 handler 的返回地址，指向只读可执行的 `__kernel_rt_sigreturn` trampoline。最小 vDSO 的符号/版本、指令序列、signal frame 与展开约定按冻结 ABI 实现；不能认为“时间调用可回退到 syscall”就不需要信号返回代码。Linux 上游实现明确将此序列与 GDB/libgcc/libunwind 的信号帧识别关联。普通信号、altstack、嵌套处理、C/C++ 展开及 pthread 取消必须纳入 L2/L3 闭环。[W21](../03_需求与验收追溯矩阵.md#la-w21)

`SA_RESTART` 不是所有调用通用的自动重试开关。慢设备 read/write 的部分完成、wait 类、futex 与 poll/epoll 等需要逐接口处理；已经完成部分 I/O 时不能丢弃进度后重做。[W13](../03_需求与验收追溯矩阵.md#la-w13)

##### 阻塞调用使用有限续执行状态

```mermaid
stateDiagram-v2
    [*] --> Prepared
    Prepared --> Active: 权限及资源准入
    Prepared --> Rejected: 校验或准入失败
    Active --> Waiting: 等待外部条件
    Waiting --> Active: 条件满足并重验
    Active --> Completed: 达到真实终态
    Waiting --> Completed: 合法中断或已知终态
    Active --> RecoveryHeld: 完成状态不确定
    Waiting --> RecoveryHeld: 所有者故障
    RecoveryHeld --> Completed: 对账取得终态或证明取消
    Completed --> Retired: 引用及退休证明齐备
    Rejected --> [*]
    Retired --> [*]
```

此图是逻辑工作状态；具体锁、字节和状态码待冻结，不向 Linux 应用泄露原生 `UNKNOWN` 私有码。

可靠停止仅关闭其证明覆盖的执行或硬件访问风险；只有取得原操作终态证据或证明可靠取消，才能进入 Completed。物理资源可在停止、映射和引用证据齐备时分别回收；逻辑结果仍 UNKNOWN 时继续保管原键、持久关联与恢复责任。停止执行者不等于证明先前文件写、网络发送未发生。[P17](../03_需求与验收追溯矩阵.md#la-p17)[P19](../03_需求与验收追溯矩阵.md#la-p19)

- syscall 入口产生内部唯一操作键；合法续执行和对原操作的安全恢复沿用该键。应用重新发起的新 syscall 是新操作，不根据相似参数擅自去重。
- 保存稳定的对象引用、OFD/任务/映像/服务代际、必要输入副本、已提交量、deadline、信号/取消状态以及完成资源。输出重新校验当前映射；输入 pin 不代表内容不可改写。
- 等待期间释放 EL1 栈和普通锁。每批工作、队列和记录有界；应用语义允许无期限等待时可以保持有限等待记录，不机械地使用原生 `0x50` 的 500 ms 等等待上限。
- 信号到达时，未产生副作用的操作可按该调用规则中断/重启；部分完成返回合法进度；副作用已提交但结果未明时保管原义务，不转换成可盲目重试的 EINTR。
- 进程死亡只结束其执行权，不自动取消已提交文件写/网络发送。受保护的完成保管者负责有界对账和引用回收；超时不等于停止。
- 同一线程通常只有一个当前阻塞 syscall，但信号处理器可在中断原等待后发起新调用；因此未完成义务与线程当前等待槽分别计量。嵌套深度、信号帧和保管记录都必须受限，不能假设“一线程一条记录”覆盖所有情况。

##### 多核 futex

保留 Linux 原子比较并等待语义。[W14](../03_需求与验收追溯矩阵.md#la-w14) 私有 futex 键至少包含地址空间身份/代际和地址；共享 futex 键基于共享 backing 对象、偏移与代际，而不是进程虚拟地址。比较、入队与 wake 必须由明确锁/原子次序线性化；迁核不改变键、预算或 waiter 所有者。

对 WAIT/WAKE、BITSET、REQUEUE、robust-list、clear_child_tid、超时与取消分别登记支持情况。优先级继承 futex 需要 F02 原生 PI 机制和有界阻塞证明；没有实现时不得假称 PI 成功。测试必须覆盖 wake 早于入队、地址复用、跨进程不同地址共享、线程异常退出、CPU 迁移及持有锁者被取消。


#### 子进程、线程和运行时（原 浏览器 §5.1）


固定 Chromium 源码、工具链、libc/loader、ICU、字体及实际第三方库；把完整执行闭包与版本摘要放入只读包。

首选保留上游进程拓扑；在所需 LAC fork/COW 语义取得对应版本的验证证据后，适配 zygote/子进程启动。原生启动权来自受保护的父子关系、包身份和权限模板，不来自命令行的 --type 字符串。zygote 只能派生获准模板，并在处理不可信网页前完成限制。

冻结 fork/clone/exec/wait、TLS、futex、信号及 altstack、线程退出、继承 FD、CLOEXEC 和崩溃通知。若当前基线不能满足所需 zygote 语义，记录具体阻塞；改用原生 spawn/exec 须独立设计并验证，不能当作命令行技巧绕开。

启动中的浏览器与后续子进程必须绑定同一不可变运行时代际，避免更新后新旧进程使用不匹配的 IPC/库版本。Chromium 官方 zygote 文档也讨论了运行中升级造成的版本一致性问题。[P1](../03_需求与验收追溯矩阵.md#br-p1)[W6](../03_需求与验收追溯矩阵.md#br-w6)

##### zygote 继承与缩权提交（Proposed）

以受保护的父进程身份、包/运行时代际、允许的派生关系和当前授权确定子进程模板。命令行角色、Linux UID、PID 或对象整数值只可作为经核对的请求数据。zygote fork 后没有 exec 的路径不能依靠 CLOEXEC 净化继承；实际 fork 时的线程集合、锁状态、TLS/信号状态以及 child 路径允许执行的初始化操作须随冻结构建盘点。

| 继承对象 | 允许保留的候选条件 | 缩权或拒绝要求 |
| --- | --- | --- |
| FD/OFD | 在模板白名单内，原访问模式、共享偏移/状态、对象身份和代际可核对 | 明确 fork 表复制/OFD 共享及 exec 时 CLOEXEC 的不同生效点；模板外 FD 不得在子进程继续可用 |
| Mojo 端点 | 固定接口、对端主体/会话和允许消息集合匹配子进程职责 | 不继承 Browser/NetworkContext 管理端点；端点失效后不得以旧整数复活 |
| 共享映射 | 包闭包、只读数据或获准共享对象；权限、范围、owner 和写入源明确 | FD 关闭不等于映射撤销；模板外映射须完成真实失效后才放行子进程 |
| 原生 capability | 当前授权与父代可委派上界、包上界及模板交集 | 不因 fork 复制出独立授权；受保护 lineage、撤权代际及接收发布门必须保留 |
| 显示/输入连接 | 仅实际拥有窗口或合成职责的已登记角色，且属于获准会话 | renderer 不持通用 X server 凭据；传递绘制缓冲不产生输入、显示或设备管理权 |
| 运行时与代码 | 与浏览器会话绑定同一不可变包闭包；已获准可执行映射 | 新旧运行时代际不能混用；继承代码仍受当前授权及代码发布约束 |
| 配额与未完义务 | 子额度预留来自原生总账；原请求与完成/恢复保留责任人 | 共享页物理容量不重复记账；派生/迁核不重置累计额度，不清除已受理义务 |

候选启动过程分为“请求校验 → 预留完成/清理供给 → 创建受限未放行子进程 → 净化继承并安装模板 → 核对对象视图与当前授权 → 放行不可信执行”。最终放行是受保护提交点，必须同时核对进程/包/策略代际、ABI 绑定、所有继承对象及撤权状态；各步的真实所有者、锁序、线性化点和编码在 B0 的当前切片契约中冻结。[P1](../03_需求与验收追溯矩阵.md#br-p1)[P6](../03_需求与验收追溯矩阵.md#br-p6)[P7](../03_需求与验收追溯矩阵.md#br-p7)

安装或净化失败时禁止放行不可信代码，停止新增派生并进行有界清理。部分完成的 native 工作保留原请求键、owner、完成与恢复供给；未证明映射/执行停止时不复用相关资源。撤权与最终放行必须消费同一授权代际或等效受保护受理门，不能先检查后无条件发布。进程退出、清表和超时都不是停止证明。[P3](../03_需求与验收追溯矩阵.md#br-p3)

B1 的 BP-T19 在首条不可信指令前检查实际对象视图，并覆盖模板外 FD/映射/能力、伪造进程类型、安装中途失败、并发 fork/撤权及 FD 接收发布/撤权交错。正常派生必须可用，负例必须拒绝，旧义务可完成和对账；尚未运行。


#### WP02：收敛进程对象图与 RuntimeOwner（原 R1 WP02）


**主责：F02；协作 F01/F03/F04/F05/F12/F13。**

在已有 Group 短时元数据访问、执行上下文租约和 native RuntimeOwner 基础上，明确 Task、ThreadGroup、AddressSpace、FDTable、RuntimeBinding、ResourceDomain 的共享关系。名称可映射现有类型，不要求每个概念都新增模块。避免用任务组锁包住整个 EL0 执行或跨 owner 等待。

派生采用准备资源与受限子对象、安装必要沙箱和继承净化、最终核验、发布 RUNNABLE 的顺序。exec 在提交前保留旧映像权威；提交点及后续不可逆步骤单独定义。exec 为调用进程解除 CLONE_FILES 的 FD 表共享，再在其独立表落实 CLOEXEC；其他共享者的表项不因本进程 exec 被关闭。提交后失败按冻结语义终结，不假装恢复旧进程继续执行。zygote 无 exec 的派生路径需独立净化继承，不能依赖 CLOEXEC。

创建、退出和迁核保持同一主体、原账本与周期。先关闭源派发并确认保存上下文，再在目标核发布唯一运行 owner；交接额度不成为第二份业务预算。普通 CPU 迁核以执行上下文为单位，无需把共享地址空间的全部线程一起迁走。更换对象 owner 或数据表示时，才按共享地址空间、FD 表等引用闭包安排交接。

交付：对象图、共享矩阵、派生/exec/退出状态机、现有调用迁移清单，以及动态程序到 main、线程和退出的可观察证据。

**出口：**限定 clone/fork/exec 组合、TLS、信号、退出及资源不足行为匹配现行契约；每个任务只有一个执行 owner，多个独立任务能够在允许配置内并行。原型或在途 PR 成果先核对来源再复用。


## 安1 进程安全（SEC-P）

负责人角色：任务/能力/调度工作组　|　原文定位：主§2.2、主§3.1–3.3、主§4、主§8.2、主§8.14、A02/A06/E02/E15/H03

### 目标与不适用范围

防止未经授权创建、跨任务访问、退出后悬空引用、资源域/调度权限越界及重复spawn；任务崩溃不能取得控制角色能力。执行CPU编号从不构成授权。

原生配置涉及 task_spawn/task_query/task_join/task_exit/cap_revoke、D02 准入、D01 预算和 D14 白名单服务重启；该配置不引入 fork/exec、任意 kill 或宿主进程代理。可选 Linux personality 的进程语义按本册“Linux 应用兼容纳入（LAC）”独立扩展。

### 威胁输入与安全拒绝条件

未授权包或伪造父任务身份申请创建

相同 request_id 重发造成双重创建/预算双扣

退出与 IPC、缺页、TLB、DMA 结束相交

旧 capability generation 指向复用任务槽

任务试图在未通过执行资格检查、suspect、offline、quarantined或draining的CPU上新增运行，或伪造控制计账/授权身份

AI 建议伪造任务销毁、解除容量限制

### 受保护对象与最小数据结构

| 对象 | 字段/约束 | 权威来源及生存边界 |
| --- | --- | --- |
| TaskSecurityCtx（内存态） | 受保护TaskRef及generation、真实role、ResourceDomainRef及generation、package_digest、owner_cap、admission_id、state、ref_count；旧u32槽/组字段仅为LEGACY-V0301-WIRE适配。内部对象引用与拓扑、身份和配置代际分开，不由当前CPU反推。 | 由任务注册表建立；身份来自受保护任务对象，不信任请求正文 |
| SpawnReceipt（内存态） | request_id、caller_identity、package_digest、state、task_handle 或终态错误 | 按原 request_id 幂等查重；重试不能另创对象 |
| LifecycleFence（内存态） | no_new_dispatch、no_new_caps、running_owner、pending_refs、pending_tlb_ack、completion_credit | 退出后设置栅栏；所有真实引用收尾前不得回收槽 |
| GroupAdmission（既有） | 资源域generation、spawn_tokens、W_spawn及当前周期ID、活跃数、预算引用、config_epoch与任务放置版本 | 周期补充不累计；实际线程/资源域/待创建容量从已准入配置取得。REF-A53-QEMU-4使用64线程和16组，其他配置不得被这些数值隐式截断。 |

### 对象状态机与线性化边界

| 状态转换 | 确定性前提 / 发布点 | 失败与对账 |
| --- | --- | --- |
| UNALLOCATED → RESERVED | 校验调用者能力、登记包散列、组额度、线程槽和完成 credit；副作用前同锁预占 | 任一失败撤销未使用预留 |
| RESERVED → INITIALIZING | 建独立地址空间/初始寄存器/最小能力集合、清零私有页 | 初始化异常销毁私有对象，不能使其 RUNNABLE |
| INITIALIZING → RUNNABLE | 在统一账本受理门重验资源域预算、目标CPU健康/代码/ISA/安全亲和及配置代际，预留运行与完成资源后原子发布唯一任务运行所有者 | 执行资格或预算不足则拒绝；不因CPU0或其他普通CPU编号拒绝合法业务 |
| RUNNABLE/RUNNING ↔ BLOCKED | 在内核等待表登记引用；唤醒复验 generation、能力和任务撤销标志 | 旧代际只产生拒绝/完成对账 |
| * → EXITING → REAPABLE | 禁新调度/新能力/新异步请求；确认运行所有者停止并对账在途引用、TLB 和完成证据 | 无确认则保持 EXITING、隔离资源 |
| REAPABLE → UNALLOCATED/RETIRED | task_join 或授权监督者回收；generation++；溢出永久 RETIRED | 不可把旧 handle 指向新任务 |

### 核心处理流程（可直接转为实现任务）

1. task_spawn：先完整复制包 ID、组 ID、参数和 request_id；以真实调用者 capability 确认 spawn 权，拒绝任意 ELF/宿主命令。

2. 在 task registry+资源账本串行区先检查同键收据；同键同请求返回原状态、同键不同请求拒冲突；预占 D02 tokens/槽位/完成 credit。

3. 构造独立 EL0 地址空间、只读代码与不可执行数据、初始化 FP/SIMD/FPCR/FPSR 与栈；只继承显式授予的最低能力。

4. D01在统一合格CPU集合中确定性放置，依据保护预算、硬保证、维护开销和实际容量检查可实现性。REF-A53-QEMU-4原900milli单核承诺仅为旧目录的历史容量参考，不是当前默认值、下限或每核可复制额度；当前预算由已冻结的 DeploymentProfile/Budget 声明并在 F12 单一父域账本中跨实际 CPU 守恒，CPU 数、CPU ID、业务掩码及是否将 CPU0 排除出普通业务均不产生额度乘数，也不产生免费的控制/维护容量。成功RUNNABLE为唯一发布点，CPU0无例外。

5. task_exit：禁止新能力/调度→停止正在运行的所有者并确认→撤销/完成 IPC→完成 TLB/DMA 依赖→进入可回收；超时不能假装退出。

6. D14 只能按原白名单和独立规则重启诊断/回声服务；不得扩大为任意任务清除接口。

### 并发交错 / 锁与资源安全

线程退出与另一 CPU 正在持引用查询同一对象：查询通过引用+generation 完成或拒绝，退出不能提前复用。

D02 token 收紧与已启动任务：只影响新创建，不终止已有任务；任务组硬预算归 D01，不由 D02 令牌修改。

CPU DRAIN与spawn/迁移并行：在资源预留和最终发布点重验健康/资格/代际。先预留目标交接条件，再取得源线程停止证明并切换唯一运行所有者；未证源停止不得在目标重复运行，既有资源和累计消费不因迁移清零。

文件持久事务/网络已发送请求与退出：新请求停止；已经登记的异步副作用保留原键和完成责任。

线程槽、资源域、创建队列、周期令牌及CPU时间共用唯一权威账本，容量由本次已准入配置给出。REF-A53-QEMU-4的64线程、16组、64待创建和100ms周期仅为参考取值。增长须先预留元数据/完成/恢复空间，缩减须先关新准入并保留旧义务。

认证或包权不足拒绝创建；额度不足在受理前背压。失联任务进入EXITING/隔离并保留完成证据。AI故障时独立RuleProfile和本部署合法创建基线继续，不固定回退为某一参考令牌数。

### 实现产物与接口责任

task_identity.rs：任务句柄、代际、状态机、退出栅栏

spawn_admission.rs：包白名单、D02令牌、request_id 幂等和完成 credit

task_cap.rs：spawn/query/join/revoke 授权与最小继承

process_security_tests.rs：状态机/并发/非法创建/无 AI 验收

### 验收测试：SEC-P01～13（13项）

### SEC-P 实施契约

身份由 EL1 TaskSecurityCtx 持有；运行时 FileCap/task cap 派生只能从现有能力经 EL1 产生，撤销采用固定工作队列迭代，不递归；无权调用服务无论对象是否存在均返回相同 E_AUTH。IPC 应答按受保护端点发送者/代际和 request_id 双向绑定，不因正文声明身份取得权限。

程序包信任来源仅为已冻结只读启动清单：ELF64 ET_DYN 静态 PIE 与受控重定位加入原型，严禁任意动态库/解释器；从受保护副本校验并加载，代码发布后执行 I/D cache 同步。EL0 FP/SIMD完整保存，EL1普通代码禁FP运算，调试基线按主§2.2.1；高权限文件服务和 TLS 签名服务列入最小可信计算基。

| 测试ID | 故障/并发输入 | 必须观察到的结果 | 原文回归 |
| --- | --- | --- | --- |
| SEC-P01 | 未授权调用者与篡改包摘要 spawn | 拒绝且线程槽/CPU/页没有增量 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | A02/H01 |
| SEC-P02 | 同 request_id 100 次并发重试 | 最多一个任务对象、同摘要同结果，冲突摘要拒绝 核验args复制、初始x0/x1/SP及x2–x30/FP/TPIDR全0；坏args长度不发布。 | E15 |
| SEC-P03 | 按当前DeploymentProfile耗尽线程及待创建队列，同时停用AI；REF-A53-QEMU-4另保留64/64边界场景 | 普通创建背压；已建任务和恢复额度继续 | A11/H03 |
| SEC-P04 | 旧 task/cap handle 在退出复用槽后使用 | 全部旧代际拒绝；溢出槽永久停用 | A06 |
| SEC-P05 | task_exit 与跨核查询/IPC/缺页交错 | 无 UAF、无缺失完成、退出前不复用 | A06/E08 |
| SEC-P06 | DRAIN 与 spawn/迁移并行 | 未通过资格或处于suspect/draining/offline/quarantined的CPU不接新任务；合格CPU0可以运行普通业务，迁移期间同线程不双核运行 | A02/A04/E03 |
| SEC-P07 | 无权task_join/D14任意重启/离线配置重放 | 拒绝不授权目标；持久隔离跨启动保持，旧/同代异hash配置拒绝 | H01/主§8.14 |
| SEC-P08 | AI_DISABLED 下持续创建/退出与故障恢复 | 确定性令牌与预算运行；无模型等待 | A01/H03 |
| SEC-P09 | 恶意 ELF：重叠段、文件/内存长度倒置、非法权限、入口越界、篡改复制源 | 受保护副本哈希/ELF 校验先拒绝，零 RUNNABLE、零越权页映射 | 主§2.1.1 / SEC-BUF |
| SEC-P10 | EL0 非 SVC 异常、DAIF/WFI/WFE/PMU 与 SError 归因 | 同步非法异常结束当前任务且保留在途义务；受限指令不能改特权状态；不可归因 SError 不被伪作任务错误 | 主§2.2.1 / A06 |
| SEC-P11 | WFI/WFE、CTR_EL0及AArch32向量 | 合法陷入ELR+4、yield/只读模拟；AArch32拒绝；保存帧不泄漏 | SEC-P / 主§13 |
| SEC-P12 | 登记 PIE/ET_DYN 重定位、随机装载与跨启动地址分布 | 仅受限 RELATIVE 重定位，入口 RX、W^X 与 I-Cache 同步；CSPRNG 失败按安全模式处理 | SEC-P / 主§13 |
| SEC-P13 | 能力深链、伪造handle、ADMIT与撤销及审计满 | 祖先门原子关闭；门前拒绝、门后原义务收尾；撤销不因审计满阻断 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | SEC-P / 主§13 |

加载器遵从主§2.1.1；每资源域线程、cap、端点和映射额度来自已登记安全/资源Profile，REF-A53-QEMU-4每组活跃线程≤8。扩大配置不扩大权限位、程序包或服务白名单。退出引用及派生cap待真实完成后回收，普通任务不能改写受保护启动或授权清单。

可恢复同步异常仅在有可信 ESR/FAR 与任务归因时终止任务；SError、EL1 fault 和内核栈破坏须升级为可靠隔离/fail-stop。cap_revoke 由 安§0.7 以迭代有界队列废止派生关系，RPC/IPC 中传输 handle 不构成能力授权。

### SEC-P / V0.30.1 公共机制接入

任务身份和能力由统一EL1权威登记；本地调度和已预扣任务组额度走局部门，创建/派生/撤销和跨核迁移走可证明的慢路径。退出关闭新准入后按真实引用、页/TLB、设备和持久事务证据收尾。不得将分片额度当新授权。 新增实施细化及复审判据按主§11.8相关V301追溯，不替代原SEC测试。

## V0.30.3 统一调度、层次预算与迁移契约

本节新增布局及接口为DRAFT，未冻结路径默认关闭。普通业务、逻辑控制角色、软IRQ/完成工作和定时器回调共享统一可调度资源池。执行资格由HardwareCapabilities、代码代际ACK、健康状态和通用安全亲和约束决定；可选affinity不赋予权限，也不产生C/B类型。硬IRQ和内核不可抢占短区间按F01/F08约束计费并在安全点调度。

资源域使用稳定ID+generation，可构成系统/租户/容器/VM/任务层次。CPU硬保证、最大上限、权重与优先级分别定义；硬保证先沿父域及实际CPU可实现性准入，权重不生成保证。运行时、镜像处理和VM设备后端按受保护工作归因计业务或有界共享服务预算，不能免费占用控制额度；容器特权不能修改系统预算、角色或epoch。

CPU预算周期、额度、并行度约束与时间单位由DeploymentProfile和Budget契约声明，不绑定100ms/70ms。每个 BudgetGrant/父域只有一份可消费 Q；CPU 局部只能持有从该父域预扣的委托及派发/并行许可，不得复制 Q 或另设可消费余额。并行实际执行区间相加，按 F12 的 S+U+F=Q 与授权区间守恒；迁移、补额或父周期变更不重置累计消费、未决租约或债务。CPU 资格只决定可调度性，不改变预算。每个任务实际CPU区间唯一归账；域内多个任务在多核并行时相加计费。不可归因IRQ/维护进入独立有界系统账；vCPU未被宿主执行的steal不当作Guest执行CPU时间，缺证据标未知。墙钟期限与CPU消耗分开。 原生适配须标识计量来源及有效区间，按调度进入、退出、抢占和异常边界绑定任务、CPU代际与预算授权；仅有墙钟起止差或cpu_billing=false的观测，不得登记为已完成CPU预算扣账。

迁移顺序为目标资格和交接额度预留→关闭源新增派发→取得源线程停止/上下文保存证明→原子变更任务运行所有者→目标可运行。交接预留不是第二份可消费业务预算；周期ID、累计消费、原资源域、原分片义务和request_id保持，释放按原登记键回账。源停止未知则不在目标执行；可证未使用的目标预留可撤回，不能借此释放源未知义务。

本地裁决、发布、审计和完成恢复角色，与可选控制面的模型/分析角色各自为独立受保护任务；可并行但每个权威对象只有合法写者。任务迁核按SAD-00 §4.1及本册交接协议，在源停止证明成立后提交唯一执行所有者并推进对应owner_epoch；任务逻辑身份、权限、原预算与未决义务保持。迁核本身不更换controller、advisor、consumer或发布authority任期；这些实例确实重建时再按所属生命周期办理。单纯ATTACH/DETACH不推进上述执行或权威代际，不重置消费与债务。控制面无CPU集合与授权更改权，业务热路径在控制面未接入、故障或模型停摆时均由本地已验证规则和账本推进。

待验收：覆盖单核/多核/稀疏ID、容器层级超额、双脑并行、CPU0普通任务、热移除与迁移超时、周期边界、多核累计和虚拟化steal未知。参数边界取本次配置并保留参考回归；当前未执行新增测试。

## V0.30.3 接入开关与本地任务、预算连续性

本地调度、任务创建/退出、capability和层次配额不属于可关闭控制面依赖。默认true仅表示请求接入；false持久化后，所有合格CPU仍可承载新业务，不撤销CPU资格、不把原控制面CPU转换为业务核，也不取消必需本地服务。开启后的控制提案仍由本地唯一裁决/受理门决定是否采用。

DETACH在本地提案受理门确定新旧边界：此前正式受理的创建、迁移、配额或资源动作保留request_id、原域归因、累计消费、债务、周期与完成责任；此后旧会话不得产生新副作用。尚未受理的控制面提案或试验不能借RULE_ONLY、AUTHORIZED_TRIAL等自报来源绕过接入门。底座自己的合法新业务与确定性策略不因接入门关闭停止。

关闭只停止该scope对控制面的可选订阅/观测/提案关系，不要求退出为其他scope服务的共享进程。确需停止本scope专用任务时，按任务owner、退出与真实引用协议收尾；未证停止不能释放栈/页或重复在另一CPU运行。仅回收已证空闲且无义务的可选预算，必要裁决、完成和恢复保留继续存在；空出的实际CPU时间可按既有本地规则使用，不自动扩大硬承诺或父子配额。

ATTACH准备、状态同步、并发窗口、退出期限及重试界由已冻结ServiceProfile/DeploymentProfile和能力准入给出，不写死角色数、CPU数或时间常量。重接重验当前拓扑、亲和、对象/主体代际和父子预算；控制面缓存不能覆盖运行账本。容器自身关闭或开启只作用于获授权scope，不能绕过父scope关闭或扩大宿主预算。对应新接口和验证待G1及实现取证，运行状态NOT_RUN。

## V0.30.3 调度热路径与真实组合复审

进程选择、时间片及执行deadline由本地有效规则和权威账本确定。可选模型在独立有预算任务中异步提供候选，正常派发不调用或等待模型评分/推理。OFF及未接入时使用不依赖可选模型的同一本地规则路径；SHADOW候选不改变生效调度。对允许ASSISTED的动作，只有经过独立授权和规则决定的候选才可发布，数值限幅或安全上界检查本身不构成独立采纳决定。

复审绑定实际编译及启动选择，从授权到CPU0/其他合格CPU的最终进入和退出取得证据，覆盖单合格CPU、稀疏ID、多核并发、目标预留及源停止交错。移除可选模型后仍能创建和调度新任务；固定本地规则并改变SHADOW候选时生效调度不受候选影响；允许的ASSISTED变化具有授权、决定和执行关联。结果按F15既有对应ID和实际证明类别登记，未运行保持NOT_RUN。

## V0.30.3 驱动任务与本地调度快路径（V0.30.3整合，机器契约待冻结）

D01/D02与SEC-P保留原任务准入、唯一运行owner、权限及公平/硬保留。派发使用真实eligible、已验证策略及本地规则；不逐请求调用controller/publisher或模型，遇配置/跨片供给变更按F12 §3.6慢路径重验。模型输出不直接改变调度；OFF不使本地决定停止。硬IRQ仍不是普通任务；驱动服务、底半部、必要完成及恢复worker与其他任务使用统一CPU资格（包含合格CPU0），独立时间保留/上限/周期相位/截止/并行度及父级供给准入，必要工作不因普通任务拥塞或OPTIONAL调优失去供给。不增加驱动专用核。

CDCF实例经可信包、scope/真实任务能力、预算、依赖和设备绑定资格准入；任务退出先fence其新派发及设备请求，可靠停止及原键在途/I/O/DMA/IRQ/回执对账后释放，退出本身不是设备停止。迁核不改变设备或scope权威，不重置预算；未证源owner停止不得建立第二执行owner。参见F08 §8.11A、V302-DB01/04/06、CDCF-T05/08/10/11/19。

## V0.30.3 驱动续执行与必要工作供给（审核修订，Proposed）

本节落实 V303-CORE01/03/07。驱动worker、底半部、计时器回调和恢复协调均使用统一CPU资格和既有任务/预算模型，不增加专用控制核、驱动核或第二调度器。等待中的EL1移植逻辑保存为有界显式续执行对象；每个对象关联真实任务与驱动实例代际、原请求键、唤醒/取消状态、稳定引用和原预算，至多一个合法执行所有者。发布等待与接收唤醒须有共同线性化点，防止检查条件后丢唤醒；重复唤醒不重复受理、不增发消费额度。

工作数量、队列槽、续执行对象、最大并行度与必要完成供给必须同时准入。取消或卸载先关闭生产者的新投递资格，再排空已受理工作；普通业务拥塞或可选控制面失效不消耗独立完成/恢复保留。接管尚未证实停止的worker不得恢复其同一续执行对象；超时只改变等待结果，不解除旧执行所有权。无法在实际资源/阻塞界内保障进度的配置拒绝新准入。

在 CDCF-T02/11/12/19 及 SEC-P05/06 中补充等待前后唤醒、重复唤醒、取消与恢复竞争、普通worker池耗尽和原CPU停止未知；判据为无双重执行、无丢失已受理义务、预算与并行许可守恒。目标时间上界及实现状态仍待G1和原生证据。

## Linux 应用兼容纳入（LAC）

本增补属于 V0.30.3 主包整合修订 linux-app-integration-r1，技术选择仍为 Proposed，新增运行 NOT_RUN。与旧段落的关系按下列原生配置/兼容配置边界解释。

本册原生配置仍使用 task_spawn/task_query/task_join/task_exit/cap_revoke，保留其静态任务及服务重启边界。可选 Linux personality 独立增加 fork/clone/exec/wait 与信号语义；原生配置排除 fork/exec 的条款不再作为拒绝设计该可选配置的理由，亦不表示该配置已经可用。

进程 ABI、地址空间和运行时代际由受保护任务状态绑定；exec 在新执行闭包、权限、资源和映像准备完成后按规定提交。提交前失败保留旧像；越过不可回退点后故障按进程失败处理，不假称回到旧程序。父子任务、CLONE_FILES、exec 解除共享、线程退出和等待分别承担所有权与回收义务。

阻塞调用以有界 continuation 进入统一调度；信号帧、sigreturn、TLS/FP 和 futex 交错按真实多核与地址代际验证。迁核不重置预算，CPU0 完成引导后按同一资格规则运行；冷 OFF 必须保留新应用和旧义务。

设计来源：[Linux 应用兼容专章](../01_总体架构设计.md#lac) §7.3、§7.4、§8、§13、§18；需求 LA-R01、LA-R03、LA-R04、LA-R05、LA-R06；对应候选测试 LA-T03、LA-T04、LA-T05、LA-T11、LA-T12、LA-T13、LA-T19。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。


## 浏览器移植纳入（BROWSER）

本增补属于 V0.30.3 主包整合修订 browser-port-integration-r1。浏览器专章修订 0.2；技术选择与新增契约 Proposed，具体配置 UNBOUND，运行 NOT_RUN。

在所需 LAC fork/COW 语义取得对应版本的验证证据后适配 zygote。父子关系、包/运行时代际、ABI 和派生模板由受保护状态确定；--type、PID 或用户可写标记不授予启动权。fork 后不 exec 的路径不能依靠 CLOEXEC 清理继承。

子进程先保持未放行状态，按白名单核对 FD/OFD、Mojo 端点、共享映射、capability、显示凭据、代码闭包和预算；净化及模板安装完成后，以当前授权与代际作最终放行。实际线程/锁/TLS/信号与 child 初始化接点随固定源码冻结。安装、继承清理或撤权检查失败时，不执行不可信网页代码。

fork、线程创建、迁核及重启不重置累计额度或产生第二资源 owner。共享物理页计账、子额度和未完请求责任分别保留；退出/超时不充当停止证明。统一 CPU 调度、CPU0 同等资格和冷 OFF 新业务由各自测试取得证据，必要完成/恢复持续有供给。

设计来源：[浏览器移植专章](../01_总体架构设计.md#browser) §5.1、§5.1.1、§6.1、§8.1；需求 BR-18、BR-19、BR-24、BR-25、BR-26、BR-27；候选测试 BP-T18、BP-T19、BP-T24、BP-T25、BP-T26、BP-T27。具体输入、判据和证据依赖见[验证计划](../verification/browser/verification_plan.json)，变更追溯见[合入记录](../../../archive/design/README.md#member-e79bc5e9310b)。

<a id="rt-5"></a>

## RT §5 任务合同与时间语义


### 5.1 任务与作业身份

候选 `RtTaskContract` 引用既有受保护 task、scope、profile/config/owner generation、当前授权、CPU 资格、代码和映射身份。`JobKey` 由现有身份体系中的启动代际、任务身份及代际、合同修订和单调作业序号组成；新标识不替代原请求键或设备义务键。

| 参数 | 含义 | 约束 |
|---|---|---|
| `C_wc` | 给定平台与允许干扰下，归属该作业的最坏 CPU 执行量 | 包含应用和归属内核工作；来源和分析方法可追溯；并行作业还须按 §7.5 绑定各节点与关键路径 |
| `Q_job` | 每作业允许消费的 CPU 上限 | `C_wc <= Q_job`；按最坏可消耗额度分析对其他任务的干扰 |
| `R_job` | 该合同的必要 CPU 供给 | 基础SERIAL配置将 `R_job = Q_job` 作为已准入供给机会；DAG还须绑定与节点就绪窗口匹配的逐核供给。完成提前时不强制消耗空余时间 |
| `T/P` | 周期或最小事件间隔、预算释放周期 | 首版每个合法作业对应一次预算；不叠加未分析的第二节流周期 |
| `phase` | 周期名义释放的相位 | 使用固定单调时基，重接/迁移不重置 |
| `D` | 从名义释放或可信外部事件到截止的相对期限 | 首版 `0 < D <= T` |
| `J` | 从名义释放/可信事件到实际就绪的最大抖动 | 包括规定的事件发布和入口排队，不能事后移到计时区间之外 |
| `B` | 可证明的低优先级阻塞上界 | 由实际锁/不可抢占路径及其协议生成 |
| `E_stop` | 预算用尽到真实停止期间的最大额外 CPU 消耗 | 有真实预留及独立记录；不是可反复借用的隐性额外预算 |
| `priority` | 经准入的静态优先级全序 | 首版对受保障实体采用唯一基础序；同层内部稳定次序须纳入模型 |
| `allowed_cpus/placement` | 候选资格集合及本次实际放置 | 不按 CPU 编号授予角色；SERIAL 为单核，首个 DAG 扩展为固定节点到 CPU 映射，一次作业内均不变 |
| `execution_model` | 与保障模式正交的计算合同 | 显式选择 SERIAL_V1 或 PARALLEL_DAG_V1，不由实际线程数猜测 |
| `max_parallelism / max_unfinished_jobs` | 同一作业同时运行的上限 / 同一任务未终结作业数 | 两个独立容量；SERIAL 为 1/1，首个 DAG 扩展为已绑定 M/1，不互相推导 |
| `memory/path/device bindings` | 已准备的工作集、入口与设备合同 | 代际和授权须在激活门重验 |
| `failure/output policy` | 超期、超额、输入失效及输出处理 | 激活前绑定；不能由模型临时生成 |
| `completion_endpoint_binding` | CPU 作业可信完成事件、线性化点、时间域/代际和未终结计数范围 | 对每个任务必填；说明字符串不能替代绑定 |
| `workflow_contract_binding` | 如声明端到端设备期限，另绑工作流起点、终点、期限及 CPU 阶段关联 | 不将设备等待直接套入 CPU 作业响应式；首版每条此类周期工作流最多一个未终结实例 |

周期作业名义释放 `a(k)=phase+k*T`，实际就绪 `r(k)` 满足 `0 <= r(k)-a(k) <= J`，绝对截止 `d(k)=a(k)+D`。事件任务用可信输入事件时间作为 `a(k)`；首版严格受理 `burst=1`，任意两次已受理事件的可信发生时间至少间隔 T。外部突发在受理前拒绝，或只在已登记采样语义下合并；不能合并多项已受理命令。允许 `burst>1` 时须先增加显式到达曲线与匹配的扩展分析器。不能从真正获得 CPU、收到晚通知或重试时重新起算 D。


参见 [5.2 三种时间必须分开](F09_时钟与定时器.md#rt-5-2)。

<a id="rt-6"></a>

## RT §6 调度、预算与供给


### 6.1 同一调度器内的策略

F02 的唯一最终派发点从有执行资格、有预算、就绪的实体中选择任务。已承诺保障的实体采用经分析的固定优先级全序；普通尽力任务使用余量。已有普通任务若持有硬保留，必须作为受保障实体或有证明供给的服务服务器纳入模型，不能全部降成无保障的后台任务。

基础串行配置和首个静态 DAG 扩展均不依赖全局动态迁核。SERIAL 任务可在任一合格 CPU 上受理；DAG 节点按同一 F02 中的固定放置和已冻结优先级次序派发。改变任一放置或供给映射均须重新分析。CPU 本身仍可运行普通任务、系统角色和其他已准入实时任务，实际供给由联合准入保证。

采用预分配分级位图/队列作为既有 task 身份的就绪视图，队列不拥有第二份执行权。选择工作量按配置的优先级字数有界；不在热路径分配、遍历无上限任务表或调用 AI。定时器与到期事件结构有有限容量，最大同时到期量及处理成本计入 J/IRQ/调度开销。


参见 [6.2 发额与重补](F12_并发机制与分片资源账本.md#rt-6-2)。


参见 [6.3 耗尽与停止](F12_并发机制与分片资源账本.md#rt-6-3)。


参见 [6.4 完成与恢复服务](F12_并发机制与分片资源账本.md#rt-6-4)。


参见 [6.5 跨周期保管容量与持续服务](F12_并发机制与分片资源账本.md#rt-6-5)。


参见 [6.6 并行作业的唯一预算与派发](F12_并发机制与分片资源账本.md#rt-6-6)。

<a id="rt-7"></a>

## RT §7 准入算法与响应时间分析


### 7.1 准入事务

申请与分析走有界慢路径，采用已有配置提交和原生受理语义：

1. 核验当前调用者权限、可信任务闭包、Profile、单位、有限容量和所有依赖状态。
2. 获取拓扑/时钟、CPU 供给、预算、映射、锁链、设备及配置代际快照；登记任务集及共享域包络/预留代际。
3. 预留任务槽、元数据、工作集、预算、事件、完成/恢复 credit，并满足 §6.5 的整个服务区间容量条件；准备不产生第二份可消费额度。
4. 建立 `affected_contract_set`：候选 CPU 上所有受调度变化影响的保障任务/服务，以及共享 LLC、内存控制器/NUMA、DMA、IRQ/IPI/广播维护、供电/热和时基等域中受影响的合同。若新增负载完全落在已冻结、可执行且已预留的干扰包络内，可用可核验的不受影响证明保留既有分析；否则重验相关域内所有受影响合同。逐 CPU 响应分析不等于准入事务只涉及一个 CPU。
5. 分别取得目标稳态分析和 §7.4 的过渡期生效证明；绑定拟生效边界、旧在途义务、新首释放及证明有效的快照代际。共享域预留由同一 F12 资源事务管理，不能由两个 CPU 各自读取相同余量后重复消费。
6. 在共同受理门重验权限、任务集/共享域/资源代际、实际生效时点及其边界条件；任一变化使原证明不适用时延后或拒绝，不发布新的 ACTIVE。失败只撤回可证未使用准备，部分未知保留原键及责任。
7. F02 协调同一受理事务，F12 按完整合同/作业键幂等创建或提交唯一 grant 并返回受保护提交凭据；F02 只消费该凭据发布唯一执行 owner 与 ACTIVE，不独立增加可消费额度。跨所有者部分提交未知时保留原键、凭据及准备状态，重试不能另发 grant。激活须取得实际硬件编程、工作集及执行资格证据。配置 COMMITTED/desired 不等于已经 ACTIVE/effective。

### 7.2 SERIAL_V1 基础分析式

本节基础式用于 `SERIAL_V1` 固定任务集的稳态分析，只适用于直接使用已建模 CPU 供给、无额外父级运行期节流的基础严格配置；`PARALLEL_DAG_V1` 不直接适用本式。在线任务集切换另须满足 §7.4。父级授予 Q 或 `R=Q` 本身不证明供给在所需时间内到达。存在父级周期服务器、门控、宿主暂停或其他供给缺口时，必须冻结供给下界并采用已验证的层次化/供给界分析器；未具备时拒绝严格准入，不能直接使用下式。

在此前提下采用固定优先级响应时间分析框架。令 `A_i = Q_i + E_stop_i` 为作业最大可占用 CPU 包络；逐 CPU、逐任务求非负整数时间域中的最小不动点：

\[
W_i^{(n+1)} = A_i + B_i
+ \sum_{h\in hp(i)}\left\lceil\frac{W_i^{(n)}+J_h}{T_h}\right\rceil A_h
+ I_{irq}(W_i^{(n)}) + K_{cpu}(W_i^{(n)}).
\]

其中 `I_irq(t)` 为中断/必要 IPI 的最大到达和执行包络，`K_cpu(t)` 为尚未计入任务和中断的切换、计时、计账及维护成本。共享缓存/内存/DMA影响须包含在实际 `C/Q` 或显式干扰函数中；每项成本只有一个归属，防止漏算和重复。

从 `W_i^0=A_i+B_i` 开始迭代，在规定的有限分析工作量内得到保守固定点，并检查：

\[
J_i + W_i \le D_i \le T_i.
\]

分析优先使用实际可消费的 `Q+E_stop`，不能只用平均执行量或较小的 C 来低估高优先级超额对其他任务的干扰。公式属于针对本方案约束的分析框架，来源是带释放抖动和阻塞的固定优先级分析；实际判定器还须证明平台路径符合这些假设。[E01](../03_需求与验收追溯矩阵.md#rt-source-e01)

**适用限制：**单作业内固定 CPU、独立或已正确建模的任务、约束截止期、无未建模自挂起、有限到达包络、可证明阻塞和费用归属。延迟抢占、嵌套资源链、多次阻塞、任意相位服务器或跨 CPU 同步依赖如果不能保守归入该模型，必须使用经过核验的扩展分析，不能直接套式判 PASS。

利用率、平均空闲率或多核总容量只作必要预筛。超出 D、不收敛、分析工作量耗尽、存在未知干扰或父级供给不足，均不授予严格保证。

### 7.3 端到端设备期限

设备工作流单独定义输入起点和物理输出终点，计算入口、各段就绪/执行、通道等待、驱动提交及设备完成的总界。每段使用相容的时钟和上游输出抖动；不能把若干不相容的局部平均值相加。

设备不提供可验证完成界时，只能声明软件阶段的上界或软实时工作流。软件入队、MMIO 写出、DMA 描述符消费、设备动作完成和持久 FLUSH 分别记录。

### 7.4 在线激活与迁移的过渡期

新旧稳态任务集分别通过与其执行模型匹配的分析（SERIAL 为 §7.2，DAG 为 §7.5），不足以授权在线切换。新增、退出后复用、参数/服务替换及迁移可能把旧任务已经造成的等待与新任务首释放叠加；删除旧合同不退还已经消耗的时间。

首版没有通用过渡分析器时，只允许在完整时间影响集合的**共同静止边界**生效：所有受影响的既有保障 CPU 作业已经完成，没有在途、延迟就绪、已受理待释放事件或未建模残留执行；必要完成/恢复及外部义务仍由不变、已证明的供给承担。必须核对原有将来释放、服务相位、原预算窗口与新合同首释放兼容，且全部边界检查/提交工作量已计入。新首释放在激活前明确约定；既有相位、期限和已受理事件不能顺延、丢弃或暂停以人为制造静止。

没有满足条件的共同边界时 `DEFER/REJECT`，不以仅被修改任务完成代替全集合条件。启动前尚无被承诺作业时可以作为显式初始边界。共享域合同若由 §7.1 的既有包络完整覆盖，可保留证明并不进入需要排空的时间影响集合，不要求无关合同停机。

后续若支持非静止生效，须单独验证过渡分析器：覆盖每个在途作业原绝对 deadline、保守剩余需求及最坏停止工作、已发生干扰、旧释放/服务/父域供给相位、新首释放以及共享域变化，直到证明进入新稳态。仅检查总利用率或某一个窗口的需求是必要预筛，不能代替完整充分判据。

复核反例（抽象时间单位，非 CyxiaOS 实测）：旧高优先级 H1 为 `Q/T/D=4/10/4`，低优先级 L 为 `3/20/8`，均在 `t=0` 释放。两任务稳态界为 4、7，均通过。H1 在 `t=4` 完成退出，新 H2 以同样参数在 `t=4` 首释放，新稳态界仍为 4、7。但 L 尚余 3、H2 需 4，两者都须在 `t=8` 前完成；窗口 `[4,8)` 只有 4 单位供给，需要 7。t=4 激活必须拒绝。按原固定优先级运行，L 会到 t=11 才完成。此反例见 RT-T41；本包数学核算不代表该用例已在内核运行。

### 7.5 PARALLEL_DAG_V1 的匹配分析与联合准入

扩展候选先采用固定映射静态 DAG，配合经核验的节点/阶段释放和逐核供给分析。每个节点的最早/最迟就绪窗口由可信作业起点、前驱完成与发布成本推导；每核分析还须覆盖已有串行任务、其他 DAG 节点、必要服务和父级供给空窗。某核具有足够周期总量，不能证明恰在其节点就绪后提供了所需时间。任一循环依赖的界必须由匹配方法保守收敛，不能手填互相假定的局部 PASS。

合同至少冻结图及代码身份、节点最大可消耗 CPU 包络、依赖/发布/汇合成本、总工作量 W、关键路径 L、最大并行度 M、节点放置、逐核/worker 供给及相位、IRQ/同步/共享域干扰、正常及停止储备、分析器版本与适用假设。W/L 必须按实际允许的消费包络定义；若运行时允许把剩余预算分给任意节点，分析须覆盖最坏分配，不能只填较小节点 WCET。

在同速核、统一时间单位且作业从就绪起只有 `D-J` 时间窗口的简化模型中，`L <= D-J` 和 `W <= M*(D-J)` 只作必要预筛。即使二者成立，固定节点放置、前驱相位、竞争、供给缺口或发布成本仍可能使作业不可行。不得用 `C/p`、多核总利用率或单独的最长路径通过结果替代充分判定。针对连续独占同速核和全局贪心 DAG 派发推导的上界，也不能直接用于本候选的固定节点映射或共享供给。[E04](../03_需求与验收追溯矩阵.md#rt-source-e04)[E05](../03_需求与验收追溯矩阵.md#rt-source-e05)

F02/F12 的一次准入事务同时消费串行、并行及服务集合的充分分析，以及 §7.1 的共享域和 §7.4 的过渡期证明。多个核不能各自使用同一份共享余量；已有证明仅在可验证的不受影响包络内保留。分析失败、不收敛、未绑定或超出适用假设时，严格激活关闭；有界软实时原型可按自身范围继续。完整输入、算法候选及失败规则见 [并行合同 §4](F12_并发机制与分片资源账本.md#par-4)。

<a id="par-1"></a>

## PAR §1 目标与配置边界


本合同为同一个实时 CPU 作业的多核计算建立明确扩展路径。`SERIAL_V1` 的单作业并行度 1 是基础模型的分析前提；它不限制 CyxiaOS 的系统核数、普通应用线程数或不同实时任务之间的并行执行。

`GENERAL / RT_SOFT / RT_STRICT` 描述保障模式；`SERIAL_V1 / PARALLEL_DAG_V1` 描述实时执行模型。两者正交。`GENERAL` 普通应用保持原有调度语义；`RT_SOFT + PARALLEL_DAG_V1` 可开展预登记的有界原型；`RT_STRICT + PARALLEL_DAG_V1` 仅在该模型的充分分析和实际配置证据成立后启用。原型成功不自动改变严格支持状态。

所有 CPU 保持统一架构地位。DAG 的节点放置或服务预留是当前合同的供给约束，不授予核心新的控制权限，也不形成永久控制核。F02 是唯一最终派发权威，F12 是唯一可消费资源账本，F13 承担原生授权；应用并行库只能提交已授权的合同与工作，不能自行赋予实时优先级、CPU 预留或完成真值。

<a id="par-2"></a>

## PAR §2 工作负载选择与方案比较


应用所有者应提供实际周期或到达间隔、截止期、工作总量、依赖关系、允许平台及失效处理。单核可在已证明供给内满足期限的负载优先使用基础合同；需要内部并行才能满足目标期限或工作量的负载，应在 RT-PAR0 登记为优先扩展切片。不得在没有工作负载证据时宣称并行必然更快，也不得因基础串行闭环尚在建设，就无限期后移并行合同设计。

| 候选 | 收益 | 必须处理的代价 | 本修订处置 |
|---|---|---|---|
| SERIAL_V1，多个独立任务并行 | 每任务供给和响应界清晰 | 单个作业受单核计算能力限制 | 保留为基础配置 |
| 固定节点映射、有限静态 DAG | 可表达单作业内依赖和多分支；部署范围明确 | 节点释放窗口、固定映射及逐核供给必须联合分析 | 首个并行候选 |
| 专属供给下的并行 DAG | 分析可使用更强供给假设 | 必须实际保证相应连续供给；不能从 vCPU 数推定 | 方法比较，独立 Profile 才可采用 |
| 动态 work stealing / 任意迁核 | 有机会改善利用率 | 分支放置、迁移、缓存和供给关系动态变化 | 后续扩展，不由首个候选自动开放 |
| 任意多线程程序直接标为 RT | 接口表面简单 | 未知依赖、锁、挂起与动态创建难以匹配模型 | 不作为严格准入路线 |

并行模型中的总工作量与关键路径具有不同意义：前者约束总体 CPU 需求，后者反映依赖链的最短可能完成时间；增加核数不能消除串行依赖。相关研究提供方法比较依据，具体调度假设和供给模型仍须与 CyxiaOS 实现匹配。[E04](../03_需求与验收追溯矩阵.md#rt-source-e04)[E05](../03_需求与验收追溯矩阵.md#rt-source-e05)

<a id="par-3"></a>

## PAR §3 有限静态 DAG 合同


### 3.1 受保护身份和有限容量

一个父 `JobKey` 绑定一个不可变的图修订、代码和输入快照、合同/配置代际及原绝对 deadline。图对象从可信注册和授权路径取得；用户可写节点编号、完成位或线程标签不能改变原生就绪和完成状态。

| 对象 | 必须绑定的内容 | 激活条件 |
|---|---|---|
| 图身份 | 节点/边集合、必需节点与输出、图和代码摘要、输入发布规则 | 已验证无环、所有引用有效；身份在作业内不变 |
| 图容量 | 最大节点、边、入/出度、ready 项、完成记录和 worker 槽 | 均有实现与部署有限上界，所需容量已经准备 |
| 并行度 | `max_parallelism=M`，有限整数 `M>=2` | 与可提供的供给、上下文和预算容量联合准入 |
| 在途数 | `max_unfinished_jobs=1` | 独立于 M；新周期不重复发额或覆盖旧作业 |
| 节点执行 | 代码入口、正常消费包络、固定放置、优先级及数据访问集合 | 同一节点不得被重复派发；没有未分析自挂起 |
| 工作集 | 每 worker 栈/TLS、图元数据、输入/结果与完成槽 | F03 完成物理准备、映射和引用证明 |
| 父预算与子租约 | Q、租约上限、每作业最大租约/尾差事件数、唯一键、停止储备、计量与结算边界 | F12 共同预留；任何核不复制父 Q |
| 时间与供给 | T/D/J/phase、逐核供给、节点就绪窗口、时基/代际 | 原型有限值在原型前登记；严格上界在其消费门前证明 |
| 图完成 | 必需节点集合、结果发布与汇合点、可信完成时间 | 不能以任一 worker 完成或通知到达替代全图终点 |

`M` 限制实际同时运行的 worker 数，不是核数发现结果或自动默认值。节点总数可大于 M，由有界就绪结构依次执行；可用 worker 数和实际供给不能由节点总数推定。每个节点到 CPU 的映射在一次作业内固定；节点使用可复用 worker 时，节点/worker/派发票据代际必须区分，旧完成不能命中新节点。首个扩展不开放运行期图修改、未登记分支生产或通用 work stealing。

### 3.2 依赖、内存与就绪

节点执行为有界、不自挂起的 CPU 计算，允许按已分析策略被抢占。前驱尚未完成时节点不进入 READY，worker 不占用核自旋、睡眠等待或借同步 I/O 等待前驱。跨设备异步阶段继续由独立 WorkflowContract 表达，不把设备等待隐藏在节点 WCET 或串行响应式中。

结果必须先按冻结的内存序和唯一写入者规则发布，再形成可信前驱完成事实，最后使后继具备就绪资格。没有依赖边、允许同时执行的节点须有可核验的读写集合不冲突证明；需要通信时使用已登记、计入上界的发布/获取协议，不用共享自旋等待绕过节点限制。图无环和有限不能单独证明没有数据竞争。前驱计数、重复通知、完成发布与后继入队须有线性化责任；重复或旧代际事件不能重复减少依赖计数、重复取得租约或执行节点。汇合必须消费全部必需前驱的可信事实；可选/条件分支不由运行时任意省略，若未来支持条件图须另行冻结其完成语义与分析。

图检查可在受理慢路径以与已冻结节点/边上限相容的有界工作量进行。热路径只处理已登记容量内的就绪和完成项；最大扇出、入队步骤、更新计数与发布成本计入 CPU 和延迟包络。队列满不得丢失已受理义务；进入合同约定的停止/失败与独立恢复路径，并保留应处理的事实。

<a id="jobs"></a>

## Bash、进程组和受保护的执行上下文

会话、进程组和前台组沿用同一受保护进程身份。fork、setpgid、setsid、退出和执行结果回收在原生命周期发布边界前后重算成员关系。退出收据只保留 wait 事实。当组内没有成员具有同一会话、另一进程组的存活父进程时，该组为孤儿组。实际退出使含停止成员的组新成为孤儿组时，先向全组发送 SIGHUP，再发送 SIGCONT。

孤儿组忽略默认的 SIGTSTP、SIGTTIN 和 SIGTTOU 停止动作。SIGSTOP 仍可停止。SIGCONT 立即恢复，即使被屏蔽也应保留相应待处理状态。生成 stop 和 CONT 时清除相反的待处理信号。rt_sigpending 只读调用线程与进程共享队列中被屏蔽的信号。用户态非局部跳转可能跳过信号返回，须核对保存的掩码、用户栈、嵌套帧与槽位回收，避免残留的处理现场污染后续投递。

[静态 Bash 切片](../../../ports/bash-process-v1.md)复用这一生命周期。[终端与信号回归](../../../ports/posix-job-control-phase2.md)分别核对信号跳转、编辑和真实交互。LA-A03 还要求原始二进制与 coreutils 的管道、重定向、状态和前后台切换，不能以静态移植替代。

[Native owner 续体](../../../implementation/v0303-native-owner-continuations.md)把主动停止、静态 TLS、相对重定位、线程槽与 pipe 等待接回同一任务代际。退出前核对 CPU 停止、JIT 写入责任和未决续体。Linux 进程与实时作业不得各自再持有一份可执行资格。

## V0.30.3 CPU0 默认 GENERAL 记录与 resident turn（C3，2026-12-20 裁决）

本版授权默认 AArch64 signed 路径实现一条 CPU0 的 GENERAL 业务记录；记录存在不等于 CPU 资格。固定业务记录为 `BUSINESS_RECORDS=4`，记录序 `RECORD_SLOTS=[1,2,3,0]`（record 0..2 对应 CPU1..3，record 3 对应 CPU0）。`BUSINESS_CORES=3` 只保留为固定 RT worker 数量，不得再作记录长度、容量或资格；`BACKING/CONTEXTS/ROOTS/ACTIVE/STOPPED_ROOTS/IDLE_ARMED/TURNS/GATES/Layout` 以 `BUSINESS_RECORDS` 为长度并以 record 索引，record 查找、身份与结算必须经同一 record 表，不得再由 `slot-1`、`index+1` 或 `1..=BUSINESS_CORES` 推导。记录身份为 `ObjectKey.id = BUSINESS_THREAD_ID_BASE + i + 1`（0x101..0x104）；record 3 的 CPU0 TID 为 0x104，不得别名普通组 0x100。ASID 按 CPU 槽位分配：CPU0 为 0xB0，CPU1..3 为 0xB1..0xB3，子线程 0xB4、file owner 0xB5 不变。CPU0 只持 GENERAL，不得取得 RT_SOFT/RT_STRICT、迁核或 CPU4–7 资格；`allowed_mask=1<<0` 只是任务亲和定位，不是授权；`PREPARED` 等状态掩码只表示记录成员，不是 cpu admitted 或资格。

CPU0 GENERAL 记录只由 `signed_resident` 在同一 Scheduler 的常驻循环内执行有界前景轮次，与角色、console、recovery 和 settlement 工作互斥；不得新增第二 Scheduler、第二 CPU0 worker 路径或 `secondary_entry` 调度。每次 turn 仍重验 `A=online∩healthy∩admitted`、CPU generation、任务 affinity/feature/partition、唯一 owner 与预算；只有 CPU0 当前 online、healthy、代际有效，且其受保护常驻/控制/恢复/完成工作已到整轮静止边界、没有在途或未结预留时，bit0 才可进入动态 admitted 集。清 bit0 本身不是停止证据；进入受保护工作前须关闭新 GENERAL 派发并以不依赖任务自愿让出的强制有界返回/停止路径回收在途执行。CPU0 的 kind 8/9 捕获必须走普通 business capture 路由（record 3 的 ACTIVE/STOPPED_ROOTS），不得误入角色捕获；retire 完成清表、ASID 失效和调度移除后必须返回 CPU0 常驻循环，不得 `park()` 或进入 secondary worker 的停止等待路径。CPU0 观测/进度另定，不得改既有三元组 progress ABI。

在此之前 `cpu0_v0199::BUSINESS_MASK=0b1110`、`permits_business`/`authorize_business_core` 的 CPU0 拒绝、`validate_partition` 的控制/业务互斥只可作历史复现 profile 语义，不得再作为默认路径依据；不得通过把 `BUSINESS_MASK` 翻为 0b1111 取得 CPU0 授权。CPU0 GENERAL 的实际区间只由默认 Scheduler 现有逐线程/逐 CPU 账记一次，不得再记 `Cpu0BudgetLedger` 或第二业务账；本过渡不接 DomainBudget、不启用 `unified-cpu-pool`，不把 LEGACY 窗口值升为规范默认，也不证明 F12 单一父域 Q / `S+U+F=Q` 已实现。统一资格、强制抢占、迁核、CPU0 RT 和 CPU4–7 仍为候选。本条是待撤销的实现边界，不是 CPU0 类型或永久豁免；门状态不变。
