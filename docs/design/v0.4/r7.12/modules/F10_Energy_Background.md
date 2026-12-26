## F10 能耗代理、后台调度预算与能效优化

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §14、§16；V0.30.3 F10 D13、8.13A–D；AO-12。  
**依赖** F01 传感器事实，F02/F08/F09/F12 执行与资源计量，F11 可选建议。M1 可提供代理统计，M4 扩设备。

### 内部模块

| 子模块 | 职责 |
|---|---|
| 活动计量 | CPU 执行区间、设备已证实活动/队列区间、工作量标签 |
| 能耗测量 | 真实读数、采样窗口、校准和误差；无传感器明确不可测 |
| 后台预算策略 | 已准入 OPTIONAL 工作上限、最低长期进度、暂停许可 |
| 负载反馈 | 交互积压、恢复压力、功耗或 CPU 代理，提供受限建议输入 |
| 控制生效 | 仅允许已登记 D13 范围，通过独立规则与专业 owner 执行 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F10.CostRead | 合法 scope、测量窗口 → 带单位和来源的成本样本 | 不可测字段明确，不估造瓦特 |
| F10.OptionalBudgetProposal | 真实活动/压力事实、允许策略 → OPTIONAL 上限候选 | F12 唯一账本与本地确定性裁决，非直接扣减 |
| F10.MeasurementStatus | 传感器代际、校准及误差 → 支持能力 | 不能由 CPU 活动量推导温度 |

### 优化机制

普通后台 Agent、索引构建、记忆整理、可选迁移与训练归已授权 OPTIONAL 工作。根据前台排队、恢复压力、已准入后台最低进度和可测供给选择保持、降低或恢复 OPTIONAL 上限。采用部署配置的高低水位、冷却/滞回，避免压力边界抖动。任何调整先由 F12/F02 检查已承诺 RT、必要完成及恢复供给；已经受理的工作不能因上限收缩抹去义务。F10 只提供成本事实与候选，不成为调度器。

CPU 时间和活动代理分窗口实际归因，同一物理区间不能重复算入多个全局账；主体层可另作费用归因。若支持实际功率计，Joules 以校准窗口积分获取，报告系统边界、空载基线、测量误差及单位正确完成任务的能耗。没有功率计仅报告 CPU/设备活动指标，零正确完成时每任务比率未定义。DVFS、热管理和设备电源状态只在独立硬件能力、权限、影响范围及时序证据冻结后启用。

### 跨 owner 实施契约（继承）（A07/A12）

状态提示用于受准入普通策略的估计成本，不发预算；直接与服务、不可归因 CPU 活动分组，分析分摊不重复记账；不可测能耗显式 UNKNOWN。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 共享供给、热功耗及模式治理

读取真实带宽/热/功率来源并产生有界规则提议；NORMAL/THROTTLE/RECOVER/CONSERVATIVE，实际状态由 owner 证实；未知传感器不估造能源。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F10.PowerThermalRead | 仅可信传感/代理分列，过期 UNKNOWN，功耗域不重复累计 | R3-ICD-012 |
| F10.EdgePolicyProposal | 候选非实际额度/频率变更；未知保守，原必要供给保留 | R3-ICD-013 |

- 内存带宽、压力和驻留（EA04）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
#### 物理电源域与热功耗闭环（EA05）

追求持续正确吞吐/焦耳而非短时峰值。F01 提供传感器、电源域/频点、合法范围；F10 维护带质量的 PowerThermalView、策略候选；F02/F08/平台实际 owner 操作，F12 准入，不另建能耗账本。

状态 NORMAL→THROTTLE→RECOVER→NORMAL。冻结高温/热压力条件或平台告警触发削减 OPTIONAL 新工作/批量和允许的功耗状态；持续保护告警按平台规则关闭相关新准入。满足低温、低压力及最短冷却逐步恢复。传感失效/过期、控制失败进入 CONSERVATIVE（保守静态，禁止新自适应控制），不伪造低温。共用功率域只计真实物理域。硬件/固件保护优先；若影响已承诺服务，进入原 PROTECT 及证据报告，不默称 RT 仍达标。频率、设备电源状态变更需重验 affected_contract_set 和过渡条件；不可证则延后/拒绝，必要平台保护除外但如实记录受影响合同。数值及控制权限由平台证据冻结，绝不超频/关闭热保护。

J=积分 P(t)dt，真实传感与窗口、校准误差必需；CPU activity 仅代理，电池 SOC 不直接当任务焦耳。电池/插电、屏幕、环境温度、背景负载分别控制；共享能耗分摊仅分析估计，不能重复计账（A12）。模式 desired/committed/effective 分开，经实际 owner 回读才显示生效；已受理义务和预算不刷新。

- 交互服务等级与运行模式（EA10）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 联合性能与品质基准（EA11）：本域消费 [F15 主责条款](./F15_Validation.md)，本模块只持本域真实事实与执行门。

#### 共享域控制、联合压力仲裁与可信模式（R3-B04/B09/B12/B14）

F01 的 PhysicalDomainRef 登记真实唯一控制 authority（CPU/设备/平台分别拥有实际执行职责）；F10 仅提交 DomainPolicyProposal=(domain,policy_revision,config_epoch,thermal_epoch,measurement_window,affected_contract_set,requested_caps,expiry,digest)。同一共享域及所有互相影响的控制域仅一个有界确定性生效事务/epoch 在途（后述 ControlGroupRef）；由唯一实际 authority 检查 F12 共享容量和原合同、F13 权限及 F02/F08 过渡资格，先预留、再分项执行并记录 each ACK/effective/UNKNOWN。部分失败关闭受影响新准入，维持可证 effective/保守供给，查询/恢复后用新 epoch 回退，绝不以 desired 当 effective；过期提议不生效。固件热保护最高，随后保护/完成/恢复与已承诺 RT、普通最低进度，再满足用户模式；普通调整不能破坏合同，必要保护造成违约如实登记。无法确认共享域或控制门则静态保守，不启用自适应。

物理域计数器按 (domain,kind,window,measurement_gen) 去重，bytes/ns、J、温度及误差分开；重叠归因仅分析，不加总同物理事件；不完整计数不形成硬保证。热、带宽、实页、恢复/显示压力统一策略版本，采用各约束可行交集的最紧上界，不叠加独立反馈的相对削减；单一周期决定每类 OPTIONAL 最大有效并发/预取/回填。高低水位/持续窗口、幅度、冷却、最短保持、最低进度、失效回静态均冻结；先停可选预热/迁移/索引，再限普通新批，保留必要完成。F12 原子消费，F02/F08/F03 按同代执行；资源不足继续背压而非放宽。观测抖动次数、前台 p99、后台正确进度、温度及能耗、控制成本。

配置 authority 复用既有受保护配置事务，候选 F10.ModeRequest 仅是该入口的逻辑映射（不是 F11.AttachmentChange）。scope 明确 per-session QoS 与整机共享域策略；管理员批准平台安全上限，获授权用户只可在交集内选择，冲突按冻结优先级及 monotonic config_generation 解决；非授权、过期、超范围请求拒绝。desired/committed/effective 和降级原因分列，只有真实 owner 回读更新 F14 投影；模式变化不刷新已受理工作。冷 OFF 与三模式正交。

| 候选逻辑映射 | 约束 | ICD ID |
|---|---|---|
| F10.ModeRequest | 仅映射现有配置 authority；实际域 owner 应用并回读；权限/冲突重验，不影响 F11 接入 | R4-ICD-002 |

#### 重叠物理域的统一控制事务与联合约束（R4-C05/C06/C08）

F01 的 ControlGroupRef 表达有交叠的实际旋钮和完整影响集合；同一相交组只允许原实际 authority 单一生效 intent。不相交、独立有证才允许并行。按 F12 物理容量、资源配额、可测有效速率及真正可控功率范围构造可行约束集（不是把 W/J/bytes/s/温度加总为同一账）；必要 RT/显示/完成/恢复与最低进度先行。运行普通自适应前冻结实际控制冲突图及 worst-case 过渡判据；缺证收敛到已验证静态 Profile，不建立遍历所有设备的热路径全局锁。

组级流程：PREPARE（当前 topology/policy/config/thermal/transition generations、完整 affected_contract_set、校验供给与实际控制能力）→ RESERVE/GATE_CLOSE（按原有有界事务取得实际资源和 control_group 占用，禁止交叠事务及系统转换开始）→ APPLY（每个真实 CPU/设备/平台 owner 校验本项当前授权、原组 intent 与条件，发布 per-member applied/failed/UNKNOWN）→ READBACK（独立核对所有实际 effective 与可行约束）→ COMPLETE 或 PROTECT/RECONCILE。多硬件不能保证物理瞬时原子：每个中间态也必须在可验证安全过渡包络内；无法证明则拒绝/DEFER 普通调整；部分失败按已证实际状态保守关闭受影响普通新准入，不能宣称旧配置自动复原，未证状态保持 UNKNOWN，使用新 epoch 查询/回退。固件保护随时优先并留真实违约事实。系统 suspend 与该组控制互斥，F06 不操作旋钮。

ordinary 工作调度上限按相交约束最紧可行值求交（每项同单位）；窗口控制只改变后续准入，禁止强行挪用已受理/待证物理额度。普通前台体验目标与能耗/热稳态同测，不以降低采样频率、准确性、后台进度或可靠性获利。策略估计/遥测与硬限制区别，无法测量真实能量只提供 CPU/设备活动代理。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

实际控制域、设备后端计量与可用 DVFS/温控才进入F10提议；F01/F08 实际 authority 生效，RT/完成供给不削弱；不由设备自报或 LKC 返回推定硬件控制。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

CPU/异构资源、热功耗、服务等级及确定性裁决不因 Linux personality 改变，合法普通 LAX 任务沿统一策略；无 LAX 加速开关。已证优化透明作用于原 CPU/VM/I/O owner，用户态库/模型/硬件变化独立归因。Linux 实时能力按原 RT 独立合同，普通 ABI 兼容不授予 RT_STRICT。LA-T13/18。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**治理不得降低安全语义**：功耗、频率、带宽、模式和分配只对真实可行/允许控制域提出有界建议，F01/F02/F08 实际控制权威、F12 守恒和 F13 当前授权/受影响合同核验。能效或性能调整不得关闭 W^X/安全沙箱、放宽权利、裁剪既有截止/必要完成/恢复供给，或用计量缺失判安全。若不能证明过渡可行，原同 owner 的保守参数或拒绝对应动作。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-12、FP-13、FP-15、FP-16）

#### 端侧持续性能
先观测真实平台整机/域能量、温度、时钟与有效带宽，按单位、硬件计量边界、误差/采样窗口区分，缺传感器不估为零。固定同输入、显示/背景、环境、电源与实际后端，校准后预登记稳态窗口及斜率/变动阈值、运行上限、交叉配对；任一稳态条件不满足报告未稳态，不截取峰值。从F01真实冲突图与F12总有效供给计算，不能把净available直接当总供给；实际控制权重验原安全/RT/完成保留及全影响集、中间态过渡和实际回读。缺控制/测量依据只保守静态。F11附件成本纳入独立可选预算，整机J/正确任务包括必要保护与采样并单列归因限制；不按Agent猜能耗。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

在同一实际物理控制authority提议局部容量、功耗/频率/温控及后台预算；不设置基础/加速产品模式、不统一强推所有域。按真实指标与滞回做有界调整，涉及RT的过渡需原合同分析、实际ACK/effective；缺事实保守。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N06，D1–D3：CPU/设备时间、实际 bytes、可核实能耗/温度独立；使用真实前后台凭证/等待事实调预算，不要求专有模型复杂度分类器。缺 token/质量/功耗事实分别 UNKNOWN，保守已证供给，不牺牲 RT、恢复、显示输入或后台最低进度。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 确定性能源/热域/容量控制。**范围排除及退化：** 不另写推理策略或自有模型执行环境，设备生效由真实owner。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：已有控制门保留；关联 R71-N06，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 真实能耗/热状态和实际受限控制域；保证合同。
- **语义及职责边界：** 不猜模型质量、不强制AI政策；传感/代理分开。
- **可归因验收：** J/正确任务、热稳态、频率/温度、前台及后台保障；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；硬件单因素对照待补；关联 R7-K07、R7-K08；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 在端侧电池/温控及后台约束内，让推理、实时和系统服务共享实际资源；策略建议和物理执行严格分权。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| MeasurementWindow | resource; source; counter_epoch; start/end; value; quality | 真实读数与代理量分开 |
| ControlGroupView | group; owner; members; supported_states; epoch; quality | F01 注册唯一实际 owner |
| EdgeProposal | subject; mode; cap/floor; budget_refs; deadline; generation | 仅建议，F12/F13 实际约束和 owner 执行 |
| TransitionRecord | group; generation; phase; applied_members; actual_refs; obligations | 部分成功不能视整组提交 |

<a id="f10-d1"></a>
#### F10-D1 采样、能耗和热状态
从 F01 实际可测传感器、counter、温度/电池、真实执行 owner 读取，按 width/epoch 处理 counter wrap，采样间隔过长无法区分多次 wrap 则 UNKNOWN。标注测量范围（整机/域/进程）、时间区间、质量与误差；整机能耗不能无证据归因单 Agent。对端侧首可用输出、每有效输出能耗、持续性能与温度稳态分别记录，而非只观察瞬时频率。
<a id="f10-d2"></a>
#### F10-D2 统一预算建议
阈值/hysteresis/window 作为实际平台冻结参数；策略计算候选可用域是硬件能力、F12 有效预算、硬实时保留、F13 授权、交互 deadline、热限制的交集。成本量纲不可相加（功率 W、能量 J、内存 bytes、吞吐单位各自），按各预算维度分别约束，拒绝不可行提案。后台推理允许延后/批处理/降级到合法 CPU 路径，前台体验优先但不得突破既有实时窗口。
```text
facts = read_quality_checked()
cap = intersect(platform, thermal, ledger, safety, RT_reserve)
if unknown critical fact: conservative cap; no new unsupported claim
proposal = bounded_policy(cap, deadline, workload)
actual owner validates current epoch and applies; read back measured state
```
F11 ON/OFF 都可用确定性基线策略，未经实际 gate 的建议不计作资源释放。控制频率不超过实际设备转换能力。
<a id="f10-d3"></a>
#### F10-D3 控制组与部分转换
真实 control_group 由 F01 注册互相影响的 rail/频率域/风扇、唯一实际 authority 和 topology_epoch。完整 affected_contract_set（含 RT、显示、I/O、必要停止/恢复及原合同）必须在准备中冻结，和 F12 各真实约束及峰值/保留一并检查。相交控制事务与系统 suspend/transition gate 互斥，不相交仅经证独立方可并行。F10 提案，F06 计划，F08/实际平台 owner 执行。
PREPARE（真实 epoch/完整影响集/每个中间态过渡包络）→ RESERVE_AND_CLOSE（原组唯一 authority+F12 约束；阻新交叠操作）→ APPLY_MEMBER(k)（校验实际当前态、权限、每步供给及后续安全边界；记录单项 applied/failed/UNKNOWN）→ READBACK（每步都验证实际 effective 和适用合同）→ COMPLETE 或 PROTECT/RECONCILE。普通调整若任一步不可证，包括共享 rail 中间欠供给，DEFER/REJECT，保持既验证静态 Profile，不能靠最终 readback 弥补中途违约。部分未知关受影响普通准入、fence 旧组 intent，实际查询/新单调事务恢复；不提前返 item。固件强制热保护优先并如实记录受影响 RT 违约，绝不伪称硬保证。F06 当实际转换需要时提供切点/停止计划；不将所有普通 thermal 建议纳入快照。

<a id="f10-d4"></a>
#### F10-D4 模式、电源及用户体验
ModeRequest 只能提出 foreground/background/低功耗等模式，新硬件状态须经过实际控制权。保持交互唤醒与明确进度，合法后台工作允许暂停；不得把停采样或不生成输出假称节能。电池紧急/温度不可信时执行原安全和实时策略，保留已受理完成、必要 IRQ/存储与恢复供给，不能为省电取消其他主体资源。记录模式、采样质量、实际切换、用户可见等待与质量，供 F14/F15 独立评估。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F10-D1 | 真实成本、热状态和质量 | M1 CPU计量/M4实体计量（条件） | F10.CostRead;F10.MeasurementStatus;F10.PowerThermalRead（按实际传感器） | M1 F09时间质量/CPU实际计量；实体能量需F01传感器 | 有量纲样本和质量分类 | P-F10-01 | R6-F10-D1-T01；R6-F10-D1-T02 |
| R6-F10-D2 | 确定性预算策略与可选建议 | M1/M4 | F10.OptionalBudgetProposal;F10.EdgePolicyProposal | F12/F13/F02/F09，F11 可选 | 预算交集、退化反馈 | P-F10-02 | R6-F10-D2-T01；R6-F10-D2-T02 |
| R6-F10-D3 | 实际控制组转换 | M4/M5 | F10.EdgePolicyProposal;F10.PowerThermalRead | F01 owner/F06/F08/F12 实际设备 | 控制事务记录与反馈 | P-F10-02;P-F10-03 | R6-F10-D3-T01；R6-F10-D3-T02 |
| R6-F10-D4 | 模式转换和用户可见质量 | M4/M5 | F10.ModeRequest;F10.MeasurementStatus | F02/F04/F06/F09/F14 模式 event | 有界暂停/恢复与体验指标 | P-F10-03;P-F10-04 | R6-F10-D4-T01；R6-F10-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F10-D1-T01 | 可测设备窗口采样 | 量纲、来源、边界和误差真实 |
| R6-F10-D1-T02 | wrap/缺样/传感器不可用 | UNKNOWN，不伪造某 Agent 能耗 |
| R6-F10-D2-T01 | 前后台并发/热压力 | 交集可行，RT 与完成保留 |
| R6-F10-D2-T02 | 热未知/建议超额/AI OFF | 拒绝超额；合法基线路径仍可用 |
| R6-F10-D3-T01 | 支持控制组完整过渡 | 实际逐成员状态与代际 |
| R6-F10-D3-T02 | 部分成员成功/旧代际迟到 | fence 旧提案，保守限制 |
| R6-F10-D4-T01 | 前后台/低功耗和唤醒 | 正确完成/首可用输出/真实能耗同报 |
| R6-F10-D4-T02 | 唤醒超时/掉电/热紧急 | 保留责任、不伪造节能 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F10-01 | sample_period, counter_width, valid_gap, quality_floor | ns/bits/enum | 实际传感器误差与 counter | 保守预算，不承诺能效 | UNBOUND |
| P-F10-02 | heat/cap/floor, hysteresis, policy_window, background_budget | 各原生单位/ns | 实际温控和 RT/资源可行性 | 拒不可行后台/新提案 | UNBOUND |
| P-F10-03 | group_members, transition_slots, apply_deadline | count/ns | 实际 control group 反馈 | 隔离未知，保持保守限制 | UNBOUND |
| P-F10-04 | mode_queue, min_dwell, wake_budget | count/ns | 真实用户与设备恢复 | 只接受可证安全模式 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F10-D1 | M1 F10-D1-T01-CPU-COST；M4-opt F10-D1-T01-DEVICE-ENERGY；M1 F10-D1-T02-NO-SENSOR |
| R6-F10-D2 | M1 F10-D2-T01-BACKGROUND-BOUND；M1 F10-D2-T02-AI-OFF-BUDGET |
| R6-F10-D3 | M4-opt F10-D3-T01-INTERMEDIATE-SAFE；M4-opt F10-D3-T02-INTERMEDIATE-UNSAFE；M4-opt F10-D3-T02-APPLY-FAIL；M5-opt F10-D3-T02-SUSPEND-CONFLICT |
| R6-F10-D4 | M5-opt F10-D4-T01-WAKE；M5-opt F10-D4-T02-WAKE-UNKNOWN |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F10-T01 | 无功率计、传感器异常、零完成；仅报告可证代理，不生成焦耳/温度改善假指标 |
| V04-LLD-F10-T02 | 前台突发与后台/恢复混跑；普通上限调整不侵占已承诺供给，不消除已受理义务 |
| V04-LLD-F10-T03 | 固定 OPTIONAL 上限与压力滞回对照；报正确完成量、CPU/任务、可测 Joules/任务及前台 p99 |

关闭自适应功能时恢复已批准静态可选预算。恢复是当前授权下单调配置变更；旧消费和债务继续记录。

### R7.9 历史直接消费

热限制、域 cap/floor 分开，缺传感器不推断热与能耗收益。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

counter_width 按真实计数器、quality_floor 原有有序质量枚举，测量时钟及误差待冻结。性能/能耗主张选中但传感器缺测为 NOT_MEASURABLE，CPU ordinary 继续有效。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

DVFS、热控制和背景维护只消费有界余量；实际频率/热域超出冻结包络重验受影响合同而非静默缩水。在已承诺供给、必要回收及普通服务底线内优化功耗。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`06-F10_-.md:93–98`（SHA-256 `692c560aaa539e500b87d57e128d7258ab91c2bb0b2f0526e98afd210a6361d3`）。


### 实时配置的跨册约束

每个严格合同绑定允许的频率、热状态、休眠和唤醒开销。若调频或热保护会破坏既有供给，变更前重算准入。突发越界则依据故障策略停止或降级受影响作业，保留恢复供给。

详见[实时需求](../16_Integration.md#rt-4)与[取证计划](../16_Integration.md#rt-matrix)。

## R7.12 现行工程关联

实际热/供电与供给下界保持；EB04 只选择实际传感器和共享域，不要求 GPU。

原 RT 用例责任关联：RT-T30, RT-T45。既有语义锚：F10-D2.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
