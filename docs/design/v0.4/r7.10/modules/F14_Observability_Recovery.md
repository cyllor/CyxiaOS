## F14 因果诊断、故障隔离和恢复协调

**R7.10 唯一实施入口（2026-12-25）**：本册与 16 §17、17/18 R7.10 共用 r710_* 机器索引及原专业规范。r78_*、r79_* 为历史追溯；早期章节保留原合同及修订过程，若索引/阶段/观测口径有歧义，以 R7.10 明确条款为准。实际平台、符号、参数、Registry、Judge UNBOUND；运行 NOT_RUN。


**上游** R1 §13、§9.3；F14 §10.8/10.9、独立保护与完成；AO-11。  
**依赖** 专业 owner 完成/停止/持久/授权事实、F12 资源及 F13 审计访问，F09 时间。M1 基础追踪，随各阶段扩展。

### 内部模块

| 子模块 | 职责与对象 |
|---|---|
| 因果事件关联 | trace_root、父子节点、request key、事件身份、owner/时钟代际 |
| 有界采集 | 每域预分配队列、样本质量/丢失、水位、批量读取 |
| 压力诊断 | 执行/等待/缺页/设备/网络/存储等停顿分解 |
| 故障影响分析 | 依据真实对象引用与域边界定位影响集，关闭受影响新准入 |
| 恢复协调 | RecoveryIntent、attempt_id、真实 owner fencing 与待对账事项 |
| 义务保管与查询 | UNKNOWN、停止、持久结果、引用与账本记录的关联 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F14.EventPublish | 获准 owner 事件、原键及时间域 → 因果记录 | 事件只承载来源事实，不伪造真实完成 |
| F14.TraceQuery | 真实主体、scope、窗口/条数 → 脱敏时间线及质量标志 | 普通观测丢失显式标记 |
| F14.RecoveryCoordinate | 原义务集合、影响域及权限 → 恢复意图/尝试摘要 | 专业 owner 提供真实停止和授权 |
| F14.ObligationQuery | 关联原键与授权域 → 未决责任清单 | F12/F05/F08 等真实 owner 事实以引用展示 |

### 因果模型及优化

追踪从 F02 生命周期事件开始，将 F04 等待登记、F02 入队/首次派发、F03 缺页/迁移、F08 提交/完成、F07 连接/首响应、F05 持久提交和 F06 切点关联至原请求。每个事件携带真实 owner、对象代际、时间域、源序号和质量标志；同一逻辑请求可含多个并发执行区间。拆分 on-CPU、ready wait、blocked wait、device queue、device run、I/O wait，交叠时间段按实际工作/关键路径统计，不简单相加为总时延。外部服务等待只报告本地能观测的区间。

普通遥测采用有界采样、批量导出、配额及独立缓存，过载优先降采样并记录丢失。关键审计和必要完成事实的权威记录仍为 F13/专业 owner，不能用采样轨迹替代。内核热路径不等待日志写盘或模型诊断。

故障处理顺序为检测→关闭影响域新准入→保留原义务→按各 owner fencing 与停止/对账→在现有授权和供给内恢复→独立确认实际义务终态。尝试失败与义务失败分开。一条尝试超时不结束原业务；允许新的恢复尝试关联原意图，不能用新操作键重做未知副作用。未证旧 owner fencing 时禁止接管对应写权；设备/页无法证停保留 Q/隔离；持久真值由 F05 证明，物理 ACK 由 F02/F03/F08 提供。F14 的判定只汇总证据，不将诊断猜测升格为完成。

### 跨 owner 实施契约（继承）（A04/A05/A08/A12/A13）

诊断绑定版本、原效果键、各 owner 独立证据及实际 CPU，协调切点失败与原义务保管。未知责任不可凭诊断关闭；普通样本缺失不影响必要审计。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 作业、物理域和数据事件的因果诊断

诊断源事实、带质量的体验投影、热/设备失效/切换原因与原义务协调；不把故障猜测当停止；遥测不泄漏敏感内容。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F14.EdgeExperienceView | 真实 backend、状态、质量和降级投影；不得泄漏其他主体输入/伪造性能 | R3-ICD-014 |

- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
- 电源转换和设备故障恢复（EA09）：本域消费 [F06 主责条款](./F06_Checkpoint_Recovery.md)，本模块只持本域真实事实与执行门。
- 交互服务等级与运行模式（EA10）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 联合性能与品质基准（EA11）：本域消费 [F15 主责条款](./F15_Validation.md)，本模块只持本域真实事实与执行门。

#### 多事实因果与真实体验投影

Trace 关联 logical_job/node/attempt/SubmitRef/OutputVersion/receipt、access_lease、power transition_ref、domain control_epoch 与真实 owner；败方迟到、物理 UNKNOWN、部分 APPLY、撤销、数据外发是可分别追踪的事实，不能由诊断替代证明。体验投影仅暴露授权脱敏的 effective 模式、实际后端/阶段/降级原因，具有采样代际及可信前台来源；无实际桌面源则只报受控端点。恢复器协调原键查询和域 fencing，不擅自复位或重发。

#### 因果观测与终态/部分事实（R4-C01/C04/C05/C12）

记录 job/attempt/stream_generation、chunk seq/commit/ack、逻辑终态、专业结果、物理退休及数据域水位分列；样本可缺失不代表未交付。同步记录真实 control_group/transition epoch、每域 ready/close/ACK/effective/UNKNOWN，不从诊断事件推断已停。安全审计、完成与恢复证据依原独立保留；采样日志只提供脱敏元事实，不能把受限派生内容搬到低保护遥测域。用户体验投影分别显示 arrival→admit/首有效交付、逐输出间隔、部分/失败和实际后端，若无真实呈现证据不得把 CLI 或生成时间称为桌面延迟。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

关联实际设备/驱动/队列/原键、IRQ与完成、真实停止/复位/旧义务；不由驱动返回推导设备或持久真值；恢复协调不替专业证明。观测有界，冷OFF独立。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

关联实际 ABI/Profile/RuntimeBundle/映像、Task/VM/OFD/队列与原请求、真实时间/CPU/设备、完成/退休与授权代际，保留首个错误、超时、UNKNOWN 与缺证；进程消失、loader/main、截图不替全链。恢复协调不替专业停止/持久/权限权威；观测受限，实际源/配置、冷 OFF 和开销分别配对。LA-T09/11/12/13/16/18/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**专业恢复和证据关联**：F14 绑定真实 scope/subject/object/config/authority、请求/原键、设备/队列/映射/CPU/文件与审计代际、实际因果事实及未决义务。紧急保护关新受理、优先保留撤销、完成和恢复供给；实际 owner 分别提供执行停止、映射/TLB、DMA、持久、网络及运输证据。缺完整事实不接管旧 owner、不释放责任；设备复位或软件静默不等于其他专业证据。观察只经授权范围、有限采样和脱敏，普通拒绝/遥测不覆盖关键审计原件；模型诊断不为事实或决定。冷 DETACHED、原生/LAX/CDCF 故障共享同一认证/恢复门。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-08、FP-09、FP-12、FP-13、FP-14、FP-15）

#### 实际体验测点与收尾协调
只发布真实任务/专业事件、源时钟与质量。用户可见 arrival/admit→首有效交付和最终正确完成由真实外部客户端/既有协议产生；无法观察token就报告首有效字节/帧或不可测，不从IPC/网络字节推断token，不新增SDK或生产trace代理。F15统一分母（offered/admitted/first-valid/正确完成、拒绝/取消/失败/未知及部分结果），每请求TPOT与逐token ITL分列；原时钟误差、失样、普通追踪丢失不可补造。端到端DAG关键路径上的连续不重叠区间与各CPU实际服务量分开，叠加并行时间不得当墙钟。最小观察先测实际CPU/延迟/内存成本，Full观测仅实际授权且不影响保护。
收尾依赖图来自原专业owner与F12实际保留，F14按scope/原键协调查询/停止/收据和保管，不自行证停或创建新责任。普通拥塞或超出故障包络记录真实影响/缺供给，持续未知在有限保管中关闭受影响新准入，无关独立scope按实际资格继续，不承诺超出硬件故障包络。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

从原owner事件关联请求、真实执行、页/队列成本及生命周期；记录优化参数和配置代际（可选有界观测字段非新schema），同请求不分双trace或将缺trace认成无调用；故障协调不代专业证据。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N06/N08，D1/D2/D4：从实际内核/必要系统服务关联主体、对象/代际、等待、CPU/字节、fault、IRQ/设备完成和结算。AgentRef 可选，不需应用SDK。TTFT/TPOT/质量仅从既有引擎日志或受控观测且绑定原件，缺失不可测，不以 syscall 数推断 token；采样开销配对，不插入生产代理。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 真实OS事件、诊断、恢复证据和时间域。**范围排除及退化：** 不强制应用链路SDK，语义Token/质量仅实际外部事实，缺证明确不可测。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：真实外部指标来源待绑定；关联 R71-N06、R71-N08，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 低开销内核真实事件关联、诊断及恢复协调。
- **语义及职责边界：** 不采集无授权Prompt，分析/展示可在EL0；不替代owner证明。
- **可归因验收：** 每事件CPU/bytes、trace损失、off-CPU/端到端因果、p99；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；OS归因需补；关联 R7-K05、R7-K08、R7-K10；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 建立内核事件、Agent 步骤、端侧性能和故障保管的统一因果链；仅观测与协调，不成为第二个执行或清结权威。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| EventRecord | event_id; owner; subject; object_gen; request/attempt; seq; time_ref; kind; quality | 关键事件引用实际原件 |
| TraceIndex | actor; trace; causality_edges; shards; loss_ranges; retention | 按代际和序号；相关性不替代因果 |
| RecoveryObligation | actual_owner; request; grant; state; proof_refs; retry_deadline | 原 owner 负责清结；F14 负责跟踪 |
| ExperienceProjection | offered/admitted; first_valid; terminal; error; time/energy_quality; mode | 分母完整，显示与真实数据分开 |

<a id="f14-d1"></a>
#### F14-D1 事件发布及关键性
按真实 F02 Agent/step、F04 request/attempt、F12 grant、专业 owner object_gen/seq 对齐 trace；仅引用实际 owner 原件，不能以观察事件作为完成/stop 证明。首版候选普通事件采用按实际 CPU+执行上下文分片的 SPSC：task/softirq 与硬 IRQ、可嵌套异常 producer 独立保留 slot；一个 CPU 不等于单生产者。同分片若可能并发/嵌套，则在真实实现中保证单写者或改为经验证的有界 MPSC 每槽 atomic sequence/claim；不能借禁长中断保证正确。迁核在每次短生产段绑定实际 CPU/上下文，不能跨抢占保留临时每核指针。
```text
claim free slot by exclusive producer or bounded CAS(slot_seq)
if full/claim budget exhausted: increment per-source monotonic loss counter + seq gap
else write bounded stable record; release publish slot_seq
consumer acquire matching seq; read stable data; release slot only after copy/reference handoff
```
停止/退出先关新写者、同步实际生产者，消费/原件引用保留至安全退休；wrap 前停新及换 generation 不复用旧槽，loss_count/gap 与 trace generation 一致。损失范围未知标 PARTIAL，不能以缺事件推断未发生。关键审计沿 F13/真实 owner 受保护事实、独立持久/完成留量；普通观测绝不消耗必要恢复。缺 MPSC/嵌套正确性只使用原受控采样通路。OFF/minimal/full 各真实采集成本；权限/脱敏在投影 gate，普通丢失仍保留实际业务与审计真值。

<a id="f14-d2"></a>
#### F14-D2 追踪检索与诊断
TraceQuery 按 subject/domain、trace、epoch、时间窗口及 cursor 读取，F13 检查每个投影范围；跨核/设备时间仅在 F09 误差内比较，因果依赖 request/seq。分段计算 queue/wake/service/first-valid/terminal、off-CPU、page fault、设备等待和清结时长。明确缺样、采样率、丢失区间及分母；不能用未观察到故障作为成功证明。F11 Finding 作为独立假设，不改事实。
<a id="f14-d3"></a>
#### F14-D3 恢复协调与真实义务
以现有义务索引 (actual_owner, request, grant, generation) 去重；未知状态只触发真实 owner query、授权停止/恢复计划、持久收据查询，由实际 owner 决定结果，不在 F14 合成新终态。
```text
observe obligation -> query authoritative owner/receipt
if actual proof terminal: request owner query and item-specific settlement only for proved dimensions; verify references
elif unknown: retain grants/refs; bounded recheck; isolate as prescribed
close coordination only when all required item proofs or actual custody transfer verified
```
从冷 OFF 启动、F14 自身重启、消息迟到均可从持久真实义务清单恢复；不得依据诊断日志释放资源。恢复循环有界，超过自动期限转保守隔离/人工保管而不是删除。
<a id="f14-d4"></a>
#### F14-D4 用户可见体验与量度
EdgeExperienceView 标明 queued/running/waiting/cancelling/terminal 与 UNKNOWN，F04 流输出首个有效内容与真实终局分开；统计 offered、admitted、成功、拒绝、取消、超时、截尾及完整输出，保留同语义质量，绝不能丢慢失败样本。设备/温控状态来自 F08/F10，CPU 模式能正常呈现；不显示未验证加速倍数，不猜测完成百分比。验证采样开销、事件容量、交互延迟、长期运行恢复；观测功能可退化但实际控制、安全审计和原义务继续。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F14-D1 | 事实绑定与有界事件 | M1/M5 | F14.EventPublish | 专业 owner/F09/F13/F12 | 事实引用、loss 和关键保留 | P-F14-01 | R6-F14-D1-T01；R6-F14-D1-T02 |
| R6-F14-D2 | 追踪与因果诊断 | M3/M5 | F14.TraceQuery | F09 时间误差/F13 权限/F11 可选 | 有界 trace 投影 | P-F14-02 | R6-F14-D2-T01；R6-F14-D2-T02 |
| R6-F14-D3 | 恢复义务与保管 | M2/M5 | F14.RecoveryCoordinate;F14.ObligationQuery | F05/F06/F12/F13、实际原 owner | 保管索引与确定性重查 | P-F14-03 | R6-F14-D3-T01；R6-F14-D3-T02 |
| R6-F14-D4 | 端侧体验分母及状态 | M4/M5 | F14.EdgeExperienceView;F14.TraceQuery | F02/F04/F08/F09/F10/F15 真实事件 | 状态进度与配对指标 | P-F14-01;P-F14-04 | R6-F14-D4-T01；R6-F14-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F14-D1-T01 | 跨 CPU/Agent/异步事件 | 正确代际与关联、真实原件保留 |
| R6-F14-D1-T02 | ring 满/采样缺失/关键拥塞 | 不可伪完整，既有清结可用 |
| R6-F14-D2-T01 | 跨域追踪及真实 off-CPU | 时间质量与因果明确 |
| R6-F14-D2-T02 | 漂移/错代际/跨域请求 | 拒非法，缺失显式 |
| R6-F14-D3-T01 | 恢复重启及原请求结算 | 唯一实际终局且关联原 grant |
| R6-F14-D3-T02 | 迟到/无法确认停止/重复恢复 | 不释放，保持保管 |
| R6-F14-D4-T01 | CPU/实际硬件同语义体验 | 全部分母、首有效和终局分离 |
| R6-F14-D4-T02 | 取消/失败/采样丢失 | 不伪造成功、进度或加速 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F14-01 | event_ring, critical_reserve, event_bytes, producer_budget | count/bytes/ns | 实际高频事件及关停留量 | 普通丢失可见；敏感新操作拒绝 | UNBOUND |
| P-F14-02 | trace_retention, query_limit, index_slots | ns/count/bytes | 真实索引和权限投影 | 有界分页、标明缺失 | UNBOUND |
| P-F14-03 | obligation_slots, recheck_rate, retry_deadline | count/rate/ns | 真实原件/恢复路径 | 保守隔离、不丢 custody | UNBOUND |
| P-F14-04 | experience_windows, samples, sample_budget | count/ns | F15 同语义样本与实际时间 | 显示未知，不能造收益 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F14-D1 | M1 F14-D1-T01-NESTED-PRODUCERS；M1 F14-D1-T01-MIGRATING-PRODUCER；M1 F14-D1-T02-OBS-RING-FULL；M1 F14-D1-T02-OBS-WRAP；M5 F14-D1-T01-OBS-COST |
| R6-F14-D2 | M3 F14-D2-T01-TRACE-OFFCPU；M3 F14-D2-T02-TRACE-CROSSDOMAIN |
| R6-F14-D3 | M2 F14-D3-T01-RECOVERY-SETTLE；M4 F14-D3-T02-NO-STOP-PROOF |
| R6-F14-D4 | M1 F14-D4-T01-CPU-EXPERIENCE；M4-opt F14-D4-T01-DEVICE-EXPERIENCE；M1 F14-D4-T02-MISSING-SAMPLE |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F14-T01 | 多 Agent 并发工具链、不同时间域、抽样丢失；原键可关联，实际不可测项显式未知 |
| V04-LLD-F14-T02 | 恢复尝试超时/失败、旧 owner 未证停、孤儿资源；原责任保留，未 fence 不接管 |
| V04-LLD-F14-T03 | 观测关闭/有界采样/目标采样对照；报 CPU/完成、p99、内存和丢失，不覆盖关键审计 |

关闭普通观测不关闭必要诊断、保护及恢复。不可用域影响必须局部化，无法证明安全时限制新工作或 fail-stop。

### R7.9 历史直接消费

必要生命周期事实、真实退休和错误不由观察开关禁用；缺失与成本独立，UNKNOWN 非完成。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

按请求、代际、实际时钟绑定 enroll、终态、park/resume、wake commit、runnable、run，跨域误差未证不可测。冷页排队满、取消、读失败、迟到分别追踪真实责任和终态；不能因缺 probe 抹去性能分母。
