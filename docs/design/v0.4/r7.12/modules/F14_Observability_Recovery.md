## F14 因果诊断、故障隔离和恢复协调

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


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


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

记录原 JobKey、CPU/branch、代际、释放/完成/停止、供给、预算及证据丢失；超期、取消、异常、部分分支 UNKNOWN 不等于完成或退休。真实停止后才回收；用户可见延迟与实际 RT 截止分别报告。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`02-F14_-.md:192–242`（SHA-256 `899e4ad33b98d23e1e21423b3d2e11c845097780c173533b51791f3d10b66d50`）。

<a id="rt-11"></a>

### RT §11 生命周期、故障与迁移


#### 11.1 合同、CPU 作业与设备工作流

合同生命周期：`REGISTERED → PREPARED → ADMITTED → ACTIVE → QUIESCING → RETIRED`。准备失败只撤回可证未消费部分；ADMITTED 不等于硬件已经运行。

CPU 作业执行状态：`WAIT_RELEASE → READY ↔ RUNNING → COMPLETED`，异常进入 `STOP_REQUESTED → STOP_CONFIRMED → THROTTLED/FAILED`。截止裁决、逻辑结果、设备停止和引用退休独立记录；已确认超期不能被晚到结果改成按期，尚未确定的截止裁决按 §11.3 更新事实。

合同激活前必须绑定实际完成事件、可信线性化点、时间域/代际和负责裁决的原生所有者。F02 的 `RtTaskContract` 描述 CPU 作业；SERIAL 使用 §7.2，DAG 使用 §7.5 及其整体图完成终点；`max_unfinished_jobs=1` 计数 CPU 作业，不把等待设备期间的自挂起混入基础分析。需要端到端保证时，另绑 `WorkflowContract` 的输入、CPU 阶段/请求键、物理终点、期限和到达条件，首版 `max_unfinished_workflows=1`。CPU 完成或软件提交不释放仍未终结的工作流名额；工作流已有未决命令时不能在下一周期重复接受它。跨周期的设备阶段须满足其独立端到端分析和该限制。

已经终结的 CPU 作业或逻辑工作流仍可能有收据/物理退休义务，这些义务继续占原保管额度，按 §6.5 另做持续容量准入。纯 CPU 完成、端到端完成、预算结算及各资源退休的计数范围须各自明确；不得用一个 COMPLETED 位同时释放所有层的名额。JSON 的 `completion_endpoint_binding` 是必绑定对象；`workflow_contract_binding` 在声称端到端能力时必绑定，不能只凭说明文字或设备名称完成配置冻结。

| 事件 | 处理 | 保留事项 |
|---|---|---|
| 输入过早、突发超界 | 受理前拒绝或按登记采样合并 | 计数、时间与原已受理命令 |
| 预算耗尽 | 关闭继续派发/新副作用，在有界停止协议下收回执行 | 原 grant、超额、上下文、设备义务 |
| 截止期到达且尚无可信按期完成事实 | 独立于 Q 余额执行期限防护、阻止新的受控副作用并发起既定停止/隔离；裁决区分已证 MISS 与 PENDING/UNKNOWN | 已发生输出不能撤回；未知输出不自动重发；后到证据按 §11.3 裁定 |
| 意外缺页、非法映射或未登记锁 | 合同违约，关闭该作业新业务 | 原页、锁和执行事实 |
| 计时未知、时钟倒退、CPU代际改变 | 关闭新严格准入；受影响ACTIVE合同退出严格资格，停新释放/派发/副作用，使用仍可信独立停止/恢复 | 资格失效不证明物理停止；原消费、上下文、页和设备未决义务保持UNKNOWN，不填零 |
| 服务/设备超过故障包络 | 进入已声明退化及安全响应 | 完成/恢复储备、UNKNOWN与原键 |
| 观测缓冲满 | 保持有界并记录丢失计数；验收轨迹不完整即不判通过 | 关键终态和资源义务不能覆盖 |

#### 11.2 迁移与配置变更

首版迁移须满足 §7.4 完整时间影响集合的共同静止边界，并在 §7.1 的 CPU 及共享域范围重新准入。对拟迁移任务选择无已承诺释放落入的已证明窗口，取得源停止和上下文/引用证明后原子转交唯一 owner，再执行原时间线中的未来释放。不能仅暂停新释放来人为制造边界；周期相位、作业序号、原绝对时间和已耗预算保持，目标准备不是第二份可消费预算。

迁移期间跨过名义释放时刻，不移动时间线来掩盖丢周期；事前证明迁移窗口足够，否则拒绝迁移或记录相应违约。CPU离线、频率、SMT、NUMA、固件、电源策略、代码/映射或驱动变化都可能使分析失效，须按影响重新准入。

配置使用已有 PROPOSED/VALIDATED/PREPARED/COMMITTED/DRAINING/ACTIVE 协议。回退是新的单调事务，重验当前权限、对象及平台，不能恢复被撤销许可。控制面关闭不自动关闭实时合同，也不取消已有物理义务。

#### 11.3 完成与截止的裁决

完成事件绑定可信 `completion_at`、时间域及代际；回调处理时间和通知接收时间另外记录。数学合同使用 `completion_at <= absolute_deadline`，所以恰好等于 deadline 的可信完成满足期限。定时回调先被处理还是完成回调先被处理，不得改变同一个完成事实的判定。

截止到达是独立防护事件，即使 `Q_remaining > 0` 也不能据此继续普通派发或获得新副作用授权。受控副作用入口同时检查原绝对 deadline；已受理设备动作的真实停止仍遵守 §9，停止有实际界，不把发出停止请求当作立即停止。没有可信完成事实时先执行规定防护，截止裁决可为 `PENDING/UNKNOWN`；收到匹配作业/代际的可信事实后判定 `ON_TIME` 或 `MISS`。独立证据证明在截止时仍未完成，或完成时刻晚于截止，才形成确定 MISS。不能把防护触发本身记为已证按期失败，也不能让尚未判定的记录被新作业覆盖。

设备若只能可信地证明 ACK 接收时刻，该时刻只证明“收到完成通知”，不能倒填设备早已完成。选择通知为合同终点时按通知到达判断；选择物理输出为终点时，须有可验证发生时间，或具有相容误差界的独立观测。由证据得到完成时间区间 `[t_low,t_high]` 时，`t_high <= d` 才可判按期，`t_low > d` 才可判确定迟到，跨越 d 则 UNKNOWN/证据不足。时域或代际不匹配时不直接比较。晚到 ACK 只更新原工作流/义务，不能赋予新命令成功或释放已复用的同号对象。

当旧完成、旧 deadline 与新周期释放时间相同，先按受保护事实和旧键处理终点及名额，再判断新释放资格，不能依赖普通回调队列顺序。旧完成仍未知时不复用旧名额；如因此错过新合同允许的 J 或期限，按实际违约/资格变化记录，不能移动相位掩盖。即使 CPU 作业按期，设备工作流或退休容量违约仍各自报告。

#### 11.4 并行作业的生产关闭、全体停止与完成

并行异常停止先原子关闭该 `JobKey` 的节点激活、后继就绪生产、子租约申请、派发票据及入核运行握手。经过已证明的代际栅栏后，再封存全部已登记分支、未消费派发票据、待入核上下文及实际执行 CPU/worker 集合。只读取 running mask 会漏掉已派发但尚未 RUNNING 的分支；allowed_cpus/亲和性集合也不能替代实际执行证据。

每个待派发票据须取得可靠撤销/未消费事实，每个可能运行的上下文须取得对应代际的停止与引用证明，F12 再按原子租约键对账。未确认部分进入 UNKNOWN，保留其预算占用、上下文、页、完成槽及设备义务；不能将“已发送停止”或部分核 ACK 当作整体 STOP_CONFIRMED。CPU 下线、worker 故障和重试都不生成新父预算或新作业键。

DAG 成功完成须有全部必需节点的可信终结、依赖满足及结果发布；汇合和完成判定成本计入 CPU 包络和截止终点。任一必需节点失败，不能把部分结果当整图成功；尚未完成的设备工作流或安全退休仍按 §11.1 分别计数。所有完成事实继续使用 §11.3 的可信时间、等号边界及误差区间规则。详细状态与竞态见 [并行合同 §6](F14_Observability_Recovery.md#par-6)。


> 原 V0.30.3 条款：`02-F14_-.md:243–268`（SHA-256 `899e4ad33b98d23e1e21423b3d2e11c845097780c173533b51791f3d10b66d50`）。

<a id="par-6"></a>

### PAR §6 分支生命周期、停止与完成


#### 6.1 就绪与派发

图由 `WAIT_RELEASE → READY/RUNNING → COMPLETED` 表达整体业务进度；单节点另有依赖就绪、租约准备、派发票据、入核运行和可信终结状态。F02 对同一节点至多发布一份当前代际执行资格，任一时刻实际运行 worker 数不超过 M。F12 已准备租约但未开始执行属于在途义务，不能因为 running mask 为零而被遗漏。

一个 job 协调权威可以管理多个分支；每个执行上下文仍保持唯一运行 owner。子节点完成不直接释放父作业名额；父作业在全部必需节点完成和结果发布后才可能成功终结。CPU 作业的未终结计数、设备工作流未终结计数、物理引用及回执保管计数相互独立。

#### 6.2 异常停止顺序

1. 对原 JobKey 关闭后继生产、节点激活、子租约申请、派发票据发布和入核运行握手；与已经发出操作按同一代际协议线性化。
2. 完成已证明的生产/派发代际栅栏，封存全部已登记节点/worker、已发布未消费票据、待入核上下文及实际执行 CPU/worker 集合。只读取 running mask 或 allowed_cpus 均不充分。
3. 对未运行票据取得可靠取消或未消费事实；对可能已运行上下文取得匹配代际的停止 ACK 和所需可见性/引用证明。CPU 下线或超时不能自动产生 ACK。
4. 各专业所有者对原租约、内存和设备义务对账；只有相关停止与计量事实成立，才回收对应预留。逻辑结果、CPU 停止、DMA 停止和物理回收分别判定。
5. 全部必需事实成立后，父作业才可进入相应 STOP_CONFIRMED/FAILED 终态。未确认分支保持 UNKNOWN，并占用其原预算、上下文、页、完成记录和必要恢复资源。

关闭门与封存之间必须有明确握手，使已进入派发过程的 worker 要么被纳入停止集合，要么可靠证明未运行；不能容许封存之后有遗漏分支开始执行。用户态 worker 声称已退出、发出 IPI、看到部分 CPU ACK 或定时器触发均不构成全体停止证明。失败后只允许已准入的必要完成和恢复服务继续，不能无限追加原业务分支。

#### 6.3 成功终点与故障传播

成功终点是全部必需节点可信完成、输出按冻结内存序发布、必要汇合/判定结束的受保护线性化事件。最后一个节点的计算返回不自动等于整体完成；发布、汇合、结算所需的各项 CPU 开销按各自费用归属计入分析。可信完成时刻等于 deadline 时满足数学期限；误差区间跨越 deadline 时保持 UNKNOWN，沿用主方案 R1.1 的完成事实裁决，不按回调处理顺序改判。

任一必需节点失败、输出状态不明或图身份/时间域失效时，不发布整图成功。停止未完成节点并保留已经发生的外部义务；不能将部分结果重新编号后当新成功作业，或自动重做未知设备副作用。声称端到端设备期限时仍消费独立 WorkflowContract；图 CPU 完成不释放设备未终结名额，不代替可靠 DMA 停止或物理引用退休。

## R7.12 现行工程关联

原事件/停止/UNKNOWN/失败与错期记录交 F15 独立评估；不成为新的执行门。

原 RT 用例责任关联：RT-T13, RT-T17, RT-T23, RT-T27, RT-T31, RT-T39, RT-T40, RT-T43, RT-T44, RT-T48, RT-T49, RT-T57, RT-T58, RT-T60, RT-T61。既有语义锚：F14-D1.1, F14-D3.1, F14-D3.3。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
