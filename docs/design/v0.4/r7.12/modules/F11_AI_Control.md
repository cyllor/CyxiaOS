## F11 可选 AI 双脑、全域接入与策略闭环

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §15；V0.30.3 F11 §6.4/6.5、D01–D15、本地 role2/8/11；R01/R06。  
**依赖** 各 owner 的合法观察接口、F12/F13、F14；各域定义可自 M0 并行，运行不阻塞 M1。

### 内部模块

| 子模块 | 职责 |
|---|---|
| 接入与会话 | 配置意图、实际接入态、独立模型模式、受保护会话代际 |
| DomainRegistry | 各 owner 的 Observation/Advice/Outcome Schema、动作族与范围 |
| 运营脑 | 运营授权视图、性能分析和 Advice |
| 安全脑 | 脱敏安全视图与 Finding，仅触发有界独立复核 |
| 本地裁决/发布联络 | 本地确定性 role2、唯一 scope 发布 role8、必要监督 role11 的既有入口 |
| 反馈与学习 | 已独立验证的 Outcome/拒绝原因、可选模型验证与版本管理 |

运营脑与安全脑身份、地址空间、能力、工作区、预算独立。业务 LLM 不是双脑。完整模型图、业务 KV 和 Token 语义留在业务 Runtime。普通 CPU 迁移不推进 advisor_epoch/security_epoch/controller_epoch，实例重建先隔离旧权威，再按对应角色生命周期推进必要代际。

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F11.ObservationRead | scope、Schema 与限额 → owner 授权投影 | 省略/拒绝未授权字段，模型不可直读密钥或业务原文 |
| F11.AdviceSubmit | 运营来源、代际、动作族、范围、期限 → 已登记候选/拒绝 | 仅进入规则允许的候选集 |
| F11.FindingSubmit | 安全来源、代际、证据引用、严重度 → 有界复核通知/拒绝 | 不进入动作/授权谓词 |
| F11.OutcomeRead | 原 advice 与 apply_id 范围 → 已验证决定及执行状态投影 | 建议、决定、真实生效三者必须可区分 |
| F11.AttachmentChange | 管理权限、配置意图 → actual state/切换进度 | 显式 false 持久；未知旧设置不自动接入 |

### 全域动作约束

以下按基线 D 目录列出主要观测，不分优先 AI 域。各 owner 持有具体规则及输入真实性。建议只在真实 DomainRegistry 登记、当前 RuleProfile/权限允许时进入确定性候选集合。

| 基线域 | owner | 观察主题 | 普通规则 |
|---|---|---|---|
| D01/D02 | F02 | 调度、进程、等待与派生 | choice_policy=0 或获准 1 |
| D03 | F03 | 页、驻留、压力与回收 | 0 或获准 1 |
| D04 | F05 | 文件、缓存与事务 | 0 或获准 1 |
| D05/D08 | F04 | IPC、等待、ABI | 0 或获准 1 |
| D06/D11 | F08 | 中断、设备及驱动 | 固定 0 |
| D07 | F09 | 定时器与时钟 | 0 或获准 1 |
| D09 | F08 | I/O 队列 | 0 或获准 1 |
| D10 | F07 | 网络 | 0 或获准 1 |
| D12 | F07/F13 | 安全与隔离 | 固定 0 |
| D13 | F10 | 可选活动及能耗代理 | 0 或获准 1 |
| D14 | F14 | 诊断与故障 | 固定 0 |
| D15 | F01 | 平台能力 | 0 或获准 1 |

0 表示仅规则决定，1 仅作为已准入建议参与规则选择，显式试验另须有效 TrialPermit/choice_policy=2。F06/F12/F13/F15 等未以独立普通动作族列出的专业责任与全域同等接入原则一致。Observation/Advice/Outcome 始终按 owner 定义，新增动作另行登记，不以此表创设写权；F15 证据不是可由 AI 改写的结果。

### 控制闭环

可信初始化时 control_plane.enabled 默认 true；显式 false 持久保存；未知或损坏配置不自动接入。DETACHED/ATTACHING/ATTACHED/DETACHING 是真实接入事实，AI_DISABLED/SHADOW/ASSISTED 是独立模型模式，实际接入后默认 SHADOW。关闭普通建议不删除本地 role2/8/11 裁决、发布及必要监督；冷 OFF 无可选包仍可受理合法新工作。

健康模型的 Advice 在独立本地裁决通过后由唯一 scope 发布者提交，按专业 owner 的实际对象门执行；Finding 只启动受限复核，不自动撤权或复位。模型损坏、超时、过期建议及队列满时丢弃未受理建议并记录原因，可选分析不占必要恢复预算。模型上下线不刷新已承诺工作或权限。热路径只读合法已发布规则。

### 跨 owner 实施契约（继承）（A07/A12/A15）

所有性能 Advice 继续消费本地已发布规则，不能改变真实执行身份或 grant；普通样本丢失显式标记，独立 Finding 不产生授权。各新增接口走原登记、冷 OFF 及实际接入证据。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 可选控制接入与普通模式边界

端侧推理独立于可选控制面；仅建议，不发 grant、权限或频点；冷 OFF 必有合法本地新业务、结果、审计及保护。

- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
- 交互服务等级与运行模式（EA10）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。

#### 接入与工作负载模式正交

本地模型推理不依赖可选双脑；F11.AttachmentChange 仅变更可选控制接入，不作整机性能/省电配置写入口。Advice 可引用 F10 策略事实，但绝无物理域权威；实际模式由 F10 所述配置事务及 F13 权限控制。冷 OFF 必须新建并执行合法本地推理和工具调用，完成/恢复/安全不降级。

#### 模型接入、权限与成本分离（R4-C04/C10）

本地业务推理、系统可选运营 AI 与安全 AI 独立保护域，无共享可写敏感上下文。业务模型输出不授予 Advice/Finding 权限；控制面只能读取 F13 允许的脱敏事实，未知或限制域派生物不给双脑读取，不能将数据导出伪装成遥测。控制面冷 OFF 仍能真实执行 CPU-only 任务与流式交付、工具、完成及恢复。模型请求/语义计数不能替代可信 F12 配额，热路径不等待 AI；模式、实际域 authority 与双脑接入态正交。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

CDCF 原设备枚举、绑定、合法 I/O 和恢复在可选控制面冷 DETACHED 完整运行；模型 Advice/Finding 不授驱动绑定/MMIO/DMA/IRQ/复位权，无必需模型或 Runtime。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

可选控制面完全 DETACHED 冷态仍启动新的合法 LAX 应用、完成实际本地裁决、I/O、持久与回收。ATTACHED/DETACHING 只关旧建议，不重置已受理义务；模型、应用 root、角色不赋权，不同步等待 AI。LA-T12/13。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**AI 非安全权威**：运营脑和安全脑独立真实身份/代际、经授权脱敏读取及有界 Advice/Finding，不持 TLS 私钥、其他域模型/数据、原始审计 ACK、能力/预算写、规则/配置自授权、门禁、复位或执行权。模型、Prompt 注入、外部数据和工具结果为不可信输入；任何实际副作用必须由真实专业门检查当前权。冷 DETACHED 无可选包时六专项、必要本地裁决/发布、审计、完成与恢复完整；detach 仅关闭旧会话/建议消费，不清旧 obligation 或撤销水位。AI_DISABLED、SHADOW、ASSISTED 与接入态分开，SHADOW 不产生副作用。模型失效阻断建议而不关闭本地安全。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-13、FP-15）

#### 附件成本与价值闭环
继承可信初始化默认enabled=true、实际默认SHADOW和显式关闭持久规则，配置意图不等于真实接入。不改变已有直接本地责任，不新增Runtime。冷DETACHED完全无可选包/专属RPC依赖；SHADOW虽然不生效仍消耗实页/CPU/设备/观测及输出，F12有独立可选额度，记录原真实scope、附件执行区间、驻留峰值、拷贝字节、队列及采纳/拒绝/实际结果，不能把观察算法归为OS净收益。ASSISTED建议在真实owner既有规则选择，不写实际授权；两脑同等接入域原则保留。按同语义对照冷OFF/SHADOW/ASSISTED，缺净收益或预算受限不扩大可选工作，按原批准策略抑制/关闭实际可选活动，保留原接入配置和已受理义务，不擅改默认或要求CPU模式加载模型。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

既有可选双脑建议不选运行路径，不提供新Agent Runtime；cold OFF不加载可选模型仍完整走相同owner。SHADOW/ASSISTED不创造资源或授权，也不改变原受理和完成。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N06，D1/D2/D4：仅继承已有可选双脑 Advice/Finding；已有模型/引擎若获配置是外部受保护负载，非新 Runtime。确定性真实安全/资源/完成门不依模型；不改变原配置默认意图和接入状态区别。冷 OFF 不加载可选专有组件、RPC，新普通推理和工具照常；禁用不取消实际义务。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 已有可选 AI 建议/观察、确定性实际owner裁决。**范围排除及退化：** 不新增应用AI Runtime、不提供业务模型服务，不阻冷OFF；不改变已批准默认值。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：可选依赖负例待证；关联 R71-N06，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 可选建议与事实反馈；现有owner真实裁决。
- **语义及职责边界：** 不构建Agent编排系统、不阻塞热路径、不赋权；冷OFF独立。
- **可归因验收：** ON/SHADOW/OFF净收益、采纳、额外CPU/内存/费用；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；静态规则对照待补；关联 R7-K08；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 使 AI 控制平面成为可观测、可卸载的建议系统；Agent 核心路径、实时基础、权限和实际资源完成不得依赖 AI 在线。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| ObservationEnvelope | owner; subject; epoch; sequence; schema; bounded_view; quality | 只读脱敏投影，不是实际 owner 状态 |
| BrainAttachment | brain_kind; attachment_gen; mode; limit; lease; registry_set | 两脑各自代际；统一 registry 覆盖对应域 |
| AdviceEnvelope | advice_id; target; owner_epoch; evidence; action_class; valid_until | 仅建议；不可直接调用专业提交 |
| FindingEnvelope | finding_id; symptom; confidence; evidence_refs; expiry | 诊断意见，不等同实际故障事实 |
| OutcomeEnvelope | advisory_id; actual_owner; decision; actual_ref; reason; generation | 由实际 owner 给出结果，拒绝也属于结果 |

<a id="f11-d1"></a>
#### F11-D1 注册、观察和附件生命周期
两脑（运营 AI、安全 AI；具体 Advice/Finding 权限沿原角色契约）接入相同规范化域注册机制；所有适用域均声明实际观测来源、权限、安全等级、质量、容量和 OFF 行为，未接入域显式列缺口。ObservationRead 仅取得有界版本化投影，按 F13 域和 F12 可选预算授权；过期/不一致/缺失质量不得变成真值。附件生命周期严格继承 DETACHED -> ATTACHING -> ATTACHED -> DETACHING -> DETACHED；AI_DISABLED/SHADOW/ASSISTED 是正交模型模式，实际接入默认 SHADOW。冷 OFF 指无可选附件而非关闭本地确定性裁决；每次实例重建/撤离更新适用 generation，普通迁核不重建，关闭新投递后排空原附件，隔离未停止执行。冷 OFF 无附件内存/队列依赖，允许正常新工作及历史任务清结。
<a id="f11-d2"></a>
#### F11-D2 建议提交和确定性裁决
AdviceSubmit 验来源/会话/schema、advice_id、scope、当前 attachment/config/authority/rule/owner epochs、时限、目标与去重。候选队列不能成为已受理策略。实际控制提案线性化点与 scope 脱离/模式变更共用真实本地门或经证单序握手；F11 不成为实际执行 owner。
```text
at actual proposal acceptance gate:
  if binding not current ATTACHED or parent/scope no longer enabled: reject
  if mode==AI_DISABLED: reject optional advice
  if mode==SHADOW: record disposition only; no actual policy commit
  if mode==ASSISTED and current deterministic rule choice_policy permits suggestion:
      owner independently validates authority, scope, facts, budget, deadline and epochs
      actual owner may accept/ignore/reject; accepted original effect retains its identity
  else if valid explicit TrialPermit under original choice_policy==2: scoped trial gate only
  else: reject optional influence
```
Trial 须真实授权且不绕过 D06/11/12/14 固定 0 和 role2/8/11 本地裁决；模型无授权权。DETACH/模式撤回先以同序门关闭未受理建议和订阅导出；队列旧项及迟到拒绝；已经真实专业受理的操作由底座按原身份继续完成、当前权限约束及必要恢复。DETACHED 是可选附件隔离/真实停止或保管移交及本地独立性的事实，不要求全体普通业务 I/O 完成。真实建议 acceptance 不等于生效，OutcomeRead 只引用实际 owner 的 decision/commit。SHADOW 对照不改参数、不得伪造 APPLIED；两脑和热路径独立，optional 预算不用 RT/关停预留。

<a id="f11-d3"></a>
#### F11-D3 诊断建议和反馈
FindingSubmit 将模型假设、置信度、引用及不确定性分字段保留，F14 核对原始义务、实际 owner 状态和证据；只可发有界调查请求。任何修复（迁移、断网、回滚、重启）都由有授权实际 owner 执行，不能从 finding 推断停止/释放，不能自动循环复发。OutcomeRead 绑定原 advisory id 和实际 outcome，不给模型隐式提升权限；同因果环设置去重和限速，失败时确定性诊断继续。
<a id="f11-d4"></a>
#### F11-D4 ON/OFF、影子和负载退出
SHADOW 不触发实际资源变化，输出仅作离线对比；ASSISTED 也只能收到有界建议、由实际 gate 拒绝或接受。冷 OFF/关闭时立即断开新建议 acceptance，已接受的专业操作由原路径结算；旧附件的结算归原 grant。完成清结后释放附件，不能为指标提前截断。测量冷 OFF/SHADOW/ON 全路径成本、实际采纳率、误报/漏报、业务成功率和尾延迟，模型无响应或故障不阻塞核心任务。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F11-D1 | 注册观察和冷态附件 | M1/M5 | F11.ObservationRead;F11.AttachmentChange | 各实际 owner/F13/F12 目录 | 独立附件和有界投影 | P-F11-01;P-F11-04 | R6-F11-D1-T01；R6-F11-D1-T02 |
| R6-F11-D2 | 建议有界投递与真实裁决 | M3/M5 | F11.AdviceSubmit;F11.OutcomeRead | 专业 owner/F12/F13/F09 | 建议、拒绝、真实结果绑定 | P-F11-02 | R6-F11-D2-T01；R6-F11-D2-T02 |
| R6-F11-D3 | 诊断建议与反馈限制 | M5 | F11.FindingSubmit;F11.OutcomeRead | F14 原件/F13 授权 | finding 证据和去重 | P-F11-03 | R6-F11-D3-T01；R6-F11-D3-T02 |
| R6-F11-D4 | ON/OFF 和 SHADOW 切换 | M5 | F11.AttachmentChange;F11.AdviceSubmit;F11.FindingSubmit | F12/F14 附件保管、实际执行独立 | 影子无影响、退出收尾 | P-F11-02;P-F11-03;P-F11-04 | R6-F11-D4-T01；R6-F11-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F11-D1-T01 | 冷 OFF 与按域接入 SHADOW | 新工作和原清结不依赖附件；域覆盖明确 |
| R6-F11-D1-T02 | 缺域或旧 attachment | UNKNOWN/拒旧；不阻塞核心 |
| R6-F11-D2-T01 | 合法建议由 owner 采纳或拒绝 | 实际 commit 只来自 owner |
| R6-F11-D2-T02 | 幻觉/权限升级/过期/队列满 | 拒绝且不扰核心 |
| R6-F11-D3-T01 | 有界诊断及实际查询 | 意见与真值分离 |
| R6-F11-D3-T02 | 误报/重复/旧反馈 | 不直接执行破坏性修复 |
| R6-F11-D4-T01 | 三态配对/已有操作继续完成 | 同语义与实际输出，独立清结 |
| R6-F11-D4-T02 | 附件超时/旧建议迟到 | 拒新建议；既有责任保留 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F11-01 | registered_domains, observation_bytes, observation_slots | count/bytes | 域目录和真实投影成本 | 拒可选观察，核心继续 | UNBOUND |
| P-F11-02 | advice_queue, dedup_slots, max_age, advice_budget | count/ns/units | 实际 owner 时间窗和成本 | 拒过期/超限建议 | UNBOUND |
| P-F11-03 | finding_queue, evidence_refs, loop_limit | count | 原件访问/反馈因果边界 | 有界调查，拒重复 | UNBOUND |
| P-F11-04 | attachment_slots, drain_deadline, optional_peak | count/ns/bytes | 冷 OFF 与附件生命周期 | 关闭新投递、保管旧义务 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F11-D1 | M1 F11-D1-T01-SHADOW-ATTACH；M1 F11-D1-T02-OLD-ATTACH |
| R6-F11-D2 | M3-opt F11-D2-T01-ASSISTED-ACT；M3-opt F11-D2-T01-SHADOW-ADVICE；M3-opt F11-D2-T02-DETACH-RACE；M3-opt F11-D2-T02-FIXED-ZERO |
| R6-F11-D3 | M5 F11-D3-T01-DIAGNOSIS；M5 F11-D3-T02-OLD-FEEDBACK |
| R6-F11-D4 | M5 F11-D4-T01-DETACH-ADMITTED；M5 F11-D4-T02-DETACH-UNKNOWN |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F11-T01 | 冷 OFF、显式关闭后重启、未知配置、模型故障；本地新业务、完成、保护及恢复继续 |
| V04-LLD-F11-T02 | 全 D 目录普通/试验规则、SHADOW、仅更改 Finding 严重度；不得越界采纳或产生授权，D06/11/12/14 固定规则 |
| V04-LLD-F11-T03 | 迁核、实例重建、迟到建议与双脑隔离；普通迁核代际保持，旧实例被隔离，比较 ON/冷 OFF 正确吞吐和开销 |

退回基础规则采用现有唯一发布与单调配置控制。已受理资源、审计和执行不依赖模型仍在。

### R7.9 历史直接消费

冷 OFF、接入 SHADOW、实际建议独立；不扩张 OS 权威，不为 Agent Runtime。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

附件、建议、影子及回退只按原真实 scope 与计划受影响 owner 消费证据；建议不替代真实专业授权、调度和完成。无新 Agent Runtime。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

F11 ON/OFF/SHADOW 不改变原生 RT 入口及真实 owner，AI 提示不能进入严格派发热路径、扩大已准入预算或覆盖禁止项。冷 OFF 合法实时业务仍可受理。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`05-F11_AI-.md:686–697`（SHA-256 `0a0b976e911929966748543d83637ab168cfcb496e725bac52ead041fc7c70c0`）。

<a id="rt-10"></a>

### RT §10 与 Chromium、JIT、AI 及普通负载共存


普通应用只在自己的预算和实际余量中运行，不能消费实时硬预留及完成/恢复储备。AI 仍为独立、有预算的建议源；RT 新建、执行和必要恢复在冷 OFF、DETACHED 和无模型包时均须可进行。

CPU 额度隔离之外，还要覆盖普通负载引发的 TLB shootdown、IPI、I-cache维护、页表临界区、内存带宽、LLC、DMA、IRQ、功耗及热干扰。地址空间分离和任务亲和性不能单独证明这些干扰为零。

对普通 JIT 发布、页回收和映射操作，在受理前执行已冻结的工作量/突发准入；已受理操作仍由预留供给完成。不能遗漏 JIT 的真实执行 CPU ACK，不能屏蔽必要撤权和缓存/TLB操作来伪造低延迟。平台存在广播维护时按真实作用域计入干扰。

无法证明某组合负载的影响时，缩小严格 Profile 的允许并发工作流，或只声明软实时结果。允许/限制范围必须写到配置与验收记录；不得泛称“浏览器可运行”就代表“浏览器与 RT 已共同验收”。

## R7.12 现行工程关联

冷 OFF 独立；可选建议须由原 owner 独立判定；不以 AI 或成功授权筛选负向试验。

原 RT 用例责任关联：RT-T31, RT-T32, RT-T39, RT-T63。既有语义锚：F11-D1.2, F11-D2.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
