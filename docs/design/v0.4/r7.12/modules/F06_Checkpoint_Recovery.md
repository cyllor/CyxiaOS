## F06 不可变检查点、分支执行与可信恢复

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §9.3；F06 §9.10.3–9.10.7、保护保留与防回滚；AO-07。  
**依赖** F02/F03/F05/F08/F09/F12/F13/F14 提供各自切点、证据与资源，F05 是持久事务所有者。M2。

### 内部模块

| 子模块 | 责任 |
|---|---|
| 检查点协调 | 建立有界 checkpoint intent、请求涉及域、绝对期限 |
| 版本清单 | AID/任务逻辑状态引用、工作区根、模型身份、在途义务引用 |
| 一致性切点 | 请求各 owner 提供已提交版本及不可恢复项，不清篡领域状态 |
| 保护保留 | 防回滚水位、快照引用、持久目录与保留策略 |
| 恢复验证 | 校验来源、兼容性、当前许可、原效果键及已有结果 |
| 记录/回放协调 | 可重放输入清单、结果摘要、受权隔离环境 |

### 接口族

| 接口 | 输入 → 结果 | 条件 |
|---|---|---|
| F06.CheckpointPrepare | 实际受保护 scope、可选 AgentRef、声明范围、期限、保留预算 → checkpoint intent | 先确认对象支持的恢复范围，无法保证一致性拒绝 |
| F06.CheckpointCommit | owner 版本证明、工作区根、义务清单 → 不可变 checkpoint | F05 持久提交为真实边界，版本不得回绕 |
| F06.RestorePlan | checkpoint、目标 Profile、当前授权 → 可恢复项/拒绝和待对账引用 | 旧快照不携带可复活 capability |
| F06.ReplayManifest | 授权记录、模型/工具版本 → 有界输入视图 | 默认禁止真实外部副作用；只读隔离环境 |

### 增量状态与恢复机制

检查点分逻辑状态、文件状态、模型版本、明确可恢复的执行状态和诊断引用。F02 对生命周期及任务图给出逻辑切点，F03/F08 分别提供映射/设备事实，F05 提供持久根，F14 关联旧义务。协调器只保存经过确认的引用。首版使用逻辑检查点+工作区根；任何寄存器、设备队列、私有模型 KV 和外部会话都仅在相应 owner 已冻结恢复协议后进入恢复白名单。

增量快照以版本根及变更集合表示，记录清单及依赖版本。多域切点以关闭受影响新准入或其他可证明一致的机制取得；每个仍在途的外部效果必须列原键和持久根。允许切点保留 UNKNOWN，但标明对应限制，不重发。若期限不能取得所需切点，则返回未提交状态，继续原请求责任并释放可证明未用准备。

恢复时先验证不可变根、介质和防回滚水位，核对原 effect key 和各领域当前状态，再在当前许可下分配新执行实例。保留旧 request identity，新 attempt 仅引用它。原时间域无法验证时不重新开始已过或未知的期限，只在独立恢复合同下查询。可重建逻辑从检查点恢复，而真实外部效果依对账记录判断。分支执行从快照创建新 Agent 与独立子租约，不继承旧在途副作用执行权。

重放只读采集时间、随机输入、工具响应、模型版本与已记录输出，根据权限和保留策略选择需要的记录。模型生成的逐 Token 确定性不保证；决策路径重放可直接消费授权的原记录。敏感内容最小记录。清理遵守版本引用、保护保留和审计水位，不把回放缓存当真实结果。恢复取得的外部结果必须由专业 owner 证实。

### 跨 owner 实施契约（继承）（A04/A05）

CutIntent 按范围收集受保护版本与原义务，F05 提供最终持久发布；静止点默认优先，无法证明一致则不发布。恢复新执行身份不能复活旧能力，保留待对账原键。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。

| 新增候选语义接口 | 输入及输出 | 实施/验收 |
|---|---|---|
| F06.CutCollect | `cut:Ref;owner:Ref;versions:BoundedList<VersionRef>;obligations:BoundedList<Ref>;proof:EvidenceRef` → `cut_state:Enum` | R2-ICD-071；原 owner 门；UNBOUND |



### 平台转换、快照及可信恢复

电源转换仅协调一致性逻辑检查点，保留 A04/A05 原键与保护水位；未证静默不承诺透明设备/活 KV 恢复。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F06.PowerCheckpointPlan | 仅声明可恢复逻辑状态，不创建第二电源/恢复权威；设备未知不得宣称可静默 | R3-ICD-008 |

#### 电源转换和设备故障恢复（EA09）

仅已验证 suspend/resume 平台启用：关闭新派发/submit/rearm，固定逻辑快照根，收集已受理义务和真实停止证明；无法静默拒绝不安全电源转换，实际固件保护时保留降级/待证记录。不承诺恢复透明设备上下文、活动 GPU command 或完整 KV。重启校验驱动/固件/能力代际、当前权限与防回滚；恢复声明的逻辑状态和可信模型版本，可重建 KV 按预算重算；外部效果依 A05 对账。设备超时先关闭新提交，F08 在已授权真实范围请求停止/复位，真实 DMA/映射停止前保留 Q，F14 协调影响域。缺 IRQ 查询真实设备事实，迟到 completion 不能更新新代际。纯计算合法 fallback 不抹旧责任；CPU/桌面基础路径继续按真实能力运行。


#### 平台转换的协同提交（R3-B05）

四类路径分开：设备 idle/runtime-PM 为 F08 或实际设备/域 authority；系统 suspend/resume 为 F01 登记的实际平台 authority；hibernate 需要 F05 真实持久及可恢复状态清单；断电重启是新 boot 与旧效果对账，不能冒充 resume。F06 只协调切点/计划，不操作电源。使用 transition_ref=(scope,transition_key,transition_generation,boot_epoch,config_generation)；实际平台 owner PREPARE→CLOSE_PRODUCERS→COLLECT/QUIESCE→COMMIT_TRANSITION→ENTERED（真实平台事实）→REIDENTIFY→RECONCILE→REOPEN。冻结受影响完整 owner/队列/CPU/引用集合及必要恢复容量，关 submit/rearm/派发，收集真实停止和切点；未满足禁止普通提交，固件强制保护如实记 UNKNOWN/降级及待证。提交必须来源于实际 authority 的线性化受理，不能靠 F06 查询成功。resume 先核对 boot/clock/power/device/cpu/config epochs、权限和防回滚，重建合法映射/设备，旧 IRQ/回执归原 generation，在真实条件满足后按依赖逐域开放。原 deadline 依 F09 时钟语义，不自动补时；未知外部效果保持原键。未证停时不释放物理资源，不支持 hibernate 可独立禁用。

#### 电源转换中止、在途围栏及恢复次序（R4-C05/C06）

实际平台/设备 authority 在 F01 已登记的冲突组上建立唯一 TransitionIntent：scope/transition_key/phase/generation、受影响 topology 和控制 epoch、owner_set、关闭握手 high-water mark、恢复 credit、deadline。先阻止相交控制事务及新生产者，逐 owner 捕获 submit/dispatch/rearm/IO/回调准备和在途集合（不能只看当前 running mask）；每 owner 返回带 fence_generation/边界序号的真实关闭 ACK 和静默/保管事实，允许必要完成与保护继续；F06 只收集切点，不能签发物理或电源 ACK。最后实际平台门重新核验 scope 和所有代际、未新增生产者、硬件/固件状态、当前权限及过渡合同，才 COMMIT。前置变化回 COLLECT 或 ABORT；既有合约禁止强推普通电源切换。COMMIT 前失败：仅可证硬件仍有效且相关 owner 完成同步时，以单调 reopen_generation 恢复对应生产者，未证部分继续 PROTECT/保管；不得清空旧义务。COMMIT 后或进入状态 UNKNOWN：停止普通新提交，实际 owner 先查询平台/设备并 fencing，不能假定已休眠或回滚成功。固件急救保护具有优先权，真实受影响合同保留事实。

恢复拓扑/时钟/设备身份顺序：F01 重新识别真实平台及 boot/clock/domain epoch→F09 原时钟与误差（未知旧 deadline 不延长）→F08 设备健康/地址/IRQ、旧 DMA 停止与引用→F03 重建映射和 TLB→F12/F13 核实当前额度/权限及未决保管→F02/F04 按真实 readiness 逐步恢复新派发/等待；无可靠身份的旧回执仅按原键对账。Hibernate/断电额外要求 F05 真实持久白名单、保护水位与新 boot；普通 suspend 不冒充持久恢复。未实现/未证平台转换明确禁用，不阻 M1/M4 普通运行。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

实际设备/回调/映射停止、可信切点与 F05 持久根独立；未知外部效果只对原键查询，设备复位、停止不能宣称应用状态恢复；电源变更按真实影响组。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

LAX 应用可使用原可信检查点而不依赖 Agent 回放框架。切点按真实任务、FD/OFD/IPC、映射、未决 I/O、持久收据和 RuntimeBundle/App 来源代际；不可变运行时与可写数据分别恢复。程序回退不等于数据回退；无逆迁移或已验证恢复点，旧 writer 不写新格式，历史 PASS 不恢复撤销许可。UNKNOWN 保管只查证；不声明全 Linux 进程透明快照或任意信号/设备重放已支持。LA-T07/09/16。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-F 延伸（仍由 F05/F06 真实权威）**：检查点、不可变分支与恢复须按原真实任务/文件/页/设备/IPC及外部效果切点与当前授权，持久历史、保护根和不可变版本不得由 Agent/模型自报覆盖；保留原票据、真实完成及 UNKNOWN。真实回退以当前仍授权配置的新单调事务实施，回滚任务工作区不撤回外部网络或业务效果；缺明确实际停止/持久/逆迁移证明拒绝对应操作。LAX 包/数据回退分开，CDCF reset 不证明磁盘持久。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-05、FP-08、FP-09、FP-15）

#### 快照切面与依赖进度
优先支持有界静止 OS 对象范围（M2-S），普通合法文件事务和原VM无需快照。cut scope列出原真实owner/watermark、已受理集合、仍需交付的下游边及完成/日志/恢复保留；冻结作用域的新工作生产者，但不关已承担完成/交付使用原预留的入口；无关独立scope在其真实供给内继续。对切点内旧义务和新工作区分 admission/close、只允许原键 continuation；若不能静止、日志/保管不足或依赖未闭合，可撤销未承诺切面准备并恢复原前端，已经受理义务不清；等待上界及老状态引用计账。M2-I只在真实因果日志覆盖、生产/消费水位、有限保留与恢复可验证后启用；快照不证明任意进程/外部事务可恢复，不创建应用serializer。F03易失匿名swap不是F06持久切点，掉电承诺必须另具F05真实证明。测脏页、owner/边数、暂停与恢复成本，不能因快照秒级目标跳过原安全。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

在原恢复/切点协调中按真实scope选静止或已证在途捕获；不将普通进程转入专用恢复Runtime。原owner_set、因果、水位与receipt保持；不支持应用级恢复拒绝该scope。休眠/电源转换需真实停止；绝不由状态机标签推断完成。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N05，D1–D3：scope 分 OS_OBJECTS_ONLY（可捕获文件/页对象及 owner/原键闭合，不主张恢复任意运行进程）与 APPLICATION_LOGICAL（已有应用显式提供可版本化状态、来源及恢复契约，设备/外部义务可闭合）。普通 park/唤醒/退出及 F05 文件事务恢复不需应用 serializer。缺 APPLICATION_LOGICAL 契约仅拒对应功能，不关无关普通生产者；已受理须按原门安全退出保管。OS_OBJECTS_ONLY 也验证真实对象静止、引用、持久一致与权；只重建已证对象，不能声称 Agent 工作流恢复，未知副作用只查询原键。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 真实可声明切面、原义务、持久与恢复。**范围排除及退化：** 外部程序缺应用快照能力则拒该功能，不造Runtime serializer/重放引擎。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：恢复合同按实际能力；关联 R71-N05，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 有限真实切面、恢复和原键依赖；非任意进程复制。
- **语义及职责边界：** 语义工作流/回放策略由Runtime；普通休眠无需快照。
- **可归因验收：** 静止/捕获/恢复p99、变化页、持久原件、正确完成；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；回收与快照成本分离；关联 R7-K05；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 将 Agent 可挂起、可分支、可恢复落实为一致性切面和明确的外部效果保管，而非把整个进程任意复制。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| CutTicket | actual_scope; agent_ref?; cut_epoch; participant_set; high_water; deadline; manifest_ref | F06 协调；实际 owner 确认水位 |
| OwnerCut | owner; epoch; admitted_set; terminal_set; pending_refs; durable_ref | 由对应 authority 签发，禁止仅凭观察代替 |
| CheckpointManifest | identity; ABI; roots; object_refs; receipt_refs; hash; provenance | F05 持久发布；F06 选择一致切面 |
| RestoreTicket | source_hash; new_epoch; ownership_map; fence_refs; disposition | 恢复新运行身份；旧义务不可复制 |

<a id="f06-d1"></a>
#### F06-D1 切面准备与收集
**R7-C05：首选有限可静止逻辑切面 M2-S；有在途能力 M2-I 另行按证据开放，非新阶段。** 同一 cut_epoch 固定参与 owner_set、scope、真实 barrier/high_water、deadline、原根和 F12 保留。各 owner 在实际 gate 关闭受影响的新受理/派发/producer/握手，继续完成和恢复；不能用 trace watermark 代替受理水位。不得跨 owner 等待持锁。
M2-S：关闭后等真实静止，包括图就绪/通知锁存、F04 在途交付及订阅引用、受影响可变页/设备 stop、F05 持久收据；每 owner 记录 admitted set ≤ high_water、唯一终局及实际消费/ACK，查全因果依赖；不能静止的 scope 返回 PENDING/拒绝而非伪造快照。
M2-I（仅直接能力和下述协议已证）：建立 CutEdge={cut_epoch,source_owner,source_admission_key,source_seq,target_owner,target_ref,target_consumed_seq,terminal_or_obligation_ref,durable_ref}，各 owner 维护原有单调 admission/完成/交付 sequence；barrier 原子关闭 admission 并固定日志起点，同一 cut 用有界保留日志记录后续完成及 source→target 传递，保留原键及真实保管容量，不能以局部 terminal OR obligation 代替跨 owner 对账。
```text
freeze owner set + prepare cut credits; install actual barriers
collect stable owner roots and cut certificates (admission/completion/delivery high-water)
for each admitted original key:
  if terminal and all consumed edges included: reference actual terminal and receipt
  elif original pending/partially delivered or source terminal not seen by target:
      reference durable/recoverable obligation + unconsumed causal edge + original receipt
  else if missing evidence/conflict: reject cut; retain obligations
verify closed or explicitly logged causal edges; stable root refs and owner generation
F05 durable manifest publish (if power-loss claim); otherwise scoped volatile cut
```
边界一致性：同一个 source terminal 在目标已消费的 snapshot 中不再补放；目标未消费则保留唯一原边及原 idempotent delivery/notify key，恢复只补未消费通知/依赖，不重做专业动作。已交付未 ACK 不重复声称显示 exactly-once，旧输出/partial 与实际交付水位保留；外部效果 UNKNOWN 只对账。若日志满、跨 owner 原子捕获不可证明、切点可变/序号不足则关闭新 cut 或回 M2-S。不得序列化裸地址/FD 数字、不可恢复驱动状态；保存的是声明可恢复的逻辑状态及真实可重建对象。

<a id="f06-d2"></a>
#### F06-D2 快照发布与分支
对 F03 COW 根、F05 workspace 根、F04 continuation、F02 graph revision 取引用并预留双峰值；校验摘要、代际、授权域及 ABI 条件。以 F05 真实 durable receipt 为发布依据，先持久化对象、后提交 manifest，失败释放仅已证安全的临时引用。分支仅克隆允许的纯状态，独立任务预算、授权 epoch、输出根；外部效果收据仍唯一，不因分支复制可重发权。子分支创建前实际 F13 授权，F12 额度到账再可运行。复杂度 O(参与者+变化页/对象+义务)，不得宣称固定秒级。
<a id="f06-d3"></a>
#### F06-D3 恢复、回放与迟到
恢复前核验 manifest 摘要、来源、可信持久性（若声明跨掉电）、防回滚、ABI/boot/time/power/device epoch、授权及原 owner fence。禁止因新 incarnation 而重放原专业效果。按依赖顺序：① F06 从不可变清单解析真实对象/原键；F14 仅协调 F05/F04/实际 owner 查询原件；② 核实 source terminal/target_consumed 边界、旧在途/物理停止、真实保留及当前 F13 权限和 F12 额度；③ 对已消费 edge 不重复通知，对 source 已完成且目标未消费 edge 以原通知 idempotency key 补交付，物理未停或 UNKNOWN 保留原保管、受影响新依赖保持关闭；④ F02 创建新合法 incarnation 并仅开放已证独立/已对账的依赖，其他义务可由底座继续清结；迟到事件绑定旧 attempt。原有外部效果收据仅实际 owner/F05 保管，F14 不接管实际权威。
ReplayManifest 限已记录不可信输入在隔离 replay domain 读取，禁止真实网络外发/设备动作；未记录输入标不确定或停止，不承诺任意 LLM 确定性。掉电前/后真实 F05 durable 区别；运行时静止切面不自动证明掉电恢复。

<a id="f06-d4"></a>
#### F06-D4 电源切换与持久化恢复
F10 申请模式、F01 给能力/F09 给时限，F06 只产出计划，F08 或实际电源 owner执行；必须先保护已受理完成、跨域队列、存储持久化和停止证据。准备期间一旦 deadline 不足，取消可逆过渡，维持保守模式；若执行结果未知，隔离资源等待实际 query/reset/stop，禁止再次盲切。掉电后先验证实际 boot/power epoch 与 durable 根，再恢复新合法工作；旧责任保持独立。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F06-D1 | 切面协调与真实 owner 水位 | M2 | F06.CheckpointPrepare;F06.CutCollect | F02/F03/F04/F05 受理水位/F12 | 一致切面及保管列表 | P-F06-01 | R6-F06-D1-T01；R6-F06-D1-T02 |
| R6-F06-D2 | 持久快照与分支 | M2 | F06.CheckpointCommit | F05 durable、F03 只读根、F12/F13 | 不可变清单和独立分支 | P-F06-01;P-F06-02 | R6-F06-D2-T01；R6-F06-D2-T02 |
| R6-F06-D3 | 恢复和受控回放 | M2/M5 | F06.RestorePlan;F06.ReplayManifest | 原 manifest/实际 fence/F05 收据/F13 | 新身份及 replay 隔离 | P-F06-02;P-F06-03 | R6-F06-D3-T01；R6-F06-D3-T02 |
| R6-F06-D4 | 电源转换恢复协调 | M4/M5 | F06.PowerCheckpointPlan | F10/F01/F08/F09/F12 实际电源 profile | 保守计划和阻断条件 | P-F06-01;P-F06-04 | R6-F06-D4-T01；R6-F06-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F06-D1-T01 | 多 owner 在途与完成交错 | 受理全集有唯一终局或义务 |
| R6-F06-D1-T02 | 缺 barrier 或水位矛盾 | 不得发布可恢复清单 |
| R6-F06-D2-T01 | 分支并发 COW 和提交 | 父子私有修改隔离、外部 receipt 唯一 |
| R6-F06-D2-T02 | 掉电/提交 UNKNOWN/峰值不足 | 不发布伪快照、保留真实义务 |
| R6-F06-D3-T01 | 恢复并重放已记录只读输入 | 新旧 epoch 分离、实际无外发 |
| R6-F06-D3-T02 | 迟到/缺输入/原外部 UNKNOWN | 旧义务保管，不重复执行 |
| R6-F06-D4-T01 | 支持设备的有界切换计划 | 先按真实计划持久/停止确认，再实际 owner 执行 |
| R6-F06-D4-T02 | 挂起超时/掉电/切换 UNKNOWN | 保持安全态；未知设备不重新分配 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F06-01 | cut_participants, inflight_per_cut, barrier_budget | count/ns | 实际 owner 可确认安全点 | 拒新 cut；继续已有义务 | UNBOUND |
| P-F06-02 | snapshot_bytes, branches, retained_roots, peak_reserve | bytes/count | 真实 COW 和介质写入 | 禁止新分支/发布 | UNBOUND |
| P-F06-03 | replay_inputs, recovery_entries, replay_deadline | count/bytes/ns | 实际记录覆盖和隔离 | 缺输入停止；未知保管 | UNBOUND |
| P-F06-04 | power_cut_budget, durable_flush_window, custody_slots | ns/count | 实体电源和介质证据 | 保守模式/停止转换 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F06-D1 | M2 F06-D1-T01-M2-QUIESCENT；M2-opt F06-D1-T01-M2-INFLIGHT；M2 F06-D1-T02-CUT-MISSING-ACK；M2-opt F06-D1-T02-CUT-CAUSAL-GAP；M2-opt F06-D1-T01-CUT-ACK-BOUNDARY |
| R6-F06-D2 | M2 F06-D2-T01-BRANCH-COMMIT；M2 F06-D2-T02-CUT-DURABLE-UNKNOWN |
| R6-F06-D3 | M2 F06-D3-T01-STATIC-RESTORE；M2 F06-D3-T02-UNKNOWN-EFFECT；M2-opt F06-D3-T02-POSTCUT-EVENT；M2-opt F06-D3-T02-CUT-COMMIT-BOUNDARY |
| R6-F06-D4 | M5-opt F06-D4-T01-POWER-CUT；M5-opt F06-D4-T02-POWER-CUT-TIMEOUT |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F06-T01 | 逻辑状态与工作区多域切点、并发写入和容量耗尽；仅完整清单发布，错误版本不能恢复 |
| V04-LLD-F06-T02 | 外部提交前后、持久 ACK 前后模拟故障；原副作用身份连续，未知不被重做 |
| V04-LLD-F06-T03 | 全量及增量工作区恢复对照；测检查点体积、暂停/恢复 p99；隔离重放不得产生真实副作用 |

退出可选恢复时保持既有保护快照和防回滚水位；任何不支持的状态显式保留/重建/拒绝。F06 不为设备停止签发代替证明。

### R7.9 历史直接消费

停新受理不阻保护旧完成；无可靠恢复点不声明成功。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

冻结实际静止切面范围和原耐久/外部效应语义，旧完成与真实失败不由可选快照决定；跨窗未消耗义务仍受 F12 保守供给和故障合同约束。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

实时任务不靠自动快照恢复期限；恢复沿原作业键、时间、债务、物理停止与权限证明；无法证明旧执行已停止时保留责任。快照/恢复为有界受控功能，不是 RT 强制依赖。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`10-F06_-.md:217–222`（SHA-256 `230515757020633550b86b03cdab6b90fde7a4b1088897c076ec3d369ad07e27`）。


### 实时配置的跨册约束

快照前停止新作业的受理，排空活动分支、设备引用与在途映射。不得在恢复后重放旧派发租约或沿用旧时基。重新预触工作集、绑定平台与合同并完成准入后方可释放新作业。

详见[实时需求](../16_Integration.md#rt-4)与[取证计划](../16_Integration.md#rt-matrix)。

## R7.12 现行工程关联

仅实际快照/恢复选中时消费一致切点及原义务；不把 checkpoint 强制加入普通或 RT 调度。

原 RT 用例责任关联：无独立原 RT case owner；仅原实际专业路径按消费事实协作。既有语义锚：不新增强制 RT 实施切片。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
