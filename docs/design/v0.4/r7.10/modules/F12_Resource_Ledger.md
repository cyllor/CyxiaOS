## F12 多维资源合同、分片账本与压力准入

**R7.10 唯一实施入口（2026-12-25）**：本册与 16 §17、17/18 R7.10 共用 r710_* 机器索引及原专业规范。r78_*、r79_* 为历史追溯；早期章节保留原合同及修订过程，若索引/阶段/观测口径有歧义，以 R7.10 明确条款为准。实际平台、符号、参数、Registry、Judge UNBOUND；运行 NOT_RUN。


**上游** R1 §§3、12；V0.30.3 F12 §3.6、§7.5–7.7、RT 额度守恒；AO-10、全部性能模块。  
**依赖** F01 容量事实、专业 owner 的真实消耗与退休证据、F13 授权。M0/M1 必需最小合同。

### 内部模块

| 子模块 | 责任与数据 |
|---|---|
| 资源类型及容量目录 | 真实容量范围、单位、共享/专用属性、保留来源 |
| 主体层次与子租约 | ResourceDomain、父合同、期限、层次深度/扇出 |
| 物理分片账本 | 分片未用、预留、活跃、待证占用、托管和 owner 代际 |
| CPU 时间与并行许可 | 预算窗口、补充相位、剩余额度、实际区间和停止余量 |
| 准入/受理绑定 | 真实 grant/slot、专业 admission identity、完成/审计预留 |
| 消费与结算 | CPU/内存/设备等分维度；外部费用可信收据 |
| 压力控制与恢复容量 | 高低水位、独立保护/完成/恢复供给、保管记录 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F12.Reserve | 主体、资源类别及数量、原键、祖先合同 → 唯一准备额度 | 原物理容量与主体配额共同满足 |
| F12.BindAdmission | grant、真实对象及 admission identity → 承诺/原状态 | 与专业对象生效门关联；未提交准备不对外可消费 |
| F12.Delegate | 父账户、子合同与期限 → 子额度 | 父先扣减，不建立额外物理容量 |
| F12.Settle | 原身份、真实消耗/停止证据 → 结算状态 | 多路径不得重复记同一物理量 |
| F12.PressureView | 授权资源域与窗口 → 资源数据及统计质量 | 统计非权威账本；缺失不计 0 |

### 守恒规则

沿用 F12 §7.5 的同质资源公式，以实际权威资源类别 r 为索引：

**C_r = R_r + F_root,r + Σ_i(F_i,r + P_i,r + A_i,r + Q_i,r) + X_r。**

R 为独立保留；F_root/F_i 是可用未授/已分片未消费量，P 是准备预留，A 是实际占用，Q 是待证占用/隔离，X 是受保护托管。以上状态互斥且非负。已证停的物理资源可以依正确水位释放，仍需保留的业务 UNKNOWN 收据不得一起删除。配额及分片移交使用真实所有者和范围，转出前停止双消费，托管未知不能返还空闲。祖先额度是另一约束，跨层归因不重复加总共享资源。

CPU 正常预算窗口沿用 S+U+F=Q。S 为可靠结算的正常 CPU 消费，U 为所有未结算子租约完整上限之和（包括其尚未结算的已执行消费），F 为未分配余额。新子租约原子 F→U，可靠计量与切出后一次性将实际正常消费计入 S、撤销相应完整 U 并将已证明未用部分归回 F。实际并行区间求和。计量尾差、停止区间及债务另计并绑定原执行身份，重试、迁核、控制面重接和预算窗口更新不重置旧消费。最大并行许可单独约束，不从 CPU 时间推算无限并行。RT 独立保留与供给/需求分析不被普通 Agent 预算替换。

物理页、VA、描述符、连接、速率、队列、设备时间等各维分别守恒。内存带宽只有平台可测可控且得证时承诺硬界，否则以可核验并发/容量作保守控制。Token、模型次数和外部费用使用服务端或受信计量回执，按独立单位/货币；付费操作须有预先预算和真实费用对账能力。未知外部费用保留原预留，超限关新准入且保留结算。用户自报消费不作为硬限证明。

### 分片与背压

快路径在已有真实局部预扣 grant、稳定对象及授权门内完成，跨片补额转 SLOW 且必须发生在副作用之前。建立局部缓存不能生成第二集合；单次入队同时绑定真实完成 credit 与必要审计记录，容量不足拒绝新请求。高水位触发可选工作削减，低水位恢复，保护/完成/对账依独立储备。子 Agent/图节点、沙箱、收据/未知对象容量全部有限。

回收不能以吞吐为由省略 F13 检查。完成 slot 只在相应责任终结或与真实容量原子托管转交后释放。所有跨分片迁移、恢复和配置收缩保存原键及债务，有界失败时关闭新请求，待证必须可被 F14 查询。

### 跨 owner 实施契约（继承）（A01/A03/A06/A08/A10/A12）

BundlePrepare/Finalize 将所有准备额度同 intent 关联，专业 owner 仍持受理；失败释放可证未用项，UNKNOWN 不归空闲。执行租约维持主体归属；迁移峰值、图节点、流水线容量分别守恒，共享分析归因不重复扣账。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。

| 新增候选语义接口 | 输入及输出 | 实施/验收 |
|---|---|---|
| F12.BundlePrepare | `intent:Ref;resources:BoundedList<Quantity>;deadline:TimeRef` → `bundle:Ref;state:Enum` | R2-ICD-069；原 owner 门；UNBOUND |
| F12.BundleFinalize | `bundle:Ref;admission:Optional<Ref>;decision:Enum;proof:EvidenceRef` → `state:Enum;pending_refs:BoundedList<Ref>` | R2-ICD-070；原 owner 门；UNBOUND |



### 组合容量与多维预算守恒

复用 BundlePrepare、Reserve、BindAdmission、Settle；CPU/设备/映射/唯一实占/暂存/完成与恢复各单位独立，软带宽和测量焦耳不当硬资源重复扣账。

- 统一计算作业与放置（EA02）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 异构缓冲区与共享内存（EA03）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 内存带宽、压力和驻留（EA04）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。

#### 组合预留、尝试托管与共享域预算（R3-B01/B02/B04/B08/B09）

Feasibility 只读估计不发行 grant；只选中候选准备 Bundle，真实受理前重验，失败释可证未用部分，原义务不返还。旧 attempt UNKNOWN 与新 attempt 同时计各自输出 backing、映射/设备队列、staging、在途、完成与恢复；物理 backing 的共享只读实占一次，私有写输出不得共享。每次逻辑发布不等于其他尝试停止，不用结果 CAS 冲销旧账。共享热/功率/带宽实际域只一份容量，局部子额度从总域扣减，不重复消费；缺计量不承诺硬带宽/功率隔离。普通策略只在必要合同供给和保守已证 effective 上限的交集内消费；部分 APPLY/UNKNOWN 保留相应资源义务。所有旧准备、收据、物理退休按原 A03/A06/A08 守恒。

#### 跨尝试、分段增长与硬/软配额（R4-C02/C05/C07/C08/C10）

按实际权威资源维度区分：离散对象/实页/queue/slot/VA 等容量守恒，CPU/实际设备时间依完整租约结算；速率/带宽只有经证的真实控制器才有硬配额，其他用并发/容量保守限制；功率 W 是瞬时/窗口控制约束，能量 J 为测量或已证预算，温度是保护输入不是储备余额，不能混入同质容量 C_r。相交物理域使用同单位的真实约束矩阵 A·x≤b（各行单位一致，未测项保守禁动态；仅候选数学视图，不作真实估计值），共享同一物理供给一次计量，多个逻辑域份额不独立生成容量。控制与转换保管先留必要推进资源，交叠组按有界冲突门处理，无锁跨等待。

每序列新 KV 段、临时区和输出 chunk 在原逻辑 job/attempt 下预留独立子额度，由 F03/F04/F08 实际受理；不能将固定 prompt 估计直接作生成时动态增长授权。旧 UNKNOWN 与新 attempt、迁移源目标、编译新 staging 并存都计峰值，结果发布或流 ACK 不清旧物理义务。一个 attempt 的所有子租约/最大尝试、等待、保管受父合同及真实原键约束。批成本实际记受保护服务账户，per-session 分摊仅分析或经可信独立测量，不能重复扣同一物理量；每个会话硬并发/排队/输出上限仍独立。

Token、逻辑步数和模型调用计数仅在可信不可绕过的服务/计量 gate（例如被批准的受保护 Runtime 计数器与核内实际调用绑定）支持硬语义限制；普通 EL0 自报 token/step 不具有硬保证。无可信计数时以独立 CPU ns、墙钟原 deadline、实际字节、页、队列、受控子任务数、外部 API 费用限制资源，语义计数只可作为遥测。外部付费请求需服务认可的费用上界先绑定原 effect key 及预算，未知费用不返还，真实收据结算；不能确信价格/最坏成本不自动发起付费操作。超限只关新业务，必要完成、取消、回收与查账继续。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

所有来源驱动一套实际资源账本，CPU、物理页、映射/pin、设备/队列/描述符、完成/审计和恢复分别按实际单位；同原 key 一次准入、逐 item 退休；UNKNOWN保留，不重复供给。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

Linux 应用/任务、FDTable、VMA/backing、IPC/附件、等待/订阅、设备及普通/完成/恢复均复用一个真实资源账本；共享物理 backing 只计一次、引用/元数据有真实费源，fork/exec/收尾按实际准备/承诺结算。缺停止和 UNKNOWN 不提前返还；Linux resource limits/视图不形成另一额度，必要完成恢复不被普通限流裁剪。LA-T03/05/06/08/09/10/11/13/18。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**唯一多维账本与安全供给**：使用现有分片真实 owner/资源单位，验证申请、委托、权限、物理容量、共享 backing 去重、reservation/gen、实际 admission 与终态；安全允许不等于额度充足，延迟敏感不授增额。覆盖任务、页/页表、KV、FD/OFD、IPC/等待、连接、DMA/描述符、关键审计和恢复。普通池/线程/网络耗尽要背压或拒绝新工作，独立完成、撤销、故障恢复及 RecoveryProof 保留，不被普通限流、AI 断开或预算切换裁剪。未证停止和 UNKNOWN 继续记账，物理分项已释放不等于原收据消失；不得按核、LAX 前端、CDCF 驱动或其他逻辑视图重复收费/发放。原限额/锁序/持锁上界及分片联合原子性维持。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-03、FP-04、FP-05、FP-06、FP-08、FP-09、FP-12、FP-13、FP-15、FP-16）

#### 总供给定义与关键收尾闭包（在原账本内）
C_eff 是 scope/资源实例/同一窗的**总有效供给**（含已有承诺需要覆盖的量），非净available；headroom_r=min(reachable F_r,max(0,C_eff,r−H_r))，H_r 是现有受保护/准备/实占/待证/保管且互斥的量。仅有净测量时必须从可证同域状态恢复总量或按原静态约束拒新，不能再扣 H 两次。C_book=10,H=8,C_eff=6时 deficit=2、headroom=0，恢复有效总供给10时在真实reachable F至少2的条件下headroom=2，不降低保留。物理量、时间窗CPU ns、速率与功率不得混合求和；每个profile字段给单位、范围、来源、scope/窗、quality、实际值/UNBOUND、直接消费点。现有权威唯一。
为每类实际受理在**原 F12 grant/item**中登记有限完成需求向量，按实际执行链给出最大在途数 N_class、每次最坏后继/通知/审计/持久/停止/隔离 demand_class,r、真实故障包络和独立保留来源。对同一保护资源 r，已承诺未消费 P_close,r、已消费且尚未退休 A_close,r、待证/保管 Q_close,r 及本次增量 D_r 必须满足 P_close,r+A_close,r+Q_close,r+D_r<=R_close,r（R7.9 收尾状态守恒）；D_r按整个可能并发后继的可证明上界算，不把一个slot承诺给两个同时使用方；共享可重用供给仅在证明互斥或依赖顺序时计一次。资源单位各自检查，CPU/设备/网络服务需实际时间窗及供给/上界，不以容量数字证明进展。固定已受理后继要持原allocation，不通过普通allocator；不存在真实来源则缩小候选、拒新。空间与时间包络需与原RT独立保护合同合并约束而不双计。
实际owner登记完成依赖图（元数据规范，非新调度器）；至少列 wait latch、CPU执行/stop、F03 TLB/页、F04通知/交付、F05真实收据/必要写、F07连接关闭、F08 fence、F09 timer、F13关键审计与F14保管。每条依赖给原键/owner、资源类型、最大扇出、已列保留来源与交付/退休事实。静态可判定无环，或循环有经证明的独立破环供给及有界状态推进；禁止锁内等待外部；不支持不启用对应组合，原正常独立操作不受牵连。已受理工作不能因普通新池满失去预留。超过故障包络，关受影响新工作，保留原债进入真实有限保管/隔离，不能保证无限进展；按真实共享影响集范围拒绝，不默认全机。F14只协调，专业owner持事实，F13不得受可选模型/普通记录流阻挡。ACK/停止/权限撤销各自结算，不以逻辑终态假释放。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

所有策略使用同一分片账本和同一实际资源item；预留、真实受理及结算遵守A03与原deadline；换参数不能重签同一预算、重复扣费或提前返未知资源；保留完成/停止/恢复供给。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N02/N06，D1–D3：实际物理资源逐 item、量纲独立核验和 settle（CPU ns、实际 bytes、VA、映射/pin、设备、queue、FD、传输）；普通需求无必需 token/step/价格字段。语义硬限仅有可信原件和真实门才承诺，否则语义 UNKNOWN、实际资源限制仍有效。明确受控付费需可信最大费用、币种、原 effect key 及 grant；无上界拒新，已受理未知费不退，真实 receipt 结算。不新建计费 proxy 或额外账本。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 实际物理资源及受信外部计量、唯一账本。**范围排除及退化：** 不实现Token计数/推理计费Runtime，普通OS资源与可选费用收据分离。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：无语义回执的正常通用路径待验证；关联 R71-N02、R71-N06，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 真实多维供给、局部预留、准入、逐item结算、压力控制。
- **语义及职责边界：** Token/费用仅消费受信计量，不按每Token无条件事务；唯一账本。
- **可归因验收：** reserve/settle延迟、锁/原子操作、metadata、容量/正确完成；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；快路径组合成本需量化；关联 R7-K02、R7-K03、R7-K05、R7-K09；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 将 Agent 运行、工具、推理和恢复统一纳入唯一资源账本；容量、额度与物理存活证据各自守恒，不能用建议或超时释放资源。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| ResourceVector | dimension; scope; units; C/R/F_root/F_i/P_i/A_i/Q_i/X; epoch | 沿用 F12 同质容量公式与 A03，分量按独立单位核算 |
| Grant | grant_id; subject; parent; owner; vector; epoch; deadline; state | 所有派生保留父账约束；唯一实际清结 |
| AdmissionMarker | grant; request; actual_owner; object_gen; operation; fact_ref | 与实际动作唯一绑定，非预留等同受理 |
| BundleTxn | bundle_id; shard_set; reservations; prepare_epoch; outcome | 组合预留/实际动作/最终结算分离 |
| RTWindow | window_id; Q; S; U; F; owner; expiry | 原正常 CPU 预算窗口 S+U+F=Q；RT 独立供给与需求，禁止相互替代 |

<a id="f12-d1"></a>
#### F12-D1 分片、多维向量及预算
**R7-C07：容量和有效供给分轴。** 每同质物理资源 r、实际唯一 shard 保持 C_book,r = R_r + F_root,r + Σ_i(F_i,r + P_i,r + A_i,r + Q_i,r) + X_r；全部量非负互斥。C_book 表示账本仍有效管理的容量/待证移除量，不因物理供应故障凭空修改正在使用项；权威 F01/实际 owner 记录 C_eff,r（当前 scope/实例及时间窗内实际有效**总供给**，含可覆盖已有保护/承诺的部分；不是剩余新额度，附质量及 epoch），和 H_r=R_r+Σ_i(P_i,r+A_i,r+Q_i,r)+X_r（受保护/承诺/待证，不含闲置 F）。deficit=max(0,H_r-C_eff,r) 为**约束指标而非可分配项**，new_headroom=min(F_root+ΣF_i,max(0,C_eff-H_r))，同时受祖先额度、实际资源位置/独立保留约束，不能从未证实 C_eff 发行新额度。
```text
on effective capacity change under actual epoch:
  record quality and C_eff; close affected ordinary admissions before publishing lower capacity
  if unknown or deficit>0: PROTECT; preserve R/P/A/Q/X; drain/reclaim only proved safe
  else: admit only within real reachable F and current C_eff-H
  on actual retired/removed capacity proof:
      reconcile C_book using removed proved-free portions and real owner/shard facts
  on recovered capacity: publish new actual epoch; recompute, no reusing old facts/keys
```
例如 C_book=10,H=8,C_eff=6，短缺 2，普通 headroom=0，而账本各项不被篡改；待真实退休或物理供给恢复才消除 deficit。容量永久减少先释放/隔离可证无责任资源，再真实更改 C_book；不能结算未知实占来“平衡”等式。物理故障可能损害已有保证，真实报告原合同违约；保留完成/stop/recovery，不能声称一定仍满足供给。CPU/设备时间用实际租约，功率/温度/速率仅对应实际约束，不当实页容量；共享控制域以同单位约束矩阵独立校验。按真实 shard 顺序有界同步，避免全局热路径锁。

<a id="f12-d2"></a>
#### F12-D2 授予、绑定与实际清结
**R7-C03：逐维实际结算。** Grant 持唯一 F12 账本及多个 ResourceItem={resource_kind,instance,unit,reservation_id,lease/admission_id,owner,owner_gen,retirement_gen,amount,state,proof_ref}；item_key 唯一且不因业务重试换键。实际受理前 P 准备不可消费，BindAdmission 由专业门绑定当前身份，原位 P→A；关闭新工作或超时不返 A，不能证停转 Q/真实移交 X。F12.Settle 复用现有候选接口，logical item selector/proof 在实际映射冻结，不新造 syscall。原 owner 只能对其实际资源项出证；F12 逐项 CAS/幂等账本而非一次业务终局清整 grant。
| 资源项 | 清结证据 |
|---|---|
| CPU/设备执行时间 | 实际执行区间结束且计量可靠，按用量结算；未结租约上限和停止余量保留 |
| 物理页、映射、pin、device slot | F03/F08 真实 fence、DMA/TLB/alias/引用/slot 停止；按实际独立 item 引用退休 |
| IPC/通知/运输 credit | F04 ACK、真实通知消费或持真实容量原子移交；未证明不返 |
| 外部费用、持久效果收据 | 实际权威费用/效果凭证，F05 持久及去重/退休水位；UNKNOWN 仍保管 |
```text
settle_item(grant_id,item_id,admission_id,owner_gen,retirement_gen,proof):
  require exact identity + actual owner + item_specific_retirement_predicate(proof)
  repeat identical accepted proof -> original result, no second refund
  conflicting/stale -> reject and preserve custody
  atomically settle this item only; retain all other live/unknown items
close_grant iff every mandatory item settled or atomically transferred with actual reserve
```
未受理 P 仅有实际门证明 absence 才撤销。部分失败可逐项收尾，不把逻辑终态、业务 UNKNOWN、通知 ACK 或预算过期作其他资源的物理释放证明。Q/X 互斥，不复制同量；移交实际托管原键、容量和 owner_gen。

<a id="f12-d3"></a>
#### F12-D3 层级 Agent 与实时预算
Delegate 在父 grant 可派生份额内创建缩水子 grant，父/子递归 identity 和预算窗口合法；子任务退出并不等同子 grant 清结。CPU 受理/dispatch、实际工具字节、推理使用或计费由对应 owner计量；预估 token/费用可限制准入但不得算作实际消耗，未确认费用保留不明责任。正常 CPU 窗口 S（可靠结算消费）、U（全部未结算子租约完整上限，包括已执行未结算消费）、F（未分配）遵循 S+U+F=Q。可靠计量与实际切出后一次性撤完整 U，将实际消费计入 S、可证未用量返 F；计量尾差、停止区间与债务另计。RT 独立保留与供给/需求证据，换窗及迁移不重置旧账，后台不得侵占。
<a id="f12-d4"></a>
#### F12-D4 组合准入和压力保管
BundlePrepare 仅创建受保护不可消费 P；原 A03 承诺候选的全部实际资源和 F13 当前授权在专业 AdmissionIntent 真实提交门绑定，一个 marker 才使 READY 可见。不能证明原子可见则不启用组合，退可证小对象。多个独立专业动作的部分受理并非跨设备原子提交。BundleFinalize 逐 item 读取真实 gate：未受理且有 absence proof 撤 P；正常受理 P→A；待证隔离 Q、真实托管移交 X，互斥；实际完成/停止按 D2 分维结算。没有“全组逻辑终态便清整个账”的路径。部分未知关新、保留原 key/各 item/watermark。PressureView 投影 C_book/C_eff/deficit/quality 和实际可用供给；F02/F03/F10 仅据当前可证资格选择回收/退化。普通队列满不能吃掉必要的完成/取消/停止及恢复 credit，持续保管积压遵守原时域上界，满则关闭新受理。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F12-D1 | 多维账本及独立保留 | M0/M1 | F12.Reserve;F12.PressureView | F01 实际 capacity、全部专业 owner | 唯一 shard 和守恒向量 | P-F12-01 | R6-F12-D1-T01；R6-F12-D1-T02 |
| R6-F12-D2 | 实际 admission 与终态结算 | M1/M2 | F12.BindAdmission;F12.Settle;F12.Reserve | 各实际受理/停止与完成原件 | 原 marker 及幂等账本 | P-F12-01;P-F12-02 | R6-F12-D2-T01；R6-F12-D2-T02 |
| R6-F12-D3 | 子额度及实时窗口 | M1/M4 | F12.Delegate;F12.Settle | F02/F09 父窗口及原 RT 合同 | 有界子 grant 和窗口账 | P-F12-03 | R6-F12-D3-T01；R6-F12-D3-T02 |
| R6-F12-D4 | 组合准入与保管 | M0/M1/M2/M4/M5 | F12.BundlePrepare;F12.BundleFinalize;F12.PressureView | 专业 owner 逐项真实 marker/F14 | 组合准备与部分清结 | P-F12-01;P-F12-02;P-F12-04 | R6-F12-D4-T01；R6-F12-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F12-D1-T01 | 多维突发并发及容量变更 | 无超额、保留不被普通工作占用 |
| R6-F12-D1-T02 | 容量降/重复维度/算术溢出 | 拒新项，已有义务不释放 |
| R6-F12-D2-T01 | 受理/终局乱序及重试 | 原 grant 唯一实际清结 |
| R6-F12-D2-T02 | UNKNOWN/旧代际/重复 settle | 不提前释放，不二次结算 |
| R6-F12-D3-T01 | 并发派生及换窗 | 子不超父，S+U+F=Q |
| R6-F12-D3-T02 | 超父/过期/RT 预算冲突 | 拒绝、不刷新额度 |
| R6-F12-D4-T01 | 全部受理与全负载释放 | 每项有真实结果、完成留量可用 |
| R6-F12-D4-T02 | 部分受理/超时/UNKNOWN | 只撤未受理，已受理保管 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F12-01 | dimensions, shards, grants, protected_reserve_vector | count/native units | 真实资源台账/锁与持续负载 | 拒新 grant，必要通路可用 | UNBOUND |
| P-F12-02 | admission_slots, settle_retries, custody_entries | count | 原受理完成高水位与故障 | 禁止复用 UNKNOWN | UNBOUND |
| P-F12-03 | child_depth, child_slots, RT_windows, window_quota | count/native units | 真实 parent/RT 约束 | 拒派生或 RT 准入 | UNBOUND |
| P-F12-04 | bundle_members, prepared_slots, txn_timeout | count/ns | 实际跨 shard 事务与压力 | 撤未受理；保管已受理 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F12-D1 | M0 F12-D1-T01-VECTOR-ADMIT；M1 F12-D1-T02-CAPACITY-SHRINK；M1 F12-D1-T02-CAPACITY-RECOVER |
| R6-F12-D2 | M1 F12-D2-T01-TIME-FIRST；M2 F12-D2-T02-PHYSICAL-ONLY；M1 F12-D2-T02-STALE-SETTLE |
| R6-F12-D3 | M1 F12-D3-T01-CHILD-BUDGET；M1 F12-D3-T02-RT-CONFLICT |
| R6-F12-D4 | M1 F12-D4-T01-BUNDLE-ALL-A；M2 F12-D4-T02-BUNDLE-PARTIAL |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F12-T01 | 父子/共享页/跨片准备及失败；独立判定器逐维守恒、祖先上限、同一物理资源一次计量 |
| V04-LLD-F12-T02 | 普通耗尽、未知提交、撤销/收缩及托管；完成、停止、对账继续，未知不当空闲返还 |
| V04-LLD-F12-T03 | 单账慢路径与局部预扣对照；报 CPU/准入、p99、失败/未知、锁争用和峰值，语义相同 |

回退采用已有单一资源账本的基础入口，必须先隔离旧准入生产者并按原 grant 清结；不得双跑快慢路径或抹去历史消费。

### R7.9 收尾状态守恒与服务窗口（RE78-03/06）

对每个真实资源 r、物理域 d、容量类别和账本分片，R_close 是原 H 内经证明的保护子集，不另增容量。R_close=F_close+P_close+A_close+Q_close，其中 F 未分配、P 已承诺尚未使用、A 已使用且仍未真实退休、Q 待证/保管；互斥、非负且相同单位。P+A+Q+D <= R_close 才可新增 D；复杂后继按实际并发上界、作用域及资源向量逐维判断，祖先与分片共同守恒。D 来自 F，而非额外额度。普通实占和 RT 等其他 H 子集若与 R_close 共享同一物理供给，必须证明互斥或划分，不同时双计。旧 item 的实占/待证/保留在同一账内映射；保护子集内部状态仅是分类，不再减一次 H。

| 事件 | 同一责任下的状态转换 | 真实条件 |
|---|---|---|
| 新承诺 | F→P | 检查完整向量、真实供给与关闭链 |
| 消费 | P→A | 启动对应后继、绑定分片与 owner |
| 正常完成 | A→F | 真实终结/退休、ACK及依赖引用释放 |
| 失败/未知 | A→Q | 保留实际资源与责任，不按超时归还 |
| 未消费取消 | P→F | 证实未生效且无后继；否则转 A/Q |
| 保管清结 | Q→F | 独立真实证明，重复/迟到不二次释放 |
| 供给下降 | 停新承诺、显式 deficit | 不擦除 P/A/Q；按原故障/停机合同处理，恢复后重新准入 |

独立容量只是必要条件。真实时间窗 W（F09 单调时钟与原 RT 合同）中已消耗服务 S、已承诺未消费 U、本次新增 F_new 及可兑现供给的保障下界 C_W^lo 满足 S+U+F_new<=C_W^lo（详见R7.10）；转换不得重置窗口。实际持续服务、最大排队/调度/停止界、跨窗义务来自真实供给与故障包络，不凭 DAG 无环推导活性。不可满足则拒绝未承诺工作，保障已受理义务或真实进入 Q/原恢复；硬件不可用时诚实记录未知。

抽象检查：容量10、P=0、A=8、Q=0、D=4 不可准入（12>10）；D=2 只满足容量界，仍须时间窗等原门。8份 A→Q 不释放容量；真实退休4后才可重新准入。不代表运行/正式模型证明。

### R7.10 保守服务供给与窗口（AR79-03；当前）

R_close=F+P+A+Q；原容量 P+A+Q+D<=R_close 逐资源域/类及祖先成立，R 属 H 内保护子集仅扣一次。与时间可兑现性正交。实际窗口 W=(window_id,clock_ref,clock_generation,start,end,domain,class,ancestor)；S 是已实际消耗的服务量，U 是未消费的已承诺量（包括 A 的未消费剩余与分配到本窗口的未清跨窗债务，各自主键一次计入）；F_new 为新承诺，均按同资源维度、窗口与单位。在每个实际域及祖先必须满足：

S + U + F_new <= C_W^lo = service_supply_guaranteed_lower

service_supply_upper 仅为诊断最大可能供给，不能用于准入。下界来自 F09 实际时间、F01/F08/F10 等实际供给 owner、误差、竞争、故障包络和独立供给证明；质量未知不允许新增承诺，原已受理责任仍须真实清结。8需求、10上界、6保障下界必须拒绝，即便容量尚足。service_active_unconsumed_remaining 是 U 子集，不再额外加；已消耗部分进入 S，不能继续计入 U。跨窗时将每一未消耗责任按同一责任键与真实到期窗口分配一次；旧窗欠供记录真实 deficit，不能抹掉或把旧 S 重置后当释放；新窗 U 计入债务后才准入，未知未来供给不作承诺。窗口收缩/故障停止新承诺、保留 P/A/Q，按原后继保护/真实保管恢复，恢复需重新证明下界。原正常 RT S+U+F=Q 按原独立合同保持；后继保护窗不冒充正常 RT 预算。

参数组 P-F12-04 字段单列上下界、活跃剩余、跨窗债务、窗口身份/时钟/起止及质量；实际数值/单位向量/祖先来源仍 UNBOUND。不得用软件预计最大值保证硬件故障下服务。静态反例不等于活性证明。
