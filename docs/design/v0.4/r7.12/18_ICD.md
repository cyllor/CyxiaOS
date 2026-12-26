# 18 统一候选逻辑 ICD

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


## 1. 范围和公共类型

interface_catalog.csv 为逐接口输入/输出候选模式、直接调用方、责任、并发与验证索引。新增接口标识用于研发拆分，也可映射原 owner 已有原语；不得直接当作新 syscall、公开 wire 或独立权威。类型名描述逻辑语义：

| 类型 | 逻辑约束 |
|---|---|
| Ref / VersionRef | 类型化受保护对象索引+真实代际 / 对象及不可变修订；空值仅 Optional |
| Key | 稳定命名空间及原操作身份；同键异摘要拒绝 |
| Gen | 有界非负单调序号；溢出拒绝复用，不定义 wire 宽度 |
| Digest | 规范摘要算法和编码待 G1 冻结；不从用户自报映射授权 |
| TimeRef / TimeWindow | 受保护时钟域+时间值（ns）/同域绝对开始结束；跨域需校准依据 |
| Ns / Bytes / Count | 非负整数，单位 ns/B/个，限幅及溢出检查；宽度待 G1 |
| Quantity | resource_class、instance_ref、unit、nonnegative_amount、grant/窗口引用；单位必须一致且独立计账 |
| EvidenceRef | 权威生产者、对象/代际、类别和原始证明索引；本身不代表已验证 |
| StableRef | 经受信快照或排他保证的输入引用、长度、修订、摘要；pin 不代表内容稳定 |
| Fact | 权威源、事实类型、值、单位、时间域、质量、版本；UNKNOWN 不为零 |
| Enum / BoundedList / BoundedSet / BoundedBytes | 枚举集合按接口和章节状态；列表/集合/缓冲均限 Profile，并拒绝长度/算术溢出 |
| Optional | 字段缺失有明确分支，不默认无限或成功 |

所有调用的共同可信上下文：由 F02/F04/F13 从真实调用路径派生 subject_ref、task_ref、binding_ref（若适用）、scope、auth_generation、schema_revision、semantic_revision、request key/digest（变更型）、原绝对 deadline（适用变更）、预算和所需完成槽。EL0 只能提议输入，不能自行设置可信上下文。输出共同含 status、owner_generation、request/observation identity、必要的状态引用；保留业务结果、物理状态和交付状态不同事实。

## 2. 错误/并发/退休

候选逻辑类别 INVALID_INPUT（类型/长度/范围）、DENIED、STALE、CONFLICT、UNSUPPORTED、CAPACITY、DEADLINE、CANCELLED、PENDING、UNKNOWN、INTERNAL；并非冻结错误数值。QUERY 不产生专业受理；权限、代际、长度及快照一致性检查失败无成功数据，统计查询可显式 UNKNOWN。MUTATE 同键同摘要查询或返回原状态；真实门前错误撤销可证未用准备，门后 PENDING/UNKNOWN 保存原键和责任，终态依据专业事实，不根据错误码推断副作用。具体接口的边界及 A01–A15 约束优先。

同一对象唯一专业 owner；满足原 F12/F13 门、有限同步和容量，不跨等待持锁；IRQ 不执行可睡眠工作。查询允许有界读快照；并发写的可见提交及重入限制需真实源码/现有 ABI 对应。回退遵循 00/17：关闭新生产者、处理在途、保留旧义务和配置水位；不双跑新旧路径。未冻结时列 UNBOUND，直接消费者不得启用不完整接口。现有 ABI 19 syscall、Linux ABI、wire/media/reserved 原义不变。

## 3. 机器冻结清单

每行实现前核对实际符号和 transport；冻结字段枚举、长度/整数宽度、可选性、序列化/对齐/endianness、Schema 版本、错误映射、并发门/内存序、最大时空与重试预算、Profile、兼容/回退、正负黄金向量和判定器。无实际源码及平台证据不预填。接口级用例见 interface_cases.csv；跨模块条件见 cross_module_cases.csv，R1 51 组保留。语义修订记录为 R2 逻辑稿标识，不代替正式注册的 semantic_revision，所有测试 NOT_RUN。

## 4. 计算、访问、配置和数据共同类型

| 逻辑类型 | 字段及唯一 owner |
|---|---|
| JobKey / AttemptRef / ResultCommit | F02：logical_job_key,node_generation,attempt_generation,submit_ref?,input_versions,output_version,completion_ref；真实门一次 CAS 提交，败方不更改 |
| AccessLeaseRef | F03：backing/range/version/map_generation/lease_generation,mode,holder,proof_refs；F08 提供真实设备同步/停止；pin 非写排他 |
| ArtifactManifest | F05：source/graph/model digest,artifact digest,provenance,backend/driver/firmware/ISA/version,security_domain；执行另经 F08/F13 |
| PhysicalDomainRef / DomainPolicyProposal | F01 域/唯一 authority；F10 只提议；domain/control/config/thermal epoch、时限、affected_contract_set、目标供给与各项 ACK/effective/UNKNOWN |
| PowerTransitionRef | 实际平台/设备 authority：scope,key,transition_generation,boot/clock/config/device/cpu epochs,phase,stop evidence；F06 计划非实际生效 |
| DataPolicyRef | F13：可信 source/principal/session/scope/purpose/recipient/expiry/revocation，派生默认限制交集；真实出站门另核 |
| ForegroundRef / ModeRequest | 受保护会话凭证及真实配置 authority：scope/expiry/config_generation、desired/committed/effective；F11 接入开关独立 |

interface_catalog.csv 为统一接口清单。R2/R3/R4-ICD 编号只是候选设计标识，按语义修订和调用者绑定，保留历史名称；不增加公开 syscall 或重复 owner。扩展原 Submit、BundlePrepare、GraphAdmit/GraphRevisionPublish、授权和等待门的实际承载；interface_reuse.csv 说明复用关系。F02.ComputeResultCommit / F10.ModeRequest 是候选逻辑映射，不强制新公开 API；实际符号和 transport 未验证，UNBOUND。错误、并发、稳定描述符、实际门、容量、故障、退休、兼容及黄金向量依 §§1–3 与专业分册。全部 NOT_RUN。

## 5. 统一执行协议的 R5 语义收敛

| 逻辑类型 | 语义及 owner |
|---|---|
| StreamAttemptRef / StreamRecord | F02 固定唯一流 attempt（job,attempt,stream_generation,mode,credit）；F04 独立按 seq/immutable chunk/version/digest/acked_through/terminal/final_seq 运输；普通请求不强制经过 F02 commit |
| AccessReservation | F03 按实际冲突粒度持一次性 reservation(expected_map_gen,range,mode,lease_generation,admission_intent,expiry)，F08 真实门绑定 SubmitRef；关闭/在途握手与物理退休独立 |
| ComputeOnly / InformationDomainRef | F13 实际受保护域引用、能力集/源限制/策略水位；受控新访问/输出。CPU/设备及真实出口专业门执行，不能自报域或标签 |
| ControlGroupRef / TransitionIntent | F01 登记相交物理域关系与唯一实际 authority，实际组控制/转换意图带原 key/epoch/成员、每项 ACK/recovery credit；F10 提议、F06 计划不执行 |
| KVGrowth / CacheBuildIntent | Runtime 逻辑 KV，F03/F12 管实际分段增长与源目标峰值；F05 当前 build_generation、immutable artifact/失效水位/staging 及真实提交/retirement |

沿用原 89 个逻辑接口及实际现有 gate，不额外分配接口编号。仅条件化修改旧候选逻辑语义；实际 ABI/错误数值、锁序/内存序、黄金向量及槽上限仍 UNBOUND。所有新增/修订语义必须按新 semantic_revision 单独验证，不继承历史 PASS。F04.SubmitAsync/CompletionPoll/ResultAck 映射普通请求或已授权 stream 运输；F02.ComputeResultCommit 为内部逻辑映射，包含 SELECT_STREAM（只固定 attempt/credit，不发布最终结果）或 TERMINAL_COMMIT（校验已封存输出或 F04 close/final_seq 证据）；两种操作各有唯一线性化边界，不要求公开新 syscall；F03 prepare/retire/F08 Submit 复用一次性 reservation；F06 PowerCheckpointPlan 保持 QUERY（不控制电源）。

## 5.1 R7 逻辑契约补充（原 89 接口映射不变）
| 既有接口族 | R7 具体共享边界/字段（逻辑候选，不冻结机器编码） | 失败语义 |
|---|---|---|
| F02.ComputeResultCommit / F04.SubmitAsync/CompletionPoll/ResultAck / F07.StreamSubmit | compute_mode、stream_gen、fixed_attempt、marker、close_gen/final_seq、retained_output；普通工具不是 compute；SELECT/TERMINAL_COMMIT 与运输各权威 | 未选择拒 stream，BUFFERED 未 commit 不交付，SELECT 后不换 attempt，UNKNOWN 原保管 |
| F04.WaitEnroll / F02.ParkCommit/MakeRunnable / F09.Timer* | sticky owner_completion_gen/seq/ref、wait_gen、enroll publication/recheck 证据、notify_slot、park_token、arm_gen/rearm_open | 必须有共同门/有序握手；缺证关闭优化；终态/通知至多一次 |
| F12.Reserve/BindAdmission/Settle/BundlePrepare/BundleFinalize / F03/F08 既有门 | ResourceItem identity、dimension/units、lease/admission/retirement generation、per-item proof、C_book/C_eff/deficit；实际 P/A/Q/X 分隔 | 无本 item 证据不退；旧证据拒；真实不足关新不抹债 |
| F06.CheckpointPrepare/CutCollect/CheckpointCommit/RestorePlan | cut_epoch、owner_set、admission/completion/delivery watermarks、consumed causal edge、durable/volatile 和原键 proof | 不闭合则拒 cut 或静止模式；旧效果只对账 |
| F03.ResidencyRequest/MapSharedReadOnly / F05.ModelCacheLookup/Publish | 真实 segment delta vector、producer/provenance、immutable backing version、build_gen/publish_token/invalidation_gen | 不明来源 MISS；waiter 不编译；未证写者保管 |
| F11.AdviceSubmit/AttachmentChange / 专业实际门 | attachment/config/authority/rule/scope/mode/choice 当前有效性；原已受理 effect identity | SHADOW 无生效，旧未受理建议拒绝，原实际工作持续 |
| F15.EvidenceEvaluate | proof slot 独立身份，applicability、verified violation 和 missing 独立，门聚合 | 可靠 FAIL 优先；缺证明 NOT_RUN；不自动升格 |
具体字段加入/复用在真实实现映射冻结，不修改现行 ABI/wire/media、syscall 或旧接口 ID。

## 6. R6 工程实现索引

原 89 逻辑接口及编号、输入输出、兼容性、错误类保持 R5 不变。interface_catalog.csv 新增 r6_work_packages、r6_module_anchor、r6_direct_input、r6_case_ids 四列，分别关联各分册 D1–D4、直接冻结输入及新的正常/故障场景。implementation_map.csv 逐工作包绑定接口 ID、场景、需求及参数组；profile_parameters.csv 记录单位、真实冻结依据与缺能力行为。两者均为同一总体契约辅助索引，不是第二 ICD。

实际开发必须先把候选接口映射到原生符号、真实调用上下文/内存序/所有权及既有 ABI；未绑定保持 UNBOUND。多接口工作包是路径族：不同 profile/操作分支分别验证，条件接口仅在实际路径消费；门前拒绝要证明没有真实受理，不要求调用本来就不该进入的 gate。267 接口级候选检查不因 R6 工作包测试通过而自动通过。

## R7.1 KOP-01 的接口最小化审查

本节不新增接口或修改现有 89 个逻辑接口 ID；冻结时将逻辑别名映射到原生真实入口，并登记触发粒度（一次创建/一次实际执行片段/一次新增 extent/一次 I/O/一次终态，而非按语义步骤必调）、调用上下文、现有等价入口、有界成本和回退。模型/算子/工具协议的业务字段只作受保护服务的兼容性或不透明来源绑定，不令普通内核解释语义。Graph、模型制品、快照和建议均按实际功能条件消费，原图提交、F13、F12、F03/F08 实际证明不可省。现有候选接口 STATUS/UNBOUND 保留。详 00 §0.1、16 §8。


## R7.2 既有 ABI 优先、Runtime 独立和可选性筛选

原 89 行逻辑候选的 ID、旧字段及原技术语义全部保留，不能自动成为新增 API/syscall/SDK 清单。interface_catalog.csv 的 r72_scope、r72_binding、r72_activation 字段用于解释现版直接依赖。普通原生/兼容路径使用已经具有正确语义的真实入口，不要求外部 Runtime 准备 AgentCreate/GraphAdmit/PhaseHintUpdate、ModelCacheLookup/Publish 或 KVVersionRef。专用字段仅限本人主动启用的可选特性；例如 F03.ResidencyRequest 已有 kv_version 字段为特定 KV 协作候选，不能强迫通用页 residency/VM 具有模型元数据，若需重用原逻辑候选实现通用接口，应先冻结语义拆分/可选字段兼容性（尚未修改 ABI 字段）。

所有扩展提交给实际 owner 仍强制 F12/F13 守恒及授权、F03/F08 真实缓冲和物理 fence，外部后端不能借 ABI 适配自签可信 proof。既有 Linux/原生应用兼容不以新增应用框架为前置；具体外部 Runtime 兼容性在实际 Profile 按来源分类、实际运行及对应原有门验证，不凭目录可调用推导支持。无必要性/独立净收益证据不得新建专有 Runtime 或接口。

## R7.3 接口收敛与暴露决策（继承，执行形态以R7.4为准）

89 个逻辑 ID 保留，机器 ABI 不变。interface_catalog.csv 的 r73_route、r73_public_policy、r73_inputs_and_trigger、r73_freeze_check 为当前决定。默认 NO_NEW_PUBLIC_API，旧候选字段不是 CPU-BASE 必调名单。证实已有 ABI 无等价入口后才按原 G1/ADR 冻结必要扩展；不由 Runtime 调用者名推出新 SDK。

| 接口族 | 明确适用边界 |
|---|---|
| R2-ICD-011 F03.ResidencyRequest | **KV-ONLY**。kv_version 仍必需，但只用于已有外部引擎显式选中的 KV 协作；普通 mmap/匿名页/fault/迁移/回收走 F03 真实 VM，不调用此接口。不能把 kv_version 变成空但仍强迫普通应用使用。 |
| F03.ResidencyFinalize | 仅真实已受理的专用迁移；外部逻辑发布仅所选功能真正需要时。普通映射/退休不要求 KV。 |
| F05.ModelCacheLookup/Publish | 仅外部已有 builder 自愿制品发布；普通 open/read/mmap 独立，OS 只验真实受保护身份、来源、不可变版本及提交，不编译。 |
| F02.Agent*/Graph*/ComputeResultCommit/PhaseHintUpdate | 显式归因/已登记 OS 作业依赖与提示；普通进程、等待、交付无必调；不理解 application Plan、图算子或 token。 |
| F08.Submit/F03.AIBufferPrepare | 实际设备、UAPI 与访问模型；自报 shape/精度不为硬件证明。 |
| F06.Checkpoint*/CutCollect | 实际 scope 声明、真实能力与 owner 证据；CheckpointPrepare 逻辑候选 scope 必需、AgentRef 可选（原字段留痕），实际机器 ABI 不变；普通文件/执行不依应用 serializer。 |

冻结记录最低字段：逻辑ID、原 owner、真实 symbol/源码提交摘要、ABI/transport、触发粒度、已有等价入口或必要性证据、激活谓词、实际消费者、稳定输入/权/额度/停止、容量与成本、回退、独立原件/判定器。无实际绑定 UNBOUND，仅阻对应扩展启用，不阻已有合法功能。

## R7.4 统一入口与真实操作冻结（当前有效）

89个候选逻辑接口无新机器编码。interface_catalog.csv 的 r74_execution_contract、r74_policy_location、r74_freeze_check 列是统一入口约束；r73_route 仅保留功能适用范围历史，不用作运行分流。所有现有 ABI/owner 门按 r73 的 NO_NEW_PUBLIC_API 及必要性审核；任何调用者不得传 CPU-BASE、CPU-OPT 或 ExecutionPath 作为系统路径选择字段。正常调用直接映射已有 owner；策略是该 owner 的参数，非附加 ABI 调用/必需守护服务。真实不同功能保留不同逻辑接口和错误语义（KV_ONLY、设备能力、恢复 scope、F11真实接入、证据查询等）；不合并成万能 API。
实际映射需提供已有入口/symbol、真实对象/原键归属、受理/终态/退休边界、优化参数/触发条件及代际一致性、局部选取有界成本、实际语义与资源等价、缺能力错误及故障负例。所有尚未绑定字段 UNBOUND。已有 FAST/SLOW/PROTECT/COMPLETE_RECOVER、RT 合同与 ABI 撞号/FD/VM/JIT 回归照旧。

## R7.5 CDCF 继承接口与设备语义映射（F08 主责）

不新增公开接口或 syscall/ABI 编码。89行现有候选为逻辑索引；原 §8.11A CDI 对象及内部源码接口继续保留其原身份，不强行把注册/绑定或 on_event 解释为公开 query 或新系统调用。interface_catalog.csv r75_cdcf_binding/r75_cdcf_ids 为对应职责与验收引用，真实符号及机器字段待冻。当前 F08/原专业 owner 为唯一权威。

| 继承逻辑类型 | 最小字段语义（沿 V0.30.3 F08 §8.11A.4；非冻结编码） |
|---|---|
| DriverManifest v1 / DriverProfile v1 | 上游源码/补丁/实际构建摘要、工具链/ISA/ABI、许可/固件/依赖、真实设备匹配/操作集；真实部署 scope、容量/权限、时限、停止、变更能力 |
| DriverInstance / DeviceBinding v1 | boot epoch、device_id/gen、driver_instance_id/gen、binding_generation、owner_epoch、scope、config_epoch、manifest digest、真实状态和引用；F08 |
| DriverRequest v1 | 原请求主体/代际、cap/gen、device/binding/queue gen、request_id、op、摘要/稳定引用、绝对deadline及原预算引用；真实上下文派生，用户/驱动正文自报非权威 |
| DriverCompletion v1 | 原键、摘要、submit_id、真实结果/UNKNOWN、证明引用、真实长度/错误和实际计量；F08，运输不替专业完成 |
| DmaLease v1 | map id/gen、设备/绑定/queue gen、实际页/pin、IOVA/设备地址范围、方向/段、同步/失效、在途；F03/F08 |
| DriverRecoveryRecord v1 | 原恢复键、旧/新代际、实际影响集、fence/停止/复位、未决及有效配置；F08证明、F14协调 |
| LinuxCompatProfile v1 | 上游 commit/config、允许 API/类型/宏、实际执行上下文、语义/差分测试及缺失项；F08 |

CDI discover/match→真实 F01 能力与 F08.DeviceQuery 只读；probe/bind/start→F08 唯一实际注册/绑定内部入口（symbol UNBOUND，不能套用 query 变更状态）；submit/cancel/query/ack→原 F08.Submit/CancelDrain/QueryCompletion、F04运输及原门；on_event→原硬件完成/IRQ真实事实及 F04/F02通知；quiesce/reset/remove→F08已登记实际门及F03/F12/F13/F09停止/退休、F14恢复协调。F08.ResetProof按实际设备精确语义验证，旧 VirtIO 证明不代其他设备。Linux 应用 UAPI 独立冻结，不由 LKC 源码 API 适配推定支持。具体字段宽度、布局、序列化、内存序、真实语义、容量、黄金向量、差分、权限、回退和实际symbol G1绑定，实际未冻结不新增公开接口。

## R7.6 LAX（原 LAC）继承逻辑对象与现有接口关联

原 LAC §5.2 的逻辑对象继续沿真实 owner；保留原名称、语义、版本和待冻结状态。表中不是新增公开 API、真实结构宽度或可写 wire。不得把 LinuxAppProfile 与 CDCF 的 LinuxCompatProfile 混同。

| 对象 | 原最小语义 / 权威 |
|---|---|
| LinuxAppProfile | ID/修订、ISA/端序/页大小、ABI/UAPI 来源版本、真实特性/失败表、配置摘要、有限资源、允许对象及设备；受保护配置权威 |
| RuntimeBundle | 不可变摘要、loader/libc/库/数据清单、依赖与许可、签名验证、布局及回退；既有安装/配置权威，F02 消费 |
| ApplicationManifest | 来源分类、原包/ELF/依赖摘要、入口、工作流、Profile、原生授权上界；受保护登记 |
| AbiBinding | 真实主体、ISA、ABI 类型/版本、Profile/运行时摘要、映像代际；F02 可信任务注册、F04 读取 |
| CompatOperation | 主体/线程/映像代际、原内部请求键、对象引用、阶段、已完成量、取消/期限、完成资源；F04 续执行及真实专业 owner |
| CompatibilityEvidence | 源码、构建、应用/库、平台、负载、Judge 摘要、证据、状态/原因；F15 |

**接口与符号**：89 项候选仅为 V0.4 Agent/端侧 AI 逻辑索引；原 Linux ELF 装载、fork/exec/clone、Linux syscall、futex/epoll、FD/OFD/VFS、socket 等继承入口不是新91/90号接口，也不能把 AgentCreate、DeviceQuery、WaitEnroll 等假定等价已有 syscall。此次接口目录 r76_lax_ids/r76_lax_binding 为专业关联而非逐调用兼容表；实际既有符号、ABI 号、数据布局/方向/长度、errno、线性化点、共享关系、cap 及预算，黄金向量、内存序、引用退休和真实判定器尚未绑定。按原 F04/G1 冻结，不更改19原生 syscall、wire、reserved、Legacy Verdict 或原 TestRegistry。

设备 UAPI 位于应用适配出口，按真实设备命令和已批准 Profile 入 F08 局部 gate；CDI/LKC 源码契约另见18 R7.5。没有 Linux 模块加载、全量 ioctl 透传、两套设备队列或授权。

## R7.7 统一安全底座的继承逻辑接口及证明映射

保留原 F13 安0.6–0.11、安0.13–0.17 和原专业安全契约。以下是原接口/逻辑对象在89项候选索引中的关联，不是新系统调用、真实 wire 布局或新增权限位。

| 原权威语义对象 | 保留的接口/约束 |
|---|---|
| 真实主体、CapabilityRightsSchema/CapRecord、家族与祖先、对象类型、scope/gen及配置依赖 | F13.CapabilityValidate、DelegateAttenuated、AuthorizeCreation、Revoke 体现逻辑职责；实际专业门消费同一真实身份/祖先水位，不得以裸句柄/目标配置/角色/CPU自授权或在共享校验中永久缓存ALLOW |
| SecurityProfile/RuleProfile、权限配置及实际变更影响集 | F13 原受保护配置/规则与原 F11/F12 等专业依赖；目标规则不批准自身，回退新单调事务；原旧字节/权限位/哈希域/保留位不重释 |
| SecurityAudit、RecoveryProof 与真实关键审计/原完成记录 | F13.AuditProjection 仅授权脱敏读取，原关键写/ACK 与恢复实际权威独立；F14.EventPublish、TraceQuery、RecoveryCoordinate、ObligationQuery 只关联/协调，不制造权限或专业停止证据 |
| 资源、页、设备、任务或持久专业证明 | F12 原 Reserve/BindAdmission/Settle 等账本；F03 实际映射/页权威；F02 任务/运行资格；F04 原稳定输入/运输；F05/F06/F07/F08 持实际独立效果和停止；逐项退休 |
| LAX / CDCF | F04 原 ABI/真实身份与当前 UAPI；F08 真实设备门和 CDI/LKC 源级映射；不得把 ABI/source 适配等同 capability，旧 bit25 不授新设备权限 |

原有机器编码/版式、锁序、输入/输出范围、代际、实际符号、Judge 及兼容迁移冻结依原 G1，不在候选表假写成功。r77_sec_ids/r77_sec_binding 仅关联合适专业职责与原验证，不是每条测试全调用清单。原 F15 安7.4 强制 proof_class 与老127 ID保留；新增 CDCF/LAC 不写入旧 Verdict v4 或 reserved。

## R7.8 历史工程映射、输入稳定性和参数单位
interface_catalog.csv 的 r78_scope_kind 划分：EXISTING_OPERATION_IF_CONSUMED（已有实际操作按需，逻辑别名非必调用）；CONDITIONAL_ACTUAL_FEATURE/CONDITIONAL_EXPLICIT_KV_ONLY（真实能力且实际选择）；OPTIONAL_ATTACHMENT；ENGINEERING_NOT_RUNTIME_DEPENDENCY。r78_activation/actual_entry/direct_inputs/exit 指定条件和实际符号待冻结；旧 stage/r73 等用于追溯，不能生成另一路ABI。所有89逻辑身份不变。
- StableRef 不授权违反原SEC-I03。涉及副作用受理的原要求输入与控制描述按旧ABI可信复制；允许共享的实际负载仅经原明确许可和稳定/权限/访问寿命证明，任何原规则改动须本来ADR/G1批准及原SEC专业/联合proof。未获准例外返回真实不支持或走原复制，同语义而非重复执行。
- F03 普通易失后备以原 backing/map/version/slot/lifetime 为内部候选识别（非公开结构/新ABI），F05持受保护后备范围及实际I/O结果、F08真实物理停止。F12每个 item/实例和真实scope/window/unit，C_eff有效总供给；headroom是另派生量，原资源守恒和独立收尾合同不变。实际完成依赖图与保留向量是工程冻结材料，不是中央运行服务。
- profile_parameters.csv r78_field_contract 为组内字段级候选单位及UNBOUND标识；涉及typed向量、速率、bitset/时间窗需逐实际物理实例/作用域/位宽/枚举/单位及错误规则冻结，不能把未绑定或组级复合单位当可部署常量。
- F15度量命名与实际测点为F15 R7.8规范，F14只投影真实事实。弱同步/不可靠时钟不能证明时序。不更改原正式Proof/Legacy Verdict、保留位、LAX/CDCF机器契约或原测试语义。

### R7.9 历史生效：工程闭环与不可削弱约束

R7.8 以及以前的索引字段只供历史追溯，不是平行实施路径。R7.9 当时消费现有 F01–F15 的 r79_* 选择、原实际规范及冻结直接证据。115 个切片键为 60 WP 内文档键，非新工作包/系统调用/运行时；原 KOP-01、U-NATIVE、LAX、CDCF、安全六专项、原实时与恢复权威不变。实际 owner 的符号、平台、独立 Judge、正式注册表与参数尚未绑定；未知阻断对应直接消费，不推导全局阻塞、NA 或 PASS。旧证据可靠 FAIL 优先，正式 proof 与阶段门按原合同独立消费。
输入与授权次序：1 原受保护入口验证长度、地址范围、合法读访问和有限可信缓冲；2 依原 SEC-I03 强制复制并稳定控制输入；3 校验副本中字段、引用身份和界限；4 原专业 owner 真实授权、保留与承诺；5 生效点重验当前代际、授权和对象，失败沿原拒绝/清理。共享数据仅限原规则允许范围，经实际授权和引用寿命证明。逻辑接口仅索引语义；实际已有等价入口可绑定，不能虚构 syscall。所选场景中原 required 真实语义必须证实。

### R7.10 历史逻辑接口消费（原语义继续继承）
89 个逻辑接口及原 ID 不变。interface_catalog.csv r710_selection_contract 区分已选 case 必需语义和真实可选消费；implementation_map.csv r710_effective_slices 规定依赖先后，case true 不等于实现已绑定。负向 F08.DeviceQuery 仍需真实能力查询同义入口，拒绝设备提交不得生成新 ABI；F01 ISA 使用原可用资格，非新 fallback selector。F12 下界/窗/承诺记录及 F03 backing/slot/map 只是原 owner 内部合同，字段 wire/实际符号 UNBOUND。强制安全检查、复制、授权与实际完成保持原合同。16 §17 和 r710_schema.json 是 R7.10 历史入口；R7.12 以 §19 按域选择。


## R7.11 候选接口消费规则

以下原 RT §13 候选身份及 RT-ADR01–10 是既有专业设计的恢复，不另分配 syscall、ABI、队列、接口编号。按真实现有 owner 与接口目录绑定；实际签名、符号和 Registry 未确认则 UNBOUND。接口不因 RT 专属候选而成为 GENERAL 或不使用该功能者的直接依赖。失败/UNKNOWN 保留实际资源与权限收尾责任，具体条款如下。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`19-02_-.md:370–392`（SHA-256 `77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489`）。

<a id="rt-13"></a>

### RT §13 候选接口与失败语义


| 候选语义接口 | 协调/状态所有者 | 原生权威与线性化责任 | 失败语义 |
|---|---|---|---|
| `rt_contract_prepare` | F02合同协调 | F13核验授权，F12唯一创建资源准备/预留；F02引用凭据不自行发额 | 配置缺失/容量不足拒绝；无副作用准备可回收 |
| `rt_memory_prepare` | F03 | 真实页、映射、预触和引用证明 | 不把VA预留当物理准备；失败按原页责任清理 |
| `rt_path_validate` | F12，专业所有者出证 | 入口、锁链、最大工作量和费用归属 | 未登记或无法界定路径不进入严格闭包 |
| `rt_channel_bind` | F04 | 固定容量、稳定输入、消息/回执规则 | 满队列受理前拒绝，不覆盖义务 |
| `rt_device_admit` | F08 | 设备界、DMA与完成credit及服务供给 | 无设备完成界只能声明软件阶段能力 |
| `rt_activate` | F02激活协调及唯一派发 | 同时消费稳态、过渡、共享域及持续容量证明；F12提交唯一grant并出受保护凭据，F02重验生效边界后发布owner/ACTIVE | 不具备共同边界或代际不匹配时延后/拒绝；部分未知保留原键/凭据/准备状态 |
| `rt_job_release` | F02作业状态 | F09只提供可信时间事件；F02推进作业序号；F12按完整JobKey幂等发放唯一预算 | 旧序号、重复释放不发额；期限不刷新 |
| `rt_job_complete` | F02作业结束事实 | 用绑定的CPU完成线性化点及时间/代际独立裁决；F12按真实片段结算，F08/F03保留工作流/设备/页义务 | 完成事件未绑定不得激活；不以通知处理时刻冒充实际完成；未知结算不当作零 |
| `rt_quiesce/reconcile` | F14协调 | 停新工作；各所有者出停止、完成、回收证据 | 超时保持未决，不制造停止 |
| `rt_query/trace` | 专业所有者产事实，F13授权 | 读取当前合同、预算、期限、违约和证据身份 | 有界快照；观测不授权或自报PASS |
| `rt_dag_prepare/admit` | F02图合同协调 | F13校验；F03准备；F12联合预留；消费图、供给、共享域与过渡证明 | 图/容量/分析缺失不进入严格ACTIVE；不能从线程数自动选模型 |
| `rt_branch_lease/settle` | F12 | 在唯一父grant中原子划分并结算正常子租约，未知部分保留 | 禁止每worker复制Q、重复结算及未停先回收 |
| `rt_dag_close/complete` | F02图状态，专业所有者出证 | 关闭生产和入核门、代际栅栏、票据/worker全体确认；全图结果发布后才形成成功终点 | 局部完成/部分ACK不提升全图；未知上下文与外部义务继续保管 |

现有原生 ABI 入口和兼容边界保持。以上逻辑接口如何映射到实际调用/对象协议，属于实施切片需要冻结的内容；本方案不占用旧 reserved 字段。


> 原 V0.30.3 条款：`19-02_-.md:393–418`（SHA-256 `77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489`）。

<a id="rt-18"></a>

### RT §18 设计文档同步映射


| 分册 | 增补内容 |
|---|---|
| SAD-00 | RT配置、统一权威、任务/服务供给、严格声明范围 |
| F01 | 真实计量、抢占、IRQ/IPI、缓存/TLB、固件及平台停顿边界 |
| F02 | 执行模型、串行/DAG合同、固定优先级、依赖就绪/抢占、放置、票据及分支生命周期 |
| F03 | 工作集准备、预触、COW限制、映射稳定和故障回收 |
| F04 | 有界RT入口、稳定异步通道、Linux接口失败语义 |
| F05 | RT不依赖通用同步持久事务；异步写入及收尾义务 |
| F06 | 快照/恢复对RT页和映射的排空、再准入 |
| F07 | 网络事件/负载边界与端到端能力限制 |
| F08 | IRQ/worker供给、设备Profile、DMA及晚完成处理 |
| F09 | 释放/截止、三种时间、时基和到期事件界 |
| F10 | 频率、功耗、热和休眠状态允许集合及变更失效 |
| F11 | AI建议旁路、合同变更准入、冷OFF运行 |
| F12 | RtJobGrant/派发适配、父级供给、DAG子租约与联合准入、短门与干扰账、独立恢复 |
| F13 | 当前RT授权、身份代际、审计与查询 |
| F14 | 超期/超额/缺页/计时异常、可靠停止和UNKNOWN保管 |
| F15 | 独立需求/测试追踪、分层证据与启用判据 |

本次在代码目录内刷新独立设计增补包，以上是主包分册后续规范集成的精确目标。原V0.30.3主包与R1.1历史对象保持原字节；本文不改变旧机器协议或运行门状态。


> 原 V0.30.3 条款：`19-02_-.md:419–554`（SHA-256 `77e0e9757996122ee29b5fc8d6844c1dfb4b26203ca951d1fd44d9433e36a489`）。

<a id="rt-adr"></a>

### 实时架构决定 RT-ADR01–10


> 文档 ID：CYX-RT-ADR-R1；日期：2026-12-12（Asia/Shanghai）
> 内容修订 R1.2；保留原八项决定身份与适用语义，新增 RT-ADR09/10，共十项。
> 状态：全部 **Proposed**。这是可评审设计建议，不是新增能力已批准或运行通过的记录。
> 原实现分析基线：`b45cf85c8d79dab7247d9f9ac6194d29b5344e22`；文档读取父提交：`ea23e84021a18737b76373f2b07a4e683d9dab58`。
> 主文档：[实时能力设计 R1.2](00_Contract.md#rt-1)。

#### RT-ADR01：基础串行配置选择固定优先级、受理时放置

问题：当前预算与时间机制需要形成真实、可分析的任务期限保障，同时遵守统一 CPU 架构。

| 候选 | 收益 | 代价与边界 | 推荐处置 |
|---|---|---|---|
| 保持普通派发策略，只增加观测 | 接入小，便于软实时测量 | 不形成独立期限保障 | 用于基线与RT_SOFT观测 |
| 统一调度器内固定优先级、作业内固定CPU | 易于明确任务/服务、阻塞和供给关系 | 要限制自挂起、迁移及事件包络 | 首版推荐 |
| EDF/CBS | 可按deadline动态选择并提供预算隔离 | 重补、动态期限、准入及共享依赖需额外设计 | 后续独立扩展 |

决定：不新增第二个最终派发者。基础 `SERIAL_V1` 作业最大并行度1，在任一合格CPU上受理，一次作业内不迁核；这是该Profile的适用边界，不是系统核数、普通应用线程数或所有未来实时合同的限制。CPU不获得永久控制/业务角色。普通任务已有保障及必要服务一并准入。迁移还须满足全部时间影响集合的共同静止边界；被迁移任务自己完成并不足以授权生效。单作业多核扩展按RT-ADR09/10独立准入。

验证：RT-T07/08/15/17/29/34。扩大到任意迁移或全局多核调度时重新评估本决定。

#### RT-ADR02：作业预算与连续派发租约分层，F12单独持有额度权威

问题：现有Turn的deadline由预留墙钟起点加预留长度构成，不能直接作为跨抢占作业的CPU预算。

候选比较：直接重解释旧Turn会改变旧late/关闭准入语义；另建兼容层账本违反唯一权威；在F12中显式增加作业grant及派发适配可保留旧契约并扩展。

决定：F02持有作业状态及唯一派发权，F09只产可信时间事件；F12独占grant创建、预留、结算与撤销。F02以F12受保护提交凭据发布ACTIVE，不能另发额度。作业绝对deadline、剩余CPU及单次dispatch lease分别表达，抢占后不补回已耗额度。

版本化接口不足时显式扩展；禁止伪造结束时间、修改旧reserved或用新request key逃避未决状态。

验证：RT-T03/09/10/11/13/14。计量失效需暂停受影响ACTIVE合同的新工作，不限于禁止新合同。

#### RT-ADR03：严格配置采用限定模型和明确分析器前置条件

问题：利用率足够不保证短截止期或特定CPU亲和下可行；到达突发和父级供给空窗容易漏算。

决定：基础SERIAL配置D<=T，单未终结作业，事件burst=1，已受理名义事件间隔至少T。分析使用Q加停止额外消费界，纳入J、B、IRQ及系统开销。基础公式只适用于无第二父级运行期节流的直接CPU供给。并行DAG采用与节点放置、前驱就绪窗口和实际逐核供给匹配的独立充分分析，不能直接套用该式、C/p或总利用率。

有burst>1、周期父服务器、Guest供给空窗、未建模自挂起或不满足假设的延迟抢占时，必须使用已验证的扩展到达/供给分析器；缺失即拒绝严格准入。R=Q是预算选择，不能单独证明供给到达时间。

新增/退出复用/参数和服务替换/迁移须分别通过目标稳态与过渡期准入。首版只支持完整时间影响集合的共同静止边界，核对在途及延迟就绪作业、旧释放和服务/供给相位、新首释放及残留义务。不能暂停已承诺释放、删除旧等待或重置deadline来制造边界；不能满足时延后/拒绝。通用carry-in分析器是后续独立扩展，单窗口需求检查不是完整充分判据。

验证：RT-T04/05/15/16/17/38/41/42。RT-T41必须拒绝旧新稳态均通过而t=4过渡需求7大于供给4的配置；不得用校准后的宽阈值回填旧PASS。

#### RT-ADR04：首版稳定工作集及有界异步依赖

问题：普通动态内存、COW、共享服务和设备等待会引入无法由CPU额度单独限制的时间。

决定：F03在激活前完成真实工作集准备；RT作业内不依赖普通缺页、动态装载、JIT或通用同步服务。通信采用预分配有限通道及稳定快照，区分采样覆盖、执行命令和回执保管。DAG worker的共享工作集冻结输入、输出唯一写入者、写集合与依赖边的发布/获取规则；无依赖边的同时执行节点必须证明写访问不冲突，图无环不能代替数据竞争证明。

确需共享短门时仅开放同CPU、非嵌套、不睡眠的有界天花板候选，所有访问者和成本已登记；持门前必须有完整退出预算。通用PI、跨CPU锁和跨服务预算继承留待独立契约。

验证：RT-T19/20/21/22/23/25/26。出现未预见缺页或等待时报告合同违约，不静默退回普通路径后继续声明严格保证。

#### RT-ADR05：必要完成与恢复采用已准入的有限轮询服务

问题：纯RT优先可能饿死完成和恢复；无限高优先级恢复也会破坏业务期限。

候选比较：仅保留资源额度不足以证明何时可运行；无限急迫处理没有干扰界；有限周期轮询服务可同时表达供给和最大干扰。

决定：恢复和完成服务独立预留时间、内存、队列及credit，以其Q/T/D、优先级、故障包络和服务队列参与分析。错过轮询的整周期等待计入端到端界；本周期放弃的额度不任意复活。普通任务不得借用保护/恢复储备。

逻辑完成后留下的收据、物理引用、结算及UNKNOWN继续独立计量。每类保管资源须证明整个承诺时域的最大占用不超过实际预留；CPU服务供给不能代替外部ACK/物理停止的退休保证。没有持续积压上界时，只能承诺已预留全量容量的有限作业数/时域或容量受限服务，不默认无限周期成功。UNKNOWN水位须覆盖所有已受理与可靠停新前新增义务，不能按TTL或改代际释放。

验证：RT-T12/17/18/27/40/43/44。故障包络超出时明确撤销相应保证；若包络内便必然耗尽，应在准入前收缩承诺，不能把后续安全拒绝算成持续期限满足。

#### RT-ADR06：设备完成及混合负载按真实边界取证

问题：软件提交不代表实际设备动作完成；CPU预算和地址空间分离也不能消除缓存/TLB/内存/DMA干扰。

决定：输入、就绪、CPU完成、软件提交及设备完成分开计时。设备无可验证完成界时，仅声明已证明的软件阶段。超时不假定DMA停止，UNKNOWN保留原键；过期命令防晚执行必须依赖设备实际支持的语义。

RtTaskContract/RTA固定描述CPU作业，完成终点绑定事件/线性化点/可信时域代际；E2E工作流另绑合同、物理终点及unfinished计数。首版CPU作业与每条周期工作流分别最多一个未终结实例；CPU完成不终结工作流或退休义务。可信完成时刻<=deadline含等号；时间误差区间跨deadline则UNKNOWN。通知/回调顺序不改完成事实，无可信设备发生时间不倒填按期完成。即使Q有余额，deadline仍独立执行防护；防护触发与已证MISS分开。

Chromium/JIT/AI共存由Profile登记允许工作流与干扰包络。准入影响集合跨CPU覆盖共享域；已有冻结、可执行且预留的包络可证明不受影响，否则重验相关域合同。F12同一事务重验任务集/共享包络代际和共享余量，避免两个CPU分别消费同一份预留。不能遗漏JIT ACK、抑制必要撤权或提前回收以换取低延迟；不能界定干扰时收缩严格支持范围。

验证：RT-T24/27/28/30/32/33/40/45/46/47/48/49。

#### RT-ADR07：先原生闭环，再逐项映射Linux实时接口

问题：普通Linux应用兼容不自动兑现FIFO/RR/DEADLINE、驻留及PI锁语义。

决定：先实现同一原生RT合同，再按实际能力映射接口；调度策略、读取结果、权限、节流、yield、驻留、锁提升与owner死亡逐项验证。未实现或本Profile不能兑现时返回真实错误；不使用返回0的桩声明兼容。

验证：RT-T02/35；其他ISA或新运行时独立绑定，不继承首个平台通过结论。DAG合同与有界原型只依赖实际使用的原生机制，不以全部Linux接口或浏览器工作流完成为前置。

#### RT-ADR08：支持声明绑定平台、构建、合同及证据类别

问题：配置阈值、QEMU观察值、长期零超期和分析上界具有不同证据范围。

决定：MODEL/HOST、QEMU-NATIVE、HARDWARE-TIMING与ANALYTIC-BOUND分开记录。QEMU继续支持开发/集成功能验收；实体硬实时期限声明额外消费对应平台的分析与时间证据。未来阶段证据作为阶段出口，不循环阻断产生证据所需的有界原型。

每个证据义务独立绑定case、类别、产证阶段、消费门及构建/Profile/平台身份。CSV为索引和派生快照，权威结果在独立证据记录；不准将整行PASS复制到未运行的类别。RT-P1语义通过不等待无关未来硬件证明，也不使RT-P3自动通过。抽象反例核算、文档结构核验和产品实现用例分别记账，不能互相代替。

严格资格因时基/计量/供给假设失效而撤销时，停止受影响ACTIVE合同的新释放、派发和副作用；独立可信恢复仍保留。资格撤销不等于物理停止。

验证：RT-T13/18/30/36/37/38/39/40/50/66。并行阶段RT-PAR0–3另列产证与消费点，SERIAL或另一图的PASS不继承；更改代码、固件、图/映射、供给、工作负载、时钟或Profile后按影响复验。

#### RT-ADR09：基础串行与单作业多核并行分别绑定执行模型

问题：把“单作业并行度1”写成全系统限制，会阻止需要内部并行的负载；直接改成核数又会使原串行响应式失去适用前提。

候选比较：保留SERIAL基础配置能较早验证计时、抢占和预算闭环；固定映射静态DAG能表达内部并行但需要节点释放和逐核供给分析；全局动态派发/任意work stealing需要更广泛的迁移、干扰与停止证明。

决定：保留GENERAL/RT_SOFT/RT_STRICT保障模式，与SERIAL_V1/PARALLEL_DAG_V1执行模型正交；名称仍是文档候选。SERIAL的并行度1只限制该模型中的一个作业。PARALLEL_DAG首个候选为不可变、有限、预登记的静态图，节点是非自挂起CPU计算，固定节点到CPU映射，以前驱事实获得就绪资格，worker不占核等待。最大并行度M须绑定为有限且>=2，首个扩展仍独立限制max_unfinished_jobs=1。

图、代码、W/L、节点消费包络、发布/汇合成本、优先级、逐核供给与相位、共享干扰及分析器假设共同冻结。原§7.2只用于其SERIAL范围；理想同速连续供给下的必要预筛不成为固定映射共享供给的充分判定。图无环、总CPU利用率足够或C/p小于deadline均不足以授予严格保证。

若实际关键负载需要内部并行，RT-PAR0合同/模型可与通用机制共同推进，RT-PAR1在直接切片依赖具备后启动，不必等待全部Linux、浏览器、其他ISA或实体计时完成。运行事实只在对应RT-PAR阶段产生和消费。

代价与回退：更严格的图与数据契约、预准备资源和独立分析增加实现成本；分析或平台假设不足时关闭该并行严格激活，保留已授权的有界原型范围。不能未经应用语义及期限重验把已受理并行作业降成串行、改名或刷新deadline。

验证：RT-T51–55/61–66。固定映射及供给相位反例需被匹配判定器拒绝；普通应用多线程与不同实时任务之间的并行保持原能力边界。

#### RT-ADR10：并行子租约守恒及全体分支终结

问题：多核同时执行会同时消费父预算；只观察运行mask或任一worker退出会遗漏待入核分支和未结算消费。每次派发尾差累积也可能超过只按最终M个worker估算的停止储备。

决定：F02保持唯一最终派发和父作业协调，每个执行上下文唯一运行owner。F12对JobKey只发一次父Q，子租约以唯一键原子划分正常额度。采用S+U+F=Q：S只含正常预算内已结算消费，U为未结算正常租约的完整上限，F为未分配余额；运行中的未结算实际消费由U覆盖，不另加S重复计。可靠停止/切出和结算后才归还已证明未用份额，未知票据/租约继续保留，不能复制父Q或给替代worker重发。

真实CPU总账另含不重叠的计量尾差与停止消费，始终归原主体。每作业租约/尾差事件数有限，累计储备覆盖所有允许事件；若最终停止已计入某次租约尾差，不再重复计入第二包络。正常预算、总体停止CPU储备及停止墙钟界分别绑定。超过已证明储备时记录真实违约/UNKNOWN并保留责任，不截断实耗维持预算不变量。

停止先关闭后继生产、租约申请、派发与入核握手，经代际栅栏后封存已发布未消费票据、待入核上下文及实际CPU/worker集合。每个票据取得可靠取消/未消费事实，每个可能执行上下文取得对应停止证明，再由专业所有者结算和回收；部分ACK或超时不产生全体停止。图完成须全部必需节点可信完成和结果发布，包含汇合/判定成本；CPU完成、设备工作流完成、收据和物理退休各自证明。

代价与回退：有界子租约、完成记录及握手增加元数据和分析成本。保留UNKNOWN可能降低可用容量，但不得提前复用仍可能运行的上下文、预算或页；恢复使用独立已准入供给，持续容量遵守原R1.1条件。

验证：RT-T53/56–60/63/66；父额度被多核同时申请、租约重复/迟到、停止与入核竞态、部分ACK、结果可见性、尾差事件累计及冷OFF分别取证。

#### 来源

项目来源身份见 source_evidence.json（原引用：`verification/rt/source_evidence.json`）；方法参考及原文链接见主设计§20；执行细节见 [并行合同](modules/F02_Execution_Scheduler.md#par-1)。以上决定均为Proposed，待作为相关实施切片的设计输入评审，尚无新增运行或硬实时验收结果。

## R7.12 现行 ICD 关联

13 个原 RT 候选语义与既有逻辑接口的候选对应关系如下；均 UNBOUND，实际等价性及 owner 操作需冻结，非新增 ABI/系统调用。

|候选语义|既有接口锚|
|---|---|
| `rt_contract_prepare` | R2-ICD-004, R2-ICD-048, R2-ICD-053 |
| `rt_memory_prepare` | R2-ICD-010, R2-ICD-011, R2-ICD-073 |
| `rt_path_validate` | R2-ICD-048, R2-ICD-049, R2-ICD-053 |
| `rt_channel_bind` | R2-ICD-014, R2-ICD-015, R2-ICD-048 |
| `rt_device_admit` | R2-ICD-032, R2-ICD-033, R2-ICD-048 |
| `rt_activate` | R2-ICD-049, R2-ICD-005, R2-ICD-007 |
| `rt_job_release` | R2-ICD-037, R2-ICD-038, R2-ICD-007, R2-ICD-048 |
| `rt_job_complete` | R2-ICD-051, R2-ICD-018, R4-ICD-001 |
| `rt_quiesce/reconcile` | R2-ICD-009, R2-ICD-035, R2-ICD-060, R2-ICD-061 |
| `rt_query/trace` | R2-ICD-057, R2-ICD-058, R2-ICD-059, R2-ICD-061 |
| `rt_dag_prepare/admit` | R2-ICD-006, R2-ICD-069, R2-ICD-070, R2-ICD-053 |
| `rt_branch_lease/settle` | R2-ICD-050, R2-ICD-051 |
| `rt_dag_close/complete` | R2-ICD-009, R4-ICD-001, R2-ICD-060 |

仅实际声明消费的专业语义形成直接依赖；原接口集合不是强制的新调用序列，不能宣称候选完整等价。
