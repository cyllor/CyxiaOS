## F02 Agent 实体、进程管理与统一状态感知调度

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§3–4、17；F02 统一调度、迁移、RT、进程安全；AO-01/02。  
**直接依赖** F01、F04、F09、F12、F13；协作 F03、F14。M1 首要闭环，M4 才消费加速器提示。

### 内部模块与对象

| 子模块 | 职责 | 对象/状态 |
|---|---|---|
| Agent 身份登记 | 身份分配、创建去重、监督关系、退出 | AgentRef、CreationIntent、generation、lifecycle |
| 执行关联 | 关联现有 Task/ThreadGroup、FDTable、地址空间与资源域 | ExecutionBinding；不复制线程上下文 |
| 任务依赖准入 | 接受 Runtime 的有界图摘要与就绪提示，拒绝越界 | GraphRef、node_generation、已受理节点引用 |
| 统一运行队列 | 真实可运行转换、每核队列、迁移、主权交接 | 现有 Task owner，runnable/running |
| 负载分类及放置 | 合同资格、等待时长、局部性、低干扰策略 | WorkHint、Profile、可测队列状态 |
| 并行协调 | 有界 CPU 推理组及安全边界成员变更 | GangRef、成员凭证、同步代际 |
| 停止与监督 | 关闭生产者、父子退出、等待及执行引用收尾 | stop intent、已证明停止集合 |

### 接口族

| 接口 | 语义 | 边界 |
|---|---|---|
| F02.AgentCreate | 创建者原键、模板、预留、授权 → PREPARING 或同键状态/READY | 先占完成及审计；发布前不可运行 |
| F02.AgentBind | AgentRef、任务与合法共享关系 → 受保护关联 | 任务有效归属唯一，解绑保留未终结引用 |
| F02.GraphAdmit | 图版本、节点、界限、预算引用 → 节点准入 | Runtime 负责语义图；环/规模不合法拒绝 |
| F02.MakeRunnable | F04 有效等待通知、TaskRef → 真实运行资格转换 | 去重通知；QUIESCING 不重开普通受理 |
| F02.GangResize | 受验证安全边界、新成员候选和预算 → 新组版本 | 停止旧成员后移交；不支持则固定组 |
| F02.AgentClose | 原 Agent、退出策略及期限 → 关闭新受理、停止进度 | 不是已退休证明 |

### 调度机制

采用原 F02 队列和固定 RT 机制。M1 默认独立原生执行；同 principal、安全域、资源域与权限上界的 M:N 运行时在 A01 验证后可映射至有限执行线程。内核在 Agent 全等待时可令 runnable_count=0，ACTIVE 保持。Agent 的 READY 仅表示首次执行前已提交。创建失败在未发布对象中收尾，作用域内有待证义务则交监督保管；停止旧线程须原 F02 停止证明。

普通负载候选算法两步执行：

1. **硬过滤**。按 online ∩ healthy ∩ admitted ∩ ISA ∩ affinity ∩ partition 过滤，再检查当前额度、并行许可和 RT/恢复保留。空集显式拒绝或有界挂起。
2. **优化选择**。在原 GENERAL 调度约束内按经过核验的工作类型与老化规则分组，计算候选 CPU 的预计 ready-to-run 延迟、迁移成本和数据局部性成本。选择合法、成本最低者；若无可信估计，回到既有调度策略。Runtime 无权提升安全或实时等级。不得跨已冻结优先级/公平规则任意抢占。

DAG 的语义计算放 Runtime，内核仅记录已准入的依赖/节点引用与有限提示。对已封闭 DAG 可用逆拓扑估计剩余关键路径长度 (L(v)=d(v)+max L(successor))，但未知或外部 I/O 估计不得当作实时保证。普通队列保留老化与后台最低进度，超过期限拒绝或按规范取消新工作；RT_STRICT 不动态改图/放置。

Prefill 以有界批处理压缩提交成本，Decode 以数据驻留偏好与并发许可减少带宽争用。弹性 Gang 仅在 Runtime 与平台可证明的同步边界扩缩，增加成员必须先取得 F12 并行许可和 CPU 预算，缩小须证旧成员停止。组成员并行 CPU 实际执行时间求和，迁核不重置额度和该逻辑实例代际。避免无界扫描，在部署容量内限制 graph 节点/边及候选 CPU 扫描。

**热路径目标** 局部队列入队/出队和稳定查找以常数级操作为设计目标，实际锁争用、跨核通知与候选扫描另测。慢路径承接跨域创建和图更新。停止回收独立预留。

### 跨 owner 实施契约（继承）（A01/A02/A03/A07/A08/A13）

以 AgentExecutionBinding 和 park token 建立 M1 主链，F02 唯一运行资格与图节点 owner；同域 M:N 复用前先切出结算，跨域采用独立原生隔离。创建仅在 F12/F13 配套准备、真实门确认后可见。普通阶段提示不改 RT 合同；DRAIN 只含已受理工作。对 4 核全量取证。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。

| 新增候选语义接口 | 输入及输出 | 实施/验收 |
|---|---|---|
| F02.BindingChange | `old_binding:Optional<Ref>;new_agent:Optional<Ref>;settlement_proof:EvidenceRef;grant:Optional<Ref>` → `binding:Optional<Ref>;state:Enum` | R2-ICD-065；原 owner 门；UNBOUND |
| F02.ParkCommit | `park_token:Ref;wait:Ref;expected_task_gen:Gen` → `eligibility:Enum;notification_ack:Optional<Ref>` | R2-ICD-066；原 owner 门；UNBOUND |
| F02.PhaseHintUpdate | `binding:Ref;phase:Enum;observed_at:TimeRef;valid_until:TimeRef` → `hint_version:VersionRef;state:Enum` | R2-ICD-067；原 owner 门；UNBOUND |
| F02.GraphRevisionPublish | `graph:VersionRef;proposed:StableRef;bundle:Ref` → `graph:VersionRef;state:Enum` | R2-ICD-068；原 owner 门；UNBOUND |



### 计算调度、作业完成及交互 QoS

ComputePlacement 仅产生候选，用统一队列调度 CPU Task；异构子作业仍由 F08 真实门受理。更新普通任务低延迟/带宽/热压力策略，不改 RT 合同；真实前台身份，原 A02 等待。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F02.ComputePlacement | 仅产生候选，不受理设备或发 grant；缺可靠成本回原规则，RT 不被改写 | R3-ICD-002 |

#### 统一计算作业与放置（EA02）

ComputeJob 是组合逻辑视图，不是第二套任务权威。F02 持 CPU Task/AgentExecutionBinding 和 CPU 运行资格；F08 持 DeviceSubmission、实际队列和完成/停止；F12 持 grant；F03 持映射；F13 持授权；EL0 管图、算子、Tokenizer、量化和 batching。JobDescriptor {job_key,subject_ref可信生成,agent_binding_ref?,graph_revision,stage_hint,backend_candidates,input/output_refs,deadline,bundle_ref,fallback_policy,digest}。跨设备图拆有限子作业，继承 A03/A08。用户自报 QoS、阶段、设备不能授予权限。

准备→唯一专业门受理→CPU_READY 或 DEVICE_QUEUED→RUNNING/WAITING→业务结果 SUCCESS/ERROR/UNKNOWN；真实提交、物理停止、交付和退休依 A02/A05 分开。CPU 等待使用 WaitParkToken，实际完成触发预留通知，只有无其他可执行工作才 park。取消是意图，不证明设备停止。已承诺 RT、必要恢复和普通任务最低供给不被普通 AI 侵占；交互 deadline 默认软目标。

候选算法：
1. 硬过滤 Runtime-compatible∩HAL-supported∩当前权限∩健康∩容量可行性估计（非预留）∩合同资格，确保实际输入输出路径合法。
2. 保留已有类别优先级，仅同类候选比较 T_d=Q_d+W_d+C_d+S_d（排队、唤醒/计算、数据搬运、同步/发布，ns，各项按设备 Profile 不重复统计）和 E_d（J，须有真实测量，未知不当 0）。
3. Performance 选择最小 T；Balanced 先满足交互 SLO 再在有效 E 中选最低，缺事实回原延迟策略；Battery 在 SLO、质量、平台功耗约束内选最低测量能耗路径。无合法后端限流/拒绝/提示，不默降准确性或权限；已受理作业模式切换不换键。
4. 扫描最多 K、限定时间与尝试次数，迁移最短间隔和收益滞回；无估计退静态合法后端。仅在实际安全边界、资源与停止证明具备时调整 CPU gang 或设备位置；无设备抢占能力就限制批和提交，不凭软件假定抢占。
5. F12 预留 CPU/设备/实占/暂存/队列/完成与停止，F13 实际门核验。纯计算可重建且旧义务有界保管方能按原键关联新 attempt；外部效果 UNKNOWN 不重发。

- 内存带宽、压力和驻留（EA04）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
#### 交互服务等级与运行模式（EA10）

AI Experience View 由各 owner 提供授权摘要给 Cosmic 或 CLI；不创建第二状态权威，不声称当前 Cosmic 已具显示性能证据。Performance/Balanced/Battery 为普通 QoS 配置，不改安全/RT 许可。模式请求经 F10 描述的实际配置 authority，desired/effective 分开，显示真实 backend/降级原因、阶段、TTFT、TPOT、峰值及可测能耗。前台身份由受保护会话/应用管理路径提供，不信自报标签。同步测真实输入到显示、arrival 到首 token、生成间隔、等待唤醒、后台最低正确进度；若桌面尚未可用用受控交互端点做初步证据，不称正式桌面通过。F11 双脑与本地 Runtime 独立，冷 OFF 仍能新建/执行合法本地推理及完成/审计/恢复；AI 建议不发行 grant、权限或直接控制频率。模式改变不刷新历史请求。


#### 计算尝试、逻辑发布与统一放置（R3-B01/B07/B08/B12）

F02 在已受理 GraphRef/独立 Job 内维护 LogicalJobKey → NodeRef → AttemptRef（单调 attempt_generation）→ 专业受理/SubmitRef → F03 OutputVersionRef → F04 completion/receipt。F02 是节点逻辑发布和依赖释放唯一 owner；真实设备完成仍归 F08，Runtime 只提议语义结果，F02 实际门决定合法发布。逻辑受理与终态状态分开：ADMITTED→ATTEMPT_ACTIVE→RESULT_COMMITTED 或 ERROR/CANCELLED；UNKNOWN 是独立知识轴。每一尝试的受理、结果知识、物理停止、交付和退休为多个独立事实，非单一线性状态机。CAS 式一次提交线性化先重验逻辑节点代际、当前权限、输入不可变版本与输出封存/可见证明，再把已完成合法版本写入空提交槽，发布一次依赖通知。取消关闭新结果提交门与新尝试；若提交已先成功，保留原结果，不以取消推翻。败方及迟到旧完成只更新自身提交/资源收据，不修改赢家或再次唤醒依赖；结果 UNKNOWN 不等于物理停止。

只有后述 COMPUTE_ONLY 实际保护闭包证明纯计算、固定输入版本、无外部效果且未锁定 STREAM attempt 时可重算；旧写者未证停时每个 attempt 必须独立 backing、写映射/设备地址、输出版本和峰值预算（包括旧托管），禁止复用同一可写输出，容量不足保持 PENDING/UNKNOWN 或拒绝新尝试。实际副作用原键依 A05，对账不重发。F02.GraphAdmit/GraphRevisionPublish 的实际图门复用；同步结果 commit 及失败路径由本 owner 内部候选 F02.ComputeResultCommit 表达，不新建调度器；若实际原语已能表达，映射该原语。F04 只按已提交版本交付，不单凭设备 IRQ 放行父依赖。

放置分四步：①有界只读 feasibility（不发行 grant）判断能力/权限/健康/拓扑/运行合同及近似可用容量；②同类成本与稳定 tie-break（固定后端 ID/局部性；策略冻结）排序，未知成本回保守合法后端；③只为选中路径调用 F12.BundlePrepare，其他候选零预留，失败释放可证未使用部分后按同键有界改选；④真实专业门重验代际、权限、实际 capacity 及停止预留并 BindAdmission/Finalize，不把快照当凭证。并发资源变化导致失败不刷新原截止/票据。非抢占设备按真实 Profile 限最大单作业形状/执行占用、批条数、队列深度、提交窗口及普通/显示保障；未知最坏时长不声称硬期限，超上限拒绝或合法 CPU fallback。F02 依 F01 特性与每线程扩展状态选择合法 CPU，迁核/preempt/异常只在正确保存/恢复后交接；不得让 EL1 SIMD 破坏 EL0 状态。

可信前台凭证由实际受保护会话管理和应用管理入口绑定 principal/session_generation、scope、expiry；过期撤销恢复普通 QoS。F10/配置 authority 登记模式；F02 只消费 effective 版本，不信用户标签，不提升 RT 或权限。

| 候选逻辑映射 | 约束 | ICD ID |
|---|---|---|
| F02.ComputeResultCommit | 原图 owner 一次 CAS；授权与输出版本可见后发布依赖；取消竞态和败方保管 | R4-ICD-001 |

#### 逻辑作业结果与流式发布（R4-C01/C03）

区分普通工具 Request（其专业 owner 负责业务结果，F04 直接运输）与 F02 已登记的 ComputeJob/GraphNode，不让一般 F04 等待依赖 F02 ComputeResultCommit。每个计算节点的终态在同一个实际 F02 门线性化：OPEN → TERMINAL_SUCCESS / TERMINAL_ERROR / TERMINAL_CANCELLED；UNKNOWN 是知识轴，不当作成功终态或释放物理资源。节点可以选择 BUFFERED 或 STREAM，模式在受理前固定。BUFFERED 沿用独立 attempt 及唯一最终提交；F02 必须消费 F03 封存后持有的不可变 output reference，并把该引用、有效权限水位、结果提交槽及依赖通知义务在 A03 实际门绑定，无法证明先拒绝发布。逻辑终态与 attempt 的专业完成、物理停止、交付 ACK 仍互相独立。

STREAM 首版：F02 在 OPEN 节点同一门中登记且只登记一个 StreamAttemptRef，与原 job_key、attempt_generation、stream_generation、有限 output credit 和 F04 端点绑定。选定即固定（即使尚未观测到首 chunk），禁止从另一 attempt 自动重放/拼接输出；禁止败方输出可见，避免无法证明已经交付的前缀。F04 使用此受保护绑定按序发布已封存 chunk，详 F04。F02 终态凭明确完成/失败/取消及 final_seq 提交，SUCCESS 后普通依赖只释放一次；允许部分输出的消费者必须单独声明 PARTIAL 类型及范围，不把部分当成功。取消先赢时在同一 F02 实际门关 stream admission marker（此后新 chunk 不能受理），F04 按原流 gate 关闭新准备/发布并捕获已经绑定 marker 的在途 chunk；已受理但尚未发布的 chunk 按原策略实事求是终止或交付，不在已发布前缀之后伪造成功。close_generation 与 F04 ACK 决定最终 final_seq，取消意图、逻辑终态及最终交付/物理停止分离；F02 不跨等待持锁，也不将 F04 的收尾作为无限阻塞。未证 close 集合时保留 partial/UNKNOWN 和独立义务。用户可显式发起新独立请求，不伪作原请求透明续传。BUFFERED 多尝试默认可选；若无真实纯计算域证明或输出 credit，不启用重算，保留单次执行。

纯计算不是调用者自报布尔值。F13 以实际保护态创建 COMPUTE_ONLY 域：固定不可变输入、私有 scratch、受控输出，禁止外部网络、持久业务写、任意工具和不受控设备命令，禁止在 attempt 生命周期内取得扩大后的权限（确需业务工具时结束纯计算，另以独立 effect key 受理）。任何可能产生未决外部效果的节点不得自动重做；原 A05 对账。旧域若撤销/超时只走关闭和真实停止，释放不能由状态标签代替。

#### 交互尾延迟的有界调度与批协作（R4-C08）

Runtime 持模型图、session ready list、序列长度/批形状与算子；F02/F12 只管理真实 Task/设备候选、时间/容量及并行许可，不在内核按 Token 重建语义队列。一般 GENERAL 的有界调度候选先选同类最老请求/有效 deadline，按 A07 原优先/老化规则，使用软 slack = D_abs - now - T_est（同一时钟域，过期/未知不作硬保证）与数据局部性。运行时可用短 prefill segment 与 decode 批：候选 J 个请求、N 个工作单元、B bytes、T ns 和最老等待 A ns 中任一先达即提交可安全工作；每序列必有输出 credit、KV growth 预留和当前授权，非就绪/背压序列不得进入新批。批内算法、数值精度和执行边界由 Runtime/实际 backend 证明；无可分段能力时不强制抢占，限制单作业上限或回基础路径。F02 只在安全同步点调 gang，F12 以总核时间、每批峰值和最小保障准入；不可暂停 RT/恢复，也不得依自报 token 发硬额度。

选择候选扫描最多 K/scan_ns，收益条件 T_saved > T_switch + T_cache_loss + T_sync + guard（冻结同单位实测估计；不明不迁移）；批最大等待不超过原 deadline 或已登记普通 SLO 窗口。运行时按会话 grant/credit 做公平轮转/老化，保留背景最低正确进度；超限限流、已有等待按原时间。慢消费者停止该 session 新 decode（不阻其他可就绪序列），不得将已经受理的设备写丢弃。M1 优先单请求/固定批与独立执行；重复证据支持后才启用动态批、M:N 或弹性 gang。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

驱动执行、worker、回调、可睡眠续执行复用统一 Task/ThreadGroup 和 F04 等待；CPU0无固定角色；不引入 Linux 调度器、跨等待的EL1栈或无界 worker。驱动退出按 F08 真实停止而非线程终止认定。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

#### LAX 装载、执行和对象图主契约（原 LAC §5.2/§7/§8、WP02）

F02 持 Task/ThreadGroup、RuntimeBinding、进程 FDTable、真实执行资格、上下文及生命周期；F03 持 AddressSpace，F05/F07/F04 分持实际 OFD/backing，F12/F13 唯一预算及权限。LAX 不建立第二进程/CPU scheduler。可信任务注册安装受保护 AbiBinding；F04 消费而非用户自选。普通程序不依赖 AgentRef、Graph/KV 或专有 SDK。

| 装载状态（逻辑描述，非新增机器状态） | 责任与边界 |
|---|---|
| VERIFY | 已批准来源、不可变实际 ELF/loader/libc/库依赖、ISA、ELF 布局与权限、当前原生授权/实际可执行对象 |
| PREPARE | F03 暂存新映像、映射/栈/TLS、有限页及元数据预算；F02 准备 Task/Group、FD 表、运行绑定；F12/F13 权限与额度 |
| COMMIT | 实际权威门复核授权、依赖及代际，新映像/ABI 属性原子发布；完成子进程/exec 净化隔离后才放行不可信 EL0 |
| EXECUTE | 同一 F02 scheduler；原用户态 loader 完成重定位、符号版本、TLS 与 dlopen，不在 EL1 重写；F04 真实 ABI 分派 |
| RETIRE | 关闭新进入与生产者，证明线程/上下文、VM/FD/OFD/IPC/物理访问和在途义务；只退休已终结引用，保留 UNKNOWN 与恢复供给 |

ELF64 ET_EXEC/ET_DYN、PT_LOAD、PT_INTERP、PT_DYNAMIC、PT_TLS 按实际支持及冻结约定；解释器只从已授权不可变 runtime 根视图解析。段布局/范围/权限/入口/对齐和初始栈真实核验；auxv、随机/时钟、HWCAP、真实 vDSO 信号返回及 TLS/FP/SIMD 按真实能力，不虚构缺失特性。W^X 与 RELRO 保留，JIT 沿 F03 专业契约。解释器/库/脚本不自行授权；exec 前失败撤销仅可证未用准备并保留旧映像，提交后按实际义务退休。

fork/clone/vfork/exec/wait、线程退出、信号/作业控制、TLS/robust/futex 按实际共享对象关系和合法调用语义冻结。父子预留、分离或共享净化、当前权复核后才能可运行；exec 先解除共享 FDTable 再处理本表 CLOEXEC，无 exec 的 zygote 独立验证继承；不跨等待持任务锁或 EL1 栈。停止不是任务消失；已受理请求及退出回收持续负责。LA-T03/04/05/06/08/11/13/19。

首切片 AArch64 静态 musl 1.2.6、LA64-STATIC-v1、ET_EXEC，不消费 glibc 动态关卡；L3 独立 LA64-CLI-v1 固定 Debian 13 arm64 实际字节及依赖。动态最小闭环须 main 前真实初始化、main/精确输出、首次线程/join/取消、退出及 VM/FILE/调度真实退休。进入 main 不等于完整工作流通过；旧记录仅绑定原输入。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-P 进程与执行门**：可信启动对象及原生/LAX 映像验证，F12 预留 Task/Group/线程/栈，F13 实际创建权与净化后 inherited cap/FD/VM/IPC 范围。首条不可信指令前完成受保护 ABI/主体、独立上下文及沙箱提交；不同信任域不复用可写地址空间，M:N 仅同已授权域，不强制每逻辑 Agent 独立 PID/PTY。派发、迁核、取消、冻结、退出与撤销在真实 owner/代际上协调，CPU0 不特殊授权；不因读到 pid、Linux root、驱动实例、签名包或 AI 意见扩大授权。关闭新进入，实际停止全部执行/回调（含在途握手）、IPC/映射/设备/文件等各专业引用终结后才退休。退出、异常、超时不意味着 DMA/持久/收据完成。对 LAX fork/exec/clone 与无 exec 的 zygote 按实际对象继承和缩权；CDCF 线程/回调按同一执行权威、无跨等待 EL1 栈。透明优化局部任务索引、栈复用和事件唤醒，受当前权限、容量和真实退出约束。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-03、FP-04、FP-09、FP-11、FP-15）

#### 普通执行优先与具体候选选择
普通 Task/ThreadGroup/ResourceDomain 生命周期为 M1 必需，AID/AgentRef、绑定、Graph与显式计算节点仅在真实需独立监督或归因/已登记OS依赖且既有原语不足时创建。提交必要性记录（旧入口/不足、最小新增状态与寿命、真实消费者、字节/创建/同步增量、可回退和否证）；无记录只普通对象，不强制新SDK。创建/退出/旧引用止停沿原F02/F04/F12/F13；任务和逻辑Agent不强制一一对应。
D2候选先执行原硬资格/合法优先级/老化/已承诺RT及最小服务判定：若达到受保护等待服务门则按原策略服务，优化不得越过它。只对原规则准许互换的同等候选评估 delta_ref_ns 与 delta_candidate_ns（同一待派发工作、相同时间原点的未来成本预测），extra_ns=迁移/缓存回填/同步等新增非负成本（若已含在预测则不再计）；gain_lower_ns=delta_ref_ns−delta_candidate_ns−extra_ns−policy_overhead_ns−uncertainty_ns。仅在保守下界超过冻结guard且有合法服务包络时采用；候选扫描取最大 gain_lower_ns，平局原队列顺序。绝对 ready timestamp 仅用于由同一时钟计算等待年龄，不加到成本。max_scan_k/max_scan_ns、老化/服务界、过渡成本和误差未绑定时维持旧规则。普通工作不能被某一预测分数长期推迟；没有真实供给则不承诺硬期限。原RT模型和已准入合同不被候选改变。显式 gang 扩缩仍只在实际安全同步边界、有足够原预算，避免非抢占长批。
复审关注跨CPU0–3、时钟原点变化、连续前台与后台、合法普通程序真实退出及固定负载CPU/正确完成、尾延迟；有效图/设备条件分开。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

同一 Task/ThreadGroup、运行资格与调度器，按已有资格/亲和/队列和真实等待调整参数；同一个 runnable 不因策略改变重复入队。无法安全改活任务时只作用新派发边界；原绝对deadline、RT供给及已受理租约不重置。无AgentRef/graph/hint仍同一任务机制。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N01/N07，D1–D4：普通执行以真实 Task/ThreadGroup、当前授权和 F12 grant 为依据。create→runnable→dispatch→block/enroll(F04)→park→owner completion→runnable→exit/drain。无 AgentRef 不制造归因对象；无图/phase hint 可正常执行，普通结果不走图节点提交。状态感知使用 runnable/blocked、等待、CPU 成本、期限及压力；提示仅有界可丢。图仅显式登记 OS 作业依赖，不解释模型图/Plan；Gang 仅实际并行组支持且可停才启用。原 RT、进度及跨核 ACK/退出义务守住。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 普通 Task/ThreadGroup/ResourceDomain、实际运行资格、CPU调度及停止。**范围排除及退化：** AgentRef/Graph/PhaseHint/ComputeJob仅可选；不设计推理队列、模型图执行或Runtime线程池。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：基线阶段原有专用路径冲突已订正，实际验收待做；关联 R71-N01、R71-N07，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 真实任务/Agent身份、统一队列、park/wake、租约、停止收尾。
- **语义及职责边界：** Plan/语义DAG/批形状在EL0；普通作业直接路径；可选有限真实依赖。
- **可归因验收：** 上下文切换、ready/wake、创建退出、CPU/正确完成、p99；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；图前置及成本需细化；关联 R7-K01、R7-K03、R7-K05；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 以现有统一调度器管理 Agent 逻辑身份、实际 Task、普通异构工作负载、等待与流式结果；RT 规则沿原 F02，不新增概率调度器。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| AgentRecord | aid, generation, principal, resource_domain, supervisor, lifecycle, counts | F02；PREPARING/READY/ACTIVE/QUIESCING/TERMINATING/RETIRED。 |
| ExecutionBinding | task_ref, agent_ref, binding_gen, exec_slice, grant_ref, state | 每实际线程至多一个活动归属；在途请求引用旧 binding。 |
| RunEligibility | task_gen, cpu_owner, state, park_token, run_gen, notify_slot | F02 原门；候选提示无资格写权。 |
| ComputeNode | job_key, graph_revision, node_ref, mode, predecessors, result_slot, open_gate | F02；单终态；图语义 EL0。 |
| AttemptRecord | attempt_gen, actual_task_or_submit_ref, output_version_ref, lease, physical_facts | 专业完成/停止与结果知识独立。 |
| StreamBinding | job, fixed_attempt, stream_gen, admission_marker, close_gen, credits | F02 固定单 attempt，F04 序号/运输；首选即不透明重试。 |
| OrdinaryPolicyView | hint/version/TTL, deadline, locality, predicted_cost, min_progress | 可选有界优化，仅 GENERAL；缺估计走已有规则。 |
| GangBinding | reserved_cores, members, sync_gen, lease, stop_proofs | 普通弹性组在真实同步边界原子扩缩；RT_STRICT 保留固定规则。 |

<a id="f02-d1"></a>
#### F02-D1 Agent 创建、关联与实际运行归属
AgentCreate 从真实主体和稳定 creation intent 派生 AID，F12 组合准备身份、对象元数据、必要完成/审计；F13 验证创建及能力继承；F02 原对象门实际提交后发布 READY，首条不可信指令前完成原生隔离。任务、地址空间与 FDTable 原 owner 保持；一个 Agent 可多 Task，多个同域逻辑 Agent 有限复用线程但不同信任域不共享可写地址空间。绑定切换必须在原调度切出点将 CPU 使用量结算到旧执行租约，再核验新主体、预算与 generation，失败保持无执行关联而非继续旧身份。AgentClose 先关创建/派生/派发及生产者；对已受理请求保留原 binding/收据，DRAIN 不接新任务，DETACH 需实际监督及额度移交、当前授权，不能重挂能力家族。只有全部实际执行/引用/保管义务可证终结或移交才 RETIRED。
<a id="f02-d2"></a>
#### F02-D2 事件驱动与低尾延迟调度
统一 CPU 队列沿现有 F02 规则，RT_SOFT/RT_STRICT 与 GENERAL 清晰分开。下述为普通负载候选新选择点，非强制新 heap：
```text
select_general(now, runnable, cpu_snapshot):
  eligible = actual_eligible(runnable, cpu_snapshot, grant, affinity)
  if eligible.empty(): return existing_wait_or_reject()
  group = existing_priority_and_aging_rule(eligible)
  for task in bounded(group, max_scan, max_scan_ns):
      if hint_stale(task) or estimate_unknown(task): continue
      extra_ns = nonoverlap(migration_cost_ns, cache_refill_cost_ns, sync_cost_ns)
      gain_lower_ns = bounded_same_reference_gain(task, extra_ns, policy_overhead_ns, uncertainty_ns)
      if known(gain_lower_ns) and gain_lower_ns > frozen_guard_ns:
          choose_max(gain_lower_ns, stable_existing_queue_order)  # only equivalent service/aging class
  return best_if_cost_benefit_and_current_gate_valid_else_existing_policy
```
只比较同类候选，估算以实际时间域/数据来源，缺值不当 0；迁移收益已证大于切换/缓存/同步成本才尝试，达到时间/扫描上限即退普通调度。交互 reserve 与后台最低合法进度、已有 RT/恢复供给取交集，不因 phase_hint 伪造 WAIT 或优先权。
等待握手：F04 先选择终态并登记预留通知，F02 park token 与通知锁存在同一真实调度门有序裁决。终态先到则当前线程消费、不 park；park 先到则通知至多一次 RUNNABLE，退出先赢转保管。F02 不持锁等待 F04/设备；只有无其他可运行逻辑工作才实际 park。加入 trace ready→dispatch 和 wait-complete→runnable 分段，形成真实尾延迟定位。
<a id="f02-d3"></a>
#### F02-D3 图节点、异构作业与流式输出
**R7-C01：三路径分离，F02 只持计算节点逻辑发布权。** GraphAdmit 校验有界 immutable revision、节点/边、前驱唯一结果、资源、合法主体和原键；拓扑排序 O(V+E)，每个前驱同代仅扣一次 predecessor_count；归零并过实际门才 READY。旧已受理 revision 保持原任务与义务，新 revision 不能覆盖旧节点。ComputePlacement 只做有界可行性/同类成本排序：先硬过滤资格、权限、真实后端、资源与截止，选中一个才由实际专业门按 A03 准备；失败可证未受理才原键有界改选，期限不刷新。纯计算重算仅限 F13 实际 COMPUTE_ONLY 域及独立输出 backing/峰值，旧尝试未停仍独立保管。

| 路径 | 线性化点及后置条件 |
|---|---|
| 普通 F05/F07/F08 工具 | 实际 owner 以原 effect/request key 受理、完成；F04 按专业原件运输。无 ComputeResultCommit 前置。 |
| BUFFERED compute | F02 受理前固定 BUFFERED；CPU/设备 owner 真实完成，F03 seal 并持保留引用；F02 实际门同时重验当前权限、节点/attempt gen、结果槽/通知 credit 与 seal，CAS OPEN→TERMINAL_SUCCESS 后，F04 才可交付赢家最终结果。取消抢先则 TERMINAL_CANCELLED，败方仅结算原 attempt，不可见；ERROR 按真实事实提交。 |
| STREAM compute | 受理前固定 STREAM；F02 在 OPEN 实际门 SELECT_STREAM 一次，绑定 stream_gen/attempt/marker/credits，**选定即禁止自动换 attempt，含首 chunk 未交付窗口**。F04 每 chunk 绑定同 marker、真实权限与封存引用后有序交付前缀；F02 关闭 marker 捕获在途握手，F04 提供实际 close ACK、final_seq/partial，F02 单终态后 F04 运输终态。未证 close 保留 UNKNOWN 与已发布前缀，不伪成功。 |

F02 不能把设备 completion 当结果授权，F04 不能 SELECT，F07 不得改变计算模式。TERMINAL_SUCCESS 一次释放图依赖；部分输出显式 PARTIAL 消费契约，不能视作普通依赖成功。取消、实际设备停止、ACK、逐维结算独立。原节点 gate 仅做有界元数据 CAS，不持锁跨 F03 seal/F04 close；门前准备引用，门内原子重核当前权限和代际。无法证明则不启用 STREAM/多尝试。用户显式重新请求是新业务键，不与旧 UNKNOWN 混同。

<a id="f02-d4"></a>
#### F02-D4 弹性组、批与停止
只有 EL0 Runtime/设备证明可分段的工作才按 prefill/decode 有界请求数、工作量、字节、最大等待和真实 output/KV credit 提交；同一序列 credit 耗尽不继续增长，其他就绪可服务。F02 只负责实际队列和执行合同，不解析模型 token。GangResize 扩大先取得 F12 并行/CPU 租约及实际核资格；缩小先关闭旧成员并收真实 stop ACK，再提交新 sync_gen；未证停止不返还并行额度。RT_STRICT 原固定映射和分析不变。任务退出、撤销与 CPU 热拔插走共享 stop/fence 机制；running mask 不是停止证明。普通局部队列候选 O(1) 或原实际实现复杂度；选择 O(K)；图校验 O(V+E)，存储 O(tasks+agents+nodes+edges+attempts)，所有对象上限/必要恢复独立预留。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F02-D1 | 原生 Agent 身份与绑定 | M0/M1 | F02.AgentCreate;F02.AgentBind;F02.BindingChange;F02.AgentClose | F01 CPU、F03/F05 基础、F12/F13 原实际 gate | 身份/绑定/监督及退出保管 | P-F02-01 | R6-F02-D1-T01；R6-F02-D1-T02 |
| R6-F02-D2 | 资格/park 与普通选择 | M1/M5 | F02.MakeRunnable;F02.ParkCommit;F02.PhaseHintUpdate;F02.ComputePlacement | F04 等待、F09 原 deadline、F12 预算 | 真实调度门、通知锁存及普通策略 | P-F02-02 | R6-F02-D2-T01；R6-F02-D2-T02 |
| R6-F02-D3 | 有界图与一次逻辑结果 | M1-opt/M2/M4（显式图协作） | F02.GraphAdmit;F02.GraphRevisionPublish;F02.ComputeResultCommit | F03 封存、F04 运输、F12/F13、F08 仅设备 | 节点/Attempt/StreamBinding，固定流或缓冲 | P-F02-01;P-F02-04 | R6-F02-D3-T01；R6-F02-D3-T02 |
| R6-F02-D4 | CPU/GPU 协作、普通批及弹性组 | M1/M4/M5 | F02.GangResize;F02.ComputePlacement;F02.AgentClose | 实际 F01 特性、F03 KV、F04 credit、F12、F08 仅实际设备 | 有限批、实际安全扩缩及停止 | P-F02-03;P-F02-04 | R6-F02-D4-T01；R6-F02-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F02-D1-T01 | 真实受保护 Agent 创建、迁绑定、退出 | 唯一 READY、执行归属与真实 CPU 计账一致 |
| R6-F02-D1-T02 | 父退出/撤权/创建部分失败 | 不发布可执行孤儿；旧义务保管，无授权重挂 |
| R6-F02-D2-T01 | CPU0–3 完成唤醒、前台与后台混跑 | 至多一次 runnable，原优先/RT/后台最低进度守住 |
| R6-F02-D2-T02 | 过期 hint、终态/退出/park 竞态 | 不重入队，停止优先或正确继续；不造资格 |
| R6-F02-D3-T01 | CPU BUFFERED 一次与 STREAM 首 chunk/终态 | 固定 stream attempt，首有效交付早于终态，图依赖只释放一次 |
| R6-F02-D3-T02 | 取消、迟到设备可用场景、回退/图修订 | 旧物理账保留；已出流不拼接；不自动重做外部效果 |
| R6-F02-D4-T01 | 单 CPU 批与实际允许的弹性组；独立设备基准 | 输出质量/公平与 RT 不退化，实际并行区间计账 |
| R6-F02-D4-T02 | 慢消费者、非抢占长批或旧成员未停 | 限制新段；未证成员不返额度，回固定组 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F02-01 | max_agents, tasks, children, binding_refs, graph_nodes, graph_edges | count | 部署供给/对象驻留及压力实验 | 拒绝创建或图扩展，旧义务保留 | UNBOUND |
| P-F02-02 | max_scan_k, max_scan_ns, hint_ttl, migration_guard | count/ns | 普通队列与迁核 A/B | 超限/缺测退原 GENERAL | UNBOUND |
| P-F02-03 | batch_count, work_units, batch_bytes, max_wait, guarantee_floor | count/bytes/ns | 运行时合法分段、设备证据与 SLO 校准 | 回固定批/限流，保护原合同 | UNBOUND |
| P-F02-04 | attempt_limit, streams, output_credit, gang_members, stop_guard | count/bytes/ns | 实际资源和停止合同 | 不允许更多回退/派生，单次或静态组 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F02-D1 | M1 F02-D1-T01-AGENT-LIFE；M1 F02-D1-T02-CREATE-REVOKED |
| R6-F02-D2 | M1 F02-D2-T01-WAKE-FOREGROUND；M1 F02-D2-T02-STALE-HINT；M1 F02-D2-T02-EXIT-PARK |
| R6-F02-D3 | M1 F02-D3-T01-CPU-BUFFERED；M1-opt F02-D3-T01-CPU-STREAM；M1 F02-D3-T02-CANCEL-BEFORE-COMMIT；M2 F02-D3-T02-SECOND-WINNER；M1-opt F02-D3-T02-SELECT-THEN-FAIL；M1-opt F02-D3-T02-PARTIAL-LATE；M4-opt F02-D3-T02-STREAM-DEVICE-SELECTED（继承的R7独立功能用例及原阶段标签；实际启用条件以16 §7/§9及 implementation_map.csv 的 r72_scope_note 为准，不作CPU-BASE前置） |
| R6-F02-D4 | M1 F02-D4-T01-CPU-BATCH；M4-opt F02-D4-T01-GANG-RESIZE；M4-opt F02-D4-T02-GANG-NO-ACK；M1-opt F02-D4-T02-BATCH-SLOW |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F02-T01 | 创建各步注错、同键重试、并发父退出及撤销；至多一个 READY，旧代际不能执行 |
| V04-LLD-F02-T02 | 全等待、集中完成、准备期取消、并发退出；无丢失唤醒、重复入队或孤儿引用；报驻留/Agent 与 p99 唤醒 |
| V04-LLD-F02-T03 | 相同到达序列比较普通/分类调度与固定/弹性组（仅支持平台）；测 p99、CPU/完成、后台进度，RT 合同无违反 |

初期只启用 AID 关联与 F04 等待；阶段感知和 Gang 分开开关。关闭时在安全点将普通任务交回既有规则，原执行 owner 及预算连续。原 Linux ABI、fork/exec、FD 继承及作业控制用例保留。

### R7.7 SEC-P 原13项专业验收（V0.30.3 原专业分册）

原编号、原受控测试输入范围、专业必需断言及源引用保留；状态 NOT_RUN。适用证明及联合测试由 F15（安7.4）和16 §14逐项消费，原强制类别不得降级。测试限定授权隔离环境与实际冻结 Profile，历史参考参数非架构阈值或生产支持声明。

| 编号 | 原测试范围 | 原断言 | 原引用 | 本轮状态 |
| --- | --- | --- | --- | --- |
| SEC-P01 | 未授权调用者与篡改包摘要 spawn | 拒绝且线程槽/CPU/页没有增量 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | A02/H01 | NOT_RUN |
| SEC-P02 | 同 request_id 100 次并发重试 | 最多一个任务对象、同摘要同结果，冲突摘要拒绝 核验args复制、初始x0/x1/SP及x2–x30/FP/TPIDR全0；坏args长度不发布。 | E15 | NOT_RUN |
| SEC-P03 | 按当前DeploymentProfile耗尽线程及待创建队列，同时停用AI；REF-A53-QEMU-4另保留64/64边界场景 | 普通创建背压；已建任务和恢复额度继续 | A11/H03 | NOT_RUN |
| SEC-P04 | 旧 task/cap handle 在退出复用槽后使用 | 全部旧代际拒绝；溢出槽永久停用 | A06 | NOT_RUN |
| SEC-P05 | task_exit 与跨核查询/IPC/缺页交错 | 无 UAF、无缺失完成、退出前不复用 | A06/E08 | NOT_RUN |
| SEC-P06 | DRAIN 与 spawn/迁移并行 | 未通过资格或处于suspect/draining/offline/quarantined的CPU不接新任务；合格CPU0可以运行普通业务，迁移期间同线程不双核运行 | A02/A04/E03 | NOT_RUN |
| SEC-P07 | 无权task_join/D14任意重启/离线配置重放 | 拒绝不授权目标；持久隔离跨启动保持，旧/同代异hash配置拒绝 | H01/主§8.14 | NOT_RUN |
| SEC-P08 | AI_DISABLED 下持续创建/退出与故障恢复 | 确定性令牌与预算运行；无模型等待 | A01/H03 | NOT_RUN |
| SEC-P09 | 恶意 ELF：重叠段、文件/内存长度倒置、非法权限、入口越界、篡改复制源 | 受保护副本哈希/ELF 校验先拒绝，零 RUNNABLE、零越权页映射 | 主§2.1.1 / SEC-BUF | NOT_RUN |
| SEC-P10 | EL0 非 SVC 异常、DAIF/WFI/WFE/PMU 与 SError 归因 | 同步非法异常结束当前任务且保留在途义务；受限指令不能改特权状态；不可归因 SError 不被伪作任务错误 | 主§2.2.1 / A06 | NOT_RUN |
| SEC-P11 | WFI/WFE、CTR_EL0及AArch32向量 | 合法陷入ELR+4、yield/只读模拟；AArch32拒绝；保存帧不泄漏 | SEC-P / 主§13 | NOT_RUN |
| SEC-P12 | 登记 PIE/ET_DYN 重定位、随机装载与跨启动地址分布 | 仅受限 RELATIVE 重定位，入口 RX、W^X 与 I-Cache 同步；CSPRNG 失败按安全模式处理 | SEC-P / 主§13 | NOT_RUN |
| SEC-P13 | 能力深链、伪造handle、ADMIT与撤销及审计满 | 祖先门原子关闭；门前拒绝、门后原义务收尾；撤销不因审计满阻断 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | SEC-P / 主§13 | NOT_RUN |

### R7.9 历史直接消费

普通执行与 park/wake 使用 CPU 切片；局部性候选须净收益、误差和保护服务满足；实际 Graph/Agent 归因不是前置。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

CPU 缓冲图与流式图同执行权威但测试范围不等价。GRAPH_CPU_STREAM 明确包含 F04-D3.3；F02-D3.2 真设备图的 F08/F03/F12 原合同是必需边。故障后保持真实已选择主体和收尾；不建立第二路径。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

同一原生 Task/Agent 绑定、运行队列与真实派发。生产默认机制可用不等于自动授予 RT；无 RT 授权 GENERAL，签名与配置满足方可 RT_SOFT，RT_STRICT 另需证据及准入。保障模式与执行模型正交；SERIAL_V1 的作业内宽度 1 不限制任务间并发。PARALLEL_DAG_V1 固定有限 DAG、节点放置、独立在途数和父预算，可信前驱提交后释放后继；严格执行不采用普通弹性 Gang/动态图、未分析自挂起或迁核。原合同及 RTA 下文；未知/不收敛拒绝严格激活。正常任务授权和调度入口承接原 RT，不新增任务系统。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`14-F02_CPU-.md:39–48`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。 **历史实现/实验记录；其中原型数值、commit、PASS 与命令只用于历史定位，并非本版实际平台配置或运行证据。**



### 实时（RT）：保障模式、执行模型与阻塞依赖

**增量 A：实时（RT）**
- 普通任务保持 GENERAL。签名与配置明确选择后才受理 RT_SOFT 或 RT_STRICT。保障模式与 SERIAL_V1、PARALLEL_DAG_V1 执行模型分别绑定。实际入口链：`signed_business::prepare/open` → 受保护实时资格 → `Scheduler`（`scheduler/realtime.rs`）→ 原生 worker → `realtime::settle_dispatch` / `finish_realtime_job`。
- 合同：`0 < Q ≤ D ≤ T`，相位小于周期；原生路径要求 Q、D ≥ 4 ms，Q 不超原线程预算；原生任务预付 2 ms 执行片与 2 ms 停止余量；睡眠到下一名义释放点才确认周期完成。
- 并行 DAG：串行单节点与静态图（≤64 节点）分别建模；"每份合同至多一个未完成作业"与"作业内并行宽度"分开处理；固定放置，运行中禁止改图或迁核。
- 严格模式：1–64 个同核串行任务、唯一优先级、逐任务不动点分析（≤256 轮）、整组一次准入、禁止运行中替换。
- 阻塞依赖：先用同 CPU、非嵌套、无睡眠短门；PI、跨 IPC 预算继承、EDF/CBS 只在需求成立时另行设计。

> 原 V0.30.3 条款：`14-F02_CPU-.md:49–65`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。 **历史实现/实验记录；其中原型数值、commit、PASS 与命令只用于历史定位，并非本版实际平台配置或运行证据。**


### WP07：承接默认实时接线并限定阻塞依赖（原 R1 WP07）


**主责：F02；F12 保持唯一预算权，F01/F03/F09/F13 提供直接证明。**

PR #341 已合入，按当前实现提交 核对接口、默认构建、普通授权入口、合同、JobKey、CPU grant、真实派发、计量、停止和结果发布；实际消费其成果或阶段出口时再绑定最终合入身份，开始核对和验证无需等待合入。RT R1.2 已有的固定 DAG、父预算、逐核计量、入核/关闭握手和可信汇合继续复用。

SERIAL_V1 的单作业并行度 1 只约束该模型。PARALLEL_DAG_V1 使用独立的有限图、节点状态、宽度、放置与结果发布规则；“最多一个未完成作业”和“作业内并行宽度”分别处理。专项原型的图规模和实验参数不能自动变成全平台保证。

同一个 JobKey 的预算、截止和已消费时间不因抢占、重试、迁核、控制面重接或周期变化刷新。Q_job 与 E_stop 的语义、真实储备及原主体费用归属继续沿用。普通额度耗尽时，必要完成与恢复仍有独立供给。

阻塞链先采用已经分析的同 CPU、非嵌套、无睡眠短门和有限服务预算。通用 PI、跨 IPC 预算/优先级继承、跨核锁及 EDF/CBS 只在实际需求成立时作为扩展，另行明确嵌套、循环、取消、权限边界和阻塞上界。Linux PREEMPT_RT 的优先级继承经验不自动证明 CyxiaOS 跨服务请求可实时完成。

配置变更消费 affected_contract_set、稳态和过渡期供给。现行 Profile 禁止在线改图或作业内迁核时，正确拒绝就是相应行为；不得为通过测试临时开放尚未证明的能力。

**出口：**默认镜像经正常入口可达，冷 OFF 可建立新合法任务，预算耗尽与停止/未知责任可追溯；SERIAL 与 DAG 分别报告。QEMU 用于当前功能和集成验收，物理最坏响应时间或严格实时声明另需匹配的平台分析和证据。

> 原 V0.30.3 条款：`14-F02_CPU-.md:89–206`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。 **历史实现/实验记录；其中原型数值、commit、PASS 与命令只用于历史定位，并非本版实际平台配置或运行证据。**



### V0.30.3 正常签名任务的默认实时支持（原 实时·默认）

默认 AArch64 生产构建和 `cyxia-kernel-core` 启用 `v0303-realtime`。已有业务目录无需迁移。未提供实时授权的任务保持 GENERAL，签名清单选中的原生根任务可以取得 RT_SOFT 授权。开启或关闭控制面都使用同一个任务调度器。

本次在 `3ec0b468` 上复用 `a4b18eff` 的正常任务接入代码，保留当前分支的启动、控制面和回归检查。独立试验仍通过 `v0303-realtime-trial` 与 `v0303-realtime-selftest` 运行。默认功能没有引入 V0.30.2 的其他候选授权接口，也没有为任务授予 RT_STRICT 资格。

#### 代码入口

| 环节 | 实现与检查点 |
| --- | --- |
| 默认构建 | 内核功能（历史定位：`kernel/Cargo.toml#L19`；提交 UNBOUND） 和 内核核心库（历史定位：`crates/kernel-core/Cargo.toml#L7`；提交 UNBOUND） 默认启用基础能力。discover（历史定位：`kernel/build/business_realtime.rs#L13`；提交 UNBOUND） 检查目录输入是否成对、是否允许使用 |
| 授权 | qualify（历史定位：`crates/kernel-core/src/security/realtime.rs#L120`；提交 UNBOUND） 验证签名和清单。prepare（历史定位：`kernel/src/arch/aarch64/production/signed_business.rs#L883`；提交 UNBOUND） 核对实际包，按原线程额度暂存 |
| 激活与派发 | open（历史定位：`kernel/src/arch/aarch64/production/signed_business.rs#L1213`；提交 UNBOUND） 调用 activate_staged_realtime（历史定位：`crates/prototype/src/domains/tasks/scheduler/realtime.rs#L261`；提交 UNBOUND） 统一起点。dispatch（历史定位：`crates/prototype/src/domains/tasks/scheduler.rs#L764`；提交 UNBOUND） 限制每次派发 |
| 执行与结算 | worker（历史定位：`kernel/src/arch/aarch64/production/signed_business.rs#L1816`；提交 UNBOUND） 持原派发凭据进入用户态。settle_dispatch（历史定位：`kernel/src/arch/aarch64/production/signed_business/realtime.rs#L226`；提交 UNBOUND） 校验回执和睡眠条件，调用原调度器结算（历史定位：`crates/prototype/src/domains/tasks/scheduler.rs#L1199`；提交 UNBOUND） |

#### 配置一个周期任务

在原有 `CYXIA_STARTUP_CATALOG_DIR` 中添加一对文件。目录仍需包含已签名的普通业务映像、部署配置及原有启动授权。清单按根任务选择器升序排列，未列出的任务不继承其他任务的实时权利。

| 文件 | 大小 | 含义 |
| --- | ---: | --- |
| `business-realtime.bin` | 320 字节 | 32 字节头及三个 96 字节的固定条目槽 |
| `business-realtime.sig` | 64 字节 | 由启动目录固定公钥验证的独立 Ed25519 签名 |

清单编码器（历史定位：`tools/v0303_realtime_catalog.py`；提交 UNBOUND） 能生成待签名字节。下面的例子只给第 2 个原生根任务配置 500 毫秒周期、400 毫秒相对截止时间和 30 毫秒 CPU 上限。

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

#### 调度和执行约束

- 原有启动目录先验证操作系统配置和业务包，再独立验证实时合同。业务任务在原调度器暂存，全部根任务就绪并满足控制面启动条件后，以同一受保护时刻绑定相对相位。准备和启动等待不占用首个作业周期。
- 共享时间计算（历史定位：`crates/contracts/src/realtime.rs`；提交 UNBOUND） 从绝对起点计算名义释放点。错过的空闲周期直接跳过。未完成作业的阻塞或唤醒保留已用 CPU 和截止时间。已有最低份额、线程上限和每核每 100 毫秒最多 90 毫秒的承诺上限继续生效。
- 任务调度器（历史定位：`crates/prototype/src/domains/tasks/scheduler/realtime.rs`；提交 UNBOUND） 在同一张派发凭据上限制线程、物理 CPU 和作业额度。代办服务与调整派发也受这些限制。临近释放点或截止时间会缩短可用区间。调度器固定存储上限为 52,432 字节，启用实时目录时额外计入每 CPU 128 条的有界观测队列。丢失观测会使验证失败。
- 原生任务的停止余量（历史定位：`kernel/src/arch/aarch64/production/signed_business/native_turn.rs#L27`；提交 UNBOUND） 在没有实时清单的普通原生目录中也默认生效。普通原生根任务和获准的周期任务在同一张派发凭据内预付 2 毫秒执行片和 2 毫秒停止余量，在可用执行时间过半时请求定时中断。实际收费包括入口、执行和退出开销。定时器触发不证明任务已经停下。任何测得的超支都完整保留，无法证明执行费用时保留原派发。
- 短窗口和其他任务的临近事件只会退回未进入执行的派发。作业本身剩余不足 4 毫秒时，原生执行器停止该作业。超过退出余量的剩余值由 `RT_TAIL` 和 `RT_STOP` 原因 7 记录，回放要求未用额度加实际扣账恰好等于 Q。原因 1 的预算耗尽检查仍要求余额不超过退出余量。普通任务继续按窗口补充。已切分服务额度的目录中，未选中的根任务保留原有服务额度。
- 真正进入原生任务并成功执行睡眠至下一名义释放点或更晚，才可在结算后确认本周期完成。普通 I/O 阻塞、未进入执行、失败退出和旧回执均不能确认完成。撤销、代际变化、时钟异常和截止失败会关闭后续派发，未结算凭据保持有效。

冷启动时，Publisher 陷入后的请求复制必须一次完成。minimum_decision_grant（历史定位：`kernel/src/arch/aarch64/production/signed_resident.rs#L1644`；提交 UNBOUND） 让这个阶段等到原有 Decision 额度完整可用再开始。为减少控制器读取快照时的开销，页表检查（历史定位：`kernel/src/arch/aarch64/window_path.rs#L228`；提交 UNBOUND） 对四个特殊索引单独验证，其余索引每四个一组读取，按位累积差异。变更保留原控制面配额和页表验证规则。主机回归逐一覆盖七页共 3,584 个位置，确认两个可变槽可正常使用，其他位置的单项异常均被拒绝。相关源码摘要同步到 Chromium 的来源绑定，浏览器配置值和准入条件不变。

#### 复现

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

#### 2026-12-13 本地验证

验证使用 `8c79a07a` 加本工作区改动。宿主为 Darwin arm64，工具版本为 rustc 1.95.0、Python 3.15.2 和 QEMU 10.2.2。固定运行 `final-5` 在启动前登记三个场景，各冷启动一次。运行期间宿主同时执行了部分构建与测试。两个周期场景均使用固定的 500 毫秒周期、400 毫秒截止时间和 30 毫秒 CPU 上限。

| 检查 | 结果 |
| --- | --- |
| 默认 Rust 测试 | 3,275 项通过，0 项失败，1 项按仓库设置忽略。忽略项为需要显式输出目录的 `export_native_power_cases` |
| 兼容性 | `cyxia-kernel-core --features v0302-candidate` 通过 1,291 项，忽略同一导出项。单独启用 `v0303-realtime-trial` 的 realtime 测试通过 17 项 |
| 主机与构建 | 15 组 Python 主机测试共 143 项通过。AArch64 默认构建、关闭实时入口的构建、独立实时自测以及 x86_64 独立自测均完成 release 构建。格式检查、源码绑定检查通过。原生 Clippy 完成，仍有 17 条警告 |
| `periodic-on` | 完成 3 个周期作业，最长响应 108.904 毫秒，单作业最高 CPU 用时 1.995498 毫秒。两个普通任务的进度均从 3 增长至 9 |
| `periodic-off` | 完成 4 个周期作业，最长响应 62.097008 毫秒，单作业最高 CPU 用时 6.002964 毫秒。两个普通任务的进度分别从 9、10 增长至 18、19 |
| `budget-off` | 不主动让出的任务被停止，实际扣账 26,669,424 纳秒，退回未执行尾额 3,330,576 纳秒，合计恰为 30 毫秒。停止后该任务进度保持 21，普通任务分别从 296、294 增长至 568、556 |

本轮判定与摘要（原引用：`../../../implementation/evidence/v0303-realtime-default-20261213/validation.json`） 及原始串口、EL0 栈读回和历史尝试（原引用：`../../../implementation/evidence/v0303-realtime-default-20261213/raw-evidence.zip`） 可单独核查。将压缩包解到新目录，使用上方回放命令，其中 `OUT` 指向解压位置。每个场景均从原始帧重新计算结果。前几轮的配置不符、进度采样不足、控制器超额和串口损坏记录均保留。最新两轮的三个实时镜像分别逐字节相同，第二轮还验证了普通目录路径变更后的构建。

##### 无清单兼容性

另用同一份业务包，关闭控制面，成对移除实时文件，保留其余已签名目录内容。首次基线对照因内核生命周期签名不同而拒绝启动。使用基线内核自己的生命周期签名复测后，在原版本和改动中间版本都观测到 3 次超额和隔离掩码 14。默认停止余量接入后，使用相同的最终镜像做两次独立冷启动。

| 宿主条件 | 三个普通任务的进度 | 派发次数 | 超额次数 | 隔离掩码 |
| --- | --- | ---: | ---: | ---: |
| 并行运行其他回归 | `3,2,3` → `6,5,6` → `9,8,9` | 26 | 0 | 0 |
| 单独运行模拟器 | `7,8,8` → `7,8,8` → `11,12,12` | 36 | 0 | 0 |

两次都没有实时授权事件，三个普通任务均完成计算并进入睡眠。普通目录对照记录（原引用：`../../../implementation/evidence/v0303-realtime-default-20261213/ordinary.json`） 和原始观测（原引用：`../../../implementation/evidence/v0303-realtime-default-20261213/ordinary-catalog.zip`） 与前述固定三场景分别保存。

#### 回退

恢复原有签名目录，成对移除新增清单和签名并重新构建、签署镜像，所有任务按原普通策略运行。要在构建时同时关闭内核的实时目录入口，可对 `cyxia-kernel` 使用 `--no-default-features --features v0199-local-native,v020-production`。这两种方式都不要求改写已有业务映像或磁盘格式。

> 原 V0.30.3 条款：`14-F02_CPU-.md:207–314`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。 **历史实现/实验记录；其中原型数值、commit、PASS 与命令只用于历史定位，并非本版实际平台配置或运行证据。**


### V0.30.3 实时专项 R1.2 并行作业原型（原 实时·R1.2）

2026-12-12 · `RT_SOFT` · 默认关闭 · 代码基线 `90981489e99b849447cd7c916066ccfb93aa9350`

本次把 R1.2 主设计第 15 节的 **WP-10 并行预算与执行** 拆成下表 10 项。范围包含 WP-09 的静态图检查和原生执行所需的基础机制。当前仅提供 RT-PAR0 与 RT-PAR1 的部分证据，WP-01 至 WP-10 的整体交付、生产启用和严格实时资格均未验收。

设计来源为提交 `9277fc98139ba4196b86e775a112e63625ab9830` 的 `docs/design/v0.30.3-realtime/r1.2/`。已通过该目录的 `SHA256SUMS.txt` 校验，主设计与并行合同摘要随下方原始记录中的 `plan.json` 保存。设计仍为 Proposed，候选 Profile 保持 NOT_ACTIVE。

#### 项实现与验证范围

| 项 | 实现 | 已验证行为 | 设计用例 |
|---|---|---|---|
| 1（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L9`；提交 UNBOUND） | 串行及静态 DAG 合同 | 串行单节点，图最多 64 节点，拒绝重复主体、环、越界边、非法宽度及溢出 | RT-T01–02、51–53 |
| 2（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L60`；提交 UNBOUND） | 固定放置和供给预检 | 分别计算总工作量和关键路径，拒绝单核超载以及前驱完成后已无供给的反例 | RT-T54–55 |
| 3（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs#L216`；提交 UNBOUND） | 周期释放和截止期 | 以原相位计算绝对期限，跳过过期时隙，每份合同最多一个未完成作业 | RT-T04、06、53 |
| 4（历史定位：`crates/kernel-core/src/v0302/budget/realtime.rs#L111`；提交 UNBOUND） | F12 唯一父预算 | 普通授权和实时授权共享登记表。预留先于派发，核数不扩大正常预算 | RT-T56 |
| 5（历史定位：`kernel/src/arch/aarch64/smp/realtime.rs#L110`；提交 UNBOUND） | 逐核计量和抢占恢复 | 定时器打断 EL0 计算，从保存的寄存器恢复。用各核计数器结算，等待不扣任务 CPU | RT-T09–10、56–57 |
| 6（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs#L273`；提交 UNBOUND） | F02 就绪和前驱结果 | 高优先级优先，同级按索引。只允许后继读取已发布的直接前驱结果 | RT-T08、59 |
| 7（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs#L318`；提交 UNBOUND） | 入核与关闭握手 | 入核重新检查 CPU 资格、代际和供给。关闭后拒绝新入核，封存未用票据和全部在途执行 | RT-T58 |
| 8（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs#L411`；提交 UNBOUND） | 全体停止和未知执行 | 没有停止证明、计量丢失或计数器停滞均保留原预留。部分确认无法释放远端额度 | RT-T12–13、57–58、60 |
| 9（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs#L421`；提交 UNBOUND） | 可信汇合和发布 | 只有所有必需节点完成才可读取整图输出。等于期限算按时，时间误差跨界返回 UNKNOWN，超租约禁止发布 | RT-T59–60 |
| 10（历史定位：`tools/verify_v0303_realtime.py#L75`；提交 UNBOUND） | 冷 OFF 原生运行和独立回放 | 同一镜像运行新 DAG、受控停止及等价串行计算，记录原始帧、输入和统计量。回放不授予正式结论 | RT-T63、65–66 |

表中编号用于追溯已覆盖的行为。每个设计用例还有独立的平台、分析或组合负载义务。

#### 实现边界

- F02 调度（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime.rs`；提交 UNBOUND） 使用受保护的独占 `Task` 和现有 `TaskPlacement`。图与权限由启动时的可信调用方提供。配置代际绑定未变，运行中禁止改图或迁核。每个节点一个独立的 `u64` 输出，禁止隐式读写其他节点内存。
- 静态图检查（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/contract.rs`；提交 UNBOUND） 使用固定数组和 64 位依赖集合。图检查为 O(N²)，派发、结算与停止在图上的扫描为 O(N)，另有现成的拓扑和登记表检查。热路径无动态分配。这里的供给检查只能排除部分不可行配置，无法证明最坏响应时间。
- F12 记账（历史定位：`crates/kernel-core/src/v0302/budget/realtime.rs`；提交 UNBOUND） 维持正常结算量 + 未决租约完整上限 + 可用余额 = Q。另以 `u128` 累计尾差。只有可靠的未入核证明允许零扣费。停止预留为试验配置的上限，尚无独立平台停止供给证明。
- AArch64 自测（历史定位：`kernel/src/arch/aarch64/smp/realtime.rs`；提交 UNBOUND） 复用预建的独立地址空间、栈和 EL0 上下文。CPU0 管理派发并执行左分支与汇合，CPU1 经单槽邮箱执行右分支，另两核空闲。请求与已退出上下文的应答按 Release/Acquire 发布和获取。CPU1 的等待、CPU0 的协调与 UART 成本不计入节点预算。仅此试验使用固定核号。
- 两个 Cargo 清单和 SMP 入口文件受 Chromium 源码摘要约束。同步更新了 `ports/chromium/` 的三个绑定文件，保留原有配置值、容量、历史和验收状态。浏览器未参与本次运行。

#### 五轮冷启动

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

逐轮结果（原引用：`../../../implementation/evidence/v0303-realtime-r12-20261212/validation.json`） 和 原始试验记录（原引用：`../../../implementation/evidence/v0303-realtime-r12-20261212/raw-evidence.zip`） 包含配置、构建及计量身份、原始 UART 和每轮结论。公开包将启动命令中的 QEMU 与内核路径替换为 `${QEMU_SOURCE}/build/qemu-system-aarch64` 和 `${RT_ELF}`，并重算对应的输入及归档摘要。结果索引保留原始输入摘要。UART 字节和所有计量值保持不变。离线回放仅读取数据。

#### 验证与复现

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
| 内核核心测试（历史定位：`crates/kernel-core/tests/realtime.rs`；提交 UNBOUND） | 1,284 通过，0 失败，包含新增 17 项 | 仓库默认忽略一次性冷启动数据导出 `export_native_power_cases` |
| 轨迹负例（历史定位：`tests/host/test_v0303_realtime.py`；提交 UNBOUND）、启动等待、Chromium 绑定和判定器 | 共 100 项通过 | 合成帧只用于验证校验器 |
| AArch64 构建 | 自测与默认发布构建均成功。仅自测 ELF 包含 `smp_rt_sum`、`RT_JOIN` 和 `RT_SERIAL` | 未执行默认镜像的全系统验收 |
| 原始记录回放 | 5 轮一致。另行替换运行轨迹、并行度、完成数、消费顺序和正式结论均被拒绝 | 本地 QEMU 诊断证据 |

额外回归单独计数。macOS arm64 上运行 `python3 -B -m unittest tests.host.test_process_vm_owner` 时，原版的 10 个子场景编译失败。基线提交也能复现。原因是 owner_context.rs 第 94 行（历史定位：`kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs#L94`；提交 UNBOUND） 使用 ELF 段名 `.bss.sec_n`，Mach-O 要求同时指定段和节。仅在临时副本把该属性的值改成 `__DATA,__sec_n` 后，5 个测试方法全部通过。仓库里的该文件未改，临时副本结果只用于区分平台兼容问题。

新增 Rust 文件通过 rustfmt 检查。Clippy 未报告新增实时文件的警告，核心库原有警告仍在。保留了新增测试在实现前识别出的边界条件，包括跨节点旧计数器重放、撤权后已封存结果丢失、超租约发布及零增量计费。

#### 回退与后续验证

保持默认构建即可停用试验。仅使用内核核心库时不启用 `v0303-realtime-trial`，镜像不启用 `v0303-realtime-selftest`。无需迁移 ABI、磁盘或用户配置。回退源文件时应一并还原对应 Chromium 源码摘要和历史记录。

试验只覆盖可信内核建立的固定 CPU 计算。尚未接入生产任务授权、跨任务抢占、在线重配置、持续工作集与恢复资源证明、设备工作流或 Linux 实时接口。共享负载、实机时间上界、最坏停止延迟及严格准入充分性仍待验证。所有记录保持 `formal_verdict=false`。

> 原 V0.30.3 条款：`14-F02_CPU-.md:315–420`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。 **历史实现/实验记录；其中原型数值、commit、PASS 与命令只用于历史定位，并非本版实际平台配置或运行证据。**


### V0.30.3 十任务固定优先级调度与严格实时准入（原 实时·严格）

2026-12-13 · 实现提交 `3cab84f85f66eacd6038f97039327e465838606f` · 默认关闭

本次实现 R1.2 的 `RT_STRICT` 准入和运行时约束，范围为一颗指定 CPU 上的独立周期任务集（`SERIAL_V1`）。AArch64 自检以 `Mode::Trial` 执行十个任务，先验证缺少硬件证据的严格请求被拒绝。**实体硬件的 RT-P3 资格仍未验收**。已有 RT_SOFT 并行原型（原引用：`../../../implementation/v0303-realtime-r12.md`） 继续独立运行。

[设计原文](https://github.com/cyllor/CyxiaOS/tree/9277fc98139ba4196b86e775a112e63625ab9830/docs/design/v0.30.3-realtime/r1.2) 第 7.1、7.2、7.4 和 16 节分别规定准入、响应时间分析、在线切换和验收条件。复核过该版本的 `SHA256SUMS.txt`。此处只记录覆盖到的行为，不给整个验证矩阵判定通过。

#### 十项实现

| 项 | 入口 | 约束与验证 |
|---|---|---|
| 1 | 任务合同（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs`；提交 UNBOUND） | 1 至 64 个串行任务，同核、固定相位、唯一优先级和身份，要求直接供给及已绑定的 WCET 和阻塞界。拒绝多节点、未知供给和额外节流。 |
| 2 | 响应时间分析（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs#L139`；提交 UNBOUND） | 按纳秒计算逐任务不动点。拒绝溢出、超期、租约不足或 256 轮内未收敛的配置。 |
| 3 | 证据校验（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict/certificate.rs`；提交 UNBOUND） | 受保护的平台调用方提供受信公钥及实测的构建、平台、工作负载身份。Ed25519 签名覆盖带域标识的 SHA-256 摘要，绑定时间和分析证据、任务参数、响应界以及各项代际。试验授权无法开启严格模式。 |
| 4 | 整组准入（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L139`；提交 UNBOUND） | F02 复用原有任务和放置机制。F12 仅从空登记表暂存整组授权，预检全部结果槽和活跃代际，全部成功后一次提交。禁止运行中替换。 |
| 5 | 释放和选取（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L277`；提交 UNBOUND） | 绝对相位加周期确定每次释放和期限。位图选择最高优先级，跨期、漏放、时钟回退或抖动超界时关闭整组。 |
| 6 | 抢占和预算（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L293`；提交 UNBOUND） | 在下次释放、所有在途期限、本次剩余额度减提前量三者中取最早时刻。恢复沿用原作业、期限和剩余额度，按 PMU 实耗结算。 |
| 7 | 停止和发布（历史定位：`crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L377`；提交 UNBOUND） | 验证对应执行的停止证明、跨授权计数器单调性和结算后时间。确知等于期限可通过，跨界未知、超限或资格变化时禁止发布。缺失计量或停止证明时保留原预留，迟到的有效证明只允许结清。 |
| 8 | 十任务 AArch64 自检（历史定位：`kernel/src/arch/aarch64/smp/realtime/strict.rs`；提交 UNBOUND） | CPU0 上十个独立的 EL0 上下文、页表根和栈。空闲时另跑忙循环，定时器 IRQ 抢占，结束后才输出串口记录。 |
| 9 | 独立回放（历史定位：`tools/verify_v0303_realtime_strict.py`；提交 UNBOUND） | 从 UART 帧重建释放、就绪、选择、计量、停止和结果。对本组同周期任务枚举干扰区间，独立复算响应界。 |
| 10 | 回归与 CI（历史定位：`.github/workflows/v0303-realtime-trial.yml`；提交 UNBOUND） | 内核测试（历史定位：`crates/kernel-core/tests/realtime_strict.rs`；提交 UNBOUND） 覆盖边界和撤销，宿主测试（历史定位：`tests/host/test_v0303_realtime_strict.py`；提交 UNBOUND） 注入错误记录。软实时和严格实时试验各固定冷启动五轮，分别保存产物。 |

#### 分析的前提与数值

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

#### 本地验证

Rust 1.95.0，QEMU 10.2.2 加项目逐核 PMU 补丁，virt-10.2、GICv2、Cortex-A53 × 4、256 MiB、MTTCG，控制面关闭。严格试验将所有实时任务固定在 CPU0。最大响应从名义释放算至结算后封存。表内时间单位为 ms。

| 冷启动 | 正常按时完成 | 抢占后恢复 | 最大响应 | 故障作业 CPU 实耗 | 故障作业发布 |
|---|---|---|---|---|---|
| 1 | 20 | 2 | 36.648000 | 234.427583 | 0 |
| 2 | 20 | 2 | 37.482000 | 234.822711 | 0 |
| 3 | 20 | 2 | 35.165008 | 234.962539 | 0 |
| 4 | 20 | 2 | 36.528000 | 233.104541 | 0 |
| 5 | 20 | 2 | 35.273008 | 234.996461 | 0 |

原软实时自检另跑五轮，全部通过。内核核心测试 1,303 项通过，1 项导出工具按原设置忽略，其中新增严格实时测试 19 项。选定的 Python 宿主测试 104 项通过。默认内核、软实时和严格实时自检镜像均构建成功。默认镜像未检出两种自检的标识。新增内核 feature 改变了 `kernel/Cargo.toml` 的摘要，随附更新了 Chromium 绑定记录，未改变运行阈值。

验证索引（原引用：`../../../implementation/evidence/v0303-realtime-strict-20261213/validation.json`） 与 原始记录（原引用：`../../../implementation/evidence/v0303-realtime-strict-20261213/raw-evidence.zip`） 保存计划、构建摘要、逐轮退出状态、输入和 UART。归档仅将命令参数中的 QEMU 和内核路径换为占位符，并重算输入摘要。索引保留原始摘要。全部十轮已解压回放并与原始 UART 逐字节比对。

#### 复现与退出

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

> 原 V0.30.3 条款：`14-F02_CPU-.md:838–871`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="rt-5"></a>

### RT §5 任务合同与时间语义


#### 5.1 任务与作业身份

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


参见 [5.2 三种时间必须分开](F09_Time_Deadline.md#rt-5-2)。


> 原 V0.30.3 条款：`14-F02_CPU-.md:872–899`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="rt-6"></a>

### RT §6 调度、预算与供给


#### 6.1 同一调度器内的策略

F02 的唯一最终派发点从有执行资格、有预算、就绪的实体中选择任务。已承诺保障的实体采用经分析的固定优先级全序；普通尽力任务使用余量。已有普通任务若持有硬保留，必须作为受保障实体或有证明供给的服务服务器纳入模型，不能全部降成无保障的后台任务。

基础串行配置和首个静态 DAG 扩展均不依赖全局动态迁核。SERIAL 任务可在任一合格 CPU 上受理；DAG 节点按同一 F02 中的固定放置和已冻结优先级次序派发。改变任一放置或供给映射均须重新分析。CPU 本身仍可运行普通任务、系统角色和其他已准入实时任务，实际供给由联合准入保证。

采用预分配分级位图/队列作为既有 task 身份的就绪视图，队列不拥有第二份执行权。选择工作量按配置的优先级字数有界；不在热路径分配、遍历无上限任务表或调用 AI。定时器与到期事件结构有有限容量，最大同时到期量及处理成本计入 J/IRQ/调度开销。


参见 [6.2 发额与重补](F12_Resource_Ledger.md#rt-6-2)。


参见 [6.3 耗尽与停止](F12_Resource_Ledger.md#rt-6-3)。


参见 [6.4 完成与恢复服务](F12_Resource_Ledger.md#rt-6-4)。


参见 [6.5 跨周期保管容量与持续服务](F12_Resource_Ledger.md#rt-6-5)。


参见 [6.6 并行作业的唯一预算与派发](F12_Resource_Ledger.md#rt-6-6)。


> 原 V0.30.3 条款：`14-F02_CPU-.md:900–970`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="rt-7"></a>

### RT §7 准入算法与响应时间分析


#### 7.1 准入事务

申请与分析走有界慢路径，采用已有配置提交和原生受理语义：

1. 核验当前调用者权限、可信任务闭包、Profile、单位、有限容量和所有依赖状态。
2. 获取拓扑/时钟、CPU 供给、预算、映射、锁链、设备及配置代际快照；登记任务集及共享域包络/预留代际。
3. 预留任务槽、元数据、工作集、预算、事件、完成/恢复 credit，并满足 §6.5 的整个服务区间容量条件；准备不产生第二份可消费额度。
4. 建立 `affected_contract_set`：候选 CPU 上所有受调度变化影响的保障任务/服务，以及共享 LLC、内存控制器/NUMA、DMA、IRQ/IPI/广播维护、供电/热和时基等域中受影响的合同。若新增负载完全落在已冻结、可执行且已预留的干扰包络内，可用可核验的不受影响证明保留既有分析；否则重验相关域内所有受影响合同。逐 CPU 响应分析不等于准入事务只涉及一个 CPU。
5. 分别取得目标稳态分析和 §7.4 的过渡期生效证明；绑定拟生效边界、旧在途义务、新首释放及证明有效的快照代际。共享域预留由同一 F12 资源事务管理，不能由两个 CPU 各自读取相同余量后重复消费。
6. 在共同受理门重验权限、任务集/共享域/资源代际、实际生效时点及其边界条件；任一变化使原证明不适用时延后或拒绝，不发布新的 ACTIVE。失败只撤回可证未使用准备，部分未知保留原键及责任。
7. F02 协调同一受理事务，F12 按完整合同/作业键幂等创建或提交唯一 grant 并返回受保护提交凭据；F02 只消费该凭据发布唯一执行 owner 与 ACTIVE，不独立增加可消费额度。跨所有者部分提交未知时保留原键、凭据及准备状态，重试不能另发 grant。激活须取得实际硬件编程、工作集及执行资格证据。配置 COMMITTED/desired 不等于已经 ACTIVE/effective。

#### 7.2 SERIAL_V1 基础分析式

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

分析优先使用实际可消费的 `Q+E_stop`，不能只用平均执行量或较小的 C 来低估高优先级超额对其他任务的干扰。公式属于针对本方案约束的分析框架，来源是带释放抖动和阻塞的固定优先级分析；实际判定器还须证明平台路径符合这些假设。[E01](../16_Integration.md#rt-source-e01)

**适用限制：**单作业内固定 CPU、独立或已正确建模的任务、约束截止期、无未建模自挂起、有限到达包络、可证明阻塞和费用归属。延迟抢占、嵌套资源链、多次阻塞、任意相位服务器或跨 CPU 同步依赖如果不能保守归入该模型，必须使用经过核验的扩展分析，不能直接套式判 PASS。

利用率、平均空闲率或多核总容量只作必要预筛。超出 D、不收敛、分析工作量耗尽、存在未知干扰或父级供给不足，均不授予严格保证。

#### 7.3 端到端设备期限

设备工作流单独定义输入起点和物理输出终点，计算入口、各段就绪/执行、通道等待、驱动提交及设备完成的总界。每段使用相容的时钟和上游输出抖动；不能把若干不相容的局部平均值相加。

设备不提供可验证完成界时，只能声明软件阶段的上界或软实时工作流。软件入队、MMIO 写出、DMA 描述符消费、设备动作完成和持久 FLUSH 分别记录。

#### 7.4 在线激活与迁移的过渡期

新旧稳态任务集分别通过与其执行模型匹配的分析（SERIAL 为 §7.2，DAG 为 §7.5），不足以授权在线切换。新增、退出后复用、参数/服务替换及迁移可能把旧任务已经造成的等待与新任务首释放叠加；删除旧合同不退还已经消耗的时间。

首版没有通用过渡分析器时，只允许在完整时间影响集合的**共同静止边界**生效：所有受影响的既有保障 CPU 作业已经完成，没有在途、延迟就绪、已受理待释放事件或未建模残留执行；必要完成/恢复及外部义务仍由不变、已证明的供给承担。必须核对原有将来释放、服务相位、原预算窗口与新合同首释放兼容，且全部边界检查/提交工作量已计入。新首释放在激活前明确约定；既有相位、期限和已受理事件不能顺延、丢弃或暂停以人为制造静止。

没有满足条件的共同边界时 `DEFER/REJECT`，不以仅被修改任务完成代替全集合条件。启动前尚无被承诺作业时可以作为显式初始边界。共享域合同若由 §7.1 的既有包络完整覆盖，可保留证明并不进入需要排空的时间影响集合，不要求无关合同停机。

后续若支持非静止生效，须单独验证过渡分析器：覆盖每个在途作业原绝对 deadline、保守剩余需求及最坏停止工作、已发生干扰、旧释放/服务/父域供给相位、新首释放以及共享域变化，直到证明进入新稳态。仅检查总利用率或某一个窗口的需求是必要预筛，不能代替完整充分判据。

复核反例（抽象时间单位，非 CyxiaOS 实测）：旧高优先级 H1 为 `Q/T/D=4/10/4`，低优先级 L 为 `3/20/8`，均在 `t=0` 释放。两任务稳态界为 4、7，均通过。H1 在 `t=4` 完成退出，新 H2 以同样参数在 `t=4` 首释放，新稳态界仍为 4、7。但 L 尚余 3、H2 需 4，两者都须在 `t=8` 前完成；窗口 `[4,8)` 只有 4 单位供给，需要 7。t=4 激活必须拒绝。按原固定优先级运行，L 会到 t=11 才完成。此反例见 RT-T41；本包数学核算不代表该用例已在内核运行。

#### 7.5 PARALLEL_DAG_V1 的匹配分析与联合准入

扩展候选先采用固定映射静态 DAG，配合经核验的节点/阶段释放和逐核供给分析。每个节点的最早/最迟就绪窗口由可信作业起点、前驱完成与发布成本推导；每核分析还须覆盖已有串行任务、其他 DAG 节点、必要服务和父级供给空窗。某核具有足够周期总量，不能证明恰在其节点就绪后提供了所需时间。任一循环依赖的界必须由匹配方法保守收敛，不能手填互相假定的局部 PASS。

合同至少冻结图及代码身份、节点最大可消耗 CPU 包络、依赖/发布/汇合成本、总工作量 W、关键路径 L、最大并行度 M、节点放置、逐核/worker 供给及相位、IRQ/同步/共享域干扰、正常及停止储备、分析器版本与适用假设。W/L 必须按实际允许的消费包络定义；若运行时允许把剩余预算分给任意节点，分析须覆盖最坏分配，不能只填较小节点 WCET。

在同速核、统一时间单位且作业从就绪起只有 `D-J` 时间窗口的简化模型中，`L <= D-J` 和 `W <= M*(D-J)` 只作必要预筛。即使二者成立，固定节点放置、前驱相位、竞争、供给缺口或发布成本仍可能使作业不可行。不得用 `C/p`、多核总利用率或单独的最长路径通过结果替代充分判定。针对连续独占同速核和全局贪心 DAG 派发推导的上界，也不能直接用于本候选的固定节点映射或共享供给。[E04](../16_Integration.md#rt-source-e04)[E05](../16_Integration.md#rt-source-e05)

F02/F12 的一次准入事务同时消费串行、并行及服务集合的充分分析，以及 §7.1 的共享域和 §7.4 的过渡期证明。多个核不能各自使用同一份共享余量；已有证明仅在可验证的不受影响包络内保留。分析失败、不收敛、未绑定或超出适用假设时，严格激活关闭；有界软实时原型可按自身范围继续。完整输入、算法候选及失败规则见 [并行合同 §4](F12_Resource_Ledger.md#par-4)。


> 原 V0.30.3 条款：`14-F02_CPU-.md:971–981`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="par-1"></a>

### PAR §1 目标与配置边界


本合同为同一个实时 CPU 作业的多核计算建立明确扩展路径。`SERIAL_V1` 的单作业并行度 1 是基础模型的分析前提；它不限制 CyxiaOS 的系统核数、普通应用线程数或不同实时任务之间的并行执行。

`GENERAL / RT_SOFT / RT_STRICT` 描述保障模式；`SERIAL_V1 / PARALLEL_DAG_V1` 描述实时执行模型。两者正交。`GENERAL` 普通应用保持原有调度语义；`RT_SOFT + PARALLEL_DAG_V1` 可开展预登记的有界原型；`RT_STRICT + PARALLEL_DAG_V1` 仅在该模型的充分分析和实际配置证据成立后启用。原型成功不自动改变严格支持状态。

所有 CPU 保持统一架构地位。DAG 的节点放置或服务预留是当前合同的供给约束，不授予核心新的控制权限，也不形成永久控制核。F02 是唯一最终派发权威，F12 是唯一可消费资源账本，F13 承担原生授权；应用并行库只能提交已授权的合同与工作，不能自行赋予实时优先级、CPU 预留或完成真值。


> 原 V0.30.3 条款：`14-F02_CPU-.md:982–998`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="par-2"></a>

### PAR §2 工作负载选择与方案比较


应用所有者应提供实际周期或到达间隔、截止期、工作总量、依赖关系、允许平台及失效处理。单核可在已证明供给内满足期限的负载优先使用基础合同；需要内部并行才能满足目标期限或工作量的负载，应在 RT-PAR0 登记为优先扩展切片。不得在没有工作负载证据时宣称并行必然更快，也不得因基础串行闭环尚在建设，就无限期后移并行合同设计。

| 候选 | 收益 | 必须处理的代价 | 本修订处置 |
|---|---|---|---|
| SERIAL_V1，多个独立任务并行 | 每任务供给和响应界清晰 | 单个作业受单核计算能力限制 | 保留为基础配置 |
| 固定节点映射、有限静态 DAG | 可表达单作业内依赖和多分支；部署范围明确 | 节点释放窗口、固定映射及逐核供给必须联合分析 | 首个并行候选 |
| 专属供给下的并行 DAG | 分析可使用更强供给假设 | 必须实际保证相应连续供给；不能从 vCPU 数推定 | 方法比较，独立 Profile 才可采用 |
| 动态 work stealing / 任意迁核 | 有机会改善利用率 | 分支放置、迁移、缓存和供给关系动态变化 | 后续扩展，不由首个候选自动开放 |
| 任意多线程程序直接标为 RT | 接口表面简单 | 未知依赖、锁、挂起与动态创建难以匹配模型 | 不作为严格准入路线 |

并行模型中的总工作量与关键路径具有不同意义：前者约束总体 CPU 需求，后者反映依赖链的最短可能完成时间；增加核数不能消除串行依赖。相关研究提供方法比较依据，具体调度假设和供给模型仍须与 CyxiaOS 实现匹配。[E04](../16_Integration.md#rt-source-e04)[E05](../16_Integration.md#rt-source-e05)


> 原 V0.30.3 条款：`14-F02_CPU-.md:999–1029`（SHA-256 `8fe676edc57a3374664299b5880c55b0fc86de1ce2246ef93db2b2b5b5689c3b`）。

<a id="par-3"></a>

### PAR §3 有限静态 DAG 合同


#### 3.1 受保护身份和有限容量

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

#### 3.2 依赖、内存与就绪

节点执行为有界、不自挂起的 CPU 计算，允许按已分析策略被抢占。前驱尚未完成时节点不进入 READY，worker 不占用核自旋、睡眠等待或借同步 I/O 等待前驱。跨设备异步阶段继续由独立 WorkflowContract 表达，不把设备等待隐藏在节点 WCET 或串行响应式中。

结果必须先按冻结的内存序和唯一写入者规则发布，再形成可信前驱完成事实，最后使后继具备就绪资格。没有依赖边、允许同时执行的节点须有可核验的读写集合不冲突证明；需要通信时使用已登记、计入上界的发布/获取协议，不用共享自旋等待绕过节点限制。图无环和有限不能单独证明没有数据竞争。前驱计数、重复通知、完成发布与后继入队须有线性化责任；重复或旧代际事件不能重复减少依赖计数、重复取得租约或执行节点。汇合必须消费全部必需前驱的可信事实；可选/条件分支不由运行时任意省略，若未来支持条件图须另行冻结其完成语义与分析。

图检查可在受理慢路径以与已冻结节点/边上限相容的有界工作量进行。热路径只处理已登记容量内的就绪和完成项；最大扇出、入队步骤、更新计数与发布成本计入 CPU 和延迟包络。队列满不得丢失已受理义务；进入合同约定的停止/失败与独立恢复路径，并保留应处理的事实。


## R7.12 现行工程关联

同一任务/线程组承担 RT 与 GENERAL；准入试验不要求已有 ACTIVE。普通线程并行不受 SERIAL 作业内宽度限制；PAR 固定图的专项合同不等同普通 graph/Gang。

原 RT 用例责任关联：RT-T01, RT-T03, RT-T04, RT-T05, RT-T06, RT-T07, RT-T08, RT-T10, RT-T11, RT-T12, RT-T15, RT-T16, RT-T17, RT-T20, RT-T26, RT-T29, RT-T30, RT-T31, RT-T32, RT-T33, RT-T34, RT-T41, RT-T42, RT-T43, RT-T45, RT-T46, RT-T47, RT-T48, RT-T51, RT-T52, RT-T53, RT-T54, RT-T55, RT-T56, RT-T57, RT-T58, RT-T59, RT-T60, RT-T61, RT-T62, RT-T63, RT-T64, RT-T65, RT-T66。既有语义锚：F02-D1.1, F02-D2.1, F02-D3.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。

历史源码定位已保留原相对路径并去除不可解析链接；提交未核实标 UNBOUND，不声称当前分支存在这些历史符号。见 r712_schema.historical_source_locators（46 条）。
