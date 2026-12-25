## F02 Agent 实体、进程管理与统一状态感知调度

**R7.10 唯一实施入口（2026-12-25）**：本册与 16 §17、17/18 R7.10 共用 r710_* 机器索引及原专业规范。r78_*、r79_* 为历史追溯；早期章节保留原合同及修订过程，若索引/阶段/观测口径有歧义，以 R7.10 明确条款为准。实际平台、符号、参数、Registry、Judge UNBOUND；运行 NOT_RUN。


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
