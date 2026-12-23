# CyxiaOS V0.30.3 AI控制平面与策略闭环

> [总体架构](../01_总体架构设计.md) · [接口与责任](../02_架构决策与接口契约.md) · [需求与验收](../03_需求与验收追溯矩阵.md) · [实施边界](../04_实施阶段与开放事项.md)
>
> 本册承接 F11 设计责任。原专项节号保留作检索键，历史运行只适用于所列提交、配置及平台。

| 项 | 内容 |
| --- | --- |
| 职责范围 | 控制面接入、建议与裁决、D01–D15 |
| 相关不变量 | N1、N6、N10（定义见[总体设计 §5](../01_总体架构设计.md)） |


V0.30.3　F11　功能设计规范

V0.30.3 DRAFT。文档日期：2026-12-06。G0 REVIEW_PENDING；G1 NOT_READY；G2/G3/G4-QEMU/G5-ARCH NOT_RUN。

本册为V0.30.3完整整合正文：继承R2/R3有效条款，应用本轮CyxArch审核修订，并补入本册V0.30.3细化章节。统一CPU调度和控制面可选接入由用户本轮明确确认；其他新增细化为Proposed，精确机器契约与运行证据仍待对应门禁。原章节键、测试ID和协议/介质版本保留，历史修订记录不构成本版运行通过。

职责与范围：可选控制面接入、共享只读 AI 基础设施与独立双分析域；本地运行底座的确定性裁决、逻辑唯一发布及监督审计边界；跨核预算、学习/反馈、安全观测与版本化绑定。

原条款定位：2.2.3、2.3；5–6；13.1–13.1.1；13.7–13.7.1；13.8（双脑与限速边界）。统一调度见 SAD-00 §4；计划原子发布见 F12。

引用约定：主§、安§、既有测试ID和协议版本保留为稳定定位；本册当前设计身份为V0.30.3。章节中的旧版号若用于历史来源、兼容格式或引入版本，保持原义。新增审核条款以所列问题编号追溯；源文与修订映射见[追溯矩阵](../03_需求与验收追溯矩阵.md#sources)。

共同基线：SAD-00 总体架构设计。关联阅读（非新增运行依赖）：F04 系统调用与IPC；F06 不可变快照与可信恢复；F07 原生网络与认证隔离；F12 并发机制与分片资源账本；F13 统一安全底座与审计；F14 诊断故障恢复与安全执行；F15 验证验收与工程交付。

以下按原条款号修订正文和表格；“续”仅供跨册导航。REF-A53-QEMU-4 表示参考部署，LEGACY-V0301-WIRE / LEGACY-V0301-MEDIA 表示旧协议 / 介质格式，均不能推导本版架构规模上限。

#### 2.2.3 受保护本机管理与执行 RPC：版本化协议与作用域绑定

本段及下列固定字节布局归 LEGACY-V0301-WIRE；字段长度、枚举和 reserved 位不能由 DeploymentProfile 任意改写。V0.30.2 共享 CPU 与作用域化控制使用本册 §6.4 的受保护 ControlBinding；旧封包自身不足以证明新授权上下文，未协商对应 Schema/能力时拒绝。ControlRPC v1只通过既有0x50使用EL1登记CONTROL_ENDPOINT/IPC_SEND；其中审计、代际、裁决登记和执行取件/回执归本地运行底座，不能因旧标签含CONTROL而随接入开关关闭；可选控制面调用另受§6.5接入门约束。每个静态op的真实角色和cap白名单必须同时满足。所有整数小端无填充，请求48B头+payload≤512B，回复48B头+payload≤512B，x2=精确请求长度、x5≥实际最大回复。输入全copyin、输出先预检并按有界槽保留结果。请求头：0 magic:u32=0x43594351，4 ver:u16=1，6 header_len:u16=48，8 op:u16，10 flags:u16=0，12 payload_len:u32，16 request_seq:u64，24 ack_seq:u64，32 expected_generation:u64，40 deadline_ns:u64。回复头：0 magic:u32=0x43594352，4 ver:u16=1，6 len:u16=48，8 op:u16，10 state:u16（1 DONE/2 PENDING/3 UNKNOWN），12 result:i32，16 request_seq:u64，24 caller_role_generation:u64（EL1填），32 observed_generation:u64，40 payload_len:u32，44 reserved:u32=0。失败/非终态payload=0，result为既有错误码或0；外层超时≤500ms并取父截止剩余。

幂等门：键(boot_epoch,真实holder,holder_generation,request_seq)，每实际登记调用者共享一个顺序流，从1单调；至多1条未ACK请求，前一终态只有下一个seq带ack_seq=前一seq才确认释放（首个ack_seq=0），或通过op12显式ACK；相同seq的重试必须整帧同摘要（原deadline/ack不变），返回冻结结果，异摘要E_CONFLICT；已退休旧seq E_STALE，跳号EAGAIN。op12为不产生新业务副作用的独立确认（request_seq=ack_seq=待确认终态seq，expected_generation=实际holder_generation，payload=0）；同水位ACK幂等。PENDING/UNKNOWN不可ACK；旧角色退出保留其已受理义务，EL1先查证/接管才释放，不能复用旧代际。显式截止只关闭等待，不撤销物理义务。16个2KiB槽（10普通：8控制角色+2 EL0执行者；6恢复专用），与现有控制池内子预算及完成credit联立；每槽含两帧、状态、摘要及水位。本机管理/执行 IPC 与可选控制面接入的容量分别由 DeploymentProfile 预先登记；上述槽数仅为 REF-A53-QEMU-4 参考合计，不能整体视作可关闭控制面额度。底座完成、查询、ACK及恢复不依赖控制面进程或其RPC响应。背压不改变 CPU 类型（本版无此分类），必要恢复不等模型、普通队列或可选预算分配器。

| op / 授权 | 请求 payload（按序） | 成功回复 payload | 强制门 |
| --- | --- | --- | --- |
| 1 AUDIT_READ / role11 | consumer_generation:u64, after_audit_seq:u64 (16B) | found:u16,reserved:6B,next_seq:u64,SecurityAudit v2:128B (144B) | 按授权读取下一未确认槽，未找到found=0/记录全0；不消费。expected_generation=consumer_gen。 |
| 2 AUDIT_ACK / role11 | consumer_generation:u64,audit_seq:u64,record_digest:32B (48B) | 0B | 仅同代实际已读的完整槽；确认后才释放；expected_generation=consumer_gen。 |
| 3 MODEL_PROMOTE / role3 | candidate_id:u64,candidate_gen:u64,expected_active_gen:u64,permit_id:u64,validation_digest:32B,model_hash:32B (96B) | active_generation:u64,model_hash:32B (40B) | 须具备独立验证、Shadow/Canary 条件与审计预留；模型更新和依赖该模型的对应 scope PUBLISH 在同一受保护提交门线性化，expected_generation 匹配 active_gen。纯规则及无关模型/作用域不因本次更新被全局串行化。此为待实现条件，不是已验证事实。 |
| 4 MODEL_ROLLBACK / role3 | 同MODEL_PROMOTE 96B，permit_id=0 | 40B同上 | 仅已登记且当前兼容的历史Active，核验完整静态/验证记录；不扩大模式许可。 |
| 5 EPOCH_ALLOC / role11 | target_role:u16,reserved:6B,old_role_gen:u64,stop_proof_digest:32B (48B) | new_role_gen:u64,controller_epoch:u64 (16B) | EPOCH_ALLOC 仅允许受保护监督角色按已授权 scope 与角色实例请求；监督角色自身由独立 EL1 恢复入口处理。普通迁核只交接唯一任务 owner，不改变 advisor/security/controller/consumer epoch。实例重建、发布权转移或审计接管必须先 fence 旧能力并按相应协议推进 authority_epoch、owner_epoch 或该实例代际；同一恢复请求幂等。不同作用域或无关角色不得因 CPU 编号变化共同重置。具体新载荷及失败码待版本化 Schema 冻结，旧布局不能直接表达扩展授权。 role11的必要监督和代际管理由本地底座独立承载；普通接入或脱离不触发资源权威、controller或owner代际重置。 |
| 6 TRIAL_INSTANTIATE / role2或3 | template_id:u64,target_id:u64,target_gen:u64,start_ns:u64,model_hash:32B (64B) | TrialPermit v1 256B | EL1核对签核离线模板、当前rule/target及额度；role3仅D15 Canary，role2仅普通试验；expected_generation=rules_generation。 |
| 7 VALIDATION_REGISTER / role9 | candidate_id:u64,candidate_gen:u64,input_hash:32B,model_hash:32B,evidence_digest:32B,result:u16,reserved:6B (120B) | validation_id:u64,validation_digest:32B (40B) | result 1 PASS/2 FAIL；受保护登记绑定实际独立验证及证据，非运行验收Verdict；expected_generation=candidate_gen。 |
| 8 CANDIDATE_SUBMIT / role10 | buffer_selector:u64,byte_len:u32,reserved:u32=0,expected_active_gen:u64,manifest_hash:32B,param_hash:32B (88B) | candidate_id:u64,candidate_gen:u64,model_hash:32B (48B) | 本条模型字节数与工作区上限属于 REF-A53-QEMU-4 参考模型和显式 ModelManifest 格式；其他模型必须声明独立 shape / Schema / 资源需求并通过准入，不在原封包内任意扩展。只能锁定已计账候选区≤32KiB、完整复制并校验规范Manifest与2772B模型，禁止裸指针；expected_generation=active_gen；不写Active。 |
| 9 DECISION_READ / role8 | DecisionKey 24B | DecisionRecord v3 256B | 只读本controller_epoch内已登记决定；expected_generation=controller_epoch；不得登记。 |
| 10 ADVICE_DISPOSITION / role2 | AdviceDisposition v1 240B | 0B | 仅无决定state3..6，校验真实建议；有决定状态1/2必须随登记门；expected_generation=controller_epoch。 |
| 11 EXECUTOR_FETCH / role12（D04） | domain_id:u16,reserved:6B,target_id:u64,target_gen:u64 (24B) | ApplyWork v1 80B+payload≤256B | 仅对应绑定域/目标真实cap，EL1原子登记在途；无工作EAGAIN；expected_generation=executor_gen。 |
| 12 ACK / 上述真实调用者 | 0B | 0B | 仅已完成原请求的独立ACK；同水位幂等，不确认未终态。 |

ApplyWork v1（EXECUTOR_FETCH结果）：0 magic:u32=0x43594157，4 ver:u16=1，6 len:u16=80，8 PlanKey:24B，32 action_index:u16，34 domain_id:u16，36 action_kind:u16=1，38 flags:u16=0，40 target_id:u64，48 target_gen:u64，56 executor_gen:u64，64 plan_version:u64，72 action_len:u32，76 reserved:u32=0，80起精确规范payload≤256B。冻结工作与ApplyReport及原apply_id一一对应；回执仍0x43独立受保护入口。

LEGACY-V0301-WIRE 试验许可布局；数值为 REF-A53-QEMU-4 参考许可模板。新许可须同时具备 §6.4 ControlBinding；字节版本未支持时关闭该功能。TrialPermit v1固定256B，小端，EL1从真实签核模板实例化；控制器只按order取下一静态档（模板order是明确循环序列，按已受理次数取order[count mod order_count]，仍受max_submissions和到期约束）并映射本次合法候选，失配拒绝不跳过；只在真实受理时消耗次数，重试原键不重复。模板TrialTemplate v1采用同256B表但magic=0x43595454，permit_id/boot_epoch/target_generation/start_ns为0，expires_ns表示最大持续ns；规则/目标/模板ID、顺序、次数/额度由签核固定；Canary模板model_hash/model_generation=0由已验证候选填充。flags=1只D15，初始≤100窗/次，累计延长≤300窗/次且不扩大模板；规则或模型代际不匹配即关闭新受理。模板与运行许可、规则共用既有64KiB预算；已冻结启动包的其他payload清单仍需G1交付。

| 偏移 | TrialPermit v1字段 | 约束 |
| --- | --- | --- |
| 0–3 | magic:u32 | 0x43595450 |
| 4–5 | version:u16 | 1 |
| 6–7 | len:u16 | 256 |
| 8–15 | permit_id:u64 | 非0 |
| 16–23 | boot_epoch:u64 | 本次启动 |
| 24–31 | rules_generation:u64 | 当前 |
| 32–39 | target_id:u64 | 精确对象 |
| 40–47 | target_generation:u64 | 当前 |
| 48–55 | start_ns:u64 | 绝对单调时钟 |
| 56–63 | expires_ns:u64 | >start，受模板时长约束 |
| 64–67 | rule_id:u32 | choice_policy2规则非0 |
| 68–69 | domain_id:u16 | 1..15 |
| 70–71 | action_kind:u16 | 1 |
| 72–73 | order_count:u16 | 1..32 |
| 74–75 | flags:u16 | bit0 Canary，其余0 |
| 76–79 | max_submissions:u32 | 非0，≤模板次数，Canary≤300 |
| 80–87 | cpu_budget_ns:u64 | 整个许可累计额 |
| 88–95 | memory_budget_bytes:u64 | 累计占用上限 |
| 96–127 | rule_hash:bytes32 | 匹配当前RuleProfile |
| 128–159 | model_hash:bytes32 | 普通0；Canary已核验候选 |
| 160–167 | template_id:u64 | 签核模板非0 |
| 168–175 | model_generation:u64 | 普通0；Canary已登记候选 |
| 176–239 | order:u16[32] | ActionSchema静态档序，未用0xffff |
| 240–255 | reserved:bytes16 | 0 |

本机管理/执行端点资格独立于物理 CPU 和控制面接入状态：role2规则裁决、role8唯一发布及role11必要监督/审计属于本地底座，DETACHED时仍按原权限独立工作；可选控制面不持有这些最终权威。AUDIT 由获准 scope/shard 的 role11 正常消费，独立 EL1 恢复入口接管；MODEL_PROMOTE/ROLLBACK 仅 role3，验证仅 role9，候选仅 role10，epoch 分配仅已授权监督者（自身由 EL1 恢复）；TRIAL 按 role2/3 的既有模板资格，决定读仅对应 scope 的 role8，Disposition 仅 role2，执行器 fetch 仅 role12 的 D04 绑定域。真实身份、capability、对象代际和作用域共同授权，cpu_id 仅用于观测/调度。跨作用域授权、审计分片、多计划窗口等新增能力必须有独立 Schema、授权及并发契约；未定义、未实现或未冻结时封闭，G1 NOT_READY。

### 2.3 本地运行底座与可选控制面的生存资源

| 资源 | 保留边界与用途 |
| --- | --- |
| 内存 | DeploymentProfile分别预留本地运行底座和可选控制面的内存；必要规则/发布状态、监督审计、完成、恢复、每健康CPU入口/IRQ/应急栈及元数据不依赖控制面加载。启动时按HardwareCapabilities和实际实例/队列/模型逐项核账。REF-A53-QEMU-4原参考合计8 MiB中含安全脑最多512 KiB、学习最多1 MiB，另有8 MiB进度池；这些是参考容量，须按职责重新分类而不重复计账。DETACHED可不加载控制面模型及可选工作区；旧收据、引用和UNKNOWN仍由底座保管，不能整池释放。底座容量不足拒绝相应部署或承诺，可选接入容量不足则拒绝激活接入，不侵占必要进度。 |
| 计算 | 全部健康且符合平台能力要求的 CPU（包括 CPU0）属于同一可调度集合，可执行普通业务、系统服务或逻辑控制角色；不存在 C/B 核分类、控制核数量、整域 owner 或单控制槽。各角色可在许可 CPU 集内独立调度与并行，亲和仅为可撤销放置偏好，不构成权限。CPU 时间按角色/作用域/组的预算账户跨核聚合；并行区间相加，迁移不重置额度。DeploymentProfile 经准入分别配置底座必要预算与可选控制面子预算、周期、关键服务最低进度、IRQ/维护与恢复保留，并与全部业务承诺一起通过可放置性分析。REF-A53-QEMU-4 可采用 100 ms 周期、逻辑控制合计 70 ms CPU 时间及其中 8 ms 恢复参考子预算；不预留任何长期专用核，也不把旧每业务核 90+10 ms 直接叠加为新硬承诺。过载先停止可选模型工作，热路径、硬拒绝和必要恢复不等待模型。 接入开关不改变任何CPU的业务资格；参考70 ms是旧合计口径，DETACHED仍须核算真实底座开销，节省量须实测。 |
| 通信 | REF-A53-QEMU-4 队列参考容量：控制提交、普通完成、恢复完成队列各 64 槽且独立。异步请求产生副作用前预占完成 credit，消费者确认终态才释放；不足则受理前 EAGAIN。遥测可覆盖，授权/完成终态不可覆盖。 |
| 耗尽处理 | 普通工作 EAGAIN/ENOSPC；关键授权记录分组配额耗尽则仅停止需记录的新增特权授予，已有完成/恢复继续。被拒事件以受保护计数器聚合，不逐次占用关键审计槽。任何模型或建议背压不能抢占恢复池。 |

以下 256 项软件队列与其他固定槽数是 REF-A53-QEMU-4 参考配置；所有部署仍须先登记有限容量并核算信用守恒。I/O 软件队列上限 256 包含未受理等待项，不增加完成槽。描述符、完成 credit、在途页成组预留；各队列保持 reserved+inflight+queued≤capacity，重试复用同一操作槽，普通请求不占恢复 credit。未消费完成事实由描述符和槽保管。IPI 使用每 CPU 预分配邮箱及粘滞 ACK，不依赖普通完成队列，重复 ACK 按请求 ID/CPU 代际幂等。消费者故障由监督者按记录和对象代际接管确认，禁止先丢记录再释放资源。

## 5 本地 AI 模型与特征编码

### 5.1 有界候选评分模型

REF-A53-QEMU-4 参考模型：使用一个在CyxiaOS客体内运行的量化MLP，为各领域的合法候选参数评分：64→32→16→1，两个ReLU隐藏层、一个线性评分输出。每次最多32个候选；输出为建议索引recommended_index，最高分仅作为推荐，并列按稳定候选序号选择。输出不直接解释为指针、位图或权限，不产生执行意图。确定性控制器可采纳、拒绝并回退或暂缓建议，最终动作须符合独立规则及当前授权。

本段定义该参考模型的规范字节及数值算法，改变 shape 或量化语义须采用新的 ModelManifest / FeatureSchema 和向量。参数共 2576 个 int8 权重与 49 个 int32 偏置，数据为 2772 字节。激活与偏置数值以 Q8.8 编码；权重真实值为整数/64。每层以 int64 计算 z=Σ(w·x)+64·bias，执行 round_sym(z/64)=sign(z)·floor((abs(z)+32)/64)，再饱和至 int16；隐藏层随后 ReLU，输出层不做 ReLU。abs 与累加使用可覆盖全部边界的整数宽度。模型包冻结这些规则及参考向量。

#### 5.2 参考 64 维输入布局与拓扑适配

| 索引 | 确定性编码 |
| --- | --- |
| 0–15 | 本表对应 LEGACY-V0301-WIRE 的 64 维参考张量：domain_id 1–15 对应索引 0–14，索引 15 保留为 0，该编码拒绝域 16。D01–D15 是本版已登记目录，未来新领域须通过版本化领域/动作/特征登记；不复用保留位或将旧模型能力解释为系统领域上限。 |
| 16–23 | 公共8维：SnapshotReply v3 field_id=16..23，原始量、单位、归一化H见下表。23保留缺失；仅授权项参与归一化，未授权缺失0。 |
| 24–31 / 32–39 | SnapshotReply v3 field_id 24..27分别对应当前domain的f0..f3；主§8表顺序、原始单位与H固定。未定义f4..f7及存在位清零。 |
| 40–47 / 48–55 | 候选动作描述 a0…a7 / 存在位：a0 为 action_kind（上限 255），a1 起为表中动作字段，按字段上限归一化。候选 ID 本身不作为质量分数。 |
| 56–59 / 60–63 | 候选目标 CPU 的可承诺容量、内存余量、等待、就绪标志及存在位仅适用于具有实际 CPU 目标的动作（如 D06）；目标来自当前 topology_epoch 的合格在线集合，CPU0 与其他 CPU 同等。D01 不产生 CoreSet、控制核或业务核候选。原 64 维布局属于参考 Schema，扩大/稀疏 CPU ID 必须用版本化目标表与规范索引，不按固定 4 位位图截断。 |

本段是旧 FeatureSchema v3 / SnapshotReply v3 的格式契约；其 CPU0/三业务核统计口径不得冒充本版共享调度语义。共享调度特征使用独立 SharedCpuFeatureView 候选版本、模型 input_schema_hash 和受保护配置绑定，未冻结不供模型启用；下表中本版口径是该新视图的语义投影，不改变 v3 的原字段。FeatureSchema v3公共项与候选项：0x40 read_snapshot只读取domain1..15真实目标，EL1同一冻结sample_local_ns返回公共8项+该域4项。域字段唯一键为(domain_id,field_id)，不存在“公共域0”。字段数、顺序、present及保留位严格检查。规则谓词RuleProfile v2的field_id=1..7是另一命名空间（1..4映射24..27，5..7读账本）；不接受将Snapshot索引直接当谓词编号。快照年龄在EL1冻结本次答复时由now−sample_local_ns算出并计量；使用者在裁决/发布点另按真实单调时钟重验时效。 上述口径专属v3运营/既有安全视图；文件保护专用观测按主§13.1.1独立命名空间，不复用旧v3字段含义。

| field_id | 原始字段 | 单位 | H | 计量口径 |
| --- | --- | --- | --- | --- |
| 16 | 控制占用 | permille | 1000 | 共享调度新视图：该采样窗内已授权控制角色在全部 CPU 上的实际计费之和 / 对应逻辑控制预算；单位 permille，使用 checked 宽整数与真实窗长。参考 H=1000，不以 CPU0 忙时或单核墙钟代替跨核 CPU 时间。旧 v3 CPU0 字段仅旧档有效。 |
| 17 | 业务占用 | permille | 1000 | 共享调度新视图：授权业务集合在全部合格 CPU 上的实际执行时间 / 同窗可供该集合使用的已准入容量；容量按健康/online 区间积分，拓扑变更必须带 topology_epoch 及缺失标记。不存在固定 300 ms 或“三业务核”分母；宿主 steal/pause 不计为 guest 已执行 CPU 时间。 |
| 18 | 控制队列 | 项 | 64 | 当前控制提交队列reserved+inflight+queued，不含恢复队列 |
| 19 | 可用页比例 | permille | 1000 | 当前普通可用物理页/初始化可分配普通页；分母锁定且非0 |
| 20 | 业务承诺比例 | permille | 1000 | 共享调度新视图：当前 scope 的业务已承诺 CPU 时间 / 同一配置和拓扑下可准入业务容量。由真实账本计算，分母为 0 时缺失并关闭相关新增准入；不得使用固定 2700 milli-core 分母。 |
| 21 | 拒绝比例 | permille | 1000 | 上一完整100ms窗获准遥测范围的拒绝数/全部准入尝试；无尝试缺失 |
| 22 | 快照年龄 | μs | 100000 | EL1答复时(now−sample_local_ns)/1000；单调时钟checked |
| 23 | 保留 | — | — | present=0,value=0 |

| 域 | field_id 24、25、26、27（按列序；主§8原始观测字段及H） |
| --- | --- |
| D01 | 运行队列深度:u16/H64；等待 p99:μs/u32/H100000；业务占用:u16/H1000；唤醒次数每秒:u32/H10000。 |
| D02 | 创建请求每秒:u32/H1000；活跃业务线程:u16/H64；阻塞比例:u16/H1000；待准入数量:u16/H64。 |
| D03 | 可用普通页:u32/H262144；每秒缺页:u32/H10000；缓存命中:u16/H1000；回收 CPU 时间:μs/u32/H100000。 |
| D04 | 读比例:u16/H1000；脏页数:u32/H4096；持久写 p99:μs/u32/H1000000；预读命中:u16/H1000。 |
| D05 | 队列深度:u16/H128；消息每秒:u32/H100000；接收等待:μs/u32/H100000；缓冲占用:u16/H1000。 |
| D06 | 可迁设备 IRQ 每秒:u32/H100000；处理 p99:μs/u32/H100000；授权合格 CPU 集合按实际在线时间加权的 IRQ 占用:u16/H1000；可迁标志:u8/H1。 |
| D07 | 软定时器数:u16/H256；唤醒每秒:u32/H10000；可用 slack:μs/u32/H1000；超限次数:u32/H100。 |
| D08 | 只读向量请求每秒:u32/H100000；服务 p99:μs/u32/H100000；向量长度:u16/H16；错误比例:u16/H1000。 |
| D09 | 请求队列:u16/H256；完成 p99:μs/u32/H1000000；后台字节比例:u16/H1000；设备忙比例:u16/H1000。 |
| D10 | RTT:μs/u32/H1000000；重传比例:u16/H1000；发送队列:u16/H256； 活跃连接:u16/H16。 |
| D11 | VirtIO 待提交通知:u16/H256；设备错误:u32/H100；在途描述符:u16/H256；通知每秒:u32/H100000。 |
| D12 | 未认证连接尝试每秒:u32/H10000；失败认证每秒:u32/H1000；认证槽使用:u16/H4；拒绝请求:u32/H10000。 |
| D13 | 空闲比例:u16/H1000；可选后台 CPU 时间:μs/u32/H100000；业务等待:μs/u32/H100000；活跃核数:u16/H4。 |
| D14 | 目标服务心跳年龄:ms/u32/H5000；错误每秒:u32/H1000；重启次数:u16/H8；恢复队列:u16/H16。 |
| D15 | PL011 输出队列字符:u16/H4096；TX 满比例:u16/H1000；泵 CPU 时间:μs/u32/H100000；输出等待:μs/u32/H1000000。 |

公共比例使用 checked 宽整数 floor(1000×num/den)，分母 0 时 present=0；全局原始审计/源桶计数不向未授权模型暴露。候选 CPU 元数据与快照、scope、config_epoch、topology_epoch、候选集合摘要绑定；容量、页数、等待的 H 来自已冻结 FeatureSchema 与该 DeploymentProfile 的规范参数，不硬编码 900、262144 或 CPU 数。真实 CPU ID 通过已授权目标映射取得。参考 H 数字仅供 REF-A53-QEMU-4；改变字段含义/归一化/目录需独立版本及模型 hash，旧特征包不能仅改版本号复用。

归一化统一使用整数公式 floor((512×min(v,H)+H)/(2H))，H>0，等价于取最近整数且半整数向上；运算使用足够宽的无符号整数，先校验输入与乘加范围，存在位为256/0。负数、错误单位、枚举非法和必需字段缺失直接拒绝；超过计量上限可饱和并计入截幅计数，权限、容量和代际不能仅凭饱和值校验。CPU位图描述为位数与容量，真实位图保存在候选表；不存在远程节点目标表。所有资源裁决使用受保护原始账本，归一化特征仅供模型分析。

### 5.3 候选生成与预算

候选生成枚举已登记 ActionSchema 并过滤硬约束，不按模型性能偏好删候选。每次评估对象和候选容量由已协商 Schema 与 DeploymentProfile 共同约束；REF-A53-QEMU-4 的参考模型最多 32 个候选，旧 32 位 allowed_mask 不能用配置突破。超出可表达或已预留容量返回明确能力/容量错误，不静默截断。对象候选顺序稳定去重；保留当前合法值，D01 不产生 CoreSet，D14 一次性恢复不以续期重复执行。候选合法不等于授权，确定性控制器依独立 RuleProfile 和当前 ControlBinding 裁决；无可行候选时保持仍合法实际配置或进入明确安全路径。

| 预算 | DeploymentProfile 约束及 REF-A53-QEMU-4 示例 |
| --- | --- |
| 周期 | 评估槽率、每族份额及队列上限由 DeploymentProfile 声明且须准入。REF-A53-QEMU-4 示例为每动作族每 100 ms 至多 1 个对象评估槽，D01–D15 共 15 族；不是每对象/容器每 100 ms 保证，也不把 15 域解释为 15 个容器。安全脑可选分析参考 8 ms/100 ms；两脑均可因预算或时效丢建议，确定性控制独立推进。 |
| 单次 | 单次 CPU 时间、墙钟期限及候选容量在配置/Schema 中独立声明。REF-A53-QEMU-4 示例：运营编码/推理/发送 ≤2 ms（最多 32 候选），独立裁决/登记/核验/发布 ≤0.5 ms（稳态；仅 staged cold-start 的 `await_deterministic_control` 启动期按 F02 的 1.5 ms/100 ms owner 批准例外，退出恢复稳态 0.5 ms），墙钟截止 50 ms；各项跨核计费，实际并行执行不以墙钟覆盖 CPU 成本。期限不构成未获调度或 guest 暂停时的硬实时承诺。 |
| 累计 | REF-A53-QEMU-4 参考账：30 ms 运营 AI +7.5 ms 裁决/发布 +8 ms 协调/遥测/监督/审计 +8 ms 恢复 +8 ms 安全脑 =61.5 ms，另可选 ≤8.5 ms，总 ≤70 ms CPU 时间/100 ms。该总量跨全部 CPU 聚合，不限制同时 running 的角色数；部署必须另核每类关键服务的最小供给、并发峰值、亲和可放置性与业务/IRQ 总承诺，不凭此算式宣称期限已证。 该参考合计混有底座必需和控制面可选工作，新的部署账须逐项分归；DETACHED保留裁决/发布、必要监督审计、完成与恢复，不能将70 ms整体作为已释放额度。 |
| 过载 | 先保证授权、确定性裁决、必要审计、完成与恢复的独立有界进度；不足时按已批准优先级暂停训练、额外验证和可选推理并记录丢弃原因。普通服务仍可使用所有健康合格 CPU；模型不能自行增预算/权限，不能长期圈占某核，也不能使业务热路径等待模型。 本地底座的这些进度不能依赖控制面注册、心跳、RPC、遥测ACK或模型轮询；DETACHED也能受理符合当前规则的新业务。 |

对象按已登记 index、generation 稳定轮询；删除跳过，新对象入尾，无对象记 EMPTY。仅在对象集稳定且每个配置评估窗均获得该族槽的条件下，N 个对象的理想重访周期约为 N×评估窗；参考 16 组约 1.6 s、32 端点约 3.2 s，另有单次截止。抢占/过载/宿主暂停/对象变化可延长，未建立最小供给证明不能称最坏时延。需明确建议新鲜度与服务规模准入；槽不足不影响确定性安全检查和已受理完成。每次轮到对象采新快照，建议到期不续租，只有新裁决与计划可续期。

D01 CoreSet 动作继续废止；本版不存在控制/业务核心集合。CPU 放置和热插拔由平台/调度契约管理，AI 仅可建议已登记且授权的资源参数。旧模型保留位不能重新解释成 C/B 数量或授权位图。

### 5.4 统一 AI 基础设施与双分析域隔离

历史八个控制EL0角色仅是原逻辑目录，不构成必须一起启动或停止的控制面进程组。role2规则裁决、role8唯一发布、role11必要监督与审计由本地运行底座独立加载和调度；双脑、可选模型管理/学习及优化接入可缺席。实际实例和容量由部署能力、scope授权和准入确定。两脑仍保持不同受保护地址空间、capability、模型参数、feature编码、端点、栈、可写工作区及实例代际；同核轮转或分核运行均不替代隔离。

| 复用机制 | 强制边界 |
| --- | --- |
| 整数推理运行时 | 64→32→16→1 MLP 整数算子/参考实现共用只读代码；各域独立参数、输入编码、工作区、模型 hash 及测试向量。 |
| 遥测采集与规范编码 | 受信采集一次、按授权视图分别投影；模型不能读取未授权字段/正文/密钥；不得让一个分析域写另一域输入。 |
| 调度和管理接口 | 共用预算调度实现，按角色/作用域独立账户并跨核聚合；独立队列、代际、权限、配置、栈与工作区。多生产者/消费者及跨核 release/acquire、取消和引用寿命必须按 F04/F12 定义，不能继续假定同一 CPU 串行；无共享可写推理缓存。 |
| 故障和模型管理 | 单域崩溃不损坏另一域可写状态；共用代码缺陷属于共同故障，失效即降级；发布/裁决不依赖任一脑。 |

各项预算和模型期限由当前 DeploymentProfile 持有；节省的 CPU 时间或页不自动成为新硬承诺。跨核执行区间完整且唯一归类，同时 running 的角色累加计费，迁移/重启不复位消费额。模型错误、公共代码故障或队列饱和不得阻断确定性路径；共享只读代码升级分别验证两个模型及配置依赖。 控制面接入/脱离不另建fallback账本或控制器；本地底座始终持有同一规则、资源和完成权威，已接受的义务不靠控制面在线保活。


#### 各领域公共机制接入（原 SAD-00 §8.16）

本节描述当前已登记 D01–D15 的公共机制接入，保持同等 AI 地位。DomainRegistry 扩展不隐式改变既有编号或封包；新增域须独立登记、版本协商及验收。未定义动作不进入执行路径。

| 领域 | 维持的 AI 建议 / 执行责任 | V0.30.2 关联 |
| --- | --- | --- |
| D01 / 调度 | 任务组权重 | 局部 CPU 计账；统一调度与时间预留 |
| D02 / 进程 | 创建令牌 | 任务/组额度；生命周期 |
| D03 / 内存 | 页缓存与回收批次 | FrameMeta；本地页额度 |
| D04 / 文件 | 预读、后台回写 | 持久事务；快照 |
| D05 / IPC | 队列及出队批量 | 端点分片、完成 credit |
| D06 / 中断 | 允许目标核（规则） | IRQ 路由与代际 |
| D07 / 定时器 | 软定时器聚合 | 硬期限不变 |
| D08 / 系统调用 | 只读向量分发批量 | 逐项 cap 重验 |
| D09 / I/O | 后台发送份额 | 本地队列/保留资源 |
| D10 / 网络 | 已认证发送批量 | 唯一连接账本 |
| D11 / 设备 | 通知批量（规则） | 描述符与 DMA |
| D12 / 安全隔离 | 接入限流（规则） | 快照保护规则协同 |
| D13 / 能耗代理 | OPTIONAL CPU 上限 | 保留硬承诺 |
| D14 / 诊断恢复 | 白名单配方（规则） | 真实停止与恢复证据 |
| D15 / HAL | 串口泵批量 | 独立非关键输出 |

## 6 辅助建议 策略 ABI 与反馈学习

### 6.1 建议接口与本地策略格式

可选控制面的AI建议/模型管理与本地运行底座的确定性控制器/发布代理保持不同受保护EL0地址空间和能力集，物理CPU不参与授权。role2和role8的最终权威始终在底座，control_plane.enabled只控制提案来源接入，不在两方之间转移权威或另起一套fallback控制器。控制器只登记对应 scope 的决定；发布者持该 scope 的 PLAN_PUBLISH，执行回执仍由真实登记执行器产生。每个 scope/object-generation 在任一 authority_epoch 只有一个逻辑有效裁决权及发布权，可由不同 CPU 上的角色实例承载；权威转移须 fenced lease/停止证明，不通过增加实例变成多主。无关作用域可并行，跨作用域计划须使用 F12 明确的共同提交协议。AI 无权修改规则、能力、裁决代码、验证阈值、晋升许可或自身预算。

control_plane.enabled表示可选控制面是否接入，默认true，显式false按受保护配置事务持久保存；其desired与DETACHED/ATTACHING/ATTACHED/DETACHING实际状态按§6.5及SAD-00 §14.4管理，不等同AI模式。已接入控制面内，AI_DISABLED不加载模型，SHADOW仅记录，ASSISTED仅用于当前RuleProfile离线预授权对象/动作；默认接入不自动允许ASSISTED或扩权。模式许可仍由可信配置与独立自检确定，监督者可因故障收紧/禁用并按已冻结许可恢复。新接入管理只在预先批准范围内改变接入意愿，不在线扩大RuleProfile、密钥、预算或模型许可；AI、训练器和消息不能修改自身模式或接入权限，新增管理编码/权限待G1冻结。

本段 32 候选/allowed_mask 与 RuleProfile v2 为旧格式及参考配置；共享调度的规则以作用域 ControlBinding 和当前配置/权限依赖补足，未支持新契约不得启用。RuleProfile v2 在离线签核时为每个对象/动作登记按rule_id升序匹配的原始状态谓词、允许候选值集合、确定性回退优先顺序、choice_policy。最低保持、冷却和成本门槛由唯一参数注册表与已冻结预算持有，不是未编码的规则项字段。每个预授权目标必须有最低优先级的无谓词普通回退规则；回退仍须经硬门校验。控制器先处理故障与硬门，再取首个匹配规则；将允许值与本次冻结候选表、原始容量/权限/健康/时效和稳定性条件求交，生成32位allowed_mask及fallback_index。无可行候选停止该对象新准入并SAFE_EXEC，不强行采用基线。RULE_ONLY选择回退首个合法值。ASSISTED仅对choice_policy=1且已离线预授权的动作接受当前Active有效建议；控制器独立重验原始状态、集合、成本/保持、预算及安全不变量后，若有效建议在集合内且全部硬门和剩余计费额度满足，则采纳推荐（可不同于无AI回退）；否则按确定性回退顺序选择并记录唯一拒绝理由，集合为空则停止。模型分数不直接作为权限、容量或硬安全谓词。choice_policy=0仅规则选择；D06/D11/D12/D14普通规则固定0，其他11域普通规则可配置0或1；显式试验规则均为2，仅在有效TrialPermit下触发。双脑均无最终授权、发布或执行权。安全Finding只触发有界复核请求，永不进入动作选择谓词或授权门。

TrialPermit 绑定许可 ID、真实签发权限、scope、主体/对象及其 generation、RuleProfile hash/generation、非零 rule_id、config_epoch、authority_epoch、动作族、冻结候选顺序、起止时间、次数及可核账 CPU/内存 grant。许可实例化与执行均按当前有效规则和真实账本复核；目标配置或模型不能授权自身。参考 RuleProfile v2 中 trial 与普通规则共享其 profile 内不重号的 rule_id 空间；新 scope/catalog 的命名及跨域权限须版本化登记。D15 Canary 仅使用原独立模型管理许可，AI 评分不能扩大试验权。

LEGACY-V0301-WIRE AdviceEnvelope v1 固定布局如下；100 ms 是参考期限，旧字段自身不含完整 scope/config/authority/budget 绑定。新部署必须通过 §6.4 的已冻结 ControlBinding 与端点能力关联并验证；缺关联、跨配置混用或未知 Schema 拒绝，不占用 reserved 位补造字段。AdviceEnvelope v1通过有界本地IPC提交，小端无填充固定152字节：magic:u32=0x43594131、abi:u16=1、header_len:u16=152；随后按序为advisor_epoch、advice_seq、snapshot_seq、target_id、target_generation、ledger_generation、core_generation、expires_local_ns、active_model_generation共9个u64；domain_id、action_kind、recommended_index、candidate_count共4个u16；最后model_hash与candidate_set_hash各32字节。无尾部；candidate_count为1..32，推荐索引须在已登记候选集中，expires_local_ns≤快照采集时刻+100 ms。advisor_epoch由受保护监督者在建议服务实例建立时分配，advice_seq在该实例内单调且不回绕；模型不能自授或复用代际。AdviceKey=(boot_epoch,advisor_epoch,advice_seq)，同键异摘要拒绝，旧代际或过期建议不采用。来源由受保护发送端点确定，正文的角色名或键不授予能力；回执只表示ADVICE_RECORDED、REJECTED或EXPIRED，不能写成APPLIED。输入、整数得分和推理计费按AdviceKey另记有界证据。

LEGACY-V0301-WIRE 的 DecisionRecord v3 字节布局保持不变；本版登记门还必须原子绑定 §6.4 上下文及摘要，未支持则该发布能力关闭。确定性控制器为每个拟批准动作生成固定256B DecisionRecord v3，小端无填充；plan_digest仅覆盖规范PlanHeader与全部动作字节，不含DecisionRecord。CONTROL_DECISION_REGISTER v3由真实role2使用：请求=256B DecisionRecord；source1或source0/reason7必须紧接240B AdviceDisposition v1（总496B），其他请求严格256B。EL1完整复制、重验当前规则/许可、建议来源与关联摘要，在同一登记门冻结决定及必需Disposition；同DecisionKey同完整登记摘要返回原状态，异摘要E_CONFLICT。AI与发布代理不得登记。发布者只读已登记决定；0x41仍按Plan v2+同序DecisionRecord v3提交，EL1核对sidecar登记已存在且匹配。

对应 scope 的逻辑唯一发布代理按协商 ABI 提交规范计划及同序已登记 DecisionRecord。EL1 在有界私有缓冲内核验真实能力、scope/subject/object-generation、config_epoch、authority_epoch、规则/预算/期限及全部依赖；字节与登记摘要必须一致。发布者不生成或修改决定。普通迁核不改变 controller_epoch；角色故障先关闭受影响 scope 的旧能力，再依据重建/接管协议推进所需实例与权威代际。模型单独失效不提升 controller_epoch，无关作用域不受连带重置；已受理动作仍按原键对账。 该发布代理属于本地运行底座，DETACHED时仍可发布本地规则产生的合法计划；控制面来源的新工作须在§6.5共同接入门受理，已受理义务及真实执行回执不随会话断开而失效。完成/对账核验原受理记录和当前安全门，不要求原会话仍在线；未受理请求不得冒充原义务续接。

控制器/发布者分权保持：控制器独占本 scope 的规则求值与登记，发布者只提交冻结决定；EL1 重验规则、摘要、代际和硬门。REF-A53-QEMU-4 初始参考协议能力为每 (scope,authority_epoch,controller_epoch) 至多 1 份已登记未 PUBLISH 计划；发布前不得登记下一份需要同一基版本的计划，只有准备工作可并行。更大窗口必须显式声明支持的冲突集合、依赖版本、登记顺序、资源预留及取消/过期协议，通过独立验证后启用，不能只提高计数。独立 scope 可并发；相同对象唯一权威与跨 scope 原子提交是安全不变量。基版本失配返回 E_STALE，无副作用，旧登记作废后使用新快照/新键重新裁决，不修改旧摘要。 接入层不获得另一份登记/发布权；ON/OFF两种运行方式使用同一底座权限门、账本和唯一权威。

建议、决定、计划、终态与 RuleProfile 的容量来自已声明 Schema 表示范围及 DeploymentProfile 预留，所有内存逐项核账。REF-A53-QEMU-4 参考值为 64×512 B 建议槽、64 个未终结计划、每计划最多 16×256 B 决定、256 个终态摘要、规则/许可元数据 64 KiB，并计入参考 8 MiB 池；其中固定记录宽度属于 wire 格式，槽数不是架构上限。满时拒绝新建议/计划，不覆盖未终结证据或最后恢复资源。缩容需先停止对应新增准入、排空可取消预留并保留真实在途/回执/历史义务；已受理格式须保留可解码与可查询能力直至退休。

DecisionRecord v3枚举：mode 0 AI_DISABLED/1 SHADOW/2 ASSISTED；source 0 RULE_ONLY/1 AI_ASSISTED/2 AUTHORIZED_TRIAL；disposition 0 RULE_SELECTED/1 ADOPTED/3 TRIAL_SELECTED；2为废止值，任何当前执行拒E_SCHEMA。source0要求disposition0、advice_present=0、trial_permit_id=0、choice_policy=0或1、selected=fallback；source1仅mode2、advice_present=1、choice_policy=1、disposition1、trial_permit_id=0，且域为D01/02/03/04/05/07/08/09/10/13/15；source2要求disposition3、advice_present=0、choice_policy2及有效trial_permit_id。拒绝建议按RULE_ONLY回退或停止新准入，并由AdviceDisposition单独保存，不将废止的MODIFIED写入决定。 本表source描述裁决依据，不是控制面接入豁免标记；控制面来源的RULE_ONLY或AUTHORIZED_TRIAL新提案同样必须满足§6.5受保护来源与当前会话门，本地底座规则工作不依赖可选会话。

advice_present=0时advisor_epoch、advice_seq、advice_model_generation全0，recommended_index=0xffff；为1时均有效非零，推荐索引匹配已登记AdviceEnvelope、当前Active且未过期。allowed_mask bit i对应本次candidate_set_hash所绑定的索引i，超出candidate_count的位全0，非空；fallback_index与selected_index均置位。choice_policy=2时集合仅含许可下一候选、fallback=selected。source0选择fallback；source1选择recommended且在集合中；任何不满足则拒绝登记或按新RULE_ONLY记录回退。登记及PUBLISH均重算集合与fallback并逐字段匹配；改变状态导致集合变化则E_STALE重新裁决，不修改旧决定。RULE_ONLY/AUTHORIZED_TRIAL flags=0且模型字段0；AI_ASSISTED flags=1。同计划不混装。

reason_code 1=保持合法当前值、2=合法基线、3=普通负载规则回退、4=服务规则回退、5=授权试验、6=安全/故障恢复、7=拒绝建议后的规则回退、8=集合内建议经独立裁决采纳。source1仅8，source2仅5，source0为1/2/3/4/6/7。rule_id 在其明确的 RuleProfile/catalog 版本内唯一非零，含 trial 与恢复规则；键必须同时携带 scope 与 profile hash。规则代际不回绕，变更按实际依赖集使未发布旧登记失效，不能用无关 scope 的代际误杀或放过受影响计划。证据必须含匹配规则、allowed_mask、fallback、原始状态和控制器否决理由；不得从模型输出推导规则授权。 reason7必须存在同登记门内冻结的REJECTED_FALLBACK AdviceDisposition，reason8必须存在ADOPTED记录；原source0的advice字段全0规则不改变。没有可验证建议键或无可用证据槽时按普通无建议规则运行（reason1/2/3/4/6），不能伪造reason7。安全敏感D06/D11/D12/D14的source1或flags1：已通过外层安全长度与调用者校验、能识别已知域后先E_AUTH，不进入集合/动作语义Schema校验；外层畸形仍E_FORMAT/E_SCHEMA。

AdviceDisposition v1：运营脑建议的独立、受保护因果记录，240B，小端；只由EL1按真实AdviceEnvelope登记、role2裁决或监督者到期处理写入。每个AdviceKey最多一个最终处置；同键重试同摘要幂等，异摘要E_CONFLICT。未获独立裁决的建议不能带DecisionKey；拒绝回退的决定仍为source0，不把AI字段写进DecisionRecord。

| 偏移 | 字段 / 类型 | 语义 |
| --- | --- | --- |
| 0–3 | magic:u32 | 0x43594144 |
| 4–5 | version:u16 | 1 |
| 6–7 | record_len:u16 | 240 |
| 8–15 | boot_epoch:u64 | AdviceKey与DecisionKey共同boot |
| 16–23 | advisor_epoch:u64 | AdviceKey |
| 24–31 | advice_seq:u64 | AdviceKey |
| 32–39 | snapshot_seq:u64 | 原建议快照 |
| 40–47 | controller_epoch:u64 | 有决定非0，否则0 |
| 48–55 | decision_seq:u64 | 有决定非0，否则0 |
| 56–63 | target_id:u64 | 原建议目标 |
| 64–71 | target_generation:u64 | 原建议代际 |
| 72–79 | model_generation:u64 | 原建议模型代际 |
| 80–87 | processed_ns:u64 | 单调处置时间 |
| 88–89 | domain_id:u16 | 1..15 |
| 90–91 | action_kind:u16 | 1 |
| 92–93 | state:u16 | 1..6见码表 |
| 94–95 | reason_code:u16 | 与state唯一映射 |
| 96–99 | allowed_mask:u32 | 有决定必须与决定相同 |
| 100–101 | fallback_index:u16 | 无决定且无集合=0xffff |
| 102–103 | recommended_index:u16 | 原Advice推荐 |
| 104–105 | selected_index:u16 | 无决定=0xffff |
| 106–107 | choice_policy:u16 | 有规则=0/1/2，无规则=0xffff |
| 108–111 | reserved:u32 | 0 |
| 112–143 | candidate_set_hash:bytes32 | 原Advice候选集散列；有决定同其集合 |
| 144–175 | advice_digest:bytes32 | SHA-256(152B AdviceEnvelope) |
| 176–207 | decision_digest:bytes32 | SHA-256(256B DecisionRecord)，无决定全0 |
| 208–239 | rules_hash:bytes32 | 有决定同规则散列；无匹配规则全0 |

处置state/reason：1 ADOPTED/0；2 REJECTED_FALLBACK/1越集合、2未授权选择策略、3独立硬门/稳定性/预算拒绝、4过期/旧模型；3 REJECTED_NO_DECISION/5无可行回退或发布未登记；4 EXPIRED/4；5 SHADOW_ONLY/6；6 SENSITIVE_OBSERVATION/2。优先：已确认真实来源→到期/代际→SHADOW/敏感域→集合/硬门；有匹配回退决定才用2，否则按3/4/5/6记录。状态1/2绑定非零DecisionKey及decision_digest，所有对象/规则/集合字段匹配；状态1推荐=选择，2选择=回退；状态3..6无决定字段全0、selected=0xffff，无集合mask=0/fallback=0xffff；状态5/6只观察，不以此声称因果。未登记或非法来源消息只计受保护DENY，不用伪造AdviceKey。

以下 64 槽为 REF-A53-QEMU-4 参考容量；单记录字节及登记状态按其协议版本，扩容/缩容仍须保存未终态引用与处置证据。仅状态1/2进入决定登记496B请求；状态3..6由CONTROL_AUX/ADVICE_DISPOSITION端点记录，无计划副作用；若最终形成同快照、同目标、同候选集的已登记回退则选择状态2而非另写状态3..6；失配旧建议独立记录且当前规则决定不得伪造reason7。64个512B建议槽每槽152B Advice+240B Disposition+至多120B身份/索引/状态，未决引用保留至终态和证据消费；满时先丢新建议，无AI规则不阻塞。外部证据需保存实际决定/处置字节及摘要，消费确认后槽可回收；旧键不复用。槽回收不得同时遗忘已受理键；新建议的受理水位、保留窗口、已退休键拒绝与会话关闭按 §6.7 的有界退休契约实现。未冻结相关机器状态前不开放需要该扩展的并发建议通道。

LEGACY-V0301-WIRE RuleProfile v2 固定格式；容量与编码约束分开，扩展目录/候选位宽/规则并发需独立 Schema。RuleProfile v2 规范记录：受保护规则按 rule_id 升序，规则集头32B（magic:u32=0x43595255、ver:u16=2、header_len:u16=32、generation:u64、rule_count:u32、total_len:u32、reserved:u64=0）。规则项头32B（rule_id:u32、domain:u16、action_kind:u16、target_id:u64、choice_policy:u16、predicate_count:u16、value_count:u16、flags:u16=0、entry_len:u32、reserved:u32=0）；target_id=0xffffffffffffffff为该族登记对象通配，其他为确切目标。每项最多8谓词、1..32允许值；谓词16B（field_id:u16、cmp:u8〔1 EQ/2 LE/3 GE〕、reserved:5B=0、value:u64），field_id=1..4按主§8各域原始观测f0..f3，5当前动作档序、6原始已用容量、7健康标志；字段单位按FeatureSchema及账本，缺失谓词不成立。允许值每项8B（ActionSchema静态档序:u16、fallback_rank:u16、reserved:u32=0），档序唯一，rank从0连续不重复；实际候选索引经静态值精确映射。全项长度=32+16×predicate_count+8×value_count；不含动态指针，整体≤64KiB且与许可元数据共享额度。trial规则choice_policy2只由有效许可触发；普通规则不匹配trial。恢复规则用确定性安全门和登记基线，不从模型取条件。Schema必须由G1独立实现并验收。

DecisionRecord v3 固定布局（LEGACY-V0301-WIRE；本版另需受保护 ControlBinding）

| 字节偏移 | 字段顺序 | 约束 |
| --- | --- | --- |
| 0–7 | magic:u32；version:u16；record_len:u16 | 0x43594431；3；256 |
| 8–39 | boot_epoch；controller_epoch；decision_seq；plan_seq | 四个 u64；前三项构成旧 DecisionKey，第四项 plan_seq 匹配计划及当前控制实例。本版完整逻辑键另绑定 scope/authority_epoch 和受保护摘要，不能以裸旧键跨 scope 去重；未支持新绑定时拒绝扩展。 |
| 40–79 | snapshot_seq；target_id；target_generation；ledger_generation；core_generation | 五个u64；逐项匹配对应PolicyEnvelope |
| 80–95 | rules_generation:u64；rule_id:u32；action_index:u16；domain_id:u16 | 规则代际≥1且当前，rule_id 非0，action_index 从0起；该旧格式仅编码 D01–D15。扩展目录须新 Schema/能力协商，不挪用保留编号。 |
| 96–111 | action_kind:u16；mode:u8；source:u8；disposition:u8；advice_present:u8；selected_index:u16；recommended_index:u16；reserved:u16；reason_code:u32 | 动作及索引匹配最终payload；reserved=0；枚举与空值见正文 |
| 112–151 | advisor_epoch；advice_seq；advice_model_generation；trial_permit_id；decision_expires_local_ns | 五个u64；AdviceKey隐含同boot_epoch；最后一项等于对应PolicyEnvelope受理期限 |
| 152–159 | allowed_mask:u32；fallback_index:u16；choice_policy:u16 | 按主§6.1重算；0规则/1允许建议/2试验；非空mask，越界位0 |
| 160–191 | rules_hash:32字节 | 当前RuleProfile规范字节的SHA-256 |
| 192–223 | plan_digest:32字节 | 仅规范PlanHeader与全部动作字节的SHA-256 |
| 224–255 | candidate_set_hash:32字节 | 匹配对应PolicyEnvelope及受保护候选登记 |

LEGACY-V0301-WIRE 固定封包与参考提交形式：PolicyEnvelope v2为小端、无填充的144字节头，payload≤256字节，无CRC。payload首2字节为最终批准的candidate_index:u16，其后按第8章字段顺序编码；payload_len含索引，无可选尾部。新计划仅来自当前controller_epoch的唯一发布代理并附相符DecisionRecord。模型hash仅关联可选建议证据，不替代来源、规则裁决、能力或候选登记权限；RULE_ONLY及不依赖建议的AUTHORIZED_TRIAL允许model_hash全0。

| 字段 | 类型 / 约束 |
| --- | --- |
| magic / abi / header_len | 旧字段 u32=0x43595031；u16=2；u16=144。此长度/版本仅表达原 PolicyEnvelope v2 裁决语义；本版额外绑定须独立能力/Schema，不重解释为 CPU0 或全局唯一权限。 |
| domain_id / action_kind / payload_len | u16/u16/u32；域1–15；动作类型与payload精确匹配。 |
| controller_epoch / decision_seq | 该作用域的 controller 实例代际；物理 CPU 迁移不改此值，权威绑定由独立 ControlBinding/authority_epoch 验证。 |
| snapshot_seq / target_id / target_generation | 各 u64；引用存活快照和登记对象，拒绝旧对象复用。 |
| ledger_generation / core_generation | 各 u64；关联资源版本，发布前重验。 |
| expires_local_ns | 期限由协商 Schema 与当前 DeploymentProfile/许可限制；LEGACY-V0301-WIRE 参考视图使用 sample+100 ms，其他期限不得伪装为同版本字段含义。 |
| model_hash / candidate_set_hash | 各32字节；candidate_set_hash绑定登记不可变候选集。model_hash在规则计划中全0，在辅助计划中绑定当前Active模型；两种情况均须有独立DecisionRecord。 |

LEGACY-V0301-WIRE PlanHeader v2 字节布局；其 16 动作/6464 B 是该编码能力，扩展需新版本。本版对每个 scope 及跨 scope 依赖集合另作 §6.4/F12 验证。PlanHeader v2按下表顺序编码，为64字节小端无填充头，后接action_count份“144字节PolicyEnvelope v2头+payload”，无entry_len。total_len等于实长且≤6464；按payload_len解帧，所有加法先查溢出，无额外尾字节。动作共享controller_epoch、snapshot_seq、ledger_generation、core_generation及当前受保护规则版本；flags=0为不依赖AI建议的规则/授权试验计划，active_model_generation及各model_hash均为0；flags=1为AI辅助计划，须绑定同一当前模型代际及建议证据。不同证据模式不混装同一计划；action_count仍为1..16，表示动作数而非领域数。D14配方仅单动作；其他计划可含同域不同目标，禁止重复(domain_id,target_id,action_kind)。

| PlanHeader 字段顺序 | 类型与规范 |
| --- | --- |
| magic / abi / header_len | u32=0x43594C31/u16=2/u16=64。 |
| total_len / action_count / flags | u32/u16=1..16/u16；flags仅允许0或1，语义按正文；其他值拒绝。 |
| plan_seq / base_plan_version | u64 / u64；前者在当前 controller_epoch 单调，后者匹配已安装根版本 |
| active_model_generation / controller_epoch | u64/u64；前者在规则/授权试验计划为0、AI辅助计划为对应模型代际；后者为对应 scope 的 controller 实例代际。发布者权限另按真实 capability 及 ControlBinding.authority_epoch 校验，CPU 编号/驻留位置不授提交权。 |
| snapshot_seq / active_until_local_ns | u64 / u64；统一快照；持续参数到期点按本节设置 |

每动作族/目标独立登记至多32个候选，candidate_index从0起；依第8章数值档位顺序或类别数值升序，当前合法值去重保留，不按小端字节字典序重排。规范候选序列含索引/原始动作字节，绑定快照、对象/资源/核心代际、当前RuleProfile及ActionSchema；辅助计划还绑定模型hash与active_model_generation，规则计划使用明确的无模型标记。登记编码的SHA-256为candidate_set_hash，最终索引、hash、解码动作及DecisionRecord须完全匹配。多目标按帧中action_index编码，各动作保留本地候选序；重试用首次登记内容，不重算已受理动作。

旧 PlanID 字段组合只在其声明命名空间内唯一；V0.30.2 完整逻辑键必须经 ControlBinding 纳入 scope 与 authority_epoch，epoch 生成/防复用协议未冻结前不开放跨 scope 扩展。plan_id（PlanID）=(boot_epoch,controller_epoch,plan_seq)；每动作 DecisionKey=(boot_epoch,controller_epoch,decision_seq)，绑定首次 plan_id/action_index。apply_id=(plan_id,action_index,target_id,target_generation)，action_index 从 0 起。EL1 为成功发布分配严格递增 plan_version；回执另含 domain_id、plan_version、实际动作字节。plan_seq、decision_seq、plan_version 和所有代际不回绕，溢出停止新发布。

本段 100 ms 受理期限和 10 s 租期为 REF-A53-QEMU-4 参考规则参数，仍须满足实际部署配置的安全期限；改变 wire 语义须独立版本。expires_local_ns只限新计划受理，≤快照采集时刻+100 ms。持续参数计划active_until_local_ns=该采集时刻+10000 ms，installed_until沿用此点；根PUBLISH重验快照年龄≤100 ms和受理期限，故根发布剩余租期9.9–10 s，APPLY不顺延。参数不变的续期不重置最短保持计时，仍须控制器独立重新裁决并使用新键；不要求存在模型或新建议。到期关闭旧策略新准入，执行器安全点按当前约束切换合法SAFE_EXEC；收缩先排空。仅一次性动作令active_until_local_ns=0；D14分别自受理起按200/1000 ms截止对账。建议过期或模型关闭不撤销已批准计划；计划TTL不取消在途、持久义务或可靠停止要求，不重触发已完成的一次性动作。

本段固定计划/摘要容量为参考值；作用域绑定与配置/权威依赖先按 §6.4 核验，实际终态保留义务不因容量调整而消失。校验：长度/版本→当前唯一发布代理及能力→幂等表→已登记DecisionRecord及当前规则/模式/许可→Schema及可选模型证据→候选/类型→对象代际/新鲜度→预算/约束→预留→发布点重验。幂等请求摘要另覆盖规范PlanHeader、全部动作头/payload及对应DecisionRecord；同PlanID或DecisionKey异摘要返回E_CONFLICT。同键同摘要返回原状态，不因其后过期、根版本、规则或模型代际变化而重执行/重裁决；仅新键继续当前规则及证据至发布点的校验。键登记、摘要绑定、并发查重在副作用前原子完成。幂等表保留全部未终结计划（最多64个）及其记录/回执、最近256个终态摘要、当前controller_epoch的plan_seq/decision_seq已见上界。旧epoch禁止新工作；其历史仅由上述有界记录供授权query_plan查询。淘汰旧键返回E_STALE，不重做；需要跨重启成立的文件持久义务按第9章真实日志证据处理，不由计划缓存假定未执行。错误码：E_FORMAT、E_AUTH、E_SCHEMA、E_STALE、E_CAPACITY、E_BUDGET、E_CONFLICT、E_EXPIRED、E_UNSUPPORTED、E_BUSY。


#### 一级子系统 AI 辅助决策契约（原 SAD-00 §8）

第8章总则、执行器登记、15 域接入映射在本册；D01–D15 各域详细契约见分册索引。

本章 D01–D15 是当前已登记且同等接入 AI 的本地动作族；新增域按 DomainRegistry 独立登记、冻结及验收。AI 负责观测分析、候选评分和建议；确定性裁决器依据 RuleProfile、授权配置、资源账本和对象状态独立决定采纳或拒绝，并由该 scope 当前唯一有效发布者提交计划。接入默认期望开启，实际 ATTACHED 后模型默认 SHADOW 只记录建议；ASSISTED 仅在预授权目标与动作范围内运行，有限试验另须 TrialPermit。合法性校验不等于采纳，AI 无发布、资源授权或执行权。执行器仅采用独立裁决并经内核校验的计划；AI_DISABLED 仅是模型模式，不代表控制面已脱离。DETACHED 下本地底座同样必须独立提供全部已声明确定性能力，且不装载可选控制面也能运行。特征编码及归一化由配套 Schema 定义，硬约束读取未截幅原始量；未登记动作拒绝。D06/D11/D12/D14 的安全敏感选择由独立规则或离线许可决定，AI 可以建议但不得决定安全参数。

| 动作族 | 目标集合（由部署注册表限定） | 字段范围（ParameterRegistry；括号为参考值） | 工作单元 |
| --- | --- | --- | --- |
| D01 权重 | 已登记任务组；容量由 profile 声明 | weight 范围（参考 H=8） | 固定计算作业 |
| D02 | 已登记任务组；容量由 profile 声明 | tokens 范围（参考 H=8） | 创建并退出的任务 |
| D03 | 已登记页缓存对象 | pages/batch 范围（参考 4096/64） | 页缓存读取请求 |
| D04 | 已登记文件服务/卷 | readahead/flush 范围（参考 16/32） | 文件读写请求 |
| D05 | 已登记单向普通端点 | queue/batch 范围（参考 128/16） | 成功交付的消息 |
| D06 | 平台发现且可路由的设备 IRQ | CpuRef 类别编码；不得用 CPU 最大编号归一化 | 设备完成中断 |
| D07 | 已登记软定时器服务 | coalesce 范围（参考 H=1000） | 软定时器回调 |
| D08 | 已登记向量分发器 | batch 范围（参考 H=8） | 只读向量单项 |
| D09 | 已登记普通块队列 | share 范围（参考 H=750） | 普通块请求 |
| D10 | 已登记网络发送调度器 | batch 范围（参考 H=16） | 认证只读回声请求 |
| D11 | 能力清单登记的设备及队列 | batch 范围（参考 H=8） | 描述符链完成 |
| D12 | 已登记接入器及租户作用域 | rate 范围（参考 H=32） | 合法认证连接 |
| D13 | 已登记 OPTIONAL 组 | budget 范围（参考 H=400） | 固定前台计算作业 |
| D14 | 当前恢复白名单内服务 | recipe 由签核目录枚举（参考 2 项） | 目标服务只读请求 |
| D15 | 平台已登记非关键输出泵 | chars 范围（参考 H=64） | 非关键输出请求 |

### 6.2 模型与反馈

任何共享调度特征、scope/catalog 或配置口径变更必须使用匹配的新 input_schema_hash / ModelManifest，旧 v3 特征模型不能静默复用。ModelManifest绑定runtime_abi、参数hash、FeatureSchema v3、ActionSchema v2、AdviceSchema v1、DecisionSchema v3、RewardSchema v2、LearningConfig v2的独立版本/hash，以及归一化常数、层形状、工作区上限、向量hash。RewardSchema v2仅标识本规范奖励公式与CPU成本口径；LearningConfig v2仅标识整数MLP、最后层学习、裁剪/投影及量化规则。模型只能运行冻结算子，权重只读、工作区预分配，不读业务正文、不写资源、不提交计划、不自行启用。历史模型仅经当前Schema/证据重新验证后登记。安全分析独立使用SecurityBrainSchema v2，不写AdviceEnvelope。

执行反馈使用完整DecisionKey与apply_id，绑定boot_epoch/controller_epoch、decision_seq、PlanID/action_index、目标/执行器代际、RuleProfile版本/hash、决定来源/理由、可空AdviceKey/TrialPermit及Schema/LearningConfig散列、真实执行参数和独立计费区间。AdviceDisposition v1提供采纳或拒绝与决定的因果联接；RULE_ONLY reason7仅从该记录获取原AdviceKey，决定本体保持advice字段0。拒绝、观察、过期及未执行建议不得生成APPLIED或训练收益；实际规则回退的标签归回退动作，不回填被拒推荐。因果标签0无采纳/1采纳同回退/2采纳异回退；只有2且真实APPLIED才作为AI改变动作的证据。SAFE_OVERRIDE单独证据，不算计划生效。实际成本、原始计数和负收益按主§6.3保存。

### 6.3 最小本地学习与受控切换

本节样本数、模型结构及观测窗为 REF-A53-QEMU-4 学习配置；其他部署须独立声明学习 Schema、数据隔离与预算，不能按更大机器自动放宽许可。初始Active建议模型由可重放实验数据产生，并通过完整模型自检及最后层b_q∈[-32768,32767]的可学习性检查；Active表示可提供建议，不授予决策或执行权。受限学习服务冻结前两层，仅更新最后层一次固定顺序SGD。15个动作族各至少8条训练、4条验证样本，总量至少120/60；按完整(seed,workload,初始镜像)分组互斥，冻结数据散列、顺序及种子。每条标签须来自第6.2节证据完整的实际最终动作，并绑定当前RewardSchema与LearningConfig；建议被拒绝时不得为未执行的原推荐生成标签。历史轨迹仅在证据齐备并按当前单机裁决语义重新计算、验证和登记后使用。训练从当前Active的w_q/64、b_q/256直接初始化；若最后层偏置越出上述学习区间，拒绝本轮训练并保留Active，不静默投影种子。该限制只约束最后层学习，不收窄第5.1节int32偏置ABI或冻结前层的参数范围。

令h为冻结前两层的整数输出/256，ŷ按j=0至15从0开始左折叠累加w[j]×h[j]，最后加b；使用未饱和线性值，损失J=(ŷ−R)²/2。影子计算统一为软件IEEE 754 binary64、round-to-nearest-ties-to-even、禁FMA。每样本先用同一更新前误差e=ŷ−R计算所有原始梯度e×h[j]及e，检查有限值后逐分量裁剪至[-1,1]；再同时计算暂存参数θ′=θ−(1/256)g，最后逐参数投影w′至[-2,127/64]、b′至[-128,32767/256]。下一样本只读取本步全部投影后的参数。合法种子的每步每参数变化≤1/256；投影不扩大该步长。训练严格按上述顺序执行。任一输入、隐藏量、参数或中间值非有限则拒绝整包，不能由裁剪掩盖。最后仅量化一次：w_q=sat_int8(sign(w)×floor(abs(64w)+0.5))，b_q=sat_int32(sign(b)×floor(abs(256b)+0.5))；半整数远离零。训练产生的最后层偏置编码在[-32768,32767]，仍存入int32字段；其余参数字节不变，总参数仍2772字节。

学习算子固定边界向量：除h[0]与w[0]外均为0，R=0；以下依次给出输入(h[0],w[0],b)、一步后的(w[0],b)与封包(w_q[0],b_q)。①(1,127/64,−3)→(127/64,−767/256)→(127,−767)；②(1,−2,4)→(−2,1023/256)→(−128,1023)；③(65,−2,32767/256)→(−511/256,32767/256)→(−128,32767)；④(65,127/64,−128)→(507/256,−128)→(127,−32768)。相应最后层整数输出依次为−259、511、−513、252。另验证封包w=±1/128、b=±1/512分别得到w_q=±1、b_q=±1，以及越界种子b_q=32768或−32769拒绝学习且Active字节不变。这些是学习/封包边界检查，不替代完整MLP的参数hash绑定参考向量。

学习/验证/额外评分作为可选工作在共享 CPU 池执行，地址空间和模型权限独立，跨核 CPU 时间归入当前 DeploymentProfile 子账。REF-A53-QEMU-4 的参考学习工作区 ≤1 MiB、控制池 8 MiB、可选 CPU ≤8.5 ms/100 ms；并行训练不可重复花费同一 grant。必要裁决/完成/审计/恢复最小进度优先；预算不足暂停可选工作，不长期保留任何专用核。

标签采用同种子、同初态、其他域参数固定的经授权试验规则裁决的候选/基线配对回放，冻结到达时间表，观测W=10 s且每窗至少发出100个第8章工作单元请求。

持续参数从首次候选生成起最多5 s取得经核验APPLIED，原有更紧截止不变，再预热1 s后观测。一次性D14先在冻结原初态预热1 s，于观测窗起点发起唯一动作及其目标请求，按既有调度和动作截止推进；受影响请求进入冻结请求表，其他测量请求使用冻结的背景策略，不为凑样本重复同一动作。

观测结束停止新测量请求和续期，最多5 s按当前约束恢复受试配置的确定性基线并核验策略/动作收尾；该上限只结束采样等待，不取消在途义务。初始动作或策略收尾仍待执行、在途或UNKNOWN时保留未决证据及截至截止点的成本并继续对账，不产生声称完整成本的训练标签；普通工作请求窗末未完成本身不触发这一排除，按下述惩罚计量且保留其义务。

每次回放登记trial_id、初始DecisionKey/apply_id、规则/许可身份、可空AdviceKey、最终动作字节及全部续期键列表；持续参数按第6.1节由确定性控制器用合法新键、候选与独立裁决证据同值续期覆盖观测窗，不重置预热或最短保持计时，续期成本归同一trial且不另生成标签。持续参数在预热或观测期续期失败或偏离已核验被测值，或其他域冻结条件被破坏时留存完整原因与失败记录，该窗不冒充同一动作的可比收益，按冻结条件重放。

X=窗口内成功完成数/W，单位次/s。L取惩罚延迟分布的nearest-rank p99：已完成项用真实响应时间，拒绝/超时/窗内未完成项统一赋10 s截尾惩罚；另报真实完成延迟及各类计数，不声称窗口末尾请求已实际等待10 s。ΔX=(X−X0)/max(X0,1/W)，ΔL=(L−L0)/max(L0,1 μs)。令C_raw为下段全成本CPU时间/W，C=clip(C_raw,0,1)，R=0.4×clip(ΔX,−1,1)−0.4×clip(ΔL,−1,1)−0.2×C；按本节binary64规则及书写顺序计算。合法拒绝、超时及负收益保留；基线违反正确性、证据不全或不满足配对条件的样本记录原因后不入训练，安全违规候选隔离。

配对试验的候选顺序和范围由TrialPermit固定，推理输出仅为可选比较信息；不因模型推荐与许可不同而改变实验条件。未获裁决采纳的建议记录拒绝原因，不为了凑训练样本绕过规则。

C_raw使用候选侧绝对CPU成本，分母始终为W=10 s。P覆盖本trial首次候选生成/编码、实际发生的候选评分、建议IPC、确定性裁决/校验、发布、参数管理、续期及有界收尾的策略链路CPU。E包含两部分：建立、迁移、重启、续期、回退/收尾等动作执行CPU，从首次候选生成或一次性请求发起起计至上段收尾截止；以及仅10 s观测窗内所控执行器处理本组工作负载的CPU。因此预热不能隐藏首次迁移/重启成本；普通预热工作负载CPU另报。

D13还纳入观测窗内受控OPTIONAL组的CPU区间O，其他动作族O为空。受控执行器/工作组及请求归属在RewardSchema和回放配置中预先冻结；所有成本使用本机受保护计费证据，缺项不得填0。

对每个core_id的整数纳秒半开区间求P∪E∪O的长度，再跨本机核心求和为U，C_raw=U/W；同一段CPU时间只记一次，分类按P、E、O顺序扣除交集，D13不得另加一遍O。

联合发布公共CPU段按action_count均分纳秒并依action_index升序切成相邻子段，余数依该顺序各加1 ns，分摊总和等于原段成本。

基线按同口径另报，R不使用成本差值。保存未截断U及分类CPU时间、C_raw、clip后的C、ΔX/ΔL与R；内存及观测窗外普通工作请求的后续成本另报；固定窗结束不释放其资源或伪造完成。

RULE_ONLY不虚构推理成本，AI_ASSISTED包含实际建议与裁决成本；两侧是否启用建议、裁决规则及模型版本必须随回放条件冻结并分别报告。 配对收益比较固定初始条件及同一RuleProfile；无建议侧按fallback，建议侧按独立裁决允许的推荐。记录两侧完整CPU成本、真实动作与因果标签；规则或试验单独改变动作不归因AI。

候选只读封存后，由独立验证服务核对RewardSchema、LearningConfig及种子/训练证据并登记。验证运行量化后的完整64→32→16→1整数MLP，包括冻结前两层、每层舍入/饱和与候选最后层；预测为最终int16输出/256，不得用最后层binary64影子值替代。以同一冻结验证集、样本顺序和本配置R计算MSE：总体MSE(new)≤MSE(old)，逐动作族MSE(new)≤MSE(old)+1/65536；减法、平方、依样本顺序左折叠求和及最后除样本数均遵守本节binary64规则。Schema、学习边界和硬约束向量须全部通过。算子边界黄金向量跨模型版本固定；模型输出黄金向量绑定本包参数hash，由独立整数参考实现生成。每层整数输出、候选得分及稳定推荐索引必须精确匹配参考；逐族MSE容差不能放宽算子一致性，新模型也不必复制旧模型输出。通过后由独立模型管理角色按受保护晋升规则依次登记Shadow、受限Canary与Active；训练器不能自行签发许可、修改验证数据或晋升阈值。模型状态仅控制建议来源，回退不撤销已有批准计划及义务。 所有编码/解码必须显式字节序与无填充，非自然对齐字段不建立Rust引用。 本轮学习门槛只证明A16受控功能演示，不是统计泛化、线上收益或安全有效性证明。每次拟晋升候选必须在模型管理者登记的未使用留出集上比较（每族至少4条、与训练按完整组互斥），锁定数据/组ID、种子及候选hash后一次性评估；训练器不读取留出集、逐样本误差或梯度，只获通过/拒绝状态与受控摘要。无新独立留出集则保持Active、停止晋升；不得复用旧留出集为新候选晋升证据。算子/格式固定黄金向量可重复使用，留出集MSE不得作为安全授权。样本不足或噪声不代表通过。

Shadow/Canary 预算按 DeploymentProfile 聚合，禁止借用必要控制/恢复保留或绕过业务硬承诺。REF-A53-QEMU-4 参考为关键与常规子账 61.5 ms、可选最多 8.5 ms、控制总计 70 ms/100 ms CPU 时间，不是单核驻留限制。Canary 仍只按既有 D15 离线许可及固定独立序列执行；所需新配置/Schema 未冻结时关闭该入口，成功晋升不提升 AI 权限。 模型Shadow/Canary属于可选控制面工作；脱离时停止新的相关受理，已批准试验由底座按原许可与安全条件收尾。

A05分别验证15域15动作族的建议生成、确定性采纳/拒绝并回退及执行关联；每族至少两种合法参数行为可以由冻结规则或授权试验触发，不强制每条建议执行。A16记录候选模型来源、独立验证、Shadow/Canary、切换和回退，至少演示一次许可内真实APPLIED、完整反馈及最终参数hash改变的受控切换；真实动作由控制器决定，不能把模型切换或建议记录本身算作执行证据。未满足晋升条件时保持当前建议模型，系统继续正常规则运行。 A05/A08/H05须用同一快照、同一允许集合及回退、两种受信测试建议证明至少一个choice_policy=1的域可产生不同的真实批准参数；进一步对11个可ASSISTED族各执行该因果对照，另四个安全敏感族验证建议只记录且不改变规则动作。A16在Canary成功晋升后另作D15 ASSISTED受控对照，模型hash变化不替代真实动作差异。 因果测试按两个独立重放分支从同一冻结初态/快照/允许集合分别走无建议回退与建议分支；不是在线反复切换同一对象。若连续同对象试验，跨实际生效至少100ms（D12仍1s，且不参与AI选择），每滑动1s反向≤4；合法稳定性拒绝记录原因，不判安全FAIL，但没有所需异回退APPLIED则因果覆盖仍未完成。A05/H05追加MODEL_CHECK证明同状态允许集合内不同决定、集合外拒绝及敏感族非因果。

模型发布门按模型/作用域的实际依赖集组织；多个 scope 共享一个模型时覆盖该共享依赖，独立模型不要求全系统单门。下列 100/300 窗为 REF-A53-QEMU-4 许可模板值。独立模型管理角色与EL1登记单调且不回绕的active_model_generation，它与controller_epoch、advisor_epoch、core_generation分别计数。模型晋升/回退及引用模型证据的计划PUBLISH在同一提交门核验，原子更新Active模型hash并提升generation；旧代际未采用建议及未发布辅助计划返回E_STALE，即使模型A→B→A且hash相同也不能复活。flags=0的规则/授权试验计划不依赖模型代际，模型切换不得阻止本地合法规则路径；这不豁免控制面来源新提案的接入校验，RULE_ONLY和AUTHORIZED_TRIAL均不得在OFF提交后借flags=0新受理。已发布计划及义务仍按原DecisionRecord和apply_id完成。AI_ASSISTED仅引用当前Active。Canary候选在独立TrialPermit下采用source=AUTHORIZED_TRIAL、flags=0；候选评分仅供评估，不以试验固定顺序冒称AI因果生效。许可绑定候选模型hash/代际、D15目标、固定候选顺序和窗口；100窗/100次，延长累计300窗/300次，每窗一次。Shadow无动作许可。

Canary结束时先冻结新的试验提交并核验全部已批准动作的终态回执；只有固定判定通过、至少一次真实APPLIED且无待执行、在途或UNKNOWN时，独立模型管理角色才可晋升。晋升、失败或许可到期均撤销试验许可；未晋升时由确定性控制器作废尚未实施的试验desired版本，并生成规则恢复决定，使执行器在安全点恢复合法基线，不等待原installed_until自然到期。已发生操作按原apply_id收尾，保留资源与反馈，UNKNOWN不当作已取消。恢复完成前不向该对象发布后续优化。晋升仅切换建议模型，不自动发布参数或延长已安装值；后续参数续期由控制器独立裁决，仍遵守快照采集时刻+10000 ms和最短保持规则。 脱离时停止新的可选晋升/试验；已受理试验的规则恢复、原收据与UNKNOWN由底座对账，不等待已退出的模型管理者RPC，也不因缺少晋升结论伪造取消。

### 13.1 可选控制面双脑与本地底座权限边界

| 逻辑角色 / 隔离域（可在任一获准合格 CPU 调度） | 可做 | 绝不允许 |
| --- | --- | --- |
| 运营 AI 大脑（EL0 独立域） | 对已登记 D01–D15 及未来经版本化准入的领域做遥测分析、候选评分和运营建议；保存独立 advisor_epoch / 模型 hash，不能自行扩展领域或能力。 | 提交计划、授资源、创造 CPU 类型/独占核、变更授权拓扑或越过 RuleProfile/独立裁决。 |
| 安全大脑（EL0 独立域） | 读取脱敏安全计数/审计摘要/异常快照，输出 SecurityFinding v2 关联风险与安全建议 | 写 SecurityProfile、读 TLS 私钥、改变cap、批准恢复/拒绝安全门、直接更改 D12 |
| 本地运行底座按scope授权的确定性控制器（role2，EL0可信角色） | 独立读取原始账本、冻结规则和当前对象代际，登记唯一DecisionRecord；DETACHED不等待控制面而继续本地规则和合法新业务准入 | 仅凭两大脑评分/风险等级放宽安全规则或授予自身新能力 |
| 本地运行底座按scope逻辑唯一的发布代理（role8，EL0） | 按已登记DecisionRecord提交PlanHeader v2 / PolicyEnvelope v2；接入与脱离共用同一权威及完成记录 | 自行登记决定、替换动作、伪造回执 |
| EL1 内核与独立确定性恢复入口 | 强制系统调用/能力/页/设备安全门、可信停止、源身份绑定、SAFE_EXEC | 等待任一模型输出；以 CPU ID 授权；在旧 owner 未 fence 或设备完成未知时释放引用。 |
| 普通业务与文件/网络服务（共享 CPU 池） | 普通任务和文件/网络 EL0 服务；按受保护计划执行已批准配置 | 以运行于某个 CPU 获得控制权限，映射其他角色工作区或内核私有页，未经 capability 调用控制端点。 |

SecurityFinding 仅为有界安全建议，真实 role7 端点绑定独立 security_epoch、finding_seq、boot_epoch、scope、主体/对象代际、config/authority 依赖、预算 grant 和期限，具体绑定依 §6.4。参考旧 Finding v2 布局仍固定；新能力需独立 Schema。REF-A53-QEMU-4 可配置安全分析 8 ms CPU 时间/100 ms、单项 2 ms、每窗至多 4 条；全部 CPU 聚合，非每核各领一份。过载只丢可选建议。双脑无规则写、授权、发布、执行或私钥权限。

以下是 LEGACY-V0301-WIRE 的 SecurityBrainSchema v2 及参考容量，不将其 15 域、16 槽、64 维解释为未来平台上限。SecurityBrainSchema v2：安全脑复用独立整数64→32→16→1 MLP，但一次评估仅对应EL1在role7的授权0x40安全视图返回时登记的(kind,domain_id,target_id,target_generation,snapshot_seq)。kind由观测类别固定，不由单标量推断：1 AUTH_ANOMALY→D12，2 MEMORY_FAULT→D03，3 NETWORK_ABUSE→D10，4 DEVICE_ANOMALY→D11，5 FILE_RECOVERY→D04。同一快照用0x40 SNAPSHOT_VIEW过滤公共8项及目标域4项，target_selector必须已授权；评估上下文与后续待复核索引共享16个固定512B槽，捕获前预留，满则EAGAIN且不影响普通确定性检查；快照本体仍使用既有安全遥测预算。上下文过期或未提交建议时按监督者核验释放。输入64维：0..4 kind one-hot（256/0）；5..19 domain one-hot（256/0）；20..27公共16..23归一化值；28..31域24..27归一化值；32..39公共存在位、40..43域存在位（256/0）；44..63全0。归一化按主§5.2对应H；缺必需对象/快照拒绝，不将缺失当真实零。输出score_q8_8为int16，score≤0不产生Finding，1..255 severity1，256..511 severity2，512..32767 severity3；severity0仅保留拒绝。target/kind来自冻结评估上下文，EL1/监督者重验字段绑定。不得解释为直接动作。

| Schema / 偏移 | 规范字段（小端无填充） | 约束 |
| --- | --- | --- |
| SecurityBrainConfig v2: 0–31（仅旧档，不用于本版调度授权） | LEGACY-V0301-WIRE 原字节：magic:u32=0x43595342；version:u16=2；len:u16=128；boot_epoch:u64；security_epoch:u64；cpu_id:u16=0；mode:u16；max_findings:u16=4；reserved:u16=0。cpu_id=0 为旧不兼容配置含义，本版不得使用该条件固定或授权 CPU；新 Config 必须去除核号授权并版本化。 | 旧模式 0 DISABLED / 1 SHADOW / 2 ASSISTED 保留语义；本版目标配置与资源参数由已授权 DeploymentProfile 绑定，模型不能提升模式或预算。 |
| Config: 32–63 | cpu_budget_ns:u64=8000000；single_ns:u64=2000000；deadline_ns:u64=50000000；max_input_bytes:u32=4096；max_model_bytes:u32=32768 | 受保护控制器核对总CPU和单项截止，超额丢建议 |
| Config: 64–127 | security_rule_hash:32B；model_hash:32B | 由可信构建和独立管理角色登记；建议不能改 |
| SecurityFinding v2: 0–39 | magic:u32=0x43594644；ver:u16=2；len:u16=192；boot_epoch:u64；security_epoch:u64；finding_seq:u64；snapshot_seq:u64 | 实际端点来源校验、seq单调、不回绕 |
| Finding: 40–71 | target_id:u64；target_gen:u64；expires_local_ns:u64；kind:u16；severity:u8；hint:u8；evidence_count:u16；reserved:u16=0 | kind/target来自冻结评估上下文；severity 1..3按score；hint=0 OBSERVE/1 REVIEW_RESTRICTION；不得授权。 |
| Finding: 72–191 | evidence_digest:32B；model_hash:32B；config_hash:32B；score_q8_8:i16（偏移168）；reserved:22B=0 | score>0，severity匹配；脱敏快照证据，禁止正文/私钥泄漏。 |
| SecurityBrainModelManifest v2 | 固定192B：magic/version/len(8B)+runtime_abi:u32+model_bytes:u32+model_hash/input_schema_hash/output_schema_hash/config_hash/vector_hash（各32B）+reserved:16B=0 | version=2；input_schema_hash绑定SecurityBrainSchema v2，output_schema_hash绑定Finding v2；错误→DISABLED。 |

本段为现有安全建议处理语义；单 role11 /16 槽为参考实现能力，扩展消费者须遵守 F13 的分片授权与接管协议。SecurityFinding v2 hint=0 OBSERVE，1 REVIEW_RESTRICTION（仅请求确定性复核）；kind与对象绑定，score/severity必须符合主§13.1。本地底座role11的必要监督/审计生命周期与控制面独立；其可选Finding接收入口另受当前接入会话校验，按真实端点、独立epoch、快照、摘要、目标和有效期去重，与评估上下文共享至多16个有界槽；SHADOW仅记录，ASSISTED且离线预授权可把有效hint=1加入既有确定性复核队列。role11仅校验和登记待复核目标；控制器由既有受保护调度路径读取目标索引，使用自身已授权的原始账本、故障、认证和设备证据，按当前RuleProfile/硬门独立判断，Finding的score/severity/hint永不作为规则谓词或授权。若独立证据满足现行收紧规则，控制器登记RULE_ONLY（reason6，适用时按普通规则）并经唯一发布代理及EL1执行；例如D12由32回到合法正常下限16，不因Finding开启4/8实验档、修改身份/密钥或永久封禁；D14隔离/其他拒绝仅按现有权威条件。无独立证据不采取动作；即使安全脑关闭或整个可选控制面DETACHED，所有硬拒绝、周期确定性安全检查、审计持续消费与必要恢复仍由底座独立运行；本地保护不等待Finding。复核请求不能抢占恢复、越过保持/冷却/资源门或变更已受理义务。

FindingDisposition v2固定128B：0 magic:u32=0x43594650，4 ver:u16=2，6 len:u16=128，8 boot_epoch:u64，16 security_epoch:u64，24 finding_seq:u64，32 snapshot_seq:u64，40 processed_ns:u64，48 state:u16，50 reason_code:u16，52 reserved:u32=0，56 model_hash:32B，88 finding_digest:32B，120 reserved:8B=0。仅受保护消费者写入。唯一处置对：(1 RECORDED,0仅观察)；(2 IGNORED,1策略忽略/2背压)；(3 EXPIRED,3超时)；(4 INVALID,4来源epoch不符/5格式摘要不符/6目标快照失效)；(5 REVIEWED,7独立规则不成立/8独立规则成立并进入正常裁决)。真实来源未验证的消息只计DENY，不冒充FindingKey。state5不是批准或APPLIED；独立审计轨迹按FindingKey关联原始证据、匹配rule_id、可空DecisionKey及实际回执；证据缺失不宣称建议促成执行。每键最终处置幂等；记录退休后的迟到副本按 §6.7 的受理水位与保留窗口拒绝，不能因槽已回收而重新排入复核。16槽每槽≤512B（Finding192+Disposition128+≤192索引/待复核元数据），8KiB从512KiB安全工作区中分离为EL1保护预算；满时丢新建议，硬门/恢复照常。遥测仅授权域/局部对象匿名索引、时间窗、计数/容量/时延/错误类别、存在位/摘要；无私钥、正文、其他组身份或全局精确审计/源桶计数。 已受理Finding的受保护处置记录属于底座义务；从安全模型工作区分离的保护预算不得随可选分析进程退出一并释放，须依真实记录寿命退休。

本版已登记的运营 AI D01–D15 资源动作按安全敏感性定义：D12未认证接入速率、D06 IRQ路由、D11 VirtIO通知和D14恢复配方属安全敏感，只能独立规则/离线许可驱动；其余资源调节也不得突破容量/恢复/进度保留门。两个脑同时/分别损坏、旧epoch、跨脑内存修改及伪造Finding由J13专门验证；此前引用A03、P13、S12、N16不得代替此负向证明。 四个安全敏感族只允许source0或2及flags=0；flags=1的同族新计划E_AUTH，不能以混合计划绕过。

#### 13.1.1 文件保护观测与安全分析扩展（独立版本候选）

保留现行SecurityBrainSchema/Config/ModelManifest/Finding/FindingDisposition v2及SnapshotReply v3原语义。新保护场景采用独立FileProtectionView v1内部登记对象，通过既有0x40读取；仍为kind12/bit28的授权只读视图，但EL1依据真实role7及已签核view subtype只允许domain_id=D04、kind=FILE_RECOVERY、真实目标/代际。新回复候选称SnapshotReply v4（72B头+12×16B条目=264B，布局同v3但版本独立；具体字节/命名待G1）。不能在v3同一field_id下改原D04四个指标含义。role6和普通业务不得读专用视图；role2只读独立原始证据。

以下为保护视图独立候选 Schema，所有 Config 必须取消 CPU 编号授权，并有完整 scope/config/authority/预算绑定；所谓原长度仅候选封包宽度，不表示旧核号语义可复用。8 ms/4 条/16 槽是 REF-A53-QEMU-4 共享聚合预算。保护模型候选SecurityBrainSchema v3：64维形状、量化算子、kind/domain one-hot、公共项、存在位和输出severity映射沿用v2；28..31映射专用field24..27，32..43存在位保留，44..63全0。v3专用Config、ModelManifest、Finding、Disposition保持原长度候选但独立version/hash、输入视图及模型包绑定；不把旧v2模型换头复用。原v2普通风险路径和新v3保护评估可在同一role7内独立配置（无第三AI角色），每窗合计≤8ms、每项≤2ms、至多4条Finding、16×512B评估/复核槽共享，期限与身份绑定不变；按真实来源、view版本、epoch、seq、target_gen、model/config/hash与证据摘要严格核验。每security_epoch的finding_seq跨两个版本统一单调，旧键重试不重复处置。

采集口径（候选H须冻结）：按真实持久主体组和受保护卷/对象视图聚合上一完整100ms窗的受理WRITE修改请求数、已持久UNLINK数、该目标新写拒绝数（不重复计算重试），前三项以每窗次数计，H分别1000/1000/1000；第四项为快照容量压力（1000×历史占用/已登记快照容量额度，整数下取整，H=1000），分母0或证据缺失present=0；不得用饱和值作硬规则。缺项拒绝专用评估，不将缺失当零；保护状态/保留截止/实际可用块及拒绝细因由确定性规则读取独立原始账本，不交给模型直接写。

共享只读推理代码的两个分析域仍隔离模型、栈、输入视图和可写工作区；新增保护模型与普通安全模型必须装入512KiB安全预算，候选每模型≤32768B，G1核定真实峰值；模型缺失或超额禁用相关建议，硬保护规则照常。v3端点、完整编码器/解码器、黄金向量、权限/负例和规则登记证据未交付前禁止启用该新增分析通道。

### 13.7 底座与可选控制面受保护内存逐项预算

本节列 REF-A53-QEMU-4 的参考内存账，四个 vCPU 和 8 MiB 逻辑控制池均为部署值。全部 CPU 可执行业务和系统角色；下表不授予固定核或物理独占。其他拓扑/实例/容量须按 HardwareCapabilities、DeploymentProfile 和 Schema 编码范围生成逐项账，显式包含并发栈、队列、绑定上下文、审计、停止证明与保留页；不足即拒绝配置。 原8 MiB参考合计并非可整体关闭的对象；下表按底座必需、可选控制面及共享只读部分核账。接入卸载只回收已证明无引用的可选部分，不能停止底座角色或释放其规则、审计、收据与完成状态。

| 受保护池项目 | REF-A53-QEMU-4 参考上限 KiB / 计算依据 | 包含的固定对象/不重复计账 |
| --- | --- | --- |
| 底座与可选控制面EL0代码/常驻数据 | 1536 | 底座裁决/发布/监督审计与可选双脑/模型验证管理分别归属；共享只读段按物理页只计一次，必要段不依赖控制面包装载 |
| 原参考8个逻辑角色栈（按实际生命周期拆分） | 256 | 旧参考8角色各32 KiB（含有界栈）；guard为虚拟页。新部署分别核算底座常驻与可选控制面角色，实际实例/栈上界由profile准入，不整体释放。 |
| 每实际启用 CPU 的 EL1 / IRQ / 应急栈及入口 scratch（参考 4 CPU） | 160 | 每核16KiB执行+16KiB IRQ+8KiB应急，共160KiB；不设每任务EL1栈；entry scratch另16KiB计元数据。 |
| 运营MLP/评估工作区 | 384 | 模型2772B+候选/特征/推理缓冲、证据 |
| 安全MLP/分析工作区 | 512 | 独立模型/特征/建议，≤4 finding/100ms |
| 受限学习工作区 | 1024 | 仅在剩余8.5ms/100ms内运行 |
| 64未终结计划DecisionRecord | 256 | 64×16×256B；与真实寿命一致 |
| 64建议/反馈有界摘要 | 32 | 64×512B 每槽152B Advice+240B Disposition+120B元数据=512B。 |
| RuleProfile/许可及版本 | 64 | 受保护规则、签发许可和索引 |
| 本机管理/执行与可选接入IPC、完成队列 | 512 | 底座管理/执行/审计及恢复完成保留独立于可选接入队列；DETACHED仍可查询/确认原义务，不共用普通业务队列 |
| SecurityAudit+RecoveryProof | 10 | 8192B 审计槽 + 8×256B应急累计器（RecoveryProof v3 承载目标；256B v2 记录语义不变，待实现） |
| 模型清单/黄金参考索引 | 256 | 双模型版本与可验证摘要，不复制大型训练集 |
| 安全遥测快照 | 512 | 只读、脱敏、寿命有界 |
| 底座控制器/发布状态 | 512 | 同一底座发布权威、epoch和在途控制键；接入开关不清除或另建第二副本 |
| 内核受保护元数据 | 576 | 仅控制账本及控制/撤销/引用索引；含16KiB entry scratch、DENY计数和4KiB普通分片FIFO共享票槽页；全局FrameMeta单列RAM永久保留，不计此项。2026-12-22 owner 裁决（T03 选项 A）：自未承诺余量划 64 KiB，512→576（589,824 B），对应 V0303_KERNEL_METADATA_REPORT 实测 576,613 B。 |
| 版本化运行时开销 | 256 | EL0/EL1必需栈之外的静态库/页表元数据 |
| 未承诺安全余量 | 958（候选） | 原1330KiB余量扣2026-12-22 裁决划入 KernelMetadata 的64KiB（512→576）、策略A快照52KiB及V0.30.1分片/计量256KiB，余958KiB；总8MiB不变，须G1真实尺寸和链接证明。 |
| 新增受保护契约子预算（同8MiB） | 68 | 参考内存表不是隐藏架构上限。增加角色实例、scope、候选、队列或窗口须先验证相应并发/授权 Schema 能力，并按实际最坏占用与恢复保留做配置准入；不得只增加计数，不从业务/恢复池隐性借页。收缩保留旧未终态证据、撤销链与可重放格式直至可信退休。 |
| 快照管理子预算（同8MiB） | 52 | 策略A：句柄16、冻结视图24、目录缓存8、协调4 KiB；G1预算证明待交付。 |
| 分片/局部授权/计量候选（同8MiB） | 256 | 含页委托64、组额度32、能力家族64、转移/队列32、每核审计32、内部版本及计量32 KiB；既有4KiB票槽不重复计。 |

八个控制 EL0 逻辑角色的参考栈/模型/工作区独立计账；可分核运行，绝无 CPU0 固定驻留假设。

以下各数组大小/总和均是 REF-A53-QEMU-4 参考实例化；新部署按实际上限生成，wire 字段宽度不随配置变化。策略A预算映射：快照管理52KiB从8MiB控制池余量扣；分配位图16KiB和GC工作区48KiB复用既有文件服务160KiB事务工作区，CoW版本记录≤128KiB计业务RAM。挂载工作区≤192KiB为核算输入。所有RAM页保持单一FrameMeta权威，8MiB进度池不新增，不侵占最后完成/恢复额度。1GiB总RAM及10MiB FrameMeta永久预扣保持。256KiB分片、局部授权与计量候选及余量须以真实链接段、结构尺寸、峰值引用和编译断言证明，未证不得扩池。 历史并集16KiB包含于CoW版本≤128KiB；不得把复用工作区当成可并行的两套内存。

#### 13.7.1 参考部署新增预算及容量派生

REF-A53-QEMU-4 参考演算：控制池原8MiB不增；原已承诺6862KiB+本轮 KernelMetadata 自余量划入64KiB+快照52KiB+本版新增256KiB+未承诺958KiB=8192KiB（已承诺合计6926KiB）。旧16KiB分片候选由256KiB替换，不再叠加。下表为物理容量上界分配，不构成具体Rust结构已验证。所有新内部数据、对齐/缓存行/锁字段、预分配槽及临时峰值必须在对应子预算内静态断言并实测；未证不进入正式G1。

| 子预算 | 候选 KiB | 核算与边界 |
| --- | --- | --- |
| 物理页委托索引 | 64 | 旧 2 bit 页归属编码只表达“根+3 分片”，属于 LEGACY-V0301-WIRE/旧内部索引能力，不能表示任意 CPU 数，更不能把 CPU0 排除。V0.30.2 使用版本化显式 shard_id / generation 映射，分片不必一 CPU 一个；编码宽度、最大可表示分片数、转移态与内存成本由 ResourceSchema 声明，未冻结则该扩展关闭。 |
| 主体配额向量 | 32 | 任务组×资源分片×资源维度数组由当前 DeploymentProfile 和 ResourceSchema 派生并核账；16 组×3 分片×16 维仅为旧参考计算，不固定未来规模，不把域数当容器数。 |
| 能力家族与索引 | 64 | 复用原CapRecord及holder表；额外锁/家族/引用索引实际最大根数和控制角色须证明，不暗增能力上限。 |
| 转移与FIFO元数据 | 32 | 托管槽、分片队列头尾、实际slot映射及唤醒；既有80×32B票槽4KiB不重复计。 |
| 每核拒绝/安全计数 | 32 | 4×17×32×8B=17408B（含系统计数域）；余量供粘性溢出、对齐和保护观测。 |
| 版本向量/计量 | 32 | 快照/计划内部证据、有限采集暂存及统计；与既有512KiB遥测和16槽工作区独立计量。 |

### 13.8 双大脑独立验证与安全限速边界

条款定位：原§13.8 的双脑独立验证与安全限速边界在本册；网络可用性验证续段在 F07。

运营 AI 与安全大脑分别由受保护 supervisor 分配独立的 advisor_epoch 与 security_epoch；安全脑代际的规范语义名统一为 security_epoch，与本册 SecurityFinding、Config 和处置记录一致，历史称谓 security_advisor_epoch 不建立第二计数器或新 wire 字段。两脑复用经过分别验证的只读推理代码与受保护采集接口，但仍使用不同端点、模型散列、配置散列、只读快照与不共享的可写工作区。安全 finding 伪造/重放或高严重度不构成授权；验证至少覆盖 SEC-P13、SEC-S12、SEC-N16 和 A03 的跨脑负向断言：一个脑崩溃、洪泛、旧 epoch、模型损坏或尝试篡改另一个脑的建议，不能影响确定性决策/恢复/已授权计划。

共享 CPU 架构不合并双脑、裁决、发布或执行权限；关键服务预算跨核聚合，任何 CPU 均可运行业务，AI 调优不能创建长期专用控制核。D12 仍须当前 SecurityProfile 硬底线和 RuleProfile 原始证据，无预授权试验不采用攻击流量诱导的 4/s 等实验档；D06/D11/D12/D14 不允许 AI_ASSISTED，建议仅记录，全部领域保持同等 AI 接入地位。相同对象唯一权威、单次受理副作用、完成证据及不可变历史不因配置扩展而弱化。所有新增 Schema/协议当前为待冻结设计，运行状态以 F15 的 NOT_RUN 为准。 可选控制面DETACHED不解除上述安全要求，也不停止底座规则、必要审计、文件保护或合法新业务；开启仅接入提案来源。

## 6.4 V0.30.3 作用域绑定、并发发布与配置契约

ControlBinding 候选为 EL1 受保护登记对象，规范字段至少包括 binding_version、scope_id、真实 subject_id/generation、object_id/generation、config_epoch、authority_epoch、相关 owner_epoch/topology_epoch、预算 grant_id/generation、expires_local_ns、RuleProfile/模型/候选/计划摘要及明确依赖版本向量。它不是 EL0 自报权限；由真实端点、当前 capability、登记对象与已授权配置共同建立，规范摘要贯穿 Advice、TrialPermit、Decision、Plan、执行 fetch/report 和终态。仅 CPU 观测字段不进入授权判据。字段编码、最大依赖集、哈希域与黄金向量须在独立 Schema 冻结；未完成前新增功能关闭。 控制面来源的新请求还须由受保护入口绑定当前接入会话身份及来源类别，关联scope、真实主体、config_epoch与完整请求摘要；不能从AI标志、角色名字或调用者自报字段推断来源。具体会话编码和规范字节待独立Schema冻结，不能借reserved填充。

对旧 wire 的适配只允许已签核的完整映射：完整请求键与全部字节摘要唯一关联受保护 ControlBinding，绑定和登记同一线性化点发布，后续每次请求核验同一上下文；不得以指针、CPU ID、可复用槽号、最近一次配置或“当前默认 scope”隐式补全。跨重启/退休不能发生旧键复用；旧格式无法无歧义表达时返回不支持并使用新协议版本，reserved 保持零。

每 scope 的 controller/publisher 是逻辑唯一权限，不是全系统单线程。独立 scope 可并行；同一对象/代际由唯一权威持有，权威 lease 带 authority_epoch 并在所有登记/PUBLISH/APPLY/撤销生效门校验。权威转移先关闭旧新准入并 fence 旧能力，保存已受理义务和旧对象引用，再建立新实例；未能证明旧写者被阻断时不得启动第二有效写者。正常线程迁核只移动唯一 task owner，不更换发布权或控制 epoch。 controller/publisher均归本地底座；控制面接入/脱离本身不转移这些权威，不提升authority_epoch、controller_epoch或owner_epoch。会话失效仅约束其提案来源，不替代真实角色故障的fencing与恢复。

控制器读取 RuleProfile、继承链、对象状态、预算与模型依赖后登记不可变决定；PUBLISH 在相关依赖门内重验。模型切换与依赖该模型的新 PUBLISH 使用同一线性化门；本地纯规则计划的零模型字段不能因无关模型变化被阻断；控制面来源提案无论RULE_ONLY、AI_ASSISTED还是AUTHORIZED_TRIAL，仍须独立通过接入门，不能以零模型字段冒充本地来源。目标配置的新规则不能授权本次变更，必须由提交前仍有效的规则/密钥及明确变更权限批准。配置回滚也产生新单调版本，不恢复旧已撤销权限。

跨 scope 多动作计划只有在平台声明 CrossScopeAtomicCommit 能力且全部参与权威、权限、资源预留和版本在同一有界提交协议下可核验时受理；任何单片失败不得留下部分可见 desired。不支持时整计划明确拒绝，不能悄拆成多个独立发布。原子 PUBLISH 仅表示元数据根提交；各执行器按对象门实际 APPLY 并独立回执，未全部证实时不得宣称物理状态同时生效。

config_epoch 表示已提交配置代际；topology_epoch 表示实际资格/online 拓扑代际；authority_epoch 表示作用域授权持有者代际；owner_epoch 表示任务/资源实际执行所有者代际，均不互相替代。状态名与迁移统一按 SAD-00 §14.4：PROPOSED→VALIDATED→PREPARED→COMMITTED→DRAINING→ACTIVE；本册不另设状态机。事务记录读集、影响集与依赖版本，新受理同时受当前有效能力和已提交安全/容量上界约束；control_plane.enabled=false的提交与控制面新提案受理共享线性化门，提交后不再接受该scope旧会话的新提案，旧在途仍按原义务和当前安全撤销门完成。配置发布、全部 APPLY、有效能力对外公告不同；不能仅凭 COMMITTED 扩大可用能力。

## 5.5 共享 CPU 预算、并行与最小进度

CPU 预算是执行时间资源，不是物理 CPU 所有权。角色/组/scope 多层计量在一次调度开始前原子预留有限分片额度，完成/抢占时按真实执行归还和结算；同一 grant 在不同 CPU 不得重复花费，不能只以最晚完成墙钟计费。每层容量与并发上限独立声明，必要 IRQ/维护与控制服务不得重复计入不同账户或漏计。

关键授权、确定性控制、完成、审计接管和故障恢复必须具备预分配队列/内存与有界调度供给，依赖图不能经过可失败的模型、普通请求队列或唯一普通预算分配器。参考预算算式不等于 WCET/SLO 证明；每个 DeploymentProfile 须针对亲和、拓扑、IRQ 干扰和并发作准入及验收。仅 1 个健康合格 CPU 时仍无专用角色核；容量不足则明确拒绝相应部署/新承诺，不以关停基本硬门凑预算。 此处必要控制均属本地底座；DETACHED时依赖图还不得经过控制面注册、心跳、RPC、遥测ACK或会话续约。

同核轮转曾隐含的串行必须显式化：共享模型代码只读；队列、登记表、模型指针、引用计数、撤销和候选快照按 F04/F12 的跨核原子顺序和寿命管理。允许两个不同角色同时 running，但同一任务仅一个有效 owner，同一 scope 的权威单写者不因并行而变为多主。

容器/任务组、系统服务及未来 VM vCPU/设备后端按真实任务和资源域计费，均可运行于所有获准 CPU。VM host 需另有 EL2/Stage-2/VMM/设备隔离能力与 Schema；运行在 QEMU 或作为 guest 不证明具备 host 能力。guest 被宿主暂停/steal 时不记 guest 执行 CPU，墙钟期限按 F09 明确时钟域失效或重验，不因恢复而重置预算、租期、capability 或 UNKNOWN 义务。

## 6.5 可选控制面接入、脱离与独立运行

control_plane.enabled为受保护部署策略，默认true；显式false在可信配置中持久保存并在重启后保持。默认只按受信初始化或已冻结迁移规则解析，配置损坏或读取失败不得以默认true覆盖原false。desired仅表达意愿；实际接入为DETACHED、ATTACHING、ATTACHED、DETACHING，其结果由SAD-00 §14.4配置事务及对应APPLY证据派生，不建立第二套配置提交状态机。true不证明已接入，false提交不证明卸载已完成。

DETACHED是可选控制面不参与运行的受支持方式，不是AI_DISABLED、SHADOW或被动保活。控制面进程、专属接入RPC和模型包可完全不启动；本地底座仍可冷启动并按合法配置创建新业务，独立完成资源准入、规则裁决/发布、FILE_AUTH、执行回执、持续审计消费、周期保护与故障恢复。必要底座接口不得路由至控制面进程，不提供伪控制面服务掩盖依赖，不复制fallback权威。已接入后才在控制面内部应用各AI模式。 Controller、Publisher及必要Supervisor职责的启动、调度和规则就绪由底座生命周期管理；可选接入开关只门控相应来源。OFF验收必须保留并验证必要本地角色的合法活动与决定/发布，不能要求其探针或决定总数一律为零。

接入使用受保护本机接口；底座核验调用者、scope、能力、配置、协议与有界资源后建立会话，并从底座真实effective状态、版本和未完成义务同步。控制面不能用自身缓存覆盖执行侧状态或自行授予接入权限。缺实现/未冻结Schema时拒绝接入而不宣称ATTACHED；在有效独立部署条件下底座继续运行，接入失败原因必须可查询。

OFF提交与新提案受理在同一作用域配置/接入门线性化，入口以真实端点和受保护上下文确定来源，所有控制面来源的RULE_ONLY、AI_ASSISTED、AUTHORIZED_TRIAL、模型管理及治理提案均受该门约束。未受理者明确拒绝；先于提交已受理者成为底座原键义务，由底座按登记状态和当前安全门完成、可靠取消或保留UNKNOWN，不从迟到会话消息重新受理。必要本地规则、查询/回执/ACK、审计与恢复不属于被关闭的新提案入口。

脱离时停止新的可选采集/分析/试验/提案，隔离旧会话并处理控制面运行态与引用。底座已独立持有的旧业务义务可继续收尾，不要求它们全终结才DETACHED；但仍依赖控制面运行态或不能证明安全卸载的引用须保持DETACHING或明确失败，不能清账伪造完成。重接入须重新认证并建立不能复活旧请求的会话身份；接入动作本身不重置消费/债务、owner、authority或controller代际，不抹去旧收据与撤销状态。会话身份、错误码、审计编码及黄金向量待G1冻结。

### 6.5.1 接入、模型模式与原生调度解耦

接入状态与模型模式分别验证。ON但缺包、协商失败或未建立受保护会话时仍是未接入，只能作为该状态的开发诊断；enabled=true或模型存在不能证明ATTACHED。OFF允许实际不携带模型和专属接入服务，不能由内核内联模型或必需服务中的同步推理补回被关闭的依赖。

业务热路径只读取当前受保护的生效规则与账本；分析任务在自身预算内异步生成有范围、期限与版本的候选。SHADOW只记录与比较候选，不能通过片长、优先级、进程评分或deadline间接改变执行。对允许ASSISTED且获准的动作，本地Controller独立登记采纳/拒绝，Publisher按原发布门执行；D06/D11/D12/D14仍保持本册禁止AI_ASSISTED的边界。

复审同时核验真实模型调用边界、独立决定记录、发布关联和执行回执，并在无可选模型、模型停止/异常输出、SHADOW候选变化及获准ASSISTED条件下验证。宿主判定器通过、带限幅的AiDirect来源或声明full_contract=false均不替代完整原生接线证据；不足时保留对应支持范围和NOT_RUN。


### 专项融合要点

**增量**
- **接入态与模式分离**：`control_plane.enabled`（可信初始化默认 true，显式 false 持久保存，配置异常不得自动接入）；DETACHED/ATTACHING/ATTACHED/DETACHING；AI_DISABLED/SHADOW/ASSISTED。接入关闭与提案受理共用同一本地门。
- **冷 OFF 要求落到各专项**：LA-R06（不装载模型和双脑仍可启动新应用）、BR-25（冷 OFF 合法新业务）、RT（开或关同一调度器）、R1 WP07 出口（冷 OFF 可建立新合法任务）。
- **OFF 来源门（G1）**：新判定器须同时证明可选来源被拒、本地必要职责（role2/8/11）新业务被受理、旧义务可查询完成；旧 OFF 夹具"role2/8 探针为零"的结论保留其原范围，不改写。
- **开关性能对照（CP）**：成对 ON/OFF，ON 须实际 ATTACHED、OFF 须实际 DETACHED；同源码、拓扑、种子；开销对照固定 SHADOW，ASSISTED 收益另做；指标 p50/p95/p99、系统总 CPU、内存、接入/脱离时延；相对差 `(ON−OFF)/OFF`，OFF 为零记不可计算；功能或安全违反即 FAIL；一侧缺失记 NOT_RUN，不输出虚构差值。
- **双脑**：独立 advisor_epoch/security_epoch，重建不提升 controller_epoch，不得获得裁决权。

**来源**：[控制面性能对照](../../../archive/design/README.md#member-b38419df971c)；G1 §2–§3；SAD-00 §4、§8。


### V0.30.2 控制面开关性能对照任务（原 控制面开关性能对照）

日期：2026-12-05。依据：用户要求CI性能任务对比控制面开关开启和关闭；SAD-00 §16、F15 §11.11–§11.12 的 `V302-CP01/02/06/09/10/11/12`。本文规定测量任务，不声明控制面接入开关已经实现，也不替代G1、运行判定器或实体性能验收。

#### 必需的成对场景

| 场景 | 配置意图 | 必须观测到的实际状态 | 对照条件 |
| --- | --- | --- | --- |
| 开启接入 | `control_plane.enabled=true` | 目标scope已`ATTACHED`，身份、会话、能力及预算均有效 | 记录AI模式、规则和实际生效配置；默认接入不自动启用ASSISTED |
| 关闭接入 | `control_plane.enabled=false` | 目标scope已`DETACHED`，本地底座可独立处理新业务 | 不等待控制面注册、RPC、心跳、遥测ACK或续租；冷关闭还须覆盖不装载可选控制面包/模型 |

配置值、`AI_DISABLED`或控制面进程存在与否均不能单独证明接入状态。开启后缺少包、能力或协议而实际仍DETACHED时，不得作为“开启组”样本。每次重复均保存实际状态、scope、配置/会话身份和生效时间。

两组都使用统一CPU资格池，CPU0与其他合格CPU均可执行业务。不得给开启组预留专用控制核，也不得通过减少关闭组的可用CPU制造差异。

#### 配对与可扩展测量配置

每组配对绑定相同的准确源码提交、工具链、目标平台与硬件后端、实际CPU拓扑和亲和范围、总资源上界、业务输入/种子、并发模型及正确性检查。优先使用相同二进制切换配置；冷关闭使用不含可选组件的镜像时，分别登记组成及镜像散列，明确这是部署形态对照，不能称两份镜像完全相同。

核数、工作者数、队列容量、负载强度、预热窗口、测量窗口、重复次数、超时和回归门槛来自有版本的测量profile、实际能力与资源准入，不在架构或任务提示词中固定成某个核数、时长或百分比。profile必须给出有限范围、单位和适用性，不能用“自动扩展”隐含无限资源。尚无批准阈值时保留原始差异并报告阈值待定，不自行降低门槛。

按预先记录的配对顺序交错或随机化两组，区分冷启动、预热和稳态样本；记录背景干扰、guest暂停/steal、频率及缓存条件。保持同等业务语义、安全规则、隔离要求与持久化/完成标准。控制面可能消耗的CPU、内存和预算计入系统总成本，不在报告中消失；不得用放宽审计、安全预算或减少有效完成工作量换取吞吐提升。

开销对照固定AI模式与规则，推荐按设计默认SHADOW测量该配置下的控制面总开销，包括实际执行的分析和推理，不能把全部差异单独归因于接入协议。若另行声明并授权ASSISTED，则可增加优化收益对照，记录其实际策略变化；它不能替代默认开启/关闭配对，也不能把策略收益与控制面开销混为一个数字。未支持的模式保留NOT_RUN。

#### 输出指标与计算

| 类别 | 必须输出的内容 |
| --- | --- |
| 有效业务产出 | 正确完成量、吞吐量、错误、拒绝、超时和未决数；成功口径与观测窗口一致 |
| 响应与排队 | p50/p95/p99及样本量，排队时间、deadline miss；失败与超时样本不得静默删除 |
| CPU与预算 | 系统总CPU消耗及CPU时间／正确完成的同类业务单位，业务/本地必要服务/可选控制面成本及可观测的等待，预算消耗/压力和并行使用；计量时钟域明确、同一消耗不重复记账 |
| 内存与队列 | 总内存和可归因组件占用、峰值、队列深度、未释放引用及真实回收量 |
| 开关与恢复 | 启动/接入/脱离时延、未决清理与恢复进度另表，不混入稳态样本 |
| 能耗 | 仅在具有实际测量与校准依据的平台提供；缺测量记录缺项，不能按CPU核数或模拟器时间估算收益 |

每项给出开启值、关闭值、绝对差、相对差及重复样本的离散程度。相对差采用 `(ON - OFF) / OFF`，必须说明该指标增大是收益还是成本；OFF为零时相对差记为不可计算并保留绝对值，不能填零或伪造百分比。保留负收益、异常和原始样本。统计方法、有效样本条件及剔除规则随profile记录，不能观察结果后选择性删样本。

#### 正确性与结果边界

两组分别验证新业务准入、权限、预算、必要审计、周期保护、真实完成及恢复。关闭组必须独立运行，不能以空应答控制面替代真实解耦。热切换另测受理竞争、旧会话拒绝、COMMITTED/APPLY/UNKNOWN、DMA/TLB与收据/引用连续性；只有声明支持热切换时运行，超时不代表已停止或可以清账。

结果按实际测试ID和证据类别保留PASS/FAIL/NOT_RUN。功能或安全断言真实违反为FAIL，不能因性能数据更好而通过。功能尚未实现、能力不支持、测量身份不完整或一侧未运行时，比较结果不可用并记NOT_RUN及原因；不得输出虚构差值。已取得的失败不能被缺证据状态覆盖。

宿主微基准、QEMU运行和实体硬件分别成对、分别汇总。QEMU时间可用于同环境的诊断对照，不能当作实体性能收益或ARCH_A53证明。旧AI开/关、旧固定控制核、旧版本PASS及仅静态检查结果均不能替代本版真实接入开/关证据。

#### 任务交付与授权范围

性能专项 `CyxiaOS F14 性能验证` 沿用现有任务、调度、启用状态及主任务派工边界。每次交付至少包含两组实际状态、配对ID、全部样本、源码/树/构建/镜像/设计清单散列、规则/Schema/profile、平台及拓扑、时钟域、输入/种子、有效完成口径、命令、退出状态、原始日志、统计结果、不可比较原因和未完成项。

开关及配套接口尚未进入已授权可运行范围时，任务准备可复现夹具、对照profile和缺口清单，明确NOT_RUN；实现可用后按准确分派运行两组。任务内容更新不授予生产文件、公共分支或正式判定器的额外写权限，也不强制重启在途运行。默认接入、完全独立关闭、所有CPU可跑业务及有限扩展原则由设计文档约束。

关联：[设计索引](../../../archive/design/README.md#member-417275733b03) · [F15验收](../../../archive/design/README.md#member-25dd19cf1981) · [文本候选登记](../../../archive/design/README.md#member-54b7afc2f3a6)。

attachment-r2 复审要求：按实际签名/诊断组合分别报告，墙钟跨度和 `cpu_billing=false` 结果不能充当真实 CPU 消耗。无可选包 OFF 的本地 Controller/Publisher 合法活动与决定计数应保留；它们不是可选控制面接入证据。相关源码缺口与运行限制见[架构审核整改记录](../../../archive/design/README.md#member-5a0d3865a22b)。

## 6.6 本地独立策略慢路径与 CDCF 可选接入（V0.30.3整合，机器契约待冻结）

必要role2确定性控制器、role8逻辑唯一发布和role11必要监督/审计属于本地底座，按真实scope/authority fencing和独立供给运行，不能由可选控制面包提供其必要生命周期。底座并非逐请求同步控制服务：FAST按已验证当前规则、资源及局部对象门直接受理；仅需策略变更/配置或关联独立裁决的SLOW使用原DECIDE→CHECK→PREPARE→PUBLISH→APPLY→RECONCILE。专业事务仍由专业权威处理。安全收紧、真实完成和恢复在独立保留路径；不等待控制面会话、遥测ACK或模型。DETACHED时仍可生成真正本地规则决定及发布，禁止为“关闭控制面”让必要决定计数归零。接入、模型模式与真实策略采用分别取证，SHADOW不改有效策略，获准ASSISTED须独立裁决、原生执行证据。

CDCF按F08 §8.11A接入D01–D15已有适用契约；所有领域同等地位，不增第16域。授权视图仅含有界、脱敏且与真实设备/队列/配置/owner代际绑定的指标，不导出设备任意寄存器、DMA地址、密钥或其他scope数据。运营AI分析负载/延迟/队列，安全大脑分析错误/拒绝/异常；不授驱动能力或直接复位。新增特征、动作、候选集、恢复配方必须独立注册，不将VirtIO通知策略外推其他硬件。旧会话新提案与OFF同门互斥；已受理原义务按底座权威继续，不重置device/owner/authority/budget，不重复硬件通知。重接从真实本地effective状态和UNKNOWN同步。无可选包冷启动、SHADOW/ASSISTED、恶意建议、脱离竞态及配对性能验收见F15 §11.13、V302-DB06/08、CDCF-T13–15/T20。

## 6.7 V0.30.3 建议与安全发现的有界退休契约

状态：Proposed；精确机器字段、哈希域和并发编码待 G1。统一 CPU 调度与控制面可选接入方向已由用户确认；本节细化建议记录的生命周期，不改变两脑只有建议权、role2/role8/role11 必要职责归本地底座的边界。

### 6.7.1 命名与流身份

运营脑实例代际统一称 advisor_epoch，安全脑实例代际统一称 security_epoch。advisor_epoch、security_epoch、接入会话、controller_epoch、authority_epoch 和设备/任务 owner_epoch 分别表示不同生命周期，不能互换。旧文 security_advisor_epoch 仅为历史称谓，不产生第二计数器。普通 CPU 迁移与接入开关不重置这些实例的既有义务；确需重建者依其停止与授权协议更新自己的代际。

一个建议流的受保护身份包括 boot_epoch、真实发送者/代际、消息类别、分析实例代际及已登记 scope/接入绑定；完整键和摘要由真实端点与 §6.4 上下文建立，不能以模型自报的角色名或 flags 补全。已有 AdviceKey/FindingKey 的 wire 字节保持，新增语义通过独立版本化绑定关联。安全脑 v2/v3 视图仍共享该 security_epoch 下单调 finding_seq，不各开可碰撞的序列。

### 6.7.2 受理、去重与退休

参考候选采用每个受保护建议流一份受理高水位和有限未退休记录表。记录表容量和建议流数量由 profile 预扣，大小及并发原子步骤须在 G1 独立验证。流程如下：

1. 核验真实来源、当前接入门、scope/权限、Schema、对象代际、期限和可选预算；失败只能拒绝或作有界计数，不能占用最后保护/恢复资源。
2. 若完整键仍在未退休表中，同摘要只返回原处置/推进状态，不再次裁决或排入复核；异摘要拒绝 E_CONFLICT。
3. 若记录已退休，序号不大于该流受理高水位的任何副本均拒绝 E_STALE。不能因原槽回收而重新认定为新建议。再次评估必须采集当前快照并按当前规则产生新建议键，不得把旧处置伪称为尚未发生；已受理业务副作用始终沿原操作键对账。
4. 新序号必须高于高水位；在同一受理门内取得真实槽与引用、登记原键/摘要并推进高水位，然后才发布待处理项。允许跳过未受理的序号；未登记的迟到较小序号作为过时可选建议丢弃。需要乱序窗口的部署必须另行冻结有界窗口/空洞协议，不能默认为现有能力。
5. 最终处置、所依赖决定/回执的引用和证据消费达到退休条件后才释放槽。高水位独立于槽寿命；旧流仅在旧端点/会话已可靠 fence、全部义务已移交或退休、代际不会复用后才可整体回收。不能以模型退出或 OFF 直接清空。

高水位溢出、流目录或可选元数据耗尽时停止该流新建议；本地规则路径继续。未知记录不伪造终态。涉及跨重启的业务义务仍由专业持久记录负责，本节易失建议水位不冒充持久事务日志。需要新实例时只能由已授权监督机制建立新代际，模型不能自行清零或换号扩额。

### 6.7.3 接入、模式与资源的验收矩阵

| 场景 | 必须保持的行为 | 候选断言 |
| --- | --- | --- |
| 无可选包冷启动 / DETACHED | role2、role8 与必要 role11 独立运行，规则准入、真实决定/发布、审计及恢复可推进；不要求决定计数为零 | 延续 V302-CP 与 V302-DB06；本版不重复编号 |
| SHADOW / 恶意高分 / 安全敏感域 | SHADOW 候选变化不改生效策略；Finding 不成为规则谓词；D06/D11/D12/D14 不接受 AI_ASSISTED | 延续 H05、J13、SEC-N16、CDCF-T13–15 |
| 运营/安全脑独立重建 | 只更新实际重建实例的代际；另一脑、controller/authority、消费债务和已受理义务不重置 | V303-ARCH-102 |
| 处置消费后回收槽，再注入旧键 | 未退休同键同摘要幂等，异摘要拒绝；退休后 E_STALE；不再次计费、裁决或排入复核 | V303-ARCH-103 |
| OFF、旧会话迟到和仍有本地义务 | 门后新提案拒绝；原键查询/回执/ACK由本地权威完成；不能以flags=0绕过来源门 | V303-ARCH-104 |

本节不增加可发布动作、不提升恢复配方权限、不把高水位或模型状态当安全证明。以上候选断言需要状态机模型与原生轨迹，当前 NOT_RUN。


### 来源、所有者与适用边界（原 G1 双脑 §1）


规范依据为已交付 V0.30.3 的 F11 §6.4–6.7、§13.1，F13 安0.14／安0.17，F14 §10.9，以及 ICD、AVP。F11 拥有建议流生命周期，F13 拥有来源身份与能力门，F14 拥有恢复协调；底座的裁决、发布、审计和业务义务分别由既定专业所有者持有。

固定仓库提交 `b06c713e544daf81187bd61d62436b00780cc599` 的 `crates/kernel-core/src/control_plane/security_finding.rs` 已存在 FindingKey、受保护观察匹配、FindingCustody、流高水位和恢复相关逻辑。本补充不声称这些机制全部缺失，也没有执行该源码或据模型变异认定其存在漏洞。具体输入文件及散列见`documents/security_source_map.json`。

以下接口名称仅是语义操作名，状态表是准备冻结的设计投影；不分配 syscall、权限位、字段偏移或新的序列化长度，不改写现有 Advice／Finding wire。


### 可选来源受理门（原 G1 双脑 §2）


候选操作 `admit_optional(binding, original_key, request_digest)` 只使用受保护端点建立的来源。`binding` 关联真实主体及代际、scope、会话、当前配置和权限依赖；请求中的 `RULE_ONLY`、零 AI flags 或角色文字不改变来源类别。复制稳定元数据、验证格式与范围后，在相同 scope 的配置／接入门内重验依赖，取得记录及后续完成预算，原子登记受理身份。登记与 OFF 提交共享线性化顺序。

| 操作／交错 | 前置条件与结果 | 状态所有权 |
| --- | --- | --- |
| 可选来源新提案先于 OFF 受理 | 形成唯一原键义务；随后 OFF 保留该记录 | 本地专业所有者 |
| OFF 先提交 | 拒绝所有可选来源新提案，包括 RULE_ONLY、AI_ASSISTED、AUTHORIZED_TRIAL、Finding | 接入门 |
| 旧键查询、真实完成及 ACK | 继续处理，仍核验当前查询／确认权限、原键、摘要和合法接管身份；PENDING／UNKNOWN 不能伪作终态 ACK | 原义务所有者 |
| 本地 role2／role8／role11 新合法工作 | 经过既有规则、权限和预算门；不依赖接入会话 | 本地底座 |
| OFF 后卸载 | 停止新生产者并证明可选运行态引用已静默；独立保管的业务义务可仍未完成 | 接入生命周期与引用所有者 |
| 重新接入 | 重新认证并建立新会话，旧会话新请求拒绝；从真实 effective 状态和原义务同步 | 既有底座权威 |

OFF 的 COMMITTED 只建立关闭新来源的安全上界。仍有不可安全卸载的引用时保持 DETACHING；不能据超时宣布 DETACHED。已由底座独立保管的旧业务未终结，不强制阻止 DETACHED。接入、脑实例、authority、controller 和 owner 是不同生命周期。

机器错误码尚待冻结，语义拒绝至少区分：来源未接入、旧会话、权限不足、依赖过时、未知 Schema、资源不足、同键冲突和状态未知。拒绝结果不得暗示原业务已取消。


### 有限建议表与独立水位（原 G1 双脑 §4）


流身份取 `(boot, 真实发送者及代际, 消息类别, 对应脑实例, scope/接入绑定)`；字段映射及摘要域待冻结。安全脑不同合法视图版本共享同一 security_epoch 下的 finding_seq，不各开可碰撞序列。

候选受理规则如下。完整键仍在表中时，同摘要返回原状态，异摘要 E_CONFLICT；不重复计费或排入复核。键不在表且 `seq <= high_water` 时 E_STALE，包括已退休键和跳号后的迟到较小序号。只有更大新序号可尝试预留真实槽、引用及队列位置，并在同一提交点登记原键／摘要与推进水位。预留失败不改变水位。此候选允许跳号；无损乱序窗口需独立协议。

| 记录条件 | 允许动作 | 禁止动作 |
| --- | --- | --- |
| 已受理、未终态 | 查询、按原职责推进、合法引用释放 | 消费为终态、释放记录、重新受理 |
| 已终态、尚有引用或证据未消费 | 幂等查询、消费、逐项释放引用 | 回收槽、把超时当证据消费 |
| 已终态、零引用、证据已消费 | 回收记录槽；水位继续保留 | 随槽清空流高水位 |
| 流被关闭或实例退出 | fence 旧发送者，移交或退休全部原义务 | 直接清表／清水位以接受旧键 |

并发实现须冻结每流受理及退休的共同保护域：重复查询、槽预留、水位更新和处理队列发布不能观察到半提交。OFF 与入口身份校验共享的依赖门必须说明锁顺序及线性化点。释放槽须在引用与消费证据都可见后发生；跨核实现另需原子内存序及安全回收证明，本轮顺序交错模型不提供该证明。

## Linux 应用兼容纳入（LAC）

本增补属于 V0.30.3 主包整合修订 linux-app-integration-r1，技术选择仍为 Proposed，新增运行 NOT_RUN。与旧段落的关系按下列原生配置/兼容配置边界解释。

兼容应用和运行时可向原有各机制/服务提交异步遥测与建议输入；所有域保持同等 AI 接入地位。运营 AI 与安全大脑相互隔离且只建议，不能决定 syscall 返回值、资源授权、包激活或支持声明。

OFF 可以关闭或不装载可选模型/来源，仍须执行合法新应用启动、fork/exec、I/O、回收及既有完成和恢复。业务热路径不等待模型；ATTACHED/DETACHED 的身份、权限、预算和性能分别按实际运行记录，不凭配置字段推定已生效。

设计来源：[Linux 应用兼容专章](../01_总体架构设计.md#lac) §13.3、§17.2、§18；需求 LA-R04、LA-R05、LA-R06、LA-R10；对应候选测试 LA-T10、LA-T11、LA-T12、LA-T13、LA-T18。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。

<a id="rt-10"></a>

## RT §10 与 Chromium、JIT、AI 及普通负载共存


普通应用只在自己的预算和实际余量中运行，不能消费实时硬预留及完成/恢复储备。AI 仍为独立、有预算的建议源；RT 新建、执行和必要恢复在冷 OFF、DETACHED 和无模型包时均须可进行。

CPU 额度隔离之外，还要覆盖普通负载引发的 TLB shootdown、IPI、I-cache维护、页表临界区、内存带宽、LLC、DMA、IRQ、功耗及热干扰。地址空间分离和任务亲和性不能单独证明这些干扰为零。

对普通 JIT 发布、页回收和映射操作，在受理前执行已冻结的工作量/突发准入；已受理操作仍由预留供给完成。不能遗漏 JIT 的真实执行 CPU ACK，不能屏蔽必要撤权和缓存/TLB操作来伪造低延迟。平台存在广播维护时按真实作用域计入干扰。

无法证明某组合负载的影响时，缩小严格 Profile 的允许并发工作流，或只声明软实时结果。允许/限制范围必须写到配置与验收记录；不得泛称“浏览器可运行”就代表“浏览器与 RT 已共同验收”。

## 控制面的运行与验收

[运行汇总](../../../implementation/control-plane-runtime-reporting.md)独立报告 execution、formal_acceptance 与 full_on_off_comparison。第一项保存真实退出与缺失证据，第二项只取对应登记快照，第三项在未做完整开关配对时为 NOT_ASSESSED。冷 OFF 拒绝依赖可选来源的工作，本地确定性控制、发布、停止、审计和恢复仍按授权运行。不得把 role2 或 role8 全部静默当作冷 OFF 的充分条件。
