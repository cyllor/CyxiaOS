# CyxiaOS V0.30.3 系统调用与IPC

V0.30.3　F04　功能设计规范

V0.30.3 DRAFT。文档日期：2026-12-06。G0 REVIEW_PENDING；G1 NOT_READY；G2/G3/G4-QEMU/G5-ARCH NOT_RUN。

本册为V0.30.3完整整合正文：继承R2/R3有效条款，应用本轮CyxArch审核修订，并补入本册V0.30.3细化章节。统一CPU调度和控制面可选接入由用户本轮明确确认；其他新增细化为Proposed，精确机器契约与运行证据仍待对应门禁。原章节键、测试ID和协议/介质版本保留，历史修订记录不构成本版运行通过。

职责与范围：既有19个系统调用号和LEGACY-V0301-WIRE布局、受保护IPC、D05/D08及SEC-S；新增能力发现、资源引用和分页接口演进契约。

原条款定位：2.2；2.2.1 末尾（调用号表）；2.2.2；8.5、8.8；安6（SEC-S01–13）。寄存器与异常向量见 F01 §2.2.1，ControlRPC 见 F11 §2.2.3。

引用约定：主§、安§、既有测试ID和协议版本保留为稳定定位；本册当前设计身份为V0.30.3。章节中的旧版号若用于历史来源、兼容格式或引入版本，保持原义。新增审核条款以所列问题编号追溯；源文与修订映射见03_来源与追溯。

共同基线：SAD-00 总体架构设计。关联阅读（非新增运行依赖）：F01 原生启动与平台HAL；F02 CPU调度与进程管理；F03 内存管理与地址空间；F05 文件系统与持久事务；F11 AI控制平面与策略闭环；F12 并发机制与分片资源账本；F13 统一安全底座与审计；F15 验证验收与工程交付。

下文保留有效的原编号与安全语义，逐处修订固定核归属及实例容量。REF-A53-QEMU-4仅为可复现实验参考部署；LEGACY-V0301-WIRE仅标识旧冻结封包的解析约束，不保留旧控制核/业务核语义。其他部署必须经过能力、配置与准入核验。

### 2.2 最小系统调用 ABI

LEGACY-V0301-WIRE兼容层继续保持以下寄存器与字节解释；扩展能力必须通过独立版本登记，不能在旧封包里改义：AArch64 ABI v3：x8 调用号，x0–x5 参数，x0 返回非负结果或负错误码。有副作用请求先校验长度、加法溢出和用户访问权限，再以可处理缺页失败的方式完整复制到内核有界缓冲，仅解析副本。跨阻塞使用内核副本或明确固定的页；另一线程修改、unmap 或撤销能力后仍重验对象代际。输出复制失败返回 EFAULT，保留可查询的 request_id，不将已发生副作用视为未执行。

切换完整保存/恢复 EL0 通用寄存器、PC、SP、PSTATE、已启用的 FP/SIMD 及 FPCR/FPSR；新任务初始化，禁止跨任务泄漏训练或密码运算状态。映射核验页所有权和授权共享；业务不得映射其他任务、控制池或内核的私有页。代码只读，数据不可执行。

### 原主§2.2.1 末尾 · 系统调用号总表（续）

| 调用号 | 接口与语义 |
| --- | --- |
| 0x01–0x04 | task_exit、yield、sleep_until、read_clock；sleep 和计时接口使用本机单调时间。 |
| 0x10–0x13 | task_spawn、task_query、cap_revoke、task_join；spawn 仅加载登记程序包，受 D02 准入约束。 |
| 0x20–0x22 | vm_reserve、map_owned_pages、unmap；匿名缺页按配额分配、清零，不得任意映射物理页或可写内核页。 |
| 0x30–0x32 | ipc_send、ipc_recv、svc_submitv；单消息/单批有可验证边界，具体wire上限由已协商协议限定，总端点和队列容量由配置准入。显式区分阻塞/非阻塞，只读向量仍受白名单约束。 |
| 0x40–0x43 | read_snapshot、submit_plan、query_plan、report_result 属于本地底座受保护接口，不按接入开关整体关闭。0x40按真实角色/作用域授权只读视图；可选控制面新读取与导出另受有效接入会话约束。0x41只授本地确定性裁决链的唯一发布代理，控制面及AI只提供经接入门核验的提案，不能直接获得发布权。0x42按实际所有权查询原键；0x43由登记执行器绑定代际、目标和apply_id报告真实完成。DETACHED仍保留本地规则发布、FILE_AUTH、执行fetch/report与旧义务查询/收尾；禁止AI或业务伪造APPLIED。旧封包字节保持，新接入绑定按独立Schema登记。 |
| 0x50 | 下列v3控制端点为LEGACY-V0301-WIRE兼容描述；新接入证据链不得以旧头或reserved位隐式补字段。0x50 service_call按真实端点能力分发本机文件、网络、本地底座及可选控制面接入请求；CONTROL_DECISION_REGISTER仅允许本地确定性控制器登记裁决，控制面/网络/AI不能自授该能力。开关只限制可选接入功能，不能按CONTROL_ENDPOINT名称封禁整个端点类别或本地服务。FILE_AUTH、执行fetch/report、审计及完成恢复按各自授权持续工作；不宣称Linux ABI，网络入口不生成资源授权或提交执行计划。 |

#### 2.2.2 系统调用ABI v3逐入口参数与子封包

本表记录LEGACY-V0301-WIRE的精确布局，不代表所有部署采用其对象数量和CPU集合表示。寄存器值均u64（有符号结果用i64），未列位置必须0；ptr为用户VA，len/cap为字节长度。0x50端点类型由EL1实际cap查找，不根据正文自报。成功x0为0/非负值（句柄通过输出结构返回，避免符号位冲突）；错误负值按SEC-S表。全部结构小端无填充，长度精确，输入输出不重叠；指针范围/权限/代际/输出额度先核验。新ABI与v1应用包不兼容，由可信包清单锁定ABI；调用号不变。

| x8 / 入口 | x0,x1,x2,x3,x4,x5（依次） | 结果 / 特殊限制 |
| --- | --- | --- |
| 01 task_exit | exit_code(i32符号扩展),0,0,0,0,0 | 不返回；先关新准入 |
| 02 yield | 0,0,0,0,0,0 | 0；有界让出 |
| 03 sleep_until | deadline_ns,0,0,0,0,0 | 0；绝对单调时间，过期立即返回 |
| 04 read_clock | 0,0,0,0,0,0 | 非负单调ns；超过i64MAX停新时间承诺 |
| 10 task_spawn | spawn_cap,request_ptr,request_len,reply_ptr,reply_cap,0 | SpawnRequest/TaskInfo；kind11 SPAWN_GROUP + TASK_SPAWN，组/包白名单；同键查重 |
| 11 task_query | task_cap,expected_gen,reply_ptr,reply_cap,0,0 | TaskInfo；TASK_QUERY |
| 12 cap_revoke | cap_selector,expected_gen,request_id,0,0,0 | 0受理；按cap树撤销，不等释放 |
| 13 task_join | task_cap,expected_gen,deadline_ns,reply_ptr,reply_cap,0 | TaskInfo；TASK_JOIN；超时保留任务 |
| 20 vm_reserve | va_hint,length,flags,request_id,reply_ptr,reply_cap | VmReply；flags bit0 COMMIT_RESERVE，其他0；hint=0由EL1选合法VA |
| 21 map_owned_pages | region_cap,page_set_cap,offset,flags,request_id,0 | 0；仅真实属主、RW+UXN或RO+UXN；flags 1=RO/2=RW |
| 22 unmap | region_cap,offset,length,request_id,0,0 | 0；真实ACK前不重用 |
| 30 ipc_send | endpoint_cap,frame_ptr,frame_len,request_id,deadline_ns,flags | 0；flags bit0非阻塞；其他0；deadline=0仅非阻塞 |
| 31 ipc_recv | endpoint_cap,reply_ptr,reply_cap,deadline_ns,flags,recv_seq | 非负实际长度；bit0非阻塞，bit1 ACK（其余0）；主§2.2.2接收状态机 |
| 32 svc_submitv | vector_ptr,vector_len,reply_ptr,reply_cap,deadline_ns,0 | 逐项结果；结构见下 |
| 40 read_snapshot | snapshot_cap,domain_id,target_selector,reply_ptr,reply_cap,0 | LEGACY-V0301-WIRE SnapshotReply v3保持原字节；新特征和可分页视图须通过已冻结的新Schema/端点登记，禁止复用v3字段改义。kind12 SNAPSHOT_VIEW资格及实际域/目标/字段授权始终核验；文件保护v4候选按F11独立版本处理。 |
| 41 submit_plan | plan_ptr,plan_len,decision_records_ptr,decision_count,0,0 | 旧兼容档：Plan v2+DecisionRecord v3；新候选/许可/决定/处置/计划证据须匹配同一受支持兼容矩阵，未冻结新链不得启用 |
| 42 query_plan | key_ptr,key_len,reply_ptr,reply_cap,0,0 | PlanKey 24B；PlanQueryReply |
| 43 report_result | executor_cap,report_ptr,report_len,0,0,0 | ApplyReport v1；仅role12 D04 kind8 CONTROL_ENDPOINT + IPC_SEND + EXECUTOR_RPC；见主§8.0。该执行回执为本地底座完成路径，DETACHED仍保留，不由控制面接入门替代其真实执行器授权 |
| 50 service_call | endpoint_cap,request_ptr,request_len,cap_selector,reply_ptr,reply_cap | 按实际端点子协议；FILE_SERVICE / 独立快照端点按各自 x3 契约；其余端点 cap_selector=0 |

LEGACY-V0301-WIRE结构约束（不得由DeploymentProfile直接扩大字段宽度、单包长度或重解释哨兵值）：通用有界结构（v3 ABI专用，字段按列序紧密编码）：SpawnRequest 32B头=package_id:u64,group_id:u32,flags:u32=0,request_id:u64,args_len:u32,reserved:u32=0；附args≤256B。TaskInfo 48B=task_handle:u64,task_generation:u64,group_id:u32,state:u16,flags:u16=0,exit_code:i32,reserved:u32=0,assigned_cpu:u32（无CPU=0xffffffff）,reserved:u32=0,request_id:u64；state 1 RESERVED/2 INITIALIZING/3 RUNNABLE/4 RUNNING/5 BLOCKED/6 EXITING/7 REAPABLE/8 RETIRED；未退出exit_code=0。spawn同键重查TaskInfo，不另建任务。VmReply 32B=region_cap:u64,base_va:u64,length:u64,region_generation:u64。长度/偏移页对齐；page_set_cap由EL1为调用者预先登记且只映其自有页；不得任意物理映射。普通IPC payload≤512B；发送仅正文，接收固定40B头(sender_id:u64,sender_generation:u64,request_id:u64,endpoint_generation:u64,payload_len:u32,flags:u32=0)+payload；EL1实际身份，不由发送正文伪造。普通IPC端点由受保护清单/获授权登记路径建立，运行时增减须按新登记契约先预留资源并发布代际；未冻结时仅开放已核验清单路径，非阻塞无槽EAGAIN。副作用重试使用原holder/代际/请求号和原摘要，未终结不淘汰；旧号缺记录E_STALE。 SpawnRequest的args在发布RUNNABLE前复制到新任务已计账的私有栈高地址端：args_len>0时arg_va=align_down(stack_top−args_len,16)，精确复制并清零对齐空隙，初始SP_EL0=arg_va（args位于SP以上）；x0=arg_va、x1=args_len。args_len=0时SP=stack_top、x0=x1=0。x2–x30、TPIDR_EL0、V0–V31、FPCR/FPSR全0；PC=核验e_entry，SP/args必须落合法栈映射，SPSR=允许EL0t；不支持隐含argc/envp/auxv。程序启动桩不得覆写args后再读取。

普通IPC receive v3：每个登记单向端点仅一个实际接收holder（启动/监督者更换须先关闭旧门并处理旧义务），每代endpoint_generation独立recv_seq从1开始严格递增；EL1有hi/retired和最多1条固定接收保留槽。recv_seq=hi+1且无未ACK槽才建立新请求；相同holder/代际/seq重试只返回同一冻结消息，旧已退休seq→E_STALE，跨越seq→EAGAIN，其他holder拒E_AUTH。接收调用flags仅bit0，reply_cap≥552（40+512）且全范围可写；未等待消息时不pin用户页。消息就绪后冻结队首及真实身份，预留完成credit并登记该接收请求；再pin输出页/受保护copyout，不在队列锁内复制。复制成功后按端点代际、接收槽和唯一队首原子提交出队及DONE；复制失败EFAULT保留同一保留槽、队首不出队，不交付第二接收者。即使部分用户字节已写也不代表完成；只认x0成功或同键重查。已出队但返回丢失时从DONE槽重拷冻结552B以内数据，不再次出队。

ACK：仍用0x31，flags=2、recv_seq为原DONE序号，x1–x3=0，x4=2；仅实际holder及当前代际可确认，原子清槽、推进retired、释放完成credit；同一已退休seq ACK幂等返回0（其他旧接收请求E_STALE）。未DONE ACK→E_BUSY，不清队首。非阻塞无可用消息EAGAIN、阻塞超时无消息E_TIMEOUT，不推进hi；已保留消息超时保持原键并可重查。撤销/退出关闭新受理，未出队槽可证无副作用后恢复队首并退休，已出队槽由可信监督者记录并接管确认，旧holder不能从新端点取数据。该旧协议每端点1KiB接收槽含冻结数据/元数据；总量按实际准入端点数与峰值义务计算，REF-A53-QEMU-4的32端点对应32KiB只是参考。完成槽独立计账，容量不足拒新端点，不覆盖未ACK槽。控制端点用下述ControlRPC，不占普通接收槽。

LEGACY-V0301-WIRE向量v2：svc_submitv：输入头16B magic:u32=0x43595656,vector_abi:u16=2（向量子协议版本，非系统调用ABI）,header_len:u16=16,count:u16(1..16),flags:u16=0,total_len:u32=16+28×count；后接主§8.8的28B项。输出头16B同magic/abi/len/count/flags,total_len=16+64×count；每项64B tag:u64,result:i32,kind:u16,flags:u16=0,value:48B。失败value全0；成功kind=1 FILE_STAT_BY_CAP、2 TASK_QUERY_BY_CAP；TaskInfo 48B或FileStat 48B（inode_id:u32,type:u16,reserved:u16=0,inode_gen:u64,size:u64,durable_write_seq:u64,acl_generation:u64,reserved:u64=0）。无权E_AUTH；FILE_STAT需FILE_READ或目录FILE_ENUM。整个输出容量先验证，逐项独立。

以下v3/v1旧封包保持兼容解析；仅本部署明确支持且语义未变的视图可开放，新特征需独立版本。SnapshotReply v3：72B头=magic:u32=0x4359534E,version:u16=3,len:u16=72,snapshot_seq:u64,boot_epoch:u64,ledger_generation:u64,core_generation:u64,target_id:u64,target_generation:u64,sample_local_ns:u64,domain_id:u16,count:u16,flags:u32=0；随后count=12个16B项(field_id:u16,present:u8,reserved:5B=0,value:u64)。field_id按主§5.2依次16..23、24..27；缺失present=0,value=0，存在=1；禁止混入其他域/候选字段。PlanKey 24B=boot_epoch/controller_epoch/plan_seq各u64；PlanQueryReply 64B=PlanKey、plan_version:u64、state:u16、flags:u16=0、result:i32、action_count:u16、terminal_count:u16、reserved:20B=0；state 1 PREPARED/2 PUBLISHED/3 APPLYING/4 TERMINAL/5 UNKNOWN。ApplyReport v1头96B（由0x43、ABI v3与EXECUTOR_REPORT端点标签共同绑定版本）：PlanKey、action_index:u16,domain_id:u16,state:u16(1 APPLIED/2 REJECTED/3 UNKNOWN/4 CANCELLED),flags:u16=0,target_id:u64,target_gen:u64,executor_gen:u64,plan_version:u64,result:i32,action_len:u32,completed_ns:u64,reserved:16B=0；随后精确action_len≤256B规范动作；匹配原apply_id及批准payload。APPLIED要求result=0及权威生效证据，UNKNOWN不释放，REJECTED/CANCELLED须证未开始/可靠终结。执行起点、各CPU实际执行区间、已登记预算周期ID及config_epoch由独立权威计费记录以完整apply_id关联，不由回执自报或推测。 本段为既有SnapshotReply v3；专用文件保护视图v4仅按主§13.1.1独立候选登记，不改变本段字节和旧字段语义。

本段仅列LEGACY-V0301-WIRE已冻结子协议；任何新增发现、分页或扩展控制协议须完整登记后方可开放。0x50子协议：FILE_SERVICE严格主§9.6.1；独立快照端点严格主§9.9（D7未冻结前保持生产封闭）；FILE_AUTH按真实静态端点op标签、magic/version/len区分ADMIT v3 128B及COMPLETE v1 56B，x3=0；ADMIT仅role12，COMPLETE仅role12或受保护接管恢复端点。CONTROL_DECISION_REGISTER v3请求256B或496B（主§6.1），回复8B result:i32+reserved:u32=0。SIGN_HANDSHAKE仅Verifier发SignerRequest/Reply v2；NET_ECHO使用主§2.4回声帧。其他已定义控制操作仅按主§2.2.3的ControlRPC v1静态标签；未定义或未核验Schema不得开放。FILE_AUTH的ADMIT/COMPLETE、EXECUTOR_FETCH/REPORT及本地必要审计/恢复属于底座协议；控制面关闭不关停这些服务或整类CONTROL_ENDPOINT，实际能力/对象/代际检查不变。接入发现、配置、状态查询及会话绑定须独立版本登记，不能占用旧op或保留字节改义。

### 8.5 IPC 与同步 D05

IPC授权契约：普通消息正文可携带待核验的数值型 handle，但不得转移 capability。EL1 依真实发送者与 x3 选择器验证 holder/对象/代际后生成受保护 AuthContext，端点回执须绑定 service_generation。同类型已存对象的能力复制/衰减 child.rights⊆parent.rights；FILE_CREATE/TASK_SPAWN 是先核验创建权、再按受保护 ObjectCreationPolicy 授新对象初始权限，不要求跨对象位掩码逐位包含。cap_revoke 非递归/批量、祖先门立即拒绝新操作；在途事务按证据收尾。

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 端点队列深度、消息速率、接收等待和缓冲占用按已授权范围采集；REF-A53-QEMU-4旧H为128/100000/100000/1000。新总容量不以模型H或旧u16宽度冒充无界支持，按相应观测版本协商。 |
| AI 建议 / 编码 | queue_budget与batch_limit候选由已登记ActionSchema和部署配置给出；REF-A53-QEMU-4为(8,1)、(32,4)、(64,8)、(128,16)。旧u16/u8编码不得由配置扩宽；超其范围使用已冻结新协议，否则拒绝。 |
| 执行 / 生效点 | 端点执行器只调整新消息准入和本次dequeue批量。实际物理容量由端点登记与部署预算预留，不再统一固定128；收缩先关闭新增消费，已有消息及未ACK义务不丢弃。同步原语消费真实队列、完成和唤醒预算。 |
| 硬约束 / 归属 | 通道 FIFO、消息权限和取消语义不变；控制/恢复保留通道不能被普通额度覆盖。空队列不等待凑满批次。 |
| 反馈 / 验收 | 带顺序号的突发消息验证接收序列、通知次数、批量与阻塞时间；发送者取消、接收者退出后无重复/悬空引用。 |
| 基线 / 失败行为 | 规则基线取本部署合法候选，REF-A53-QEMU-4为(32,4)；不足返回EAGAIN或可取消等待。唤醒与必要完成不依赖下一次模型推理。 |

### 8.8 系统调用与 ABI D08

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | REF-A53-QEMU-4与LEGACY-V0301-WIRE的观察特征：只读向量请求每秒:u32/H100000；服务p99:μs/u32/H100000；向量长度:u16/H16；错误比例:u16/H1000。H是旧FeatureSchema归一化分母；16同时是该旧请求布局的逐包向量上限，不是系统对象总量上限。新容量/分母或布局按F11与本分册的版本化契约登记，不重解释旧特征。 |
| AI 建议 / 编码 | LEGACY-V0301-WIRE向量v2及REF-A53-QEMU-4动作示例：action_kind=1：service_batch:u8∈{1,2,4,8}；svc_submitv 仅允许 FILE_STAT_BY_CAP=1 与 TASK_QUERY_BY_CAP=2，单向量≤16项。 |
| 执行 / 生效点 | 以下单向量格式检查仅对应已冻结v2；可扩展枚举采用独立分页协议，不能把多页伪装成一份原子向量：先复制完整向量并校验项数1–16、flags=0、tag在本向量内唯一及全部op属于白名单；格式或op非法时在投递任何项前拒绝整向量。每项请求为op:u16、flags:u16、cap:u64、object_gen:u64、tag:u64。分发器只把送往同一服务的当前可用项按service_batch分块；每项执行前独立校验能力和对象代际。结果携带原tag及逐项成功值或错误，不承诺跨项原子快照。 |
| 硬约束 / 归属 | 每项独立校验能力、代际及结果缓冲；不得合并普通syscall、写入、授予或互相依赖操作。合法op的对象失效、权限失败、取消或服务超时只终结相应项，其他项继续，已完成结果不被覆盖或回滚。当前可用项立即发出，不等待新请求凑批；普通队列额度和完成额度按第3章先行预留。 |
| 反馈 / 验收 | 旧v2兼容回归：混合FILE_STAT/TASK_QUERY的16项向量在不同批量下核对服务IPC次数；注入一个旧代际能力、单项超时及非法op，分别验证逐项错误与整向量执行前拒绝边界。其余合法项的数据、权限结果及tag对应一致，反馈逐项成本与p99。 |
| 基线 / 失败行为 | REF-A53-QEMU-4的规则基线批量为1；其他部署选择已登记允许范围内的基线并验证时延、权限与完成预算。非法op整向量在执行前拒绝，合法op的对象错误按项返回。 |

## 安6 系统调用安全（SEC-S）

负责人角色：EL1 ABI/内核对象/IPC 工作组　|　原文定位：主§2.2、主§3.2、主§6.1、主§8.8、A07/E05/E06/H01

### 目标与不适用范围

实现系统调用统一信任门：寄存器 ABI、用户缓冲、有界拷贝、能力检查、同步/异步结果、请求幂等和服务向量分发都不跨权限边界。

原生配置维护现有 x8 号和 x0–x5/x0 约定：0x01–04、0x10–13、0x20–22、0x30–32、0x40–43、0x50；原生 ABI 不添加隐式新 syscall。可选 Linux ABI 使用本册“Linux 应用兼容纳入（LAC）”所列的独立 personality，不复用原生调用号解释。

### 威胁输入与安全拒绝条件

整数溢出/越界/未对齐造成用户到内核越界

检查后用户修改或unmap参数缓冲（TOCTOU）

有副作用后copy_to_user失败引起重做

非法角色调用submit_plan/report_result/control decision

混合只读向量非法op绕过逐项cap检查

长时间阻塞持内核自旋锁等待外部服务

### 受保护对象与最小数据结构

| 对象 | 字段/约束 | 权威来源及生存边界 |
| --- | --- | --- |
| SyscallFrame（内核栈） | trap_origin、x8、x0–x5、PC/SP/PSTATE、task_handle+generation | 异常从EL0进入前先鉴别异常来源；完整保存必要寄存器状态 |
| UserCopy（内核临时） | user_va、requested_len、validated_len、受保护命令副本及独立pin_lease | 操作及授权元数据先完整复制，仅解析稳定副本；pin只保护缓冲寿命，DMA数据稳定性另按F03/F08的复制或独占交接证明；不长期保留EL0裸指针 |
| RequestReceipt（既有内存态） | request_id、caller、object_generation、state、result/status_query | 副作用结果未知可按同键查询，不将 EFAULT 当撤销 |
| VectorItem（内核有界副本） | op:u16、flags:u16、cap:u64、object_gen:u64、tag:u64 | 旧向量v2：只有FILE_STAT_BY_CAP/TASK_QUERY_BY_CAP，项数1..16，tag唯一 |

### 对象状态机与线性化边界

| 状态转换 | 确定性前提 / 发布点 | 失败与对账 |
| --- | --- | --- |
| TRAP → DECODE | 按x8分发表，逐入口检查主§2.2.2 x0–x5保留0、长度、枚举；拒未知号；不存在实际参数个数。 | 未知号不调用任何子系统 |
| DECODE → COPY_INPUT | checked_add边界、用户页访问权限、完整故障可恢复复制 | 输入失败EFAULT，执行无副作用 |
| COPY_INPUT → AUTHORIZE | 由真实任务/角色/capability校验操作、对象代际和资源额度 | 权限不足绝不预留有效资源 |
| AUTHORIZE → ACCEPTED/INFLIGHT | 幂等键登记、完成credit预占，阻塞前保存副本/固定页 | 新副作用前重验撤销/代际/预算 |
| INFLIGHT → COMMITTED/UNKNOWN | 子系统按自身完成与持久/设备证据更新受保护结果 | 超时不改写为未执行 |
| COMMITTED → COPY_OUTPUT/QUERYABLE | 复制输出，失败返EFAULT但留原request_id及结果可查 | 已发生副作用不再次执行 |

### 核心处理流程（可直接转为实现任务）

1. EL0 通过SVC进入时检查异常级、x8范围、x0–x5及调用者任务代际；上下文切换完整保存通用寄存器、PC/SP/PSTATE和启用的FP/SIMD及FPCR/FPSR，防跨任务残留。

2. 所有用户长度与地址采用先检查加法溢出、对齐、允许EL0访问区间、页访问权，再以可处理缺页失败的方式完整复制至有界内核副本，仅解析副本。

3. 任何能阻塞的 syscall 在解锁后使用内核副本或显式pin；从阻塞返回时重验cap generation、object generation和目标角色资格。

4. 0x41 submit_plan只准本地唯一发布代理，核验本地登记DecisionRecord、RuleProfile与受支持Plan。来源于可选控制面的所有提案及试验须在本地受理点证明scope/真实来源/接入会话仍有效，不能凭source字段绕过；本地规则与已受理旧键不因DETACHED失效。0x43仅登记执行器可提交绑定apply_id的真实完成，控制面/AI/网络正文均不得伪造。

5. 0x50的CONTROL_DECISION_REGISTER仅本地确定性控制器可调用；file/network、FILE_AUTH与执行fetch/report按自身能力在副作用点重验，并在DETACHED独立可用。接入管理由本地受保护入口提供，不等待待关闭控制面响应；缺少新接入Schema或在线切换能力时明确拒绝该功能，不阻塞已支持本地服务。

旧向量v2处理规则：6. 0x32 svc_submitv：1–16项、flags=0、tag唯一、op仅FILE_STAT_BY_CAP=1或TASK_QUERY_BY_CAP=2；整向量格式非法时在投递任一项前拒绝；合法项各自做cap/代际核验。

REF-A53-QEMU-4动作示例：7. D08 service_batch∈{1,2,4,8}仅合并同服务当前可用只读请求；不合并写入/授权/依赖操作，不等待凑满；逐项结果标签不可交换。

### 并发交错 / 锁与资源安全

另一线程改写/unmap用户缓冲与 syscall 解析并发：只依赖内核稳定副本，拒绝重读取原指针。

已受理写/设备请求完成后，结果输出缓冲被撤映射：返EFAULT且同request_id查到真实完成，不重复执行。

vector中一个对象旧代际、一个服务超时：只影响对应项，合法项不回滚；全局非法op则全部不执行。

控制器重启与submit_plan：旧controller_epoch新提交拒绝，但已经受理的动作按旧键对账。

LEGACY-V0301-WIRE保留ABI v3、PlanHeader v2 64B、PolicyEnvelope v2 144B、Advice v1 152B、DecisionRecord v3 256B、计划≤6464B及向量≤16的解析上界。它们是旧协议表示约束，不是全系统容量上限；新候选规模须升版RuleProfile/允许集合、Advice/Disposition、Decision、TrialPermit、Plan及幂等摘要整条链。真实暂存、元数据和完成额度仍在受理前按部署预算预留。

降级与失败路径：格式/能力/地址失败在副作用前拒绝；队列与完成槽不足则在准入前背压；输出EFAULT仅代表未返回数据；未知执行结果保持查询与有界收据。

### 实现产物与接口责任

syscall_gate.rs：异常/调用号/参数整体验证与分发

user_copy.rs：有界copyin/copyout、EFAULT与可恢复fault

receipt_table.rs：幂等、UNKNOWN与输出失败查询

svc_submitv_guard.rs：只读白名单、逐项隔离；syscall_security_tests.rs

### 验收测试：SEC-S01～13（13项）

### SEC-S 实施契约

全部 16 个异常向量按所在 EL/SP、AArch64/AArch32、同步/IRQ/FIQ/SError 逐一赋予确定性分派；EL1/SP_EL0/FIQ/不可归因错误不能落入默认空桩。EL0 AArch32 必须拒绝，ERET 前强制 SPSR.M[4:0]=0、PSTATE.SS=0，并恢复除 x0 返回值外全部已保存的 EL0 通用寄存器；内核临时值不带回用户。

WFI/WFE陷入且ESR确认时保存ELR checked+4并有界yield，不重复陷入；CTR_EL0模拟按F01。锁/IRQ-off受后端验证预算约束。IPC、service_call、Signer等绝对等待上限由支持的协议与已授权配置共同限定（REF-A53-QEMU-4为1000/500/250ms），不得超过外层剩余期限。超时只停止等待，已受理副作用保留UNKNOWN及原查询键。

响应 IPC 须由 EL1 从真实服务端点持有者代际生成 sender 身份，并绑定 request_id、目标 task_gen、service_gen 和内容摘要；未授权服务不能伪造成功响应。不存在与无权访问均报 E_AUTH，不承诺常量时延不可探测（防止把本版错误码统一误称为完整侧信道防护）。

| 测试ID | 故障/并发输入 | 必须观察到的结果 | 原文回归 |
| --- | --- | --- | --- |
| SEC-S01 | 未知 x8 调用号、各调用参数保留位非法、地址长度/乘法溢出 | 副作用前拒绝，内核状态不变 遍历全部19个已登记调用号、所有保留位及新旧ABI；0x32头/逐项权限及对齐规则纳入反例。 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | A07 |
| SEC-S02 | 另线程修改/撤映射copyin输入 | 只解析稳定副本，失败EFAULT | E05 |
| SEC-S03 | 完成写操作后使输出buffer不可写 | EFAULT但同request_id查询到原完成 覆盖recv reply_cap<552前置拒绝、copyout EFAULT保留队首、同recv_seq重试、DONE丢回复、ACK及旧seq拒绝；出队最多一次。 | E05/E15 |
| SEC-S04 | AI/网络/业务伪造submit_plan或控制登记 | 全部E_AUTH，不生策略版本/资源变化 | H01 |
| SEC-S05 | 伪造report_result及旧执行器代际 | 拒绝，无依赖开放/资源释放 逐15域验证真实执行者与对象绑定；EL1域0x43拒绝，role12仅D04、role13无回执权；错域/旧代际E_AUTH/E_STALE，不释放资源。 D10批量和回执仅EL1；TLS Verifier、Signer及解析器伪造FETCH/REPORT拒绝；真实发送/完成仍计账。 | E06 |
| SEC-S06 | 16项svc_submitv含非法op/重复tag | 执行前整体拒绝，零项投递 | 主§8.8 |
| SEC-S07 | 16项合法向量中1项能力撤销1项超时 | 逐项结果隔离，其余正确tag与值 | 主§8.8 |
| SEC-S08 | AI停机、完成队列已满、syscall并发 | 确定性完成/恢复继续；先背压后接单 | A11/H03 |
| SEC-S09 | SVC 返回 EL0、异步异常上下文切换与临时寄存器污染 | 仅写回 ABI 指定结果且不泄露 EL1 临时状态；正常 EL0 x1–x30、SP_EL0、TPIDR_EL0 保存语义不被破坏 | 主§2.2.1 / Judge-S |
| SEC-S10 | 跨权限 task_query/file 查询同一不存在对象与真实无权对象 | 对外返回相同拒绝错误，非授权侧无法凭结果确认其他对象存在 | 安§0.7 / Judge-S |
| SEC-S11 | DENY洪泛、组/管理/恢复槽满、消费者停摆、强制撤销 | DENY独立；新授权拒绝；撤销/隔离/必要完成继续，RecoveryProof降级；接管不覆盖未确认槽 审计读取/ACK和接管验证真实role11与代际；错误回执不释放槽。 | SEC-S / 主§13 |
| SEC-S12 | 双向 IPC 应答伪造与同请求不同代际 | 应答绑定内核端点真实 sender、request_id、service_gen 与目标任务/超时 控制RPC逐op角色/代际、序号、ACK重放及旧封包拒绝；advice sidecar关联及伪COMPLETE拒绝。 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | SEC-S / 主§13 |
| SEC-S13 | try_lock竞争、配置定义的IRQ-off/等待期限边界、寄存器图样；REF-A53-QEMU-4另保留500/1000ms场景 | 不持锁等待，记录每次屏蔽、尝试、获锁、解锁和恢复时间；多锁不叠加各自预算。按本后端冻结的锁深、工作量及IRQ-off界判定；REF-A53-QEMU-4保持8把实际锁、5μs尝试、45μs工作和50μs总区间作为参考门槛。队列取消/超时有界退队，完成/恢复不等普通票。缺实际证据不得PASS，也不得把参考门槛宣称为所有硬件的实测保证。 | SEC-S / 主§13 |

本版系统调用安全要求：x8/x0–x5 是固定寄存器约定，没有可观察的“实际参数个数”；原 SEC-S01 的“非法参数数目”改为逐调用保留位、结构长度、允许范围、checked_add/checked_mul 与指针对齐检查。请求输入使用 主§2.2.1 的受限 EL1 临时映射完成 copyin/copyout，任何内核结构/padding 在返回用户前必须清零。

系统调用返回仅可改变x0（错误/结果）；x1–x30、SP_EL0、TPIDR_EL0及其余已规定用户可见状态按保存帧原样恢复。不存在“未定义的显式clobber列表”，也不得从EL1暂存寄存器回写用户状态。非SVC中断/异常按相应协议恢复完整用户上下文。

对外错误码统一见下表，x0为负i64；FileServiceReply.result为相同负i32。无权或非本人不存在对象统一E_AUTH；仅真实holder的旧代际E_STALE；格式E_FORMAT、用户页EFAULT。错误分类先验证holder，不承诺常量时延。UNKNOWN是状态，不是未执行；超时返回E_TIMEOUT并保留原键。

| 符号 | 数值 | 含义 |
| --- | --- | --- |
| E_AUTH | -1 | 无权或非本人不存在 |
| E_FORMAT | -2 | 结构/范围非法 |
| E_SCHEMA | -3 | 版本/Schema不符 |
| E_STALE / ESTALE | -4 | 本人旧代际/已退休 |
| E_CONFLICT | -5 | 同键异摘要 |
| E_TIMEOUT | -6 | 等待截止 |
| E_EXPIRED | -7 | 许可/计划过期 |
| E_CAPACITY | -8 | 已协商接口或已准入实例容量不足；不得暗示所有部署共享同一固定架构上限 |
| E_BUDGET | -9 | 资源预算不足 |
| E_BUSY / EBUSY | -10 | 对象仍被引用 |
| E_UNSUPPORTED | -11 | 未支持操作 |
| EFAULT | -12 | 用户复制失败 |
| EAGAIN | -13 | 暂时背压/序号未到 |
| ENOMEM | -14 | 物理页不足 |
| ENOSPC | -15 | 持久槽/块不足 |
| EIO | -16 | 设备/介质错误 |

### SEC-S / V0.30.1 公共入口与分片公平门

沿用19调用号、真实EL0身份及现有子协议；统一受保护请求上下文减少重复解析，逐操作仍须在真实生效点重验。普通全局FIFO改为主§3.2/3.4分片公平门；0x50独立快照端点按主§9.9待D7冻结，旧封包不得隐式接受。 权限及撤销统一采用主§2.5.1同家族门线性化；主体、资源与实际对象约束按§7.5.1.1同受理点闭合。 新增实施细化及复审判据按主§11.8相关V301追溯，不替代原SEC测试。

## V0.30.3 能力发现、稳定资源引用与协议兼容

新增接口为DRAFT；精确opcode、Schema及权限矩阵未冻结前保持关闭，不新增隐式系统调用。沿用19调用号与寄存器约定，通过受保护清单提供的发现端点，经0x50服务子协议查询支持版本、功能、当前已准入容量及单次工作边界。分别发现本地独立启动、控制面启动接入、热接入/断开、可用Schema及受权scope。不能依赖待发现对象或待接入控制面先构造权限；引导时由本地底座提供最小合法发现和开关状态能力。

发现结果分别标记HardwareCapabilities事实、DeploymentProfile配置与当前准入状态，携带config_epoch、topology_epoch、authority_epoch及对象代际。能力发现不授权动作；配置增加不能绕过wire宽度、内存、硬件或恢复证明。旧group_id:u32、assigned_cpu:u32、0xffffffff哨兵及计数字段仅按原版本解释，稳定对象ID/generation在新协议中显式定义；无法无损映射则拒绝旧调用，不截断或重编号冒充。

单包字节数、单批项数、总对象数与并发在途数分别登记。LEGACY-V0301-WIRE的512B消息、16项向量和固定结构字节仍严格校验；总端点/资源域/队列容量可由新配置改变。扩大单包或语义必须升协议，增加总对象优先采用分页与间接引用，不能把一个配置数字直接写入固定长度缓冲。

新的资源查询和服务封包以类型化ResourceRef、request_id及稳定规范摘要关联真实对象。角色、计账域与执行CPU是独立信息：任何CPU上的普通业务不获得控制能力，合法角色换CPU不失去原有资格。上下文和收据跨迁移保留原资源归因，不按当前CPU回账。

## V0.30.3 分页一致视图与逐页授权

分页查询由BeginSnapshot、ReadSnapshotPage、ReleaseSnapshot等逻辑操作组成，具体wire待独立Schema冻结。token绑定真实holder/代际、查询摘要、固定视图版本、授权范围和有效期；每页在最终授权门再次核验当前能力、祖先撤销、ACL及对象代际。token冻结数据，不冻结已撤销权限；撤销前已受理页按原义务完成，后续页拒绝。

强一致视图必须给出可证明逻辑切点和跨分片提交边界；采用可保留旧版本的epoch/MVCC登记，不把持续写入期间反复双遍扫描失败包装为可扩展性。无法形成声明一致性时明确背压/失败，不在线换新快照继续游标。快照读取仅供观测，提交动作仍重验当前权威状态。

页大小由单次字节/CPU预算限制，不限制总查询对象数。稳定游标、旧版本、授权重验和释放均计元数据预算；过期、新授权不足或无法保留版本时显式返回对应结果。隐藏内部全局审计/其他主体数据的规则保持。分页完成不证明候选推荐全局最优；候选范围与覆盖证据按F11处理。

待验收：在CPU0/其他CPU、迁移、能力撤销、热插拔、持续写入和资源耗尽下核对相同接口结果；跨越旧总容量但不违反单包表示；旧/新版本互拒、摘要不混用、回执与幂等不重执行。新增测试尚未运行。

## V0.30.3 控制面接入接口与收据连续性

接入层仅为本机受保护接口，不引入远程控制节点、集群协议或宿主代理。沿既有19个syscall及0x50服务扩展配置/查询等逻辑操作；具体opcode、Schema、权限矩阵和状态回复字节待G1冻结，不臆造现有调用号，不在LEGACY封包reserved字段塞接入身份。control_plane.enabled默认true且显式false持久化；开关权限由当前有效本地规则与真实capability授予，目标配置、控制面、AI或训练器不能批准自身接入或扩权。

接入请求须在冻结契约中绑定真实holder/代际、scope、幂等请求键、期望配置版本、接入意图及规范摘要；当前配置、实际接入观察态、待完成事项及阻塞原因分别查询。DETACHED/ATTACHING/ATTACHED/DETACHING由SAD-00 §14.4配置事务导出，不设另一提交状态机。重复同键同摘要查询原结果，异摘要或旧会话拒绝；等待超时不取消真实义务，也不伪造已断开或已接入。

本地提案受理门与DETACH边界串行判定当前配置、scope及真实接入会话。门前已正式受理操作按原request_id/apply_id保管，门后旧会话不得制造新副作用；未受理控制面提案、试验与可选观测请求均受同门限制，不因自称RULE_ONLY/AUTHORIZED_TRIAL而例外。底座原键查询、执行fetch/report、FILE_AUTH、审计与完成恢复不依赖有效控制面会话，防止断开后失去真实完成渠道。

关闭该scope的控制面订阅与遥测导出须撤销对应会话能力、处理已登记输出引用与迟到消息，不能让业务热路径等待控制面ACK。实际已交付数据不能靠开关收回；本地安全计量与审计照常。共享端点/进程服务其他scope时按授权对象隔离，仅停对应接入，不整体销毁仍承重端点或清空未确认槽。

ATTACH先按本地权威一致视图同步有效配置、资源/配额账本、对象/主体代际、权限撤销、计划版本及在途/UNKNOWN，再在实际生效点重验相关版本。同步可用受保护分页及稳定引用，页数/批次受能力与预算限制，变化时重取受影响范围；控制面旧缓存或旧session消息不得恢复已撤销权或重复执行。重接不重置BootEpoch、预算或本地owner/authority/controller；是否新增接入代际字段由独立Schema冻结，不能借用advisor_epoch。

验收增加冷OFF的新任务/文件/认证/IPC及原键完成查询、切换与提案受理/输出复制/撤销交错、旧会话重放、跨scope越权、FILE_AUTH与fetch/report持续可用、同键重试及新Schema不支持拒绝。保留原SEC-S和全部19入口负向证明；新能力未实现或未运行均为NOT_RUN，不以配置读取成功代替热切换。

## V0.30.3 设备服务与本地执行入口（V0.30.3整合，机器契约待冻结）

保留19个syscall编号及旧wire确切语义。CDI/DriverRequest等对象由F08 §8.11A定义，若跨EL0保护域，使用现有受保护service_call/IPC承载独立已登记子协议；新设备端点/对象/角色/权限、长度、编码、错误、幂等键及ACK水位待F04/F08/F13共同冻结。未定义端点或版本保持封闭，不挪保留位、不把消息中的cap/身份、CPU号或普通IPC当授权。请求头、操作、长度、方向、引用列表及授权所依据的字段须完整复制到有界受保护副本，只解析和摘要绑定该副本。pin仅固定页的生存期，不证明内容不可改写；设备读取的数据若参与已核验语义，须采用受保护副本或经F03证明关闭全部未授权可写别名的独占所有权交接。输出页的pin与可写范围单独核验。真实holder/端点身份、祖先/对象代际、scope、原键摘要、绝对截止、资源/完成credit均按权威门核验。输出复制失败保留真实终态以原键查询，不重做物理副作用。

本地FAST/SLOW/PROTECT/COMPLETE_RECOVER使用同一授权、请求寿命与专业完成语义；快速IPC不需要每次controller/publisher或可选控制面往返；关闭接入不关闭必要本地设备、FILE_AUTH、审计/回执/恢复端点。新请求与撤销/绑定变化并发在F13门线性化；迟到/伪造完成不解除资源。参见V302-DB01–03/06/07、CDCF-T04/06/09/13–15；原SEC-S全部保留。

## V0.30.3 设备输入快照与分层回执（审核修订，Proposed）

本节落实 V303-CORE02/05/06。CDCF请求沿F08独立子协议登记，保留19个既有系统调用编号。冻结请求元数据、DMA数据所有权、输出缓冲生命周期分别核验；输入摘要仅绑定已冻结副本及其确定的操作语义，不以仍可写用户页的瞬时哈希作为之后执行的授权依据。请求进入等待、路径切换或迁核后，只从受保护状态恢复，实际副作用前仍按F13门重验。

请求状态至少分清受理前拒绝、已受理待证、已证终态与已交付确认；具体状态编码、字段宽度与水位仍待独立Schema。取消是请求，不是无副作用证明；超时不自动取消；copyout失败不改变真实结果；ACK不替代设备停止、持久完成和资源回收证明。查询、取消和ACK分别校验当前实际访问权；原发起者撤销或退出后，由既有获授权监督/恢复路径接管原键义务，不能借旧会话复活权限。

句柄槽代际、TaskRef/object_generation、cap/holder generation、binding/queue generation及scope/owner/config/authority各按真实类型和语义使用。旧接口仅在无损表达且授权绑定完整时适配，不能截断宽度、补默认scope或把相等数值当同一身份。SEC-S01/02/03/12与CDCF-T05/09/11验证错类型、输入改写、ACK越权、丢回复与迟到旧代际；新增封包和适配向量未冻结前保持关闭。

## Linux 应用兼容纳入（LAC）

本增补属于 V0.30.3 主包整合修订 linux-app-integration-r1，技术选择仍为 Proposed，新增运行 NOT_RUN。与旧段落的关系按下列原生配置/兼容配置边界解释。

原生 ABI 继续只维护原 19 个调用号及既有参数、wire 和 reserved 原义；可选 Linux ABI 由独立 personality 解释。必须先检查受保护进程 ABI，再解释调用号，特别覆盖原生 0x40、0x50 与 Linux 编号重叠；未支持的 Linux 调用不得落入原生入口。

跨前端/后端契约固定布局、错误、提交点、输出可见性、取消和部分完成。续执行保存原请求键、已提交副作用和完成责任；close 已移除 FD 后不能自动重放旧 close。用户显式再次调用 close(fd) 是基于当前 FD 表的新请求，不提供对复用整数的特殊保护。

FD/OFD、SCM_RIGHTS 和等待引用保留主体、对象、权限谱系及额度；接收与撤销共用当前授权门。SCM 引用环须有有界回收或明确拒绝，不能借辅助数据隐式提升原生权限。

设计来源：[Linux 应用兼容专章](../04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) §6、§8.3、§10.1、§12、§18；需求 LA-R02、LA-R03、LA-R04、LA-R05、LA-R08；对应候选测试 LA-T01、LA-T04、LA-T08、LA-T09、LA-T10、LA-T11、LA-T18。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。


## 浏览器移植纳入（BROWSER）

本增补属于 V0.30.3 主包整合修订 browser-port-integration-r1。浏览器专章修订 0.2；技术选择与新增契约 Proposed，具体配置 UNBOUND，运行 NOT_RUN。

浏览器 Linux ABI 请求必须先消费受保护 AbiBinding，再解释 syscall 号码。原生 19 个调用、wire 与 reserved 原义保持；0x40/0x50 冲突和历史 NativeOs 表交叉均为必需负例。Linux 缺失能力真实返回，不回退到原生分派；本文不分配新 syscall 或伪造已有可用通道。

候选桥接由可信 launcher 安装子进程模板，后续受控操作经明确授权的服务通道承接。B0 绑定 transport、入口符号、服务/对象身份、编码版本、稳定输入、长度/附件上限、授权交集、线性化点、撤权、取消、错误、队列及恢复供给；这些当前均为待冻结契约。

Mojo 与 FD/共享页传递保留来源、权限谱系、对象及会话代际、接收配额和可信完成。可变共享元数据在授权与使用期间须具稳定视图，pin 不能替代不可变性。新授权准入与已受理工作的完成分开；旧整数、旧端点和重试不能复活已失效对象或清除原请求责任。

设计来源：[浏览器移植专章](../05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) §5.2、§6.1、§6.2、§7.1；需求 BR-18、BR-19、BR-20、BR-21；候选测试 BP-T18、BP-T19、BP-T20、BP-T21。具体输入、判据和证据依赖见[验证计划](../05_浏览器移植/verification_plan.json)，变更追溯见[合入记录](../03_来源与追溯/浏览器移植合入记录.json)。
