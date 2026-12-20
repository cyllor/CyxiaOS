# CyxiaOS V0.30.3 系统调用与IPC

> [总体架构](../01_总体架构设计.md) · [接口与责任](../02_架构决策与接口契约.md) · [需求与验收](../03_需求与验收追溯矩阵.md) · [实施边界](../04_实施阶段与开放事项.md)
>
> 本册承接 F04 设计责任。原专项节号保留作检索键，历史运行只适用于所列提交、配置及平台。

| 项 | 内容 |
| --- | --- |
| 职责范围 | ABI 分派、等待登记、IPC 与在途引用 |
| 相关不变量 | N2、N4、N5（定义见[总体设计 §5](../01_总体架构设计.md)） |


V0.30.3　F04　功能设计规范

V0.30.3 DRAFT。文档日期：2026-12-06。G0 REVIEW_PENDING；G1 NOT_READY；G2/G3/G4-QEMU/G5-ARCH NOT_RUN。

本册为V0.30.3完整整合正文：继承R2/R3有效条款，应用本轮CyxArch审核修订，并补入本册V0.30.3细化章节。统一CPU调度和控制面可选接入由用户本轮明确确认；其他新增细化为Proposed，精确机器契约与运行证据仍待对应门禁。原章节键、测试ID和协议/介质版本保留，历史修订记录不构成本版运行通过。

职责与范围：既有19个系统调用号和LEGACY-V0301-WIRE布局、受保护IPC、D05/D08及SEC-S；新增能力发现、资源引用和分页接口演进契约。

原条款定位：2.2；2.2.1 末尾（调用号表）；2.2.2；8.5、8.8；安6（SEC-S01–13）。寄存器与异常向量见 F01 §2.2.1，ControlRPC 见 F11 §2.2.3。

引用约定：主§、安§、既有测试ID和协议版本保留为稳定定位；本册当前设计身份为V0.30.3。章节中的旧版号若用于历史来源、兼容格式或引入版本，保持原义。新增审核条款以所列问题编号追溯；源文与修订映射见[追溯矩阵](../03_需求与验收追溯矩阵.md#sources)。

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


#### FD/OFD 与事件（原 LAC §10.1）


FD 是进程局部表项；OFD 持偏移/文件状态，底层对象持实际资源。dup/fork/SCM_RIGHTS、CLOEXEC、非阻塞状态和引用寿命按各自层次处理。等待记录不能只记一个可复用的整数 FD；必须持稳定 OFD 引用与适用代际。

pipe、Unix socket、poll/ppoll、epoll LT/ET/ONESHOT、eventfd、timerfd、信号 FD、inotify 及 POSIX 时钟分别登记。epoll 注册身份涉及 FD 与 OFD 的组合，不能把 close/reopen 后同号 FD 当旧注册；ET/ONESHOT 与 rearm 的实际边界必须测试。[W16](../03_需求与验收追溯矩阵.md#la-w16)

SCM_RIGHTS 仅在已授权对象种类与通信域内安装同一个 OFD 的引用，预留接收 FD 槽、引用与授权额度。保持共享偏移、文件状态和原访问模式，CLOEXEC 按接收 flags 单独处理。权限不足时拒绝受限转移；不得把 rw FD 静默降成 ro 后仍宣称等价。辅助数据截断、部分安装、多余 FD 关闭和 socket 关闭时的在途引用回收按冻结 Linux 语义验证。普通 F04 IPC 中的数字 handle 仍不产生 capability 转移。[W17](../03_需求与验收追溯矩阵.md#la-w17)[P04](../03_需求与验收追溯矩阵.md#la-p04)

PTY/TTY 子集应覆盖 shell 必需的 termios、窗口大小、控制终端、前台进程组、Ctrl-C/停止/继续、流控及回收。只有非交互命令通过时，不能把交互 shell 记为通过。


#### Mojo、共享内存和事件循环（原 浏览器 §5.2）


先保持 Mojo 上层接口，适配其平台传输和对象承接。实际调用清单从冻结构建提取；候选依赖包括 Unix socket/socketpair、SCM_RIGHTS、共享映射、memfd 与 seal、epoll/eventfd/计时等待及关闭通知。

核对消息长度、附件数量、稳定元数据、发送者身份、对象代际、FD 权限和接收配额。共享页物理容量只计一次，各主体引用和权限分别管理；FD 整数复用不能复活旧对象。pin 不代表元数据不会被并发改写。

关闭、进程退出和超时不自动撤销底层已受理工作。可信完成、页映射失效、引用排空与结果收据退休分别证明。[P1](../03_需求与验收追溯矩阵.md#br-p1)[P3](../03_需求与验收追溯矩阵.md#br-p3)


### 8.8 系统调用与 ABI D08

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | REF-A53-QEMU-4与LEGACY-V0301-WIRE的观察特征：只读向量请求每秒:u32/H100000；服务p99:μs/u32/H100000；向量长度:u16/H16；错误比例:u16/H1000。H是旧FeatureSchema归一化分母；16同时是该旧请求布局的逐包向量上限，不是系统对象总量上限。新容量/分母或布局按F11与本分册的版本化契约登记，不重解释旧特征。 |
| AI 建议 / 编码 | LEGACY-V0301-WIRE向量v2及REF-A53-QEMU-4动作示例：action_kind=1：service_batch:u8∈{1,2,4,8}；svc_submitv 仅允许 FILE_STAT_BY_CAP=1 与 TASK_QUERY_BY_CAP=2，单向量≤16项。 |
| 执行 / 生效点 | 以下单向量格式检查仅对应已冻结v2；可扩展枚举采用独立分页协议，不能把多页伪装成一份原子向量：先复制完整向量并校验项数1–16、flags=0、tag在本向量内唯一及全部op属于白名单；格式或op非法时在投递任何项前拒绝整向量。每项请求为op:u16、flags:u16、cap:u64、object_gen:u64、tag:u64。分发器只把送往同一服务的当前可用项按service_batch分块；每项执行前独立校验能力和对象代际。结果携带原tag及逐项成功值或错误，不承诺跨项原子快照。 |
| 硬约束 / 归属 | 每项独立校验能力、代际及结果缓冲；不得合并普通syscall、写入、授予或互相依赖操作。合法op的对象失效、权限失败、取消或服务超时只终结相应项，其他项继续，已完成结果不被覆盖或回滚。当前可用项立即发出，不等待新请求凑批；普通队列额度和完成额度按第3章先行预留。 |
| 反馈 / 验收 | 旧v2兼容回归：混合FILE_STAT/TASK_QUERY的16项向量在不同批量下核对服务IPC次数；注入一个旧代际能力、单项超时及非法op，分别验证逐项错误与整向量执行前拒绝边界。其余合法项的数据、权限结果及tag对应一致，反馈逐项成本与p99。 |
| 基线 / 失败行为 | REF-A53-QEMU-4的规则基线批量为1；其他部署选择已登记允许范围内的基线并验证时延、权限与完成预算。非法op整向量在执行前拒绝，合法op的对象错误按项返回。 |


#### 专项融合要点

**增量**
- **ABI 命名空间（LAC §6）**：受保护 `AbiBinding` 在解释调用号前选 ISA 与调用表；Linux 未实现调用只返回该 ABI 的 `ENOSYS`，不回落原生表或历史 NativeOs 表；原生 19 个 syscall 与旧 wire 保持原义。强制负控：Linux `64`＝write 对原生 `0x40`＝read_snapshot；Linux `80`＝fstat 对原生 `0x50`＝service_call。
- **生产准入路径**：受保护装载器 → Linux `AbiBinding` 安装 → posix 原生对象后端。Linux personality 构造器是 opt-in、feature-gated 的门控候选，当前 Linux 分支返回 -38 且不检查调用号。
- **接口契约粒度**：每个调用登记编号、寄存器宽度、结构布局、复制规则、所有者、授权、阻塞/重启、线性化点、errno、配额、生命周期；可忽略位与必须拒绝位分开；嵌套指针不得只校验外层。
- **等待登记（R1 WP03）**：单次等待 PREPARED → ENROLLED → 唯一终态 → DELIVERED → RETIRED；epoll interest 是长期订阅，交付一次事件不退休订阅；futex 值比较与阻塞登记原子有序，共享 futex 用真实共享存储身份；LT/ET/ONESHOT 分别验证。
- **在途引用图**：SCM_RIGHTS 在 send 入队保留附件引用和队列额度，在 recv 提交时准备实际接收槽并核验授权；发送者权限或 FD 数字不授予接收方权限；可成环的引用图须有有限回收规则。
- **受保护 ABI → 原生安全入口（BR §6.1）**：沙箱相关调用经受保护入口进入原生服务，须冻结 transport、版本、编码、错误、取消与队列上限。
- **Mojo/共享页**：BR-21 的共享页、FD、事件语义属 F04 与 F03 联合验证。

**边界**：原生 F04 对外的 `E_AUTH` 合并规则保持；Linux 的具体 errno 由 VFS 权威的类型化查找结果提供，不能由此额外探测视图外对象。
**来源**：LAC §6；R1 WP03；Browser §5.2、§6.1。

#### ABI 分派与失败语义（原 LAC §6）


##### 首要不变量

1. 在解释调用号前，由受保护的 `AbiBinding` 选择 ISA 与 syscall 表。
2. Linux 未实现调用不能再次尝试 F04 原生表或历史 `NativeOs` 表。
3. 线程和 fork 子进程继承绑定；exec 只在验证目标映像、权限和运行时之后原子更新允许变化的部分。
4. Linux `personality()` 若实现，只能影响已登记的 Linux 行为位，不能变更内核信任域或任意切换 ABI。
5. 原生 F04 的 19 个 syscall 和旧 wire 保持原义；Linux 调用号属于独立命名空间，不塞入原生 reserved 字段。

现有真实撞号可直接用于反例：AArch64 Linux `64/0x40` 是 `write`，F04 `0x40` 是 `read_snapshot`；Linux `80/0x50` 是 `fstat`，F04 `0x50` 是 `service_call`。必须用同一数字、不同受保护 ABI 绑定测试误分派和权限绕过。[P04](../03_需求与验收追溯矩阵.md#la-p04)[P07](../03_需求与验收追溯矩阵.md#la-p07)

##### 接口契约不能只列函数名

每个支持的调用/子操作都应登记：目标 ISA 编号、寄存器与宽度、结构布局/对齐/端序、输入复制和输出规则、对象所有者、授权、共享语义、阻塞/重启、线性化点、副作用、错误、配额、生命周期及验证用例。可忽略位与必须拒绝位分开，嵌套指针不得只校验外层结构。

| 情形 | 外部行为 |
| --- | --- |
| 整个 syscall 未实现 | 按该 ABI 返回 `ENOSYS`；不提供假成功 |
| 已实现 syscall 中的参数/flag/长度不合法 | 按该 syscall 和目标版本的具体约定处理 |
| Linux 允许忽略的位或提示 | 可以依法忽略；不可机械地套用原生“未知位全拒绝” |
| 权限拒绝 | 使用该操作规定的 `EPERM/EACCES` 等；不冒充功能不存在 |
| 对象/槽/内存/存储额度不足 | 按具体资源返回 `EAGAIN/ENOMEM/EMFILE/ENFILE/ENOSPC` 等适用结果 |
| 部分 I/O 已完成 | 返回合法的已完成字节数/终态；不重做已提交部分 |
| 新接口可探测回退 | 真实报告缺失并测试冻结运行库的回退路径 |

普通 Linux syscall 多以负 errno 返回失败，但存在特殊返回契约，例如内核 `brk` 返回实际 program break；不可把 libc 包装函数约定当内核 ABI。[W05](../03_需求与验收追溯矩阵.md#la-w05)

两个必须保留的反例：glibc 有在 `clone3` 收到 `ENOSYS` 后回退到旧 `clone` 的实现历史，但具体冻结构建是否保留该路径必须实测；`mmap` 对 `MAP_SHARED` 和 `MAP_SHARED_VALIDATE` 的未知位规则也不同。统一返回 `EPERM`、统一拒绝未知位，都会破坏本可工作的程序。[W06](../03_需求与验收追溯矩阵.md#la-w06)[W07](../03_需求与验收追溯矩阵.md#la-w07)

Linux errno 不通过对原生公开错误码的一对一转换产生。F04 对无权或非本人不存在对象合并返回 `E_AUTH`；这不足以直接生成 Linux 的缺失、权限、类型等具体结果。对应用已获准遍历的根视图和目录，原生 VFS 权威在完成权限、对象代际与路径检查后，向兼容前端提供**受保护的类型化查找结果**。此新增内部契约必须冻结授权范围、错误优先级和信息可见性，不能通过额外越权探测恢复差异。F04 原生对外的 `E_AUTH` 合并规则保持，视图外对象不泄露；无法保持目标 Linux 可观察语义的受限配置要登记差异和受影响工作流。[P04](../03_需求与验收追溯矩阵.md#la-p04)

##### 生产准入路径（受保护装载器 → Linux AbiBinding → posix 原生对象后端）

本节把 §6.1 不变量落实为一条可实施的生产准入路径，解除“AbiBinding Linux 分支恒为 ENOSYS、无生产包加载入口”的设计缺口。路径只定义契约与门控；**当前实现仍保持 Linux 分支 ENOSYS，生产准入未开启**，技术选择 Proposed、新增运行 NOT_RUN。§6.1 的五条首要不变量与 0x40/0x50 撞号反例继续作为权威，本节不放宽其中任何一条。

准入链按所有权分为三段，任何一段都不得绕过其余两段单独授予执行权：

1. **受保护装载器（执行装载门，§4/§7）**：在既有本地安装/配置授权内验证应用包与 RuntimeBundle 的来源签名、不可变内容摘要、依赖闭包、Profile 与激活代际；按 §7.2 校验目标 ELF（`e_machine`、ELF64、端序、段边界/重叠/对齐/权限、入口落点），并按 §7.3 准备映像、权限与运行时。装载器是可信入口，应用传入的名称、ELF OSABI 标签、角色串或 CPU 编号都不能独自决定权限或 personality。
2. **Linux AbiBinding 安装（受保护任务属性）**：装载器完成包认证并发布受保护任务注册后，由该注册所有者安装 `AbiBinding`，在解释调用号前选择 ISA 与 syscall 表（§6.1 不变量 1）。Linux personality 的生产构造器是**门控候选**：仅当验证装载器与 §7.5 所列 LA-T 真实证据齐备、且部署清单显式启用 opt-in feature 时才构造 `LinuxAarch64` 绑定；默认构建闭包不变。未取得验证装载器前，生产构造器只承认既有原生 ABI v3，Linux 分支对每个调用返回 Linux `ENOSYS`（AArch64 `-38`），**不检查调用号、不调用原生授权、不回退 native v3 或历史 NativeOs**（§6.1 不变量 2）。
3. **posix 原生对象后端（Linux 语义适配 → 原生资源权威）**：绑定安装后，分派先按受保护 ABI 选择 Linux 表，再解释调用号；Linux 语义适配把调用转换为既有原生任务、内存、文件、网络及设备对象操作（§4），由原资源所有者执行。未实现的 Linux 调用按该 ABI 返回 `ENOSYS`，已实现调用的参数/权限/额度错误按 §6.2 的具体契约处理。Linux 调用号属于独立命名空间，原生 F04 的 19 个 syscall 与旧 wire 保持原义（§6.1 不变量 5）。

该路径与既有 `crates/posix` 基础一致。下表把契约锚定到固定提交内的真实代码（“代码存在”不等于运行验收，§2）：

| 契约段 | 代码基础（只读锚点） | 当前状态与缺口 |
| --- | --- | --- |
| ISA/编号选择 | `crates/posix/src/linux_abi.rs::decode`；编号源 pinned musl 1.2.6 `arch/{aarch64,x86_64}/bits/syscall.h.in`；AArch64 `64=write`、`80=fstat`；未支持返回 `Nosys`；x86 号不作 Arm 解释 | 编号/布局解码已存在；完整后端语义未验收 |
| 静态映像装载 | `crates/posix/src/executable.rs::parse_for_profile`；受控 ELF64 小端、`e_type=ET_EXEC(2)`、`e_machine=abi.machine()`（AArch64=183）、段权限/对齐/重叠/边界 | 静态 ET_EXEC 装载基础已存在；PT_INTERP/通用 ET_DYN 未可用（§7.1） |
| 受保护 personality | `crates/kernel-core/src/security/syscall_binding.rs::AbiBinding`；`native_from_registry` 仅承认原生 ABI v3；`Personality::LinuxAarch64` 无生产构造器；`dispatch_aarch64` 的 Linux 分支返回 `-38`（ENOSYS） | **缺口**：Linux 生产构造器与后端分派未实现；本节定义其门控契约 |
| ISA 标识 | `crates/contracts/src/image.rs::ImageAbi`（`Aarch64→183`、`X86_64→62`） | 已存在；AArch64 不因本方案获得 x86-64 指令执行 |

门控候选构造器（由 L2 在 `syscall_binding.rs` 实现，消费 [RuntimeBundle 冻结候选](../contracts/lac/runtime_bundle_candidate.json)）必须满足：

- 构造器是 `pub(crate)`，仅由既有受保护注册所有者在认证完整任务记录后调用；任何 syscall 参数、寄存器、ELF 标签、角色串或 CPU 编号都不能安装或改写 personality。`personality()` 若实现只影响已登记的 Linux 行为位，不变更内核信任域或任意切换 ABI（§6.1 不变量 4）。
- 构造前必须核对验证装载器证据与 RuntimeBundle 不可变摘要；摘要未冻结（`UNBOUND`/`NOT_RUN`）时拒绝构造，Linux 分支保持 ENOSYS，不以空值当无限、零成本或已批准。
- 线程与 fork 子进程继承绑定；exec 只在验证目标映像、权限和运行时之后原子更新允许变化的部分（§6.1 不变量 3、§7.3）。跨 personality 的 exec 首期不开放。
- 默认构建闭包不变；新路径 opt-in feature-gated，未启用时不新增 syscall 号、wire 或 reserved 语义。EL1 soft-float/无 NEON 约束保持。

撞号反例仍是准入的强制负控（§6.1）：AArch64 Linux `64/0x40` 是 `write`，F04 `0x40` 是 `read_snapshot`；Linux `80/0x50` 是 `fstat`，F04 `0x50` 是 `service_call`。必须用同一数字、不同受保护 ABI 绑定测试误分派与权限绕过：Linux 绑定下的 `0x40/0x50` 只能进入 Linux 表，原生绑定下的 `0x40/0x50` 只能进入原生表；任一未支持调用不得落入另一 ABI。该反例对应 LA-T01，是生产准入的前置证据之一。

**生产准入门（fail-closed）**：在取得验证装载器与 §7.5 所列 LA-R 前置 LA-T 真实证据之前，Linux 分支保持 ENOSYS，不翻转生产、不宣称 Linux 后端已运行、不宣称任何 LA-R/G 门通过。RuntimeBundle 候选当前为 CANDIDATE/NOT_RUN，其字节哈希、来源签名与快照日期均未验证（见候选记录），不得据候选开启准入。


#### WP03：统一受保护 ABI 与等待登记（原 R1 WP03）


**主责：F04；F02 拥有调度状态，F03 提供映射身份，F09 提供时间。**

正常调用路径固定为“受保护 AbiBinding→解码与稳定输入→原生 owner”。调用号只在已选定的 ABI 内解释；未知 Linux 调用不得回落原生表。保留现有原生编号、wire、reserved 和错误契约。

单次阻塞等待实例采用 PREPARED→ENROLLED→唯一终态→DELIVERED→RETIRED。epoll interest 等长期订阅另有生命周期，交付一次就绪事件不退休整个订阅。futex 的值比较与阻塞登记建立原子有序关系；共享 futex 使用真实共享存储身份，不能只用进程 VA。epoll/poll 接收对象 owner 的真实就绪状态，事件通知不冒充 I/O 完成。依据所选范围分别验证 LT、ET、ONESHOT 和重新登记。[futex](https://man7.org/linux/man-pages/man2/futex.2.html)与[epoll](https://man7.org/linux/man-pages/man7/epoll.7.html)提供兼容语义参照。

就绪、超时、取消、信号和关闭在一个等待记录上竞争终态；F04 提交等待事实，由 F02 执行唤醒。pin 只能保证存储寿命，不能保证用户输入在决策期间不变；关键输入须复制、冻结或采用已验证等价方法。

交付：等待记录与对象键契约、溢出/取消规则、有限队列与必要唤醒供给，以及现有 futex/epoll/pipe/socket/timer 适配器的委托清单。

**出口：**有意义的交错覆盖无丢唤醒、无旧代际唤醒新对象、无重复终结；短 I/O、EINTR 和重启按声明范围返回，控制面 OFF 下新登记和完成有效。


#### 接口与状态合同（原 R1 §6）


下列名称是内部语义示意，落地时优先映射现有函数与类型；它们不是已存在 API 声明，也不预分配新对外 ABI。

| 概念接口 | 负责状态与提交点 | 失败后的责任 |
| --- | --- | --- |
| prepare_derive / commit_launch | F02 发布完整且获授权的 RUNNABLE 绑定 | 未提交准备可撤回；已运行任务按退出和专业收尾处理 |
| enroll_wait / resolve_wait | F04 将等待登记与 owner 状态有序关联，并提交唯一终态 | 保留原登记至交付与退休，不自动再登记另一份 |
| detach_fd / commit_receive | F02 摘除或发布 FD；F04 保管在途转交，F05 保管文件 OFD | close 不因迟报错误重放；转交失败按原记录回收引用 |
| publish_code / retire_code | F03 消费写源冻结、平台可见性与执行确认，再开放执行 | 缺停止或旧引用证明继续保管，不提前释放页 |
| revise_domain / query_pressure | F12 提交原账上的额度变更；F14 只聚合压力事实 | 收缩未满足时 pending；压力不能自行发额或杀任务 |
| prepare_rt / activate_rt | F02/F12 原合同、资源与派发门共同生效 | 原作业和 Q/E_stop 责任不被新配置覆盖 |
| submit_io / quiesce / rebind | F08 建立提交责任，停止后按新代际绑定 | UNKNOWN、DMA 和收据各自保留到相应终点 |

所有异步接口均要说明：请求键和稳定摘要、主体/对象/owner/授权代际、绝对截止及其时域、完成记录容量、取消语义、可查询终点和退休条件。输入输出中已有的身份优先引用，避免每层复制新的可写状态。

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

新增接口为DRAFT；精确opcode、Schema及权限矩阵未冻结前保持关闭，不新增隐式系统调用。沿用19调用号与寄存器约定，通过受保护清单提供的发现端点，经0x50服务子协议查询支持版本、功能、当前已准入容量及单次工作边界。分别发现本地独立启动、控制面启动接入、热接入/断开、可用Schema及受权scope。任何仅在独立诊断 guest 私有循环中使用的 trap（如 v0303-app-net 的 0x46）不进入本 19 项闭包，也不得作为通用原生 ABI 的证据；app-net 正式配置能力保留为 Proposed 的 0x50 子协议，待 owner 冻结 opcode/Schema/权限矩阵后发布。不能依赖待发现对象或待接入控制面先构造权限；引导时由本地底座提供最小合法发现和开关状态能力。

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

设计来源：[Linux 应用兼容专章](../01_总体架构设计.md#lac) §6、§8.3、§10.1、§12、§18；需求 LA-R02、LA-R03、LA-R04、LA-R05、LA-R08；对应候选测试 LA-T01、LA-T04、LA-T08、LA-T09、LA-T10、LA-T11、LA-T18。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。


## 浏览器移植纳入（BROWSER）

本增补属于 V0.30.3 主包整合修订 browser-port-integration-r1。浏览器专章修订 0.2；技术选择与新增契约 Proposed，具体配置 UNBOUND，运行 NOT_RUN。

浏览器 Linux ABI 请求必须先消费受保护 AbiBinding，再解释 syscall 号码。原生 19 个调用、wire 与 reserved 原义保持；0x40/0x50 冲突和历史 NativeOs 表交叉均为必需负例。Linux 缺失能力真实返回，不回退到原生分派；本文不分配新 syscall 或伪造已有可用通道。

候选桥接由可信 launcher 安装子进程模板，后续受控操作经明确授权的服务通道承接。B0 绑定 transport、入口符号、服务/对象身份、编码版本、稳定输入、长度/附件上限、授权交集、线性化点、撤权、取消、错误、队列及恢复供给；这些当前均为待冻结契约。

Mojo 与 FD/共享页传递保留来源、权限谱系、对象及会话代际、接收配额和可信完成。可变共享元数据在授权与使用期间须具稳定视图，pin 不能替代不可变性。新授权准入与已受理工作的完成分开；旧整数、旧端点和重试不能复活已失效对象或清除原请求责任。

设计来源：[浏览器移植专章](../01_总体架构设计.md#browser) §5.2、§6.1、§6.2、§7.1；需求 BR-18、BR-19、BR-20、BR-21；候选测试 BP-T18、BP-T19、BP-T20、BP-T21。具体输入、判据和证据依赖见[验证计划](../verification/browser/verification_plan.json)，变更追溯见[合入记录](../../../archive/design/README.md#member-e79bc5e9310b)。

<a id="rt-8-3"></a>

## RT R1.2 · 8.3 通信

使用固定容量 SPSC 通道、预分配消息槽或受保护不可变快照。明确消息最大长度、拷贝数、操作步骤、内存序、重试上限及元数据所有权；“无锁”不能用作无界 CAS 循环的理由。

采样数据允许“最新值”的前提是应用明确接受覆盖、序号跳变及最大数据龄期。执行命令不能覆盖已受理命令；完成回执不能覆盖未对账结果。队列满、无数据、旧样本或异代际消息在副作用前确定拒绝，或执行预登记的应用策略。

RT 作业内使用有界 try-send/try-receive，不同步等待普通 broker、文件、网络或 AI 服务。普通生产者不得持有会让 RT 消费者无限等待的半写缓冲；发布前构造完整稳定快照，使用序号/credit完成不可变交接。pin 只固定页寿命，不证明输入内容可信或不可变。

<a id="rt-14"></a>

## RT §14 Linux 实时兼容次序


先验证原生 RT 合同及执行路径，再逐项评估 `sched_*`、`pthread_*`、`mlock*`、futex、时钟和定时器语义。Linux UID 0 或用户态标签不能授予原生 RT 配额、优先级或工作集保留权。

固定优先级原生策略不自动等于完整 `SCHED_FIFO/SCHED_RR`：预算节流、同优先级顺序、yield、阻塞唤醒及权限都必须逐项验证。EDF/CBS及 `SCHED_DEADLINE` 留给独立扩展，不能把静态优先级换成 deadline 字段就宣布兼容。[E02](../03_需求与验收追溯矩阵.md#rt-source-e02)

API未实现或本配置无法兑现时返回对应ABI的真实错误，错误码映射另行冻结。`mlock` 成功须符合实际驻留语义，PI属性成功须兑现相应协议；不得返回成功但继续普通调度、可缺页或非PI锁行为。

<a id="tty"></a>

## 终端、会话与跨进程通道

### PTY 与后台访问

控制终端、session、前台组和 OFD 共同限定访问，先判断作业控制，再消费或更改终端数据。后台读在正常情况下向组发送 SIGTTIN，若为孤儿组或信号被屏蔽、忽略则返回 EIO。后台写在未设 TOSTOP 或 SIGTTOU 被屏蔽、忽略时允许。其余情况依孤儿状态返回 EIO 或产生 SIGTTOU。改变终端状态的操作按相应后台控制规则检查。终端关闭、挂断、EOF 和端点回收各有独立观察点。

[有界行规程](../../../ports/posix-job-control.md)和[编辑修正](../../../ports/posix-job-control-phase2.md)共同覆盖规范输入、控制字符、回显、擦除、信号以及非规范读取。验收绑定前后台进程组、终端属性、输入输出和清理后的存活对象数。

### Chromium 158 的 Mojo 与 ipcz

Wayland 路径给每个子进程一个 ipcz 节点，常规 Mojo Receiver 与独立 GPU、Network 服务共同工作。代理引介须将连接两端、通道代际和直接对端关系一起登记，跨并行连接不得串线。队列满时保持有界背压。对端放弃、关闭或失败时唤醒持有等待登记的调用方，并结清在途描述符及引用。核对同时引介、满环、断开和进程代际变化，不能用单进程窗口创建作为该链的验收。

共享输入、只读键盘映射与字体传递按端点、对象权限和生命期核对。页面或会话结束时撤销后续访问，受理中的消息按原身份收尾。
