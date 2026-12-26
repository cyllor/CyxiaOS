## F04 受保护系统调用、异步 IPC 与等待

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§3、8、13；F04 统一受保护 ABI、R1 WP03/WP04 与 IPC 在途引用；AO-01/06/11。  
**直接依赖** F02、F09、F12、F13；F03 提供共享缓冲映射。M1 核心，M3 扩批处理。

### 内部模块

| 子模块 | 责任及主要对象 |
|---|---|
| ABI 解码 | 按受保护进程 ABI 属性选择入口，再解释调用号；保留既有原生和 Linux ABI |
| 受保护请求记录 | 原键、规范摘要、实际 owner、在途引用及交付序号 |
| 等待登记 | 一次等待状态机；长期 event/epoll 订阅独立维护 |
| 消息与提交队列 | 有界每端点/分片队列、可选共享 Ring 的序号及容量 |
| 完成运输 | 从专业 owner 获取真实完成，批量搬运或引用，通知 F02 |
| 共享缓冲 | 引用/长度、稳定输入、不可变或排他写保护、释放确认 |
| 背压和取消 | 请求级截止、独立完成 credit、关闭生产者、迟到对账 |

### 接口族

| 接口 | 输入 → 输出 | 失败语义 |
|---|---|---|
| F04.SubmitAsync | 端点、请求键、稳定输入、预留 → 受理/拒绝/原状态 | F04 运送；实际对象 owner 负责受理 |
| F04.WaitEnroll | WaitRef、预期完成序号、绝对期限 → 已登记或已终态 | 检查完成与发布等待有序 |
| F04.CompletionPoll | 已授权队列、最大条数/时间 → 已有事实与分页游标 | 未完成不伪造成功，权限变更仍核验 |
| F04.CancelWait | 等待代际、原因 → 单次等待结果 | 不代表业务撤回，保留迟到结果 |
| F04.ResultAck | 原交付身份 → 确认交付 | 业务收据和物理回收由各自 owner 判定 |

### 并行与零拷贝

等待登记采用有界对象门，在同一状态转换协议内先检测 completion_seq，再登记等待。如果完成先于登记，直接返回已有终态；否则完成方判定并保留匹配 park token 的通知；F02 按 A02 交接协议选择取消 park 或真实入队。取消、截止、完成竞争只选一个等待终态；业务实际结果在原键另记。不得跨挂起保留 EL1 栈或对象锁。长期订阅应支持注销同步和独立序列，不由一次交付退休。

Ring 仅在共享输入、设备或 IPC profile 已准入时启用。生产者拥有尚未发布的槽，发布前写稳定内容和可信长度/引用；消费者只在观察已发布序号后读取，再按真实消费确认转让槽权。内存顺序按 F01 对应 ISA 和并发协议冻结。用户可写 Ring 描述不得作为权限事实，须可信快照或受证排他。序号耗尽停用对应代际。多生产者必须有明确所有者/序号协议，不以共享内存代替消息授权。

批量预算同时限制条数、字节、耗时以及每次唤醒工作量。小数据允许复制以免映射成本过高；大数据以有界受保护引用和 F03 页寿命配合。出队不意味 DMA 或接收方已停止访问。满队列拒绝/背压新工作，预扣完成记录有独立通道，批量通知不得丢弃逐请求事实。基础模式采用既有 IPC 与单条完成，优化关闭不改请求键、序号含义和 ABI。

### 跨 owner 实施契约（继承）（A01/A02/A05/A10/A13）

请求主体从真实 Task/binding 派生；WaitEnroll 返回匹配 park token；F04 唯一等待终态并保留通知，F02 执行资格转换后确认。原运输、效果、交付身份分离；阶段容量和 deadline 不随批处理刷新。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 异步结果交付及数据引用运输

只运输受保护 BufferRef 和消息/完成；预留通知锁存，原截止；共享环读写所有权、队列背压分别验证。不得把交付 ACK 作为设备停止。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F04.BufferTransfer | 仅运输受保护引用；权限/范围及版本重验；消费 ACK 不等同停止 | R3-ICD-005 |

- 统一计算作业与放置（EA02）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 异构缓冲区与共享内存（EA03）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 多模态采集与低复制数据通路（EA07）：本域消费 [F08 主责条款](./F08_Device_Inference_IO.md)，本模块只持本域真实事实与执行门。

#### 计算结果与数据引用交付

BufferTransfer 只运输 F03 已发布版本/lease 引用及 F13 当前范围；传输不赋予读写/外发许可，不生成第二 backing。仅已登记计算节点的逻辑终态消费 F02 唯一逻辑结果提交及相应专业完成凭证；一般专业请求仍消费本专业 owner 的事实，按 A02 唯一交付；尝试迟到回执仍路由原 attempt，不能再次释放依赖。IPC 在途引用、数据授权版本和完成/运输容量独立保管；被撤销或过期的引用不启动新读取。共享 ring 的发布/acquire 与内存序按实际 ISA 冻结。

#### 有界流式发布与普通请求的交付边界（R4-C01/C04）

F04 对一般 F05/F07/F08 专业请求直接消费真实 owner 完成；仅 F02 注册的计算图终态消费其唯一 ResultCommit。STREAM 模式由 F02 同一实际门授予唯一固定 StreamAttemptRef（不可让其他 attempt 发布）；F04 持 StreamRecord=(request/job_ref,stream_generation,producer_attempt,seq_next,acked_through,terminal_ref?,last_seq,credits)。F03 封存 chunk 并保留版本引用，F04 真实门重验当前权限/源策略、stream/attempt generation、严格相邻 seq 和 byte/chunk credit；同序同摘要返回已发布引用，异摘要/跳序/旧代际拒绝；commit→交付通知使用现有预留锁存而非等待整个 inference 完成，因此首 Token 可在终态之前交付。F02 在逻辑节点原 gate 与 F04 共享可验证 stream admission marker；F04 chunk 实际受理须同一 marker 绑定，关闭与并发准备互斥（原 A03 有界原子门/已有握手；未证则不启 STREAM）。F02 先关闭新 chunk admission；F04 捕获全部已绑定/在途 chunk，按实际发布事实形成 final_seq/close ACK/partial 原因，F02 以该受保护证据提交终态，F04 保留前缀，可按已承诺策略交付已发布块，最终标记在已决定前缀状态后发布；取消/失败不伪称 SUCCESS，不截断已经披露内容。ACK 回收的是传输槽/读者引用，不代表物理停止或业务结果已知。不承诺跨重启任意 exactly-once 显示；断开后原 seq 收据按已定义范围可查询。同一节点 STREAM 选定即关闭自动重算，用户新请求另键。慢消费者达到 credit 上限，背压该序列下一提交，已受理完成有独立容量；终态和保护消息不依赖普通流槽。R5 不增加新的 syscall，映射既有 F04.SubmitAsync/CompletionPoll/ResultAck 等真实路径。数据策略按 F13 受保护域，普通 IPC 与 SCM 路径同样经实际门，未知跨域拒绝。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

CDI 是内部设备契约，用户 ABI 与设备 UAPI 仍按受保护绑定、对象、明确 ioctl 布局、稳定引用和真实操作映射；不可通用透传。回执、等待及IPC仍走原 F04/F02，ACK非DMA停止。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

#### LAX 受保护 ABI 主契约（原 LAC §6/§10.1、WP03）

认证装载及 task 注册 → 受保护 AbiBinding（F02/F04）→ **先按 ISA/ABI 类型与版本选择表，再解释调用号** → 稳定描述/实际对象 → 原 F13/F12 与专业门 → 原生执行、结果与完成。原19 syscall、旧 wire、历史 NativeOs 保持不同身份。Linux 未实现按真实 ENOSYS，不跨 ABI 回退；AArch64 0x40/0x50 撞号负例沿原 LA-T01。不由用户参数、ELF 标签或可写字段安装/改写 ABI。生产准入消费验证装载器、批准配置及适用证据；历史源观察非当前代码状态。

每个实际 syscall/子操作的 ISA、编号/布局/宽度/对齐/端序、稳定输入/嵌套对象、owner、授权、共享、阻塞/恢复、不可逆点、错误后置状态、预算及验证独立冻结。Linux errno 遵目标操作语义，不机械映射原生 E_AUTH；仅在合法视图使用 F05 类型化结果，不越权探测。缺失、权限拒绝、资源不足、部分完成和合法可探测回退分别报告，禁止假成功。

等待由有界 CompatOperation 保存受保护主体/映像代际、原键、稳定引用、进度、期限及完成信用，不跨等待持 EL1 栈/锁/临时每核指针；F02 调度、F09 时基。一次 waiter 与 epoll 长期订阅分开；futex 按真实地址空间或共享 backing 身份/代际；唤醒、信号、超时、取消、对象复用保持单次终态。close 提交点是移除 FD 表项，不回滚/重复旧 close；在途 I/O 独立持 OFD。SCM_RIGHTS 先预留附件、接收槽和当前权限交集；引用环有界回收或明确拒绝，数字 FD 不授权。

已提交副作用、完成等待、用户回执、物理义务分别判断；UNKNOWN 保持原键/期限和恢复供给，不将 EINTR、退出或取消当作自动重做。TTY/PTY、信号返回和 epoll 与文件/网络/设备 owner 对接；Linux ioctl 仅按已批准对象、请求、布局、完成，不是 LKC 或通用透传。LA-T01/03–11/13/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-S 系统调用/IPC 门**：由真实受保护主体、AbiBinding、端点、对象与 F13 当前权先选择真实 ABI/ISA，再解码实际调用；保留原19 native syscall，不跨 ABI 回落、不新增隐式授权。LAX 参数/errno、CDCF 设备 UAPI 与 CDI 的源契约区分；稳定元数据使用按范围校验的有界可信副本或实际不变引用，pin 不等于稳定性，嵌套缓冲与引用由实际 owner 校验。收发、附件 FD/SCM 权利交集、端点代际、单次等待/持续订阅、原键、合法输出范围及独立完成 credit；工作流不得用普通 IPC 或模型/工具的自然语言自报赋权、伪造业务结果。跨等待只保留受保护续执行与真实引用，不持 EL1 栈、锁或临时 CPU 指针。输出失败不重做已提交副作用；ACK 证明运输交付不证明 DMA/TLB/持久/业务成功；已受理 UNKNOWN 保管。批量合法输入可有界归并，须保留原逐项权限、既有整批非法操作拒绝语义、部分结果与回退，不以聚合跳过专业门。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-03、FP-07、FP-08、FP-09、FP-10、FP-11、FP-15）

#### 真实普通IPC及稳定输入边界
原SEC-I03强制复制规则仍有效：对有副作用的受理操作，先校验控制描述及所需输入长度、范围、合法读取权和有界容量，再按原规则取得有界可信副本；校验副本字段/对象后执行真实专业授权，在生效点重验当前权限及代际；不得以pin、只读标记或通用StableRef主张复制例外。可共享的负载只限原规则明确不要求复制且其范围/内容不可变、引用寿命和真实专业授权已证的操作；如需改变原受理输入的复制合同，按原ADR/G1证明等价并保留原SEC-S/M/D/J适用证明，批准前用原复制或拒不支持的新操作。区分控制元数据与负载，原有具体ABI要求更严格时照旧；不改变字节布局。等待/park/notify终态机制保留。普通IPC无Graph/Stream专用前置；显式受理的流仍按原唯一attempt。
在真实同门内测小块复制成本、共享的pin/map/sync/引用退休成本，批等待上限<=原绝对期限与实际服务预算；不因凑批阻塞关键完成。用同一实际payload和错误/部分完成语义衡量 syscall、实际搬运字节、排队/唤醒、CPU/正确完成；缺合法共享证明使用原复制而非重发。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

原生及兼容ABI先按真实绑定解释；同一实际对象等待、FD/OFD和完成槽；批量、共享或copy在原提交/运输门选取且语义一致，转参数不重复登记等待/复制外部副作用。sticky通知及F02唯一可运行转换不变。缺共享能力可在门前采用已证copy，门后不重发。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N01/N07，D1–D4：普通 ABI 从受保护绑定选调用号，原 FD/OFD、等待登记及真正 owner completion、sticky 唤醒；无需图或 token wrapper。原 read/write/socket/pipe、阻塞/非阻塞、epoll/futex 实际已支持语义与 LA/RF 独立验证；扩展共享 ring/batch 仅实际选用。取消、关闭与物理引用保管；不跨等待持EL1栈/锁。公开 transport 先核必要性与原入口等价性。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 通用ABI、等待、完成、IPC/缓冲运输。**范围排除及退化：** 不提供AI RPC运行环境；调用者用已有ABI；流式专用marker仅显式计算路径。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：基础与可选分离，实际映射待证；关联 R71-N01、R71-N07，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 真实ABI、异步等待、完成、ring和背压。
- **语义及职责边界：** 不负责工具编排/模型推理或额外调度；合适粒度复制/共享。
- **可归因验收：** syscalls、入队、唤醒、锁、拷贝与首响应；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；组合开销待细化；关联 R7-K01、R7-K03；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 受保护 ABI、单次等待、运输/完成与流式输出协议；原专业 owner 决定业务结果，F04 不增加第二调度器。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| AbiBinding | actual_task, runtime_binding_version, table_id, profile, authority_gen | 受保护进程属性先于调用号；用户参数不得改 ABI。 |
| TransportRecord | request_key, digest, endpoint, actual_owner, binding_gen, admission_ref, deadline | 运输/效果/专业提交身份分立。 |
| WaitRecord | wait_gen, expected_seq, park_token, deadline, terminal_reason, notify_pending | F04 单终态；F02 持执行资格。 |
| CompletionSlot | request_ref, seq, reserved_credit, payload_or_ref, delivery_state | 实际完成先有独立容量，终态/ACK/退休分开。 |
| StreamRecord | stream_binding, generation, attempt_ref, next_seq, acked_through, terminal_ref, credits | F02 固定 attempt，F04 唯一 seq/运输；不可变 chunk。 |
| RingSlot | queue_gen, slot_seq, owner_state, stable_descriptor, buffer_ref, in_flight | 访问、出队、ACK 和物理停止独立。 |

<a id="f04-d1"></a>
#### F04-D1 入口与稳定运输
真实 Task/RuntimeBinding 选择 syscall 表；保留 19 原生 syscall 及 Linux ABI 分派、0x40/0x50 撞号负例。先验证 syscall 号/受保护调用上下文、长度、对齐、范围与溢出，副作用受理所用输入按 SEC-I03 复制为有界可信缓冲；仅原规则明确不要求复制的负载可用已证稳定/排他引用（改变原规则须原ADR/G1证明并批准），pin 不保证内容稳定。按真实 owner 生成 RequestKey/摘要、当前权限、原绝对截止及 F12 预留完成额度；F04.SubmitAsync 运送 stable input，由专业门 actual admit，F04 不伪造成功。重复同 key/摘要查询原受理，不同摘要拒绝。不得跨用户缺页或可睡眠等待持 EL1 栈、IRQ-off、对象锁。缺 ABI/调用错误按实际原有映射返回，不回落另一表。
<a id="f04-d2"></a>
#### F04-D2 park/等待与终态竞态
**R7-C02：注册后重查并与专业完成建立共同可见序。** 选择候选协议为“专业 owner 持有完成序号和 sticky terminal 引用 + F04 同一 request_generation 的登记门 recheck + F02 park/notify 门”；若原实现可给出同等序证明可复用，不另设调度器。预留 wait/ref、notify_slot、原请求 completion record、停止/监督转交容量；release 发布后原完成必须留存直到登记/观察水位关闭或已真实转交，不能仅发一次瞬态通知。调用者不能自报 completion_seq。
```text
enroll(req, expected_seq, task_gen):
  prepare wait + notify token + retained request-completion ref
  under F04 wait gate: install ENROLLED(req_gen, wait_gen, expected_seq)
  obs = owner_completion_load_acquire(req_gen)  # after registration publication
  if obs.terminal or obs.seq >= expected_seq and expected condition met:
      choose_terminal_once(wait_gen, obs); publish_latch_once()
  # else professional owner completion release -> scan/notify registered waiter
  # publication race: owner sees registration OR acquire recheck sees sticky fact
  F02.ParkCommit(token)  # consumes latch or parks at actual scheduler gate

owner_complete(req_gen):
  owner publishes sticky actual terminal/seq with release (immutable or retained)
  F04 under its wait gate observes registered wait; if present choose_terminal_once
  publish latch using reserved slot; keep it until F02 consumed or custody transfer
```
**必要同步条件**：registration 发布与 producer 的注册读取、完成 release 与 waiter acquire 重查必须满足“至少一方见对方”（共同锁/序列化握手或经证明的全序互锁）；仅两组无关 release/acquire 在弱内存序上不够。首选同一 F04 request gate 按序发布 enrollment 和 owner 已发布事实的观察/通知登记；owner 不持自身对象锁等待 F04。若无法满足握手全序，使用该共同门+sticky completion 重查，不允许运行候选快路径。并行 cancel/timeout/exit 与完成在 F04 唯一终态 gate CAS，通知写先于 token 消费；未能推送则预留槽可重试，绝不丢。F02 在其真实 gate 原子裁决 PENDING/park；STOPPING 转监督，不再 RUNNABLE。同 task/binding/wait gen 至多一次入队，旧 completion 仍按原键保管。epoll interest 独立长期订阅，futex 依原键及地址代际。完成在登记前、读/登记间、登记/重查间、重查/park 间、park 后、退出先赢分别注入；证明真实 sticky 退休前已消费/移交。

<a id="f04-d3"></a>
#### F04-D3 stream/共享 ring 与低复制
**R7-C01：F04 仅运输，不决定图结果、计算模式或 attempt。** 普通工具由实际 F05/F07/F08 owner 受理并给专业终局，F04 运输原键；BUFFERED graph 只在 F02 实际 CAS 最终合法不可变 OutputVersionRef 后运输赢家结果；STREAM graph 只在受理前固定 STREAM 且 F02 SELECT_STREAM 一次后接收 stream_gen/attempt/marker。每 chunk 先准备 F03 sealed 引用和真实 credit，再在实际 F04 gate 与 F02 marker 同步绑定、F13 重验 source/sink 权限和代际，严格相邻 seq；同序同摘要返回原引用，异摘要/跳序拒绝。在 F02 close marker 后不得新受理，已绑定握手用原事实捕获并形成 close ACK/final_seq；F02 单终态后再运输最终标记。前缀已交付不可撤回，未证 close 只保留 partial/UNKNOWN 和义务，不伪 SUCCESS。STREAM 选定即禁止自动切换，包括首 chunk 尚未出现。
Ring：单生产者独占空槽→稳定 descriptor 写→release seq→消费者 acquire→实际消费/ACK→有序归还；多生产者复用可证队列门或分片 SPSC（真实 ISR 嵌套不算同一生产者）。缺同步证据走原复制通路。ACK 仅回收对应运输槽/读者引用，不返仍被设备访问的 backing。限制 batch 条数/字节/时间和最大等待，慢消费者停该序列新提交；必要终态/完成/停止预留不依赖普通流槽。阈值按真实映射+校验+拷贝成本 A/B 冻结。

<a id="f04-d4"></a>
#### F04-D4 取消、观察与有界资源
收尾关新生产者、同步 in-flight send/registration/回调、交付保留收据，按各实际 owner 退休引用。F04 仅输出请求 transport、wait、delivery、seq 事实；F14 关联 F02/专业完成，不以丢日志证明未发生。每 endpoint/主体普通提交和独立完成槽分别计量，已受理输出所需最坏运输容量在原门准备。真实锁序/原子指令/可睡眠上下文以源码审查冻结；目标局部单槽 O(1)，批 O(n) 且 n≤预登记阈值，任何全表扫描慢路径有界；不改变旧 ABI/wire。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F04-D1 | 可信 ABI 与异步请求 | M0/M1/M3 | F04.SubmitAsync;F04.BufferTransfer | F02 actual binding、F03、F12/13、真实专业 owner | 稳定描述、原键及专业 admission 关联 | P-F04-01;P-F04-02 | R6-F04-D1-T01；R6-F04-D1-T02 |
| R6-F04-D2 | 单次等待与通知 | M1 | F04.WaitEnroll;F04.CancelWait;F04.CompletionPoll | F02 park、F09 timer、F12 完成 | wait generation/terminal/预留 latch | P-F04-02 | R6-F04-D2-T01；R6-F04-D2-T02 |
| R6-F04-D3 | 连续输出及低复制 | M1仅通用已支持运输；专用流/结果发布可选；M3/M4按实际功能 | F04.SubmitAsync;F04.BufferTransfer;F04.CompletionPoll;F04.ResultAck | F02 流绑定、F03 seal、F13 数据域、F12 credits | 有序 stream/ring 与批运输 | P-F04-03;P-F04-04 | R6-F04-D3-T01；R6-F04-D3-T02 |
| R6-F04-D4 | 完成/收尾/QoS | M3/M5 | F04.CancelWait;F04.ResultAck;F04.CompletionPoll | F02/F09 关生产者、F12/F14 | 独立完成配额和引用清结 | P-F04-02;P-F04-04 | R6-F04-D4-T01；R6-F04-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F04-D1-T01 | 原生与受保护兼容 ABI 真实入口/本机调用 | 正确表、原身份、端到端真实受理 |
| R6-F04-D1-T02 | 撞号/越界/同键异摘要 | 确定拒绝，未受理不产副作用 |
| R6-F04-D2-T01 | 完成先于/后于 park，实际核恢复 | 同代等待唯一终态，至多一次通知 |
| R6-F04-D2-T02 | 退出/取消/超时/迟到并发 | 原业务事实另存，停止或合法恢复无重复入队 |
| R6-F04-D3-T01 | CPU stream 首 Token、慢消费者、同摘要重复 | 首交付可早于终态；实际引用稳定，普通工具直接交付 |
| R6-F04-D3-T02 | 异摘要/旧 seq/ACK 争用/设备未停 | 拒绝重复污染，未证物理访问不释放 |
| R6-F04-D4-T01 | 普通队列饱和时完成与恢复 | 必要推进持续且槽仅按责任终结释放 |
| R6-F04-D4-T02 | 断开/超时/未知结果、收据压力 | 关新普通准入，原键查询，不能自动重发 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F04-01 | descriptor_max, payload_max, endpoint_count, inflight_requests | bytes/count | 实际 ABI、工具/IPC 负载与 F12 | 拒绝无界输入/新受理 | UNBOUND |
| P-F04-02 | wait_slots, notify_slots, subscriptions, completion_reserve | count | 实际等待/退出恢复最大闭包 | 只拒新工作，保留通知/完成 | UNBOUND |
| P-F04-03 | ring_slots, batch_items, batch_bytes, batch_ns, copy_threshold | count/bytes/ns | 实际 ISA 内存序、拷贝/映射 A/B | 单条复制、背压，旧数据保留 | UNBOUND |
| P-F04-04 | stream_credit_bytes, chunk_slots, retained_receipts, close_deadline | bytes/count/ns | 实际最大输出/慢消费及完成保管 | 停新生成，保留已受理/部分结果 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F04-D1 | M1 F04-D1-T01-LOCAL-ABI；M1 F04-D1-T02-BAD-PAYLOAD |
| R6-F04-D2 | M1 F04-D2-T01-COMPLETE-BEFORE-REGISTER；M1 F04-D2-T01-COMPLETE-IN-REGISTER；M1 F04-D2-T01-COMPLETE-AFTER-PARK；M1 F04-D2-T02-EXIT-LATE；M1 F04-D2-T02-TIMER-RACE |
| R6-F04-D3 | M1-opt F04-D3-T01-STREAM-CPU；M1 F04-D3-T01-BUFFERED-DELIVERY；M1 F04-D3-T02-ACK-OLD；M1-opt F04-D3-T02-UNSELECTED-CHUNK（继承的R7独立功能用例及原阶段标签；实际启用条件以16 §7/§9及 implementation_map.csv 的 r72_scope_note 为准，不作CPU-BASE前置） |
| R6-F04-D4 | M3 F04-D4-T01-QUEUE-RESERVE；M3 F04-D4-T02-UNKNOWN-RECEIPT |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F04-T01 | 登记前后完成、取消、迟到回调三者交错；单次等待唯一终态与无丢唤醒，真实结果仍可查询 |
| V04-LLD-F04-T02 | 空/满环、恶意长度、旧代际、引用保留和并发关闭；无越权、覆盖或提前释放 |
| V04-LLD-F04-T03 | 不同大小与批次比较单条复制、批处理、引用传递，报 CPU/完成、拷贝字节、p99；正确交付一致 |

保留 19 个既有原生 syscall 与 ABI 撞号回归，futex、epoll、FD/OFD 引用等既有语义继续验证。新增调用号与结构需独立 G1 登记。

### R7.7 SEC-S 原13项专业验收（V0.30.3 原专业分册）

原编号、原受控测试输入范围、专业必需断言及源引用保留；状态 NOT_RUN。适用证明及联合测试由 F15（安7.4）和16 §14逐项消费，原强制类别不得降级。测试限定授权隔离环境与实际冻结 Profile，历史参考参数非架构阈值或生产支持声明。

| 编号 | 原测试范围 | 原断言 | 原引用 | 本轮状态 |
| --- | --- | --- | --- | --- |
| SEC-S01 | 未知 x8 调用号、各调用参数保留位非法、地址长度/乘法溢出 | 副作用前拒绝，内核状态不变 遍历全部19个已登记调用号、所有保留位及新旧ABI；0x32头/逐项权限及对齐规则纳入反例。 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | A07 | NOT_RUN |
| SEC-S02 | 另线程修改/撤映射copyin输入 | 只解析稳定副本，失败EFAULT | E05 | NOT_RUN |
| SEC-S03 | 完成写操作后使输出buffer不可写 | EFAULT但同request_id查询到原完成 覆盖recv reply_cap<552前置拒绝、copyout EFAULT保留队首、同recv_seq重试、DONE丢回复、ACK及旧seq拒绝；出队最多一次。 | E05/E15 | NOT_RUN |
| SEC-S04 | AI/网络/业务伪造submit_plan或控制登记 | 全部E_AUTH，不生策略版本/资源变化 | H01 | NOT_RUN |
| SEC-S05 | 伪造report_result及旧执行器代际 | 拒绝，无依赖开放/资源释放 逐15域验证真实执行者与对象绑定；EL1域0x43拒绝，role12仅D04、role13无回执权；错域/旧代际E_AUTH/E_STALE，不释放资源。 D10批量和回执仅EL1；TLS Verifier、Signer及解析器伪造FETCH/REPORT拒绝；真实发送/完成仍计账。 | E06 | NOT_RUN |
| SEC-S06 | 16项svc_submitv含非法op/重复tag | 执行前整体拒绝，零项投递 | 主§8.8 | NOT_RUN |
| SEC-S07 | 16项合法向量中1项能力撤销1项超时 | 逐项结果隔离，其余正确tag与值 | 主§8.8 | NOT_RUN |
| SEC-S08 | AI停机、完成队列已满、syscall并发 | 确定性完成/恢复继续；先背压后接单 | A11/H03 | NOT_RUN |
| SEC-S09 | SVC 返回 EL0、异步异常上下文切换与临时寄存器污染 | 仅写回 ABI 指定结果且不泄露 EL1 临时状态；正常 EL0 x1–x30、SP_EL0、TPIDR_EL0 保存语义不被破坏 | 主§2.2.1 / Judge-S | NOT_RUN |
| SEC-S10 | 跨权限 task_query/file 查询同一不存在对象与真实无权对象 | 对外返回相同拒绝错误，非授权侧无法凭结果确认其他对象存在 | 安§0.7 / Judge-S | NOT_RUN |
| SEC-S11 | DENY洪泛、组/管理/恢复槽满、消费者停摆、强制撤销 | DENY独立；新授权拒绝；撤销/隔离/必要完成继续，RecoveryProof降级；接管不覆盖未确认槽 审计读取/ACK和接管验证真实role11与代际；错误回执不释放槽。 | SEC-S / 主§13 | NOT_RUN |
| SEC-S12 | 双向 IPC 应答伪造与同请求不同代际 | 应答绑定内核端点真实 sender、request_id、service_gen 与目标任务/超时 控制RPC逐op角色/代际、序号、ACK重放及旧封包拒绝；advice sidecar关联及伪COMPLETE拒绝。 校验SPAWN_GROUP/bit0、SNAPSHOT_VIEW/bit28、EXECUTOR_RPC类型/holder/目标代际；错种类、错组/域及旧cap拒绝。 | SEC-S / 主§13 | NOT_RUN |
| SEC-S13 | try_lock竞争、配置定义的IRQ-off/等待期限边界、寄存器图样；REF-A53-QEMU-4另保留500/1000ms场景 | 不持锁等待，记录每次屏蔽、尝试、获锁、解锁和恢复时间；多锁不叠加各自预算。按本后端冻结的锁深、工作量及IRQ-off界判定；REF-A53-QEMU-4保持8把实际锁、5μs尝试、45μs工作和50μs总区间作为参考门槛。队列取消/超时有界退队，完成/恢复不等普通票。缺实际证据不得PASS，也不得把参考门槛宣称为所有硬件的实测保证。 | SEC-S / 主§13 | NOT_RUN |

### R7.9 原受保护输入顺序（RE78-05）
采用 18 R7.9 的唯一前置/稳定/专业授权/生效点再验序列；同样适用于 LAX 受保护调用。原 SEC-I03 适用副作用输入强制复制不得由共享优化替代，实际拒绝按现有 ABI。

### R7.10 当前细化（AR79；16 §17）

普通队列饱和的必要完成属 F04-D4.1，即便不选网络及扩展 I/O。流式图协同 F02 与 F04；外部收据未知仍使用原边界。F03 fault 入队失败走原真实 VM/ABI 的有界受理失败，不发明错误码。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

原生 syscall/IPC 入口保持；严格依赖有界通道、固定消息容量及稳定缓冲，超时不是物理停止。LAX 只映射已证原生实时语义；不支持的优先权/锁/信号语义不得伪成功。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`12-F04_-IPC.md:455–464`（SHA-256 `e3c85316842c59bba6166d2be801dff2fc223e073f2799079ce6eef616c6250b`）。

<a id="rt-8-3"></a>

### RT R1.2 · 8.3 通信

使用固定容量 SPSC 通道、预分配消息槽或受保护不可变快照。明确消息最大长度、拷贝数、操作步骤、内存序、重试上限及元数据所有权；“无锁”不能用作无界 CAS 循环的理由。

采样数据允许“最新值”的前提是应用明确接受覆盖、序号跳变及最大数据龄期。执行命令不能覆盖已受理命令；完成回执不能覆盖未对账结果。队列满、无数据、旧样本或异代际消息在副作用前确定拒绝，或执行预登记的应用策略。

RT 作业内使用有界 try-send/try-receive，不同步等待普通 broker、文件、网络或 AI 服务。普通生产者不得持有会让 RT 消费者无限等待的半写缓冲；发布前构造完整稳定快照，使用序号/credit完成不可变交接。pin 只固定页寿命，不证明输入内容可信或不可变。


> 原 V0.30.3 条款：`12-F04_-IPC.md:465–475`（SHA-256 `e3c85316842c59bba6166d2be801dff2fc223e073f2799079ce6eef616c6250b`）。

<a id="rt-14"></a>

### RT §14 Linux 实时兼容次序


先验证原生 RT 合同及执行路径，再逐项评估 `sched_*`、`pthread_*`、`mlock*`、futex、时钟和定时器语义。Linux UID 0 或用户态标签不能授予原生 RT 配额、优先级或工作集保留权。

固定优先级原生策略不自动等于完整 `SCHED_FIFO/SCHED_RR`：预算节流、同优先级顺序、yield、阻塞唤醒及权限都必须逐项验证。EDF/CBS及 `SCHED_DEADLINE` 留给独立扩展，不能把静态优先级换成 deadline 字段就宣布兼容。[E02](../16_Integration.md#rt-source-e02)

API未实现或本配置无法兑现时返回对应ABI的真实错误，错误码映射另行冻结。`mlock` 成功须符合实际驻留语义，PI属性成功须兑现相应协议；不得返回成功但继续普通调度、可缺页或非PI锁行为。


## R7.12 现行工程关联

原 ABI 的越权拒绝、固定容量和原终态保持；RT 负例不依赖已授权 RT。

原 RT 用例责任关联：RT-T02, RT-T21, RT-T25, RT-T26, RT-T34, RT-T35。既有语义锚：F04-D1.1, F04-D2.1, F04-D4.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
