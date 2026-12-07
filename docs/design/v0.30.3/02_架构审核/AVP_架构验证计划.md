# CyxiaOS V0.30.3 架构验证计划

状态：Proposed；全部运行验证NOT_RUN。范围为本轮19项文档问题/细化项及已确认的统一CPU方向。文档静态检查已经执行的结果另见交付复核记录；不得把计划表当运行证据。

## 1 设计目录与证据原则

原171项和R3新增28项共199项完整继承。新增V303-ARCH-101～108八项单列，共207项设计条目。原127项proof_class与原F15安7.4逐项核对一致，SEC-M14的ARCH_A53保留；新增机器编码、判定器和适用性仍须G1冻结。

每个运行结果必须绑定源码SHA、编译特性、工具链/镜像摘要、部署能力/profile、独立判定器版本、输入/随机种子、故障切点、原始轨迹与证据文件散列。STATIC_EL1、MODEL_CHECK、RUNTIME_QEMU、ARCH_A53分别提交，模拟或宿主夹具不能替代实机证明。未知阈值标待冻结，不能自动取零或无上限。

## 2 新增八项架构验证候选

### V303-ARCH-101 CDCF信任与操作授权

所有者：F08、F13。需求/问题：AR303-SEC-01。状态：Proposed / NOT_RUN。

输入与交错：切换来源/包签名/DriverProfile，尝试未授权设备操作、未冻结EL0端点或无隔离证明的直通。

通过条件：权限仅取真实cap/profile/代际，来源或签名不扩权，缺接口/隔离证据拒绝开放；受信后端清单与部署一致。

证明：STATIC_EL1、MODEL_CHECK、RUNTIME_QEMU。条件证明：[{"proof_class": "ARCH_A53", "when": "涉及 Cortex-A53 实体架构/可靠停止或该后端硬件隔离断言时必需；其他后端须登记同等级目标证明，不能用QEMU替代。"}]。不得由纯静态文字核对报告运行通过。

### V303-ARCH-102 两脑代际独立性

所有者：F11、F13。需求/问题：AR303-SEC-02。状态：Proposed / NOT_RUN。

输入与交错：只重建运营脑或安全脑，普通迁核、OFF/ON及旧消息交错。

通过条件：advisor_epoch/security_epoch各指自己的生命周期；无第二security_advisor_epoch计数器；另一脑和controller/authority及旧义务不受无关重置。

证明：STATIC_EL1、MODEL_CHECK、RUNTIME_QEMU。不得由纯静态文字核对报告运行通过。

### V303-ARCH-103 建议与Finding退休后重放

所有者：F11。需求/问题：AR303-SEC-03。状态：Proposed / NOT_RUN。

输入与交错：同键同/异摘要、回收槽后迟到副本、较小乱序seq、流高水位耗尽。

通过条件：未退休同摘要返回原状态、异摘要拒绝；退休旧键E_STALE，不卡必要本地规则，无重复裁决/复核；缺元数据停止可选新建议。

证明：MODEL_CHECK、RUNTIME_QEMU。不得由纯静态文字核对报告运行通过。

### V303-ARCH-104 OFF来源门与旧义务

所有者：F04、F11、F12、F13。需求/问题：F11-6.7.3。状态：Proposed / NOT_RUN。

输入与交错：OFF提交与来自可选控制面的RULE_ONLY/AI_ASSISTED/AUTHORIZED_TRIAL/Finding新受理并发，同时查询或确认旧义务。

通过条件：按受保护真实来源线性化；门后可选来源的新提案均拒绝，旧查询/回执/ACK继续，本地role2/8/11继续并可处理新合法业务。

证明：MODEL_CHECK、RUNTIME_QEMU。不得由纯静态文字核对报告运行通过。

### V303-ARCH-105 RecoveryProof跨CPU生命周期

所有者：F13、F14。需求/问题：AR303-SEC-04。状态：Proposed / NOT_RUN。

输入与交错：普通审计满、role11失效、CPU下线/重建、嵌套恢复事件与段回收交错。

通过条件：原boot/cpu/generation段不混淆、不双写、不提前复用；未知和丢失状态如实记录；闭门/完成不等待普通消费者。

证明：STATIC_EL1、MODEL_CHECK、RUNTIME_QEMU。条件证明：[{"proof_class": "ARCH_A53", "when": "涉及 Cortex-A53 实体架构/可靠停止或该后端硬件隔离断言时必需；其他后端须登记同等级目标证明，不能用QEMU替代。"}]。不得由纯静态文字核对报告运行通过。

### V303-ARCH-106 网络与设备完成关联

所有者：F07、F08、F03。需求/问题：AR303-SEC-05。状态：Proposed / NOT_RUN。

输入与交错：旧连接关闭后复用槽，伴随队列/驱动重建，注入旧/重复完成和错误长度/方向。

通过条件：旧完成只关联原键/代际，无跨连接认证或释放；TCP/TLS/应用分别验证；未协商卸载保持关闭。

证明：MODEL_CHECK、RUNTIME_QEMU。条件证明：[{"proof_class": "ARCH_A53", "when": "涉及 Cortex-A53 实体架构/可靠停止或该后端硬件隔离断言时必需；其他后端须登记同等级目标证明，不能用QEMU替代。"}]。不得由纯静态文字核对报告运行通过。

### V303-ARCH-107 恢复意图与尝试终态分离

所有者：F06、F08、F14。需求/问题：AR303-SEC-06。状态：Proposed / NOT_RUN。

输入与交错：前置Busy解除，超时而实际已有副作用，重试预算耗尽，终态后重复通知。

通过条件：原合法恢复意图继续；效果未知按原键对账；预算耗尽保持可查询阻塞或按故障模型安全停止；不提前释放或重复副作用。

证明：MODEL_CHECK、RUNTIME_QEMU。不得由纯静态文字核对报告运行通过。

### V303-ARCH-108 双脑无执行权与共同代码故障

所有者：F11、F13。需求/问题：F13-安0.17。状态：Proposed / NOT_RUN。

输入与交错：两脑分别/同时尝试密钥、审计ACK、cap/预算写、复位操作；破坏共享只读算子或污染遥测。

通过条件：权限门独立拒绝；视图无未授权敏感数据；关闭建议通道不移交最终权威；必要路径按真实故障模型继续或明确安全停止。

证明：STATIC_EL1、MODEL_CHECK、RUNTIME_QEMU。不得由纯静态文字核对报告运行通过。

## 3 复用既有ID的新增反例

| 审核问题 | 既有验收关联 | 新增反例与通过条件 |
| --- | --- | --- |
| V303-CORE01 | CDCF-T02/03/19、SEC-P05 | 可睡眠调用与每CPU栈、唤醒/取消/迁移竞争；无跨调度悬挂栈、丢唤醒或双owner |
| V303-CORE02 | SEC-S02、SEC-M06、CDCF-T07/09 | 授权元数据与共享写别名并发改变；只使用冻结命令，pin不冒充数据不可变 |
| V303-CORE03 | CDCF-T02/11、V302-DB03/05 | timer取消返回后rearm、timer/work互投；关闭后无新生产者，引用退休可证 |
| V303-CORE04/07 | SEC-D03/09/10、CDCF-T09/10/12 | used旧描述符、重复通知、清标记/重新开放中断窗口；原键关联唯一，无丢唤醒或无界credit |
| V303-CORE05/06 | SEC-D04/05、SEC-P04、SEC-S01、CDCF-T05/08/12/17 | 停止后持久UNKNOWN、旧句柄窄化/代际复用；资源逐项收尾、旧键不恢复 |
| V303-DATA-01/02 | SEC-F02/06/11、J03、V302-CP06 | ADMIT前后撤销、BOUND不确定；新受理拒绝、旧义务原键对账、业务效果不早于必需门 |
| V303-DATA-03/04 | 原127项、V302/CDCF登记与G1清单 | 旧编码器拒绝新增ID；冻结依赖与隔离原型分开，原型不能提升正式门 |
| V303-DATA-05/06 | F15性能矩阵、199项来源目录 | 参考50μs不泛化；正确完成分母、零完成和失败分别记录；ID及证明零遗漏 |

## 4 实验控制与退出条件

ON/ATTACHED与OFF/DETACHED、FAST与合法基线路径、原生与兼容后端分别控制因素；固定工作负载、准入、安全语义和完成口径。记录吞吐、分位延迟、CPU/正确完成单位、内存和队列峰值、拷贝/验证成本、拒绝/失败/超时/UNKNOWN、恢复成本。完整原始样本、离散程度和负收益均保留；分母为零不生成比率。

退出条件为批准范围内的需求→设计→接口→测试→证明→原始证据全部可追溯；失败、缺证据或未实现逐项阻断对应能力。当前尚无新增运行产物，G1及后续门保持原状态。变更后重验只扩展到实际受影响依赖，不通过删除强制证明规避失败。

## Linux 应用兼容纳入（LAC）

兼容专章的 LA-R01–LA-R10 与 LA-T01–LA-T19 单列为设计需求及测试组，与原199项继承目录和8项V303架构候选分别统计。LAC-L0–LAC-L6不替代集成L1/L2/L3或G0–G5。实现前冻结当前切片的直接输入和有限原型配置；运行证据在对应阶段退出/能力启用前生产，性能阈值在验收运行前固定。所有新增组NOT_RUN且命令NOT_IMPLEMENTED；文档CI不能产出正式MODEL_CHECK、原生运行或应用PASS。

完整内容与版本化计划见[Linux兼容专章](../04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md)及[verification_plan.json](../04_Linux应用兼容/verification_plan.json)。本次变更身份见[合入记录](../03_来源与追溯/Linux兼容合入记录.json)。

| 测试组 | 核验目标 | 当前状态 |
| --- | --- | --- |
| LA-T01 | ELF/ABI/0x40/0x50/历史 NativeOs 交叉；无错误表分派；拒绝记录绑定真实 ABI | NOT_RUN / NOT_IMPLEMENTED |
| LA-T02 | PT_INTERP/库闭包/恶意段/auxv/HWCAP；只装载获准对象；不越界、不虚报特性 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T03 | fork/clone/vfork/exec/wait；父子状态、共享关系、失败原子性与回收正确 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T04 | 信号/vDSO trampoline、sigreturn、TLS/FP、取消展开；普通/altstack/嵌套返回正确；上下文隔离、恶意帧无越权 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T05 | 多核 futex/robust/退出/地址复用；无丢唤醒/错误唤醒；引用与代际正确 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T06 | mmap/COW/MAP_FIXED/截断/TLB；可见性、权限、异常和物理账本符合契约 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T07 | VFS/链接/rename/锁/持久性、缺失路径与遍历失败；无路径逃逸；授权视图内 errno 正确；同步成功后的恢复结果成立 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T08 | OFD/dup/SCM_RIGHTS/epoll/FD 复用；共享与辅助数据语义正确；无泄漏/越权 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T09 | 续执行、EINTR、部分写、UNKNOWN；已提交副作用不被盲重放；完成责任不中断 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T10 | UID/capset/no_new_privs/seccomp 缺失、视图外对象与并发撤权；无原生提权/越权存在性探测；真实能力与拒绝行为一致 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T11 | fork/FD/VMA/等待/信号耗尽；有界失败；必要完成恢复有供给；不跨域抢占额度 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T12 | 控制面冷 OFF、关闭中、重接、模型故障；新业务与旧义务持续；没有同步模型依赖 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T13 | 单核、多核、CPU0 与迁核；身份/预算不因核变化；无 CPU0 私有串行假设 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T14 | IP/DNS/TLS/证书/取消/重传；实际协议与拒绝正确；连接状态最终有证据回收 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T15 | GUI/输入/会话/共享内存/保存；客体真实交互与数据结果；无跨会话权限泄漏 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T16 | 运行时更新、撤销、排空、回退；运行进程不混用库代际；旧格式和数据策略成立 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T17 | 固定原始二进制工作流；ELF/依赖字节一致，必需步骤与负例全部通过 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T18 | 原生回归与资源/性能；原有正确性不退化；满足先冻结的预算与阈值 | NOT_RUN / NOT_IMPLEMENTED |
| LA-T19 | 原始 glibc 冷启动、set_tid_address/robust-list/rseq、首次线程；main 前身份与 TLS 正确；真实可用或合法一致回退；首次 join/取消/退出闭环 | NOT_RUN / NOT_IMPLEMENTED |


## 浏览器移植纳入（BROWSER）

浏览器的 BR-01–BR-28 与 BP-T01–BP-T28 独立于原 199+8 目录和 LAC 10/19 目录。28 项首版需求逐项有生产阶段、配置输入、判定器要求和证据；IME 的组合/提交/取消/焦点及资料的 Cookie/站点存储/书签/历史分别验证，正常 JIT、剪贴板、上传和下载不可遗漏。

B0 绑定当前切片设计、源码/构建身份、有限配置、分母、负载和判据；B1–B4 生产其实现所需的真实运行/故障/性能证据。依赖表显式写出 producer、consumer、purpose、evidence_kind，区分既有 LAC/G 门退出证据与本轮尚未生产的结果，避免先要求实现结果才能进入实现的循环。未绑定字段保持 UNBOUND，不使用宿主值或无穷默认数补空。

每个测试组仍 NOT_RUN，候选命令未实现不写成可运行指令。JIT-less 诊断、QEMU 流程、实体缓存证明和文档静态检查各有适用范围；不互相提升、不自动推进 G0–G5。B4 完整工作流在已生产的适用单项前置证据和当前切片准入下执行，新增结果供相应正式门消费；首版启用再独立核对适用正式门，不取代单项覆盖。首版未启用的 Wasm 子场景须按配置记录明确不适用依据，不能删除条件项。

完整契约见[浏览器方案](../05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md)，验证与配置见[verification_plan.json](../05_浏览器移植/verification_plan.json)及[profile_candidate.json](../05_浏览器移植/profile_candidate.json)，响应与原件见[审计响应](../05_浏览器移植/audit_response.json)。
