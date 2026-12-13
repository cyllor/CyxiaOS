# V0.30.3 重构 R1：缺口复核与后续切片

日期：2026-12-13（Asia/Shanghai）。复核基线：`b7632052e2ccb84df541cf953db5072b10e66d8d`，tree `69ebfff8692a239193bd3484e932a4fa3ec5ddb6`；本地验证提交 `ee2883292f2ca485bca06a8c6ceb97342eb7fa9a` 的 tree 相同。本文区分方案、实现和运行证据，不将旧结果提升为当前正式验收，也不把未运行解释为没有实现。

**后续验收补录：**`e775fc94…` 曾在 target `0deb5db0…` 上完成全部执行项 CI；原结果保留在[实施记录第 13 节](v0303-refactoring-r1.md)与[CI 快照](evidence/v0303-refactoring-r1-followup-20261213/ci-e775-snapshot.json)。更新的 `587db4d9…` 已补原生 epoll 等待适配，新增 guest 通过；整体 CI 尚有启动期失败和来源绑定失败，不能继承 e775 的绿色状态。当前切片、来源、失败与剩余范围见[epoll 交付记录](v0303-refactoring-r1-epoll-20261213.md)。下文 b763 的静态观察继续保留其历史含义。

## 1. 复核结论

**R1 总体方向可以继续实施；本次没有新增确认的 P2 方案缺陷。主要缺口在具体切片的接线、配置绑定与退出证据。** 11 个 WP 和 18 个 RF 候选组均不能因首批改动或一组 CI 通过而整体标记完成。

原审核 RFA-S01～S04 已由[实施记录](v0303-refactoring-r1.md) §4～§7 和[机器映射](refactoring-r1-map.json)补充：阶段/原门/case、早期双向回退、五类 Browser 安全合同、遥测读取与投影边界均已存在。原审计的 OPEN 是历史快照，不能再次报告为四项文字遗漏；运行关闭条件仍各自保留。

方案方面继续保留 RFA-R01 的生产 VA/ASLR 条件风险。当前导航缺口及 RT 专项触发依赖在本轮补充处理。实现方面，动态 FILE/FD 共享、原生等待适配、完整应用资源视图和 V8 旧引用终结仍需实际代码工作。验收方面，配置覆盖、可运行回退目标、三种观测模式成本及完整应用工作流尚未闭合。

本次 b763 固定 CI 已取得默认 RT 三例和 10 个 native-executors 通过；arena 三进程实际进入并完成退休，VM/OFD/等待余额为零。两条工作流仍因同一 host 提取遗漏失败，修复已有本地正例/负控结果，须由后续提交 CI 验证。集成目标随后移动至 `0deb5db0…`，新组合另行取证；完整来源与本地失败见文末证据说明。

## 2. 方案尚待绑定的实际事项

### 2.1 生产 VA 与 ASLR：保留原 RFA-R01

[Browser §5.3.1](../design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) 选择完整预留 256 GiB、4 GiB 对齐及专属区 `[64,320)` GiB，同时要求非单槽的随机化候选。如果该专属区是整个预留的唯一合法选址窗，则合法基址数为 `floor((256−256)/4)+1=1`。这需要在生产 Profile 中明确，不能用“几何放得下”代替随机化约束成立。

当前 `placement.rs::select_anonymous_region_aslr` 对单槽拒绝；`BrowserTrial256GiBV1` 明示固定 trial，`ProcessLayout::aslr_window` 也区分固定 V8 区与其他区域。因此本项是**待澄清、条件成立时潜在 P2**，不是已证实的安全绕过或全系统 ASLR 关闭。

最小关闭产物是：随机化的具体对象、完整预留的合法基址集合、对齐与其他区间的互斥条件、是否整体移动、槽数及熵不足时的失败结果，并绑定实际 Chromium/V8/HAL。生产布局确定后按 BP-T22 的独立 case 验证。此项只约束消费该布局的 WP05/Browser 切片，不阻断无关的 FD、等待或默认 RT 重构。

### 2.2 正式 Profile 与工程候选值分开

[正式 Browser profile_candidate](../design/v0.30.3/05_浏览器移植/profile_candidate.json) 的 38 个值仍为 null/UNBOUND；[工程候选绑定](../../ports/chromium/profile_binding_candidates.json)则有 9 个 CANDIDATE、29 个 STILL_UNBOUND。两者是不同层次的记录；源码常数与局部试验不会自动冻结正式 Profile。

| 下一类消费者 | 实施前直接绑定的内容 | 关闭条件 |
| --- | --- | --- |
| 生产 VA/沙箱布局 | `platform.va_layout`、`v8.reservation_layout`、`v8.sandbox_security_profile` | 合法几何、随机化对象和安全属性无歧义，目标布局与失败路径有匹配结果 |
| 所选 V8 JIT 路径 | `v8.jit_write_inventory`、`v8.publication_contract`、`features.wasm_scope` | 真实上游接点、启用分支、原生后端、执行 CPU 与退休责任逐项对应 |
| 派生与 broker | `security.inheritance_matrix`、`security.web_principal_binding`、`security.revocation_and_retirement` | 父子继承、frame/worker/navigation、对象与权限代际映射明确 |
| 浏览器部署规模 | VA/region、物理提交、页表、元数据、FD/IPC 与完成/恢复容量 | 目标构建实际布局和数量对账，不能以小规模 trial 替代部署容量 |

这些绑定本来就由 R1 §11.3 安排在各切片首次消费时，不要求所有未来参数先填完再开发，也不应以零、无限或未经验证的默认值填空。

## 3. 四项最明确的实现缺口

### 3.1 动态 FILE 描述符与原生 FD/OFD 的共享语义未完全收敛

`task_services/dynamic_runtime.rs::Fd` 直接保存 object、offset、cloexec，`State.fds` 是不可变 FILE SDK 的有限 provider；动态 channel 通过互不相交的 FD 名字委托原生 `Descriptors`。动态 worker 不能接管父 FILE cursor，动态 fork/exec 仍有明确限制。

现有分流有边界，不能据此判成重复授权缺陷；但它尚不能承接一般动态多进程的共享偏移、dup/fork/CLONE_FILES/exec 语义。下一切片应由真实应用选择一组所需组合，复用 `OpenDescriptions`、原 `Descriptors` 及进程 owner，冻结共享矩阵、提交点和失败责任。其他不支持组合继续明确拒绝。

出口对应 WP02/WP04、RF-T04/05/06：真实动态父子/线程路径、FD 立即复用、exec 解除共享与 CLOEXEC、在途 I/O 引用、资源不足和退出余额分别验证。当前原生 `runtime_exec` 的 `/proc/self/exe` 等限制也需进入逐 Profile 支持表，不能用有限 fixture 宣称任意 exec 已完成。

### 3.2 等待模型到真实 RuntimeOwner 的适配仍有缺口

原生 `runtime_futex` 已有真实 FrameMeta 身份及 WAIT/WAKE/bitset；pipe/poll 的续执行、单终态发布、D01 唤醒也已存在。`crates/posix/src/epoll.rs` 已有 LT、ET、ONESHOT 等模型，较广的 `FutexDomain` 则明确未接生产 dispatch。

所审原生 `runtime_syscall`、`dynamic_syscall` 与 `Descriptors::local_ipc` 没有接入 AArch64 epoll 20/21/22。下一项应按应用实际调用接入既有 epoll 或所需 futex 操作，使用受保护对象、真实 readiness/存储键和同一等待责任；不新建第二调度器或全局等待权威。

**587 后续实施：**上述 epoll 接线缺口已完成一个有界切片：20/21/22 委托原 Descriptors/OpenDescriptions，长期 interest 与单次等待分离，复制成功后才消费 ET/ONESHOT。原 `Wait::Poll`、ContextRuntime 和 D01 继续负责等待与唤醒。CI 的 `runtime-epoll` 三进程 fixture 已通过；signed dynamic-channel 路径已真实编译/链接，尚未运行其动态 epoll 工作负载。共享 FD 表并发 close、临时信号掩码、网络/nested epoll 及更广 futex 仍有独立出口，不将整个 WP03 标记完成。

出口对应 WP03、RF-T01/07/08：注册与就绪竞争、close 后复用、对象代际变化、取消/超时/信号竞争、重复唤醒及长期订阅重新登记。模型通过和真实原生路径通过分别记录。

### 3.3 GroupObservation 还不是完整应用资源视图

`crates/prototype/src/domains/tasks/scheduler.rs::GroupObservation` 当前只有 group、sampled_ns、threads、runnable、current_weight、weight_version 六个字段。它读取原调度真值且已接 D01，属于已完成的小切片。

WP06 的主体仍待实现：应用进程树、共享 backing 出资归属、出资域退出后的 DRAINING、FD/IPC/在途 I/O 引用、父域去重汇总和压力区间聚合。下一项宜先为一个实际内部消费者提供只读视图，逐字段绑定原 owner、代际、时域、采样一致性及未知值，再逐项对回原账。

出口对应 RF-T04/06/11/12：共享物理页只计一次，外部引用未结束时不消账；观察不发额、不重新结算 CPU、不截断已准入 RT 的 grant/停止/恢复供给。对新用户态消费者开放时，再消费 F13 字段投影及撤权/缓存失效证据。

### 3.4 V8 运行中精确旧引用终结仍未闭合

原生 `NativeJitOwner/GetJitOwner`、`jit_bridge.cc`、同一 VM/FrameMeta 后端的 W^X/BBM/TLB、整进程退休和有界整页 tombstone 都已存在。`jit_finish` 保留 `untracked_references`，常规退休不把未知旧栈、返回地址或回调提前判为结束。

尚缺所选 V8 safepoint/栈/回调的精确接线、子页 GC、free-list/code-range allocator 适配和长期容量闭环。整页 tombstone 可以隔离一页并保留旧 VA，但不证明同页活对象或语言运行时旧指针已结束；完整进程退出也不替代这些证据。

下一切片应选择一个实际 V8 退休入口，明确采用整页隔离还是精确对象终结，再复用现有机制。出口是 RF-T10/BP-T17 的正常 JIT、实际多 CPU 集合、缺 ACK/撤权、旧引用与回收，JS/Wasm 按所选构建分别覆盖。

## 4. 验收与恢复仍需补什么

| 缺口 | 已有基础 | 最小关闭条件 |
| --- | --- | --- |
| 当前切片可执行出口表 | 已有 4 个 slice 映射、原 G/L/B 对应、5 类 Browser 合同及 124 个 Browser case 目录 | 每个实际启用切片绑定原需求/case、具体断言、适用配置、producer/consumer、原判定器、原始结果和清理余额；不发明正式 TestRegistry 编号 |
| 配置覆盖 | native 10-case 矩阵、默认 RT ON/OFF/budget-off、独立 strict/DAG 试验 | 4 vCPU 启动不等于 CPU0/单核/迁核或多目标 JIT ACK 已证明；固定适用配置与交互覆盖，不要求无意义的全笛卡尔积 |
| 可运行回退目标 | R1 §8 和 rollback_contract 已有双向、单调授权与旧义务规则 | 指定目标 commit/镜像/Profile/当前授权与水位，确认其容量和预算仍可准入，再演练切换/受控重启及旧义务收尾 |
| 观测与性能 | 有界 trace、公平交付、拒绝输出与丢失处理已有 host 证据 | 关闭/最小/详细三种模式分别测量真实业务；基线、候选、负载、次数、阈值事先固定，拒绝/超时/UNKNOWN 不从分母移除 |
| 专业持久/设备流程 | F05 fsync/Namespace/收据/UNKNOWN、CDCF 队列/停止/重绑已有后端 | 将一个实际应用写入/同步/替换流程与设备失败/停止/查询接成同源证据；文件持久、目录持久和 DMA 停止分别判定 |
| 完整应用 | loader/libc、原生进程、VM/JIT provider 有局部实现与 fixture | 动态 CLI 到 main/线程/退出、多进程 content_shell、完整 Browser 网络/保存/重启分别验收；不以构建、截图或诊断开关替代 |

**回退的具体限制：**旧 `4a0181d` arena ELF 的 KernelMetadata 为 562,411 / 524,288 字节，本身不可准入；本轮新 ELF 为 513,259 / 524,288，节省 49,152 字节、余量 11,029。简单 revert 到旧表示不能作为已经验证的可运行回退。没有介质格式变更只说明本轮没有新增格式迁移，不能豁免程序/配置恢复验证。

## 5. 本轮已处理的复核项

- **当前导航（P3）：**新增[当前重构索引](../design/v0.30.3-refactoring/README.md)，由 `docs/README.md` 直达；明确默认 RT 的真实 owner 是 prototype `Scheduler`，并与 `v0302` 候选模型、原生 Linux/trial 分开。R1 原件及其 SHA256SUMS 未修改。
- **RT 专项触发依赖（P3）：**在既有 PR/push paths 中加入 `plan_wire_v2.rs`、`svc_bridge_v3.rs`、`signed_control/native.rs`、`signed_d01.rs`。8 个单文件改动选择检查通过，工作流其余字段及原判据保持原样。
- **元数据实现缺口：**将 arena pending frame 改为保留完整身份的紧凑表示，2,048 行容量未减少；同一总量函数同时用于编译期和运行时 512 KiB 检查。实际链接报告确认减少 49,152 字节。
- **测试提取适配：**b763 CI 发现 fault-cost harness 仍按旧 Frame 表示提取，导致 3 个包装测试编译失败；后续测试修复保持原正例及门控负例，编译失败不作为负例通过。结果以对应后续验证记录为准。

这些动作没有关闭整项 WP，也没有新增 ABI、权限位、第二资源账本或人工审批门。

## 6. 11 个工作包的实际推进边界

| WP | 已有或本批完成 | 下一项可独立交付的结果 |
| --- | --- | --- |
| WP00 | 真实入口/owner、原回归及合同映射 | 将当前源码、配置和独立出口结果持续对账；导航已补 |
| WP01 | 每 CPU 有界 RT trace、公平输出和丢失处理 | 一条真实业务因果链及三种观测模式开销 |
| WP02 | Group/context custody、受限派生/exec、FD 准备 | 一个动态应用所需的共享/派生/exec 组合及退出闭环 |
| WP03 | 受保护 ABI、真实 futex key、单等待终态、pipe/poll | 所需 epoll/futex 适配及真实对象竞争 |
| WP04 | 精确 OFD retain、描述符复制、SCM 有界子集、持久后端 | 动态 FILE/IPC 描述符共享；一个持久应用流程 |
| WP05 | 原 VM/JIT、tombstone、完整身份紧凑存储 | 生产布局绑定和实际 V8 退休/allocator 接点 |
| WP06 | 六字段 Group 只读观察 | 应用树与跨对象原账只读对账，再接压力区间 |
| WP07 | 默认普通授权/调度/执行路径，typed-plan 等价注册 | 当前默认 ON/OFF/预算停止及声明配置；DAG/实体严格时限单列 |
| WP08 | 冷协商有界 reset、CDCF stop/rebind | 一个具体设备从旧请求失败到停止、只读重绑和 UNKNOWN 查询 |
| WP09 | 保留已有算法，未凭空扩大额度 | 先测真实热点并冻结判据，再选择有收益的局部优化 |
| WP10 | 原生 fixture、LAC/Browser 独立目录与流水线 | 固定动态 CLI、content_shell、Browser 三层工作流分别退出 |

## 7. 建议实施顺序与证据边界

先关闭首批同源 CI 与直接相关原生出口，同时补配置和回退目标记录；再以一个真实动态应用为消费者，收敛 WP02/03/04 的共享和等待。WP06 的只读应用视图可以按直接依赖并行。V8 退休、持久与设备流程各按已有 owner 和冻结合同推进；WP09 的复杂优化等待可重复测量。

这是执行次序，不是机制或资源域的架构等级。不要求所有未来 Profile、实体 WCET 或未启用的数据格式迁移先通过，才允许无关的有界切片实施。

本轮完整来源、实际 CI/local 区别和新增验证见[后续证据说明](evidence/v0303-refactoring-r1-followup-20261213/README.md)。相同源码在不同环境的 PASS 与 FAIL 均保留；源树相等不把本地失败重写为 CI 成功。没有把重叠 host 数字、RF 候选、LAC 组或 Browser 独立 case 混加成一个通过总数。
