# V0.30.3 R1：原生 epoll 等待适配与实际验证

日期：2026-12-13（Asia/Shanghai）。实现提交 `587db4d9171ca34bb512608bbecce4690143d2fa`，tree `bfa1099fd12165e76297d033f14815ba13f39b07`；父提交 `be4ff23cdc3adaacd67c9a906de24492536c2f83`。分支 `work/v0303-refactor-r1-20261213`，交付入口 [Draft PR #350](https://github.com/cyllor/CyxiaOS/pull/350)，集成目标仍为 `work/v0303-unified-integration`。

**本轮已把 AArch64 epoll 20/21/22 接到原 RuntimeOwner、Descriptors/OpenDescriptions 和真实 readiness，新增 CI 三进程 guest 通过，原判定器只读重放通过。整体工程门仍未通过：587 的 native 矩阵有两个启动期失败，默认 RT ON 也在控制器角色预算处拒绝。**本地 epoll 首轮另在业务前触发 Coordination 超额，其 FAIL 独立保留。Chromium 两条 host 门的源码绑定遗漏已修复并取得本地回归；后续提交必须使用自己的 CI 结果。

完整原始日志、构建输入、guest 报告、失败现场和摘要见[本切片证据](evidence/v0303-refactoring-r1-epoll-20261213/README.md)。本文件不关闭整项 WP03、11 个 R1 工作包、18 个 RF 候选组或正式 G/L/B 门。

## 1. 实现与原责任链

| 改动 | 实际行为及保留的不变量 |
| --- | --- |
| 原生 epoll 适配 | 新增 `crates/posix/src/native_process/epoll.rs`；20/21/22 沿受保护 ABI 和原 Descriptors 分派，长期 interest 仍归原 OpenDescriptions。 |
| 复用单次等待 | `native_runtime::ipc::Pending::{Poll,Epoll}` 复用 `ContextRuntime.poll` 和 `Wait::Poll`；D01 与原 RuntimeOwner 继续负责登记、唤醒、取消和退出，没有第二等待池或调度写者。 |
| 事件事务提交 | `epoll_collect_with` 先复制事件，再提交 ET pending、ONESHOT 和公平游标；用户输出失败不消费未交付事件，探测 readiness 不消费数据。 |
| 原对象身份 | 输入快照同时绑定原 epfd OFD 和 ctl target OFD；续执行前核对原 trap 与代际，关闭复用时清理旧等待并返回 `EBADF`。通用 FD identity 在 epoll 类型检查之前核对，旧 epfd 复用成 pipe 不会被当成新对象的 `EINVAL`。 |
| 真实就绪来源 | pipe/PipeLease、受保护本地 stream 的写入、读取、关闭后观察实际后端；stream 可变借用先释放，再观察与合并通知。 |
| 超时与信号 | 一次等待保存固定输出地址、事件上限和绝对截止，重复唤醒不延长期限。可安全中断且未输出的空等待在已有可交付信号时返回 `EINTR`；成功交付、永久错误、已开始输出及保留债务继续保持原结果。 |
| 原矩阵完整性 | 保留原十个 native case 及其判定器，增加独立 `runtime-epoll`。CI 检查核对完整 case 集合和每例的 feature、fixture、judge、selector。 |

实现还接入 signed dynamic-channel 的受保护 Thread caller 路由。该路径已使用真实 PUBLIC catalog、FILE owner/client 和动态 manifest 完成完整编译、链接及内嵌材料校验；本轮没有运行动态 epoll guest。

## 2. 支持范围和需求映射

AArch64 `epoll_event` 使用既有 16 字节布局，data 偏移为 8；适配器每次最多返回 16 个事件。FD/OFD、epoll instances、pipe 和等待容量沿用原 Profile。即时、有限和负值无限等待沿用原等待 slot；非 NULL 临时 signal mask 明确拒绝。本次没有新权限位、第二资源账本或介质格式。

新增 guest 在 `v0303-native-ipc-trial`、Cortex-A53、4 vCPU、控制面 OFF 的隔离 PUBLIC 测试配置下运行。它是 Browser/Zygote/Renderer 命名的汇编 fixture，使用三个真实独立地址空间；不包含 Chromium/V8 程序。fixture 的 81 个 SVC 是静态成功分支图，不是动态系统调用执行次数。编译产物中的 35 个断言阶段覆盖 LT/ET、ONESHOT/MOD、完整 u64 data、FD 关闭复用、无效参数/输出、不消费失败事件、DEL、跨进程响应以及原 IPC/退休义务；它们不是动态逐阶段 trace。

| 原追踪对象 | 本切片支持的子范围 | 尚未关闭的范围 |
| --- | --- | --- |
| WP03、RF-T01/07 | 受保护 20/21/22、真实等待、事件交付、原对象续执行 | 所有 ABI/等待组合、注册竞争的完整目标侧矩阵 |
| WP04、RF-T05、LA-T08 | 原 OFD 引用和代际、fork/exec/CLOEXEC 的 host 回归、原三进程退出 | 动态 FILE cursor、完整 CLONE_FILES 和所有 SCM 组合 |
| LA-T01/09 | 新增受保护分派、EINTR、输出提交边界 | 完整 LAC ABI 目录及 UNKNOWN 工作流 |
| RF-T08、LA-T11 | 原有界等待和完成责任 | 通用 PI、最坏阻塞时间及全面耗尽组合 |
| BP-T21-01/03 | 为真实事件/FD 消费提供基础适配 | 固定 Chromium/Mojo 构建消费、网络/nested epoll、完整 Browser 工作流 |

共享 FD 表中已经登记的等待与并发 close、临时 signal mask、网络 socket、nested epoll、动态 Thread caller 的 epoll 等待，以及更广 futex 操作均未由该 guest 关闭。原模型与本轮原生路径的覆盖分别登记，不能将宿主结果提升成未运行的目标结果。

## 3. 已执行验证

### 3.1 宿主行为和目标构建

| 验证对象 | 实际结果与来源 |
| --- | --- |
| native epoll ABI，native IPC Profile | 10/10 PASS；独立测试组接入 development 与 native-owner CI。 |
| metadata Profile POSIX | library 352/352；epoll 10/10、原 IPC 7/7、process 6/6、stream 7/7，分别 PASS。 |
| 默认 POSIX library | 350/350 PASS。 |
| 实际 `runtime_ipc_call` 提取行为 harness | RED 编译成功，9 项中 3 项断言失败；修复后 9/9 PASS。验证旧 epfd/ctl target 复用、等待清理以及信号/复制提交边界。 |
| 额外行为负例 | type-first 版本实际得到 Inval 而非 Badf；固定 be4、全新 target 的 epoll_create1 实际得到 Nosys。编译失败和早期缓存污染记录标为 discarded，不计行为 RED。 |
| kernel/fixture 聚焦 Python 回归 | 108 项 PASS，包含实际 Rust harness；另一 fixture/CI 效率检查为 113 项 PASS。两套有重叠，不合并计数。 |
| AArch64 native IPC release | unsigned、PUBLIC lifecycle signed 构建均成功；原 fixture 制备和内嵌材料校验通过。 |
| AArch64 signed dynamic-channel | 实际 FILE owner/client 和动态 manifest 编译、链接成功，原 `check_rebuild`、`ChannelWorkload.validate_inputs` 通过；`CROSS_LINKED_NOT_RUN`。 |

本地签名 epoll ELF 的 KernelMetadata 为 **515,643 / 524,288 字节**，余量 **8,645 字节**；保留 **2,048 行** sparse/pending 容量。门槛和容量未改。旧 513,259 字节来自不同 arena 配置，不能把跨配置的 2,384 字节差值全部归因于 epoll，也不能据此推导运行性能。

### 3.2 587 的 epoll CI 原生通过

[Native owner run 49084830435 / epoll job 150989016201](https://github.com/cyllor/CyxiaOS/actions/runs/49084830435/job/150989016201) 成功执行实际 guest。重新解包该 job 的原 artifact 后，用固定 587 的原 `verify-report`、`validate_inputs`、`check_rebuild` 和 `check_run` 只读重放，全部通过。

- 3,478 个 source-manifest 文件逐字匹配固定提交，12 个 fixture 闭包文件、PUBLIC 签名和原 SVC/断言图验证通过。
- 三角色实际进入，三个 root 不同，三个进程退休；两次子进程回收等待成功，不作为 epoll_wait 动态次数。
- root `state=4 / exit_code=0`；VM live pages、reservations、OFD refs、pending waits 最终均为 0。
- 原 IPC 判定仍通过；没有将 epoll 次数混入原 ppoll 计数。
- Linux ELF SHA256 为 `3e2bf8ac16518a5aeca272d9883c1206619455d542b96b6d6fb2080d3d15ac80`；CI kernel SHA256 为 `1a0f1c01d02fa4fd7ec62d1ef13bcc094243da398e65b18ca3afd1bf8d09b339`。

此结果为隔离 `RUNTIME_QEMU` 证据，`production_acceptance=false`。它不覆盖本地失败，不授予实体时间资格或完整 Chromium 可运行结论。

### 3.3 其他当前结果与失败边界

587 的九条 PR 工作流为 **4 success、4 failure、1 skipped**。development、Linux process native、LAC host、design/skills 通过；Native dynamic SDK 按原条件 skipped。native-inputs 和 host-contracts 通过，native 矩阵为 **9/11 success**。以下失败原样保留：

| 运行/配置 | 已观察到的拒绝 | 不能扩大为 |
| --- | --- | --- |
| 本地 epoll 首轮 | 启动介质恢复的 Coordination 区间 3,839,597 / 2,000,000 ns；97.9% 发生在 WFI 前。Linux/IPC/runtime 报告全零。 | epoll 已运行失败；磁盘损坏；全部睡眠墙钟被计费；已证实 timer 指令为热点。 |
| CI provider | 启动 Recovery deadline 记录晚 74,895,200 ns，随后 SECURE_DEGRADED；Linux 报告全零。 | provider 业务语义或新 epoll 语义失败。 |
| CI runtime-continuation | 启动 Recovery 使用 8,371,580 / 8,000,000 ns，随后 SECURE_DEGRADED；Linux 报告全零。 | pipe continuation 已进入并失败。 |
| CI 默认 RT ON | DeterministicController actor 2 使用 503,177 / 500,000 ns；CONTROL_UNREADY 后角色预算拒绝，尚未 RT_ADMIT。 | 30 ms RT 作业预算失败或本地 epoll Coordination 的同一首因。 |
| CI 默认 RT OFF / budget-off | 两例通过；budget-off 按原 StopReserve 判定结束。 | ON 结果通过，或正式 RT/硬件资格成立。 |
| Chromium foundation / SDK | 当前 epoll 源摘要与旧绑定不符，两个 host 门拒绝。 | AArch64 编译、guest epoll 行为或完整浏览器运行已失败。 |

本地块回调 4,279,173 ns 含拒绝之后的返回过程，不能作为设备传输成本。串口 raw error 6 是 SecurityError::Unknown：prepay 保存 Coordination fault 后向介质恢复接口映射为 Unknown，外层再报告原预算 fault。完整调用链和原始 trace 前缀见证据包；未封口 trace 仅用于故障诊断。

RT 工作流实际 checkout 为 PR merge `c9062207876d6e30f47067646d3a2e20bcfc4509`，父提交为 `0deb5db0…` 和 `587db4d9…`。其 tree 与 587 同为 `bfa1099f…`；提交身份分别记录，仍不跨运行或配置继承结果。

旧 be4 的 runtime-parallel 失败也保留：父 dispatch 实付 2,177,357 / 2,000,000 ns，尚无 CPU3 并行进入。587 对应 case 的 success 不证明某个 clone 热点已经修复；粘性 syscall marker 不是绑定该 dispatch 的成本分段证据。

## 4. Chromium 来源绑定修复

587 改动了七个已经绑定的实现文件，并新增一个 epoll 子模块。后续修复更新它们的当前 SHA256，将新子模块加入静态 `REFERENCE_SOURCES` 与两类人工漂移负控，并按依赖顺序刷新 sandbox profiles、upstream lock 和 candidate evidence_refs。

源文件数从 128 到 129。旧固定 128 上限会阻止新增子模块被绑定；现以**编译到工具中的静态来源集合长度**限制列表，后续精确长度和精确路径集合检查仍保留。未知、重复、缺失、超量或变更字节仍拒绝，没有扩大运行预算或改变 runtime-ready 判据。

全部 107 个 current candidate evidence_refs 一致；仍为 9 个 CANDIDATE、29 个 STILL_UNBOUND。前 58 条 source_rebindings 历史逐值保留，只追加本切片记录。候选值、正式 Profile、gate、容量和全部非来源配置不变。

绑定修复后的 SDK 及相关回归 **220 项 PASS**；foundation 及 freshness/profile 回归 **230 项 PASS**。两组有重叠，不能加成 450 个独立验证。CLI 仍返回 `BLOCKED_NATIVE_RUNTIME`（exit 2）；人为源码或绑定漂移仍为硬拒绝（exit 1）。这些是后续工作树的本地结果，不重写 587 的失败 CI。

## 5. 回退与下一出口

本切片不改变持久格式。回退前须关闭受影响的新准入，由原 owner 完成或取消已登记等待、interest、引用及在途义务，再用当前授权、水位、容量和预算核验目标镜像并受控重启。不能把挂起 epoll 状态交给没有该 adapter 的旧镜像，不能复活撤销权限或清空 UNKNOWN。be4 仅是候选代码回退点，**未演练回退，不标可运行回退通过**。

本轮另完成一次预登记的独立成本诊断，源码 `00f9b8a97a144a4082241c8f6a82a41f5027b86d`，未纳入主树实现。v3 观察保留 v2 前缀并追加六个 CPU 样本，实际 metadata 增加 96 字节至 515739/524288，2048 行保留。它使用相同 QEMU、预算、计费和业务判定，guest 仅执行一次，结果仍为业务前 FAIL：Coordination 2144393/2000000 ns。

诊断中 pre-phase0 仅 10726 ns，原来的约 3.759 ms 热点没有复现；主要成本转移至 WFI 区间 777447 ns 和返回后到 timer 去使能区间 1345243 ns。采样本身也会改变布局和时序，这些数据不足以宣布 CVAL/CTL 是根因或问题已修复。[独立诊断说明](evidence/v0303-refactoring-r1-epoll-20261213/diagnostic-result.md)、补丁、原始现场及唯一启动收据均保留，不覆盖正式本地首轮或 CI 结果。

当前直接工程出口是新绑定提交的 CI，以及以明确边界继续收窄启动成本来源。接下来再消费动态 Thread caller 的 epoll、共享表并发 close/信号/超时、嵌套等待、必要完成供给和回退演练等独立证据。完整动态 FILE 共享、应用原账只读视图、V8 精确旧引用终结和真实 CLI/Chromium 工作流继续按 R1 原顺序推进。
