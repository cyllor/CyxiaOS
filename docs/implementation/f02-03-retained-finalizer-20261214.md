# F02-03：非 arena 退休的保留式有限完成路径

## 结论与边界

本项修复审核报告中非 arena 的原生线程及允许的 dynamic/parallel 组合在普通 Group 元数据 guard 内等待退休的问题。退出请求先保存在预分配的受保护状态中，业务调用者返回并释放借用；CPU0 resident 使用已有 `Class::Recovery` 真实供给，每次取得短元数据访问后只推进一个有限阶段。暂忙、实际停止未完成、TLB 回执未到、原动态 continuation 未完成时，保留同一身份、退出码、游标和资源义务，返回主循环等待下一次合法供给。

**实现和 host 验证完成；F02-03 的完整原生关闭条件仍为 OPEN。** 三个支持组合的 AArch64 生产目录编译通过，组合候选的 39 个 Python 测试入口及其实际 Rust 子用例通过，含基线 RED 回放。四次历史候选的 QEMU 运行均保留 FAIL；最后组合候选未再重跑 guest：其中一次进入本项 Recovery，随后因普通 console Coordination turn 超额而被原关卡拒绝；补齐 console 剩余供给检查后的两次运行均被更早的启动 Coordination 间隔关卡阻断。没有把 host、编译、原始未封口 trace 或失败 guest 当成 L2、聚合退休成功、生产准入或物理 WCET 证据。

本项不关闭 F02-01 的统一 CPU 池、F02-02 的 worker settlement、F02-05 的通用进程操作或 F02-07 的长期身份/回执容量问题。独立 arena 与非 dynamic fork-vm 的既有 paid drain 保持原路径；其回归测试继续执行。

## 依据与源身份

- 审核基线：`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`，报告 `CyxiaOS_F02_CyxReview_20261214_4cbf7c5a` 的 F02-03。
- 当前附件 F02 WP02、F02 时间预算/完成责任、F12 短元数据门与独立恢复路径，以及 04 实施阶段文件是本项适用约束。输入文件的 SHA-256 记录在证据索引。
- 最后组合测试的实现候选：`dcf8bef7e586471348d20ee17aa8565c1ba9bc8a`，依赖远端 `01b462a03277dc4675cb9489ae7a5d808f40dde3` 的已发表 F02-02/04/05/07 树。最终提交相对该依赖只有 F02-03 单项差异。本次归档提交在组合候选之上只更新说明和证据；不得把归档提交的 SHA 冒充既有测量的源码 SHA。
- 最新原生被测候选为 `fec6ec5768e94ccb76693de7d3b5d1999d1eb4f8`；另两个较早的被测候选：`e1798aa86ef0f07993e02a9548a141fb3a8996a3`、`918a9fe6cda0250c706d7b11ed8f2da3176be4b5`。每个原生候选的 commit 原文、tree 身份和相对审核基线的完整补丁都随证据保留；组合候选另存相对 `01b462a` 的 kernel/crates/tests/tools 差分和各完整源码根 tree 身份。即使中间候选不在最终分支历史上，也可核对其实际源内容。
- 原始输出、签名 PUBLIC fixture、ELF、工具与 QEMU 源身份、构建日志、QMP、串口和停止后的内存读回，见 [证据索引](evidence/f02-03-retained-finalizer-20261214/index.json)。

## 生命周期与并发规则

### 接受、停止与结算交接

`parallel::drive` 在实际 `drive_context` 返回 child `Exited(code)` 后、原 `ContextLoan` 析构前保管原退出结果。这时原 D01 Dispatch 仍在活动集合中。Recovery 同时要求该 child 的借用已归还、所有已登记 CPU 上均无该 child 的活动 Dispatch，避免“借用归还”和 F02-02 的异步结算之间丢失原退出码或抢先复用槽位。

F02-02 组合另有一个必要交接：child 已接受 `Exited(code)` 后，同一次 D01 CPU settlement 仍可能被原预算关卡拒绝。真实 `settlement::apply` 在唯一 Scheduler guard 内调用有限原子 `request_failed_dispatch`：已有精确 child 请求保留原 code，没有退出请求时才创建 code 125；原独立错误 latch 仍记录 125 并关闭组。`settlement_finish` 收到错误回执后直接返回，不在释放 Permit 后第二次用 125 覆盖已接受的正常退出结果。该接缝不进行 drain，也不修改原 Dispatch 或实际消费计量。新增实际 apply + D01 Budget + mailbox 用例覆盖两种情况；重新注入晚到的 125 变异会触发原结果冲突的 RED。

child mailbox 使用完整 `ObjectKey { id, generation }` 和原退出码，发布经过 `WRITING → REQUESTED`。不缩短 generation、不把 CPU 编号当主体身份。完成后保留 `PUBLISHED` 墓碑，因此稍晚到达的同一 worker 退休调用只确认同一结果，不重复销毁、改码或发布第二次退出。新 child 只有在现有 owner 真实承认其身份时才能替换旧完成记录。

整组退出先关闭 Custody。完成路径要求全部 Context loan 归还、真实 Gate 已停止、scheduler 已无相关活动派发。单 child 退出只检查该 child，不顺带关闭仍合法运行的父线程或无关固定 worker。

### 有限阶段

| 阶段 | 每次工作与保留条件 |
| --- | --- |
| Creation | 推进原 D02 创建事务；原 UNKNOWN/在途构造未得到真实处理结果时保留，不能直接删除创建记录 |
| Continuation | dynamic 的原 `Pending.actor` 与原截止检查；一次原 `dynamic_work`，FILE/OFD lease 未真实完成不释放 |
| Thread/robust | 一次 pipe lease 完成尝试；robust header 有界读取；每次最多一个 robust 节点，保留节点和计数游标；最多沿原 64 节点边界 |
| FD | 每次最多检查/关闭四个描述符；已关闭槽只前进一次，未完成引用不当成空槽 |
| Fork/VM | 复用真实 fork job 和 VM `try_retire_step`；实际 stop/TLB、页与页表责任由原 owner 给出完成结果 |
| Root | 对原 backing、完整 actor、原 ASID 和 root 绑定核验后清理；只有原 owner 资源账本允许才继续 |
| Task/D02 | 每次一次 scheduler try；Busy 不自旋等待；D01 remove 成功后保留原 D02 历史并发布一次 child 退出 |
| Parent/effects | child-only 不销毁父资源；整组退出依次处理父资源，检查所有真实引用/FD/VM/continuation 已排空 |
| Debit/publication | 物理最终阶段先进入 DRAINED，原 Recovery grant 成功结算后才变为 SETTLED；child 终态发布是后续有供给的有限一步 |

在任何阶段，普通 Group metadata guard 内都不再执行 `poll_later`、`sleep_until` 或同步 owner 等待。返回后释放 guard、owner activation 和局部清理授权。整组 worker 的等待尾部位于 guard 外。该更改给出有限工作量和等待边界；不把“四个 FD”或“一次 VM step”配置值写成已测的物理最坏时间。

### 清理权限与运行权限

遗留固定 child root 原来只允许固定 worker CPU 访问。CPU0 Recovery 需要清理该资源，但不能获得重新运行 child 的权限。为此增加私有 RAII 清理作用域，要求实际登记 CPU0、原 prepared epoch、父 owner activation、child loan 已归还，以及原固定 backing/actor/slot/ASID 绑定；scope 结束立即消失。

`Root::context` 仅在这个精确的清理作用域内接受固定 child。`validate_for_enter` 明确拒绝该作用域，因而不会把它变成 EL0 run authority。已登记的 VM root 继续使用其真实注册与 owner activation。错误身份、旧代际、错误 CPU、未登记 owner 与过期 deadline 都保留请求或拒绝，不能借该例外访问 peer。

### 原供给和失败语义

没有新增完成额度或临时授予。resident 保留原 `Recovery` 类预算（参考组合每窗 8,000,000 ns），普通任务预算耗尽不消除已接受的清理责任。最后一步必须使用原 grant 的真实 CPU debit 和墙钟结算；如果该结算失败，保留请求并 fence，不用下一份 grant 洗掉上一份超额，也不发布清理成功。

动态 continuation 只在真实原 actor 上推进，临时 `Again` 保留原 Pending/ReadLease。永久回调错误保留未解决责任并拒绝把 absent state 当成已无副作用的证据。业务正常错误码、父关闭与 child 正常退出的竞态、晚到的退休确认都单独覆盖。

## 原生失败定位与 console 接线

### 更正一次错误归因

`918a9fe` 的最后一条串口为 `V020_SIGNED_RESIDENT_OVERRUN a=0 b=3244620 c=1000000`。最初把它读成“finalizer Recovery 1 ms 超额”的判断已被原始 scope 证据修正。

原 ELF 的 dense trace 每行八个词，`scope = class + 1 | role_slot << 8 | domain << 16 | returned << 32`。停止后读回的 trace 尚未封口，作为只读诊断使用：最后一行序号 1826，`scope=4`、`actor=0`、`reserved=1,000,000`，相邻 CPU 样本差为 **3,244,620 ns**，与串口完全相同；该行属于 **kernel Coordination console turn**。上一条 Recovery 的 `scope=5`，原额度 **8,000,000 ns**，实际 **45,515 ns**。业务开始后的十四条 Recovery 均低于其原供给，观察到的最大值为 **301,583 ns**。这些是该次观测值，不能当作最终清理完成或 WCET 上界。

该次 child 另有原 D01 Budget 拒绝：原执行 2,192,501 ns，大于 2,000,000 ns。其 code 125 与停止结果被保留。聚合应用仍为 `RETIREMENT_IN_PROGRESS`，因此即使部分 FD/OFD 和 Context loan 已排空，也不能声明全部退休完成。

### 对现场明确暴露问题的修复

原正常 console 只限制一次最多 64 个 TX 字节，没有在每次设备动作前检查当前 Coordination turn 剩余 CPU/墙钟。现把原 grant 传入有限 checkpoint：

- TX 复用 `Pl011::try_write_before`，每次状态读和数据写前检查；`OutputQueue` 只按驱动确认的字节数前进，预算不足保留原未发送后缀，包括环形跨界。
- 输入每次有限读取前检查；完整 `status` 命令若暂时没有编码供给，保留 `STATUS_PENDING`，下一 turn 先完成该响应，再消费新输入。
- 普通 report 编码也从同一原 turn 开始检查并计量。留出原额度的四分之一作为在途 primitive、队列更新和结算余量；没有放宽 1 ms turn 或 2 ms/窗 kernel Coordination 限额。
- group-parallel 组合增加 256 字节只读观测，并计入原 KernelMetadata。记录原 grant、编码/IO/结算样本、checkpoint 最大区段、原始异常标志。该观测不提供准入或完成权限。

**检查后仍可能发生一次长 MMIO、输入读取或不可拆编码操作。** checkpoint 不能使设备 primitive 可抢占，也不证明硬 WCET。host 用例专门注入单 primitive 3,244,620 ns，要求真实原额度超额仍被原 ledger 保留并报告，不能用检查逻辑掩盖。

## 验证结果

### Host 与编译

| 验证 | 结果及范围 |
| --- | --- |
| `test_native_legacy_drain` | 六个实际 backend 用例；D01/D02/FD/OFD 为真实源；VM、root、硬件内存为显式 seam |
| `test_native_legacy_recovery` | 十六个实际 coordinator/Custody/Gate/scheduler/固定 root 权限与 resident grant 用例，含真实 F02-02 apply/finish 交接；四项故障变异控制；回放审核基线旧 wrapper 得到 `metadata guard crossed a wait` 的 RED |
| `test_native_dynamic_exit_boundary` | 既有十一项及新增四项原 Pending/actor/lease/finalizer 续执行用例通过 |
| `test_signed_console_turn` | 八项实际 PL011/OutputQueue/CPU0 ledger 用例通过；原基线 drain 在相同 suffix 保留断言下为 RED |
| fork/arena/custody/owner scope/fence/读回 | 包括旧 paid drain、原 scope 负控制、元数据 charge、失败读回保持 FAIL 的回归通过 |
| 最终完整 host 命令 | 组合候选 `dcf8bef`，39 个 Python 入口通过（加入实际 settlement mailbox 与冻结 storage charge）；原 `fec6ec5` 的 36 项及全部 RED 输出也保留 |
| 非 arena parallel AArch64 | `v0303-group-parallel-trial`，真实准备的 runtime-parallel catalog；check 及完整 unsigned/signed build 通过 |
| dynamic+parallel AArch64 | `v0303-group-parallel-trial,v0303-dynamic-channel-trial`，check 通过 |
| dynamic+fork-vm AArch64 | `v0303-native-fork-vm-trial,v0303-dynamic-channel-trial`，check 通过 |

三个组合均在 `dcf8bef` 再次执行生产 catalog typecheck，实际使用的两个 catalog 另存为 `compile-inputs.tar.xz`；较早 `fec6ec5` 的构建日志单独保留。动态编译使用仓库原已归档 `v0303-refactoring-r1-gap-closure-20261213/dynamic-epoll-final.tar.xz` 中的 PUBLIC catalog；它证明本候选生产目录组合可编译，**不是本候选新的动态运行证据**。测试的硬件 seam、旧静态输入、当前源码和测量级别均不混用。

### 四次原生运行，全部保留失败

| 候选/运行 | 现场与判定 |
| --- | --- |
| `e1798aa` 首次完整 driver | 业务执行前 Recovery 8,080,132 ns > 8,000,000 ns，SECURE_DEGRADED；未验证 finalizer |
| `918a9fe` 完整 driver | 冷 OFF 业务启动、真实双 CPU 入核与 child 拒绝，随后本项 paid Recovery 推进；普通 console scope 4 超额，未取得终态 |
| `fec6ec5` 完整 driver | unsigned/sign/signed build 通过；启动 3.814931840 s 的 Coordination gap 2,886,139 ns 触发原关卡；新 console probe 全零，业务尚未启动 |
| `fec6ec5` 同 ELF、全新 disposable guest | 原 fixture、相同 60 s/配额/工具/ELF；启动 21.392825392 s 的 Coordination gap 2,369,300 ns 且跨窗；新 console probe 全零，目标路径仍未到达 |

最后一次启动 wait trace 的完整原样样本指出：开始到 arm 为 7,596 ns、arm 到 quiescent WFI 返回为 1,563,742 ns、返回到第一次 timer disable 为 734,863 ns，后续恢复/屏蔽/观测合计 63,099 ns；总计 2,369,300 ns。它定位到先于业务准入的原 quiescent wait 路径，未把该时间归于 finalizer。第一次 `fec6ec5` 的超额则是 Recovery 返回后连续 cursor 之间的普通间隔，缺少更细区段观测，保留未确定的内部来源。

没有继续盲目重启筛选较好结果，也没有缩短验收、增加供给、绕过 SECURE_DEGRADED 或改变 QEMU PMU patch。原始早期失败同样归档。另有一次短 SHA 传参被 driver 的完整 commit 匹配关卡在 guest 前拒绝，归类为调用前置错误，不算原生执行。

## 尚需完成的验收

### 合入信号修复后的验证与待办

本项合入远端 `7cb26fcc24f4784dfec8e04077609ef458ce96e5` 后，组合检查运行了 103 个 Python 测试入口。首次出现的十个失败子项归属于四个测试方法：两个显式 Context 夹具未声明新增的 `interrupted_syscall`，旧 owner 注册夹具尚未选择其覆盖的 static fork profile。修复这些测试接缝后，四个受影响方法及其故障变异重新通过；其余 99 个方法首次通过。生产实现没有因这些夹具修正而更改。非 arena parallel 与 dynamic+parallel 的实际 AArch64 目录编译通过；当前合成源码尚未取得新的 Guest 通过结果。日志和源摘要见 [integration.json](evidence/f02-03-retained-finalizer-20261214/integration.json)。

Context 夹具中的重启状态只用于验证退出时清空原收据、child 退出不清空 parent 收据，不代替真实状态类型大小或 KernelMetadata 预算验证。owner 注册夹具继续运行真实注册/activation 实现；未开始退休的状态是显式 seam，意外进入已退休 root 分支会直接失败，不能伪造清理成功证明。原有移除 owner activation、移除 staging gate 的变异仍必须失败。

**整组终态发布供给仍是本次提交后的明确待办。** child 终态发布已位于 Recovery 步骤；整组物理清理完成并成功 debit 后，现有 worker 尾部仍负责 `runtime_legacy_publish_retirement` 与 Linux/dynamic finish 的有界状态发布。这个尾部尚未取得独立的原 Recovery grant。后续需保持真实外层 Context 已归还的顺序，将发布纳入原 Recovery 结算，并让 worker 仅确认完成墓碑。在此之前，不把全部终态发布计量或 F02-03 审核关闭写为 PASS。

F02-03 可关闭还需要：在原启动门槛通过的当前合成镜像上，逐个支持组合验证正常退出、取消、owner Busy、stop/TLB ACK 延迟和最终借用/FD/VM/页表/预算全量收口；同时确认 console 续发不会阻断必要完成责任。当前证据不能代替这些运行出口。

两次最新 guest 已把剩余现场阻断明确定位为业务准入前的独立 Coordination/等待路径。应先对该路径保持原总账和真实计量地诊断，再续跑本项关闭用例。单独删除等待账单、放宽 2 ms 限额、提前宣布 finalizer 完成，均不满足原契约。

## 复查入口

- 实现：[parallel retained coordinator](../../kernel/src/arch/aarch64/production/signed_business/task_services/parallel/legacy_retirement.rs)、[有限 backend](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/legacy_retirement.rs)、[console turn](../../kernel/src/arch/aarch64/production/signed_resident/console_turn.rs)。
- 原始证据与命令：[index.json](evidence/f02-03-retained-finalizer-20261214/index.json)、[commands.json](evidence/f02-03-retained-finalizer-20261214/commands.json)。
- 失败解码：[decode_failure.py](evidence/f02-03-retained-finalizer-20261214/decode_failure.py)，只读解析，必须显式提供锁定 QEMU CPU frequency；不修改原 run/summary，不接入 PASS oracle。


### 整组发布供给后续状态

上述历史集成记录中的整组终态发布供给待办，已由 [paid group publication](f02-03-paid-group-publication-20261214.md) 的独立后续实现补齐：原 worker 返回后使用新的原 Recovery turn，成功 debit 才发布墓碑。完整源匹配 Guest 退出验收仍未关闭。
