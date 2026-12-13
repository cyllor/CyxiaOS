# V0.30.3 R1：信号等待、执行器退休与验证接线续补

日期：2026-12-13（Asia/Shanghai）。本记录补充有界实施结果，事实与原始证据统一索引于 [validation-report.json](evidence/v0303-refactoring-r1-signal-followup-20261213/validation-report.json)。第 4 节登记固定 cebb 发布的真实结果，不从旧运行继承通过结论。后续 fork 执行器退休修复及其原始本地失败独立登记于第 5 节。

## 1. 固定来源与历史口径

第一组本地固定源码为 `6f33e33c`，完整 tree 为 `1771ec05a1ff62a3a748475e4e2db249de904957`，对应实际发布与 CI 源 `fd159b9d`。后续代码固定为 `a68af0b5`，完整 tree 为 `a3ec8692c878acd02806c3bd9caf23a894cd3e5d`，对应发布 `cebbf0cb`。完整 tree 等价只建立内容关系；本地运行仍记本地提交，远端运行仍记实际 CI 提交，PR merge 另列。

R1 方案原件、既有机器映射历史值及 `reader_contract` 的历史字段与来源归属保留。新增固定入口登记本轮切片；原 baseline、旧 validation/source 指针和旧失败不会被新成功改写。当前 reader contract 是固定来源记录，不是实时 CI 或合并证明。更新当前入口时保留原字段值、快照读取来源与实际执行来源的区分；不能用读取旧记录时的提交替换旧运行提交，也不能凭代码存在或宿主通过推断目标已执行。

## 2. 实施变化及对应验证

**nr139 暂忙续接。**生产 `runtime_syscall` 原先把信号帧复制或备用栈校验的 EAGAIN 当成坏帧终结。现在复用原付费 syscall continuation，暂忙时保留 trap、frame 与 mask，不把错误码当用户返回值，不提前消费恢复状态；重试重新认证及验证，永久坏帧仍终结。直接引用真实源码的 8 个 Rust 用例覆盖恢复、一次成功重试、持续忙、坏帧及重试后损坏，4 个实际编译负控证实关键约束。测试同时核对暂忙期间掩码和原始帧未被部分消费，以及后续帧被改坏时仍按原规则终止；先前可重试不免除下一次验证。该 fault seam 属于宿主证据，不冒充目标侧 busy 注入。

**旧 epoll phase10。**有效非零临时 mask 已受内核支持，夹具却仍期待旧 `-95`；修正为成功交付、完整 64 位 data 与原 mask 恢复，并通过独立 `rt_sigprocmask` 查询核对。原非法参数、ONESHOT、失败 copyout 不消费事件和后续 IPC 断言保留。

**两轮普通信号。**原 runtime-thread 在 exec 前加入阻塞自信号、确认 pending、显式解除屏蔽、真实 handler/restorer nr139。两轮分别核对普通/备用栈、不同 mask、精确 SP 与整数/FPSIMD 恢复；随后原 exec reset 继续执行。有限机器码契约绑定 helper 可达控制流、比较、clobber、地址与真实失败目标；25 个编译后变异负控全部拒绝，原 14 phase 和容量不变。

**完整 epoll 信号链。**后续在原 phase10 加入已 pending 的 SIGUSR1，由非空临时 mask 使其可交付，经一次 EINTR、handler、真实 nr139 返回，再恢复原 mask、SP、寄存器并清理借用 scratch。新增受保护 epoll 退休报告必须满足 **24 calls / 24 terminals / 1 EINTR**。191 个逐指令 NOP 和 37 个跳过成功路径、地址偏移、重定向断言等负控全部拒绝。保留原 35 phase、3 个独立 root、56 页 VM supply 与 11-case 分母；原立即 mask 子范围的宿主执行不声称执行了新增信号链。

**启动读取与 CI 工具。**active report 读取延后到 CRC 有效的 `CYXIA_CONTROL_PLANE` 帧之后，UART 故障检查、停止后 capture、原总 deadline 和 pending 移交链保留。两个消费编译夹具的宿主 job 接入仓库锁定的 Clang/LLD 安装与哈希核验，避免依赖 runner 恰好预装工具；未删除夹具、跳过断言或放宽判据。

## 3. 已获得的结果及保留失败

第一固定组宿主最终 **202 tests PASS**；新增信号链集成后最终 **214 tests PASS**。`09297700` 的首次集成 RED 为两个 synthetic capture 未包含新增必需 epoll 报告；随后补足 synthetic proof，保持真实捕获必须提供该报告的要求。Rust 用例、Python wrapper 与机器码变异数量分别记账，不相加成目标覆盖率。

`fd159b9d` 的原 native-owner **11 个原生 case 全部 PASS**；其中 thread 两轮普通信号和 epoll 立即 mask 路径的实际内核、fixture、contract、原始报告及原判定器已离线重验，3,498 项输入与 Git `6f33e33c` 逐项匹配。该轮两个宿主 CI job 因工具缺失 FAIL，修复接线已纳入 a68；这些旧 job 不被后续本地通过改写。

同一旧发布的 dynamic-sdk、dynamic-epoll 均保留原 **120 秒 PASS**，冻结旧判定器的 catalog/raw oracle/check_run 重算一致，详见证据内 `ci-fd159-sdk-review`。原 ZIP 未导出 seed.raw，因此未重建 seed，也未声称重跑完整 verify-capture。该标准时限成功不能单独证明 active-report gate 带来性能改善，更不构成全平台资格；旧动态 epoll 的 4/4/0 也不能替代新增信号链的 24/24/1。

默认 RT 的实际来源是 PR merge `640c6ecf`。periodic-on 在原 **2 秒 readiness** 等待到期后、RT_ADMIT 前 FAIL；periodic-off 与 budget-off 按原判据 PASS。此轮不是旧 Controller Resolve 超额，readiness 内部原因仍未闭合；OFF 不提升 ON，详见 `ci-fd159-rt-review`。

本地三次均各用原 60 秒且均 startup FAIL：6f33 的 epoll/thread，以及 a68 的 epoll-signal。连续账本按跨窗口两端保守上界重建，原 2 ms EL1 Coordination 子限额确实拒绝；未封口 trace 只作诊断。a68 的 media 授权计费区间已开始，但未见 media staging/I/O 或业务推进。三次旧窗口保守上界依次为 2,855,419、2,321,636、2,482,025 ns。后两次 UART 的较小数值只是最后区间差值；加上原窗口已有 debit 后才是被检查的上界，实际 debit 仍只入账一次。新 EINTR 链在本地仍为 **NOT_REACHED**，不记功能失败，也不记目标 PASS。

复核按各次实际签名 ELF 解析报告地址和布局，重解原始串口帧，并检查停止前后读取顺序。三次本地失败在启动 gate 前均无主动报告读取，保护报告为零；这些事实排除了把静态初始化内容当业务进度的做法，但不足以给主机调度、设备等待或观测成本指定唯一因果。所有原始首次失败继续独立保存。

## 4. 固定 cebb 发布 CI 与新增定位

代码提交 `cebbf0cbee1268c8b4390328bc6211b067987a34` 的 9 条 PR 工作流均已结束：**6 success / 3 failure**。Default RT 与 Development 的实际 merge checkout 为 `9e1b56e7c540637cb1e15253caa38d99485bd0d6`，完整 tree 仍为 a3ec。状态按各实际运行来源保留。

| 工作流/范围 | 本次结果与限制 |
| --- | --- |
| Development 49106930227 | 全部 job success；新增锁定 Clang/LLD 安装真实生效，主 Python suite 275 tests PASS |
| Native owner 49106930229 | host-contracts 374 tests PASS、native-inputs PASS；11 个原生 case 为 **10 PASS / 1 FAIL**，唯一失败是 runtime-fork-vm |
| 新 runtime-epoll job 151058918562 | 原 60 秒 PASS；独立原 judge 逐值重放一致，实际 **24 calls / 24 terminals / 1 EINTR**；原 3 roots/3 processes/IPC/VM/FD/等待退休判据同时通过 |
| runtime-thread job 151058918594 | 实际 CI success；普通/备用栈两轮信号恢复的此前 fd159 原始复核仍按旧来源保存 |
| Default RT 49106930231 | periodic-on FAIL（原 2 秒 control readiness 超时，尚未 RT_ADMIT）；periodic-off 与 budget-off PASS。新 capture 原 judge 再次拒绝 ON，OFF verdict/probes 逐值一致 |
| Native dynamic SDK 49106930283 | 标准 SDK 原 120 秒 FAIL、动态 epoll 原 120 秒 PASS；工作流预设独立 360 秒诊断也 FAIL。扩展诊断不替代标准门 |
| Linux process、Chromium foundation、SDK/runtime closure、LAC host、Design/skills | 各工作流 success；不提升完整 Chromium 或正式浏览器 gate |

### 新 epoll 的真实运行证明

artifact `16673507493` 原 ZIP SHA 为 `283efee3f9b74d41bb1a532a24350f40616add9769ae8e3e0291396134561eb8`。3,498 项输入全部匹配 a68 的实际 Git blob；公开测试根签名、实际 fixture 机器码与 kernel 嵌入、原 `validate_inputs`/`verify_report`/`check_run` 均通过。原 CLI 全部 JSON 与 CI `recheck-report.jsonl` 相同。56 个 UART 帧无丢失、损坏或残留；gate 前零主动报告读，所有 13 次 pmemsave 均在 stop 成功后。

这关闭的是**预先 pending 的自身 SIGUSR1 经临时 mask epoll 等待交付、唯一 EINTR、handler/nr139 恢复并继续原业务退休**。不能扩展为已停车后异步信号竞态、copy-busy 目标注入或整个 WP03 完成。原 ZIP 不含 seed.raw，没有重建磁盘或声称独立验证其原字节。

### fork/VM 原失败的最窄边界

父 actor 258/gen1 已写入一个 pipe 字节，停在 phase 8 的 `wait4(288, status, 0, 0)`；status 地址校验成功，尚无 terminal/wake/copyout。child_entries=0、bytes_read=0，entered/returned mask=4，仅 CPU2；child 尚未获得首次 EL0 执行。最后 D01 观测是父 syscall 260 的成功结算 342,750/2,000,000 ns，不能当作 CPU3 最后 grant。

CPU1/3 最后 IRQ 约 55.67/55.69 秒，CPU0/2 继续到原 60 秒。该 case 未注册停机寄存器读取，不能在 park 与 IRQ 屏蔽的 EL1 阻塞之间做最终区分。已在源码发现非 arena base worker 退休后可能丢失唯一 child executor 的可达生命周期缺口；其宿主复现和修复另列，不能预先声明它就是此次 capture 的唯一根因。

### 新默认 RT 与 SDK 失败保留

当前 RT 3035 项源输入匹配 a68；Publisher 7 个 grant 最大 350,474 ns，Controller 28 个 grant 最大 244,323 ns，未发现单 grant CPU/wall 超限。原 2 秒 readiness 到期与旧 Resolve 612,448ns 超额是不同运行事实；内部 phase/errno/sample expiry 尚未捕获。

标准 SDK 仍在 phase 2、libc mmap nr222，尚未退休。预设独立长时诊断在 phase 1、EL0 entry 前触发 Supervisor actor11 的 **510,121/500,000 ns** 拒绝并 fence；两份 kernel 均与 fd159 对应产物逐字节相同。诊断 UART 的 loss=1/corrupt=64 明确保留，仅 CRC 通过且与 resident 观测一致的首错用于定位，不把不完整串口提升为合格运行。原磁盘压缩件由 agent 只读核验，范围以具体 SDK review 为准。

### 默认 RT 失败后角色读回接线

新捕获工具在确认 VM 已停止后，按既有 signed role backing 布局读取 Controller（role 2）与 Publisher（role 8）各 64 字节的既有 probe 前缀，保存原字节、地址、长度和 SHA256。布局不符、缺少 symbol、部分读取、QMP 超时或原诊断额度耗尽均单独记为可选诊断错误；结果明确非权威，不进入运行 PASS 判据。两次读回共享既有 5 秒停机诊断额度，没有活体读回或新增 guest instrumentation。

15 项 RT 工具宿主测试通过，新用例包含 6 个可选读回情形。CEBB 实际 kernel 的 backing 大小 786432 字节与既有映射一致；这只是静态布局复核，旧运行没有捕获这些 probe 字节，不能补造旧 Controller/Publisher 状态。下一固定来源的 CI 才能提供相应目标失败样本。

## 5. 静态 fork/VM 执行器退休责任

范围明确限定为 `v0303-native-fork-vm-trial && !v0303-group-arena-trial && !v0303-dynamic-runtime-trial`。CPU3 的固定基任务退休时，现在先为其承接的子进程发布恢复责任，关闭新 Context loan；已经进入 metadata 的创建事务仍保留原 request、digest、ticket、FD 和 VM 效果。关闭新借用的意图与在 metadata guard 下确立的构造截止点分开，不能追溯把真实 Created 改成 NoEffect。

正常父进程退出与执行器提前丢失由同一状态字确定清理责任。CPU2 已先取得正常清理责任时，继续原路径；CPU3 先请求时，由 CPU0 原 Recovery 执行。正常清理完成后，迟到的基任务退休不会重新开启 drain 或覆盖原成功结果。状态字使用完整 `prepared(epoch)` 身份；这是运行后不可重新发布的 boot-owned Group，不是任意多代际复用的通用记录。

CPU0 使用既有 Recovery 额度，每轮最多推进一个保留阶段、一个 robust 节点、四个 FD 索引或一个原 VM 退休批次。原 CPU/墙钟上限及操作余量保持不变。开始清理前须确认两侧 gates 已静止、Context loan 为零、原 Scheduler active 已归还；原预算超限后的实际收费与 quarantine 保留，未知/未归还的 settlement 仍阻断。

清理按原创建事务、线程退出/等待、FD/OFD/pipe、VM/fork/TLB/ASID、固定 root、D01/D02 的真实完成事实推进，保存单调游标。已正常退休 child 使用原 pool key 和真实 header.retired 证明，不以缺少 tables 推断完成，不重复 D02.exited。后端 close 已移除 FD 后若再报错，阶段保留失败，不能借下一次 Badf 洗成成功。

`DRAINED` 只有在同一张最终 Recovery grant 成功结算后才能进入 `SETTLED`；失败进入 FENCED，后续新 grant 不能替代旧结算。最终 protected retirement 仍须原根、VM、FD、创建请求及结算责任均有实际完成事实。新增 Drain 为 48 字节、状态字 8 字节，按实际 size_of 计入原额度。此静态配置的编译期计费公式为 516,770 / 524,288 字节，原限额内余 7,518 字节；这是额度公式与类型布局证明，不是实测峰值内存。未提高签名限额。

失败诊断同时给原 runtime-fork-vm 注册 CPU1/2/3 的停止后寄存器读取，沿用既有停止流程与共享 5 秒额度。没有运行中寄存器轮询，也没有放宽原 60 秒 Guest 判据。宿主、配置编译与后续固定来源 Guest 的具体结果分别列于机器报告；宿主中的 VM、root、时钟接缝不冒充真实物理回收或时间上界证明。


独立复核已从最终实际签名 `kernel.elf` 的 32 字节 `V0303_KERNEL_METADATA_REPORT` 直接解码同样的 **516,770 / 524,288 字节**，相较旧 CEBB 实际 ELF 的 516,714 字节增加 56 字节。新内核 SHA256 为 `f46df83b6693200b617cb6ce92295c4e13793a85bf45929159ae2759a65252ab`，与实际 signed-build 记录一致。此次 UART 尚未到运行时 metadata charge gate，因此这里只确认最终产物的编译期计费数值与原限额，不宣布运行门通过。

### 固定源码验证结果

fork 实施及其整合验证的本地固定源码为 `835f607f095ee310e4e6429176bea29e46b4f3f9`，完整 tree `dd78cab37153580ccf447ccd4181436496215085`；远端等价代码对象为 `e356781c33d023c2848c6cb1dcd79284b3de19c9`。正文与证据由独立文档交付提交收录；最终交付 CI 保留自己的实际来源，不改写成本地运行提交。随后保留的并发修复见下节。

实施者最终格式化后 125 项 Python 测试通过；其中新的实际源码行为切片为 coordinator 19、原 supply 3、drain 15 个 Rust 场景，另有 3 项编译后负控按预期拒绝。六种 AArch64 配置均完成真实 cargo check；六配置矩阵与初次 metadata IR 明确保留格式化前摘要，最终格式化后 static-fork 又单独通过检查。两个新模块格式化前原文没有另存，不能仅凭摘要宣称已完整保存该源码快照。完整原 IR、原日志与最终源码 bundle 分别保存。

root 在 `ea35dd22` 执行两条 CI 主列表合并的 97 模块、750 项 Python 测试，首次出现 4 个编译子失败及 1 个错误，集中于两个旧测试入口：arena 提取器选中了新增同名 fork wrapper；旧 source guard 寻找旧式 `budget.settle(...)?`。修正采用真实 arena cfg 锚点及实际 match/error 结算分支，保留正例和原负控。`835f607f` 的定点整合回归 **177 项 PASS**，覆盖这两个入口、全部新增 fork/停止捕获/RT 和绑定测试。没有声称随后又完整重跑 750 项。首轮全部输出、一次 source-guard 调试定位失配及最终日志各自保留。

`835f607f` 的唯一原 60 秒 `runtime-fork-vm` 本地运行已执行，结果 **FAIL / 业务 NOT_REACHED**：启动阶段原 Coordination 计费门触发 `SECURE_DEGRADED`。原 3506 项输入路径与实际 Git blob 全部精确匹配；37 个 UART 帧零丢失、零损坏、零残留。CPU1/2/3 停止后寄存器均实际取得、格式有效、无捕获错误；保护业务报告仍为零，不能拿初始化数据当业务执行。原始失败和新诊断完整保存，没有延长时限、提高限额或对同源码重新运行求绿。该次 window29 原 debit 为 1,945,410 ns，跨到 window30 的末段 actual 为 1,588,344 ns，原两端点保守上界为 **3,533,754 / 2,000,000 ns**；不能称 window29 的精确实测用量，也不能只取较小的最后 UART 段判断未超限。具体原账及最窄诊断见 `native-fork-supply-review`。

新生命周期当前取得的是限定实现、实际源码 HOST、编译及真实失败捕获接线证据；还没有由这次本地运行获得恢复分支的真实 VM/TLB/pin/PMU 完成证明。CEBB 旧 fork 超时的唯一原因仍未确定。后续交付 CI 是独立来源，不继承旧通过，也不覆盖本次失败。

### 并发改动的保留与最终集成来源

交付前发现远端在 CEBB 之后已有 `2ccf043e`，仅修改应用观察解码器及其测试：optional parent/address-space 身份的 slot 与 generation 必须同时已知或同时 UNKNOWN，半个身份明确拒绝。两个文件均按远端 Git blob 逐字节保留，未覆写该提交。

最终本地集成代码为 `8c49a0613b09cb9ed1642c7c567e1b5f0a16e03e`，完整 tree 为 `7ff42a185659a903fdd83d76b7b465fc82671865`；远端等价 merge 对象 `577f74707498bf22c452e6cce6fbc9c0e705fb4f` 同时保留 `2ccf043e` 与 `e356781c` 两个父提交。受影响观察入口的 2 个 Python 测试及其 5 个真实源码 Rust 场景通过。该定点运行按 8c49 记账；原 835 的 177 项、Guest 启动失败及所有旧 CI 均保留原身份。

## 6. 映射与剩余范围

本轮补 WP02/WP03 的退出、等待终态与信号恢复子范围；fork 清理关联 WP04/WP05 的引用与 VM 退休，对应 RF-T04、RF-T05、RF-T16 的限定子场景。WP01 / RF-T15 补来源、最小观测与失败记账。**11 个 WP、18 个 RF 候选组均不宣称整体完成；正式能力保持 9 candidate / 29 unbound。**仍缺 ppoll guest 信号帧恢复、信号在等待停车后到达的竞争、目标 frame-copy busy 注入、共享表等待期间并发关闭 epfd，以及 V8/JIT、多进程 content_shell、完整 Chromium 和实体平台资格。通过的有界 case 不替代这些出口。

## 7. 固定证据入口

证据目录的 [README](evidence/v0303-refactoring-r1-signal-followup-20261213/README.md) 说明各归档与来源边界；[当前机器记录](evidence/v0303-refactoring-r1-signal-followup-20261213/validation-report.json) 汇总实施、宿主和原始失败；[最终本地原生独立复核](evidence/v0303-refactoring-r1-signal-followup-20261213/reviews/native-fork-supply-review/review.md) 包含真实 ELF、CRC UART、跨窗收费和停止后读取顺序。

四份证据 tar.xz 均附逐成员 SHA256 manifest 与读回核验。原 LLVM IR 以单独 xz 保存，835 与 8c49 的源码对象分别以 Git bundle 保存；缺失的两个格式化前模块原文、旧 artifact 中缺失的磁盘字节和早期被复用日志均明确标注，没有重造为原始材料。实时发布与 CI 结果以 [PR #350](https://github.com/cyllor/CyxiaOS/pull/350) 为准；本固定记录不包含将来提交的自指 SHA。
