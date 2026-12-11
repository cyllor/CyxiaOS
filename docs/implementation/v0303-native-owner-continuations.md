# Native owner：主动停止、静态 TLS 与运行续体

日期：2026-12-10。工作分支：`work/v0303-native-owner-executors-20261210`。

输入基线：`f6a2f097f7c2cc340db40310a0432a12c4a41562`。本轮实现依据仓库
`docs/design/v0.30.3` 的 `browser-lac-candidate-integration-r2` 候选设计，保留
F01/F02/F03/F12/F13/F15 的资格、预算、引用终结、真实运行证据和失败保管要求。
本文件记录实现增量，不修改冻结设计的正式验收状态。

本文件原验收代码 `b2970e0b792504e609bb9fe345ce7f5fd34ea796` 的五组原生 QEMU 用例已全部通过，
包括真实强 C++ provider 的目标执行。源码树为 `fbe23ce977e79ea46e8ad8bd389baa8d2ae8427b`。
这次结果闭合了本文件列出的有限执行链，用户提出的六项完整浏览器能力仍有下表中的缺口。

下表保留该代码基线的范围。后续 opt-in Group 并发、稀疏页扩容、动态 PIE 与
fork 候选，以及 `062611dd` / `c486ce3d` 的实际 Actions 失败和对应修复，见
[Group 并发与容量增量](v0303-group-concurrency-capacity.md)。旧基线的 PASS
不转移为后续候选的 Guest 或正常 Chromium 验收。

## 用户提出的六项缺口

| 缺口 | 本轮实现 | 仍未闭合的部分 |
| --- | --- | --- |
| 多核主动停止与发布确认 | 独立停止请求、SGI13、完整 Context 返回确认；JIT 连续保管停止、BBM、代码发布及退出回收责任 | Group/owner_context 仍串行保管；尚无两个 CPU 同时运行同一地址空间的目标证据 |
| 运行中 V8 代码退休 | 退出与 JIT 转换竞争时保持原生停止门直到最终 VM 回收确认 | V8 旧栈、返回地址、回调等不透明引用的完整终结仍未证明；已发布对象不能在活进程中直接释放 |
| 动态运行时闭包 | 新增受签名执行模型约束的静态 PT_TLS、R_AARCH64_RELATIVE、TLS 初始化及 exec 重建 | PT_INTERP/PT_DYNAMIC、共享库装载、符号解析、动态 TLS 和完整 libc/libc++ 运行闭包仍未实现 |
| fork/exec、FD/IPC | 真实 pipe 操作持有 OFD 引用和续体；同映像 exec 重建 TLS/重定位；线程退休后可再 clone | 动态 VM fork/COW、任意映像 exec、通用文件/socket/SCM_RIGHTS 尚未实现 |
| 浏览器规模与接线 | 真实 Guest 已验证两代线程退休与一次槽复用；强 C++ provider 在独立签名程序内完成目标执行 | 同时实际上下文仍为两个，动态 VM 数据页仍为八页；不能当作浏览器容量 |
| 正常 Chromium/V8 | 已验证 provider → 原生 endpoint → JIT/Runtime，实际发布并执行返回 42、7 的代码 | 正常 V8 JIT、动态 RuntimeBundle 和多进程 content_shell 仍为 NOT_RUN |

## 主动停止与 JIT 责任移交

`ExecutionSet` 分别保存原运行集合、停止请求 key、停止未完成集合，以及独立的
架构转换 key/ACK 集合。请求 CPU 只关闭新进入并发出通知；它不能将自己的返回、
一次 SGI 投递或一次超时写成其他 CPU 的停止完成。

原生 `stop_requests` 为已登记 owner 保管固定容量的 mailbox 和 per-CPU lane。
IRQ13 在 lane 仍运行时只触发抢占，不发布停止 ACK。`user.S` 保存完整通用寄存器、
FP/SIMD、TLS 状态并返回以后，目标 CPU 核对实际 root/ASID 与 CPU incarnation，
才清除自己的运行 lane 并发布回执。进入与停止门使用 SeqCst 配对；本轮未获得
正式弱内存模型检查结论。

JIT BeginWrite/EndWrite 遇到仍运行的上下文时保管完整原请求，不修改代码页权限。
全部停止确认到齐后进入 BBM。停止 ACK、TLB ACK 和指令发布 ACK 使用独立代际；
前一阶段的 ACK 不能替代后一阶段。缺少任何原目标的确认均保持进入关闭。

初始预检和 break、确认后的 cache/make、发布 key 准备、发布 ACK、最终 commit
分别占用调度轮次。每次返回 Pending 都保留原请求、页 pin 和关闭的进入门；最终
commit 重新验证当前权限与退休状态。这样不会在一轮内级联全部架构维护并紧接
回复复制；新源码的 JIT 和 provider Guest 均完成并正常退休。该结果没有放宽 2 ms
派发额度，但单次通过及最后一个 dispatch 的记录不构成全部 JIT 阶段的最坏时延证明。

退出可在停止、BBM、发布中的任一阶段接管原责任。已接受的 JIT 请求继续保留；
中间架构 fence 的结束不释放 native stop gate，最终 VM retirement fence 完成后
才释放。联合审查补入了“BBM 已开始后退出”的回归，防止中间完成形成进入空窗。

现有 Group 的永久 `&'static mut Group` 及独占 `owner_context` 还未改为可并发
借用/迁交结构。不能通过修改 CPU affinity 或伪造 ACK mask 宣称同地址空间并行。
详见 [原生停止协议](v0303-native-stop-protocol.md)。

## 受签名的静态 TLS 与相对重定位

新增执行模型 `STATIC_TLS_RELATIVE`，由已验证 runtime manifest 明确选择。
旧 `STATIC_SELF_CONTAINED` 不自动获得 TLS 或重定位资格；普通 PIE parser 的原有限制保留。

接纳范围是单个静态 AArch64 PIE：唯一且有界的 PT_TLS、真实 RW/NX LOAD 的初始化
字节和零填充，以及目标落在可写映像内的 `R_AARCH64_RELATIVE`。重复重定位、
符号重定位、只读/可执行目标、越界条目和尚不支持的 TLS 初始化指针重定位均拒绝。
TPIDR_EL0 指向私有栈底预留 TLS 区；argv 栈构造不能覆盖该区。

装载和同映像 exec 均按实际 ASLR 基址恢复相对重定位。exec 重建初始 TLS，不继承
旧 TLS 的已修改内容；CLONE_SETTLS 使用调用方实际提供并验证的独立 TLS 区。
该模型不接纳 PT_INTERP/PT_DYNAMIC，也没有引入可绕过签名闭包的搜索路径。

## 线程槽与 pipe 续体

附加线程槽只能在旧 Context/root 已断开、调度记录删除、D02 exited 已记录、
clear_child_tid/futex/FD/pipe/native request 等责任均结束后复用。每次分配新的
boot-local TID；预留最多 32 个生命周期，耗尽后返回 EAGAIN，不回绕。旧 D02
创建收据保留。独立进程不能借用此线程槽复用路径。

调度器锁忙时，已经构造的 private child，以及已有 pending、admission 或 receipt
的请求都返回 Retained，保留原 request/digest/actor、描述符与上下文。尚未取得
D02 票据的 private child 不伪造票据，也不能运行；后续收费调度轮次取得锁后才
继续实际准入。只有不存在这些保管责任时，锁忙才可作为无效果 EAGAIN 返回。
真实 D02 拒绝、授权撤销和永久预算错误仍按原规则终结并清理资源。

D02 已签发 Started 票据后，调度器 `prepare_admission` 的 Deferred 结果继续保留
该票据并等待实际可用额度；只有明确永久拒绝才记录 NoEffect。旧线程本窗口已
消费的 CPU 时间不因 remove/复用被清零。新窗口满足原预算后才建立不可运行的
子任务、完成同一 D02 请求，最后按原顺序写回并放行。

`PipeLease` 在真实 OpenDescriptions 中持有 in-flight OFD 引用。阻塞 syscall
记录的是 OFD generation，原 FD 数字被关闭或复用也不会将操作重定向到新对象。
写操作保留原始输入快照；读操作消费字节后若 copy-out 暂不可完成，续体仅重拷
已冻结的结果。OFD 释放和后端关闭各自保管，重试不重复读写或重复释放。

copy-out 的明确错误会进入释放阶段并保留原错误；只有暂时忙或仍在保管的结果
继续交付。确实可交付的终止信号可中止当前 actor 的 pipe 续体并完成退出；被屏蔽
的信号或普通 handler 不会丢弃已经消费的数据。回归同时覆盖实际 POSIX
PipeLease/Signals 后端，验证 EFAULT、FD 复用、终止与精确释放的组合。

新增两个 PAGE 大小的续体快照、mailbox、报告和原子 TID 状态均计入实际元数据
费用。64 KiB VM 元数据约束、八页动态数据限额和现有时间门限没有放宽。

## 真实 C++ provider 目标程序

`tools/native_owner_provider_fixture.py` 使用固定 SDK 的 Clang、真实 sysroot 和
固定 libc++ 头文件，编译原有 `ports/chromium/native/native_owner.cc` 与
`runtime_bridge.cc`。链接前后核对 SDK/源树，拒绝未解析符号；vtable 地址由真实
相对重定位恢复。测试程序的有限 memcpy/memset/memchr 是显式目标实现。

程序检查初始化 TLS、零填充 TLS、独立线程 TLS、clear_child_tid、同映像 exec
重建，随后调用真实 RuntimeOwner/JitOwner，发布返回 42 的代码，再改写并发布
返回 7 的代码。目标报告需同时证明运行时生命周期、JIT 权限转换、实际执行 CPU
及发布确认、完整进程物理回收。进程 exit(0) 本身不足以通过。

该程序无动态装载器、堆分配器或正常 V8。真实 provider 接线通过与正常浏览器
运行是不同的验收项。

## 验证记录

本轮验证结果随实际源码提交和运行产物另行登记；旧 run 的证据不覆盖新代码。
宿主状态机/硬件 seam 测试、实际 AArch64 编译和 QEMU Guest 运行分别记录。
原有三个目标 case 保留；新增 `runtime-continuation` 和 `provider` 独立 case。
每个 case 绑定源码 SHA/tree、工具链、签名输入、kernel ELF、QEMU 和原始报告。

### 修复后完整 Actions：b2970e0

[Native owner 运行 48482044448](https://github.com/cyllor/CyxiaOS/actions/runs/48482044448)
的 host 与五组 Guest 全部通过；
[foundation 运行 48482044455](https://github.com/cyllor/CyxiaOS/actions/runs/48482044455)
的 source-and-host、native-build、native-window 三项也全部通过。
完整机器可读结果见 [b2970e0-ci.json](evidence/native-owner-continuations-ci/b2970e0-ci.json)，
原始报告、QMP/UART、签名输入和构建收据见
[b2970e0-reports.zip](evidence/native-owner-continuations-ci/b2970e0-reports.zip)。

| 原生 case | 实际结果 | 关键原始计数与动作 |
| --- | --- | --- |
| jit | PASS | Begin/End 各 2；cache clean 2、PTE break 3、内容代际 2；实际代码返回 42 后改为 7；最终请求 9 |
| runtime-fork | PASS | 固定签名映像子进程启动 1、EL0 进入 7、退休 1；pipe 读写各 1 字节；父子可写页隔离及 FD 白名单检查完成 |
| runtime-thread | PASS | clone 1、self-exec 1、EL0 子进入 5；futex 等待/唤醒 1/1、clear-child-tid 1；exec 重建及 CLOEXEC/OFD 检查完成 |
| runtime-continuation | PASS | clone 2、子退休 2、clear-child-tid 2、槽复用 1；pipe 等待/恢复 1/1、完整操作 3；旧 FD 被复用后原读取仍使用原 OFD |
| provider | PASS | 强 C++ provider 实际虚调用、独立 TLS、self-exec；clone/exec 各 1；JIT Begin/End 各 2、最终请求 10，真实执行返回 42、7 的代码 |

五组最终都记录 exit=0、state=4、VM 活页与预留为零；有 Runtime 报告的四组最终
OFD 引用和等待项为零，continuation 的活动 pipe 操作也为零。两个 JIT case 的
实际 execution_seen_mask 与 publication_ack_mask 都是 `0x4`，只覆盖 CPU2；
`retire_complete=0`，物理回收由完整进程退休完成。这没有证明并行同地址空间执行
或活 V8 进程中的代码引用终结。源码最多 32 个 TID 生命周期，本次 Guest 只覆盖
两代线程和一次复用，不能表述为 32 代压力验证。

continuation 保留的最后准入观察是 request=2、stage=5、domain=0、raw=0、
custody=0x0b，后续完成由终结报告证明。该观察没有公开内部 Deferred 原因；不能
推断其必定为 Budget，也不能因为成功后仍留有旧观察就判为最终未结算。JIT/provider
保留的旧 `Again=-13` 观察同理，不覆盖最终严格判定。

独立复核逐项核对了 3,269 个源码输入、实际 kernel/QEMU 二进制摘要、签名目录、
编译后调用契约和原始受保护报告。Host 的 kernel-core 为 1,263 PASS、1 个既有
ignored，POSIX 为 554 PASS，实际 Scheduler 预算回归为 2 PASS，顶层 Python
方法与编排回归为 97 PASS；该 97 项包含嵌入 Rust harness，不与内部用例重复求和。
foundation 另有维护窗口 16 次、ASID/帧退休 15 次有限 QEMU 场景通过，其证据范围
仍是各自 fixture，不能替代原生 owner 的并行运行或正常浏览器验收。

前一提交的四组 Guest 失败及本地三次失败原样保留。通过结果只绑定修复后的提交，
没有改变固定程序的成功计数、CPU 预算或正式 gate。

### 首次完整 Actions：44970ef

[运行 48478824555](https://github.com/cyllor/CyxiaOS/actions/runs/48478824555)
绑定 `44970ef4159e777f669932355920d433a15cae1b`。Host 的 kernel-core 1263 PASS
（1 个既有 ignored）、POSIX 554 PASS、86 个顶层方法测试 PASS；foundation 三项
也通过。五组 Guest 为 runtime-thread PASS，其余四组 FAIL。完整摘要与失败原始
报告归档见 [44970ef-ci.json](evidence/native-owner-continuations-ci/44970ef-ci.json)。

JIT 的首次 EndWrite 请求 6 已完成，但随后该 dispatch 实际 CPU 2,159,376 ns
超过预留 2,000,000 ns，进程以保守关闭码 125 退休。最后 JIT 诊断的 native RPC
`-13` 是 Again，且该请求后来完成，不能把它当成最终失败或 Linux EACCES。

provider 以 75 退出，证明 clone 返回 -11；fork 在发布子进程的 phase 6 失败，
尚未开始 pipe 读写。两者均没有原始 D01/D02 拒绝原因。continuation 已证明一次
真实槽复用、一次 pipe 等待/恢复和三次完整 pipe 操作，随后第二次 clone 在
phase 7 失败；第二个 child 尚未运行。新增的 72 字节 admission 诊断仅用于保留
原阶段、错误域、原始错误值和 custody，不进入成功 oracle，也不改变首次未受理
的 EAGAIN 或任何预算门限。

本地整合期间的三次 Guest 诊断均未通过：首次 provider 在 EL0 断言 13 结束，
后一次 provider 与 continuation 在启动媒体恢复阶段、进入 Linux 前触发 CPU0
协调预算超限并进入 SECURE_DEGRADED。`COORD_OVERRUN` 的 a 是该段 CPU 执行
差值、b 是结束时刻、c 表示跨对齐窗口，不能把 b 当作恢复持续耗时。
原始报告和 UART 保存在 [本地诊断记录](evidence/native-owner-continuations-local/summary.json)。
这些运行使用前次 Actions 产物中的 QEMU，且对应整合中的源码，因此不能替代
新提交的完整 CI。未调整预算、启动时限或把失败记录改为通过；provider 的失败返回码
仅细分 clone 的 errno、零返回和 parent_tid 不一致，成功判据保持不变。

`native_ready=false`、`production_acceptance=false`、正常浏览器
`browser_execution=NOT_RUN` 和正式 gate 状态在本轮保持原值。
