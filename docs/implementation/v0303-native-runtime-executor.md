# V0.30.3 原生 RuntimeOwner 执行端：静态试验候选

日期：2026-12-10。设计依据：`browser-lac-candidate-integration-r2`。

状态：**IMPLEMENTED_CANDIDATE / NATIVE_BUILD_PASS / FORK_GUEST_PASS / THREAD_EXEC_GUEST_PASS**。第三轮提交 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb`、tree `1a8177981db246d79bfffde505d6690ead79464a` 的两条 RuntimeOwner 原生 Guest 用例均已通过；原始报告也已下载并独立复核。前两轮超预算失败及其证据边界保留在下文。
本记录描述 `v0303-native-owner-trial` 特性下的具体执行路径，不代表完整 Chromium、动态 RuntimeBundle 或浏览器准入门禁通过。

## 真实作用点

执行器在 `kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs`，复用现有 `Group`、D01 调度器、D02 创建收据、受保护 Linux 注册以及 AArch64 EL0 上下文。没有调用桌面 Linux 的 fork/exec，也没有建立另一个调度器。

运行时签名清单同时绑定配置摘要、实际静态 ELF 摘要、清单摘要、runtime generation、sandbox template generation、初始角色、子角色关系和资源上限。清单在启动时独立验签。对象创建和调用身份来自内核中的 actor、root/ASID 和当前停止上下文，不来自用户传入的 PID、角色或 FD 数字。

`native_owner.rs` 通过已有 Linux ioctl 29 接入 RuntimeOwner；1023 仅为受保护端点的定位值。该协议没有新增公共 syscall。native RuntimeOwner C++ provider 的编译与接口测试是另一层证据：该 provider 的 `thread_local` 会产生 PT_TLS，而本静态清单目前拒绝 PT_TLS。因此，不能将 provider 交叉编译成功表述为 provider 已经在原生内核链接并执行。这里的机器级试验使用不依赖 libc/动态 TLS 的独立 AArch64 静态 PIE。

## 子进程构造、停止和释放

静态试验只有两个实际上下文：初始进程和一个 D02 child 槽。child 槽可承接一个独立进程，或者一个与父进程共享地址空间的线程。槽位一旦产生终结收据，本轮启动不复用其 PID、ASID 或子上下文。

受保护启动路径按以下顺序完成工作：

1. 验证当前注册、权限代次、角色直接派生关系和签名额度；冻结 argv 与继承描述符清单。
2. 按实际 OFD 身份建立私有子 FD 表；未列入清单的 FD 没有进入子表。zygote fork 保留 FD 号和 CLOEXEC 位，父端写控制 FD 被排除。
3. 准备独立私有内存或共享根的线程上下文；初始化 TLS、信号、robust-list、clear_child_tid 等实际状态。
4. 安装内核私有 `StaticSandbox` 记录，绑定 subject、root/ASID、role、template generation、manifest digest 以及内存/派生能力上限。
5. 向现有 D02 提交原请求，取得 Started 票据；D01 创建实际线程记录后立即设为 BLOCKED。
6. 通过实际调度器状态完成 D02 收据；对于 fork，先把含新进程/session 身份的回复写入子进程实际内存。
7. 在当前权限代次仍有效时释放 D01 runnable 状态。失败后继续保留原请求、Started 票据、收据和已发生的效果。

`Queued`、`Unknown`、`Created` 和 `Rejected` 分开处理。恢复构造不会重新申请 request ID 或再次执行 scheduler admit。退出/撤权时，已开始构造先凭实际调度器效果协调收据，不能作为未开始队列直接取消。已终结线程也不会因 `released=false` 被误认为尚未释放的构造。

这个沙箱是受签名约束的有限 native policy：每次进入和每个 syscall 都检查受保护绑定，Linux 调用只进入明确允许的实现；它没有完整解释或安装动态 Chromium SandboxTemplate。动态模板的安装失败、撤销和角色负面矩阵仍需要后续证据。

## fork 与 exec 的具体范围

### 静态 fork

独立子进程使用单独固定 backing 和 root/ASID。两份签名映像使用相同用户虚拟地址；不可写 ELF 页来自同一份独立验证过的映像。fork 通过受检 copy window 复制父进程实际可写 ELF 页和用户栈到子进程私有物理页，不创建可写物理别名。完整整数、SIMD/FP、SP、PC 和 TLS 上下文复制后，子返回值设为零。

这是一条真实的静态私有复制路径，**不是 fork/COW 实现**。存在动态 VM reservation 时，fork 在产生子进程效果前拒绝；不会用空映射或共享可写页伪装复制成功。

首轮 QEMU fork 准备 turn 耗时 2,656,655 ns，超过既有 2,000,000 ns 预算并被保守关闭。修复增加 `LaunchPreparation` 保管原请求、摘要、FD 引用和复制游标，每个 turn 最多处理两个实际可写页；窗口成功关闭后才推进游标。最后一批复制仍让出执行，下一 turn 才安装沙箱并向 D02 准入。中途撤权、重试或退休不重新建立 FD 表，也不会释放尚未完成的子上下文。第二轮和第三轮实际 fork Guest 均通过；修复没有放宽预算或通过判据。

### 静态 launch/exec

RuntimeOwner launch-exec 从已验证的同一静态 ELF 重新建立子进程数据与栈。标准 Linux execve 221 仅接受 `/proc/self/exe` 和有限 argv、空环境；不同程序、动态 loader、活动 JIT 写入/引用、动态 VM reservation 或仍运行的共享根线程均在效果开始前被拒绝。

允许的 self-exec 会重新写入签名 ELF 的私有 RW 数据、清零 BSS/栈，形成 argc/argv/auxv，替换完整 EL0 上下文并清零 TLS。实际 FD 表先保留到私有候选表，再在映像提交时执行 CLOEXEC。它重置信号处理函数、altstack、robust-list 和 clear_child_tid，按现有 POSIX 语义保留 SIG_IGN、信号 mask 和 pending obligations，并更新受保护 runtime session。旧 session 不能继续复用 owner 请求序列。

exec 第一次实际修改映像之后发生失败时，旧映像不能继续运行；已保留的 OFD 表仍在内核 State 中，直到提交或退休。这里不声称支持文件系统路径查找、多对象 RuntimeBundle、动态重定位或 libc 初始 TLS。

第二轮 thread 用例的退休报告记录 clone=1、exec=1，但最终因一个 turn 耗时 4,070,605 ns 超过 2,000,000 ns 预算，以 exit=125 保守关闭。该轮的旧 72 字节诊断没有最后 syscall 或 EL0 断言阶段信息；exec 计数只证明提交已经发生，不能据此断定超预算恰好出现在 exec 重置调用内，也不能排除其后的 turn。没有把这次失败记作精确定位完成。

第三轮所验证的续执行路径通过 `ExecPreparation` 保管原 actor/root/session、当前参数地址、有限参数快照和复制游标，原停止 Context 继续由 Group 保管。接受 turn 只准备 FD 候选并阻塞；`runtime_wake` 和 `runtime_resume_wait` 主动调度并推进原准备状态，后续 D01 turn 依次执行 Snapshot、Memory、Arguments、Commit。Snapshot 每轮最多读取 64 字节字符串数据并处理两个 argv 指针/参数登记，全部参数快照完成后才开始重置映像；Memory 每轮最多两个实际可写页，窗口成功关闭后才推进游标，最后一批仍让出执行；参数栈安装与最后 FD/TLS/信号/session/Context 提交分别占用后续 turn。每次续执行复核原 actor/root/session 和当前权限，阶段完成前禁止旧 Context 重新进入 EL0。只有未改写映像的 Snapshot 确定性输入错误可 Abort 并恢复原调用，Memory 开始后的未知结果继续保管。第三轮 thread Guest 已通过，预算与成功计数判据保持原值。

已有 72 字节 D01 诊断的前两槽增加 native 命名空间：stage `0x100` 表示 native syscall 分派，`0x110`/`0x111`/`0x112`/`0x113`/`0x114` 分别表示 exec 快照、映像、参数、提交、放弃；第二槽在这些 stage 下表示实际 Linux syscall 号。其余预算/结算槽及原 128 字节 runtime 成功报告不变。这些阶段值只辅助观察，不产生授权或通过结论。

## 线程、同步与 FD/IPC

| 能力 | 当前实际执行路径 | 明确边界 |
| --- | --- | --- |
| clone 220 | 同一 root 的 D01 子线程，完整 Context，父/子 TID 存储和 CHILD_CLEARTID | 一个附加线程；要求 CLONE_VM/FS/FILES/SIGHAND/THREAD；不支持任意 clone 组合或槽复用 |
| TLS | 实际 TPIDR_EL0 保存/恢复，CLONE_SETTLS 使用已检查地址，exec 归零 | 无 PT_TLS loader、DTV 或动态 TLS 模块 |
| futex 98 | WAIT/WAKE 和 BITSET；实际用户字比较；私有键绑定 root/VA，物理键绑定 frame generation；D01 阻塞/唤醒 | 无 PI/requeue/restart-block/realtime clock |
| 退出 | 有界 robust-list、OWNER_DIED、实际 clear_child_tid 写零并唤醒；已退出 TID 永不再次进入 | 非 PI robust list；非法节点有界停止 |
| FD | 复用 Process/OpenDescriptions，共享 OFD 标志和 generation；独立 FD 表、实际 dup/CLOEXEC/close | 静态 trial 仅 pipe 对象；无文件、socket 或 SCM_RIGHTS |
| IPC | 实际 Pipes FIFO、字节读写、端点寿命；继承保留原 backend owner；最后引用关闭实际端点 | 无完整 poll/epoll；阻塞 pipe 遇到其他线程关闭/复用 FD 时返回 EBADF，尚非完整 Linux OFD wait lease |
| wait4 | 实际 D02 child 终结状态、WNOHANG、阻塞等待 | 一个独立子进程；无 rusage/waitid |
| 信号 | 现有 Actions/Signals、AArch64 用户帧、sigreturn、受限 kill/tgkill、mask、pending、altstack | 需要 SA_RESTORER，拒绝 SA_RESTART；无 vDSO、完整进程组/session、自动 SIGCHLD/SIGPIPE 生成闭环 |

同根线程进入实际 root 时更新原 VM execution set；每次进入检查 `jit_allows_entry(actual_actor)`。JIT 写入期只有持票 writer 能进入，动态 VM 工作未完成时同根子线程也不能进入。

内部 ControlRPC 错误码显式转换为 Linux errno；不会把内部 Fault=-12 直接返回用户。地址故障映射 EFAULT，容量映射 ENOMEM，格式映射 EINVAL。

exec 在第一次实际修改前设置进程保管门；不确定结果持续禁止 EL0 和信号恢复，直到成功替换或外部退休。pipe 读取消耗字节、pipe2 安装 FD 后遇到 copy-out 失败也设置 actor 保管门，不能仅返回 Blocked 后由信号重新运行旧上下文。clone 的保管使用原 Started/构造状态恢复，未确认效果不换键、不重新构造。退休回收保留的 exec/child OFD 表。

## 验证文件与证据级别

`crates/posix/tests/native_process.rs` 测试实际白名单移除 FD、共享 OFD 标志和 FIFO 字节、陈旧 generation/重复目标不增加引用、CLOEXEC、最后 reader 关闭导致 EPIPE，以及全引用退休。Actions `48458999191` 的提交 `44119c10` 已执行包含该文件的 POSIX 测试：551 项通过。实际原生内核与 Guest 行为单独验证，不能用 POSIX 测试代替。

两份面向真实原生 EL0 的 fixture：

- `tools/fixtures/v0303-native-runtime-fork.S`：Zygote 派生 Renderer，pipe 传递字节；父写端与未列入清单 FD 被剔除；共享 OFD 标志、独立可写页、新 child session、wait4 和退出。
- `tools/fixtures/v0303-native-runtime-thread.S`：实际 CLONE、不同 TID/相同 PID、TLS、共享映射、至少一次真正排队的 futex waiter、clear_child_tid、join 后 self-exec、CLOEXEC/OFD 寿命、TLS/数据/信号/altstack 复位和新 session。

两份 fixture 已由本地 Clang/LLD 编译链接为 AArch64 静态 PIE，独立 ELF 与机器码合同检查通过。RX text 和 RW/NX data 位于两个 PT_LOAD，满足 64 KiB 映像边界。这只证明 fixture 编译和合同吻合，**不证明内核 Rust 可编译或 native 行为已运行**。

其后的 Actions 对实际原生 unsigned/signed 内核构建和 Guest 执行分别形成证据。三个版本的结果保留如下，较早用例通过不覆盖后续失败：

| 轮次与源码 | Native Actions | runtime-fork | runtime-thread |
| --- | --- | --- | --- |
| 第一轮 `44119c10` | [48458999191](https://github.com/cyllor/CyxiaOS/actions/runs/48458999191) | FAIL；准备 turn 为 2,656,655 ns，exit=125，子 EL0 进入=0 | PASS；clone/exec 与实际 futex、退出清理完成 |
| 第二轮 `c6fb2ffc` | [48460992808](https://github.com/cyllor/CyxiaOS/actions/runs/48460992808) | PASS；分页构造后子 EL0 进入=7，pipe 读写=1/1 | FAIL；捕获 4,070,605 ns turn，exit=125；无法精确归因到某个 syscall |
| 第三轮 `7aec86a5` | [48464188053](https://github.com/cyllor/CyxiaOS/actions/runs/48464188053) | PASS；artifact `16363381346` | PASS；artifact `16363620642` |

第三轮运行于 QEMU Cortex-A53、4 vCPU、控制面关闭配置；两份报告均绑定本记录开头的完整 source commit 和 tree，输入未变化，unsigned/signed 构建和实际 Guest 执行通过。下载后的 artifact ZIP 摘要已核对，原始二进制报告经独立 `verify-report` 复核均返回 0。对应 job 为 runtime-fork `148871861871`、runtime-thread `148871861902`。同一提交的 [Chromium port foundation 48464188026](https://github.com/cyllor/CyxiaOS/actions/runs/48464188026) 三个 job 均为 SUCCESS；这不增加 native 浏览器执行的证据等级。

第三轮原始报告中的实际结果为：

| 观测 | runtime-fork | runtime-thread |
| --- | --- | --- |
| launch / clone / exec | 1 / 0 / 0 | 0 / 1 / 1 |
| 子上下文实际 EL0 进入次数 | 7 | 5 |
| pipe 实际读 / 写字节 | 1 / 1 | 0 / 0 |
| futex 实际排队 / 唤醒 | 0 / 0 | 1 / 1 |
| clear_child_tid 实际写零 | 0 | 1 |
| 子上下文退休次数 | 1 | 1 |
| Linux process / runtime 退休状态 | 4 / 4 | 4 / 4 |
| 退出码 | 0 | 0 |
| OFD refs / pending waits / VM 物理页 / reservations | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |

成功报告的 `production_acceptance=false`、`browser_execution=NOT_RUN`、`native_ready=false`、`formal_gate_status_changed=false` 保持不变。两条 fixture 的通过只覆盖其机器级断言、实际作用点和资源退休判据。末次预算诊断只保留最后一个 exit turn，不能据此推算 fork/exec 全过程耗时、所有 turn 的最大值或延迟分位数；本轮没有完成全程性能验收。

`V0303_NATIVE_RUNTIME_REPORT[16]` 是实际作用点计数，不是权限或成功替代物：

| 索引 | 含义 | fork 预期 | thread/exec 预期 |
| --- | --- | --- | --- |
| 0、1 | magic 0x43595852554e5431、version 1 | 固定 | 固定 |
| 2 | runtime 资源退休状态 | 4 | 4 |
| 3 | 构造准备次数 | 1 | 0 |
| 4 | clone 准备次数 | 0 | 1 |
| 5 | exec 提交次数 | 0 | 1 |
| 6 | 子上下文实际 EL0 返回次数 | 至少 1 | 至少 1 |
| 7、8 | futex 排队、实际唤醒数 | 0、0 | 各至少 1 |
| 9、10 | pipe 实际读写字节 | 1、1 | 0、0 |
| 11 | 子上下文退休次数 | 1 | 1 |
| 12、13 | 退休后 OFD refs、pending waits | 0、0 | 0、0 |
| 14 | clear_child_tid 实际写零次数 | 0 | 1 |
| 15 | 身份拒绝数 | 0 | 0 |

CI runner 还必须同时观察原 Linux process 报告 state 4、退出码零、物理页/VM reservations 归零，不能只检查 runtime 报告。最终 scheduler 清理和 fixed root 退休仍走原有原生退出链。

## 尚未验证与未完成事项

core/POSIX cargo 行为测试、原生 Rust unsigned/signed 内核构建以及上述两条 QEMU RuntimeOwner 用例已有实际通过证据；硬件上的多核/TLB 行为、完整负面矩阵、全部阶段的预算轨迹及全程性能测量仍未由这两条用例证明。新状态按真实 size_of 入账，控制池限额保持原值；signed-catalog 的 SMP 执行栈为 64 KiB，该配置的启动栈保留 256 KiB，默认受限配置两者均保持 16 KiB。本轮构建及有限执行通过不构成所有栈帧峰值、长期资源峰值或时延上界的证明。

动态 RuntimeBundle、完整运行库闭包、fork/COW、任意文件 exec、PT_TLS/vDSO、完整 Linux 线程/信号/FD/IPC 语义和真实 content_shell 启动仍未完成。host fixture、C++ 交叉编译或 installed 标志不能替代这些门禁。
