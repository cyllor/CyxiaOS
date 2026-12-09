# POSIX 作业控制：信号返回、终端编辑与真实 Bash 验收

本轮继续 [第一轮作业控制补齐](posix-job-control.md)，修复实际发现的信号
非局部跳转生命周期问题和五处终端编辑差异，并为上游 Bash 增加独立的交互
作业控制验收。原生 ABI、资源所有权、生产调度准入和 AArch64 OpenSSL 的
`no-asm` 配方保持原有契约。

第一轮的 `posix-job-control-validation.json` 保留为其原源码的历史记录。
本轮使用重新构建的 Bash、OpenSSH、探针和内核，不把历史 PASS 改写成当前结果。
全部构建、运行、主机回归、源码和捕获哈希汇总在
[posix-job-control-phase2-validation.json](posix-job-control-phase2-validation.json)。

## 验证状态

2026-12-09，当前源码的主机回归和两种架构原生验收全部完成：

| 层次 | 结果 | 证据 |
| --- | --- | --- |
| 完整 Rust POSIX 回归 | 488 通过，0 失败、0 忽略 | `artifacts/job-control/phase2-host-final-01/posix.log` |
| Rust shell 回归 | 17 通过，0 失败、0 忽略 | 同目录 `shell.log` |
| Python 验收器与工作流回归 | 43 通过，0 跳过 | 同目录 `python.log` |
| Linux 信号非局部跳转参考探针 | 8/8，两次通过 | `phase2-signal-probe-host-01/receipt.json` |
| Linux 终端编辑参考探针 | 5/5，两次通过 | `phase2-termios-probe-host-01/receipt.json` |
| Linux 上真实静态 Bash 作业控制 | 8/8；缺少 TOSTOP 的负例正确失败 | `phase2-host-final-01/workflow/` |
| Bash 与 OpenSSH 交叉构建 | 两种架构均通过 | `phase2-{bash,openssh}-{x86_64,aarch64}-01/build-report.json` |
| x86_64 原生信号 / termios / 作业控制 / PTY 探针 | 8/8、5/5、12/12、5/5，全部通过 | `phase2-{signal,termios,job,pty}-x86_64-01/summary.json` |
| AArch64 原生信号 / termios / 作业控制 / PTY 探针 | 8/8、5/5、12/12、5/5，全部通过 | `phase2-{signal,termios,job,pty}-aarch64-01/summary.json` |
| x86_64 SSH / 交互 PTY / Bash 作业控制 | 7/7、7/7、8/8，全部通过 | `phase2-service-x86_64-01/summary.json` 及两个子报告 |
| AArch64 SSH / 交互 PTY / Bash 作业控制 | 7/7、7/7、8/8，全部通过 | `phase2-service-aarch64-01/summary.json` 及两个子报告 |

上表缩写路径均相对于 `artifacts/job-control/`。主机最终回归的收据记录完整
命令、退出码、日志 SHA-256，以及测试前后保持一致的 1740 个主机源码、测试与
工具输入；其结果不代替客体执行。上述验收集合均为零失败、零跳过/未运行。

本轮四个原生内核（每架构分别构建探针与服务镜像）绑定同一份 1757 文件源码清单，SHA-256 为
`d7bf0acb80d2771dd67afbaefa3066aaf8a205dba4b7ae9d3d8e0b5e4a32ec61`。
八次独立探针运行均以实际启动的主 PID 退出 0 结束；随后全部进程的 heap、image、
thread 资源清零，PTY 恢复 4/4 空闲槽，OFD 对象和引用清零，shared-memory
恢复 4096/4096 可用页。无效 signal frame 的子进程按预期以 SIGSEGV 结束，
该负例不影响主探针正常完成与资源回收。

两次服务运行均核对普通账户真实 Bash、3073 字节二进制 SFTP、非默认终端模式
协商和全部交互作业阶段。读、写子作业和 shell 自然退出 0；前台中断子作业的
原生记录为 `Exited code=130 exit_signal=2`。daemon 则由 supervisor 显式停止，
未将该清理写成自然退出。最终 PTY、OFD、SCM、共享内存和 TCP 的活动、待完成及
排空状态全部归零，完整 UART 已 drain，一次性客体测试盘已移除。

Bash runtime profile 只刷新了当前实现的源码哈希绑定，没有把需求声明变成
运行证据；Bash/OpenSSH 均按该绑定重新交叉构建。各构建报告仍保持自己的
`CROSS_BUILD` / `NOT_RUN` 类别，后续实际执行由上述独立原生报告证明。

## 信号帧生命周期

原实现为每个线程保存四个私有 active-frame 槽，并要求 `rt_sigreturn` 严格
按槽位后进先出。libc 的 `siglongjmp` 可以恢复保存的 mask 和用户寄存器，直接
离开 signal handler，期间不会调用 `rt_sigreturn`。因此私有槽无法观察到退出：
连续四次跳转后，第五次 handler 递送会错误耗尽槽位；内层 handler 跳回外层
handler 后，外层正常返回也会因残留的内层记录被拒绝。

当前实现让信号帧保存在原有、受验证的用户映射中。递送时先验证并写入完整帧，
再消费 pending 信号并更新 action mask 和一次性 disposition。用户栈和已有
进程内存预算限制递归深度，内核不再为每个活跃 handler 保留无法观察其寿命的槽。

返回时仍逐项验证用户帧格式、架构寄存器状态、用户权限、返回 PC/SP 和 alternate
stack 映射。AArch64 的返回帧地址必须满足 16 字节对齐；x86_64 保留既有选择子、
flags、FPSTATE 和地址检查。只有全部验证通过后，才提交 mask、alternate stack
和用户上下文。无效帧按 SIGSEGV 结束进程，不能变成可继续执行的 syscall 错误。

两个已接入的 Linux ucontext 都不携带 TLS base；返回时保留线程当前受保护的
TLS 值。fork 继承调用线程的 mask 和复制到子地址空间中的用户帧，不继承 pending
信号。exec 通过替换用户映射、重置 alternate stack 和初始化新上下文结束旧帧。

实现入口：`crates/posix/src/signal.rs`、
`kernel/src/desktop/user/signals.rs`、`kernel/src/desktop/process_arch.rs`。
接口依据为 Linux v6.18 的实际
[AArch64 signal 实现](https://raw.githubusercontent.com/torvalds/linux/v6.18/arch/arm64/kernel/signal.c)
和 [x86_64 signal 实现](https://raw.githubusercontent.com/torvalds/linux/v6.18/arch/x86/kernel/signal_64.c)。
本轮没有扩展 SVE/SME、XSAVE、CET 或其他未接入的扩展上下文格式。

### 独立信号探针

`user/ported/signal_unwind_probe.c` 使用实际目标 musl 的 signal、sigsetjmp、
siglongjmp、sigaltstack、fork 和 wait 接口。八个固定阶段为：

| 阶段 | 实际检查 |
| --- | --- |
| NORMAL_LONGJMP | 普通栈连续 12 次离开 handler；次数、mask 和 TLS 正确 |
| ALTSTACK_LONGJMP | 备用栈连续 12 次跳出，实际 handler 位于备用栈，退出后可禁用它 |
| NESTED_LONGJMP | 内层 handler 跳回外层，外层随后正常 sigreturn |
| NESTED_RETURNS | SA_NODEFER 下 8 层嵌套并逐层正常返回 |
| MASK_RESTORE | 恢复保存的 SIGUSR2 屏蔽状态，撤销 handler 临时屏蔽 |
| FORK_HANDLER | handler 中 fork，父子均能正常返回，子进程退出 0 |
| BAD_CONTEXT_REJECT | 子进程将保存的 PC 设为 0，父进程必须观察到 SIGSEGV |
| NORMAL_RETURN | 上述场景之后，普通 handler 仍正确递送、返回 |

两个 Rust 回归用例在旧实现上实际失败为 Overflow/Fault，修复后通过。真实
客体探针另外覆盖架构上下文恢复，避免只用纯信号策略单元测试推出执行层正确性。

## 五处 termios 字节语义修正

下列差异均有 Linux PTY 参考观测、修复前失败用例和修复后断言。

| 条件 | 当前行为 |
| --- | --- |
| VREPRINT 且 ECHO 关闭 | 作为普通输入保留，不吞掉字节 |
| VLNEXT 且 ECHOCTL 关闭 | 不输出引用提示符；仍引用下一字节 |
| 被 VLNEXT 引用的换行且 ECHOCTL 打开 | 回显 `^J`，不提前提交 canonical 行 |
| VWERASE 遇到标点边界 | 按字母/数字/下划线词边界擦除，例如 `foo/bar` 保留 `foo/` |
| ECHOKE 打开但 ECHOK 或 ECHOE 关闭 | 不误走整行可视擦除路径 |

`termios-edit-probe` 每阶段创建全新非控制 PTY，在 canonical 输入端检查单次
完整记录，并逐字节核对主端回显。slave 写出的 trailer 形成输出顺序屏障，
不使用“等待一段时间没输出”代替字节完整性判断。每个 I/O 等待都有超时上限。

既有自定义 VKILL=换行测试的期望值按 Linux 参考修正为 `^J\r\n`；所需四字节
容量边界保持原断言。原失败日志与更正原因均保存在
`phase2-termios-01/receipt.json`。

## 真实 Bash 交互工作流

新工作流由 `tools/openssh_jobs.py` 执行，通过 SSH 使用 catalog 中真实的上游
Bash 5.3.20。保留原有 SSH 7 项和 PTY 7 项，另外新增固定 8 项：

1. 核对真实交互 Bash、UID/EUID/GID 1000、home/cwd 及 job-control 标志。
2. 对前台 Bash 子作业发送 Ctrl-Z，用 `jobs -l` 核对同一个实际 PID 已停止。
3. `bg` 后，原读取作业必须再次停于 `Stopped (tty input)`。
4. `fg` 恢复原作业，输入后正常完成，父 shell 观察到状态 0。
5. TOSTOP 启用时后台写入停于 `Stopped (tty output)`；`fg` 前不得输出完成
   标记，恢复后才允许输出并退出 0。
6. 同一提示符连续接受 8 次 Ctrl-C；每次先等待新提示符，再核对状态 130。
7. 前台子作业接受 Ctrl-C，Bash 返回提示符，原生记录必须为
   `Exited code=130 exit_signal=2`。
8. 作业列表为空，同一个 Bash 自然退出 0，宿主 SSH 客户端退出 0。

TOSTOP 在启动 SSH 之前写入实际宿主 PTY，并经 SSH 的终端模式协商传入客体。
关闭 TOSTOP 的负例必须失败。命令仅使用现有 Bash 和其内建功能，无新增 guest
辅助程序，且每条输入都在现有 512 字节 canonical 行上限内。

每个子进程结束后、创建下一个子进程前，验证器立即从原生 supervisor 核对
PID、父 PID、退出状态、实际 syscall 活动和 heap/image/thread 全部归零，避免
Runner 槽复用覆盖旧记录。最终 UART 再核对各 PID 的唯一退出记录。

当前 Bash 关闭 readline；提示符 Ctrl-C 可能在 handler 返回后才执行顶层跳转。
因此该场景保留 `general_siglongjmp_verified=false`，一般信号非局部跳转结论
只来自前述独立信号探针。

## 构建与运行入口

generic catalog 包含六个 ELF：基础 `probe`、`cyxia-sh`、原有 `pty-probe`、
`job-control-probe`、新增 `signal-unwind-probe` 和 `termios-edit-probe`。
service catalog 保留固定八个 ELF 和四个 fixture 文件；不混入 generic 探针。
每轮使用全新输出目录，失败目录保留。下列是已执行的路径，复现时应更换输出编号。

```sh
python tools/verify_job_control.py build --architecture x86_64 \
  --catalog artifacts/job-control/phase2-catalog-x86_64-01 \
  --output artifacts/job-control/phase2-build-x86_64-01
python tools/verify_job_control.py run --architecture x86_64 \
  --build artifacts/job-control/phase2-build-x86_64-01 \
  --probe signal-unwind-probe \
  --output artifacts/job-control/phase2-signal-x86_64-01
```

将 `--probe` 分别改为 `termios-edit-probe`、`job-control-probe`、`pty-probe`
并使用独立输出目录，可执行其他三组；AArch64 使用对应架构的 catalog 和内核。

两种架构的服务内核构建入口分别为：

```sh
python tools/os_x86.py build --ported --feature large-memory \
  --feature openssh-server --feature v0302-candidate \
  --sysroot artifacts/job-control/phase2-service-catalog-x86_64-01 \
  --output artifacts/job-control/phase2-service-build-x86_64-01
python tools/verify_openssh_aarch64.py build \
  --catalog artifacts/job-control/phase2-service-catalog-aarch64-01 \
  --output artifacts/job-control/phase2-service-build-aarch64-01 \
  --cache-base artifacts/job-control/phase2-service-arm-cache
```

服务运行使用对应架构及其服务内核；以下为 x86_64，AArch64 将相关参数和路径
替换为 `aarch64`：

```sh
python tools/verify_openssh_service.py \
  --architecture x86_64 \
  --build artifacts/job-control/phase2-service-build-x86_64-01 \
  --output artifacts/job-control/phase2-service-x86_64-01 \
  --client-key /path/to/dedicated-test-key \
  --with-pty --with-job-control
```

服务测试仅使用一次性 QEMU fixture 和宿主 loopback 转发，主机私钥在客体
内部生成。验证器明确区分 daemon 的 supervisor 停止与 Bash 的自然退出。

## 验收范围

所有原生结果均限定在既有隔离配置：x86_64 为 v0302-candidate、4 vCPU、
1024 MiB；AArch64 为 legacy CPU0、1 vCPU、512 MiB；控制面 OFF。
主机参考、交叉编译、原生探针和 SSH 服务是不同证据类别。

第一轮列出的 PTY 固定容量、Unicode 显示宽度、物理 UART 和未接入硬件流控
边界仍有效。AArch64 OpenSSL 的汇编可选指令探测没有在本轮重新启用。
本轮结果不宣称完整 POSIX 认证、所有 shell 工作流、统一生产 G0/G1 或真实设备部署。
