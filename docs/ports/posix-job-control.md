# POSIX 作业控制与扩展 termios

本增量补齐现有 Linux personality 的孤儿进程组、后台控制终端访问规则和有界 PTY
line discipline。实现继续使用原有进程身份、信号队列、OFD、CPU0 生命周期发布边界和
原生资源账本，不增加第二个调度器，不改变原生 syscall ABI 或生产调度准入。

本文描述孤儿组、后台终端和扩展 termios 契约；第一轮构建和运行结果保留在
[posix-job-control-validation.json](posix-job-control-validation.json)。后续信号非局部
跳转、五处终端编辑修正和真实 Bash 作业控制验收见
[第二轮实现与验证](posix-job-control-phase2.md)。每轮证据只覆盖自己的源码身份。

## 第一轮验证结果（历史源码）

2026-12-09 完成下列验证。两个原生内核绑定同一份 1755 文件源码清单，SHA-256 为
`f9d7a79553bf379d23cc02351d1b22a491d9667f1eda98e400e0ab254767107d`。

| 层次 | 实际结果 | 记录 |
| --- | --- | --- |
| Rust POSIX host 回归 | 481 通过、0 失败、0 忽略 | `artifacts/job-control/host-final-02/` |
| Rust shell host 回归 | 17 通过、0 失败、0 忽略 | 同上，含实际探针命令注册回归 |
| Python 验收解析器 | 9 通过 | `artifacts/job-control/host-final-01/verifier-test.log` |
| Linux 参考探针 | 12/12，连续运行两次通过 | `artifacts/job-control/host-probe-final-01/` |
| x86_64 原生新作业控制 | 12/12，通过 | `artifacts/job-control/run-x86_64-02/` |
| x86_64 原生既有 PTY | 5/5，通过 | `artifacts/job-control/pty-x86_64-01/` |
| AArch64 原生新作业控制 | 12/12，通过 | `artifacts/job-control/run-aarch64-01/` |
| AArch64 原生既有 PTY | 5/5，通过 | `artifacts/job-control/pty-aarch64-01/` |

每次原生运行均确认真实启动的主探针 PID 以 `Exited code=0` 结束，随后无活动
进程，进程 heap/image/thread 资源清零。PTY 为 `live=0 endpoints=0 sessions=0
pending_signals=0 free=4 capacity=4`；OFD 全部对象/引用计数清零，shared-memory
对象、页、映射和引用清零，可用页恢复 4096/4096。

host 回归对 678 个 crate/config/test 输入执行前后哈希核对，且完整原生源码
清单前后一致。x86_64 最终构建为 `build-x86_64-02`，AArch64 为
`build-aarch64-01`。工具链、构建日志、探针 ELF、内核、UART 和运行收据身份在
JSON 汇总内逐项引用。第一轮没有重跑完整 SSH 服务套件，也没有继承旧服务 PASS；
第二轮另行重建并验证服务。

首轮 `run-x86_64-01` 保留为失败证据：新 ELF 已嵌入内核，但 shell 的命令
允许表漏了 `job-control-probe`，所以未进入探针。修正实际命令注册并增加回归后
重新构建；失败轮次不计入上述通过场景。

## 孤儿组与进程生命周期

`crates/posix/src/process_identity.rs` 的 `Membership` 从实际存活进程的受保护
身份和父 PID 构造。某进程组内不存在“父进程仍存活、位于同一 session、属于另一
进程组”的成员时，该组为孤儿组。已退出的 child receipt 可保留 wait 状态，但不再
作为存活父进程阻止孤儿判定。

`kernel/src/desktop/user/process_groups.rs` 在串行生命周期边界发布前后快照，
覆盖 fork、退出、setpgid、setsid 和各 CPU 执行结果回收。只有实际进程退出导致
某组从非孤儿变为孤儿，且组内仍有 stopped 成员时，才先向全组产生 SIGHUP，再向
全组产生 SIGCONT。发布后的快照阻止下一轮重复通知。setpgid/setsid 同样更新孤儿
状态，但不把单纯身份变更误报为 `_Exit` 要求的退出通知。

孤儿组的默认 SIGTSTP、SIGTTIN、SIGTTOU 在选择信号动作时忽略；已安装 handler
或被线程屏蔽的信号保留正常语义。SIGSTOP 仍可无条件停止。SIGCONT 即使被屏蔽或
忽略也立即恢复 stopped 作业；被屏蔽的 SIGCONT 仍保留待处理状态。生成 CONT
清除待处理的 stop 信号，生成 stop 信号反向清除待处理的 CONT。

新增 Linux `rt_sigpending` 只读接口使用 x86_64 的 127 号和 AArch64 的 136 号。
它检查 8 字节 Linux sigset 大小，通过受检 usercopy 返回调用线程私有队列与进程
共享队列中被该线程屏蔽的信号，不消费信号，也不读取其他线程的私有队列。

规范依据：[POSIX.1-2024 孤儿进程组定义 §3.247](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap03.html)、
[`_Exit` 的退出和孤儿组规则及 rationale](https://pubs.opengroup.org/onlinepubs/9799919799/functions/_Exit.html)、
[信号生成和动作规则](https://pubs.opengroup.org/onlinepubs/9799919799/functions/V2_chap02.html)。

## 后台终端访问

`tty_job_control.rs` 提供独立纯决策，内核在实际读写或终端状态变更之前调用。
检查范围是调用进程自己的控制终端 slave；master、其他 session 的终端和已由
TIOCNOTTY 脱离的进程不因此被自动停止。前台组也不因孤儿身份被拒绝。

| 调用与状态 | 结果 |
| --- | --- |
| 后台 read，非孤儿，SIGTTIN 未屏蔽/未忽略 | 向调用进程所在组产生 SIGTTIN |
| 后台 read，孤儿或 SIGTTIN 被屏蔽/忽略 | 返回 EIO，不产生该信号 |
| 后台 write，TOSTOP 未设置 | 允许 |
| 后台 write，SIGTTOU 被屏蔽或忽略 | 允许，包括孤儿组 |
| 后台 write，TOSTOP 设置，非孤儿且 SIGTTOU 可生效 | 向调用进程所在组产生 SIGTTOU |
| 后台 write，TOSTOP 设置，孤儿且 SIGTTOU 未屏蔽/未忽略 | 返回 EIO |
| 终端状态变更 | 按强制启用 TOSTOP 的 write 规则检查 |

状态变更包括 tcsetattr、tcdrain/tcsendbreak、tcflow、tcflush、tcsetpgrp 和
窗口尺寸设置；属性查询不受此门控制。延迟的 TIOCSPGRP 在实际发布前重新验证
原调用线程的 mask、当前 disposition、group、孤儿状态、控制终端和 OFD generation。

这些信号通过受保护的 terminal-group 事件发送，不复用用户显式 `kill` 的 UID
权限判断。捕获的 session/group 决定通知目标，随后前台组改变不会重定向旧事件。
信号导致默认停止时保留原 syscall 和 FD/OFD 绑定，继续执行后重新检查条件，
避免返回虚假的成功、复制输入或重复输出。零字节 read/write 和总长度为零的
readv/writev 不触发后台停止；非零 PTY readv 把所有 iovec 作为一次 line-discipline
读取，VMIN 对总请求容量生效。

非 session leader 的 TIOCNOTTY 只解除本进程关联，并由 fork/exec 正确继承；
其现有 FD 继续持有对应对象，其他进程的控制终端不受影响。session leader 脱离
继续使用原有 session 释放和前台组 HUP/CONT 路径。

规范依据：[POSIX.1-2024 §11.1.4 Terminal Access Control](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap11.html)。

## 非 canonical 读取与等待

VTIME 单位为 0.1 秒，使用内核单调时间。读取状态属于调用线程，以 FD 和 OFD
generation 绑定于同一次 syscall，不在共享 OFD 上存放多个读者会互相覆盖的计时器。

| VMIN | VTIME | 空输入和完成条件 |
| --- | --- | --- |
| 0 | 0 | 立即返回当前可读字节，空队列返回 0 |
| 大于 0 | 0 | 等到 `min(VMIN, 请求长度)` 个字节 |
| 0 | 大于 0 | 从调用开始计时；收到字节即返回，超时空读返回 0 |
| 大于 0 | 大于 0 | 首字节前无限等待；之后每次新输入重启字节间计时，达到阈值或超时后返回已有前缀 |

已排队输入也有明确的起始计时；终端设置变更、完成、中断、取消或描述符失效均
重置相应状态。进程实际 job stop 时重置所有线程的 PTY 读计时，保留 syscall 和
OFD 绑定，CONT 后重新开始计时。O_NONBLOCK 采用 Linux 兼容约定：已有字节立即
返回，否则 EAGAIN；hangup 后先交付残余字节，再报告 EOF。

TCSADRAIN/TCSAFLUSH 和 tcdrain 等待真实输出义务完成；O_NONBLOCK 不把该等待
变为 EAGAIN。捕获信号可中断等待，关闭并复用同号 FD 不会把重试指向另一终端。
本 PTY 把主端消费作为有界输出队列的排空边界，因此可以比 Linux PTY 更晚完成
drain。TCSADRAIN 保留输入，TCSAFLUSH 在排空后更新设置并丢弃输入。

## termios 行规程

| 范围 | 当前行为 |
| --- | --- |
| 软件流控 | IXON 的 VSTOP/VSTART、IXANY、IXOFF 高低水位；独立有界优先控制字符队列；TCXONC 的四个动作 |
| 暂停原因 | TCOOFF 手动停止与 IXON 停止分别记录；输入 START、IXANY、信号字符或关闭 IXON 不会解除手动停止 |
| 信号与刷新 | canonical/raw 下均识别 ISIG 的 VINTR/VQUIT/VSUSP；NOFLSH 控制输入输出刷新；信号字符可恢复 IXON 暂停且不受满输出队列阻断 |
| 输入顺序 | ISTRIP 后先识别流控/信号字符，再执行 CR/LF 映射；VLNEXT 引用可绕过特殊字符和映射 |
| canonical 扩展 | IEXTEN、VLNEXT、VWERASE、VREPRINT、VEOL、VEOL2；空行 EOF 只完成一次读，不吞掉随后一行 |
| 回显与编辑 | ECHOCTL、ECHOKE、ECHOPRT、tab 擦除；IUTF8 按编码字符边界删除 |
| 输入转换 | ISTRIP、IGNCR/ICRNL/INLCR；PARMRK 将正常 0xff 双写，包括 VEOL/VEOL2 定界字符，容量不足时不越界写入 |
| 输出转换 | OPOST、OLCUC、ONLCR、OCRNL、ONOCR、ONLRET、XTABS；扩展前整体检查空间，背压下不产生半个 CR/LF 或 tab 展开 |
| 模式切换 | canonical/raw 切换保留有序字节和已有错误记录；设置失败不修改旧属性 |

物理串口速度、字长、校验等设置仍作为 PTY 的虚拟属性保存与读回。PTY 没有物理
BREAK 线路，相关 break ioctl 的完成不表示存在 UART 电平或时序行为。

## 有界资源与剩余范围

沿用 4 个 PTY、每个方向 4096 字节环、512 字节 canonical line、64 条行记录和
每 PTY 32 个端点的原有容量。资源满时返回明确错误或等待；过长 canonical line
产生已有 TooBig 错误记录，并允许后续行恢复。Linux syscall 的现有有界单次拷贝
和最多 16 个 iovec 的限制继续生效。

- IUTF8 不等于完整 Unicode 显示宽度或 ANSI 终端仿真；目前一个编码字符近似一格。
- 未实现的 CRTSCTS、VDISCARD/VSWTC、除 XTABS 外的输出延迟模式继续明确拒绝。
  PTY 输入不模拟物理奇偶错误、串口 BREAK 或波特率节流。
- 后续信号非局部跳转修正由独立的八阶段探针验证；真实 Bash 工作流、SSH 与
  PTY 套件另行验收，见第二轮记录。各类证据不能互相替代。
- 原生验证使用隔离 fixture：x86_64 的 v0302-candidate 4 vCPU，以及 AArch64
  legacy CPU0 1 vCPU，控制面 OFF。其结果不等于统一生产调度/G0/G1 或 POSIX 认证。

## 验证入口

`user/ported/job_control_probe.c` 使用真实 fork/setsid/setpgid、PTY、信号、wait 和
管道同步，不使用固定 PID。12 组固定场景为后台读取、后台写入、屏蔽/忽略例外、
后台属性设置、零长度向量 I/O、非阻塞描述符的排空、非 leader 脱离、退出导致
孤儿组 HUP/CONT/EIO、孤儿组停止信号、VMIN/VTIME、停止后的计时重启、canonical/流控。
同时存活最多 4 个进程，单步协调与外层 watchdog 均有界。

`tools/verify_job_control.py` 将源码、工具链、catalog、内核和实际探针 ELF 的
哈希绑定到构建收据，运行前后验证身份。通过要求是：所有场景按固定顺序恰好
报告一次 PASS、实际启动的同一 PID 以 0 退出、无遗留活动进程，且进程内存/线程、
PTY、OFD 和 shared-memory 全部回收。最终单独的 PASS 字符串不能代替这些证据。
UART、命令、QEMU 参数和失败目录保留；关闭持久 VM 的宿主行为与客体退出分开记录。

当前 x86_64 构建和运行命令如下。catalog 必须包含对应架构的新 probe.elf、
job-control-probe.elf、pty-probe.elf、signal-unwind-probe.elf、termios-edit-probe.elf
和 cyxia-sh.elf。每次输出目录必须全新；
复跑时需要更换下列输出编号，保留既有记录：

```sh
python tools/verify_job_control.py build --architecture x86_64 \
  --catalog artifacts/job-control/phase2-catalog-x86_64-01 \
  --output artifacts/job-control/phase2-build-x86_64-01
python tools/verify_job_control.py run --architecture x86_64 \
  --build artifacts/job-control/phase2-build-x86_64-01 \
  --output artifacts/job-control/phase2-job-x86_64-01
python tools/verify_job_control.py run --architecture x86_64 \
  --build artifacts/job-control/phase2-build-x86_64-01 --probe pty-probe \
  --output artifacts/job-control/phase2-pty-x86_64-01
```

AArch64 将架构和对应路径改为 `aarch64`。旧 `pty-probe` 的五组既有行为在相同
新内核上单独重跑；Linux 宿主 oracle、Rust host 单测和 QEMU 原生证据分别记录。
