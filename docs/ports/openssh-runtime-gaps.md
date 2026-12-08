# OpenSSH：已实现的运行机制与验收边界

本文描述 Bash PR #278 基线之上的 OpenSSH 兼容层增量。初始的五组缺失接口已进入真实实现；不得继续把旧记录中的 ENOSYS 当作当前结论。逐轮执行结果由 [移植说明](openssh.md) 和对应原始回执给出。首次 3 PASS / 5 FAIL 记录保存在 [openssh-stage0.md](openssh-stage0.md)。

当前信号返回、termios 编辑和真实 Bash 作业流程的增量入口及结果见
[posix-job-control-phase2.md](posix-job-control-phase2.md)。此前 OpenSSH/PTY 回执
只证明其绑定源码的行为，不自动成为当前源码的验收结果。

v0.30.3 是设计基线。本切片属于静态 musl Linux personality，原生 ABI v3 不变，控制面关闭。这里的进程身份和文件权限不授予 CyxiaOS 原生资源权威。

## 1. 复用 Bash 的真实进程基础

沿用 eager-copy fork、同 PID staged exec、独立 CLOEXEC 位、共享 OFD 和真实子进程退出回收。没有用 task_spawn 替代 fork，也没有把宿主 Bash 当作目标执行环境。

进程仍受单活线程、无共享映射、固定槽位和页数约束。exec 需要额外暂存槽及新旧映像并存空间，只能选择不可变目录中经过验证的静态 ELF。OpenSSH 的 sshd、sshd-session、sshd-auth、ssh-keygen 和 sftp-server 都作为实际目标程序构建。非 PTY 远程命令继续执行真正的 /bin/bash。

主要入口为 [process_lifecycle.rs](../../kernel/src/desktop/user/process_lifecycle.rs)、[spawn.rs](../../crates/posix/src/spawn.rs) 和 [exec_staging.rs](../../kernel/src/desktop/user/exec_staging.rs)。

## 2. TCP 接入 FD/OFD 与实际网络 owner

[linux_inet.rs](../../kernel/src/desktop/user/linux_inet.rs) 将 IPv4 TCP 接到统一 FD/OFD、非阻塞 read/write、poll/epoll、SO_ERROR、地址查询与 shutdown/close。最后一个 OFD 引用释放才关闭后端；fork、exec、SCM_RIGHTS 继承不按原创建 PID 提前回收连接。FIN/TIME_WAIT 仍占真实 transport 槽位，不能提前报告空闲。

网络数据实际经过 [TcpSet](../../crates/net-transport/src/tcp_set.rs)、smoltcp 和 VirtIO。回环测试使用真实 TCP 包处理；外部 SSH 验证使用客体 VirtIO 与 QEMU usernet，宿主 SSH 只作对端客户端。

兼容服务 owner 为 COMPAT_FOREGROUND，控制面 OFF，CPU0 串行推进。当前资源边界为 16 个 TCP 槽、32 个语义 endpoint、4 个 listener、每 listener backlog 最多 4，活动和 pending 预算继续受后端约束。每轮包处理有固定上限，不在 IRQ 或 DMA 回调执行进程逻辑。

原生网络权威来自可信的有限诊断入口，与 Linux UID 独立：

| 权威 | 允许范围 | 继承约束 |
| --- | --- | --- |
| None | 无新建网络能力 | 普通启动和命令 exec 默认无权威 |
| LoopbackProbe | 本机回环探针 | 有限探针 fork 可保留 |
| SshServer | 指定服务端口 2222 的监听 | 连接子进程获得已有连接 FD，不获得新建服务权威 |

已有连接的 FD 本身保留使用能力。执行 Bash 不会继承新的网络监听授权。IPv6、UDP、DNS、通用外连、SO_BINDTODEVICE/VRF 和未实现 socket option 仍返回真实错误。候选配置禁用 SSH 转发。

## 3. 凭据、文件权限与 chroot

[credentials.rs](../../crates/posix/src/credentials.rs) 保存 real/effective/saved/fs UID/GID 与最多 32 个 supplementary groups。setter 校验完成后原子变更；非特权进程不能恢复已经永久放弃的 root 身份。fork/spawn 继承、exec 保留，exec 辅助向量使用真实 UID/GID。

[fs_security.rs](../../crates/posix/src/fs_security.rs) 和 [ownership.rs](../../crates/ai-fs/src/ownership.rs) 将 UID/GID 连到实际读、写、目录搜索、创建、chmod/chown、sticky/SGID 规则。只读启动资产按 root-owned 只读或可执行文件处理。信号发送检查真实发送者与目标凭据；SO_PEERCRED 记录建立连接时的身份。

chroot 使用受保护的 root 范围和稳定 inode 身份统一解析绝对路径、相对路径、符号链接、目录 FD 与特殊 /dev 路径。chroot 不隐式 chdir。旧 cwd/目录 FD 位于新 root 外时拒绝访问，已打开普通文件 FD 仍代表既有能力；活动 root 被移除后相关访问失败关闭。这是比通用 Linux 更严格的有界契约。

RAMFS checkpoint v3 保存所有权元数据，v1/v2 仍可读并使用明确的默认所有权。当前验证不证明跨重启的 SSH 主机密钥配置与生产密钥生命周期。

## 4. 资源限制与 seccomp

[resource_limits.rs](../../crates/posix/src/resource_limits.rs) 提供受保护的每进程限制，真正接到资源使用点：

| 限制 | OpenSSH 沙箱设置 | 实际执行点 |
| --- | --- | --- |
| FSIZE | soft/hard = 0 | 普通文件和 memfd 的增长、截断及写入；越界产生 EFBIG/SIGXFSZ |
| NOFILE | soft/hard = 1 | 新建、dup、accept、pipe、SCM_RIGHTS 安装；已有高号 FD 可继续使用；poll 检查条目数 |
| NPROC | soft/hard = 0 | 永久降权后 fork/spawn/clone 的创建入口拒绝 EAGAIN |

NPROC 的初始契约只支持无限制或 0，正有限值不伪装成完整 UID 计数实现。Linux root 豁免仍保留，原生进程/内存额度独立执行。

[seccomp.rs](../../crates/posix/src/seccomp.rs) 验证并复制有界 cBPF，执行 ALLOW、ERRNO、KILL_THREAD、KILL_PROCESS。最多 4 层过滤器、累计 512 条指令；追加只能收紧，no-new-privileges 不可撤销，fork/exec 保留。每次 Linux syscall 在解码与实际操作前，依据原始架构、调用号和 6 个参数执行过滤器，包含未知 syscall。ERRNO 0 也会跳过操作；KILL 产生真正 SIGSYS 终止状态。

未实现 TRAP、TRACE、USER_NOTIF、LOG、TSYNC 和多线程过滤器安装；遇到时真实拒绝。未关闭上游 privilege separation 或改成允许所有操作的沙箱。

## 5. 信号、等待与会话结束

ITIMER_REAL 使用实际单调时钟，产生进程级 SIGALRM。周期计时器有界跳过错过的周期，标准信号正常合并；fork 清除计时器、exec 保留。ITIMER_VIRTUAL 和 ITIMER_PROF 尚不支持。

ppoll 在检查全部用户参数后原子切换临时 signal mask，并在返回或 signal frame 中恢复调用前 mask。即使 handler 带 SA_RESTART，ppoll 也必须以 EINTR 返回。真正可重启且尚未完成的 read/write/wait 等调用需要保存原始调用号、参数和指令地址；不得重放已经产生副作用的操作。

setsid 为非组长创建自身 PID 对应的 session/group；有界 group-directed kill 根据成员实际凭据投递。OpenSSH 增量另实现有界 setpgid、前台进程组切换、停止/继续和 WUNTRACED/WCONTINUED，以及 session 控制终端，具体规则见 [openssh-job-control.md](openssh-job-control.md)。后续增量已补入进程退出造成的新孤儿组 HUP/CONT、孤儿组默认停止信号抑制、后台 TTY 自动 SIGTTIN/SIGTTOU 和非 session leader 的 TIOCNOTTY。行为契约见 [posix-job-control.md](posix-job-control.md)，当前源码的独立验证见 [posix-job-control-phase2.md](posix-job-control-phase2.md)；这些实现不构成完整 POSIX 认证。

当前信号实现移除了四层私有 active-frame LIFO 记录。`siglongjmp` 可以跳过
`rt_sigreturn`，用户帧寿命不能依赖这类记录。返回仍通过受检 usercopy 读取完整
Linux ABI 用户帧，验证寄存器、权限位、PC/SP 和备用栈映射，全部通过后才提交
mask、altstack 与 context；无效返回仍按 SIGSEGV 终止。fork 复制调用者 mask
以及用户栈中的帧，不继承 pending signals；exec 替换用户映射并重置备用栈，
不维护私有帧链。独立八阶段 `signal-unwind-probe` 覆盖普通/备用栈非局部跳转、
嵌套跳转及正常返回、mask、handler 内 fork、无效 context 拒绝与后续普通返回。
其原生结果必须引用当前增量的实际回执，不能从旧 SSH 或 host 测试推定。

## 6. 验证契约

八项依赖 case 固定为 fork-exec、scm-rights、random、tcp-listen、credentials、chroot、rlimit、seccomp。每项在真实客体上执行目标 ELF，检查同 PID 退出、image/heap/thread/OFD/epoll/SCM/shared-memory 回收；TCP 还等待关闭义务结束。

服务验证的七项固定分母为：客体主机密钥生成、原生监听、普通用户公钥命令、错误密钥拒绝、再次合法连接、SFTP 二进制 put/get/rm、最终回收。两次命令分别核对新 nonce、Bash 版本、UID/EUID/GID=1000、home/cwd、目标 PID/PPID、客体退出和宿主客户端退出。SFTP 使用包含 NUL 与全部字节值的 3073 B 新文件，下载目标起始不存在，并逐字节和 SHA-256 比较。

测试主机私钥只在一次性客体生成，测试盘在 VM 停止后删除。客户端使用单独密钥，不使用宿主 agent；公钥是明确的测试 fixture。服务最后通过 supervisor 显式停止，不能把这一停止写成守护进程自然退出。最终要求进程资源、FD 引用、SCM 消息、shared-memory 和 active/pending/draining TCP 全部回收。

显式交互 fixture 另外验证七项 PTY 行为、三份原生 PID 退出、非默认 VERASE/B19200 协商与 PTY 全池回收；原七项服务分母不变。模式协商错误在运行和最终 drain 都使验收失败。此前 OpenSSH 交互增量的实际结果以 [PTY 验收汇总](openssh-pty-validation.json) 为准，细节和历史盲点见 [PTY 契约](openssh-pty.md)。该历史报告只证明其绑定源码的行为，后续作业控制与 termios 增量不继承此前的 host 或 SSH/PTY PASS，必须引用自身源码绑定的验证记录。

新增 `--with-job-control` 再提供独立八项真实 Bash 场景，保留 SSH 七项和 PTY
七项分母：交互身份、Ctrl-Z/`jobs`、后台读取 SIGTTIN、`fg` 读取完成、后台写入
SIGTTOU 与前台恢复、八次提示符 Ctrl-C、前台子进程 Ctrl-C、正常 shell 退出。
TOSTOP 在 SSH 启动前设置；后台写入标记不能提前出现。每个子进程在后续 fork
前以实际 PID/PPID、退出码/信号和资源归零记录确认，整段最终抓取和身份检查
失败会撤销接受结果。当前 Bash 关闭 readline，这些提示符中断不单独证明一般
`siglongjmp`；信号探针与 Bash 工作流分别在
[当前增量记录](posix-job-control-phase2.md) 中报告。

## 7. 尚不覆盖的系统范围

- 当前网络 owner 和 AArch64 legacy CPU0 入口不是 v0.30.3 统一生产调度/G0/G1 证明。x86 使用独立 v0302-candidate 配置，4 vCPU；ARM fixture 为 1 vCPU/512 MiB。
- 候选默认配置允许普通账户公钥认证、非 PTY Bash 命令和 internal-sftp；root 登录、密码认证、端口转发和 PTY 默认关闭。显式 `--service-test-pty` 测试配置才开启受限交互终端。更广 termios 与作业控制已有后续实现及独立探针；这里原有服务验收仍限定于其明确的终端 profile，不证明完整 POSIX 认证或生产终端配置。
- 扩展 PTY 仍使用固定容量；IUTF8 码点擦除不等于完整 Unicode 显示宽度。虚拟串口速度与 PTY break 无操作不证明物理 UART 行为，未支持的硬件流控位仍明确拒绝。
- 普通文件仍受现有 RAMFS 节点数及 FILE_BYTES 上限约束，不能把 3073 B 传输推广为任意大文件能力。
- AArch64 OpenSSL 继续使用上游 `no-asm` C 实现。历史可选指令探测通过 SIGILL +
  siglongjmp 跳过 sigreturn，第五次探测曾耗尽当时的四层私有 frame 记录并 Fault；
  该失败记录保留。当前信号修正不改变 OpenSSL 配方，没有重启或验证汇编探测路径，
  也不据此作 SIMD 性能结论。
- 不包含自动启动服务、真实设备账户管理、密钥轮换、完整持久化部署或公网开放。默认候选监听仅 loopback:2222；验证器明确创建临时外部监听 fixture，并只转发宿主 127.0.0.1。

原始失败记录保留。构建成功、host 单元测试、独立 probe 与真正 SSH 服务结果分开记录；任何一类都不能代替另一类的运行证据。
