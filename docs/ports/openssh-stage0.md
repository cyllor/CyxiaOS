# 历史记录：OpenSSH 阶段 0 原生依赖检查

本文件保留初次运行时的 3 PASS / 5 FAIL 结果与当时的缺口分析。它不是当前源码状态；当前实现见 [openssh-runtime-gaps.md](openssh-runtime-gaps.md)，最新验证见 [openssh.md](openssh.md)。

# OpenSSH Server：原生运行依赖与剩余接入边界

记录日期：2026-12-08（Asia/Shanghai）。

本轮以 Bash 基线 `99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353` 为起点，
在真实 CyxiaOS x86_64 QEMU 来宾中运行了八项独立 OpenSSH 行为探针：
**3 PASS、5 FAIL、0 BLOCKED、0 NOT_RUN**。结果是原生依赖检查失败，
不能据此宣布 SSH 服务可用。SSH 握手、公钥登录、远程 Bash 均为 `NOT_RUN`，
`service_support=NOT_VERIFIED`，`production_verified=false`。

本文件登记后续实现必须覆盖的边界，不声称下述凭据、chroot、rlimit、seccomp
或 Linux TCP FD 接入已经实现。未降低 OpenSSH 的权限分离或沙箱要求。

## 1. 本轮原生证据

总记录为 [summary.json](../../artifacts/openssh/native-x86-01/summary.json)。
每项使用新来宾、真实 ELF 启动、固定参数和同 PID 退出回执；所有探针父进程
均为 PID 1，PASS 实际退出 0，FAIL 实际退出 1。各目录还保存 `result.json`、
`commands.json`、`qemu-command.json` 和原始串口。

| 固定 case | 结果 / errno | 本次实测范围或首失败点 | 原始证据 |
| --- | --- | --- | --- |
| `fork-exec` | PASS / 0 | 真正 fork、私有内存不互改、self-exec 的 argv/env/PID/PPID、继承 FD、CLOEXEC、子进程退出 37 和回收 | [serial.raw](../../artifacts/openssh/native-x86-01/fork-exec/serial.raw) |
| `scm-rights` | PASS / 0 | Unix socketpair，跨进程发送 FD；发送方关闭后接收方仍读到共享 OFD 偏移处内容；接收 FD 具有 CLOEXEC；子进程退出 39 | [serial.raw](../../artifacts/openssh/native-x86-01/scm-rights/serial.raw) |
| `random` | PASS / 0 | `getrandom` 实际读满 64 字节，并通过有限的重复块检查 | [serial.raw](../../artifacts/openssh/native-x86-01/random/serial.raw) |
| `tcp-listen` | FAIL / 38 (`ENOSYS`) | `tcp-socket`：`socket(AF_INET, SOCK_STREAM \| SOCK_NONBLOCK \| SOCK_CLOEXEC, 0)` | [serial.raw](../../artifacts/openssh/native-x86-01/tcp-listen/serial.raw) |
| `credentials` | FAIL / 38 (`ENOSYS`) | `clear-supplementary-groups`：`setgroups(0, NULL)` | [serial.raw](../../artifacts/openssh/native-x86-01/credentials/serial.raw) |
| `chroot` | FAIL / 38 (`ENOSYS`) | `chroot`：进入探针自己的临时 jail | [serial.raw](../../artifacts/openssh/native-x86-01/chroot/serial.raw) |
| `rlimit` | FAIL / 1 (`EPERM`) | `setrlimit-fsize-zero`：降低 `RLIMIT_FSIZE` 到 `{0,0}` | [serial.raw](../../artifacts/openssh/native-x86-01/rlimit/serial.raw) |
| `seccomp` | FAIL / 38 (`ENOSYS`) | `seccomp-no-new-privileges`：`prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)` | [serial.raw](../../artifacts/openssh/native-x86-01/seccomp/serial.raw) |

失败 case 在首个失败点停止。例如本次凭据结果未执行后续 `setresuid`，
rlimit 结果未执行 NOFILE/NPROC 的行为断言，seccomp 结果未安装 BPF。
这些后续能力的缺口来自源码核对，不能伪写成本次已经逐项运行的失败。
`random` 的 PASS 也不构成密码学熵质量或重启间随机性证明。

验证器在退出后的观测边界检查了所有仍可见的进程记录：image/heap/thread
资源已回收、故障寄存器为零；全局 OFD/引用/epoll/watch 为零；shared memory
页、对象、映射、引用和 grant 回收；控制平面为 `off`。这证明此次有限实验的
退出回收，不等同于所有错误注入路径或生产架构验收。

| 输入身份 | SHA256 |
| --- | --- |
| 编译源映射 | `5c5a4ddd0348ac79524c5c74478def09f8f04d62260b4bf622bfbfd74dbfe05e` |
| build manifest | `252b629b3cd93590d6e2970ae24a357e455b4041204136d5d1a3e3aaf34a3d2e` |
| boot.bin | `d1e59cf0784e1e5b7127b307d67e3d79bb3888924aeb7dc60cc8299184b0fba0` |
| openssh-probe.elf | `65d51bf225acdcc427f79d818b61845d1624b9fa4068ad2f8f250b416d5820df` |

本次环境为 x86_64、4 vCPU、1024 MiB、TCG，启用现有
`os-runtime,ported,large-memory,v0302-candidate` 集成配置。
实际 QEMU 标识、可执行文件哈希与固件哈希见逐 case 回执。
来宾使用 `-nic none`；TCP 已在创建 AF_INET socket 时失败，尚未到达 NIC、
回环路由或连接阶段。因此当前证据不能评价原生 TCP 传输栈是否工作。

## 2. Bash 已解决的能力直接复用

[Bash 机制说明](bash-process-v1.md) 和 [Bash 验证记录](bash-validation.md)
已经明确了真 fork、事务式 exec、FD/OFD、管道和信号子集。本轮 OpenSSH 的
`fork-exec`、`scm-rights` 又在当前目录实际嵌入的 probe ELF 上通过。
不要把旧主集成分支缺少 fork/exec 的结论移到本 Bash 基线上，也不要以
`task_spawn` 代替已经实现的 fork。

关键复用点：

- [process_lifecycle.rs](../../kernel/src/desktop/user/process_lifecycle.rs)：
  `request_fork`、`fork_process_accounted`、`exec_process`，保留单活线程、无共享
  映射的有限进程形状及真实资源预检。
- [posix/spawn.rs](../../crates/posix/src/spawn.rs)：`fork_descriptors`、
  `prepare_exec_descriptors`，继承共享 OFD 与独立 CLOEXEC 位。
- [exec_staging.rs](../../kernel/src/desktop/user/exec_staging.rs)：固定槽位准备与
  同 PID 提交；新旧映像并存的暂存槽和页预算仍需计入容量。
- [event.rs](../../kernel/src/desktop/user/event.rs) 的 `socket_message` 与
  [ancillary.rs](../../crates/posix/src/ancillary.rs)：已经成立的 SCM_RIGHTS
  所有权、在途引用及接收方 FD 安装语义。

这仍是有界 Linux personality，不自动包含多线程 fork、任意动态 ELF、完整
交互作业控制。sshd 的多级 fork/exec 要沿这些真实机制继续验证自己的进程图
与峰值资源，不能把一个三进程探针的 PASS 扩大成整个守护进程容量结论。

## 3. 五个剩余能力组的最小安全增量

### 3.1 凭据：身份变更必须连到实际访问决策

[Process](../../crates/posix/src/lib.rs) 当前有后端 `owner`、cwd、umask、FD 表，
没有 real/effective/saved UID/GID 或 supplementary groups。
[linux.rs](../../kernel/src/desktop/user/linux.rs) 的 `Getuid/Geteuid/Getgid/Getegid`
和 `Getresuid/Getresgid` 对现有单 root 身份域返回 0；这不提供降权能力。

有界实现必须至少包括：

1. 在受保护的进程状态中持有 real/effective/saved UID/GID 和有明确容量的
   supplementary groups。`owner` 继续表示 PID/后端能力归属，Linux UID 0
   不授予原生内核资源权威。
2. 两个 Linux ISA 的真实 ABI 解码与 `setresuid/setresgid/setgroups/getgroups`
   等调用；检查全部参数后原子变更，处理保留值、组数量、权限、用户地址和
   不足输出缓冲。未授权恢复 UID/GID 0 必须失败。
3. 同步修改 `Process::fork_descriptors`、`prepare_exec_descriptors`、
   `prepare_spawn`、`spawn_descriptors`。fork/spawn 继承、exec 保留；临时候选
   不能通过 `Process::empty` 恢复默认 root 身份。exec 失败保持旧状态。
4. 文件权限检查按匹配的 owner/group/other 类别执行。当前 RAMFS `Node/Entry`
   和 POSIX `FileInfo` 无 UID/GID；`open_resolved`、`change_parent`、`chdir`、
   `links::resolve` 和 Linux `Faccessat` 主要取 owner 权限位，`chmod/fchmod`
   没有身份授权。仅加入 setter 会让降权进程仍按 root 文件权限操作。
5. [signals.rs](../../kernel/src/desktop/user/signals.rs) 的 `service_signals`
   目前明确假设所有进程 UID 0。必须在信号 0 查询及实际投递前验证发送者和
   目标凭据，阻止降权子进程随意控制 root monitor。
6. Unix pathname socket 权限与 `SO_PEERCRED` 使用真实凭据；后者当前只保存
   peer PID 并填 UID/GID 0。应在建立连接/socketpair 时捕获适当的 peer 凭据，
   不能根据可变化的当前进程身份临时伪造历史 peer 身份。

完整多用户文件语义需要 RAMFS ownership 与
[checkpoint](../../crates/ai-fs/src/checkpoint.rs) 格式的明确兼容方案。
若后续只实现“所有文件 root-owned、降权域只读”的更小契约，必须明确限制并
执行 other/group 权限、禁止未支持的非 root 创建/改权；它不等于完整 SSH
会话文件语义。本轮不扩大为整个文件系统所有权重构。

验收至少覆盖 root-only 0600 文件的降权后拒绝、不可恢复身份、空附加组、
跨身份信号拒绝、fork/exec 继承以及失败调用不改变旧身份。身份数值变化本身
不足以证明权限分离成立。

### 3.2 chroot：统一路径解析与特殊 FD 路径

[links.rs](../../crates/posix/src/links.rs) 的 `resolve` 目前将绝对路径和绝对
符号链接目标重置到全局 `Path::ROOT`；`..` 也未认识进程私有 root。
最小实现须将 root 纳入受保护进程状态，统一处理绝对/相对路径、符号链接、
`..`、目录 FD 与 cwd。`getcwd` 必须返回相对该 root 的路径。

尤其要覆盖 `linux.rs` 在统一路径解析前处理 `/dev/fd`、`/dev/stdin`、
`/dev/ptmx`、`/dev/pts/*` 的捷径，以及 stat/readlink/access 的对应路径。
不得仅在普通 open 前拼接一个目录前缀。

保留目录 FD、chroot 时旧 cwd 位于新 root 外、活动 root 被 unlink/rmdir、
root 的 fork/exec 继承和退出引用释放，都必须有明确语义。若初始契约拒绝
某些外部目录 FD 形状，应在变更前真实拒绝并记录限制，不能先变更再留下逃逸
路径。现有根目录只保存 `Path` 的设计也需要考虑稳定对象身份和回收。

验收应包含绝对及相对符号链接、连续 `..`、旧绝对路径、目录 FD、特殊设备
路径以及失败后的旧 root/cwd 保持。当前 probe 的“inside 可读、outside 不可见”
只覆盖其中一个有限正反例。

### 3.3 rlimit：实际 OpenSSH 10.6p2 要求三个资源限制

本轮锁定的上游 `sandbox-seccomp-filter.c::ssh_sandbox_child` 明确设置：

| 限制 | soft / hard | 必须观察的行为 |
| --- | --- | --- |
| `RLIMIT_FSIZE` | 0 / 0 | 新增长度被拒；本 probe 的一字节写返回 EFBIG 并送达 SIGXFSZ |
| `RLIMIT_NOFILE` | 1 / 1 | 已有高号 FD 可继续 I/O；一个 poll 条目可用；新 open/dup 在低号槽占满时返回 EMFILE；两个 poll 条目返回 EINVAL |
| `RLIMIT_NPROC` | 0 / 0 | 降权后的进程不能再创建进程/线程；fork 返回 EAGAIN |

**10.6p2 的这个后端没有 `SANDBOX_SKIP_RLIMIT_NOFILE` 跳过路径。** NOFILE 为 1
是为了保留单条目的 poll，不是把 NOFILE 设为 0。源码身份由
[sources.lock.json](../../ports/openssh/sources.lock.json) 固定。

当前 `linux.rs` 的 `Getrlimit/Prlimit64` 返回固定边界，只有与旧值相同的真
no-op 可以成功，其他设置返回 EPERM；本次真实执行停在 FSIZE 设置处。
后续需要每进程 soft/hard 状态、继承、降低与提高的授权，以及与原生资源额度
独立的更严格上限。

执行点不能只放在 setter：

- 文件增长：`Process::write`，以及
  [shared_memory.rs](../../kernel/src/desktop/user/shared_memory.rs) 的
  `memfd_resize`、`write_memfd_at`、`write_memfd`；未来普通文件 truncate/pwrite
  也须走同一规则。处理 append、当前位置、跨界短写及实际 SIGXFSZ。
- FD：统一 `fd_limit/free_fd`、open、socket/accept、pipe、dup/dup2/dup3、
  fcntl duplication 和 `receive_rights` 的安装边界。降低限制不撤销既有 FD；
  poll/ppoll 检查的是条目数量，不是 FD 数值。
- 进程/线程：Supervisor 中真 fork、custom spawn 和 `clone_thread_accounted`
  都必须检查，不能留下替代创建路径。以 real UID 的实际计数和既有原生资源
  owner 为准；失败准备、exit 和 exec 暂存不能重复计费或泄漏。

Linux 的 NPROC root 豁免不能被隐藏。本 probe 对 root 身份的 NPROC 执行性
检查会报告 BLOCKED；只有在实际降权后的上下文才能验证该限制。本轮尚未
走到这个分支。这个能力组可独立实施，但验收仍要包含真实资源使用，不能仅
证明 set/getrlimit 数值一致。

### 3.4 seccomp：执行过滤器，不能只接受 prctl

当前原生执行在 `PR_SET_NO_NEW_PRIVS` 返回 ENOSYS。选定 `seccomp_filter`
构建需要不可逆 no-new-privileges 状态、受保护的 filter 存储、合法性验证和
每次 Linux syscall 入口上的实际执行。fork/exec、拒绝、终止与回收都需承接。

最小安全实现必须校验架构、原始 syscall number 与参数布局；过滤应在真正
执行 syscall 前完成，不能让未解码的调用或另一 ISA 编号绕开。BPF 长度、
跳转、读取范围和支持的操作均有界；从用户内存完整复制后冻结。上游实际
过滤器含参数掩码检查、ALLOW、ERRNO 和默认终止路径，应按编译后的真实程序
覆盖所需操作，不用“永远允许”的实现替代。

当前 probe 验证的是一个有限机制：拒绝 raw getppid、允许 raw getpid、NNP
不可撤销。即使将来通过，也仍须运行真实 sshd-auth 的上游过滤器并检查非法
syscall 拒绝与回收；不能把该小 filter 的 PASS 直接当作上游沙箱验收。

### 3.5 TCP：复用原生 app-net，再接 Linux FD/OFD

已只读核对候选分支 `origin/work/v0303-app-net-slice1-01`，提交
`e0504e6708be489eabde65a1530e5ebf229835ee`。其 `crates/posix/src/inet.rs`
已有 owner/generation 约束的 `InetSockets<InetBackend>`，后端有
connect/connect_status/listen/accept/send/recv/shutdown_write/close；
`crates/net-transport` 有有界 `TcpSet`。该分支实施台账记录独立 AArch64
app-net 候选夹具的 12 项验收，包括真实被动打开。它不是当前 Bash 来宾的
Linux `socket(AF_INET,...)` 已接入证据；本轮没有合并该分支或复跑其验收。

接入应保持同一原生 NIC/TCP owner、网络配置及授权，不另做宿主代理 TCP：

1. 将 Linux socket 对象接入当前 OpenDescriptions，补上
   socket/bind/listen/accept/connect/read/write/shutdown/close、地址查询、
   socket error、非阻塞状态和 poll/epoll readiness。
2. FD 私有表与共享 OFD 延续 Bash 已验证的 fork/exec/SCM_RIGHTS 语义；
   监听父进程或旧创建者退出时，不能按其 PID 批量关闭仍被子进程 OFD 持有的
   TCP 对象。最终引用释放才能交还 transport，关闭中连接继续占真实预算。
3. app-net 候选接口尚不是完整 Linux socket 契约：`bind` 仅接收端口且拒绝
   端口 0，尚须明确本地地址/回环/通配地址、临时端口、getsockname/getpeername、
   backlog 和 readiness。当前 probe 使用回环与端口 0；固定端口的 sshd
   listener 不应因这个额外探针场景被误判为完全没有 TCP。
4. app-net 候选 broker 的授权仍是单 owner 的 fixture 绑定；不能把这个
   fixture 标志作为 SSH 服务的生产网络权限。保持已有 SEC-N 身份、egress
   规则、资源预算和设备唯一 owner；多进程服务接入必须绑定实际进程能力。
5. 重新配置明确的原生网络测试环境。此轮 `-nic none` 不提供外部 SSH
   listener 验证；回环语义和带 NIC 的对端互操作都需要各自的原始证据。

首轮可约束 IPv4、显式监听地址、测试端口、禁用转发；IPv6、UDP、应用 DNS
在候选分支仍为独立能力，遇到时真实失败。不能将未实现的协议悄悄代理到宿主。

## 4. 集成顺序与完成判据

建议保留以下可单独审查的增量边界：

1. 复用 Bash 进程基础，先落地并验证真实 rlimit 执行点；接入 TCP 的工作可
   在其自身资源 owner 边界独立推进。
2. 把凭据、文件/信号访问检查、chroot 统一路径和生命周期作为一个安全相关
   的依赖组设计；不得先合入可返回成功但尚不限制访问的身份变更接口。
3. 实现与验证真实 seccomp/NNP，再用未削弱的上游 sshd-auth 沙箱运行。
4. 八项探针固定分母全部重新执行。随后必须另外验证真实 daemon 的
   `sshd -> sshd-session -> sshd-auth` 运行图、host key 访问、公钥认证、
   远程命令及失败连接清理；交互 PTY/作业控制按自己的完整契约验收。

部署文件也须使用真实权限：当前普通只读启动资产默认为 0444，不能把私有
host key 当普通公共资产嵌入后宣称只供 root 使用。运行期密钥存储、sshd
低权限账户、empty chroot 的 root-owned 不可写目录、authorized_keys 和
home 权限检查必须与新的文件身份规则一致。

本轮原生事实已经排除了“Bash 的 fork/exec 尚未完成”这一旧结论。剩余工作
是上述真实权限、资源与网络接入，不是再次移植 Bash 进程机制。完成构建、
输出版本号或八项探针 PASS 都不能单独代替 SSH 握手、认证及会话的实际验证。
