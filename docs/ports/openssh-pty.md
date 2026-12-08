# OpenSSH 交互 PTY 增量

本增量接在 `99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353` Bash 基线上的
OpenSSH 非 PTY/SFTP 移植之后。v0.30.3 仍是设计基线；仓库 VERSION、原生 ABI
和生产激活状态没有据此变更。

最终两种架构均完成 **8/8 前置、7/7 SSH/SFTP、7/7 PTY**。当前原生结果分别为
`service-pty-x86_64-05` 和 `service-pty-aarch64-02`，共同源码 SHA-256
`65e2cb6494513799f13434ffd63e6efbca34b179fa821e83e9f5670a139b1325`。
完整绑定、实际 PID、终端字段与回收记录见
[openssh-pty-validation.json](openssh-pty-validation.json)。

## 实现契约

### 终端设备与文件描述符

`crates/posix/src/pty.rs` 保存四个有界 PTY，每个 PTY 最多 32 个独立 endpoint。
4096 B 输入/输出环、512 B canonical 行存储、64 个记录的原有边界继续生效。
创建主端仍经过逻辑占用 AI admission；实际准入可能在四个物理槽耗尽前拒绝。

独立 `open` 有不同 endpoint generation、OFD、访问模式及状态位；`dup`、fork
和 SCM_RIGHTS 共享原 OFD，不按当前调用者 PID 提前关闭后端。`O_RDONLY` 与
`O_WRONLY` 真正约束读写；`O_NONBLOCK` 与 CLOEXEC 沿用统一描述符契约。
最后一个引用关闭才回收 endpoint。generation 不回绕；资源不足返回真实错误。

PTY 被纳入 `SCM_RIGHTS` 的真实 OFD 传递范围，供 OpenSSH monitor 把 master/slave
交给认证后的 session 进程。消息中的 staged/in-flight 引用继续保留原 backend owner；
发送者关闭全部 FD 后，接收方仍能使用原终端。丢弃未接收消息和关闭最后一个接收 FD
均走统一 OFD/Unix 回收后再关闭 PTY 的路径，不额外打开设备或虚增 holder。

`/dev/pts/N` 的 owner、group、mode 由实际 pool 元数据提供，stat/fstat 同源。
OpenSSH 的 root monitor 可把从端移交给认证后的普通账户；降权后的用户必须通过
原有 DAC 检查才能新开从端。chmod/chown 先走现有权限决策，再提交 pool 状态。
新的 PTY 重置所有权和权限，使用新的 inode 身份。

设备访问先经过实际路径和 chroot 范围解析。设备叶子不能被 RAMFS 创建、符号链接、
rename 或 socket bind 遮蔽；历史 checkpoint 中的同名符号链接也不会替代设备。
`/proc/self/fd/N` 仅提供当前进程已持有的、仍有从端路径的 PTY slave 链接文本，
用于 musl `ttyname_r` 的实际 readlink/stat 验证。它不构成一般 procfs，也不提供
其他进程、内存或任意对象的导出。

### 会话、前台进程组与信号

控制终端属于 session。只有 session leader 可通过 `TIOCSCTTY` 认领未被其他
session 持有的从端；一个 session 只能有一个控制终端。重复认领同一终端不会
把已有前台进程组重置成 leader。fork 继承 session，setsid 创建的新 session
自然脱离原控制终端；仍持有的旧 FD 保留其原有能力。

`/dev/tty` 在当前 session 内查找控制终端并新建独立 OFD，没有控制终端时返回
ENXIO。`TIOCGSID`、`TIOCGPGRP` 返回实际状态。`TIOCSPGRP` 在 CPU0 串行边界
验证 FD generation、同 session 的目标进程组和控制终端归属后变更状态。
跨进程组的查询、setpgid、停止/继续和 wait 契约见
[openssh-job-control.md](openssh-job-control.md)。

VINTR/VQUIT/VSUSP 分别产生 SIGINT/SIGQUIT/SIGTSTP；窗口变化产生 SIGWINCH。
通知保存生成时的 session 和 group，投递给该 session 内该组的全部存活成员。
未投递的通知不会随前台组切换重新定向。组切换需要先排空旧通知，否则返回 EAGAIN。
session leader 退出或最后一个 master 关闭会清除控制终端并向原前台组发送
SIGHUP 和 SIGCONT。未投递通知持有自身的有界回收义务，不会因最后一个 FD 关闭
而静默丢弃。`PTY_OBJECTS` 同时报告 endpoint、session、pending signals 和空闲槽。

### 终端字节语义

canonical 行编辑、擦除、kill、EOF、CR/LF 映射和缓冲上限沿用实际 line discipline。
新增 ECHOCTL 的 caret 回显与控制字节擦除，以及 VQUIT/VSUSP 的真实信号。
NOFLSH 未设置时，Ctrl-C 可以清空已满的输出环并生成信号，避免输出背压阻断中断。

TCSETSW/TCSETSF 在输出尚未排空时按原 OFD generation 重试；捕获信号可使该等待
以 EINTR 结束，关闭和复用 FD 不会让重试落到其他终端。非阻塞 descriptor 保留
EAGAIN 语义。其他不受支持的模式仍明确拒绝。

Linux CBAUD 和 CIBAUD 分别保存输出、输入速度属性，支持 musl `cfsetispeed`
写入独立的高位字段。PTY 真实保存并读回这些虚拟终端属性，不据此声称有物理串口
时钟或按该速率节流；CRTSCTS 等未实现的硬件控制位仍拒绝，且失败不会修改旧设置。

## 验证方式

`prepare_openssh_guest.py --service-test-pty` 要求同时提供独立测试账户公钥与
实际 Bash build；它只在显式一次性 service fixture 中开启 `PermitTTY yes`，
在 catalog receipt 中记录 `service_test.interactive_pty=true`。

`verify_openssh_service.py --with-pty` 保留原有七项 SSH/SFTP 验收，并附加独立七项
PTY 验收。测试通过 host `ssh -tt` 启动账户的默认交互 Bash，检查受保护的 UID、
EUID、GROUPS、interactive/job-control flags，以及三个不同原生 PID 的生命周期。
已有 `/bin/openssh-probe --pty-session NONCE` 检查终端 owner/mode、独立 reopen、
SID/PGID、跨 session 认领拒绝、STOP/CONT 与 wait、输入擦除、SIGINT、窗口变化、EOF。
probe 退出后 Bash 必须继续读取终端并正常退出。

测试对端显式设置受支持的 termios：ICRNL、OPOST/ONLCR、CS8/CREAD/HUPCL/B19200、
ICANON/ISIG/ECHO/ECHOE/ECHOK/ECHOCTL，VMIN=1、VTIME=0；其他控制字节仅启用
VINTR、VQUIT、VERASE、VKILL、VEOF、VSUSP。VERASE 设置为 Backspace（8），不同于
客体默认 DEL（127）；输入、输出速度均为 B19200，也不同于客体默认值。probe 必须
读回协商后的字符与速度，并实际用 Backspace 编辑输入，不能仅依靠初始默认模式
得到成功结果。整个串口捕获（包含最终 drain）若出现终端模式设置失败，验收拒绝。
初始窗口 24×80，真实改变为 31×97。
宿主发送的输入字节、终端输出、SSH stderr、窗口事件、客体串口和资源回执分别保存。

完整 PASS 还要求原有七项 SSH/SFTP、公钥失败拒绝、3073 B 二进制 roundtrip、
源码和构建身份检查、UART 完整收尾、普通进程及 TCP 回收，以及：

```text
PTY_OBJECTS live=0 endpoints=0 sessions=0 pending_signals=0 free=4 capacity=4
```

Linux host reference 仅验证测试本身，不替代 CyxiaOS 原生结果。原生结果和精确
输入哈希在最终 `openssh-pty-validation.json` 中单独记录；缺失该最终报告时不能
把本说明或测试源码当作客体 PASS。

开发过程保留两类失败记录。首轮 x86 服务在 OpenSSH monitor 传递 PTY FD 时
真实返回 ENOSYS，随后修复 SCM_RIGHTS 的类型准入。下一轮两种架构的七项交互
行为曾通过，但独立复核发现上游 `tcsetattr` 因 CIBAUD 被拒，测试恰好使用了
默认模式；该轮原始报告不改写，旁附 `failure-analysis.json`，并从最终 PTY
验收中排除。最终报告只能引用修复及加强协商检查后的新运行。

严格重跑又定位到上游 `ttymodes.c` 的头文件依赖：该文件未包含 `unistd.h`，
musl 的 `_POSIX_VDISABLE` 不可见，SSH 协议的禁用控制字符 255 因而未转换成
目标 Linux/musl 的禁用值 0。两种目标都用实际 SDK 和构建参数预处理确认了这一点。
修复在 OpenSSH 源码中显式包含该头文件，并通过
[本地补丁锁](../../ports/openssh/patches.lock.json) 记录补丁及补丁后的源文件身份；
内核不会为通过测试把 Linux 字符 255 冒充禁用值。临时原生诊断源与实际收到的
termios 字段保留在独立失败证据中，诊断输出不进入最终内核。

## 明确边界

- 当前仍为隔离 COMPAT_FOREGROUND fixture、控制面 OFF；AArch64 为 legacy CPU0，
  x86 为独立 v0302-candidate。不是统一生产调度或 G0/G1 认证。
- 没有宣称完整 POSIX job control；孤儿组规则、后台 TTY 读写的 TTIN/TTOU 自动检查
  和非 session leader 的 TIOCNOTTY 尚未实现。后者明确返回 EOPNOTSUPP。
- IXON/IEXTEN/ECHOKE/IUTF8、一般 VMIN/VTIME、Unicode 显示宽度等更广 termios
  契约未接入，不静默接受不生效的 flag。本验收限定为上述明确的 terminal profile。
- `/dev/pts` 是受保护的合成设备叶子空间，不声称已实现通用 devpts mount、设备枚举
  或完整 Linux device-number 元数据。
- 候选配置的默认 PTY 策略、一次性测试配置、实际验证和生产激活分别记录。
  用户账户、永久主机密钥、自动启动、公网开放和生产持久化部署不由本测试启用。
