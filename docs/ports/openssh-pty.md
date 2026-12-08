# OpenSSH 交互 PTY 增量

原 OpenSSH 交互 PTY 增量接在 `99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353` Bash 基线上的
OpenSSH 非 PTY/SFTP 移植之后。v0.30.3 仍是设计基线；仓库 VERSION、原生 ABI
和生产激活状态没有据此变更。

该历史增量的两种架构均完成 **8/8 前置、7/7 SSH/SFTP、7/7 PTY**，原生结果分别为
`service-pty-x86_64-05` 和 `service-pty-aarch64-02`，共同源码 SHA-256
`65e2cb6494513799f13434ffd63e6efbca34b179fa821e83e9f5670a139b1325`。
完整绑定、实际 PID、终端字段与回收记录见
[openssh-pty-validation.json](openssh-pty-validation.json)。

后续孤儿进程组、后台终端自动信号与扩展 termios 实现见
[posix-job-control.md](posix-job-control.md)。当前信号返回、termios 编辑和真实 Bash
作业流程增量的入口与结果统一见
[posix-job-control-phase2.md](posix-job-control-phase2.md)。上述历史 SSH/PTY 结果仅
覆盖其绑定的源码；后续增量使用自身的构建、探针和回收证据，不继承这些验收结论。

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
后台调用在提交前还会重验调用线程当前的信号与终端状态。非 session leader 的
`TIOCNOTTY` 只解除当前进程的控制终端关联，其他成员和已打开的 FD 保持有效；
其后的 `/dev/tty` 打开按当前进程的脱离状态返回 ENXIO。
跨进程组的查询、setpgid、停止/继续和 wait 契约见
[openssh-job-control.md](openssh-job-control.md)。

VINTR/VQUIT/VSUSP 分别产生 SIGINT/SIGQUIT/SIGTSTP；窗口变化产生 SIGWINCH。
通知保存生成时的 session 和 group，投递给该 session 内该组的全部存活成员。
未投递的通知不会随前台组切换重新定向。组切换需要先排空旧通知，否则返回 EAGAIN。
session leader 退出或最后一个 master 关闭会清除控制终端并向原前台组发送
SIGHUP 和 SIGCONT。未投递通知持有自身的有界回收义务，不会因最后一个 FD 关闭
而静默丢弃。`PTY_OBJECTS` 同时报告 endpoint、session、pending signals 和空闲槽。

后续增量已接入进程退出造成的新孤儿组通知、孤儿组默认停止信号抑制，以及后台
控制终端读写和设置操作的 SIGTTIN/SIGTTOU 检查。检查使用当前进程的 session、
group、控制终端关联、调用线程 mask 与进程信号处置；不把任意 PTY FD 当作控制终端。
各项错误与信号例外见 [作业控制契约](posix-job-control.md)。

### 终端字节语义

canonical 行编辑、擦除、kill、EOF、CR/LF 映射和缓冲上限沿用实际 line discipline。
新增 ECHOCTL 的 caret 回显与控制字节擦除，以及 VQUIT/VSUSP 的真实信号。
NOFLSH 未设置时，Ctrl-C 可以清空已满的输出环并生成信号，避免输出背压阻断中断。

TCSETSW/TCSETSF 和排空操作在输出尚未排空时按原 OFD generation 等待并重试；
捕获信号可使该等待以 EINTR 结束，关闭和复用 FD 不会让重试落到其他终端。
此类排空等待不因 descriptor 的 O_NONBLOCK 而提前返回 EAGAIN；普通读写仍执行
各自的非阻塞规则。其他不受支持的模式仍明确拒绝。

后续 line discipline 已接入一般 VMIN/VTIME 四种组合、IXON/IXANY/IXOFF 和
TCXONC、IEXTEN 的引用/词擦除/重印、VEOL/VEOL2、ECHOKE/ECHOPRT、IUTF8 码点
擦除以及更广的输入/输出映射。TCXONC/TCOOFF 的显式暂停不会被软件流控的恢复
路径提前解除。PARMRK 下合法 0xff 包括行分隔符均按两个字节入队，并在固定行边界
原子检查容量。具体行为与可观察验证由后续文档记录；原 SSH 验收仍使用下述限定 profile。

当前编辑语义另修正了 ECHO 关闭时 VREPRINT 作为普通输入、VLNEXT 仅在 ECHOCTL
启用时回显引用标记、被引用的换行在 ECHOCTL 下回显 `^J`、VWERASE 的字母数字及
下划线词边界，以及 ECHOKE 擦除同时要求 ECHOK/ECHOE。独立
`termios-edit-probe` 对五项输入和回显逐字节检查，其原生结果见
[当前增量记录](posix-job-control-phase2.md)。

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

`--with-job-control` 在同一类显式 fixture 中增加独立八项真实 Bash 作业流程，
不改变 SSH/SFTP 七项和上述 PTY 七项分母。它在 SSH 启动前额外设置 TOSTOP，
验证 Ctrl-Z/`jobs`、`bg` 后 SIGTTIN、`fg` 恢复读取、后台 SIGTTOU 与前台恢复、
八次提示符 Ctrl-C、前台子进程 Ctrl-C 和空作业列表后的正常退出。每个实际 PID
的父子关系、退出码/信号及进程资源归零在下次 fork 前核对；最终还须通过整套
服务回收与源码身份检查。新运行入口与结果见
[posix-job-control-phase2.md](posix-job-control-phase2.md)。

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

Linux host reference 仅验证测试本身，不替代 CyxiaOS 原生结果。此前 OpenSSH/PTY
增量的原生结果和精确输入哈希在 `openssh-pty-validation.json` 中单独记录；该报告
保留历史源码身份，不改写为后续作业控制增量的结果。缺失对应报告时不能把本说明或
测试源码当作客体 PASS。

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
- 孤儿组、后台 TTY 自动检查、非 session leader 的 TIOCNOTTY 和扩展 termios
  已进入后续实现，其当前验证见 [posix-job-control-phase2.md](posix-job-control-phase2.md)。这不构成
  完整 POSIX 认证，也不能外推为所有 Bash 提示符中断或后台作业组合均已验收。
- IUTF8 提供码点擦除，回显按一个码点一个字符格近似；组合字符与宽字符的完整
  Unicode 显示宽度仍不覆盖。PTY 保存虚拟串口属性，break 操作为明确的 PTY 无操作，
  不实现物理 UART 时钟、线状态或硬件流控。CRTSCTS、VDISCARD/VSWTC 和未支持的
  输出延迟模式仍拒绝。
- 当前信号返回实现已移除无法观察 `siglongjmp` 的私有 LIFO 记录，继续完整验证
  Linux ABI 用户帧、寄存器权限与映射后提交返回状态。独立八阶段
  `signal-unwind-probe` 的结果与上述 Bash/PTY 场景分开记录；当前关闭 readline 的
  Bash 提示符 Ctrl-C 不能单独证明一般信号非局部跳转。
- `/dev/pts` 是受保护的合成设备叶子空间，不声称已实现通用 devpts mount、设备枚举
  或完整 Linux device-number 元数据。
- 候选配置的默认 PTY 策略、一次性测试配置、实际验证和生产激活分别记录。
  用户账户、永久主机密钥、自动启动、公网开放和生产持久化部署不由本测试启用。
