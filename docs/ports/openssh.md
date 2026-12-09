# OpenSSH Server：CyxiaOS v0.30.3 静态 musl 移植

## 当前范围与状态

原 OpenSSH 切片完成 x86_64、AArch64 的真实源码构建，并把 OpenSSH 所需的 TCP、凭据、
文件权限、chroot、资源限制、seccomp、会话信号和受限交互 PTY 接入现有 Linux
personality。在该历史验收中，两种客体均通过真实公钥认证执行 `/bin/bash`，UID/EUID/GID=1000；
非 PTY 命令、3073 B 二进制 SFTP 和默认交互登录 shell 分别验收。

**此前两种架构在同一份冻结源码上，均通过八项依赖、七项 SSH/SFTP 和独立七项
交互 PTY 验收。** 该轮 x86 使用 kernel-pty-x86_64-05，ARM 使用 kernel-pty-aarch64-02。
终端必须实际协商不同于默认值的 Backspace/B19200，随后验证输入编辑、前台
SIGINT、窗口变化、EOF、返回 Bash 和三份原生 PID 正常退出。完整串口没有
终端模式协商错误，PTY、TCP、OFD、SCM 和其他服务资源完成回收。

该历史源码 SHA-256 为
`65e2cb6494513799f13434ffd63e6efbca34b179fa821e83e9f5670a139b1325`。
精确历史结果见 [PTY 验收汇总](openssh-pty-validation.json)；原非 PTY 阶段的
[历史汇总](openssh-validation.json) 及失败记录继续保留。

当前孤儿组、后台 TTY、termios 编辑、信号非局部返回和真实 Bash 作业流程
采用后续源码，入口与实际结果统一见
[posix-job-control-phase2.md](posix-job-control-phase2.md)。旧 host、依赖及 SSH/PTY
回执只覆盖各自绑定源码，不直接作为该增量的运行证据。

本次复用 Bash PR [#278](https://github.com/cyllor/CyxiaOS/pull/278) 的
`99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353` 基线：eager-copy fork、同 PID
staged exec、CLOEXEC、共享 OFD 与失败回收均继续使用已有实现。
真实 Bash 5.3.20 的每次新构建须按实际构建输入生成回执，再加入相同目标目录。
不能把 Bash 已完成的进程基础重新列为本次阻塞。

v0.30.3 是设计基线，未据此修改仓库 `VERSION`。移植分类为 `LINUX_REBUILD`，
运行权威为 `COMPAT_FOREGROUND`，控制面 OFF；不构成 LAC 生产接入、
完整 Linux ABI、统一生产调度或系统版本发布证明。

## 固定输入与产物

| 输入 | 版本 | 固定来源 |
| --- | --- | --- |
| OpenSSH Portable | 10.6p2 | [sources.lock.json](../../ports/openssh/sources.lock.json)，SHA-256 `9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b` |
| OpenSSL libcrypto | 3.5.10 | 同一锁文件，SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03` |
| Linux UAPI | 6.18 | [既有 SDK 来源锁](../../ports/cosmic/native-input-sdk-v1/sources.json)，按架构单独生成 |
| GNU Bash | 5.3.20 | [Bash 来源锁](../../ports/bash/sources.lock.json) 与当前 `build-report.json` |

归档字节按固定 SHA 校验；许可证随构建输出保留。独立 OpenPGP 信任链验证
没有运行。SDK、展开树、UAPI、编译器 resource headers、生产脚本和最终 ELF
分别绑定，不混用宿主 libc 头文件，也不伪造 `ac_cv_*` 运行探测答案。

当前 `port_patchlevel=1` 另有一份 [本地补丁锁](../../ports/openssh/patches.lock.json)：
只给上游 `ttymodes.c` 增加 `<unistd.h>`，使 musl 的 `_POSIX_VDISABLE` 对原有
SSH 控制字符编码/解码可见。官方归档 SHA 保持不变。预备树复用会从官方归档
重新应用锁定补丁并比较完整文件清单，不能仅改写 source-report 接受改动。

| 静态目标程序 | 目录位置 | 用途 |
| --- | --- | --- |
| `sshd` | `/bin/sshd` | 监听、接收连接及上游重新执行流程 |
| `sshd-session` | `/bin/sshd-session` | 每连接会话、特权 monitor 与认证协调 |
| `sshd-auth` | `/bin/sshd-auth` | 上游权限分离认证进程 |
| `ssh-keygen` | `/bin/ssh-keygen` | 客体生成独立 Ed25519 主机密钥 |
| `sftp-server` | `/bin/sftp-server` | 构建并检查的独立工具；本次服务选用 `internal-sftp` |

五个 OpenSSH 产物均为真实静态 musl ET_EXEC，经过目标 ELF 检查，未使用
宿主程序替代。非 PTY 命令执行同目录中的真实 `/bin/bash`；internal-sftp
在上游会话子进程内执行，不额外 exec 独立 `sftp-server`。

保留上游 privilege separation、重新执行、永久降权与 `seccomp_filter`。
本配方关闭 PAM、Kerberos、SELinux、zlib、FIDO、PKCS#11 等未接入组件。
OpenSSL 只构建静态 libcrypto，不包含 libssl、共享 provider、FIPS 声明，
也不把交叉编译当成上游测试通过。

AArch64 明确使用 OpenSSL 上游 `no-asm` C 实现。原 ARM 可选指令探测使用
SIGILL + siglongjmp，跳过 sigreturn 后遗留当时的私有 frame 记录；第五次探测
曾耗尽四层上限并真实 Fault，该失败作为历史证据保留。当前信号返回实现已删除
该私有 LIFO 寿命约束，相关独立验证见
[信号与作业流程增量](posix-job-control-phase2.md)。本次仍保留 `no-asm` 配方，
没有重启或验证 OpenSSL 汇编探测路径。继续使用真实 libcrypto/getrandom，
不伪造 HWCAP，也不继承 x86 汇编优化的性能结论。
配置由 [构建器](../../tools/build_openssh.py) 检查。

## 已实现机制及安全边界

完整实现说明见 [openssh-runtime-gaps.md](openssh-runtime-gaps.md)；初始缺口与
失败证据另存于 [openssh-stage0.md](openssh-stage0.md)。当前关键约束如下。

- **身份与权限：** real/effective/saved/fs UID/GID、最多 32 个附加组、真实
  DAC、信号授权及 peer credentials；fork/exec 继承。永久降权不可恢复 root。
  Linux UID 0 不获得原生能力，set-ID ELF 激活明确不支持。
- **文件与隔离：** inode 存储 UID/GID，创建、chmod/chown、sticky/SGID 与
  checkpoint 所有权一致。chroot 约束绝对/相对路径、符号链接和目录 FD；
  旧 cwd/目录 FD 位于 jail 外时拒绝新路径访问，已打开普通 FD 保留既有能力。
- **进程与资源：** fork/exec 仍限单活线程、无共享映射及固定槽位；exec 需要
  暂存槽和新旧映像同时驻留。FSIZE、NOFILE 真正约束资源使用，NPROC 的有界
  profile 支持无限制或 0，非 root 在 0 时不能 fork/spawn/clone；不冒充完整 UID 账本。
- **沙箱：** no-new-privileges 不可撤销，cBPF 在 syscall 分派前检查原始调用号、
  架构及参数；最多 4 层、累计 512 条指令，支持 ALLOW/ERRNO/KILL。
  TSYNC、多线程安装及未支持动作真实拒绝。CORE 固定 0，进程转储/跟踪永久禁止；
  `PR_SET_DUMPABLE(0)` 确认此限制，细节见 [dumpability 契约](openssh-dumpability.md)。
- **网络：** IPv4 TCP 经真实 VirtIO、smoltcp 和 FD/OFD/poll/epoll；16 个 TCP
  槽、32 个 endpoint、4 个 listener、每 listener backlog 最多 4。
  FIN/TIME_WAIT 仍计费。服务权威只允许端口 2222，已有连接 FD 可继承，
  Bash 不继承新建监听权威；IPv6、UDP、DNS 和通用外连不在本范围。
- **信号和 I/O：** ITIMER_REAL、ppoll 临时 mask、会话/进程组信号及必要的
  SA_RESTART 接入真实等待路径。信号返回在完整检查 Linux ABI 用户帧、寄存器
  权限与映射后提交 mask/altstack/context，不再依赖私有四层帧链。
  普通 RAMFS write 可在单次 syscall 写满现有
  FILE_BYTES 容量内的请求，先完整检查用户范围；FSIZE/容量仍产生真实短写或错误。
  pipe/TCP 的部分 I/O 语义没有为 SFTP 改写。
- **交互终端：** 独立 PTY endpoint、实际从端权限、SCM_RIGHTS 共享引用、session
  控制终端、前台进程组、停止/继续与 wait、Ctrl-C/窗口信号和 EOF 具有明确实现。
  使用范围及终端模式协商见 [PTY 契约](openssh-pty.md) 和
  [作业控制契约](openssh-job-control.md)。后台自动信号、孤儿组及后续验收入口见
  [当前增量](posix-job-control-phase2.md)，不构成完整 POSIX 认证。

当前 fixture 为 64 个 RAMFS 节点、单文件 4096 B；SFTP 验收只覆盖 3073 B
二进制 put/get/rm，不推出任意大文件、属性保留或断点续传能力。写入 helper
独立栈帧的机器码检查见 `artifacts/openssh/ramfs-write-stack-{arm,x86}-03.txt`；
该数字不代表包含全部调用者/被调函数的最大内核栈使用量。

## 配置与隔离服务 fixture

[候选配置](../../ports/openssh/sshd_config) 默认监听 loopback:2222，仅公钥认证，
禁止 root 登录、密码/交互认证、转发、PTY 和用户 RC，启用 StrictModes 与
`Subsystem sftp internal-sftp`。未注册开机服务，也未建立生产账户或生产主机密钥。

服务测试必须显式提供同目标的 Bash 构建回执和**专用测试 Ed25519 公钥**。
准备器加入只读 passwd/group、UID/GID=1000 的 `cyxia` 账户记录、配置及
`/home/cyxia/.ssh/authorized_keys`。只读文件为 root-owned 0444，父目录
root-owned 0755；上游 StrictModes 仍执行。它们是测试 fixture，不是账户管理设施。

`--service-test-pty` 在该显式 fixture 中把 `PermitTTY` 改为 `yes`，并在 catalog
标记 `interactive_pty=true`。`--with-pty` 验证器要求这一身份，执行账户默认的
交互 Bash，并以非默认 Backspace/B19200 和严格串口检查验证终端模式确实生效。

`--service-test-external` 只把客体 ListenAddress 改为 0.0.0.0，HostKey 指向
`/ssh-test/hostkey`。可信 `sshd-foreground` 启动点检查 `/tmp` 确为 root:root
真实目录，再设置 01777；遇到链接、错误类型或非 root 所有权就失败，保持 DAC。
`/run`、`/var/empty` 按 0755 创建，普通进程的 022 umask 不变。

验证器先执行 `posix exec ssh-keygen-test`，只读取新主机公钥并固定 known_hosts，
再执行 `posix exec sshd-foreground`。客户端私钥必须匹配 fixture 公钥，权限
不对组/其他用户开放；不使用 SSH agent、用户 SSH 配置或已有 known_hosts。
私钥不进入 catalog、源码或报告；可能含主机密钥的测试磁盘在 VM 停止后删除。

QEMU 必须为项目固定的 10.2.2 配方并支持 usernet/libslirp；仅有 `-nic none`
的诊断构建不足以运行服务测试。验证器记录真实二进制、固件/补丁来源及命令，
将动态宿主 **127.0.0.1** 端口转发至客体 2222，不监听宿主公网地址。
x86 使用 modern `virtio-net-pci`，ARM 使用 `virtio-net-device`/MMIO。
ARM 仍须满足现有 `upstream.txt`、`patch.sha256`、`binary.sha256` 来源检查。

## 原 OpenSSH 增量的复现命令

本节保留原移植的构建和运行过程；冻结 Bash worktree 与历史回执对应原源码。
当前增量的新构建、catalog 和两种架构运行入口以
[posix-job-control-phase2.md](posix-job-control-phase2.md) 为准，不能把旧 ELF
或旧运行记录重新标记为当前源码的验收。

从仓库根目录运行。准备 Rust/Cargo 1.95.0、llvm-tools-preview、两个 bare-metal
目标、Clang、对应静态 musl SDK 和上述 QEMU；宿主另需 ssh、ssh-keygen、sftp。
显式设置 PATH/固件位置，使工具解析到经过来源校验的 QEMU。沿用
[Bash 构建和验收说明](bash-validation.md) 的 SDK，不修改 SDK 或系统安装。

下列变量均为操作者指定的绝对路径；每个 output 是尚不存在的新目录。
`ARCH` 每次取 `x86_64` 或 `aarch64`，SDK/UAPI/Bash/catalog/kernel/结果目录
必须按架构分开。`SSH_PREPARED` 可作为同一固定源码的只读输入复用。
冻结 Bash worktree 与工具链恢复步骤见
[openssh-toolchain-recovery.md](openssh-toolchain-recovery.md)。

```sh
# 全新、专用、仅用于这一测试 fixture 的客户端密钥路径。
umask 077
ssh-keygen -q -t ed25519 -N '' -f "$SSH_CLIENT_KEY"

# Linux 6.18 原始归档按仓库既有 SHA 校验，生成目标专用 UAPI。
python3 tools/prepare_openssh_uapi.py --target "$ARCH" \
  --archive "$LINUX_618_ARCHIVE" --output "$SSH_UAPI" --jobs 1
python3 tools/build_openssh.py prepare --fetch \
  --cache "$SSH_SOURCE_CACHE" --output "$SSH_PREPARED"
python3 tools/build_openssh.py build --target "$ARCH" \
  --sdk "$SSH_SDK" --linux-headers "$SSH_UAPI" \
  --prepared "$SSH_PREPARED" --output "$SSH_BUILD" --jobs 1

# BASH_BASE 是基线 99f4e4d 的独立冻结 worktree；详见恢复说明。
# 保留已审核 Bash profile，不用当前内核新哈希覆盖旧 profile。
python3 "$BASH_BASE/tools/build_bash.py" build --target "$ARCH" --fetch \
  --cache "$BASH_SOURCE_CACHE" --sdk "$SSH_SDK" \
  --output "$SSH_BASH_BUILD" --jobs 1
python3 tools/prepare_openssh_guest.py --target "$ARCH" \
  --build "$SSH_BUILD" --sdk "$SSH_SDK" --output "$SSH_CATALOG" \
  --bash-build "$SSH_BASH_BUILD" \
  --service-test-public-key "${SSH_CLIENT_KEY}.pub" --service-test-external \
  --service-test-pty
```

x86_64 使用 `os-runtime,ported,large-memory,v0302-candidate,openssh-server`，
4 vCPU、1024 MiB、控制面 OFF。`openssh-server` 不可省略：

```sh
CYXIA_CONTROL_PLANE=off python3 tools/os_x86.py build \
  --output "$SSH_KERNEL" --ported --sysroot "$SSH_CATALOG" \
  --feature large-memory --feature v0302-candidate --feature openssh-server
python3 tools/verify_openssh_guest.py \
  --build "$SSH_KERNEL" --output "$SSH_NATIVE_RESULTS"
python3 tools/verify_openssh_programs.py \
  --build "$SSH_KERNEL" --output "$SSH_PROGRAM_RESULTS"
```

AArch64 使用独立 `ported,large-memory,openssh-server` producer，1 vCPU、512 MiB、
Cortex-A53、控制面 OFF；实际加载经验证的 `kernel.elf`。该 legacy CPU0 fixture
独立报告，不能算作统一生产入口、G0/G1 或架构门禁通过。

```sh
CYXIA_CONTROL_PLANE=off python3 tools/verify_openssh_aarch64.py build \
  --catalog "$SSH_CATALOG" --output "$SSH_KERNEL" --cache-base "$SSH_ARM_CACHE"
python3 tools/verify_openssh_aarch64.py run --with-version \
  --build "$SSH_KERNEL" --output "$SSH_NATIVE_RESULTS"
```

两种架构都运行同一服务验证器；它从 manifest 识别目标，显式架构参数用于核对。
不要并行启动 VM；验证器沿用同一 native lease、真实 UART 和结束后的 tail drain。

```sh
python3 tools/verify_openssh_service.py --architecture "$ARCH" \
  --build "$SSH_KERNEL" --output "$SSH_SERVICE_RESULTS" \
  --client-key "$SSH_CLIENT_KEY" --with-pty
```

## 运行证据与判定

八项依赖分母固定为 fork-exec、scm-rights、random、tcp-listen、credentials、
chroot、rlimit、seccomp；每项核对同 PID 退出和资源回收。服务分母固定为七项：
主机密钥生成、监听、公钥命令、错误密钥拒绝、再次合法连接、SFTP、最终回收。
SFTP 使用 `-B4096`，传输含 NUL 与全部字节值的 3073 B nonce 文件，put/get/rm
后要求客户端退出 0、下载文件全字节与 SHA-256 一致，不能缩小块大小规避短写。

`--with-pty` 另外保留独立七项分母：交互 shell、TTY 身份及作业控制、canonical
输入编辑、前台 SIGINT、窗口变化、EOF、返回 Bash 并退出。目标必须读回非默认
VERASE=8 与 B19200；全段 UART 包括 EOF drain 都不能有终端模式协商错误。
三份目标 PID 生命周期和 PTY 全池回收也必须成立，不能仅凭打印的标记通过。

`--with-job-control` 增加独立八项真实 Bash 作业流程：交互身份、Ctrl-Z/`jobs`、
后台读取 SIGTTIN、`fg` 读取完成、后台写入 SIGTTOU 与前台恢复、八次提示符
Ctrl-C、前台子进程 Ctrl-C、空作业列表和正常 shell 退出。原 SSH 七项与 PTY
七项分母均保持不变。一般信号非局部跳转由独立八阶段 `signal-unwind-probe`
验证，不能从当前关闭 readline 的 Bash 提示符中断推定；这些新增工作流的
源码绑定结果见 [当前增量](posix-job-control-phase2.md)。

### 历史 OpenSSH/PTY 完整验收

| 架构 | 依赖 | SSH/SFTP | 交互 PTY | 历史证据 |
| --- | ---: | ---: | ---: | --- |
| x86_64 | 8/8 | 7/7 | 7/7 | [依赖](../../artifacts/openssh/native-pty-x86_64-05/summary.json)、[服务](../../artifacts/openssh/service-pty-x86_64-05/summary.json)、[PTY](../../artifacts/openssh/service-pty-x86_64-05/pty_interactive/summary.json) |
| AArch64 | 8/8 | 7/7 | 7/7 | [依赖](../../artifacts/openssh/native-pty-aarch64-02/summary.json)、[服务](../../artifacts/openssh/service-pty-aarch64-02/summary.json)、[PTY](../../artifacts/openssh/service-pty-aarch64-02/pty_interactive/summary.json) |

在上表绑定源码的该轮运行中，两架构均为 0 FAIL、0 NOT_RUN，ARM 另有 `sshd-version` PASS。
该轮 POSIX 宿主全套 [423 项](../../artifacts/openssh/pty-posix-host-04/receipt.json)
通过；OpenSSH 构建/来源、准备及验证工具的
[84 项](../../artifacts/openssh/pty-host-reference-06/test-suite-result.json) 通过。
后者包含真实 Linux PTY 参考及旧模式/旧速率/错误权限反例，明确是宿主证据。

该轮先修复 PTY SCM_RIGHTS 类型遗漏，再修复 CIBAUD 字段和上游 musl 禁用字符
转换；中途“交互通过但设置未生效”的旧报告旁附 superseded 说明，不纳入本表。
详细过程见 [PTY 契约](openssh-pty.md)，原始日志及独立复核随交付保留。

### 历史非 PTY 基线

| 已完成的实际运行 | PASS / FAIL / NOT_RUN | 报告与含义 |
| --- | --- | --- |
| x86 依赖，kernel-04 | 8 / 0 / 0 | [native-x86-04](../../artifacts/openssh/native-x86-04/summary.json)，全部 case 同 PID 退出与回收通过 |
| ARM 依赖，kernel-04 | 8 / 0 / 0 | [native-arm-04](../../artifacts/openssh/native-arm-04/summary.json)，全部 case 通过，另 `sshd-version` PASS |
| x86 服务，kernel-04 | 7 / 0 / 0 | [service-x86-03](../../artifacts/openssh/service-x86-03/summary.json)，3073 B SFTP 和全部资源回收通过 |
| ARM 服务，kernel-04 | 7 / 0 / 0 | [service-arm-03](../../artifacts/openssh/service-arm-03/summary.json)，3073 B SFTP、全部资源回收及最终 framing 检查通过 |

上表四份历史报告均来自各自 kernel-04，绑定当时相同源码 SHA-256
`365f41c2baecd758a633a6cb892dae4678cf8feb191ccc14bd49dad7e8e98c83`。
四个验证命令均退出 0，报告中无 identity/capture 失败；ARM 服务串口最终
995 帧、0 损坏、0 丢失、0 残字节。所有服务 TCP 关闭义务也已回收。

### 历史失败记录

旧 [service-x86-02](../../artifacts/openssh/service-x86-02/summary.json) 与
[service-arm-02](../../artifacts/openssh/service-arm-02/summary.json) 均为 5 / 1 / 1：
前者 SFTP 初始化前退出 255，后者已到 put、被旧 `/tmp` 0755 拒绝；记录保留。
ARM 的早期 [service-arm-01](../../artifacts/openssh/service-arm-01/summary.json)
为 2 / 1 / 4，虽然已收到真实 Bash 输出，但缺少客户端退出状态而判 FAIL；
后续修复没有重写该失败记录。原始 3/8 依赖记录见阶段 0 文档。

### 回执与验收边界

报告把构建输入、catalog、实际嵌入 ELF、运行内核、QEMU、客户端工具及串口
绑定；结束后继续读取 UART，检查迟到 Fault/错误，ARM 另检查帧 CRC/序号/丢失。
最终回收要求 image/heap/thread/OFD/epoll/SCM/shared-memory 和 TCP
active/pending/draining 全部归零；supervisor 显式停止 daemon 单独记录，
不记作 daemon 自然退出。输出出现 BLOCKED/FAIL 或命令退出 2 都不算通过。

[runtime-profile.json](../../ports/openssh/runtime-profile.json) 是冻结的构建阶段
输入，里面的 NOT_RUN/NOT_VERIFIED 表示生产构建时未执行客体；不随运行改写，
以免改变已有跨编译输入绑定。实际运行结论以本节和对应 validation/summary
回执为准；host 测试、交叉构建、依赖探针和服务端到端结果不能互相替代。

交互 PTY 限于明确测试的终端 profile，后续作业控制与 termios 范围由当前增量单独记录。
尚不覆盖完整 POSIX 认证、生产密钥持久化与轮换、真实设备部署、
自动启动、公网开放、并发容量/性能认证或控制面 ON。移除可选服务配置/目录和
启动入口可停止使用本候选；Bash 既有进程基础不因此回退。
